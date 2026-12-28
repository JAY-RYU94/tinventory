"""취약점 피드 동기화: 시작, 진행 상황, 결과와 다음 행동, 자동 동기화 안내."""
import queue
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import pytest

from tests.ui.browser import held_answer, open_and_stop_timers, open_route, poll_once, settle, wait_until  # 먼저 가져와야 playwright 가 없는 환경에서 모듈이 건너뛰어진다
from playwright.sync_api import expect
from swinventory.server.app import ApiSettings, create_app
from swinventory.server.jobs import Job, JobResult, JobRunner
from swinventory.server.repo.sql import SqlInventoryRepository
from swinventory.server.scheduler import ACTOR, Schedule
from swinventory.server.timeutil import normalize_ts
from tests.ui.checks import assert_usable
from tests.ui.site import ADM, RD, call, serving, sign_in

FEEDS = "**/v1/vulnerability-feeds"
SYNC = "**/v1/vulnerabilities/sync"
TITLES = {"cisa_kev": "CISA KEV", "nvd": "NVD", "osv": "OSV 자동 매핑", "nvd_cpe": "Windows NVD CPE 자동 판정"}


def steps(**changed) -> dict:
    """피드별 진행 상황. 적지 않은 피드는 차례를 기다린다."""
    waiting = {"state": "waiting", "done": 0, "total": 0, "records": None, "error": ""}
    return {"feeds": [{"source": source, "title": title, **waiting, **changed.get(source, {})} for source, title in TITLES.items()]}


class ScriptedSync(Job):
    """시험이 한 걸음씩 진행시키는 동기화. 외부와 통신하지 않는다."""

    name, title = "vulnerability_feeds", "취약점 자료 동기화"

    def __init__(self):
        self.script, self.runs = queue.Queue(), 0

    def run(self, progress):
        self.runs += 1
        while not isinstance(step := self.script.get(timeout=30), JobResult):
            progress(step)
        return step


@dataclass
class Server:
    base: str
    repo: SqlInventoryRepository
    sync: ScriptedSync
    runner: JobRunner
    now: datetime
    admin: str = ""

    def job(self) -> dict:
        return call(self.base, "/v1/vulnerability-feeds")["job"]

    def advance(self, step, **passed) -> None:
        """시간이 지난 뒤 동기화가 한 걸음 나아가고, 그것이 저장될 때까지 기다린다."""
        before = self.job()
        self.now += timedelta(**passed)
        self.sync.script.put(step)
        for _ in range(200):
            if self.job() != before:
                return
            time.sleep(0.02)
        raise AssertionError("동기화가 나아가지 않았다")

    def feed(self, source: str, state: str, *, days_ago: int | None = 0, **values) -> None:
        self.repo.record_vulnerability_feed(source, state, normalize_ts(self.now),
                                            None if days_ago is None else normalize_ts(self.now - timedelta(days=days_ago)), **values)


@pytest.fixture
def launch(tmp_path):
    """동기화의 때와 진행을 시험이 정하는 서버."""
    running = []

    def start(**options) -> Server:
        repo = SqlInventoryRepository.from_url(f"sqlite:///{tmp_path / 'feeds.db'}")
        server = Server("", repo, ScriptedSync(), JobRunner(repo, lambda: server.now), datetime.now(timezone.utc).replace(microsecond=0))
        schedules = [Schedule(server.sync, timedelta(hours=options["every"]))] if "every" in options else []
        app = create_app(repo, ApiSettings(read_tokens=(RD,), admin_tokens=(ADM,)), lambda: server.now, env={"SWINV_JWT_SECRET": "k" * 40},
                         jobs=server.runner, feed_sync=server.sync, schedules=schedules)
        running.append(serving(app))
        server.base = running[-1].__enter__()
        server.admin = sign_in(server.base, "admin-a", "admin")
        return server

    yield start
    for served in running:
        served.__exit__(None, None, None)


def panel(page):
    return page.get_by_role("region", name="취약점 피드")


def card(page, title: str):
    return panel(page).locator(".feed-status").filter(has=page.get_by_text(title, exact=True))


def button(scope):
    return scope.get_by_role("button", name="피드 동기화")


def open_stopped(page, base: str, route: str) -> None:
    """화면을 열고 시간을 멈춘 뒤, 그때 오가던 요청의 답까지 기다린다. 남겨 두면 시험이 바꾼 상태를 그 요청이 먼저 볼 수 있다."""
    pending = set()
    page.on("request", pending.add)
    for ended in ("requestfinished", "requestfailed"):
        page.on(ended, pending.discard)
    open_and_stop_timers(page, base, route)
    for _ in range(200):
        page.wait_for_timeout(50)
        if not pending:
            return
    raise AssertionError(f"끝나지 않는 요청: {[request.url for request in pending]}")


def poll(page) -> None:
    poll_once(page, "/v1/vulnerability-feeds", 3_000)


# --------------------------------------------------------------------------- 시작과 진행

def test_a_started_sync_shows_which_feed_is_running_how_far_it_got_and_its_result(launch, make_page):
    server = launch()
    page = make_page(token=server.admin)
    open_stopped(page, server.base, "#/settings/feeds")
    expect(panel(page)).to_contain_text("아직 동기화하지 않았습니다")
    server.feed("osv", "failed", days_ago=3, error="지난번에 받지 못한 이유")
    button(panel(page)).click()
    expect(button(panel(page))).to_be_disabled()
    expect(button(panel(page))).to_have_text("피드 동기화 중…")
    expect(panel(page)).to_contain_text("이 화면을 떠나도 계속됩니다")
    expect(panel(page)).to_contain_text("admin-a")
    server.advance(steps(cisa_kev={"state": "ok", "records": 1300}, nvd={"state": "running", "done": 120_000, "total": 250_000}), minutes=12, seconds=30)
    poll(page)
    expect(panel(page)).to_contain_text("12분 30초")
    expect(card(page, "CISA KEV")).to_contain_text("완료")
    expect(card(page, "NVD")).to_contain_text("받는 중")
    expect(card(page, "NVD")).to_contain_text("120,000 / 250,000건")
    progress = panel(page).get_by_role("progressbar", name="NVD 진행률")
    assert progress.evaluate("(bar) => bar.position") == pytest.approx(0.48)
    expect(card(page, TITLES["osv"])).to_contain_text("대기")
    expect(panel(page)).not_to_contain_text("지난번에 받지 못한 이유")
    server.feed("nvd", "ok", records=250_000)
    server.advance(JobResult("ok", steps(**{source: {"state": "ok"} for source in TITLES})), minutes=2, seconds=30)
    poll(page)
    expect(panel(page)).to_contain_text("마지막 동기화를 마쳤습니다")
    expect(panel(page)).to_contain_text("15분 0초")
    expect(card(page, "NVD")).to_contain_text("250,000")
    expect(panel(page).get_by_role("progressbar")).to_have_count(0)
    expect(button(panel(page))).to_be_enabled()
    asked = []
    page.on("request", lambda request: asked.append(request.url))
    page.clock.run_for(30_000)
    page.wait_for_timeout(100)
    assert asked == [] and server.sync.runs == 1, "끝난 뒤에는 되풀이해 묻지 않는다"
    assert page.problems == []


def test_the_time_keeps_running_while_a_step_waits_for_an_answer(launch, make_page):
    """답하지 않는 곳을 기다리는 동안에는 작업의 신호가 1분마다만 온다. 그 사이에 걸린 시간이 멈춰 있으면 동기화가 멈춘 것으로 읽힌다."""
    server = launch()
    page = make_page(token=server.admin)
    open_stopped(page, server.base, "#/settings/feeds")
    button(panel(page)).click()
    expect(panel(page)).to_contain_text("0초째")
    server.now += timedelta(seconds=40)
    poll(page)
    expect(panel(page)).to_contain_text("40초째")
    server.advance(JobResult("ok", steps()))


def test_a_run_started_by_the_schedule_is_followed_across_screens_and_by_readers(launch, make_page):
    server = launch(every=24)
    server.runner.start(server.sync, ACTOR)
    server.advance(steps(nvd={"state": "running", "done": 10, "total": 40}), seconds=45)
    for token in (server.admin, RD):
        page = make_page(token=token)
        open_stopped(page, server.base, "#/settings/feeds")
        expect(panel(page)).to_contain_text(ACTOR)
        expect(card(page, "NVD")).to_contain_text("10 / 40건")
        expect(button(panel(page))).to_be_disabled()
    page = make_page(token=server.admin)
    page.goto(f"{server.base}/#/settings/feeds")
    settle(page)
    page.evaluate("() => { location.hash = '#/hosts'; }")
    settle(page)
    server.advance(steps(nvd={"state": "running", "done": 30, "total": 40}), seconds=45)
    page.go_back()
    settle(page)
    expect(card(page, "NVD")).to_contain_text("30 / 40건")
    expect(panel(page)).to_contain_text("1분 30초")
    server.advance(steps(nvd={"state": "running", "done": 35, "total": 40}), minutes=60)
    expect(card(page, "NVD")).to_contain_text("35 / 40건")        # 돌아온 화면도 스스로 따라간다
    expect(panel(page)).to_contain_text("1시간 1분")
    server.advance(JobResult("ok", steps()))


def test_pressing_after_someone_else_started_joins_that_run(launch, make_page):
    server = launch()
    page = make_page(token=server.admin)
    open_stopped(page, server.base, "#/settings/feeds")
    server.runner.start(server.sync, "admin-b")
    button(panel(page)).click()
    expect(panel(page)).to_contain_text("admin-b")
    expect(button(panel(page))).to_be_disabled()
    expect(panel(page).get_by_role("alert").filter(has_text="동기화")).to_have_count(0)
    server.advance(JobResult("ok", steps()))
    poll(page)
    expect(panel(page)).to_contain_text("마지막 동기화를 마쳤습니다")
    assert server.sync.runs == 1


def test_a_feed_that_cannot_tell_its_size_is_shown_as_running(launch, make_page):
    server = launch()
    server.runner.start(server.sync, "admin-b")
    server.advance(steps(cisa_kev={"state": "running"}))
    page = make_page(token=server.admin)
    open_stopped(page, server.base, "#/settings/feeds")
    expect(card(page, "CISA KEV")).to_contain_text("받는 중")
    expect(card(page, "CISA KEV")).not_to_contain_text("0건")
    assert panel(page).get_by_role("progressbar", name="CISA KEV 진행률").evaluate("(bar) => bar.position") == -1
    server.advance(JobResult("ok", steps()))


# --------------------------------------------------------------------------- 결과와 다음 행동

def test_a_failed_feed_tells_why_and_what_to_do_next(launch, make_page):
    server = launch()
    hostile = '<img src=x onerror="document.title=1"> 와 통신하지 못했습니다. ' + "GHSA-0000-0000-0000," * 12
    server.feed("cisa_kev", "ok", data_version="2026.12.01", records=1300)
    server.feed("nvd", "failed", days_ago=None, error=hostile, data_version='{"end": null}')
    server.runner.start(server.sync, "admin-b")
    server.advance(JobResult("partial", steps(nvd={"state": "failed", "error": hostile}), "끝까지 마치지 못한 항목이 있습니다: NVD"))
    page = make_page(token=server.admin, width=390, height=844)
    open_stopped(page, server.base, "#/settings/feeds")
    expect(panel(page)).to_contain_text("끝까지 마치지 못한 항목이 있습니다: NVD")
    expect(panel(page)).to_contain_text("다시 동기화하면 받지 못한 것부터 이어집니다")
    expect(card(page, "NVD")).to_contain_text("실패")
    expect(card(page, "NVD")).to_contain_text(hostile[:60])
    expect(card(page, "NVD")).to_contain_text("마지막 성공 없음")
    expect(card(page, "NVD")).not_to_contain_text("end")                     # 이어받을 위치는 사람이 읽는 값이 아니다
    expect(card(page, "CISA KEV")).to_contain_text("2026.12.01")
    assert page.evaluate("() => document.documentElement.scrollWidth") <= 390
    expect(button(panel(page))).to_be_enabled()
    button(panel(page)).click()
    expect(button(panel(page))).to_be_disabled()
    server.advance(JobResult("ok", steps()))


def test_an_interrupted_sync_says_so_and_can_be_continued(launch, make_page):
    server = launch()
    server.repo.claim_job(server.sync.name, "killed", "admin-b", normalize_ts(server.now), "")
    page = make_page(token=server.admin)
    open_stopped(page, server.base, "#/settings/feeds")
    expect(button(panel(page))).to_be_disabled()
    server.now += timedelta(minutes=6)
    poll(page)
    expect(panel(page)).to_contain_text("도중에 끊겼습니다")
    expect(panel(page)).to_contain_text("다시 동기화하면 받지 못한 것부터 이어집니다")
    expect(panel(page)).to_contain_text("admin-b · 0초 걸림")     # 끊긴 뒤에 흐른 시간은 걸린 시간이 아니다
    expect(button(panel(page))).to_be_enabled()


def test_states_this_screen_does_not_know_are_never_shown_as_fine(launch, make_page):
    server = launch()
    row = {"source": "nvd", "state": "paused", "last_success_at": None, "last_attempt_at": None, "last_error": "", "data_version": "", "records": None}
    page = make_page(token=server.admin)
    page.route(FEEDS, lambda route: route.fulfill(json={
        "feeds": [row, {**row, "source": "osv", "state": "disabled"}, {**row, "source": "ghsa"}], "sync_every_hours": None,
        "job": {"name": "vulnerability_feeds", "state": "paused", "actor_name": "x", "started_at": normalize_ts(server.now), "finished_at": None,
                "heartbeat_at": normalize_ts(server.now), "last_success_at": None, "error": "", "failures": 0, "detail": {}}}))
    open_stopped(page, server.base, "#/settings/feeds")
    expect(panel(page)).to_contain_text("상태를 알 수 없습니다")
    expect(card(page, "NVD").locator(".badge")).to_have_text("알 수 없음")
    expect(card(page, "NVD").locator(".badge")).not_to_have_class("badge ok")
    expect(card(page, TITLES["osv"]).locator(".badge")).to_have_text("꺼짐")
    expect(card(page, "ghsa")).to_have_count(1)
    expect(panel(page)).not_to_contain_text("null")


# --------------------------------------------------------------------------- 연결과 거절

def test_a_lost_connection_keeps_the_progress_and_recovers_by_itself(launch, make_page):
    server = launch()
    server.runner.start(server.sync, "admin-b")
    server.advance(steps(nvd={"state": "running", "done": 10, "total": 40}))
    page = make_page(token=server.admin)
    open_stopped(page, server.base, "#/settings/feeds")
    page.route(FEEDS, lambda route: route.abort())
    poll(page)
    alert = panel(page).get_by_role("alert").filter(has_text="서버에 연결할 수 없습니다")
    expect(alert).to_be_visible()
    expect(card(page, "NVD")).to_contain_text("10 / 40건")
    page.unroute(FEEDS)
    poll(page)
    expect(alert).to_have_count(0)
    server.advance(JobResult("ok", steps()))
    poll(page)
    expect(button(panel(page))).to_be_enabled()


def test_feeds_that_could_not_be_loaded_are_asked_again(launch, make_page):
    server = launch()
    server.feed("cisa_kev", "ok", records=1300)
    page = make_page(token=server.admin)
    page.route(FEEDS, lambda route: route.fulfill(status=503, json={"detail": "DB 가 요청을 처리하지 못했습니다. 잠시 뒤 다시 시도하세요."}))
    open_stopped(page, server.base, "#/settings/feeds")
    expect(panel(page).get_by_role("alert").filter(has_text="DB 가 요청을 처리하지 못했습니다")).to_be_visible()
    expect(panel(page)).not_to_contain_text("아직 동기화하지 않았습니다")
    page.unroute(FEEDS)
    poll(page)
    expect(card(page, "CISA KEV")).to_contain_text("1,300")
    expect(panel(page).get_by_role("alert").filter(has_text="DB")).to_have_count(0)


@pytest.mark.parametrize("answer, told", [
    (lambda route: route.fulfill(status=503, json={"detail": "DB 가 요청을 처리하지 못했습니다. 잠시 뒤 다시 시도하세요."}), "잠시 뒤 다시 시도하세요"),
    (lambda route: route.abort(), "서버에 연결할 수 없습니다")])
def test_a_refused_start_says_why_and_can_be_pressed_again(launch, make_page, answer, told):
    server = launch()
    page = make_page(token=server.admin)
    open_stopped(page, server.base, "#/settings/feeds")
    page.route(SYNC, answer)
    button(panel(page)).click()
    expect(panel(page).get_by_role("alert").filter(has_text=told)).to_be_visible()
    expect(button(panel(page))).to_be_enabled()
    page.unroute(SYNC)
    button(panel(page)).click()
    expect(button(panel(page))).to_be_disabled()
    expect(panel(page).get_by_role("alert").filter(has_text=told)).to_have_count(0)
    server.advance(JobResult("ok", steps()))


# --------------------------------------------------------------------------- 취약점 목록

def test_the_vulnerability_list_follows_the_sync_and_refreshes_when_it_ends(launch, make_page):
    server = launch()
    server.feed("osv", "disabled", days_ago=None)
    page = make_page(token=server.admin)
    open_stopped(page, server.base, "#/cves")
    page.clock.run_for(100)
    expect(button(page)).to_be_enabled()
    expect(page.locator(".feed-details summary")).to_have_text("KEV·NVD·OSV·Windows 판정 상태")
    button(page).click()
    expect(button(page)).to_be_disabled()
    server.advance(steps(nvd={"state": "running", "done": 1_200, "total": 4_000}))
    poll(page)
    expect(page.get_by_text("NVD 1,200 / 4,000건")).to_be_visible()
    server.feed("nvd", "failed", error="NVD 가 요청을 거절했습니다(HTTP 403).")
    server.advance(JobResult("partial", steps(nvd={"state": "failed"}), "끝까지 마치지 못한 항목이 있습니다: NVD"))
    listed = []
    page.on("request", lambda request: listed.append(request.url) if "/v1/vulnerabilities?" in request.url else None)
    poll(page)
    expect(page.get_by_role("alert").filter(has_text="끝까지 마치지 못한 항목이 있습니다: NVD")).to_be_visible()
    page.clock.run_for(100)                                     # 끝난 것을 안 뒤에야 목록을 다시 읽도록 예약한다
    expect(button(page)).to_be_enabled()
    expect(page.locator(".feed-caution")).to_contain_text("NVD 실패 (마지막 성공 ")
    assert len(listed) == 1, listed


def test_a_run_that_ended_before_the_visit_is_not_announced_again(launch, make_page):
    server = launch()
    server.runner.start(server.sync, "admin-b")
    server.advance(JobResult("failed", steps(), "지난번 실행의 오류"))
    page = make_page(token=server.admin)
    listed = []
    page.on("request", lambda request: listed.append(request.url) if "/v1/vulnerabilities?" in request.url else None)
    open_stopped(page, server.base, "#/cves")
    page.clock.run_for(5_000)
    page.wait_for_timeout(100)
    expect(page.get_by_text("지난번 실행의 오류")).to_have_count(0)
    assert len(listed) == 1, listed


def test_a_run_started_before_the_first_answer_came_is_still_followed(launch, make_page):
    """목록을 열자마자 누르면, 누르기 전에 물은 것의 늦은 답이 방금 시작한 동기화를 지난번 것으로 덮었다. 마쳤다고 알리고 따라가기를 멈췄다."""
    server = launch()
    server.runner.start(server.sync, "admin-b")
    server.advance(JobResult("ok", steps()))
    page = make_page(token=server.admin)
    with held_answer(page, FEEDS) as arrive:
        open_route(page, server.base, "#/cves", expand_inventory=False)
    button(page).click()
    expect(button(page)).to_have_text("피드 동기화 중…")
    arrive()
    expect(button(page)).to_have_text("피드 동기화 중…")
    expect(page.get_by_text("마지막 동기화를 마쳤습니다.")).to_have_count(0)
    server.advance(JobResult("ok", steps()))
    expect(page.get_by_text("마지막 동기화를 마쳤습니다.")).to_be_visible()


def test_a_start_is_followed_even_when_an_answer_asked_meanwhile_came_first(launch, make_page):
    """시작하라고 보낸 것의 답을 기다리는 동안 물은 상태의 답이 먼저 오면, 시작한 답을 늦게 온 것으로 버리고 따라가지 않았다."""
    server = launch()
    server.runner.start(server.sync, "admin-b")
    server.advance(JobResult("ok", steps()))
    page = make_page(token=server.admin)
    waiting = []
    page.route(SYNC, waiting.append)
    page.route(FEEDS, lambda route: route.continue_() if waiting else route.abort())    # 상태를 알 때까지 되풀이해 묻는다
    open_stopped(page, server.base, "#/cves")
    button(page).click()
    wait_until(page, lambda: waiting)
    poll(page)
    waiting[0].continue_()
    expect(button(page)).to_have_text("피드 동기화 중…")
    server.advance(JobResult("ok", steps()))
    poll(page)
    expect(page.get_by_text("마지막 동기화를 마쳤습니다.")).to_be_visible()


def test_the_vulnerability_list_locks_the_button_while_another_run_is_going(launch, make_page):
    server = launch()
    server.runner.start(server.sync, "admin-b")
    server.advance(steps(osv={"state": "running", "done": 3, "total": 9}))
    page = make_page(token=server.admin)
    open_stopped(page, server.base, "#/cves")
    page.clock.run_for(100)
    expect(button(page)).to_be_disabled()
    expect(page.get_by_text("OSV 자동 매핑 3 / 9건")).to_be_visible()
    server.advance(JobResult("ok", steps()))


# --------------------------------------------------------------------------- 읽기

@pytest.mark.parametrize("scheme", ["light", "dark"])
@pytest.mark.parametrize("width", [390, 1360])
def test_the_progress_is_readable_named_and_fits(launch, make_page, width, scheme):
    server = launch()
    server.feed("cisa_kev", "ok", records=1300, data_version="2026.12.01")
    server.feed("osv", "failed", days_ago=30, error="api.osv.dev 의 응답이 너무 늦습니다. 잠시 뒤 다시 실행하세요.")
    server.runner.start(server.sync, "admin-b")
    server.advance(steps(cisa_kev={"state": "ok"}, nvd={"state": "running", "done": 120_000, "total": 250_000}), minutes=1)
    page = make_page(token=server.admin, width=width, height=900, scheme=scheme)
    open_stopped(page, server.base, "#/settings/feeds")
    expect(panel(page).get_by_role("progressbar")).to_have_count(1)
    assert_usable(page)
    server.advance(JobResult("failed", steps(), "끝까지 마치지 못한 항목이 있습니다: CISA KEV, NVD, OSV"))
    poll(page)
    expect(panel(page)).to_contain_text("마지막 동기화가 실패했습니다")
    assert_usable(page)
