"""자동 동기화 일정 양식: 저장, 지금 상태의 요약, 다른 관리자와 함께 고칠 때, 관리자가 아닌 사람."""
import re

import pytest

from tests.ui.browser import expect, open_and_stop_timers, open_route, poll_once
from tests.ui.checks import assert_usable
from tests.ui.site import RD, sign_in

PATH = "/v1/settings/vulnerability-sync"
START = {"enabled": True, "time": "03:00", "timezone": "Asia/Seoul", "retries": 3, "revision": "first", "next_run_at": "2026-12-26T18:00:00Z",
         "last_attempt_at": None, "last_success_at": None, "state": "idle", "retries_used": 0, "failed_sources": []}
CHANGED = {"status": 409, "json": {"detail": "저장하지 않았습니다.", "code": "setting_changed"}}


class Schedule:
    """서버가 저장한 일정의 대역. answers 에 넣은 답은 다음 저장에 한 번 쓰인다."""

    def __init__(self, page, **changed):
        self.saved, self.sent, self.answers = {**START, **changed}, [], []
        page.route(f"**{PATH}", self.answer)

    def answer(self, route):
        if route.request.method == "PUT":
            body = route.request.post_data_json
            self.sent.append(body)
            if self.answers:
                return route.fulfill(**self.answers.pop())
            if body["expected_revision"] != self.saved["revision"]:
                return route.fulfill(**CHANGED)
            self.saved.update({name: value for name, value in body.items() if name != "expected_revision"}, revision=self.saved["revision"] + "+")
        route.fulfill(json=self.saved)


@pytest.fixture(scope="module")
def manager(site) -> str:
    return sign_in(site.base, "schedule-manager", "admin")


def form(page):
    return page.get_by_role("form", name="자동 동기화 일정")


def save(page) -> None:
    form(page).get_by_role("button", name="일정 저장").click()


def test_a_new_time_is_saved_and_shown_in_the_zone_of_the_schedule(site, make_page, manager):
    page = make_page(manager, width=390, height=844, timezone_id="America/New_York")
    schedule = Schedule(page)
    open_route(page, site.base, "#/settings/feeds", expand_inventory=False)
    expect(form(page).get_by_role("button", name="일정 저장")).to_be_disabled()
    expect(form(page).locator(".schedule-summary")).to_contain_text("2026. 12. 27. 03:00")         # 브라우저가 아니라 일정의 시간대로 적는다
    form(page).get_by_label("실행 시각").fill("05:45")
    form(page).get_by_label("시간대").fill(" UTC ")
    form(page).get_by_label("실패 시 재시도").select_option("10분 간격 · 1회")
    save(page)
    expect(form(page).get_by_role("status")).to_have_text("일정을 저장했습니다.")
    assert schedule.sent == [{"enabled": True, "time": "05:45", "timezone": "UTC", "retries": 1, "expected_revision": "first"}]
    expect(form(page).locator(".schedule-summary")).to_contain_text("UTC 기준")
    expect(form(page).get_by_role("button", name="일정 저장")).to_be_disabled()
    assert_usable(page)
    assert page.problems == []


@pytest.mark.parametrize("changed, told", [
    ({}, "첫 실행 대기"), ({"enabled": False, "next_run_at": None}, r"꺼짐.*다음 실행\s*—"), ({"state": "running"}, "실행 중.*완료 후 갱신"),
    ({"state": "retry_wait", "retries_used": 1, "failed_sources": ["nvd", "osv"]}, r"재시도 대기\s*2 / 3회\s*NVD, OSV.*다음 재시도"),
    ({"state": "failed", "failed_sources": ["cisa_kev"]}, r"실패\s*CISA KEV.*다음 실행"), ({"state": "ok", "last_success_at": "2026-12-25T18:00:07Z"}, r"완료.*마지막 자동 성공\s*2026\. 12\. 26\. 03:00"),
    ({"state": "queued"}, "알 수 없음"),
], ids=["idle", "off", "running", "retrying", "failed", "ok", "unknown"])
def test_the_summary_tells_what_the_schedule_is_doing(site, make_page, manager, changed, told):
    """모르는 상태가 와도 화면이 깨지지 않는다. 서버가 화면보다 먼저 올라갈 수 있다."""
    page = make_page(manager)
    Schedule(page, **changed)
    open_route(page, site.base, "#/settings/feeds", expand_inventory=False)
    expect(form(page).locator(".schedule-summary")).to_have_text(re.compile(told, re.DOTALL))
    assert page.problems == []


def test_a_refresh_while_editing_keeps_the_edit_and_does_not_overwrite_another_administrator(site, make_page, manager):
    page = make_page(manager)
    schedule = Schedule(page)
    open_and_stop_timers(page, site.base, "#/settings/feeds")
    form(page).get_by_label("실행 시각").fill("05:00")
    schedule.saved.update(time="09:00", retries=5, revision="other", state="ok", last_success_at="2026-12-26T18:00:05Z")
    poll_once(page, PATH, 60_000)
    expect(form(page).locator(".schedule-summary")).to_contain_text("완료")
    expect(form(page).get_by_label("실행 시각")).to_have_value("05:00")
    save(page)
    expect(form(page).get_by_role("alert")).to_contain_text("그사이 다른 관리자가 바꾼 일정에 여기서 고친 것을 합쳤습니다")
    assert (schedule.sent[0]["expected_revision"], schedule.saved["time"]) == ("first", "09:00")
    expect(form(page).get_by_label("실패 시 재시도")).to_have_value("5")
    save(page)
    expect(form(page).get_by_role("status")).to_have_text("일정을 저장했습니다.")
    assert (schedule.saved["time"], schedule.saved["retries"]) == ("05:00", 5)


def test_a_save_whose_answer_was_lost_is_recognized(site, make_page, manager):
    page = make_page(manager)
    schedule = Schedule(page)
    open_route(page, site.base, "#/settings/feeds", expand_inventory=False)
    form(page).get_by_label("실행 시각").fill("07:15")
    schedule.saved.update(time="07:15", revision="saved")
    save(page)
    expect(form(page).get_by_role("status")).to_have_text("이미 저장돼 있습니다.")
    expect(form(page).get_by_role("button", name="일정 저장")).to_be_disabled()


def test_a_zone_the_server_does_not_know_is_explained(site, make_page, manager):
    page = make_page(manager)
    schedule = Schedule(page)
    open_route(page, site.base, "#/settings/feeds", expand_inventory=False)
    form(page).get_by_label("시간대").fill("Mars/Base")
    schedule.answers.append({"status": 422, "json": {"detail": [{"type": "value_error", "loc": ["body", "timezone"], "msg": "Value error, IANA 시간대를 확인하세요."}]}})
    save(page)
    expect(form(page).get_by_role("alert")).to_have_text("실행 시각과 시간대를 확인하세요. 예시 시간대는 Asia/Seoul입니다.")
    expect(form(page).get_by_label("시간대")).to_have_value("Mars/Base")


def test_a_reader_sees_the_schedule_but_cannot_change_it(site, make_page):
    page = make_page(RD)
    Schedule(page)
    open_route(page, site.base, "#/settings/feeds", expand_inventory=False)
    expect(form(page).get_by_role("button")).to_have_count(0)
    for control in ("매일 자동 동기화", "실행 시각", "시간대", "실패 시 재시도"):
        expect(form(page).get_by_label(control)).to_be_disabled()


@pytest.mark.parametrize("broken, told, shown", [
    (PATH, "동기화 일정을 불러오지 못했습니다.", "피드 동기화"), ("/v1/vulnerability-feeds", "피드 상태를 불러오지 못했습니다.", "매일 자동 동기화")], ids=["schedule", "feeds"])
def test_one_unreadable_half_does_not_hide_the_other(site, make_page, manager, broken, told, shown):
    page = make_page(manager)
    Schedule(page)
    page.route(f"**{broken}", lambda route: route.fulfill(status=500, json={"detail": "잠시 후 다시 시도하세요."}))
    open_route(page, site.base, "#/settings/feeds", expand_inventory=False)
    region = page.get_by_role("region", name="취약점 피드")
    expect(region.get_by_role("alert").filter(has_text=told)).to_be_visible()
    expect(region).to_contain_text(shown)
