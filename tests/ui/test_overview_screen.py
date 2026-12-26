"""개요: 손볼 것이 급한 순서로 보이고 그 목록으로 이어지는가, 문제가 없으면 조용한가, 판정하지 못한 것이 안전해 보이지 않는가."""
from __future__ import annotations

import re
from dataclasses import replace
from datetime import timedelta
from urllib.parse import parse_qs

import pytest
from fastapi.testclient import TestClient

from tests.ui.browser import expect, open_route, settle, spilled_cells  # 먼저 가져와야 playwright 가 없는 환경에서 모듈이 건너뛰어진다
from swinventory.common.models import PackageRecord
from swinventory.server.app import ApiSettings, create_app
from swinventory.server.impact import Assessment, Finding
from swinventory.server.jobs import Job, JobResult, JobRunner
from swinventory.server.scheduler import Schedule
from swinventory.server.timeutil import normalize_ts
from tests.server.access import STATIC, bearer
from tests.server.approvals import ApprovalSite, product
from tests.server.conftest import dpkg, iface, make_snapshot, port
from tests.ui.approval_site import catch_up, past_office, unclassified
from tests.ui.checks import assert_usable
from tests.ui.fleet import ROCKY
from tests.ui.site import ING, call, serving

ADMIN, READER = STATIC["admin"], STATIC["read"]
REFUSED = "#/overview/refused"
HTML, LONG = "<img src=x onerror=alert(1)>", "긴이름" * 33
FQDN = "db01.internal-services.seoul.corp.example"
TWO_HOURS = timedelta(hours=2)
FEEDS = ("cisa_kev", "nvd", "osv", "nvd_cpe")


class Finished(Job):
    """결과를 정해 둔 작업"""

    title = "시험 작업"

    def __init__(self, name: str, state: str, error: str = ""):
        self.name, self.result = name, JobResult(state, {}, error)

    def run(self, progress):
        return self.result


def ran(site: ApprovalSite, name: str, state: str, error: str = "") -> None:
    JobRunner(site.repo, site.clock).run(Finished(name, state, error), "예약 실행")


def received(site: ApprovalSite, source: str, state: str = "ok", *, error: str = "", days_ago: float | None = 0) -> None:
    """취약점 자료를 받은 결과. days_ago 는 마지막으로 다 받은 때이고, None 이면 받은 적이 없다."""
    success = None if days_ago is None else normalize_ts(site.clock.now - timedelta(days=days_ago))
    site.repo.record_vulnerability_feed(source, state, normalize_ts(site.clock.now), success, error)


def report(site: ApprovalSite, host_id: str, hostname: str | None = None, *, token: str = ING, address: str = "192.0.2.1", os=None,
           clock_off: timedelta = timedelta(0), **snapshot) -> int:
    """address 에서 보낸 수집 하나. 서버가 준 상태 코드를 돌려준다."""
    site.clock.advance(seconds=1)  # 같은 시각의 스냅샷은 중복으로 버려진다
    theirs = site.clock.now + clock_off
    body = make_snapshot(host_id=host_id, hostname=hostname or host_id, at=theirs, **snapshot)
    agent = TestClient(site.client.app, client=(address, 40000))
    return agent.post("/v1/ingest", headers={**bearer(token), "X-Swinventory-Sent-At": theirs.isoformat()},
                      json=(replace(body, os=os) if os else body).to_dict()).status_code


def issue(client, host_id: str | None, name: str = "", **values) -> str:
    response = client.post("/v1/tokens", headers=bearer(ADMIN), json={"name": name or f"{host_id} 토큰", "role": "ingest", "host_id": host_id, **values})
    assert response.status_code == 201, response.text
    return response.json()["access_token"]


@pytest.fixture(scope="module")
def trouble(tmp_path_factory):
    """손볼 것이 종류마다 있는 서버. app2 는 사흘 전에 한 번 보고하고 멈췄다."""
    site = past_office(tmp_path_factory.mktemp("trouble"), days_ago=3)
    site.restart(max_body_bytes=64 * 1024)
    site.approved("kim", "app1", product("CorpDesk"), days=13)
    expired = issue(site.client, "rocky-old", expires_hours=24)
    ran(site, "prune", "ok")
    catch_up(site)
    issue(site.client, "web-1", expires_hours=48)
    before = create_app(site.repo, ApiSettings(admin_tokens=(ADMIN,)), clock=site.clock, env={"SWINV_JWT_SECRET": "before" * 8})
    issue(TestClient(before), "db-1")

    evil = PackageRecord("npm", "evil-lib", "1.0.0", "")
    assert report(site, "app1", "app1.example", packages=[dpkg("CorpDesk", "1.0"), dpkg("CorpNotes", "2.0"), unclassified("Tool"), evil],
                  sources=("dpkg", "win_registry", "npm")) == 200
    assert report(site, "rocky-old", os=ROCKY, kernel="5.14.0-362.8.1.el9_3.x86_64", reboot=True, errors={"software.rpm": "잠김"}) == 200
    for hostname in (FQDN, "web03", FQDN):
        assert report(site, "db-1", hostname, interfaces=[iface()], ports=[port("tcp", 3306)]) == 200
    assert report(site, "web-1", interfaces=[iface(mac="02:42:ac:11:00:03")], reboot=None, clock_off=TWO_HOURS) == 200
    assert site.client.put("/v1/settings/kernel-policy", headers=bearer(ADMIN), json={"rules": [{"os": "rhel", "min_kernel": "5.14.0-427"}]}).status_code == 200
    assert site.post("admin", "/v1/assets", {"asset_no": "IT-0009", "kind": "physical"}).status_code == 201

    at = normalize_ts(site.clock.now)
    site.repo.fill_vulnerabilities([{"cve_id": "MAL-2026-1", "description": "", "references": [], "malicious": True}])
    site.repo.replace_assessments("osv", [Assessment([("npm", "npm", "evil-lib", "1.0.0", "")], {"MAL-2026-1": Finding("confirmed", ("MAL-2026-1",))}, "no_observed_match")], at)
    ran(site, "prune", "failed", "DB 가 응답하지 않습니다.")
    ran(site, "vulnerability_feeds", "failed", "끝까지 마치지 못한 항목이 있습니다: CISA KEV, NVD, OSV")
    received(site, "nvd", "failed", error="NVD 의 응답이 오류입니다.", days_ago=9)

    assert report(site, "rocky-old", token=expired, address="192.0.2.21") == 401
    assert report(site, "copy-1", token=issue(site.client, "app1", HTML), address="192.0.2.22") == 403
    assert [report(site, "lost-1", token="no-such-token", address="192.0.2.23") for _ in range(3)] == [401] * 3
    assert report(site, "big-1", token=issue(site.client, "big-1", LONG), address="192.0.2.24", hostname="x" * 70_000) == 413
    with serving(site.client.app) as site.base:
        yield site


@pytest.fixture
def healthy(tmp_path):
    """서버 한 대가 잘 보고하고, 취약점 자료를 다 받았고, 손볼 것이 없다."""
    site = past_office(tmp_path, days_ago=0)
    for host_id in ("app1", "app2"):
        assert site.client.delete(f"/v1/hosts/{host_id}", headers=bearer(ADMIN), params={"close_requests": True}).status_code == 200
    assert report(site, "web-1") == 200
    assert site.post("admin", "/v1/assets", {"asset_no": "IT-0001", "kind": "virtual", "host_id": "web-1"}).status_code == 201
    site.repo.replace_assessments("osv", [Assessment([("Ubuntu:22.04:LTS", "dpkg", "bash", "5.1", "")], {}, "no_observed_match")], normalize_ts(site.clock.now))
    for source in FEEDS:
        received(site, source)
    ran(site, "prune", "ok")
    with serving(site.client.app) as site.base:
        yield site


def to_do(page):
    return page.get_by_role("region", name="우선 확인", exact=True).locator("tbody tr")


def row(page, label: str):
    return to_do(page).filter(has=page.get_by_role("cell", name=label, exact=True))


def listed(page) -> list[tuple[str, str, str | None]]:
    """줄마다 (항목, 건수나 상태, 여는 주소)"""
    found = []
    for line in to_do(page).all():
        label, _, mark = line.get_by_role("cell").all()
        links = {link.get_attribute("href") for link in line.get_by_role("link").all()}
        assert len(links) <= 1, f"{label.inner_text()}: 한 줄의 링크가 서로 다른 곳을 연다 {links}"
        found.append((label.inner_text(), mark.inner_text(), next(iter(links), None)))
    return found


# --------------------------------------------------------------------------- 우선 확인

def test_everything_to_fix_is_listed_most_urgent_first(trouble, make_page):
    page = make_page(ADMIN)
    open_route(page, trouble.base, "#/overview")
    assert listed(page) == [
        ("IP 충돌", "1개", "#/network?conflicts=1"),
        ("수집 끊김", "1대", "#/hosts?status=stale"),
        ("수집 거절", "4건", REFUSED),
        ("식별자 중복 의심", "1대", "#/hosts?has=identity_conflict"),
        ("보존 기간 정리", "실패", None),
        ("취약점 자료 동기화", "실패", "#/settings/feeds"),
        ("키가 바뀌어 무효가 된 토큰", "1개", "#/tokens?alert=key_changed"),
        ("악성 패키지", "1건", "#/cves"),
        ("수집 오류", "1대", "#/hosts?status=error"),
        ("주의 포트", "1대", "#/network/ports?notable=1"),
        ("커널 하한선 미달", "1대", "#/kernels?compliant=false"),
        ("재부팅 필요", "1대", "#/kernels?reboot=1"),
        ("시계 어긋남", "1대", "#/hosts?has=clock_skew_seconds"),
        ("곧 만료되는 토큰", "1개", "#/tokens?alert=expiring"),
        ("만료된 토큰", "1개", "#/tokens?alert=expired"),
        ("승인 없는 소프트웨어", "2개", "#/business-apps/unapproved?category=business_app"),
        ("곧 끝나는 승인", "1건", "#/business-apps/expiring"),
        ("자산 미등록", "5대", "#/assets?status=unregistered"),
        ("자산 미수집", "1대", "#/assets?status=uncollected"),
        ("커널 하한선을 판정하지 못함", "4대", "#/kernels?compliant=unknown"),
        ("재부팅 여부를 확인하지 못함", "1대", "#/kernels?reboot=unknown"),
        ("분류하지 않은 소프트웨어", "1개", "#/business-apps/unapproved?category=needs_review"),
    ]
    assert page.problems == []


def test_the_list_can_be_sorted_by_how_many_there_are(trouble, make_page):
    """수가 없는 줄(실패한 작업)은 어느 쪽으로 정렬해도 뒤에 온다."""
    page = make_page(ADMIN)
    open_route(page, trouble.base, "#/overview")
    header = page.get_by_role("region", name="우선 확인", exact=True).get_by_role("columnheader", name="건수")
    counts = lambda: [int(mark[:-1]) if mark[:-1].isdigit() else None for _, mark, _ in listed(page)]  # noqa: E731
    for order, down in (("descending", True), ("ascending", False)):
        header.get_by_role("button").click()
        expect(header).to_have_attribute("aria-sort", order)
        found = counts()
        numbers = [count for count in found if count is not None]
        assert numbers == sorted(numbers, reverse=down) and found[len(numbers):] == [None, None]
    assert page.problems == []


def test_every_number_opens_a_list_of_the_same_size(trouble, make_page):
    """거르는 조건의 이름은 여는 화면이 정한다. 그쪽에서 바꾸면 여기서는 거르지 않은 목록이 열린다."""
    page = make_page(ADMIN)
    open_route(page, trouble.base, "#/overview")
    numbered = {label: (int(mark[:-1]), href) for label, mark, href in listed(page) if mark[:-1].isdigit()}
    assert len(numbered) == 20
    opened = {}
    for label, (_, href) in numbered.items():
        open_route(page, trouble.base, href)
        opened[label] = page.locator("#app tbody tr").count()
    assert opened == {label: count for label, (count, _) in numbered.items()} | {"IP 충돌": 2}  # 충돌한 IP 하나를 쓰는 서버마다 한 줄이다


def test_the_malicious_package_is_the_first_vulnerability_it_opens(trouble, make_page):
    page = make_page(ADMIN)
    open_route(page, trouble.base, "#/overview")
    row(page, "악성 패키지").get_by_role("link").first.click()
    settle(page)
    expect(page.locator("#app tbody tr").first).to_contain_text("MAL-2026-1")


def test_a_reader_gets_the_numbers_and_is_told_whom_to_ask(trouble, make_page):
    """토큰과 거절한 수집은 관리자만 열 수 있다. 눌러 본 뒤에야 알게 하지 않는다."""
    page = make_page(READER)
    open_route(page, trouble.base, "#/overview")
    shown = {label: (mark, href) for label, mark, href in listed(page)}
    for label, mark in (("수집 거절", "4건"), ("키가 바뀌어 무효가 된 토큰", "1개"), ("곧 만료되는 토큰", "1개"), ("만료된 토큰", "1개")):
        assert shown[label] == (mark, None)
        expect(row(page, label)).to_contain_text("관리자에게 알려 주세요")
    assert {label for label, (_, href) in shown.items() if href is None} == {
        "수집 거절", "키가 바뀌어 무효가 된 토큰", "곧 만료되는 토큰", "만료된 토큰", "보존 기간 정리"}
    weights = to_do(page).evaluate_all("rows => rows.map(row => getComputedStyle(row.cells[0].firstElementChild).fontWeight)")
    assert set(weights) == {"600"}, "열 수 없는 줄이 덜 중요해 보인다"
    assert page.problems == []


def test_nothing_to_fix_is_said_in_one_line(healthy, make_page):
    page = make_page(ADMIN)
    open_route(page, healthy.base, "#/overview")
    expect(to_do(page)).to_have_count(0)
    expect(page.get_by_role("region", name="우선 확인", exact=True)).to_contain_text("현재 조치가 필요한 항목이 없습니다.")
    expect(page.locator("#app .notice")).to_have_count(0)
    assert page.problems == []


def test_large_numbers_are_grouped_by_thousands(trouble, make_page):
    def times_1000(value):
        if isinstance(value, dict):
            return {key: times_1000(each) for key, each in value.items()}
        if isinstance(value, list):
            return [times_1000(each) for each in value]
        return value * 1000 if type(value) is int else value

    page = make_page(ADMIN)
    page.route("**/v1/overview", lambda route: route.fulfill(json=times_1000(route.fetch().json())))
    open_route(page, trouble.base, "#/overview")
    text = page.locator("#app").inner_text()
    assert "5,000대" in text and re.findall(r"\d{4,}(?:대|개|건)", text) == []
    assert page.locator(".stat-strip .value").all_inner_texts() == ["5,000", "1,000", "0", "0"]
    assert page.locator(".kernel-column-count").all_inner_texts() == ["4,000", "1,000"]


def test_an_unexpected_server_error_shows_the_number_to_report(healthy, make_page, monkeypatch):
    def broken():
        raise RuntimeError("안쪽 문구")

    monkeypatch.setattr(healthy.repo, "vulnerability_overview", broken)
    page = make_page(READER)
    with page.expect_response("**/v1/overview") as failed:
        page.goto(f"{healthy.base}/#/overview")
    assert failed.value.status == 500
    expect(page.get_by_role("alert")).to_contain_text(failed.value.json()["error_id"])
    expect(page.locator("#app")).not_to_contain_text("안쪽 문구")
    monkeypatch.undo()
    page.get_by_role("button", name="다시 시도", exact=True).click()
    expect(page.get_by_role("region", name="우선 확인", exact=True)).to_be_visible()


# --------------------------------------------------------------------------- 서버의 작업과 취약점 자료

@pytest.mark.parametrize("state, mark, reason", [
    ("failed", "실패", "DB 가 응답하지 않습니다."), ("interrupted", "도중에 끊김", "예약한 작업이면 저절로 다시 합니다"), ("overdue", "밀림", "관리 서버의 로그를 확인하세요")])
@pytest.mark.parametrize("name, label, href", [("prune", "보존 기간 정리", None), ("vulnerability_feeds", "취약점 자료 동기화", "#/settings/feeds")])
def test_a_job_that_stopped_working_says_why_and_when_it_last_worked(healthy, make_page, name, label, href, state, mark, reason):
    ran(healthy, name, "ok")
    worked = healthy.clock.now
    healthy.clock.advance(hours=3)
    now = normalize_ts(healthy.clock.now)
    if state == "failed":
        ran(healthy, name, "failed", "DB 가 응답하지 않습니다.")
    elif state == "interrupted":
        assert healthy.repo.claim_job(name, "x", "예약 실행", normalize_ts(healthy.clock.now - timedelta(hours=1)), now)
    schedules = [Schedule(Finished(name, "ok"), timedelta(hours=1))] if state == "overdue" else []
    # 이 서버의 예약 실행은 켜지 않는다. 켜면 밀린 작업을 바로 돌린다
    app = create_app(healthy.repo, ApiSettings(admin_tokens=(ADMIN,)), clock=healthy.clock, env={"SWINV_JWT_SECRET": "k" * 40}, schedules=schedules)
    overview = TestClient(app).get("/v1/overview", headers=bearer(ADMIN)).json()
    assert {job["name"]: job["problem"] for job in overview["jobs"]} == {"prune": None, name: state}
    page = make_page(ADMIN, timezone_id="Asia/Seoul")
    page.route("**/v1/overview", lambda route: route.fulfill(json=overview))
    open_route(page, healthy.base, "#/overview")
    assert listed(page) == [(label, mark, href)]
    why, last = row(page, label).get_by_role("cell").nth(1).inner_text().split("\n")
    assert reason in why
    assert last == f"마지막 성공 {(worked + timedelta(hours=9)).strftime('%Y-%m-%d %H:%M')}"


def test_a_job_that_never_worked_says_so(healthy, make_page):
    ran(healthy, "vulnerability_feeds", "failed", "DB 가 응답하지 않습니다.")
    page = make_page(ADMIN)
    open_route(page, healthy.base, "#/overview")
    expect(row(page, "취약점 자료 동기화")).to_contain_text("성공한 적이 없습니다")


def test_vulnerability_data_that_stopped_arriving_is_named(healthy, make_page):
    received(healthy, "nvd", "failed", error="NVD 의 응답이 오류입니다.", days_ago=1)
    received(healthy, "osv", "partial", days_ago=9)
    received(healthy, "nvd_cpe", "disabled", days_ago=30)
    page = make_page(READER)
    open_route(page, healthy.base, "#/overview")
    assert listed(page) == [("취약점 자료 NVD", "실패", "#/settings/feeds"), ("취약점 자료 OSV 자동 매핑", "오래됨", "#/settings/feeds")]
    expect(row(page, "취약점 자료 NVD")).to_contain_text("NVD 의 응답이 오류입니다.")
    expect(row(page, "취약점 자료 OSV 자동 매핑")).to_contain_text("알려진 취약점이 판정에 빠져 있을 수 있습니다")


def test_a_failed_cleanup_does_not_hide_missing_vulnerability_data(healthy, make_page):
    ran(healthy, "prune", "failed", "DB 가 응답하지 않습니다.")
    received(healthy, "nvd", "failed", error="NVD 의 응답이 오류입니다.", days_ago=1)
    page = make_page(READER)
    open_route(page, healthy.base, "#/overview")
    assert [label for label, _, _ in listed(page)] == ["보존 기간 정리", "취약점 자료 NVD"]


def test_vulnerability_data_that_never_arrived_is_named(healthy, make_page):
    healthy.repo.record_vulnerability_feed("brand_new", "partial", normalize_ts(healthy.clock.now))
    page = make_page(READER)
    open_route(page, healthy.base, "#/overview")
    assert listed(page) == [("취약점 자료 brand_new", "오래됨", "#/settings/feeds")]
    expect(row(page, "취약점 자료 brand_new")).to_contain_text("성공한 적이 없습니다")


def test_a_problem_this_screen_does_not_know_is_still_shown(healthy, make_page):
    ran(healthy, "prune", "failed")
    page = make_page(ADMIN)

    def newer(route):
        answer = route.fetch().json()
        answer["jobs"][0].update(name="compact", problem="paused")
        route.fulfill(json=answer)

    page.route("**/v1/overview", newer)
    open_route(page, healthy.base, "#/overview")
    assert listed(page) == [("compact", "알 수 없음(paused)", None)]


# --------------------------------------------------------------------------- 거절한 수집

def refused(page, address: str):
    return page.locator("#app tbody tr").filter(has=page.get_by_role("cell", name=address, exact=True))


def test_the_refused_list_says_who_was_refused_why_and_what_to_do(trouble, make_page):
    page = make_page(ADMIN)
    open_route(page, trouble.base, REFUSED)
    assert page.title() == "거절한 수집 · 개요 · swinventory"
    known = refused(page, "192.0.2.21")
    expect(known.get_by_role("link", name="rocky-old", exact=True)).to_have_attribute("href", "#/hosts/rocky-old?return=%23%2Foverview%2Frefused")
    expect(known).to_contain_text("만료된 토큰")
    opened = known.get_by_role("link", name="rocky-old 토큰", exact=True).get_attribute("href")
    assert opened.startswith("#/tokens?") and parse_qs(opened.partition("?")[2]) == {"q": ["rocky-old 토큰"]}
    copied, unknown, big = (refused(page, f"192.0.2.{number}") for number in (22, 23, 24))
    expect(copied).to_contain_text("다른 서버(app1)의 토큰")
    expect(copied).to_contain_text(HTML)
    expect(unknown).to_contain_text("이 서버가 모르는 토큰")
    expect(unknown.get_by_role("cell", name="3", exact=True)).to_be_visible()
    for line in (known, copied, unknown):
        expect(line.get_by_role("link", name="서버 등록", exact=True)).to_have_attribute("href", "#/enroll")
    for line in (copied, unknown):
        expect(line).to_contain_text("알 수 없음")
    expect(big).to_contain_text("SWINV_MAX_BODY_BYTES")
    expect(big).to_contain_text("big-1")
    expect(big.get_by_role("link", name="big-1", exact=True)).to_have_count(0)  # 받은 적이 없는 서버에는 열 화면이 없다
    expect(page.locator("#app")).not_to_contain_text("마지막에 거절한")  # 모두 보일 때는 잘렸다고 하지 않는다
    assert page.locator("#app img").count() == 0
    assert page.problems == []


@pytest.mark.parametrize("name", ["rocky-old 토큰", HTML, LONG], ids=["plain", "html", "long"])
def test_the_refused_token_opens_in_the_token_list(trouble, make_page, name):
    page = make_page(ADMIN)
    open_route(page, trouble.base, REFUSED)
    page.get_by_role("link", name=name, exact=True).click()
    settle(page)
    expect(page.get_by_role("heading", name="API 토큰", exact=True)).to_be_visible()
    expect(page.locator("#app tbody tr")).to_have_count(1)
    expect(page.locator("#app tbody tr")).to_contain_text(name)


def test_a_very_long_token_name_does_not_push_the_advice_off_the_screen(trouble, make_page):
    page = make_page(ADMIN, width=1360)
    open_route(page, trouble.base, REFUSED)
    big = refused(page, "192.0.2.24")
    expect(big).to_contain_text(LONG)
    expect(big.get_by_text("SWINV_MAX_BODY_BYTES")).to_be_in_viewport(ratio=1)


@pytest.mark.parametrize("status, token, advice", [
    (400, "", "프록시"), (408, "", "프록시"), (422, "db 토큰", "새 버전"), (429, "db 토큰", "수집 간격"), (429, "", "틀린 토큰을 보내는 서버"), (418, "", "관리 서버의 로그")])
def test_every_kind_of_refusal_has_a_next_step(trouble, make_page, status, token, advice):
    refusal = {"host_id": None, "hostname": None, "token_id": None, "token_name": token or None, "address": "192.0.2.9", "status": status, "reason": "거절한 이유",
               "count": 1200, "first_at": "2026-11-05T00:00:00.000000Z", "last_at": "2026-11-06T00:00:00.000000Z"}
    page = make_page(ADMIN)
    page.route("**/v1/ingest/refused", lambda route: route.fulfill(json={"total": 1, "items": [refusal]}))
    open_route(page, trouble.base, REFUSED)
    expect(refused(page, "192.0.2.9")).to_contain_text(advice)
    expect(refused(page, "192.0.2.9")).to_contain_text("1,200")
    expect(refused(page, "192.0.2.9")).to_contain_text(token)
    expect(refused(page, "192.0.2.9").get_by_role("link")).to_have_count(0)  # 설정에 적은 토큰은 토큰 화면에 없다


def test_only_the_latest_refusals_are_listed_and_it_says_so(trouble, make_page):
    page = make_page(ADMIN)

    def many(route):
        answer = route.fetch().json()
        route.fulfill(json={**answer, "total": 1234})

    page.route("**/v1/ingest/refused", many)
    open_route(page, trouble.base, REFUSED)
    expect(page.locator("#app .grid-toolbar-count")).to_have_text("1,234건")
    expect(page.locator("#app")).to_contain_text("마지막에 거절한 4건만 보여 줍니다")


def test_nothing_refused_is_said_plainly(healthy, make_page):
    page = make_page(ADMIN)
    open_route(page, healthy.base, REFUSED)
    expect(page.locator("#app")).to_contain_text("최근에 거절한 수집이 없습니다")


def test_a_reader_who_opens_the_refused_list_is_told_who_can(trouble, make_page):
    page = make_page(READER)
    open_route(page, trouble.base, REFUSED)
    expect(page.get_by_role("heading", name="거절한 수집", exact=True)).to_be_visible()
    expect(page.locator("#app")).to_contain_text("관리자 권한으로 로그인해야 합니다")
    assert page.problems == []


@pytest.mark.parametrize("answer", [
    lambda route: route.abort(), lambda route: route.fulfill(status=503, json={"detail": "DB 가 요청을 처리하지 못했습니다. 잠시 뒤 다시 시도하세요."})],
    ids=["disconnected", "busy"])
def test_the_refused_list_can_be_asked_for_again(trouble, make_page, answer):
    page = make_page(ADMIN)
    page.route("**/v1/ingest/refused", answer)
    page.goto(f"{trouble.base}/{REFUSED}")
    expect(page.get_by_role("alert")).to_contain_text("다시 시도")
    page.unroute("**/v1/ingest/refused")
    page.get_by_role("button", name="다시 시도", exact=True).click()
    expect(refused(page, "192.0.2.21")).to_be_visible()


# --------------------------------------------------------------------------- 취약점: 판정하지 못한 것

def vulnerabilities(page):
    return page.get_by_role("region", name="설치 제품 취약점", exact=True)


def test_servers_that_could_not_be_assessed_are_not_counted_as_safe(site, make_page):
    summary = call(site.base, "/v1/overview")["vulnerability_summary"]
    assert summary["confirmed_cve_count"] == 0 and summary["unassessed_host_count"] > 20 and len(summary["unassessed_systems"]) > 1
    page = make_page()
    open_route(page, site.base, "#/overview")
    gaps = vulnerabilities(page).locator(".notice")
    expect(gaps).to_contain_text(f"평가하지 못한 서버 {summary['unassessed_host_count']}대")
    for system in summary["unassessed_systems"]:
        expect(gaps).to_contain_text(f"{system['os_name']} {system['host_count']}대")
    expect(gaps.get_by_role("link", name="취약점 자료 상태", exact=True)).to_have_attribute("href", "#/settings/feeds")
    expect(vulnerabilities(page)).to_contain_text(f"소프트웨어 {summary['unassessed_software_count']}개")


def test_data_that_is_missing_or_old_is_named_next_to_the_numbers(healthy, make_page):
    """취약점 자료가 멈추면 수가 줄어 안전해진 것처럼 보인다. 운영자가 끈 피드는 알리지 않는다."""
    page = make_page(READER)
    open_route(page, healthy.base, "#/overview")
    caution = vulnerabilities(page).locator(".feed-caution")
    expect(caution).to_have_count(0)
    received(healthy, "nvd", "failed", error="NVD 의 응답이 오류입니다.", days_ago=1)
    received(healthy, "osv", "partial")
    received(healthy, "cisa_kev", days_ago=9)
    received(healthy, "nvd_cpe", "disabled", days_ago=30)
    open_route(page, healthy.base, "#/overview")
    expect(caution).to_have_attribute("role", "status")
    expect(caution).to_have_text(re.compile(
        r"^판정 자료 확인 필요 CISA KEV 오래됨 \(마지막 성공 [^)]+\) · NVD 실패 \(마지막 성공 [^)]+\) · OSV[^·]* 일부 완료 \(마지막 성공 [^)]+\)$"))
    assert_usable(page)


def test_before_the_first_sync_the_numbers_say_what_they_are(site, make_page):
    assert call(site.base, "/v1/overview")["feeds"] == []
    page = make_page()
    open_route(page, site.base, "#/overview")
    expect(vulnerabilities(page).locator(".feed-caution")).to_have_text(
        "판정 자료 확인 필요 피드 동기화 전입니다. 표시된 건수는 저장된 판정만 반영합니다.")


def test_a_source_that_was_never_received_is_named(healthy, make_page):
    page = make_page(READER)

    def without_osv(route):
        answer = route.fetch().json()
        answer["feeds"] = [feed for feed in answer["feeds"] if feed["source"] != "osv"]
        route.fulfill(json=answer)

    page.route("**/v1/overview", without_osv)
    open_route(page, healthy.base, "#/overview")
    expect(vulnerabilities(page).locator(".feed-caution")).to_have_text(re.compile(r"^판정 자료 확인 필요 OSV[^·]* 미동기화$"))


def test_servers_waiting_for_a_new_verdict_are_named(healthy, make_page):
    page = make_page(READER)

    def waiting(route):
        answer = route.fetch().json()
        answer["vulnerability_summary"].update(pending_host_count=3, pending_cve_count=1234, unassessed_host_count=2, unassessed_systems=[
            {"os_name": "Debian GNU/Linux trixie/sid", "os_version": "", "host_count": 1}, {"os_name": "", "os_version": "", "host_count": 1}])
        route.fulfill(json=answer)

    page.route("**/v1/overview", waiting)
    open_route(page, healthy.base, "#/overview")
    gaps = vulnerabilities(page).locator(".notice")
    expect(gaps).to_contain_text("재판정을 기다리는 서버 3대")
    expect(gaps).to_contain_text("Debian GNU/Linux trixie/sid 1대, OS 를 모르는 서버 1대")
    expect(vulnerabilities(page).get_by_role("link", name=re.compile("재판정 대기.*1,234"))).to_have_attribute("href", "#/cves?impact=pending")


def test_only_waiting_servers_are_mentioned_when_the_rest_are_assessed(healthy, make_page):
    page = make_page(READER)

    def waiting(route):
        answer = route.fetch().json()
        answer["vulnerability_summary"]["pending_host_count"] = 3
        route.fulfill(json=answer)

    page.route("**/v1/overview", waiting)
    open_route(page, healthy.base, "#/overview")
    gaps = vulnerabilities(page).locator(".notice")
    expect(gaps).to_contain_text("재판정을 기다리는 서버 3대")
    expect(gaps).not_to_contain_text("평가하지 못한")


def test_the_most_common_systems_are_named_and_the_rest_are_counted(healthy, make_page):
    systems = [{"os_name": f"Windows Server 20{16 + number} Standard", "os_version": "21H2", "host_count": 40 - number} for number in range(7)]
    page = make_page(READER)

    def many(route):
        answer = route.fetch().json()
        answer["vulnerability_summary"].update(unassessed_host_count=1250, unassessed_systems=systems)
        route.fulfill(json=answer)

    page.route("**/v1/overview", many)
    open_route(page, healthy.base, "#/overview")
    gaps = vulnerabilities(page).locator(".notice")
    expect(gaps).to_contain_text("평가하지 못한 서버 1,250대")
    expect(gaps).to_contain_text("Windows Server 2016 Standard 21H2 40대, ")
    expect(gaps).to_contain_text("Windows Server 2020 Standard 21H2 36대 외 1,060대.")
    expect(gaps).not_to_contain_text("재판정을 기다리는")


@pytest.mark.parametrize("label, impact, count", [("확인 필요", "impact=needs_review", "needs_review_cve_count"), ("재판정 대기", "impact=pending", "pending_cve_count"),
                                                  ("CISA KEV 중 영향 확인", "kev=true&impact=confirmed", "confirmed_kev_cve_count")])
def test_the_vulnerability_numbers_open_the_same_verdict(trouble, make_page, label, impact, count):
    page = make_page(READER)
    open_route(page, trouble.base, "#/overview")
    tile = vulnerabilities(page).locator(".vulnerability-overview-links").get_by_role("link", name=re.compile(f"^{label}"))
    expect(tile).to_have_attribute("href", f"#/cves?{impact}")
    expect(tile.locator("strong")).to_have_text(str(call(trouble.base, "/v1/overview", READER)["vulnerability_summary"][count]))


# --------------------------------------------------------------------------- 카드와 화면 전체

def test_the_running_container_card_opens_a_list_of_the_same_size(site, make_page):
    """종료된 것 말고도 만들기만 했거나 멈춘 컨테이너는 '실행 중'이 아니다."""
    count = call(site.base, "/v1/overview")["containers"]["running_container_count"]
    page = make_page()
    open_route(page, site.base, "#/overview")
    card = page.locator(".stat-strip .card").filter(has_text="실행 중 컨테이너")
    expect(card).to_have_attribute("href", "#/containers/list?state=running")
    assert len(call(site.base, "/v1/containers?state=running")) == count > 0


def use_font(page, name: str) -> None:
    """글자 폭은 컴퓨터마다 다르다. DejaVu Sans 는 Linux 에 흔하고 화면에 쓰는 글꼴보다 눈에 띄게 넓다."""
    page.evaluate("name => document.documentElement.style.setProperty('--font-sans', name)", name)


@pytest.mark.parametrize("font", ["sans-serif", "DejaVu Sans"])
@pytest.mark.parametrize("width", [1360, 1280])
def test_nothing_on_the_desktop_overview_hides_behind_an_inner_scrollbar(trouble, make_page, width, font):
    """줄의 경계에서 잘린 목록은 다 본 것으로 읽힌다."""
    page = make_page(ADMIN, width=width, height=720)
    open_route(page, trouble.base, "#/overview")
    use_font(page, font)
    expect(page.locator(".overview-events tbody")).to_contain_text(FQDN)
    hidden = page.locator(".overview-analysis .table-wrap > .scroll").evaluate_all(
        "tables => tables.map(table => [table.scrollWidth - table.clientWidth, table.scrollHeight - table.clientHeight])")
    assert hidden == [[0, 0], [0, 0]]


@pytest.mark.parametrize("width", [390, 768, 1024])
def test_a_kernel_change_stays_readable_where_the_table_scrolls_anyway(trouble, make_page, width):
    """좁은 화면에서는 표를 옆으로 민다. 그런데도 변경 칸을 좁혀 두면 커널 하나가 여섯 줄이 된다. 변경 이력 화면에서는 세 줄이다."""
    def kernel_changed(route):
        overview = route.fetch().json()
        overview["recent_events"][0] |= {"event_type": "kernel_changed", "subject_type": "kernel", "subject_key": "running",
                                         "old_value": "5.14.0-362.8.1.el9_3.x86_64", "new_value": "5.14.0-503.14.1.el9_5.x86_64"}
        route.fulfill(json=overview)

    page = make_page(ADMIN, width=width)
    page.route("**/v1/overview", kernel_changed)
    open_route(page, trouble.base, "#/overview")
    change = page.locator(".overview-events tbody tr").first.locator("td").last
    expect(change).to_have_text("5.14.0-362.8.1.el9_3.x86_64 → 5.14.0-503.14.1.el9_5.x86_64")
    lines = change.evaluate("""cell => { const text = document.createRange(); text.selectNodeContents(cell);
        return new Set([...text.getClientRects()].map((line) => Math.round(line.top))).size; }""")
    assert lines <= 3


@pytest.mark.parametrize("font", ["sans-serif", "DejaVu Sans"])
@pytest.mark.parametrize("width", [1360, 1280])
def test_ordinary_host_names_are_not_cut_in_two(site, make_page, width, font):
    page = make_page(width=width)
    open_route(page, site.base, "#/overview")
    use_font(page, font)
    broken = page.locator(".overview-events td a").evaluate_all("""links => links.filter(link => {
        const range = document.createRange(); range.selectNodeContents(link);
        return new Set([...range.getClientRects()].map(rect => Math.round(rect.top))).size > 1; }).map(link => link.textContent)""")
    assert page.locator(".overview-events td a").count() == 8 and broken == []


@pytest.mark.parametrize("width, scheme", [(1360, "light"), (1360, "dark"), (390, "light"), (390, "dark")])
@pytest.mark.parametrize("route", ["#/overview", REFUSED])
def test_the_screen_is_readable_everywhere(trouble, make_page, route, width, scheme):
    page = make_page(ADMIN, width=width, scheme=scheme)
    open_route(page, trouble.base, route)
    assert_usable(page)
    assert spilled_cells(page) == []
