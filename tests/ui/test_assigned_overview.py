"""담당자의 첫 화면(내 현황): 맡은 서버의 것만 세는가, 숫자가 그 목록으로 이어지는가, 할당이 없거나 일부를 읽지 못해도 할 일을 알려 주는가."""
from __future__ import annotations

import re
from datetime import timedelta

import pytest
from tests.ui.browser import expect, fresh_url, open_route, settle  # 먼저 가져와야 playwright 가 없는 환경에서 모듈이 건너뛰어진다
from swinventory.server.impact import Assessment, Finding
from swinventory.server.timeutil import normalize_ts
from tests.server.access import STATIC, bearer
from tests.server.approvals import product
from tests.server.conftest import dpkg, make_snapshot
from tests.ui.approval_site import past_office, token
from tests.ui.checks import assert_usable
from tests.ui.site import serving

ASSIGN = "할당된 서버가 없습니다. 관리자에게 서버 할당을 요청하세요."
REFUSED = "Red Hat 9 의 자료를 읽지 못했습니다."


@pytest.fixture(scope="module")
def office(tmp_path_factory):
    """kim 은 app1·app2 를, lee 는 app1 을 맡았다. app1 은 재부팅이 필요하고 취약점이 하나 있다. 아무도 맡지 않은 app3 에는 더 많다.
    kim 은 app2 에 앱 하나를 신청했고 NVD 의 자료는 받지 못했다."""
    site = past_office(tmp_path_factory.mktemp("assigned"), days_ago=0)
    for host_id, *packages in (("app1", dpkg("openssl", "1.0")), ("app3", dpkg("openssl", "1.0"), dpkg("curl", "7.0"))):
        site.clock.advance(seconds=1)
        report = make_snapshot(host_id=host_id, hostname=f"{host_id}.example", at=site.clock.now, reboot=True, packages=[dpkg("CorpDesk", "1.0"), *packages])
        assert site.client.post("/v1/ingest", headers=site.headers("ingest"), json=report.to_dict()).status_code == 200
    at = normalize_ts(site.clock.now)
    site.repo.fill_vulnerabilities([{"cve_id": cve, "description": "", "references": []} for cve in ("CVE-2026-1", "CVE-2026-2")])
    found = {name: Assessment([("Ubuntu:22.04:LTS", "dpkg", name, version, "")], {cve: Finding("confirmed", (cve,))}, "no_observed_match")
             for name, version, cve in (("openssl", "1.0", "CVE-2026-1"), ("curl", "7.0", "CVE-2026-2"))}
    site.repo.replace_assessments("osv", list(found.values()), at)
    for source in ("cisa_kev", "osv", "nvd_cpe"):
        site.repo.record_vulnerability_feed(source, "ok", at, at, "")
    site.repo.record_vulnerability_feed("nvd", "failed", at, normalize_ts(site.clock.now - timedelta(days=2)), REFUSED)
    site.requested("kim", "app2", product("CorpNotes", "2.0"))
    with serving(site.client.app) as site.base:
        yield site


def cards(page) -> dict[str, tuple[str, str, str]]:
    """카드마다 (값, 아래 글, 여는 주소)"""
    return {card.locator(".label").inner_text(): (card.locator(".value").inner_text(), card.locator(".sub").inner_text(), card.get_attribute("href"))
            for card in page.locator(".stat-strip .card").all()}


def opened(page, base: str) -> None:
    open_route(page, base, "#/overview")
    expect(page.locator("#app h1")).to_have_text("내 현황")


def test_the_assigned_start_from_the_servers_they_look_after(office, make_page):
    page = make_page(token(office, "kim"))
    page.goto(office.base)
    settle(page)
    expect(page).to_have_title("내 현황 · swinventory")
    assert cards(page) == {"할당 서버": ("2", "정상 2대", "#/hosts"), "영향 확인 취약점": ("1", "확인 필요 0건", "#/cves?impact=confirmed"),
                           "재부팅 필요": ("1", "커널 업데이트", "#/hosts?reboot=1"), "승인 대기": ("1", "내 SW 사용 신청", "#/sw-requests?scope=pending")}
    changes = page.get_by_role("region", name="최근 변경", exact=True)
    expect(changes.get_by_role("link", name="변경 이력", exact=True)).to_have_attribute("href", "#/events")
    expect(changes.locator("tbody")).to_contain_text("openssl")
    expect(page.locator("#app")).not_to_contain_text("app3")
    expect(page.locator("#app")).not_to_contain_text("curl")
    for absent in ("우선 확인", "자산 연결 현황", "실행 중 커널 분포"):       # 서버 전체를 관리하는 사람의 것이다
        expect(page.get_by_text(absent, exact=True)).to_have_count(0)
    assert page.problems == []


def test_every_number_opens_a_list_of_the_same_size(office, make_page):
    page = make_page(token(office, "kim"))
    opened(page, office.base)
    numbers = {label: (int(value), href) for label, (value, _, href) in cards(page).items()}
    rows = {}
    for label, (_, href) in numbers.items():
        open_route(page, office.base, href)
        rows[label] = page.locator("#app tbody tr").count()
    assert rows == {label: count for label, (count, _) in numbers.items()}


def test_vulnerability_data_that_stopped_is_told_without_its_reason(office, make_page):
    """0건을 안전하다고 읽지 않아야 한다. 오류 문구에는 다른 서버의 배포판이 적히기도 한다."""
    page = make_page(token(office, "kim"))
    opened(page, office.base)
    expect(page.locator(".feed-caution")).to_contain_text("판정 자료 확인 필요 NVD 실패 (마지막 성공")
    expect(page.locator("#app")).not_to_contain_text(REFUSED)
    expect(page.locator('#app a[href^="#/settings"]')).to_have_count(0)


def test_a_request_count_that_cannot_be_read_does_not_hide_the_servers(office, make_page):
    page = make_page(token(office, "kim"))
    page.route("**/v1/software-request-batches?*", lambda route: route.fulfill(status=503, json={"detail": "잠시 뒤 다시 시도하세요."}))
    opened(page, office.base)
    assert cards(page)["승인 대기"] == ("—", "신청 내역에서 확인", "#/sw-requests?scope=pending")
    assert cards(page)["할당 서버"][0] == "2"


def test_a_read_token_of_the_assigned_is_not_offered_requests(office, make_page):
    """발급한 토큰으로는 신청할 수 없다. 누가 신청했는지 남아야 하기 때문이다."""
    issued = office.client.post("/v1/tokens", headers=office.headers("alice"), json={"name": "kim 의 스크립트", "role": "read", "user_id": office.ids["kim"]})
    assert issued.status_code == 201, issued.text
    page = make_page(issued.json()["access_token"])
    opened(page, office.base)
    assert list(cards(page)) == ["할당 서버", "영향 확인 취약점", "재부팅 필요"]
    expect(page.locator('#app a[href^="#/sw-requests"]')).to_have_count(0)
    assert page.problems == []


def test_someone_without_a_server_is_told_whom_to_ask(office, make_page):
    left = office.client.get(f"/v1/software-request-scopes/{office.ids['lee']}", headers=office.headers("alice")).json()["host_ids"]
    office.allow_hosts("lee")
    try:
        page = make_page(token(office, "lee"))
        opened(page, office.base)
        expect(page.locator("#app .notice").first).to_have_text(ASSIGN)
        assert {label: value for label, (value, _, _) in cards(page).items()} == dict.fromkeys(("할당 서버", "영향 확인 취약점", "재부팅 필요", "승인 대기"), "0")
        expect(page.get_by_role("link", name="SW 사용 신청", exact=True)).to_have_count(1)       # 메뉴에만 있다. 신청할 서버가 없다
        assert page.problems == []
    finally:
        office.allow_hosts("lee", *left)


def test_the_request_button_opens_the_choice_of_a_server(office, make_page):
    page = make_page(token(office, "kim"))
    opened(page, office.base)
    page.locator("#app").get_by_role("link", name="SW 사용 신청", exact=True).click()
    expect(page).to_have_url(re.compile(r"#/sw-requests/new$"))
    settle(page)
    expect(page.locator("#app tbody tr")).to_have_count(2)


@pytest.mark.parametrize("scheme", ["light", "dark"])
@pytest.mark.parametrize("width", [390, 1000, 1440])
def test_the_screen_is_usable_at_every_width(office, make_page, width, scheme):
    page = make_page(token(office, "kim"), width=width, height=900, scheme=scheme)
    opened(page, office.base)
    assert_usable(page)


def test_a_reader_of_everything_still_gets_the_whole_overview(office, make_page):
    page = make_page(STATIC["read"])
    page.goto(fresh_url(office.base, "#/overview"))
    settle(page)
    expect(page.locator("#app h1")).to_have_text("개요")
    assert office.client.get("/v1/overview", headers=bearer(STATIC["read"])).json()["host_count"] == 3
    assert next(iter(cards(page).values()))[0] == "3"
