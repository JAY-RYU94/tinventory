"""승인 갱신: 언제 끝나는지 보고, 끝나기 전에 신청하고, 지금 승인이 끝나는 시각에 이어 승인하는 흐름."""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

import pytest
from swinventory.server.services.approval import RENEWAL_WINDOW
from tests.server.approvals import product
from tests.server.conftest import dpkg
from tests.ui.approval_site import catch_up, past_office, token
from tests.ui.browser import expect, open_route
from tests.ui.site import serving

DESK, NOTES = product("CorpDesk"), product("CorpNotes", "2.0")
SEOUL = ZoneInfo("Asia/Seoul")
HOST = "#/hosts/app1?section=software"


@pytest.fixture
def office(tmp_path):
    """app1 의 CorpDesk 는 20일, CorpNotes 는 90일 남았다. app2 에는 둘 다 승인이 없다."""
    site = past_office(tmp_path, days_ago=10)
    site.approved("kim", "app1", DESK, days=30.5)
    site.approved("kim", "app1", NOTES, days=100)
    catch_up(site)
    with serving(site.client.app) as site.base:
        yield site


def open_page(office, make_page, who: str, route: str):
    page = make_page(token(office, who), timezone_id=str(SEOUL))
    open_route(page, office.base, route)
    return page


def software(page, name: str):
    return page.locator(".software-table tbody tr", has=page.get_by_text(name, exact=True))


def ends(office, name: str, host_id: str = "app1") -> datetime:
    items = office.get("alice", f"/v1/hosts/{host_id}/software-summary")["items"]
    return datetime.fromisoformat(next(row["approval_until"] for row in items if row["name"] == name)).astimezone(SEOUL)


def test_a_host_shows_when_each_approval_ends_and_which_can_be_renewed(office, make_page):
    page = open_page(office, make_page, "kim", HOST)
    for name, version, renewable in (("CorpDesk", "1.0", True), ("CorpNotes", "2.0", False)):
        until = ends(office, name)
        cell = software(page, name).locator(".software-approval")
        expect(cell.locator("time")).to_have_text(until.strftime("%Y-%m-%d %H:%M"))
        chosen = page.get_by_role("checkbox", name=f"{name} {version} 선택", exact=True)
        if renewable:
            expect(cell).to_contain_text("20일 남음")
            expect(chosen).to_be_enabled()
        else:
            expect(cell).not_to_contain_text("남음")
            expect(chosen).to_be_disabled()
            expect(chosen).to_have_attribute("title", f"{until:%Y-%m-%d %H:%M}까지 승인되어 있습니다. 만료 {RENEWAL_WINDOW.days}일 전부터 갱신을 신청할 수 있습니다.")
    page.get_by_role("button", name=re.compile("^신청 대상")).click()
    expect(page.locator(".software-table tbody tr")).to_have_count(1)
    assert page.problems == []


def test_a_renewal_is_requested_and_approved_from_the_current_expiry(office, make_page):
    until = ends(office, "CorpDesk")
    page = open_page(office, make_page, "kim", HOST)
    page.get_by_role("checkbox", name="CorpDesk 1.0 선택", exact=True).check()
    page.get_by_role("button", name="선택 항목 승인 요청").click()
    dialog = page.get_by_role("dialog")
    expect(dialog.locator(".batch-request-summary")).to_contain_text(f"갱신 · 지금 승인은 {until:%Y-%m-%d %H:%M}까지")
    dialog.get_by_label("요청 사유").fill("내년에도 같은 업무에 사용합니다.")
    dialog.get_by_role("button", name="승인 요청 제출").click()
    expect(page.locator(".batch-item-table")).to_contain_text("CorpDesk")
    request = office.request(office.get("kim", "/v1/software-requests")["items"][0]["id"])
    office.assign(request["id"])

    admin = open_page(office, make_page, "alice", f"#/sw-requests/batches/{request['batch_id']}")
    admin.get_by_role("button", name="CorpDesk 승인", exact=True).click()
    decision = admin.get_by_role("dialog")
    decision.get_by_label("승인 사유").fill("계속 사용을 승인합니다.")
    expect(decision).to_contain_text(f"지금 승인은 {until:%Y-%m-%d %H:%M}에 끝납니다. 갱신은 그때부터 이어집니다.")
    decision.get_by_role("button", name="끝난 뒤 30일").click()
    field = decision.get_by_label("승인 유효 기한", exact=True)
    expect(field).to_have_value((until + timedelta(days=30)).strftime("%Y-%m-%dT%H:%M"))
    decision.get_by_role("button", name="승인", exact=True).click()
    expect(decision).to_have_count(0)
    expect(admin.locator("td.batch-item-approval .batch-item-sub")).to_have_text(f"{until + timedelta(days=30):%Y-%m-%d %H:%M}까지")
    admin.get_by_role("link", name=request["request_no"]).click()
    expect(admin.get_by_role("region", name="유효 승인 범위").locator("tbody")).to_contain_text("시작 전")
    shared = open_page(office, make_page, "admin", f"#/sw-requests/{request['id']}")                            # 시작하기 전에도 취소할 수 있다
    expect(shared.get_by_text("승인 처리는 관리자 개인 계정으로 로그인한 뒤 할 수 있습니다.")).to_be_visible()
    assert page.problems == admin.problems == []


def test_an_approval_that_would_end_before_the_current_one_is_stopped_in_the_form(office, make_page):
    until = ends(office, "CorpDesk")
    request = office.requested("kim", "app1", DESK)
    office.assign(request["id"])
    page = open_page(office, make_page, "alice", f"#/sw-requests/{request['id']}")
    page.get_by_role("button", name="승인", exact=True).click()
    dialog = page.get_by_role("dialog")
    dialog.get_by_label("승인 사유").fill("계속 사용을 승인합니다.")
    field = dialog.get_by_label("승인 유효 기한", exact=True)
    field.fill((until - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M"))
    dialog.get_by_role("button", name="승인", exact=True).click()
    assert field.evaluate("el => el.validity.rangeUnderflow")
    expect(dialog).to_be_visible()
    assert office.request(request["id"])["status"] == "reviewing"


def test_a_renewal_approved_together_with_a_first_request_explains_both(office, make_page):
    """새로 승인하는 것도 '갱신은 그때부터 이어집니다'라고만 적으면, 지금 승인이 끝나야 쓸 수 있는 줄 안다."""
    until = ends(office, "CorpDesk")
    office.install("app1", dpkg("CorpDesk", "1.0"), dpkg("CorpNotes", "2.0"), dpkg("CorpDraw", "3.0"))
    office.classify("CorpDraw")
    batch = office.submit("kim", "app1", DESK, product("CorpDraw", "3.0")).json()
    for item in batch["items"]:
        office.assign(item["id"])
    page = open_page(office, make_page, "alice", f"#/sw-requests/batches/{batch['id']}")
    page.get_by_role("button", name="현재 처리할 수 있는 요청 모두 선택").click()
    page.get_by_role("button", name="선택한 요청 승인").click()
    dialog = page.get_by_role("dialog")
    expect(dialog).to_contain_text(f"지금 승인은 늦어도 {until:%Y-%m-%d %H:%M}에 끝나고, 갱신은 저마다 끝나는 때부터 이어집니다. 새로 승인하는 것은 바로 쓸 수 있습니다.")
    dialog.get_by_label("승인 사유").fill("함께 승인합니다.")
    dialog.get_by_role("button", name="끝난 뒤 30일").click()
    dialog.get_by_role("button", name="승인", exact=True).click()
    expect(dialog).to_have_count(0)
    starts = {row["name"]: datetime.fromisoformat(row["approvals"][-1]["valid_from"]) for row in (office.request(item["id"]) for item in batch["items"])}
    assert abs(starts["CorpDesk"] - until) < timedelta(seconds=1) and starts["CorpDraw"] < until - timedelta(days=10)


def test_renewals_approved_together_are_extended_past_the_last_end(office, make_page):
    """함께 고른 것은 기한 하나를 쓴다. 먼저 끝나는 것부터 세면 나중에 끝나는 것에는 지금보다 이른 기한이 되어 모두 거절된다."""
    until, draw = ends(office, "CorpDesk"), product("CorpDraw", "3.0")
    office.install("app1", dpkg("CorpDesk", "1.0"), dpkg("CorpNotes", "2.0"), dpkg("CorpDraw", "3.0"))
    office.classify("CorpDraw")
    office.approved("kim", "app1", draw, days=5)
    batch = office.submit("kim", "app1", draw, DESK).json()
    for item in batch["items"]:
        office.assign(item["id"])
    page = open_page(office, make_page, "alice", f"#/sw-requests/batches/{batch['id']}")
    page.get_by_role("button", name="현재 처리할 수 있는 요청 모두 선택").click()
    page.get_by_role("button", name="선택한 요청 승인").click()
    dialog = page.get_by_role("dialog")
    expect(dialog).to_contain_text(f"지금 승인은 늦어도 {until:%Y-%m-%d %H:%M}에 끝나고")
    dialog.get_by_role("button", name="끝난 뒤 30일").click()
    expect(dialog.get_by_label("승인 유효 기한", exact=True)).to_have_value(f"{until + timedelta(days=30):%Y-%m-%dT%H:%M}")


def test_the_first_approval_still_counts_from_now(office, make_page):
    request = office.requested("kim", "app2", DESK)
    office.assign(request["id"])
    page = open_page(office, make_page, "alice", f"#/sw-requests/{request['id']}")
    page.get_by_role("button", name="승인", exact=True).click()
    dialog = page.get_by_role("dialog")
    dialog.get_by_role("button", name="30일 후").click()
    chosen = datetime.strptime(dialog.get_by_label("승인 유효 기한", exact=True).input_value(), "%Y-%m-%dT%H:%M").replace(tzinfo=SEOUL)
    assert abs(chosen - datetime.now(timezone.utc) - timedelta(days=30)) < timedelta(minutes=2)
    expect(dialog).not_to_contain_text("지금 승인은")
