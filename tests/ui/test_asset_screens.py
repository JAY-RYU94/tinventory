"""자산 화면: 수집 시각, 읽지 못한 탭, 저장하지 않은 입력."""
from __future__ import annotations

import re

import pytest
from tests.ui.browser import dialog_removed, expect, log_in, open_route, pick, settle
from tests.ui.site import PASSWORD, call, sign_in


def test_the_summary_and_the_details_show_the_collection_on_the_same_clock(site, make_page):
    page = make_page(timezone_id="America/New_York")
    open_route(page, site.base, f"#/assets/{site.linked_asset}")
    collected = page.locator("time").all_inner_texts()
    assert len(collected) >= 2 and len(set(collected)) == 1, collected


@pytest.mark.parametrize("tab, asked, shown", [
    ("software", "**/software-summary", "설치 항목"), ("cves", "**/v1/vulnerabilities?*", "호스트 취약점"), ("history", "**/v1/events?*", "호스트 변경 이력")])
def test_a_tab_that_could_not_be_read_can_be_asked_again(site, make_page, tab, asked, shown):
    page = make_page()
    page.route(asked, lambda route: route.fulfill(status=503, json={"detail": "데이터베이스가 바쁩니다."}), times=1)
    open_route(page, site.base, f"#/assets/{site.linked_asset}?tab={tab}")
    failed = page.get_by_role("alert").filter(has_text="데이터베이스가 바쁩니다.")
    failed.get_by_role("button", name="다시 시도").click()
    expect(page.get_by_role("heading", name=shown)).to_be_visible()
    expect(failed).to_have_count(0)


@pytest.fixture
def ledger(site, request):
    """이 시험만 쓰는 자산과 그 자산을 편집하는 관리자 (자산 번호, 관리자 ID, 로그인 토큰)"""
    username = f"editor-{request.node.originalname.removeprefix('test_')[:40].replace('_', '-')}"
    token = sign_in(site.base, username, "admin")
    asset_id = call(site.base, "/v1/assets", method="POST", body={
        "asset_no": f"UX-{username}", "kind": "physical", "primary_owner": "김민수", "note": "서울 전산실 3층"})["id"]
    yield asset_id, username, token
    call(site.base, f"/v1/assets/{asset_id}", method="DELETE")


EDIT = "#/assets/{}/edit?return=%23%2Fassets%3Fkind%3Dphysical"


def start_editing(site, page, asset_id: int) -> None:
    open_route(page, site.base, EDIT.format(asset_id))
    page.get_by_label("담당자(정)").fill("이서연")
    page.get_by_label("비고").fill("부산 전산실 1층")


def typed(page) -> tuple[str, str]:
    return page.get_by_label("담당자(정)").input_value(), page.get_by_label("비고").input_value()


RESTORED = "로그인이 끊기기 전에 입력하던 내용을 되살렸습니다. 저장해야 대장에 반영됩니다."


def end_login_while_saving(site, page, token: str) -> None:
    call(site.base, "/v1/auth/logout", token, "POST")
    page.get_by_role("button", name="저장", exact=True).click()
    expect(page.locator(".login > .error")).to_have_text(
        "토큰이 올바르지 않거나 만료되었습니다. 다시 로그인하세요. 입력하던 자산 정보는 이 탭에 남아 있습니다. 같은 계정으로 로그인하면 이어서 편집할 수 있습니다.")


def test_reloading_asks_before_dropping_what_was_typed(site, make_page, ledger):
    page = make_page()
    start_editing(site, page, ledger[0])
    with page.expect_event("dialog") as asked:
        page.evaluate("() => { setTimeout(() => location.reload()); }")
    assert asked.value.type == "beforeunload"
    asked.value.dismiss()
    assert typed(page) == ("이서연", "부산 전산실 1층")


def test_reloading_does_not_ask_when_nothing_would_be_lost(site, make_page, ledger):
    page, asked = make_page(), []
    page.on("dialog", lambda dialog: (asked.append(dialog.message), dialog.accept()))
    start_editing(site, page, ledger[0])
    page.get_by_label("담당자(정)").fill("김민수")
    page.get_by_label("비고").fill("서울 전산실 3층")
    page.reload()
    settle(page)
    start_editing(site, page, ledger[0])
    page.get_by_role("button", name="저장", exact=True).click()
    expect(page.get_by_role("status").filter(has_text="자산 정보를 저장했습니다.")).to_be_visible()
    page.reload()
    settle(page)
    assert asked == []


def test_the_saved_notice_is_shown_once(site, make_page, ledger):
    page = make_page()
    open_route(page, site.base, f"#/assets/{ledger[0]}")
    page.get_by_role("link", name="자산 정보 편집").click()
    page.get_by_label("비고").fill("부산 전산실 1층")
    page.get_by_role("button", name="저장", exact=True).click()
    saved = page.get_by_role("status").filter(has_text="자산 정보를 저장했습니다.")
    expect(saved).to_be_visible()
    page.reload()
    settle(page)
    expect(saved).to_have_count(0)


def test_an_expired_login_keeps_what_was_typed_until_the_same_person_returns(site, make_page, ledger):
    asset_id, username, token = ledger
    page = make_page(token=token)
    start_editing(site, page, asset_id)
    end_login_while_saving(site, page, token)
    log_in(page, username, PASSWORD)
    expect(page.get_by_text(RESTORED)).to_be_visible()
    assert typed(page) == ("이서연", "부산 전산실 1층")
    page.get_by_role("button", name="저장", exact=True).click()
    expect(page.get_by_role("status").filter(has_text="자산 정보를 저장했습니다.")).to_be_visible()
    saved = call(site.base, f"/v1/assets/{asset_id}")["asset"]
    assert (saved["primary_owner"], saved["note"]) == ("이서연", "부산 전산실 1층")
    page.evaluate("(hash) => { location.hash = hash; }", EDIT.format(asset_id))
    settle(page)
    expect(page.get_by_text(RESTORED)).to_have_count(0)


def test_a_parent_deleted_meanwhile_is_still_shown_as_the_choice(site, make_page, ledger):
    """보내는 값은 지워진 장비인데 칸에 '없음'으로 보이면 저장을 거절한 까닭을 알 수 없다."""
    asset_id, username, token = ledger
    rack = call(site.base, "/v1/assets", method="POST", body={"asset_no": "UX-rack", "kind": "physical", "hostname": "rack01"})["id"]
    page = make_page(token=token)
    open_route(page, site.base, EDIT.format(asset_id))
    pick(page, "구분 *", "VM")
    pick(page, "상위 호스트", "UX-rack · rack01")
    end_login_while_saving(site, page, token)
    call(site.base, f"/v1/assets/{rack}", method="DELETE")
    log_in(page, username, PASSWORD)
    parent = page.get_by_role("combobox", name="상위 호스트", exact=True)
    expect(parent).to_have_text(re.compile(f"^자산 ID {rack}"))
    page.get_by_role("button", name="저장", exact=True).click()
    expect(page.get_by_role("alert").filter(has_text="상위 자산으로 지정한 장비를 찾을 수 없습니다.")).to_be_visible()
    pick(page, "상위 호스트", "없음")
    page.get_by_role("button", name="저장", exact=True).click()
    expect(page.get_by_role("status").filter(has_text="자산 정보를 저장했습니다.")).to_be_visible()


def test_a_change_made_by_someone_else_meanwhile_is_not_overwritten(site, make_page, ledger):
    asset_id, username, token = ledger
    page = make_page(token=token)
    start_editing(site, page, asset_id)
    end_login_while_saving(site, page, token)
    current = call(site.base, f"/v1/assets/{asset_id}")["asset"]
    call(site.base, f"/v1/assets/{asset_id}", method="PUT", body={
        "asset_no": current["asset_no"], "kind": "physical", "primary_owner": "박지훈", "note": current["note"], "expected_revision": current["revision"]})
    log_in(page, username, PASSWORD)
    expect(page.get_by_text(RESTORED)).to_be_visible()
    page.get_by_role("button", name="저장", exact=True).click()
    dialog = page.get_by_role("dialog", name="자산이 다른 사용자에 의해 변경됨")
    expect(dialog.get_by_role("row").filter(has_text="담당자(정)")).to_contain_text("박지훈")
    dialog.get_by_role("button", name="최신값 불러오기").click()
    dialog_removed(page)
    assert typed(page) == ("박지훈", "서울 전산실 3층")
    expect(page.get_by_text(RESTORED)).to_have_count(0)


def test_another_person_does_not_see_what_was_typed(site, make_page, ledger):
    asset_id, username, token = ledger
    page = make_page(token=token)
    start_editing(site, page, asset_id)
    end_login_while_saving(site, page, token)
    sign_in(site.base, "someone-else", "admin")
    log_in(page, "someone-else", PASSWORD)
    settle(page)
    assert typed(page) == ("김민수", "서울 전산실 3층")
    page.get_by_role("button", name="로그아웃").click()
    log_in(page, username, PASSWORD)
    settle(page)
    assert typed(page) == ("김민수", "서울 전산실 3층")


def test_logging_out_on_purpose_drops_what_was_typed(site, make_page, ledger):
    asset_id, username, token = ledger
    page = make_page(token=token)
    start_editing(site, page, asset_id)
    page.once("dialog", lambda dialog: dialog.accept())
    page.get_by_role("button", name="로그아웃").click()
    expect(page.locator(".login")).to_be_visible()
    expect(page.locator(".login > .error")).to_have_count(0)
    log_in(page, username, PASSWORD)
    settle(page)
    assert typed(page) == ("김민수", "서울 전산실 3층")
