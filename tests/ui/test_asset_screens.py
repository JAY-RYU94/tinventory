"""자산 화면: 수집 시각, 저장하지 않은 입력, CSV 가져오기."""
from __future__ import annotations

import pytest
from tests.ui.browser import expect, log_in, open_route, settle
from tests.ui.site import PASSWORD, call, sign_in

KOREAN_CSV = ("자산번호,구분,호스트명,비고,담당자(정),담당자(부)\r\n"
              "KR-{n},물리,db-kr{n}.corp.example,서울 전산실 3층,김민수,뷁훑\r\n")     # 뷁·훑은 옛 EUC-KR 에는 없고 엑셀이 쓰는 CP949 에만 있다


def test_the_summary_and_the_details_show_the_collection_on_the_same_clock(site, make_page):
    page = make_page(timezone_id="America/New_York")
    open_route(page, site.base, f"#/assets/{site.linked_asset}")
    collected = page.locator("time").all_inner_texts()
    assert len(collected) >= 2 and len(set(collected)) == 1, collected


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
    expect(dialog).to_have_count(0)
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


def choose_csv(page, content: bytes):
    """가져오기 창을 열고 파일을 고른다."""
    page.get_by_role("button", name="CSV 가져오기").click()
    dialog = page.get_by_role("dialog")
    dialog.get_by_label("자산 CSV 파일").set_input_files({"name": "assets.csv", "mimeType": "text/csv", "buffer": content})
    return dialog


@pytest.mark.parametrize("number, encoding", [(1, "cp949"), (2, "utf-8"), (3, "utf-8-sig")])
def test_a_korean_csv_is_saved_as_written_whatever_excel_format_it_used(site, make_page, number, encoding):
    page = make_page()
    open_route(page, site.base, "#/assets")
    dialog = choose_csv(page, KOREAN_CSV.format(n=number).encode(encoding))
    expect(dialog.get_by_role("cell", name="김민수 · 뷁훑")).to_be_visible()
    guessed = dialog.get_by_role("status").filter(has_text="한국어 엑셀의 기본 형식(CP949)으로 읽었습니다. 미리보기에서 한글이 맞는지 확인하세요.")
    expect(guessed).to_have_count(1 if encoding == "cp949" else 0)        # 짐작해서 읽었을 때만 확인을 부탁한다
    dialog.get_by_role("button", name="가져오기", exact=True).click()
    expect(dialog.get_by_role("status")).to_have_text("완료: 1개 추가, 0개 수정")
    asset = next(row["asset"] for row in call(site.base, "/v1/assets") if row["asset"] and row["asset"]["asset_no"] == f"KR-{number}")
    assert (asset["note"], asset["primary_owner"], asset["secondary_owner"]) == ("서울 전산실 3층", "김민수", "뷁훑")


def test_a_utf8_file_is_not_mistaken_for_the_korean_format(site, make_page):
    """영문 자료의 ü(C3 BC)는 CP949 로도 읽히는 바이트다."""
    page = make_page()
    open_route(page, site.base, "#/assets")
    dialog = choose_csv(page, "asset_no,kind,primary_owner\r\nKR-8,physical,Jürgen\r\n".encode())
    expect(dialog.get_by_role("cell", name="Jürgen")).to_be_visible()


@pytest.mark.parametrize("content", [
    KOREAN_CSV.format(n=9).encode("utf-16"),
    "asset_no,kind\r\nKR-9,physical\r\n".encode("utf-16-le"),            # 한글이 없으면 바이트만으로는 UTF-8 로도 읽힌다
    KOREAN_CSV.format(n=9).encode("utf-8") + b"\xff",
], ids=["utf-16", "utf-16-without-bom", "broken-utf-8"])
def test_a_file_that_cannot_be_read_is_refused_with_a_way_out(site, make_page, content):
    page = make_page()
    open_route(page, site.base, "#/assets")
    dialog = choose_csv(page, content)
    expect(dialog.get_by_role("alert")).to_have_text("파일의 글자를 읽을 수 없습니다. 엑셀에서 'CSV UTF-8(쉼표로 분리)' 형식으로 저장한 뒤 다시 선택하세요.")
    expect(dialog.get_by_role("button", name="가져오기", exact=True)).to_be_disabled()


@pytest.mark.parametrize("header, missing", [("자산 이름,구분", "asset_no(자산번호)"), ("자산번호,종류", "kind(구분)"), ("이름,종류", "asset_no(자산번호)·kind(구분)")])
def test_a_missing_column_is_named(site, make_page, header, missing):
    page = make_page()
    open_route(page, site.base, "#/assets")
    dialog = choose_csv(page, f"{header}\r\nKR-9,물리\r\n".encode("cp949"))
    expect(dialog.get_by_role("alert")).to_have_text(f"CSV 첫 줄에 {missing} 열이 없습니다. 'CSV 서식 다운로드'로 받은 파일의 열 이름을 그대로 쓰세요.")
