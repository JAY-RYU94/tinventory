"""자산 화면: 수집 시각, CSV 가져오기."""
from __future__ import annotations

import pytest
from tests.ui.browser import expect, open_route
from tests.ui.site import call

KOREAN_CSV = ("자산번호,구분,호스트명,비고,담당자(정),담당자(부)\r\n"
              "KR-{n},물리,db-kr{n}.corp.example,서울 전산실 3층,김민수,뷁훑\r\n")     # 뷁·훑은 옛 EUC-KR 에는 없고 엑셀이 쓰는 CP949 에만 있다


def test_the_summary_and_the_details_show_the_collection_on_the_same_clock(site, make_page):
    page = make_page(timezone_id="America/New_York")
    open_route(page, site.base, f"#/assets/{site.linked_asset}")
    collected = page.locator("time").all_inner_texts()
    assert len(collected) >= 2 and len(set(collected)) == 1, collected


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
