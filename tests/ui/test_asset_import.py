"""자산 CSV 가져오기: 저장하기 전에 무엇이 바뀌는지 보여 주고, 사람이 고친 칸만 저장하며, 문제가 있으면 어느 행인지 알린다."""
from __future__ import annotations

import csv
import io
from pathlib import Path

import pytest

from tests.server.conftest import hw, iface
from tests.ui.browser import expect, hash_query, open_route
from tests.ui.checks import assert_usable
from tests.ui.fleet import running_fleet

NOTE = "서울 3층\n랙 A3, 위에서 둘째"
NOTHING = "대장과 다른 값이 없어 저장할 것이 없습니다."


@pytest.fixture
def fleet(tmp_path):
    with running_fleet(tmp_path) as running:
        running.report("h-web", "web01", hardware=hw("physical", "SN-1", "web01.corp.example.com"), interfaces=[iface(addresses=("10.0.0.5/24",))])
        running.report("h-new", "unregistered")
        for number, values in (("P-1", {"kind": "physical", "serial": "SN-1", "note": NOTE, "primary_owner": "홍길동"}), ("V-1", {"kind": "virtual"})):
            running.call("/v1/assets", "POST", {"asset_no": number, **values})
        yield running


def ledger(fleet) -> dict[str, dict]:
    return {row["asset"]["asset_no"]: row["asset"] for row in fleet.call("/v1/assets") if row["asset"]}


def exported(page) -> list[dict[str, str]]:
    """화면의 CSV 내보내기로 받은 파일의 행"""
    with page.expect_download() as download:
        page.get_by_role("button", name="CSV 내보내기").click()
    return list(csv.DictReader(io.StringIO(Path(download.value.path()).read_text("utf-8-sig"), newline="")))


def as_csv(rows: list[dict[str, str]]) -> bytes:
    text = io.StringIO(newline="")
    writer = csv.DictWriter(text, list(rows[0]))
    writer.writeheader()
    writer.writerows(rows)
    return text.getvalue().encode("utf-8-sig")


def pick(rows, number):
    return next(row for row in rows if row["asset_no"] == number)


def choose_csv(page, content: bytes | str):
    """가져오기 창을 열고 파일을 고른다."""
    if not page.get_by_role("dialog").count():
        page.get_by_role("button", name="CSV 가져오기").click()
    dialog = page.get_by_role("dialog")
    dialog.get_by_label("자산 CSV 파일").set_input_files({"name": "assets.csv", "mimeType": "text/csv",
                                                      "buffer": content.encode() if isinstance(content, str) else content})
    return dialog


def save(dialog):
    return dialog.get_by_role("button", name="가져오기", exact=True)


def tally(dialog):
    return dialog.get_by_role("status").filter(has_text="추가")


def saved(dialog):
    return dialog.get_by_role("status").filter(has_text="완료")


def planned(dialog) -> dict[str, tuple]:
    """자산번호 → (CSV 행, 처리, 바뀌는 항목마다의 글자)"""
    out = {}
    for row in dialog.locator("tbody tr").all():
        line, number, action, changes = row.locator("td").all()
        out[number.inner_text()] = (line.inner_text(), action.inner_text(), [
            change.locator("> span").all_inner_texts() for change in changes.locator(".asset-change").all()])
    return out


def on_assets(page, fleet):
    open_route(page, fleet.base, "#/assets")
    return page


# --- 내보내고 다시 올리기 ---
def test_a_downloaded_file_can_be_uploaded_as_it_is(fleet, make_page):
    page, before = on_assets(make_page(), fleet), ledger(fleet)
    dialog = choose_csv(page, as_csv(exported(page)))
    expect(dialog.get_by_role("status").filter(has_text=NOTHING)).to_be_visible()
    expect(tally(dialog)).to_contain_text("추가 0개 · 수정 0개 · 그대로 2개 · 건너뜀 1개")
    expect(save(dialog)).to_be_disabled()
    assert ledger(fleet) == before


def test_what_will_change_is_shown_before_it_is_saved(fleet, make_page):
    page, before = on_assets(make_page(), fleet), ledger(fleet)
    rows = exported(page)
    pick(rows, "P-1").update(primary_owner="이서연", note="", collected_hostname="참고용 열은 읽지 않는다")
    pick(rows, "V-1").update(parent_asset_no="P-1", note="첫 줄\n둘째 줄")
    rows.append({"asset_no": "P-2", "kind": "물리", "hostname": "db02"})
    dialog = choose_csv(page, as_csv(rows))
    expect(tally(dialog)).to_contain_text("추가 1개 · 수정 2개 · 그대로 0개 · 건너뜀 1개")
    line = {row["asset_no"]: str(number) for number, row in enumerate(rows, 2)}
    assert planned(dialog) == {
        "P-1": (line["P-1"], "수정", [["비고", NOTE, "→", "(빈 값)"], ["담당자(정)", "홍길동", "→", "이서연"]]),
        "V-1": (line["V-1"], "수정", [["상위 자산", "(빈 값)", "→", "P-1"], ["비고", "(빈 값)", "→", "첫 줄\n둘째 줄"]]),
        "P-2": (line["P-2"], "추가", [["구분", "물리"], ["호스트명", "db02"]])}
    assert ledger(fleet) == before, "아직 저장하지 않았다"

    save(dialog).click()
    expect(saved(dialog)).to_contain_text("완료: 추가 1개 · 수정 2개 · 그대로 0개 · 건너뜀 1개")
    assert set(planned(dialog)) == {"P-1", "V-1", "P-2"}
    after = ledger(fleet)
    assert (after["P-1"]["primary_owner"], after["P-1"]["note"], after["P-1"]["serial"]) == ("이서연", "", "SN-1")
    assert (after["V-1"]["note"], after["V-1"]["parent_asset_id"]) == ("첫 줄\n둘째 줄", after["P-1"]["id"])
    page.keyboard.press("Enter")                                      # 저장한 뒤의 초점은 닫기 단추에 있다
    expect(page.get_by_role("dialog")).to_have_count(0)
    expect(page.get_by_role("status").filter(has_text="CSV 자산 정보를 반영했습니다.")).to_be_visible()
    expect(page.get_by_role("cell", name="db02", exact=True)).to_be_visible()


@pytest.mark.parametrize("leave", ["닫기", "Escape"])
def test_the_list_shows_what_was_imported_however_the_window_is_closed(fleet, make_page, leave):
    page = on_assets(make_page(), fleet)
    search = page.get_by_role("searchbox", name="자산 검색")
    search.fill("NEW-")
    expect(page.locator("#app .empty")).to_be_visible()
    dialog = choose_csv(page, "asset_no,kind\r\nNEW-1,physical\r\n")
    save(dialog).click()
    expect(saved(dialog)).to_be_visible()
    if leave == "Escape":
        page.keyboard.press("Escape")
    else:
        dialog.get_by_role("button", name=leave).click()
    expect(page.get_by_role("status").filter(has_text="CSV 자산 정보를 반영했습니다.")).to_be_visible()
    expect(page.get_by_role("link", name="NEW-1", exact=True)).to_be_visible()
    expect(search).to_have_value("NEW-")                              # 가져오기 전에 친 검색어
    assert hash_query(page) == {"q": ["NEW-"]}


def test_a_file_older_than_the_ledger_does_not_undo_someone_elses_change(fleet, make_page):
    page = on_assets(make_page(), fleet)
    rows = exported(page)
    asset = ledger(fleet)["P-1"]
    fleet.call(f"/v1/assets/{asset['id']}", "PUT", {"asset_no": "P-1", "kind": "physical", "serial": "SN-1", "primary_owner": "동료가 바꾼 담당자"})
    pick(rows, "P-1").update(note="옛 파일에서 고침")
    dialog = choose_csv(page, as_csv(rows))
    expect(dialog.get_by_role("alert")).to_contain_text("P-1: 파일을 내려받은 뒤에 대장에서 바뀐 자산입니다. CSV 를 다시 내려받아 고치거나 이 행을 빼고 올려 주세요.")
    expect(save(dialog)).to_be_disabled()
    assert ledger(fleet)["P-1"]["primary_owner"] == "동료가 바꾼 담당자"


def test_a_server_can_be_registered_by_filling_in_its_row(fleet, make_page):
    """등록하지 않은 서버의 행에 번호와 구분을 적고 서버 ID 를 옮겨 적는다. 적은 연결을 말없이 버리면 어느 서버인지 모르는 자산이 된다."""
    page = on_assets(make_page(), fleet)
    rows = exported(page)
    server = next(row for row in rows if not row["asset_no"])
    server.update(asset_no="P-9", kind="physical", host_id=server["collected_host_id"])
    dialog = choose_csv(page, as_csv(rows))
    expect(tally(dialog)).to_contain_text("추가 1개")
    assert ["수집 호스트", "h-new"] in planned(dialog)["P-9"][2]
    save(dialog).click()
    expect(saved(dialog)).to_contain_text("완료: 추가 1개")
    assert ledger(fleet)["P-9"]["host_id"] == "h-new"


def test_a_row_with_values_but_no_number_is_not_dropped_silently(fleet, make_page):
    page = on_assets(make_page(), fleet)
    rows = exported(page)
    next(row for row in rows if not row["asset_no"]).update(primary_owner="번호를 빠뜨림")
    dialog = choose_csv(page, as_csv(rows))
    expect(dialog.get_by_role("alert")).to_contain_text("(자산번호 없음): 자산번호가 비어 있습니다. 번호를 적거나 이 행을 빼 주세요.")


# --- 직접 만든 파일 ---
def test_a_few_columns_are_enough_for_registered_assets(fleet, make_page):
    dialog = choose_csv(on_assets(make_page(), fleet), "자산번호,담당자(부)\r\nP-1,인프라팀\r\n")
    expect(tally(dialog)).to_contain_text("추가 0개 · 수정 1개")
    assert planned(dialog) == {"P-1": ("2", "수정", [["담당자(부)", "(빈 값)", "→", "인프라팀"]])}


def test_a_column_that_is_not_read_is_named(fleet, make_page):
    page = on_assets(make_page(), fleet)
    downloaded = as_csv(exported(page))
    dialog = choose_csv(page, "asset_no,담당자,위치,note,collected_ips,status\r\nP-1,이서연,3층,메모,10.0.0.9,linked\r\n")
    expect(dialog.get_by_text("읽지 않은 열: 담당자, 위치", exact=False)).to_be_visible()
    choose_csv(page, KOREAN.encode("utf-16"))
    expect(dialog.get_by_role("alert")).to_be_visible()
    expect(dialog.get_by_text("읽지 않은 열", exact=False)).to_have_count(0)      # 앞의 파일 이야기를 남기지 않는다
    choose_csv(page, downloaded)
    expect(tally(dialog)).to_be_visible()
    expect(dialog.get_by_text("읽지 않은 열", exact=False)).to_have_count(0)


def test_servers_that_are_not_registered_do_not_count_toward_the_limit(fleet, make_page):
    """서버가 5,000대를 넘으면 내보낸 파일의 행도 그만큼이다. 고친 행이 하나여도 올릴 수 있어야 한다."""
    servers = "".join(f",,web{number}\r\n" for number in range(5000))
    dialog = choose_csv(on_assets(make_page(), fleet), f"asset_no,note,collected_hostname\r\nP-1,고침\r\n{servers}")
    expect(tally(dialog)).to_contain_text("추가 0개 · 수정 1개 · 그대로 0개 · 건너뜀 5,000개")


@pytest.mark.parametrize("header, missing", [("자산 이름,구분", True), ("이름,종류", True), ("", True), ("자산번호,종류", False)])
def test_the_file_must_say_which_column_is_the_asset_number(fleet, make_page, header, missing):
    dialog = choose_csv(on_assets(make_page(), fleet), f"{header}\r\nP-1,물리\r\n" if header else "")
    alert = dialog.get_by_role("alert").filter(has_text="CSV 첫 줄에 asset_no(자산번호) 열이 없습니다. 'CSV 서식 다운로드'로 받은 파일의 열 이름을 그대로 쓰세요.")
    if missing:
        expect(alert).to_be_visible()
        expect(save(dialog)).to_be_disabled()
    else:
        expect(dialog.get_by_text(NOTHING)).to_be_visible()


# --- 고칠 곳을 알려 주기 ---
def test_every_problem_is_listed_on_its_own_line_with_the_row_number_of_the_spreadsheet(fleet, make_page):
    """엑셀의 행 번호는 빈 줄도 세고, 여러 줄인 칸은 한 행으로 센다."""
    page = on_assets(make_page(), fleet)
    dialog = choose_csv(page, 'asset_no,kind,ip,note\r\nP-1,physical,10.0.0.999,"두 줄\r\n비고"\r\n\r\nN-2,서버,,\r\nN-3,vm,::x,\r\n')
    alert = dialog.get_by_role("alert")
    expect(alert).to_contain_text("2행 P-1")
    lines = alert.inner_text().split("\n")
    assert [text.split(":")[0] for text in lines] == ["2행 P-1", "4행 N-2", "5행 N-3"], lines
    expect(save(dialog)).to_be_disabled()
    heights = alert.evaluate("el => [el.getBoundingClientRect().height, parseFloat(getComputedStyle(el).lineHeight)]")
    assert heights[0] > 2.5 * heights[1], f"줄마다 따로 보인다: {heights}"


@pytest.mark.parametrize("content, words", [
    ('asset_no,note\r\nP-1,"닫지 않음\r\n', "큰따옴표"), ("asset_no,note,note\r\nP-1,a,b\r\n", "'note' 열이 두 번"), ("asset_no,note\r\nP-1,a,b\r\n", "CSV 2행"),
], ids=["따옴표", "같은 열", "남는 칸"])
def test_a_file_that_is_not_a_table_is_refused_before_it_is_sent(fleet, make_page, content, words):
    page = on_assets(make_page(), fleet)
    sent = []
    page.on("request", lambda request: sent.append(request.url) if request.url.endswith("/import") else None)
    dialog = choose_csv(page, content)
    expect(dialog.get_by_role("alert")).to_contain_text(words)
    assert dialog.get_by_role("alert").inner_text().endswith("요.")
    expect(save(dialog)).to_be_disabled()
    assert sent == []


def test_blank_cells_beyond_the_columns_are_not_a_problem(fleet, make_page):
    """엑셀은 옆 칸을 썼다가 지우면 끝에 쉼표를 남긴다."""
    dialog = choose_csv(on_assets(make_page(), fleet), "asset_no,note\r\nP-1,메모,,\r\n")
    expect(tally(dialog)).to_contain_text("수정 1개")


def test_a_file_too_big_for_the_server_is_to_be_split(fleet, make_page):
    page = on_assets(make_page(), fleet)
    page.route("**/v1/assets/import", lambda route: route.fulfill(status=413, json={"detail": "요청 본문이 너무 큽니다."}))
    dialog = choose_csv(page, "asset_no,note\r\nP-1,a\r\n")
    expect(dialog.get_by_role("alert")).to_have_text("파일이 커서 서버가 받지 못했습니다. 행을 나눠 여러 번 올려 주세요.")


# --- 방식·순서 ---
def test_changing_the_method_checks_the_file_again(fleet, make_page):
    page = on_assets(make_page(), fleet)
    dialog = choose_csv(page, "asset_no,kind\r\nN-1,physical\r\n")
    expect(tally(dialog)).to_contain_text("추가 1개")
    dialog.get_by_label("가져오기 방식").select_option("update")
    expect(dialog.get_by_role("alert")).to_contain_text("대장에 없는 자산번호입니다")
    expect(save(dialog)).to_be_disabled()
    dialog.get_by_label("가져오기 방식").select_option("insert")
    expect(tally(dialog)).to_contain_text("추가 1개")
    save(dialog).click()
    expect(saved(dialog)).to_contain_text("완료: 추가 1개")
    assert "N-1" in ledger(fleet)


def test_a_late_answer_about_the_previous_file_is_not_shown(fleet, make_page):
    page, held = on_assets(make_page(), fleet), []
    page.route("**/v1/assets/import", lambda route: held.append(route) if "먼저 고른 파일" in (route.request.post_data or "") else route.continue_())
    dialog = choose_csv(page, "asset_no,note\r\nP-1,먼저 고른 파일\r\n")
    expect(dialog.get_by_role("status")).to_contain_text("확인하는 중")
    expect(save(dialog)).to_be_disabled()
    choose_csv(page, "asset_no,note\r\nP-1,나중 파일\r\n")
    expect(dialog.locator("tbody tr")).to_contain_text("나중 파일")
    with page.expect_response("**/v1/assets/import"):
        held[0].continue_()
    page.wait_for_timeout(100)
    expect(dialog.locator("tbody tr")).to_contain_text("나중 파일")


def test_the_same_file_can_be_chosen_again_after_fixing_it(fleet, make_page):
    """브라우저는 같은 파일을 다시 고르면 알리지 않는다. 고르는 창을 열 때 비워 두어야 고친 파일을 읽는다."""
    page = on_assets(make_page(), fleet)
    dialog = choose_csv(page, "asset_no,ip\r\nP-1,틀린 주소\r\n")
    expect(dialog.get_by_role("alert")).to_contain_text("관리 IP")
    chooser_input = dialog.get_by_label("자산 CSV 파일")
    with page.expect_file_chooser():
        chooser_input.click()
    assert chooser_input.evaluate("el => el.files.length") == 0


# --- 연결이 끊겼을 때 ---
def test_a_check_that_could_not_reach_the_server_can_be_tried_again(fleet, make_page):
    page = on_assets(make_page(), fleet)
    page.route("**/v1/assets/import", lambda route: route.abort())
    dialog = choose_csv(page, "asset_no,note\r\nP-1,메모\r\n")
    expect(dialog.get_by_role("alert")).to_contain_text("서버에 연결할 수 없습니다")
    expect(save(dialog)).to_be_disabled()
    page.unroute("**/v1/assets/import")
    dialog.get_by_role("button", name="다시 확인").click()
    expect(tally(dialog)).to_contain_text("수정 1개")
    expect(dialog.get_by_role("alert")).to_have_count(0)


@pytest.mark.parametrize("check_again", [True, False])
def test_when_the_answer_is_lost_the_user_can_see_whether_it_was_saved(fleet, make_page, check_again):
    """큰 파일은 앞단의 시간 제한에 걸려 끊겨도 서버는 끝까지 저장한다."""
    page = on_assets(make_page(), fleet)
    dialog = choose_csv(page, "asset_no,kind\r\nN-1,physical\r\n")
    expect(tally(dialog)).to_contain_text("추가 1개")

    def lose_the_answer(route):
        route.fetch()
        route.abort()

    page.route("**/v1/assets/import", lose_the_answer, times=1)
    save(dialog).click()
    expect(dialog.get_by_role("alert")).to_contain_text("저장됐는지 알 수 없습니다. '다시 확인'을 눌러 남은 변경이 있는지 보세요.")
    if check_again:
        dialog.get_by_role("button", name="다시 확인").click()
        expect(dialog.get_by_text(NOTHING)).to_be_visible()
    dialog.get_by_role("button", name="취소").click()
    expect(page.get_by_role("link", name="N-1", exact=True)).to_be_visible()
    expect(page.get_by_text("CSV 자산 정보를 반영했습니다.")).to_have_count(0)      # 확인하지 못한 것을 했다고 하지 않는다


# --- 엑셀의 한국어 형식 ---
KOREAN = "자산번호,구분,호스트명,비고,담당자(정),담당자(부)\r\nKR-1,물리,db-kr1.corp.example,서울 전산실 3층,김민수,뷁훑\r\n"     # 뷁·훑은 옛 EUC-KR 에는 없고 엑셀이 쓰는 CP949 에만 있다


@pytest.mark.parametrize("encoding", ["cp949", "utf-8", "utf-8-sig"])
def test_a_korean_csv_is_saved_as_written_whatever_excel_format_it_used(fleet, make_page, encoding):
    dialog = choose_csv(on_assets(make_page(), fleet), KOREAN.encode(encoding))
    expect(dialog.locator("tbody tr")).to_contain_text("뷁훑")
    guessed = dialog.get_by_role("status").filter(has_text="한국어 엑셀의 기본 형식(CP949)으로 읽었습니다. 아래에서 한글이 맞는지 확인하세요.")
    expect(guessed).to_have_count(1 if encoding == "cp949" else 0)        # 짐작해서 읽었을 때만 확인을 부탁한다
    save(dialog).click()
    expect(saved(dialog)).to_contain_text("완료: 추가 1개")
    asset = ledger(fleet)["KR-1"]
    assert (asset["note"], asset["primary_owner"], asset["secondary_owner"]) == ("서울 전산실 3층", "김민수", "뷁훑")


def test_a_utf8_file_is_not_mistaken_for_the_korean_format(fleet, make_page):
    """영문 자료의 ü(C3 BC)는 CP949 로도 읽히는 바이트다."""
    dialog = choose_csv(on_assets(make_page(), fleet), "asset_no,kind,primary_owner\r\nKR-8,physical,Jürgen\r\n")
    expect(dialog.locator("tbody tr")).to_contain_text("Jürgen")


@pytest.mark.parametrize("content", [
    KOREAN.encode("utf-16"),
    "asset_no,kind\r\nKR-9,physical\r\n".encode("utf-16-le"),            # 한글이 없으면 바이트만으로는 UTF-8 로도 읽힌다
    KOREAN.encode("utf-8") + b"\xff",
], ids=["utf-16", "utf-16-without-bom", "broken-utf-8"])
def test_a_file_that_cannot_be_read_is_refused_with_a_way_out(fleet, make_page, content):
    dialog = choose_csv(on_assets(make_page(), fleet), content)
    expect(dialog.get_by_role("alert")).to_have_text("파일의 글자를 읽을 수 없습니다. 엑셀에서 'CSV UTF-8(쉼표로 분리)' 형식으로 저장한 뒤 다시 선택하세요.")
    expect(save(dialog)).to_be_disabled()


# --- 보기 ---
HOSTILE = '<img src=x onerror="document.title=1">'


@pytest.mark.parametrize("width, scheme", [(1360, "light"), (390, "dark")])
def test_the_dialog_stays_readable_with_hostile_values(fleet, make_page, width, scheme):
    page = on_assets(make_page(width=width, scheme=scheme), fleet)
    rows = [{"asset_no": "P-1", "kind": "physical", "note": f"{HOSTILE}\n\"따옴표\"\n{'가나다' * 100}", "primary_owner": "x" * 128},
            {"asset_no": "N" * 64, "kind": "physical", "note": "", "primary_owner": HOSTILE}]
    dialog = choose_csv(page, as_csv([{**row, "u" * 300: "x", HOSTILE: "y"} for row in rows]))
    expect(tally(dialog)).to_contain_text("추가 1개 · 수정 1개")
    assert page.locator("dialog img").count() == 0
    box = dialog.bounding_box()
    assert box["x"] >= 0 and box["x"] + box["width"] <= width
    assert dialog.evaluate("el => el.scrollWidth <= el.clientWidth"), "가로로 넘치는 표는 표 안에서만 민다"
    if width == 1360:
        assert dialog.locator(".scroll").evaluate("el => el.scrollWidth <= el.clientWidth"), "넓은 화면에서는 긴 값도 칸 안에서 줄을 바꾼다"
    assert_usable(page)
    save(dialog).click()
    expect(saved(dialog)).to_be_visible()
    assert_usable(page)


def test_only_an_administrator_can_import(fleet, make_page):
    page = on_assets(make_page(token="rd"), fleet)
    button = page.get_by_role("button", name="CSV 가져오기")
    expect(button).to_be_disabled()
    expect(button).to_have_attribute("title", "관리자 권한으로 로그인해야 합니다")


def test_the_template_lists_every_column_that_is_read(fleet, make_page):
    page = on_assets(make_page(), fleet)
    columns = list(exported(page)[0])
    page.get_by_role("button", name="CSV 가져오기").click()
    with page.expect_download() as download:
        page.get_by_role("button", name="CSV 서식 다운로드").click()
    template = Path(download.value.path()).read_text("utf-8-sig").strip().split(",")
    assert template == columns[:columns.index("revision")]
