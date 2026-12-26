"""자산과 서버의 연결: 무엇을 근거로 이었는지, 왜 잇지 않았는지, 지정한 서버가 없어졌는지, 대장과 수집값이 무엇이 다른지."""
from __future__ import annotations

import re

import pytest

from tests.server.conftest import hw, iface
from tests.ui.browser import cut_words, expect, open_route, pick, spilled_cells
from tests.ui.checks import assert_usable
from tests.ui.fleet import running_fleet
from tests.ui.site import RD

HOSTILE = "<img src=x onerror=alert(1)>\"'&" + "가나다" * 20
WIDEST = {"asset_no": "P-" + "9" * 62, "serial": "S" * 128, "hostname": "h" * 255, "domain": "d" * 255, "ip": "2001:db8:1111:2222:3333:4444:5555:6666",
          "note": "가" * 500, "primary_owner": "나" * 128, "secondary_owner": "w" * 128}    # 띄어쓰기 없이 한도까지 채운 값
NOTE = "서울 3층\n랙 A3, 위에서 둘째"


@pytest.fixture(scope="module")
def fleet(tmp_path_factory):
    with running_fleet(tmp_path_factory.mktemp("links")) as running:
        def server(host_id, hostname, serial="", fqdn="", addresses=(), **values):
            interfaces = [iface(name, addresses=(f"{address}/24",)) for name, address in addresses]
            running.report(host_id, hostname, hardware=hw("physical", serial, fqdn), interfaces=interfaces, **values)
        server("h-new", "new01", "SN-NEW", addresses=[("eth0", "10.0.0.9")])
        server("h-shared-1", "vm01", addresses=[("eth0", "10.0.2.15")])
        server("h-shared-2", HOSTILE, addresses=[("eth0", "10.0.2.15")])
        server("h-docker", "app01", "SN-APP", addresses=[("docker0", "172.17.0.1"), ("eth0", "10.0.0.7")])
        server("h-v6", "six01", addresses=[("docker0", "172.17.0.1"), ("eth0", "2001:db8::7")])
        server("h-domain", "web01.b.example.com", "sn 0001", addresses=[("eth0", "10.0.0.11")])
        server("h-korean", "서버실-관리 PC", addresses=[("이더넷", "10.0.0.12")])
        server("h-widest", WIDEST["hostname"], WIDEST["serial"], addresses=[("eth0", WIDEST["ip"])])
        for host_id in ("gone", "gone-too"):
            server(host_id, f"{host_id}01", addresses=[("eth0", "10.0.9.1")])
        assets = [
            {"asset_no": "P-old", "serial": "SN-OLD", "hostname": "old01", "ip": "10.0.0.9"},
            {"asset_no": "P-nat", "ip": "10.0.2.15"},
            {"asset_no": "P-gone", "host_id": "gone", "note": NOTE},
            {"asset_no": "P-gone-too", "host_id": "gone-too"},
            {"asset_no": "P-domain", "serial": "SN-0001", "hostname": "WEB01", "domain": "a.example.com", "ip": "10.0.0.11"},
            {"asset_no": "P-app", "hostname": "app01"},
            WIDEST,
        ]
        running.ids = {}
        for asset in assets:
            running.ids[asset["asset_no"]] = running.call("/v1/assets", "POST", {"kind": "physical", **asset})["id"]
        for host_id in ("gone", "gone-too"):
            running.call(f"/v1/hosts/{host_id}", "DELETE")
        yield running


def detail(fleet, number: str) -> str:
    return f"#/assets/{fleet.ids[number]}"


def edit(fleet, number: str) -> str:
    return f"{detail(fleet, number)}/edit"


def row_of(page, number: str):
    return page.locator("tbody tr", has=page.get_by_role("link", name=number, exact=True))


def host_choice(page):
    return page.get_by_role("combobox", name="수집 호스트 지정", exact=True)


def field(page, title: str):
    """상세·편집의 이름표 옆 값"""
    return page.locator("dl.kv dt", has_text=re.compile(f"^{re.escape(title)}$")).locator("xpath=following-sibling::dd[1]").first


def linked(fleet, number: str) -> dict:
    row = fleet.call(f"/v1/assets/{fleet.ids[number]}")
    return {key: row[key] for key in ("status", "host_id", "match_by")}


# --- IP 만 같은 서버 ---

def test_a_server_that_only_shares_the_ip_is_named_but_not_linked(fleet, make_page):
    page = make_page()
    open_route(page, fleet.base, "#/assets")
    expect(row_of(page, "P-old")).to_contain_text("미수집")
    expect(row_of(page, "P-old")).to_contain_text("IP 만 같은 서버 있음")
    expect(row_of(page, "P-gone")).not_to_contain_text("IP 만 같은 서버")

    open_route(page, fleet.base, detail(fleet, "P-old"))
    shown = field(page, "수집 호스트")
    expect(shown).to_contain_text("연결된 수집 호스트가 없습니다")
    expect(shown).to_contain_text("IP 만 같은 서버: new01")
    expect(shown).to_contain_text("시리얼이나 호스트명이 다르거나 여러 곳에서 함께 쓰는 IP 라서 자동으로 연결하지 않았습니다")
    expect(shown.get_by_role("link", name="new01")).to_have_attribute("href", re.compile(r"^#/hosts/h-new\?return="))
    assert linked(fleet, "P-old") == {"status": "uncollected", "host_id": None, "match_by": None}


def test_every_server_that_shares_the_address_is_named(fleet, make_page):
    page = make_page()
    open_route(page, fleet.base, detail(fleet, "P-nat"))
    links = field(page, "수집 호스트").get_by_role("link")
    assert sorted(links.all_inner_texts()) == sorted(["vm01", HOSTILE])


def test_the_named_server_can_be_chosen_in_the_editor(fleet, make_page):
    page = make_page()
    open_route(page, fleet.base, edit(fleet, "P-nat"))
    expect(field(page, "수집 호스트")).to_contain_text("IP 만 같은 서버: ")
    pick(page, "수집 호스트 지정", "vm01 (10.0.2.15)")
    page.get_by_role("button", name="저장", exact=True).click()
    expect(page.get_by_role("status").filter(has_text="자산 정보를 저장했습니다.")).to_be_visible()
    assert linked(fleet, "P-nat") == {"status": "linked", "host_id": "h-shared-1", "match_by": "explicit"}
    open_route(page, fleet.base, detail(fleet, "P-nat"))
    expect(field(page, "수집 호스트")).to_have_text("vm01 · 연결 근거: 수동 지정")
    fleet.call(f"/v1/assets/{fleet.ids['P-nat']}", "PUT", {"asset_no": "P-nat", "kind": "physical", "ip": "10.0.2.15"})


# --- 지정한 서버가 삭제된 자산 ---

def test_an_asset_whose_server_was_deleted_can_be_changed_and_stays_assigned(fleet, make_page):
    page = make_page()
    open_route(page, fleet.base, "#/assets")
    expect(row_of(page, "P-gone")).to_contain_text("지정한 서버 삭제됨")
    expect(row_of(page, "P-old")).not_to_contain_text("삭제됨")
    open_route(page, fleet.base, detail(fleet, "P-gone"))
    expect(field(page, "수집 호스트")).to_contain_text("지정한 서버 gone01 이(가) 삭제됐습니다. 다시 수집되면 그대로 이어집니다")

    open_route(page, fleet.base, edit(fleet, "P-gone"))
    expect(host_choice(page)).to_contain_text("gone01 (삭제된 서버)")
    page.get_by_label("담당자(정)").fill("이서연")
    page.get_by_role("button", name="저장", exact=True).click()
    expect(page.get_by_role("status").filter(has_text="자산 정보를 저장했습니다.")).to_be_visible()
    saved = fleet.call(f"/v1/assets/{fleet.ids['P-gone']}")["asset"]
    assert (saved["primary_owner"], saved["host_id"], saved["note"]) == ("이서연", "gone", NOTE)

    fleet.report("gone", "gone01")
    open_route(page, fleet.base, detail(fleet, "P-gone"))
    expect(field(page, "수집 호스트")).to_have_text("gone01 · 연결 근거: 수동 지정")
    fleet.call("/v1/hosts/gone", "DELETE")


def test_the_deleted_server_can_be_replaced_or_chosen_again(fleet, make_page):
    page = make_page()
    open_route(page, fleet.base, edit(fleet, "P-gone-too"))
    host_choice(page).click()
    page.get_by_role("option", name=re.compile("^six01 ")).click()
    pick(page, "수집 호스트 지정", "gone-too01 (삭제된 서버)")            # 다른 것을 골라 봤다가 되돌릴 수 있다
    expect(host_choice(page)).to_contain_text("gone-too01 (삭제된 서버)")
    pick(page, "수집 호스트 지정", "자동 연결(시리얼·호스트명·IP)")
    page.get_by_role("button", name="저장", exact=True).click()
    expect(page.get_by_role("status").filter(has_text="자산 정보를 저장했습니다.")).to_be_visible()
    assert fleet.call(f"/v1/assets/{fleet.ids['P-gone-too']}")["asset"]["host_id"] is None


# --- 비고의 줄 ---

def test_a_note_keeps_its_lines_when_it_is_shown_and_edited(fleet, make_page):
    page = make_page()
    open_route(page, fleet.base, detail(fleet, "P-gone"))
    assert field(page, "비고").inner_text() == NOTE
    open_route(page, fleet.base, edit(fleet, "P-gone"))
    note = page.get_by_label("비고")
    expect(note).to_have_value(NOTE)
    note.press("End")
    note.press("Control+End")
    note.press("Enter")
    note.press_sequentially("전원 이중화")
    page.get_by_role("button", name="저장", exact=True).click()
    expect(page.get_by_role("status").filter(has_text="자산 정보를 저장했습니다.")).to_be_visible()
    assert fleet.call(f"/v1/assets/{fleet.ids['P-gone']}")["asset"]["note"] == f"{NOTE}\n전원 이중화"


# --- 대장과 수집값의 비교 ---

def compared(page) -> dict[str, list[str]]:
    """항목 → [대장 값, 수집 값, 판정]"""
    rows = page.locator(".cmp-table tbody tr")
    return {row.locator("th").inner_text(): row.locator("td").all_inner_texts()[:3] for row in rows.all()}


def test_the_comparison_agrees_with_the_mismatch_badge(fleet, make_page):
    """시리얼은 띄어쓰기와 대소문자가 달라도 같은 것이고, 첫 이름이 같아도 도메인이 다르면 다른 서버일 수 있다."""
    page = make_page()
    open_route(page, fleet.base, "#/assets")
    expect(row_of(page, "P-domain").locator(".flag-badges")).to_have_text("호스트명 불일치")
    expect(page.locator(".notice", has_text="대장 값과 수집된 값이 다른 자산")).to_contain_text("구분 0건 · 시리얼 0건 · 호스트명 1건 · IP 0건")

    open_route(page, fleet.base, edit(fleet, "P-domain"))
    assert compared(page) == {
        "구분": ["물리", "물리", "일치"], "시리얼": ["SN-0001", "sn 0001", "일치"],
        "호스트명": ["WEB01", "web01.b.example.com", "다름"], "도메인": ["a.example.com", "읽지 못함", "수집값 없음"],
        "IP": ["10.0.0.11", "10.0.0.11", "일치"]}


def test_a_value_that_is_not_saved_yet_is_judged_when_it_is_saved(fleet, make_page):
    page = make_page()
    open_route(page, fleet.base, edit(fleet, "P-domain"))
    hostname = page.get_by_role("textbox", name="호스트명")
    hostname.fill("web01.b.example.com")
    assert compared(page)["호스트명"] == ["web01.b.example.com (저장 전)", "web01.b.example.com", "일치"]
    hostname.fill("web01")
    assert compared(page)["호스트명"] == ["web01 (저장 전)", "web01.b.example.com", "저장하면 판정"]
    hostname.fill("")
    assert compared(page)["호스트명"] == ["- (저장 전)", "web01.b.example.com", "대장 비어 있음"]


# --- 서버 안에서만 쓰는 주소 ---

@pytest.mark.parametrize("host_id, address", [("h-docker", "10.0.0.7"), ("h-v6", "2001:db8::7")])
def test_an_address_used_only_inside_the_server_is_not_filled_in_as_the_management_ip(fleet, make_page, host_id, address):
    page = make_page()
    open_route(page, fleet.base, f"#/assets/new?host={host_id}")
    expect(page.get_by_label("관리 IP")).to_have_value(address)


def test_an_address_used_only_inside_the_server_is_not_offered_in_the_comparison(fleet, make_page):
    page = make_page()
    open_route(page, fleet.base, edit(fleet, "P-app"))
    assert compared(page)["IP"] == ["-", "10.0.0.7", "대장 비어 있음"]
    page.get_by_role("button", name="IP 수집값 적용").click()
    expect(page.get_by_label("관리 IP")).to_have_value("10.0.0.7")


# --- 그대로 등록 ---

def test_a_server_with_a_korean_name_is_registered_with_the_values_that_were_filled_in(fleet, make_page):
    page = make_page()
    open_route(page, fleet.base, "#/hosts/h-korean")
    page.get_by_role("button", name="자산으로 등록").click()
    expect(page.get_by_label("호스트명")).to_have_value("서버실-관리 PC")
    page.get_by_label("자산번호 *").fill("P-korean")
    page.get_by_role("button", name="저장", exact=True).click()
    expect(page.get_by_role("status").filter(has_text="자산 정보를 저장했습니다.")).to_be_visible()
    [registered] = [row for row in fleet.call("/v1/assets") if row["asset"] and row["asset"]["asset_no"] == "P-korean"]
    assert (registered["asset"]["hostname"], registered["asset"]["ip"], registered["host_id"]) == ("서버실-관리 PC", "10.0.0.12", "h-korean")


# --- 다른 사람이 함께 고친 자산 ---

def test_the_conflict_names_the_servers_and_assets_instead_of_their_keys(fleet, make_page):
    page = make_page()
    asset_id = fleet.call("/v1/assets", "POST", {"asset_no": "V-conflict", "kind": "virtual", "note": NOTE})["id"]
    open_route(page, fleet.base, f"#/assets/{asset_id}/edit")
    page.get_by_role("combobox", name="상위 호스트", exact=True).click()
    page.get_by_role("option", name=re.compile("^P-old · ")).click()
    fleet.call(f"/v1/assets/{asset_id}", "PUT", {"asset_no": "V-conflict", "kind": "virtual", "note": "부산 1층\n랙 B1", "host_id": "h-v6"})
    page.get_by_role("button", name="저장", exact=True).click()
    dialog = page.get_by_role("dialog", name="자산이 다른 사용자에 의해 변경됨")
    expect(dialog).to_be_visible()
    shown = {row.locator("th").inner_text(): row.locator("td").all_inner_texts() for row in dialog.locator("tbody tr").all()}
    assert shown["상위 자산"] == ["-", "-", "P-old", "내 입력 유지"]
    assert shown["수집 호스트"] == ["-", "six01", "-", "최신값 유지"]
    assert shown["구분"] == ["VM", "VM", "VM", "변경 없음"]
    assert shown["비고"] == [NOTE, "부산 1층\n랙 B1", NOTE, "최신값 유지"]
    dialog.get_by_role("button", name="선택한 값으로 저장").click()
    expect(page.get_by_role("status").filter(has_text="자산 정보를 저장했습니다.")).to_be_visible()
    saved = fleet.call(f"/v1/assets/{asset_id}")["asset"]
    assert (saved["parent_asset_id"], saved["host_id"], saved["note"]) == (fleet.ids["P-old"], "h-v6", "부산 1층\n랙 B1")
    fleet.call(f"/v1/assets/{asset_id}", "DELETE")


def test_a_save_whose_answer_was_lost_is_finished_by_another_try(fleet, make_page):
    """저장은 됐고 답만 잃었다. 다시 누르면 다른 사용자가 바꿨다고 하지 않고 저장을 마친다."""
    page = make_page()
    asset_id = fleet.call("/v1/assets", "POST", {"asset_no": "P-lost-answer", "kind": "physical"})["id"]
    open_route(page, fleet.base, f"#/assets/{asset_id}/edit")
    for label, value in (("비고", NOTE), ("도메인", "Corp.Example.com."), ("관리 IP", "2001:DB8:0::5")):    # 서버가 다듬어 저장한다
        page.get_by_label(label).fill(value)
    page.route(f"**/v1/assets/{asset_id}", lambda route: (route.fetch(), route.abort()), times=1)
    save = page.get_by_role("button", name="저장", exact=True)
    save.click()
    expect(page.get_by_role("alert").filter(has_text="서버에 연결할 수 없습니다")).to_be_visible()
    save.click()
    expect(page.get_by_role("status").filter(has_text="자산 정보를 저장했습니다.")).to_be_visible()
    expect(page.get_by_role("dialog")).to_have_count(0)
    assert fleet.call(f"/v1/assets/{asset_id}")["asset"]["note"] == NOTE
    fleet.call(f"/v1/assets/{asset_id}", "DELETE")


# --- 어느 역할과 너비로도 쓸 수 있다 ---

@pytest.mark.parametrize("token", ["adm", RD])
@pytest.mark.parametrize("width", [390, 1360])
def test_the_screens_stay_usable_with_hostile_names(fleet, make_page, width, token):
    page = make_page(token=token, width=width)
    tabs = [f"{detail(fleet, WIDEST['asset_no'])}?tab={tab}" for tab in ("overview", "software", "network", "cves", "history")]
    for route in ("#/assets", detail(fleet, "P-nat"), edit(fleet, "P-nat"), detail(fleet, "P-gone"), edit(fleet, "P-gone"), edit(fleet, "P-domain"),
                  *tabs, edit(fleet, WIDEST["asset_no"])):
        open_route(page, fleet.base, route)
        assert_usable(page)
        assert spilled_cells(page) == [], route
        assert page.locator("#app img").count() == 0


def heights(page) -> list[tuple[str, int]]:
    return [tuple(row) for row in page.evaluate("() => [...document.querySelectorAll('#app tbody tr')].map((row) => [row.innerText, row.offsetHeight])")]


TWO_LINES = 62


def test_the_list_keeps_two_lines_a_row(fleet, make_page):
    page = make_page()
    open_route(page, fleet.base, "#/assets")
    rows = heights(page)
    ordinary = [(text, height) for text, height in rows if HOSTILE not in text and WIDEST["hostname"] not in text]
    assert len(rows) - len(ordinary) == 2           # 두 줄에 담을 수 없는 이름은 자르지 않고 줄을 바꾼다
    assert [row for row in ordinary if row[1] > TWO_LINES] == []


def test_ordinary_values_fit_a_laptop(fleet, make_page):
    """시리얼·도메인·담당자·상위 호스트가 모두 있고 대장과 수집값이 둘 어긋나도, 1360px 에서 표를 옆으로 밀지 않는다."""
    def server(name, address, **hardware):
        fleet.report(name, interfaces=[iface(addresses=(f"{address}/24",))], **hardware)
    server("fit1005.corp.example", "10.20.0.200", hardware=hw("physical", "VMware-56 4d 01 7e 1a 2b 3c 4d-5e 6f"))
    server("fit1099.corp.example", "10.20.0.10", hardware=hw("virtual"))
    server("fit2005.corp.example", "10.20.0.120")
    server("fit3005.corp.example", "10.20.0.130")
    owners = {"domain": "corp.example", "primary_owner": "engineering", "secondary_owner": "database"}
    parent = fleet.call("/v1/assets", "POST", {"asset_no": "P-1005", "kind": "physical", "hostname": "fit1005", **owners})["id"]
    fleet.call("/v1/assets", "POST", {"asset_no": "V-2005", "kind": "virtual", "hostname": "fit2005", "parent_asset_id": parent, **owners})
    fleet.call("/v1/assets", "POST", {"asset_no": "P-1099", "kind": "physical", "hostname": "fit1099", "ip": "10.99.99.99", **owners})
    page = make_page()
    open_route(page, fleet.base, "#/assets?q=corp.example")
    expect(row_of(page, "P-1099").locator(".flag-badges")).to_have_text("구분, IP 불일치")
    expect(row_of(page, "V-2005")).to_contain_text("P-1005 fit1005.corp.example")
    rows = heights(page)
    assert len(rows) == 4 and [row for row in rows if row[1] > TWO_LINES] == []
    assert page.locator("#app .scroll").evaluate("(box) => box.scrollWidth - box.clientWidth") == 0
    assert cut_words(page.locator("#app tbody td.asset-parent")) == []
