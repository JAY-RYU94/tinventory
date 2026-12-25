"""네트워크 화면: 서버 안에서만 쓰는 주소를 충돌과 가려 보여 주고, 어떤 길이의 대역에도 지역명을 붙인다."""
from __future__ import annotations

import ipaddress

import pytest
from tests.server.conftest import iface
from tests.ui.browser import expect, open_route
from tests.ui.fleet import assert_usable, running_fleet
from tests.ui.site import RD

RANGES = "/v1/network/ip-ranges"
SHORTENED = "vEthernet (Intel(R) Ethernet 10G 2P X550-t Adapter - Vi~0A1B2C3D"


@pytest.fixture(scope="module")
def fleet(tmp_path_factory):
    with running_fleet(tmp_path_factory.mktemp("network")) as fleet:
        docker = iface("docker0", addresses=("172.17.0.1/16",), state="down")
        fleet.report("web01", interfaces=[iface("eth0", addresses=("192.168.30.70/26", "2001:db8:5::7/64")), docker])
        fleet.report("web02", interfaces=[iface("eth0", addresses=("10.20.5.7/22",)), docker])
        fleet.report("vip01", interfaces=[iface("eth0", addresses=("10.20.9.9/24",)), docker])
        fleet.report("vip02", interfaces=[iface("ens192", addresses=("10.20.9.9/24",)), iface(SHORTENED, addresses=("10.99.0.1/24",), state="testing")])
        yield fleet


@pytest.fixture(autouse=True)
def no_ranges(fleet):
    yield
    fleet.call(RANGES, "PUT", {"rules": [], "expected_revision": fleet.call(RANGES)["revision"]})


def label(fleet, **rules: str) -> None:
    """지역명=대역 으로 등록해 둔다."""
    fleet.call(RANGES, "PUT", {"expected_revision": fleet.call(RANGES)["revision"],
                               "rules": [{"label": name, "cidr": cidr} for name, cidr in rules.items()]})


def addresses(page) -> dict[tuple[str, str], dict[str, str]]:
    """(서버, 주소)마다 그 행의 칸들."""
    rows = {}
    for group in page.locator("details.server-group").all():
        titles = [title.strip() for title in group.locator("thead th").all_inner_texts()]
        for row in group.locator("tbody tr").all():
            cells = dict(zip(titles, (cell.strip() for cell in row.locator("td").all_inner_texts())))
            rows[group.get_attribute("data-host-id"), cells["IP"].partition("/")[0]] = cells
    return rows


def open_ranges(page, fleet):
    open_route(page, fleet.base, "#/network", expand_inventory=False)
    page.get_by_role("button", name="IP 대역 설정").click()
    dialog = page.get_by_role("dialog")
    expect(dialog.get_by_label("IP 대역", exact=True)).to_be_visible()
    return dialog


# --- 서버 안에서만 쓰는 주소 ---

def test_an_address_used_only_inside_the_servers_is_marked_and_is_not_a_conflict(fleet, make_page):
    page = make_page(token=RD)
    label(fleet, 도커=("172.17.0.0/16"), 사내=("10.0.0.0/8"))
    open_route(page, fleet.base, "#/network")
    expect(page.locator(".conflict-notice")).to_contain_text("IP 충돌 1건")
    expect(page.locator(".conflict-notice")).to_contain_text("10.20.9.9")
    rows = addresses(page)
    for host_id in ("web01", "web02", "vip01"):
        assert rows[host_id, "172.17.0.1"]["인터페이스"] == "docker0 내부용"
        assert rows[host_id, "172.17.0.1"]["지역"] == "-" and rows[host_id, "172.17.0.1"]["충돌"] == ""
    assert [key for key, cells in rows.items() if cells["충돌"]] == [("vip01", "10.20.9.9"), ("vip02", "10.20.9.9")]
    assert rows["web01", "192.168.30.70"]["지역"] == "미지정" and rows["web02", "10.20.5.7"]["지역"] == "사내"
    expect(page.get_by_text("서버 안에서만 쓰는 장치의 주소", exact=False)).to_contain_text("IP 충돌로 세지 않습니다")
    assert_usable(page)


def test_the_reason_is_shown_only_where_such_an_address_is(fleet, make_page):
    page = make_page()
    open_route(page, fleet.base, "#/network?host=vip02")
    assert set(addresses(page)) == {("vip02", "10.20.9.9"), ("vip02", "10.99.0.1")}
    expect(page.get_by_text("서버 안에서만 쓰는 장치의 주소", exact=False)).to_have_count(0)


def test_a_closed_server_is_previewed_by_an_address_that_others_can_reach(fleet, make_page):
    page = make_page()
    open_route(page, fleet.base, "#/network", expand_inventory=False)
    previews = {group.get_attribute("data-host-id"): group.locator(".row-preview").inner_text() for group in page.locator("details.server-group").all()}
    assert previews["web01"] == "192.168.30.70/26"                      # 172.17.0.1 이 먼저 오지만 어느 서버나 같다
    assert previews["web02"] == "10.20.5.7/22" and previews["vip01"].startswith("10.20.9.9/24")


def test_a_shortened_adapter_name_and_an_unknown_state_are_explained(fleet, make_page):
    page = make_page()
    open_route(page, fleet.base, "#/network?host=vip02")
    row = addresses(page)["vip02", "10.99.0.1"]
    assert row["인터페이스"] == f"{SHORTENED} (줄인 이름)" and row["상태"] == "알 수 없음"


# --- 지역 대역 ---

READABLE = ["10.20.4.0/22", "10.20.5.7/22", " 10.20.5.64/26 ", "10.20.5.7", "10.20.5.7/32", "10.0.0.0/8", "172.31.255.255/12", "0.0.0.0/0", "255.255.255.255/31",
            "2001:db8::/32", "2001:DB8:0:5::1/64", "2001:db8::7", "::/0", "::1/128", "fe80::1/10", "1:2:3:4:5:6:7:8/127", "1:0:0:2:0:0:0:3/126", "1:0:0:2:0:0:3:4/128",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/1", "0:1:2:3:4:5:6:7/128"]
UNREADABLE = ["10.20.4.0/33", "10.20.4/22", "10.20.4.256/24", "010.20.4.0/24", "10.20.4.0/", "10.20.4.0/-1", "10.20.4.0/22/1", "10.20.4.0/2a", "판교", "0x0a.1.2.3/8",
              "2001:db8::/129", "2001:db8:::/32", "2001::db8::1/64", "1:2:3:4:5:6:7/64", "12345::/16", "::1]#[/64", "::\t1/64", "[::1]/64"]


def test_the_preview_reads_a_range_exactly_as_the_server_will(fleet, make_page):
    page = make_page()
    dialog = open_ranges(page, fleet)
    entry, preview, submit = dialog.get_by_label("IP 대역", exact=True), dialog.locator(".ip-range-preview"), dialog.get_by_role("button", name="대역 등록")
    dialog.get_by_label("지역명", exact=True).fill("판교 A동")
    for text in READABLE:
        network = ipaddress.ip_network(text.strip(), strict=False)
        first, last = str(network[0]), str(network[-1])
        entry.fill(text)
        expect(preview.locator("strong")).to_have_text(first if first == last else f"{first} – {last}")
        expect(preview.locator("small")).to_have_text(network.with_prefixlen)
        expect(submit).to_be_enabled()
    for text in UNREADABLE:
        with pytest.raises(ValueError):
            ipaddress.ip_network(text, strict=False)
        entry.fill(text)
        expect(preview).to_contain_text("10.20.4.0/22 나 2001:db8::/32 처럼")
        expect(submit).to_be_disabled()
    assert page.problems == []


def test_a_range_of_any_length_names_the_addresses_in_it(fleet, make_page):
    page = make_page()
    dialog = open_ranges(page, fleet)
    for cidr, name in (("10.0.0.0/8", "사내"), ("10.20.5.7/22", "판교 A동"), ("192.168.30.64/26", "서울 관리망"), ("2001:db8:5::/48", "판교 IPv6")):
        dialog.get_by_label("IP 대역", exact=True).fill(cidr)
        dialog.get_by_label("지역명", exact=True).fill(name)
        dialog.get_by_role("button", name="대역 등록").click()
        expect(dialog.get_by_role("group", name="등록된 IP 대역").get_by_text(name, exact=True)).to_be_visible()
        expect(dialog.get_by_label("IP 대역", exact=True)).to_be_focused()                        # 이어서 다음 대역을 적는다
        expect(dialog.get_by_label("IP 대역", exact=True)).to_have_value("")
    listed = dialog.locator(".ip-range-row").all_inner_texts()
    assert [text.split("\n")[:3] for text in listed] == [
        ["사내", "10.0.0.0/8", "10.0.0.0 – 10.255.255.255"], ["판교 A동", "10.20.4.0/22", "10.20.4.0 – 10.20.7.255"],
        ["서울 관리망", "192.168.30.64/26", "192.168.30.64 – 192.168.30.127"],
        ["판교 IPv6", "2001:db8:5::/48", "2001:db8:5:: – 2001:db8:5:ffff:ffff:ffff:ffff:ffff"]]
    assert_usable(page)
    dialog.get_by_role("button", name="닫기").click()
    open_route(page, fleet.base, "#/network")
    rows = addresses(page)
    assert {key: cells["지역"] for key, cells in rows.items() if key[1] != "172.17.0.1"} == {
        ("web01", "192.168.30.70"): "서울 관리망", ("web01", "2001:db8:5::7"): "판교 IPv6", ("web02", "10.20.5.7"): "판교 A동",
        ("vip01", "10.20.9.9"): "사내", ("vip02", "10.20.9.9"): "사내", ("vip02", "10.99.0.1"): "사내"}


def test_editing_and_deleting_a_range_with_the_keyboard(fleet, make_page):
    page = make_page()
    label(fleet, 사내="10.0.0.0/8", 판교="10.20.4.0/22")
    dialog = open_ranges(page, fleet)
    dialog.get_by_role("button", name="판교 편집").press("Enter")
    entry = dialog.get_by_label("IP 대역", exact=True)
    expect(entry).to_be_focused()                                       # 대역이 많으면 입력칸이 목록 아래에 가려 있다
    expect(entry).to_have_value("10.20.4.0/22")
    entry.fill("10.20.4.0/23")
    page.keyboard.press("Enter")
    expect(dialog.get_by_role("status").filter(has_text="IP 지역 대역을 수정했습니다.")).to_be_visible()
    assert fleet.call(RANGES)["rules"] == [{"cidr": "10.0.0.0/8", "label": "사내"}, {"cidr": "10.20.4.0/23", "label": "판교"}]
    page.once("dialog", lambda asked: asked.accept())
    dialog.get_by_role("button", name="사내 삭제").press("Enter")
    expect(dialog.get_by_role("status").filter(has_text="IP 지역 대역을 삭제했습니다.")).to_be_visible()
    expect(entry).to_be_focused()
    assert fleet.call(RANGES)["rules"] == [{"cidr": "10.20.4.0/23", "label": "판교"}]
    assert page.problems == []


def test_a_range_that_is_already_there_is_pointed_out_before_saving(fleet, make_page):
    page = make_page()
    label(fleet, 판교="10.20.4.0/22", 서울="10.30.0.0/16")
    dialog = open_ranges(page, fleet)
    dialog.get_by_label("지역명", exact=True).fill("다른 이름")
    dialog.get_by_label("IP 대역", exact=True).fill("10.20.6.1/22")
    expect(dialog.locator(".ip-range-preview")).to_contain_text("‘판교’")
    expect(dialog.get_by_role("button", name="대역 등록")).to_be_disabled()
    dialog.get_by_role("button", name="판교 편집").click()                # 고치는 대역 자신과는 겹치지 않는다
    dialog.get_by_label("지역명", exact=True).fill("판교 A동")
    dialog.get_by_role("button", name="수정 저장").click()
    expect(dialog.get_by_role("status").filter(has_text="수정했습니다")).to_be_visible()
    assert fleet.call(RANGES)["rules"][1] == {"cidr": "10.20.4.0/22", "label": "판교 A동"}


@pytest.mark.parametrize("theirs", [{"서울": "10.30.0.0/16"}, {"판교": "10.20.4.0/22", "서울": "10.30.0.0/16"}])
def test_what_was_typed_survives_another_administrators_change(fleet, make_page, theirs):
    """다른 관리자가 먼저 저장했으면 최신 목록을 불러오고, 적던 것은 다시 적지 않게 한다."""
    page = make_page()
    label(fleet, 판교="10.20.4.0/22")
    dialog = open_ranges(page, fleet)
    dialog.get_by_role("button", name="판교 편집").click()
    dialog.get_by_label("지역명", exact=True).fill("판교 A동")
    label(fleet, **theirs)
    dialog.get_by_role("button", name="수정 저장").click()
    expect(dialog.get_by_role("alert").filter(has_text="최신 목록을 불러온 뒤")).to_be_visible()
    dialog.get_by_role("button", name="최신 목록 불러오기").click()
    expect(dialog.get_by_role("group", name="등록된 IP 대역")).to_contain_text("서울")
    expect(dialog.get_by_label("지역명", exact=True)).to_have_value("판교 A동")
    dialog.get_by_role("button", name="수정 저장" if "판교" in theirs else "대역 등록").click()
    expect(dialog.get_by_role("group", name="등록된 IP 대역")).to_contain_text("판교 A동")
    assert fleet.call(RANGES)["rules"] == [{"cidr": "10.30.0.0/16", "label": "서울"}, {"cidr": "10.20.4.0/22", "label": "판교 A동"}]


def test_a_refused_or_lost_save_is_explained_and_can_be_repeated(fleet, make_page):
    page = make_page()
    dialog = open_ranges(page, fleet)
    dialog.get_by_label("IP 대역", exact=True).fill("10.20.4.0/22")
    dialog.get_by_label("지역명", exact=True).fill("<img src=x onerror=alert(1)>")
    page.route(f"**{RANGES}", lambda route: route.abort() if route.request.method == "PUT" else route.continue_())
    dialog.get_by_role("button", name="대역 등록").click()
    expect(dialog.get_by_role("alert").filter(has_text="서버에 연결")).to_be_visible()
    page.unroute(f"**{RANGES}")
    dialog.get_by_role("button", name="대역 등록").click()
    expect(dialog.locator(".ip-range-row strong")).to_have_text("<img src=x onerror=alert(1)>")
    assert page.locator("img[src=x]").count() == 0


def test_only_an_administrator_sets_the_ranges(fleet, make_page):
    page = make_page(token=RD)
    open_route(page, fleet.base, "#/network")
    expect(page.get_by_role("button", name="IP 대역 설정")).to_have_count(0)


@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_the_range_window_fits_a_phone(fleet, make_page, scheme):
    page = make_page(width=390, scheme=scheme)
    label(fleet, **{"아주 긴 지역명 " * 5: "2001:db8:1111:2222:3333:4444:5555:0/113", "사내": "10.0.0.0/8"})
    dialog = open_ranges(page, fleet)
    dialog.get_by_label("IP 대역", exact=True).fill("2001:db8:1111:2222:3333:4444:5555:6666/65")
    box = dialog.evaluate("node => [node.scrollWidth, node.clientWidth]")
    assert box[0] <= box[1], box
    assert_usable(page)
