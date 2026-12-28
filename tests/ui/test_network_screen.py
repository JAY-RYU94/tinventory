"""네트워크 화면: 서버 안에서만 쓰는 주소를 충돌과 가려 보여 주고, 어떤 길이의 대역에도 지역명을 붙이고, 열린 포트는 펼친 서버의 것만 받는다."""
from __future__ import annotations

import ipaddress
import json
from contextlib import contextmanager

import pytest
from tests.server.conftest import iface, port
from tests.ui.browser import choose_grid_option, csv_query, expand_groups, expect, hash_query, held_answer, open_route
from tests.ui.checks import assert_usable
from tests.ui.fleet import running_fleet
from tests.ui.site import RD

RANGES = "/v1/network/ip-ranges"
SHORTENED = "vEthernet (Intel(R) Ethernet 10G 2P X550-t Adapter - Vi~0A1B2C3D"


@pytest.fixture(scope="module")
def fleet(tmp_path_factory):
    with running_fleet(tmp_path_factory.mktemp("network")) as fleet:
        docker = iface("docker0", addresses=("172.17.0.1/16",), state="down")
        fleet.report("web01", interfaces=[iface("eth0", addresses=("192.168.30.70/26", "2001:db8:5::7/64")), docker],
                     ports=[port("tcp", 22), port("tcp", 3306, "127.0.0.1"), port("tcp", 3306, "192.168.30.70"), port("udp", 161)])
        fleet.report("web02", interfaces=[iface("eth0", addresses=("10.20.5.7/22",)), docker], ports=[port("tcp", 3306, "127.0.0.1"), port("tcp", 631, "::1")])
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


def test_the_conflict_notice_stays_with_the_rows_it_is_about_until_the_answer_comes(fleet, make_page):
    """답이 늦으면 모든 서버의 주소가 아직 보이는데, 이미 충돌만 고른 것처럼 '충돌 호스트 보기'가 사라졌다."""
    page = make_page()
    open_route(page, fleet.base, "#/network")
    show, unrelated = page.get_by_role("button", name="충돌 호스트 보기"), page.locator("details.server-group[data-host-id=web01]")
    with held_answer(page, "**/v1/network/ips?*") as release:
        show.click()
    expect(unrelated).to_be_visible()
    expect(show).to_be_visible()
    release()
    expect(unrelated).to_have_count(0)
    expect(show).to_have_count(0)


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


def test_deleting_a_range_keeps_what_was_being_typed(fleet, make_page):
    page = make_page()
    page.on("dialog", lambda asked: asked.accept())
    label(fleet, 사내="10.0.0.0/8", 판교="10.20.4.0/22", 서울="10.30.0.0/16")
    dialog = open_ranges(page, fleet)
    entry, name = dialog.get_by_label("IP 대역", exact=True), dialog.get_by_label("지역명", exact=True)
    entry.fill("10.40.0.0/16")
    name.fill("부산")
    dialog.get_by_role("button", name="사내 삭제").click()
    expect(dialog.get_by_role("status").filter(has_text="IP 지역 대역을 삭제했습니다.")).to_be_visible()
    expect(entry).to_be_focused()
    expect(entry).to_have_value("10.40.0.0/16")
    dialog.get_by_role("button", name="대역 등록").click()
    dialog.get_by_role("button", name="판교 편집").click()
    name.fill("판교 A동")
    dialog.get_by_role("button", name="서울 삭제").click()
    expect(dialog.get_by_role("button", name="서울 삭제")).to_have_count(0)
    dialog.get_by_role("button", name="수정 저장").click()
    dialog.get_by_role("button", name="판교 A동 편집").click()
    dialog.get_by_role("button", name="판교 A동 삭제").click()                # 고치던 대역을 지우면 새 대역을 적는다
    expect(dialog.get_by_role("heading", name="대역 추가")).to_be_visible()
    expect(entry).to_have_value("")
    assert fleet.call(RANGES)["rules"] == [{"cidr": "10.40.0.0/16", "label": "부산"}]


def test_the_most_ranges_that_can_be_kept_is_told_before_saving(fleet, make_page):
    page = make_page()
    label(fleet, **{f"지사 {number:03d}": f"10.{number}.0.0/16" for number in range(100)})
    dialog = open_ranges(page, fleet)
    dialog.get_by_label("IP 대역", exact=True).fill("10.200.0.0/16")
    dialog.get_by_label("지역명", exact=True).fill("하나 더")
    expect(dialog.get_by_text("대역은 100개까지 등록할 수 있습니다. 쓰지 않는 대역을 지운 뒤 등록하세요.")).to_be_visible()
    expect(dialog.get_by_role("button", name="대역 등록")).to_be_disabled()
    dialog.get_by_role("button", name="지사 000 편집").click()
    dialog.get_by_label("지역명", exact=True).fill("본사")
    dialog.get_by_role("button", name="수정 저장").click()
    expect(dialog.get_by_role("status").filter(has_text="수정했습니다")).to_be_visible()
    assert len(fleet.call(RANGES)["rules"]) == 100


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
    expect(dialog.get_by_role("alert").filter(has_text="다른 관리자가 IP 대역을 바꿨습니다")).to_be_visible()
    dialog.get_by_role("button", name="최신 목록 불러오기").click()
    expect(dialog.get_by_role("group", name="등록된 IP 대역")).to_contain_text("서울")
    expect(dialog.get_by_label("지역명", exact=True)).to_have_value("판교 A동")
    dialog.get_by_role("button", name="수정 저장" if "판교" in theirs else "대역 등록").click()
    expect(dialog.get_by_role("group", name="등록된 IP 대역")).to_contain_text("판교 A동")
    assert fleet.call(RANGES)["rules"] == [{"cidr": "10.30.0.0/16", "label": "서울"}, {"cidr": "10.20.4.0/22", "label": "판교 A동"}]


@pytest.mark.parametrize("ending", ["lost", "refused", "read"])
def test_the_list_behind_the_window_follows_the_latest_ranges(fleet, make_page, ending):
    """등록하고 답만 잃었거나 다른 관리자가 그 대역을 먼저 등록했다. 창을 닫은 뒤의 목록이 '미지정'이면 등록되지 않은 줄 안다."""
    page = make_page()
    dialog = open_ranges(page, fleet)
    dialog.get_by_label("IP 대역", exact=True).fill("10.20.4.0/22")
    dialog.get_by_label("지역명", exact=True).fill("판교")
    if ending == "lost":
        page.route(f"**{RANGES}", lambda route: (route.fetch(), route.abort()), times=1)
    else:
        label(fleet, 판교="10.20.4.0/22", 서울="10.30.0.0/16")
    dialog.get_by_role("button", name="대역 등록").click()
    expect(dialog.locator(".error")).to_be_visible()
    if ending == "read":
        dialog.get_by_role("button", name="최신 목록 불러오기").click()
        expect(dialog.get_by_role("group", name="등록된 IP 대역")).to_contain_text("판교")
    dialog.get_by_role("button", name="닫기").click()
    expand_groups(page)
    expect(page.get_by_role("row").filter(has_text="10.20.5.7")).to_contain_text("판교")


@pytest.mark.parametrize("lost", ["요청", "답"])
def test_a_refused_or_lost_save_is_explained_and_can_be_repeated(fleet, make_page, lost):
    """저장하고 답만 잃었을 때 다시 누른 것을 다른 관리자가 바꾼 것으로 알리지 않는다."""
    page = make_page()
    dialog = open_ranges(page, fleet)
    dialog.get_by_label("IP 대역", exact=True).fill("10.20.4.0/22")
    dialog.get_by_label("지역명", exact=True).fill("<img src=x onerror=alert(1)>")
    page.route(f"**{RANGES}", lambda route: (lost == "답" and route.fetch(), route.abort()), times=1)
    dialog.get_by_role("button", name="대역 등록").click()
    expect(dialog.get_by_role("alert").filter(has_text="서버에 연결")).to_be_visible()
    assert len(fleet.call(RANGES)["rules"]) == (lost == "답")
    dialog.get_by_role("button", name="대역 등록").click()
    expect(dialog.get_by_role("status").filter(has_text="등록했습니다")).to_be_visible()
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


# --- 열린 포트 ---

PORTS = "**/v1/network/listening?*"


@contextmanager
def asked_ports(page):
    """그동안 화면이 받은 포트 목록의 조건들."""
    asked = []
    page.on("request", listen := lambda request: asked.append(request.url.partition("/v1/network/listening?")[2]) if "/network/listening" in request.url else None)
    yield asked
    page.remove_listener("request", listen)


def servers(page) -> dict[str, tuple[str, str]]:
    """서버마다 접힌 줄에 보이는 노출과 포트 수."""
    return {group.get_attribute("data-host-id"): tuple(" ".join(group.locator(cell).inner_text().split()) for cell in (".row-preview", ".server-count"))
            for group in page.locator("details.server-group").all()}


def server(page, host_id: str):
    return page.locator(f'details.server-group[data-host-id="{host_id}"]')


def test_only_the_ports_of_an_opened_server_are_read(fleet, make_page):
    """서버 5,000대의 포트를 모두 받으면 45MB 라 화면이 1분 넘게 멈춘다."""
    page = make_page(token=RD)
    with asked_ports(page) as asked:
        open_route(page, fleet.base, "#/network/ports", expand_inventory=False)
        expect(page.locator(".group-preview")).to_have_text("서비스 · 포트")
        assert servers(page) == {"web01": ("주의 snmp/161, mysql/3306 · 외부 바인딩 3개", "열린 포트 4개"), "web02": ("로컬 전용", "열린 포트 2개")}
        expect(page.locator(".grid-toolbar-count")).to_have_text("6개")
        assert asked == []
        for _ in range(3):                                              # 접었다 다시 펼쳐도 한 번만 받는다
            server(page, "web01").locator("summary").click()
        expect(server(page, "web01").locator("tbody tr")).to_have_count(4)
        assert asked == ["host=web01"]
    assert_usable(page)


def test_an_opened_server_shows_the_ports_that_were_counted(fleet, make_page):
    """조건을 바꾸면 펼쳐 둔 서버의 목록도 그 조건으로 다시 받는다."""
    page = make_page()
    open_route(page, fleet.base, "#/network/ports", expand_inventory=False)
    server(page, "web01").locator("summary").click()
    rows = server(page, "web01").locator("tbody tr")
    expect(rows).to_have_count(4)
    with asked_ports(page) as asked:
        page.get_by_label("포트·서비스 검색").fill("mysql")               # 화면을 새로 그리지 않는 조건
        expect(rows).to_have_count(2)
        assert servers(page) == {"web01": ("주의 mysql/3306 · 외부 바인딩 1개", "열린 포트 2개"), "web02": ("로컬 전용", "열린 포트 1개")}
        page.get_by_label("주의 포트만").press("Space")                   # 화면을 새로 그리는 조건
        expect(rows).to_have_count(1)
        assert servers(page) == {"web01": ("주의 mysql/3306 · 외부 바인딩 1개", "열린 포트 1개")}
        assert asked == ["host=web01&q=mysql", "host=web01&notable=true&q=mysql"]
    assert hash_query(page) == {"q": ["mysql"], "notable": ["1"]}
    assert csv_query(page) == {"q": ["mysql"], "notable": ["true"], "format": ["csv"]}
    choose_grid_option(page, "노출 필터", "로컬 전용")                     # 주의 포트는 루프백이 아닌 것만이다
    expect(page.get_by_text("조건에 맞는 서버 데이터가 없습니다.")).to_be_visible()
    assert page.problems == []


def test_the_ports_of_a_server_can_be_asked_for_again(fleet, make_page):
    page = make_page()
    open_route(page, fleet.base, "#/network/ports", expand_inventory=False)
    page.route(PORTS, lambda route: route.fulfill(status=503, content_type="application/json", body=json.dumps({"detail": "서버가 바쁩니다. 잠시 뒤 다시 시도하세요."})))
    opened = server(page, "web01")
    opened.locator("summary").click()
    expect(opened.get_by_role("alert")).to_contain_text("불러오지 못했습니다: 서버가 바쁩니다. 잠시 뒤 다시 시도하세요.")
    page.unroute(PORTS)
    opened.get_by_role("button", name="다시 시도").click()
    expect(opened.locator("tbody tr")).to_have_count(4)
    expect(opened.get_by_role("alert")).to_have_count(0)


def test_asking_again_and_finding_nothing_does_not_lose_the_place(fleet, make_page):
    """서버마다 묶은 목록에 하나도 없으면 누른 '다시 시도'가 사라진 뒤 초점을 받을 것이 없었다."""
    page = make_page()
    open_route(page, fleet.base, "#/network/ports", expand_inventory=False)
    page.route("**/v1/network/port-hosts?*", lambda route: route.abort(), times=1)
    page.get_by_label("포트·서비스 검색").fill("없는 서비스")
    page.locator("#app").get_by_role("button", name="다시 시도").click()
    expect(page.get_by_text("조건에 맞는 서버 데이터가 없습니다.")).to_be_focused()


def test_the_folded_line_names_two_ports_and_counts_the_rest(fleet, make_page):
    page = make_page()
    found = [{"proto": proto, "port": number, "service": service} for proto, number, service in
             (("tcp", 21, "ftp"), ("udp", 11211, "memcached"), ("tcp", 11211, "memcached"), ("tcp", 27017, ""))]
    rows = [{"host_id": f"h{count}", "hostname": f"node{count}", "port_count": 9, "exposed_count": 5, "notable_count": 7, "notable_ports": found[:count]} for count in (1, 3, 4)]
    rows.append({**rows[0], "host_id": "h0", "hostname": "node0", "notable_ports": found[3:]})
    page.route("**/v1/network/port-hosts?*", lambda route: route.fulfill(json=rows))
    open_route(page, fleet.base, "#/network/ports", expand_inventory=False)
    assert {host: preview for host, (preview, _) in servers(page).items()} == {
        "h0": "주의 tcp/27017 · 외부 바인딩 5개", "h1": "주의 ftp/21 · 외부 바인딩 5개",
        "h3": "주의 ftp/21, memcached/11211 외 1개 · 외부 바인딩 5개", "h4": "주의 ftp/21, memcached/11211 외 2개 · 외부 바인딩 5개"}


def test_a_long_list_of_servers_is_drawn_in_parts(fleet, make_page):
    page = make_page()
    many = [{"host_id": f"h{n}", "hostname": f"node{n:03}", "port_count": n, "exposed_count": 0, "notable_count": 0, "notable_ports": []} for n in range(1, 451)]
    page.route("**/v1/network/port-hosts?*", lambda route: route.fulfill(json=many))
    open_route(page, fleet.base, "#/network/ports", expand_inventory=False)
    groups, more = page.locator("details.server-group"), page.get_by_role("button", name="개 더 보기")
    expect(groups).to_have_count(200)
    expect(page.get_by_role("status").filter(has_text="전체 450개 중 200개 표시")).to_be_visible()
    choose_grid_option(page, "표 정렬 기준", "항목 수 ↓")
    expect(groups.first).to_have_attribute("data-host-id", "h450")       # 아직 그리지 않은 서버까지 정렬한다
    more.click()
    expect(more).to_have_text("50개 더 보기")
    expect(more).to_be_focused()
    more.press("Enter")
    expect(groups).to_have_count(450)
    expect(groups.nth(400).locator("summary")).to_be_focused()           # 단추가 사라져도 보던 자리에서 이어 간다


@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_the_port_list_fits_a_phone(fleet, make_page, scheme):
    page = make_page(width=390, scheme=scheme)
    open_route(page, fleet.base, "#/network/ports", expand_inventory=False)
    cell = server(page, "web01").locator(".row-preview")
    warning, edge = cell.locator(".badge").bounding_box(), cell.bounding_box()
    assert warning["x"] + warning["width"] <= edge["x"] + edge["width"]    # 좁은 칸에서 잘리는 것은 주의 포트가 있다는 표시가 아니다
    expand_groups(page)
    assert_usable(page)
