"""호스트 화면: 무엇을 모으지 못했는지, 시계와 식별자가 의심스러운지, 누가 보냈는지를 목록과 상세가 알려 준다."""
from __future__ import annotations

import re
from datetime import timedelta

import pytest
from swinventory.common.models import PackageRecord
from swinventory.server.services.ingest import IngestService
from tests.server.conftest import ctr, dpkg, hw, iface, make_snapshot, port
from tests.ui.browser import choose_grid_option, csv_query, expect, grid_trigger, hash_query, held_answer, open_route, settle, spilled_cells, wait_until
from tests.ui.checks import assert_usable
from tests.ui.fleet import WINDOWS, running_fleet
from tests.ui.site import ADM, RD, sign_in

SHORTENED = "vEthernet (Intel(R) Ethernet 10G 2P X550-t Adapter - Vi~0A1B2C3D"


@pytest.fixture(scope="module")
def fleet(tmp_path_factory):
    with running_fleet(tmp_path_factory.mktemp("hosts")) as fleet:
        ago = lambda **kwargs: timedelta(**kwargs)  # noqa: E731
        fleet.report("healthy", packages=[dpkg("bash", "5.1")], hardware=hw())
        fleet.report("failed", hardware=hw(), ago=ago(hours=2))
        fleet.report("failed", errors={"hardware": "제한 시간을 넘겼습니다"})
        fleet.report("partial", warnings={"software.dpkg": "못 읽은 폴더 2개"},
                     packages=[dpkg("bash", "5.1"), dpkg("x" * 600, "1"), PackageRecord("", "출처 없음", "1")])
        fleet.report("off", containers=[ctr()], ago=ago(hours=2))
        fleet.report("off", disabled=["containers"])
        fleet.report("aged", hardware=hw(), ago=ago(days=5))
        fleet.report("aged")
        fleet.report("slow-clock", clock_off=-ago(days=30))
        fleet.report("fast-clock", clock_off=ago(hours=2))
        for hours, name in ((3, "db01"), (2, "web03"), (1, "db01")):
            fleet.report("cloned", name, ago=ago(hours=hours))
        token = fleet.call("/v1/tokens", "POST", {"name": "복제본 수집", "role": "ingest", "host_id": "cloned"})["access_token"]
        fleet.report("cloned", "db01", token=token, errors={"software.rpm": "잠김"})
        fleet.report("gone", hardware=hw(), ago=ago(days=6))
        fleet.report("own-kernel", reboot=None)
        fleet.report("old-kernel", reboot=True)
        fleet.report("win", os=WINDOWS, interfaces=[iface(SHORTENED, addresses=("10.0.0.9/24",))])
        yield fleet


def notice(page, title: str):
    return page.locator("#app .notice", has=page.get_by_text(title, exact=True))


def collectors(page) -> dict[str, list[str]]:
    """수집기마다 상태 표에 보이는 [상태, 이유]."""
    page.get_by_text("수집기 상태", exact=False).first.click()
    table = page.get_by_role("region", name="수집기 상태", exact=True)
    return {row.locator("td").nth(0).inner_text(): [row.locator("td").nth(1).inner_text(), row.locator("td").nth(4).inner_text()]
            for row in table.locator("tbody tr").all()}


# --- 수집 상태 ---

def test_a_failed_collector_says_why_and_that_the_values_are_older(fleet, make_page):
    page = make_page()
    open_route(page, fleet.base, "#/hosts/failed")
    shown = notice(page, "마지막 수집에서 실패한 항목이 있습니다.")
    expect(shown).to_contain_text("hardware: 제한 시간을 넘겼습니다")
    expect(shown).to_contain_text("그 전에 모은 값")
    assert collectors(page)["hardware"] == ["실패", "제한 시간을 넘겼습니다"]
    assert page.problems == []


def test_a_partial_collection_tells_how_much_was_left_out(fleet, make_page):
    page = make_page()
    open_route(page, fleet.base, "#/hosts/partial")
    shown = notice(page, "일부만 수집했습니다.")
    expect(shown).to_contain_text("software.dpkg: 못 읽은 폴더 2개; 길이나 형식이 맞지 않는 항목 1건을 버렸습니다.")
    expect(shown).to_contain_text("소프트웨어(출처를 알 수 없음): 길이나 형식이 맞지 않는 항목 1건을 버렸습니다.")
    expect(notice(page, "마지막 수집에서 실패한 항목이 있습니다.")).to_have_count(0)
    states = collectors(page)
    assert states["software.dpkg"] == ["일부만 수집", "못 읽은 폴더 2개; 길이나 형식이 맞지 않는 항목 1건을 버렸습니다."]
    assert states["kernel"] == ["성공", ""]


def test_a_collector_that_is_off_is_not_a_failure(fleet, make_page):
    page = make_page()
    open_route(page, fleet.base, "#/hosts/off")
    expect(page.locator("#app .notice")).to_have_count(0)
    assert collectors(page)["containers"] == ["꺼짐·해당 없음", ""]


def test_a_collector_that_stopped_reporting_is_marked_old(fleet, make_page):
    page = make_page()
    open_route(page, fleet.base, "#/hosts/aged")
    expect(notice(page, "수집 자료가 오래되었거나 성공 기록이 없습니다.")).to_contain_text(re.compile(r"hardware · 마지막 성공 \d{4}-\d\d-\d\d \d\d:\d\d"))
    states = collectors(page)
    assert states["hardware"][0].split() == ["성공", "오래됨"] and states["kernel"] == ["성공", ""]


def test_a_host_that_stopped_reporting_is_described_once(fleet, make_page):
    page = make_page()
    open_route(page, fleet.base, "#/hosts/gone")
    expect(page.locator("#app .notice")).to_have_count(1)
    expect(notice(page, "수집이 끊겼습니다.")).to_contain_text("6일 전")


def test_a_healthy_host_has_nothing_to_warn_about(fleet, make_page):
    page = make_page()
    open_route(page, fleet.base, "#/hosts/healthy")
    expect(page.locator("#app .notice")).to_have_count(0)
    assert set(state for state, _ in collectors(page).values()) == {"성공"}


# --- 시계와 식별자 ---

@pytest.mark.parametrize("host, wanted", [("slow-clock", "이 서버의 시계가 30일 늦습니다."), ("fast-clock", "이 서버의 시계가 2시간 빠릅니다.")])
def test_a_wrong_clock_is_named_with_its_size_and_the_remedy(fleet, make_page, host, wanted):
    page = make_page()
    open_route(page, fleet.base, f"#/hosts/{host}")
    expect(notice(page, wanted)).to_contain_text("chrony·NTP")
    expect(notice(page, wanted)).to_contain_text("관리 서버의 시계로 기록합니다")


def test_a_cloned_host_is_suspected_and_can_be_repaired(fleet, make_page):
    page = make_page()
    open_route(page, fleet.base, "#/hosts/cloned")
    shown = notice(page, "여러 서버가 같은 식별자로 보고하는 것으로 의심됩니다.")
    expect(shown).to_contain_text("db01, web03")
    shown.get_by_text("식별자를 새로 만드는 방법", exact=True).click()
    expect(shown.locator("pre")).to_have_text("sudo rm -f /etc/machine-id /var/lib/dbus/machine-id\nsudo systemd-machine-id-setup\nsudo reboot")
    expect(shown).to_contain_text("복제본에서만")
    expect(shown).to_contain_text("MachineGuid")


def test_an_administrator_sees_who_sent_each_snapshot(fleet, make_page):
    page = make_page()
    requests = []
    page.on("request", lambda request: requests.append(request.url))
    open_route(page, fleet.base, "#/hosts/cloned")
    assert not [url for url in requests if "/snapshots" in url], "펼치기 전에는 받지 않는다"
    notice(page, "여러 서버가 같은 식별자로 보고하는 것으로 의심됩니다.").get_by_role("button", name="받은 기록 보기").click()
    table = page.get_by_role("region", name="받은 기록", exact=True)
    rows = table.locator("tbody tr")
    expect(rows).to_have_count(4)
    assert [row.locator("td").nth(1).inner_text() for row in rows.all()] == ["db01", "db01", "web03", "db01"]
    newest, oldest = rows.first, rows.last
    expect(newest).to_contain_text("127.0.0.1")
    expect(newest).to_contain_text("복제본 수집")
    expect(newest).to_contain_text("실패 1개: software.rpm")
    expect(oldest).to_contain_text("공용 토큰")
    expect(oldest).to_contain_text("성공 3개")
    assert page.problems == []


def test_the_senders_clock_is_shown_next_to_ours(fleet, make_page):
    page = make_page(timezone_id="UTC")
    open_route(page, fleet.base, "#/hosts/slow-clock")
    page.get_by_text("받은 기록", exact=False).first.click()
    row = page.get_by_role("region", name="받은 기록", exact=True).locator("tbody tr").first
    expect(row).to_be_visible()
    received, collected = (row.locator("td").nth(place).locator("time").get_attribute("datetime") for place in (0, 4))
    snapshot = fleet.call("/v1/hosts/slow-clock/snapshots")[0]
    assert (received, collected) == (snapshot["received_at"], snapshot["collected_at"]) and received[:10] != collected[:10]


@pytest.mark.parametrize("role, notes", [("read", ["변경·삭제·생성은 관리자 권한으로 로그인해야 합니다."]), ("request", [])])
def test_others_see_who_may_change_the_tags_but_not_who_sent(fleet, make_page, role, notes):
    """담당자에게는 고치는 칸이 아예 없으므로 누가 고칠 수 있는지도 적지 않는다."""
    page = make_page(RD if role == "read" else fleet.requester("cloned"))
    open_route(page, fleet.base, "#/hosts/cloned")
    expect(notice(page, "여러 서버가 같은 식별자로 보고하는 것으로 의심됩니다.")).to_be_visible()
    expect(page.get_by_text("받은 기록")).to_have_count(0)
    expect(page.locator(".admin-note")).to_have_text(notes)
    assert page.problems == []


def test_received_records_can_be_retried_after_an_error(fleet, make_page):
    page = make_page()
    page.route("**/snapshots*", lambda route: route.fulfill(status=503, json={"detail": "데이터베이스가 바쁩니다. 잠시 뒤에 다시 시도하세요."}), times=1)
    open_route(page, fleet.base, "#/hosts/healthy")
    page.get_by_text("받은 기록", exact=False).first.click()
    expect(page.locator(".error")).to_have_text("받은 기록을 불러오지 못했습니다: 데이터베이스가 바쁩니다. 잠시 뒤에 다시 시도하세요. 다시 시도")
    page.get_by_role("button", name="다시 시도").click()
    expect(page.get_by_role("region", name="받은 기록", exact=True).locator("tbody tr")).to_have_count(1)


@pytest.mark.parametrize("width", [390, 1360])
def test_hostile_and_endless_texts_stay_inside_the_screen(tmp_path, make_page, width):
    markup, endless = "<img src=x onerror=alert(1)>", "x" * 400
    with running_fleet(tmp_path) as fleet:
        for hours, name in ((3, markup), (2, endless[:255]), (1, markup)):
            fleet.report("evil", name, ago=timedelta(hours=hours), errors={"software." + "y" * 55: endless}, warnings={"software.dpkg": markup + endless},
                         packages=[dpkg("bash", "5.1")], interfaces=[iface(markup), iface("z" * 64, addresses=())])
        page = make_page(width=width)
        open_route(page, fleet.base, "#/hosts/evil")
        for title in ("수집기 상태", "받은 기록"):
            page.locator("details > summary", has_text=title).click()
            expect(page.get_by_role("region", name=title, exact=True)).to_be_visible()
        expect(page.locator("#app h1")).to_contain_text(markup)
        assert page.locator("#app img").count() == 0 and page.problems == []
        assert page.evaluate("() => document.documentElement.scrollWidth - innerWidth") <= 0
        outside = page.locator("#app .notice, #app .notice *").evaluate_all("(els) => els.filter((el) => el.getBoundingClientRect().right > innerWidth).map((el) => el.outerHTML.slice(0, 80))")
        assert outside == [] and spilled_cells(page) == []


# --- 태그·설치 목록 ---

def test_the_tag_box_does_not_touch_what_is_below_it(fleet, make_page):
    """맞붙으면 태그 칸과 그 아래의 수집기 상태가 한 상자로 보인다."""
    page = make_page()
    open_route(page, fleet.base, "#/hosts/healthy")
    tags = page.locator("form").filter(has=page.locator("textarea[name=tags]")).bounding_box()
    below = page.locator("details.asset-collection-details").first.bounding_box()
    assert below["y"] - (tags["y"] + tags["height"]) >= 8


def test_a_tag_written_twice_is_pointed_out(tmp_path, make_page):
    """하나만 남기고 저장했다고 하면, 적은 것이 사라진 줄 모른다."""
    with running_fleet(tmp_path) as fleet:
        fleet.report("app1")
        page = make_page()
        open_route(page, fleet.base, "#/hosts/app1")
        tags = page.get_by_label("태그 (key=value, 한 줄에 하나)")
        form = page.locator("form", has=tags)
        tags.fill("team=infra\nenv=prod\nteam = web")
        form.get_by_role("button", name="저장").click()
        expect(form.get_by_role("alert")).to_have_text("태그 이름을 두 번 적었습니다: team")
        assert fleet.call("/v1/hosts/app1")["tags"] == {}
        tags.fill("team=infra\n__proto__=x")
        form.get_by_role("button", name="저장").click()
        expect(form.get_by_role("status")).to_have_text("저장했습니다.")
        assert fleet.call("/v1/hosts/app1")["tags"] == {"team": "infra", "__proto__": "x"}


@pytest.mark.parametrize("width", [390, 1360])
def test_tags_saved_by_another_admin_are_shown_before_they_are_replaced(tmp_path, make_page, width):
    """상세를 열어 둔 사이 다른 관리자가 저장했다. 알리지 않고 지우지 않으며, 적던 것도 남긴다."""
    with running_fleet(tmp_path) as fleet:
        fleet.report("app1")
        page = make_page(width=width)
        open_route(page, fleet.base, "#/hosts/app1")
        tags = page.get_by_label("태그 (key=value, 한 줄에 하나)")
        form = page.locator("form", has=tags)
        save = form.get_by_role("button", name="저장")
        stored = lambda: fleet.call("/v1/hosts/app1")["tags"]  # noqa: E731
        others = {"team": "infra", "memo": "x" * 200}
        fleet.call("/v1/hosts/app1/tags", "PUT", others)
        tags.fill("env=prod")
        save.click()
        expect(form.get_by_role("alert")).to_have_text(
            f"저장하지 않았습니다. 그사이 다른 관리자가 이 호스트의 태그를 바꿨습니다. 지금 저장된 태그: memo={'x' * 200}, team=infra. 남길 것을 함께 적고 다시 저장하세요.")
        assert stored() == others
        expect(tags).to_have_value("env=prod")
        assert_usable(page, refused=True)
        tags.fill("env=prod\nteam=infra")
        save.click()
        expect(form.get_by_role("status")).to_have_text("저장했습니다.")
        assert stored() == {"env": "prod", "team": "infra"}
        tags.fill("env=dev")
        save.click()                                    # 이어서 고친 것은 내가 방금 저장한 것과 견준다
        expect(form.get_by_role("status")).to_have_text("저장했습니다.")
        expect(save).to_be_enabled()
        assert stored() == {"env": "dev"}


@pytest.mark.parametrize("width", [390, 1360])
def test_tags_being_written_are_kept_while_another_tab_is_read(tmp_path, make_page, width):
    """적다가 네트워크나 소프트웨어를 보고 오기도 한다. 묻지 않고 버리면 다시 적어야 한다."""
    with running_fleet(tmp_path) as fleet:
        for name in ("app1", "app2"):
            fleet.report(name)
        page = make_page(width=width)
        open_route(page, fleet.base, "#/hosts/app1")
        tags = page.get_by_label("태그 (key=value, 한 줄에 하나)")
        form = page.locator("form", has=tags)
        tabs = page.get_by_role("navigation", name="서버 상세")

        def visit(tab):
            tabs.get_by_role("link", name=tab).click()
            expect(tabs.get_by_role("link", name=tab)).to_have_attribute("aria-current", "page")

        def move(host):
            page.evaluate("(hash) => { location.hash = hash; }", f"#/hosts/{host}")         # 새로 고치지 않고 옮긴다
            expect(page.locator("#app h1")).to_contain_text(host)

        tags.fill("team=infra\nenv=")
        fleet.call("/v1/hosts/app1/tags", "PUT", {"memo": "x"})
        visit("네트워크")
        expect(tags).to_have_count(0)
        visit("기본 정보")
        expect(tags).to_have_value("team=infra\nenv=")
        expect(form.get_by_role("status")).to_have_text("저장하지 않은 내용을 이어서 편집합니다.")
        assert_usable(page)
        form.get_by_role("button", name="저장").click()         # 적기 시작할 때 본 것과 견준다. 그사이 저장된 것을 모르고 덮지 않는다
        expect(form.get_by_role("alert")).to_contain_text("지금 저장된 태그: memo=x.")
        move("app2")
        expect(tags).to_have_value("")                          # 다른 서버에는 보이지 않는다
        move("app1")
        form.get_by_role("button", name="저장").click()
        expect(form.get_by_role("status")).to_have_text("저장했습니다.")
        visit("네트워크")
        visit("기본 정보")
        expect(tags).to_have_value("env=\nteam=infra")           # 저장한 뒤에는 저장된 것을 보인다
        expect(form.get_by_role("status")).to_have_count(0)
        tags.fill("env=x")
        tags.fill("env=\nteam=infra")
        visit("네트워크")
        visit("기본 정보")
        expect(tags).to_have_value("env=\nteam=infra")
        expect(form.get_by_role("status")).to_have_count(0)     # 되돌려 놓았으면 이어서 쓸 것이 없다


def test_leaving_the_tab_before_a_save_is_answered_does_not_overwrite_or_lose_tags(tmp_path, make_page):
    """저장을 누르고 답이 오기 전에 다른 탭을 보러 갔다. 그 사이에 온 답은 보지 못했고, 돌아와 더 적은 것은 아직 저장되지 않았다."""
    with running_fleet(tmp_path) as fleet:
        fleet.report("app1")
        page = make_page()
        open_route(page, fleet.base, "#/hosts/app1")
        tags = page.get_by_label("태그 (key=value, 한 줄에 하나)")
        form = page.locator("form", has=tags)
        save = form.get_by_role("button", name="저장")
        tabs = page.get_by_role("navigation", name="서버 상세")
        stored = lambda: fleet.call("/v1/hosts/app1")["tags"]  # noqa: E731

        def visit(tab):
            tabs.get_by_role("link", name=tab).click()
            expect(tabs.get_by_role("link", name=tab)).to_have_attribute("aria-current", "page")

        tags.fill("env=prod")
        fleet.call("/v1/hosts/app1/tags", "PUT", {"team": "infra"})
        with held_answer(page, "**/v1/hosts/app1/tags") as arrive:
            save.click()
        visit("네트워크")
        with page.expect_response("**/v1/hosts/app1"):
            arrive()
        visit("기본 정보")
        save.click()                                            # 다른 관리자가 바꿨다는 답을 보지 못했다
        expect(form.get_by_role("alert")).to_contain_text("지금 저장된 태그: team=infra.")
        assert stored() == {"team": "infra"}

        with held_answer(page, "**/v1/hosts/app1/tags") as arrive:
            save.click()
        visit("네트워크")
        visit("기본 정보")
        tags.fill("env=prod\nteam=web")
        arrive()
        assert stored() == {"env": "prod"}
        visit("네트워크")
        visit("기본 정보")
        expect(tags).to_have_value("env=prod\nteam=web")


def test_installed_software_can_be_searched_and_asked_again_when_the_states_cannot_be_read(tmp_path, make_page):
    with running_fleet(tmp_path) as fleet:
        fleet.report("app1", packages=[dpkg("bash", "5.1"), dpkg("nginx", "1.24.0")])
        page = make_page()
        page.route("**/software-summary", lambda route: route.fulfill(status=503, json={"detail": "데이터베이스가 바쁩니다."}), times=1)
        open_route(page, fleet.base, "#/hosts/app1?section=software")
        section, search = page.locator("#host-software"), page.get_by_role("searchbox", name="설치된 소프트웨어 검색")
        expect(section.get_by_role("alert")).to_contain_text("승인·취약점 요약을 불러오지 못했습니다.")
        for typed in ("1.24", "DPKG", "nginx"):         # 안내문대로 이름·버전·출처를 찾는다
            search.fill(typed)
            expect(section.locator("tbody")).to_contain_text("nginx")
        expect(section.locator("tbody tr")).to_have_count(1)
        section.get_by_role("button", name="다시 시도").click()
        expect(section.get_by_role("alert")).to_have_count(0)
        expect(section.get_by_role("columnheader", name="사용 승인")).to_be_visible()
        expect(search).to_have_value("nginx")


def test_a_host_without_software_does_not_blame_a_condition(fleet, make_page):
    page = make_page()
    open_route(page, fleet.base, "#/hosts/off?section=software")
    empty, search = page.locator("#host-software .empty"), page.get_by_role("searchbox", name="설치된 소프트웨어 검색")
    expect(empty).to_have_text("수집된 소프트웨어가 없습니다.")
    open_route(page, fleet.base, "#/hosts/healthy?section=software")
    search.fill("없는 이름")
    expect(empty).to_have_text("조건에 맞는 소프트웨어가 없습니다.")


def test_software_can_be_requested_after_the_scope_is_read_again(tmp_path, make_page):
    with running_fleet(tmp_path) as fleet:
        fleet.report("app1", packages=[PackageRecord("dpkg", "CorpDraw", "1.0", package_type="application")])
        page = make_page()
        page.route("**/v1/software-request-scopes/me", lambda route: route.fulfill(status=503, json={"detail": "데이터베이스가 바쁩니다."}), times=1)
        open_route(page, fleet.base, "#/hosts/app1?section=software")
        choose = page.get_by_role("button", name="현재 화면에 보이는 항목 선택")
        expect(choose).to_be_disabled()
        page.get_by_text("요청 권한 범위를 확인하지 못했습니다: 데이터베이스가 바쁩니다.").get_by_role("button", name="다시 시도").click()
        expect(choose).to_be_enabled()


@pytest.mark.parametrize("role, offered", [("read", 0), ("admin", 1)])
def test_a_reader_is_not_offered_what_only_others_may_do(tmp_path, make_page, role, offered):
    """조회 권한으로는 신청도 사전 허용도 하지 못한다. 칸이 보이면 골라서 신청할 수 있는 것으로 읽는다."""
    with running_fleet(tmp_path) as fleet:
        fleet.report("app1", packages=[PackageRecord("dpkg", "CorpDraw", "1.0", package_type="application")])
        page = make_page(sign_in(fleet.base, "someone", role))
        open_route(page, fleet.base, "#/hosts/app1?section=software")
        table = page.get_by_role("region", name="설치 소프트웨어 및 승인·취약점 상태")
        expect(table.locator("tbody tr")).to_have_count(1)
        expect(table.get_by_role("columnheader", name="선택")).to_have_count(offered)
        expect(table.get_by_role("checkbox")).to_have_count(offered)
        expect(table.get_by_role("button", name="CorpDraw 1.0 중앙 사전 허용")).to_have_count(offered)


def test_no_more_software_is_chosen_than_one_request_can_hold(tmp_path, make_page):
    """한 묶음은 100개까지다. 101개를 고르게 두면 사유까지 적은 뒤 제출할 때에야 거절된다."""
    with running_fleet(tmp_path) as fleet:
        fleet.report("app1", packages=[PackageRecord("dpkg", f"App{n:03d}", "1.0", package_type="application") for n in range(101)])
        page = make_page()
        open_route(page, fleet.base, "#/hosts/app1?section=software")
        everything, chosen = page.get_by_role("button", name="현재 화면에 보이는 항목 선택"), page.locator(".batch-selection-count")
        everything.click()
        expect(page.get_by_role("alert").filter(has_text="모두 선택하면 100개를 넘습니다")).to_be_visible()
        expect(chosen).to_contain_text("선택 0개")
        search = page.get_by_role("searchbox", name="설치된 소프트웨어 검색")
        search.fill("App0")
        everything.click()
        expect(chosen).to_contain_text("선택 100개")
        search.fill("App100")
        expect(chosen).to_contain_text("선택 100개 · 필터로 숨긴 항목 100개")
        last = page.get_by_role("checkbox", name="App100 1.0 선택")
        expect(last).to_be_disabled()
        expect(last).to_have_attribute("title", "한 번에 최대 100개까지 요청할 수 있습니다.")
        expect(everything).to_be_disabled()


def _preapprove(page, table, name: str) -> None:
    table.get_by_role("button", name=f"{name} 1.0 중앙 사전 허용").click()
    page.get_by_role("dialog", name="중앙 사전 허용 등록").get_by_role("button", name="사전 허용 등록").click()


@pytest.mark.parametrize("screen", ["host", "asset"])
def test_preapproving_one_product_keeps_what_was_chosen_and_typed(tmp_path, make_page, screen):
    """사전 허용이 바꾸는 것은 설치 목록의 승인 상태뿐이다. 화면을 다시 그리면 신청하려고 고른 것과 정렬이 사라진다."""
    with running_fleet(tmp_path) as fleet:
        fleet.report("app1", packages=[PackageRecord("dpkg", name, "1.0", package_type="application") for name in ("CorpCalc", "CorpDesk", "CorpDraw")])
        asset = fleet.call("/v1/assets", "POST", {"asset_no": "A-1", "kind": "virtual", "host_id": "app1"})["id"]
        page = make_page(sign_in(fleet.base, "manager", "admin"))
        open_route(page, fleet.base, "#/hosts/app1?section=software" if screen == "host" else f"#/assets/{asset}?tab=software")
        table = page.get_by_role("region", name="설치 소프트웨어 및 승인·취약점 상태")
        by_name = table.get_by_role("columnheader", name="소프트웨어")
        by_name.get_by_role("button").dblclick()
        for name in ("CorpCalc", "CorpDesk"):
            table.get_by_role("checkbox", name=f"{name} 1.0 선택").check()
        _preapprove(page, table, "CorpDesk")
        row = table.locator("tbody tr").filter(has_text="CorpDesk")
        expect(row.get_by_text("중앙 사전 허용", exact=True)).to_be_visible()
        expect(row.get_by_role("link", name="CorpDesk")).to_be_focused()              # 누른 단추는 사라졌다
        expect(page.locator(".batch-selection-count")).to_contain_text("선택 1개")    # 허용한 것은 신청할 것이 없다
        expect(table.get_by_role("checkbox", name="CorpCalc 1.0 선택")).to_be_checked()
        expect(by_name).to_have_attribute("aria-sort", "descending")
        if screen == "host":
            expect(page.get_by_role("button", name=re.compile("^허용 목록"))).to_have_text("허용 목록1")
            page.get_by_role("button", name=re.compile("^신청 대상")).click()
            _preapprove(page, table, "CorpCalc")                                     # 거른 목록의 마지막 행은 허용하면 사라진다
            expect(table.locator("tbody tr")).to_have_count(1)
            expect(table).to_be_focused()


@pytest.fixture
def requestable(tmp_path, make_page):
    """앱 셋을 신청할 수 있는 서버의 소프트웨어 화면을 관리자가 열었다."""
    with running_fleet(tmp_path) as fleet:
        fleet.report("app1", packages=[PackageRecord("dpkg", name, "1.0", package_type="application") for name in ("CorpCalc", "CorpDesk", "CorpDraw")])
        page = make_page(sign_in(fleet.base, "manager", "admin"))
        open_route(page, fleet.base, "#/hosts/app1?section=software")
        yield page, page.get_by_role("region", name="설치 소프트웨어 및 승인·취약점 상태")


SUMMARY = "**/software-summary"


@pytest.mark.parametrize("listed", ["filtered", "sorted"])
def test_the_focus_does_not_land_on_the_button_of_another_product(requestable, listed):
    """허용한 행이 사라지거나 자리를 옮기면 그 자리에는 다음 제품이 온다. 거기에 초점이 있으면 Enter 한 번에 다른 제품을 모든 호스트에 허용하려 한다."""
    page, table = requestable
    if listed == "filtered":
        page.get_by_role("button", name=re.compile("^신청 대상")).click()
    else:
        table.get_by_role("columnheader", name="사용 승인").get_by_role("button").dblclick()
    names = table.locator("tbody .software-name")
    expect(names).to_have_text(["CorpCalc", "CorpDesk", "CorpDraw"])
    _preapprove(page, table, "CorpCalc")
    expect(names).to_have_text(["CorpDesk", "CorpDraw"] if listed == "filtered" else ["CorpDesk", "CorpDraw", "CorpCalc"])
    expect(table if listed == "filtered" else table.get_by_role("link", name="CorpCalc")).to_be_focused()


def test_a_list_that_came_while_the_next_window_was_open_does_not_hide_the_next_preapproval(requestable):
    """행을 순서로만 구별하면, 앞의 목록이 온 뒤 누른 단추가 없어진 것으로 보여 허용하고도 목록을 다시 읽지 않았다."""
    page, table = requestable
    names = table.locator("tbody .software-name")
    page.get_by_role("button", name=re.compile("^신청 대상")).click()
    with held_answer(page, SUMMARY) as release:
        _preapprove(page, table, "CorpCalc")
    table.get_by_role("button", name="CorpDraw 1.0 중앙 사전 허용").click()
    release()
    expect(names).to_have_text(["CorpDesk", "CorpDraw"])
    page.get_by_role("dialog").get_by_role("button", name="사전 허용 등록").click()
    expect(names).to_have_text(["CorpDesk"])


def test_a_late_answer_does_not_take_back_what_was_preapproved_after_it(requestable):
    """앞의 것을 허용하고 물은 목록이 뒤의 것을 허용한 뒤에 물은 목록보다 늦게 오면, 방금 허용한 것이 허용하기 전으로 보였다."""
    page, table = requestable
    with held_answer(page, SUMMARY) as release:
        _preapprove(page, table, "CorpCalc")
    _preapprove(page, table, "CorpDesk")
    expect(table.get_by_text("중앙 사전 허용", exact=True)).to_have_count(2)
    release()
    expect(table.get_by_text("중앙 사전 허용", exact=True)).to_have_count(2)


def test_a_late_answer_is_shown_when_the_one_asked_after_it_never_came(requestable):
    page, table = requestable
    with held_answer(page, SUMMARY) as release:
        _preapprove(page, table, "CorpCalc")
    page.route(re.compile("/software-(preapprovals|summary)$"), lambda route: route.abort())
    _preapprove(page, table, "CorpDesk")
    expect(page.get_by_role("dialog").get_by_role("alert")).to_contain_text("서버에 연결할 수 없습니다")
    with page.expect_event("requestfailed", lambda request: request.url.endswith("/software-summary")):
        page.keyboard.press("Escape")
    release()
    expect(table.locator("tbody tr").filter(has_text="CorpCalc").get_by_text("중앙 사전 허용", exact=True)).to_be_visible()


def test_a_list_that_could_not_be_read_after_a_preapproval_does_not_redraw_another_screen(requestable):
    page, table = requestable
    waiting, asked = [], []
    page.route(SUMMARY, lambda route: route.abort(), times=1)
    _preapprove(page, table, "CorpCalc")
    expect(table.locator("tbody tr").filter(has_text="CorpCalc").get_by_text("중앙 사전 허용", exact=True)).to_be_visible()     # 화면을 다시 읽어서라도 보인다
    page.route(SUMMARY, waiting.append)
    _preapprove(page, table, "CorpDesk")
    wait_until(page, lambda: waiting)           # 창이 사라진 다음 화면 갱신 때 묻는다. 그 전에 옮겨 가면 묻지 않는다
    page.evaluate("location.hash = '#/hosts'")
    settle(page)
    page.on("request", lambda request: asked.append(request.url) if "/v1/" in request.url else None)
    waiting[0].abort()
    page.wait_for_timeout(300)
    assert asked == []


# --- 재부팅·인터페이스 ---

def test_the_reboot_state_has_three_values(fleet, make_page):
    page = make_page()
    for host, wanted in (("healthy", "필요 없음"), ("own-kernel", "확인하지 못함")):
        open_route(page, fleet.base, f"#/hosts/{host}?section=kernel")
        state = page.locator("dt:text-is('재부팅') + dd")
        expect(state).to_contain_text(wanted)
        expect(state).not_to_contain_text("최신")
    expect(state).to_contain_text("실행 중인 커널의 패키지를 찾지 못했거나")
    expect(page.locator("dt:text-is('설치된 커널') + dd")).to_contain_text("← 실행 중")  # 바로 아래 줄과 어긋나는 설명은 쓰지 않는다
    expect(page.locator("dt:text-is('커널 하한선') + dd")).to_have_text("적용할 기준 없음")


def test_a_shortened_adapter_name_says_so(fleet, make_page):
    page = make_page()
    open_route(page, fleet.base, "#/hosts/win?section=network")
    cell = page.get_by_role("region", name="인터페이스", exact=True).locator("tbody td").first
    expect(cell).to_contain_text(SHORTENED)
    expect(cell).to_contain_text("줄인 이름")


# --- 목록 ---

def listed(page) -> dict[str, str]:
    """호스트마다 상태 칸의 글자."""
    return {row.locator("td").nth(1).inner_text(): " ".join(row.locator("td").nth(0).inner_text().split()) for row in page.locator("#app tbody tr").all()}


def test_the_list_marks_hosts_that_need_a_look(fleet, make_page):
    page = make_page()
    open_route(page, fleet.base, "#/hosts")
    assert listed(page) == {
        "healthy": "정상", "failed": "수집 오류", "partial": "정상 일부만 수집", "off": "정상", "aged": "정상", "slow-clock": "정상 시계 오차",
        "fast-clock": "정상 시계 오차", "db01": "수집 오류 식별자 중복 의심", "gone": "수집 끊김", "own-kernel": "정상", "old-kernel": "정상", "win": "정상"}
    assert spilled_cells(page) == [] and page.problems == []


@pytest.mark.parametrize("option, value, count, hosts", [
    ("일부만 수집", "warnings", None, {"partial"}),
    ("시계 오차", "clock_skew_seconds", "clock_skew_count", {"slow-clock", "fast-clock"}),
    ("식별자 중복 의심", "identity_conflict", "identity_conflict_count", {"db01"}),
])
def test_hosts_that_need_a_look_can_be_listed_on_their_own(fleet, make_page, option, value, count, hosts):
    page = make_page()
    open_route(page, fleet.base, "#/hosts")
    choose_grid_option(page, "확인할 것", option)
    expect(grid_trigger(page, "확인할 것", option)).to_be_visible()
    settle(page)
    assert set(listed(page)) == hosts and hash_query(page) == {"has": [value]}
    assert csv_query(page) == {"has": [value], "format": ["csv"]}
    assert count is None or fleet.call("/v1/overview")[count] == len(hosts)
    open_route(page, fleet.base, f"#/hosts?has={value}")                   # 개요가 이 주소로 잇는다
    assert set(listed(page)) == hosts


def test_only_the_servers_that_need_a_reboot_can_be_listed(fleet, make_page):
    page = make_page()
    open_route(page, fleet.base, "#/hosts")
    choose_grid_option(page, "재부팅 필터", "재부팅 필요")
    expect(grid_trigger(page, "재부팅 필터", "재부팅 필요")).to_be_visible()
    settle(page)
    assert set(listed(page)) == {"old-kernel"} and hash_query(page) == {"reboot": ["1"]}
    assert csv_query(page) == {"reboot_required": ["true"], "format": ["csv"]}


@pytest.mark.parametrize("token, title, enroll", [(ADM, "호스트", 1), (RD, "호스트", 1), (None, "내 서버", 0)], ids=["admin", "read", "assigned"])
def test_the_list_leads_to_enrolling_a_server_only_where_it_opens(fleet, make_page, token, title, enroll):
    page = make_page(token or fleet.requester("healthy", "failed"))
    open_route(page, fleet.base, "#/hosts")
    expect(page.locator("#app h1")).to_contain_text(title)
    expect(page.locator("#app").get_by_role("link", name="서버 등록", exact=True)).to_have_count(enroll)
    assert_usable(page)


@pytest.mark.parametrize("hosts, message", [((), "할당된 서버가 없습니다. 관리자에게 서버 할당을 요청하세요."), (("healthy",), "조건에 맞는 호스트가 없습니다.")])
def test_no_assigned_server_is_told_apart_from_a_search_that_finds_nothing(fleet, make_page, hosts, message):
    page = make_page(fleet.requester(*hosts))
    open_route(page, fleet.base, "#/hosts")
    expect(page.locator("#app tbody tr")).to_have_count(len(hosts))
    with page.expect_response(lambda response: "/v1/hosts?q=" in response.url):
        page.get_by_role("searchbox", name="호스트 검색").fill("없는-이름")
    expect(page.locator("#app .empty")).to_have_text(message)
    assert page.problems == []


def test_the_list_never_shows_an_unknown_reboot_state_as_blank(fleet, make_page):
    page = make_page()
    open_route(page, fleet.base, "#/hosts")
    place = page.locator("#app thead th").all_inner_texts().index("재부팅")
    cells = {row.locator("td").nth(1).inner_text(): row.locator("td").nth(place).inner_text() for row in page.locator("#app tbody tr").all()}
    assert cells["own-kernel"] == "확인하지 못함" and cells["healthy"] == "필요 없음"


# --- 검색 ---

SEARCHED = pytest.mark.parametrize("address, box, path", [
    ("#/hosts", "호스트 검색", "hosts"), ("#/kernels", "호스트 검색", "kernels/hosts"), ("#/assets", "자산 검색", "assets"),
    ("#/network", "IP·MAC 검색", "network/ips")])                                # 서버마다 묶은 목록


@SEARCHED
def test_typing_goes_on_when_a_search_fails_and_when_it_works_again(fleet, make_page, address, box, path):
    """오류 문구가 나오고 사라질 때 검색칸까지 새로 그려, 이어서 치던 글자를 잃었다."""
    page = make_page()
    open_route(page, fleet.base, address)
    page.route(f"**/v1/{path}?*", lambda route: route.abort(), times=1)
    page.get_by_role("searchbox", name=box).focus()
    page.keyboard.type("없")
    alert = page.locator("#app").get_by_role("alert")
    expect(alert).to_contain_text("서버에 연결할 수 없습니다")
    page.keyboard.type("는 ")
    expect(page.locator("#app .empty")).to_be_visible()
    page.keyboard.type("이름")
    expect(page.get_by_role("searchbox", name=box)).to_have_value("없는 이름")
    expect(alert).to_have_count(0)


@SEARCHED
def test_a_search_that_is_not_answered_yet_does_not_show_the_last_answer_as_its_own(fleet, make_page, address, box, path):
    """검색을 지우면 답이 올 때까지 '호스트 (0)'과 '조건에 맞는 호스트가 없습니다'가, 실패하면 앞의 검색어로 센 수가 남아 있었다."""
    page, waiting = make_page(), []
    open_route(page, fleet.base, f"{address}?q=없는-이름")
    app, search = page.locator("#app"), page.get_by_role("searchbox", name=box)
    heading, alert, loading = app.locator(".grid-heading"), app.get_by_role("alert"), app.get_by_text("불러오는 중…", exact=True)
    rows = app.locator("section").filter(has=search).locator("[role=region], summary").first
    expect(app.locator(".empty")).to_be_visible()
    page.route(f"**/v1/{path}?*", waiting.append)
    for word, answer in (("", lambda call: call.abort()), (None, lambda call: call.abort()), (None, lambda call: call.continue_())):
        with page.expect_request(f"**/v1/{path}?*"):
            search.fill(word) if word is not None else alert.get_by_role("button", name="다시 시도").click()
        expect(loading).to_be_visible()
        expect(app.locator(".empty, .error")).to_have_count(0)
        expect(heading).not_to_contain_text("0")
        answer(waiting.pop())
        expect(loading).to_have_count(0)
        # 치던 칸은 그대로 두고, 누른 '다시 시도'가 사라졌으면 그 자리에 온 것에서 이어서 쓴다
        expect(search if word is not None else alert.get_by_role("button").or_(rows)).to_be_focused()
    expect(alert).to_have_count(0)
    expect(heading).to_contain_text(re.compile(r"\d"))


# --- 연결된 자산 ---

def test_a_linked_asset_shows_the_same_collection_problems(fleet, make_page):
    asset = fleet.call("/v1/assets", "POST", {"asset_no": "P-1", "kind": "physical", "hostname": "partial"})
    page = make_page()
    open_route(page, fleet.base, f"#/assets/{asset['id']}")
    expect(notice(page, "일부만 수집했습니다.")).to_contain_text("못 읽은 폴더 2개")
    open_route(page, fleet.base, f"#/assets/{asset['id']}?tab=software")
    assert collectors(page) == {"software.dpkg": ["일부만 수집", "못 읽은 폴더 2개; 길이나 형식이 맞지 않는 항목 1건을 버렸습니다."]}
    for tab in ("software", "cves", "network", "history"):    # 이유는 접혀 있거나 다른 탭에 있다
        open_route(page, fleet.base, f"#/assets/{asset['id']}?tab={tab}")
        expect(page.get_by_label("자산 요약 정보")).to_contain_text("일부만 수집")
    assert page.problems == []


@pytest.mark.parametrize("host_id", ["site/web01", "a?b=c#d&e=%2F", "100% 서버\\1", "\"'><img src=x onerror=alert(1)>"])
def test_a_host_with_an_awkward_id_can_be_opened_changed_and_deleted(tmp_path, make_page, host_id):
    """'/' 가 든 ID 는 이제 받지 않는다. 그 전에 저장된 서버를 정리하려면 화면에서 열려야 한다."""
    with running_fleet(tmp_path) as fleet:
        IngestService(fleet.repo, fleet.clock).ingest(make_snapshot(
            at=fleet.clock(), host_id=host_id, hostname="awkward", packages=[dpkg("bash", "5.1")], ports=[port("tcp", 22, "0.0.0.0")]))
        page = make_page()
        page.on("dialog", lambda dialog: dialog.accept())
        open_route(page, fleet.base, "#/hosts")
        page.get_by_role("link", name="awkward", exact=True).click()
        settle(page)
        expect(page.get_by_role("heading", level=1)).to_contain_text("awkward")
        expect(page.locator("dt:text-is('host_id') + dd")).to_have_text(host_id)
        page.get_by_text("받은 기록", exact=False).first.click()
        expect(page.get_by_role("region", name="받은 기록").locator("tbody tr")).to_have_count(1)
        tabs = page.get_by_role("navigation", name="서버 상세")
        for name, text in (("소프트웨어", "bash"), ("취약점", "영향이 확인되거나 확인이 필요한 취약점이 없습니다."), ("커널", "설치된 커널"), ("컨테이너", "컨테이너가 없습니다.")):
            tabs.get_by_role("link", name=name, exact=True).click()
            settle(page)
            expect(page.locator("#app").get_by_text(text, exact=True).first).to_be_visible()
        tabs.get_by_role("link", name="네트워크").click()
        settle(page)
        page.get_by_role("link", name="tcp/22").click()
        settle(page)
        expect(page.locator("details.server-group")).to_have_count(1)
        page.go_back()
        settle(page)
        tabs.get_by_role("link", name="기본 정보").click()
        settle(page)
        page.locator("textarea[name=tags]").fill("team=ops")
        page.get_by_role("button", name="저장", exact=True).click()
        expect(page.get_by_role("status").filter(has_text="저장했습니다.")).to_be_visible()
        assert fleet.call("/v1/hosts")[0]["tags"] == {"team": "ops"}
        tabs.get_by_role("link", name="변경 이력").click()
        settle(page)
        page.get_by_role("link", name="이 호스트의 전체 이력").click()
        settle(page)
        assert hash_query(page) == {"host": [host_id]}
        page.go_back()
        settle(page)
        page.get_by_role("button", name="호스트 삭제").click()
        expect(page).to_have_url(re.compile("#/hosts$"))
        assert fleet.call("/v1/hosts") == []
        assert page.problems == []


def test_an_interface_with_thousands_of_addresses_is_summed_up(tmp_path, make_page):
    """IPVS 를 쓰는 쿠버네티스 노드는 장치 하나에 서비스마다 주소가 붙는다. 다 적으면 그 아래의 포트까지 갈 수 없다."""
    services = [f"10.96.{i // 250}.{i % 250 + 1}/32" for i in range(10_100)]
    with running_fleet(tmp_path) as fleet:
        fleet.report("node", interfaces=[iface("eth0", addresses=("192.0.2.1/24", "2001:db8::1/64")), iface("br0", "", ()),
                                         iface("four", "", [f"192.0.2.{n}/32" for n in range(11, 15)]), iface("kube-ipvs0", "", services)])
        asset = fleet.call("/v1/assets", "POST", {"asset_no": "P-1", "kind": "physical", "host_id": "node"})
        page = make_page(width=390)
        reason = "한 번에 받는 상한을 넘은 106건을 버렸습니다. 이전 회차와 비교할 수 없어 변경 이력은 남기지 않았습니다."
        for route in ("#/hosts/node?section=network", f"#/assets/{asset['id']}?tab=network"):
            open_route(page, fleet.base, route)
            if route.startswith("#/hosts"):
                expect(notice(page, "일부만 수집했습니다.")).to_contain_text(f"network.interfaces: {reason}")
            else:
                assert collectors(page)["network.interfaces"] == ["일부만 수집", reason]
            table = page.get_by_role("region", name=re.compile("인터페이스")).locator("tbody")
            shown = {row.locator("td").first.inner_text().split()[0]: row.locator("td").last.inner_text().split("\n") for row in table.locator("tr").all()}
            assert shown == {"eth0": ["192.0.2.1/24", "2001:db8::1/64"], "kube-ipvs0": ["10.96.0.1/32", "10.96.0.2/32", "10.96.0.3/32", "외 9,991개"],
                             "br0": ["전역 주소 없음"], "four": [f"192.0.2.{n}/32" for n in range(11, 15)]}
            assert_usable(page)
            page.get_by_role("link", name="외 9,991개").click()
            settle(page)
            assert hash_query(page) == {"host": ["node"], "q": ["kube-ipvs0"]}
            expect(page.locator(".grid-toolbar-count")).to_have_text("9,994개")
            expect(page.locator(".server-count")).to_have_text("네트워크 주소 9,994개")
        assert page.problems == []
