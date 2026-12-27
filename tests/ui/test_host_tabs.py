"""서버 상세의 탭: 주소로 열리고, 보던 목록으로 돌아가며, 그대로 믿으면 안 되는 값을 그 값이 있는 탭에서 알린다."""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

import pytest
from tests.ui.browser import expect, hash_query, open_route, press_menu, settle, spilled_cells  # 먼저 가져와야 playwright 가 없는 환경에서 모듈이 건너뛰어진다
from swinventory.common.models import PackageRecord
from swinventory.server.impact import Assessment, Finding, ecosystem
from swinventory.server.timeutil import normalize_ts
from tests.server.conftest import ctr, dpkg, hw, iface, k8s, make_snapshot, port
from tests.ui.checks import ROW_METRICS_JS, assert_usable, rows_over_two_lines
from tests.ui.fleet import UBUNTU, running_fleet
from tests.ui.site import ING, RD

LONG = " ".join(["취약점 설명이 아주 깁니다."] * 40)
ASSET_NO = "P-" + "8" * 62        # 대장이 받는 한도까지 긴 자산번호
FOUND = 52              # 탭이 한 번에 보여 주는 50건보다 많다
AFFECTED = f"영향 확인·확인 필요 ({FOUND})"

# 주소의 section → (탭 이름, 탭의 제목들, 그 탭에서만 받는 자료)
TABS = {
    "": ("기본 정보", ["수집 정보", "장비·자산", "태그 (소유팀·환경 등)"], set()),
    "software": ("소프트웨어", ["설치된 소프트웨어 (4)", "설치 항목"], {"/v1/hosts/busy/software-summary", "/v1/software-request-scopes/me"}),
    "cves": ("취약점", [AFFECTED], {"/v1/vulnerabilities"}),
    "network": ("네트워크", ["인터페이스", "포트"], set()),
    "kernel": ("커널", ["커널 상태"], set()),
    "containers": ("컨테이너", ["수집된 컨테이너"], set()),
    "events": ("변경 이력", ["변경 이력"], set()),
}


@pytest.fixture(scope="module")
def fleet(tmp_path_factory):
    with running_fleet(tmp_path_factory.mktemp("tabs")) as fleet:
        everything = {"interfaces": [iface(), iface("docker0", addresses=("172.17.0.1/16",))], "ports": [port("tcp", 22), port("tcp", 23)],
                      "containers": [ctr(), ctr("api", pod="api-1", namespace="shop")], "k8s": k8s(), "hardware": hw(serial="SN-1")}
        installed = [dpkg("openssl", "1.0"), dpkg("bash", "5.1"), dpkg("tree", "2.0"), PackageRecord("dpkg", "CorpDesk", "1.0", package_type="application")]
        fleet.report("busy", "busy.example", packages=[dpkg("openssl", "1.0")], ago=timedelta(hours=2), **everything)
        fleet.report("busy", "busy.example", packages=installed, **everything)
        fleet.report("plain", "plain.example")
        # 넷 가운데 둘은 실패했고 하나는 일부만 모았고 하나는 닷새 동안 보내지 않았다
        fleet.report("troubled", "troubled.example", packages=[dpkg("bash", "5.1")], ago=timedelta(days=5), clock_off=timedelta(hours=2), **everything)
        fleet.report("troubled", "troubled.example", clock_off=timedelta(hours=2), sources=(), ports=[port("tcp", 22)], containers=[ctr()],
                     errors={"software.dpkg": "잠김", "kernel": "읽지 못함"}, collected=["os", "network.ports", "containers"], warnings={"containers": "docker=failed"})
        fleet.report("off", containers=[ctr()], ago=timedelta(hours=2))
        fleet.report("off", disabled=["containers"])
        fleet.report("gone", ago=timedelta(days=6))
        old = datetime.now(timezone.utc) - timedelta(days=3)
        for now in (old, datetime.now(timezone.utc)):       # 같은 스냅샷만 다시 보낸다: 통신은 되지만 자료는 사흘 전의 것이다
            fleet.clock.now = now
            fleet.call("/v1/ingest", "POST", make_snapshot(host_id="stuck", hostname="stuck", at=old).to_dict(), token=ING)
        fleet.asset = fleet.call("/v1/assets", "POST", {"asset_no": ASSET_NO, "kind": "physical", "host_id": "busy", "primary_owner": "김담당"})["id"]
        fleet.call("/v1/hosts/busy/tags", "PUT", {"team": "infra", "memo": "내년 3월까지 쓰고 반납할 서버라 새 프로그램은 설치하지 않습니다. 문의는 기반팀으로 하세요."})

        known = [f"CVE-2026-{number}" for number in range(1000, 1000 + FOUND)]
        fleet.repo.fill_vulnerabilities([{"cve_id": cve, "description": LONG, "references": []} for cve in known])
        at, place = normalize_ts(datetime.now(timezone.utc)), ecosystem("dpkg", UBUNTU.name, UBUNTU.version)
        fleet.repo.replace_assessments("osv", [
            Assessment([(place, "dpkg", "openssl", "1.0", "")], {cve: Finding("confirmed", (cve,)) for cve in known[:-1]}, "no_observed_match"),
            Assessment([(place, "dpkg", "bash", "5.1", "")], {known[-1]: Finding("needs_review", (known[-1],))}, "no_observed_match")], at)
        for source in ("cisa_kev", "nvd", "osv", "nvd_cpe"):
            fleet.repo.record_vulnerability_feed(source, "ok", at, at, "")
        yield fleet


def tab_bar(page):
    return page.get_by_role("navigation", name="서버 상세")


def current(page) -> str:
    return tab_bar(page).locator("[aria-current=page]").inner_text()


def notices(page) -> dict[str, list[str]]:
    """알림의 제목마다 그 아래에 적힌 줄."""
    return {box.locator("strong").inner_text(): box.locator("> div").all_inner_texts() for box in page.locator("#app .notice").all()}


def back_link(page):
    return page.locator("#app .back-link")


# --- 주소와 이동 ---

@pytest.mark.parametrize("section", TABS)
def test_each_tab_opens_by_its_address_and_reads_only_what_it_shows(fleet, make_page, section):
    page, asked = make_page(), []
    page.on("request", lambda request: asked.append(request.url.removeprefix(fleet.base).split("?")[0]) if "/v1/" in request.url else None)
    open_route(page, fleet.base, f"#/hosts/busy?section={section}")
    name, headings, reads = TABS[section]
    assert (current(page), page.title()) == (name, "busy.example · 호스트 · swinventory")
    assert [title.split("\n")[0] for title in page.locator("#app h2:visible").all_inner_texts()] == headings
    assert set(asked) - {"/v1/auth/me", "/v1/whoami", "/v1/hosts/busy"} == reads
    assert page.problems == []


@pytest.mark.parametrize("scheme, width", [("light", 1360), ("dark", 1360), ("light", 390)])
def test_every_tab_can_be_read_at_any_width(fleet, make_page, scheme, width):
    page = make_page(width=width, scheme=scheme)
    for host in ("busy", "troubled"):
        for section in TABS:
            open_route(page, fleet.base, f"#/hosts/{host}?section={section}")
            assert_usable(page)
            assert spilled_cells(page) == [], (host, section)


def test_a_long_asset_number_stays_inside_the_cards_of_a_phone(fleet, make_page):
    """좁은 화면의 카드는 옆으로 밀 수 없다. 자산번호가 줄을 바꾸지 않으면 카드가 모두 넓어져 판정과 링크가 화면 밖으로 나간다."""
    page = make_page(width=390)
    for route in ("#/cves/CVE-2026-1000", "#/cves"):
        open_route(page, fleet.base, route)
        if route == "#/cves":
            page.get_by_role("button", name="CVE-2026-1000", exact=True).click()
        expect(page.locator("#app").get_by_role("link", name=ASSET_NO, exact=True).last).to_be_visible()
        assert spilled_cells(page) == [], route
        assert_usable(page)


def test_moving_between_the_tabs_keeps_the_list_to_go_back_to(fleet, make_page):
    page = make_page()
    open_route(page, fleet.base, "#/hosts?has=clock_skew_seconds&q=trou")
    page.get_by_role("link", name="troubled.example", exact=True).click()
    settle(page)
    for section in [*TABS][1:] + [""]:
        name, *_ = TABS[section]
        page.mouse.wheel(0, 600)
        tab_bar(page).get_by_role("link", name=name, exact=True).click()
        settle(page)
        assert current(page) == name and hash_query(page).get("section", [""]) == [section]
        assert page.evaluate("[scrollY, document.activeElement.localName]") == [0, "h1"], name
    expect(back_link(page)).to_have_text("← 호스트 목록")
    back_link(page).click()
    settle(page)
    assert hash_query(page) == {"has": ["clock_skew_seconds"], "q": ["trou"]}
    expect(page.get_by_role("link", name="troubled.example", exact=True)).to_be_focused()


def test_a_server_far_down_a_long_list_is_returned_to(fleet, make_page):
    """목록은 200대씩 이어 그린다. 뒤쪽 서버를 보고 오면 처음 200대로 줄어, 보던 서버를 다시 찾아야 했다."""
    page = make_page()
    real = next(host for host in fleet.call("/v1/hosts") if host["host_id"] == "busy")
    others = [{**real, "host_id": f"h{n:03}", "hostname": f"node{n:03}.example"} for n in range(449)]
    page.route("**/v1/hosts?*", lambda route: route.fulfill(json=[*others[:430], real, *others[430:]]))
    open_route(page, fleet.base, "#/hosts")
    rows, more, link = page.locator("#app tbody tr"), page.get_by_role("button", name="개 더 보기"), page.get_by_role("link", name=real["hostname"], exact=True)
    more.click()
    more.click()
    link.click()
    settle(page)
    back_link(page).click()
    expect(link).to_be_focused()
    expect(link).to_be_in_viewport()
    expect(rows).to_have_count(450)
    page.get_by_role("navigation", name="주 메뉴").get_by_role("link", name="개요").click()
    settle(page)
    press_menu(page, "호스트·자산", "호스트")
    expect(rows).to_have_count(200)                                     # 메뉴로 새로 연 목록은 처음부터 그린다


def test_the_row_that_was_opened_is_returned_to_among_rows_of_the_same_server(fleet, make_page):
    """변경 이력에는 같은 서버의 줄이 이어진다. 뒤쪽 줄에서 그 서버를 보고 돌아오면 첫 줄로 가, 보던 줄을 다시 찾아야 했다."""
    page = make_page()
    open_route(page, fleet.base, "#/events?host=busy")
    links = page.locator("#app tbody").get_by_role("link", name="busy.example", exact=True)
    assert links.count() > 1
    links.last.click()
    settle(page)
    back_link(page).click()
    settle(page)
    expect(links.last).to_be_focused()

    links.last.click()
    settle(page)
    page.route("**/v1/events?*", lambda route: route.fulfill(json={"items": route.fetch().json()["items"][:2], "total": 2}))
    back_link(page).click()                                             # 그사이 줄었으면 남은 것 가운데 마지막 줄이다
    settle(page)
    expect(links).to_have_count(2)
    expect(links.last).to_be_focused()


def test_the_back_button_goes_through_the_tabs_that_were_opened(fleet, make_page):
    page = make_page()
    open_route(page, fleet.base, "#/hosts/busy")
    for name in ("네트워크", "커널"):
        tab_bar(page).get_by_role("link", name=name, exact=True).click()
        settle(page)
    for name in ("네트워크", "기본 정보"):
        page.go_back()
        settle(page)
        assert current(page) == name


@pytest.mark.parametrize("section", ["constructor", "overview", "%00"])
def test_an_unknown_tab_opens_the_first_one(fleet, make_page, section):
    page = make_page()
    open_route(page, fleet.base, f"#/hosts/busy?section={section}")
    assert current(page) == "기본 정보" and page.problems == []


@pytest.mark.parametrize("left, text", [("#/hosts?status=ok", "← 호스트 목록"), ("#/hosts", "← 호스트 목록"), ("#/kernels?q=5.15", "← 이전 화면")])
def test_the_link_back_names_the_screen_that_was_left(fleet, make_page, left, text):
    page = make_page()
    open_route(page, fleet.base, f"#/hosts/busy?return={left.replace('#', '%23').replace('?', '%3F').replace('=', '%3D')}")
    expect(back_link(page)).to_have_text(text)
    expect(back_link(page)).to_have_attribute("href", left)


@pytest.mark.parametrize("screen, tab", [
    ("#/kernels?q=busy", "커널"), ("#/network?q=busy", "네트워크"), ("#/network/ports/tcp/22", "네트워크"), ("#/containers/list?q=busy", "컨테이너"),
    ("#/software/openssl?source=dpkg&version=1.0", "소프트웨어"), ("#/cves/CVE-2026-1000", "취약점"), ("#/events?host=busy", "변경 이력")])
def test_a_server_opens_on_the_tab_of_the_list_it_was_found_in(fleet, make_page, screen, tab):
    page = make_page()
    open_route(page, fleet.base, screen)
    left = page.url
    page.get_by_role("link", name="busy.example", exact=True).first.click()
    settle(page)
    assert current(page) == tab
    back_link(page).click()
    settle(page)
    assert page.url == left and page.problems == []


def test_saving_the_asset_does_not_lose_the_way_back(fleet, make_page):
    """저장했다는 안내는 한 번만 보이고, 그 뒤에 새로 고쳐도 보던 목록으로 돌아간다."""
    page = make_page()
    open_route(page, fleet.base, "#/hosts/busy?section=network&saved=1&return=%23%2Fhosts%3Fstatus%3Dok")
    expect(page.locator("#app").get_by_role("status").filter(has_text="자산 정보를 저장했습니다.")).to_be_visible()
    assert hash_query(page) == {"section": ["network"], "return": ["#/hosts?status=ok"]}
    page.reload()
    settle(page)
    expect(page.get_by_text("자산 정보를 저장했습니다.")).to_have_count(0)
    expect(back_link(page)).to_have_attribute("href", "#/hosts?status=ok")


def test_asking_for_software_opens_the_tab_and_then_the_search(fleet, make_page):
    page = make_page()
    open_route(page, fleet.base, "#/hosts/busy?section=kernel&return=%23%2Fkernels")
    ask, search = page.get_by_role("button", name="SW 사용 신청"), page.get_by_role("searchbox", name="설치된 소프트웨어 검색")
    ask.click()
    settle(page)
    assert current(page) == "소프트웨어" and hash_query(page) == {"section": ["software"], "return": ["#/kernels"]}
    search.fill("bash")
    page.locator("#host-software > summary").click()
    expect(search).to_be_hidden()
    ask.click()
    expect(search).to_be_focused()
    assert hash_query(page) == {"section": ["software"], "return": ["#/kernels"], "software_q": ["bash"]}


# --- 탭마다의 알림 ---

FAILED, PARTIAL, OLD = "마지막 수집에서 실패한 항목이 있습니다.", "일부만 수집했습니다.", "수집 자료가 오래되었거나 성공 기록이 없습니다."
CLOCK = "이 서버의 시계가 2시간 빠릅니다."


@pytest.mark.parametrize("section, wanted", [
    ("", {CLOCK: [], FAILED: ["kernel: 읽지 못함", "software.dpkg: 잠김"], PARTIAL: ["containers: docker=failed"], OLD: ["hardware", "kernel", "network.interfaces", "software.dpkg"]}),
    ("software", {FAILED: ["software.dpkg: 잠김"], OLD: ["software.dpkg"]}),
    ("network", {OLD: ["network.interfaces"]}),
    ("kernel", {FAILED: ["kernel: 읽지 못함"], OLD: ["kernel"]}),
    ("containers", {PARTIAL: ["containers: docker=failed"]}),
    ("cves", {}), ("events", {}),
])
def test_a_tab_tells_what_is_wrong_with_its_own_values(fleet, make_page, section, wanted):
    """소프트웨어 탭의 주소로 바로 들어온 사람은 기본 정보 탭을 보지 않는다. 닷새 전의 목록을 지금 것으로 읽는다."""
    page = make_page()
    open_route(page, fleet.base, f"#/hosts/troubled?section={section}")
    shown = notices(page)
    assert set(shown) == set(wanted)
    for title in (FAILED, PARTIAL):
        assert [line for line in shown.get(title, []) if ": " in line] == wanted.get(title, [])
    assert [line.split(" · ")[0] for line in shown.get(OLD, [])] == wanted.get(OLD, [])
    assert all(re.search(r" · 마지막 성공 \d{4}-\d\d-\d\d \d\d:\d\d$", line) for line in shown.get(OLD, []))
    expect(page.locator("#app h1")).to_contain_text("시계 오차")       # 서버 전체의 사정은 어느 탭에서나 이름 옆에 보인다
    expect(page.locator("#app h1")).to_contain_text("일부만 수집")


def test_a_collector_that_was_turned_off_is_not_reported_as_old(fleet, make_page):
    page = make_page()
    for section in ("", "containers"):
        open_route(page, fleet.base, f"#/hosts/off?section={section}")
        expect(page.locator("#app .notice")).to_have_count(0)


@pytest.mark.parametrize("host, wanted", [
    ("gone", r"^마지막 수집은 6일 전이고, 보이는 값은 그때의 상태입니다\. 서버가 켜져 있는지, 에이전트가 실행되고 있는지 확인하세요\.$"),
    ("stuck", r"^마지막 통신은 (방금 전|\d+분 전)이지만 자료는 3일 전의 것입니다\. 에이전트의 로그를 확인하세요\.$"),
])
def test_a_server_that_stopped_is_told_apart_from_one_whose_data_stopped(fleet, make_page, host, wanted):
    """서버가 꺼진 것과 에이전트가 같은 자료만 다시 보내는 것은 할 일이 다르다."""
    page = make_page()
    title = {"gone": "수집이 끊겼습니다.", "stuck": "수집 자료가 멈췄습니다."}[host]
    for section in TABS:
        open_route(page, fleet.base, f"#/hosts/{host}?section={section}")
        expect(page.locator("#app h1")).to_contain_text("수집 끊김")
        shown = notices(page)
        assert list(shown) == ([title] if TABS[section][0] in ("기본 정보", "소프트웨어", "네트워크", "커널", "컨테이너") else [])
        assert all(re.match(wanted, line) for lines in shown.values() for line in lines), shown


def test_the_first_tab_has_the_time_of_the_data_and_of_the_contact(fleet, make_page):
    page = make_page()
    open_route(page, fleet.base, "#/hosts/stuck")
    expect(page.locator("dt:text-is('마지막 수집') + dd")).to_contain_text("(3일 전)")
    expect(page.locator("dt:text-is('마지막 통신') + dd")).to_contain_text(re.compile(r"\((방금 전|\d+분 전)\)"))
    open_route(page, fleet.base, "#/hosts?q=stuck")
    place = page.locator("#app thead th").all_inner_texts().index("마지막 수집")
    expect(page.locator("#app tbody tr").locator("td").nth(place)).to_have_text("3일 전")


# --- 취약점 탭 ---

def test_the_vulnerabilities_that_matter_most_are_listed_and_the_rest_is_linked(fleet, make_page):
    page = make_page()
    open_route(page, fleet.base, "#/hosts/busy?section=cves")
    rows = page.locator("#app tbody tr")
    expect(rows).to_have_count(50)
    expect(rows.first).to_contain_text("영향 확인")
    expect(page.locator("#app .hint")).to_have_text(f"우선순위가 높은 50건을 표시합니다. 전체 {FOUND}건 보기")
    assert rows_over_two_lines(page.evaluate(ROW_METRICS_JS)) == [], "설명이 길어도 행은 두 줄을 넘지 않는다"
    expect(rows.first.locator("td").last.locator("[title]")).to_have_attribute("title", LONG)
    for name in ("이 서버의 취약점 전체 보기", f"전체 {FOUND}건 보기"):
        expect(page.get_by_role("link", name=name)).to_have_attribute("href", "#/cves?host=busy&impact=affected")
    # 묻지 않은 것이 있으면 목록에 없다고 안전한 것이 아니다
    expect(page.get_by_role("list", name="판정하지 못한 소프트웨어")).to_contain_text("소프트웨어 2개")


def test_a_server_without_vulnerabilities_says_so(fleet, make_page):
    page = make_page()
    open_route(page, fleet.base, "#/hosts/plain?section=cves")
    expect(page.locator("#app .empty")).to_have_text("영향이 확인되거나 확인이 필요한 취약점이 없습니다.")
    expect(page.locator("#app .hint")).to_have_count(0)


def test_a_failure_to_read_the_vulnerabilities_stays_inside_the_tab(fleet, make_page):
    page = make_page()
    page.route("**/v1/vulnerabilities?*", lambda route: route.fulfill(status=503, json={"detail": "데이터베이스가 바쁩니다."}), times=1)
    page.goto(f"{fleet.base}/#/hosts/busy?section=cves")
    expect(page.locator("#app").get_by_role("alert")).to_have_text("취약점을 불러오지 못했습니다: 데이터베이스가 바쁩니다. 다시 시도")
    expect(tab_bar(page)).to_be_visible()
    page.get_by_role("button", name="다시 시도").click()
    expect(page.locator("#app tbody tr")).to_have_count(50)


def test_returning_twice_from_a_vulnerability_leads_to_the_list_that_was_left(fleet, make_page):
    page = make_page()
    open_route(page, fleet.base, "#/hosts?q=busy")
    page.get_by_role("link", name="busy.example", exact=True).click()
    settle(page)
    tab_bar(page).get_by_role("link", name="취약점", exact=True).click()
    settle(page)
    page.locator("#app tbody a").first.click()
    settle(page)
    expect(page.locator("#app h1")).to_contain_text("CVE-2026-")
    assert hash_query(page)["host"] == ["busy"]
    page.get_by_role("link", name=re.compile("^←")).click()
    settle(page)
    assert current(page) == "취약점"
    back_link(page).click()
    settle(page)
    assert hash_query(page) == {"q": ["busy"]}


# --- 나머지 탭 ---

def test_the_network_tab_keeps_what_marks_an_internal_address(fleet, make_page):
    page = make_page()
    open_route(page, fleet.base, "#/hosts/busy?section=network")
    interfaces, ports = (page.get_by_role("region", name=name, exact=True) for name in ("인터페이스", "포트"))
    assert interfaces.locator("thead th").all_inner_texts() == ["이름", "MAC", "상태", "주소"]
    expect(interfaces.locator("tbody tr").filter(has_text="docker0")).to_contain_text("내부용")
    expect(ports.locator("tbody tr").filter(has_text="tcp/23")).to_contain_text("주의")
    expect(ports.get_by_role("link", name="tcp/22")).to_have_attribute("href", "#/network/ports/tcp/22?host=busy")
    expect(page.locator("#app .hint")).to_have_text("노출은 바인딩 주소 기준입니다. 방화벽 규칙은 반영되지 않습니다.")


@pytest.mark.parametrize("section", ["network", "containers"])
def test_the_blocks_of_a_tab_do_not_touch(fleet, make_page, section):
    page = make_page()
    open_route(page, fleet.base, f"#/hosts/busy?section={section}")
    first, second = (box.bounding_box() for box in page.locator("#app .grid-stack > *:is(.panel, .list-dataset)").all()[:2])
    assert second["y"] - (first["y"] + first["height"]) >= 8


def test_the_history_tab_leads_to_the_whole_history(fleet, make_page):
    page = make_page()
    open_route(page, fleet.base, "#/hosts/busy?section=events")
    assert "호스트" not in page.locator("#app thead th").all_inner_texts()        # 모든 줄이 이 서버다
    expect(page.locator("#app tbody")).to_contain_text("CorpDesk")
    expect(page.get_by_role("link", name="이 호스트의 전체 이력 →")).to_have_attribute("href", "#/events?host=busy")


# --- 삭제 ---

LINKED = "'desk.example' 에 SW 신청 범위나 신청·승인 이력이 연결되어 있습니다.\n이력은 남습니다. 처리 중인 신청을 닫고 유효한 승인을 끝낸 뒤 삭제할까요?"


def test_a_server_with_requests_is_asked_about_once_more(fleet, make_page):
    """승인된 소프트웨어가 있는 서버를 잘못 고르면, 다시 수집돼도 승인은 돌아오지 않는다."""
    desk = {"source": "dpkg", "name": "CorpDesk", "arch": "amd64", "version": "1.0"}
    fleet.report("desk", "desk.example", packages=[PackageRecord(**desk, package_type="application")])
    batch = fleet.call("/v1/software-request-batches", "POST", {"host_id": "desk", "items": [desk], "purpose": "고객 문서 작성에 사용합니다."},
                       token=fleet.requester("desk"))
    page, asked, answers = make_page(), [], iter([True, False, True, True])
    page.on("dialog", lambda question: (asked.append(question.message), question.accept() if next(answers) else question.dismiss()))
    open_route(page, fleet.base, "#/hosts/desk")
    remove = page.get_by_role("button", name="호스트 삭제")
    remove.click()
    expect(remove).to_be_enabled()
    assert asked[0].startswith("'desk.example' 와(과) 모든 이력을 삭제합니다.") and asked[1:] == [LINKED]
    assert fleet.call(f"/v1/software-request-batches/{batch['id']}")["status"] == "submitted", "그만두면 아무것도 바뀌지 않는다"
    remove.click()
    expect(page).to_have_url(re.compile("#/hosts$"))
    assert asked[3:] == [LINKED] and "desk" not in {host["host_id"] for host in fleet.call("/v1/hosts")}
    assert fleet.call(f"/v1/software-request-batches/{batch['id']}")["status"] == "withdrawn"


def test_a_server_without_requests_is_asked_about_once(fleet, make_page):
    fleet.report("spare", "spare.example")
    page, asked = make_page(), []
    page.on("dialog", lambda question: (asked.append(question.message), question.accept()))
    open_route(page, fleet.base, "#/hosts/spare")
    page.get_by_role("button", name="호스트 삭제").click()
    expect(page).to_have_url(re.compile("#/hosts$"))
    assert len(asked) == 1


# --- 볼 수만 있는 사람 ---

def test_the_assigned_see_their_server_without_the_controls_of_an_administrator(fleet, make_page):
    page = make_page(fleet.requester("busy", "plain"))
    open_route(page, fleet.base, "#/hosts/busy")
    expect(back_link(page)).to_have_text("← 내 서버")
    for absent in ("호스트 삭제", "자산으로 등록", "저장"):
        expect(page.get_by_role("button", name=absent)).to_have_count(0)
    expect(page.locator("textarea")).to_have_count(0)
    tags = page.locator(".panel").filter(has=page.get_by_role("heading", name="태그", exact=True))
    expect(tags).to_contain_text("team=infra")
    expect(page.get_by_role("button", name="SW 사용 신청")).to_be_visible()
    open_route(page, fleet.base, "#/hosts/busy?section=containers")
    expect(page.locator("dt:text-is('클러스터') + dd")).to_have_text("a" * 64)     # 링크가 없으므로 줄이지 않는다
    open_route(page, fleet.base, "#/hosts/plain")
    for absent in ("호스트 삭제", "자산으로 등록"):
        expect(page.get_by_role("button", name=absent)).to_have_count(0)
    expect(page.locator(".panel").filter(has=page.get_by_role("heading", name="태그", exact=True))).to_contain_text("없음")
    for section in TABS:
        open_route(page, fleet.base, f"#/hosts/busy?section={section}")
        assert_usable(page)
        dead = [href for href in page.locator("#app a").evaluate_all("(links) => links.map((link) => link.getAttribute('href'))")
                if not href.startswith(("#/hosts", "#/cves", "#/events", "#/software/", "#/sw-requests"))]
        assert dead == [], section


def test_the_long_values_of_a_server_stay_inside_the_phone_of_the_assigned(fleet, make_page):
    """담당자에게는 태그가 입력칸이 아니라 꼬리표로, 자산번호가 링크가 아니라 글자로 보인다. 둘 다 줄을 바꿔야 화면이 옆으로 밀리지 않는다."""
    page = make_page(fleet.requester("busy"), width=390)
    for route in ("#/hosts/busy", "#/cves/CVE-2026-1000"):
        open_route(page, fleet.base, route)
        expect(page.locator("#app").get_by_text(ASSET_NO, exact=True).first).to_be_visible()
        assert spilled_cells(page) == [], route
        assert_usable(page)


def test_the_assigned_go_back_only_to_a_screen_they_have(fleet, make_page):
    """다른 사람이 보낸 주소에는 그 사람이 보던 화면이 돌아갈 곳으로 적혀 있다. 담당자에게 없는 화면이면 눌렀을 때 내 현황으로 튕긴다."""
    page = make_page(fleet.requester("busy"))
    open_route(page, fleet.base, "#/hosts/busy?return=%23%2Fcves%3Fimpact%3Dconfirmed")
    expect(back_link(page)).to_have_attribute("href", "#/cves?impact=confirmed")
    open_route(page, fleet.base, "#/hosts/busy?return=%23%2Fassets%3Fq%3Ddesk")
    expect(back_link(page)).to_have_text("← 내 서버")
    back_link(page).click()
    expect(page).to_have_url(re.compile("#/hosts$"))


def test_the_assigned_are_not_told_whether_the_server_of_another_exists(fleet, make_page):
    page = make_page(fleet.requester("busy"))
    for host in ("plain", "no-such-host"):
        page.goto(f"{fleet.base}/?{host}#/hosts/{host}")
        expect(page.locator("#app").get_by_role("alert")).to_have_text("불러오지 못했습니다: 할당된 서버를 찾을 수 없습니다.")


def test_a_reader_sees_the_switched_off_controls(fleet, make_page):
    page = make_page(RD)
    open_route(page, fleet.base, "#/hosts/plain")
    for name in ("호스트 삭제", "자산으로 등록", "저장"):
        expect(page.get_by_role("button", name=name)).to_be_disabled()
    expect(page.get_by_role("button", name="SW 허용 현황")).to_be_visible()
