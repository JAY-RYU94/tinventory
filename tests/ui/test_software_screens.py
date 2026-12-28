"""소프트웨어 목록과 상세: 이름이 같아도 출처가 다르면 다른 소프트웨어로 보이고, 정렬과 조건이 쪽을 넘겨도 남는가."""
from __future__ import annotations

import re
from dataclasses import replace
from datetime import datetime, timezone
from urllib.parse import parse_qs, quote, urlparse

import pytest
from tests.ui.browser import choose_grid_option, csv_query, cut_words, expand_groups, expect, fresh_url, grid_trigger, hash_query, hidden_details, open_route, settle, spilled_cells
from tests.ui.checks import assert_usable
from tests.ui.site import ADM, RD, host_snapshot, serving, sign_in

from swinventory.common.models import PackageRecord
from swinventory.server.app import ApiSettings, create_app
from swinventory.server.repo.sql import SqlInventoryRepository
from swinventory.server.services.ingest import IngestService

API, WEB, RHEL_OLD, RHEL_NEW = (f"{number:032x}" for number in range(1, 5))
HTML, QUOTED, PATHLIKE, LONG = '<img src=x onerror=alert(1)>', """it's "quoted" & more""", "@corp/a?b#c%41 d", "긴이름" * 160
LIBRARIES = 60


@pytest.fixture(scope="module")
def software(tmp_path_factory):
    """redis 는 dpkg 와 npm 에, openssl 은 dpkg 와 rpm 에 있다. npm 에는 두 쪽을 채울 만큼 라이브러리가 있고 버전 수가 저마다 다르다."""
    root = tmp_path_factory.mktemp("software")
    now = datetime.now(timezone.utc)
    repo = SqlInventoryRepository.from_url(f"sqlite:///{root / 'software.db'}")
    ingest = IngestService(repo, clock=lambda: now)

    def install(host_id, hostname, source, *packages, extra=()):
        records = [PackageRecord(source, name, version, "amd64", package_type="os") for name, version in packages]
        sources = {source, *(record.source for record in extra)}
        ingest.ingest(replace(host_snapshot(host_id, hostname, now, [*records, *extra]),
                              collected=["os", "kernel", *(f"software.{name}" for name in sorted(sources))]))

    libraries = [PackageRecord("npm", f"lib-{number:02d}", f"1.{version}.0", "", package_type="library")
                 for number in range(LIBRARIES) for version in range(1 + (number == 7) * 2)]
    install(API, "api01.corp.example", "dpkg", ("redis", "7.0.15"), ("openssl", "3.0.2"), (HTML, "1.0"), (QUOTED, '1"0'), (PATHLIKE, "1.0/2?3"), (LONG, "9" * 250),
            extra=[PackageRecord("npm", "redis", "4.6.7", "", package_type="library"), *libraries])
    install(WEB, "web01.corp.example", "dpkg", ("redis", "7.0.10"), ("openssl", "3.0.11"))
    install(RHEL_OLD, "rhel01.corp.example", "rpm", ("openssl", "1:3.0.7-1.el9"))
    install(RHEL_NEW, "rhel02.corp.example", "rpm", ("openssl", "1:3.2.2-6.el9"))
    app = create_app(repo, ApiSettings(read_tokens=(RD,), admin_tokens=(ADM,)), env={"SWINV_JWT_SECRET": "ui-software-secret-" + "x" * 48}, agent_dir=root)
    with serving(app) as base:
        yield base


def catalog(page):
    return page.get_by_role("region", name="소프트웨어 집계", exact=True).locator("tbody > tr:not(.expanded-detail-row)")


def product(page, name: str, source: str):
    """목록에서 이 출처의 행. 이름이 같은 소프트웨어가 여러 출처에 있을 때만 이름 옆에 출처가 붙는다."""
    return catalog(page).filter(has=page.get_by_role("button", name=f"{name} · {source}", exact=True))


def test_the_same_name_from_two_sources_is_two_products(software, make_page):
    page = make_page(token=RD)
    asked = []
    page.on("request", lambda request: asked.append(parse_qs(urlparse(request.url).query)) if "/v1/software-" in request.url else None)
    open_route(page, software, "#/software?q=redis")
    expect(catalog(page)).to_have_count(2)
    expect(product(page, "redis", "dpkg").locator("td")).to_have_text(["redis · dpkg", "2", "2"])
    expect(product(page, "redis", "npm").locator("td")).to_have_text(["redis · npm", "1", "1"])
    asked.clear()
    for source in ("npm", "dpkg"):                                        # 둘 다 펼쳐도 서로의 버전이 섞이지 않는다
        product(page, "redis", source).get_by_role("button").click()
    versions = page.get_by_role("region", name="redis 설치 버전")
    expect(versions).to_have_count(2)
    expect(versions.nth(0).locator("tbody th")).to_have_text(["7.0.15", "7.0.10"])
    expect(versions.nth(1).locator("tbody th")).to_have_text(["4.6.7"])
    versions.nth(1).get_by_role("button", name="4.6.7", exact=True).click()
    hosts = page.get_by_role("region", name="redis 4.6.7 설치 호스트", exact=True).last
    expect(hosts.locator("tbody tr")).to_have_count(1)
    expect(hosts).to_contain_text("api01.corp.example")
    assert [query["source"] for query in asked] == [["npm"], ["dpkg"], ["npm"]]
    assert page.problems == []


def test_a_name_with_its_source_is_not_cut_inside_a_word_on_a_phone(software, make_page):
    page = make_page(token=RD, width=390)
    open_route(page, software, "#/software?q=openssl")
    names = catalog(page).get_by_role("button")
    expect(names).to_have_text(["openssl · dpkg", "openssl · rpm"])
    assert cut_words(names) == []


def test_the_type_filter_narrows_the_whole_list(software, make_page):
    page = make_page(token=RD)
    open_route(page, software, "#/software")
    expect(page.locator("#app thead th")).to_have_text(["소프트웨어", "버전 수", "호스트 수"])
    choose_grid_option(page, "소프트웨어 유형", "개발 의존성")
    expect(page.locator("#app h1").locator("xpath=following-sibling::*[1]")).to_have_text(f"{LIBRARIES + 1}개")
    assert hash_query(page) == {"package_type": ["library"]}
    page.get_by_role("button", name="다음", exact=True).click()
    expect(catalog(page)).to_have_count(LIBRARIES + 1 - 50)
    assert hash_query(page) == {"package_type": ["library"], "page": ["2"]}
    page.reload()
    expect(catalog(page)).to_have_count(LIBRARIES + 1 - 50)
    expect(grid_trigger(page, "소프트웨어 유형", "개발 의존성")).to_be_visible()
    choose_grid_option(page, "소프트웨어 유형", "전체 유형")
    expect(catalog(page)).to_have_count(50)
    assert hash_query(page) == {}


def test_sorting_covers_every_page_and_stays_in_the_address(software, make_page):
    page = make_page(token=RD)
    open_route(page, software, "#/software?package_type=library")
    choose_grid_option(page, "소프트웨어 정렬 기준", "버전 수 ↓")
    expect(catalog(page).first).to_contain_text("lib-07")                 # 첫 쪽만 정렬해도 맨 앞이라 이름 역순으로 한 번 더 본다
    assert hash_query(page) == {"package_type": ["library"], "sort": ["versions"], "direction": ["desc"]}
    page.get_by_role("columnheader", name=re.compile("소프트웨어")).get_by_role("button").click()
    choose_grid_option(page, "소프트웨어 정렬 기준", "소프트웨어 ↓")
    expect(catalog(page).first).to_contain_text("redis")
    expect(catalog(page).nth(1)).to_contain_text(f"lib-{LIBRARIES - 1}")
    page.get_by_role("button", name="다음", exact=True).click()
    expect(catalog(page).last).to_contain_text("lib-00")
    page.reload()
    expect(catalog(page).last).to_contain_text("lib-00")
    expect(page.get_by_role("columnheader", name=re.compile("소프트웨어"))).to_have_attribute("aria-sort", "descending")
    assert hash_query(page) == {"package_type": ["library"], "sort": ["name"], "direction": ["desc"], "page": ["2"]}
    choose_grid_option(page, "소프트웨어 정렬 기준", "기본 순서")                # 순서가 바뀌면 보던 쪽은 뜻이 없다
    expect(catalog(page).first).to_contain_text("lib-00")
    assert hash_query(page) == {"package_type": ["library"]}


@pytest.mark.parametrize("address", ["sort=1%3A1", "sort=owners&direction=desc", "sort=name&direction=sideways", "package_type=driver", "source=npm"])
def test_an_address_with_an_unknown_condition_still_opens(software, make_page, address):
    page = make_page(token=RD)
    open_route(page, software, f"#/software?q=redis&{address}")
    expect(catalog(page)).to_have_count(2)
    assert page.problems == []


@pytest.mark.parametrize(("condition", "title", "hosts"), [
    ("below=7.0.12", "7.0.12 미만 설치 호스트", ["web01.corp.example"]),
    ("version=7.0.15", "버전 7.0.15 설치 호스트", ["api01.corp.example"]),
])
def test_an_address_without_a_source_asks_which_product_is_meant(software, make_page, condition, title, hosts):
    page = make_page(token=RD)
    open_route(page, software, f"#/software/redis?{condition}")
    expect(page.get_by_text("이름이 같은 소프트웨어가 여러 출처에 있습니다.")).to_be_visible()
    choices = page.get_by_role("region", name="출처 선택")
    expect(choices.get_by_role("link")).to_have_text(["dpkg", "npm"])
    choices.get_by_role("link", name="dpkg", exact=True).click()
    expect(page.get_by_role("heading", name=re.compile(rf"^{re.escape(title)}"))).to_be_visible()
    expand_groups(page)
    expect(page.locator(".server-group-body tbody td:first-child")).to_have_text(hosts)
    assert page.locator(".group-owners").last.evaluate("(cell) => cell.scrollHeight <= cell.clientHeight")      # 두 줄인 담당자가 아래 줄에 겹치지 않는다
    assert csv_query(page)["source"] == ["dpkg"]
    assert page.problems == []


@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_an_open_server_row_is_readable(software, make_page, scheme):
    """펼친 행은 바탕이 짙다. 흐린 글자의 색을 함께 바꾸지 않으면 담당자 앞의 '정'·'부'가 대비 4.42 로 흐려진다."""
    page = make_page(token=RD, scheme=scheme)
    open_route(page, software, "#/software/lib-07?below=1.2.0")
    expand_groups(page)
    expect(page.locator("details.server-group[open] .asset-owner-label").first).to_have_text("정")
    assert_usable(page)


def test_a_name_from_one_source_opens_without_asking(software, make_page):
    page = make_page(token=RD)
    open_route(page, software, "#/software/lib-07?below=1.2.0")
    expect(page.get_by_role("heading", name=re.compile(r"^1\.2\.0 미만 설치 호스트"))).to_be_visible()
    assert csv_query(page)["source"] == ["npm"]


def test_comparing_versions_waits_for_the_source(software, make_page):
    """버전의 높낮이는 같은 출처 안에서만 뜻이 있다."""
    page = make_page(token=RD)
    open_route(page, software, "#/software/openssl")
    below = page.get_by_role("textbox", name="이 버전 미만 호스트 보기")
    expect(page.get_by_text("출처를 고르면 특정 버전 미만이 설치된 호스트를 찾을 수 있습니다.")).to_be_visible()
    expect(below).to_have_count(0)
    choose_grid_option(page, "출처 필터", "rpm")
    expect(page.locator("tbody tr")).to_have_count(2)
    assert hash_query(page) == {"source": ["rpm"]}
    page.get_by_role("button", name="조회", exact=True).click()                 # 빈칸으로 누르면 적을 칸을 가리킨다
    expect(below).to_be_focused()
    below.fill("3.2.2")
    below.press("Enter")
    # 1: 을 적지 않아도 이미 3.2.2 인 서버는 나오지 않는다
    expect(page.get_by_role("heading", name=re.compile(r"^3\.2\.2 미만 설치 호스트"))).to_be_visible()
    expand_groups(page)
    expect(page.locator(".server-group-body tbody td:first-child")).to_have_text(["rhel01.corp.example"])
    page.get_by_role("link", name="← 이전 화면").click()
    settle(page)
    expect(grid_trigger(page, "출처 필터", "rpm")).to_be_visible()


def test_the_server_scope_of_the_versions_follows_into_the_hosts(software, make_page):
    page = make_page(token=RD)
    open_route(page, software, "#/software/redis?source=dpkg")
    choose_grid_option(page, "서버 필터", "web01.corp.example")
    expect(page.locator("tbody tr")).to_have_count(1)
    page.get_by_role("link", name="7.0.10", exact=True).click()
    settle(page)
    query = hash_query(page)
    assert (query["source"], query["version"], query["host"]) == (["dpkg"], ["7.0.10"], [WEB])
    page.get_by_role("link", name="← 이전 화면").click()
    settle(page)
    expect(page.locator("tbody tr")).to_have_count(1)
    expect(grid_trigger(page, "서버 필터", "web01.corp.example")).to_be_visible()


@pytest.mark.parametrize("name", [HTML, QUOTED, PATHLIKE, LONG], ids=["html", "quoted", "pathlike", "long"])
@pytest.mark.parametrize("width", [1360, 390])
def test_hostile_names_stay_text_all_the_way_down(software, make_page, name, width):
    page = make_page(token=RD, width=width)
    dialogs = []
    page.on("dialog", lambda dialog: (dialogs.append(dialog.message), dialog.dismiss()))
    for route in (f"#/software?q={quote(name[:200], safe='')}", f"#/software/{quote(name, safe='')}"):
        open_route(page, software, route)
        assert name in page.locator("#app").inner_text(), route
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), route
        assert spilled_cells(page) == [], route
    page.locator("tbody a.record-link").first.click()
    settle(page)
    expand_groups(page)
    expect(page.locator(".server-group-body tbody tr")).to_have_count(1)
    expect(page.locator("#app h1")).to_have_text(name)
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    assert spilled_cells(page) == []
    assert page.locator("#app img").count() == 0 and dialogs == [] and page.problems == []


@pytest.mark.parametrize("name", [HTML, LONG], ids=["html", "long"])
def test_what_a_row_unfolds_is_readable_on_a_phone(software, make_page, name):
    page = make_page(token=RD, width=390)
    open_route(page, software, f"#/software?q={quote(name[:200], safe='')}")
    page.locator("tbody .row-expand-toggle").first.click()
    page.locator(".expanded-detail-row .row-expand-toggle").first.click()
    expect(page.locator(".expanded-detail-row .expanded-detail-row").get_by_role("link").first).to_be_visible()
    assert hidden_details(page) == [] and spilled_cells(page) == []
    assert_usable(page)


@pytest.mark.parametrize(("address", "said"), [
    ("#/software", ["23,456개", "1,234", "12,345"]), ("#/software/redis", ["12,345"]), ("#/software/redis?source=dpkg&version=7.0.15", ["(1,234)"]),
], ids=["list", "versions", "hosts"])
def test_large_counts_are_written_so_they_can_be_read(software, make_page, address, said):
    def many(route):
        answer = route.fetch().json()
        if isinstance(answer, list):
            answer = [{**row, "host_count": 12_345} for row in answer]
        elif "hosts" in answer:
            answer["hosts"] = [{**answer["hosts"][0], "host_id": f"host-{number}"} for number in range(1_234)]
        else:
            answer |= {"total": 23_456, "items": [{**row, "version_count": 1_234, "host_count": 12_345} for row in answer["items"]]}
        route.fulfill(json=answer)

    page = make_page()
    page.route(re.compile("/v1/software"), many)
    open_route(page, software, address)
    for number in said:
        expect(page.locator("#app").get_by_text(number, exact=True).first).to_be_visible()


def test_a_name_that_is_gone_says_so(software, make_page):
    page = make_page(token=RD)
    open_route(page, software, "#/software/no-such-tool")
    expect(page.locator(".empty")).to_have_text("설치 버전 정보가 없습니다.")
    for narrowed in (f"host={RHEL_OLD}", "source=rpm"):
        page.goto(fresh_url(software, f"#/software/redis?{narrowed}"))
        expect(page.locator(".empty")).to_have_text("조건에 맞는 설치 버전이 없습니다.")
    page.goto(fresh_url(software, "#/software/no-such-tool?below=1.0"))
    expect(page.get_by_role("alert")).to_contain_text("이 이름으로 설치된 소프트웨어를 찾을 수 없습니다. 목록에서 다시 고르세요.")


def test_other_screens_link_to_the_product_of_that_source(software, make_page):
    admin = sign_in(software, "software-admin", "admin")
    page = make_page(admin)
    open_route(page, software, f"#/hosts/{API}?section=software&software_q=redis")
    links = page.locator(".software-table a.workflow-primary-link")
    expect(links).to_have_count(2)
    assert sorted(re.search(r"[?&]source=(\w+)", link)[1] for link in links.evaluate_all("links => links.map((link) => link.hash)")) == ["dpkg", "npm"]
    open_route(page, software, "#/business-apps?q=redis")
    links = page.locator("tbody a.record-link")
    expect(links).to_have_count(2)
    assert sorted(links.evaluate_all("links => links.map((link) => link.hash)")) == ["#/software/redis?source=dpkg", "#/software/redis?source=npm"]


def test_a_failed_list_explains_itself(software, make_page):
    page = make_page(token=RD)
    page.route("**/v1/software-catalog?*", lambda route: route.fulfill(status=503, json={"detail": "데이터베이스가 응답하지 않습니다. 잠시 뒤 다시 시도하세요."}))
    page.goto(fresh_url(software, "#/software"))
    expect(page.get_by_role("alert")).to_have_text("불러오지 못했습니다: 데이터베이스가 응답하지 않습니다. 잠시 뒤 다시 시도하세요.")
    page.unroute("**/v1/software-catalog?*")
    page.get_by_role("button", name="다시 시도").click()
    expect(catalog(page)).to_have_count(50)


def test_versions_that_could_not_be_read_can_be_asked_again(software, make_page):
    page = make_page(token=RD)
    open_route(page, software, "#/software?q=redis&package_type=os", expand_inventory=False)
    page.route("**/v1/software-versions?*", lambda route: route.abort())
    page.get_by_role("button", name="redis", exact=True).click()
    failed = page.locator(".expanded-detail-content").get_by_role("alert")
    expect(failed).to_contain_text("버전 목록을 불러오지 못했습니다: 서버에 연결할 수 없습니다")
    page.unroute("**/v1/software-versions?*")
    failed.get_by_role("button", name="다시 시도").click()
    expect(page.get_by_role("region", name="redis 설치 버전").locator("tbody tr")).to_have_count(2)
    expect(failed).to_have_count(0)
