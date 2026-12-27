"""호스트와 자산의 소프트웨어 목록: 설치마다의 취약점 판정이 취약점 화면과 같은가, 판정하지 못한 까닭과 할 일을 알리는가."""
from __future__ import annotations

import re

import pytest

from tests.ui.browser import choose_grid_option, expect, hash_query, open_route, settle
from tests.ui.checks import assert_usable
from tests.ui.security_site import deb, npm, running_security_site
from tests.ui.site import RD
from tests.ui.test_vulnerability_list import HTML, LONG, STATUSES
from swinventory.common.models import PackageRecord

DEBIAN = "Debian:12"
CVE, OTHER = "CVE-2026-50001", "CVE-2026-50002"
VERDICTS = {"openssl": "confirmed", "perl": "needs_review", "curl": "pending", "bash": "no_observed_match", "nginx": "not_affected",
            "left-out": "not_assessed", "editor": "not_assessed", "fresh": "not_assessed"}


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    """mixed 에는 판정마다 소프트웨어가 하나씩 있고, 미평가는 까닭이 셋이다. odd 는 판정하지 못하는 OS 다."""
    with running_security_site(tmp_path_factory.mktemp("verdicts")) as site:
        site.install("mixed", DEBIAN, *(deb(name, "1.0") for name in ("openssl", "perl", "bash", "nginx")), deb("curl", "9"),
                     npm("left-out", "1"), npm("fresh", "1"), npm(HTML, "1"), npm(LONG, "9" * 200), PackageRecord("flatpak", "editor", "1"))
        site.install("other", DEBIAN, deb("curl", "1.0"))
        site.install("odd", "Unknown", *(deb(name, "1.0") for name in ("openssl", "bash")))
        for cve_id in (CVE, OTHER):
            site.published(cve_id)
        site.answered({
            (DEBIAN, "dpkg", "openssl", "1.0"): {CVE: "confirmed", OTHER: "confirmed"}, (DEBIAN, "dpkg", "perl", "1.0"): {CVE: "needs_review"},
            (DEBIAN, "dpkg", "curl", "1.0"): {CVE: "confirmed"}, (DEBIAN, "dpkg", "bash", "1.0"): {}, (DEBIAN, "dpkg", "nginx", "1.0"): {},
            ("npm", "npm", "left-out", "1"): None, ("npm", "npm", HTML, "1"): {CVE: "confirmed"}, ("npm", "npm", LONG, "9" * 200): {}})
        site.manager = site.person("manager")
        site.judge(site.manager, CVE, "nginx", "not_affected")
        site.kim = site.requester(site.manager, "kim", "mixed")
        site.lim = site.requester(site.manager, "lim", "odd")
        site.asset = site.call("/v1/assets", "POST", {"asset_no": "A-1", "kind": "virtual", "hostname": "mixed.example"})["id"]
        yield site


@pytest.fixture(params=["host", "asset"])
def route(request, site):
    return "#/hosts/mixed?section=software" if request.param == "host" else f"#/assets/{site.asset}?tab=software"


def row(page, name: str):
    return page.locator(".software-table > tbody > tr").filter(has=page.locator(".software-name", has_text=re.compile(f"^{re.escape(name)}$")))


def note(page, label: str):
    return page.get_by_role("list", name="판정하지 못한 소프트웨어").get_by_role("listitem").filter(has=page.locator(".badge", has_text=re.compile(f"^{label}$")))


def test_each_installation_has_the_verdict_of_the_vulnerability_screens(site, make_page, route):
    page = make_page()
    open_route(page, site.base, route)
    for name, status in VERDICTS.items():
        label, tone = STATUSES[status]
        verdict = row(page, name).locator(".software-impact .badge")
        expect(verdict).to_have_text(label)
        assert set(verdict.get_attribute("class").split()) == {"badge", *tone.split()}, name
    page.get_by_role("button", name="취약점 영향 정렬").click()
    shown = page.locator(".software-table > tbody .software-impact .badge").all_inner_texts()
    order = [label for label, _ in STATUSES.values()]
    assert shown == sorted(shown, key=order.index) and len(set(shown)) == len(order)      # 급한 것부터


def test_software_that_was_not_judged_says_why_and_what_to_do(site, make_page, route):
    page = make_page()
    open_route(page, site.base, route)
    expect(note(page, "재판정 대기")).to_have_text(re.compile("1개.*동기화하면 다시 판정합니다"))
    expect(note(page, "미평가")).to_have_text([
        re.compile(r"1개.*출처\(flatpak\)의 소프트웨어는 자동 판정을 지원하지 않습니다"), re.compile("1개.*마지막 동기화 뒤에 설치됐습니다.*그래도 남으면 .*버전이나 프로그램이 너무 많아"),
        re.compile("1개.*OSV 에서 답을 얻지 못했습니다")])
    expect(row(page, "editor").locator(".software-impact [title]")).to_have_attribute("title", re.compile("자동 판정을 지원하지 않습니다"))


def test_a_system_that_cannot_be_judged_is_not_shown_as_clean(site, make_page):
    page = make_page()
    open_route(page, site.base, "#/hosts/odd?section=software")
    expect(note(page, "미평가")).to_have_text(re.compile("2개.*설치된 OS 는 자동 판정을 지원하지 않습니다. 제조사의 보안 공지를 직접 확인하세요."))


@pytest.mark.parametrize("who", [RD, "lim"], ids=["reader", "requester"])
def test_an_empty_vulnerability_list_is_not_taken_for_a_clean_host(site, make_page, who):
    """걸린 것이 없는 호스트와 판정하지 못한 호스트는 목록만 보면 똑같이 0건이다."""
    page = make_page(getattr(site, who, who))
    open_route(page, site.base, "#/cves?host=odd")
    expect(page.locator(".table-toolbar-result")).to_have_text("전체 0건")
    expect(note(page, "미평가")).to_have_text(re.compile("소프트웨어 2개.*설치된 OS 는 자동 판정을 지원하지 않습니다. 제조사의 보안 공지를 직접 확인하세요."))


@pytest.mark.parametrize("screen", ["#/cves?host=mixed", "#/assets/{asset}?tab=cves"], ids=["list", "asset"])
def test_the_vulnerability_screens_count_what_the_software_tab_counts(site, make_page, screen):
    page = make_page()
    notes = page.get_by_role("list", name="판정하지 못한 소프트웨어").get_by_role("listitem")
    open_route(page, site.base, "#/hosts/mixed?section=software")
    expected = notes.all_inner_texts()
    open_route(page, site.base, screen.format(asset=site.asset))
    assert sorted(notes.all_inner_texts()) == sorted(expected) and len(expected) == 4


@pytest.mark.parametrize("screen", ["#/cves?host=mixed", "#/assets/{asset}?tab=cves"], ids=["list", "asset"])
def test_one_server_under_several_verdicts_is_explained(site, make_page, screen):
    """판정은 설치마다 하므로 서버 한 대가 여러 열에 든다. 까닭이 없으면 서버가 더 있는 것으로 읽힌다."""
    page = make_page()
    open_route(page, site.base, screen.format(asset=site.asset))
    counts = page.locator(".vulnerability-table > tbody > tr").filter(has_text=CVE).get_by_role("link", name="1대", exact=True)
    assert counts.count() > 1
    expect(page.locator(".table-note")).to_have_text(re.compile("여러 제품이 설치된 호스트는 .*중복"))


def test_a_host_with_every_answer_has_nothing_to_explain(site, make_page):
    page = make_page()
    open_route(page, site.base, "#/hosts/other?section=software")
    expect(row(page, "curl").locator(".software-impact")).to_have_text("영향 확인")
    expect(page.get_by_role("list", name="판정하지 못한 소프트웨어")).to_have_count(0)
    for screen in ("#/cves?host=other", "#/cves"):
        open_route(page, site.base, screen)
        expect(page.get_by_role("button", name=CVE, exact=True)).to_be_visible()
        expect(page.get_by_role("list", name="판정하지 못한 소프트웨어")).to_have_count(0)


@pytest.mark.parametrize("who", [RD, "kim"], ids=["reader", "requester"])
def test_the_verdict_opens_the_vulnerabilities_behind_it(site, make_page, who):
    page = make_page(getattr(site, who, who))
    open_route(page, site.base, "#/hosts/mixed?section=software")
    row(page, "openssl").get_by_role("link", name="영향 확인 CVE 2건").click()
    settle(page)
    expect(page.locator(".vulnerability-table > tbody > tr")).to_have_count(2)
    assert hash_query(page) == {"impact": ["confirmed"], "host": ["mixed"], "product_source": ["dpkg"], "product_name": ["openssl"],
                                "product_arch": ["amd64"], "product_version": ["1.0"]}
    open_route(page, site.base, "#/hosts/mixed?section=software")
    expect(row(page, "bash").get_by_role("link", name=re.compile("CVE"))).to_have_count(0)
    row(page, HTML).get_by_role("link", name=re.compile("CVE")).click()
    settle(page)
    assert "&product_arch=&" in page.url                                        # 아키텍처가 없는 제품이라고 적어야 같은 이름의 다른 것이 섞이지 않는다


def test_the_assigned_follow_a_software_to_their_own_hosts(site, make_page):
    """담당자에게는 소프트웨어 목록이 없지만, 맡은 서버의 소프트웨어가 어느 버전으로 어디에 있는지는 열어 볼 수 있다."""
    page = make_page(site.kim)

    def follow_openssl():
        page.locator("#host-software").get_by_role("link", name="openssl", exact=True).first.click()
        settle(page)
        expect(page.locator("#app h1")).to_contain_text("openssl")
        expect(page.locator("#app .error")).to_have_count(0)

    open_route(page, site.base, "#/hosts/mixed?section=software")
    follow_openssl()
    page.route("**/software-summary", lambda route: route.fulfill(status=503, json={"detail": "잠시 뒤 다시 시도하세요."}))
    open_route(page, site.base, "#/hosts/mixed?section=software&again=1")      # 요약을 읽지 못하면 기본 목록이 나온다
    expect(page.get_by_role("alert")).to_contain_text("잠시 뒤 다시 시도하세요.")
    follow_openssl()


def test_a_host_with_more_than_a_thousand_packages_has_readable_counts(site, make_page, route):
    def many(asked):
        answer = asked.fetch().json()
        asked.fulfill(json={**answer, "items": [{**answer["items"][0], "name": f"package-{number:04d}", "category": "os_package"} for number in range(1_234)]})

    page = make_page()
    page.route("**/software-summary", many)
    open_route(page, site.base, route)
    if "assets" in route:
        expect(page.locator(".table-toolbar-result")).to_have_text("1,234개 표시 · 전체 1,234개")
        expect(page.get_by_role("navigation", name="설치 소프트웨어 분류").get_by_role("link", name=re.compile("OS 패키지"))).to_have_text("OS 패키지 1,234")
    else:
        expect(page.locator("[data-filter='']")).to_have_text("설치 전체1,234")


def test_a_verdict_this_screen_does_not_know_is_not_taken_for_another(site, make_page):
    page = make_page()

    def newer(route):
        answer = route.fetch().json()
        for item in answer["items"]:
            item.update(impact_status="deferred", impact_cve_count=0)
        route.fulfill(json=answer)

    page.route("**/software-summary", newer)
    open_route(page, site.base, "#/hosts/mixed?section=software")
    expect(row(page, "openssl").locator(".software-impact")).to_have_text("알 수 없음(deferred)")
    assert page.problems == []


@pytest.mark.parametrize("width, scheme", [(1360, "light"), (1360, "dark"), (390, "light"), (390, "dark")])
def test_the_list_is_readable_with_hostile_names(site, make_page, route, width, scheme):
    page = make_page(site.manager, width=width, scheme=scheme)
    page.on("dialog", lambda dialog: pytest.fail(f"이름에 든 코드가 실행됐다: {dialog.message}"))
    open_route(page, site.base, route)
    expect(row(page, HTML)).to_have_count(1)
    expect(row(page, LONG)).to_have_count(1)
    assert page.locator("#app img").count() == 0
    assert_usable(page)


def test_filtering_by_verdict_uses_the_same_names(site, make_page):
    page = make_page()
    open_route(page, site.base, f"#/assets/{site.asset}?tab=software")
    choose_grid_option(page, "취약점 영향 필터", "미평가")
    expect(page.locator(".software-table > tbody > tr")).to_have_count(3)
    expect(note(page, "재판정 대기")).to_have_count(1)                          # 거른 목록과 관계없이 호스트 전체를 설명한다
