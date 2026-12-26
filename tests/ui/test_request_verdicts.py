"""승인할 소프트웨어의 취약점 판정: 처리 화면과 큐가 취약점 화면과 같은 이름으로 참고로 보이고, 근거로 이어지는가."""
from __future__ import annotations

import re

import pytest

from swinventory.server.timeutil import normalize_ts
from tests.server.feed_fakes import kev_row
from tests.ui.browser import choose_grid_option, expect, hash_query, hidden_focus, open_route, settle, spilled_cells
from tests.ui.checks import assert_usable
from tests.ui.security_site import deb, npm, running_security_site
from tests.ui.test_vulnerability_list import STATUSES

DEBIAN = "Debian:12"
CVES = [f"CVE-2026-5000{number}" for number in range(1, 6)]
KEV = CVES[-1]
VERDICTS = {"openssl": "confirmed", "perl": "needs_review", "curl": "pending", "bash": "no_observed_match", "zlib1g": "no_observed_match",
            "nginx": "not_affected", "left-out": "not_assessed"}


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    """kim 이 mixed 의 소프트웨어를 판정마다 하나씩 한 묶음으로 신청했다. openssl 에는 취약점이 다섯이다. 마지막 것은 KEV 이고 넷째는 영향이 없다고 판정했다."""
    with running_security_site(tmp_path_factory.mktemp("requests")) as site:
        packages = [*(deb(name, "1.0") for name in ("openssl", "perl", "bash", "zlib1g", "nginx")), deb("curl", "9"), npm("left-out", "1")]
        site.install("mixed", DEBIAN, *packages)
        site.install("other", DEBIAN, deb("curl", "1.0"))
        for cve_id in CVES:
            site.published(cve_id)
        site.repo.replace_cisa_kev([kev_row(KEV, "2026-11-04")], "1", normalize_ts(site.clock()))
        site.answered({
            (DEBIAN, "dpkg", "openssl", "1.0"): dict.fromkeys(CVES, "confirmed"), (DEBIAN, "dpkg", "perl", "1.0"): {CVES[0]: "needs_review"},
            (DEBIAN, "dpkg", "curl", "1.0"): {CVES[0]: "confirmed"}, (DEBIAN, "dpkg", "bash", "1.0"): {}, (DEBIAN, "dpkg", "zlib1g", "1.0"): {},
            (DEBIAN, "dpkg", "nginx", "1.0"): {},
            ("npm", "npm", "left-out", "1"): None})
        site.manager = site.person("manager")
        site.judge(site.manager, CVES[0], "nginx", "not_affected")
        site.judge(site.manager, CVES[1], "perl", "not_affected")
        site.judge(site.manager, CVES[3], "openssl", "not_affected")
        site.kim = site.requester(site.manager, "kim", "mixed")
        products = [{"source": package.source, "name": package.name, "arch": package.arch or ""} for package in packages]
        for product in products:
            site.call("/v1/software-products/classification", "PUT", {
                **product, "category": "business_app", "product_name": product["name"], "evidence": "업무에 직접 쓰는 앱입니다."}, site.manager)
        site.batch = site.call("/v1/software-request-batches", "POST", {"host_id": "mixed", "purpose": "업무에 씁니다.", "items": [
            {**product, "version": package.version} for product, package in zip(products, packages)]}, site.kim)["id"]
        yield site


@pytest.fixture(params=["manager", "kim"])
def page(request, site, make_page):
    return make_page(getattr(site, request.param))


def items(page):
    return page.locator(".batch-item-table > tbody > tr")


def item(page, name: str):
    return items(page).filter(has=page.locator(".batch-item-product", has_text=re.compile(rf"^{re.escape(name)}(dpkg|npm)")))


def impacts(site, page):
    """사용 승인과 별개인 판정은 접어 둔 칸에 있다."""
    open_route(page, site.base, f"#/sw-requests/batches/{site.batch}")
    expect(items(page)).to_have_count(len(VERDICTS))
    page.get_by_text("취약점 정보 보기 (참고)", exact=True).click()
    return page.locator(".batch-history-details")


def verdict(details, name: str):
    return details.get_by_role("listitem").filter(has=details.page.get_by_text(name, exact=True))


def test_each_item_has_the_verdict_of_the_vulnerability_screens(site, page):
    details = impacts(site, page)
    for name, status in VERDICTS.items():
        label, tone = STATUSES[status]
        badge = verdict(details, name).locator(".badge")
        expect(badge).to_have_text(label)
        assert set(badge.get_attribute("class").split()) == {"badge", *tone.split()}, name
    counted = details.locator("p .badge").all_inner_texts()
    assert counted == [label for label, _ in STATUSES.values()]                 # 급한 것부터 모두
    notes = page.get_by_role("list", name="판정하지 못한 소프트웨어").get_by_role("listitem")
    expect(notes).to_have_text([re.compile("재판정 대기 소프트웨어 1개.*동기화하면 다시 판정합니다"), re.compile("미평가 소프트웨어 1개.*OSV 에서 답을 얻지 못했습니다")])
    expect(verdict(details, "left-out").locator("[title]")).to_have_attribute("title", re.compile("OSV 에서 답을 얻지 못했습니다"))


def test_the_verdict_is_a_reference_and_not_a_column_of_the_decision(site, page):
    open_route(page, site.base, f"#/sw-requests/batches/{site.batch}")
    expect(items(page)).to_have_count(len(VERDICTS))
    expect(page.locator(".batch-history-details .badge").first).to_be_hidden()
    assert not {label for label, _ in STATUSES.values()} & set(" ".join(items(page).all_inner_texts()).split("\n"))
    expect(impacts(site, page)).to_contain_text("SW 사용 승인과 CVE 판정은 별개입니다.")


def test_an_item_lists_the_urgent_vulnerabilities_and_leads_to_the_rest(site, page):
    details = impacts(site, page)
    expect(verdict(details, "openssl").get_by_role("link")).to_have_text(["영향 확인", KEV, CVES[0], CVES[1], "모두 보기"])
    expect(verdict(details, "openssl")).to_have_text(f"openssl 영향 확인 {KEV} KEV · {CVES[0]} · {CVES[1]} · 모두 보기")
    expect(verdict(details, "bash")).to_have_text("bash 확정 일치 없음 · 매핑 없음")
    expect(verdict(details, "perl")).to_have_text(f"perl 확인 필요 {CVES[0]} · {CVES[1]}(영향 없음 판정)")          # 제품의 판정과 다른 것에만 적는다
    expect(verdict(details, "nginx")).to_have_text(f"nginx 영향 없음 판정 {CVES[0]}")
    for link, number in (("모두 보기", 5), ("영향 확인 CVE 4건", 4)):
        verdict(impacts(site, page), "openssl").get_by_role("link", name=link).click()
        settle(page)
        expect(page.locator(".vulnerability-table > tbody > tr")).to_have_count(number)
        query = hash_query(page)
        assert (query["product_name"], query["host"], query.get("product_version")) == (["openssl"], ["mixed"], None)       # 승인은 버전에 붙지 않는다


@pytest.mark.parametrize("width", [390, 700])
def test_moving_through_the_items_by_keyboard_hides_neither_the_focus_nor_the_product(site, page, width):
    """좁은 화면에서는 작업 칸이 오른쪽에 붙박여 있다. 초점이 그 밑에 놓이면 보이지 않고, 늘 보이는 작업 단추로 옮길 때마다 표가 밀리면 어느 제품의 단추인지 볼 수 없다."""
    page.set_viewport_size({"width": width, "height": 900})
    open_route(page, site.base, f"#/sw-requests/batches/{site.batch}")
    table = page.get_by_role("region", name="소프트웨어 승인 요청 항목")
    assert hidden_focus(page, table) == []
    row, moved = item(page, "openssl"), "(table) => table.scrollLeft"
    row.get_by_role("link", name=re.compile("^SW-")).focus()
    assert table.evaluate(moved) == 0
    for button in row.locator(".batch-item-actions button:enabled").all():
        button.focus()
        assert table.evaluate(moved) == 0, button.inner_text()


def test_the_way_back_from_a_vulnerability_leads_to_the_request(site, page):
    verdict(impacts(site, page), "perl").get_by_role("link", name=CVES[0]).click()
    settle(page)
    expect(page.get_by_role("heading", level=1)).to_contain_text(CVES[0])
    page.locator(f'#app a[href="#/sw-requests/batches/{site.batch}"]').first.click()
    settle(page)
    expect(items(page)).to_have_count(len(VERDICTS))


def test_the_queue_counts_with_the_same_names(site, make_page):
    page = make_page(site.manager)
    open_route(page, site.base, "#/sw-requests?scope=all")
    expect(page.get_by_role("columnheader", name="보안 영향 (참고)")).to_be_visible()
    cell = page.get_by_role("region", name="호스트별 승인 요청").locator("tbody tr .batch-queue-security")
    assert cell.locator(".badge").all_inner_texts() == ["영향 확인", "확인 필요"]                    # 가장 급한 둘. 나머지는 묶어 행이 길어지지 않는다
    expect(cell.get_by_text("외 5개")).to_have_attribute("title", "재판정 대기 1개, 확정 일치 없음 2개, 영향 없음 판정 1개, 미평가 1개")
    choose_grid_option(page, "보안 영향 필터", "재판정 대기")
    expect(cell).to_have_count(1)



def test_the_requester_reads_the_queue_without_verdicts(site, make_page):
    """신청할지는 업무에 필요한지로 정한다. 조건을 주소로 받아도 보이지 않는 거르개로 목록을 줄이지 않는다."""
    page = make_page(site.kim)
    open_route(page, site.base, "#/sw-requests?security_impact=not_affected&q=openssl")
    expect(page.get_by_role("region", name="호스트별 승인 요청").locator("tbody tr")).to_have_count(1)
    expect(page.get_by_role("columnheader")).to_have_text([re.compile(title) for title in ("호스트", "소프트웨어 수", "진행 / 결과", "요청자", "검토자", "처리 기한", "요청 번호")])
    expect(page.get_by_label("보안 영향 필터")).to_have_count(0)
    assert "security_impact" not in hash_query(page) or page.locator(".table-toolbar-result").inner_text() == "전체 1건"


def open_single(page, site, name: str):
    open_route(page, site.base, f"#/sw-requests/batches/{site.batch}")
    item(page, name).get_by_role("link", name=re.compile("^SW-")).click()
    settle(page)
    return page.locator(".detail-list")


def test_a_single_request_shows_what_is_known_before_it_is_decided(site, page):
    facts = open_single(page, site, "openssl")
    expect(facts.get_by_role("link", name="영향 확인 CVE 4건")).to_be_visible()
    expect(facts.locator(".cve-links").get_by_role("link")).to_have_text([KEV, CVES[0], CVES[1], "모두 보기"])
    expect(open_single(page, site, "perl").locator(".cve-links")).to_have_text(f"{CVES[0]} · {CVES[1]}(영향 없음 판정)")      # 제품의 판정과 다른 것에만 적는다
    expect(open_single(page, site, "left-out")).to_contain_text(re.compile("미평가.*OSV 에서 답을 얻지 못했습니다"))


@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_a_single_request_is_readable_on_a_phone(site, make_page, scheme):
    page = make_page(site.manager, width=390, scheme=scheme)
    open_single(page, site, "openssl")
    assert_usable(page)
    assert all(time.bounding_box()["height"] < 24 for time in page.locator(".detail-list time").all())      # 날짜 중간에서 줄이 바뀌지 않는다


@pytest.mark.parametrize("width, scheme", [(1360, "light"), (1360, "dark"), (390, "light"), (390, "dark")])
def test_the_verdicts_are_readable(site, make_page, width, scheme):
    page = make_page(site.manager, width=width, scheme=scheme)
    for route in ("#/sw-requests?scope=all", f"#/sw-requests/batches/{site.batch}"):
        open_route(page, site.base, route)
        for summary in page.locator(".batch-history-details > summary").all():
            summary.click()
        assert_usable(page)
        assert spilled_cells(page) == []
        if width == 1360:
            assert max(box["height"] for box in (row.bounding_box() for row in page.locator("#app tbody > tr").all())) < 90
