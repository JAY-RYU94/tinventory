"""소프트웨어와 업무용 앱: 유형으로 좁히고, 버전에서 서버와 취약점까지 이어지고, 버전 정책과 중앙 허용을 제품 단위로 다루는가."""
from __future__ import annotations

from urllib.parse import parse_qs

import pytest
from swinventory.common.models import PackageRecord
from tests.ui.approval_site import catch_up, past_office, token, unclassified
from tests.ui.browser import choose_grid_option, expect, hash_query, open_route, settle, spilled_cells
from tests.ui.checks import assert_usable
from tests.ui.site import serving

SOFTWARE, APPS, ALLOWED = "#/software", "#/business-apps", "#/business-apps/allowlist"


@pytest.fixture
def office(tmp_path):
    """Runtime 은 win1 에 3.13.13 과 3.15.1, win2 에 3.14.10 이 있다. mixed 는 win1 에서 설치형 앱, app3 에서 개발 의존성이다."""
    site = past_office(tmp_path, days_ago=1)
    catch_up(site)
    site.install("win1", unclassified("Runtime", "3.13.13"), unclassified("Runtime", "3.15.1"), unclassified("mixed"), sources=("win_registry",))
    site.install("win2", unclassified("Runtime", "3.14.10"), sources=("win_registry",))
    site.install("app3", PackageRecord("npm", "mixed", "9.0", "", package_type="library"), sources=("npm",))
    with serving(site.client.app) as site.base:
        yield site


def region(page, name: str):
    return page.get_by_role("region", name=name, exact=True)


def product_row(page, name: str):
    return page.locator("main table tbody tr").filter(has=page.get_by_role("link", name=name, exact=True))


def save_policy(page, minimum: str, blocked: str) -> None:
    dialog = page.get_by_role("dialog", name="Runtime 버전 정책")
    dialog.get_by_label("계열별 최소 버전").fill(minimum)
    dialog.get_by_label("제한 버전").fill(blocked)
    dialog.get_by_role("button", name="버전 정책 저장").click()


def test_the_type_narrows_the_software_its_versions_and_its_servers(office, make_page):
    page = make_page(token=token(office, "alice"))
    open_route(page, office.base, f"{SOFTWARE}?q=mixed", expand_inventory=False)
    catalog = region(page, "소프트웨어 집계").locator("tbody > tr:not(.expanded-detail-row)")
    expect(catalog).to_have_count(2)                            # 이름은 같아도 출처가 다르면 다른 소프트웨어다
    expect(catalog).to_contain_text(["mixed · npm", "mixed · win_registry"])
    choose_grid_option(page, "소프트웨어 유형", "개발 의존성")
    settle(page)
    expect(catalog).to_have_count(1)
    assert hash_query(page)["package_type"] == ["library"]
    expect(catalog.first).to_have_text("mixed11")               # 남은 출처가 하나라 출처를 적지 않는다
    assert_usable(page)


def test_a_version_opens_its_servers_and_their_vulnerabilities(office, make_page):
    page = make_page(token=token(office, "alice"))
    open_route(page, office.base, f"{SOFTWARE}?q=Runtime", expand_inventory=False)
    page.get_by_role("button", name="Runtime", exact=True).click()
    page.get_by_role("button", name="3.13.13", exact=True).click()
    hosts = region(page, "Runtime 3.13.13 설치 호스트")
    expect(hosts.locator("thead th")).to_have_text(["호스트", "자산번호", "담당자(정/부)", "아키텍처", "출처", "취약점"])
    link = hosts.get_by_role("link", name="취약점 조회")
    assert parse_qs(link.get_attribute("href").partition("?")[2]) == {
        "host": ["win1"], "product_source": ["win_registry"], "product_name": ["Runtime"], "product_arch": ["x64"], "product_version": ["3.13.13"]}
    server = hosts.locator("tbody a").first.get_attribute("href")
    assert parse_qs(server.partition("?")[2])["software_q"] == ["Runtime"]
    assert_usable(page)


def test_a_version_policy_marks_the_servers_that_break_it(office, make_page):
    page = make_page(token=token(office, "alice"))
    open_route(page, office.base, f"{APPS}?q=Runtime")
    row = product_row(page, "Runtime")
    row.get_by_role("button", name="버전 정책").click()
    save_policy(page, "새 버전", "")
    expect(page.get_by_role("dialog").get_by_role("alert")).to_have_text("최소 버전은 3.13.14처럼 숫자와 점으로 입력하세요.")
    save_policy(page, "3.13.14\n3.14.9", "3.15.1")
    expect(page.get_by_text("Runtime 버전 정책을 저장했습니다.")).to_be_visible()
    expect(row).to_contain_text("최소 3.13.14, 3.14.9 · 제한 3.15.1")
    for version, mark in (("3.13.13", "버전 위반 · 하한 미달"), ("3.14.10", "버전 준수"), ("3.15.1", "버전 위반 · 제한 버전")):
        open_route(page, office.base, f"{SOFTWARE}?q=Runtime", expand_inventory=False)
        page.get_by_role("button", name="Runtime", exact=True).click()
        page.get_by_role("button", name=version, exact=True).click()
        expect(region(page, f"Runtime {version} 설치 호스트").locator(".badge")).to_have_text(mark)
    assert_usable(page, refused=True)


def test_sorting_leaves_no_extra_row_of_a_product_reported_with_two_types(office, make_page):
    """서버마다 유형을 다르게 보고한 제품은 유형마다 한 행이다. 두 행을 같은 것으로 알면 순서를 바꿀 때마다 앞의 행이 하나씩 남았다."""
    office.install("win3", PackageRecord("win_registry", "mixed", "1.0", "x64", package_type="os"), sources=("win_registry",))
    page = make_page(token=token(office, "read"))
    open_route(page, office.base, APPS)
    shown = page.locator("main table tbody tr").locator("td:nth-child(3)")
    app, dependency, unknown, system = "업무용 앱", "개발 라이브러리·의존성", "분류 확인 필요", "OS 패키지"
    expect(shown).to_have_text([app, app, dependency, unknown, system, unknown])          # CorpDesk, CorpNotes, mixed 셋, Runtime
    for column, expected in (("분류", [app, app, dependency, unknown, unknown, system]), ("분류", [system, unknown, unknown, dependency, app, app]),
                             ("제품", [app, app, dependency, unknown, system, unknown])):
        page.locator("thead").get_by_role("button", name=f"{column} 정렬").click()
        expect(shown).to_have_text(expected)


def set_policy(office, *, minimum=(), blocked=(), revision: int | None = None) -> None:
    policy = {"source": "win_registry", "name": "Runtime", "arch": "x64", "minimum_versions": list(minimum), "blocked_versions": list(blocked), "expected_revision": revision}
    assert office.client.put("/v1/software-products/version-policy", json=policy, headers=office.headers("alice")).status_code == 200


def test_a_policy_changed_meanwhile_is_kept_and_shown(office, make_page):
    """창을 연 뒤에 다른 관리자가 바꾼 정책을 덮지 않는다. 거절된 창을 닫으면 뒤의 목록에 지금 정책이 보인다."""
    set_policy(office, minimum=["3.13.14"])
    page = make_page(token=token(office, "alice"))
    page.on("dialog", lambda question: question.accept())
    open_route(page, office.base, f"{APPS}?q=Runtime")
    row = product_row(page, "Runtime")
    row.get_by_role("button", name="버전 정책").click()
    save_policy(page, "3.14.9", "")
    expect(row).to_contain_text("최소 3.14.9")
    row.get_by_role("button", name="버전 정책").click()
    set_policy(office, blocked=["3.15.1"], revision=2)
    save_policy(page, "3.13.14", "")
    expect(page.get_by_role("dialog").get_by_role("alert")).to_contain_text("버전 정책이 변경되었습니다.")
    page.keyboard.press("Escape")
    expect(row).to_contain_text("제한 3.15.1")


@pytest.mark.parametrize("width", [390, 1280, 1360])
def test_the_mark_of_a_broken_policy_stays_in_its_column(office, make_page, width):
    """배지가 들어가는 칸은 좁다. 줄을 바꾸지 않으면 옆 칸의 출처를 덮었다."""
    set_policy(office, minimum=["3.14.0"], blocked=["3.15.1"])
    page = make_page(token=token(office, "alice"), width=width)
    open_route(page, office.base, "#/hosts/win1?section=software&software_filter=violation")
    expect(page.locator(".software-table td .badge.err")).to_have_text(["버전 위반 · 미허용 계열", "버전 위반 · 제한 버전"])
    assert spilled_cells(page) == []
    assert_usable(page)
    open_route(page, office.base, f"{SOFTWARE}?q=Runtime", expand_inventory=False)
    for name in ("Runtime", "3.13.13"):
        page.get_by_role("button", name=name, exact=True).click()
    expect(region(page, "Runtime 3.13.13 설치 호스트").locator(".badge")).to_have_text("버전 위반 · 미허용 계열")
    assert spilled_cells(page) == []
    assert_usable(page)


def test_a_long_policy_leaves_the_row_two_lines_high(office, make_page):
    set_policy(office, blocked=[f"3.14.{number}" for number in range(300)])
    page = make_page(token=token(office, "bob"))
    open_route(page, office.base, f"{APPS}?q=Runtime")
    summary = product_row(page, "Runtime").locator(".batch-item-sub")
    assert summary.bounding_box()["height"] < 24
    assert summary.get_attribute("title").endswith("3.14.299")
    assert_usable(page)


def test_a_product_is_allowed_from_its_row_and_taken_back_from_the_list(office, make_page):
    page = make_page(token=token(office, "alice"))
    open_route(page, office.base, f"{APPS}?q=Runtime")
    row = product_row(page, "Runtime")
    row.get_by_role("button", name="중앙 허용 등록").click()
    dialog = page.get_by_role("dialog", name="중앙 사전 허용 등록")
    expect(dialog).to_contain_text("Runtime · 현재 설치된 호스트 2대")
    expect(dialog).to_contain_text("모든 버전을 모든 호스트에서 허용")
    for label in ("패키지명", "출처", "아키텍처"):
        expect(dialog.get_by_label(label, exact=True)).not_to_be_editable()
    with page.expect_request("**/v1/software-preapprovals") as sent:
        dialog.get_by_role("button", name="사전 허용 등록").click()
    assert sent.value.post_data_json == {"name": "Runtime", "source": "win_registry", "arch": "x64"}
    expect(page.get_by_text("Runtime 제품을 중앙 허용 목록에 등록했습니다.")).to_be_visible()
    expect(row.get_by_role("button", name="중앙 허용 등록")).to_have_count(0)
    row.get_by_role("link", name="중앙 허용됨").click()
    settle(page)
    assert hash_query(page)["q"] == ["Runtime"]
    entry = page.locator("main table tbody tr")
    expect(entry).to_have_count(1)
    expect(entry).to_contain_text("모든 버전")
    page.once("dialog", lambda asked: asked.accept())
    entry.get_by_role("button", name="허용 해제").click()
    expect(page.get_by_text("조건에 맞는 중앙 사전 허용 항목이 없습니다.")).to_be_visible()
    assert_usable(page)


def test_the_two_approval_lists_are_opened_from_the_business_apps(office, make_page):
    page = make_page(token=token(office, "alice"))
    open_route(page, office.base, APPS)
    expect(page.locator("main .grid-heading .button-link")).to_have_text(["승인 없이 사용", "곧 끝나는 승인", "호스트에서 신청", "SW 목록에서 신청"])
    page.get_by_role("link", name="승인 없이 사용", exact=True).click()
    settle(page)
    row = region(page, "승인 없이 쓰는 소프트웨어 집계").locator("tbody > tr").filter(has=page.get_by_role("button", name="Runtime", exact=True))
    expect(row).to_have_count(1)                                # 버전이 셋이어도 승인은 제품마다 한 번이다
    row.get_by_role("button", name="Runtime", exact=True).click()
    hosts = region(page, "Runtime 설치 호스트")
    expect(hosts.locator("tbody tr").first).to_contain_text("3.13.13, 3.15.1")
    page.get_by_role("link", name="← 업무용 앱").click()
    settle(page)
    expect(page.get_by_role("heading", name="업무용 앱", level=1)).to_be_visible()


def test_the_assigned_open_the_ending_approvals_from_their_requests(office, make_page):
    page = make_page(token=token(office, "kim"))
    open_route(page, office.base, "#/sw-requests")
    expect(page.get_by_role("link", name="중앙 허용 목록")).to_have_count(0)     # 담당자는 열 수 없다
    page.get_by_role("link", name="곧 끝나는 승인", exact=True).click()
    settle(page)
    page.get_by_role("link", name="← SW 사용 신청").click()
    settle(page)
    assert page.url.partition("#")[2].partition("?")[0] == "/sw-requests"
