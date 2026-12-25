"""모든 표에서 지켜져야 하는 모양과 빈 표의 안내, 글쇠로 표를 지나고 거르기."""
from __future__ import annotations

import pytest
from tests.ui.browser import expect, grid_trigger, hash_query, open_route, spilled_cells


def test_no_cell_spills_over_its_neighbour(site, make_page):
    """열을 더하고 너비를 정하지 않으면 고정 폭 표에서 그 열의 너비가 0이 되어 글자가 옆 칸과 겹친다."""
    page, spilled = make_page(), {}
    for route in site.routes:
        open_route(page, site.base, route)
        for width in (1360, 390):
            page.set_viewport_size({"width": width, "height": 900})
            if cells := spilled_cells(page):
                spilled[route, width] = cells[:3]
    assert spilled == {}


def test_going_back_with_the_keyboard_never_hides_the_focus_under_the_heading(site, make_page):
    """고정 머리글이 덮으면 지금 어느 줄에 있는지 보이지 않는다."""
    page, hidden = make_page(), []
    open_route(page, site.base, "#/assets")
    links = page.locator("tbody a")
    links.last.focus()
    for _ in range(links.count() - 1):
        page.keyboard.press("Shift+Tab")
        hidden += page.evaluate("""() => {
          const link = document.activeElement, heading = link.closest("table").querySelector("th");
          return link.getBoundingClientRect().top < heading.getBoundingClientRect().bottom ? [link.textContent] : [];
        }""")
    assert hidden == []


def test_a_filter_is_chosen_with_the_keyboard(site, make_page):
    page = make_page()
    open_route(page, site.base, "#/assets")
    page.get_by_role("searchbox", name="자산 검색").focus()
    page.keyboard.press("Tab")
    page.keyboard.press("Tab")
    status = grid_trigger(page, "상태 필터", "전체")
    expect(status).to_be_focused()
    page.keyboard.press("Enter")
    expect(page.get_by_role("combobox", name="상태 필터 검색", exact=True)).to_be_focused()
    marked = page.locator("[data-active]").filter(visible=True)
    page.keyboard.press("End")
    expect(marked).to_have_text("불일치")
    page.keyboard.press("Escape")
    expect(status).to_be_focused()
    expect(status).to_have_attribute("aria-expanded", "false")
    page.keyboard.press("Enter")
    expect(marked).to_have_text("전체✓")
    page.keyboard.press("ArrowDown")
    page.keyboard.press("Enter")
    expect(grid_trigger(page, "상태 필터", "등록 자산")).to_be_focused()
    assert hash_query(page) == {"status": ["registered"]}


def test_enter_that_only_finishes_a_korean_word_does_not_choose(site, make_page):
    """macOS 의 Chrome 은 한글을 조합하다 누른 Enter 를 두 번 보낸다. 첫 번째로 골라 버리면 두 번째가 메뉴를 다시 연다."""
    page = make_page()
    open_route(page, site.base, "#/assets")
    status = grid_trigger(page, "상태 필터")
    status.press("Enter")
    expect(page.get_by_role("combobox", name="상태 필터 검색", exact=True)).to_be_focused()
    keyboard = page.context.new_cdp_session(page)
    keyboard.send("Input.imeSetComposition", {"text": "미수", "selectionStart": 2, "selectionEnd": 2})
    page.keyboard.press("Enter")
    expect(status).to_have_attribute("aria-expanded", "true")
    keyboard.send("Input.insertText", {"text": "미수"})
    page.keyboard.press("Enter")
    expect(grid_trigger(page, "상태 필터", "미수집")).to_have_attribute("aria-expanded", "false")
    assert hash_query(page) == {"status": ["uncollected"]}


def test_a_server_name_does_not_bring_servers_whose_number_happens_to_hold_it(site, make_page):
    """ID 는 무작위 16진수라 한가운데까지 찾으면 db1·dc01 같은 이름에 상관없는 서버가 섞인다."""
    hosts = [{"host_id": host_id, "hostname": f"{name}.example.com", "asset_no": None, "os_name": "Ubuntu 24.04", "ips": []}
             for name, host_id in (("web1", "250244E3BFCF2786DB1E5E69340A1E85"), ("db1", "9c0f44e3bfcf2786e5e69340a1e8250e"))]
    page, wanted = make_page(), (("DB1", "db1.example.com"), ("250244E3", "web1.example.com"))
    page.route("**/v1/hosts", lambda route: route.fulfill(json=hosts))
    open_route(page, site.base, "#/sw-requests/new")
    for term, name in wanted:
        page.get_by_role("searchbox", name="신청할 호스트 검색").fill(term)
        expect(page.locator("tbody tr td:first-child")).to_have_text([name])
    open_route(page, site.base, "#/network/ips")
    grid_trigger(page, "서버 필터").click()
    for term, name in wanted:
        page.get_by_role("combobox", name="서버 필터 검색", exact=True).fill(term)
        expect(page.get_by_role("option")).to_have_text([name])


@pytest.mark.parametrize("address, box, said", [
    ("#/hosts/{host}?section=software", "설치된 소프트웨어 검색", "조건에 맞는 소프트웨어가 없습니다."),
    ("#/assets/{asset}?tab=cves", "자산 CVE 검색", "조건에 맞는 CVE가 없습니다."),
    ("#/containers/images", "이미지 검색", "조건에 맞는 이미지가 없습니다."),
    ("#/sw-requests", "승인 요청 검색", "조건에 맞는 승인 요청이 없습니다."),
    ("#/business-apps/expiring", "곧 끝나는 승인 검색", "조건에 맞는 승인이 없습니다."),
    ("#/business-apps/unapproved", "승인 없이 쓰는 소프트웨어 검색", "조건에 맞는 소프트웨어가 없습니다."),
    ("#/business-apps/allowlist", "중앙 허용 목록 검색", "조건에 맞는 중앙 사전 허용 항목이 없습니다."),
    ("#/business-apps", "업무용 앱 검색", "조건에 맞는 제품이 없습니다."),
])
def test_a_search_that_finds_nothing_does_not_say_there_is_nothing(site, make_page, address, box, said):
    """검색으로 좁혔을 뿐인데 'CVE가 없습니다' 라고 하면 취약점이 없는 서버로 읽는다."""
    page = make_page()
    open_route(page, site.base, address.format(host=site.unknown_kind_host, asset=site.linked_asset))
    page.get_by_role("searchbox", name=box).fill("없는 이름")
    expect(page.locator(".empty:visible").first).to_have_text(said)


@pytest.mark.parametrize("address, path, said", [
    ("#/business-apps/unapproved", "software-approvals/unapproved", "승인 없이 쓰는 소프트웨어가 없습니다."),
    ("#/business-apps/allowlist", "software-preapprovals", "중앙에서 허용한 소프트웨어가 없습니다."),
])
def test_a_list_that_is_really_empty_does_not_blame_a_condition(site, make_page, address, path, said):
    page = make_page()
    page.route(f"**/v1/{path}?*", lambda route: route.fulfill(json={"items": [], "total": 0}))
    open_route(page, site.base, address)
    expect(page.locator(".empty:visible").first).to_have_text(said)
