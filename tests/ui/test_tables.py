"""모든 표에서 지켜져야 하는 모양과, 표를 거르는 칸의 글쇠."""
from __future__ import annotations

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
