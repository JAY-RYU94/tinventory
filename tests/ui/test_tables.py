"""모든 표에서 지켜져야 하는 모양."""
from __future__ import annotations

from tests.ui.browser import open_route, spilled_cells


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
