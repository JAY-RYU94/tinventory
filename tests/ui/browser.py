"""브라우저를 띄우고 화면을 여는 도우미. 로컬과 CI에서 같은 Playwright 테스트를 실행한다."""
import itertools
import re
import shutil
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

pytest.importorskip("playwright.sync_api", reason="playwright 가 설치되어 있지 않다")
from playwright.sync_api import expect  # noqa: E402


def launch_chromium(playwright, **options):
    browser = playwright.chromium
    if Path(browser.executable_path).is_file():
        return browser.launch(headless=True, **options)
    system_chrome = (
        shutil.which("google-chrome"),
        shutil.which("chromium"),
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    )
    for path in system_chrome:
        if path and Path(path).is_file():
            return browser.launch(executable_path=path, headless=True, **options)
    pytest.skip("Chromium을 설치하세요: python -m playwright install chromium")


def grid_trigger(scope, label: str, value: str | None = None):
    name = re.compile(rf"^{re.escape(label)}: ") if value is None else f"{label}: {value}"
    return scope.get_by_role("button", name=name, exact=value is not None)


def choose_grid_option(scope, label: str, option: str | None = None, *, search: str | None = None):
    grid_trigger(scope, label).click()
    if search is not None:
        scope.get_by_role("combobox", name=f"{label} 검색", exact=True).fill(search)
    scope.get_by_role("option", name=option, exact=option is not None).click()


_seq = itertools.count(1)
READY = "#app table, #app .server-groups, #app .empty, #app .error, #app form, #app .panel, #app .cards, #app pre"


def settle(page) -> None:
    """화면이 그려졌다는 신호(제목 + 표/빈 상태/오류/폼/패널) — 고정 대기 없이 선언적으로 기다린다."""
    expect(page.locator("#app h1").first).to_be_visible()
    expect(page.locator(READY).first).to_be_visible()


def fresh_url(base: str, route: str) -> str:
    """매번 새 문서로 여는 주소. 해시만 바꾸면 이전 화면이 남아 '그려졌다' 신호가 거짓이 된다."""
    return f"{base}/?v={next(_seq)}{route}"


def open_route(page, base: str, route: str, *, expand_inventory: bool = True) -> None:
    page.goto(fresh_url(base, route))
    settle(page)
    if expand_inventory:
        expand_groups(page)


def expand_groups(page):
    """기존 표 동작 검사는 사용자가 요약을 펼친 후 진행한다."""
    for details in page.locator("details.server-group, details.inventory-section").all():
        if details.get_attribute("open") is None:
            details.locator(":scope > summary").click()
    for body in page.locator(".server-group-body").all():
        expect(body.locator("table, .empty, .error").first).to_be_visible()


SPILLED_CELLS_JS = """() => {
  const spilled = [];
  for (const cell of document.querySelectorAll('#app table th, #app table td')) {
    const box = cell.getBoundingClientRect(), texts = document.createTreeWalker(cell, NodeFilter.SHOW_TEXT);
    for (let text; box.height && (text = texts.nextNode());) {
      if (!text.data.trim() || text.parentElement.closest('.sr-only')) continue;
      const range = document.createRange();
      range.selectNodeContents(text);
      let { left, right } = range.getBoundingClientRect();
      for (let el = text.parentElement; el !== cell; el = el.parentElement) {
        if (getComputedStyle(el).overflowX === 'visible') continue;
        const clip = el.getBoundingClientRect();
        left = Math.max(left, clip.left); right = Math.min(right, clip.right);
      }
      if (left < box.left - 1 || right > box.right + 1) spilled.push([text.data.trim(), Math.round(box.width), Math.round(right - box.right)]);
    }
  }
  return spilled;
}"""


def spilled_cells(page) -> list[list]:
    """글자가 칸 밖으로 나와 옆 칸과 겹치는 표 칸: [글자, 칸의 너비, 넘친 폭]"""
    return page.evaluate(SPILLED_CELLS_JS)


def csv_query(page, button: str = "CSV 내보내기") -> dict[str, list[str]]:
    """CSV 버튼을 눌러 실제로 나가는 요청의 쿼리를 읽는다."""
    with page.expect_request(lambda r: "format=csv" in r.url) as info:
        page.get_by_role("button", name=button).click()
    return parse_qs(urlparse(info.value.url).query)


def hash_query(page) -> dict[str, list[str]]:
    frag = page.evaluate("() => location.hash")
    return parse_qs(frag.split("?", 1)[1]) if "?" in frag else {}


def press_and_wait_for_rerender(page, control, key: str) -> None:
    """키를 누르고, 그 컨트롤이 다시 그려질 때까지(옛 요소가 DOM 에서 빠질 때까지) 기다린다. 눌린 직후의 옛 요소는 '체크됨·초점 있음'이라
    기다리지 않으면 다시 그리기 전에 단언이 먼저 통과하고, 다음 키가 사라지는 중인 화면(초점이 body)에 들어가 간헐적으로 실패한다."""
    control.evaluate("el => { el.dataset.beforeRender = '1'; }")
    page.keyboard.press(key)
    expect(page.locator("[data-before-render]")).to_have_count(0)
