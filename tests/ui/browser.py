"""브라우저를 띄우고 화면을 여는 도우미. 로컬과 CI에서 같은 Playwright 테스트를 실행한다."""
import itertools
import json
import os
import re
import shutil
import time
from contextlib import ExitStack, contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

pytest.importorskip("playwright.sync_api", reason="playwright 가 설치되어 있지 않다")
from playwright.sync_api import expect  # noqa: E402


def launch_chromium(playwright, **options):
    browser = playwright.chromium
    if Path(browser.executable_path).is_file():
        return browser.launch(headless=True, **options)
    if os.environ.get("CI"):  # 건너뛰면 화면을 하나도 보지 않고 통과한다
        pytest.fail(f"설치한 Chromium 이 없습니다: {browser.executable_path}")
    system_chrome = (
        shutil.which("google-chrome"),
        shutil.which("chromium"),
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    )
    for path in system_chrome:
        if path and Path(path).is_file():
            return browser.launch(executable_path=path, headless=True, **options)
    pytest.skip("Chromium을 설치하세요: python -m playwright install chromium")


def close_context(context) -> None:
    """시험이 연 창을 닫는다. 아직 답하는 중인 가로채기를 먼저 그만두지 않으면 그 오류가 다음 시험에서 터진다."""
    try:
        for page in context.pages:
            page.unroute_all(behavior="ignoreErrors")
    finally:                # 시험이 남긴 오류는 그다음 호출인 여기서 난다. 그래도 창은 닫는다
        context.close()


@contextmanager
def windows(browser):
    """시험이 쓸 창을 여는 함수를 준다. 블록이 끝나면 연 창을 모두 닫고, 닫다가 난 오류는 그 뒤에 보인다."""
    opened = ExitStack()

    def make(token: str | None = "adm", width: int = 1360, height: int = 900, scheme: str = "light", timezone_id: str | None = None):
        # timezone_id: 시각 표시·날짜 입력이 브라우저 시간대에 기대는 시험은 기계의 시간대에 맡기지 않고 고정한다(None 이면 기본값)
        ctx = browser.new_context(viewport={"width": width, "height": height}, color_scheme=scheme, accept_downloads=True, timezone_id=timezone_id)
        opened.callback(close_context, ctx)
        if token:
            ctx.add_init_script(f"try {{ sessionStorage.setItem('swinv.token', {json.dumps(token)}); }} catch (e) {{}}")
        page = ctx.new_page()
        page.problems = []   # 콘솔 오류·미처리 예외(CSP 위반 포함)
        page.on("console", lambda m: page.problems.append(f"console.{m.type}: {m.text}") if m.type == "error" else None)
        page.on("pageerror", lambda e: page.problems.append(f"pageerror: {e}"))
        return page

    with opened:
        yield make


def grid_trigger(scope, label: str, value: str | None = None):
    name = re.compile(rf"^{re.escape(label)}: ") if value is None else f"{label}: {value}"
    return scope.get_by_role("button", name=name, exact=value is not None)


def choose_grid_option(scope, label: str, option: str | None = None, *, search: str | None = None):
    grid_trigger(scope, label).click()
    if search is not None:
        scope.get_by_role("combobox", name=f"{label} 검색", exact=True).fill(search)
    scope.get_by_role("option", name=option, exact=option is not None).click()


def pick(scope, label: str, option: str, *, search: str | None = None) -> None:
    """양식의 선택 칸(FormSelect)을 펴서 고른다."""
    scope.get_by_role("combobox", name=label, exact=True).click()
    if search is not None:
        scope.get_by_role("combobox", name=f"{label} 검색", exact=True).fill(search)
    scope.get_by_role("option", name=option, exact=True).click()


_seq = itertools.count(1)
READY = "#app table, #app .server-groups, #app .empty, #app .error, #app form, #app .panel, #app .cards, #app pre"
LOADING = "#app > [role=status]"


def settle(page) -> None:
    """지금 주소의 화면이 그려질 때까지 기다린다(제목 + 표/빈 상태/오류/폼/패널)."""
    page.evaluate("() => new Promise((done) => setTimeout(done))")   # 주소를 바꾼 직후에는 옛 화면이 그대로다. 앱이 hashchange 를 받은 뒤에 본다
    expect(page.locator(LOADING)).to_have_count(0)
    expect(page.locator("#app h1").first).to_be_visible()
    expect(page.locator(READY).filter(visible=True).first).to_be_visible()    # 접힌 자리에 있는 것이 먼저 나올 수 있다


def fresh_url(base: str, route: str) -> str:
    """매번 새 문서로 여는 주소. 해시만 바꾸면 이전 화면이 남아 '그려졌다' 신호가 거짓이 된다."""
    return f"{base}/?v={next(_seq)}{route}"


def open_route(page, base: str, route: str, *, expand_inventory: bool = True) -> None:
    page.goto(fresh_url(base, route))
    settle(page)
    if expand_inventory:
        expand_groups(page)


def press_menu(page, section: str, tab: str | None = None) -> None:
    """왼쪽 메뉴를 누른다. tab 을 주면 이어서 본문 위의 탭까지 누른다."""
    page.get_by_role("navigation", name="주 메뉴").get_by_role("link", name=section, exact=True).click()
    if tab:
        page.get_by_role("navigation", name=f"{section} 하위 메뉴").get_by_role("link", name=tab, exact=True).click()


def open_and_stop_timers(page, base: str, route: str) -> None:
    """화면을 연 뒤 타이머를 멈춘다. 그 뒤로는 page.clock.run_for 로만 시간이 흐른다(이어서 흐르게 하려면 page.clock.resume)."""
    page.clock.install()
    open_route(page, base, route, expand_inventory=False)
    page.clock.pause_at(datetime.now() + timedelta(minutes=1))


def intercept(page, path, handler, times: int | None = None) -> None:
    """page.route 를 걸고 브라우저가 정말 가로채기 시작한 뒤에 돌아온다. page.route 는 조금 먼저 돌아와서, 바로 이어 누른 글쇠의 요청은 천 번에 한 번쯤
    가로채이지 않고 서버로 간다. 단추를 누를 때는 누르기 전에 화면을 다녀오므로 page.route 로 충분하다.
    횟수는 여기서 센다. page.route 의 times 를 다 쓴 가로채기는 page 가 잊어버려, 아직 답하는 중이어도 close_context 가 그만두지 못한다."""
    turn = itertools.count()
    page.route(path, lambda route: handler(route) if times is None or next(turn) < times else route.fallback())
    page.evaluate("0")


@contextmanager
def held_answer(page, path):
    """블록 안에서 path 로 묻는 것의 답을 그때 서버에서 받아 붙들어 둔다. 넘겨받은 함수를 부르면 화면에 주고, 화면이 그 답을 처리할 때까지 기다린다."""
    held = []

    def release() -> None:
        route, answer = held.pop()
        with page.expect_response(path) as late:
            route.fulfill(response=answer)
        late.value.finished()
        page.evaluate("() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)))")

    intercept(page, path, lambda route: held.append((route, route.fetch())), times=1)
    yield release
    for _ in range(100):
        if held:
            return
        page.wait_for_timeout(50)
    raise AssertionError(f"{path} 를 묻지 않았다")


def poll_once(page, path: str, interval: int) -> None:
    """타이머를 멈춘 화면에서 되풀이해 묻는 주기(ms)를 흘려, 이제부터 보내는 요청의 답이 반영될 때까지 기다린다.
    앞의 요청이 아직 오가는 중이면 다음 요청은 그 답이 온 뒤에 예약되므로 한 주기로는 모자랄 수 있다."""
    asked = []
    remember = lambda request: asked.append(request) if urlparse(request.url).path == path else None  # noqa: E731
    page.on("request", remember)
    for _ in range(100):
        page.clock.run_for(interval)
        page.wait_for_timeout(50)
        if asked:
            break
    page.remove_listener("request", remember)
    assert asked, f"{path} 를 다시 묻지 않는다"
    asked[0].response()
    page.wait_for_timeout(50)


EXPAND_JS = """(loading) => new Promise((done, fail) => {
  const giveUp = performance.now() + 10000;
  setTimeout(function expand() {
    const groups = [...document.querySelectorAll('#app details:is(.server-group, .inventory-section)')];
    const closed = groups.filter((group) => !group.open);
    const unfinished = groups.filter((group) => group.matches('.server-group') && !group.querySelector('.server-group-body :is(table, .empty, .error)'));
    if (!document.querySelector(loading) && !closed.length && !unfinished.length) return done();
    if (performance.now() > giveUp) return fail(new Error(`닫힌 묶음 ${closed.length}개, 내용이 없는 묶음 ${unfinished.length}개`));
    for (const group of closed) group.querySelector(':scope > summary').click();
    setTimeout(expand, 20);
  });
})"""


def expand_groups(page) -> None:
    """모든 묶음을 펼치고 내용이 그려질 때까지 기다린다. 그 사이 화면이 새로 그려지면 새 화면의 묶음을 다시 편다."""
    page.evaluate(EXPAND_JS, LOADING)


SPILLED_CELLS_JS = """() => {
  const spilled = [];
  for (const cell of document.querySelectorAll('#app table th, #app table td')) {
    const box = cell.getBoundingClientRect(), texts = document.createTreeWalker(cell, NodeFilter.SHOW_TEXT);
    for (let text; (text = texts.nextNode());) {
      if (!text.data.trim() || text.parentElement.closest('.sr-only, details:not([open]) > :not(summary)')) continue;   // 접힌 글자는 그려지지 않고, 펼치면 열이 넓어진다
      const range = document.createRange();
      range.selectNodeContents(text);
      if (!range.getClientRects().length) continue;                       // 접힌 메뉴처럼 그려지지 않은 글자
      let { left, right } = range.getBoundingClientRect();
      for (let el = text.parentElement; el !== cell; el = el.parentElement) {
        if (getComputedStyle(el).overflowX === 'visible') continue;
        const clip = el.getBoundingClientRect();
        left = Math.max(left, clip.left); right = Math.min(right, clip.right);
      }
      if (left < box.left - 1 || right > box.right + 1) spilled.push([text.data.trim(), Math.round(box.width), Math.round(right - box.right)]);
      if (/^\\d{4}-\\d\\d-\\d\\d /.test(text.data)) {
        range.setEnd(text, 10);
        if (range.getClientRects().length > 1) spilled.push([text.data, Math.round(box.width), 0]);
      }
    }
  }
  return spilled;
}"""


def dialog_removed(page) -> None:
    """창이 문서에서 지워질 때까지 기다린다. 닫힌 창은 바로 보이지 않게 되지만 다음 프레임까지 문서에 남는다."""
    expect(page.locator("dialog.editor-dialog")).to_have_count(0)


def wait_until(page, ready) -> None:
    """화면에는 드러나지 않는 일(요청을 붙잡기 등)이 끝날 때까지 기다린다."""
    deadline = time.monotonic() + 10
    while not ready():
        assert time.monotonic() < deadline, "기다린 일이 일어나지 않았다"
        page.wait_for_timeout(20)


def log_in(page, username: str, password: str) -> None:
    page.get_by_label("ID", exact=True).fill(username)
    page.get_by_label("비밀번호", exact=True).fill(password)
    page.get_by_role("button", name="로그인", exact=True).click()


def spilled_cells(page) -> list[list]:
    """글자가 옆 칸과 겹치거나 날짜 중간에서 줄이 바뀐 표 칸: [글자, 칸의 너비, 넘친 폭]"""
    return page.evaluate(SPILLED_CELLS_JS)


def hidden_details(page) -> list[list]:
    """표를 왼쪽 끝이나 오른쪽 끝으로 밀었을 때 다 보이지 않는 펼친 내용: [내용의 너비, 표가 보이는 너비]"""
    return page.evaluate("""() => [1e6, 0].flatMap((left) => {
        document.querySelectorAll('.table-wrap > .scroll').forEach((table) => { table.scrollLeft = left; });
        return [...document.querySelectorAll('.expanded-detail-content')]
            .map((el) => [el.getBoundingClientRect(), el.closest('.scroll').getBoundingClientRect()])
            .filter(([inner, outer]) => inner.left < outer.left - 1 || inner.right > outer.right + 1)
            .map(([inner, outer]) => [Math.round(inner.width), Math.round(outer.width)]);
    })""")


FOCUS_IN_TABLE_JS = """() => {
  const focused = document.activeElement, box = focused.getBoundingClientRect();
  if (!focused.closest('table')) return null;
  let seen = 0;
  for (let x = box.left; x < box.right; x++) {
    if ([.2, .4, .6, .8].some((part) => focused.contains(document.elementFromPoint(x, box.top + box.height * part)))) seen++;
  }
  return { label: focused.getAttribute('aria-label') || focused.innerText, seen, needed: Math.min(24, box.width) - 2 };
}"""


def hidden_focus(page, table) -> list[tuple[str, str, int]]:
    """표를 Tab 으로 끝까지, Shift+Tab 으로 처음까지 지날 때 24px(더 작은 것은 전부)도 보이지 않은 초점: [글쇠, 이름, 보인 너비]"""
    page.emulate_media(reduced_motion="reduce")     # 스크롤이 움직이지 않고 바로 끝난다
    controls, hidden = table.locator("a, button:enabled, input:enabled"), []
    for key, start in (("Tab", controls.first), ("Shift+Tab", controls.last)):
        start.focus()
        passed = 0
        while focus := page.evaluate(FOCUS_IN_TABLE_JS):
            passed += 1
            if focus["seen"] < focus["needed"]:
                hidden.append((key, focus["label"], focus["seen"]))
            page.keyboard.press(key)
        assert passed > 5, "초점이 표를 지나지 않았다"
    return hidden


CUT_LINES_JS = """(rows) => rows.map((row) => [...row.querySelectorAll('*')]
  .filter((line) => getComputedStyle(line).overflowX !== 'visible' && line.scrollWidth > line.clientWidth).map((line) => line.textContent))"""


def cut_lines(rows) -> list[list[str]]:
    """표의 행마다, 자리가 모자라 말줄임으로 잘린 글자들."""
    return rows.evaluate_all(CUT_LINES_JS)


CUT_WORDS_JS = """(cells) => cells.flatMap((cell) => {
  const cut = [], texts = document.createTreeWalker(cell, NodeFilter.SHOW_TEXT);
  for (let text; (text = texts.nextNode());) for (const { 0: word, index } of text.data.matchAll(/[^\\s.-]+[.-]?/g)) {
    const range = document.createRange();
    range.setStart(text, index); range.setEnd(text, index + word.length);
    if (range.getClientRects().length > 1) cut.push(word);
  }
  return cut;
})"""


def cut_words(cells) -> list[str]:
    """줄이 낱말 가운데서 바뀐 낱말. 빈칸·점·붙임표 뒤에서 바뀐 것은 괜찮다."""
    assert cells.count()
    return cells.evaluate_all(CUT_WORDS_JS)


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
