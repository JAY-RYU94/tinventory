"""화면 테스트가 함께 쓰는 서버와 브라우저. playwright 가 없는 환경에서는 tests.ui.browser 를 가져오는 테스트 모듈이 건너뛰어지므로 여기서는 쓸 때 가져온다."""
from __future__ import annotations

import gc
import json

import pytest


@pytest.fixture(scope="module", autouse=True)
def _short_gc_pauses():
    """서버는 시험과 한 프로세스에서 돈다. 앞 파일이 남긴 것까지 GC 가 매번 훑으면, 바쁜 기계에서는 서버가 몇 초씩 멈춰 화면이 뜨지 않는다."""
    yield
    gc.collect()
    gc.freeze()


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    from tests.ui.site import running_site

    with running_site(tmp_path_factory.mktemp("ui")) as running:
        yield running


@pytest.fixture(scope="module")
def chrome():
    from playwright.sync_api import sync_playwright
    from tests.ui.browser import launch_chromium

    with sync_playwright() as pw:
        browser = launch_chromium(pw)
        yield browser
        browser.close()


@pytest.fixture
def make_page(chrome):
    from tests.ui.browser import close_context

    contexts = []

    def make(token: str | None = "adm", width: int = 1360, height: int = 900, scheme: str = "light", timezone_id: str | None = None):
        # timezone_id: 시각 표시·날짜 입력이 브라우저 시간대에 기대는 시험은 기계의 시간대에 맡기지 않고 고정한다(None 이면 기본값)
        ctx = chrome.new_context(viewport={"width": width, "height": height}, color_scheme=scheme, accept_downloads=True, timezone_id=timezone_id)
        if token:
            ctx.add_init_script(f"try {{ sessionStorage.setItem('swinv.token', {json.dumps(token)}); }} catch (e) {{}}")
        page = ctx.new_page()
        page.problems = []   # 콘솔 오류·미처리 예외(CSP 위반 포함)
        page.on("console", lambda m: page.problems.append(f"console.{m.type}: {m.text}") if m.type == "error" else None)
        page.on("pageerror", lambda e: page.problems.append(f"pageerror: {e}"))
        contexts.append(ctx)
        return page

    yield make
    for ctx in contexts:
        close_context(ctx)
