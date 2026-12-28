"""화면 테스트가 함께 쓰는 서버와 브라우저. playwright 가 없는 환경에서는 tests.ui.browser 를 가져오는 테스트 모듈이 건너뛰어지므로 여기서는 쓸 때 가져온다."""
from __future__ import annotations

import gc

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
    from tests.ui.browser import windows

    with windows(chrome) as make:
        yield make
