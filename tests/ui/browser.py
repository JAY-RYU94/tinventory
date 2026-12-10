"""로컬과 CI에서 같은 Playwright 테스트를 실행한다."""
import re
import shutil
from pathlib import Path

import pytest


def launch_chromium(playwright):
    browser = playwright.chromium
    if Path(browser.executable_path).is_file():
        return browser.launch(headless=True)
    system_chrome = (
        shutil.which("google-chrome"),
        shutil.which("chromium"),
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    )
    for path in system_chrome:
        if path and Path(path).is_file():
            return browser.launch(executable_path=path, headless=True)
    pytest.skip("Chromium을 설치하세요: python -m playwright install chromium")


def grid_trigger(scope, label: str, value: str | None = None):
    name = re.compile(rf"^{re.escape(label)}: ") if value is None else f"{label}: {value}"
    return scope.get_by_role("button", name=name, exact=value is not None)


def choose_grid_option(scope, label: str, option: str | None = None, *, search: str | None = None):
    grid_trigger(scope, label).click()
    if search is not None:
        scope.get_by_role("combobox", name=f"{label} 검색", exact=True).fill(search)
    scope.get_by_role("option", name=option, exact=option is not None).click()
