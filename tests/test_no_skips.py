"""`--no-skips`: CI 가 준비물이 빠져 건너뛴 시험을 통과로 보지 않게 하는 선택지."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

SAMPLE = """
import pytest

def test_runs():
    pass

@pytest.mark.skipif("missing" in __name__, reason="준비물이 없다")
def test_needs_something():
    pass
"""
MISSING_MODULE = 'import pytest\npytest.importorskip("swinventory_missing_module")\n\ndef test_never():\n    pass\n'


@pytest.fixture
def run(tmp_path):
    shutil.copy(Path(__file__).with_name("conftest.py"), tmp_path)
    for name, body in {"complete": SAMPLE, "missing_tool": SAMPLE, "module": MISSING_MODULE}.items():
        (tmp_path / f"test_{name}.py").write_text(body, encoding="utf-8")
    return lambda *options: subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", *options], cwd=tmp_path, capture_output=True, text=True, encoding="utf-8")


@pytest.mark.parametrize("workers", [(), ("-n", "2")])
@pytest.mark.parametrize("options, code", [
    (("test_complete.py", "test_missing_tool.py", "test_module.py"), 0),
    (("--no-skips", "test_complete.py"), 0),
    (("--no-skips", "test_complete.py", "test_missing_tool.py"), 1),
    (("--no-skips", "test_complete.py", "test_module.py"), 1),   # 파일째로 건너뛴 것
])
def test_a_skipped_test_fails_the_run_only_when_asked(run, workers, options, code):
    result = run(*workers, *options)
    assert result.returncode == code, result.stdout + result.stderr
    assert ("건 있어 실패로 끝냅니다" in result.stdout) == (code == 1)


def test_screens_that_cannot_find_their_browser_fail_the_run_on_ci(monkeypatch, tmp_path):
    """CI 는 브라우저를 받아 두고 돌린다. 그것을 찾지 못했는데 건너뛰거나 다른 브라우저로 바꾸면 아무도 모른다."""
    from tests.ui.browser import launch_chromium
    monkeypatch.setenv("CI", "true")
    with pytest.raises(pytest.fail.Exception, match="chrome-not-here"):
        launch_chromium(SimpleNamespace(chromium=SimpleNamespace(executable_path=str(tmp_path / "chrome-not-here"))))


def test_screens_are_skipped_where_playwright_is_not_installed(tmp_path):
    """화면 시험의 준비물은 따로 설치한다. 없는 곳에서 모듈 하나가 건너뛰지 않고 오류를 내면 나머지 시험까지 하나도 돌지 않는다."""
    (tmp_path / "playwright.py").write_text("raise ModuleNotFoundError(name=__name__)\n", encoding="utf-8")
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "--collect-only", "-p", "no:cacheprovider", "tests/ui"], cwd=Path(__file__).parents[1],
        env={**os.environ, "PYTHONPATH": str(tmp_path)}, capture_output=True, text=True, encoding="utf-8")
    assert result.returncode == pytest.ExitCode.NO_TESTS_COLLECTED, result.stdout + result.stderr
