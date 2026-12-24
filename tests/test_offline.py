"""시험이 실수로 실제 서버에 접속하면 실패한다."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

SAMPLE = """
import http.server, threading, urllib.request

def visit(url):
    try:
        return urllib.request.urlopen(url, timeout=5).status
    except OSError:   # 제품 코드도 접속 실패를 잡아 다른 결과로 바꾼다
        return None

def test_local():
    server = http.server.HTTPServer(("127.0.0.1", 0), http.server.SimpleHTTPRequestHandler)
    threading.Thread(target=server.handle_request, daemon=True).start()
    assert visit(f"http://127.0.0.1:{server.server_port}/") == 200

def test_outside():
    visit("https://inventory.example.com/")
"""


@pytest.mark.parametrize("proxy", [None, "http://127.0.0.1:9"])
def test_only_this_computer_is_reachable(tmp_path, proxy):
    """프록시를 쓰는 컴퓨터에서는 접속하는 곳이 모두 프록시로 보이므로 그 설정도 없애야 알아챈다."""
    shutil.copy(Path(__file__).with_name("conftest.py"), tmp_path)
    (tmp_path / "test_sample.py").write_text(SAMPLE, encoding="utf-8")
    env = os.environ | ({"HTTP_PROXY": proxy, "HTTPS_PROXY": proxy, "https_proxy": proxy} if proxy else {})
    result = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"], cwd=tmp_path, env=env,
                            capture_output=True, text=True, encoding="utf-8")
    assert "2 passed, 1 error" in result.stdout and "밖으로 접속하려 했다: ['inventory.example.com']" in result.stdout, result.stdout + result.stderr
