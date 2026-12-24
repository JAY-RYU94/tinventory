"""서버 여러 개가 빈 DB 와 빈 키 파일로 동시에 처음 뜬다. 실제 프로세스로 확인한다."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from swinventory.server.repo.sql import SqlInventoryRepository

SRC = Path(__file__).resolve().parents[2] / "src"
SERVERS = 4
ADMIN = {"username": "root", "password": "correct horse battery staple"}
# 모듈을 먼저 읽고 신호를 기다린다. 그래야 테이블과 관리자를 만드는 순간이 겹친다
START = """
import sys, time
from pathlib import Path
import uvicorn
import swinventory.server.main
from swinventory.server.cli import main
Path(sys.argv[2]).touch()
while not Path(sys.argv[1]).exists():
    time.sleep(0.001)
sys.exit(main(["serve", "--host", "127.0.0.1", "--port", sys.argv[3]]))
"""


def _free_ports(count: int) -> list[int]:
    held = [socket.create_server(("127.0.0.1", 0)) for _ in range(count)]
    ports = [s.getsockname()[1] for s in held]
    for s in held:
        s.close()
    return ports


def _call(port: int, path: str, *, body: dict | None = None, token: str = "") -> tuple[int, dict]:
    headers = {"Content-Type": "application/json", **({"Authorization": f"Bearer {token}"} if token else {})}
    request = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=json.dumps(body).encode() if body is not None else None, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"null")


def _wait(ready, processes, logs) -> None:
    deadline = time.monotonic() + 60
    while not ready():
        for process, log in zip(processes, logs):
            assert process.poll() is None, f"기동하지 못했다\n{log.read_text()}"
        assert time.monotonic() < deadline, "\n".join(log.read_text() for log in logs)
        time.sleep(0.02)


def _healthy(port: int) -> bool:
    try:
        return _call(port, "/healthz")[0] == 200
    except OSError:
        return False


@pytest.fixture
def servers(tmp_path, empty_engines):
    env = {k: v for k, v in os.environ.items() if not k.startswith("SWINV_")}
    env |= {"PYTHONPATH": str(SRC), "SWINV_DB_URL": empty_engines[0].url.render_as_string(hide_password=False),
            "SWINV_SECRET_FILE": str(tmp_path / "keys" / "secret.key"),
            "SWINV_ADMIN_USERNAME": ADMIN["username"], "SWINV_ADMIN_PASSWORD": ADMIN["password"]}
    ports, go = _free_ports(SERVERS), tmp_path / "go"
    logs, loaded = [tmp_path / f"{port}.log" for port in ports], [tmp_path / f"{port}.loaded" for port in ports]
    processes = []
    try:
        for port, log, mark in zip(ports, logs, loaded):
            with log.open("wb") as out:
                processes.append(subprocess.Popen([sys.executable, "-c", START, str(go), str(mark), str(port)], env=env, cwd=tmp_path,
                                                  stdout=out, stderr=subprocess.STDOUT))
        _wait(lambda: all(mark.exists() for mark in loaded), processes, logs)
        go.touch()
        _wait(lambda: all(_healthy(port) for port in ports), processes, logs)
        yield ports
    finally:
        for process in processes:
            process.terminate()
        for process in processes:
            process.wait(30)


def test_servers_starting_together_on_an_empty_database_share_one_admin_and_one_signing_key(servers, empty_engines):
    with ThreadPoolExecutor(SERVERS) as pool:  # 키 파일은 처음 로그인할 때 만들어진다
        logins = list(pool.map(lambda port: _call(port, "/v1/auth/login", body=ADMIN), servers))
    assert [status for status, _ in logins] == [200] * SERVERS, logins
    seen = {(port, i): _call(port, "/v1/auth/me", token=login["access_token"])[0] for i, (_, login) in enumerate(logins) for port in servers}
    assert set(seen.values()) == {200}, f"다른 서버가 발급한 토큰을 받지 않는다: {seen}"
    assert [user["username"] for user in SqlInventoryRepository(empty_engines[0]).list_users()] == [ADMIN["username"]]
