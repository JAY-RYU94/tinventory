"""실제로 띄운 서버로 하는 시험의 도구. 연결을 끊는 시점, 본문이 들어오는 방식, 로그는 TestClient 로는 볼 수 없다."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping

import uvicorn

SRC = Path(__file__).resolve().parents[2] / "src"  # 시작한 프로세스도 이 소스를 쓴다


def free_ports(count: int) -> list[int]:
    held = [socket.create_server(("127.0.0.1", 0)) for _ in range(count)]
    ports = [s.getsockname()[1] for s in held]
    for s in held:
        s.close()
    return ports


def call(port: int, path: str, *, token: str = "", body: object = None) -> tuple[int, Any]:
    """body 가 있으면 POST."""
    headers = {"Content-Type": "application/json", **({"Authorization": f"Bearer {token}"} if token else {})}
    request = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=json.dumps(body).encode() if body is not None else None, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"null")


def start(log: Path, *command: str, **env: str) -> subprocess.Popen:
    """새 파이썬 프로세스. 출력은 모두 log 로 간다. 시험을 돌리는 환경에 있던 서버 설정은 넘기지 않는다."""
    clean = {name: value for name, value in os.environ.items() if not name.startswith("SWINV_")}
    with log.open("wb") as out:
        return subprocess.Popen([sys.executable, *command], env={**clean, "PYTHONPATH": str(SRC), **env}, cwd=log.parent,
                                stdout=out, stderr=subprocess.STDOUT)


def is_up(port: int) -> bool:
    try:
        return call(port, "/healthz")[0] == 200
    except OSError:
        return False


def wait_until(ready: Callable[[], bool], servers: Mapping[Path, subprocess.Popen]) -> None:
    """servers 는 로그 파일과 프로세스. 준비되기 전에 끝난 것이 있으면 그 로그를 보이며 실패한다."""
    deadline = time.monotonic() + 60
    while not ready():
        for log, process in servers.items():
            assert process.poll() is None, f"기동하지 못했다\n{log.read_text()}"
        assert time.monotonic() < deadline, "\n".join(log.read_text() for log in servers)
        time.sleep(0.02)


@contextmanager
def live_server(app, **options) -> Iterator[int]:
    """127.0.0.1 의 빈 포트에서 앱을 돌리고 그 포트를 준다. options 는 serve 명령이 uvicorn 에 넘기는 값과 같다.

    uvicorn 의 로그 설정은 프로세스 전체에 남아 뒤에 도는 시험이 서버의 기록을 보지 못하게 하므로 쓰지 않는다."""
    server = uvicorn.Server(uvicorn.Config(app, **{"proxy_headers": False, "log_config": None, "log_level": "warning", **options, "host": "127.0.0.1", "port": 0}))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 20
        while not server.started:
            assert thread.is_alive() and time.monotonic() < deadline, "서버가 시작되지 않았다"
            time.sleep(0.01)
        yield server.servers[0].sockets[0].getsockname()[1]
    finally:
        server.should_exit = True
        thread.join(10)
