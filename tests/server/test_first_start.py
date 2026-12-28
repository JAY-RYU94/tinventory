"""서버 여러 개가 빈 DB 와 빈 키 파일로 동시에 처음 뜬다. 실제 프로세스로 확인한다."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

import pytest

from swinventory.server.repo.sql import SqlInventoryRepository
from swinventory.server.secrets import SecretBox
from tests.server.live import call, free_ports, is_up, start, wait_until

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


@pytest.fixture
def servers(tmp_path, empty_engines):
    """한꺼번에 뜬 서버들의 포트."""
    env = {"SWINV_DB_URL": empty_engines[0].url.render_as_string(hide_password=False), "SWINV_SECRET_FILE": str(tmp_path / "keys" / "secret.key"),
           "SWINV_ADMIN_USERNAME": ADMIN["username"], "SWINV_ADMIN_PASSWORD": ADMIN["password"]}
    ports, go = free_ports(SERVERS), tmp_path / "go"
    loaded, running = [tmp_path / f"{port}.loaded" for port in ports], {}
    try:
        for port, mark in zip(ports, loaded):
            log = tmp_path / f"{port}.log"
            running[log] = start(log, "-c", START, str(go), str(mark), str(port), **env)
        wait_until(lambda: all(mark.exists() for mark in loaded), running)
        go.touch()
        wait_until(lambda: all(map(is_up, ports)), running)
        yield ports
    finally:
        for process in running.values():
            process.terminate()
        for process in running.values():
            process.wait(30)


def test_servers_starting_together_on_an_empty_database_share_one_admin_and_one_signing_key(servers, empty_engines, tmp_path):
    with ThreadPoolExecutor(SERVERS) as pool:
        logins = list(pool.map(lambda port: call(port, "/v1/auth/login", body=ADMIN), servers))
    assert [status for status, _ in logins] == [200] * SERVERS, logins
    seen = {(port, i): call(port, "/v1/auth/me", token=login["access_token"])[0] for i, (_, login) in enumerate(logins) for port in servers}
    assert set(seen.values()) == {200}, f"다른 서버가 발급한 토큰을 받지 않는다: {seen}"
    box = SecretBox.from_env({"SWINV_SECRET_FILE": str(tmp_path / "keys" / "secret.key")}, create=False)
    assert [user["username"] for user in SqlInventoryRepository(empty_engines[0], box=box).list_users()] == [ADMIN["username"]]
