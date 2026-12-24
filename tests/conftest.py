"""모든 테스트가 공유하는 설정.

비밀번호 해시는 운영 반복 횟수(60만 회)를 쓰면 계정을 만드는 테스트마다 수백 ms 가 들어 전체 시간을 지배한다.
해시 강도 자체를 보는 테스트만 `real_kdf` 로 표시해 운영 값을 쓰고, 나머지는 적은 반복 횟수로 같은 경로를 지난다.
"""
from __future__ import annotations

import ipaddress
import socket

import pytest

try:
    from swinventory.server.accounts import passwords
except ImportError:  # 에이전트만 설치한 환경(server extra 없음)에서도 tests/agent 는 돌아야 한다
    passwords = None

PRODUCTION_KDF_ITERATIONS = passwords.ITERATIONS if passwords else None
TEST_KDF_ITERATIONS = 1_000

if passwords:  # 모듈·세션 범위 픽스처가 만든 해시와도 맞아야 하므로 테스트마다가 아니라 처음 한 번 바꾼다
    passwords.ITERATIONS = TEST_KDF_ITERATIONS


def pytest_addoption(parser):
    parser.addoption("--no-skips", action="store_true",
                     help="건너뛴 시험이 하나라도 있으면 실패로 끝낸다. 준비물이 빠져 확인하지 못한 것을 통과로 보지 않게 한다")


def pytest_configure(config):
    config.addinivalue_line("markers", "real_kdf: 운영과 같은 비밀번호 해시 반복 횟수를 쓴다")


def _unwanted_skips(config) -> int:
    if not config.getoption("no_skips") or hasattr(config, "workerinput"):   # xdist 의 작업자는 자기 몫만 안다
        return 0
    return len(config.pluginmanager.get_plugin("terminalreporter").stats.get("skipped", ()))


def pytest_sessionfinish(session):
    if _unwanted_skips(session.config) and session.exitstatus == pytest.ExitCode.OK:
        session.exitstatus = pytest.ExitCode.TESTS_FAILED


def pytest_terminal_summary(terminalreporter, config):
    if skipped := _unwanted_skips(config):
        terminalreporter.write_line(f"건너뛴 시험이 {skipped}건 있어 실패로 끝냅니다(--no-skips).", red=True)


@pytest.fixture(autouse=True)
def _production_kdf(request, monkeypatch):
    if "real_kdf" in request.keywords and passwords:
        monkeypatch.setattr(passwords, "ITERATIONS", PRODUCTION_KDF_ITERATIONS)


def _is_local(host) -> bool:
    if host in (None, "", b"", "localhost"):
        return True
    try:
        address = ipaddress.ip_address(host.decode() if isinstance(host, bytes) else host)
    except ValueError:
        return False
    return address.is_loopback or address.is_unspecified


@pytest.fixture(autouse=True)
def _offline(monkeypatch):
    """밖으로 접속하는 시험은 실패한다. 대역을 빠뜨렸거나, 이 컴퓨터의 프록시 설정을 따라간 것이다."""
    for name in ("http_proxy", "https_proxy", "all_proxy", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.upper(), raising=False)
    lookup, outside = socket.getaddrinfo, []

    def local_only(host, *args, **kwargs):
        if _is_local(host):
            return lookup(host, *args, **kwargs)
        outside.append(host)
        raise socket.gaierror(socket.EAI_NONAME, "시험에서는 밖으로 접속하지 않는다")

    monkeypatch.setattr(socket, "getaddrinfo", local_only)
    yield
    assert not outside, f"시험이 밖으로 접속하려 했다: {outside}"
