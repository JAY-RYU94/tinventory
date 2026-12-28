"""환경변수 토큰을 맞혀 보는 주소를 막는다. 서버가 발급한 토큰은 난수라 맞힐 수 없으므로 막힌 주소에서도 계속 쓸 수 있다."""
from __future__ import annotations

import hmac
import logging
from types import SimpleNamespace

import jwt
import pytest
from fastapi.testclient import TestClient

from swinventory.server import auth
from swinventory.server.accounts import limits
from swinventory.server.app import ApiSettings, create_app
from tests.server.access import STATIC, bearer, create_user, session
from tests.server.conftest import make_snapshot

HOME, OFFICE = "198.51.100.7", "192.0.2.10"
ADMIN, READ, INGEST = (bearer(STATIC[role]) for role in ("admin", "read", "ingest"))
LIMIT = 100


@pytest.fixture
def app(repo, clock):
    settings = ApiSettings(ingest_tokens=(STATIC["ingest"],), read_tokens=(STATIC["read"],), admin_tokens=(STATIC["admin"],))
    return create_app(repo, settings, clock=clock, env={"SWINV_JWT_SECRET": "k" * 40})


def at(app, address) -> TestClient:
    return TestClient(app, client=(address, 40000))


def guess(client, times: int, token: str = "wrong-token") -> set[int]:
    return {client.get("/v1/hosts", headers=bearer(f"{token}-{n}")).status_code for n in range(times)}


@pytest.fixture
def blocked(app):
    """틀린 토큰을 한도만큼 보낸 주소."""
    client = at(app, HOME)
    assert guess(client, LIMIT) == {401}
    return client


def test_every_configured_token_is_compared_in_constant_time(app, monkeypatch):
    """먼저 맞은 토큰에서 멈추거나 == 로 견주면 답이 오는 시간으로 토큰을 한 글자씩 알아낼 수 있다."""
    compared = []

    def compare_digest(candidate, given):
        compared.append(candidate)
        return hmac.compare_digest(candidate, given)
    monkeypatch.setattr(auth, "hmac", SimpleNamespace(compare_digest=compare_digest))
    assert at(app, OFFICE).get("/v1/hosts", headers=INGEST).status_code == 403
    assert set(compared) == {STATIC[role].encode() for role in ("ingest", "read", "admin")}


def test_an_address_that_keeps_guessing_cannot_use_configured_tokens(app, blocked):
    refused = [blocked.get("/v1/hosts", headers=headers) for headers in (READ, ADMIN, bearer("wrong"))]
    assert [r.status_code for r in refused] == [429] * 3, "맞는 토큰인지 알려 주지 않는다"
    assert refused[0].headers["retry-after"] == "900" and "15분 뒤" in refused[0].json()["detail"]
    assert blocked.post("/v1/ingest", headers=INGEST, json=make_snapshot().to_dict()).status_code == 429
    assert blocked.get("/v1/hosts").status_code == 401, "토큰이 없는 요청의 답은 그대로다"
    assert at(app, OFFICE).get("/v1/hosts", headers=READ).status_code == 200


def test_fewer_failures_do_not_block(app):
    client = at(app, HOME)
    guess(client, LIMIT - 1)
    assert client.get("/v1/hosts", headers=READ).status_code == 200


def test_the_block_ends_with_the_window(blocked, clock):
    clock.advance(minutes=14, seconds=59)
    assert blocked.get("/v1/hosts", headers=READ).headers["retry-after"] == "1"
    clock.advance(seconds=1)
    assert blocked.get("/v1/hosts", headers=READ).status_code == 200


def test_issued_tokens_work_from_a_blocked_address(app, blocked):
    """사무실 하나가 주소 하나를 함께 쓴다. 한 사람의 추측으로 나머지 사람과 에이전트가 끊기면 안 된다."""
    office = at(app, OFFICE)
    viewer = create_user(office, "viewer", "read")
    api = office.post("/v1/tokens", headers=ADMIN, json={"name": "연동", "role": "read", "user_id": viewer["id"]}).json()["access_token"]
    agent = office.post("/v1/tokens", headers=ADMIN, json={"name": "agent", "role": "ingest", "host_id": "h1"}).json()["access_token"]
    assert blocked.get("/v1/hosts", headers=session(blocked, "viewer")).status_code == 200
    assert blocked.get("/v1/hosts", headers=bearer(api)).status_code == 200
    assert blocked.post("/v1/ingest", headers=bearer(agent), json=make_snapshot().to_dict()).status_code == 200


def test_expired_or_revoked_tokens_are_not_guesses(app, blocked):
    """회수된 토큰을 든 에이전트가 계속 보내도 같은 주소의 나머지는 막히지 않는다. 에이전트는 401 을 보고 다시 등록해야 함을 안다."""
    office = at(app, OFFICE)
    issued = office.post("/v1/tokens", headers=ADMIN, json={"name": "agent", "role": "ingest", "host_id": "h1"}).json()
    office.delete(f"/v1/tokens/{issued['id']}", headers=ADMIN)
    assert {office.get("/v1/hosts", headers=bearer(issued["access_token"])).status_code for _ in range(LIMIT + 1)} == {401}
    assert office.get("/v1/hosts", headers=READ).status_code == 200
    assert blocked.get("/v1/hosts", headers=bearer(issued["access_token"])).status_code == 401


@pytest.mark.parametrize("claims", [{}, {"iss": "elsewhere"}])
def test_tokens_of_other_systems_are_guesses(app, claims):
    """다른 시스템의 JWT 를 환경변수 토큰으로 쓰는 곳도 있다. 모양만 보고 세지 않으면 그 토큰은 끝없이 시험할 수 있다."""
    client = at(app, HOME)
    foreign = bearer(jwt.encode(claims, "x" * 40, algorithm="HS256"))
    assert {client.get("/v1/hosts", headers=foreign).status_code for _ in range(LIMIT)} == {401}
    assert client.get("/v1/hosts", headers=READ).status_code == 429


def test_requests_without_a_token_are_not_counted(app):
    client = at(app, HOME)
    assert {client.get("/v1/hosts", headers=headers).status_code for _ in range(LIMIT) for headers in ({}, bearer(""), {"Authorization": "Basic eDp5"})} == {401}
    assert client.get("/v1/hosts", headers=READ).status_code == 200


def test_guesses_do_not_touch_the_database(app, repo, monkeypatch):
    def used(*args, **kwargs):
        raise AssertionError("틀린 토큰마다 DB 를 쓰면 토큰 없이 DB 를 바쁘게 할 수 있다")

    monkeypatch.setattr(repo, "_conn", used)
    assert guess(at(app, HOME), LIMIT) == {401}


def test_the_block_is_logged_once(app, caplog):
    client = at(app, HOME)
    with caplog.at_level(logging.WARNING, logger="swinventory.server"):
        guess(client, LIMIT + 5)
    (record,) = [r for r in caplog.records if "토큰" in r.getMessage()]
    assert HOME in record.getMessage() and "wrong-token" not in caplog.text


def test_mcp_tools_run_as_the_original_address(app, blocked):
    """도구는 같은 앱의 API 를 내부에서 부른다. 그 호출이 서버 자신의 주소로 보이면 서버 주소가 막혔을 때 모두의 도구가 멈춘다."""
    guess(at(app, "127.0.0.1"), LIMIT)
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "inventory_hosts", "arguments": {}}}
    headers = {**READ, "Accept": "application/json, text/event-stream"}
    assert blocked.post("/mcp", headers=headers, json=body).status_code == 429
    with TestClient(app, client=(OFFICE, 40000)) as office:
        reply = office.post("/mcp", headers=headers, json=body)
        assert reply.status_code == 200 and not reply.json()["result"].get("isError"), reply.text


def test_memory_is_bounded(clock, monkeypatch):
    monkeypatch.setattr(limits, "MAX_PLACES", 3)
    guesses = limits.TokenGuesses(clock)
    for n in range(10):
        guesses.record(f"203.0.113.{n}")
    assert len(guesses) == 3
    clock.advance(minutes=15)
    guesses.record("198.51.100.1")
    assert len(guesses) == 1, "지난 창은 새 기록이 들어올 때 비운다"
