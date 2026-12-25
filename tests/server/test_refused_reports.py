"""거절당한 에이전트: 토큰이 끊긴 서버는 48시간 뒤에야 수집 끊김으로 보인다. 그 전에 관리자가 어느 서버가 왜 거절당했는지 볼 수 있어야 한다."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from swinventory.server import refusals, sender_limits
from swinventory.server.api import refusals as api_refusals
from swinventory.server.app import ApiSettings, create_app
from tests.server.access import STATIC, bearer, create_user, listed_tokens
from tests.server.conftest import make_snapshot

SHARED, ADMIN, READ = (bearer(STATIC[role]) for role in ("ingest", "admin", "read"))
OFFICE, WEB, DB = "192.0.2.10", "192.0.2.21", "192.0.2.22"

pytestmark = pytest.mark.usefixtures("quick_passwords")


@pytest.fixture
def app(repo, clock):
    settings = ApiSettings(ingest_tokens=(STATIC["ingest"],), read_tokens=(STATIC["read"],), admin_tokens=(STATIC["admin"],), require_scoped_ingest=True,
                           trusted_proxies=("10.0.0.1",), max_body_bytes=64 * 1024)
    return create_app(repo, settings, clock=clock, env={"SWINV_JWT_SECRET": "k" * 40})


def at(app, address):
    return TestClient(app, client=(address, 40000))


@pytest.fixture
def office(app):
    return at(app, OFFICE)


def token_for(office, host_id=None, **values) -> dict[str, str]:
    response = office.post("/v1/tokens", headers=ADMIN, json={"name": f"{host_id or '공용'} 토큰", "role": "ingest", "host_id": host_id, **values})
    assert response.status_code == 201, response.text
    return bearer(response.json()["access_token"])


def report(client, headers, clock, host_id="web-1", **extra):
    return client.post("/v1/ingest", headers={**headers, **extra}, json=make_snapshot(host_id=host_id, at=clock()).to_dict())


def refused(office) -> list[dict]:
    response = office.get("/v1/ingest/refused", headers=ADMIN)
    assert response.status_code == 200, response.text
    page = response.json()
    assert page["total"] == len(page["items"]) == office.get("/v1/overview", headers=READ).json()["refused_agent_count"]
    return page["items"]


def test_agent_with_an_expired_token_is_shown_with_its_host_and_reason(app, office, clock):
    headers = token_for(office, "web-1", expires_hours=24)
    assert report(at(app, WEB), headers, clock).status_code == 200 and refused(office) == []
    clock.advance(hours=25)
    assert report(at(app, WEB), headers, clock).status_code == 401
    clock.advance(hours=6)
    assert report(at(app, WEB), headers, clock).status_code == 401
    (row,) = refused(office)
    (token,) = listed_tokens(office, host_id="web-1")
    assert row == {"host_id": "web-1", "hostname": "web01", "token_id": token["id"], "token_name": "web-1 토큰", "address": WEB, "status": 401, "reason": "만료된 토큰",
                   "count": 2, "first_at": "2026-11-06T01:00:00.000000Z", "last_at": "2026-11-06T07:00:00.000000Z"}
    assert headers["Authorization"].split()[1] not in office.get("/v1/ingest/refused", headers=ADMIN).text


def _revoke(office, host_id):
    (token,) = listed_tokens(office, host_id=host_id)
    assert office.delete(f"/v1/tokens/{token['id']}", headers=ADMIN).status_code == 200


def test_reason_tells_what_to_fix(app, office, clock):
    revoked, own, viewer = token_for(office, "web-1"), token_for(office, "db-1"), create_user(office, "viewer", "read")
    _revoke(office, "web-1")
    personal = office.post("/v1/tokens", headers=ADMIN, json={"name": "연동", "role": "read", "user_id": viewer["id"]}).json()["access_token"]
    sent = {
        "192.0.2.31": (revoked, "web-1", (401, "회수된 토큰", "web-1", "web-1 토큰")),
        "192.0.2.32": (bearer("no-such-token"), "web-2", (401, "이 서버가 모르는 토큰", None, None)),
        "192.0.2.33": (SHARED, "web-3", (403, "서버별 토큰이 아닌 등록 토큰", None, "환경변수 수집 토큰")),
        "192.0.2.34": (token_for(office), "web-4", (403, "서버별 토큰이 아닌 등록 토큰", None, "공용 토큰")),
        "192.0.2.35": (own, "web-5", (403, "다른 서버(db-1)의 토큰", None, "db-1 토큰")),
        "192.0.2.36": (bearer(personal), "web-6", (403, "수집에 쓸 수 없는 토큰", None, "viewer (연동)")),
        "192.0.2.37": (ADMIN, "web-7", (403, "수집에 쓸 수 없는 토큰", None, "환경변수 토큰")),
    }
    for address, (headers, host_id, expected) in sent.items():
        assert report(at(app, address), headers, clock, host_id).status_code == expected[0], address
    shown = {row["address"]: (row["status"], row["reason"], row["host_id"], row["token_name"]) for row in refused(office)}
    assert shown == {address: expected for address, (_, _, expected) in sent.items()}


def test_tokens_that_died_with_the_signing_key_or_their_owner_are_recognized(repo, clock):
    def server(key):
        return create_app(repo, ApiSettings(admin_tokens=(STATIC["admin"],), read_tokens=(STATIC["read"],)), clock=clock, env={"SWINV_JWT_SECRET": key * 40})

    before, after = server("a"), server("b")
    headers, viewer = token_for(at(before, OFFICE), "web-1"), create_user(at(before, OFFICE), "viewer", "read")
    personal = at(before, OFFICE).post("/v1/tokens", headers=ADMIN, json={"name": "연동", "role": "read", "user_id": viewer["id"]}).json()["access_token"]
    assert report(at(after, WEB), headers, clock).status_code == 401
    at(before, OFFICE).patch(f"/v1/users/{viewer['id']}", headers=ADMIN, json={"active": False})
    assert report(at(before, WEB), bearer(personal), clock).status_code == 401
    assert [(row["host_id"], row["reason"]) for row in refused(at(after, OFFICE))] == [("web-1", "서명 키가 바뀌어 무효가 된 토큰")]
    assert [(row["token_name"], row["reason"]) for row in refused(at(before, OFFICE))] == [("viewer (연동)", "주인의 계정이 바뀌어 무효가 된 토큰")]


def test_reports_the_server_can_never_store_are_shown_too(app, office, clock):
    headers = token_for(office, "web-1")
    web = at(app, WEB)
    assert web.post("/v1/ingest", headers=headers, content=b"x" * 70_000).status_code == 413
    assert [(row["host_id"], row["status"], row["reason"]) for row in refused(office)] == [("web-1", 413, "상한보다 큰 본문")]
    assert web.post("/v1/ingest", headers=headers, json={"host_id": "web-1"}).status_code == 422
    assert [(row["status"], row["reason"], row["count"]) for row in refused(office)] == [(422, "읽을 수 없는 본문", 2)]


def test_a_server_over_its_limit_is_not_called_a_guesser(app, office, clock, monkeypatch):
    monkeypatch.setattr(sender_limits, "PER_HOUR", 1)
    headers = token_for(office, "web-1")
    assert [report(at(app, WEB), headers, clock).status_code for _ in range(2)] == [200, 429]
    assert [(row["host_id"], row["status"], row["reason"]) for row in refused(office)] == [("web-1", 429, "너무 자주 보내는 서버")]


def test_addresses_blocked_for_guessing_are_shown(app, office, clock):
    web = at(app, WEB)
    statuses = {web.post("/v1/ingest", headers=bearer("wrong")).status_code for _ in range(105)}
    assert statuses == {401, 429}
    assert [(row["address"], row["status"], row["reason"], row["count"]) for row in refused(office)] == [(WEB, 429, "틀린 토큰을 계속 보내 막은 주소", 105)]


def test_a_host_that_reports_again_is_no_longer_shown(app, office, clock):
    old, other = token_for(office, "web-1"), token_for(office, "db-1")
    _revoke(office, "web-1")
    report(at(app, WEB), old, clock)
    assert report(at(app, DB), other, clock, "db-1").status_code == 200
    assert [row["host_id"] for row in refused(office)] == ["web-1"], "다른 서버의 성공으로 지워지면 안 된다"
    assert report(at(app, WEB), token_for(office, "web-1"), clock).status_code == 200
    assert refused(office) == []


def test_a_copied_server_stays_visible_while_the_original_reports(app, office, clock):
    """디스크를 복제한 서버는 원래 서버의 토큰을 쓴다. 원래 서버가 잘 보내고 있어도 복제본은 계속 거절당한다."""
    headers = token_for(office, "web-1")
    assert report(at(app, DB), headers, clock, "web-1-copy").status_code == 403
    assert report(at(app, WEB), headers, clock).status_code == 200
    assert [(row["address"], row["host_id"], row["reason"]) for row in refused(office)] == [(DB, None, "다른 서버(web-1)의 토큰")]


def test_real_address_behind_a_proxy_is_shown(app, office, clock):
    report(at(app, "10.0.0.1"), bearer("no-such-token"), clock, **{"X-Forwarded-For": WEB})
    assert [row["address"] for row in refused(office)] == [WEB]


def test_requests_that_are_not_collection_are_ignored(app, office, clock):
    web = at(app, WEB)
    assert web.post("/v1/ingest", json={}).status_code == 401, "토큰을 보내지 않는 것은 에이전트가 아니다"
    assert web.get("/v1/hosts", headers=bearer("no-such-token")).status_code == 401
    assert web.get("/v1/ingest", headers=bearer("no-such-token")).status_code in (404, 405)
    assert web.post("/v1/enroll", headers=bearer("no-such-token"), json={"host_id": "h1", "hostname": "h1"}).status_code == 401, "설치하는 사람이 화면에서 바로 본다"
    assert refused(office) == []


def test_an_agent_that_stopped_trying_is_forgotten(app, office, clock):
    report(at(app, WEB), bearer("no-such-token"), clock)
    clock.advance(hours=47)
    assert len(refused(office)) == 1
    clock.advance(hours=2)
    assert refused(office) == [], "이만큼 조용하면 수집 끊김으로 보인다"


def test_strangers_cannot_push_out_known_hosts_or_fill_the_memory(app, office, clock, monkeypatch):
    monkeypatch.setattr(refusals, "MAX_ENTRIES", 20)
    headers = token_for(office, "web-1")
    _revoke(office, "web-1")
    report(at(app, WEB), headers, clock)
    for number in range(30):
        clock.advance(seconds=1)
        at(app, f"198.51.100.{number}").post("/v1/ingest", headers=bearer("no-such-token"))
    rows = refused(office)
    assert len(rows) == 21 and rows[-1]["host_id"] == "web-1"
    assert [row["address"] for row in rows[:2]] == ["198.51.100.29", "198.51.100.28"], "가장 오래된 것부터 버린다"


def test_only_the_latest_are_listed_but_all_are_counted(app, office, clock, monkeypatch):
    monkeypatch.setattr(api_refusals, "MAX_SHOWN", 2)
    for number in range(3):
        clock.advance(seconds=1)
        at(app, f"198.51.100.{number}").post("/v1/ingest", headers=bearer("no-such-token"))
    page = office.get("/v1/ingest/refused", headers=ADMIN).json()
    assert page["total"] == 3 and [row["address"] for row in page["items"]] == ["198.51.100.2", "198.51.100.1"]


def test_only_administrators_see_which_agents_are_refused(office):
    for headers, status in ((READ, 403), (SHARED, 403), ({}, 401)):
        assert office.get("/v1/ingest/refused", headers=headers).status_code == status
