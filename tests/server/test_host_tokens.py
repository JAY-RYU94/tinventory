"""서버 등록: 공용(등록) 토큰을 호스트에 고정된 수집 토큰으로 바꾸고, 그 뒤의 수집은 자기 호스트로만 받는다."""
from __future__ import annotations

import hashlib
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from swinventory.server.app import ApiSettings, create_app
from swinventory.server import enrollment
from swinventory.server.repo import schema as S
from swinventory.server.repo.errors import RepositoryError
from swinventory.server.repo.sql import SqlInventoryRepository
from tests.server.access import STATIC, bearer, create_user, session
from tests.server.conftest import TEST_DB_URL, make_snapshot

KEY = "host-token-test-key-" + "k" * 40
SHARED, ADMIN, READ = (bearer(STATIC[role]) for role in ("ingest", "admin", "read"))
TAKEN = "이미 등록된 서버입니다. 관리자가 API 토큰 화면에서 이 서버의 수집 토큰을 회수한 뒤 다시 실행하세요."


def _client(repo, clock, **settings):
    values = {"ingest_tokens": (STATIC["ingest"],), "read_tokens": (STATIC["read"],), "admin_tokens": (STATIC["admin"],), "require_scoped_ingest": True}
    return TestClient(create_app(repo, ApiSettings(**{**values, **settings}), clock=clock, env={"SWINV_JWT_SECRET": KEY}), client=("192.0.2.7", 40000))


@pytest.fixture
def client(repo, clock):
    return _client(repo, clock)


def enroll(client, host_id="h1", hostname="web01", headers=SHARED):
    return client.post("/v1/enroll", headers=headers, json={"host_id": host_id, "hostname": hostname})


def enrolled(client, host_id="h1") -> dict[str, str]:
    response = enroll(client, host_id)
    assert response.status_code == 201, response.text
    return bearer(response.json()["token"])


def report(client, headers, clock, host_id="h1", hostname="web01"):
    return client.post("/v1/ingest", headers=headers, json=make_snapshot(host_id=host_id, hostname=hostname, at=clock()).to_dict())


def tokens(client, **match):
    rows = client.get("/v1/tokens", headers=ADMIN).json()
    return [row for row in rows if all(row[key] == value for key, value in match.items())]


def test_enrollment_token_becomes_a_token_for_that_host_only(client, clock):
    assert report(client, SHARED, clock).status_code == 403, "등록 토큰으로는 수집을 보낼 수 없다"
    response = enroll(client)
    assert response.status_code == 201 and response.headers["cache-control"] == "no-store"
    assert response.json().keys() == {"token", "host_id", "created"} and response.json()["created"] is True
    own = bearer(response.json()["token"])
    assert report(client, own, clock).status_code == 200
    assert report(client, own, clock, host_id="h2").status_code == 403, "다른 서버의 상태를 덮어쓸 수 없다"
    assert client.get("/v1/hosts", headers=own).status_code == 403
    (row,) = tokens(client, host_id="h1")
    assert (row["role"], row["status"], row["expires_at"], row["enrolled"]) == ("ingest", "유효", None, True) and "web01" in row["name"]
    entry = client.get("/v1/audit?action=token.create", headers=ADMIN).json()["items"][0]
    assert (entry["actor_name"], entry["address"], entry["target_id"]) == ("등록 토큰", "192.0.2.7", row["id"])
    assert entry["detail"]["after"]["host_id"] == "h1" and response.json()["token"] not in str(entry)


def test_host_token_never_expires_but_can_be_revoked(client, clock):
    own = enrolled(client)
    clock.advance(days=4000)
    assert report(client, own, clock).status_code == 200
    (row,) = tokens(client, host_id="h1")
    client.delete(f"/v1/tokens/{row['id']}", headers=ADMIN)
    assert report(client, own, clock).status_code == 401
    assert report(client, enrolled(client), clock).status_code == 200, "회수한 뒤에는 다시 등록할 수 있다"


def test_a_host_in_use_cannot_be_taken_over_with_the_enrollment_token(client, clock):
    own = enrolled(client)
    assert report(client, own, clock).status_code == 200
    clock.advance(days=30)
    refused = enroll(client)
    assert refused.status_code == 409 and refused.json()["detail"] == TAKEN
    assert report(client, own, clock).status_code == 200


def test_installer_that_lost_the_response_can_retry(client, clock):
    lost = enrolled(client)
    again = enrolled(client)
    assert report(client, lost, clock).status_code == 401 and report(client, again, clock).status_code == 200
    assert [row["status"] for row in tokens(client, host_id="h1")].count("유효") == 1


def test_token_issued_by_an_administrator_is_not_replaced(client):
    assert client.post("/v1/tokens", headers=ADMIN, json={"name": "미리 발급", "role": "ingest", "host_id": "h1"}).status_code == 201
    assert enroll(client).status_code == 409


def test_enrolling_with_a_host_token_keeps_it_or_is_refused(client):
    own = enrolled(client)
    same = enroll(client, headers=own)
    assert same.status_code == 200 and same.json() == {"host_id": "h1", "created": False}
    assert enroll(client, "h2", headers=own).status_code == 403


@pytest.mark.parametrize(("headers", "status"), [({}, 401), (bearer("wrong"), 401), (READ, 403), (ADMIN, 403)])
def test_only_collection_tokens_may_enroll(client, headers, status):
    assert enroll(client, headers=headers).status_code == status
    assert client.get("/v1/ingest/identity", headers=headers).status_code == status


def test_enrollment_token_revoked_while_the_request_waits_is_refused(client, repo, monkeypatch):
    issued = client.post("/v1/tokens", headers=ADMIN, json={"name": "10월 설치", "role": "ingest"}).json()
    original = repo.auth_lock

    @contextmanager
    def revoked_first():
        with original():
            repo.revoke_token(issued["id"])
            yield

    monkeypatch.setattr(repo, "auth_lock", revoked_first)
    assert enroll(client, headers=bearer(issued["access_token"])).status_code == 401
    monkeypatch.undo()
    assert tokens(client, host_id="h1") == []


@pytest.mark.parametrize("body", [{"host_id": "", "hostname": "a"}, {"host_id": "h\n1", "hostname": "a"}, {"host_id": " h1", "hostname": "a"},
                                  {"host_id": "h" * 129, "hostname": "a"}, {"host_id": "h1"}, {"host_id": "h1", "hostname": "a" * 256}])
def test_malformed_enrollment_is_refused(client, body):
    assert client.post("/v1/enroll", headers=SHARED, json=body).status_code == 422


@pytest.mark.parametrize("host_id", ["", "h\n1", "h\t1", "h1 ", "h" * 129])
def test_token_for_an_inexact_host_id_is_not_issued(client, host_id):
    assert client.post("/v1/tokens", headers=ADMIN, json={"name": "수집", "role": "ingest", "host_id": host_id}).status_code == 422


@pytest.mark.parametrize("name", ["", "  ", "수집\n관리자", "수집\x1b[31m", "가" * 101])
def test_a_token_name_is_one_readable_line(client, name):
    assert client.post("/v1/tokens", headers=ADMIN, json={"name": name, "role": "ingest"}).status_code == 422


def test_host_id_belongs_to_collection_tokens_only(client):
    viewer = create_user(client, "viewer", "read")
    assert client.post("/v1/tokens", headers=ADMIN, json={"name": "조회", "role": "read", "user_id": viewer["id"], "host_id": "h1"}).status_code == 422


def test_collection_tokens_have_no_owner(client):
    """주인을 붙여 발급하면 주인의 권한에 없는 역할이라 처음부터 받지 않는 토큰이 된다."""
    viewer = create_user(client, "viewer", "read")
    refused = client.post("/v1/tokens", headers=ADMIN, json={"name": "수집", "role": "ingest", "user_id": viewer["id"], "host_id": "h1"})
    assert refused.status_code == 422 and "사용자 없이" in refused.json()["detail"]


def test_identity_tells_what_the_token_is_for(client):
    ask = lambda headers: client.get("/v1/ingest/identity", headers=headers).json()  # noqa: E731
    assert ask(SHARED) == {"host_id": None, "enrollment": True, "expires_at": None, "scoped_required": True}
    assert ask(enrolled(client)) == {"host_id": "h1", "enrollment": False, "expires_at": None, "scoped_required": True}
    short = client.post("/v1/tokens", headers=ADMIN, json={"name": "하루", "role": "ingest", "host_id": "h2", "expires_hours": 24}).json()
    assert ask(bearer(short["access_token"]))["expires_at"] == "2026-11-06T00:00:00.000000Z"


def test_administrator_can_issue_a_short_lived_enrollment_token(client, clock):
    issued = client.post("/v1/tokens", headers=ADMIN, json={"name": "10월 설치", "role": "ingest"})
    assert issued.status_code == 201 and issued.json()["expires_in"] == 24 * 3600, "공용 토큰은 반드시 만료된다"
    headers = bearer(issued.json()["access_token"])
    assert report(client, headers, clock).status_code == 403 and enroll(client, headers=headers).status_code == 201
    entry = client.get("/v1/audit?action=token.create&target_type=token", headers=ADMIN).json()["items"][0]
    assert entry["actor_name"] == "10월 설치"
    clock.advance(hours=25)
    assert enroll(client, "h2", headers=headers).status_code == 401


def _reissue(repo, issued, row, **claims) -> str:
    """발급한 토큰의 클레임과 DB 행을 직접 바꾼다. 서버가 그런 토큰을 내주지 않더라도 받아들이면 안 된다."""
    original = jwt.decode(issued["access_token"], KEY, algorithms=["HS256"], audience="swinventory-api",
                          options={"verify_exp": False, "verify_iat": False, "verify_nbf": False})
    token = jwt.encode({k: v for k, v in {**original, **claims}.items() if v is not None}, KEY, algorithm="HS256")
    with repo._engine.begin() as c:
        c.execute(update(S.access_tokens).where(S.access_tokens.c.id == issued["id"]).values(token_hash=hashlib.sha256(token.encode()).hexdigest(), **row))
    return token


def test_only_host_tokens_may_live_without_an_expiry(client, repo):
    viewer = create_user(client, "viewer", "read")
    for body, path in (({"name": "조회", "role": "read", "user_id": viewer["id"], "expires_hours": None}, "/v1/hosts"),
                       ({"name": "공용", "role": "ingest", "expires_hours": None}, "/v1/ingest/identity")):
        issued = client.post("/v1/tokens", headers=ADMIN, json=body).json()
        assert issued["expires_in"] == 24 * 3600 and client.get(path, headers=bearer(issued["access_token"])).status_code == 200
        endless = _reissue(repo, issued, {"expires_at": None}, exp=None)
        assert client.get(path, headers=bearer(endless)).status_code == 401


def test_expiry_in_the_token_and_in_the_database_must_agree(client, repo):
    issued = client.post("/v1/tokens", headers=ADMIN, json={"name": "하루", "role": "ingest", "host_id": "h1", "expires_hours": 24}).json()
    longer = _reissue(repo, issued, {"expires_at": issued["expires_at"] + 3600})
    assert client.get("/v1/ingest/identity", headers=bearer(longer)).status_code == 401


def test_token_cannot_be_rebuilt_from_the_database_and_the_signing_key(client, repo):
    token = enroll(client).json()["token"]
    claims = jwt.decode(token, KEY, algorithms=["HS256"], audience="swinventory-api", options={"verify_iat": False, "verify_nbf": False})
    with repo._engine.connect() as c:
        stored = str([dict(row) for row in c.execute(select(S.access_tokens)).mappings()] + [dict(row) for row in c.execute(select(S.audit_log)).mappings()])
    secret = [value for value in claims.values() if isinstance(value, str) and len(value) >= 22 and value not in stored]
    assert secret, "모든 클레임이 DB 에 있으면 서명 키를 얻은 사람이 같은 토큰을 다시 만들 수 있다"


def test_last_use_is_recorded_for_api_tokens_without_writing_every_time(client, repo, clock, monkeypatch):
    own, writes = enrolled(client), []
    original = repo.touch_token
    monkeypatch.setattr(repo, "touch_token", lambda *args: (writes.append(args), original(*args))[1])
    assert tokens(client, host_id="h1")[0]["last_used_at"] is None
    for _ in range(3):
        report(client, own, clock)
        clock.advance(minutes=1)
    assert len(writes) == 1 and tokens(client, host_id="h1")[0]["last_used_at"] == "2026-11-05T00:00:00.000000Z"
    clock.advance(minutes=30)
    report(client, own, clock)
    assert tokens(client, host_id="h1")[0]["last_used_at"] == "2026-11-05T00:33:00.000000Z"


def test_browser_sessions_do_not_write_a_last_use(client, repo, monkeypatch):
    create_user(client, "viewer", "read")
    monkeypatch.setattr(repo, "touch_token", lambda *args: pytest.fail("세션은 짧고 목록에도 없다"))
    assert client.get("/v1/hosts", headers=session(client, "viewer")).status_code == 200


def test_first_use_must_be_recorded_but_later_ones_may_be_missed(client, repo, clock, monkeypatch):
    """첫 사용을 놓치면 쓰고 있는 토큰을 등록 토큰으로 빼앗을 수 있다."""
    own, original = enrolled(client), repo.touch_token

    def unavailable(*args):
        raise RepositoryError("잠겨 있다")

    monkeypatch.setattr(repo, "touch_token", unavailable)
    assert report(client, own, clock).status_code == 503
    monkeypatch.setattr(repo, "touch_token", original)
    assert report(client, own, clock).status_code == 200
    monkeypatch.setattr(repo, "touch_token", unavailable)
    clock.advance(hours=1)
    assert report(client, own, clock).status_code == 200


def test_new_servers_are_listed_after_the_cursor(client, service, clock, monkeypatch):
    ask = lambda **params: client.get("/v1/enrollment/hosts", headers=READ, params=params)  # noqa: E731
    assert ask().json() == {"cursor": 0, "total": 0, "hosts": []}
    service.ingest(make_snapshot(host_id="old", hostname="old"))
    cursor = ask().json()["cursor"]
    assert cursor > 0 and ask(after=cursor).json() == {"cursor": cursor, "total": 0, "hosts": []}
    for host_id, hostname in (("old", "old"), ("new", "web09"), ("new", "web09")):
        clock.advance(hours=1)
        service.ingest(make_snapshot(host_id=host_id, hostname=hostname, at=clock()))
    assert ask(after=cursor).json() == {"cursor": cursor, "hosts": [{"host_id": "new", "hostname": "web09", "os_name": "Ubuntu 22.04"}], "total": 1}
    clock.advance(hours=1)
    service.ingest(make_snapshot(host_id="newer", hostname="web10", at=clock()))
    assert [host["host_id"] for host in ask(after=cursor).json()["hosts"]] == ["newer", "new"]
    monkeypatch.setattr(enrollment, "_NEWCOMERS", 1)
    assert ask(after=cursor).json()["total"] == 2 and [host["host_id"] for host in ask(after=cursor).json()["hosts"]] == ["newer"]
    assert ask(after=-1).status_code == 422 and ask(after=2**31).status_code == 422


def test_a_removed_server_shows_up_again_when_it_is_registered(client, service, clock):
    service.ingest(make_snapshot(host_id="h1"))
    cursor = client.get("/v1/enrollment/hosts", headers=READ).json()["cursor"]
    assert client.delete("/v1/hosts/h1", headers=ADMIN).status_code == 200
    clock.advance(hours=1)
    service.ingest(make_snapshot(host_id="h1", at=clock()))
    assert client.get("/v1/enrollment/hosts", headers=READ, params={"after": cursor}).json()["total"] == 1


def test_enrollment_page_offers_the_enrollment_token(client):
    shown = client.get("/v1/enrollment", headers=ADMIN, params={"base_url": "https://inv.example.com", "include_token": True}).json()
    assert shown["ingest_token"] == STATIC["ingest"]


@pytest.fixture
def shared(tmp_path, request):
    if TEST_DB_URL:
        return request.getfixturevalue("repo")
    return SqlInventoryRepository.from_url(f"sqlite:///{tmp_path / 'tokens.db'}")


def test_simultaneous_enrollments_leave_exactly_one_valid_token(shared, clock):
    client, gate = _client(shared, clock), threading.Barrier(6)

    def attempt(_):
        gate.wait()
        return enroll(client).status_code

    with ThreadPoolExecutor(6) as pool:
        assert set(pool.map(attempt, range(6))) == {201}
    assert [row["status"] for row in tokens(client, host_id="h1")].count("유효") == 1
