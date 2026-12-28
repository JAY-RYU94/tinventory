"""로그인 목록: 어디서 언제 로그인했는지 보고, 본인이나 관리자가 끝낸다."""
from __future__ import annotations

from contextlib import contextmanager

import pytest
from fastapi.testclient import TestClient

from swinventory.server.app import ApiSettings, create_app
from swinventory.server.repo.base import RepositoryBusyError
from tests.server.access import PASSWORD, STATIC, bearer, change_password, create_user, session

ADMIN = bearer(STATIC["admin"])
CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
SAFARI = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1"
OFFICE, PHONE = "192.0.2.10", "2001:db8::7"


@pytest.fixture
def app(repo, clock):
    settings = ApiSettings(ingest_tokens=(STATIC["ingest"],), read_tokens=(STATIC["read"],), admin_tokens=(STATIC["admin"],))
    return create_app(repo, settings, clock=clock, env={"SWINV_JWT_SECRET": "k" * 40})


@pytest.fixture
def client(app):
    return TestClient(app, client=(OFFICE, 40000), headers={"User-Agent": CHROME})


@pytest.fixture
def phone(app):
    return TestClient(app, client=(PHONE, 40000), headers={"User-Agent": SAFARI})


@pytest.fixture
def alice(client):
    """첫 로그인까지 마친 사용자. 그때의 로그인은 끝냈다."""
    user = create_user(client, "alice", "read")
    client.delete(f"/v1/users/{user['id']}/sessions", headers=ADMIN)
    return user


def logins(client, headers):
    response = client.get("/v1/auth/sessions", headers=headers)
    assert response.status_code == 200, response.text
    return response.json()


def works(client, headers):
    return client.get("/v1/auth/me", headers=headers).status_code == 200


# --- 목록 --------------------------------------------------------------------

def test_each_login_shows_where_when_and_which_one_is_in_use(client, phone, clock, alice):
    office = session(client, "alice")
    signed_in_at = client.get("/v1/users", headers=ADMIN).json()[0]["created_at"]
    clock.advance(hours=2)
    mobile = session(phone, "alice")
    here, other = logins(phone, mobile)
    assert (here["browser"], here["address"], here["current"]) == ("Safari · iPhone", PHONE, True)
    assert (other["browser"], other["address"], other["current"]) == ("Chrome · Windows", OFFICE, False)
    assert other["created_at"] == other["last_used_at"] == signed_in_at < here["created_at"]
    assert other["expires_at"] == here["expires_at"] - 2 * 3600
    assert set(here) == {"id", "browser", "address", "created_at", "last_used_at", "expires_at", "current"}
    assert [row["current"] for row in logins(client, office)] == [False, True]


def test_a_changed_password_leaves_one_login_from_the_same_place(client, phone, alice):
    session(phone, "alice")
    renewed = change_password(client, session(client, "alice"), PASSWORD, "another-long-password")
    (only,) = logins(client, renewed)
    assert (only["address"], only["browser"], only["current"]) == (OFFICE, "Chrome · Windows", True)


def test_logins_that_no_longer_work_are_not_listed(client, clock, alice):
    old = session(client, "alice")
    clock.advance(hours=7)
    left = session(client, "alice")
    assert client.post("/v1/auth/logout", headers=left).status_code == 200
    current = session(client, "alice")
    assert len(logins(client, current)) == 2
    clock.advance(hours=2)
    assert not works(client, old)
    assert [row["current"] for row in logins(client, current)] == [True]
    issued = client.post("/v1/tokens", headers=ADMIN, json={"name": "연동", "role": "read", "user_id": alice["id"]})
    assert issued.status_code == 201 and len(logins(client, current)) == 1, "API 토큰은 로그인이 아니다"


def test_last_use_is_refreshed_without_writing_on_every_request(client, repo, clock, monkeypatch, alice):
    headers = session(client, "alice")
    writes, real = [], repo.touch_token
    monkeypatch.setattr(repo, "touch_token", lambda token_id, at, key_id: (writes.append(at), real(token_id, at, key_id)))
    for _ in range(12):
        clock.advance(minutes=1)
        assert works(client, headers)
    assert len(writes) == 2, "5분에 한 번만 적는다"
    assert logins(client, headers)[0]["last_used_at"] == writes[-1]


@pytest.mark.parametrize("before_upgrade", [False, True])
def test_a_request_does_not_fail_because_the_last_use_cannot_be_written(client, repo, clock, monkeypatch, alice, before_upgrade):
    headers = session(client, "alice")
    if before_upgrade:
        repo.touch_token(logins(client, headers)[0]["id"], None, None)

    def busy(*_):
        raise RepositoryBusyError("locked")

    monkeypatch.setattr(repo, "touch_token", busy)
    clock.advance(minutes=30)
    assert works(client, headers)


@pytest.mark.parametrize("user_agent, shown", [
    (CHROME, "Chrome · Windows"), (SAFARI, "Safari · iPhone"),
    (CHROME + " Edg/131.0.0.0", "Edge · Windows"),
    ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15", "Safari · macOS"),
    ("Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0", "Firefox · Linux"),
    ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Whale/4.29.282.14 Safari/537.36", "Whale · Windows"),
    ("Mozilla/5.0 (Linux; Android 14; SM-S921N) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/27.0 Chrome/125.0.0.0 Mobile Safari/537.36", "Samsung Internet · Android"),
    ("Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0.6778.73 Mobile/15E148 Safari/604.1", "Chrome · iPhone"),
    ("curl/8.5.0", "알 수 없는 프로그램"), ("", "알 수 없는 프로그램"), ("<img src=x onerror=alert(1)>" * 40, "알 수 없는 프로그램"),
])
def test_browser_is_named_only_from_known_words(app, alice, user_agent, shown):
    client = TestClient(app, headers={"User-Agent": user_agent})
    assert logins(client, session(client, "alice"))[0]["browser"] == shown


def test_an_overlong_address_does_not_stop_the_login(app, alice):
    """앞단 프록시가 접속 주소로 무엇을 적어 보내든 로그인은 된다. PostgreSQL 은 열보다 긴 값을 거절한다."""
    client = TestClient(app, client=("x" * 200, 40000))
    assert logins(client, session(client, "alice"))[0]["address"] == "x" * 64


# --- 끝내기 ------------------------------------------------------------------

def test_one_login_can_be_ended_from_another(client, phone, alice):
    office, mobile, third = session(client, "alice"), session(phone, "alice"), session(client, "alice")
    lost = next(row["id"] for row in logins(client, office) if row["address"] == PHONE)
    assert client.delete(f"/v1/auth/sessions/{lost}", headers=office).status_code == 200
    assert not works(phone, mobile) and works(client, office) and works(client, third)
    assert client.delete(f"/v1/auth/sessions/{lost}", headers=office).status_code == 404, "이미 끝난 로그인"


def test_every_other_login_can_be_ended_at_once(client, phone, alice):
    others, office = [session(phone, "alice"), session(client, "alice")], session(client, "alice")
    token = client.post("/v1/tokens", headers=ADMIN, json={"name": "연동", "role": "read", "user_id": alice["id"]}).json()["access_token"]
    assert client.delete("/v1/auth/sessions", headers=office).json() == {"ended": 2}
    assert not any(works(client, headers) for headers in others)
    assert works(client, office) and works(client, bearer(token)), "지금 쓰는 로그인과 API 토큰은 남는다"
    assert client.delete("/v1/auth/sessions", headers=office).json() == {"ended": 0}


def test_other_peoples_logins_and_tokens_look_absent(client, alice):
    create_user(client, "bob", "admin")
    bob, headers = session(client, "bob"), session(client, "alice")
    theirs = next(row["id"] for row in logins(client, bob) if row["current"])
    token = client.post("/v1/tokens", headers=ADMIN, json={"name": "연동", "role": "read", "user_id": alice["id"]}).json()
    for other in (theirs, token["id"], "nope"):
        assert client.delete(f"/v1/auth/sessions/{other}", headers=headers).status_code == 404
    assert works(client, bob) and works(client, bearer(token["access_token"]))


def test_admin_ends_every_login_of_a_user(client, phone, alice):
    create_user(client, "boss", "admin")
    boss, stolen = session(client, "boss"), [session(client, "alice"), session(phone, "alice")]
    token = client.post("/v1/tokens", headers=boss, json={"name": "연동", "role": "read", "user_id": alice["id"]}).json()["access_token"]
    assert client.delete(f"/v1/users/{alice['id']}/sessions", headers=boss).json() == {"ended": 2}
    assert not any(works(client, headers) for headers in stolen) and works(client, boss) and works(client, bearer(token))
    assert session(client, "alice"), "계정은 그대로라 다시 로그인할 수 있다"
    assert client.delete("/v1/users/nobody/sessions", headers=boss).status_code == 404


def test_a_login_that_has_just_been_ended_cannot_end_the_others(client, repo, monkeypatch, alice):
    """주인이 훔친 로그인을 끝내는 순간 그 로그인도 같은 일을 하려 할 수 있다."""
    stolen, owner = session(client, "alice"), session(client, "alice")
    stolen_id = next(row["id"] for row in logins(client, stolen) if row["current"])
    lock = repo.auth_lock

    @contextmanager
    def ended_while_waiting():
        with lock():
            repo.revoke_tokens("2026-11-05T00:00:00.000000Z", ids=[stolen_id])
            yield

    with monkeypatch.context() as patch:
        patch.setattr(repo, "auth_lock", ended_while_waiting)
        assert client.delete("/v1/auth/sessions", headers=stolen).status_code == 401
    assert works(client, owner)


def test_ending_a_login_is_recorded(client, phone, alice):
    office, _ = session(client, "alice"), session(phone, "alice")
    client.delete("/v1/auth/sessions", headers=office)
    client.delete("/v1/auth/sessions", headers=office)
    entries = client.get("/v1/audit", headers=ADMIN, params={"action": "user.sessions_end"}).json()["items"]
    (entry,) = [e for e in entries if e["actor_name"] == "alice"]
    assert (entry["target_id"], entry["detail"]["after"]) == (alice["id"], {"username": "alice", "ended": [f"Safari · iPhone, {PHONE}"]})


def test_only_a_person_has_a_list_of_logins(client, alice):
    token = client.post("/v1/tokens", headers=ADMIN, json={"name": "연동", "role": "read", "user_id": alice["id"]}).json()["access_token"]
    for headers in (bearer(token), bearer(STATIC["read"]), ADMIN):
        for method, path in (("GET", "/v1/auth/sessions"), ("DELETE", "/v1/auth/sessions"), ("DELETE", "/v1/auth/sessions/x")):
            refused = client.request(method, path, headers=headers)
            assert (refused.status_code, refused.json()["code"]) == (403, "personal_login_required")
