"""비밀번호: 관리자가 정해 준 것은 첫 로그인 때 바꾸게 하고, 쉽게 맞힐 수 있는 것과 직전에 쓰던 것은 받지 않는다."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from swinventory.server.accounts import service
from swinventory.server.app import ApiSettings, create_app
from swinventory.server.main import create_app_from_env
from swinventory.server.repo.sql import SqlInventoryRepository
from tests.server.access import PASSWORD, STATIC, TEMPORARY, api_routes, bearer, change_password, create_user, session
from tests.server.test_permissions import INGEST, PUBLIC, _call

ADMIN = bearer(STATIC["admin"])
OPEN_BEFORE_CHANGE = {("GET", "/v1/auth/me"), ("GET", "/v1/whoami"), ("POST", "/v1/auth/password"), ("POST", "/v1/auth/logout")}
CHANGE_FIRST = "password_change_required"


@pytest.fixture
def make_client(repo, clock):
    def make(**env):
        settings = ApiSettings(ingest_tokens=(STATIC["ingest"],), read_tokens=(STATIC["read"],), admin_tokens=(STATIC["admin"],))
        return TestClient(create_app(repo, settings, clock=clock, env={"SWINV_JWT_SECRET": "k" * 40, **env}))

    return make


@pytest.fixture
def client(make_client):
    return make_client()


def create(client, username="alice", role="read", password=TEMPORARY):
    return client.post("/v1/users", headers=ADMIN, json={"username": username, "password": password, "role": role})


def login(client, username="alice", password=TEMPORARY):
    return client.post("/v1/auth/login", json={"username": username, "password": password})


def change(client, headers, new, current=PASSWORD):
    return client.post("/v1/auth/password", headers=headers, json={"current_password": current, "new_password": new})


def assert_only_the_password_can_be_changed(client, headers):
    routes = set(api_routes(client.app)) - PUBLIC - INGEST - OPEN_BEFORE_CHANGE
    assert len(routes) > 60
    for method, template in sorted(routes):
        refused = _call(client, method, template, headers)
        assert (refused.status_code, refused.json().get("code")) == (403, CHANGE_FIRST), (method, template)
        assert "비밀번호" in refused.json()["detail"]
    with TestClient(client.app) as running:
        assert running.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).json()["code"] == CHANGE_FIRST
    me = client.get("/v1/auth/me", headers=headers)
    assert me.status_code == 200 and me.json()["pending"] == CHANGE_FIRST
    assert client.get("/v1/whoami", headers=headers).json() == {"role": "admin"}


# --- 첫 로그인 --------------------------------------------------------------

def test_a_password_set_by_an_admin_only_opens_the_password_change(client):
    assert create(client, role="admin").json()["must_change_password"] is True
    first = login(client).json()
    assert first["pending"] == CHANGE_FIRST
    headers = bearer(first["access_token"])
    assert_only_the_password_can_be_changed(client, headers)

    renewed = change(client, headers, PASSWORD, TEMPORARY)
    assert renewed.status_code == 200 and renewed.json()["pending"] is None and renewed.json()["role"] == "admin"
    current = bearer(renewed.json()["access_token"])
    assert client.get("/v1/users", headers=current).json()[0]["must_change_password"] is False, "다시 로그인하지 않고 이어서 쓴다"
    assert client.get("/v1/auth/me", headers=headers).status_code == 401, "바꾸기 전의 세션은 끝난다"
    assert login(client).status_code == 401
    again = login(client, password=PASSWORD).json()
    assert again["pending"] is None and client.get("/v1/users", headers=bearer(again["access_token"])).status_code == 200


def test_a_reset_password_must_be_changed_too(client):
    create_user(client, "boss", "admin")
    user = create_user(client, "alice", "admin")
    assert client.patch(f"/v1/users/{user['id']}", headers=session(client, "boss"), json={"password": TEMPORARY}).json()["must_change_password"] is True
    assert_only_the_password_can_be_changed(client, session(client, "alice", TEMPORARY))


def test_logout_works_before_the_change(client):
    create(client)
    headers = session(client, "alice", TEMPORARY)
    assert client.post("/v1/auth/logout", headers=headers).status_code == 200
    assert client.get("/v1/auth/me", headers=headers).status_code == 401


@pytest.mark.parametrize("changes", [{"role": "admin"}, {"active": True}])
def test_other_account_changes_do_not_ask_for_a_new_password(client, changes):
    user = create_user(client, "alice", "read")
    assert client.patch(f"/v1/users/{user['id']}", headers=ADMIN, json=changes).json()["must_change_password"] is False
    assert login(client, password=PASSWORD).json()["pending"] is None


def test_accounts_from_before_this_rule_keep_working(client, repo):
    create(client, "old")
    stored = repo.get_user("old", by_name=True)
    repo.create_user({**{k: stored[k] for k in ("password_hash", "role", "active", "generation", "created_at")}, "id": "alice-id", "username": "alice"})
    assert login(client).json()["pending"] is None


def test_first_admin_from_the_environment_changes_the_password_too(make_client):
    client = make_client(SWINV_ADMIN_USERNAME="root", SWINV_ADMIN_PASSWORD=TEMPORARY)
    assert_only_the_password_can_be_changed(client, session(client, "root", TEMPORARY))
    assert client.get("/v1/users", headers=ADMIN).status_code == 200, "환경변수 토큰을 쓰는 자동화는 그대로다"


def test_tokens_issued_for_a_new_account_work_at_once(client):
    """토큰은 비밀번호와 별개의 자격증명이다. 계정을 만들어 연동 토큰만 쓰는 배포가 멈추면 안 된다."""
    user = create(client).json()
    token = client.post("/v1/tokens", headers=ADMIN, json={"name": "연동", "role": "read", "user_id": user["id"]}).json()["access_token"]
    assert client.get("/v1/hosts", headers=bearer(token)).status_code == 200


# --- 받지 않는 비밀번호 --------------------------------------------------------

GUESSABLE = {
    "쉽게 맞힐": [
        # 흔한 말과 그 변형
        "password1234", "Password123!", "P@ssw0rd!!!!", "P@$$w0rd1234", "Passw0rd!Passw0rd!", "admin1234567", "administrator", "4dm1n1str4t0r!!",
        "Welcome_2019!", "Summer2026!!", "letmein12345", "test-password-1234", "korea1234567", "qlalfqjsgh1234", "비밀번호123456789",
        # 이어지는 숫자·글자·자판
        "123456789012", "098765432109", "abcdefghijkl", "qwertyuiopas", "lkjhgfdsapoi", "1q2w3e4r5t6y", "1qaz2wsx3edc", "qwer1234!@#$", "qwer1234asdf",
        "q1w2e3r4t5y6", "a1b2c3d4e5f6", "147258369147", "159753159753", "112233445566", "010-1234-5678", "가나다라마바사아자차카타",
        # 되풀이
        "aaaaaaaaaaaa", "abababababab", "ab!ab!ab!ab!", "7k7k7k7k7k7k7k", "1111222233331", "000000000001",
    ],
    "사용자 ID": ["alice-likes-tea", "my name is Alice", "a.l.i.c.e-likes-tea"],
    "제품 이름": ["swinventory-is-ours", "our-SWINV-server-room"],
    "12~128자": ["short-one", "river lamp " * 12, "tab\tinside-the-password"],
}
CASES = [(reason, password) for reason, passwords in GUESSABLE.items() for password in passwords]


@pytest.mark.parametrize("reason, password", CASES)
def test_guessable_passwords_are_refused_wherever_one_is_chosen(client, reason, password):
    user = create_user(client, "alice", "read")
    create(client, "other")
    refused = [
        change(client, session(client, "alice"), password),
        client.patch(f"/v1/users/{user['id']}", headers=ADMIN, json={"password": password}),
    ]
    if reason != "사용자 ID":
        refused.append(create(client, "carol", password=password))
    for reply in refused:
        assert reply.status_code == 422 and reason in reply.json()["detail"], reply.text
        assert password not in reply.text
    assert login(client, password=PASSWORD).status_code == 200


@pytest.mark.parametrize("password", ["correct horse battery staple", "강가에 앉은 파란 의자", "river-password-lamp", "7301-8846-2205", "tr0ub4dor&3-xy", "abc-river-table-9", "zkeurnbqpdxm"])
def test_ordinary_long_passwords_need_no_special_characters(client, password):
    user = create_user(client, "alice", "read")
    assert client.patch(f"/v1/users/{user['id']}", headers=ADMIN, json={"password": password}).status_code == 200


def test_two_letters_of_an_id_may_appear_in_the_password(client):
    """두 글자까지 막으면 r.i 같은 ID 를 쓰는 사람은 river 가 든 비밀번호도 정할 수 없다."""
    user = create_user(client, "r.i", "read")
    assert client.patch(f"/v1/users/{user['id']}", headers=ADMIN, json={"password": "purple lamp under river"}).status_code == 200


@pytest.mark.parametrize("password, status", [("7k2m97k2m97k", 200), ("7k2m7k2m7k2m", 422)])
def test_at_least_five_different_unpredictable_characters_must_remain(client, password, status):
    user = create_user(client, "alice", "read")
    assert client.patch(f"/v1/users/{user['id']}", headers=ADMIN, json={"password": password}).status_code == status


# --- 다시 쓰는 비밀번호 --------------------------------------------------------

SECOND, THIRD = "purple lamp under river", "green chair above cloud"


def test_the_previous_password_cannot_come_back(client):
    create_user(client, "alice", "read")
    headers = change_password(client, session(client, "alice"), PASSWORD, SECOND)
    assert "지금" in change(client, headers, SECOND, SECOND).json()["detail"]
    refused = change(client, headers, PASSWORD, SECOND)
    assert refused.status_code == 422 and "바로 전" in refused.json()["detail"]
    headers = change_password(client, headers, SECOND, THIRD)
    assert change(client, headers, PASSWORD, THIRD).status_code == 200, "기억하는 것은 바로 전의 하나뿐이다"


def test_a_reset_does_not_open_the_way_back_to_the_old_password(client):
    """유출돼서 초기화한 비밀번호로 되돌아가면 초기화한 뜻이 없다. 거듭 초기화해도 본인이 쓰던 것을 기억한다."""
    user = create_user(client, "alice", "read")
    for temporary in (TEMPORARY, SECOND):
        client.patch(f"/v1/users/{user['id']}", headers=ADMIN, json={"password": temporary})
    headers = session(client, "alice", SECOND)
    assert "지금" in change(client, headers, SECOND, SECOND).json()["detail"], "받은 비밀번호를 그대로 쓸 수 없다"
    assert "바로 전" in change(client, headers, PASSWORD, SECOND).json()["detail"]
    headers = change_password(client, headers, SECOND, THIRD)
    assert "바로 전" in change(client, headers, PASSWORD, THIRD).json()["detail"], "받은 비밀번호는 본인이 쓰던 것이 아니다"


def test_reuse_is_told_only_to_the_owner(client):
    """현재 비밀번호를 모르는 사람이나 관리자에게 알리면 남의 비밀번호를 맞혀 보는 창구가 된다."""
    user = create_user(client, "alice", "read")
    assert client.patch(f"/v1/users/{user['id']}", headers=ADMIN, json={"password": PASSWORD}).status_code == 200
    headers = session(client, "alice")
    assert change(client, headers, PASSWORD, "wrong-password").status_code == 400


def test_refused_new_passwords_do_not_use_up_the_attempts(client):
    create_user(client, "alice", "read")
    headers = change_password(client, session(client, "alice"), PASSWORD, SECOND)
    assert {change(client, headers, new, SECOND).status_code for new in (PASSWORD, SECOND, "password1234") for _ in range(3)} == {422}
    assert change(client, headers, THIRD, SECOND).status_code == 200


# --- 최초 관리자 --------------------------------------------------------------

def first_admin(tmp_path, password=TEMPORARY):
    return {"SWINV_DB_URL": f"sqlite:///{tmp_path}/first.db", "SWINV_JWT_SECRET": "k" * 40, "SWINV_ADMIN_USERNAME": "root", "SWINV_ADMIN_PASSWORD": password}


def test_a_guessable_first_password_stops_the_start_with_a_clear_reason(tmp_path, capsys):
    from swinventory.server.cli import main

    env = first_admin(tmp_path, "password1234")
    assert main(["serve"], env=env, run=lambda app, **options: pytest.fail("기동하면 안 된다")) == 2
    error = capsys.readouterr().err
    assert "SWINV_ADMIN_PASSWORD" in error and "쉽게 맞힐" in error and "password1234" not in error
    assert SqlInventoryRepository.from_url(env["SWINV_DB_URL"]).list_users() == []


def test_a_leftover_first_password_does_not_stop_later_starts(tmp_path):
    """계정을 만든 뒤에는 쓰지 않는 값이다. 규칙이 엄격해졌다고 잘 돌던 서버가 뜨지 않으면 안 된다."""
    create_app_from_env(first_admin(tmp_path))
    again = TestClient(create_app_from_env(first_admin(tmp_path, "password1234")))
    assert login(again, "root").status_code == 200


def test_servers_starting_together_create_one_first_admin(tmp_path, monkeypatch):
    """비밀번호를 계산하는 사이 다른 프로세스가 관리자를 먼저 만들었어도 둘 다 떠야 한다."""
    compute, others = service.password_hash, []

    def while_another_starts(password):
        if not others:
            others.append("starting")
            others[0] = create_app_from_env(first_admin(tmp_path))
        return compute(password)

    monkeypatch.setattr(service, "password_hash", while_another_starts)
    app = create_app_from_env(first_admin(tmp_path))
    assert [login(TestClient(each), "root").status_code for each in (app, *others)] == [200, 200]
