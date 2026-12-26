"""로그인 제한: 실패만 세고 (사용자, 접속 주소) 단위로 막는다. 비밀번호 계산은 다른 요청과 계정 잠금을 붙잡지 않는다."""
from __future__ import annotations

import hashlib
from contextlib import contextmanager

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, event, select, update

from swinventory.server.accounts import passwords
from swinventory.server.accounts.keys import SigningKeys
from swinventory.server.accounts.limits import LoginLimits
from swinventory.server.api import accounts as accounts_api
from swinventory.server.app import ApiSettings, create_app
from swinventory.server.repo import schema as S
from tests.server.access import PASSWORD, STATIC, bearer, change_password, create_user, session
from tests.server.kdf import slow_kdf
from tests.server.live import live_server

ADMIN = bearer(STATIC["admin"])
HOME, OFFICE = "198.51.100.7", "192.0.2.10"
NEW_PASSWORD = "another-long-password"


def _app(repo, clock, signing_key="k" * 40):
    settings = ApiSettings(ingest_tokens=(STATIC["ingest"],), read_tokens=(STATIC["read"],), admin_tokens=(STATIC["admin"],))
    return create_app(repo, settings, clock=clock, env={"SWINV_JWT_SECRET": signing_key})


@pytest.fixture
def app(repo, clock):
    app = _app(repo, clock)
    create_user(TestClient(app), "alice", "read")
    return app


@pytest.fixture
def pauses(monkeypatch):
    """로그인 전에 기다리라고 한 시간. 실제로 기다리지는 않는다."""
    waited = []

    async def sleep(seconds):
        if seconds:
            waited.append(seconds)

    monkeypatch.setattr(accounts_api, "sleep", sleep)
    return waited


def at(app, address) -> TestClient:
    return TestClient(app, client=(address, 40000))


def login(client, username="alice", password=PASSWORD):
    return client.post("/v1/auth/login", json={"username": username, "password": password})


def fail(client, times, username="alice"):
    for _ in range(times):
        assert login(client, username, "wrong-password").status_code == 401


# --- 막는 단위 ------------------------------------------------------------

def test_failures_elsewhere_do_not_lock_the_owner_out(app, pauses):
    fail(at(app, HOME), 5)
    assert login(at(app, HOME)).status_code == 429, "맞는 비밀번호여도 그 주소에서는 더 시험할 수 없다"
    assert login(at(app, OFFICE)).status_code == 200


def test_attack_from_many_addresses_only_slows_the_account_down(app, pauses):
    for n in range(12):
        fail(at(app, f"203.0.113.{n}"), 1)
    assert pauses == [1, 2, 4, 8, 8, 8, 8], "다섯 번까지는 기다리지 않고, 그 뒤로 늘어나되 끝이 있다"
    assert login(at(app, OFFICE)).status_code == 200


def test_the_owner_gets_in_no_matter_how_often_others_fail(app, repo, pauses):
    """IPv6 회선 하나로도 주소를 바꿔 가며 한 ID 로 천 번 넘게 틀릴 수 있다."""
    for n in range(6):
        fail(at(app, f"203.0.113.{n}"), 1)
    with repo._conn(write=True) as c:  # 주소마다 센 것은 모두 1이고 ID 전체만 6이다
        c.execute(update(S.login_attempts).where(S.login_attempts.c.count == 6).values(count=5_000))
    pauses.clear()
    assert login(at(app, OFFICE)).status_code == 200 and pauses == [8]


def test_account_failures_are_forgotten_after_the_window(app, clock, pauses):
    for n in range(7):
        fail(at(app, f"203.0.113.{n}"), 1)
    clock.advance(minutes=15)
    pauses.clear()
    assert login(at(app, OFFICE)).status_code == 200 and pauses == []


def test_unknown_accounts_are_limited_exactly_like_known_ones(app, pauses):
    """응답이나 대기 시간으로 ID 가 있는지 알 수 없다."""
    def attack(username, block):
        pauses.clear()
        replies = [login(at(app, f"203.0.{block}.{n // 6}"), username, "wrong-password") for n in range(18)]
        return [(r.status_code, r.json(), r.headers.get("retry-after")) for r in replies], list(pauses)

    assert attack("alice", 1) == attack("nobody", 2)


def test_one_address_cannot_try_many_accounts(app, pauses):
    for n in range(30):
        fail(at(app, HOME), 1, f"user-{n}")
    assert login(at(app, HOME)).status_code == 429
    assert login(at(app, OFFICE)).status_code == 200


def test_successful_logins_are_not_counted(app, pauses):
    client = at(app, OFFICE)
    assert {login(client).status_code for _ in range(35)} == {200}
    fail(client, 4)
    assert login(client).status_code == 200
    fail(client, 4)
    assert login(client).status_code == 200, "성공하면 이 주소에서 이 ID 로 틀린 횟수는 잊는다"


def test_success_does_not_erase_attempts_on_other_accounts(app, pauses):
    """계정 하나를 가진 사람이 사이사이 로그인해 남의 비밀번호를 끝없이 시험할 수 없다."""
    client = at(app, HOME)
    for n in range(30):
        fail(client, 1, f"user-{n}")
        if n < 29:
            assert login(client).status_code == 200
    assert login(client).status_code == 429


@pytest.mark.parametrize("address, neighbour, stranger", [
    ("2001:db8:1:2::1", "2001:db8:1:2:ffff::9", "2001:db8:1:3::1"), ("::ffff:192.0.2.1", "192.0.2.1", "::ffff:192.0.2.2"),
])
def test_addresses_one_person_can_change_at_will_are_one_place(app, pauses, address, neighbour, stranger):
    """IPv6 가입자는 /64 안에서 주소를 마음대로 고른다. 주소마다 새로 세면 제한이 없는 것과 같다."""
    fail(at(app, address), 5)
    assert login(at(app, neighbour)).status_code == 429
    assert login(at(app, stranger)).status_code == 200


def test_refusal_tells_when_to_try_again(app, clock, pauses):
    client = at(app, HOME)
    fail(client, 5)
    clock.advance(minutes=10, seconds=30)
    refused = login(client)
    assert refused.status_code == 429 and refused.headers["retry-after"] == "270"
    assert "5분 뒤" in refused.json()["detail"] and pauses == [], "막힌 주소의 요청을 붙잡아 두지 않는다"
    clock.advance(seconds=270)
    assert login(client).status_code == 200


@pytest.mark.parametrize("by", ["admin", "owner"])
def test_a_new_password_opens_every_address(app, pauses, by):
    client = TestClient(app)
    alice = session(client, "alice")
    places = [HOME, OFFICE, "203.0.113.5"]
    for address in places:
        fail(at(app, address), 5)
        assert login(at(app, address)).status_code == 429
    fail(at(app, HOME), 5, "nobody")
    if by == "admin":
        (user,) = client.get("/v1/users", headers=ADMIN).json()
        assert client.patch(f"/v1/users/{user['id']}", headers=ADMIN, json={"password": NEW_PASSWORD}).status_code == 200
    else:
        change_password(client, alice, PASSWORD, NEW_PASSWORD)
    pauses.clear()
    assert [login(at(app, address), password=NEW_PASSWORD).status_code for address in places] == [200, 200, 200]
    assert pauses == [], "ID 전체의 대기도 함께 풀린다"
    assert login(at(app, HOME), "nobody", "wrong-password").status_code == 429, "다른 ID 의 횟수는 그대로다"


def test_other_account_changes_do_not_reopen_a_blocked_address(app, pauses):
    client = TestClient(app)
    fail(at(app, HOME), 5)
    (user,) = client.get("/v1/users", headers=ADMIN).json()
    assert client.patch(f"/v1/users/{user['id']}", headers=ADMIN, json={"role": "admin"}).status_code == 200
    assert login(at(app, HOME)).status_code == 429


def locked(app) -> dict[str, int | None]:
    return {user["username"]: user["locked_until"] for user in TestClient(app).get("/v1/users", headers=ADMIN).json()}


def test_admins_see_who_is_locked_and_until_when(app, clock, pauses):
    create_user(TestClient(app), "bob", "read")
    fail(at(app, HOME), 4)
    assert locked(app) == {"alice": None, "bob": None}
    fail(at(app, HOME), 1)
    opens = int(clock().timestamp()) + 900
    assert locked(app) == {"alice": opens, "bob": None}
    clock.advance(minutes=5)
    fail(at(app, OFFICE), 5)
    assert locked(app) == {"alice": opens + 300, "bob": None}, "막힌 곳이 모두 풀리는 시각"
    clock.advance(minutes=15)
    assert locked(app) == {"alice": None, "bob": None}


def test_a_user_who_is_only_slowed_down_is_not_shown_as_locked(app, pauses):
    for n in range(12):
        fail(at(app, f"203.0.113.{n}"), 1)
    assert locked(app) == {"alice": None} and login(at(app, OFFICE)).status_code == 200


def test_a_user_who_cannot_confirm_the_password_is_shown_as_locked(app, pauses):
    """첫 로그인의 비밀번호 변경에서 막힌 사람은 로그인은 되지만 아무것도 할 수 없다."""
    client = TestClient(app)
    alice = session(client, "alice")
    for n in range(5):
        assert locked(app) == {"alice": None}, n
        client.post("/v1/auth/password", headers=alice, json={"current_password": "wrong-password", "new_password": NEW_PASSWORD})
    assert locked(app)["alice"] is not None
    (user,) = client.get("/v1/users", headers=ADMIN).json()
    client.patch(f"/v1/users/{user['id']}", headers=ADMIN, json={"password": NEW_PASSWORD})
    assert locked(app) == {"alice": None}


@pytest.mark.parametrize("content_type", ["application/x-www-form-urlencoded", "multipart/form-data; boundary=x", "text/plain", "text/plain; application/json", None])
def test_forms_posted_by_other_sites_are_refused_and_not_counted(app, pauses, content_type):
    """브라우저는 다른 사이트의 양식도 이 형식들로는 물어보지 않고 보낸다. 방문만으로 직원의 주소가 막히면 안 된다."""
    client = at(app, OFFICE)
    body = b'{"username": "alice", "password": "wrong-password"}'
    headers = {"Content-Type": content_type} if content_type else {}
    for _ in range(31):
        refused = client.post("/v1/auth/login", content=body, headers=headers)
        assert refused.status_code == 415 and "application/json" in refused.json()["detail"]
    assert login(client).status_code == 200


def test_the_stored_counts_do_not_tell_who_failed_from_where(repo, clock, pauses):
    """DB 만 얻은 사람은 주소를 하나씩 넣어 보며 어디에서 실패했는지 되찾고, ID 칸에 잘못 넣은 비밀번호를 사전으로 맞힌다. 서버의 키 없이는 견줄 수 없게 한다."""
    def counted(key):
        with repo._engine.begin() as c:
            c.execute(delete(S.login_attempts))
        fail(at(_app(repo, clock, key), HOME), 1, "typed-a-password")
        with repo._engine.connect() as c:
            return {value for row in c.execute(select(S.login_attempts.c.key, S.login_attempts.c.subject)) for value in row if value}

    once, again, elsewhere = counted("k" * 40), counted("k" * 40), counted("another-key-" * 4)
    assert len(once) == 3 and once == again, "같은 키를 쓰는 서버끼리는 함께 센다"
    assert not once & elsewhere


def test_the_key_mixed_into_the_counts_does_not_sign_tokens():
    keys = SigningKeys({"SWINV_JWT_SECRET": "k" * 40}, box=None)
    mixed = {keys.derive(b"one use"), keys.derive(b"another use")}
    assert len(mixed) == 2 and not mixed & set(keys.accepted.values())


def test_expired_counts_do_not_pile_up(repo):
    repo.add_login_failure("old", "", 100, 0)
    repo.add_login_failure("new", "", 1_000, 100)
    repo.add_login_failure("new", "", 1_500, 600)
    assert repo.login_failures(["old", "new"], 0) == {"new": (1_000, 2)}


def test_recording_a_failure_does_not_read_every_count(repo, clock):
    """계정 잠금을 쥔 채 적는다. 전체를 훑으면 여러 주소에서 틀린 로그인이 쏟아질 때 토큰 발급과 승인까지 느려진다."""
    if repo._engine.dialect.name != "sqlite":
        pytest.skip("행이 없어도 색인을 쓰는지는 SQLite 의 실행 계획으로만 알 수 있다")
    ran = []
    event.listen(repo._engine, "before_cursor_execute", lambda conn, cursor, statement, parameters, *_: ran.append((statement, parameters)))
    limits = LoginLimits(repo, clock, SigningKeys({"SWINV_JWT_SECRET": "k" * 40}, box=None))
    limits.failed("alice", HOME)
    limits.forgive("alice")
    with repo._engine.connect() as c:
        plans = [str(c.exec_driver_sql(f"EXPLAIN QUERY PLAN {statement}", parameters).all())
                 for statement, parameters in list(ran) if "login_attempts" in statement and not statement.startswith("INSERT")]
    assert len(plans) >= 6 and not [plan for plan in plans if "SCAN" in plan]


def test_a_stolen_session_cannot_guess_the_password(app, clock, pauses):
    """현재 비밀번호를 확인하는 창구도 막는다. 로그인 횟수와는 따로 세어 본인의 다른 로그인을 막지 않는다."""
    client = at(app, HOME)
    alice = session(client, "alice")

    def change(current):
        return client.post("/v1/auth/password", headers=alice, json={"current_password": current, "new_password": NEW_PASSWORD})

    assert [change("wrong-password").status_code for _ in range(5)] == [400] * 5
    refused = change(PASSWORD)
    assert refused.status_code == 429 and refused.headers["retry-after"] == "900"
    assert login(client).status_code == 200 and pauses == []
    clock.advance(minutes=15)
    assert change(PASSWORD).status_code == 200


def test_login_accepts_json_with_parameters(app):
    body = b'{"username": "alice", "password": "%s"}' % PASSWORD.encode()
    assert at(app, OFFICE).post("/v1/auth/login", content=body, headers={"Content-Type": "Application/JSON; charset=utf-8"}).status_code == 200


# --- 비밀번호 계산 ---------------------------------------------------------

@pytest.fixture
def busy_app(file_repo, clock):
    app = _app(file_repo, clock)
    create_user(TestClient(app), "alice", "admin")
    return app


@contextmanager
def real_client(app):
    with live_server(app) as port, httpx.Client(base_url=f"http://127.0.0.1:{port}", timeout=20, limits=httpx.Limits(max_connections=80)) as client:
        yield client


def test_a_burst_of_logins_leaves_the_server_responsive(busy_app, monkeypatch):
    """기본 스레드(40개)보다 많은 로그인이 계산을 기다리는 동안에도 다른 요청은 바로 답한다."""
    with real_client(busy_app) as client, slow_kdf(monkeypatch) as (kdf, send):
        logins = [send(login, client) for _ in range(50)]
        kdf.wait_until_started()
        assert client.get("/healthz", timeout=10).status_code == 200
        assert client.get("/v1/hosts", headers=bearer(STATIC["read"]), timeout=10).status_code == 200
        kdf.release()
        assert {job.result(30).status_code for job in logins} == {200}


def test_waiting_too_long_for_a_turn_is_told_to_come_back(busy_app, monkeypatch):
    monkeypatch.setattr(passwords, "QUEUE_SECONDS", 0.3)
    with real_client(busy_app) as client, slow_kdf(monkeypatch) as (kdf, send):
        running = [send(login, client) for _ in range(passwords.WORKERS)]
        for _ in running:
            kdf.wait_until_started()
        refused = login(client)
        assert refused.status_code == 503 and int(refused.headers["retry-after"]) > 0
        assert refused.json()["code"] == "busy" and "잠시 뒤" in refused.json()["detail"] and kdf.running == passwords.WORKERS <= 4
        kdf.release()
        assert {job.result(20).status_code for job in running} == {200}, "시작한 계산은 기다린 시간과 관계없이 끝까지 간다"


@pytest.mark.parametrize("change", [{"active": False}, {"role": "request"}])
def test_an_account_can_be_blocked_while_logins_take_every_turn(busy_app, monkeypatch, change):
    """비밀번호를 계산하지 않는 변경까지 차례를 기다리면, 로그인이 몰리는 동안 관리자가 계정을 막지 못한다."""
    monkeypatch.setattr(passwords, "QUEUE_SECONDS", 0.3)
    bob = create_user(TestClient(busy_app), "bob", "read")
    with real_client(busy_app) as client, slow_kdf(monkeypatch) as (kdf, send):
        for _ in range(passwords.WORKERS):
            send(login, client, "bob")
        for _ in range(passwords.WORKERS):
            kdf.wait_until_started()
        assert client.patch(f"/v1/users/{bob['id']}", headers=ADMIN, json=change).status_code == 200


@pytest.mark.parametrize("action, status", [("login", 200), ("unknown login", 401), ("change password", 200), ("create user", 201), ("reset password", 200)])
def test_calculation_does_not_hold_the_account_lock(busy_app, monkeypatch, action, status):
    """잠금을 쥔 채 계산하면 로그인 하나가 도는 동안 토큰 발급·회수·승인이 모두 기다린다."""
    client = TestClient(busy_app)
    alice = session(client, "alice")
    (user,) = client.get("/v1/users", headers=ADMIN).json()
    call = {
        "login": lambda: login(client),
        "unknown login": lambda: login(client, "nobody"),
        "change password": lambda: client.post("/v1/auth/password", headers=alice, json={"current_password": PASSWORD, "new_password": NEW_PASSWORD}),
        "create user": lambda: client.post("/v1/users", headers=ADMIN, json={"username": "bob", "password": PASSWORD, "role": "read"}),
        "reset password": lambda: client.patch(f"/v1/users/{user['id']}", headers=ADMIN, json={"password": NEW_PASSWORD}),
    }[action]
    with slow_kdf(monkeypatch) as (kdf, send):
        slow = send(call)
        kdf.wait_until_started()
        issued = send(client.post, "/v1/tokens", headers=ADMIN, json={"name": "agent", "role": "ingest"})
        assert issued.result(10).status_code == 201 and not slow.done()
        kdf.release()
        assert slow.result(20).status_code == status


@pytest.mark.parametrize("change", [{"active": False}, {"password": NEW_PASSWORD}])
def test_account_changed_during_the_calculation_cannot_log_in(busy_app, file_repo, monkeypatch, change):
    client = TestClient(busy_app)
    create_user(client, "bob", "read")
    bob = file_repo.get_user("bob", by_name=True)
    with slow_kdf(monkeypatch, only=PASSWORD) as (kdf, send):
        attempt = send(login, client, "bob")
        kdf.wait_until_started()
        assert send(client.patch, f"/v1/users/{bob['id']}", headers=ADMIN, json=change).result(10).status_code == 200
        kdf.release()
        assert attempt.result(20).status_code == 401


def test_session_carries_the_role_held_when_it_is_issued(busy_app, file_repo, monkeypatch):
    client = TestClient(busy_app)
    create_user(client, "bob", "admin")
    bob = file_repo.get_user("bob", by_name=True)
    with slow_kdf(monkeypatch) as (kdf, send):
        attempt = send(login, client, "bob")
        kdf.wait_until_started()
        assert send(client.patch, f"/v1/users/{bob['id']}", headers=ADMIN, json={"role": "read"}).result(10).status_code == 200
        kdf.release()
        reply = attempt.result(20)
    assert reply.status_code == 200 and reply.json()["role"] == "read"
    assert client.get("/v1/users", headers=bearer(reply.json()["access_token"])).status_code == 403


def test_guesses_waiting_when_the_limit_is_reached_are_not_calculated(busy_app, monkeypatch):
    with real_client(busy_app) as client, slow_kdf(monkeypatch) as (kdf, send):
        guesses = [send(login, client, "alice", "wrong-password") for _ in range(20)]
        kdf.wait_until_started()
        kdf.release()
        statuses = [job.result(60).status_code for job in guesses]
        assert (statuses.count(401), statuses.count(429)) == (5, 15)
        assert kdf.running < 5 + passwords.WORKERS


def test_guesses_calculated_together_get_no_more_answers_than_the_limit(busy_app, monkeypatch):
    """한도 직전에 함께 시작한 시도는 모두 한도를 보지 못한 채 계산을 마친다. 그래도 답은 한 번만 더 준다."""
    client = at(busy_app, HOME)
    fail(client, 4)
    with slow_kdf(monkeypatch) as (kdf, send):
        guesses = [send(login, client, "alice", "wrong-password") for _ in range(4)]
        for _ in guesses:
            kdf.wait_until_started()
        kdf.release()
        assert sorted(job.result(20).status_code for job in guesses) == [401, 429, 429, 429]
    assert login(client).status_code == 429


def _change_password(client, headers, current=PASSWORD):
    return client.post("/v1/auth/password", headers=headers, json={"current_password": current, "new_password": NEW_PASSWORD})


@pytest.mark.parametrize("change", [{"role": "read"}, {"active": False}, {"password": "river lamp under table"}])
def test_a_login_that_ends_during_the_calculation_changes_no_password(busy_app, monkeypatch, change):
    client = TestClient(busy_app)
    bob = create_user(client, "bob", "admin")
    headers = session(client, "bob")
    with slow_kdf(monkeypatch, only=PASSWORD) as (kdf, send):
        attempt = send(_change_password, client, headers)
        kdf.wait_until_started()
        assert send(client.patch, f"/v1/users/{bob['id']}", headers=ADMIN, json=change).result(10).status_code == 200
        kdf.release()
        assert attempt.result(20).status_code == 401
    assert login(client, "bob", NEW_PASSWORD).status_code == 401


def test_confirmations_calculated_together_get_no_more_answers_than_the_limit(busy_app, monkeypatch):
    client = TestClient(busy_app)
    headers = session(client, "alice")
    assert {_change_password(client, headers, "wrong-password").status_code for _ in range(4)} == {400}
    with slow_kdf(monkeypatch, only="wrong-password") as (kdf, send):
        guesses = [send(_change_password, client, headers, "wrong-password") for _ in range(4)]
        for _ in range(min(4, passwords.WORKERS)):
            kdf.wait_until_started()
        kdf.release()
        assert sorted(job.result(20).status_code for job in guesses) == [400, 429, 429, 429]


@pytest.mark.parametrize("username", ["alice", "nobody", "disabled", "not a valid id", "관리자 토큰", "nul\x00id"])
def test_every_refused_login_costs_the_same_calculation(app, monkeypatch, username):
    """계산을 건너뛰면 응답 시간으로 ID 가 있는지 알 수 있다."""
    client = TestClient(app)
    user = create_user(client, "disabled", "read")
    assert client.patch(f"/v1/users/{user['id']}", headers=ADMIN, json={"active": False}).status_code == 200
    real, rounds = hashlib.pbkdf2_hmac, []

    def counted(name, password, salt, iterations):
        rounds.append(iterations)
        return real(name, password, salt, iterations)

    monkeypatch.setattr(hashlib, "pbkdf2_hmac", counted)
    assert login(client, username, "wrong-password").status_code == 401
    assert rounds == [1_000]
