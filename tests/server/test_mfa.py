"""다중 인증: 인증 앱의 일회용 코드(RFC 6238)와 복구 코드, 관리자 초기화, 강제 설정."""
from __future__ import annotations

import base64
import json
import re
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient

from swinventory.server.api import accounts as accounts_api
from swinventory.server.app import ApiSettings, create_app
from swinventory.server.config import ConfigError, ServerConfig
from tests.server.access import PASSWORD, STATIC, TEMPORARY, Phone, api_routes, bearer, change_password, create_user, first_login, session
from tests.server.kdf import slow_kdf
from tests.server.test_permissions import INGEST, PUBLIC, _call

ADMIN = bearer(STATIC["admin"])
KEY, OTHER_KEY = (base64.urlsafe_b64encode(letter * 32).decode() for letter in (b"a", b"b"))
OFFICE, HOME = "192.0.2.10", "198.51.100.7"
SET_UP_FIRST = "mfa_setup_required"
OPEN_BEFORE_SETUP = {("GET", "/v1/auth/me"), ("GET", "/v1/whoami"), ("POST", "/v1/auth/logout"), ("POST", "/v1/auth/mfa/setup"), ("POST", "/v1/auth/mfa/enable")}


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch):
    async def sleep(seconds):
        return None

    monkeypatch.setattr(accounts_api, "sleep", sleep)


@pytest.fixture
def make_app(repo, clock):
    def make(require_mfa="off", key=KEY, repo=repo):
        settings = ApiSettings(ingest_tokens=(STATIC["ingest"],), read_tokens=(STATIC["read"],), admin_tokens=(STATIC["admin"],), require_mfa=require_mfa)
        return create_app(repo, settings, clock=clock, env={"SWINV_JWT_SECRET": "k" * 40, "SWINV_SECRET_KEY": key})

    return make


@pytest.fixture
def app(make_app):
    return make_app()


def at(app, address) -> TestClient:
    return TestClient(app, client=(address, 40000))


@pytest.fixture
def client(app):
    return at(app, OFFICE)


@pytest.fixture
def alice(client):
    return create_user(client, "alice", "read")


def login(client, code=None, username="alice", password=PASSWORD):
    return client.post("/v1/auth/login", json={"username": username, "password": password, "code": code})


def set_up(client, headers, password=PASSWORD):
    return client.post("/v1/auth/mfa/setup", headers=headers, json={"password": password})


def enable(client, headers, code):
    return client.post("/v1/auth/mfa/enable", headers=headers, json={"code": code})


def disable(client, headers, code, password=PASSWORD):
    return client.post("/v1/auth/mfa/disable", headers=headers, json={"password": password, "code": code})


def turn_on(client, headers, clock) -> tuple[Phone, list[str]]:
    """켜고 5분이 지난 상태. 켤 때 쓴 코드는 이미 지나갔다."""
    phone = Phone(set_up(client, headers).json()["secret"], clock)
    enabled = enable(client, headers, phone.code())
    assert enabled.status_code == 200, enabled.text
    clock.advance(minutes=5)
    return phone, enabled.json()["recovery_codes"]


def mfa_of(client, headers) -> dict:
    return client.get("/v1/auth/me", headers=headers).json()["mfa"]


def works(client, headers) -> bool:
    return client.get("/v1/auth/me", headers=headers).status_code == 200


def outcome(response) -> tuple[int, str | None]:
    return response.status_code, response.json().get("code")


# --- 코드 --------------------------------------------------------------------

@pytest.mark.parametrize("seconds, code", [
    (59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"), (1234567890, "89005924"), (2000000000, "69279037"), (20000000000, "65353130")])
def test_codes_match_the_vectors_of_rfc_6238(seconds, code):
    from swinventory.server.accounts.mfa import one_time_code

    assert one_time_code(b"12345678901234567890", seconds // 30, digits=8) == code
    assert one_time_code(b"12345678901234567890", seconds // 30) == code[-6:]


@pytest.mark.parametrize("steps, status", [(-2, 401), (-1, 200), (0, 200), (1, 200), (2, 401)])
def test_a_clock_may_be_off_by_one_step(client, clock, alice, steps, status):
    phone, _ = turn_on(client, session(client, "alice"), clock)
    assert login(client, phone.code(steps)).status_code == status


def test_a_code_opens_one_login_only(client, clock, alice):
    headers = session(client, "alice")
    phone = Phone(set_up(client, headers).json()["secret"], clock)
    assert enable(client, headers, phone.code()).status_code == 200
    assert outcome(login(client, phone.code())) == (401, "mfa_invalid"), "켤 때 쓴 코드"
    clock.advance(minutes=5)
    assert login(client, phone.code(1)).status_code == 200
    assert [outcome(login(client, phone.code(steps))) for steps in (1, 0, -1)] == [(401, "mfa_invalid")] * 3, "쓴 코드와 그보다 먼저 나온 코드"
    clock.advance(seconds=60)
    assert login(client, phone.code()).status_code == 200


def test_the_same_code_sent_twice_at_once_opens_one_login(make_app, file_repo, clock, monkeypatch):
    client = at(make_app(repo=file_repo), OFFICE)
    create_user(client, "alice", "read")
    phone, _ = turn_on(client, session(client, "alice"), clock)
    with slow_kdf(monkeypatch, only=PASSWORD) as (kdf, send):
        attempts = [send(login, client, phone.code()) for _ in range(2)]
        for _ in attempts:
            kdf.wait_until_started()
        kdf.release()
        assert sorted(attempt.result(20).status_code for attempt in attempts) == [200, 401]


@pytest.mark.parametrize("typed", ["{0} {1}", " {0}-{1}\t"])
def test_a_code_may_be_typed_the_way_the_app_shows_it(client, clock, alice, typed):
    phone, _ = turn_on(client, session(client, "alice"), clock)
    assert login(client, typed.format(phone.code()[:3], phone.code()[3:])).status_code == 200


# --- 켜기 --------------------------------------------------------------------

def test_turning_it_on_takes_the_password_and_a_code_from_the_app(client, clock, alice):
    here, elsewhere = session(client, "alice"), session(client, "alice")
    assert mfa_of(client, here) == {"enabled": False, "required": False, "recovery_codes_left": 0}
    refused = set_up(client, here, "wrong-password")
    assert refused.status_code == 400 and "secret" not in refused.json()

    started = set_up(client, here).json()
    uri = urlsplit(started["uri"])
    assert (uri.scheme, uri.netloc, uri.path) == ("otpauth", "totp", "/swinventory:alice")
    assert parse_qs(uri.query) == {"secret": [started["secret"]], "issuer": ["swinventory"]}
    assert len(base64.b32decode(started["secret"])) == 20
    phone = Phone(started["secret"], clock)
    wrong = enable(client, here, phone.wrong())
    assert wrong.status_code == 400 and "코드" in wrong.json()["detail"]
    assert login(client).status_code == 200 and mfa_of(client, here)["enabled"] is False, "켜기 전에는 로그인이 그대로다"
    assert client.get("/v1/users", headers=ADMIN).json()[0]["mfa_enabled"] is False

    codes = enable(client, here, phone.code()).json()["recovery_codes"]
    assert len(set(codes)) == 10 and all(re.fullmatch(r"([A-Z2-7]{4}-){3}[A-Z2-7]{4}", code) for code in codes)
    assert mfa_of(client, here) == {"enabled": True, "required": False, "recovery_codes_left": 10}
    assert works(client, here) and not works(client, elsewhere), "비밀번호만으로 연 다른 로그인은 끝낸다"
    assert client.get("/v1/users", headers=ADMIN).json()[0]["mfa_enabled"] is True


def test_starting_over_forgets_the_app_registered_before(client, clock, alice):
    headers = session(client, "alice")
    first, second = (Phone(set_up(client, headers).json()["secret"], clock) for _ in range(2))
    assert enable(client, headers, first.code()).status_code == 400
    assert enable(client, headers, second.code()).status_code == 200


def test_an_app_in_use_cannot_be_replaced_or_enabled_again(client, clock, alice):
    headers = session(client, "alice")
    assert enable(client, headers, "123456").status_code == 409, "등록부터 해야 한다"
    phone, codes = turn_on(client, headers, clock)
    refused = set_up(client, headers)
    assert refused.status_code == 409 and "secret" not in refused.json()
    again = enable(client, headers, phone.code())
    assert again.status_code == 409 and "recovery_codes" not in again.json()
    assert login(client, codes[0]).status_code == 200 and login(client, phone.code()).status_code == 200


def test_secrets_are_not_stored_or_listed_as_they_are(client, repo, clock, alice):
    headers = session(client, "alice")
    secret = set_up(client, headers).json()["secret"]
    codes = enable(client, headers, Phone(secret, clock).code()).json()["recovery_codes"]
    stored = repo.get_user("alice", by_name=True)
    shown = [client.get(path, headers=ADMIN).text for path in ("/v1/users", "/v1/audit", "/v1/tokens")] + [client.get("/v1/auth/me", headers=headers).text]
    kept = json.dumps(stored)
    assert stored["mfa_secret"].startswith("enc:v1:") and len(json.loads(stored["mfa_recovery_codes"])) == 10
    for value in (secret, *codes, *(code.replace("-", "") for code in codes)):
        assert value not in kept and not [text for text in shown if value in text]
    assert not [text for text in shown if stored["mfa_secret"] in text or "mfa_secret" in text]


# --- 로그인 ------------------------------------------------------------------

def test_the_code_is_asked_for_only_after_the_password_is_right(client, clock, alice):
    phone, _ = turn_on(client, session(client, "alice"), clock)
    nobody = login(client, username="nobody")
    for code in (None, "", phone.code(), phone.wrong()):
        guessed = login(client, code, password="wrong-password")
        assert (guessed.status_code, guessed.json()) == (401, nobody.json()), "비밀번호를 모르는 사람은 다중 인증을 쓰는지도 모른다"
    asked = login(at(client.app, HOME))
    assert outcome(asked) == (401, "mfa_required") and "인증 앱" in asked.json()["detail"]
    opened = login(at(client.app, HOME), phone.code())
    assert opened.status_code == 200 and opened.json()["pending"] is None


def test_being_asked_for_the_code_is_not_a_failure(client, clock, alice):
    phone, _ = turn_on(client, session(client, "alice"), clock)
    assert {outcome(login(client, code)) for code in (None, "", "  ") * 4} == {(401, "mfa_required")}
    assert login(client, phone.code()).status_code == 200


def test_people_without_it_may_send_a_code_anyway(client, alice):
    assert login(client, "123456").status_code == 200


def test_wrong_codes_close_the_address_like_wrong_passwords(client, clock, alice):
    phone, _ = turn_on(client, session(client, "alice"), clock)
    assert {outcome(login(client, phone.wrong())) for _ in range(5)} == {(401, "mfa_invalid")}
    assert login(client, phone.code()).status_code == 429
    assert login(at(client.app, HOME), phone.code()).status_code == 200


def test_someone_with_the_password_cannot_try_codes_from_many_addresses(client, clock, caplog, alice):
    phone, _ = turn_on(client, session(client, "alice"), clock)
    for n in range(10):
        assert outcome(login(at(client.app, f"203.0.113.{n}"), phone.wrong())) == (401, "mfa_invalid")
    warned = [record.getMessage() for record in caplog.records if "비밀번호는 맞고" in record.getMessage()]
    assert len(warned) == 1 and "alice" in warned[0], "비밀번호가 새어 나갔다는 신호는 한 번 남긴다"
    fresh = at(client.app, "203.0.113.200")
    assert login(fresh, phone.code()).status_code == 429 and login(fresh, phone.wrong()).status_code == 429
    assert login(fresh, phone.code(), password="wrong-password").status_code == 401, "막힌 사실도 비밀번호가 맞아야 알 수 있다"
    clock.advance(minutes=15)
    assert login(fresh, phone.code()).status_code == 200


def test_admins_see_who_ran_out_of_codes(client, clock, alice):
    phone, _ = turn_on(client, session(client, "alice"), clock)
    locked = []
    for n in range(10):
        assert login(at(client.app, f"203.0.113.{n}"), phone.wrong()).status_code == 401
        locked.append(client.get("/v1/users", headers=ADMIN).json()[0]["locked_until"])
    assert locked == [None] * 9 + [int(clock().timestamp()) + 900]


@pytest.mark.parametrize("change", ["password", "mfa"])
def test_an_admin_reset_lets_a_locked_user_in(client, clock, alice, change):
    phone, _ = turn_on(client, headers := session(client, "alice"), clock)
    for address in (OFFICE, HOME) * 5:
        login(at(client.app, address), phone.wrong())
        disable(client, headers, phone.wrong())
    assert login(client, phone.code()).status_code == disable(client, headers, phone.code()).status_code == 429
    if change == "password":
        client.patch(f"/v1/users/{alice['id']}", headers=ADMIN, json={"password": TEMPORARY})
        assert outcome(login(client, password=TEMPORARY)) == (401, "mfa_required"), "비밀번호를 초기화해도 다중 인증은 남는다"
        entered = login(client, phone.code(), password=TEMPORARY).json()
        assert entered["pending"] == "password_change_required"
        change_password(client, bearer(entered["access_token"]), TEMPORARY, "another-long-password")
    else:
        client.delete(f"/v1/users/{alice['id']}/mfa", headers=ADMIN)
        phone, _ = turn_on(client, session(client, "alice"), clock)
        assert login(client, phone.code()).status_code == 200, "새 기기로 바로 다시 켤 수 있다"


def test_changing_the_password_keeps_it_on(client, clock, alice):
    phone, _ = turn_on(client, headers := session(client, "alice"), clock)
    renewed = change_password(client, headers, PASSWORD, "another-long-password")
    assert mfa_of(client, renewed)["enabled"] is True
    assert outcome(login(client, password="another-long-password")) == (401, "mfa_required")
    assert login(client, phone.code(), password="another-long-password").status_code == 200


# --- 복구 코드 ----------------------------------------------------------------

def test_each_recovery_code_opens_one_login(client, clock, alice):
    _, codes = turn_on(client, session(client, "alice"), clock)
    assert login(client, codes[0]).status_code == 200
    assert outcome(login(client, codes[0])) == (401, "mfa_invalid")
    last = login(client, codes[1].lower().replace("-", " "))
    assert mfa_of(client, bearer(last.json()["access_token"]))["recovery_codes_left"] == 8
    used = client.get("/v1/audit", headers=ADMIN, params={"action": "user.mfa_recovery_code"}).json()["items"]
    assert [(e["actor_name"], e["actor_id"], e["address"], e["target_id"]) for e in used] == [("alice", alice["id"], OFFICE, alice["id"])] * 2
    assert used[0]["detail"]["after"] == {"username": "alice", "recovery_codes_left": 8}


def test_recovery_codes_still_work_when_the_encryption_key_is_lost(client, make_app, clock, alice):
    phone, codes = turn_on(client, session(client, "alice"), clock)
    moved = at(make_app(key=OTHER_KEY), OFFICE)
    for _ in range(6):
        told = login(moved, phone.code())
        assert outcome(told) == (503, "mfa_unavailable") and "복구 코드" in told.json()["detail"], "사용자의 실패로 세지 않는다"
    assert login(moved, codes[0]).status_code == 200


def test_a_server_that_cannot_use_its_key_says_so(make_app, caplog):
    """이유 없는 500 이면, 다중 인증을 강제한 서버의 관리자가 무엇을 고쳐야 할지 알 수 없다."""
    client = at(make_app(key="not-a-key"), OFFICE)
    create_user(client, "alice", "read")
    refused = set_up(client, session(client, "alice"))
    assert refused.status_code == 503 and "암호화 키" in refused.json()["detail"]
    assert "SWINV_SECRET_KEY" in caplog.text and "not-a-key" not in caplog.text + refused.text


# --- 끄기와 초기화 ---------------------------------------------------------------

def test_turning_it_off_takes_the_password_and_a_code(client, clock, alice):
    headers = session(client, "alice")
    assert disable(client, headers, "123456").status_code == 409, "켜져 있지 않다"
    phone, codes = turn_on(client, headers, clock)
    assert disable(client, headers, phone.code(), "wrong-password").status_code == 400
    assert disable(client, headers, phone.wrong()).status_code == 400
    assert mfa_of(client, headers) == {"enabled": True, "required": False, "recovery_codes_left": 10}
    assert disable(client, headers, phone.code()).status_code == 200
    assert mfa_of(client, headers) == {"enabled": False, "required": False, "recovery_codes_left": 0}
    assert login(client).status_code == 200
    clock.advance(minutes=5)
    assert enable(client, headers, phone.code()).status_code == 409, "다시 켜려면 비밀번호를 확인하고 새로 등록한다"
    turn_on(client, headers, clock)
    assert disable(client, headers, codes[0]).status_code == 400, "먼저 받은 복구 코드는 다시 켜면 쓸 수 없다"


def test_a_recovery_code_turns_it_off_when_the_phone_is_gone(client, clock, alice):
    _, codes = turn_on(client, headers := session(client, "alice"), clock)
    assert disable(client, headers, codes[3]).status_code == 200 and login(client).status_code == 200


@pytest.mark.parametrize("stage", ["enable", "disable"])
def test_a_stolen_login_cannot_keep_guessing_codes(client, clock, alice, stage):
    headers = session(client, "alice")
    if stage == "disable":
        phone, _ = turn_on(client, headers, clock)
    else:
        phone = Phone(set_up(client, headers).json()["secret"], clock)
    act = {"enable": enable, "disable": disable}[stage]
    assert [act(client, headers, phone.wrong()).status_code for _ in range(6)] == [400] * 5 + [429]
    assert act(client, headers, phone.code()).status_code == 429
    assert mfa_of(client, headers)["enabled"] is (stage == "disable")


def test_changing_the_password_gives_no_more_codes_to_try(client, clock, alice):
    """비밀번호와 로그인을 함께 훔친 사람이 비밀번호를 바꿔 가며 코드를 끝없이 시험할 수 없다."""
    phone, _ = turn_on(client, headers := session(client, "alice"), clock)
    for n in range(10):
        login(at(client.app, f"203.0.113.{n}"), phone.wrong())
    assert {disable(client, headers, phone.wrong()).status_code for _ in range(4)} == {400}
    renewed = change_password(client, headers, PASSWORD, new := "another-long-password")
    assert login(client, phone.code(), password=new).status_code == 429
    assert [disable(client, renewed, phone.wrong(), new).status_code for _ in range(2)] == [400, 429]


def test_the_answer_says_which_of_the_two_was_wrong(client, clock, alice):
    """비밀번호와 코드를 함께 받는 화면이 문구를 견주지 않고 고칠 칸을 고른다."""
    headers = session(client, "alice")
    assert outcome(set_up(client, headers, "wrong-password")) == (400, "password_invalid")
    phone = Phone(set_up(client, headers).json()["secret"], clock)
    assert outcome(enable(client, headers, phone.wrong())) == (400, "mfa_invalid")
    assert enable(client, headers, phone.code()).status_code == 200
    clock.advance(minutes=5)
    assert outcome(disable(client, headers, phone.code(), password="wrong-password")) == (400, "password_invalid")
    assert outcome(disable(client, headers, phone.wrong())) == (400, "mfa_invalid")
    changed = client.post("/v1/auth/password", headers=headers, json={"current_password": "wrong-password", "new_password": "another-long-password"})
    assert outcome(changed) == (400, "password_invalid")


def test_admin_resets_a_lost_device(client, clock, alice):
    create_user(client, "boss", "admin")
    boss, headers = session(client, "boss"), session(client, "alice")
    token = client.post("/v1/tokens", headers=boss, json={"name": "연동", "role": "read", "user_id": alice["id"]}).json()["access_token"]
    assert client.delete(f"/v1/users/{alice['id']}/mfa", headers=boss).status_code == 409, "켜지 않은 사용자"
    turn_on(client, headers, clock)
    assert client.delete(f"/v1/users/{alice['id']}/mfa", headers=boss).status_code == 200
    assert not works(client, headers) and works(client, bearer(token)), "기기를 잃었다면 그 기기의 로그인도 끝내야 한다"
    assert login(client).status_code == 200
    assert client.delete("/v1/users/nobody/mfa", headers=boss).status_code == 404


def test_admins_cannot_reset_their_own(client, clock):
    """남이 훔친 관리자 로그인으로 비밀번호와 코드 없이 다중 인증을 끌 수 있으면 켠 뜻이 없다."""
    boss = create_user(client, "boss", "admin")
    headers = session(client, "boss")
    turn_on(client, headers, clock)
    assert client.delete(f"/v1/users/{boss['id']}/mfa", headers=headers).status_code == 409
    token = client.post("/v1/tokens", headers=headers, json={"name": "연동", "role": "admin", "user_id": boss["id"]}).json()["access_token"]
    assert outcome(client.delete(f"/v1/users/{boss['id']}/mfa", headers=bearer(token))) == (403, "personal_login_required")
    assert mfa_of(client, headers)["enabled"] is True
    assert client.delete(f"/v1/users/{boss['id']}/mfa", headers=ADMIN).status_code == 200, "기기를 잃은 유일한 관리자는 환경변수 토큰으로 되찾는다"


# --- 강제 --------------------------------------------------------------------

def assert_only_the_setup_is_open(client, headers):
    routes = set(api_routes(client.app)) - PUBLIC - INGEST - OPEN_BEFORE_SETUP
    assert len(routes) > 60
    for method, template in sorted(routes):
        refused = _call(client, method, template, headers)
        assert outcome(refused) == (403, SET_UP_FIRST), (method, template)
        assert "다중 인증" in refused.json()["detail"]
    with TestClient(client.app) as running:
        assert outcome(running.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})) == (403, SET_UP_FIRST)
    assert client.get("/v1/auth/me", headers=headers).json()["pending"] == SET_UP_FIRST
    assert client.get("/v1/whoami", headers=headers).status_code == 200


def test_admins_must_turn_it_on_when_the_server_requires_it(client, make_app, clock):
    create_user(client, "boss", "admin")
    create_user(client, "alice", "read")
    before = session(client, "boss")
    strict = at(make_app("admin"), OFFICE)
    assert login(strict).json()["pending"] is None, "관리자에게만 요구한다"
    assert_only_the_setup_is_open(strict, before)
    entered = login(strict, username="boss").json()
    assert entered["pending"] == SET_UP_FIRST
    headers = bearer(entered["access_token"])
    turn_on(strict, headers, clock)
    assert strict.get("/v1/users", headers=headers).status_code == 200, "다시 로그인하지 않고 이어서 쓴다"
    assert mfa_of(strict, headers) == {"enabled": True, "required": True, "recovery_codes_left": 10}


def test_everyone_must_turn_it_on_when_the_server_requires_it_of_all(client, make_app, clock):
    for role in ("read", "request"):
        create_user(client, f"{role}er", role)
    strict = at(make_app("all"), OFFICE)
    for role in ("read", "request"):
        assert login(strict, username=f"{role}er").json()["pending"] == SET_UP_FIRST


def test_turning_it_off_where_it_is_required_leads_back_to_the_setup(client, make_app, clock, alice):
    """기기를 바꾸는 길이다. 끈 채로 쓸 수는 없다."""
    strict = at(make_app("all"), OFFICE)
    headers = session(strict, "alice")
    phone, _ = turn_on(strict, headers, clock)
    assert disable(strict, headers, phone.code()).status_code == 200
    assert outcome(strict.get("/v1/hosts", headers=headers)) == (403, SET_UP_FIRST)
    turn_on(strict, headers, clock)
    assert strict.get("/v1/hosts", headers=headers).status_code == 200


def test_a_given_password_is_changed_before_the_setup(client, make_app):
    strict = at(make_app("all"), OFFICE)
    client.post("/v1/users", headers=ADMIN, json={"username": "alice", "password": TEMPORARY, "role": "read"})
    entered = login(strict, password=TEMPORARY).json()
    assert entered["pending"] == "password_change_required"
    assert outcome(set_up(strict, bearer(entered["access_token"]), TEMPORARY)) == (403, "password_change_required")
    renewed = first_login(strict, "alice")
    assert strict.get("/v1/auth/me", headers=renewed).json()["pending"] == SET_UP_FIRST
    assert set_up(strict, renewed).status_code == 200


def test_tokens_are_not_affected(client, make_app, alice):
    token = client.post("/v1/tokens", headers=ADMIN, json={"name": "연동", "role": "read", "user_id": alice["id"]}).json()["access_token"]
    strict = at(make_app("all"), OFFICE)
    for headers in (bearer(token), bearer(STATIC["read"]), ADMIN):
        assert strict.get("/v1/hosts", headers=headers).status_code == 200
        me = strict.get("/v1/auth/me", headers=headers).json()
        assert (me["pending"], me["mfa"]) == (None, None)
        assert outcome(set_up(strict, headers)) == (403, "personal_login_required")


def test_the_requirement_is_read_from_the_environment():
    assert ServerConfig.from_env({}).api_settings().require_mfa == "off"
    assert ServerConfig.from_env({"SWINV_REQUIRE_MFA": "Admin"}).api_settings().require_mfa == "admin"
    with pytest.raises(ConfigError, match="SWINV_REQUIRE_MFA.*off, admin, all"):
        ServerConfig.from_env({"SWINV_REQUIRE_MFA": "true"})
