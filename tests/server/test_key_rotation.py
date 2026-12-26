"""암호화 키와 서명 키의 교체: 이전 키로 만든 토큰과 비밀을 계속 쓰고, 다시 암호화하고, 무효가 된 것을 보여 준다."""
from __future__ import annotations

import base64
import json
import threading

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import update

from swinventory.server.ai.config import AiConfigStore, AiSettingsIn
from swinventory.server.app import ApiSettings, create_app
from swinventory.server.cli import main
from swinventory.server.main import create_app_from_env
from swinventory.server.repo import schema as S
from swinventory.server.repo.errors import RepositoryBusyError
from swinventory.server.rotation import SecretRotation
from swinventory.server.secrets import SecretBox, SecretError
from tests.server.access import PASSWORD, STATIC, Phone, bearer, create_user, listed_tokens, session
from tests.server.conftest import make_snapshot, put_setting

pytestmark = pytest.mark.usefixtures("quick_passwords")
OLD, NEW, OTHER = (base64.urlsafe_b64encode(letter * 32).decode() for letter in (b"a", b"b", b"c"))
JWT_OLD, JWT_NEW = "old-signing-key-" + "o" * 40, "new-signing-key-" + "n" * 40
ADMIN, SHARED = bearer(STATIC["admin"]), bearer(STATIC["ingest"])
CHANGED = "키 변경으로 무효"

CHANGES = {  # 이름: (바꾸기 전, 바꾼 뒤, 바꾼 뒤에 이전 키를 적는 설정)
    "서명 키": ({"SWINV_JWT_SECRET": JWT_OLD}, {"SWINV_JWT_SECRET": JWT_NEW}, {"SWINV_JWT_SECRET_PREVIOUS": f"{'o' * 40}, {JWT_OLD}"}),
    "암호화 키": ({"SWINV_SECRET_KEY": OLD}, {"SWINV_SECRET_KEY": NEW}, {"SWINV_SECRET_KEY_PREVIOUS": f"{OTHER}, {OLD}"}),
    "서명 키를 따로 두기 시작": ({"SWINV_SECRET_KEY": OLD}, {"SWINV_SECRET_KEY": OLD, "SWINV_JWT_SECRET": JWT_NEW}, {"SWINV_SECRET_KEY_PREVIOUS": OLD}),
    "서명 키를 따로 두지 않기로": ({"SWINV_SECRET_KEY": OLD, "SWINV_JWT_SECRET": JWT_OLD}, {"SWINV_SECRET_KEY": OLD}, {"SWINV_JWT_SECRET_PREVIOUS": JWT_OLD}),
}


@pytest.fixture
def server(repo, clock):
    """환경변수를 바꿔 다시 기동한 서버. DB 는 그대로다."""
    def start(env):
        settings = ApiSettings(ingest_tokens=(STATIC["ingest"],), admin_tokens=(STATIC["admin"],), require_scoped_ingest=True)
        return TestClient(create_app(repo, settings, clock=clock, env=env))

    return start


def _enroll(client, host_id="h1"):
    response = client.post("/v1/enroll", headers=SHARED, json={"host_id": host_id, "hostname": f"{host_id}.corp"})
    return bearer(response.json()["token"]) if response.status_code == 201 else response


def _report(client, headers, clock):
    return client.post("/v1/ingest", headers=headers, json=make_snapshot(host_id="h1", at=clock()).to_dict()).status_code


# --- 암호문 ---

def test_previous_key_only_reads_and_new_values_use_the_current_key():
    old, box = SecretBox(OLD), SecretBox(NEW, previous=(OTHER, OLD))
    assert [box.decrypt(SecretBox(key).encrypt("v")) for key in (OTHER, OLD)] == ["v", "v"], "이전 키는 여러 개일 수 있다"
    assert SecretBox(NEW).decrypt(box.encrypt("v")) == "v"
    with pytest.raises(SecretError):
        old.decrypt(box.encrypt("v"))


def test_renewing_rewrites_only_values_under_a_previous_key():
    old, box = SecretBox(OLD), SecretBox(NEW, previous=(OLD,))
    renewed = box.renewed(old.encrypt("v"))
    assert SecretBox(NEW).decrypt(renewed) == "v"
    assert box.renewed(renewed) == renewed, "여러 번 실행해도 같다"
    assert box.renewed("평문") == "평문"
    with pytest.raises(SecretError):
        box.renewed(SecretBox(OTHER).encrypt("v"))


def test_previous_keys_come_from_the_environment(tmp_path):
    (tmp_path / "secret.key").write_text(OLD)
    kept = SecretBox.from_env({"SWINV_SECRET_FILE": str(tmp_path / "secret.key")}).encrypt("v")
    assert SecretBox.from_env({"SWINV_SECRET_KEY": NEW, "SWINV_SECRET_KEY_PREVIOUS": f"{OTHER}, {OLD}"}).decrypt(kept) == "v"


# --- 토큰 ---

@pytest.mark.parametrize("name", CHANGES)
def test_tokens_signed_by_a_previous_key_keep_working(server, clock, name):
    before, after, previous = CHANGES[name]
    first = server(before)
    create_user(first, "alice", "read")
    login, agent = session(first, "alice"), _enroll(first)
    second = server({**after, **previous})
    assert second.get("/v1/hosts", headers=login).status_code == 200
    assert _report(second, agent, clock) == 200
    assert {row["status"] for row in listed_tokens(second)} == {"유효"}
    assert second.get("/v1/hosts", headers=session(second, "alice")).status_code == 200
    renewed = session(second, "alice")
    assert server(after).get("/v1/hosts", headers=renewed).status_code == 200, "새 토큰은 지금 키로 서명한다"


@pytest.mark.parametrize("name", CHANGES)
def test_tokens_signed_by_a_dropped_key_are_shown_as_invalid(server, clock, name):
    before, after, _ = CHANGES[name]
    first = server(before)
    agent = _enroll(first)
    second = server(after)
    assert _report(second, agent, clock) == 401
    assert [row["status"] for row in listed_tokens(second, host_id="h1")] == [CHANGED]
    assert [row["status"] for row in listed_tokens(first, host_id="h1")] == ["유효"], "키를 되돌리면 다시 쓸 수 있다"


def test_dead_logins_are_not_listed_as_open(server):
    first = server({"SWINV_JWT_SECRET": JWT_OLD})
    create_user(first, "alice", "read")
    session(first, "alice")
    second = server({"SWINV_JWT_SECRET": JWT_NEW})
    assert len(second.get("/v1/auth/sessions", headers=session(second, "alice")).json()) == 1


def test_host_whose_token_died_with_the_key_can_enroll_again(server, clock):
    first = server({"SWINV_JWT_SECRET": JWT_OLD})
    agent = _enroll(first)
    assert _report(first, agent, clock) == 200
    assert _enroll(first).status_code == 409
    second = server({"SWINV_JWT_SECRET": JWT_NEW})
    again = _enroll(second)
    assert _report(second, again, clock) == 200
    assert _report(first, agent, clock) == 401, "옛 키를 되돌려도 바뀐 토큰이 살아나면 안 된다"


def test_token_list_marks_what_still_depends_on_a_previous_key(server, clock):
    first = server({"SWINV_JWT_SECRET": JWT_OLD})
    _enroll(first, "h1"), _enroll(first, "gone")
    client = server({"SWINV_JWT_SECRET": JWT_NEW, "SWINV_JWT_SECRET_PREVIOUS": JWT_OLD})
    _enroll(client, "h2")
    (gone,) = listed_tokens(client, host_id="gone")
    assert client.delete(f"/v1/tokens/{gone['id']}", headers=ADMIN).status_code == 200
    assert {row["host_id"]: row["previous_key"] for row in listed_tokens(client)} == {"h1": True, "gone": False, "h2": False}
    assert not any("key_id" in row for row in listed_tokens(client))


def test_token_from_before_key_ids_is_judged_after_its_next_use(server, repo, clock):
    first = server({"SWINV_JWT_SECRET": JWT_OLD})
    used, unused = _enroll(first, "h1"), _enroll(first, "h2")
    with repo._engine.begin() as c:
        c.execute(update(S.access_tokens).values(key_id=None))
    assert _report(first, used, clock) == 200 and unused
    rows = {row["host_id"]: row["status"] for row in listed_tokens(server({"SWINV_JWT_SECRET": JWT_NEW}))}
    assert rows == {"h1": CHANGED, "h2": "유효"}, "어느 키로 서명했는지 모르는 토큰을 무효라고 하지 않는다"
    assert not any(row["previous_key"] for row in listed_tokens(first)), "이전 키가 없으면 지울 것도 없다"
    changing = server({"SWINV_JWT_SECRET": JWT_NEW, "SWINV_JWT_SECRET_PREVIOUS": JWT_OLD})
    assert all(row["previous_key"] for row in listed_tokens(changing)), "모르는 토큰은 이전 키가 필요하다고 본다"


def test_signature_of_an_unknown_key_never_matches_a_previous_one(server):
    client = server({"SWINV_JWT_SECRET": JWT_NEW, "SWINV_JWT_SECRET_PREVIOUS": JWT_OLD})
    create_user(client, "alice", "read")
    token = session(client, "alice")["Authorization"].removeprefix("Bearer ")
    claims = jwt.decode(token, options={"verify_signature": False})
    for forged in (jwt.encode(claims, "x" * 40, algorithm="HS256"), jwt.encode(claims, None, algorithm="none")):
        assert client.get("/v1/hosts", headers=bearer(forged)).status_code == 401


# --- 다시 암호화 ---

ROTATED = {"SWINV_JWT_SECRET": JWT_NEW, "SWINV_SECRET_KEY": NEW, "SWINV_SECRET_KEY_PREVIOUS": OLD}


@pytest.fixture
def secrets_under_old_key(server, clock):
    """AI 키·헤더와 다중 인증 비밀이 이전 키로 저장된 DB. 켜진 사용자와 등록하다 만 사용자가 하나씩 있다."""
    client = server({"SWINV_JWT_SECRET": JWT_NEW, "SWINV_SECRET_KEY": OLD})
    saved = client.put("/v1/settings/ai", headers=ADMIN, json={
        "base_url": "https://api.openai.com/v1", "model": "enc:v1:model", "trust_zone": "external", "api_key": "sk-live-key",
        "extra_headers": [{"name": "X-Team", "value": "enc:v1:header-secret"}, {"name": "X-Empty", "value": ""}]})
    assert saved.status_code == 200, saved.text
    phones = {}
    for name in ("alice", "bob"):
        create_user(client, name, "read")
        login = session(client, name)
        phones[name] = Phone(client.post("/v1/auth/mfa/setup", headers=login, json={"password": PASSWORD}).json()["secret"], clock)
        if name == "alice":
            assert client.post("/v1/auth/mfa/enable", headers=login, json={"code": phones[name].code()}).status_code == 200
    return phones


def _rotate(repo, clock, env, capsys):
    status = main(["rotate-secrets"], repo=repo, now=clock, env=env)
    printed = capsys.readouterr()
    assert not any(secret in printed.out + printed.err for secret in (OLD, NEW, "sk-live-key", "header-secret"))
    return status, json.loads(printed.out), printed.err


def _ai(repo, clock, key):
    config = AiConfigStore(repo, lambda: SecretBox(key), {}, (), clock).resolve()
    return config.api_key, dict(config.extra_headers), config.model


def test_stored_secrets_move_to_the_current_key(server, repo, clock, capsys, secrets_under_old_key):
    assert _rotate(repo, clock, ROTATED, capsys)[:2] == (0, {"reencrypted": 5, "unreadable": 0, "previous_key_tokens": 0})
    assert _ai(repo, clock, NEW) == ("sk-live-key", {"X-Team": "enc:v1:header-secret", "X-Empty": ""}, "enc:v1:model")
    clock.advance(minutes=1)
    client = server({"SWINV_JWT_SECRET": JWT_NEW, "SWINV_SECRET_KEY": NEW})
    login = {"username": "alice", "password": PASSWORD}
    assert client.post("/v1/auth/login", json={**login, "code": secrets_under_old_key["alice"].code()}).status_code == 200
    enabling = client.post("/v1/auth/mfa/enable", headers=session(client, "bob"), json={"code": secrets_under_old_key["bob"].code()})
    assert enabling.status_code == 200, "등록하던 인증 앱도 이어서 켤 수 있다"
    stored = repo.get_setting("ai_config")
    assert _rotate(repo, clock, ROTATED, capsys)[:2] == (0, {"reencrypted": 0, "unreadable": 0, "previous_key_tokens": 0})
    assert repo.get_setting("ai_config") == stored


def _stored(repo):
    return repo.get_setting("ai_config"), [repo.get_user(user["id"])["mfa_secret"] for user in repo.list_users()]


def test_secrets_no_key_can_read_are_kept_and_reported(repo, clock, capsys, secrets_under_old_key):
    before = _stored(repo)
    status, counts, message = _rotate(repo, clock, {**ROTATED, "SWINV_SECRET_KEY_PREVIOUS": OTHER}, capsys)
    assert (status, counts) == (1, {"reencrypted": 0, "unreadable": 5, "previous_key_tokens": 0})
    assert all(part in message for part in ("AI", "alice", "bob", "SWINV_SECRET_KEY_PREVIOUS"))
    assert _stored(repo) == before, "읽지 못한 값을 지우면 이전 키를 찾아도 되살릴 수 없다"


def test_one_unreadable_secret_does_not_stop_the_others(repo, clock, capsys, secrets_under_old_key):
    settings = json.loads(repo.get_setting("ai_config"))
    lost = settings["extra_headers"][0]["value_enc"] = SecretBox(OTHER).encrypt_literal("잃어버린 키로 저장한 값")
    put_setting(repo, "ai_config", json.dumps(settings))
    status, counts, message = _rotate(repo, clock, ROTATED, capsys)
    assert (status, counts) == (1, {"reencrypted": 4, "unreadable": 1, "previous_key_tokens": 0}) and "alice" not in message
    kept = json.loads(repo.get_setting("ai_config"))
    assert kept["extra_headers"][0]["value_enc"] == lost and SecretBox(NEW).decrypt(kept["api_key_enc"]) == "sk-live-key"


def test_damaged_ai_settings_do_not_stop_the_other_secrets(repo, clock, capsys, secrets_under_old_key):
    put_setting(repo, "ai_config", "{깨진 설정")
    status, counts, message = _rotate(repo, clock, ROTATED, capsys)
    assert (status, counts) == (1, {"reencrypted": 2, "unreadable": 1, "previous_key_tokens": 0}) and "AI 연결 설정" in message
    assert repo.get_setting("ai_config") == "{깨진 설정"


def test_ai_settings_saved_during_the_rotation_are_not_overwritten(repo, clock, capsys, monkeypatch, secrets_under_old_key):
    replace, saved = repo.replace_setting, []

    def saved_just_before(key, expected, value, at):
        if not saved:
            saved.append(True)
            AiConfigStore(repo, lambda: SecretBox(OLD), {}, (), clock).update(AiSettingsIn(
                base_url="https://api.openai.com/v1", model="방금 고른 모델", trust_zone="external", api_key="sk-live-key"))
        return replace(key, expected, value, at)

    monkeypatch.setattr(repo, "replace_setting", saved_just_before)
    assert _rotate(repo, clock, ROTATED, capsys)[0] == 0
    assert _ai(repo, clock, NEW)[2] == "방금 고른 모델"


def test_rotation_cut_off_midway_changes_nothing(repo, clock, monkeypatch, secrets_under_old_key):
    def stored():
        return repo.get_setting("ai_config"), [repo.get_user(name, by_name=True)["mfa_secret"] for name in ("alice", "bob")]

    before, update_user, saved = stored(), repo.update_user, []

    def cut_off(user_id, values):
        if saved:
            raise RepositoryBusyError("연결이 끊겼다")
        saved.append(user_id)
        update_user(user_id, values)

    monkeypatch.setattr(repo, "update_user", cut_off)
    with pytest.raises(RepositoryBusyError):
        SecretRotation(repo, clock, SecretBox(NEW, previous=(OLD,))).run()
    assert saved and stored() == before, "일부만 새 키로 옮기면 이전 키를 지워도 되는지 알 수 없다"


def test_account_changes_wait_until_the_rotation_ends(repo, clock, monkeypatch, secrets_under_old_key):
    """그 사이에 다중 인증을 다시 등록하면 읽어 둔 옛 비밀로 덮어, 새로 등록한 휴대폰의 코드가 맞지 않게 된다."""
    update_user, others, done = repo.update_user, [], threading.Event()

    def change():
        try:
            with repo.auth_lock():
                pass
        finally:
            done.set()

    def while_rotating(user_id, values):
        if not others:
            others.append(threading.Thread(target=change))
            others[0].start()
            assert not done.wait(0.2)
        update_user(user_id, values)

    reencrypt = repo.reencrypt

    def after_accounts():
        others[0].join(10)
        assert done.is_set(), "자료가 많으면 오래 걸린다. 그동안 로그인과 계정 작업을 막지 않는다"
        return reencrypt()

    monkeypatch.setattr(repo, "update_user", while_rotating)
    monkeypatch.setattr(repo, "reencrypt", after_accounts)
    assert SecretRotation(repo, clock, SecretBox(NEW, previous=(OLD,))).run().reencrypted == 5
    assert done.is_set()


def test_rotation_tells_how_many_tokens_still_need_the_previous_key(server, repo, clock, capsys):
    for host in ("h1", "h2"):
        _enroll(server({"SWINV_SECRET_KEY": OLD}), host)
    status, counts, message = _rotate(repo, clock, {"SWINV_SECRET_KEY": NEW, "SWINV_SECRET_KEY_PREVIOUS": OLD}, capsys)
    assert (status, counts) == (0, {"reencrypted": 0, "unreadable": 0, "previous_key_tokens": 2})
    assert "2개" in message, "이전 키를 지워도 되는지 판단할 수 있어야 한다"


def test_rotation_is_audited_without_values(repo, clock, capsys, secrets_under_old_key):
    _rotate(repo, clock, ROTATED, capsys)
    _rotate(repo, clock, ROTATED, capsys)
    _, entries = repo.list_audit(action="secrets.rotate")
    assert [(e["actor_kind"], e["detail"]["after"]) for e in entries] == [("system", {"reencrypted": 5, "unreadable": 0})], "바꾼 것이 없으면 남기지 않는다"


# --- 기동할 때의 경고 ---

@pytest.fixture
def start(tmp_path, caplog):
    """파일 DB 로 서버를 띄우고, 기동하며 남긴 경고를 함께 준다."""
    base = {"SWINV_DB_URL": f"sqlite:///{tmp_path / 'swinv.db'}", "SWINV_SECRET_FILE": str(tmp_path / "secret.key"),
            "SWINV_INGEST_TOKENS": "i" * 32, "SWINV_ADMIN_USERNAME": "root", "SWINV_ADMIN_PASSWORD": PASSWORD}

    def run(**env):
        caplog.clear()
        client = TestClient(create_app_from_env({**base, **env}))
        return client, "\n".join(r.getMessage() for r in caplog.records if r.levelname == "WARNING")

    return run


def test_adding_a_secret_key_over_an_existing_key_file_is_refused(start, tmp_path):
    """DB 의 자료를 그 파일의 키로 암호화했다. 그대로 띄우면 자산대장과 이력을 읽지 못하고, 새로 쓴 것만 새 키로 남는다."""
    client, warned = start()
    assert str(tmp_path / "secret.key") in warned and "보관" in warned, "이 파일을 잃으면 자료를 읽을 수 없다고 한 번 알린다"
    client.post("/v1/enroll", headers=bearer("i" * 32), json={"host_id": "h1", "hostname": "web01"})
    in_file = (tmp_path / "secret.key").read_text()
    with pytest.raises(SystemExit) as refused:
        start(SWINV_SECRET_KEY=NEW)
    message = str(refused.value)
    assert all(part in message for part in ("DB 데이터 암호화 키가 다르다", "SWINV_SECRET_KEY_PREVIOUS", str(tmp_path / "secret.key")))
    assert in_file not in message and NEW not in message
    for settled in ({"SWINV_SECRET_KEY": NEW, "SWINV_SECRET_KEY_PREVIOUS": f"{OTHER},{in_file}"}, {"SWINV_SECRET_KEY": in_file}):
        assert start(**settled)[1] == ""


def test_a_changed_signing_key_tells_how_many_tokens_it_killed(start):
    """토큰의 서명 키만 바꾸면 서버는 뜬다. 알리지 않으면 에이전트가 하나씩 401 을 받고 나서야 안다."""
    client, _ = start(SWINV_JWT_SECRET=JWT_OLD)
    assert client.post("/v1/enroll", headers=bearer("i" * 32), json={"host_id": "h1", "hostname": "web01"}).status_code == 201
    warned = start(SWINV_JWT_SECRET=JWT_NEW)[1]
    assert "무효가 된 토큰이 1개" in warned and "SWINV_JWT_SECRET_PREVIOUS" in warned
    assert JWT_OLD not in warned and JWT_NEW not in warned
    assert start(SWINV_JWT_SECRET=JWT_NEW, SWINV_JWT_SECRET_PREVIOUS=JWT_OLD)[1] == ""


def test_key_file_warning_mentions_tokens_only_when_they_depend_on_it(start, tmp_path):
    (tmp_path / "secret.key").write_text(OLD)
    assert "로그인" in start(SWINV_SECRET_KEY=NEW)[1]
    warned = start(SWINV_SECRET_KEY=NEW, SWINV_JWT_SECRET=JWT_NEW)[1]
    assert "SWINV_SECRET_KEY_PREVIOUS" in warned and "로그인" not in warned


@pytest.mark.parametrize("accounts", [{}, {"SWINV_ADMIN_USERNAME": "", "SWINV_ADMIN_PASSWORD": ""}], ids=["계정이 있다", "아직 없다"])
def test_server_refuses_to_start_with_a_key_file_it_cannot_use(start, tmp_path, accounts):
    """그대로 띄우면 상태 확인은 통과하는데 아무도 로그인하지 못한다."""
    (tmp_path / "secret.key").write_text("")
    with pytest.raises(SystemExit, match="secret.key"):
        start(**accounts)
    with pytest.raises(SystemExit, match="secret.key"):
        start(**accounts, SWINV_JWT_SECRET=JWT_NEW)  # 토큰의 서명 키가 따로 있어도 DB 의 자료를 이 키로 암호화한다


def test_a_server_that_cannot_keep_its_key_does_not_start(start, tmp_path):
    """그대로 띄우면 다음에 켤 때 DB 의 자료를 읽지 못한다."""
    (tmp_path / "file").write_text("")
    with pytest.raises(SystemExit, match="SWINV_SECRET_KEY"):
        start(SWINV_SECRET_FILE=str(tmp_path / "file" / "secret.key"))
