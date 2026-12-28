"""민감한 열의 저장 암호화: DB 만 새어 나가면 읽을 수 없고, 옛 DB 와 키 교체에서 값을 잃지 않으며, 키가 틀리면 아무것도 바꾸지 않고 멈춘다."""
from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, case, create_engine, event, exists, func, literal, select, text, tuple_, update
from sqlalchemy.exc import OperationalError

from swinventory.server.app import ApiSettings, create_app
from swinventory.server.cli import main
from swinventory.server.main import create_app_from_env
from swinventory.server.repo import protection
from swinventory.server.repo import schema as S
from swinventory.server.repo.base import ConflictError
from swinventory.server.repo.crypto import DATA_PREFIX, DataKeys
from swinventory.server.repo.protection import ENCRYPTED
from swinventory.server.repo.sql import SqlInventoryRepository
from swinventory.server.rotation import SecretRotation
from swinventory.server.secrets import SecretBox, SecretError
from tests.server.access import STATIC, bearer
from tests.server.approvals import office, product
from tests.server.conftest import DATA_BOX, DATA_KEY, hw, iface, k8s, make_snapshot, port
from tests.server.guard import misused

AT = "2026-11-05T00:00:00.000000Z"
NEW_KEY = base64.urlsafe_b64encode(b"n" * 32).decode()
ADDED_LATER = ["access_tokens.address", "audit_log.address", "audit_log.detail", "hosts.last_warnings", "job_runs.detail", "job_runs.error", "snapshots.address"]


@pytest.fixture
def start(empty_engines):
    """같은 DB 를 여는 서버. 서버마다 연결과 키가 따로다."""
    engines = [empty_engines[0]]

    def run(box=None) -> SqlInventoryRepository:
        engines.append(create_engine(engines[0].url))
        return SqlInventoryRepository(engines[-1], box=box)

    yield run
    for engine in engines[1:]:
        engine.dispose()


@pytest.fixture
def leaves_what_it_deletes():
    """우분투의 SQLite 처럼 지운 값을 스스로 덮어쓰는 판도 있다. 거기서도 파일에 남은 평문을 보게 끈다."""
    def off(connection, _):
        connection.execute("PRAGMA secure_delete = OFF")

    event.listen(Engine, "connect", off)
    yield
    event.remove(Engine, "connect", off)


def _stored(engine) -> dict[str, list[str]]:
    """암호화한 열마다 DB 에 실제로 적혀 있는 값."""
    found = {}
    with engine.connect() as c:
        for table, columns in ENCRYPTED:
            for column in columns:
                found[f"{table.name}.{column.name}"] = [v for v in c.execute(text(f"SELECT {column.name} FROM {table.name}")).scalars() if v]
    return found


def _asset(number, **values):
    return {"asset_no": number, "kind": "physical", "serial": "", "hostname": "", "domain": "", "ip": "", "parent_asset_id": None, "host_id": None, "note": "", **values}


def _fill(repo) -> dict:
    """화면과 에이전트가 남기는 민감한 값. 돌려주는 것은 이 저장소로 다시 읽은 값이다."""
    client = TestClient(create_app(repo, ApiSettings(ingest_tokens=(STATIC["ingest"],), admin_tokens=(STATIC["admin"],), require_scoped_ingest=False),
                                   clock=lambda: datetime(2026, 11, 5, tzinfo=timezone.utc), env={"SWINV_SECRET_KEY": DATA_KEY}))
    admin = bearer(STATIC["admin"])
    first = make_snapshot(host_id="h1", interfaces=[iface(mac="02:42:ac:7e:57:01", addresses=("10.77.0.5/24",))], ports=[port("tcp", 22, "10.77.0.5"), port("tcp", 80)],
                          hardware=hw(serial="SN-SECRET-1", fqdn="db01.secret.corp"), containers=[], k8s=k8s(cluster="7e57" * 16, api="https://10.77.0.9:6443"),
                          errors={"software.rpm": "열지 못함 /srv/secret-path"}, warnings={"containers": "일부만 읽음 /srv/secret-path"})
    later = make_snapshot(host_id="h1", at=datetime(2026, 11, 5, 1, tzinfo=timezone.utc), interfaces=[iface(mac="02:42:ac:7e:57:01", addresses=("10.77.0.6/24",))],
                          errors={"software.rpm": "아직 열지 못함 /srv/secret-path"})
    for snapshot in (first, later, make_snapshot(host_id="h2")):
        assert client.post("/v1/ingest", headers=bearer(STATIC["ingest"]), json=snapshot.to_dict()).status_code == 200
    asset = {"asset_no": "Secret-A-1", "kind": "physical", "serial": "SN-SECRET-1", "ip": "10.77.0.5", "note": "secret 금고", "primary_owner": "secret-owner", "secondary_owner": ""}
    assert client.post("/v1/assets", headers=admin, json=asset).status_code == 201
    repo.add_report(AT, "m", "secret 서버를 먼저 고치세요", {"hosts": ["secret.corp"]}, None, None)
    return _read(repo)


def _read(repo) -> dict:
    return {"assets": repo.list_assets(), "events": repo.list_events(), "host": repo.host_detail("h1"), "ips": repo.list_ips(), "ports": repo.list_ports(),
            "audit": repo.list_audit(), "hosts": repo.list_hosts(), "ports by": repo.port_summary(exposure="specific"), "overview": repo.overview("2026-01-01")}


PRIVATE = """\
access_tokens: name address
assets: asset_no serial hostname domain ip note primary_owner secondary_owner
audit_log: address detail
change_events: subject_key old_value new_value detail
host_addresses: address ip
host_hardware: virt vendor model serial fqdn domain
host_interfaces: mac
host_k8s: cluster_id api_server
host_ports: bind
host_source_freshness: last_error
hosts: last_errors last_warnings
job_runs: detail error
reports: markdown facts
snapshots: errors address
software_approvals: reason end_reason
software_classification_events: evidence
software_classifications: evidence
software_request_batches: purpose
software_request_events: reason detail
software_request_scope_events: old_host_ids new_host_ids
software_requests: purpose decision_reason
vulnerability_feed_status: last_error
vulnerability_match_events: evidence
vulnerability_product_matches: evidence conditions"""


def test_the_columns_with_private_text_stay_encrypted():
    """열의 형식이 String 으로 돌아가도 오류는 나지 않는다. 새 값이 평문으로 남고, 이미 암호화된 값은 암호문 그대로 화면에 나온다."""
    encrypted = {table.name: {c.name for c in columns} for table, columns in ENCRYPTED}
    listed = {table: set(columns.split()) for table, columns in (line.split(":") for line in PRIVATE.splitlines())}
    assert {table: columns - encrypted.get(table, set()) for table, columns in listed.items() if not columns <= encrypted.get(table, set())} == {}


def test_sensitive_values_are_not_readable_in_the_database(repo):
    seen = _fill(repo)
    assert "Secret-A-1" in json.dumps(seen, default=str) and "10.77.0.6" in json.dumps(seen, default=str), "이 서버로는 그대로 읽는다"
    stored = _stored(repo._engine)
    assert {name for name, values in stored.items() if values} >= {"assets.asset_no", "assets.note", "host_addresses.ip", "host_interfaces.mac", "host_ports.bind", "host_hardware.serial",
                                                                   "hosts.last_errors", "change_events.new_value", "audit_log.detail", "reports.markdown", "host_k8s.api_server"}
    assert [v for values in stored.values() for v in values if not v.startswith(DATA_PREFIX)] == []
    with repo._engine.connect() as c:
        everything = "\n".join(str(row) for table in S.metadata.sorted_tables for row in c.execute(text(f"SELECT * FROM {table.name}")))
    assert not [word for word in ("secret", "SECRET", "Secret", "10.77.0", "7e:57", "7e57") if word in everything], "암호화하지 않는 열로도 새지 않는다"


def test_an_old_database_is_encrypted_once_and_keeps_its_values(empty_engines, start, caplog):
    caplog.set_level("INFO", "swinventory.server")
    engine, _ = empty_engines
    old = start()
    before = _fill(old)
    old.create_assets([_asset(f"MIG-{n:04d}", note=f"메모 {n}") for n in range(1_100)], AT)     # 한 묶음보다 많다
    before["assets"] = old.list_assets()
    for _ in range(2):
        opened = start(DATA_BOX)
        assert _read(opened) == before
        stored = _stored(engine)
        assert all(v.startswith(DATA_PREFIX) for values in stored.values() for v in values)
    assert caplog.text.count("암호화하는 중") == 1, "이력이 많으면 몇 분 동안 응답하지 않는다. 까닭을 모르면 멈춘 줄 알고 다시 띄워 처음부터 다시 하게 된다"
    start(DATA_BOX)
    assert _stored(engine) == stored, "다시 시작해도 다시 쓰지 않는다"
    with pytest.raises(ConflictError):
        opened.create_assets([_asset("mig-0007")], AT)       # 변환한 자산번호도 대소문자를 무시하고 하나뿐이다


def test_a_converted_file_keeps_no_plaintext(tmp_path):
    """SQLite 는 덮어쓴 값을 파일의 빈 자리에 남긴다."""
    path = tmp_path / "old.db"
    old = SqlInventoryRepository.from_url(f"sqlite:///{path}")
    _fill(old)
    old.close()
    assert b"SN-SECRET-1" in path.read_bytes()
    SqlInventoryRepository.from_url(f"sqlite:///{path}", box=DATA_BOX).close()
    assert not [word for word in (b"SN-SECRET-1", b"Secret-A-1", b"secret-owner", b"10.77.0.5") if word in path.read_bytes()]


def test_plaintext_left_by_a_version_that_did_not_rewrite_the_file_is_erased(tmp_path, monkeypatch, leaves_what_it_deletes):
    """c9cdf51 의 서버는 암호화만 하고 파일은 다시 쓰지 않았다. 그 DB 에서 더 암호화할 값이 없어도(자산대장만 쓴 서버) 남은 평문을 지운다."""
    path = tmp_path / "old.db"
    old = SqlInventoryRepository.from_url(f"sqlite:///{path}")
    old.create_assets([_asset(f"A-{n}", note="secret-path " * 20) for n in range(100)], AT)    # 하나면 암호문이 그 자리를 덮어쓴다
    old.close()
    with monkeypatch.context() as main:
        main.setattr(SqlInventoryRepository, "_forget_plaintext", lambda self: None)
        SqlInventoryRepository.from_url(f"sqlite:///{path}", box=DATA_BOX).close()
    with sqlite3.connect(path) as c:
        c.execute("PRAGMA user_version = 0")
        c.execute("UPDATE data_protection_state SET columns = '[]'")
    assert b"secret-path" in path.read_bytes()
    SqlInventoryRepository.from_url(f"sqlite:///{path}", box=DATA_BOX).close()
    assert b"secret-path" not in path.read_bytes()


def test_a_file_that_could_not_be_rewritten_is_told_and_rewritten_at_the_next_start(tmp_path, caplog, leaves_what_it_deletes):
    """파일을 다시 쓰려면 DB 만큼의 자리가 더 있어야 한다. 자리가 없다고 멈추면 이미 암호화한 서버가 뜨지 않는다. 그 사이에 죽은 것과도 같다."""
    path = tmp_path / "old.db"

    def full(conn, cursor, statement, *_):
        if statement == "VACUUM":
            raise OperationalError(statement, None, sqlite3.OperationalError("database or disk is full"))

    def opened(**how):
        repo = SqlInventoryRepository.from_url(f"sqlite:///{path}", box=DATA_BOX, **how)
        seen = _read(repo)
        repo.close()
        return seen, b"secret-path" in path.read_bytes(), "DB 파일을 다시 쓰지 못했습니다" in caplog.text

    event.listen(Engine, "before_cursor_execute", full)
    try:
        old = SqlInventoryRepository.from_url(f"sqlite:///{path}")
        before = _fill(old)
        old.close()
        assert opened() == (before, True, True)
        assert "임시 폴더" in caplog.text, "SQLite 는 새로 쓴 파일을 임시 폴더에 먼저 만든다. DB 가 있는 디스크만 늘리면 다시 실패한다"
        caplog.clear()
        assert opened(convert=False) == (before, True, False), "관리 명령은 서버가 쓰는 파일을 다시 쓰지 않는다"
        assert opened() == (before, True, True), "그대로면 띄울 때마다 알린다"
    finally:
        event.remove(Engine, "before_cursor_execute", full)
    caplog.clear()
    assert opened() == (before, False, False)
    written = path.stat().st_mtime_ns
    assert opened() == (before, False, False) and path.stat().st_mtime_ns == written, "다 지운 뒤에는 다시 쓰지 않는다"


def test_a_row_changed_while_the_upgrade_encrypts_it_is_encrypted_too(empty_engines, start, monkeypatch):
    """PostgreSQL 에서 아직 끄지 않은 옛 서버가 묶음을 읽은 뒤에 한 열을 고친 경우."""
    engine, _ = empty_engines
    start().create_assets([_asset("A-1", ip="10.0.0.1", note="옛 메모")], AT)
    read = protection.read_page

    def changed_since(conn, table, *rest):
        rows = read(conn, table, *rest)
        conn.execute(text("UPDATE assets SET note = '새 메모' WHERE note = '옛 메모'"))
        return rows

    monkeypatch.setattr(protection, "read_page", changed_since)
    assert [(a["ip"], a["note"]) for a in start(DATA_BOX).list_assets()] == [("10.0.0.1", "새 메모")]
    assert all(v.startswith(DATA_PREFIX) for values in _stored(engine).values() for v in values)


def test_a_text_that_only_looks_encrypted_does_not_stop_the_upgrade(empty_engines, start):
    engine, _ = empty_engines
    start().create_assets([_asset("A-1", note=DATA_PREFIX + "gAAAAA")], AT)
    assert start(DATA_BOX).list_assets()[0]["note"] == DATA_PREFIX + "gAAAAA"


def test_columns_added_to_the_list_later_are_encrypted_at_the_next_start(empty_engines, start):
    """c9cdf51 의 서버는 열의 목록을 남기지 않았고 지금보다 일곱 열을 덜 암호화했다. 그 DB 를 열어도 값이 그대로이고 나머지까지 암호화한다."""
    engine, _ = empty_engines
    before = _fill(start(DATA_BOX))
    keys = DataKeys(DATA_BOX)
    with engine.begin() as c:
        for name in ADDED_LATER:
            table, column = name.split(".")
            for value in {v for v in c.execute(text(f"SELECT {column} FROM {table}")).scalars() if v}:
                c.execute(text(f"UPDATE {table} SET {column} = :plain WHERE {column} = :sealed"), {"plain": keys.reveal(value), "sealed": value})
        c.execute(text("UPDATE data_protection_state SET columns = '[]'"))
    assert not all(v.startswith(DATA_PREFIX) for v in _stored(engine)["audit_log.detail"])
    assert _read(start(DATA_BOX)) == before
    assert all(v.startswith(DATA_PREFIX) for values in _stored(engine).values() for v in values)


@pytest.mark.parametrize("box, missing", [(None, [("hosts", "has_errors"), ("host_ports", "exposure")]), (DATA_BOX, [("host_ports", "exposure")])],
                         ids=["not encrypted yet", "encrypted by main"])
def test_rows_from_before_the_plain_flags_are_counted_the_same(empty_engines, start, box, missing):
    """SQL 이 암호화한 열을 견주지 못해 따로 둔 표시. 채우지 않으면 오류가 난 서버가 정상으로, 밖에 열린 포트가 한 주소의 것으로 세어진다."""
    engine, _ = empty_engines
    before = _fill(start(box))
    assert before["overview"]["error_count"] == 1 and [p["port"] for p in before["ports by"]] == [22]
    with engine.begin() as c:
        for table, column in missing:
            c.execute(text(f"ALTER TABLE {table} DROP COLUMN {column}"))
        c.execute(text("DELETE FROM schema_migrations WHERE version >= 500"))
    assert _read(start(DATA_BOX)) == before


@pytest.fixture
def at_rest(tmp_path):
    """한 번 띄웠다가 끈 서버의 환경변수와 DB 파일."""
    env = {"SWINV_DB_URL": f"sqlite:///{tmp_path / 'app.db'}", "SWINV_SECRET_KEY": DATA_KEY, "SWINV_READ_TOKENS": "r" * 32}
    create_app_from_env(env)
    return env, tmp_path / "app.db"


def _serve(env, capsys) -> tuple[int, str]:
    return main(["serve"], env=env, run=lambda app, **options: None), capsys.readouterr().err


@pytest.mark.parametrize("changed, reason", [({"SWINV_SECRET_KEY": NEW_KEY}, "DB 데이터 암호화 키가 다르다"), ({"SWINV_SECRET_KEY": ""}, "키 파일이 필요하다")])
def test_a_server_with_the_wrong_key_changes_nothing_and_says_why(at_rest, tmp_path, capsys, changed, reason):
    env, path = at_rest
    before, missing = hashlib.sha256(path.read_bytes()).hexdigest(), tmp_path / "missing" / "secret.key"
    code, error = _serve({**env, **changed, "SWINV_SECRET_FILE": str(missing)}, capsys)
    assert code == 2 and reason in error and NEW_KEY not in error
    assert hashlib.sha256(path.read_bytes()).hexdigest() == before
    assert not missing.exists(), "거절하면서 만든 키 파일은 진짜 키로 보인다"
    assert _serve(env, capsys)[0] == 0


@pytest.mark.parametrize("key", ["", NEW_KEY])
def test_commands_neither_make_a_key_nor_encrypt(tmp_path, capsys, key):
    """서버와 다른 곳에서 도는 명령이 임시 키로 암호화하면 서버가 그 DB 를 다시는 열지 못한다."""
    url, missing = f"sqlite:///{tmp_path / 'old.db'}", tmp_path / "missing" / "secret.key"
    old = SqlInventoryRepository.from_url(url)
    _fill(old)
    old.close()
    before = hashlib.sha256((tmp_path / "old.db").read_bytes()).hexdigest()
    env = {"SWINV_DB_URL": url, "SWINV_SECRET_KEY": key, "SWINV_SECRET_FILE": str(missing)}
    for command in (["prune", "--event-days", "365"], ["rotate-secrets"]):
        assert main(command, env=env) == 2, command
        assert ("서버를 먼저 한 번 시작하세요" if key else "암호화 키가 없습니다") in capsys.readouterr().err
    assert not missing.exists() and hashlib.sha256((tmp_path / "old.db").read_bytes()).hexdigest() == before


def test_changing_the_key_moves_every_value_and_the_old_key_can_go(empty_engines, start):
    engine, _ = empty_engines
    before = _fill(start(DATA_BOX))
    both = SecretBox(NEW_KEY, previous=(DATA_KEY,))
    changing = start(both)
    with pytest.raises(ConflictError):
        changing.create_assets([_asset("SECRET-a-1")], AT)       # 옮기는 동안에도 자산번호는 하나뿐이다
    with pytest.raises(SecretError, match="SWINV_SECRET_KEY_PREVIOUS"):
        start(SecretBox(NEW_KEY))
    rotation = SecretRotation(changing, lambda: datetime(2026, 11, 5, tzinfo=timezone.utc), both)
    assert rotation.run().reencrypted == sum(map(len, _stored(engine).values())) - 1, "이 일을 적은 감사 기록 하나는 처음부터 새 키다"
    after = start(SecretBox(NEW_KEY))
    seen = _read(after)
    assert seen.pop("audit")[1][1:] == before.pop("audit")[1] and seen == before
    with pytest.raises(ConflictError):
        after.create_assets([_asset("SECRET-a-1")], AT)
    assert rotation.run().reencrypted == 0
    with pytest.raises(SecretError):
        start(DATA_BOX)


def test_a_rotation_cut_off_keeps_what_it_moved(empty_engines, start, monkeypatch):
    """값이 많으면 몇 분 걸린다. 한꺼번에 저장하면 그동안 아무도 로그인하지 못하고, 끊기면 처음부터 다시 한다."""
    engine, _ = empty_engines
    before = _fill(start(DATA_BOX))
    both = SecretBox(NEW_KEY, previous=(DATA_KEY,))
    changing = start(both)
    rotation = SecretRotation(changing, lambda: datetime(2026, 11, 5, tzinfo=timezone.utc), both)
    with monkeypatch.context() as cut, pytest.raises(ConnectionError):
        cut.setattr(changing, "_adopt_current_key", Mock(side_effect=ConnectionError))
        rotation.run()
    new = DataKeys(SecretBox(NEW_KEY))
    assert [new.reveal(v) for values in _stored(engine).values() for v in values], "옮긴 것은 이미 새 키만으로 읽힌다"
    with pytest.raises(SecretError):
        start(SecretBox(NEW_KEY))       # 끝나지 않았으므로 쓰던 키를 아직 지울 수 없다
    assert rotation.run().reencrypted == 0 and _read(start(SecretBox(NEW_KEY))) == before


@pytest.mark.usefixtures("quick_passwords")
@pytest.mark.parametrize("table, action", [("software_requests", "reject"), ("software_approvals", "revoke_approval")])
def test_a_row_changed_while_it_is_being_moved_is_moved_too(start, clock, monkeypatch, table, action):
    """묶음을 읽은 뒤 누가 신청을 처리하면 그 행은 읽은 것과 달라 건너뛴다. 처리는 한 열만 새로 쓰므로, 그대로 두면 나머지 열이 이전 키로
    남고 이전 키를 지운 뒤에는 그 신청과 목록이 열리지 않는다."""
    site, desk = office(start(DATA_BOX), clock), product("CorpDesk")
    request = (site.requested("kim", "app1", desk) if action == "reject" else site.approved("kim", "app1", desk, days=30))["id"]
    changing = site.repo = start(SecretBox(NEW_KEY, previous=(DATA_KEY,)))
    site.restart()
    move, acted = changing._renew, []

    def interrupted(keys, moving, *rest):
        if moving.name == table and not acted:
            acted.append(site.act("alice", request, action, reason="그 사이에 적은 사유").status_code)
        return move(keys, moving, *rest)

    monkeypatch.setattr(changing, "_renew", interrupted)
    assert changing.reencrypt().unreadable == set() and acted == [200]
    site.repo = start(SecretBox(NEW_KEY))
    site.restart()
    seen = site.request(request)
    assert seen["purpose"] == "업무에 필요한 앱입니다." and seen["history"][-1]["reason"] == "그 사이에 적은 사유"


def test_a_value_no_key_can_read_does_not_stop_the_rotation(empty_engines, start, capsys):
    engine, _ = empty_engines
    repo = start(SecretBox(NEW_KEY, previous=(DATA_KEY,)))
    repo.create_assets([_asset("A-1", note="메모"), _asset("A-2", note="지킬 메모")], AT)
    lost = DATA_PREFIX + SecretBox(base64.urlsafe_b64encode(b"x" * 32)).encrypt_literal("?")[len("enc:v1:"):]
    with engine.begin() as c:
        c.execute(text("UPDATE assets SET note = :lost WHERE id = 1"), {"lost": lost})
    env = {"SWINV_SECRET_KEY": NEW_KEY, "SWINV_SECRET_KEY_PREVIOUS": DATA_KEY}
    assert main(["rotate-secrets"], repo=repo, env=env) == 1
    told = capsys.readouterr()
    assert json.loads(told.out)["unreadable"] == 1
    assert "assets.note" in told.err and "SWINV_SECRET_KEY_PREVIOUS" in told.err and "DB 백업" in told.err, "이 값은 화면에서 새로 입력할 수 없다"
    with engine.connect() as c:
        assert c.execute(text("SELECT note FROM assets WHERE id = 1")).scalar_one() == lost


def test_a_rotation_can_be_given_up_by_swapping_the_keys_back(empty_engines, start):
    """새 키로 띄운 동안 저장한 값은 새 키로만 풀린다. README 대로 두 값을 맞바꿔 옮기면 쓰던 키 하나로 돌아온다."""
    start(DATA_BOX)
    before = _fill(start(SecretBox(NEW_KEY, previous=(DATA_KEY,))))
    assert start(SecretBox(DATA_KEY, previous=(NEW_KEY,))).reencrypt().unreadable == set()
    back = start(DATA_BOX)
    assert _read(back) == before
    with pytest.raises(ConflictError):
        back.create_assets([_asset("SECRET-a-1")], AT)


@pytest.mark.parametrize("expression", [
    lambda c: c == "A-1", lambda c: c.like("A%"), lambda c: c.in_(["A-1"]), lambda c: c.desc(), lambda c: "A-1" != c, lambda c: c < "B"])
def test_comparing_an_encrypted_column_fails_while_the_statement_is_written(expression):
    """암호문은 저장할 때마다 달라 말없이 0건이 나온다."""
    with pytest.raises(TypeError, match="암호화한 열"):
        expression(S.assets.c.asset_no)
    assert str(S.change_events.c.old_value.is_(None)) == "change_events.old_value IS NULL"


A, E = S.assets.c, S.change_events.c
_INNER = select(A.asset_no, A.id).subquery()


@pytest.mark.parametrize("statement, column", [
    (select(A.id).order_by(A.asset_no), "assets.asset_no"), (select(func.count()).group_by(A.ip), "assets.ip"), (select(A.ip).distinct(), "assets.ip"),
    (select(A.id).where(func.lower(A.asset_no).like("x%")), "assets.asset_no"), (select(func.min(A.ip)), "assets.ip"),
    (select(case((func.length(S.host_ports.c.bind) > 1, 1), else_=0)), "host_ports.bind"), (select(A.id).order_by(tuple_(A.ip, A.id)), "assets.ip"),
    (select(func.row_number().over(order_by=A.ip)), "assets.ip"), (select(S.hosts.c.host_id).where(exists().where(func.lower(E.subject_key) == "x")), "change_events.subject_key"),
])
def test_the_guard_of_these_tests_sees_what_the_column_cannot_refuse(statement, column):
    assert misused(statement) == {column}


@pytest.mark.parametrize("statement", [
    select(A.asset_no, E.detail), select(func.coalesce(S.vulnerability_product_matches.c.evidence, literal(""))), select(E.id).where(E.old_value.is_(None)),
    update(S.assets).where(A.id == 1).values(note="x"), select(_INNER.c.asset_no).where(_INNER.c.id == 1), select(func.count(E.old_value))])
def test_the_guard_of_these_tests_lets_reading_through(statement):
    assert misused(statement) == set()
