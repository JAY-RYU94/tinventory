"""스키마 준비: 새 DB 생성, 기존 DB 의 누락 열·색인 보충, 데이터 이관의 1회 실행, 동시 기동."""
from __future__ import annotations

import threading
from hashlib import sha256
from pathlib import Path

import pytest
from sqlalchemy import Column, ForeignKey, Index, Integer, MetaData, String, Table, create_engine, event, inspect, text
from sqlalchemy.exc import IntegrityError

from swinventory.server.repo.migrations import MIGRATIONS
from swinventory.server.repo.migrations.base import Migration, SchemaManager, SchemaTooNewError

NOW = "2026-11-05T00:00:00.000000Z"
BASELINE = Path(__file__).resolve().parents[1] / "fixtures" / "schema"


def _engine(tmp_path, name="schema.db"):
    return create_engine(f"sqlite:///{tmp_path / name}")


def _metadata(*, extra: bool) -> MetaData:
    metadata = MetaData()
    Table("schema_migrations", metadata, Column("version", Integer, primary_key=True, autoincrement=False),
          Column("name", String(100), nullable=False), Column("applied_at", String(32), nullable=False))
    columns = [Column("id", Integer, primary_key=True), Column("name", String(20), nullable=False)]
    if extra:
        columns += [Column("note", String(20), nullable=False, default="없음"), Column("level", Integer, nullable=False, server_default="3"),
                    Column("until", String(32), nullable=True)]
    items = Table("items", metadata, *columns)
    if extra:
        Index("ix_items_name", items.c.name)
        Table("item_links", metadata, Column("item_id", Integer, ForeignKey("items.id"), primary_key=True))
    return metadata


class _Upper(Migration):
    version = 7
    name = "이름을 대문자로"
    calls = 0

    def apply(self, conn):
        type(self).calls += 1
        conn.execute(text("UPDATE items SET name = upper(name)"))


@pytest.fixture(autouse=True)
def _reset_calls():
    _Upper.calls = 0


def test_new_database_is_created_at_the_latest_schema_and_records_every_migration(tmp_path):
    engine = _engine(tmp_path)
    SchemaManager(engine, _metadata(extra=True), [_Upper()], clock=lambda: NOW).upgrade()
    assert {c["name"] for c in inspect(engine).get_columns("items")} == {"id", "name", "note", "level", "until"}
    assert _Upper.calls == 0, "빈 DB 는 이미 최신 구조라 이관할 데이터가 없다"
    with engine.connect() as c:
        assert c.execute(text("SELECT version, name, applied_at FROM schema_migrations")).all() == [(7, "이름을 대문자로", NOW)]


def test_existing_database_gets_missing_columns_indexes_tables_and_each_migration_once(tmp_path):
    engine = _engine(tmp_path)
    old = _metadata(extra=False)
    old.tables["items"].create(engine)
    with engine.begin() as c:
        c.execute(text("INSERT INTO items (id, name) VALUES (1, 'web')"))
    for _ in range(2):  # 다시 기동해도 결과가 같다
        SchemaManager(engine, _metadata(extra=True), [_Upper()], clock=lambda: NOW).upgrade()
    with engine.connect() as c:
        assert c.execute(text("SELECT id, name, note, level, until FROM items")).all() == [(1, "WEB", "없음", 3, None)]
    assert _Upper.calls == 1
    assert "ix_items_name" in {i["name"] for i in inspect(engine).get_indexes("items")}
    assert "item_links" in inspect(engine).get_table_names()


def test_required_column_without_a_default_fails_with_the_column_name(tmp_path):
    engine = _engine(tmp_path)
    _metadata(extra=False).tables["items"].create(engine)
    broken = _metadata(extra=False)
    broken.tables["items"].append_column(Column("owner", String(20), nullable=False))
    with pytest.raises(RuntimeError, match=r"items\.owner"):
        SchemaManager(engine, broken, []).upgrade()


def test_required_column_becomes_optional_without_losing_rows_indexes_or_references(empty_engines):
    """모델에서 필수를 풀면 기존 DB 도 풀린다. SQLite 는 테이블을 다시 만들어야 하므로 참조하는 행까지 그대로인지 본다."""
    engine, _ = empty_engines
    if engine.dialect.name == "sqlite":
        event.listen(engine, "connect", lambda dbapi, _: dbapi.execute("PRAGMA foreign_keys=ON"))

    def model(optional: bool) -> MetaData:
        metadata = _metadata(extra=True)
        metadata.tables["items"].c.level.nullable = optional
        return metadata

    SchemaManager(engine, model(False), []).upgrade()
    with engine.begin() as c:
        c.execute(text("INSERT INTO items (id, name, note, level) VALUES (1, 'web', '메모', 5), (2, 'db', '', 7)"))
        c.execute(text("INSERT INTO item_links (item_id) VALUES (1)"))
    for _ in range(2):  # 색인은 첫 기동에서 이미 있어야 한다(다음 기동이 메워 주기를 기다리지 않는다)
        SchemaManager(engine, model(True), []).upgrade()
        assert {i["name"] for i in inspect(engine).get_indexes("items")} == {"ix_items_name"}
    with engine.begin() as c:
        c.execute(text("UPDATE items SET level = NULL WHERE id = 2"))
        assert c.execute(text("SELECT id, name, note, level, until FROM items ORDER BY id")).all() == [(1, "web", "메모", 5, None), (2, "db", "", None, None)]
        assert c.execute(text("SELECT item_id FROM item_links")).all() == [(1,)]
    assert {c["name"]: c["nullable"] for c in inspect(engine).get_columns("items")}["name"] is False, "다른 열의 필수는 그대로다"
    with pytest.raises(IntegrityError), engine.begin() as c:
        c.execute(text("INSERT INTO item_links (item_id) VALUES (99)"))  # 준비가 끝난 연결은 다시 참조를 검사한다


def test_column_removed_from_the_model_keeps_its_values_until_a_migration_moves_them(empty_engines):
    """SQLite 가 제약을 바꾸려고 테이블을 다시 만들 때 모델에 없는 열을 버리면, 그 값을 옮기려던 이관이 할 일을 잃는다."""
    engine, _ = empty_engines
    old = _metadata(extra=False)
    old.tables["items"].append_column(Column("closed", Integer, nullable=False))
    old.tables["items"].append_column(Column("due", Integer, nullable=False))
    old.tables["items"].create(engine)
    with engine.begin() as c:
        c.execute(text("INSERT INTO items (id, name, closed, due) VALUES (1, 'web', 1, 5), (2, 'db', 0, 7)"))
    new = _metadata(extra=False)
    new.tables["items"].append_column(Column("due", Integer, nullable=True))  # 필수를 풀어 테이블을 다시 만들게 한다
    new.tables["items"].append_column(Column("closed_at", String(32), nullable=True))

    class CloseTime(Migration):
        version, name = 9, "닫힘을 시각으로"

        def apply(self, conn):
            conn.execute(text("UPDATE items SET closed_at = :at WHERE closed = 1"), {"at": NOW})
            conn.execute(text("ALTER TABLE items DROP COLUMN closed"))

    for _ in range(2):
        SchemaManager(engine, new, [CloseTime()]).upgrade()
    with engine.connect() as c:
        assert c.execute(text("SELECT id, name, due, closed_at FROM items ORDER BY id")).all() == [(1, "web", 5, NOW), (2, "db", 7, None)]
    assert {c["name"] for c in inspect(engine).get_columns("items")} == {"id", "name", "due", "closed_at"}


def test_reference_removed_from_the_model_is_dropped_without_losing_rows(empty_engines):
    """모델에서 외래 키를 없애면(이력을 남기려고 참조를 끊는 경우) 기존 DB 도 풀린다. 다른 참조는 그대로다."""
    engine, _ = empty_engines
    if engine.dialect.name == "sqlite":
        event.listen(engine, "connect", lambda dbapi, _: dbapi.execute("PRAGMA foreign_keys=ON"))

    def model(linked: bool) -> MetaData:
        metadata = _metadata(extra=True)
        history = Table("item_history", metadata, Column("id", Integer, primary_key=True),
                        Column("item_id", Integer, *([ForeignKey("items.id")] if linked else []), nullable=False),
                        Column("kept_id", Integer, ForeignKey("items.id"), nullable=False))
        Index("ix_item_history_item", history.c.item_id)
        return metadata

    SchemaManager(engine, model(True), []).upgrade()
    with engine.begin() as c:
        c.execute(text("INSERT INTO items (id, name, note, level) VALUES (1, 'web', '', 1), (2, 'db', '', 1)"))
        c.execute(text("INSERT INTO item_history (id, item_id, kept_id) VALUES (10, 1, 2)"))
    for _ in range(2):
        SchemaManager(engine, model(False), []).upgrade()
        found = inspect(engine)
        assert [f["constrained_columns"] for f in found.get_foreign_keys("item_history")] == [["kept_id"]]
        assert {i["name"] for i in found.get_indexes("item_history")} == {"ix_item_history_item"}
    with engine.begin() as c:
        c.execute(text("DELETE FROM items WHERE id = 1"))
        assert c.execute(text("SELECT id, item_id, kept_id FROM item_history")).all() == [(10, 1, 2)]
    with pytest.raises(IntegrityError), engine.begin() as c:
        c.execute(text("DELETE FROM items WHERE id = 2"))


def test_numbers_of_deleted_rows_are_not_reused_once_the_model_says_so(empty_engines):
    """등록 화면의 커서와 감사 기록은 번호로 대상을 가리킨다. SQLite 는 따로 정하지 않으면 지운 번호를 다시 쓴다."""
    engine, _ = empty_engines

    def model(once: bool, *, optional: bool = False) -> MetaData:
        metadata = _metadata(extra=True)
        metadata.tables["items"].dialect_options["sqlite"]["autoincrement"] = once
        metadata.tables["items"].c.level.nullable = optional
        return metadata

    SchemaManager(engine, model(False), []).upgrade()
    with engine.begin() as c:
        c.execute(text("INSERT INTO items (name, note, level) VALUES ('web', '메모', 5), ('db', '', 7)"))
        c.execute(text("INSERT INTO item_links (item_id) VALUES (1)"))
    for _ in range(2):
        SchemaManager(engine, model(True), []).upgrade()
        assert {i["name"] for i in inspect(engine).get_indexes("items")} == {"ix_items_name"}
    with engine.begin() as c:
        c.execute(text("DELETE FROM items WHERE id = 2"))
        c.execute(text("INSERT INTO items (name, note, level) VALUES ('new', '', 1)"))
        assert c.execute(text("SELECT id, name, note, level FROM items ORDER BY id")).all() == [(1, "web", "메모", 5), (3, "new", "", 1)]
        assert c.execute(text("SELECT item_id FROM item_links")).all() == [(1,)]
        c.execute(text("DELETE FROM items WHERE id = 3"))
    SchemaManager(engine, model(True, optional=True), []).upgrade()    # 다른 까닭으로 표를 다시 만들어도 센 자리는 그대로다
    with engine.begin() as c:
        c.execute(text("INSERT INTO items (name, note) VALUES ('later', '')"))
        assert c.execute(text("SELECT id, name FROM items ORDER BY id")).all() == [(1, "web"), (4, "later")]


def test_failed_migration_leaves_no_record_and_no_partial_change(tmp_path):
    engine = _engine(tmp_path)
    _metadata(extra=False).tables["items"].create(engine)
    with engine.begin() as c:
        c.execute(text("INSERT INTO items (id, name) VALUES (1, 'web')"))

    class Broken(Migration):
        version, name = 8, "중간에 실패"

        def apply(self, conn):
            conn.execute(text("UPDATE items SET name = 'x'"))
            raise RuntimeError("boom")

    with pytest.raises(RuntimeError, match="boom"):
        SchemaManager(engine, _metadata(extra=True), [Broken()]).upgrade()
    with engine.connect() as c:
        assert c.execute(text("SELECT name FROM items")).scalar_one() == "web"
    assert "schema_migrations" not in inspect(engine).get_table_names()


def test_database_made_by_a_newer_server_is_refused(tmp_path):
    engine = _engine(tmp_path)
    SchemaManager(engine, _metadata(extra=True), [_Upper()]).upgrade()
    with engine.begin() as c:
        c.execute(text("INSERT INTO schema_migrations VALUES (99, '미래', :at)"), {"at": NOW})
    with pytest.raises(SchemaTooNewError, match="99"):
        SchemaManager(engine, _metadata(extra=True), [_Upper()]).upgrade()


def test_parallel_first_start_on_one_file_runs_each_migration_once(tmp_path):
    engine = _engine(tmp_path)
    _metadata(extra=False).tables["items"].create(engine)
    engine.dispose()
    errors, barrier = [], threading.Barrier(6)

    def start():
        own = create_engine(f"sqlite:///{tmp_path / 'schema.db'}", connect_args={"timeout": 30})
        try:
            barrier.wait()
            SchemaManager(own, _metadata(extra=True), [_Upper()]).upgrade()
        except Exception as exc:  # noqa: BLE001 - 스레드 안 실패를 모아 단언한다
            errors.append(exc)
        finally:
            own.dispose()

    threads = [threading.Thread(target=start) for _ in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert errors == [] and _Upper.calls == 1


def test_registered_migrations_have_unique_increasing_versions_and_names():
    versions = [m.version for m in MIGRATIONS]
    assert versions == sorted(set(versions)) and all(m.name for m in MIGRATIONS)


def _structure(engine) -> dict:
    """비교할 구조: 테이블별 열(이름·형식·필수)과 색인·유일 제약의 열 구성. 열 순서는 ALTER 로 더하면 달라지므로 보지 않는다."""
    found = inspect(engine)
    ddl = {}
    if engine.dialect.name == "sqlite":
        with engine.connect() as c:
            ddl = dict(c.execute(text("SELECT name, sql FROM sqlite_master WHERE type = 'table'")).all())
    out = {}
    for name in sorted(found.get_table_names()):
        out[name] = {
            "columns": {c["name"]: (str(c["type"]), c["nullable"]) for c in found.get_columns(name)},
            "indexes": {i["name"]: (tuple(i["column_names"]), bool(i["unique"])) for i in found.get_indexes(name)},
            "unique": sorted(tuple(u["column_names"]) for u in found.get_unique_constraints(name)),
            "primary": tuple(found.get_pk_constraint(name)["constrained_columns"]),
            "foreign": sorted((tuple(f["constrained_columns"]), f["referred_table"]) for f in found.get_foreign_keys(name)),
            "numbers used once": "AUTOINCREMENT" in ddl.get(name, ""),
        }
    return out


def _first_deployed(engine) -> None:
    """첫 배포 때의 테이블을 만든다."""
    baseline = (BASELINE / f"baseline.{engine.dialect.name}.sql").read_text(encoding="utf-8")
    with engine.begin() as c:
        for statement in "\n".join(line for line in baseline.splitlines() if not line.startswith("--")).split(";"):
            if statement.strip():
                c.exec_driver_sql(statement)


def test_first_deployed_schema_upgrades_to_exactly_the_current_schema(empty_engines):
    """첫 배포 구조의 DB 를 올린 결과가 새로 만든 DB 와 같아야 한다. 이관을 빠뜨린 변경은 여기서 드러난다."""
    from swinventory.server.repo.sql import SqlInventoryRepository

    old, new = empty_engines
    _first_deployed(old)
    SqlInventoryRepository(old)
    SqlInventoryRepository(new)
    upgraded, created = _structure(old), _structure(new)
    assert set(upgraded) == set(created)
    assert {t: upgraded[t] for t in created if upgraded[t] != created[t]} == {t: created[t] for t in created if upgraded[t] != created[t]}


def test_judgements_made_by_people_survive_the_upgrade(empty_engines):
    """옛 자동 판정에는 배포판이 없어 옮길 수 없다. 다음 동기화가 다시 만든다. 사람의 판정은 버전까지 그대로 남는다."""
    from swinventory.server.repo.sql import SqlInventoryRepository

    engine, _ = empty_engines
    _first_deployed(engine)
    product = "'dpkg', 'openssl', 'amd64'"
    with engine.begin() as c:
        c.exec_driver_sql(f"""INSERT INTO users (id, username, password_hash, role, active, generation, failed_logins, locked_until, created_at)
            VALUES ('u1', 'alice', '-', 'admin', {'true' if engine.dialect.name == 'postgresql' else 1}, 1, 0, 0, '{NOW}')""")
        for cve_id, score in (("CVE-1", "'9.8'"), ("CVE-2", "NULL"), ("CVE-3", "'5.0'")):
            c.exec_driver_sql(f"""INSERT INTO vulnerability_cves (cve_id, description, cvss_score, cvss_metrics, nvd_status, "references", configurations)
                VALUES ('{cve_id}', '', {score}, '{{}}', '', '[]', '[]')""")
        for cve_id, source, status, versions in (("CVE-1", "manual", "affected_confirmed", ["1", "2"]), ("CVE-2", "manual", "not_affected", []), ("CVE-3", "osv", "affected_confirmed", ["3"])):
            c.exec_driver_sql(f"""INSERT INTO vulnerability_product_matches (cve_id, source, name, arch, status, evidence, conditions, affected_versions, match_source, updated_by, updated_at, revision)
                VALUES ('{cve_id}', {product}, '{status}', '근거', '조건', '[]', '{source}', 'u1', '{NOW}', 3)""")
            for version in versions:
                c.exec_driver_sql(f"INSERT INTO vulnerability_match_versions (cve_id, source, name, arch, version, status) VALUES ('{cve_id}', {product}, '{version}', 'affected_confirmed')")
        c.exec_driver_sql(f"""INSERT INTO vulnerability_match_events (cve_id, source, name, arch, new_status, evidence, changed_by, changed_at)
            VALUES ('CVE-1', {product}, 'affected_confirmed', '근거', 'u1', '{NOW}')""")

    for _ in range(2):  # 다시 기동해도 그대로다
        repo = SqlInventoryRepository(engine)
        confirmed, safe, automatic = (repo.get_vulnerability_match(cve_id, "dpkg", "openssl", "amd64") for cve_id in ("CVE-1", "CVE-2", "CVE-3"))
        assert (confirmed["status"], confirmed["affected_versions"], confirmed["evidence"], confirmed["conditions"], confirmed["updated_by"]) == (
            "affected_confirmed", ["1", "2"], "근거", "조건", "u1")
        assert (safe["status"], safe["match_source"]) == ("not_affected", "manual")
        assert (automatic["status"], automatic["edited"]) == (None, False)
        with engine.connect() as c:
            assert c.execute(text("SELECT cve_id, version FROM vulnerability_match_versions ORDER BY version")).all() == [("CVE-1", "1"), ("CVE-1", "2")]
            assert c.execute(text("SELECT cve_id, cvss_source FROM vulnerability_cves ORDER BY cve_id")).all() == [("CVE-1", "nvd"), ("CVE-2", ""), ("CVE-3", "nvd")]
            assert c.execute(text("SELECT changed_by FROM vulnerability_match_events")).all() == [("u1",)]


def test_feeds_that_must_run_again_do_not_claim_to_be_complete(empty_engines):
    """옛 서버는 NVD 의 최근 120일만 받고도 끝까지 받았다고 적었다. 그 기록을 믿으면 받지 않은 CVE 가 Windows 에서 '일치 없음'이 된다."""
    from swinventory.server.repo.sql import SqlInventoryRepository

    engine, _ = empty_engines
    _first_deployed(engine)
    with engine.begin() as c:
        for source in ("cisa_kev", "nvd", "nvd_cpe", "osv"):
            c.execute(text("INSERT INTO vulnerability_feed_status (source, state, last_success_at, last_attempt_at, last_error, data_version, records) "
                           "VALUES (:source, 'ok', :at, :at, '', '2026.11.05', 7)"), {"source": source, "at": NOW})
    [kev] = SqlInventoryRepository(engine).vulnerability_feed_status()
    assert (kev["source"], kev["state"], kev["last_success_at"], kev["records"]) == ("cisa_kev", "ok", NOW, 7), "KEV 는 늘 목록 전체를 받았다"


def test_tokens_revoked_before_the_upgrade_stay_revoked(empty_engines):
    from swinventory.server.repo.sql import SqlInventoryRepository

    engine, _ = empty_engines
    _first_deployed(engine)
    with engine.begin() as c:
        for name, revoked in (("쓰는 토큰", False), ("회수한 토큰", True)):
            c.execute(text("INSERT INTO access_tokens (id, token_hash, generation, name, role, kind, created_at, expires_at, revoked) "
                           "VALUES (:name, :name, 0, :name, 'ingest', 'api', :at, 2000000000, :revoked)"), {"name": name, "at": NOW, "revoked": revoked})
    rows = {row["name"]: row["revoked_at"] for row in SqlInventoryRepository(engine).list_tokens()}
    assert rows["쓰는 토큰"] is None
    assert rows["회수한 토큰"] is not None and rows["회수한 토큰"] > NOW, "언제 회수했는지 모르므로 올린 때부터 센다"


def test_servers_left_assigned_to_someone_who_changed_role_are_released(empty_engines):
    """화면은 담당자의 할당만 고친다. 남겨 두면 그 서버는 할당이 있다는 까닭으로 계속 지울 수 없다."""
    from swinventory.server.repo.sql import SqlInventoryRepository

    engine, _ = empty_engines
    _first_deployed(engine)
    with engine.begin() as c:
        for name, role in (("담당자", "request"), ("담당자였던 사람", "read")):
            c.execute(text("INSERT INTO users (id, username, password_hash, role, active, generation, failed_logins, locked_until, created_at) "
                           "VALUES (:name, :name, '-', :role, :active, 1, 0, 0, :at)"), {"name": name, "role": role, "active": True, "at": NOW})
            c.execute(text("INSERT INTO hosts (host_id, hostname, os_family, os_name, os_version, agent_version, first_seen, last_seen, last_snapshot_at, last_errors) "
                           "VALUES (:name, 'web', 'debian', 'Ubuntu', '22.04', '', :at, :at, :at, '{}')"), {"name": name, "at": NOW})
            c.execute(text("INSERT INTO software_request_host_scopes (user_id, host_id, granted_by, granted_at) VALUES (:name, :name, :name, :at)"), {"name": name, "at": NOW})
    repo = SqlInventoryRepository(engine)
    assert {name: list(repo.get_software_request_scope(name)) for name in ("담당자", "담당자였던 사람")} == {"담당자": ["담당자"], "담당자였던 사람": []}


def test_times_written_by_a_clock_that_ran_ahead_become_the_time_of_arrival(empty_engines):
    """예전에는 모은 시각을 보낸 서버의 시계 그대로 적었다. 1년 앞선 시계로 적힌 서버는 멈춰도 1년 동안 정상으로 보인다."""
    from swinventory.server.repo.sql import SqlInventoryRepository

    engine, _ = empty_engines
    _first_deployed(engine)
    ahead, behind = "2030-01-01T00:00:00.000000Z", "2020-01-01T00:00:00.000000Z"
    with engine.begin() as c:
        for name, collected in (("앞섬", ahead), ("늦게 도착함", behind)):
            c.execute(text("INSERT INTO hosts (host_id, hostname, os_family, os_name, os_version, agent_version, first_seen, last_seen, last_snapshot_at, last_errors) "
                           "VALUES (:name, 'web', 'debian', 'Ubuntu', '22.04', '', :at, :at, :collected, '{}')"), {"name": name, "at": NOW, "collected": collected})
            for source, succeeded in (("kernel", collected), ("os", None)):
                c.execute(text("INSERT INTO host_source_freshness (host_id, source, last_success_at, last_attempt_at, state, last_error) "
                               "VALUES (:name, :source, :succeeded, :collected, 'ok', '')"), {"name": name, "source": source, "succeeded": succeeded, "collected": collected})
    repo = SqlInventoryRepository(engine)
    for name, expected in (("앞섬", NOW), ("늦게 도착함", behind)):
        assert repo.get_host(name).last_snapshot_at == expected
        assert [(row["source"], row["last_success_at"], row["last_attempt_at"]) for row in repo.source_freshness(name)] == [
            ("kernel", expected, expected), ("os", None, expected)]


def test_login_failures_written_without_a_key_do_not_survive_the_upgrade(empty_engines):
    """예전에는 접속 주소와 ID 를 키 없는 해시로 적었다. 남겨 두면 다음에 누가 틀릴 때까지, DB 만 얻은 사람이 후보를 넣어 보며 되찾는다."""
    from swinventory.server.repo.sql import SqlInventoryRepository

    engine, _ = empty_engines
    _first_deployed(engine)
    with engine.begin() as c:
        c.execute(text('INSERT INTO login_attempts ("key", started_at, count) VALUES (:key, 1, 3)'), {"key": sha256(b"10.88.3.77").hexdigest()})
    SqlInventoryRepository(engine)
    with engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM login_attempts")).scalar_one() == 0


def test_starting_twice_on_the_test_database_changes_nothing(repo):
    from swinventory.server.repo.sql import SqlInventoryRepository

    statements = []
    event.listen(repo._engine, "before_cursor_execute", lambda *a: statements.append(a[2]))
    SqlInventoryRepository(repo._engine)
    SqlInventoryRepository(repo._engine)
    changed = [s for s in statements if s.split()[0].upper() in ("ALTER", "CREATE", "DROP")]
    assert changed == []
