"""스키마 준비: 새 DB 생성, 기존 DB 의 누락 열·색인 보충, 데이터 이관의 1회 실행, 동시 기동."""
from __future__ import annotations

import threading
from pathlib import Path

import pytest
from sqlalchemy import Column, ForeignKey, Index, Integer, MetaData, String, Table, create_engine, event, inspect, text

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
    out = {}
    for name in sorted(found.get_table_names()):
        out[name] = {
            "columns": {c["name"]: (str(c["type"]), c["nullable"]) for c in found.get_columns(name)},
            "indexes": {i["name"]: (tuple(i["column_names"]), bool(i["unique"])) for i in found.get_indexes(name)},
            "unique": sorted(tuple(u["column_names"]) for u in found.get_unique_constraints(name)),
            "primary": tuple(found.get_pk_constraint(name)["constrained_columns"]),
            "foreign": sorted((tuple(f["constrained_columns"]), f["referred_table"]) for f in found.get_foreign_keys(name)),
        }
    return out


def test_first_deployed_schema_upgrades_to_exactly_the_current_schema(empty_engines):
    """첫 배포 구조의 DB 를 올린 결과가 새로 만든 DB 와 같아야 한다. 이관을 빠뜨린 변경은 여기서 드러난다."""
    from swinventory.server.repo.sql import SqlInventoryRepository

    old, new = empty_engines
    baseline = (BASELINE / f"baseline.{old.dialect.name}.sql").read_text(encoding="utf-8")
    with old.begin() as c:
        for statement in "\n".join(line for line in baseline.splitlines() if not line.startswith("--")).split(";"):
            if statement.strip():
                c.exec_driver_sql(statement)
    SqlInventoryRepository(old)
    SqlInventoryRepository(new)
    upgraded, created = _structure(old), _structure(new)
    assert set(upgraded) == set(created)
    assert {t: upgraded[t] for t in created if upgraded[t] != created[t]} == {t: created[t] for t in created if upgraded[t] != created[t]}


def test_starting_twice_on_the_test_database_changes_nothing(repo):
    from swinventory.server.repo.sql import SqlInventoryRepository

    statements = []
    event.listen(repo._engine, "before_cursor_execute", lambda *a: statements.append(a[2]))
    SqlInventoryRepository(repo._engine)
    SqlInventoryRepository(repo._engine)
    changed = [s for s in statements if s.split()[0].upper() in ("ALTER", "CREATE", "DROP")]
    assert changed == []
