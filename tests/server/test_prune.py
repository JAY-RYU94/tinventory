"""보존 기간 정리: 오래 걸려도 그동안 수집이 이어지고, 지울 때를 이 서버의 시계로 정한다."""
from contextlib import contextmanager
from datetime import timedelta

import pytest
from sqlalchemy import UniqueConstraint, event

from swinventory.server.repo import sql_hosts
from swinventory.server.repo.errors import DeadlockError
from swinventory.server.repo.schema import metadata
from swinventory.server.repo.sql import SqlInventoryRepository
from swinventory.server.services.ingest import IngestService, Reception
from swinventory.server.timeutil import normalize_ts
from tests.server.conftest import TEST_DB_URL, dpkg, make_snapshot


@pytest.fixture
def repo(repo, tmp_path):
    """정리하는 동안 다른 연결로 보고할 수 있게 한다. SQLite 인메모리는 연결이 하나뿐이다."""
    return repo if repo._engine.dialect.name == "postgresql" else SqlInventoryRepository.from_url(f"sqlite:///{tmp_path}/inventory.db")


@pytest.fixture
def others(repo):
    """정리와 트랜잭션을 나눠 쓰지 않는 다른 요청들."""
    return SqlInventoryRepository(repo._engine)


@pytest.fixture
def report(others, clock):
    service = IngestService(others, clock)

    def run(version, *, host_id="h1", hours=1, skew=timedelta(0)):
        clock.advance(hours=hours)
        theirs = clock() + skew
        return service.ingest(make_snapshot(host_id=host_id, at=theirs, packages=[dpkg("bash", version)]), Reception(sent_at=theirs.isoformat())).status
    return run


def ago(clock, **span):
    return normalize_ts(clock() - timedelta(**span))


def test_reports_get_through_while_old_records_are_deleted(repo, others, clock, report, monkeypatch):
    """나눠 지우고 사이마다 쓰기 잠금을 놓는다."""
    for n in range(25):
        report(str(n))
    clock.advance(days=100)
    left = []

    def pause(_seconds):
        assert report("1", host_id=f"new{len(left)}") == "baseline"
        left.append((len(others.list_events()), len(others.list_snapshots("h1", 100))))

    monkeypatch.setattr(sql_hosts, "_PRUNE_BATCH", 10)
    monkeypatch.setattr(sql_hosts, "sleep", pause)
    cutoff = ago(clock, days=90)
    assert repo.prune(normalize_ts(clock()), snapshots_before=cutoff, events_before=cutoff) == {"snapshots": 25, "events": 24, "hosts": 0}
    assert left == [(14, 25), (4, 25), (0, 25), (0, 15), (0, 5), (0, 0)]


def test_hosts_are_removed_one_at_a_time(repo, others, clock, report, monkeypatch):
    for n in range(3):
        report("1", host_id=f"gone{n}")
    clock.advance(days=200)
    left = []
    monkeypatch.setattr(sql_hosts, "sleep", lambda _seconds: left.append((report("1", host_id="alive"), len(others.list_hosts()))))
    assert repo.prune(normalize_ts(clock()), hosts_before=ago(clock, days=180))["hosts"] == 3
    assert left == [("baseline", 3), ("applied", 2), ("applied", 1)]


def test_a_cancelled_batch_is_deleted_again(repo, clock, report, monkeypatch):
    report("1", host_id="gone")
    for n in range(3):
        report(str(n))
    clock.advance(days=100)
    report("3")
    real, attempts = repo.transaction, []

    @contextmanager
    def cancelled_every_other_time():
        outermost = repo._tx.get() is None
        with real():
            yield
            if outermost:
                attempts.append(None)
                if len(attempts) % 2:
                    raise DeadlockError("DB 가 겹친 요청을 취소했습니다")

    monkeypatch.setattr(repo, "transaction", cancelled_every_other_time)
    cutoff = ago(clock, days=90)
    assert repo.prune(normalize_ts(clock()), snapshots_before=cutoff, events_before=cutoff, hosts_before=cutoff) == {"snapshots": 3, "events": 2, "hosts": 1}


def test_age_is_measured_with_the_clock_of_this_server(repo, clock, report):
    report("1", host_id="ahead", skew=timedelta(days=4000))
    clock.advance(days=100)
    report("1", host_id="behind", skew=timedelta(days=-4000))
    assert repo.prune(normalize_ts(clock()), snapshots_before=ago(clock, days=90))["snapshots"] == 1
    assert repo.list_snapshots("ahead", 10) == [] and len(repo.list_snapshots("behind", 10)) == 1


@pytest.mark.skipif(bool(TEST_DB_URL), reason="실행 계획을 SQLite 형식으로 읽는다")
def test_old_records_are_found_without_reading_the_whole_table(repo, clock, report):
    report("1")
    clock.advance(days=100)
    statements = []
    event.listen(repo._engine, "before_cursor_execute", lambda _conn, _cursor, statement, parameters, *_: statements.append((statement, parameters)))
    cutoff = ago(clock, days=90)
    repo.prune(normalize_ts(clock()), snapshots_before=cutoff, events_before=cutoff)
    with repo._engine.connect() as c:
        plans = [row.detail for statement, parameters in list(statements) for row in c.exec_driver_sql("EXPLAIN QUERY PLAN " + statement, parameters)]
    assert plans and not [plan for plan in plans if plan.startswith("SCAN")]


def test_rows_of_a_deleted_host_or_snapshot_are_found_by_an_index():
    """행을 지우면 DB 가 그 행을 가리키는 열을 찾아본다. 색인이 없으면 한 건마다 표 전체를 훑는다."""
    def leading(table):
        keys = [*table.indexes, table.primary_key, *(c for c in table.constraints if isinstance(c, UniqueConstraint))]
        return {list(key.columns)[0].name for key in keys if len(key.columns)}

    missing = [str(column) for table in metadata.sorted_tables for column in table.columns if column.name not in leading(table)
               and any(key.column.table.name in ("hosts", "snapshots") for key in column.foreign_keys)]
    assert missing == []
