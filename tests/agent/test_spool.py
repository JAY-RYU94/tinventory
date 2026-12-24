"""스풀(보내지 못한 스냅샷의 보관함)과 재전송 순서."""
import json
import sqlite3
from contextlib import closing
from dataclasses import replace

import pytest

from swinventory.agent.transport import spool as spool_module
from swinventory.agent.transport.base import BaseTransport, PermanentTransportError, SendOutcome, TransportError
from swinventory.agent.transport.spool import SpoolError, SqliteSpool
from swinventory.agent.transport.spooling import SpoolingTransport
from swinventory.common.models import Snapshot
from tests.fakes import FakeSpool


def snap(n: int, host_id: str = "h") -> Snapshot:
    return Snapshot(host_id=host_id, hostname="web01", collected_at=f"2026-11-05T00:00:{n:02d}+00:00", agent_version="0.1.0", collected=["os"])


def number(snapshot: Snapshot) -> int:
    return int(snapshot.collected_at[17:19])


def waiting(spool) -> dict[int, int]:
    """스풀에 남은 것(오래된 순): 몇 번째 스냅샷인지와 5xx 를 받은 횟수."""
    found, item = {}, spool.oldest()
    while item:
        found[number(item.snapshot)] = item.server_errors
        item = spool.oldest(after=item)
    return found


# --- 스풀 -------------------------------------------------------------------

@pytest.fixture(params=["sqlite", "fake"])
def spool(request, tmp_path):
    return SqliteSpool(tmp_path / "s.db") if request.param == "sqlite" else FakeSpool()


def test_items_come_out_oldest_first(spool):
    for n in (3, 1, 2):
        spool.put(snap(n))
    assert list(waiting(spool)) == [1, 2, 3]
    spool.delete(spool.oldest())
    assert list(waiting(spool)) == [2, 3] and spool.count() == 2


def test_items_of_the_same_moment_are_all_visited(spool):
    for hostname in ("a", "b", "c"):
        spool.put(replace(snap(1), hostname=hostname))
    first = spool.oldest()
    second = spool.oldest(after=first)
    third = spool.oldest(after=second)
    assert [i.snapshot.hostname for i in (first, second, third)] == ["a", "b", "c"] and spool.oldest(after=third) is None


def test_rejected_item_leaves_the_queue(spool):
    spool.put(snap(1))
    spool.put(snap(2))
    spool.reject(spool.oldest(), "422")
    assert list(waiting(spool)) == [2] and (spool.count(), spool.rejected_count()) == (1, 1)


def test_server_errors_are_remembered(spool):
    spool.put(snap(1))
    spool.put(snap(2), server_errors=1)
    spool.record_server_error(spool.oldest())
    spool.record_server_error(spool.oldest())
    assert waiting(spool) == {1: 2, 2: 1}


def test_cap_drops_the_oldest(tmp_path):
    spool = SqliteSpool(tmp_path / "s.db", max_items=3)
    for n in range(1, 6):
        spool.put(snap(n))
    assert list(waiting(spool)) == [3, 4, 5]


def test_both_storage_budgets_are_enforced(tmp_path):
    size = len(json.dumps(snap(1).to_dict(), ensure_ascii=False).encode())
    spool = SqliteSpool(tmp_path / "s.db", max_items=10, max_bytes=size * 2 + 10)
    for n in range(1, 5):
        spool.put(snap(n))
    assert list(waiting(spool)) == [3, 4]
    for n in range(5, 10):
        spool.put(snap(n))
        spool.reject(spool.oldest(), "422")
    assert spool.rejected_count() == 2
    with pytest.raises(SpoolError):
        spool.put(replace(snap(10), hostname="x" * size * 2))


def test_space_is_returned_to_the_disk(tmp_path):
    path = tmp_path / "s.db"
    spool = SqliteSpool(path, max_items=2)
    for n in (1, 2):
        spool.put(replace(snap(n), hostname="x" * 400_000))
    full = path.stat().st_size
    for n in range(3, 8):
        spool.put(snap(n))
    assert path.stat().st_size < full / 4


@pytest.mark.parametrize("payload", ["{broken", "[1, 2]", "5", '{"host_id": "h"}', '{"packages": [1]}', "[" * 100_000, b"\xff\xfe\x00"])
def test_an_unreadable_item_is_set_aside(tmp_path, payload):
    spool = SqliteSpool(tmp_path / "s.db")
    spool.put(snap(2))
    with closing(sqlite3.connect(tmp_path / "s.db")) as conn, conn:
        conn.execute("INSERT INTO spool(collected_at, payload, created_at) VALUES ('0', CAST(? AS TEXT), '0')", (payload,))
    assert list(waiting(spool)) == [2] and spool.rejected_count() == 1


def test_rejected_items_are_kept_for_two_weeks(tmp_path):
    spool = SqliteSpool(tmp_path / "s.db")
    for n in (1, 2):
        spool.put(snap(n))
        spool.reject(spool.oldest(), "422")
    with closing(sqlite3.connect(tmp_path / "s.db")) as conn, conn:
        conn.execute("UPDATE rejected SET rejected_at = '2020-01-01T00:00:00+00:00' WHERE id = 1")
    assert SqliteSpool(tmp_path / "s.db").rejected_count() == 1


def test_spool_file_is_private(tmp_path):
    SqliteSpool(tmp_path / "d" / "s.db").put(snap(1))
    assert (tmp_path / "d" / "s.db").stat().st_mode & 0o077 == 0 and (tmp_path / "d").stat().st_mode & 0o077 == 0
    (tmp_path / "old.db").touch(mode=0o644)
    SqliteSpool(tmp_path / "old.db").put(snap(1))
    assert (tmp_path / "old.db").stat().st_mode & 0o077 == 0


def test_a_spool_written_before_errors_were_counted_still_works(tmp_path):
    with closing(sqlite3.connect(tmp_path / "s.db")) as conn, conn:
        conn.execute("CREATE TABLE spool (id INTEGER PRIMARY KEY AUTOINCREMENT, collected_at TEXT NOT NULL, payload TEXT NOT NULL, created_at TEXT NOT NULL)")
        conn.execute("INSERT INTO spool(collected_at, payload, created_at) VALUES (?, ?, '0')", (snap(1).collected_at, json.dumps(snap(1).to_dict())))
    spool = SqliteSpool(tmp_path / "s.db")
    spool.put(snap(2), server_errors=1)
    assert waiting(spool) == {1: 0, 2: 1}


# --- 고장 난 스풀 -------------------------------------------------------------

def garbage(path):
    path.write_bytes(b"not a database" * 100)


def truncated(path):
    path.write_bytes(path.read_bytes()[:5000])


def scribbled(path):
    path.write_bytes(path.read_bytes()[:4096] + b"\xff" * 40_000)


@pytest.mark.parametrize("damage", [garbage, truncated, scribbled])
def test_a_corrupt_file_is_moved_aside_and_only_the_latest_copy_is_kept(tmp_path, damage):
    path = tmp_path / "s.db"
    for n in range(1, 20):
        SqliteSpool(path).put(replace(snap(n), hostname="x" * 2000))
    damage(path)
    damaged = path.read_bytes()
    (tmp_path / "s.db.corrupt-20200101T000000Z").touch()
    (tmp_path / "other.db.corrupt-20200101T000000Z").touch()
    spool = SqliteSpool(path)
    spool.put(snap(30))
    assert waiting(spool) == {30: 0}
    (copy,) = tmp_path.glob("s.db.corrupt-*")
    assert copy.read_bytes() == damaged and (tmp_path / "other.db.corrupt-20200101T000000Z").exists()
    assert path.stat().st_mode & 0o077 == 0


def test_a_file_damaged_while_in_use_is_moved_aside(tmp_path):
    spool = SqliteSpool(tmp_path / "s.db")
    spool.put(snap(1))
    garbage(tmp_path / "s.db")
    assert spool.oldest() is None and len(list(tmp_path.glob("s.db.corrupt-*"))) == 1


def test_an_unusable_place_is_a_spool_error(tmp_path, monkeypatch):
    (tmp_path / "file").touch()
    for path in (tmp_path / "file" / "s.db", tmp_path):
        spool = SqliteSpool(path)  # 만들 때는 열지 않는다. 쓸 수 없어도 전송은 해야 한다
        for use in (spool.oldest, spool.count, lambda: spool.put(snap(1))):
            with pytest.raises(SpoolError, match="스풀"):
                use()
    monkeypatch.setattr(spool_module, "_LOCK_WAIT", 0.05)
    path = tmp_path / "s.db"
    spool = SqliteSpool(path)
    spool.put(snap(1))
    with closing(sqlite3.connect(path)) as other:
        other.execute("BEGIN EXCLUSIVE")
        with pytest.raises(SpoolError, match="locked"):
            spool.put(snap(2))
    assert waiting(spool) == {1: 0} and not list(tmp_path.glob("s.db.corrupt-*"))  # 잠긴 것은 손상이 아니다


# --- 재전송 -----------------------------------------------------------------

class ScriptedTransport(BaseTransport):
    """호출마다 steps 의 다음 결과(None=성공, 예외=실패)를 적용한다. 스텝이 떨어지면 모두 성공."""

    def __init__(self, *steps):
        self.steps, self.tried, self.sent = list(steps), [], []

    def send(self, snapshot):
        self.tried.append(number(snapshot))
        step = self.steps.pop(0) if self.steps else None
        if step is not None:
            raise step
        self.sent.append(number(snapshot))
        return SendOutcome.SENT


def make(*steps, stored=(), broken=(), **kw):
    inner, spool = ScriptedTransport(*steps), FakeSpool(*map(snap, stored), broken=broken)
    return SpoolingTransport(inner, spool, **kw), inner, spool


DOWN = TransportError("down")


def test_failure_spools_and_next_send_flushes_oldest_first():
    t, inner, spool = make(DOWN, DOWN)
    assert t.send(snap(1)) is SendOutcome.SPOOLED
    assert t.send(snap(2)) is SendOutcome.SPOOLED
    assert list(waiting(spool)) == [1, 2]
    assert t.send(snap(3)) is SendOutcome.SENT
    assert inner.sent == [1, 2, 3] and spool.count() == 0


def test_resending_stops_at_the_first_retryable_failure_and_keeps_order():
    t, inner, spool = make(None, DOWN, stored=(1, 2))
    assert t.send(snap(3)) is SendOutcome.SPOOLED
    assert inner.tried == [1, 2] and list(waiting(spool)) == [2, 3]


def test_a_permanent_error_while_resending_is_set_aside_and_the_rest_goes_on():
    t, inner, spool = make(PermanentTransportError("422"), stored=(1, 2))
    assert t.send(snap(3)) is SendOutcome.SENT
    assert inner.sent == [2, 3] and spool.count() == 0 and spool.rejected == [(1, "422")]


def test_a_permanent_error_on_the_current_snapshot_is_raised_not_spooled():
    t, _, spool = make(PermanentTransportError("422"))
    with pytest.raises(PermanentTransportError):
        t.send(snap(1))
    assert spool.count() == 0


def test_flush_says_why_it_stopped():
    t, inner, spool = make(DOWN, stored=(1, 2))
    with pytest.raises(TransportError, match="down"):
        t.flush()
    assert list(waiting(spool)) == [1, 2]
    t.flush()
    assert inner.sent == [1, 2] and spool.count() == 0


def test_resending_leaves_time_for_the_current_snapshot():
    """시간 제한에 걸려 끊기면 현재 스냅샷을 보내지도 보관하지도 못한다."""
    now = iter(range(0, 10_000, 50))
    t, inner, spool = make(stored=range(1, 11), monotonic=lambda: next(now))
    assert t.send(snap(11)) is SendOutcome.SPOOLED
    assert inner.sent == [1, 2] and list(waiting(spool)) == list(range(3, 12))
    t.flush()  # 직접 시킨 flush 는 끝까지 보낸다
    assert spool.count() == 0


@pytest.mark.parametrize("broken", ["oldest", "delete"])
def test_the_current_snapshot_is_sent_even_if_the_spool_cannot_be_read(broken):
    t, inner, _ = make(stored=(1, 2), broken=[broken])
    assert t.send(snap(3)) is SendOutcome.SENT
    assert inner.sent[-1] == 3


def test_the_current_snapshot_is_sent_directly_if_it_cannot_be_kept():
    t, inner, spool = make(DOWN, stored=(1, 2), broken=["put"])
    assert t.send(snap(3)) is SendOutcome.SENT
    assert inner.tried == [1, 3] and list(waiting(spool)) == [1, 2]


def test_failing_to_send_and_to_keep_is_an_error():
    for stored, tried in ((), [3]), ((1,), [1, 3]):
        t, inner, _ = make(TransportError("first"), TransportError("last"), stored=stored, broken=["put"])
        with pytest.raises(TransportError, match="last" if stored else "first"):
            t.send(snap(3))
        assert inner.tried == tried  # 방금 실패한 것을 바로 또 보내지 않는다
