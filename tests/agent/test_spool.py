import json

import pytest

from swinventory.agent.transport.base import BaseTransport, PermanentTransportError, SendOutcome, TransportError
from swinventory.agent.transport.spool import SqliteSpool
from swinventory.agent.transport.spooling import SpoolingTransport
from tests.agent.test_transport import snap


def test_spool_oldest_first_and_delete(tmp_path):
    sp = SqliteSpool(tmp_path / "s.db", max_items=10)
    for n in (3, 1, 2):
        sp.put(snap(n))
    assert [i.snapshot.collected_at[-8:-6] for i in sp.oldest(10)] == ["01", "02", "03"]
    first = sp.oldest(1)[0]
    sp.delete(first.id)
    assert sp.count() == 2


def test_spool_cap_drops_oldest(tmp_path):
    sp = SqliteSpool(tmp_path / "s.db", max_items=3)
    for n in range(1, 6):
        sp.put(snap(n))
    assert sp.count() == 3
    assert [i.snapshot.collected_at for i in sp.oldest(10)][0].endswith("03+00:00")


def test_spool_enforces_both_storage_budgets(tmp_path):
    size = len(json.dumps(snap(1).to_dict(), ensure_ascii=False).encode())
    sp = SqliteSpool(tmp_path / "s.db", max_items=10, max_bytes=size * 2 + 10)
    for index in range(1, 5):
        sp.put(snap(index))
    assert [item.snapshot for item in sp.oldest()] == [snap(3), snap(4)]
    for index in range(5, 10):
        sp.put(snap(index))
        sp.reject(sp.oldest()[0].id, "422")
    assert sp.rejected_count() == 2


def test_spool_reject_moves_to_dead_letter_and_corrupt_is_skipped(tmp_path):
    sp = SqliteSpool(tmp_path / "s.db", max_items=10)
    sp.put(snap(1))
    sp.put(snap(2))
    sp.reject(sp.oldest(1)[0].id, "422")
    assert sp.count() == 1 and sp.rejected_count() == 1
    import sqlite3
    with sqlite3.connect(tmp_path / "s.db") as c:
        c.execute("INSERT INTO spool(collected_at, payload, created_at) VALUES('0','{broken','0')")
    assert [i.snapshot.collected_at[-8:-6] for i in sp.oldest(10)] == ["02"]  # 깨진 항목은 격리
    assert sp.rejected_count() == 2


def test_spool_file_is_private(tmp_path):
    SqliteSpool(tmp_path / "d" / "s.db", max_items=3).put(snap(1))
    assert (tmp_path / "d" / "s.db").stat().st_mode & 0o077 == 0


# --- SpoolingTransport ----------------------------------------------------

class ScriptedTransport(BaseTransport):
    """호출마다 steps 의 다음 결과(None=성공, 예외 인스턴스=실패)를 적용하고 성공한 것만 sent 에 기록."""

    def __init__(self, *steps):
        self.steps, self.sent, self.calls = list(steps), [], 0

    def send(self, snapshot):
        self.calls += 1
        step = self.steps.pop(0) if self.steps else None
        if step is not None:
            raise step
        self.sent.append(snapshot.collected_at[-8:-6])
        return SendOutcome.SENT


def make(tmp_path, *steps, max_items=10):
    inner = ScriptedTransport(*steps)
    sp = SqliteSpool(tmp_path / "s.db", max_items=max_items)
    return SpoolingTransport(inner, sp), inner, sp


def test_failure_spools_and_next_send_flushes_oldest_first(tmp_path):
    t, inner, sp = make(tmp_path, TransportError("down"), TransportError("down"))
    assert t.send(snap(1)) is SendOutcome.SPOOLED
    assert t.send(snap(2)) is SendOutcome.SPOOLED
    assert sp.count() == 2
    assert t.send(snap(3)) is SendOutcome.SENT
    assert inner.sent == ["01", "02", "03"] and sp.count() == 0


def test_flush_stops_at_first_retryable_failure_and_keeps_order(tmp_path):
    t, inner, sp = make(tmp_path, TransportError("d"), TransportError("d"), None, TransportError("d"))
    t.send(snap(1))
    t.send(snap(2))  # 둘 다 스풀됨
    # 다음 회차: 01 은 성공, 02 에서 실패 → 03 은 02 뒤에 스풀
    assert t.send(snap(3)) is SendOutcome.SPOOLED
    assert inner.sent == ["01"]
    assert [i.snapshot.collected_at[-8:-6] for i in sp.oldest(10)] == ["02", "03"]


def test_permanent_error_during_flush_is_dead_lettered_and_flush_continues(tmp_path):
    t, inner, sp = make(tmp_path, TransportError("d"), TransportError("d"),
                        PermanentTransportError("422"))
    t.send(snap(1))
    t.send(snap(2))
    assert t.send(snap(3)) is SendOutcome.SENT
    assert inner.sent == ["02", "03"] and sp.rejected_count() == 1 and sp.count() == 0


def test_permanent_error_on_current_snapshot_is_raised_not_spooled(tmp_path):
    t, inner, sp = make(tmp_path, PermanentTransportError("422"))
    with pytest.raises(PermanentTransportError):
        t.send(snap(1))
    assert sp.count() == 0


def test_explicit_flush_reports_drained(tmp_path):
    t, inner, sp = make(tmp_path, TransportError("d"), TransportError("still down"))
    t.send(snap(1))
    assert t.flush() is False and sp.count() == 1
    assert t.flush() is True and sp.count() == 0
