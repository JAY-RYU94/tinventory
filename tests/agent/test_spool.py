"""스풀(보내지 못한 스냅샷의 보관함)과 재전송 순서."""
import json
import sqlite3
import threading
from contextlib import closing
from dataclasses import replace

import pytest

from swinventory.agent.transport import spool as spool_module
from swinventory.agent.transport.base import (
    BaseTransport, PermanentTransportError, SendOutcome, ServerFaultError, TokenRejectedError, TransportError,
)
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
    for n in (3, 5, 1, 4, 2):
        spool.put(snap(n))
    assert list(waiting(spool)) == [3, 4, 5]


def test_both_storage_budgets_are_enforced(tmp_path):
    def item(n):
        return replace(snap(n), hostname="가" * 500)  # 글자 수와 바이트 수가 다르다

    size = len(json.dumps(item(1).to_dict(), ensure_ascii=False).encode())
    spool = SqliteSpool(tmp_path / "s.db", max_items=10, max_bytes=size * 2 + 10)
    for n in range(1, 5):
        spool.put(item(n))
    assert list(waiting(spool)) == [3, 4]
    for n in range(5, 10):
        spool.put(item(n))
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


@pytest.mark.parametrize("payload", ["{broken", "[1, 2]", "5", '{"host_id": "h"}', '{"packages": [1]}', "[" * 100_000, b"\xff\xfe\x00",
                                     json.dumps({**snap(1).to_dict(), "ports": [{"proto": "tcp", "port": float("inf"), "bind": "::"}]})])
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


def test_waits_for_another_run_that_is_writing(tmp_path):
    spool = SqliteSpool(tmp_path / "s.db")
    spool.put(snap(1))
    with closing(sqlite3.connect(tmp_path / "s.db", check_same_thread=False)) as other:
        other.execute("BEGIN EXCLUSIVE")
        release = threading.Timer(0.2, other.rollback)
        release.start()
        spool.put(snap(2))
        release.join()
    assert list(waiting(spool)) == [1, 2]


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


def misspelled(path):
    """SQLite 가 깨진 글자를 오류 문구에 옮겨 적는다."""
    path.write_bytes(path.read_bytes().replace(b"CREATE INDEX", b"CREATE \xffNDEX"))


@pytest.mark.parametrize("damage", [garbage, truncated, scribbled, misspelled])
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
    assert waiting(spool) == {1: 0, 2: 0}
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


def test_a_refused_token_is_raised_after_the_snapshot_is_kept():
    for stored in ((), (1,)):
        t, inner, spool = make(TokenRejectedError("401", 401), stored=stored)
        with pytest.raises(TokenRejectedError):
            t.send(snap(3))
        assert list(waiting(spool)) == [*stored, 3] and len(inner.tried) == 1


def test_failing_to_send_and_to_keep_is_an_error():
    for stored, tried in ((), [3]), ((1,), [1, 3]):
        t, inner, _ = make(TransportError("first"), TransportError("last"), stored=stored, broken=["put"])
        with pytest.raises(TransportError, match="last" if stored else "first"):
            t.send(snap(3))
        assert inner.tried == tried  # 방금 실패한 것을 바로 또 보내지 않는다


# --- 서버 오류(5xx)를 받는 항목 --------------------------------------------------

class PickyServer(BaseTransport):
    """answers 에 적은 스냅샷에는 그 예외를 낸다. down 이면 모두에게 낸다."""

    def __init__(self, answers=None):
        self.answers, self.down, self.tried, self.sent = dict(answers or {}), None, [], []

    def send(self, snapshot):
        n = number(snapshot)
        self.tried.append(n)
        if error := self.down or self.answers.get(n):
            raise error
        self.sent.append(n)
        return SendOutcome.SENT


FAULT = ServerFaultError("서버에서 오류가 났습니다 (HTTP 500)", 500)


def test_an_item_the_server_cannot_process_is_set_aside_when_a_later_one_passes():
    server, spool = PickyServer({1: FAULT}), FakeSpool(snap(1), snap(2))
    t = SpoolingTransport(server, spool)
    assert t.send(snap(3)) is t.send(snap(4)) is SendOutcome.SPOOLED
    assert server.tried == [1, 1] and waiting(spool) == {1: 2, 2: 0, 3: 0, 4: 0}  # 두 번까지는 서버가 잠시 고장 난 것으로 본다
    server.tried.clear()
    assert t.send(snap(5)) is SendOutcome.SENT
    assert server.tried == [1, 2, 3, 4, 5] and server.sent == [2, 3, 4, 5] and spool.count() == 0
    assert spool.rejected == [(1, str(FAULT))]


def test_the_item_is_set_aside_even_if_the_connection_drops_afterwards():
    server, spool = PickyServer({1: FAULT, 3: TransportError("끊김")}), FakeSpool()
    spool.put(snap(1), server_errors=2)
    spool.put(snap(2))
    assert SpoolingTransport(server, spool).send(snap(3)) is SendOutcome.SPOOLED
    assert [item for item, _ in spool.rejected] == [1] and waiting(spool) == {3: 0}


def test_the_current_snapshot_can_be_the_one_that_passes():
    server, spool = PickyServer({1: FAULT}), FakeSpool()
    t = SpoolingTransport(server, spool)
    assert t.send(snap(1)) is SendOutcome.SPOOLED and waiting(spool) == {1: 1}  # 바로 보내서 받은 5xx 도 센다
    assert t.send(snap(2)) is SendOutcome.SPOOLED and waiting(spool) == {1: 2, 2: 0}
    server.answers[2] = PermanentTransportError("422")
    assert t.send(snap(3)) is SendOutcome.SENT
    assert [item for item, _ in spool.rejected] == [2, 1]


def test_a_long_outage_loses_nothing():
    server, spool = PickyServer(), FakeSpool()
    server.down = FAULT
    t = SpoolingTransport(server, spool)
    for n in range(1, 13):
        assert t.send(snap(n)) is SendOutcome.SPOOLED
    with pytest.raises(ServerFaultError):
        t.flush()
    assert list(waiting(spool)) == list(range(1, 13)) and spool.rejected == []
    server.down = None
    assert t.send(snap(13)) is SendOutcome.SENT
    assert server.sent == list(range(1, 14)) and spool.rejected == []


def test_the_queue_clears_soon_after_the_cause_is_gone():
    """스냅샷은 매번 전체 상태라 문제 파일이 있던 하루 동안 쌓인 것이 모두 막는다. 파일을 지운 뒤 또 하루가 걸리면 안 된다."""
    server, spool = PickyServer({n: FAULT for n in range(1, 25)}), FakeSpool()
    t = SpoolingTransport(server, spool)
    assert {t.send(snap(n)) for n in range(1, 25)} == {SendOutcome.SPOOLED}
    assert [t.send(snap(n)) for n in (25, 26)] == [SendOutcome.SPOOLED, SendOutcome.SENT]
    assert server.sent == [25, 26] and [item for item, _ in spool.rejected] == list(range(1, 25))


@pytest.mark.parametrize(("earlier", "tried"), [(0, [1]), (1, [1]), (2, [1, 2]), (3, [1, 2, 3]), (9, [1, 2, 3, 4, 5])])
def test_each_failed_run_looks_one_item_further(earlier, tried):
    server, spool = PickyServer(), FakeSpool()
    server.down = FAULT
    for n in range(1, 6):
        spool.put(snap(n), server_errors=earlier if n == 1 else 0)
    with pytest.raises(ServerFaultError):
        SpoolingTransport(server, spool).flush()
    assert server.tried == tried and spool.rejected == []
    assert waiting(spool) == {n: (n in tried) + (earlier if n == 1 else 0) for n in range(1, 6)}


@pytest.mark.parametrize("error", [
    TransportError("끊김"), TransportError("429", 429), TransportError("404", 404), TransportError("409", 409),
    TokenRejectedError("401", 401), TokenRejectedError("403", 403),
], ids=str)
def test_only_server_faults_are_counted(error):
    server, spool = PickyServer({1: error}), FakeSpool(snap(1), snap(2))
    t = SpoolingTransport(server, spool)
    for _ in range(4):
        with pytest.raises(type(error)):
            t.flush()
    assert waiting(spool) == {1: 0, 2: 0} and server.tried == [1] * 4


def test_a_rejected_item_does_not_prove_that_the_server_works():
    """422 는 저장하기 전의 검사에서 나온다. 저장이 되는지는 성공한 것만 보여 준다."""
    server, spool = PickyServer({1: FAULT, 2: PermanentTransportError("422"), 3: TransportError("끊김")}), FakeSpool(snap(1), snap(2))
    t = SpoolingTransport(server, spool)
    for _ in range(3):
        assert t.send(snap(3)) is SendOutcome.SPOOLED
    assert [item for item, _ in spool.rejected] == [2] and list(waiting(spool))[0] == 1


def test_flush_fails_while_only_suspects_remain():
    server, spool = PickyServer({1: FAULT}), FakeSpool(snap(1))
    t = SpoolingTransport(server, spool)
    for _ in range(4):
        with pytest.raises(ServerFaultError):
            t.flush()
    assert waiting(spool) == {1: 4}


def test_delivery_counts_even_if_the_suspect_cannot_be_moved():
    server, spool = PickyServer({1: FAULT}), FakeSpool(snap(1), broken=["reject"])
    t = SpoolingTransport(server, spool)
    assert [t.send(snap(n)) for n in (2, 3)] == [SendOutcome.SPOOLED] * 2
    spool.items = spool.items[:1]
    assert t.send(snap(4)) is SendOutcome.SENT and server.sent == [4]


def test_items_of_a_former_identity_are_set_aside():
    """복제한 서버의 식별자를 새로 만들고 다시 등록하면, 새 토큰으로는 옛 식별자의 스냅샷을 영원히 보낼 수 없다."""
    refused = TokenRejectedError("다른 서버의 토큰입니다", 403)
    server, spool = PickyServer({1: refused, 2: refused}), FakeSpool(snap(1, "old"), snap(2, "old"))
    t = SpoolingTransport(server, spool)
    with pytest.raises(TokenRejectedError):
        t.flush()  # 지금 식별자를 모르면 토큰 문제일 수 있다
    assert t.send(snap(3, "new")) is SendOutcome.SENT
    assert [item for item, _ in spool.rejected] == [1, 2] and server.sent == [3]


@pytest.mark.parametrize(("status", "stored_host"), [(401, "old"), (403, "new")])
def test_a_refused_token_does_not_discard_other_items(status, stored_host):
    server, spool = PickyServer({1: TokenRejectedError("거부", status)}), FakeSpool(snap(1, stored_host))
    with pytest.raises(TokenRejectedError):
        SpoolingTransport(server, spool).send(snap(2, "new"))
    assert waiting(spool) == {1: 0, 2: 0} and spool.rejected == [] and server.tried == [1]
