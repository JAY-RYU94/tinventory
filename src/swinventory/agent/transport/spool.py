"""스풀: 보내지 못한 스냅샷의 보관함."""
from __future__ import annotations

import glob
import json
import logging
import os
import sqlite3
from abc import ABC, abstractmethod
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, TypeVar

from swinventory.agent.transport.base import to_json
from swinventory.common.models import Snapshot

_MAX_BYTES = 128 * 1024 * 1024  # 대기·격리 각각의 저장 데이터 상한
_REJECTED_RETENTION = timedelta(days=14)
_LOCK_WAIT = 30.0  # 초. 다른 실행이 쓰고 있을 때
log = logging.getLogger("swinventory.agent")
T = TypeVar("T")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS spool (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    collected_at TEXT NOT NULL,
    payload TEXT NOT NULL,
    created_at TEXT NOT NULL,
    server_errors INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS ix_spool_order ON spool(collected_at, id);
CREATE TABLE IF NOT EXISTS rejected (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    collected_at TEXT NOT NULL,
    payload TEXT NOT NULL,
    reason TEXT NOT NULL,
    rejected_at TEXT NOT NULL
);
"""

# 글자가 깨진 행도 읽어서 격리할 수 있게 BLOB 으로 받는다
_NEXT = """
SELECT id, CAST(payload AS BLOB), server_errors FROM spool
WHERE ?1 IS NULL OR (collected_at, id) > (SELECT collected_at, id FROM spool WHERE id = ?1)
ORDER BY collected_at, id LIMIT 1
"""


class SpoolError(Exception):
    """스풀을 읽거나 쓰지 못했다(디스크 가득 참, 권한, 잠김)."""


@dataclass(frozen=True)
class SpoolItem:
    id: int
    snapshot: Snapshot
    server_errors: int  # 서로 다른 실행에서 5xx 를 받은 횟수


class Spool(ABC):
    """수집 시각 순으로 꺼내는 보관함. 보낼 수 없는 항목은 격리해 뒤의 것을 막지 않는다. 고장 나면 SpoolError 만 던진다."""

    @abstractmethod
    def put(self, snapshot: Snapshot, server_errors: int = 0) -> None: ...

    @abstractmethod
    def oldest(self, after: SpoolItem | None = None) -> SpoolItem | None:
        """가장 오래된 항목. after(스풀에 남아 있는 항목)를 주면 그다음 항목."""

    @abstractmethod
    def record_server_error(self, item: SpoolItem) -> None: ...

    @abstractmethod
    def delete(self, item: SpoolItem) -> None: ...

    @abstractmethod
    def reject(self, item: SpoolItem, reason: str) -> None: ...

    @abstractmethod
    def count(self) -> int: ...

    @abstractmethod
    def rejected_count(self) -> int: ...


def _now() -> datetime:
    return datetime.now(timezone.utc)


class SqliteSpool(Spool):
    """파일 하나에 보관한다(표준 sqlite3). 상한을 넘으면 가장 오래된 것부터 버리고, 파일은 소유자만 읽는다(0600).

    쓸 수 없는 스풀 때문에 전송까지 멈추지 않도록 파일은 처음 쓸 때 연다. 손상된 파일은 옆으로 옮기고 새로 만든다.
    """

    def __init__(self, path: str | Path, max_items: int = 200, *, max_bytes: int = _MAX_BYTES):
        if max_items < 1 or max_bytes < 1:
            raise ValueError("스풀의 항목 수와 바이트 상한은 양수여야 한다")
        self._path = Path(path)
        self._max = max_items
        self._max_bytes = max_bytes
        self._ready = False

    def put(self, snapshot: Snapshot, server_errors: int = 0) -> None:
        payload = to_json(snapshot.to_dict())
        if len(payload.encode("utf-8")) > self._max_bytes:
            raise SpoolError("스냅샷이 스풀 용량 상한보다 큽니다")

        def insert(conn: sqlite3.Connection) -> int:
            conn.execute("INSERT INTO spool(collected_at, payload, created_at, server_errors) VALUES (?,?,?,?)",
                         (snapshot.collected_at, payload, _now().isoformat(), server_errors))
            return self._trim(conn, "spool")

        if dropped := self._run(insert):
            log.warning("스풀 상한에 도달해 오래된 스냅샷 %d건을 삭제했습니다", dropped)

    def oldest(self, after: SpoolItem | None = None) -> SpoolItem | None:
        def select(conn: sqlite3.Connection) -> tuple[int, bytes, int] | None:
            return conn.execute(_NEXT, (after.id if after else None,)).fetchone()

        while row := self._run(select):
            item_id, payload, server_errors = row
            try:
                return SpoolItem(item_id, Snapshot.from_dict(json.loads(payload)), server_errors)
            except (ValueError, LookupError, TypeError, AttributeError, OverflowError, RecursionError):
                self._reject(item_id, "보관한 내용을 읽을 수 없습니다")
        return None

    def record_server_error(self, item: SpoolItem) -> None:
        self._run(lambda conn: conn.execute("UPDATE spool SET server_errors = server_errors + 1 WHERE id = ?", (item.id,)))

    def delete(self, item: SpoolItem) -> None:
        self._run(lambda conn: conn.execute("DELETE FROM spool WHERE id = ?", (item.id,)))

    def reject(self, item: SpoolItem, reason: str) -> None:
        self._reject(item.id, reason)

    def _reject(self, item_id: int, reason: str) -> None:
        def move(conn: sqlite3.Connection) -> None:
            conn.execute(
                "INSERT INTO rejected(collected_at, payload, reason, rejected_at) "
                "SELECT collected_at, payload, ?, ? FROM spool WHERE id = ?", (reason, _now().isoformat(), item_id))
            conn.execute("DELETE FROM spool WHERE id = ?", (item_id,))
            self._trim(conn, "rejected")

        self._run(move)

    def count(self) -> int:
        return self._run(lambda conn: conn.execute("SELECT COUNT(*) FROM spool").fetchone()[0])

    def rejected_count(self) -> int:
        return self._run(lambda conn: conn.execute("SELECT COUNT(*) FROM rejected").fetchone()[0])

    def _run(self, work: Callable[[sqlite3.Connection], T]) -> T:
        """work 를 한 트랜잭션으로 실행한다. 파일이 손상됐으면 새 파일에서 한 번 더 한다."""
        try:
            try:
                return self._transaction(work)
            except UnicodeDecodeError:
                pass  # 손상된 글자가 오류 문구에 섞이면 sqlite3 는 자기 예외를 만들지 못하고 이것을 낸다
            except sqlite3.DatabaseError as exc:
                if type(exc) is not sqlite3.DatabaseError:  # 잠김·가득 참·권한은 하위 예외로 온다. 그때는 파일이 멀쩡하다
                    raise
            self._set_aside()
            return self._transaction(work)
        except (sqlite3.Error, OSError) as exc:
            raise SpoolError(f"스풀({self._path})을 쓸 수 없습니다: {exc}") from exc

    def _transaction(self, work: Callable[[sqlite3.Connection], T]) -> T:
        if not self._ready:
            self._path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.close(os.open(self._path, os.O_CREAT | os.O_RDWR, 0o600))
            os.chmod(self._path, 0o600)
        with closing(sqlite3.connect(self._path, timeout=_LOCK_WAIT)) as conn, conn:
            if not self._ready:
                self._prepare(conn)
                self._ready = True
            return work(conn)

    def _prepare(self, conn: sqlite3.Connection) -> None:
        conn.execute("PRAGMA auto_vacuum=INCREMENTAL")  # 표를 만들기 전에만 효과가 있다
        conn.executescript(_SCHEMA)
        if "server_errors" not in {column[1] for column in conn.execute("PRAGMA table_info(spool)")}:
            conn.execute("ALTER TABLE spool ADD COLUMN server_errors INTEGER NOT NULL DEFAULT 0")
        conn.execute("DELETE FROM rejected WHERE rejected_at < ?", ((_now() - _REJECTED_RETENTION).isoformat(),))

    def _set_aside(self) -> None:
        copy = Path(f"{self._path}.corrupt-{_now():%Y%m%dT%H%M%SZ}")
        os.replace(self._path, copy)
        for older in self._path.parent.glob(f"{glob.escape(self._path.name)}.corrupt-*"):
            if older != copy:
                older.unlink()
        self._ready = False
        log.error("스풀이 손상돼 새로 만들었습니다. 손상된 파일은 %s 로 옮겼고, 그 안의 보내지 못한 스냅샷은 보내지 않습니다", copy)

    def _trim(self, conn: sqlite3.Connection, table: str) -> int:
        """상한을 넘은 오래된 행을 지우고 빈 공간을 디스크에 돌려준다."""
        age = {"spool": "collected_at", "rejected": "rejected_at"}[table]
        dropped = conn.execute(f"""DELETE FROM {table} WHERE id IN (
            SELECT id FROM (
                SELECT id, row_number() OVER by_newest AS rank, sum(length(CAST(payload AS BLOB))) OVER by_newest AS bytes
                FROM {table} WINDOW by_newest AS (ORDER BY {age} DESC, id DESC)
            ) WHERE rank > ? OR bytes > ?
        )""", (self._max, self._max_bytes)).rowcount
        for _ in range(64):  # Python 3.11 은 결과가 없는 문장을 한 걸음만 실행해 incremental_vacuum(64) 로도 한 쪽만 비운다
            conn.execute("PRAGMA incremental_vacuum(1)")
        return dropped
