from __future__ import annotations

import json
import logging
import os
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from swinventory.common.models import Snapshot
from swinventory.agent.transport.base import TransportError

_MAX_BYTES = 128 * 1024 * 1024  # 대기·격리 각각의 저장 데이터 상한
_REJECTED_RETENTION = timedelta(days=14)
log = logging.getLogger("swinventory.agent")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS spool (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    collected_at TEXT NOT NULL,
    payload TEXT NOT NULL,
    created_at TEXT NOT NULL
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


@dataclass(frozen=True)
class SpoolItem:
    id: int
    snapshot: Snapshot


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class SqliteSpool:
    """전송 실패분 보관소(표준 sqlite3). 오래된 순으로 꺼내고, 상한을 넘으면 가장 오래된 것부터 버린다.

    영구 거절·손상 항목은 rejected 테이블로 격리해 큐를 막지 않는다. 파일은 소유자만 읽도록(0600) 한다.
    """

    def __init__(self, path: str | Path, max_items: int = 200, *, max_bytes: int = _MAX_BYTES):
        self._path = Path(path)
        if max_items < 1 or max_bytes < 1:
            raise ValueError("스풀의 항목 수와 바이트 상한은 양수여야 한다")
        self._max = max_items
        self._max_bytes = max_bytes
        self._path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        # 기존 DB의 여유 페이지는 삽입할 때 재사용한다. 새 DB는 비워진 페이지도 반환한다.
        try:
            os.close(os.open(self._path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        except FileExistsError:
            pass
        with self._connect() as conn, conn:
            conn.execute("PRAGMA auto_vacuum=INCREMENTAL")
            conn.executescript(_SCHEMA)
            self._trim(conn, rejected=True)
        os.chmod(self._path, 0o600)

    def _connect(self):
        return closing(sqlite3.connect(self._path, timeout=30))

    def put(self, snapshot: Snapshot) -> None:
        payload = json.dumps(snapshot.to_dict(), ensure_ascii=False)
        if len(payload.encode("utf-8")) > self._max_bytes:
            raise TransportError("스냅샷이 로컬 스풀 용량 상한을 초과했다")
        with self._connect() as conn, conn:
            conn.execute("INSERT INTO spool(collected_at, payload, created_at) VALUES (?,?,?)",
                         (snapshot.collected_at, payload, _now()))
            dropped = self._trim(conn)
            if dropped:
                log.warning("스풀 상한에 도달해 오래된 스냅샷 %d건을 삭제했다", dropped)

    def _trim(self, conn: sqlite3.Connection, *, rejected: bool = False) -> int:
        if rejected:
            before = (datetime.now(timezone.utc) - _REJECTED_RETENTION).isoformat()
            conn.execute("DELETE FROM rejected WHERE rejected_at < ?", (before,))
        table = "rejected" if rejected else "spool"
        age = "rejected_at" if rejected else "collected_at"
        size = "length(CAST(payload AS BLOB))" + (" + length(CAST(reason AS BLOB))" if rejected else "")
        statement = f"""DELETE FROM {table} WHERE id IN (
            SELECT id FROM (
                SELECT id, row_number() OVER by_newest AS rank, sum({size}) OVER by_newest AS bytes
                FROM {table} WINDOW by_newest AS (ORDER BY {age} DESC, id DESC)
            ) WHERE rank > ? OR bytes > ?
        )"""
        dropped = conn.execute(statement, (self._max, self._max_bytes)).rowcount
        conn.execute("PRAGMA incremental_vacuum(64)")
        return dropped

    def oldest(self, limit: int = 50) -> list[SpoolItem]:
        with self._connect() as conn:
            rows = conn.execute("SELECT id, payload FROM spool ORDER BY collected_at, id").fetchall()
        items: list[SpoolItem] = []
        for row_id, payload in rows:
            try:
                items.append(SpoolItem(row_id, Snapshot.from_dict(json.loads(payload))))
            except (ValueError, KeyError, TypeError):
                self.reject(row_id, "corrupt payload")
                continue
            if len(items) >= limit:
                break
        return items

    def delete(self, item_id: int) -> None:
        with self._connect() as conn, conn:
            conn.execute("DELETE FROM spool WHERE id = ?", (item_id,))

    def reject(self, item_id: int, reason: str) -> None:
        with self._connect() as conn, conn:
            conn.execute(
                "INSERT INTO rejected(collected_at, payload, reason, rejected_at) "
                "SELECT collected_at, payload, ?, ? FROM spool WHERE id = ?", (reason[:500], _now(), item_id))
            conn.execute("DELETE FROM spool WHERE id = ?", (item_id,))
            self._trim(conn, rejected=True)

    def count(self) -> int:
        with self._connect() as conn:
            return conn.execute("SELECT COUNT(*) FROM spool").fetchone()[0]

    def rejected_count(self) -> int:
        with self._connect() as conn:
            return conn.execute("SELECT COUNT(*) FROM rejected").fetchone()[0]
