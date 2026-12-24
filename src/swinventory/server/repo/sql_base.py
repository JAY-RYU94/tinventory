"""영역별 SQL 구현이 공유하는 연결과 트랜잭션."""
from __future__ import annotations

import threading
from abc import ABC
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Iterator

from sqlalchemy import Connection, Engine, select, text

from swinventory.server.repo.db_errors import translated


class SqlMethods(ABC):
    """연결 하나와 재진입 가능한 트랜잭션을 제공한다. 영역별 클래스는 이것과 자기 계약을 상속한다."""

    def __init__(self, engine: Engine):
        self._engine = engine
        self._auth_thread_lock = threading.RLock()
        self._tx: ContextVar[Connection | None] = ContextVar(f"inventory_tx_{id(self)}", default=None)
        self._unlimited: ContextVar[bool] = ContextVar(f"inventory_unlimited_{id(self)}", default=False)

    @contextmanager
    def transaction(self) -> Iterator[None]:
        if self._tx.get() is not None:
            yield
            return
        with translated(), self._engine.begin() as conn:  # 롤백된 뒤에 도메인 예외로 바꿔 호출자가 재시도를 판단하게 한다
            self._lift_time_limit(conn)
            token = self._tx.set(conn)
            try:
                yield
            finally:
                self._tx.reset(token)

    @contextmanager
    def _conn(self, write: bool = False) -> Iterator[Connection]:
        active = self._tx.get()
        if active is not None:
            yield active
            return
        with translated(), (self._engine.begin() if write else self._engine.connect()) as conn:
            self._lift_time_limit(conn)
            yield conn

    @contextmanager
    def without_time_limit(self) -> Iterator[None]:
        token = self._unlimited.set(True)
        try:
            yield
        finally:
            self._unlimited.reset(token)

    def _lift_time_limit(self, conn: Connection) -> None:
        if self._unlimited.get() and conn.dialect.name == "postgresql":
            conn.execute(text("SET LOCAL statement_timeout = 0"))  # 이 트랜잭션에만 적용된다

    def ping(self) -> None:
        with self._conn() as c:
            c.execute(select(1))
