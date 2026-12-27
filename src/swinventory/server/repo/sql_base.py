"""영역별 SQL 구현이 공유하는 연결과 트랜잭션."""
from __future__ import annotations

import threading
from abc import ABC
from contextlib import contextmanager
from contextvars import ContextVar
from copy import copy
from typing import Any, Callable, Collection, Hashable, Iterable, Iterator, Self

from sqlalchemy import ColumnElement, Connection, Engine, select, text, true, update

from swinventory.server.repo import schema as S
from swinventory.server.repo.db_errors import translated
from swinventory.server.repo.sql_query import one_of


class SqlMethods(ABC):
    """연결 하나와 재진입 가능한 트랜잭션을 제공한다. 영역별 클래스는 이것과 자기 계약을 상속한다."""

    _visible: frozenset[str] | None = None  # 볼 수 있는 서버. None 이면 모두다

    def __init__(self, engine: Engine):
        self._engine = engine
        self._auth_thread_lock = threading.RLock()
        self._tx: ContextVar[Connection | None] = ContextVar(f"inventory_tx_{id(self)}", default=None)
        self._unlimited: ContextVar[bool] = ContextVar(f"inventory_unlimited_{id(self)}", default=False)
        self._kept: ContextVar[dict[Hashable, Any] | None] = ContextVar(f"inventory_kept_{id(self)}", default=None)

    def visible_to(self, host_ids: Collection[str]) -> Self:
        view = copy(self)  # 연결과 진행 중인 트랜잭션은 함께 쓴다
        view._visible = frozenset(host_ids)
        return view

    def _seen(self, host_id: ColumnElement[str]) -> ColumnElement[bool]:
        """볼 수 있는 서버의 행인가. 서버에 딸린 표를 여러 서버에 걸쳐 읽는 쿼리는 모두 이 조건을 단다."""
        return true() if self._visible is None else one_of(host_id, self._visible)

    def _refuse_narrowed(self) -> None:
        if self._visible is not None:
            raise RuntimeError("범위를 좁힌 저장소로는 자료를 바꿀 수 없다")

    @contextmanager
    def transaction(self) -> Iterator[None]:
        self._refuse_narrowed()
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
        if write:
            self._refuse_narrowed()
        active = self._tx.get()
        if active is not None:
            yield active
            return
        with translated(), (self._engine.begin() if write else self._engine.connect()) as conn:
            self._lift_time_limit(conn)
            yield conn

    @staticmethod
    def _lock_hosts(c: Connection, host_ids: Iterable[str]) -> set[str]:
        """호스트에 딸린 것을 바꾸는 트랜잭션이 맨 먼저 부른다. 모두 같은 순서로 잠가야 서로 기다리다 교착에 빠지지 않는다.

        잠근 호스트를 돌려준다. 없는 호스트와 기다리는 사이 지워진 호스트는 빠진다."""
        h = S.hosts
        wanted = one_of(h.c.host_id, host_ids)
        if c.dialect.name == "sqlite":  # 행 잠금이 없다. 읽기 전에 DB 의 쓰기 잠금을 잡아 둔다
            c.execute(update(h).where(wanted).values(last_seen=h.c.last_seen))
        return set(c.scalars(select(h.c.host_id).where(wanted).order_by(h.c.host_id).with_for_update()))

    @contextmanager
    def _snapshot(self) -> Iterator[Connection]:
        """쿼리 여러 개로 나눠 읽는 동안 다른 트랜잭션이 저장해도 모두 같은 시점의 자료를 본다. transaction() 안에서는 그 트랜잭션을 따른다."""
        with self._conn() as conn:
            if self._tx.get() is None:
                # SQLite 드라이버는 쓰기 전에만 트랜잭션을 연다. 인메모리 DB 는 연결이 하나뿐이라, 이미 열려 있어도 되는 SAVEPOINT 를 쓴다.
                conn.exec_driver_sql("SAVEPOINT snapshot" if conn.dialect.name == "sqlite" else "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            yield conn

    @contextmanager
    def snapshot(self) -> Iterator[None]:
        with self._snapshot() as conn:
            token, kept = self._tx.set(conn), self._kept.set({})
            try:
                yield
            finally:
                self._kept.reset(kept)
                self._tx.reset(token)

    def _once[T](self, key: Hashable, make: Callable[[], T]) -> T:
        """snapshot() 안에서는 처음 만든 것을 다시 쓴다. 그동안 자료가 바뀌지 않는다. 밖에서는 부를 때마다 만든다."""
        kept = self._kept.get()
        if kept is None:
            return make()
        if key not in kept:
            kept[key] = make()
        return kept[key]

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
