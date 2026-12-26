"""민감한 열을 암호문으로 맞추고 유지한다.

서버를 시작할 때(settle) 모델은 암호화한다고 적었지만 DB 에는 아직 평문인 열을 암호화한다. 어느 열까지 마쳤는지는
data_protection_state 에 남으므로, 나중에 암호화하는 열을 더해도 다음 시작 때 그 열만 처리한다.
키를 바꾼 뒤 이전 키로 된 값을 지금 키로 옮기는 일은 sql_protection.py 가 한다.
"""
from __future__ import annotations

import json
import logging
from abc import ABC, abstractmethod
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import Column, ColumnElement, Connection, Table, Text, bindparam, select, tuple_, type_coerce, update

from swinventory.server.repo import schema as S
from swinventory.server.repo.crypto import DataKeys, EncryptedText, keys_of
from swinventory.server.secrets import SecretError

log = logging.getLogger("swinventory.server")
PAGE = 1_000
ENCRYPTED: tuple[tuple[Table, tuple[Column, ...]], ...] = tuple(
    (table, found) for table in S.metadata.sorted_tables if (found := tuple(c for c in table.columns if isinstance(c.type, EncryptedText))))
Row = Mapping[str, Any]


@dataclass
class Reencrypted:
    count: int = 0
    unreadable: set[str] = field(default_factory=set)  # 어느 키로도 읽지 못해 그대로 둔 값이 있는 열


class ProtectionRepository(ABC):
    @abstractmethod
    def reencrypt(self) -> Reencrypted:
        """이전 키로 암호화한 값을 지금 키로 옮긴다. 조금씩 커밋하므로 transaction() 안에서 부르지 않는다. 여러 번 불러도 된다."""


def name_of(column: Column) -> str:
    return f"{column.table.name}.{column.name}"


def check(conn: Connection) -> None:
    """DB 의 값을 읽을 수 없는 키면 SecretError. 그대로 띄우면 화면이 실패하고 새 값이 다른 키로 섞여 들어간다."""
    keys, stored = keys_of(conn.dialect), conn.scalar(select(S.data_protection_state.c.key_check))
    if stored is not None and keys is None:
        raise SecretError("암호화된 DB 데이터에는 SWINV_SECRET_KEY 또는 키 파일이 필요하다")
    if stored is not None and keys is not None and not keys.knows(stored):
        raise SecretError("DB 데이터 암호화 키가 다르다. 기존 키를 복원해야 한다. 키를 바꾸는 중이면 이전 키를 SWINV_SECRET_KEY_PREVIOUS 에 적는다")


def settle(conn: Connection, *, convert: bool = True) -> None:
    """평문으로 남은 열을 암호화한다."""
    keys, t = keys_of(conn.dialect), S.data_protection_state
    state = conn.execute(select(t)).mappings().first()
    if keys is None:
        return
    done = set(json.loads(state["columns"])) if state else set()
    todo = [(table, left) for table, columns in ENCRYPTED if (left := [c for c in columns if name_of(c) not in done])]
    if not todo:
        return
    if not convert:
        raise SecretError("이 DB 에는 아직 암호화하지 않은 자료가 있습니다. 이 버전의 서버를 먼저 한 번 시작하세요.")
    key_check, changed = state["key_check"] if state else keys.check, 0
    for table, columns in todo:
        after: Row | None = None
        while rows := read_page(conn, table, columns, after):
            count, complete = write_page(conn, table, columns, rows, lambda _, value: _protected(keys, value))
            if count and not changed:
                log.info("DB 의 민감한 값을 암호화하는 중입니다. 변경 이력이 많으면 몇 분 걸리고, 끝날 때까지 서버가 응답하지 않습니다. 멈추면 다음 시작 때 처음부터 다시 합니다.")
            changed += count
            after = rows[-1] if complete else after
    if name_of(S.assets.c.asset_no) not in done:
        set_asset_keys(conn, keys, key_check)
    values = {"key_check": key_check, "columns": json.dumps(sorted(name_of(c) for _, columns in ENCRYPTED for c in columns))}
    conn.execute(update(t).values(values) if state else t.insert().values(id=1, **values))
    if (changed or state) and conn.dialect.name == "sqlite":    # state: 앞선 버전이 암호화만 하고 파일을 다시 쓰지 않았을 수 있다
        conn.exec_driver_sql("PRAGMA user_version = 1")  # 파일의 빈 자리에 평문이 남았다. 이 표시도 변환과 함께 저장되고 forget_plaintext 가 지운다


def forget_plaintext(conn: Connection) -> None:
    """SQLite 는 덮어쓴 값을 파일의 빈 자리에 남긴다. 파일을 다시 써서 지운다. 끝내지 못했으면(죽거나 자리가 모자라면) 다음에 다시 한다."""
    if conn.exec_driver_sql("PRAGMA user_version").scalar():
        conn.exec_driver_sql("VACUUM")
        conn.exec_driver_sql("PRAGMA user_version = 0")


def _protected(keys: DataKeys, value: str) -> str:
    """이미 암호문이면 그대로. 앞머리만 우연히 같은 평문은 풀리지 않으므로 암호화한다."""
    try:
        opened = keys.reveal(value)
    except SecretError:
        opened = value
    return keys.protect(value) if opened == value else value


def _raw(column: Column) -> ColumnElement[Any]:
    """풀지 않은 저장값."""
    return type_coerce(column, Text) if isinstance(column.type, EncryptedText) else column


def read_page(conn: Connection, table: Table, columns: Sequence[Column], after: Row | None) -> Sequence[Row]:
    """기본키의 순서로 다음 묶음을 푼 값이 아니라 저장된 그대로 읽는다. 호스트에 딸린 행이면 host_id 도 함께 온다."""
    key = list(table.primary_key.columns)
    owner = [table.c.host_id] if "host_id" in table.c else []
    page = select(*(_raw(c).label(c.name) for c in dict.fromkeys((*key, *columns, *owner)))).order_by(*map(_raw, key)).limit(PAGE)
    if after is not None:
        page = page.where(tuple_(*map(_raw, key)) > tuple_(*(after[c.name] for c in key)))
    return conn.execute(page).mappings().all()


def write_page(conn: Connection, table: Table, columns: Sequence[Column], rows: Sequence[Row], change: Callable[[Column, str], str]) -> tuple[int, bool]:
    """값을 바꿔 쓰고 (바꾸려 한 값의 수, 모든 행을 썼는가)를 돌려준다. 읽은 뒤 다른 트랜잭션이 바꾼 행은 건드리지 않는다.
    그 트랜잭션이 한 열만 새로 썼을 수 있으므로, 쓰지 못한 행이 있으면 다음 묶음으로 넘어가지 말고 같은 묶음을 다시 읽는다."""
    named = list(dict.fromkeys((*table.primary_key.columns, *columns)))
    params, changed = [], 0
    for row in rows:
        new = {c.name: change(c, row[c.name]) if row[c.name] else row[c.name] for c in columns}
        if differing := sum(new[c.name] != row[c.name] for c in columns):
            changed += differing
            params.append({f"old_{c.name}": row[c.name] for c in named} | {f"new_{name}": value for name, value in new.items()})
    if not params:
        return 0, True
    written = conn.execute(update(table).where(*map(_as_read, named)).values({c: bindparam(f"new_{c.name}", type_=Text) for c in columns}), params)
    return changed, written.rowcount == len(params)


def _as_read(column: Column) -> ColumnElement[bool]:
    """읽은 뒤로 그대로인가. 기본키는 = 로 견준다: PostgreSQL 은 IS NOT DISTINCT FROM 에 색인을 쓰지 않아 행마다 표 전체를 훑는다."""
    stored = _raw(column)
    old = bindparam(f"old_{column.name}", type_=stored.type)
    return stored == old if column.primary_key else stored.is_not_distinct_from(old)


def set_asset_keys(conn: Connection, keys: DataKeys, check: str) -> None:
    a = S.assets
    if rows := conn.execute(select(a.c.id, a.c.asset_no)).all():
        conn.execute(update(a).where(a.c.id == bindparam("b_id")).values(asset_no_key=bindparam("b_key")),
                     [{"b_id": row.id, "b_key": keys.asset_no_key(row.asset_no, check)} for row in rows])
