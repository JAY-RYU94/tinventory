"""감사 기록 SQL."""
from __future__ import annotations

import json
import re
from collections import defaultdict
from collections.abc import Callable, Iterator, Mapping, Sequence
from itertools import batched
from typing import Any

from sqlalchemy import ColumnElement, Connection, Select, String, case, cast, func, insert, select

from swinventory.server.repo import schema as S
from swinventory.server.repo.audit import AuditRepository
from swinventory.server.repo.sql_base import SqlMethods
from swinventory.server.repo.sql_query import escape_like, one_of, read_all

_PRODUCT, _BATCH = S.software_requests.c, S.software_request_batches.c
# 번호만으로는 알아볼 수 없는 대상의 번호와 이름. 신청 묶음은 어느 서버에 대한 것인지로 알아본다.
_NAMES: dict[str, tuple[ColumnElement[str], ColumnElement[str]]] = {
    "user": (S.users.c.id, S.users.c.username),
    "token": (S.access_tokens.c.id, S.access_tokens.c.name),
    "host": (S.hosts.c.host_id, S.hosts.c.hostname),
    "asset": (cast(S.assets.c.id, String), S.assets.c.asset_no),
    "software_request": (cast(_PRODUCT.id, String), _PRODUCT.name + case((_PRODUCT.version != "", " " + _PRODUCT.version), else_="")),
    "software_request_batch": (cast(_BATCH.id, String), select(S.hosts.c.hostname).where(S.hosts.c.host_id == _BATCH.host_id).scalar_subquery()),
}


def _finder(text: str) -> Callable[[str | None], bool]:
    """이 글자가 있는가(대소문자 무시).

    db1·dc01 처럼 16진수로만 된 이름은 서버·사용자·토큰의 번호(무작위 32자)에도 우연히 들어 있다.
    앞이나 뒤로 16진수가 여덟 글자 넘게 이어지면 번호로 보고, 번호는 첫머리가 맞은 것만 찾는다."""
    text = text.lower()
    if not re.fullmatch("[0-9]*[a-f][0-9a-f]*", text):
        return lambda value: text in (value or "").lower()
    pattern = re.compile(f"(?<![0-9a-f]){text}|(?<![0-9a-f-]{{8}}){text}(?![0-9a-f-]{{8}})")
    return lambda value: pattern.search((value or "").lower()) is not None


def _mentioned(conn: Connection, stmt: Select, text: str) -> Iterator[int]:
    """대상의 번호나 지금 이름, 남겨 둔 값에 이 글자가 있는 기록의 번호. 값과 이름의 일부는 암호문이라 읽은 뒤에 견준다."""
    t, has = S.audit_log.c, _finder(text)
    in_detail = _finder(json.dumps(text, ensure_ascii=False)[1:-1])    # detail 은 JSON 이라 따옴표와 역슬래시의 표기가 다르다
    named = {kind: {number for number, name in conn.execute(select(*columns)) if has(name)} for kind, columns in _NAMES.items()}
    for row in conn.execute(stmt.with_only_columns(t.id, t.target_type, t.target_id, t.detail), execution_options={"yield_per": 1000}):
        if has(row.target_id) or row.target_id in named.get(row.target_type, ()) or in_detail(row.detail):
            yield row.id


def _named(conn: Connection, rows: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """대상이 지금 쓰는 이름을 붙인다."""
    targets = defaultdict(set)
    for row in rows:
        targets[row["target_type"]].add(row["target_id"])
    names = {(kind, target): name for kind, (number, shown) in _NAMES.items() if kind in targets
             for target, name in conn.execute(select(number, shown).where(one_of(number, targets[kind])))}
    return [{**row, "detail": json.loads(row["detail"]), "target_name": names.get((row["target_type"], row["target_id"]))} for row in rows]


class SqlAuditMethods(SqlMethods, AuditRepository):
    def add_audit(self, entries: Sequence[dict[str, Any]]) -> None:
        with self._conn(write=True) as c:
            c.execute(insert(S.audit_log), entries)

    @staticmethod
    def _audit(actor: str | None, action: str | None, target_type: str | None, target_id: str | None,
               since: str | None, until: str | None) -> Select:
        t = S.audit_log
        where = []
        if actor:
            where.append(func.lower(t.c.actor_name).like(f"%{escape_like(actor.lower())}%", escape="\\"))
        if action:
            where.append(t.c.action.like(f"{escape_like(action)}%", escape="\\") if action.endswith(".") else t.c.action == action)
        if target_type:
            where.append(t.c.target_type == target_type)
        if target_id:
            where.append(t.c.target_id == target_id)
        if since:
            where.append(t.c.occurred_at >= since)
        if until:
            where.append(t.c.occurred_at < until)
        return select(t).where(*where)

    def list_audit(self, *, q: str | None = None, actor: str | None = None, action: str | None = None, target_type: str | None = None,
                   target_id: str | None = None, since: str | None = None, until: str | None = None,
                   offset: int = 0, limit: int = 100) -> tuple[int, list[dict[str, Any]]]:
        stmt, newest = self._audit(actor, action, target_type, target_id, since, until), S.audit_log.c.id.desc()
        with self._snapshot() as c:
            if q:
                ids = list(_mentioned(c, stmt.order_by(newest), q))
                page = select(S.audit_log).where(S.audit_log.c.id.in_(ids[offset:offset + limit])).order_by(newest)
                return len(ids), _named(c, c.execute(page).mappings().all())
            total = c.execute(stmt.with_only_columns(func.count(), maintain_column_froms=True)).scalar_one()
            return total, _named(c, c.execute(stmt.order_by(S.audit_log.c.id.desc()).offset(offset).limit(limit)).mappings().all())

    def every_audit(self, *, q: str | None = None, actor: str | None = None, action: str | None = None, target_type: str | None = None,
                    target_id: str | None = None, since: str | None = None, until: str | None = None) -> Iterator[dict[str, Any]]:
        stmt = self._audit(actor, action, target_type, target_id, since, until).order_by(S.audit_log.c.id.desc())
        with self._snapshot() as c:
            if q:
                for ids in batched(list(_mentioned(c, stmt, q)), 1000):
                    yield from _named(c, c.execute(select(S.audit_log).where(S.audit_log.c.id.in_(ids)).order_by(S.audit_log.c.id.desc())).mappings().all())
                return
            for rows in batched(read_all(c, stmt), 1000):
                yield from _named(c, rows)
