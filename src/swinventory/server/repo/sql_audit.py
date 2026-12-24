"""감사 기록 SQL."""
from __future__ import annotations

import json
from typing import Any, Sequence

from sqlalchemy import func, insert, select

from swinventory.server.repo import schema as S
from swinventory.server.repo.audit import AuditRepository
from swinventory.server.repo.sql_base import SqlMethods
from swinventory.server.repo.sql_query import escape_like


class SqlAuditMethods(SqlMethods, AuditRepository):
    def add_audit(self, entries: Sequence[dict[str, Any]]) -> None:
        with self._conn(write=True) as c:
            c.execute(insert(S.audit_log), entries)

    def list_audit(self, *, actor: str | None = None, action: str | None = None, target_type: str | None = None,
                   target_id: str | None = None, since: str | None = None, until: str | None = None,
                   offset: int = 0, limit: int | None = 100) -> tuple[int, list[dict[str, Any]]]:
        t = S.audit_log
        where = []
        if actor:
            where.append(func.lower(t.c.actor_name).like(f"%{escape_like(actor.lower())}%", escape="\\"))
        if action:
            where.append(t.c.action.like(f"{escape_like(action)}%", escape="\\"))
        if target_type:
            where.append(t.c.target_type == target_type)
        if target_id:
            where.append(t.c.target_id == target_id)
        if since:
            where.append(t.c.occurred_at >= since)
        if until:
            where.append(t.c.occurred_at < until)
        with self._conn() as c:
            total = c.execute(select(func.count()).select_from(t).where(*where)).scalar_one()
            rows = c.execute(select(t).where(*where).order_by(t.c.id.desc()).offset(offset).limit(limit)).mappings()
            return total, [{**row, "detail": json.loads(row["detail"])} for row in rows]
