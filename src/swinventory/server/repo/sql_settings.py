"""관리 설정과 AI 리포트 SQL."""
from __future__ import annotations

import json
from typing import Any

from sqlalchemy import delete, insert, select, update

from swinventory.server.repo import schema as S
from swinventory.server.repo.settings import SettingRepository
from swinventory.server.repo.sql_base import SqlMethods


class SqlSettingMethods(SqlMethods, SettingRepository):
    def get_setting(self, key: str) -> str | None:
        with self._conn() as c:
            row = c.execute(select(S.app_settings.c.value).where(S.app_settings.c.key == key)).first()
        return row[0] if row else None

    def set_setting(self, key: str, value: str, at: str) -> None:
        t = S.app_settings
        with self._conn(write=True) as c:
            if c.execute(update(t).where(t.c.key == key).values(value=value, updated_at=at)).rowcount == 0:
                c.execute(insert(t).values(key=key, value=value, updated_at=at))

    def replace_setting(self, key: str, expected: str | None, value: str, at: str) -> bool:
        table = S.app_settings
        with self._conn(write=True) as connection:
            if expected is None:
                if connection.dialect.name == "postgresql":
                    from sqlalchemy.dialects.postgresql import insert as insert_if_absent
                else:
                    from sqlalchemy.dialects.sqlite import insert as insert_if_absent
                statement = (insert_if_absent(table).values(key=key, value=value, updated_at=at)
                             .on_conflict_do_nothing(index_elements=[table.c.key]))
            else:
                statement = (update(table).where(table.c.key == key, table.c.value == expected)
                             .values(value=value, updated_at=at))
            return connection.execute(statement.returning(table.c.key)).scalar_one_or_none() is not None

    def add_report(self, created_at: str, model: str, markdown: str, facts: dict[str, Any],
                   prompt_tokens: int | None, completion_tokens: int | None) -> int:
        with self._conn(write=True) as c:
            res = c.execute(insert(S.reports).values(
                created_at=created_at, model=model, markdown=markdown, facts=json.dumps(facts, ensure_ascii=False),
                prompt_tokens=prompt_tokens, completion_tokens=completion_tokens))
            return int(res.inserted_primary_key[0])

    def delete_report(self, report_id: int) -> bool:
        with self._conn(write=True) as c:
            return c.execute(delete(S.reports).where(S.reports.c.id == report_id)).rowcount > 0

    def list_reports(self, limit: int = 50) -> list[dict[str, Any]]:
        r = S.reports
        with self._conn() as c:
            rows = c.execute(select(r.c.id, r.c.created_at, r.c.model, r.c.prompt_tokens, r.c.completion_tokens)
                             .order_by(r.c.id.desc()).limit(limit)).mappings().all()
        return [dict(x) for x in rows]

    def get_report(self, report_id: int) -> dict[str, Any] | None:
        with self._conn() as c:
            row = c.execute(select(S.reports).where(S.reports.c.id == report_id)).mappings().first()
        if row is None:
            return None
        d = dict(row)
        d["facts"] = json.loads(d["facts"])
        return d
