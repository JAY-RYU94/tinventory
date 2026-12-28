"""서버 작업의 실행 상태 SQL."""
from __future__ import annotations

import json
from typing import Any, Mapping

from sqlalchemy import case, or_, select, update

from swinventory.server.repo import schema as S
from swinventory.server.repo.jobs import JobRepository
from swinventory.server.repo.sql_base import SqlMethods
from swinventory.server.repo.sql_query import upsert


class SqlJobMethods(SqlMethods, JobRepository):
    def claim_job(self, name: str, owner: str, actor_name: str, at: str, stale_before: str, ahead_after: str | None = None) -> bool:
        t = S.job_runs
        started = dict(state="running", owner=owner, actor_name=actor_name[:200], started_at=at, heartbeat_at=at,
                       finished_at=None, detail="{}", error="")
        free = [t.c.state != "running", t.c.heartbeat_at < stale_before, *([t.c.heartbeat_at > ahead_after] if ahead_after else [])]
        with self._conn(write=True) as c:  # 문장 하나로 확인하고 차지한다. 확인과 갱신을 나누면 둘이 함께 시작한다
            failures = case((t.c.state == "running", t.c.failures + 1), else_=t.c.failures)  # 넘겨받는 실행은 끝내지 못한 것이다
            claimed = c.execute(upsert(c, t).values(name=name, **started).on_conflict_do_update(
                index_elements=["name"], set_={**started, "failures": failures},
                where=or_(*free)).returning(t.c.name))
            return claimed.first() is not None

    def _write(self, name: str, owner: str, **values: Any) -> bool:
        t = S.job_runs
        with self._conn(write=True) as c:
            return c.execute(update(t).where(t.c.name == name, t.c.owner == owner, t.c.state == "running").values(**values)).rowcount == 1

    def touch_job(self, name: str, owner: str, at: str, detail: Mapping[str, Any] | None = None) -> bool:
        progress = {} if detail is None else {"detail": json.dumps(detail, ensure_ascii=False)}
        return self._write(name, owner, heartbeat_at=at, **progress)

    def finish_job(self, name: str, owner: str, state: str, at: str, detail: Mapping[str, Any], error: str) -> bool:
        outcome = {"last_success_at": at, "failures": 0} if state == "ok" else {"failures": S.job_runs.c.failures + 1}
        return self._write(name, owner, state=state, finished_at=at, heartbeat_at=at, error=error[:500],
                           detail=json.dumps(detail, ensure_ascii=False), **outcome)

    def list_jobs(self) -> list[dict[str, Any]]:
        with self._conn() as c:
            rows = c.execute(select(S.job_runs).order_by(S.job_runs.c.name)).mappings()
            return [{**row, "detail": json.loads(row["detail"])} for row in rows]
