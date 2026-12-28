"""감사 기록 조회 API(관리자). 고치거나 지우는 길은 두지 않는다."""
from __future__ import annotations

import json
from contextlib import closing

from fastapi import APIRouter, Depends, Query, Response

from swinventory.server.api.csvutil import csv_response
from swinventory.server.api.params import FORMAT, DbInt, parse_time
from swinventory.server.auth import Access
from swinventory.server.repo.audit import AuditRepository

_CSV = ["id", "occurred_at", "actor_name", "actor_kind", "address", "action", "target_type", "target_id", "target_name", "detail"]


def build_router(repo: AuditRepository, access: Access) -> APIRouter:
    router = APIRouter(prefix="/v1")

    @router.get("/audit", dependencies=[Depends(access.admin)], response_model=None)
    def audit(q: str | None = Query(None, max_length=200, description="대상의 지금 이름이나 바뀐 내용의 일부, 또는 번호의 앞부분(대소문자 무시)"),
              actor: str | None = Query(None, max_length=200, description="바꾼 사람 이름의 일부(대소문자 무시)"),
              action: str | None = Query(None, max_length=64, description="동작 이름. host. 처럼 점으로 끝나면 그렇게 시작하는 동작 전부"),
              target_type: str | None = Query(None, max_length=32), target_id: str | None = Query(None, max_length=512),
              since: str | None = Query(None, max_length=64), until: str | None = Query(None, max_length=64, description="이 시각 전까지"),
              page: DbInt = 1, page_size: int = Query(50, ge=1, le=200), fmt: str = FORMAT) -> Response | dict:
        """관리자가 바꾼 내용. 최근 것부터 나온다."""
        where = {"q": q, "actor": actor, "action": action, "target_type": target_type, "target_id": target_id,
                 "since": parse_time(since, "since"), "until": parse_time(until, "until")}
        if fmt == "csv":
            with closing(repo.every_audit(**where)) as rows:
                return csv_response(({**row, "detail": json.dumps(row["detail"], ensure_ascii=False)} for row in rows), _CSV, "audit.csv")
        total, items = repo.list_audit(**where, offset=(page - 1) * page_size, limit=page_size)
        return {"items": items, "total": total, "page": page, "page_size": page_size}

    return router
