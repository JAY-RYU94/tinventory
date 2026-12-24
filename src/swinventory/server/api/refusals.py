"""거절한 수집 요청. 토큰이 끊긴 에이전트를 수집 끊김으로 보이기 전에 찾는다."""
from __future__ import annotations

from dataclasses import asdict

from fastapi import APIRouter, Depends

from swinventory.server.auth import Access
from swinventory.server.refusals import RefusedReports
from swinventory.server.repo.base import InventoryRepository

MAX_SHOWN = 200


def build_router(repo: InventoryRepository, refused: RefusedReports, access: Access) -> APIRouter:
    router = APIRouter(prefix="/v1")

    @router.get("/ingest/refused", dependencies=[Depends(access.admin)])
    def refused_reports() -> dict:
        """이 서버 프로세스가 최근에 거절한 에이전트. 마지막에 거절한 것부터 200개. 그 서버의 수집을 다시 받거나 수집 끊김 기준 시간이 지나면 사라진다."""
        found = refused.recent()
        shown = found[:MAX_SHOWN]
        names = repo.hostnames({refusal.host_id for refusal in shown if refusal.host_id})
        return {"total": len(found), "items": [{**asdict(refusal), "hostname": names.get(refusal.host_id)} for refusal in shown]}

    return router
