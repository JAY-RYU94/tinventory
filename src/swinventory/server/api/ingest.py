from __future__ import annotations

from dataclasses import asdict

from fastapi import APIRouter, Depends, Header, HTTPException

from swinventory.server.api.models import IngestSnapshot
from swinventory.server.auth import Access, Collector
from swinventory.server.services.ingest import IngestService, Reception


def build_router(service: IngestService, access: Access) -> APIRouter:
    router = APIRouter(prefix="/v1")

    @router.post("/ingest")
    def ingest(body: IngestSnapshot, collector: Collector = Depends(access.ingest),
               sent_at: str | None = Header(None, alias="X-Swinventory-Sent-At", description="보내는 순간에 본 보낸 서버의 시계(ISO-8601 UTC). "
                                            "보관했다가 다시 보낼 때도 보내는 순간이다. 시계가 틀린 서버를 알아내는 데 쓴다")) -> dict:
        if not collector.may_report(body.host_id):
            raise HTTPException(403, "이 호스트에 대한 수집 권한이 없습니다.")
        accepted = body.accept()
        return asdict(service.ingest(accepted.snapshot, Reception(accepted.truncated, sent_at, collector.token_id or None, collector.address[:64])))

    return router
