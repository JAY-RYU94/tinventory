from __future__ import annotations

from dataclasses import asdict

from fastapi import APIRouter, Depends, HTTPException

from swinventory.server.api.models import IngestSnapshot
from swinventory.server.auth import Access
from swinventory.server.services.ingest import FutureSnapshotError, IngestService


def build_router(service: IngestService, access: Access) -> APIRouter:
    router = APIRouter(prefix="/v1")

    @router.post("/ingest")
    def ingest(body: IngestSnapshot, allowed_host: str | None = Depends(access.ingest)) -> dict:
        if allowed_host is not None and allowed_host != body.host_id:
            raise HTTPException(403, "이 호스트에 대한 수집 권한이 없습니다.")
        try:
            return asdict(service.ingest(body.to_snapshot()))
        except FutureSnapshotError:
            raise HTTPException(422, "스냅샷 시각이 허용 범위보다 앞섭니다. 호스트 시계를 확인하세요.") from None

    return router
