"""감시 도구가 읽어 가는 지표."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Response

from swinventory.server.auth import Access
from swinventory.server.metrics import CONTENT_TYPE, FleetMetrics, RequestMetrics


def build_router(fleet: FleetMetrics, requests: RequestMetrics, access: Access) -> APIRouter:
    router = APIRouter(tags=["ops"])

    @router.get("/metrics", dependencies=[Depends(access.read)], response_class=Response,
                responses={200: {"content": {"text/plain": {}}, "description": "Prometheus 텍스트 형식"}})
    def metrics() -> Response:
        """Prometheus 가 읽는 지표. 서버의 상태는 개요와 같은 값이고 30초마다 새로 센다. 요청 수는 이 프로세스가 받은 것이다."""
        return Response("\n".join([*fleet.render(), *requests.render()]) + "\n", media_type=CONTENT_TYPE)

    return router
