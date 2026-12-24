from __future__ import annotations

from collections import Counter
from contextlib import contextmanager
from dataclasses import asdict
from threading import Lock
from typing import Iterator

from fastapi import APIRouter, Depends, Header, HTTPException

from swinventory.server.api.models import IngestSnapshot
from swinventory.server.auth import Access, Collector
from swinventory.server.services.ingest import IngestService, Reception


class HostTurns:
    """한 서버가 한꺼번에 차지하는 요청 수를 묶는다.

    같은 서버의 적재는 차례로 하고, 기다리는 요청은 스레드와 DB 연결을 쥐고 있다. 묶지 않으면 토큰 하나로 모두 차지해 서비스를 멈출 수 있다.
    """

    _AT_ONCE = 3  # 응답을 기다리다 끊고 다시 보낸 것까지는 받는다

    def __init__(self) -> None:
        self._lock = Lock()
        self._running: Counter[str] = Counter()

    @contextmanager
    def take(self, host_id: str) -> Iterator[None]:
        with self._lock:
            if self._running[host_id] >= self._AT_ONCE:
                raise HTTPException(429, "이 서버가 먼저 보낸 스냅샷을 처리하고 있습니다. 잠시 뒤 다시 보내세요.", headers={"Retry-After": "30"})
            self._running[host_id] += 1
        try:
            yield
        finally:
            with self._lock:
                self._running[host_id] -= 1
                if not self._running[host_id]:
                    del self._running[host_id]


def build_router(service: IngestService, access: Access) -> APIRouter:
    router = APIRouter(prefix="/v1")
    turns = HostTurns()

    @router.post("/ingest")
    def ingest(body: IngestSnapshot, collector: Collector = Depends(access.ingest),
               sent_at: str | None = Header(None, alias="X-Swinventory-Sent-At", description="보내는 순간에 본 보낸 서버의 시계(ISO-8601 UTC). "
                                            "보관했다가 다시 보낼 때도 보내는 순간이다. 시계가 틀린 서버를 알아내는 데 쓴다")) -> dict:
        if not collector.may_report(body.host_id):
            raise HTTPException(403, "이 호스트에 대한 수집 권한이 없습니다.")
        with turns.take(body.host_id):
            accepted = body.accept()
            return asdict(service.ingest(accepted.snapshot, Reception(accepted.truncated, sent_at, collector.token_id or None, collector.address[:64])))

    return router
