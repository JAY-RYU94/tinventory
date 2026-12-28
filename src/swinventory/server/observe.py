"""답을 보낸 요청을 지켜보는 자리. 접근 로그·지표·거절 기록이 RequestObserver 를 구현한다."""
from __future__ import annotations

import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Callable, Sequence

from fastapi import Request
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from swinventory.server.auth import Sender, client_address
from swinventory.server.middleware import HttpMiddleware

CLOSED = 499  # 답을 받기 전에 상대가 연결을 끊었다. nginx 가 쓰는 번호다


@dataclass(frozen=True)
class Served:
    """끝난 요청 하나."""

    method: str
    path: str             # 쿼리를 뺀 경로. 보낸 쪽이 정하는 값이다
    route: str | None      # 요청을 맡은 API 의 경로 틀(/v1/hosts/{host_id}). 정적 파일이거나 없는 주소이면 None
    status: int
    seconds: float
    address: str
    credentials: bool      # 토큰을 보냈는가. 값은 담지 않는다
    sender: Sender | None  # 그 토큰의 주인. 보내지 않았거나 모르는 토큰이면 None


class RequestObserver(ABC):
    @abstractmethod
    def served(self, request: Served) -> None:
        """답을 보낸 뒤 이벤트 루프에서 부른다. DB 나 네트워크를 기다리면 모든 요청이 멈춘다."""


class ObserverMiddleware(HttpMiddleware):
    """어느 층이 답했든 빠지지 않게 가장 바깥에 둔다."""

    def __init__(self, app: ASGIApp, observers: Sequence[RequestObserver], route_of: Callable[[Scope], str | None]):
        super().__init__(app)
        self._observers, self._route_of = observers, route_of

    async def handle(self, request: Request, receive: Receive, send: Send) -> None:
        started, status = time.perf_counter(), CLOSED

        async def watch(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
            await send(message)

        try:
            await self.app(request.scope, receive, watch)
        finally:
            # 접속 주소와 토큰의 주인, 라우트는 안쪽 층이 알아내 scope 에 적는다. 끝난 뒤에 읽어야 한다
            scope = request.scope
            served = Served(method=scope["method"], path=scope["path"], route=self._route_of(scope), status=status,
                            seconds=time.perf_counter() - started, address=client_address(request),
                            credentials="authorization" in request.headers, sender=getattr(request.state, "sender", None))
            for observer in self._observers:
                observer.served(served)
