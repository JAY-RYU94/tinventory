"""요청 경계(ASGI): 앱이 본문을 보기 전에 하는 검사와, 모든 응답에 붙는 머리글.

검사는 HTTPException 을 던진다. 그것을 응답으로 바꾸는 층이 바깥에 있어야 한다(조립 순서는 app.py).
"""
from __future__ import annotations

import json
import logging
import re
import time
from abc import ABC, abstractmethod
from contextlib import nullcontext
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address, ip_network
from typing import Collection, Iterable, Mapping
from uuid import uuid4

import anyio
from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from swinventory.common.net import parse_ip
from swinventory.server.auth import Authenticator, client_address
from swinventory.server.sender_limits import SenderLimits, refuse_dense

log = logging.getLogger("swinventory.server")
KIB, MIB = 1024, 1024 * 1024
CALLER_MAX_AGE = 2.0  # 본문을 이보다 오래 받았으면 토큰을 다시 확인한다(초)
LINGER_SECONDS = 5.0  # 거절한 뒤 아직 오고 있는 본문을 받아서 버리는 시간
BROKEN_TEXT = "본문에 깨진 문자가 있습니다. 그 글자를 지우고 다시 입력하세요. API 로 보냈다면 UTF-8 로 적은 JSON 인지 확인하세요."
_SURROGATE = re.compile(rb"\\u[dD][89a-fA-F]")


def _is_api(path: str) -> bool:
    return path.startswith("/v1/") or path in ("/mcp", "/mcp/", "/metrics")


def _may_have_body(request: Request) -> bool:
    return (request.method not in ("GET", "HEAD", "OPTIONS")
            or "content-length" in request.headers or "transfer-encoding" in request.headers)


def _has_broken_text(body: bytes) -> bool:
    """UTF-8 로 쓸 수 없는 글자(짝이 없는 대체 문자)가 있는가. 그런 글자는 DB·비밀번호 계산·응답 어디서든 예외가 된다."""
    try:
        body.decode()
        if _SURROGATE.search(body):
            json.dumps(json.loads(body), ensure_ascii=False).encode()
    except UnicodeError:
        return True
    except (ValueError, RecursionError):
        return False  # JSON 이 아니다. 라우트가 거절한다
    return b"\x00" in body  # UTF-16·32 로 적은 JSON 이다. 받으면 위의 검사를 비켜 간다


def _refuse_broken_text(body: bytes) -> None:
    if _has_broken_text(body):
        raise HTTPException(422, BROKEN_TEXT)


def _headers_of(message: Message) -> MutableHeaders:
    message.setdefault("headers", [])
    return MutableHeaders(scope=message)


class HttpMiddleware(ABC):
    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            await self.handle(Request(scope), receive, send)
        else:
            await self.app(scope, receive, send)

    @abstractmethod
    async def handle(self, request: Request, receive: Receive, send: Send) -> None: ...


class SecurityHeadersMiddleware(HttpMiddleware):
    """화면(정적 파일)과 API 응답에 보안 머리글과 캐시 정책을 붙인다. 에이전트가 보낸 문자열은 신뢰하지 않는다."""

    _COMMON = {"X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY"}
    _CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
    _DOCS_CSP = "frame-ancestors 'none'"  # Swagger UI 는 CDN 스크립트를 쓴다

    def __init__(self, app: ASGIApp, docs_paths: Collection[str | None]):
        super().__init__(app)
        self._docs_paths = docs_paths

    async def handle(self, request: Request, receive: Receive, send: Send) -> None:
        path = request.scope["path"]

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = _headers_of(message)
                headers.update(self._COMMON)
                headers["Content-Security-Policy"] = self._DOCS_CSP if path in self._docs_paths else self._CSP
                if _is_api(path):
                    headers["Cache-Control"] = "no-store"
                else:
                    headers.setdefault("Cache-Control", "no-cache")  # 새로 배포한 화면을 바로 쓰도록 매번 ETag 를 확인하게 한다
            await send(message)

        await self.app(request.scope, receive, send_with_headers)


class LingeringCloseMiddleware(HttpMiddleware):
    """본문을 다 받지 않고 답한 연결은 닫는다. 열어 두면 남은 본문을 한 바이트씩 보내는 것만으로 연결을 계속 잡을 수 있다.

    바로 닫지는 않는다. 아직 보내던 쪽은 응답 대신 연결 오류를 보므로, 에이전트가 거절(401·413)을 네트워크 장애로 안다."""

    async def handle(self, request: Request, receive: Receive, send: Send) -> None:
        unread = _may_have_body(request)

        async def receive_and_track() -> Message:
            nonlocal unread
            message = await receive()
            unread = message.get("more_body", False)
            return message

        async def send_and_close(message: Message) -> None:
            if unread and message["type"] == "http.response.start":
                _headers_of(message)["Connection"] = "close"
            elif unread and message["type"] == "http.response.body" and not message.get("more_body", False):
                await send({**message, "more_body": True})
                with anyio.move_on_after(LINGER_SECONDS):
                    while unread:
                        await receive_and_track()
                message = {"type": "http.response.body"}
            await send(message)

        await self.app(request.scope, receive_and_track, send_and_close)


class UnexpectedErrorMiddleware(HttpMiddleware):
    """처리하지 못한 예외. 원인은 로그에만 남기고 응답에는 그 기록을 찾을 번호만 준다."""

    async def handle(self, request: Request, receive: Receive, send: Send) -> None:
        answering = False

        async def watch(message: Message) -> None:
            nonlocal answering
            answering = True
            await send(message)

        try:
            await self.app(request.scope, receive, watch)
        except Exception:
            if answering:
                raise  # 이미 보낸 응답은 고칠 수 없다. 웹 서버가 원인을 적고 연결을 끊어, 받는 쪽이 잘린 줄 알게 한다
            number = uuid4().hex[:12]
            log.exception("오류 %s: %s %s", number, request.method, request.scope["path"])
            answer = JSONResponse({"detail": f"서버에서 예상하지 못한 오류가 났습니다. 다시 해도 같으면 관리자에게 오류 번호 {number} 를 알려 주세요.",
                                   "code": "unexpected", "error_id": number}, 500)
            await answer(request.scope, receive, send)


def _address(text: str) -> IPv4Address | IPv6Address | None:
    """'주소'·'IPv4:포트'·'[IPv6]:포트' 의 주소. 프록시마다 적는 모양이 다르다. 주소가 아니면('unknown' 등) None."""
    host = text.strip()
    if host.startswith("["):
        host = host[1:].partition("]")[0]
    elif host.count(":") == 1:
        host = host.partition(":")[0]
    try:
        return parse_ip(host)
    except ValueError:
        return None


class TrustedProxyMiddleware(HttpMiddleware):
    """믿는 프록시가 전한 접속 주소와 https 여부를 쓴다. 같은 접속자는 늘 같은 글자의 주소로 적는다(횟수 제한과 기록의 단위)."""

    def __init__(self, app: ASGIApp, trusted: Iterable[str]):
        super().__init__(app)
        self._trusted = [ip_network(each) for each in trusted]
        self._unlisted_seen = False

    def _trusts(self, address: IPv4Address | IPv6Address | None) -> bool:
        return address is not None and any(address in network for network in self._trusted)

    def _origin(self, proxy: IPv4Address | IPv6Address, forwarded: list[str]) -> IPv4Address | IPv6Address:
        """오른쪽부터 읽어 처음 만나는, 믿지 않는 주소. 그 왼쪽은 접속자가 지어낼 수 있다."""
        origin = proxy
        for entry in reversed(",".join(forwarded).split(",")):
            if (address := _address(entry)) is None:
                break
            origin = address
            if not self._trusts(address):
                break
        return origin

    async def handle(self, request: Request, receive: Receive, send: Send) -> None:
        scope, peer, forwarded = request.scope, client_address(request), request.headers.getlist("x-forwarded-for")
        address = _address(peer)
        if self._trusts(address):
            address = self._origin(address, forwarded)
            scheme = request.headers.getlist("x-forwarded-proto")[-1:]
            if scheme in (["http"], ["https"]):
                scope["scheme"] = scheme[0]
        elif forwarded and not self._unlisted_seen:
            self._unlisted_seen = True
            log.warning("%s 에서 X-Forwarded-For 머리글이 왔습니다. 이 주소가 프록시라면 SWINV_TRUSTED_PROXIES 에 적으세요. 적지 않으면 모든 사용자가 "
                        "이 주소에서 접속한 것으로 보여 로그인 횟수 제한을 나눠 씁니다. 프록시가 아니면 고칠 것이 없습니다.", address or peer)
        if address is not None:
            scope["client"] = (str(address), 0)
        await self.app(scope, receive, send)


class RejectNulMiddleware(HttpMiddleware):
    """경로·쿼리에 NUL(%00)이 있으면 400. PostgreSQL 은 NUL 이 든 문자열 파라미터를 거부해 500 이 되고,
    입력 하나하나를 라우트마다 정제하기보다 경계에서 한 번에 막는 편이 빠짐이 없다. 경로에는 줄바꿈도 받지 않는다."""

    async def handle(self, request: Request, receive: Receive, send: Send) -> None:
        target = request.scope.get("raw_path", b"") + b"?" + request.scope.get("query_string", b"")
        if b"\x00" in target or b"%00" in target:
            raise HTTPException(400, "주소에 NUL 문자(%00)를 넣을 수 없습니다. 주소를 확인하세요.")
        if "\n" in request.scope["path"]:  # 옛 Starlette 의 라우터는 끝의 줄바꿈을 빼고 견준다. 경로로 찾는 본문 규칙과 어긋난다
            raise HTTPException(400, "경로에 줄바꿈(%0A)을 넣을 수 없습니다. 주소를 확인하세요.")
        await self.app(request.scope, receive, send)


@dataclass(frozen=True)
class BodyRule:
    """한 경로가 받는 본문의 상한과, 그 본문을 보낼 수 있는 역할."""

    limit: int
    roles: tuple[str, ...] | None = ("ingest", "read", "assigned", "request", "admin")  # None 이면 토큰 없이도 받는다
    seconds: float = 120.0  # 이 시간 안에 모두 도착해야 한다
    from_agent: bool = False  # 수집을 보낼 수 있는 토큰만, 토큰마다 몫을 정해 받는다. 깨진 문자는 라우트가 고친다

    def too_large(self) -> HTTPException:
        return HTTPException(413, f"요청 본문이 너무 큽니다. {self.limit:,}바이트 이하로 줄여 다시 보내세요.")


API_BODY = BodyRule(1 * MIB)
PUBLIC_BODY = BodyRule(64 * KIB, roles=None, seconds=10.0)


def body_rules(ingest_limit: int) -> dict[str, BodyRule]:
    """기본값(API_BODY·PUBLIC_BODY)과 다른 경로."""
    mcp = BodyRule(256 * KIB)
    return {
        "/v1/auth/login": PUBLIC_BODY,
        "/v1/ingest": BodyRule(ingest_limit, roles=("ingest",), from_agent=True),
        "/v1/assets/import": BodyRule(8 * MIB, roles=("admin",)),
        "/v1/software-request-batches/bulk": BodyRule(4 * MIB, roles=("request", "admin")),  # 한 번에 5,000건이고 이름은 512자까지다
        "/mcp": mcp, "/mcp/": mcp,
    }


class BodyGateMiddleware(HttpMiddleware):
    """토큰과 크기, 글자를 확인한 본문만 앱에 넘긴다.

    FastAPI 는 권한 의존성보다 먼저 본문 전체를 읽고 JSON 으로 푼다. 맡겨 두면 토큰 없는 요청도 메모리와 이벤트 루프를 쓴다."""

    def __init__(self, app: ASGIApp, auth: Authenticator, rules: Mapping[str, BodyRule], senders: SenderLimits):
        super().__init__(app)
        self._auth = auth
        self._rules = rules
        self._senders = senders

    async def handle(self, request: Request, receive: Receive, send: Send) -> None:
        if not _may_have_body(request):
            await self.app(request.scope, receive, send)
            return
        path = request.scope["path"]
        rule = self._rules.get(path) or (API_BODY if _is_api(path) else PUBLIC_BODY)
        declared = self._declared_length(request)
        caller = await run_in_threadpool(self._auth.may_send_body, request, rule.roles, reporting=rule.from_agent) if rule.roles else None
        if declared > rule.limit:
            raise rule.too_large()
        with self._senders.turn(request.state.sender, client_address(request)) if rule.from_agent else nullcontext():
            started = time.monotonic()
            body = await self._read(receive, rule)
            if body is None:
                return
            await run_in_threadpool(refuse_dense if rule.from_agent else _refuse_broken_text, body)
            if time.monotonic() - started < CALLER_MAX_AGE:  # 오래 받는 사이에 회수됐을 수 있다. 그때는 라우트가 다시 확인한다
                request.state.caller = caller
            replay = iter([{"type": "http.request", "body": body, "more_body": False}])

            async def receive_again() -> Message:
                return next(replay, None) or await receive()

            await self.app(request.scope, receive_again, send)

    @staticmethod
    def _declared_length(request: Request) -> int:
        """길이를 두 방식으로 함께 선언한 요청은 앞단 프록시와 본문의 끝을 다르게 볼 수 있어 받지 않는다."""
        length = request.headers.get("content-length")
        if length is None:
            return 0
        if "transfer-encoding" in request.headers or not length.isdecimal():
            raise HTTPException(400, "본문의 길이를 알 수 없습니다. Content-Length 와 Transfer-Encoding 중 하나만 올바르게 보내세요.")
        return int(length)

    @staticmethod
    async def _read(receive: Receive, rule: BodyRule) -> bytes | None:
        """본문 전체. 선언한 길이는 믿지 않고 받은 양을 센다. 보내던 쪽이 연결을 끊었으면 None."""
        body = bytearray()
        with anyio.move_on_after(rule.seconds):
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    return None
                body += message.get("body", b"")
                if len(body) > rule.limit:
                    raise rule.too_large()
                if not message.get("more_body", False):
                    return bytes(body)
        raise HTTPException(408, f"요청 본문이 {rule.seconds:g}초 안에 도착하지 않았습니다. 네트워크를 확인한 뒤 다시 보내세요.")
