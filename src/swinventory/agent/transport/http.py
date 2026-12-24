from __future__ import annotations

import http.client
import ssl
import time
import urllib.error
import urllib.request
from abc import ABC, abstractmethod
from dataclasses import dataclass
from functools import partial
from typing import Any, Mapping

MAX_RESPONSE_BYTES = 64 * 1024  # 쓰는 응답은 수백 바이트다. 서버가 끝없이 보내도 여기까지만 읽는다


@dataclass(frozen=True)
class HttpResponse:
    status: int
    body: bytes = b""


class HttpClient(ABC):
    """HTTP 요청 추상화. 리다이렉트와 4xx·5xx 도 예외가 아니라 응답으로 돌려준다.

    응답을 받지 못했거나 성공 응답이 중간에 끊겼으면 OSError 나 http.client.HTTPException 을 던진다.
    """

    @abstractmethod
    def request(self, method: str, url: str, headers: Mapping[str, str], body: bytes | None = None,
                timeout: float = 30.0) -> HttpResponse: ...


class _Connection(http.client.HTTPConnection):
    """본문을 다 받지 않고 거절하는 서버가 있다(401·413). 보내기가 끊겨도 먼저 온 응답을 읽을 수 있게 한다."""

    def send(self, data: Any) -> None:
        connected = self.sock is not None
        try:
            super().send(data)
        except (ConnectionError, ssl.SSLError):
            if not connected:
                raise
            # 온 응답이 없으면 뒤이은 getresponse() 가 연결 오류를 낸다


class _TlsConnection(_Connection, http.client.HTTPSConnection):
    pass


class _HttpHandler(urllib.request.HTTPHandler):
    def http_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        return self.do_open(_Connection, req)


class _HttpsHandler(urllib.request.HTTPSHandler):
    def __init__(self, context: ssl.SSLContext):
        super().__init__(context=context)
        self._connection = partial(_TlsConnection, context=context)

    def https_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        return self.do_open(self._connection, req)


class UrllibClient(HttpClient):
    """표준 라이브러리 구현. 환경변수의 프록시, 사설 CA(ca_file), mTLS(client_cert/client_key)를 지원한다."""

    def __init__(self, ca_file: str | None = None, client_cert: str | None = None,
                 client_key: str | None = None):
        context = ssl.create_default_context(cafile=ca_file)
        if client_cert:
            context.load_cert_chain(client_cert, client_key)
        self._opener = urllib.request.OpenerDirector()
        # build_opener() 의 기본 처리기 중 리다이렉트를 따라가는 것은 뺀다. Bearer 토큰을 들고 다른 곳으로 가면 안 된다
        for handler in (urllib.request.ProxyHandler(), urllib.request.UnknownHandler(), _HttpHandler(), _HttpsHandler(context)):
            self._opener.add_handler(handler)

    def request(self, method: str, url: str, headers: Mapping[str, str], body: bytes | None = None,
                timeout: float = 30.0) -> HttpResponse:
        req = urllib.request.Request(url, data=body, headers=dict(headers), method=method)
        try:
            with self._opener.open(req, timeout=timeout) as resp:
                return HttpResponse(resp.status, self._read(resp, timeout))
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, OSError):
                raise exc.reason from None  # 연결 거부, 인증서 검증 실패, 이름 해석 실패처럼 진짜 원인
            raise

    @staticmethod
    def _read(resp: http.client.HTTPResponse, timeout: float) -> bytes:
        body, deadline = b"", time.monotonic() + timeout
        try:
            while len(body) < MAX_RESPONSE_BYTES:
                chunk = resp.read1(MAX_RESPONSE_BYTES - len(body))
                if not chunk:
                    if resp.length:
                        raise http.client.IncompleteRead(body, resp.length)
                    break
                body += chunk
                if time.monotonic() > deadline:
                    raise TimeoutError("응답이 제한 시간 안에 끝나지 않았습니다")
        except (OSError, http.client.HTTPException):
            if 200 <= resp.status < 300:
                raise
            # 거절과 오류는 상태 코드가 뜻을 정한다. 설명이 끊겼다고 상태까지 버리지 않는다
        return body
