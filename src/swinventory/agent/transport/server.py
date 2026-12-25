"""swinventory 서버 호출. 머리글, 실패 분류, 토큰 가리기를 여기서만 한다."""
from __future__ import annotations

import http.client
import json
from datetime import datetime, timezone
from typing import Any, Callable

from swinventory.agent.masking import TokenMask
from swinventory.agent.transport.base import (
    BaseTransport, PermanentTransportError, SendOutcome, ServerFaultError, TokenRejectedError, TransportError, to_json,
)
from swinventory.agent.transport.http import HttpClient, HttpResponse
from swinventory.common.models import Snapshot

INGEST_PATH = "/v1/ingest"
NOT_OURS = "이 주소의 응답이 swinventory 서버의 형식이 아닙니다. server_url 을 확인하세요"  # 로그인이나 차단 안내를 200 으로 주는 장비가 있다
_EXCERPT = 200  # 오류에 옮겨 적는 글자 수


class ServerApi:
    """토큰 하나로 부르는 서버. 2xx 가 아니면 TransportError 의 하위로 나눠 던진다."""

    def __init__(self, base_url: str, token: str, client: HttpClient, timeout: float = 30.0,
                 clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)):
        self._base = base_url.rstrip("/")
        self._token = token
        self._client = client
        self._timeout = timeout
        self._clock = clock
        self._mask = TokenMask(token)

    def call(self, method: str, path: str, payload: Any = None) -> HttpResponse:
        headers = {"Authorization": f"Bearer {self._token}",
                   "X-Swinventory-Sent-At": self._clock().astimezone(timezone.utc).isoformat()}
        body = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body = to_json(payload).encode("utf-8")
        try:
            response = self._client.request(method, self._base + path, headers, body, self._timeout)
        except (OSError, http.client.HTTPException) as exc:
            raise TransportError(f"서버에 연결하지 못했거나 응답이 끊겼습니다({type(exc).__name__}: {self._quote(str(exc))})") from exc
        if 200 <= response.status < 300:
            return response
        raise self._failure(response, len(body or b""))

    def _failure(self, response: HttpResponse, sent: int) -> TransportError:
        status, detail = response.status, parse_object(response.body).get("detail")
        kind = TransportError
        if status in (401, 403):
            kind, problem = TokenRejectedError, "서버가 토큰을 거부했습니다"
        elif status >= 500:
            kind, problem = ServerFaultError, "서버에서 오류가 났습니다"
        elif status == 413:
            kind = PermanentTransportError
            problem = (f"본문이 크다고 거절했습니다. 보낸 크기는 {sent:,}바이트입니다. 서버(SWINV_MAX_BODY_BYTES)나 "
                       "프록시(nginx 는 client_max_body_size)의 본문 크기 제한을 확인하세요")
        elif status == 422 or (status == 400 and isinstance(detail, str)):
            kind, problem = PermanentTransportError, "서버가 내용을 거절했습니다"
        elif status == 400:
            problem = "서버 앞의 프록시가 요청을 거절했습니다. 클라이언트 인증서를 쓰면 만료되지 않았는지 확인하세요"
        elif status < 400 or status in (404, 405):
            problem = "이 주소에서 swinventory 를 찾지 못했습니다. server_url 을 확인하세요"
        else:
            problem = "서버가 요청을 받지 않았습니다"
        explanation = self._quote(detail if isinstance(detail, str) else response.body.decode("utf-8", errors="replace"))
        return kind(f"{problem} (HTTP {status}{explanation and f': {explanation}'})", status)

    def _quote(self, text: str) -> str:
        """서버나 중간 장비가 적은 글을 짧은 한 줄로 옮긴다. 상태 줄이나 프록시의 거절처럼 예외에 담겨 오는 글도 있다."""
        return " ".join("".join(ch if ch.isprintable() else " " for ch in self._mask(text)).split())[:_EXCERPT]


def parse_object(body: bytes) -> dict[str, Any]:
    """JSON 객체. 서버가 아닌 곳의 응답처럼 형식이 다르면 빈 객체."""
    try:
        value = json.loads(body)
    except (ValueError, RecursionError):
        return {}
    return value if isinstance(value, dict) else {}


class HttpsTransport(BaseTransport):
    def __init__(self, api: ServerApi):
        self._api = api

    def send(self, snapshot: Snapshot) -> SendOutcome:
        answer = parse_object(self._api.call("POST", INGEST_PATH, snapshot.to_dict()).body)
        if not isinstance(answer.get("status"), str):  # 받은 것으로 보면 보관해 둔 것까지 지운다
            raise TransportError(NOT_OURS)
        return SendOutcome.SENT
