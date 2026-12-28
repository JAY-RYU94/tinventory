"""외부 취약점 서비스와의 HTTP 통신. 테스트는 JsonFetcher 를 대역으로 바꾼다."""
from __future__ import annotations

import json
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Callable, Collection, Mapping, Sequence
from urllib.parse import urlsplit

import httpx

_LONGEST_RETRY_AFTER = 120.0


class FeedError(Exception):
    """자료를 받지 못했거나 읽을 수 없다. 문구는 화면에 그대로 보이고, detail 은 서버 로그에만 남는다.

    어느 쪽에도 요청 헤더(API 키)를 담지 않는다.
    """

    def __init__(self, message: str, *, detail: str = "", status: int | None = None, retryable: bool = False,
                 retry_after: float = 0.0):
        super().__init__(message)
        self.detail = detail
        self.status = status
        self.retryable = retryable
        self.retry_after = retry_after


class JsonFetcher(ABC):
    """JSON 객체를 주고받는다. 실패는 모두 FeedError 다."""

    @abstractmethod
    def get_json(self, url: str, *, params: Mapping[str, str] | None = None,
                 headers: Mapping[str, str] | None = None) -> dict[str, Any]: ...

    @abstractmethod
    def post_json(self, url: str, payload: Mapping[str, Any]) -> dict[str, Any]: ...

    @abstractmethod
    def close(self) -> None: ...

    def __enter__(self) -> "JsonFetcher":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()


class HttpxJsonFetcher(JsonFetcher):
    """작업 하나가 연결을 재사용한다. 리다이렉트는 따르지 않고 응답의 크기와 받는 시간을 제한한다."""

    def __init__(self, *, max_bytes: int = 100 * 1024 * 1024, max_seconds: float = 300.0):
        self._max_bytes = max_bytes
        self._max_seconds = max_seconds
        self._client = httpx.Client(follow_redirects=False, timeout=httpx.Timeout(60.0, connect=10.0),
                                    limits=httpx.Limits(keepalive_expiry=60.0))

    def get_json(self, url, *, params=None, headers=None):
        return self._request("GET", url, params=params, headers=headers)

    def post_json(self, url, payload):
        return self._request("POST", url, json=payload)

    def close(self) -> None:
        self._client.close()

    def _request(self, method: str, url: str, **options: Any) -> dict[str, Any]:
        host = urlsplit(url).hostname
        try:
            with self._client.stream(method, url, **options) as response:
                _check_status(host, response)
                body = self._read(host, response)
        except httpx.TimeoutException as exc:
            raise FeedError(f"{host} 의 응답이 너무 늦습니다. 잠시 뒤 다시 실행하세요.", detail=type(exc).__name__, retryable=True) from exc
        except (httpx.LocalProtocolError, UnicodeError):
            # 이 예외의 문구에는 헤더 값이 그대로 들어 있어 로그에도 남기지 않는다.
            raise FeedError(f"{host} 에 요청을 보내지 못했습니다. API 키에 공백이나 한글이 섞여 있는지 확인하세요.") from None
        except httpx.HTTPError as exc:
            raise FeedError(f"{host} 와 통신하지 못했습니다. 서버의 외부 통신(프록시·방화벽·인증서) 설정을 확인하세요.",
                            detail=f"{type(exc).__name__}: {exc}", retryable=True) from exc
        try:
            value = json.loads(body)
        except ValueError:
            value = None
        if not isinstance(value, dict):
            raise FeedError(f"{host} 의 응답이 약속한 JSON 이 아닙니다. 프록시가 안내 페이지를 대신 보냈을 수 있습니다.", retryable=True)
        return value

    def _read(self, host: str | None, response: httpx.Response) -> bytes:
        # httpx 의 제한 시간은 조각 하나를 기다리는 시간이다. 조금씩 끝없이 보내는 응답은 전체 시간으로 끊는다.
        deadline = time.monotonic() + self._max_seconds
        body = bytearray()
        for chunk in response.iter_bytes():
            body += chunk
            if len(body) > self._max_bytes:
                raise FeedError(f"{host} 의 응답이 너무 큽니다(상한 {self._max_bytes // 1024 // 1024}MB).")
            if time.monotonic() > deadline:
                raise FeedError(f"{host} 의 응답을 {self._max_seconds:.0f}초 안에 다 받지 못했습니다.", retryable=True)
        return bytes(body)


def _check_status(host: str | None, response: httpx.Response) -> None:
    status = response.status_code
    if response.is_success:
        return
    if 300 <= status < 400:
        raise FeedError(f"{host} 가 다른 주소로 보내려고 합니다(HTTP {status}). 서버의 프록시 설정을 확인하세요.", status=status)
    wait = response.headers.get("Retry-After", "")
    raise FeedError(f"{host} 가 오류를 돌려줬습니다(HTTP {status}).", status=status, retryable=status in (408, 429) or status >= 500,
                    retry_after=min(float(wait), _LONGEST_RETRY_AFTER) if wait.isdecimal() else 0.0)


@dataclass(frozen=True)
class Timer:
    now: Callable[[], float] = time.monotonic
    sleep: Callable[[float], None] = time.sleep


class PatientFetcher(JsonFetcher):
    """요청 사이 간격을 지키고, 잠깐의 장애는 기다렸다가 다시 요청한다."""

    def __init__(self, inner: JsonFetcher, timer: Timer, *, waits: Sequence[float] = (2, 8, 30), interval: float = 0.0,
                 also_retry: Collection[int] = ()):
        self._inner = inner
        self._timer = timer
        self._waits = waits
        self._interval = interval
        self._also_retry = also_retry
        self._earliest = timer.now()

    def get_json(self, url, *, params=None, headers=None):
        return self._persist(lambda: self._inner.get_json(url, params=params, headers=headers))

    def post_json(self, url, payload):
        return self._persist(lambda: self._inner.post_json(url, payload))

    def close(self) -> None:
        self._inner.close()

    def _persist(self, request: Callable[[], dict[str, Any]]) -> dict[str, Any]:
        for wait in self._waits:
            try:
                return self._paced(request)
            except FeedError as exc:
                if not exc.retryable and exc.status not in self._also_retry:
                    raise
                self._timer.sleep(max(wait, exc.retry_after))
        return self._paced(request)

    def _paced(self, request: Callable[[], dict[str, Any]]) -> dict[str, Any]:
        now = self._timer.now()
        if now < self._earliest:
            self._timer.sleep(self._earliest - now)
        self._earliest = self._timer.now() + self._interval
        return request()
