"""피드 전송, 응답 검증, 재시도와 오류 상태 저장."""
from __future__ import annotations

import re
import time
from concurrent.futures import CancelledError
from threading import Event
from typing import Any, Mapping, Protocol

import httpx

from swinventory.server.repo.base import InventoryRepository
from swinventory.server.timeutil import normalize_ts

_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_SAFE_FEED_ERRORS = {
    "timeout", "network_error", "invalid_feed",
    "외부 피드가 리다이렉트했습니다.",
    "외부 피드 응답이 20MB 한도를 넘었습니다.",
    "외부 피드 JSON 형식이 올바르지 않습니다.",
    "KEV catalog metadata/count mismatch", "KEV row is malformed",
    "KEV row ID/date is malformed", "NVD page metadata is malformed",
    "NVD CVE row is malformed", "NVD CVE ID is malformed",
    "OSV query batch is malformed", "OSV advisory ID is malformed",
    "OSV advisory details are unavailable", "OSV advisory response is malformed",
}


class JsonFetcher(Protocol):
    def get_json(self, url: str, *, params: Mapping[str, str] | None = None,
                 headers: Mapping[str, str] | None = None, timeout: float = 15.0) -> dict[str, Any]: ...
    def post_json(self, url: str, payload: Mapping[str, Any], *,
                  headers: Mapping[str, str] | None = None, timeout: float = 15.0) -> dict[str, Any]: ...


class HttpxJsonFetcher:
    """기본 외부 클라이언트. 리다이렉트는 따르지 않고 응답 크기·시간을 제한한다."""

    def get_json(self, url: str, *, params: Mapping[str, str] | None = None,
                 headers: Mapping[str, str] | None = None, timeout: float = 15.0) -> dict[str, Any]:
        return self._decode(httpx.get(url, params=params, headers=headers, timeout=timeout, follow_redirects=False))

    @staticmethod
    def _decode(response: httpx.Response) -> dict[str, Any]:
        if 300 <= response.status_code < 400:
            raise ValueError("외부 피드가 리다이렉트했습니다.")
        response.raise_for_status()
        if len(response.content) > 20 * 1024 * 1024:
            raise ValueError("외부 피드 응답이 20MB 한도를 넘었습니다.")
        value = response.json()
        if not isinstance(value, dict):
            raise ValueError("외부 피드 JSON 형식이 올바르지 않습니다.")
        return value

    def post_json(self, url: str, payload: Mapping[str, Any], *,
                  headers: Mapping[str, str] | None = None, timeout: float = 15.0) -> dict[str, Any]:
        return self._decode(httpx.post(url, json=payload, headers=headers, timeout=timeout, follow_redirects=False))


def _text(value: Any, limit: int = 2000) -> str:
    if not isinstance(value, str):
        return ""
    return _CONTROL.sub("", value).strip()[:limit]


def _date(value: Any) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return normalize_ts(value)
    except ValueError:
        return None


def _safe_feed_error(exc: Exception) -> str:
    """공급자·DB 예외의 원문을 숨기고 미리 정한 진단만 상태에 남긴다."""
    message = exc.args[0] if exc.args and isinstance(exc.args[0], str) else ""
    if type(exc) is RuntimeError and (message in _SAFE_FEED_ERRORS or re.fullmatch(r"HTTP [1-5][0-9]{2}", message)):
        return message
    if type(exc) is ValueError and message in _SAFE_FEED_ERRORS:
        return message
    return "sync_failed"


def _record_failed(repo: InventoryRepository, source: str, attempted: str, error: str) -> None:
    """실패 상태 쓰기도 안전한 예외로 감싸 SQL/바인드 값이 로그로 새지 않게 한다."""
    try:
        repo.record_vulnerability_feed(source, "failed", attempted, None, error, "", 0)
    except Exception:
        raise RuntimeError("feed_status_write_failed") from None


def _retry(fetcher: JsonFetcher, url: str, *, params=None, headers=None, payload=None,
           stop: Event | None = None) -> dict[str, Any]:
    last: Exception | None = None
    for attempt in range(3):
        if stop is not None and stop.is_set():
            raise CancelledError
        try:
            if payload is not None:
                return fetcher.post_json(url, payload, headers={"Content-Type": "application/json"}, timeout=30.0)
            return fetcher.get_json(url, params=params, headers=headers, timeout=15.0)
        except (httpx.TimeoutException, httpx.NetworkError, httpx.HTTPStatusError, ValueError) as exc:
            last = exc
            retryable = not isinstance(exc, httpx.HTTPStatusError) or exc.response.status_code == 429 or exc.response.status_code >= 500
            if not retryable or attempt == 2:
                break
            time.sleep(0.4 * (2 ** attempt))
    if isinstance(last, httpx.HTTPStatusError):
        raise RuntimeError(f"HTTP {last.response.status_code}") from None
    if isinstance(last, httpx.TimeoutException):
        raise RuntimeError("timeout") from None
    if isinstance(last, httpx.NetworkError):
        raise RuntimeError("network_error") from None
    raise RuntimeError("invalid_feed") from None
