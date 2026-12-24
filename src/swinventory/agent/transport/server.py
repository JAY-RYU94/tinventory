from __future__ import annotations

import json

from swinventory.agent.transport.base import (
    BaseTransport, PermanentTransportError, SendOutcome, TransportError,
)
from swinventory.agent.transport.http import HttpClient
from swinventory.common.models import Snapshot

INGEST_PATH = "/v1/ingest"
_PERMANENT_STATUSES = {400, 413, 422}  # 401/403(토큰 교정 후 복구)·404(URL 교정)·429·5xx 는 재시도 대상


class HttpsTransport(BaseTransport):
    def __init__(self, base_url: str, token: str, http: HttpClient, timeout: float = 30.0):
        self._url = base_url.rstrip("/") + INGEST_PATH
        self._token = token
        self._http = http
        self._timeout = timeout

    def send(self, snapshot: Snapshot) -> SendOutcome:
        body = json.dumps(snapshot.to_dict(), ensure_ascii=False).encode("utf-8")
        headers = {"Authorization": f"Bearer {self._token}", "Content-Type": "application/json"}
        try:
            resp = self._http.request("POST", self._url, headers, body, self._timeout)
        except (OSError, TimeoutError) as exc:  # URLError·ssl.SSLError 포함. 메시지에 토큰은 없다
            raise TransportError(f"request failed: {type(exc).__name__}: {exc}") from exc
        if 200 <= resp.status < 300:
            return SendOutcome.SENT
        detail = resp.body[:200].decode("utf-8", errors="replace")
        error = PermanentTransportError if resp.status in _PERMANENT_STATUSES else TransportError
        raise error(f"server responded {resp.status}: {detail}")
