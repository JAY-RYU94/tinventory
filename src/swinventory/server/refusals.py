"""거절한 수집 요청의 기록.

토큰이 끊긴 에이전트는 서버에 아무것도 남기지 못해, 이 기록이 없으면 수집 끊김으로 보일 때까지 아무도 모른다.
거절할 때마다 DB 에 쓰면 토큰 없이도 DB 를 바쁘게 할 수 있어 메모리에만 둔다. 서버를 여러 대 띄우면 요청을 받은 서버만 안다.
"""
from __future__ import annotations

import threading
from collections import OrderedDict
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from typing import Callable

from swinventory.server.accounts.limits import place_of
from swinventory.server.accounts.tokens import TokenStatus
from swinventory.server.auth import Sender
from swinventory.server.observe import RequestObserver, Served
from swinventory.server.timeutil import normalize_ts

MAX_ENTRIES = 5_000  # 서버를 아는 것과 주소만 아는 것 각각의 상한
_DEAD_TOKEN = {TokenStatus.EXPIRED: "만료된 토큰", TokenStatus.REVOKED: "회수된 토큰", TokenStatus.KEY_CHANGED: "서명 키가 바뀌어 무효가 된 토큰",
               TokenStatus.DETACHED: "주인의 계정이 바뀌어 무효가 된 토큰"}


@dataclass(frozen=True)
class Refusal:
    host_id: str | None  # 토큰이 어느 서버의 것인지 알 때만 있다
    token_id: str | None
    token_name: str | None
    address: str
    status: int
    reason: str
    count: int
    first_at: str
    last_at: str


_REASONS = {400: "본문의 길이를 알 수 없는 요청", 408: "제때 다 도착하지 않은 본문", 413: "상한보다 큰 본문", 422: "읽을 수 없는 본문",
            429: "틀린 토큰을 계속 보내 막은 주소"}


def _reason(status: int, sender: Sender | None) -> str | None:
    """거절한 이유. 에이전트가 고칠 수 없는 실패(5xx)나 잠깐의 충돌(409)은 거절이 아니므로 None."""
    if status == 401:
        return _DEAD_TOKEN.get(sender.status, "쓸 수 없는 토큰") if sender else "이 서버가 모르는 토큰"
    if status == 429 and sender:
        return "너무 자주 보내는 서버"
    if status == 403 and sender:
        if "ingest" not in sender.roles:
            return "수집에 쓸 수 없는 토큰"
        return f"다른 서버({sender.host_id})의 토큰" if sender.host_id else "서버별 토큰이 아닌 등록 토큰"
    return _REASONS.get(status)


class _Entries(OrderedDict[str, Refusal]):
    """마지막으로 거절한 순서로 놓인다."""

    def note(self, key: str, refusal: Refusal) -> None:
        before = self.pop(key, None)
        self[key] = refusal if before is None else replace(refusal, count=before.count + 1, first_at=before.first_at)
        if len(self) > MAX_ENTRIES:
            self.popitem(last=False)

    def forget_before(self, at: str) -> None:
        while self and next(iter(self.values())).last_at < at:
            self.popitem(last=False)


class RefusedReports(RequestObserver):
    """서버를 알면 서버마다, 모르면 접속 주소마다 하나씩 남긴다. 따로 세므로 아무나 보낸 요청이 아는 서버의 기록을 밀어내지 못한다."""

    def __init__(self, clock: Callable[[], datetime], keep: timedelta):
        """keep 동안 다시 보내지 않은 것은 잊는다."""
        self._clock, self._keep = clock, keep
        self._lock = threading.Lock()
        self._hosts, self._places = _Entries(), _Entries()

    def served(self, request: Served) -> None:
        sender = request.sender
        if request.path != "/v1/ingest" or request.method != "POST":
            return
        if request.status == 200 and sender and sender.host_id:
            with self._lock:
                self._hosts.pop(sender.host_id, None)
        elif request.credentials and (reason := _reason(request.status, sender)):
            now = normalize_ts(self._clock())
            # 복제한 서버는 원래 서버의 토큰을 보낸다. 원래 서버의 것으로 적으면 그 서버가 잘 보낼 때마다 지워진다
            host_id = sender.host_id if sender and request.status != 403 else None
            refusal = Refusal(host_id, sender.token_id if sender else None, sender.name if sender else None, request.address,
                              request.status, reason, 1, now, now)
            with self._lock:
                if host_id:
                    self._hosts.note(host_id, refusal)
                else:
                    self._places.note(place_of(request.address), refusal)

    def recent(self) -> list[Refusal]:
        """마지막에 거절한 것부터."""
        oldest = normalize_ts(self._clock() - self._keep)
        with self._lock:
            for entries in (self._hosts, self._places):
                entries.forget_before(oldest)
            found = [*self._hosts.values(), *self._places.values()]
        return sorted(found, key=lambda refusal: refusal.last_at, reverse=True)
