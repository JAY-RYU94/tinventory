"""수집 토큰 하나가 쓸 수 있는 몫. 서버 한 대를 빼앗은 사람이 그 토큰으로 인벤토리 전체를 멈추지 못하게 한다."""
from __future__ import annotations

from collections import Counter
from contextlib import contextmanager
from datetime import datetime
from typing import Callable, Iterator

from fastapi import HTTPException

from swinventory.server.auth import Sender

AT_ONCE = 3              # 응답을 기다리다 끊고 다시 보낸 것까지는 받는다
PER_HOUR = 300           # 서버는 한 시간에 한 번 보낸다. 오래 끊겼다 이어지면 보관하던 200건을 한꺼번에 보낸다
MOST_VALUES = 2_000_000  # 모든 목록을 상한까지 채운 스냅샷이 105만 개다
_HOUR = 3600


def values_in(body: bytes) -> int:
    """JSON 을 풀면 생기는 값의 수. 글자 안의 쉼표와 괄호까지 세므로 실제보다 적지 않다."""
    return body.count(b",") + body.count(b"{") + body.count(b"[")


def refuse_dense(body: bytes) -> None:
    """풀면 값마다 수십 바이트를 쓴다. 빈 항목으로 채운 본문은 25배가 된다."""
    if values_in(body) > MOST_VALUES:
        raise HTTPException(413, f"본문에 든 값이 {MOST_VALUES:,}개를 넘습니다. 수집하는 항목을 줄여 다시 보내세요.")


class SenderLimits:
    """본문을 읽기 전에 차례를 준다. 읽고 푸는 메모리와 그 뒤에 쥐는 DB 연결이 모두 이 차례에 묶인다.

    서버 하나에 고정되지 않은 토큰은 여러 서버가 함께 쓰므로 주소로 나누고, 한 주소 뒤에 서버가 몇 대인지 모르므로 횟수는 세지 않는다.
    이벤트 루프에서만 부른다."""

    def __init__(self, clock: Callable[[], datetime]):
        self._clock = clock
        self._running: Counter[str] = Counter()
        self._sent: dict[str, tuple[int, int]] = {}  # 토큰 → (세기 시작한 시각, 횟수). 시작한 순서로 놓인다

    @contextmanager
    def turn(self, sender: Sender, address: str) -> Iterator[None]:
        token_id = sender.token_id if sender.host_id else None
        place = token_id or address
        if self._running[place] >= AT_ONCE:
            raise HTTPException(429, "이 서버가 먼저 보낸 스냅샷을 처리하고 있습니다. 잠시 뒤 다시 보내세요.", headers={"Retry-After": "30"})
        if token_id:
            self._count(token_id)
        self._running[place] += 1
        try:
            yield
        finally:
            self._running[place] -= 1
            self._running += Counter()  # 0 이 된 것을 지운다

    def _count(self, token_id: str) -> None:
        now = int(self._clock().timestamp())
        while self._sent and next(iter(self._sent.values()))[0] <= now - _HOUR:
            del self._sent[next(iter(self._sent))]
        started, count = self._sent.get(token_id, (now, 0))
        if count >= PER_HOUR:
            wait = started + _HOUR - now
            raise HTTPException(429, f"이 토큰으로 한 시간에 보낼 수 있는 {PER_HOUR}건을 넘었습니다. {wait // 60 + 1}분 뒤 다시 보내세요.", headers={"Retry-After": str(wait)})
        self._sent[token_id] = (started, count + 1)
