"""스냅샷의 시각을 이 서버의 시계로 옮기는 규칙. 보낸 서버의 시계가 틀려도 순서와 이벤트 시각을 지킨다."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from swinventory.server.timeutil import parse_ts

_TOLERANCE = timedelta(minutes=5)  # 전송이 오래 걸리거나 시계를 조금 맞춘 것은 오차로 보지 않는다
_OLDEST = datetime.min.replace(tzinfo=timezone.utc)


@dataclass(frozen=True)
class Timing:
    collected: datetime    # 보낸 서버의 시계
    sent: datetime | None  # 보낸 서버의 시계. 옛 에이전트는 알리지 않는다
    received: datetime     # 이 서버의 시계

    @classmethod
    def of(cls, collected_at: str, sent_at: str | None, received: datetime) -> Timing:
        try:
            sent = parse_ts(sent_at) if sent_at else None
        except ValueError:
            sent = None
        return cls(parse_ts(collected_at), sent, received)

    @property
    def at(self) -> datetime:
        """이 서버의 시계로 본 수집 시각."""
        if self.sent is None or abs(self.sent - self.received) < _TOLERANCE:
            return min(self.collected, self.received)
        waited = max(self.sent - self.collected, timedelta(0))  # 한 시계로 잰 간격은 그 시계가 틀려도 맞다
        return self.received - min(waited, self.received - _OLDEST)

    def precedes(self, last: datetime) -> bool:
        """현재 상태(last 에 모은 것)보다 먼저 모은 것인가."""
        if self.sent is not None and self.collected - self.sent > _TOLERANCE:
            return True  # 모은 뒤에 시계가 되돌아가 언제 모은 것인지 알 수 없다. 현재 상태를 덮지 않게 한다
        if last - self.received > _TOLERANCE:
            return False  # 이 서버의 시계가 되돌아갔다. 비교할 수 없으므로 새로 온 것을 믿는다
        return self.at < last

    def skew_seconds(self, *, stale: bool) -> int | None:
        """보낸 서버의 시계가 이 서버보다 앞선 초(뒤처졌으면 음수). 작으면 None.

        보낸 시각을 모르면 모은 시각이 말이 되지 않을 때만 짐작한다: 받은 때보다 뒤이거나, 현재 상태보다 앞일 때."""
        theirs = self.sent or (self.collected if stale or self.collected > self.received else self.received)
        skew = theirs - self.received
        return int(skew.total_seconds()) if abs(skew) >= _TOLERANCE else None
