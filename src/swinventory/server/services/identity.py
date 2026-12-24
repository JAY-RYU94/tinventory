"""한 host_id 를 여러 서버가 쓰는지 본다. machine-id 를 비우지 않은 이미지를 복제하면 모두 같은 식별자로 보고한다."""
from __future__ import annotations

from datetime import datetime, timedelta

from swinventory.server.domain import ChangeEvent, EventType, HostRecord
from swinventory.server.repo.ingest import IngestRepository
from swinventory.server.timeutil import normalize_ts

_WINDOW = timedelta(hours=48)  # 하루에 한 번만 수집해도 두 이름이 번갈아 보이는 간격
_MAX_NAMES = 20


def _same_host(a: str, b: str) -> bool:
    """대소문자나 도메인이 붙었는지만 다른 이름은 한 서버의 것이다."""
    a, b = a.lower(), b.lower()
    return a == b or a.startswith(f"{b}.") or b.startswith(f"{a}.")


class IdentityWatch:
    def __init__(self, repo: IngestRepository):
        self._repo = repo

    def observe(self, host: HostRecord, hostname: str, snapshot_id: int, now: datetime) -> tuple[bool, list[ChangeEvent]]:
        """이름이 바뀐 것인지 같은 식별자를 쓰는 다른 서버가 보고한 것인지 가리고, host 의 충돌 표시를 고친다.

        다른 서버의 보고면 True. 그 회차의 차이는 변경이 아니라 두 서버의 차이다."""
        since, at = normalize_ts(now - _WINDOW), normalize_ts(now)
        if host.identity_conflict and host.identity_conflict["last_detected_at"] < since:
            host.identity_conflict = None
        if hostname == host.hostname:
            return False, []
        known = host.identity_conflict
        if _same_host(hostname, host.hostname) or not (known or self._took_turns(host.hostname, hostname, snapshot_id, since)):
            return False, [ChangeEvent(EventType.HOSTNAME_CHANGED, "host", "hostname", host.hostname, hostname)]
        names = sorted({*(known["hostnames"] if known else ()), host.hostname, hostname})[:_MAX_NAMES]
        host.identity_conflict = {"hostnames": names, "first_detected_at": known["first_detected_at"] if known else at, "last_detected_at": at}
        return True, [] if known else [ChangeEvent(EventType.IDENTITY_CONFLICT, "host", "host_id", host.hostname, hostname)]

    def _took_turns(self, current: str, hostname: str, snapshot_id: int, since: str) -> bool:
        """hostname 이 current 보다 먼저도 보고했는가. 적용하지 못하고 보관만 한 스냅샷에 새 이름이 먼저 나온 것은 되돌아온 것이 아니다."""
        seen = self._repo.earlier_hostnames(snapshot_id, since)
        turn = max((last for name, (_, last) in seen.items() if _same_host(name, current)), default=0)
        return any(first < turn for name, (first, _) in seen.items() if _same_host(name, hostname))
