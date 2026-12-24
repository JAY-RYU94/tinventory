from __future__ import annotations

import logging
import math
import time
from typing import Callable

from swinventory.agent.transport.base import (
    BaseTransport, PermanentTransportError, SendOutcome, TransportError,
)
from swinventory.agent.transport.spool import Spool, SpoolError
from swinventory.common.models import Snapshot

# 초. 설치 스크립트가 만드는 systemd 유닛은 5분이 지나면 에이전트를 끝낸다(TimeoutStartSec).
# 그 전에 현재 스냅샷을 보내거나 보관해야 한다.
_RESEND_LIMIT = 120.0
log = logging.getLogger("swinventory.agent")


class SpoolingTransport(BaseTransport):
    """보내지 못하면 스풀에 보관하고 다음 실행에서 오래된 순으로 다시 보낸다.

    순서 보존: 스풀이 비워지지 않았으면 현재 스냅샷은 항상 맨 뒤에 들어간다.
    스풀이 고장 나면 순서보다 전달을 앞세워 현재 스냅샷을 바로 보낸다.
    """

    def __init__(self, inner: BaseTransport, spool: Spool, monotonic: Callable[[], float] = time.monotonic):
        self._inner = inner
        self._spool = spool
        self._monotonic = monotonic

    def flush(self) -> None:
        """스풀을 모두 보낸다. 남으면 멈춘 이유를 던진다."""
        self._drain(limit=math.inf)

    def send(self, snapshot: Snapshot) -> SendOutcome:
        try:
            self._drain(limit=_RESEND_LIMIT)
        except SpoolError as exc:
            log.error("%s. 현재 스냅샷은 바로 보냅니다", exc)
        except TransportError as exc:
            return self._keep(snapshot, exc, tried=False)
        try:
            return self._inner.send(snapshot)
        except PermanentTransportError:
            raise  # 같은 내용을 다시 보내도 소용없으므로 보관하지 않는다
        except TransportError as exc:
            return self._keep(snapshot, exc, tried=True)

    def _drain(self, limit: float) -> None:
        started = self._monotonic()
        while item := self._spool.oldest():
            if self._monotonic() - started > limit:
                raise TransportError("보관한 스냅샷이 많아 나머지는 다음 실행에서 보냅니다")
            try:
                self._inner.send(item.snapshot)
            except PermanentTransportError as exc:
                log.error("보관한 스냅샷(%s)을 서버가 거절해 격리합니다: %s", item.snapshot.collected_at, exc)
                self._spool.reject(item, str(exc))
            else:
                self._spool.delete(item)

    def _keep(self, snapshot: Snapshot, cause: TransportError, *, tried: bool) -> SendOutcome:
        try:
            self._spool.put(snapshot)
        except SpoolError as exc:
            log.error("%s", exc)
            if tried:
                raise cause
            return self._inner.send(snapshot)
        log.warning("전송 실패, 스풀에 보관: %s", cause)
        return SendOutcome.SPOOLED
