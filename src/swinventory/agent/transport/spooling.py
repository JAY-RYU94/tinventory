from __future__ import annotations

import logging
import math
import time
from typing import Callable

from swinventory.agent.transport.base import (
    BaseTransport, PermanentTransportError, SendOutcome, ServerFaultError, TokenRejectedError, TransportError,
)
from swinventory.agent.transport.spool import Spool, SpoolError, SpoolItem
from swinventory.common.models import Snapshot

# 초. 설치 스크립트가 만드는 systemd 유닛은 5분이 지나면 에이전트를 끝낸다(TimeoutStartSec).
# 그 전에 현재 스냅샷을 보내거나 보관해야 한다.
_RESEND_LIMIT = 120.0
log = logging.getLogger("swinventory.agent")

Suspects = list[tuple[SpoolItem, ServerFaultError]]  # 이번 실행에서 5xx 를 받았지만 건너뛴 항목


class SpoolingTransport(BaseTransport):
    """보내지 못하면 스풀에 보관하고 다음 실행에서 오래된 순으로 다시 보낸다.

    순서 보존: 스풀이 비워지지 않았으면 현재 스냅샷은 항상 맨 뒤에 들어간다.
    스풀이 고장 나면 순서보다 전달을 앞세워 현재 스냅샷을 바로 보낸다.

    5xx 는 서버가 고장 났거나 그 스냅샷의 내용이 원인이다. 맨 앞 항목이 세 번째 실행에서도 받으면 다음 것까지 보내 보고,
    뒤의 것이 성공했을 때만 앞의 것을 격리한다. 횟수만으로 격리하면 긴 장애 때 멀쩡한 스냅샷을 버리게 된다.
    내다보는 수는 실행마다 하나씩 늘린다. 매번 전체 상태를 보내므로 문제 파일이 있던 동안 쌓인 것은 모두 막는 항목이다.
    """

    def __init__(self, inner: BaseTransport, spool: Spool, monotonic: Callable[[], float] = time.monotonic):
        self._inner = inner
        self._spool = spool
        self._monotonic = monotonic

    def flush(self) -> None:
        """스풀을 모두 보낸다. 남으면 멈춘 이유를 던진다."""
        if suspects := self._drain(host_id=None, limit=math.inf):
            raise suspects[0][1]

    def send(self, snapshot: Snapshot) -> SendOutcome:
        suspects: Suspects = []
        try:
            suspects = self._drain(snapshot.host_id, _RESEND_LIMIT)
        except SpoolError as exc:
            log.error("%s. 현재 스냅샷은 바로 보냅니다", exc)
        except TransportError as exc:
            return self._keep(snapshot, exc, tried=False)
        try:
            outcome = self._inner.send(snapshot)
        except PermanentTransportError:
            raise  # 같은 내용을 다시 보내도 소용없으므로 보관하지 않는다
        except TransportError as exc:
            return self._keep(snapshot, exc, tried=True)
        try:
            self._isolate(suspects)
        except SpoolError as exc:
            log.error("%s", exc)
        return outcome

    def _drain(self, host_id: str | None, limit: float) -> Suspects:
        """오래된 순으로 보낸다. 멈춰야 하면 이유를 던지고, 끝까지 갔으면 건너뛴 항목을 돌려준다."""
        suspects: Suspects = []
        started = self._monotonic()
        while item := self._spool.oldest(after=suspects[-1][0] if suspects else None):
            if self._monotonic() - started > limit:
                raise TransportError("보관한 스냅샷이 많아 나머지는 다음 실행에서 보냅니다")
            try:
                self._inner.send(item.snapshot)
            except PermanentTransportError as exc:
                self._reject(item, exc)
            except ServerFaultError as exc:
                self._spool.record_server_error(item)
                suspects.append((item, exc))
                if len(suspects) >= suspects[0][0].server_errors:  # 이번이 N 번째 실행이면 뒤로 N-2 개까지
                    raise
            except TokenRejectedError as exc:
                if exc.status != 403 or host_id in (None, item.snapshot.host_id):
                    raise
                self._reject(item, exc)  # 서버 식별자가 바뀌었다. 이 서버의 토큰으로는 옛 식별자의 스냅샷을 보낼 수 없다
            else:
                self._spool.delete(item)
                self._isolate(suspects)
        return suspects

    def _isolate(self, suspects: Suspects) -> None:
        for item, cause in suspects:
            self._reject(item, cause)
        suspects.clear()

    def _reject(self, item: SpoolItem, cause: TransportError) -> None:
        log.error("보관한 스냅샷(%s)을 서버가 받지 않아 격리합니다: %s", item.snapshot.collected_at, cause)
        self._spool.reject(item, str(cause))

    def _keep(self, snapshot: Snapshot, cause: TransportError, *, tried: bool) -> SendOutcome:
        try:
            self._spool.put(snapshot, server_errors=int(tried and isinstance(cause, ServerFaultError)))
        except SpoolError as exc:
            log.error("%s", exc)
            if tried:
                raise cause
            return self._inner.send(snapshot)
        log.warning("전송 실패, 스풀에 보관: %s", cause)
        if isinstance(cause, TokenRejectedError):
            raise cause  # 기다려도 낫지 않으므로 보관했더라도 알린다
        return SendOutcome.SPOOLED
