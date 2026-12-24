from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable, Iterable

from swinventory.common.models import Snapshot
from swinventory.server.domain import ChangeEvent, HostRecord
from swinventory.server.repo.base import ConflictError, InventoryRepository
from swinventory.server.services.state import SECTIONS, SyncContext
from swinventory.server.timeutil import normalize_ts


@dataclass(frozen=True)
class Reception:
    """스냅샷 본문에는 없고 받는 쪽만 아는 것."""

    truncated: frozenset[str] = frozenset()  # 상한을 넘어 일부만 담긴 수집기


@dataclass(frozen=True)
class IngestResult:
    status: str  # baseline | applied | duplicate | stale
    event_count: int = 0


class FutureSnapshotError(ValueError):
    """정상 수집 시각보다 크게 앞선 스냅샷은 최신 상태로 기록하지 않는다."""


class IngestService:
    """스냅샷 1건 = 트랜잭션 1건. diff 규칙:

    - 호스트의 첫 스냅샷은 기준선이라 이벤트가 없다.
    - collected 에 없는(=실패한) source 는 동기화하지 않는다 → 일시 오류로 '전부 삭제됨'이 쏟아지지 않는다.
    - 호스트에서 처음 성공한 source 도 그 source 의 기준선이다(첫 회차에 실패했던 경우).
    - 상한에서 잘린 목록은 저장하되 비교하지 않는다. 다음 온전한 회차가 새 기준선이다.
    """

    def __init__(self, repo: InventoryRepository,
                 clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc), *,
                 max_future_seconds: int | None = None):
        self._repo = repo
        self._clock = clock
        self._max_future_seconds = max_future_seconds
        self._sections = [section(repo) for section in SECTIONS]

    def ingest(self, snap: Snapshot, reception: Reception = Reception()) -> IngestResult:
        """동시 요청(재전송·같은 호스트 중복 기동)이 유니크 제약에 부딪히면 롤백 후 한 번 재시도한다.
        재시도에서는 상대가 만든 행이 보이므로 duplicate/applied 로 자연스럽게 수렴한다."""
        try:
            return self._ingest_once(snap, reception)
        except ConflictError:
            return self._ingest_once(snap, reception)

    def _ingest_once(self, snap: Snapshot, reception: Reception) -> IngestResult:
        repo = self._repo
        now = self._clock()
        received = normalize_ts(now)
        collected_at = normalize_ts(snap.collected_at)
        if self._max_future_seconds is not None and collected_at > normalize_ts(now + timedelta(seconds=self._max_future_seconds)):
            raise FutureSnapshotError
        with repo.ingest_transaction(snap.host_id):
            host = repo.get_host(snap.host_id)
            if repo.snapshot_exists(snap.host_id, collected_at):
                return IngestResult("duplicate")
            is_new = host is None
            if is_new:  # snapshots FK 때문에 호스트 행을 먼저 만든다
                host = HostRecord(snap.host_id, snap.hostname, snap.agent_version,
                                  first_seen=received, last_seen=received, last_snapshot_at=collected_at)
                repo.upsert_host(host)
            snapshot_id = repo.insert_snapshot(snap.host_id, collected_at, received, snap.collected, snap.errors)
            if collected_at < host.last_snapshot_at:
                return IngestResult("stale")  # 늦게 도착한 옛 스냅샷은 보관만 한다

            repo.record_source_results(snap.host_id, snap.collected, snap.errors, collected_at)
            events = self._sync(snap, host, reception.truncated, received)
            self._update_host(snap, host, collected_at, received)
            repo.add_events(snap.host_id, snapshot_id, collected_at, events)
            return IngestResult("baseline" if is_new else "applied", len(events))

    def _sync(self, snap: Snapshot, host: HostRecord, truncated: Iterable[str], at: str) -> list[ChangeEvent]:
        repo, events = self._repo, []
        known, partial, synced = repo.synced_sources(snap.host_id), set(), set()
        for section in self._sections:
            partial.update(source for collector in truncated for source in section.sources(collector))
        ctx = SyncContext(snap, host, known - partial, at)
        for section in self._sections:
            if sources := {source for collector in snap.collected for source in section.sources(collector)}:
                events += section.sync(ctx, sources)
                synced |= sources
        repo.mark_sources_synced(snap.host_id, synced - partial - known, at)
        repo.forget_sources(snap.host_id, partial & known)
        return events

    def _update_host(self, snap: Snapshot, host: HostRecord, collected_at: str, received: str) -> None:
        host.hostname = snap.hostname
        host.agent_version = snap.agent_version
        host.last_seen = received
        host.last_snapshot_at = collected_at
        host.last_errors, host.last_warnings = dict(snap.errors), dict(snap.warnings)
        self._repo.upsert_host(host)
