from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Iterable

from swinventory.common.models import Snapshot
from swinventory.server.domain import ChangeEvent, EventType, HostRecord
from swinventory.server.repo.base import ConflictError, InventoryRepository
from swinventory.server.services.identity import IdentityWatch
from swinventory.server.services.state import SECTIONS, SyncContext
from swinventory.server.services.timing import Timing
from swinventory.server.timeutil import normalize_ts, parse_ts


@dataclass(frozen=True)
class Reception:
    """스냅샷 본문에는 없고 받는 쪽만 아는 것."""

    truncated: frozenset[str] = frozenset()  # 상한을 넘어 일부만 담긴 수집기
    sent_at: str | None = None               # 보내는 순간에 본 보낸 서버의 시계
    token_id: str | None = None              # 환경변수 토큰이면 None
    address: str = ""


@dataclass(frozen=True)
class IngestResult:
    status: str  # baseline | applied | duplicate | stale
    event_count: int = 0


class IngestService:
    """스냅샷 1건 = 트랜잭션 1건. diff 규칙:

    - 호스트의 첫 스냅샷은 기준선이라 이벤트가 없다.
    - collected 에 없는(=실패한) source 는 동기화하지 않는다 → 일시 오류로 '전부 삭제됨'이 쏟아지지 않는다.
    - 호스트에서 처음 성공한 source 도 그 source 의 기준선이다(첫 회차에 실패했던 경우).
    - 상한에서 잘린 목록은 저장하되 비교하지 않는다. 다음 온전한 회차가 새 기준선이다.
    - 꺼진 수집기의 값은 지운다. 제거된 것이 아니라 더는 알 수 없는 것이라 항목마다 이벤트를 남기지 않는다.
    - 현재 상태보다 먼저 모은 스냅샷은 보관만 한다. 시각은 이 서버의 시계로 옮겨 비교하고 이벤트에도 그 시각을 적는다.
    """

    def __init__(self, repo: InventoryRepository, clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)):
        self._repo = repo
        self._clock = clock
        self._sections = [section(repo) for section in SECTIONS]
        self._identity = IdentityWatch(repo)

    def ingest(self, snap: Snapshot, reception: Reception = Reception()) -> IngestResult:
        """동시 요청(재전송·같은 호스트 중복 기동)이 유니크 제약에 부딪히면 롤백 후 한 번 재시도한다.
        재시도에서는 상대가 만든 행이 보이므로 duplicate/applied 로 자연스럽게 수렴한다."""
        try:
            return self._ingest_once(snap, reception)
        except ConflictError:
            return self._ingest_once(snap, reception)

    def _ingest_once(self, snap: Snapshot, reception: Reception) -> IngestResult:
        repo, timing = self._repo, Timing.of(snap.collected_at, reception.sent_at, self._clock())
        received = normalize_ts(timing.received)
        with repo.ingest_transaction(snap.host_id):
            host = repo.get_host(snap.host_id)
            is_new = host is None
            if is_new:  # snapshots FK 때문에 호스트 행을 먼저 만든다
                host = HostRecord(snap.host_id, snap.hostname, snap.agent_version, first_seen=received, last_seen=received,
                                  last_snapshot_at=normalize_ts(timing.at))
                repo.upsert_host(host)
            result = self._store(snap, host, timing, reception, is_new=is_new)
            host.last_seen, host.clock_skew_seconds = received, timing.skew_seconds(stale=result.status == "stale")
            repo.upsert_host(host)
            return result

    def _store(self, snap: Snapshot, host: HostRecord, timing: Timing, reception: Reception, *, is_new: bool) -> IngestResult:
        repo = self._repo
        collected_at, received, at = (normalize_ts(value) for value in (timing.collected, timing.received, timing.at))
        if repo.snapshot_exists(snap.host_id, collected_at):
            return IngestResult("duplicate")
        snapshot_id = repo.insert_snapshot(snap, collected_at=collected_at, received_at=received, token_id=reception.token_id, address=reception.address)
        if not is_new and timing.precedes(parse_ts(host.last_snapshot_at)):
            return IngestResult("stale")
        from_another_host, events = self._identity.observe(host, snap.hostname, snapshot_id, timing.received)
        changes = self._sync(snap, host, reception.truncated, received)
        if not from_another_host:
            events += changes
        repo.record_source_results(snap.host_id, snap.collected, snap.errors, snap.disabled, at)
        repo.add_events(snap.host_id, snapshot_id, at, events)
        host.hostname, host.agent_version, host.last_snapshot_at = snap.hostname, snap.agent_version, at
        host.last_errors, host.last_warnings = dict(snap.errors), dict(snap.warnings)
        return IngestResult("baseline" if is_new else "applied", len(events))

    def _sync(self, snap: Snapshot, host: HostRecord, truncated: Iterable[str], at: str) -> list[ChangeEvent]:
        repo, host_id, events = self._repo, snap.host_id, []
        known, partial = repo.synced_sources(host_id), self._sources_of(truncated)
        results = {row["source"]: row for row in repo.source_freshness(host_id)}
        turned_off = [collector for collector in snap.disabled if results.get(collector, {}).get("state") != "disabled"]
        ctx = SyncContext(snap, host, known - partial, at)
        for section in self._sections:
            if sources := section.sources_of(turned_off):
                section.clear(ctx, sources)
            if sources := section.sources_of(snap.collected):
                events += section.sync(ctx, sources)
        repo.forget_sources(host_id, (partial | self._sources_of(turned_off)) & known)
        repo.mark_sources_synced(host_id, self._sources_of(snap.collected) - partial - known, at)
        return events + [ChangeEvent(EventType.COLLECTOR_DISABLED, "collector", collector)
                         for collector in turned_off if results.get(collector, {}).get("last_success_at")]

    def _sources_of(self, collectors: Iterable[str]) -> set[str]:
        return set().union(*(section.sources_of(collectors) for section in self._sections))
