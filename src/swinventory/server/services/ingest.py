from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterable

from swinventory.common.models import Snapshot
from swinventory.server.domain import SOFTWARE_PREFIX, ChangeEvent, EventType, HostRecord, software_collector
from swinventory.server.repo.base import ConflictError, DeadlockError, InventoryRepository, retry_once_on
from swinventory.server.services.identity import IdentityWatch
from swinventory.server.services.state import SECTIONS, SyncContext
from swinventory.server.services.timing import Timing
from swinventory.server.timeutil import normalize_ts, parse_ts

_MAX_COLLECTORS = 64  # 한 호스트에서 기억하는 수집기 수. 매번 새 이름을 보내는 호스트의 행이 끝없이 늘지 않게 한다
_MAX_PACKAGES = 100_000  # 한 호스트에 남기는 설치 항목 수. 스냅샷 하나에 담을 수 있는 수와 같다
_EVENTS_PER_DAY = 100_000  # 한 호스트가 하루에 남기는 이력. 목록을 통째로 바꿔 가며 보내면 한 번에 20만 건이 쌓인다. OS 를 올린 날에도 수천 건이다


@dataclass(frozen=True)
class Reception:
    """스냅샷을 받으면서 알게 된 것."""

    truncated: frozenset[str] = frozenset()  # 일부만 담겨 이전 상태와 비교할 수 없는 수집기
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
    - 상한에서 잘렸거나 보낸 쪽이 비교할 수 없다고 알린 목록은 저장하되 비교하지 않는다. 다음 온전한 회차가 새 기준선이다.
    - 꺼진 수집기의 값은 지운다. 제거된 것이 아니라 더는 알 수 없는 것이라 항목마다 이벤트를 남기지 않는다.
      그 source 를 이번에 다른 수집기가 모았으면 지우지 않고 비교한다.
    - 한 호스트에 남는 설치 항목은 한 번에 받는 수까지다. 이번에 담지 않은 source 까지 합해 넘으면 담지 않은 것을 잊는다. 다시 오면 기준선이다.
    - 현재 상태보다 먼저 모은 스냅샷은 보관만 한다. 시각은 이 서버의 시계로 옮겨 비교하고 이벤트에도 그 시각을 적는다.
    - 하루의 상한을 넘은 이벤트는 저장하지 않고 몇 건인지만 남긴다. 현재 상태는 상한과 관계없이 저장한다.
      일반 사용자도 일으킬 수 있는 변경(프로젝트 의존성, 포트)은 상한의 절반까지만 쓴다. 한 사용자가 OS 와 커널의 이력을 밀어내지 못한다.
    """

    def __init__(self, repo: InventoryRepository, clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)):
        self._repo = repo
        self._clock = clock
        self._sections = [section(repo) for section in SECTIONS]
        self._identity = IdentityWatch(repo)

    @retry_once_on(ConflictError, DeadlockError)
    def ingest(self, snap: Snapshot, reception: Reception = Reception()) -> IngestResult:
        """동시 요청(재전송·같은 호스트 중복 기동)이 유니크 제약에 부딪히면 되돌리고 한 번 다시 한다.
        다시 할 때는 상대가 만든 행이 보이므로 duplicate/applied 로 자연스럽게 수렴한다."""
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
        events = self._within_a_day(snap.host_id, events, timing.received)
        repo.add_events(snap.host_id, snapshot_id, at, events)
        host.hostname, host.agent_version, host.last_snapshot_at = snap.hostname, snap.agent_version, at
        host.last_errors, host.last_warnings = dict(snap.errors), dict(snap.warnings)
        return IngestResult("baseline" if is_new else "applied", len(events))

    def _within_a_day(self, host_id: str, events: list[ChangeEvent], now: datetime) -> list[ChangeEvent]:
        """받은 시각으로 센다. 보낸 쪽이 적은 시각으로 세면 날짜를 바꿔 가며 상한을 피할 수 있다."""
        if not events:
            return events
        used = self._repo.events_received_since(host_id, normalize_ts(now - timedelta(days=1)))
        kept = [event for event in events if not event.open_to_any_user][:max(0, _EVENTS_PER_DAY - used)]
        kept += [event for event in events if event.open_to_any_user][:max(0, _EVENTS_PER_DAY // 2 - used - len(kept))]
        if len(kept) == len(events):
            return events
        return [*kept, ChangeEvent(EventType.EVENTS_OMITTED, "host", "events", new_value=str(len(events) - len(kept)))]

    def _sync(self, snap: Snapshot, host: HostRecord, truncated: Iterable[str], at: str) -> list[ChangeEvent]:
        repo, host_id, events = self._repo, snap.host_id, []
        results = {row["source"]: row for row in repo.source_freshness(host_id)}
        turned_off = [collector for collector in snap.disabled if results.get(collector, {}).get("state") != "disabled"]
        filled = self._sources_of(snap.collected)
        forgotten = [*self._silent_longest(snap, results), *self._crowded_out(snap, filled)]
        known, gone = repo.synced_sources(host_id), [*turned_off, *forgotten]
        partial = self._sources_of(truncated) & filled  # 하나도 담지 못해 실패가 된 수집기는 이전 상태가 온전하다
        ctx = SyncContext(snap, host, known - partial, at)
        for section in self._sections:
            if sources := section.sources_of(gone) - filled:
                section.clear(ctx, sources)
            if sources := section.sources_of(snap.collected):
                events += section.sync(ctx, sources)
        repo.forget_collectors(host_id, forgotten)
        repo.forget_sources(host_id, (partial | (self._sources_of(gone) - filled)) & known)
        repo.mark_sources_synced(host_id, filled - partial - known, at)
        return events + [ChangeEvent(EventType.COLLECTOR_DISABLED, "collector", collector)
                         for collector in turned_off if results.get(collector, {}).get("last_success_at")]

    @staticmethod
    def _silent_longest(snap: Snapshot, results: dict[str, dict[str, Any]]) -> list[str]:
        """기억할 수를 넘겨서 잊을 수집기. 이번에 보고하지 않은 것 가운데 마지막 보고가 오래된 것부터다."""
        reported = {*snap.collected, *snap.errors, *snap.disabled}
        silent = sorted((name for name in results if name not in reported), key=lambda name: results[name]["last_attempt_at"])
        return silent[:max(0, len(reported) + len(silent) - _MAX_COLLECTORS)]

    def _crowded_out(self, snap: Snapshot, filled: set[str]) -> set[str]:
        """이번에 담지 않은 것까지 합해 한 번에 받는 수를 넘기면 담지 않은 것은 모두 잊는다. 정상 서버는 넘기지 않는다.

        source 이름을 바꿔 가며 보내면 앞의 것이 남아, 한 서버의 설치가 한 번에 받는 수의 수십 배로 쌓인다."""
        left = {source: count for source, count in self._repo.package_counts(snap.host_id).items() if source not in filled}
        if len(snap.packages) + sum(left.values()) <= _MAX_PACKAGES:
            return set()
        return {name for source in left for name in (SOFTWARE_PREFIX + source, software_collector(source))}

    def _sources_of(self, collectors: Iterable[str]) -> set[str]:
        return set().union(*(section.sources_of(collectors) for section in self._sections))
