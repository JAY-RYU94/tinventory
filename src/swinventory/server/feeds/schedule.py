"""취약점 동기화 일정. 관리자가 화면에서 정한 시각에 하루 한 번 돌고, 실패하면 받지 못한 자료만 10분 간격으로 다시 받는다.

때와 결과는 DB 에 있다. 서버를 여러 대 띄우면 저마다 때를 보지만, 상태를 바꾸는 데 성공한 한 대만 시작한다. 사람이 시작한 동기화와는
JobRunner 가 하나만 돌게 하고, 그동안 온 때는 지나치지 않고 남아 다음 확인 때 시작한다.
"""
from __future__ import annotations

import json
import logging
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, time, timedelta, timezone
from typing import Annotated, Any, Literal
from zoneinfo import ZoneInfo

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, ValidationError

from swinventory.server.feeds.sync import SOURCES, FeedSyncJob
from swinventory.server.jobs import Job, JobResult, JobRunner, Progress
from swinventory.server.repo.base import InventoryRepository
from swinventory.server.scheduler import ACTOR, RETRY, Planned
from swinventory.server.setting_store import Changed, SettingStore
from swinventory.server.timeutil import normalize_ts, parse_ts

log = logging.getLogger("swinventory.jobs")

RETRY_AFTER = timedelta(minutes=10)


def _known_zone(value: str) -> str:
    try:
        ZoneInfo(value)
    except (KeyError, ValueError, OSError):
        raise ValueError("IANA 시간대를 확인하세요.") from None
    return value


ClockTime = Annotated[str, Field(pattern=r"^(?:[01][0-9]|2[0-3]):[0-5][0-9]$")]
Zone = Annotated[str, Field(min_length=1, max_length=96, pattern=r"^[a-zA-Z0-9_+/-]+$"), AfterValidator(_known_zone)]
Retries = Annotated[int, Field(ge=0, le=5)]


class Plan(BaseModel):
    """관리자가 고치는 값. 옛 형식의 저장값에는 실행 상태가 함께 들어 있어 모르는 항목은 넘긴다."""

    model_config = ConfigDict(strict=True, frozen=True, extra="ignore")
    enabled: bool = True
    time: ClockTime = "03:00"
    timezone: Zone = "Asia/Seoul"
    retries: Retries = 3

    def next_daily(self, now: datetime) -> str | None:
        """now 뒤에 처음 오는 실행 시각. 서머타임에 두 번 오는 시각은 앞의 것만 보고, 건너뛴 시각은 그만큼 뒤로 민다."""
        if not self.enabled:
            return None
        zone = ZoneInfo(self.timezone)
        at = datetime.combine(now.astimezone(zone).date(), time.fromisoformat(self.time), zone)
        return normalize_ts(at if at.astimezone(timezone.utc) > now else at + timedelta(days=1))

    def daily_part(self) -> tuple[bool, str, str]:
        return self.enabled, self.time, self.timezone


class PlanStore(SettingStore[Plan]):
    key, title = "vulnerability_schedule_v1", "동기화 일정"

    def _parse(self, raw: str | None) -> Plan:
        if raw is None:
            return Plan()
        try:
            return Plan.model_validate_json(raw)
        except ValidationError:  # 관리자가 정한 것을 알 수 없으면 밖으로 묻지 않는다
            log.warning("저장된 동기화 일정을 읽을 수 없어 자동 동기화를 끈 것으로 본다")
            return Plan(enabled=False)

    def _dump(self, value: Plan) -> str:
        return value.model_dump_json()


State = Literal["idle", "running", "retry_wait", "failed", "ok"]


@dataclass(frozen=True)
class Run:
    """일정의 실행 상태. 모든 규칙이 여기 있고 DB 도 시계도 모른다."""

    next_run_at: str | None = None
    last_attempt_at: str | None = None
    last_success_at: str | None = None
    state: State = "idle"
    retries_used: int = 0
    failed_sources: list[str] = field(default_factory=list)

    def begun(self, plan: Plan, now: datetime) -> Run | None:
        """지금 시작해야 하면 시작한 상태. 다음 때는 끝날 때까지 넘기지 않는다. 도중에 죽으면 다음에 떠 있는 서버가 이어받는다."""
        at = normalize_ts(now)
        if not plan.enabled or self.next_run_at is None or self.next_run_at > at:
            return None
        started = replace(self, state="running", last_attempt_at=at)
        # 다음 날의 때까지 놓쳤으면 밀린 재시도 대신 전체를 한 번 받는다
        if self.state in ("retry_wait", "running") and self.last_attempt_at and plan.next_daily(parse_ts(self.last_attempt_at)) > at:
            return replace(started, retries_used=self.retries_used + (self.state == "retry_wait"))
        return replace(started, retries_used=0, failed_sources=[])

    def finished(self, started: Run, plan: Plan, failed: list[str], now: datetime) -> Run:
        at = normalize_ts(now)
        done = replace(self, state="failed" if failed else "ok", failed_sources=failed, last_success_at=self.last_success_at if failed else at)
        if self.next_run_at != started.next_run_at:  # 도는 동안 관리자가 바꾼 일정이다
            return done
        daily, retry = plan.next_daily(now), normalize_ts(now + RETRY_AFTER)
        if failed and self.retries_used < plan.retries and daily and retry < daily:
            return replace(done, state="retry_wait", next_run_at=retry)
        return replace(done, next_run_at=daily)

    def replanned(self, before: Plan, after: Plan, now: datetime) -> Run:
        """관리자가 일정을 바꾼 뒤의 상태. 재시도 횟수만 바꿨으면 정해진 때를 옮기지 않는다."""
        if before.daily_part() == after.daily_part() and not (self.state == "retry_wait" and self.retries_used >= after.retries):
            return self
        return self.restarted(after, now)

    def restarted(self, plan: Plan, now: datetime) -> Run:
        """다음 때를 지금부터 다시 구한 상태. 기다리던 재시도는 그만둔다."""
        return replace(self, next_run_at=plan.next_daily(now), state="failed" if self.state == "retry_wait" else self.state)

    def is_adrift(self, plan: Plan, now: datetime) -> bool:
        """다음 때가 틀렸는가. 그대로 두면 아무도 시작하지 않는다. 바른 시계로는 다음다음 때보다 뒤일 수 없으니 그런 것은 앞서 있던 시계가
        남긴 것이고, 켜져 있는데 비어 있으면 일정을 읽지 못하던 동안 정한 것이다."""
        latest = plan.next_daily(now + timedelta(days=1))
        return latest is not None and (self.next_run_at is None or self.next_run_at > latest)


class DailySync(Planned):
    """하루 한 번 도는 취약점 동기화."""

    KEY = "vulnerability_schedule_state_v1"  # 일정과 따로 둔다. 함께 두면 새벽에 한 번 돌 때마다 열어 둔 화면의 저장이 409 가 된다

    def __init__(self, repo: InventoryRepository, clock: Callable[[], datetime], sync: FeedSyncJob):
        self._repo, self._clock, self.job, self.plans = repo, clock, sync, PlanStore(repo, clock)
        self._corrected_at: datetime | None = None  # 틀린 때를 마지막으로 고친 시각

    # ---- 때를 보고 시작하기

    def start_if_due(self, runner: JobRunner, last: Mapping[str, Any] | None, now: datetime) -> None:
        run, plan = _parse(self._repo.get_setting(self.KEY)), self.plans.load()  # 상태부터 읽는다. 그사이 끈 것이 '켜져 있는데 다음 때가 빈' 것으로 보이면 안 된다
        if run is None:  # 처음 떴다. 첫 실행은 다음에 오는 때다
            self._update(lambda found: found or Run(next_run_at=plan.next_daily(now)))
        elif run.is_adrift(plan, now):
            # 시계가 며칠 다른 서버가 함께 떠 있으면 고칠 때마다 그 서버가 바로 돈다. 쉬지 않고 돌지 않게 하루에 한 번만 고친다
            if self._corrected_at is None or abs(now - self._corrected_at) >= timedelta(days=1):
                self._corrected_at = now
                self._update(lambda found: run.restarted(plan, now) if found == run else None)
        elif run.begun(plan, now) and now >= _resumable(run, last, now) and (begin := self._reserve(runner, now)):
            begin()

    def _reserve(self, runner: JobRunner, now: datetime) -> Callable[[], None] | None:
        """상태와 실행 권리를 한 트랜잭션에서 얻는다. 사람이 시작한 것이 돌고 있으면 상태를 되돌려 때를 남겨 둔다."""
        try:
            with self._repo.transaction():
                raw = self._repo.get_setting(self.KEY)
                run = _parse(raw)
                started = run and run.begun(self.plans.load(), now)  # 앞서 본 뒤에 다른 서버가 끝냈거나 관리자가 껐을 수 있다
                if not started or not self._repo.replace_setting(self.KEY, raw, _dump(started), normalize_ts(now)):
                    return None
                begin = runner.reserve(_ScheduledSync(self, self.job, started), ACTOR)
                if begin is None:
                    raise _Busy
                return begin
        except _Busy:
            return None

    def finish(self, started: Run, failed: list[str]) -> None:
        def ended(run: Run | None) -> Run | None:
            if run is None or (run.state, run.last_attempt_at) != ("running", started.last_attempt_at):
                return None  # 신호가 끊긴 사이 다른 서버가 넘겨받았다
            return run.finished(started, self.plans.load(), failed, self._clock())

        self._update(ended)

    def _update(self, make: Callable[[Run | None], Run | None]) -> None:
        """읽은 그대로일 때만 바꾼다. 그사이 바뀌었으면 새 상태로 다시 한다. make 가 None 을 주면 그대로 둔다."""
        while True:
            raw = self._repo.get_setting(self.KEY)
            run = _parse(raw)
            after = make(run)
            if after is None or after == run or self._repo.replace_setting(self.KEY, raw, _dump(after), normalize_ts(self._clock())):
                return

    # ---- 화면과 개요

    def view(self, last: Mapping[str, Any] | None) -> dict[str, Any]:
        """화면에 보일 일정과 상태. last 는 JobRunner.status 의 행이다."""
        (plan, revision), now = self.plans.read(), self._clock()
        run = _parse(self._repo.get_setting(self.KEY)) or Run(next_run_at=plan.next_daily(now))
        if run.state == "running" and not _alive(last):  # 도중에 서버가 죽었다. 켜져 있으면 곧 이어받는다
            resume = max(run.next_run_at, normalize_ts(_resumable(run, last, now))) if run.next_run_at else None
            run = replace(run, state="failed", next_run_at=resume)
        return {**plan.model_dump(), "revision": revision, **asdict(run)}

    def change(self, plan: Plan, expected_revision: str | None) -> Changed[Plan]:
        """일정과 다음 때를 함께 바꾼다. 감사 기록도 함께 남도록 부르는 쪽이 트랜잭션을 연다."""
        changed, now = self.plans.change(lambda _: plan, expected_revision), self._clock()
        self._update(lambda run: run.replanned(changed.before, plan, now) if run else Run(next_run_at=plan.next_daily(now)))
        return changed

    def is_overdue(self, last: Mapping[str, Any], now: datetime) -> bool:
        """켜져 있는데 마지막으로 성공한 지(없으면 이 실행을 시작한 지) 이틀이 지났다."""
        return self.plans.load().enabled and now - parse_ts(last["last_success_at"] or last["started_at"]) >= timedelta(days=2)


class _Busy(Exception):
    """다른 동기화가 돌고 있다."""


class _ScheduledSync(Job):
    """사람이 시작한 것과 같은 작업이다. 끝난 뒤 일정의 상태를 적는 것만 다르다."""

    name, title = FeedSyncJob.name, FeedSyncJob.title

    def __init__(self, schedule: DailySync, sync: FeedSyncJob, started: Run):
        self._schedule, self._started = schedule, started
        self._sync = sync.limited_to(started.failed_sources) if started.failed_sources else sync

    def run(self, progress: Progress) -> JobResult:
        failed = self._started.failed_sources or list(SOURCES)  # 예상하지 못한 오류로 멈추면 모두 받지 못한 것이다
        try:
            result = self._sync.run(progress)
            failed = [row["source"] for row in result.detail["feeds"] if row["state"] in ("partial", "failed")]
            return result
        finally:
            self._schedule.finish(self._started, failed)


def _alive(last: Mapping[str, Any] | None) -> bool:
    return last is not None and last["state"] == "running" and last["actor_name"] == ACTOR


def _resumable(run: Run, last: Mapping[str, Any] | None, now: datetime) -> datetime:
    """도중에 죽은 실행을 이어받아도 되는 시각. 메모리가 모자라 죽었다면 살아날 때마다 바로 시작해서는 서버를 계속 죽인다."""
    if run.state != "running" or last is None or last["state"] not in ("running", "interrupted") or last["actor_name"] != ACTOR:
        return datetime.min.replace(tzinfo=timezone.utc)
    heard = parse_ts(last["heartbeat_at"])
    if last["state"] == "interrupted" and heard > now:  # 앞서 있던 시계가 남긴 신호다. 언제 죽었는지 알 수 없다
        return now
    return heard + min(timedelta(days=1), RETRY * 2 ** min(last["failures"] + 1, 20))


def _parse(raw: str | None) -> Run | None:
    try:
        return Run(**json.loads(raw)) if raw else None
    except (TypeError, ValueError):
        return None


def _dump(run: Run) -> str:
    return json.dumps(asdict(run))
