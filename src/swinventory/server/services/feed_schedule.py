"""DB에 보존한 일정을 각 서버가 확인하고, 잠금을 얻은 한 곳에서만 실행한다."""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from datetime import datetime, time, timedelta, timezone
from threading import Event
from typing import Callable, Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from apscheduler.schedulers.background import BackgroundScheduler
from pydantic import BaseModel, ConfigDict, Field, field_validator
from starlette.concurrency import run_in_threadpool

from swinventory.server.accounts import Accounts
from swinventory.server.repo.base import ConflictError, InventoryRepository
from swinventory.server.timeutil import normalize_ts
from swinventory.server.vulnerabilities import VulnerabilityFeedService

log = logging.getLogger(__name__)
_SETTING = "vulnerability_schedule_v1"
_RETRY_DELAY = timedelta(minutes=10)


class ScheduleConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    enabled: bool
    time: str = Field(pattern=r"^(?:[01][0-9]|2[0-3]):[0-5][0-9]$")
    timezone: str = Field(min_length=1, max_length=96, pattern=r"^[a-zA-Z0-9_+/-]+$")
    retries: int = Field(ge=0, le=5)

    @field_validator("timezone")
    @classmethod
    def valid_zone(cls, value: str) -> str:
        try:
            ZoneInfo(value)
        except (ValueError, ZoneInfoNotFoundError) as exc:
            raise ValueError("IANA 시간대를 확인하세요.") from exc
        return value

    def next_daily(self, now: datetime) -> str | None:
        if not self.enabled:
            return None
        zone = ZoneInfo(self.timezone)
        today = now.astimezone(zone).date()
        # 서머타임에 두 번 오는 시각은 첫 번째만, 건너뛴 시각은 전환 폭만큼 뒤로 보낸다.
        candidate = datetime.combine(today, time.fromisoformat(self.time), zone)
        if candidate.astimezone(timezone.utc) <= now:
            candidate += timedelta(days=1)
        return normalize_ts(candidate)


class ScheduleUpdate(ScheduleConfig):
    expected_revision: int = Field(ge=1)


class ScheduleState(ScheduleConfig):
    revision: int = 1
    next_run_at: str | None = None
    last_attempt_at: str | None = None
    last_success_at: str | None = None
    state: Literal["idle", "running", "retry_wait", "failed", "ok"] = "idle"
    retries_used: int = 0
    failed_sources: list[str] = Field(default_factory=list)

    def due(self, now: datetime) -> bool:
        return self.enabled and self.next_run_at is not None and self.next_run_at <= normalize_ts(now)


class FeedSchedule:
    def __init__(self, repo: InventoryRepository, accounts: Accounts,
                 feeds: VulnerabilityFeedService, clock: Callable[[], datetime]):
        self.repo = repo
        self.accounts = accounts
        self.feeds = feeds
        self.clock = clock
        self.stop = Event()

    def load(self) -> ScheduleState:
        raw = self.repo.get_setting(_SETTING)
        if raw is None:
            now = self.clock()
            initial = ScheduleState(enabled=True, time="03:00", timezone="Asia/Seoul", retries=3)
            initial.next_run_at = initial.next_daily(now)
            if self.repo.replace_setting(_SETTING, None, initial.model_dump_json(), normalize_ts(now)):
                return initial
            raw = self.repo.get_setting(_SETTING)
        return ScheduleState.model_validate_json(raw)

    def _store(self, state: ScheduleState, now: datetime) -> None:
        self.repo.set_setting(_SETTING, state.model_dump_json(), normalize_ts(now))

    def update(self, body: ScheduleUpdate) -> ScheduleState:
        """호출자가 accounts.admin 잠금 안에서 세션을 재검증한다."""
        current = self.load()
        if current.revision != body.expected_revision:
            raise ConflictError("다른 관리자가 일정을 변경했습니다. 새로고침 후 다시 시도하세요.")
        now = self.clock()
        updated = current.model_copy(update=body.model_dump(exclude={"expected_revision"}))
        updated.revision += 1
        if (current.enabled, current.time, current.timezone) != (body.enabled, body.time, body.timezone):
            updated.next_run_at = body.next_daily(now)
            if current.state == "retry_wait":
                updated.state = "failed"
        elif current.state == "retry_wait" and current.retries_used >= body.retries:
            updated.state = "failed"
            updated.next_run_at = body.next_daily(now)
        self._store(updated, now)
        return updated

    def _begin(self) -> ScheduleState | None:
        # 잠금을 기다리는 사이 다른 워커가 완료했거나 관리자가 해제했을 수 있다.
        with self.repo.auth_lock():
            state = self.load()
            now = self.clock()
            if not state.due(now) or self.stop.is_set():
                return None
            at = normalize_ts(now)
            self.accounts.ensure_admin_token_actor(at)
            self.repo.set_setting("vulnerability_sync_requested_by", "scheduler", at)
            # 새 일일 일정까지 놓쳤다면 오래된 재시도 대신 전체를 한 번 갱신한다.
            if (state.state in ("retry_wait", "running") and state.last_attempt_at
                    and state.next_daily(datetime.fromisoformat(state.last_attempt_at)) > at):
                if state.state == "retry_wait":
                    state.retries_used += 1
            else:
                state.retries_used = 0
                state.failed_sources = []
            state.state = "running"
            state.last_attempt_at = at
            # 완료 전까지 기한을 넘기지 않는다. 프로세스가 죽으면 다음 워커가 이어받는다.
            self._store(state, now)
            return state

    def _finish(self, started: ScheduleState, failed: list[str]) -> None:
        with self.repo.auth_lock():
            state = self.load()
            now = self.clock()
            state.failed_sources = failed
            state.state = "failed" if failed else "ok"
            if not failed:
                state.last_success_at = normalize_ts(now)
            # 실행 중 관리자가 변경한 예약 시각과 비활성화 설정을 보존한다.
            if state.next_run_at == started.next_run_at:
                state.next_run_at = state.next_daily(now)
                retry = normalize_ts(now + _RETRY_DELAY)
                if failed and state.retries_used < state.retries and state.next_run_at and retry < state.next_run_at:
                    state.state = "retry_wait"
                    state.next_run_at = retry
            self._store(state, now)

    def run_due(self) -> None:
        if self.stop.is_set() or not self.load().due(self.clock()):
            return
        with self.repo.vulnerability_sync_lock() as acquired:
            if not acquired or (started := self._begin()) is None:
                return
            try:
                failed = self.feeds.sync_scheduled(started.failed_sources, self.stop)
            except Exception as exc:
                log.error("취약점 자동 동기화 실패 (%s)", type(exc).__name__)
                failed = started.failed_sources or ["cisa_kev", "nvd", "osv", "nvd_cpe"]
            if not self.stop.is_set():
                self._finish(started, failed)

    def _tick(self) -> None:
        try:
            self.run_due()
        except Exception as exc:
            log.error("취약점 동기화 일정 확인 실패 (%s)", type(exc).__name__)

    @asynccontextmanager
    async def lifespan(self, app):
        self.stop.clear()
        initial = await run_in_threadpool(self.load)
        scheduler = BackgroundScheduler(timezone=timezone.utc)
        # DB가 기준이므로 다른 워커의 설정 변경도 다음 분부터 적용한다.
        immediate = {"next_run_time": datetime.now(timezone.utc)} if initial.due(self.clock()) else {}
        scheduler.add_job(self._tick, "cron", second=0, max_instances=1, coalesce=True,
                          misfire_grace_time=None, **immediate)
        scheduler.start()
        try:
            yield
        finally:
            self.stop.set()
            await run_in_threadpool(scheduler.shutdown, wait=True)
