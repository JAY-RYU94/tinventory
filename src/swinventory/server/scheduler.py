"""서버가 떠 있는 동안 때가 된 작업을 시작한다.

Schedule 의 다음 때는 마지막 실행의 기록(job_runs)에서 구한다. 그래서 서버를 다시 띄워도 간격이 이어지고, 사람이 시작한 실행도 간격에 든다.
서버를 여러 대 띄우면 저마다 때를 보지만 JobRunner 가 하나만 돌게 한다.
"""
from __future__ import annotations

import logging
import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Callable, Mapping, Sequence

from swinventory.server.jobs import Job, JobRunner
from swinventory.server.repo.errors import RepositoryError

ACTOR = "예약 실행"
RETRY = timedelta(minutes=5)  # 실패가 이어질 때마다 두 배로 늘린다. 첫 실패 뒤에는 10분이다

log = logging.getLogger("swinventory.jobs")


class Planned(ABC):
    """때가 되면 도는 작업 하나. last 는 그 작업의 마지막 실행(JobRunner.status 의 행)이고, 돈 적이 없으면 None 이다."""

    job: Job

    @abstractmethod
    def start_if_due(self, runner: JobRunner, last: Mapping[str, Any] | None, now: datetime) -> None: ...

    @abstractmethod
    def is_overdue(self, last: Mapping[str, Any], now: datetime) -> bool:
        """때가 지나도록 성공하지 못하고 있는가."""


@dataclass(frozen=True)
class Schedule(Planned):
    """정해진 간격으로 돈다."""

    job: Job
    every: timedelta

    def start_if_due(self, runner: JobRunner, last: Mapping[str, Any] | None, now: datetime) -> None:
        if self.is_due(last, now):
            runner.start(self.job, ACTOR)

    def is_due(self, last: Mapping[str, Any] | None, now: datetime) -> bool:
        """마지막 실행(JobRunner.status 의 행)이 이럴 때 지금 시작해야 하는가."""
        if last is None:
            return True
        if last["state"] == "running":
            return False
        if last["state"] == "ok":
            since, pause = last["started_at"], self.every
        else:
            failures = last["failures"] + (last["state"] == "interrupted")  # 끊긴 실행은 다음 실행이 넘겨받을 때 센다
            since, pause = last["heartbeat_at"], min(self.every, RETRY * 2 ** min(failures, 20))
        # 시계가 앞서 있던 서버가 남긴 기록도 그만큼 떨어져 있으면 때가 된 것으로 본다. 그러지 않으면 그 시각까지 멈춘다
        return abs(now - datetime.fromisoformat(since)) >= pause

    def is_overdue(self, last: Mapping[str, Any], now: datetime) -> bool:
        """마지막으로 성공한 지, 성공한 적이 없으면 이 실행을 시작한 지 간격의 두 배가 지났다. 돌고 있어도 그렇다고 본다.
        끝나지 않는 실행은 실패로 남지 않는다."""
        return now - datetime.fromisoformat(last["last_success_at"] or last["started_at"]) >= 2 * self.every


class Scheduler:
    def __init__(self, runner: JobRunner, schedules: Sequence[Planned], clock: Callable[[], datetime], *, poll: timedelta = timedelta(minutes=1)):
        self._runner, self._schedules, self._clock, self._poll = runner, schedules, clock, poll
        self._stopping = threading.Event()
        self._thread: threading.Thread | None = None

    def tick(self) -> None:
        """때가 된 작업을 시작한다."""
        last = {row["name"]: row for row in self._runner.status()}
        for schedule in self._schedules:
            schedule.start_if_due(self._runner, last.get(schedule.job.name), self._clock())

    def start(self) -> None:
        self._stopping.clear()
        self._thread = threading.Thread(target=self._loop, name="swinventory-scheduler", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        """새 작업을 시작하지 않는다. 돌고 있는 작업은 기다리지 않는다. 끝내지 못한 실행은 다시 떴을 때 이어받는다."""
        self._stopping.set()
        self._thread.join(timeout=5)

    def _loop(self) -> None:
        while not self._stopping.is_set():
            try:
                self.tick()
            except RepositoryError as exc:
                log.warning("예약 실행의 때를 확인하지 못했다. 다음에 다시 본다: %s", exc)
            except Exception:  # noqa: BLE001 - 한 번의 실패로 그 뒤의 예약까지 멈추면 아무도 모르게 정리와 동기화가 끊긴다
                log.exception("예약 실행 확인 실패")
            self._stopping.wait(self._poll.total_seconds())
