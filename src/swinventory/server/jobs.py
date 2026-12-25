"""화면 요청과 따로 도는 작업(취약점 피드 동기화, 보존 기간 정리 등)의 공통 실행기.

화면의 단추와 명령줄이 같은 Job 을 같은 실행기로 돌린다. 한 작업은 서버 프로세스가 여러 개여도 동시에 하나만
돈다. 실행 중인 프로세스가 죽으면 신호가 끊기고, lease 가 지난 뒤 다음 실행이 넘겨받는다.
"""
from __future__ import annotations

import logging
import threading
from abc import ABC, abstractmethod
from contextvars import Context
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Callable, ClassVar, Literal, Mapping
from uuid import uuid4

from swinventory.server.repo.errors import RepositoryError
from swinventory.server.repo.jobs import JobRepository
from swinventory.server.timeutil import normalize_ts

log = logging.getLogger("swinventory.jobs")

Progress = Callable[[Mapping[str, Any]], None]


@dataclass(frozen=True)
class JobResult:
    """partial 은 다음 실행이 이어서 할 일이 남았다는 뜻이다. error 는 화면에 보여도 되는 문구만 담는다."""

    state: Literal["ok", "partial", "failed"]
    detail: Mapping[str, Any] = field(default_factory=dict)
    error: str = ""


class Job(ABC):
    name: ClassVar[str]    # 실행 기록의 키
    title: ClassVar[str]   # 화면과 로그에 쓰는 이름

    @abstractmethod
    def run(self, progress: Progress) -> JobResult:
        """작업을 끝까지 한다. 긴 작업은 트랜잭션 밖에서 progress 를 불러 진행 상황을 남긴다."""


class _Superseded(BaseException):
    """신호가 끊긴 사이 다른 실행이 이 작업을 넘겨받았다. 단계별 실패를 넘기고 계속하는 작업도 여기서는 멈춰야 한다."""


def _in_thread(work: Callable[[], None]) -> None:
    # 빈 컨텍스트에서 돌린다. 요청의 트랜잭션(ContextVar)을 이어받으면 응답이 끝난 연결에 쓰게 된다.
    threading.Thread(target=Context().run, args=(work,), name="swinventory-job", daemon=True).start()


class JobRunner:
    def __init__(self, repo: JobRepository, clock: Callable[[], datetime], *, lease: timedelta = timedelta(minutes=5),
                 spawn: Callable[[Callable[[], None]], None] = _in_thread):
        self._repo = repo
        self._clock = clock
        self._lease = lease
        self._spawn = spawn

    def run(self, job: Job, actor_name: str) -> JobResult | None:
        """끝날 때까지 기다린다. 이미 실행 중이거나 도중에 다른 실행이 넘겨받았으면 None."""
        owner = self._claim(job, actor_name)
        return self._finish(job, owner) if owner else None

    def start(self, job: Job, actor_name: str) -> bool:
        """백그라운드에서 시작한다. 이미 실행 중이면 False. 진행 상황과 결과는 status() 로 본다."""
        begin = self.reserve(job, actor_name)
        if begin is not None:
            begin()
        return begin is not None

    def reserve(self, job: Job, actor_name: str) -> Callable[[], None] | None:
        """실행 권리만 얻고, 백그라운드에서 시작하는 함수를 돌려준다. 이미 실행 중이면 None.

        권리는 호출자의 트랜잭션에 들어가므로 감사 기록과 함께 남길 수 있다. 돌려준 함수는 커밋한 뒤에 부른다."""
        owner = self._claim(job, actor_name)
        return None if owner is None else lambda: self._spawn(lambda: self._finish(job, owner))

    def status(self) -> list[dict[str, Any]]:
        """작업별 마지막 실행. 신호가 끊긴 실행은 interrupted 로 보인다."""
        (oldest, newest), found = self._signals_alive(), []
        for row in self._repo.list_jobs():
            del row["owner"]
            found.append({**row, "state": "interrupted"} if row["state"] == "running" and not oldest <= row["heartbeat_at"] <= newest else row)
        return found

    def _signals_alive(self) -> tuple[str, str]:
        """돌고 있는 실행의 신호가 있을 수 있는 시각의 처음과 끝. 시계가 앞서 있던 서버가 도중에 죽으면 한참 뒤의 시각이 남는데,
        그것을 살아 있다고 보면 그 시각이 될 때까지 아무도 그 작업을 시작하지 못한다."""
        now = self._clock()
        return normalize_ts(now - self._lease), normalize_ts(now + self._lease)

    def _claim(self, job: Job, actor_name: str) -> str | None:
        owner = uuid4().hex
        return owner if self._repo.claim_job(job.name, owner, actor_name, normalize_ts(self._clock()), *self._signals_alive()) else None

    def _finish(self, job: Job, owner: str) -> JobResult | None:
        done = threading.Event()
        beat = threading.Thread(target=self._keep_alive, args=(job, owner, done), name="swinventory-job-signal", daemon=True)
        beat.start()
        try:
            result = self._execute(job, owner)
        except _Superseded:
            log.warning("%s: 다른 실행이 넘겨받아 중단했다", job.title)
            return None
        finally:
            done.set()
            beat.join()
        recorded = self._repo.finish_job(job.name, owner, result.state, normalize_ts(self._clock()), result.detail, result.error)
        return result if recorded else None

    def _execute(self, job: Job, owner: str) -> JobResult:
        def progress(detail: Mapping[str, Any]) -> None:
            if not self._repo.touch_job(job.name, owner, normalize_ts(self._clock()), detail):
                raise _Superseded

        try:
            with self._repo.without_time_limit():
                return job.run(progress)
        except Exception:  # noqa: BLE001 - 원인은 로그에만 남긴다. 예외 문구에는 주소나 값이 들어 있을 수 있다
            log.exception("%s 실패", job.title)
            return JobResult("failed", error="예상하지 못한 오류입니다. 서버 로그를 확인하세요.")

    def _keep_alive(self, job: Job, owner: str, done: threading.Event) -> None:
        while not done.wait(self._lease.total_seconds() / 5):
            try:
                self._repo.touch_job(job.name, owner, normalize_ts(self._clock()))
            except RepositoryError as exc:
                log.warning("%s: 실행 신호를 남기지 못했다(%s)", job.title, exc)
