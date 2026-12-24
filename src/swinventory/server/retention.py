"""보존 기간 정리. 명령줄과 예약 실행이 함께 쓴다."""
from __future__ import annotations

import logging
from dataclasses import astuple, dataclass
from datetime import datetime, timedelta
from typing import Callable

from swinventory.server.jobs import Job, JobResult, Progress
from swinventory.server.repo.base import InventoryRepository
from swinventory.server.timeutil import normalize_ts

MAX_DAYS = 36_500

log = logging.getLogger("swinventory.jobs")


@dataclass(frozen=True)
class Retention:
    """보존 일수. None 인 항목은 지우지 않는다."""

    snapshots: float | None = None
    events: float | None = None
    hosts: float | None = None   # 이만큼 수집이 없는 호스트와 그 이력 전체
    tokens: float | None = None  # 만료되거나 회수된 지 이만큼 지난 API 토큰

    def __post_init__(self) -> None:
        if not all(days is None or 0 <= days <= MAX_DAYS for days in astuple(self)):
            raise ValueError(f"일수는 0~{MAX_DAYS} 범위로 적으세요")

    def __bool__(self) -> bool:
        return any(days is not None for days in astuple(self))


class PruneJob(Job):
    """감사 기록은 지우지 않는다. 지운 토큰의 번호와 이름이 거기에 남는다."""

    name, title = "prune", "보존 기간 정리"

    def __init__(self, repo: InventoryRepository, clock: Callable[[], datetime], keep: Retention):
        self._repo, self._clock, self._keep = repo, clock, keep

    def run(self, progress: Progress) -> JobResult:
        now, keep = self._clock(), self._keep
        cutoffs = {name: None if days is None else normalize_ts(now - timedelta(days=days))
                   for name, days in (("snapshots_before", keep.snapshots), ("events_before", keep.events), ("hosts_before", keep.hosts))}
        removed = self._repo.prune(normalize_ts(now), **cutoffs)
        if keep.tokens is not None:
            removed["tokens"] = self._repo.delete_ended_tokens("api", now - timedelta(days=keep.tokens))
        log.info("%s: %s", self.title, ", ".join(f"{name} {count}" for name, count in removed.items()))
        return JobResult("ok", removed)
