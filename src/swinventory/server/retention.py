"""보존 기간 정리. 명령줄과 예약 실행이 함께 쓴다."""
from __future__ import annotations

import logging
from dataclasses import astuple, dataclass, replace
from datetime import datetime, timedelta
from itertools import pairwise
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

    def __init__(self, repo: InventoryRepository, clock: Callable[[], datetime], keep: Retention, *, unattended: bool = False):
        self._repo, self._clock, self._keep, self._unattended = repo, clock, keep, unattended

    def run(self, progress: Progress) -> JobResult:
        now, keep = self._clock(), self._keep
        if keep.hosts is not None and self._unattended and not self._heard_daily(now):
            log.info("최근 사흘 가운데 수집을 하나도 받지 못한 날이 있어, 수집이 없는 호스트를 이번에는 지우지 않습니다.")
            keep = replace(keep, hosts=None)
        cutoffs = {name: None if days is None else normalize_ts(now - timedelta(days=days))
                   for name, days in (("snapshots_before", keep.snapshots), ("events_before", keep.events), ("hosts_before", keep.hosts))}
        removed = self._repo.prune(normalize_ts(now), **cutoffs)
        if keep.tokens is not None:
            removed["tokens"] = self._repo.delete_ended_tokens("api", now - timedelta(days=keep.tokens))
        log.info("%s: %s", self.title, ", ".join(f"{name} {count}" for name, count in removed.items()))
        return JobResult("ok", removed)

    def _heard_daily(self, now: datetime) -> bool:
        """이 서버가 꺼져 있었거나 에이전트가 닿지 못했으면 모든 호스트가 함께 조용하다. 다시 받기 시작하자마자 지우면
        아직 보고하지 않은 호스트의 태그와 승인까지 잃는다."""
        edges = [normalize_ts(now - timedelta(days=ago)) for ago in (3, 2, 1, 0)]
        return all(self._repo.received_between(since, until) for since, until in pairwise(edges))
