"""개요 가운데 서버를 운영하는 데 필요한 부분. 손봐야 하는 것에는 problem 을 붙인다. 없으면 None 이다."""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Literal, Mapping, Sequence

from swinventory.server.accounts.directory import TokenDirectory
from swinventory.server.inventory import Inventory
from swinventory.server.jobs import JobRunner
from swinventory.server.overview import OverviewSection
from swinventory.server.refusals import RefusedReports
from swinventory.server.repo.vulnerability import VulnerabilityRepository
from swinventory.server.scheduler import Planned

FEED_FRESH = timedelta(days=7)  # 새 취약점은 날마다 나온다. 이보다 오래된 자료의 '일치 없음'은 믿기 어렵다
_JOB_FIELDS = ("name", "state", "started_at", "finished_at", "last_success_at", "detail", "error", "failures")
_FEED_FIELDS = ("source", "state", "last_success_at", "last_attempt_at", "last_error")


class TokenSection(OverviewSection):
    """살펴봐야 하는 토큰의 수. 이름과 주인은 관리자만 보는 토큰 목록에 있다."""

    def __init__(self, directory: TokenDirectory):
        self._directory = directory

    def build(self, now: datetime) -> dict[str, Any]:
        return {"tokens": self._directory.alerts()}


class RefusedSection(OverviewSection):
    """수집을 거절당하고 있는 에이전트의 수. 이 프로세스가 받은 요청만 센다."""

    def __init__(self, refused: RefusedReports):
        self._refused = refused

    def build(self, now: datetime) -> dict[str, Any]:
        return {"refused_agent_count": len(self._refused.recent())}


class JobSection(OverviewSection):
    """보존 기간 정리와 취약점 동기화의 마지막 결과. 예약한 작업이 돌지 않으면 실패도 남지 않으므로 오래된 것을 따로 가려낸다."""

    def __init__(self, runner: JobRunner, schedules: Sequence[Planned]):
        self._runner = runner
        self._schedules = {schedule.job.name: schedule for schedule in schedules}

    def build(self, now: datetime) -> dict[str, Any]:
        return {"jobs": [{**{key: row[key] for key in _JOB_FIELDS}, "problem": self._problem(row, now)} for row in self._runner.status()]}

    def _problem(self, row: dict[str, Any], now: datetime) -> Literal["failed", "interrupted", "overdue"] | None:
        if row["state"] in ("failed", "interrupted"):
            return row["state"]
        schedule = self._schedules.get(row["name"])
        return "overdue" if schedule and schedule.is_overdue(row, now) else None


def feed_freshness(row: Mapping[str, Any], now: datetime) -> dict[str, Any]:
    """마지막으로 다 받은 지 얼마나 됐고(age_seconds) 그래서 손봐야 하는가(problem). 운영자가 끈 피드는 문제로 보지 않는다."""
    age = now - datetime.fromisoformat(row["last_success_at"]) if row["last_success_at"] else None
    if row["state"] in ("disabled", "failed"):
        problem = None if row["state"] == "disabled" else "failed"
    else:
        problem = "stale" if age is None or age > FEED_FRESH else None
    return {"age_seconds": None if age is None else int(age.total_seconds()), "problem": problem}


class FeedSection(OverviewSection):
    """취약점 자료를 마지막으로 다 받은 지 얼마나 됐는가."""

    def __init__(self, repo: VulnerabilityRepository, reasons: bool = True):
        self._repo = repo
        self._reasons = reasons

    def within(self, seen: Inventory) -> OverviewSection:
        """담당자도 자료가 멈춘 것은 알아야 0건을 안전하다고 읽지 않는다. 오류에는 다른 서버의 배포판이 적히기도 한다."""
        return FeedSection(self._repo, reasons=False)

    def build(self, now: datetime) -> dict[str, Any]:
        rows = [{**{key: row[key] for key in _FEED_FIELDS}, **feed_freshness(row, now)} for row in self._repo.vulnerability_feed_status()]
        return {"feeds": rows if self._reasons else [{**row, "last_error": ""} for row in rows]}
