"""취약점 자료를 모두 받고 판정까지 마치는 작업. 화면의 단추와 sync-feeds 명령이 함께 쓴다."""
from __future__ import annotations

from collections.abc import Callable, Collection
from copy import copy
from datetime import datetime
from typing import Any

from swinventory.server.auth import ApiSettings
from swinventory.server.feeds.base import BaseFeed, log
from swinventory.server.feeds.fetcher import HttpxJsonFetcher, JsonFetcher, Timer
from swinventory.server.feeds.kev import KevFeed
from swinventory.server.feeds.nvd import NvdFeed
from swinventory.server.feeds.osv import OsvDisabled, OsvFeed
from swinventory.server.feeds.windows import WindowsFeed
from swinventory.server.jobs import Job, JobResult, Progress
from swinventory.server.repo.base import InventoryRepository

CHOICES = ("kev", "nvd", "osv")
SOURCES = {KevFeed.source: "kev", NvdFeed.source: "nvd", OsvFeed.source: "osv", WindowsFeed.source: "nvd"}  # Windows 판정은 NVD 자료를 받은 뒤에 한다


class FeedSyncJob(Job):
    """한 피드가 실패해도 다음 피드를 계속한다. 판정은 자료를 모두 받은 뒤에 한 번만 한다."""

    name, title = "vulnerability_feeds", "취약점 자료 동기화"

    def __init__(self, repo: InventoryRepository, clock: Callable[[], datetime], settings: ApiSettings, *,
                 connect: Callable[[], JsonFetcher] = HttpxJsonFetcher, timer: Timer = Timer(), only: Collection[str] = CHOICES):
        self._repo, self._clock, self._settings = repo, clock, settings
        self._connect, self._timer, self._only = connect, timer, only

    def limited_to(self, sources: Collection[str]) -> FeedSyncJob:
        """같은 방법으로 이 자료만 다시 받는 작업."""
        job = copy(self)
        job._only = tuple(dict.fromkeys(SOURCES[source] for source in sources))
        return job

    def run(self, progress: Progress) -> JobResult:
        with self._connect() as web:
            feeds = self._feeds(web)
            rows = [{"source": feed.source, "title": feed.title, "state": "waiting", "done": 0, "total": 0, "records": None, "error": ""}
                    for feed in feeds]
            for feed, row in zip(feeds, rows):
                def report(done: int, total: int) -> None:
                    row.update(state="running", done=done, total=total)
                    progress({"feeds": rows})

                report(0, 0)
                result = feed.sync(report)
                row.update(state=result.state, records=result.records, error=result.error)
                log.info("%s: %s", feed.title, result.state)
        return _summary(rows)

    def _feeds(self, web: JsonFetcher) -> list[BaseFeed]:
        repo, clock, timer, settings = self._repo, self._clock, self._timer, self._settings
        feeds: list[BaseFeed] = []
        if "kev" in self._only:
            feeds.append(KevFeed(repo, clock, web, timer))
        if "nvd" in self._only:
            feeds.append(NvdFeed(repo, clock, web, timer, settings.nvd_api_key or ""))
        if "osv" in self._only:
            feeds.append(OsvFeed(repo, clock, web, timer, settings.osv_exclude) if settings.osv_enabled else OsvDisabled(repo, clock))
        if "nvd" in self._only:
            feeds.append(WindowsFeed(repo, clock))
        return feeds


def _summary(rows: list[dict[str, Any]]) -> JobResult:
    unfinished = [row for row in rows if row["state"] in ("partial", "failed")]
    if not unfinished:
        return JobResult("ok", {"feeds": rows})
    downloads = {row["state"] for row in rows if row["source"] != WindowsFeed.source} - {"disabled"}
    return JobResult("failed" if downloads == {"failed"} else "partial", {"feeds": rows},
                     f"끝까지 마치지 못한 항목이 있습니다: {', '.join(row['title'] for row in unfinished)}")
