"""이미 받아 둔 NVD 자료로 설치된 Windows 를 판정한다. 외부와 통신하지 않는다."""
from __future__ import annotations

from swinventory.server.feeds.base import BaseFeed, FeedResult, Report
from swinventory.server.feeds.nvd import NvdFeed
from swinventory.server.feeds.windows_assessment import assess


class WindowsFeed(BaseFeed):
    source, title = "nvd_cpe", "Windows 판정"

    def _run(self, report: Report) -> FeedResult:
        systems = self._repo.windows_vulnerability_inputs()
        # 계산을 마치고 저장한다. 계산하는 동안 쓰기 잠금을 쥐면 수집이 밀린다.
        matches = list(assess(systems, self._repo.windows_vulnerability_cves())) if systems else []
        records = self._repo.replace_automated_vulnerability_matches(matches, self._started, self.source)
        nvd = next((row["state"] for row in self._repo.vulnerability_feed_status() if row["source"] == NvdFeed.source), "")
        if systems and nvd != "ok":
            return FeedResult("partial", records=records, data_version="",
                              error="NVD 자료를 끝까지 받지 못해 지금까지 받은 CVE 로만 판정했습니다. NVD 동기화를 마치면 다시 판정합니다.")
        return FeedResult("ok", records=records, data_version="")
