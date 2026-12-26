"""이미 받아 둔 NVD 자료로 설치된 Windows 를 판정한다. 외부와 통신하지 않는다."""
from __future__ import annotations

from swinventory.server.feeds.base import BaseFeed, FeedResult, Report
from swinventory.server.feeds.nvd import NvdFeed
from swinventory.server.feeds.windows_assessment import assess
from swinventory.server.impact import IMPACTS, NO_MATCH, PENDING


class WindowsFeed(BaseFeed):
    source, title = "nvd_cpe", "Windows NVD CPE 자동 판정"

    def _run(self, report: Report) -> FeedResult:
        systems, programs = self._repo.windows_vulnerability_inputs(), self._repo.windows_program_inputs()
        nvd = next((row for row in self._repo.vulnerability_feed_status() if row["source"] == NvdFeed.source), None)
        # 한 번도 끝까지 받지 못했으면 걸리지 않은 CVE 는 없는 것이 아니라 아직 받지 않은 것일 수 있다.
        otherwise = IMPACTS[NO_MATCH if nvd and nvd["last_success_at"] else PENDING]
        # 계산을 마치고 저장한다. 계산하는 동안 쓰기 잠금을 쥐면 수집이 밀린다.
        terms = [*(["cpe:2.3:o:microsoft:windows"] if systems else []), *(["cpe:2.3:a:"] if programs else [])]
        values = list(assess(systems, programs, self._repo.vulnerability_conditions(*terms), otherwise)) if terms else []
        records = self._repo.replace_assessments(self.source, values, self._started)
        if values and (nvd is None or nvd["state"] != "ok"):
            return FeedResult("partial", records=records, data_version="",
                              error="NVD 자료를 끝까지 받지 못해 지금까지 받은 CVE 로만 판정했습니다. NVD 동기화를 마치면 다시 판정합니다.")
        return FeedResult("ok", records=records, data_version="")
