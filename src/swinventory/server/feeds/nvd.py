"""NVD CVE API 2.0. 처음에는 전체를, 그 뒤에는 수정된 CVE 만 받는다."""
from __future__ import annotations

import json
from collections.abc import Iterator
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timedelta, timezone
from typing import Any

from swinventory.server.feeds.base import CVE_ID, DownloadFeed, FeedResult, Report, clean_date, clean_links, clean_text, dicts
from swinventory.server.feeds.fetcher import FeedError, JsonFetcher, PatientFetcher, Timer
from swinventory.server.timeutil import normalize_ts

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

PAGE_SIZE = 2000                  # NVD 가 한 번에 주는 최대치
_LONGEST_WINDOW = timedelta(days=119)  # NVD 는 120일보다 긴 구간을 거절한다. 경계 계산이 어긋나도 넘지 않게 하루를 남긴다
_LATE_ARRIVAL = timedelta(hours=1)     # 수정 시각보다 늦게 조회에 나타나는 CVE 를 놓치지 않게 구간을 겹친다
_REREAD = 200                     # 구간의 쪽을 겹쳐 받는 건수. 쪽 사이에 이만큼 빠져도 되돌아가지 않고 나아간다
_MAX_STALLS = 10                  # 연달아 이만큼 나아가지 못하면 다음 실행으로 미룬다
# 요청을 시작하는 간격(초). NVD 의 한도는 30초에 키 없이 5회, 키가 있으면 50회다.
_INTERVAL, _INTERVAL_WITH_KEY = 6.5, 0.7


@dataclass(frozen=True)
class Page:
    start: int
    total: int
    served_at: str | None  # NVD 의 시계
    rows: list[dict[str, Any]]


@dataclass(frozen=True)
class NvdCursor:
    """어디까지 받았는지. 쪽을 저장할 때마다 피드 상태에 함께 남겨, 끊겨도 이어서 받는다.

    수정 시각이 until 이전인 CVE 는 모두 받았다(None 이면 아직 전체를 받는 중이다). end 가 있으면 그 시각까지의
    구간을 받는 중이고, 목록의 앞에서부터 read 건을 읽었다.
    """

    until: str | None = None
    end: str | None = None
    served_at: str | None = None  # 구간의 첫 쪽을 준 시각
    read: int = 0
    total: int = 0

    @classmethod
    def load(cls, saved: str) -> NvdCursor:
        """읽을 수 없는 커서(이전 버전의 형식 포함)는 버리고 전체를 다시 받는다."""
        try:
            return cls(**json.loads(saved))
        except (ValueError, TypeError):
            return cls()

    def dump(self) -> str:
        return json.dumps(asdict(self), sort_keys=True)

    def opened(self, target: str) -> NvdCursor:
        if self.until is None:
            return NvdCursor(end=target)
        until = min(self.until, target)  # 서버 시계를 뒤로 맞췄어도 시작이 끝보다 늦은 구간을 요청하지 않는다
        return NvdCursor(until=until, end=min(target, normalize_ts(_moment(until) - _LATE_ARRIVAL + _LONGEST_WINDOW)))

    def params(self) -> dict[str, str]:
        if self.until is None:  # 전체 목록은 게시일 순서라 수정돼도 자리가 그대로고 새 CVE 는 끝에 붙는다
            return {"startIndex": str(self.read), "resultsPerPage": str(PAGE_SIZE)}
        return {"startIndex": str(max(0, self.read - _REREAD)), "resultsPerPage": str(PAGE_SIZE),
                "lastModStartDate": _nvd_time(_moment(self.until) - _LATE_ARRIVAL), "lastModEndDate": _nvd_time(_moment(self.end))}

    def advanced(self, page: Page) -> NvdCursor:
        # 읽은 CVE 가 다시 수정되면 구간에서 빠지고 뒤의 목록이 당겨진다. 줄어든 만큼은 읽지 않은 것으로 되돌린다.
        read = max(0, self.read - max(0, self.total - page.total))
        if page.start <= read:
            read = max(read, page.start + len(page.rows))
        moved = replace(self, read=read, total=page.total, served_at=self.served_at or page.served_at or self.end)
        if read < page.total:
            return moved
        # 우리 시계가 앞서 있으면 구간의 끝은 NVD 에 아직 오지 않은 시각이다. 그때까지 받은 것으로 치면 그 사이의 수정을 놓친다.
        return replace(moved, until=min(self.end, moved.served_at), end=None)


class NvdFeed(DownloadFeed[dict[str, Any], Page]):
    source, title = "nvd", "NVD"

    def __init__(self, repo, clock, web: JsonFetcher, timer: Timer, api_key: str = ""):
        super().__init__(repo, clock)
        # 403 은 요청이 잦다는 뜻으로도 온다.
        self._web = PatientFetcher(web, timer, interval=_INTERVAL_WITH_KEY if api_key else _INTERVAL, also_retry={403})
        self._headers = {"apiKey": api_key} if api_key else {}
        self._cursor = NvdCursor()
        self._unsettled = False

    def _fetch(self, report: Report) -> Iterator[dict[str, Any]]:
        self._cursor = NvdCursor.load(next((row["data_version"] for row in self._repo.vulnerability_feed_status()
                                            if row["source"] == self.source), ""))
        stalls, resumed = 0, self._cursor.end is not None
        while True:
            if self._cursor.end is None:
                self._cursor = self._cursor.opened(self._started)
            before = self._cursor
            yield self._page(before.params())
            report(self._cursor.read, self._cursor.total)
            if self._cursor.end is None:
                # 끝이 NVD 의 지금보다 뒤였다면 더 받을 구간이 없다. 이어받은 구간이라면 그 '지금'은 지난 실행 때다.
                if before.end == self._started or self._cursor.until < before.end and not resumed:
                    return
                stalls, resumed = 0, False
            elif self._cursor.read > before.read:
                stalls = 0
            elif (stalls := stalls + 1) == _MAX_STALLS:
                self._unsettled = True
                return

    def _page(self, params: dict[str, str]) -> dict[str, Any]:
        try:
            return self._web.get_json(NVD_URL, params=params, headers=self._headers)
        except FeedError as exc:
            if exc.status not in (403, 404):  # NVD 는 잘못된 키에 404 로 답한다
                raise
            advice = ("API 키(SWINV_NVD_API_KEY)가 맞는지 확인하세요." if self._headers
                      else "잠시 뒤 다시 실행하거나 SWINV_NVD_API_KEY 에 API 키를 설정하세요.")
            raise FeedError(f"NVD 가 요청을 거절했습니다(HTTP {exc.status}). {advice}", status=exc.status) from exc

    def _parse(self, payload: dict[str, Any]) -> Page:
        start, total, items = (payload.get(key) for key in ("startIndex", "totalResults", "vulnerabilities"))
        if type(start) is not int or type(total) is not int or min(start, total) < 0 or not isinstance(items, list):
            raise FeedError("NVD 의 응답 형식이 달라 읽지 못했습니다. 서버를 최신 버전으로 올려야 할 수 있습니다.",
                            detail=f"startIndex={start!r} totalResults={total!r} vulnerabilities={type(items).__name__}")
        if not total and self._cursor.until is None:  # 수정된 것이 없는 구간은 있어도 전체 목록이 빌 수는 없다
            raise FeedError("NVD 가 빈 목록을 보내 반영하지 않았습니다. 잠시 뒤 다시 실행하세요. 이어서 받습니다.")
        return Page(start, total, clean_date(payload.get("timestamp")), [_row(item) for item in items])

    def _store(self, page: Page) -> None:
        moved = self._cursor.advanced(page)
        self._repo.upsert_nvd_vulnerabilities(page.rows, self._started)
        self._repo.record_vulnerability_feed(
            self.source, "partial", self._started, error="아직 다 받지 못했습니다. 실행이 끊겼다면 다시 실행하세요. 이어서 받습니다.",
            data_version=moved.dump(), records=moved.read if self._cursor.until is None else None)
        self._cursor = moved

    def _finish(self) -> FeedResult:
        if self._unsettled:
            return FeedResult("partial", error="받는 동안 NVD 의 목록이 계속 바뀌어 끝까지 받지 못했습니다. 다음 실행이 이어서 받습니다.")
        return FeedResult("ok", records=self._repo.count_nvd_vulnerabilities())


def _moment(stamp: str) -> datetime:
    return datetime.fromisoformat(stamp)


def _nvd_time(at: datetime) -> str:
    return at.astimezone(timezone.utc).isoformat(timespec="milliseconds")


def _row(item: Any) -> dict[str, Any]:
    cve = item.get("cve") if isinstance(item, dict) else None
    cve = cve if isinstance(cve, dict) else {}
    cve_id = clean_text(cve.get("id"), 32)
    if not CVE_ID.fullmatch(cve_id):
        raise FeedError("NVD 의 응답에 CVE 번호가 없는 항목이 있어 저장하지 않았습니다.", detail=f"id={cve.get('id')!r}")
    descriptions = dicts(cve.get("descriptions"))
    english = next((d for d in descriptions if d.get("lang") == "en"), descriptions[0] if descriptions else {})
    metrics = cve.get("metrics") if isinstance(cve.get("metrics"), dict) else {}
    score, severity = _cvss(metrics)
    return {"cve_id": cve_id, "description": clean_text(english.get("value"), 4000),
            "published_at": clean_date(cve.get("published")), "modified_at": clean_date(cve.get("lastModified")),
            "cvss_score": score, "cvss_severity": severity, "cvss_metrics": metrics, "nvd_status": clean_text(cve.get("vulnStatus"), 32),
            "references": clean_links(cve.get("references")), "configurations": dicts(cve.get("configurations"))}


def _cvss(metrics: dict[str, Any]) -> tuple[str | None, str | None]:
    """가장 새 CVSS 버전의 점수. 한 버전에 여럿이면 NVD 가 매긴 값(Primary)을 쓴다."""
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        candidates = dicts(metrics.get(key))
        if candidates:
            chosen = next((m for m in candidates if m.get("type") == "Primary"), candidates[0])
            data = chosen.get("cvssData") if isinstance(chosen.get("cvssData"), dict) else {}
            score = data.get("baseScore")
            return (str(score) if type(score) in (int, float) else None,
                    clean_text(data.get("baseSeverity") or chosen.get("baseSeverity"), 24) or None)
    return None, None
