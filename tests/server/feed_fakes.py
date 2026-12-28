"""외부 취약점 서비스의 대역. 요청을 기록하고, 실제 서비스처럼 구간을 거르고 쪽을 나눠 답한다."""
from __future__ import annotations

import re
from collections.abc import Iterable
from datetime import datetime, timedelta, timezone
from typing import Any, Callable
from urllib.parse import unquote

from swinventory.server.feeds.fetcher import FeedError, JsonFetcher

WINDOWS_CPE = "cpe:2.3:o:microsoft:windows_server_2022:*:*:*:*:*:*:*:*"


def unavailable(host: str = "service.example") -> FeedError:
    return FeedError(f"{host} 의 응답이 오류입니다(HTTP 503).", status=503, retryable=True)


class FakeTimer:
    """기다리지 않고 시각만 앞으로 보낸다. 서비스 대역이 쓰는 달력 시계도 함께 흐른다."""

    def __init__(self, clock=None):
        self.seconds = 1000.0
        self.clock = clock
        self.waits: list[float] = []

    def now(self) -> float:
        return self.seconds

    def sleep(self, seconds: float) -> None:
        self.waits.append(seconds)
        self.seconds += seconds
        if self.clock is not None:
            self.clock.advance(seconds=seconds)


def cpe_match(criteria: str = WINDOWS_CPE, *, vulnerable: bool = True, **bounds: str) -> list[dict[str, Any]]:
    return [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [{"vulnerable": vulnerable, "criteria": criteria, **bounds}]}]}]


def nvd_item(cve_id: str, *, modified: datetime, published: datetime, score: float = 9.8, configurations: list | None = None,
             description: str = "NVD description") -> dict[str, Any]:
    """NVD 2.0 레코드. 날짜에는 시간대가 없다(UTC)."""
    stamp = lambda at: at.astimezone(timezone.utc).replace(tzinfo=None).isoformat(timespec="milliseconds")  # noqa: E731
    return {"cve": {"id": cve_id, "sourceIdentifier": "cve@example.org", "vulnStatus": "Analyzed",
        "published": stamp(published), "lastModified": stamp(modified),
        "descriptions": [{"lang": "es", "value": "Descripción"}, {"lang": "en", "value": description}],
        "metrics": {"cvssMetricV31": [{"source": "nvd@nist.gov", "type": "Primary", "cvssData": {"version": "3.1", "baseScore": score, "baseSeverity": "CRITICAL",
            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]},
        "references": [{"url": f"https://vendor.example/{cve_id}", "source": "cve@example.org", "tags": ["Patch"]}],
        "configurations": cpe_match() if configurations is None else configurations}}


def kev_row(cve_id: str, date_added: str = "2026-10-01") -> dict[str, Any]:
    """저장소에 넣는 KEV 항목."""
    return {"cve_id": cve_id, "vendor": "V", "product": "P", "vulnerability_name": "", "date_added": date_added, "due_date": "", "ransomware_use": "",
            "required_action": "", "notes": "", "description": "", "references": []}


class FakeNvd:
    """CVE API 2.0. 게시일 순서로 늘어놓고, 수정 시각이 구간 안에 있는 CVE 만 쪽으로 나눠 준다."""

    def __init__(self, clock: Callable[[], datetime], *, page_size: int = 2000):
        self.clock = clock
        self.skew = timedelta(0)              # NVD 시계 − 우리 서버 시계
        self.page_size = page_size            # 시험을 짧게 하려고 서비스 쪽 상한을 낮춘다
        self.cves: dict[str, dict[str, Any]] = {}
        self.times: dict[str, tuple[datetime, datetime]] = {}
        self.requests: list[dict[str, str]] = []
        self.headers: list[dict[str, str]] = []
        self.started_at: list[float] = []
        self.timer: FakeTimer | None = None
        self.before_answer: Callable[[int], None] = lambda number: None   # 받는 도중에 일어나는 일

    def put(self, cve_id: str, *, modified: datetime, published: datetime | None = None, **fields: Any) -> None:
        published = published or (self.times[cve_id][0] if cve_id in self.times else modified)
        self.times[cve_id] = (published, modified)
        self.cves[cve_id] = nvd_item(cve_id, modified=modified, published=published, **fields)

    def answer(self, params: dict[str, str], headers: dict[str, str]) -> dict[str, Any]:
        self.requests.append(params)
        self.headers.append(headers)
        if self.timer is not None:
            self.started_at.append(self.timer.now())
        self.before_answer(len(self.requests))
        size = min(int(params["resultsPerPage"]), self.page_size)
        assert int(params["resultsPerPage"]) <= 2000, "NVD 는 한 쪽에 2,000건까지만 준다"
        now = self.clock() + self.skew
        bounds = [params.get(name) for name in ("lastModStartDate", "lastModEndDate")]
        assert all(bounds) or not any(bounds), "NVD 는 시작과 끝을 함께 요구한다"
        low, high = (datetime.fromisoformat(b.replace("Z", "+00:00")) for b in bounds) if all(bounds) else (None, None)
        assert low is None or timedelta(0) <= high - low <= timedelta(days=120), "NVD 는 120일보다 긴 구간을 거절한다"
        found = sorted((published, cve_id) for cve_id, (published, modified) in self.times.items()
                       if modified <= now and (low is None or low <= modified <= high))
        start = int(params["startIndex"])
        page = found[start:start + size]
        return {"resultsPerPage": len(page), "startIndex": start, "totalResults": len(found), "format": "NVD_CVE", "version": "2.0",
                "timestamp": now.replace(tzinfo=None).isoformat(timespec="milliseconds"),
                "vulnerabilities": [self.cves[cve_id] for _, cve_id in page]}


def kev_item(cve_id: str, **fields: Any) -> dict[str, Any]:
    return {"cveID": cve_id, "vendorProject": "Example", "product": "CorpDesk", "vulnerabilityName": "CorpDesk Remote Code Execution Vulnerability",
            "dateAdded": "2026-11-04", "shortDescription": "CISA short description.", "requiredAction": "Apply updates per vendor instructions.",
            "dueDate": "2026-11-25", "knownRansomwareCampaignUse": "Unknown",
            "notes": f"https://vendor.example/advisory ; BOD 26-04: https://www.cisa.gov/bod ; https://nvd.nist.gov/vuln/detail/{cve_id}",
            "forensicTriage": "", "cwes": ["CWE-502"], **fields}


class FakeKev:
    def __init__(self, *cve_ids: str):
        self.items = [kev_item(cve_id) for cve_id in cve_ids]
        self.version = "2026.11.05"
        self.count: int | None = None
        self.requests = 0

    def answer(self) -> dict[str, Any]:
        self.requests += 1
        return {"title": "CISA Catalog of Known Exploited Vulnerabilities", "catalogVersion": self.version, "dateReleased": "2026-11-05T17:48:01.4745Z",
                "count": len(self.items) if self.count is None else self.count, "vulnerabilities": self.items}


def advisory(advisory_id: str, *, modified: str = "2026-11-01T00:00:00Z", **fields: Any) -> dict[str, Any]:
    return {"id": advisory_id, "modified": modified, "published": "2026-10-01T00:00:00Z", "schema_version": "1.7.3",
            "summary": f"{advisory_id} 요약", "references": [{"type": "ADVISORY", "url": f"https://distro.example/{advisory_id}"}], **fields}


def _order(version: str) -> tuple[int, list[int], list[int]]:
    """버전의 순서. epoch 이 먼저이고 ~ 는 끝보다도 앞이다. 릴리스가 없는 버전(0)은 있는 버전(0-0.25)보다 낮지 않다."""
    epoch, _, rest = version.rpartition(":")
    upstream, _, release = rest.partition("-")
    return int(epoch or 0), _parts(upstream), _parts(release or "99999999")


def _parts(text: str) -> list[int]:
    return [*(-1 if part == "~" else int(part) + 1 for part in re.findall(r"[0-9]+|~", text)), 0]


class FakeOsv:
    """querybatch 는 번호와 수정 시각만 준다. 상세는 하나씩 받아야 한다. 철회된 공지도 번호를 알면 상세는 받을 수 있다."""

    def __init__(self, *, page_size: int = 1000, batch_size: int = 3000):
        self.page_size = page_size              # 질의 하나의 답을 나누는 수
        self.batch_size = batch_size            # 요청 하나의 답을 모두 합쳐 나누는 수. 넘으면 남은 질의에는 토큰만 준다
        self.advisories: dict[str, dict[str, Any]] = {}
        self.affected: dict[tuple[str, str, str], list[str]] = {}   # (생태계, 패키지, 버전) → 공지 번호
        self.fixed: list[tuple[str, str, str, str | None]] = []     # (공지 번호, 생태계, 패키지, 고친 버전). 그보다 낮은 버전이 모두 걸린다
        self.sources: dict[str, list[str]] = {}                     # 우분투 바이너리 → 소스 패키지
        self.bodies: list[dict[str, Any]] = []                      # 보낸 요청 본문 전부
        self.details: list[str] = []                                # 상세를 요청한 공지 번호
        self.broken: dict[str, FeedError] = {}
        self.unknown: set[str] = set()                              # OSV 가 모르는 생태계. 하나라도 있으면 요청 전체를 거절한다
        self.query_error: FeedError | None = None
        self.source_error: FeedError | None = None                  # 우분투의 소스 이름 조회만 실패한다. 공지 조회와 주소가 다르다

    def put(self, advisory_id: str, *installed: tuple[str, str, str], fixed: Iterable[tuple[str, str, str | None]] = (), **fields: Any) -> None:
        """공지를 더하고, 영향받는 (생태계, 패키지, 버전)이나 고친 버전들을 적는다. 고친 버전이 없으면 None 이다."""
        self.advisories[advisory_id] = advisory(advisory_id, **fields, affected=[
            {"package": {"ecosystem": place, "name": name}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, *([{"fixed": version}] if version else [])]}]}
            for place, name, version in fixed])
        for query in installed:
            self.affected.setdefault(query, []).append(advisory_id)
        self.fixed += [(advisory_id, *package) for package in fixed]

    @property
    def queried(self) -> set[tuple[str, str, str]]:
        return {(q["package"]["ecosystem"], q["package"]["name"], q["version"]) for body in self.bodies for q in body.get("queries", [])}

    def detail(self, advisory_id: str) -> dict[str, Any]:
        self.details.append(advisory_id)
        if advisory_id in self.broken:
            raise self.broken[advisory_id]
        return self.advisories[advisory_id]

    def answer(self, payload: dict[str, Any]) -> dict[str, Any]:
        self.bodies.append(payload)
        if "binary_names" in payload:
            assert len(payload["binary_names"]) <= 1000
            if self.source_error is not None:
                raise self.source_error
            return {"results": [{"source_names": self.sources[name]} if name in self.sources else {} for name in payload["binary_names"]]}
        if self.query_error is not None:
            raise self.query_error
        assert 1 <= len(payload["queries"]) <= 1000, "OSV 는 한 요청에 질의 1,000개까지만 받는다"
        if self.unknown & {query["package"]["ecosystem"] for query in payload["queries"]}:
            raise FeedError("api.osv.dev 가 오류를 돌려줬습니다(HTTP 400).", status=400)
        results, left = [], self.batch_size
        for query in payload["queries"]:
            results.append(self._result(query, min(self.page_size, left)))
            left -= len(results[-1].get("vulns", ()))
        return {"results": results}

    def _result(self, query: dict[str, Any], size: int) -> dict[str, Any]:
        asked = (query["package"]["ecosystem"], query["package"]["name"], query["version"])
        # 버전을 비워 물으면 그 패키지의 공지를 모두 돌려준다.
        found = self.affected.get(asked, []) if asked[2] else [i for key, ids in self.affected.items() if key[:2] == asked[:2] for i in ids]
        found = dict.fromkeys([*found, *(i for i, *package, version in self.fixed if package == [*asked[:2]] and (version is None or _order(asked[2]) < _order(version)))])
        listed = [i for i in found if "withdrawn" not in self.advisories[i]]
        start = int(query.get("page_token", "0"))
        page, following = listed[start:start + size], start + size
        found = {"vulns": [{"id": i, "modified": self.advisories[i]["modified"]} for i in page]} if page else {}
        return {**found, "next_page_token": str(following)} if following < len(listed) else found


class FakeWeb(JsonFetcher):
    """주소를 보고 세 서비스 대역으로 넘긴다."""

    def __init__(self, clock: Callable[[], datetime], *, nvd: FakeNvd | None = None, kev: FakeKev | None = None, osv: FakeOsv | None = None):
        self.nvd = nvd or FakeNvd(clock)
        self.kev = kev or FakeKev("CVE-2026-4242")
        self.osv = osv or FakeOsv()
        self.down: dict[str, FeedError] = {}   # 호스트 → 오류
        self.closed = 0

    def get_json(self, url, *, params=None, headers=None):
        host = url.split("/")[2]
        if host in self.down:
            raise self.down[host]
        if host == "www.cisa.gov":
            return self.kev.answer()
        if host == "services.nvd.nist.gov":
            return self.nvd.answer(dict(params or {}), dict(headers or {}))
        assert url.startswith("https://api.osv.dev/v1/vulns/"), url
        return self.osv.detail(unquote(url.rsplit("/", 1)[1]))

    def post_json(self, url, payload):
        if "api.osv.dev" in self.down:
            raise self.down["api.osv.dev"]
        assert url in ("https://api.osv.dev/v1/querybatch", "https://api.osv.dev/v1experimental/ubuntu/binary-to-source"), url
        return self.osv.answer(payload)

    def close(self):
        self.closed += 1
