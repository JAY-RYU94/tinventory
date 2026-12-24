"""CISA KEV(실제 악용이 확인된 취약점 목록). 목록 전체가 파일 하나로 온다."""
from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from swinventory.server.feeds.base import CVE_ID, DownloadFeed, FeedResult, Report, clean_links, clean_text
from swinventory.server.feeds.fetcher import FeedError, JsonFetcher, PatientFetcher, Timer

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

_DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_LINK = re.compile(r"https?://(?:[^\s;]|;(?!\s|https?://|$))+")  # 구분자로도, 주소 안에서도 ';' 를 쓴다


@dataclass(frozen=True)
class Catalog:
    version: str
    entries: list[dict[str, Any]]


class KevFeed(DownloadFeed[dict[str, Any], Catalog]):
    source, title = "cisa_kev", "CISA KEV"

    def __init__(self, repo, clock, web: JsonFetcher, timer: Timer):
        super().__init__(repo, clock)
        self._web = PatientFetcher(web, timer)
        self._saved = Catalog("", [])

    def _fetch(self, report: Report) -> Iterator[dict[str, Any]]:
        yield self._web.get_json(KEV_URL)

    def _parse(self, payload: dict[str, Any]) -> Catalog:
        """목록을 통째로 바꾸므로 조금이라도 온전하지 않으면 거절한다. 일부만 받아들이면 있던 항목이 사라진다."""
        version, items = clean_text(payload.get("catalogVersion"), 32), payload.get("vulnerabilities")
        if not version or not isinstance(items, list) or not items or payload.get("count") != len(items):
            raise _broken("catalogVersion·count·vulnerabilities 가 서로 맞지 않는다")
        entries = [_entry(item if isinstance(item, dict) else {}) for item in items]
        if len({entry["cve_id"] for entry in entries}) != len(entries):
            raise _broken("같은 CVE 번호가 두 번 나온다")
        return Catalog(version, entries)

    def _store(self, catalog: Catalog) -> None:
        self._repo.replace_cisa_kev(catalog.entries, catalog.version, self._started)
        self._saved = catalog

    def _finish(self) -> FeedResult:
        return FeedResult("ok", records=len(self._saved.entries), data_version=self._saved.version)


def _broken(detail: str) -> FeedError:
    return FeedError("CISA KEV 목록이 온전하지 않아 반영하지 않았습니다. 기존 자료를 그대로 씁니다.", detail=detail)


def _entry(item: dict[str, Any]) -> dict[str, Any]:
    cve_id, date_added, due_date = (clean_text(item.get(key), 32) for key in ("cveID", "dateAdded", "dueDate"))
    if not CVE_ID.fullmatch(cve_id) or not _DAY.fullmatch(date_added) or not _DAY.fullmatch(due_date):
        raise _broken(f"번호나 날짜가 잘못된 항목이 있다: {cve_id!r} {date_added!r} {due_date!r}")
    notes = clean_text(item.get("notes"), 4000)
    links = [{"url": found.rstrip(".,\"')>]")} for found in _LINK.findall(notes)]
    return {"cve_id": cve_id, "vendor": clean_text(item.get("vendorProject"), 255), "product": clean_text(item.get("product"), 512),
            "vulnerability_name": clean_text(item.get("vulnerabilityName"), 512), "date_added": date_added, "due_date": due_date,
            "ransomware_use": clean_text(item.get("knownRansomwareCampaignUse"), 16),
            "required_action": clean_text(item.get("requiredAction"), 4000), "notes": notes,
            "description": clean_text(item.get("shortDescription"), 4000), "references": clean_links(links, "CISA KEV")}
