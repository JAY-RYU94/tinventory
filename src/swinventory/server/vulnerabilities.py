"""피드 실행 순서와 CISA KEV·NVD 수정 구간 동기화."""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from threading import Event
from typing import Any

from swinventory.server.feed_common import (
    HttpxJsonFetcher, JsonFetcher, _CVE, _date, _record_failed, _retry, _safe_feed_error, _text,
)
from swinventory.server.osv import OsvMapping
from swinventory.server.repo.base import ADMIN_TOKEN_ACTOR_ID, InventoryRepository
from swinventory.server.timeutil import normalize_ts
from swinventory.server.windows_cpe import WindowsCpeMapping

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


class VulnerabilityFeedService(OsvMapping, WindowsCpeMapping):
    def __init__(self, repo: InventoryRepository, clock, fetcher: JsonFetcher | None = None,
                 nvd_api_key: str | None = None):
        self.repo = repo
        self.clock = clock
        self.fetcher = fetcher or HttpxJsonFetcher()
        self.nvd_api_key = nvd_api_key or ""

    def sync_kev(self) -> dict[str, Any]:
        attempted = normalize_ts(self.clock())
        try:
            payload = _retry(self.fetcher, KEV_URL)
            version = _text(payload.get("catalogVersion"), 32)
            date_released = _date(payload.get("dateReleased"))
            entries = payload.get("vulnerabilities")
            if not version or not isinstance(entries, list) or payload.get("count") != len(entries):
                raise ValueError("KEV catalog metadata/count mismatch")
            rows = []
            seen = set()
            for item in entries:
                if not isinstance(item, dict):
                    raise ValueError("KEV row is malformed")
                cve_id = _text(item.get("cveID"), 32)
                date_added, due_date = _text(item.get("dateAdded"), 10), _text(item.get("dueDate"), 10)
                if not _CVE.fullmatch(cve_id) or cve_id in seen or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", date_added) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", due_date):
                    raise ValueError("KEV row ID/date is malformed")
                seen.add(cve_id)
                notes = _text(item.get("notes"), 2000)
                references = [part.strip() for part in notes.split(";") if part.strip().startswith("https://")]
                rows.append(dict(cve_id=cve_id, vendor=_text(item.get("vendorProject"), 255),
                    product=_text(item.get("product"), 512), vulnerability_name=_text(item.get("vulnerabilityName"), 512),
                    date_added=date_added, due_date=due_date, ransomware_use=_text(item.get("knownRansomwareCampaignUse"), 16),
                    required_action=_text(item.get("requiredAction"), 4000), notes=notes,
                    description=_text(item.get("shortDescription"), 4000), references=references, modified_at=date_released))
            with self.repo.transaction():
                self.repo.replace_cisa_kev(rows, version, attempted)
                self.repo.record_vulnerability_feed("cisa_kev", "ok", attempted, attempted, "", version, len(rows))
            return {"source": "cisa_kev", "state": "ok", "records": len(rows), "data_version": version}
        except Exception as exc:  # noqa: BLE001 — 기존 성공 데이터를 보존하고 공개 가능한 분류만 남긴다
            error = _safe_feed_error(exc)
            _record_failed(self.repo, "cisa_kev", attempted, error)
            return {"source": "cisa_kev", "state": "failed", "error": error}

    def sync_nvd_page(self) -> dict[str, Any]:
        attempted = normalize_ts(self.clock())
        statuses = {r["source"]: r for r in self.repo.vulnerability_feed_status()}
        previous = statuses.get("nvd") or {}
        try:
            cursor_data = {}
            completed_end = None
            if previous.get("data_version"):
                try:
                    candidate = json.loads(previous["data_version"])
                    if (isinstance(candidate, dict) and candidate.get("scope") == "modified_window_120d"
                            and candidate.get("complete") is True):
                        completed_end = datetime.fromisoformat(candidate["window_end"].replace("Z", "+00:00"))
                    elif (isinstance(candidate, dict)
                            and candidate.get("scope") == "modified_window_120d"
                            and type(candidate.get("start_index")) is int and candidate["start_index"] >= 0
                            and type(candidate.get("synced")) is int and candidate["synced"] >= 0
                            and isinstance(candidate.get("window_start"), str)
                            and isinstance(candidate.get("window_end"), str)):
                        cursor_data = candidate
                except (ValueError, TypeError, AttributeError, KeyError):
                    cursor_data = {}
            if not cursor_data:
                now = self.clock().astimezone(timezone.utc)
                start = previous.get("last_success_at")
                start_dt = completed_end or (datetime.fromisoformat(start.replace("Z", "+00:00")) if start else now)
                if start_dt.tzinfo is None:
                    start_dt = start_dt.replace(tzinfo=timezone.utc)
                # 완료 시각과 마지막 조회 종료 시각은 페이지를 나눠 받으면 달라진다.
                start_dt = (min(start_dt, now) - timedelta(minutes=2)
                            if completed_end or start else now - timedelta(days=120))
                end_dt = min(now, start_dt + timedelta(days=120))
                cursor_data = {"scope": "modified_window_120d", "window_start": normalize_ts(start_dt),
                               "window_end": normalize_ts(end_dt), "start_index": 0, "synced": 0}
            params = {"startIndex": str(int(cursor_data.get("start_index", 0))), "resultsPerPage": "200",
                      "lastModStartDate": cursor_data["window_start"], "lastModEndDate": cursor_data["window_end"]}
            headers = {"apiKey": self.nvd_api_key} if self.nvd_api_key else {}
            payload = _retry(self.fetcher, NVD_URL, params=params, headers=headers)
            total = payload.get("totalResults")
            rows = payload.get("vulnerabilities")
            if not isinstance(total, int) or total < 0 or not isinstance(rows, list) or len(rows) > 200:
                raise ValueError("NVD page metadata is malformed")
            if not rows and cursor_data["start_index"] < total:
                raise ValueError("NVD page metadata is malformed")
            normalized = [self._nvd_row(item) for item in rows]
            with self.repo.transaction():
                self.repo.upsert_nvd_vulnerabilities(normalized, attempted)
                next_index = int(cursor_data.get("start_index", 0)) + len(rows)
                synced = int(cursor_data.get("synced", 0)) + len(rows)
                if next_index < total:
                    next_cursor = {**cursor_data, "start_index": next_index, "synced": synced, "total_results": total}
                    version = json.dumps(next_cursor, sort_keys=True)
                    self.repo.record_vulnerability_feed("nvd", "partial", attempted, None, "", version, synced)
                    return {"source": "nvd", "state": "partial", "records": synced, "total": total,
                            "next_start_index": next_index, "scope": cursor_data["scope"]}
                version = json.dumps({"scope": cursor_data["scope"], "window_start": cursor_data["window_start"],
                                      "window_end": cursor_data["window_end"], "complete": True,
                                      "synced": synced, "total_results": total}, sort_keys=True)
                self.repo.record_vulnerability_feed("nvd", "ok", attempted, attempted, "", version, synced)
            return {"source": "nvd", "state": "ok", "records": synced, "total": total,
                    "scope": cursor_data["scope"]}
        except Exception as exc:  # noqa: BLE001 — 실패한 source 의 기존 CVE 행은 삭제하지 않는다
            error = _safe_feed_error(exc)
            _record_failed(self.repo, "nvd", attempted, error)
            return {"source": "nvd", "state": "failed", "error": error}

    def _sync_nvd_through(self, target: str, stop: Event) -> dict[str, Any]:
        """중단된 페이지와 오래된 120일 구간을 이번 실행 시작 시각까지 따라잡는다."""
        while True:
            result = self.sync_nvd_page()
            if result["state"] == "failed":
                return result
            if result["state"] == "ok":
                status = next(row for row in self.repo.vulnerability_feed_status() if row["source"] == "nvd")
                if json.loads(status["data_version"])["window_end"] >= target:
                    return result
            # 각 페이지의 커서는 이미 커밋됐다. 종료 신호가 오면 다음 기동에서 이어 받는다.
            if stop.wait(6.5):
                return result

    def sync_scheduled(self, retry_sources: list[str], stop: Event) -> list[str]:
        """자동 실행은 모든 페이지를 수집하고, 재시도는 실패한 피드만 갱신한다."""
        target = normalize_ts(self.clock())
        failed = []

        def needed(source: str) -> bool:
            return not stop.is_set() and (not retry_sources or source in retry_sources)

        if needed("cisa_kev") and self.sync_kev()["state"] != "ok":
            failed.append("cisa_kev")
        if needed("nvd") and self._sync_nvd_through(target, stop)["state"] != "ok":
            failed.append("nvd")
        if needed("osv") and self.sync_automated_matches(stop=stop)["state"] != "ok":
            failed.append("osv")
        # NVD가 끝나야 해당 실행의 Windows 판정을 갱신할 수 있다.
        if "nvd" not in failed and (needed("nvd_cpe") or needed("nvd")):
            if self.sync_windows_matches()["state"] != "ok":
                failed.append("nvd_cpe")
        return failed

    def sync(self) -> dict[str, Any]:
        """KEV·NVD와 OSV 자동 매핑을 갱신한다. NVD 페이지는 이어서 동기화한다."""
        previous = {r["source"]: r for r in self.repo.vulnerability_feed_status()}
        try:
            cursor = json.loads(previous.get("nvd", {}).get("data_version") or "{}")
        except ValueError:
            cursor = {}
        continuing = isinstance(cursor, dict) and bool(cursor.get("start_index"))

        def refresh(source: str) -> bool:
            return not continuing or previous.get(source, {}).get("state") != "ok"

        feeds = [self.sync_kev()] if refresh("cisa_kev") else []
        feeds.append(self.sync_nvd_page())
        # 레거시 GET 전용 fetcher는 유지하고, POST가 지원될 때 OSV도 갱신한다.
        if refresh("osv") and callable(getattr(self.fetcher, "post_json", None)):
            feeds.append(self.sync_automated_matches(ADMIN_TOKEN_ACTOR_ID))
        feeds.append(self.sync_windows_matches(ADMIN_TOKEN_ACTOR_ID))
        return {"feeds": feeds}

    @staticmethod
    def _nvd_row(item: Any) -> dict[str, Any]:
        if not isinstance(item, dict) or not isinstance(item.get("cve"), dict):
            raise ValueError("NVD CVE row is malformed")
        cve = item["cve"]
        cve_id = _text(cve.get("id"), 32)
        if not _CVE.fullmatch(cve_id):
            raise ValueError("NVD CVE ID is malformed")
        descriptions = cve.get("descriptions") or []
        english = next((d.get("value") for d in descriptions if d.get("lang") == "en"), None)
        if not isinstance(english, str):
            english = descriptions[0].get("value", "") if descriptions else ""
        metrics = cve.get("metrics") or {}
        cvss_score = cvss_severity = None
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            candidates = metrics.get(key) or []
            if candidates:
                chosen = next((m for m in candidates if m.get("type") == "Primary"), candidates[0])
                data = chosen.get("cvssData") or {}
                cvss_score = str(data.get("baseScore")) if data.get("baseScore") is not None else None
                cvss_severity = _text(data.get("baseSeverity") or chosen.get("baseSeverity"), 24) or None
                break
        return {"cve_id": cve_id, "description": _text(english, 4000),
                "published_at": _date(cve.get("published")), "modified_at": _date(cve.get("lastModified")),
                "cvss_score": cvss_score, "cvss_severity": cvss_severity,
                "cvss_metrics": metrics, "nvd_status": _text(cve.get("vulnStatus"), 32),
                "references": cve.get("references") if isinstance(cve.get("references"), list) else [],
                "configurations": cve.get("configurations") if isinstance(cve.get("configurations"), list) else []}
