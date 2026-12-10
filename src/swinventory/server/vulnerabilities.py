"""CISA KEV와 NVD 2.0의 제한된 동기화. 네트워크 호출은 교체 가능한 클라이언트 뒤에 둔다."""
from __future__ import annotations

import json
import re
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping, Protocol
from urllib.parse import quote

import httpx

from swinventory.server.repo.base import InventoryRepository
from swinventory.server.repo.base import ADMIN_TOKEN_ACTOR_ID
from swinventory.server.timeutil import normalize_ts

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/"
OSV_UBUNTU_SOURCE_URL = "https://api.osv.dev/v1experimental/ubuntu/binary-to-source"
_OSV_PACKAGE_ECOSYSTEMS = {
    "npm": "npm", "pypi": "PyPI", "cargo": "crates.io", "maven": "Maven",
    "composer": "Packagist", "nuget": "NuGet", "rubygems": "RubyGems",
}
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
_OSV_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_NUMERIC_VERSION = re.compile(r"^\d+(?:\.\d+)*$")
_SAFE_FEED_ERRORS = {
    "timeout", "network_error", "invalid_feed",
    "외부 피드가 리다이렉트했습니다.",
    "외부 피드 응답이 20MB 한도를 넘었습니다.",
    "외부 피드 JSON 형식이 올바르지 않습니다.",
    "KEV catalog metadata/count mismatch", "KEV row is malformed",
    "KEV row ID/date is malformed", "NVD page metadata is malformed",
    "NVD CVE row is malformed", "NVD CVE ID is malformed",
    "OSV query batch is malformed", "OSV advisory ID is malformed",
    "OSV advisory details are unavailable", "OSV advisory response is malformed",
}


class JsonFetcher(Protocol):
    def get_json(self, url: str, *, params: Mapping[str, str] | None = None,
                 headers: Mapping[str, str] | None = None, timeout: float = 15.0) -> dict[str, Any]: ...
    def post_json(self, url: str, payload: Mapping[str, Any], *,
                  headers: Mapping[str, str] | None = None, timeout: float = 15.0) -> dict[str, Any]: ...


class HttpxJsonFetcher:
    """기본 외부 클라이언트. 리다이렉트는 따르지 않고 응답 크기·시간을 제한한다."""

    def get_json(self, url: str, *, params: Mapping[str, str] | None = None,
                 headers: Mapping[str, str] | None = None, timeout: float = 15.0) -> dict[str, Any]:
        response = httpx.get(url, params=params, headers=headers, timeout=timeout, follow_redirects=False)
        if 300 <= response.status_code < 400:
            raise ValueError("외부 피드가 리다이렉트했습니다.")
        response.raise_for_status()
        if len(response.content) > 20 * 1024 * 1024:
            raise ValueError("외부 피드 응답이 20MB 한도를 넘었습니다.")
        value = response.json()
        if not isinstance(value, dict):
            raise ValueError("외부 피드 JSON 형식이 올바르지 않습니다.")
        return value

    def post_json(self, url: str, payload: Mapping[str, Any], *,
                  headers: Mapping[str, str] | None = None, timeout: float = 15.0) -> dict[str, Any]:
        response = httpx.post(url, json=payload, headers=headers, timeout=timeout, follow_redirects=False)
        if 300 <= response.status_code < 400:
            raise ValueError("외부 피드가 리다이렉트했습니다.")
        response.raise_for_status()
        if len(response.content) > 20 * 1024 * 1024:
            raise ValueError("외부 피드 응답이 20MB 한도를 넘었습니다.")
        value = response.json()
        if not isinstance(value, dict):
            raise ValueError("외부 피드 JSON 형식이 올바르지 않습니다.")
        return value


def _text(value: Any, limit: int = 2000) -> str:
    if not isinstance(value, str):
        return ""
    return _CONTROL.sub("", value).strip()[:limit]


def _date(value: Any) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return normalize_ts(value)
    except ValueError:
        return None


def _safe_feed_error(exc: Exception) -> str:
    """공급자·DB 예외의 원문을 숨기고 미리 정한 진단만 상태에 남긴다."""
    message = exc.args[0] if exc.args and isinstance(exc.args[0], str) else ""
    if type(exc) is RuntimeError and (message in _SAFE_FEED_ERRORS or re.fullmatch(r"HTTP [1-5][0-9]{2}", message)):
        return message
    if type(exc) is ValueError and message in _SAFE_FEED_ERRORS:
        return message
    return "sync_failed"


def _version_parts(value: str) -> tuple[int, ...] | None:
    if not _NUMERIC_VERSION.fullmatch(value):
        return None
    return tuple(int(part) for part in value.split("."))


def _compare_versions(left: str, right: str) -> int | None:
    a, b = _version_parts(left), _version_parts(right)
    if a is None or b is None:
        return None
    length = max(len(a), len(b))
    a += (0,) * (length - len(a))
    b += (0,) * (length - len(b))
    return (a > b) - (a < b)


def _windows_cpe_aliases(row: Mapping[str, Any]) -> set[str]:
    name = str(row.get("os_name") or row.get("name") or "").casefold()
    release = re.sub(r"[^a-z0-9]+", "", str(row.get("os_version") or "").casefold())
    aliases: set[str] = set()
    server = re.search(r"windows\s+server\s+(2012\s*r2|\d{4})", name)
    if server:
        year = server.group(1).replace(" ", "_")
        aliases.add(f"windows_server_{year}")
        if release:
            aliases.add(f"windows_server_{year}_{release}")
    else:
        client = re.search(r"windows\s+(10|11|8\.1|8|7)\b", name)
        if client:
            version = client.group(1).replace(".", "_")
            base = f"windows_{version}"
            aliases.add(base)
            if release:
                aliases.add(f"{base}_{release}")
    return aliases


def _match_windows_cpe(match: Mapping[str, Any], row: Mapping[str, Any]) -> bool | None:
    criteria = match.get("criteria")
    if not isinstance(criteria, str):
        return None
    parts = criteria.split(":")
    if len(parts) != 13 or parts[0:2] != ["cpe", "2.3"] or parts[2].casefold() != "o":
        return None
    vendor, product, cpe_version = parts[3].casefold(), parts[4].casefold(), parts[5]
    if vendor != "microsoft" or not product.startswith("windows"):
        return None
    if product not in _windows_cpe_aliases(row):
        return False
    installed = str(row.get("version") or "")
    if not _version_parts(installed):
        return None
    start_including = match.get("versionStartIncluding")
    start_excluding = match.get("versionStartExcluding")
    end_including = match.get("versionEndIncluding")
    end_excluding = match.get("versionEndExcluding")
    for boundary, inclusive, lower in ((start_including, True, True), (start_excluding, False, True),
                                       (end_including, True, False), (end_excluding, False, False)):
        if boundary is None:
            continue
        compared = _compare_versions(installed, str(boundary))
        if compared is None or (lower and (compared < 0 or (compared == 0 and not inclusive))) or (
                not lower and (compared > 0 or (compared == 0 and not inclusive))):
            return False if compared is not None else None
    if not any((start_including, start_excluding, end_including, end_excluding)) and cpe_version not in {"*", "-"}:
        compared = _compare_versions(installed, cpe_version)
        if compared is None:
            return None
        expected = _version_parts(cpe_version)
        actual = _version_parts(installed)
        if expected is None or actual is None or actual[:len(expected)] != expected:
            return False
    if parts[11] not in {"*", "-"}:
        return None  # agent does not yet report Windows OS architecture
    return True


def _cpe_node_result(node: Mapping[str, Any], row: Mapping[str, Any]) -> tuple[bool | None, bool]:
    """Return node applicability (three-valued) and whether a vulnerable Windows CPE matched."""
    results: list[tuple[bool | None, bool]] = []
    for match in node.get("cpeMatch", []) if isinstance(node.get("cpeMatch"), list) else []:
        if not isinstance(match, dict):
            continue
        applicable = _match_windows_cpe(match, row)
        criteria = match.get("criteria")
        parts = criteria.split(":") if isinstance(criteria, str) else []
        known_windows_product = (len(parts) == 13 and parts[0:2] == ["cpe", "2.3"]
            and parts[2].casefold() == "o" and parts[3].casefold() == "microsoft"
            and parts[4].casefold() in _windows_cpe_aliases(row))
        vulnerable = match.get("vulnerable") is True and known_windows_product and applicable is not False
        results.append((applicable, vulnerable))
    for child in node.get("nodes", []) if isinstance(node.get("nodes"), list) else []:
        if isinstance(child, dict):
            results.append(_cpe_node_result(child, row))
    if not results:
        return None, False
    operator = str(node.get("operator") or "OR").upper()
    states = [result for result, _ in results]
    if operator == "AND":
        state = False if False in states else None if None in states else True
        vulnerable = state is not False and any(found for _, found in results)
    else:
        state = True if True in states else None if None in states else False
        vulnerable = any(found and result is True for result, found in results)
        if state is None:
            vulnerable = vulnerable or any(found for _, found in results)
    if node.get("negate") is True:
        if vulnerable:
            return None, False
        state = None if state is None else not state
    return state, vulnerable


def _windows_cve_status(configurations: Any, row: Mapping[str, Any]) -> str | None:
    if not isinstance(configurations, list):
        return None
    results: list[tuple[bool | None, bool]] = []
    for configuration in configurations:
        if not isinstance(configuration, dict):
            continue
        nodes = configuration.get("nodes")
        if not isinstance(nodes, list):
            continue
        node_results = [_cpe_node_result(node, row) for node in nodes if isinstance(node, dict)]
        if not node_results:
            continue
        operator = str(configuration.get("operator") or "OR").upper()
        states = [result for result, _ in node_results]
        if operator == "AND":
            state = False if False in states else None if None in states else True
            vulnerable = state is not False and any(found for _, found in node_results)
        else:
            state = True if True in states else None if None in states else False
            vulnerable = any(found and result is True for result, found in node_results)
            if state is None:
                vulnerable = vulnerable or any(found for _, found in node_results)
        results.append((state, vulnerable))
    if not results:
        return None
    if any(state is True and vulnerable for state, vulnerable in results):
        return "affected_confirmed"
    if any(state is None and vulnerable for state, vulnerable in results):
        return "needs_review"
    return None


def _record_failed(repo: InventoryRepository, source: str, attempted: str, error: str) -> None:
    """실패 상태 쓰기도 안전한 예외로 감싸 SQL/바인드 값이 로그로 새지 않게 한다."""
    try:
        repo.record_vulnerability_feed(source, "failed", attempted, None, error, "", 0)
    except Exception:
        raise RuntimeError("feed_status_write_failed") from None


def _retry(fetcher: JsonFetcher, url: str, *, params=None, headers=None) -> dict[str, Any]:
    last: Exception | None = None
    for attempt in range(3):
        try:
            return fetcher.get_json(url, params=params, headers=headers, timeout=15.0)
        except (httpx.TimeoutException, httpx.NetworkError, httpx.HTTPStatusError, ValueError) as exc:
            last = exc
            retryable = not isinstance(exc, httpx.HTTPStatusError) or exc.response.status_code == 429 or exc.response.status_code >= 500
            if not retryable or attempt == 2:
                break
            time.sleep(0.4 * (2 ** attempt))
    if isinstance(last, httpx.HTTPStatusError):
        raise RuntimeError(f"HTTP {last.response.status_code}") from None
    if isinstance(last, httpx.TimeoutException):
        raise RuntimeError("timeout") from None
    if isinstance(last, httpx.NetworkError):
        raise RuntimeError("network_error") from None
    raise RuntimeError("invalid_feed") from None


def _retry_post(fetcher: JsonFetcher, url: str, payload: Mapping[str, Any]) -> dict[str, Any]:
    last: Exception | None = None
    for attempt in range(3):
        try:
            return fetcher.post_json(url, payload, headers={"Content-Type": "application/json"}, timeout=30.0)
        except (httpx.TimeoutException, httpx.NetworkError, httpx.HTTPStatusError, ValueError) as exc:
            last = exc
            retryable = not isinstance(exc, httpx.HTTPStatusError) or exc.response.status_code == 429 or exc.response.status_code >= 500
            if not retryable or attempt == 2:
                break
            time.sleep(0.4 * (2 ** attempt))
    if isinstance(last, httpx.HTTPStatusError):
        raise RuntimeError(f"HTTP {last.response.status_code}") from None
    if isinstance(last, httpx.TimeoutException):
        raise RuntimeError("timeout") from None
    if isinstance(last, httpx.NetworkError):
        raise RuntimeError("network_error") from None
    raise RuntimeError("invalid_feed") from None


class VulnerabilityFeedService:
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
            if previous.get("data_version"):
                try:
                    candidate = json.loads(previous["data_version"])
                    if (isinstance(candidate, dict)
                            and candidate.get("scope") == "modified_window_120d"
                            and type(candidate.get("start_index")) is int and candidate["start_index"] >= 0
                            and type(candidate.get("synced")) is int and candidate["synced"] >= 0
                            and isinstance(candidate.get("window_start"), str)
                            and isinstance(candidate.get("window_end"), str)):
                        cursor_data = candidate
                except (ValueError, TypeError):
                    cursor_data = {}
            if not cursor_data:
                now = self.clock().astimezone(timezone.utc)
                start = previous.get("last_success_at")
                start_dt = datetime.fromisoformat(start.replace("Z", "+00:00")) if start else now - timedelta(days=120)
                if start_dt.tzinfo is None:
                    start_dt = start_dt.replace(tzinfo=timezone.utc)
                start_dt = min(max(start_dt - timedelta(minutes=2), now - timedelta(days=120)), now - timedelta(seconds=1))
                cursor_data = {"scope": "modified_window_120d", "window_start": normalize_ts(start_dt),
                               "window_end": normalize_ts(now), "start_index": 0, "synced": 0}
            params = {"startIndex": str(int(cursor_data.get("start_index", 0))), "resultsPerPage": "200",
                      "lastModStartDate": cursor_data["window_start"], "lastModEndDate": cursor_data["window_end"]}
            headers = {"apiKey": self.nvd_api_key} if self.nvd_api_key else {}
            payload = _retry(self.fetcher, NVD_URL, params=params, headers=headers)
            total = payload.get("totalResults")
            rows = payload.get("vulnerabilities")
            if not isinstance(total, int) or total < 0 or not isinstance(rows, list) or len(rows) > 200:
                raise ValueError("NVD page metadata is malformed")
            normalized = [self._nvd_row(item) for item in rows]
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
                                  "window_end": cursor_data["window_end"], "complete": True}, sort_keys=True)
            self.repo.record_vulnerability_feed("nvd", "ok", attempted, attempted, "", version, synced)
            return {"source": "nvd", "state": "ok", "records": synced, "total": total,
                    "scope": cursor_data["scope"]}
        except Exception as exc:  # noqa: BLE001 — 실패한 source 의 기존 CVE 행은 삭제하지 않는다
            error = _safe_feed_error(exc)
            _record_failed(self.repo, "nvd", attempted, error)
            return {"source": "nvd", "state": "failed", "error": error}

    def sync(self) -> dict[str, Any]:
        """KEV·NVD와 OSV 자동 매핑을 갱신한다. NVD 페이지는 이어서 동기화한다."""
        feeds = [self.sync_kev(), self.sync_nvd_page()]
        # 레거시 GET 전용 fetcher는 유지하고, POST가 지원될 때 OSV도 갱신한다.
        if callable(getattr(self.fetcher, "post_json", None)):
            feeds.append(self.sync_automated_matches(ADMIN_TOKEN_ACTOR_ID))
        feeds.append(self.sync_windows_matches(ADMIN_TOKEN_ACTOR_ID))
        return {"feeds": feeds}

    @staticmethod
    def _osv_ecosystem(row: Mapping[str, Any]) -> str | None:
        source = str(row.get("source") or "")
        if source in _OSV_PACKAGE_ECOSYSTEMS:
            return _OSV_PACKAGE_ECOSYSTEMS[source]
        family = str(row.get("os_family") or "").casefold()
        name = str(row.get("os_name") or "").casefold()
        version = str(row.get("os_version") or "").strip()
        if not version:
            return None
        if family == "debian":
            if "ubuntu" in name:
                lts = ":LTS" if " lts" in name else ""
                return f"Ubuntu:{version}{lts}"
            if "debian" in name:
                return f"Debian:{version.split('.', 1)[0]}"
        if family == "rhel":
            major = version.split(".", 1)[0]
            if "rocky" in name:
                return f"Rocky Linux:{major}"
            if "alma" in name:
                return f"AlmaLinux:{major}"
            # OSV의 Red Hat 공지는 repository stream CPE까지 식별해야 한다.
            # 현재 인벤토리는 이 정보를 수집하지 않으므로 임의의 RHEL stream을 추정하지 않는다.
        return None

    def sync_automated_matches(self, actor_id: str = ADMIN_TOKEN_ACTOR_ID) -> dict[str, Any]:
        """OSV의 배포판 공지를 설치 패키지·정확한 버전에 조회해 자동 매핑한다.

        제품 버전이 여러 배포판에 설치되어 있으면 모든 설치 컨텍스트가 영향을 받는 경우만
        확정한다. 배포판별 결과가 다르거나 일부 컨텍스트를 판별할 수 없으면 확인 필요로 둔다.
        """
        attempted = normalize_ts(self.clock())
        try:
            rows = self.repo.vulnerability_mapping_inputs()
            contexts: dict[tuple[str, str, str, str], set[str]] = {}
            query_keys: set[tuple[str, str, str]] = set()
            product_queries: dict[tuple[str, str, str, str], dict[str, set[tuple[str, str]]]] = {}
            ubuntu_fallbacks: list[tuple[tuple[str, str, str, str], str, str, str]] = []
            for row in rows:
                source = str(row.get("source") or "")
                if source not in {"dpkg", "rpm", *_OSV_PACKAGE_ECOSYSTEMS}:
                    continue
                name, version = str(row.get("name") or "").strip(), str(row.get("version") or "").strip()
                if not name or not version:
                    continue
                product_version = (source, name, str(row.get("arch") or ""), version)
                ecosystem = self._osv_ecosystem(row)
                contexts.setdefault(product_version, set()).add(ecosystem or "")
                if source in _OSV_PACKAGE_ECOSYSTEMS and ecosystem:
                    query_keys.add((ecosystem, name, version))
                    product_queries.setdefault(product_version, {}).setdefault(ecosystem, set()).add((name, version))
                if ecosystem and ((source == "dpkg" and ecosystem.startswith(("Ubuntu:", "Debian:")))
                                  or (source == "rpm" and ecosystem.startswith(("Rocky Linux:", "AlmaLinux:")))):
                    source_name = str(row.get("source_name") or "").strip()
                    source_version = str(row.get("source_version") or "").strip() or version
                    if ecosystem.startswith("Ubuntu:") and not source_name:
                        ubuntu_fallbacks.append((product_version, ecosystem, name, source_version))
                    else:
                        advisory_name = source_name or name
                        query_keys.add((ecosystem, advisory_name, source_version))
                        product_queries.setdefault(product_version, {}).setdefault(ecosystem, set()).add(
                            (advisory_name, source_version))

            # Ubuntu 보안 공지는 source package 이름으로 색인된다. 새 에이전트가 source
            # 메타데이터를 수집하지 않은 기존 설치 행은 OSV 제공 binary-to-source API로 보완한다.
            ubuntu_ecosystems = sorted({ecosystem for _, ecosystem, _, _ in ubuntu_fallbacks})
            ubuntu_source_names: dict[tuple[str, str], set[str]] = {}
            for ecosystem in ubuntu_ecosystems:
                binary_names = sorted({name for _, eco, name, _ in ubuntu_fallbacks if eco == ecosystem})
                source_names: dict[str, set[str]] = {}
                for offset in range(0, len(binary_names), 1000):
                    chunk = binary_names[offset:offset + 1000]
                    payload = _retry_post(self.fetcher, OSV_UBUNTU_SOURCE_URL,
                                          {"ecosystem": ecosystem, "binary_names": chunk})
                    results = payload.get("results")
                    if not isinstance(results, list) or len(results) != len(chunk):
                        raise ValueError("OSV query batch is malformed")
                    for binary_name, result in zip(chunk, results):
                        if not isinstance(result, dict):
                            raise ValueError("OSV query batch is malformed")
                        names = result.get("source_names") or []
                        if not isinstance(names, list) or any(not isinstance(value, str) or not value for value in names):
                            raise ValueError("OSV query batch is malformed")
                        source_names[binary_name] = set(names) or {binary_name}
                for binary_name, names in source_names.items():
                    ubuntu_source_names[(ecosystem, binary_name)] = names
            for product_version, ecosystem, binary_name, version in ubuntu_fallbacks:
                for source_name in ubuntu_source_names[(ecosystem, binary_name)]:
                    query_keys.add((ecosystem, source_name, version))
                    product_queries.setdefault(product_version, {}).setdefault(ecosystem, set()).add((source_name, version))

            ordered_queries = sorted(query_keys)
            results_by_query: dict[tuple[str, str, str], set[str]] = {}
            advisory_ids: set[str] = set()
            for offset in range(0, len(ordered_queries), 1000):
                chunk = ordered_queries[offset:offset + 1000]
                pending: list[tuple[tuple[str, str, str], str | None]] = [(query, None) for query in chunk]
                seen_tokens: dict[tuple[str, str, str], set[str]] = {query: set() for query in chunk}
                while pending:
                    payload_queries = []
                    for (eco, name, version), token in pending:
                        query = {"package": {"ecosystem": eco, "name": name}, "version": version}
                        if token:
                            query["page_token"] = token
                        payload_queries.append(query)
                    payload = _retry_post(self.fetcher, OSV_QUERYBATCH_URL, {"queries": payload_queries})
                    results = payload.get("results")
                    if not isinstance(results, list) or len(results) != len(pending):
                        raise ValueError("OSV query batch is malformed")
                    next_pending = []
                    for (query, _token), result in zip(pending, results):
                        if not isinstance(result, dict):
                            raise ValueError("OSV query batch is malformed")
                        vulns = result.get("vulns") or []
                        if not isinstance(vulns, list):
                            raise ValueError("OSV query batch is malformed")
                        ids = results_by_query.setdefault(query, set())
                        for vuln in vulns:
                            if not isinstance(vuln, dict) or not isinstance(vuln.get("id"), str) or not _OSV_ID.fullmatch(vuln["id"]):
                                raise ValueError("OSV advisory ID is malformed")
                            ids.add(vuln["id"])
                            advisory_ids.add(vuln["id"])
                        token = result.get("next_page_token")
                        if token is not None:
                            if not isinstance(token, str) or not token or len(token) > 4096 or token in seen_tokens[query]:
                                raise ValueError("OSV query batch is malformed")
                            seen_tokens[query].add(token)
                            next_pending.append((query, token))
                    pending = next_pending

            details: dict[str, dict[str, Any]] = {}
            to_fetch = sorted(value for value in advisory_ids if not _CVE.fullmatch(value))
            if to_fetch:
                def fetch_detail(advisory_id: str) -> tuple[str, dict[str, Any]]:
                    url = OSV_VULN_URL + quote(advisory_id, safe="")
                    return advisory_id, _retry(self.fetcher, url)

                with ThreadPoolExecutor(max_workers=12) as pool:
                    for advisory_id, detail in pool.map(fetch_detail, to_fetch):
                        if detail.get("id") != advisory_id:
                            raise ValueError("OSV advisory response is malformed")
                        details[advisory_id] = detail

            advisory_cves: dict[str, set[str]] = {}
            cve_info: dict[str, dict[str, Any]] = {}
            for advisory_id in advisory_ids:
                detail = details.get(advisory_id, {})
                aliases = detail.get("aliases") or []
                if not isinstance(aliases, list):
                    raise ValueError("OSV advisory response is malformed")
                candidates = {value for value in aliases if isinstance(value, str) and _CVE.fullmatch(value)}
                if _CVE.fullmatch(advisory_id):
                    candidates.add(advisory_id)
                advisory_cves[advisory_id] = candidates
                references = []
                for ref in detail.get("references", []) if isinstance(detail.get("references"), list) else []:
                    if isinstance(ref, dict) and isinstance(ref.get("url"), str) and ref["url"].startswith("https://"):
                        references.append({"url": _text(ref["url"], 2000), "source": "OSV"})
                references.append({"url": f"https://osv.dev/vulnerability/{quote(advisory_id, safe='')}", "source": "OSV"})
                for cve_id in candidates:
                    info = cve_info.setdefault(cve_id, {"cve_id": cve_id, "description": "", "modified_at": None,
                                                         "references": []})
                    info["description"] = info["description"] or _text(detail.get("summary") or detail.get("details"), 4000)
                    info["modified_at"] = _date(detail.get("modified")) or info["modified_at"]
                    known = {reference["url"] for reference in info["references"]}
                    info["references"].extend(reference for reference in references if reference["url"] not in known)

            by_package_context: dict[tuple[tuple[str, str, str, str], str], set[str]] = {}
            confirmed_context_cves: dict[tuple[tuple[str, str, str, str], str], set[str]] = {}
            advisories_by_context: dict[tuple[tuple[str, str, str, str], str], set[str]] = {}
            for product_version, ecosystem_map in product_queries.items():
                for ecosystem, packages in ecosystem_map.items():
                    query_ids = [results_by_query.get((ecosystem, name, version), set())
                                 for name, version in packages]
                    ids = set().union(*query_ids) if query_ids else set()
                    context = (product_version, ecosystem)
                    advisories_by_context[context] = ids
                    query_cves = [set().union(*(advisory_cves.get(advisory_id, set()) for advisory_id in query_ids_for_package))
                                  if query_ids_for_package else set() for query_ids_for_package in query_ids]
                    by_package_context[context] = set().union(*query_cves) if query_cves else set()
                    confirmed_context_cves[context] = set.intersection(*query_cves) if query_cves else set()

            grouped: dict[tuple[str, str, str, str], dict[str, Any]] = {}
            product_versions = sorted(contexts)
            for source, name, arch, version in product_versions:
                ecosystems = contexts[(source, name, arch, version)]
                candidates: set[str] = set()
                supported = {eco for eco in ecosystems if eco}
                for ecosystem in supported:
                    candidates.update(by_package_context.get(((source, name, arch, version), ecosystem), set()))
                for cve_id in candidates:
                    affected = {ecosystem for ecosystem in supported
                                if cve_id in by_package_context.get(((source, name, arch, version), ecosystem), set())}
                    confirmed = (bool(supported) and not ("" in ecosystems) and affected == supported
                                 and all(cve_id in confirmed_context_cves.get(((source, name, arch, version), eco), set())
                                         for eco in supported))
                    key = (cve_id, source, name, arch)
                    match = grouped.setdefault(key, {"cve_id": cve_id, "source": source, "name": name, "arch": arch,
                        "confirmed_versions": [], "review_versions": [], "ecosystems": set(), "advisories": set()})
                    match["ecosystems"].update(affected)
                    if confirmed:
                        match["confirmed_versions"].append(version)
                    else:
                        match["review_versions"].append(version)
                    for ecosystem in affected:
                        match["advisories"].update(advisories_by_context.get(((source, name, arch, version), ecosystem), set()))

            matches = []
            for key, value in sorted(grouped.items()):
                advisory_labels = sorted(value["advisories"])
                mapped_ecosystems = sorted(value["ecosystems"])
                is_library = key[1] in _OSV_PACKAGE_ECOSYSTEMS
                evidence_prefix = "OSV 라이브러리 패키지·정확한 버전 조회: " if is_library else "OSV 배포판 보안 공지의 설치 패키지·정확한 버전 조회: "
                evidence = evidence_prefix + ", ".join(advisory_labels[:8])
                conditions = ("자동 매핑 출처 OSV; 생태계: " if is_library else "자동 매핑 출처 OSV; 영향 배포판: ")
                conditions += ", ".join(mapped_ecosystems)
                if len(advisory_labels) > 8:
                    conditions += f" 외 {len(advisory_labels) - 8}건"
                matches.append({**value, "evidence": _text(evidence, 2000), "conditions": _text(conditions, 1000)})
            cve_values = []
            for cve_id in sorted({row["cve_id"] for row in matches}):
                info = cve_info.get(cve_id, {"cve_id": cve_id, "description": "",
                    "modified_at": None, "references": []})
                info["description"] = info["description"] or "OSV advisory reports this installed version as affected."
                cve_values.append(info)
            self.repo.upsert_osv_vulnerabilities(cve_values, attempted)
            count = self.repo.replace_automated_vulnerability_matches(matches, actor_id, attempted)
            data_version = "osv-querybatch-v2"
            self.repo.record_vulnerability_feed("osv", "ok", attempted, attempted, "", data_version, count)
            return {"source": "osv", "state": "ok", "records": count, "data_version": data_version}
        except Exception as exc:  # noqa: BLE001 — 미완료 조회는 기존 자동 판정을 보존한다
            error = _safe_feed_error(exc)
            _record_failed(self.repo, "osv", attempted, error)
            return {"source": "osv", "state": "failed", "error": error}

    def sync_windows_matches(self, actor_id: str = ADMIN_TOKEN_ACTOR_ID) -> dict[str, Any]:
        """NVD CPE의 Windows 제품·빌드 조건을 현재 Windows 설치에 적용한다."""
        attempted = normalize_ts(self.clock())
        try:
            installations = self.repo.windows_vulnerability_inputs()
            cves = self.repo.windows_vulnerability_cves()
            grouped: dict[tuple[str, str, str], dict[str, Any]] = {}
            contexts = {(str(row.get("name") or ""), str(row.get("os_version") or ""),
                         str(row.get("version") or "")): row
                        for row in installations if str(row.get("source") or "") == "windows_os"}
            for row in contexts.values():
                if str(row.get("source") or "") != "windows_os":
                    continue
                version = str(row.get("version") or "").strip()
                name = str(row.get("name") or "").strip()
                if not name or not version:
                    continue
                for cve in cves:
                    status = _windows_cve_status(cve.get("configurations"), row)
                    if status is None:
                        continue
                    key = (str(cve["cve_id"]), "windows_os", name)
                    match = grouped.setdefault(key, {"cve_id": str(cve["cve_id"]), "source": "windows_os",
                        "name": name, "arch": "", "confirmed_versions": [], "review_versions": [],
                        "products": set()})
                    match["products"].update(_windows_cpe_aliases(row))
                    match["confirmed_versions" if status == "affected_confirmed" else "review_versions"].append(version)
            matches = []
            for value in grouped.values():
                confirmed = sorted(set(value["confirmed_versions"]))
                review = sorted(set(value["review_versions"]) - set(confirmed))
                products = ", ".join(sorted(value["products"]))
                matches.append({**value, "confirmed_versions": confirmed, "review_versions": review,
                    "evidence": _text("NVD CPE의 Microsoft Windows 제품·빌드 조건 일치", 2000),
                    "conditions": _text(f"CPE 제품: {products}; OS 빌드 번호 기준", 1000)})
            count = self.repo.replace_automated_vulnerability_matches(matches, actor_id, attempted,
                                                                        match_source="nvd_cpe")
            data_version = "nvd-windows-cpe-v1"
            self.repo.record_vulnerability_feed("nvd_cpe", "ok", attempted, attempted, "", data_version, count)
            return {"source": "nvd_cpe", "state": "ok", "records": count, "data_version": data_version}
        except Exception as exc:  # noqa: BLE001 — 실패하면 마지막 정상 자동 판정을 보존한다
            error = _safe_feed_error(exc)
            _record_failed(self.repo, "nvd_cpe", attempted, error)
            return {"source": "nvd_cpe", "state": "failed", "error": error}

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
