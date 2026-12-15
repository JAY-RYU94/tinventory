"""설치 패키지와 OSV 배포판·라이브러리 공지 연결."""
from __future__ import annotations

import re
from concurrent.futures import CancelledError, ThreadPoolExecutor
from dataclasses import dataclass, field
from threading import Event
from typing import Any, Mapping
from urllib.parse import quote

from swinventory.server.feed_common import _CVE, _date, _record_failed, _retry, _safe_feed_error, _text
from swinventory.server.repo.base import ADMIN_TOKEN_ACTOR_ID
from swinventory.server.timeutil import normalize_ts

OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/"
OSV_UBUNTU_SOURCE_URL = "https://api.osv.dev/v1experimental/ubuntu/binary-to-source"
_OSV_PACKAGE_ECOSYSTEMS = {
    "npm": "npm", "pypi": "PyPI", "cargo": "crates.io", "maven": "Maven",
    "composer": "Packagist", "nuget": "NuGet", "rubygems": "RubyGems",
}
_OSV_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}")


_Query = tuple[str, str, str]  # ecosystem, source package, source version
_Product = tuple[str, str, str, str]  # source, binary name, arch, installed version
_DISTRO_CVE = re.compile(r"(?:UBUNTU|DEBIAN)-(CVE-[0-9]{4}-[0-9]{4,})")


@dataclass
class _Installation:
    row: dict[str, Any]
    queries: set[_Query] = field(default_factory=set)


def _advisory_links(advisory_id: str, detail: dict[str, Any]) -> tuple[set[str], set[str]]:
    """전체 후보와 개별 CVE의 직접 근거를 구분한다. related는 영향 근거가 아니다."""
    if detail.get("withdrawn"):
        return set(), set()
    aliases, upstream = detail.get("aliases", []), detail.get("upstream", [])
    if not all(isinstance(ids, list) and all(isinstance(i, str) for i in ids) for ids in (aliases, upstream)):
        raise ValueError("OSV advisory response is malformed")
    direct = {value for value in [advisory_id, *aliases] if _CVE.fullmatch(value)}
    referenced = set()
    for value in upstream:
        if _CVE.fullmatch(value):
            referenced.add(value)
        elif match := _DISTRO_CVE.fullmatch(value):
            referenced.add(match[1])
    # 배포판의 개별 CVE 레코드만 식별자와 대응시킨다. 여러 수정이 묶인
    # 공지의 upstream만으로 모든 패키지에 모든 CVE가 적용된다고 확정할 수 없다.
    record = _DISTRO_CVE.fullmatch(advisory_id)
    if record and (not referenced or record[1] in referenced):
        direct.add(record[1])
    return direct | referenced, direct


class OsvMapping:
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
                release = re.fullmatch(r"([0-9]{2})\.([0-9]{2})(?:\.[0-9]+)?", version)
                if not release:
                    return None
                year, month = release.groups()
                lts = (year, month) == ("06", "06") or (int(year) >= 8 and int(year) % 2 == 0 and month == "04")
                return f"Ubuntu:{year}.{month}" + (":LTS" if lts else "")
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

    def _package_lookups(self, rows: list[dict[str, Any]], stop: Event | None) -> dict[_Product, list[_Installation]]:
        # 같은 배포판의 동일 바이너리라도 소스 이름이나 버전이 다르면 조회 근거를 분리한다.
        products: dict[_Product, list[_Installation]] = {}
        fallback: dict[str, dict[str, list[tuple[_Installation, str]]]] = {}
        for row in rows:
            source, name, version = row["source"], row["name"], row["version"]
            if not name or not version or source not in {"dpkg", "rpm", *_OSV_PACKAGE_ECOSYSTEMS}:
                continue
            item = _Installation(row)
            products.setdefault((source, name, row.get("arch") or "", version), []).append(item)
            ecosystem = self._osv_ecosystem(row)
            if not ecosystem:
                continue
            if source in _OSV_PACKAGE_ECOSYSTEMS:
                item.queries.add((ecosystem, name, version))
                continue
            if not ((source == "dpkg" and ecosystem.startswith(("Ubuntu:", "Debian:"))) or
                    (source == "rpm" and ecosystem.startswith(("Rocky Linux:", "AlmaLinux:")))):
                continue
            source_name = row.get("source_name") or ""
            source_version = row.get("source_version") or version
            if ecosystem.startswith("Ubuntu:") and not source_name:
                fallback.setdefault(ecosystem, {}).setdefault(name, []).append((item, source_version))
            else:
                item.queries.add((ecosystem, source_name or name, source_version))

        # 구형 Ubuntu 에이전트는 바이너리만 수집했다. 원본을 모를 때 이름을 추측하지 않는다.
        for ecosystem, binaries in fallback.items():
            binary_names = sorted(binaries)
            for offset in range(0, len(binary_names), 1000):
                chunk = binary_names[offset:offset + 1000]
                payload = _retry(self.fetcher, OSV_UBUNTU_SOURCE_URL, stop=stop,
                                 payload={"ecosystem": ecosystem, "binary_names": chunk})
                results = payload.get("results")
                if not isinstance(results, list) or len(results) != len(chunk):
                    raise ValueError("OSV query batch is malformed")
                for binary_name, result in zip(chunk, results):
                    names = result.get("source_names", []) if isinstance(result, dict) else None
                    if not isinstance(names, list) or any(not isinstance(n, str) or not n for n in names):
                        raise ValueError("OSV query batch is malformed")
                    for item, version in binaries[binary_name]:
                        item.queries.update((ecosystem, n, version) for n in names)
        return products

    def sync_automated_matches(self, actor_id: str = ADMIN_TOKEN_ACTOR_ID, *,
                               stop: Event | None = None) -> dict[str, Any]:
        """OSV의 배포판 공지를 설치 패키지·정확한 버전에 조회해 자동 매핑한다.

        설치 환경별로 독립적으로 판정한다. 원본 후보가 여러 개인 설치는
        모든 후보에서 같은 CVE가 직접 확인될 때만 확정한다.
        """
        attempted = normalize_ts(self.clock())
        try:
            rows = self.repo.vulnerability_mapping_inputs()
            products = self._package_lookups(rows, stop)
            query_keys = {query for installs in products.values() for item in installs for query in item.queries}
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
                    payload = _retry(self.fetcher, OSV_QUERYBATCH_URL, stop=stop, payload={"queries": payload_queries})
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
                    return advisory_id, _retry(self.fetcher, url, stop=stop)

                with ThreadPoolExecutor(max_workers=12) as pool:
                    for advisory_id, detail in pool.map(fetch_detail, to_fetch):
                        if detail.get("id") != advisory_id:
                            raise ValueError("OSV advisory response is malformed")
                        details[advisory_id] = detail

            advisory_cves: dict[str, set[str]] = {}
            direct_cves: dict[str, set[str]] = {}
            cve_info: dict[str, dict[str, Any]] = {}
            for advisory_id in advisory_ids:
                detail = details.get(advisory_id, {})
                candidates, direct_cves[advisory_id] = _advisory_links(advisory_id, detail)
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

            grouped = _group_matches(products, results_by_query, advisory_cves, direct_cves)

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
                info["description"] = info["description"] or "OSV 공지에서 연결된 CVE입니다. 설치별 판정과 근거를 확인하세요."
                cve_values.append(info)
            with self.repo.auth_lock():
                self.repo.upsert_osv_vulnerabilities(cve_values, attempted)
                count = self.repo.replace_automated_vulnerability_matches(matches, actor_id, attempted)
                data_version = "osv-querybatch-v3"
                self.repo.record_vulnerability_feed("osv", "ok", attempted, attempted, "", data_version, count)
            return {"source": "osv", "state": "ok", "records": count, "data_version": data_version}
        except CancelledError:
            # 서버 종료로 중단된 조회는 이전 피드 결과와 판정을 그대로 둔다.
            return {"source": "osv", "state": "cancelled"}
        except Exception as exc:  # noqa: BLE001 — 미완료 조회는 기존 자동 판정을 보존한다
            error = _safe_feed_error(exc)
            _record_failed(self.repo, "osv", attempted, error)
            return {"source": "osv", "state": "failed", "error": error}


def _group_matches(products: dict[_Product, list[_Installation]], results: dict[_Query, set[str]],
                   all_cves: dict[str, set[str]], direct_cves: dict[str, set[str]]) -> dict:
    """제품·버전의 공통 판정과 개별 설치의 공지 근거를 분리한다."""
    grouped = {}
    for (source, name, arch, version), items in products.items():
        evidence = []
        candidates = set()
        for item in items:
            labels: dict[str, set[str]] = {}
            certain = []
            for query in item.queries:
                ids = results[query]
                certain.append({cve for notice in ids for cve in direct_cves[notice]})
                for notice in ids:
                    for cve in all_cves[notice]:
                        labels.setdefault(cve, set()).add(notice)
            candidates.update(labels)
            evidence.append((item, labels, set.intersection(*certain) if certain else set()))
        for cve in candidates:
            key = (cve, source, name, arch)
            match = grouped.setdefault(key, {
                "cve_id": cve, "source": source, "name": name, "arch": arch, "contexts": [],
                "confirmed_versions": [], "review_versions": [], "ecosystems": set(), "advisories": set(),
            })
            # 제품 단위의 버전 목록은 요약에만 쓴다. 호스트 판정은 해당 설치의 근거만 사용한다.
            confirmed = any(cve in direct for _, _, direct in evidence)
            match["confirmed_versions" if confirmed else "review_versions"].append(version)
            for item, labels, direct in evidence:
                notices = labels.get(cve, set())
                if notices:
                    match["ecosystems"].update(q[0] for q in item.queries)
                    match["advisories"].update(notices)
                    row_status = "affected_confirmed" if cve in direct else "needs_review"
                else:
                    row_status = "no_observed_match" if item.queries else "not_assessed"
                match["contexts"].append({**item.row, "status": row_status,
                                          "advisories": ", ".join(sorted(notices))})
    return grouped
