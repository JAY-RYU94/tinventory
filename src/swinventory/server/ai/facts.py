"""리포트의 근거가 되는 집계(facts). LLM 은 이 숫자만 근거로 서술하고, 계산은 서버가 한다.

호스트명·태그·오류 문자열은 에이전트/관리자가 넣은 신뢰할 수 없는 값이라 정제하고 목록에는 상한을 둔다
(총계는 정확히 유지하고 목록만 자른다).
"""
from __future__ import annotations

import unicodedata
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any

from swinventory.server.netview import annotate_port, ip_conflicts
from swinventory.server.policy import KernelPolicy
from swinventory.server.repo.base import InventoryRepository
from swinventory.server.timeutil import normalize_ts

NO_TEAM = "(태그 없음)"
CAP_HOSTS, CAP_STALE_ERR, CAP_DIST, CAP_SPREAD, CAP_KERNEL_CHANGES = 50, 30, 15, 20, 20
CAP_ACTION_CVES, CAP_CVE_INSTALLATIONS = 10, 50


def clean(value: Any, limit: int = 200) -> str:
    """제어문자(널·ESC 등)를 제거하고 길이를 제한한다."""
    text = "".join(" " if unicodedata.category(ch) == "Cc" else ch for ch in str(value))
    return text if len(text) <= limit else text[: limit - 1] + "…"


def build_facts(repo: InventoryRepository, policy: KernelPolicy, *, now: datetime,
                stale_after_hours: float, since_days: int = 7) -> dict[str, Any]:
    cutoff = normalize_ts(now - timedelta(hours=stale_after_hours))
    since = normalize_ts(now - timedelta(days=since_days))
    hosts = repo.list_hosts()

    team_of = lambda h: clean(h["tags"].get("team") or NO_TEAM, 64)  # noqa: E731
    rows, totals = [], {"hosts": len(hosts), "ok": 0, "error": 0, "stale": 0, "reboot_required": 0}
    by_team: dict[str, dict[str, int]] = defaultdict(lambda: {"hosts": 0, "noncompliant": 0, "reboot_required": 0, "stale": 0, "error": 0})
    os_counts: dict[str, int] = defaultdict(int)
    for h in hosts:
        status = "stale" if min(h["last_snapshot_at"], h["last_seen"]) < cutoff else ("error" if h["last_errors"] else "ok")
        minimum, compliant = policy.evaluate(h["os_family"], h["running"])
        totals[status] += 1
        totals["reboot_required"] += bool(h["reboot_required"])
        team = by_team[team_of(h)]
        team["hosts"] += 1
        team["noncompliant"] += compliant is False
        team["reboot_required"] += bool(h["reboot_required"])
        team["stale"] += status == "stale"
        team["error"] += status == "error"
        os_counts[clean(h["os_name"] or "(알 수 없음)", 80)] += 1
        rows.append((h, status, minimum, compliant))

    by_name = lambda r: r[0]["hostname"]  # noqa: E731
    noncompliant = sorted((r for r in rows if r[3] is False), key=by_name)
    reboot = sorted((r for r in rows if r[0]["reboot_required"]), key=by_name)
    errors = sorted((r for r in rows if r[1] == "error"), key=by_name)
    stale = sorted((r for r in rows if r[1] == "stale"), key=by_name)

    ports = [annotate_port(r) for r in repo.list_ports()]
    conflicts = ip_conflicts(repo.list_ips())
    exposed_notable: dict[tuple[str, int], dict[str, Any]] = {}
    for r in ports:
        if r["notable"]:
            e = exposed_notable.setdefault((r["proto"], r["port"]), {"proto": r["proto"], "port": r["port"], "service": r["service"],
                                                                    "reason": r["notable_reason"], "hosts": set(), "hostnames": set()})
            e["hosts"].add(r["host_id"])
            e["hostnames"].add(clean(r["hostname"]))
    reporting = {h["host_id"] for h in hosts if h["ips"]} | {r["host_id"] for r in ports}
    network = {
        "hosts_reporting": len(reporting), "hosts_without_network_data": len(hosts) - len(reporting),
        "ip_conflict_count": len(conflicts),
        "ip_conflicts": [{"ip": ip, "hosts": sorted({clean(r["hostname"]) for r in rows})[:5]}
                         for ip, rows in sorted(conflicts.items())[:20]],
        "ip_conflicts_truncated": len(conflicts) > 20 or any(
            len({r["host_id"] for r in rows}) > 5 for rows in conflicts.values()),
        "notable_exposed_host_count": len({r["host_id"] for r in ports if r["notable"]}),
        "notable_exposed_port_count": len(exposed_notable),
        "notable_exposed_ports": [{"proto": e["proto"], "port": e["port"], "service": e["service"], "reason": e["reason"],
                                   "host_count": len(e["hosts"]),
                                   "hosts": sorted(e["hostnames"])[:CAP_HOSTS],
                                   "hosts_truncated": len(e["hosts"]) > CAP_HOSTS}
                                  for e in sorted(exposed_notable.values(), key=lambda e: (-len(e["hosts"]), e["port"]))[:20]],
        "note": "노출 판정은 바인딩 주소 기준이며 방화벽 규칙은 반영하지 않는다",
    }

    def vulnerability_actions(impact: str) -> tuple[int, list[dict[str, Any]]]:
        total, candidates = repo.list_vulnerabilities(impact_status=impact, limit=CAP_ACTION_CVES)
        selected = []
        for candidate in candidates:
            if impact == "needs_review" and not candidate["needs_review_host_count"]:
                continue
            detail = repo.vulnerability_detail(candidate["cve_id"])
            if not detail:
                continue
            products = []
            for match in detail["matches"]:
                wanted = "confirmed" if impact == "confirmed" else "needs_review"
                installations = [
                    {"hostname": clean(row["hostname"]), "name": clean(row["name"], 120),
                     "version": clean(row["version"], 128), "source": clean(row["source"], 32)}
                    for row in match["observed_installations"] if row["impact_status"] == wanted
                ]
                if not installations:
                    continue
                products.append({
                    "name": clean(match["name"], 120), "source": clean(match["source"], 32),
                    "arch": clean(match["arch"], 32),
                    "installations": installations[:CAP_CVE_INSTALLATIONS],
                    "installations_truncated": len(installations) > CAP_CVE_INSTALLATIONS,
                })
            if not products:
                continue
            selected.append({
                "cve_id": clean(candidate["cve_id"], 32),
                "description": clean(candidate["description"], 500),
                "cvss_score": clean(candidate["cvss_score"] or "", 16),
                "cvss_severity": clean(candidate["cvss_severity"] or "", 16),
                "kev": candidate["date_added"] is not None,
                "kev_vendor": clean(candidate["vendor"] or "", 120),
                "kev_product": clean(candidate["product"] or "", 120),
                "kev_date_added": candidate["date_added"],
                "kev_due_date": candidate["due_date"],
                "kev_ransomware_use": clean(candidate["ransomware_use"] or "", 32),
                "host_count": candidate["confirmed_host_count"] if impact == "confirmed"
                    else candidate["needs_review_host_count"],
                "products": products,
            })
        return total, selected

    confirmed_cve_count, confirmed_cves = vulnerability_actions("confirmed")
    review_cve_count, review_cves = vulnerability_actions("needs_review")
    return {
        "generated_at": normalize_ts(now),
        "vulnerabilities": {
            "confirmed_count": confirmed_cve_count, "confirmed": confirmed_cves,
            "confirmed_truncated": confirmed_cve_count > len(confirmed_cves),
            "needs_review_count": review_cve_count, "needs_review": review_cves,
            "needs_review_truncated": review_cve_count > len(review_cves),
        },
        "network": network,
        "stale_after_hours": stale_after_hours,
        "totals": totals,
        "kernel_policy": {"active": policy.active, "rules": policy.to_dicts(), "noncompliant_count": len(noncompliant)},
        "noncompliant_hosts": [{"hostname": clean(h["hostname"]), "os_family": h["os_family"], "running": clean(h["running"]),
                                "min_kernel": minimum, "team": team_of(h)} for h, _s, minimum, _c in noncompliant[:CAP_HOSTS]],
        "noncompliant_hosts_truncated": len(noncompliant) > CAP_HOSTS,
        "reboot_required_hosts": [{"hostname": clean(h["hostname"]), "running": clean(h["running"]),
                                   "latest_installed": clean(h["latest_installed"]), "team": team_of(h)}
                                  for h, *_ in reboot[:CAP_HOSTS]],
        "reboot_required_hosts_truncated": len(reboot) > CAP_HOSTS,
        "error_hosts": [{"hostname": clean(h["hostname"]), "team": team_of(h),
                         "errors": {clean(k, 64): clean(v) for k, v in h["last_errors"].items()}}
                        for h, *_ in errors[:CAP_STALE_ERR]],
        "error_hosts_truncated": len(errors) > CAP_STALE_ERR,
        "stale_hosts": [{"hostname": clean(h["hostname"]), "team": team_of(h), "last_seen": h["last_seen"], "last_snapshot_at": h["last_snapshot_at"]}
                        for h, *_ in stale[:CAP_STALE_ERR]],
        "stale_hosts_truncated": len(stale) > CAP_STALE_ERR,
        "kernel_distribution": [{"version": clean(k["version"]), "host_count": k["host_count"]}
                                for k in repo.kernel_distribution()[:CAP_DIST]],
        "os_distribution": [{"os": name, "host_count": n}
                            for name, n in sorted(os_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:CAP_DIST]],
        "package_version_spread": [{"name": clean(p["name"], 120), "version_count": p["version_count"], "host_count": p["host_count"]}
                                   for p in repo.package_version_spread(3, CAP_SPREAD)],
        "by_team": dict(sorted(by_team.items(), key=lambda kv: (-kv[1]["noncompliant"], -kv[1]["hosts"], kv[0]))[:30]),
        "recent_events": {
            "since_days": since_days,
            "counts": repo.count_events_by_type(since),
            "kernel_changes": [{"hostname": clean(e["hostname"]), "from": clean(e["old_value"]), "to": clean(e["new_value"]),
                                "at": e["occurred_at"]} for e in repo.list_events(event_type="kernel_changed", since=since,
                                                                                   limit=CAP_KERNEL_CHANGES)],
        },
    }


def build_action_facts(facts: dict[str, Any]) -> dict[str, Any]:
    """AI 에 전달할 조치 항목만 선택한다. 상태 요약이나 버전 분포는 조치 근거가 아니므로 제외한다."""
    totals = facts["totals"]
    items: list[dict[str, Any]] = []
    vulnerabilities = facts["vulnerabilities"]
    if vulnerabilities["confirmed_count"]:
        items.append({
            "type": "confirmed_cve",
            "title": "설치 버전 영향이 확인된 취약점",
            "count": vulnerabilities["confirmed_count"],
            "count_label": "CVE",
            "cves": vulnerabilities["confirmed"],
            "details_truncated": vulnerabilities["confirmed_truncated"],
            "recommended_action": "CVE 별 공급업체 보안 권고를 확인해 수정 버전으로 업데이트하거나 완화 조치를 적용한다. CISA KEV 에 포함된 항목은 우선 검토한다.",
        })
    if vulnerabilities["needs_review_count"]:
        items.append({
            "type": "cve_impact_review",
            "title": "설치 버전 영향 판정 재검토 필요",
            "count": vulnerabilities["needs_review_count"],
            "count_label": "CVE",
            "cves": vulnerabilities["needs_review"],
            "details_truncated": vulnerabilities["needs_review_truncated"],
            "recommended_action": "제품·버전 근거를 확인해 영향 여부를 확정하고, 제품 매핑 상태를 갱신한다.",
        })
    policy = facts["kernel_policy"]
    if not policy["active"] and totals["hosts"]:
        items.append({
            "type": "kernel_policy_missing",
            "title": "커널 최소 버전 정책 미설정",
            "count": totals["hosts"],
            "count_label": "호스트",
            "recommended_action": "OS 계열별 최소 허용 커널 버전을 정하고 정책을 활성화한다.",
        })
    elif policy["noncompliant_count"]:
        items.append({
            "type": "kernel_below_minimum",
            "title": "최소 커널 버전 미달",
            "count": policy["noncompliant_count"],
            "count_label": "호스트",
            "hosts": facts["noncompliant_hosts"],
            "hosts_truncated": facts["noncompliant_hosts_truncated"],
            "recommended_action": "대상 호스트의 실행 커널을 OS 별 최소 기준 이상으로 업데이트한다.",
        })

    if totals["reboot_required"]:
        items.append({
            "type": "reboot_required",
            "title": "커널 적용을 위한 재부팅 필요",
            "count": totals["reboot_required"],
            "count_label": "호스트",
            "hosts": facts["reboot_required_hosts"],
            "hosts_truncated": facts["reboot_required_hosts_truncated"],
            "recommended_action": "업무 영향을 조율한 뒤 대상 호스트를 재부팅하고 실행 커널을 확인한다.",
        })

    if totals["error"]:
        items.append({
            "type": "collection_error",
            "title": "수집 오류",
            "count": totals["error"],
            "count_label": "호스트",
            "hosts": facts["error_hosts"],
            "hosts_truncated": facts["error_hosts_truncated"],
            "recommended_action": "오류가 난 수집기와 에이전트 상태를 확인해 정상 수집을 복구한다.",
        })

    if totals["stale"]:
        items.append({
            "type": "stale_host",
            "title": "수집이 끊긴 호스트",
            "count": totals["stale"],
            "count_label": "호스트",
            "stale_after_hours": facts["stale_after_hours"],
            "hosts": facts["stale_hosts"],
            "hosts_truncated": facts["stale_hosts_truncated"],
            "recommended_action": "호스트 가동 여부와 에이전트의 서버 연결 상태를 확인한다.",
        })

    network = facts["network"]
    if network["ip_conflict_count"]:
        items.append({
            "type": "ip_conflict",
            "title": "IP 중복 사용",
            "count": network["ip_conflict_count"],
            "count_label": "IP 주소",
            "conflicts": network["ip_conflicts"],
            "details_truncated": network["ip_conflicts_truncated"],
            "recommended_action": "네트워크 할당 현황과 대조해 중복 IP 를 사용하는 호스트를 확인하고 할당을 바로잡는다.",
        })

    if network["notable_exposed_host_count"]:
        items.append({
            "type": "notable_port_exposure",
            "title": "주의 포트 바인딩 확인 필요",
            "count": network["notable_exposed_host_count"],
            "count_label": "호스트",
            "ports": network["notable_exposed_ports"],
            "details_truncated": network["notable_exposed_port_count"] > len(network["notable_exposed_ports"]),
            "note": network["note"],
            "recommended_action": "서비스와 바인딩 주소를 확인하고 불필요한 리스너는 제한한다. 방화벽 규칙을 확인해 실제 외부 접근 가능 여부를 검증한다.",
        })

    selected = {"generated_at": facts["generated_at"], "action_items": items}
    # 하한선 미달 호스트는 상세 근거로도 함께 보관해 리포트 이력을 검토하기 쉽게 한다.
    for item in items:
        if item["type"] == "kernel_below_minimum":
            selected["noncompliant_hosts"] = item["hosts"]
            selected["noncompliant_hosts_truncated"] = item["hosts_truncated"]
            break
    return selected
