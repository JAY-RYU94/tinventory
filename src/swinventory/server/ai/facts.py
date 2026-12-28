"""리포트의 근거 집계(facts). 계산은 서버가 하고 LLM 은 이 숫자로 서술만 한다.

개요에도 있는 수는 개요의 조각이나 같은 저장소 계산에서 얻는다. 목록은 모두 listed() 로 만들어, 자른 뒤에 세는 일이 없게 한다.
"""
from __future__ import annotations

import unicodedata
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from operator import itemgetter
from typing import Any, Callable, Mapping, Sequence

from swinventory.common.ports import NOTABLE_PORTS, notable_reason, service_name
from swinventory.server.domain import host_status
from swinventory.server.netview import annotate_port, ip_conflicts
from swinventory.server.overview import Overview, OverviewSection
from swinventory.server.policy import KernelPolicy
from swinventory.server.repo.base import InventoryRepository
from swinventory.server.services.approval import RENEWAL_WINDOW
from swinventory.server.timeutil import normalize_ts

SHOWN, SHOWN_CVES, SHOWN_INSIDE = 20, 10, 10  # 목록, 취약점 목록, 목록의 한 줄에 딸린 목록에 담는 수. AI 입력의 크기를 정한다
NO_TEAM = "(태그 없음)"
_LONG_TEXT = {"description": 500}
_EVENT_DAYS = 7

_INVISIBLE = {"Cc", "Cf", "Cn", "Zl", "Zp"}  # 제어문자, 서식 문자(폭 없는 글자·방향 바꾸기·태그), 배정되지 않은 글자, 줄과 문단의 구분자
# 보통 글자로 분류되지만 화면에는 아무것도 그리지 않는 글자(글리프 선택자, 한글 채움 문자, 몽골어·크메르어의 조절 문자)
_UNDRAWN = frozenset(map(chr, (*range(0xFE00, 0xFE10), *range(0xE0100, 0xE01F0), *range(0x180B, 0x1810),
                               0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x3164, 0xFFA0)))

type _Row = Mapping[str, Any]


def clean(value: Any, limit: int = 200) -> str:
    """제어문자와 화면에 보이지 않는 글자를 빈칸으로 바꾸고 길이를 제한한다. 사람은 못 보고 AI 만 읽는 지시를 숨길 수 없게 한다."""
    text = "".join(" " if ch in _UNDRAWN or unicodedata.category(ch) in _INVISIBLE else ch for ch in str(value))
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _cleaned(value: Any, limit: int = 200) -> Any:
    """안에 든 모든 문자열을 정제한다. 담는 자리마다 정제하면 빠뜨린 자리의 값이 그대로 AI 로 나간다."""
    if isinstance(value, str):
        return clean(value, limit)
    if isinstance(value, dict):
        return {key: _cleaned(item, _LONG_TEXT.get(key, limit)) for key, item in value.items()}
    return [_cleaned(item, limit) for item in value] if isinstance(value, list) else value


def listed(rows: Sequence[Any], describe: Callable[[Any], Any], *, shown: int = SHOWN, total: int | None = None) -> dict[str, Any]:
    """전체 수와 앞의 shown 개. rows 가 이미 DB 에서 잘린 목록이면 전체 수를 total 로 준다."""
    count, items = len(rows) if total is None else total, [describe(row) for row in rows[:shown]]
    return {"count": count, "items": items, "truncated": count > len(items)}


def _columns(*names: str) -> Callable[[_Row], dict[str, Any]]:
    return lambda row: {name: row[name] for name in names}


def _team(host: _Row) -> str:
    return host["tags"].get("team") or NO_TEAM


def _server(host: _Row, *columns: str) -> dict[str, Any]:
    return {"hostname": host["hostname"], "team": _team(host), **{name: host[name] for name in columns}}


def _reasons(by_collector: Mapping[str, str]) -> dict[str, Any]:
    return listed(sorted(by_collector.items()), lambda item: {"collector": item[0], "reason": item[1]}, shown=SHOWN_INSIDE)


def _hostnames(rows: Sequence[_Row]) -> dict[str, Any]:
    """서버마다 이름 하나. 이름이 같아도 host_id 가 다르면 다른 서버다."""
    return listed(sorted({row["host_id"]: row["hostname"] for row in rows}.values()), str, shown=SHOWN_INSIDE)


class ReportFacts:
    def __init__(self, repo: InventoryRepository, load_policy: Callable[[], KernelPolicy], sections: Sequence[OverviewSection],
                 clock: Callable[[], datetime], stale_after_hours: float):
        """sections 는 개요 화면과 함께 쓰는 조각이다."""
        self._repo, self._load_policy, self._sections = repo, load_policy, sections
        self._clock, self._stale_after_hours = clock, stale_after_hours

    def build(self) -> dict[str, Any]:
        with self._repo.snapshot():  # 모으는 사이에 수집이 들어와도 한 리포트 안의 수가 서로 맞는다
            return _cleaned(self._collect())

    def _collect(self) -> dict[str, Any]:
        now, policy = self._clock(), self._load_policy()
        stale_before = normalize_ts(now - timedelta(hours=self._stale_after_hours))
        hosts = sorted(self._repo.list_hosts(), key=itemgetter("hostname", "host_id"))
        for host in hosts:
            host["status"] = host_status(host, stale_before)
            host["kernel_rule"], host["min_kernel"], host["compliant"] = policy.evaluate(host)
        return {
            "generated_at": normalize_ts(now), "stale_after_hours": self._stale_after_hours,
            **Overview(self._sections, lambda: now).build(),
            **self._collection(hosts, stale_before), **self._kernels(hosts, policy), **self._network(),
            "confirmed_cves": self._vulnerabilities("confirmed"), "needs_review_cves": self._vulnerabilities("needs_review"),
            **self._approvals(now), **self._distributions(hosts), "events": self._events(now),
        }

    def _collection(self, hosts: list[dict[str, Any]], stale_before: str) -> dict[str, Any]:
        """자료를 얼마나 온전하게 받았는가."""
        repo, outdated = self._repo, defaultdict(list)
        for row in repo.outdated_sources(stale_before):
            outdated[row["host_id"]].append(row)
        return {
            "host_count": len(hosts), "healthy_count": sum(host["status"] == "ok" for host in hosts),
            "error_hosts": listed([host for host in hosts if host["status"] == "error"],
                                  lambda host: {**_server(host), "collectors": _reasons(host["last_errors"])}),
            "stale_hosts": listed([host for host in hosts if host["status"] == "stale"], lambda host: _server(host, "last_snapshot_at", "last_seen")),
            "partial_hosts": listed([host for host in hosts if host["warnings"]],
                                    lambda host: {**_server(host), "collectors": _reasons(host["warnings"])}),
            "outdated_hosts": listed([host for host in hosts if host["host_id"] in outdated], lambda host: {
                **_server(host), "collectors": listed(outdated[host["host_id"]], _columns("source", "last_success_at"), shown=SHOWN_INSIDE)}),
            "clock_skew_hosts": listed([host for host in hosts if host["clock_skew_seconds"] is not None],
                                       lambda host: _server(host, "clock_skew_seconds")),
            "identity_conflict_hosts": listed([host for host in hosts if host["identity_conflict"]],
                                              lambda host: {**_server(host), "hostnames": host["identity_conflict"]["hostnames"]}),
            "hosts_without": {area: listed([host for host in hosts if host["host_id"] in without], _server) for area, without in (
                ("software", repo.hosts_without("software.")), ("kernel", {host["host_id"] for host in hosts if host["running"] is None}),
                ("addresses", repo.hosts_without("network.interfaces")), ("ports", repo.hosts_without("network.ports")))},
        }

    @staticmethod
    def _kernels(hosts: list[dict[str, Any]], policy: KernelPolicy) -> dict[str, Any]:
        """커널을 받지 못한 서버는 hosts_without 에만 센다. 개요와 커널 화면도 그 서버를 빼고 센다."""
        known = [host for host in hosts if host["running"] is not None]
        return {
            "kernel_policy": {"active": policy.active, "rules": policy.to_dicts()},
            "noncompliant_hosts": listed([host for host in known if host["compliant"] is False],
                                         lambda host: _server(host, "os_name", "running", "min_kernel")),
            "kernel_unjudged_hosts": listed([host for host in known if policy.active and host["compliant"] is None],
                                            lambda host: _server(host, "os_name", "running", "kernel_rule")),
            "reboot_required_hosts": listed([host for host in known if host["reboot_required"]],
                                            lambda host: _server(host, "running", "latest_installed")),
            "reboot_unknown_hosts": listed([host for host in known if host["reboot_required"] is None],
                                           lambda host: _server(host, "running", "latest_installed")),
        }

    def _network(self) -> dict[str, Any]:
        opened = defaultdict(list)
        for row in self._repo.list_ports(ports=NOTABLE_PORTS):
            if annotate_port(row)["notable"]:
                opened[row["port"], row["proto"]].append(row)
        ports = [{"proto": proto, "port": port, "service": service_name(port), "reason": notable_reason(proto, port), "hosts": _hostnames(rows)}
                 for (port, proto), rows in sorted(opened.items(), key=itemgetter(0))]
        return {
            "ip_conflicts": listed(list(ip_conflicts(self._repo.list_ips()).items()), lambda item: {"ip": item[0], "hosts": _hostnames(item[1])}),
            "notable_exposed_host_count": len({row["host_id"] for rows in opened.values() for row in rows}),
            "notable_ports": listed(sorted(ports, key=lambda port: -port["hosts"]["count"]), dict),
        }

    def _vulnerabilities(self, status: str) -> dict[str, Any]:
        total, rows = self._repo.list_vulnerabilities(impact_status=status, limit=SHOWN_CVES)
        places = self._repo.vulnerable_places([row["cve_id"] for row in rows], status, SHOWN_INSIDE)

        def describe(row: _Row) -> dict[str, Any]:
            place = places[row["cve_id"]]
            return {**_columns("cve_id", "description", "cvss_score", "cvss_severity", "malicious")(row),
                    "kev": _columns("vendor", "product", "date_added", "due_date", "ransomware_use")(row) if row["date_added"] else None,
                    "hosts": listed(place["hosts"], str, total=place["host_count"]),
                    "products": listed(place["products"], dict, total=place["product_count"])}

        return listed(rows, describe, total=total)

    def _approvals(self, now: datetime) -> dict[str, Any]:
        """승인 없이 쓰는 업무용 앱과 곧 끝나는 승인. 조회 권한으로 볼 수 없는 신청 번호와 신청자는 담지 않는다."""
        at, until, anywhere = normalize_ts(now), normalize_ts(now + RENEWAL_WINDOW), {"host": None, "q": ""}
        missing_count, missing = self._repo.unapproved_software(
            at, category="business_app", source=None, **anywhere, sort="hosts", direction="desc").page(0, SHOWN)
        ending_count, ending = self._repo.expiring_approvals(
            at, until, **anywhere, requester_id=None, include_request_state=False, sort="until", direction="asc").page(0, SHOWN)
        return {"unapproved_software": listed(missing, lambda row: {
                    **_columns("source", "name", "host_count")(row),
                    "version": f"{row['version_count']}개 버전" if row["version"] is None else row["version"]}, total=missing_count),
                "expiring_approvals": listed(ending, lambda row: {
                    **_columns("hostname", "source", "name", "approval_until")(row), "version": ", ".join(row["versions"])}, total=ending_count)}

    def _distributions(self, hosts: list[dict[str, Any]]) -> dict[str, Any]:
        """조치 항목은 아니지만 배경으로 볼 분포."""
        by_team = defaultdict(list)
        for host in hosts:
            by_team[_team(host)].append(host)
        teams = [{"team": team, "host_count": len(members), "stale_count": sum(host["status"] == "stale" for host in members),
                  "error_count": sum(host["status"] == "error" for host in members),
                  "noncompliant_count": sum(host["compliant"] is False for host in members),
                  "reboot_required_count": sum(host["reboot_required"] is True for host in members),
                  "reboot_unknown_count": sum(host["running"] is not None and host["reboot_required"] is None for host in members)}
                 for team, members in by_team.items()]
        systems = Counter(host["os_name"] or "(알 수 없음)" for host in hosts)
        spread_count, spread = self._repo.package_version_spread(3, SHOWN)
        return {
            "teams": listed(sorted(teams, key=lambda team: (-team["noncompliant_count"], -team["host_count"], team["team"])), dict),
            "systems": listed(sorted(systems.items(), key=lambda item: (-item[1], item[0])), lambda item: {"os_name": item[0], "host_count": item[1]}),
            "running_kernels": listed(self._repo.kernel_distribution(), dict),
            "version_spread": listed(spread, dict, total=spread_count),
        }

    def _events(self, now: datetime) -> dict[str, Any]:
        since = normalize_ts(now - timedelta(days=_EVENT_DAYS))
        counts = self._repo.count_events_by_type(since)
        changes = self._repo.list_events(event_type="kernel_changed", since=since, limit=SHOWN)
        return {"since_days": _EVENT_DAYS, "counts": counts,
                "kernel_changes": listed(changes, _columns("hostname", "old_value", "new_value", "occurred_at"), total=counts.get("kernel_changed", 0))}
