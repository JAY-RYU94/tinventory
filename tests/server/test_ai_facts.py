"""리포트의 근거 집계와, 거기서 고른 조치 항목·판정하지 못한 부분.

수는 같은 것을 보이는 화면과 같아야 하고, 목록은 센 뒤에 자르며, 판정하지 못한 것이 '문제 없음'으로 보이면 안 된다."""
from __future__ import annotations

import json
import re
import threading
import unicodedata
from dataclasses import replace
from datetime import timedelta

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import insert, update

from swinventory.common.models import OsInfo, PackageRecord
from swinventory.common.ports import NOTABLE_PORTS
from swinventory.server.ai.facts import SHOWN, ReportFacts, clean
from swinventory.server.ai.findings import build_action_facts, describe_gaps
from swinventory.server.ai.prompt import SAMPLE_FACTS
from swinventory.server.jobs import Job, JobResult, JobRunner
from swinventory.server.overview import OverviewSection
from swinventory.server.policy import KernelPolicy
from swinventory.server.repo import schema as S
from swinventory.server.repo.sql_impact import Impacts
from swinventory.server.secrets import SecretBox
from swinventory.server.services.ingest import IngestService
from swinventory.server.timeutil import normalize_ts
from tests.server.access import bearer
from tests.server.ai import AD, RD, FakeLlm, answer_of, configure, make_client
from tests.server.approvals import office, product
from tests.server.conftest import dpkg, hw, iface, make_snapshot, port
from tests.server.feed_fakes import kev_row
from tests.server.test_impact import answers, known  # noqa: F401 - fixture 다

AT = "2026-11-05T00:00:00.000000Z"
ANSWER = "## 1. 핵심 요약\n\n- `web01` 을 확인하세요."
OPENSSL = PackageRecord("dpkg", "openssl", "1", "amd64", package_type="os")


def application(name):
    return PackageRecord("registry", name, "1.0", "x64", package_type="application")


class FailingJob(Job):
    name, title = "prune", ""

    def __init__(self, error):
        self.error = error

    def run(self, progress):
        return JobResult("failed", {}, self.error)


@pytest.fixture
def llm():
    return FakeLlm(ANSWER)


@pytest.fixture
def client(repo, clock, llm):
    return make_client(repo, clock, llm, SecretBox(Fernet.generate_key()), env={"SWINV_JWT_SECRET": "k" * 40})


@pytest.fixture
def collect(service, clock):
    """서버 한 대의 정기 수집."""
    def run(host_id="web01", *, os=None, **snapshot):
        made = make_snapshot(**{"host_id": host_id, "hostname": host_id, "at": clock(), **snapshot})
        return service.ingest(replace(made, os=os) if os else made)
    return run


@pytest.fixture
def linked(known, answers):  # noqa: F811
    """{판정: (취약점, 제품)}. 제품은 make_snapshot 의 기본 OS 에 설치된 dpkg 패키지의 (이름, 버전)이다."""
    def run(**found):
        known(*(cve_id for cves, _ in found.values() for cve_id in cves))
        answers({("Ubuntu:22.04:LTS", "dpkg", *name): (dict.fromkeys(cves, status), "no_observed_match")
                 for status, (cves, products) in found.items() for name in products})
    return run


def get(client, path, **params):
    response = client.get(path, params=params, headers=RD)
    assert response.status_code == 200, response.text
    return response.json()


def facts_of(client):
    return get(client, "/v1/reports/facts")


def write_report(client):
    configure(client)
    response = client.post("/v1/reports", headers=AD)
    assert response.status_code == 200, response.text
    return response.json()


def to_do(facts):
    return {item["type"]: item for item in build_action_facts(facts)["action_items"]}


def set_minimum(client, *rules):
    body = {"rules": [{"os": name, "min_kernel": minimum} for name, minimum in rules]}
    assert client.put("/v1/settings/kernel-policy", json=body, headers=AD).status_code == 200


# --- 자르기 전에 센다 ---

def test_vulnerabilities_are_counted_before_the_list_is_cut(client, repo, collect, clock, linked):
    """제거한 제품의 취약점이 순위의 앞을 차지하고, 설치된 제품의 취약점은 목록에 담는 수보다 많다."""
    removed, installed = ([f"CVE-2026-{n}" for n in range(first, first + 12)] for first in (1000, 2000))
    collect(packages=[dpkg("openssl", "1"), dpkg("old-app", "1")])
    clock.advance(hours=1)
    collect(packages=[dpkg("openssl", "1")])
    linked(needs_review=(installed, [("openssl", "1")]), confirmed=(removed, [("old-app", "1")]))
    repo.replace_cisa_kev([kev_row(cve_id) for cve_id in removed], "1", AT)
    facts = facts_of(client)
    found = facts["needs_review_cves"]
    assert found["count"] == get(client, "/v1/vulnerabilities", impact="needs_review")["total"] == 12
    assert len(found["items"]) == 10 and found["truncated"] and {row["cve_id"] for row in found["items"]} < {*installed}
    assert to_do(facts)["cve_impact_review"]["count"] == 12
    assert facts["confirmed_cves"] == {"count": 0, "items": [], "truncated": False}


def lists_in(value, path=""):
    """안쪽까지 모든 목록과 그 자리."""
    if isinstance(value, dict):
        if "truncated" in value:
            yield path, value
        for key, item in value.items():
            yield from lists_in(item, f"{path}.{key}" if path else key)
    elif isinstance(value, list):
        for item in value:
            yield from lists_in(item, path)


@pytest.fixture
def crowded(client, repo, collect, clock, linked):
    """모든 목록이 상한보다 길다."""
    many, extra = range(23), [f"c{n:02}" for n in range(12)]
    packages, trouble = [dpkg(f"lib{n:02}", version) for n in many for version in ("1", "2", "3")], {f"software.{name}": "읽지 못함" for name in extra}
    network = {"interfaces": [iface(addresses=[f"10.0.{n}.1/24" for n in many])], "ports": [port(proto, number) for proto, number in NOTABLE_PORTS]}
    for n in many:
        collect(f"gone-{n:02}", collected=[], errors={"os": "읽지 못함"})
        collect(f"busy-{n:02}", kernel=f"4.{n}-1", packages=packages, sources=("dpkg", *extra), **network)
    clock.advance(hours=50)
    for n in many:
        collect(f"busy-{n:02}", at=clock() + timedelta(hours=1), kernel=f"4.{n}-2", reboot=True, packages=packages, warnings=trouble, **network)
        repo.set_tags(f"busy-{n:02}", {"team": f"team-{n:02}"})
        collect(f"odd-{n:02}", os=OsInfo("linux", f"Corp Linux {n:02}", "1"), collected=["os", "kernel"], reboot=None, errors=trouble)
    set_minimum(client, ("debian", "5.0"))
    linked(confirmed=([f"CVE-2026-{1000 + n}" for n in many], [(f"lib{n:02}", "1") for n in many]),
           needs_review=([f"CVE-2026-{2000 + n}" for n in many], [(f"lib{n:02}", "2") for n in many]))
    user = client.post("/v1/users", headers=AD, json={"username": "approver", "password": "correct horse battery staple", "role": "admin"}).json()["id"]
    app, now, until = {"source": "dpkg", "arch": "amd64"}, normalize_ts(clock()), normalize_ts(clock() + timedelta(days=9))
    with repo.transaction(), repo._conn(write=True) as c:
        c.execute(update(S.hosts).where(S.hosts.c.host_id.like("busy-%")).values(
            identity_conflict=json.dumps({"hostnames": ["a", "b"], "first_detected_at": now, "last_detected_at": now})))
        c.execute(insert(S.software_classifications), [{**app, "name": f"lib{n:02}", "category": "business_app", "evidence": "확인", "updated_by": user,
                                                        "updated_at": now} for n in many])
        for n in many:
            asked = {**app, "name": f"lib{n:02}", "version": "1"}
            request = c.execute(insert(S.software_requests).values(**asked, requester_id=user, product_name="", purpose="업무", status="approved",
                                                                   created_at=AT, updated_at=AT)).inserted_primary_key[0]
            c.execute(insert(S.software_approvals).values(**asked, request_id=request, host_id="busy-00", state="active", valid_from=AT, valid_until=until,
                                                          decided_by=user, reason="확인"))
    return facts_of(client)


def test_every_list_tells_how_many_there_are_in_all(crowded):
    found = list(lists_in(crowded))
    counts = {}
    for path, listing in found:
        assert listing["truncated"] and listing["count"] > len(listing["items"]) >= 10, path
        assert counts.setdefault(path, listing["count"]) == listing["count"], path
    assert counts == {
        "error_hosts": 23, "error_hosts.items.collectors": 12, "stale_hosts": 23, "partial_hosts": 23, "partial_hosts.items.collectors": 12,
        "outdated_hosts": 23, "outdated_hosts.items.collectors": 12, "clock_skew_hosts": 23, "identity_conflict_hosts": 23,
        "hosts_without.software": 46, "hosts_without.kernel": 23, "hosts_without.addresses": 46, "hosts_without.ports": 46,
        "noncompliant_hosts": 23, "kernel_unjudged_hosts": 23, "reboot_required_hosts": 23, "reboot_unknown_hosts": 23,
        "ip_conflicts": 23, "ip_conflicts.items.hosts": 23, "notable_ports": len(NOTABLE_PORTS), "notable_ports.items.hosts": 23,
        "confirmed_cves": 23, "confirmed_cves.items.hosts": 23, "confirmed_cves.items.products": 23,
        "needs_review_cves": 23, "needs_review_cves.items.hosts": 23, "needs_review_cves.items.products": 23,
        "unapproved_software": 23, "expiring_approvals": 23, "teams": 24, "systems": 25, "running_kernels": 24, "version_spread": 23,
        "events.kernel_changes": 23}
    assert len(json.dumps(build_action_facts(crowded), ensure_ascii=False).encode()) < 100_000, "목록의 상한이 곧 AI 입력의 상한이다"
    names = ", ".join(f"`gone-{n:02}`" for n in range(5))
    assert any(gap.startswith(f"**커널 정보를 받지 못한 호스트 23대**: {names} 외 18대. ") for gap in describe_gaps(crowded))


# --- 다른 화면과 같은 수 ---

@pytest.fixture
def mixed(client, repo, collect, clock, linked):
    """목록마다 수가 다르다. 두 목록이 서로 바뀌어도 드러난다."""
    network = lambda n: {"interfaces": None if n < 12 else [iface(addresses=(f"10.0.0.{max(n, 14)}/24",))],  # noqa: E731
                         "ports": None if n < 1 else [port("tcp", 6379 if n > 2 else 22), *([port("udp", 161)] if n > 13 else [])]}
    for n in range(2):
        collect(f"gone-{n}", packages=[dpkg("corp", "1")])
    for n in range(11):
        collect(f"web-{n:02}", hardware=hw())
    clock.advance(hours=50)
    for n in range(16):
        collect(f"web-{n:02}", kernel="4.4-1" if n < 7 else "5.15-91", reboot=n < 5 or (None if n < 11 else False), packages=[dpkg("openssl", "1")],
                at=clock() + timedelta(hours=n < 9), errors={"containers": "읽지 못함"} if n < 3 else {}, warnings={"os": "모르는 줄"} if n < 4 else {},
                os=OsInfo("rhel", "Rocky Linux 9.4", "9.4") if 7 <= n < 15 else None, **network(n))
    set_minimum(client, ("debian", "5.0"))
    linked(confirmed=([f"CVE-2026-{1000 + n}" for n in range(17)], [("corp", "1")]), needs_review=([f"CVE-2026-{2000 + n}" for n in range(18)], [("openssl", "1")]))
    with repo._conn(write=True) as c:
        c.execute(update(S.hosts).where(S.hosts.c.host_id < "web-10").values(
            identity_conflict=json.dumps({"hostnames": ["a", "b"], "first_detected_at": AT, "last_detected_at": AT})))
    return client


def test_every_number_is_the_one_on_its_screen(mixed):
    facts, overview = facts_of(mixed), get(mixed, "/v1/overview")
    shared = facts.keys() & overview.keys()
    assert shared == {"vulnerability_summary", "software_approvals", "tokens", "refused_agent_count", "jobs", "feeds", "host_count", "healthy_count",
                      "stale_after_hours", "notable_exposed_host_count"}
    assert {key: facts[key] for key in shared} == {key: overview[key] for key in shared}
    assert (facts["running_kernels"]["items"], facts["kernel_policy"]["active"]) == (overview["kernel_distribution"], overview["policy_active"])

    summary = overview["vulnerability_summary"]
    counted = {"stale_hosts": overview["stale_count"], "error_hosts": overview["error_count"], "clock_skew_hosts": overview["clock_skew_count"],
               "identity_conflict_hosts": overview["identity_conflict_count"], "noncompliant_hosts": overview["noncompliant_count"],
               "kernel_unjudged_hosts": overview["kernel_unjudged_count"], "reboot_required_hosts": overview["reboot_required_count"],
               "reboot_unknown_hosts": overview["reboot_unknown_count"], "ip_conflicts": overview["ip_conflict_count"],
               "confirmed_cves": summary["confirmed_cve_count"], "needs_review_cves": summary["needs_review_cve_count"]}
    assert {name: facts[name]["count"] for name in counted} == counted
    assert len({*counted.values()}) == len(counted), "수가 모두 달라야 바뀐 것을 알아본다"
    assert [(item["type"], item["count"], item["count_label"]) for item in build_action_facts(facts)["action_items"]] == [
        ("confirmed_cve", counted["confirmed_cves"], "건"), ("cve_impact_review", counted["needs_review_cves"], "건"),
        ("kernel_below_minimum", counted["noncompliant_hosts"], "호스트"), ("reboot_required", counted["reboot_required_hosts"], "호스트"),
        ("collection_error", counted["error_hosts"], "호스트"), ("stale_host", counted["stale_hosts"], "호스트"),
        ("identity_conflict", counted["identity_conflict_hosts"], "호스트"), ("clock_skew", counted["clock_skew_hosts"], "호스트"),
        ("ip_conflict", counted["ip_conflicts"], "IP 주소"), ("notable_port_exposure", overview["notable_exposed_host_count"], "호스트")]


def test_every_list_holds_the_hosts_on_its_screen(mixed):
    facts, hosts = facts_of(mixed), get(mixed, "/v1/hosts")
    screens = {
        "stale_hosts": get(mixed, "/v1/hosts", status="stale"), "error_hosts": get(mixed, "/v1/hosts", status="error"),
        "partial_hosts": [host for host in hosts if host["warnings"]],
        "clock_skew_hosts": [host for host in hosts if host["clock_skew_seconds"] is not None],
        "identity_conflict_hosts": [host for host in hosts if host["identity_conflict"]],
        "noncompliant_hosts": get(mixed, "/v1/kernels/hosts", compliant="false"), "kernel_unjudged_hosts": get(mixed, "/v1/kernels/hosts", compliant="unknown"),
        "reboot_required_hosts": get(mixed, "/v1/kernels/hosts", reboot_required="true"),
        "reboot_unknown_hosts": get(mixed, "/v1/kernels/hosts", reboot_required="unknown"),
        "outdated_hosts": [host for host in hosts if not host["stale"] and any(
            row["stale"] for row in get(mixed, f"/v1/hosts/{host['host_id']}")["source_freshness"])]}
    expected = {name: sorted(host["hostname"] for host in rows) for name, rows in screens.items()}
    assert {name: [host["hostname"] for host in facts[name]["items"]] for name in expected} == expected
    assert len({*map(str, expected.values())}) == len(expected)
    assert {area: found["count"] for area, found in facts["hosts_without"].items()} == {"software": 0, "kernel": 0, "addresses": 14, "ports": 3}
    exposed = {(row["proto"], row["port"], row["exposed_count"]) for row in get(mixed, "/v1/network/ports") if row["notable"]}
    opened = [(row["proto"], row["port"], row["hosts"]["count"]) for row in facts["notable_ports"]["items"]]
    assert opened == [("tcp", 6379, 13), ("udp", 161, 2)] and {*opened} == exposed, "서버가 많은 순서"


def test_vulnerable_places_match_the_vulnerability_screen(mixed):
    facts = facts_of(mixed)
    for status in ("confirmed", "needs_review"):
        rows, found = get(mixed, "/v1/vulnerabilities", impact=status)["items"], facts[f"{status}_cves"]["items"]
        assert [row["cve_id"] for row in found] == [row["cve_id"] for row in rows][:10]
        for row, listed in zip(rows, found):
            detail = get(mixed, f"/v1/vulnerabilities/{row['cve_id']}")
            hosts = sorted({place["hostname"] for match in detail["matches"] for place in match["observed_installations"] if place["impact_status"] == status})
            assert listed["hosts"] == {"count": len(hosts), "items": hosts[:10], "truncated": len(hosts) > 10}
            assert row[f"{status}_host_count"] == len(hosts) > 0


def test_approval_numbers_are_those_of_the_approval_screens(repo, clock):
    site = office(repo, clock)
    site.approved("kim", "app1", product("CorpDesk"), days=20)
    site.install("app3", dpkg("CorpDesk", "1.0"), *(application(f"New{n}") for n in range(5)), sources=("dpkg", "registry"))
    facts, overview = site.get("read", "/v1/reports/facts"), site.get("read", "/v1/overview")["software_approvals"]
    unapproved = site.get("read", "/v1/software-approvals/unapproved", category="business_app", sort="hosts", direction="desc")
    expiring = site.get("read", "/v1/software-approvals/expiring")
    assert facts["software_approvals"] == overview and overview["unclassified"] == {"software": 5, "hosts": 1}
    assert facts["unapproved_software"]["count"] == unapproved["total"] == overview["unapproved"]["software"] == 2
    assert facts["unapproved_software"]["items"] == [{key: row[key] for key in ("source", "name", "version", "host_count")} for row in unapproved["items"]]
    assert facts["expiring_approvals"]["count"] == expiring["total"] == overview["expiring"]["approvals"] == 1
    assert facts["expiring_approvals"]["items"] == [
        {**{key: row[key] for key in ("hostname", "source", "name", "approval_until")}, "version": ", ".join(row["versions"])} for row in expiring["items"]]
    found = to_do(facts)
    assert (found["unapproved_software"]["count"], found["expiring_approval"]["count"], found["expiring_approval"]["within_days"]) == (2, 1, 30)
    assert not {"kim", "alice", "request_id", "request_no"} & {*re.findall(r"\w+", json.dumps(facts))}, "조회 권한으로 볼 수 없는 신청자와 신청 번호"


def test_the_lists_hold_what_is_needed_to_act(client, collect, clock, repo, linked):
    """여기 없는 값은 AI 도 화면도 알 수 없다."""
    everything, at_first = {"packages": [dpkg("openssl", "3.0.2")], "interfaces": [iface()]}, normalize_ts(clock())
    collect("old", **everything)
    collect("gone", os=OsInfo("rhel", "Rocky Linux 9.4", "9.4"))
    clock.advance(hours=50)
    collect("old", kernel="5.15.0-91-generic", installed=["5.15.0-91-generic", "5.15.0-105-generic"], reboot=True,
            collected=["os", "kernel", "hardware", "network.ports"], ports=[port("tcp", 23), port("tcp", 22), port("tcp", 5432, "127.0.0.1")],
            errors={"software.dpkg": "CommandError: database locked"}, warnings={"hardware": "항목 1개를 건너뜀"})
    collect("new", kernel="5.15.0-105-generic", reboot=None, at=clock() + timedelta(hours=1), **everything)
    repo.set_tags("old", {"team": "infra"})
    set_minimum(client, ("debian", "5.15.0-100"))
    linked(confirmed=(["CVE-2026-1000"], [("openssl", "3.0.2")]))
    repo.replace_cisa_kev([kev_row("CVE-2026-1000")], "1", AT)
    facts = facts_of(client)

    gone, old, new = {"hostname": "gone", "team": "(태그 없음)"}, {"hostname": "old", "team": "infra"}, {"hostname": "new", "team": "(태그 없음)"}
    whole = lambda *items: {"count": len(items), "items": [*items], "truncated": False}  # noqa: E731
    assert {name: value for name, value in facts.items() if name.endswith(("_hosts", "_cves", "_conflicts", "_ports"))} == {
        "error_hosts": whole({**old, "collectors": whole({"collector": "software.dpkg", "reason": "CommandError: database locked"})}),
        "stale_hosts": whole({**gone, "last_snapshot_at": at_first, "last_seen": at_first}),
        "partial_hosts": whole({**old, "collectors": whole({"collector": "hardware", "reason": "항목 1개를 건너뜀"})}),
        "outdated_hosts": whole({**old, "collectors": whole({"source": "network.interfaces", "last_success_at": at_first},
                                                            {"source": "software.dpkg", "last_success_at": at_first})}),
        "clock_skew_hosts": whole({**new, "clock_skew_seconds": 3600}), "identity_conflict_hosts": whole(),
        "noncompliant_hosts": whole({**old, "os_name": "Ubuntu 22.04", "running": "5.15.0-91-generic", "min_kernel": "5.15.0-100"}),
        "kernel_unjudged_hosts": whole({**gone, "os_name": "Rocky Linux 9.4", "running": "5.15-91", "kernel_rule": None}),
        "reboot_required_hosts": whole({**old, "running": "5.15.0-91-generic", "latest_installed": "5.15.0-105-generic"}),
        "reboot_unknown_hosts": whole({**new, "running": "5.15.0-105-generic", "latest_installed": "5.15.0-105-generic"}),
        "ip_conflicts": whole({"ip": "10.0.0.5", "hosts": whole("new", "old")}),
        "notable_ports": whole({"proto": "tcp", "port": 23, "service": "telnet", "reason": "평문 Telnet", "hosts": whole("old")}),
        "confirmed_cves": whole({
            "cve_id": "CVE-2026-1000", "description": "projection test", "cvss_score": "7.5", "cvss_severity": "HIGH", "malicious": False,
            "kev": {"vendor": "V", "product": "P", "date_added": "2026-10-01", "due_date": "", "ransomware_use": ""},
            "hosts": whole("new", "old"), "products": whole({"source": "dpkg", "name": "openssl", "version": "3.0.2", "host_count": 2})}),
        "needs_review_cves": whole()}
    assert facts["hosts_without"] == {"software": whole(), "kernel": whole(), "addresses": whole(gone), "ports": whole(gone, new)}
    assert facts["systems"] == whole({"os_name": "Ubuntu 22.04", "host_count": 2}, {"os_name": "Rocky Linux 9.4", "host_count": 1})
    assert to_do(facts)["confirmed_cve"]["kev_count"] == 1 and to_do(facts)["stale_host"]["stale_after_hours"] == 48
    assert facts["events"] == {"since_days": 7, "counts": {"kernel_changed": 1}, "kernel_changes": whole(
        {"hostname": "old", "old_value": "5.15-91", "new_value": "5.15.0-91-generic", "occurred_at": normalize_ts(clock())})}


def test_two_servers_with_one_name_are_two(client, collect):
    for host_id in ("a", "b"):
        collect(host_id, hostname="web01", interfaces=[iface()], ports=[port("tcp", 6379)])
    facts, both = facts_of(client), {"count": 2, "items": ["web01", "web01"], "truncated": False}
    assert facts["ip_conflicts"]["items"] == [{"ip": "10.0.0.5", "hosts": both}] and facts["notable_exposed_host_count"] == 2
    assert [row["hosts"] for row in facts["notable_ports"]["items"]] == [both]


def test_version_spread_does_not_mix_packages_that_only_share_a_name(client, collect):
    """dpkg 의 redis 는 서버이고 npm 의 redis 는 클라이언트 라이브러리다."""
    for n, (server, libraries) in enumerate([("5:7.0.15-1", ["4.6.13", "5.0.0"]), ("5:7.0.15-1", ["4.7.0", "4.8.0"]), ("5:6.0.16-1", ["5.0.0"]), ("5:6.0.16-1", [])]):
        collect(f"h{n}", packages=[dpkg("redis", server), *(PackageRecord("npm", "redis", version, "") for version in libraries)],
                sources=("dpkg", "project_dependencies"))
    assert facts_of(client)["version_spread"] == {
        "count": 1, "items": [{"source": "npm", "name": "redis", "version_count": 4, "host_count": 3}], "truncated": False}


def test_teams_are_ordered_by_what_they_have_to_do(client, collect, repo, clock):
    """열마다 수가 다르다. 두 열이 서로 바뀌어도 드러난다."""
    collect("gone", reboot=None)
    collect("lost")
    clock.advance(hours=50)
    for host_id, snapshot in (("a", {"kernel": "4.4-1", "reboot": True}), ("b", {"kernel": "4.4-1"}), ("c", {"reboot": None, "errors": {"hardware": "x"}}),
                              ("d", {"reboot": None}), ("e", {"collected": ["os"]})):
        collect(host_id, **snapshot)
    for host_id, team in (("a", "infra"), ("b", "infra"), ("c", "web"), ("d", "web"), ("gone", "web"), ("lost", "web")):
        repo.set_tags(host_id, {"team": team})
    set_minimum(client, ("debian", "5.0"))
    numbers = ("host_count", "stale_count", "error_count", "noncompliant_count", "reboot_required_count", "reboot_unknown_count")
    assert [(row["team"], *(row[number] for number in numbers)) for row in facts_of(client)["teams"]["items"]] == [
        ("infra", 2, 0, 0, 2, 1, 0), ("web", 4, 2, 1, 0, 0, 3), ("(태그 없음)", 1, 0, 0, 0, 0, 0)], "커널을 받지 못한 서버는 재부팅을 모르는 서버로 세지 않는다"


def test_the_installations_are_judged_once_for_a_report(client, collect, linked, monkeypatch):
    """개요의 수와 두 목록이 같은 판정을 쓴다. 따로 구하면 서버가 많을 때 리포트의 근거를 여는 데 몇 초씩 더 걸린다."""
    collect(packages=[dpkg("openssl", "1"), dpkg("curl", "1")])
    linked(confirmed=(["CVE-2026-1000"], [("openssl", "1")]), needs_review=(["CVE-2026-2000"], [("curl", "1")]))
    scans, servers = [], Impacts._servers
    monkeypatch.setattr(Impacts, "_servers", lambda self, names=None: scans.append(names) or servers(self, names))
    facts = facts_of(client)
    assert (facts["vulnerability_summary"]["confirmed_cve_count"], facts["confirmed_cves"]["count"], facts["needs_review_cves"]["count"]) == (1, 1, 1)
    assert scans.count(None) == 1, "목록에 든 제품의 서버만 찾는 것(names)은 세지 않는다"


def test_events_are_those_of_the_last_week(client, collect, clock):
    for kernel, days in (("1", 1), ("2", 8), ("3", 0)):
        collect(kernel=kernel)
        clock.advance(days=days)
    events = facts_of(client)["events"]
    assert events["counts"] == {"kernel_changed": 1} and [row["new_value"] for row in events["kernel_changes"]["items"]] == ["3"]


def test_every_number_of_a_report_is_of_one_moment(file_repo, clock):
    """집계하는 사이에 다른 서버가 수집을 보낸다. 먼저 센 것과 나중에 센 것이 어긋난 리포트를 저장하면 안 된다."""
    def report(host_id):
        IngestService(file_repo, clock).ingest(make_snapshot(host_id=host_id, interfaces=[iface()], ports=[port("tcp", 6379)]))

    class Arrival(OverviewSection):
        def build(self, now):
            sender.start()
            sender.join(1)  # SQLite 에서는 읽는 쪽이 끝나기를 기다리느라 끝나지 않는다
            return {}

    def facts(*sections):
        return ReportFacts(file_repo, KernelPolicy, sections, clock, 48).build()

    report("a")
    before, sender = facts(), threading.Thread(target=report, args=("late",))
    assert facts(Arrival()) == before
    sender.join(30)
    assert facts()["notable_exposed_host_count"] == facts()["host_count"] == 2


# --- 믿을 수 없는 문자열 ---

def strings_in(value, key=""):
    if isinstance(value, str):
        yield key, value
    elif isinstance(value, dict):
        for name, item in value.items():
            yield "", name
            yield from strings_in(item, name)
    elif isinstance(value, list):
        for item in value:
            yield from strings_in(item, key)


def test_no_string_reaches_the_ai_uncleaned(client, repo, collect, clock, linked):
    """수집과 입력에서도 막지만 여기가 AI 앞의 마지막 관문이다. 저장소에 이미 들어 있는 것도 정제한다."""
    collect(packages=[dpkg("openssl", "1")], interfaces=[iface()], ports=[port("tcp", 6379)], warnings={"os": "x"}, reboot=None)
    collect("web02", interfaces=[iface()], errors={"os": "x"}, reboot=True, kernel="4.4-1")
    linked(confirmed=(["CVE-2026-1000"], [("openssl", "1")]))
    JobRunner(repo, clock).run(FailingJob("bad\x1b[31m" + "e" * 300), "x")
    repo.record_vulnerability_feed("nvd", "failed", AT, None, "bad\x07" + "e" * 300)
    bad = "bad\x1b[31m\r\n" + "x" * 230
    with repo._conn(write=True) as c:
        c.execute(update(S.hosts).values(hostname=bad))
        c.execute(update(S.hosts).where(S.hosts.c.host_id == "web01").values(last_warnings=json.dumps({bad: bad}), identity_conflict=json.dumps({"hostnames": [bad]})))
        c.execute(update(S.hosts).where(S.hosts.c.host_id == "web02").values(os_name=bad, last_errors=json.dumps({bad: bad})))
        c.execute(update(S.host_kernel_state).values(running=bad[:100], latest_installed=bad[:100]))
        c.execute(update(S.vulnerability_cves).values(description="d" * 2000 + bad))
    for host_id in ("web01", "web02"):
        repo.set_tags(host_id, {"team": bad})
    facts = facts_of(client)
    found = [*strings_in(facts), *strings_in(build_action_facts(facts)), *(("", gap) for gap in describe_gaps(facts))]
    assert sum("bad [31m" in text for _, text in found) > 20
    assert not [text for _, text in found if any(unicodedata.category(char) == "Cc" for char in text)]
    assert {len(text) for key, text in found if key == "description"} == {500}
    assert max(len(text) for key, text in strings_in(facts) if key != "description") == 200


def test_clean_replaces_control_characters_and_cuts_long_text():
    assert clean("ev\x00il\x1b[2Jhost") == "ev il [2Jhost" and clean("a\x07b\x1b]0;t\x07c") == "a b ]0;t c"
    for first in (0xE0000, 0xE0100, 0xE0200):       # 태그 문자, 글리프 선택자, 배정되지 않은 글자. 화면에는 'web' 으로만 보이는 지시
        assert clean("web" + "".join(chr(first + ord(letter)) for letter in "ignore")) == "web" + " " * 6
    assert clean("a\ufe0fb\u3164c\u1160d\u034fe") == "a b c d e"
    assert clean("a\u200bb\u202ec\u2028d\u2029e") == "a b c d e" and clean("서버\u00a01번 é") == "서버\u00a01번 é"
    assert clean("x" * 300) == "x" * 199 + "…" and clean("ok") == "ok"


# --- 할 일 ---

def test_problems_of_the_inventory_server_are_to_do(client, repo, collect, clock):
    def issue(host_id, hours):
        issued = client.post("/v1/tokens", headers=AD, json={"name": f"token of {host_id}", "role": "ingest", "host_id": host_id, "expires_hours": hours})
        assert issued.status_code == 201, issued.text

    for host_id in ("h1", "h2"):
        issue(host_id, 1)
    clock.advance(days=10)
    issue("h3", 24)
    for n in range(3):
        TestClient(client.app, client=(f"192.0.2.{n}", 1)).post("/v1/ingest", headers=bearer("no-such-token"), json={})
    JobRunner(repo, clock).run(FailingJob("DB 가 응답하지 않습니다."), "x")
    facts = facts_of(client)
    found = to_do(facts)
    assert found.keys() == {"token_attention", "refused_agent", "server_job_problem"}
    assert (found["token_attention"]["count"], found["token_attention"]["count_by_reason"]) == (3, {"7일 안에 만료됨": 1, "만료됐지만 회수하지 않음": 2})
    assert (found["refused_agent"]["count"], found["refused_agent"]["count_label"]) == (3, "에이전트")
    assert found["server_job_problem"]["targets"] == {"count": 1, "truncated": False, "items": [
        {"name": "보존 기간 정리", "problem": "실패함", "last_success_at": None, "error": "DB 가 응답하지 않습니다."}]}
    assert not any(secret in json.dumps(facts) for secret in ("token of", "192.0.2")), "토큰의 이름과 거절한 주소는 관리자만 본다"


def test_hosts_whose_reports_cannot_be_taken_at_face_value_are_to_do(client, collect, clock):
    collect("fast", at=clock() + timedelta(hours=2))
    for name in ("web-a", "web-b", "web-a"):
        clock.advance(minutes=10)
        collect("cloned", hostname=name)
    found = to_do(facts_of(client))
    assert found["clock_skew"]["targets"]["items"] == [{"hostname": "fast", "team": "(태그 없음)", "clock_skew_seconds": 7200}]
    assert [row["hostnames"] for row in found["identity_conflict"]["targets"]["items"]] == [["web-a", "web-b"]]


def test_without_a_minimum_the_minimum_is_what_is_missing(client, collect):
    """기준을 정하지 않았으면 서버마다 판정하지 못했다고 적지 않는다."""
    collect()
    facts = facts_of(client)
    assert facts["kernel_unjudged_hosts"]["count"] == get(client, "/v1/overview")["kernel_unjudged_count"] == 0
    assert to_do(facts)["kernel_policy_missing"]["count"] == 1 and "targets" not in to_do(facts)["kernel_policy_missing"]


@pytest.mark.parametrize("malicious", [True, False])
def test_a_malicious_package_is_removed_not_updated(client, repo, collect, linked, malicious):
    collect(packages=[dpkg("left-pad", "1")])
    linked(confirmed=(["CVE-2026-1000", "MAL-2026-1"], [("left-pad", "1")]))
    repo.fill_vulnerabilities([{"cve_id": "MAL-2026-1", "description": "", "references": [], "malicious": malicious}])
    assert ("업데이트하지 말고 제거" in to_do(facts_of(client))["confirmed_cve"]["recommended_action"]) is malicious


def test_the_sample_for_the_connection_test_looks_like_a_real_request(mixed):
    real = to_do(facts_of(mixed))
    for sample in SAMPLE_FACTS["action_items"]:
        item = real[sample["type"]]
        assert sample.keys() <= item.keys() and sample["targets"].keys() == item["targets"].keys()
        assert sample["targets"]["items"][0].keys() <= item["targets"]["items"][0].keys() and len(sample["targets"]["items"]) == SHOWN


# --- 판정하지 못한 부분 ---

@pytest.fixture
def judged(client, repo, collect, linked):
    """모든 것을 받아 판정했고 할 일이 없는 서버 한 대. 바꿀 것만 바꿔 보낸다."""
    linked(clear=([], [("openssl", "1")]), confirmed=(["CVE-2026-1000"], [("openssl", "0")]))
    for source in ("cisa_kev", "nvd", "osv", "nvd_cpe"):
        repo.record_vulnerability_feed(source, "ok", AT, AT)
    set_minimum(client, ("debian", "5.0"))
    return lambda **changed: collect(**{"packages": [OPENSSL], "interfaces": [iface()], "ports": [port("tcp", 22)], **changed})


def gaps_in(report):
    """리포트 끝에 적은 줄마다 굵은 글씨와 나머지."""
    return dict(re.findall(r"^- \*\*(.+?)\*\*(.*)$", report["markdown"], re.M))


def test_nothing_to_do_is_said_only_when_everything_was_judged(client, judged, llm):
    judged()
    assert write_report(client)["markdown"] == "## 조치 필요 항목 없음\n\n수집된 인벤토리에서 조치가 필요한 항목이 확인되지 않았습니다."
    assert llm.calls == []


WITHOUT_OS_JUDGEMENT = ["OS 의 취약점을 평가하지 못한 호스트 1대", "취약점을 평가하지 않은 소프트웨어 1건"]


@pytest.mark.parametrize("changed, gaps", [
    ({"reboot": None}, ["재부팅이 필요한지 판정하지 못한 호스트 1대"]),
    ({"collected": ["os", "software.dpkg", "network.interfaces", "network.ports"]}, ["커널 정보를 받지 못한 호스트 1대"]),
    ({"collected": ["os", "kernel", "network.interfaces", "network.ports"]}, ["소프트웨어 목록을 받지 못한 호스트 1대"]),
    ({"interfaces": None}, ["IP 주소를 받지 못한 호스트 1대"]),
    ({"ports": None}, ["열린 포트를 받지 못한 호스트 1대"]),
    ({"warnings": {"software.dpkg": "항목 2개를 건너뜀"}}, ["일부만 수집한 호스트 1대"]),
    ({"packages": [replace(OPENSSL, version="2")]}, ["취약점 재판정을 기다리는 호스트 1대"]),
    ({"packages": [OPENSSL, application("Zoom")], "sources": ("dpkg", "registry")},
     ["취약점을 평가하지 않은 소프트웨어 1건", "업무용인지 분류하지 않은 소프트웨어 1건"]),
    ({"os": OsInfo("debian", "Corp Linux", "1")}, WITHOUT_OS_JUDGEMENT),
    ({"os": OsInfo("rhel", "Red Hat Enterprise Linux 9.4", "9.4")}, [*WITHOUT_OS_JUDGEMENT, "커널 하한선을 판정하지 못한 호스트 1대"]),
], ids=["재부팅", "커널", "소프트웨어", "주소", "포트", "부분 수집", "재판정 대기", "앱", "배포판", "하한선 규칙"])
def test_what_cannot_be_judged_is_not_reported_as_fine(client, judged, llm, changed, gaps):
    judged(**changed)
    report = write_report(client)
    assert report["markdown"].startswith("## 확인된 조치 항목 없음\n\n") and "조치 필요 항목 없음" not in report["markdown"]
    assert [*gaps_in(report)] == gaps and llm.calls == []


def test_old_values_are_not_reported_as_the_present(client, judged, clock, repo):
    """포트 수집기가 말없이 멈췄다. 서버는 계속 보고하므로 수집이 끊긴 것으로도 실패한 것으로도 보이지 않는다."""
    judged()
    clock.advance(hours=50)
    judged(ports=None)
    found = gaps_in(write_report(client))
    assert [*found] == ["오래된 값이 섞인 호스트 1대"] and found["오래된 값이 섞인 호스트 1대"].startswith(": `web01`. 48시간 넘게")


@pytest.mark.parametrize("source, state, shown", [
    ("nvd", "failed", "NVD(마지막 2026-11-05 00:00 UTC)"), ("osv", "disabled", None), ("osv", None, "OSV 자동 매핑(받은 적 없음)")])
def test_vulnerability_data_that_did_not_arrive_is_told(client, judged, repo, source, state, shown):
    judged()
    with repo._conn(write=True) as c:
        row = S.vulnerability_feed_status.c.source == source
        c.execute(update(S.vulnerability_feed_status).where(row).values(state=state) if state else S.vulnerability_feed_status.delete().where(row))
    found = gaps_in(write_report(client))
    assert found == ({} if shown is None else {
        "제때 받지 못한 취약점 자료 1건": f": {shown}. 알려진 취약점이 이 보고서에 빠져 있을 수 있습니다. 취약점 화면에서 동기화하고 결과를 확인하세요."})


def test_an_empty_inventory_is_not_a_clean_one(client, llm):
    report = write_report(client)
    assert "수집된 호스트가 없습니다" in report["markdown"] and "조치 필요 항목 없음" not in report["markdown"] and llm.calls == []


def test_what_could_not_be_judged_follows_the_text_of_the_ai(client, judged, llm):
    judged(kernel="4.4-1", reboot=None)
    report = write_report(client)
    assert report["markdown"].startswith(f"{ANSWER}\n\n## 판정하지 못했거나 온전하지 않은 부분\n\n")
    assert gaps_in(report) == {"재부팅이 필요한지 판정하지 못한 호스트 1대":
                               ": `web01`. 실행 중인 커널의 패키지를 찾지 못했거나 Windows 의 재부팅 표시를 읽지 못했습니다."}
    (_, sent), = llm.calls
    sent = json.loads(sent.split("<inventory_facts>")[1].split("</inventory_facts>")[0])
    assert sent == report["facts"]["ai_input"] and [item["type"] for item in sent["action_items"]] == ["kernel_below_minimum"]


@pytest.mark.parametrize("written, kept", [
    ("## 요약\n\n```\ndnf update kernel", "## 요약\n\n```\ndnf update kernel\n```"),
    ("```sh\ndnf update\n```sh\nreboot", "```sh\ndnf update\n```sh\nreboot\n```"),
    ("~~~~\ndnf update\n~~~\n```", "~~~~\ndnf update\n~~~\n```\n~~~~"),
    ("```sh\ndnf update\n  ```  \n\n- ``` 는 `코드`", None),
    ("````\n```\n````\n\n```a`b``` 는 문장이다", None),
    ("```markdown\n## 요약\n\n- `web01`\n```", "## 요약\n\n- `web01`"),
    ("``` MD\r\n## 요약\r\n```sh\r\nreboot\r\n```\r\n```", "## 요약\n```sh\nreboot\n```"),
    ("```markdown\n## 요약\n```\n위와 같습니다.", "## 요약\n위와 같습니다."),
    ("```markdown\n## 요약\n```sh\nreboot", "## 요약\n```sh\nreboot\n```"),
    ("```markdown\n```", None),
    ("````markdown\n```", "````markdown\n```\n````"),
], ids=["닫지 않음", "언어를 적은 줄은 닫지 않는다", "물결표", "닫음", "긴 울타리", "답 전체를 감쌈", "감싼 안의 코드", "감싼 뒤의 글", "감쌌는데 안쪽을 닫지 않음", "빈 껍데기",
        "닫지 않은 빈 껍데기"])
def test_code_the_ai_leaves_open_does_not_cover_what_the_server_adds(client, judged, llm, written, kept):
    """모델은 코드 블록을 닫지 않거나 답 전체를 ```markdown 으로 감싸기도 한다. 그대로 이으면 판정하지 못한 부분까지 코드가 된다."""
    llm.text = written
    judged(kernel="4.4-1", reboot=None)
    report = write_report(client)
    assert answer_of(report) == (kept or written) and "재부팅이 필요한지 판정하지 못한 호스트 1대" in gaps_in(report)


def test_names_in_the_report_cannot_change_its_format(client, judged):
    """이름은 서버가 정한다. 백틱을 닫고 굵은 글씨나 제목을 끼워 넣으면 안 된다."""
    for n in range(7):
        judged(host_id=f"h{n}", hostname=f"a`{n}** \n# x", os=OsInfo("debian", "Corp`**", str(n)), ports=None, interfaces=[iface(addresses=(f"10.1.0.{n}/24",))])
    found = gaps_in(write_report(client))
    assert found["열린 포트를 받지 못한 호스트 7대"] == ": " + ", ".join(f"`a'{n}**  # x`" for n in range(5)) + " 외 2대. 주의 포트를 판정하지 못했습니다."
    assert found["OS 의 취약점을 평가하지 못한 호스트 7대"].startswith(": " + ", ".join(f"`Corp'** {n}` 1대" for n in range(5)) + " 외 2대. ")
