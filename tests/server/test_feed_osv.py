"""OSV 동기화. 공지를 받아 두는 방법, 외부로 나가는 이름, 판정 결과를 확인한다."""
import json
import random
import tracemalloc
from dataclasses import replace
from datetime import datetime

import pytest
from sqlalchemy import func, insert, select

from swinventory.common.models import OsInfo, PackageRecord
from swinventory.server.feeds.fetcher import FeedError
from swinventory.server.feeds.kev import KevFeed
from swinventory.server.feeds.nvd import NvdFeed
from swinventory.server.feeds.osv import OsvDisabled, OsvFeed
from swinventory.server.feeds.osv_assessment import Advisory, assess
from swinventory.server.feeds.osv_question import Question
from swinventory.server.repo import schema as S, sql_vulnerability
from swinventory.server.timeutil import normalize_ts
from tests.server.conftest import SYSTEMS, T0, make_snapshot
from tests.server.feed_fakes import FakeTimer, FakeWeb, unavailable
from tests.server.test_impact import ticking


@pytest.fixture
def osv(clock):
    web = FakeWeb(clock)
    web.osv.web = web
    return web.osv


@pytest.fixture
def sync(repo, clock, osv):
    def run(*, exclude=(), report=lambda done, total: None):
        osv.bodies.clear(), osv.details.clear()
        return OsvFeed(repo, clock, osv.web, FakeTimer(clock), exclude).sync(report)
    return run


def deb(name, version, *, of="", source_version=""):
    return PackageRecord("dpkg", name, version, "amd64", of or name, source_version)


def rpm(name, version, *, of=""):
    return PackageRecord("rpm", name, version, "x86_64", of, version if of else "")


def npm(name, version):
    return PackageRecord("npm", name, version)


def judged(repo, name):
    """제품 하나의 판정: CVE → (확정 버전, 확인 필요 버전)."""
    found = {}
    for cve_id in {row["cve_id"] for row in repo.list_vulnerabilities(limit=1000)[1]}:
        for match in repo.vulnerability_detail(cve_id)["matches"]:
            if match["name"] == name:
                found[cve_id] = (match["affected_versions"], match["needs_review_versions"])
    return found


def on_hosts(repo, cve_id):
    """취약점 하나의 서버별 판정."""
    return {row["host_id"]: row["impact_status"] for match in repo.vulnerability_detail(cve_id)["matches"] for row in match["observed_installations"]}


def on_tab(repo, host_id):
    """서버의 소프트웨어 탭에 보이는 판정: 제품 → (판정, 취약점 수)."""
    return {row["name"]: (row["impact_status"], row["impact_cve_count"]) for row in repo.host_software_summary(host_id, "2026-11-05T00:00:00.000000Z")}


def score(repo, cve_id):
    row = repo.vulnerability_detail(cve_id)
    return row["cvss_score"], row["cvss_severity"], row["cvss_source"]


def status(repo):
    return next(row for row in repo.vulnerability_feed_status() if row["source"] == "osv")


# ---- 공지에서 CVE 를 읽는다

@pytest.mark.parametrize("system, package, query, advisory_id, fields", [
    ("Debian:12", deb("libssl3", "3.0.11-1", of="openssl"), ("openssl", "3.0.11-1"), "DSA-5764-1", {"upstream": ["CVE-2024-6119", "DEBIAN-CVE-2024-6119"]}),
    ("Ubuntu:22.04:LTS", deb("openssh-server", "1:8.9p1-3", of="openssh"), ("openssh", "1:8.9p1-3"), "UBUNTU-CVE-2024-6119", {"upstream": ["CVE-2024-6119"]}),
    ("Rocky Linux:9", PackageRecord("rpm", "openssl-libs", "1:3.0.7-24.el9", "x86_64", "openssl", "1:3.0.7-24.el9"), ("openssl", "1:3.0.7-24.el9"),
     "RLSA-2024:6783", {"upstream": ["CVE-2024-6119"]}),
    ("AlmaLinux:8", PackageRecord("rpm", "httpd", "2.4.37-62.el8", "x86_64"), ("httpd", "2.4.37-62.el8"), "ALSA-2024:4720",
     {"upstream": ["CVE-2024-6119"], "related": ["CVE-2024-0001"]}),
    ("Debian:12", deb("libgcc-s1", "12.2.0-14", of="gcc-12", source_version="12.2.0-14~deb"), ("gcc-12", "12.2.0-14~deb"), "DLA-1", {"upstream": ["CVE-2024-6119"]}),
    ("Debian:12", npm("lodash", "4.17.20"), ("lodash", "4.17.20"), "GHSA-35jh-r3h4-6jhm", {"aliases": ["CVE-2024-6119"]}),
    ("Debian:12", npm("lodash", "4.17.20"), ("lodash", "4.17.20"), "CVE-2024-6119", {}),
])
def test_cves_are_read_wherever_the_advisory_names_them(repo, osv, install, sync, system, package, query, advisory_id, fields):
    install("h1", system, package)
    osv.put(advisory_id, ("npm" if package.source == "npm" else system, *query), **fields)
    result = sync()
    assert (result.state, result.records) == ("ok", 1)
    assert judged(repo, package.name) == {"CVE-2024-6119": ([package.version], [])}
    match = repo.vulnerability_detail("CVE-2024-6119")["matches"][0]
    assert advisory_id in match["evidence"] and match["match_source"] == "osv" and match["updated_by"] is None
    assert status(repo)["state"] == "ok" and status(repo)["records"] == 1 and status(repo)["data_version"] == ""


def test_a_withdrawn_advisory_does_not_count(repo, clock, osv, install, sync):
    install("h1", "Debian:12", deb("liblzma5", "5.6.0-1", of="xz-utils"))
    osv.put("DSA-1", ("Debian:12", "xz-utils", "5.6.0-1"), upstream=["CVE-2024-3094"])
    assert sync().records == 1
    # 목록에는 아직 있는데 상세에는 철회 표시가 붙은 순간
    osv.advisories["DSA-1"] = {**osv.advisories["DSA-1"], "modified": "2026-11-05T00:00:00Z"}
    original = osv.detail
    osv.detail = lambda advisory_id: {**original(advisory_id), "withdrawn": "2026-11-05T00:00:00Z"}
    result = sync()
    assert (result.state, result.records) == ("ok", 0) and judged(repo, "liblzma5") == {}


def test_only_advisories_naming_the_cve_are_given_as_evidence(repo, osv, install, sync):
    install("h1", "Debian:12", deb("linux-libc-dev", "6.1.90-1", of="linux"))
    query = ("Debian:12", "linux", "6.1.90-1")
    for n in range(12):
        osv.put(f"DEBIAN-CVE-2024-{1000 + n}", query, upstream=[f"CVE-2024-{1000 + n}"])
    osv.put("DSA-9", query, upstream=["CVE-2024-1003"])
    for n in range(10):
        osv.put(f"DLA-{n}", query, upstream=["CVE-2024-1005"])
    sync()
    evidence = {cve_id: repo.vulnerability_detail(cve_id)["matches"][0]["evidence"] for cve_id in ("CVE-2024-1000", "CVE-2024-1003", "CVE-2024-1005")}
    assert evidence["CVE-2024-1000"].endswith("조회: DEBIAN-CVE-2024-1000")
    assert evidence["CVE-2024-1003"].endswith("조회: DEBIAN-CVE-2024-1003, DSA-9")
    assert evidence["CVE-2024-1005"].endswith("DLA-6 외 3건")


def test_kernel_advisories_cost_in_proportion_to_their_number(repo, osv, install, sync):
    """커널 하나에 공지가 1만 건 넘게 걸리고, 같은 소스의 바이너리 패키지 여럿이 그 공지를 함께 쓴다."""
    def cost(advisories, binaries):
        install("h1", "Debian:12", *(deb(f"linux-part-{n}", "6.1.90-1", of="linux") for n in range(binaries)))
        for n in range(len(osv.advisories), advisories):
            osv.put(f"DEBIAN-CVE-2024-{10_000 + n}", ("Debian:12", "linux", "6.1.90-1"), upstream=[f"CVE-2024-{10_000 + n}"])
        sync()  # 공지를 받아 두는 비용은 빼고 잰다
        tracemalloc.start()
        try:
            assert sync().records == advisories
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        with repo._conn() as conn:
            return peak, conn.scalar(select(func.count()).select_from(S.vulnerability_findings))

    (small, stored), (large, twice), (_, shared) = cost(500, 2), cost(1000, 2), cost(1000, 40)
    assert (stored, twice, shared) == (500, 1000, 1000), "패키지가 늘어도 같은 공지를 되풀이해 저장하지 않는다"
    assert large < 2.5 * small, f"공지가 두 배일 때 메모리가 {large / small:.1f}배다"


def test_packages_asked_with_the_same_question_are_answered_once():
    """하위 패키지마다 공지 1만 건을 다시 모으면, 패키지가 많은 서버 한 대가 판정하는 동안 서버 전체를 붙잡는다."""
    class Answers(dict):
        read = 0

        def get(self, *args):
            self.read += 1
            return super().get(*args)

    query = ("Debian:12", "linux", "6.1.90-1")
    listed = Answers({query: ("DSA-1",)})
    questions = {("Debian:12", "dpkg", f"linux-part-{n}", "6.1.90-1", "linux 6.1.90-1"): Question(frozenset({query})) for n in range(50)}
    [found] = assess(questions, listed, {}, {"DSA-1": Advisory(frozenset({"CVE-2024-1"}), False, None, None)})
    assert (set(found.products), list(found.findings), listed.read) == (set(questions), ["CVE-2024-1"], 1)


# ---- CVE 가 없는 공지와 심각도

@pytest.mark.parametrize("advisory_id, fields, number", [
    ("GHSA-jfh8-c2jp-5v3q", {}, "GHSA-jfh8-c2jp-5v3q"),
    ("MAL-2024-1234", {}, "MAL-2024-1234"),
    ("RUSTSEC-2024-0388", {"aliases": ["GHSA-jfh8-c2jp-5v3q"]}, "GHSA-jfh8-c2jp-5v3q"),
    ("DRUPAL-CONTRIB-2024-001", {}, "DRUPAL-CONTRIB-2024-001"),
    ("GHSA-jfh8-c2jp-5v3q", {"related": ["CVE-2024-1000"]}, "GHSA-jfh8-c2jp-5v3q"),  # GitHub 공지의 related 는 다른 취약점이다
    ("GHSA-jfh8-c2jp-5v3q", {"aliases": ["CVE-2024-1000", "MAL-2024-1"]}, "CVE-2024-1000"),
    ("GHSA-jfh8-c2jp-5v3q", {"aliases": ["MAL-2024-1"]}, "MAL-2024-1"),
])
def test_an_advisory_without_a_cve_keeps_its_own_number(repo, osv, install, sync, advisory_id, fields, number):
    install("h1", "Debian:12", npm("left-pad", "1.0.0"))
    osv.put(advisory_id, ("npm", "left-pad", "1.0.0"), **fields)
    assert sync().records == 1
    [row] = repo.list_vulnerabilities(impact_status="affected")[1]
    assert (row["cve_id"], row["impact_status"], row["description"]) == (number, "confirmed", f"{advisory_id} 요약")
    assert row["malicious"] == any(name.startswith("MAL-") for name in (advisory_id, *fields.get("aliases", ())))
    [match] = repo.vulnerability_detail(number)["matches"]
    assert advisory_id in match["evidence"] and on_tab(repo, "h1") == {"left-pad": ("confirmed", 1)}


@pytest.mark.parametrize("system, package, advisory_id, fields, found", [
    ("Rocky Linux:9", "tzdata", "RLSA-2024:1610", {}, {"RLSA-2024:1610"}),
    ("Rocky Linux:9", "tzdata", "RLSA-2024:1610", {"related": ["CVE-2024-1000", "CVE-2024-2000"]}, {"CVE-2024-1000", "CVE-2024-2000"}),
    ("Rocky Linux:9", "tzdata", "RLSA-2024:1610", {"upstream": ["CVE-2024-1000"], "related": ["CVE-2024-2000"]}, {"CVE-2024-1000"}),
    ("Rocky Linux:9", "tzdata", "RLBA-2024:1610", {}, set()),                                # 버그 수정 공지
    ("AlmaLinux:8", "tzdata", "ALEA-2024:1610", {}, set()),                                  # 기능 추가 공지
    ("AlmaLinux:8", "tzdata", "ALBA-2024:1610", {"upstream": ["CVE-2024-1000"]}, {"CVE-2024-1000"}),
])
def test_only_notices_about_a_flaw_become_vulnerabilities(repo, osv, install, sync, system, package, advisory_id, fields, found):
    install("h1", system, rpm(package, "2024a-1", of=package))
    osv.put(advisory_id, (system, package, "2024a-1"), **fields)
    assert sync().records == len(found)
    assert {row["cve_id"] for row in repo.list_vulnerabilities(impact_status="affected")[1]} == found


def test_a_malicious_package_comes_before_everything_else(repo, osv, install, sync, clock):
    install("h1", "Debian:12", npm("left-pad", "1.0.0"), npm("evil", "1.0.0"))
    osv.put("GHSA-0000-0000-0001", ("npm", "left-pad", "1.0.0"), aliases=["CVE-2026-4242"])
    osv.put("MAL-2026-9", ("npm", "evil", "1.0.0"), aliases=["GHSA-ffff-ffff-ffff"])
    osv.put("GHSA-ffff-ffff-ffff", ("npm", "evil", "1.0.0"), aliases=["MAL-2026-9"])
    KevFeed(repo, clock, osv.web, FakeTimer(clock)).sync(lambda done, total: None)  # CVE-2026-4242 는 실제로 악용되는 취약점이다
    assert sync().records == 2, "같은 패키지를 다룬 두 공지는 한 줄이다"
    rows = repo.list_vulnerabilities(impact_status="affected")[1]
    assert [(row["cve_id"], row["malicious"]) for row in rows] == [("MAL-2026-9", True), ("CVE-2026-4242", False)]
    assert repo.vulnerability_overview()["malicious_count"] == 1


V3, V4 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"


@pytest.mark.parametrize("fields, expected", [
    ({"severity": [{"type": "CVSS_V3", "score": V3}]}, ("9.1", "CRITICAL", "GHSA-1")),
    ({"severity": [{"type": "CVSS_V3", "score": V3}], "database_specific": {"severity": "HIGH"}}, ("9.1", "CRITICAL", "GHSA-1")),
    ({"severity": [{"type": "CVSS_V3", "score": V3.replace("C:H", "C:N")}, {"type": "CVSS_V3", "score": V3}]}, ("9.1", "CRITICAL", "GHSA-1")),
    ({"severity": [{"type": "CVSS_V4", "score": V4}], "database_specific": {"severity": "HIGH"}}, (None, "HIGH", "GHSA-1")),  # 점수 계산은 3 판만 안다
    ({"database_specific": {"severity": "MODERATE"}}, (None, "MEDIUM", "GHSA-1")),
    ({"severity": [{"type": "Ubuntu", "score": "negligible"}]}, (None, "LOW", "GHSA-1")),
    ({"severity": [{"type": "Ubuntu", "score": "untriaged"}]}, (None, None, "")),
    ({"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N"}]}, (None, None, "")),
    ({}, (None, None, "")),
])
def test_severity_is_borrowed_from_the_advisory(repo, osv, install, sync, fields, expected):
    install("h1", "Debian:12", npm("left-pad", "1.0.0"))
    osv.put("GHSA-1", ("npm", "left-pad", "1.0.0"), aliases=["CVE-2026-1000"], **fields)
    sync()
    assert score(repo, "CVE-2026-1000") == expected


def test_a_score_shared_by_several_flaws_is_the_last_resort(repo, osv, install, sync):
    install("h1", "Debian:12", deb("openssl", "3.0.11-1"))
    query = ("Debian:12", "openssl", "3.0.11-1")
    osv.put("DSA-1", query, upstream=["CVE-2024-1000", "CVE-2024-2000"], severity=[{"type": "CVSS_V3", "score": V3}])
    osv.put("DEBIAN-CVE-2024-1000", query, upstream=["CVE-2024-1000"], severity=[{"type": "CVSS_V3", "score": V3.replace("C:H", "C:N")}])
    sync()
    assert score(repo, "CVE-2024-1000") == ("7.5", "HIGH", "DEBIAN-CVE-2024-1000")
    assert score(repo, "CVE-2024-2000") == ("9.1", "CRITICAL", "DSA-1")


def test_a_borrowed_score_gives_way_to_nvd(repo, osv, install, sync, clock):
    install("h1", "Debian:12", npm("left-pad", "1.0.0"))
    osv.put("GHSA-1", ("npm", "left-pad", "1.0.0"), aliases=["CVE-2026-1000", "MAL-2026-1"], severity=[{"type": "CVSS_V3", "score": V3}])
    nvd = {"cve_id": "CVE-2026-1000", "description": "NVD", "published_at": None, "modified_at": None, "cvss_metrics": {}, "nvd_status": "Received",
           "references": [], "configurations": []}
    sync()
    repo.upsert_nvd_vulnerabilities([{**nvd, "cvss_score": None, "cvss_severity": None}], clock().isoformat())
    assert score(repo, "CVE-2026-1000") == ("9.1", "CRITICAL", "GHSA-1"), "NVD 가 아직 점수를 매기지 않았다"
    repo.upsert_nvd_vulnerabilities([{**nvd, "cvss_score": "5.3", "cvss_severity": "MEDIUM"}], clock().isoformat())
    assert score(repo, "CVE-2026-1000") == ("5.3", "MEDIUM", "nvd")
    assert repo.vulnerability_detail("CVE-2026-1000")["malicious"], "악성 패키지라는 것은 공지만 안다"
    sync()
    detail = repo.vulnerability_detail("CVE-2026-1000")
    assert score(repo, "CVE-2026-1000") == ("5.3", "MEDIUM", "nvd") and detail["description"] == "NVD"


# ---- 공지를 받아 두고 바뀐 것만 다시 받는다

def test_unchanged_advisories_are_not_downloaded_again(repo, osv, install, sync):
    install("h1", "Debian:12", deb("openssl", "3.0.11-1"))
    query = ("Debian:12", "openssl", "3.0.11-1")
    for n in range(5):
        osv.put(f"DSA-{n}", query, upstream=[f"CVE-2024-{1000 + n}"])
    seen = []
    assert sync(report=lambda done, total: seen.append((done, total))).records == 5
    assert sorted(osv.details) == [f"DSA-{n}" for n in range(5)] and seen == [(5, 5)]

    assert sync().records == 5 and osv.details == []

    osv.put("DSA-3", modified="2026-11-04T10:00:00.123456789Z", upstream=["CVE-2024-7777"])
    osv.put("DSA-9", query, upstream=["CVE-2024-9999"])
    assert sync().records == 6 and sorted(osv.details) == ["DSA-3", "DSA-9"]
    assert set(judged(repo, "openssl")) == {"CVE-2024-1000", "CVE-2024-1001", "CVE-2024-1002", "CVE-2024-1004", "CVE-2024-7777", "CVE-2024-9999"}


def test_an_advisory_without_a_time_is_always_downloaded(osv, install, sync):
    install("h1", "Debian:12", deb("openssl", "3.0.11-1"))
    osv.put("DSA-1", ("Debian:12", "openssl", "3.0.11-1"), modified="", upstream=["CVE-2024-1000"])
    sync()
    assert sync().state == "ok" and osv.details == ["DSA-1"]


def test_one_unavailable_advisory_costs_only_itself(repo, osv, install, sync, caplog):
    install("h1", "Debian:12", deb("openssl", "3.0.11-1"))
    query = ("Debian:12", "openssl", "3.0.11-1")
    for n in range(4):
        osv.put(f"DSA-{n}", query, upstream=[f"CVE-2024-{1000 + n}"])
    osv.broken["DSA-2"] = unavailable("api.osv.dev")
    result = sync()
    assert (result.state, result.records) == ("partial", 3)
    saved = status(repo)
    assert saved["state"] == "partial" and "공지 1건" in saved["last_error"] and "DSA-2" in saved["last_error"] and "503" in saved["last_error"]
    assert "DSA-2" in caplog.text and osv.details.count("DSA-2") == 3, "잠깐의 장애는 다시 시도한다"

    osv.broken.clear()
    result = sync()
    assert (result.state, result.records) == ("ok", 4) and osv.details == ["DSA-2"], "받은 것은 두고 못 받은 것만 다시 받는다"
    assert status(repo)["last_error"] == ""


def test_the_copy_on_file_is_used_while_an_update_is_unavailable(repo, osv, install, sync):
    install("h1", "Debian:12", deb("openssl", "3.0.11-1"))
    osv.put("DSA-1", ("Debian:12", "openssl", "3.0.11-1"), upstream=["CVE-2024-1000"])
    sync()
    osv.put("DSA-1", modified="2026-11-04T00:00:00Z", upstream=["CVE-2024-1000", "CVE-2024-2000"])
    osv.broken["DSA-1"] = FeedError("없음", status=404)
    assert sync().state == "partial" and set(judged(repo, "openssl")) == {"CVE-2024-1000"}
    osv.broken.clear()
    assert sync().state == "ok" and set(judged(repo, "openssl")) == {"CVE-2024-1000", "CVE-2024-2000"}


def test_a_dead_service_is_not_asked_thousands_of_times(repo, osv, install, sync):
    install("h1", "Debian:12", deb("linux-libc-dev", "6.1.90-1", of="linux"))
    for n in range(500):
        osv.put(f"DEBIAN-CVE-2024-{1000 + n}", ("Debian:12", "linux", "6.1.90-1"), upstream=[f"CVE-2024-{1000 + n}"])
        if n >= 130:
            osv.broken[f"DEBIAN-CVE-2024-{1000 + n}"] = FeedError("거절", status=403)
    result = sync()
    assert (result.state, result.records) == ("partial", 130), "그때까지 받은 공지로는 판정한다"
    assert "공지 370건" in result.error and "외 360건" in result.error and len(result.error) < 500
    assert len(osv.details) < 130 + 80


def test_scattered_failures_do_not_stop_the_download(repo, osv, install, sync):
    install("h1", "Debian:12", deb("linux-libc-dev", "6.1.90-1", of="linux"))
    for n in range(300):
        osv.put(f"DEBIAN-CVE-2024-{1000 + n}", ("Debian:12", "linux", "6.1.90-1"), upstream=[f"CVE-2024-{1000 + n}"])
        if n % 10 == 0:
            osv.broken[f"DEBIAN-CVE-2024-{1000 + n}"] = FeedError("없음", status=404)
    result = sync()
    assert (result.state, result.records) == ("partial", 270) and "공지 30건" in result.error and len(osv.details) == 300


def test_a_wrong_answer_for_an_advisory_is_not_stored(repo, osv, install, sync):
    install("h1", "Debian:12", deb("openssl", "3.0.11-1"))
    osv.put("DSA-1", ("Debian:12", "openssl", "3.0.11-1"), upstream=["CVE-2024-1000"])
    osv.advisories["DSA-1"]["id"] = "DSA-2"
    result = sync()
    assert result.state == "partial" and "DSA-1" in result.error and judged(repo, "openssl") == {}


def test_odd_optional_fields_do_not_cost_the_advisory(repo, osv, install, sync):
    install("h1", "Debian:12", deb("openssl", "3.0.11-1"))
    osv.put("DSA-1", ("Debian:12", "openssl", "3.0.11-1"), upstream=["CVE-2024-1000", None, 5], aliases=None, severity="높음", published="모름",
            database_specific=[], references=[None, {"url": "javascript:alert(1)"}], summary="널\x00 서로게이트\ud800 끝")
    assert sync().state == "ok"
    row = repo.vulnerability_detail("CVE-2024-1000")
    assert row["description"] == "널 서로게이트 끝" and row["references"] == [{"url": "https://osv.dev/vulnerability/DSA-1", "source": "OSV"}]


def test_what_later_judgements_need_is_kept(repo, osv, install, sync):
    install("h1", "Debian:12", npm("evil", "1.0.0"))
    osv.put("GHSA-1", ("npm", "evil", "1.0.0"), aliases=["CVE-2024-1000"], severity=[{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N", "source": "x"}],
            database_specific={"severity": "CRITICAL", "cwe_ids": []}, details="자세한 설명")
    sync()
    [row] = repo.osv_advisories(["GHSA-1", "없음"], "modified", "published", "withdrawn", "severity", "severity_label", "fetched_at", "summary")
    assert row == {"id": "GHSA-1", "modified": "2026-11-01T00:00:00Z", "published": "2026-10-01T00:00:00.000000Z", "withdrawn": None,
                   "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N"}], "severity_label": "CRITICAL",
                   "fetched_at": status(repo)["last_success_at"], "summary": "GHSA-1 요약"}


# ---- 조회

def test_long_answers_are_read_to_the_last_page(repo, osv, install, sync):
    install("h1", "Debian:12", deb("linux-libc-dev", "6.1.90-1", of="linux"), deb("openssl", "3.0.11-1"))
    osv.page_size = 3
    for n in range(10):
        osv.put(f"DEBIAN-CVE-2024-{1000 + n}", ("Debian:12", "linux", "6.1.90-1"), upstream=[f"CVE-2024-{1000 + n}"])
    osv.put("DSA-1", ("Debian:12", "openssl", "3.0.11-1"), upstream=["CVE-2024-5000"])
    original, silent = osv.answer, []

    def sometimes_only_a_token(payload):
        answer = original(payload)
        if len(osv.bodies) == 2 and not silent:  # 시간 안에 찾지 못하면 공지 없이 같은 자리의 토큰만 준다
            silent.append(True)
            return {"results": [{"next_page_token": payload["queries"][0]["page_token"]}]}
        return answer

    osv.answer = sometimes_only_a_token
    assert sync().records == 11 and silent
    assert len(judged(repo, "linux-libc-dev")) == 10
    assert all(len(body["queries"]) == 1 for body in osv.bodies[1:]), "끝난 질의는 다시 묻지 않는다"


def test_many_versions_of_a_kernel_are_read_to_the_end(osv, install, sync):
    """OSV 는 요청 하나의 답을 모두 합쳐 3,000건마다 나눈다. 커널은 공지가 1만 건이 넘어 버전이 수십 가지면 수백 번 이어진다. 여기서 멈추면 OSV 로 하는 판정이 모두 멈춘다."""
    osv.page_size, osv.batch_size = 2, 3
    for n in range(30):
        osv.put(f"DEBIAN-CVE-2024-{1000 + n}", fixed=[("Debian:12", "linux", "6.1.100-1")], upstream=[f"CVE-2024-{1000 + n}"])
    install("h1", "Debian:12", *(deb(f"linux-image-6.1.0-{n}-amd64", f"6.1.{n}-1", of="linux") for n in range(30)))
    result = sync()
    assert (result.state, result.records) == ("ok", 30) and len(osv.bodies) > 200


@pytest.mark.parametrize("found", [[], [{"id": f"DEBIAN-CVE-2024-{1000 + n}", "modified": "2026-11-01T00:00:00Z"} for n in range(1000)]], ids=["토큰만", "같은 공지를 되풀이"])
def test_an_endless_answer_is_given_up(osv, install, sync, found):
    install("h1", "Debian:12", deb("openssl", "3.0.11-1"))
    asked = []
    osv.answer = lambda payload: asked.append(payload) or {"results": [{"vulns": found, "next_page_token": f"page-{len(asked)}"} if len(asked) < 1000 else {}]}
    assert sync().state == "failed" and len(asked) < 1000


def test_many_products_are_asked_in_batches(osv, install, sync):
    install("h1", "Debian:12", *(deb(f"package-{n}", "1.0") for n in range(1500)), npm("lodash", "4.17.20"))
    osv.put("DSA-1", ("Debian:12", "package-1499", "1.0"), upstream=["CVE-2024-1000"])
    assert sync().records == 1
    assert [len(body["queries"]) for body in osv.bodies] == [1000, 500, 1], "생태계마다 1,000개씩"


@pytest.mark.parametrize("answer", [{}, {"results": None}, {"results": []}, {"results": [None]}, {"results": [{}, {}]}])
def test_an_answer_that_cannot_be_paired_keeps_the_old_judgements(repo, osv, install, sync, answer):
    install("h1", "Debian:12", deb("openssl", "3.0.11-1"))
    osv.put("DSA-1", ("Debian:12", "openssl", "3.0.11-1"), upstream=["CVE-2024-1000"])
    sync()
    osv.answer = lambda payload: answer
    result = sync()
    assert result.state == "failed" and "응답 형식" in result.error
    assert judged(repo, "openssl") == {"CVE-2024-1000": (["3.0.11-1"], [])}


def test_an_outage_keeps_the_old_judgements(repo, osv, install, sync):
    install("h1", "Debian:12", deb("openssl", "3.0.11-1"))
    osv.put("DSA-1", ("Debian:12", "openssl", "3.0.11-1"), upstream=["CVE-2024-1000"])
    sync()
    before = status(repo)
    osv.query_error = unavailable("api.osv.dev")
    assert sync().state == "failed" and len(osv.bodies) == 4
    assert judged(repo, "openssl") == {"CVE-2024-1000": (["3.0.11-1"], [])}
    assert status(repo)["records"] == 1 and status(repo)["last_success_at"] == before["last_success_at"]


def test_a_release_osv_does_not_know_only_costs_itself(repo, osv, install, sync):
    install("h1", "Debian:12", deb("openssl", "3.0.11-1"))
    install("h2", "Ubuntu:23.10", deb("curl", "8.2.1-1"))
    osv.put("DSA-1", ("Debian:12", "openssl", "3.0.11-1"), upstream=["CVE-2024-1000"])
    osv.unknown = {"Ubuntu:23.10"}
    result = sync()
    assert (result.state, result.records) == ("partial", 1) and "Ubuntu:23.10" in result.error
    osv.unknown = {"Ubuntu:23.10", "Debian:12"}
    result = sync()
    assert result.state == "failed" and "400" in result.error and set(judged(repo, "openssl")) == {"CVE-2024-1000"}


# ---- 외부로 나가는 이름

def test_excluded_names_never_leave_the_server(repo, osv, install, sync):
    install("h1", "Ubuntu:22.04:LTS", npm("@corp/billing-core", "3.1.0"), npm("@Corp/Ledger", "1.0.0"), npm("lodash", "4.17.20"),
            deb("corp-agent", "2.0"), deb("libsecret-tools", "1.0", of="corp-secret"), deb("openssl", "3.0.2-0"),
            PackageRecord("dpkg", "corp-tool", "1.0", "amd64"), PackageRecord("dpkg", "libthing1", "1.0", "amd64"))
    osv.sources["libthing1"] = ["Corp-Thing"]
    osv.put("GHSA-1", ("npm", "@corp/billing-core", "3.1.0"), aliases=["CVE-2024-1000"])
    osv.put("GHSA-2", ("npm", "lodash", "4.17.20"), aliases=["CVE-2024-2000"])
    result = sync(exclude=("@corp/*", "CORP-*"))
    assert (result.state, result.records) == ("ok", 1)
    assert "corp" not in json.dumps(osv.bodies).casefold()
    assert {name for _, name, _ in osv.queried} == {"lodash", "openssl"}
    assert judged(repo, "@corp/billing-core") == {} and judged(repo, "libthing1") == {}


@pytest.mark.parametrize("release, other, kind", [
    ("Debian:12", "Debian:12", "dpkg"), ("Debian:11", "Debian:12", "dpkg"), ("Ubuntu:22.04:LTS", "Ubuntu:22.04:LTS", "dpkg"), ("Rocky Linux:9", "Rocky Linux:8", "rpm")])
def test_a_source_told_by_another_server_is_enough_to_exclude(osv, install, sync, release, other, kind):
    """사내 패키지는 소스 이름으로 제외하기도 한다. 소스를 보내지 않는 옛 에이전트의 서버에서 그 패키지의 이름이 밖으로 나가면 안 된다."""
    unnamed = PackageRecord(kind, "libbilling1", "1.0", "amd64")
    install("new", other, replace(unnamed, version="2.0", source_name="corp-billing", source_version="2.0"))
    install("old", release, unnamed, replace(unnamed, name="openssl"))
    osv.sources["openssl"] = ["openssl"]
    sync(exclude=("corp-*",))
    assert "billing" not in json.dumps(osv.bodies) and {name for _, name, _ in osv.queried} == {"openssl"}


def test_a_server_cannot_exclude_what_other_servers_named(repo, osv, install, sync):
    """거짓 소스를 적은 서버 한 대가 남의 패키지를 조회에서 빼면 확정한 취약점이 사라진다. 다른 소스도 알려진 이름은 이미 밖으로 나가는 이름이다."""
    osv.put("DSA-1", ("Debian:12", "curl", "1"), upstream=["CVE-2024-1000"])
    install("honest", "Debian:12", deb("curl", "1"))
    install("old", "Debian:12", PackageRecord("dpkg", "curl", "1", "amd64"))
    install("odd", "Debian:12", deb("curl", "1", of="corp-curl"))
    sync(exclude=("corp-*",))
    assert on_tab(repo, "honest") == on_tab(repo, "old") == {"curl": ("confirmed", 1)} and on_tab(repo, "odd") == {"curl": ("not_assessed", 0)}


def test_an_excluded_name_that_osv_itself_told_is_not_asked(osv, install, sync):
    install("old", "Ubuntu:22.04:LTS", PackageRecord("dpkg", "libthing1", "1.0", "amd64"), PackageRecord("dpkg", "openssl", "1.0", "amd64"))
    osv.sources.update(libthing1=["corp-thing", "thing"], openssl=["openssl"])
    sync(exclude=("corp-*",))
    assert {name for _, name, _ in osv.queried} == {"openssl"} and "corp" not in json.dumps(osv.bodies)


def test_only_package_names_and_versions_are_sent(osv, install, sync):
    install("secret-host-id", "Debian:12", deb("openssl", "3.0.11-1"))
    sync()
    assert osv.bodies == [{"queries": [{"package": {"ecosystem": "Debian:12", "name": "openssl"}, "version": "3.0.11-1"}]}]


def test_excluding_a_product_later_removes_its_judgements(repo, osv, install, sync):
    install("h1", "Debian:12", npm("@corp/billing-core", "3.1.0"))
    osv.put("GHSA-1", ("npm", "@corp/billing-core", "3.1.0"), aliases=["CVE-2024-1000"])
    assert sync().records == 1
    assert sync(exclude=("@corp/*",)).records == 0 and judged(repo, "@corp/billing-core") == {}
    assert osv.bodies == [], "물을 것이 없으면 부르지 않는다"


def test_when_disabled_nothing_is_sent_and_nothing_stale_remains(repo, clock, osv, install, sync):
    install("h1", "Debian:12", deb("openssl", "3.0.11-1"))
    osv.put("DSA-1", ("Debian:12", "openssl", "3.0.11-1"), upstream=["CVE-2024-1000"])
    sync()
    osv.bodies.clear(), osv.details.clear()
    result = OsvDisabled(repo, clock).sync(lambda done, total: None)
    assert (result.state, osv.bodies, osv.details) == ("disabled", [], [])
    assert (status(repo)["state"], status(repo)["records"], status(repo)["last_error"]) == ("disabled", 0, "")
    assert judged(repo, "openssl") == {}
    assert sync().records == 1 and osv.details == [], "다시 켜면 받아 둔 공지를 쓴다"


# ---- 배포판마다 공지에 적는 이름이 다르다

@pytest.mark.parametrize("system, package, asked", [
    ("Rocky Linux:9", rpm("openssl-libs", "1:3.0.7-24.el9", of="openssl"), {"openssl", "openssl-libs"}),  # 두 이름이 섞여 있다
    ("Rocky Linux:9", rpm("openssl-libs", "1:3.0.7-24.el9"), {"openssl-libs"}),
    ("AlmaLinux:8", rpm("vim-minimal", "2:8.0.1763-19.el8", of="vim"), {"vim", "vim-minimal"}),           # 둘 가운데 하나만 적은 공지가 있다
    ("AlmaLinux:8", rpm("vim-minimal", "2:8.0.1763-19.el8"), {"vim-minimal"}),
    ("Debian:12", deb("libssl3", "3.0.11-1", of="openssl"), {"openssl"}),
    ("Ubuntu:23.10", deb("libssl3", "3.0.2-0", of="openssl"), {"openssl"}),
])
def test_each_distribution_is_asked_with_the_names_its_advisories_use(osv, install, sync, system, package, asked):
    install("h1", system, package)
    sync()
    assert {(place, version) for place, _, version in osv.queried} == {(system, package.version)}
    assert {name for _, name, _ in osv.queried} == asked


@pytest.mark.parametrize("system", ["Rocky Linux:9", "AlmaLinux:8"])
@pytest.mark.parametrize("name", ["java-21-openjdk", "java-21-openjdk-headless"])
def test_an_advisory_may_name_the_source_or_the_binary(repo, osv, install, sync, system, name):
    """AlmaLinux 는 바이너리를 적지만 ALSA-2026:88349 처럼 소스와 같은 이름 하나만 적은 공지가 있다. 그 이름의 패키지는 깔려 있지 않을 수 있다."""
    install("h1", system, rpm("java-21-openjdk-headless", "1:21.0.12.1.1-1.1.el8", of="java-21-openjdk"))
    osv.put("ALSA-2026:88349", (system, name, "1:21.0.12.1.1-1.1.el8"), upstream=["CVE-2026-1000"])
    sync()
    assert on_tab(repo, "h1") == {"java-21-openjdk-headless": ("confirmed", 1)}


@pytest.mark.parametrize("fixed", ["2:9.16.23-11.el9", "32:9.16.23-11.el9"])
def test_rocky_writes_only_the_last_digit_of_an_epoch(repo, osv, install, sync, fixed):
    """그대로 견주면 32 가 2 보다 커서 고치지 않은 서버도 걸리지 않는다. 공지가 epoch 을 온전히 적게 되면 고친 서버가 걸리지도 않아야 한다."""
    for system in ("Rocky Linux:9", "AlmaLinux:8"):
        for state, version in (("old", "32:9.16.23-10.el9"), ("patched", "32:9.16.23-11.el9")):
            install(f"{system[:4]}-{state}", system, rpm("bind-utils", version, of="bind"))
    osv.put("RLSA-1", fixed=[("Rocky Linux:9", "bind", fixed)], upstream=["CVE-2024-1000"])
    osv.put("RLSA-0", fixed=[("Rocky Linux:9", "bind", fixed.replace("-11", "-9"))], upstream=["CVE-2023-1000"])  # 두 서버가 모두 고쳤다
    osv.put("ALSA-1", fixed=[("AlmaLinux:8", "bind-utils", "32:9.16.23-11.el9")], upstream=["CVE-2024-1000"])
    assert sync().records == 1
    assert on_hosts(repo, "CVE-2024-1000") == {"Rock-old": "confirmed", "Alma-old": "confirmed", "Rock-patched": "no_observed_match", "Alma-patched": "no_observed_match"}
    assert [row["cve_id"] for row in repo.list_vulnerabilities()[1]] == ["CVE-2024-1000"] and sorted(osv.details) == ["ALSA-1", "RLSA-1"]
    assert {query[2] for query in osv.queried if query[0] == "AlmaLinux:8"} == {"32:9.16.23-10.el9", "32:9.16.23-11.el9"}


@pytest.mark.parametrize("package, asked", [
    (deb("linux-image-6.1.0-21-amd64", "6.1.90-1", of="linux-signed-amd64", source_version="6.1.90+1"), ("linux", "6.1.90-1")),
    (deb("linux-image-6.1.0-21-arm64", "6.1.90-1", of="linux-signed-arm64", source_version="6.1.90+1"), ("linux", "6.1.90-1")),
    (deb("linux-image-6.8.0-40-generic", "6.8.0-40.40", of="linux-signed", source_version="6.8.0-40.40"), ("linux", "6.8.0-40.40")),
    (deb("linux-image-6.8.0-1014-aws", "6.8.0-1014.15", of="linux-signed-aws", source_version="6.8.0-1014.15"), ("linux-aws", "6.8.0-1014.15")),
    (deb("linux-image-6.5.0-44-generic", "6.5.0-44.44~22.04.1", of="linux-signed-hwe-6.5", source_version="6.5.0-44.44~22.04.1"), ("linux-hwe-6.5", "6.5.0-44.44~22.04.1")),
    (deb("linux-headers-6.1.0-21-amd64", "6.1.90-1", of="linux"), ("linux", "6.1.90-1")),
    (deb("linux-signed-tools", "1.0", of="linux-signature-checker"), ("linux-signature-checker", "1.0")),
])
def test_a_signed_kernel_image_is_asked_as_the_original_source(repo, osv, install, sync, package, asked):
    """실행 중인 커널 이미지는 서명용 소스에서 나오는데 공지는 원본 소스에만 있다."""
    install("h1", "Debian:12", package)
    osv.put("DEBIAN-CVE-2024-1086", ("Debian:12", *asked), upstream=["CVE-2024-1086"])
    sync()
    assert osv.queried == {("Debian:12", *asked)}
    assert judged(repo, package.name) == {"CVE-2024-1086": ([package.version], [])}


def test_a_binary_from_several_ubuntu_sources_is_confirmed_only_when_all_are_affected(repo, osv, install, sync):
    install("h1", "Ubuntu:22.04:LTS", PackageRecord("dpkg", "linux-image-generic", "5.15.0-100.110", "amd64"))
    osv.sources["linux-image-generic"] = ["linux-meta", "linux-meta-hwe"]
    osv.put("UBUNTU-CVE-2024-1000", ("Ubuntu:22.04:LTS", "linux-meta", "5.15.0-100.110"), upstream=["CVE-2024-1000"])
    osv.put("UBUNTU-CVE-2024-2000", *(("Ubuntu:22.04:LTS", name, "5.15.0-100.110") for name in ("linux-meta", "linux-meta-hwe")), upstream=["CVE-2024-2000"])
    sync()
    assert judged(repo, "linux-image-generic") == {"CVE-2024-1000": ([], ["5.15.0-100.110"]), "CVE-2024-2000": (["5.15.0-100.110"], [])}


def test_without_the_source_name_no_match_is_not_taken_as_safe(repo, osv, install, sync):
    """데비안 공지는 소스 이름으로만, Rocky 와 AlmaLinux 공지는 둘을 섞어 적는다. 바이너리 이름으로 물어 나온 것은 믿되, 나오지 않은 것은 없는 것이 아니다."""
    install("h1", "Debian:12", PackageRecord("dpkg", "libssl3", "3.0.11-1", "amd64"), PackageRecord("dpkg", "curl", "7.88-1", "amd64"))
    install("h2", "Rocky Linux:9", PackageRecord("rpm", "openssl-libs", "1:3.0.7-24.el9", "x86_64"), PackageRecord("rpm", "curl", "7.76-1.el9", "x86_64"))
    osv.put("DSA-1", ("Debian:12", "curl", "7.88-1"), upstream=["CVE-2024-1000"])
    osv.put("RLSA-1", ("Rocky Linux:9", "curl", "7.76-1.el9"), upstream=["CVE-2024-1000"])
    sync()
    assert on_tab(repo, "h1") == {"libssl3": ("not_assessed", 0), "curl": ("confirmed", 1)}
    assert on_tab(repo, "h2") == {"openssl-libs": ("not_assessed", 0), "curl": ("confirmed", 1)}
    install("h3", "AlmaLinux:8", PackageRecord("rpm", "openssl-libs", "1:1.1.1k-9.el8", "x86_64"))
    sync()
    assert on_tab(repo, "h3") == {"openssl-libs": ("not_assessed", 0)}


# ---- 우분투 Pro. 표준 지원이 끝난 뒤의 취약점과, 유료 지원으로만 고친 것은 다른 생태계에 적혀 있다

def test_flaws_found_after_standard_support_are_asked_from_ubuntu_pro(repo, osv, install, sync):
    install("h1", "Ubuntu:20.04:LTS", deb("libssl1.1", "1.1.1-16", of="openssl"), deb("bash", "5.0-6"))
    osv.put("UBUNTU-CVE-2026-1000", fixed=[("Ubuntu:Pro:20.04:LTS", "openssl", None)], upstream=["CVE-2026-1000"])
    assert sync().records == 1
    assert on_tab(repo, "h1") == {"libssl1.1": ("confirmed", 1), "bash": ("no_observed_match", 0)}


def test_a_fix_from_ubuntu_pro_counts_as_a_fix(repo, osv, install, sync):
    """일반 생태계에는 고친 버전이 없다고만 적혀 있다."""
    for host_id, version in (("attached", "5.1.0-1ubuntu0.1"), ("plain", "5.1.0-1")):
        install(host_id, "Ubuntu:22.04:LTS", deb("lua5.1", version))
    osv.put("UBUNTU-CVE-2024-1000", upstream=["CVE-2024-1000"],
            fixed=[("Ubuntu:22.04:LTS", "lua5.1", None), ("Ubuntu:Pro:22.04:LTS", "lua5.1", "5.1.0-1ubuntu0.1")])
    osv.put("UBUNTU-CVE-2024-2000", upstream=["CVE-2024-2000"], fixed=[("Ubuntu:22.04:LTS", "lua5.1", None)])
    sync()
    assert on_hosts(repo, "CVE-2024-1000") == {"attached": "no_observed_match", "plain": "confirmed"}
    assert on_hosts(repo, "CVE-2024-2000") == {"attached": "confirmed", "plain": "confirmed"}


def test_a_release_without_ubuntu_pro_is_not_judged_from_half_an_answer(repo, osv, install, sync):
    install("h1", "Ubuntu:20.04:LTS", deb("openssl", "1.1.1-16"))
    install("h2", "Debian:12", deb("openssl", "3.0.11-1"))
    osv.unknown = {"Ubuntu:Pro:20.04:LTS"}
    result = sync()
    assert result.state == "partial" and "Ubuntu:Pro:20.04:LTS" in result.error
    assert on_tab(repo, "h1") == {"openssl": ("not_assessed", 0)} and on_tab(repo, "h2") == {"openssl": ("no_observed_match", 0)}


# ---- 지원이 끝난 배포판과 백포트

@pytest.mark.parametrize("system, today, expected", [
    ("Debian:11", "2026-08-31T12:00:00+00:00", "no_observed_match"),
    ("Debian:11", "2026-09-01T12:00:00+00:00", "not_assessed"),
    ("Debian:12", "2026-09-01T12:00:00+00:00", "no_observed_match"),
    ("Debian:7", "2026-09-01T12:00:00+00:00", "not_assessed"),
    ("Ubuntu:23.10", "2024-07-31T12:00:00+00:00", "no_observed_match"),
    ("Ubuntu:23.10", "2024-08-01T12:00:00+00:00", "not_assessed"),
])
def test_an_unsupported_release_is_not_shown_as_safe(repo, osv, install, sync, clock, system, today, expected):
    """지원이 끝나면 새로 찾은 취약점과 고치지 않은 취약점이 공지에서 빠진다."""
    clock.now = datetime.fromisoformat(today)
    install("h1", system, deb("openssl", "1.1.1-1"), deb("curl", "7.74-1"))
    osv.put("DLA-1", (system, "openssl", "1.1.1-1"), upstream=["CVE-2024-1000"])
    sync()
    assert on_tab(repo, "h1") == {"openssl": ("confirmed", 1), "curl": (expected, 0)}
    assert repo.vulnerability_overview()["unassessed_host_count"] == (expected == "not_assessed")


@pytest.mark.parametrize("backport", [
    deb("golang", "1.19.8-2~bpo11+1"),
    deb("golang", "2:1.19", of="golang-defaults", source_version="2:1.19~1~bpo11+1"),  # 바이너리의 버전에는 적혀 있지 않다
    deb("golang", "2:1.19", of="golang defaults", source_version="2:1.19~1~bpo11+1"),
])
def test_a_backport_does_not_make_its_release_assessed(repo, osv, install, sync, clock, backport):
    """백포트는 다음 릴리스의 공지로 판정한다. 그것 하나 때문에 지원이 끝난 릴리스의 서버가 모두 판정한 것으로 보이면 안 된다."""
    clock.now = datetime.fromisoformat("2026-09-01T12:00:00+00:00")
    install("h1", "Debian:11", deb("openssl", "1.1.1-1"))
    install("h2", "Debian:11", deb("curl", "7.74-1"), backport)
    sync()
    assert on_tab(repo, "h2") == {"curl": ("not_assessed", 0), "golang": ("no_observed_match", 0)}
    assert repo.vulnerability_overview()["unassessed_host_count"] == 2


def test_a_package_without_its_source_does_not_borrow_a_backport(repo, osv, install, sync, clock):
    """소스를 적지 않은 설치를 다른 설치의 백포트 소스로 판정하면 그 답에는 백포트라는 표시가 남지 않아, 지원이 끝난 릴리스의 서버가 모두 판정한 것으로 보인다."""
    clock.now = datetime.fromisoformat("2026-09-01T12:00:00+00:00")
    backport = deb("golang", "2:1.19", of="golang-defaults", source_version="2:1.19~1~bpo11+1")
    install("h1", "Debian:11", deb("openssl", "1.1.1-1"))
    install("h2", "Debian:11", backport, replace(backport, arch="i386", source_name="", source_version=""))
    sync()
    assert repo.vulnerability_overview()["unassessed_host_count"] == 2


@pytest.mark.parametrize("package, asked", [
    (deb("golang-1.23", "1.23.8-1~bpo12+1"), ("golang-1.23", "1.23.8-1")),
    (deb("linux-image-6.12.9-amd64", "6.12.9-1~bpo12+1", of="linux-signed-amd64", source_version="6.12.9+1~bpo12+1"), ("linux", "6.12.9-1")),
])
def test_a_backport_is_judged_as_the_release_it_came_from(repo, osv, install, sync, package, asked):
    """백포트는 다음 릴리스의 버전을 옮겨 만든다. 설치한 릴리스의 고친 버전보다 늘 높아서 그대로 견주면 걸리지 않는다."""
    install("h1", "Debian:12", package)
    osv.put("DEBIAN-CVE-2025-1000", ("Debian:13", *asked), upstream=["CVE-2025-1000"])
    sync()
    assert osv.queried == {("Debian:13", *asked)} and judged(repo, package.name) == {"CVE-2025-1000": ([package.version], [])}


# ---- rpm 모듈. 한 제품의 여러 스트림(nodejs:20, nodejs:22)이 같은 이름으로 나오고, 공지는 스트림마다 따로 나온다

def built(version, number, *, epoch="1:"):
    return f"{epoch}{version}-1.module_el8.10.0+{number}+3f200bda"


def node(*versions, companion=None):
    """nodejs 모듈 공지가 고친 패키지들."""
    return [*(("AlmaLinux:8", "nodejs", version) for version in versions), *([("AlmaLinux:8", "nodejs-nodemon", companion)] if companion else [])]


@pytest.fixture
def streams(osv):
    """20 과 22 가 번갈아 나온다. 20 의 마지막 공지는 22 의 마지막 공지보다 오래됐다."""
    shared = built("3.0.1", 100)
    osv.put("ALSA-1", fixed=node(built("20.1.0", 100), companion=shared), upstream=["CVE-2024-0100"], summary="Important: nodejs:20 security update")
    osv.put("ALSA-2", fixed=node(built("22.1.0", 150), companion=built("3.0.1", 150)), upstream=["CVE-2024-0100"], summary="Important: nodejs:22 security update")
    osv.put("ALSA-3", fixed=node(built("20.2.0", 200), companion=shared), upstream=["CVE-2024-1000"], summary="Moderate: nodejs:20 security update")
    osv.put("ALSA-4", fixed=node(built("22.2.0", 250), companion=built("3.0.1", 250)), upstream=["CVE-2024-1000", "CVE-2024-2200"],
            summary="Moderate: nodejs:22 security update")


def test_an_advisory_for_another_stream_does_not_make_a_patched_server_affected(repo, osv, install, sync, streams):
    for host_id, version in (("old20", built("20.1.0", 100)), ("new20", built("20.2.0", 200)), ("old22", built("22.1.0", 150)), ("new22", built("22.2.0", 250))):
        install(host_id, "AlmaLinux:8", rpm("nodejs", version, of="nodejs"))
    sync()
    assert on_hosts(repo, "CVE-2024-1000") == {"old20": "confirmed", "new20": "no_observed_match", "old22": "confirmed", "new22": "no_observed_match"}
    # 20 의 공지가 다룬 적 없는 취약점이다. 해당하지 않아서인지 아직 고치지 않아서인지 알 수 없다.
    assert on_hosts(repo, "CVE-2024-2200") == {"old20": "needs_review", "new20": "needs_review", "old22": "confirmed", "new22": "no_observed_match"}
    assert "CVE-2024-0100" not in {row["cve_id"] for row in repo.list_vulnerabilities(impact_status="affected")[1]}
    evidence = repo.vulnerability_detail("CVE-2024-1000")["matches"][0]["evidence"]
    assert "ALSA-3 (nodejs:20 스트림), ALSA-4 (nodejs:22 스트림)" in evidence


def test_advisories_are_not_used_until_their_streams_can_be_told_apart(repo, osv, install, sync, streams, monkeypatch):
    """스트림은 그 패키지의 공지를 모두 받아야 가린다. 그 조회만 거절당한 날에 걸린 공지를 그대로 쓰면 다른 스트림의 공지로 확정한다."""
    install("h1", "AlmaLinux:8", rpm("nodejs", built("20.2.0", 200), of="nodejs"))
    sync()
    assert on_tab(repo, "h1") == {"nodejs": ("needs_review", 1)}
    answer = osv.answer

    def refuse(payload):
        if any(query["version"] == "0~0" for query in payload["queries"]):
            raise FeedError("거절", status=400)
        return answer(payload)

    monkeypatch.setattr(osv, "answer", refuse)
    install("h2", "AlmaLinux:8", rpm("nodejs-nodemon", built("3.0.1", 100), of="nodejs-nodemon"))
    assert sync().state == "partial"
    assert on_tab(repo, "h1") == {"nodejs": ("needs_review", 1)} and on_tab(repo, "h2") == {"nodejs-nodemon": ("not_assessed", 0)}


def test_a_companion_package_is_judged_by_the_stream_it_was_built_in(repo, osv, install, sync, streams):
    """함께 빌드한 패키지는 모듈의 모든 공지에 실린다. 다른 스트림의 공지에 실렸다는 것은 그 패키지에 대해 알려 주는 것이 없다."""
    for host_id, version in (("old22", built("3.0.1", 150)), ("new20", built("3.0.1", 100)), ("unlisted", built("3.0.1", 90))):
        install(host_id, "AlmaLinux:8", rpm("nodejs-nodemon", version, of="nodejs-nodemon"))
    sync()
    assert on_hosts(repo, "CVE-2024-2200") == {"old22": "confirmed", "new20": "no_observed_match", "unlisted": "needs_review"}


def test_the_number_of_a_stream_is_compared_whole(repo, osv, install, sync):
    """ruby:3.1 은 3.10.2 의 앞부분이 아니다."""
    install("h1", "AlmaLinux:8", rpm("rubygem-rexml", built("3.10.1", 100), of="rubygem-rexml"))
    osv.put("ALSA-1", fixed=[("AlmaLinux:8", "rubygem-rexml", built("3.10.1", 100))], upstream=["CVE-2024-1000"], summary="Moderate: ruby:3.3 security update")
    osv.put("ALSA-2", fixed=[("AlmaLinux:8", "rubygem-rexml", built("3.10.2", 200))], upstream=["CVE-2024-2000"], summary="Moderate: ruby:3.1 security update")
    sync()
    assert on_tab(repo, "h1") == {"rubygem-rexml": ("no_observed_match", 0)}


@pytest.mark.parametrize("summary, expected", [
    ("Important: idm:DL1 and idm:client security update", "confirmed"),
    ("Important: idm:DL1 security update", "needs_review"),
    ("Important: idm:client security update", "needs_review"),
])
def test_a_build_shared_by_two_streams_is_confirmed_only_by_an_advisory_for_both(repo, osv, install, sync, summary, expected):
    package = rpm("ipa-client", built("4.9.2", 100, epoch=""), of="ipa")
    install("h1", "AlmaLinux:8", package)
    osv.put("ALSA-1", fixed=[("AlmaLinux:8", "ipa-client", package.version)], upstream=["CVE-2024-1000"], summary="Moderate: idm:DL1 and idm:client security update")
    osv.put("ALSA-2", fixed=[("AlmaLinux:8", "ipa-client", built("4.9.8", 200, epoch=""))], upstream=["CVE-2024-2000"], summary=summary)
    sync()
    assert on_hosts(repo, "CVE-2024-2000") == {"h1": expected} and "CVE-2024-1000" not in judged(repo, "ipa-client")


def test_a_module_advisory_may_also_fix_the_default_package(repo, osv, install, sync):
    install("default", "Rocky Linux:8", rpm("python3-lxml", "4.2.3-3.el8", of="python-lxml"))
    install("module", "Rocky Linux:8", rpm("python2-lxml", "4.2.3-3.module+el8.4.0+403+9ae17a31", of="python-lxml"))
    fixes = [("Rocky Linux:8", "python-lxml", "0:4.2.3-4.module+el8.4.0+403+9ae17a31"), ("Rocky Linux:8", "python-lxml", "0:4.2.3-4.el8")]
    osv.put("RLSA-1", fixed=fixes, upstream=["CVE-2024-1000"], summary="Moderate: python27:2.7 security update")
    osv.put("RLSA-2", fixed=fixes[:1], upstream=["CVE-2024-2000"], summary="Moderate: python27:2.7 security update")
    sync()
    assert on_hosts(repo, "CVE-2024-1000") == {"default": "confirmed", "module": "confirmed"}
    assert on_hosts(repo, "CVE-2024-2000") == {"module": "confirmed"}


@pytest.mark.parametrize("system, name", [("Rocky Linux:9", "postgresql"), ("AlmaLinux:8", "postgresql-server")])
def test_module_advisories_do_not_confirm_the_default_package(repo, osv, install, sync, system, name):
    for host_id, version in (("old", "13.22-1.el9"), ("new", "13.23-1.el9")):
        install(host_id, system, rpm("postgresql-server", version, of="postgresql"))
    install("module", system, rpm("postgresql-server", "16.11-1.module+el9.7.0+300+5d0ea70e", of="postgresql"))
    osv.put("SA-1", fixed=[(system, name, "0:13.23-1.el9")], upstream=["CVE-2025-1000"], summary="Important: postgresql security update")
    osv.put("SA-2", fixed=[(system, name, "0:16.11-1.module+el9.7.0+300+5d0ea70e")], upstream=["CVE-2025-1000", "CVE-2025-1600"],
            summary="Important: postgresql:16 security update")
    osv.put("SA-3", fixed=[(system, name, "0:16.12-1.module+el9.7.0+400+5d0ea70e")], upstream=["CVE-2025-1612"], summary="Low: postgresql:16 security update")
    osv.put("SA-4", fixed=[(system, name, "0:15.15-1.module+el9.7.0+200+5d0ea70e")], upstream=["CVE-2025-1500"], summary="Low: postgresql:15 security update")
    sync()
    assert on_hosts(repo, "CVE-2025-1000") == {"old": "confirmed", "new": "no_observed_match", "module": "no_observed_match"}
    assert on_hosts(repo, "CVE-2025-1600") == {"old": "needs_review", "new": "needs_review", "module": "no_observed_match"}
    assert on_hosts(repo, "CVE-2025-1612") == {"old": "needs_review", "new": "needs_review", "module": "confirmed"}


def test_a_build_no_advisory_lists_belongs_to_the_only_stream_there_is(repo, osv, install, sync):
    """버그만 고친 빌드는 공지에 없다. 스트림이 여럿이면 어느 것인지 알 수 없다."""
    package = rpm("podman", built("4.9.4", 77, epoch="4:"), of="podman")
    install("h1", "AlmaLinux:8", package)
    osv.put("ALSA-1", fixed=[("AlmaLinux:8", "podman", built("4.9.4", 90, epoch="4:"))], upstream=["CVE-2024-1000"], summary="Important: container-tools:rhel8 security update")
    sync()
    assert judged(repo, "podman") == {"CVE-2024-1000": ([package.version], [])}
    osv.put("ALSA-2", fixed=[("AlmaLinux:8", "podman", built("4.0.2", 80, epoch="3:"))], upstream=["CVE-2024-2000"], summary="Important: container-tools:4.0 security update")
    sync()
    assert judged(repo, "podman") == {"CVE-2024-1000": ([], [package.version])}


def test_a_stream_without_a_number_is_compared_with_every_other(repo, osv, install, sync):
    """container-tools:4.0 의 지원이 끝난 뒤의 취약점은 container-tools:rhel8 의 공지에만 있다."""
    package = rpm("buildah", built("1.24.7", 80, epoch="1:"), of="buildah")
    install("h1", "AlmaLinux:8", package)
    osv.put("ALSA-1", fixed=[("AlmaLinux:8", "buildah", package.version)], upstream=["CVE-2024-1000"], summary="Important: container-tools:4.0 security update")
    osv.put("ALSA-2", fixed=[("AlmaLinux:8", "buildah", built("1.33.8", 90, epoch="2:"))], upstream=["CVE-2024-2000"], summary="Important: container-tools:rhel8 security update")
    sync()
    assert judged(repo, "buildah") == {"CVE-2024-2000": ([], [package.version])}


def test_an_advisory_that_does_not_name_its_stream_needs_a_look(repo, osv, install, sync):
    mine, other = built("3.1.7", 100, epoch=""), built("3.3.5", 200, epoch="")
    install("h1", "AlmaLinux:8", rpm("ruby", mine, of="ruby"))
    osv.put("ALSA-1", fixed=[("AlmaLinux:8", "ruby", mine)], upstream=["CVE-2024-1000"], summary="Moderate: ruby:3.1 security update")
    osv.put("ALSA-2", fixed=[("AlmaLinux:8", "ruby", other)], upstream=["CVE-2024-2000"], summary="Moderate: ruby security update")
    osv.put("ALSA-3", fixed=[("AlmaLinux:8", "ruby", mine), ("AlmaLinux:8", "ruby", other)], upstream=["CVE-2024-3000"], summary="Moderate: ruby security update")
    osv.put("ALSA-4", fixed=[("AlmaLinux:8", "ruby", other)], upstream=["CVE-2024-3000"], summary="Moderate: ruby:3.3 security update")
    sync()
    assert judged(repo, "ruby") == {"CVE-2024-2000": ([], [mine])}


def test_a_snapshot_version_is_compared_with_all_of_its_advisories(repo, osv, install, sync):
    """0-0.25.20130910svn 처럼 0 으로 시작하는 버전도 있다. 그 공지까지 모두 받아야 어느 스트림인지 안다."""
    mine, other = "0-0.25.20130910svn.module_el8.6.0+2786+d7c38b21", "3.0.2-7.module_el8.10.0+3805+55513176"
    install("h1", "AlmaLinux:8", rpm("jsr-305", mine, of="jsr-305"))
    osv.put("ALSA-1", fixed=[("AlmaLinux:8", "jsr-305", mine)], upstream=["CVE-2024-1000"], summary="Moderate: maven:3.6 security update")
    osv.put("ALSA-2", fixed=[("AlmaLinux:8", "jsr-305", other)], upstream=["CVE-2024-2000"], summary="Moderate: maven:3.8 security update")
    sync()
    assert on_tab(repo, "h1") == {"jsr-305": ("no_observed_match", 0)}


def test_a_server_that_uses_no_modules_is_not_confirmed_by_a_module_advisory(repo, osv, install, sync):
    package = rpm("nginx", "2:1.20.1-24.el9", of="nginx")
    install("h1", "Rocky Linux:9", package)
    osv.put("RLSA-1", fixed=[("Rocky Linux:9", "nginx", "2:1.24.0-5.module+el9.7.0+200+5d0ea70e")], upstream=["CVE-2026-1000"], summary="Important: nginx:1.24 security update")
    sync()
    assert judged(repo, "nginx") == {"CVE-2026-1000": ([], [package.version])}


def test_a_module_build_is_not_confirmed_by_an_advisory_for_the_default_package(repo, osv, install, sync):
    package = rpm("python2-lxml", "4.2.3-4.module+el8.4.0+403+9ae17a31", of="python-lxml")
    install("h1", "Rocky Linux:8", package)
    osv.put("RLSA-1", fixed=[("Rocky Linux:8", "python-lxml", f"0:{package.version}"), ("Rocky Linux:8", "python-lxml", "0:4.2.3-4.el8")],
            upstream=["CVE-2024-1000"], summary="Moderate: python-lxml security update")
    osv.put("RLSA-2", fixed=[("Rocky Linux:8", "python-lxml", "0:4.2.3-5.el8")], upstream=["CVE-2024-2000"], summary="Moderate: python-lxml security update")
    sync()
    assert judged(repo, "python2-lxml") == {"CVE-2024-2000": ([], [package.version])}


def test_every_rebuild_in_an_advisory_is_a_fixed_one(repo, osv, install, sync):
    """한 공지가 같은 패키지를 부 버전마다 다시 빌드해 싣기도 한다. 낮은 쪽을 설치해도 고친 것이다."""
    lower, higher = built("20.1.0", 100), built("20.1.0", 119)
    for host_id, version in (("lower", lower), ("older", built("20.0.0", 90))):
        install(host_id, "AlmaLinux:8", rpm("nodejs", version, of="nodejs"))
    osv.put("ALSA-1", fixed=node(lower, higher), upstream=["CVE-2024-1000"], summary="Important: nodejs:20 security update")
    sync()
    assert on_hosts(repo, "CVE-2024-1000") == {"lower": "no_observed_match", "older": "confirmed"}


def test_the_whole_list_of_advisories_is_asked_only_for_modules(osv, install, sync):
    install("h1", "AlmaLinux:8", rpm("openssl", "1:1.1.1-1.el8", of="openssl"), rpm("nodejs", built("20.1.0", 100), of="nodejs"))
    osv.put("ALSA-1", fixed=[("AlmaLinux:8", "openssl", "1:1.1.1-2.el8")], upstream=["CVE-2024-1000"], summary="Moderate: openssl security update")
    sync()
    assert {version for _, _, version in osv.queried} == {"1:1.1.1-1.el8", built("20.1.0", 100)}
    osv.put("ALSA-2", fixed=node(built("20.2.0", 200)), upstream=["CVE-2024-2000"], summary="Moderate: nodejs:20 security update")
    osv.put("ALSA-3", fixed=node(built("18.1.0", 50)), upstream=["CVE-2023-1800"], summary="Moderate: nodejs:18 security update")
    result = sync()
    assert sorted(name for _, name, _ in osv.queried) == ["nodejs", "nodejs", "openssl"]
    assert osv.details == ["ALSA-2", "ALSA-3"] and result.records == 2


# ---- 판정

def test_the_same_version_is_judged_for_each_distribution(repo, osv, install, sync):
    package = deb("openssl", "3.0.11-1")
    install("h1", "Debian:12", package)
    install("h2", "Debian:13", package)
    osv.put("DSA-1", ("Debian:12", "openssl", "3.0.11-1"), upstream=["CVE-2024-1000", "CVE-2024-2000"])
    osv.put("DSA-2", ("Debian:13", "openssl", "3.0.11-1"), upstream=["CVE-2024-2000"])
    sync()
    assert on_hosts(repo, "CVE-2024-1000") == {"h1": "confirmed", "h2": "no_observed_match"}
    assert on_hosts(repo, "CVE-2024-2000") == {"h1": "confirmed", "h2": "confirmed"}
    conditions = repo.vulnerability_detail("CVE-2024-2000")["matches"][0]["conditions"]
    assert "Debian:12, Debian:13" in conditions


def test_distributions_that_are_never_asked_stay_unassessed(repo, osv, install, sync):
    """로키 한 대를 조회했다고 같은 버전의 레드햇·아마존 리눅스가 안전해지는 것은 아니다."""
    version = "1:3.0.7-24.el9"
    for host_id, system in (("rocky", "Rocky Linux:9"), ("rhel", "RHEL"), ("amazon", "Amazon")):
        install(host_id, system, rpm("openssl", version, of="openssl"), rpm("bash", "5.1.8-9.el9", of="bash"))
    osv.put("RLSA-1", ("Rocky Linux:9", "openssl", version), upstream=["CVE-2024-1000"])
    sync()
    assert on_hosts(repo, "CVE-2024-1000") == {"rocky": "confirmed", "rhel": "not_assessed", "amazon": "not_assessed"}
    assert on_tab(repo, "rocky") == {"openssl": ("confirmed", 1), "bash": ("no_observed_match", 0)}
    assert on_tab(repo, "rhel") == on_tab(repo, "amazon") == {"openssl": ("not_assessed", 0), "bash": ("not_assessed", 0)}
    install("rocky", "Rocky Linux:9", rpm("openssl", "1:3.0.7-25.el9", of="openssl"))
    install("rhel", "RHEL", rpm("openssl", "1:3.0.7-25.el9", of="openssl"))
    sync()
    assert on_tab(repo, "rocky") == {"openssl": ("no_observed_match", 0)} and on_tab(repo, "rhel") == {"openssl": ("not_assessed", 0)}
    overview = repo.vulnerability_overview()
    assert overview["unassessed_host_count"] == 2
    assert overview["unassessed_systems"] == [{"os_name": "Amazon Linux 2023", "os_version": "2023", "host_count": 1},
                                              {"os_name": "Red Hat Enterprise Linux 9.4 (Plow)", "os_version": "9.4", "host_count": 1}]


def test_a_server_of_an_unknown_system_does_not_weaken_the_others(repo, osv, install, sync):
    install("known", "Debian:12", deb("openssl", "3.0.11-1"))
    install("unknown", "Unknown", deb("openssl", "3.0.11-1"))
    osv.put("DSA-1", ("Debian:12", "openssl", "3.0.11-1"), upstream=["CVE-2024-1000"])
    sync()
    assert on_hosts(repo, "CVE-2024-1000") == {"known": "confirmed", "unknown": "not_assessed"}
    [row] = repo.list_vulnerabilities()[1]
    assert (row["impact_status"], row["confirmed_host_count"], row["needs_review_host_count"]) == ("confirmed", 1, 0)


def test_libraries_are_judged_the_same_on_every_system(repo, osv, install, sync):
    install("known", "Debian:12", npm("lodash", "4.17.20"))
    install("unknown", "Unknown", npm("lodash", "4.17.20"))
    osv.put("GHSA-1", ("npm", "lodash", "4.17.20"), aliases=["CVE-2024-1000"])
    sync()
    assert on_hosts(repo, "CVE-2024-1000") == {"known": "confirmed", "unknown": "confirmed"}


def test_a_prebuilt_gem_is_asked_by_its_version_alone(repo, osv, install, sync):
    """Gemfile.lock 은 미리 빌드한 젬의 버전 뒤에 플랫폼을 붙인다. 공지에는 버전만 있어, 그대로 물으면 걸리는 것이 없다. npm 의 -rc.1 은 버전이다."""
    install("one", "Debian:12", PackageRecord("rubygems", "nokogiri", "1.16.4-x86_64-linux"), PackageRecord("rubygems", "rails", "8.0.0.beta1"), npm("react", "19.0.0-rc.1"))
    osv.put("GHSA-1", ("RubyGems", "nokogiri", "1.16.4"), aliases=["CVE-2024-34459"])
    sync()
    assert osv.queried == {("RubyGems", "nokogiri", "1.16.4"), ("RubyGems", "rails", "8.0.0.beta1"), ("npm", "react", "19.0.0-rc.1")}
    assert judged(repo, "nokogiri") == {"CVE-2024-34459": (["1.16.4-x86_64-linux"], [])}


def test_a_version_that_was_not_asked_about_waits_for_the_next_run(repo, osv, install, sync):
    """취약한 버전을 다른 취약한 버전으로 올린 직후다. 묻지 않은 것을 '일치 없음'으로 보이면 안 된다."""
    osv.put("GHSA-1", ("npm", "left-pad", "1.0.1"), ("npm", "left-pad", "1.0.2"), aliases=["CVE-2024-1000"])
    install("h1", "Debian:12", npm("left-pad", "1.0.1"))
    sync()
    assert on_tab(repo, "h1") == {"left-pad": ("confirmed", 1)}

    install("h1", "Debian:12", npm("left-pad", "1.0.2"))
    assert on_tab(repo, "h1") == {"left-pad": ("pending", 1)} and on_hosts(repo, "CVE-2024-1000") == {"h1": "pending"}
    [row] = repo.list_vulnerabilities(impact_status="affected")[1]
    assert (row["impact_status"], row["host_count"], row["pending_host_count"]) == ("pending", 0, 1)
    assert repo.vulnerability_overview()["pending_host_count"] == 1
    sync()
    assert on_tab(repo, "h1") == {"left-pad": ("confirmed", 1)}

    install("h1", "Debian:12", npm("left-pad", "2.0.0"))
    assert on_tab(repo, "h1") == {"left-pad": ("pending", 1)}
    sync()
    assert on_tab(repo, "h1") == {"left-pad": ("no_observed_match", 0)} and repo.list_vulnerabilities(impact_status="affected")[0] == 0
    assert repo.vulnerability_overview()["pending_host_count"] == 0


def test_a_refused_release_is_unassessed_and_the_rest_is_judged(repo, osv, install, sync):
    install("h1", "Debian:12", deb("curl", "8.2.1-1"))
    install("h2", "Ubuntu:23.10", deb("curl", "8.2.1-1"))
    osv.put("DSA-1", ("Debian:12", "curl", "8.2.1-1"), upstream=["CVE-2024-1000"])
    osv.unknown = {"Ubuntu:23.10"}
    sync()
    assert on_hosts(repo, "CVE-2024-1000") == {"h1": "confirmed", "h2": "not_assessed"}
    assert repo.vulnerability_overview()["unassessed_systems"] == [{"os_name": "Ubuntu 23.10", "os_version": "23.10", "host_count": 1}]


def test_a_refused_release_keeps_its_old_judgements(repo, osv, install, sync):
    """어제 판정한 배포판의 조회를 오늘 거절당했다. 확정한 취약점이 목록에서 사라지면 고친 것으로 읽힌다. 통신이 끊긴 날과 같아야 한다."""
    openssl, fixed = deb("openssl", "3.0.11-1"), deb("openssl", "3.0.19-1")
    osv.put("DSA-1", *((system, "openssl", "3.0.11-1") for system in ("Debian:12", "Debian:13")), upstream=["CVE-2024-1000"])
    osv.put("DSA-2", ("Debian:12", "zlib", "1.2.13-1"), upstream=["CVE-2024-2000"])
    install("h1", "Debian:12", openssl, deb("curl", "7.88-1"), deb("zlib", "1.2.13-1"))
    install("h2", "Debian:13", openssl)
    assert sync().records == 2
    before = repo.vulnerability_detail("CVE-2024-1000")["matches"][0]["observed_installations"][0]

    osv.unknown = {"Debian:12"}
    install("h1", "Debian:12", openssl, deb("curl", "7.88-1"), deb("zlib", "1.3-1"), deb("nginx", "1.22-1"))
    install("h2", "Debian:13", fixed)
    result = sync()
    assert (result.state, result.records) == ("partial", 2) and "Debian:12" in result.error
    assert on_hosts(repo, "CVE-2024-1000") == {"h1": "confirmed", "h2": "no_observed_match"}
    assert repo.vulnerability_detail("CVE-2024-1000")["matches"][0]["observed_installations"][0]["assessed_at"] == before["assessed_at"]
    assert on_tab(repo, "h1") == {"openssl": ("confirmed", 1), "curl": ("no_observed_match", 0), "zlib": ("pending", 1), "nginx": ("not_assessed", 0)}

    osv.unknown = set()
    assert sync().records == 1
    assert on_tab(repo, "h1") == {"openssl": ("confirmed", 1), **dict.fromkeys(("curl", "zlib", "nginx"), ("no_observed_match", 0))}


def test_a_refused_source_lookup_keeps_the_old_judgements(repo, osv, install, sync):
    """소스를 보내지 않은 옛 에이전트의 설치는 소스 이름부터 물어야 공지를 찾는다. 그 조회만 거절당한 날에도 확정한 취약점이 사라지면 안 된다."""
    release, unnamed = "Ubuntu:22.04:LTS", PackageRecord("dpkg", "libssl3", "3.0.2-0", "amd64")
    osv.sources["libssl3"] = ["openssl"]
    osv.put("UBUNTU-CVE-2024-1000", (release, "openssl", "3.0.2-0"), (release, "bash", "5.1-6"), upstream=["CVE-2024-1000"])
    install("old", release, unnamed)
    install("new", release, deb("bash", "5.1-6"))
    sync()
    osv.source_error = FeedError("거절", status=404)
    install("old", release, unnamed, PackageRecord("dpkg", "libcurl4", "7.81-1", "amd64"))
    install("new", release, deb("bash", "5.1-7"))
    result = sync()
    assert result.state == "partial" and release in result.error
    assert on_hosts(repo, "CVE-2024-1000") == {"old": "confirmed"}
    assert on_tab(repo, "old") == {"libssl3": ("confirmed", 1), "libcurl4": ("not_assessed", 0)} and on_tab(repo, "new") == {"bash": ("no_observed_match", 0)}


def test_a_refused_lookup_does_not_hold_back_the_same_package_on_other_servers(repo, osv, install, sync):
    """옛 에이전트 한 대의 조회만 거절당한 날이다. 이름이 같은 제품을 모두 지난 답에 묶어 두면 답을 받은 서버에도 새 취약점이 나오지 않고, 고친 서버는 거절이 풀릴 때까지 기다린다."""
    release, unnamed = "Ubuntu:22.04:LTS", PackageRecord("dpkg", "libssl3", "3.0.1-0", "amd64")
    asked = [(release, "openssl", version) for version in ("3.0.1-0", "3.0.2-0")]
    osv.sources["libssl3"] = ["openssl"]
    osv.put("UBUNTU-CVE-2024-1000", *asked, upstream=["CVE-2024-1000"])
    install("old", release, unnamed)
    for host_id in ("new", "fixed"):
        install(host_id, release, deb("libssl3", "3.0.2-0", of="openssl"))
    assert sync().records == 1
    osv.source_error = FeedError("거절", status=404)
    osv.put("UBUNTU-CVE-2024-2000", *asked, upstream=["CVE-2024-2000"])
    install("fixed", release, deb("libssl3", "3.0.2-1", of="openssl"))
    result = sync()
    assert (result.state, result.records) == ("partial", 2)
    assert on_hosts(repo, "CVE-2024-1000") == {"old": "confirmed", "new": "confirmed", "fixed": "no_observed_match"}
    assert on_hosts(repo, "CVE-2024-2000") == {"old": "no_observed_match", "new": "confirmed", "fixed": "no_observed_match"}
    osv.source_error = None
    assert sync().records == 2 and on_hosts(repo, "CVE-2024-2000") == {"old": "confirmed", "new": "confirmed", "fixed": "no_observed_match"}


def test_a_product_waits_while_one_of_its_advisories_cannot_be_read(repo, osv, install, sync):
    query = ("Debian:12", "openssl", "3.0.11-1")
    install("h1", "Debian:12", deb("openssl", "3.0.11-1"))
    osv.put("DSA-1", query, upstream=["CVE-2024-1000"])
    osv.broken["DSA-1"] = FeedError("없음", status=404)
    sync()
    assert on_tab(repo, "h1") == {"openssl": ("pending", 0)} and repo.vulnerability_overview()["pending_host_count"] == 1
    osv.broken.clear()
    sync()
    assert on_tab(repo, "h1") == {"openssl": ("confirmed", 1)}


def test_excluded_and_disabled_lookups_are_not_shown_as_safe(repo, clock, osv, install, sync):
    install("h1", "Debian:12", npm("@corp/app", "1.0.0"), npm("lodash", "4.17.21"))
    sync(exclude=("@corp/*",))
    assert on_tab(repo, "h1") == {"@corp/app": ("not_assessed", 0), "lodash": ("no_observed_match", 0)}
    OsvDisabled(repo, clock).sync(lambda done, total: None)
    assert on_tab(repo, "h1") == {"@corp/app": ("not_assessed", 0), "lodash": ("not_assessed", 0)}


def test_the_same_package_on_more_servers_is_not_more_work(repo, install):
    for n in range(3):
        install(f"h{n}", "Debian:12", deb("openssl", "3.0.11-1"))
    assert len(repo.vulnerability_mapping_inputs()) == 1


@pytest.mark.parametrize("system, package, asked", [
    ("Debian:12", lambda version: npm("lodash", version), lambda version: ("npm", "lodash", version)),
    ("Debian:12", lambda version: deb(f"linux-image-{version}", version, of="linux", source_version=version), lambda version: ("Debian:12", "linux", version)),
    ("AlmaLinux:8", lambda version: PackageRecord("rpm", "kernel-core", version, "x86_64", "kernel", "1"), lambda version: ("AlmaLinux:8", "kernel-core", version)),
], ids=["라이브러리", "소스 이름으로 묻는 배포판", "바이너리 이름으로 묻는 배포판"])
def test_versions_made_up_by_one_server_are_not_asked(osv, install, sync, monkeypatch, system, package, asked):
    """받는 답은 버전 수 × 공지 수로 는다. 서버 한 대를 빼앗은 사람이 버전을 지어내 보내도 메모리가 차지 않아야 한다."""
    monkeypatch.setattr(sql_vulnerability, "_MOST_VERSIONS", 3)
    install("taken", system, *map(package, "5678"), npm("left-pad", "1"))
    install("honest", system, *map(package, "123"))
    assert sync().state == "ok"
    assert osv.queried - {("AlmaLinux:8", "kernel", "1")} == {*map(asked, "123"), ("npm", "left-pad", "1")}


@pytest.mark.parametrize("system, package", [
    ("Ubuntu:22.04:LTS", lambda n: deb(f"modules-{n}", f"5.15.0-{n // 2}.1", of=("linux", "linux-aws")[n % 2], source_version=f"5.15.0-{n // 2}.1")),
    ("Ubuntu:22.04:LTS", lambda n: PackageRecord("dpkg", f"linux-image-{n}", f"5.15.0-{n // 2}.1", "amd64")),
    ("Ubuntu:22.04:LTS", lambda n: deb(f"image-{n}", f"5.15.0-{n}.1", of="linux-signed-aws", source_version="5.15.0-1.1")),
    ("Debian:12", lambda n: deb(f"image-{n}", f"6.1.{n}-1", of="linux-signed-amd64", source_version="6.1.1+1")),
    ("Debian:12", lambda n: deb(f"tool-{n}", f"1.{n}", of="chromium")),
], ids=["종류가 다른 커널", "소스를 모르는 커널", "우분투의 서명한 커널", "데비안의 서명한 커널", "버전을 모르는 소스"])
def test_versions_spread_over_packages_are_counted_together(osv, install, sync, monkeypatch, system, package):
    """OSV 에 묻는 이름과 버전으로 센다. 우분투의 커널은 소스가 수십 가지고 저마다 공지가 수천 건이라, 이름마다 세면 한도 안에서도 메모리가 찬다."""
    monkeypatch.setattr(sql_vulnerability, "_MOST_VERSIONS", 3)
    osv.sources = {f"linux-image-{n}": [("linux", "linux-aws")[n % 2]] for n in range(10)}
    install("taken", system, *map(package, (4, 5, 6, 7)), npm("left-pad", "1"))
    assert sync().state == "ok" and osv.queried == {("npm", "left-pad", "1")}
    install("honest", system, *map(package, (4, 5, 8)))
    sync()
    assert {version for place, _, version in osv.queried if place == system} == {package(n).version for n in (4, 5, 8)}


def test_the_image_and_the_modules_of_a_kernel_are_counted_once(osv, install, sync, monkeypatch):
    """커널을 한 번도 지우지 않은 우분투 서버에는 버전마다 서명한 이미지(linux-signed)와 모듈(linux)이 있다. OSV 에 묻는 것은 하나다."""
    monkeypatch.setattr(sql_vulnerability, "_MOST_VERSIONS", 3)
    release, versions = "Ubuntu:22.04:LTS", [f"5.15.0-{n}.{n}" for n in range(1, 4)]
    install("kept", release, *(deb(f"linux-{part}-{version}", version, of=of, source_version=version)
                               for version in versions for part, of in (("image", "linux-signed"), ("modules", "linux"))))
    sync()
    assert {query for query in osv.queried if query[0] == release} == {(release, "linux", version) for version in versions}


def test_the_same_name_from_another_source_is_still_asked(osv, install, sync, monkeypatch):
    monkeypatch.setattr(sql_vulnerability, "_MOST_VERSIONS", 3)
    install("taken", "Debian:12", *(npm("lodash", version) for version in "5678"), PackageRecord("pypi", "lodash", "1"),
            *(deb(f"linux-image-{version}", version, of="linux", source_version=version) for version in "5678"), npm("linux", "1"))
    assert sync().state == "ok" and osv.queried == {("PyPI", "lodash", "1"), ("npm", "linux", "1")}


def test_a_debian_package_has_one_version_for_each_architecture(repo, osv, install, sync, monkeypatch):
    """dpkg 는 이름과 CPU 구조마다 한 버전만 설치한다. 소스를 비워 보낸 하위 패키지 수십 개가 저마다 여러 버전이면 소스 하나의 버전이 그만큼 는다."""
    monkeypatch.setattr(sql_vulnerability, "_MOST_BUILDS", 2)
    osv.sources = {"firefox": ["firefox"], "firefox-locale-ko": ["firefox"]}
    install("taken", "Ubuntu:22.04:LTS", *(PackageRecord("dpkg", name, version, "amd64") for name in osv.sources for version in "123"))
    install("honest", "Ubuntu:22.04:LTS", *(PackageRecord("dpkg", "firefox", version, arch) for version, arch in (("4", "amd64"), ("5", "i386"))))
    install("builder", "AlmaLinux:8", *(rpm("kernel-core", version) for version in "123"))
    sync()
    assert {query for query in osv.queried if ":Pro:" not in query[0]} == {
        *(("Ubuntu:22.04:LTS", "firefox", version) for version in "45"), *(("AlmaLinux:8", "kernel-core", version) for version in "123")}


def test_architectures_made_up_by_one_server_are_not_judged(repo, osv, install, sync, monkeypatch):
    monkeypatch.setattr(sql_vulnerability, "_MOST_BUILDS", 3)
    for host, architectures in (("taken", "abcd"), ("honest", "abc")):
        install(host, "Debian:12", *(PackageRecord("dpkg", f"{host}-tool", "1", arch) for arch in architectures))
    sync()
    assert osv.queried == {("Debian:12", "honest-tool", "1")}


def test_what_is_made_up_is_not_gone_through_again_for_every_package(repo, rows_handled, monkeypatch):
    """서버가 수천 대면 PostgreSQL 이 지어낸 것의 목록을 메모리에 담지 못하겠다고 본다. 그때 설치마다 목록을 처음부터 훑으면 매일 도는 동기화가 끝나지 않는다."""
    monkeypatch.setattr(sql_vulnerability, "_MOST_VERSIONS", 1)
    os, seen = SYSTEMS["Debian:12"], dict.fromkeys(("first_seen", "last_seen", "last_snapshot_at"), normalize_ts(T0))
    hosts, packages = [f"h{n}" for n in range(3000)], [f"tool-{n}" for n in range(10)]
    with repo._engine.begin() as conn:
        conn.execute(insert(S.hosts), [{"host_id": host, "hostname": host, "os_family": os.family, "os_name": os.name, "os_version": os.version, **seen} for host in hosts])
        conn.execute(insert(S.installed_packages), [{"host_id": host, "source": "dpkg", "name": name, "arch": "amd64", "version": "1"} for host in hosts for name in packages]
                     + [{"host_id": host, "source": "dpkg", "name": "tool-0", "arch": "amd64", "version": "2"} for host in hosts[:300]])
    installed = len(hosts) * len(packages)
    assert installed < rows_handled(repo.vulnerability_mapping_inputs) < 50 * installed


def test_the_list_of_what_is_made_up_is_unpacked_once(repo, install, monkeypatch):
    """SQLite 가 목록을 하위 질의에 펼치면 설치마다 JSON 을 처음부터 다시 푼다. 뺄 이름이 수천 개면 동기화가 끝나지 않는다."""
    if repo._engine.dialect.name != "sqlite":
        pytest.skip("SQLite 의 명령 수로 잰다")
    monkeypatch.setattr(sql_vulnerability, "_MOST_BUILDS", 1)

    def work(count):
        install("taken", "Debian:12", *(PackageRecord("dpkg", f"tool-{n}", "1", arch) for n in range(count) for arch in ("amd64", "arm64")))
        with ticking(repo) as ticks:
            assert repo.vulnerability_mapping_inputs() == []
        return len(ticks)

    few, many = work(100), work(400)
    assert many < 6 * few, (few, many)


def test_a_source_of_many_packages_is_still_asked(osv, install, sync, monkeypatch):
    """texlive 처럼 소스 하나가 패키지 수백 개를 내는 것도 있다. 소스는 버전으로만 센다. 소스를 보내지 않는 옛 에이전트의 패키지는 저마다 따로 센다."""
    monkeypatch.setattr(sql_vulnerability, "_MOST_VERSIONS", 3)
    install("h1", "Debian:12", *(deb(f"texlive-{n}", "1", of="texlive", source_version="1") for n in range(4)))
    install("old", "Debian:12", *(PackageRecord("dpkg", f"tool-{n}", f"{n}", "amd64") for n in range(4)))
    sync()
    assert osv.queried == {("Debian:12", "texlive", "1"), *(("Debian:12", f"tool-{n}", f"{n}") for n in range(4))}


@pytest.mark.parametrize("source, source_version", [("openssl 3.0.2-1", ""), (" openssl", "3.0.2-1"), ("openssl", "3.0.2-1 ")])
def test_an_odd_source_on_one_server_does_not_weaken_the_others(repo, osv, install, sync, source, source_version):
    """소스의 이름과 버전을 이어 붙인 글자가 같아도 다른 소스다. 같은 것으로 보면 후보가 둘이 되어 다른 서버의 확정이 '확인 필요'로 내려간다."""
    install("real", "Debian:12", deb("libssl3", "3.0.2-1", of="openssl", source_version="3.0.2-1"))
    install("odd", "Debian:12", deb("libssl3", "3.0.2-1", of=source, source_version=source_version))
    osv.put("DSA-1", ("Debian:12", "openssl", "3.0.2-1"), upstream=["CVE-2026-0101"])
    sync()
    assert on_hosts(repo, "CVE-2026-0101")["real"] == "confirmed"


@pytest.mark.parametrize("letters, source_size", [(range(0x20000, 0x2A000), 94), (range(ord("a"), ord("z") + 1), 512)])
def test_the_longest_values_accepted_fit_the_answers(service, sync, letters, source_size):
    """한 서버의 긴 이름이 PostgreSQL 의 열이나 색인 한 행(2,704바이트)에 들어가지 않으면 모든 서버의 답이 저장되지 않는다. 압축되지 않게 무작위 글자로 채운다."""
    rng = random.Random(7)
    name, version, source, release = ("".join(chr(rng.choice(letters)) for _ in range(size)) for size in (255, 255, source_size, 64))
    service.ingest(replace(make_snapshot(packages=[PackageRecord("dpkg", name, version, "", source, "1")]), os=OsInfo("debian", "Debian GNU/Linux", release)))
    assert sync().state == "ok"


def test_unsupported_distributions_are_not_asked(repo, osv, install, sync):
    install("h1", "RHEL", PackageRecord("rpm", "openssl", "3.0.7-24.el9", "x86_64"))
    result = sync()
    assert (result.state, result.records, osv.bodies) == ("ok", 0, [])


def test_an_unknown_version_is_not_asked(repo, osv, install, sync):
    osv.put("GHSA-1", ("npm", "lodash", "4.17.20"), aliases=["CVE-2026-0001"])
    osv.put("DSA-1", ("Debian:12", "openssl", "3.0.11-1"), upstream=["CVE-2026-0002"])
    install("h1", "Debian:12", npm("lodash", ""), deb("openssl", ""))
    result = sync()
    assert (result.state, result.records, osv.bodies) == ("ok", 0, [])


def test_versions_follow_what_is_installed_now(repo, osv, install, sync):
    install("h1", "Debian:12", npm("left-pad", "1.0.0"))
    install("h2", "Debian:12", npm("left-pad", "1.0.1"), npm("gone", "1.0.0"))
    for version in ("1.0.0", "1.0.1", "1.0.2"):
        osv.put(f"GHSA-{version}", ("npm", "left-pad", version), aliases=["CVE-2024-1000"])
    osv.put("GHSA-gone", ("npm", "gone", "1.0.0"), aliases=["CVE-2024-3000"])
    assert sync().records == 2
    assert judged(repo, "left-pad") == {"CVE-2024-1000": (["1.0.0", "1.0.1"], [])}
    install("h2", "Debian:12", npm("left-pad", "1.0.2"))
    assert sync().records == 1
    assert judged(repo, "left-pad") == {"CVE-2024-1000": (["1.0.0", "1.0.2"], [])} and judged(repo, "gone") == {}


def test_ubuntu_source_names_are_looked_up_when_the_agent_did_not_send_them(repo, osv, install, sync):
    install("h1", "Ubuntu:22.04:LTS", PackageRecord("dpkg", "libssl3", "3.0.2-0", "amd64"), PackageRecord("dpkg", "curl", "7.81-1", "amd64"))
    osv.sources["libssl3"] = ["openssl"]
    osv.put("UBUNTU-CVE-2024-1000", ("Ubuntu:22.04:LTS", "openssl", "3.0.2-0"), upstream=["CVE-2024-1000"])
    osv.put("UBUNTU-CVE-2024-2000", ("Ubuntu:22.04:LTS", "curl", "7.81-1"), upstream=["CVE-2024-2000"])
    assert sync().records == 2
    assert osv.bodies[0] == {"ecosystem": "Ubuntu:22.04:LTS", "binary_names": ["curl", "libssl3"]}
    assert judged(repo, "libssl3") == {"CVE-2024-1000": (["3.0.2-0"], [])} and set(judged(repo, "curl")) == {"CVE-2024-2000"}


def test_losing_the_source_name_lookup_costs_only_that_release(repo, osv, install, sync):
    install("h1", "Ubuntu:22.04:LTS", PackageRecord("dpkg", "curl", "7.81-1", "amd64"))
    install("h2", "Debian:12", deb("openssl", "3.0.11-1"))
    osv.put("DSA-1", ("Debian:12", "openssl", "3.0.11-1"), upstream=["CVE-2024-1000"])
    original = osv.answer

    def withdrawn(payload):
        if "binary_names" in payload:
            raise FeedError("api.osv.dev 가 오류를 돌려줬습니다(HTTP 404).", status=404)
        return original(payload)

    osv.answer = withdrawn
    result = sync()
    assert (result.state, result.records) == ("partial", 1) and "Ubuntu:22.04:LTS" in result.error


def test_what_a_person_decided_is_left_alone(repo, osv, install, sync, clock):
    install("h1", "Debian:12", deb("openssl", "3.0.11-1"))
    osv.put("DSA-1", ("Debian:12", "openssl", "3.0.11-1"), upstream=["CVE-2024-1000", "CVE-2024-2000"])
    sync()
    admin = "alice-id"
    repo.create_user(dict(id=admin, username="alice", password_hash="-", role="admin", active=True, generation=1, created_at=clock().isoformat()))
    values = {"status": "not_affected", "evidence": "취약한 기능을 끔", "conditions": "", "affected_versions": []}
    product = ("CVE-2024-1000", "dpkg", "openssl", "amd64")
    repo.update_vulnerability_match(*product, values, admin, clock().isoformat(), repo.get_vulnerability_match(*product)["revision"])
    assert sync().records == 2, "피드가 찾은 것은 그대로 세어 사람의 판정과 견줄 수 있게 한다"
    match = repo.get_vulnerability_match("CVE-2024-1000", "dpkg", "openssl", "amd64")
    assert (match["status"], match["match_source"], match["updated_by"]) == ("not_affected", "manual", admin)
    assert judged(repo, "openssl") == {"CVE-2024-1000": ([], []), "CVE-2024-2000": (["3.0.11-1"], [])}


# ---- NVD 자료가 없는 CVE 의 설명

def test_cves_unknown_to_nvd_borrow_the_most_specific_advisory(repo, clock, osv, install, sync):
    install("h1", "Debian:12", deb("openssl", "3.0.11-1"))
    query = ("Debian:12", "openssl", "3.0.11-1")
    osv.put("DSA-1", query, upstream=["CVE-2024-1000", "CVE-2024-2000"], summary="openssl - security update")
    osv.put("DEBIAN-CVE-2024-1000", query, upstream=["CVE-2024-1000"], summary=None, details="정확한 설명")
    osv.web.nvd.put("CVE-2024-2000", modified=clock())
    NvdFeed(repo, clock, osv.web, FakeTimer(clock)).sync(lambda done, total: None)
    sync()
    borrowed, known = repo.vulnerability_detail("CVE-2024-1000"), repo.vulnerability_detail("CVE-2024-2000")
    assert borrowed["description"] == "정확한 설명" and borrowed["modified_at"] == "2026-11-01T00:00:00.000000Z"
    assert [link["url"] for link in borrowed["references"]] == [
        "https://osv.dev/vulnerability/DEBIAN-CVE-2024-1000", "https://distro.example/DEBIAN-CVE-2024-1000"]
    assert known["description"] == "NVD description" and known["cvss_score"] == "9.8"
