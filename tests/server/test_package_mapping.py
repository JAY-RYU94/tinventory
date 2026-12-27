"""실제 수집기의 출력 → 공지 조회 → 서버별 판정. 설치한 패키지를 어느 이름과 버전으로 공지와 견주는지 처음부터 끝까지 본다."""
from dataclasses import replace
from time import perf_counter

import pytest
from sqlalchemy import func, select

from swinventory.agent.collectors.debian import DPKG_LIST_CMD, DpkgSoftware
from swinventory.agent.collectors.rhel import RPM_LIST_CMD, RpmSoftware
from swinventory.agent.runtime.command import CommandResult
from swinventory.common.models import OsInfo, PackageRecord
from swinventory.server.feeds.osv import OsvFeed
from swinventory.server.feeds.windows import WindowsFeed
from swinventory.server.repo import schema as S
from swinventory.server.repo import sql_vulnerability
from swinventory.server.timeutil import normalize_ts
from tests.fakes import FakeCommandRunner
from tests.server.conftest import make_snapshot
from tests.server.feed_fakes import FakeTimer, FakeWeb

CVE, OTHER = "CVE-2999-7001", "CVE-2999-7002"
UBUNTU = OsInfo("debian", "Ubuntu 24.04", "24.04")  # 이름에 LTS 가 없다
DEBIAN = OsInfo("debian", "Debian GNU/Linux 12", "12")
WINDOWS = OsInfo("windows", "Microsoft Windows 11 Pro", "23H2")
APP = "cpe:2.3:a:example:corpdesk:*:*:*:*:*:windows:x64:*"
OS = "cpe:2.3:o:microsoft:windows_11_23h2:*:*:*:*:*:*:*:*"


@pytest.fixture
def osv(clock):
    web = FakeWeb(clock)
    web.osv.web = web
    return web.osv


@pytest.fixture
def sync(repo, clock, osv):
    return lambda: OsvFeed(repo, clock, osv.web, FakeTimer(clock)).sync(lambda done, total: None)


@pytest.fixture
def place(service, clock):
    def run(system, *packages, host="one", running="6.1.0-test", installed=None):
        clock.advance(minutes=1)
        snap = make_snapshot(host_id=host, hostname=host, at=clock(), kernel=running, installed=installed, sources=sorted({p.source for p in packages}), packages=packages)
        service.ingest(replace(snap, os=system))
    return run


def rows(repo, cve_id=CVE):
    return [row for match in repo.vulnerability_detail(cve_id)["matches"] for row in match["observed_installations"]]


def total(repo, **criteria):
    return repo.list_vulnerabilities(**criteria)[0]


def test_ubuntu_lts_source_and_upstream_map_exact_kernel_only(repo, clock, osv, sync, place):
    image = "linux-image-6.8.0-10-generic"
    raw = f"{image}\t6.8.0-10.12\tamd64\tii \tlinux\t6.8.0-10.12\t\nlinux-image-6.8.0-20-generic\t6.8.0-20.22\tamd64\tii \tlinux\t6.8.0-20.22\t\n"
    packages = DpkgSoftware(FakeCommandRunner({DPKG_LIST_CMD: CommandResult(0, raw)})).collect().value
    releases = ("6.8.0-10-generic", "6.8.0-20-generic")
    place(UBUNTU, *packages, running=releases[0], installed=releases)
    osv.put("UBUNTU-" + CVE, ("Ubuntu:24.04:LTS", "linux", "6.8.0-10.12"), upstream=[CVE], related=[OTHER])
    assert sync().records == 1
    [hit] = rows(repo)  # 다른 버전은 이름이 다른 제품이라 이 취약점에 연결되지 않는다
    assert (hit["name"], hit["impact_status"], hit["advisories"], hit["match_source"]) == (image, "confirmed", "UBUNTU-" + CVE, "osv")
    assert (hit["kernel_release"], hit["is_running_kernel"]) == (releases[0], True)
    assert (hit["source_name"], hit["source_version"], hit["os_name"]) == ("linux", "6.8.0-10.12", "Ubuntu 24.04") and hit["assessed_at"]
    assert repo.vulnerability_detail(OTHER) is None
    place(UBUNTU, *packages, running=releases[1], installed=releases)
    assert rows(repo)[0]["is_running_kernel"] is False


@pytest.mark.parametrize("distro, name", [("Rocky Linux", "kernel"), ("AlmaLinux", "kernel-core")])
def test_rpm_kernel_core_does_not_collapse_versions(repo, osv, sync, place, distro, name):
    """AlmaLinux 는 바이너리 이름으로 묻는다. 실제 공지가 그렇게 적혀 있다."""
    versions = ["5.14.0-10.el9", "5.14.0-20.el9"]
    raw = "".join(f"kernel-core\t0:{v}\tx86_64\tkernel-{v}.src.rpm\n" for v in versions)
    result = RpmSoftware(FakeCommandRunner({RPM_LIST_CMD: CommandResult(0, raw)})).collect()
    assert [p.source_name for p in result.value] == ["kernel", "kernel"]
    releases = tuple(v + ".x86_64" for v in versions)
    place(OsInfo("rhel", distro + " 9.4", "9.4"), *result.value, running=releases[1], installed=releases)
    osv.put("CVE-2999-7001", (distro + ":9", name, versions[0]))
    assert sync().records == 1
    assert {row["version"]: (row["impact_status"], row["is_running_kernel"]) for row in rows(repo)} == {
        versions[0]: ("confirmed", False), versions[1]: ("no_observed_match", True)}
    assert total(repo, product_version=versions[1], impact_status="affected") == 0 and total(repo, product_version=versions[0], impact_status="confirmed") == 1


def test_same_binary_different_source_does_not_share_advisories(repo, osv, sync, place):
    for host in ("left", "right"):
        place(DEBIAN, PackageRecord("dpkg", "libsample", "1", "amd64", host, "1"), host=host)
    osv.put(CVE, ("Debian:12", "left", "1"))
    assert sync().records == 1
    found = {row["host_id"]: (row["impact_status"], row["advisories"]) for row in rows(repo)}
    assert found == {"left": ("confirmed", CVE), "right": ("no_observed_match", "")}
    assert total(repo, host_id="right", impact_status="affected") == 0


@pytest.mark.parametrize("system, package, published, told, status", [
    (DEBIAN, PackageRecord("dpkg", "curl", "1", "amd64"), ("Debian:12", "curl"), "other", "confirmed"),
    (UBUNTU, PackageRecord("dpkg", "libssl3", "1", "amd64"), ("Ubuntu:24.04:LTS", "openssl"), "other", "confirmed"),
    (OsInfo("rhel", "Rocky Linux 9.4", "9.4"), PackageRecord("rpm", "openssl-libs", "1", "x86_64"), ("Rocky Linux:9", "kernel"), "kernel", "not_assessed"),
])
def test_another_server_does_not_tell_which_source_a_package_came_from(repo, clock, osv, sync, place, system, package, published, told, status):
    """옛 에이전트는 원본을 보내지 않는다. 다른 서버가 적은 원본으로 판정하면, 거짓을 적은 서버 한 대가 남의 확정을 지우거나 지어낸다."""
    def seen():
        [row] = repo.host_software_summary("old", normalize_ts(clock()))
        return row["impact_status"]

    osv.sources["libssl3"] = ["openssl"]
    osv.put("UBUNTU-" + CVE, (*published, "1"), upstream=[CVE])
    place(system, replace(package, source_name=told, source_version="1"), host="other")
    sync()
    place(system, package, host="old")
    assert seen() in ("pending", "not_assessed"), "아직 묻지 않은 설치에 다른 원본의 답을 쓰지 않는다"
    sync()
    assert seen() == status


def test_debian_source_and_upstream_record_ignore_related_and_withdrawn(repo, osv, sync, place):
    place(DEBIAN, PackageRecord("dpkg", "libsample", "1.5+b2", "amd64", "sample", "1.5"))
    osv.put("DEBIAN-" + CVE, ("Debian:12", "sample", "1.5"), upstream=[CVE], related=[OTHER])
    osv.put("DSA-9", ("Debian:12", "sample", "1.5"), aliases=[OTHER], withdrawn="2026-01-01T00:00:00Z")
    assert sync().records == 1 and repo.vulnerability_detail(OTHER) is None
    [row] = rows(repo)
    assert (row["version"], row["impact_status"]) == ("1.5+b2", "confirmed")


@pytest.mark.parametrize("extra, status", [((), "needs_review"), (("UBUNTU-" + CVE,), "confirmed")])
def test_a_notice_about_several_cves_is_not_enough_on_ubuntu(repo, osv, sync, place, extra, status):
    """우분투의 묶음 공지에는 이 릴리스와 관계없는 취약점도 적힌다. 취약점마다 낸 기록이 함께 걸려야 확정한다."""
    place(UBUNTU, PackageRecord("dpkg", "sample", "1", "amd64", "sample", "1"))
    osv.put("USN-99999-1", ("Ubuntu:24.04:LTS", "sample", "1"), upstream=["UBUNTU-" + CVE, "UBUNTU-" + OTHER])
    for advisory_id in extra:
        osv.put(advisory_id, ("Ubuntu:24.04:LTS", "sample", "1"), upstream=[CVE])
    assert sync().records == 2
    assert {cve_id: rows(repo, cve_id)[0]["impact_status"] for cve_id in (CVE, OTHER)} == {CVE: status, OTHER: "needs_review"}
    assert rows(repo)[0]["advisories"] == ", ".join(sorted(("USN-99999-1", *extra)))


@pytest.mark.parametrize("system, advisory_id", [(DEBIAN, "DSA-1"), (OsInfo("rhel", "Rocky Linux 9.4", "9.4"), "RLSA-1"), (OsInfo("rhel", "AlmaLinux 9.4", "9.4"), "ALSA-1")])
def test_other_distributions_confirm_from_their_only_notices(repo, osv, sync, place, system, advisory_id):
    """Rocky 와 AlmaLinux 에는 취약점마다 낸 기록이 없다. 묶음 공지를 믿지 않으면 확정할 수 있는 것이 없다."""
    rpm = system.family == "rhel"
    place(system, PackageRecord("rpm", "sample", "1-1.el9", "x86_64", "sample", "1-1.el9") if rpm else PackageRecord("dpkg", "sample", "1", "amd64", "sample", "1"))
    osv.put(advisory_id, ({"DSA-1": "Debian:12", "RLSA-1": "Rocky Linux:9", "ALSA-1": "AlmaLinux:9"}[advisory_id], "sample", "1-1.el9" if rpm else "1"), upstream=[CVE, OTHER])
    sync()
    assert [rows(repo, cve_id)[0]["impact_status"] for cve_id in (CVE, OTHER)] == ["confirmed", "confirmed"]


def test_only_kernel_release_or_unidentified_rhel_stream_is_not_a_package_match(repo, clock, osv, sync, place):
    place(DEBIAN, host="kernel-only")
    place(OsInfo("rhel", "Red Hat Enterprise Linux", "9.4"), PackageRecord("rpm", "kernel-core", "5.14.0-1.el9", "x86_64"), host="unknown-stream")
    assert sync().records == 0 and osv.bodies == []
    assert repo.host_software_summary("unknown-stream", normalize_ts(clock()))[0]["impact_status"] == "not_assessed"


@pytest.mark.parametrize("source, ecosystem", [("npm", "npm"), ("pypi", "PyPI"), ("cargo", "crates.io"), ("maven", "Maven"), ("composer", "Packagist"), ("nuget", "NuGet"), ("rubygems", "RubyGems")])
def test_library_lookup_keeps_exact_version_and_ecosystem(repo, osv, sync, place, source, ecosystem):
    place(DEBIAN, PackageRecord(source, "test", "1.2"), PackageRecord(source, "test", "1.20"))
    osv.put("GHSA-test", (ecosystem, "test", "1.2"), aliases=[CVE], related=[OTHER])
    assert sync().records == 1
    assert {row["version"]: row["impact_status"] for row in rows(repo)} == {"1.2": "confirmed", "1.20": "no_observed_match"} and repo.vulnerability_detail(OTHER) is None


def test_cross_distribution_does_not_downgrade_confirmed_host(repo, clock, osv, sync, place):
    package = PackageRecord("dpkg", "sample", "1", "amd64", "sample", "1")
    place(UBUNTU, package, host="one"), place(DEBIAN, package, host="two")
    osv.put(CVE, ("Ubuntu:24.04:LTS", "sample", "1"))
    assert sync().records == 1
    expected = {"one": "confirmed", "two": "no_observed_match"}
    assert {row["host_id"]: row["impact_status"] for row in rows(repo)} == expected
    assert {host: repo.host_software_summary(host, normalize_ts(clock()))[0]["impact_status"] for host in expected} == expected


def test_stale_kernel_sample_cannot_claim_running_kernel(repo, clock, osv, service, sync, place):
    package = PackageRecord("dpkg", "linux-image-unsigned-6.1.0-test", "1", "amd64", "linux", "1")
    place(DEBIAN, package)
    osv.put(CVE, ("Debian:12", "linux", "1"))
    sync()
    assert rows(repo)[0]["is_running_kernel"] is True
    for collected, failed in (("software.dpkg", "kernel"), ("kernel", "software.dpkg")):  # 둘 중 하나라도 지난 회차의 것이면 견줄 수 없다
        clock.advance(minutes=15)
        service.ingest(make_snapshot(host_id="one", at=clock(), packages=[package] if collected != "kernel" else [], collected=[collected],
                                     errors={failed: "no sample"}, kernel="6.1.0-test" if collected == "kernel" else None))
        assert rows(repo)[0]["is_running_kernel"] is None


@pytest.mark.parametrize("name, version, release", [
    ("linux-image-6.1.0-21-amd64", "6.1.90-1", "6.1.0-21-amd64"),
    ("linux-image-6.11-amd64", "6.11-1~exp1", "6.11-amd64"),
    ("linux-image-5.10.0-acme", "5.10.0.7-1", "5.10.0-acme"),  # 세 자리면 메타 패키지가 아니다. 직접 만든 커널은 패키지 버전이 더 길 수 있다
    ("linux-image-6.1.0-21-amd64-dbg", "6.1.90-1", None),
    ("linux-image-unsigned-5.15.0-91-generic-dbgsym", "5.15.0-91.101", None),
    ("linux-image-6.1-amd64", "6.1.90-1~deb11u1", None),  # 6.1 의 최신 커널을 따라가는 메타 패키지
])
def test_only_an_image_that_boots_is_compared_with_the_running_kernel(repo, osv, sync, place, name, version, release):
    """디버그 기호나 메타 패키지에 "다른 커널 실행 중"이라고 적으면, 고칠 커널로 이미 부팅한 서버를 아직 부팅하지 않은 것으로 읽는다."""
    place(DEBIAN, PackageRecord("dpkg", name, version, "amd64", "linux", version))
    osv.put(CVE, ("Debian:12", "linux", version))
    sync()
    [row] = rows(repo)
    assert (row.get("kernel_release"), row.get("is_running_kernel")) == ((release, False) if release else (None, None))


# ---- Windows 설치 프로그램

def cpe(criterion, vulnerable=True, **fields):
    return {"criteria": criterion, "vulnerable": vulnerable, **fields}


@pytest.fixture
def judge(repo, clock):
    def run(configurations, *, cve_id=CVE, state="Analyzed", nvd="ok"):
        at = normalize_ts(clock())
        repo.upsert_nvd_vulnerabilities([{"cve_id": cve_id, "description": "", "published_at": None, "modified_at": None, "cvss_score": None, "cvss_severity": None,
                                          "cvss_metrics": {}, "nvd_status": state, "references": [], "configurations": configurations}], at)
        repo.record_vulnerability_feed("nvd", nvd, at, at if nvd == "ok" else None)
        return WindowsFeed(repo, clock).sync(lambda done, total: None).records
    return run


def registry(name, version, arch="x64"):
    return PackageRecord("win_registry", name, version, arch, package_type="application")


def states(repo):
    return {(row["name"], row["arch"], row["version"]): row["impact_status"] for row in rows(repo)}


def test_windows_registry_exact_vendor_name_range_and_platform(repo, place, judge):
    packages = [registry("Example CorpDesk", version, arch) for arch in ("x86", "x64") for version in ("1.1", "1.2", "1.20")]
    place(WINDOWS, *packages, registry("Example CorpDesk Pro", "1.2"), registry("Other CorpDesk", "1.2"), running="10.0.22631.1")
    config = [{"operator": "AND", "nodes": [{"cpeMatch": [cpe(APP, versionStartIncluding="1.2", versionEndExcluding="1.20")]}, {"cpeMatch": [cpe(OS, False)]}]}]
    assert judge(config) == 1
    [hit] = [row for row in rows(repo) if row["impact_status"] == "confirmed"]
    assert (hit["source"], hit["name"], hit["arch"], hit["version"], hit["match_source"]) == ("win_registry", "Example CorpDesk", "x64", "1.2", "nvd_cpe")
    assert "versionEndExcluding=1.20" in hit["advisories"] and hit["os_build"] == "10.0.22631.1"
    assert set(states(repo).values()) == {"confirmed", "no_observed_match"}
    summary = {row["name"]: row for row in repo.host_software_summary("one", "2026-11-05T00:00:00.000000Z")}
    assert (summary["Other CorpDesk"]["impact_status"], summary["Other CorpDesk"]["unassessed_reason"]) == ("not_assessed", "unmatched")
    assert repo.vulnerability_overview()["confirmed_cve_count"] == 1
    assert judge(config, state="Rejected") == 0 and repo.vulnerability_overview()["confirmed_cve_count"] == 0


def test_windows_registry_does_not_confirm_ambiguous_product_or_other_or_branch(repo, place, judge):
    place(WINDOWS, registry("CorpDesk", "1.2"), running="10.0.22631.1")
    assert judge([{"nodes": [{"cpeMatch": [cpe(APP), cpe(OS, False)]}]}]) == 1 and rows(repo)[0]["impact_status"] == "needs_review"
    assert judge([{"nodes": [{"cpeMatch": [cpe(APP.replace(":windows:", ":linux:"))]}]}]) == 0
    assert judge([{"nodes": [{"negate": True, "cpeMatch": [cpe(APP)]}]}]) == 0
    assert judge([{"nodes": [{"cpeMatch": [cpe(APP, False)]}]}]) == 0, "취약한 것이 아니라 함께 있는 제품으로 적힌 것이다"


def test_windows_build_comparison_is_independent_of_application_versions(repo, place, judge):
    place(WINDOWS, registry("Example CorpDesk", "1.2"), running="10.0.22631.2")
    config = [{"operator": "AND", "nodes": [{"cpeMatch": [cpe(APP)]}, {"cpeMatch": [cpe(OS, False, versionEndExcluding="10.0.22631.5")]}]}]
    assert judge(config) == 1 and rows(repo)[0]["impact_status"] == "confirmed"
    place(WINDOWS, registry("Example CorpDesk", "1.2"), running="10.0.22631.5")
    assert rows(repo)[0]["impact_status"] == "needs_review", "빌드가 바뀌면 Windows 를 모르는 채로 한 판정을 쓴다"
    judge(config)
    assert states(repo) == {("Example CorpDesk", "x64", "1.2"): "no_observed_match"}
    assert judge([{"nodes": [{"cpeMatch": [cpe(OS, versionEndIncluding="10.0.22631.5")]}]}]) == 1
    assert [(row["source"], row["impact_status"]) for row in rows(repo)] == [("windows_os", "confirmed")]


def test_a_row_already_stored_as_windows_itself_does_not_stop_the_feeds(repo, sync, place, judge):
    """수집이 버리기 전에 저장한 행은 다시 보내도 지워지지 않는다. OSV 에 묻는 제품에 넣으면 그 답과 NVD 의 답이 같은 자리에 놓여 모든 서버의 Windows 판정이 날마다 실패한다."""
    place(WINDOWS, PackageRecord("windows_os", WINDOWS.name, "10.0.22631.2", ""), running="10.0.22631.2")
    sync()
    assert judge([{"nodes": [{"cpeMatch": [cpe(OS, versionEndIncluding="10.0.22631.5")]}]}]) == 1
    assert {row["impact_status"] for row in rows(repo)} == {"confirmed"}


@pytest.mark.parametrize("name, version, arch, criterion, bounds, status", [
    ("Google Chrome", "120.0.6099.1", "x86", "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", {"versionEndExcluding": "120.0.6099.199"}, "confirmed"),
    ("Google Chrome", "120.0.6099.199", "x86", "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", {"versionEndExcluding": "120.0.6099.199"}, None),
    ("Mozilla Firefox (x64 ko)", "120.0", "x64", "cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*", {"versionEndExcluding": "121.0"}, "confirmed"),
    ("Mozilla Firefox (x64 ko)", "115.6.0", "x64", "cpe:2.3:a:mozilla:firefox:*:*:*:*:esr:*:*:*", {"versionEndExcluding": "115.7"}, "needs_review"),
    ("Mozilla Firefox ESR (x64 ko)", "115.6.0", "x64", "cpe:2.3:a:mozilla:firefox:*:*:*:*:esr:*:*:*", {"versionEndExcluding": "115.16.1"}, "confirmed"),
    ("Mozilla Firefox ESR (x64 ko)", "115.6.0", "x64", "cpe:2.3:a:mozilla:firefox:*:*:*:*:-:*:*:*", {"versionEndExcluding": "131.0.2"}, None),
    ("Mozilla Firefox ESR (x64 ko)", "115.6.0", "x64", "cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*", {"versionEndExcluding": "131.0.2"}, None),
    ("Firefox ESR", "115.6.0", "x64", "cpe:2.3:a:mozilla:firefox:*:*:*:*:esr:*:*:*", {"versionEndExcluding": "115.16.1"}, None),
    # NVD 에는 새 제품으로 적혀 있고 설치 목록에는 옛 제품의 이름 그대로 나오는 프로그램이다
    ("Microsoft Edge", "143.0.3650.66", "x86", "cpe:2.3:a:microsoft:edge_chromium:*:*:*:*:*:*:*:*", {"versionEndExcluding": "143.0.3650.80"}, "confirmed"),
    ("Microsoft Edge", "143.0.3650.96", "x86", "cpe:2.3:a:microsoft:edge_chromium:*:*:*:*:*:*:*:*", {"versionEndExcluding": "143.0.3650.80"}, None),
    ("Microsoft Edge", "143.0.3650.96", "x86", "cpe:2.3:a:microsoft:edge:-:*:*:*:*:*:*:*", {}, None),
    *((name, "23.003.20244", "x64", f"cpe:2.3:a:adobe:{product}:*:*:*:*:continuous:*:*:*", {"versionStartIncluding": "15.007.20033", "versionEndExcluding": "23.006.20320"},
       "needs_review") for name, product in (("Adobe Acrobat (64-bit)", "acrobat_dc"), ("Adobe Acrobat DC (64-bit)", "acrobat_dc"),
                                             ("Adobe Acrobat Reader", "acrobat_reader_dc"), ("Adobe Acrobat Reader DC", "acrobat_reader_dc"))),
    ("Adobe Acrobat", "9.1", "x86", "cpe:2.3:a:adobe:acrobat:*:*:*:*:*:*:*:*", {"versionStartIncluding": "9.0", "versionEndExcluding": "9.2"}, "confirmed"),
    # NVD 는 새 제품의 취약점을 옛 이름으로 적기도 한다. 새 제품의 버전이 적혀 있어야 새 제품의 것이다
    ("Microsoft Edge", "127.0.2651.105", "x86", "cpe:2.3:a:microsoft:edge:*:*:*:*:*:*:*:*", {"versionEndExcluding": "128.0.2739.42"}, "confirmed"),
    ("Microsoft Edge", "128.0.2739.42", "x86", "cpe:2.3:a:microsoft:edge:*:*:*:*:*:*:*:*", {"versionEndExcluding": "128.0.2739.42"}, None),
    ("Microsoft Edge", "128.0.2739.42", "x86", "cpe:2.3:a:microsoft:edge:128.0.2739.42:*:*:*:*:*:*:*", {}, "confirmed"),
    ("Microsoft Edge", "128.0.2739.42", "x86", "cpe:2.3:a:microsoft:edge:*:*:*:*:*:*:*:*", {}, None),
    *((name, "22.003.20310", "x64", "cpe:2.3:a:adobe:acrobat:*:*:*:*:*:*:*:*", {"versionEndExcluding": "26.001.21662"}, "confirmed")
      for name in ("Adobe Acrobat (64-bit)", "Adobe Acrobat DC (64-bit)")),
    ("Adobe Acrobat (64-bit)", "25.001.20432", "x64", "cpe:2.3:a:adobe:acrobat:*:*:*:*:*:*:*:*", {"versionStartIncluding": "9.0"}, None),
    ("Adobe Acrobat Reader", "25.001.20432", "x86", "cpe:2.3:a:adobe:acrobat_reader:*:*:*:*:*:*:*:*", {"versionEndExcluding": "26.001.21662"}, "confirmed"),
    ("7-Zip 24.06 (x64 edition)", "24.06.00.0", "x64", "cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*", {"versionEndExcluding": "24.07"}, "needs_review"),
    ("Notepad++ (64-bit x64)", "8.5.6", "x64", r"cpe:2.3:a:notepad-plus-plus:notepad\+\+:*:*:*:*:*:*:*:*", {"versionEndExcluding": "8.5.7"}, "needs_review"),
    ("Git", "2.43.0", "x64", "cpe:2.3:a:jenkins:git:*:*:*:*:*:jenkins:*:*", {"versionEndExcluding": "99"}, "needs_review"),
    ("Git", "2.43.0", "x64", "cpe:2.3:a:git-scm:git:*:*:*:*:*:linux:*:*", {}, None),
    *(("Example CorpDesk" + kind, "1.2", "x64", "cpe:2.3:a:example:corpdesk:*:*:*:*:*:*:*:*", {"versionEndExcluding": "1.3"}, status) for kind, status in (
        (" (x64)", "confirmed"), (" (64-bit x64)", "confirmed"), (" (64비트)", "confirmed"), (" 1.2 (x64 edition)", "confirmed"), (" (AArch64 en-US)", "confirmed"),
        # 괄호 안의 다른 말은 이름의 일부다. 떼면 같은 제조사의 다른 제품으로 확정한다
        (" (Viewer)", None), (" (Beta)", None), (" (Remote Agent)", None), (" (Pro)", None), (" (x64 Viewer)", None), (" (edition)", None))),
    ("Example CorpDesk", "1.2", "x64", "cpe:2.3:a:example:corpdesk:1.2:*:*:*:*:*:*:*", {}, "confirmed"),
    ("Example CorpDesk", "1.2.0", "x64", "cpe:2.3:a:example:corpdesk:1.2:*:*:*:*:*:*:*", {}, "confirmed"),
    ("Example CorpDesk", "1.20", "x64", "cpe:2.3:a:example:corpdesk:1.2:*:*:*:*:*:*:*", {}, None),
    # 레지스트리의 버전에는 빌드 번호가 더 붙기도 한다. 적힌 버전 그 자체인지 그 뒤에 나온 것인지 알 수 없다
    ("Example CorpDesk", "6.0.11.2400", "x64", "cpe:2.3:a:example:corpdesk:*:*:*:*:*:*:*:*", {"versionEndIncluding": "6.0.11"}, "needs_review"),
    ("Example CorpDesk", "6.0.11.2400", "x64", "cpe:2.3:a:example:corpdesk:6.0.11:*:*:*:*:*:*:*", {}, "needs_review"),
    ("Example CorpDesk", "6.0.11.2400", "x64", "cpe:2.3:a:example:corpdesk:*:*:*:*:*:*:*:*", {"versionStartExcluding": "6.0.11"}, "needs_review"),
    ("Example CorpDesk", "6.0.11.2400", "x64", "cpe:2.3:a:example:corpdesk:*:*:*:*:*:*:*:*", {"versionStartIncluding": "6.0.11"}, "confirmed"),
    ("Example CorpDesk", "6.0.11.2400", "x64", "cpe:2.3:a:example:corpdesk:*:*:*:*:*:*:*:*", {"versionEndExcluding": "6.0.11"}, None),
    ("Example CorpDesk", "6.0.12", "x64", "cpe:2.3:a:example:corpdesk:*:*:*:*:*:*:*:*", {"versionEndIncluding": "6.0.11"}, None),
    ("Example CorpDesk", "6.5", "x64", "cpe:2.3:a:example:corpdesk:*:*:*:*:*:*:*:*", {"versionEndIncluding": "6"}, None),
    ("Example CorpDesk", "1.2", "x64", "cpe:2.3:a:example:corpdesk:-:*:*:*:*:*:*:*", {}, "needs_review"),
    ("Example CorpDesk", "1.2", "x64", "cpe:2.3:a:example:corpdesk:1.2:rc1:*:*:*:*:*:*", {}, "needs_review"),
    ("Example CorpDesk", "1.2-beta", "x64", "cpe:2.3:a:example:corpdesk:*:*:*:*:*:*:*:*", {"versionEndExcluding": "1.3"}, "needs_review"),
    ("Example CorpDesk", "1.2", "x64", "cpe:2.3:a:example:corp_desk:*:*:*:*:*:*:*:*", {}, None),
    ("Example CorpDesk", "1.2", "x64", "cpe:2.3:a:example:corpdesk:*:*:*:*:*:*:x86:*", {}, None),
    ("Example CorpDesk", "1.2", "", "cpe:2.3:a:example:corpdesk:*:*:*:*:*:*:x86:*", {}, "needs_review"),  # 설치한 것의 구조를 모른다
    ("Example CorpDesk", "1.2", "x64", "cpe:2.3:a:example:corpdesk:*:*:*:*:*:wordpress:*:*", {}, "needs_review"),
    ("Example CorpDesk", "1.2", "x64", "cpe:2.3:a:example:corpdesk:1.*:*:*:*:*:*:*:*", {}, "needs_review"),
    ("Example Viewer", "1.2", "x64", "cpe:2.3:a:example:example_viewer:*:*:*:*:*:*:*:*", {}, "confirmed"),  # 제품 이름에 제조사까지 적은 것
    ("Example CorpDesk", "1.2", "x64", "cpe:2.3:a:*:corpdesk:*:*:*:*:*:*:*:*", {}, None),
])
def test_programs_are_matched_by_name_version_and_architecture(repo, place, judge, name, version, arch, criterion, bounds, status):
    place(WINDOWS, registry(name, version, arch), running="10.0.22631.1")
    judge([{"nodes": [{"operator": "OR", "cpeMatch": [cpe(criterion, **bounds)]}]}])
    assert (rows(repo)[0]["impact_status"] if repo.vulnerability_detail(CVE)["matches"] else None) == status


def test_a_program_name_cannot_stall_the_server(repo, place, judge):
    """이름은 서버마다 마음대로 적어 보낼 수 있다. 정규식이 되풀이해 되돌아가면 그동안 서버 전체가 멈춘다."""
    place(WINDOWS, registry("Tool (" + "a" * 64 + "!", "1.2"), registry("Tool (" + "x64 " * 120 + "!", "1.2"), running="10.0.22631.1")
    begun = perf_counter()
    judge([])
    assert perf_counter() - begun < 2


def test_programs_made_up_by_one_server_are_not_judged(repo, place, judge, monkeypatch):
    """판정은 프로그램 수 × 취약점 수로 는다. 같은 프로그램의 이름을 조금씩 다르게 적을 수 있어 이름이 아니라 서버가 보낸 것 전체를 센다."""
    monkeypatch.setattr(sql_vulnerability, "_MOST_PROGRAMS", 3)
    for host, version, languages in (("taken", "1.1", ("de", "en", "ja", "ko")), ("honest", "1.2", ("en", "ja", "ko"))):
        programs = [registry(f"Example CorpDesk (x64 {language})", version) for language in languages]
        place(WINDOWS, *programs, PackageRecord("npm", "left-pad", "1"), PackageRecord("npm", "lodash", "1"), host=host, running="10.0.22631.1")
    judge([{"nodes": [{"cpeMatch": [cpe(APP, versionEndExcluding="2")]}]}])
    assert {(row["host_id"], row["impact_status"]) for row in rows(repo)} == {("honest", "confirmed"), ("taken", "pending")}


def test_programs_with_the_same_answer_share_it(repo, clock, place, judge):
    """크롬에는 취약점이 수천 건 있다. 답을 버전마다 따로 저장하면 버전을 지어내 보낸 서버 한 대가 판정을 수백만 줄로 불린다."""
    bounds = {"versionEndExcluding": "2"}, {"versionStartIncluding": "3", "versionEndExcluding": "4"}
    place(WINDOWS, *(registry("Example CorpDesk", version) for version in ("1.0", "1.1", "1.2", "3.0", "3.1", "5.0")), registry("Other", "1.0"), running="10.0.22631.1")
    judge([{"nodes": [{"cpeMatch": [cpe(APP, **bound) for bound in bounds]}]}])
    with repo._engine.connect() as conn:
        assert conn.scalar(select(func.count()).select_from(S.vulnerability_findings)) == 2, "근거가 다르면 다른 답이다"
    assert {(row["version"], row["impact_status"], row["advisories"].count("versionStartIncluding=3")) for row in rows(repo)} == {
        *((version, "confirmed", 0) for version in ("1.0", "1.1", "1.2")), *((version, "confirmed", 1) for version in ("3.0", "3.1")), ("5.0", "no_observed_match", 0)}
    summary = {row["name"]: row["impact_status"] for row in repo.host_software_summary("one", normalize_ts(clock())) if row["version"] in ("1.0", "5.0")}
    assert summary["Other"] == "not_assessed", "걸린 것이 없는 까닭이 다르면 다른 답이다"


@pytest.mark.parametrize("environment, status", [
    ("cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*", "confirmed"), ("cpe:2.3:o:microsoft:windows:*:*:*:*:*:*:*:*", "confirmed"),
    ("cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*", None), ("cpe:2.3:o:apple:macos:-:*:*:*:*:*:*:*", None),
    ("cpe:2.3:o:microsoft:windows_11_23h2:-:*:*:*:*:*:*:*", "confirmed"), ("cpe:2.3:o:microsoft:windows_server_2022:-:*:*:*:*:*:*:*", "no_observed_match"),
    ("cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:x86:*", "needs_review"),  # 어느 CPU 의 Windows 인지는 수집하지 않는다
    ("cpe:2.3:o:microsoft:windows_11_23h2:-:*:*:*:*:*:arm64:*", "needs_review"),
    ("cpe:2.3:h:example:board:-:*:*:*:*:*:*:*", "needs_review"),
])
def test_the_environment_of_a_program_is_checked(repo, place, judge, environment, status):
    """실제 NVD 의 앱 조건은 대부분 '앱 그리고 microsoft:windows:-' 모양이다."""
    place(WINDOWS, registry("Example CorpDesk", "1.2"), running="10.0.22631.1")
    judge([{"operator": "AND", "nodes": [{"operator": "OR", "cpeMatch": [cpe(APP, versionEndExcluding="1.3")]}, {"operator": "OR", "cpeMatch": [cpe(environment, False)]}]}])
    assert (rows(repo)[0]["impact_status"] if repo.vulnerability_detail(CVE)["matches"] else None) == status


def test_a_program_that_runs_on_two_systems_is_judged_on_each(repo, place, judge):
    for host, system, build in (("desk", WINDOWS, "10.0.22631.1"), ("server", OsInfo("windows", "Windows Server 2022 Standard", "21H2"), "10.0.20348.1")):
        place(system, registry("Example CorpDesk", "1.2"), host=host, running=build)
    assert judge([{"operator": "AND", "nodes": [{"cpeMatch": [cpe(APP)]}, {"cpeMatch": [cpe(OS, False)]}]}]) == 1
    assert {row["host_id"]: row["impact_status"] for row in rows(repo)} == {"desk": "confirmed", "server": "no_observed_match"}


@pytest.mark.parametrize("name, release", [("Windows 11 Pro", " 23H2:x\t"), ("Windows 11 Pro:23H2", "x")])
def test_servers_that_describe_windows_alike_do_not_stop_the_judgement(repo, place, judge, name, release):
    """이름과 릴리스는 서버가 적어 보낸 그대로다. 두 서버의 답이 한자리에 놓여 저장되지 않으면 모든 Windows 의 판정이 멈춘다."""
    for host, system in (("one", OsInfo("windows", "Windows 11 Pro", "23H2:x")), ("two", OsInfo("windows", name, release))):
        place(system, registry("Example CorpDesk", "1.2"), host=host, running="10.0.22631.1")
    assert judge([{"operator": "AND", "nodes": [{"cpeMatch": [cpe(APP)]}, {"cpeMatch": [cpe("cpe:2.3:o:microsoft:windows_11:-:*:*:*:*:*:*:*", False)]}]}]) == 1
    assert {row["host_id"]: row["impact_status"] for row in rows(repo)} == {"one": "confirmed", "two": "confirmed"}


@pytest.mark.parametrize("arch, system", [("x86", "windows_10_22h2"), ("x64", "windows_11_23h2")])
def test_a_program_without_an_architecture_is_judged_apart(repo, place, judge, arch, system):
    """구조를 적지 않은 프로그램은 x64 의 취약점도 확정할 수 없다. 한 Windows 에서 답이 다른 것이 둘 중 하나뿐일 때 그 답을 함께 쓰면, 한 서버가 다른 서버의 판정을 바꾼다."""
    on = {"operator": "AND", "nodes": [{"cpeMatch": [cpe(APP.replace(":x64:", f":{arch}:"))]}, {"cpeMatch": [cpe(OS.replace("windows_11_23h2", system), False)]}]}
    shown = lambda: {host: repo.host_software_summary(host, "2026-11-05T00:00:00.000000Z")[0]["impact_status"] for host in ("honest", "odd")}  # noqa: E731
    place(WINDOWS, registry("Example CorpDesk", "1.2"), host="honest", running="10.0.22631.1")
    judge([on], cve_id=OTHER)
    judge([{"nodes": [{"cpeMatch": [cpe(APP)]}]}])
    place(WINDOWS, registry("Example CorpDesk", "1.2", ""), host="odd", running="10.0.22631.1")
    assert shown() == {"honest": "confirmed", "odd": "pending"}, "아직 묻지 않은 것에 x64 의 답을 빌려 주지 않는다"
    judge([{"nodes": [{"cpeMatch": [cpe(APP)]}]}])
    assert shown() == {"honest": "confirmed", "odd": "needs_review"}


def test_a_program_unknown_to_nvd_is_not_safe(repo, place, judge):
    """NVD 에 없는 이름은 걸린 것이 없는 것이 아니라 찾지 못한 것이다. NVD 를 끝까지 받기 전에는 없는지도 알 수 없다."""
    place(WINDOWS, registry("Example CorpDesk", "9"), registry("CorpDesk", "9"), registry("사내 업무 도구", "1"), registry("Microsoft Edge", "128.0.2739.42", "x86"),
          running="10.0.22631.1")
    config = [{"nodes": [{"cpeMatch": [cpe(APP, versionEndExcluding="2"), cpe("cpe:2.3:a:microsoft:edge:*:*:*:*:*:*:*:*", versionEndExcluding="128.0.2739.42")]}]}]
    shown = lambda: {row["name"]: (row["impact_status"], row["unassessed_reason"]) for row in repo.host_software_summary("one", "2026-11-05T00:00:00.000000Z")}  # noqa: E731
    judge(config, nvd="partial")
    assert set(shown().values()) == {("pending", None)}
    judge(config)
    assert shown() == {**dict.fromkeys(("Example CorpDesk", "Microsoft Edge"), ("no_observed_match", None)),
                       **dict.fromkeys(("CorpDesk", "사내 업무 도구"), ("not_assessed", "unmatched"))}


def test_a_program_without_a_version_is_not_judged(repo, place, judge):
    """버전을 적지 않은 프로그램에 모든 CVE 를 거는 것도, 걸린 것이 없다고 하는 것도 틀리다."""
    place(WINDOWS, registry("Example CorpDesk", "", "x86"), registry("Example CorpDesk", "1.2"), running="10.0.22631.1")
    judge([{"nodes": [{"cpeMatch": [cpe(APP, versionEndExcluding="2"), cpe(APP.replace(":x64:", ":*:"), versionEndExcluding="2")]}]}])
    assert states(repo) == {("Example CorpDesk", "x64", "1.2"): "confirmed", ("Example CorpDesk", "x86", ""): "not_assessed"}
    summary = {row["version"]: (row["impact_status"], row["unassessed_reason"], row["impact_cve_count"]) for row in repo.host_software_summary("one", "2026-11-05T00:00:00.000000Z")}
    assert summary == {"1.2": ("confirmed", None, 1), "": ("not_assessed", "no_version", 0)}
