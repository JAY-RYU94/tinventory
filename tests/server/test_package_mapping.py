"""실제 수집기 출력 형태로 설치 → 가상 OSV → 호스트별 CVE 판정을 검증한다."""
from dataclasses import replace

import pytest

from swinventory.agent.collectors.debian import DPKG_LIST_CMD, DpkgSoftware
from swinventory.agent.collectors.rhel import RPM_LIST_CMD, RpmSoftware
from swinventory.agent.runtime.command import CommandResult
from swinventory.common.models import OsInfo, PackageRecord
from swinventory.server.accounts import Accounts
from swinventory.server.osv import OSV_QUERYBATCH_URL, OSV_UBUNTU_SOURCE_URL, OSV_VULN_URL
from swinventory.server.services.ingest import IngestService
from swinventory.server.timeutil import normalize_ts
from swinventory.server.vulnerabilities import VulnerabilityFeedService
from tests.fakes import FakeCommandRunner
from tests.server.conftest import make_snapshot
from tests.server.test_vulnerabilities import KEY

CVE = "CVE-2999-7001"
OTHER = "CVE-2999-7002"
UBUNTU = OsInfo("debian", "Ubuntu 24.04", "24.04")
DEBIAN = OsInfo("debian", "Debian GNU/Linux 12", "12")


class PackageFeed:
    def __init__(self):
        self.answers = {}
        self.details = {}
        self.sources = {}
        self.queries = []

    def post_json(self, url, payload, **kwargs):
        if url == OSV_UBUNTU_SOURCE_URL:
            return {"results": [{"source_names": self.sources.get(n, [])} for n in payload["binary_names"]]}
        assert url == OSV_QUERYBATCH_URL
        results = []
        for entry in payload["queries"]:
            package = entry["package"]
            query = (package["ecosystem"], package["name"], entry["version"])
            self.queries.append(query)
            results.append({"vulns": [{"id": name} for name in self.answers.get(query, [])]})
        return {"results": results}

    def get_json(self, url, **kwargs):
        assert url.startswith(OSV_VULN_URL)
        name = url.removeprefix(OSV_VULN_URL)
        return {"id": name, **self.details[name]}


@pytest.fixture
def feed(repo, clock):
    accounts = Accounts(repo, clock, lambda: None, {"SWINV_JWT_SECRET": KEY})
    with repo.auth_lock():
        accounts.ensure_admin_token_actor(normalize_ts(clock()))
    return VulnerabilityFeedService(repo, clock, PackageFeed())


def install(feed, os_info, *packages, host="one", running="6.1.0-test", installed=None):
    snap = make_snapshot(host_id=host, hostname=host, at=feed.clock(), kernel=running, installed=installed,
                         sources=sorted({p.source for p in packages}), packages=packages)
    IngestService(feed.repo, feed.clock).ingest(replace(snap, os=os_info))


def observed(feed):
    return feed.repo.vulnerability_detail(CVE)["matches"][0]["observed_installations"]


def test_ubuntu_lts_source_and_upstream_map_exact_kernel_only(feed):
    image = "linux-image-6.8.0-10-generic"
    raw = (f"{image}\t6.8.0-10.12\tamd64\tii \tlinux\t6.8.0-10.12\n"
           "linux-image-6.8.0-20-generic\t6.8.0-20.22\tamd64\tii \tlinux\t6.8.0-20.22\n")
    packages = DpkgSoftware(FakeCommandRunner({DPKG_LIST_CMD: CommandResult(0, raw)})).collect().value
    releases = ("6.8.0-10-generic", "6.8.0-20-generic")
    install(feed, UBUNTU, *packages, running=releases[0], installed=releases)
    query = ("Ubuntu:24.04:LTS", "linux", "6.8.0-10.12")
    notice = "UBUNTU-" + CVE
    feed.fetcher.answers[query] = [notice]
    feed.fetcher.details[notice] = {"upstream": [CVE], "related": [OTHER]}
    result = feed.sync_automated_matches()
    assert query in feed.fetcher.queries
    assert result["records"] == 1
    row, = observed(feed)
    assert (row["name"], row["impact_status"], row["advisories"]) == (image, "confirmed", notice)
    assert row["is_running_kernel"] is True
    assert feed.repo.vulnerability_detail(OTHER) is None
    # 재부팅 뒤에는 동일한 취약 패키지가 남아 있어도 실행 커널로 표시하지 않는다.
    feed.clock.advance(minutes=1)
    install(feed, UBUNTU, *packages, running=releases[1], installed=releases)
    assert observed(feed)[0]["is_running_kernel"] is False


@pytest.mark.parametrize("distro", ["Rocky Linux", "AlmaLinux"])
def test_rpm_kernel_core_uses_source_without_collapsing_versions(feed, distro):
    versions = ["5.14.0-10.el9", "5.14.0-20.el9"]
    raw = "".join(f"kernel-core\t0:{v}\tx86_64\tkernel-{v}.src.rpm\n" for v in versions)
    result = RpmSoftware(FakeCommandRunner({RPM_LIST_CMD: CommandResult(0, raw)})).collect()
    assert result.ok
    assert [p.source_name for p in result.value] == ["kernel", "kernel"]
    releases = tuple(v + ".x86_64" for v in versions)
    install(feed, OsInfo("rhel", distro + " 9.4", "9.4"), *result.value, running=releases[1], installed=releases)
    feed.fetcher.answers[(distro + ":9", "kernel", versions[0])] = [CVE]
    assert feed.sync_automated_matches()["records"] == 1
    assert {r["version"]: (r["impact_status"], r["is_running_kernel"]) for r in observed(feed)} == {
        versions[0]: ("confirmed", False), versions[1]: ("no_observed_match", True)}
    assert feed.repo.list_vulnerabilities(product_version=versions[1], impact_status="affected")[0] == 0
    assert feed.repo.list_vulnerabilities(product_version=versions[0], impact_status="confirmed")[0] == 1


def test_same_binary_different_source_does_not_share_advisories(feed):
    for host in ("left", "right"):
        install(feed, DEBIAN, PackageRecord("dpkg", "libsample", "1", "amd64", host, "1"), host=host)
    feed.fetcher.answers[("Debian:12", "left", "1")] = [CVE]
    assert feed.sync_automated_matches()["records"] == 1
    rows = {r["host_id"]: r for r in observed(feed)}
    assert rows["left"]["advisories"] == CVE
    assert rows["left"]["impact_status"] == "confirmed"
    assert not rows["right"]["advisories"]
    assert rows["right"]["impact_status"] == "no_observed_match"
    assert feed.repo.list_vulnerabilities(host_id="right", impact_status="affected")[0] == 0


def test_debian_source_and_upstream_record_ignore_related_and_withdrawn(feed):
    install(feed, DEBIAN, PackageRecord("dpkg", "libsample", "1.5+b2", "amd64", "sample", "1.5"))
    notice = "DEBIAN-" + CVE
    feed.fetcher.answers[("Debian:12", "sample", "1.5")] = [notice, "withdrawn-record"]
    feed.fetcher.details[notice] = {"upstream": [CVE], "related": [OTHER]}
    feed.fetcher.details["withdrawn-record"] = {"aliases": [OTHER], "withdrawn": "2026-01-01T00:00:00Z"}
    assert feed.sync_automated_matches()["records"] == 1
    assert feed.repo.vulnerability_detail(OTHER) is None
    row, = observed(feed)
    assert (row["version"], row["impact_status"]) == ("1.5+b2", "confirmed")


def test_multi_cve_notice_alone_is_review_only(feed):
    install(feed, UBUNTU, PackageRecord("dpkg", "sample", "1", "amd64", "sample", "1"))
    notice = "USN-99999-1"
    feed.fetcher.answers[("Ubuntu:24.04:LTS", "sample", "1")] = [notice]
    feed.fetcher.details[notice] = {"upstream": ["UBUNTU-" + CVE, "UBUNTU-" + OTHER]}
    assert feed.sync_automated_matches()["records"] == 2
    assert feed.repo.vulnerability_overview()["confirmed_cve_count"] == 0
    assert feed.repo.vulnerability_overview()["needs_review_cve_count"] == 2


def test_only_kernel_release_or_unidentified_rhel_stream_is_not_a_package_match(feed):
    install(feed, DEBIAN, host="kernel-only")
    install(feed, OsInfo("rhel", "Red Hat Enterprise Linux", "9.4"),
            PackageRecord("rpm", "kernel-core", "5.14.0-1.el9", "x86_64"), host="unknown-stream")
    assert feed.sync_automated_matches()["records"] == 0
    assert feed.fetcher.queries == []
    assert feed.repo.host_software_summary("unknown-stream", normalize_ts(feed.clock()))[0]["impact_status"] == "not_assessed"


@pytest.mark.parametrize(("source", "ecosystem"), [
    ("npm", "npm"), ("pypi", "PyPI"), ("cargo", "crates.io"), ("maven", "Maven"),
    ("composer", "Packagist"), ("nuget", "NuGet"), ("rubygems", "RubyGems"),
])
def test_library_lookup_keeps_exact_version_and_ecosystem(feed, source, ecosystem):
    install(feed, DEBIAN, PackageRecord(source, "test", "1.2"), PackageRecord(source, "test", "1.20"))
    feed.fetcher.answers[(ecosystem, "test", "1.2")] = ["GHSA-test"]
    feed.fetcher.details["GHSA-test"] = {"aliases": [CVE], "related": [OTHER]}
    assert feed.sync_automated_matches()["records"] == 1
    assert {r["version"]: r["impact_status"] for r in observed(feed)} == {"1.2": "confirmed", "1.20": "no_observed_match"}
    assert feed.repo.vulnerability_detail(OTHER) is None


def test_cross_distribution_does_not_downgrade_confirmed_host(feed):
    package = PackageRecord("dpkg", "sample", "1", "amd64", "sample", "1")
    install(feed, UBUNTU, package, host="one")
    install(feed, DEBIAN, package, host="two")
    feed.fetcher.answers[("Ubuntu:24.04:LTS", "sample", "1")] = [CVE]
    assert feed.sync_automated_matches()["records"] == 1
    assert {r["host_id"]: r["impact_status"] for r in observed(feed)} == {
        "one": "confirmed", "two": "no_observed_match"}
    for host, expected in [("one", "confirmed"), ("two", "no_observed_match")]:
        assert feed.repo.host_software_summary(host, normalize_ts(feed.clock()))[0]["impact_status"] == expected


def test_stale_kernel_sample_cannot_claim_running_kernel(feed):
    package = PackageRecord("dpkg", "linux-image-unsigned-6.1.0-test", "1", "amd64", "linux", "1")
    install(feed, DEBIAN, package)
    feed.fetcher.answers[("Debian:12", "linux", "1")] = [CVE]
    assert feed.sync_automated_matches()["records"] == 1
    assert observed(feed)[0]["is_running_kernel"] is True
    feed.clock.advance(minutes=15)
    snap = make_snapshot(host_id="one", at=feed.clock(), packages=[package],
                         collected=["software.dpkg"], errors={"kernel": "no sample"}, kernel=None)
    IngestService(feed.repo, feed.clock).ingest(snap)
    assert observed(feed)[0]["is_running_kernel"] is None


WINDOWS = OsInfo("windows", "Microsoft Windows 11 Pro", "23H2")
APP = "cpe:2.3:a:example:corpdesk:*:*:*:*:*:windows:x64:*"
OS = "cpe:2.3:o:microsoft:windows_11_23h2:*:*:*:*:*:*:*:*"


def cpe(criterion, vulnerable=True, **fields):
    return {"criteria": criterion, "vulnerable": vulnerable, **fields}


def windows_feed(feed, configs, *, state="Analyzed"):
    from tests.server.test_vulnerabilities import _nvd

    cve = _nvd(CVE)
    cve["cve"].update(configurations=configs, vulnStatus=state)
    feed.repo.upsert_nvd_vulnerabilities([feed._nvd_row(cve)], normalize_ts(feed.clock()))
    result = feed.sync_windows_matches()
    assert result["state"] == "ok", result
    return result["records"]


def test_windows_registry_exact_vendor_name_range_and_platform(feed):
    packages = [PackageRecord("win_registry", "Example CorpDesk", version, arch)
                for arch in ("x86", "x64") for version in ("1.1", "1.2", "1.20")]
    packages.extend([PackageRecord("win_registry", "Example CorpDesk Pro", "1.2", "x64"),
                     PackageRecord("win_registry", "Other CorpDesk", "1.2", "x64")])
    install(feed, WINDOWS, *packages, running="10.0.22631.1")
    config = [{"operator": "AND", "nodes": [
        {"cpeMatch": [cpe(APP, versionStartIncluding="1.2", versionEndExcluding="1.20")]},
        {"cpeMatch": [cpe(OS, False)]}]}]
    assert windows_feed(feed, config) == 1
    hit, = [r for r in observed(feed) if r["impact_status"] == "confirmed"]
    assert (hit["source"], hit["name"], hit["arch"], hit["version"]) == ("win_registry", "Example CorpDesk", "x64", "1.2")
    assert "versionEndExcluding=1.20" in hit["advisories"]
    assert feed.repo.vulnerability_overview()["confirmed_cve_count"] == 1
    assert windows_feed(feed, config, state="Rejected") == 0
    assert feed.repo.vulnerability_overview()["confirmed_cve_count"] == 0


def test_windows_registry_does_not_confirm_ambiguous_product_or_other_or_branch(feed):
    install(feed, WINDOWS, PackageRecord("win_registry", "CorpDesk", "1.2", "x64"), running="10.0.22631.1")
    assert windows_feed(feed, [{"nodes": [{"cpeMatch": [cpe(APP), cpe(OS, False)]}]}]) == 1
    assert observed(feed)[0]["impact_status"] == "needs_review"
    assert windows_feed(feed, [{"nodes": [{"cpeMatch": [cpe(APP.replace(":windows:", ":linux:"))]}]}]) == 0
    assert windows_feed(feed, [{"nodes": [{"negate": True, "cpeMatch": [cpe(APP)]}]}]) == 0


def test_windows_build_comparison_is_independent_of_application_versions(feed):
    install(feed, WINDOWS, PackageRecord("win_registry", "Example CorpDesk", "1.2", "x64"), running="10.0.22631.2")
    config = [{"operator": "AND", "nodes": [
        {"cpeMatch": [cpe(APP)]},
        {"cpeMatch": [cpe(OS, False, versionEndExcluding="10.0.22631.5")]}]}]
    assert windows_feed(feed, config) == 1
    assert observed(feed)[0]["impact_status"] == "confirmed"
    feed.clock.advance(hours=1)
    install(feed, WINDOWS, PackageRecord("win_registry", "Example CorpDesk", "1.2", "x64"), running="10.0.22631.5")
    assert observed(feed)[0]["impact_status"] == "not_assessed"
    assert windows_feed(feed, config) == 0
    assert windows_feed(feed, [{"nodes": [{"cpeMatch": [cpe(OS, versionEndIncluding="10.0.22631.5")]}]}]) == 1
    assert observed(feed)[0]["source"] == "windows_os"
    assert observed(feed)[0]["impact_status"] == "confirmed"


def test_daily_scheduler_maps_inventory_without_login_or_manual_match(repo, clock):
    from tests.server.test_vulnerabilities import FakeFetcher, _client

    scheduler = _client(repo, clock).app.state.feed_schedule
    assert scheduler.load().enabled
    feed = scheduler.feeds
    feed.fetcher = PackageFeed()
    upstream = "UBUNTU-" + CVE
    feed.fetcher.answers[("Ubuntu:24.04:LTS", "linux", "1")] = [upstream]
    feed.fetcher.details[upstream] = {"upstream": [CVE]}
    feed.fetcher.answers[("PyPI", "example", "1")] = [OTHER]
    osv, nvd = feed.fetcher.get_json, FakeFetcher()

    def get_json(url, **kwargs):
        return osv(url, **kwargs) if url.startswith(OSV_VULN_URL) else nvd.get_json(url, **kwargs)

    feed.fetcher.get_json = get_json
    install(feed, UBUNTU, PackageRecord("dpkg", "linux-image-6.1.0-test", "1", "amd64", "linux", "1"),
            PackageRecord("pypi", "example", "1"), host="linux")
    install(feed, WINDOWS, PackageRecord("win_registry", "Example CorpDesk", "1.2.3", "x64"),
            host="windows", running="10.0.22631.1")
    clock.advance(hours=18)
    scheduler.run_due()
    assert scheduler.load().state == "ok"
    assert repo.vulnerability_overview()["confirmed_cve_count"] == 3
    assert repo.list_vulnerabilities(host_id="linux", impact_status="confirmed")[0] == 2
    assert repo.list_vulnerabilities(host_id="windows", impact_status="confirmed")[0] == 1
    assert repo.get_setting("vulnerability_sync_requested_by") == "scheduler"
    assert repo.list_users() == []
    clock.advance(hours=1)
    install(feed, WINDOWS, PackageRecord("win_registry", "Example CorpDesk", "1.2.4", "x64"),
            host="windows", running="10.0.22631.1")
    install(feed, UBUNTU, PackageRecord("dpkg", "linux-image-6.1.0-test", "2", "amd64", "linux", "2"),
            PackageRecord("pypi", "example", "2"), host="linux")
    clock.advance(hours=23)
    scheduler.run_due()
    assert scheduler.load().state == "ok"
    assert repo.vulnerability_overview()["confirmed_cve_count"] == 0


def test_legacy_context_adds_build_without_removing_automatic_evidence(tmp_path):
    from sqlalchemy import inspect, text
    from swinventory.server.repo.sql import SqlInventoryRepository

    url = f"sqlite:///{tmp_path / 'existing.db'}"
    repo = SqlInventoryRepository.from_url(url)
    with repo._engine.begin() as conn:
        conn.execute(text("ALTER TABLE vulnerability_contexts DROP COLUMN os_build"))
        conn.execute(text("""INSERT INTO vulnerability_contexts
            (cve_id,source,name,arch,version,os_family,os_name,os_version,source_name,source_version,
             status,match_source,updated_at,advisories)
            VALUES ('CVE-2999-7001','dpkg','sample','amd64','1','debian','Debian','12','sample','1',
                    'affected_confirmed','osv','2026-11-05T00:00:00.000000Z','DEBIAN-CVE-2999-7001')"""))
    repo._engine.dispose()
    for _ in range(2):
        repo = SqlInventoryRepository.from_url(url)
        assert "os_build" in {x["name"] for x in inspect(repo._engine).get_columns("vulnerability_contexts")}
        with repo._engine.connect() as conn:
            assert conn.execute(text("SELECT os_build, advisories FROM vulnerability_contexts")).one() == (
                "", "DEBIAN-CVE-2999-7001")
        repo._engine.dispose()
