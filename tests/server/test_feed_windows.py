"""NVD 자료로 하는 Windows 판정. 읽는 자료의 양과 판정 결과를 확인한다."""
import tracemalloc
from dataclasses import replace

import pytest

from swinventory.common.models import OsInfo
from swinventory.server.feeds.windows import WindowsFeed
from tests.server.conftest import make_snapshot
from tests.server.feed_fakes import WINDOWS_CPE, cpe_match

SERVER_2022 = "Windows Server 2022 Standard"


@pytest.fixture
def windows(service, clock):
    def run(host_id="w1", name=SERVER_2022, build="10.0.20348.2000", release="21H2"):
        clock.advance(minutes=1)
        service.ingest(replace(make_snapshot(host_id=host_id, at=clock(), kernel=build), os=OsInfo("windows", name, release)))
    return run


@pytest.fixture
def sync(repo, clock):
    """피드를 돌린다. 기본은 NVD 를 끝까지 받은 상태다."""
    def run(nvd="ok"):
        repo.record_vulnerability_feed("nvd", nvd, clock().isoformat())
        return WindowsFeed(repo, clock).sync(lambda done, total: None)
    return run


@pytest.fixture
def store(repo, clock):
    def run(cve_id, configurations):
        repo.upsert_nvd_vulnerabilities([{"cve_id": cve_id, "description": "", "published_at": None, "modified_at": None, "cvss_score": None,
            "cvss_severity": None, "cvss_metrics": {}, "nvd_status": "Analyzed", "references": [], "configurations": configurations}], clock().isoformat())
    return run


def judged(repo, cve_id, name=SERVER_2022):
    match = repo.get_vulnerability_match(cve_id, "windows_os", name, "")
    if match is None:
        return None
    detail = next(m for m in repo.vulnerability_detail(cve_id)["matches"] if m["name"] == name)
    return detail["affected_versions"], detail["needs_review_versions"]


def test_without_windows_servers_the_nvd_data_is_not_read(repo, service, clock, store, sync, monkeypatch):
    service.ingest(make_snapshot(host_id="linux-1"))
    store("CVE-2026-0001", cpe_match(versionEndExcluding="10.0.20348.2500"))
    monkeypatch.setattr(repo, "windows_vulnerability_cves", lambda: pytest.fail("Windows 서버가 없는데 NVD 자료를 읽었다"))
    result = sync(nvd="partial")
    assert (result.state, result.records, result.error) == ("ok", 0, "")


def test_judgements_disappear_with_the_last_windows_server(repo, clock, windows, store, sync):
    windows()
    store("CVE-2026-0001", cpe_match(versionEndExcluding="10.0.20348.2500"))
    assert sync().records == 1
    repo.delete_host("w1", clock().isoformat())
    assert sync().records == 0 and repo.get_vulnerability_match("CVE-2026-0001", "windows_os", SERVER_2022, "") is None


def test_servers_that_are_alike_are_judged_once(repo, windows):
    windows("w1"), windows("w2"), windows("w3", build="10.0.20348.2500")
    assert sorted(row["version"] for row in repo.windows_vulnerability_inputs()) == ["10.0.20348.2000", "10.0.20348.2500"]


def test_only_cves_about_windows_are_read(repo, store):
    store("CVE-2026-0001", cpe_match("cpe:2.3:a:example:corpdesk:*:*:*:*:*:*:*:*"))
    store("CVE-2026-0002", cpe_match("cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*"))
    store("CVE-2026-0003", [])
    store("CVE-2026-0004", cpe_match())
    assert list(repo.windows_vulnerability_cves()) == [{"cve_id": "CVE-2026-0004", "configurations": cpe_match()}]


def test_every_windows_cve_is_read_a_few_at_a_time(repo, clock, windows, sync):
    """NVD 전체에는 Windows CVE 가 만 건 넘게 있다."""
    windows()
    unrelated = cpe_match("cpe:2.3:o:cisco:" + "x" * 20_000 + ":*:*:*:*:*:*:*:*")[0]
    rows = [{"cve_id": f"CVE-2026-{n:05d}", "description": "", "published_at": None, "modified_at": None, "cvss_score": None, "cvss_severity": None,
             "cvss_metrics": {}, "nvd_status": "", "references": [],
             "configurations": [*cpe_match(versionEndExcluding="10.0.20348.2500"), unrelated]} for n in range(1203)]
    repo.upsert_nvd_vulnerabilities(rows, clock().isoformat())
    tracemalloc.start()
    try:
        result = sync()
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert (result.state, result.records) == ("ok", 1203)
    assert peak < 16 * 2**20, f"24MB 를 한꺼번에 읽었다({peak / 2**20:.0f}MB)"


@pytest.mark.parametrize("bounds, confirmed", [
    ({"versionEndExcluding": "10.0.20348.2500"}, True),
    ({"versionEndExcluding": "10.0.20348.2000"}, False),
    ({"versionEndIncluding": "10.0.20348.2000"}, True),
    ({"versionStartIncluding": "10.0.20348.2000", "versionEndExcluding": "10.0.20348.2500"}, True),
    ({"versionStartExcluding": "10.0.20348.2000", "versionEndExcluding": "10.0.20348.2500"}, False),
])
def test_the_running_build_is_compared_with_the_range(repo, windows, store, sync, bounds, confirmed):
    windows()
    store("CVE-2026-0001", cpe_match(**bounds))
    sync()
    assert judged(repo, "CVE-2026-0001") == ((["10.0.20348.2000"], []) if confirmed else None)


def test_other_products_and_safe_conditions_are_not_judged(repo, windows, store, sync):
    windows()
    store("CVE-2026-0001", cpe_match(WINDOWS_CPE.replace("2022", "2019"), versionEndExcluding="10.0.99999.0"))
    store("CVE-2026-0002", cpe_match(vulnerable=False))
    assert sync().records == 0


def test_conditions_that_cannot_be_checked_are_left_for_a_person(repo, windows, store, sync):
    windows()
    arm = cpe_match(WINDOWS_CPE[:-4] + ":arm64:*", versionEndExcluding="10.0.20348.2500")
    with_an_application = [{"operator": "AND", "nodes": [*cpe_match(versionEndExcluding="10.0.20348.2500")[0]["nodes"],
                                                         *cpe_match("cpe:2.3:a:microsoft:office:2016:*:*:*:*:*:*:*")[0]["nodes"]]}]
    store("CVE-2026-0001", arm)
    store("CVE-2026-0002", with_an_application)
    assert sync().records == 2
    assert judged(repo, "CVE-2026-0001") == judged(repo, "CVE-2026-0002") == ([], ["10.0.20348.2000"])


def test_each_build_is_judged_separately(repo, windows, store, sync):
    windows("w1")
    windows("w2", build="10.0.20348.9999")
    windows("w3", build="10.0.20348.1000")
    windows("w4", "Windows Server 2019 Standard", "10.0.17763.1", "1809")
    store("CVE-2026-0001", cpe_match(versionEndExcluding="10.0.20348.2500"))
    assert sync().records == 1
    assert judged(repo, "CVE-2026-0001") == (["10.0.20348.1000", "10.0.20348.2000"], [])
    match = repo.vulnerability_detail("CVE-2026-0001")["matches"][0]
    assert "windows_server_2022" in match["conditions"] and match["match_source"] == "nvd_cpe" and match["updated_by"] is None
    windows("w1", build="10.0.20348.2500")
    sync()
    assert judged(repo, "CVE-2026-0001") == (["10.0.20348.1000"], [])


@pytest.mark.parametrize("nvd", ["partial", "failed"])
def test_an_unfinished_nvd_download_is_said_so(repo, windows, store, sync, nvd):
    windows()
    store("CVE-2026-0001", cpe_match(versionEndExcluding="10.0.20348.2500"))
    result = sync(nvd)
    assert (result.state, result.records) == ("partial", 1) and "NVD" in result.error
