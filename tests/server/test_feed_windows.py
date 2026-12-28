"""NVD 자료로 하는 Windows 판정. 읽는 자료의 양과 판정 결과를 확인한다."""
import json
import tracemalloc
from dataclasses import replace
from pathlib import Path

import pytest

from swinventory.common.models import OsInfo
from swinventory.server.feeds.windows import WindowsFeed
from tests.server.conftest import make_snapshot
from tests.server.feed_fakes import WINDOWS_CPE, cpe_match

SERVER_2022 = "Windows Server 2022 Standard"
REAL = Path(__file__).resolve().parents[1] / "fixtures" / "feeds" / "nvd_windows.json"  # NVD 가 준 조건 그대로다(번호 열만 뺐다)
ZEROLOGON, OFFICE, TCP_IP, CLFS = "CVE-2020-1472", "CVE-2023-36884", "CVE-2024-38063", "CVE-2024-49138"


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
        repo.record_vulnerability_feed("nvd", nvd, clock().isoformat(), clock().isoformat() if nvd == "ok" else None)
        return WindowsFeed(repo, clock).sync(lambda done, total: None)
    return run


@pytest.fixture
def store(repo, clock):
    def run(cve_id, configurations):
        repo.upsert_nvd_vulnerabilities([{"cve_id": cve_id, "description": "", "published_at": None, "modified_at": None, "cvss_score": None,
            "cvss_severity": None, "cvss_metrics": {}, "nvd_status": "Analyzed", "references": [], "configurations": configurations}], clock().isoformat())
    return run


def judged(repo, cve_id, name=SERVER_2022):
    """(확정한 빌드, 확인이 필요한 빌드)"""
    match = repo.get_vulnerability_match(cve_id, "windows_os", name, "")
    return match["affected_versions"], match["needs_review_versions"]


def listed(repo, status):
    return {row["cve_id"] for row in repo.list_vulnerabilities(impact_status=status)[1]}


def test_without_windows_servers_the_nvd_data_is_not_read(repo, service, clock, store, sync, monkeypatch):
    service.ingest(make_snapshot(host_id="linux-1"))
    store("CVE-2026-0001", cpe_match(versionEndExcluding="10.0.20348.2500"))
    monkeypatch.setattr(repo, "vulnerability_conditions", lambda *_: pytest.fail("Windows 서버가 없는데 NVD 자료를 읽었다"))
    result = sync(nvd="partial")
    assert (result.state, result.records, result.error) == ("ok", 0, "")


def test_judgements_disappear_with_the_last_windows_server(repo, clock, windows, store, sync):
    windows()
    store("CVE-2026-0001", cpe_match(versionEndExcluding="10.0.20348.2500"))
    assert sync().records == 1
    repo.delete_host("w1", clock().isoformat())
    assert sync().records == 0 and judged(repo, "CVE-2026-0001") == ([], [])


def test_servers_that_are_alike_are_judged_once(repo, windows):
    windows("w1"), windows("w2"), windows("w3", build="10.0.20348.2500")
    assert sorted(row["version"] for row in repo.windows_vulnerability_inputs()) == ["10.0.20348.2000", "10.0.20348.2500"]


def test_only_cves_about_windows_are_read(repo, store):
    store("CVE-2026-0001", cpe_match("cpe:2.3:a:example:corpdesk:*:*:*:*:*:*:*:*"))
    store("CVE-2026-0002", cpe_match("cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*"))
    store("CVE-2026-0003", [])
    store("CVE-2026-0004", cpe_match())
    assert [(cve_id, json.loads(text)) for cve_id, text in repo.vulnerability_conditions("cpe:2.3:o:microsoft:windows")] == [("CVE-2026-0004", cpe_match())]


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
    assert judged(repo, "CVE-2026-0001") == (["10.0.20348.2000"] if confirmed else [], [])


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


# ---- 실제 자료의 모양

@pytest.mark.parametrize("name, release, build, confirmed, needs_review", [
    ("Windows Server 2025 Standard", "24H2", "10.0.26100.1000", {CLFS}, set()),
    ("Windows Server 2022 Datacenter", "21H2", "10.0.20348.2000", {TCP_IP, CLFS}, set()),
    ("Windows Server 2019 Standard", "1809", "10.0.17763.4000", {OFFICE, TCP_IP, CLFS}, {ZEROLOGON}),
    ("Windows Server 2019 Standard", "1809", "10.0.17763.9999", set(), {ZEROLOGON}),      # 어느 빌드에서 고쳤는지 NVD 가 적지 않았다
    ("Windows Server 2016 Datacenter", "1607", "10.0.14393.7000", {TCP_IP, CLFS}, {ZEROLOGON}),
    ("Windows Server 2012 R2 Standard", "", "6.3.9600.20000", set(), {ZEROLOGON, OFFICE, TCP_IP, CLFS}),
    ("Windows Server 2012 R2 Standard", "", "10.0.9600.20000", set(), {ZEROLOGON, OFFICE, TCP_IP, CLFS}),
    ("Windows Server 2012 Standard", "", "6.2.9200.24000", {TCP_IP}, {ZEROLOGON, OFFICE, CLFS}),
    ("Windows Server 2012 Standard", "", "10.0.9200.24000", {TCP_IP}, {ZEROLOGON, OFFICE, CLFS}),
    ("Windows Server 2012 Standard", "", "10.0.9200.25031", set(), {ZEROLOGON, OFFICE, CLFS}),
    ("Windows Server 2008 R2 Enterprise", "", "6.1.7601.24545", set(), {ZEROLOGON, OFFICE, TCP_IP, CLFS}),
    ("Windows Server 2008 Standard", "", "6.0.6003.20000", set(), {OFFICE, TCP_IP, CLFS}),
    ("Windows 10 Pro", "22H2", "10.0.19045.3000", {TCP_IP, CLFS}, {OFFICE}),              # OFFICE 의 22H2 줄에는 21H2 의 빌드가 적혀 있다
    ("Windows 10 Enterprise LTSC 2021", "21H2", "10.0.19044.4000", {TCP_IP, CLFS}, set()),
    ("Windows 10 Enterprise LTSC 2019", "1809", "10.0.17763.5000", {TCP_IP, CLFS}, set()),
    ("Windows 10 Enterprise 2015 LTSB", "10240", "10.0.10240.17113", {OFFICE, TCP_IP, CLFS}, set()),  # 1507 의 레지스트리에는 릴리스가 없어 에이전트가 빌드 번호를 보낸다
    ("Windows 10 Enterprise", "22H2", "10.0.22621.3000", {TCP_IP, CLFS}, set()),          # Windows 11 의 레지스트리에는 이 이름이 적혀 있다
    ("Windows 11 Enterprise", "22H2", "10.0.22621.3000", {TCP_IP, CLFS}, set()),
    ("Windows 10 Pro", "23H2", "10.0.22631.3000", {TCP_IP, CLFS}, set()),
    ("Windows 11 Pro", "24H2", "10.0.26100.2000", {CLFS}, set()),
])
def test_real_conditions_are_read_for_every_release(repo, windows, store, sync, name, release, build, confirmed, needs_review):
    windows(name=name, build=build, release=release)
    for cve_id, configurations in json.loads(REAL.read_text(encoding="utf-8")).items():
        store(cve_id, configurations)
    sync()
    assert (listed(repo, "confirmed"), listed(repo, "needs_review")) == (confirmed, needs_review)


@pytest.mark.parametrize("name, build, condition, bounds, expected", [
    # 정확한 빌드 하나를 적은 조건
    ("Windows Server 2012 R2 Standard", "6.3.9600.20000", "windows_server_2012:6.3.9600.20000", {}, "confirmed"),
    ("Windows Server 2012 R2 Standard", "6.3.9600.20001", "windows_server_2012:6.3.9600.20000", {}, None),
    ("Windows Server 2019 Standard", "10.0.17763.4000", "windows_server_2019:10.0.17763", {}, "needs_review"),
    # R2 와 R2 가 아닌 것은 다른 제품이다
    ("Windows Server 2012 R2 Standard", "6.3.9600.20000", "windows_server_2012:-", {}, None),
    ("Windows Server 2012 Standard", "6.2.9200.20000", "windows_server_2012:r2", {}, None),
    ("Windows Server 2012 R2 Standard", "6.3.9600.20000", "windows_server_2012:r2", {"versionEndExcluding": "6.3.9600.22134"}, "confirmed"),
    ("Windows Server 2012 R2 Standard", "6.3.9600.22134", "windows_server_2012:r2", {"versionEndExcluding": "6.3.9600.22134"}, None),
    # 릴리스를 버전 칸에 적은 조건
    ("Windows Server 2016 Standard", "10.0.14393.5000", "windows_server_2016:1909", {}, None),
    ("Windows Server 2016 Standard", "10.0.14393.5000", "windows_server_2016:1607", {}, "needs_review"),
    # 이름만 적은 조건의 범위는 먼저 나온 릴리스의 것일 수 있다
    ("Windows 10 Pro", "10.0.19045.3000", "windows_10:*", {"versionEndExcluding": "10.0.17763.1000"}, None),
    ("Windows 10 Pro", "10.0.17763.1000", "windows_10:*", {"versionEndExcluding": "10.0.19045.3000"}, "needs_review"),
    # 견줄 수 없는 범위
    ("Windows Server 2019 Standard", "10.0.17763.4000", "windows_server_2019:*", {"versionEndExcluding": "10.0.17763"}, "needs_review"),
    ("Windows Server 2019 Standard", "10.0.17763", "windows_server_2019:*", {"versionEndExcluding": "10.0.17763.5000"}, "needs_review"),
    ("Windows Server 2012 Standard", "6.2.9200", "windows_server_2012:-", {"versionEndExcluding": "6.2.9200.25031"}, "needs_review"),
    ("Windows Server 2019 Standard", "10.0.17763.4000", "windows_server_2019:*", {"versionEndExcluding": "KB5041578"}, "needs_review"),
])
def test_conditions_of_other_shapes(repo, windows, store, sync, name, build, condition, bounds, expected):
    windows(name=name, build=build, release={"14393": "1607", "17763": "1809", "19045": "22H2"}.get(build.split(".")[2], ""))
    store("CVE-2026-0001", cpe_match(f"cpe:2.3:o:microsoft:{condition}:*:*:*:*:*:*:*", **bounds))
    sync()
    assert {status for status in ("confirmed", "needs_review") if listed(repo, status)} == ({expected} if expected else set())


@pytest.mark.parametrize("name, release, build, architectures, status", [
    ("Windows 10 Pro", "22H2", "10.0.19045.3000", ("x64",), "needs_review"),
    ("Windows 10 Pro", "22H2", "10.0.19045.3000", ("x64", "x86"), "needs_review"),
    ("Windows 10 Pro", "22H2", "10.0.19045.3000", ("x64", "x86", "arm64"), "confirmed"),
    ("Windows 10 Enterprise LTSC 2019", "1809", "10.0.17763.3000", ("x64", "x86"), "confirmed"),
    ("Windows 11 Pro", "22H2", "10.0.22621.3000", ("x64", "arm64"), "confirmed"),
    ("Windows 11 Pro", "22H2", "10.0.22621.3000", ("arm64",), "needs_review"),
    ("Windows Server 2022 Standard", "21H2", "10.0.20348.2000", ("x64",), "confirmed"),
])
def test_only_what_holds_on_every_possible_cpu_is_confirmed(repo, windows, store, sync, name, release, build, architectures, status):
    """에이전트는 CPU 구조를 보내지 않는다."""
    windows(name=name, build=build, release=release)
    product = {"10.0.19045.3000": "windows_10_22h2", "10.0.17763.3000": "windows_10_1809", "10.0.22621.3000": "windows_11_22h2", "10.0.20348.2000": "windows_server_2022"}[build]
    conditions = [match for hw in architectures for match in cpe_match(f"cpe:2.3:o:microsoft:{product}:*:*:*:*:*:*:{hw}:*", versionEndExcluding=f"{build}0")]
    store("CVE-2026-0001", conditions)
    sync()
    assert {found for found in ("confirmed", "needs_review") if listed(repo, found)} == {status}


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


def test_before_the_first_full_download_nothing_is_called_clean(repo, windows, sync):
    """받지 못한 CVE 가 남아 있는데 걸린 것이 없다고 하면 안 된다. 한 번 다 받은 뒤의 중단은 그사이 바뀐 것만 늦어진다."""
    windows()
    waiting = []
    for nvd in ("partial", "ok", "partial"):
        sync(nvd)
        totals = repo.vulnerability_overview()
        waiting.append((totals["pending_host_count"], totals["unassessed_host_count"]))
    assert waiting == [(1, 0), (0, 0), (0, 0)]
