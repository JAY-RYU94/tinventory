"""OSV 동기화. 공지를 받아 두는 방법, 외부로 나가는 이름, 판정 결과를 확인한다."""
import json
from dataclasses import replace

import pytest

from swinventory.common.models import OsInfo, PackageRecord
from swinventory.server.feeds.fetcher import FeedError
from swinventory.server.feeds.nvd import NvdFeed
from swinventory.server.feeds.osv import OsvDisabled, OsvFeed
from tests.server.conftest import make_snapshot
from tests.server.feed_fakes import FakeTimer, FakeWeb, unavailable

SYSTEMS = {
    "Debian:12": OsInfo("debian", "Debian GNU/Linux 12 (bookworm)", "12"),
    "Debian:11": OsInfo("debian", "Debian GNU/Linux 11 (bullseye)", "11"),
    "Ubuntu:22.04:LTS": OsInfo("debian", "Ubuntu 22.04.5 LTS", "22.04"),
    "Ubuntu:23.10": OsInfo("debian", "Ubuntu 23.10", "23.10"),
    "Rocky Linux:9": OsInfo("rhel", "Rocky Linux 9.4 (Blue Onyx)", "9.4"),
    "AlmaLinux:8": OsInfo("rhel", "AlmaLinux 8.10 (Cerulean Leopard)", "8.10"),
    "RHEL": OsInfo("rhel", "Red Hat Enterprise Linux 9.4 (Plow)", "9.4"),
}


@pytest.fixture
def osv(clock):
    web = FakeWeb(clock)
    web.osv.web = web
    return web.osv


@pytest.fixture
def install(service, clock):
    """배포판 서버 한 대를 만들고 패키지를 설치한다. 같은 이름으로 다시 부르면 목록을 바꾼다."""
    def run(host_id, system, *packages):
        clock.advance(minutes=1)
        sources = {package.source for package in packages} | {"dpkg", "npm"}
        service.ingest(replace(make_snapshot(host_id=host_id, at=clock(), packages=packages, sources=sorted(sources)), os=SYSTEMS[system]))
    return run


@pytest.fixture
def sync(repo, clock, osv):
    def run(*, exclude=(), report=lambda done, total: None):
        osv.bodies.clear(), osv.details.clear()
        return OsvFeed(repo, clock, osv.web, FakeTimer(clock), exclude).sync(report)
    return run


def deb(name, version, *, of="", source_version=""):
    return PackageRecord("dpkg", name, version, "amd64", of or name, source_version)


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


def test_an_endless_answer_is_given_up(osv, install, sync):
    install("h1", "Debian:12", deb("openssl", "3.0.11-1"))
    asked = []
    osv.answer = lambda payload: asked.append(payload) or {"results": [{"next_page_token": f"page-{len(asked)}"} if len(asked) < 1000 else {}]}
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
    assert osv.queried == {("npm", "lodash", "4.17.20"), ("Ubuntu:22.04:LTS", "openssl", "3.0.2-0")}
    assert judged(repo, "@corp/billing-core") == {} and judged(repo, "libthing1") == {}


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


# ---- 판정

def test_a_version_is_confirmed_only_when_every_distribution_is_affected(repo, osv, install, sync):
    package = deb("openssl", "3.0.11-1")
    install("h1", "Debian:12", package)
    install("h2", "Debian:11", package)
    osv.put("DSA-1", ("Debian:12", "openssl", "3.0.11-1"), upstream=["CVE-2024-1000", "CVE-2024-2000"])
    osv.put("DLA-1", ("Debian:11", "openssl", "3.0.11-1"), upstream=["CVE-2024-2000"])
    sync()
    assert judged(repo, "openssl") == {"CVE-2024-1000": ([], ["3.0.11-1"]), "CVE-2024-2000": (["3.0.11-1"], [])}
    conditions = repo.vulnerability_detail("CVE-2024-2000")["matches"][0]["conditions"]
    assert "Debian:11, Debian:12" in conditions


def test_the_same_package_on_more_servers_is_not_more_work(repo, install):
    for n in range(3):
        install(f"h{n}", "Debian:12", deb("openssl", "3.0.11-1"))
    assert len(repo.vulnerability_mapping_inputs()) == 1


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
    osv.put("USN-1", ("Ubuntu:22.04:LTS", "openssl", "3.0.2-0"), upstream=["CVE-2024-1000"])
    osv.put("USN-2", ("Ubuntu:22.04:LTS", "curl", "7.81-1"), upstream=["CVE-2024-2000"])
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
    repo.create_user(dict(id=admin, username="alice", password_hash="-", role="admin", active=True, generation=1, failed_logins=0,
                          locked_until=0, created_at=clock().isoformat()))
    values = {"status": "not_affected", "evidence": "취약한 기능을 끔", "conditions": "", "affected_versions": []}
    repo.update_vulnerability_match("CVE-2024-1000", "dpkg", "openssl", "amd64", values, admin, clock().isoformat(), 1)
    assert sync().records == 1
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
