"""받은 자료의 조회와 설치 근거 기반 CVE 판정 계약."""
import json

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import inspect, text

from swinventory.common.models import PackageRecord
from swinventory.server.app import ApiSettings, create_app
from swinventory.server.feeds.osv import OsvFeed
from swinventory.server.feeds.sync import FeedSyncJob
from tests.server.access import create_user
from tests.server.conftest import make_snapshot
from tests.server.feed_fakes import FakeTimer, FakeWeb, cpe_match, kev_row, unavailable
from tests.server.test_api import ING, RD
from tests.server.test_v4_read_projections import _nvd

PASSWORD = "vulnerability-test-password"
KEY = "vulnerability-test-key-" + "y" * 40


def _client(repo, clock):
    return TestClient(create_app(repo, ApiSettings(ingest_tokens=("ing-tok",), read_tokens=("read-tok",),
        admin_tokens=("adm-tok",)), clock=clock, env={"SWINV_JWT_SECRET": KEY}))


def _user(client, username, role):
    return create_user(client, username, role, password=PASSWORD, admin="adm-tok")


def _session(client, username):
    response = client.post("/v1/auth/login", json={"username": username, "password": PASSWORD})
    assert response.status_code == 200, response.text
    return {"Authorization": "Bearer " + response.json()["access_token"]}


def test_kev_nvd_sync_retains_official_metadata_and_exact_install_evidence(repo, clock):
    client = _client(repo, clock)
    client.post("/v1/ingest", headers=ING, json=make_snapshot(host_id="desk-1",
        packages=[PackageRecord("dpkg", "CorpDesk", "1.2.3", "amd64")]).to_dict())
    _user(client, "vuln-admin", "admin")
    admin = _session(client, "vuln-admin")
    web = FakeWeb(clock)  # KEV 에는 CVE-2026-4242 가 있다
    web.nvd.put("CVE-2026-4242", modified=clock(), configurations=cpe_match("cpe:2.3:a:example:corpdesk:*:*:*:*:*:*:*:*", versionEndExcluding="1.2.4"))
    feeds = FeedSyncJob(repo, clock, ApiSettings(nvd_api_key="secret-nvd-key"), connect=lambda: web, timer=FakeTimer())
    assert feeds.run(lambda detail: None).state == "ok"
    assert client.get("/v1/vulnerabilities", headers=RD, params={"kev": "true"}).json()["total"] == 0, "설치와 이어지지 않은 KEV 는 할 일이 아니다"
    kev = client.get("/v1/vulnerabilities", headers=RD, params={"kev": "true", "impact": "all"})
    assert kev.status_code == 200, kev.text
    row = kev.json()["items"][0]
    assert row["cve_id"] == "CVE-2026-4242" and row["impact_status"] == "not_assessed"
    assert row["cvss_score"] == "9.8" and row["cvss_severity"] == "CRITICAL"
    assert client.get("/v1/vulnerabilities", headers=RD, params={"impact": "not_assessed"}).json()["total"] == 1
    assert client.get("/v1/vulnerabilities/CVE-2026-4242", headers=RD).json()["kev"]["due_date"] == "2026-11-25"

    match = {"cve_id": "CVE-2026-4242", "source": "dpkg", "name": "CorpDesk", "arch": "amd64",
        "status": "affected_confirmed", "evidence": "공급자 보안 공지 SA-2026-9에서 설치 버전 확인",
        "conditions": "1.2.4 이전 버전", "affected_versions": ["1.2.3"]}
    saved = client.put("/v1/vulnerabilities/matches", headers=admin, json=match)
    assert saved.status_code == 200, saved.text
    confirmed = client.get("/v1/vulnerabilities", headers=RD, params={"impact": "confirmed"}).json()
    assert confirmed["total"] == 1
    assert (confirmed["items"][0]["host_count"], confirmed["items"][0]["confirmed_host_count"]) == (1, 1)
    detail = client.get("/v1/vulnerabilities/CVE-2026-4242", headers=RD).json()
    assert detail["configurations"][0]["nodes"][0]["cpeMatch"][0]["versionEndExcluding"] == "1.2.4"
    assert detail["matches"][0]["observed_installations"][0]["host_id"] == "desk-1"
    assert detail["matches"][0]["observed_installations"][0]["version"] == "1.2.3"
    scoped = client.get("/v1/vulnerabilities", headers=RD, params={"host": "desk-1"})
    assert scoped.status_code == 200 and scoped.json()["total"] == 1
    assert scoped.json()["items"][0]["host_count"] == 1
    assert client.get("/v1/vulnerabilities", headers=RD, params={"host": "other-host"}).json()["total"] == 0
    assert client.put("/v1/vulnerabilities/matches", headers=RD, json=match).status_code == 403
    assert client.post("/v1/vulnerabilities/sync", headers=RD).status_code == 403
    assert "secret-nvd-key" not in str(repo.vulnerability_feed_status())

    # NVD 장애 때 마지막 성공 기준 시각·메타데이터를 지우지 않는다.
    before = {r["source"]: r for r in repo.vulnerability_feed_status()}["nvd"]
    web.down["services.nvd.nist.gov"] = unavailable()
    clock.advance(days=1)
    assert feeds.run(lambda detail: None).state == "partial"
    after = {r["source"]: r for r in repo.vulnerability_feed_status()}["nvd"]
    assert after["state"] == "failed" and after["last_attempt_at"] > before["last_attempt_at"]
    assert all(after[k] == before[k] for k in ("last_success_at", "data_version", "records"))
    assert client.get("/v1/vulnerabilities/CVE-2026-4242", headers=RD).status_code == 200


# ---- 목록

def _npm(name, version):
    return PackageRecord("npm", name, version)


LISTED = {"CVE-2024-999": "A", "CVE-2024-1000": "B", "CVE-2024-2000": "C", "MAL-2024-7": "D", "CVE-2023-5000": "E"}


@pytest.fixture
def listing(repo, clock, install):
    """정렬 기준마다 순서가 다르고 값이 빈 줄도 섞인 목록."""
    web = FakeWeb(clock)
    web.osv.put("A", ("npm", "a", "1"), aliases=["CVE-2024-999"])
    web.osv.put("B", ("PyPI", "b", "1"), aliases=["CVE-2024-1000"])
    web.osv.put("MAL-2024-7", ("npm", "d", "1"), modified="2025-12-01T00:00:00Z")
    web.osv.put("E", ("npm", "e", "1"), aliases=["CVE-2023-5000"])
    install("h1", "Debian:12", _npm("a", "1"), _npm("d", "1"), _npm("e", "1"))
    install("h2", "Debian:12", _npm("a", "1"))
    install("h3", "Debian:12", PackageRecord("pypi", "b", "1"))
    repo.replace_cisa_kev([kev_row("CVE-2024-1000", "2026-10-01"), {**kev_row("CVE-2024-2000", "2026-11-01"), "vendor": "Fortinet", "product": "FortiOS"}],
                          "1", clock().isoformat())
    repo.upsert_nvd_vulnerabilities([{**_nvd(cve_id, score), "modified_at": modified} for cve_id, score, modified in (
        ("CVE-2024-999", "5.0", "2026-01-03T00:00:00.000000Z"), ("CVE-2024-1000", "10.0", "2026-01-01T00:00:00.000000Z"),
        ("CVE-2024-2000", "9.8", "2026-01-02T00:00:00.000000Z"), ("CVE-2023-5000", None, None))], clock().isoformat())
    OsvFeed(repo, clock, web, FakeTimer(clock)).sync(lambda done, total: None)
    install("h1", "Debian:12", _npm("a", "1"), _npm("d", "1"), _npm("e", "2"))  # 아직 묻지 않은 버전
    return _client(repo, clock)


@pytest.mark.parametrize("sort, descending, ascending", [
    ("priority", "D C B A E", "A E B C D"),
    ("cve", "D C B A E", "E A B C D"),
    ("score", "B C A E D", "A C B E D"),
    ("kev", "B C E A D", "E A D B C"),
    ("modified", "A C B D E", "D B C A E"),
    ("confirmed", "A B D E C", "E C B D A"),
])
def test_the_whole_list_is_sorted_before_it_is_cut_into_pages(listing, sort, descending, ascending):
    """값이 없는 줄은 어느 방향이든 뒤에 놓인다."""
    for direction, expected in (("desc", descending), ("asc", ascending)):
        pages = [listing.get("/v1/vulnerabilities", headers=RD, params={"impact": "all", "sort": sort, "direction": direction, "page_size": 2, "page": page}).json()
                 for page in (1, 2, 3, 4)]
        assert [len(page["items"]) for page in pages] == [2, 2, 1, 0] and {page["total"] for page in pages} == {5}
        assert " ".join(LISTED[row["cve_id"]] for page in pages for row in page["items"]) == expected, direction


@pytest.mark.parametrize("params, expected", [
    ({}, "D C B A E"), ({"sort": "priority"}, "D C B A E"), ({"sort": "cve"}, "E A B C D"), ({"sort": "score"}, "A C B E D"), ({"sort": "modified"}, "D B C A E"),
])
def test_a_list_without_a_direction_goes_up_unless_it_is_the_urgent_first(listing, params, expected):
    """다른 목록과 같이 방향을 빼면 오름차순이다. 기본 순서만 급한 것이 먼저다."""
    rows = listing.get("/v1/vulnerabilities", headers=RD, params={"impact": "all", **params}).json()["items"]
    assert " ".join(LISTED[row["cve_id"]] for row in rows) == expected


def test_the_default_list_is_the_work_that_is_left_with_the_urgent_first(listing):
    rows = listing.get("/v1/vulnerabilities", headers=RD).json()["items"]
    assert [(row["cve_id"], row["impact_status"], row["host_count"]) for row in rows] == [
        ("MAL-2024-7", "confirmed", 1), ("CVE-2024-1000", "confirmed", 1), ("CVE-2024-999", "confirmed", 2), ("CVE-2023-5000", "pending", 0)]


@pytest.mark.parametrize("params", [{"sort": "severity"}, {"sort": ""}, {"direction": "down"}, {"impact": "unknown"}, {"page": 0}, {"page_size": 201}])
def test_an_unknown_choice_is_refused(listing, params):
    assert listing.get("/v1/vulnerabilities", headers=RD, params=params).status_code == 422


@pytest.mark.parametrize("q, found", [
    ("cve-2024-1000", {"CVE-2024-1000"}), ("mal-", {"MAL-2024-7"}), ("projection TEST", {"CVE-2024-999", "CVE-2024-1000", "CVE-2024-2000", "CVE-2023-5000"}),
    ("mal-2024-7 요약", {"MAL-2024-7"}), ("fortinet", {"CVE-2024-2000"}), ("fortios", {"CVE-2024-2000"}), ("100%", set()), ("_", set()),
])
def test_the_search_looks_at_numbers_descriptions_and_products(listing, q, found):
    rows = listing.get("/v1/vulnerabilities", headers=RD, params={"impact": "all", "q": q}).json()["items"]
    assert {row["cve_id"] for row in rows} == found


def test_the_search_finds_vulnerabilities_by_the_installed_product(repo, clock, install):
    web = FakeWeb(clock)
    web.osv.put("GHSA-1", ("npm", "Left-Pad", "1"), aliases=["CVE-2024-1000"])
    install("h1", "Debian:12", _npm("Left-Pad", "1"))
    OsvFeed(repo, clock, web, FakeTimer(clock)).sync(lambda done, total: None)
    assert [row["cve_id"] for row in _client(repo, clock).get("/v1/vulnerabilities", headers=RD, params={"q": "left-pad"}).json()["items"]] == ["CVE-2024-1000"]


@pytest.mark.parametrize("path, status", [
    ("MAL-2024-7", 200), ("CVE-2024-1000", 200), ("RLSA-2024:1610", 200), ("RLSA-2024%3A1610", 200), ("CVE-2024-1", 404), ("GHSA-0000-0000-0000", 404),
    ("CVE", 422), ("CVE-2024-1000 ", 422), ("a-" + "b" * 31, 422), ("..%2f..%2fetc", 404),
])
def test_every_kind_of_number_has_a_page(listing, repo, path, status):
    repo.fill_vulnerabilities([{"cve_id": "RLSA-2024:1610", "description": "", "references": []}])
    response = listing.get(f"/v1/vulnerabilities/{path}", headers=RD)
    assert response.status_code == status, response.text
    if status == 200:
        assert response.json()["cve_id"] == path.replace("%3A", ":")


def test_existing_varchar64_feed_status_is_migrated_without_losing_rows(repo):
    engine = repo._engine
    old_version = json.dumps({"scope": "modified_window_120d", "window_start": "2026-01-01T00:00:00Z",
                              "window_end": "2026-01-02T00:00:00Z", "start_index": 200, "synced": 200,
                              "total_results": 201}, sort_keys=True)
    with engine.begin() as conn:
        conn.execute(text("DROP TABLE vulnerability_feed_status"))
        conn.execute(text("""CREATE TABLE vulnerability_feed_status (
            source VARCHAR(16) PRIMARY KEY NOT NULL,
            state VARCHAR(16) NOT NULL,
            last_success_at VARCHAR(32),
            last_attempt_at VARCHAR(32),
            last_error VARCHAR(500) NOT NULL DEFAULT '',
            data_version VARCHAR(64) NOT NULL DEFAULT '',
            records INTEGER NOT NULL DEFAULT 0
        )"""))
        conn.execute(text("""INSERT INTO vulnerability_feed_status
            (source,state,last_success_at,last_attempt_at,last_error,data_version,records)
            VALUES ('cisa_kev','partial',NULL,'2026-01-02T00:00:00Z','','{"scope":"legacy"}',200)"""))

    # 새 프로세스가 시작될 때 constructor migration을 반복 실행해도 안전해야 한다.
    from swinventory.server.repo.sql import SqlInventoryRepository
    SqlInventoryRepository(engine)
    SqlInventoryRepository(engine)

    columns = {column["name"]: column for column in inspect(engine).get_columns("vulnerability_feed_status")}
    assert {str(columns[name]["type"]) for name in ("data_version", "last_error")} == {"TEXT"}
    migrated = {row["source"]: row for row in repo.vulnerability_feed_status()}["cisa_kev"]     # 나머지 피드의 옛 상태는 m0100 이 지운다
    assert migrated["data_version"] == '{"scope":"legacy"}'
    assert migrated["last_attempt_at"] == "2026-01-02T00:00:00Z" and migrated["records"] == 200
    repo.record_vulnerability_feed("nvd", "partial", "2026-01-03T00:00:00Z", None, "",
                                   old_version, 200)
    row = {value["source"]: value for value in repo.vulnerability_feed_status()}["nvd"]
    assert row["state"] == "partial"
    assert row["last_attempt_at"] == "2026-01-03T00:00:00Z"
    assert row["data_version"] == old_version
    assert row["records"] == 200
