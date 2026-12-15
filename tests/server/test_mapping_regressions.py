"""격리된 테스트 DB와 가상 피드 기반 회귀 테스트."""
from dataclasses import replace
from datetime import datetime, timedelta

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import delete, select, text

from swinventory.common.models import OsInfo, PackageRecord
from swinventory.server.accounts import Accounts
from swinventory.server.ai.facts import build_action_facts, build_facts
from swinventory.server.policy import KernelPolicy
from swinventory.server.repo import schema as S
from swinventory.server.repo.base import ADMIN_TOKEN_ACTOR_ID
from swinventory.server.app import ApiSettings, create_app
from swinventory.server.repo.sql import SqlInventoryRepository
from swinventory.server.secrets import SecretBox
from swinventory.server.services.ingest import IngestService
from swinventory.server.timeutil import normalize_ts
from swinventory.server.vulnerabilities import VulnerabilityFeedService
from tests.server.conftest import Clock, make_snapshot
from tests.server.test_vulnerabilities import FakeFetcher, KEY, _nvd, _session, _user

CVE = "CVE-2999-9001"
SECOND = "CVE-2999-9002"


class SampleFeed(FakeFetcher):
    """가상 Ubuntu 배포판의 버전 1, 2에만 공지를 반환한다."""

    def __init__(self):
        windows = _nvd("CVE-2999-9010")
        windows["cve"]["configurations"] = [{"nodes": [{"cpeMatch": [{
            "criteria": "cpe:2.3:o:microsoft:windows_11:*:*:*:*:*:*:*:*",
            "vulnerable": True,
        }]}]}]
        super().__init__(cves=[windows])
        self.ids = [CVE]

    def post_json(self, url, payload, **kwargs):
        # 구형 에이전트의 바이너리에 원본 후보가 두 개이며 하나에만 공지가 있다.
        if "binary_names" in payload:
            return {"results": [{"source_names": ["sample-source", "other"]} for _ in payload["binary_names"]]}
        results = []
        for query in payload["queries"]:
            match = (query["package"]["ecosystem"].startswith("Ubuntu:") and query["version"] in {"1", "2"}
                     and query["package"]["name"] != "other")
            results.append({"vulns": [{"id": value} for value in self.ids]} if match else {})
        return {"results": results}


@pytest.fixture
def store(repo):
    box = SecretBox(Fernet.generate_key())
    if repo._engine.dialect.name == "sqlite":
        repo = SqlInventoryRepository(repo._engine, secret_box=box)
    yield repo, Clock(), box
    repo._engine.dispose()


def client_for(store):
    repo, clock, box = store
    return TestClient(create_app(repo, ApiSettings(admin_tokens=("adm-tok",)), clock=clock,
                                 secret_box=box, env={"SWINV_JWT_SECRET": KEY}), raise_server_exceptions=False)


def install(store, host, version, ubuntu=True, *, legacy=False):
    repo, clock, _ = store
    os_info = OsInfo("debian", "Ubuntu 22.04", "22.04") if ubuntu else OsInfo("debian", "Debian 12", "12")
    package = PackageRecord("dpkg", "sample", version, "amd64", "" if legacy else "sample-source", version, "os")
    snap = make_snapshot(host_id=host, hostname=host, packages=[package])
    IngestService(repo, clock).ingest(replace(snap, os=os_info))


def prepared_feed(store):
    # 다른 사례에서는 최초 기동 시 작성 주체가 없는 문제를 분리한다.
    repo, clock, box = store
    accounts = Accounts(repo, clock, lambda: box, {"SWINV_JWT_SECRET": KEY})
    with repo.auth_lock():
        accounts.ensure_admin_token_actor(normalize_ts(clock()))
    return VulnerabilityFeedService(repo, clock, SampleFeed())


def test_first_admin_sync_persists_nonempty_results(store, monkeypatch):
    repo, clock, _ = store
    install(store, "sample-linux", "1")
    win = make_snapshot(host_id="sample-win", hostname="sample-win", kernel="10.0.99999.1", sources=[])
    IngestService(repo, clock).ingest(replace(win, os=OsInfo("windows", "Windows 11 Test", "SAMPLE")))
    monkeypatch.setattr("swinventory.server.vulnerabilities.HttpxJsonFetcher", SampleFeed)
    with client_for(store) as client:
        _user(client, "test-admin", "admin")
        result = client.post("/v1/vulnerabilities/sync", headers=_session(client, "test-admin"))
        assert result.status_code == 200
        state = {row["source"]: row["state"] for row in result.json()["feeds"]}
        assert state["osv"] == state["nvd_cpe"] == "ok", state
        assert repo.vulnerability_overview()["confirmed_cve_count"] == 2


def test_nvd_time_ranges_have_no_gap_after_pagination(store):
    repo, clock, _ = store
    feed = FakeFetcher(cves=[_nvd(f"CVE-2999-{i}") for i in range(3000, 3201)])
    service = VulnerabilityFeedService(repo, clock, feed)
    assert service.sync_nvd_page()["state"] == "partial"
    clock.advance(hours=6)
    assert service.sync_nvd_page()["state"] == "ok"
    clock.advance(hours=1)
    service.sync_nvd_page()
    end = datetime.fromisoformat(feed.calls[0][1]["lastModEndDate"])
    start = datetime.fromisoformat(feed.calls[2][1]["lastModStartDate"])
    assert start <= end


def test_new_distribution_must_not_inherit_another_distributions_confirmation(store):
    repo, clock, _ = store
    service = prepared_feed(store)
    install(store, "ubuntu", "2")
    assert service.sync_automated_matches()["records"] == 1
    install(store, "debian", "2", ubuntu=False)
    row = repo.host_software_summary("debian", normalize_ts(clock()))[0]
    assert row["impact_status"] == "not_assessed"


def test_version_specific_review_does_not_expand_to_unrelated_versions(store):
    repo, clock, _ = store
    service = prepared_feed(store)
    install(store, "a", "2", legacy=True)
    install(store, "b", "2", ubuntu=False)
    install(store, "c", "3", ubuntu=False)
    assert service.sync_automated_matches()["records"] == 1
    assert repo.host_software_summary("c", normalize_ts(clock()))[0]["impact_status"] == "no_observed_match"


def test_host_counts_match_detail_for_one_installation(store):
    repo, _, _ = store
    service = prepared_feed(store)
    install(store, "a", "1")
    install(store, "b", "2", legacy=True)
    install(store, "c", "2", ubuntu=False)
    assert service.sync_automated_matches()["records"] == 1
    assert repo.vulnerability_overview()["needs_review_cve_count"] == 1
    assert repo.list_vulnerabilities(impact_status="needs_review")[0] == 1
    row = repo.list_vulnerabilities(host_id="b")[1][0]
    observed = repo.vulnerability_detail(CVE)["matches"][0]["observed_installations"]
    for status in ("confirmed", "needs_review", "no_observed_match", "not_affected"):
        expected = len({r["host_id"] for r in observed if r["host_id"] == "b" and r["impact_status"] == status})
        assert row[f"{status}_host_count"] == expected, status


def test_osv_evidence_is_specific_to_the_cve(store):
    repo, _, _ = store
    service = prepared_feed(store)
    install(store, "a", "1")
    service.fetcher.ids = [CVE, SECOND]
    assert service.sync_automated_matches()["records"] == 2
    evidence = repo.vulnerability_detail(CVE)["matches"][0]["evidence"]
    assert CVE in evidence and SECOND not in evidence


def test_previous_edit_cannot_replace_changed_feed_evidence(store):
    repo, clock, _ = store
    service = prepared_feed(store)
    install(store, "a", "1")
    assert service.sync_automated_matches()["records"] == 1
    old = repo.vulnerability_detail(CVE)["matches"][0]
    clock.advance(hours=1)
    install(store, "b", "2")
    assert service.sync_automated_matches()["records"] == 1
    new = repo.vulnerability_detail(CVE)["matches"][0]
    assert new["affected_versions"] != old["affected_versions"]
    with client_for(store) as client:
        _user(client, "test-admin", "admin")
        result = client.put("/v1/vulnerabilities/matches", headers=_session(client, "test-admin"), json={
            "cve_id": CVE, "source": "dpkg", "name": "sample", "arch": "amd64",
            "status": "not_affected", "evidence": "이전 화면에서 읽은 시험 자료입니다.",
            "expected_revision": old["revision"],
        })
        assert result.status_code == 409, (old["revision"], new["revision"], result.status_code)


def test_existing_user_can_become_a_requester(store):
    with client_for(store) as client:
        _user(client, "test-admin", "admin")
        reader = _user(client, "sample-reader", "read")
        result = client.patch("/v1/users/" + reader["id"], headers=_session(client, "test-admin"),
                              json={"role": "request"})
        assert result.status_code == 200
        assert result.json()["role"] == "request"


def test_deleting_a_scoped_host_has_a_defined_result(store):
    install(store, "test-host", "1")
    with client_for(store) as client:
        _user(client, "test-admin", "admin")
        requester = _user(client, "sample-requester", "request")
        admin = _session(client, "test-admin")
        result = client.put("/v1/software-request-scopes/" + requester["id"], headers=admin,
                            json={"host_ids": ["test-host"]})
        assert result.status_code == 200
        deleted = client.delete("/v1/hosts/test-host", headers=admin)
        assert deleted.status_code == 409
        assert "신청" in deleted.json()["detail"]
        install(store, "other", "1")
        repo, clock, _ = store
        result = repo.prune(hosts_before=normalize_ts(clock() + timedelta(days=1)))
        assert result["hosts"] == result["hosts_skipped"] == 1
        assert [row["host_id"] for row in repo.list_hosts()] == ["test-host"]


def test_only_observed_versions_are_manually_excluded(store):
    repo, clock, _ = store
    feed = prepared_feed(store)
    install(store, "old", "1")
    feed.sync_automated_matches()
    current = repo.vulnerability_detail(CVE)["matches"][0]
    repo.update_vulnerability_match(CVE, "dpkg", "sample", "amd64", {
        "status": "not_affected", "evidence": "버전 1에 대해 공급 업체 확인", "conditions": "",
        "affected_versions": [],
    }, ADMIN_TOKEN_ACTOR_ID, normalize_ts(clock()), current["revision"])
    install(store, "new", "2")
    assert repo.list_vulnerabilities(host_id="new")[1][0]["impact_status"] == "not_assessed"
    assert feed.sync_automated_matches()["state"] == "ok"
    assert repo.list_vulnerabilities(host_id="old")[1][0]["impact_status"] == "not_affected"
    assert repo.list_vulnerabilities(host_id="new")[1][0]["impact_status"] == "confirmed"
    match = repo.vulnerability_detail(CVE)["matches"][0]
    assert match["not_affected_versions"] == ["1"]
    assert {i["version"]: i["match_source"] for i in match["observed_installations"]} == {"1": "manual", "2": "osv"}


def test_failed_refresh_keeps_state_and_empty_success_clears_only_auto_results(store, monkeypatch):
    repo, _, _ = store
    service = prepared_feed(store)
    install(store, "a", "1")
    assert service.sync_automated_matches()["records"] == 1
    revision = repo.vulnerability_detail(CVE)["matches"][0]["revision"]
    with monkeypatch.context() as patch:
        patch.setattr(service.fetcher, "post_json", lambda *args, **kwargs: {"results": []})
        assert service.sync_automated_matches()["state"] == "failed"
    assert repo.vulnerability_overview()["confirmed_cve_count"] == 1
    service.fetcher.ids = []
    assert service.sync_automated_matches()["records"] == 0
    assert repo.vulnerability_overview()["confirmed_cve_count"] == 0
    service.fetcher.ids = [CVE]
    assert service.sync_automated_matches()["records"] == 1
    assert repo.vulnerability_detail(CVE)["matches"][0]["revision"] > revision


def test_continuation_skips_successful_unrelated_feeds(store):
    service = prepared_feed(store)
    service.fetcher.cves = [_nvd(f"CVE-2999-{i}") for i in range(3000, 3201)]
    service.fetcher.total = 201
    first = service.sync()["feeds"]
    assert [r["state"] for r in first] == ["ok", "partial", "ok", "ok"]
    second = service.sync()["feeds"]
    assert [r["source"] for r in second] == ["nvd", "nvd_cpe"]
    assert second[0]["state"] == "ok"


def test_cve_sort_precedes_pagination_and_score_is_numeric(store):
    repo, clock, _ = store
    data = []
    for index in range(51):
        row = VulnerabilityFeedService._nvd_row(_nvd(f"CVE-2999-{3000 + index}"))
        row["cvss_score"] = "10.0" if index == 50 else "9.8"
        data.append(row)
    repo.upsert_nvd_vulnerabilities(data, normalize_ts(clock()))
    total, rows = repo.list_vulnerabilities(sort="score", direction="desc", limit=2)
    assert total == 51
    assert [row["cve_id"] for row in rows] == ["CVE-2999-3050", "CVE-2999-3000"]
    assert repo.list_vulnerabilities(sort="score", direction="desc", offset=50)[1][0]["cve_id"] == "CVE-2999-3049"


def test_review_totals_exceed_display_limit(store):
    repo, clock, _ = store
    service = prepared_feed(store)
    install(store, "a", "1", legacy=True)
    install(store, "b", "1", ubuntu=False)
    service.fetcher.ids = [f"CVE-2999-{i}" for i in range(5000, 5012)]
    assert service.sync_automated_matches()["records"] == 12
    facts = build_facts(repo, KernelPolicy(), now=clock(), stale_after_hours=48)
    summary = facts["vulnerabilities"]
    assert summary["needs_review_count"] == 12
    assert len(summary["needs_review"]) == 10 and summary["needs_review_truncated"]
    item = next(item for item in build_action_facts(facts)["action_items"] if item["type"] == "cve_impact_review")
    assert item["count"] == 12 and item["count_label"] == "CVE"


def test_late_snapshot_is_stale_across_views(store):
    repo, clock, _ = store
    clock.advance(days=5)
    install(store, "late", "1")
    with client_for(store) as client:
        admin = {"Authorization": "Bearer adm-tok"}
        assert client.get("/v1/hosts", headers=admin).json()[0]["status"] == "stale"
        detail = client.get("/v1/hosts/late", headers=admin).json()
        assert detail["host"]["status"] == "stale"
        assert all(row["stale"] for row in detail["source_freshness"])
        assert client.get("/v1/overview", headers=admin).json()["stale_count"] == 1
    assert build_facts(repo, KernelPolicy(), now=clock(), stale_after_hours=48)["totals"]["stale"] == 1


def test_csv_import_reads_the_book_once_and_checks_references_inside_batch(store, monkeypatch):
    repo, _, _ = store
    calls = []
    read = repo.list_assets

    def measured():
        calls.append(True)
        return read()

    monkeypatch.setattr(repo, "list_assets", measured)
    with client_for(store) as client:
        headers = {"Authorization": "Bearer adm-tok"}
        rows = [{"asset_no": f"P-{i}", "kind": "physical"} for i in range(200)]
        rows.insert(0, {"asset_no": "VM", "kind": "virtual", "parent_asset_no": "p-100"})
        result = client.post("/v1/assets/import", headers=headers, json={"mode": "insert", "rows": rows})
        assert result.status_code == 200 and len(calls) == 1
        by_no = {row["asset_no"]: row for row in read()}
        assert by_no["VM"]["parent_asset_id"] == by_no["P-100"]["id"]
        install(store, "a", "1")
        conflict = [{"asset_no": f"A-{n}", "kind": "physical", "host_id": "a"} for n in (1, 2)]
        assert client.post("/v1/assets/import", headers=headers, json={"mode": "insert", "rows": conflict}).status_code == 409
        assert len(read()) == 201


def test_version_migration_is_idempotent_and_does_not_expand_old_exclusions(store):
    repo, clock, _ = store
    service = prepared_feed(store)
    install(store, "a", "1")
    service.sync_automated_matches()
    with repo._engine.begin() as conn:
        conn.execute(delete(S.app_settings).where(S.app_settings.c.key == "migration_manual_versions_v1"))
        conn.execute(delete(S.vulnerability_match_versions))
        conn.execute(delete(S.vulnerability_contexts))
        conn.execute(text("UPDATE vulnerability_product_matches SET match_source='manual', status='not_affected'"))
    repo._migrate(repo._engine)
    install(store, "b", "2")
    repo._migrate(repo._engine)
    with repo._engine.connect() as conn:
        assert conn.scalars(select(S.vulnerability_match_versions.c.version)).all() == ["1"]
    assert repo.host_software_summary("b", normalize_ts(clock()))[0]["impact_status"] == "not_assessed"


def test_concurrent_sync_is_rejected_and_lock_is_released(store):
    repo, _, _ = store
    with repo.vulnerability_sync_lock() as first:
        assert first
        with repo.vulnerability_sync_lock() as second:
            assert not second
        if repo._engine.dialect.name == "postgresql":
            with SqlInventoryRepository(repo._engine).vulnerability_sync_lock() as replica:
                assert not replica
    with repo.vulnerability_sync_lock() as later:
        assert later


def test_large_encryption_migration_preserves_values_after_restart(tmp_path):
    url = f"sqlite:///{tmp_path / 'legacy.db'}"
    legacy = SqlInventoryRepository.from_url(url)
    with legacy._engine.begin() as conn:
        conn.execute(S.assets.insert(), [
            dict(asset_no=f"A-{i}", asset_no_key=f"a-{i}", kind="physical", hostname=f"server-{i}",
                 created_at=normalize_ts(Clock()()), updated_at=normalize_ts(Clock()())) for i in range(530)])
    legacy._engine.dispose()
    key = SecretBox(Fernet.generate_key())
    for _ in range(2):
        migrated = SqlInventoryRepository.from_url(url, secret_box=key)
        assert [r["asset_no"] for r in migrated.list_assets()] == [f"A-{i}" for i in range(530)]
        with migrated._engine.connect() as conn:
            assert conn.scalar(text("SELECT count(*) FROM assets WHERE asset_no LIKE 'swinventory:data:v1:%'")) == 530
        migrated._engine.dispose()


def test_approval_batch_respects_host_environment(store):
    repo, clock, _ = store
    service = prepared_feed(store)
    install(store, "a", "1")
    assert service.sync_automated_matches()["records"] == 1
    install(store, "b", "1", ubuntu=False)
    with client_for(store) as client:
        _user(client, "sample-admin", "admin")
        admin = _session(client, "sample-admin")
        product = {"source": "dpkg", "name": "sample", "arch": "amd64"}
        saved = client.put("/v1/software-products/classification", headers=admin, json={
            **product, "product_name": "Sample", "category": "business_app", "publisher": "Local",
            "evidence": "시험용 설치 제품을 개별 확인했습니다.",
        })
        assert saved.status_code == 200, saved.text
        path = "/v1/software-request-batches"
        for host, expected in (("a", "confirmed"), ("b", "not_assessed")):
            result = client.post(path, headers=admin, json={
                "host_id": host, "items": [{**product, "version": "1"}], "purpose": "시험용 업무 환경 검증에 사용합니다.",
            })
            assert result.status_code == 201, result.text
            item = result.json()["items"][0]
            assert item["security_impact"]["status"] == item["impact_cves"][0]["impact_status"] == expected
            assert repo.host_software_summary(host, normalize_ts(clock()))[0]["impact_status"] == expected
        for host, expected in (("a", "confirmed"), ("b", "not_assessed")):
            matches = client.get(path, headers=admin, params={"security_impact": expected}).json()
            assert [item["host_id"] for item in matches["items"]] == [host]
            assert repo.list_software_requests(security_impact=expected)[0] == 1
