"""피드의 답과 사람의 판정이 서로를 덮거나 다른 버전·배포판으로 번지지 않는지, 옛 DB 를 올려도 그런지 본다."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, insert, inspect, select, text

from swinventory.common.models import PackageRecord
from swinventory.server.app import ApiSettings, create_app
from swinventory.server.feeds.osv import OsvFeed
from swinventory.server.repo import schema as S
from swinventory.server.repo.migrations import MIGRATIONS
from swinventory.server.repo.migrations.m0600_package_origins import DropInstallationContexts, JudgeEachOrigin, KeepJudgedVersions
from tests.server.access import STATIC, bearer, create_user, session
from tests.server.feed_fakes import FakeTimer, FakeWeb, unavailable

CVE, SECOND = "CVE-2999-9001", "CVE-2999-9002"
AT = "2026-11-05T00:00:00.000000Z"
READ = bearer(STATIC["read"])


@pytest.fixture
def web(clock):
    """소스 sample-source 의 버전 1, 2 가 취약하다. 바이너리 sample 은 소스 둘에서 나온다."""
    web = FakeWeb(clock)
    web.osv.sources["sample"] = ["sample-source", "other"]
    web.osv.put(CVE, *(("Ubuntu:22.04:LTS", "sample-source", version) for version in ("1", "2")))
    return web


@pytest.fixture
def sync(repo, clock, web):
    return lambda: OsvFeed(repo, clock, web, FakeTimer(clock)).sync(lambda done, total: None)


@pytest.fixture
def client(repo, clock):
    settings = ApiSettings(ingest_tokens=(STATIC["ingest"],), read_tokens=(STATIC["read"],), admin_tokens=(STATIC["admin"],))
    return TestClient(create_app(repo, settings, clock=clock, env={"SWINV_JWT_SECRET": "k" * 40}))


@pytest.fixture
def admin(client):
    create_user(client, "match-admin", "admin")
    return session(client, "match-admin")


def put(install, host, version, system="Ubuntu:22.04:LTS", *, legacy=False):
    install(host, system, PackageRecord("dpkg", "sample", version, "amd64", "" if legacy else "sample-source", "" if legacy else version, "os"))


def on(repo, host):
    return repo.host_software_summary(host, AT)[0]["impact_status"]


def match(repo, cve_id=CVE):
    return repo.vulnerability_detail(cve_id)["matches"][0]


def decide(client, admin, seen, **values):
    return client.put("/v1/vulnerabilities/matches", headers=admin, json={
        **{key: seen[key] for key in ("cve_id", "source", "name", "arch")}, "conditions": "", "evidence": "공급 업체 확인", "expected_revision": seen["revision"], **values})


def test_new_distribution_must_not_inherit_another_distributions_confirmation(repo, install, sync):
    put(install, "ubuntu", "2")
    assert sync().records == 1
    put(install, "debian", "2", "Debian:12")
    assert on(repo, "debian") == "pending", "묻지 않은 것은 걸린 것이 없는 것도, 판정할 수 없는 것도 아니다"


def test_version_specific_review_does_not_expand_to_unrelated_versions(repo, install, sync):
    put(install, "a", "2", legacy=True), put(install, "b", "2", "Debian:12"), put(install, "c", "3", "Debian:12")
    assert sync().records == 1
    assert (on(repo, "a"), on(repo, "b"), on(repo, "c")) == ("needs_review", "no_observed_match", "no_observed_match")


def test_host_counts_match_detail_for_one_installation(repo, install, sync):
    put(install, "a", "1"), put(install, "b", "2", legacy=True), put(install, "c", "2", "Debian:12")
    assert sync().records == 1
    assert repo.vulnerability_overview()["needs_review_cve_count"] == 1
    assert repo.list_vulnerabilities(impact_status="needs_review")[0] == 1 and repo.list_vulnerabilities(impact_status="confirmed")[0] == 1
    [row] = repo.list_vulnerabilities(host_id="b")[1]
    [everywhere] = repo.list_vulnerabilities()[1]
    observed = match(repo)["observed_installations"]
    for status in ("confirmed", "needs_review", "pending", "no_observed_match", "not_affected", "not_assessed"):
        assert row[f"{status}_host_count"] == len({r["host_id"] for r in observed if r["host_id"] == "b" and r["impact_status"] == status}), status
        assert everywhere[f"{status}_host_count"] == len({r["host_id"] for r in observed if r["impact_status"] == status}), status


def test_osv_evidence_is_specific_to_the_cve(repo, web, install, sync):
    put(install, "a", "1")
    web.osv.put(SECOND, ("Ubuntu:22.04:LTS", "sample-source", "1"))
    assert sync().records == 2
    assert CVE in match(repo)["evidence"] and SECOND not in match(repo)["evidence"]
    assert match(repo)["observed_installations"][0]["advisories"] == CVE


def test_previous_edit_cannot_replace_changed_feed_evidence(repo, client, admin, install, sync):
    put(install, "a", "1")
    sync()
    old = match(repo)
    put(install, "b", "2")
    sync()
    assert match(repo)["affected_versions"] != old["affected_versions"]
    assert decide(client, admin, old, status="not_affected").status_code == 409


def test_only_observed_versions_are_manually_excluded(repo, client, admin, install, sync):
    put(install, "old", "1")
    sync()
    assert decide(client, admin, match(repo), status="not_affected", evidence="버전 1에 대해 공급 업체 확인").status_code == 200
    put(install, "new", "2")
    assert on(repo, "new") == "pending"
    assert sync().state == "ok"
    assert (on(repo, "old"), on(repo, "new")) == ("not_affected", "confirmed")
    seen = match(repo)
    assert seen["not_affected_versions"] == ["1"] and {i["version"]: i["match_source"] for i in seen["observed_installations"]} == {"1": "manual", "2": "osv"}


def test_failed_refresh_keeps_state_and_empty_success_clears_only_auto_results(repo, web, clock, install, sync):
    put(install, "a", "1")
    sync()
    revision = match(repo)["revision"]
    clock.advance(hours=1)
    web.down["api.osv.dev"] = unavailable("api.osv.dev")
    assert sync().state == "failed"
    web.down.clear()
    assert repo.vulnerability_overview()["confirmed_cve_count"] == 1
    web.osv.advisories.clear(), web.osv.affected.clear()
    clock.advance(hours=1)
    assert sync().records == 0 and repo.vulnerability_overview()["confirmed_cve_count"] == 0
    web.osv.put(CVE, ("Ubuntu:22.04:LTS", "sample-source", "1"), modified="2026-11-05T03:00:00Z")
    clock.advance(hours=1)
    assert sync().records == 1 and match(repo)["revision"] == revision, "번호가 아니라 보던 판정의 지문이라, 같은 판정으로 돌아오면 같다"


def test_cve_sort_precedes_pagination_and_score_is_numeric(repo):
    repo.upsert_nvd_vulnerabilities([{"cve_id": f"CVE-2999-{3000 + n}", "description": "", "published_at": None, "modified_at": None, "cvss_score": 10.0 if n == 50 else 9.8,
                                      "cvss_severity": "CRITICAL", "cvss_metrics": {}, "nvd_status": "Analyzed", "references": [], "configurations": []} for n in range(51)], AT)
    total, rows = repo.list_vulnerabilities(sort="score", direction="desc", limit=2)
    assert total == 51 and [row["cve_id"] for row in rows] == ["CVE-2999-3050", "CVE-2999-3000"]
    assert repo.list_vulnerabilities(sort="score", direction="desc", offset=50)[1][0]["cve_id"] == "CVE-2999-3049"


def test_version_migration_is_idempotent_and_does_not_expand_old_exclusions(repo, web, client, admin, install, sync):
    """버전을 적지 않던 때의 영향 없음은 그때 설치돼 있던 버전에만 남는다."""
    put(install, "a", "1")
    sync()
    assert decide(client, admin, match(repo), status="not_affected").status_code == 200
    with repo._engine.begin() as conn:
        conn.execute(delete(S.vulnerability_match_versions))
    for _ in range(2):
        with repo._engine.begin() as conn:
            KeepJudgedVersions().apply(conn)
        put(install, "b", "2")
        with repo._engine.connect() as conn:
            assert conn.execute(select(S.vulnerability_match_versions.c.version, S.vulnerability_match_versions.c.status)).all() == [("1", "not_affected")]
    sync()
    assert (on(repo, "a"), on(repo, "b")) == ("not_affected", "confirmed")


def test_the_origin_migration_asks_again_and_keeps_what_a_person_wrote(repo, clock, web, client, admin, install, sync):
    put(install, "a", "1")
    sync()
    assert decide(client, admin, match(repo), status="not_affected").status_code == 200
    with repo._engine.begin() as conn:  # 원본을 나누기 전의 구조로 되돌린다
        conn.execute(text("DELETE FROM vulnerability_findings"))
        conn.execute(text("ALTER TABLE vulnerability_lookups RENAME TO old_lookups"))
        conn.execute(text("""CREATE TABLE vulnerability_lookups (source VARCHAR(40) NOT NULL, name VARCHAR(512) NOT NULL, version VARCHAR(256) NOT NULL, ecosystem VARCHAR(96) NOT NULL,
            origin VARCHAR(96) DEFAULT '' NOT NULL, checked_at VARCHAR(32) NOT NULL, otherwise VARCHAR(20) NOT NULL, PRIMARY KEY (source, name, version, ecosystem))"""))
        conn.execute(text("DROP TABLE old_lookups"))
    for _ in range(2):
        with repo._engine.begin() as conn:
            JudgeEachOrigin().apply(conn)
    assert "osv" not in {row["source"] for row in repo.vulnerability_feed_status()}
    assert (on(repo, "a"), match(repo)["match_source"]) == ("not_affected", "manual")
    assert sync().records == 1 and match(repo)["feed"]["status"] == "affected_confirmed"
    assert [m.version for m in MIGRATIONS] == sorted({m.version for m in MIGRATIONS})


def test_a_database_from_main_keeps_its_own_version_limits(repo, web, client, admin, install, sync):
    """c9cdf51 은 버전을 이미 적어 두었다. 그 뒤에 버전이 없는 판정은 판정할 때 설치된 곳이 없던 것이다."""
    put(install, "a", "1")
    sync()
    assert decide(client, admin, match(repo), status="not_affected").status_code == 200
    with repo._engine.begin() as conn:
        conn.execute(delete(S.vulnerability_match_versions))
        conn.execute(text("CREATE TABLE vulnerability_contexts (id INTEGER)"))
        conn.execute(insert(S.app_settings).values(key="migration_manual_versions_v1", value="1", updated_at=AT))
    for _ in range(2):
        with repo._engine.begin() as conn:
            KeepJudgedVersions().apply(conn)
            DropInstallationContexts().apply(conn)
    assert on(repo, "a") == "confirmed"
    assert "vulnerability_contexts" not in inspect(repo._engine).get_table_names()


def test_a_note_about_every_server_is_not_shown_to_someone_who_sees_one(repo, client, admin, install, sync):
    put(install, "a", "1")
    put(install, "b", "2")
    sync()
    note = "b 서버의 담당자에게 직접 확인했습니다."
    saved = decide(client, admin, match(repo), status="affected_confirmed", affected_versions=["1"], not_affected_versions=["2"], evidence=note, conditions=note)
    assert saved.status_code == 200 and saved.json()["evidence"] == saved.json()["conditions"] == note, saved.text
    mine, = repo.visible_to(frozenset({"a"})).vulnerability_detail(CVE)["matches"]
    assert (mine["match_source"], mine["impact_status"], mine["affected_versions"], mine["not_affected_versions"]) == ("manual", "confirmed", ["1"], [])
    assert (mine["evidence"], mine["conditions"], mine["updated_by"], mine["updated_by_name"], mine["edit_count"]) == ("", "", None, None, None)


def test_a_note_on_the_automatic_judgement_gives_way_to_the_advisories(repo, client, admin, install, sync):
    put(install, "a", "1")
    sync()
    note = "모든 서버의 담당자에게 알렸습니다."
    assert decide(client, admin, match(repo), status="affected_confirmed", affected_versions=["1"], evidence=note).status_code == 200
    assert match(repo)["evidence"] == note and match(repo)["match_source"] == "osv"
    mine, = repo.visible_to(frozenset({"a"})).vulnerability_detail(CVE)["matches"]
    assert mine["edited"] is False and CVE in mine["evidence"]
