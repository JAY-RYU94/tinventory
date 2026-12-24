"""받은 자료의 조회와 설치 근거 기반 CVE 판정 계약."""
import json

from fastapi.testclient import TestClient
from sqlalchemy import inspect, text

from swinventory.common.models import PackageRecord
from swinventory.server.app import ApiSettings, create_app
from swinventory.server.feeds.sync import FeedSyncJob
from tests.server.conftest import make_snapshot
from tests.server.feed_fakes import FakeTimer, FakeWeb, cpe_match, unavailable
from tests.server.test_api import AD, ING, RD

PASSWORD = "vulnerability-test-password"
KEY = "vulnerability-test-key-" + "y" * 40


def _client(repo, clock):
    return TestClient(create_app(repo, ApiSettings(ingest_tokens=("ing-tok",), read_tokens=("read-tok",),
        admin_tokens=("adm-tok",)), clock=clock, env={"SWINV_JWT_SECRET": KEY}))


def _user(client, username, role):
    response = client.post("/v1/users", headers=AD,
        json={"username": username, "password": PASSWORD, "role": role})
    assert response.status_code == 201, response.text
    return response.json()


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
    kev = client.get("/v1/vulnerabilities", headers=RD, params={"kev": "true"})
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
    assert (confirmed["items"][0]["host_count"], confirmed["items"][0]["install_count"]) == (1, 1)
    detail = client.get("/v1/vulnerabilities/CVE-2026-4242", headers=RD).json()
    assert detail["configurations"][0]["nodes"][0]["cpeMatch"][0]["versionEndExcluding"] == "1.2.4"
    assert detail["matches"][0]["installations"][0]["host_id"] == "desk-1"
    assert detail["matches"][0]["installations"][0]["version"] == "1.2.3"
    scoped = client.get("/v1/vulnerabilities", headers=RD, params={"host": "desk-1"})
    assert scoped.status_code == 200 and scoped.json()["total"] == 1
    assert (scoped.json()["items"][0]["host_count"], scoped.json()["items"][0]["install_count"]) == (1, 1)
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
            VALUES ('nvd','partial',NULL,'2026-01-02T00:00:00Z','','{"scope":"legacy"}',200)"""))

    # 새 프로세스가 시작될 때 constructor migration을 반복 실행해도 안전해야 한다.
    from swinventory.server.repo.sql import SqlInventoryRepository
    SqlInventoryRepository(engine)
    SqlInventoryRepository(engine)

    columns = {column["name"]: column for column in inspect(engine).get_columns("vulnerability_feed_status")}
    if engine.dialect.name == "postgresql":
        assert columns["data_version"]["type"].__class__.__name__.lower() == "text"
    else:
        # SQLite 는 VARCHAR(n) 길이를 강제하지 않으므로 기존 테이블을 재작성하지 않는다.
        assert columns["data_version"]["type"].length == 64
    migrated = {row["source"]: row for row in repo.vulnerability_feed_status()}["nvd"]
    assert migrated["data_version"] == '{"scope":"legacy"}'
    assert migrated["last_attempt_at"] == "2026-01-02T00:00:00Z" and migrated["records"] == 200
    repo.record_vulnerability_feed("nvd", "partial", "2026-01-03T00:00:00Z", None, "",
                                   old_version, 200)
    row = {value["source"]: value for value in repo.vulnerability_feed_status()}["nvd"]
    assert row["state"] == "partial"
    assert row["last_attempt_at"] == "2026-01-03T00:00:00Z"
    assert row["data_version"] == old_version
    assert row["records"] == 200
