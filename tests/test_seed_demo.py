from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from scripts import demo
from scripts.seed_demo import seed
from swinventory.server.app import ApiSettings, create_app
from swinventory.server.cli import main as server_command
from swinventory.server.repo.sql import SqlInventoryRepository


@pytest.fixture
def demo_site(tmp_path):
    url = f"sqlite:///{tmp_path / 'demo.db'}"
    now = datetime.now(timezone.utc)
    passwords = {"demo-request": "demo-fixture-request-123", "demo-policy": "demo-fixture-policy-234"}
    assert seed(url, now, approval_passwords=passwords) == 30
    with pytest.raises(ValueError, match="빈 SQLite"):
        seed(url, now, approval_passwords=passwords)

    repo = SqlInventoryRepository.from_url(url)
    app = create_app(repo, ApiSettings(), clock=lambda: now, env={"SWINV_JWT_SECRET": "demo-fixture-signature-" + "x" * 32})
    with TestClient(app) as client:
        def login(username):
            response = client.post("/v1/auth/login", json={"username": username, "password": passwords[username]})
            assert response.status_code == 200
            return {"Authorization": "Bearer " + response.json()["access_token"]}

        yield client, login("demo-request"), login("demo-policy"), now


def test_approval_demo_is_ready_for_scoped_requests_and_review(demo_site):
    client, requester, admin, now = demo_site
    host_id = "design-workstation-01"
    assert client.get("/v1/software-request-scopes/me", headers=requester).json()["host_ids"] == [host_id]
    other_host = "engineering-workstation-02"
    for host, headers in ((host_id, requester), (host_id, admin), (other_host, admin)):
        rows = client.get(f"/v1/hosts/{host}/software-summary", headers=headers).json()["items"]
        by_name = {row["name"]: row for row in rows}
        assert by_name["7-Zip"]["approval_status"] == "active"
    assert client.get(f"/v1/hosts/{other_host}/software-summary", headers=requester).status_code == 404
    unapproved = client.get("/v1/software-approvals/unapproved", params={"page_size": 200}, headers=admin).json()["items"]
    assert {row["name"] for row in unapproved} == {"DBeaver Community", "draw.io Desktop", "Notepad++"}, "OS 패키지는 승인 대상이 아니다"
    pending = client.get("/v1/software-request-batches", params={"scope": "pending"}, headers=admin).json()["items"]
    assert len(pending) == 1 and pending[0]["host"]["host_id"] == host_id
    batch_path = f"/v1/software-request-batches/{pending[0]['id']}"
    item = client.get(batch_path, headers=admin).json()["items"][0]
    reviewer = client.get("/v1/auth/me", headers=admin).json()["user_id"]
    assigned = client.post(f"{batch_path}/actions", headers=admin, json={"action": "assign", "assignee_id": reviewer,
        "due_at": (now + timedelta(days=1)).isoformat(), "items": [{"request_id": item["id"], "expected_revision": item["revision"]}]})
    assert assigned.status_code == 200
    revision = assigned.json()["items"][0]["revision"]
    approved = client.post(f"{batch_path}/actions", headers=admin, json={"action": "approve", "reason": "데모 검토를 완료했습니다.",
        "approval_until": (now + timedelta(days=30)).isoformat(), "items": [{"request_id": item["id"], "expected_revision": revision}]})
    assert approved.status_code == 200 and approved.json()["items"][0]["status"] == "approved"
    items = [dict(source="win_registry", name="DBeaver Community", arch="x64", version="24.3.0"),
             dict(source="win_registry", name="draw.io Desktop", arch="x64", version="24.7.8")]
    result = client.post("/v1/software-request-batches", headers=requester,
                         json={"host_id": host_id, "items": items, "mode": "individual", "purpose": "데모 승인 플로우를 확인합니다."})
    assert result.status_code == 201 and len(result.json()["batches"]) == 2


def test_demo_cves_follow_installed_versions_and_assigned_hosts(demo_site):
    client, requester, admin, _ = demo_site
    path = "/v1/vulnerabilities"

    def samples(viewer):
        result = client.get(path, params={"q": "CVE-0000-", "impact": "affected"}, headers=viewer).raise_for_status().json()
        return {item["cve_id"]: (item["confirmed_host_count"], item["needs_review_host_count"]) for item in result["items"]}

    assert samples(admin) == {"CVE-0000-0001": (2, 0), "CVE-0000-0002": (8, 0), "CVE-0000-0003": (8, 0),
                              "CVE-0000-0004": (13, 8), "CVE-0000-0005": (2, 0), "CVE-0000-0006": (0, 1)}
    assert samples(requester) == {"CVE-0000-0001": (1, 0), "CVE-0000-0005": (1, 0), "CVE-0000-0006": (0, 1)}
    windows = client.get(f"{path}/CVE-0000-0001", headers=requester).raise_for_status().json()
    assert windows["description"].startswith("[가상 데모]") and windows["nvd_fetched_at"] is None
    assert {(match["name"], row["version"], row["hostname"]) for match in windows["matches"] for row in match["observed_installations"]} == {
        ("DBeaver Community", "24.3.0", "design-ws-01.demo"), ("draw.io Desktop", "24.7.8", "design-ws-01.demo")}
    assert client.get(f"{path}/CVE-0000-0003", headers=requester).status_code == 404
    kernel = client.get(f"{path}/CVE-0000-0003", headers=admin).raise_for_status().json()["matches"][0]
    confirmed = [row for row in kernel["observed_installations"] if row["impact_status"] == "confirmed"]
    assert {row["is_running_kernel"] for row in confirmed} == {True, False, None}
    assert {row["version"] for row in confirmed} == {"5.14.0-362.8.1.el9_3"}
    installed = client.get("/v1/hosts/design-workstation-01/software-summary", headers=requester).json()["items"]
    assert {row["name"]: row["impact_status"] for row in installed} == {
        "DBeaver Community": "confirmed", "draw.io Desktop": "confirmed", "7-Zip": "confirmed", "Notepad++": "needs_review"}
    # 가상 취약점만 있는 데모에서 나머지 배포판 패키지가 판정을 기다리는 것으로 보이지 않는다
    assert client.get("/v1/overview", headers=admin).json()["vulnerability_summary"]["pending_host_count"] == 0


def test_demo_server_starts_with_fresh_credentials_and_cleans_up(monkeypatch, capsys):
    """make demo — 서버의 설정 검사를 통과해야 하고, 터미널에 보여 준 비밀번호와 토큰으로 바로 쓸 수 있어야 한다."""
    monkeypatch.setenv("SWINV_DB_URL", "sqlite:////nonexistent/production.db")      # 바깥 환경의 설정은 섞이지 않는다
    seen = []

    def serve(argv, *, env):
        def check(app, **options):
            printed = capsys.readouterr().out
            with TestClient(app) as client:
                for name in ("demo-request", "demo-policy"):
                    password = next(line.split(" / ")[1] for line in printed.splitlines() if name in line)
                    assert client.post("/v1/auth/login", json={"username": name, "password": password}).status_code == 200
                token = next(line.split(": ")[1] for line in printed.splitlines() if "토큰" in line)
                reader = {"Authorization": f"Bearer {token}"}
                assert client.get("/v1/overview", headers=reader).json()["host_count"] == 30
                assert client.get("/v1/enrollment", headers=reader).status_code == 200    # 데모의 주소는 http 라 그대로는 설치 명령을 만들지 못한다
            seen.append((options["host"], options["port"], env["SWINV_SECRET_FILE"], token))
        return server_command(argv, env=env, run=check)

    assert demo.main(["--port", "8123"], serve=serve) == 0
    assert demo.main([], serve=serve) == 0
    (host, port, key_file, first), (_, _, _, second) = seen
    assert (host, port) == ("127.0.0.1", 8123)
    assert not Path(key_file).parent.exists()
    assert first != second
