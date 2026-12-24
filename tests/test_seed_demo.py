from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from scripts.seed_demo import seed
from swinventory.server.app import ApiSettings, create_app
from swinventory.server.repo.sql import SqlInventoryRepository


def test_approval_demo_is_ready_for_scoped_requests_and_review(tmp_path):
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

        requester, admin = login("demo-request"), login("demo-policy")
        host_id = "design-workstation-01"
        assert client.get("/v1/software-request-scopes/me", headers=requester).json()["host_ids"] == [host_id]
        other_host = "engineering-workstation-02"
        for host, headers in ((host_id, requester), (host_id, admin), (other_host, admin)):
            rows = client.get(f"/v1/hosts/{host}/software-summary", headers=headers).json()["items"]
            by_name = {row["name"]: row for row in rows}
            assert by_name["7-Zip"]["approval_status"] == "active"
        assert client.get(f"/v1/hosts/{other_host}/software-summary", headers=requester).status_code == 404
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
