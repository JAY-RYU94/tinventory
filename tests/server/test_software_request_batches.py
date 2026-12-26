"""호스트별 소프트웨어 요청 묶음과 원자적 개별·일괄 결정을 검증한다."""
import pytest
from sqlalchemy import inspect, text
from fastapi.testclient import TestClient

from swinventory.common.models import PackageRecord
from swinventory.server.app import ApiSettings, create_app
from swinventory.server.repo.base import ConflictError
from swinventory.server.repo.schema import software_request_batches, software_requests
from swinventory.server.repo.sql import SqlInventoryRepository
from tests.server.access import create_user
from tests.server.conftest import make_snapshot
from tests.server.test_api import AD, ING, RD

PASSWORD = "batch-test-password-long"
JWT_KEY = "software-batch-test-key-" + "z" * 40


@pytest.fixture
def client(repo, clock):
    return TestClient(create_app(repo, ApiSettings(ingest_tokens=("ing-tok",), read_tokens=("read-tok",),
        admin_tokens=("adm-tok",)), clock=clock, env={"SWINV_JWT_SECRET": JWT_KEY}))


def _user(client, username: str, role: str) -> dict:
    return create_user(client, username, role, password=PASSWORD, admin="adm-tok")


def _login(client, username: str) -> dict:
    response = client.post("/v1/auth/login", json={"username": username, "password": PASSWORD})
    assert response.status_code == 200, response.text
    return {"Authorization": "Bearer " + response.json()["access_token"]}


def _seed(client):
    for host_id in ("host-a", "host-b"):
        response = client.post("/v1/ingest", headers=ING, json=make_snapshot(host_id=host_id,
            hostname=f"{host_id}.example", packages=[
                PackageRecord("dpkg", "CorpDesk", "1.2.3", "amd64"),
                PackageRecord("dpkg", "CorpNotes", "4.5", "amd64"),
                PackageRecord("dpkg", "CorpWrite", "9.0", "amd64"),
                PackageRecord("dpkg", "CorpMail", "3.1", "amd64"),
                PackageRecord("dpkg", "libengine-dev", "2.0", "amd64"),
            ]).to_dict())
        assert response.status_code == 200, response.text


def _classify(client, admin, name: str, category: str = "business_app"):
    existing = client.get("/v1/software-products", headers=admin, params={"q": name}).json()["items"]
    current = next((row for row in existing if row["name"] == name and row["source"] == "dpkg"), None)
    values = {
        "source": "dpkg", "name": name, "arch": "amd64", "category": category,
        "product_name": name, "publisher": "Example", "evidence": "제품과 사용 범위를 확인했습니다.",
    }
    if current:
        values["expected_revision"] = current["revision"]
    response = client.put("/v1/software-products/classification", headers=admin, json=values)
    assert response.status_code == 200, response.text


def _batch_body(host_id="host-a", items=None):
    return {"host_id": host_id, "items": items or [
        {"source": "dpkg", "name": "CorpDesk", "arch": "amd64", "version": "1.2.3"},
        {"source": "dpkg", "name": "CorpNotes", "arch": "amd64", "version": "4.5"},
    ], "purpose": "고객 문서 작성과 내부 업무에 사용합니다."}


def _product(item):
    return {key: item[key] for key in ("source", "name", "arch")}


def _setup(client):
    _seed(client)
    admin_user = _user(client, "batch-admin", "admin")
    requester = _user(client, "batch-requester", "request")
    admin, request_headers = _login(client, "batch-admin"), _login(client, "batch-requester")
    for name in ("CorpDesk", "CorpNotes", "CorpWrite", "CorpMail"):
        _classify(client, admin, name)
    assert client.put(f"/v1/software-request-scopes/{requester['id']}", headers=admin,
        json={"host_ids": ["host-a"]}).status_code == 200
    return admin_user, requester, admin, request_headers


def test_admin_personal_submission_uses_own_identity_on_any_host(client):
    admin_user, _, admin, requester = _setup(client)
    endpoint = "/v1/software-request-batches"
    scope = client.get("/v1/software-request-scopes/me", headers=admin).json()
    assert scope == {"user_id": admin_user["id"], "host_ids": [], "all_hosts": True}

    body = _batch_body("host-b")
    for headers in (RD, requester):
        assert client.post(endpoint, headers=headers, json=body).status_code == 403
    result = client.post(endpoint, headers=admin, json=body)
    assert result.status_code == 201, result.text
    batch = result.json()
    assert batch["host_id"] == "host-b" and batch["requester_id"] == admin_user["id"]
    assert {item["status"] for item in batch["items"]} == {"submitted"}

    _user(client, "second-reviewer", "admin")
    other_admin = _login(client, "second-reviewer")
    action = {"action": "withdraw", "items": [
        {"request_id": item["id"], "expected_revision": item["revision"]} for item in batch["items"]
    ]}
    actions = f"{endpoint}/{batch['id']}/actions"
    assert client.post(actions, headers=other_admin, json=action).status_code == 404
    withdrawn = client.post(actions, headers=admin, json=action)
    assert withdrawn.status_code == 200, withdrawn.text
    assert {item["status"] for item in withdrawn.json()["items"]} == {"withdrawn"}

    preapproved = client.post("/v1/software-preapprovals", headers=admin, json=_product(body["items"][0]))
    assert preapproved.status_code == 201
    assert client.post(endpoint, headers=admin, json=body).status_code == 409
    single = {**body["items"][1], "host_ids": ["host-b"], "purpose": body["purpose"]}
    result = client.post("/v1/software-requests", headers=admin, json=single)
    assert result.status_code == 201 and result.json()["requests"][0]["requester_id"] == admin_user["id"]


def test_individual_submission_has_separate_receipts_and_rolls_back_as_a_unit(client):
    _, _, admin, requester = _setup(client)
    body = {**_batch_body(), "mode": "individual"}
    body["items"][1]["purpose"] = "개별 문서 서명을 위해 사용합니다."
    denied = client.post("/v1/software-request-batches", headers=requester, json={**body, "host_id": "host-b"})
    assert denied.status_code == 403
    # A central permission granted after selection conflicts on the second insert.
    granted = client.post("/v1/software-preapprovals", headers=admin, json=_product(body["items"][1]))
    assert granted.status_code == 201
    result = client.post("/v1/software-request-batches", headers=requester, json=body)
    assert result.status_code == 409
    for endpoint in ("software-requests", "software-request-batches"):
        assert client.get(f"/v1/{endpoint}", headers=admin).json()["total"] == 0
    assert client.delete(f"/v1/software-preapprovals/{granted.json()['id']}", headers=admin).status_code == 200
    result = client.post("/v1/software-request-batches", headers=requester, json=body)
    assert result.status_code == 201
    receipts = result.json()["batches"]
    assert len({r["batch_no"] for r in receipts}) == 2
    for receipt, item in zip(receipts, body["items"], strict=True):
        detail = client.get(f"/v1/software-request-batches/{receipt['id']}", headers=requester).json()
        assert detail["host_id"] == body["host_id"] and detail["batch_no"] == receipt["batch_no"]
        assert [row["name"] for row in detail["items"]] == [item["name"]]
        assert detail["purpose"] == item.get("purpose", body["purpose"])


def test_an_individual_receipt_names_the_version_that_is_installed(client):
    """버전을 보내지 않아도 접수한 답에는 신청 상세와 같은 설치 버전이 적힌다."""
    *_, requester = _setup(client)
    body = _batch_body()
    chosen = {**body, "mode": "individual", "items": [_product(item) for item in body["items"]]}
    receipts = client.post("/v1/software-request-batches", headers=requester, json=chosen).json()["batches"]
    assert [(receipt["name"], receipt["version"]) for receipt in receipts] == [("CorpDesk", "1.2.3"), ("CorpNotes", "4.5")]


def test_central_preapproval_covers_all_versions_of_same_product_without_requests(client):
    _user(client, "policy-admin", "admin")
    admin = _login(client, "policy-admin")
    rule = _product(_batch_body()["items"][0])
    endpoint = "/v1/software-preapprovals"
    for headers in (RD, AD):
        assert client.post(endpoint, headers=headers, json=rule).status_code == 403
    registered = client.post(endpoint, headers=admin, json=rule)
    assert registered.status_code == 201
    assert client.post(endpoint, headers=admin, json=rule).status_code == 409
    assert client.get(endpoint, headers=RD, params={"q": "corpdesk"}).json()["total"] == 1
    _seed(client)
    variants = [PackageRecord("dpkg", "CorpDesk", "1.2.4", "amd64"),
                PackageRecord("rpm", "CorpDesk", "1.2.3", "amd64"),
                PackageRecord("dpkg", "CorpDesk", "1.2.3", "arm64")]
    assert client.post("/v1/ingest", headers=ING, json=make_snapshot(host_id="other", sources=("dpkg", "rpm"),
        packages=variants).to_dict()).status_code == 200
    def summary(host_id):
        return client.get(f"/v1/hosts/{host_id}/software-summary", headers=RD).json()["items"]
    for host_id in ("host-a", "host-b"):
        allowed = [row for row in summary(host_id) if row["approval_status"] == "active"]
        assert len(allowed) == 1 and allowed[0]["centrally_allowed"]
        assert allowed[0]["name"] == rule["name"]
    other = {(row["source"], row["version"], row["arch"]): row["centrally_allowed"] for row in summary("other")}
    assert other == {("dpkg", "1.2.4", "amd64"): True, ("rpm", "1.2.3", "amd64"): False, ("dpkg", "1.2.3", "arm64"): False}
    assert client.get("/v1/software-requests", headers=admin).json()["total"] == 0
    rule_id = registered.json()["id"]
    assert client.delete(f"{endpoint}/{rule_id}", headers=RD).status_code == 403
    assert client.delete(f"{endpoint}/{rule_id}", headers=admin).status_code == 200
    assert client.get(endpoint, headers=RD).json()["total"] == 0
    assert not any(row["approval_status"] == "active" for row in summary("host-a"))
    assert client.post(endpoint, headers=admin, json=rule).status_code == 201


def test_batch_create_is_host_scoped_private_and_atomic_on_invalid_item(client):
    admin_user, requester, admin, request_headers = _setup(client)
    response = client.post("/v1/software-request-batches", headers=request_headers, json=_batch_body())
    assert response.status_code == 201, response.text
    batch = response.json()
    assert batch["batch_no"].startswith("SWB-")
    assert batch["host_id"] == "host-a" and batch["requester_id"] == requester["id"]
    assert batch["status"] == "submitted" and batch["status_counts"]["submitted"] == 2
    assert batch["pending_count"] == 2 and batch["terminal_count"] == 0
    assert "license_evidence" not in batch
    assert "license_evidence" not in batch["items"][0]
    assert "license_evidence" not in software_request_batches.c
    assert "license_evidence" not in software_requests.c
    assert len(batch["items"]) == 2
    for item in batch["items"]:
        assert item["host_ids"] == ["host-a"]
        assert item["purpose"] == batch["purpose"]
        assert item["current_installed"] is True
        assert item["approval_status"] == "not_active"
        assert item["security_impact"]["status"] == "not_assessed"

    # Invalid classification rejects the whole batch; its valid first child is not left behind.
    _classify(client, admin, "libengine-dev", category="development_dependency")
    invalid = _batch_body(items=[
        {"source": "dpkg", "name": "CorpWrite", "arch": "amd64", "version": "9.0"},
        {"source": "dpkg", "name": "libengine-dev", "arch": "amd64", "version": "2.0"},
    ])
    child_count_before = client.get("/v1/software-requests", headers=admin).json()["total"]
    denied = client.post("/v1/software-request-batches", headers=request_headers, json=invalid)
    assert denied.status_code == 422
    listed = client.get("/v1/software-request-batches", headers=admin)
    assert listed.status_code == 200 and listed.json()["total"] == 1
    assert client.get("/v1/software-requests", headers=admin).json()["total"] == child_count_before

    # 다른 사용자의 활성 요청 유무를 제출 결과로 알 수 없도록 각자 요청을 생성할 수 있다.
    other = _user(client, "other-batch-requester", "request")
    other_headers = _login(client, "other-batch-requester")
    assert client.put(f"/v1/software-request-scopes/{other['id']}", headers=admin,
        json={"host_ids": ["host-a"]}).status_code == 200
    independent = client.post("/v1/software-request-batches", headers=other_headers, json=_batch_body(items=[
        {"source": "dpkg", "name": "CorpDesk", "arch": "amd64", "version": "1.2.3"},
    ]))
    assert independent.status_code == 201
    assert independent.json()["id"] != batch["id"]

    assert client.get(f"/v1/software-request-batches/{batch['id']}", headers=request_headers).status_code == 200
    assert client.get(f"/v1/software-request-batches/{batch['id']}", headers=RD).status_code == 403
    assert client.get(f"/v1/software-request-batches/{batch['id']}", headers=_login(client, "other-batch-requester")).status_code == 404
    assert client.get(f"/v1/software-request-batches/{batch['id']}", headers=admin).json()["requester_id"] == requester["id"]
    summary = client.get("/v1/hosts/host-a/software-summary", headers=request_headers).json()
    desk = next(item for item in summary["items"] if item["name"] == "CorpDesk")
    assert desk["request_id"] == batch["items"][0]["id"] and desk["batch_id"] == batch["id"]
    read_summary = client.get("/v1/hosts/host-a/software-summary", headers=RD).json()
    read_desk = next(item for item in read_summary["items"] if item["name"] == "CorpDesk")
    assert "request_id" not in read_desk and "batch_id" not in read_desk and "request_status" not in read_desk
    # Host scope is exact; the same installed tuple outside the grant is rejected.
    outside = client.post("/v1/software-request-batches", headers=request_headers,
        json=_batch_body(host_id="host-b", items=[{"source": "dpkg", "name": "CorpWrite",
            "arch": "amd64", "version": "9.0"}]))
    assert outside.status_code == 403
    for changed in (
        {"source": "rpm", "name": "CorpWrite", "arch": "amd64", "version": "9.0"},
        {"source": "dpkg", "name": "CorpWrite", "arch": "arm64", "version": "9.0"},
        {"source": "dpkg", "name": "CorpWrite", "arch": "amd64", "version": "9.1"},
        {"source": "dpkg", "name": "CorpWrite", "arch": "amd64", "version": ""},
    ):
        rejected = client.post("/v1/software-request-batches", headers=request_headers,
            json=_batch_body(items=[changed]))
        assert rejected.status_code == 422
    short_purpose = _batch_body(items=[{"source": "dpkg", "name": "CorpWrite", "arch": "amd64", "version": "9.0"}])
    short_purpose["purpose"] = "x    "
    assert client.post("/v1/software-request-batches", headers=request_headers, json=short_purpose).status_code == 422
    removed_field = _batch_body(items=[{"source": "dpkg", "name": "CorpWrite", "arch": "amd64", "version": "9.0"}])
    removed_field["license_evidence"] = "예전 필드"
    assert client.post("/v1/software-request-batches", headers=request_headers, json=removed_field).status_code == 422
    # Request-role credentials must be a user's personal session, not an API token.
    assert client.post("/v1/software-request-batches", headers=ING, json=_batch_body()).status_code in {401, 403}
    assert client.post("/v1/software-request-batches", headers=RD, json=_batch_body()).status_code == 403


@pytest.mark.parametrize("configured_token", [True, False], ids=["configured-admin", "issued-admin"])
def test_admin_tokens_submit_and_manage_their_own_requests(client, configured_token):
    admin_user, _, _, _ = _setup(client)
    headers = AD
    if not configured_token:
        issued = client.post("/v1/tokens", headers=AD, json={
            "name": "Inventory submissions", "role": "admin", "user_id": admin_user["id"],
        })
        assert issued.status_code == 201, issued.text
        headers = {"Authorization": "Bearer " + issued.json()["access_token"]}
    actor_id = client.get("/v1/auth/me", headers=headers).json()["user_id"]
    if configured_token:
        assert actor_id != admin_user["id"]
    else:
        assert actor_id == admin_user["id"]
    assert client.get("/v1/software-request-scopes/me", headers=headers).json() == {
        "user_id": actor_id, "all_hosts": True, "host_ids": [],
    }

    single = client.post("/v1/software-requests", headers=headers, json={
        "source": "dpkg", "name": "CorpWrite", "arch": "amd64", "version": "9.0",
        "purpose": "외부 도구에서 신청합니다.", "host_ids": ["host-a"],
    })
    assert single.status_code == 201, single.text
    assert single.json()["requests"][0]["history"][0]["actor_id"] == actor_id

    endpoint = "/v1/software-request-batches"
    grouped = client.post(endpoint, headers=headers, json=_batch_body("host-b"))
    assert grouped.status_code == 201, grouped.text
    assert grouped.json()["requester_id"] == actor_id
    assert {item["status"] for item in grouped.json()["items"]} == {"submitted"}
    separate = client.post(endpoint, headers=headers, json={**_batch_body(), "mode": "individual"})
    assert separate.status_code == 201, separate.text
    assert len(separate.json()["batches"]) == 2
    assert client.get(endpoint, headers=headers, params={"mine": True}).json()["total"] == 4

    item = grouped.json()["items"][0]
    withdrawn = client.post(f"{endpoint}/{grouped.json()['id']}/actions", headers=headers, json={
        "action": "withdraw", "items": [{"request_id": item["id"], "expected_revision": item["revision"]}],
        "reason": "신청 내용을 정정합니다.",
    })
    assert withdrawn.status_code == 200, withdrawn.text
    assert withdrawn.json()["items"][0]["status"] == "withdrawn"

    if configured_token:
        assert grouped.json()["requester_name"] == "관리자 토큰"
        assert actor_id not in {user["id"] for user in client.get("/v1/users", headers=AD).json()}
        assert client.patch(f"/v1/users/{actor_id}", headers=AD, json={"active": True}).status_code == 404


def test_batch_selected_actions_are_per_item_and_atomic(client):
    admin_user, requester, admin, request_headers = _setup(client)
    created = client.post("/v1/software-request-batches", headers=request_headers, json=_batch_body()).json()
    ids = [item["id"] for item in created["items"]]
    assigned = client.post(f"/v1/software-request-batches/{created['id']}/actions", headers=admin, json={
        "action": "assign", "items":[{"request_id": item["id"], "expected_revision": item["revision"]}
                                        for item in created["items"]],
        "assignee_id": admin_user["id"], "due_at": "2026-12-01T12:00:00Z",
    })
    assert assigned.status_code == 200, assigned.text
    assert all(item["status"] == "reviewing" and item["revision"] == 2 for item in assigned.json()["items"])
    token_action = client.post(f"/v1/software-request-batches/{created['id']}/actions", headers=AD, json={
        "action": "reject", "items": [{"request_id": ids[0], "expected_revision": 2}],
        "reason": "API token은 결정 세션이 아닙니다.",
    })
    assert token_action.status_code == 403

    # One stale selected revision rejects the complete multi-item mutation.
    stale = client.post(f"/v1/software-request-batches/{created['id']}/actions", headers=admin, json={
        "action": "approve", "reason": "업무상 필요를 확인했습니다.", "approval_until": "2027-01-01T00:00:00Z",
        "items": [{"request_id": ids[0], "expected_revision": 2},
                  {"request_id": ids[1], "expected_revision": 1}],
    })
    assert stale.status_code == 409
    unchanged = client.get(f"/v1/software-request-batches/{created['id']}", headers=admin).json()
    assert all(item["status"] == "reviewing" and item["revision"] == 2 for item in unchanged["items"])
    assert all(item["approvals"] == [] for item in unchanged["items"])
    # A selected child from a different batch is rejected without changing either batch.
    other_batch = client.post("/v1/software-request-batches", headers=request_headers,
        json=_batch_body(items=[{"source": "dpkg", "name": "CorpWrite", "arch": "amd64", "version": "9.0"}])).json()
    foreign = client.post(f"/v1/software-request-batches/{created['id']}/actions", headers=admin, json={
        "action": "reject", "reason": "외부 항목 테스트", "items": [
            {"request_id": other_batch["items"][0]["id"], "expected_revision": 1}],
    })
    assert foreign.status_code == 404
    assert client.get(f"/v1/software-request-batches/{other_batch['id']}", headers=admin).json()["items"][0]["status"] == "submitted"

    # Different decisions remain possible within the same host batch.
    approved = client.post(f"/v1/software-request-batches/{created['id']}/actions", headers=admin, json={
        "action": "approve", "reason": "승인 대상의 업무상 필요를 확인했습니다.",
        "approval_until": "2027-01-01T00:00:00Z",
        "items": [{"request_id": ids[0], "expected_revision": 2}],
    })
    assert approved.status_code == 200, approved.text
    rejected = client.post(f"/v1/software-request-batches/{created['id']}/actions", headers=admin, json={
        "action": "reject", "reason": "이 제품은 이번 업무 범위에서 제외합니다.",
        "items": [{"request_id": ids[1], "expected_revision": 2}],
    })
    assert rejected.status_code == 200, rejected.text
    batch = rejected.json()
    assert batch["status"] == "mixed" and batch["status_counts"]["approved"] == 1
    assert batch["status_counts"]["rejected"] == 1
    assert batch["pending_count"] == 0 and batch["terminal_count"] == 2
    by_name = {item["name"]: item for item in batch["items"]}
    assert by_name["CorpDesk"]["status"] == "approved"
    assert by_name["CorpDesk"]["approval_status"] == "active"
    assert by_name["CorpDesk"]["approvals"][0]["host_id"] == "host-a"
    assert all(approval["host_id"] == "host-a" for item in batch["items"] for approval in item["approvals"])
    assert by_name["CorpNotes"]["status"] == "rejected"
    assert by_name["CorpNotes"]["approval_status"] == "not_active"

    # A second batch bulk-approves all selected children; host-b stays untouched despite the same installs.
    all_batch = client.post("/v1/software-request-batches", headers=request_headers, json=_batch_body(items=[
        {"source": "dpkg", "name": "CorpNotes", "arch": "amd64", "version": "4.5"},
        {"source": "dpkg", "name": "CorpMail", "arch": "amd64", "version": "3.1"},
    ])).json()
    assigned_all = client.post(f"/v1/software-request-batches/{all_batch['id']}/actions", headers=admin, json={
        "action": "assign", "items": [{"request_id": item["id"], "expected_revision": 1}
                                          for item in all_batch["items"]],
        "assignee_id": admin_user["id"], "due_at": "2026-12-01T12:00:00Z",
    })
    assert assigned_all.status_code == 200
    approved_all = client.post(f"/v1/software-request-batches/{all_batch['id']}/actions", headers=admin, json={
        "action": "approve", "items": [{"request_id": item["id"], "expected_revision": 2}
                                           for item in all_batch["items"]],
        "reason": "전체 선택한 제품을 확인했습니다.", "approval_until": "2027-01-01T00:00:00Z",
    })
    assert approved_all.status_code == 200
    assert approved_all.json()["status_counts"]["approved"] == 2
    assert all([approval["host_id"] for approval in item["approvals"]] == ["host-a"]
               for item in approved_all.json()["items"])


def test_batch_approval_rechecks_exact_current_classification_and_installation(client, clock):
    admin_user, requester, admin, request_headers = _setup(client)
    created = client.post("/v1/software-request-batches", headers=request_headers, json=_batch_body(items=[
        {"source": "dpkg", "name": "CorpWrite", "arch": "amd64", "version": "9.0"},
    ])).json()
    child = created["items"][0]
    assigned = client.post(f"/v1/software-request-batches/{created['id']}/actions", headers=admin, json={
        "action": "assign", "items": [{"request_id": child["id"], "expected_revision": 1}],
        "assignee_id": admin_user["id"], "due_at": "2026-12-01T12:00:00Z",
    })
    assert assigned.status_code == 200
    assert "approve" in assigned.json()["items"][0]["allowed_actions"]
    batch_path = f"/v1/software-request-batches/{created['id']}"
    assert "approve" not in client.get(batch_path, headers=AD).json()["items"][0]["allowed_actions"]
    assert client.get(batch_path, headers=request_headers).json()["items"][0]["allowed_actions"] == ["withdraw"]

    # Reclassification after request creation invalidates approval, including through the legacy child URL.
    _classify(client, admin, "CorpWrite", category="development_dependency")
    action = {"action": "approve", "expected_revision": 2, "reason": "업무 범위 확인",
              "approval_until": "2027-01-01T00:00:00Z"}
    blocked = client.post(f"/v1/software-requests/{child['id']}/actions", headers=admin, json=action)
    assert blocked.status_code == 409
    still_open = client.get(f"/v1/software-request-batches/{created['id']}", headers=admin).json()["items"][0]
    assert still_open["status"] == "reviewing" and still_open["approvals"] == []
    assert "approve" not in still_open["allowed_actions"]
    assert "분류" in still_open["blocked_actions"]["approve"]
    single = client.get(f"/v1/software-requests/{child['id']}", headers=admin).json()
    assert single["allowed_actions"] == still_open["allowed_actions"]

    # Restoring classification does not let a stale inventory row authorize approval after removal.
    _classify(client, admin, "CorpWrite")
    clock.advance(seconds=1)
    removed = client.post("/v1/ingest", headers=ING, json=make_snapshot(host_id="host-a", at=clock.now,
        hostname="host-a.example", packages=[PackageRecord("dpkg", "CorpDesk", "1.2.3", "amd64"),
            PackageRecord("dpkg", "CorpNotes", "4.5", "amd64"),
            PackageRecord("dpkg", "libengine-dev", "2.0", "amd64")]).to_dict())
    assert removed.status_code == 200
    blocked = client.post(f"/v1/software-requests/{child['id']}/actions", headers=admin, json=action)
    assert blocked.status_code == 409
    batch_item = client.get(f"/v1/software-request-batches/{created['id']}", headers=admin).json()["items"][0]
    assert batch_item["status"] == "reviewing" and batch_item["current_installed"] is False
    assert batch_item["approvals"] == []
    assert "설치" in batch_item["blocked_actions"]["approve"]


def test_batch_resubmit_needs_only_purpose_and_response_has_no_license_field(client):
    admin_user, requester, admin, request_headers = _setup(client)
    body = _batch_body(items=[{"source": "dpkg", "name": "CorpWrite", "arch": "amd64", "version": "9.0"}])
    created = client.post("/v1/software-request-batches", headers=request_headers, json=body)
    assert created.status_code == 201, created.text
    batch = created.json()
    assert "license_evidence" not in batch and "license_evidence" not in batch["items"][0]
    request_id = batch["items"][0]["id"]
    changes = client.post(f"/v1/software-request-batches/{batch['id']}/actions", headers=admin, json={
        "action": "request_changes", "reason": "업무 목적을 구체적으로 적어 주세요.",
        "items": [{"request_id": request_id, "expected_revision": 1}],
    })
    assert changes.status_code == 200, changes.text
    assert changes.json()["items"][0]["status"] == "needs_changes"
    resubmitted = client.post(f"/v1/software-request-batches/{batch['id']}/actions", headers=request_headers, json={
        "action": "resubmit", "purpose": "문서 작성 업무에 필요한 앱입니다.",
        "items": [{"request_id": request_id, "expected_revision": 2}],
    })
    assert resubmitted.status_code == 200, resubmitted.text
    child = resubmitted.json()["items"][0]
    assert child["status"] == "submitted" and child["revision"] == 3
    assert child["purpose"] == "문서 작성 업무에 필요한 앱입니다."
    assert "license_evidence" not in resubmitted.json() and "license_evidence" not in child


def test_removed_license_columns_migrate_idempotently_without_losing_requests(client, repo):
    admin_user, requester, admin, request_headers = _setup(client)
    created = client.post("/v1/software-request-batches", headers=request_headers, json=_batch_body(items=[
        {"source": "dpkg", "name": "CorpWrite", "arch": "amd64", "version": "9.0"},
    ]))
    assert created.status_code == 201, created.text
    batch = created.json()
    item_id = batch["items"][0]["id"]

    # 기존 설치에서 남아 있을 수 있는 두 필드만 만들고 repository 재시작 migration을 흉내 낸다.
    for table_name in ("software_requests", "software_request_batches"):
        columns = {column["name"] for column in inspect(repo._engine).get_columns(table_name)}
        if "license_evidence" not in columns:
            with repo._engine.begin() as connection:
                connection.execute(text(
                    f"ALTER TABLE {table_name} ADD COLUMN license_evidence VARCHAR(2000) NOT NULL DEFAULT ''"))
    with repo._engine.begin() as connection:  # 그 시절 DB 에는 이관 기록이 없다
        connection.execute(text("DELETE FROM schema_migrations"))

    SqlInventoryRepository(repo._engine)
    repeated = SqlInventoryRepository(repo._engine)
    for table_name in ("software_requests", "software_request_batches"):
        columns = {column["name"] for column in inspect(repo._engine).get_columns(table_name)}
        assert "license_evidence" not in columns
        assert {"id", "purpose"} <= columns
    preserved = repeated.get_software_request_batch(batch["id"])
    assert preserved is not None and preserved["purpose"] == batch["purpose"]
    assert preserved["items"][0]["id"] == item_id and preserved["items"][0]["purpose"] == batch["purpose"]


def test_batch_queue_filters_aggregate_and_sort_before_pagination(client, repo):
    admin_user, requester, admin, request_headers = _setup(client)
    second_admin = _user(client, "second-batch-admin", "admin")
    second_admin_headers = _login(client, "second-batch-admin")
    host_batch = client.post("/v1/software-request-batches", headers=request_headers, json=_batch_body(items=[
        {"source": "dpkg", "name": "CorpDesk", "arch": "amd64", "version": "1.2.3"},
        {"source": "dpkg", "name": "CorpNotes", "arch": "amd64", "version": "4.5"},
    ])).json()
    changed = client.post(f"/v1/software-request-batches/{host_batch['id']}/actions", headers=admin, json={
        "action": "request_changes", "reason": "CorpDesk 사용 범위 근거를 보완해 주세요.",
        "items": [{"request_id": host_batch["items"][0]["id"], "expected_revision": 1}],
    })
    assert changed.status_code == 200
    first_assigned = client.post(f"/v1/software-request-batches/{host_batch['id']}/actions", headers=admin, json={
        "action": "assign", "assignee_id": admin_user["id"], "due_at": "2026-12-20T12:00:00Z",
        "items": [{"request_id": host_batch["items"][1]["id"], "expected_revision": 1}],
    })
    assert first_assigned.status_code == 200
    repo.upsert_nvd_vulnerabilities([{
        "cve_id": "CVE-2026-9911", "description": "CorpNotes sample impact", "published_at": None,
        "modified_at": None, "cvss_score": "9.8", "cvss_severity": "CRITICAL",
        "cvss_metrics": {}, "nvd_status": "Analyzed", "references": [], "configurations": [],
    }], fetched_at="2026-11-24T00:00:00Z")
    match = client.put("/v1/vulnerabilities/matches", headers=admin, json={
        "cve_id": "CVE-2026-9911", "source": "dpkg", "name": "CorpNotes", "arch": "amd64",
        "status": "affected_confirmed", "evidence": "공급자 보안 공지에서 영향을 확인했습니다.",
        "conditions": "정확 버전 4.5", "affected_versions": ["4.5"],
    })
    assert match.status_code == 200, match.text
    # 서로 다른 child가 각 필터를 따로 만족해도 같은 batch로 묶여 검색되면 안 된다.
    assert client.get("/v1/software-request-batches", headers=admin,
        params={"status": "needs_changes", "security_impact": "confirmed"}).json()["total"] == 0
    assert client.get("/v1/software-request-batches", headers=admin,
        params={"status": "reviewing", "security_impact": "confirmed"}).json()["total"] == 1
    batch_b = client.post("/v1/software-request-batches", headers=request_headers, json=_batch_body(items=[
        {"source": "dpkg", "name": "CorpWrite", "arch": "amd64", "version": "9.0"},
    ])).json()
    assert client.post(f"/v1/software-request-batches/{batch_b['id']}/actions", headers=admin, json={
        "action": "assign", "assignee_id": admin_user["id"], "due_at": "2026-12-20T12:00:00Z",
        "items": [{"request_id": batch_b["items"][0]["id"], "expected_revision": 1}],
    }).status_code == 200
    batch_c = client.post("/v1/software-request-batches", headers=request_headers, json=_batch_body(items=[
        {"source": "dpkg", "name": "CorpMail", "arch": "amd64", "version": "3.1"},
    ])).json()
    assert client.post(f"/v1/software-request-batches/{batch_c['id']}/actions", headers=second_admin_headers, json={
        "action": "assign", "assignee_id": second_admin["id"], "due_at": "2026-12-10T12:00:00Z",
        "items": [{"request_id": batch_c["items"][0]["id"], "expected_revision": 1}],
    }).status_code == 200

    page1 = client.get("/v1/software-request-batches", headers=admin,
        params={"sort": "due", "direction": "asc", "page": 1, "page_size": 1}).json()
    page2 = client.get("/v1/software-request-batches", headers=admin,
        params={"sort": "due", "direction": "asc", "page": 2, "page_size": 1}).json()
    page3 = client.get("/v1/software-request-batches", headers=admin,
        params={"sort": "due", "direction": "asc", "page": 3, "page_size": 1}).json()
    assert [page1["items"][0]["id"], page2["items"][0]["id"], page3["items"][0]["id"]] == [
        batch_c["id"], batch_b["id"], host_batch["id"]]
    assert page1["total"] == page2["total"] == page3["total"] == 3

    mine = client.get("/v1/software-request-batches", headers=admin,
        params={"scope": "assigned", "assigned_to_me": "true", "page_size": 50}).json()
    assert mine["total"] == 2
    assert {row["id"] for row in mine["items"]} == {batch_b["id"], host_batch["id"]}
    needs_changes = client.get("/v1/software-request-batches", headers=admin,
        params={"status": "needs_changes"}).json()
    assert needs_changes["total"] == 1
    aggregate = needs_changes["items"][0]
    assert aggregate["id"] == host_batch["id"] and aggregate["status"] == "mixed"
    assert aggregate["status_counts"]["needs_changes"] == 1
    assert aggregate["pending_count"] == 1 and aggregate["open_count"] == 2
    assert aggregate["terminal_count"] == 0 < aggregate["item_count"]


def test_batch_action_database_failure_rolls_back_prior_child_writes(client, repo):
    admin_user, requester, admin, request_headers = _setup(client)
    created = client.post("/v1/software-request-batches", headers=request_headers,
        json=_batch_body()).json()
    ids = [item["id"] for item in created["items"]]
    assigned = client.post(f"/v1/software-request-batches/{created['id']}/actions", headers=admin, json={
        "action": "assign", "assignee_id": admin_user["id"], "due_at": "2026-12-01T12:00:00Z",
        "items": [{"request_id": item_id, "expected_revision": 1} for item_id in ids],
    })
    assert assigned.status_code == 200, assigned.text
    before = {item_id: repo.get_software_request(item_id) for item_id in ids}
    items = {item["id"]: item for item in assigned.json()["items"]}
    valid = {
        "request_id": ids[0], "expected_revision": 2, "action": "reject",
        "values": {"status": "rejected"}, "reason": "범위 밖 제품입니다.", "detail": {},
        "approvals": [], "revoke_approvals": False,
    }
    install = items[ids[1]]
    invalid_approval = {
        "request_id": ids[1], "expected_revision": 2, "action": "approve",
        "values": {"status": "approved"}, "reason": "업무상 필요를 확인했습니다.", "detail": {},
        "approvals": [{
            "request_id": ids[1], "source": install["source"], "name": install["name"],
            "arch": install["arch"], "version": install["version"], "host_id": "host-a",
            "state": "active", "valid_from": "2026-11-24T00:00:00Z",
            "valid_until": "2027-01-01T00:00:00Z", "decided_by": "missing-user",
            "reason": "업무상 필요를 확인했습니다.", "ended_at": None, "end_reason": "",
        }], "revoke_approvals": False,
    }
    with pytest.raises(ConflictError):
        repo.update_software_request_batch(created["id"], [valid, invalid_approval], admin_user["id"],
            "2026-11-24T00:00:00Z")
    after = {item_id: repo.get_software_request(item_id) for item_id in ids}
    for item_id in ids:
        assert after[item_id]["status"] == before[item_id]["status"] == "reviewing"
        assert after[item_id]["revision"] == before[item_id]["revision"] == 2
        assert after[item_id]["history"] == before[item_id]["history"]
        assert after[item_id]["approvals"] == before[item_id]["approvals"] == []
