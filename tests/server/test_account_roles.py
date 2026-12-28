"""역할 변경과 토큰 발급 권한: 계정과 다른 권한의 토큰은 사람만 만들고, 역할이 바뀌면 그 역할에 딸린 권한도 끝난다."""
from __future__ import annotations

from contextlib import contextmanager

import pytest
from fastapi.testclient import TestClient

from swinventory.server.app import ApiSettings, create_app
from swinventory.server.repo.base import ADMIN_TOKEN_ACTOR_ID
from tests.server.access import PASSWORD, STATIC, bearer, create_user, listed_tokens, session
from tests.server.conftest import dpkg, make_snapshot

ADMIN = bearer(STATIC["admin"])
ROLES = ("read", "request", "admin")
APP = {"source": "dpkg", "name": "corp-app", "arch": "amd64"}


@pytest.fixture
def client(repo, clock):
    settings = ApiSettings(ingest_tokens=(STATIC["ingest"],), read_tokens=(STATIC["read"],), admin_tokens=(STATIC["admin"],))
    return TestClient(create_app(repo, settings, clock=clock, env={"SWINV_JWT_SECRET": "k" * 40}))


@pytest.fixture
def people(client):
    """admin-a(관리자), viewer(조회), asker(요청자)."""
    return {name: create_user(client, name, role)["id"] for name, role in (("admin-a", "admin"), ("viewer", "read"), ("asker", "request"))}


def change(client, user_id, headers=ADMIN, **values):
    return client.patch(f"/v1/users/{user_id}", headers=headers, json=values)


def issue(client, headers, role, user_id=None, **values):
    return client.post("/v1/tokens", headers=headers, json={"name": "배포 도구", "role": role, **({"user_id": user_id} if user_id else {}), **values})


# --- 역할 변경 -------------------------------------------------------------

@pytest.mark.parametrize("before", ROLES)
@pytest.mark.parametrize("after", ROLES)
def test_role_can_be_changed_to_any_role_and_back(client, people, before, after):
    user = create_user(client, "mover", before)
    for role in (after, before):
        assert change(client, user["id"], role=role).json()["role"] == role
        assert client.get("/v1/whoami", headers=session(client, "mover")).json() == {"role": role}


@pytest.mark.parametrize("values", [{}, {"role": None}, {"active": None}, {"password": None}, {"role": "admin", "active": None}])
def test_a_change_without_a_value_is_refused(client, people, values):
    assert change(client, people["viewer"], **values).status_code == 422
    assert client.get("/v1/whoami", headers=session(client, "viewer")).json() == {"role": "read"}


@pytest.fixture
def pending_request(client, people, service):
    """h1 만 맡은 asker 가 낸, 아직 결정하지 않은 신청."""
    for host_id in ("h1", "h2"):
        service.ingest(make_snapshot(host_id=host_id, hostname=f"{host_id}.example", packages=[dpkg("corp-app", "1.0")]))
    admin = session(client, "admin-a")
    assert client.put(f"/v1/software-request-scopes/{people['asker']}", headers=admin, json={"host_ids": ["h1"]}).status_code == 200
    classified = client.put("/v1/software-products/classification", headers=admin, json={**APP, "category": "business_app", "product_name": "사내 앱",
        "publisher": "사내", "evidence": "업무용으로 확인", "expected_revision": None})
    assert classified.status_code == 200, classified.text
    created = client.post("/v1/software-request-batches", headers=session(client, "asker"), json={"host_id": "h1", "purpose": "업무에 필요합니다",
        "items": [{**APP, "version": "1.0"}]})
    assert created.status_code == 201, created.text
    return created.json()


@pytest.mark.parametrize("role", ["read", "admin"])
def test_leaving_the_requester_role_empties_the_assigned_hosts(client, repo, people, pending_request, role):
    """남겨 두면 나중에 요청자로 되돌릴 때 아무도 다시 지정하지 않은 서버가 보인다."""
    asker, old = people["asker"], session(client, "asker")
    assert change(client, asker, headers=session(client, "admin-a"), role=role).status_code == 200
    assert client.get("/v1/hosts", headers=old).status_code == 401
    assert repo.get_software_request_scope(asker) == []

    assert change(client, asker, role="request").status_code == 200
    back = session(client, "asker")
    assert client.get("/v1/hosts", headers=back).json() == []
    admin = session(client, "admin-a")
    assert client.get(f"/v1/software-request-scopes/{asker}", headers=admin).json()["host_ids"] == []
    cleared, assigned = client.get(f"/v1/software-request-scopes/{asker}/history", headers=admin).json()
    assert (cleared["old_host_ids"], cleared["new_host_ids"], cleared["actor_name"]) == (["h1"], [], "admin-a")
    assert assigned["new_host_ids"] == ["h1"], "비운 것도 이력에 남아 이전 범위를 보고 다시 지정할 수 있다"


def test_hosts_cannot_be_assigned_to_someone_who_just_stopped_being_a_requester(client, repo, people, pending_request, monkeypatch):
    asker, find = people["asker"], repo.get_host

    def role_changes_meanwhile(host_id):
        assert change(client, asker, role="read").status_code == 200
        return find(host_id)

    monkeypatch.setattr(repo, "get_host", role_changes_meanwhile)
    late = client.put(f"/v1/software-request-scopes/{asker}", headers=session(client, "admin-a"), json={"host_ids": ["h2"]})
    assert late.status_code == 404 and repo.get_software_request_scope(asker) == []


def test_saving_the_same_scope_again_is_not_a_change(client, people, service):
    """대소문자가 섞인 호스트 ID 는 DB 마다 다른 순서로 읽힌다(PostgreSQL 의 en_US 에서는 a1, B2, c3)."""
    for host_id in ("a1", "B2", "c3"):
        service.ingest(make_snapshot(host_id=host_id, hostname=f"{host_id}.example"))
    path, admin = f"/v1/software-request-scopes/{people['asker']}", session(client, "admin-a")
    for _ in range(2):
        assert client.put(path, headers=admin, json={"host_ids": ["a1", "B2", "c3"]}).status_code == 200
    assert len(client.get(f"{path}/history", headers=admin).json()) == 1


def test_emptied_scope_is_audited_with_the_role_change(client, people, pending_request):
    assert change(client, people["asker"], role="read").status_code == 200
    scope, role = client.get("/v1/audit", headers=ADMIN).json()["items"][:2]
    assert (role["action"], role["detail"]) == ("user.update", {"before": {"role": "request"}, "after": {"role": "read"}})
    assert (scope["action"], scope["target_id"], scope["actor_id"]) == ("request_scope.update", people["asker"], ADMIN_TOKEN_ACTOR_ID)
    assert scope["detail"] == {"before": {"host_ids": ["h1"]}, "after": {"host_ids": []}}


@pytest.mark.parametrize("changes", [{"password": "another-long-password"}, {"active": False}, {"role": "request"}])
def test_other_changes_keep_the_assigned_hosts(client, repo, people, pending_request, changes):
    assert change(client, people["asker"], **changes).status_code == 200
    assert repo.get_software_request_scope(people["asker"]) == ["h1"]


def test_open_requests_survive_a_role_change(client, people, pending_request):
    """신청은 그대로 남아 관리자가 처리할 수 있고, 되돌리고 서버를 다시 할당하면 본인이 이어서 처리한다."""
    path = f"/v1/software-request-batches/{pending_request['id']}"
    change(client, people["asker"], role="read")
    assert client.get(path, headers=session(client, "asker")).status_code == 403, "조회 역할은 승인 업무를 볼 수 없다"
    waiting = client.get("/v1/software-request-batches", params={"scope": "pending"}, headers=session(client, "admin-a")).json()
    assert [batch["id"] for batch in waiting["items"]] == [pending_request["id"]]

    change(client, people["asker"], role="request")
    back, admin, (item,) = session(client, "asker"), session(client, "admin-a"), pending_request["items"]
    action = {"action": "withdraw", "items": [{"request_id": item["id"], "expected_revision": item["revision"]}]}
    assert client.post(f"{path}/actions", headers=back, json=action).status_code == 404, "역할을 바꿀 때 할당이 비워졌다"
    assert client.put(f"/v1/software-request-scopes/{people['asker']}", headers=admin, json={"host_ids": ["h1"]}).status_code == 200
    withdrawn = client.post(f"{path}/actions", headers=back, json=action)
    assert withdrawn.status_code == 200 and withdrawn.json()["items"][0]["status"] == "withdrawn"


@pytest.mark.parametrize("method, path, body", [
    ("POST", "/v1/users", {"username": "colleague", "password": PASSWORD, "role": "admin"}), ("PATCH", "/v1/users/{viewer}", {"role": "admin"}),
    ("DELETE", "/v1/users/{viewer}/sessions", None), ("DELETE", "/v1/users/{viewer}/mfa", None), ("POST", "/v1/tokens", {"name": "수집", "role": "ingest"}),
    ("DELETE", "/v1/tokens/any", None), ("PUT", "/v1/software-request-scopes/{asker}", {"host_ids": []}),
])
def test_an_admin_blocked_while_the_request_waits_changes_nothing(client, repo, people, monkeypatch, method, path, body):
    """라우트의 권한 확인은 계정 잠금을 기다리기 전이다. 기다리는 동안 막힌 관리자는 잠금 안에서 거절한다."""
    admin, lock = session(client, "admin-a"), repo.auth_lock

    @contextmanager
    def blocked_while_waiting():
        with lock():
            repo.update_user(people["admin-a"], {"active": False})
            yield

    monkeypatch.setattr(repo, "auth_lock", blocked_while_waiting)
    late = client.request(method, path.format(**people), headers=admin, json=body)
    assert (late.status_code, late.json()["detail"]) == (403, "관리자 권한이 필요합니다.")


# --- API 토큰의 한계 ---------------------------------------------------------

@pytest.fixture
def api_token(client, people):
    issued = issue(client, session(client, "admin-a"), "admin", people["admin-a"])
    assert issued.status_code == 201, issued.text
    return bearer(issued.json()["access_token"])


def test_api_tokens_cannot_outlive_themselves_through_new_accounts_or_tokens(client, people, api_token):
    """관리자 API 토큰으로 관리자 계정이나 더 긴 토큰을 만들면, 그 토큰의 만료와 회수가 소용없어진다."""
    def accounts_and_tokens():
        return client.get("/v1/users", headers=ADMIN).json(), [token["id"] for token in listed_tokens(client)]

    before = accounts_and_tokens()
    refused = [
        client.post("/v1/users", headers=api_token, json={"username": "shadow", "password": PASSWORD, "role": "admin"}),
        change(client, people["viewer"], headers=api_token, role="admin"),
        change(client, people["viewer"], headers=api_token, password="another-long-password"),
        issue(client, api_token, "read", people["viewer"]),
        issue(client, api_token, "admin", people["admin-a"], expires_hours=720),
    ]
    assert {(r.status_code, r.json()["code"]) for r in refused} == {(403, "personal_login_required")}
    assert all("로그인" in r.json()["detail"] for r in refused)
    assert accounts_and_tokens() == before


def test_api_tokens_can_still_run_agent_deployment(client, people, api_token):
    enrollment = issue(client, api_token, "ingest")
    scoped = issue(client, api_token, "ingest", host_id="h1")
    assert (enrollment.status_code, scoped.status_code) == (201, 201)
    assert client.delete(f"/v1/tokens/{scoped.json()['id']}", headers=api_token).status_code == 200


@pytest.mark.parametrize("caller", ["session", "environment"])
def test_people_and_deployment_credentials_can_manage_accounts(client, people, caller):
    headers = ADMIN if caller == "environment" else session(client, "admin-a")
    assert client.post("/v1/users", headers=headers, json={"username": "colleague", "password": PASSWORD, "role": "read"}).status_code == 201
    assert change(client, people["viewer"], headers=headers, role="admin").status_code == 200
    assert issue(client, headers, "read", people["viewer"]).status_code == 201


@pytest.mark.parametrize("role, owner, state", [("admin", "admin-a", {"role": "read"}), ("read", "viewer", {"active": False})])
def test_a_token_is_worth_no_more_than_its_owner_is_now(client, repo, people, role, owner, state):
    issued = issue(client, ADMIN, role, people[owner]).json()
    repo.update_user(people[owner], state)
    assert client.get("/v1/hosts", headers=bearer(issued["access_token"])).status_code == 401
    (listed,) = listed_tokens(client)
    assert listed["status"] == "계정 변경으로 무효"


# --- 담당자와 API 토큰 -------------------------------------------------------

def test_a_read_token_sees_what_its_owner_is_assigned_now(client, repo, people, pending_request):
    """조회 토큰의 범위는 토큰이 아니라 지금의 주인에게서 온다. 역할을 바꾸는 API 는 토큰을 끊으므로 DB 를 직접 고쳐 남은 토큰을 만든다."""
    def hosts(token):
        return [host["host_id"] for host in client.get("/v1/hosts", headers=token).json()]

    asker, viewer = (bearer(issue(client, ADMIN, "read", people[name]).json()["access_token"]) for name in ("asker", "viewer"))
    assert (hosts(asker), hosts(viewer)) == (["h1"], ["h1", "h2"])
    repo.update_user(people["viewer"], {"role": "request"})
    assert hosts(viewer) == [] and client.get("/v1/reports", headers=viewer).status_code == 403


@pytest.mark.parametrize("owner", ["asker", "admin-a", None])
def test_requester_tokens_cannot_be_issued(client, people, owner):
    """신청은 개인 로그인으로만 하므로 발급해도 쓸 곳이 없다."""
    refused = issue(client, ADMIN, "request", people.get(owner))
    assert refused.status_code == 422 and "로그인" in refused.json()["detail"]
    role = client.get("/openapi.json").json()["components"]["schemas"]["NewToken"]["properties"]["role"]
    assert role["enum"] == ["ingest", "read", "admin"]


def test_a_token_is_issued_only_within_the_role_of_its_owner(client, people):
    refused = issue(client, ADMIN, "admin", people["asker"])
    assert (refused.status_code, refused.json()["detail"]) == (422, "활성 사용자를 고르고 그 사용자의 권한 안에서 발급하세요.")


def test_requester_tokens_issued_earlier_are_marked_in_the_list(client, repo, people):
    issue(client, ADMIN, "read", people["viewer"])
    repo.add_token(dict(id="old", token_hash="x" * 64, user_id=people["asker"], generation=repo.get_user(people["asker"])["generation"], name="예전 토큰", role="request", kind="api",
                        created_at="2026-11-01T00:00:00.000000Z", expires_at=2_000_000_000, host_id=None, enrolled=False))
    listed = {token["name"]: token for token in listed_tokens(client)}
    assert listed["예전 토큰"]["status"] == "유효" and "회수" in listed["예전 토큰"]["notice"]
    assert listed["배포 도구"]["notice"] is None
