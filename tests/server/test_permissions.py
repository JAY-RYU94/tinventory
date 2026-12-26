"""등록된 모든 API 의 권한. 새 라우트를 더하면 아래 표에 역할을 적어야 통과한다(적지 않은 라우트는 실패한다)."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from swinventory.server.app import ApiSettings, create_app
from swinventory.server.services.ingest import IngestService
from tests.server.access import STATIC, api_routes, bearer, create_user, session
from tests.server.conftest import Clock, dpkg, iface, make_snapshot

PUBLIC = {("GET", "/healthz"), ("POST", "/v1/auth/login"), ("GET", "/install/{name}"), ("GET", "/download/{name}")}
INGEST = {("POST", "/v1/ingest"), ("POST", "/v1/enroll"), ("GET", "/v1/ingest/identity")}
SIGNED_IN = {
    ("GET", "/v1/whoami"), ("GET", "/v1/auth/me"), ("POST", "/v1/auth/logout"), ("POST", "/v1/auth/password"),
    ("GET", "/v1/auth/sessions"), ("DELETE", "/v1/auth/sessions"), ("DELETE", "/v1/auth/sessions/{session_id}"),
    ("POST", "/v1/auth/mfa/setup"), ("POST", "/v1/auth/mfa/enable"), ("POST", "/v1/auth/mfa/disable"),
}
# 담당자도 쓰는 API. 인벤토리를 담은 답은 할당된 서버로 좁혀진다(test_assigned_scope.py).
ASSIGNED = {
    ("GET", "/v1/overview"), ("GET", "/v1/hosts"), ("GET", "/v1/hosts/{host_id}"), ("GET", "/v1/hosts/{host_id}/software-summary"),
    ("GET", "/v1/events"), ("GET", "/v1/kernels"), ("GET", "/v1/kernels/hosts"),
    ("GET", "/v1/software"), ("GET", "/v1/software-hosts"), ("GET", "/v1/software/{name}"), ("GET", "/v1/software-catalog"),
    ("GET", "/v1/software-versions"), ("GET", "/v1/software-installations"), ("GET", "/v1/software-products"),
    ("GET", "/v1/network/ips"), ("GET", "/v1/network/ip-conflicts"), ("GET", "/v1/network/ports"), ("GET", "/v1/network/port-hosts"),
    ("GET", "/v1/network/listening"),
    ("GET", "/v1/containers"), ("GET", "/v1/container-hosts"), ("GET", "/v1/images"), ("GET", "/v1/images/{repo_name}"),
    ("GET", "/v1/k8s/clusters"), ("GET", "/v1/k8s/clusters/{cluster_id}"),
    ("GET", "/v1/assets"), ("GET", "/v1/assets/summary"), ("GET", "/v1/assets/{asset_id}"),
    ("GET", "/v1/vulnerabilities"), ("GET", "/v1/vulnerabilities/{cve_id}"), ("GET", "/v1/vulnerability-products"),
    ("GET", "/v1/software-approvals/unapproved"), ("GET", "/v1/software-approvals/unapproved/hosts"),
    ("GET", "/v1/software-approvals/expiring"), ("GET", "/v1/vulnerability-feeds"),
    ("GET", "/v1/software-request-scopes/me"), ("GET", "/v1/software-requests"), ("GET", "/v1/software-requests/{request_id}"),
    ("GET", "/v1/software-request-batches"), ("GET", "/v1/software-request-batches/{batch_id}"),
    ("POST", "/v1/software-requests"), ("POST", "/v1/software-requests/{request_id}/actions"),
    ("POST", "/v1/software-request-batches"), ("POST", "/v1/software-request-batches/{batch_id}/actions"),
    ("GET", "/v1/software-request-batches/installations"), ("POST", "/v1/software-request-batches/bulk"),
}
# 승인 업무는 담당자와 관리자만 쓴다(조회 역할은 403).
APPROVAL = {r for r in ASSIGNED if "software-request" in r[1]}
# 서버로 좁힐 수 없어 전체를 보는 사람에게만 여는 조회
READ = {
    ("GET", "/v1/settings/kernel-policy"), ("GET", "/v1/settings/vulnerability-sync"), ("GET", "/v1/network/ip-ranges"),
    ("GET", "/v1/software-products/classification"), ("GET", "/v1/software-classification-history"),
    ("GET", "/v1/reports"), ("GET", "/v1/reports/facts"), ("GET", "/v1/reports/{report_id}"),
    ("GET", "/v1/software-preapprovals"), ("GET", "/v1/enrollment"), ("GET", "/v1/enrollment/hosts"), ("GET", "/metrics"),
}
ADMIN = {
    ("GET", "/v1/users"), ("POST", "/v1/users"), ("PATCH", "/v1/users/{user_id}"), ("GET", "/v1/tokens"), ("POST", "/v1/tokens"),
    ("POST", "/v1/tokens/revoke"), ("GET", "/v1/ingest/refused"),
    ("DELETE", "/v1/users/{user_id}/sessions"), ("DELETE", "/v1/users/{user_id}/mfa"),
    ("DELETE", "/v1/tokens/{token_id}"), ("GET", "/v1/audit"), ("GET", "/v1/hosts/{host_id}/snapshots"), ("PUT", "/v1/hosts/{host_id}/tags"), ("DELETE", "/v1/hosts/{host_id}"),
    ("PUT", "/v1/settings/kernel-policy"), ("PUT", "/v1/settings/vulnerability-sync"), ("GET", "/v1/settings/ai"), ("PUT", "/v1/settings/ai"), ("POST", "/v1/settings/ai/test"),
    ("PUT", "/v1/network/ip-ranges"), ("PUT", "/v1/k8s/clusters/{cluster_id}/name"), ("POST", "/v1/assets"), ("POST", "/v1/assets/import"),
    ("PUT", "/v1/assets/{asset_id}"), ("DELETE", "/v1/assets/{asset_id}"), ("POST", "/v1/reports"), ("DELETE", "/v1/reports/{report_id}"),
    ("POST", "/v1/software-preapprovals"), ("DELETE", "/v1/software-preapprovals/{rule_id}"), ("PUT", "/v1/software-products/classification"),
    ("PUT", "/v1/software-products/version-policy"),
    ("GET", "/v1/software-request-scopes/{user_id}"), ("PUT", "/v1/software-request-scopes/{user_id}"),
    ("GET", "/v1/software-request-scopes/{user_id}/history"), ("POST", "/v1/vulnerabilities/sync"), ("PUT", "/v1/vulnerabilities/matches"),
    ("POST", "/v1/vulnerabilities/matches/revert"),
}
_SAMPLE = {"host_id": "h1", "user_id": "u", "token_id": "t", "session_id": "s", "cluster_id": "a" * 64, "asset_id": "1", "report_id": "1", "rule_id": "1",
           "batch_id": "1", "request_id": "1", "cve_id": "CVE-2026-0001", "name": "bash", "repo_name": "nginx"}


def _client(repo, clock):
    settings = ApiSettings(ingest_tokens=(STATIC["ingest"],), read_tokens=(STATIC["read"],), admin_tokens=(STATIC["admin"],))
    return TestClient(create_app(repo, settings, clock=clock, env={"SWINV_JWT_SECRET": "k" * 40}), raise_server_exceptions=False)


def _seed_assigned(client, service):
    """h1 만 맡은 담당자. h2 는 범위 밖이다."""
    for host_id, name in (("h1", "web01"), ("h2", "db01")):
        service.ingest(make_snapshot(host_id=host_id, hostname=name, packages=[dpkg("bash", "5.2")], interfaces=[iface(addresses=(f"10.0.0.{len(host_id) + ord(host_id[1])}/24",))]))
    user = create_user(client, "keeper", "request")
    create_user(client, "admin-a", "admin")
    granted = client.put(f"/v1/software-request-scopes/{user['id']}", headers=session(client, "admin-a"), json={"host_ids": ["h1"]})
    assert granted.status_code == 200, granted.text
    return session(client, "keeper")


@pytest.fixture
def client(repo, clock):
    return _client(repo, clock)


@pytest.fixture
def keeper(client, service):
    return _seed_assigned(client, service)


@pytest.fixture(scope="module")
def site(shared_repo):
    """역할만 확인하는 시험이 함께 쓰는 서버. 거절되거나 빈 본문으로 422 가 되는 요청만 보낸다."""
    clock = Clock()
    client = _client(shared_repo, clock)
    return client, _seed_assigned(client, IngestService(shared_repo, clock=clock))


def _call(client, method, template, headers=None):
    path = template
    for name, value in _SAMPLE.items():
        path = path.replace("{" + name + "}", value)
    return client.request(method, path, headers=headers, json={} if method != "GET" else None)


def test_every_route_is_listed_with_its_role(site):
    listed = PUBLIC | INGEST | SIGNED_IN | ASSIGNED | READ | ADMIN
    assert set(api_routes(site[0].app)) == listed


@pytest.mark.parametrize("method, template", sorted((INGEST | SIGNED_IN | ASSIGNED | READ | ADMIN) - PUBLIC))
def test_missing_and_unknown_tokens_are_refused(site, method, template):
    client, _ = site
    assert _call(client, method, template).status_code == 401
    stranger = TestClient(client.app, client=(f"{method} {template}", 1))  # 한 주소가 틀린 토큰을 계속 보내면 막힌다
    assert _call(stranger, method, template, bearer("wrong")).status_code == 401


@pytest.mark.parametrize("method, template", sorted(ADMIN))
def test_admin_routes_refuse_every_lower_role(site, method, template):
    client, keeper = site
    for headers in (bearer(STATIC["read"]), bearer(STATIC["ingest"]), keeper):
        assert _call(client, method, template, headers).status_code == 403


@pytest.mark.parametrize("method, template", sorted(READ))
def test_whole_reads_refuse_the_assigned_and_collectors(site, method, template):
    client, keeper = site
    assert _call(client, method, template, bearer(STATIC["ingest"])).status_code == 403
    refused = _call(client, method, template, keeper)
    assert (refused.status_code, refused.json()["detail"]) == (403, "전체 조회 권한이 필요합니다."), "화면이 그대로 보여 준다"
    assert _call(client, method, template, bearer(STATIC["read"])).status_code != 403


@pytest.mark.parametrize("method, template", sorted(ASSIGNED))
def test_assigned_routes_accept_the_assigned_but_not_collectors(site, method, template):
    client, keeper = site
    assert _call(client, method, template, bearer(STATIC["ingest"])).status_code == 403
    assert _call(client, method, template, keeper).status_code not in (401, 403, 500)


@pytest.mark.parametrize("method, template", sorted(APPROVAL))
def test_approval_routes_refuse_read_only_callers(site, method, template):
    client, _ = site
    assert _call(client, method, template, bearer(STATIC["read"])).status_code == 403


@pytest.mark.parametrize("method, template", sorted(INGEST))
def test_collector_routes_refuse_everyone_else(site, method, template):
    client, keeper = site
    for headers in (bearer(STATIC["read"]), bearer(STATIC["admin"]), keeper):
        assert _call(client, method, template, headers).status_code == 403


def test_the_assigned_see_only_their_hosts(client, keeper, clock, service):
    from datetime import timedelta

    from tests.server.conftest import T0

    clock.advance(hours=1)
    for host_id, name in (("h1", "web01"), ("h2", "db01")):
        service.ingest(make_snapshot(host_id=host_id, hostname=name, at=T0 + timedelta(hours=1), packages=[dpkg("bash", "5.3")]))
    assert [h["host_id"] for h in client.get("/v1/hosts", headers=keeper).json()] == ["h1"]
    csv = client.get("/v1/hosts?format=csv", headers=keeper).text
    assert "web01" in csv and "db01" not in csv
    assert client.get("/v1/hosts/h1", headers=keeper).status_code == 200
    assert client.get("/v1/hosts/h1/software-summary", headers=keeper).status_code == 200
    for path in ("/v1/hosts/h2", "/v1/hosts/h2/software-summary"):
        assert client.get(path, headers=keeper).status_code == 404, "존재 여부도 알리지 않는다"
    for path in ("/v1/events", "/v1/events?page=1", "/v1/events?host=h2", "/v1/events?format=csv"):
        response = client.get(path, headers=keeper)
        assert response.status_code == 200 and "h2" not in response.text and "db01" not in response.text, path
    events = client.get("/v1/events?page=1", headers=keeper).json()
    assert events["items"] and events["total"] == len(events["items"]), "합계도 볼 수 있는 이력만 센다"


def test_the_assigned_see_vulnerabilities_of_all_their_hosts_at_once(client, repo, keeper, service):
    from tests.server.test_v4_read_projections import _match, _nvd

    repo.upsert_nvd_vulnerabilities([_nvd("CVE-2026-0001")], "2026-11-05T00:00:00.000000Z")
    _match(repo, "CVE-2026-0001", "dpkg", "bash", "amd64", "affected_confirmed", repo.get_user("admin-a", by_name=True)["id"],
           "2026-11-05T00:00:00.000000Z", ["5.2"])
    [listed] = client.get("/v1/vulnerabilities", headers=keeper).json()["items"]
    assert (listed["cve_id"], listed["host_count"]) == ("CVE-2026-0001", 1)
    detail = client.get("/v1/vulnerabilities/CVE-2026-0001", headers=keeper)
    assert detail.status_code == 200 and "web01" in detail.text and "db01" not in detail.text and '"h2"' not in detail.text
    everyone = client.get("/v1/vulnerabilities/CVE-2026-0001", headers=bearer(STATIC["read"])).text
    assert "web01" in everyone and "db01" in everyone


def test_scope_changes_apply_to_the_next_request(client, keeper, clock, service):
    from datetime import timedelta

    from tests.server.conftest import T0

    clock.advance(hours=1)
    service.ingest(make_snapshot(host_id="h1", hostname="web01", at=T0 + timedelta(hours=1), packages=[dpkg("bash", "5.3")]))
    assert client.get("/v1/events", headers=keeper).json()
    admin = session(client, "admin-a")
    user_id = client.get("/v1/auth/me", headers=keeper).json()["user_id"]
    client.put(f"/v1/software-request-scopes/{user_id}", headers=admin, json={"host_ids": []})
    assert client.get("/v1/hosts", headers=keeper).json() == []
    assert client.get("/v1/hosts/h1", headers=keeper).status_code == 404
    assert client.get("/v1/events", headers=keeper).json() == [], "빈 범위는 전체가 아니라 아무것도 아니다"
    assert client.get("/v1/events?page=1", headers=keeper).json()["total"] == 0


def test_a_read_token_of_the_assigned_sees_what_they_see(client, keeper):
    """담당자의 스크립트에 쓰는 토큰. 할당을 바꾸면 이미 나간 토큰도 바로 따라간다."""
    admin = session(client, "admin-a")
    me = client.get("/v1/auth/me", headers=keeper).json()
    assert me["assigned_only"] is True
    issued = client.post("/v1/tokens", headers=admin, json={"name": "report", "user_id": me["user_id"], "role": "read"})
    assert issued.status_code == 201, issued.text
    token = bearer(issued.json()["access_token"])
    assert [h["host_id"] for h in client.get("/v1/hosts", headers=token).json()] == ["h1"]
    assert client.get("/v1/whoami", headers=token).json() == {"role": "read"} and client.get("/v1/auth/me", headers=token).json()["assigned_only"] is True
    assert client.get("/v1/reports", headers=token).status_code == 403, "전체를 보는 권한은 아니다"
    assert client.get("/v1/software-request-batches", headers=token).status_code == 403, "신청은 로그인해서 한다"
    client.put(f"/v1/software-request-scopes/{me['user_id']}", headers=admin, json={"host_ids": ["h2"]})
    assert [h["host_id"] for h in client.get("/v1/hosts", headers=token).json()] == ["h2"]


def test_mcp_shows_the_assigned_only_their_hosts(client, keeper):
    from tests.server.test_integrations import call, rpc

    with TestClient(client.app) as running:
        assert "db01" in str(call(running, "inventory_hosts", headers=bearer(STATIC["read"])))
        mine = str(call(running, "inventory_hosts", headers=keeper))
        assert "web01" in mine and "db01" not in mine
        assert rpc(running, headers=bearer(STATIC["ingest"])).status_code == 403
