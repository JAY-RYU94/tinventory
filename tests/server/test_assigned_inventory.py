"""담당자 조회는 목록, 내보내기, 집계와 개별 레코드 모두 같은 할당을 따른다."""
import pytest

from swinventory.common.models import ContainerRecord, K8sNodeInfo, ListeningPort, NetworkInterface, PackageRecord
from swinventory.server.domain import ChangeEvent, EventType
from swinventory.server.timeutil import normalize_ts
from tests.server.test_package_mapping import CVE, DEBIAN, OTHER, PackageFeed, install
from tests.server.test_vulnerabilities import AD, _client, _session, _user


@pytest.fixture
def assigned(repo, clock):
    client = _client(repo, clock)
    admin = _user(client, "inventory-admin", "admin")
    owner = _user(client, "inventory-owner", "request")
    headers = _session(client, owner["username"])
    feed = client.app.state.feed_schedule.feeds
    feed.fetcher = PackageFeed()
    at = normalize_ts(clock())
    for host, version in [("mine", "1"), ("private-host", "2")]:
        packages = [PackageRecord("dpkg", "sample", version, "amd64", "sample", version,
                                  package_type="os" if version == "1" else "library")]
        feed.fetcher.answers[("Debian:12", "sample", version)] = [CVE]
        if version == "2":
            packages.append(PackageRecord("dpkg", "secret-app", "2", "amd64", "secret-app", "2"))
            feed.fetcher.answers[("Debian:12", "secret-app", "2")] = [CVE, OTHER]
        install(feed, DEBIAN, *packages, host=host, running="6.1." + version)
        repo.replace_interfaces(host, [NetworkInterface("eth0", addresses=("10.0.0.1/24",))])
        repo.replace_ports(host, [ListeningPort("tcp", 8080, "0.0.0.0")])
        repo.replace_containers(host, [ContainerRecord("docker", version * 12, host, "example/" + host, state="running")])
        repo.save_k8s(host, K8sNodeInfo("aa" * 32, "https://example.invalid"), at)
        repo.add_events(host, None, at, [ChangeEvent(EventType.OS_CHANGED, "os", host)])
        response = client.post("/v1/assets", headers=AD, json={
            "asset_no": "asset-" + host, "host_id": host, "hostname": host, "kind": "physical"})
        assert response.status_code == 201, response.text
    feed.sync_automated_matches(admin["id"])
    scope = "/v1/software-request-scopes/" + owner["id"]
    assert client.put(scope, headers=_session(client, "inventory-admin"), json={"host_ids": ["mine"]}).status_code == 200
    return client, headers, scope


def test_assigned_inventory(assigned):
    client, headers, scope = assigned
    def get(path):
        response = client.get("/v1/" + path, headers=headers)
        assert response.status_code == 200, (path, response.text)
        assert "private-host" not in response.text and "secret-app" not in response.text, path
        return response

    assert get("overview").json()["host_count"] == 1
    assert get("overview").json()["vulnerability_summary"]["confirmed_cve_count"] == 1
    assert [h["host_id"] for h in get("hosts").json()] == ["mine"]
    assert get("hosts?q=private").json() == []
    assert [h["host_id"] for h in client.get("/v1/hosts", headers={**headers, "X-Registration-Since": "initial"}).json()] == ["mine"]
    assert get("network/ip-conflicts").json() == []
    assert get("network/ports").json()[0]["host_count"] == 1
    assert get("overview").json()["containers"]["running_container_count"] == 1
    assert get("events?page=1&page_size=1").json()["total"] == 1
    assert get("events?format=csv").headers["X-Total-Count"] == "1"
    assert get("events?host=private-host").json() == []
    assert get("kernels").json() == [{"version": "6.1.1", "host_count": 1}]
    assert get("software").json() == [{"name": "sample", "version_count": 1, "host_count": 1}]
    assert get("software-catalog").json()["total"] == 1
    assert get("software-installations?name=sample&version=2").json()["total"] == 0
    assert get("vulnerabilities?q=secret-app").json()["total"] == 0
    assert get("vulnerabilities?host=private-host").json()["total"] == 0
    exported = get("vulnerabilities?format=csv&q=sample&impact=affected").text
    assert CVE in exported and "asset-mine" in exported and OTHER not in exported
    assert CVE not in get("vulnerabilities?format=csv&q=secret-app").text
    assert CVE not in get("vulnerabilities?format=csv&host=private-host").text
    result = get("vulnerabilities?q=sample").json()
    assert result["total"] == 1 and result["items"][0]["host_count"] == 1
    match, = get("vulnerabilities/" + CVE).json()["matches"]
    assert match["affected_versions"] == ["1"]
    assert [h["host_id"] for h in match["observed_installations"]] == ["mine"]
    for path in ("hosts/mine", "hosts/mine/software-summary", "software/sample", "software-hosts",
                 "software-products", "assets", "assets/summary", "software-versions?name=sample",
                 "vulnerability-products", "events?page=1", "network/ports", "network/ip-conflicts",
                 "images", "k8s/clusters", "software-requests", "software-request-batches"):
        get(path)
    for path in ("hosts", "kernels/hosts", "assets", "events", "network/ips", "network/listening", "containers"):
        assert "text/csv" in get(path + "?format=csv").headers["content-type"]
    for path in ("hosts/private-host", "hosts/private-host/software-summary", "software/secret-app",
                 "vulnerabilities/" + OTHER):
        assert client.get("/v1/" + path, headers=headers).status_code == 404, path
    for path in ("network/ip-ranges", "reports", "reports/facts", "enrollment", "settings/kernel-policy", "settings/vulnerability-sync",
                 "software-preapprovals", "users", "tokens"):
        assert client.get("/v1/" + path, headers=headers).status_code == 403, path
    assert client.put(scope, headers=_session(client, "inventory-admin"), json={"host_ids": []}).status_code == 200
    assert get("hosts").json() == []
    assert get("overview").json()["host_count"] == get("vulnerabilities").json()["total"] == 0
    assert len(get("vulnerabilities?format=csv").text.splitlines()) == 1
    assert client.get("/v1/hosts/mine", headers=headers).status_code == 404
    assert client.get("/v1/vulnerabilities/" + CVE, headers=headers).status_code == 404
    for global_headers in (AD, {"Authorization": "Bearer read-tok"}):
        assert client.get("/v1/overview", headers=global_headers).json()["host_count"] == 2
        assert client.get("/v1/vulnerabilities", headers=global_headers).json()["total"] == 2


def test_delegated_read_tokens_follow_owner(assigned):
    client, _, scope = assigned
    delegated = []
    for role in ("read", "request"):
        token = client.post("/v1/tokens", headers=AD, json={
            "user_id": scope.split("/")[-1], "role": role, "name": "inventory-view"})
        assert token.status_code == 201, token.text
        headers = {"Authorization": "Bearer " + token.json()["access_token"]}
        assert [h["host_id"] for h in client.get("/v1/hosts", headers=headers).json()] == ["mine"]
        assert client.get("/v1/hosts/private-host/software-summary", headers=headers).status_code == 404
        assert client.get("/v1/reports", headers=headers).status_code == 403
        assert client.get("/v1/software-requests", headers=headers).status_code == 403
        delegated.append(headers)
    assert client.put(scope, headers=_session(client, "inventory-admin"), json={"host_ids": []}).status_code == 200
    for headers in delegated:
        assert client.get("/v1/hosts", headers=headers).json() == []


def test_type_filter_applies_to_catalog_version_and_installation(assigned):
    client, headers, _ = assigned
    for kind, version in (("os", "1"), ("library", "2")):
        query = {"package_type": kind, "name": "sample"}
        result = client.get("/v1/software-catalog", headers=AD, params=query).json()
        assert result["items"] == [{"name": "sample", "version_count": 1, "host_count": 1}]
        versions = client.get("/v1/software-versions", headers=AD, params=query).json()
        assert versions == [{"version": version, "host_count": 1}]
        for v in ("1", "2"):
            items = client.get("/v1/software-installations", headers=AD, params={**query, "version": v}).json()
            assert items["total"] == items["host_count"] == int(v == version)
    assert client.get("/v1/software-catalog?package_type=library", headers=headers).json()["total"] == 0
    assert client.get("/v1/software-catalog?package_type=bad", headers=headers).status_code == 422


def test_revocation_hides_existing_applications_and_actions(assigned):
    client, headers, scope = assigned
    admin = _session(client, "inventory-admin")
    product = {"source": "dpkg", "name": "sample", "arch": "amd64"}
    assert client.put("/v1/software-products/classification", headers=admin, json={
        **product, "category": "business_app", "product_name": "App", "publisher": "Test",
        "evidence": "업무용 소프트웨어로 분류합니다."}).status_code == 200
    response = client.post("/v1/software-request-batches", headers=headers, json={
        "items": [{**product, "version": "1"}], "purpose": "담당 서버의 승인 내역을 확인합니다.", "host_id": "mine"})
    assert response.status_code == 201, response.text
    batch = response.json()
    item = batch["items"][0]
    assert client.put(scope, headers=admin, json={"host_ids": ["private-host"]}).status_code == 200
    for collection, key in (("software-request-batches", batch["id"]), ("software-requests", item["id"])):
        endpoint = "/v1/" + collection
        assert client.get(endpoint, headers=headers).json()["total"] == 0
        assert client.get(f"{endpoint}/{key}", headers=headers).status_code == 404
        assert client.get(f"{endpoint}/{key}", headers=admin).status_code == 200
    assert client.post(f"/v1/software-requests/{item['id']}/actions", headers=headers,
                       json={"action": "withdraw", "expected_revision": item["revision"]}).status_code == 404


def test_mcp_matches_rest_scope_across_callers(assigned):
    from tests.server.test_integrations import call

    client, headers, scope = assigned
    with client:
        mine = call(client, "inventory_hosts", headers=headers)["structuredContent"]
        assert mine["total"] == 1 and mine["items"][0]["host_id"] == "mine"
        assert call(client, "inventory_overview", headers=AD)["structuredContent"]["host_count"] == 2
        for tool in ("inventory_software", "inventory_ips", "inventory_containers"):
            hidden = call(client, tool, {"host": "private-host"}, headers=headers)
            assert hidden["structuredContent"]["total"] == 0
        assert client.put(scope, headers=_session(client, "inventory-admin"), json={"host_ids": []}).status_code == 200
        assert call(client, "inventory_hosts", headers=headers)["structuredContent"]["total"] == 0
