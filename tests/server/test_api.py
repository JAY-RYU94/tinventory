from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from swinventory.server.app import ApiSettings, create_app
from tests.server.conftest import T0, dpkg, make_snapshot, rpm

ING, RD, AD = {"Authorization": "Bearer ing-tok"}, {"Authorization": "Bearer read-tok"}, {"Authorization": "Bearer adm-tok"}


@pytest.fixture
def client(repo, clock):
    settings = ApiSettings(ingest_tokens=("ing-tok",), read_tokens=("read-tok",), admin_tokens=("adm-tok",))
    return TestClient(create_app(repo, settings, clock=clock))


def push(client, snap, headers=ING):
    return client.post("/v1/ingest", json=snap.to_dict(), headers=headers)


def seed(client):
    push(client, make_snapshot(host_id="a", hostname="web01", kernel="5.15-91",
                               installed=["5.15-91", "5.15-100"], reboot=True,
                               packages=[dpkg("openssl", "3.0.2"), dpkg("bash", "5.1")]))
    push(client, make_snapshot(host_id="b", hostname="web02", kernel="5.15-100",
                               packages=[dpkg("openssl", "3.0.13")]))
    push(client, make_snapshot(host_id="c", hostname="db01", kernel="5.15-100",
                               packages=[], collected=["os", "kernel"], errors={"software.dpkg": "x"}))


def test_auth_matrix(client):
    snap = make_snapshot().to_dict()
    assert client.post("/v1/ingest", json=snap).status_code == 401
    assert client.post("/v1/ingest", json=snap, headers={"Authorization": "Bearer nope"}).status_code == 401
    assert client.post("/v1/ingest", json=snap, headers=RD).status_code == 403
    assert client.get("/v1/hosts", headers=ING).status_code == 403
    assert client.get("/v1/hosts").status_code == 401
    assert client.get("/v1/hosts", headers=RD).status_code == 200
    assert client.get("/v1/hosts", headers=AD).status_code == 200
    assert client.put("/v1/hosts/h1/tags", json={"team": "x"}, headers=RD).status_code == 403


def test_ingest_response_and_validation(client):
    r = push(client, make_snapshot())
    assert r.status_code == 200 and r.json() == {"status": "baseline", "event_count": 0}
    bad = make_snapshot().to_dict()
    bad["collected_at"] = "not-a-date"
    assert client.post("/v1/ingest", json=bad, headers=ING).status_code == 422
    assert client.post("/v1/ingest", json={"host_id": "x"}, headers=ING).status_code == 422


def test_hosts_and_host_detail(client):
    seed(client)
    hosts = client.get("/v1/hosts", headers=RD).json()
    assert {h["host_id"] for h in hosts} == {"a", "b", "c"}
    d = client.get("/v1/hosts/a", headers=RD).json()
    assert d["kernel"]["reboot_required"] is True
    assert [p["name"] for p in d["packages"]] == ["bash", "openssl"]
    assert client.get("/v1/hosts/zzz", headers=RD).status_code == 404


def test_kernel_distribution_and_hosts(client):
    seed(client)
    dist = {k["version"]: k["host_count"] for k in client.get("/v1/kernels", headers=RD).json()}
    assert dist == {"5.15-91": 1, "5.15-100": 2}
    rows = client.get("/v1/kernels/hosts", params={"reboot_required": "true"}, headers=RD).json()
    assert [(r["host_id"], r["running"], r["latest_installed"]) for r in rows] == [("a", "5.15-91", "5.15-100")]
    rows = client.get("/v1/kernels/hosts", params={"running": "5.15-100"}, headers=RD).json()
    assert {r["host_id"] for r in rows} == {"b", "c"}


def test_software_search_and_detail(client):
    seed(client)
    found = client.get("/v1/software", params={"q": "SSL"}, headers=RD).json()
    assert [(f["name"], f["host_count"], f["version_count"]) for f in found] == [("openssl", 2, 2)]
    assert client.get("/v1/software", params={"q": "%"}, headers=RD).json() == []  # 와일드카드 이스케이프
    d = client.get("/v1/software/openssl", headers=RD).json()
    assert {v["version"]: v["host_count"] for v in d["versions"]} == {"3.0.2": 1, "3.0.13": 1}
    assert {(h["host_id"], h["version"]) for h in d["hosts"]} == {("a", "3.0.2"), ("b", "3.0.13")}


def test_events_filters(client, clock):
    seed(client)
    push(client, make_snapshot(host_id="a", at=T0 + timedelta(hours=1), kernel="5.15-100",
                               packages=[dpkg("openssl", "3.0.13")]))
    ev = client.get("/v1/events", headers=RD).json()
    assert {e["event_type"] for e in ev} == {"package_removed", "package_version_changed", "kernel_changed"}
    only = client.get("/v1/events", params={"type": "kernel_changed", "host": "a"}, headers=RD).json()
    assert [(e["old_value"], e["new_value"], e["hostname"]) for e in only] == [("5.15-91", "5.15-100", "web01")]
    future = (T0 + timedelta(days=1)).isoformat()
    assert client.get("/v1/events", params={"since": future}, headers=RD).json() == []


def test_overview(client, clock):
    seed(client)
    clock.advance(hours=1)
    o = client.get("/v1/overview", headers=RD).json()
    assert o["host_count"] == 3
    assert o["healthy_count"] == 2          # c 는 마지막 수집에 오류
    assert o["healthy_rate"] == pytest.approx(2 / 3)
    assert o["reboot_required_count"] == 1
    assert (o["stale_count"], o["error_count"]) == (0, 1)
    assert {k["version"]: k["host_count"] for k in o["kernel_distribution"]} == {"5.15-91": 1, "5.15-100": 2}
    clock.advance(hours=100)  # 수집이 끊기면 정상률에서 빠진다
    o = client.get("/v1/overview", headers=RD).json()
    assert (o["healthy_count"], o["stale_count"], o["error_count"]) == (0, 3, 0)


@pytest.mark.parametrize("method, path", [("get", "/v1/hosts/none"), ("get", "/v1/hosts/none/snapshots"), ("put", "/v1/hosts/none/tags"),
                                          ("delete", "/v1/hosts/none"), ("get", "/v1/images/none"), ("get", "/v1/k8s/clusters/none"),
                                          ("put", "/v1/k8s/clusters/none/name"), ("get", "/v1/software/none")])
def test_what_is_missing_is_said_in_words_a_person_can_act_on(client, method, path):
    response = client.request(method, path, headers=AD, **({"json": {"name": "prod"}} if method == "put" else {}))
    assert response.status_code == 404 and "찾을 수 없습니다" in response.json()["detail"]


@pytest.mark.parametrize("tags, says", [({"a:b": "x"}, "':'"), ({"": "x"}, "1~64자"), ({"k" * 65: "x"}, "1~64자"), ({"team": "x" * 256}, "255자"), ({"team": "a\x1bb"}, "제어문자")])
def test_a_wrong_tag_is_refused_with_the_rule_it_breaks(client, tags, says):
    refused = client.put("/v1/hosts/h1/tags", json=tags, headers=AD)
    assert refused.status_code == 422 and says in refused.json()["detail"] and refused.json()["detail"].endswith("요.")
    for query in ("env", ":prod"):
        unread = client.get("/v1/hosts", params={"tag": query}, headers=RD)
        assert unread.status_code == 422 and "이름:값" in unread.json()["detail"]


def test_tags_roundtrip_and_filter(client):
    seed(client)
    r = client.put("/v1/hosts/a/tags", json={"team": "infra", "env": "prod"}, headers=AD)
    assert r.status_code == 200
    assert client.get("/v1/hosts/a", headers=RD).json()["tags"] == {"team": "infra", "env": "prod"}
    client.put("/v1/hosts/a/tags", json={"team": "infra"}, headers=AD)  # 전체 교체
    assert client.get("/v1/hosts/a", headers=RD).json()["tags"] == {"team": "infra"}
    assert client.put("/v1/hosts/zzz/tags", json={}, headers=AD).status_code == 404
    rows = client.get("/v1/kernels/hosts", headers=RD).json()
    assert next(r for r in rows if r["host_id"] == "a")["tags"] == {"team": "infra"}


def test_tags_changed_since_they_were_read_are_not_overwritten(client):
    """상세를 열어 둔 사이 다른 관리자가 저장한 태그를, 옛 화면의 저장이 알리지 않고 지우면 안 된다."""
    seed(client)
    now = lambda: client.get("/v1/hosts/a", headers=RD).json()["tags"]
    save = lambda body: client.put("/v1/hosts/a/tags", json=body, headers=AD)
    opened = now()
    assert save({"team": "infra"}).status_code == 200
    refused = save({"tags": {"env": "prod"}, "expected_tags": opened})
    assert refused.status_code == 409 and "그사이 다른 관리자가" in refused.json()["detail"]
    assert now() == {"team": "infra"}
    assert save({"tags": {"team": "infra"}, "expected_tags": opened}).status_code == 200    # 저장하고 답만 잃어 다시 보냈다
    assert save({"tags": {"team": "infra", "env": "prod"}, "expected_tags": now()}).json() == {"tags": {"team": "infra", "env": "prod"}}
    assert now() == {"team": "infra", "env": "prod"}
    assert save({"tags": {}}).status_code == 200 and now() == {}
    assert save({"tags": "x", "expected_tags": "y"}).status_code == 200 and now() == {"tags": "x", "expected_tags": "y"}    # 그런 이름의 태그


@pytest.mark.parametrize("body", [{"tags": {"a:b": "x"}}, {"tags": {"a": 1}}, {"tags": {}, "expected_tags": 3}, {"tags": {}, "more": {}}, ["team"], None])
def test_a_wrong_tag_document_is_refused(client, body):
    seed(client)
    assert client.put("/v1/hosts/a/tags", json=body, headers=AD).status_code == 422


def test_rpm_multi_version_visible_in_software_detail(client):
    push(client, make_snapshot(host_id="r", sources=("rpm",), kernel="5.14-362",
                               installed=["5.14-362", "5.14-427"], reboot=True,
                               packages=[rpm("kernel-core", "5.14-362"), rpm("kernel-core", "5.14-427")]))
    d = client.get("/v1/software/kernel-core", headers=RD).json()
    assert {v["version"] for v in d["versions"]} == {"5.14-362", "5.14-427"}


def test_software_server_summary_and_detail_scope(client):
    seed(client)
    response = client.get('/v1/software-hosts', params={'q': 'open', 'host': 'a'}, headers=RD)
    assert response.status_code == 200
    rows = response.json()
    assert len(rows) == 1 and rows[0]['host_id'] == 'a' and rows[0]['package_count'] == 1
    assert client.get('/v1/software-hosts', params={'host': 'missing'}, headers=RD).json() == []
    assert client.get('/v1/software-hosts', params={'q': '%'}, headers=RD).json() == []
    detail = client.get('/v1/software/openssl', params={'host': 'b'}, headers=RD).json()
    assert detail['hosts'] and {row['host_id'] for row in detail['hosts']} == {'b'}
    assert detail['versions'] == [{'source': 'dpkg', 'version': '3.0.13', 'host_count': 1}]
    exported = client.get('/v1/software/openssl', params={'host': 'b', 'format': 'csv'}, headers=RD).text
    assert 'web02' in exported and 'web01' not in exported


def test_software_summary_keeps_duplicate_server_names_and_multiple_versions(client):
    for host in ('a', 'b'):
        assert push(client, make_snapshot(host_id=host, hostname='same-name', sources=('rpm', 'dpkg'), packages=[
            rpm('kernel-core', '1.0'), rpm('kernel-core', '2.0'), dpkg('bash', '5.1')])).status_code == 200
    rows = client.get('/v1/software-hosts', params={'q': 'kernel'}, headers=RD).json()
    assert {r['host_id'] for r in rows} == {'a', 'b'}
    assert len(rows) == 2 and all(r['package_count'] == 2 for r in rows)
    assert all('packages' not in r for r in rows)
    scoped = client.get('/v1/software/kernel-core', params={'host': 'b', 'below': '2.0'}, headers=RD).json()
    assert [r['version'] for r in scoped['hosts']] == ['1.0']
    assert {r['host_id'] for r in scoped['hosts']} == {'b'}
    assert scoped['versions'] == [{'source': 'rpm', 'version': '2.0', 'host_count': 1}, {'source': 'rpm', 'version': '1.0', 'host_count': 1}]


def test_software_drilldown_paginates_catalog_and_exact_installations(client, repo, monkeypatch):
    for host, versions in (("a", ["1.0", "2.0", ""]), ("b", ["1.0"]), ("c", ["2.0"])):
        packages = [dpkg("same-app", version) for version in versions] + [dpkg(f"unique-{host}", "1")]
        assert push(client, make_snapshot(host_id=host, hostname=f"server-{host}", packages=packages)).is_success
    asset = client.post("/v1/assets", headers=AD, json={
        "asset_no": "A-2048", "kind": "physical", "hostname": "server-b", "primary_owner": "담당 정",
        "secondary_owner": "담당 부",
    })
    assert asset.status_code == 201, asset.text

    def unexpected_detail(*args):
        pytest.fail("버전 목록과 설치 호스트는 전체 소프트웨어 상세를 읽으면 안 된다.")

    monkeypatch.setattr(repo, "software_detail", unexpected_detail)
    catalog = client.get("/v1/software-catalog", headers=RD, params={"page": 2, "page_size": 2}).json()
    assert catalog["total"] == 4
    assert [row["name"] for row in catalog["items"]] == ["unique-b", "unique-c"]

    versions = client.get("/v1/software-versions", headers=RD, params={"name": "same-app"}).json()
    assert {row["version"]: row["host_count"] for row in versions} == {"1.0": 2, "2.0": 2, "": 1}
    assert all(set(row) == {"source", "version", "host_count"} for row in versions)
    versions_a = client.get("/v1/software-versions", headers=RD, params={"name": "same-app", "host": "a"}).json()
    assert {row["host_count"] for row in versions_a} == {1}

    params = {"name": "same-app", "version": "1.0", "page_size": 1}
    first = client.get("/v1/software-installations", headers=RD, params=params).json()
    second = client.get("/v1/software-installations", headers=RD, params={**params, "page": 2}).json()
    assert first["total"] == second["total"] == 2
    assert first["items"][0]["host_id"] == "a"
    assert second["items"][0]["host_id"] == "b"
    found = client.get("/v1/software-installations", headers=RD, params={**params, "q": "담당 부"}).json()
    assert [(item["asset_no"], item["primary_owner"], item["secondary_owner"]) for item in found["items"]] == [
        ("A-2048", "담당 정", "담당 부")]
    by_owner = client.get("/v1/software-installations", headers=RD, params={
        **params, "sort": "owners", "direction": "desc",
    }).json()
    assert by_owner["total"] == 2 and by_owner["items"][0]["host_id"] == "b"
    unrecorded = client.get("/v1/software-installations", headers=RD, params={**params, "version": ""}).json()
    assert unrecorded["total"] == 1 and unrecorded["items"][0]["host_id"] == "a"
