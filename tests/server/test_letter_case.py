"""이름은 대소문자를 가리지 않고 찾는다. 영문이 아닌 글자도 그렇다."""
from __future__ import annotations

import pytest

from tests.server.approvals import ApprovalSite, product
from tests.server.conftest import Clock, dpkg, make_snapshot
from tests.server.test_v4_read_projections import _nvd

NAMES = ("Überwachung", "ПРОГРАММА", "Großraum")


@pytest.fixture(scope="module")
def site(shared_repo):
    """이름마다 서버 한 대에 설치돼 있고, 사용 승인을 신청했다. 서버의 태그와 취약점 설명에도 그 이름이 있다."""
    site, servers = ApprovalSite(shared_repo, Clock()), {f"host-{number}": name for number, name in enumerate(NAMES)}
    for host_id, name in servers.items():
        snapshot = make_snapshot(host_id=host_id, hostname=name, at=site.clock.now, packages=[dpkg(name, "1.0")])
        assert site.post("ingest", "/v1/ingest", snapshot.to_dict()).status_code == 200
        assert site.client.put(f"/v1/hosts/{host_id}/tags", headers=site.headers("admin"), json={"owner": name}).status_code == 200
        assert site.post("alice", "/v1/software-preapprovals", product("free-" + name)).status_code == 201
        site.classify(name)
    shared_repo.upsert_nvd_vulnerabilities([{**_nvd(f"CVE-2026-{number}"), "description": name} for number, name in enumerate(NAMES)], site.after())
    site.allow_hosts("kim", *servers)
    for host_id, name in servers.items():
        site.requested("kim", host_id, product(name))
    return site


@pytest.mark.parametrize("path, params, shown", [
    ("/v1/software-catalog", {}, lambda row: row["name"]),
    ("/v1/software-approvals/unapproved", {}, lambda row: row["name"]),
    ("/v1/software-products", {}, lambda row: row["name"]),
    ("/v1/software-preapprovals", {}, lambda row: row["name"].removeprefix("free-")),
    ("/v1/software-requests", {}, lambda row: row["name"]),
    ("/v1/software-request-batches", {}, lambda row: row["host"]["hostname"]),
    ("/v1/vulnerability-products", {}, lambda row: row["name"]),
    ("/v1/vulnerabilities", {"impact": "all"}, lambda row: row["description"]),
    ("/v1/audit", {"action": "host.tags"}, lambda row: row["target_name"]),
])
@pytest.mark.parametrize("name", NAMES)
def test_a_name_is_found_however_its_letters_are_typed(site, path, params, shown, name):
    for typed in (name, name.lower(), name[1:]):
        assert [shown(row) for row in site.get("alice", path, **params, q=typed)["items"]] == [name], typed
