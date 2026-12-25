"""업무용 앱의 제품 목록과 중앙 허용 목록: 정렬이 모든 쪽에 걸리고, 쪽을 넘겨도 빠지거나 겹치는 행이 없는가."""
from __future__ import annotations

import threading

import pytest
from sqlalchemy import event

from swinventory.common.models import PackageRecord
from swinventory.server.services.ingest import IngestService
from tests.server.approvals import office, product
from tests.server.conftest import Clock, dpkg, make_snapshot

PRODUCTS, RULES = "/v1/software-products", "/v1/software-preapprovals"
PRODUCT_SORTS, RULE_SORTS = ("name", "category", "installs"), ("name", "source", "arch", "registered_by", "registered_at")


@pytest.fixture(scope="module")
def catalog(shared_repo):
    """CorpDesk·CorpNotes 는 두 대에, slack 은 네 대에 있다. x-tool 의 제품 표시명은 Archive Viewer 다. slack 은 어느 유형인지 알리지 않는 에이전트도 보냈다."""
    site = office(shared_repo, Clock())
    slack = PackageRecord("registry", "slack", "4.0", "x64", package_type="application")
    site.install("app3", dpkg("x-tool", "1.0"), PackageRecord("dpkg", "bash", "5.2", "amd64", package_type="os"),
                 PackageRecord("pypi", "requests", "2.32", "", package_type="library"), slack, sources=("dpkg", "pypi", "registry"))
    for host_id in ("app4", "app5"):
        site.install(host_id, slack, sources=("registry",))
    site.install("app6", PackageRecord("registry", "slack", "4.0", "x64"), sources=("registry",))
    classified = site.client.put("/v1/software-products/classification", headers=site.headers("alice"), json={
        "source": "dpkg", "name": "x-tool", "arch": "amd64", "category": "business_app", "product_name": "Archive Viewer", "evidence": "제품을 확인했습니다."})
    assert classified.status_code == 200, classified.text
    for who, item in (("bob", product("zeta")), ("alice", product("Beta", source="rpm", arch="x86_64")), ("alice", product("alpha", "2.0", source="npm", arch="")),
                      ("bob", product("alpha", "1.0", source="npm", arch=""))):
        site.clock.advance(seconds=1)
        assert site.post(who, RULES, item).status_code == 201
    return site


def shown(rows):
    return [row["product_name"] or row["name"] for row in rows]


@pytest.mark.parametrize("params, names", [
    ({}, ["Archive Viewer", "bash", "CorpDesk", "CorpNotes", "requests", "slack", "slack"]),
    ({"sort": "name", "direction": "desc"}, ["slack", "slack", "requests", "CorpNotes", "CorpDesk", "bash", "Archive Viewer"]),
    ({"sort": "installs", "direction": "desc"}, ["slack", "CorpDesk", "CorpNotes", "Archive Viewer", "bash", "requests", "slack"]),
    ({"sort": "category"}, ["Archive Viewer", "CorpDesk", "CorpNotes", "requests", "slack", "slack", "bash"]),
], ids=["default", "name", "installs", "category"])
def test_products_are_ordered_by_what_the_list_shows(catalog, params, names):
    assert shown(catalog.get("read", PRODUCTS, **params)["items"]) == names


@pytest.mark.parametrize("params, versions", [
    ({}, ["alpha 2.0", "alpha 1.0", "Beta 1.0", "zeta 1.0"]),
    ({"sort": "registered_at", "direction": "desc"}, ["alpha 1.0", "alpha 2.0", "Beta 1.0", "zeta 1.0"]),
    ({"sort": "registered_by"}, ["alpha 2.0", "Beta 1.0", "alpha 1.0", "zeta 1.0"]),
    ({"sort": "source", "direction": "desc"}, ["Beta 1.0", "alpha 2.0", "alpha 1.0", "zeta 1.0"]),
], ids=["default", "registered_at", "registered_by", "source"])
def test_allowed_software_can_be_sorted(catalog, params, versions):
    assert [f"{row['name']} {row['version']}" for row in catalog.get("read", RULES, **params)["items"]] == versions


@pytest.mark.parametrize("path, sort", [*((PRODUCTS, sort) for sort in PRODUCT_SORTS), *((RULES, sort) for sort in RULE_SORTS)])
@pytest.mark.parametrize("direction", ["asc", "desc"])
def test_turning_pages_neither_repeats_nor_skips_a_row(catalog, path, sort, direction):
    order = {"sort": sort, "direction": direction}
    everything = catalog.get("read", path, **order, page_size=200)
    pages = [row for number in range(1, everything["total"] + 1) for row in catalog.get("read", path, **order, page=number, page_size=1)["items"]]
    assert pages == everything["items"] and len(pages) == everything["total"]


@pytest.mark.parametrize("path", [PRODUCTS, RULES])
@pytest.mark.parametrize("params", [{"sort": "unknown"}, {"direction": "up"}])
def test_an_order_the_list_does_not_have_is_refused(catalog, path, params):
    assert catalog.client.get(path, headers=catalog.headers("read"), params=params).status_code == 422


def test_an_unclassified_product_shows_what_the_agent_reported(catalog):
    evidence = {(row["name"], row["package_type"]): row["classification_evidence"] for row in catalog.get("read", PRODUCTS)["items"]}
    checked = "제품과 사용 범위를 확인했습니다."
    assert evidence == {("bash", "os"): "에이전트 수집: OS 패키지", ("requests", "library"): "에이전트 수집: 프로젝트 의존성",
                        ("slack", "application"): "에이전트 수집: 설치형 애플리케이션", ("slack", ""): "",
                        ("x-tool", "os"): "제품을 확인했습니다.", ("CorpDesk", "os"): checked, ("CorpNotes", "os"): checked}


def spread(repo, **order):
    """제품마다 (이름, 보고한 유형, 설치, 서버, 버전)."""
    _, rows = repo.list_software_products("", None, **{"sort": "name", "direction": "asc", "offset": 0, "limit": 50, **order})
    return [(row["name"], row["package_type"], row["install_count"], row["host_count"], row["version_count"]) for row in rows]


def test_a_server_with_two_versions_is_one_server(repo, clock):
    kernel = [PackageRecord("rpm", "kernel-core", version, "x86_64", package_type="os") for version in ("5.14.0-1", "5.14.0-2")]
    for host_id, packages in (("h1", kernel), ("h2", kernel[1:]), ("h3", [PackageRecord("rpm", "kernel-core", "5.14.0-2", "x86_64")])):
        IngestService(repo, clock).ingest(make_snapshot(host_id=host_id, packages=packages, sources=["rpm"]))
    assert spread(repo) == [("kernel-core", "", 1, 1, 1), ("kernel-core", "os", 3, 2, 2)]
    assert spread(repo, offset=1) == [("kernel-core", "os", 3, 2, 2)]


def test_counts_belong_to_the_moment_the_products_were_chosen(file_repo, clock):
    """보일 제품을 고른 뒤에 그 제품의 서버와 버전을 센다. 그 사이에 제품이 지워져도 지워지기 전의 수를 온전히 보인다."""
    def report(*names):
        clock.advance(seconds=1)
        IngestService(file_repo, clock).ingest(make_snapshot(at=clock(), packages=[dpkg(name, "1") for name in names]))

    report("gone", "kept")
    writer = threading.Thread(target=report, args=("kept",))

    @event.listens_for(file_repo._engine, "after_cursor_execute")
    def remove_after_choosing(_conn, _cursor, statement, *_):
        if "GROUP BY installed_packages.source" in statement and writer.ident is None:
            writer.start()
            writer.join(1)  # SQLite 에서는 읽기가 끝나야 저장된다

    assert spread(file_repo) == [("gone", "", 1, 1, 1), ("kept", "", 1, 1, 1)]
    writer.join(30)
    assert spread(file_repo) == [("kept", "", 1, 1, 1)]
