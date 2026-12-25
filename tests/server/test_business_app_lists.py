"""업무용 앱의 제품 목록과 중앙 허용 목록: 정렬이 모든 쪽에 걸리고, 쪽을 넘겨도 빠지거나 겹치는 행이 없는가."""
from __future__ import annotations

import pytest

from swinventory.common.models import PackageRecord
from tests.server.approvals import office, product
from tests.server.conftest import Clock, dpkg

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
