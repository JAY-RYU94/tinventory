"""소프트웨어 목록의 유형 필터. 목록에서 고른 유형은 버전과 서버로 펼쳐도 같은 것만 센다."""
from __future__ import annotations

import pytest

from swinventory.common.models import PackageRecord
from tests.server.approvals import ApprovalSite


@pytest.fixture
def site(repo, clock):
    site = ApprovalSite(repo, clock)
    site.install("app1", PackageRecord("dpkg", "redis", "7.0.15", "amd64", package_type="os"), PackageRecord("npm", "redis", "4.6.7", "", package_type="library"),
                 PackageRecord("npm", "redis", "5.0.1", "", package_type="library"), PackageRecord("dpkg", "CorpDesk", "1.0", "amd64", package_type="application"),
                 PackageRecord("dpkg", "old-agent", "1.0", "amd64"), sources=("dpkg", "npm"))
    site.install("app2", PackageRecord("npm", "redis", "5.0.1", "", package_type="library"), sources=("npm",))
    return site


def names(site, **params):
    page = site.get("read", "/v1/software-catalog", **params)
    assert page["total"] == len(page["items"])
    return [(row["name"], row["source"], row["version_count"], row["host_count"], row["source_count"]) for row in page["items"]]


def test_the_catalog_lists_one_type(site):
    assert names(site) == [("CorpDesk", "dpkg", 1, 1, 1), ("old-agent", "dpkg", 1, 1, 1), ("redis", "dpkg", 1, 1, 2), ("redis", "npm", 2, 2, 2)]
    assert names(site, package_type="os") == [("old-agent", "dpkg", 1, 1, 1), ("redis", "dpkg", 1, 1, 1)], "유형을 보내지 않는 옛 에이전트의 것은 출처로 정한다"
    assert names(site, package_type="library") == [("redis", "npm", 2, 2, 1)]
    assert names(site, package_type="application") == [("CorpDesk", "dpkg", 1, 1, 1)]


def test_what_a_row_unfolds_keeps_the_type(site):
    def versions(**params):
        return [(row["source"], row["version"], row["host_count"]) for row in site.get("read", "/v1/software-versions", name="redis", **params)]

    assert versions(package_type="library") == [("npm", "5.0.1", 2), ("npm", "4.6.7", 1)] and versions(package_type="os") == [("dpkg", "7.0.15", 1)]
    for kind, count in (("library", 2), ("os", 0)):
        assert site.get("read", "/v1/software-installations", name="redis", version="5.0.1", package_type=kind)["total"] == count


@pytest.mark.parametrize("path", ["/v1/software-catalog?", "/v1/software-versions?name=redis&", "/v1/software-installations?name=redis&version=5.0.1&"])
def test_a_type_that_does_not_exist_is_refused(site, path):
    assert site.client.get(f"{path}package_type=bad", headers=site.headers("read")).status_code == 422


def test_the_number_of_sources_is_right_on_every_page(site):
    rows = [site.get("read", "/v1/software-catalog", page=page, page_size=1)["items"][0] for page in (3, 4)]
    assert [(row["source"], row["source_count"]) for row in rows] == [("dpkg", 2), ("npm", 2)]
