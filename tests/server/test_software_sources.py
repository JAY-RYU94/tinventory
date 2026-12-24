"""이름이 같아도 출처가 다르면 다른 소프트웨어다. 서버 프로그램 redis 와 npm·PyPI 의 redis 라이브러리를 섞지 않는다."""
from __future__ import annotations

import csv
import io

import pytest
from fastapi.testclient import TestClient

from swinventory.common.models import PackageRecord
from swinventory.server.app import ApiSettings, create_app
from tests.server.access import STATIC, bearer
from tests.server.conftest import make_snapshot

HOSTS = {
    "db01": [("dpkg", "redis", "7.0.15"), ("dpkg", "openssl", "3.0.13")],
    "app01": [("dpkg", "openssl", "3.0.2"), ("npm", "redis", "4.6.7"), ("npm", "redis", "5.0.1"), ("cargo", "openssl", "0.10.64")],
    "app02": [("pypi", "redis", "5.0.1")],
}


@pytest.fixture
def client(repo, clock):
    """조회 토큰으로 접속한다. HOSTS 의 서버가 등록돼 있다."""
    settings = ApiSettings(ingest_tokens=(STATIC["ingest"],), read_tokens=(STATIC["read"],))
    client = TestClient(create_app(repo, settings, clock=clock), headers=bearer(STATIC["read"]))
    for host_id, packages in HOSTS.items():
        snapshot = make_snapshot(host_id=host_id, hostname=host_id, packages=[PackageRecord(*package) for package in packages],
                                 sources=tuple({source for source, *_ in packages}))
        assert client.post("/v1/ingest", headers=bearer(STATIC["ingest"]), json=snapshot.to_dict()).status_code == 200
    return client


def get(client, path, **params):
    response = client.get(path, params=params)
    assert response.status_code == 200, response.text
    return response.json()


def found(rows, *keys):
    return [tuple(row[key] for key in keys) for row in rows]


def test_the_same_name_from_another_source_is_a_separate_row(client):
    page = get(client, "/v1/software-catalog", q="redis")
    assert page["items"] == [{"source": "dpkg", "name": "redis", "host_count": 1, "version_count": 1},
                             {"source": "npm", "name": "redis", "host_count": 1, "version_count": 2},
                             {"source": "pypi", "name": "redis", "host_count": 1, "version_count": 1}]
    assert page["total"] == 3
    assert get(client, "/v1/software", q="redis") == page["items"]


def test_the_catalog_can_be_filtered_and_sorted_by_source(client):
    page = get(client, "/v1/software-catalog", source="dpkg")
    assert found(page["items"], "source", "name", "host_count") == [("dpkg", "openssl", 2), ("dpkg", "redis", 1)] and page["total"] == 2
    assert page["sources"] == {"cargo": 1, "dpkg": 2, "npm": 1, "pypi": 1}, "고른 출처와 상관없이 고를 수 있는 출처를 모두 알려 준다"
    assert get(client, "/v1/software-catalog", source="dpkg", q="redis", host="db01")["sources"] == {"dpkg": 1}
    assert found(get(client, "/v1/software-catalog", sort="source", direction="desc")["items"], "source") == [("pypi",), ("npm",), ("dpkg",), ("dpkg",), ("cargo",)]
    empty = get(client, "/v1/software-catalog", source="rpm")
    assert (empty["total"], empty["items"]) == (0, [])
    assert found(get(client, "/v1/software", source="npm"), "source", "name") == [("npm", "redis")]


def test_the_catalog_counts_and_sorts_within_the_chosen_server(client):
    keys = ("source", "name", "host_count", "version_count")
    assert found(get(client, "/v1/software-catalog", sort="hosts", direction="desc")["items"], *keys) == [
        ("dpkg", "openssl", 2, 2), ("cargo", "openssl", 1, 1), ("dpkg", "redis", 1, 1), ("npm", "redis", 1, 2), ("pypi", "redis", 1, 1)]
    assert found(get(client, "/v1/software-catalog", sort="versions", direction="desc", page_size=2)["items"], *keys) == [
        ("dpkg", "openssl", 2, 2), ("npm", "redis", 1, 2)]
    page = get(client, "/v1/software-catalog", host="app01", sort="versions")
    assert found(page["items"], *keys) == [("cargo", "openssl", 1, 1), ("dpkg", "openssl", 1, 1), ("npm", "redis", 1, 2)]
    assert page["sources"] == {"cargo": 1, "dpkg": 1, "npm": 1}


def test_every_page_of_the_catalog_reports_the_total(client):
    pages = [get(client, "/v1/software-catalog", page=number, page_size=2) for number in (1, 2, 3, 4)]
    assert [found(page["items"], "source", "name") for page in pages] == [
        [("cargo", "openssl"), ("dpkg", "openssl")], [("dpkg", "redis"), ("npm", "redis")], [("pypi", "redis")], []]
    assert [page["total"] for page in pages] == [5, 5, 5, 5]


def test_versions_are_counted_per_source(client):
    assert get(client, "/v1/software-versions", name="redis") == [
        {"source": "dpkg", "version": "7.0.15", "host_count": 1}, {"source": "npm", "version": "5.0.1", "host_count": 1},
        {"source": "npm", "version": "4.6.7", "host_count": 1}, {"source": "pypi", "version": "5.0.1", "host_count": 1}]
    assert found(get(client, "/v1/software-versions", name="redis", source="npm"), "version") == [("5.0.1",), ("4.6.7",)]


def test_installations_of_one_source_exclude_the_others(client):
    everywhere = get(client, "/v1/software-installations", name="redis", version="5.0.1")
    assert found(everywhere["items"], "host_id", "source") == [("app01", "npm"), ("app02", "pypi")]
    only = get(client, "/v1/software-installations", name="redis", version="5.0.1", source="pypi")
    assert found(only["items"], "host_id", "source") == [("app02", "pypi")] and (only["total"], only["host_count"]) == (1, 1)


def test_servers_can_be_grouped_for_one_source(client):
    assert found(get(client, "/v1/software-hosts", source="npm"), "host_id", "package_count") == [("app01", 2)]
    assert found(get(client, "/v1/software-hosts", q="redis", source="dpkg"), "host_id", "package_count") == [("db01", 1)]


def test_versions_are_compared_only_within_one_source(client):
    for fmt in ("json", "csv"):
        refused = client.get("/v1/software/redis", params={"below": "7.0", "format": fmt})
        assert refused.status_code == 422
        assert "dpkg, npm, pypi" in refused.json()["detail"] and "source" in refused.json()["detail"]
    assert client.get("/v1/software/openssl", params={"below": "3.1"}).status_code == 422, "출처가 둘이어도 비교하지 않는다"
    assert get(client, "/v1/software/redis", below="7.0", source="dpkg")["hosts"] == [], "redis 서버는 7.0.15 라 7.0 미만이 아니다"
    assert found(get(client, "/v1/software/redis", below="5.0", source="npm")["hosts"], "host_id", "version") == [("app01", "4.6.7")]
    assert found(get(client, "/v1/software/redis", below="7.0", host="app02")["hosts"], "source") == [("pypi",)], "그 서버에는 한 출처만 있다"


def test_the_detail_of_one_source_excludes_the_others(client):
    detail = get(client, "/v1/software/redis", source="npm", version="5.0.1")
    assert found(detail["hosts"], "host_id", "source", "version") == [("app01", "npm", "5.0.1")]
    assert detail["versions"] == [{"source": "npm", "version": "5.0.1", "host_count": 1}, {"source": "npm", "version": "4.6.7", "host_count": 1}]
    assert detail["filter"] == {"source": "npm", "version": "5.0.1", "below": None}
    assert found(get(client, "/v1/software/redis")["hosts"], "host_id", "source") == [("app01", "npm"), ("app01", "npm"), ("app02", "pypi"), ("db01", "dpkg")]
    assert found(get(client, "/v1/software/redis", host="app01")["versions"], "source", "version") == [("npm", "5.0.1"), ("npm", "4.6.7")]
    exported = client.get("/v1/software/redis", params={"source": "pypi", "format": "csv"})
    assert [row["host_id"] for row in csv.DictReader(io.StringIO(exported.text.lstrip("\ufeff")))] == ["app02"]
    assert client.get("/v1/software/redis", params={"source": "rpm"}).status_code == 404
