"""중앙 허용은 제품 단위다. 이름·출처·아키텍처가 같은 제품의 모든 버전을 모든 서버에서 허용한다."""
from __future__ import annotations

import pytest
from sqlalchemy import insert

from swinventory.server.repo import schema as S
from tests.server.approvals import office, product
from tests.server.conftest import dpkg

URL = "/v1/software-preapprovals"
KEY = {"source": "dpkg", "name": "CorpDesk", "arch": "amd64"}


@pytest.fixture
def site(repo, clock):
    site = office(repo, clock)
    site.install("app1", dpkg("CorpDesk", "1.0"), dpkg("CorpDesk", "2.0"), dpkg("CorpDesk", "1.0", "arm64"))
    return site


def allowed(site, host="app1"):
    return {(row["arch"], row["version"]) for row in site.get("read", f"/v1/hosts/{host}/software-summary")["items"] if row["centrally_allowed"]}


def catalog(site):
    return {(row["source"], row["name"], row["arch"]): row["centrally_allowed"] for row in site.get("read", "/v1/software-products")["items"]}


def test_every_version_on_every_server_is_allowed(site):
    created = site.post("alice", URL, KEY)
    assert created.status_code == 201
    assert allowed(site) == {("amd64", "1.0"), ("amd64", "2.0")} and allowed(site, "app2") == {("amd64", "1.0")}
    assert catalog(site) == {("dpkg", "CorpDesk", "amd64"): True, ("dpkg", "CorpDesk", "arm64"): False, ("dpkg", "CorpNotes", "amd64"): False}
    [row] = site.get("read", URL)["items"]
    assert row == {"id": created.json()["id"], **KEY, "registered_at": row["registered_at"], "registered_by_name": "alice"}
    assert site.post("bob", URL, KEY).status_code == 409


def test_a_version_is_refused_so_that_nobody_allows_more_than_they_meant(site):
    assert site.post("alice", URL, product("CorpDesk", "2.0")).status_code == 422
    assert site.get("read", URL)["total"] == 0


def test_rules_registered_for_single_versions_are_one_entry_and_end_together(site):
    """버전마다 등록하던 때의 DB. 어느 규칙이든 이제 제품 전체를 허용한다."""
    with site.repo._engine.begin() as c:
        c.execute(insert(S.software_preapprovals), [dict(KEY, version=version, registered_by=site.ids["alice"], registered_at="2026-01-01T00:00:00.000000Z")
                                                    for version in ("1.0", "1.1", "9.9")])
    assert allowed(site) == {("amd64", "1.0"), ("amd64", "2.0")}
    page = site.get("read", URL)
    assert page["total"] == 1
    assert site.post("alice", URL, KEY).status_code == 409
    gone = site.client.delete(f"{URL}/{page['items'][0]['id']}", headers=site.headers("alice"))
    assert gone.status_code == 200 and allowed(site) == set() and site.get("read", URL)["total"] == 0
    again = site.client.delete(f"{URL}/{page['items'][0]['id']}", headers=site.headers("alice"))
    assert again.status_code == 404 and again.json()["detail"] == "유효한 중앙 허용 항목을 찾을 수 없습니다."
    assert site.post("alice", URL, KEY).status_code == 201


def test_the_allow_list_is_not_for_the_assigned(site):
    """맡지 않은 서버에만 있는 제품의 이름이 드러난다."""
    assert site.client.get(URL, headers=site.headers("kim")).status_code == 403


def test_an_unknown_number_is_refused_and_not_an_error(site):
    for number in (0, 2**31, 99999999999999999999):
        assert site.client.delete(f"{URL}/{number}", headers=site.headers("alice")).status_code == 422
    assert site.client.get(URL, headers=site.headers("read"), params={"page": 2**31}).status_code == 422
