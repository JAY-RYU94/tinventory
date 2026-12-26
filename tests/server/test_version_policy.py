"""제품마다 정하는 버전 정책. 사용 승인과 취약점 판정에는 영향을 주지 않는다."""
from __future__ import annotations

import pytest

from swinventory.server.version_policy import version_status
from tests.server.approvals import office, product
from tests.server.conftest import dpkg

URL = "/v1/software-products/version-policy"
KEY = {"source": "dpkg", "name": "CorpDesk", "arch": "amd64"}
POLICY = {"minimum_versions": ["3.13.14", "3.14.9"], "blocked_versions": ["3.15.1"]}


@pytest.fixture
def site(repo, clock):
    return office(repo, clock)


def save(site, policy=POLICY, revision=None, who="alice", **key):
    return site.client.put(URL, headers=site.headers(who), json={**KEY, **key, **policy, "expected_revision": revision})


def shown(site, name="CorpDesk"):
    [row] = site.get("read", "/v1/software-products", q=name)["items"]
    return row.get("version_policy")


@pytest.mark.parametrize("version, expected", [
    ("3.13.14", "compliant"), ("3.14.10", "compliant"), ("3.15.0", "compliant"), ("4.0.0", "compliant"), ("v3.14.9", "compliant"),
    ("3.13.13", "below_minimum"), ("3.14.8", "below_minimum"), ("3.12.99", "unsupported_series"), ("3.15.1", "blocked"),
    ("3.14.9rc1", "unknown"), ("1:3.14.9-1ubuntu1", "unknown"), ("", "unknown"),
])
def test_a_version_is_judged_by_the_floor_of_its_series(version, expected):
    assert version_status(version, **{"minimums": POLICY["minimum_versions"], "blocked": POLICY["blocked_versions"]}) == expected


def test_a_version_written_without_its_last_zeros_is_the_same_version():
    """출시한 곳은 3.14.0 이라 하고 설치 목록에는 3.14 로 적히기도 한다. 글자 수대로 견주면 하한에 꼭 맞는 설치가 위반이 된다."""
    assert [version_status(version, ["3.14.0"], []) for version in ("3.14", "3.14.0", "3.14.0.0", "3.13.9")] == ["compliant"] * 3 + ["unsupported_series"]
    assert [version_status(version, ["8.0.0"], []) for version in ("8", "7")] == ["compliant", "unsupported_series"]


def test_only_the_blocked_versions_matter_without_a_minimum():
    assert [version_status(version, [], ["1.0-1"]) for version in ("1.0-1", "1.0-2", "0.1", "")] == ["blocked", "compliant", "compliant", "unknown"]
    assert version_status("1.0", [], []) == "unrestricted"


def test_a_policy_is_shown_wherever_the_version_is_listed(site):
    site.install("app1", dpkg("CorpDesk", "3.13.13"), dpkg("CorpDesk", "3.15.1"), dpkg("CorpNotes", "2.0"))
    saved = save(site)
    assert saved.status_code == 200 and saved.json() == {**KEY, **POLICY, "revision": 1}
    assert shown(site) == {**POLICY, "revision": 1} and shown(site, "CorpNotes") is None

    [installed] = site.get("read", "/v1/software-installations", name="CorpDesk", version="3.13.13")["items"]
    assert installed["version_status"] == "below_minimum" and installed["version_policy"] == {**POLICY, "revision": 1}
    [other] = site.get("read", "/v1/software-installations", name="CorpNotes", version="2.0", host="app1")["items"]
    assert not {"version_status", "version_policy"} & other.keys(), "정책이 없는 제품에는 판정도 없다"
    summary = site.get("read", "/v1/hosts/app1/software-summary")["items"]
    assert [(row["version"], row.get("version_status")) for row in summary] == [("3.13.13", "below_minimum"), ("3.15.1", "blocked"), ("2.0", None)]


def test_a_policy_does_not_change_the_approval(site):
    site.approved("kim", "app1", product("CorpDesk"), days=10)
    assert save(site).status_code == 200
    [row] = [row for row in site.get("read", "/v1/hosts/app1/software-summary")["items"] if row["name"] == "CorpDesk"]
    assert (row["version_status"], row["approval_status"]) == ("unsupported_series", "active")


def test_a_policy_read_earlier_does_not_overwrite_the_one_saved_since(site):
    assert save(site).json()["revision"] == 1
    other = {"minimum_versions": [], "blocked_versions": ["9.9"]}
    for revision in (None, 7):
        refused = save(site, other, revision, who="bob")
        assert refused.status_code == 409 and refused.json()["detail"] == "버전 정책이 변경되었습니다. 목록을 새로고침한 뒤 다시 설정하세요."
    assert shown(site) == {**POLICY, "revision": 1}
    assert save(site, other, 1, who="bob").json()["revision"] == 2
    assert shown(site) == {**other, "revision": 2}


def test_a_policy_sent_again_after_its_answer_was_lost_is_not_someone_elses_change(site):
    first = save(site).json()
    assert save(site).json() == first
    changed = save(site, {**POLICY, "blocked_versions": []}, 1).json()
    assert save(site, {**POLICY, "blocked_versions": []}, 1).json() == changed
    assert site.get("alice", "/v1/audit", action="software.version_policy")["total"] == 2


def test_clearing_both_lists_lifts_the_restriction(site):
    save(site)
    cleared = save(site, {"minimum_versions": [], "blocked_versions": []}, 1)
    assert cleared.json()["revision"] == 2
    [row] = site.get("read", "/v1/software-installations", name="CorpDesk", version="1.0", host="app1")["items"]
    assert row["version_status"] == "unrestricted"


def test_a_policy_can_be_cleared_after_the_product_is_gone(site):
    save(site)
    for host in ("app1", "app2"):
        site.install(host, dpkg("CorpNotes", "2.0"))
    assert save(site, {"minimum_versions": [], "blocked_versions": []}, 1).status_code == 200
    refused = save(site, name="NeverInstalled")
    assert refused.status_code == 404 and refused.json()["detail"] == "설치된 제품을 찾을 수 없습니다."


@pytest.mark.parametrize("policy, message", [
    ({"minimum_versions": ["latest"]}, "최소 버전은 3.13.14처럼 숫자와 점으로 입력하세요."),
    ({"minimum_versions": ["3.13.0", "3.13.14"]}, "같은 주·부 버전 계열의 최소 버전은 하나만 지정하세요."),
    ({"blocked_versions": ["1.0", " 1.0 "]}, "비어 있거나 중복된 버전을 확인하세요."),
    ({"blocked_versions": [" "]}, "비어 있거나 중복된 버전을 확인하세요."),
])
def test_what_is_wrong_with_the_versions_is_said_without_a_field_name(site, policy, message):
    refused = save(site, {"minimum_versions": [], "blocked_versions": [], **policy})
    assert refused.status_code == 422
    [error] = refused.json()["detail"]
    assert error["loc"] == ["body"] and error["msg"] == f"Value error, {message}"  # 화면은 앞의 영어만 떼고 보인다


@pytest.mark.parametrize("change", [{"expected_revision": 2**31}, {"expected_revision": 0}, {"blocked_versions": ["1"] * 1001}, {"version": "1.0"}])
def test_values_out_of_range_are_refused(site, change):
    body = {**KEY, "minimum_versions": [], "blocked_versions": [], **change}
    assert site.client.put(URL, headers=site.headers("alice"), json=body).status_code == 422


def test_only_a_signed_in_administrator_sets_a_policy(site):
    for who in ("kim", "read", "admin"):
        assert save(site, who=who).status_code == 403, who
    assert shown(site) is None
