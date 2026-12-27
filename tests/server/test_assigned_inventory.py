"""담당자(request)에게 맡긴 서버만 보이는지 화면마다 본다. 모든 조회를 한꺼번에 견주는 것은 test_assigned_scope.py 다."""
from __future__ import annotations

import hashlib
from contextlib import contextmanager
from dataclasses import replace

import jwt
import pytest

from swinventory.common.models import PackageRecord
from swinventory.server.impact import Assessment, Finding
from tests.server.access import bearer
from tests.server.approvals import ApprovalSite, product
from tests.server.conftest import SYSTEMS, ctr, dpkg, hw, iface, k8s, make_snapshot, port
from tests.server.test_v4_read_projections import _nvd

CVE, OTHER = "CVE-2026-1000", "CVE-2026-2000"
AT = "2026-11-05T00:00:00.000000Z"
HIDDEN = ("private-host", "secret-app", "asset-private-host", "10.9.9.9")
GLOBAL_ONLY = ("network/ip-ranges", "reports", "reports/facts", "enrollment", "enrollment/hosts", "settings/kernel-policy", "software-preapprovals",
               "software-products/classification?source=dpkg&name=sample&arch=amd64", "software-classification-history?source=dpkg&name=sample&arch=amd64")
ADMIN_ONLY = ("users", "tokens", "audit", "settings/ai", "ingest/refused")


class Company(ApprovalSite):
    """kim 은 mine 하나를 맡는다. private-host 는 이름·주소·자산이 다른 남의 서버다."""

    def __init__(self, repo, clock):
        super().__init__(repo, clock)
        repo.upsert_nvd_vulnerabilities([_nvd(CVE), _nvd(OTHER)], AT)
        ubuntu = "Ubuntu:22.04:LTS"  # make_snapshot 이 보내는 OS 의 생태계 이름. 틀리면 모두 pending 이 되어 시험이 비어 버린다
        repo.replace_assessments("osv", [
            Assessment([(ubuntu, "dpkg", "sample", "1", "")], {CVE: Finding("confirmed", ("USN-1",))}, "no_observed_match"),
            Assessment([(ubuntu, "dpkg", "sample", "2", "")], {CVE: Finding("confirmed", ("USN-1",))}, "no_observed_match"),
            Assessment([(ubuntu, "dpkg", "secret-app", "2", "")], {CVE: Finding("confirmed", ("USN-1",)), OTHER: Finding("confirmed", ("USN-2",))}, "no_observed_match")], AT)
        for host, version, address, extra in (("mine", "1", "10.0.0.1/24", ()), ("private-host", "2", "10.9.9.9/24", (dpkg("secret-app", "2"),))):
            clock.advance(minutes=1)
            snapshot = make_snapshot(host_id=host, hostname=host, at=clock.now, packages=[dpkg("sample", version), *extra], interfaces=[iface(addresses=(address,))],
                                     ports=[port("tcp", 8080)], containers=[ctr("app", f"example/{host}:1", pod=host, namespace=host)], k8s=k8s(),
                                     hardware=hw(serial=f"SN-{host}"), kernel="5.15-91")
            assert self.client.post("/v1/ingest", headers=self.headers("ingest"), json=snapshot.to_dict()).status_code == 200
            made = self.client.post("/v1/assets", headers=self.headers("admin"), json={"asset_no": f"asset-{host}", "kind": "physical", "host_id": host, "hostname": host})
            assert made.status_code == 201, made.text
        self.allow_hosts("kim", "mine")

    def raw(self, who, path):
        return self.client.get(f"/v1/{path}", headers=who if isinstance(who, dict) else self.headers(who))

    def token(self, role="read"):
        made = self.post("alice", "/v1/tokens", {"user_id": self.ids["kim"], "role": role, "name": "inventory-view"})
        assert made.status_code == 201, made.text
        return bearer(made.json()["access_token"])


@pytest.fixture
def company(repo, clock):
    return Company(repo, clock)


def _clean(answer, path):
    assert answer.status_code == 200, (path, answer.status_code, answer.text[:200])
    assert not [word for word in HIDDEN if word in answer.text], path
    return answer


def test_the_assigned_sees_own_servers_everywhere(company):
    def get(path):
        return _clean(company.raw("kim", path), path)

    overview = get("overview").json()
    assert overview["host_count"] == 1 and overview["containers"]["running_container_count"] == 1
    assert [host["host_id"] for host in get("hosts").json()] == ["mine"] and get("hosts?q=private").json() == []
    assert get("network/ip-conflicts").json() == [] and get("network/ports").json()[0]["host_count"] == 1
    assert get("events?host=private-host").json() == []
    assert get("software-installations?name=sample&version=2").json()["total"] == 0
    assert [(row["name"], row["host_count"], row["version_count"]) for row in get("software-catalog").json()["items"]] == [("sample", 1, 1)]
    assert [(row["name"], row["host_count"], row["version_count"]) for row in get("software-products").json()["items"]] == [("sample", 1, 1)]
    for path in ("hosts/mine", "hosts/mine/software-summary", "software/sample", "software-hosts", "software?limit=10", "assets", "assets/summary", "software-versions?name=sample",
                 "vulnerability-products", "vulnerability-feeds", "events?page=1", "network/ips", "network/port-hosts", "network/listening", "containers", "container-hosts", "images",
                 "k8s/clusters", "kernels", "kernels/hosts", "software-requests", "software-request-batches", "software-request-scopes/me", "software-approvals/expiring"):
        get(path)
    for path in ("hosts", "kernels/hosts", "assets", "events", "network/ips", "network/listening", "containers"):
        assert "text/csv" in get(path + "?format=csv").headers["content-type"]
    for path in ("hosts/private-host", "hosts/private-host/software-summary", "software/secret-app", "images/example/private-host", "assets/2"):
        assert company.raw("kim", path).status_code == 404, path


def test_vulnerabilities_without_choosing_a_server(company):
    listed = _clean(company.raw("kim", "vulnerabilities"), "목록").json()
    assert [(item["cve_id"], item["impact_status"], item["host_count"]) for item in listed["items"]] == [(CVE, "confirmed", 1)]
    assert company.raw("kim", "vulnerabilities?host=private-host").json()["total"] == 0
    assert company.raw("kim", "vulnerabilities?q=secret-app").json()["total"] == 0
    match, = _clean(company.raw("kim", "vulnerabilities/" + CVE), "상세").json()["matches"]
    assert match["affected_versions"] == ["1"] and [row["host_id"] for row in match["observed_installations"]] == ["mine"]


def test_a_number_that_is_not_on_an_own_server_is_not_found(company):
    assert company.raw("kim", "vulnerabilities/" + OTHER).status_code == 404


@pytest.mark.parametrize("path", GLOBAL_ONLY)
def test_what_covers_every_server_is_closed(company, path):
    for who in ("kim", company.token()):
        answer = company.raw(who, path)
        assert (answer.status_code, answer.json()["detail"]) == (403, "전체 조회 권한이 필요합니다."), path


@pytest.mark.parametrize("path", ADMIN_ONLY)
def test_administration_is_closed(company, path):
    assert (company.raw("kim", path).status_code, company.raw("kim", path).json()["detail"]) == (403, "insufficient role")


def test_overview_has_no_operations(company):
    assert not {"jobs", "tokens", "refused_agent_count", "software_approvals"} & company.raw("kim", "overview").json().keys()


def test_nothing_is_left_after_the_last_server_is_taken_away(company):
    company.allow_hosts("kim")
    assert company.raw("kim", "hosts").json() == []
    assert company.raw("kim", "overview").json()["host_count"] == company.raw("kim", "vulnerabilities").json()["total"] == 0
    assert len(company.raw("kim", "hosts?format=csv").text.splitlines()) == 1
    assert company.raw("kim", "hosts/mine").status_code == company.raw("kim", "vulnerabilities/" + CVE).status_code == 404
    for who in ("read", "admin"):
        assert company.raw(who, "overview").json()["host_count"] == 2


def test_a_read_token_follows_its_owner(company):
    token = company.token()
    assert company.raw(token, "whoami").json()["role"] == "read" and company.raw(token, "auth/me").json()["assigned_only"] is True
    assert [host["host_id"] for host in company.raw(token, "hosts").json()] == ["mine"]
    assert company.raw(token, "hosts/private-host/software-summary").status_code == 404
    summary = company.raw(token, "hosts/mine/software-summary")
    assert summary.status_code == 200 and "request_status" not in summary.text
    assert company.raw(token, "reports").status_code == company.raw(token, "software-requests").status_code == 403
    refused = company.post("alice", "/v1/tokens", {"user_id": company.ids["kim"], "role": "request", "name": "x"})
    assert refused.status_code == 422, "신청 권한은 토큰으로 내주지 않는다(낮2-28)"
    company.allow_hosts("kim")
    assert company.raw(token, "hosts").json() == []


def _request_token_of_an_older_server(company):
    """예전 서버는 신청 권한의 API 토큰도 내주었다. 지금은 발급하지 않아 DB 에 직접 넣는다."""
    owner, now = company.repo.get_user(company.ids["kim"]), int(company.clock.now.timestamp())
    token = jwt.encode(dict(iss="swinventory", aud="swinventory-api", sub=owner["id"], jti="old", iat=now, nbf=now, exp=now + 3600, scope="request", kind="api"),
                       "k" * 40, algorithm="HS256")
    company.repo.add_token(dict(id="old", token_hash=hashlib.sha256(token.encode()).hexdigest(), user_id=owner["id"], generation=owner["generation"], name="old",
                                role="request", kind="api", created_at=AT, expires_at=now + 3600, host_id=None, enrolled=False))
    return bearer(token)


def test_a_request_token_of_an_older_server_answers_like_a_read_token(company):
    """신청에 쓸 수 없는 것은 그때와 같다. 볼 수 있던 화면이 막히거나, 내 서버에 남이 신청했는지가 상태 코드의 차이로 드러나면 안 된다."""
    company.allow_hosts("lee", "mine")
    company.classify("sample")
    others = company.requested("lee", "mine", product("sample", "1"))
    old, read = _request_token_of_an_older_server(company), company.token()
    paths = ["whoami", "auth/me", "hosts", "hosts/mine/software-summary", "software-requests", "software-request-scopes/me",
             f"software-requests/{others['id']}", "software-requests/999", f"software-request-batches/{others['batch_id']}", "software-request-batches/999"]
    answers = {path: [(answer.status_code, answer.json()) for answer in (company.raw(old, path), company.raw(read, path))] for path in paths}
    assert not {path: pair for path, pair in answers.items() if pair[0] != pair[1]}
    assert answers["hosts/mine/software-summary"][0][0] == 200 and answers["software-requests/999"][0][0] == 403


def test_a_token_dies_with_the_role(company):
    token = company.token()
    changed = company.client.patch(f"/v1/users/{company.ids['kim']}", headers=company.headers("alice"), json={"role": "read"})
    assert changed.status_code == 200 and company.raw(token, "hosts").status_code == 401
    assert not company.repo.get_software_request_scope(company.ids["kim"]), "되돌렸을 때 아무도 다시 할당하지 않은 서버가 보이면 안 된다"


def test_unassigning_hides_old_requests_but_deleting_the_server_does_not(company):
    company.install("gone", dpkg("sample", "1"))
    company.allow_hosts("kim", "mine", "gone")
    company.classify("sample")
    mine, gone = (company.submit("kim", host, product("sample", "1")).json() for host in ("mine", "gone"))
    company.allow_hosts("kim", "gone")
    item = mine["items"][0]
    for collection, key in (("software-request-batches", mine["id"]), ("software-requests", item["id"])):
        for asked in ("", "?security_impact=confirmed"):  # 보안 영향으로 거르면 맡은 서버인지는 판정할 신청을 고를 때만 본다
            assert [row["id"] for row in company.raw("kim", collection + asked).json()["items"]] == [gone["id"] if "batches" in collection else gone["items"][0]["id"]], asked
        assert company.raw("kim", f"{collection}/{key}").status_code == 404 and company.raw("alice", f"{collection}/{key}").status_code == 200
    withdrawn = company.post("kim", f"/v1/software-requests/{item['id']}/actions", {"action": "withdraw", "expected_revision": item["revision"]})
    assert withdrawn.status_code == 404
    whole = company.post("kim", f"/v1/software-request-batches/{mine['id']}/actions",
                         {"action": "withdraw", "items": [{"request_id": item["id"], "expected_revision": item["revision"]}]})
    assert whole.status_code == 404, whole.text
    assert company.client.delete("/v1/hosts/gone?close_requests=true", headers=company.headers("admin")).status_code == 200
    kept = company.raw("kim", f"software-request-batches/{gone['id']}")
    assert kept.status_code == 200 and kept.json()["items"][0]["status"] == "withdrawn"


def test_requests_of_others_on_an_own_server_are_not_listed(company):
    """한 서버를 둘이 맡아도 신청은 각자 본다. 다른 사람이 무엇을 왜 신청했는지도, 신청이 있다는 것도 알려 주지 않는다."""
    company.classify("sample")
    company.allow_hosts("lee", "mine")
    theirs = company.requested("lee", "mine", product("sample", "1"))["id"]
    for path in ("software-requests", "software-requests?q=sample", "software-requests?security_impact=confirmed", "software-requests?sort=security",
                 "software-request-batches", "software-request-batches?host=mine", "software-request-batches?scope=pending", "software-request-batches?security_impact=confirmed"):
        assert company.raw("kim", path).json()["total"] == 0 and company.raw("lee", path).json()["total"] == 1, path
    assert company.raw("kim", f"software-requests/{theirs}").text == company.raw("kim", "software-requests/999").text
    company.requested("kim", "mine", product("sample", "1"))
    for path in ("software-requests", "software-request-batches"):
        assert [row["requester_name"] for row in company.raw("kim", path).json()["items"]] == ["kim"], path


def test_a_server_assigned_while_the_submission_waits(company, monkeypatch):
    """접수는 잠금 안의 지금 범위로 받는다. 받아 놓고 요청이 시작할 때의 범위로 답을 읽으면 500 이 되고, 다시 신청하면 이미 진행 중이라고 한다."""
    company.classify("sample")
    kim, lock = company.ids["kim"], company.repo.auth_lock

    @contextmanager
    def assigned_while_waiting():
        with lock():
            company.repo.replace_software_request_scope(kim, ["mine", "private-host"], company.ids["alice"], AT)
            yield

    body = {"host_id": "private-host", "items": [product("sample", "2")], "purpose": "업무에 필요합니다."}
    kim_headers = company.headers("kim")
    monkeypatch.setattr(company.repo, "auth_lock", assigned_while_waiting)
    made = company.client.post("/v1/software-request-batches", headers=kim_headers, json=body)
    assert made.status_code == 201 and made.json()["host"]["host_id"] == "private-host"
    assert made.json()["items"] == company.raw(kim_headers, f"software-request-batches/{made.json()['id']}").json()["items"]


def test_mcp_gives_what_rest_gives(company):
    from tests.server.test_integrations import call
    with company.client as client:
        mine = call(client, "inventory_hosts", headers=company.headers("kim"))["structuredContent"]
        assert mine["total"] == 1 and mine["items"][0]["host_id"] == "mine"
        assert call(client, "inventory_overview", headers=company.headers("read"))["structuredContent"]["host_count"] == 2
        for tool in ("inventory_software", "inventory_ips", "inventory_containers"):
            assert call(client, tool, {"host": "private-host"}, headers=company.headers("kim"))["structuredContent"]["total"] == 0
        assert call(client, "inventory_hosts", headers=company.token())["structuredContent"]["total"] == 1


def test_equipment_of_others_is_not_named(company):
    """내 서버의 상위 장비가 남의 서버에 연결된 자산이면 이름도 번호도 주지 않는다."""
    assets = {row["asset"]["asset_no"]: row["asset"] for row in company.raw("read", "assets").json() if row["asset"]}
    mine, theirs = assets["asset-mine"], assets["asset-private-host"]
    body = {key: mine[key] for key in ("asset_no", "hostname", "host_id")} | {"kind": "virtual", "parent_asset_id": theirs["id"], "expected_revision": mine["revision"]}
    saved = company.client.put(f"/v1/assets/{mine['id']}", headers=company.headers("admin"), json=body)
    assert saved.status_code == 200, saved.text
    for path in ("hosts/mine", "hosts", "assets", f"assets/{mine['id']}", "k8s/clusters", "network/ips"):
        _clean(company.raw("kim", path), path)
    for path in ("hosts/mine", f"assets/{mine['id']}"):
        assert company.raw("kim", path).json()["asset"]["parent_asset_id"] is None, path
    assert company.raw("read", "hosts/mine").json()["asset"]["parent_asset_no"] == "asset-private-host"


def test_the_deleted_server_an_asset_was_assigned_to_is_not_named(company):
    """관리자가 지정한 서버가 지워지면 시리얼이 같은 내 서버가 그 자산에 이어진다. 지워진 서버의 ID 와 이름은 전체를 보는 사람만 본다."""
    for host, serial in (("old-private-host", "SN-old"), ("spare", "SN-spare")):
        company.clock.advance(minutes=1)
        snapshot = make_snapshot(host_id=host, hostname=host, at=company.clock.now, packages=[dpkg("sample", "1")], hardware=hw(serial=serial))
        assert company.client.post("/v1/ingest", headers=company.headers("ingest"), json=snapshot.to_dict()).status_code == 200
    made = company.client.post("/v1/assets", headers=company.headers("admin"),
                               json={"asset_no": "asset-spare", "kind": "physical", "host_id": "old-private-host", "serial": "SN-spare"})
    assert made.status_code == 201, made.text
    assert company.client.delete("/v1/hosts/old-private-host", headers=company.headers("admin")).status_code in (200, 204)
    company.allow_hosts("kim", "spare")
    number = made.json()["id"]
    whole = company.raw("read", f"assets/{number}").json()
    assert (whole["asset"]["host_id"], whole["missing_host"]["hostname"]) == ("old-private-host", "old-private-host") and whole["host_id"] == "spare"
    for path in ("assets", "assets?format=csv", f"assets/{number}", "hosts/spare"):
        assert "asset-spare" in _clean(company.raw("kim", path), path).text, path


def test_an_ambiguous_asset_is_linked_for_nobody(company):
    """이름이 같은 서버가 둘이면 관리자에게도 연결되지 않는다. 범위를 먼저 좁히면 담당자에게만 남의 자산이 이어진다."""
    for host in ("twin-a", "twin-b"):
        company.clock.advance(minutes=1)
        snapshot = make_snapshot(host_id=host, hostname="web-01", at=company.clock.now, packages=[dpkg("sample", "1")])
        assert company.client.post("/v1/ingest", headers=company.headers("ingest"), json=snapshot.to_dict()).status_code == 200
    made = company.client.post("/v1/assets", headers=company.headers("admin"),
                               json={"asset_no": "asset-web-01", "kind": "physical", "hostname": "web-01", "primary_owner": "다른 팀"})
    assert made.status_code == 201, made.text
    company.allow_hosts("kim", "twin-a")
    for path in ("hosts/twin-a", "assets", "hosts"):
        assert "asset-web-01" not in company.raw("kim", path).text, path
    assert company.raw("read", "hosts/twin-a").json()["asset"]["asset_no"] is None


@pytest.mark.parametrize("affected, unaffected, judged_by", [(["1", "2"], [], "osv"), (["1"], ["2"], "manual")], ids=["wording", "verdict"])
def test_what_an_administrator_wrote_stays_with_administrators(company, affected, unaffected, judged_by):
    """근거만 고친 것과 판정까지 새로 정한 것은 담당자에게 보일 때 지나는 길이 다르다."""
    shown = next(match for match in company.raw("alice", "vulnerabilities/" + CVE).json()["matches"] if match["name"] == "sample")
    saved = company.client.put("/v1/vulnerabilities/matches", headers=company.headers("alice"), json={
        "cve_id": CVE, "source": "dpkg", "name": "sample", "arch": "amd64", "status": "affected_confirmed", "affected_versions": affected, "not_affected_versions": unaffected,
        "evidence": "private-host 에서 재현", "conditions": "결제망 안쪽", "expected_revision": shown["revision"]})
    assert (saved.status_code, saved.json()["match_source"]) == (200, judged_by), saved.text
    company.classify("sample")
    answer = _clean(company.raw("kim", "vulnerabilities/" + CVE), "상세")
    match, text = answer.json()["matches"][0], answer.text
    assert (match["match_source"], match["affected_versions"], match["not_affected_versions"]) == (judged_by, ["1"], [])
    assert "결제망" not in text and "alice" not in text and company.ids["alice"] not in text and match["edit_count"] is None
    assert bool(match["evidence"]) is (judged_by == "osv"), "공지와 대조한 근거까지 비우면 왜 걸렸는지 알 수 없다"
    products = company.raw("kim", "software-products").text
    assert "제품과 사용 범위를 확인했습니다." not in products and company.ids["alice"] not in products


def test_what_could_not_be_judged_is_told(company):
    """판정하지 못한 것이 있으면 0건이 안전하다는 뜻이 아니다(3-7). 다른 서버의 것은 그 수에 들지 않는다."""
    company.clock.advance(minutes=1)
    snapshot = make_snapshot(host_id="rhel", hostname="rhel", at=company.clock.now, packages=[PackageRecord("rpm", "bash", "5.1-1", "x86_64")], sources=("rpm",))
    snapshot = replace(snapshot, os=SYSTEMS["RHEL"])
    assert company.client.post("/v1/ingest", headers=company.headers("ingest"), json=snapshot.to_dict()).status_code == 200
    company.allow_hosts("kim", "rhel")
    for who in ("kim", company.token()):
        listed = company.raw(who, "vulnerabilities").json()
        assert listed["total"] == 0 and [(row["source"], row["unassessed_reason"], row["software_count"]) for row in listed["unjudged"]] == [("rpm", "unsupported", 1)], "목록만 보면 안전한 것으로 읽힌다"
        summary = company.raw(who, "overview").json()["vulnerability_summary"]
        assert summary["confirmed_cve_count"] == 0 and summary["unassessed_host_count"] == 1
        assert [system["os_name"] for system in summary["unassessed_systems"]] == [SYSTEMS["RHEL"].name]


def test_a_narrowed_repository_refuses_to_write(repo):
    """좁힌 저장소로 쓰면 범위 밖에 있는 것을 모른 채 바꾼다. 변경 라우트에 잘못 넘기면 바로 드러나야 한다."""
    narrowed = repo.visible_to({"mine"})
    with pytest.raises(RuntimeError), narrowed.transaction():
        pass
    with pytest.raises(RuntimeError):
        narrowed.record_vulnerability_feed("osv", "ok", AT, AT)
    assert repo.vulnerability_feed_status() == []


def test_reboot_filter(company):
    for value in ("true", "false", "unknown"):
        rows = company.raw("kim", f"hosts?reboot_required={value}").json()
        want = {"true": True, "false": False, "unknown": None}[value]
        assert [row["host_id"] for row in rows] == [row["host_id"] for row in company.raw("kim", "hosts").json() if row["reboot_required"] is want]
    assert company.raw("kim", "hosts?reboot_required=zzz").status_code == 422
