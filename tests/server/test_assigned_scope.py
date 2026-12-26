"""담당자의 조회 범위. 맡지 않은 서버는 없는 것과 같아야 한다: 이름뿐 아니라 수·순서·판정에서도 드러나지 않는다.

같은 조회를 내 서버만 있을 때와 다른 서버가 들어온 뒤에 보내 답을 견준다. 새 조회를 담당자에게 열면 URLS 에 더해야 통과한다.
"""
from __future__ import annotations

import json
from dataclasses import replace
from datetime import timedelta

import pytest

from swinventory.common.models import OsInfo, PackageRecord
from swinventory.server.impact import Assessment, Finding
from tests.server.access import bearer
from tests.server.approvals import ApprovalSite, product
from tests.server.conftest import Clock, ctr, dpkg, hw, iface, k8s, make_snapshot, port
from tests.server.test_permissions import ASSIGNED
from tests.server.test_v4_read_projections import _nvd

MINE, OTHER = "mine-7f3a", "other-c21e"
BOTH = (MINE, OTHER)
CLUSTER = "a" * 64
AT = "2026-11-05T00:00:00.000000Z"
_NAMES = ("openssl", "curl", "nodejs")
_REFUSED = "OSV 가 다음 항목의 조회를 거절해 판정하지 못했습니다: Debian:99."  # 다른 서버의 배포판이 적힌 피드의 오류

# 담당자에게 연 조회(경로 틀 → 실제로 보낼 주소). 다른 서버를 직접 가리키는 조건도 넣는다
URLS = {
    "/v1/overview": ["/v1/overview"],
    "/v1/hosts": [f"/v1/hosts{query}" for query in ("", "?q=web", "?q=other", "?ip=10.0.0.5", "?ip=10.0.0.9", "?tag=env:prod", "?status=ok",
                                                    "?reboot_required=true", "?reboot_required=false", "?reboot_required=unknown", "?format=csv")],
    "/v1/hosts/{host_id}": [f"/v1/hosts/{host}" for host in BOTH],
    "/v1/hosts/{host_id}/software-summary": [f"/v1/hosts/{host}/software-summary" for host in BOTH],
    "/v1/kernels": ["/v1/kernels"],
    "/v1/kernels/hosts": [f"/v1/kernels/hosts{query}" for query in ("", "?reboot_required=true", "?q=web", "?running=5.15-91", "?tag=env:prod", "?format=csv")],
    "/v1/events": [f"/v1/events{query}" for query in ("", "?page=1", "?page=1&sort=hostname", "?type=added", "?format=csv", *(f"?host={host}" for host in BOTH))],
    "/v1/software": [f"/v1/software{query}" for query in ("", "?q=o", "?source=dpkg", *(f"?host={host}" for host in BOTH))],
    "/v1/software-hosts": [f"/v1/software-hosts{query}" for query in ("", "?q=curl", *(f"?host={host}" for host in BOTH))],
    "/v1/software-catalog": [f"/v1/software-catalog{query}" for query in ("", "?sort=hosts&direction=desc", "?q=node", "?package_type=os", *(f"?host={host}" for host in BOTH))],
    "/v1/software-versions": [f"/v1/software-versions?name={name}{more}" for name in _NAMES for more in ("", "&package_type=os")],
    "/v1/software-installations": [f"/v1/software-installations?name={name}&version={version}{more}" for name, version in (("openssl", "3"), ("openssl", "2"), ("nodejs", "20"))
                                   for more in ("", "&q=web", "&q=A-", "&package_type=os", f"&host={OTHER}")],
    "/v1/software/{name}": [f"/v1/software/{name}{query}" for name in _NAMES for query in ("", "?below=9", f"?host={OTHER}", "?format=csv")],
    "/v1/network/ips": [f"/v1/network/ips{query}" for query in ("", "?q=10.0.0", "?conflicts=true", "?tag=env:prod", "?tag=team:web", "?format=csv",
                                                                *(f"?host={host}" for host in BOTH))],
    "/v1/network/ip-conflicts": ["/v1/network/ip-conflicts"],
    "/v1/network/ports": [f"/v1/network/ports{query}" for query in ("", "?exposure=exposed", "?tag=env:prod", *(f"?host={host}" for host in BOTH))],
    "/v1/network/port-hosts": [f"/v1/network/port-hosts{query}" for query in ("", "?notable=true", "?q=33", f"?host={OTHER}")],
    "/v1/network/listening": [f"/v1/network/listening{query}" for query in ("", "?port=3306", "?notable=true", "?format=csv", f"?host={OTHER}")],
    "/v1/containers": [f"/v1/containers{query}" for query in ("", "?q=nginx", f"?cluster={CLUSTER}", "?image=redis", "?format=csv", f"?host={OTHER}")],
    "/v1/container-hosts": [f"/v1/container-hosts{query}" for query in ("", "?namespace=prod", f"?host={OTHER}")],
    "/v1/images": ["/v1/images", "/v1/images?active=false", "/v1/images?q=redis"],
    "/v1/images/{repo_name}": ["/v1/images/nginx", "/v1/images/redis", f"/v1/images/nginx?cluster={CLUSTER}"],
    "/v1/k8s/clusters": ["/v1/k8s/clusters"],
    "/v1/k8s/clusters/{cluster_id}": [f"/v1/k8s/clusters/{cluster}" for cluster in (CLUSTER, "b" * 64)],
    "/v1/assets": [f"/v1/assets{query}" for query in ("", "?status=registered", "?status=unregistered", "?status=uncollected", "?status=mismatch", "?kind=virtual", "?q=A-",
                                                      "?format=csv")],
    "/v1/assets/summary": ["/v1/assets/summary"],
    "/v1/assets/{asset_id}": [f"/v1/assets/{number}" for number in (1, 2, 3)],
    "/v1/vulnerabilities": [f"/v1/vulnerabilities{query}" for query in ("", "?impact=all", "?impact=no_observed_match", "?impact=not_assessed", "?impact=pending", "?q=nodejs",
                                                                        "?q=openssl&impact=all", "?kev=true", "?sort=confirmed", "?sort=pending&impact=all",
                                                                        "?product_name=openssl", "?product_name=nodejs&impact=all",
                                                                        "?q=curl", "?q=curl&impact=all", "?product_name=curl&impact=all", "?format=csv", "?impact=all&format=csv",
                                                                        *(f"?impact=all&host={host}" for host in BOTH))],
    "/v1/vulnerabilities/{cve_id}": [f"/v1/vulnerabilities/{cve_id}" for cve_id in ("CVE-2026-1000", "CVE-2026-2000", "CVE-2026-3000", "MAL-2026-1", "MAL-2026-2")],
    "/v1/vulnerability-products": [f"/v1/vulnerability-products{query}" for query in ("", "?q=openssl", "?q=nodejs", "?q=windows")],
    "/v1/vulnerability-feeds": ["/v1/vulnerability-feeds"],
    "/v1/software-products": [f"/v1/software-products{query}" for query in ("", "?q=nodejs", "?category=business_app", "?sort=installs&direction=desc")],
    "/v1/software-request-scopes/me": ["/v1/software-request-scopes/me"],
    "/v1/software-requests": ["/v1/software-requests", "/v1/software-requests?q=nodejs"],
    "/v1/software-requests/{request_id}": [f"/v1/software-requests/{number}" for number in (1, 2)],
    "/v1/software-request-batches": ["/v1/software-request-batches", *(f"/v1/software-request-batches?host={host}" for host in BOTH)],
    "/v1/software-request-batches/{batch_id}": [f"/v1/software-request-batches/{number}" for number in (1, 2)],
    "/v1/software-request-batches/installations": ["/v1/software-request-batches/installations"],
    "/v1/software-approvals/unapproved": [f"/v1/software-approvals/unapproved{query}" for query in ("", "?q=Corp", "?sort=hosts&direction=desc", "?format=csv",
                                                                                                    *(f"?host={host}" for host in BOTH))],
    "/v1/software-approvals/unapproved/hosts": [f"/v1/software-approvals/unapproved/hosts{query}" for query in ("", "?name=CorpDesk", "?name=nodejs", "?format=csv",
                                                                                                                *(f"?host={host}" for host in BOTH))],
    "/v1/software-approvals/expiring": [f"/v1/software-approvals/expiring{query}" for query in ("", "?q=Corp", "?format=csv", *(f"?host={host}" for host in BOTH))],
}
_ALL = [url for urls in URLS.values() for url in urls]
# 신청 화면의 답은 신청한 사람에 따라 다르고, 피드의 전체 건수는 담당자에게 주지 않는다. 나머지는 전체를 보는 사람의 답과 같아야 한다
_PERSONAL = ("/v1/software-request", "/v1/software-approvals/expiring", "/v1/vulnerabilities", "/v1/vulnerability-feeds")


def _npm(name, version):
    return PackageRecord("npm", name, version, "")


class Company(ApprovalSite):
    """kim 이 맡은 서버 하나로 시작한다. grow() 를 부르면 이름과 버전, 주소가 겹치는 다른 서버가 들어온다."""

    def __init__(self, repo, clock):
        super().__init__(repo, clock)
        self._answers: dict = {}
        repo.upsert_nvd_vulnerabilities([_nvd("CVE-2026-1000"), _nvd("CVE-2026-2000"), _nvd("CVE-2026-3000")], AT)
        repo.record_vulnerability_feed("osv", "failed", AT, AT, error=_REFUSED, data_version="cursor-9b1d", records=314)
        self._judge({("openssl", "3"): {"CVE-2026-1000": "confirmed"}, ("curl", "7"): {"CVE-2026-2000": "needs_review"}})
        self._report(MINE, "web-mine", [dpkg("openssl", "3"), dpkg("curl", "7"), dpkg("CorpDesk", "1.0"), _npm("lodash", "4")])
        self._report(MINE, "web-mine", [dpkg("openssl", "3"), dpkg("curl", "7"), dpkg("CorpDesk", "1.0"), dpkg("CorpNotes", "2.0"), _npm("lodash", "4")])
        for name in ("CorpDesk", "CorpNotes"):
            self.classify(name)
        self.allow_hosts("kim", MINE)
        self._tag(MINE, team="web")
        self._register("A-100", "SN-MINE")
        self.approved("kim", MINE, product("CorpDesk"), days=10)
        issued = self.post("alice", "/v1/tokens", {"name": "kim-script", "user_id": self.ids["kim"], "role": "read", "expires_hours": 24 * 30})
        assert issued.status_code == 201, issued.text
        self.token = bearer(issued.json()["access_token"])

    def grow(self) -> None:
        self.repo.fill_vulnerabilities([{"cve_id": f"MAL-2026-{number}", "description": "", "references": [], "malicious": True} for number in (1, 2)])
        self._judge({("openssl", "2"): {"CVE-2026-1000": "confirmed", "CVE-2026-3000": "confirmed", "MAL-2026-1": "confirmed"},
                     ("nodejs", "20"): {"CVE-2026-3000": "confirmed", "MAL-2026-2": "confirmed"},
                     ("curl", "8"): {"CVE-2026-1000": "confirmed"}})  # 내 curl 7 은 이 취약점과 관계없다
        extra = {"ports": [port("tcp", 3306), port("tcp", 6379)], "kernel": "5.15-91", "serial": "SN-OTHER", "address": "10.0.0.5/24",
                 "containers": [ctr("app", "nginx:1.25", pod="web-2", namespace="prod"), ctr("cache", "redis:7", pod="cache-1", namespace="prod")]}
        self._report(OTHER, "a-web-other", [dpkg("openssl", "2"), dpkg("nodejs", "20")], **extra)
        self._report(OTHER, "a-web-other", [dpkg("openssl", "2"), dpkg("openssl", "3"), dpkg("nodejs", "20"), dpkg("curl", "8"), dpkg("CorpDesk", "1.0")], **extra)
        self._tag(OTHER, env="prod")
        # Windows 는 OS 이름이 곧 제품 이름이고, 이 버전은 판정하지 못하는 OS 로 세어진다
        windows = replace(make_snapshot(host_id="win-9d04", hostname="a-win-other", at=self.clock.now, sources=(), kernel="10.0.17763.1"),
                          os=OsInfo("windows", "Windows Server 2019 Standard", "1809"))
        reported = self.client.post("/v1/ingest", headers=self.headers("ingest"), json=windows.to_dict())
        assert reported.status_code == 200, reported.text
        self._register("A-200", "SN-OTHER", kind="virtual", parent_asset_id=1)
        self._register("A-300", "SN-NOWHERE")
        self.allow_hosts("lee", OTHER)
        self.approved("lee", OTHER, product("CorpDesk"), days=5)
        assert self.repo.claim_job("vulnerability_feeds", "worker", "alice", AT, AT)   # 동기화의 결과에는 모든 서버에서 찾은 수와 다른 서버의 배포판이 남는다
        assert self.repo.finish_job("vulnerability_feeds", "worker", "failed", AT, {"feeds": [{"source": "osv", "records": 314, "error": _REFUSED}]}, _REFUSED)

    def _judge(self, found: dict) -> None:
        self._answers |= {("Ubuntu:22.04:LTS", "dpkg", *key, ""): findings for key, findings in found.items()}
        self.repo.replace_assessments("osv", [Assessment([key], {cve_id: Finding(status, ("USN-1",)) for cve_id, status in findings.items()}, "no_observed_match")
                                              for key, findings in self._answers.items()], AT)

    def _report(self, host_id, hostname, packages, *, ports=(port("tcp", 22), port("tcp", 3306)), kernel="5.15-91", serial="SN-MINE", address="10.0.0.5/24",
                containers=(ctr("app", "nginx:1.25", pod="web-1", namespace="prod"),)):
        self.clock.advance(minutes=1)
        snapshot = make_snapshot(host_id=host_id, hostname=hostname, at=self.clock.now, packages=packages, sources=("dpkg", "npm"), kernel=kernel, reboot=True,
                                 interfaces=[iface(addresses=(address,))], ports=ports, hardware=hw(serial=serial), containers=containers, k8s=k8s())
        response = self.client.post("/v1/ingest", headers=self.headers("ingest"), json=snapshot.to_dict())
        assert response.status_code == 200, response.text

    def _tag(self, host_id, **tags):
        tagged = self.client.put(f"/v1/hosts/{host_id}/tags", headers=self.headers("alice"), json=tags)
        assert tagged.status_code == 200, tagged.text

    def _register(self, asset_no, serial, kind="physical", **more):
        created = self.client.post("/v1/assets", headers=self.headers("alice"), json={"asset_no": asset_no, "kind": kind, "serial": serial, "primary_owner": "김담당", **more})
        assert created.status_code == 201, created.text

    def read(self, headers, urls=_ALL) -> dict[str, tuple]:
        answers = {}
        for url in urls:
            response = self.client.get(url, headers=headers)
            answers[url] = response.status_code, response.headers.get("X-Total-Count"), response.text
        return answers


@pytest.fixture(scope="module")
def seen(shared_repo):
    """보는 사람마다 다른 서버가 들어오기 전과 뒤의 답."""
    company = Company(shared_repo, Clock())
    people = {"session": company.headers("kim"), "token": company.token, "everything": company.headers("read")}
    before = {who: company.read(headers) for who, headers in people.items()}
    company.clock.advance(minutes=-2)   # 시각이 들어가는 답(경과 시간)이 달라지지 않게, 들어오는 데 걸린 시간을 뺀다
    now = company.clock.now
    company.clock.advance(minutes=2)
    company.grow()
    company.clock.now = now + timedelta(minutes=2)
    people["session"] = company.headers("kim")
    after = {who: company.read(headers) for who, headers in people.items()}
    return before, after


def test_every_read_open_to_the_assigned_is_checked_here():
    assert set(URLS) == {path for method, path in ASSIGNED if method == "GET"}


@pytest.mark.parametrize("path", sorted(URLS))
@pytest.mark.parametrize("who", ["session", "token"])
def test_other_servers_might_as_well_not_exist(seen, who, path):
    before, after = (view[who] for view in seen)
    for url in URLS[path]:
        assert after[url] == before[url], url


@pytest.mark.parametrize("path", sorted(path for path in URLS if not path.startswith(_PERSONAL)))
def test_the_assigned_server_is_seen_in_full(seen, path):
    """좁힌 답이 비어 있어도 위 시험은 통과한다. 내 서버만 있을 때는 전체를 보는 사람과 같은 답이어야 한다."""
    before, _ = seen
    for url in URLS[path]:
        mine, everything = before["token"][url], before["everything"][url]
        if url == "/v1/overview":  # 서버를 운영하는 데 필요한 항목은 담당자에게 없다
            shown, whole = json.loads(mine[2]), json.loads(everything[2])
            whole["feeds"] = [{**feed, "last_error": ""} for feed in whole["feeds"]]
            assert mine[0] == 200 and shown == {key: value for key, value in whole.items() if key in shown}
        elif path == "/v1/software-products":  # 분류한 관리자와 그가 적은 근거는 담당자에게 없다
            whole = json.loads(everything[2])
            assert mine[0] == 200 and any(item["classification_evidence"] for item in whole["items"]) == (url != "/v1/software-products?q=nodejs")
            assert json.loads(mine[2]) == {**whole, "items": [{**item, "updated_by": None, "classification_evidence": ""} for item in whole["items"]]}
        else:
            assert mine == everything, url


@pytest.mark.parametrize("who", ["session", "token"])
def test_a_stopped_feed_is_shown_without_its_reason(seen, who):
    """자료가 멈춘 것을 모르면 0건을 안전하다고 읽는다. 까닭에는 다른 서버의 배포판이 적히기도 한다."""
    before, _ = seen
    [feed] = json.loads(before[who]["/v1/overview"][2])["feeds"]
    assert (feed["source"], feed["problem"], feed["last_error"]) == ("osv", "failed", "")
    for url in ("/v1/vulnerability-feeds", "/v1/vulnerabilities"):
        [feed] = json.loads(before[who][url][2])["feeds"]
        assert (feed["problem"], feed["last_error"], feed["records"], feed["data_version"]) == ("failed", "", None, ""), url
    assert not [url for url, answer in before[who].items() if _REFUSED in answer[2]]
    assert _REFUSED in before["everything"]["/v1/overview"][2]


def test_no_address_is_refused_before_it_is_answered(seen):
    """받지 않는 조건은 누가 보내든 같은 422 라, 견주어도 아무것도 확인하지 못한다."""
    before, _ = seen
    assert not [url for view in before.values() for url, (status, *_) in view.items() if status == 422]


def test_the_check_would_notice_another_server(seen):
    """다른 서버를 더해도 아무 답이 달라지지 않는 자료로는 새는 것을 잡지 못한다."""
    before, after = (view["everything"] for view in seen)
    blind = {path for path, urls in URLS.items() if all(before[url] == after[url] for url in urls)}
    assert blind <= {"/v1/vulnerability-feeds", *(path for path in URLS if "software-request" in path)}, "조회 역할이 볼 수 없거나 서버와 관계없는 것뿐이어야 한다"
