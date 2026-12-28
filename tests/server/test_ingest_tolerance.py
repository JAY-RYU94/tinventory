"""수신의 관대함: 신원(host_id·hostname·collected_at)이 맞으면 받고, 틀린 항목만 버리거나 줄인 뒤 그 사실을 알린다."""
import json
import random
from datetime import timedelta
from urllib.parse import quote

import pytest
from fastapi.testclient import TestClient

from swinventory.common.models import ContainerRecord
from swinventory.server.api.intake import collector_reasons
from swinventory.server.app import ApiSettings, create_app
from swinventory.server.services.ingest import IngestService
from tests.server.access import STATIC, bearer
from tests.server.conftest import T0, ctr, dpkg, hw, iface, k8s, make_snapshot, port

INGEST, READ, ADMIN = (bearer(STATIC[role]) for role in ("ingest", "read", "admin"))
LONE_SURROGATE = "\ud800"


@pytest.fixture
def client(repo, clock):
    settings = ApiSettings(**{f"{role}_tokens": (token,) for role, token in STATIC.items()})
    return TestClient(create_app(repo, settings, clock=clock, env={}))


def send(client, body, method="POST", path="/v1/ingest", headers=INGEST):
    """짝 없는 대체 문자도 보낼 수 있게 ASCII 이스케이프로 직접 만든다(httpx 는 보내기 전에 막는다)."""
    return client.request(method, path, content=json.dumps(body), headers={**headers, "Content-Type": "application/json"})


def accepted(client, body):
    response = send(client, body)
    assert response.status_code == 200, response.text
    return response.json()


def body_of(hour=0, **kw):
    return make_snapshot(at=T0 + timedelta(hours=hour), **kw).to_dict()


def detail(client, host_id="h1"):
    return client.get(f"/v1/hosts/{host_id}", headers=READ).json()


def warnings(client):
    """목록과 상세가 같은 경고를 보여 준다."""
    listed, shown = client.get("/v1/hosts", headers=READ).json()[0]["warnings"], detail(client)["host"]["warnings"]
    assert listed == shown
    return shown


def package(**fields):
    return {**dpkg("curl", "8.5").to_dict(), **fields}


# --- 항목 하나가 틀려도 나머지는 받는다 ---

BAD_PACKAGES = [package(name="x" * 513), package(version="9" * 257), package(arch="a" * 33), package(name=""), package(name=None),
                package(version=5), {"source": "dpkg"}, package(name="\x00")]


@pytest.mark.parametrize("bad", BAD_PACKAGES, ids=lambda bad: "+".join(k for k, v in bad.items() if v != package().get(k)) or "missing")
def test_a_bad_package_is_dropped_and_reported_but_the_rest_is_stored(client, bad):
    body = body_of(packages=[dpkg("bash", "5.1")])
    body["packages"] += [bad, package(name="vim")]
    accepted(client, body)
    assert [p["name"] for p in detail(client)["packages"]] == ["bash", "vim"]
    assert warnings(client) == {"software.dpkg": "길이나 형식이 맞지 않는 항목 1건을 버렸습니다."}


def test_items_whose_collector_is_unknown_are_reported_too(client):
    body = body_of(packages=[dpkg("bash", "5.1")])
    body["packages"] += ["not-an-object", None, package(source=None), package(source="s" * 65)]
    accepted(client, body)
    assert [p["name"] for p in detail(client)["packages"]] == ["bash"]
    assert warnings(client) == {"software": "길이나 형식이 맞지 않는 항목 4건을 버렸습니다."}


def test_a_package_cannot_pose_as_windows_itself(client):
    """windows_os 는 서버가 OS 와 커널로 만드는 제품이다. 같은 이름의 패키지를 저장하면 그 판정이 두 번 만들어져 모든 서버의 취약점 동기화가 실패한다."""
    body = body_of(packages=[dpkg("bash", "5.1")], sources=["dpkg", "windows_os"])
    body["packages"].append(package(source="windows_os", name="Windows Server 2022 Standard", version="10.0.20348.2000", arch=""))
    accepted(client, body)
    shown = detail(client)
    assert [p["name"] for p in shown["packages"]] == ["bash"] and list(shown["host"]["last_errors"]) == ["software.windows_os"]


def test_missing_optional_values_are_not_a_defect(client):
    body = body_of()
    body["packages"] = [package(arch=None, version=None, source_name=None), {"source": "dpkg", "name": "bash"}]
    accepted(client, body)
    assert [(p["name"], p["version"], p["arch"]) for p in detail(client)["packages"]] == [("bash", "", ""), ("curl", "", "")]
    assert warnings(client) == {}


def test_values_that_only_describe_an_item_do_not_cost_the_item(client, repo):
    body = body_of(containers=[ctr("web")], hardware=hw(serial="S" * 129, vendor="V" * 300))
    body["os"]["name"] = "Ubuntu " + "x" * 300
    body["packages"] = [package(source_name="s" * 513, source_version="1.0", package_type="firmware", dependency_scope="peer")]
    body["containers"][0]["name"] = "n" * 300
    accepted(client, body)
    [stored] = repo.load_packages("h1", ["dpkg"])
    assert (stored.source_name, stored.source_version, stored.dependency_scope) == ("", "1.0", ""), "원본 패키지 이름을 자르면 다른 패키지가 된다"
    shown = detail(client)
    assert len(shown["host"]["os_name"]) == 255 and shown["containers"][0]["name"] == "n" * 255
    assert (len(shown["hardware"]["vendor"]), shown["hardware"]["serial"]) == (255, ""), "잘린 시리얼은 다른 장비와 맞을 수 있다"
    assert warnings(client) == {"os": "길이나 형식이 맞지 않는 값 1건을 줄이거나 비웠습니다.", "containers": "길이나 형식이 맞지 않는 값 1건을 줄이거나 비웠습니다.",
                                "hardware": "길이나 형식이 맞지 않는 값 2건을 줄이거나 비웠습니다.", "software.dpkg": "길이나 형식이 맞지 않는 값 1건을 줄이거나 비웠습니다."}


def test_the_agents_own_warning_is_kept_next_to_the_servers(client):
    notice = "길이나 형식이 맞지 않는 항목 1건을 버렸습니다."
    body = body_of(packages=[dpkg("bash", "5.1")], ports=[], warnings={
        "software.dpkg": "읽지 못한 폴더 1개", "os": "e" * 900, "network.ports": "p" * 900, "software.npm": "수집하지 않았다"})
    body["packages"].append(package(name=None))
    body["ports"].append({"proto": "sctp"})
    body["ports"].append(port("tcp", 22).to_dict())
    accepted(client, body)
    shown = warnings(client)
    assert shown.pop("network.ports") == "p" * (500 - len(notice) - 2) + f"; {notice}"
    assert shown == {"software.dpkg": f"읽지 못한 폴더 1개; {notice}", "os": "e" * 500}


# --- 커널·OS ---

def test_kernel_list_may_be_empty_or_partly_wrong(client):
    accepted(client, body_of(installed=[]))
    kernel = detail(client)
    assert (kernel["kernel"]["running"], kernel["kernel"]["latest_installed"], kernel["kernels"]) == ("5.15-91", "5.15-91", [])
    accepted(client, body_of(1, installed=["5.15-91", "v" * 129, "", "5.15-100"]))
    assert [k["version"] for k in detail(client)["kernels"]] == ["5.15-100", "5.15-91"]
    assert warnings(client) == {"kernel": "길이나 형식이 맞지 않는 항목 2건을 버렸습니다."}


@pytest.mark.parametrize("section, value", [("kernel", {"running": "k" * 129, "installed": []}), ("kernel", {"installed": ["1"]}), ("kernel", "6.1"),
                                            ("os", {"family": "debian", "version": "1"}), ("os", 5)])
def test_a_section_that_cannot_be_read_counts_as_a_failed_collector(client, section, value):
    accepted(client, body_of(kernel="5.15-91"))
    before = detail(client)
    accepted(client, {**body_of(1), section: value})
    after = detail(client)
    assert (after["kernel"], after["host"]["os_name"]) == (before["kernel"], before["host"]["os_name"])
    assert after["host"]["last_errors"] == {section: "받은 값을 하나도 저장하지 못해 이전 상태를 유지합니다. 길이나 형식이 맞지 않는 항목 1건을 버렸습니다."}
    assert next(r for r in after["source_freshness"] if r["source"] == section)["state"] == "failed"


# --- 목록 전체가 못 쓰는 값이면 '없음'이 아니라 '실패'다 ---

@pytest.mark.parametrize("broken", ["garbage", None, {}, ["x", "y"], [{"source": "dpkg", "name": ""}]], ids=str)
def test_unreadable_packages_keep_the_previous_list_and_make_no_removals(client, repo, broken):
    accepted(client, body_of(packages=[dpkg("bash", "5.1"), dpkg("vim", "9")]))
    result = accepted(client, {**body_of(1), "packages": broken})
    assert result["event_count"] == 0 and repo.list_events() == []
    assert len(detail(client)["packages"]) == 2
    assert "software.dpkg" in detail(client)["host"]["last_errors"]


def test_only_the_collector_whose_items_were_all_dropped_fails(client):
    first = body_of(packages=[dpkg("bash", "5.1")], sources=("dpkg", "rpm"))
    accepted(client, first)
    second = body_of(1, packages=[dpkg("bash", "5.2")], sources=("dpkg", "rpm"))
    second["packages"].append(package(source="rpm", name=""))
    accepted(client, second)
    host = detail(client)
    assert host["packages"][0]["version"] == "5.2" and list(host["host"]["last_errors"]) == ["software.rpm"]


def test_project_packages_belong_to_the_project_collector(client):
    body = body_of(collected=["os", "kernel", "software.project_dependencies"])
    body["packages"] = [package(source="npm", name="left-pad"), package(source="pypi", name="")]
    accepted(client, body)
    assert warnings(client) == {"software.project_dependencies": "길이나 형식이 맞지 않는 항목 1건을 버렸습니다."}


# --- 많은 것은 틀린 것이 아니다 ---

def test_a_node_with_hundreds_of_interfaces_and_addresses_is_stored_whole(client):
    """컨테이너 노드는 파드마다 인터페이스가 있고, IPVS 모드의 kube-proxy 는 서비스 주소를 전부 한 인터페이스에 붙인다."""
    many = [iface(f"cali{i}", f"ee:ee:ee:ee:{i // 256:02x}:{i % 256:02x}", ()) for i in range(300)]
    services = iface("kube-ipvs0", "", [f"10.96.{i // 250}.{i % 250 + 1}/32" for i in range(1000)])
    accepted(client, body_of(interfaces=[*many, services]))
    shown = {i["name"]: i for i in detail(client)["interfaces"]}
    assert len(shown) == 301 and len(shown["kube-ipvs0"]["addresses"]) == 1000 and warnings(client) == {}


NOT_COMPARED = "이전 회차와 비교할 수 없어 변경 이력은 남기지 않았습니다."


def images(names):
    return [ContainerRecord("containerd", f"{i:012x}", name, f"{name}:1", state="running").to_dict() for i, name in enumerate(names)]


def test_a_cut_list_is_stored_with_a_warning_and_never_becomes_a_change(client, repo):
    """상한에서 잘린 회차는 무엇이 빠졌는지 모른다. 그대로 있는 것을 '제거됨'으로 적지 않고 다음 온전한 회차를 기준선으로 삼는다."""
    names = [f"app{i}" for i in range(5100)]
    whole = {**body_of(containers=[]), "containers": images(names[:50])}
    cut = {**body_of(1, containers=[]), "containers": images(names[100:] + names[:100])}
    after = {**body_of(2, containers=[]), "containers": images(names[:49])}
    last = {**body_of(3, containers=[]), "containers": images(names[:48])}
    accepted(client, whole)
    assert accepted(client, cut)["event_count"] == 0
    assert len(detail(client)["containers"]) == 5000
    assert warnings(client) == {"containers": f"한 번에 받는 상한을 넘은 100건을 버렸습니다. {NOT_COMPARED}"}
    assert accepted(client, after)["event_count"] == 0 and warnings(client) == {}
    assert accepted(client, last)["event_count"] == 1
    assert [e["subject_key"] for e in repo.list_events()] == ["app48"]


def test_a_cut_list_is_not_a_baseline_either(client):
    """처음부터 상한을 넘은 서버에서 온전한 목록이 처음 오면, 그때 보이는 것은 새로 생긴 것이 아니다."""
    names = [f"app{i}" for i in range(5100)]
    counts = [accepted(client, {**body_of(hour, containers=[]), "containers": images(chosen)})["event_count"]
              for hour, chosen in enumerate((names, names[5050:], names[5051:]))]
    assert counts == [0, 0, 1]


def libraries(hour, *names, collected=("software.dpkg", "software.project_dependencies"), **kw):
    """매 회차 bash 를 올리는 서버의 프로젝트 의존성."""
    body = body_of(hour, packages=[dpkg("bash", str(hour))], collected=collected, **kw)
    body["packages"] += [package(source="npm", name=name) for name in names]
    return body


def test_a_list_the_agent_could_not_finish_is_not_compared_either(client, repo):
    """보낸 쪽이 알린 것도 상한에서 잘린 목록과 같게 다룬다. 같은 회차에 온전히 모은 수집기의 변경은 그대로 남긴다."""
    accepted(client, libraries(0, "a", "b", "c"))
    counts = [accepted(client, libraries(hour, *names, truncated=cut))["event_count"] for hour, names, cut in (
        (1, "a", ["software.project_dependencies"]), (2, "ab", ["software.project_dependencies"]), (3, "abc", []))]
    assert counts == [1, 1, 1] and {e["subject_key"] for e in repo.list_events()} == {"bash"}
    assert warnings(client) == {}
    assert {p["name"] for p in detail(client)["packages"]} == {"bash", "a", "b", "c"}
    assert accepted(client, libraries(4, "a", "b"))["event_count"] == 2
    assert [e["subject_key"] for e in repo.list_events() if e["event_type"] == "package_removed"] == ["c"]
    accepted(client, libraries(5, "a", truncated=["software.project_dependencies"], warnings={"software.project_dependencies": "시간 한도(60초)에서 멈춤"}))
    assert warnings(client) == {"software.project_dependencies": f"시간 한도(60초)에서 멈춤; {NOT_COMPARED}"}


@pytest.mark.parametrize("report", [
    dict(truncated=["no.such.collector"]),
    dict(truncated=["software.project_dependencies"], collected=["software.dpkg"], errors={"software.project_dependencies": "boom"}),
    dict(truncated=["software.project_dependencies"], errors={"software.project_dependencies": "boom"}),
    dict(truncated=["software.project_dependencies"], collected=["software.dpkg", "software.npm"]),
], ids=["unknown", "failed", "failed-and-collected", "other-collector-of-the-same-source"])
def test_only_what_was_collected_can_be_reported_as_cut(client, repo, report):
    """모으지 못한 수집기의 이전 상태는 온전하다. 그것까지 비교하지 않으면 다음 회차의 진짜 변경을 잃는다."""
    accepted(client, libraries(0, "a", "b"))
    accepted(client, libraries(1, "a", "b", **report))
    accepted(client, libraries(2, "a"))
    assert [e["subject_key"] for e in repo.list_events() if e["event_type"] == "package_removed"] == ["b"]


@pytest.mark.parametrize("field, collector, make, limit", [
    ("interfaces", "network.interfaces", lambda i: {"name": f"v{i}"}, 2048),
    ("ports", "network.ports", lambda i: {"proto": "udp", "port": i % 65535 + 1, "bind": f"10.0.0.{i // 65535 + 1}"}, 20_000),
])
def test_network_lists_are_cut_at_their_limit(client, field, collector, make, limit):
    accepted(client, {**body_of(interfaces=[], ports=[]), field: [make(i) for i in range(limit + 7)]})
    assert len(detail(client)[field]) == limit
    assert warnings(client) == {collector: f"한 번에 받는 상한을 넘은 7건을 버렸습니다. {NOT_COMPARED}"}


def test_addresses_are_limited_per_host_not_per_interface(client):
    interfaces = [{"name": f"eth{n}", "addresses": [f"10.{n}.{i // 250}.{i % 250 + 1}/32" for i in range(6000)]} for n in range(2)]
    accepted(client, {**body_of(interfaces=[]), "interfaces": interfaces})
    assert sum(len(i["addresses"]) for i in detail(client)["interfaces"]) == 10_000
    assert warnings(client) == {"network.interfaces": f"한 번에 받는 상한을 넘은 2,000건을 버렸습니다. {NOT_COMPARED}"}


def test_addresses_past_the_limit_do_not_look_removed(client, repo):
    """한 장치의 주소가 상한을 넘은 회차에는 그대로 있는 주소가 빠졌을 수 있다."""
    services = [f"10.{96 + i // 62500}.{i // 250 % 250}.{i % 250 + 1}/32" for i in range(10_300)]
    counts = [accepted(client, body_of(hour, interfaces=[iface("kube-ipvs0", "", chosen)]))["event_count"]
              for hour, chosen in enumerate((services[:300], services[300:] + services[:300], services[:299], services[:298]))]
    assert counts == [0, 0, 0, 1]
    assert [(e["event_type"], e["old_value"]) for e in repo.list_events()] == [("ip_removed", "10.96.1.49/32")]


def test_values_past_a_limit_are_not_even_read(client):
    """틀린 값도 상한에 든다. 빼면 본문을 틀린 주소 800만 개로 채워 요청 하나로 CPU 를 수십 초 쓰게 할 수 있다."""
    interfaces = [{"name": f"eth{n}", "addresses": ["x"] * 6000} for n in range(2)]
    accepted(client, {**body_of(interfaces=[]), "interfaces": interfaces, "collected": ["network.interfaces", *[""] * 63, "os"],
                      "errors": {**{f"{'n' * 65}{i}": "x" for i in range(64)}, "kernel": "x"}})
    assert warnings(client) == {"network.interfaces": f"길이나 형식이 맞지 않는 항목 10,000건을 버렸습니다. 한 번에 받는 상한을 넘은 2,000건을 버렸습니다. {NOT_COMPARED}"}
    assert [row["source"] for row in detail(client)["source_freshness"]] == ["network.interfaces"]


def test_packages_past_the_limit_do_not_look_removed(client, repo, monkeypatch):
    from swinventory.server.api import models

    monkeypatch.setattr(models, "MAX_PACKAGES", 3)
    both = dict(sources=("dpkg", "rpm"))
    accepted(client, {**body_of(**both), "packages": [package(name="bash"), package(source="rpm", name="sudo")]})
    crowded = [package(name=f"p{i}") for i in range(3)] + [package(source="rpm", name="sudo")]
    accepted(client, {**body_of(1, **both), "packages": crowded})
    shown = detail(client)
    assert "sudo" in {p["name"] for p in shown["packages"]}, "하나도 받지 못한 수집기는 이전 상태를 유지한다"
    assert list(shown["host"]["last_errors"]) == ["software.rpm"]
    assert {e["event_type"] for e in repo.list_events()} <= {"package_installed", "package_removed"}
    assert "sudo" not in {e["subject_key"] for e in repo.list_events()}
    accepted(client, {**body_of(2, **both), "packages": [package(source="rpm", name="sudo", version="9")]})
    assert [e["old_value"] for e in repo.list_events() if e["subject_key"] == "sudo"] == ["8.5"], "이전 상태가 온전하므로 다음 회차와 비교한다"


# --- 네트워크 항목 ---

def test_wrong_network_values_are_dropped_one_by_one(client):
    body = body_of(interfaces=[iface(addresses=())], ports=[port("tcp", 22)])
    body["interfaces"][0]["addresses"] = ["10.0.0.5/24", "10.0.0.5/24", "300.1.1.1", 5, True, None, "fe80::1%" + "z" * 200, "2001:db8::5\x00/64"]
    body["interfaces"] += [{"name": "i" * 65}, {"name": "wg0", "mac": "10.1.1.1", "state": "dormant", "addresses": "10.0.0.9/32"}]
    body["ports"] += [{"proto": "tcp", "port": "80", "bind": "0.0.0.0"}, {"proto": "tcp", "port": True, "bind": "0.0.0.0"},
                      {"proto": "tcp", "port": 81, "bind": "fe80::1%" + "z" * 200}, {"proto": "tcp", "port": 443, "bind": "*"}]
    accepted(client, body)
    shown = detail(client)
    assert [(i["name"], i["mac"], i["state"], i["addresses"]) for i in shown["interfaces"]] == [
        ("eth0", "02:42:ac:11:00:02", "up", ["10.0.0.5/24", "2001:db8::5/64"]), ("wg0", "", "unknown", [])]
    assert [(p["port"], p["bind"]) for p in shown["ports"]] == [(22, "0.0.0.0"), (443, "0.0.0.0")]
    assert warnings(client) == {"network.interfaces": "길이나 형식이 맞지 않는 항목 7건을 버렸습니다.", "network.ports": "길이나 형식이 맞지 않는 항목 3건을 버렸습니다."}


def test_items_sharing_a_key_are_compared_as_the_one_that_is_stored(client, repo):
    """cri-dockerd 를 쓰는 노드에서는 crictl 과 docker 가 같은 컨테이너를 각자의 이름으로 알린다. 매 회차 가짜 변경이 되면 안 된다."""
    twice = dict(interfaces=[iface("eth0", "02:00:00:00:00:01", ("10.0.0.5/24",)), iface("eth0", "02:00:00:00:00:02", ("10.0.0.6/24",))],
                 containers=[ctr("k8s_web_web-1_prod", "nginx:1.25", cid="c1"), ctr("web", "mirror/nginx:1.25", pod="web-1", namespace="prod", cid="c1")])
    for hour in range(3):
        accepted(client, body_of(hour, **twice))
    assert repo.list_events() == []
    shown = detail(client)
    assert [(i["mac"], i["addresses"]) for i in shown["interfaces"]] == [("02:00:00:00:00:02", ["10.0.0.6/24"])]
    assert [(c["name"], c["pod"]) for c in shown["containers"]] == [("web", "web-1")]


# --- 수집기 이름과 사유 ---

def test_collector_reports_are_limited_in_number_and_length(client, repo):
    noise = {f"software.x{i:05}": "e" * 5000 for i in range(3000)}
    accepted(client, body_of(errors=noise, collected=["os", "n" * 65, *(f"c{i}" for i in range(3000))], disabled=[f"d{i}" for i in range(3000)],
                             warnings={f"c{i}": "w" * 5000 for i in range(3000)}))
    host = detail(client)
    assert len(host["host"]["last_errors"]) == 64 and {len(v) for v in host["host"]["last_errors"].values()} == {500}
    assert len(host["host"]["warnings"]) <= 64 and {len(v) for v in host["host"]["warnings"].values()} == {500}
    assert len(host["source_freshness"]) <= 3 * 64 and max(len(row["source"]) for row in host["source_freshness"]) <= 64
    assert len(json.dumps(client.get("/v1/hosts", headers=READ).json())) < 80_000


def test_reasons_past_the_limit_are_not_even_read():
    class Reasons(dict):
        def items(self):
            yield from ((f"c{n}", "x") for n in range(64))
            pytest.fail("상한을 넘겨 읽었다")

    assert len(collector_reasons(Reasons())) == 64


@pytest.mark.parametrize("field, value", [("collected", "os"), ("collected", [5, None, "n" * 65, ""]), ("errors", ["x"]), ("errors", {"n" * 65: "x"}),
                                          ("warnings", 5), ("disabled", {"a": 1}), ("truncated", 5), ("truncated", [5, None, {}, "n" * 65, "", LONE_SURROGATE]),
                                          ("agent_version", 5), ("agent_version", None)])
def test_unreadable_reports_do_not_reject_the_snapshot(client, field, value):
    accepted(client, {**body_of(packages=[dpkg("bash", "1")]), field: value})
    assert client.get("/v1/hosts", headers=READ).json()[0]["hostname"] == "web01"


def test_a_collector_has_one_outcome_even_if_the_agent_reports_several(client):
    accepted(client, body_of(packages=[dpkg("bash", "1")]))
    accepted(client, body_of(1, packages=[], errors={"software.dpkg": "boom"}, disabled=["software.dpkg", "os"],
                             collected=["os", "kernel", "software.dpkg"]))
    shown = detail(client)
    assert len(shown["packages"]) == 1, "실패라고 한 수집기는 동기화하지도 비우지도 않는다"
    assert {r["source"]: r["state"] for r in shown["source_freshness"]} == {"software.dpkg": "failed", "os": "ok", "kernel": "ok"}
    assert client.get("/v1/events", headers=READ).json() == [], "성공한 수집기를 꺼진 것으로도 기록하지 않는다"


def test_long_agent_version_is_cut(client):
    accepted(client, {**body_of(), "agent_version": "1.0+" + "b" * 60})
    assert len(detail(client)["host"]["agent_version"]) == 32


# --- 신원은 엄격하다 ---

@pytest.mark.parametrize("field, value", [("host_id", ""), ("host_id", "h" * 129), ("host_id", LONE_SURROGATE), ("host_id", 5), ("host_id", "site/web01"),
                                          ("host_id", "."), ("host_id", ".."), ("hostname", "h" * 256),
                                          ("hostname", LONE_SURROGATE), ("hostname", None), ("collected_at", "yesterday"), ("collected_at", None),
                                          ("collected_at", "0001-01-01T00:00:00+09:00"), ("collected_at", "9999-12-31T23:59:59-09:00")])
def test_a_wrong_identity_is_rejected(client, repo, field, value):
    assert send(client, {**body_of(), field: value}).status_code == 422
    assert repo.list_hosts() == []


@pytest.mark.parametrize("host_id", ["web 01", "100%", "서버-1", "a?b=c#d", "a\\b", "..a", "x" * 128])
def test_every_accepted_host_can_be_opened_and_deleted(client, host_id):
    accepted(client, {**body_of(), "host_id": host_id})
    path = f"/v1/hosts/{quote(host_id, safe='')}"
    assert client.get(path, headers=READ).json()["host"]["host_id"] == host_id
    assert client.delete(path, headers=ADMIN).status_code == 200


def test_a_host_saved_before_slashes_were_refused_can_still_be_managed(client, repo, clock):
    """지금은 '/' 가 든 host_id 를 받지 않는다. 그 전에 저장된 서버도 열어 보고 지울 수 있어야 한다."""
    for host_id in ("site/web 01", "site"):
        IngestService(repo, clock).ingest(make_snapshot(host_id=host_id, hostname=host_id, packages=[dpkg("bash", "5.1")]))
    path = f"/v1/hosts/{quote('site/web 01', safe='')}"
    assert client.get(path, headers=READ).json()["host"]["hostname"] == "site/web 01"
    assert client.get(f"{path}/software-summary", headers=READ).json()["host_id"] == "site/web 01"
    assert [row["hostname"] for row in client.get(f"{path}/snapshots", headers=ADMIN).json()] == ["site/web 01"]
    assert client.put(f"{path}/tags", headers=ADMIN, json={"team": "ops"}).status_code == 200
    assert client.get(path, headers=READ).json()["tags"] == {"team": "ops"}
    assert client.delete(path, headers=ADMIN).json() == {"deleted": "site/web 01"}
    assert client.get(path, headers=READ).status_code == 404
    assert [(host["host_id"], host["tags"]) for host in client.get("/v1/hosts", headers=READ).json()] == [("site", {})]


def test_a_deeply_nested_name_is_a_422_not_a_500(client):
    body = json.dumps({**body_of(), "hostname": "@"}).replace('"@"', "[" * 5000 + "]" * 5000)
    assert client.post("/v1/ingest", content=body, headers={**INGEST, "Content-Type": "application/json"}).status_code == 422


# --- 저장할 수 없는 문자 ---

@pytest.mark.parametrize("field, value, fix", [("host_id", " secret-name", "앞뒤 공백"), ("host_id", "secret/name", "'/'"), ("collected_at", "secret-name", "ISO-8601"),
                                               ("collected_at", "0001-01-01T00:00:00+14:00", "ISO-8601")])
def test_a_rejected_identity_says_what_to_fix_without_repeating_the_value(client, field, value, fix):
    """에이전트는 이 문구를 그대로 로그에 남긴다."""
    response = send(client, {**body_of(), field: value})
    [error] = response.json()["detail"]
    assert response.status_code == 422 and error["loc"] == ["body", field] and fix in error["msg"] and value.strip() not in response.text


def test_lone_surrogates_are_removed_from_collected_text(client):
    body = body_of(hostname=f"web{LONE_SURROGATE}01", packages=[dpkg(f"ba{LONE_SURROGATE}sh", "1")], errors={"software.rpm": f"bo{LONE_SURROGATE}om"},
                   containers=[ctr(f"we{LONE_SURROGATE}b")], k8s=k8s(version=f"v1{LONE_SURROGATE}"))
    accepted(client, body)
    shown = detail(client)
    assert (shown["host"]["hostname"], shown["packages"][0]["name"], shown["host"]["last_errors"]) == ("web01", "bash", {"software.rpm": "boom"})
    assert (shown["containers"][0]["name"], shown["k8s"]["version"]) == ("web", "v1")


@pytest.mark.parametrize("method, path, body", [
    ("POST", "/v1/auth/login", {"username": LONE_SURROGATE, "password": "x"}), ("POST", "/v1/auth/login", {"username": "x", "password": LONE_SURROGATE}),
    ("POST", "/v1/users", {"username": LONE_SURROGATE, "password": "correct horse battery", "role": "read"}),
    ("PUT", "/v1/hosts/h1/tags", {"team": LONE_SURROGATE}), ("PUT", "/v1/hosts/h1/tags", {LONE_SURROGATE: "x"}), ("PUT", "/v1/hosts/h1/tags", {LONE_SURROGATE: 5}),
    ("POST", "/v1/assets", {"asset_no": "A-1", "kind": LONE_SURROGATE}),
    ("PUT", "/v1/network/ip-ranges", {"ranges": [{"cidr": LONE_SURROGATE, "name": "x"}]}),
    ("PUT", "/v1/settings/kernel-policy", {"rules": [{"os": LONE_SURROGATE, "min_kernel": "5"}]}),
])
def test_lone_surrogates_in_admin_input_are_a_422_not_a_500(client, method, path, body):
    accepted(client, body_of())
    assert send(client, body, method, path, ADMIN).status_code == 422


def test_validation_errors_do_not_echo_the_request(client):
    """수십 MB 짜리 스냅샷이나 비밀이 섞인 본문을 오류 응답에 되돌려 주지 않는다."""
    body = {**body_of(packages=[dpkg("secret-name", "1")]), "hostname": ""}
    response = send(client, body)
    assert response.status_code == 422 and "secret-name" not in response.text
    [error] = response.json()["detail"]
    assert error["loc"] == ["body", "hostname"] and error["msg"] and set(error) == {"type", "loc", "msg"}


# --- PostgreSQL 색인 한 행의 상한(2,704바이트) ---

def _random_text(rng, size):
    """압축되지 않는 4바이트 문자. PostgreSQL 은 색인 값을 압축해 보므로 같은 문자를 반복하면 상한을 확인할 수 없다."""
    return "".join(chr(rng.randrange(0x20000, 0x2A000)) for _ in range(size))


def test_names_are_limited_in_bytes_so_that_the_index_can_hold_them(client):
    rng = random.Random(7)
    host_id = _random_text(rng, 128)
    at_limit = package(name=_random_text(rng, 400), version=_random_text(rng, 109), arch="amd64" + "x" * 3)   # 4 + 8 + 1600 + 436 = 2048바이트
    over = {**at_limit, "arch": at_limit["arch"] + "x"}
    accepted(client, {**body_of(host_id=host_id), "packages": [at_limit, over, package(name="한글 프로그램")]})
    shown = client.get("/v1/hosts", headers=READ).json()[0]
    assert shown["host_id"] == host_id and shown["warnings"] == {"software.dpkg": "길이나 형식이 맞지 않는 항목 1건을 버렸습니다."}
    assert {p["name"] for p in detail(client, host_id)["packages"]} == {at_limit["name"], "한글 프로그램"}
