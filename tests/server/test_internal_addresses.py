"""docker0 의 172.17.0.1 처럼 서버마다 똑같이 쓰는 내부 주소. IP 충돌로 세지 않고 자산 대장에 권하지도 않지만, 목록에서 감추지는 않는다."""
import csv
import io

import pytest
from fastapi.testclient import TestClient

from swinventory.server.ai.facts import build_facts
from swinventory.server.app import ApiSettings, create_app
from swinventory.server.netview import is_internal
from swinventory.server.policy import KernelPolicy
from tests.server.conftest import T0, iface, make_snapshot

ING, RD, AD = ({"Authorization": f"Bearer {token}"} for token in ("ing", "rd", "adm"))


@pytest.mark.parametrize("name", [
    "docker0", "docker_gwbridge", "br-1a2b3c4d5e6f", "virbr0", "virbr12", "lxcbr0", "lxdbr0", "incusbr0", "podman0", "nerdctl0", "cni0", "cni-podman0", "cbr0",
    "flannel.1", "flannel-v6.1", "flannel-wg", "cilium_host", "cilium_net", "vxlan.calico", "vxlan-v6.calico", "wireguard.cali", "tunl0",
    "kube-ipvs0", "kube-bridge", "kube-dummy-if", "weave", "antrea-gw0", "ovn-k8s-mp0", "ovn0", "nodelocaldns", "pod-id-link0", "vboxnet0", "vmnet8",
    "vEthernet (nat)", "vEthernet (Default Switch)", "vEthernet (기본 스위치)", "vEthernet (WSL)", "vEthernet (WSL (Hyper-V firewall))",
    "VMware Network Adapter VMnet8", "VirtualBox Host-Only Network", "VirtualBox Host-Only Ethernet Adapter #2",
])
def test_devices_whose_addresses_stay_inside_the_server(name):
    assert is_internal(name)


@pytest.mark.parametrize("name", [
    "eth0", "ens5", "ens160", "enp0s31f6", "eno1", "ib0", "bond0", "bond0.100", "vlan100", "team0", "br0", "vmbr0", "br-ex", "br-lan", "br-mgmt", "bridge0",
    "br-1a2b3c4d5e6f7", "wg0", "tun0", "ppp0", "tailscale0", "docker-host", "weaver0", "lo",
    "Ethernet", "Ethernet0", "이더넷 2", "Wi-Fi", "NIC Team 1", "vEthernet (External)", "vEthernet (Ethernet)", "vEthernet (nat-out)",
])
def test_devices_that_give_the_server_its_own_address(name):
    assert not is_internal(name)


@pytest.fixture
def client(repo, clock):
    return TestClient(create_app(repo, ApiSettings(ingest_tokens=("ing",), read_tokens=("rd",), admin_tokens=("adm",)), clock=clock))


def push(client, host_id, *interfaces):
    snapshot = make_snapshot(host_id=host_id, hostname=host_id, at=T0, interfaces=list(interfaces))
    assert client.post("/v1/ingest", json=snapshot.to_dict(), headers=ING).status_code == 200


def get(client, path):
    response = client.get(path, headers=RD)
    assert response.status_code == 200, response.text
    return response.json()


def docker0(address="172.17.0.1/16"):
    return iface("docker0", "02:42:00:00:00:01", (address,))


@pytest.fixture
def docker_hosts(client):
    """Docker 서버 셋. web 과 api 는 실제로도 같은 IP 를 쓴다. 실제 IP 는 글자 순으로도 숫자 순으로도 172.17.0.1 뒤에 온다."""
    for number, (host_id, address) in enumerate((("web", "192.168.10.5"), ("api", "192.168.10.5"), ("db", "192.168.10.7")), 1):
        push(client, host_id, docker0(), iface("eth0", f"aa:00:00:00:00:0{number}", (f"{address}/24",)),
             iface("br-1a2b3c4d5e6f", "", ("172.18.0.1/16",)))
    return client


def test_only_addresses_seen_from_outside_can_conflict(docker_hosts, repo, clock):
    assert [(row["ip"], sorted(host["hostname"] for host in row["hosts"])) for row in get(docker_hosts, "/v1/network/ip-conflicts")] == [
        ("192.168.10.5", ["api", "web"])]
    assert get(docker_hosts, "/v1/overview")["ip_conflict_count"] == 1
    network = build_facts(repo, KernelPolicy(), now=clock(), stale_after_hours=72)["network"]
    assert network["ip_conflict_count"] == 1 and "172.17.0.1" not in str(network)
    assert {row["ip"] for row in get(docker_hosts, "/v1/network/ips?conflicts=true")} == {"192.168.10.5"}


def test_the_inventory_still_shows_internal_addresses_and_marks_them(docker_hosts):
    rows = get(docker_hosts, "/v1/network/ips?host=db")
    assert {(row["ip"], row["interface"], row["internal"], row["duplicate"]) for row in rows} == {
        ("172.17.0.1", "docker0", True, False), ("172.18.0.1", "br-1a2b3c4d5e6f", True, False), ("192.168.10.7", "eth0", False, False)}
    exported = csv.DictReader(io.StringIO(docker_hosts.get("/v1/network/ips?host=db&format=csv", headers=RD).content.decode("utf-8-sig")))
    assert {(row["ip"], row["internal"]) for row in exported} == {("172.17.0.1", "true"), ("172.18.0.1", "true"), ("192.168.10.7", "false")}
    assert {(row["name"], row["internal"]) for row in get(docker_hosts, "/v1/hosts/db")["interfaces"]} == {
        ("docker0", True), ("br-1a2b3c4d5e6f", True), ("eth0", False)}


def test_an_internal_address_is_not_a_duplicate_of_a_real_one(client):
    """사내 대역이 docker0 의 기본 대역과 겹친 곳. 실제로 겹친 두 대만 충돌이다."""
    push(client, "docker", docker0("172.17.0.9/16"), iface("eth0", "aa:00:00:00:00:01", ("10.0.0.1/24",)))
    push(client, "real-1", iface("eth0", "aa:00:00:00:00:02", ("172.17.0.9/16",)))
    assert get(client, "/v1/network/ip-conflicts") == []
    push(client, "real-2", iface("eth0", "aa:00:00:00:00:03", ("172.17.0.9/16",)))
    assert [sorted(host["host_id"] for host in row["hosts"]) for row in get(client, "/v1/network/ip-conflicts")] == [["real-1", "real-2"]]
    assert {(row["host_id"], row["duplicate"]) for row in get(client, "/v1/network/ips?q=172.17.0.9")} == {
        ("docker", False), ("real-1", True), ("real-2", True)}
    assert {row["host_id"] for row in get(client, "/v1/network/ips?conflicts=true")} == {"real-1", "real-2"}


def test_hosts_list_the_real_address_first(docker_hosts):
    push(docker_hosts, "bridge-only", docker0())
    hosts = {host["host_id"]: host for host in get(docker_hosts, "/v1/hosts")}
    assert hosts["db"]["ips"] == ["192.168.10.7", "172.17.0.1", "172.18.0.1"] and hosts["db"]["internal_ips"] == ["172.17.0.1", "172.18.0.1"]
    assert hosts["bridge-only"]["ips"] == hosts["bridge-only"]["internal_ips"] == ["172.17.0.1"]
    assert [host["host_id"] for host in get(docker_hosts, "/v1/hosts?ip=172.18.0.1")] == ["api", "db", "web"]    # 내부 주소로도 찾는다


def test_an_address_on_both_a_real_and_an_internal_device_is_real(client):
    push(client, "h1", iface("eth0", "aa:00:00:00:00:01", ("10.0.0.5/24",)), iface("kube-ipvs0", "", ("10.0.0.5/32", "10.96.0.1/32")))
    push(client, "h2", iface("kube-ipvs0", "", ("10.0.0.5/32", "10.96.0.1/32")), iface("eth0", "aa:00:00:00:00:02", ("10.0.0.5/24",)))
    assert [(host["ips"], host["internal_ips"]) for host in get(client, "/v1/hosts")] == [(["10.0.0.5", "10.96.0.1"], ["10.96.0.1"])] * 2
    assert [(row["ip"], len(row["hosts"])) for row in get(client, "/v1/network/ip-conflicts")] == [("10.0.0.5", 2)]


def test_registering_an_asset_proposes_the_real_address(docker_hosts):
    push(docker_hosts, "bridge-only", docker0())
    rows = {row["host_id"]: row for row in get(docker_hosts, "/v1/assets")}
    assert (rows["db"]["ip"], rows["db"]["ips"]) == ("192.168.10.7", ["192.168.10.7"])
    assert (rows["bridge-only"]["ip"], rows["bridge-only"]["ips"]) == ("", [])


def test_an_internal_address_does_not_link_an_asset_and_is_a_mismatch(client):
    push(client, "web", docker0(), iface("eth0", "aa:00:00:00:00:01", ("192.168.10.5/24",)))
    for number, body in enumerate(({"ip": "172.17.0.1"}, {"ip": "172.17.0.1", "host_id": "web"}), 1):
        assert client.post("/v1/assets", json={"asset_no": f"A-{number}", "kind": "physical", **body}, headers=AD).status_code == 201
        view = get(client, "/v1/hosts/web")["asset"]
        assert (view["asset_no"], view["flags"]) == ((None, []) if number == 1 else ("A-2", ["ip_mismatch"]))
