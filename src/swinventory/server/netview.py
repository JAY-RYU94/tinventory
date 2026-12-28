"""네트워크 조회 공통 로직(API·AI 리포트가 같은 판정을 쓴다)."""
from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

from swinventory.common.net import bind_exposure
from swinventory.common.ports import notable_reason, service_name

# 컨테이너·가상 머신이 서버 안에서만 쓰는 장치. docker0 의 172.17.0.1 처럼 서버마다 같은 주소를 달고 있어 서버를 가리키지 못한다.
# br0, vmbr0, br-ex, vEthernet (External) 처럼 서버의 주소를 옮겨 단 브리지는 넣지 않는다.
_INTERNAL = re.compile(r"""
    docker\d+ | docker_gwbridge | br-[0-9a-f]{12} | (?:virbr|lxcbr|lxdbr|incusbr|podman|nerdctl|cni|cni-podman|cbr|vboxnet|vmnet)\d+
    | flannel.* | cilium_\w+ | (?:vxlan|vxlan-v6)\.calico | (?:wireguard|wg-v6)\.cali | tunl0 | kube-(?:ipvs0|bridge|dummy-if) | weave | antrea-gw0
    | ovn-k8s-mp0 | ovn0 | nodelocaldns | pod-id-link0
    | vEthernet\ \((?:nat|Default\ Switch|기본\ 스위치|DockerNAT|WSL.*)\) | VMware\ Network\ Adapter\ VMnet\d+ | VirtualBox\ Host-Only\ .*
""", re.VERBOSE)


def is_internal(interface: str) -> bool:
    return bool(_INTERNAL.fullmatch(interface))


def annotate_port(row: dict[str, Any]) -> dict[str, Any]:
    """바인딩 주소 기준의 노출 판정. 방화벽 규칙은 알 수 없으므로 'notable' 은 확인 후보일 뿐이다."""
    exposure = bind_exposure(row["bind"])
    reason = notable_reason(row["proto"], row["port"])
    row.update(service=service_name(row["port"]), exposure=exposure, notable=bool(reason) and exposure != "loopback",
               notable_reason=reason if exposure != "loopback" else "")
    return row


def matches_exposure(row: dict[str, Any], exposure: str | None) -> bool:
    return exposure is None or (row["exposure"] != "loopback" if exposure == "exposed" else row["exposure"] == exposure)


def ip_conflicts(ips: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """같은 IP 를 둘 이상의 호스트가 쓰는 경우. 서버 안에서만 쓰는 주소는 겹쳐도 충돌이 아니다."""
    by_ip: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in ips:
        if not is_internal(r["interface"]):
            by_ip[r["ip"]].append(r)
    return {ip: rows for ip, rows in by_ip.items() if len({r["host_id"] for r in rows}) > 1}
