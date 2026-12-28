"""자산 대장 ↔ 수집 호스트 연결과 '다른 목록에 붙는 자산 열' 계산(순수 로직, DB·HTTP 비의존).

연결은 저장하지 않고 읽을 때마다 계산한다 — 호스트가 나중에 수집되거나 시리얼·IP 가 바뀌어도 어긋난 연결이 남지 않는다.
증거 우선순위: 명시 연결(관리자가 지정) > 시리얼 > 호스트명 > IP.
**모호하면 연결하지 않는다**(클론된 VM 의 같은 시리얼, 같은 짧은 이름 등). 잘못 묶는 것보다 '미수집'으로 남는 편이 안전하다.
IP 는 다른 서버가 이어받을 수 있어 가장 약한 근거다. 시리얼이나 호스트명이 양쪽에 있는데 서로 다르면 IP 로 연결하지 않는다.
"""
from __future__ import annotations

import ipaddress
import unicodedata
from collections import defaultdict
from copy import copy
from dataclasses import dataclass
from typing import Any, Callable, Collection, Hashable, Iterable, Mapping

from swinventory.common.hardware import domain_of, normalize_serial
from swinventory.common.models import HardwareInfo

KNOWN_KINDS = ("physical", "virtual")
_SAME_IP_HOSTS = 5    # IP 만 같은 서버로 알려 줄 수. 가상망의 주소는 수천 대가 함께 쓰기도 한다
_PLACEHOLDER_DOMAIN = "localdomain"    # 배포판의 기본 /etc/hosts 와 가상망 DHCP 가 붙인다. 실제 도메인을 알려 주지 않는다


def canonical_ip(value: str | None) -> str:
    try:
        return str(ipaddress.ip_address((value or "").strip()))
    except ValueError:
        return ""


def _fold(text: str | None) -> str:
    """이름 비교용 정규형. 한글은 자모로 풀어 쓴 표기와 합친 표기가 같은 글자로 보인다."""
    return unicodedata.normalize("NFC", (text or "").strip()).casefold().rstrip(".")


def _known_domain(*candidates: str | None) -> str:
    """앞에서부터 처음으로 알려진 도메인. 없으면 빈 값."""
    return next((d for d in (_fold(c).lstrip(".") for c in candidates) if d and d != _PLACEHOLDER_DOMAIN), "")


@dataclass(frozen=True)
class _Name:
    short: str
    domain: str     # 모르면 빈 값

    @classmethod
    def parse(cls, hostname: str | None, domain: str | None) -> _Name | None:
        """호스트명에 적힌 도메인이 따로 적은 도메인보다 먼저다."""
        short, _, own_domain = _fold(hostname).partition(".")
        return cls(short, _known_domain(own_domain, domain)) if short else None

    def may_equal(self, other: _Name) -> bool:
        return self.short == other.short and (not self.domain or not other.domain or self.domain == other.domain)


@dataclass(frozen=True)
class _Host:
    host_id: str
    hostname: str
    names: frozenset[_Name]    # hostname·fqdn. 도메인은 전부 알거나 전부 모른다
    serial: str
    ips: frozenset[str]        # 정규형 IP
    hw: HardwareInfo | None

    @classmethod
    def of(cls, row: Mapping[str, Any], hw: HardwareInfo | None, ips: Iterable[str]) -> _Host:
        fqdn = hw.fqdn if hw else ""
        domain = _known_domain(hw.domain if hw else "", domain_of(fqdn), domain_of(row["hostname"]))
        names = (_Name.parse(name, domain) for name in (row["hostname"], fqdn))
        return cls(row["host_id"], row["hostname"], frozenset(filter(None, names)), normalize_serial(hw.serial if hw else ""),
                   frozenset(filter(None, map(canonical_ip, ips))), hw)


@dataclass(frozen=True)
class _Entry:
    """대장 한 건에서 뽑은 비교용 값."""

    serial: str
    name: _Name | None
    ip: str

    @classmethod
    def of(cls, asset: Mapping[str, Any]) -> _Entry:
        return cls(normalize_serial(asset.get("serial")), _Name.parse(asset.get("hostname"), asset.get("domain")), canonical_ip(asset.get("ip")))

    def serial_differs(self, host: _Host) -> bool:
        return bool(self.serial and host.serial) and self.serial != host.serial

    def name_differs(self, host: _Host) -> bool:
        return self.name is not None and bool(host.names) and not any(self.name.may_equal(name) for name in host.names)

    def ip_differs(self, host: _Host) -> bool:
        return bool(self.ip and host.ips) and self.ip not in host.ips


# _Name.may_equal 을 색인으로 찾기 위한 열쇠. 호스트는 이름 그대로와 첫 라벨로 등록한다. 도메인을 적은 자산은 같은 이름이거나
# 도메인을 모르는 호스트를 찾고, 적지 않은 자산은 첫 라벨이 같은 호스트를 모두 찾는다.
def _name_keys(name: _Name | None) -> tuple[Hashable, ...]:
    if name is None:
        return ()
    return (name, _Name(name.short, "")) if name.domain else (name.short,)


def _host_name_keys(host: _Host) -> set[Hashable]:
    return {*host.names, *(name.short for name in host.names)}


def _index[Id](keys_of: Mapping[Id, Iterable[Hashable]]) -> dict[Hashable, list[Id]]:
    out: dict[Hashable, list[Id]] = defaultdict(list)
    for item, keys in keys_of.items():
        for key in keys:
            out[key].append(item)
    return dict(out)


class AssetBook:
    def __init__(self, assets: Iterable[dict[str, Any]], hosts: Iterable[dict[str, Any]],
                 hardware: dict[str, HardwareInfo], ips: dict[str, set[str]], deleted_hostnames: Mapping[str, str] | None = None):
        self._deleted_hostnames = deleted_hostnames or {}
        self._assets = sorted((dict(a) for a in assets), key=lambda a: a["id"])
        self._asset_by_id = {a["id"]: a for a in self._assets}
        self._entries = {a["id"]: _Entry.of(a) for a in self._assets}
        self._hosts = {h["host_id"]: _Host.of(h, hardware.get(h["host_id"]), ips.get(h["host_id"], ())) for h in hosts}
        self._link: dict[int, tuple[str, str]] = {}
        self._of_host: dict[str, int] = {}
        self._resolve()

    def visible_to(self, host_ids: Collection[str]) -> AssetBook:
        """이 서버와 거기 연결된 자산만 있는 대장. 연결은 이미 전체를 보고 정한 그대로다. 좁힌 뒤에 정하면 이름이 같은 다른 서버의 자산이 이어진다."""
        view = copy(self)
        view._hosts = {host_id: host for host_id, host in self._hosts.items() if host_id in host_ids}
        view._of_host = {host_id: asset_id for host_id, asset_id in self._of_host.items() if host_id in host_ids}
        view._link = {asset_id: self._link[asset_id] for asset_id in view._of_host.values()}
        view._assets = [{**asset, "host_id": asset["host_id"] if asset["host_id"] in host_ids else None,
                         "parent_asset_id": asset["parent_asset_id"] if asset["parent_asset_id"] in view._link else None}
                        for asset in self._assets if asset["id"] in view._link]
        view._asset_by_id = {asset["id"]: asset for asset in view._assets}
        view._unlinked_by_ip = {}
        return view

    # --- 연결 -------------------------------------------------------------
    def _claim(self, asset_id: int, host_id: str, by: str) -> None:
        self._link[asset_id] = (host_id, by)
        self._of_host[host_id] = asset_id

    def _free_hosts(self) -> list[_Host]:
        return [h for h in self._hosts.values() if h.host_id not in self._of_host]

    def _pair(self, by: str, entry_keys: Callable[[_Entry], Iterable[Hashable]], host_keys: Callable[[_Host], Iterable[Hashable]]) -> None:
        """아직 연결되지 않은 자산·호스트 사이에서 서로 유일하게 맞는 쌍만 연결한다.

        후보를 늘어놓지 않고 열쇠마다 몇 개인지만 센다. 그래서 한 자산과 한 호스트가 함께 갖는 열쇠는 많아야 하나여야 한다."""
        entries = {asset_id: tuple(entry_keys(e)) for asset_id, e in self._entries.items() if asset_id not in self._link}
        hosts = {h.host_id: tuple(host_keys(h)) for h in self._free_hosts()}
        entries_by, hosts_by = _index(entries), _index(hosts)
        for asset_id, keys in entries.items():
            found = [hosts_by[key] for key in keys if key in hosts_by]
            if sum(map(len, found)) == 1:
                host_id = found[0][0]
                if sum(len(entries_by.get(key, ())) for key in hosts[host_id]) == 1:
                    self._claim(asset_id, host_id, by)

    def _resolve(self) -> None:
        for a in self._assets:  # 명시 연결: 호스트가 사라졌으면(삭제) 무시한다
            hid = a.get("host_id")
            if hid and hid in self._hosts and hid not in self._of_host:
                self._claim(a["id"], hid, "explicit")
        self._pair("serial", lambda e: filter(None, [e.serial]), lambda h: filter(None, [h.serial]))
        self._pair("hostname", lambda e: [e.name] if e.name and e.name.domain else [], lambda h: [n for n in h.names if n.domain])
        self._pair("hostname", lambda e: _name_keys(e.name), _host_name_keys)
        users = self._free_hosts_by_ip()
        self._pair("ip", lambda e: self._ip_evidence(e, users), lambda h: h.ips)
        self._unlinked_by_ip = self._free_hosts_by_ip()

    def _free_hosts_by_ip(self) -> dict[Hashable, list[str]]:
        return _index({h.host_id: h.ips for h in self._free_hosts()})

    def _ip_evidence(self, entry: _Entry, users: Mapping[Hashable, list[str]]) -> tuple[str, ...]:
        """호스트를 가리키는 근거가 되는 IP. 여러 호스트가 함께 쓰는 주소는 근거가 아니다."""
        found = users.get(entry.ip, ())
        if len(found) != 1:
            return ()
        host = self._hosts[found[0]]
        return () if entry.serial_differs(host) or entry.name_differs(host) else (entry.ip,)

    def link_of_asset(self, asset_id: int) -> tuple[str, str] | None:
        return self._link.get(asset_id)

    # --- 판정 -------------------------------------------------------------
    def _detected_kind(self, host_id: str) -> str:
        h = self._hosts.get(host_id)
        return h.hw.kind if h and h.hw else "unknown"

    def _flags(self, asset: dict[str, Any], host: _Host) -> list[str]:
        """대장과 수집값이 다른 항목. 한쪽이라도 값이 없으면 다르다고 보지 않는다."""
        entry, detected = self._entries[asset["id"]], self._detected_kind(host.host_id)
        kinds_known = asset["kind"] in KNOWN_KINDS and detected in KNOWN_KINDS
        found = {"kind_mismatch": kinds_known and asset["kind"] != detected, "serial_mismatch": entry.serial_differs(host),
                 "hostname_mismatch": entry.name_differs(host), "ip_mismatch": entry.ip_differs(host)}
        return [flag for flag, differs in found.items() if differs]

    def _parent(self, asset: dict[str, Any] | None) -> tuple[int | None, str | None, str | None]:
        pid = asset.get("parent_asset_id") if asset else None
        parent = self._asset_by_id.get(pid) if pid else None
        if not parent:
            return None, None, None
        link = self._link.get(parent["id"])
        label = self._hosts[link[0]].hostname if link else (parent.get("hostname") or "")
        return parent["id"], parent["asset_no"], label

    def host_view(self, host_id: str) -> dict[str, Any]:
        """호스트 하나에 붙는 자산 열. 자산이 없어도 수집된 값(감지)이 채워진다."""
        host = self._hosts.get(host_id)
        hw = host.hw if host else None
        aid = self._of_host.get(host_id)
        asset = self._asset_by_id.get(aid) if aid else None
        pid, pno, plabel = self._parent(asset)
        detected_kind = hw.kind if hw else "unknown"
        return {
            "asset_id": asset["id"] if asset else None,
            "asset_no": asset["asset_no"] if asset else None,
            "kind": asset["kind"] if asset else detected_kind,
            "kind_source": "asset" if asset else "detected",
            "virt": hw.virt if hw else "",
            "domain": (asset.get("domain") if asset else "") or (hw.domain if hw else ""),
            "serial": (asset.get("serial") if asset else "") or (hw.serial if hw else ""),
            "primary_owner": (asset.get("primary_owner") or "") if asset else "",
            "secondary_owner": (asset.get("secondary_owner") or "") if asset else "",
            "parent_asset_id": pid, "parent_asset_no": pno, "parent_hostname": plabel,
            "match_by": self._link[aid][1] if asset else None,
            "flags": self._flags(asset, host) if asset and host else [],
        }

    def _missing_host(self, asset: dict[str, Any]) -> dict[str, str] | None:
        """관리자가 지정했지만 지금은 없는 호스트. 다시 수집되면 그대로 이어지므로 지정을 지우지 않고 알려 준다."""
        host_id = asset.get("host_id")
        if not host_id or host_id in self._hosts:
            return None
        return {"host_id": host_id, "hostname": self._deleted_hostnames.get(host_id, "")}

    def _same_ip_hosts(self, asset_id: int) -> list[dict[str, str]]:
        """IP 는 같지만 근거가 모자라 연결하지 않은 서버. 같은 장비인지는 관리자가 보고 지정한다."""
        found = [] if asset_id in self._link else self._unlinked_by_ip.get(self._entries[asset_id].ip, [])
        return [{"host_id": host_id, "hostname": self._hosts[host_id].hostname} for host_id in found[:_SAME_IP_HOSTS]]

    def collected(self, host_id: str) -> dict[str, Any]:
        """대장 값이 섞이지 않은 수집값."""
        host = self._hosts[host_id]
        hw = host.hw
        return {"host_id": host_id, "hostname": host.hostname, "kind": self._detected_kind(host_id), "virt": hw.virt if hw else "",
                "domain": hw.domain if hw else "", "serial": hw.serial if hw else "", "ips": sorted(host.ips)}

    def linked_assets(self) -> Iterable[tuple[str, dict[str, Any]]]:
        for host_id, asset_id in self._of_host.items():
            yield host_id, self._asset_by_id[asset_id]

    # --- 통합 목록·요약 ---------------------------------------------------
    def rows(self) -> list[dict[str, Any]]:
        vm_count: dict[int, int] = {}
        for a in self._assets:
            if a.get("parent_asset_id"):
                vm_count[a["parent_asset_id"]] = vm_count.get(a["parent_asset_id"], 0) + 1
        out: list[dict[str, Any]] = []
        for a in self._assets:
            link = self._link.get(a["id"])
            host = self._hosts[link[0]] if link else None
            view = self.host_view(link[0]) if link else None
            pid, pno, plabel = self._parent(a)
            hw = host.hw if host else None
            out.append({
                "status": "linked" if link else "uncollected", "asset": a,
                "host_id": link[0] if link else None, "hostname": host.hostname if host else (a.get("hostname") or ""),
                "kind": a["kind"], "kind_source": "asset", "virt": hw.virt if hw else "",
                "domain": a.get("domain") or (hw.domain if hw else ""), "serial": a.get("serial") or (hw.serial if hw else ""),
                "ip": a.get("ip") or (sorted(host.ips)[0] if host and host.ips else ""), "ips": sorted(host.ips) if host else [],
                "match_by": link[1] if link else None, "missing_host": self._missing_host(a), "same_ip_hosts": self._same_ip_hosts(a["id"]),
                "flags": view["flags"] if view else [],
                "parent_asset_id": pid, "parent_asset_no": pno, "parent_hostname": plabel, "vm_count": vm_count.get(a["id"], 0),
            })
        for host in self._hosts.values():
            if host.host_id in self._of_host:
                continue
            view = self.host_view(host.host_id)
            out.append({
                "status": "unregistered", "asset": None, "host_id": host.host_id, "hostname": host.hostname,
                "kind": view["kind"], "kind_source": "detected", "virt": view["virt"], "domain": view["domain"],
                "serial": view["serial"], "ip": sorted(host.ips)[0] if host.ips else "", "ips": sorted(host.ips),
                "match_by": None, "missing_host": None, "same_ip_hosts": [], "flags": [],
                "parent_asset_id": None, "parent_asset_no": None, "parent_hostname": None, "vm_count": 0,
            })
        return out

    def summary(self) -> dict[str, int]:
        rows = self.rows()
        count = lambda pred: sum(1 for r in rows if pred(r))  # noqa: E731
        return {
            "assets": len(self._assets),
            "linked": count(lambda r: r["status"] == "linked"),
            "uncollected": count(lambda r: r["status"] == "uncollected"),
            "unregistered": count(lambda r: r["status"] == "unregistered"),
            "physical": count(lambda r: r["kind"] == "physical"),
            "virtual": count(lambda r: r["kind"] == "virtual"),
            "kind_mismatch": count(lambda r: "kind_mismatch" in r["flags"]),
            "ip_mismatch": count(lambda r: "ip_mismatch" in r["flags"]),
            "serial_mismatch": count(lambda r: "serial_mismatch" in r["flags"]),
            "hostname_mismatch": count(lambda r: "hostname_mismatch" in r["flags"]),
        }
