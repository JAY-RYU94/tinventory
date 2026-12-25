"""IP 대역에 붙이는 지역명. IP 목록이 함께 보여 준다."""
from __future__ import annotations

import ipaddress
from typing import Any

from pydantic import BaseModel, Field

from swinventory.server.setting_store import SettingStore, SettingUpdate

_Network = ipaddress.IPv4Network | ipaddress.IPv6Network


class IpRangeRuleIn(BaseModel):
    cidr: str = Field(min_length=1, max_length=43, description="IPv4·IPv6 대역. 길이는 무엇이든 된다(예: 10.20.4.0/22, 2001:db8::/32). 길이가 없으면 주소 하나다")
    label: str = Field(min_length=1, max_length=80)


class IpRangeRules(BaseModel):
    rules: list[IpRangeRuleIn] = Field(max_length=100)


class IpRangeUpdate(SettingUpdate, IpRangeRules):
    pass


class IpRangeSettings(IpRangeRules):
    revision: str


class IpRangeStore(SettingStore[list[IpRangeRuleIn]]):
    key, title = "network_ip_ranges", "IP 대역"

    def _parse(self, raw: str | None) -> list[IpRangeRuleIn]:
        """손상된 저장값은 대역이 없는 것으로 본다. 모든 주소가 지역 미지정으로 보인다."""
        try:
            return normalize_rules(IpRangeRules.model_validate_json(raw).rules) if raw else []
        except ValueError:
            return []

    def _dump(self, value: list[IpRangeRuleIn]) -> str:
        return IpRangeRules(rules=value).model_dump_json()


def normalize_rules(items: list[IpRangeRuleIn]) -> list[IpRangeRuleIn]:
    """주소를 대역의 시작으로 맞추고 IPv4, IPv6 순으로 넓은 대역부터 놓는다. 틀린 줄이 있으면 몇 번째인지 알린다."""
    networks: dict[_Network, tuple[int, IpRangeRuleIn]] = {}
    for place, item in enumerate(items, 1):
        try:
            network = ipaddress.ip_network(item.cidr.strip(), strict=False)
        except ValueError:
            raise ValueError(f"{place}번째 대역 {item.cidr!r} 를 읽을 수 없습니다. 10.20.4.0/22 나 2001:db8::/32 처럼 주소와 길이로 적으세요.") from None
        if not (label := item.label.strip()):
            raise ValueError(f"{place}번째 대역의 지역명을 적으세요.")
        first, _ = networks.setdefault(network, (place, IpRangeRuleIn(cidr=network.with_prefixlen, label=label)))
        if first != place:
            raise ValueError(f"{place}번째 대역은 {first}번째 대역과 같습니다({network.with_prefixlen}). 하나만 남기세요.")
    return [networks[network][1] for network in sorted(networks, key=lambda each: (each.version, each.prefixlen, each.network_address))]


def annotate_ip_regions(rows: list[dict[str, Any]], rules: list[IpRangeRuleIn]) -> None:
    """행의 IP 에 지역명을 붙인다. 겹치면 가장 좁은 대역을 쓴다. 서버 안에서만 쓰는 주소는 어느 지역에도 있지 않다."""
    narrowest_first: dict[tuple[int, int], dict[int, IpRangeRuleIn]] = {}  # (주소 종류, 대역 안에서 바뀌는 비트 수) → 바뀌지 않는 앞부분별 규칙
    for network, rule in sorted(((ipaddress.ip_network(rule.cidr), rule) for rule in rules), key=lambda each: -each[0].prefixlen):
        free = network.max_prefixlen - network.prefixlen
        narrowest_first.setdefault((network.version, free), {})[int(network.network_address) >> free] = rule
    for row in rows:
        rule = None
        if narrowest_first and not row["internal"]:
            address = ipaddress.ip_address(row["ip"])
            rule = next((found[prefix] for (version, free), found in narrowest_first.items()
                         if version == address.version and (prefix := int(address) >> free) in found), None)
        row["region"], row["region_cidr"] = (rule.label, rule.cidr) if rule else (None, None)
