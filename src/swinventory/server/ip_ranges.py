"""CIDR-based IPv4 region labels used by the network inventory."""
from __future__ import annotations

import ipaddress
from typing import Any

from pydantic import BaseModel, Field

SETTING_KEY = "network_ip_ranges"
OCTET_PREFIXES = {8, 16, 24, 32}


class IpRangeRuleIn(BaseModel):
    cidr: str = Field(min_length=1, max_length=43)
    label: str = Field(min_length=1, max_length=80)


class IpRangeUpdate(BaseModel):
    expected_revision: int = Field(ge=0, le=2**31 - 1)
    rules: list[IpRangeRuleIn] = Field(max_length=100)


class IpRangeSettings(BaseModel):
    revision: int = Field(default=0, ge=0)
    rules: list[IpRangeRuleIn] = Field(default_factory=list, max_length=100)

    @classmethod
    def from_setting(cls, raw: str | None) -> IpRangeSettings:
        if raw:
            try:
                stored = cls.model_validate_json(raw)
                return cls(revision=stored.revision, rules=normalize_rules(stored.rules))
            except ValueError:
                pass  # 저장값이 손상되면 지역 미지정으로 표시한다.
        return cls()


def normalize_rules(items: list[IpRangeRuleIn]) -> list[IpRangeRuleIn]:
    """Canonicalize IPv4 CIDRs and labels, rejecting ambiguous duplicate networks."""
    rules: list[tuple[ipaddress.IPv4Network, IpRangeRuleIn]] = []
    seen: set[str] = set()
    for item in items:
        try:
            network = ipaddress.ip_network(item.cidr.strip(), strict=False)
        except ValueError as exc:
            raise ValueError(f"올바른 IPv4 CIDR이 아닙니다: {item.cidr!r}") from exc
        label = item.label.strip()
        if network.version != 4:
            raise ValueError("지역 대역은 IPv4 CIDR로 지정해야 합니다.")
        if network.prefixlen not in OCTET_PREFIXES:
            raise ValueError("옥텟 경계인 /8, /16, /24 또는 단일 주소 /32만 지정할 수 있습니다.")
        if not label or len(label) > 80:
            raise ValueError("지역명은 1~80자로 입력해야 합니다.")
        cidr = network.with_prefixlen
        if cidr in seen:
            raise ValueError(f"같은 CIDR 대역이 중복됐습니다: {cidr}")
        seen.add(cidr)
        rules.append((network, IpRangeRuleIn(cidr=cidr, label=label)))
    rules.sort(key=lambda entry: (entry[0].prefixlen, entry[0].network_address))
    return [rule for _, rule in rules]


def annotate_ip_regions(rows: list[dict[str, Any]], rules: list[IpRangeRuleIn]) -> None:
    networks = [(ipaddress.IPv4Network(rule.cidr), rule) for rule in rules]
    networks.sort(key=lambda entry: entry[0].prefixlen, reverse=True)
    for row in rows:
        row["region"] = None
        row["region_cidr"] = None
        try:
            address = ipaddress.ip_address(row.get("ip") or "")
        except ValueError:
            continue
        if address.version != 4:
            continue
        match = next((rule for network, rule in networks if address in network), None)
        if match:
            row["region"] = match.label
            row["region_cidr"] = match.cidr
