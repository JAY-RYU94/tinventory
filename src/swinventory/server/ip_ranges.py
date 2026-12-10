"""CIDR-based IPv4 region labels used by the network inventory."""
from __future__ import annotations

import ipaddress
import json
from typing import Any

from pydantic import BaseModel, Field

SETTING_KEY = "network_ip_ranges"
OCTET_PREFIXES = {8, 16, 24, 32}


class IpRangeRuleIn(BaseModel):
    cidr: str = Field(min_length=1, max_length=43)
    label: str = Field(min_length=1, max_length=80)


class IpRangeRulesIn(BaseModel):
    rules: list[IpRangeRuleIn] = Field(max_length=100)


def normalize_rules(items: list[Any]) -> list[dict[str, str]]:
    """Canonicalize IPv4 CIDRs and labels, rejecting ambiguous duplicate networks."""
    rules: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in items:
        raw_cidr = item.cidr if isinstance(item, IpRangeRuleIn) else item.get("cidr", "")
        raw_label = item.label if isinstance(item, IpRangeRuleIn) else item.get("label", "")
        try:
            network = ipaddress.ip_network(str(raw_cidr).strip(), strict=False)
        except ValueError as exc:
            raise ValueError(f"올바른 IPv4 CIDR이 아닙니다: {raw_cidr!r}") from exc
        label = str(raw_label).strip()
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
        rules.append({"cidr": cidr, "label": label})
    return sorted(rules, key=lambda rule: (ipaddress.ip_network(rule["cidr"]).prefixlen,
                                           int(ipaddress.ip_network(rule["cidr"]).network_address)))


def rules_from_setting(raw: str | None) -> list[dict[str, str]]:
    if not raw:
        return []
    try:
        payload = json.loads(raw)
        return normalize_rules(payload.get("rules", []))
    except (ValueError, TypeError, AttributeError):
        return []


def rules_json(rules: list[dict[str, str]]) -> str:
    return json.dumps({"rules": rules}, ensure_ascii=False, separators=(",", ":"))


def annotate_ip_regions(rows: list[dict[str, Any]], rules: list[dict[str, str]]) -> None:
    networks = [(ipaddress.ip_network(rule["cidr"]), rule["label"]) for rule in rules]
    for row in rows:
        row["region"] = None
        row["region_cidr"] = None
        try:
            address = ipaddress.ip_address(row.get("ip") or "")
        except ValueError:
            continue
        if address.version != 4:
            continue
        matches = [(network, label) for network, label in networks if address in network]
        if matches:
            network, label = max(matches, key=lambda item: item[0].prefixlen)
            row["region"] = label
            row["region_cidr"] = network.with_prefixlen
