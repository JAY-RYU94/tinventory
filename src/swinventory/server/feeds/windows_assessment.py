"""NVD 의 CPE 조건이 설치된 Windows 에 맞는지 판정하는 순수 함수."""
from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import Any

from swinventory.server.feeds.base import dicts

_NUMERIC_VERSION = re.compile(r"\d+(?:\.\d+)*")


@dataclass(frozen=True)
class System:
    """서로 다른 Windows 하나. products 는 NVD 가 이 Windows 를 부르는 이름이다."""

    name: str
    build: str
    products: frozenset[str]


def assess(rows: Iterable[Mapping[str, Any]], cves: Iterable[Mapping[str, Any]]) -> Iterator[dict[str, Any]]:
    """OS 이름과 CVE 마다 판정 하나. 이름이 같아도 빌드마다 결과가 다르다."""
    installed: dict[str, list[System]] = {}
    for row in rows:
        installed.setdefault(row["name"], []).append(System(row["name"], row["version"], _products(row["name"], row["os_version"])))
    for cve in cves:
        for name, systems in installed.items():
            certain, uncertain, products = set(), set(), set()
            for system in systems:
                states = {state for state, vulnerable in (_evaluate(node, system) for node in cve["configurations"]) if vulnerable}
                if states:
                    (certain if True in states else uncertain).add(system.build)
                    products |= system.products
            if products:
                yield {"cve_id": cve["cve_id"], "source": "windows_os", "name": name, "arch": "",
                       "confirmed_versions": sorted(certain), "review_versions": sorted(uncertain - certain),
                       "evidence": "NVD CPE의 Microsoft Windows 제품·빌드 조건 일치",
                       "conditions": f"CPE 제품: {', '.join(sorted(products))}; OS 빌드 번호 기준"[:1000]}


def _products(name: str, release: str) -> frozenset[str]:
    name, release = name.casefold(), re.sub(r"[^a-z0-9]+", "", release.casefold())
    if server := re.search(r"windows\s+server\s+(2012\s*r2|\d{4})", name):
        product = f"windows_server_{server[1].replace(' ', '_')}"
    elif client := re.search(r"windows\s+(10|11|8\.1|8|7)\b", name):
        product = f"windows_{client[1].replace('.', '_')}"
    else:
        return frozenset()
    return frozenset({product, f"{product}_{release}"} if release else {product})


def _evaluate(node: Mapping[str, Any], system: System) -> tuple[bool | None, bool]:
    """(조건이 맞는지, 취약하다고 적힌 이 Windows 가 그 안에 있는지). 알 수 없으면 None 이다."""
    results = [_criterion(match, system) for match in dicts(node.get("cpeMatch"))] + [_evaluate(child, system) for child in dicts(node.get("nodes"))]
    if not results:
        return None, False
    states = [state for state, _ in results]
    if str(node.get("operator") or "OR").upper() == "AND":
        state = False if False in states else None if None in states else True
        vulnerable = state is not False and any(found for _, found in results)
    else:
        state = True if True in states else None if None in states else False
        vulnerable = any(found and (result or state is None) for result, found in results)
    if node.get("negate") is True:
        return (None if vulnerable or state is None else not state), False
    return state, vulnerable


def _criterion(match: Mapping[str, Any], system: System) -> tuple[bool | None, bool]:
    parts = match["criteria"].casefold().split(":") if isinstance(match.get("criteria"), str) else []
    if len(parts) != 13 or parts[:4] != ["cpe", "2.3", "o", "microsoft"] or not parts[4].startswith("windows"):
        return None, False  # 다른 제품이 함께 있어야 하는 조건은 확인할 수 없다
    if parts[4] not in system.products:
        return False, False
    state = _in_range(match, parts[5], system.build)
    if state and parts[11] not in {"*", "-"}:
        state = None  # 에이전트가 Windows 의 CPU 구조를 보내지 않는다
    return state, match.get("vulnerable") is True and state is not False


def _in_range(match: Mapping[str, Any], exact: str, build: str) -> bool | None:
    bounded = False
    for key, allowed in (("versionStartIncluding", {0, 1}), ("versionStartExcluding", {1}),
                         ("versionEndIncluding", {-1, 0}), ("versionEndExcluding", {-1})):
        if match.get(key) is not None:
            bounded = True
            compared = _compare(build, str(match[key]))
            if compared not in allowed:
                return None if compared is None else False
    if bounded or exact in {"*", "-"}:
        return None if _numbers(build) is None else True
    actual, expected = _numbers(build), _numbers(exact)
    return None if actual is None or expected is None else actual[:len(expected)] == expected


def _numbers(version: str) -> tuple[int, ...] | None:
    return tuple(map(int, version.split("."))) if _NUMERIC_VERSION.fullmatch(version) else None


def _compare(left: str, right: str) -> int | None:
    a, b = _numbers(left), _numbers(right)
    if a is None or b is None:
        return None
    length = max(len(a), len(b))
    a, b = a + (0,) * (length - len(a)), b + (0,) * (length - len(b))
    return (a > b) - (a < b)
