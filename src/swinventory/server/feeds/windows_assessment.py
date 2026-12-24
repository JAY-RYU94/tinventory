"""NVD 의 CPE 조건이 설치된 Windows 에 맞는지 판정하는 순수 함수."""
from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from functools import cache
from typing import Any

from swinventory.server.feeds.base import dicts
from swinventory.server.impact import CONFIRMED, IMPACTS, NEEDS_REVIEW, WINDOWS_NAME, WINDOWS_SOURCE, Assessment, Finding, Product, ecosystem

type Version = tuple[int, ...]

_NUMERIC_VERSION = re.compile(r"\d+(?:\.\d+)*")
_BOUNDS = {"versionStartIncluding": (0, 1), "versionStartExcluding": (1,), "versionEndIncluding": (-1, 0), "versionEndExcluding": (-1,)}
_ARCHITECTURES = ("x64", "x86", "arm64")
# 빌드 번호로 정해지는 커널 버전. 예전 에이전트는 이 빌드에도 10.0 을 붙여 보낸다.
_KERNELS = {6002: (6, 0), 6003: (6, 0), 7600: (6, 1), 7601: (6, 1), 9200: (6, 2), 9600: (6, 3)}
_WINDOWS_11 = 22000
_LAST_WITHOUT_ARM = 17763  # 1809 까지는 지원이 남은 판(LTSC)이 x86·x64 뿐이다


@dataclass(frozen=True)
class System:
    """판정이 같은 Windows. names 는 NVD 의 제품 이름이고 뒤의 것에는 릴리스까지 적혀 있다."""

    names: tuple[str, str]
    release: str
    r2: bool | None                # Server 2008 과 2012 에만 있다. NVD 는 R2 를 제품 이름이 아니라 버전 칸에 적는다
    build: Version
    architectures: tuple[str, ...]  # 이 Windows 가 도는 CPU 구조. 에이전트는 어느 것인지 보내지 않는다

    @classmethod
    def of(cls, name: str, release: str, version: str) -> System:
        found, build = WINDOWS_NAME.search(name.casefold()), _numbers(version) or ()
        number = build[2] if len(build) > 2 else 0
        build, release = _KERNELS.get(number, build[:2]) + build[2:], re.sub(r"[^a-z0-9.]+", "", release.casefold())
        if year := found["server"]:
            product, architectures = f"windows_server_{year}", ("x64",)
        else:  # Windows 11 의 레지스트리에는 이름이 Windows 10 으로 적혀 있다
            client = "11" if found["client"] == "10" and number >= _WINDOWS_11 else found["client"]
            product = f"windows_{client}"
            architectures = ("x64", "arm64") if client == "11" else _ARCHITECTURES if number > _LAST_WITHOUT_ARM else ("x64", "x86")
        return cls((product, f"{product}_{release}"), release, bool(found["r2"]) if year in ("2008", "2012") else None, build, architectures)


def assess(rows: Iterable[Mapping[str, Any]], cves: Iterable[Mapping[str, Any]], otherwise: str) -> Iterator[Assessment]:
    """rows 는 설치된 Windows 의 이름·릴리스(os_version)·빌드(version)다. 제품 판(Standard, Datacenter)은 판정에 영향이 없다."""
    systems: dict[System, list[Product]] = defaultdict(list)
    for row in rows:
        if place := ecosystem(WINDOWS_SOURCE, row["name"], row["os_version"]):
            systems[System.of(row["name"], row["os_version"], row["version"])].append((place, WINDOWS_SOURCE, row["name"], row["version"]))
    findings: dict[System, dict[str, Finding]] = {system: {} for system in systems}
    for cve in cves:
        for system, found in findings.items():
            if finding := _finding(cve["configurations"], system):
                found[cve["cve_id"]] = finding
    for system, products in systems.items():
        yield Assessment(products, findings[system], otherwise)


def _finding(configurations: Sequence[Mapping[str, Any]], system: System) -> Finding | None:
    """이 Windows 가 도는 모든 CPU 구조에서 맞으면 확정하고, 일부에서만 맞거나 조건을 확인할 수 없으면 사람이 본다."""
    states = {}
    for architecture in _ARCHITECTURES:
        found = {state for state, vulnerable in (_evaluate(node, system, architecture) for node in configurations) if vulnerable}
        states[architecture] = True if True in found else None if found else False
    if all(states[architecture] for architecture in system.architectures):
        return _shared_finding(CONFIRMED, system.names)
    return None if set(states.values()) == {False} else _shared_finding(NEEDS_REVIEW, system.names)


@cache
def _shared_finding(rank: int, names: tuple[str, str]) -> Finding:
    return Finding(IMPACTS[rank], names)


def _evaluate(node: Mapping[str, Any], system: System, architecture: str) -> tuple[bool | None, bool]:
    """(조건이 맞는지, 취약하다고 적힌 이 Windows 가 그 안에 있는지). 알 수 없으면 None 이다."""
    results = [_criterion(match, system, architecture) for match in dicts(node.get("cpeMatch"))]
    results += [_evaluate(child, system, architecture) for child in dicts(node.get("nodes"))]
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


def _criterion(match: Mapping[str, Any], system: System, architecture: str) -> tuple[bool | None, bool]:
    parts = match["criteria"].casefold().split(":") if isinstance(match.get("criteria"), str) else []
    if len(parts) != 13 or parts[:4] != ["cpe", "2.3", "o", "microsoft"] or not parts[4].startswith("windows"):
        return None, False  # 다른 제품이 함께 있어야 하는 조건은 확인할 수 없다
    if parts[4] not in system.names or parts[11] not in ("*", "-", architecture):
        return False, False
    state = _affected(match, parts[4], parts[5], system)
    return state, match.get("vulnerable") is True and state is not False


def _affected(match: Mapping[str, Any], name: str, version: str, system: System) -> bool | None:
    """버전 칸과 패치 빌드 범위가 맞는지. 어느 빌드에서 고쳤는지 적혀 있지 않으면 설치된 빌드로는 알 수 없다."""
    exact = _numbers(version)
    if exact and len(exact) > 1:
        return None if len(system.build) < 4 or len(exact) < 4 else exact == system.build
    if system.r2 is not None and version != "*" and system.r2 != (version == "r2"):
        return False
    if version not in ("*", "-", "r2") and system.r2 is None and version != system.release and not version.startswith("sp"):
        return False  # windows_server_2016:1909 처럼 릴리스를 적은 조건
    known = None
    for key, allowed in _BOUNDS.items():
        if match.get(key) is None:
            continue
        bound = _numbers(str(match[key]))
        if bound is None or len(bound) < 4 or len(system.build) < 4:
            return None
        if bound[:3] != system.build[:3]:
            # 릴리스까지 적은 제품에 다른 빌드의 번호가 적힌 것은 자료의 오류라 견줄 수 없다. 이름만 적은 제품에서는 먼저 나온 빌드의 조건이다.
            if name == system.names[0] and bound < system.build:
                return False
            return None
        if (system.build > bound) - (system.build < bound) not in allowed:
            return False
        known = True
    return known


def _numbers(version: str) -> Version | None:
    return tuple(map(int, version.split("."))) if _NUMERIC_VERSION.fullmatch(version) else None
