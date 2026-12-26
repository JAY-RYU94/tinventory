"""제품별 수동 버전 정책. 설치 버전의 준수 여부는 사용 승인 및 CVE 판정과 독립적이다."""
from __future__ import annotations

import re


def _parts(version: str) -> tuple[int, ...] | None:
    if not re.fullmatch(r"[vV]?[0-9]+(?:\.[0-9]+)*", version):
        return None
    parts = [int(part) for part in version.lstrip("vV").split(".")]
    while len(parts) > 2 and not parts[-1]:
        parts.pop()
    return tuple(parts) if len(parts) >= 2 else (parts[0], 0)


def minimums_by_series(versions: list[str]) -> dict[tuple[int, ...], tuple[int, ...]]:
    floors = {}
    for version in versions:
        parts = _parts(version)
        if parts is None:
            raise ValueError("최소 버전은 3.13.14처럼 숫자와 점으로 입력하세요.")
        if parts[:2] in floors:
            raise ValueError("같은 주·부 버전 계열의 최소 버전은 하나만 지정하세요.")
        floors[parts[:2]] = parts
    return floors


def version_status(version: str, minimums: list[str], blocked: list[str]) -> str:
    """지정한 계열은 각 하한을 적용하고 최고 계열보다 높은 버전도 허용한다."""
    if not minimums and not blocked:
        return "unrestricted"
    if not version:
        return "unknown"
    if version in blocked:
        return "blocked"
    if not minimums:
        return "compliant"
    parts = _parts(version)
    if parts is None:
        return "unknown"
    floors = minimums_by_series(minimums)
    series = parts[:2]
    if series in floors:
        return "compliant" if parts >= floors[series] else "below_minimum"
    return "compliant" if series > max(floors) else "unsupported_series"
