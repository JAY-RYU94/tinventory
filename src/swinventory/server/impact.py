"""취약점 판정에서 피드·저장소·API 가 함께 지키는 규칙. 통신과 저장소를 모른다.

판정의 단위는 (생태계, source, name, arch, version)이다. 버전이 같아도 배포판이 다르면 고친 내용이 다르다.
"""
from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Literal, get_args

# 한 서버나 제품에 판정이 여럿 걸리면 앞의 것이 이긴다.
Impact = Literal["confirmed", "needs_review", "pending", "no_observed_match", "not_affected", "not_assessed"]
IMPACTS: tuple[str, ...] = get_args(Impact)
CONFIRMED, NEEDS_REVIEW, PENDING, NO_MATCH, NOT_AFFECTED, NOT_ASSESSED = range(len(IMPACTS))
AFFECTED = IMPACTS[:NO_MATCH]  # 사람이 할 일이 남은 판정
WITHOUT_FINDING = (NO_MATCH, NOT_ASSESSED)  # 걸린 것도 사람이 판정한 것도 아니다. 같은 제품의 다른 버전에 걸린 취약점이라 연결됐을 뿐이다

# not_assessed 인 까닭. 지원하지 않는 배포판이나 출처, 끈 조회, 끝까지 돈 적이 없는 동기화, 마지막 동기화 뒤에 설치된 버전, 답을 얻지 못한 조회.
Unassessed = Literal["unsupported", "feed_off", "not_synced", "not_asked", "no_answer"]

MAX_ID_LENGTH = 32
VULNERABILITY_ID = re.compile(r"[A-Za-z0-9]+(?:[-:._][A-Za-z0-9]+)+")  # CVE 가 없는 공지는 자기 번호(GHSA-, MAL-, RLSA-2024:1610)로 저장한다

LIBRARY_ECOSYSTEMS = {
    "npm": "npm", "pypi": "PyPI", "cargo": "crates.io", "maven": "Maven",
    "composer": "Packagist", "nuget": "NuGet", "rubygems": "RubyGems",
}
WINDOWS_SOURCE = "windows_os"  # OS 자체를 제품 하나로 다룬다. 이름은 OS 이름, 버전은 실행 중인 빌드다
OS_SOURCES = ("dpkg", "rpm", WINDOWS_SOURCE)
WINDOWS_NAME = re.compile(r"windows\s+(?:server\s+(?P<server>\d{4})(?P<r2>\s*r2)?|(?P<client>10|11|8\.1|8|7)\b)")

type Product = tuple[str, str, str, str]  # (생태계, source, name, version)


@dataclass(frozen=True, slots=True)
class Finding:
    """제품 버전에 걸린 취약점 하나. grounds 는 근거로 보일 공지 번호나 CPE 제품이다."""

    status: str  # confirmed 또는 needs_review
    grounds: tuple[str, ...] = ()


@dataclass(frozen=True)
class Assessment:
    """같은 답을 받은 제품 버전들과 그 답. otherwise 는 findings 에 없는 취약점에 쓰는 판정이다."""

    products: Sequence[Product]
    findings: Mapping[str, Finding]
    otherwise: str


def ecosystem(source: str, os_name: str, os_version: str) -> str | None:
    """설치가 속한 생태계. 판정할 수 없으면 None. RHEL 공지는 저장소 스트림까지 알아야 맞출 수 있는데 그 정보는 수집하지 않는다."""
    if source in LIBRARY_ECOSYSTEMS:
        return LIBRARY_ECOSYSTEMS[source]
    name, version = os_name.casefold(), os_version.strip()
    if source == WINDOWS_SOURCE:
        return f"Windows:{version}" if WINDOWS_NAME.search(name) else None
    major = version.partition(".")[0]
    if not major:
        return None
    if source == "dpkg" and "ubuntu" in name:
        return f"Ubuntu:{version}:LTS" if " lts" in name else f"Ubuntu:{version}"
    if source == "dpkg" and "debian" in name:
        return f"Debian:{major}"
    if source == "rpm" and "rocky" in name:
        return f"Rocky Linux:{major}"
    if source == "rpm" and "alma" in name:
        return f"AlmaLinux:{major}"
    return None
