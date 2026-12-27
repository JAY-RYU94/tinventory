"""취약점 판정에서 피드·저장소·API 가 함께 지키는 규칙. 통신과 저장소를 모른다.

판정의 단위는 (생태계, source, name, arch, version, origin)이다. 버전이 같아도 배포판이나 원본 패키지가 다르면 고친 내용이 다르다.
"""
from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Literal, get_args

# 한 서버나 제품에 판정이 여럿 걸리면 앞의 것이 이긴다. 판정하지 못한 것은 일치가 없거나 영향이 없다는 판정에 가려지지 않는다.
Impact = Literal["confirmed", "needs_review", "pending", "not_assessed", "no_observed_match", "not_affected"]
IMPACTS: tuple[str, ...] = get_args(Impact)
CONFIRMED, NEEDS_REVIEW, PENDING, NOT_ASSESSED, NO_MATCH, NOT_AFFECTED = range(len(IMPACTS))
AFFECTED = IMPACTS[:NOT_ASSESSED]  # 사람이 할 일이 남은 판정
WITHOUT_FINDING = (NO_MATCH, NOT_ASSESSED)  # 걸린 것도 사람이 판정한 것도 아니다. 같은 제품의 다른 버전에 걸린 취약점이라 연결됐을 뿐이다

# not_assessed 인 까닭. 지원하지 않는 배포판이나 출처, 끈 조회, 끝까지 돈 적이 없는 동기화, 마지막 동기화 뒤에 설치됐거나 한도를 넘겨 묻지 않은 버전, 답을 얻지 못한 조회.
# unmatched 는 NVD 에 같은 이름의 제품이 없는 Windows 프로그램이고, no_version 은 버전을 적지 않은 Windows 프로그램이다.
Unassessed = Literal["unsupported", "feed_off", "not_synced", "not_asked", "no_answer", "unmatched", "no_version"]

MAX_ID_LENGTH = 32
VULNERABILITY_ID = re.compile(r"[A-Za-z0-9]+(?:[-:._][A-Za-z0-9]+)+")  # CVE 가 없는 공지는 자기 번호(GHSA-, MAL-, RLSA-2024:1610)로 저장한다

LIBRARY_ECOSYSTEMS = {
    "npm": "npm", "pypi": "PyPI", "cargo": "crates.io", "maven": "Maven",
    "composer": "Packagist", "nuget": "NuGet", "rubygems": "RubyGems",
}
WINDOWS_SOURCE = "windows_os"  # OS 자체를 제품 하나로 다룬다. 이름은 OS 이름, 버전은 실행 중인 빌드다
PROGRAM_SOURCE = "win_registry"  # Windows 에 설치된 프로그램
DISTRIBUTION_SOURCES = ("dpkg", "rpm")
OS_SOURCES = (*DISTRIBUTION_SOURCES, WINDOWS_SOURCE)
ANY_WINDOWS = "Windows"  # 어느 Windows 인지와 관계없는 답의 생태계
WINDOWS_NAME = re.compile(r"windows\s+(?:server\s+(?P<server>\d{4})(?P<r2>\s*r2)?|(?P<client>10|11|8\.1|8|7)\b)")

_UBUNTU = re.compile(r"([0-9]{2})\.([0-9]{2})(?:\.[0-9]+)?")

type Product = tuple[str, str, str, str, str]  # (생태계, source, name, version, origin)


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


def origin(source: str, arch: str, source_name: str, source_version: str) -> str:
    """이름과 버전이 같아도 판정이 갈리는 점. 배포판 패키지는 어느 원본에서 빌드했는지, Windows 프로그램은 어느 CPU 구조인지다. 모르면 비어 있다."""
    if source == PROGRAM_SOURCE:
        return arch
    return _joined(" ", source_name, source_version) if source in DISTRIBUTION_SOURCES and source_name else ""


def _joined(separator: str, *values: str) -> str:
    """서버가 보낸 값들을 색인에 들어갈 글자 하나로 잇는다. 그대로 이을 수 없는 것은 해시로 적는다.

    값에 구분자가 있으면 나뉜 자리가 다른 두 서버의 값이 같은 글자가 되어 한 서버가 다른 서버의 판정을 바꾼다.
    길거나 ASCII 가 아니면 PostgreSQL 의 색인 한 행(2,704바이트)을 넘을 수 있다."""
    text = separator.join(values)
    plain = text.isascii() and len(text) <= 96 and text.split(separator) == [*values]
    return text if plain else hashlib.sha256(ascii(values).encode()).hexdigest()


def ecosystem(source: str, os_name: str, os_version: str, os_build: str = "") -> str | None:
    """설치가 속한 생태계. 판정할 수 없으면 None. RHEL 공지는 저장소 스트림까지 알아야 맞출 수 있는데 그 정보는 수집하지 않는다.

    os_build 는 Windows 프로그램에만 쓴다. 어느 Windows 에서 도는지에 따라 답이 다른 프로그램이 있다."""
    if source in LIBRARY_ECOSYSTEMS:
        return LIBRARY_ECOSYSTEMS[source]
    name, version = os_name.casefold(), os_version.strip()
    if source == WINDOWS_SOURCE:
        return f"Windows:{version}" if WINDOWS_NAME.search(name) else None
    if source == PROGRAM_SOURCE:
        return _joined(":", ANY_WINDOWS, os_name, version, os_build)
    major = version.partition(".")[0]
    if not major:
        return None
    if source == "dpkg" and "ubuntu" in name:
        return _ubuntu(version)
    if source == "dpkg" and "debian" in name:
        return f"Debian:{major}"
    if source == "rpm" and "rocky" in name:
        return f"Rocky Linux:{major}"
    if source == "rpm" and "alma" in name:
        return f"AlmaLinux:{major}"
    return None


def _ubuntu(version: str) -> str | None:
    """장기 지원판인지는 이름이 아니라 릴리스 번호로 안다. 이름에 LTS 를 적지 않은 서버도 있다."""
    found = _UBUNTU.fullmatch(version)
    if not found:
        return None
    year, month = found.groups()
    lts = (year, month) == ("06", "06") or month == "04" and int(year) >= 8 and int(year) % 2 == 0
    return f"Ubuntu:{year}.{month}{':LTS' if lts else ''}"
