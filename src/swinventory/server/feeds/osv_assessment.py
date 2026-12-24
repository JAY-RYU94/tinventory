"""OSV 판정 규칙. 설치 목록을 질문으로 바꾸고, 걸린 공지를 제품 버전의 판정으로 바꾼다. 통신과 저장소를 모른다."""
from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Collection, Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import Any

from swinventory.server.feeds.base import CVE_ID
from swinventory.server.feeds.cvss import base_score, severity
from swinventory.server.impact import (CONFIRMED, IMPACTS, LIBRARY_ECOSYSTEMS, MAX_ID_LENGTH, NEEDS_REVIEW, NO_MATCH, NOT_ASSESSED, PENDING,
                                       VULNERABILITY_ID, Assessment, Finding, Product, ecosystem)

type Query = tuple[str, str, str]  # (생태계, 공지에 적힌 패키지 이름, 버전)
type Package = tuple[str, str]     # 소스 패키지의 (이름, 버전)

_PREFIXED_CVE = re.compile(rf"(?:[A-Z]+-)?({CVE_ID.pattern})")  # DEBIAN-CVE-…, UBUNTU-CVE-…
_MALICIOUS = "MAL-"
_WITHOUT_A_FLAW = ("ALBA-", "ALEA-", "RLBA-", "RLEA-")  # 버그 수정과 기능 추가 공지
_LABELS = {"MODERATE": "MEDIUM", "IMPORTANT": "HIGH", "NEGLIGIBLE": "LOW"}
_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
_LONG_EPOCH = re.compile(r"[0-9]+([0-9]):(.+)")
_SIGNED_KERNEL = re.compile(r"linux-signed(?P<flavour>-.+?)??(?:-(?:amd64|arm64|i386|armhf|ppc64el|s390x|riscv64))?")


@dataclass(frozen=True)
class Question:
    """제품 버전 하나를 판정하려고 묻는 질의. 물을 수 없거나 묻지 않기로 했으면 비어 있다."""

    queries: frozenset[Query] = frozenset()
    every: bool = False    # 어느 소스 패키지인지 몰라 후보를 모두 물었다. 후보가 모두 걸려야 확정한다
    complete: bool = True  # 공지에 적히는 이름으로 물었다. 아니면 걸린 것이 없어도 '일치 없음'이 아니다


@dataclass(frozen=True, slots=True)
class Advisory:
    """공지 하나에서 판정과 표시에 쓰는 것."""

    numbers: frozenset[str]  # 가리키는 취약점
    malicious: bool
    score: float | None
    severity: str | None

    @classmethod
    def read(cls, row: Mapping[str, Any]) -> Advisory:
        score = max((found for item in row["severity"] if (found := base_score(item["score"])) is not None), default=None)
        label = (row["severity_label"] or next((item["score"] for item in row["severity"] if item["type"] == "Ubuntu"), "")).upper()
        label = _LABELS.get(label, label)
        return cls(vulnerability_ids(row), any(name.startswith(_MALICIOUS) for name in (row["id"], *row["aliases"])), score,
                   severity(score) if score is not None else label if label in _SEVERITIES else None)


def installed_products(rows: Iterable[Mapping[str, Any]]) -> dict[Product, set[Package]]:
    """판정할 수 있는 제품 버전과, 에이전트가 알려 준 그 소스 패키지. 배포판을 지원하지 않는 설치는 빠진다."""
    products: dict[Product, set[Package]] = {}
    for row in rows:
        if found := ecosystem(row["source"], row["os_name"], row["os_version"]):
            packages = products.setdefault((found, row["source"], row["name"], row["version"]), set())
            if row["source_name"]:
                packages.add((row["source_name"], row["source_version"] or row["version"]))
    return products


def lacks_source(product: Product, packages: Collection[Package]) -> bool:
    """우분투 공지는 소스 패키지 이름으로만 적혀 있다. 그 이름을 보내지 않은 설치는 OSV 에 따로 물어야 한다."""
    return product[0].startswith("Ubuntu:") and not packages and bool(product[3])


def question(product: Product, packages: Collection[Package]) -> Question:
    """OSV 에 물을 이름과 버전. 배포판마다 공지에 적는 이름이 다르다."""
    release, source, name, version = product
    if not version:  # 버전 없이 물으면 OSV 는 그 패키지의 공지를 모두 돌려준다
        return Question()
    itself = frozenset({(release, name, version)})
    if source in LIBRARY_ECOSYSTEMS or release.startswith("AlmaLinux:"):  # AlmaLinux 공지에는 바이너리 이름만 있다
        return Question(itself)
    sources = frozenset((release, *_original(package, version)) for package in packages)
    if release.startswith("Rocky Linux:"):  # 소스 이름을 적은 공지와 바이너리 이름을 적은 공지가 섞여 있다
        return Question(sources | itself, complete=bool(sources))
    return Question(sources, every=True) if sources else Question(itself, complete=False)


def _original(package: Package, version: str) -> Package:
    """서명한 커널 이미지는 소스 패키지가 따로 있지만(linux-signed-amd64 6.1.90+1) 공지는 원본(linux)에만 있다. 원본의 버전은 바이너리의 버전과 같다."""
    signed = _SIGNED_KERNEL.fullmatch(package[0])
    return (f"linux{signed['flavour'] or ''}", version) if signed else package


def shortened(query: Query) -> tuple[Query, Query] | None:
    """Rocky 공지는 두 자리 epoch 의 뒷자리만 적는다(bind 의 32:9.16.23 을 2:9.16.23 으로). 그대로 물으면 설치본이 늘 더 새것이라 아무 공지에도 걸리지 않는다.

    공지처럼 줄인 질의와, 그 epoch 에 있을 수 없이 높은 버전의 질의를 준다. 뒤의 것에도 걸리는 공지는 epoch 을 온전히 적은 것이라 줄인 버전과 견줄 수 없다.
    """
    release, name, version = query
    found = _LONG_EPOCH.fullmatch(version) if release.startswith("Rocky Linux:") else None
    return ((release, name, f"{found[1]}:{found[2]}"), (release, name, f"{found[1]}:999999999")) if found else None


def vulnerability_ids(advisory: Mapping[str, Any]) -> frozenset[str]:
    """공지가 가리키는 취약점의 번호. GitHub 공지는 aliases 에, 배포판 공지는 upstream 에 CVE 를 적는다. CVE 가 없으면 공지 번호를 쓴다."""
    if advisory["withdrawn"]:
        return frozenset()
    own = advisory["id"]
    if cves := {found[1] for name in (own, *advisory["aliases"], *advisory["upstream"]) if (found := _PREFIXED_CVE.fullmatch(name))}:
        return frozenset(cves)
    names = [name for name in {own, *advisory["aliases"]} if len(name) <= MAX_ID_LENGTH and VULNERABILITY_ID.fullmatch(name)]
    if own.startswith(_WITHOUT_A_FLAW) or not names:
        return frozenset()
    # 같은 취약점을 다룬 공지들이 같은 번호를 고르게 한다.
    return frozenset({min(names, key=lambda name: (not name.startswith(_MALICIOUS), not name.startswith("GHSA-"), name != own, name))})


def assess(questions: Mapping[Product, Question], listed: Mapping[Query, tuple[str, ...]], advisories: Mapping[str, Advisory]) -> Iterator[Assessment]:
    """같은 공지에 걸린 제품 버전을 한 묶음으로 만든다. listed 는 답을 받은 질의마다 걸린 공지의 번호다.

    커널 하나에 공지가 1만 건 넘게 걸리고 바이너리 패키지 수십 개가 그 공지를 함께 쓴다. 답을 한 번만 저장하고 묶음을 하나씩 만들어,
    저장량과 메모리가 공지 수보다 빨리 늘지 않게 한다.
    """
    groups: dict[tuple[tuple[tuple[str, ...], ...], str], list[Product]] = defaultdict(list)
    for product, asked in questions.items():
        found = {listed.get(query, ()) for query in asked.queries}
        answers = tuple(sorted(found)) if asked.every else (tuple(sorted(set().union(*found))),)
        groups[answers, IMPACTS[_otherwise(asked, listed, advisories)]].append(product)
    for (answers, otherwise), products in groups.items():
        yield Assessment(products, _findings(answers, advisories), otherwise)


def _otherwise(asked: Question, listed: Mapping[Query, tuple[str, ...]], advisories: Mapping[str, Advisory]) -> int:
    if not asked.queries or any(query not in listed for query in asked.queries):
        return NOT_ASSESSED
    if any(advisory_id not in advisories for query in asked.queries for advisory_id in listed[query]):
        return PENDING  # 걸린 공지를 받지 못해 어느 취약점인지 모른다
    return NO_MATCH if asked.complete else NOT_ASSESSED


def _findings(answers: Iterable[tuple[str, ...]], advisories: Mapping[str, Advisory]) -> dict[str, Finding]:
    grounds: dict[str, set[str]] = defaultdict(set)
    affected = []
    for answer in answers:
        numbers = set()
        for advisory_id in answer:
            if advisory := advisories.get(advisory_id):
                numbers |= advisory.numbers
                for number in advisory.numbers:
                    grounds[number].add(advisory_id)
        affected.append(numbers)
    certain = set.intersection(*affected)
    return {number: Finding(IMPACTS[CONFIRMED if number in certain else NEEDS_REVIEW], tuple(sorted(found))) for number, found in grounds.items()}
