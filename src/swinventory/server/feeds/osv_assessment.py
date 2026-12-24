"""OSV 공지를 제품 버전의 판정으로 바꾼다. 통신과 저장소를 모른다."""
from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable, Iterator, Mapping, Set
from dataclasses import dataclass, field
from typing import Any, NamedTuple

from swinventory.server.feeds.base import CVE_ID, clean_text, dicts
from swinventory.server.feeds.cvss import base_score, severity
from swinventory.server.feeds.osv_question import Query, Question, everything
from swinventory.server.impact import (CONFIRMED, IMPACTS, MAX_ID_LENGTH, NEEDS_REVIEW, NO_MATCH, NOT_ASSESSED, PENDING, VULNERABILITY_ID, Assessment,
                                       Finding, Product)

_PREFIXED_CVE = re.compile(rf"(?:[A-Z]+-)?({CVE_ID.pattern})")  # DEBIAN-CVE-…, UBUNTU-CVE-…
_MALICIOUS = "MAL-"
_WITHOUT_A_FLAW = ("ALBA-", "ALEA-", "RLBA-", "RLEA-")  # 버그 수정과 기능 추가 공지
_LABELS = {"MODERATE": "MEDIUM", "IMPORTANT": "HIGH", "NEGLIGIBLE": "LOW"}
_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
_RPM = ("AlmaLinux:", "Rocky Linux:")
_MODULE_BUILD = ".module"  # nodejs-20.20.2-1.module_el8.10.0+4165+3f200bda
_STREAM = re.compile(r"(?:^|: )([\w.+-]+:[\w.+-]+)(?= |$)")  # "Important: nodejs:20 security update"


@dataclass(frozen=True, slots=True)
class Advisory:
    """공지 하나에서 판정과 표시에 쓰는 것."""

    numbers: frozenset[str]  # 가리키는 취약점
    malicious: bool
    score: float | None
    severity: str | None
    stream: str | None = None  # rpm 모듈의 공지면 그 스트림(nodejs:20). 이름을 적지 않았으면 빈 문자열이고, 모듈의 공지가 아니면 None 이다
    fixed: Mapping[str, Iterable[str]] = field(default_factory=dict)  # 모듈의 공지가 고친 패키지와 버전들

    @classmethod
    def read(cls, row: Mapping[str, Any]) -> Advisory:
        score = max((found for item in row["severity"] if (found := base_score(item["score"])) is not None), default=None)
        label = (row["severity_label"] or next((item["score"] for item in row["severity"] if item["type"] == "Ubuntu"), "")).upper()
        label = _LABELS.get(label, label)
        return cls(vulnerability_ids(row), any(name.startswith(_MALICIOUS) for name in (row["id"], *row["aliases"])), score,
                   severity(score) if score is not None else label if label in _SEVERITIES else None, **row["module"])


def module_of(advisory: Mapping[str, Any]) -> dict[str, Any]:
    """rpm 모듈의 공지에서 스트림과 고친 버전. 모듈의 공지가 아니면 비어 있다."""
    fixed: dict[str, list[str]] = defaultdict(list)
    for item in dicts(advisory.get("affected")):
        name = clean_text(item["package"].get("name"), 512) if isinstance(item.get("package"), dict) else ""
        for event in (event for span in dicts(item.get("ranges")) for event in dicts(span.get("events"))):
            if version := clean_text(event.get("fixed"), 256):
                fixed[name].append(version.removeprefix("0:"))  # 에이전트는 0 인 epoch 을 적지 않는다
    if not any(_MODULE_BUILD in version for versions in fixed.values() for version in versions):
        return {}
    named = _STREAM.search(clean_text(advisory.get("summary"), 4000))
    return {"stream": named[1] if named else "", "fixed": fixed}


def from_modules(listed: Mapping[Query, Iterable[str]], modular: Set[str]) -> Iterator[Query]:
    """걸린 공지를 스트림으로 가려야 하는 질의. modular 는 모듈의 공지다."""
    return (query for query, found in listed.items()
            if found and query[0].startswith(_RPM) and (_MODULE_BUILD in query[2] or not modular.isdisjoint(found)))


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


class _Evidence(NamedTuple):
    """제품 버전 하나에 걸린 공지."""

    answers: tuple[tuple[str, ...], ...]   # 모든 답에 든 취약점은 확정하고, 일부에만 든 취약점은 사람이 확인해야 한다
    others: tuple[str, ...] = ()           # 다른 스트림의 공지
    settled: frozenset[str] = frozenset()  # 자기 스트림에서 이미 고친 취약점


def assess(questions: Mapping[Product, Question], listed: Mapping[Query, tuple[str, ...]], issued: Mapping[Query, tuple[str, ...]],
           advisories: Mapping[str, Advisory]) -> Iterator[Assessment]:
    """같은 공지에 걸린 제품 버전을 한 묶음으로 만든다. listed 는 답을 받은 질의마다 걸린 공지의 번호이고, issued 는 모듈 제품의 모든 공지다.

    커널 하나에 공지가 1만 건 넘게 걸리고 바이너리 패키지 수십 개가 그 공지를 함께 쓴다. 답을 한 번만 저장하고 묶음을 하나씩 만들어,
    저장량과 메모리가 공지 수보다 빨리 늘지 않게 한다.
    """
    groups: dict[tuple[_Evidence, str], list[Product]] = defaultdict(list)
    for product, asked in questions.items():
        found = {listed.get(query, ()) for query in asked.queries}
        hits = set().union(*found)
        if whole := {advisory_id for query in asked.queries for advisory_id in issued.get(everything(query), ())}:
            evidence = _by_stream(asked, hits, {advisory_id: advisories[advisory_id] for advisory_id in whole if advisory_id in advisories})
        else:
            evidence = _Evidence(tuple(sorted(found)) if asked.every else (tuple(sorted(hits)),))
        groups[evidence, IMPACTS[_otherwise(asked, listed, advisories)]].append(product)
    for (evidence, otherwise), products in groups.items():
        yield Assessment(products, _findings(evidence, advisories), otherwise)


def _by_stream(asked: Question, hits: Set[str], issued: Mapping[str, Advisory]) -> _Evidence:
    """rpm 모듈은 한 제품의 여러 스트림을 같은 이름으로 내고 공지도 스트림마다 따로 낸다. OSV 는 버전만 견주어 다른 스트림의 공지까지 건다.

    다른 스트림에서만 고친 취약점은 이 스트림에 해당하지 않는 것인지, 지원이 끝나 고치지 않은 것인지 공지만으로는 알 수 없다.
    """
    installed = {(name, version) for _, name, version in asked.queries}
    fixing = {advisory_id for advisory_id, advisory in issued.items() if any(version in advisory.fixed.get(name, ()) for name, version in installed)}
    if any(_MODULE_BUILD in version for _, version in installed):
        named = {advisory.stream for advisory in issued.values()} - {None, ""}
        streams = {issued[advisory_id].stream for advisory_id in fixing} & named or (named if len(named) == 1 else set())
    else:
        streams = {None}
    own = {advisory_id for advisory_id, advisory in issued.items() if advisory.stream in streams}
    waiting = tuple(sorted((hits & own) - fixing))
    settled = frozenset().union(*(issued[advisory_id].numbers for advisory_id in own.difference(waiting)))
    # 같은 빌드를 여러 스트림이 함께 쓰면 어느 스트림인지 알 수 없어, 걸려도 확정하지 않는다.
    return _Evidence((waiting,) if len(streams) == 1 else ((), waiting), tuple(sorted(hits - own)), settled)


def _otherwise(asked: Question, listed: Mapping[Query, tuple[str, ...]], advisories: Mapping[str, Advisory]) -> int:
    if not asked.queries or any(query not in listed for query in asked.queries):
        return NOT_ASSESSED
    if any(advisory_id not in advisories for query in asked.queries for advisory_id in listed[query]):
        return PENDING  # 걸린 공지를 받지 못해 어느 취약점인지 모른다
    return NO_MATCH if asked.complete else NOT_ASSESSED


def _findings(evidence: _Evidence, advisories: Mapping[str, Advisory]) -> dict[str, Finding]:
    grounds: dict[str, set[str]] = defaultdict(set)
    affected = []
    for answer in evidence.answers:
        numbers = set()
        for advisory_id in answer:
            if advisory := advisories.get(advisory_id):
                numbers |= advisory.numbers
                for number in advisory.numbers:
                    grounds[number].add(advisory_id)
        affected.append(numbers)
    certain = set.intersection(*affected)
    elsewhere: dict[str, set[str]] = defaultdict(set)
    for advisory_id in evidence.others:
        if advisory := advisories.get(advisory_id):
            place = f"{advisory_id} ({advisory.stream or '스트림 미상'})" if advisory.stream is not None else advisory_id
            for number in advisory.numbers - evidence.settled - grounds.keys():
                elsewhere[number].add(place)
    return {number: Finding(IMPACTS[CONFIRMED if number in certain else NEEDS_REVIEW], tuple(sorted(found)))
            for number, found in (*grounds.items(), *elsewhere.items())}
