"""OSV 공지를 제품 버전의 판정으로 바꾼다. 통신과 저장소를 모른다."""
from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable, Iterator, Mapping, Sequence, Set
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
# 여러 취약점을 묶은 우분투 공지. 다른 릴리스에만 있던 취약점까지 적혀 있어, 취약점마다 낸 기록(UBUNTU-CVE)이 함께 걸려야 확정한다.
_BUNDLES = ("USN-",)
_MODULE_BUILD = ".module"  # nodejs-20.20.2-1.module_el8.10.0+4165+3f200bda
_STREAM = re.compile(r"(?:^| )([\w.+-]+:[\w.+-]+)(?= |$)")  # "Moderate: virt:rhel and virt-devel:rhel security update"
_DEFAULT = frozenset({""})  # 모듈이 아닌 기본 저장소의 스트림


@dataclass(frozen=True, slots=True)
class Advisory:
    """공지 하나에서 판정과 표시에 쓰는 것."""

    numbers: frozenset[str]  # 가리키는 취약점
    malicious: bool
    score: float | None
    severity: str | None
    streams: Sequence[str] = ()  # 공지에 적힌 rpm 모듈의 스트림(nodejs:20)
    fixed: Mapping[str, Sequence[str]] = field(default_factory=dict)  # 모듈의 공지가 고친 패키지와 버전들. 모듈의 공지가 아니면 비어 있다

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
    return {"streams": sorted(set(_STREAM.findall(clean_text(advisory.get("summary"), 4000)))), "fixed": fixed}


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
    others: tuple[str, ...] = ()           # 다른 스트림의 공지. 자기 스트림의 공지에 없는 취약점만 본다
    settled: frozenset[str] = frozenset()  # 자기 스트림에서 이미 고친 취약점


def assess(questions: Mapping[Product, Question], listed: Mapping[Query, tuple[str, ...]], issued: Mapping[Query, tuple[str, ...]],
           advisories: Mapping[str, Advisory]) -> Iterator[Assessment]:
    """같은 공지에 걸린 제품 버전을 한 묶음으로 만든다. listed 는 답을 받은 질의마다 걸린 공지의 번호이고, issued 는 모듈 제품의 모든 공지다.

    커널 하나에 공지가 1만 건 넘게 걸리고 바이너리 패키지 수십 개가 그 공지를 함께 쓴다. 답을 한 번만 저장하고 묶음을 하나씩 만들어,
    저장량과 메모리가 공지 수보다 빨리 늘지 않게 한다.
    """
    asking: dict[Question, list[Product]] = defaultdict(list)
    for product, asked in questions.items():
        asking[asked].append(product)
    groups: dict[tuple[_Evidence, str], list[Product]] = defaultdict(list)
    for asked, products in asking.items():
        found = {listed.get(query, ()) for query in asked.queries}
        hits = set().union(*found)
        if whole := {advisory_id for query in asked.queries for advisory_id in issued.get(everything(query), ())}:
            evidence = _by_stream(asked, hits, {advisory_id: advisories[advisory_id] for advisory_id in whole if advisory_id in advisories})
        else:
            answers = sorted(found) if asked.every else [tuple(sorted(hits))]
            evidence = _Evidence(tuple(dict.fromkeys([*answers, *(tuple(i for i in answer if not i.startswith(_BUNDLES)) for answer in answers)])))
        groups[evidence, IMPACTS[_otherwise(asked, listed, advisories)]] += products
    for (evidence, otherwise), products in groups.items():
        yield Assessment(products, _findings(evidence, advisories), otherwise)


def _by_stream(asked: Question, hits: Set[str], issued: Mapping[str, Advisory]) -> _Evidence:
    """rpm 모듈은 한 제품의 여러 스트림을 같은 이름으로 내고 공지도 스트림마다 따로 낸다. OSV 는 버전만 견주어 다른 스트림의 공지까지 건다.

    다른 스트림에서만 고친 취약점은 이 스트림에 해당하지 않는 것인지, 지원이 끝나 고치지 않은 것인지 공지만으로는 알 수 없다.
    """
    names, versions = {name for _, name, _ in asked.queries}, {version for *_, version in asked.queries}
    builds = {advisory_id: {version for name in names for version in advisory.fixed.get(name, ())} for advisory_id, advisory in issued.items()}
    streams = {advisory_id: _streams(issued[advisory_id], built) for advisory_id, built in builds.items()}
    fixing = {advisory_id for advisory_id, built in builds.items() if built & versions}  # 설치된 빌드를 고친 버전으로 적은 공지
    hits = hits & (issued.keys() - fixing)
    mine = _DEFAULT
    if any(_MODULE_BUILD in version for version in versions):
        mine = frozenset().union(*(streams[advisory_id] for advisory_id in fixing)) - _DEFAULT
        if not mine and len(known := {found - _DEFAULT for found in streams.values()} - {frozenset()}) == 1:
            mine = known.pop()
    own = {advisory_id for advisory_id, found in streams.items() if found & mine}
    waiting = hits & own
    # 같은 빌드를 여러 스트림이 함께 쓰면 어느 스트림인지 모른다. 그 스트림을 모두 다룬 공지만 확정한다.
    certain = {advisory_id for advisory_id in waiting if streams[advisory_id] >= mine}
    others = {advisory_id for advisory_id in hits - own if not mine or _numbered(issued[advisory_id].streams, builds[advisory_id])}
    settled = frozenset().union(*(issued[advisory_id].numbers for advisory_id in (own | fixing) - hits))
    return _Evidence((tuple(sorted(certain)), tuple(sorted(waiting))), tuple(sorted(others)), settled)


def _streams(advisory: Advisory, built: Set[str]) -> frozenset[str]:
    """공지가 한 패키지를 고친 스트림들. 모듈의 공지에 기본 저장소의 빌드가 섞이기도 하고, 스트림의 이름이 없기도 하다."""
    modular = {_MODULE_BUILD in version for version in built} or {False}
    return frozenset(advisory.streams if True in modular else ()) | (_DEFAULT if False in modular else frozenset())


def _numbered(streams: Sequence[str], built: Set[str]) -> bool:
    """스트림의 번호가 이 패키지의 버전인가. 번호가 없는 스트림(container-tools:rhel8)은 알 수 없어 그렇다고 본다.

    함께 빌드한 패키지(python27:2.7 의 python-attrs 17.4.0)는 모듈의 모든 공지에 실린다. 다른 스트림의 그런 공지는 이 패키지에 대해 알려 주는 것이 없다.
    """
    numbers = [stream.partition(":")[2] for stream in streams]
    return not numbers or any(not number[0].isdigit() or re.match(rf"(?:[0-9]+:)?{re.escape(number)}\b", version) for number in numbers for version in built)


def _otherwise(asked: Question, listed: Mapping[Query, tuple[str, ...]], advisories: Mapping[str, Advisory]) -> int:
    if not asked.queries or any(query not in listed for query in asked.queries):
        return NOT_ASSESSED
    if any(advisory_id not in advisories for query in asked.queries for advisory_id in listed[query]):
        return PENDING  # 걸린 공지를 받지 못해 어느 취약점인지 모른다
    return NO_MATCH if asked.complete else NOT_ASSESSED


def _findings(evidence: _Evidence, advisories: Mapping[str, Advisory]) -> dict[str, Finding]:
    answers = [_numbers(answer, advisories) for answer in evidence.answers]
    certain = set.intersection(*map(set, answers))
    others = {number: found for number, found in _numbers(evidence.others, advisories).items() if number not in evidence.settled}
    grounds: dict[str, set[str]] = defaultdict(set)
    for answer in answers:
        for number, found in answer.items():
            grounds[number] |= found
    return {number: Finding(IMPACTS[CONFIRMED if number in certain else NEEDS_REVIEW], tuple(sorted(found)))
            for number, found in (others | grounds).items()}


def _numbers(advisory_ids: Iterable[str], advisories: Mapping[str, Advisory]) -> dict[str, set[str]]:
    """공지들이 다룬 취약점 → 근거로 보일 공지. 모듈의 공지에는 스트림을 함께 적는다."""
    found: dict[str, set[str]] = defaultdict(set)
    for advisory_id in advisory_ids:
        if advisory := advisories.get(advisory_id):
            for number in advisory.numbers:
                found[number].add(f"{advisory_id} ({', '.join(advisory.streams)} 스트림)" if advisory.streams else advisory_id)
    return found
