"""설치된 제품이 취약점에 걸렸는지 계산한다. 목록·개요·상세·승인·서버 화면이 모두 여기서 판정을 얻는다.

설치는 수백만 행이어도 서로 다른 제품 버전은 수만 개다. SQL 은 그 목록과 피드의 답을 읽는 데 쓰고 규칙은 파이썬에서 적용한다. 커널처럼 한 제품에
취약점이 1만 건 걸리기도 해서, 전체를 볼 때는 취약점을 하나씩 펼치지 않고 답(finding_set) 단위로 다룬다.
"""
from __future__ import annotations

import json
from collections import Counter, defaultdict
from collections.abc import Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from functools import cache, cached_property, reduce
from operator import or_
from typing import Any, NamedTuple, get_args

from sqlalchemy import (ColumnElement, Connection, FromClause, Integer, Row, Select, String, Subquery, and_, case, cast, func, literal, select, true,
                        union)

from swinventory.common.kernel import kernel_release
from swinventory.common.versioning import version_key
from swinventory.server.impact import (ANY_WINDOWS, CONFIRMED, DISTRIBUTION_SOURCES, IMPACTS, NEEDS_REVIEW, NO_MATCH, NOT_AFFECTED, NOT_ASSESSED, OS_SOURCES, PENDING, PROGRAM_SOURCE,
                                       WINDOWS_SOURCE, WITHOUT_FINDING, Unassessed, ecosystem, origin)
from swinventory.server.repo import schema as S
from swinventory.server.repo.sql_query import one_of, table_of

_LOOKUP, _FINDING = S.vulnerability_lookups, S.vulnerability_findings
_PERSON, _DECIDED = S.vulnerability_product_matches, S.vulnerability_match_versions  # 사람의 판정과 그 판정이 정한 버전
_RANKS = {status: rank for rank, status in enumerate(IMPACTS)}
_JUDGED = {"affected_confirmed": CONFIRMED, "needs_review": NEEDS_REVIEW, "not_affected": NOT_AFFECTED}
_SHOWN_CVES = 100
_WHY = (None, *get_args(Unassessed))

type _Name = tuple[str, str]                    # (source, name)
type _Product = tuple[str, str, str]            # (source, name, arch)
# (source, name, arch, version, 생태계, origin). 지원하지 않는 배포판이면 생태계가 빈 문자열이고, 지운 제품의 원본은 알 수 없어 origin 이 None 이다
type _Variant = tuple[str, str, str, str, str, str | None]

_BUILT = ("source", "name", "arch", "version", "source_name", "source_version")
_KEY = (*_BUILT, "os_name", "os_version", "os_build")


def _installations() -> tuple[Subquery, Subquery]:
    """현재 설치. 패키지와, 제품 하나로 다루는 Windows 자체다."""
    p, h, k = S.installed_packages, S.hosts, S.host_kernel_state
    server = h.c.host_id, h.c.hostname, h.c.last_snapshot_at, h.c.os_name, h.c.os_version
    # 어느 Windows 인지에 따라 답이 다른 것은 Windows 의 프로그램뿐이다. 나머지의 빌드를 읽으면 같은 제품이 커널 버전마다 나뉜다.
    build = case((p.c.source == PROGRAM_SOURCE, func.coalesce(k.c.running, "")), else_="").label("os_build")
    packages = (select(*server, p.c.source, p.c.name, p.c.arch, p.c.version, p.c.source_name, p.c.source_version, build)
                .select_from(p.join(h, h.c.host_id == p.c.host_id).outerjoin(k, and_(k.c.host_id == p.c.host_id, p.c.source == PROGRAM_SOURCE))))
    empty = (literal("").label(name) for name in ("source_name", "source_version", "os_build"))
    windows = (select(*server, literal(WINDOWS_SOURCE).label("source"), h.c.os_name.label("name"), literal("").label("arch"), k.c.running.label("version"), *empty)
               .join_from(h, k, k.c.host_id == h.c.host_id).where(func.lower(h.c.os_family) == "windows", h.c.os_name != "", k.c.running != ""))
    return packages.subquery("packages"), windows.subquery("windows")


_PACKAGES, _WINDOWS = _installations()


@dataclass(frozen=True)
class Scope:
    """살펴볼 설치의 범위. None 은 거르지 않는다는 뜻이다(arch 는 빈 문자열도 값이다)."""

    host_id: str | None = None
    source: str | None = None
    name: str | None = None
    arch: str | None = None
    version: str | None = None
    visible: frozenset[str] | None = None  # 볼 수 있는 서버

    def matches(self, installed: FromClause) -> list[ColumnElement[bool]]:
        return [self.shows(installed.c.host_id), *(installed.c[column] == value for column in ("host_id", "source", "name", "arch", "version")
                                                   if (value := getattr(self, column)) is not None)]

    def shows(self, host_id: ColumnElement[str]) -> ColumnElement[bool]:
        return true() if self.visible is None else one_of(host_id, self.visible)


class _Answer(NamedTuple):
    """제품 버전 하나에 대한 피드의 답."""

    finding_set: int | None  # 걸린 취약점의 묶음
    otherwise: int           # 묶음에 없는 취약점의 판정
    checked_at: str | None   # 아직 묻지 않았으면 None


_WAITING, _UNASSESSED = _Answer(None, PENDING, None), _Answer(None, NOT_ASSESSED, None)


class _Answers:
    """제품 이름마다 물어본 모든 버전의 답."""

    def __init__(self, rows: Iterable[tuple[Any, ...]]):
        self._answers: dict[_Name, dict[tuple[str, str], dict[str, _Answer]]] = defaultdict(lambda: defaultdict(dict))
        self._answered: set[_Name] = set()
        self.names: dict[int, set[_Name]] = defaultdict(set)  # finding_set 마다 그 취약점들에 연결된 제품
        for source, name, version, place, built, finding_set, otherwise, checked_at in rows:
            self._answers[source, name][version, place][built] = _Answer(finding_set, _RANKS[otherwise], checked_at)
            if finding_set is not None:
                self.names[finding_set].add((source, name))
            if finding_set is not None or _RANKS[otherwise] != NOT_ASSESSED:
                self._answered.add((source, name))

    def of(self, variant: _Variant) -> _Answer:
        """묻지 않은 버전은, 피드가 답한 적이 있는 제품이면 다음 조회를 기다린다. 조회를 끄거나 제외한 제품은 기다려도 답이 오지 않는다."""
        source, name, _, version, place, built = variant
        known = self._answers.get((source, name), {})
        if source == PROGRAM_SOURCE:
            # 이 Windows 의 자리에는 어느 Windows 에서나 같은 답과 다른 구조만 있다. 없는 구조에 다른 구조의 답을 쓰지 않는다.
            if answer := known.get((version, place), {}).get(built) or known.get((version, ANY_WINDOWS), {}).get(built):
                return answer
        elif answers := known.get((version, place)):
            # 원본을 모르는 채로 물은 답은 그 버전의 어느 빌드에나 쓴다. 거꾸로 원본을 보내지 않은 설치에 다른 빌드의 답을 쓰지는 않는다(installed_products 와 같다).
            if answer := answers.get(built) or answers.get(""):
                return answer
            if built is None and len(set(answers.values())) == 1:
                return next(iter(answers.values()))
        return _WAITING if place and (source, name) in self._answered else _UNASSESSED

    def sets(self, name: _Name) -> set[int]:
        return {answer.finding_set for answers in self._answers.get(name, {}).values() for answer in answers.values() if answer.finding_set is not None}


@dataclass
class _Person:
    """제품 하나에 대한 사람의 판정. versions 는 정해 둔 버전과 그 판정이다. 그 뒤에 설치된 버전은 이전 판정을 물려받지 않는다."""

    status: str | None  # 문구만 고치고 판정은 피드에 맡겼으면 None 이다
    versions: dict[str, str]

    def judge(self, version: str | None, feed: int) -> int:
        """사람이 정하지 않은 버전은 피드를 따른다."""
        if self.status is None:
            return feed
        if version in self.versions:
            return _JUDGED[self.versions[version]]
        return PENDING if feed == NOT_ASSESSED else feed  # 피드가 답할 수 없는 새 버전은 사람이 다시 보아야 한다


class _Alike(NamedTuple):
    """어느 취약점에서나 판정이 같은 제품 버전들."""

    finding_set: int | None  # 피드의 답
    otherwise: int           # 그 답에 없는 취약점의 판정
    version: str | None      # 사람이 판정한 제품이면 그 버전
    variants: list[_Variant]
    hosts: int               # 설치된 서버의 집합
    installs: int            # 설치의 수


type _Judged = tuple[_Alike, int, int]  # (제품 버전들, 판정, 피드만 본 판정)


class _Verdicts:
    """설치된 제품 버전(servers)이 취약점마다 받는 판정.

    이름에 연결된 답과 버전마다의 답이 모두 같은 제품은 어느 취약점에서나 판정이 같아 하나로 합친다. 소스 하나의 하위 패키지가 그렇다. 합치지 않으면
    서버 한 대가 하위 패키지를 10만 개 지어내 보냈을 때 취약점마다 10만 개를 다시 훑는다. 사람이 판정한 제품(judged)은 따로 둔다."""

    def __init__(self, servers: Mapping[_Variant, int], answers: _Answers, judged: Collection[_Product], shows_all: bool):
        self._shows_all = shows_all
        self._by_answer: dict[int, list[tuple[_Product | None, list[_Alike]]]] = defaultdict(list)  # 걸린 답(finding_set)마다 거기 연결된 제품들
        self._by_person: dict[_Product, tuple[_Product | None, list[_Alike]]] = {}
        products: dict[_Product, dict[tuple[int | None, int, str | None], list[_Variant]]] = defaultdict(lambda: defaultdict(list))
        for variant in servers:
            answer, product = answers.of(variant), variant[:3]
            products[product][answer.finding_set, answer.otherwise, variant[3] if product in judged else None].append(variant)
        merged: dict[tuple[_Product | None, frozenset[int], frozenset[Any]], dict[Any, list[_Variant]]] = defaultdict(lambda: defaultdict(list))
        for product, versions in products.items():
            same = merged[product if product in judged else None, frozenset(answers.sets(product[:2])), frozenset(versions)]
            for key, variants in versions.items():
                same[key] += variants
        for (product, linked, _), versions in merged.items():
            group = product, [_Alike(*key, variants, reduce(or_, (servers[variant] for variant in variants)), sum(servers[variant].bit_count() for variant in variants))
                              for key, variants in versions.items()]
            for finding_set in linked:
                self._by_answer[finding_set].append(group)
            if product:
                self._by_person[product] = group

    def of(self, ranks: Mapping[int, int], people: Mapping[_Product, _Person]) -> Iterator[_Judged]:
        """취약점 하나에 연결된 제품 버전들의 판정. ranks 는 그 취약점이 든 답(finding_set)마다의 판정, people 은 사람의 판정이다."""
        linked = [*(group for finding_set in ranks for group in self._by_answer.get(finding_set, ())), *(self._by_person[product] for product in people if product in self._by_person)]
        for product, versions in {id(group): group for group in linked}.values():
            person, judged = people.get(product), []
            for alike in versions:
                feed = ranks.get(alike.finding_set, alike.otherwise)
                judged.append((alike, person.judge(alike.version, feed) if person else feed, feed))
            # 담당자에게는 맡은 서버에서 걸렸거나 사람이 판정한 제품만 보인다. 나머지는 다른 서버에 있는 버전 때문에 연결된 것이다.
            if self._shows_all or any(rank not in WITHOUT_FINDING for _, rank, _ in judged):
                yield from judged


class _Basis(NamedTuple):
    """제품 버전의 판정을 정하는 것. 커널 하나에 취약점이 1만 건 넘게 걸리고 하위 패키지 수십 개가 그 답을 함께 써서, 이것이 같으면 판정도 하나를 함께 쓴다."""

    answer: _Answer            # 피드의 답
    linked: frozenset[int]     # 어느 버전에서든 이 제품에 걸린 답(finding_set)
    product: _Product | None   # 사람이 판정한 제품
    version: str | None        # 사람이 판정을 정한 버전


@dataclass(frozen=True)
class ProductImpact:
    """제품 버전 하나의 판정과, 연결된 취약점마다의 판정(ranks). 판정이 같은 여러 제품 버전이 하나를 함께 쓴다."""

    rank: int
    ranks: Mapping[str, int]
    unassessed: Unassessed | None  # 평가하지 못한 까닭

    @property
    def status(self) -> str:
        return IMPACTS[self.rank]

    @cached_property
    def cve_count(self) -> int:
        """이 판정을 받은 취약점 수."""
        return len(self.cves(self.rank))

    def cves(self, *wanted: int) -> list[str]:
        """판정이 wanted 인 취약점. 일치가 없거나 평가하지 못한 것은 걸린 것이 아니라 넣지 않는다."""
        return [cve_id for cve_id, rank in self.ranks.items() if rank in wanted and rank not in WITHOUT_FINDING]


class Impacts:
    """연결 하나와 설치 범위 하나에서 쓰는 판정.

    피드는 어느 배포판, 어느 버전에서 걸렸든 이름이 같은 제품을 그 취약점에 연결하고, 사람은 arch 까지 같은 제품을 연결한다(문구만 고쳐도 그렇다).
    연결된 제품 버전마다 판정이 하나씩 정해지고(_Verdicts), 나머지는 그것을 취약점·제품·서버 단위로 모은다.
    """

    def __init__(self, conn: Connection, scope: Scope = Scope()):
        self._conn, self._scope = conn, scope

    # ---- 읽기

    def _installed(self, *columns: str, names: Iterable[_Name] | None = None) -> Iterator[Select]:
        """범위 안의 설치를 읽는 쿼리들. names 를 주면 그 제품만 본다."""
        for table in (_PACKAGES, _WINDOWS):
            if self._scope.source is not None and (self._scope.source == WINDOWS_SOURCE) != (table is _WINDOWS):
                continue
            stmt = select(*(table.c[column] for column in columns)).where(*self._scope.matches(table))
            if names is not None:
                wanted = table_of(self._conn, "names", {"source": String, "name": String}, names)
                stmt = stmt.join(wanted, and_(wanted.c.source == table.c.source, wanted.c.name == table.c.name))
            yield stmt

    @cached_property
    def _hosts(self) -> list[Row]:
        """이름 순서의 서버. 여기서의 자리가 서버 집합의 비트 번호다."""
        h, k = S.hosts, S.host_kernel_state
        rows = self._conn.execute(select(h.c.host_id, h.c.hostname, h.c.os_name, h.c.os_version, func.coalesce(k.c.running, "").label("os_build"))
                                  .join_from(h, k, k.c.host_id == h.c.host_id, isouter=True).where(self._scope.shows(h.c.host_id)))
        return sorted(rows, key=lambda row: (row.hostname, row.host_id))

    def names(self) -> set[_Name]:
        """범위 안에 설치된 제품의 이름."""
        return {variant[:2] for variant in self._placements}

    def mentioning(self, words: str) -> set[str]:
        """이름에 words 가 든 제품이 범위 안에서 걸렸거나, 사람이 그 제품에 판정한 취약점."""
        impacts = self._product_impacts([variant for variant in self._placements if words.lower() in variant[1].lower()])
        shared = {id(impact): impact for impact in impacts.values()}  # 여럿이 함께 쓰는 판정은 한 번만 본다
        return {cve_id for impact in shared.values() for cve_id in impact.cves(*range(len(IMPACTS)))}

    def versions(self, products: Collection[_Product]) -> dict[_Product, list[dict[str, Any]]]:
        """제품마다 설치된 버전과 그 서버 수. 새 버전부터다."""
        found: dict[_Product, list[dict[str, Any]]] = {product: [] for product in products}
        for stmt in self._installed("source", "name", "arch", "version", names={product[:2] for product in products}):
            installed = stmt.subquery().c
            for *product, version, hosts in self._conn.execute(select(*installed, func.count()).group_by(*installed)):
                if tuple(product) in found:
                    found[tuple(product)].append({"version": version, "host_count": hosts})
        return {product: sorted(rows, key=lambda row: (version_key(row["version"]), row["version"]), reverse=True) for product, rows in found.items()}

    def _servers(self, names: Iterable[_Name] | None = None) -> dict[_Variant, int]:
        """제품 버전마다 설치된 서버의 집합. 집합을 정수의 비트로 나타내 서버 수천 대의 합집합을 취약점 수만 건마다 구해도 빠르다."""
        hosts = self._hosts
        bits = {str(bit): 1 << bit for bit in range(len(hosts))}
        number = table_of(self._conn, "numbers", {"host_id": String, "number": String}, ((row.host_id, bit) for row, bit in zip(hosts, bits)))

        @cache
        def places(source: str) -> Mapping[str, int]:
            """생태계마다 거기 속한 서버."""
            members: dict[str, int] = defaultdict(int)
            for bit, row in enumerate(hosts):
                members[ecosystem(source, row.os_name, row.os_version, row.os_build) or ""] |= 1 << bit
            return members

        servers: dict[_Variant, int] = defaultdict(int)
        for stmt in self._installed("host_id", *_BUILT, names=names):
            found = stmt.subquery("found")
            key = [found.c[column] for column in _BUILT]
            grouped = select(*key, func.aggregate_strings(number.c.number, ",")).join_from(found, number, number.c.host_id == found.c.host_id).group_by(*key)
            for source, name, arch, version, source_name, source_version, numbers in self._conn.execute(grouped):
                installed = reduce(or_, map(bits.__getitem__, numbers.split(",")))
                for place, members in places(source).items():
                    if here := installed & members:
                        servers[source, name, arch, version, place, origin(source, arch, source_name, source_version)] |= here
        return dict(servers)

    def _answers(self, names: Iterable[_Name] | None = None) -> _Answers:
        l = _LOOKUP
        stmt = select(l.c.source, l.c.name, l.c.version, l.c.ecosystem, l.c.origin, l.c.finding_set, l.c.otherwise, l.c.checked_at)
        if names is not None:
            wanted = table_of(self._conn, "names", {"source": String, "name": String}, names)
            stmt = stmt.join(wanted, and_(wanted.c.source == l.c.source, wanted.c.name == l.c.name))
        return _Answers(self._conn.execute(stmt))

    @cached_property
    def _known(self) -> _Answers:
        """범위 안에 설치된 제품의 답."""
        return self._answers() if self._scope == Scope() else self._answers(self.names())

    def _people(self, cve_ids: Collection[str] | None = None) -> dict[str, dict[_Product, _Person]]:
        """취약점마다 사람이 판정하거나 문구를 고친 제품. None 이면 모든 취약점이다."""
        people: dict[str, dict[_Product, _Person]] = defaultdict(dict)
        judged = select(_PERSON.c.cve_id, _PERSON.c.source, _PERSON.c.name, _PERSON.c.arch,
                        case((_PERSON.c.match_source == "manual", _PERSON.c.status), else_=None).label("status"))
        decided = select(_DECIDED.c.cve_id, _DECIDED.c.source, _DECIDED.c.name, _DECIDED.c.arch, _DECIDED.c.version, _DECIDED.c.status)
        if cve_ids is not None:
            judged, decided = judged.where(_PERSON.c.cve_id.in_(cve_ids)), decided.where(_DECIDED.c.cve_id.in_(cve_ids))
        for cve_id, *product, status in self._conn.execute(judged):
            people[cve_id][tuple(product)] = _Person(status, {})
        for cve_id, *product, version, status in self._conn.execute(decided):
            if person := people.get(cve_id, {}).get(tuple(product)):
                person.versions[version] = status
        return people

    def _linked_names(self, cve_ids: Collection[str]) -> set[_Name]:
        """피드나 사람이 이 취약점들에 연결한 제품 이름."""
        by_feed = select(_LOOKUP.c.source, _LOOKUP.c.name).where(_LOOKUP.c.finding_set.in_(select(_FINDING.c.finding_set).where(_FINDING.c.cve_id.in_(cve_ids))))
        by_person = select(_PERSON.c.source, _PERSON.c.name).where(_PERSON.c.cve_id.in_(cve_ids))
        return {tuple(row) for row in self._conn.execute(union(by_feed, by_person))}

    # ---- 판정

    @cached_property
    def _feeds(self) -> dict[str, tuple[str, str | None]]:
        """피드마다 마지막 상태와 마지막으로 성공한 시각."""
        t = S.vulnerability_feed_status
        return {source: (state, succeeded) for source, state, succeeded in self._conn.execute(select(t.c.source, t.c.state, t.c.last_success_at))}

    def _unassessed(self, rank: int, variant: _Variant, answer: _Answer) -> Unassessed | None:
        """평가하지 못한 까닭."""
        if rank != NOT_ASSESSED:
            return None
        if not variant[4]:
            return "unsupported"
        if answer.checked_at:
            return "no_answer" if variant[0] != PROGRAM_SOURCE else "unmatched" if variant[3] else "no_version"
        state, succeeded = self._feeds.get("nvd_cpe" if variant[0] in (WINDOWS_SOURCE, PROGRAM_SOURCE) else "osv", ("", None))
        if state == "disabled":
            return "feed_off"
        return "not_asked" if succeeded or state == "partial" else "not_synced"

    def _grouped(self, servers: Mapping[_Variant, int], answers: _Answers) -> _Verdicts:
        return _Verdicts(servers, answers, self._by_person.keys(), self._scope.visible is None)

    @cached_property
    def _verdicts(self) -> _Verdicts:
        """범위 안의 설치 전부의 판정."""
        return self._grouped(self._placements, self._known)

    def _judged(self, cve_ids: Collection[str] | None, verdicts: _Verdicts, wanted: Collection[int]) -> Iterator[tuple[str, list[_Judged]]]:
        """취약점마다 판정이 wanted 인 제품 버전들. cve_ids 가 None 이면 사람이 판정한 취약점 전부다."""
        people = self._people(cve_ids)
        chosen = select(_PERSON.c.cve_id) if cve_ids is None else cve_ids
        found: dict[str, dict[int, int]] = defaultdict(dict)
        for cve_id, finding_set, status in self._conn.execute(
                select(_FINDING.c.cve_id, _FINDING.c.finding_set, _FINDING.c.status).where(_FINDING.c.cve_id.in_(chosen))):
            found[cve_id][finding_set] = _RANKS[status]

        for cve_id in found.keys() | people.keys():
            yield cve_id, [judged for judged in verdicts.of(found.get(cve_id, {}), people.get(cve_id, {})) if judged[1] in wanted]

    # ---- 취약점 단위

    @cached_property
    def _counts(self) -> dict[str, tuple[tuple[int, ...], tuple[int, ...]]]:
        """범위 안의 설치에 연결된 취약점마다 판정별(IMPACTS 순서) 서버 수와 설치 수."""
        def counted(ranks: Mapping[int, int], people: Mapping[_Product, _Person]) -> tuple[tuple[int, ...], tuple[int, ...]]:
            hosts, installs = [0] * len(IMPACTS), [0] * len(IMPACTS)
            for alike, rank, _ in self._verdicts.of(ranks, people):
                hosts[rank] |= alike.hosts
                installs[rank] += alike.installs
            return tuple(found.bit_count() for found in hosts), tuple(installs)

        def read(listed: str) -> dict[int, int]:
            return {int(finding_set): _RANKS[status] for finding_set, _, status in (item.partition(":") for item in listed.split(","))}

        by_feed = cache(lambda listed: counted(read(listed), {}))  # 걸린 답의 목록이 같은 취약점은 서버도 같다. 커널에는 그런 취약점이 수천 건이다
        people = self._people()
        answers = select(_FINDING.c.cve_id, func.aggregate_strings(cast(_FINDING.c.finding_set, String) + ":" + _FINDING.c.status, ",")).group_by(_FINDING.c.cve_id)
        counts = {cve_id: counted(read(listed), people.pop(cve_id)) if cve_id in people else by_feed(listed) for cve_id, listed in self._conn.execute(answers)}
        counts |= {cve_id: counted({}, judged) for cve_id, judged in people.items()}
        return {cve_id: found for cve_id, found in counts.items() if any(found[0])}

    def host_counts(self) -> dict[str, tuple[int, ...]]:
        """범위 안의 설치에 연결된 취약점마다 판정별 서버 수(IMPACTS 순서). 한 서버는 한 판정에 한 번만 세고, 판정이 다른 설치가 함께 있으면 그 판정마다 센다."""
        return {cve_id: hosts for cve_id, (hosts, _) in self._counts.items()}

    @cached_property
    def _placements(self) -> dict[_Variant, int]:
        """범위 안에 설치된 제품 버전마다 그 서버의 집합. 설치를 모두 훑는 일이라 한 번만 하고 함께 쓴다."""
        return self._servers()

    def installation_count(self, cve_ids: Iterable[str], ranks: Collection[int]) -> int:
        """installations 가 낼 행의 수."""
        return sum(self._counts[cve_id][1][rank] for cve_id in cve_ids for rank in ranks)

    def installations(self, cve_ids: Sequence[str], ranks: Collection[int]) -> Iterator[dict[str, Any]]:
        """취약점마다(cve_ids 의 순서) 판정이 ranks 인 설치와 그 근거. 서버 이름과 번호, 제품, 버전 순서다."""
        found = dict(self._judged(cve_ids, self._verdicts, ranks))
        people = self._person_times(cve_ids)
        grounds = {(cve_id, finding_set): listed for cve_id, finding_set, listed in self._conn.execute(
            select(_FINDING.c.cve_id, _FINDING.c.finding_set, _FINDING.c.grounds).where(_FINDING.c.cve_id.in_(cve_ids)))}
        for cve_id in cve_ids:
            rows = sorted((bit, variant[1], variant[0], variant[2], variant[3], variant, rank)
                          for alike, rank, _ in found.get(cve_id, ()) for variant in alike.variants for bit in _bits(self._placements[variant]))
            for bit, name, source, arch, version, variant, rank in rows:
                answer = self._known.of(variant)
                yield {"cve_id": cve_id, "host_id": self._hosts[bit].host_id, "hostname": self._hosts[bit].hostname, "source": source, "name": name, "arch": arch,
                       "version": version, "impact_status": IMPACTS[rank],
                       **_ground(variant, answer, grounds.get((cve_id, answer.finding_set)), people.get((cve_id, *variant[:4])))}

    def _person_times(self, cve_ids: Collection[str]) -> dict[tuple[str, ...], str]:
        """사람이 정한 (취약점, 제품, 버전)마다 그 시각."""
        same = and_(*(_DECIDED.c[name] == _PERSON.c[name] for name in ("cve_id", "source", "name", "arch")))
        rows = self._conn.execute(select(_DECIDED.c.cve_id, _DECIDED.c.source, _DECIDED.c.name, _DECIDED.c.arch, _DECIDED.c.version, _PERSON.c.updated_at)
                                  .join_from(_DECIDED, _PERSON, same).where(_PERSON.c.match_source == "manual", _DECIDED.c.cve_id.in_(cve_ids)))
        return {tuple(key): at for *key, at in rows}

    def places(self, cve_ids: Collection[str], wanted: int, limit: int) -> dict[str, dict[str, Any]]:
        """취약점마다 판정이 wanted 인 서버와 제품 버전의 수와 앞의 limit 개. 아키텍처나 배포판만 다른 설치는 한 제품으로 묶는다."""
        names = self._linked_names(cve_ids)
        servers, places = self._servers(names), {}
        for cve_id, judged in self._judged(cve_ids, self._grouped(servers, self._answers(names)), (wanted,)):
            if not judged:
                continue
            products: dict[tuple[str, str, str], int] = defaultdict(int)
            for alike, *_ in judged:
                for variant in alike.variants:
                    products[variant[0], variant[1], variant[3]] |= servers[variant]
            hosts = reduce(or_, products.values())
            widest = sorted(products.items(), key=lambda item: (-item[1].bit_count(), item[0]))[:limit]
            places[cve_id] = {"host_count": hosts.bit_count(), "hosts": self._names(hosts, limit), "product_count": len(products),
                              "products": [{"source": source, "name": name, "version": version, "host_count": installed.bit_count()}
                                           for (source, name, version), installed in widest]}
        return places

    def _names(self, hosts: int, limit: int) -> list[str]:
        """집합에 든 서버의 이름을 앞에서부터 limit 개."""
        names = []
        while hosts and len(names) < limit:
            first = hosts & -hosts
            names.append(self._hosts[first.bit_length() - 1].hostname)
            hosts ^= first
        return names

    def judgements(self, cve_id: str) -> list[dict[str, Any]]:
        """취약점 하나에 연결된 현재 설치와 그 판정. 서버 이름, 버전 순서다."""
        names = self._linked_names([cve_id])
        answers, installed = self._answers(names), []
        for stmt in self._installed("host_id", "hostname", "last_snapshot_at", *_KEY, names=names):
            for host_id, hostname, last_snapshot_at, *key in self._conn.execute(stmt):
                installed.append((hostname, host_id, key[3], last_snapshot_at, tuple(key[4:]), _variant(*key)))
        verdicts = self._grouped(dict.fromkeys((row[-1] for row in installed), 0), answers)
        judged = {variant: ranks for _, found in self._judged([cve_id], verdicts, range(len(IMPACTS))) for alike, *ranks in found for variant in alike.variants}
        grounds = dict(self._conn.execute(select(_FINDING.c.finding_set, _FINDING.c.grounds).where(_FINDING.c.cve_id == cve_id)).all())
        people, running = self._person_times([cve_id]), self._running_kernels() if any(name[0] in DISTRIBUTION_SOURCES for name in names) else {}
        rows = []
        for hostname, host_id, version, last_snapshot_at, built, variant in sorted(installed):
            if variant in judged:
                (rank, feed_rank), answer, (source, name, arch, _, place, _) = judged[variant], answers.of(variant), variant
                rows.append({"host_id": host_id, "hostname": hostname, "last_snapshot_at": last_snapshot_at, "source": source, "name": name, "arch": arch, "version": version,
                             "ecosystem": place, "rank": rank, "feed_rank": feed_rank, "grounds": grounds.get(answer.finding_set), "checked_at": answer.checked_at,
                             "unassessed_reason": self._unassessed(rank, variant, answer),
                             **dict(zip(("source_name", "source_version", "os_name", "os_version", "os_build"), built)),
                             **_ground(variant, answer, grounds.get(answer.finding_set), people.get((cve_id, *variant[:4])))})
                if release := kernel_release(source, name, version, arch):
                    now = running.get((host_id, source))
                    rows[-1].update(kernel_release=release, is_running_kernel=release == now if now else None)
        return rows

    def _running_kernels(self) -> dict[tuple[str, str], str]:
        """(서버, 패키지 출처)마다 실행 중인 커널. 커널과 패키지를 마지막 스냅샷에서 함께 받은 서버만 있다. 받은 때가 다르면 견줄 수 없다."""
        h, k, kernel = S.hosts, S.host_kernel_state, S.host_source_freshness.alias("kernel")
        packages = S.host_source_freshness.alias("packages")
        stmt = (select(h.c.host_id, packages.c.source, k.c.running)
                .select_from(h.join(k, k.c.host_id == h.c.host_id).join(kernel, and_(kernel.c.host_id == h.c.host_id, kernel.c.source == "kernel"))
                             .join(packages, and_(packages.c.host_id == h.c.host_id, packages.c.source.in_([f"software.{name}" for name in DISTRIBUTION_SOURCES]))))
                .where(kernel.c.last_success_at == h.c.last_snapshot_at, packages.c.last_success_at == h.c.last_snapshot_at, k.c.running != ""))
        return {(host_id, source.removeprefix("software.")): running for host_id, source, running in self._conn.execute(stmt)}

    # ---- 서버 단위

    @cached_property
    def _by_person(self) -> dict[_Product, set[str | None]]:
        """사람이 취약점에 연결한 제품과 거기 내린 판정들. 문구만 고친 것은 None 이다."""
        found: dict[_Product, set[str | None]] = defaultdict(set)
        for products in self._people().values():
            for product, person in products.items():
                found[product].add(person.status)
        return found

    def _waits(self, variant: _Variant) -> bool:
        """피드의 답을 기다리는 제품 버전인가. 취약점에 연결된 적이 없는 제품의 새 버전은 기다리는 것이 아니라 평가하지 않은 것으로 본다."""
        answer = self._known.of(variant)
        return answer.otherwise == PENDING and bool(answer.checked_at or variant[:3] in self._by_person or self._known.sets(variant[:2]))

    def waiting_host_count(self) -> int:
        """재판정을 기다리는 제품 버전이 하나라도 설치된 서버 수."""
        judged = (alike.hosts for _, found in self._judged(None, self._verdicts, (PENDING,)) for alike, *_ in found)
        return reduce(or_, (*judged, *(hosts for variant, hosts in self._placements.items() if self._waits(variant))), 0).bit_count()

    def unassessed_systems(self) -> list[dict[str, Any]]:
        """OS 패키지를 판정하지 못하는 서버를 OS 별로 센다. 우리가 지원하지 않거나 제조사의 지원이 끝난 배포판과, 조회를 끄거나 거절당했거나 아직 조회하지
        않은 배포판이다. 걸린 것이 몇 개 있어도 걸리지 않은 것을 믿을 수 없으면 판정한 것이 아니다."""
        h, l = S.hosts, _LOOKUP
        # Debian 백포트(~bpo)는 다음 릴리스의 공지로 판정한다. 그 답은 설치한 릴리스를 판정했다는 뜻이 아니다. 소스의 버전에만 적혀 있기도 하다.
        # 해시로 적은 원본(빈칸이 없다)은 백포트인지 알 수 없어 세지 않는다.
        own = l.c.version.not_like("%~bpo%"), l.c.origin.not_like("%~bpo%"), (l.c.origin == "") | l.c.origin.like("% %")
        answered = set(self._conn.scalars(select(l.c.ecosystem).distinct().where(l.c.otherwise != IMPACTS[NOT_ASSESSED], *own)))
        systems = self._conn.execute(select(h.c.os_name, h.c.os_version, func.count()).where(self._scope.shows(h.c.host_id))
                                     .group_by(h.c.os_name, h.c.os_version))
        rows = [{"os_name": name, "os_version": version, "host_count": number} for name, version, number in systems
                if answered.isdisjoint(ecosystem(source, name, version) for source in OS_SOURCES)]
        return sorted(rows, key=lambda row: (-row["host_count"], row["os_name"], row["os_version"]))

    def unassessed_sources(self) -> list[dict[str, Any]]:
        """평가하지 않은 소프트웨어(제품 버전)를 출처별로 센다. 피드가 다루지 않거나, 조회를 끄거나 제외했거나, 아직 조회하지 않은 것이다."""
        judged = self._product_impacts({variant for variant in self._placements if variant[:3] in self._by_person})

        def is_unassessed(variant: _Variant) -> bool:
            if variant in judged:
                return judged[variant].rank == NOT_ASSESSED
            answer = self._known.of(variant)
            return answer.finding_set is None and answer.otherwise != NO_MATCH and not self._waits(variant)

        counts = Counter(source for source, *_ in {variant[:4] for variant in self._placements if is_unassessed(variant)})
        return [{"source": source, "software_count": number} for source, number in sorted(counts.items(), key=lambda item: (-item[1], item[0]))]

    # ---- 제품과 승인 신청 단위

    def unjudged(self) -> list[dict[str, Any]]:
        """범위 안에서 재판정을 기다리거나 평가하지 못한 제품 버전을 판정과 까닭, 출처마다 센다. 많은 것부터다."""
        impacts = self._product_impacts(self._placements)
        found = {(impact.status, impact.unassessed, *variant[:4]) for variant, impact in impacts.items() if impact.rank in (PENDING, NOT_ASSESSED)}
        counts = Counter((status, reason, source) for status, reason, source, *_ in found)
        return [{"impact_status": status, "unassessed_reason": reason, "source": source, "software_count": number}
                for (status, reason, source), number in sorted(counts.items(), key=lambda item: (-item[1], *map(str, item[0])))]

    def installed_on(self, host_id: str, products: Iterable[Mapping[str, Any]]) -> list[ProductImpact]:
        """서버 하나에 설치된 제품 버전마다 판정. products 의 순서대로다."""
        h, k = S.hosts, S.host_kernel_state
        system = self._conn.execute(select(h.c.os_name, h.c.os_version, func.coalesce(k.c.running, "")).join_from(h, k, k.c.host_id == h.c.host_id, isouter=True)
                                    .where(h.c.host_id == host_id)).first() or ("", "", "")
        variants = [_variant(*(row[name] for name in _BUILT), *system) for row in products]
        impacts = self._product_impacts(set(variants))
        return [impacts[variant] for variant in variants]

    def requests(self, request_ids: Collection[int] | Select | None = None) -> dict[int, ProductImpact]:
        """승인 신청마다 판정. 그 서버에 지금 설치된 모든 버전을 함께 본다. 설치되어 있지 않으면 신청할 때의 버전이다."""
        r, target, h, k, p = S.software_requests, S.software_request_hosts, S.hosts, S.host_kernel_state, S.installed_packages
        chosen = select(r.c.id, r.c.source, r.c.name, r.c.arch, r.c.version, target.c.host_id).select_from(r.outerjoin(target, target.c.request_id == r.c.id))
        if request_ids is not None:
            chosen = chosen.where(r.c.id.in_(request_ids))
        # 신청을 먼저 모은다. 바로 이으면 PostgreSQL 은 source·이름·arch 가 서로 관계없다고 보고 그 제품이 있는 서버를 몇십 배 적게 어림해,
        # 신청마다 그 서버를 모두 훑는다.
        asked = chosen.cte("asked").prefix_with("MATERIALIZED")
        installed = and_(p.c.host_id == asked.c.host_id, *(p.c[name] == asked.c[name] for name in ("source", "name", "arch")))
        stmt = (select(asked.c.id, asked.c.source, asked.c.name, asked.c.arch, func.coalesce(p.c.version, asked.c.version), p.c.source_name, p.c.source_version,
                       h.c.os_name, h.c.os_version, k.c.running)
                .select_from(asked.outerjoin(h, h.c.host_id == asked.c.host_id).outerjoin(k, k.c.host_id == h.c.host_id).outerjoin(p, installed)))
        requested = []
        for request_id, *product, source_name, source_version, os_name, os_version, build in self._conn.execute(stmt):
            *known, built = _variant(*product, *(value or "" for value in (source_name, source_version, os_name, os_version, build)))
            requested.append((request_id, (*known, built or (None if source_name is None else ""))))
        impacts, found = self._product_impacts({variant for _, variant in requested}), {}
        for request_id, variant in requested:
            found[request_id] = _together(found[request_id], impacts[variant]) if request_id in found else impacts[variant]
        return found

    def batches(self, batch_ids: Collection[int]) -> dict[int, dict[str, Any]]:
        """신청 묶음마다 batch_impact."""
        item = S.software_request_batch_items
        chosen = item.c.batch_id.in_(batch_ids)
        impacts = self.requests(select(item.c.request_id).where(chosen))
        statuses: dict[int, list[str]] = {batch_id: [] for batch_id in batch_ids}
        for batch_id, request_id in self._conn.execute(select(item.c.batch_id, item.c.request_id).where(chosen)):
            statuses[batch_id].append(impacts[request_id].status)
        return {batch_id: batch_impact(found) for batch_id, found in statuses.items()}

    def request_details(self, request_ids: Collection[int]) -> dict[int, dict[str, Any]]:
        """신청마다 판정과, 걸린 취약점을 급한 것부터 _SHOWN_CVES 개까지. 재판정을 기다리는 제품에는 수천 건이 걸리기도 한다."""
        kev, details = set(self._conn.scalars(select(S.kev_entries.c.cve_id))), {}
        for request_id, impact in self.requests(request_ids).items():
            cves = sorted(impact.cves(*range(len(IMPACTS))), key=lambda cve_id: (impact.ranks[cve_id], cve_id not in kev, cve_id))
            details[request_id] = {"security_impact": {"status": impact.status, "cve_count": impact.cve_count, "unassessed_reason": impact.unassessed},
                                   "impact_cves": [{"cve_id": cve_id, "is_kev": cve_id in kev, "impact_status": IMPACTS[impact.ranks[cve_id]]}
                                                   for cve_id in cves[:_SHOWN_CVES]]}
        return details

    def _product_impacts(self, variants: Collection[_Variant]) -> dict[_Variant, ProductImpact]:
        answers = self._answers({variant[:2] for variant in variants})
        people: dict[_Product, dict[str, _Person]] = defaultdict(dict)
        for cve_id, judged in self._people().items():
            for product, person in judged.items():
                people[product][cve_id] = person
        decided = {(*product, version) for product, judged in people.items() for person in judged.values() for version in person.versions}
        linked_sets = {name: frozenset(answers.sets(name)) for name in {variant[:2] for variant in variants}}
        bases = {variant: _Basis(answers.of(variant), linked_sets[variant[:2]], variant[:3] if variant[:3] in people else None,
                                 variant[3] if variant[:4] in decided else None) for variant in variants}
        found = self._findings({basis.answer.finding_set for basis in bases.values()} - {None})
        ranks: dict[_Basis, Mapping[str, int]] = {}
        for basis in set(bases.values()):
            ranks[basis] = listed = found.get(basis.answer.finding_set, {})
            if basis.product:
                ranks[basis] = listed | {cve_id: person.judge(basis.version, listed.get(cve_id, basis.answer.otherwise)) for cve_id, person in people[basis.product].items()}
        # 걸리지 않은 취약점도 보아야 하는 것. 재판정을 기다리는 버전은 그 취약점까지 목록에 나오고, 걸린 것을 사람이 모두 영향 없음으로 판정한 버전은 나머지가 판정을 정한다.
        unsettled = [basis for basis, listed in ranks.items() if (otherwise := basis.answer.otherwise) == PENDING or listed and otherwise < min(listed.values())]
        linked = self._linked_cves({basis.linked for basis in unsettled})
        for basis in unsettled:
            ranks[basis] = dict.fromkeys(linked[basis.linked], basis.answer.otherwise) | ranks[basis]
        rank = {basis: _first(basis.answer, listed) for basis, listed in ranks.items()}
        shared: dict[tuple[_Basis, Unassessed | None], ProductImpact] = {}
        impacts = {}
        for variant, basis in bases.items():
            why = self._unassessed(rank[basis], variant, basis.answer)
            impacts[variant] = shared.setdefault((basis, why), ProductImpact(rank[basis], ranks[basis], why))
        return impacts

    def _findings(self, finding_sets: Collection[int]) -> dict[int, dict[str, int]]:
        """답마다 걸린 취약점과 그 판정."""
        found: dict[int, dict[str, int]] = defaultdict(dict)
        if finding_sets:
            wanted = table_of(self._conn, "sets", {"finding_set": Integer}, ((finding_set,) for finding_set in finding_sets))
            for finding_set, cve_id, status in self._conn.execute(select(_FINDING.c.finding_set, _FINDING.c.cve_id, _FINDING.c.status).join(
                    wanted, wanted.c.finding_set == _FINDING.c.finding_set)):
                found[finding_set][cve_id] = _RANKS[status]
        return found

    def _linked_cves(self, groups: Collection[frozenset[int]]) -> dict[frozenset[int], set[str]]:
        """답(finding_set)의 모음마다 거기 걸린 취약점 전부."""
        linked: dict[frozenset[int], set[str]] = {group: set() for group in groups}
        if numbered := list(linked):
            wanted = table_of(self._conn, "wanted", {"number": Integer, "finding_set": Integer}, (
                (number, finding_set) for number, group in enumerate(numbered) for finding_set in group))
            for number, cve_id in self._conn.execute(select(wanted.c.number, _FINDING.c.cve_id).distinct().join(
                    wanted, wanted.c.finding_set == _FINDING.c.finding_set)):
                linked[numbered[number]].add(cve_id)
        return linked


def _together(first: ProductImpact, second: ProductImpact) -> ProductImpact:
    """한 서버에 함께 설치된 두 버전의 판정. 취약점마다 급한 쪽을, 평가하지 못한 까닭은 목록에서 앞선 것을 고른다. 행의 순서에 기대지 않는다."""
    urgent = min(first, second, key=lambda impact: (impact.rank, _WHY.index(impact.unassessed)))
    ranks = {cve_id: min(impact.ranks.get(cve_id, len(IMPACTS)) for impact in (first, second)) for cve_id in {*first.ranks, *second.ranks}}
    return ProductImpact(urgent.rank, ranks, urgent.unassessed)


def batch_impact(statuses: Iterable[str]) -> dict[str, Any]:
    """신청 묶음의 판정별 신청 수. 모두 같은 판정일 때만 그것이 묶음의 판정이다."""
    counts = Counter(statuses)
    return {"security_impact": next(iter(counts)) if len(counts) == 1 else "mixed", "security_impact_counts": {status: counts[status] for status in IMPACTS}}


def _bits(hosts: int) -> Iterator[int]:
    while hosts:
        first = hosts & -hosts
        yield first.bit_length() - 1
        hosts ^= first


def _ground(variant: _Variant, answer: _Answer, grounds: str | None, judged_at: str | None) -> dict[str, Any]:
    """설치 하나의 판정이 어디서 왔는지. 사람이 정한 버전이면 사람의 것이다."""
    if judged_at:
        return {"match_source": "manual", "advisories": "", "assessed_at": judged_at}
    source = "nvd_cpe" if variant[0] in (WINDOWS_SOURCE, PROGRAM_SOURCE) else "osv"
    listed = json.loads(grounds) if grounds else []
    return {"match_source": source if answer.checked_at else None, "advisories": (" · " if source == "nvd_cpe" else ", ").join(listed)[:2000],
            "assessed_at": answer.checked_at}


def _variant(source: str, name: str, arch: str, version: str, source_name: str, source_version: str, os_name: str, os_version: str, os_build: str) -> _Variant:
    return source, name, arch, version, ecosystem(source, os_name, os_version, os_build) or "", origin(source, arch, source_name, source_version)


def _first(answer: _Answer, ranks: Mapping[str, int]) -> int:
    """제품 버전의 판정. 연결된 취약점의 판정 중 가장 앞의 것이고, 연결된 것이 없으면 피드가 답한 대로다."""
    if not ranks:
        return answer.otherwise if answer.checked_at else NOT_ASSESSED
    first = min(ranks.values())
    return min(first, PENDING) if answer.otherwise == PENDING else first
