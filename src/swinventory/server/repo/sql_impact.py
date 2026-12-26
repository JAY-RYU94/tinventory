"""설치된 제품이 취약점에 걸렸는지 계산한다. 목록·개요·상세·승인·서버 화면이 모두 여기서 판정을 얻는다.

설치는 수백만 행이어도 서로 다른 제품 버전은 수만 개다. SQL 은 그 목록과 피드의 답을 읽는 데 쓰고 규칙은 파이썬에서 적용한다. 커널처럼 한 제품에
취약점이 1만 건 걸리기도 해서, 전체를 볼 때는 취약점을 하나씩 펼치지 않고 답(finding_set) 단위로 다룬다.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Collection, Iterable, Iterator, Mapping
from dataclasses import dataclass
from functools import cache, cached_property, reduce
from operator import or_
from typing import Any, NamedTuple, get_args

from sqlalchemy import (ColumnElement, Connection, FromClause, Integer, Row, Select, String, Subquery, and_, case, cast, func, literal, select, true,
                        union, union_all)

from swinventory.common.versioning import version_key
from swinventory.server.impact import (CONFIRMED, IMPACTS, NEEDS_REVIEW, NO_MATCH, NOT_AFFECTED, NOT_ASSESSED, OS_SOURCES, PENDING, WINDOWS_SOURCE,
                                       WITHOUT_FINDING, Unassessed, ecosystem)
from swinventory.server.repo import schema as S
from swinventory.server.repo.sql_query import one_of, table_of

_LOOKUP, _FINDING = S.vulnerability_lookups, S.vulnerability_findings
_PERSON, _DECIDED = S.vulnerability_product_matches, S.vulnerability_match_versions  # 사람의 판정과 그 판정이 정한 버전
_RANKS = {status: rank for rank, status in enumerate(IMPACTS)}
_SHOWN_CVES = 100
_WHY = (None, *get_args(Unassessed))

type _Name = tuple[str, str]                    # (source, name)
type _Product = tuple[str, str, str]            # (source, name, arch)
type _Variant = tuple[str, str, str, str, str]  # (source, name, arch, version, 생태계). 지원하지 않는 배포판이면 생태계가 빈 문자열이다

_KEY = ("source", "name", "arch", "version", "os_name", "os_version")


def _installations() -> tuple[Subquery, Subquery]:
    """현재 설치. 패키지와, 제품 하나로 다루는 Windows 자체다."""
    p, h, k = S.installed_packages, S.hosts, S.host_kernel_state
    server = h.c.host_id, h.c.hostname, h.c.last_snapshot_at, h.c.os_name, h.c.os_version
    packages = select(*server, p.c.source, p.c.name, p.c.arch, p.c.version).join_from(p, h, h.c.host_id == p.c.host_id)
    windows = (select(*server, literal(WINDOWS_SOURCE).label("source"), h.c.os_name.label("name"), literal("").label("arch"), k.c.running.label("version"))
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
        self._answers: dict[_Name, dict[tuple[str, str], _Answer]] = defaultdict(dict)
        self._answered: set[_Name] = set()
        self.names: dict[int, set[_Name]] = defaultdict(set)  # finding_set 마다 그 취약점들에 연결된 제품
        for source, name, version, place, finding_set, otherwise, checked_at in rows:
            self._answers[source, name][version, place] = _Answer(finding_set, _RANKS[otherwise], checked_at)
            if finding_set is not None:
                self.names[finding_set].add((source, name))
            if finding_set is not None or _RANKS[otherwise] != NOT_ASSESSED:
                self._answered.add((source, name))

    def of(self, variant: _Variant) -> _Answer:
        """묻지 않은 버전은, 피드가 답한 적이 있는 제품이면 다음 조회를 기다린다. 조회를 끄거나 제외한 제품은 기다려도 답이 오지 않는다."""
        source, name, _, version, place = variant
        answer = self._answers.get((source, name), {}).get((version, place))
        return answer or (_WAITING if place and (source, name) in self._answered else _UNASSESSED)

    def sets(self, name: _Name) -> set[int]:
        return {answer.finding_set for answer in self._answers.get(name, {}).values() if answer.finding_set is not None}


@dataclass
class _Person:
    """제품 하나에 대한 사람의 판정. versions 는 영향이 있는지(affected_confirmed) 없는지(not_affected) 정해 둔 버전이다."""

    status: str | None  # 문구만 고치고 판정은 피드에 맡겼으면 None 이다
    versions: dict[str, str]

    def judge(self, version: str, feed: int) -> int:
        """사람이 정하지 않은 버전은 피드를 따른다."""
        if self.status is None:
            return feed
        if self.status != "affected_confirmed":
            return NOT_AFFECTED if self.status == "not_affected" else NEEDS_REVIEW
        if version in self.versions:
            return CONFIRMED if self.versions[version] == "affected_confirmed" else NOT_AFFECTED
        return PENDING if feed == NOT_ASSESSED else feed  # 피드가 답할 수 없는 새 버전은 사람이 다시 보아야 한다


@dataclass(frozen=True)
class ProductImpact:
    """제품 버전 하나의 판정과, 연결된 취약점마다의 판정(ranks)."""

    rank: int
    ranks: Mapping[str, int]
    unassessed: Unassessed | None  # 평가하지 못한 까닭

    @property
    def status(self) -> str:
        return IMPACTS[self.rank]

    @property
    def cve_count(self) -> int:
        """이 판정을 받은 취약점 수."""
        return len(self.cves(self.rank))

    def cves(self, *wanted: int) -> list[str]:
        """판정이 wanted 인 취약점. 일치가 없거나 평가하지 못한 것은 걸린 것이 아니라 넣지 않는다."""
        return [cve_id for cve_id, rank in self.ranks.items() if rank in wanted and rank not in WITHOUT_FINDING]


class Impacts:
    """연결 하나와 설치 범위 하나에서 쓰는 판정.

    피드는 어느 배포판, 어느 버전에서 걸렸든 이름이 같은 제품을 그 취약점에 연결하고, 사람은 arch 까지 같은 제품을 연결한다(문구만 고쳐도 그렇다).
    연결된 제품 버전마다 판정이 하나씩 정해지고(_judged), 나머지는 그것을 취약점·제품·서버 단위로 모은다.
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
    def _variants(self) -> set[_Variant]:
        """범위 안에 설치된 서로 다른 제품 버전."""
        return {_variant(*row) for stmt in self._installed(*_KEY) for row in self._conn.execute(stmt.distinct())}

    @cached_property
    def _hosts(self) -> list[Row]:
        """이름 순서의 서버. 여기서의 자리가 서버 집합의 비트 번호다."""
        h = S.hosts
        rows = self._conn.execute(select(h.c.host_id, h.c.hostname, h.c.os_name, h.c.os_version).where(self._scope.shows(h.c.host_id)))
        return sorted(rows, key=lambda row: (row.hostname, row.host_id))

    def names(self) -> set[_Name]:
        """범위 안에 설치된 제품의 이름."""
        return {variant[:2] for variant in self._variants}

    def versions(self, products: Collection[_Product]) -> dict[_Product, list[dict[str, Any]]]:
        """제품마다 설치된 버전과 그 서버 수. 새 버전부터다."""
        found: dict[_Product, list[dict[str, Any]]] = {product: [] for product in products}
        for stmt in self._installed("source", "name", "arch", "version", names={product[:2] for product in products}):
            installed = stmt.subquery().c
            for *product, version, hosts in self._conn.execute(select(*installed, func.count()).group_by(*installed)):
                if tuple(product) in found:
                    found[tuple(product)].append({"version": version, "host_count": hosts})
        return {product: sorted(rows, key=lambda row: version_key(row["version"]), reverse=True) for product, rows in found.items()}

    def _servers(self, names: Iterable[_Name] | None = None) -> dict[_Variant, int]:
        """제품 버전마다 설치된 서버의 집합. 집합을 정수의 비트로 나타내 서버 수천 대의 합집합을 취약점 수만 건마다 구해도 빠르다."""
        hosts = self._hosts
        number = table_of(self._conn, "numbers", {"host_id": String, "number": String}, ((row.host_id, str(bit)) for bit, row in enumerate(hosts)))

        @cache
        def places(source: str) -> Mapping[str, int]:
            """생태계마다 거기 속한 서버."""
            members: dict[str, int] = defaultdict(int)
            for bit, row in enumerate(hosts):
                members[ecosystem(source, row.os_name, row.os_version) or ""] |= 1 << bit
            return members

        servers = {}
        for stmt in self._installed("host_id", *_KEY[:4], names=names):
            found = stmt.subquery("found")
            key = [found.c[column] for column in _KEY[:4]]
            grouped = select(*key, func.aggregate_strings(number.c.number, ",")).join_from(found, number, number.c.host_id == found.c.host_id).group_by(*key)
            for source, name, arch, version, numbers in self._conn.execute(grouped):
                installed = sum(1 << int(bit) for bit in numbers.split(","))
                for place, members in places(source).items():
                    if here := installed & members:
                        servers[source, name, arch, version, place] = here
        return servers

    def _answers(self, names: Iterable[_Name] | None = None) -> _Answers:
        l = _LOOKUP
        stmt = select(l.c.source, l.c.name, l.c.version, l.c.ecosystem, l.c.finding_set, l.c.otherwise, l.c.checked_at)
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
        if not variant[-1]:
            return "unsupported"
        if answer.checked_at:
            return "no_answer"
        state, succeeded = self._feeds.get("nvd_cpe" if variant[0] == WINDOWS_SOURCE else "osv", ("", None))
        if state == "disabled":
            return "feed_off"
        return "not_asked" if succeeded or state == "partial" else "not_synced"

    def _judged(self, cve_ids: Collection[str] | None, variants: Iterable[_Variant], answers: _Answers) -> Iterator[tuple[str, _Variant, int, int]]:
        """취약점과 거기 연결된 제품 버전의 조합마다 판정과, 사람의 판정을 빼고 본 피드의 판정. cve_ids 가 None 이면 사람이 판정한 취약점 전부다."""
        people = self._people(cve_ids)
        wanted = select(_PERSON.c.cve_id) if cve_ids is None else cve_ids
        found: dict[str, dict[int | None, int]] = defaultdict(dict)
        for cve_id, finding_set, status in self._conn.execute(
                select(_FINDING.c.cve_id, _FINDING.c.finding_set, _FINDING.c.status).where(_FINDING.c.cve_id.in_(wanted))):
            found[cve_id][finding_set] = _RANKS[status]
        named: dict[_Name, list[_Variant]] = defaultdict(list)
        for variant in variants:
            named[variant[:2]].append(variant)
        for cve_id in found.keys() | people.keys():
            ranks, judged = found.get(cve_id, {}), people.get(cve_id, {})
            by_feed = set().union(*(answers.names.get(finding_set, ()) for finding_set in ranks))
            for name in by_feed | {product[:2] for product in judged}:
                for variant in named.get(name, ()):
                    person = judged.get(variant[:3])
                    if person is None and name not in by_feed:
                        continue
                    answer = answers.of(variant)
                    feed = ranks.get(answer.finding_set, answer.otherwise)
                    yield cve_id, variant, person.judge(variant[3], feed) if person else feed, feed

    # ---- 취약점 단위

    @cached_property
    def _decided(self) -> tuple[dict[str, int], set[_Variant]]:
        """사람이 판정한 취약점마다 가장 앞선 판정과, 그중 재판정을 기다리는 제품 버전."""
        ranks: dict[str, int] = {}
        waiting = set()
        for cve_id, variant, rank, _ in self._judged(None, self._variants, self._known):
            ranks[cve_id] = min(rank, ranks.get(cve_id, rank))
            if rank == PENDING:
                waiting.add(variant)
        return ranks, waiting

    def cve_ranks(self) -> Subquery:
        """범위 안의 설치에 연결된 취약점마다 가장 앞선 판정(rank). 연결된 설치가 없는 취약점은 나오지 않는다."""
        installed: set[int] = set()
        lowest: dict[_Name, int] = {}
        for variant in self._variants:
            answer, name = self._known.of(variant), variant[:2]
            lowest[name] = min(answer.otherwise, lowest.get(name, answer.otherwise))
            if answer.finding_set is not None:
                installed.add(answer.finding_set)
        # 설치된 답에 든 취약점은 걸린 대로, 그 제품의 다른 버전에만 걸린 취약점은 설치된 버전들이 그것을 어떻게 보는지에 따라 정한다.
        others = {(finding_set, otherwise) for name, otherwise in lowest.items() for finding_set in self._known.sets(name) - installed}
        listed = table_of(self._conn, "answers", {"finding_set": Integer, "otherwise": Integer}, [*((finding_set, None) for finding_set in installed), *others])
        # 번호마다 한 행인 것을 플래너가 알아야 답 전체를 디스크에서 정렬하지 않는다.
        answer = select(listed.c.finding_set, func.min(listed.c.otherwise).label("otherwise")).group_by(listed.c.finding_set).subquery()
        decided = table_of(self._conn, "decided", {"cve_id": String, "rank": Integer}, self._decided[0].items())
        rank = func.coalesce(answer.c.otherwise, case((_FINDING.c.status == IMPACTS[CONFIRMED], CONFIRMED), else_=NEEDS_REVIEW))
        by_feed = (select(_FINDING.c.cve_id, func.min(rank).label("rank")).join_from(_FINDING, answer, answer.c.finding_set == _FINDING.c.finding_set)
                   .where(_FINDING.c.cve_id.not_in(select(decided.c.cve_id))).group_by(_FINDING.c.cve_id))
        return union_all(by_feed, select(decided.c.cve_id, decided.c.rank)).subquery("ranks")

    def _placed(self, cve_ids: Collection[str]) -> Iterator[tuple[str, _Variant, int, int]]:
        """취약점과 거기 연결된 제품 버전마다 판정과, 그 버전이 설치된 서버의 집합."""
        names = self._linked_names(cve_ids)
        servers = self._servers(names)
        for cve_id, variant, rank, _ in self._judged(cve_ids, servers, self._answers(names)):
            yield cve_id, variant, rank, servers[variant]

    def host_counts(self, cve_ids: Collection[str]) -> dict[str, list[int]]:
        """취약점마다 판정별 서버 수(IMPACTS 순서). 한 서버는 가장 앞선 판정 하나로만 센다."""
        found: dict[str, list[int]] = defaultdict(lambda: [0] * len(IMPACTS))
        for cve_id, _, rank, hosts in self._placed(cve_ids):
            found[cve_id][rank] |= hosts
        counts = {}
        for cve_id, by_rank in found.items():
            counted, counts[cve_id] = 0, []
            for hosts in by_rank:
                counts[cve_id].append((hosts & ~counted).bit_count())
                counted |= hosts
        return counts

    def places(self, cve_ids: Collection[str], limit: int) -> dict[str, dict[str, Any]]:
        """취약점마다 가장 앞선 판정을 받은 서버와 제품 버전의 수와 앞의 limit 개. 아키텍처나 배포판만 다른 설치는 한 제품으로 묶는다."""
        found: dict[str, dict[int, dict[tuple[str, str, str], int]]] = defaultdict(lambda: defaultdict(lambda: defaultdict(int)))
        for cve_id, (source, name, _, version, _), rank, hosts in self._placed(cve_ids):
            found[cve_id][rank][source, name, version] |= hosts
        places = {}
        for cve_id, by_rank in found.items():
            products = by_rank[min(by_rank)]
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

    def affected_host_counts(self) -> dict[str, int]:
        """할 일이 남은 취약점마다 그 서버 수. 전체를 서버 수로 정렬할 때 쓴다."""
        servers, decided = self._servers(), self._decided[0]
        by_set: dict[str, int] = defaultdict(int)
        for variant, hosts in servers.items():
            answer = self._known.of(variant)
            waiting = self._known.sets(variant[:2]) if answer.otherwise == PENDING else set()
            for finding_set in waiting | {answer.finding_set}:
                by_set[str(finding_set)] |= hosts
        found: dict[str, int] = defaultdict(int)
        for cve_id, variant, rank, _ in self._judged(None, servers, self._known):
            if rank <= PENDING:
                found[cve_id] |= servers[variant]
        sets = select(_FINDING.c.cve_id, func.aggregate_strings(cast(_FINDING.c.finding_set, String), ",")).group_by(_FINDING.c.cve_id)
        for cve_id, listed in self._conn.execute(sets):
            if cve_id not in decided:
                found[cve_id] = reduce(or_, (by_set.get(finding_set, 0) for finding_set in listed.split(",")))
        return {cve_id: hosts.bit_count() for cve_id, hosts in found.items() if hosts}

    def judgements(self, cve_id: str) -> list[dict[str, Any]]:
        """취약점 하나에 연결된 현재 설치와 그 판정. 서버 이름, 버전 순서다."""
        names = self._linked_names([cve_id])
        answers, installed = self._answers(names), []
        for stmt in self._installed("host_id", "hostname", "last_snapshot_at", *_KEY, names=names):
            for host_id, hostname, last_snapshot_at, *key in self._conn.execute(stmt):
                installed.append((hostname, host_id, key[3], last_snapshot_at, _variant(*key)))
        judged = {variant: ranks for _, variant, *ranks in self._judged([cve_id], {row[-1] for row in installed}, answers)}
        grounds = dict(self._conn.execute(select(_FINDING.c.finding_set, _FINDING.c.grounds).where(_FINDING.c.cve_id == cve_id)).all())
        rows = []
        for hostname, host_id, version, last_snapshot_at, variant in sorted(installed):
            if variant in judged:
                (rank, feed_rank), answer, (source, name, arch, _, place) = judged[variant], answers.of(variant), variant
                rows.append({"host_id": host_id, "hostname": hostname, "last_snapshot_at": last_snapshot_at,
                             "source": source, "name": name, "arch": arch, "version": version, "ecosystem": place, "rank": rank, "feed_rank": feed_rank,
                             "grounds": grounds.get(answer.finding_set), "checked_at": answer.checked_at, "unassessed_reason": self._unassessed(rank, variant, answer)})
        return rows

    # ---- 서버 단위

    def has_installations(self) -> bool:
        return any(self._conn.execute(stmt.limit(1)).first() for stmt in self._installed("host_id"))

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
        waiting = self._decided[1] | {variant for variant in self._variants if self._waits(variant)}
        servers = self._servers({variant[:2] for variant in waiting}) if waiting else {}
        return reduce(or_, (servers.get(variant, 0) for variant in waiting), 0).bit_count()

    def unassessed_systems(self) -> list[dict[str, Any]]:
        """OS 패키지를 판정하지 못하는 서버를 OS 별로 센다. 우리가 지원하지 않거나 제조사의 지원이 끝난 배포판과, 조회를 끄거나 거절당했거나 아직 조회하지
        않은 배포판이다. 걸린 것이 몇 개 있어도 걸리지 않은 것을 믿을 수 없으면 판정한 것이 아니다."""
        h, l = S.hosts, _LOOKUP
        answered = set(self._conn.scalars(select(l.c.ecosystem).distinct().where(l.c.otherwise != IMPACTS[NOT_ASSESSED])))
        systems = self._conn.execute(select(h.c.os_name, h.c.os_version, func.count()).where(self._scope.shows(h.c.host_id))
                                     .group_by(h.c.os_name, h.c.os_version))
        rows = [{"os_name": name, "os_version": version, "host_count": number} for name, version, number in systems
                if answered.isdisjoint(ecosystem(source, name, version) for source in OS_SOURCES)]
        return sorted(rows, key=lambda row: (-row["host_count"], row["os_name"], row["os_version"]))

    def unassessed_sources(self) -> list[dict[str, Any]]:
        """평가하지 않은 소프트웨어(제품 버전)를 출처별로 센다. 피드가 다루지 않거나, 조회를 끄거나 제외했거나, 아직 조회하지 않은 것이다."""
        def is_unassessed(variant: _Variant) -> bool:
            answer, judged = self._known.of(variant), self._by_person.get(variant[:3], set()) - {None}
            return answer.finding_set is None and answer.otherwise != NO_MATCH and not judged and not self._waits(variant)

        counts = Counter(source for source, *_ in {variant[:4] for variant in self._variants if is_unassessed(variant)})
        return [{"source": source, "software_count": number} for source, number in sorted(counts.items(), key=lambda item: (-item[1], item[0]))]

    # ---- 제품과 승인 신청 단위

    def unjudged(self) -> list[dict[str, Any]]:
        """범위 안에서 재판정을 기다리거나 평가하지 못한 제품 버전을 판정과 까닭, 출처마다 센다. 많은 것부터다."""
        impacts = self._product_impacts(self._variants)
        found = {(impact.status, impact.unassessed, *variant[:4]) for variant, impact in impacts.items() if impact.rank in (PENDING, NOT_ASSESSED)}
        counts = Counter((status, reason, source) for status, reason, source, *_ in found)
        return [{"impact_status": status, "unassessed_reason": reason, "source": source, "software_count": number}
                for (status, reason, source), number in sorted(counts.items(), key=lambda item: (-item[1], *map(str, item[0])))]

    def installed_on(self, host_id: str, products: Iterable[Mapping[str, Any]]) -> list[ProductImpact]:
        """서버 하나에 설치된 제품 버전마다 판정. products 의 순서대로다."""
        h = S.hosts
        system = self._conn.execute(select(h.c.os_name, h.c.os_version).where(h.c.host_id == host_id)).first() or ("", "")
        variants = [_variant(row["source"], row["name"], row["arch"], row["version"], *system) for row in products]
        impacts = self._product_impacts(set(variants))
        return [impacts[variant] for variant in variants]

    def requests(self, request_ids: Collection[int] | Select | None = None) -> dict[int, ProductImpact]:
        """승인 신청마다 판정. 그 서버에 지금 설치된 모든 버전을 함께 본다. 설치되어 있지 않으면 신청할 때의 버전이다."""
        r, target, h, p = S.software_requests, S.software_request_hosts, S.hosts, S.installed_packages
        installed = and_(p.c.host_id == target.c.host_id, p.c.source == r.c.source, p.c.name == r.c.name, p.c.arch == r.c.arch)
        stmt = (select(r.c.id, r.c.source, r.c.name, r.c.arch, func.coalesce(p.c.version, r.c.version), h.c.os_name, h.c.os_version)
                .select_from(r.outerjoin(target, target.c.request_id == r.c.id).outerjoin(h, h.c.host_id == target.c.host_id)
                             .outerjoin(p, installed)))
        if request_ids is not None:
            stmt = stmt.where(r.c.id.in_(request_ids))
        requested = [(request_id, _variant(source, name, arch, version, os_name or "", os_version or ""))
                     for request_id, source, name, arch, version, os_name, os_version in self._conn.execute(stmt)]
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
        found = self._findings({answers.of(variant).finding_set for variant in variants} - {None})
        ranks: dict[_Variant, dict[str, int]] = {}
        for variant in variants:
            answer = answers.of(variant)
            ranks[variant] = dict(found.get(answer.finding_set, {}))
            for cve_id, person in people.get(variant[:3], {}).items():
                ranks[variant][cve_id] = person.judge(variant[3], ranks[variant].get(cve_id, answer.otherwise))
        # 걸리지 않은 취약점도 있어야 답이 정해지는 버전은, 재판정을 기다리는 것과 걸린 것을 사람이 모두 영향 없음으로 판정한 것뿐이다.
        unsettled = [variant for variant in variants if answers.of(variant).otherwise == PENDING
                     or answers.of(variant).otherwise == NO_MATCH and set(ranks[variant].values()) == {NOT_AFFECTED}]
        linked = self._linked_cves({variant[:2] for variant in unsettled})
        for variant in unsettled:
            ranks[variant] = dict.fromkeys(linked.get(variant[:2], ()), answers.of(variant).otherwise) | ranks[variant]
        impacts = {}
        for variant in variants:
            answer = answers.of(variant)
            rank = _first(answer, ranks[variant])
            impacts[variant] = ProductImpact(rank, ranks[variant], self._unassessed(rank, variant, answer))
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

    def _linked_cves(self, names: Collection[_Name]) -> dict[_Name, set[str]]:
        """제품마다 어느 버전에서든 걸린 취약점."""
        linked: dict[_Name, set[str]] = defaultdict(set)
        if names:
            wanted = table_of(self._conn, "names", {"source": String, "name": String}, names)
            stmt = (select(_LOOKUP.c.source, _LOOKUP.c.name, _FINDING.c.cve_id).distinct()
                    .select_from(_LOOKUP.join(wanted, and_(wanted.c.source == _LOOKUP.c.source, wanted.c.name == _LOOKUP.c.name))
                                 .join(_FINDING, _FINDING.c.finding_set == _LOOKUP.c.finding_set)))
            for source, name, cve_id in self._conn.execute(stmt):
                linked[source, name].add(cve_id)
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


def _variant(source: str, name: str, arch: str, version: str, os_name: str, os_version: str) -> _Variant:
    return source, name, arch, version, ecosystem(source, os_name, os_version) or ""


def _first(answer: _Answer, ranks: Mapping[str, int]) -> int:
    """제품 버전의 판정. 연결된 취약점의 판정 중 가장 앞의 것이고, 연결된 것이 없으면 피드가 답한 대로다."""
    if not ranks:
        return answer.otherwise if answer.checked_at else NOT_ASSESSED
    first = min(ranks.values())
    return min(first, PENDING) if answer.otherwise == PENDING else first
