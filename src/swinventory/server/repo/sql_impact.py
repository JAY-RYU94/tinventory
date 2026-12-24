"""설치된 제품이 취약점에 걸렸는지 계산하는 SQL. 목록·개요·상세·승인·서버 화면이 모두 여기서 판정을 얻는다."""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass, fields
from functools import cached_property
from typing import Any

from sqlalchemy import (CTE, ColumnElement, Connection, FromClause, Select, Subquery, and_, case, func, literal, or_, select, true, union,
                        union_all)

from swinventory.server.impact import (CONFIRMED, IMPACTS, LIBRARY_ECOSYSTEMS, NEEDS_REVIEW, NO_MATCH, NOT_AFFECTED, NOT_ASSESSED, OS_SOURCES,
                                       PENDING, WINDOWS_SOURCE, ecosystem)
from swinventory.server.repo import schema as S
from swinventory.server.repo.sql_query import table_of

_LOOKUP, _FINDING = S.vulnerability_lookups, S.vulnerability_findings
_PERSON, _DECIDED = S.vulnerability_product_matches, S.vulnerability_match_versions  # 사람의 판정과 그 판정이 정한 버전
_PRODUCT = ("source", "name", "arch")
_VARIANT = (*_PRODUCT, "version", "ecosystem")
_JUDGED_BY_PERSON = _PERSON.c.match_source == "manual"
_SHOWN_CVES = 100


@dataclass(frozen=True)
class Scope:
    """살펴볼 설치의 범위. None 은 거르지 않는다는 뜻이다(arch 는 빈 문자열도 값이다)."""

    host_id: str | None = None
    source: str | None = None
    name: str | None = None
    arch: str | None = None
    version: str | None = None

    def matches(self, columns: Mapping[str, ColumnElement[Any]]) -> list[ColumnElement[bool]]:
        return [columns[field.name] == value for field in fields(self) if (value := getattr(self, field.name)) is not None]


def _same(left: FromClause, right: FromClause, *names: str) -> ColumnElement[bool]:
    return and_(*(left.c[name] == right.c[name] for name in names))


class Impacts:
    """연결 하나와 설치 범위 하나에서 쓰는 판정 쿼리.

    판정은 (제품 버전, 취약점) 조합마다 정해지고 _judged 한 곳에서 계산한다. 나머지는 그 결과를 취약점·제품·서버 단위로 모은다.
    """

    def __init__(self, conn: Connection, scope: Scope = Scope()):
        h = S.hosts
        self._conn, self._scope = conn, scope
        systems = [(name, version, source, found) for name, version in conn.execute(select(h.c.os_name, h.c.os_version).distinct())
                   for source in (*LIBRARY_ECOSYSTEMS, *OS_SOURCES) if (found := ecosystem(source, name, version))]
        known = table_of(conn, "systems", ("os_name", "os_version", "source", "ecosystem"), systems)
        self._places = select(h.c.host_id, known.c.source, known.c.ecosystem).join_from(h, known, _same(h, known, "os_name", "os_version")).cte("places")

    # ---- 설치와 피드의 답

    def _installed(self, products: FromClause | None = None) -> Subquery:
        """범위 안의 현재 설치와 그 생태계(지원하지 않으면 빈 문자열). products 를 주면 그 제품만 본다."""
        p, h, k, place = S.installed_packages, S.hosts, S.host_kernel_state, self._places
        found = func.coalesce(place.c.ecosystem, "").label("ecosystem")
        packages = p, {column.name: column for column in (p.c.host_id, p.c.source, p.c.name, p.c.arch, p.c.version)}, true()
        windows = (h.join(k, k.c.host_id == h.c.host_id),
                   {"host_id": h.c.host_id, "source": literal(WINDOWS_SOURCE), "name": h.c.os_name, "arch": literal(""), "version": k.c.running},
                   and_(func.lower(h.c.os_family) == "windows", h.c.os_name != "", k.c.running != ""))
        parts = []
        for tables, columns, condition in (packages, windows):
            if self._scope.source is not None and (self._scope.source == WINDOWS_SOURCE) != (tables is not p):
                continue
            if products is not None:
                tables = tables.join(products, and_(products.c.source == columns["source"], products.c.name == columns["name"]))
            tables = tables.outerjoin(place, and_(place.c.host_id == columns["host_id"], place.c.source == columns["source"]))
            parts.append(select(*(column.label(name) for name, column in columns.items()), found).select_from(tables)
                         .where(condition, *self._scope.matches(columns)))
        return union_all(*parts).subquery("installed")

    def _variants(self, installed: FromClause) -> CTE:
        """서로 다른 제품 버전과 피드의 답. 행이 없으면 아직 묻지 않은 버전이다."""
        found = select(*(installed.c[name] for name in _VARIANT)).distinct().subquery("found")
        otherwise = case(*((_LOOKUP.c.otherwise == IMPACTS[rank], rank) for rank in (NO_MATCH, PENDING, NOT_ASSESSED)),
                         (found.c.ecosystem != "", PENDING), else_=NOT_ASSESSED)
        return (select(*found.c, _LOOKUP.c.finding_set, otherwise.label("otherwise"), _LOOKUP.c.checked_at)
                .select_from(found.outerjoin(_LOOKUP, _same(_LOOKUP, found, "source", "name", "version", "ecosystem"))).cte())

    @staticmethod
    def _linked_products(cve_ids: Select | Iterable[str] | None = None) -> CTE:
        """피드나 사람이 취약점에 연결한 제품. 어느 배포판, 어느 버전에서 걸렸든 같은 이름이면 연결된 제품이다."""
        by_feed = select(_LOOKUP.c.source, _LOOKUP.c.name).where(_LOOKUP.c.finding_set.is_not(None))
        by_person = select(_PERSON.c.source, _PERSON.c.name).where(_JUDGED_BY_PERSON)
        if cve_ids is not None:
            by_feed = by_feed.join(_FINDING, _FINDING.c.finding_set == _LOOKUP.c.finding_set).where(_FINDING.c.cve_id.in_(cve_ids))
            by_person = by_person.where(_PERSON.c.cve_id.in_(cve_ids))
        return union(by_feed, by_person).cte()

    # ---- 판정

    def _judged(self, variants: FromClause, cve_ids: Select | Iterable[str] | None = None, *, unmatched: bool = True) -> Subquery:
        """제품 버전과 연결된 취약점의 조합마다 판정 하나(rank)와, 사람의 판정을 빼고 본 피드의 판정(feed_rank).

        unmatched 가 거짓이면 걸리지 않은 취약점은 재판정을 기다리는 버전에만 붙인다. 커널은 다른 버전에만 걸린 CVE 가 1만 건을 넘는다.
        """
        linked = _LOOKUP.alias("linked")
        columns = [variants.c[name] for name in (*_VARIANT, "finding_set", "otherwise", "checked_at")]
        by_product = (select(*columns, _FINDING.c.cve_id).select_from(variants.join(linked, _same(linked, variants, "source", "name"))
                      .join(_FINDING, _FINDING.c.finding_set == linked.c.finding_set)))
        by_person = select(*columns, _PERSON.c.cve_id).join_from(variants, _PERSON, _same(_PERSON, variants, *_PRODUCT)).where(_JUDGED_BY_PERSON)
        parts = [by_product, by_person]
        if not unmatched:
            by_version = select(*columns, _FINDING.c.cve_id).join_from(variants, _FINDING, _FINDING.c.finding_set == variants.c.finding_set)
            parts = [by_product.where(variants.c.otherwise == PENDING), by_version, by_person]
        if cve_ids is not None:
            parts = [part.where(part.selected_columns.cve_id.in_(cve_ids)) for part in parts]
        pair = union(*parts).subquery("pairs")
        by_feed = case((_FINDING.c.status == IMPACTS[CONFIRMED], CONFIRMED), (_FINDING.c.status == IMPACTS[NEEDS_REVIEW], NEEDS_REVIEW),
                       else_=pair.c.otherwise)
        rank = case(
            (_PERSON.c.status == "not_affected", NOT_AFFECTED), (_PERSON.c.status == "needs_review", NEEDS_REVIEW),
            (_DECIDED.c.status == "affected_confirmed", CONFIRMED), (_DECIDED.c.status == "not_affected", NOT_AFFECTED),
            # 사람이 영향을 확인한 제품의 새 버전이다. 피드가 답할 수 없으니 사람이 다시 보아야 한다.
            (and_(_PERSON.c.status == "affected_confirmed", by_feed == NOT_ASSESSED), PENDING),
            else_=by_feed)
        return (select(*pair.c, rank.label("rank"), by_feed.label("feed_rank"), _FINDING.c.grounds)
                .select_from(pair
                    .outerjoin(_FINDING, and_(_FINDING.c.finding_set == pair.c.finding_set, _FINDING.c.cve_id == pair.c.cve_id))
                    .outerjoin(_PERSON, and_(_JUDGED_BY_PERSON, _same(_PERSON, pair, "cve_id", *_PRODUCT)))
                    .outerjoin(_DECIDED, and_(_PERSON.c.cve_id.is_not(None), _same(_DECIDED, pair, "cve_id", *_PRODUCT, "version"))))
                .subquery("judged"))

    # ---- 취약점 단위

    def cve_ranks(self) -> Subquery:
        """범위 안의 설치에 연결된 취약점마다 가장 앞선 판정(rank). 연결된 설치가 없는 취약점은 나오지 않는다.

        사람의 판정이 없는 취약점은 조합을 펼치지 않고 피드의 답(finding_set) 단위로 센다. 커널은 패키지 수십 개가 같은 CVE 1만 건에 걸린다.
        """
        decided = select(_PERSON.c.cve_id).where(_JUDGED_BY_PERSON)
        variants = self._variants(self._installed(self._linked_products()))
        product = (select(variants.c.source, variants.c.name, func.min(variants.c.otherwise).label("otherwise"))
                   .group_by(variants.c.source, variants.c.name).subquery("product"))
        current = select(variants.c.finding_set).where(variants.c.finding_set.is_not(None)).distinct().subquery("current_sets")
        answer = (select(_LOOKUP.c.finding_set, func.min(product.c.otherwise).label("otherwise"), func.count(current.c.finding_set).label("installed"))
                  .select_from(_LOOKUP.join(product, _same(product, _LOOKUP, "source", "name"))
                               .outerjoin(current, current.c.finding_set == _LOOKUP.c.finding_set))
                  .where(_LOOKUP.c.finding_set.is_not(None)).group_by(_LOOKUP.c.finding_set).subquery("answer"))
        rank = case((answer.c.installed == 0, answer.c.otherwise), (_FINDING.c.status == IMPACTS[CONFIRMED], CONFIRMED), else_=NEEDS_REVIEW)
        by_feed = (select(_FINDING.c.cve_id, func.min(rank).label("rank")).join_from(_FINDING, answer, answer.c.finding_set == _FINDING.c.finding_set)
                   .where(_FINDING.c.cve_id.not_in(decided)).group_by(_FINDING.c.cve_id))
        judged = self._judged(variants, decided)
        by_person = select(judged.c.cve_id, func.min(judged.c.rank)).group_by(judged.c.cve_id)
        return union_all(by_feed, by_person).subquery("ranks")

    def host_counts(self, cve_ids: list[str]) -> dict[str, list[int]]:
        """취약점마다 판정별 서버 수(IMPACTS 순서). 한 서버는 가장 앞선 판정 하나로만 센다."""
        installed = self._installed(self._linked_products(cve_ids))
        judged = self._judged(self._variants(installed), cve_ids)
        hosts = _HostSets((tuple(key), host_id) for host_id, *key in
                          self._conn.execute(select(installed.c.host_id, *(installed.c[name] for name in _VARIANT))))
        found: dict[str, list[int]] = defaultdict(lambda: [0] * len(IMPACTS))
        for cve_id, rank, *key in self._conn.execute(select(judged.c.cve_id, judged.c.rank, *(judged.c[name] for name in _VARIANT))):
            found[cve_id][rank] |= hosts[tuple(key)]
        counts = {}
        for cve_id, by_rank in found.items():
            counted, counts[cve_id] = 0, []
            for servers in by_rank:
                counts[cve_id].append((servers & ~counted).bit_count())
                counted |= servers
        return counts

    def affected_host_counts(self) -> dict[str, int]:
        """할 일이 남은 취약점마다 그 서버 수. 전체를 서버 수로 정렬할 때 쓴다."""
        linked = _LOOKUP.alias("linked")
        decided = select(_PERSON.c.cve_id).where(_JUDGED_BY_PERSON)
        installed = self._installed(self._linked_products())
        variants = self._variants(installed)
        judged = self._judged(variants, decided)
        located = installed.join(variants, _same(installed, variants, *_VARIANT))
        matched = select(variants.c.finding_set, installed.c.host_id).select_from(located).where(variants.c.finding_set.is_not(None))
        waiting = (select(linked.c.finding_set, installed.c.host_id).select_from(located.join(linked, _same(linked, variants, "source", "name")))
                   .where(variants.c.otherwise == PENDING, linked.c.finding_set.is_not(None)))
        by_person = (select(judged.c.cve_id, installed.c.host_id).join_from(judged, installed, _same(installed, judged, *_VARIANT))
                     .where(judged.c.rank <= PENDING))
        servers = _HostSets(self._conn.execute(union(matched, waiting)))
        found: dict[str, int] = defaultdict(int)
        for cve_id, finding_set in self._conn.execute(select(_FINDING.c.cve_id, _FINDING.c.finding_set).where(_FINDING.c.cve_id.not_in(decided))):
            found[cve_id] |= servers[finding_set]
        return ({cve_id: hosts.bit_count() for cve_id, hosts in found.items() if hosts}
                | {cve_id: hosts.bit_count() for cve_id, hosts in _HostSets(self._conn.execute(by_person)).items()})

    def judgements(self, cve_id: str) -> list[dict[str, Any]]:
        """취약점 하나에 연결된 현재 설치와 그 판정. 서버 이름, 버전 순서다."""
        h = S.hosts
        installed = self._installed(self._linked_products([cve_id]))
        judged = self._judged(self._variants(installed), [cve_id])
        stmt = (select(h.c.host_id, h.c.hostname, h.c.last_seen, *(installed.c[name] for name in _VARIANT), judged.c.rank, judged.c.feed_rank, judged.c.grounds, judged.c.checked_at)
                .select_from(installed.join(judged, _same(judged, installed, *_VARIANT)).join(h, h.c.host_id == installed.c.host_id))
                .order_by(h.c.hostname, h.c.host_id, installed.c.version))
        return [dict(row) for row in self._conn.execute(stmt).mappings()]

    # ---- 서버 단위

    def has_installations(self) -> bool:
        installed = self._installed()
        return self._conn.execute(select(installed.c.host_id).limit(1)).first() is not None

    def waiting_host_count(self) -> int:
        """재판정을 기다리는 제품 버전이 하나라도 설치된 서버 수. 취약점에 연결된 적이 없는 제품의 새 버전은 기다리는 것으로 보지 않는다."""
        unanswered = select(_LOOKUP.c.source, _LOOKUP.c.name).where(_LOOKUP.c.otherwise == IMPACTS[PENDING])
        installed = self._installed(union(select(self._linked_products()), unanswered).cte())
        variants = self._variants(installed)
        judged = self._judged(variants, select(_PERSON.c.cve_id).where(_JUDGED_BY_PERSON))
        by_feed = select(_LOOKUP.c.name).where(_LOOKUP.c.finding_set.is_not(None), _same(_LOOKUP, variants, "source", "name"))
        by_person = select(_PERSON.c.name).where(_JUDGED_BY_PERSON, _same(_PERSON, variants, *_PRODUCT))
        answered_or_linked = or_(variants.c.checked_at.is_not(None), *(found.correlate(variants).exists() for found in (by_feed, by_person)))
        conditions = ((variants, and_(variants.c.otherwise == PENDING, answered_or_linked)), (judged, judged.c.rank == PENDING))
        waiting = union(*(select(installed.c.host_id).join_from(installed, found, _same(installed, found, *_VARIANT)).where(condition)
                          for found, condition in conditions)).subquery("waiting")
        return self._conn.scalar(select(func.count()).select_from(waiting))

    def unassessed_systems(self) -> list[dict[str, Any]]:
        """OS 패키지를 판정하지 못하는 서버를 OS 별로 센다. 지원하지 않는 배포판과, 조회를 끄거나 거절당했거나 아직 조회하지 않은 배포판이다."""
        h, place = S.hosts, self._places
        answered = select(_LOOKUP.c.ecosystem).where((_LOOKUP.c.otherwise != IMPACTS[NOT_ASSESSED]) | _LOOKUP.c.finding_set.is_not(None))
        assessed = select(place.c.host_id).where(place.c.source.in_(OS_SOURCES), place.c.ecosystem.in_(answered))
        number = func.count().label("host_count")
        stmt = (select(h.c.os_name, h.c.os_version, number).where(h.c.host_id.not_in(assessed)).group_by(h.c.os_name, h.c.os_version)
                .order_by(number.desc(), h.c.os_name, h.c.os_version))
        return [dict(row) for row in self._conn.execute(stmt).mappings()]

    # ---- 제품과 승인 신청 단위

    @cached_property
    def product_impacts(self) -> Subquery:
        """범위 안에 설치된 제품 버전마다 가장 앞선 판정(rank, impact_status)과 그 판정을 받은 취약점 수(impact_cve_count)."""
        return self._product_impacts(self._installed())

    @cached_property
    def request_impacts(self) -> Subquery:
        """승인 신청(request_id)마다 product_impacts 와 같은 것."""
        return self._request_impacts(self._requested())

    def batch_impacts(self) -> Subquery:
        """신청 묶음(batch_id)마다 판정별 신청 수. 열 이름이 판정이다."""
        item, found = S.software_request_batch_items, self.request_impacts
        numbers = [func.count().filter(found.c.rank == rank).label(status) for rank, status in enumerate(IMPACTS)]
        return select(item.c.batch_id, *numbers).join_from(item, found, found.c.request_id == item.c.request_id).group_by(item.c.batch_id).subquery()

    def requests(self, request_ids: Collection[int]) -> dict[int, dict[str, Any]]:
        """신청마다 판정과, 그 버전에 걸린 취약점을 급한 것부터 _SHOWN_CVES 개까지. 재판정을 기다리는 제품에는 수천 건이 걸리기도 한다."""
        kev, requested = S.kev_entries, self._requested(request_ids)
        impact, judged = self._request_impacts(requested), self._judged(self._variants(requested), unmatched=False)
        is_kev = kev.c.cve_id.is_not(None)
        order = func.row_number().over(partition_by=requested.c.request_id, order_by=(judged.c.rank, case((is_kev, 0), else_=1), judged.c.cve_id))
        shown = (select(requested.c.request_id, judged.c.cve_id, judged.c.rank, is_kev.label("is_kev"), order.label("position")).distinct()
                 .select_from(requested.join(judged, _same(judged, requested, *_VARIANT)).outerjoin(kev, kev.c.cve_id == judged.c.cve_id))
                 .where(judged.c.rank != NO_MATCH).subquery())
        found = {row.request_id: {"security_impact": {"status": row.impact_status, "cve_count": row.impact_cve_count}, "impact_cves": []}
                 for row in self._conn.execute(select(impact))}
        for row in self._conn.execute(select(shown).where(shown.c.position <= _SHOWN_CVES).order_by(shown.c.request_id, shown.c.position)):
            found[row.request_id]["impact_cves"].append({"cve_id": row.cve_id, "is_kev": bool(row.is_kev), "impact_status": IMPACTS[row.rank]})
        return found

    def _requested(self, request_ids: Collection[int] | None = None) -> Subquery:
        """신청한 제품 버전. 지금 설치돼 있는지와 관계없이 신청한 버전과 그 서버의 배포판으로 판정한다."""
        r, target, place = S.software_requests, S.software_request_hosts, self._places
        stmt = (select(r.c.id.label("request_id"), r.c.source, r.c.name, r.c.arch, r.c.version, func.coalesce(place.c.ecosystem, "").label("ecosystem"))
                .distinct().select_from(r.outerjoin(target, target.c.request_id == r.c.id)
                                        .outerjoin(place, and_(place.c.host_id == target.c.host_id, place.c.source == r.c.source))))
        return (stmt if request_ids is None else stmt.where(r.c.id.in_(request_ids))).subquery("requested")

    def _request_impacts(self, requested: FromClause) -> Subquery:
        impact = self._product_impacts(requested)
        first = func.row_number().over(partition_by=requested.c.request_id, order_by=(impact.c.rank, impact.c.impact_cve_count.desc()))
        found = (select(requested.c.request_id, impact.c.rank, impact.c.impact_status, impact.c.impact_cve_count, first.label("position"))
                 .join_from(requested, impact, _same(impact, requested, *_VARIANT)).subquery())
        return select(*(column for column in found.c if column.name != "position")).where(found.c.position == 1).subquery("request_impacts")

    def _product_impacts(self, versions: FromClause) -> Subquery:
        variants = self._variants(versions)
        judged = self._judged(variants, unmatched=False)
        keys = [judged.c[name] for name in _VARIANT]
        counted = {rank: func.count().filter(judged.c.rank == rank).label(f"count_{rank}") for rank in (CONFIRMED, NEEDS_REVIEW, PENDING, NOT_AFFECTED)}
        linked = select(*keys, func.min(judged.c.rank).label("rank"), *counted.values()).group_by(*keys).subquery("linked")
        rank = case(
            (and_(linked.c.rank.is_(None), variants.c.checked_at.is_(None)), NOT_ASSESSED),
            (or_(linked.c.rank.is_(None), and_(linked.c.rank > PENDING, variants.c.otherwise == PENDING)), variants.c.otherwise),
            (and_(linked.c.rank == NOT_AFFECTED, variants.c.otherwise == NO_MATCH, self._undecided(variants)), NO_MATCH),
            else_=linked.c.rank)
        found = (select(*(variants.c[name] for name in _VARIANT), rank.label("rank"), *(linked.c[column.name] for column in counted.values()))
                 .select_from(variants.outerjoin(linked, _same(linked, variants, *_VARIANT))).subquery("ranked"))
        number = case(*((found.c.rank == rank, found.c[column.name]) for rank, column in counted.items()), else_=0)
        return select(*(found.c[name] for name in _VARIANT), found.c.rank, case(dict(enumerate(IMPACTS)), value=found.c.rank).label("impact_status"),
                      func.coalesce(number, 0).label("impact_cve_count")).subquery("impacts")

    @staticmethod
    def _undecided(variants: FromClause) -> ColumnElement[bool]:
        """제품의 어느 버전에든 걸렸고 사람이 판정하지 않은 취약점이 있는지."""
        decided = (select(_PERSON.c.cve_id).where(_JUDGED_BY_PERSON, _PERSON.c.cve_id == _FINDING.c.cve_id, _same(_PERSON, variants, *_PRODUCT))
                   .correlate(variants, _FINDING).exists())
        return (select(_FINDING.c.cve_id).join_from(_LOOKUP, _FINDING, _FINDING.c.finding_set == _LOOKUP.c.finding_set)
                .where(_same(_LOOKUP, variants, "source", "name"), ~decided).correlate(variants).exists())


class _HostSets(dict[Any, int]):
    """키마다 서버 집합 하나. 집합을 정수의 비트로 나타내 서버 수천 대의 합집합을 취약점 수만 건마다 구해도 빠르다."""

    def __init__(self, pairs: Iterable[tuple[Any, str]]):
        super().__init__()
        numbers: dict[str, int] = {}
        for key, host_id in pairs:
            self[key] = self.get(key, 0) | 1 << numbers.setdefault(host_id, len(numbers))

    def __missing__(self, key: Any) -> int:
        return 0
