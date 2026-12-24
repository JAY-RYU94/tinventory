"""승인 상태를 정하는 SQL 식. 서버 화면, 신청·승인 검사, 전체 목록이 같은 식을 쓴다."""
from __future__ import annotations

from typing import Any, Callable, Collection, ContextManager, Iterable, Iterator, Mapping, Sequence

from sqlalchemy import Connection, Select, and_, case, distinct, exists, func, or_, select, text

from swinventory.server.repo import schema as S
from swinventory.server.repo.approval import OPEN_STATUSES, REQUESTABLE_CATEGORIES
from swinventory.server.repo.approval_status import (ApprovalStatusRepository, ExpiringSort, RequestableCategory, Rows,
                                                     UnapprovedHostSort, UnapprovedSort)
from swinventory.server.repo.software import Direction
from swinventory.server.repo.sql_base import SqlMethods
from swinventory.server.repo.sql_query import escape_like, one_of

PRODUCT_KEY = ("source", "name", "arch")
VERSION_KEY = (*PRODUCT_KEY, "version")
UNCLASSIFIED = "needs_review"
_REPORTED_CATEGORIES = {"os": "os_package", "library": "development_dependency"}


def request_no(request_id: int) -> str:
    return f"SW-{request_id:06d}"


def matches(table: Any, target: Mapping[str, Any], keys: Sequence[str] = VERSION_KEY) -> Any:
    """table 의 행이 target(다른 표의 열 묶음이나 값 사전)과 같은 제품인지."""
    return and_(*(table.c[key] == target[key] for key in keys))


def with_classification(packages: Any) -> Any:
    return packages.outerjoin(S.software_classifications, matches(S.software_classifications, packages.c, PRODUCT_KEY))


def reported_category(package_type: str | None) -> str:
    """관리자가 분류하지 않은 제품의 분류. 에이전트가 보고한 유형으로 정한다."""
    return _REPORTED_CATEGORIES.get(package_type, UNCLASSIFIED)


def effective_category(packages: Any) -> Any:
    """관리자 분류. 없으면 그 서버가 보고한 유형으로 정한다. with_classification 으로 조인한 쿼리에 쓴다."""
    reported = case(_REPORTED_CATEGORIES, value=packages.c.package_type, else_=UNCLASSIFIED)
    return func.coalesce(S.software_classifications.c.category, reported)


def centrally_allowed(target: Mapping[str, Any]) -> Any:
    rules = S.software_preapprovals
    return exists(select(rules.c.id).where(matches(rules, target), rules.c.revoked_at.is_(None)))


def unexpired(at: str) -> Any:
    """취소되지 않았고 at 뒤에 끝나는 승인. 아직 시작하지 않은 갱신도 들어 있다.

    끝나는 시각은 기간에 넣지 않는다. 그 시각에 시작하는 갱신과 겹치지 않게 하기 위해서다.
    """
    approvals = S.software_approvals
    return and_(approvals.c.state == "active", approvals.c.ended_at.is_(None), approvals.c.valid_until > at)


def approved(target: Mapping[str, Any], at: str) -> Any:
    approvals = S.software_approvals
    return exists(select(approvals.c.id).where(approvals.c.host_id == target["host_id"], matches(approvals, target),
                                               unexpired(at), approvals.c.valid_from <= at))


def approved_until(target: Mapping[str, Any], at: str) -> Any:
    """승인이 끝나는 시각. 이어서 시작할 갱신까지 본다. 유효한 승인이 없으면 NULL."""
    approvals = S.software_approvals
    return select(func.max(approvals.c.valid_until)).where(approvals.c.host_id == target["host_id"], matches(approvals, target),
                                                           unexpired(at)).scalar_subquery()


def shown_requests(host_ids: Collection[str], requester_id: str | None) -> Any:
    """서버의 제품 버전마다 보여 줄 신청 하나. 진행 중인 신청이 있으면 그것을, 없으면 가장 최근에 낸 신청을 고른다.

    requester_id 를 주면 그 사람의 신청만 본다.
    """
    requests, targets, items = S.software_requests, S.software_request_hosts, S.software_request_batch_items
    version = [targets.c.host_id, *(requests.c[key] for key in VERSION_KEY)]
    rank = func.row_number().over(partition_by=version, order_by=[case((requests.c.status.in_(OPEN_STATUSES), 0), else_=1),
                                                                 requests.c.created_at.desc(), requests.c.id.desc()])
    ranked = (select(*version, requests.c.id.label("request_id"), requests.c.status.label("request_status"), items.c.batch_id, rank.label("rank"))
              .select_from(requests.join(targets, targets.c.request_id == requests.c.id).join(items, items.c.request_id == requests.c.id))
              .where(one_of(targets.c.host_id, host_ids)))
    if requester_id is not None:
        ranked = ranked.where(requests.c.requester_id == requester_id)
    ranked = ranked.subquery()
    return select(ranked).where(ranked.c.rank == 1).subquery("shown_requests")


def _versions(table: Any) -> list[Any]:
    return [table.c[key] for key in VERSION_KEY]


def _described(packages: Any) -> list[Any]:
    known = S.software_classifications.c
    return [effective_category(packages).label("category"), func.coalesce(known.product_name, "").label("product_name"),
            func.coalesce(known.publisher, "").label("publisher")]


def _needs_approval(packages: Any) -> Any:
    return and_(effective_category(packages).in_(REQUESTABLE_CATEGORIES), ~centrally_allowed(packages.c))


def _unapproved(at: str) -> Select:
    """서버 화면에 not_active·classification_required 로 나오는 설치."""
    p = S.installed_packages
    return (select(p.c.host_id, *_versions(p), *_described(p)).select_from(with_classification(p))
            .where(_needs_approval(p), ~approved(p.c, at)))


def _expiring(at: str, until: str) -> Select:
    p, a = S.installed_packages, S.software_approvals
    end = func.max(a.c.valid_until)  # 갱신을 승인했으면 그 갱신이 끝나는 시각이다
    # 설치된 제품을 조인하지 않고 하나씩 찾는다. 조인하면 PostgreSQL 이 한 행만 남는 것으로 어림해 행마다 서버 표를 끝까지 훑는다.
    installed = select(p.c.package_type).where(p.c.host_id == a.c.host_id, matches(p, a.c)).scalar_subquery()
    ending = (select(a.c.host_id, *_versions(a), installed.label("package_type"), end.label("approval_until")).where(unexpired(at))
              .group_by(a.c.host_id, *_versions(a)).having(end <= until).subquery("ending"))
    return (select(ending.c.host_id, S.hosts.c.hostname, *_versions(ending), *_described(ending), ending.c.approval_until)
            .select_from(with_classification(ending).join(S.hosts, S.hosts.c.host_id == ending.c.host_id))
            .where(ending.c.package_type.is_not(None), _needs_approval(ending)))


def _contains(q: str, *fields: Any) -> Any:
    pattern = f"%{escape_like(q.casefold())}%"
    return or_(*(func.lower(field).like(pattern, escape="\\") for field in fields))


_Complete = Callable[[Connection, Iterable[dict[str, Any]]], Iterable[dict[str, Any]]]


class _SqlRows(Rows):
    """unique 는 순서를 하나로 정하는 열이고, complete 는 읽은 행에 다른 표의 값을 더한다."""

    def __init__(self, connect: Callable[[], ContextManager[Connection]], stmt: Select, key: Any, direction: Direction, unique: Sequence[Any],
                 complete: _Complete = lambda c, rows: rows):
        self._connect, self._stmt, self._complete = connect, stmt, complete
        self._order = (key.desc() if direction == "desc" else key.asc(), *unique)

    def page(self, offset: int, limit: int) -> tuple[int, list[dict[str, Any]]]:
        counted = self._stmt.add_columns(func.count().over().label("total")).order_by(*self._order).offset(offset).limit(limit)
        with self._connect() as c:
            rows = list(self._complete(c, map(dict, c.execute(counted).mappings())))
            if not rows and offset:  # 마지막 쪽을 넘으면 전체 수를 실은 행도 없다
                return c.scalar(select(func.count()).select_from(self._stmt.subquery())), []
        totals = [row.pop("total") for row in rows]
        return (totals[0] if totals else 0), rows

    def every(self) -> Iterator[dict[str, Any]]:
        with self._connect() as c:
            if c.dialect.name == "postgresql":  # 커서로 읽으면 앞쪽 일부만 빨리 주는 계획을 고른다. 여기서는 끝까지 읽는다
                c.execute(text("SET LOCAL cursor_tuple_fraction = 1"))
            found = c.execute(self._stmt.order_by(*self._order), execution_options={"yield_per": 1000})
            yield from self._complete(c, map(dict, found.mappings()))


def _with_requests(c: Connection, rows: Iterable[dict[str, Any]], requester_id: str | None) -> list[dict[str, Any]]:
    rows = list(rows)
    key, shown = ("host_id", *VERSION_KEY), shown_requests({row["host_id"] for row in rows}, requester_id)
    found = {tuple(request[k] for k in key): request for request in c.execute(select(shown)).mappings()}
    for row in rows:
        request = found.get(tuple(row[k] for k in key))
        for column in ("request_id", "request_status", "batch_id"):
            row[column] = request[column] if request else None
        row["request_no"] = request_no(request["request_id"]) if request else None
    return rows


class SqlApprovalStatusMethods(SqlMethods, ApprovalStatusRepository):
    def unapproved_software(self, at: str, *, category: RequestableCategory | None, source: str | None, host: str | None, q: str,
                            sort: UnapprovedSort, direction: Direction) -> Rows:
        u = _unapproved(at).subquery("unapproved")
        software = [*_versions(u), u.c.category, u.c.product_name, u.c.publisher]
        hosts = func.count()
        stmt = select(*software, hosts.label("host_count")).group_by(*software)
        for column, value in ((u.c.category, category), (u.c.source, source), (u.c.host_id, host)):
            if value is not None:
                stmt = stmt.where(column == value)
        if q:
            stmt = stmt.where(_contains(q, u.c.name, u.c.product_name, u.c.publisher))
        return _SqlRows(self._conn, stmt, {"name": func.lower(u.c.name), "hosts": hosts}[sort], direction,
                        [func.lower(u.c.name), u.c.name, u.c.source, u.c.arch, u.c.version])

    def unapproved_installations(self, at: str, *, category: RequestableCategory | None, product: Mapping[str, str], host: str | None, q: str,
                                 sort: UnapprovedHostSort, direction: Direction) -> Rows:
        u, h = _unapproved(at).subquery("unapproved"), S.hosts
        stmt = select(u, h.c.hostname).select_from(u.join(h, h.c.host_id == u.c.host_id)).where(*(u.c[key] == value for key, value in product.items()))
        if category is not None:
            stmt = stmt.where(u.c.category == category)
        if host is not None:
            stmt = stmt.where(u.c.host_id == host)
        if q:
            stmt = stmt.where(_contains(q, h.c.hostname, u.c.host_id, u.c.name, u.c.product_name, u.c.publisher))
        return _SqlRows(self._conn, stmt, func.lower({"hostname": h.c.hostname, "name": u.c.name}[sort]), direction,
                        [h.c.hostname, u.c.host_id, func.lower(u.c.name), *_versions(u)])

    def expiring_approvals(self, at: str, until: str, *, host_ids: Collection[str] | None, host: str | None, q: str,
                           requester_id: str | None, include_request_state: bool, sort: ExpiringSort, direction: Direction) -> Rows:
        e = _expiring(at, until).subquery("expiring")
        stmt = select(e)
        if host_ids is not None:
            stmt = stmt.where(one_of(e.c.host_id, host_ids))
        if host is not None:
            stmt = stmt.where(e.c.host_id == host)
        if q:
            stmt = stmt.where(_contains(q, e.c.hostname, e.c.host_id, e.c.name, e.c.product_name, e.c.publisher))
        key = {"until": e.c.approval_until, "hostname": func.lower(e.c.hostname), "name": func.lower(e.c.name)}[sort]
        unique = [e.c.approval_until, e.c.hostname, e.c.host_id, *_versions(e)]
        if not include_request_state:
            return _SqlRows(self._conn, stmt, key, direction, unique)
        return _SqlRows(self._conn, stmt, key, direction, unique, lambda c, rows: _with_requests(c, rows, requester_id))

    def approval_counts(self, at: str, until: str) -> dict[str, Any]:
        u = _unapproved(at).cte("unapproved")
        versions = select(u.c.category, *_versions(u)).distinct().subquery()
        software = select(versions.c.category, func.count().label("software")).group_by(versions.c.category).subquery()
        hosts = select(u.c.category, func.count(distinct(u.c.host_id)).label("hosts")).group_by(u.c.category).subquery()
        with self._conn() as c:
            found = {row.category: {"software": row.software, "hosts": row.hosts} for row in c.execute(
                select(software.c.category, software.c.software, hosts.c.hosts).join(hosts, hosts.c.category == software.c.category))}
            expiring = c.scalar(select(func.count()).select_from(_expiring(at, until).subquery()))
        nothing = {"software": 0, "hosts": 0}
        return {"unapproved": found.get("business_app", nothing), "unclassified": found.get("needs_review", nothing), "expiring": expiring}
