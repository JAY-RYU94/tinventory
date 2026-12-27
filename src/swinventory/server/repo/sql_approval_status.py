"""승인 상태를 정하는 SQL 식. 서버 화면, 신청·승인 검사, 전체 목록이 같은 식을 쓴다."""
from __future__ import annotations

from collections import defaultdict
from itertools import batched
from typing import Any, Callable, Collection, ContextManager, Iterable, Iterator, Mapping, Sequence

from sqlalchemy import Connection, Select, String, and_, case, cast, distinct, exists, func, or_, select

from swinventory.common.versioning import version_key
from swinventory.server.repo import schema as S
from swinventory.server.repo.approval import OPEN_STATUSES, REQUESTABLE_CATEGORIES
from swinventory.server.repo.approval_status import (ApprovalStatusRepository, ExpiringSort, RequestableCategory, Rows,
                                                     UnapprovedHostSort, UnapprovedSort)
from swinventory.server.repo.software import Direction
from swinventory.server.repo.sql_base import SqlMethods
from swinventory.server.repo.sql_query import found_in, one_of, read_all, table_of

PRODUCT_KEY = ("source", "name", "arch")
VERSION_KEY = (*PRODUCT_KEY, "version")
_INSTALLED_KEY = ("host_id", *PRODUCT_KEY)
NOT_REQUESTED = dict.fromkeys(("request_id", "request_no", "request_status", "batch_id"))
UNCLASSIFIED = "needs_review"
_REPORTED_CATEGORIES = {"os": "os_package", "library": "development_dependency"}


def request_no(request_id: int) -> str:
    return f"SW-{request_id:06d}"


def matches(table: Any, target: Mapping[str, Any], keys: Sequence[str] = PRODUCT_KEY) -> Any:
    """table 의 행이 target(다른 표의 열 묶음이나 값 사전)과 같은 제품인지. 승인은 버전을 가리지 않는다."""
    return and_(*(table.c[key] == target[key] for key in keys))


def with_classification(packages: Any) -> Any:
    return packages.outerjoin(S.software_classifications, matches(S.software_classifications, packages.c, PRODUCT_KEY))


def reported_category(package_types: Iterable[str]) -> str:
    """관리자가 분류하지 않은 제품의 분류. 서버에 설치된 버전 가운데 하나라도 OS 패키지나 라이브러리면 그 분류다."""
    return next((_REPORTED_CATEGORIES[kind] for kind in sorted(package_types) if kind in _REPORTED_CATEGORIES), UNCLASSIFIED)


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
    return and_(approvals.c.state == "active", approvals.c.ended_at.is_(None), or_(approvals.c.valid_until.is_(None), approvals.c.valid_until > at))


def _last_end() -> Any:
    """묶은 승인들이 끝나는 시각. 하나라도 무기한이면 NULL 이다(max 는 NULL 을 세지 않는다)."""
    until = S.software_approvals.c.valid_until
    return case((func.count() > func.count(until), None), else_=func.max(until))


def approved(target: Mapping[str, Any], at: str) -> Any:
    approvals = S.software_approvals
    return exists(select(approvals.c.id).where(approvals.c.host_id == target["host_id"], matches(approvals, target),
                                               unexpired(at), approvals.c.valid_from <= at))


def approved_until(target: Mapping[str, Any], at: str) -> Any:
    """승인이 끝나는 시각. 이어서 시작할 갱신까지 본다. 무기한이거나 유효한 승인이 없으면 NULL."""
    approvals = S.software_approvals
    return select(_last_end()).where(approvals.c.host_id == target["host_id"], matches(approvals, target),
                                                           unexpired(at)).scalar_subquery()


def shown_requests(c: Connection, host_ids: Collection[str], requester_id: str | None) -> dict[tuple[str, ...], dict[str, Any]]:
    """서버의 제품(host_id·source·name·arch)마다 보여 줄 신청 하나. 진행 중인 신청이 있으면 그것을, 없으면 가장 최근에 낸 신청을 고른다.

    requester_id 를 주면 그 사람의 신청만 본다. 설치와는 파이썬에서 잇는다. SQL 로 이으면 PostgreSQL 이 갓 등록한 서버의 설치를 한 줄로 어림해,
    설치마다 신청을 처음부터 훑는다.
    """
    requests, targets, items = S.software_requests, S.software_request_hosts, S.software_request_batch_items
    product = [targets.c.host_id, *(requests.c[key] for key in PRODUCT_KEY)]
    rank = func.row_number().over(partition_by=product, order_by=[case((requests.c.status.in_(OPEN_STATUSES), 0), else_=1),
                                                                 requests.c.created_at.desc(), requests.c.id.desc()])
    ranked = (select(*product, requests.c.id.label("request_id"), requests.c.status.label("request_status"), items.c.batch_id, rank.label("rank"))
              .select_from(requests.join(targets, targets.c.request_id == requests.c.id).join(items, items.c.request_id == requests.c.id)))
    if requester_id is None:
        ranked = ranked.where(one_of(targets.c.host_id, host_ids))
    else:  # 형을 바꿔 견주면 색인을 쓰지 않는다. 바꾸지 않으면 SQLite 가 (request_id, host_id) 색인에서 그 사람의 신청마다 서버를 모두 찾아본다
        ranked = ranked.where(requests.c.requester_id == requester_id, one_of(cast(targets.c.host_id, String), host_ids))
    ranked = ranked.subquery()
    return {tuple(row[key] for key in _INSTALLED_KEY): {"request_id": row["request_id"], "request_no": request_no(row["request_id"]),
                                                        "request_status": row["request_status"], "batch_id": row["batch_id"]}
            for row in c.execute(select(ranked).where(ranked.c.rank == 1)).mappings()}


def _versions(table: Any) -> list[Any]:
    return [table.c[key] for key in VERSION_KEY]


def _product(table: Any) -> list[Any]:
    return [table.c[key] for key in PRODUCT_KEY]


def _described(packages: Any) -> list[Any]:
    known = S.software_classifications.c
    return [effective_category(packages).label("category"), func.coalesce(known.product_name, "").label("product_name"),
            func.coalesce(known.publisher, "").label("publisher")]


def _needs_approval(packages: Any) -> Any:
    return and_(effective_category(packages).in_(REQUESTABLE_CATEGORIES), ~centrally_allowed(packages.c))


_Complete = Callable[[Connection, Iterable[dict[str, Any]]], Iterable[dict[str, Any]]]


class SqlRows(Rows):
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
            yield from self._complete(c, read_all(c, self._stmt.order_by(*self._order)))


def _with_requests(c: Connection, rows: Iterable[dict[str, Any]], requester_id: str | None) -> Iterator[dict[str, Any]]:
    """서버의 제품마다 보여 줄 신청. CSV 는 전체를 내보내므로 행을 모두 들고 있지 않고, 신청은 그 서버가 처음 나올 때 한 번만 읽는다.
    적게 모아 볼수록 처음 나온 서버의 신청을 읽는 문장이 많아진다."""
    requests: dict[tuple[str, ...], dict[str, Any]] = {}
    read: set[str] = set()
    for part in batched(rows, 5_000):
        if new := {row["host_id"] for row in part} - read:
            requests |= shown_requests(c, new, requester_id)
            read |= new
        for row in part:
            yield {**row, **requests.get(tuple(row[key] for key in _INSTALLED_KEY), NOT_REQUESTED)}


def _with_versions(c: Connection, rows: Iterable[dict[str, Any]]) -> Iterator[dict[str, Any]]:
    """서버의 제품마다 지금 설치된 버전들. CSV 는 전체를 내보내므로 조금씩 읽는다."""
    p, key = S.installed_packages, _INSTALLED_KEY
    for part in batched(rows, 500):
        installed: dict[tuple, list[str]] = defaultdict(list)
        listed = table_of(c, "listed", dict.fromkeys(key, String), [[row[name] for name in key] for row in part])
        for *product, version in c.execute(select(*(p.c[name] for name in key), p.c.version).join_from(listed, p, matches(p, listed.c, key))):
            installed[tuple(product)].append(version)
        for row in part:
            yield {**row, "versions": sorted(installed[tuple(row[name] for name in key)], key=version_key)}


class SqlApprovalStatusMethods(SqlMethods, ApprovalStatusRepository):
    def _unapproved(self, at: str) -> Select:
        """서버 화면에 not_active·classification_required 로 나오는 설치."""
        p = S.installed_packages
        return (select(p.c.host_id, *_versions(p), *_described(p)).select_from(with_classification(p))
                .where(self._seen(p.c.host_id), _needs_approval(p), ~approved(p.c, at)))

    def _expiring(self, at: str, until: str) -> Select:
        p, a, h = S.installed_packages, S.software_approvals, S.hosts
        end = func.max(a.c.valid_until)  # 갱신을 승인했으면 그 갱신이 끝나는 시각이다
        endless = func.count() > func.count(a.c.valid_until)
        # 묶은 뒤에는 PostgreSQL 이 몇 행만 남는 것으로 어림해, 다른 표를 조인하면 행마다 끝까지 훑기도 한다.
        # 그래서 서버는 묶기 전에 조인하고, 설치된 제품은 조인하지 않고 하나씩 찾는다.
        kind = func.max(case((p.c.package_type.in_(tuple(_REPORTED_CATEGORIES)), p.c.package_type), else_=""))
        installed = select(kind).where(p.c.host_id == a.c.host_id, matches(p, a.c)).scalar_subquery()
        place = [a.c.host_id, h.c.hostname, *_product(a)]
        ending = (select(*place, installed.label("package_type"), end.label("approval_until")).join_from(a, h, h.c.host_id == a.c.host_id)
                  .where(self._seen(a.c.host_id), unexpired(at)).group_by(*place).having(end <= until, ~endless).subquery("ending"))
        return (select(ending.c.host_id, ending.c.hostname, *_product(ending), *_described(ending), ending.c.approval_until)
                .select_from(with_classification(ending)).where(ending.c.package_type.is_not(None), _needs_approval(ending)))

    def unapproved_software(self, at: str, *, category: RequestableCategory | None, source: str | None, host: str | None, q: str,
                            sort: UnapprovedSort, direction: Direction) -> Rows:
        u = self._unapproved(at).subquery("unapproved")
        software = [*_product(u), u.c.category, u.c.product_name, u.c.publisher]
        hosts = func.count(distinct(u.c.host_id))
        versions = func.count(distinct(u.c.version))
        stmt = select(*software, hosts.label("host_count"), versions.label("version_count"),
                      case((versions == 1, func.min(u.c.version))).label("version")).group_by(*software)
        for column, value in ((u.c.category, category), (u.c.source, source), (u.c.host_id, host)):
            if value is not None:
                stmt = stmt.where(column == value)
        if q:
            stmt = stmt.where(found_in(q, u.c.name, u.c.product_name, u.c.publisher))
        return SqlRows(self._conn, stmt, {"name": func.lower(u.c.name), "hosts": hosts}[sort], direction,
                        [func.lower(u.c.name), u.c.name, u.c.source, u.c.arch, u.c.category])

    def unapproved_installations(self, at: str, *, category: RequestableCategory | None, product: Mapping[str, str], host: str | None, q: str,
                                 sort: UnapprovedHostSort, direction: Direction) -> Rows:
        u, h = self._unapproved(at).subquery("unapproved"), S.hosts
        software = [u.c.host_id, *_product(u), u.c.category, u.c.product_name, u.c.publisher]
        stmt = (select(*software, h.c.hostname).distinct().select_from(u.join(h, h.c.host_id == u.c.host_id))
                .where(*(u.c[key] == value for key, value in product.items())))
        if category is not None:
            stmt = stmt.where(u.c.category == category)
        if host is not None:
            stmt = stmt.where(u.c.host_id == host)
        if q:
            stmt = stmt.where(found_in(q, h.c.hostname, u.c.name, u.c.product_name, u.c.publisher, number=u.c.host_id))
        found = stmt.subquery("found")
        return SqlRows(self._snapshot, select(found), func.lower({"hostname": found.c.hostname, "name": found.c.name}[sort]), direction,
                        [found.c.hostname, found.c.host_id, func.lower(found.c.name), *_product(found)], _with_versions)

    def expiring_approvals(self, at: str, until: str, *, host: str | None, q: str,
                           requester_id: str | None, include_request_state: bool, sort: ExpiringSort, direction: Direction) -> Rows:
        e = self._expiring(at, until).subquery("expiring")
        stmt = select(e)
        if host is not None:
            stmt = stmt.where(e.c.host_id == host)
        if q:
            stmt = stmt.where(found_in(q, e.c.hostname, e.c.name, e.c.product_name, e.c.publisher, number=e.c.host_id))
        key = {"until": e.c.approval_until, "hostname": func.lower(e.c.hostname), "name": func.lower(e.c.name)}[sort]
        unique = [e.c.approval_until, e.c.hostname, e.c.host_id, *_product(e)]
        if not include_request_state:
            return SqlRows(self._snapshot, stmt, key, direction, unique, _with_versions)
        return SqlRows(self._snapshot, stmt, key, direction, unique, lambda c, rows: _with_requests(c, _with_versions(c, rows), requester_id))

    def approval_counts(self, at: str, until: str) -> dict[str, Any]:
        u = self._unapproved(at).cte("unapproved")
        products = select(u.c.category, *_product(u)).distinct().subquery()
        software = select(products.c.category, func.count().label("software")).group_by(products.c.category).subquery()
        hosts = select(u.c.category, func.count(distinct(u.c.host_id)).label("hosts")).group_by(u.c.category).subquery()
        with self._snapshot() as c:
            found = {row.category: {"software": row.software, "hosts": row.hosts} for row in c.execute(
                select(software.c.category, software.c.software, hosts.c.hosts).join(hosts, hosts.c.category == software.c.category))}
            expiring = c.scalar(select(func.count()).select_from(self._expiring(at, until).subquery()))
        nothing = {"software": 0, "hosts": 0}
        return {"unapproved": found.get("business_app", nothing), "unclassified": found.get("needs_review", nothing), "expiring": expiring}
