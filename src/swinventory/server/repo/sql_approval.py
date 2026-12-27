"""분류·사용 승인 SQL. 인벤토리 저장소의 연결과 트랜잭션을 재사용한다."""
from __future__ import annotations

import json
import re
from collections import defaultdict
from typing import Any, Collection, Iterable, Mapping, Sequence

from sqlalchemy import (ColumnElement, Connection, Integer, String, and_, case, cast, delete, distinct, exists, func, insert, or_, select, true,
                        update)

from swinventory.server.repo import schema as S
from swinventory.server.repo.approval import (OPEN_STATUSES, REQUESTABLE_CATEGORIES, ApprovalTarget, NewBatch, PreapprovalSort, ProductSort,
                                              SoftwareApprovalRepository)
from swinventory.server.repo.errors import ConflictError
from swinventory.server.repo.software import Direction
from swinventory.server.repo.sql_approval_status import (NOT_REQUESTED, PRODUCT_KEY, SqlRows, approved, approved_until,
                                                         centrally_allowed, effective_category, matches, reported_category, request_no,
                                                         shown_requests, unexpired, with_classification)
from swinventory.server.repo.sql_base import SqlMethods
from swinventory.server.repo.sql_impact import Impacts, batch_impact
from swinventory.server.repo.sql_query import among, escape_like, one_of, table_of
from swinventory.server.repo.sql_version_policy import apply_version_policies, set_version_policy, version_policy

HOST_DELETED = "대상 서버가 삭제되었습니다."
SERVER_ACTOR = "서버"  # 사람이 아니라 서버가 바꾼 이력의 행위자 이름
_MAX_ID = 2**31 - 1
_REPORTED_KEY = (*PRODUCT_KEY, "package_type")  # 서버마다 유형을 다르게 보고한 제품은 유형마다 한 행이다
_REPORTED_EVIDENCE = {"os": "에이전트 수집: OS 패키지", "library": "에이전트 수집: 프로젝트 의존성", "application": "에이전트 수집: 설치형 애플리케이션"}


def _hostname(host: Any) -> Any:
    """현재 이름, 지운 호스트면 지울 때의 이름. 쿼리에 S.deleted_hosts 를 외부 조인해 둔다."""
    return func.coalesce(host.c.hostname, S.deleted_hosts.c.hostname, "")


def _numbered(needle: str, prefix: str) -> int:
    """SW-000123 처럼 화면에 보이는 번호가 가리키는 행. 번호가 아니거나 있을 수 없는 번호면 어느 행도 아니다."""
    number = re.fullmatch(rf"{prefix}-([0-9]{{1,20}})", needle)
    return int(number[1]) if number and int(number[1]) <= _MAX_ID else -1


class SqlApprovalMethods(SqlMethods, SoftwareApprovalRepository):
    """인벤토리 저장소의 기존 트랜잭션 안에서 조회하고 쓴다."""

    def _requested(self, host_id: ColumnElement[str]) -> ColumnElement[bool]:
        """볼 수 있는 서버의 신청인가. 지운 서버의 신청은 낸 사람이 결과를 알 수 있게 남긴다."""
        known = S.hosts.alias("known_host")  # 바깥 쿼리의 hosts 와 다른 것이다
        return true() if self._visible is None else or_(self._seen(host_id), ~exists().where(known.c.host_id == host_id))

    def _request_seen(self, request_id: ColumnElement[int]) -> ColumnElement[bool]:
        target = S.software_request_hosts.alias("requested_host")
        return true() if self._visible is None else ~exists().where(target.c.request_id == request_id, ~self._requested(target.c.host_id))

    def list_software_preapprovals(self, q: str, *, sort: PreapprovalSort, direction: Direction,
                                   offset: int, limit: int) -> tuple[int, list[dict[str, Any]]]:
        rules = S.software_preapprovals
        # 버전마다 등록하던 때의 규칙이 여럿이어도 제품 하나로 보인다. 해제도 함께 한다.
        latest = select(func.max(rules.c.id)).where(rules.c.revoked_at.is_(None)).group_by(*(rules.c[key] for key in PRODUCT_KEY))
        stmt = select(rules.c.id, rules.c.name, rules.c.source, rules.c.arch,
            rules.c.registered_at, S.users.c.username.label("registered_by_name")).select_from(
                rules.join(S.users, rules.c.registered_by == S.users.c.id)).where(rules.c.id.in_(latest))
        if q:
            pattern = f"%{escape_like(q)}%"
            stmt = stmt.where(or_(*(col.ilike(pattern, escape="\\") for col in (rules.c.name, rules.c.source, rules.c.arch))))
        name = func.lower(rules.c.name)
        key = {"name": name, "source": rules.c.source, "arch": rules.c.arch, "registered_by": func.lower(S.users.c.username),
               "registered_at": rules.c.registered_at}[sort]
        with self._conn() as c:
            total = c.scalar(select(func.count()).select_from(stmt.subquery()))
            rows = c.execute(stmt.order_by(key.desc() if direction == "desc" else key.asc(), name, rules.c.id).offset(offset).limit(limit)).mappings()
            return total, [dict(row) for row in rows]

    def register_software_preapproval(self, item: dict[str, str], actor_id: str, at: str) -> int:
        with self.transaction(), self._conn(write=True) as c:
            if c.scalar(select(centrally_allowed(item))):
                raise ConflictError("software already preapproved")
            result = c.execute(insert(S.software_preapprovals).values(**item, version="", registered_by=actor_id, registered_at=at))
            return int(result.inserted_primary_key[0])

    def revoke_software_preapproval(self, rule_id: int, actor_id: str, at: str) -> dict[str, Any] | None:
        rules = S.software_preapprovals
        with self.transaction(), self._conn(write=True) as c:
            product = c.execute(select(*(rules.c[key] for key in PRODUCT_KEY)).where(
                rules.c.id == rule_id, rules.c.revoked_at.is_(None))).mappings().first()
            if product is None:
                return None
            c.execute(update(rules).where(matches(rules, product), rules.c.revoked_at.is_(None)).values(revoked_by=actor_id, revoked_at=at))
            return dict(product)

    def list_software_products(self, q: str, category: str | None, *, sort: ProductSort, direction: Direction,
                               offset: int, limit: int) -> tuple[int, list[dict[str, Any]]]:
        p, m = S.installed_packages, S.software_classifications
        kind = [p.c[key] for key in _REPORTED_KEY]
        reported = select(*kind, func.count().label("installs")).where(self._seen(p.c.host_id)).group_by(*kind)
        if q:
            reported = reported.where(func.lower(p.c.name).like(f"%{escape_like(q.lower())}%", escape="\\"))
        r = reported.subquery("reported")
        cat = effective_category(r)
        evidence = case(_REPORTED_EVIDENCE, value=r.c.package_type, else_="")
        stmt = select(r.c.source, r.c.name, r.c.arch, r.c.package_type, cat.label("category"),
                      func.coalesce(m.c.product_name, "").label("product_name"), func.coalesce(m.c.publisher, "").label("publisher"),
                      func.coalesce(m.c.evidence, evidence).label("classification_evidence"),
                      m.c.updated_by, m.c.updated_at, m.c.revision, r.c.installs.label("install_count"),
                      centrally_allowed(r.c).label("centrally_allowed")).select_from(with_classification(r))
        if category:
            stmt = stmt.where(cat == category)
        shown = func.lower(func.coalesce(func.nullif(m.c.product_name, ""), r.c.name))
        key = {"name": shown, "category": cat, "installs": r.c.installs}[sort]
        return SqlRows(self._snapshot, stmt, key, direction, [shown, r.c.name, r.c.source, r.c.arch, r.c.package_type],
                       self._with_spread).page(offset, limit)

    def _with_spread(self, c: Connection, rows: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
        """제품마다 설치된 서버와 버전의 수를 더한다. 중복을 빼고 세려면 설치를 모두 정렬해야 해서, 보여 줄 제품만 센다."""
        rows, p = list(rows), S.installed_packages
        listed = table_of(c, "listed", dict.fromkeys(_REPORTED_KEY, String), [[row[key] for key in _REPORTED_KEY] for row in rows])
        kind = [p.c[key] for key in _REPORTED_KEY]
        counted = {tuple(found[:-2]): found[-2:] for found in c.execute(
            select(*kind, func.count(distinct(p.c.host_id)), func.count(distinct(p.c.version)))
            .select_from(listed.join(p, matches(p, listed.c, _REPORTED_KEY))).where(self._seen(p.c.host_id)).group_by(*kind))} if rows else {}
        for row in rows:
            row["host_count"], row["version_count"] = counted[tuple(row[key] for key in _REPORTED_KEY)]
            row["centrally_allowed"] = bool(row["centrally_allowed"])
        return apply_version_policies(c, rows)

    def host_software_summary(self, host_id: str, at: str, *, requester_id: str | None = None,
                              include_request_state: bool = False) -> list[dict[str, Any]]:
        """호스트의 현재 설치를 정확한 제품·버전 단위 승인/영향 상태로 투영한다."""
        p = S.installed_packages
        category = effective_category(p)
        values = [p.c.source, p.c.name, p.c.arch, p.c.version, p.c.source_name, p.c.source_version, p.c.package_type.label("package_type"),
                  p.c.dependency_scope.label("dependency_scope"), category.label("category"),
                  func.coalesce(S.software_classifications.c.product_name, "").label("product_name"),
                  func.coalesce(S.software_classifications.c.publisher, "").label("publisher"),
                  centrally_allowed(p.c).label("centrally_allowed"),
                  case((approved(p.c, at), "active"), (category == "business_app", "not_active"),
                       (category.in_(("os_package", "development_dependency")), "not_required"),
                       else_="classification_required").label("approval_status"),
                  approved_until(p.c, at).label("approval_until")]
        stmt = select(*values).select_from(with_classification(p)).where(p.c.host_id == host_id, self._seen(p.c.host_id))
        with self._snapshot() as conn:
            rows = apply_version_policies(conn, map(dict, conn.execute(stmt).mappings()))
            impacts = Impacts(conn).installed_on(host_id, rows)
            requests = shown_requests(conn, [host_id], requester_id) if include_request_state else {}
        for row, impact in zip(rows, impacts):
            row.update(impact_status=impact.status, impact_cve_count=impact.cve_count, unassessed_reason=impact.unassessed)
            if row["centrally_allowed"]:
                row["approval_status"] = "active"
            if include_request_state:
                row.update(requests.get((host_id, *(row[key] for key in PRODUCT_KEY)), NOT_REQUESTED))
        rows.sort(key=lambda row: (row["name"].casefold(), row["source"], row["arch"], row["version"]))
        return rows

    def get_software_classification(self, source: str, name: str, arch: str) -> dict[str, Any] | None:
        table, product = S.software_classifications, {"source": source, "name": name, "arch": arch}
        with self._conn() as c:
            row = c.execute(select(table).where(matches(table, product, PRODUCT_KEY))).mappings().first()
            return dict(row) if row else None

    def set_software_classification(self, source: str, name: str, arch: str, values: dict[str, Any],
                                    actor_id: str, at: str, expected_revision: int | None) -> dict[str, Any]:
        t, p, ev = S.software_classifications, S.installed_packages, S.software_classification_events
        with self.transaction(), self._conn(write=True) as c:
            if c.execute(select(p.c.host_id).where(and_(p.c.source == source, p.c.name == name,
                                                         p.c.arch == arch)).limit(1)).first() is None:
                raise KeyError("software product not found")
            current = c.execute(select(t).where(and_(t.c.source == source, t.c.name == name,
                                                      t.c.arch == arch))).mappings().first()
            if current is None:
                if expected_revision is not None:
                    raise ConflictError("software classification changed")
                revision = 1
                c.execute(insert(t).values(source=source, name=name, arch=arch, **values,
                                           updated_by=actor_id, updated_at=at, revision=revision))
                old_category = None
            else:
                if expected_revision is None or current["revision"] != expected_revision:
                    raise ConflictError("software classification changed")
                revision = expected_revision + 1
                result = c.execute(update(t).where(and_(t.c.source == source, t.c.name == name, t.c.arch == arch,
                                                        t.c.revision == expected_revision)).values(
                    **values, updated_by=actor_id, updated_at=at, revision=revision))
                if result.rowcount != 1:
                    raise ConflictError("software classification changed")
                old_category = current["category"]
            c.execute(insert(ev).values(source=source, name=name, arch=arch, old_category=old_category,
                new_category=values["category"], evidence=values["evidence"], changed_by=actor_id, changed_at=at))
            return {"source": source, "name": name, "arch": arch, **values,
                    "updated_by": actor_id, "updated_at": at, "revision": revision}

    def software_classification_history(self, source: str, name: str, arch: str) -> list[dict[str, Any]]:
        e, u = S.software_classification_events, S.users
        stmt = (select(e, u.c.username.label("changed_by_name")).select_from(e.join(u, e.c.changed_by == u.c.id))
                .where(and_(e.c.source == source, e.c.name == name, e.c.arch == arch)).order_by(e.c.id.desc()))
        with self._conn() as c:
            return [dict(r) for r in c.execute(stmt).mappings()]

    def get_software_request_scope(self, user_id: str) -> list[str]:
        t = S.software_request_host_scopes
        with self._conn() as c:
            return [r[0] for r in c.execute(select(t.c.host_id).where(t.c.user_id == user_id).order_by(t.c.host_id))]

    def replace_software_request_scope(self, user_id: str, host_ids: list[str], actor_id: str, at: str) -> None:
        t, events = S.software_request_host_scopes, S.software_request_scope_events
        with self.transaction(), self._conn(write=True) as c:
            self._lock_hosts(c, host_ids)
            old = [r[0] for r in c.execute(select(t.c.host_id).where(t.c.user_id == user_id).order_by(t.c.host_id).with_for_update())]
            c.execute(delete(t).where(t.c.user_id == user_id))
            if host_ids:
                c.execute(insert(t), [dict(user_id=user_id, host_id=h, granted_by=actor_id, granted_at=at) for h in host_ids])
            if set(old) != set(host_ids):  # DB 의 정렬은 파이썬과 다를 수 있다
                c.execute(insert(events).values(user_id=user_id, actor_id=actor_id,
                    old_host_ids=json.dumps(old), new_host_ids=json.dumps(sorted(host_ids)), occurred_at=at))

    def software_request_scope_history(self, user_id: str) -> list[dict[str, Any]]:
        e = S.software_request_scope_events
        actor = S.users.alias("actor")
        stmt = (select(e, func.coalesce(actor.c.username, SERVER_ACTOR).label("actor_name")).select_from(
            e.outerjoin(actor, actor.c.id == e.c.actor_id)).where(e.c.user_id == user_id).order_by(e.c.id.desc()))
        with self._conn() as c:
            rows = c.execute(stmt).mappings().all()
            return [{**dict(row), "old_host_ids": json.loads(row["old_host_ids"]),
                     "new_host_ids": json.loads(row["new_host_ids"])} for row in rows]

    def lock_hosts(self, host_ids: Collection[str]) -> None:
        with self._conn(write=True) as c:
            self._lock_hosts(c, host_ids)

    def open_software_requests(self, host_ids: Collection[str], requester_id: str) -> set[tuple[str, str, str, str]]:
        requests, targets = S.software_requests, S.software_request_hosts
        with self._conn() as c:
            return {tuple(row) for row in c.execute(
                select(targets.c.host_id, *(requests.c[key] for key in PRODUCT_KEY)).join_from(requests, targets, targets.c.request_id == requests.c.id)
                .where(one_of(targets.c.host_id, host_ids), requests.c.requester_id == requester_id, requests.c.status.in_(OPEN_STATUSES)))}

    def create_software_request_batches(self, batches: Sequence[NewBatch], requester_id: str, at: str) -> list[int]:
        requests, classification = S.software_requests, S.software_classifications
        with self.transaction(), self._conn(write=True) as c:
            def add(table, rows) -> list[int]:
                """번호를 준 순서대로 돌려준다. 여러 행을 한 문장으로 넣는다."""
                return list(c.scalars(insert(table).returning(table.c.id, sort_by_parameter_order=True), rows))

            batch_ids = add(S.software_request_batches, [dict(requester_id=requester_id, host_id=batch.host_id, purpose=batch.purpose,
                                                              created_at=at) for batch in batches])
            wanted = table_of(c, "wanted", dict.fromkeys(PRODUCT_KEY, String),
                              {tuple(product[key] for key in PRODUCT_KEY) for batch in batches for product in batch.products})
            known = {tuple(row[:-1]): row[-1] for row in c.execute(
                select(*(wanted.c[key] for key in PRODUCT_KEY), classification.c.product_name)
                .join_from(wanted, classification, matches(classification, wanted.c)))}
            chosen = [(batch, batch_id, order, product) for batch, batch_id in zip(batches, batch_ids) for order, product in enumerate(batch.products)]
            request_ids = add(requests, [dict(
                **product, requester_id=requester_id, product_name=known.get(tuple(product[key] for key in PRODUCT_KEY)) or product["name"],
                purpose=batch.purpose, status="submitted", decision_reason="", revision=1, created_at=at, updated_at=at) for batch, _, _, product in chosen])
            c.execute(insert(S.software_request_hosts), [dict(request_id=request_id, host_id=batch.host_id)
                                                         for request_id, (batch, *_) in zip(request_ids, chosen)])
            c.execute(insert(S.software_request_batch_items), [dict(batch_id=batch_id, request_id=request_id, item_order=order)
                                                               for request_id, (_, batch_id, order, _) in zip(request_ids, chosen)])
            c.execute(insert(S.software_request_events), [dict(
                request_id=request_id, actor_id=requester_id, action="submit", from_status=None, to_status="submitted", reason="",
                detail=json.dumps({"host_ids": [batch.host_id], "batch_id": batch_id}, sort_keys=True), revision=1, occurred_at=at)
                for request_id, (batch, batch_id, _, _) in zip(request_ids, chosen)])
            return batch_ids

    def software_request_installations(self, at: str, requester_id: str) -> list[dict[str, Any]]:
        p, h = S.installed_packages, S.hosts
        known, category = S.software_classifications.c, effective_category(p)
        allowed = centrally_allowed(p.c)
        stmt = (select(p.c.host_id, h.c.hostname, p.c.source, p.c.name, p.c.arch, p.c.version, category.label("category"),
                       func.coalesce(known.product_name, "").label("product_name"), allowed.label("centrally_allowed"),
                       case((or_(allowed, approved(p.c, at)), "active"), (category == "business_app", "not_active"),
                            else_="classification_required").label("approval_status"),
                       approved_until(p.c, at).label("approval_until"))
                .select_from(with_classification(p).join(h, h.c.host_id == p.c.host_id))
                .where(self._seen(p.c.host_id), category.in_(REQUESTABLE_CATEGORIES)))
        with self.snapshot(), self._conn() as c:
            rows = [dict(row) for row in c.execute(stmt).mappings()]
            apply_version_policies(c, rows)
            # 하위 쿼리로 찾으면 SQLite 는 설치 한 줄마다 그 사람의 신청을 모두 훑는다
            waiting = self.open_software_requests({row["host_id"] for row in rows}, requester_id)
        for row in rows:
            row["has_pending"] = (row["host_id"], *(row[key] for key in PRODUCT_KEY)) in waiting
        rows.sort(key=lambda row: (row["name"].casefold(), row["source"], row["arch"], row["hostname"].casefold(), row["host_id"], row["version"]))
        return rows

    def software_version_policy(self, product: Mapping[str, str]) -> dict[str, Any] | None:
        with self._conn() as c:
            return version_policy(c, product)

    def set_software_version_policy(self, product: Mapping[str, str], minimum_versions: Sequence[str], blocked_versions: Sequence[str],
                                    actor_id: str, at: str, expected_revision: int | None) -> dict[str, Any]:
        with self.transaction(), self._conn(write=True) as c:
            return set_version_policy(c, product, {"minimum_versions": list(minimum_versions), "blocked_versions": list(blocked_versions)},
                                      actor_id, at, expected_revision)

    def list_software_request_batches(self, *, requester_id: str | None, scope: str,
                                      status: str | None, host_id: str | None,
                                      security_impact: str | None, q: str,
                                      overdue_before: str | None, assignee_id: str | None,
                                      sort: str | None, direction: str,
                                      offset: int, limit: int) -> tuple[int, list[dict[str, Any]]]:
        b, bi, r = S.software_request_batches, S.software_request_batch_items, S.software_requests.alias("batch_request")
        requester, host, gone = S.users.alias("batch_requester"), S.hosts.alias("batch_host"), S.deleted_hosts
        hostname = _hostname(host)
        of_batch, of_item = bi.c.batch_id == b.c.id, r.c.id == bi.c.request_id
        batch_filters = [self._requested(b.c.host_id)]
        if requester_id:
            batch_filters.append(b.c.requester_id == requester_id)
        if host_id:
            batch_filters.append(b.c.host_id == host_id)
        child, child_filters = b.outerjoin(bi, of_batch).outerjoin(r, of_item), []  # 신청이 없는 묶음도 남긴다
        if assignee_id:
            child_filters.append(r.c.assignee_id == assignee_id)
        if status:
            child_filters.append(r.c.status == status)
        if scope == "pending":
            child_filters.append(r.c.status.in_(("submitted", "reviewing")))
        elif scope == "assigned":
            child_filters.append(r.c.assignee_id.is_not(None))
        elif scope == "overdue" and overdue_before:
            child_filters.extend((r.c.due_at.is_not(None), r.c.due_at < overdue_before,
                r.c.status.in_(("submitted", "reviewing", "needs_changes"))))
        status_values = ("submitted", "reviewing", "needs_changes", "approved", "rejected", "withdrawn")
        needle = q.strip().lower()
        pattern = f"%{escape_like(needle)}%"
        named = or_(r.c.id == _numbered(needle, "sw"), func.lower(r.c.name).like(pattern, escape="\\"), func.lower(r.c.product_name).like(pattern, escape="\\"))
        with self._snapshot() as c:
            if security_impact:  # 다른 조건으로 고른 신청만 판정한다. 담당자가 다른 사람의 신청을 판정하는 동안 기다리지 않게 한다
                chosen = select(r.c.id).select_from(b.join(bi, of_batch).join(r, of_item)).where(*batch_filters, *child_filters)
                judged = table_of(c, "judged", {"request_id": Integer}, ((request_id,) for request_id, impact in Impacts(c).requests(chosen).items()
                                                                        if impact.status == security_impact))
                child, is_judged = among(c, child, r.c.id, judged)
                child_filters.append(is_judged)
                # 묶음의 조건은 다시 걸지 않고 판정이 맞는 신청이 든 묶음에서 시작한다. 걸면 PostgreSQL 이 통계에 없는 신청자의 묶음을 하나로 어림해
                # 묶음마다 판정한 신청을 처음부터 훑는다
                held = bi.alias("held")
                batch_filters = [b.c.id.in_(select(held.c.batch_id).join(judged, judged.c.request_id == held.c.request_id))]
            # 상태마다의 수와 조건에 맞는 신청의 수를 한 번에 모아 센다. 묶음마다 하위 질의로 세거나 찾으면 두 DB 모두 그때마다 신청을 처음부터 훑기도 한다.
            # 고른 묶음에서 시작해 세고 이름은 센 결과에 잇는다. 따로 센 결과를 묶음에 이으면 PostgreSQL 이 묶음을 하나로 어림했을 때(통계를 낸 뒤 처음 신청한 사람) 묶음마다 다시 센다
            counted = (select(b.c.id, b.c.host_id, b.c.requester_id, b.c.created_at, func.count(r.c.id).label("item_count"),
                              func.min(r.c.due_at).filter(r.c.status.in_(OPEN_STATUSES)).label("due_at"),
                              *[func.count().filter(r.c.status == state).label(state) for state in status_values],
                              func.count().filter(*child_filters).label("chosen"), func.count().filter(*child_filters, named).label("named"))
                       .select_from(child).where(*batch_filters).group_by(b.c.id).subquery())
            batch = counted.c
            pending_count = batch.submitted + batch.reviewing
            batch_status = case(*((batch[state] == batch.item_count, state) for state in status_values), else_="mixed")
            # 신청자는 늘 있지만 바깥 조인으로 잇는다. 안쪽 조인이면 PostgreSQL 이 사용자마다 신청을 처음부터 훑는 순서를 고르기도 한다
            stmt = (select(batch.id, batch.host_id, hostname.label("hostname"), host.c.last_seen, host.c.host_id.is_(None).label("deleted"),
                           batch.requester_id, requester.c.username.label("requester_name"), batch.created_at,
                           batch.item_count, pending_count.label("pending_count"), (pending_count + batch.needs_changes).label("open_count"),
                           (batch.approved + batch.rejected + batch.withdrawn).label("terminal_count"), batch.due_at,
                           batch_status.label("status"), *[batch[state].label(f"status_{state}") for state in status_values])
                    .select_from(counted.outerjoin(requester, requester.c.id == batch.requester_id)
                        .outerjoin(host, host.c.host_id == batch.host_id).outerjoin(gone, gone.c.host_id == batch.host_id)))
            if child_filters:
                stmt = stmt.where(batch.chosen > 0)
            if needle:
                stmt = stmt.where(or_(batch.id == _numbered(needle, "swb"), func.lower(hostname).like(pattern, escape="\\"),
                                      func.lower(requester.c.username).like(pattern, escape="\\"), batch.named > 0))
            count_stmt = select(func.count()).select_from(stmt.order_by(None).subquery())
            pending_order = case((pending_count > 0, 0), else_=1)
            if sort is None:
                ordering = [pending_order.asc(), batch.due_at.asc().nulls_last(), batch.created_at.desc(), batch.id.desc()]
            else:
                keys = {"host": func.lower(hostname), "requester": func.lower(requester.c.username),
                        "status": batch_status, "due": batch.due_at, "batch_no": batch.id}
                key = keys[sort]
                ordered = key.asc() if direction == "asc" else key.desc()
                ordering = [pending_order.asc(), ordered.nulls_last(), batch.created_at.desc(), batch.id.desc()]
            total = int(c.execute(count_stmt).scalar_one())
            rows = c.execute(stmt.order_by(*ordering).offset(offset).limit(limit)).mappings().all()
            ids = [row["id"] for row in rows]
            impacts = Impacts(c).batches(ids)
            purposes = {row.id: row.purpose for row in c.execute(select(b.c.id, b.c.purpose).where(b.c.id.in_(ids)))}  # 길 수 있어 보일 묶음의 것만 읽는다
            child_assignees: dict[int, set[str]] = defaultdict(set)
            if ids:
                assignee = S.users.alias("batch_assignee")
                assignee_rows = c.execute(select(bi.c.batch_id, assignee.c.username).select_from(
                    bi.join(S.software_requests, S.software_requests.c.id == bi.c.request_id)
                    .join(assignee, assignee.c.id == S.software_requests.c.assignee_id))
                    .where(bi.c.batch_id.in_(ids))).all()
                for bid, name in assignee_rows:
                    child_assignees[bid].add(name)
        result = []
        for row in rows:
            data = dict(row)
            data["batch_no"] = f"SWB-{data['id']:06d}"
            data["purpose"] = purposes[data["id"]]
            batch_host_id = data["host_id"]
            data["host"] = {"host_id": batch_host_id, "hostname": data.pop("hostname"),
                            "last_seen": data.pop("last_seen"), "deleted": bool(data.pop("deleted"))}
            data["status_counts"] = {state: data.pop(f"status_{state}") for state in status_values}
            data.update(impacts[data["id"]])
            data["assignees"] = sorted(child_assignees.get(data["id"], ()))
            result.append(data)
        return total, result

    def get_software_request_batch(self, batch_id: int) -> dict[str, Any] | None:
        b, host, gone = S.software_request_batches, S.hosts, S.deleted_hosts
        requester = S.users.alias("batch_requester")
        with self._snapshot() as c:
            row = c.execute(select(b, requester.c.username.label("requester_name"),
                _hostname(host).label("hostname"), host.c.last_seen, host.c.host_id.is_(None).label("deleted"))
                .select_from(b.join(requester, requester.c.id == b.c.requester_id).outerjoin(host, host.c.host_id == b.c.host_id)
                    .outerjoin(gone, gone.c.host_id == b.c.host_id)).where(b.c.id == batch_id, self._requested(b.c.host_id))).mappings().first()
            if row is None:
                return None
            batch = dict(row)
            children = c.scalars(select(S.software_request_batch_items.c.request_id).where(
                S.software_request_batch_items.c.batch_id == batch_id)
                .order_by(S.software_request_batch_items.c.item_order)).all()
            impacts = Impacts(c).request_details(children)
            items = [{**self._software_request(c, request_id), "host_ids": [batch["host_id"]], **impacts[request_id]} for request_id in children]
        status_values = ("submitted", "reviewing", "needs_changes", "approved", "rejected", "withdrawn")
        status_counts = {state: sum(i["status"] == state for i in items) for state in status_values}
        item_count = len(items)
        status = next((state for state in status_values if status_counts[state] == item_count), "mixed")
        pending = status_counts["submitted"] + status_counts["reviewing"]
        opened = pending + status_counts["needs_changes"]
        terminal = status_counts["approved"] + status_counts["rejected"] + status_counts["withdrawn"]
        due = min((i["due_at"] for i in items if i["due_at"] and i["status"] in
                   {"submitted", "reviewing", "needs_changes"}), default=None)
        batch.update(id=batch_id, batch_no=f"SWB-{batch_id:06d}", host_id=batch["host_id"],
            host={"host_id": batch["host_id"], "hostname": batch.pop("hostname"), "last_seen": batch.pop("last_seen"),
                  "deleted": bool(batch.pop("deleted"))}, items=items, item_count=item_count,
            status=status, status_counts=status_counts, pending_count=pending, open_count=opened,
            terminal_count=terminal, **batch_impact(i["security_impact"]["status"] for i in items),
            assignees=sorted({i["assignee_name"] for i in items if i["assignee_name"]}), due_at=due)
        return batch

    def update_software_request_batch(self, batch_id: int, actions: list[dict[str, Any]],
                                      actor_id: str, at: str) -> None:
        if not actions or len({a["request_id"] for a in actions}) != len(actions):
            raise ValueError("요청 항목을 확인하세요.")
        b, bi, t = S.software_request_batches, S.software_request_batch_items, S.software_requests
        events, approvals = S.software_request_events, S.software_approvals
        with self.transaction(), self._conn(write=True) as c:
            batch = c.execute(select(b.c.host_id).where(b.c.id == batch_id)).scalar_one_or_none()
            if batch is None:
                raise KeyError("request batch not found")
            self._lock_hosts(c, [batch])
            request_ids = [action["request_id"] for action in actions]
            memberships = c.execute(select(bi.c.request_id, t.c.revision, t.c.status, t.c.source,
                t.c.name, t.c.arch, t.c.version).select_from(bi.join(t, t.c.id == bi.c.request_id))
                .where(and_(bi.c.batch_id == batch_id, bi.c.request_id.in_(request_ids)))
                .order_by(t.c.id).with_for_update(of=t)).mappings().all()
            if len(memberships) != len(actions):
                raise ValueError("묶음에 포함된 요청 항목만 처리할 수 있습니다.")
            by_id = {row["request_id"]: row for row in memberships}
            granted = [approval for action in actions for approval in action["approvals"]]
            for action in actions:
                current = by_id[action["request_id"]]
                if current["revision"] != action["expected_revision"]:
                    raise ConflictError("software request batch revision changed")
                for approval in action["approvals"]:
                    if approval["host_id"] != batch or any(approval[key] != current[key] for key in PRODUCT_KEY):
                        raise ConflictError("batch approval scope changed")
            self._check_approvals(c, granted, at)
            for action in actions:
                rid, expected = action["request_id"], action["expected_revision"]
                current = by_id[rid]
                values = action["values"]
                result = c.execute(update(t).where(and_(t.c.id == rid, t.c.revision == expected)).values(
                    **values, updated_at=at, revision=expected + 1))
                if result.rowcount != 1:
                    raise ConflictError("software request batch revision changed")
                next_status = values.get("status", current["status"])
                c.execute(insert(events).values(request_id=rid, actor_id=actor_id, action=action["action"],
                    from_status=current["status"], to_status=next_status, reason=action["reason"],
                    detail=json.dumps(action["detail"], sort_keys=True), revision=expected + 1, occurred_at=at))
                if action["approvals"]:
                    c.execute(insert(approvals), action["approvals"])
                if action["revoke_approvals"]:
                    c.execute(update(approvals).where(and_(approvals.c.request_id == rid, approvals.c.state == "active")).values(
                        state="revoked", ended_at=at, end_reason=action["reason"]))

    def list_software_requests(self, *, requester_id: str | None = None, status: str | None = None, q: str = "",
                               unassigned: bool = False, overdue_before: str | None = None,
                               offset: int = 0, limit: int = 50, assignee_id: str | None = None,
                               pending: bool = False, sort: str | None = None,
                               direction: str = "asc",
                               security_impact: str | None = None) -> tuple[int, list[dict[str, Any]]]:
        t, u, assignee = S.software_requests, S.users.alias("requester"), S.users.alias("assignee")
        targets = S.software_request_hosts
        host_count = (select(func.count()).select_from(targets).where(targets.c.request_id == t.c.id)
                      .correlate(t).scalar_subquery().label("host_count"))
        # 신청자를 바깥 조인으로 잇는 까닭은 list_software_request_batches 와 같다
        listed = (select(t, u.c.username.label("requester_name"), assignee.c.username.label("assignee_name"),
                         host_count)
                  .select_from(t.outerjoin(u, t.c.requester_id == u.c.id).outerjoin(assignee, t.c.assignee_id == assignee.c.id)))
        filters = [self._request_seen(t.c.id)]
        if requester_id:
            filters.append(t.c.requester_id == requester_id)
        if assignee_id:
            filters.append(t.c.assignee_id == assignee_id)
        if status:
            filters.append(t.c.status == status)
        if pending:
            filters.append(t.c.status.in_(("submitted", "reviewing")))
        if unassigned:
            filters.append(t.c.assignee_id.is_(None))
        if overdue_before:
            filters.extend((t.c.due_at.is_not(None), t.c.due_at < overdue_before,
                            t.c.status.in_(("submitted", "reviewing", "needs_changes"))))
        needle = q.strip().lower()
        if needle:
            pattern = f"%{escape_like(needle)}%"
            filters.append(or_(func.lower(t.c.name).like(pattern, escape="\\"), func.lower(t.c.product_name).like(pattern, escape="\\"),
                               func.lower(u.c.username).like(pattern, escape="\\"), t.c.id == _numbered(needle, "sw"),
                               cast(t.c.id, String).like(pattern, escape="\\")))
        if sort not in {None, "product", "status", "security", "targets", "requester", "assignee", "due", "request_no"}:
            raise ValueError("unsupported software request sort")
        if direction not in {"asc", "desc"}:
            raise ValueError("unsupported software request sort direction")
        with self._snapshot() as c:
            stmt = listed.where(*filters)
            if security_impact or sort == "security":  # 다른 조건으로 고른 신청만 판정한다
                judged = table_of(c, "judged", {"request_id": Integer, "rank": Integer},
                                  ((request_id, impact.rank) for request_id, impact in Impacts(c).requests(stmt.with_only_columns(t.c.id)).items()
                                   if security_impact in (None, impact.status)))
                # 조건에 맞는 것만 담았으니 조건은 다시 걸지 않는다. 걸면 PostgreSQL 이 통계에 없는 신청자의 신청을 한 건으로 어림해 신청마다 이 표를 처음부터 훑기도 한다
                stmt = listed.join(judged, judged.c.request_id == t.c.id)
            pending_order = case((t.c.status.in_(("submitted", "reviewing")), 0), else_=1)
            if sort is None:
                ordering = [pending_order.asc(), t.c.due_at.asc().nulls_last(), t.c.updated_at.desc(), t.c.id.desc()]
            else:
                key = judged.c.rank if sort == "security" else {
                    "product": func.lower(t.c.product_name + " " + t.c.name), "status": t.c.status,
                    "targets": host_count, "requester": func.lower(u.c.username),
                    "assignee": func.lower(assignee.c.username), "due": t.c.due_at,
                    "request_no": t.c.id}[sort]
                ordered_key = key.asc() if direction == "asc" else key.desc()
                ordering = [pending_order.asc(), ordered_key.nulls_last(), t.c.updated_at.desc(), t.c.id.desc()]
            total = int(c.execute(select(func.count()).select_from(stmt.with_only_columns(t.c.id).subquery())).scalar_one())
            rows = c.execute(stmt.order_by(*ordering).offset(offset).limit(limit)).mappings().all()
            impacts, result = Impacts(c).requests([row["id"] for row in rows]), []
            for row in rows:
                data, impact = dict(row), impacts[row["id"]]
                data.update(security_impact=impact.status, security_cve_count=impact.cve_count)
                data["request_no"] = request_no(data["id"])
                result.append(data)
            return total, result

    def get_software_request(self, request_id: int) -> dict[str, Any] | None:
        with self._snapshot() as c:
            request = self._software_request(c, request_id)
            return request and {**request, **Impacts(c).request_details([request_id])[request_id]}

    def _software_request(self, c: Connection, request_id: int) -> dict[str, Any] | None:
        t, requester, assignee = S.software_requests, S.users.alias("requester"), S.users.alias("assignee")
        stmt = (select(t, requester.c.username.label("requester_name"), assignee.c.username.label("assignee_name"))
                .select_from(t.join(requester, t.c.requester_id == requester.c.id)
                             .outerjoin(assignee, t.c.assignee_id == assignee.c.id)).where(t.c.id == request_id, self._request_seen(t.c.id)))
        row = c.execute(stmt).mappings().first()
        if row is None:
            return None
        data = dict(row)
        data["request_no"] = request_no(data["id"])
        batch_id = c.execute(select(S.software_request_batch_items.c.batch_id).where(
            S.software_request_batch_items.c.request_id == request_id)).scalar_one_or_none()
        data["batch_id"] = batch_id
        target, gone, hostname = S.software_request_hosts, S.deleted_hosts, _hostname(S.hosts)
        targets = c.execute(select(target.c.host_id, hostname.label("hostname"), S.hosts.c.host_id.is_(None).label("deleted"))
            .select_from(target.outerjoin(S.hosts, S.hosts.c.host_id == target.c.host_id).outerjoin(gone, gone.c.host_id == target.c.host_id))
            .where(target.c.request_id == request_id).order_by(hostname)).mappings().all()
        data["hosts"] = [{**h, "deleted": bool(h["deleted"])} for h in targets]
        events = c.execute(select(S.software_request_events, func.coalesce(S.users.c.username, SERVER_ACTOR).label("actor_name"))
            .select_from(S.software_request_events.outerjoin(S.users, S.users.c.id == S.software_request_events.c.actor_id))
            .where(S.software_request_events.c.request_id == request_id).order_by(S.software_request_events.c.id)).mappings().all()
        data["history"] = [{**dict(e), "detail": json.loads(e["detail"])} for e in events]
        approvals = c.execute(select(S.software_approvals, S.users.c.username.label("decided_by_name"))
            .select_from(S.software_approvals.join(S.users, S.users.c.id == S.software_approvals.c.decided_by))
            .where(S.software_approvals.c.request_id == request_id).order_by(S.software_approvals.c.id)).mappings().all()
        data["approvals"] = [dict(a) for a in approvals]
        return data

    def other_approvals(self, approval: Mapping[str, Any], at: str) -> list[int]:
        a = S.software_approvals
        others = select(a.c.request_id).where(a.c.host_id == approval["host_id"], matches(a, approval), unexpired(at),
                                              a.c.request_id != approval["request_id"]).order_by(a.c.request_id)
        if approval["valid_from"] > at:  # 시작하기 전의 갱신이다. 지금 쓰는 승인은 남긴다
            others = others.where(a.c.valid_from >= approval["valid_from"])
        with self._conn() as c:
            return list(c.scalars(others))

    def host_has_requests(self, host_id: str) -> bool:
        linked = (S.software_request_host_scopes, S.software_request_hosts, S.software_approvals)
        with self._conn() as c:
            return bool(c.scalar(select(or_(*(exists().where(table.c.host_id == host_id) for table in linked)))))

    def close_host_requests(self, host_id: str, at: str) -> None:
        t, targets, events, approvals = S.software_requests, S.software_request_hosts, S.software_request_events, S.software_approvals
        scopes = S.software_request_host_scopes
        with self.transaction(), self._conn(write=True) as c:
            self._lock_hosts(c, [host_id])  # 저장 중이던 신청과 승인이 끝나기를 기다렸다가 그것까지 닫는다
            opened = c.execute(select(t.c.id, t.c.status, t.c.revision).select_from(t.join(targets, targets.c.request_id == t.c.id))
                               .where(targets.c.host_id == host_id, t.c.status.in_(OPEN_STATUSES)).order_by(t.c.id)).mappings().all()
            c.execute(update(approvals).where(approvals.c.host_id == host_id, unexpired(at))
                      .values(state="revoked", ended_at=at, end_reason=HOST_DELETED))
            for row in opened:
                c.execute(update(t).where(t.c.id == row["id"]).values(status="withdrawn", decision_reason=HOST_DELETED,
                                                                      updated_at=at, revision=row["revision"] + 1))
                c.execute(insert(events).values(request_id=row["id"], actor_id=None, action="host_deleted", from_status=row["status"],
                    to_status="withdrawn", reason=HOST_DELETED, detail=json.dumps({"host_ids": [host_id]}),
                    revision=row["revision"] + 1, occurred_at=at))
            assigned = defaultdict(list)  # 담당자의 할당을 모두 잠근다. 함께 지우는 다른 서버를 보지 못하면 이력의 마지막 줄이 지금 할당과 달라진다
            holders = select(scopes.c.user_id).where(scopes.c.host_id == host_id)
            for user_id, assigned_id in c.execute(select(scopes.c.user_id, scopes.c.host_id).where(scopes.c.user_id.in_(holders))
                                                  .order_by(scopes.c.user_id, scopes.c.host_id).with_for_update()):
                assigned[user_id].append(assigned_id)
            for user_id, old in assigned.items():
                c.execute(insert(S.software_request_scope_events).values(user_id=user_id, actor_id=None, old_host_ids=json.dumps(old),
                    new_host_ids=json.dumps([other for other in old if other != host_id]), occurred_at=at))

    def approval_targets(self, products: Sequence[Mapping[str, Any]], at: str) -> list[ApprovalTarget]:
        with self._snapshot() as connection:
            return self._approval_targets(connection, products, at)

    @staticmethod
    def _approval_targets(connection: Connection, products: Sequence[Mapping[str, Any]], at: str, *, lock: bool = False) -> list[ApprovalTarget]:
        """lock 이면 판단의 근거로 읽은 분류·설치·승인 행을 트랜잭션이 끝날 때까지 잠근다."""
        if not products:
            return []
        host_key = ("host_id", *PRODUCT_KEY)
        keys = [tuple(product[key] for key in host_key) for product in products]

        def found(table: Any, columns: Sequence[Any], key: Sequence[str], *conditions: Any) -> list[tuple]:
            wanted = table_of(connection, "wanted", dict.fromkeys(key, String), sorted({values[-len(key):] for values in keys}))
            statement = select(*(table.c[name] for name in key), *columns).join_from(table, wanted, matches(table, wanted.c, key)).where(*conditions)
            return connection.execute(statement.with_for_update(of=table) if lock else statement).all()

        classifications, packages, rules, approvals = (S.software_classifications, S.installed_packages, S.software_preapprovals,
                                                       S.software_approvals)
        classified = {tuple(row[:-1]): row[-1] for row in found(classifications, [classifications.c.category], PRODUCT_KEY)}
        allowed = {tuple(row) for row in found(rules, [], PRODUCT_KEY, rules.c.revoked_at.is_(None))}
        installed: dict[tuple, list[tuple[str, str]]] = defaultdict(list)
        for *key, version, package_type in found(packages, [packages.c.version, packages.c.package_type], host_key):
            installed[tuple(key)].append((version, package_type))
        ends: dict[tuple, list[str | None]] = defaultdict(list)
        for *key, until in found(approvals, [approvals.c.valid_until], host_key, unexpired(at)):
            ends[tuple(key)].append(until)
        return [ApprovalTarget(
            category=classified.get(key[1:]) or reported_category(kind for _, kind in installed[key]),
            versions=tuple(sorted(version for version, _ in installed[key])), centrally_allowed=key[1:] in allowed,
            approved=bool(ends[key]), approved_until=None if None in ends[key] else max(ends[key], default=None)) for key in keys]

    def _check_approvals(self, connection: Connection, approvals: Sequence[Mapping[str, Any]], at: str) -> None:
        """승인을 결정한 뒤 저장하기 전에 분류·설치·지금 승인이 바뀌지 않았는지 행을 잠그고 다시 본다."""
        if len({tuple(approval[key] for key in ("host_id", *PRODUCT_KEY)) for approval in approvals}) != len(approvals):
            raise ConflictError("software approval already exists")
        for approval, target in zip(approvals, self._approval_targets(connection, approvals, at, lock=True)):
            if target.category != "business_app" or not target.installed:
                raise ConflictError("installed business application changed")
            if target.approved and target.approved_until is None or approval["valid_from"] != (target.approved_until or at):
                raise ConflictError("software approval already exists")
