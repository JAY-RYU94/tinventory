"""분류·사용 승인 SQL. 인벤토리 저장소의 연결과 트랜잭션을 재사용한다."""
from __future__ import annotations

import json
import re
from collections import defaultdict
from typing import Any, Mapping, Sequence

from sqlalchemy import Connection, String, and_, case, cast, delete, distinct, exists, func, insert, or_, select, update

from swinventory.server.repo import schema as S
from swinventory.server.repo.approval import OPEN_STATUSES, ApprovalTarget, SoftwareApprovalRepository
from swinventory.server.repo.errors import ConflictError
from swinventory.server.repo.sql_approval_status import (PRODUCT_KEY, approved, centrally_allowed, effective_category, matches,
                                                         reported_category, unexpired, with_classification)
from swinventory.server.repo.sql_base import SqlMethods
from swinventory.server.repo.sql_query import escape_like

HOST_DELETED = "대상 서버가 삭제되었습니다."
SERVER_ACTOR = "서버"  # 사람이 아니라 서버가 바꾼 이력의 행위자 이름


def _hostname(host: Any) -> Any:
    """현재 이름, 지운 호스트면 지울 때의 이름. 쿼리에 S.deleted_hosts 를 외부 조인해 둔다."""
    return func.coalesce(host.c.hostname, S.deleted_hosts.c.hostname, "")


class SqlApprovalMethods(SqlMethods, SoftwareApprovalRepository):
    """인벤토리 저장소의 기존 트랜잭션 안에서 조회하고 쓴다."""

    def list_software_preapprovals(self, q: str, offset: int, limit: int) -> tuple[int, list[dict[str, Any]]]:
        rules = S.software_preapprovals
        stmt = select(rules.c.id, rules.c.name, rules.c.source, rules.c.arch, rules.c.version,
            rules.c.registered_at, S.users.c.username.label("registered_by_name")).select_from(
                rules.join(S.users, rules.c.registered_by == S.users.c.id)).where(rules.c.revoked_at.is_(None))
        if q:
            pattern = f"%{escape_like(q)}%"
            stmt = stmt.where(or_(*(col.ilike(pattern, escape="\\") for col in
                (rules.c.name, rules.c.source, rules.c.arch, rules.c.version))))
        with self._conn() as c:
            total = c.scalar(select(func.count()).select_from(stmt.subquery()))
            rows = c.execute(stmt.order_by(rules.c.name, rules.c.id).offset(offset).limit(limit)).mappings()
            return total, [dict(row) for row in rows]

    def register_software_preapproval(self, item: dict[str, str], actor_id: str, at: str) -> int:
        with self.transaction(), self._conn(write=True) as c:
            result = c.execute(insert(S.software_preapprovals).values(**item, registered_by=actor_id, registered_at=at))
            return int(result.inserted_primary_key[0])

    def revoke_software_preapproval(self, rule_id: int, actor_id: str, at: str) -> dict[str, Any] | None:
        rules = S.software_preapprovals
        with self.transaction(), self._conn(write=True) as c:
            if c.execute(update(rules).where(rules.c.id == rule_id, rules.c.revoked_at.is_(None)).values(
                    revoked_by=actor_id, revoked_at=at)).rowcount != 1:
                return None
            return dict(c.execute(select(rules.c.source, rules.c.name, rules.c.arch, rules.c.version)
                                  .where(rules.c.id == rule_id)).mappings().one())

    def list_software_products(self, q: str = "", category: str | None = None,
                               offset: int = 0, limit: int = 100) -> tuple[int, list[dict[str, Any]]]:
        p, m = S.installed_packages, S.software_classifications
        cat = effective_category(p)
        detected_evidence = case((p.c.package_type == "os", "에이전트 수집: OS 패키지"),
                                 (p.c.package_type == "library", "에이전트 수집: 프로젝트 의존성"),
                                 (p.c.package_type == "application", "에이전트 수집: 설치형 애플리케이션"),
                                 else_="")
        stmt = (select(p.c.source, p.c.name, p.c.arch, cat.label("category"),
                       func.coalesce(m.c.product_name, "").label("product_name"),
                       func.coalesce(m.c.publisher, "").label("publisher"),
                       func.coalesce(m.c.evidence, detected_evidence).label("classification_evidence"),
                       func.max(p.c.package_type).label("package_type"),
                       m.c.updated_by, m.c.updated_at, m.c.revision,
                       func.count().label("install_count"), func.count(distinct(p.c.host_id)).label("host_count"),
                       func.count(distinct(p.c.version)).label("version_count"))
                .select_from(with_classification(p)).group_by(p.c.source, p.c.name, p.c.arch, cat, m.c.product_name,
                                           m.c.publisher, m.c.evidence, detected_evidence, m.c.updated_by, m.c.updated_at, m.c.revision))
        if q:
            pattern = f"%{escape_like(q.casefold())}%"
            stmt = stmt.where(func.lower(p.c.name).like(pattern, escape="\\"))
        if category:
            stmt = stmt.where(cat == category)
        subquery = stmt.subquery()
        with self._conn() as c:
            total = int(c.execute(select(func.count()).select_from(subquery)).scalar_one())
            rows = c.execute(stmt.order_by(p.c.name, p.c.source, p.c.arch).offset(offset).limit(limit)).mappings().all()
            return total, [dict(r) for r in rows]

    def host_software_summary(self, host_id: str, at: str, *, requester_id: str | None = None,
                              include_request_state: bool = False) -> list[dict[str, Any]]:
        """호스트의 현재 설치를 정확한 제품·버전 단위 승인/영향 상태로 투영한다."""
        p, m, v = S.installed_packages, S.vulnerability_product_matches, S.vulnerability_match_versions
        category = effective_category(p)
        confirmed_join = m.join(v, and_(v.c.cve_id == m.c.cve_id, v.c.source == m.c.source,
                                        v.c.name == m.c.name, v.c.arch == m.c.arch))
        confirmed = exists(select(v.c.cve_id).select_from(confirmed_join).where(and_(
            m.c.source == p.c.source, m.c.name == p.c.name, m.c.arch == p.c.arch,
            v.c.version == p.c.version, m.c.status == "affected_confirmed", v.c.status == "affected_confirmed")))
        review_product = exists(select(m.c.cve_id).where(and_(m.c.source == p.c.source, m.c.name == p.c.name,
            m.c.arch == p.c.arch, m.c.status == "needs_review")))
        review_match_table, review_version_table, review_package_table = (
            m.alias("review_match"), v.alias("review_version"), p.alias("review_package"))
        review_version_from = review_match_table.join(review_version_table, and_(
            review_version_table.c.cve_id == review_match_table.c.cve_id,
            review_version_table.c.source == review_match_table.c.source,
            review_version_table.c.name == review_match_table.c.name,
            review_version_table.c.arch == review_match_table.c.arch)).join(review_package_table, and_(
                review_package_table.c.source == review_version_table.c.source,
                review_package_table.c.name == review_version_table.c.name,
                review_package_table.c.arch == review_version_table.c.arch,
                review_package_table.c.version == review_version_table.c.version))
        review_version = exists(select(review_version_table.c.cve_id).select_from(review_version_from).where(and_(
            review_match_table.c.source == p.c.source, review_match_table.c.name == p.c.name,
            review_match_table.c.arch == p.c.arch, review_package_table.c.host_id == p.c.host_id,
            review_package_table.c.version == p.c.version, review_version_table.c.status == "needs_review")))
        review = or_(review_product, review_version)
        mapped = exists(select(m.c.cve_id).where(and_(m.c.source == p.c.source, m.c.name == p.c.name,
            m.c.arch == p.c.arch)))
        non_negative = exists(select(m.c.cve_id).where(and_(m.c.source == p.c.source, m.c.name == p.c.name,
            m.c.arch == p.c.arch, m.c.status != "not_affected")))
        impact = case((confirmed, "confirmed"), (review, "needs_review"),
                      (and_(mapped, ~non_negative), "not_affected"),
                      (mapped, "no_observed_match"), else_="not_assessed").label("impact_status")
        impact_count = (select(func.count(distinct(m.c.cve_id))).where(and_(
            m.c.source == p.c.source, m.c.name == p.c.name, m.c.arch == p.c.arch))
            .correlate(p).scalar_subquery().label("impact_cve_count"))
        values = [p.c.source, p.c.name, p.c.arch, p.c.version, p.c.package_type.label("package_type"),
                  p.c.dependency_scope.label("dependency_scope"), category.label("category"),
                  func.coalesce(S.software_classifications.c.product_name, "").label("product_name"),
                  func.coalesce(S.software_classifications.c.publisher, "").label("publisher"),
                  centrally_allowed(p.c).label("centrally_allowed"),
                  case((approved(p.c, at), "active"), (category == "business_app", "not_active"),
                       (category.in_(("os_package", "development_dependency")), "not_required"),
                       else_="classification_required").label("approval_status"), impact, impact_count]
        from_clause = with_classification(p)
        if include_request_state:
            request, target = S.software_requests, S.software_request_hosts
            request_scope = request.join(target, target.c.request_id == request.c.id)
            request_predicates = [target.c.host_id == p.c.host_id, request.c.source == p.c.source,
                request.c.name == p.c.name, request.c.arch == p.c.arch, request.c.version == p.c.version]
            if requester_id is not None:
                request_predicates.append(request.c.requester_id == requester_id)
            latest_status = (select(request.c.status).select_from(request_scope).where(and_(*request_predicates))
                             .order_by(request.c.created_at.desc(), request.c.id.desc()).limit(1)
                             .correlate(p).scalar_subquery().label("request_status"))
            latest_id = (select(request.c.id).select_from(request_scope).where(and_(*request_predicates))
                         .order_by(request.c.created_at.desc(), request.c.id.desc()).limit(1)
                         .correlate(p).scalar_subquery().label("request_id"))
            batch_item = S.software_request_batch_items
            latest_batch_id = (select(batch_item.c.batch_id).where(batch_item.c.request_id == latest_id)
                              .limit(1).correlate(p).scalar_subquery().label("batch_id"))
            values.extend([latest_status, latest_id, latest_batch_id])
        stmt = select(*values).select_from(from_clause).where(p.c.host_id == host_id)
        with self._conn() as conn:
            rows = [dict(row) for row in conn.execute(stmt).mappings()]
        for row in rows:
            if row["centrally_allowed"]:
                row["approval_status"] = "active"
            if "request_id" in row:
                row["request_no"] = f"SW-{row['request_id']:06d}" if row["request_id"] is not None else None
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
            old = [r[0] for r in c.execute(select(t.c.host_id).where(t.c.user_id == user_id).order_by(t.c.host_id))]
            c.execute(delete(t).where(t.c.user_id == user_id))
            if host_ids:
                c.execute(insert(t), [dict(user_id=user_id, host_id=h, granted_by=actor_id, granted_at=at) for h in host_ids])
            if old != sorted(host_ids):
                c.execute(insert(events).values(user_id=user_id, actor_id=actor_id,
                    old_host_ids=json.dumps(old), new_host_ids=json.dumps(sorted(host_ids)), occurred_at=at))

    def software_request_scope_history(self, user_id: str) -> list[dict[str, Any]]:
        e = S.software_request_scope_events
        actor = S.users.alias("actor")
        stmt = (select(e, actor.c.username.label("actor_name")).select_from(
            e.join(actor, actor.c.id == e.c.actor_id)).where(e.c.user_id == user_id).order_by(e.c.id.desc()))
        with self._conn() as c:
            rows = c.execute(stmt).mappings().all()
            return [{**dict(row), "old_host_ids": json.loads(row["old_host_ids"]),
                     "new_host_ids": json.loads(row["new_host_ids"])} for row in rows]

    @staticmethod
    def _request_impact_expr(request):
        """요청의 정확한 제품·버전 키에 대한 CVE 영향 판정 SQL 식."""
        m, v = S.vulnerability_product_matches, S.vulnerability_match_versions
        mapped = select(m.c.cve_id).where(and_(m.c.source == request.c.source,
            m.c.name == request.c.name, m.c.arch == request.c.arch)).correlate(request)
        confirmed_from = m.join(v, and_(v.c.cve_id == m.c.cve_id, v.c.source == m.c.source,
            v.c.name == m.c.name, v.c.arch == m.c.arch))
        confirmed = exists(select(m.c.cve_id).select_from(confirmed_from).where(and_(
            m.c.source == request.c.source, m.c.name == request.c.name, m.c.arch == request.c.arch,
            m.c.status == "affected_confirmed", v.c.status == "affected_confirmed",
            v.c.version == request.c.version)).correlate(request))
        review_product = exists(select(m.c.cve_id).where(and_(m.c.source == request.c.source,
            m.c.name == request.c.name, m.c.arch == request.c.arch, m.c.status == "needs_review")).correlate(request))
        review_version = exists(select(v.c.cve_id).select_from(confirmed_from).where(and_(
            m.c.source == request.c.source, m.c.name == request.c.name, m.c.arch == request.c.arch,
            v.c.version == request.c.version, v.c.status == "needs_review")).correlate(request))
        review = or_(review_product, review_version)
        all_not_affected = exists(select(m.c.cve_id).where(and_(m.c.source == request.c.source,
            m.c.name == request.c.name, m.c.arch == request.c.arch, m.c.status != "not_affected")).correlate(request))
        return case((confirmed, "confirmed"), (review, "needs_review"),
                    (~exists(mapped), "not_assessed"), (~all_not_affected, "not_affected"),
                    else_="no_observed_match")

    def has_open_software_request(self, item: Mapping[str, Any], host_id: str, requester_id: str) -> bool:
        requests, targets = S.software_requests, S.software_request_hosts
        with self._conn() as c:
            return c.execute(select(requests.c.id).select_from(requests.join(targets, targets.c.request_id == requests.c.id)).where(
                targets.c.host_id == host_id, requests.c.requester_id == requester_id, matches(requests, item),
                requests.c.status.in_(OPEN_STATUSES)).limit(1)).first() is not None

    def create_software_request_batch(self, host_id: str, products: Sequence[Mapping[str, str]], purpose: str,
                                      requester_id: str, at: str) -> int:
        requests, classification = S.software_requests, S.software_classifications
        with self.transaction(), self._conn(write=True) as c:
            batch_id = int(c.execute(insert(S.software_request_batches).values(
                requester_id=requester_id, host_id=host_id, purpose=purpose, created_at=at)).inserted_primary_key[0])
            for order, product in enumerate(products):
                known = c.scalar(select(classification.c.product_name).where(matches(classification, product, PRODUCT_KEY)))
                request_id = int(c.execute(insert(requests).values(
                    **product, requester_id=requester_id, product_name=known or product["name"], purpose=purpose,
                    status="submitted", revision=1, created_at=at, updated_at=at)).inserted_primary_key[0])
                c.execute(insert(S.software_request_hosts).values(request_id=request_id, host_id=host_id))
                c.execute(insert(S.software_request_batch_items).values(batch_id=batch_id, request_id=request_id, item_order=order))
                c.execute(insert(S.software_request_events).values(request_id=request_id, actor_id=requester_id, action="submit",
                    from_status=None, to_status="submitted", reason="",
                    detail=json.dumps({"host_ids": [host_id], "batch_id": batch_id}, sort_keys=True), revision=1, occurred_at=at))
            return batch_id

    def _batch_impact_columns(self, request):
        return self._request_impact_expr(request).label("security_impact")

    def list_software_request_batches(self, *, requester_id: str | None, scope: str,
                                      status: str | None, host_id: str | None,
                                      security_impact: str | None, q: str,
                                      overdue_before: str | None, assignee_id: str | None,
                                      sort: str | None, direction: str,
                                      offset: int, limit: int) -> tuple[int, list[dict[str, Any]]]:
        b, bi, r = S.software_request_batches, S.software_request_batch_items, S.software_requests.alias("batch_request")
        requester, host, gone = S.users.alias("batch_requester"), S.hosts.alias("batch_host"), S.deleted_hosts
        hostname = _hostname(host)
        impact = self._batch_impact_columns(r)
        child = bi.join(r, r.c.id == bi.c.request_id)
        child_for_batch = lambda cond: exists(select(bi.c.request_id).select_from(child).where(
            and_(bi.c.batch_id == b.c.id, cond)).correlate(b))
        stmt = (select(b.c.id, b.c.host_id, hostname.label("hostname"), host.c.last_seen, host.c.host_id.is_(None).label("deleted"),
                       b.c.requester_id, requester.c.username.label("requester_name"),
                       b.c.created_at, b.c.purpose)
                .select_from(b.join(requester, requester.c.id == b.c.requester_id)
                    .outerjoin(host, host.c.host_id == b.c.host_id).outerjoin(gone, gone.c.host_id == b.c.host_id)))
        if requester_id:
            stmt = stmt.where(b.c.requester_id == requester_id)
        if host_id:
            stmt = stmt.where(b.c.host_id == host_id)
        child_filters = []
        if status:
            child_filters.append(r.c.status == status)
        if security_impact:
            child_filters.append(impact == security_impact)
        if scope == "pending":
            child_filters.append(r.c.status.in_(("submitted", "reviewing")))
        elif scope == "assigned":
            child_filters.append(r.c.assignee_id == assignee_id if assignee_id else r.c.assignee_id.is_not(None))
        elif scope == "overdue" and overdue_before:
            child_filters.extend((r.c.due_at.is_not(None), r.c.due_at < overdue_before,
                r.c.status.in_(("submitted", "reviewing", "needs_changes"))))
        if child_filters:
            stmt = stmt.where(child_for_batch(and_(*child_filters)))
        needle = q.strip().casefold()
        if needle:
            batch_number = re.fullmatch(r"swb-([0-9]{1,20})", needle)
            if batch_number:
                number = int(batch_number.group(1))
                stmt = stmt.where(b.c.id == number if number <= 2_147_483_647 else b.c.id == -1)
            else:
                pattern = f"%{escape_like(needle)}%"
                stmt = stmt.where(or_(func.lower(hostname).like(pattern, escape="\\"),
                    func.lower(requester.c.username).like(pattern, escape="\\"),
                    child_for_batch(and_(*(child_filters + [or_(func.lower(r.c.name).like(pattern, escape="\\"),
                        func.lower(r.c.product_name).like(pattern, escape="\\"))])))))

        # Correlated status/security counts provide sortable aggregate columns before LIMIT/OFFSET.
        status_values = ("submitted", "reviewing", "needs_changes", "approved", "rejected", "withdrawn")
        status_counts = {state: (select(func.count()).select_from(child).where(and_(
            bi.c.batch_id == b.c.id, r.c.status == state)).correlate(b).scalar_subquery()) for state in status_values}
        impact_states = ("confirmed", "needs_review", "not_affected", "no_observed_match", "not_assessed")
        impact_counts = {state: (select(func.count()).select_from(child).where(and_(
            bi.c.batch_id == b.c.id, impact == state)).correlate(b).scalar_subquery()) for state in impact_states}
        item_count = (select(func.count()).select_from(bi).where(bi.c.batch_id == b.c.id)
                      .correlate(b).scalar_subquery())
        pending_count = status_counts["submitted"] + status_counts["reviewing"]
        open_count = pending_count + status_counts["needs_changes"]
        terminal_count = status_counts["approved"] + status_counts["rejected"] + status_counts["withdrawn"]
        due_at = (select(func.min(r.c.due_at)).select_from(child).where(and_(bi.c.batch_id == b.c.id,
            r.c.due_at.is_not(None), r.c.status.in_(("submitted", "reviewing", "needs_changes"))))
            .correlate(b).scalar_subquery())
        batch_status = case(*( (status_counts[state] == item_count, state) for state in status_values), else_="mixed")
        impact_status_expr = case(*( (impact_counts[state] == item_count, state) for state in impact_states), else_="mixed")
        stmt = stmt.add_columns(item_count.label("item_count"), pending_count.label("pending_count"),
            open_count.label("open_count"), terminal_count.label("terminal_count"), due_at.label("due_at"),
            batch_status.label("status"), impact_status_expr.label("security_impact"),
            *[status_counts[state].label(f"status_{state}") for state in status_values],
            *[impact_counts[state].label(f"impact_{state}") for state in impact_states])
        count_stmt = select(func.count()).select_from(stmt.order_by(None).subquery())
        pending_order = case((pending_count > 0, 0), else_=1)
        if sort is None:
            ordering = [pending_order.asc(), due_at.asc().nulls_last(), b.c.created_at.desc(), b.c.id.desc()]
        else:
            keys = {"host": func.lower(hostname), "requester": func.lower(requester.c.username),
                    "status": batch_status, "due": due_at, "batch_no": b.c.id}
            key = keys[sort]
            ordered = key.asc() if direction == "asc" else key.desc()
            ordering = [pending_order.asc(), ordered.nulls_last(), b.c.created_at.desc(), b.c.id.desc()]
        with self._conn() as c:
            total = int(c.execute(count_stmt).scalar_one())
            rows = c.execute(stmt.order_by(*ordering).offset(offset).limit(limit)).mappings().all()
            ids = [row["id"] for row in rows]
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
            batch_host_id = data["host_id"]
            data["host"] = {"host_id": batch_host_id, "hostname": data.pop("hostname"),
                            "last_seen": data.pop("last_seen"), "deleted": bool(data.pop("deleted"))}
            data["status_counts"] = {state: data.pop(f"status_{state}") for state in status_values}
            data["security_impact_counts"] = {state: data.pop(f"impact_{state}") for state in impact_states}
            data["assignees"] = sorted(child_assignees.get(data["id"], ()))
            result.append(data)
        return total, result

    def get_software_request_batch(self, batch_id: int) -> dict[str, Any] | None:
        b, host, gone = S.software_request_batches, S.hosts, S.deleted_hosts
        requester = S.users.alias("batch_requester")
        with self._conn() as c:
            row = c.execute(select(b, requester.c.username.label("requester_name"),
                _hostname(host).label("hostname"), host.c.last_seen, host.c.host_id.is_(None).label("deleted"))
                .select_from(b.join(requester, requester.c.id == b.c.requester_id).outerjoin(host, host.c.host_id == b.c.host_id)
                    .outerjoin(gone, gone.c.host_id == b.c.host_id)).where(b.c.id == batch_id)).mappings().first()
            if row is None:
                return None
            batch = dict(row)
            children = c.execute(select(S.software_request_batch_items.c.request_id).where(
                S.software_request_batch_items.c.batch_id == batch_id)
                .order_by(S.software_request_batch_items.c.item_order)).all()
        items = []
        for (request_id,) in children:
            item = self.get_software_request(int(request_id))
            if item is None:
                continue
            item["batch_id"] = batch_id
            item["host_ids"] = [batch["host_id"]]
            item["impact_cves"] = self._software_request_cves(item)
            item["security_impact"] = {"status": self._software_request_impact(item),
                                         "cve_count": len(item["impact_cves"])}
            items.append(item)
        status_values = ("submitted", "reviewing", "needs_changes", "approved", "rejected", "withdrawn")
        impact_states = ("confirmed", "needs_review", "not_affected", "no_observed_match", "not_assessed")
        status_counts = {state: sum(i["status"] == state for i in items) for state in status_values}
        impact_counts = {state: sum(i["security_impact"]["status"] == state for i in items)
                         for state in impact_states}
        item_count = len(items)
        status = next((state for state in status_values if status_counts[state] == item_count), "mixed")
        security = next((state for state in impact_states if impact_counts[state] == item_count), "mixed")
        pending = status_counts["submitted"] + status_counts["reviewing"]
        opened = pending + status_counts["needs_changes"]
        terminal = status_counts["approved"] + status_counts["rejected"] + status_counts["withdrawn"]
        due = min((i["due_at"] for i in items if i["due_at"] and i["status"] in
                   {"submitted", "reviewing", "needs_changes"}), default=None)
        batch.update(id=batch_id, batch_no=f"SWB-{batch_id:06d}", host_id=batch["host_id"],
            host={"host_id": batch["host_id"], "hostname": batch.pop("hostname"), "last_seen": batch.pop("last_seen"),
                  "deleted": bool(batch.pop("deleted"))}, items=items, item_count=item_count,
            status=status, status_counts=status_counts, pending_count=pending, open_count=opened,
            terminal_count=terminal, security_impact=security, security_impact_counts=impact_counts,
            assignees=sorted({i["assignee_name"] for i in items if i["assignee_name"]}), due_at=due)
        return batch

    def _software_request_cves(self, item: dict[str, Any]) -> list[dict[str, Any]]:
        m, v, kev = S.vulnerability_product_matches, S.vulnerability_match_versions, S.kev_entries
        version_status = (select(v.c.status).where(and_(v.c.cve_id == m.c.cve_id,
            v.c.source == m.c.source, v.c.name == m.c.name, v.c.arch == m.c.arch,
            v.c.version == item["version"])).limit(1).scalar_subquery())
        stmt = select(m.c.cve_id, m.c.status, version_status.label("version_status"),
            kev.c.cve_id.is_not(None).label("is_kev")).select_from(m.outerjoin(kev, kev.c.cve_id == m.c.cve_id)).where(and_(
                m.c.source == item["source"], m.c.name == item["name"], m.c.arch == item["arch"]))
        with self._conn() as c:
            rows = c.execute(stmt.order_by(m.c.cve_id)).mappings().all()
        result = []
        for row in rows:
            status = row["status"]
            if status == "affected_confirmed":
                impact = ("confirmed" if row["version_status"] == "affected_confirmed" else
                          "needs_review" if row["version_status"] == "needs_review" else "no_observed_match")
            else:
                impact = status
            result.append({"cve_id": row["cve_id"], "is_kev": bool(row["is_kev"]), "impact_status": impact})
        return result

    def _software_request_impact(self, item: dict[str, Any]) -> str:
        states = {row["impact_status"] for row in self._software_request_cves(item)}
        if "confirmed" in states:
            return "confirmed"
        if "needs_review" in states:
            return "needs_review"
        if not states:
            return "not_assessed"
        if states == {"not_affected"}:
            return "not_affected"
        return "no_observed_match"

    def update_software_request_batch(self, batch_id: int, actions: list[dict[str, Any]],
                                      actor_id: str, at: str) -> None:
        if not actions or len({a["request_id"] for a in actions}) != len(actions):
            raise ValueError("요청 항목을 확인하세요.")
        b, bi, t = S.software_request_batches, S.software_request_batch_items, S.software_requests
        targets = S.software_request_hosts
        a, events, approvals = S.software_approvals, S.software_request_events, S.software_approvals
        with self.transaction(), self._conn(write=True) as c:
            batch = c.execute(select(b.c.host_id).where(b.c.id == batch_id)).scalar_one_or_none()
            if batch is None:
                raise KeyError("request batch not found")
            request_ids = [action["request_id"] for action in actions]
            memberships = c.execute(select(bi.c.request_id, t.c.revision, t.c.status, t.c.source,
                t.c.name, t.c.arch, t.c.version).select_from(bi.join(t, t.c.id == bi.c.request_id))
                .where(and_(bi.c.batch_id == batch_id, bi.c.request_id.in_(request_ids)))).mappings().all()
            if len(memberships) != len(actions):
                raise ValueError("묶음에 포함된 요청 항목만 처리할 수 있습니다.")
            by_id = {row["request_id"]: row for row in memberships}
            host_rows = c.execute(select(targets.c.request_id, targets.c.host_id).where(
                targets.c.request_id.in_(request_ids))).all()
            child_hosts: dict[int, set[str]] = defaultdict(set)
            for request_id, host_id in host_rows:
                child_hosts[request_id].add(host_id)
            for action in actions:
                current = by_id.get(action["request_id"])
                if current is None or current["revision"] != action["expected_revision"]:
                    raise ConflictError("software request batch revision changed")
                if action.get("values", {}).get("status") == "approved":
                    if child_hosts.get(action["request_id"]) != {batch}:
                        raise ConflictError("batch child host scope changed")
                    self._check_approval_target(c, current, batch, at)
                    for approval in action.get("approvals") or []:
                        if (approval["host_id"] != batch or approval["source"] != current["source"] or
                                approval["name"] != current["name"] or approval["arch"] != current["arch"] or
                                approval["version"] != current["version"]):
                            raise ConflictError("batch approval scope changed")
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
                if action.get("approvals"):
                    c.execute(insert(approvals), action["approvals"])
                if action.get("revoke_approvals"):
                    c.execute(update(a).where(and_(a.c.request_id == rid, a.c.state == "active")).values(
                        state="revoked", ended_at=at, end_reason=action["reason"]))

    def list_software_requests(self, *, requester_id: str | None = None, status: str | None = None, q: str = "",
                               unassigned: bool = False, overdue_before: str | None = None,
                               offset: int = 0, limit: int = 50, assignee_id: str | None = None,
                               pending: bool = False, sort: str | None = None,
                               direction: str = "asc",
                               security_impact: str | None = None) -> tuple[int, list[dict[str, Any]]]:
        t, u, assignee = S.software_requests, S.users.alias("requester"), S.users.alias("assignee")
        targets, p = S.software_request_hosts, S.installed_packages
        m, v = S.vulnerability_product_matches, S.vulnerability_match_versions
        target_packages = targets.join(p, and_(p.c.host_id == targets.c.host_id,
            p.c.source == t.c.source, p.c.name == t.c.name, p.c.arch == t.c.arch, p.c.version == t.c.version))
        mapped_from = target_packages.join(m, and_(m.c.source == t.c.source, m.c.name == t.c.name,
            m.c.arch == t.c.arch)).outerjoin(v, and_(v.c.cve_id == m.c.cve_id, v.c.source == m.c.source,
            v.c.name == m.c.name, v.c.arch == m.c.arch, v.c.version == p.c.version))
        confirmed_count = (select(func.count(distinct(m.c.cve_id))).select_from(mapped_from).where(and_(
            targets.c.request_id == t.c.id, m.c.status == "affected_confirmed",
            v.c.status == "affected_confirmed"))
            .correlate(t).scalar_subquery())
        review_count = (select(func.count(distinct(m.c.cve_id))).select_from(mapped_from).where(and_(
            targets.c.request_id == t.c.id,
            or_(m.c.status == "needs_review", v.c.status == "needs_review")))
            .correlate(t).scalar_subquery())
        mapped_count = (select(func.count(distinct(m.c.cve_id))).select_from(mapped_from).where(
            targets.c.request_id == t.c.id).correlate(t).scalar_subquery())
        non_negative_count = (select(func.count(distinct(m.c.cve_id))).select_from(mapped_from).where(and_(
            targets.c.request_id == t.c.id, m.c.status != "not_affected"))
            .correlate(t).scalar_subquery())
        security = case((confirmed_count > 0, "confirmed"), (review_count > 0, "needs_review"),
                        (mapped_count == 0, "not_assessed"), (non_negative_count == 0, "not_affected"),
                        else_="no_observed_match").label("security_impact")
        host_count = (select(func.count()).select_from(targets).where(targets.c.request_id == t.c.id)
                      .correlate(t).scalar_subquery().label("host_count"))
        stmt = (select(t, u.c.username.label("requester_name"), assignee.c.username.label("assignee_name"),
                       host_count, security, mapped_count.label("security_cve_count"))
                .select_from(t.join(u, t.c.requester_id == u.c.id).outerjoin(assignee, t.c.assignee_id == assignee.c.id)))
        if requester_id:
            stmt = stmt.where(t.c.requester_id == requester_id)
        if assignee_id:
            stmt = stmt.where(t.c.assignee_id == assignee_id)
        if status:
            stmt = stmt.where(t.c.status == status)
        if pending:
            stmt = stmt.where(t.c.status.in_(("submitted", "reviewing")))
        if security_impact:
            stmt = stmt.where(security == security_impact)
        if unassigned:
            stmt = stmt.where(t.c.assignee_id.is_(None))
        if overdue_before:
            stmt = stmt.where(t.c.due_at.is_not(None), t.c.due_at < overdue_before,
                              t.c.status.in_(("submitted", "reviewing", "needs_changes")))
        needle = q.strip().casefold()
        if needle:
            request_no = re.fullmatch(r"sw-([0-9]{1,20})", needle)
            if request_no:
                request_number = int(request_no.group(1))
                request_id_match = t.c.id == request_number if request_number <= 2_147_483_647 else t.c.id == -1
            else:
                request_id_match = cast(t.c.id, String).like(
                    f"%{escape_like(needle.removeprefix('sw-'))}%", escape="\\")
            stmt = stmt.where(or_(func.lower(t.c.name).like(f"%{escape_like(needle)}%", escape="\\"),
                                  func.lower(t.c.product_name).like(f"%{escape_like(needle)}%", escape="\\"),
                                  func.lower(u.c.username).like(f"%{escape_like(needle)}%", escape="\\"),
                                  request_id_match))
        subquery = stmt.with_only_columns(t.c.id).order_by(None).subquery()
        pending_order = case((t.c.status.in_(("submitted", "reviewing")), 0), else_=1)
        if sort is None:
            ordering = [pending_order.asc(), t.c.due_at.asc().nulls_last(), t.c.updated_at.desc(), t.c.id.desc()]
        else:
            if sort not in {"product", "status", "security", "targets", "requester", "assignee", "due", "request_no"}:
                raise ValueError("unsupported software request sort")
            if direction not in {"asc", "desc"}:
                raise ValueError("unsupported software request sort direction")
            security_rank = case((security == "confirmed", 0), (security == "needs_review", 1),
                (security == "not_assessed", 2), (security == "no_observed_match", 3),
                (security == "not_affected", 4), else_=5)
            key = {"product": func.lower(t.c.product_name + " " + t.c.name), "status": t.c.status,
                   "security": security_rank, "targets": host_count, "requester": func.lower(u.c.username),
                   "assignee": func.lower(assignee.c.username), "due": t.c.due_at,
                   "request_no": t.c.id}[sort]
            ordered_key = key.asc() if direction == "asc" else key.desc()
            ordering = [pending_order.asc(), ordered_key.nulls_last(), t.c.updated_at.desc(), t.c.id.desc()]
        with self._conn() as c:
            total = int(c.execute(select(func.count()).select_from(subquery)).scalar_one())
            rows = c.execute(stmt.order_by(*ordering).offset(offset).limit(limit)).mappings().all()
            result = []
            for row in rows:
                data = dict(row)
                data["request_no"] = f"SW-{data['id']:06d}"
                result.append(data)
            return total, result

    def get_software_request(self, request_id: int) -> dict[str, Any] | None:
        t, requester, assignee = S.software_requests, S.users.alias("requester"), S.users.alias("assignee")
        stmt = (select(t, requester.c.username.label("requester_name"), assignee.c.username.label("assignee_name"))
                .select_from(t.join(requester, t.c.requester_id == requester.c.id)
                             .outerjoin(assignee, t.c.assignee_id == assignee.c.id)).where(t.c.id == request_id))
        with self._conn() as c:
            row = c.execute(stmt).mappings().first()
            if row is None:
                return None
            data = dict(row)
            data["request_no"] = f"SW-{data['id']:06d}"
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

    def close_host_requests(self, host_id: str, at: str) -> None:
        t, targets, events, approvals = S.software_requests, S.software_request_hosts, S.software_request_events, S.software_approvals
        with self.transaction(), self._conn(write=True) as c:
            c.execute(update(approvals).where(approvals.c.host_id == host_id, unexpired(at))
                      .values(state="revoked", ended_at=at, end_reason=HOST_DELETED))
            opened = c.execute(select(t.c.id, t.c.status, t.c.revision).select_from(t.join(targets, targets.c.request_id == t.c.id))
                               .where(targets.c.host_id == host_id, t.c.status.in_(OPEN_STATUSES)).order_by(t.c.id)).mappings().all()
            for row in opened:
                c.execute(update(t).where(t.c.id == row["id"]).values(status="withdrawn", decision_reason=HOST_DELETED,
                                                                      updated_at=at, revision=row["revision"] + 1))
                c.execute(insert(events).values(request_id=row["id"], actor_id=None, action="host_deleted", from_status=row["status"],
                    to_status="withdrawn", reason=HOST_DELETED, detail=json.dumps({"host_ids": [host_id]}),
                    revision=row["revision"] + 1, occurred_at=at))

    def approval_target(self, item: Mapping[str, Any], host_id: str, at: str) -> ApprovalTarget:
        with self._conn() as connection:
            return self._approval_target(connection, item, host_id, at)

    @staticmethod
    def _approval_target(connection: Connection, item: Mapping[str, Any], host_id: str, at: str,
                         *, lock: bool = False) -> ApprovalTarget:
        classifications, packages, approvals = S.software_classifications, S.installed_packages, S.software_approvals

        def found(statement):  # 외부 조인에는 FOR UPDATE 를 걸 수 없어 표마다 따로 읽는다
            return connection.scalars(statement.with_for_update() if lock else statement).all()

        classified = found(select(classifications.c.category).where(matches(classifications, item, PRODUCT_KEY)))
        reported = found(select(packages.c.package_type).where(packages.c.host_id == host_id, matches(packages, item)))
        ends = found(select(approvals.c.valid_until).where(approvals.c.host_id == host_id, matches(approvals, item), unexpired(at)))
        return ApprovalTarget(category=next(iter(classified), None) or reported_category(next(iter(reported), None)),
                              installed=bool(reported), centrally_allowed=bool(connection.scalar(select(centrally_allowed(item)))),
                              approved_until=max(ends, default=None))

    def _check_approval_target(self, connection: Connection, item: Mapping[str, Any], host_id: str, at: str) -> None:
        target = self._approval_target(connection, item, host_id, at, lock=True)
        if target.category != "business_app" or not target.installed:
            raise ConflictError("exact installed business application changed")
        if target.approved_until:
            raise ConflictError("exact software approval already exists")
