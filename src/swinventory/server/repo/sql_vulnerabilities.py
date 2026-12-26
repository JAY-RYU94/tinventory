"""CVE·KEV 조회 및 피드와 수동 판정 저장."""
from __future__ import annotations

import json
import sqlite3
from collections import defaultdict
from collections.abc import Iterator
from contextlib import closing, contextmanager
from typing import Any

from sqlalchemy import Float, Numeric, and_, case, cast, delete, distinct, exists, func, insert, or_, select, update, literal

from swinventory.common.kernel import kernel_release
from swinventory.server.repo import schema as S
from swinventory.server.visibility import host_scope
from swinventory.server.repo.base import ConflictError
from swinventory.server.repo.sql_impact import ACTIONABLE, ENVIRONMENT, PRODUCT, STATES, installation_impacts, installations, representative, same
from swinventory.server.repo.sql_query import escape_like, visible_host


def _scoped_match(key, observed):
    """전체 제품의 판정 메모나 다른 환경의 버전 대신 현재 보이는 설치 근거만 제공한다."""
    confirmed = [row for row in observed if row["impact_status"] == "confirmed"]
    primary = confirmed or observed
    latest = max(primary, key=lambda row: row["assessed_at"] or "")
    return {**dict(zip(PRODUCT, key)), "cve_id": latest["cve_id"],
            "match_source": latest["match_source"], "updated_at": latest["assessed_at"],
            "status": "affected_confirmed" if confirmed else "needs_review",
            "evidence": "", "conditions": "",
            "affected_versions": sorted({r["version"] for r in confirmed}),
            "needs_review_versions": sorted({r["version"] for r in observed if r["impact_status"] == "needs_review"}),
            "not_affected_versions": [], "observed_installations": observed, "installations": primary}


class SqlVulnerabilityMethods:
    def vulnerability_overview(self) -> dict[str, Any]:
        """현재 설치 버전과 저장된 CVE 제품 판정을 기준으로 개요 집계를 만든다."""
        cve, kev = S.vulnerability_cves, S.kev_entries
        impact = installation_impacts()
        summary = (select(impact.c.cve_id,
                          func.max(case((impact.c.impact_status == "confirmed", 1), else_=0)).label("confirmed"),
                          func.max(case((impact.c.impact_status == "needs_review", 1), else_=0)).label("review"))
                   .group_by(impact.c.cve_id).subquery())
        severity = func.upper(func.trim(func.coalesce(cve.c.cvss_severity, "")))
        stmt = (select(severity, func.sum(summary.c.confirmed), func.sum(summary.c.review),
                       func.sum(case((kev.c.cve_id.is_not(None), summary.c.confirmed), else_=0)))
                .select_from(summary.join(cve, cve.c.cve_id == summary.c.cve_id)
                             .outerjoin(kev, kev.c.cve_id == summary.c.cve_id)).group_by(severity))
        counts = {name: 0 for name in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNSCORED")}
        confirmed_count = review_count = kev_count = 0
        with self._conn() as conn:
            for value, confirmed, review, known in conn.execute(stmt):
                counts[value if value in counts else "UNSCORED"] += int(confirmed)
                confirmed_count += int(confirmed)
                review_count += int(review)
                kev_count += int(known)
        return {
            "confirmed_cve_count": confirmed_count,
            "needs_review_cve_count": review_count,
            "confirmed_kev_cve_count": kev_count,
            "severity_distribution": [
                {"severity": severity, "cve_count": counts[severity]}
                for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNSCORED")
            ],
        }

    # --- CVE / KEV -------------------------------------------------------
    def _vulnerability_query(self, q: str, kev_only: bool, impact_status: str | None,
                             host_id: str | None = None, product_source: str | None = None,
                             product_name: str | None = None, product_arch: str | None = None,
                             product_version: str | None = None):
        cve, kev = S.vulnerability_cves, S.kev_entries
        scoped = host_scope.get() is not None
        i = installation_impacts()
        filters = [(i.c.host_id, host_id), (i.c.source, product_source), (i.c.name, product_name),
                   (i.c.arch, product_arch), (i.c.version, product_version)]
        predicates = [col == value for col, value in filters if value is not None]
        if predicates:
            i = select(i).where(*predicates).subquery()
        totals = (select(i.c.cve_id, representative(i.c.impact_status).label("status"),
                         *(func.count(distinct(case((i.c.impact_status == state, i.c.host_id))))
                           .label(f"{state}_host_count") for state in STATES),
                         func.count(case((i.c.impact_status == "confirmed", 1))).label("install_count"))
                  .group_by(i.c.cve_id).subquery())
        counts = {s: func.coalesce(totals.c[f"{s}_host_count"], 0).label(f"{s}_host_count") for s in STATES}
        impact = func.coalesce(totals.c.status, "not_assessed").label("impact_status")
        joined = cve.outerjoin(kev, kev.c.cve_id == cve.c.cve_id)
        join_condition = totals.c.cve_id == cve.c.cve_id
        joined = joined.join(totals, join_condition) if predicates or scoped else joined.outerjoin(totals, join_condition)
        stmt = select(cve.c.cve_id, cve.c.description, cve.c.published_at, cve.c.modified_at, cve.c.cvss_score,
                      cve.c.cvss_severity, cve.c.nvd_status, kev.c.vendor, kev.c.product, kev.c.date_added,
                      kev.c.due_date, kev.c.ransomware_use, kev.c.catalog_version, impact,
                      counts["confirmed"].label("host_count"), *counts.values(),
                      func.coalesce(totals.c.install_count, 0).label("install_count")).select_from(joined)
        if q:
            pattern = f"%{escape_like(q.casefold())}%"
            m = i if scoped else S.vulnerability_product_matches
            mapped_product_match = exists(select(m.c.cve_id).where(
                m.c.cve_id == cve.c.cve_id, func.lower(m.c.name).like(pattern, escape="\\")).correlate(cve))
            stmt = stmt.where(or_(func.lower(cve.c.cve_id).like(pattern, escape="\\"),
                                  func.lower(cve.c.description).like(pattern, escape="\\"),
                                  func.lower(kev.c.vendor).like(pattern, escape="\\"),
                                  func.lower(kev.c.product).like(pattern, escape="\\"), mapped_product_match))
        if kev_only:
            stmt = stmt.where(kev.c.cve_id.is_not(None))
        if impact_status == "affected":
            stmt = stmt.where(or_(counts["confirmed"] > 0, counts["needs_review"] > 0))
        elif impact_status == "not_assessed":
            stmt = stmt.where(or_(totals.c.cve_id.is_(None), counts["not_assessed"] > 0))
        elif impact_status:
            stmt = stmt.where(counts[impact_status] > 0)
        return stmt, i

    def _vulnerability_order(self, stmt, sort, direction):
        cve, kev = S.vulnerability_cves, S.kev_entries
        priority = case((kev.c.cve_id.is_not(None), 0), else_=1)
        if self._engine.dialect.name == "postgresql":
            valid_score = cve.c.cvss_score.op("~")(r"^[0-9]+(\.[0-9]+)?$")
            numeric_score = case((valid_score, cast(cve.c.cvss_score, Numeric())), else_=None)
        else:
            score_text = cve.c.cvss_score
            valid_score = and_(score_text.is_not(None), score_text != "",
                score_text.op("NOT GLOB")("*[^0-9.]*"),
                func.length(score_text) - func.length(func.replace(score_text, ".", "")) <= 1,
                func.replace(score_text, ".", "") != "")
            numeric_score = case((valid_score, cast(score_text, Float())), else_=None)

        order = [priority, kev.c.date_added.desc(), numeric_score.desc().nulls_last()]
        if sort:
            options = {"cve": cve.c.cve_id, "score": numeric_score, "modified": cve.c.modified_at,
                       "kev": case((kev.c.cve_id.is_not(None), 1), else_=0),
                       **{key: stmt.selected_columns[f"{key}_host_count"] for key in STATES}}
            field = options[sort]
            order = [(field.desc() if direction == "desc" else field.asc()).nulls_last()]
        return [*order, cve.c.cve_id]

    def list_vulnerabilities(self, *, q: str = "", kev_only: bool = False, impact_status: str | None = None,
                             offset: int = 0, limit: int = 50, host_id: str | None = None,
                             product_source: str | None = None, product_name: str | None = None,
                             product_arch: str | None = None, product_version: str | None = None,
                             sort: str | None = None, direction: str = "asc") -> tuple[int, list[dict[str, Any]]]:
        stmt, _ = self._vulnerability_query(q, kev_only, impact_status, host_id, product_source,
            product_name, product_arch, product_version)
        total_query = stmt.with_only_columns(S.vulnerability_cves.c.cve_id).subquery()
        order = self._vulnerability_order(stmt, sort, direction)
        with self._conn() as c:
            total = int(c.execute(select(func.count()).select_from(total_query)).scalar_one())
            rows = c.execute(stmt.order_by(*order).offset(offset).limit(limit)).mappings().all()
            return total, [dict(r) for r in rows]

    def iter_vulnerability_installations(self, *, q: str, kev_only: bool, impact_status: str | None,
                                         host_id: str | None = None, product_source: str | None = None,
                                         product_name: str | None = None, product_arch: str | None = None,
                                         product_version: str | None = None, sort: str | None = None,
                                         direction: str = "asc") -> Iterator[dict[str, Any]]:
        """목록의 정렬·검색 범위를 유지하고 그 안에서 판정이 일치하는 설치만 내보낸다."""
        stmt, i = self._vulnerability_query(q, kev_only, impact_status, host_id, product_source,
            product_name, product_arch, product_version)
        order = self._vulnerability_order(stmt, sort, direction)
        cve, kev = S.vulnerability_cves, S.kev_entries
        stmt = (stmt.join_from(cve, i, i.c.cve_id == cve.c.cve_id)
                .with_only_columns(i.c.hostname, i.c.host_id, i.c.name, i.c.version, i.c.source, i.c.arch,
                    i.c.impact_status, i.c.match_source, i.c.advisories, i.c.assessed_at,
                    cve.c.cve_id, cve.c.description, cve.c.cvss_severity, cve.c.cvss_score,
                    cve.c.published_at, cve.c.modified_at, kev.c.cve_id.is_not(None).label("kev"),
                    kev.c.vulnerability_name, kev.c.required_action, kev.c.due_date)
                .order_by(*order, i.c.hostname, i.c.host_id, i.c.name, i.c.source, i.c.arch, i.c.version))
        if impact_status:
            states = ACTIONABLE if impact_status == "affected" else (impact_status,)
            stmt = stmt.where(i.c.impact_status.in_(states))
        with self._conn() as conn:
            for row in conn.execute(stmt.execution_options(yield_per=500)).mappings():
                yield dict(row)

    def vulnerability_detail(self, cve_id: str) -> dict[str, Any] | None:
        c, k = S.vulnerability_cves, S.kev_entries
        m, v = S.vulnerability_product_matches, S.vulnerability_match_versions
        i = installation_impacts()
        with self._conn() as conn:
            row = conn.execute(select(c).where(c.c.cve_id == cve_id)).mappings().first()
            if row is None:
                return None
            data = dict(row)
            for key in ("cvss_metrics", "references", "configurations"):
                data[key] = json.loads(data[key] or ("{}" if key == "cvss_metrics" else "[]"))
            kev = conn.execute(select(k).where(k.c.cve_id == cve_id)).mappings().first()
            data["kev"] = dict(kev) if kev else None
            by_product = defaultdict(list)
            versions = defaultdict(list)
            # 커널과 패키지가 같은 최신 스냅샷에 수집됐을 때만 실행 릴리스를 비교한다.
            k = S.host_kernel_state
            kernel, packages = S.host_source_freshness.alias(), S.host_source_freshness.alias()
            current = (k.join(kernel, and_(kernel.c.host_id == k.c.host_id, kernel.c.source == "kernel"))
                       .join(packages, and_(packages.c.host_id == k.c.host_id,
                                            packages.c.source.in_(("software.rpm", "software.dpkg")))))
            running = (select(k.c.running).select_from(current).where(
                k.c.host_id == i.c.host_id, kernel.c.last_success_at == i.c.last_snapshot_at,
                packages.c.source == literal("software.") + i.c.source,
                packages.c.last_success_at == i.c.last_snapshot_at).scalar_subquery())
            rows = (select(i, running.label("running")).where(i.c.cve_id == cve_id)
                    .order_by(i.c.hostname, i.c.version, i.c.host_id))
            for row in conn.execute(rows).mappings():
                item = dict(row)
                current_release = item.pop("running")
                release = kernel_release(row["source"], row["name"], row["version"], row["arch"])
                if release:
                    item["kernel_release"] = release
                    item["is_running_kernel"] = release == current_release if current_release else None
                by_product[tuple(row[key] for key in PRODUCT)].append(item)
            if host_scope.get() is not None:
                if not by_product:
                    return None
                data["matches"] = [_scoped_match(key, items) for key, items in sorted(by_product.items())]
                data["feed_status"] = self._feed_status(conn)
                return data
            maps = conn.execute(select(m).where(m.c.cve_id == cve_id).order_by(m.c.name, m.c.source)).mappings().all()
            for row in conn.execute(select(v).where(v.c.cve_id == cve_id).order_by(v.c.version)).mappings():
                versions[tuple(row[key] for key in PRODUCT)].append(row)
            details = []
            for mapping in maps:
                item = dict(mapping)
                key = tuple(item[field] for field in PRODUCT)
                observed = by_product[key]
                for field, status in (("affected_versions", "affected_confirmed"),
                                      ("needs_review_versions", "needs_review"),
                                      ("not_affected_versions", "not_affected")):
                    item[field] = [row["version"] for row in versions[key] if row["status"] == status]
                item["observed_installations"] = observed
                status = "confirmed" if item["status"] == "affected_confirmed" else item["status"]
                item["installations"] = [row.copy() for row in observed if row["impact_status"] == status]
                details.append(item)
            data["matches"] = details
            data["feed_status"] = self._feed_status(conn)
            return data

    def update_vulnerability_match(self, cve_id: str, source: str, name: str, arch: str,
                                   values: dict[str, Any], actor_id: str, at: str,
                                   expected_revision: int | None) -> dict[str, Any]:
        m, ev, v, cve, p = (S.vulnerability_product_matches, S.vulnerability_match_events,
                            S.vulnerability_match_versions, S.vulnerability_cves, installations())
        with self.transaction(), self._conn(write=True) as conn:
            if conn.execute(select(cve.c.cve_id).where(cve.c.cve_id == cve_id)).first() is None:
                raise KeyError("CVE not found")
            installed = conn.scalars(select(p.c.version).distinct().where(
                p.c.source == source, p.c.name == name, p.c.arch == arch)).all()
            if not installed:
                raise KeyError("software product not found")
            current = conn.execute(select(m).where(and_(m.c.cve_id == cve_id, m.c.source == source,
                m.c.name == name, m.c.arch == arch))).mappings().first()
            if current is None:
                if expected_revision is not None:
                    raise ConflictError("vulnerability match changed")
                revision, old = 1, None
                conn.execute(insert(m).values(cve_id=cve_id, source=source, name=name, arch=arch,
                    **{k: value for k, value in values.items() if k != "affected_versions"},
                    affected_versions=json.dumps(values.get("affected_versions", [])),
                    match_source="manual", updated_by=actor_id, updated_at=at, revision=revision))
            else:
                if expected_revision is None or current["revision"] != expected_revision:
                    raise ConflictError("vulnerability match changed")
                revision, old = expected_revision + 1, current["status"]
                result = conn.execute(update(m).where(and_(m.c.cve_id == cve_id, m.c.source == source,
                    m.c.name == name, m.c.arch == arch, m.c.revision == expected_revision)).values(
                    **{k: value for k, value in values.items() if k != "affected_versions"},
                    affected_versions=json.dumps(values.get("affected_versions", [])),
                    match_source="manual", updated_by=actor_id, updated_at=at, revision=revision))
                if result.rowcount != 1:
                    raise ConflictError("vulnerability match changed")
            conn.execute(delete(v).where(and_(v.c.cve_id == cve_id, v.c.source == source,
                v.c.name == name, v.c.arch == arch)))
            versions = values.get("affected_versions") or installed
            if versions:
                conn.execute(insert(v), [dict(cve_id=cve_id, source=source, name=name, arch=arch, version=version,
                                              status=values["status"])
                                         for version in versions])
            conn.execute(insert(ev).values(cve_id=cve_id, source=source, name=name, arch=arch,
                old_status=old, new_status=values["status"], evidence=values["evidence"],
                changed_by=actor_id, changed_at=at))
            return {"cve_id": cve_id, "source": source, "name": name, "arch": arch, **values,
                    "updated_by": actor_id, "updated_at": at, "revision": revision}

    @contextmanager
    def vulnerability_sync_lock(self):
        # SQLite의 단일 서버와 PostgreSQL 다중 서버 모두 긴 쓰기 트랜잭션 없이 보호한다.
        if not self._feed_lock.acquire(blocking=False):
            yield False
            return
        try:
            if self._engine.dialect.name == "sqlite":
                with self._engine.connect() as conn:
                    path = conn.exec_driver_sql("PRAGMA database_list").first()[2]
                if not path:  # 메모리 DB는 현재 프로세스에서만 공유한다.
                    yield True
                    return
                # 같은 파일을 연 다른 워커와도 직렬화한다. 별도 파일이라 피드 수집 중
                # 본 DB의 쓰기를 막지 않고, 비정상 종료해도 OS가 잠금을 회수한다.
                with closing(sqlite3.connect(path + ".feeds.lock", timeout=0)) as lock:
                    try:
                        lock.execute("BEGIN IMMEDIATE")
                    except sqlite3.OperationalError as exc:
                        if getattr(exc, "sqlite_errorcode", None) != sqlite3.SQLITE_BUSY:
                            raise
                        yield False
                    else:
                        yield True
                return
            with self._engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
                key = 0x5357494E56464545
                acquired = conn.scalar(select(func.pg_try_advisory_lock(key)))
                try:
                    yield acquired
                finally:
                    if acquired:
                        try:
                            conn.execute(select(func.pg_advisory_unlock(key)))
                        except Exception:
                            conn.invalidate()
                            raise
        finally:
            self._feed_lock.release()

    @staticmethod
    def _feed_status(conn) -> list[dict[str, Any]]:
        t = S.vulnerability_feed_status
        rows = [dict(r) for r in conn.execute(select(t).order_by(t.c.source)).mappings()]
        if host_scope.get() is not None:
            for row in rows:
                row.update(last_error="", data_version="", records=None)
        return rows

    def vulnerability_feed_status(self) -> list[dict[str, Any]]:
        with self._conn() as c:
            return self._feed_status(c)

    def replace_cisa_kev(self, values: list[dict[str, Any]], catalog_version: str, fetched_at: str) -> None:
        k, cve = S.kev_entries, S.vulnerability_cves
        with self.transaction(), self._conn(write=True) as conn:
            conn.execute(delete(k))
            for value in values:
                cid = value["cve_id"]
                current = conn.execute(select(cve.c.cve_id).where(cve.c.cve_id == cid)).first()
                if current:
                    conn.execute(update(cve).where(cve.c.cve_id == cid).values(
                        description=value["description"], modified_at=value.get("modified_at"),
                        references=json.dumps(value.get("references", []), sort_keys=True)))
                else:
                    conn.execute(insert(cve).values(cve_id=cid, description=value["description"], published_at=None,
                        modified_at=value.get("modified_at"), cvss_score=None, cvss_severity=None,
                        cvss_metrics="{}", nvd_status="", references=json.dumps(value.get("references", []), sort_keys=True),
                        configurations="[]", nvd_fetched_at=None))
                conn.execute(insert(k).values(cve_id=cid, vendor=value["vendor"], product=value["product"],
                    vulnerability_name=value["vulnerability_name"], date_added=value["date_added"], due_date=value["due_date"],
                    ransomware_use=value["ransomware_use"], required_action=value["required_action"], notes=value["notes"],
                    catalog_version=catalog_version, fetched_at=fetched_at))

    def upsert_nvd_vulnerabilities(self, values: list[dict[str, Any]], fetched_at: str) -> None:
        t = S.vulnerability_cves
        with self.transaction(), self._conn(write=True) as conn:
            for value in values:
                data = {**value, "cvss_metrics": json.dumps(value["cvss_metrics"], sort_keys=True),
                        "references": json.dumps(value["references"], sort_keys=True),
                        "configurations": json.dumps(value["configurations"], sort_keys=True),
                        "nvd_fetched_at": fetched_at}
                if conn.execute(select(t.c.cve_id).where(t.c.cve_id == value["cve_id"])).first():
                    conn.execute(update(t).where(t.c.cve_id == value["cve_id"]).values(**{k: v for k, v in data.items() if k != "cve_id"}))
                else:
                    conn.execute(insert(t).values(**data))

    def vulnerability_mapping_inputs(self) -> list[dict[str, Any]]:
        p, h = S.installed_packages, S.hosts
        stmt = (select(p.c.source, p.c.name, p.c.arch, p.c.version, p.c.source_name, p.c.source_version,
                       h.c.os_family, h.c.os_name, h.c.os_version).distinct()
                .select_from(p.join(h, h.c.host_id == p.c.host_id))
                .order_by(p.c.source, p.c.name, p.c.arch, p.c.version, h.c.os_name, h.c.os_version))
        with self._conn() as conn:
            return [dict(row) for row in conn.execute(stmt).mappings()]

    def windows_vulnerability_inputs(self) -> list[dict[str, Any]]:
        p = installations()
        stmt = (select(*(p.c[key] for key in (*PRODUCT, "version", *ENVIRONMENT))).distinct()
                .where(func.lower(p.c.os_family) == "windows",
                       p.c.source.in_(("windows_os", "win_registry")), p.c.version != ""))
        with self._conn() as conn:
            return [dict(row) for row in conn.execute(stmt).mappings()]

    def windows_vulnerability_cves(self) -> Iterator[dict[str, Any]]:
        table = S.vulnerability_cves
        stmt = (select(table.c.cve_id, table.c.configurations)
                .where(table.c.configurations != "[]", func.lower(table.c.nvd_status) != "rejected")
                .execution_options(yield_per=200))
        with self._conn() as conn:
            for row in conn.execute(stmt).mappings():
                try:
                    configurations = json.loads(row["configurations"] or "[]")
                except (ValueError, TypeError):
                    continue
                if isinstance(configurations, list) and configurations:
                    yield {"cve_id": row["cve_id"], "configurations": configurations}

    def vulnerability_product_search(self, q: str, limit: int = 100) -> list[dict[str, Any]]:
        p, h, k = S.installed_packages, S.hosts, S.host_kernel_state
        needle = q.casefold().strip()
        pattern = f"%{escape_like(needle)}%"
        stmt = (select(p.c.source, p.c.name, p.c.arch).where(visible_host(p.c.host_id))
                .group_by(p.c.source, p.c.name, p.c.arch)
                .order_by(p.c.name, p.c.source, p.c.arch))
        if needle:
            stmt = stmt.where(func.lower(p.c.name).like(pattern, escape="\\"))
        windows_stmt = (select(h.c.os_name.label("name"))
                        .select_from(h.join(k, k.c.host_id == h.c.host_id))
                        .where(visible_host(h.c.host_id), and_(func.lower(h.c.os_family) == "windows", h.c.os_name != "", k.c.running != ""))
                        .group_by(h.c.os_name))
        if needle:
            windows_stmt = windows_stmt.where(func.lower(h.c.os_name).like(pattern, escape="\\"))
        with self._conn() as conn:
            products = [dict(row) for row in conn.execute(stmt).mappings()]
            products.extend({"source": "windows_os", "name": row["name"], "arch": ""}
                            for row in conn.execute(windows_stmt).mappings())
        return sorted(products, key=lambda row: (row["name"].casefold(), row["source"], row["arch"]))[:limit]

    def upsert_osv_vulnerabilities(self, values: list[dict[str, Any]], fetched_at: str) -> None:
        """OSV에서 발견된 CVE를 조회 가능하게 추가하되 기존 NVD 원자료는 덮지 않는다."""
        table = S.vulnerability_cves
        with self.transaction(), self._conn(write=True) as conn:
            for value in values:
                if conn.execute(select(table.c.cve_id).where(table.c.cve_id == value["cve_id"])).first():
                    continue
                conn.execute(insert(table).values(cve_id=value["cve_id"],
                    description=value.get("description", ""), published_at=None,
                    modified_at=value.get("modified_at"), cvss_score=None, cvss_severity=None,
                    cvss_metrics="{}", nvd_status="", references=json.dumps(value.get("references", []), sort_keys=True),
                    configurations="[]", nvd_fetched_at=None))

    def replace_automated_vulnerability_matches(self, values: list[dict[str, Any]], actor_id: str,
                                                at: str, match_source: str = "osv") -> int:
        m, v, a = S.vulnerability_product_matches, S.vulnerability_match_versions, S.vulnerability_contexts
        key_fields = ("cve_id", *PRODUCT)
        # 수동 저장과 같은 직렬화 경계를 사용하되 외부 통신은 모두 완료된 상태다.
        with self.transaction(), self._conn(write=True) as conn:
            previous = {tuple(row[:-2]): (row[-2], row[-1]) for row in conn.execute(
                select(*(m.c[k] for k in key_fields), m.c.match_source, m.c.revision))}
            generation_key = f"vulnerability_revision_{match_source}"
            revision = max(int(self.get_setting(generation_key) or 0),
                           max((n for source, n in previous.values() if source == match_source), default=0)) + 1
            self.set_setting(generation_key, str(revision), at)
            old = exists(select(m.c.cve_id).where(same(m, v, key_fields), m.c.match_source == match_source))
            conn.execute(delete(v).where(old))
            conn.execute(delete(m).where(m.c.match_source == match_source))
            # 수동 판정 제품에도 다른 버전의 자동 근거가 추가·삭제될 수 있다.
            manual = {key for key, (source, _) in previous.items() if source == "manual"}
            changed = set()
            if manual:
                prior_contexts = select(*(a.c[k] for k in key_fields)).where(a.c.match_source == match_source).distinct()
                changed.update(tuple(row) for row in conn.execute(prior_contexts) if tuple(row) in manual)
            conn.execute(delete(a).where(a.c.match_source == match_source))
            products, versions, contexts = [], [], []
            for value in values:
                key = {k: value[k] for k in key_fields}
                confirmed = sorted(set(value.get("confirmed_versions", [])))
                review = sorted(set(value.get("review_versions", [])) - set(confirmed))
                if not confirmed and not review:
                    continue
                origin, _ = previous.get(tuple(key.values()), (match_source, None))
                if origin not in ("manual", match_source):
                    continue
                seen = set()
                for row in value["contexts"]:
                    environment = {k: row.get(k) or "" for k in ("version", *ENVIRONMENT)}
                    signature = tuple(environment.values())
                    if signature in seen:
                        continue
                    seen.add(signature)
                    contexts.append({**key, **environment, "status": row["status"], "match_source": match_source,
                                     "updated_at": at, "advisories": row.get("advisories", "")})
                if origin == "manual":
                    changed.add(tuple(key.values()))
                    continue
                products.append({**key, "status": "affected_confirmed" if confirmed else "needs_review",
                                 "evidence": value["evidence"], "conditions": value.get("conditions", ""),
                                 "affected_versions": json.dumps(confirmed), "match_source": match_source,
                                 "updated_by": actor_id, "updated_at": at, "revision": revision})
                for status, items in (("affected_confirmed", confirmed), ("needs_review", review)):
                    versions.extend({**key, "version": version, "status": status} for version in items)
            for key in sorted(changed):
                conn.execute(update(m).where(*(m.c[k] == value for k, value in zip(key_fields, key)))
                             .values(revision=m.c.revision + 1))
            for table, rows in ((m, products), (v, versions), (a, contexts)):
                if rows:
                    conn.execute(insert(table), rows)
            return len(products)

    def record_vulnerability_feed(self, source: str, state: str, attempted_at: str, succeeded_at: str | None,
                                  error: str, data_version: str, records: int) -> None:
        t = S.vulnerability_feed_status
        with self.transaction(), self._conn(write=True) as conn:
            current = conn.execute(select(t).where(t.c.source == source)).mappings().first()
            if current is None:
                values = dict(source=source, state=state, last_success_at=succeeded_at,
                    last_attempt_at=attempted_at, last_error=error, data_version=data_version, records=records)
                conn.execute(insert(t).values(**values))
            elif succeeded_at:
                conn.execute(update(t).where(t.c.source == source).values(state=state,
                    last_success_at=succeeded_at, last_attempt_at=attempted_at, last_error=error,
                    data_version=data_version, records=records))
            elif state == "partial":
                conn.execute(update(t).where(t.c.source == source).values(state=state,
                    last_attempt_at=attempted_at, last_error=error, data_version=data_version, records=records))
            else:
                # 실패 시 이전 성공 데이터와 버전은 보존한다.
                conn.execute(update(t).where(t.c.source == source).values(state="failed",
                    last_attempt_at=attempted_at, last_error=error))
