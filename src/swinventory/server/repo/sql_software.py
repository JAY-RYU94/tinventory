"""소프트웨어 집계와 설치 호스트 조회 SQL."""
from __future__ import annotations

import json
from collections import defaultdict
from typing import Any

from sqlalchemy import Text, cast, column, distinct, func, literal, or_, select
from sqlalchemy.dialects.postgresql import JSONB

from swinventory.common.versioning import version_key
from swinventory.server.repo import schema as S
from swinventory.server.repo.sql_version_policy import apply_version_policies
from swinventory.server.repo.software import CatalogSort, Direction, InstallationSort, LinkedAsset, PackageType
from swinventory.server.repo.sql_query import escape_like, visible_host


def _linked_asset_rows(assets: list[LinkedAsset], dialect: str):
    """자산 대장의 실제 매칭 결과를 한 개의 바인딩으로 넘겨 DB에서 검색·정렬한다."""
    fields = ("host_id", "asset_no", "primary_owner", "secondary_owner")
    data = json.dumps(assets, ensure_ascii=False)
    if dialect == "postgresql":
        return (func.jsonb_to_recordset(cast(literal(data, Text), JSONB))
                .table_valued(*(column(field, Text) for field in fields))
                .render_derived(name="linked_assets", with_types=True))
    items = func.json_each(data).table_valued("value")
    return select(*(cast(func.json_extract(items.c.value, f"$.{field}"), Text).label(field)
                    for field in fields)).subquery("linked_assets")


class SqlSoftwareMethods:
    @staticmethod
    def _catalog(q: str, host_id: str | None, package_type: PackageType | None = None):
        p = S.installed_packages
        stmt = (select(p.c.name, func.count(distinct(p.c.host_id)).label("host_count"),
                       func.count(distinct(p.c.version)).label("version_count"))
                .where(visible_host(p.c.host_id)).group_by(p.c.name))
        if q:
            stmt = stmt.where(func.lower(p.c.name).like(f"%{escape_like(q.lower())}%", escape="\\"))
        if package_type:
            stmt = stmt.where(p.c.package_type == package_type)
        if host_id is not None:
            stmt = stmt.where(p.c.host_id == host_id)
        return stmt

    def software_search(self, q: str = "", limit: int = 100, host_id: str | None = None) -> list[dict[str, Any]]:
        stmt = self._catalog(q, host_id).order_by(S.installed_packages.c.name).limit(limit)
        with self._conn() as c:
            return [dict(r) for r in c.execute(stmt).mappings()]

    def software_catalog(self, q: str, host: str | None, sort: CatalogSort, direction: Direction,
                         offset: int, limit: int, package_type: PackageType | None = None) -> tuple[int, list[dict[str, Any]]]:
        products = self._catalog(q, host, package_type).subquery()
        key = {"name": func.lower(products.c.name), "versions": products.c.version_count,
               "hosts": products.c.host_count}[sort]
        order = key.desc() if direction == "desc" else key.asc()
        with self._conn() as connection:
            total = connection.scalar(select(func.count()).select_from(products))
            rows = connection.execute(select(products).order_by(order, products.c.name).offset(offset).limit(limit))
            return total, [dict(row) for row in rows.mappings()]

    def software_versions(self, name: str, host: str | None, package_type: PackageType | None = None) -> list[dict[str, Any]]:
        p = S.installed_packages
        stmt = (select(p.c.version, func.count(distinct(p.c.host_id)).label("host_count"))
                .where(p.c.name == name, visible_host(p.c.host_id)).group_by(p.c.version))
        if package_type:
            stmt = stmt.where(p.c.package_type == package_type)
        if host is not None:
            stmt = stmt.where(p.c.host_id == host)
        with self._conn() as connection:
            versions = [dict(row) for row in connection.execute(stmt).mappings()]
        return sorted(versions, key=lambda row: version_key(row["version"]), reverse=True)

    def software_installations(self, name: str, version: str, *, host: str | None, q: str,
                               sort: InstallationSort, direction: Direction, offset: int, limit: int,
                               linked_assets: list[LinkedAsset], package_type: PackageType | None = None) -> tuple[int, int, list[dict[str, Any]]]:
        p, h = S.installed_packages, S.hosts
        match = [visible_host(p.c.host_id), p.c.name == name, p.c.version == version]
        if package_type:
            match.append(p.c.package_type == package_type)
        if host is not None:
            match.append(p.c.host_id == host)
        from_clause = p.join(h, h.c.host_id == p.c.host_id)
        sort_keys = {"hostname": h.c.hostname, "arch": p.c.arch, "source": p.c.source,
                     "asset_no": literal(None), "owners": literal(None)}
        searchable = [h.c.hostname, h.c.host_id, p.c.arch, p.c.source, p.c.version]
        with self._conn() as connection:
            if linked_assets:
                assets = _linked_asset_rows(linked_assets, connection.dialect.name)
                from_clause = from_clause.outerjoin(assets, assets.c.host_id == p.c.host_id)
                sort_keys["asset_no"] = assets.c.asset_no
                sort_keys["owners"] = func.trim(assets.c.primary_owner + literal(" ") + assets.c.secondary_owner)
                searchable.extend((assets.c.asset_no, assets.c.primary_owner, assets.c.secondary_owner))
            if q:
                pattern = f"%{escape_like(q.lower())}%"
                match.append(or_(*(func.lower(field).like(pattern, escape="\\") for field in searchable)))
            totals = select(func.count(), func.count(distinct(p.c.host_id))).select_from(from_clause).where(*match)
            total, host_count = connection.execute(totals).one()
            key = func.nullif(func.lower(sort_keys[sort]), "")
            order = key.desc() if direction == "desc" else key.asc()
            stmt = (select(p.c.host_id, h.c.hostname, p.c.version, p.c.arch, p.c.source)
                    .select_from(from_clause).where(*match)
                    .order_by(order.nulls_last(), h.c.hostname, p.c.host_id, p.c.source, p.c.arch)
                    .offset(offset).limit(limit))
            rows = [dict(row) for row in connection.execute(stmt).mappings()]
            apply_version_policies(connection, rows, product_name=name)
            return total, host_count, rows

    def software_hosts(self, q: str = "", host_id: str | None = None) -> list[dict[str, Any]]:
        """서버별 설치 항목 수만 조회한다. 전체 패키지 본문은 펼친 서버에서만 가져온다."""
        p, h = S.installed_packages, S.hosts
        stmt = (select(p.c.host_id, h.c.hostname, func.count().label("package_count"))
                .select_from(p.join(h, h.c.host_id == p.c.host_id))
                .where(visible_host(p.c.host_id)).group_by(p.c.host_id, h.c.hostname).order_by(h.c.hostname, p.c.host_id))
        if q:
            stmt = stmt.where(func.lower(p.c.name).like(f"%{escape_like(q.lower())}%", escape="\\"))
        if host_id is not None:
            stmt = stmt.where(p.c.host_id == host_id)
        with self._conn() as c:
            return [dict(r) for r in c.execute(stmt).mappings()]

    def software_detail(self, name: str) -> dict[str, Any] | None:
        p, h = S.installed_packages, S.hosts
        with self._conn() as c:
            hosts = c.execute(
                select(p.c.host_id, h.c.hostname, p.c.version, p.c.arch, p.c.source)
                .select_from(p.join(h, h.c.host_id == p.c.host_id))
                .where(p.c.name == name, visible_host(p.c.host_id)).order_by(p.c.host_id, p.c.version)).mappings().all()
        if not hosts:
            return None
        counts: dict[str, set[str]] = defaultdict(set)
        for r in hosts:
            counts[r["version"]].add(r["host_id"])
        versions = [{"version": v, "host_count": len(ids)}
                    for v, ids in sorted(counts.items(), key=lambda kv: version_key(kv[0]), reverse=True)]
        return {"name": name, "versions": versions, "hosts": [dict(r) for r in hosts]}
