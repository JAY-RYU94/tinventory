"""소프트웨어 집계와 설치 호스트 조회 SQL."""
from __future__ import annotations

import json
from collections import Counter, defaultdict
from typing import Any, Iterable, Mapping

from sqlalchemy import Select, Text, cast, column, distinct, func, literal, select
from sqlalchemy.dialects.postgresql import JSONB

from swinventory.common.versioning import version_key
from swinventory.server.repo import schema as S
from swinventory.server.repo.software import CatalogSort, Direction, InstallationSort, LinkedAsset, PackageType, SoftwareInventoryRepository
from swinventory.server.repo.sql_base import SqlMethods
from swinventory.server.repo.sql_query import found_in, one_of
from swinventory.server.repo.sql_version_policy import apply_version_policies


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


_HOST_COUNT = func.count(distinct(S.installed_packages.c.host_id)).label("host_count")
_VERSION_COUNT = func.count(distinct(S.installed_packages.c.version)).label("version_count")


def _software(*columns: Any) -> Select:
    """출처와 이름으로 묶는다. 이름 색인의 순서를 그대로 쓸 수 있게 이름을 앞에 둔다."""
    p = S.installed_packages
    return select(p.c.source, p.c.name, *columns).group_by(p.c.name, p.c.source)


def _newest_first(versions: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """출처별로 모으고 그 안에서 새 버전부터 놓는다. 버전의 높낮이는 같은 출처 안에서만 비교할 수 있다."""
    newest = sorted(versions, key=lambda row: version_key(row["version"]), reverse=True)
    return [dict(row) for row in sorted(newest, key=lambda row: row["source"])]


class SqlSoftwareMethods(SqlMethods, SoftwareInventoryRepository):
    def _installed(self, q: str, source: str | None, host: str | None, package_type: PackageType | None = None) -> list[Any]:
        """볼 수 있는 서버의 설치 항목을 이름·출처·서버·유형으로 거르는 조건."""
        p = S.installed_packages
        exact = ((p.c.source, source), (p.c.host_id, host), (p.c.package_type, package_type))
        return [self._seen(p.c.host_id), *([found_in(q, p.c.name)] if q else []),
                *(column == value for column, value in exact if value is not None)]

    def software_search(self, q: str, limit: int, *, source: str | None, host: str | None) -> list[dict[str, Any]]:
        p = S.installed_packages
        stmt = _software(_HOST_COUNT, _VERSION_COUNT).where(*self._installed(q, source, host)).order_by(p.c.name, p.c.source).limit(limit)
        with self._conn() as c:
            return [dict(r) for r in c.execute(stmt).mappings()]

    def software_catalog(self, q: str, *, source: str | None, host: str | None, package_type: PackageType | None, sort: CatalogSort,
                         direction: Direction, offset: int, limit: int) -> tuple[int, list[dict[str, Any]]]:
        p = S.installed_packages
        key = {"name": func.lower(p.c.name), "source": p.c.source, "versions": _VERSION_COUNT, "hosts": _HOST_COUNT}[sort]
        order = [key.desc() if direction == "desc" else key.asc(), func.lower(p.c.name), p.c.name, p.c.source]
        found = _software().where(*self._installed(q, source, host, package_type))
        with self._snapshot() as c:
            total = c.scalar(select(func.count()).select_from(found.subquery()))
            # 한 쪽에 나올 소프트웨어를 먼저 고르고 그것만 센다. 전체를 세면 서버 1,000대에서 몇 배 느리다.
            page = [(row.source, row.name) for row in c.execute(found.order_by(*order).offset(offset).limit(limit))]
            named = _software(_HOST_COUNT, _VERSION_COUNT).where(one_of(p.c.name, {name for _, name in page}),
                                                                 *self._installed("", None, host, package_type))
            counted = {(row["source"], row["name"]): dict(row) for row in c.execute(named).mappings()}
        sources = Counter(name for _, name in counted)  # 이름이 같은 소프트웨어가 다른 출처에도 있는지
        return total, [{**counted[software], "source_count": sources[software[1]]} for software in page]

    def software_versions(self, name: str, *, source: str | None, host: str | None, package_type: PackageType | None) -> list[dict[str, Any]]:
        p = S.installed_packages
        stmt = (select(p.c.source, p.c.version, func.count(distinct(p.c.host_id)).label("host_count"))
                .where(p.c.name == name, *self._installed("", source, host, package_type)).group_by(p.c.source, p.c.version))
        with self._conn() as c:
            return _newest_first(c.execute(stmt).mappings())

    def software_installations(self, name: str, version: str, *, source: str | None, host: str | None, package_type: PackageType | None, q: str,
                               sort: InstallationSort, direction: Direction, offset: int, limit: int,
                               linked_assets: list[LinkedAsset]) -> tuple[int, int, list[dict[str, Any]]]:
        p, h = S.installed_packages, S.hosts
        match = [p.c.name == name, p.c.version == version, *self._installed("", source, host, package_type)]
        from_clause = p.join(h, h.c.host_id == p.c.host_id)
        sort_keys = {"hostname": h.c.hostname, "arch": p.c.arch, "source": p.c.source,
                     "asset_no": literal(None), "owners": literal(None)}
        searchable = [h.c.hostname, p.c.arch, p.c.source, p.c.version]
        with self._conn() as connection:
            if linked_assets:
                assets = _linked_asset_rows(linked_assets, connection.dialect.name)
                from_clause = from_clause.outerjoin(assets, assets.c.host_id == p.c.host_id)
                sort_keys["asset_no"] = assets.c.asset_no
                sort_keys["owners"] = func.trim(assets.c.primary_owner + literal(" ") + assets.c.secondary_owner)
                searchable.extend((assets.c.asset_no, assets.c.primary_owner, assets.c.secondary_owner))
            if q:
                match.append(found_in(q, *searchable, number=p.c.host_id))
            totals = select(func.count(), func.count(distinct(p.c.host_id))).select_from(from_clause).where(*match)
            total, host_count = connection.execute(totals).one()
            key = func.nullif(func.lower(sort_keys[sort]), "")
            order = key.desc() if direction == "desc" else key.asc()
            stmt = (select(p.c.host_id, h.c.hostname, p.c.name, p.c.version, p.c.arch, p.c.source)
                    .select_from(from_clause).where(*match)
                    .order_by(order.nulls_last(), h.c.hostname, p.c.host_id, p.c.source, p.c.arch)
                    .offset(offset).limit(limit))
            return total, host_count, apply_version_policies(connection, map(dict, connection.execute(stmt).mappings()))

    def software_hosts(self, q: str, *, source: str | None, host: str | None) -> list[dict[str, Any]]:
        p, h = S.installed_packages, S.hosts
        # 서버마다 센 뒤에 이름을 붙인다. 먼저 붙이면 PostgreSQL 이 설치마다 이름을 비교해 열 배 느리다.
        counted = (select(p.c.host_id, func.count().label("package_count")).where(*self._installed(q, source, host))
                   .group_by(p.c.host_id).subquery("counted"))
        stmt = (select(counted.c.host_id, h.c.hostname, counted.c.package_count)
                .select_from(counted.join(h, h.c.host_id == counted.c.host_id)).order_by(h.c.hostname, counted.c.host_id))
        with self._conn() as c:
            return [dict(r) for r in c.execute(stmt).mappings()]

    def software_detail(self, name: str, *, source: str | None, host: str | None) -> dict[str, Any] | None:
        p, h = S.installed_packages, S.hosts
        with self._conn() as c:
            installed = c.execute(
                select(p.c.host_id, h.c.hostname, p.c.version, p.c.arch, p.c.source)
                .select_from(p.join(h, h.c.host_id == p.c.host_id)).where(p.c.name == name, *self._installed("", source, None))
                .order_by(p.c.host_id, p.c.source, p.c.version)).mappings().all()
        if not installed:
            return None
        hosts = [dict(row) for row in installed if host is None or row["host_id"] == host]
        counts: dict[tuple[str, str], set[str]] = defaultdict(set)
        for row in hosts:
            counts[row["source"], row["version"]].add(row["host_id"])
        versions = _newest_first({"source": source, "version": version, "host_count": len(ids)} for (source, version), ids in counts.items())
        return {"name": name, "versions": versions, "hosts": hosts}
