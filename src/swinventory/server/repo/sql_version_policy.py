"""버전 정책을 읽고 저장한다."""
from __future__ import annotations

import json
from typing import Any, Iterable, Mapping

from sqlalchemy import Connection, String, insert, select, update

from swinventory.server.repo import schema as S
from swinventory.server.repo.errors import ConflictError
from swinventory.server.repo.sql_approval_status import PRODUCT_KEY, matches
from swinventory.server.repo.sql_query import table_of
from swinventory.server.version_policy import version_status


def _policy(row: Mapping[str, Any]) -> dict[str, Any]:
    return {"minimum_versions": json.loads(row["minimum_versions"]), "blocked_versions": json.loads(row["blocked_versions"]),
            "revision": row["revision"]}


def apply_version_policies(c: Connection, rows: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """정책을 정한 제품의 행에 version_policy 를, 설치 버전이 있는 행에는 version_status 도 붙인다."""
    rows, table = list(rows), S.software_version_policies
    if rows:
        listed = table_of(c, "listed", dict.fromkeys(PRODUCT_KEY, String), {tuple(row[key] for key in PRODUCT_KEY) for row in rows})
        rules = {tuple(rule[key] for key in PRODUCT_KEY): _policy(rule)
                 for rule in c.execute(select(table).join_from(listed, table, matches(table, listed.c))).mappings()}
        for row in rows:
            if rule := rules.get(tuple(row[key] for key in PRODUCT_KEY)):
                row["version_policy"] = rule
                if "version" in row:
                    row["version_status"] = version_status(row["version"], rule["minimum_versions"], rule["blocked_versions"])
    return rows


def version_policy(c: Connection, product: Mapping[str, str]) -> dict[str, Any] | None:
    table = S.software_version_policies
    row = c.execute(select(table).where(matches(table, product))).mappings().first()
    return _policy(row) if row else None


def set_version_policy(c: Connection, product: Mapping[str, str], policy: Mapping[str, list[str]], actor_id: str, at: str,
                       expected_revision: int | None) -> dict[str, Any]:
    table, p = S.software_version_policies, S.installed_packages
    saved = {**policy, "revision": (expected_revision or 0) + 1}
    values = {**saved, **{key: json.dumps(versions) for key, versions in policy.items()}, "updated_by": actor_id, "updated_at": at}
    if expected_revision is None:
        if c.execute(select(p.c.host_id).where(matches(p, product)).limit(1)).first() is None:
            raise KeyError("software product not found")
        c.execute(insert(table).values(**product, **values))   # 이미 정책이 있으면 유일 키 위반이 ConflictError 로 바뀐다
    elif c.execute(update(table).where(matches(table, product), table.c.revision == expected_revision).values(**values)).rowcount != 1:
        raise ConflictError("software version policy changed")
    return saved
