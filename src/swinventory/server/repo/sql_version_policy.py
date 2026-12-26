"""화면에 표시할 제품에만 버전 정책을 연결한다."""
from __future__ import annotations

import json
from itertools import batched

from sqlalchemy import select

from swinventory.server.repo import schema as S
from swinventory.server.repo.sql_impact import PRODUCT
from swinventory.server.version_policy import version_status


def apply_version_policies(conn, rows: list[dict], *, product_name: str | None = None) -> None:
    table = S.software_version_policies
    rules = {}
    for names in batched({product_name or row["name"] for row in rows}, 500):
        for rule in conn.execute(select(table).where(table.c.name.in_(names))).mappings():
            rules[tuple(rule[k] for k in PRODUCT)] = {
                "minimum_versions": json.loads(rule["minimum_versions"]),
                "blocked_versions": json.loads(rule["blocked_versions"]),
                "revision": rule["revision"],
            }
    for row in rows:
        rule = rules.get((row["source"], product_name or row["name"], row["arch"]))
        if rule:
            row["version_policy"] = rule
            if "version" in row:
                row["version_status"] = version_status(row["version"], rule["minimum_versions"], rule["blocked_versions"])
