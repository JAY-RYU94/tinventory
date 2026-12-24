"""여러 영역의 쿼리가 공유하는 검색·정렬 규칙."""
from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from sqlalchemy import CTE, JSON, Connection, String, Table, column, func, literal, select
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.types import TypeEngine


def upsert(conn: Connection, table: Table):
    """ON CONFLICT 를 지원하는 INSERT. 두 DB 의 문법은 같지만 SQLAlchemy 가 방언별 함수로 나눠 둔다."""
    return (postgresql if conn.dialect.name == "postgresql" else sqlite).insert(table)


def table_of(conn: Connection, name: str, columns: Mapping[str, type[TypeEngine]], rows: Iterable[Sequence[Any]]) -> CTE:
    """파이썬에서 만든 표를 쿼리 안에서 쓴다. 값마다 바인드 변수를 두면 행 수만큼 SQL 이 길어져, 열마다 배열 하나나 전체를 JSON 하나로 보낸다."""
    listed = list(rows)
    if conn.dialect.name == "postgresql":  # 배열이면 플래너가 행 수를 알고 조인 순서를 고른다
        arrays = [literal([row[index] for row in listed], postgresql.ARRAY(kind)) for index, kind in enumerate(columns.values())]
        return select(func.unnest(*arrays).table_valued(*(column(label, kind) for label, kind in columns.items()), name=f"{name}_rows")
                      .render_derived()).cte(name)
    values = func.json_each(literal(listed, JSON)).table_valued(column("value", JSON), name=f"{name}_rows").c.value
    return select(*((values[index].as_string() if kind is String else values[index].as_integer()).label(label)
                    for index, (label, kind) in enumerate(columns.items()))).cte(name).prefix_with("MATERIALIZED")  # 없으면 조인하는 행마다 JSON 을 다시 푼다


def escape_like(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def ip_sort_key(address: str) -> tuple[int, int]:
    ip = ipaddress.ip_address(address.split("/", 1)[0])
    return ip.version, int(ip)


def bind_sort_key(bind: str) -> tuple[int, int]:
    """바인딩 주소의 정렬 키(IP 체계 → 숫자값). SQL 문자열 정렬은 DB 콜레이션마다 달라('::' 와 '0.0.0.0' 의 순서가 PG/SQLite 에서 반대) 파이썬에서 정렬한다."""
    try:
        ip = ipaddress.ip_address(bind)
    except ValueError:
        return 9, 0
    return ip.version, int(ip)
