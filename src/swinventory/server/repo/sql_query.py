"""여러 영역의 쿼리가 공유하는 검색·정렬 규칙."""
from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Sequence

from sqlalchemy import CTE, JSON, Connection, Table, column, func, literal, select
from sqlalchemy.dialects import postgresql, sqlite


def upsert(conn: Connection, table: Table):
    """ON CONFLICT 를 지원하는 INSERT. 두 DB 의 문법은 같지만 SQLAlchemy 가 방언별 함수로 나눠 둔다."""
    return (postgresql if conn.dialect.name == "postgresql" else sqlite).insert(table)


def table_of(conn: Connection, name: str, columns: Sequence[str], rows: Iterable[Sequence[str]]) -> CTE:
    """파이썬에서 만든 작은 표를 쿼리 안에서 쓴다. 값마다 바인드 변수를 두면 행 수만큼 SQL 이 길어져 JSON 하나로 보낸다."""
    expand = func.json_array_elements if conn.dialect.name == "postgresql" else func.json_each
    items = expand(literal(list(rows), JSON)).table_valued(column("value", JSON), name=f"{name}_rows")
    return select(*(items.c.value[index].as_string().label(label) for index, label in enumerate(columns))).cte(name)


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
