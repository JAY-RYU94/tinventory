"""여러 영역의 쿼리가 공유하는 검색·정렬 규칙."""
from __future__ import annotations

import ipaddress

from sqlalchemy import Connection, Table
from sqlalchemy.dialects import postgresql, sqlite


def upsert(conn: Connection, table: Table):
    """ON CONFLICT 를 지원하는 INSERT. 두 DB 의 문법은 같지만 SQLAlchemy 가 방언별 함수로 나눠 둔다."""
    return (postgresql if conn.dialect.name == "postgresql" else sqlite).insert(table)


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
