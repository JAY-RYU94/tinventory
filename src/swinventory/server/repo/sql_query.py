"""여러 영역의 쿼리가 공유하는 검색·정렬 규칙."""
from __future__ import annotations

import functools
import ipaddress
import json
from collections.abc import Iterable, Iterator, Mapping, Sequence
from typing import Any

from sqlalchemy import CTE, JSON, ColumnElement, Connection, Select, String, Table, column, func, literal, or_, select, text
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.engine import Result
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.sql.functions import FunctionElement
from sqlalchemy.types import TypeEngine


def upsert(conn: Connection, table: Table):
    """ON CONFLICT 를 지원하는 INSERT. 두 DB 의 문법은 같지만 SQLAlchemy 가 방언별 함수로 나눠 둔다."""
    return (postgresql if conn.dialect.name == "postgresql" else sqlite).insert(table)


class _Elements(FunctionElement[str]):
    """JSON 배열을 담은 바인드 하나를 행으로 푸는 하위 쿼리."""

    inherit_cache = True


@compiles(_Elements, "sqlite")
def _sqlite_elements(element, compiler, **kw) -> str:
    return f"(SELECT value FROM json_each({compiler.process(element.clauses, **kw)}))"


@compiles(_Elements, "postgresql")
def _postgresql_elements(element, compiler, **kw) -> str:
    return f"(SELECT jsonb_array_elements_text(CAST({compiler.process(element.clauses, **kw)} AS JSONB)))"


def one_of(column: ColumnElement[str], values: Iterable[str]) -> ColumnElement[bool]:
    """column IN (values). 값의 수가 호스트 수를 따라가는 곳에 쓴다: 바인드 하나에 모두 담아 쿼리의 변수 수 한도에 걸리지 않는다."""
    return column.op("IN", is_comparison=True)(_Elements(json.dumps(list(values))))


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


def found_in(q: str, *texts: ColumnElement[str], number: ColumnElement[str] | None = None) -> ColumnElement[bool]:
    """q 가 글자의 일부이거나 번호의 앞부분인가(대소문자 무시).

    서버의 번호는 무작위 16진수라 한가운데까지 찾으면 db1·dc01 같은 이름에 상관없는 서버가 걸린다."""
    pattern = f"{escape_like(q.lower())}%"
    found = [func.lower(text).like(f"%{pattern}", escape="\\") for text in texts]
    return or_(*found, *([] if number is None else [func.lower(number).like(pattern, escape="\\")]))


def read_all(conn: Connection, stmt: Select) -> Iterator[dict[str, Any]]:
    """모든 행을 조금씩 읽는다. 이력처럼 계속 쌓이는 표나 서버와 패키지 수만큼 늘어나는 결과를 한꺼번에 읽으면 메모리가 모자란다."""
    if conn.dialect.name == "postgresql":  # 커서로 읽으면 앞쪽 일부만 빨리 주는 계획을 고른다. 여기서는 끝까지 읽는다
        conn.execute(text("SET LOCAL cursor_tuple_fraction = 1"))
    yield from map(dict, conn.execute(stmt, execution_options={"yield_per": 1000}).mappings())


def as_dicts(rows: Result) -> list[dict]:
    """행을 dict 로. mappings() 의 행을 하나씩 dict() 로 바꾸는 것보다 몇 배 빨라, 호스트 수만큼 커지는 목록에 쓴다."""
    names = tuple(rows.keys())
    return [dict(zip(names, row)) for row in rows]


def ip_sort_key(address: str) -> tuple[int, int]:
    ip = ipaddress.ip_address(address.split("/", 1)[0])
    return ip.version, int(ip)


@functools.lru_cache(maxsize=4096)  # 서버가 수만 대여도 바인딩 주소는 몇 가지뿐이다
def bind_sort_key(bind: str) -> tuple[int, int]:
    """바인딩 주소의 정렬 키(IP 체계 → 숫자값). SQL 문자열 정렬은 DB 콜레이션마다 달라('::' 와 '0.0.0.0' 의 순서가 PG/SQLite 에서 반대) 파이썬에서 정렬한다."""
    try:
        ip = ipaddress.ip_address(bind)
    except ValueError:
        return 9, 0
    return ip.version, int(ip)
