"""여러 영역의 쿼리가 공유하는 검색·정렬 규칙."""
from __future__ import annotations

import functools
import ipaddress
from collections.abc import Iterable, Iterator, Mapping, Sequence
from typing import Any

from sqlalchemy import CTE, JSON, ColumnElement, Connection, FromClause, Select, String, Table, cast, column, func, literal, or_, select, text
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.engine import Result
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.sql.functions import FunctionElement
from sqlalchemy.types import TypeEngine


def upsert(conn: Connection, table: Table):
    """ON CONFLICT 를 지원하는 INSERT. 두 DB 의 문법은 같지만 SQLAlchemy 가 방언별 함수로 나눠 둔다."""
    return (postgresql if conn.dialect.name == "postgresql" else sqlite).insert(table)


class _OneOf(FunctionElement[bool]):
    """열과, 견줄 값을 모두 담은 바인드 하나. 형을 Boolean 으로 정하면 SQLite 에서 '(…) = 1' 이 되어 색인을 쓰지 못한다."""

    inherit_cache = True


@compiles(_OneOf, "sqlite")
def _in_json(element, compiler, **kw) -> str:
    column, values = (compiler.process(clause, **kw) for clause in element.clauses)
    return f"({column} IN (SELECT value FROM json_each({values})))"


@compiles(_OneOf, "postgresql")
def _in_array(element, compiler, **kw) -> str:
    column, values = (compiler.process(clause, **kw) for clause in element.clauses)
    return f"({column} = ANY ({values}))"


def one_of(column: ColumnElement[str], values: Iterable[str]) -> ColumnElement[bool]:
    """column IN (values). 값의 수가 호스트 수를 따라가는 곳에 쓴다: 바인드 하나에 모두 담아 쿼리의 변수 수 한도에 걸리지 않는다.

    PostgreSQL 에는 배열로 넘긴다. JSON 으로 넘겨 풀면 값이 몇 개든 100개라고 어림해, 설치마다 목록을 처음부터 훑는 순서를 고른다."""
    return _OneOf(column, literal(list(values), JSON().with_variant(postgresql.ARRAY(String), "postgresql")))


def table_of(conn: Connection, name: str, columns: Mapping[str, type[TypeEngine]], rows: Iterable[Sequence[Any]]) -> CTE:
    """파이썬에서 만든 표를 쿼리 안에서 쓴다. 값마다 바인드 변수를 두면 행 수만큼 SQL 이 길어져, 열마다 배열 하나나 전체를 JSON 하나로 보낸다."""
    listed = list(rows)
    if conn.dialect.name == "postgresql":  # 배열이면 플래너가 행 수를 알고 조인 순서를 고른다
        arrays = [literal([row[index] for row in listed], postgresql.ARRAY(kind)) for index, kind in enumerate(columns.values())]
        return select(func.unnest(*arrays).table_valued(*(column(label, kind) for label, kind in columns.items()), name=f"{name}_rows")
                      .render_derived()).cte(name)
    values = func.json_each(literal(listed, JSON)).table_valued("value", name=f"{name}_rows").c.value
    # LIMIT 이 있으면 SQLite 가 이 표를 쿼리에 펼치지 않는다. 펼치면 견주는 행마다 JSON 을 다시 푼다(MATERIALIZED 는 3.37 이 하위 질의 안에서 지키지 않는다).
    # 열에는 형을 적는다. 형이 없으면 이 표에 임시 색인을 만들지 못해, 견주는 행마다 처음부터 훑는다.
    return select(*(cast(func.json_extract(values, f"$[{index}]"), kind).label(label) for index, (label, kind) in enumerate(columns.items()))).limit(-1).cte(name)


def among(conn: Connection, tables: FromClause, column: ColumnElement[str], found: FromClause) -> tuple[FromClause, ColumnElement[bool]]:
    """column 의 값이 found(한 열이고 겹치지 않는 묶음)에 있는지 보는 조건과, 그러려고 묶음을 이은 표. 조건은 OR 안에 두거나 부정해도 된다.

    PostgreSQL 은 그렇게 쓴 IN 의 묶음이 크면 줄마다 처음부터 훑어 조인으로 견주고, SQLite 는 조인한 묶음에 색인을 만들지 않을 때가 있어 IN 으로 견준다."""
    value = found.c[0]
    if conn.dialect.name == "postgresql":
        return tables.outerjoin(found, value == column), value.is_not(None)
    return tables, column.in_(select(value))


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
