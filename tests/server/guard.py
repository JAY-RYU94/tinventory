"""암호화한 열을 SQL 이 견주거나 묶거나 정렬하는 문장을 찾는다. 암호문은 저장할 때마다 달라 그런 문장은 말없이 틀린 답을 낸다."""
from __future__ import annotations

from collections.abc import Iterator

from sqlalchemy import Column
from sqlalchemy.sql import ClauseElement, operators, visitors
from sqlalchemy.sql.elements import BinaryExpression, ColumnElement, Over, TypeCoerce, UnaryExpression
from sqlalchemy.sql.functions import FunctionElement
from sqlalchemy.sql.selectable import SelectBase

from swinventory.server.repo.crypto import EncryptedText

_PASS_THROUGH = {"coalesce"}  # 값을 그대로 돌려주는 함수
_COUNTS_ROWS = {"count"}      # NULL 이 아닌 행을 셀 뿐이다


def _sealed(node: ClauseElement | None) -> Iterator[str]:
    """이 식이 직접 쓰는 암호화한 열. 안에 든 다른 문장은 따로 본다."""
    if node is None or isinstance(node, (SelectBase, TypeCoerce)):
        return
    if isinstance(node, ColumnElement) and not node.get_children() or isinstance(node, Column):
        if isinstance(getattr(node, "type", None), EncryptedText) and getattr(node, "table", None) is not None:
            yield f"{node.table.name}.{node.name}"
        return
    for child in node.get_children():
        yield from _sealed(child)


def misused(statement: ClauseElement) -> set[str]:
    found: set[str] = set()
    for node in visitors.iterate(statement):
        spots: list[ClauseElement | None] = []
        if isinstance(node, SelectBase):
            spots += [*node._order_by_clauses, *node._group_by_clauses] if hasattr(node, "_order_by_clauses") else []
            if getattr(node, "_distinct", False):
                spots += [*node.selected_columns]
        elif isinstance(node, FunctionElement):
            inner, called = [*node.clauses], getattr(node, "name", None)  # 직접 만든 식(sql_query.py)에는 이름이 없다
            if called in _COUNTS_ROWS and all(isinstance(c, Column) for c in inner) or called in _PASS_THROUGH:
                continue
            spots += inner
        elif isinstance(node, Over):
            spots += [node.order_by, node.partition_by]
        elif isinstance(node, BinaryExpression) and node.operator not in (operators.is_, operators.is_not, operators.comma_op):
            spots += [node.left, node.right]
        elif isinstance(node, UnaryExpression):
            spots += [node.element]
        for spot in spots:
            found.update(_sealed(spot))
    return found
