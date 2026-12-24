from __future__ import annotations

import csv
import io
import re
from typing import Any, Iterable, Sequence

from fastapi import Response

# 엑셀이 수식으로 읽는 글자로 시작하는 칸. 앞에 붙인 ' 는 하나만 떼면 되돌아가도록, 이미 ' 가 붙어 있던 글자에도 하나를 더 붙인다.
_FORMULA = re.compile(r"'*[=+\-@\t\r]")


def _guarded(text: str) -> str:
    """호스트명·패키지명은 에이전트가 보낸 신뢰할 수 없는 값이다. 엑셀이 수식으로 실행하지 않게 막는다(CSV injection)."""
    return "'" + text if _FORMULA.match(text) else text


def unguarded(text: str) -> str:
    """내보낸 칸의 글자를 원래 값으로 되돌린다."""
    return text[1:] if text.startswith("'") and _FORMULA.match(text) else text


def _cell(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, dict):
        value = ";".join(f"{k}={v}" for k, v in sorted(value.items()))
    return _guarded(str(value))


def csv_response(rows: Iterable[dict[str, Any]], columns: Sequence[str], filename: str) -> Response:
    body = io.BytesIO()
    text = io.TextIOWrapper(body, encoding="utf-8-sig", newline="")  # BOM: 엑셀에서 한글이 깨지지 않게
    writer = csv.writer(text)
    writer.writerow(columns)
    for row in rows:
        writer.writerow([_cell(row.get(c)) for c in columns])
    text.flush()
    return Response(
        content=body.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
