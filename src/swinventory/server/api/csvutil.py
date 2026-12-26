from __future__ import annotations

import csv
import io
from tempfile import SpooledTemporaryFile
from typing import Any, Iterable, Sequence, TextIO

from fastapi import Response
from fastapi.responses import StreamingResponse
from starlette.background import BackgroundTask

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _cell(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, dict):
        value = ";".join(f"{k}={v}" for k, v in sorted(value.items()))
    text = str(value)
    # 호스트명·패키지명은 에이전트가 보낸 신뢰할 수 없는 값이다. 엑셀이 수식으로 실행하지 않게 막는다(CSV injection).
    return "'" + text if text.startswith(_FORMULA_PREFIXES) else text


def _write_csv(buf: TextIO, rows: Iterable[dict[str, Any]], columns: Sequence[str]) -> None:
    buf.write("\ufeff")  # BOM: 엑셀에서 한글이 깨지지 않게
    writer = csv.writer(buf)
    writer.writerow(columns)
    for row in rows:
        writer.writerow([_cell(row.get(c)) for c in columns])


def csv_response(rows: Iterable[dict[str, Any]], columns: Sequence[str], filename: str, *, spool: bool = False) -> Response:
    headers = {"Content-Disposition": f'attachment; filename="{filename}"'}
    media_type = "text/csv; charset=utf-8"
    if not spool:
        buf = io.StringIO()
        _write_csv(buf, rows, columns)
        return Response(buf.getvalue(), media_type=media_type, headers=headers)

    # 권한 범위가 설정된 요청 스레드에서 조회를 끝내고 전송 중에는 DB 연결을 잡지 않는다.
    report = SpooledTemporaryFile(mode="w+", max_size=4 * 1024 * 1024, encoding="utf-8", newline="")
    try:
        _write_csv(report, rows, columns)
        report.seek(0)
        return StreamingResponse(iter(lambda: report.read(65536), ""), media_type=media_type,
                                 headers=headers, background=BackgroundTask(report.close))
    except BaseException:
        report.close()
        raise
