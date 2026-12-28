from __future__ import annotations

import asyncio
import csv
import io
import re
import zlib
from collections import deque
from typing import Any, AsyncIterator, Iterable, Iterator, Sequence

from fastapi import Response
from fastapi.responses import StreamingResponse

# 엑셀이 수식으로 읽는 글자로 시작하는 칸. 앞에 붙인 ' 는 하나만 떼면 되돌아가도록, 이미 ' 가 붙어 있던 글자에도 하나를 더 붙인다.
_FORMULA = re.compile(r"'*[=+\-@\t\r]")
_PART = 64 * 1024   # 한 번에 보내는 양(글자 수)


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
    if isinstance(value, (list, tuple)):
        value = ", ".join(map(str, value))
    return _guarded(str(value))


def encode_csv(rows: Iterable[dict[str, Any]], columns: Sequence[str]) -> Iterator[bytes]:
    """CSV 파일을 조각으로 나눠 만든다."""
    text = io.StringIO("\ufeff", newline="")  # BOM: 엑셀에서 한글이 깨지지 않게
    text.seek(0, io.SEEK_END)
    writer = csv.writer(text)
    writer.writerow(columns)
    for row in rows:
        writer.writerow([_cell(row.get(c)) for c in columns])
        if text.tell() >= _PART:
            yield text.getvalue().encode()
            text.seek(0)
            text.truncate()
    yield text.getvalue().encode()


def _packed(parts: Iterable[bytes]) -> tuple[deque[bytes], int]:
    """다 만들 때까지 쥐고 있을 파일을 줄인 것과 원래의 크기. 행마다 같은 설명이 되풀이되는 큰 목록은 수십 분의 일이 된다."""
    packer, held, size = zlib.compressobj(1), deque(), 0
    for part in parts:
        size += len(part)
        held.append(packer.compress(part))
    held.append(packer.flush())
    return deque(filter(None, held)), size


async def _sent(held: deque[bytes]) -> AsyncIterator[bytes]:
    unpacker = zlib.decompressobj()
    while held:
        packed = held.popleft()
        while part := unpacker.decompress(packed, _PART):
            yield part
            packed = unpacker.unconsumed_tail
            await asyncio.sleep(0)  # 차례를 넘겨야 받는 쪽이 끊은 것을 안다. 모르고 계속 보내면 남은 조각마다 asyncio 의 경고가 로그에 남는다


def csv_response(rows: Iterable[dict[str, Any]], columns: Sequence[str], filename: str) -> Response:
    """다 만든 뒤에 보낸다. 만들다 난 오류가 반쪽 파일이 되지 않고, 받는 쪽이 느려도 DB 연결을 쥐고 있지 않는다.

    rows 가 DB 를 조금씩 읽는 것이면 부른 쪽이 closing 으로 닫는다. 만들다 난 예외가 읽던 곳을 붙들어, 그냥 두면 DB 연결이 바로 풀로 돌아가지 않는다."""
    held, size = _packed(encode_csv(rows, columns))
    return StreamingResponse(_sent(held), media_type="text/csv; charset=utf-8", headers={
        "Content-Disposition": f'attachment; filename="{filename}"', "Content-Length": str(size)})
