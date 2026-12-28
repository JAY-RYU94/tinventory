"""화면과 자동화가 문구가 아니라 고정된 code 로 구분해야 하는 거절."""
from __future__ import annotations

from typing import Mapping

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse


class CodedError(HTTPException):
    def __init__(self, status_code: int, code: str, detail: str, headers: Mapping[str, str] | None = None):
        super().__init__(status_code, detail, headers)
        self.code = code


async def coded_error_handler(request: Request, exc: CodedError) -> JSONResponse:
    return JSONResponse({"detail": exc.detail, "code": exc.code}, exc.status_code, exc.headers)
