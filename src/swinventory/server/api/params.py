"""조회 라우트가 공유하는 쿼리 파라미터 정의."""
from __future__ import annotations

from typing import Annotated

from fastapi import HTTPException, Query
from pydantic import Field

from swinventory.server.timeutil import normalize_ts

# 행 번호·쪽·revision. PostgreSQL 의 INTEGER 에 들어가지 않는 값은 DB 까지 보내지 않는다
DbInt = Annotated[int, Field(ge=1, le=2**31 - 1)]
FORMAT = Query("json", alias="format", pattern="^(json|csv)$", description="json(기본) 또는 csv")
SOURCE = Query(None, max_length=64, description="패키지 출처(dpkg·rpm·registry·npm 등)")


def parse_tags(tag: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in tag:
        key, sep, value = item.partition(":")
        if not sep or not key:
            raise HTTPException(422, "tag 는 이름:값 형식으로 적으세요(예: env:prod).")
        out[key] = value
    return out


def parse_time(value: str | None, name: str) -> str | None:
    """기간의 한쪽 끝. 비어 있으면 조건이 아니다."""
    try:
        return normalize_ts(value) if value else None
    except ValueError:
        raise HTTPException(422, f"{name} 는 ISO-8601 형식의 날짜나 시각으로 적으세요(예: 2026-01-31, 2026-01-31T09:00:00+09:00).") from None
