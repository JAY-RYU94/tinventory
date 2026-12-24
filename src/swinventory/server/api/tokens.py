"""관리자의 API 토큰 발급·조회·회수. 토큰 원문은 발급한 응답에만 있다."""
from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from pydantic import Field, field_validator, model_validator

from swinventory.server.accounts import Accounts
from swinventory.server.accounts.directory import TokenAlert, TokenDirectory, TokenSort
from swinventory.server.accounts.tokens import TokenStatus
from swinventory.server.api.accounts import Input, bearer
from swinventory.server.api.models import HostId
from swinventory.server.api.params import DbInt
from swinventory.server.audit import Recorder
from swinventory.server.auth import Access, Caller

_SHOWN = ("id", "name", "role", "host_id", "hostname", "user_id", "username", "created_at", "expires_at", "last_used_at", "revoked_at",
          "enrolled", "enrolled_with", "status", "alert", "previous_key")
_REQUESTER_TOKEN = "요청자 권한의 토큰은 사용 승인 신청에 쓸 수 없습니다. 회수하고 ID·비밀번호로 로그인해서 신청하세요."


class NewToken(Input):
    name: str = Field(min_length=1, max_length=100)
    role: Literal["ingest", "read", "admin"] = "read"
    user_id: str | None = Field(None, max_length=32)
    host_id: HostId | None = None
    expires_hours: int | None = Field(None, ge=1, le=720, description="비우면 host_id 를 지정한 수집 토큰은 만료 없음, 나머지는 24시간")

    @field_validator("role", mode="before")
    @classmethod
    def _requesters_sign_in(cls, role: object) -> object:
        if role == "request":
            raise HTTPException(422, "요청자 권한의 API 토큰은 발급하지 않습니다. 사용 승인 신청은 ID·비밀번호로 로그인해서 하세요.")
        return role


class Revocation(Input):
    """회수할 토큰. 둘 중 하나만 보낸다."""

    ids: list[Annotated[str, Field(max_length=32)]] | None = Field(None, min_length=1, max_length=1000, description="토큰의 번호")
    enrolled_with: str | None = Field(None, min_length=1, max_length=32,
                                      description="이 등록 토큰(번호, 환경변수의 토큰이면 env)과 그것으로 등록한 서버의 토큰 모두")

    @model_validator(mode="after")
    def _one_target(self) -> Revocation:
        if (self.ids is None) == (self.enrolled_with is None):
            raise ValueError("ids 와 enrolled_with 가운데 하나만 보내세요.")
        return self


def _shown(row: dict[str, Any]) -> dict[str, Any]:
    return {**{key: row[key] for key in _SHOWN}, "notice": _REQUESTER_TOKEN if row["role"] == "request" else None}


def build_router(accounts: Accounts, directory: TokenDirectory, access: Access) -> APIRouter:
    router = APIRouter(prefix="/v1")
    admin = [Depends(access.admin)]

    @router.get("/tokens", dependencies=admin)
    def tokens(q: str = Query("", max_length=200, description="토큰·서버·사용자 이름이나 서버 ID 의 일부, 또는 토큰 번호"),
               role: Literal["ingest", "read", "request", "admin"] | None = None, status: TokenStatus | None = None,
               alert: TokenAlert | None = Query(None, description="개요에 알리는 토큰. expiring 7일 안에 만료, expired 만료 뒤 회수하지 않음, key_changed 서명 키가 바뀜"),
               host_id: str | None = Query(None, max_length=128),
               enrolled_with: str | None = Query(None, max_length=32, description="이 등록 토큰(번호, 환경변수의 토큰이면 env)으로 등록한 서버의 토큰"),
               sort: TokenSort = "created_at", direction: Literal["asc", "desc"] = "desc",
               page: DbInt = 1, page_size: int = Query(50, ge=1, le=200)) -> dict:
        found = directory.find(q=q, role=role, status=status, alert=alert, host_id=host_id, enrolled_with=enrolled_with,
                               sort=sort, descending=direction == "desc")
        start = (page - 1) * page_size
        return {"items": [_shown(row) for row in found[start:start + page_size]], "total": len(found), "page": page, "page_size": page_size}

    @router.post("/tokens", status_code=201)
    def new_token(body: NewToken, authorization: str | None = Header(None), caller: Caller = Depends(access.admin),
                  record: Recorder = Depends(access.audited)):
        if body.role != "ingest":
            caller.refuse_api_token()
        if not body.name.strip() or any(ord(c) < 32 for c in body.name):
            raise HTTPException(422, "토큰 이름에 제어문자를 넣을 수 없습니다.")
        if body.host_id is not None and body.role != "ingest":
            raise HTTPException(422, "호스트 ID는 수집 토큰에만 지정할 수 있습니다.")
        with accounts.admin(bearer(authorization)):
            token = accounts.issue_api(body.name.strip(), body.role, body.user_id, body.expires_hours, body.host_id)
            record("token.create", "token", token["id"], after={"name": body.name.strip(), "role": body.role, "user_id": body.user_id,
                                                               "host_id": body.host_id, "expires_at": token["expires_at"]})
            return token

    @router.post("/tokens/revoke", dependencies=admin)
    def revoke_many(body: Revocation, authorization: str | None = Header(None), record: Recorder = Depends(access.audited)) -> dict:
        """여러 토큰을 한 번에 회수한다. revoked 는 새로 회수한 수다. 이미 회수했거나 없는 번호는 넘어간다."""
        ids = body.ids or [body.enrolled_with]
        with accounts.admin(bearer(authorization)):
            return {"revoked": accounts.tokens.revoke(record, ids=ids, enrolled_with=body.enrolled_with)}

    @router.delete("/tokens/{token_id}", dependencies=admin)
    def revoke(token_id: str, authorization: str | None = Header(None), record: Recorder = Depends(access.audited)):
        with accounts.admin(bearer(authorization)):
            if accounts.repo.get_token(token_id) is None:
                raise HTTPException(404, "토큰을 찾을 수 없습니다.")
            accounts.tokens.revoke(record, ids=[token_id])
        return {"ok": True}

    return router
