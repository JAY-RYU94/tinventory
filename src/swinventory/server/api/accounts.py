"""ID/PW 로그인, 관리자 계정·JWT 발급/회수. 비밀번호·토큰 원문은 조회 응답에 포함하지 않는다."""
from typing import Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError

from swinventory.server.accounts import Accounts
from swinventory.server.api.models import has_control
from swinventory.server.audit import Recorder
from swinventory.server.auth import Access, Caller
from swinventory.server.repo.base import ADMIN_TOKEN_ACTOR_ID


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Login(Input):
    username: str = Field(min_length=1, max_length=64)
    password: SecretStr


class NewUser(Input):
    username: str = Field(min_length=3, max_length=64)
    password: SecretStr
    role: Literal["read", "request", "admin"] = "read"


class ChangeUser(Input):
    role: Literal["read", "admin"] | None = None
    active: bool | None = None
    password: SecretStr | None = None


class NewToken(Input):
    name: str = Field(min_length=1, max_length=100)
    role: Literal["ingest", "read", "request", "admin"] = "read"
    user_id: str | None = Field(None, max_length=32)
    host_id: str | None = Field(None, min_length=1, max_length=128)
    expires_hours: int = Field(24, ge=1, le=720)


class Password(Input):
    current_password: SecretStr
    new_password: SecretStr


def bearer(authorization: str | None) -> str:
    scheme, _, token = (authorization or "").partition(" ")
    return token.strip() if scheme.lower() == "bearer" else ""


def build_router(accounts: Accounts, access: Access, require_scoped_ingest: bool = False) -> APIRouter:
    router = APIRouter(prefix="/v1")
    admin = [Depends(access.admin)]

    @router.post("/auth/login")
    async def login(request: Request, response: Response):
        response.headers["Cache-Control"] = "no-store"
        ip = request.client.host if request.client else "unknown"
        accounts.record_login_ip_attempt(ip)
        try:
            body = Login.model_validate(await request.json())
        except (TypeError, ValueError, ValidationError):
            raise HTTPException(422, "입력값의 형식과 길이를 확인하세요.") from None
        password = body.password.get_secret_value()
        return accounts.login(body.username, password, ip, ip_attempt_recorded=True)

    @router.get("/auth/me")
    def me(caller: Caller = Depends(access.signed_in)):
        p = caller.principal
        if p:
            return {"username": p["username"], "kind": p["kind"], "user_id": p["user_id"]}
        return {"username": None, "kind": "legacy", "user_id": ADMIN_TOKEN_ACTOR_ID if "admin" in caller.roles else None}

    @router.post("/auth/logout")
    def logout(caller: Caller = Depends(access.signed_in)):
        if caller.principal:
            with accounts.repo.auth_lock():
                accounts.repo.revoke_token(caller.principal["id"])
        return {"ok": True}

    @router.post("/auth/password", dependencies=[Depends(access.signed_in)])
    def password(body: Password, authorization: str | None = Header(None), record: Recorder = Depends(access.audited)):
        accounts.change_password(bearer(authorization), body.current_password.get_secret_value(), body.new_password.get_secret_value(), record)
        return {"ok": True}

    @router.get("/users", dependencies=admin)
    def users():
        return accounts.repo.list_users()

    @router.post("/users", status_code=201, dependencies=admin)
    def new_user(body: NewUser, authorization: str | None = Header(None), record: Recorder = Depends(access.audited)):
        with accounts.admin(bearer(authorization)):
            user = accounts.create_user(body.username, body.password.get_secret_value(), body.role)
            record("user.create", "user", user["id"], after={k: user[k] for k in ("username", "role", "active")})
            return user

    @router.patch("/users/{user_id}", dependencies=admin)
    def change_user(user_id: str, body: ChangeUser, authorization: str | None = Header(None), record: Recorder = Depends(access.audited)):
        values = body.model_dump(exclude_unset=True)
        if any(v is None for v in values.values()):
            raise HTTPException(422, "값을 비워서 변경할 수 없습니다.")
        if body.password is not None:
            values["password"] = body.password.get_secret_value()
        with accounts.admin(bearer(authorization)):
            before = accounts.repo.get_user(user_id) or {}
            user = accounts.update_user(user_id, dict(values))
            shown = ("username", "role", "active")
            record("user.update", "user", user_id, before={k: before[k] for k in shown},
                   after={**{k: user[k] for k in shown}, **({"password": "초기화"} if "password" in values else {})})
            return user

    @router.get("/tokens", dependencies=admin)
    def tokens():
        users = {u["id"]: u for u in accounts.repo.list_users()}
        now = int(accounts.clock().timestamp())
        rows = accounts.repo.list_tokens()
        for row in rows:
            user = users.get(row["user_id"])
            row["status"] = ("회수됨" if row["revoked"] else "만료" if row["expires_at"] <= now
                else "계정 변경으로 무효" if row["user_id"] and (not user or not user["active"] or user["generation"] != row["generation"])
                else "유효")
        return rows

    @router.post("/tokens", status_code=201, dependencies=admin)
    def new_token(body: NewToken, response: Response, authorization: str | None = Header(None), record: Recorder = Depends(access.audited)):
        if not body.name.strip() or any(ord(c) < 32 for c in body.name):
            raise HTTPException(422, "토큰 이름에 제어문자를 넣을 수 없습니다.")
        if body.host_id is not None and (body.role != "ingest" or body.host_id != body.host_id.strip() or has_control(body.host_id)):
            raise HTTPException(422, "수집 토큰에 사용할 정확한 호스트 ID를 입력하세요.")
        if body.role == "ingest" and require_scoped_ingest and body.host_id is None:
            raise HTTPException(422, "호스트 ID를 지정해야 수집 토큰을 발급할 수 있습니다.")
        response.headers["Cache-Control"] = "no-store"
        with accounts.admin(bearer(authorization)):
            token = accounts.issue_api(body.name.strip(), body.role, body.user_id, body.expires_hours, body.host_id)
            record("token.create", "token", token["id"], after={"name": body.name.strip(), "role": body.role, "user_id": body.user_id,
                                                               "host_id": body.host_id, "expires_at": token["expires_at"]})
            return token

    @router.delete("/tokens/{token_id}", dependencies=admin)
    def revoke(token_id: str, authorization: str | None = Header(None), record: Recorder = Depends(access.audited)):
        with accounts.admin(bearer(authorization)):
            token = accounts.repo.revoke_token(token_id)
            if token is None:
                raise HTTPException(404, "토큰을 찾을 수 없습니다.")
            record("token.revoke", "token", token_id, before={k: token[k] for k in ("name", "role", "user_id", "host_id")})
        return {"ok": True}

    return router
