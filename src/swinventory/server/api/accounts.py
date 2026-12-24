"""ID/PW 로그인, 관리자 계정·JWT 발급/회수. 비밀번호·토큰 원문은 조회 응답에 포함하지 않는다."""
from typing import Literal

from anyio import sleep
from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

from swinventory.server.accounts import Accounts, Origin, compute
from swinventory.server.api.models import HostId
from swinventory.server.audit import Recorder
from swinventory.server.auth import Access, Caller, client_address
from swinventory.server.repo.base import ADMIN_TOKEN_ACTOR_ID


Role = Literal["read", "request", "admin"]
_REQUESTER_TOKEN = "요청자 권한의 토큰은 사용 승인 신청에 쓸 수 없습니다. 회수하고 ID·비밀번호로 로그인해서 신청하세요."


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Login(Input):
    username: str = Field(min_length=1, max_length=64)
    password: SecretStr
    code: SecretStr | None = Field(None, max_length=64, description="다중 인증을 켠 사용자의 인증 앱 코드나 복구 코드. 없이 보내면 401 과 code=mfa_required 를 받는다")


class NewUser(Input):
    username: str = Field(min_length=3, max_length=64)
    password: SecretStr
    role: Role = "read"


class ChangeUser(Input):
    role: Role | None = None
    active: bool | None = None
    password: SecretStr | None = None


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


class Password(Input):
    current_password: SecretStr
    new_password: SecretStr


class MfaSetup(Input):
    password: SecretStr


class MfaCode(Input):
    code: SecretStr = Field(min_length=1, max_length=64)


class MfaOff(MfaSetup, MfaCode):
    pass


def bearer(authorization: str | None) -> str:
    scheme, _, token = (authorization or "").partition(" ")
    return token.strip() if scheme.lower() == "bearer" else ""


def origin_of(request: Request) -> Origin:
    return Origin.of(client_address(request), request.headers.get("user-agent", ""))


def json_only(request: Request) -> None:
    """브라우저는 다른 사이트의 JSON 요청을 보내기 전에 서버에 물어보지만 양식은 그냥 보낸다. 받으면 남의 주소로 틀린 로그인을 보낼 수 있다."""
    if request.headers.get("content-type", "").partition(";")[0].strip().lower() != "application/json":
        raise HTTPException(415, "로그인 요청은 JSON 으로 보내세요(Content-Type: application/json).")


def build_router(accounts: Accounts, access: Access) -> APIRouter:
    router = APIRouter(prefix="/v1")
    admin, personal_admin = [Depends(access.admin)], [Depends(access.personal_admin)]

    @router.post("/auth/login", dependencies=[Depends(json_only)],
                 openapi_extra={"requestBody": {"required": True, "content": {"application/json": {"schema": Login.model_json_schema()}}}})
    async def login(request: Request):
        """pending 이 있으면 그 일부터 끝내야 한다(GET /v1/auth/me 의 pending 과 같다)."""
        origin = origin_of(request)
        try:
            body = Login.model_validate(await request.json())
        except (TypeError, ValueError, RecursionError):
            await compute(accounts.malformed_login, origin.address)
            raise HTTPException(422, "입력값의 형식과 길이를 확인하세요.") from None
        await sleep(await compute(accounts.admit, body.username, origin.address))
        code = body.code.get_secret_value() if body.code else ""
        return await compute(accounts.login, body.username, body.password.get_secret_value(), code, origin)

    @router.get("/auth/me")
    def me(caller: Caller = Depends(access.entering)):
        """pending 은 이 로그인이 먼저 끝내야 하는 일의 code. 남아 있으면 그 일을 끝내는 요청 외에는 같은 code 의 403 을 받는다."""
        p = caller.principal
        if p:
            return {"username": p["username"], "kind": p["kind"], "user_id": p["user_id"], "pending": caller.pending,
                    "mfa": accounts.mfa_state(p["user_id"]) if caller.kind == "session" else None}
        return {"username": None, "kind": "legacy", "user_id": ADMIN_TOKEN_ACTOR_ID if "admin" in caller.roles else None, "pending": None, "mfa": None}

    @router.post("/auth/logout")
    def logout(caller: Caller = Depends(access.entering)):
        if caller.principal:
            with accounts.repo.auth_lock():
                accounts.repo.revoke_token(caller.principal["id"])
        return {"ok": True}

    @router.post("/auth/password", dependencies=[Depends(access.changing_password)])
    async def password(body: Password, authorization: str | None = Header(None), origin: Origin = Depends(origin_of),
                       record: Recorder = Depends(access.audited)):
        """로그인과 같은 응답. 지금 쓰던 로그인도 무효가 되므로 받은 토큰으로 이어서 쓴다."""
        return await compute(accounts.change_password, bearer(authorization), body.current_password.get_secret_value(), body.new_password.get_secret_value(), origin, record)

    @router.post("/auth/mfa/setup", dependencies=[Depends(access.setting_up_mfa)])
    async def set_up_mfa(body: MfaSetup, authorization: str | None = Header(None)):
        """인증 앱에 넣을 비밀(secret)과 그 주소(uri). 이 응답에서만 볼 수 있다. enable 로 켜기 전에는 로그인에 영향이 없다."""
        return await compute(accounts.set_up_mfa, bearer(authorization), body.password.get_secret_value())

    @router.post("/auth/mfa/enable", dependencies=[Depends(access.setting_up_mfa)])
    def enable_mfa(body: MfaCode, authorization: str | None = Header(None), record: Recorder = Depends(access.audited)):
        """인증 앱에 보이는 코드로 켠다. 복구 코드는 이 응답에서만 볼 수 있다. 본인의 다른 로그인은 끝난다."""
        return {"recovery_codes": accounts.enable_mfa(bearer(authorization), body.code.get_secret_value(), record)}

    @router.post("/auth/mfa/disable", dependencies=[Depends(access.personal)])
    async def disable_mfa(body: MfaOff, authorization: str | None = Header(None), record: Recorder = Depends(access.audited)):
        """code 는 인증 앱 코드나 복구 코드. 다중 인증이 필수인 서버에서는 곧바로 다시 등록해야 계속 쓸 수 있다."""
        await compute(accounts.disable_mfa, bearer(authorization), body.password.get_secret_value(), body.code.get_secret_value(), record)
        return {"ok": True}

    @router.get("/auth/sessions")
    def sessions(caller: Caller = Depends(access.personal)):
        """본인의 로그인. 나중에 로그인한 것부터. current 가 지금 쓰는 것이다."""
        me = caller.principal
        return [{**{k: row[k] for k in ("id", "address", "created_at", "last_used_at", "expires_at")}, "browser": row["name"], "current": row["id"] == me["id"]}
                for row in accounts.tokens.sessions(me["user_id"])]

    @router.delete("/auth/sessions", dependencies=[Depends(access.personal)])
    def end_other_sessions(authorization: str | None = Header(None), record: Recorder = Depends(access.audited)):
        """지금 쓰는 것을 뺀 본인의 로그인을 모두 끝낸다."""
        return {"ended": accounts.end_sessions(bearer(authorization), record)}

    @router.delete("/auth/sessions/{session_id}", dependencies=[Depends(access.personal)])
    def end_session(session_id: str, authorization: str | None = Header(None), record: Recorder = Depends(access.audited)):
        return {"ended": accounts.end_sessions(bearer(authorization), record, session_id)}

    @router.get("/users", dependencies=admin)
    def users():
        return accounts.repo.list_users()

    @router.post("/users", status_code=201, dependencies=personal_admin)
    async def new_user(body: NewUser, authorization: str | None = Header(None), record: Recorder = Depends(access.audited)):
        return await compute(accounts.create_user, bearer(authorization), body.username, body.password.get_secret_value(), body.role, record)

    @router.patch("/users/{user_id}", dependencies=personal_admin)
    async def change_user(user_id: str, body: ChangeUser, authorization: str | None = Header(None), record: Recorder = Depends(access.audited)):
        values = body.model_dump(exclude_unset=True)
        if any(v is None for v in values.values()):
            raise HTTPException(422, "값을 비워서 변경할 수 없습니다.")
        if body.password is not None:
            values["password"] = body.password.get_secret_value()
        # 계산할 비밀번호가 없는 변경은 차례를 기다리지 않는다. 로그인이 몰리는 동안에도 계정을 막을 수 있어야 한다
        run = compute if "password" in values else run_in_threadpool
        return await run(accounts.update_user, bearer(authorization), user_id, values, record)

    @router.delete("/users/{user_id}/sessions", dependencies=admin)
    def end_user_sessions(user_id: str, authorization: str | None = Header(None), record: Recorder = Depends(access.audited)):
        """그 사용자의 로그인을 모두 끝낸다. API 토큰은 남는다."""
        return {"ended": accounts.end_user_sessions(bearer(authorization), user_id, record)}

    @router.delete("/users/{user_id}/mfa", dependencies=personal_admin)
    def reset_mfa(user_id: str, authorization: str | None = Header(None), record: Recorder = Depends(access.audited)):
        """기기를 잃은 사용자의 다중 인증을 끄고 로그인을 모두 끝낸다. API 토큰은 남는다."""
        accounts.reset_mfa(bearer(authorization), user_id, record)
        return {"ok": True}

    @router.get("/tokens", dependencies=admin)
    def tokens():
        return [{**row, "status": accounts.tokens.status_of(row), "notice": _REQUESTER_TOKEN if row["role"] == "request" else None}
                for row in accounts.repo.list_tokens()]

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

    @router.delete("/tokens/{token_id}", dependencies=admin)
    def revoke(token_id: str, authorization: str | None = Header(None), record: Recorder = Depends(access.audited)):
        with accounts.admin(bearer(authorization)):
            token = accounts.repo.revoke_token(token_id)
            if token is None:
                raise HTTPException(404, "토큰을 찾을 수 없습니다.")
            record("token.revoke", "token", token_id, before={k: token[k] for k in ("name", "role", "user_id", "host_id")})
        return {"ok": True}

    return router
