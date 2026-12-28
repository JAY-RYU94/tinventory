"""로그인, 본인의 계정, 관리자의 사용자 관리. 비밀번호와 토큰 원문은 조회 응답에 넣지 않는다."""
from typing import Literal

from anyio import sleep
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from swinventory.server.accounts import Accounts, Origin, compute
from swinventory.server.audit import Recorder
from swinventory.server.auth import Access, Caller, client_address
from swinventory.server.repo.base import ADMIN_TOKEN_ACTOR_ID


Role = Literal["read", "request", "admin"]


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
        """pending 은 이 로그인이 먼저 끝내야 하는 일의 code. 남아 있으면 그 일을 끝내는 요청 외에는 같은 code 의 403 을 받는다.
        assigned_only 는 할당된 서버만 볼 수 있다는 뜻이다."""
        p = caller.principal
        if p:
            return {"username": p["username"], "kind": p["kind"], "user_id": p["user_id"], "assigned_only": caller.assigned_only, "pending": caller.pending,
                    "mfa": accounts.mfa_state(p["user_id"]) if caller.kind == "session" else None}
        return {"username": None, "kind": "legacy", "user_id": ADMIN_TOKEN_ACTOR_ID if "admin" in caller.roles else None,
                "assigned_only": False, "pending": None, "mfa": None}

    @router.post("/auth/logout")
    def logout(revoke: bool = Query(False, description="발급한 API 토큰으로 접속했으면 그 토큰을 회수한다"),
               caller: Caller = Depends(access.entering), record: Recorder = Depends(access.audited)):
        """지금 쓰는 로그인을 끝낸다. 발급한 API 토큰은 다른 프로그램도 쓸 수 있어 revoke 를 보낼 때만 회수하고 감사 기록에 남긴다.
        kept 는 접속에 쓴 토큰이 그대로 남았다는 뜻이다."""
        if not caller.principal or (caller.kind == "api" and not revoke):
            return {"kept": True}
        ids = [caller.principal["id"]]
        with accounts.repo.auth_lock():
            if caller.kind == "api":
                accounts.tokens.revoke(record, ids=ids)
            else:
                accounts.repo.revoke_tokens(accounts.at(), ids=ids)
        return {"kept": False}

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
        """locked_until 은 비밀번호나 인증 코드를 여러 번 틀려 막힌 곳이 모두 풀리는 시각(유닉스). 막힌 곳이 없으면 null 이다."""
        members = accounts.repo.list_users()
        locked = accounts.limits.locked_until(user["username"] for user in members)
        return [{**user, "locked_until": locked.get(user["username"])} for user in members]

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

    return router
