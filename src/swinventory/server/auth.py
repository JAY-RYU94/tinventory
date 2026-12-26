from __future__ import annotations

import hmac
from dataclasses import dataclass, field
from typing import Any, Callable, Collection, Iterable

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPBearer

from swinventory.server.accounts import CHANGE_PASSWORD, PENDING, SET_UP_MFA, Accounts
from swinventory.server.accounts.limits import TokenGuesses, too_many
from swinventory.server.accounts.tokens import TokenStatus, roles_of, was_issued
from swinventory.server.audit import Actor, AuditTrail, Recorder
from swinventory.server.errors import CodedError
from swinventory.server.inventory import Inventory
from swinventory.server.repo.errors import ADMIN_TOKEN_ACTOR_ID


VIEWERS = ("read", "assigned")  # 인벤토리를 볼 수 있는 역할. assigned 는 할당된 서버만 본다(담당자)


def client_address(request: Request) -> str:
    """실제 접속 주소. 프록시의 머리글은 앞단에서 이미 풀었다."""
    return request.client.host if request.client else ""


class _BearerHeader(HTTPBearer):
    """OpenAPI에 보안 스키마를 제공하고 기존 인증 오류 계약은 그대로 유지한다."""

    async def __call__(self, request: Request) -> str | None:
        return request.headers.get("authorization")


bearer_header = _BearerHeader(scheme_name="BearerAuth", auto_error=False,
    description="로그인 JWT 또는 관리자가 발급한 API JWT. 기존 배포 Bearer 토큰도 지원합니다.")


@dataclass(frozen=True)
class ApiSettings:
    """역할별 기존 Bearer 토큰. ingest(수집 전용) / read(조회) / admin(관리)."""

    ingest_tokens: tuple[str, ...] = ()
    read_tokens: tuple[str, ...] = ()
    admin_tokens: tuple[str, ...] = ()
    stale_after_hours: float = 48.0
    max_body_bytes: int = 32 * 1024 * 1024  # 수집 본문의 상한. 패키지 10만 건 ≈ 15MB 를 수용
    public_url: str | None = None  # 프록시 뒤에서 설치 명령에 넣을 서버 주소(SWINV_PUBLIC_URL)
    ai_endpoint_allowlist: tuple[str, ...] = ()  # 비어 있으면 공식 OpenAI API 외의 AI 대상은 허용하지 않는다
    require_scoped_ingest: bool = False
    trusted_proxies: tuple[str, ...] = ()  # 이 주소에서 온 요청만 X-Forwarded-* 를 믿는다
    nvd_api_key: str | None = field(default=None, repr=False)  # 없으면 NVD 를 천천히 받는다
    osv_enabled: bool = True               # 끄면 설치된 패키지 이름·버전을 외부(api.osv.dev)로 보내지 않는다
    osv_exclude: tuple[str, ...] = ()      # 외부 조회에서 뺄 패키지 이름 패턴(fnmatch)
    feed_sync_hours: int | None = None     # 적으면 화면에서 정한 일정 대신 이 간격으로 동기화한다. 0 이면 자동으로 하지 않는다
    allow_self_approval: bool = True       # 끄면 자기 신청을 스스로 승인할 수 없다
    require_mfa: str = "off"               # 다중 인증을 켜야 하는 사용자. accounts.MFA_REQUIRED_FOR 의 키

    def __post_init__(self) -> None:
        for group in (self.ingest_tokens, self.read_tokens, self.admin_tokens):
            if any(not t for t in group):
                raise ValueError("빈 토큰은 허용하지 않는다")


@dataclass(frozen=True)
class Sender:
    """요청에 든 토큰이 누구의 것인가. 거절한 토큰도 발급한 것이면 안다. 접근 로그와 거절 기록이 쓴다."""

    name: str
    roles: frozenset[str]
    token_id: str | None = None  # 환경변수 토큰이면 None
    host_id: str | None = None   # 이 호스트의 수집만 할 수 있는 토큰
    status: TokenStatus = TokenStatus.VALID


def _token_name(token: dict[str, Any]) -> str:
    """같은 사람의 토큰이 여럿일 수 있어 API 토큰에는 토큰 이름도 붙인다."""
    if token["kind"] == "api" and token["username"]:
        return f"{token['username']} ({token['name']})"
    return token["username"] or token["name"]


@dataclass(frozen=True)
class Caller:
    """요청 하나의 호출자. principal 은 DB 에 있는 토큰의 주인이고, 환경변수 토큰이면 None 이다."""

    roles: frozenset[str]
    principal: dict[str, Any] | None = None
    pending: str | None = None  # 로그인했지만 먼저 끝내야 하는 일(PENDING 의 키)

    @property
    def name(self) -> str:
        if self.principal is not None:
            return _token_name(self.principal)
        return "환경변수 수집 토큰" if self.roles == {"ingest"} else "환경변수 토큰"

    @property
    def top_role(self) -> str:
        return next((role for role in ("admin", "request", "read") if role in self.roles), "read" if self.assigned_only else "ingest")

    @property
    def kind(self) -> str:
        return self.principal["kind"] if self.principal else "static"

    @property
    def assigned_only(self) -> bool:
        """할당된 서버만 볼 수 있는가(담당자)."""
        return "assigned" in self.roles

    def refuse(self, *kinds: str) -> None:
        if self.kind in kinds:
            raise CodedError(403, "personal_login_required", "토큰으로는 할 수 없는 작업입니다. ID·비밀번호로 로그인한 뒤 다시 시도하세요.")

    def refuse_api_token(self) -> None:
        """발급한 토큰으로 계정이나 다른 권한의 토큰을 만들 수 있으면, 그 토큰의 만료와 회수가 소용없어진다."""
        self.refuse("api")


@dataclass(frozen=True)
class Collector:
    """수집 요청을 보낸 토큰과 주소. host_id 가 None 이면 어느 호스트에도 묶이지 않은 공용 토큰이다."""

    host_id: str | None
    token_id: str  # DB 에 있는 토큰의 번호. 환경변수 토큰이면 빈 문자열
    address: str
    expires_at: int | None = None  # 유닉스 시각. None 이면 만료가 없다

    def may_report(self, host_id: str) -> bool:
        return self.host_id is None or self.host_id == host_id


@dataclass(frozen=True)
class Access:
    """라우터가 받는 인증 의존성 묶음. 라우트는 이 중 하나로 권한을 선언한다."""

    inventory: Callable[..., Inventory]    # 볼 수 있는 서버로 좁힌 저장소와 대장. 서버에 딸린 것을 읽는 라우트는 이것으로만 읽는다
    read: Callable[..., Caller]            # 전체 조회. 서버로 좁힐 수 없는 조회에 쓴다(담당자는 막힌다)
    admin: Callable[..., Caller]
    personal_admin: Callable[..., Caller]  # 관리자 본인. 발급한 API 토큰은 막힌다
    signed_in: Callable[..., Caller]       # 수집 토큰을 뺀 모든 호출자
    entering: Callable[..., Caller]        # signed_in 에 더해, 먼저 끝낼 일이 남은 로그인도 받는다
    personal: Callable[..., Caller]        # ID·비밀번호로 로그인한 본인. 토큰은 막힌다
    changing_password: Callable[..., Caller]  # personal 에 더해, 비밀번호를 바꿔야 하는 로그인도 받는다
    setting_up_mfa: Callable[..., Caller]  # personal 에 더해, 다중 인증을 켜야 하는 로그인도 받는다
    caller_role: Callable[..., str]        # "admin" | "request" | "read"
    ingest: Callable[..., Collector]       # 수집 토큰. 묶인 호스트와 보낸 곳을 돌려준다
    enrollment: Callable[..., Collector]   # 등록과 토큰 확인. 수집을 보낼 수 없는 공용(등록) 토큰도 받는다
    audited: Callable[..., Recorder]       # 변경 라우트가 감사 기록을 남길 때 쓴다


def _unauthorized(detail: str) -> HTTPException:
    return HTTPException(status.HTTP_401_UNAUTHORIZED, detail, headers={"WWW-Authenticate": "Bearer"})


class Authenticator:
    def __init__(self, settings: ApiSettings, accounts: Accounts):
        self.accounts = accounts
        self.require_scoped_ingest = settings.require_scoped_ingest
        self._guesses = TokenGuesses(accounts.clock)
        self._groups = (("ingest", settings.ingest_tokens), ("read", settings.read_tokens),
                        ("admin", settings.admin_tokens))

    def static_roles_of(self, token: str) -> set[str]:
        """모든 후보와 compare_digest 로 비교한다(일치 시 조기 종료하지 않음)."""
        roles: set[str] = set()
        probe = token.encode()
        for role, tokens in self._groups:
            for t in tokens:
                if hmac.compare_digest(t.encode(), probe):
                    roles.add(role)
        if "admin" in roles:
            roles.add("read")
        return roles

    def identify(self, request: Request, authorization: str | None) -> Caller:
        """Authorization 헤더의 주인. 토큰이 없거나 틀리면 401, 틀린 토큰을 계속 보낸 주소이면 429.

        막힌 주소에서도 발급한 토큰은 받는다. 난수라 맞힐 수 없고, 같은 주소를 여러 에이전트와 사람이 함께 쓴다."""
        address = client_address(request)
        scheme, _, token = (authorization or "").partition(" ")
        token = token.strip()
        if scheme.lower() != "bearer" or not token:
            raise _unauthorized("missing bearer token")
        wait = self._guesses.wait(address)
        if not wait and (static := self.static_roles_of(token)):
            caller = Caller(frozenset(static))
            request.state.sender = Sender(caller.name, caller.roles)
            return caller
        principal = self.accounts.principal(token)
        if principal is None:
            if not was_issued(token):  # 만료되거나 회수된 토큰은 추측이 아니다
                if wait:
                    raise too_many("이 주소에서 틀린 토큰이 여러 번 들어와 토큰 확인을 멈췄습니다.", wait)
                self._guesses.record(address)
            elif dead := self.accounts.tokens.find(token):
                request.state.sender = Sender(_token_name(dead), frozenset(roles_of(dead)), dead["id"], dead["host_id"], self.accounts.tokens.status_of(dead))
            raise _unauthorized("invalid token")
        self.accounts.tokens.note_use(principal)
        caller = Caller(frozenset(roles_of(principal)), principal, self.accounts.pending(principal))
        request.state.sender = Sender(caller.name, caller.roles, principal["id"], principal["host_id"])
        return caller

    def check(self, request: Request, *roles: str) -> Caller:
        """라우트 의존성을 거치지 않는 곳(MCP)의 권한 판정. 나열한 역할 중 하나라도 있으면 통과한다."""
        return self._allow(self._caller(request, request.headers.get("authorization")), roles)

    def may_send_body(self, request: Request, roles: Iterable[str], *, reporting: bool = False) -> Caller:
        """본문을 읽기 전의 판정. 먼저 끝낼 일이 남은 로그인도 그 일에는 본문을 보내야 하고, 나머지는 라우트가 막는다."""
        caller = self._allow(self._caller(request, request.headers.get("authorization")), roles, tolerates=PENDING)
        if reporting:
            self._refuse_enrollment_token(caller)
        return caller

    def _refuse_enrollment_token(self, caller: Caller) -> None:
        if self.require_scoped_ingest and (caller.principal or {}).get("host_id") is None:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "호스트별 수집 토큰이 필요합니다. 에이전트의 enroll 명령으로 이 서버를 등록하세요.")

    @staticmethod
    def _allow(caller: Caller, roles: Iterable[str], tolerates: Collection[str] = ()) -> Caller:
        if caller.roles.isdisjoint(roles):
            raise HTTPException(status.HTTP_403_FORBIDDEN, "전체 조회 권한이 필요합니다." if caller.assigned_only and "read" in roles else "insufficient role")
        if caller.pending and caller.pending not in tolerates:
            raise CodedError(status.HTTP_403_FORBIDDEN, caller.pending, PENDING[caller.pending])
        return caller

    def _caller(self, request: Request, authorization: str | None = Depends(bearer_header)) -> Caller:
        """요청마다 한 번만 확인한다. 본문이 있으면 BodyGateMiddleware 가 이미 확인했고, FastAPI 는 같은 요청의 의존성 결과를 재사용한다."""
        return getattr(request.state, "caller", None) or self.identify(request, authorization)

    def access(self, trail: AuditTrail, inventory: Inventory) -> Access:
        return Access(inventory=self.inventory(inventory), read=self.require("read"), admin=self.require("admin"), personal_admin=self.personal_admin(),
                      signed_in=self.require(*VIEWERS),
                      entering=self.require(*VIEWERS, tolerates=PENDING),
                      personal=self.personal(), changing_password=self.personal(tolerates=(CHANGE_PASSWORD,)),
                      setting_up_mfa=self.personal(tolerates=(SET_UP_MFA,)),
                      caller_role=self.caller_role(),
                      ingest=self.collector(reporting=True), enrollment=self.collector(reporting=False),
                      audited=self.recorder(trail))

    def require(self, *roles: str, tolerates: Collection[str] = ()) -> Callable[..., Caller]:
        def dependency(caller: Caller = Depends(self._caller)) -> Caller:
            return self._allow(caller, roles, tolerates)

        dependency.required_role = roles[0]
        return dependency

    def personal_admin(self) -> Callable[..., Caller]:
        def dependency(caller: Caller = Depends(self._caller)) -> Caller:
            self._allow(caller, ("admin",)).refuse_api_token()
            return caller

        dependency.required_role = "admin"
        return dependency

    def personal(self, tolerates: Collection[str] = ()) -> Callable[..., Caller]:
        def dependency(caller: Caller = Depends(self._caller)) -> Caller:
            self._allow(caller, VIEWERS, tolerates).refuse("api", "static")
            return caller

        dependency.required_role = "read"
        return dependency

    def caller_role(self) -> Callable[..., str]:
        """호출자의 가장 높은 역할. 화면이 관리자 전용 버튼을 보일지 정하는 안내일 뿐이다(차단은 각 라우트의 require 가 한다)."""
        def dependency(caller: Caller = Depends(self._caller)) -> str:
            return self._allow(caller, VIEWERS).top_role

        dependency.required_role = "read"
        return dependency

    def inventory(self, whole: Inventory) -> Callable[..., Inventory]:
        def dependency(caller: Caller = Depends(self._caller)) -> Inventory:
            if not self._allow(caller, VIEWERS).assigned_only:
                return whole
            return whole.visible_to(self.accounts.repo.get_software_request_scope(caller.principal["user_id"]))

        dependency.required_role = "read"
        return dependency

    def recorder(self, trail: AuditTrail) -> Callable[..., Recorder]:
        """변경한 사람을 감사 기록에 묶는다. 권한 판정은 하지 않는다(라우트의 다른 의존성이 한다)."""
        def dependency(request: Request, caller: Caller = Depends(self._caller)) -> Recorder:
            if caller.principal is not None:
                actor_id = caller.principal["user_id"] or caller.principal["id"]
            else:
                actor_id = ADMIN_TOKEN_ACTOR_ID if "admin" in caller.roles else None
            return Recorder(trail, Actor(caller.kind, actor_id, caller.name, client_address(request)))

        return dependency

    def collector(self, *, reporting: bool) -> Callable[..., Collector]:
        """수집 토큰의 주인. reporting 이면 수집을 보낼 수 있는 토큰만 받는다."""
        def dependency(request: Request, caller: Caller = Depends(self._caller)) -> Collector:
            token = self._allow(caller, ("ingest",)).principal or {}
            if reporting:
                self._refuse_enrollment_token(caller)
            return Collector(token.get("host_id"), token.get("id", ""), client_address(request), token.get("expires_at"))

        dependency.required_role = "ingest"
        return dependency
