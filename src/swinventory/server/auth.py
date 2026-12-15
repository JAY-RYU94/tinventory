from __future__ import annotations

import hmac
from dataclasses import dataclass
from typing import Callable

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPBearer

from swinventory.server.visibility import HostScope, host_scope


def require_global_view() -> None:
    if host_scope.get() is not None:
        raise HTTPException(403, "전체 조회 권한이 필요합니다.")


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
    max_body_bytes: int = 32 * 1024 * 1024  # 패키지 10만 건 ≈ 15MB 를 수용
    public_url: str | None = None  # 프록시 뒤에서 설치 명령에 넣을 서버 주소(SWINV_PUBLIC_URL)
    ai_endpoint_allowlist: tuple[str, ...] = ()  # 비어 있으면 공식 OpenAI API 외의 AI 대상은 허용하지 않는다
    require_scoped_ingest: bool = False
    max_future_seconds: int | None = None

    def __post_init__(self) -> None:
        if self.max_future_seconds is not None and not 0 <= self.max_future_seconds <= 86400:
            raise ValueError("수집 시각 허용 편차는 0~86400초여야 합니다.")
        for group in (self.ingest_tokens, self.read_tokens, self.admin_tokens):
            if any(not t for t in group):
                raise ValueError("빈 토큰은 허용하지 않는다")


class Authenticator:
    def __init__(self, settings: ApiSettings, accounts=None):
        self.accounts = accounts
        self.require_scoped_ingest = settings.require_scoped_ingest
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

    def roles_of(self, token: str) -> set[str]:
        static = self.static_roles_of(token)
        return static if static else self.accounts.roles(token) if self.accounts else set()

    @staticmethod
    def _token(authorization: str | None) -> str:
        scheme, _, token = (authorization or "").partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "missing bearer token",
                                headers={"WWW-Authenticate": "Bearer"})
        return token.strip()

    def _caller_roles(self, authorization: str | None) -> set[str]:
        roles = self.roles_of(self._token(authorization))
        if not roles:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid token",
                                headers={"WWW-Authenticate": "Bearer"})
        return roles

    def check(self, authorization: str | None, role: str) -> None:
        """REST와 MCP가 공유하는 요청별 권한 판정."""
        if role not in self._caller_roles(authorization):
            raise HTTPException(status.HTTP_403_FORBIDDEN, "insufficient role")

    def _read_scope(self, authorization: str | None = Depends(bearer_header)) -> HostScope:
        token = self._token(authorization)
        roles = self.static_roles_of(token)
        principal = None
        if not roles and self.accounts:
            principal = self.accounts.principal(token)
            roles = self.accounts.principal_roles(principal)
        if not roles:
            raise HTTPException(401, "invalid token", headers={"WWW-Authenticate": "Bearer"})
        if "read" not in roles:
            raise HTTPException(403, "insufficient role")
        # 권한을 낮춰 발급한 read 토큰도 소유 계정의 범위를 벗어나지 않는다.
        if principal and principal["user_role"] == "request":
            return frozenset(self.accounts.repo.get_software_request_scope(principal["user_id"]))
        return None

    def inventory_read(self):
        # 동기 엔드포인트가 실행되는 작업 스레드로 전파되도록 비동기 의존성에서 설정한다.
        async def dependency(scope: HostScope = Depends(self._read_scope)):
            handle = host_scope.set(scope)
            try:
                yield
            finally:
                host_scope.reset(handle)

        dependency.required_role = "read"
        return dependency

    def require(self, role: str) -> Callable[..., None]:
        if role == "read":
            def global_read(scope: HostScope = Depends(self._read_scope)) -> None:
                if scope is not None:
                    raise HTTPException(403, "전체 조회 권한이 필요합니다.")

            global_read.required_role = role
            return global_read

        def dependency(authorization: str | None = Depends(bearer_header)) -> None:
            self.check(authorization, role)

        dependency.required_role = role
        return dependency

    def ingest_credential(self) -> Callable[..., str | None]:
        def dependency(authorization: str | None = Depends(bearer_header)) -> str | None:
            token = self._token(authorization)
            roles = self.static_roles_of(token)
            principal = self.accounts.principal(token) if not roles and self.accounts else None
            if not roles and principal is None:
                raise HTTPException(401, "invalid token", headers={"WWW-Authenticate": "Bearer"})
            if "ingest" not in roles and (principal is None or principal["role"] != "ingest" or principal["kind"] != "api"):
                raise HTTPException(403, "insufficient role")
            host_id = principal["host_id"] if principal else None
            if self.require_scoped_ingest and host_id is None:
                raise HTTPException(403, "호스트별 수집 토큰이 필요합니다.")
            return host_id

        dependency.required_role = "ingest"
        return dependency

    def caller_role(self) -> Callable[..., str]:
        """조회 권한 이상인 호출자의 가장 높은 역할("admin", "request", "read")을 돌려주는 의존성. 수집 전용 토큰은 403.
        화면이 관리자 전용 버튼을 보일지 정하는 안내일 뿐이다 — 실제 차단은 각 라우트의 require 가 따로 한다."""
        def dependency(authorization: str | None = Depends(bearer_header)) -> str:
            roles = self._caller_roles(authorization)
            if "read" not in roles:
                raise HTTPException(status.HTTP_403_FORBIDDEN, "insufficient role")
            return "admin" if "admin" in roles else "request" if "request" in roles else "read"

        dependency.required_role = "read"
        return dependency
