"""회수할 수 있는 JWT. 서명만 믿지 않고 DB 의 상태(회수·만료·계정 세대)를 요청마다 확인한다."""
from __future__ import annotations

import hashlib
import logging
import secrets
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any, Callable, Collection

import jwt

from swinventory.server.accounts.base import AccountPart
from swinventory.server.accounts.keys import SigningKeys
from swinventory.server.accounts.origins import Origin
from swinventory.server.audit import AuditedChange, Recorder
from swinventory.server.repo.base import InventoryRepository, RepositoryError
from swinventory.server.timeutil import normalize_ts

ISSUER, AUDIENCE = "swinventory", "swinventory-api"
ENV_TOKEN = "env"  # DB 에 행이 없는 환경변수 토큰을 가리키는 번호
SESSION_HOURS = 8
SESSION_KEPT = timedelta(days=30)  # 끝난 로그인의 접속 주소와 브라우저를 남겨 두는 기간
USE_RECORD_INTERVAL = {"api": timedelta(minutes=30), "session": timedelta(minutes=5)}  # 마지막 사용 시각을 다시 적는 간격
# 사용자의 역할마다 그 사람의 토큰이 가질 수 있는 역할. 담당자의 조회 토큰은 본인처럼 할당된 서버만 본다
ROLES_WITHIN = {"admin": {"admin", "read"}, "read": {"read"}, "request": {"request", "read"}}

log = logging.getLogger("swinventory.server")


class TokenStatus(StrEnum):
    VALID = "유효"
    REVOKED = "회수됨"
    EXPIRED = "만료"
    DETACHED = "계정 변경으로 무효"
    KEY_CHANGED = "키 변경으로 무효"


def roles_of(principal: dict[str, Any]) -> set[str]:
    """담당자(request)에게는 조회 역할(read) 대신 assigned 가 있다. 할당된 서버로 답을 좁히는 라우트(auth.Access.inventory)만 이 역할을 받는다.
    신청은 본인의 로그인으로만 하므로 API 토큰에는 request 가 없다. 예전 서버가 내준 신청 권한의 토큰도 조회 토큰과 같다."""
    personal = principal["kind"] == "session"
    if principal["role"] == "admin":
        return {"admin", "request", "read"} if personal else {"admin", "read"}
    if principal["user_role"] == "request" and principal["role"] != "ingest":
        return {"request", "assigned"} if principal["role"] == "request" and personal else {"assigned"}
    return {principal["role"]}


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def was_issued(token: str) -> bool:
    """이 서버가 발급한 토큰의 모양인가. 서명을 확인하지 않으므로 권한을 주는 근거로 쓸 수 없다."""
    try:
        return jwt.decode(token, options={"verify_signature": False}).get("iss") == ISSUER
    except jwt.InvalidTokenError:
        return False


class TokenRegistry(AccountPart):
    def __init__(self, repo: InventoryRepository, clock: Callable[[], datetime], keys: SigningKeys):
        super().__init__(repo, clock)
        self.keys = keys

    def issue(self, user: dict[str, Any] | None, role: str, kind: str, name: str, hours: int | None, host_id: str | None = None,
              *, enrolled_with: str | None = None, address: str = "", last_used_at: str | None = None) -> dict[str, Any]:
        """hours 가 None 이면 만료가 없다. nonce 는 DB 에 남기지 않는다 — DB 와 서명 키를 모두 얻어도 토큰을 다시 만들 수 없다."""
        now = self.now()
        expires_at = None if hours is None else now + hours * 3600
        tid = secrets.token_hex(16)
        claims = dict(iss=ISSUER, aud=AUDIENCE, sub=user["id"] if user else "service", jti=tid,
                      iat=now, nbf=now, scope=role, kind=kind, nonce=secrets.token_urlsafe(24))
        if expires_at is not None:
            claims["exp"] = expires_at
        key_id = self.keys.current_id
        token = jwt.encode(claims, self.keys.accepted[key_id], algorithm="HS256")
        self.repo.add_token(dict(id=tid, token_hash=_digest(token), user_id=user["id"] if user else None,
            generation=user["generation"] if user else 0, name=name, role=role, kind=kind,
            created_at=self.at(), expires_at=expires_at, host_id=host_id, enrolled=enrolled_with is not None, enrolled_with=enrolled_with,
            address=address, last_used_at=last_used_at, key_id=key_id))
        return dict(id=tid, access_token=token, token_type="bearer", expires_in=None if hours is None else hours * 3600,
                    expires_at=expires_at, role=role)

    def start_session(self, user: dict[str, Any], origin: Origin) -> dict[str, Any]:
        """새 로그인. 끝난 지 오래된 로그인은 여기서 지워, 정리 작업을 돌리지 않는 서버에서도 쌓이지 않는다."""
        self.repo.delete_ended_tokens("session", self.clock() - SESSION_KEPT)
        return self.issue(user, user["role"], "session", origin.browser, SESSION_HOURS, address=origin.address[:64], last_used_at=self.at())

    def sessions(self, user_id: str) -> list[dict[str, Any]]:
        """이 사용자의 지금 유효한 로그인."""
        return [row for row in self.repo.list_sessions(user_id, self.now()) if self.in_force(row)]

    def issue_host_token(self, host_id: str, name: str, enrolled_with: str) -> dict[str, Any]:
        """등록한 에이전트에 내주는 토큰: 그 호스트의 수집만 할 수 있고 만료가 없다. enrolled_with 는 등록 토큰의 번호(환경변수 토큰이면 ENV_TOKEN)다."""
        return self.issue(None, "ingest", "api", name, None, host_id, enrolled_with=enrolled_with)

    def find(self, token: str) -> dict[str, Any] | None:
        """이 토큰의 행과 주인의 지금 상태. 회수·만료된 것도 나온다. 서명과 상태를 보지 않으므로 권한을 주는 근거로 쓸 수 없다."""
        return self.repo.find_token(_digest(token))

    def principal(self, token: str) -> dict[str, Any] | None:
        """유효한 토큰의 행과 주인의 지금 상태. 하나라도 어긋나면 None."""
        if len(token) > 8192 or token.count(".") != 2:
            return None
        try:
            key_id, claims = self._verified(token)
            now = self.now()
            if any(type(claims[k]) is not int for k in ("iat", "nbf")) or claims["nbf"] > now or claims["iat"] > now:
                return None
            row = self.repo.find_token(_digest(token))
            if not row or not self.in_force(row) or (row["id"], row["expires_at"]) != (claims["jti"], claims.get("exp")):
                return None
            if (claims.get("scope"), claims.get("kind"), claims["sub"]) != (row["role"], row["kind"], row["user_id"] or "service"):
                return None
            return {**row, "key_id": key_id}
        except (jwt.InvalidTokenError, ValueError, TypeError, KeyError):
            return None

    def _verified(self, token: str) -> tuple[str, dict[str, Any]]:
        """서명한 키의 key_id 와 토큰의 내용. 시각은 부르는 쪽이 주입된 시계로 확인한다."""
        for key_id, key in self.keys.accepted.items():
            try:
                return key_id, jwt.decode(token, key, algorithms=["HS256"], issuer=ISSUER, audience=AUDIENCE,
                    options={"require": ["iat", "nbf", "sub", "jti", "iss", "aud"], "verify_exp": False, "verify_iat": False, "verify_nbf": False})
            except jwt.InvalidSignatureError:
                continue
        raise jwt.InvalidSignatureError

    def in_force(self, token: dict[str, Any]) -> bool:
        return self.status_of(token) is TokenStatus.VALID

    def status_of(self, token: dict[str, Any]) -> TokenStatus:
        """목록에 보이는 상태이자 인증의 판정. 주인이 있는 토큰은 주인의 지금 상태(user_*)도 함께 읽은 행이어야 한다."""
        if token["revoked_at"] is not None:
            return TokenStatus.REVOKED
        if token["expires_at"] is None:  # 기한이 없는 토큰은 한 호스트에 고정된 수집 토큰만 인정한다
            expired = token["role"] != "ingest" or token["host_id"] is None
        else:
            expired = token["expires_at"] <= self.now()
        if expired:
            return TokenStatus.EXPIRED
        if token["user_id"] and (not token["user_active"] or token["generation"] != token["user_generation"]
                                 or token["role"] not in ROLES_WITHIN[token["user_role"]]):
            return TokenStatus.DETACHED
        if token["key_id"] is not None and token["key_id"] not in self.keys.accepted:
            return TokenStatus.KEY_CHANGED
        return TokenStatus.VALID

    def needs_previous_key(self, token: dict[str, Any]) -> bool:
        """이전 키를 설정에서 지우면 무효가 되는 토큰인가. 어느 키로 서명했는지 모르면 그렇다고 본다."""
        return len(self.keys.accepted) > 1 and token["key_id"] != self.keys.current_id and self.in_force(token)

    def revoke(self, record: Recorder, *, ids: Collection[str] = (), enrolled_with: str | None = None) -> int:
        """번호가 ids 에 있거나 enrolled_with 로 등록한 토큰을 회수하고 하나씩 감사 기록에 남긴다. 새로 회수한 수를 준다."""
        revoked = self.repo.revoke_tokens(self.at(), ids=ids, enrolled_with=enrolled_with)
        record.many(AuditedChange("token.revoke", "token", token["id"], before={k: token[k] for k in ("name", "role", "username", "host_id")})
                    for token in revoked)
        return len(revoked)

    def note_use(self, principal: dict[str, Any]) -> None:
        """토큰의 마지막 사용 시각과 서명한 키. 요청마다 쓰지는 않는다.

        API 토큰의 첫 사용은 등록을 다시 받아도 되는지 정하는 근거이므로 기록하지 못하면 요청을 실패시킨다. 그 밖의 기록은 참고용이다."""
        now, last, kind = self.clock(), principal["last_used_at"], principal["kind"]
        if last is None and kind == "api":
            self.repo.touch_token(principal["id"], normalize_ts(now), principal["key_id"])
        elif last is None or last <= normalize_ts(now - USE_RECORD_INTERVAL[kind]):
            try:
                self.repo.touch_token(principal["id"], normalize_ts(now), principal["key_id"])
            except RepositoryError as exc:
                log.warning("토큰 사용 시각을 남기지 못했다: %s", exc)
