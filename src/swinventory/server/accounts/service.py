"""계정: 관리자가 하는 사용자 변경과 토큰 발급. 본인이 하는 일은 OwnAccount 에서 온다.

계정 변경과 토큰 발급의 경쟁은 저장소의 auth_lock 으로 직렬화한다.
"""
from __future__ import annotations

import secrets
from contextlib import contextmanager
from datetime import datetime
from typing import Any, Callable, Iterator, Mapping

from fastapi import HTTPException

from swinventory.server.accounts.base import username_key
from swinventory.server.accounts.own import OwnAccount
from swinventory.server.accounts.passwords import check_new_password, password_hash
from swinventory.server.accounts.tokens import ROLES_WITHIN, roles_of
from swinventory.server.audit import Recorder
from swinventory.server.repo.base import ADMIN_TOKEN_ACTOR_ID, InventoryRepository
from swinventory.server.secrets import SecretBox

DEFAULT_TOKEN_HOURS = 24
_AUDITED = ("username", "role", "active")


class FirstAdminError(ValueError):
    """환경변수로 최초 관리자를 만들 수 없다. 문구에 값은 싣지 않는다."""


def public_user(user: dict[str, Any]) -> dict[str, Any]:
    shown = {k: user[k] for k in ("id", "username", "role", "active", "must_change_password", "created_at")}
    return {**shown, "mfa_enabled": user["mfa_enabled_at"] is not None}


class Accounts(OwnAccount):
    def __init__(self, repo: InventoryRepository, clock: Callable[[], datetime], box: Callable[[], SecretBox], env: Mapping[str, str],
                 require_mfa: str):
        super().__init__(repo, clock, box, self.signing_key, require_mfa)
        self.box = box
        key = env.get("SWINV_JWT_SECRET", "")
        if key and len(key.encode()) < 32:
            raise ValueError("SWINV_JWT_SECRET 는 32바이트 이상이어야 합니다.")
        self._key = key.encode() if key else None
        self.legacy_roles: Callable[[str], set[str]] = lambda _: set()
        username, password = env.get("SWINV_ADMIN_USERNAME"), env.get("SWINV_ADMIN_PASSWORD")
        if bool(username) != bool(password):
            raise ValueError("SWINV_ADMIN_USERNAME 과 SWINV_ADMIN_PASSWORD 는 함께 설정하세요.")
        if username and password and not repo.list_users():
            try:
                first = self._new_user(username, password, "admin")
            except HTTPException as exc:
                raise FirstAdminError(f"최초 관리자를 만들 수 없습니다(SWINV_ADMIN_USERNAME, SWINV_ADMIN_PASSWORD). {exc.detail}") from None
            with repo.auth_lock():
                if not repo.list_users():
                    repo.create_user(first)

    def signing_key(self) -> bytes:
        return self._key if self._key is not None else self.box().derive_key(b"swinventory.jwt.hs256.v1")

    # --- 권한 ---

    @contextmanager
    def admin(self, token: str) -> Iterator[str]:
        """계정 잠금 안의 관리자 작업. 작업하는 사용자의 ID 를 준다(환경변수 토큰이면 ADMIN_TOKEN_ACTOR_ID)."""
        with self.repo.auth_lock():
            if "admin" in self.legacy_roles(token):
                yield ADMIN_TOKEN_ACTOR_ID
                return
            # 의존성 통과 후 잠금을 기다리는 동안 회수·권한 변경됐을 수 있다.
            principal = self.principal(token)
            if principal is None or "admin" not in roles_of(principal):
                raise HTTPException(403, "관리자 권한이 필요합니다.")
            yield principal["user_id"]

    def ensure_admin_token_actor(self, at: str) -> None:
        """Under auth_lock, create the non-login identity used by configured admin tokens."""
        if self.repo.get_user(ADMIN_TOKEN_ACTOR_ID) is None:
            self.repo.create_user(dict(id=ADMIN_TOKEN_ACTOR_ID, username="관리자 토큰", password_hash="",
                role="read", active=False, generation=1, created_at=at))

    # --- 사용자 ---

    def _new_user(self, username: str, password: str, role: str) -> dict[str, Any]:
        """본인이 아닌 사람이 비밀번호를 정했으므로 첫 로그인 때 바꾸게 한다."""
        username = username_key(username)
        check_new_password(password, username)
        return dict(id=secrets.token_hex(16), username=username, password_hash=password_hash(password), role=role,
                    active=True, generation=1, must_change_password=True, mfa_enabled_at=None, created_at=self.at())

    def create_user(self, token: str, username: str, password: str, role: str, record: Recorder) -> dict[str, Any]:
        user = self._new_user(username, password, role)
        with self.admin(token):
            if self.repo.get_user(user["username"], by_name=True):
                raise HTTPException(409, "이미 사용 중인 ID입니다.")
            self.repo.create_user(user)
            record("user.create", "user", user["id"], after={k: user[k] for k in _AUDITED})
        return public_user(user)

    def update_user(self, token: str, user_id: str, changes: dict[str, Any], record: Recorder) -> dict[str, Any]:
        """changes: role, active, password 가운데 바꿀 것만."""
        if not changes:
            raise HTTPException(422, "변경할 값을 입력하세요.")
        values = {k: v for k, v in changes.items() if k != "password"}
        if "password" in changes:
            check_new_password(changes["password"], self._member(user_id)["username"])
            values.update(password_hash=password_hash(changes["password"]), must_change_password=True)
        with self.admin(token) as actor_id:
            before = self._member(user_id)
            if before["active"] and before["role"] == "admin" and (values.get("active") is False or values.get("role", "admin") != "admin"):
                if sum(u["active"] and u["role"] == "admin" for u in self.repo.list_users()) <= 1:
                    raise HTTPException(409, "마지막 활성 관리자는 권한을 내리거나 비활성화할 수 없습니다.")
            if "password" in changes:
                self.limits.forgive(before["username"])
                if not before["must_change_password"]:
                    values["previous_password_hash"] = before["password_hash"]
            after = self._save(before, values)
            record("user.update", "user", user_id, before={k: before[k] for k in _AUDITED},
                   after={**{k: after[k] for k in _AUDITED}, **({"password": "초기화"} if "password" in changes else {})})
            if before["role"] == "request" != after["role"]:
                self._empty_scope(user_id, actor_id, record)
        return public_user(after)

    def _empty_scope(self, user_id: str, actor_id: str, record: Recorder) -> None:
        """요청자가 아니게 된 사람의 서버 범위를 비운다. 남겨 두면 나중에 요청자로 되돌릴 때 아무도 다시 지정하지 않은 서버가 보인다."""
        assigned = self.repo.get_software_request_scope(user_id)
        if assigned:
            if actor_id == ADMIN_TOKEN_ACTOR_ID:
                self.ensure_admin_token_actor(self.at())
            self.repo.replace_software_request_scope(user_id, [], actor_id, self.at())
            record("request_scope.update", "user", user_id, before={"host_ids": sorted(assigned)}, after={"host_ids": []})

    def end_user_sessions(self, token: str, user_id: str, record: Recorder) -> int:
        with self.admin(token):
            self._member(user_id)
            return self._end(self.tokens.sessions(user_id), record)

    def reset_mfa(self, token: str, user_id: str, record: Recorder) -> None:
        """기기와 복구 코드를 모두 잃은 사용자를 위해 끈다. 잃은 기기에 열려 있을 로그인도 끝낸다."""
        with self.admin(token) as actor_id:
            user = self._member(user_id)
            if user_id == actor_id:
                raise HTTPException(409, "본인의 다중 인증은 내 계정에서 비밀번호와 코드를 입력하고 끄세요.")
            if user["mfa_enabled_at"] is None:
                raise HTTPException(409, "이 사용자는 다중 인증을 켜지 않았습니다.")
            self.mfa.turn_off(user)
            self.limits.forgive(user["username"])
            record("user.mfa_reset", "user", user_id, after={"username": user["username"]})
            self._end(self.tokens.sessions(user_id), record)

    # --- 토큰 발급 ---

    def issue_api(self, name: str, role: str, user_id: str | None, hours: int | None, host_id: str | None = None) -> dict[str, Any]:
        """hours 를 비우면 호스트에 고정된 수집 토큰은 만료가 없고, 나머지는 하루다."""
        user = self.repo.get_user(user_id) if user_id else None
        if role == "ingest" and user_id:
            raise HTTPException(422, "수집 토큰은 사용자 없이 발급하세요.")
        if role != "ingest" and (not user or not user["active"] or role not in ROLES_WITHIN[user["role"]]):
            raise HTTPException(422, "활성 사용자를 고르고 그 사용자의 권한 안에서 발급하세요. 요청자에게는 API 토큰을 발급할 수 없습니다.")
        if hours is None and host_id is None:
            hours = DEFAULT_TOKEN_HOURS
        return self.tokens.issue(user, role, "api", name, hours, host_id)
