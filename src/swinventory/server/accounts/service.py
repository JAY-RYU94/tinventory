"""계정: 로그인, 사용자 변경, 토큰 발급 권한.

계정 변경과 토큰 발급의 경쟁은 저장소의 auth_lock 으로 직렬화한다. 비밀번호 계산은 잠금 밖에서 하고,
그 사이에 바뀔 수 있는 것은 잠금 안에서 다시 확인한다. 계산이 들어 있는 메서드는 passwords.compute 로 부른다.
"""
from __future__ import annotations

import re
import secrets
from contextlib import contextmanager
from datetime import datetime
from typing import Any, Callable, Iterator, Mapping

from fastapi import HTTPException

from swinventory.server.accounts.base import AccountPart
from swinventory.server.accounts.limits import LoginLimits
from swinventory.server.accounts.origins import Origin
from swinventory.server.accounts.passwords import check_new_password, password_hash, password_matches
from swinventory.server.accounts.tokens import ROLES_WITHIN, TokenRegistry, roles_of
from swinventory.server.audit import Recorder
from swinventory.server.repo.base import ADMIN_TOKEN_ACTOR_ID, InventoryRepository
from swinventory.server.secrets import SecretBox

_USER = re.compile(r"[a-z0-9][a-z0-9._-]{2,63}\Z")
DEFAULT_TOKEN_HOURS = 24
_AUDITED = ("username", "role", "active")

CHANGE_PASSWORD = "password_change_required"
# 로그인했지만 먼저 끝내야 하는 일. 끝낼 때까지 그 일에 필요한 요청만 받는다
PENDING = {CHANGE_PASSWORD: "관리자가 정해 준 비밀번호입니다. 새 비밀번호로 바꾼 뒤 계속하세요."}


class FirstAdminError(ValueError):
    """환경변수로 최초 관리자를 만들 수 없다. 문구에 값은 싣지 않는다."""


def username_key(username: str) -> str:
    value = username.strip().lower()
    if not _USER.fullmatch(value):
        raise HTTPException(422, "ID는 영문 소문자·숫자·점·밑줄·하이픈으로 3~64자입니다.")
    return value


def public_user(user: dict[str, Any]) -> dict[str, Any]:
    return {k: user[k] for k in ("id", "username", "role", "active", "must_change_password", "created_at")}


class Accounts(AccountPart):
    def __init__(self, repo: InventoryRepository, clock: Callable[[], datetime], box: Callable[[], SecretBox], env: Mapping[str, str]):
        super().__init__(repo, clock)
        self.box = box
        key = env.get("SWINV_JWT_SECRET", "")
        if key and len(key.encode()) < 32:
            raise ValueError("SWINV_JWT_SECRET 는 32바이트 이상이어야 합니다.")
        self._key = key.encode() if key else None
        self.tokens = TokenRegistry(repo, clock, self.signing_key)
        self.limits = LoginLimits(repo, clock)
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

    def principal(self, token: str) -> dict[str, Any] | None:
        return self.tokens.principal(token)

    def pending(self, principal: dict[str, Any]) -> str | None:
        """이 로그인이 먼저 끝내야 하는 일(PENDING 의 키). 발급한 토큰은 비밀번호와 별개의 자격증명이라 해당하지 않는다."""
        if principal["kind"] == "session" and principal["user_must_change_password"]:
            return CHANGE_PASSWORD
        return None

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

    # --- 로그인 ---

    def admit(self, username: str, address: str) -> float:
        """비밀번호를 보기 전에 기다릴 시간(초). 이 주소에서 이미 막혔으면 429."""
        name = username.strip().lower()
        if refusal := self.limits.refusal(name, address):
            raise refusal
        return self.limits.delay(name)

    def malformed_login(self, address: str) -> None:
        """읽을 수 없는 요청도 주소의 실패로 센다."""
        with self.repo.auth_lock():
            refusal = self.limits.address_refusal(address)
            if refusal is None:
                self.limits.malformed(address)
        if refusal:
            raise refusal

    def login(self, username: str, password: str, origin: Origin) -> dict[str, Any]:
        name, address = username.strip().lower(), origin.address
        if refusal := self.limits.refusal(name, address):
            raise refusal
        user = self.repo.get_user(name, by_name=True) if _USER.fullmatch(name) else None
        correct = password_matches(password, user["password_hash"] if user else "")
        with self.repo.auth_lock():
            refusal = self.limits.refusal(name, address)  # 동시에 보낸 다른 시도가 그새 한도를 채웠을 수 있다
            if refusal is None:
                current = self._unchanged(user) if correct else None
                if current:
                    self.limits.passed(name, address)
                    return self._start_session(current, origin)
                self.limits.failed(name, address)
                refusal = HTTPException(401, "ID 또는 비밀번호가 올바르지 않습니다.")
        raise refusal  # 잠금 안에서 던지면 방금 센 실패도 취소된다

    def _unchanged(self, user: dict[str, Any]) -> dict[str, Any] | None:
        """비밀번호를 계산하는 동안 막히거나 비밀번호가 바뀌지 않았으면 지금의 사용자."""
        current = self.repo.get_user(user["id"])
        return current if current and current["active"] and current["password_hash"] == user["password_hash"] else None

    def _start_session(self, user: dict[str, Any], origin: Origin) -> dict[str, Any]:
        session = self.tokens.start_session(user, origin)
        return {**session, "pending": self.pending(self.principal(session["access_token"]))}

    def _person(self, token: str) -> dict[str, Any]:
        """로그인한 본인. 잠금을 기다리거나 비밀번호를 계산하는 동안 그 로그인이 끝났을 수 있다."""
        principal = self.principal(token)
        if principal is None:
            raise HTTPException(401, "로그인이 끝났습니다. 다시 로그인하세요.", headers={"WWW-Authenticate": "Bearer"})
        return principal

    def end_sessions(self, token: str, record: Recorder, session_id: str | None = None) -> int:
        """본인의 로그인을 끝낸다. session_id 를 비우면 지금 쓰는 것만 남긴다."""
        with self.repo.auth_lock():
            person = self._person(token)
            sessions = [s for s in self.tokens.sessions(person["user_id"])
                        if (s["id"] != person["id"] if session_id is None else s["id"] == session_id)]
            if session_id is not None and not sessions:
                raise HTTPException(404, "이미 끝났거나 없는 로그인입니다. 목록을 새로 불러오세요.")
            return self._end(sessions, record)

    def end_user_sessions(self, token: str, user_id: str, record: Recorder) -> int:
        with self.admin(token):
            self._member(user_id)
            return self._end(self.tokens.sessions(user_id), record)

    def _end(self, sessions: list[dict[str, Any]], record: Recorder) -> int:
        for session in sessions:
            self.repo.revoke_token(session["id"])
        if sessions:
            record("user.sessions_end", "user", sessions[0]["user_id"],
                   after={"username": sessions[0]["username"], "ended": [f"{s['name']}, {s['address']}" for s in sessions]})
        return len(sessions)

    # --- 사용자 ---

    def _member(self, user_id: str) -> dict[str, Any]:
        user = self.repo.get_user(user_id) if user_id != ADMIN_TOKEN_ACTOR_ID else None
        if user is None:
            raise HTTPException(404, "사용자를 찾을 수 없습니다.")
        return user

    def _new_user(self, username: str, password: str, role: str) -> dict[str, Any]:
        """본인이 아닌 사람이 비밀번호를 정했으므로 첫 로그인 때 바꾸게 한다."""
        username = username_key(username)
        check_new_password(password, username)
        return dict(id=secrets.token_hex(16), username=username, password_hash=password_hash(password), role=role,
                    active=True, generation=1, must_change_password=True, created_at=self.at())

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
            if "password" in changes and not before["must_change_password"]:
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

    def _save(self, user: dict[str, Any], values: dict[str, Any]) -> dict[str, Any]:
        """계정이 바뀌면 세대를 올려 이미 나간 토큰을 모두 무효로 만든다."""
        values = {**values, "generation": user["generation"] + 1}
        self.repo.update_user(user["id"], values)
        if "password_hash" in values:
            self.limits.forget(user["username"])
        return {**user, **values}

    def _confirming(self, token: str) -> dict[str, Any]:
        """비밀번호를 다시 확인할 로그인의 주인. 이미 여러 번 틀렸으면 429."""
        user = self.repo.get_user(self._person(token)["user_id"])
        if refusal := self.limits.confirmation_refusal(user["username"]):
            raise refusal
        return user

    @contextmanager
    def _confirmed(self, token: str, password: str) -> Iterator[dict[str, Any]]:
        """본인이 지금 비밀번호를 다시 입력해야 하는 작업. 계정 잠금 안에서 그 사용자를 준다.

        훔친 로그인으로 비밀번호를 알아내지 못하게 틀린 횟수를 센다."""
        correct = password_matches(password, self._confirming(token)["password_hash"])
        with self.repo.auth_lock():
            user = self._confirming(token)  # 계산하는 동안 로그인이 끝났거나 다른 시도가 한도를 채웠을 수 있다
            if correct:
                yield user
            else:
                self.limits.confirmation_failed(user["username"])
        if not correct:  # 잠금 안에서 던지면 방금 센 실패도 취소된다
            raise HTTPException(400, "현재 비밀번호가 올바르지 않습니다.")

    def change_password(self, token: str, current: str, new: str, origin: Origin, record: Recorder) -> dict[str, Any]:
        """본인이 바꾼다. 이미 나간 로그인과 토큰은 모두 무효가 되므로 이어서 쓸 새 로그인을 돌려준다."""
        user = self._confirming(token)
        check_new_password(new, user["username"])
        if new == current:
            raise HTTPException(422, "지금 비밀번호와 다른 비밀번호를 입력하세요.")
        previous = user["previous_password_hash"]
        reused = previous is not None and password_matches(new, previous)
        encoded = password_hash(new)
        with self._confirmed(token, current) as user:
            if reused:
                raise HTTPException(422, "바로 전에 쓰던 비밀번호는 다시 쓸 수 없습니다. 다른 비밀번호를 입력하세요.")
            values: dict[str, Any] = {"password_hash": encoded, "must_change_password": False}
            if not user["must_change_password"]:
                values["previous_password_hash"] = user["password_hash"]
            changed = self._save(user, values)
            record("user.password_change", "user", user["id"], after={"username": user["username"], "password": "변경"})
            return self._start_session(changed, origin)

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
