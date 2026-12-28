"""본인이 하는 일: 로그인, 자기 로그인 끝내기, 비밀번호 변경, 다중 인증.

비밀번호 계산은 계정 잠금 밖에서 하고, 그 사이에 바뀔 수 있는 것은 잠금 안에서 다시 확인한다.
계산이 들어 있는 메서드는 passwords.compute 로 부른다.
"""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime
from typing import Any, Callable, Iterator

from fastapi import HTTPException

from swinventory.server.accounts.base import USERNAME, AccountPart
from swinventory.server.accounts.keys import SigningKeys
from swinventory.server.accounts.limits import LoginLimits
from swinventory.server.accounts.mfa import CodeKind, SecondFactor
from swinventory.server.accounts.origins import Origin
from swinventory.server.accounts.passwords import check_new_password, password_hash, password_matches
from swinventory.server.accounts.tokens import ROLES_WITHIN, TokenRegistry
from swinventory.server.audit import Actor, AuditTrail, Recorder
from swinventory.server.errors import CodedError
from swinventory.server.repo.base import ADMIN_TOKEN_ACTOR_ID, InventoryRepository
from swinventory.server.secrets import SecretBox

CHANGE_PASSWORD, SET_UP_MFA = "password_change_required", "mfa_setup_required"
# 로그인했지만 먼저 끝내야 하는 일. 끝낼 때까지 그 일에 필요한 요청만 받는다
PENDING = {CHANGE_PASSWORD: "관리자가 정해 준 비밀번호입니다. 새 비밀번호로 바꾼 뒤 계속하세요.",
           SET_UP_MFA: "이 서버에서는 다중 인증을 켜야 합니다. 인증 앱을 등록한 뒤 계속하세요."}
# SWINV_REQUIRE_MFA 의 값과, 다중 인증을 켜야 하는 역할. 첫 번째가 기본값이다
MFA_REQUIRED_FOR = {"off": frozenset(), "admin": frozenset({"admin"}), "all": frozenset(ROLES_WITHIN)}
_WRONG_CODE = ("코드가 올바르지 않거나 이미 쓴 코드입니다. 인증 앱에 새로 나온 코드를 입력하세요. "
               "계속 틀리면 휴대전화의 시각이 맞는지 확인하세요.")


class WrongAnswer(CodedError):
    """본인 확인에 틀렸다. _confirmed 안에서만 던진다. 횟수를 센 뒤에 알린다."""

    def __init__(self, code: str, detail: str):
        super().__init__(400, code, detail)


class OwnAccount(AccountPart):
    def __init__(self, repo: InventoryRepository, clock: Callable[[], datetime], box: Callable[[], SecretBox],
                 keys: SigningKeys, require_mfa: str):
        super().__init__(repo, clock)
        self.tokens = TokenRegistry(repo, clock, keys)
        self.limits = LoginLimits(repo, clock, keys)
        self.mfa = SecondFactor(repo, clock, box)
        self._mfa_required_for = MFA_REQUIRED_FOR[require_mfa]

    def principal(self, token: str) -> dict[str, Any] | None:
        return self.tokens.principal(token)

    def pending(self, principal: dict[str, Any]) -> str | None:
        """이 로그인이 먼저 끝내야 하는 일(PENDING 의 키). 발급한 토큰은 비밀번호와 별개의 자격증명이라 해당하지 않는다."""
        if principal["kind"] != "session":
            return None
        if principal["user_must_change_password"]:
            return CHANGE_PASSWORD
        if principal["user_role"] in self._mfa_required_for and principal["user_mfa_enabled_at"] is None:
            return SET_UP_MFA
        return None

    def _member(self, user_id: str) -> dict[str, Any]:
        user = self.repo.get_user(user_id) if user_id != ADMIN_TOKEN_ACTOR_ID else None
        if user is None:
            raise HTTPException(404, "사용자를 찾을 수 없습니다.")
        return user

    def _save(self, user: dict[str, Any], values: dict[str, Any]) -> dict[str, Any]:
        """계정이 바뀌면 세대를 올려 이미 나간 토큰을 모두 무효로 만든다."""
        values = {**values, "generation": user["generation"] + 1}
        self.repo.update_user(user["id"], values)
        return {**user, **values}

    def _end(self, sessions: list[dict[str, Any]], record: Recorder) -> int:
        self.repo.revoke_tokens(self.at(), ids=[session["id"] for session in sessions])
        if sessions:
            record("user.sessions_end", "user", sessions[0]["user_id"],
                   after={"username": sessions[0]["username"], "ended": [f"{s['name']}, {s['address']}" for s in sessions]})
        return len(sessions)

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

    def login(self, username: str, password: str, code: str, origin: Origin) -> dict[str, Any]:
        name, address = username.strip().lower(), origin.address
        if refusal := self.limits.refusal(name, address):
            raise refusal
        user = self.repo.get_user(name, by_name=True) if USERNAME.fullmatch(name) else None
        correct = password_matches(password, user["password_hash"] if user else "")
        with self.repo.auth_lock():
            refusal = self.limits.refusal(name, address)  # 동시에 보낸 다른 시도가 그새 한도를 채웠을 수 있다
            if refusal is None:
                current = self._unchanged(user) if correct else None
                if current is None:
                    self.limits.failed(name, address)
                    refusal = HTTPException(401, "ID 또는 비밀번호가 올바르지 않습니다.")
                else:
                    refusal = self._check_second_factor(current, code, origin)
            if refusal is None:
                self.limits.passed(name, address)
                return self._start_session(current, origin)
        raise refusal  # 잠금 안에서 던지면 방금 센 실패도 취소된다

    def _check_second_factor(self, user: dict[str, Any], code: str, origin: Origin) -> HTTPException | None:
        """비밀번호가 맞은 뒤에만 부른다. 그 전에 알리면 누가 다중 인증을 쓰는지 아무나 알 수 있다."""
        if user["mfa_enabled_at"] is None:
            return None
        if not code.strip():
            return CodedError(401, "mfa_required", "인증 앱에 보이는 6자리 코드나 복구 코드를 입력하세요.")
        if refusal := self.limits.code_refusal(user["username"]):
            return refusal
        spent = self.mfa.spend(user, code)
        if spent is None:
            self.limits.code_failed(user["username"], origin.address)
            return CodedError(401, "mfa_invalid", _WRONG_CODE)
        if spent is CodeKind.RECOVERY:
            record = Recorder(AuditTrail(self.repo, self.clock), Actor("session", user["id"], user["username"], origin.address))
            left = self.mfa.recovery_codes_left(self._member(user["id"]))
            record("user.mfa_recovery_code", "user", user["id"], after={"username": user["username"], "recovery_codes_left": left})
        return None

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

    # --- 본인 확인을 다시 받는 작업 ---

    def _confirming(self, token: str) -> dict[str, Any]:
        """다시 확인할 로그인의 주인. 이미 여러 번 틀렸으면 429."""
        user = self.repo.get_user(self._person(token)["user_id"])
        if refusal := self.limits.confirmation_refusal(user["username"]):
            raise refusal
        return user

    @contextmanager
    def _confirmed(self, token: str, password: str | None = None) -> Iterator[dict[str, Any]]:
        """계정 잠금 안에서 그 사용자를 준다. 코드만 확인하는 작업은 password 를 비운다.

        훔친 로그인으로 비밀번호나 코드를 알아내지 못하게, 작업이 던진 WrongAnswer 까지 틀린 횟수로 센다."""
        user = self._confirming(token)
        correct = password is None or password_matches(password, user["password_hash"])
        with self.repo.auth_lock():
            user = self._confirming(token)  # 계산하는 동안 로그인이 끝났거나 다른 시도가 한도를 채웠을 수 있다
            try:
                if not correct:
                    raise WrongAnswer("password_invalid", "현재 비밀번호가 올바르지 않습니다.")
                yield user
                return
            except WrongAnswer as exc:
                wrong = exc
                self.limits.confirmation_failed(user["username"])
        raise wrong  # 잠금 안에서 던지면 방금 센 실패도 취소된다

    def _confirm_code(self, user: dict[str, Any], code: str) -> None:
        if self.mfa.spend(user, code) is None:
            raise WrongAnswer("mfa_invalid", _WRONG_CODE)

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
            self.limits.password_changed(user["username"])
            record("user.password_change", "user", user["id"], after={"username": user["username"], "password": "변경"})
            return self._start_session(changed, origin)

    def set_up_mfa(self, token: str, password: str) -> dict[str, str]:
        with self._confirmed(token, password) as user:
            if user["mfa_enabled_at"] is not None:
                raise HTTPException(409, "다중 인증이 이미 켜져 있습니다. 기기를 바꾸거나 복구 코드를 적어 두지 못했으면 껐다가 다시 켜세요.")
            return self.mfa.register(user)

    def enable_mfa(self, token: str, code: str, record: Recorder) -> list[str]:
        """등록한 인증 앱의 코드로 켜고 복구 코드를 준다. 비밀번호만으로 열린 다른 로그인은 끝낸다."""
        with self._confirmed(token) as user:
            if user["mfa_secret"] is None or user["mfa_enabled_at"] is not None:
                raise HTTPException(409, "등록하고 있는 인증 앱이 없습니다. 비밀번호를 확인하고 인증 앱부터 등록하세요.")
            self._confirm_code(user, code)
            codes = self.mfa.turn_on(user)
            record("user.mfa_enable", "user", user["id"], after={"username": user["username"]})
            self.end_sessions(token, record)
            return codes

    def disable_mfa(self, token: str, password: str, code: str, record: Recorder) -> None:
        with self._confirmed(token, password) as user:
            if user["mfa_enabled_at"] is None:
                raise HTTPException(409, "다중 인증이 켜져 있지 않습니다.")
            self._confirm_code(user, code)
            self.mfa.turn_off(user)
            record("user.mfa_disable", "user", user["id"], after={"username": user["username"]})

    def mfa_state(self, user_id: str) -> dict[str, Any]:
        """본인에게 보일 다중 인증의 상태."""
        user = self._member(user_id)
        return {"enabled": user["mfa_enabled_at"] is not None, "required": user["role"] in self._mfa_required_for,
                "recovery_codes_left": self.mfa.recovery_codes_left(user)}
