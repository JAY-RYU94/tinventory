"""사용자·토큰·로그인 실패 저장소 계약. 상태 변경은 auth_lock 안에서 직렬화한다."""
from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any, Collection

from swinventory.server.repo.lookups import AccountLookup


class AccountRepository(AccountLookup, ABC):
    @abstractmethod
    def list_users(self) -> list[dict[str, Any]]:
        """로그인할 수 있는 사용자. 비밀번호 해시와 다중 인증의 비밀은 빠진다."""

    @abstractmethod
    def create_user(self, values: dict[str, Any]) -> None: ...

    @abstractmethod
    def update_user(self, user_id: str, values: dict[str, Any]) -> None: ...

    @abstractmethod
    def add_token(self, values: dict[str, Any]) -> None: ...

    @abstractmethod
    def find_token(self, digest: str) -> dict[str, Any] | None:
        """토큰의 정보(해시 제외)와 주인의 지금 상태(username, user_active, user_role, user_generation, user_must_change_password,
        user_mfa_enabled_at)."""

    @abstractmethod
    def get_token(self, token_id: str) -> dict[str, Any] | None:
        """토큰의 정보(해시 제외)."""

    @abstractmethod
    def list_tokens(self, *, role: str | None = None, host_id: str | None = None, enrolled_with: str | None = None) -> list[dict[str, Any]]:
        """발급한 API 토큰. 나중에 발급한 것부터. find_token 의 행에 그 서버의 이름(hostname)을 더한다."""

    @abstractmethod
    def tokens_that_can_end(self, keys: Collection[str]) -> list[dict[str, Any]]:
        """회수하지 않은 API 토큰 가운데 만료가 있거나 keys 가 아닌 키로 서명한 것. 행의 내용은 list_tokens 와 같다."""

    @abstractmethod
    def list_sessions(self, user_id: str, now: int) -> list[dict[str, Any]]:
        """이 사용자의 로그인 가운데 회수되지 않고 now(유닉스 시각) 뒤까지 남은 것. 나중에 로그인한 것부터. 행의 내용은 find_token 과 같다."""

    @abstractmethod
    def host_tokens(self, host_id: str) -> list[dict[str, Any]]:
        """이 호스트에 고정된 수집 토큰(만료·회수된 것 포함)."""

    @abstractmethod
    def touch_token(self, token_id: str, at: str, key_id: str) -> None:
        """마지막 사용 시각과 서명한 키를 남긴다."""

    @abstractmethod
    def delete_ended_tokens(self, kind: str, before: datetime) -> int:
        """before 보다 먼저 만료되거나 회수된 토큰(kind 는 api 나 session)의 행을 지우고 그 수를 준다."""

    @abstractmethod
    def revoke_tokens(self, at: str, *, ids: Collection[str] = (), enrolled_with: str | None = None) -> list[dict[str, Any]]:
        """번호가 ids 에 있거나 enrolled_with 로 등록한 토큰을 회수한다. 새로 회수한 것의 정보(해시 제외)를 준다."""

    @abstractmethod
    def login_failures(self, keys: Collection[str], since: int) -> dict[str, tuple[int, int]]:
        """키마다 (세기 시작한 시각, 횟수). since 이전에 세기 시작한 것과 없는 키는 빠진다."""

    @abstractmethod
    def repeated_login_failures(self, least: int, since: int) -> list[tuple[str, str, int, int]]:
        """since 뒤에 세기 시작해 least 번 이상 틀린 것의 (key, subject, 세기 시작한 시각, 횟수)."""

    @abstractmethod
    def add_login_failure(self, key: str, subject: str, now: int, since: int) -> None:
        """이 키의 횟수를 하나 늘린다. since 이전에 세기 시작한 행은 키와 관계없이 지운다."""

    @abstractmethod
    def clear_login_failures(self, key: str) -> None: ...

    @abstractmethod
    def clear_user_login_failures(self, subject: str) -> None: ...
