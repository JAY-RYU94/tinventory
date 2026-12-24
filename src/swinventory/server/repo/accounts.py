"""사용자·토큰·로그인 시도 저장소 계약. 상태 변경은 auth_lock 안에서 직렬화한다."""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from swinventory.server.repo.lookups import AccountLookup


class AccountRepository(AccountLookup, ABC):
    @abstractmethod
    def list_users(self) -> list[dict[str, Any]]: ...

    @abstractmethod
    def create_user(self, values: dict[str, Any]) -> None: ...

    @abstractmethod
    def update_user(self, user_id: str, values: dict[str, Any]) -> None: ...

    @abstractmethod
    def add_token(self, values: dict[str, Any]) -> None: ...

    @abstractmethod
    def find_token(self, digest: str) -> dict[str, Any] | None: ...

    @abstractmethod
    def get_token(self, token_id: str) -> dict[str, Any] | None:
        """토큰의 정보(해시 제외)."""

    @abstractmethod
    def list_tokens(self) -> list[dict[str, Any]]: ...

    @abstractmethod
    def host_tokens(self, host_id: str) -> list[dict[str, Any]]:
        """이 호스트에 고정된 수집 토큰(만료·회수된 것 포함)."""

    @abstractmethod
    def touch_token(self, token_id: str, at: str) -> None:
        """마지막 사용 시각을 남긴다."""

    @abstractmethod
    def revoke_token(self, token_id: str) -> dict[str, Any] | None:
        """회수한 토큰의 정보(해시 제외). 없으면 None."""

    @abstractmethod
    def login_attempt(self, key: str, now: int) -> int: ...

    @abstractmethod
    def forgive_login_attempt(self, key: str) -> None:
        """이번 시도를 횟수에서 뺀다."""

    @abstractmethod
    def clear_login_attempt(self, key: str) -> None: ...
