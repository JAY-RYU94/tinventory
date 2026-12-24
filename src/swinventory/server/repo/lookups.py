"""여러 영역이 함께 쓰는 좁은 조회 계약."""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, ContextManager

from swinventory.server.domain import HostRecord


class HostLookup(ABC):
    @abstractmethod
    def get_host(self, host_id: str) -> HostRecord | None: ...


class AccountLookup(ABC):
    @abstractmethod
    def auth_lock(self) -> ContextManager[None]:
        """인증 상태를 읽고 바꾸는 동안 잡는 DB 잠금. 여러 프로세스에서도 직렬화된다."""

    @abstractmethod
    def get_user(self, key: str, *, by_name: bool = False) -> dict[str, Any] | None: ...
