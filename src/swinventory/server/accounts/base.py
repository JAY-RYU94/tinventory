"""계정 기능의 각 부분이 함께 쓰는 것."""
from __future__ import annotations

from datetime import datetime
from typing import Callable

from swinventory.server.repo.base import InventoryRepository
from swinventory.server.timeutil import normalize_ts


class AccountPart:
    """저장소와 시계. 상태를 바꾸는 메서드는 저장소의 auth_lock 안에서 부른다."""

    def __init__(self, repo: InventoryRepository, clock: Callable[[], datetime]):
        self.repo, self.clock = repo, clock

    def now(self) -> int:
        return int(self.clock().timestamp())

    def at(self) -> str:
        return normalize_ts(self.clock())
