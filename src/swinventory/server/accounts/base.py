"""계정 기능의 각 부분이 함께 쓰는 것."""
from __future__ import annotations

import re
from datetime import datetime
from typing import Callable

from fastapi import HTTPException

from swinventory.server.repo.base import InventoryRepository
from swinventory.server.timeutil import normalize_ts

USERNAME = re.compile(r"[a-z0-9][a-z0-9._-]{2,63}\Z")


def username_key(username: str) -> str:
    value = username.strip().lower()
    if not USERNAME.fullmatch(value):
        raise HTTPException(422, "ID는 영문 소문자·숫자·점·밑줄·하이픈으로 3~64자입니다.")
    return value


class AccountPart:
    """저장소와 시계. 상태를 바꾸는 메서드는 저장소의 auth_lock 안에서 부른다."""

    def __init__(self, repo: InventoryRepository, clock: Callable[[], datetime]):
        self.repo, self.clock = repo, clock

    def now(self) -> int:
        return int(self.clock().timestamp())

    def at(self) -> str:
        return normalize_ts(self.clock())
