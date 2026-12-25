"""관리자가 고쳐 DB 에 저장하는 설정의 공통 틀. 커널 하한선, AI 연결, IP 대역, 클러스터 이름이 쓴다."""
from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
from typing import ClassVar, Generic, TypeVar

from pydantic import BaseModel, Field

from swinventory.server.errors import CodedError
from swinventory.server.repo.settings import SettingRepository
from swinventory.server.timeutil import normalize_ts

T = TypeVar("T")


class SettingUpdate(BaseModel):
    """저장 요청의 본문. 화면은 고치기 시작할 때 읽은 revision 을 함께 보낸다."""

    expected_revision: str | None = Field(default=None, max_length=64, description=(
        "조회할 때 받은 revision. 그 뒤에 다른 관리자가 바꿨으면 저장하지 않고 409(setting_changed)로 답한다. 비우면 확인하지 않고 바꾼다"))


@dataclass(frozen=True)
class Changed(Generic[T]):
    before: T
    after: T
    revision: str


class SettingStore(ABC, Generic[T]):
    """app_settings 의 값 하나. 요청마다 읽으므로 저장하면 바로 모든 화면에 반영된다."""

    key: ClassVar[str]
    title: ClassVar[str]  # 거절 문구에 '…을'로 들어간다

    def __init__(self, repo: SettingRepository, clock: Callable[[], datetime]):
        self._repo, self._clock = repo, clock

    @abstractmethod
    def _parse(self, raw: str | None) -> T:
        """저장값이 없거나 손상됐으면 설정하지 않은 것으로 본다."""

    @abstractmethod
    def _dump(self, value: T) -> str: ...

    def load(self) -> T:
        return self._parse(self._repo.get_setting(self.key))

    def read(self) -> tuple[T, str]:
        """지금 값과 그 revision."""
        raw = self._repo.get_setting(self.key)
        return self._parse(raw), _revision(raw)

    def change(self, make: Callable[[T], T], expected_revision: str | None = None) -> Changed[T]:
        """지금 값으로 새 값을 만들어 저장한다. 읽은 뒤에 다른 관리자가 바꿨으면 저장하지 않고 거절한다."""
        raw = self._repo.get_setting(self.key)
        before = self._parse(raw)
        if expected_revision not in (None, _revision(raw)) and not self._already_saved(make, before, raw):
            raise self._refusal()
        after = make(before)
        saved = self._dump(after)
        if not self._repo.replace_setting(self.key, raw, saved, normalize_ts(self._clock())):
            raise self._refusal()
        return Changed(before, after, _revision(saved))

    def _already_saved(self, make: Callable[[T], T], before: T, raw: str | None) -> bool:
        """앞서 저장하고 답만 잃어 다시 보낸 것인가. 비밀값을 새로 적었으면 암호문이 매번 달라 알 수 없다."""
        try:
            return self._dump(make(before)) == raw
        except ValueError:  # 바뀐 설정에는 맞지 않는 값이다. 그 까닭보다 설정이 바뀐 것을 먼저 알린다
            return False

    def _refusal(self) -> CodedError:
        return CodedError(409, "setting_changed", f"저장하지 않았습니다. 그사이 다른 관리자가 {self.title}을 바꿨습니다. 최신 내용을 확인하고 다시 저장하세요.")


def _revision(raw: str | None) -> str:
    """저장한 글자에서 얻으므로 따로 보관하지 않는다."""
    return sha256((raw or "").encode()).hexdigest()[:16]
