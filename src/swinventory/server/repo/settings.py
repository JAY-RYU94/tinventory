"""관리 설정과 AI 리포트 저장소 계약."""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class SettingRepository(ABC):
    @abstractmethod
    def get_setting(self, key: str) -> str | None: ...

    @abstractmethod
    def set_setting(self, key: str, value: str, at: str) -> None: ...

    @abstractmethod
    def replace_setting(self, key: str, expected: str | None, value: str, at: str) -> bool:
        """읽었던 값과 같을 때만 저장한다. 행이 없을 때의 기대값은 None이다."""

    @abstractmethod
    def add_report(self, created_at: str, model: str, markdown: str, facts: dict[str, Any],
                   prompt_tokens: int | None, completion_tokens: int | None) -> int: ...

    @abstractmethod
    def delete_report(self, report_id: int) -> bool: ...

    @abstractmethod
    def list_reports(self) -> list[dict[str, Any]]:
        """모든 리포트를 새것부터. 본문과 근거는 get_report 로 받는다."""

    @abstractmethod
    def get_report(self, report_id: int) -> dict[str, Any] | None: ...
