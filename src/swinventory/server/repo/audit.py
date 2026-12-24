"""감사 기록 저장소 계약. 추가와 조회만 있다. 고치거나 지우는 메서드를 두지 않는다."""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Sequence


class AuditRepository(ABC):
    @abstractmethod
    def add_audit(self, entries: Sequence[dict[str, Any]]) -> None: ...

    @abstractmethod
    def list_audit(self, *, actor: str | None = None, action: str | None = None, target_type: str | None = None,
                   target_id: str | None = None, since: str | None = None, until: str | None = None,
                   offset: int = 0, limit: int | None = 100) -> tuple[int, list[dict[str, Any]]]:
        """조건에 맞는 전체 건수와, 최근 것부터 정렬한 한 쪽. action 은 'host.' 처럼 앞부분만 줘도 된다."""
