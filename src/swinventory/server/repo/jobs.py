"""서버 작업의 실행 상태 저장소 계약."""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, ContextManager, Mapping


class JobRepository(ABC):
    @abstractmethod
    def claim_job(self, name: str, owner: str, actor_name: str, at: str, stale_before: str, ahead_after: str | None = None) -> bool:
        """실행 권리를 얻는다. 다른 실행이 돌고 있으면 False. 마지막 신호가 stale_before 보다 먼저이거나 ahead_after 보다 나중인 실행은 넘겨받는다."""

    @abstractmethod
    def touch_job(self, name: str, owner: str, at: str, detail: Mapping[str, Any] | None = None) -> bool:
        """살아 있다는 신호와 진행 상황을 남긴다. 다른 실행이 넘겨받았으면 False."""

    @abstractmethod
    def finish_job(self, name: str, owner: str, state: str, at: str, detail: Mapping[str, Any], error: str) -> bool:
        """결과를 남긴다. 다른 실행이 넘겨받았으면 아무것도 쓰지 않고 False."""

    @abstractmethod
    def list_jobs(self) -> list[dict[str, Any]]: ...

    @abstractmethod
    def without_time_limit(self) -> ContextManager[None]:
        """이 블록 안의 쿼리에는 화면 요청용 제한 시간을 적용하지 않는다."""
