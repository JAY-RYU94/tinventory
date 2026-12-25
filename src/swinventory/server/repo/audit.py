"""감사 기록 저장소 계약. 추가와 조회만 있다. 고치거나 지우는 메서드를 두지 않는다."""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Iterator, Sequence


class AuditRepository(ABC):
    @abstractmethod
    def add_audit(self, entries: Sequence[dict[str, Any]]) -> None: ...

    @abstractmethod
    def list_audit(self, *, q: str | None = None, actor: str | None = None, action: str | None = None, target_type: str | None = None,
                   target_id: str | None = None, since: str | None = None, until: str | None = None,
                   offset: int = 0, limit: int = 100) -> tuple[int, list[dict[str, Any]]]:
        """조건에 맞는 전체 건수와, 최근 것부터 정렬한 한 쪽. action 이 'host.' 처럼 점으로 끝나면 그렇게 시작하는 동작을 모두 찾는다.

        q 는 대상의 지금 이름이나 바뀐 내용의 일부, 또는 번호의 앞부분이고 actor 는 바꾼 사람 이름의 일부다.
        target_name 은 대상이 지금 쓰는 이름이다. 지워졌거나 target_id 가 곧 이름인 대상이면 None 이다."""

    @abstractmethod
    def every_audit(self, *, q: str | None = None, actor: str | None = None, action: str | None = None, target_type: str | None = None,
                    target_id: str | None = None, since: str | None = None, until: str | None = None) -> Iterator[dict[str, Any]]:
        """list_audit 와 같은 조건과 순서의 모든 행. 정리하지 않고 계속 쌓이는 표라 조금씩 읽는다."""
