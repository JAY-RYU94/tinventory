"""자산 대장 저장소 계약."""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Collection, ContextManager, Sequence


class AssetRepository(ABC):
    @abstractmethod
    def asset_transaction(self) -> ContextManager[None]:
        """대장을 바꾸는 트랜잭션. 한 번에 하나만 들어오므로, 안에서 읽은 대장은 저장할 때까지 바뀌지 않는다."""

    @abstractmethod
    def list_assets(self) -> list[dict[str, Any]]: ...

    @abstractmethod
    def get_asset(self, asset_id: int) -> dict[str, Any] | None: ...

    @abstractmethod
    def create_asset(self, values: dict[str, Any], at: str) -> int:
        """자산번호(대소문자 무시)·명시 연결 host_id 가 이미 있으면 ConflictError."""

    @abstractmethod
    def create_assets(self, rows: Sequence[dict[str, Any]], at: str) -> list[int]:
        """여러 자산을 한 번에 넣고 id 를 rows 순서대로 돌려준다. 유일 제약을 어기면 ConflictError."""

    @abstractmethod
    def update_assets(self, changes: Sequence[tuple[int, dict[str, Any]]], at: str) -> None:
        """(id, 값)으로 전체를 교체하고 revision 을 올린다. 유일 제약을 어기면 ConflictError."""

    @abstractmethod
    def delete_asset(self, asset_id: int) -> None: ...

    @abstractmethod
    def release_hosts(self, asset_ids: Sequence[int]) -> None:
        """명시 연결을 비운다. 자산끼리 호스트를 맞바꿀 때 유일 제약에 걸리지 않게 새 연결을 저장하기 전에 부른다."""

    @abstractmethod
    def host_ids(self) -> set[str]:
        """지금 있는 호스트."""

    @abstractmethod
    def deleted_hostnames(self, host_ids: Collection[str]) -> dict[str, str]:
        """지운 호스트의 마지막 이름. 지운 기록이 없는 id 는 빠진다."""
