"""자산 대장 저장소 계약."""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Collection

from swinventory.server.repo.errors import ConflictError


class StaleAssetError(ConflictError):
    """기대한 revision 의 자산이 아니다. 읽은 뒤에 다른 요청이 먼저 바꿨다."""


class AssetRepository(ABC):
    @abstractmethod
    def list_assets(self) -> list[dict[str, Any]]: ...

    @abstractmethod
    def get_asset(self, asset_id: int) -> dict[str, Any] | None: ...

    @abstractmethod
    def create_asset(self, values: dict[str, Any], at: str) -> int:
        """자산번호(대소문자 무시)·명시 연결 host_id 가 이미 있으면 ConflictError."""

    @abstractmethod
    def update_asset(self, asset_id: int, values: dict[str, Any], at: str, expected_revision: int | None = None) -> bool:
        """전체 교체. 없으면 False. revision 이 다르면 StaleAssetError, 유일 제약 위반은 ConflictError."""

    @abstractmethod
    def delete_asset(self, asset_id: int) -> bool: ...

    @abstractmethod
    def existing_hosts(self, host_ids: Collection[str]) -> set[str]:
        """host_ids 가운데 지금 있는 호스트."""

    @abstractmethod
    def deleted_hostnames(self, host_ids: Collection[str]) -> dict[str, str]:
        """지운 호스트의 마지막 이름. 지운 기록이 없는 id 는 빠진다."""
