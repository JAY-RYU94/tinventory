"""자산 대장 저장소 계약."""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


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
        """전체 교체. 없으면 False. stale revision·유일 제약 위반은 ConflictError."""

    @abstractmethod
    def delete_asset(self, asset_id: int) -> bool: ...
