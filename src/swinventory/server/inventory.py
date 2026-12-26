"""호출자가 볼 수 있는 인벤토리. 전체를 보는 사람에게는 저장소 그대로이고, 담당자에게는 할당된 서버만 있는 저장소다."""
from __future__ import annotations

from collections.abc import Collection
from dataclasses import dataclass

from swinventory.server.assets import AssetService
from swinventory.server.repo.base import InventoryRepository


@dataclass(frozen=True)
class Inventory:
    """조회 라우트는 repo 와 assets 로만 읽는다. 어느 서버까지 답할지는 이 둘이 안다."""

    repo: InventoryRepository
    assets: AssetService
    host_ids: frozenset[str] | None = None  # 볼 수 있는 서버. None 이면 모두다

    @classmethod
    def of(cls, repo: InventoryRepository) -> Inventory:
        return cls(repo, AssetService(repo))

    def visible_to(self, host_ids: Collection[str]) -> Inventory:
        visible = frozenset(host_ids)
        return Inventory(self.repo.visible_to(visible), AssetService(self.repo, visible), visible)

    @property
    def narrowed(self) -> bool:
        return self.host_ids is not None
