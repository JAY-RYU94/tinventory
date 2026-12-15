"""소프트웨어 집계 및 설치 조회에 필요한 저장소 계약."""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Literal, TypedDict

PackageType = Literal["os", "library", "application"]
CatalogSort = Literal["name", "versions", "hosts"]
InstallationSort = Literal["hostname", "asset_no", "owners", "arch", "source"]
Direction = Literal["asc", "desc"]


class LinkedAsset(TypedDict):
    host_id: str
    asset_no: str
    primary_owner: str
    secondary_owner: str


class SoftwareInventoryRepository(ABC):
    @abstractmethod
    def software_search(self, q: str = "", limit: int = 100, host_id: str | None = None) -> list[dict[str, Any]]: ...

    @abstractmethod
    def software_hosts(self, q: str = "", host_id: str | None = None) -> list[dict[str, Any]]: ...

    @abstractmethod
    def software_detail(self, name: str) -> dict[str, Any] | None: ...

    @abstractmethod
    def software_catalog(self, q: str, host: str | None, sort: CatalogSort, direction: Direction,
                         offset: int, limit: int, package_type: PackageType | None = None) -> tuple[int, list[dict[str, Any]]]: ...

    @abstractmethod
    def software_versions(self, name: str, host: str | None, package_type: PackageType | None = None) -> list[dict[str, Any]]: ...

    @abstractmethod
    def software_installations(self, name: str, version: str, *, host: str | None, q: str,
                               sort: InstallationSort, direction: Direction, offset: int, limit: int,
                               linked_assets: list[LinkedAsset], package_type: PackageType | None = None) -> tuple[int, int, list[dict[str, Any]]]: ...
