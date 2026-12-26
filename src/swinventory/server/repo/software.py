"""소프트웨어 집계 및 설치 조회에 필요한 저장소 계약."""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Literal, TypedDict

CatalogSort = Literal["name", "source", "versions", "hosts"]
PackageType = Literal["os", "library", "application"]  # 에이전트가 보고한 유형. 유형을 모르는 옛 에이전트의 것은 비어 있다
InstallationSort = Literal["hostname", "asset_no", "owners", "arch", "source"]
Direction = Literal["asc", "desc"]


class LinkedAsset(TypedDict):
    host_id: str
    asset_no: str
    primary_owner: str
    secondary_owner: str


class SoftwareInventoryRepository(ABC):
    """소프트웨어는 출처(source)와 이름으로 구분한다. 이름만 같은 dpkg redis 와 npm redis 는 서로 다른 소프트웨어다.

    source·host·package_type 이 None 이면 그 조건으로 거르지 않는다.
    """

    @abstractmethod
    def software_search(self, q: str, limit: int, *, source: str | None, host: str | None) -> list[dict[str, Any]]: ...

    @abstractmethod
    def software_hosts(self, q: str, *, source: str | None, host: str | None) -> list[dict[str, Any]]:
        """서버별 설치 항목 수. 전체 패키지 본문은 펼친 서버에서만 가져온다."""

    @abstractmethod
    def software_detail(self, name: str, *, source: str | None, host: str | None) -> dict[str, Any] | None:
        """버전 분포와 설치 서버. 어느 서버에도 없는 소프트웨어면 None 이고, host 에만 없으면 빈 목록이다."""

    @abstractmethod
    def software_catalog(self, q: str, *, source: str | None, host: str | None, package_type: PackageType | None, sort: CatalogSort,
                         direction: Direction, offset: int, limit: int) -> tuple[int, list[dict[str, Any]]]:
        """(전체 수, 한 쪽). source_count 는 이 이름의 소프트웨어가 몇 가지 출처에 있는지이고, source 로 거른 것과 상관없이 센다."""

    @abstractmethod
    def software_versions(self, name: str, *, source: str | None, host: str | None, package_type: PackageType | None) -> list[dict[str, Any]]: ...

    @abstractmethod
    def software_installations(self, name: str, version: str, *, source: str | None, host: str | None, package_type: PackageType | None, q: str,
                               sort: InstallationSort, direction: Direction, offset: int, limit: int,
                               linked_assets: list[LinkedAsset]) -> tuple[int, int, list[dict[str, Any]]]: ...
