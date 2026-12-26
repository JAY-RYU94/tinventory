"""제품 목록, 버전 집계 및 설치 호스트의 조회 API."""
from __future__ import annotations

from typing import Callable

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel

from swinventory.common.versioning import version_key
from swinventory.server.api.csvutil import csv_response
from swinventory.server.api.params import FORMAT
from swinventory.server.assets import AssetService
from swinventory.server.assetview import AssetBook
from swinventory.server.repo.software import CatalogSort, Direction, InstallationSort, LinkedAsset, PackageType, SoftwareInventoryRepository


class CatalogItem(BaseModel):
    name: str
    host_count: int
    version_count: int


class VersionItem(BaseModel):
    version: str
    host_count: int


class InstallationItem(BaseModel):
    host_id: str
    hostname: str
    source: str
    arch: str
    version: str
    asset_id: int | None
    asset_no: str | None
    primary_owner: str
    secondary_owner: str
    version_status: str | None = None
    version_policy: dict | None = None


class Page[Item](BaseModel):
    total: int
    page: int
    page_size: int
    items: list[Item]


class InstallationPage(Page[InstallationItem]):
    host_count: int


def build_router(repo: SoftwareInventoryRepository, require_read: Callable[..., None], assets: AssetService) -> APIRouter:
    router = APIRouter(prefix="/v1")
    read = [Depends(require_read)]

    def annotate_hosts(rows: list[dict], book: AssetBook | None = None) -> None:
        if not rows:
            return
        book = book or assets.book()
        assets.annotate(rows, book)
        for row in rows:
            owners = book.host_view(row["host_id"])
            row["primary_owner"] = owners["primary_owner"]
            row["secondary_owner"] = owners["secondary_owner"]

    @router.get("/software-catalog", dependencies=read, response_model=Page[CatalogItem])
    def software_catalog(q: str = Query("", max_length=200), host: str | None = Query(None, max_length=128),
                         package_type: PackageType | None = None, sort: CatalogSort = "name", direction: Direction = "asc",
                         page: int = Query(1, ge=1, le=2_147_483_647), page_size: int = Query(50, ge=1, le=200)) -> dict:
        total, rows = repo.software_catalog(q.strip(), host, sort, direction, (page - 1) * page_size, page_size, package_type)
        return {"items": rows, "total": total, "page": page, "page_size": page_size}

    @router.get("/software-versions", dependencies=read, response_model=list[VersionItem])
    def software_versions(name: str = Query(min_length=1, max_length=512),
                          host: str | None = Query(None, max_length=128), package_type: PackageType | None = None) -> list[dict]:
        return repo.software_versions(name, host, package_type)

    @router.get("/software-installations", dependencies=read, response_model=InstallationPage, response_model_exclude_unset=True)
    def software_installations(name: str = Query(min_length=1, max_length=512), version: str = Query(max_length=256),
                               host: str | None = Query(None, max_length=128), q: str = Query("", max_length=200),
                               package_type: PackageType | None = None, sort: InstallationSort = "hostname", direction: Direction = "asc",
                               page: int = Query(1, ge=1, le=2_147_483_647), page_size: int = Query(50, ge=1, le=200)) -> dict:
        term = q.strip()
        book = assets.book() if term or sort in {"asset_no", "owners"} else None
        linked: list[LinkedAsset] = []
        if book:
            linked = [{"host_id": host_id, "asset_no": asset["asset_no"].lower(),
                       "primary_owner": (asset.get("primary_owner") or "").lower(),
                       "secondary_owner": (asset.get("secondary_owner") or "").lower()}
                      for host_id, asset in book.linked_assets()]
        total, host_count, rows = repo.software_installations(
            name, version, host=host, q=term, sort=sort, direction=direction,
            offset=(page - 1) * page_size, limit=page_size, linked_assets=linked, package_type=package_type)
        annotate_hosts(rows, book)
        return {"items": rows, "total": total, "host_count": host_count, "page": page, "page_size": page_size}

    @router.get("/software", dependencies=read)
    def software(q: str = Query("", max_length=200), host: str | None = Query(None, max_length=128),
                 limit: int = Query(100, ge=1, le=10000)) -> list[dict]:
        return repo.software_search(q.strip(), limit, host)

    @router.get("/software-hosts", dependencies=read)
    def software_hosts(q: str = Query("", max_length=200), host: str | None = Query(None, max_length=128)) -> list[dict]:
        return assets.annotate(repo.software_hosts(q.strip(), host))

    @router.get("/software/{name:path}", dependencies=read, response_model=None)
    def software_detail(name: str, version: str | None = Query(None, max_length=256, description="이 버전을 가진 호스트만(정확히 일치)"),
                        below: str | None = Query(None, max_length=256, description="이 버전보다 낮은 호스트만(숫자·문자 토큰 비교, 같은 버전은 제외)"),
                        host: str | None = Query(None, max_length=128), fmt: str = FORMAT) -> Response | dict:
        """version·below 는 hosts 만 거른다 — versions(분포)는 선택한 host 범위 전체다(미선택 시 모든 서버). 한 호스트에 여러 버전이 공존하면 버전(행) 단위로 거르고,
        일치하는 행이 없어도 패키지가 있으면 200(빈 hosts)이다. 404 는 패키지가 아예 없을 때만."""
        detail = repo.software_detail(name)
        if detail is None:
            raise HTTPException(404, "package not found")
        if host is not None:
            detail["hosts"] = [row for row in detail["hosts"] if row["host_id"] == host]
            detail["versions"] = [{"version": value, "host_count": 1}
                                  for value in sorted({row["version"] for row in detail["hosts"]}, key=version_key, reverse=True)]
        version, below = version or None, below or None   # 빈 값은 필터가 아니다
        limit = version_key(below) if below is not None else None
        detail["hosts"] = [h for h in detail["hosts"]
                           if (version is None or h["version"] == version) and (limit is None or version_key(h["version"]) < limit)]
        detail["filter"] = {"version": version, "below": below}
        annotate_hosts(detail["hosts"])
        if fmt == "csv":
            return csv_response(detail["hosts"], ["host_id", "hostname", "version", "arch", "source", "asset_no", "kind", "domain",
                                                  "primary_owner", "secondary_owner"],
                                "software-hosts.csv")
        return detail

    return router
