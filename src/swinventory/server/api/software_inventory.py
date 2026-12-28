"""제품 목록, 버전 집계 및 설치 호스트의 조회 API."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from swinventory.common.versioning import compare_versions
from swinventory.server.api.csvutil import csv_response
from swinventory.server.api.params import FORMAT, SOURCE
from swinventory.server.assets import AssetService
from swinventory.server.assetview import AssetBook
from swinventory.server.auth import Access
from swinventory.server.inventory import Inventory
from swinventory.server.repo.software import CatalogSort, Direction, InstallationSort, LinkedAsset, PackageType


class CatalogItem(BaseModel):
    source: str
    name: str
    host_count: int
    version_count: int
    source_count: int  # 이 이름의 소프트웨어가 몇 가지 출처에 있는가. source 로 거른 것과 상관없다


class VersionItem(BaseModel):
    source: str
    version: str
    host_count: int


class PolicyView(BaseModel):
    minimum_versions: list[str]
    blocked_versions: list[str]
    revision: int


class InstalledHost(BaseModel):
    host_id: str
    hostname: str
    source: str
    arch: str
    asset_id: int | None
    asset_no: str | None
    primary_owner: str
    secondary_owner: str


class InstallationItem(InstalledHost):
    """version_status 와 version_policy 는 관리자가 버전 정책을 정한 제품에만 있다."""
    version: str
    version_status: str | None = None
    version_policy: PolicyView | None = None


class Page[Item](BaseModel):
    total: int
    page: int
    page_size: int
    items: list[Item]


class InstallationPage(Page[InstallationItem]):
    host_count: int


_TYPE = Query(None, description="os(OS 패키지), library(개발 의존성), application(설치형 앱)")


def annotate_hosts(assets: AssetService, rows: list[dict], book: AssetBook | None = None) -> None:
    """서버 행에 자산 열과 담당자를 붙인다."""
    if not rows:
        return
    book = book or assets.book()
    assets.annotate(rows, book)
    for row in rows:
        owners = book.host_view(row["host_id"])
        row["primary_owner"] = owners["primary_owner"]
        row["secondary_owner"] = owners["secondary_owner"]


def build_router(access: Access) -> APIRouter:
    router = APIRouter(prefix="/v1")

    @router.get("/software-catalog", response_model=Page[CatalogItem])
    def software_catalog(q: str = Query("", max_length=200), source: str | None = SOURCE, host: str | None = Query(None, max_length=128),
                         package_type: PackageType | None = _TYPE, sort: CatalogSort = "name", direction: Direction = "asc",
                         page: int = Query(1, ge=1, le=2_147_483_647), page_size: int = Query(50, ge=1, le=200),
                         seen: Inventory = Depends(access.inventory)) -> dict:
        """출처와 이름으로 묶은 소프트웨어 목록."""
        total, rows = seen.repo.software_catalog(q.strip(), source=source, host=host, package_type=package_type, sort=sort,
                                                 direction=direction, offset=(page - 1) * page_size, limit=page_size)
        return {"items": rows, "total": total, "page": page, "page_size": page_size}

    @router.get("/software-versions", response_model=list[VersionItem])
    def software_versions(name: str = Query(min_length=1, max_length=512), source: str | None = SOURCE,
                          host: str | None = Query(None, max_length=128), package_type: PackageType | None = _TYPE,
                          seen: Inventory = Depends(access.inventory)) -> list[dict]:
        return seen.repo.software_versions(name, source=source, host=host, package_type=package_type)

    @router.get("/software-installations", response_model=InstallationPage, response_model_exclude_unset=True)
    def software_installations(name: str = Query(min_length=1, max_length=512), version: str = Query(max_length=256),
                               source: str | None = SOURCE, host: str | None = Query(None, max_length=128),
                               package_type: PackageType | None = _TYPE, q: str = Query("", max_length=200),
                               sort: InstallationSort = "hostname", direction: Direction = "asc",
                               page: int = Query(1, ge=1, le=2_147_483_647), page_size: int = Query(50, ge=1, le=200),
                               seen: Inventory = Depends(access.inventory)) -> dict:
        term = q.strip()
        book = seen.assets.book() if term or sort in {"asset_no", "owners"} else None
        linked: list[LinkedAsset] = []
        if book:
            linked = [{"host_id": host_id, "asset_no": asset["asset_no"].lower(),
                       "primary_owner": (asset.get("primary_owner") or "").lower(),
                       "secondary_owner": (asset.get("secondary_owner") or "").lower()}
                      for host_id, asset in book.linked_assets()]
        total, host_count, rows = seen.repo.software_installations(
            name, version, source=source, host=host, package_type=package_type, q=term, sort=sort, direction=direction,
            offset=(page - 1) * page_size, limit=page_size, linked_assets=linked)
        annotate_hosts(seen.assets, rows, book)
        return {"items": rows, "total": total, "host_count": host_count, "page": page, "page_size": page_size}

    @router.get("/software")
    def software(q: str = Query("", max_length=200), source: str | None = SOURCE, host: str | None = Query(None, max_length=128),
                 limit: int = Query(100, ge=1, le=10000), seen: Inventory = Depends(access.inventory)) -> list[dict]:
        return seen.repo.software_search(q.strip(), limit, source=source, host=host)

    @router.get("/software-hosts")
    def software_hosts(q: str = Query("", max_length=200), source: str | None = SOURCE,
                       host: str | None = Query(None, max_length=128), seen: Inventory = Depends(access.inventory)) -> list[dict]:
        return seen.assets.annotate(seen.repo.software_hosts(q.strip(), source=source, host=host))

    @router.get("/software/{name:path}", response_model=None)
    def software_detail(name: str, version: str | None = Query(None, max_length=256, description="이 버전을 가진 호스트만(정확히 일치)"),
                        below: str | None = Query(None, max_length=256, description="이 버전보다 낮은 호스트만(숫자·문자 토큰 비교, 같은 버전은 제외). "
                                                                                    "1: 같은 epoch 은 적지 않아도 된다. "
                                                                                    "이름이 같은 소프트웨어가 여러 출처에 있으면 source 도 필요하다"),
                        source: str | None = SOURCE, host: str | None = Query(None, max_length=128), fmt: str = FORMAT,
                        seen: Inventory = Depends(access.inventory)) -> Response | dict:
        """version·below 는 hosts 만 거른다 — versions(분포)는 선택한 source·host 범위 전체다(미선택 시 모든 출처·서버). 한 호스트에 여러 버전이 공존하면
        버전(행) 단위로 거르고, 일치하는 행이 없어도 패키지가 있으면 200(빈 hosts)이다. 404 는 패키지가 아예 없을 때만."""
        detail = seen.repo.software_detail(name, source=source, host=host)
        if detail is None:
            raise HTTPException(404, "이 이름으로 설치된 소프트웨어를 찾을 수 없습니다. 목록에서 다시 고르세요.")
        version, below = version or None, below or None   # 빈 값은 필터가 아니다
        sources = sorted({row["source"] for row in detail["hosts"]})
        if below is not None and len(sources) > 1:
            raise HTTPException(422, f"이름이 같은 소프트웨어가 여러 출처({', '.join(sources)})에 있습니다. source 로 출처를 하나 지정하면 버전을 비교할 수 있습니다.")
        kept = {row["version"] for row in detail["versions"]
                if (version is None or row["version"] == version) and (below is None or compare_versions(row["version"], below) < 0)}
        detail["hosts"] = [h for h in detail["hosts"] if h["version"] in kept]
        detail["filter"] = {"source": source, "version": version, "below": below}
        annotate_hosts(seen.assets, detail["hosts"])
        if fmt == "csv":
            return csv_response(detail["hosts"], ["host_id", "hostname", "version", "arch", "source", "asset_no", "kind", "domain",
                                                  "primary_owner", "secondary_owner"],
                                "software-hosts.csv")
        return JSONResponse(detail)

    return router
