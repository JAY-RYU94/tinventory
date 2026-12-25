"""승인 없이 설치된 소프트웨어와 곧 끝나는 승인을 서버 전체에서 모아 보는 조회 API."""
from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Callable, Iterable, Iterator

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel

from swinventory.server.api.csvutil import csv_response
from swinventory.server.api.params import FORMAT, SOURCE
from swinventory.server.api.software_inventory import InstallationItem, Page, annotate_hosts
from swinventory.server.assets import AssetService
from swinventory.server.auth import Access, Caller, HostScope
from swinventory.server.repo.approval_status import (ApprovalStatusRepository, ExpiringSort, RequestableCategory, Rows,
                                                     UnapprovedHostSort, UnapprovedSort)
from swinventory.server.repo.software import Direction
from swinventory.server.services.approval import RENEWAL_WINDOW
from swinventory.server.timeutil import normalize_ts

_SOFTWARE = ("source", "name", "arch", "version", "category", "product_name", "publisher")
_HOST = ("asset_no", "kind", "domain", "primary_owner", "secondary_owner")
_CATEGORY = Query(None, description="business_app(업무용 앱) 또는 needs_review(분류가 필요한 앱). 생략하면 둘 다")


class UnapprovedSoftware(BaseModel):
    source: str
    name: str
    arch: str
    version: str
    category: RequestableCategory
    product_name: str
    publisher: str
    host_count: int


class UnapprovedInstallation(InstallationItem):
    name: str
    category: RequestableCategory
    product_name: str
    publisher: str


class ExpiringApproval(UnapprovedInstallation):
    """신청 상태는 볼 수 있는 사람에게만 있다."""
    approval_until: str
    request_id: int | None = None
    request_no: str | None = None
    request_status: str | None = None
    batch_id: int | None = None


@dataclass
class Listing:
    """쪽 나누기. CSV 는 쪽과 상관없이 조건에 맞는 전체를 내보낸다."""
    page: int = Query(1, ge=1, le=2_147_483_647)
    page_size: int = Query(50, ge=1, le=200)
    fmt: str = FORMAT

    def respond(self, found: Rows, columns: tuple[str, ...], filename: str, assets: AssetService | None = None) -> Response | dict[str, Any]:
        """assets 를 주면 서버 행에 자산 번호와 담당자를 붙인다."""
        if self.fmt == "csv":
            with closing(found.every()) as rows:
                return csv_response(_with_assets(assets, rows) if assets else rows, columns, filename)
        total, rows = found.page((self.page - 1) * self.page_size, self.page_size)
        if assets:
            annotate_hosts(assets, rows)
        return {"items": rows, "total": total, "page": self.page, "page_size": self.page_size}


def _with_assets(assets: AssetService, rows: Iterable[dict[str, Any]]) -> Iterator[dict[str, Any]]:
    book = assets.book()
    for row in rows:
        annotate_hosts(assets, [row], book)
        yield row


def build_router(repo: ApprovalStatusRepository, access: Access, assets: AssetService, clock: Callable[[], datetime]) -> APIRouter:
    router = APIRouter(prefix="/v1/software-approvals")
    read = [Depends(access.read)]

    @router.get("/unapproved", dependencies=read, response_model=Page[UnapprovedSoftware])
    def unapproved(category: RequestableCategory | None = _CATEGORY, source: str | None = SOURCE,
                   host: str | None = Query(None, max_length=128), q: str = Query("", max_length=200), sort: UnapprovedSort = "name",
                   direction: Direction = "asc", listing: Listing = Depends()) -> Response | dict:
        """유효한 승인도 사전 허용도 없이 설치된 소프트웨어와 설치된 서버 수."""
        found = repo.unapproved_software(normalize_ts(clock()), category=category, source=source, host=host, q=q.strip(), sort=sort,
                                         direction=direction)
        return listing.respond(found, (*_SOFTWARE, "host_count"), "unapproved-software.csv")

    @router.get("/unapproved/hosts", dependencies=read, response_model=Page[UnapprovedInstallation])
    def unapproved_hosts(source: str | None = SOURCE, name: str | None = Query(None, max_length=512),
                         arch: str | None = Query(None, max_length=32), version: str | None = Query(None, max_length=256),
                         category: RequestableCategory | None = _CATEGORY, host: str | None = Query(None, max_length=128),
                         q: str = Query("", max_length=200), sort: UnapprovedHostSort = "hostname", direction: Direction = "asc",
                         listing: Listing = Depends()) -> Response | dict:
        """승인 없이 설치된 소프트웨어가 있는 서버. source·name·arch·version 을 주면 그 소프트웨어만 본다."""
        product = {"source": source, "name": name, "arch": arch, "version": version}
        found = repo.unapproved_installations(normalize_ts(clock()), category=category, host=host, q=q.strip(), sort=sort,
                                              product={key: value for key, value in product.items() if value is not None}, direction=direction)
        return listing.respond(found, ("host_id", "hostname", *_SOFTWARE, *_HOST), "unapproved-software-hosts.csv", assets)

    @router.get("/expiring", response_model=Page[ExpiringApproval], response_model_exclude_unset=True)
    def expiring(days: int = Query(RENEWAL_WINDOW.days, ge=1, le=365, description="이 날수 안에 끝나는 승인"),
                 host: str | None = Query(None, max_length=128), q: str = Query("", max_length=200), sort: ExpiringSort = "until",
                 direction: Direction = "asc", listing: Listing = Depends(), scope: HostScope = Depends(access.host_scope),
                 caller: Caller = Depends(access.signed_in)) -> Response | dict:
        """곧 끝나는데 갱신을 승인하지 않은 승인. 요청자는 지정된 서버와 본인 신청의 상태만 본다."""
        now, role = clock(), caller.top_role
        found = repo.expiring_approvals(normalize_ts(now), normalize_ts(now + timedelta(days=days)), host_ids=scope.host_ids, host=host,
                                        q=q.strip(), requester_id=caller.principal["user_id"] if role == "request" else None,
                                        include_request_state=role != "read", sort=sort, direction=direction)
        state = ("request_no", "request_status") if role != "read" else ()
        return listing.respond(found, ("host_id", "hostname", *_SOFTWARE, "approval_until", *state, *_HOST), "expiring-approvals.csv", assets)

    return router
