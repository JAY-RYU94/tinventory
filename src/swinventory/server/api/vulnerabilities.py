"""CVE/KEV 조회와 근거가 있는 제품 영향 평가 API."""
from __future__ import annotations

import re
from typing import Any, Callable, Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, field_validator

from swinventory.server.accounts import Accounts
from swinventory.server.api.models import has_control
from swinventory.server.assets import AssetService
from swinventory.server.audit import Recorder
from swinventory.server.auth import Access, HostScope
from swinventory.server.jobs import Job, JobRunner
from swinventory.server.repo.base import ConflictError, InventoryRepository
from swinventory.server.timeutil import normalize_ts

_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}\Z")
_IMPACT = {"affected", "confirmed", "needs_review", "no_observed_match", "not_assessed", "not_affected"}


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ProductMatch(Input):
    cve_id: str = Field(pattern=r"^CVE-[0-9]{4}-[0-9]{4,}$", max_length=32)
    source: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=512)
    arch: str = Field(max_length=32)
    status: Literal["affected_confirmed", "needs_review", "not_affected"]
    evidence: str = Field(min_length=8, max_length=2000)
    conditions: str = Field(default="", max_length=1000)
    affected_versions: list[str] = Field(default_factory=list, max_length=100)
    expected_revision: int | None = Field(default=None, ge=1)

    @field_validator("source", "name", "arch", "evidence", "conditions")
    @classmethod
    def clean_text(cls, value: str) -> str:
        value = value.strip()
        if has_control(value):
            raise ValueError("제어문자를 사용할 수 없습니다.")
        return value

    @field_validator("affected_versions")
    @classmethod
    def versions_unique(cls, values: list[str]) -> list[str]:
        cleaned = [v.strip() for v in values]
        if any(not v or len(v) > 256 or has_control(v) for v in cleaned) or len(cleaned) != len(set(cleaned)):
            raise ValueError("영향 버전 목록을 확인하세요.")
        return cleaned


def _bearer(authorization: str | None) -> str:
    scheme, _, token = (authorization or "").partition(" ")
    return token.strip() if scheme.lower() == "bearer" else ""


def build_router(repo: InventoryRepository, accounts: Accounts, jobs: JobRunner, feed_sync: Job,
                 access: Access, clock: Callable) -> APIRouter:
    router = APIRouter(prefix="/v1")
    read, admin = [Depends(access.read)], [Depends(access.admin)]

    def last_sync() -> dict[str, Any] | None:
        return next((row for row in jobs.status() if row["name"] == feed_sync.name), None)

    @router.get("/vulnerability-feeds", dependencies=read)
    def feeds_status():
        """피드별 마지막 결과(feeds)와 마지막 동기화 실행(job). 실행 중이면 job.detail.feeds 에 피드별 진행 상황이 있다."""
        return {"feeds": repo.vulnerability_feed_status(), "job": last_sync()}

    @router.get("/vulnerability-products", dependencies=read)
    def vulnerability_products(q: str = Query("", max_length=200), limit: int = Query(100, ge=1, le=200)):
        return {"items": repo.vulnerability_product_search(q.strip(), limit)}

    @router.post("/vulnerabilities/sync", dependencies=admin, status_code=202)
    def sync(authorization: str | None = Header(None), record: Recorder = Depends(access.audited)):
        """동기화를 백그라운드에서 시작한다. 이미 실행 중이면 새로 시작하지 않고 started 가 false 다."""
        principal = accounts.principal(_bearer(authorization))
        if not principal or principal.get("kind") != "session" or principal.get("user_role") != "admin":
            raise HTTPException(403, "개인 관리자 로그인 세션이 필요합니다.")
        with accounts.admin(_bearer(authorization)):
            begin = jobs.reserve(feed_sync, record.actor.name)
            if begin is not None:
                record("vulnerability.sync", "vulnerability_feed", "all")
        if begin is not None:
            begin()
        return {"started": begin is not None, "job": last_sync()}

    @router.get("/vulnerabilities")
    def vulnerabilities(q: str = Query("", max_length=200), kev: bool = False,
                        impact: str | None = Query(None), host: str | None = Query(None, max_length=128),
                        product_source: str | None = Query(None, min_length=1, max_length=64),
                        product_name: str | None = Query(None, min_length=1, max_length=512),
                        product_arch: str | None = Query(None, max_length=32),
                        product_version: str | None = Query(None, max_length=256),
                        page: int = Query(1, ge=1),
                        page_size: int = Query(50, ge=1, le=200), scope: HostScope = Depends(access.host_scope)):
        """요청자는 지정된 호스트 하나를 host 로 골라야 한다(전체 집계에는 다른 호스트의 수가 섞인다)."""
        if scope.host_ids is not None and (host is None or not scope.allows(host)):
            raise HTTPException(403, "요청 권한 범위에 포함된 호스트를 host 로 지정하세요.")
        if impact is not None and impact not in _IMPACT:
            raise HTTPException(422, "영향 상태를 확인하세요.")
        total, items = repo.list_vulnerabilities(q=q.strip(), kev_only=kev, impact_status=impact,
            offset=(page - 1) * page_size, limit=page_size, host_id=host,
            product_source=product_source, product_name=product_name, product_arch=product_arch,
            product_version=product_version)
        return {"items": items, "total": total, "page": page, "page_size": page_size,
                "feeds": repo.vulnerability_feed_status()}

    @router.get("/vulnerabilities/{cve_id}")
    def vulnerability(cve_id: str, scope: HostScope = Depends(access.host_scope)):
        if not _CVE.fullmatch(cve_id):
            raise HTTPException(422, "CVE ID 형식을 확인하세요.")
        row = repo.vulnerability_detail(cve_id)
        if row is None:
            raise HTTPException(404, "CVE를 찾을 수 없습니다.")
        if scope.host_ids is not None:  # 요청자에게는 지정된 호스트에 설치된 제품만 보인다
            for match in row["matches"]:
                for field in ("installations", "observed_installations"):
                    match[field] = scope.filter(match[field])
            row["matches"] = [match for match in row["matches"] if match["observed_installations"]]
        book = AssetService(repo).book()
        for match in row["matches"]:
            for field in ("installations", "observed_installations"):
                for installation in match[field]:
                    asset = book.host_view(installation["host_id"])
                    installation.update({key: asset[key] for key in
                        ("asset_id", "asset_no", "primary_owner", "secondary_owner")})
        return row

    @router.put("/vulnerabilities/matches", dependencies=admin)
    def set_match(body: ProductMatch, authorization: str | None = Header(None), record: Recorder = Depends(access.audited)):
        if body.status == "affected_confirmed" and not body.affected_versions:
            raise HTTPException(422, "영향을 확인한 정확한 설치 버전을 한 개 이상 입력하세요.")
        if body.status != "affected_confirmed" and body.affected_versions:
            raise HTTPException(422, "확정 영향 이외의 판정에는 영향 버전을 등록할 수 없습니다.")
        principal = accounts.principal(_bearer(authorization))
        if not principal or principal.get("kind") != "session" or principal.get("user_role") != "admin":
            raise HTTPException(403, "개인 관리자 로그인 세션이 필요합니다.")
        values = {k: getattr(body, k) for k in ("status", "evidence", "conditions", "affected_versions")}
        try:
            with accounts.admin(_bearer(authorization)):
                previous = repo.get_vulnerability_match(body.cve_id, body.source, body.name, body.arch)
                saved = repo.update_vulnerability_match(body.cve_id, body.source, body.name, body.arch, values,
                    principal["user_id"], normalize_ts(clock()), body.expected_revision)
                record("vulnerability.match", "vulnerability", f"{body.cve_id} {body.source}/{body.name}/{body.arch}",
                       before={k: previous[k] for k in values} if previous else {}, after=values)
                return saved
        except KeyError as exc:
            if str(exc) == "'CVE not found'":
                raise HTTPException(404, "CVE를 찾을 수 없습니다.") from None
            raise HTTPException(404, "설치 소프트웨어를 찾을 수 없습니다.") from None
        except ConflictError:
            raise HTTPException(409, "영향 판정이 다른 관리자로부터 변경되었습니다. 최신 근거를 다시 불러오세요.") from None

    return router
