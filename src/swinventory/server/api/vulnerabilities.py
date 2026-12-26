"""CVE/KEV 조회와 근거가 있는 제품 영향 평가 API."""
from __future__ import annotations

import re
from typing import Callable, Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, field_validator

from swinventory.server.accounts import Accounts
from swinventory.server.api.csvutil import csv_response
from swinventory.server.api.models import has_control
from swinventory.server.api.params import FORMAT
from swinventory.server.assets import AssetService
from swinventory.server.auth import require_global_view
from swinventory.server.repo.base import ConflictError, InventoryRepository
from swinventory.server.timeutil import normalize_ts
from swinventory.server.services.feed_schedule import FeedSchedule, ScheduleState, ScheduleUpdate

_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}\Z")
_IMPACT_LABELS = {"confirmed": "영향 확인", "needs_review": "확인 필요", "no_observed_match": "확정 일치 없음",
                  "not_assessed": "미평가", "not_affected": "영향 없음 판정"}
_IMPACT = {"affected", *_IMPACT_LABELS}
_CSV_FIELDS = {
    "서버명": "hostname", "CVE ID": "cve_id", "SW명": "name", "설치 버전": "version",
    "정 담당자": "primary_owner", "부 담당자": "secondary_owner", "영향 판정": "impact_status",
    "심각도": "cvss_severity", "CVSS 점수": "cvss_score", "취약점 설명": "description",
    "CISA KEV": "kev", "KEV 취약점명": "vulnerability_name", "권고 조치": "required_action",
    "조치 기한": "due_date", "판정 출처": "match_source", "관련 권고": "advisories",
    "판정 시각": "assessed_at", "공개일": "published_at", "취약점 갱신": "modified_at",
    "패키지 출처": "source", "아키텍처": "arch", "자산번호": "asset_no", "호스트 ID": "host_id",
}


def _impact_csv(repo, filters):
    book = AssetService(repo).book()

    def rows():
        for row in repo.iter_vulnerability_installations(**filters):
            asset = book.host_view(row["host_id"])
            for key in ("asset_no", "primary_owner", "secondary_owner"):
                row[key] = asset[key]
            row["impact_status"] = _IMPACT_LABELS[row["impact_status"]]
            row["kev"] = "예" if row["kev"] else "아니요"
            yield {header: row[key] for header, key in _CSV_FIELDS.items()}

    return csv_response(rows(), list(_CSV_FIELDS), "vulnerability-installations.csv", spool=True)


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


def build_router(repo: InventoryRepository, accounts: Accounts, schedule: FeedSchedule,
                 require_read: Callable[..., None], require_admin: Callable[..., None],
                 clock: Callable) -> APIRouter:
    router = APIRouter(prefix="/v1")

    def personal_admin(authorization: str | None):
        principal = accounts.principal(_bearer(authorization))
        if not principal or principal.get("kind") != "session" or principal.get("user_role") != "admin":
            raise HTTPException(403, "개인 관리자 로그인 세션이 필요합니다.")
        return principal

    @router.get("/settings/vulnerability-sync", dependencies=[Depends(require_read), Depends(require_global_view)])
    def schedule_status() -> ScheduleState:
        return schedule.load()

    @router.put("/settings/vulnerability-sync", dependencies=[Depends(require_admin)])
    def update_schedule(body: ScheduleUpdate, authorization: str | None = Header(None)) -> ScheduleState:
        with accounts.admin(_bearer(authorization)):
            personal_admin(authorization)
            try:
                return schedule.update(body)
            except ConflictError as exc:
                raise HTTPException(409, str(exc)) from None

    @router.get("/vulnerability-feeds", dependencies=[Depends(require_read)])
    def feeds_status():
        return repo.vulnerability_feed_status()

    @router.get("/vulnerability-products", dependencies=[Depends(require_read)])
    def vulnerability_products(q: str = Query("", max_length=200), limit: int = Query(100, ge=1, le=200)):
        return {"items": repo.vulnerability_product_search(q.strip(), limit)}

    @router.post("/vulnerabilities/sync", dependencies=[Depends(require_admin)])
    def sync(authorization: str | None = Header(None)):
        # 개인 관리자 세션만 호출 가능하다. 환경 API 키/토큰은 URL·응답·감사 기록에 넣지 않는다.
        principal = personal_admin(authorization)
        with repo.vulnerability_sync_lock() as acquired:
            if not acquired:
                raise HTTPException(409, "취약점 동기화가 이미 진행 중입니다.")
            # 외부 요청 중에는 계정 변경 잠금을 유지하지 않는다.
            with accounts.admin(_bearer(authorization)):
                at = normalize_ts(clock())
                accounts.ensure_admin_token_actor(at)
                repo.set_setting("vulnerability_sync_requested_by", principal["user_id"], at)
            return schedule.feeds.sync()

    @router.get("/vulnerabilities", dependencies=[Depends(require_read)])
    def vulnerabilities(q: str = Query("", max_length=200), kev: bool = False,
                        impact: str | None = Query(None), host: str | None = Query(None, max_length=128),
                        product_source: str | None = Query(None, min_length=1, max_length=64),
                        product_name: str | None = Query(None, min_length=1, max_length=512),
                        product_arch: str | None = Query(None, max_length=32),
                        product_version: str | None = Query(None, max_length=256),
                        sort: Literal["cve", "score", "kev", "confirmed", "needs_review",
                                      "not_affected", "no_observed_match", "modified"] | None = None,
                        direction: Literal["asc", "desc"] = "asc",
                        page: int = Query(1, ge=1),
                        page_size: int = Query(50, ge=1, le=200), fmt: str = FORMAT):
        """CSV는 페이지 제한 없이 선택한 판정과 일치하는 서버·설치 버전·CVE별 행을 반환한다."""
        if impact is not None and impact not in _IMPACT:
            raise HTTPException(422, "영향 상태를 확인하세요.")
        filters = dict(q=q.strip(), kev_only=kev, impact_status=impact, host_id=host,
            product_source=product_source, product_name=product_name, product_arch=product_arch,
            product_version=product_version, sort=sort, direction=direction)
        if fmt == "csv":
            return _impact_csv(repo, filters)
        total, items = repo.list_vulnerabilities(**filters, offset=(page - 1) * page_size, limit=page_size)
        return {"items": items, "total": total, "page": page, "page_size": page_size,
                "feeds": repo.vulnerability_feed_status()}

    @router.get("/vulnerabilities/{cve_id}", dependencies=[Depends(require_read)])
    def vulnerability(cve_id: str):
        if not _CVE.fullmatch(cve_id):
            raise HTTPException(422, "CVE ID 형식을 확인하세요.")
        row = repo.vulnerability_detail(cve_id)
        if row is None:
            raise HTTPException(404, "CVE를 찾을 수 없습니다.")
        book = AssetService(repo).book()
        for match in row["matches"]:
            for field in ("installations", "observed_installations"):
                for installation in match[field]:
                    asset = book.host_view(installation["host_id"])
                    installation.update({key: asset[key] for key in
                        ("asset_id", "asset_no", "primary_owner", "secondary_owner")})
        return row

    @router.put("/vulnerabilities/matches", dependencies=[Depends(require_admin)])
    def set_match(body: ProductMatch, authorization: str | None = Header(None)):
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
                return repo.update_vulnerability_match(body.cve_id, body.source, body.name, body.arch, values,
                    principal["user_id"], normalize_ts(clock()), body.expected_revision)
        except KeyError as exc:
            if str(exc) == "'CVE not found'":
                raise HTTPException(404, "CVE를 찾을 수 없습니다.") from None
            raise HTTPException(404, "설치 소프트웨어를 찾을 수 없습니다.") from None
        except ConflictError:
            raise HTTPException(409, "동기화 또는 다른 관리자의 수정으로 영향 판정이 변경되었습니다. 최신 근거를 다시 불러오세요.") from None

    return router
