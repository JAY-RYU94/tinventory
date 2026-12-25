"""취약점·KEV 조회와 근거가 있는 제품 영향 판정 API."""
from __future__ import annotations

from contextlib import contextmanager
from datetime import timedelta
from typing import Annotated, Any, Callable, Iterator, Literal, Sequence

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from fastapi.responses import JSONResponse
from pydantic import AfterValidator, BaseModel, ConfigDict, Field
from pydantic_core import PydanticCustomError

from swinventory.server.accounts import Accounts
from swinventory.server.api.models import has_control
from swinventory.server.api.params import DbInt
from swinventory.server.assets import AssetService
from swinventory.server.audit import Recorder
from swinventory.server.auth import Access, HostScope
from swinventory.server.impact import MAX_ID_LENGTH, VULNERABILITY_ID, Impact
from swinventory.server.jobs import Job, JobRunner
from swinventory.server.repo.base import ConflictError, InventoryRepository
from swinventory.server.repo.software import Direction
from swinventory.server.repo.vulnerability import VulnerabilitySort
from swinventory.server.scheduler import Schedule
from swinventory.server.timeutil import normalize_ts

ImpactFilter = Literal["affected", "all", Impact]
_AUDITED = ("status", "match_source", "affected_versions", "unaffected_versions", "evidence", "conditions")
_OWNERSHIP = ("asset_id", "asset_no", "primary_owner", "secondary_owner")
_NOT_FOUND = {"vulnerability": "취약점을 찾을 수 없습니다. 번호를 확인하세요.",
              "product": "지금 설치된 서버가 없는 소프트웨어입니다. 제품을 다시 검색해 고르세요.",
              "match": "되돌릴 판정이 없습니다. 이미 자동 판정을 따르고 있습니다."}


def _printable(value: str) -> str:
    if has_control(value):
        raise PydanticCustomError("control_character", "제어문자를 사용할 수 없습니다.")
    return value


def _vulnerability_id(value: str) -> str:
    if len(value) > MAX_ID_LENGTH or not VULNERABILITY_ID.fullmatch(value):
        raise PydanticCustomError("vulnerability_id", "취약점 번호의 형식을 확인하세요. 예: CVE-2026-0001")
    return value


Text = Annotated[str, AfterValidator(_printable)]
Versions = Annotated[list[Annotated[Text, Field(min_length=1, max_length=256)]], Field(max_length=500)]


class ProductKey(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    cve_id: Annotated[str, AfterValidator(_vulnerability_id)]
    source: Text = Field(min_length=1, max_length=64)
    name: Text = Field(min_length=1, max_length=512)
    arch: Text = Field(max_length=32)

    @property
    def key(self) -> tuple[str, str, str, str]:
        return self.cve_id, self.source, self.name, self.arch


class ProductMatch(ProductKey):
    """affected_versions 와 unaffected_versions 에 없는 버전은 자동 판정을 따른다."""

    status: Literal["affected_confirmed", "needs_review", "not_affected"]
    evidence: Text = Field(min_length=8, max_length=2000)
    conditions: Text = Field(default="", max_length=1000)
    affected_versions: Versions = []
    unaffected_versions: Versions = []
    expected_revision: str | None = Field(default=None, max_length=64)

    def contradiction(self) -> str | None:
        """판정과 버전 목록이 서로 맞지 않는 점."""
        if self.status == "affected_confirmed" and not self.affected_versions:
            return "영향을 확인한 정확한 설치 버전을 한 개 이상 입력하세요."
        if self.status != "affected_confirmed" and (self.affected_versions or self.unaffected_versions):
            return "버전 목록은 영향 확인 판정에만 입력할 수 있습니다."
        if both := set(self.affected_versions) & set(self.unaffected_versions):
            return f"같은 버전이 영향 있음과 영향 없음에 모두 있습니다: {', '.join(sorted(both)[:5])}"
        return None


class RevertedMatch(ProductKey):
    expected_revision: str = Field(max_length=64)


def _bearer(authorization: str | None) -> str:
    scheme, _, token = (authorization or "").partition(" ")
    return token.strip() if scheme.lower() == "bearer" else ""


def build_router(repo: InventoryRepository, accounts: Accounts, jobs: JobRunner, feed_sync: Job, schedules: Sequence[Schedule],
                 access: Access, clock: Callable) -> APIRouter:
    router = APIRouter(prefix="/v1")
    read, admin = [Depends(access.read)], [Depends(access.admin)]
    sync_every_hours = next((schedule.every // timedelta(hours=1) for schedule in schedules if schedule.job.name == feed_sync.name), None)

    def last_sync() -> dict[str, Any] | None:
        return next((row for row in jobs.status() if row["name"] == feed_sync.name), None)

    def feeds(scope: HostScope) -> list[dict[str, Any]]:
        """피드별 마지막 결과. 요청자에게는 모든 서버에서 찾은 수와, 다른 서버의 배포판이 적히기도 하는 오류를 뺀다."""
        rows = repo.vulnerability_feed_status()
        return rows if scope.host_ids is None else [{**row, "records": None, "last_error": ""} for row in rows]

    @contextmanager
    def personal_admin(authorization: str | None) -> Iterator[str]:
        """로그인한 관리자의 ID. 누가 했는지 남아야 하는 일이라 여럿이 쓰는 토큰은 받지 않는다."""
        token = _bearer(authorization)
        principal = accounts.principal(token)
        if not principal or principal.get("kind") != "session" or principal.get("user_role") != "admin":
            raise HTTPException(403, "개인 관리자 로그인 세션이 필요합니다.")
        with accounts.admin(token):
            yield principal["user_id"]

    def judged(action: str, body: ProductMatch | RevertedMatch, record: Recorder, change: Callable[[], dict[str, Any]]) -> dict[str, Any]:
        """판정을 바꾸고 바뀐 내용을 감사 기록에 남긴다."""
        before = repo.get_vulnerability_match(*body.key)
        try:
            after = change()
        except KeyError as exc:
            raise HTTPException(404, _NOT_FOUND[exc.args[0]]) from None
        except ConflictError:
            raise HTTPException(409, "이미 판정이 있는 제품입니다. 목록에서 그 판정을 열어 고치세요." if body.expected_revision is None else
                                "보고 있던 판정이 그사이 바뀌었습니다. 새로 불러온 뒤 다시 저장하세요.") from None
        record(action, "vulnerability", f"{body.cve_id} {body.source}/{body.name}/{body.arch}",
               before={key: before[key] for key in _AUDITED}, after={key: after[key] for key in _AUDITED})
        return after

    @router.get("/vulnerability-feeds", dependencies=read)
    def feeds_status():
        """피드별 마지막 결과(feeds)와 마지막 동기화 실행(job). 실행 중이면 job.detail.feeds 에 피드별 진행 상황이 있다.

        sync_every_hours 는 자동 동기화의 간격이다. 꺼져 있으면 null 이다."""
        return {"feeds": repo.vulnerability_feed_status(), "job": last_sync(), "sync_every_hours": sync_every_hours}

    @router.get("/vulnerability-products", dependencies=read)
    def vulnerability_products(q: str = Query("", max_length=200), limit: int = Query(100, ge=1, le=200)):
        """판정을 더할 수 있는 설치 제품과 그 버전(versions). 이름이 정확히 같은 것이 먼저 나오고, total 이 items 보다 많으면 검색어를 좁혀야 한다."""
        total, items = repo.vulnerability_product_search(q.strip(), limit)
        return {"items": items, "total": total}

    @router.post("/vulnerabilities/sync", dependencies=admin, status_code=202)
    def sync(authorization: str | None = Header(None), record: Recorder = Depends(access.audited)):
        """동기화를 백그라운드에서 시작한다. 이미 실행 중이면 새로 시작하지 않고 started 가 false 다."""
        with personal_admin(authorization):
            begin = jobs.reserve(feed_sync, record.actor.name)
            if begin is not None:
                record("vulnerability.sync", "vulnerability_feed", "all")
        if begin is not None:
            begin()
        return {"started": begin is not None, "job": last_sync()}

    @router.get("/vulnerabilities")
    def vulnerabilities(q: str = Query("", max_length=200), kev: bool = False,
                        impact: ImpactFilter = "affected", host: str | None = Query(None, max_length=128),
                        product_source: str | None = Query(None, min_length=1, max_length=64),
                        product_name: str | None = Query(None, min_length=1, max_length=512),
                        product_arch: str | None = Query(None, max_length=32),
                        product_version: str | None = Query(None, max_length=256),
                        sort: VulnerabilitySort = "priority", direction: Direction = "desc",
                        page: DbInt = 1, page_size: int = Query(50, ge=1, le=200),
                        scope: HostScope = Depends(access.host_scope)):
        """기본(affected)은 할 일이 남은 취약점(confirmed·needs_review·pending)이다. all 은 설치와 관계없는 것까지 모두 돌려준다.

        요청자는 지정된 호스트 하나를 host 로 골라야 하고(전체 집계에는 다른 호스트의 수가 섞인다), 그 호스트에서 걸렸거나 사람이 판정한 것만 본다.
        호스트나 제품으로 좁히면 그 범위에서 판정하지 못한 소프트웨어를 까닭마다 센 unjudged 가 함께 온다. 목록이 비어 있어도 이것이 있으면 안전하다는
        뜻이 아니다. 좁히지 않으면 null 이다.
        """
        if scope.host_ids is not None and (host is None or not scope.allows(host)):
            raise HTTPException(403, "본인에게 지정된 호스트의 취약점만 볼 수 있습니다. 호스트(host)를 확인하세요.")
        installed = {"host_id": host, "product_source": product_source, "product_name": product_name, "product_arch": product_arch,
                     "product_version": product_version}
        with repo.snapshot():
            total, items = repo.list_vulnerabilities(
                q=q.strip(), kev_only=kev, impact_status=None if impact == "all" else impact, found_only=scope.host_ids is not None,
                sort=sort, direction=direction, offset=(page - 1) * page_size, limit=page_size, **installed)
            unjudged = repo.unjudged_software(**installed) if any(value is not None for value in installed.values()) else None
        return {"items": items, "total": total, "page": page, "page_size": page_size, "unjudged": unjudged, "feeds": feeds(scope)}

    @router.get("/vulnerabilities/{cve_id}")
    def vulnerability(cve_id: Annotated[str, AfterValidator(_vulnerability_id)], scope: HostScope = Depends(access.host_scope)):
        """요청자에게는 지정된 호스트에서 걸렸거나 사람이 판정한 제품과 그 설치만 보인다."""
        row = repo.vulnerability_detail(cve_id, scope.host_ids)
        if row is None:
            raise HTTPException(404, _NOT_FOUND["vulnerability"])
        book = AssetService(repo).book()
        for match in row["matches"]:
            for installation in match["observed_installations"]:
                asset = book.host_view(installation["host_id"])
                installation.update({key: asset[key] for key in _OWNERSHIP})
        return JSONResponse({**row, "feed_status": feeds(scope)})  # 커널 취약점은 설치가 수만 줄이다

    @router.put("/vulnerabilities/matches", dependencies=admin)
    def set_match(body: ProductMatch, authorization: str | None = Header(None), record: Recorder = Depends(access.audited)):
        """판정을 저장한다. 상태와 버전이 자동 판정 그대로면 근거 문구만 저장하고 판정은 계속 자동으로 갱신된다."""
        if reason := body.contradiction():
            raise HTTPException(422, reason)
        values = body.model_dump(include={"status", "evidence", "conditions", "affected_versions", "unaffected_versions"})
        with personal_admin(authorization) as user_id:
            return judged("vulnerability.match", body, record, lambda: repo.update_vulnerability_match(
                *body.key, values, user_id, normalize_ts(clock()), body.expected_revision))

    @router.post("/vulnerabilities/matches/revert", dependencies=admin)
    def revert_match(body: RevertedMatch, authorization: str | None = Header(None), record: Recorder = Depends(access.audited)):
        """사람이 남긴 판정과 문구를 지우고 자동 판정을 따르게 한다."""
        with personal_admin(authorization) as user_id:
            return judged("vulnerability.match.revert", body, record, lambda: repo.revert_vulnerability_match(
                *body.key, user_id, normalize_ts(clock()), body.expected_revision))

    return router
