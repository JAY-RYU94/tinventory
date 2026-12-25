from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, AsyncContextManager, AsyncIterator, Callable, Mapping, Sequence

import asyncio
import logging
import os
import threading

from pathlib import Path

from fastapi import APIRouter, FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
from starlette.middleware.exceptions import ExceptionMiddleware
from starlette.routing import BaseRoute, Route
from starlette.types import Scope

from swinventory.server.agents import AgentCatalog
from swinventory.server.ai.config import AiConfigStore
from swinventory.server.ai.facts import ReportFacts
from swinventory.server.ai.llm import LlmFactory, default_llm_factory
from swinventory.server.ai.service import ReportService
from swinventory.server.api import accounts as accounts_api
from swinventory.server.accounts import Accounts
from swinventory.server.accounts.directory import TokenDirectory
from swinventory.server.api import assets as assets_api
from swinventory.server.api import audit as audit_api
from swinventory.server.api import containers as containers_api
from swinventory.server.api import enroll as enroll_api
from swinventory.server.api import ingest as ingest_api
from swinventory.server.api import metrics as metrics_api
from swinventory.server.api import network as network_api
from swinventory.server.api import read as read_api
from swinventory.server.api import refusals as refusals_api
from swinventory.server.api import reports as reports_api
from swinventory.server.api import settings as settings_api
from swinventory.server.api import software_approvals as software_approvals_api
from swinventory.server.api import software_inventory as software_inventory_api
from swinventory.server.api import software_requests as software_requests_api
from swinventory.server.api import tokens as tokens_api
from swinventory.server.api import vulnerabilities as vulnerabilities_api
from swinventory.server.api import whoami as whoami_api
from swinventory.server.assets import AssetService
from swinventory.server.audit import AuditTrail
from swinventory.server.auth import ApiSettings, Authenticator
from swinventory.server.enrollment import HostEnrollment
from swinventory.server.errors import CodedError, coded_error_handler
from swinventory.server.feeds.sync import FeedSyncJob
from swinventory.server.jobs import Job, JobRunner
from swinventory.server.logs import AccessLog
from swinventory.server.mcp import install_mcp
from swinventory.server.metrics import FleetMetrics, RequestMetrics
from swinventory.server.observe import ObserverMiddleware, RequestObserver
from swinventory.server.openapi import configure_openapi
from swinventory.server.opsview import FeedSection, JobSection, RefusedSection, TokenSection
from swinventory.server.middleware import (
    BodyGateMiddleware, LingeringCloseMiddleware, RejectNulMiddleware, SecurityHeadersMiddleware, TrustedProxyMiddleware,
    UnexpectedErrorMiddleware, body_rules,
)
from swinventory.server.overview import InventorySection, Overview, VulnerabilitySection
from swinventory.server.policy import KernelPolicyStore
from swinventory.server.refusals import RefusedReports
from swinventory.server.repo.base import ConflictError, InvalidDataError, InventoryRepository, RepositoryError
from swinventory.server.scheduler import Schedule, Scheduler
from swinventory.server.secrets import SecretBox, SecretError
from swinventory.server.sender_limits import SenderLimits
from swinventory.server.services.approval_overview import ApprovalSection
from swinventory.server.services.assets import AssetLedgerService
from swinventory.server.services.ingest import IngestService

__all__ = ["ApiSettings", "create_app"]

log = logging.getLogger("swinventory.server")
WEB_DIR = Path(__file__).parent / "web"


class InventoryApp(FastAPI):
    """모든 응답에 적용할 층은 FastAPI 가 500 을 만드는 층보다 바깥에 둔다."""

    def __init__(self, observers: Sequence[RequestObserver], **options: Any):
        super().__init__(**options)
        self._observers = observers
        self._included: list[BaseRoute] = []

    def include_router(self, router: APIRouter, **options: Any) -> None:
        super().include_router(router, **options)
        self._included += router.routes

    def build_middleware_stack(self):  # noqa: ANN201
        app = LingeringCloseMiddleware(super().build_middleware_stack())
        app = SecurityHeadersMiddleware(app, docs_paths={self.docs_url, self.redoc_url})
        return ObserverMiddleware(app, self._observers, self._template_of)

    def _template_of(self, scope: Scope) -> str | None:
        """라우트까지 가지 못하고 거절된 요청(토큰 없는 수집 등)은 scope 에 라우트가 없어 찾아본다."""
        if found := scope.get("route"):
            return found.path_format
        return next((route.path_format for route in [*self._included, *self.routes] if isinstance(route, Route)
                     and (not route.methods or scope["method"] in route.methods) and route.path_regex.match(scope["path"])), None)


def _lazy_secret_box(env: Mapping[str, str]) -> Callable[[], SecretBox]:
    """비밀 키(파일)는 처음 필요할 때 만든다 — AI 기능을 쓰지 않는 배포는 키 파일을 만들지 않는다."""
    lock, box = threading.Lock(), []

    def get() -> SecretBox:
        with lock:
            if not box:
                box.append(SecretBox.from_env(env))
            return box[0]

    return get


def _running(scheduler: Scheduler) -> Callable[[FastAPI], AsyncContextManager[None]]:
    """서버가 요청을 받는 동안에만 예약 실행을 돌린다. 앱을 만들기만 하는 시험과 도구에서는 돌지 않는다."""
    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        scheduler.start()
        try:
            yield
        finally:
            await run_in_threadpool(scheduler.stop)

    return lifespan


def create_app(repo: InventoryRepository, settings: ApiSettings,
               clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc), *,
               secret_box: SecretBox | None = None, llm_factory: LlmFactory = default_llm_factory,
               env: Mapping[str, str] | None = None, agent_dir: Path | str | None = None,
               api_docs_enabled: bool = True, jobs: JobRunner | None = None, feed_sync: Job | None = None,
               schedules: Sequence[Schedule] = ()) -> FastAPI:
    """모든 의존성(저장소·설정·시계·비밀 키·LLM·백그라운드 작업)을 주입받는 앱 팩토리."""
    env = os.environ if env is None else env
    jobs = jobs or JobRunner(repo, clock)
    box = (lambda: secret_box) if secret_box is not None else _lazy_secret_box(env)
    policy_store = KernelPolicyStore(repo, clock)
    ai_store = AiConfigStore(repo, box, env, settings.ai_endpoint_allowlist, clock)
    accounts = Accounts(repo, clock, box, env, settings.require_mfa)
    auth = Authenticator(settings, accounts)
    accounts.legacy_roles = auth.static_roles_of
    refused = RefusedReports(clock, timedelta(hours=settings.stale_after_hours))
    requests = RequestMetrics()
    app = InventoryApp([AccessLog(), requests, refused], title="swinventory", version="0.1.0",
        description="서버·소프트웨어·네트워크·컨테이너 인벤토리 API. "
        "로그인은 /v1/auth/login, 인증은 Authorize에 Bearer 토큰을 입력하세요. "
        "MCP 조회 연동 주소는 /mcp 입니다.",
        docs_url="/docs" if api_docs_enabled else None,
        redoc_url="/redoc" if api_docs_enabled else None,
        openapi_url="/openapi.json" if api_docs_enabled else None,
        swagger_ui_parameters={"persistAuthorization": False},
        lifespan=_running(Scheduler(jobs, schedules, clock)) if schedules else None)

    def include_router(router):
        # 포함 전에 설정해야 지연 라우터를 쓰는 FastAPI에서도 문서 계약이 유지된다.
        configure_openapi(router)
        app.include_router(router)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request, exc):
        # Pydantic 기본 오류의 input 에 로그인 비밀번호·비밀 필드가 반사되지 않게 한다.
        if request.url.path == "/v1/settings/ai" or request.url.path.startswith(("/v1/auth/", "/v1/users", "/v1/tokens")):
            return JSONResponse(status_code=422, content={"detail": "입력값의 형식과 길이를 확인하세요."})
        # 다른 경로도 받은 값(input)은 되돌려 주지 않는다. 짝 없는 대체 문자가 있으면 응답을 만들 수 없어 500 이 된다.
        return JSONResponse(status_code=422, content={"detail": [{key: error[key] for key in ("type", "loc", "msg")} for error in exc.errors()]})

    @app.exception_handler(RepositoryError)
    async def repository_error(request, exc):
        """라우트가 따로 처리하지 않은 저장소 예외. 에이전트는 422 를 영구 거절로, 503 을 나중에 재시도로 읽는다."""
        if isinstance(exc, ConflictError):
            return JSONResponse(status_code=409, content={"detail": "다른 요청이 먼저 바꾼 데이터입니다. 새로 불러온 뒤 다시 시도하세요."})
        if isinstance(exc, InvalidDataError):
            return JSONResponse(status_code=422, content={"detail": "저장할 수 없는 값이 있습니다. 길이와 문자를 확인하세요."})
        log.warning("%s %s: %s", request.method, request.url.path, exc, exc_info=exc)
        return JSONResponse(status_code=503, headers={"Retry-After": "30"},
                            content={"detail": "DB 가 요청을 처리하지 못했습니다. 잠시 뒤 다시 시도하세요."})

    @app.exception_handler(SecretError)
    async def secret_error(request, exc):
        """비밀을 저장하는 라우트(다중 인증, AI 키)가 암호화 키를 쓰지 못했다. 고치는 방법은 서버 로그에 적는다."""
        log.error("%s %s: %s", request.method, request.url.path, exc)
        return JSONResponse(status_code=503, content={"detail": "서버가 암호화 키를 쓸 수 없어 요청을 처리하지 못했습니다. 서버 관리자에게 로그를 확인해 달라고 요청하세요."})

    app.add_exception_handler(CodedError, coded_error_handler)
    # 나중에 더한 층이 바깥이다. 관문이 던진 예외는 ExceptionMiddleware 가 라우트에서 난 것과 똑같이 답한다. 그 바깥에서 던지면 모두 500 이 된다.
    app.add_middleware(BodyGateMiddleware, auth=auth, rules=body_rules(settings.max_body_bytes), senders=SenderLimits(clock))
    app.add_middleware(RejectNulMiddleware)
    app.add_middleware(ExceptionMiddleware, handlers=app.exception_handlers)
    app.add_middleware(TrustedProxyMiddleware, trusted=settings.trusted_proxies)
    app.add_middleware(UnexpectedErrorMiddleware)

    @app.get("/healthz", tags=["ops"])
    async def healthz() -> dict:
        """로드밸런서/컨테이너 헬스체크(무인증). 내부 오류 내용은 응답에 싣지 않는다."""
        try:
            await asyncio.to_thread(repo.ping)  # 라우트가 쓰는 작업 스레드는 요청이 몰리면 모두 찬다
        except Exception:  # noqa: BLE001
            log.exception("healthz: DB 연결 실패")
            raise HTTPException(503, "unhealthy") from None
        return {"status": "ok"}

    access = auth.access(AuditTrail(repo, clock))
    include_router(ingest_api.build_router(IngestService(repo, clock), access))
    include_router(refusals_api.build_router(repo, refused, access))
    include_router(whoami_api.build_router(access))
    include_router(accounts_api.build_router(accounts, access))
    token_directory = TokenDirectory(accounts.tokens)
    include_router(tokens_api.build_router(accounts, token_directory, access, settings.require_scoped_ingest))
    asset_service = AssetService(repo)
    summaries = [VulnerabilitySection(repo), ApprovalSection(repo), TokenSection(token_directory), RefusedSection(refused), JobSection(jobs, schedules),
                 FeedSection(repo)]
    overview = Overview([InventorySection(repo, asset_service, policy_store.load, settings.stale_after_hours), *summaries], clock)
    reports = ReportService(repo, ai_store, ReportFacts(repo, policy_store.load, summaries, clock, settings.stale_after_hours), llm_factory, clock)
    include_router(metrics_api.build_router(FleetMetrics(overview, clock), requests, access))
    include_router(software_inventory_api.build_router(repo, access, asset_service))
    include_router(containers_api.build_router(repo, asset_service, access, clock))
    include_router(assets_api.build_router(asset_service, AssetLedgerService(repo, clock), access))
    catalog = AgentCatalog(agent_dir if agent_dir is not None else env.get("SWINV_AGENT_DIR"))
    include_router(enroll_api.build_router(catalog, HostEnrollment(accounts), settings, access))
    include_router(network_api.build_router(repo, access, asset_service, clock))
    include_router(settings_api.build_router(repo, access, policy_store, ai_store, reports))
    include_router(reports_api.build_router(repo, access, reports))
    include_router(software_requests_api.build_router(repo, accounts, asset_service, access, clock,
                                                      allow_self_approval=settings.allow_self_approval))
    # '/' 가 든 host_id 도 여는 호스트 상세의 경로는 /v1/hosts/{host_id}/software-summary 에도 맞는다. 그 라우트보다 뒤에 둔다
    include_router(read_api.build_router(repo, access, clock, settings.stale_after_hours, policy_store.load, asset_service, overview))
    include_router(software_approvals_api.build_router(repo, access, asset_service, clock))
    include_router(audit_api.build_router(repo, access))
    include_router(vulnerabilities_api.build_router(repo, accounts, jobs, feed_sync or FeedSyncJob(repo, clock, settings), schedules, access, clock))
    install_mcp(app, auth, settings.public_url)
    # 화면(정적 파일). API 라우트 뒤에 마운트해야 /v1·/healthz 와 선택적 문서 경로가 가려지지 않는다.
    app.mount("/", StaticFiles(directory=WEB_DIR, html=True), name="web")
    return app
