"""업무용 애플리케이션 분류와 조직 내 사용 승인 요청 API."""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime
from typing import Callable, Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from swinventory.server.accounts import Accounts
from swinventory.server.api.models import has_control
from swinventory.server.assets import AssetService
from swinventory.server.repo.approval import SoftwareApprovalRepository
from swinventory.server.auth import require_global_view
from swinventory.server.repo.base import ADMIN_TOKEN_ACTOR_ID, ConflictError
from swinventory.server.services.approval import (ADMIN_ACTIONS, ActionName, ApprovalAccess, DecisionConflict,
                                                 RequestNotFound, SoftwareApprovalService)
from swinventory.server.timeutil import normalize_ts
from swinventory.server.version_policy import minimums_by_series

_CATEGORIES = {"business_app", "os_package", "development_dependency", "needs_review"}
_STATUSES = {"submitted", "reviewing", "needs_changes", "approved", "rejected", "withdrawn"}
_REQUEST_SORTS = {"product", "status", "security", "targets", "requester", "assignee", "due", "request_no"}
_BATCH_SORTS = {"host", "requester", "status", "due", "batch_no"}
_IMPACT_STATES = {"confirmed", "needs_review", "not_affected", "no_observed_match", "not_assessed"}


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Classification(Input):
    source: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=512)
    arch: str = Field(max_length=32)
    category: str
    product_name: str = Field(default="", max_length=512)
    publisher: str = Field(default="", max_length=255)
    evidence: str = Field(min_length=1, max_length=1000)
    expected_revision: int | None = Field(default=None, ge=1)

    @field_validator("source", "name", "arch", "product_name", "publisher", "evidence")
    @classmethod
    def clean_text(cls, value: str) -> str:
        value = value.strip()
        if has_control(value):
            raise ValueError("제어문자를 사용할 수 없습니다.")
        return value

class NewRequest(Input):
    source: str = Field(max_length=64)
    name: str = Field(max_length=512)
    arch: str = Field(max_length=32)
    version: str = Field(default="", max_length=256)
    purpose: str = Field(max_length=2000)
    host_ids: list[str] = Field(min_length=1, max_length=100)

    @field_validator("source", "name", "arch", "version", "purpose")
    @classmethod
    def clean_text(cls, value: str) -> str:
        value = value.strip()
        if has_control(value):
            raise ValueError("제어문자를 사용할 수 없습니다.")
        return value

    @field_validator("source", "name", "version")
    @classmethod
    def require_nonblank(cls, value: str) -> str:
        if not value:
            raise ValueError("공백만 있는 값은 사용할 수 없습니다.")
        return value

    @field_validator("host_ids")
    @classmethod
    def unique_hosts(cls, value: list[str]) -> list[str]:
        if not value or any(not item or len(item) > 128 or has_control(item) for item in value):
            raise ValueError("대상 호스트를 확인하세요.")
        if len(set(value)) != len(value):
            raise ValueError("대상 호스트가 중복되었습니다.")
        return value

    @model_validator(mode="after")
    def enforce_lengths_after_strip(self):
        if len(self.source) < 1 or len(self.name) < 1:
            raise ValueError("제품 식별값과 버전을 확인하세요.")
        if len(self.purpose) < 5:
            raise ValueError("요청 사유는 5자 이상 입력하세요.")
        return self


class ActionInput(Input):
    action: ActionName
    reason: str = Field(default="", max_length=2000)
    assignee_id: str | None = Field(default=None, max_length=32)
    due_at: str | None = Field(default=None, max_length=64)
    approval_until: str | None = Field(default=None, max_length=64)
    indefinite: bool = Field(default=False, strict=True)
    purpose: str | None = Field(default=None, max_length=2000)

    @field_validator("reason", "purpose")
    @classmethod
    def clean_text(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if has_control(value):
            raise ValueError("제어문자를 사용할 수 없습니다.")
        return value

    @model_validator(mode="after")
    def enforce_resubmission_lengths(self):
        if self.indefinite and (self.action != "approve" or self.approval_until is not None):
            raise ValueError("무기한은 승인 시 유효 기한을 비우고 선택하세요.")
        if self.purpose is not None and len(self.purpose) < 5:
            raise ValueError("요청 사유는 5자 이상 입력하세요.")
        return self


class RequestAction(ActionInput):
    expected_revision: int = Field(ge=1)


class ProductKey(Input):
    source: str = Field(max_length=64)
    name: str = Field(max_length=512)
    arch: str = Field(max_length=32)

    @field_validator("source", "name", "arch")
    @classmethod
    def clean_product_text(cls, value: str) -> str:
        value = value.strip()
        if has_control(value):
            raise ValueError("제어문자를 사용할 수 없습니다.")
        return value

    @field_validator("source", "name")
    @classmethod
    def nonblank_key(cls, value: str) -> str:
        if not value:
            raise ValueError("제품 식별값을 확인하세요.")
        return value


class BatchItem(ProductKey):
    # 기존 클라이언트가 제공한 버전은 신청 당시 설치 확인에만 사용한다.
    version: str = Field(default="", max_length=256)

    @field_validator("version")
    @classmethod
    def observed_version(cls, value: str) -> str:
        if not value.strip() or has_control(value.strip()):
            raise ValueError("설치 버전을 확인하세요.")
        return value.strip()


class VersionPolicy(ProductKey):
    minimum_versions: list[str] = Field(max_length=100)
    blocked_versions: list[str] = Field(max_length=1000)
    expected_revision: int | None = Field(default=None, ge=1)

    @field_validator("minimum_versions", "blocked_versions")
    @classmethod
    def versions(cls, values: list[str]) -> list[str]:
        versions = [v.strip() for v in values]
        if any(not v or len(v) > 256 or has_control(v) for v in versions) or len(versions) != len(set(versions)):
            raise ValueError("비어 있거나 중복된 버전을 확인하세요.")
        return versions

    @model_validator(mode="after")
    def check_minimums(self):
        minimums_by_series(self.minimum_versions)
        return self


class RequestBatchItem(BatchItem):
    purpose: str | None = Field(default=None, max_length=2000)

    @field_validator("purpose")
    @classmethod
    def validate_item_purpose(cls, value: str | None) -> str | None:
        if value is not None and (has_control(value.strip()) or len(value.strip()) < 5):
            raise ValueError("개별 요청 사유는 5자 이상 입력하세요.")
        return value.strip() if value is not None else None


class BatchHost(Input):
    host_id: str = Field(max_length=128)

    @field_validator("host_id")
    @classmethod
    def clean_host_id(cls, value: str) -> str:
        value = value.strip()
        if not value or has_control(value):
            raise ValueError("호스트를 확인하세요.")
        return value


class BatchPurpose(Input):
    purpose: str = Field(max_length=2000)

    @field_validator("purpose")
    @classmethod
    def clean_purpose(cls, value: str) -> str:
        value = value.strip()
        if has_control(value):
            raise ValueError("제어문자를 사용할 수 없습니다.")
        return value

    @model_validator(mode="after")
    def enforce_shared_field_lengths(self):
        if len(self.purpose) < 5:
            raise ValueError("요청 사유는 5자 이상 입력하세요.")
        return self


class NewBatch(BatchHost, BatchPurpose):
    mode: Literal["grouped", "individual"] = "grouped"
    items: list[RequestBatchItem] = Field(min_length=1, max_length=100)

    @model_validator(mode="after")
    def unique_items(self):
        if self.mode == "grouped" and any(item.purpose is not None for item in self.items):
            raise ValueError("묶음 요청에는 공통 사유를 입력하세요.")
        keys = [(item.source, item.name, item.arch) for item in self.items]
        if len(set(keys)) != len(keys):
            raise ValueError("중복 소프트웨어 항목이 있습니다.")
        return self


class SelectedInstallation(BatchHost, BatchItem):
    pass


class BulkRequest(BatchPurpose):
    items: list[SelectedInstallation] = Field(min_length=1)

    @model_validator(mode="after")
    def unique_installations(self):
        keys = {(i.host_id, i.source, i.name, i.arch) for i in self.items}
        if len(keys) != len(self.items):
            raise ValueError("같은 서버의 설치 항목이 중복되었습니다.")
        return self


class BatchActionItem(Input):
    request_id: int = Field(ge=1)
    expected_revision: int = Field(ge=1)


class BatchAction(ActionInput):
    items: list[BatchActionItem] = Field(min_length=1, max_length=100)

    @model_validator(mode="after")
    def unique_selected(self):
        ids = [item.request_id for item in self.items]
        if len(set(ids)) != len(ids):
            raise ValueError("중복 요청 항목이 있습니다.")
        return self


def _bearer(authorization: str | None) -> str:
    scheme, _, token = (authorization or "").partition(" ")
    return token.strip() if scheme.lower() == "bearer" else ""


def _actor(accounts: Accounts, authorization: str | None, *roles: str) -> dict:
    principal = accounts.principal(_bearer(authorization))
    if (not principal or principal.get("kind") != "session" or not principal.get("user_id")
            or principal.get("user_role") not in roles):
        raise HTTPException(403, "개인 사용자 로그인 세션이 필요합니다.")
    return principal


def _request_actor(accounts: Accounts, authorization: str | None) -> dict:
    token = _bearer(authorization)
    if "admin" in accounts.legacy_roles(token):
        return {"user_id": ADMIN_TOKEN_ACTOR_ID, "user_role": "admin"}
    principal = accounts.principal(token)
    if principal and principal["user_id"]:
        if principal["role"] == "admin" and principal["user_role"] == "admin":
            return principal
        if principal["role"] == principal["user_role"] == "request" and principal["kind"] == "session":
            return principal
    raise HTTPException(403, "요청자 개인 계정 또는 관리자 권한이 필요합니다.")


def _conflict_message(error: ConflictError) -> str:
    message = str(error)
    if message == "centrally allowed":
        return "선택한 제품 중 이미 중앙에서 허용한 제품이 있습니다."
    if message == "overlapping request":
        return "선택한 제품 중 본인이 이미 신청한 제품이 있습니다."
    if message == "already approved":
        return "선택한 제품 중 이미 승인된 제품이 있습니다."
    if message == "exact installed business application changed":
        return "승인하려면 제품을 업무용 앱으로 분류하고, 해당 소프트웨어가 호스트에 설치되어 있어야 합니다."
    if message == "exact software approval already exists":
        return "유효한 승인이 이미 있습니다."
    if message in {"batch child host scope changed", "batch approval scope changed"}:
        return "요청 항목의 호스트 범위가 바뀌어 처리할 수 없습니다."
    return "요청이 변경되었습니다. 새로고침 후 다시 시도하세요."


def build_router(repo: SoftwareApprovalRepository, accounts: Accounts, asset_service: AssetService,
                 require_read: Callable[..., None], require_admin: Callable[..., None],
                 caller_role: Callable[..., str], clock: Callable[[], datetime]) -> APIRouter:
    router = APIRouter(prefix="/v1")
    service = SoftwareApprovalService(repo)

    def approval_access(authorization: str | None) -> ApprovalAccess:
        token = _bearer(authorization)
        if "admin" in accounts.legacy_roles(token):
            return ApprovalAccess(ADMIN_TOKEN_ACTOR_ID, False)
        principal = accounts.principal(token)
        if not principal:
            return ApprovalAccess(None, False)
        return ApprovalAccess(principal["user_id"],
                              principal["role"] == "admin" and principal["kind"] == "session")

    @contextmanager
    def decision_actor(authorization: str | None, role: str, action: ActionName):
        if action in ADMIN_ACTIONS:
            if role != "admin":
                raise HTTPException(403, "관리자 권한이 필요합니다.")
            with accounts.admin(_bearer(authorization)):
                yield _actor(accounts, authorization, "admin")["user_id"]
        else:
            with repo.auth_lock():
                yield _request_actor(accounts, authorization)["user_id"]

    @contextmanager
    def decision_errors():
        try:
            yield
        except RequestNotFound as exc:
            raise HTTPException(404, str(exc)) from None
        except DecisionConflict as exc:
            raise HTTPException(409, str(exc)) from None
        except ConflictError as exc:
            raise HTTPException(409, _conflict_message(exc)) from None
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None

    def enrich_batch(batch: dict, asset_book=None) -> dict:
        host = batch.get("host")
        if host and host.get("host_id"):
            view = (asset_book or asset_service.book()).host_view(host["host_id"])
            host.update({key: view[key] for key in ("asset_id", "asset_no", "primary_owner", "secondary_owner")})
        return batch

    def describe_batch(batch: dict, authorization: str | None, now: str) -> dict:
        access = approval_access(authorization)
        batch["items"] = [service.describe(item, access, now) for item in batch["items"]]
        batch["vulnerability_feeds"] = repo.vulnerability_feed_status()
        return enrich_batch(batch)

    def approval_role(role: str = Depends(caller_role), _=Depends(require_read)) -> str:
        if role not in {"admin", "request"}:
            raise HTTPException(403, "요청 권한 또는 관리자 권한이 필요합니다.")
        return role

    approval_role.required_role = "request"  # 관리자는 상위 권한으로 허용되며 조회 역할은 차단된다.

    @router.get("/software-products", dependencies=[Depends(require_read)])
    def products(q: str = Query("", max_length=200), category: str | None = Query(None),
                 page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=200)):
        if category is not None and category not in _CATEGORIES:
            raise HTTPException(422, "분류값을 확인하세요.")
        total, items = repo.list_software_products(q.strip(), category, (page - 1) * page_size, page_size)
        return {"items": items, "total": total, "page": page, "page_size": page_size}

    @router.get("/hosts/{host_id}/software-summary", dependencies=[Depends(require_read)])
    def host_software_summary(host_id: str, role: str = Depends(caller_role),
                              authorization: str | None = Header(None)):
        host = repo.get_host(host_id)
        if host is None:
            raise HTTPException(404, "호스트를 찾을 수 없습니다.")
        include_request_state = role in {"admin", "request"}
        requester_id = None
        if role == "request":
            principal = accounts.principal(_bearer(authorization))
            include_request_state = bool(principal and principal["kind"] == "session")
            if include_request_state:
                requester_id = principal["user_id"]
        items = repo.host_software_summary(host_id, normalize_ts(clock()), requester_id=requester_id,
                                           include_request_state=include_request_state)
        return {"host_id": host_id, "last_seen": host.last_seen, "items": items}

    @router.get("/software-classification-history", dependencies=[Depends(require_read), Depends(require_global_view)])
    def classification_history(source: str = Query(min_length=1, max_length=64),
                               name: str = Query(min_length=1, max_length=512), arch: str = Query("", max_length=32)):
        return repo.software_classification_history(source, name, arch)

    @router.get("/software-preapprovals", dependencies=[Depends(require_read), Depends(require_global_view)])
    def preapprovals(q: str = Query("", max_length=200), page: int = Query(1, ge=1),
                     page_size: int = Query(50, ge=1, le=200)):
        total, items = repo.list_software_preapprovals(q.strip(), (page - 1) * page_size, page_size)
        return {"items": items, "total": total, "page": page, "page_size": page_size}

    @router.post("/software-preapprovals", status_code=201, dependencies=[Depends(require_admin)])
    def register_preapproval(body: BatchItem, authorization: str | None = Header(None)):
        try:
            with accounts.admin(_bearer(authorization)):
                actor = _actor(accounts, authorization, "admin")
                rule_id = repo.register_software_preapproval(body.model_dump(), actor["user_id"], normalize_ts(clock()))
            return {"id": rule_id}
        except ConflictError:
            raise HTTPException(409, "이미 중앙 허용 목록에 등록된 소프트웨어입니다.") from None

    @router.delete("/software-preapprovals/{rule_id}", dependencies=[Depends(require_admin)])
    def revoke_preapproval(rule_id: int, authorization: str | None = Header(None)):
        with accounts.admin(_bearer(authorization)):
            actor = _actor(accounts, authorization, "admin")
            if not repo.revoke_software_preapproval(rule_id, actor["user_id"], normalize_ts(clock())):
                raise HTTPException(404, "유효한 중앙 허용 항목을 찾을 수 없습니다.")
        return {"id": rule_id}

    @router.put("/software-products/version-policy", dependencies=[Depends(require_admin)])
    def save_version_policy(body: VersionPolicy, authorization: str | None = Header(None)):
        try:
            with accounts.admin(_bearer(authorization)):
                actor = _actor(accounts, authorization, "admin")
                product = body.model_dump(include={"source", "name", "arch"})
                revision = repo.set_version_policy(product, body.minimum_versions, body.blocked_versions,
                    actor["user_id"], normalize_ts(clock()), body.expected_revision)
            return {**product, "minimum_versions": body.minimum_versions, "blocked_versions": body.blocked_versions,
                    "revision": revision}
        except KeyError:
            raise HTTPException(404, "설치된 제품을 찾을 수 없습니다.") from None
        except ConflictError:
            raise HTTPException(409, "버전 정책이 변경되었습니다. 목록을 새로고침한 뒤 다시 설정하세요.") from None

    @router.put("/software-products/classification", dependencies=[Depends(require_admin)])
    def classify(body: Classification, authorization: str | None = Header(None)):
        if body.category not in _CATEGORIES:
            raise HTTPException(422, "분류값을 확인하세요.")
        if not body.evidence:
            raise HTTPException(422, "분류 근거를 입력하세요.")
        values = {k: getattr(body, k) for k in ("category", "product_name", "publisher", "evidence")}
        try:
            with accounts.admin(_bearer(authorization)):
                actor = _actor(accounts, authorization, "admin")
                return repo.set_software_classification(body.source, body.name, body.arch, values,
                    actor["user_id"], normalize_ts(clock()), body.expected_revision)
        except KeyError:
            raise HTTPException(404, "설치 인벤토리에서 소프트웨어를 찾을 수 없습니다.") from None
        except ConflictError:
            raise HTTPException(409, "분류가 다른 관리자로부터 변경되었습니다. 최신 값을 다시 불러오세요.") from None

    @router.get("/software-request-scopes/me", dependencies=[Depends(approval_role)])
    def my_scope(authorization: str | None = Header(None)):
        actor = _request_actor(accounts, authorization)
        if actor["user_role"] == "admin":
            return {"user_id": actor["user_id"], "all_hosts": True, "host_ids": []}
        return {"user_id": actor["user_id"], "host_ids": repo.get_software_request_scope(actor["user_id"])}

    @router.get("/software-request-scopes/{user_id}", dependencies=[Depends(require_admin)])
    def get_scope(user_id: str):
        user = repo.get_user(user_id)
        if not user or user["role"] != "request":
            raise HTTPException(404, "요청 권한이 있는 사용자를 찾을 수 없습니다.")
        return {"user_id": user_id, "host_ids": repo.get_software_request_scope(user_id)}

    @router.put("/software-request-scopes/{user_id}", dependencies=[Depends(require_admin)])
    def set_scope(user_id: str, body: dict, authorization: str | None = Header(None)):
        if set(body) != {"host_ids"} or not isinstance(body.get("host_ids"), list) or len(body["host_ids"]) > 1000:
            raise HTTPException(422, "host_ids 배열을 입력하세요.")
        host_ids = body["host_ids"]
        if any(not isinstance(h, str) or not h or len(h) > 128 or has_control(h) for h in host_ids) or len(set(host_ids)) != len(host_ids):
            raise HTTPException(422, "대상 호스트를 확인하세요.")
        user = repo.get_user(user_id)
        if not user or user["role"] != "request":
            raise HTTPException(404, "요청 권한이 있는 사용자를 찾을 수 없습니다.")
        for host_id in host_ids:
            if repo.get_host(host_id) is None:
                raise HTTPException(422, f"등록된 호스트가 아닙니다: {host_id}")
        with accounts.admin(_bearer(authorization)):
            actor = _actor(accounts, authorization, "admin")
            repo.replace_software_request_scope(user_id, host_ids, actor["user_id"], normalize_ts(clock()))
        return {"user_id": user_id, "host_ids": sorted(host_ids)}

    @router.get("/software-request-scopes/{user_id}/history", dependencies=[Depends(require_admin)])
    def scope_history(user_id: str):
        user = repo.get_user(user_id)
        if not user or user["role"] != "request":
            raise HTTPException(404, "요청 권한이 있는 사용자를 찾을 수 없습니다.")
        return repo.software_request_scope_history(user_id)

    def check_submission_scope(actor: dict, host_ids: list[str]) -> None:
        if actor["user_role"] == "request" and not set(host_ids).issubset(repo.get_software_request_scope(actor["user_id"])):
            raise HTTPException(403, "요청 권한 범위에 포함된 호스트만 선택할 수 있습니다.")

    @router.get("/software-request-batches/installations", dependencies=[Depends(approval_role)])
    def request_installations(authorization: str | None = Header(None)):
        actor = _request_actor(accounts, authorization)
        return {"items": repo.software_request_installations(normalize_ts(clock()), actor["user_id"])}

    @router.post("/software-request-batches/bulk", status_code=201, dependencies=[Depends(approval_role)])
    def submit_installations(body: BulkRequest, authorization: str | None = Header(None)):
        by_host: dict[str, list[dict]] = {}
        for item in body.items:
            by_host.setdefault(item.host_id, []).append(item.model_dump(exclude={"host_id"}))
        try:
            with repo.auth_lock():
                actor = _request_actor(accounts, authorization)
                check_submission_scope(actor, list(by_host))
                at = normalize_ts(clock())
                if actor["user_id"] == ADMIN_TOKEN_ACTOR_ID:
                    accounts.ensure_admin_token_actor(at)
                receipts = service.submit_installations(by_host, body.purpose, actor["user_id"], at)
            return {"batches": receipts}
        except ConflictError as exc:
            raise HTTPException(409, _conflict_message(exc)) from None
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None

    @router.post("/software-requests", status_code=201, dependencies=[Depends(approval_role)])
    def create_request(body: NewRequest, authorization: str | None = Header(None)):
        at = normalize_ts(clock())
        try:
            with repo.auth_lock():
                actor = _request_actor(accounts, authorization)
                check_submission_scope(actor, body.host_ids)
                classification = service.submission_product(body.source, body.name, body.arch, body.version,
                                                            body.host_ids)
                if actor["user_id"] == ADMIN_TOKEN_ACTOR_ID:
                    accounts.ensure_admin_token_actor(at)
                request_id = repo.create_software_request({
                    "requester_id": actor["user_id"], "source": body.source, "name": body.name,
                    "arch": body.arch, "product_name": (classification["product_name"] if classification else "") or body.name,
                    "version": body.version, "purpose": body.purpose, "assignee_id": None,
                    "due_at": None, "approval_until": None, "decision_reason": "",
                }, body.host_ids, actor["user_id"], at)
                return service.describe(repo.get_software_request(request_id), approval_access(authorization), at)
        except ConflictError as exc:
            kind = str(exc)
            if kind == "centrally allowed":
                raise HTTPException(409, "중앙에서 사전 허용한 소프트웨어입니다.") from None
            if kind == "overlapping request":
                raise HTTPException(409, "같은 제품에 진행 중인 요청이 있습니다.") from None
            if kind == "already approved":
                raise HTTPException(409, "유효한 승인이 이미 있습니다.") from None
            raise HTTPException(409, "요청이 변경되었습니다. 새로고침 후 다시 시도하세요.") from None
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None

    @router.post("/software-request-batches", status_code=201, dependencies=[Depends(approval_role)])
    def create_request_batch(body: NewBatch, authorization: str | None = Header(None)):
        at = normalize_ts(clock())
        try:
            with repo.auth_lock():
                actor = _request_actor(accounts, authorization)
                check_submission_scope(actor, [body.host_id])
                if repo.get_host(body.host_id) is None:
                    raise HTTPException(422, "등록된 호스트가 아닙니다.")
                items = [item.model_dump(exclude={"purpose"}) for item in body.items]
                for item in items:
                    service.submission_product(**item, host_ids=[body.host_id])
                if actor["user_id"] == ADMIN_TOKEN_ACTOR_ID:
                    accounts.ensure_admin_token_actor(at)
                batch = {"host_id": body.host_id, "purpose": body.purpose}
                if body.mode == "individual":
                    receipts = []
                    for selected, item in zip(body.items, items):
                        individual = {**batch, "purpose": selected.purpose or body.purpose}
                        batch_id = repo.create_software_request_batch(individual, [item], actor["user_id"], at)
                        receipts.append({**item, "id": batch_id, "batch_no": f"SWB-{batch_id:06d}"})
                    return {"host_id": body.host_id, "batches": receipts}
                batch_id = repo.create_software_request_batch(batch, items, actor["user_id"], at)
            batch = repo.get_software_request_batch(batch_id, at)
            if batch is None:
                raise HTTPException(500, "승인 요청을 만들지 못했습니다.")
            return describe_batch(batch, authorization, at)
        except ConflictError as exc:
            if str(exc) == "centrally allowed":
                raise HTTPException(409, "선택한 항목 중 중앙에서 사전 허용한 소프트웨어가 있습니다.") from None
            if str(exc) == "overlapping request":
                raise HTTPException(409, "선택한 제품 중 진행 중인 요청이 있습니다.") from None
            if str(exc) == "already approved":
                raise HTTPException(409, "선택한 제품 중 유효한 승인이 있습니다.") from None
            raise HTTPException(409, "요청이 변경되었습니다. 새로고침 후 다시 시도하세요.") from None
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None

    @router.get("/software-request-batches", dependencies=[Depends(require_read)])
    def request_batches(role: str = Depends(approval_role), authorization: str | None = Header(None),
                        q: str = Query("", max_length=200), scope: str = Query("all"),
                        status: str | None = Query(None), host: str | None = Query(None, max_length=128),
                        security_impact: str | None = Query(None), sort: str | None = Query(None),
                        direction: str = Query("asc", pattern="^(asc|desc)$"),
                        mine: bool = False, assigned_to_me: bool = False,
                        page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=200)):
        if scope not in {"pending", "all", "assigned", "overdue"}:
            raise HTTPException(422, "조회 범위를 확인하세요.")
        if scope == "assigned" and role != "admin":
            raise HTTPException(403, "관리자 담당자 범위는 관리자만 조회할 수 있습니다.")
        if status is not None and status not in _STATUSES:
            raise HTTPException(422, "요청 상태를 확인하세요.")
        if security_impact is not None and security_impact not in _IMPACT_STATES:
            raise HTTPException(422, "보안 영향 상태를 확인하세요.")
        if sort is not None and sort not in _BATCH_SORTS:
            raise HTTPException(422, "정렬 기준을 확인하세요.")
        if assigned_to_me and role != "admin":
            raise HTTPException(403, "관리자 담당자 필터는 관리자만 사용할 수 있습니다.")
        if assigned_to_me and mine:
            raise HTTPException(422, "요청자 본인과 담당자 본인 필터는 함께 사용할 수 없습니다.")
        owner = None
        if role == "request" or mine:
            owner = _request_actor(accounts, authorization)["user_id"]
        assignee = _actor(accounts, authorization, "admin")["user_id"] if assigned_to_me else None
        cutoff = normalize_ts(clock()) if scope == "overdue" else None
        total, items = repo.list_software_request_batches(requester_id=owner, scope=scope, status=status,
            host_id=host, security_impact=security_impact, q=q.strip(), overdue_before=cutoff,
            assignee_id=assignee, sort=sort, direction=direction, offset=(page - 1) * page_size,
            limit=page_size)
        asset_book = asset_service.book()
        for item in items:
            enrich_batch(item, asset_book)
        return {"items": items, "total": total, "page": page, "page_size": page_size,
                "vulnerability_feeds": repo.vulnerability_feed_status()}

    @router.get("/software-request-batches/{batch_id}", dependencies=[Depends(require_read)])
    def request_batch_detail(batch_id: int, role: str = Depends(approval_role),
                             authorization: str | None = Header(None)):
        now = normalize_ts(clock())
        batch = repo.get_software_request_batch(batch_id, now)
        if batch is None:
            raise HTTPException(404, "승인 요청을 찾을 수 없습니다.")
        if role == "request":
            actor = _actor(accounts, authorization, "request")
            if batch["requester_id"] != actor["user_id"]:
                raise HTTPException(404, "승인 요청을 찾을 수 없습니다.")
        return describe_batch(batch, authorization, now)

    @router.post("/software-request-batches/{batch_id}/actions", dependencies=[Depends(require_read)])
    def request_batch_action(batch_id: int, body: BatchAction, role: str = Depends(approval_role),
                             authorization: str | None = Header(None)):
        now = normalize_ts(clock())
        with decision_errors(), decision_actor(authorization, role, body.action) as actor_id:
            revisions = {item.request_id: item.expected_revision for item in body.items}
            service.decide_batch(batch_id, body, revisions, actor_id, now)
            return describe_batch(repo.get_software_request_batch(batch_id, now), authorization, now)

    @router.get("/software-requests", dependencies=[Depends(require_read)])
    def requests(role: str = Depends(approval_role), authorization: str | None = Header(None),
                 status: str | None = Query(None), q: str = Query("", max_length=200),
                 scope: str | None = Query(None), pending: bool = False, mine: bool = False,
                 assigned_to_me: bool = False, unassigned: bool = False, overdue: bool = False,
                 sort: str | None = Query(None), direction: str = Query("asc", pattern="^(asc|desc)$"),
                 security_impact: str | None = Query(None),
                 page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=200)):
        if status == "pending":
            pending, status = True, None
        if scope is not None and scope != "pending":
            raise HTTPException(422, "요청 범위를 확인하세요.")
        if scope == "pending":
            pending = True
        if pending and status is not None:
            raise HTTPException(422, "대기 범위와 개별 상태는 함께 선택할 수 없습니다.")
        if status is not None and status not in _STATUSES:
            raise HTTPException(422, "요청 상태를 확인하세요.")
        if sort is not None and sort not in _REQUEST_SORTS:
            raise HTTPException(422, "정렬 기준을 확인하세요.")
        if security_impact is not None and security_impact not in {"confirmed", "needs_review", "not_affected",
                                                                    "no_observed_match", "not_assessed"}:
            raise HTTPException(422, "보안 영향 상태를 확인하세요.")
        if assigned_to_me and role != "admin":
            raise HTTPException(403, "관리자 담당자 필터는 관리자만 사용할 수 있습니다.")
        if assigned_to_me and mine:
            raise HTTPException(422, "요청자 본인과 담당자 본인 필터는 함께 사용할 수 없습니다.")
        owner = None
        if role == "request" or mine:
            actor = _request_actor(accounts, authorization)
            owner = actor["user_id"]
        assignee = None
        if assigned_to_me:
            assignee = _actor(accounts, authorization, "admin")["user_id"]
        cutoff = normalize_ts(clock()) if overdue else None
        total, items = repo.list_software_requests(requester_id=owner, status=status, q=q.strip(),
            unassigned=unassigned, overdue_before=cutoff, offset=(page - 1) * page_size, limit=page_size,
            assignee_id=assignee, pending=pending, sort=sort, direction=direction,
            security_impact=security_impact)
        return {"items": items, "total": total, "page": page, "page_size": page_size}

    @router.get("/software-requests/{request_id}", dependencies=[Depends(require_read)])
    def request_detail(request_id: int, role: str = Depends(approval_role), authorization: str | None = Header(None)):
        item = repo.get_software_request(request_id)
        if item is None:
            raise HTTPException(404, "요청을 찾을 수 없습니다.")
        if role == "request":
            actor = _actor(accounts, authorization, "request")
            if item["requester_id"] != actor["user_id"]:
                raise HTTPException(404, "요청을 찾을 수 없습니다.")
        return service.describe(item, approval_access(authorization), normalize_ts(clock()))

    @router.post("/software-requests/{request_id}/actions", dependencies=[Depends(require_read)])
    def request_action(request_id: int, body: RequestAction, role: str = Depends(approval_role),
                       authorization: str | None = Header(None)):
        now = normalize_ts(clock())
        with decision_errors(), decision_actor(authorization, role, body.action) as actor_id:
            service.decide_request(request_id, body, body.expected_revision, actor_id, now)
            return service.describe(repo.get_software_request(request_id), approval_access(authorization), now)

    return router
