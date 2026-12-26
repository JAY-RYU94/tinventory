"""업무용 애플리케이션 분류와 조직 내 사용 승인 요청 API."""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime
from typing import Callable, Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from swinventory.server.accounts import Accounts
from swinventory.server.api.models import has_control
from swinventory.server.api.params import DbInt
from swinventory.server.assetview import AssetBook
from swinventory.server.audit import Recorder
from swinventory.server.auth import Access
from swinventory.server.impact import IMPACTS
from swinventory.server.inventory import Inventory
from swinventory.server.repo.approval import PreapprovalSort, ProductSort, SoftwareApprovalRepository
from swinventory.server.repo.base import ADMIN_TOKEN_ACTOR_ID, ConflictError, DeadlockError, retry_once_on
from swinventory.server.repo.software import Direction
from swinventory.server.services.approval import (ADMIN_ACTIONS, ActionName, ApprovalAccess, ApprovalError, DecisionConflict,
                                                 InvalidRequest, OutOfScope, RequestNotFound, SoftwareApprovalService)
from swinventory.server.timeutil import normalize_ts

_CATEGORIES = {"business_app", "os_package", "development_dependency", "needs_review"}
_STATUSES = {"submitted", "reviewing", "needs_changes", "approved", "rejected", "withdrawn"}
_REQUEST_SORTS = {"product", "status", "security", "targets", "requester", "assignee", "due", "request_no"}
_BATCH_SORTS = {"host", "requester", "status", "due", "batch_no"}
_REFUSAL_STATUS = {RequestNotFound: 404, OutOfScope: 403, DecisionConflict: 409, InvalidRequest: 422}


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
    expected_revision: DbInt | None = None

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
    version: str = Field(max_length=256)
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
        if len(self.source) < 1 or len(self.name) < 1 or len(self.version) < 1:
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
        if self.purpose is not None and len(self.purpose) < 5:
            raise ValueError("요청 사유는 5자 이상 입력하세요.")
        return self


class RequestAction(ActionInput):
    expected_revision: DbInt


class BatchItem(Input):
    source: str = Field(max_length=64)
    name: str = Field(max_length=512)
    arch: str = Field(max_length=32)
    version: str = Field(max_length=256)

    @field_validator("source", "name", "arch", "version")
    @classmethod
    def clean_product_text(cls, value: str) -> str:
        value = value.strip()
        if has_control(value):
            raise ValueError("제어문자를 사용할 수 없습니다.")
        return value

    @field_validator("source", "name", "version")
    @classmethod
    def nonblank_key(cls, value: str) -> str:
        if not value:
            raise ValueError("제품 식별값을 확인하세요.")
        return value


class RequestBatchItem(BatchItem):
    purpose: str | None = Field(default=None, max_length=2000)

    @field_validator("purpose")
    @classmethod
    def validate_item_purpose(cls, value: str | None) -> str | None:
        if value is not None and (has_control(value.strip()) or len(value.strip()) < 5):
            raise ValueError("개별 요청 사유는 5자 이상 입력하세요.")
        return value.strip() if value is not None else None


class NewBatch(Input):
    host_id: str = Field(max_length=128)
    mode: Literal["grouped", "individual"] = "grouped"
    items: list[RequestBatchItem] = Field(min_length=1, max_length=100)
    purpose: str = Field(max_length=2000)

    @field_validator("host_id")
    @classmethod
    def clean_host_id(cls, value: str) -> str:
        value = value.strip()
        if not value or has_control(value):
            raise ValueError("호스트를 확인하세요.")
        return value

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

    @model_validator(mode="after")
    def unique_items(self):
        if self.mode == "grouped" and any(item.purpose is not None for item in self.items):
            raise ValueError("묶음 요청에는 공통 사유를 입력하세요.")
        keys = [(item.source, item.name, item.arch, item.version) for item in self.items]
        if len(set(keys)) != len(keys):
            raise ValueError("중복 소프트웨어 항목이 있습니다.")
        return self


class BatchActionItem(Input):
    request_id: DbInt
    expected_revision: DbInt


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
    raise HTTPException(403, "담당자 개인 계정 또는 관리자 권한이 필요합니다.")


def _conflict_message(error: ConflictError) -> str:
    message = str(error)
    if message == "exact installed business application changed":
        return "승인하려면 제품을 업무용 앱으로 분류하고, 같은 버전이 호스트에 설치되어 있어야 합니다."
    if message == "exact software approval already exists":
        return "유효한 승인이 이미 있습니다."
    if message == "batch approval scope changed":
        return "요청 항목의 호스트 범위가 바뀌어 처리할 수 없습니다."
    return "요청이 변경되었습니다. 새로고침 후 다시 시도하세요."


def build_router(repo: SoftwareApprovalRepository, accounts: Accounts, access: Access, clock: Callable[[], datetime],
                 *, allow_self_approval: bool) -> APIRouter:
    router = APIRouter(prefix="/v1")
    read, admin = [Depends(access.read)], [Depends(access.admin)]
    service = SoftwareApprovalService(repo, allow_self_approval=allow_self_approval)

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
    def refusals():
        try:
            yield
        except ApprovalError as exc:
            raise HTTPException(_REFUSAL_STATUS[type(exc)], str(exc)) from None
        except ConflictError as exc:
            raise HTTPException(409, _conflict_message(exc)) from None

    @contextmanager
    def submission(authorization: str | None, at: str):
        """신청하는 사람. 이 안에서 접수한 신청은 모두 저장되거나 모두 취소된다."""
        with refusals(), repo.auth_lock():
            actor_id = _request_actor(accounts, authorization)["user_id"]
            if actor_id == ADMIN_TOKEN_ACTOR_ID:
                accounts.ensure_admin_token_actor(at)
            yield actor_id

    def enrich_batch(batch: dict, book: AssetBook) -> dict:
        host = batch.get("host")
        if host and host.get("host_id"):
            view = book.host_view(host["host_id"])
            host.update({key: view[key] for key in ("asset_id", "asset_no", "primary_owner", "secondary_owner")})
        return batch

    def describe_batch(batch: dict, seen: Inventory, authorization: str | None, now: str) -> dict:
        viewer = approval_access(authorization)
        batch["items"] = [service.describe(item, viewer, now) for item in batch["items"]]
        return enrich_batch(batch, seen.assets.book())

    def visible(found: dict | None, role: str, authorization: str | None) -> dict:
        """담당자는 본인의 신청만 본다. 남의 것과 할당이 풀린 서버의 것은 없는 것과 같다."""
        if found is None or (role == "request" and found["requester_id"] != _actor(accounts, authorization, "request")["user_id"]):
            raise HTTPException(404, "신청을 찾을 수 없습니다. 목록에서 다시 고르세요.")
        return found

    def approval_role(role: str = Depends(access.caller_role)) -> str:
        if role not in {"admin", "request"}:
            raise HTTPException(403, "요청 권한 또는 관리자 권한이 필요합니다.")
        return role

    approval_role.required_role = "request"  # 관리자는 상위 권한으로 허용되며 조회 역할은 차단된다.
    approver = [Depends(approval_role)]

    @router.get("/software-products")
    def products(q: str = Query("", max_length=200), category: str | None = Query(None),
                 sort: ProductSort = "name", direction: Direction = "asc",
                 page: DbInt = 1, page_size: int = Query(50, ge=1, le=200), seen: Inventory = Depends(access.inventory)):
        if category is not None and category not in _CATEGORIES:
            raise HTTPException(422, "분류값을 확인하세요.")
        total, items = seen.repo.list_software_products(q.strip(), category, sort=sort, direction=direction,
                                                   offset=(page - 1) * page_size, limit=page_size)
        if seen.narrowed:  # 분류한 관리자와 그가 적은 근거는 전체를 보는 사람만 본다
            items = [{**item, "updated_by": None, "classification_evidence": ""} for item in items]
        return {"items": items, "total": total, "page": page, "page_size": page_size}

    @router.get("/hosts/{host_id:path}/software-summary")
    def host_software_summary(host_id: str, role: str = Depends(access.caller_role), seen: Inventory = Depends(access.inventory),
                              authorization: str | None = Header(None)):
        host = seen.repo.get_host(host_id)
        if host is None:
            raise HTTPException(404, "호스트를 찾을 수 없습니다.")
        include_request_state = role in {"admin", "request"}
        requester_id = None
        if role == "request":
            requester_id = _actor(accounts, authorization, "request")["user_id"]
        items = service.host_summary(host_id, normalize_ts(clock()), requester_id=requester_id,
                                     include_request_state=include_request_state)
        return {"host_id": host_id, "last_seen": host.last_seen, "items": items}

    @router.get("/software-products/classification", dependencies=read)
    def classification(source: str = Query(min_length=1, max_length=64), name: str = Query(min_length=1, max_length=512),
                       arch: str = Query("", max_length=32)):
        """관리자가 저장한 분류. 분류한 적이 없으면 null 이다. 고쳐 저장할 때 revision 을 expected_revision 으로 돌려보낸다."""
        return repo.get_software_classification(source, name, arch)

    @router.get("/software-classification-history", dependencies=read)
    def classification_history(source: str = Query(min_length=1, max_length=64),
                               name: str = Query(min_length=1, max_length=512), arch: str = Query("", max_length=32)):
        return repo.software_classification_history(source, name, arch)

    @router.get("/software-preapprovals", dependencies=read)
    def preapprovals(q: str = Query("", max_length=200), sort: PreapprovalSort = "name", direction: Direction = "asc",
                     page: DbInt = 1, page_size: int = Query(50, ge=1, le=200)):
        total, items = repo.list_software_preapprovals(q.strip(), sort=sort, direction=direction,
                                                       offset=(page - 1) * page_size, limit=page_size)
        return {"items": items, "total": total, "page": page, "page_size": page_size}

    @router.post("/software-preapprovals", status_code=201, dependencies=admin)
    def register_preapproval(body: BatchItem, authorization: str | None = Header(None), record: Recorder = Depends(access.audited)):
        try:
            with accounts.admin(_bearer(authorization)):
                actor = _actor(accounts, authorization, "admin")
                rule_id = repo.register_software_preapproval(body.model_dump(), actor["user_id"], normalize_ts(clock()))
                record("preapproval.create", "preapproval", rule_id, after=body.model_dump())
            return {"id": rule_id}
        except ConflictError:
            raise HTTPException(409, "이미 중앙 허용 목록에 등록된 소프트웨어입니다.") from None

    @router.delete("/software-preapprovals/{rule_id}", dependencies=admin)
    def revoke_preapproval(rule_id: DbInt, authorization: str | None = Header(None), record: Recorder = Depends(access.audited)):
        with accounts.admin(_bearer(authorization)):
            actor = _actor(accounts, authorization, "admin")
            rule = repo.revoke_software_preapproval(rule_id, actor["user_id"], normalize_ts(clock()))
            if rule is None:
                raise HTTPException(404, "유효한 중앙 허용 항목을 찾을 수 없습니다.")
            record("preapproval.revoke", "preapproval", rule_id, before=rule)
        return {"id": rule_id}

    @router.put("/software-products/classification", dependencies=admin)
    def classify(body: Classification, authorization: str | None = Header(None), record: Recorder = Depends(access.audited)):
        if body.category not in _CATEGORIES:
            raise HTTPException(422, "분류값을 확인하세요.")
        if not body.evidence:
            raise HTTPException(422, "분류 근거를 입력하세요.")
        values = {k: getattr(body, k) for k in ("category", "product_name", "publisher", "evidence")}
        try:
            with accounts.admin(_bearer(authorization)):
                actor = _actor(accounts, authorization, "admin")
                previous = repo.get_software_classification(body.source, body.name, body.arch)
                if previous and previous["revision"] != body.expected_revision and values.items() <= previous.items():
                    return previous    # 답만 잃고 다시 보낸 것이다
                saved = repo.set_software_classification(body.source, body.name, body.arch, values,
                    actor["user_id"], normalize_ts(clock()), body.expected_revision)
                record("software.classify", "software", f"{body.source}/{body.name}/{body.arch}", before={k: previous[k] for k in values} if previous else {}, after=values)
                return saved
        except KeyError:
            raise HTTPException(404, "설치 인벤토리에서 소프트웨어를 찾을 수 없습니다.") from None
        except ConflictError:
            raise HTTPException(409, "분류가 다른 관리자로부터 변경되었습니다. 최신 값을 다시 불러오세요.") from None

    @router.get("/software-request-scopes/me", dependencies=approver)
    def my_scope(authorization: str | None = Header(None)):
        actor = _request_actor(accounts, authorization)
        if actor["user_role"] == "admin":
            return {"user_id": actor["user_id"], "all_hosts": True, "host_ids": []}
        return {"user_id": actor["user_id"], "host_ids": repo.get_software_request_scope(actor["user_id"])}

    @router.get("/software-request-scopes/{user_id}", dependencies=admin)
    def get_scope(user_id: str):
        user = repo.get_user(user_id)
        if not user or user["role"] != "request":
            raise HTTPException(404, "요청 권한이 있는 사용자를 찾을 수 없습니다.")
        return {"user_id": user_id, "host_ids": repo.get_software_request_scope(user_id)}

    @router.put("/software-request-scopes/{user_id}", dependencies=admin)
    @retry_once_on(DeadlockError)
    def set_scope(user_id: str, body: dict, authorization: str | None = Header(None), record: Recorder = Depends(access.audited)):
        """host_ids 로 범위를 통째로 바꾼다. 앞서 읽은 범위를 expected_host_ids 로 함께 보내면, 그사이 바뀐 범위는 덮지 않고 409 로 답한다."""
        host_ids, expected = body.get("host_ids"), body.get("expected_host_ids")
        if not body.keys() <= {"host_ids", "expected_host_ids"} or not isinstance(host_ids, list) or len(host_ids) > 1000:
            raise HTTPException(422, "host_ids 배열을 입력하세요.")
        if any(not isinstance(h, str) or not h or len(h) > 128 or has_control(h) for h in host_ids) or len(set(host_ids)) != len(host_ids):
            raise HTTPException(422, "대상 호스트를 확인하세요.")
        if expected is not None and not (isinstance(expected, list) and all(isinstance(h, str) for h in expected)):
            raise HTTPException(422, "expected_host_ids 에는 앞서 읽은 host_ids 배열을 그대로 보내세요.")
        for host_id in host_ids:
            if repo.get_host(host_id) is None:
                raise HTTPException(422, f"등록된 호스트가 아닙니다: {host_id}")
        with accounts.admin(_bearer(authorization)):
            actor = _actor(accounts, authorization, "admin")
            user = repo.get_user(user_id)
            if not user or user["role"] != "request":
                raise HTTPException(404, "요청 권한이 있는 사용자를 찾을 수 없습니다.")
            previous = repo.get_software_request_scope(user_id)
            if expected is not None and set(previous) not in (set(expected), set(host_ids)):    # 이미 host_ids 와 같으면 답만 잃고 다시 보낸 것이다
                raise HTTPException(409, "저장하지 않았습니다. 그사이 다른 관리자가 이 사용자의 호스트 범위를 바꿨습니다. 지금 범위를 확인하고 다시 저장하세요.")
            repo.replace_software_request_scope(user_id, host_ids, actor["user_id"], normalize_ts(clock()))
            record("request_scope.update", "user", user_id, before={"host_ids": sorted(previous)}, after={"host_ids": sorted(host_ids)})
        return {"user_id": user_id, "host_ids": sorted(host_ids)}

    @router.get("/software-request-scopes/{user_id}/history", dependencies=admin)
    def scope_history(user_id: str):
        user = repo.get_user(user_id)
        if not user or user["role"] != "request":
            raise HTTPException(404, "요청 권한이 있는 사용자를 찾을 수 없습니다.")
        return repo.software_request_scope_history(user_id)

    @router.post("/software-requests", status_code=201, dependencies=approver)
    @retry_once_on(DeadlockError)
    def create_request(body: NewRequest, authorization: str | None = Header(None), record: Recorder = Depends(access.audited)):
        """제품 하나를 여러 서버에서 쓰겠다고 신청한다. 결정은 서버마다 따로 하므로 서버마다 신청이 하나씩 생긴다."""
        at = normalize_ts(clock())
        product = body.model_dump(include={"source", "name", "arch", "version"})
        with submission(authorization, at) as actor_id:
            batch_ids = [service.submit(host_id, [product], body.purpose, actor_id, at, record) for host_id in body.host_ids]
        viewer = approval_access(authorization)
        return {"requests": [service.describe(item, viewer, at) for batch_id in batch_ids
                             for item in repo.get_software_request_batch(batch_id)["items"]]}

    @router.post("/software-request-batches", status_code=201, dependencies=approver)
    @retry_once_on(DeadlockError)
    def create_request_batch(body: NewBatch, authorization: str | None = Header(None), seen: Inventory = Depends(access.inventory),
                             record: Recorder = Depends(access.audited)):
        at = normalize_ts(clock())
        items = [item.model_dump(exclude={"purpose"}) for item in body.items]
        if body.mode == "individual":
            with submission(authorization, at) as actor_id:
                batch_ids = [service.submit(body.host_id, [item], selected.purpose or body.purpose, actor_id, at, record)
                             for selected, item in zip(body.items, items)]
            return {"host_id": body.host_id, "batches": [{**item, "id": batch_id, "batch_no": f"SWB-{batch_id:06d}"}
                                                         for item, batch_id in zip(items, batch_ids)]}
        with submission(authorization, at) as actor_id:
            batch_id = service.submit(body.host_id, items, body.purpose, actor_id, at, record)
        return describe_batch(seen.repo.get_software_request_batch(batch_id), seen, authorization, at)

    @router.get("/software-request-batches")
    def request_batches(role: str = Depends(approval_role), authorization: str | None = Header(None), seen: Inventory = Depends(access.inventory),
                        q: str = Query("", max_length=200), scope: str = Query("all"),
                        status: str | None = Query(None), host: str | None = Query(None, max_length=128),
                        security_impact: str | None = Query(None), sort: str | None = Query(None),
                        direction: str = Query("asc", pattern="^(asc|desc)$"),
                        mine: bool = False, assigned_to_me: bool = False,
                        page: DbInt = 1, page_size: int = Query(50, ge=1, le=200)):
        if scope not in {"pending", "all", "assigned", "overdue"}:
            raise HTTPException(422, "조회 범위를 확인하세요.")
        if scope == "assigned" and role != "admin":
            raise HTTPException(403, "관리자 담당자 범위는 관리자만 조회할 수 있습니다.")
        if status is not None and status not in _STATUSES:
            raise HTTPException(422, "요청 상태를 확인하세요.")
        if security_impact is not None and security_impact not in IMPACTS:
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
        total, items = seen.repo.list_software_request_batches(requester_id=owner, scope=scope, status=status,
            host_id=host, security_impact=security_impact, q=q.strip(), overdue_before=cutoff,
            assignee_id=assignee, sort=sort, direction=direction, offset=(page - 1) * page_size,
            limit=page_size)
        book = seen.assets.book()
        for item in items:
            enrich_batch(item, book)
        return {"items": items, "total": total, "page": page, "page_size": page_size}

    @router.get("/software-request-batches/{batch_id}")
    def request_batch_detail(batch_id: DbInt, role: str = Depends(approval_role), seen: Inventory = Depends(access.inventory),
                             authorization: str | None = Header(None)):
        batch = visible(seen.repo.get_software_request_batch(batch_id), role, authorization)
        return describe_batch(batch, seen, authorization, normalize_ts(clock()))

    @router.post("/software-request-batches/{batch_id}/actions")
    @retry_once_on(DeadlockError)
    def request_batch_action(batch_id: DbInt, body: BatchAction, role: str = Depends(approval_role), seen: Inventory = Depends(access.inventory),
                             authorization: str | None = Header(None), record: Recorder = Depends(access.audited)):
        now = normalize_ts(clock())
        with refusals(), decision_actor(authorization, role, body.action) as actor_id:
            visible(seen.repo.get_software_request_batch(batch_id), role, authorization)
            revisions = {item.request_id: item.expected_revision for item in body.items}
            service.decide_batch(batch_id, body, revisions, actor_id, now, record)
            return describe_batch(seen.repo.get_software_request_batch(batch_id), seen, authorization, now)

    @router.get("/software-requests")
    def requests(role: str = Depends(approval_role), authorization: str | None = Header(None), seen: Inventory = Depends(access.inventory),
                 status: str | None = Query(None), q: str = Query("", max_length=200),
                 scope: str | None = Query(None), pending: bool = False, mine: bool = False,
                 assigned_to_me: bool = False, unassigned: bool = False, overdue: bool = False,
                 sort: str | None = Query(None), direction: str = Query("asc", pattern="^(asc|desc)$"),
                 security_impact: str | None = Query(None),
                 page: DbInt = 1, page_size: int = Query(50, ge=1, le=200)):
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
        if security_impact is not None and security_impact not in IMPACTS:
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
        total, items = seen.repo.list_software_requests(requester_id=owner, status=status, q=q.strip(),
            unassigned=unassigned, overdue_before=cutoff, offset=(page - 1) * page_size, limit=page_size,
            assignee_id=assignee, pending=pending, sort=sort, direction=direction,
            security_impact=security_impact)
        return {"items": items, "total": total, "page": page, "page_size": page_size}

    @router.get("/software-requests/{request_id}")
    def request_detail(request_id: DbInt, role: str = Depends(approval_role), seen: Inventory = Depends(access.inventory),
                       authorization: str | None = Header(None)):
        item = visible(seen.repo.get_software_request(request_id), role, authorization)
        return service.describe(item, approval_access(authorization), normalize_ts(clock()))

    @router.post("/software-requests/{request_id}/actions")
    @retry_once_on(DeadlockError)
    def request_action(request_id: DbInt, body: RequestAction, role: str = Depends(approval_role), seen: Inventory = Depends(access.inventory),
                       authorization: str | None = Header(None), record: Recorder = Depends(access.audited)):
        now = normalize_ts(clock())
        with refusals(), decision_actor(authorization, role, body.action) as actor_id:
            visible(seen.repo.get_software_request(request_id), role, authorization)
            service.decide_request(request_id, body, body.expected_revision, actor_id, now, record)
            return service.describe(repo.get_software_request(request_id), approval_access(authorization), now)

    return router
