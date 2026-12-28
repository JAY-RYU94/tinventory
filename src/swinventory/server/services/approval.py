"""신청을 받는 조건, 승인 전이, 현재 요청에서 선택할 수 있는 작업을 함께 계산한다."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Collection, Literal, Protocol, Sequence

from swinventory.server.audit import AuditedChange, Recorder
from swinventory.server.repo.approval import OPEN_STATUSES, REQUESTABLE_CATEGORIES, ApprovalTarget, NewBatch, SoftwareApprovalRepository
from swinventory.server.repo.errors import ADMIN_TOKEN_ACTOR_ID
from swinventory.server.timeutil import normalize_ts

ActionName = Literal["assign", "request_changes", "approve", "reject", "revoke_approval", "resubmit", "withdraw"]
_ACTION_STATES = {
    "assign": OPEN_STATUSES,
    "request_changes": ("submitted", "reviewing"),
    "approve": ("reviewing",),
    "reject": OPEN_STATUSES,
    "revoke_approval": ("approved",),
    "resubmit": ("needs_changes",),
    "withdraw": OPEN_STATUSES,
}
ADMIN_ACTIONS = frozenset(_ACTION_STATES) - {"resubmit", "withdraw"}
RENEWAL_WINDOW = timedelta(days=30)


class ApprovalError(Exception):
    """신청이나 결정을 받아들이지 않은 이유. 문구를 사용자에게 그대로 보여 준다."""


class RequestNotFound(ApprovalError):
    pass


class OutOfScope(ApprovalError):
    """신청자에게 허용하지 않은 서버다."""


class InvalidRequest(ApprovalError):
    """보낸 값을 고쳐야 한다."""


class DecisionConflict(ApprovalError):
    """값은 맞지만 지금 상태에서는 할 수 없다."""


class Action(Protocol):
    action: ActionName
    reason: str
    assignee_id: str | None
    due_at: str | None
    approval_until: str | None
    indefinite: bool
    purpose: str | None


@dataclass(frozen=True)
class ApprovalAccess:
    user_id: str | None
    can_decide: bool


def _timestamp(value: str | None, label: str, now: str) -> str:
    if not value:
        raise InvalidRequest(f"{label}을 입력하세요.")
    text = value.strip()
    if not (text.endswith(("Z", "z")) or "+" in text[10:] or "-" in text[10:]):
        raise InvalidRequest(f"{label}에는 시간대 오프셋을 포함하세요.")
    try:
        result = normalize_ts(text)
    except ValueError:
        raise InvalidRequest(f"{label}의 날짜와 시간을 확인하세요.") from None
    if result <= now:
        raise InvalidRequest(f"{label}은 현재 이후여야 합니다.")
    return result


_PRODUCT = ("source", "name", "arch")


def _on_host(item: dict) -> dict:
    """신청이 가리키는 서버의 제품."""
    [host] = item["hosts"]
    return {"host_id": host["host_id"], **{key: item[key] for key in _PRODUCT}}


def _approval_state(approval: dict, now: str) -> str:
    if approval["state"] == "revoked" or approval["ended_at"] is not None:
        return "revoked"
    if approval["valid_until"] is not None and approval["valid_until"] <= now:
        return "expired"
    return "active" if approval["valid_from"] <= now else "scheduled"


def renewal_open(approved_until: str, now: str) -> bool:
    """유효한 승인을 지금 갱신할 수 있는지. 만료가 멀면 아직 받지 않는다."""
    return approved_until <= normalize_ts(datetime.fromisoformat(now) + RENEWAL_WINDOW)


def with_renewals(rows: list[dict], now: str) -> list[dict]:
    """갱신을 신청할 수 있는 행인가. 서버 화면과 일괄 신청 화면이 같은 기준을 쓴다."""
    for row in rows:
        row["renewable"] = (row["approval_until"] is not None and renewal_open(row["approval_until"], now)
                            and row["category"] in REQUESTABLE_CATEGORIES and not row["centrally_allowed"])
    return rows


class SoftwareApprovalService:
    def __init__(self, repo: SoftwareApprovalRepository, *, allow_self_approval: bool):
        self._repo = repo
        self._allow_self_approval = allow_self_approval

    def submit(self, batches: Sequence[NewBatch], requester_id: str, now: str, record: Recorder) -> dict[int, NewBatch]:
        """신청 묶음들을 접수하고, 저장한 묶음을 번호와 함께 받은 순서대로 돌려준다. 신청할 수 없는 제품이 하나라도 있으면 아무것도 접수하지 않는다."""
        host_ids = {batch.host_id for batch in batches}
        if refusal := self._requester_refusal(host_ids, requester_id):
            raise refusal
        self._repo.lock_hosts(host_ids)  # 설치를 확인한 뒤 서버가 지워지면, 지운 서버의 신청이 열린 채 남는다
        chosen = [(batch.host_id, product) for batch in batches for product in batch.products]
        targets = self._repo.approval_targets([{"host_id": host_id, **product} for host_id, product in chosen], now)
        opened = self._repo.open_software_requests(host_ids, requester_id)
        stored = []
        for (host_id, product), target in zip(chosen, targets):
            refusal = self._product_refusal(target, now, product.get("version", ""))
            if refusal is None and (host_id, *(product[key] for key in _PRODUCT)) in opened:
                refusal = DecisionConflict("이미 진행 중인 신청이 있습니다. 결과를 기다리거나 그 신청을 철회한 뒤 다시 신청하세요.")
            if refusal:
                hostname = self._repo.hostnames([host_id]).get(host_id, host_id)
                raise type(refusal)(f"{product['name']} ({hostname}): {refusal}")
            # 버전은 신청할 때 무엇이 설치되어 있었는지 알려 주는 참고 값이다. 여러 버전이 함께 있으면 비운다.
            stored.append({**{key: product[key] for key in _PRODUCT}, "version": target.versions[0] if len(target.versions) == 1 else ""})
        products = iter(stored)
        batches = [NewBatch(batch.host_id, tuple(next(products) for _ in batch.products), batch.purpose) for batch in batches]
        batch_ids = self._repo.create_software_request_batches(batches, requester_id, now)
        record.many(AuditedChange("request.create", "software_request_batch", batch_id,
                                  after={"host_id": batch.host_id, "purpose": batch.purpose, "items": list(batch.products)})
                    for batch_id, batch in zip(batch_ids, batches))
        return dict(zip(batch_ids, batches))

    def _requester_refusal(self, host_ids: Collection[str], requester_id: str) -> ApprovalError | None:
        if requester_id == ADMIN_TOKEN_ACTOR_ID and not self._allow_self_approval:
            return DecisionConflict("본인 승인을 막아 두어, 신청한 사람을 알 수 없는 공용 관리자 토큰으로는 신청할 수 없습니다. 개인 계정으로 로그인해 신청하세요.")
        requester = self._repo.get_user(requester_id)
        if requester["role"] == "request" and (outside := sorted(set(host_ids) - set(self._repo.get_software_request_scope(requester_id)))):
            return OutOfScope(f"{outside[0]}: 요청 권한 범위에 포함된 서버만 신청할 수 있습니다. 관리자에게 범위 지정을 요청하세요.")
        return None

    def _self_approval(self, requester_id: str, actor_id: str | None) -> str | None:
        """본인 승인을 막아 두었으면, 이 사람이 승인할 수 없는 이유."""
        if self._allow_self_approval:
            return None
        if requester_id == ADMIN_TOKEN_ACTOR_ID:
            return "공용 관리자 토큰으로 낸 신청은 신청한 사람을 알 수 없어 승인할 수 없습니다. 반려한 뒤 개인 계정으로 다시 신청하게 하세요."
        if requester_id == actor_id:
            return "본인이 신청한 요청은 승인할 수 없습니다. 다른 관리자에게 승인을 요청하세요."
        return None

    @classmethod
    def _product_refusal(cls, target: ApprovalTarget, now: str, seen_version: str = "") -> ApprovalError | None:
        """seen_version 은 신청한 사람이 본 설치 버전이다. 그사이 바뀌었으면 받지 않는다."""
        if not target.installed or (seen_version and seen_version not in target.versions):
            return InvalidRequest("등록된 서버에 이 소프트웨어가 설치되어 있어야 합니다. 설치 목록을 새로고침한 뒤 다시 선택하세요.")
        if target.category not in REQUESTABLE_CATEGORIES:
            return InvalidRequest("OS 패키지와 개발 라이브러리·의존성은 사용 승인을 요청할 수 없습니다.")
        if target.centrally_allowed:
            return DecisionConflict("중앙에서 사전 허용한 소프트웨어입니다. 신청하지 않아도 사용할 수 있습니다.")
        if early := cls._too_early(target, now):
            return DecisionConflict(early)
        return None

    @staticmethod
    def _too_early(target: ApprovalTarget, now: str) -> str | None:
        if not target.approved:
            return None
        if target.approved_until is None:
            return "유효한 승인이 이미 있습니다."
        if not renewal_open(target.approved_until, now):
            return f"유효한 승인이 이미 있습니다. 만료 {RENEWAL_WINDOW.days}일 전부터 갱신할 수 있습니다."
        return None

    def _blocker(self, action: str, item: dict, target: ApprovalTarget, actor_id: str | None, now: str) -> str | None:
        """상태는 맞지만 지금 이 동작을 할 수 없는 이유."""
        if action == "approve":
            if refused := self._self_approval(item["requester_id"], actor_id):
                return refused
            if target.category != "business_app":
                return "승인하려면 제품을 업무용 앱으로 분류하세요."
            if not target.installed:
                return "승인하려면 요청한 서버에 해당 소프트웨어가 설치되어 있어야 합니다."
            if target.centrally_allowed:
                return "유효한 승인이 이미 있습니다."
            return self._too_early(target, now)
        if action == "revoke_approval" and not any(
            _approval_state(approval, now) in ("active", "scheduled") for approval in item["approvals"]
        ):
            return "현재 유효한 승인이 없습니다."
        if action == "resubmit":  # 기다리는 동안 상황이 바뀌었을 수 있어 새 신청과 같은 조건을 다시 본다
            refusal = self._requester_refusal([_on_host(item)["host_id"]], item["requester_id"]) or self._product_refusal(target, now)
            return str(refusal) if refusal else None
        return None

    def host_summary(self, host_id: str, now: str, *, requester_id: str | None, include_request_state: bool) -> list[dict]:
        """서버에 설치된 소프트웨어의 승인·보안 상태. 신청 상태는 볼 수 있는 사람에게만 넣는다."""
        rows = self._repo.host_software_summary(host_id, now, requester_id=requester_id, include_request_state=include_request_state)
        return with_renewals(rows, now)

    def describe(self, item: dict, access: ApprovalAccess, now: str) -> dict:
        return self.describe_all([item], access, now)[0]

    def describe_all(self, items: list[dict], access: ApprovalAccess, now: str) -> list[dict]:
        targets = self._repo.approval_targets([_on_host(item) for item in items], now)
        return [self._described(item, target, access, now) for item, target in zip(items, targets)]

    def _described(self, item: dict, target: ApprovalTarget, access: ApprovalAccess, now: str) -> dict:
        allowed: list[str] = []
        blocked: dict[str, str] = {}
        for action, states in _ACTION_STATES.items():
            authorized = (access.can_decide if action in ADMIN_ACTIONS
                          else access.user_id == item["requester_id"])
            if not authorized or item["status"] not in states:
                continue
            reason = self._blocker(action, item, target, access.user_id, now)
            if reason:
                blocked[action] = reason
            else:
                allowed.append(action)
        return {
            **item, "allowed_actions": allowed, "blocked_actions": blocked,
            "approvals": [{**approval, "effective_state": _approval_state(approval, now)} for approval in item["approvals"]],
            "current_installed": target.installed, "centrally_allowed": target.centrally_allowed,
            "approval_status": "active" if target.centrally_allowed or target.approved else "not_active",
            "current_approval_until": target.approved_until,
        }

    def _plan(self, item: dict, command: Action, expected_revision: int, actor_id: str, now: str) -> dict:
        action, reason = command.action, command.reason.strip()
        if action not in ADMIN_ACTIONS and item["requester_id"] != actor_id:
            raise RequestNotFound("요청을 찾을 수 없습니다.")
        if item["revision"] != expected_revision:
            raise DecisionConflict("요청이 변경되었습니다. 새로고침 후 다시 시도하세요.")
        if item["status"] not in _ACTION_STATES[action]:
            raise DecisionConflict("현재 요청 상태에서 해당 작업을 할 수 없습니다.")
        [target] = self._repo.approval_targets([_on_host(item)], now)
        if blocked := self._blocker(action, item, target, actor_id, now):
            raise DecisionConflict(blocked)

        values: dict = {}
        detail: dict = {}
        approval = None
        if action == "assign":
            if not command.assignee_id:
                raise DecisionConflict("담당자를 선택하세요.")
            assignee = self._repo.get_user(command.assignee_id)
            if not assignee or not assignee["active"] or assignee["role"] != "admin":
                raise InvalidRequest("활성 관리자 계정을 선택하세요.")
            due = _timestamp(command.due_at, "처리 기한", now)
            values.update(assignee_id=command.assignee_id, due_at=due)
            if item["status"] != "needs_changes":  # 보완을 기다리는 신청은 신청자가 다시 내야 검토를 이어 간다
                values["status"] = "reviewing"
            detail.update(assignee=assignee["username"], due_at=due)
        elif action == "resubmit":
            if not command.purpose:
                raise DecisionConflict("요청 사유를 입력하세요.")
            values.update(status="submitted", purpose=command.purpose, decision_reason="")
            detail.update(purpose=command.purpose)
            if item["due_at"] and item["due_at"] <= now:  # 보완을 기다리는 동안 지난 기한이다. 담당자가 다시 정한다
                values["due_at"] = detail["due_at"] = None
        elif action == "withdraw":
            values.update(status="withdrawn", decision_reason=reason or "요청자가 철회")
        else:
            if not reason:
                raise DecisionConflict("처리 사유를 입력하세요.")
            values["decision_reason"] = reason
            if action == "approve":
                until = None if command.indefinite else _timestamp(command.approval_until, "승인 유효 기한", now)
                starts = target.approved_until or now  # 갱신은 지금 승인에 이어서 시작한다
                if until is not None and until <= starts:
                    raise InvalidRequest("승인 유효 기한은 지금 승인이 끝나는 시각보다 뒤여야 합니다.")
                values.update(status="approved", approval_until=until)
                approval = dict(request_id=item["id"], **_on_host(item), version=item["version"], state="active", valid_from=starts,
                                valid_until=until, decided_by=actor_id, reason=reason, ended_at=None, end_reason="")
                detail.update(approval_from=starts, approval_until=until, indefinite=command.indefinite, host_ids=[approval["host_id"]])
                if item["requester_id"] == actor_id:
                    detail["self_approved"] = True
            elif action == "request_changes":
                values["status"] = "needs_changes"
            elif action == "reject":
                values["status"] = "rejected"

        return {"request_id": item["id"], "expected_revision": expected_revision, "values": values,
                "action": action, "reason": reason, "detail": detail, "approvals": [approval] if approval else [],
                "revoke_approvals": action == "revoke_approval"}

    @staticmethod
    def _record(record: Recorder, item: dict, plan: dict) -> None:
        """신청 하나의 처리 결과. 부르는 쪽이 연 트랜잭션 안에서 남긴다."""
        product = {k: item[k] for k in (*_PRODUCT, "version")}
        reason = {"reason": plan["reason"]} if plan["reason"] else {}
        record(f"request.{plan['action']}", "software_request", item["id"], before={**product, "status": item["status"]},
               after={**product, "status": plan["values"].get("status", item["status"]), **plan["detail"], **reason})

    def decide_request(self, request_id: int, command: Action, expected_revision: int, actor_id: str, now: str, record: Recorder) -> None:
        item = self._repo.get_software_request(request_id)
        if item is None:
            raise RequestNotFound("요청을 찾을 수 없습니다.")
        self._decide(item["batch_id"], [(item, expected_revision)], command, actor_id, now, record)

    def decide_batch(self, batch_id: int, command: Action, revisions: dict[int, int], actor_id: str, now: str, record: Recorder) -> None:
        batch = self._repo.get_software_request_batch(batch_id)
        if batch is None or (command.action not in ADMIN_ACTIONS and batch["requester_id"] != actor_id):
            raise RequestNotFound("승인 요청을 찾을 수 없습니다.")
        children = {item["id"]: item for item in batch["items"]}
        if not revisions.keys() <= children.keys():
            raise RequestNotFound("승인 요청에 포함된 항목을 찾을 수 없습니다.")
        self._decide(batch_id, [(children[request_id], revision) for request_id, revision in revisions.items()], command, actor_id, now, record)

    def _decide(self, batch_id: int, selected: list[tuple[dict, int]], command: Action, actor_id: str, now: str, record: Recorder) -> None:
        if command.action == "approve":
            twice = [key for key, count in Counter(tuple(_on_host(item).values()) for item, _ in selected).items() if count > 1]
            if twice:
                raise DecisionConflict(f"{twice[0][2]}: 같은 제품의 신청이 둘 이상 선택되었습니다. 하나만 승인하고 나머지는 반려하세요.")
        self._apply(batch_id, selected, command, actor_id, now, record)
        if command.action == "revoke_approval":
            # 같은 제품의 사용을 계속 허용하는 다른 승인도 취소한다. 남겨 두면 취소한 사용이 그대로이거나 갱신이 시작할 때 되살아난다.
            others = dict.fromkeys(other for item, _ in selected for approval in item["approvals"][-1:]
                                   for other in self._repo.other_approvals(approval, now))
            for request_id in others:
                other = self._repo.get_software_request(request_id)
                self._apply(other["batch_id"], [(other, other["revision"])], command, actor_id, now, record)

    def _apply(self, batch_id: int, selected: list[tuple[dict, int]], command: Action, actor_id: str, now: str, record: Recorder) -> None:
        plans = [self._plan(item, command, revision, actor_id, now) for item, revision in selected]
        self._repo.update_software_request_batch(batch_id, plans, actor_id, now)
        for (item, _), plan in zip(selected, plans):
            self._record(record, item, plan)
