"""사용 승인 전이와 현재 요청에서 선택할 수 있는 작업을 함께 계산한다."""
from __future__ import annotations

from dataclasses import dataclass
from itertools import batched
from typing import Literal, Protocol

from swinventory.server.repo.approval import SoftwareApprovalRepository
from swinventory.server.timeutil import normalize_ts

ActionName = Literal["assign", "request_changes", "approve", "reject", "revoke_approval", "resubmit", "withdraw"]
_PENDING = {"submitted", "reviewing", "needs_changes"}
_ACTION_STATES = {
    "assign": _PENDING,
    "request_changes": {"submitted", "reviewing"},
    "approve": {"reviewing"},
    "reject": _PENDING,
    "revoke_approval": {"approved"},
    "resubmit": {"needs_changes"},
    "withdraw": _PENDING,
}
ADMIN_ACTIONS = frozenset(_ACTION_STATES) - {"resubmit", "withdraw"}
_REQUESTABLE_CATEGORIES = {"business_app", "needs_review"}


class DecisionConflict(RuntimeError):
    pass


class RequestNotFound(LookupError):
    pass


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
        raise ValueError(f"{label}을 입력하세요.")
    text = value.strip()
    if not (text.endswith(("Z", "z")) or "+" in text[10:] or "-" in text[10:]):
        raise ValueError(f"{label}에는 시간대 오프셋을 포함하세요.")
    try:
        result = normalize_ts(text)
    except ValueError:
        raise ValueError(f"{label}의 날짜와 시간을 확인하세요.") from None
    if result <= now:
        raise ValueError(f"{label}은 현재 이후여야 합니다.")
    return result


def _approval_state(approval: dict, now: str) -> str:
    if approval["state"] == "revoked" or approval["ended_at"] is not None:
        return "revoked"
    if approval["valid_until"] is not None and approval["valid_until"] < now:
        return "expired"
    return "active" if approval["valid_from"] <= now else "not_active"


class SoftwareApprovalService:
    def __init__(self, repo: SoftwareApprovalRepository):
        self._repo = repo

    def submit_installations(self, by_host: dict[str, list[dict]], purpose: str, actor_id: str, at: str) -> list[dict]:
        """호출자의 권한 잠금과 트랜잭션 안에서 기존 호스트별 신청·검증 경로를 사용한다."""
        receipts = []
        for host_id, items in by_host.items():
            batch = {"host_id": host_id, "purpose": purpose}
            for group in batched(items, 100):
                batch_id = self._repo.create_software_request_batch(batch, list(group), actor_id, at)
                receipts.append({"host_id": host_id, "id": batch_id, "batch_no": f"SWB-{batch_id:06d}",
                                 "item_count": len(group)})
        return receipts

    def submission_product(self, source: str, name: str, arch: str, version: str, host_ids: list[str]) -> dict | None:
        classification = self._repo.get_software_classification(source, name, arch)
        if classification and classification["category"] not in _REQUESTABLE_CATEGORIES:
            raise ValueError("OS 패키지와 개발 라이브러리·의존성은 사용 승인을 요청할 수 없습니다.")
        if not self._repo.software_product_installed(source, name, arch, version, host_ids):
            raise ValueError("선택한 모든 호스트에 지정 버전이 설치되어 있어야 합니다.")
        return classification

    def _blocker(self, action: str, item: dict, now: str) -> str | None:
        if action == "approve":
            hosts = {host["host_id"] for host in item["hosts"]}
            target = self._repo.approval_target(item, hosts, now)
            if not target.business_app:
                return "승인하려면 제품을 업무용 앱으로 분류하세요."
            if not target.installed:
                return "승인하려면 요청한 모든 호스트에 해당 소프트웨어가 설치되어 있어야 합니다."
            if target.already_approved:
                return "유효한 승인이 이미 있습니다."
        if action == "revoke_approval" and not any(
            _approval_state(approval, now) == "active" for approval in item["approvals"]
        ):
            return "현재 유효한 승인이 없습니다."
        return None

    def describe(self, item: dict, access: ApprovalAccess, now: str) -> dict:
        allowed: list[str] = []
        blocked: dict[str, str] = {}
        for action, states in _ACTION_STATES.items():
            authorized = (access.can_decide if action in ADMIN_ACTIONS
                          else access.user_id == item["requester_id"])
            if not authorized or item["status"] not in states:
                continue
            reason = self._blocker(action, item, now)
            if reason:
                blocked[action] = reason
            else:
                allowed.append(action)
        return {**item, "allowed_actions": allowed, "blocked_actions": blocked, "approvals": [
            {**approval, "effective_state": _approval_state(approval, now)}
            for approval in item["approvals"]
        ]}

    def _plan(self, item: dict, command: Action, expected_revision: int, actor_id: str, now: str) -> dict:
        action, reason = command.action, command.reason.strip()
        if action not in ADMIN_ACTIONS and item["requester_id"] != actor_id:
            raise RequestNotFound("요청을 찾을 수 없습니다.")
        if item["revision"] != expected_revision:
            raise DecisionConflict("요청이 변경되었습니다. 새로고침 후 다시 시도하세요.")
        if item["status"] not in _ACTION_STATES[action]:
            raise DecisionConflict("현재 요청 상태에서 해당 작업을 할 수 없습니다.")
        if blocked := self._blocker(action, item, now):
            raise DecisionConflict(blocked)

        values: dict = {}
        detail: dict = {}
        approvals = None
        revoke = action == "revoke_approval"
        if action == "assign":
            if not command.assignee_id:
                raise DecisionConflict("담당자를 선택하세요.")
            assignee = self._repo.get_user(command.assignee_id)
            if not assignee or not assignee["active"] or assignee["role"] != "admin":
                raise ValueError("활성 관리자 계정을 선택하세요.")
            due = _timestamp(command.due_at, "처리 기한", now)
            values.update(status="reviewing", assignee_id=command.assignee_id, due_at=due)
            detail.update(assignee_id=command.assignee_id, due_at=due)
        elif action == "resubmit":
            if not command.purpose:
                raise DecisionConflict("요청 사유를 입력하세요.")
            values.update(status="submitted", purpose=command.purpose, decision_reason="")
            detail.update(purpose=command.purpose)
        elif action == "withdraw":
            values.update(status="withdrawn", decision_reason=reason or "요청자가 철회")
        else:
            if not reason:
                raise DecisionConflict("처리 사유를 입력하세요.")
            values["decision_reason"] = reason
            if action == "approve":
                until = None if command.indefinite else _timestamp(command.approval_until, "승인 유효 기한", now)
                values.update(status="approved", approval_until=until)
                host_ids = [host["host_id"] for host in item["hosts"]]
                approvals = [dict(request_id=item["id"], source=item["source"], name=item["name"], arch=item["arch"],
                                  version=item["version"], host_id=host_id, state="active", valid_from=now,
                                  valid_until=until, decided_by=actor_id, reason=reason, ended_at=None, end_reason="")
                             for host_id in host_ids]
                detail.update(approval_until=until, indefinite=command.indefinite, host_ids=host_ids)
            elif action == "request_changes":
                values["status"] = "needs_changes"
            elif action == "reject":
                values["status"] = "rejected"

        return {"request_id": item["id"], "expected_revision": expected_revision, "values": values,
                "action": action, "reason": reason, "detail": detail, "approvals": approvals,
                "revoke_approvals": revoke}

    def decide_request(self, request_id: int, command: Action, expected_revision: int, actor_id: str, now: str) -> None:
        item = self._repo.get_software_request(request_id)
        if item is None:
            raise RequestNotFound("요청을 찾을 수 없습니다.")
        plan = self._plan(item, command, expected_revision, actor_id, now)
        if item["batch_id"] is not None:
            self._repo.update_software_request_batch(item["batch_id"], [plan], actor_id, now)
        else:
            self._repo.update_software_request(request_id, expected_revision, plan["values"], actor_id,
                plan["action"], plan["reason"], plan["detail"], now, approvals=plan["approvals"],
                revoke_approvals=plan["revoke_approvals"])

    def decide_batch(self, batch_id: int, command: Action, revisions: dict[int, int], actor_id: str, now: str) -> None:
        batch = self._repo.get_software_request_batch(batch_id, now)
        if batch is None or (command.action not in ADMIN_ACTIONS and batch["requester_id"] != actor_id):
            raise RequestNotFound("승인 요청을 찾을 수 없습니다.")
        children = {item["id"]: item for item in batch["items"]}
        plans = []
        for request_id, revision in revisions.items():
            if request_id not in children:
                raise RequestNotFound("승인 요청에 포함된 항목을 찾을 수 없습니다.")
            plans.append(self._plan(children[request_id], command, revision, actor_id, now))
        self._repo.update_software_request_batch(batch_id, plans, actor_id, now)
