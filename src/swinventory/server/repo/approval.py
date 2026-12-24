"""사용 승인과 분류가 사용하는 저장소 계약."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Mapping

from swinventory.server.repo.lookups import AccountLookup, HostLookup


@dataclass(frozen=True)
class ApprovalTarget:
    business_app: bool
    installed: bool
    already_approved: bool


class SoftwareApprovalRepository(HostLookup, AccountLookup, ABC):
    """승인 규칙은 호스트와 사용자를 함께 확인하므로 두 영역의 조회 계약을 좁혀서 가져온다."""

    @abstractmethod
    def list_software_preapprovals(self, q: str, offset: int, limit: int) -> tuple[int, list[dict[str, Any]]]: ...

    @abstractmethod
    def register_software_preapproval(self, item: dict[str, str], actor_id: str, at: str) -> int: ...

    @abstractmethod
    def revoke_software_preapproval(self, rule_id: int, actor_id: str, at: str) -> dict[str, Any] | None:
        """해제한 규칙의 제품 정보. 유효한 규칙이 없으면 None."""

    @abstractmethod
    def list_software_products(self, q: str, category: str | None, offset: int, limit: int) -> tuple[int, list[dict[str, Any]]]: ...

    @abstractmethod
    def host_software_summary(self, host_id: str, at: str, *, requester_id: str | None = None,
                              include_request_state: bool = False) -> list[dict[str, Any]]: ...

    @abstractmethod
    def get_software_classification(self, source: str, name: str, arch: str) -> dict[str, Any] | None: ...

    @abstractmethod
    def set_software_classification(self, source: str, name: str, arch: str, values: dict[str, Any],
                                    actor_id: str, at: str, expected_revision: int | None) -> dict[str, Any]: ...

    @abstractmethod
    def software_classification_history(self, source: str, name: str, arch: str) -> list[dict[str, Any]]: ...

    @abstractmethod
    def get_software_request_scope(self, user_id: str) -> list[str]: ...

    @abstractmethod
    def replace_software_request_scope(self, user_id: str, host_ids: list[str], actor_id: str, at: str) -> None: ...

    @abstractmethod
    def software_request_scope_history(self, user_id: str) -> list[dict[str, Any]]: ...

    @abstractmethod
    def software_product_installed(self, source: str, name: str, arch: str, version: str, host_ids: list[str]) -> bool: ...

    @abstractmethod
    def approval_target(self, item: Mapping[str, Any], host_ids: set[str], at: str) -> ApprovalTarget: ...

    @abstractmethod
    def create_software_request(self, values: dict[str, Any], host_ids: list[str], actor_id: str, at: str) -> int: ...

    @abstractmethod
    def create_software_request_batch(self, batch: dict[str, Any], items: list[dict[str, Any]],
                                      actor_id: str, at: str) -> int: ...

    @abstractmethod
    def list_software_requests(self, *, requester_id: str | None, status: str | None, q: str,
                               unassigned: bool, overdue_before: str | None, offset: int, limit: int,
                               assignee_id: str | None = None, pending: bool = False,
                               sort: str | None = None, direction: str = "asc",
                               security_impact: str | None = None) -> tuple[int, list[dict[str, Any]]]: ...

    @abstractmethod
    def get_software_request(self, request_id: int) -> dict[str, Any] | None: ...

    @abstractmethod
    def list_software_request_batches(self, *, requester_id: str | None, scope: str,
                                      status: str | None, host_id: str | None,
                                      security_impact: str | None, q: str,
                                      overdue_before: str | None, assignee_id: str | None,
                                      sort: str | None, direction: str,
                                      offset: int, limit: int) -> tuple[int, list[dict[str, Any]]]: ...

    @abstractmethod
    def get_software_request_batch(self, batch_id: int, at: str) -> dict[str, Any] | None: ...

    @abstractmethod
    def update_software_request_batch(self, batch_id: int, actions: list[dict[str, Any]],
                                      actor_id: str, at: str) -> None: ...

    @abstractmethod
    def update_software_request(self, request_id: int, expected_revision: int, values: dict[str, Any],
                                actor_id: str, action: str, reason: str, detail: dict[str, Any],
                                at: str, approvals: list[dict[str, Any]] | None = None,
                                revoke_approvals: bool = False) -> None: ...

    @abstractmethod
    def close_host_requests(self, host_id: str, at: str) -> None:
        """삭제하는 호스트의 유효한 승인을 끝내고 진행 중 신청을 닫는다. 다른 호스트도 대상인 신청은 이 호스트만 뺀다."""
