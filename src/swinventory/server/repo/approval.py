"""사용 승인과 분류가 사용하는 저장소 계약."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, ContextManager, Mapping

from swinventory.server.domain import HostRecord


@dataclass(frozen=True)
class ApprovalTarget:
    business_app: bool
    installed: bool
    already_approved: bool


class SoftwareApprovalRepository(ABC):
    @abstractmethod
    def get_host(self, host_id: str) -> HostRecord | None: ...

    @abstractmethod
    def auth_lock(self) -> ContextManager[None]: ...

    @abstractmethod
    def get_user(self, key: str, *, by_name: bool = False) -> dict[str, Any] | None: ...

    @abstractmethod
    def list_software_preapprovals(self, q: str, offset: int, limit: int) -> tuple[int, list[dict[str, Any]]]: ...

    @abstractmethod
    def register_software_preapproval(self, item: dict[str, str], actor_id: str, at: str) -> int: ...

    @abstractmethod
    def revoke_software_preapproval(self, rule_id: int, actor_id: str, at: str) -> bool: ...

    @abstractmethod
    def list_software_products(self, q: str, category: str | None, offset: int, limit: int) -> tuple[int, list[dict[str, Any]]]: ...

    @abstractmethod
    def host_software_summary(self, host_id: str, at: str, *, requester_id: str | None = None,
                              include_request_state: bool = False) -> list[dict[str, Any]]: ...

    @abstractmethod
    def software_request_installations(self, at: str, requester_id: str) -> list[dict[str, Any]]: ...

    @abstractmethod
    def set_version_policy(self, product: dict[str, str], minimum_versions: list[str], blocked_versions: list[str],
                           actor_id: str, at: str, expected_revision: int | None) -> int: ...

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
