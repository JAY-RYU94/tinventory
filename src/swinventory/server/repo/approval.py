"""사용 승인과 분류가 사용하는 저장소 계약."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Literal, Mapping, Sequence

from swinventory.server.repo.lookups import AccountLookup, HostLookup
from swinventory.server.repo.software import Direction

OPEN_STATUSES = ("submitted", "reviewing", "needs_changes")
REQUESTABLE_CATEGORIES = ("business_app", "needs_review")
PreapprovalSort = Literal["name", "source", "arch", "registered_by", "registered_at"]
ProductSort = Literal["name", "category", "installs"]


@dataclass(frozen=True)
class ApprovalTarget:
    """서버 한 대에 설치된 제품 버전 하나의 지금 상태."""
    category: str  # 관리자 분류. 없으면 그 서버가 보고한 유형으로 정한다
    installed: bool
    centrally_allowed: bool
    approved_until: str | None  # 유효한 승인이 끝나는 시각. 이어서 시작할 갱신까지 포함한다


class SoftwareApprovalRepository(HostLookup, AccountLookup, ABC):
    """승인 규칙은 호스트와 사용자를 함께 확인하므로 두 영역의 조회 계약을 좁혀서 가져온다."""

    @abstractmethod
    def list_software_preapprovals(self, q: str, *, sort: PreapprovalSort, direction: Direction,
                                   offset: int, limit: int) -> tuple[int, list[dict[str, Any]]]: ...

    @abstractmethod
    def register_software_preapproval(self, item: dict[str, str], actor_id: str, at: str) -> int: ...

    @abstractmethod
    def revoke_software_preapproval(self, rule_id: int, actor_id: str, at: str) -> dict[str, Any] | None:
        """해제한 규칙의 제품 정보. 유효한 규칙이 없으면 None."""

    @abstractmethod
    def list_software_products(self, q: str, category: str | None, *, sort: ProductSort, direction: Direction,
                               offset: int, limit: int) -> tuple[int, list[dict[str, Any]]]: ...

    @abstractmethod
    def host_software_summary(self, host_id: str, at: str, *, requester_id: str | None = None,
                              include_request_state: bool = False) -> list[dict[str, Any]]: ...

    @abstractmethod
    def get_software_classification(self, source: str, name: str, arch: str) -> dict[str, Any] | None:
        """관리자가 저장한 분류. 분류한 적이 없으면 None."""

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
    def approval_target(self, item: Mapping[str, Any], host_id: str, at: str) -> ApprovalTarget: ...

    @abstractmethod
    def lock_host(self, host_id: str) -> None:
        """이 트랜잭션이 끝날 때까지 서버의 삭제와 수집을 막는다. 이미 진행 중이면 끝나기를 기다린다."""

    @abstractmethod
    def has_open_software_request(self, item: Mapping[str, Any], host_id: str, requester_id: str) -> bool:
        """이 사람이 같은 서버의 같은 버전에 이미 낸, 아직 끝나지 않은 신청이 있는지."""

    @abstractmethod
    def create_software_request_batch(self, host_id: str, products: Sequence[Mapping[str, str]], purpose: str,
                                      requester_id: str, at: str) -> int:
        """서버 한 대에 대한 신청 묶음. 제품마다 신청 하나를 만든다. 신청할 수 있는지는 부르는 쪽이 먼저 확인한다."""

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
    def get_software_request_batch(self, batch_id: int) -> dict[str, Any] | None: ...

    @abstractmethod
    def update_software_request_batch(self, batch_id: int, actions: list[dict[str, Any]],
                                      actor_id: str, at: str) -> None: ...

    @abstractmethod
    def renewal_request(self, approval: Mapping[str, Any]) -> int | None:
        """이 승인이 끝나는 시각에 이어서 시작하도록 승인한 갱신 신청의 번호."""

    @abstractmethod
    def host_has_requests(self, host_id: str) -> bool:
        """이 호스트가 신청 범위에 있거나, 신청하거나 승인한 적이 있는가."""

    @abstractmethod
    def close_host_requests(self, host_id: str, at: str) -> None:
        """삭제하는 호스트의 유효한 승인을 끝내고 진행 중 신청을 닫는다."""
