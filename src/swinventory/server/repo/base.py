"""서버를 조립할 때 쓰는 저장소 계약. 영역별 계약을 하나로 묶고 트랜잭션만 더한다."""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Collection, ContextManager, Self

from swinventory.server.repo.accounts import AccountRepository
from swinventory.server.repo.approval import SoftwareApprovalRepository
from swinventory.server.repo.approval_status import ApprovalStatusRepository
from swinventory.server.repo.assets import AssetRepository
from swinventory.server.repo.audit import AuditRepository
from swinventory.server.repo.errors import (
    ADMIN_TOKEN_ACTOR_ID, ConflictError, DeadlockError, HostHasRequestsError, InvalidDataError, RepositoryBusyError, RepositoryError,
    retry_once_on)
from swinventory.server.repo.hosts import HostRepository
from swinventory.server.repo.ingest import IngestRepository
from swinventory.server.repo.jobs import JobRepository
from swinventory.server.repo.protection import ProtectionRepository
from swinventory.server.repo.settings import SettingRepository
from swinventory.server.repo.software import SoftwareInventoryRepository
from swinventory.server.repo.vulnerability import VulnerabilityRepository

__all__ = ["ADMIN_TOKEN_ACTOR_ID", "ConflictError", "DeadlockError", "HostHasRequestsError", "InvalidDataError", "InventoryRepository",
           "RepositoryBusyError", "RepositoryError", "retry_once_on"]


class InventoryRepository(IngestRepository, HostRepository, SettingRepository, AssetRepository, VulnerabilityRepository,
                          AccountRepository, SoftwareApprovalRepository, ApprovalStatusRepository, SoftwareInventoryRepository, AuditRepository,
                          JobRepository, ProtectionRepository, ABC):
    """저장소 추상화. 쓰기 메서드는 transaction() 안에서 호출한다(Unit of Work)."""

    @abstractmethod
    def transaction(self) -> ContextManager[None]:
        """중첩 호출은 바깥 트랜잭션에 합류한다. 예외 시 전체 롤백."""

    @abstractmethod
    def snapshot(self) -> ContextManager[None]:
        """안에서 부르는 조회가 모두 한 시점의 자료를 본다. 읽기만 한다. 무거운 계산은 한 번만 해 함께 쓰므로, 그 안에서 바꾼 것은 보이지 않을 수 있다."""

    @abstractmethod
    def visible_to(self, host_ids: Collection[str]) -> Self:
        """이 서버들만 있는 것처럼 답하는 읽기 전용 저장소. 이름뿐 아니라 수와 순서, 판정에서도 다른 서버가 드러나지 않는다.

        라우트가 답을 거르지 않고 저장소가 범위를 쥔다. 그래야 조금씩 읽어 보내는 CSV 에서도 범위가 풀리지 않는다.
        서버에 딸리지 않은 자료(설정, 계정, 취약점의 설명, 피드의 상태)는 그대로 답한다."""

    @abstractmethod
    def ping(self) -> None:
        """DB 연결 확인(헬스체크). 실패하면 예외."""
