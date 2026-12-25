"""서버를 조립할 때 쓰는 저장소 계약. 영역별 계약을 하나로 묶고 트랜잭션만 더한다."""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import ContextManager

from swinventory.server.repo.accounts import AccountRepository
from swinventory.server.repo.approval import SoftwareApprovalRepository
from swinventory.server.repo.approval_status import ApprovalStatusRepository
from swinventory.server.repo.assets import AssetRepository
from swinventory.server.repo.audit import AuditRepository
from swinventory.server.repo.errors import (
    ADMIN_TOKEN_ACTOR_ID, ConflictError, DeadlockError, InvalidDataError, RepositoryBusyError, RepositoryError, retry_once_on)
from swinventory.server.repo.hosts import HostRepository
from swinventory.server.repo.ingest import IngestRepository
from swinventory.server.repo.jobs import JobRepository
from swinventory.server.repo.settings import SettingRepository
from swinventory.server.repo.software import SoftwareInventoryRepository
from swinventory.server.repo.vulnerability import VulnerabilityRepository

__all__ = ["ADMIN_TOKEN_ACTOR_ID", "ConflictError", "DeadlockError", "InvalidDataError", "InventoryRepository", "RepositoryBusyError",
           "RepositoryError", "retry_once_on"]


class InventoryRepository(IngestRepository, HostRepository, SettingRepository, AssetRepository, VulnerabilityRepository,
                          AccountRepository, SoftwareApprovalRepository, ApprovalStatusRepository, SoftwareInventoryRepository, AuditRepository,
                          JobRepository, ABC):
    """저장소 추상화. 쓰기 메서드는 transaction() 안에서 호출한다(Unit of Work)."""

    @abstractmethod
    def transaction(self) -> ContextManager[None]:
        """중첩 호출은 바깥 트랜잭션에 합류한다. 예외 시 전체 롤백."""

    @abstractmethod
    def snapshot(self) -> ContextManager[None]:
        """안에서 부르는 조회가 모두 한 시점의 자료를 본다. 읽기만 한다."""

    @abstractmethod
    def ping(self) -> None:
        """DB 연결 확인(헬스체크). 실패하면 예외."""
