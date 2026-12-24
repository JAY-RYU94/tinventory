"""스냅샷 적재와 호스트별 현재 상태에 필요한 저장소 계약."""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, ContextManager, Iterable

from swinventory.common.models import ContainerRecord, HardwareInfo, K8sNodeInfo, KernelInfo, ListeningPort, NetworkInterface, PackageRecord
from swinventory.server.domain import ChangeEvent, HostRecord, KernelState
from swinventory.server.repo.lookups import HostLookup


class IngestRepository(HostLookup, ABC):
    @abstractmethod
    def ingest_transaction(self, host_id: str) -> ContextManager[None]:
        """최신 상태를 읽기 전에 같은 호스트의 적재를 직렬화한다."""

    @abstractmethod
    def upsert_host(self, host: HostRecord) -> None: ...

    @abstractmethod
    def snapshot_exists(self, host_id: str, collected_at: str) -> bool: ...

    @abstractmethod
    def insert_snapshot(self, host_id: str, collected_at: str, received_at: str,
                        collected: list[str], errors: dict[str, str]) -> int: ...

    @abstractmethod
    def record_source_results(self, host_id: str, collected: Iterable[str], errors: dict[str, str], at: str) -> None: ...

    @abstractmethod
    def synced_sources(self, host_id: str) -> set[str]: ...

    @abstractmethod
    def mark_sources_synced(self, host_id: str, sources: Iterable[str], at: str) -> None: ...

    @abstractmethod
    def load_packages(self, host_id: str, sources: Iterable[str]) -> list[PackageRecord]: ...

    @abstractmethod
    def apply_package_changes(self, host_id: str, installed: list[PackageRecord],
                              removed: list[PackageRecord]) -> None: ...

    @abstractmethod
    def refresh_package_source_metadata(self, host_id: str, packages: list[PackageRecord]) -> None: ...

    @abstractmethod
    def get_kernel_state(self, host_id: str) -> KernelState | None: ...

    @abstractmethod
    def save_kernel_state(self, host_id: str, kernel: KernelInfo, latest_installed: str, at: str) -> None: ...

    @abstractmethod
    def get_network(self, host_id: str) -> tuple[list[NetworkInterface], list[ListeningPort]]: ...

    @abstractmethod
    def replace_interfaces(self, host_id: str, interfaces: list[NetworkInterface]) -> None: ...

    @abstractmethod
    def replace_ports(self, host_id: str, ports: list[ListeningPort]) -> None: ...

    @abstractmethod
    def save_hardware(self, host_id: str, hardware: HardwareInfo, at: str) -> None: ...

    @abstractmethod
    def get_hardware(self, host_id: str) -> HardwareInfo | None: ...

    @abstractmethod
    def list_hardware(self) -> dict[str, HardwareInfo]: ...

    @abstractmethod
    def get_containers(self, host_id: str) -> list[ContainerRecord]: ...

    @abstractmethod
    def replace_containers(self, host_id: str, containers: list[ContainerRecord]) -> None: ...

    @abstractmethod
    def get_k8s(self, host_id: str) -> K8sNodeInfo | None: ...

    @abstractmethod
    def save_k8s(self, host_id: str, k8s: K8sNodeInfo | None, at: str) -> None:
        """None 이면 이 호스트는 더 이상 쿠버네티스 노드가 아니다(행 삭제)."""

    @abstractmethod
    def list_containers(self) -> list[dict[str, Any]]:
        """호스트×컨테이너 행: host_id, hostname + ContainerRecord 필드."""

    @abstractmethod
    def list_k8s_nodes(self) -> list[dict[str, Any]]:
        """쿠버네티스 노드 행: host_id, hostname, cluster_id, api_server, version, runtime."""

    @abstractmethod
    def add_events(self, host_id: str, snapshot_id: int | None, occurred_at: str,
                   events: list[ChangeEvent]) -> None: ...
