"""스냅샷 적재와 호스트별 현재 상태에 필요한 저장소 계약."""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, ContextManager, Iterable

from swinventory.common.models import ContainerRecord, HardwareInfo, K8sNodeInfo, KernelInfo, ListeningPort, NetworkInterface, PackageRecord, Snapshot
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
    def insert_snapshot(self, snap: Snapshot, *, collected_at: str, received_at: str, token_id: str | None, address: str) -> int: ...

    @abstractmethod
    def earlier_hostnames(self, snapshot_id: int, since: str) -> dict[str, tuple[int, int]]:
        """같은 호스트로 since 뒤에, 이 스냅샷보다 먼저 받은 스냅샷에 적힌 호스트명 → 그 이름의 (처음, 마지막) 스냅샷 번호."""

    @abstractmethod
    def record_source_results(self, host_id: str, collected: Iterable[str], errors: dict[str, str], disabled: Iterable[str], at: str) -> None:
        """수집기별 마지막 결과를 남긴다. 성공하지 못한 수집기의 마지막 성공 시각은 그대로 둔다."""

    @abstractmethod
    def source_freshness(self, host_id: str) -> list[dict[str, Any]]:
        """수집기별 마지막 결과: source, state(ok | failed | disabled), last_success_at, last_attempt_at, last_error."""

    @abstractmethod
    def hosts_without(self, collectors: str) -> set[str]:
        """이름이 collectors 로 시작하는 수집기의 값이 하나도 없는 호스트. 성공한 적이 없거나 꺼 두었다."""

    @abstractmethod
    def outdated_sources(self, before: str) -> list[dict[str, Any]]:
        """before 뒤에도 보고한 호스트가 아직 보이고 있는, 그 전에 모은 값: host_id, source, last_success_at."""

    @abstractmethod
    def forget_collectors(self, host_id: str, collectors: Iterable[str]) -> None:
        """마지막 결과를 지운다."""

    @abstractmethod
    def synced_sources(self, host_id: str) -> set[str]:
        """이전 상태가 온전해서 다음 회차와 비교할 수 있는 source."""

    @abstractmethod
    def mark_sources_synced(self, host_id: str, sources: Iterable[str], at: str) -> None: ...

    @abstractmethod
    def forget_sources(self, host_id: str, sources: Iterable[str]) -> None:
        """다음에 성공한 회차를 새 기준선으로 삼게 한다."""

    @abstractmethod
    def package_counts(self, host_id: str) -> dict[str, int]:
        """source 마다 남아 있는 설치 항목 수."""

    @abstractmethod
    def load_packages(self, host_id: str, sources: Iterable[str]) -> list[PackageRecord]: ...

    @abstractmethod
    def apply_package_changes(self, host_id: str, installed: list[PackageRecord], removed: list[PackageRecord],
                              described: list[PackageRecord]) -> None:
        """described 는 이미 있는 항목 중 키가 아닌 값(소스 패키지, 유형)만 바뀐 것이다."""

    @abstractmethod
    def clear_packages(self, host_id: str, sources: Iterable[str]) -> None: ...

    @abstractmethod
    def get_kernel_state(self, host_id: str) -> KernelState | None: ...

    @abstractmethod
    def save_kernel_state(self, host_id: str, kernel: KernelInfo, latest_installed: str, at: str) -> None: ...

    @abstractmethod
    def clear_kernel_state(self, host_id: str) -> None: ...

    @abstractmethod
    def get_interfaces(self, host_id: str) -> list[NetworkInterface]: ...

    @abstractmethod
    def get_ports(self, host_id: str) -> list[ListeningPort]: ...

    @abstractmethod
    def replace_interfaces(self, host_id: str, interfaces: list[NetworkInterface]) -> None: ...

    @abstractmethod
    def replace_ports(self, host_id: str, ports: list[ListeningPort]) -> None: ...

    @abstractmethod
    def save_hardware(self, host_id: str, hardware: HardwareInfo, at: str) -> None: ...

    @abstractmethod
    def clear_hardware(self, host_id: str) -> None: ...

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
    def list_containers(self, host_id: str | None = None) -> list[dict[str, Any]]:
        """호스트×컨테이너 행: host_id, hostname + ContainerRecord 필드. host_id 를 주면 그 호스트의 것만 읽는다."""

    @abstractmethod
    def list_k8s_nodes(self) -> list[dict[str, Any]]:
        """쿠버네티스 노드 행: host_id, hostname, cluster_id, api_server, version, runtime."""

    @abstractmethod
    def add_events(self, host_id: str, snapshot_id: int | None, occurred_at: str,
                   events: list[ChangeEvent]) -> None: ...

    @abstractmethod
    def events_received_since(self, host_id: str, since: str) -> int:
        """since 부터 받은 스냅샷이 남긴 이벤트의 수."""
