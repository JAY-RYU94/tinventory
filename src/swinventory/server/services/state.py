"""수집기가 채우는 호스트의 현재 상태. 부분마다 이전 상태와 비교해 반영하는 방법과 비우는 방법을 안다."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, replace
from typing import AbstractSet, ClassVar, Iterable, TypeVar

from swinventory.common.models import OsInfo, PackageRecord, Snapshot
from swinventory.common.versioning import latest_version
from swinventory.server.diff import ImageDiffer, KernelDiffer, NetworkDiffer, OsDiffer, PackageDiffer
from swinventory.server.domain import ChangeEvent, HostRecord, software_sources
from swinventory.server.repo.ingest import IngestRepository

T = TypeVar("T")


@dataclass(frozen=True)
class SyncContext:
    """한 회차에서 모든 부분이 함께 보는 값."""

    snap: Snapshot
    host: HostRecord               # 이전 값. 호스트 행에 있는 상태(OS)는 여기에 바로 반영한다
    comparable: AbstractSet[str]   # 이전 상태와 비교할 수 있는 source. 나머지는 이번 회차가 기준선이라 이벤트가 없다
    at: str


class StateSection(ABC):
    def __init__(self, repo: IngestRepository):
        self._repo = repo

    @abstractmethod
    def sources(self, collector: str) -> tuple[str, ...]:
        """이 수집기가 채우는 source(기준선을 따로 두는 단위). 이 부분의 수집기가 아니면 비어 있다."""

    def sources_of(self, collectors: Iterable[str]) -> set[str]:
        return {source for collector in collectors for source in self.sources(collector)}

    @abstractmethod
    def sync(self, ctx: SyncContext, sources: set[str]) -> list[ChangeEvent]:
        """sources 의 현재 상태를 스냅샷 값으로 바꾸고, 비교할 수 있는 것의 변경을 돌려준다."""

    @abstractmethod
    def clear(self, ctx: SyncContext, sources: set[str]) -> None:
        """sources 의 현재 상태를 비운다."""


class SoftwareSection(StateSection):
    def sources(self, collector: str) -> tuple[str, ...]:
        return software_sources(collector)

    def sync(self, ctx: SyncContext, sources: set[str]) -> list[ChangeEvent]:
        host_id, comparable = ctx.snap.host_id, sources & ctx.comparable
        before = {p.instance_key: p for p in self._repo.load_packages(host_id, sources)}
        after = {p.instance_key: p for p in ctx.snap.packages if p.source in sources}
        installed, described = [], []
        for key, package in after.items():
            old = before.get(key)
            if old is None:
                installed.append(package)
            elif package != old and (merged := self._described(old, package)) != old:
                described.append(merged)
        self._repo.apply_package_changes(host_id, installed, [p for key, p in before.items() if key not in after], described)
        return PackageDiffer().diff([p for p in before.values() if p.source in comparable], [p for p in after.values() if p.source in comparable])

    @staticmethod
    def _described(old: PackageRecord, new: PackageRecord) -> PackageRecord:
        """키가 아닌 설명 값. 이번에 비어 있는 값은 모른다는 뜻이라 알던 값을 지우지 않는다."""
        return replace(new, source_name=new.source_name or old.source_name, source_version=new.source_version or old.source_version,
                       package_type=new.package_type or old.package_type, dependency_scope=new.dependency_scope or old.dependency_scope)

    def clear(self, ctx: SyncContext, sources: set[str]) -> None:
        self._repo.clear_packages(ctx.snap.host_id, sources)


class SingleSource(StateSection):
    """수집기 이름이 곧 source 인 부분."""

    collector: ClassVar[str]

    def sources(self, collector: str) -> tuple[str, ...]:
        return (collector,) if collector == self.collector else ()


def _one_per(key: str, items: Iterable[T]) -> list[T]:
    """키가 겹친 항목은 마지막 것만 남긴다. 저장하는 것과 비교하는 것이 다르면 회차마다 같은 변경이 다시 나온다."""
    return list({getattr(item, key): item for item in items}.values())


class InterfaceSection(SingleSource):
    collector = "network.interfaces"

    def sync(self, ctx: SyncContext, sources: set[str]) -> list[ChangeEvent]:
        before, after = self._repo.get_interfaces(ctx.snap.host_id), _one_per("name", ctx.snap.interfaces)
        self._repo.replace_interfaces(ctx.snap.host_id, after)
        return NetworkDiffer().diff_interfaces(before, after) if self.collector in ctx.comparable else []

    def clear(self, ctx: SyncContext, sources: set[str]) -> None:
        self._repo.replace_interfaces(ctx.snap.host_id, [])


class PortSection(SingleSource):
    collector = "network.ports"

    def sync(self, ctx: SyncContext, sources: set[str]) -> list[ChangeEvent]:
        before = self._repo.get_ports(ctx.snap.host_id)
        self._repo.replace_ports(ctx.snap.host_id, ctx.snap.ports)
        return NetworkDiffer().diff_ports(before, ctx.snap.ports) if self.collector in ctx.comparable else []

    def clear(self, ctx: SyncContext, sources: set[str]) -> None:
        self._repo.replace_ports(ctx.snap.host_id, [])


class ContainerSection(SingleSource):
    """변경 이력은 이미지 단위로만 남긴다. 파드 이름과 컨테이너 ID 는 재시작마다 바뀐다."""

    collector = "containers"

    def sync(self, ctx: SyncContext, sources: set[str]) -> list[ChangeEvent]:
        before, after = self._repo.get_containers(ctx.snap.host_id), _one_per("container_id", ctx.snap.containers)
        self._repo.replace_containers(ctx.snap.host_id, after)
        self._repo.save_k8s(ctx.snap.host_id, ctx.snap.k8s, ctx.at)
        return ImageDiffer().diff(before, after) if self.collector in ctx.comparable else []

    def clear(self, ctx: SyncContext, sources: set[str]) -> None:
        self._repo.replace_containers(ctx.snap.host_id, [])
        self._repo.save_k8s(ctx.snap.host_id, None, ctx.at)


class KernelSection(SingleSource):
    collector = "kernel"

    def sync(self, ctx: SyncContext, sources: set[str]) -> list[ChangeEvent]:
        host_id, kernel = ctx.snap.host_id, ctx.snap.kernel
        if kernel is None:
            return []
        before = self._repo.get_kernel_state(host_id)
        self._repo.save_kernel_state(host_id, kernel, latest_version(kernel.installed) or kernel.running, ctx.at)
        return KernelDiffer().diff(before.running if before else None, kernel)

    def clear(self, ctx: SyncContext, sources: set[str]) -> None:
        self._repo.clear_kernel_state(ctx.snap.host_id)


class HardwareSection(SingleSource):
    """부가 정보라 이력 없이 현재 값만 바꾼다."""

    collector = "hardware"

    def sync(self, ctx: SyncContext, sources: set[str]) -> list[ChangeEvent]:
        if ctx.snap.hardware is not None:
            self._repo.save_hardware(ctx.snap.host_id, ctx.snap.hardware, ctx.at)
        return []

    def clear(self, ctx: SyncContext, sources: set[str]) -> None:
        self._repo.clear_hardware(ctx.snap.host_id)


class OsSection(SingleSource):
    collector = "os"

    def sync(self, ctx: SyncContext, sources: set[str]) -> list[ChangeEvent]:
        host, os = ctx.host, ctx.snap.os
        if os is None:
            return []
        before = OsInfo(host.os_family, host.os_name, host.os_version) if host.os_name else None
        host.os_family, host.os_name, host.os_version = os.family, os.name, os.version
        return OsDiffer().diff(before, os)

    def clear(self, ctx: SyncContext, sources: set[str]) -> None:
        ctx.host.os_family = ctx.host.os_name = ctx.host.os_version = ""


SECTIONS: tuple[type[StateSection], ...] = (SoftwareSection, InterfaceSection, PortSection, ContainerSection, KernelSection, HardwareSection, OsSection)
