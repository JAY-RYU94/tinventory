from __future__ import annotations

from abc import ABC, abstractmethod
from typing import ClassVar

from swinventory.agent.collectors.base import BaseCollector
from swinventory.agent.collectors.project_dependencies import ProjectDependencyCollector
from swinventory.agent.runtime.directory import DirectoryScanner


class UnsupportedPlatformError(RuntimeError):
    pass


class PlatformProfile(ABC):
    """플랫폼별 수집기 조합과 host_id 제공자(추상 팩토리)."""

    family: ClassVar[str]

    def __init__(self, scanner: DirectoryScanner, project_scan_roots: list[str] | None = None):
        """project_scan_roots: None 이면 기본 경로를 훑고, 빈 목록이면 프로젝트 의존성을 수집하지 않는다."""
        self._scanner = scanner
        self._project_scan_roots = project_scan_roots

    @abstractmethod
    def host_id(self) -> str: ...

    @abstractmethod
    def collectors(self) -> list[BaseCollector]: ...

    def disabled_collectors(self) -> list[str]:
        """설정으로 끈 수집기 이름. 서버가 옛 데이터를 현재 상태로 남겨 두지 않게 스냅샷에 싣는다."""
        return [] if self._scans_projects else [ProjectDependencyCollector.collector_name()]

    @property
    def _scans_projects(self) -> bool:
        return self._project_scan_roots is None or bool(self._project_scan_roots)

    def _project_collectors(self) -> list[BaseCollector]:
        return [ProjectDependencyCollector(self._scanner, self._project_scan_roots)] if self._scans_projects else []
