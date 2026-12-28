from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Iterator, NamedTuple

from swinventory.agent.collectors.base import BaseCollector
from swinventory.agent.runtime.command import CommandRunner, run_checked
from swinventory.common.models import KernelInfo
from swinventory.common.versioning import compare_versions, latest_version


class KernelCollector(BaseCollector[KernelInfo], ABC):
    @property
    def name(self) -> str:
        return "kernel"


class InstalledKernel(NamedTuple):
    release: str  # `uname -r` 과 같은 형식
    flavor: str   # generic·aws, kernel·kernel-uek 처럼 따로 갱신되는 계열
    version: str = ""  # 패키지 버전. release 만으로 새 커널인지 알 수 있는 배포판은 비운다


class LinuxKernelCollector(KernelCollector, ABC):
    """uname -r(실행 중) + 패키지 관리자가 알려주는 설치된 커널. 하위는 목록 조회와 해석만 구현한다."""

    def __init__(self, runner: CommandRunner):
        self._runner = runner

    def _run(self) -> tuple[str, str]:
        return run_checked(self._runner, ("uname", "-r")).stdout, self._query_packages()

    @abstractmethod
    def _query_packages(self) -> str:
        """설치된 커널 패키지 목록. 하나도 없으면 빈 문자열."""

    @abstractmethod
    def _parse_packages(self, output: str) -> Iterator[InstalledKernel]: ...

    def _parse(self, raw: Any) -> KernelInfo:
        uname, packages = raw
        running = uname.strip()
        if not running:
            raise ValueError("uname -r 출력이 비어 있다")
        installed = list(self._parse_packages(packages))
        # 같은 계열끼리만 견준다. 다른 계열은 번호 체계가 달라 재부팅해도 계속 "더 새 커널"로 남는다.
        flavors = {kernel.flavor for kernel in installed if kernel.release == running}
        newest = latest_version(kernel.release for kernel in installed if kernel.flavor in flavors)
        return KernelInfo(
            running=running,
            installed=tuple(dict.fromkeys(kernel.release for kernel in installed)) or (running,),
            reboot_required=None if newest is None else compare_versions(newest, running) > 0,
        )
