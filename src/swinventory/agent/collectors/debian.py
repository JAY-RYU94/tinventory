from __future__ import annotations

import re
from dataclasses import replace
from typing import Any, Iterator

from swinventory.agent.collectors.kernel import InstalledKernel, LinuxKernelCollector
from swinventory.agent.collectors.software import SoftwareCollector
from swinventory.agent.runtime.command import CommandRunner, run_checked, tabbed_rows
from swinventory.common.models import KernelInfo, PackageRecord
from swinventory.common.versioning import compare_versions

# dpkg-query 가 \t, \n 이스케이프를 직접 해석하므로 백슬래시 문자열 그대로 넘긴다.
DPKG_LIST_CMD = ("dpkg-query", "-W", r"-f=${Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\t${source:Package}\t${source:Version}\n")
DPKG_KERNEL_CMD = ("dpkg-query", "-W", r"-f=${Package}\t${Version}\t${db:Status-Abbrev}\n", "linux-image-*")
_NOT_FOUND = 1  # dpkg-query 의 종료 코드. 오류는 2 다

# 새 버전의 파일이 풀려 있는 상태: 설치됨, 풀림, 설정 실패, 트리거 대기 두 가지.
_INSTALLED_STATES = frozenset("iUFWt")

# linux-image-generic 같은 메타 패키지는 버전으로 시작하지 않는다. 서명 여부만 다른 패키지는 같은 커널이다.
_KERNEL_IMAGE = re.compile(r"linux-image-(?:unsigned-)?(\d.*?)(?:-unsigned)?")
_DEBUG_SYMBOLS = ("-dbg", "-dbgsym")
_KERNEL_NUMBERS = re.compile(r"\d[^-]*(?:-\d[^-]*)*-?")
# Debian 은 uname -v 끝에 실행 중인 커널의 패키지 버전을 적는다: #1 SMP PREEMPT_DYNAMIC Debian 6.1.38-1 (2023-07-14)
_RUNNING_VERSION = re.compile(r"(\S+) \(\d{4}-\d\d-\d\d\)\s*$")


def _is_installed(status: str) -> bool:
    return status[1:2] in _INSTALLED_STATES  # 첫 문자는 보류 등 원하는 상태, 둘째 문자가 실제 상태다


class DpkgSoftware(SoftwareCollector):
    source = "dpkg"

    def __init__(self, runner: CommandRunner):
        self._runner = runner

    def _run(self) -> str:
        return run_checked(self._runner, DPKG_LIST_CMD).stdout

    def _parse(self, raw: Any) -> list[PackageRecord]:
        return [PackageRecord(self.source, name, version, arch, source_name, source_version, package_type="os", dependency_scope="unknown")
                for name, version, arch, status, source_name, source_version in tabbed_rows(raw, 6) if _is_installed(status)]


class DebianKernel(LinuxKernelCollector):
    def _run(self) -> tuple[str, str, str]:
        return (*super()._run(), run_checked(self._runner, ("uname", "-v")).stdout)

    def _query_packages(self) -> str:
        return run_checked(self._runner, DPKG_KERNEL_CMD, accept=(0, _NOT_FOUND)).stdout

    def _parse(self, raw: Any) -> KernelInfo:
        uname, packages, build = raw
        kernel = super()._parse((uname, packages))
        # ABI 가 그대로인 갱신은 이름이 같은 패키지로 나온다. 그때는 uname -r 이 새 커널과 같아 패키지 버전으로 구분한다.
        running = _RUNNING_VERSION.search(build)
        replaced = running and any(image.release == kernel.running and compare_versions(image.version, running[1]) > 0
                                   for image in self._parse_packages(packages))
        return replace(kernel, reboot_required=True) if replaced else kernel

    def _parse_packages(self, output: str) -> Iterator[InstalledKernel]:
        for name, version, status in tabbed_rows(output, 3):
            image = _KERNEL_IMAGE.fullmatch(name)
            if image and _is_installed(status) and not name.endswith(_DEBUG_SYMBOLS):
                release = image[1]
                yield InstalledKernel(release, _KERNEL_NUMBERS.sub("", release, count=1), version)
