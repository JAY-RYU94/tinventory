from __future__ import annotations

import re
from dataclasses import replace
from typing import Any, Iterator

from swinventory.agent.collectors.kernel import InstalledKernel, LinuxKernelCollector
from swinventory.agent.collectors.software import SoftwareCollector
from swinventory.agent.runtime.command import CommandRunner, run_checked, tabbed_rows
from swinventory.common.kernel import kernel_release
from swinventory.common.models import KernelInfo, PackageRecord
from swinventory.common.versioning import compare_versions

# dpkg-query 가 \t, \n 이스케이프를 직접 해석하므로 백슬래시 문자열 그대로 넘긴다.
DPKG_LIST_CMD = ("dpkg-query", "-W", r"-f=${Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\t${source:Package}\t${source:Version}\t${Built-Using}\n")
DPKG_KERNEL_CMD = ("dpkg-query", "-W", r"-f=${Package}\t${Version}\t${db:Status-Abbrev}\n", "linux-image-*")
_NOT_FOUND = 1  # dpkg-query 의 종료 코드. 오류는 2 다

# 새 버전의 파일이 풀려 있는 상태: 설치됨, 풀림, 설정 실패, 트리거 대기 두 가지.
_INSTALLED_STATES = frozenset("iUFWt")

_FOLDED = re.compile(r"\n[ \t]+")  # 긴 필드는 공백으로 시작하는 다음 줄에 이어 적는다
_BUILT_FROM = re.compile(r"(linux(?:-[a-z0-9.+-]+)?)\s*\(=\s*([^\s()]+)\)")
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
        return [PackageRecord(self.source, name, version, arch, *_origin(name, source_name, source_version, built), package_type="os", dependency_scope="unknown")
                for name, version, arch, status, source_name, source_version, built in tabbed_rows(_FOLDED.sub(" ", raw), 7) if _is_installed(status)]


def _origin(name: str, source_name: str, source_version: str, built: str) -> tuple[str, str]:
    """취약점 공지에 적히는 원본 패키지. 서명한 커널 이미지는 서명용 소스에서 나와 버전도 다르므로, 거기 쓴 커널 소스를 따로 읽는다. 여럿이면 어느 것인지 알 수 없다."""
    if source_name.startswith("linux-signed") and kernel_release("dpkg", name, "", ""):
        found = [match.groups() for part in built.split(",") if (match := _BUILT_FROM.fullmatch(part.strip()))]
        if len(found) == 1:
            return found[0]
    return source_name, source_version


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
            release = kernel_release("dpkg", name, version, "")
            if release and _is_installed(status) and not name.endswith(_DEBUG_SYMBOLS):
                yield InstalledKernel(release, _KERNEL_NUMBERS.sub("", release, count=1), version)
