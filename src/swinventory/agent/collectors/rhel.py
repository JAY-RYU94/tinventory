from __future__ import annotations

import re
from collections import Counter
from typing import Any, Iterator

from swinventory.agent.collectors.kernel import InstalledKernel, LinuxKernelCollector
from swinventory.agent.collectors.software import SoftwareCollector
from swinventory.agent.runtime.command import CommandRunner, run_checked, tabbed_rows
from swinventory.common.models import PackageRecord

RPM_LIST_CMD = ("rpm", "-qa", "--qf", r"%{NAME}\t%{EVR}\t%{ARCH}\t%{SOURCERPM}\n")
# `rpm -q 이름` 과 달리 맞는 패키지가 없어도 성공하고 빈 목록을 준다.
RPM_KERNEL_CMD = ("rpm", "-qa", "--qf", r"%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n", "kernel*")

_SOURCE_RPM = re.compile(r"(.+)-([^-]+-[^-]+)\.(?:no)?src\.rpm")
# 커널 이미지가 든 패키지. RHEL 8 부터 이미지는 -core 에 있고, -core 를 뗀 이름의 묶음 패키지가 같은 버전으로 함께 깔린다.
# -uki-virt 는 같은 커널을 가상 머신용으로 묶은 것이다. kernel6.12 는 Amazon Linux 2023, -lt 와 -ml 은 ELRepo 의 이름이다.
# 두 번째 묶음은 기본 커널과 한 소스로 만든 변형이다. uname 끝에 +rt, +64k 가 붙는다.
_KERNEL_IMAGE = re.compile(r"(kernel[\d.]*(?:-(?:uek|lt|ml|(rt|64k|rt-64k|kvm)))?)(?:-core|-uki-virt)?")


class RpmSoftware(SoftwareCollector):
    source = "rpm"

    def __init__(self, runner: CommandRunner):
        self._runner = runner

    def _run(self) -> str:
        return run_checked(self._runner, RPM_LIST_CMD).stdout

    def _parse(self, raw: Any) -> list[PackageRecord]:
        rows = [(name, version.removeprefix("0:"), arch, *_source(source_rpm))
                for name, version, arch, source_rpm in tabbed_rows(raw, 4) if name != "gpg-pubkey"]
        # 소스 rpm 의 파일 이름에는 epoch 이 없어 버전이 소스와 같은 패키지에서 얻는다. 하위 패키지는 epoch 을 따로 갖기도 하므로
        # (httpd 는 없고 mod_ssl 은 1) 소스와 이름이 같은 패키지를 먼저, 그것이 없으면 더 많은 쪽을, 같은 수이면 epoch 이 있는 쪽을 따른다.
        shared = Counter((source_name, version) for _, version, _, source_name, _ in rows)
        by_trust = sorted(rows, key=lambda row: (row[0] == row[3], shared[row[3], row[1]], ":" in row[1]))
        with_epoch = {(source_name, version.rpartition(":")[2]): version for _, version, _, source_name, _ in by_trust}
        # 같은 (name, arch) 의 다중 버전(kernel-core 등)을 합치지 않고 그대로 보존한다.
        return [PackageRecord(self.source, name, version, arch, source_name, with_epoch.get((source_name, source_version), source_version),
                              package_type="os", dependency_scope="unknown")
                for name, version, arch, source_name, source_version in rows]


def _source(source_rpm: str) -> tuple[str, str]:
    """openssl-3.0.7-27.el9.src.rpm → (openssl, 3.0.7-27.el9). 적혀 있지 않으면(`(none)`) 빈 값."""
    match = _SOURCE_RPM.fullmatch(source_rpm)
    return (match[1], match[2]) if match else ("", "")


class RhelKernel(LinuxKernelCollector):
    def _query_packages(self) -> str:
        return run_checked(self._runner, RPM_KERNEL_CMD).stdout

    def _parse_packages(self, output: str) -> Iterator[InstalledKernel]:
        for name, version, arch in tabbed_rows(output, 3):
            image = _KERNEL_IMAGE.fullmatch(name)
            if image:
                flavor, variant = image.groups()
                # 소스가 따로였던 옛 실시간 커널은 버전에 .rtNN 이 들어 있고 uname 에는 붙지 않는다.
                suffix = f"+{variant}" if variant and f".{variant}" not in version else ""
                yield InstalledKernel(f"{version}.{arch}{suffix}", flavor)
