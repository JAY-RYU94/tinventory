from __future__ import annotations

from typing import Any

from swinventory.agent.collectors.kernel import LinuxKernelCollector
from swinventory.agent.collectors.software import SoftwareCollector
from swinventory.agent.runtime.command import CommandError, CommandRunner, run_checked
from swinventory.common.kernel import RPM_KERNEL_PACKAGES, kernel_release
from swinventory.common.models import PackageRecord

RPM_FORMAT = r"%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n"
RPM_LIST_CMD = ("rpm", "-qa", "--qf", r"%{NAME}\t%{EVR}\t%{ARCH}\t%{SOURCERPM}\n")


def rpm_kernel_cmd(package: str) -> tuple[str, ...]:
    return ("rpm", "-q", "--qf", RPM_FORMAT, package)


def _split(line: str) -> list[str]:
    parts = line.split("\t")
    if len(parts) != 3:
        raise ValueError(f"예상치 못한 rpm 출력: {line!r}")
    return parts


def _source_package(filename: str, evr: str) -> tuple[str, str]:
    """SOURCERPM에서 이름·버전·릴리스를 분리한다. 패키지 이름에는 '-'가 들어갈 수 있다."""
    if not filename.endswith((".src.rpm", ".nosrc.rpm")) or "/" in filename:
        return "", ""
    parts = filename.rsplit(".", 2)[0].rsplit("-", 2)
    if len(parts) != 3 or not all(parts):
        return "", ""
    name, version, release = parts
    source_version = f"{version}-{release}"
    # 소스 파일명에는 epoch가 없다. 동일한 버전·릴리스일 때만 설치 EVR을 보존한다.
    return name, evr if evr.rpartition(":")[-1] == source_version else source_version


class RpmSoftware(SoftwareCollector):
    source = "rpm"

    def __init__(self, runner: CommandRunner):
        self._runner = runner

    def _run(self) -> str:
        return run_checked(self._runner, RPM_LIST_CMD).stdout

    def _parse(self, raw: Any) -> list[PackageRecord]:
        out: list[PackageRecord] = []
        for line in raw.splitlines():
            if not line.strip():
                continue
            fields = line.split("\t")
            if len(fields) not in {3, 4}:
                raise ValueError(f"예상치 못한 rpm 출력: {line!r}")
            name, version, arch = fields[:3]
            if name == "gpg-pubkey":
                continue
            version = version.removeprefix("0:")
            source = _source_package(fields[3], version) if len(fields) == 4 else ("", "")
            # 같은 (name, arch) 의 다중 버전(kernel-core 등)을 합치지 않고 그대로 보존한다.
            out.append(PackageRecord(self.source, name, version, arch, *source,
                                     package_type="os", dependency_scope="unknown"))
        return out


class RhelKernel(LinuxKernelCollector):
    def _list_installed(self) -> list[str]:
        for pkg in RPM_KERNEL_PACKAGES:
            res = self._runner.run(rpm_kernel_cmd(pkg))
            text = res.stderr + res.stdout
            if res.returncode != 0:
                if "is not installed" in text:
                    continue
                raise CommandError(f"rpm exited {res.returncode}: {text.strip()}")
            versions = []
            for line in res.stdout.splitlines():
                if line.strip():
                    release = kernel_release("rpm", *_split(line))
                    if release:
                        versions.append(release)
            if versions:
                return versions
        return []
