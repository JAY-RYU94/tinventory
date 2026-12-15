from __future__ import annotations

import re
from typing import Any

from swinventory.agent.collectors.kernel import LinuxKernelCollector
from swinventory.agent.collectors.software import SoftwareCollector
from swinventory.agent.runtime.command import CommandError, CommandRunner, run_checked
from swinventory.common.kernel import kernel_release
from swinventory.common.models import PackageRecord

# dpkg-query 가 \t, \n 이스케이프를 직접 해석하므로 백슬래시 문자열 그대로 넘긴다.
DPKG_LIST_CMD = ("dpkg-query", "-W", r"-f=${Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\t${source:Package}\t${source:Version}\t${Built-Using}\n")
DPKG_KERNEL_CMD = ("dpkg-query", "-W", r"-f=${Package}\t${Version}\t${db:Status-Abbrev}\n", "linux-image-*")


def _split(line: str, fields: int) -> list[str]:
    parts = line.split("\t")
    if len(parts) != fields:
        raise ValueError(f"예상치 못한 dpkg-query 출력: {line!r}")
    return parts


class DpkgSoftware(SoftwareCollector):
    source = "dpkg"

    def __init__(self, runner: CommandRunner):
        self._runner = runner

    def _run(self) -> str:
        return run_checked(self._runner, DPKG_LIST_CMD).stdout

    def _parse(self, raw: Any) -> list[PackageRecord]:
        out: list[PackageRecord] = []
        # Debian control 필드의 줄바꿈은 공백으로 시작하는 이어쓰기다.
        for line in re.sub(r"\n[ \t]+", " ", raw).splitlines():
            if not line.strip():
                continue
            fields = line.split("\t", 6)
            if len(fields) not in {4, 6, 7}:
                raise ValueError(f"예상치 못한 dpkg-query 출력: {line!r}")
            name, version, arch, status = fields[:4]
            if status[1:2] != "i":  # 두 번째 문자가 실제 설치 상태다. 첫 문자는 보류 등 요청 상태다.
                continue
            source_name, source_version = fields[4:6] if len(fields) >= 6 else ("", "")
            if len(fields) == 7 and source_name.startswith("linux-signed") and kernel_release("dpkg", name, version, arch):
                # 서명 패키지와 실제 커널의 버전이 다를 수 있다. 명시된 원본이 하나일 때만 사용한다.
                built = [m.groups() for part in fields[6].split(",")
                         if (m := re.fullmatch(r"(linux(?:-[a-z0-9.+-]+)?)\s*\(=\s*([^\s()]+)\)", part.strip()))]
                if len(built) == 1:
                    source_name, source_version = built[0]
            out.append(PackageRecord(self.source, name, version, arch, source_name, source_version,
                                     package_type="os", dependency_scope="unknown"))
        return out


class DebianKernel(LinuxKernelCollector):
    def _list_installed(self) -> list[str]:
        res = self._runner.run(DPKG_KERNEL_CMD)
        if res.returncode == 1 and "no packages found" in (res.stderr + res.stdout):
            return []  # 컨테이너 등 linux-image 패키지가 없는 환경: 실패가 아니다
        if res.returncode != 0:
            raise CommandError(f"dpkg-query exited {res.returncode}: {(res.stderr or res.stdout).strip()}")
        out: list[str] = []
        for line in res.stdout.splitlines():
            if not line.strip():
                continue
            name, _version, status = _split(line, 3)
            release = kernel_release("dpkg", name, _version, "")
            if release and status[1:2] == "i":
                out.append(release)
        return out
