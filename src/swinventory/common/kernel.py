"""Linux 설치 패키지와 수집한 uname -r 값을 대조하기 위한 릴리스 이름."""
from __future__ import annotations

import re

RPM_KERNEL_PACKAGES = ("kernel-core", "kernel")


def kernel_release(source: str, name: str, version: str, arch: str) -> str | None:
    if source == "dpkg":
        # linux-image-generic 같은 메타 패키지는 릴리스를 식별하지 못한다.
        image = re.fullmatch(r"linux-image-(?:unsigned-)?([0-9].*)", name)
        return image[1] if image else None
    if source == "rpm" and name in RPM_KERNEL_PACKAGES and version and arch:
        return f"{version.rpartition(':')[-1]}.{arch}"
    return None
