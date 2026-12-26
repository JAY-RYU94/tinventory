"""설치된 커널 패키지가 부팅했을 때 uname -r 이 보여 주는 이름."""
from __future__ import annotations

import re

RPM_KERNEL_PACKAGES = ("kernel-core", "kernel")
_DPKG_IMAGE = re.compile(r"linux-image-(?:unsigned-)?([0-9].*?)(?:-unsigned)?")


def kernel_release(source: str, name: str, version: str, arch: str) -> str | None:
    """커널 이미지가 아니면 None. linux-image-generic 같은 메타 패키지는 어느 릴리스인지 이름에 없다."""
    if source == "dpkg":
        image = _DPKG_IMAGE.fullmatch(name)
        return image[1] if image else None
    if source == "rpm" and name in RPM_KERNEL_PACKAGES and version and arch:
        return f"{version.rpartition(':')[-1]}.{arch}"
    return None
