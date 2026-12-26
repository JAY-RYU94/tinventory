"""설치된 커널 패키지가 부팅했을 때 uname -r 이 보여 주는 이름."""
from __future__ import annotations

import re

RPM_KERNEL_PACKAGES = ("kernel-core", "kernel")
_DPKG_IMAGE = re.compile(r"linux-image-(?:unsigned-)?(([0-9.]*[0-9]).*?)(?:-unsigned)?")
_DEBUG_SYMBOLS = ("-dbg", "-dbgsym")


def kernel_release(source: str, name: str, version: str, arch: str) -> str | None:
    """부팅하는 커널 이미지가 아니면 None. 메타 패키지와 디버그 기호는 부팅하지 않는다."""
    if source == "dpkg":
        image = _DPKG_IMAGE.fullmatch(name)
        # Debian 은 메타 패키지에도 번호를 적는다. linux-image-6.1-amd64 의 버전이 6.1.90-1 이면 6.1 의 최신을 따라가는 것이다.
        if not image or name.endswith(_DEBUG_SYMBOLS) or image[2].count(".") == 1 and version.startswith(f"{image[2]}."):
            return None
        return image[1]
    if source == "rpm" and name in RPM_KERNEL_PACKAGES and version and arch:
        return f"{version.rpartition(':')[-1]}.{arch}"
    return None
