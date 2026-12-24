"""버전 비교(근사). 숫자/문자 토큰 기반이며 dpkg·rpm 의 완전한 비교 규칙은 구현하지 않는다."""
from __future__ import annotations

import re
from functools import lru_cache
from typing import Iterable, NamedTuple

_TOKEN = re.compile(r"\d+|[A-Za-z]+")
# 커널 이름에 붙는 배포판과 아키텍처. 커널의 종류나 번호가 아니다.
_KERNEL_BUILD = re.compile(r"\b(?:(?:el|fc|amzn|deb)\d+(?:_\d+)?|bpo|x86_64|amd64|i[3-6]86|aarch64|arm64|armmp|ppc64le|powerpc64le|s390x|riscv64)")


def version_key(version: str) -> tuple[tuple[int, int, str], ...]:
    """숫자 토큰은 정수로, 문자 토큰은 소문자로 비교한다. 같은 위치에서는 숫자가 문자보다 새 버전."""
    return tuple(
        (1, int(tok), "") if tok.isdigit() else (0, 0, tok.lower())
        for tok in _TOKEN.findall(version)
    )


def compare_versions(a: str, b: str) -> int:
    ka, kb = version_key(a), version_key(b)
    return (ka > kb) - (ka < kb)


def latest_version(versions: Iterable[str]) -> str | None:
    return max(versions, key=version_key, default=None)


class KernelRelease(NamedTuple):
    numbers: tuple[int, ...]
    flavor: tuple[str, ...]  # 따로 갱신되는 커널의 종류(generic, aws, uek, rt …). 이름이 없는 커널은 비어 있다


@lru_cache(maxsize=4096)
def parse_kernel(release: str) -> KernelRelease:
    """`uname -r` 을 번호와 종류로 나눈다. 번호는 종류마다 따로 매기기도 해서 5.15.0-1004-aws 는 5.15.0-91-generic 보다 오래된 커널이다."""
    parts = re.findall(r"[0-9a-z]+", _KERNEL_BUILD.sub("", release.lower()))
    return KernelRelease(tuple(int(part) for part in parts if part.isdigit()),
                         tuple(part.rstrip("0123456789") for part in parts if not part.isdigit()))


def latest_kernel(running: str, installed: Iterable[str]) -> str:
    """실행 중인 커널과 종류가 같은 것 가운데 최신. 종류가 다르면 번호가 커도 재부팅해서 바뀔 커널이 아니다."""
    flavor = parse_kernel(running).flavor
    return max((release for release in (running, *installed) if parse_kernel(release).flavor == flavor), key=lambda release: parse_kernel(release).numbers)
