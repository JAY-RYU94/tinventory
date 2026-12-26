"""OSV 에 무엇을 묻고 답을 어떻게 읽는가. 배포판마다 공지에 적는 이름과 버전이 달라, 물은 대로 걸린 것이 답은 아니다. 통신과 저장소를 모른다."""
from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Collection, Iterable, Mapping, Set
from dataclasses import dataclass
from typing import Any

from swinventory.server.impact import LIBRARY_ECOSYSTEMS, Product, ecosystem, origin

type Query = tuple[str, str, str]  # (생태계, 공지에 적힌 패키지 이름, 버전)
type Package = tuple[str, str]     # 소스 패키지의 (이름, 버전)

_LOWEST = "0~0"  # 어느 버전보다도 낮아 그 패키지의 공지가 모두 걸린다. 0 은 0-0.25.20130910svn 보다 낮지 않다
_LONG_EPOCH = re.compile(r"[0-9]+([0-9]):(.+)")
_SIGNED_KERNEL = re.compile(r"linux-signed(?P<flavour>-.+?)??(?:-(?:amd64|arm64|i386|armhf|ppc64el|s390x|riscv64))?")
_BACKPORT = re.compile(r"(?P<version>.+)~bpo(?P<release>[0-9]+)\+.*")

# 장기 지원까지 끝나는 날. 우분투의 장기 지원판은 Pro 의 공지가 뒤를 잇고, 중간판은 나온 달부터 아홉 달이다.
_ENDS = {"Debian:6": "2016-02-29", "Debian:7": "2018-05-31", "Debian:8": "2020-06-30", "Debian:9": "2022-06-30", "Debian:10": "2024-06-30",
         "Debian:11": "2026-08-31", "Debian:12": "2028-06-30", "Debian:13": "2030-06-30"}
_UBUNTU_INTERIM = re.compile(r"Ubuntu:([0-9]{2})\.([0-9]{2})")
_INTERIM_MONTHS = 9


@dataclass(frozen=True)
class Question:
    """제품 버전 하나를 판정하려고 묻는 질의. 물을 수 없거나 묻지 않기로 했으면 비어 있다."""

    queries: frozenset[Query] = frozenset()
    every: bool = False    # 어느 소스 패키지인지 몰라 후보를 모두 물었다. 후보가 모두 걸려야 확정한다
    complete: bool = True  # 공지가 계속 나오는 배포판에 공지가 쓰는 이름으로 물었다. 아니면 걸린 것이 없어도 '일치 없음'이 아니다


def installed_products(rows: Iterable[Mapping[str, Any]]) -> dict[Product, set[Package]]:
    """판정할 수 있는 제품 버전과, 에이전트가 알려 준 그 소스 패키지. 배포판을 지원하지 않는 설치는 빠진다.

    소스를 보내지 않은 옛 에이전트의 설치에는 같은 배포판의 같은 버전에서 알게 된 소스를 모두 붙인다."""
    products: dict[Product, set[Package]] = {}
    known: dict[tuple[str, str, str, str], set[Package]] = defaultdict(set)
    for row in rows:
        if found := ecosystem(row["source"], row["os_name"], row["os_version"]):
            key = found, row["source"], row["name"], row["version"]
            packages = products.setdefault((*key, origin(row["source"], row["arch"], row["source_name"], row["source_version"])), set())
            if row["source_name"]:
                packages.add((row["source_name"], row["source_version"] or row["version"]))
                known[key] |= packages
    return {product: packages or known[product[:4]] for product, packages in products.items()}


def lacks_source(product: Product, packages: Collection[Package]) -> bool:
    """우분투 공지는 소스 패키지 이름으로만 적혀 있다. 그 이름을 보내지 않은 설치는 OSV 에 따로 물어야 한다."""
    return product[0].startswith("Ubuntu:") and not packages and bool(product[3])


def question(product: Product, packages: Collection[Package], today: str) -> Question:
    """OSV 에 물을 이름과 버전. 배포판마다 공지에 적는 이름이 다르다."""
    release, source, name, version, _ = product
    if source == "rubygems":  # 미리 빌드한 젬은 플랫폼까지 적혀 있다(1.16.4-x86_64-linux). 공지에는 버전만 있다
        version = version.partition("-")[0]
    if not version:  # 버전 없이 물으면 OSV 는 그 패키지의 공지를 모두 돌려준다
        return Question()
    itself = frozenset({(release, name, version)})
    if source in LIBRARY_ECOSYSTEMS:
        return Question(itself)
    sources = frozenset(_published(release, package, version) for package in packages)
    if release.startswith(("Rocky Linux:", "AlmaLinux:")):  # 소스 이름만 적은 공지와 바이너리 이름을 적은 공지가 섞여 있다
        return Question(sources | itself, complete=bool(sources))
    return Question(sources, every=True, complete=all(_supported(query[0], today) for query in sources)) if sources else Question(itself, complete=False)


def _published(release: str, package: Package, version: str) -> Query:
    """설치된 소스 패키지를 공지가 적는 대로 바꾼다. version 은 바이너리의 버전이다."""
    name, built = package
    if signed := _SIGNED_KERNEL.fullmatch(name):
        # 서명한 커널 이미지는 소스가 따로 있지만(linux-signed-amd64 6.1.90+1) 공지는 원본(linux)에만 있다. 원본의 버전은 바이너리의 버전과 같다.
        name, built = f"linux{signed['flavour'] or ''}", version
    if release.startswith("Debian:") and (backport := _BACKPORT.fullmatch(built)):
        # 백포트는 다음 릴리스의 버전을 옮긴 것이다. 설치한 릴리스에서 고친 버전보다 늘 높아 그대로 견줄 수 없다.
        return f"Debian:{int(backport['release']) + 1}", name, backport["version"]
    return release, name, built


def _supported(release: str, today: str) -> bool:
    """지원이 끝난 배포판에서는 새로 찾은 취약점과 고치지 않은 취약점이 공지에서 빠진다."""
    if interim := _UBUNTU_INTERIM.fullmatch(release):
        year, month = divmod(12 * int(interim[1]) + int(interim[2]) - 1 + _INTERIM_MONTHS, 12)
        return today[:7] <= f"20{year:02}-{month + 1:02}"
    return today <= _ENDS.get(release, today)


def alongside(query: Query) -> tuple[Query, ...]:
    """답을 바로잡으려고 함께 물을 질의. corrected 가 읽는다."""
    release, name, version = query
    if release.startswith("Ubuntu:") and release.endswith(":LTS"):
        pro = release.replace("Ubuntu:", "Ubuntu:Pro:", 1)
        return (pro, name, version), (pro, name, _LOWEST)
    if release.startswith("Rocky Linux:") and (epoch := _LONG_EPOCH.fullmatch(version)):
        return (release, name, f"{epoch[1]}:{epoch[2]}"), (release, name, f"{epoch[1]}:999999999")
    return ()


def corrected(query: Query, answers: Mapping[Query, Set[str]]) -> Set[str]:
    """질의에 걸린 공지. answers 에는 alongside 의 답도 있어야 한다."""
    found, extra = answers[query], [answers[other] for other in alongside(query)]
    if not extra:
        return found
    if query[0].startswith("Ubuntu:"):
        # 표준 지원이 끝난 뒤의 취약점과 유료 지원으로만 고친 버전은 Pro 에 적힌다. Pro 가 다룬 공지는 Pro 의 답을 따른다.
        pro, known_to_pro = extra
        return found - known_to_pro | pro
    # Rocky 공지는 두 자리 epoch 의 뒷자리만 적는다(bind 의 32:9.16.23 을 2:9.16.23 으로). 그대로 물으면 설치본이 늘 더 새것이라 걸리지 않는다.
    # 그 epoch 에 있을 수 없이 높은 버전에도 걸리는 공지는 epoch 을 온전히 적은 것이라, 줄인 버전과 견줄 수 없다.
    short, highest = extra
    return found | short - highest


def everything(query: Query) -> Query:
    """그 패키지의 공지를 버전과 관계없이 모두 묻는 질의."""
    return *query[:2], _LOWEST
