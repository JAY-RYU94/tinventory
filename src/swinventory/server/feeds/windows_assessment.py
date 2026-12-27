"""NVD 의 CPE 조건이 설치된 Windows 와 거기 설치된 프로그램에 맞는지 판정하는 순수 함수."""
from __future__ import annotations

import json
import re
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from functools import lru_cache, partial
from itertools import zip_longest
from typing import Any

from swinventory.server.feeds.base import dicts
from swinventory.server.impact import (ANY_WINDOWS, CONFIRMED, IMPACTS, NEEDS_REVIEW, NOT_ASSESSED, PENDING, PROGRAM_SOURCE, WINDOWS_NAME, WINDOWS_SOURCE,
                                       Assessment, Finding, Product, ecosystem)

type Version = tuple[int, ...]
type Judged = tuple[bool | None, bool | None]  # (조건이 맞는지, 판정할 제품이 취약하다고 적혀 있는지). None 은 근거가 모자라 알 수 없다는 뜻이다

_NUMERIC_VERSION = re.compile(r"\d+(?:\.\d+)*")
_BOUNDS = {"versionStartIncluding": (0, 1), "versionStartExcluding": (1,), "versionEndIncluding": (-1, 0), "versionEndExcluding": (-1,)}
_AT_VERSION = ("versionStartExcluding", "versionEndIncluding")  # 적힌 버전 그 자체가 경계에 걸리는 조건
_ANY = ("*", "-")
_ARCHITECTURES = ("x64", "x86", "arm64")
# 빌드 번호로 정해지는 커널 버전. 예전 에이전트는 이 빌드에도 10.0 을 붙여 보낸다.
_KERNELS = {6002: (6, 0), 6003: (6, 0), 7600: (6, 1), 7601: (6, 1), 9200: (6, 2), 9600: (6, 3)}
_RELEASES = {10240: "1507"}  # 레지스트리에 릴리스가 없는 Windows 10 의 첫 판. 에이전트는 그 자리에 빌드 번호를 보낸다
_WINDOWS_11 = 22000
_LAST_WITHOUT_ARM = 17763  # 1809 까지는 지원이 남은 판(LTSC)이 x86·x64 뿐이다

_COMPONENT = re.compile(r"(?<!\\):")
# JSON 원문에서 프로그램의 제조사와 제품, 판(sw_edition). 원문에는 백슬래시가 둘씩 적힌다
_NAMED = re.compile(r'cpe:2\.3:a:((?:[^:\\"]|\\\\.)+):((?:[^:\\"]|\\\\.)+):(?:(?:[^:\\"]|\\\\.)*:){4}((?:[^:\\"]|\\\\.)*):')
_CPU = {"x64": "x64", "amd64": "x64", "x86_64": "x64", "x86": "x86", "i386": "x86", "arm64": "arm64", "aarch64": "arm64"}
_BUILDS = {*_CPU, "32-bit", "64-bit", "32비트", "64비트"}
_LANGUAGE = re.compile(r"[a-z]{2}(?:-[A-Z]{2})?")
_OTHER_SYSTEMS = {"linux", "linux_kernel", "android", "macos", "mac_os_x", "iphone_os", "ipados", "ios", "unix"}
# 앞선 제품의 이름을 그대로 쓰는 프로그램. NVD 에는 적어 둔 버전부터 다른 제품이다
_SUCCESSORS = {"microsoft edge": (79, "microsoft edge chromium"), "adobe acrobat": (15, "adobe acrobat dc"), "adobe acrobat reader": (15, "adobe acrobat reader dc")}


@dataclass(frozen=True)
class System:
    """판정이 같은 Windows. names 는 NVD 의 제품 이름이고 뒤의 것에는 릴리스까지 적혀 있다."""

    names: tuple[str, str]
    release: str
    r2: bool | None                # Server 2008 과 2012 에만 있다. NVD 는 R2 를 제품 이름이 아니라 버전 칸에 적는다
    build: Version
    architectures: tuple[str, ...]  # 이 Windows 가 도는 CPU 구조. 에이전트는 어느 것인지 보내지 않는다

    @classmethod
    def of(cls, name: str, release: str, version: str) -> System:
        found, build = WINDOWS_NAME.search(name.casefold()), _numbers(version) or ()
        number = build[2] if len(build) > 2 else 0
        build, release = _KERNELS.get(number, build[:2]) + build[2:], _RELEASES.get(number) or re.sub(r"[^a-z0-9.]+", "", release.casefold())
        if year := found["server"]:
            product, architectures = f"windows_server_{year}", ("x64",)
        else:  # Windows 11 의 레지스트리에는 이름이 Windows 10 으로 적혀 있다
            client = "11" if found["client"] == "10" and number >= _WINDOWS_11 else found["client"]
            product = f"windows_{client}"
            architectures = ("x64", "arm64") if client == "11" else _ARCHITECTURES if number > _LAST_WITHOUT_ARM else ("x64", "x86")
        return cls((product, f"{product}_{release}"), release, bool(found["r2"]) if year in ("2008", "2012") else None, build, architectures)


@dataclass(frozen=True)
class Program:
    """판정이 같은 설치 프로그램. title 은 표시 이름에서 버전과 구조, 언어를 뺀 것이다."""

    title: str
    version: str
    arch: str
    former: str = ""  # 이 제품이 이어받은 앞선 제품의 이름

    @classmethod
    def of(cls, name: str, version: str, arch: str) -> Program:
        shown = _without_build(name.strip())
        front, _, last = shown.rpartition(" ")
        title = _title(front if front and _begins(version, last) else shown)
        former = next((name for name, (since, successor) in _SUCCESSORS.items() if title in (name, successor) and _reaches(version, since)), "")
        return cls(_SUCCESSORS[former][1] if former else title, version.casefold(), _CPU.get(arch.casefold(), ""), former)

    def called(self, names: Sequence[str], match: Mapping[str, Any], parts: Sequence[str]) -> str:
        """조건이 이 프로그램을 부르는 이름. NVD 는 새 제품의 취약점을 앞선 이름으로 적기도 하는데, 새 제품의 버전이 함께 적혀 있어야 새 제품의 것이다."""
        if self.title in names or self.former not in names:
            return self.title if self.title in names else ""
        since, _ = _SUCCESSORS[self.former]
        return self.former if any(_reaches(str(version), since) for version in (parts[5], *map(match.get, _BOUNDS))) else ""


@dataclass
class _Installed:
    """같은 프로그램으로 판정하는 설치. systems 는 이 프로그램이 도는 Windows 마다 그 생태계의 이름이다."""

    products: set[tuple[str, str, str]] = field(default_factory=set)  # (표시 이름, 버전, 구조)
    systems: dict[System | None, set[str]] = field(default_factory=lambda: defaultdict(set))
    named: bool = False                                                # NVD 에 제조사와 제품이 모두 맞는 이름이 있다
    findings: dict[str, Finding] = field(default_factory=dict)
    exceptions: dict[System | None, dict[str, Finding | None]] = field(default_factory=lambda: defaultdict(dict))


def assess(systems: Iterable[Mapping[str, Any]], programs: Iterable[Mapping[str, Any]], cves: Iterable[tuple[str, str]], otherwise: str) -> Iterator[Assessment]:
    """systems 는 설치된 Windows 의 이름·릴리스(os_version)·빌드(version)이고, programs 는 설치 프로그램과 그 Windows 다. cves 는 번호와 조건의 JSON 원문이다.
    제품 판(Standard, Datacenter)은 판정에 영향이 없다.

    답이 같은 프로그램은 묶음 하나로 만든다. 크롬 하나에 취약점이 수천 건이라, 버전마다 따로 두면 버전을 지어내 보낸 서버 한 대의 답이 수백만 줄이 된다."""
    places: dict[System, set[Product]] = defaultdict(set)
    for row in systems:
        if place := ecosystem(WINDOWS_SOURCE, row["name"], row["os_version"]):
            places[System.of(row["name"], row["os_version"], row["version"])].add((place, WINDOWS_SOURCE, row["name"], row["version"], ""))
    findings: dict[System, dict[str, Finding]] = {system: {} for system in places}
    rows = list(programs)
    installed, by_title = _installed(row for row in rows if row["version"])
    for cve_id, text in cves:
        titles = {name for named in _NAMED.findall(text) for name in _names(*(value.replace("\\\\", "\\") for value in named))} & by_title.keys()
        about_windows = findings and "cpe:2.3:o:microsoft:windows" in text
        if not titles and not about_windows:
            continue
        configurations = json.loads(text)
        shared: dict[Finding, Finding] = {}
        for system, found in findings.items() if about_windows else ():
            if finding := _finding(configurations, system, shared):
                found[cve_id] = finding
        for program in {program for title in titles for program in by_title[title]}:
            _judge_program(cve_id, configurations, text, program, installed[program], shared)
    for system, products in places.items():
        yield Assessment(sorted(products), findings[system], otherwise)
    if unversioned := {(ANY_WINDOWS, PROGRAM_SOURCE, row["name"], "", row["arch"]) for row in rows if not row["version"]}:
        yield Assessment(sorted(unversioned), {}, IMPACTS[NOT_ASSESSED])  # 버전을 모르면 견줄 것이 없다
    groups: dict[tuple[frozenset[tuple[str, Finding]], str], list[Product]] = defaultdict(list)
    for item in installed.values():
        # 다 받은 NVD 에 제조사까지 맞는 이름이 없으면 걸린 것이 없어도 없는 것이 아니다.
        remaining = otherwise if item.named or otherwise == IMPACTS[PENDING] else IMPACTS[NOT_ASSESSED]
        groups[frozenset(item.findings.items()), remaining] += [(ANY_WINDOWS, PROGRAM_SOURCE, *product) for product in sorted(item.products)]
        for system, changed in item.exceptions.items():
            found = frozenset((cve_id, finding) for cve_id, finding in {**item.findings, **changed}.items() if finding)
            groups[found, remaining] += [(place, PROGRAM_SOURCE, *product) for place in sorted(item.systems[system]) for product in sorted(item.products)]
    for (found, remaining), products in groups.items():
        yield Assessment(products, dict(found), remaining)


def _installed(rows: Iterable[Mapping[str, Any]]) -> tuple[dict[Program, _Installed], dict[str, list[Program]]]:
    installed: dict[Program, _Installed] = defaultdict(_Installed)
    for row in rows:
        item = installed[Program.of(row["name"], row["version"], row["arch"])]
        item.products.add((row["name"], row["version"], row["arch"]))
        system = System.of(row["os_name"], row["os_version"], row["os_build"]) if WINDOWS_NAME.search(row["os_name"].casefold()) else None
        item.systems[system].add(ecosystem(PROGRAM_SOURCE, row["os_name"], row["os_version"], row["os_build"]) or "")
    by_title: dict[str, list[Program]] = defaultdict(list)
    for program in installed:
        for title in filter(None, (program.title, program.former)):
            by_title[title].append(program)
    return installed, by_title


# ---- 이름

def _title(value: str) -> str:
    """단어를 나누는 글자만 맞춘다. 일부만 같거나 비슷한 이름을 같은 제품으로 보지 않는다."""
    return re.sub(r"[_\s-]+", " ", value.casefold()).strip()


def _without_build(name: str) -> str:
    """이름 끝의 (x64), (64-bit), (x64 edition), (x64 en-US) 를 뗀다. 다른 말이 섞인 괄호는 (Viewer) 처럼 이름의 일부다."""
    front, _, inside = name.removesuffix(")").rpartition(" (")
    words = inside.split() if front and name.endswith(")") else []
    builds = [word for word in words if word.casefold() in _BUILDS]
    rest = [word for word in words if word.casefold() not in (*_BUILDS, "edition") and not _LANGUAGE.fullmatch(word)]
    return front.rstrip() if builds and not rest else name


def _begins(version: str, written: str) -> bool:
    """표시 이름 끝에 적힌 것이 이 버전이거나 그 앞부분인가. 7-Zip 은 이름에 24.06 이라고 적고 버전은 24.06.00.0 이다."""
    installed, shown = _numbers(version), _numbers(written)
    return written == version != "" or bool(installed and shown and installed[:len(shown)] == shown and "." in written)


@lru_cache(maxsize=65536)
def _names(vendor: str, product: str, edition: str) -> tuple[str, ...]:
    """CPE 의 제조사와 제품이 표시 이름에 적히는 모양. 첫째는 'Mozilla Firefox ESR' 처럼 판까지 다 적은 것이고 둘째는 판을 뺀 것이다.
    셋째에는 제조사가 없어 다른 제조사의 제품일 수 있다."""
    vendor, product, edition = (_title(re.sub(r"\\(.)", r"\1", value)) for value in (vendor, product, "" if edition in _ANY else edition))
    if not vendor or not product:
        return ()
    full = product if product.startswith(f"{vendor} ") else f"{vendor} {product}"
    return f"{full} {edition}".rstrip(), full, product


# ---- 조건

def _finding(configurations: Sequence[Mapping[str, Any]], system: System, shared: dict) -> Finding | None:
    """이 Windows 가 도는 모든 CPU 구조에서 맞으면 확정하고, 일부에서만 맞거나 조건을 확인할 수 없으면 사람이 본다."""
    grounds: set[str] = set()
    states = {architecture: _any(configurations, partial(_about_system, system, architecture, grounds)) for architecture in _ARCHITECTURES}
    if all(states[architecture] for architecture in system.architectures):
        return _found(CONFIRMED, grounds, shared)
    return None if set(states.values()) == {False} else _found(NEEDS_REVIEW, grounds, shared)


def _judge_program(cve_id: str, configurations: Sequence[Mapping[str, Any]], text: str, program: Program, item: _Installed, shared: dict) -> None:
    """어느 Windows 인지 모르는 채로 한 판정이 기본이고, 조건에 특정 Windows 가 적혀 있으면 이 프로그램이 도는 Windows 마다 따로 본다."""
    def judged(system: System | None) -> Finding | None:
        grounds: set[str] = set()
        states = {_any(configurations, partial(_about_program, program, system, architecture, grounds, item)) for architecture in (system.architectures if system else ("",))}
        return None if states == {False} else _found(CONFIRMED if states == {True} else NEEDS_REVIEW, grounds, shared)

    common = judged(None)
    if common:
        item.findings[cve_id] = common
    if "cpe:2.3:o:microsoft:windows_" in text:
        for system in item.systems:
            if system and (found := judged(system)) != common:
                item.exceptions[system][cve_id] = found


def _found(rank: int, grounds: set[str], shared: dict[Finding, Finding]) -> Finding:
    """같은 판정은 하나를 함께 쓴다. Windows 취약점은 만 건이 넘고 빌드마다, 프로그램의 버전마다 판정이 있다."""
    finding = Finding(IMPACTS[rank], tuple(sorted(grounds)))
    return shared.setdefault(finding, finding)


def _any(nodes: Sequence[Mapping[str, Any]], judge: Callable[[Mapping[str, Any], Sequence[str]], Judged]) -> bool | None:
    return _evaluate({"nodes": nodes}, judge)[1]


def _evaluate(node: Mapping[str, Any], judge: Callable[[Mapping[str, Any], Sequence[str]], Judged]) -> Judged:
    results = [judge(match, _parts(criteria) if isinstance(criteria := match.get("criteria"), str) else ()) for match in dicts(node.get("cpeMatch"))]
    results += [_evaluate(child, judge) for child in dicts(node.get("nodes"))]
    if not results:
        return None, False
    states, targets = zip(*results)
    # 다른 조건이 맞아도 판정할 제품에 대해 모르는 것은 그대로 모르는 것이다.
    found = True if True in targets else None if None in targets else False
    if str(node.get("operator") or "OR").upper() == "AND":
        state = False if False in states else None if None in states else True
        found = False if state is False else None if state is None and found else found
    else:
        state = True if True in states else None if None in states else False
    if node.get("negate") is True:
        return (None if found is not False or state is None else not state), False
    return state, found


@lru_cache(maxsize=65536)
def _parts(criteria: str) -> tuple[str, ...]:
    """CPE 의 열세 칸. 모양이 다르면 비어 있다. 같은 조건을 설치마다 다시 나누지 않는다."""
    parts = _COMPONENT.split(criteria.casefold())
    return tuple(re.sub(r"\\(.)", r"\1", part) for part in parts) if len(parts) == 13 and parts[:2] == ["cpe", "2.3"] else ()


def _note(match: Mapping[str, Any]) -> str:
    return " ".join([match["criteria"], *(f"{key}={match[key]}" for key in _BOUNDS if match.get(key) is not None)])


def _about_system(system: System, architecture: str, grounds: set[str], match: Mapping[str, Any], parts: Sequence[str]) -> Judged:
    if not parts or parts[2] != "o":
        return None, False  # 다른 제품이 함께 있어야 하는 조건은 확인할 수 없다
    state = _windows(match, parts, system, architecture, vulnerable := match.get("vulnerable") is True)
    if not vulnerable or state is False or parts[4] == "windows":
        return state, False
    grounds.add(_note(match))
    return state, state


def _about_program(program: Program, system: System | None, architecture: str, grounds: set[str], item: _Installed,
                   match: Mapping[str, Any], parts: Sequence[str]) -> Judged:
    if not parts:
        return None, False
    if parts[2] == "o":
        return _windows(match, parts, system, architecture, False), False
    names = _names(parts[3], parts[4], parts[9]) if parts[2] == "a" and "*" not in parts[3:5] else ()
    title = program.called(names, match, parts)
    if not title:
        return None, False
    item.named |= title in names[:2]
    state = _program(match, parts, program, title == names[0])
    if match.get("vulnerable") is not True or state is False:
        return state, False
    grounds.add(_note(match))
    return state, state


def _windows(match: Mapping[str, Any], parts: Sequence[str], system: System | None, architecture: str, affected: bool) -> bool | None:
    """이 Windows 를 가리키는 조건인가. affected 가 아니면 프로그램이 도는 환경을 적은 것이라 이름만 맞아도 된다."""
    if parts[3] != "microsoft" or not parts[4].startswith("windows"):
        return False
    unbounded = not any(match.get(key) is not None for key in _BOUNDS)
    if parts[4] == "windows":
        return True if parts[5] in _ANY and parts[11] in _ANY and unbounded else None
    if system is None:
        return None
    if parts[4] not in system.names or parts[11] not in (*_ANY, architecture):
        return False
    state = _affected(match, parts[4], parts[5], system)
    return True if state is None and not affected and unbounded and parts[5] in (*_ANY, "r2", system.release) else state


def _affected(match: Mapping[str, Any], name: str, version: str, system: System) -> bool | None:
    """버전 칸과 패치 빌드 범위가 맞는지. 어느 빌드에서 고쳤는지 적혀 있지 않으면 설치된 빌드로는 알 수 없다."""
    exact = _numbers(version)
    if exact and len(exact) > 1:
        return None if len(system.build) < 4 or len(exact) < 4 else exact == system.build
    if system.r2 is not None and version != "*" and system.r2 != (version == "r2"):
        return False
    if version not in ("*", "-", "r2") and system.r2 is None and version != system.release and not version.startswith("sp"):
        return False  # windows_server_2016:1909 처럼 릴리스를 적은 조건
    known = None
    for key, allowed in _BOUNDS.items():
        if match.get(key) is None:
            continue
        bound = _numbers(str(match[key]))
        if bound is None or len(bound) < 4 or len(system.build) < 4:
            return None
        if bound[:3] != system.build[:3]:
            # 릴리스까지 적은 제품에 다른 빌드의 번호가 적힌 것은 자료의 오류라 견줄 수 없다. 이름만 적은 제품에서는 먼저 나온 빌드의 조건이다.
            if name == system.names[0] and bound < system.build:
                return False
            return None
        if (system.build > bound) - (system.build < bound) not in allowed:
            return False
        known = True
    return known


def _program(match: Mapping[str, Any], parts: Sequence[str], program: Program, exact: bool) -> bool | None:
    """설치된 프로그램이 조건의 버전 범위 안에 있는지. exact 가 아니거나(제조사나 판을 모른다) 언어·플랫폼처럼 수집하지 않는 것이 적혀 있으면 알 수 없다."""
    if parts[10] in _OTHER_SYSTEMS:
        return False
    certain = exact and parts[10] in ("windows", *_ANY) and all(parts[i] in _ANY for i in (6, 7, 8, 12))
    if parts[11] not in _ANY:
        wanted = _CPU.get(parts[11])
        if wanted and program.arch and wanted != program.arch:
            return False
        certain = certain and bool(wanted and program.arch)
    for key, allowed in _BOUNDS.items():
        if match.get(key) is None:
            continue
        order = _compared(program.version, bound := str(match[key]))
        if order is None or key in _AT_VERSION and _with_build(program.version, bound):
            certain = False
        elif order not in allowed:
            return False
    if parts[5] == "-" and all(match.get(key) is None for key in _BOUNDS):
        certain = False  # 버전을 적지 않은 조건이다. 고친 버전이 있는지 알 수 없다
    elif parts[5] not in _ANY:
        if "*" in parts[5] or "?" in parts[5] or _with_build(program.version, parts[5]):
            certain = False
        elif _compared(program.version, parts[5]) != 0 and program.version != parts[5]:
            return False
    return True if certain else None


def _compared(left: str, right: str) -> int | None:
    a, b = _numbers(left), _numbers(right)
    if a is None or b is None:
        return None
    a, b = zip(*zip_longest(a, b, fillvalue=0))  # 1.2 와 1.2.0 은 같은 버전이다
    return (a > b) - (a < b)


def _with_build(version: str, written: str) -> bool:
    """적힌 버전에 빌드 번호가 더 붙은 설치인가(6.0.11 과 6.0.11.2400). 적힌 그 버전인지 그 뒤에 나온 것인지 번호로는 알 수 없다."""
    return _compared(version, written) == 1 and _begins(version, written)


def _reaches(version: str, since: int) -> bool:
    return (_numbers(version) or (0,))[0] >= since


def _numbers(version: str) -> Version | None:
    return tuple(map(int, version.split("."))) if _NUMERIC_VERSION.fullmatch(version) else None
