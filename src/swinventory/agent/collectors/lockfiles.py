"""잠금 파일 해석(순수 변환). 버전이 고정된 외부 라이브러리만 뽑는다.

저장소 안의 패키지(워크스페이스·경로 의존성)는 외부 라이브러리가 아니므로 내지 않는다. 이름이 사내 정보이기도 하다.
C# 에이전트와 같은 결과를 내야 하며 contracts/lockfile-vectors.json 이 두 구현의 기준이다.
"""
from __future__ import annotations

import codecs
import json
import re
from dataclasses import dataclass
from typing import Any, Callable, Iterator, Tuple

from swinventory.common.models import PackageRecord

RUNTIME, DEVELOPMENT, UNKNOWN = "runtime", "development", "unknown"

# 저장소들이 이름에 쓰는 글자만 받는다. 다른 글자로 채운 이름 수만 개는 스냅샷을 서버의 한도 밖으로 밀어내 그 서버의 수집 전체를 막는다.
# 따옴표와 역슬래시는 JSON 에서 두 배로 늘어나고, 쉼표와 여는 괄호는 서버가 값의 수로 센다. 길이도 서버가 받는 범위 안으로 묶는다.
_NAME = re.compile(r"[A-Za-z0-9@/:._~!*'()-]{1,256}")
_VERSION = re.compile(r"v?[0-9]+(?:(?:a|b|rc|alpha|beta|post|dev)[0-9]*|[-+._][0-9a-z][0-9a-z.+_-]*)?",
                      re.IGNORECASE | re.ASCII)
_MAX_VERSION = 128
_MAX_ENTRIES = 50_000  # 아주 큰 모노레포도 만 건 남짓이다

NPM_LOCKFILES = frozenset({"package-lock.json", "npm-shrinkwrap.json"})


class LockfileError(ValueError):
    """잠금 파일의 구조를 해석하지 못했다."""


@dataclass(frozen=True)
class Lockfile:
    name: str
    text: str
    manifest: str = ""  # 같은 폴더의 package.json


_Entry = Tuple[Any, Any, str]  # 파일에 적힌 그대로의 이름·버전과 범위. 형식은 parse_lockfile 이 검사한다
_Parser = Callable[[Lockfile], Iterator[_Entry]]


def is_lockfile(name: str) -> bool:
    return _format_key(name) in _FORMATS


def parse_lockfile(file: Lockfile) -> tuple[list[PackageRecord], int]:
    """(버전이 고정된 의존성, 이름이나 버전을 확인하지 못해 버린 항목 수). 구조가 깨졌으면 LockfileError."""
    source, parse = _FORMATS[_format_key(file.name)]
    packages: list[PackageRecord] = []
    rejected = 0
    for count, (name, version, scope) in enumerate(parse(file)):
        if count == _MAX_ENTRIES:
            raise LockfileError("항목이 너무 많다")
        if _valid(name, version):
            packages.append(PackageRecord(source, _normalize(source, name), version,
                                          package_type="library", dependency_scope=scope))
        else:
            rejected += 1
    return packages, rejected


def decode(data: bytes) -> str:
    """BOM 이 가리키는 인코딩으로 읽는다(PowerShell 의 `pip freeze >` 는 UTF-16 이다).

    UTF-8 이 아닌 주석 때문에 파일 전체를 버리지 않도록 깨진 바이트는 바꿔 읽는다. 그런 이름·버전은 형식 검사에서 걸린다.
    """
    utf16 = data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE))
    return data.decode("utf-16" if utf16 else "utf-8-sig", errors="replace")


def _format_key(name: str) -> str:
    name = name.lower()
    return "requirements.txt" if name.startswith("requirements") and name.endswith(".txt") else name


def _valid(name: Any, version: Any) -> bool:
    return (isinstance(name, str) and _NAME.fullmatch(name) is not None
            and isinstance(version, str) and len(version) <= _MAX_VERSION and _VERSION.fullmatch(version) is not None)


def _normalize(source: str, name: str) -> str:
    """이름을 가리지 않고 쓰는 저장소의 이름만 한 가지로 맞춘다. 젬은 RedCloth 처럼 대소문자가 이름의 일부다."""
    if source == "pypi":
        return re.sub(r"[-_.]+", "-", name).lower()  # PEP 503
    return name.lower() if source in {"composer", "nuget"} else name


# --- JSON 잠금 파일 ---

def _object(text: str) -> dict[str, Any]:
    try:
        # 숫자는 쓰지 않는다. 자릿수가 긴 정수를 변환하느라 멈추지 않게 버린다.
        value = json.loads(text, parse_int=lambda _: None)
    except (ValueError, RecursionError) as exc:
        raise LockfileError("JSON 이 아니다") from exc
    if not isinstance(value, dict):
        raise LockfileError("최상위가 객체가 아니다")
    return value


def _section(lock: dict[str, Any], key: str, kind: type) -> Any:
    value = lock.get(key)
    if value is None:
        return kind()
    if not isinstance(value, kind):
        raise LockfileError(f"{key} 의 형식이 올바르지 않다")
    return value


def _mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _npm(file: Lockfile) -> Iterator[_Entry]:
    direct = _npm_direct_scopes(file.manifest)  # 먼저 끝내 두 파일의 객체가 함께 메모리에 올라가지 않게 한다
    lock = _object(file.text)

    def scope(folder: str, top_level: bool, dev: Any) -> str:
        flagged = DEVELOPMENT if dev is True else RUNTIME if dev is False else UNKNOWN
        return direct.get(folder, flagged) if top_level else flagged

    packages = _section(lock, "packages", dict)  # v2·v3
    for key, entry in packages.items():
        entry = _mapping(entry)
        parent, installed, folder = f"/{key}".rpartition("/node_modules/")
        if installed and not entry.get("link") and not _text(entry.get("resolved")).startswith("file:"):
            yield entry.get("name") or folder, entry.get("version"), scope(folder, not parent, entry.get("dev"))
    if packages:
        return

    pending = [(_section(lock, "dependencies", dict), True, False)]  # v1
    while pending:
        dependencies, top_level, parent_dev = pending.pop()
        for name, entry in dependencies.items():
            entry = _mapping(entry)
            dev = parent_dev or entry.get("dev")
            if not _text(entry.get("version")).startswith("file:"):
                yield name, entry.get("version"), scope(name, top_level, dev)
            pending.append((_mapping(entry.get("dependencies")), False, dev is True))


def _npm_direct_scopes(manifest: str) -> dict[str, str]:
    try:
        package = _object(manifest)
    except LockfileError:
        return {}  # package.json 은 범위를 더 정확히 하는 데만 쓴다
    scopes = dict.fromkeys(_mapping(package.get("devDependencies")), DEVELOPMENT)
    for field in ("dependencies", "optionalDependencies"):
        scopes.update(dict.fromkeys(_mapping(package.get(field)), RUNTIME))
    return scopes


def _pipfile(file: Lockfile) -> Iterator[_Entry]:
    lock = _object(file.text)
    for section, scope in (("default", RUNTIME), ("develop", DEVELOPMENT)):
        for name, entry in _section(lock, section, dict).items():
            entry = _mapping(entry)
            location = _text(entry.get("path")) or _text(entry.get("file"))
            if not location or ("://" in location and not location.startswith("file:")):
                yield name, _text(entry.get("version")).removeprefix("=="), scope


def _composer(file: Lockfile) -> Iterator[_Entry]:
    lock = _object(file.text)
    for section, scope in (("packages", RUNTIME), ("packages-dev", DEVELOPMENT)):
        for package in map(_mapping, _section(lock, section, list)):
            if _mapping(package.get("dist")).get("type") != "path":
                yield package.get("name"), package.get("version"), scope


def _nuget(file: Lockfile) -> Iterator[_Entry]:
    for packages in _section(_object(file.text), "dependencies", dict).values():
        for name, package in _mapping(packages).items():
            package = _mapping(package)
            if package.get("type") != "Project":
                yield name, package.get("resolved"), UNKNOWN


# --- 줄 단위 잠금 파일 ---

def _lines(text: str) -> list[str]:
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if any(line.startswith(("<<<<<<< ", ">>>>>>> ")) for line in lines):
        raise LockfileError("병합 충돌이 풀리지 않았다")
    return lines


def _require(recognized: bool, lines: list[str]) -> None:
    """아는 구조가 하나도 없는데 내용이 있으면 의존성 0건이 아니라 다른 파일이다."""
    if not recognized and any(line.strip() and not line.startswith("#") for line in lines):
        raise LockfileError("잠금 파일의 구조가 아니다")


_TOML_KEY = re.compile(r"([A-Za-z0-9_-]+)[ \t]*=[ \t]*(.*)")
_TOML_STRING = re.compile(r"[\"']([^\"']+)[\"']")


def _toml_packages(text: str) -> Iterator[dict[str, list[str]]]:
    """[[package]] 마다 `키 → 값에 든 문자열들`. [package.source] 의 키에는 `source.` 를 붙인다.

    Python 3.9·3.10 에는 TOML 해석기가 없다. 도구가 만든 잠금 파일은 필요한 값을 한 줄에 하나씩 적어 이것으로 충분하다.
    """
    lines = _lines(text)
    _require(any(line.startswith("[") or _TOML_KEY.match(line) for line in lines), lines)
    package: dict[str, list[str]] | None = None
    prefix: str | None = None  # None 이면 이름이 같은 키가 섞이면 안 되는 다른 표
    for line in lines:
        if line.startswith("["):
            table = line.rstrip()
            if table == "[[package]]":
                if package is not None:
                    yield package
                package, prefix = {}, ""
            else:
                prefix = "source." if table == "[package.source]" else None
        elif package is not None and prefix is not None:
            pair = _TOML_KEY.match(line)
            if pair:
                package[prefix + pair[1]] = _TOML_STRING.findall(pair[2])
    if package is not None:
        yield package


def _poetry(file: Lockfile) -> Iterator[_Entry]:
    for package in _toml_packages(file.text):
        if package.get("source.type") in (["directory"], ["file"]):
            continue
        groups = {*package.get("groups", ()), *package.get("category", ())}
        scope = (RUNTIME if "main" in groups else
                 DEVELOPMENT if groups and groups <= {"dev", "test", "docs", "lint"} else UNKNOWN)
        yield _first(package, "name"), _first(package, "version"), scope


def _first(package: dict[str, list[str]], key: str) -> str | None:
    return next(iter(package.get(key, ())), None)


def _cargo(file: Lockfile) -> Iterator[_Entry]:
    for package in _toml_packages(file.text):
        if "source" in package:  # 워크스페이스·경로 크레이트에는 없다
            yield _first(package, "name"), _first(package, "version"), UNKNOWN


def _gemfile(file: Lockfile) -> Iterator[_Entry]:
    lines = _lines(file.text)
    _require(any(line in {"GEM", "GIT", "PATH", "DEPENDENCIES"} for line in lines), lines)
    section = ""
    for line in lines:
        if line and not line.startswith(" "):
            section = line
        elif section != "PATH" and re.match(r" {4}[^ ]", line):  # 더 들여 쓴 줄은 그 젬의 요구 조건이다
            name, _, version = line.strip(" )").partition(" (")
            yield name, version, UNKNOWN


def _gradle(file: Lockfile) -> Iterator[_Entry]:
    for line in map(str.strip, _lines(file.text)):
        coordinate, _, configurations = line.partition("=")
        if coordinate in {"", "empty"} or line.startswith("#"):
            continue
        package, _, version = coordinate.rpartition(":")
        yield package if ":" in package else None, version, _gradle_scope(configurations.lower().split(","))


def _gradle_scope(configurations: list[str]) -> str:
    names = [name.strip() for name in configurations if name.strip()]
    if names and all(name.startswith(("test", "dev", "androidtest")) for name in names):
        return DEVELOPMENT
    runtime = ("runtimeclasspath", "compileclasspath", "runtimeonly", "implementation", "api")
    return RUNTIME if any(marker in name for name in names for marker in runtime) else UNKNOWN


_PIN = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*)[ \t]*(?:\[[^\[\]]*\][ \t]*)?={2,3}[ \t]*([^ \t;,#]+)[ \t]*(.*)")


def _requirements(file: Lockfile) -> Iterator[_Entry]:
    development = re.search(r"(?:^|[-_.])(?:dev|test|lint|docs|ci)(?:$|[-_.])", file.name.lower()[:-len(".txt")])
    scope = DEVELOPMENT if development else RUNTIME
    for line in map(str.strip, _joined(_lines(file.text))):
        if not line or line.startswith(("#", "-", ".", "/", "file:")):  # 주석, 옵션(-e 포함), 로컬 경로
            continue
        pin = _PIN.fullmatch(line)
        rest = pin[3] if pin else ""
        if pin is None or (rest and not rest.startswith((";", "#", "--"))):
            yield None, None, scope
        else:
            # 조건식이 이 서버에서 참인지는 알 수 없다. 버전은 알리고 범위만 미확인으로 둔다.
            yield pin[1], pin[2], UNKNOWN if rest.startswith(";") else scope


def _joined(lines: list[str]) -> Iterator[str]:
    """줄 끝의 역슬래시로 이어진 줄을 합친다."""
    parts: list[str] = []
    for line in lines:
        if line.endswith("\\") and not line.lstrip().startswith("#"):
            parts.append(line[:-1])
        else:
            yield "".join([*parts, line])
            parts = []
    yield "".join(parts)


_FORMATS: dict[str, tuple[str, _Parser]] = {
    **dict.fromkeys(NPM_LOCKFILES, ("npm", _npm)),
    "pipfile.lock": ("pypi", _pipfile), "poetry.lock": ("pypi", _poetry), "requirements.txt": ("pypi", _requirements),
    "cargo.lock": ("cargo", _cargo), "composer.lock": ("composer", _composer),
    "packages.lock.json": ("nuget", _nuget), "gemfile.lock": ("rubygems", _gemfile),
    "gradle.lockfile": ("maven", _gradle),
}
