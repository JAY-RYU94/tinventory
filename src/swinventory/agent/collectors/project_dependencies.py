"""프로젝트 폴더를 훑어 잠금 파일에 고정된 외부 라이브러리를 수집한다.

파일 내용과 경로는 보내지 않는다. 읽지 못한 폴더나 깨진 파일은 건너뛰고 그 수를 부분 수집 사유로 알린다.
"""
from __future__ import annotations

import logging
import os
import time
from collections import Counter, deque
from operator import attrgetter
from typing import Callable, Iterator

from swinventory.agent.collectors.base import Partial
from swinventory.agent.collectors.lockfiles import (
    DEVELOPMENT, RUNTIME, UNKNOWN, Lockfile, decode, is_lockfile, parse_lockfile,
)
from swinventory.agent.collectors.software import SoftwareCollector
from swinventory.agent.runtime.directory import DirectoryEntry, DirectoryScanner, FileTooLargeError
from swinventory.common.models import PackageRecord

log = logging.getLogger("swinventory.agent")

_MAX_DEPTH = 20
_MAX_DIRECTORIES = 50_000
_MAX_LOCKFILES = 2_000
_MAX_FILE_BYTES = 8 * 1024 * 1024
_MAX_PACKAGES = 50_000
_MAX_SECONDS = 60  # 다른 수집기까지 합쳐 systemd 유닛의 제한 시간 안에 끝나야 한다

# 설치된 패키지·빌드 산출물·OS 폴더. 그 안의 잠금 파일은 이 서버의 프로젝트가 쓰는 의존성이 아니다.
# lost+found 와 /opt/containerd(Docker 서버마다 있다)는 root 만 읽어, 빼지 않으면 그런 서버가 늘 부분 수집이 된다.
_SKIP_DIRS = frozenset({
    "node_modules", "vendor", "site-packages", "dist-packages", "venv", "env", "__pycache__",
    "dist", "build", "target", "bin", "obj", "lost+found", "containerd",
    "appdata", "windows", "program files", "program files (x86)",
})

MISSING_ROOT = "찾지 못한 경로"
UNREADABLE_DIRECTORY = "읽지 못한 폴더"
TOO_DEEP = "너무 깊은 폴더"
UNREADABLE_FILE = "읽지 못한 잠금 파일"
TOO_LARGE = "너무 큰 잠금 파일"
UNPARSABLE = "해석하지 못한 잠금 파일"
UNVERIFIED = "이름이나 버전을 확인하지 못한 항목"
_REASONS = (MISSING_ROOT, UNREADABLE_DIRECTORY, TOO_DEEP, UNREADABLE_FILE, TOO_LARGE, UNPARSABLE, UNVERIFIED)

_SCOPE_PRIORITY = {UNKNOWN: 0, DEVELOPMENT: 1, RUNTIME: 2}


class ProjectScanError(RuntimeError):
    """폴더를 하나도 읽지 못했다. 0건으로 알리면 서버가 전부 제거된 것으로 본다."""


class _LimitReached(Exception):
    """훑기를 멈출 한도. 그때까지 찾은 것은 부분 결과로 쓴다."""


class _Skipped:
    """건너뛴 이유와 횟수. 경로는 서버로 보내지 않고 로컬 로그에만 남긴다."""

    def __init__(self) -> None:
        self._counts: Counter[str] = Counter()
        self._limit = ""

    def add(self, reason: str, where: str, count: int = 1) -> None:
        self._counts[reason] += count
        log.debug("프로젝트 스캔: %s(%d) %r", reason, count, where)

    def stop(self, limit: str) -> None:
        self._limit = f"{limit}에서 멈춤"

    def summary(self) -> str:
        """부분 수집 사유. 전부 읽었으면 빈 문자열."""
        counted = [f"{reason} {self._counts[reason]}개" for reason in _REASONS if self._counts[reason]]
        return ", ".join([*counted, self._limit] if self._limit else counted)


class _LockfileScan:
    """경로들을 얕은 곳부터 훑으며 (경로, 잠금 파일)을 하나씩 읽어 준다.

    파일을 한꺼번에 메모리에 올리지 않도록 꺼내는 만큼만 진행한다. 이름순이라 한도에 걸려도 회차마다 결과가 같다.
    """

    def __init__(self, scanner: DirectoryScanner, roots: list[str] | None, clock: Callable[[], float]):
        self._scanner = scanner
        self._roots = roots
        self._clock = clock
        self._readable = False
        self.skipped = _Skipped()

    def __iter__(self) -> Iterator[tuple[str, Lockfile]]:
        try:
            yield from self._walk()
        except _LimitReached as limit:
            self.skipped.stop(str(limit))
        if not self._readable and self.skipped.summary():
            raise ProjectScanError(f"프로젝트 폴더를 하나도 읽지 못했습니다({self.skipped.summary()}). 에이전트 계정의 읽기 권한이나 "
                                   "SWINV_PROJECT_SCAN_ROOTS 의 경로를 확인하세요.")

    def _walk(self) -> Iterator[tuple[str, Lockfile]]:
        deadline = self._clock() + _MAX_SECONDS
        roots = dict.fromkeys(self._resolved_roots())
        pending = deque((root, 0) for root in roots)
        visited = found = 0
        while pending:
            self._check_time(deadline)
            if visited == _MAX_DIRECTORIES:
                raise _LimitReached(f"폴더 수 한도({_MAX_DIRECTORIES}개)")
            visited += 1
            directory, depth = pending.popleft()
            folders, lockfiles, manifest_path = self._list(directory)
            if depth < _MAX_DEPTH:
                # 훑을 경로가 다른 경로 안에 있어도 두 번 훑지 않는다.
                pending.extend((folder.path, depth + 1) for folder in folders if folder.path not in roots)
            elif folders:
                self.skipped.add(TOO_DEEP, directory, len(folders))
            manifest = self._read_manifest(manifest_path) if lockfiles and manifest_path else ""
            for file in lockfiles:
                self._check_time(deadline)
                if found == _MAX_LOCKFILES:
                    raise _LimitReached(f"잠금 파일 수 한도({_MAX_LOCKFILES}개)")
                found += 1
                text = self._read(file)
                if text is not None:
                    yield file.path, Lockfile(file.name, text, manifest)

    def _check_time(self, deadline: float) -> None:
        if self._clock() >= deadline:
            raise _LimitReached(f"시간 한도({_MAX_SECONDS}초)")

    def _resolved_roots(self) -> Iterator[str]:
        for root in default_project_scan_roots() if self._roots is None else self._roots:
            try:
                yield self._scanner.resolve(root)
            except FileNotFoundError:
                if self._roots is not None:  # 기본 경로는 없는 서버가 많다
                    self.skipped.add(MISSING_ROOT, root)
            except OSError:
                self.skipped.add(UNREADABLE_DIRECTORY, root)

    def _list(self, directory: str) -> tuple[list[DirectoryEntry], list[DirectoryEntry], str]:
        """(훑을 하위 폴더, 잠금 파일, package.json 경로). 읽다가 실패하면 그때까지 읽은 것을 쓴다."""
        folders: list[DirectoryEntry] = []
        lockfiles: list[DirectoryEntry] = []
        manifest = ""
        try:
            for entry in self._scanner.entries(directory):
                if entry.is_dir:
                    if not _is_skipped(entry.name):
                        folders.append(entry)
                elif is_lockfile(entry.name):
                    lockfiles.append(entry)
                elif entry.name == "package.json":
                    manifest = entry.path
            self._readable = True
        except OSError:
            self.skipped.add(UNREADABLE_DIRECTORY, directory)
        return sorted(folders, key=attrgetter("name")), sorted(lockfiles, key=attrgetter("name")), manifest

    def _read(self, file: DirectoryEntry) -> str | None:
        try:
            return decode(self._scanner.read_bytes(file.path, _MAX_FILE_BYTES))
        except FileTooLargeError:
            self.skipped.add(TOO_LARGE, file.path)
        except OSError:
            self.skipped.add(UNREADABLE_FILE, file.path)
        return None

    def _read_manifest(self, path: str) -> str:
        try:
            return decode(self._scanner.read_bytes(path, _MAX_FILE_BYTES))
        except OSError:
            return ""  # 의존성의 범위만 덜 정확해진다


class ProjectDependencyCollector(SoftwareCollector):
    source = "project_dependencies"

    def __init__(self, scanner: DirectoryScanner, roots: list[str] | None = None, *,
                 clock: Callable[[], float] = time.monotonic):
        """roots 가 None 이면 기본 경로를 훑는다."""
        self._scanner = scanner
        self._roots = roots
        self._clock = clock

    def _run(self) -> _LockfileScan:
        return _LockfileScan(self._scanner, self._roots, self._clock)

    def _parse(self, raw: _LockfileScan) -> list[PackageRecord] | Partial[list[PackageRecord]]:
        found: dict[tuple[str, str, str, str], PackageRecord] = {}
        for path, lockfile in raw:
            try:
                packages, rejected = parse_lockfile(lockfile)
            except Exception:  # noqa: BLE001 - 파일 하나가 나머지 프로젝트의 수집을 막지 않는다
                raw.skipped.add(UNPARSABLE, path)
                continue
            if rejected:
                raw.skipped.add(UNVERIFIED, path, rejected)
            for package in packages:
                known = found.setdefault(package.instance_key, package)
                if _SCOPE_PRIORITY[package.dependency_scope] > _SCOPE_PRIORITY[known.dependency_scope]:
                    found[package.instance_key] = package
            if len(found) > _MAX_PACKAGES:
                raw.skipped.stop(f"의존성 수 한도({_MAX_PACKAGES}개)")
                break
        packages = [found[key] for key in sorted(found)[:_MAX_PACKAGES]]
        reason = raw.skipped.summary()
        return Partial(packages, reason) if reason else packages


def default_project_scan_roots() -> list[str]:
    if os.name == "nt":
        roots = [os.environ.get("USERPROFILE", ""), r"C:\src", r"C:\workspace", r"C:\workspaces",
                 r"C:\inetpub\wwwroot"]
    else:
        roots = ["/home", "/srv", "/opt", "/var/www", "/workspace", "/workspaces", "/app"]
    return [root for root in roots if root]


def _is_skipped(name: str) -> bool:
    # 점으로 시작하는 폴더는 도구의 설정·캐시다(.git, .venv, .cargo, .vscode-server …).
    name = name.lower()
    return name.startswith(".") or name in _SKIP_DIRS
