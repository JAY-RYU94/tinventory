"""프로젝트 폴더를 훑어 잠금 파일에 고정된 외부 라이브러리를 수집한다.

파일 내용과 경로는 보내지 않는다. 읽지 못한 폴더나 깨진 파일은 건너뛰고 그 수를 부분 수집 사유로 알린다.
훑는 경로에는 다른 사용자가 무엇이든 놓을 수 있다. 한 사람이 시간·메모리·한도를 다 써서 남의 프로젝트를 밀어내지 못하게 한다.
"""
from __future__ import annotations

import heapq
import logging
import os
import time
from collections import Counter, defaultdict, deque
from itertools import islice
from typing import Callable, Collection, Iterable, Iterator, Tuple

from swinventory.agent.collectors.base import Partial
from swinventory.agent.collectors.lockfiles import (
    DEVELOPMENT, NPM_LOCKFILES, RUNTIME, UNKNOWN, Lockfile, decode, is_lockfile, parse_lockfile,
)
from swinventory.agent.collectors.software import SoftwareCollector
from swinventory.agent.runtime.directory import DirectoryEntry, DirectoryScanner, FileTooLargeError
from swinventory.common.models import PackageRecord

log = logging.getLogger("swinventory.agent")

_MAX_DEPTH = 20
_MAX_DIRECTORIES = 50_000
_MAX_LISTING = 1_000_000  # 폴더 하나에서 볼 항목 수. 대략 3초가 걸린다
_MAX_LOCKFILES = 2_000
_MAX_FILE_BYTES = 8 * 1024 * 1024
_MAX_PACKAGES = 50_000
_MAX_SECONDS = 60  # 다른 수집기까지 합쳐 systemd 유닛의 제한 시간 안에 끝나야 한다
# 구역 하나가 이만큼 쓰면 나머지가 끝난 뒤에 이어서 훑는다. 시간으로 미루면 순서가 회차마다 달라지므로 보통은 개수에 먼저 걸리게 둔다.
_AREA_DIRECTORIES = 5_000
_AREA_LOCKFILES = 200
_AREA_SECONDS = 10

# 설치된 패키지·빌드 산출물·OS 폴더. 그 안의 잠금 파일은 이 서버의 프로젝트가 쓰는 의존성이 아니다.
# lost+found 와 /opt/containerd(Docker 서버마다 있다)는 root 만 읽어, 빼지 않으면 그런 서버가 늘 부분 수집이 된다.
_SKIP_DIRS = frozenset({
    "node_modules", "vendor", "site-packages", "dist-packages", "venv", "env", "__pycache__",
    "dist", "build", "target", "bin", "obj", "lost+found", "containerd",
    "appdata", "windows", "program files", "program files (x86)", "$recycle.bin", "system volume information",
})

MISSING_ROOT = "찾지 못한 경로"
UNREADABLE_DIRECTORY = "읽지 못한 폴더"
TOO_DEEP = "너무 깊은 폴더"
TOO_MANY_ENTRIES = "항목이 너무 많은 폴더"
UNREADABLE_FILE = "읽지 못한 잠금 파일"
TOO_LARGE = "너무 큰 잠금 파일"
UNPARSABLE = "해석하지 못한 잠금 파일"
UNVERIFIED = "이름이나 버전을 확인하지 못한 항목"
_REASONS = (MISSING_ROOT, UNREADABLE_DIRECTORY, TOO_DEEP, TOO_MANY_ENTRIES, UNREADABLE_FILE, TOO_LARGE, UNPARSABLE, UNVERIFIED)

_SCOPE_PRIORITY = {UNKNOWN: 0, DEVELOPMENT: 1, RUNTIME: 2}
_Key = Tuple[str, str, str, str]  # PackageRecord.instance_key


class ProjectScanError(RuntimeError):
    """폴더를 하나도 읽지 못했거나 끝까지 훑지 못했다. 성공으로 알리면 서버는 빠진 의존성을 제거된 것으로 본다."""


class _Skipped:
    """건너뛴 이유와 횟수. 경로는 서버로 보내지 않고 로컬 로그에만 남긴다."""

    def __init__(self) -> None:
        self._counts: Counter[str] = Counter()
        self._limits: dict[str, None] = {}  # 걸린 순서대로 한 번씩

    def add(self, reason: str, where: str, count: int = 1) -> None:
        self._counts[reason] += count
        log.debug("프로젝트 스캔: %s(%d) %r", reason, count, where)

    def stop(self, limit: str) -> None:
        self._limits[f"{limit}에서 멈춤"] = None

    def summary(self) -> str:
        """부분 수집 사유. 전부 읽었으면 빈 문자열."""
        counted = [f"{reason} {self._counts[reason]}개" for reason in _REASONS if self._counts[reason]]
        return ", ".join([*counted, *self._limits])


class _Area:
    """경로 바로 아래의 폴더 하나(대개 한 사용자나 한 서비스). 한도를 고르게 나눠 쓰는 단위다."""

    def __init__(self, root: str, start: DirectoryEntry, depth: int):
        self.root = root
        self.path = start.path
        self.pending = deque([(start, depth)])  # 열어 볼 폴더와 읽을 잠금 파일. 얕은 것부터
        self.found: set[_Key] = set()
        self.directories = self.lockfiles = 0
        self.seconds = 0.0

    def has_had_its_share(self) -> bool:
        return self.directories > _AREA_DIRECTORIES or self.lockfiles > _AREA_LOCKFILES


class _ProjectScan:
    """잠금 파일을 찾는 대로 해석해 의존성만 모은다. 원문을 모아 두면 잠금 파일 전부가 메모리에 올라간다."""

    def __init__(self, scanner: DirectoryScanner, clock: Callable[[], float]):
        self._scanner = scanner
        self._clock = clock
        self._readable = False
        self.areas: list[_Area] = []
        self.packages: dict[_Key, PackageRecord] = {}
        self.skipped = _Skipped()
        self.truncated = False
        self._postponed: set[_Area] = set()  # 시간 때문에 남보다 뒤로 미룬 구역

    def run(self, roots: list[str] | None) -> None:
        self._walk(dict.fromkeys(self._resolved(roots)))
        if not self._readable and self.skipped.summary():
            raise ProjectScanError(f"프로젝트 폴더를 하나도 읽지 못했습니다({self.skipped.summary()}). 에이전트 계정의 읽기 권한이나 "
                                   "SWINV_PROJECT_SCAN_ROOTS 의 경로를 확인하세요.")
        if len(self.packages) > _MAX_PACKAGES:
            self.skipped.stop(f"의존성 수 한도({_MAX_PACKAGES}개)")

    def _walk(self, roots: Collection[str]) -> None:
        """경로끼리, 한 경로 안에서는 구역끼리 번갈아 폴더 하나를 열거나 파일 하나를 읽는다.

        이름순이라 개수 한도에 걸리면 회차마다 같은 것이 빠진다. 시간 때문에 멈추거나 순서를 바꾸면 달라지므로 그때만 이전 회차와 비교할 수
        없다고 알린다. 다른 한도까지 그렇게 알리면 한 사용자가 자기 폴더를 채워 모두의 변경 이력을 끌 수 있다.
        """
        now = self._clock()
        deadline = now + _MAX_SECONDS
        opened = read = 0
        turns = deque(deque([self._area(root, DirectoryEntry(root, root, True), 0)]) for root in roots)
        late: list[_Area] = []
        while turns or late:
            if not turns:  # 미룬 차례는 시간에 따라 다를 수 있다. 이름순으로 다시 세운다
                turns.extend(deque([area]) for area in sorted(late, key=lambda area: area.path))
                late.clear()
            if now >= deadline:
                self.truncated = True
                self.skipped.stop(f"시간 한도({_MAX_SECONDS}초)")
                return
            areas = turns.popleft()
            area = areas.popleft()
            entry, depth = area.pending.popleft()
            if not entry.is_dir:
                if read == _MAX_LOCKFILES:
                    self._cut(f"잠금 파일 수 한도({_MAX_LOCKFILES}개)")
                    return
                read += 1
                area.lockfiles += 1
                self._read(area, entry)
            else:
                opened += 1
                if opened <= _MAX_DIRECTORIES:
                    area.directories += 1
                    areas.extend(self._open(area, entry.path, depth, roots))
                elif opened == _MAX_DIRECTORIES + 1:  # 이미 찾은 잠금 파일은 마저 읽으므로 이 뒤의 순서는 결과를 바꾸지 않는다
                    self._cut(f"폴더 수 한도({_MAX_DIRECTORIES}개)")
            started, now = now, self._clock()
            area.seconds += now - started
            if area.pending and len(area.found) <= _MAX_PACKAGES:  # 이 구역만으로 한도를 넘었으면 더 볼 것이 없다
                if area.has_had_its_share():
                    late.append(area)
                elif area.seconds > _AREA_SECONDS:
                    if areas or turns or late:
                        self._postponed.add(area)
                    late.append(area)
                else:
                    areas.append(area)
            else:
                self._postponed.discard(area)
            if areas:
                turns.append(areas)

    def _cut(self, limit: str) -> None:
        """개수 한도에 걸렸다. 시간 때문에 미룬 구역이 남아 있으면 빠지는 것이 회차마다 다르므로 그 까닭도 적는다."""
        if self._postponed:
            self.truncated = True
            self.skipped.stop(f"폴더 하나의 시간 한도({_AREA_SECONDS}초)")
        self.skipped.stop(limit)

    def _area(self, root: str, start: DirectoryEntry, depth: int) -> _Area:
        area = _Area(root, start, depth)
        self.areas.append(area)
        return area

    def _open(self, area: _Area, directory: str, depth: int, roots: Collection[str]) -> list[_Area]:
        """폴더 안의 것을 구역의 차례에 올린다. 경로 바로 아래의 폴더는 새 구역으로 돌려준다."""
        room = _MAX_DIRECTORIES + _MAX_LOCKFILES - len(area.pending)  # 그 뒤의 것은 한도에 걸려 차례가 오지 않는다
        entries = heapq.nsmallest(room, self._entries(directory), key=lambda entry: (entry.is_dir, entry.name))
        area.pending.extend((entry, depth) for entry in entries if not entry.is_dir)
        # 훑을 경로가 다른 경로 안에 있어도 두 번 훑지 않는다.
        folders = [entry for entry in entries if entry.is_dir and entry.path not in roots]
        if depth == 0:
            return [self._area(area.root, folder, 1) for folder in folders]
        if depth < _MAX_DEPTH:
            area.pending.extend((folder, depth + 1) for folder in folders)
        elif folders:
            self.skipped.add(TOO_DEEP, directory, len(folders))
        return []

    def _entries(self, directory: str) -> Iterator[DirectoryEntry]:
        """훑을 하위 폴더와 잠금 파일. 읽다가 실패하면 그때까지 읽은 것을 쓴다."""
        try:
            for count, entry in enumerate(self._scanner.entries(directory)):
                if count == _MAX_LISTING:
                    self.skipped.add(TOO_MANY_ENTRIES, directory)
                    break
                wanted = not _is_skipped(entry.name) if entry.is_dir else is_lockfile(entry.name)
                if wanted:
                    yield entry
            self._readable = True
        except OSError:
            self.skipped.add(UNREADABLE_DIRECTORY, directory)

    def _read(self, area: _Area, file: DirectoryEntry) -> None:
        try:
            text = decode(self._scanner.read_bytes(file.path, _MAX_FILE_BYTES))
            packages, rejected = parse_lockfile(Lockfile(file.name, text, self._manifest(file)))
        except FileTooLargeError:
            self.skipped.add(TOO_LARGE, file.path)
        except OSError:
            self.skipped.add(UNREADABLE_FILE, file.path)
        except MemoryError:
            raise  # 이 파일 탓이 아니다. 아래의 Exception 에 걸리면 남은 파일도 모두 같은 이유로 건너뛴다
        except Exception:  # noqa: BLE001 - 파일 하나가 나머지 프로젝트의 수집을 막지 않는다
            self.skipped.add(UNPARSABLE, file.path)
        else:
            if rejected:
                self.skipped.add(UNVERIFIED, file.path, rejected)
            for package in packages:
                self._add(area, package)

    def _manifest(self, file: DirectoryEntry) -> str:
        if file.name.lower() not in NPM_LOCKFILES:
            return ""
        try:
            return decode(self._scanner.read_bytes(file.path[:-len(file.name)] + "package.json", _MAX_FILE_BYTES))
        except OSError:
            return ""  # 의존성의 범위만 덜 정확해진다

    def _add(self, area: _Area, package: PackageRecord) -> None:
        key = package.instance_key
        area.found.add(key)
        known = self.packages.setdefault(key, package)
        if _SCOPE_PRIORITY[package.dependency_scope] > _SCOPE_PRIORITY[known.dependency_scope]:
            self.packages[key] = package

    def _resolved(self, roots: list[str] | None) -> Iterator[str]:
        for root in default_project_scan_roots() if roots is None else roots:
            try:
                yield self._scanner.resolve(root)
            except FileNotFoundError:
                if roots is not None:  # 기본 경로는 없는 서버가 많다
                    self.skipped.add(MISSING_ROOT, root)
            except OSError:
                self.skipped.add(UNREADABLE_DIRECTORY, root)


class ProjectDependencyCollector(SoftwareCollector):
    source = "project_dependencies"

    def __init__(self, scanner: DirectoryScanner, roots: list[str] | None = None, *,
                 clock: Callable[[], float] = time.monotonic):
        """roots 가 None 이면 기본 경로를 훑는다."""
        self._scanner = scanner
        self._roots = roots
        self._clock = clock

    def _run(self) -> _ProjectScan:
        scan = _ProjectScan(self._scanner, self._clock)
        try:
            scan.run(self._roots)
        except MemoryError:
            raise ProjectScanError("메모리가 모자라 프로젝트 폴더를 끝까지 훑지 못했습니다. 서버의 여유 메모리를 확인하거나 "
                                   "SWINV_PROJECT_SCAN_ROOTS 로 훑을 경로를 줄이세요.") from None
        return scan

    def _parse(self, raw: _ProjectScan) -> list[PackageRecord] | Partial[list[PackageRecord]]:
        keys = _fair_share(raw.areas) if len(raw.packages) > _MAX_PACKAGES else raw.packages
        packages = [raw.packages[key] for key in sorted(keys)]
        reason = raw.skipped.summary()
        return Partial(packages, reason, truncated=raw.truncated) if reason else packages


def _fair_share(areas: Iterable[_Area]) -> Iterable[_Key]:
    """의존성 수 한도만큼 고른다. 훑을 때처럼 경로끼리, 한 경로 안에서는 구역끼리 번갈아 이름순으로 하나씩 담는다."""
    by_root: defaultdict[str, list[list[_Key]]] = defaultdict(list)
    for area in areas:
        by_root[area.root].append(sorted(area.found))
    return islice(dict.fromkeys(_in_turns(map(_in_turns, by_root.values()))), _MAX_PACKAGES)


def _in_turns(groups: Iterable[list[_Key]]) -> list[_Key]:
    """묶음마다 첫째 것을 먼저, 그다음 둘째 것을 늘어놓는다."""
    return [key for _, key in sorted((rank, key) for group in groups for rank, key in enumerate(group))]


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
