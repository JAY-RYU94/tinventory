"""테스트 대역(Fake). 외부 접근 추상화(명령·파일·레지스트리·HTTP·스풀)의 인메모리 구현."""
from __future__ import annotations

import itertools
import json
from dataclasses import dataclass, replace
from pathlib import PurePosixPath
from typing import Any, Iterable, Iterator, Mapping, Sequence

from swinventory.agent.runtime.command import CommandResult, CommandRunner
from swinventory.agent.runtime.directory import DirectoryEntry, DirectoryScanner, FileTooLargeError
from swinventory.agent.runtime.fs import FileReader
from swinventory.agent.runtime.registry import RegistryReader
from swinventory.agent.transport.http import HttpClient, HttpResponse
from swinventory.agent.transport.spool import Spool, SpoolError, SpoolItem
from swinventory.common.models import Snapshot


class FakeCommandRunner(CommandRunner):
    """등록되지 않은 명령은 실제 환경처럼 FileNotFoundError."""

    def __init__(self, responses: dict[tuple[str, ...], CommandResult] | None = None):
        self.responses = dict(responses or {})
        self.calls: list[tuple[str, ...]] = []

    def run(self, args: Sequence[str], timeout: float = 60.0) -> CommandResult:
        key = tuple(args)
        self.calls.append(key)
        if key not in self.responses:
            raise FileNotFoundError(args[0])
        return self.responses[key]


class FakeFileReader(FileReader):
    def __init__(self, files: dict[str, str] | None = None):
        self.files = dict(files or {})

    def read_text(self, path: str) -> str:
        if path not in self.files:
            raise FileNotFoundError(path)
        return self.files[path]

    def exists(self, path: str) -> bool:
        return path in self.files or any(name.startswith(f"{path}/") for name in self.files)


class FakeDirectoryScanner(DirectoryScanner):
    """files: {절대 경로: 내용}. 폴더는 경로로 추론하고 빈 폴더는 folders 로 더한다. unreadable 은 권한 오류를 낸다."""

    def __init__(self, files: dict[str, str | bytes] | None = None, *, folders: Iterable[str] = (),
                 unreadable: Iterable[str] = ()):
        self.files = {path: body.encode("utf-8") if isinstance(body, str) else body
                      for path, body in (files or {}).items()}
        self.unreadable = set(unreadable)
        self._children: dict[str, set[str]] = {folder: set() for folder in {*folders, *self.unreadable} - self.files.keys()}
        for path in [*self._children, *self.files]:
            for parent in map(str, PurePosixPath(path).parents):
                self._children.setdefault(parent, set()).add(path)
                path = parent
        self.listed: list[str] = []
        self.read: list[str] = []

    def resolve(self, root: str) -> str:
        if root not in self._children:
            raise FileNotFoundError(root)
        return root

    def entries(self, directory: str) -> Iterator[DirectoryEntry]:
        self.listed.append(directory)
        self._check(directory, self._children)
        for path in sorted(self._children[directory], reverse=True):  # 실제 구현처럼 이름순을 보장하지 않는다
            yield DirectoryEntry(PurePosixPath(path).name, path, path in self._children)

    def read_bytes(self, path: str, limit: int) -> bytes:
        self.read.append(path)
        self._check(path, self.files)
        if len(self.files[path]) > limit:
            raise FileTooLargeError(path)
        return self.files[path]

    def _check(self, path: str, known: Iterable[str]) -> None:
        if path in self.unreadable:
            raise PermissionError(path)
        if path not in known:
            raise FileNotFoundError(path)


def _norm(hive: str, path: str, view: int) -> tuple[str, str, int]:
    return (hive.upper(), path.strip("\\").lower(), view)


class FakeRegistry(RegistryReader):
    """keys: {(hive, path, view): {값 이름: 값}}. 하위 키는 경로 접두로 추론한다. denied 의 키는 목록에는 보이지만 열면 실패한다."""

    def __init__(self, keys: dict[tuple[str, str, int], dict[str, Any]] | None = None, denied: Iterable[tuple[str, str, int]] = ()):
        denied = tuple(denied)
        self._denied = {_norm(*key) for key in denied}
        keys = {**(keys or {}), **{key: {} for key in denied}}
        self._keys: dict[tuple[str, str, int], tuple[str, dict[str, Any]]] = {}
        for (hive, path, view), values in keys.items():
            self._keys[_norm(hive, path, view)] = (path.strip("\\"), dict(values))

    def _check(self, hive: str, path: str, view: int) -> None:
        if _norm(hive, path, view) in self._denied:
            raise PermissionError(5, "Access is denied")

    def values(self, hive: str, path: str, view: int = 64) -> dict[str, Any] | None:
        self._check(hive, path, view)
        entry = self._keys.get(_norm(hive, path, view))
        return dict(entry[1]) if entry else None

    def subkeys(self, hive: str, path: str, view: int = 64) -> list[str]:
        self._check(hive, path, view)
        parent = _norm(hive, path, view)
        out: list[str] = []
        for (h, p, v), (orig, _) in self._keys.items():
            if h != parent[0] or v != parent[2]:
                continue
            prefix = parent[1] + "\\"
            if p.startswith(prefix) and "\\" not in p[len(prefix):]:
                out.append(orig[len(path.strip("\\")) + 1:])
        return out

    def key_exists(self, hive: str, path: str, view: int = 64) -> bool:
        self._check(hive, path, view)
        return _norm(hive, path, view) in self._keys


@dataclass(frozen=True)
class SentRequest:
    method: str
    url: str
    headers: Mapping[str, str]
    body: bytes | None
    timeout: float

    def json(self) -> Any:
        return json.loads(self.body)


class FakeHttpClient(HttpClient):
    """준비한 답을 차례로 준다. 예외는 던지며, 마지막 답은 되풀이한다. 상태 코드만 적으면 swinventory 서버가 그 코드로 답한 것이다."""

    def __init__(self, *answers: int | HttpResponse | Exception):
        self.answers = list(answers)
        self.requests: list[SentRequest] = []

    def request(self, method: str, url: str, headers: Mapping[str, str], body: bytes | None = None,
                timeout: float = 30.0) -> HttpResponse:
        self.requests.append(SentRequest(method, url, headers, body, timeout))
        answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, HttpResponse):
            return answer
        return HttpResponse(answer, b'{"status": "applied", "event_count": 0}' if answer == 200 else b'{"detail": "refused"}')


class FakeSpool(Spool):
    """메모리 스풀. broken 에 적은 메서드는 SpoolError 를 낸다."""

    def __init__(self, *snapshots: Snapshot, broken: Iterable[str] = ()):
        self.items: list[SpoolItem] = []
        self.rejected: list[tuple[int, str]] = []
        self._ids = itertools.count(1)
        for snapshot in snapshots:
            self.put(snapshot)
        for name in broken:
            setattr(self, name, self._fail)

    def _fail(self, *_: Any, **__: Any) -> Any:
        raise SpoolError("스풀 고장")

    def put(self, snapshot: Snapshot, server_errors: int = 0) -> None:
        self.items.append(SpoolItem(next(self._ids), snapshot, server_errors))
        self.items.sort(key=lambda item: (item.snapshot.collected_at, item.id))

    def oldest(self, after: SpoolItem | None = None) -> SpoolItem | None:
        start = 0 if after is None else self._index(after) + 1
        return self.items[start] if start < len(self.items) else None

    def record_server_error(self, item: SpoolItem) -> None:
        index = self._index(item)
        self.items[index] = replace(self.items[index], server_errors=self.items[index].server_errors + 1)

    def delete(self, item: SpoolItem) -> None:
        del self.items[self._index(item)]

    def reject(self, item: SpoolItem, reason: str) -> None:
        self.delete(item)
        self.rejected.append((item.id, reason))

    def count(self) -> int:
        return len(self.items)

    def rejected_count(self) -> int:
        return len(self.rejected)

    def _index(self, item: SpoolItem) -> int:
        return next(n for n, kept in enumerate(self.items) if kept.id == item.id)


# --- 네트워크 수집용 공통 fixture (에이전트 CLI·프로필 테스트가 공유) -------------------
_HDR = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
IP_JSON_SIMPLE = ('[{"ifname":"eth0","operstate":"UP","link_type":"ether","address":"02:42:ac:11:00:02",'
                  '"addr_info":[{"family":"inet","local":"10.0.0.5","prefixlen":24,"scope":"global"}]}]')
PROC_NET_FILES = {
    "/proc/net/tcp": _HDR + "   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 1 1\n",
    "/proc/net/tcp6": _HDR, "/proc/net/udp": _HDR, "/proc/net/udp6": _HDR,
    "/proc/sys/net/ipv4/ip_local_port_range": "32768\t60999\n",
}
