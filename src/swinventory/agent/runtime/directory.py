"""폴더 훑기 추상화. 다른 사용자가 바꿀 수 있는 폴더를 다루므로 심볼릭 링크를 따라가지 않는다."""
from __future__ import annotations

import errno
import os
import stat
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Iterator


class FileTooLargeError(OSError):
    """읽기 한도보다 큰 파일."""


@dataclass(frozen=True)
class DirectoryEntry:
    name: str
    path: str
    is_dir: bool


class DirectoryScanner(ABC):
    """실패는 모두 OSError 로 알린다."""

    @abstractmethod
    def resolve(self, root: str) -> str:
        """`~` 와 링크를 푼 폴더 경로. 폴더가 없으면 FileNotFoundError."""

    @abstractmethod
    def entries(self, directory: str) -> Iterator[DirectoryEntry]:
        """바로 아래의 폴더와 일반 파일. 링크·소켓 등은 내지 않는다."""

    @abstractmethod
    def read_bytes(self, path: str, limit: int) -> bytes:
        """일반 파일만 읽는다. limit 바이트를 넘으면 FileTooLargeError."""


class LocalDirectoryScanner(DirectoryScanner):
    def resolve(self, root: str) -> str:
        path = os.path.realpath(os.path.expanduser(root))
        if not stat.S_ISDIR(os.stat(path).st_mode):
            raise FileNotFoundError(errno.ENOENT, "폴더가 아니다", root)
        return path

    def entries(self, directory: str) -> Iterator[DirectoryEntry]:
        with os.scandir(directory) as found:
            for entry in found:
                is_dir = entry.is_dir(follow_symlinks=False)
                if is_dir or entry.is_file(follow_symlinks=False):
                    yield DirectoryEntry(entry.name, entry.path, is_dir)

    def read_bytes(self, path: str, limit: int) -> bytes:
        # 훑은 뒤에 링크나 FIFO 로 바꿔치기해도 따라가거나 멈추지 않게 연다.
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        fd = os.open(path, flags)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError(errno.EINVAL, "일반 파일이 아니다", path)
            with open(fd, "rb", closefd=False) as file:
                data = file.read(limit + 1)
        finally:
            os.close(fd)
        if len(data) > limit:
            raise FileTooLargeError(errno.EFBIG, "파일이 읽기 한도보다 크다", path)
        return data
