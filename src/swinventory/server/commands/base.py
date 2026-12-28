"""관리 명령의 공통 뼈대. 하위 클래스는 인자 정의와 실행만 맡고, 설정 검사와 종료 코드 규칙은 cli.main 이 갖는다."""
from __future__ import annotations

import argparse
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime
from typing import Callable, ClassVar, Mapping

from swinventory.server.repo.base import InventoryRepository
from swinventory.server.secrets import SecretError

OK, FAILED, USAGE = 0, 1, 2


class CommandError(Exception):
    """실행 전에 알 수 있는 인자·환경 오류. 문구를 표준 오류로 내보내고 종료 코드 2 로 끝난다."""


@dataclass(frozen=True)
class CommandContext:
    env: Mapping[str, str]
    now: Callable[[], datetime]
    run_server: Callable[..., None]
    repo: InventoryRepository | None = None  # 테스트가 저장소를 넣는다. 없으면 설정의 DB 를 연다

    def open_repo(self) -> InventoryRepository:
        """관리 명령은 화면 요청보다 오래 걸리므로 쿼리 제한 시간을 두지 않는다."""
        if self.repo is not None:
            return self.repo
        from swinventory.server.main import repo_from_env  # noqa: PLC0415 - 명령을 고르기 전에 DB 드라이버를 부르지 않는다

        try:
            return repo_from_env(self.env, statement_timeout_ms=0)
        except SecretError as exc:
            raise CommandError(str(exc)) from None


class BaseCommand(ABC):
    name: ClassVar[str]
    help: ClassVar[str]

    def configure(self, parser: argparse.ArgumentParser) -> None:
        """명령의 인자를 더한다. 인자가 없는 명령은 구현하지 않는다."""

    @abstractmethod
    def run(self, args: argparse.Namespace, context: CommandContext) -> int:
        """종료 코드를 돌려준다."""
