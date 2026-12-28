"""등록된 관리 명령. 이 패키지에 BaseCommand 하위 클래스를 둔 모듈을 추가하면 자동으로 포함된다."""
from __future__ import annotations

import importlib
import inspect
import pkgutil

from swinventory.server.commands.base import BaseCommand, CommandContext, CommandError

__all__ = ["COMMANDS", "BaseCommand", "CommandContext", "CommandError"]


def _discover() -> tuple[BaseCommand, ...]:
    found: list[BaseCommand] = []
    for info in pkgutil.iter_modules(__path__):
        module = importlib.import_module(f"{__name__}.{info.name}")
        found += [cls() for _, cls in inspect.getmembers(module, inspect.isclass)
                  if issubclass(cls, BaseCommand) and not inspect.isabstract(cls) and cls.__module__ == module.__name__]
    return tuple(sorted(found, key=lambda command: command.name))


COMMANDS = _discover()
