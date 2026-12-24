"""등록된 이관 목록. m<번호>_<설명>.py 에 Migration 하위 클래스를 두면 자동으로 포함된다."""
from __future__ import annotations

import importlib
import inspect
import pkgutil

from swinventory.server.repo.migrations.base import Migration, SchemaManager, SchemaTooNewError

__all__ = ["MIGRATIONS", "Migration", "SchemaManager", "SchemaTooNewError"]


def _discover() -> tuple[Migration, ...]:
    found: list[Migration] = []
    for info in pkgutil.iter_modules(__path__):
        if not info.name.startswith("m0"):
            continue
        module = importlib.import_module(f"{__name__}.{info.name}")
        found += [cls() for _, cls in inspect.getmembers(module, inspect.isclass)
                  if issubclass(cls, Migration) and cls.__module__ == module.__name__]
    return tuple(sorted(found, key=lambda m: m.version))


MIGRATIONS = _discover()
