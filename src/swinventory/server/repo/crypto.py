"""Transparent application-layer encryption for repository fields."""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from typing import Iterator

from sqlalchemy import Text
from sqlalchemy.types import TypeDecorator

from swinventory.server.secrets import PREFIX, SecretBox, SecretError

DATA_PREFIX = "swinventory:data:v1:"
_active_box: ContextVar[SecretBox | None] = ContextVar("swinventory_data_box", default=None)


@contextmanager
def active_data_box(box: SecretBox | None) -> Iterator[None]:
    token = _active_box.set(box)
    try:
        yield
    finally:
        _active_box.reset(token)


def protect_text(value: str | None, box: SecretBox) -> str | None:
    if value is None:
        return None
    return DATA_PREFIX + box.encrypt_literal(value)[len(PREFIX):]


def reveal_text(value: str | None, box: SecretBox) -> str | None:
    if value is None or not value.startswith(DATA_PREFIX):
        return value
    return box.decrypt(PREFIX + value[len(DATA_PREFIX):])


class EncryptedText(TypeDecorator[str]):
    """Encrypt on bind and decrypt on read using the repository's active key."""

    impl = Text
    cache_ok = True

    def process_bind_param(self, value: str | None, dialect) -> str | None:  # noqa: ANN001
        if value is None:
            return None
        box = _active_box.get()
        return protect_text(value, box) if box is not None else value

    def process_result_value(self, value: str | None, dialect) -> str | None:  # noqa: ANN001
        if value is None or not value.startswith(DATA_PREFIX):
            return value
        box = _active_box.get()
        if box is None:
            raise SecretError("암호화된 DB 데이터에는 SWINV_SECRET_KEY 또는 키 파일이 필요하다")
        return reveal_text(value, box)
