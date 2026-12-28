"""민감한 열의 저장 암호화. 열의 형식이 EncryptedText 이면 저장할 때 암호화하고 읽을 때 푼다.

키는 엔진에 붙인다. 문맥 변수로 넘기면, 응답을 보내며 조금씩 읽는 생성기가 다른 문맥에서 이어질 때 키를 잃는다.
키를 붙이지 않은 엔진은 평문 그대로 읽고 쓴다(키 없이 만든 시험용 저장소).
"""
from __future__ import annotations

import hashlib
import hmac
from collections.abc import Callable
from typing import Any
from weakref import WeakKeyDictionary

from sqlalchemy import Dialect, Engine, Text
from sqlalchemy.sql import operators
from sqlalchemy.types import TypeDecorator

from swinventory.server.secrets import PREFIX, SecretBox, SecretError

DATA_PREFIX = "swinventory:data:v1:"


class DataKeys:
    """암호화 키에서 용도별로 파생한 키. 용도의 이름은 DB 에 저장된 값의 형식이라 바꾸면 저장된 값을 읽지 못한다."""

    def __init__(self, box: SecretBox):
        self._box = box.derive_box(b"swinventory/data-at-rest/v1")
        checks = [_hmac(key, b"swinventory encrypted fields v1") for key in box.derive_keys(b"swinventory/data-key-check/v1")]
        self._index_keys = dict(zip(checks, box.derive_keys(b"swinventory/asset-no-index/v1")))
        self.check = checks[0]  # 지금 키의 확인값. DB 에 적힌 값과 견줘 키가 맞는지 본다

    def knows(self, check: str) -> bool:
        return check in self._index_keys

    def protect(self, text: str) -> str:
        return DATA_PREFIX + self._box.encrypt_literal(text)[len(PREFIX):]

    def reveal(self, value: str) -> str:
        return self._box.decrypt(PREFIX + value[len(DATA_PREFIX):]) if value.startswith(DATA_PREFIX) else value

    def renewed(self, value: str) -> str:
        """지금 키로 된 암호문이면 그대로, 이전 키의 것이면 지금 키로 다시 암호화한 것."""
        return DATA_PREFIX + self._box.renewed(PREFIX + value[len(DATA_PREFIX):])[len(PREFIX):] if value.startswith(DATA_PREFIX) else value

    def asset_no_key(self, asset_no: str, check: str) -> str:
        """대소문자를 무시하고 같은 자산번호는 같은 값. 키를 바꾸는 동안에는 DB 가 아직 쓰는 키(check)로 만든다."""
        return _hmac(self._index_keys[check], asset_no.casefold().encode())


def _hmac(key: bytes, message: bytes) -> str:
    return hmac.new(key, message, hashlib.sha256).hexdigest()


_KEYS: WeakKeyDictionary[Dialect, DataKeys] = WeakKeyDictionary()


def use_keys(engine: Engine, keys: DataKeys) -> None:
    _KEYS[engine.dialect] = keys


def keys_of(dialect: Dialect) -> DataKeys | None:
    return _KEYS.get(dialect)


class EncryptedText(TypeDecorator[str]):
    """암호문은 저장할 때마다 달라 DB 가 견주지 못한다. 견주거나 정렬하는 식은 만들 때 바로 실패시킨다. 말없이 0건이 나오는 것보다 낫다."""

    impl = Text
    cache_ok = True

    class comparator_factory(TypeDecorator.Comparator[str]):
        def operate(self, op: Callable[..., Any], *other: Any, **kwargs: Any) -> Any:
            if op not in (operators.is_, operators.is_not):
                raise TypeError(f"암호화한 열은 SQL 에서 견주거나 정렬할 수 없다({op.__name__}). 읽은 뒤 파이썬에서 한다.")
            return super().operate(op, *other, **kwargs)

        def reverse_operate(self, op: Callable[..., Any], other: Any, **kwargs: Any) -> Any:
            return self.operate(op, other, **kwargs)

    def process_bind_param(self, value: str | None, dialect: Dialect) -> str | None:
        keys = keys_of(dialect)
        return keys.protect(value) if value and keys else value  # 빈 값은 비었다는 것뿐이라 그대로 둔다

    def process_result_value(self, value: str | None, dialect: Dialect) -> str | None:
        if value is None or not value.startswith(DATA_PREFIX):
            return value
        keys = keys_of(dialect)
        if keys is None:
            raise SecretError("암호화된 DB 데이터에는 SWINV_SECRET_KEY 또는 키 파일이 필요하다")
        return keys.reveal(value)
