"""토큰을 서명하는 키. 키를 바꾸는 동안에는 이전 키로 서명한 토큰도 받는다."""
from __future__ import annotations

import hashlib
import hmac
from functools import cached_property
from typing import Callable, Mapping

from swinventory.server.secrets import SecretBox, listed

MIN_SIGNING_KEY_BYTES = 32
_FROM_SECRET_KEY = b"swinventory.jwt.hs256.v1"


def key_id(key: bytes) -> str:
    """토큰 행에 남겨 어느 키로 서명했는지 알아보는 값. 이 값으로 키를 알아낼 수는 없다."""
    return hmac.digest(key, b"swinventory.jwt.key-id.v1", hashlib.sha256).hex()[:16]


class SigningKeys:
    """SWINV_JWT_SECRET 이 있으면 그 값, 없으면 암호화 키에서 파생한 값으로 서명한다."""

    def __init__(self, env: Mapping[str, str], box: Callable[[], SecretBox]):
        self._secret, self._box = env.get("SWINV_JWT_SECRET", "").encode(), box
        if self._secret and len(self._secret) < MIN_SIGNING_KEY_BYTES:
            raise ValueError(f"SWINV_JWT_SECRET 는 {MIN_SIGNING_KEY_BYTES}바이트 이상이어야 합니다.")
        self._previous = [key.encode() for key in listed(env.get("SWINV_JWT_SECRET_PREVIOUS"))]
        self._previous += [SecretBox(key).derive_key(_FROM_SECRET_KEY) for key in listed(env.get("SWINV_SECRET_KEY_PREVIOUS"))]

    @cached_property
    def accepted(self) -> dict[str, bytes]:
        """받아들이는 키(key_id 마다). 처음 필요할 때 읽는다. 첫 번째가 새 토큰에 쓰는 지금 키다."""
        current = self._secret or self._box().derive_key(_FROM_SECRET_KEY)
        return {key_id(key): key for key in (current, *self._previous)}

    @property
    def current_id(self) -> str:
        return next(iter(self.accepted))

    def derive(self, purpose: bytes) -> bytes:
        """토큰에 서명하는 일이 아닌 다른 용도의 키. 지금 키에서 나온다."""
        return hmac.digest(self.accepted[self.current_id], purpose, hashlib.sha256)
