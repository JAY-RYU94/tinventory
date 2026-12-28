"""로그·오류·보관 사유에 토큰이 남지 않게 가린다."""
from __future__ import annotations

import logging
import re

_BEARER = re.compile(r"(bearer\s+)(?!token\b)\S+", re.IGNORECASE)  # "missing bearer token" 같은 설명은 남긴다


class TokenMask:
    """알고 있는 토큰과 Authorization 의 값을 *** 로 바꾼다. 문자열을 자르기 전에 써야 한다(먼저 자르면 앞부분이 남는다)."""

    def __init__(self, *tokens: str):
        self._tokens: list[str] = []
        for token in tokens:
            self.add(token)

    def add(self, token: str) -> None:
        # 긴 것부터. 다른 토큰의 앞부분과 같은 것을 먼저 바꾸면 나머지가 남는다
        self._tokens = sorted({*self._tokens, token}, key=len, reverse=True)

    def __call__(self, text: str) -> str:
        for token in self._tokens:
            text = text.replace(token, "***")
        return _BEARER.sub(r"\1***", text)


class MaskingFormatter(logging.Formatter):
    """어디서 온 문자열이든(예외의 역추적까지) 표준 오류로 나가기 직전에 가린다."""

    def __init__(self, mask: TokenMask, fmt: str):
        super().__init__(fmt)
        self._mask = mask

    def format(self, record: logging.LogRecord) -> str:
        return self._mask(super().format(record))
