from __future__ import annotations

import json
from abc import ABC, abstractmethod
from enum import Enum
from typing import Any

from swinventory.common.models import Snapshot


class TransportError(Exception):
    """지금은 보내지 못했다. 보관했다가 다시 보내면 성공할 수 있다(네트워크, 429, 잘못된 주소 등)."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status  # 서버가 답한 상태 코드. 응답을 받지 못했으면 None


class PermanentTransportError(TransportError):
    """같은 내용을 다시 보내도 소용없는 거절(형식 위반·본문 초과). 보관하지 않고 격리한다."""


class ServerFaultError(TransportError):
    """서버 오류(5xx). 서버의 고장일 수도 있고 보낸 내용이 원인일 수도 있다."""


class TokenRejectedError(TransportError):
    """서버가 토큰을 받아 주지 않는다(401·403). 등록을 다시 해야 풀린다."""


class SendOutcome(Enum):
    SENT = "sent"
    SPOOLED = "spooled"  # 전송은 못 했지만 로컬에 안전하게 보관됨


class BaseTransport(ABC):
    @abstractmethod
    def send(self, snapshot: Snapshot) -> SendOutcome:
        """실패 시 TransportError 나 그 하위 예외."""


def to_json(value: Any, indent: int | None = None) -> str:
    """UTF-8 로 쓸 수 있는 JSON. 짝 없는 대체 문자는 ? 로 바꾼다(이름 하나 때문에 전송이나 보관이 멈추지 않게)."""
    return json.dumps(value, ensure_ascii=False, indent=indent).encode("utf-8", errors="replace").decode("utf-8")
