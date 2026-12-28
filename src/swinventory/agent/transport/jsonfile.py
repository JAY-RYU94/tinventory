from __future__ import annotations

import os
import re
import uuid
from contextlib import suppress
from pathlib import Path

from swinventory.agent.transport.base import BaseTransport, SendOutcome, TransportError, to_json
from swinventory.common.models import Snapshot


class JsonFileTransport(BaseTransport):
    """개발용: 스냅샷을 디렉터리에 JSON 파일로 쓴다. tmp 파일에 쓴 뒤 rename 해서 반쪽 파일을 남기지 않는다."""

    def __init__(self, directory: str | Path):
        self._dir = Path(directory)

    def send(self, snapshot: Snapshot) -> SendOutcome:
        stamp = re.sub(r"[^0-9A-Za-z]", "", snapshot.collected_at)
        final = self._dir / f"snapshot-{stamp}-{uuid.uuid4().hex[:8]}.json"
        tmp = final.with_suffix(".tmp")
        try:
            self._dir.mkdir(parents=True, exist_ok=True)
            tmp.write_text(to_json(snapshot.to_dict(), indent=2), encoding="utf-8")
            os.replace(tmp, final)
        except OSError as exc:
            with suppress(OSError):
                tmp.unlink()
            raise TransportError(f"파일로 쓰지 못했습니다: {exc}") from exc
        return SendOutcome.SENT
