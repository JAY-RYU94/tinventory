"""개요 가운데 서버를 운영하는 데 필요한 부분."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from swinventory.server.accounts.directory import TokenDirectory
from swinventory.server.overview import OverviewSection
from swinventory.server.refusals import RefusedReports


class TokenSection(OverviewSection):
    """살펴봐야 하는 토큰의 수. 이름과 주인은 관리자만 보는 토큰 목록에 있다."""

    def __init__(self, directory: TokenDirectory):
        self._directory = directory

    def build(self, now: datetime) -> dict[str, Any]:
        return {"tokens": self._directory.alerts()}


class RefusedSection(OverviewSection):
    """수집을 거절당하고 있는 에이전트의 수. 이 프로세스가 받은 요청만 센다."""

    def __init__(self, refused: RefusedReports):
        self._refused = refused

    def build(self, now: datetime) -> dict[str, Any]:
        return {"refused_agent_count": len(self._refused.recent())}
