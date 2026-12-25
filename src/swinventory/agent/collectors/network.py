from __future__ import annotations

from abc import ABC

from swinventory.agent.collectors.base import BaseCollector, Partial
from swinventory.common.models import ListeningPort, NetworkInterface


class InterfaceCollector(BaseCollector[list[NetworkInterface]], ABC):
    @property
    def name(self) -> str:
        return "network.interfaces"


class PortCollector(BaseCollector[list[ListeningPort]], ABC):
    MOST = 20_000  # 서버가 한 번에 받는 수

    @property
    def name(self) -> str:
        return "network.ports"

    @classmethod
    def _listed(cls, found: set[ListeningPort]) -> list[ListeningPort] | Partial[list[ListeningPort]]:
        """포트는 누구나 열 수 있다. 다 보내면 한 사용자가 본문의 한도를 넘겨 이 서버의 수집 전체를 막는다."""
        ports = sorted(found, key=lambda p: (p.proto, p.port, p.bind))
        if len(ports) <= cls.MOST:
            return ports
        # 뒤로 밀려난 포트가 닫힌 것은 아니다.
        return Partial(ports[:cls.MOST], f"열린 포트 {len(ports)}개 가운데 {cls.MOST}개만 보냄", truncated=True)
