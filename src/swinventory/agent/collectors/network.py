from __future__ import annotations

from abc import ABC

from swinventory.agent.collectors.base import BaseCollector, Partial
from swinventory.common.models import ListeningPort, NetworkInterface


class InterfaceCollector(BaseCollector[list[NetworkInterface]], ABC):
    @property
    def name(self) -> str:
        return "network.interfaces"


class PortCollector(BaseCollector[list[ListeningPort]], ABC):
    # 서버가 한 번에 받는 수보다 하나 많다. 넘친 것이 있어야 서버가 잘린 목록인 줄 알고 뒤로 밀린 포트를 닫힌 것으로 적지 않는다.
    MOST = 20_001

    @property
    def name(self) -> str:
        return "network.ports"

    @classmethod
    def _listed(cls, found: set[ListeningPort]) -> list[ListeningPort] | Partial[list[ListeningPort]]:
        """포트는 누구나 열 수 있다. 다 보내면 한 사용자가 본문의 한도를 넘겨 이 서버의 수집 전체를 막는다."""
        ports = sorted(found, key=lambda p: (p.proto, p.port, p.bind))
        return ports if len(ports) <= cls.MOST else Partial(ports[:cls.MOST], f"열린 포트 {len(ports)}개 가운데 {cls.MOST}개만 보냄")
