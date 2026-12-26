"""개요 화면의 응답을 영역별 조각으로 조립한다. 새 항목은 OverviewSection 을 구현해 app.py 의 목록에 더한다."""
from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime, timedelta
from typing import Any, Callable, Sequence

from swinventory.common.ports import NOTABLE_PORTS
from swinventory.server import containerview
from swinventory.server.inventory import Inventory
from swinventory.server.netview import annotate_port, ip_conflicts
from swinventory.server.policy import KernelPolicy
from swinventory.server.repo.base import InventoryRepository
from swinventory.server.timeutil import normalize_ts


class OverviewSection(ABC):
    @abstractmethod
    def build(self, now: datetime) -> dict[str, Any]:
        """응답에 더할 항목. 다른 조각과 키가 겹치면 안 된다."""

    def within(self, seen: Inventory) -> OverviewSection | None:
        """할당된 서버만 보는 담당자에게 보일 조각. 서버로 좁힐 수 없는 조각은 보이지 않는다."""
        return None


class Overview:
    def __init__(self, sections: Sequence[OverviewSection], clock: Callable[[], datetime]):
        self._sections = sections
        self._clock = clock

    def within(self, seen: Inventory) -> Overview:
        """호출자가 볼 수 있는 개요."""
        if not seen.narrowed:
            return self
        return Overview([part for section in self._sections if (part := section.within(seen)) is not None], self._clock)

    def build(self) -> dict[str, Any]:
        now, data = self._clock(), {}
        for section in self._sections:
            part = section.build(now)
            if repeated := data.keys() & part.keys():
                raise RuntimeError(f"개요 항목이 겹친다: {', '.join(sorted(repeated))}")
            data.update(part)
        return data


class VulnerabilitySection(OverviewSection):
    """설치에 걸린 취약점과, 아직 판정하지 못했거나 판정할 수 없는 서버의 수."""

    def __init__(self, repo: InventoryRepository):
        self._repo = repo

    def build(self, now: datetime) -> dict[str, Any]:
        return {"vulnerability_summary": self._repo.vulnerability_overview()}

    def within(self, seen: Inventory) -> OverviewSection:
        return VulnerabilitySection(seen.repo)


class InventorySection(OverviewSection):
    """호스트·커널 집계와 자산·컨테이너·네트워크 요약."""

    def __init__(self, seen: Inventory, load_policy: Callable[[], KernelPolicy], stale_after_hours: float):
        self._seen = seen
        self._load_policy = load_policy
        self._stale_after_hours = stale_after_hours

    def within(self, seen: Inventory) -> OverviewSection:
        return InventorySection(seen, self._load_policy, self._stale_after_hours)

    def build(self, now: datetime) -> dict[str, Any]:
        repo, assets, policy = self._seen.repo, self._seen.assets, self._load_policy()
        book = assets.book()
        data = repo.overview(normalize_ts(now - timedelta(hours=self._stale_after_hours)))
        assets.annotate(data["recent_events"], book)
        ports = [annotate_port(row) for row in repo.list_ports(ports=NOTABLE_PORTS)]
        kernels = [policy.evaluate(host).compliant for host in repo.kernel_hosts()] if policy.active else []
        return {
            **data,
            "stale_after_hours": self._stale_after_hours,
            "containers": containerview.summary(repo.list_k8s_nodes(), repo.list_containers()),
            "assets": book.summary(),                                                        # 자산 미등록·미수집 카드용
            "policy_active": policy.active,
            "ip_conflict_count": len(ip_conflicts(repo.list_ips())),                         # 같은 IP 를 둘 이상의 호스트가 쓰는 IP 수
            "notable_exposed_host_count": len({row["host_id"] for row in ports if row["notable"]}),  # 주의 포트를 비루프백 주소로 연 호스트 수
            "noncompliant_count": kernels.count(False),
            "kernel_unjudged_count": kernels.count(None),                                    # 맞는 하한선 규칙이 없는 호스트 수
        }
