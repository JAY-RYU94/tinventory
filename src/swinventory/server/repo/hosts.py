"""호스트·커널·이벤트·네트워크 조회와 삭제·정리 계약."""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Collection, Iterator, Literal

from swinventory.server.repo.software import Direction

EventSort = Literal["occurred_at", "hostname", "event_type", "subject_key"]


class HostRepository(ABC):
    @abstractmethod
    def set_tags(self, host_id: str, tags: dict[str, str]) -> dict[str, str] | None:
        """태그를 전부 바꾸고 이전 태그를 돌려준다. 호스트가 없으면 None."""

    @abstractmethod
    def delete_host(self, host_id: str, at: str, *, close_requests: bool = False) -> bool:
        """폐기된 호스트와 딸린 행을 모두 지운다. 없으면 False.

        신청 범위나 신청·승인 이력이 있으면 HostHasRequestsError 를 던진다. close_requests 를 주면 유효한 승인을 끝내고
        처리 중인 신청을 닫은 뒤 지운다. 이력은 남는다."""

    @abstractmethod
    def prune(self, at: str, *, snapshots_before: str | None = None, events_before: str | None = None,
              hosts_before: str | None = None) -> dict[str, int]:
        """보존 기간을 넘긴 행을 지운다. 인자가 None 인 항목은 건드리지 않는다. 지운 건수를 돌려준다. at 은 지금 시각이다.
        신청 범위나 신청·승인 이력이 있는 호스트는 지우지 않으며, 그런 것이 있을 때만 hosts_skipped 로 그 수를 알린다.

        오래됨은 보낸 서버의 시계가 아니라 이 서버가 받은 시각으로 정한다. 그동안 수집이 막히지 않게 나눠서 커밋하므로
        트랜잭션 안에서 부르지 않는다. 도중에 실패하면 그때까지 지운 것은 지워진 채다."""

    @abstractmethod
    def received_between(self, since: str, until: str) -> bool:
        """since 뒤, until 까지 받은 스냅샷이 있는가."""

    @abstractmethod
    def latest_report(self) -> int:
        """지금까지 받은 마지막 스냅샷 번호. first_reported_after 의 커서로 쓴다."""

    @abstractmethod
    def first_reported_after(self, cursor: int, limit: int) -> tuple[int, list[dict[str, Any]]]:
        """커서 뒤에 처음 수집된 호스트의 수와, 최근 것부터 limit 개(host_id, hostname, os_name)."""

    @abstractmethod
    def hostnames(self, host_ids: Collection[str]) -> dict[str, str]:
        """호스트의 이름. 없는 호스트는 빠진다."""

    @abstractmethod
    def list_hosts(self, tags: dict[str, str] | None = None) -> list[dict[str, Any]]: ...

    @abstractmethod
    def host_addresses(self) -> list[dict[str, Any]]:
        """모든 호스트의 host_id, hostname, ips. 자산과 잇는 근거라 서버 안에서만 쓰는 장치의 주소는 뺀다."""

    @abstractmethod
    def host_detail(self, host_id: str) -> dict[str, Any] | None: ...

    @abstractmethod
    def list_snapshots(self, host_id: str, limit: int) -> list[dict[str, Any]]:
        """받은 스냅샷의 기록. 최근 것부터: id, collected_at, received_at, hostname, address, token_id, token_name, collected, errors."""

    @abstractmethod
    def overview(self, stale_before: str) -> dict[str, Any]: ...

    @abstractmethod
    def kernel_distribution(self) -> list[dict[str, Any]]: ...

    @abstractmethod
    def kernel_hosts(self, reboot_required: bool | Literal["unknown"] | None = None, running: str | None = None,
                     tags: dict[str, str] | None = None) -> list[dict[str, Any]]:
        """reboot_required="unknown" 은 재부팅이 필요한지 판정하지 못한 호스트다."""

    @abstractmethod
    def list_events(self, host_id: str | None = None, event_type: str | None = None,
                    since: str | None = None, limit: int = 100, offset: int = 0, *, until: str | None = None,
                    sort: EventSort = "occurred_at", direction: Direction = "desc") -> list[dict[str, Any]]:
        """since 부터 until 전까지. 정렬은 전체에 걸고, 같은 값끼리는 최근 것이 먼저다."""

    @abstractmethod
    def every_event(self, host_id: str | None = None, event_type: str | None = None, since: str | None = None, *,
                    until: str | None = None, sort: EventSort = "occurred_at", direction: Direction = "desc") -> Iterator[dict[str, Any]]:
        """list_events 와 같은 조건과 순서의 모든 행. 계속 쌓이는 표라 조금씩 읽는다."""

    @abstractmethod
    def count_events(self, host_id: str | None = None, event_type: str | None = None,
                     since: str | None = None, *, until: str | None = None) -> int: ...

    @abstractmethod
    def package_version_spread(self, min_versions: int, limit: int) -> tuple[int, list[dict[str, Any]]]:
        """버전이 min_versions 개 이상으로 갈라진 패키지의 전체 수와, 많이 갈라진 순으로 limit 개(source, name, version_count, host_count)."""

    @abstractmethod
    def count_events_by_type(self, since: str) -> dict[str, int]: ...

    @abstractmethod
    def list_ips(self, tags: dict[str, str] | None = None) -> list[dict[str, Any]]:
        """호스트×주소 행: host_id, hostname, interface, mac, state, address(CIDR), ip, family."""

    @abstractmethod
    def list_ports(self, tags: dict[str, str] | None = None, *, host_id: str | None = None,
                   ports: Collection[tuple[str, int]] | None = None) -> list[dict[str, Any]]:
        """호스트×리슨 포트 행: host_id, hostname, proto, port, bind. ports 를 주면 그 (프로토콜, 포트)만 읽는다."""

    @abstractmethod
    def port_summary(self, tags: dict[str, str] | None = None, *, host_id: str | None = None,
                     exposure: str | None = None) -> list[dict[str, Any]]:
        """(프로토콜, 포트)별 호스트 수: proto, port, host_count, exposed_count(루프백이 아닌 주소로 연 호스트 수).
        exposure 는 any|specific|loopback|exposed(루프백이 아닌 전부)."""

    @abstractmethod
    def port_hosts(self, tags: dict[str, str] | None = None, *, host_id: str | None = None, exposure: str | None = None,
                   notable: bool = False, ports: Collection[tuple[str, int]] | None = None) -> list[dict[str, Any]]:
        """조건에 맞는 리슨 포트가 있는 호스트와 그 수: host_id, hostname, port_count, exposed_count(루프백이 아닌 것), notable_count(주의 포트),
        notable_ports(주의 포트의 proto·port. 여러 주소로 연 포트도 하나).
        조건의 뜻은 port_summary·list_ports 와 같다."""
