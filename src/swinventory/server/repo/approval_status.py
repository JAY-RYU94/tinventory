"""서버 전체에서 승인 상태로 소프트웨어를 찾는 저장소 계약."""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Collection, Iterator, Literal, Mapping

from swinventory.server.repo.software import Direction

RequestableCategory = Literal["business_app", "needs_review"]
UnapprovedSort = Literal["name", "hosts"]
UnapprovedHostSort = Literal["hostname", "name"]
ExpiringSort = Literal["until", "hostname", "name"]


class Rows(ABC):
    """조건과 순서를 정한 목록. 읽을 때 DB 를 조회한다."""

    @abstractmethod
    def page(self, offset: int, limit: int) -> tuple[int, list[dict[str, Any]]]:
        """전체 수와 그 쪽의 행."""

    @abstractmethod
    def every(self) -> Iterator[dict[str, Any]]:
        """모든 행. 서버와 패키지 수만큼 늘어나므로 차례로 읽는다."""


class ApprovalStatusRepository(ABC):
    """승인이 필요한 소프트웨어는 업무용 앱(business_app)과 아직 분류하지 않은 앱(needs_review)이다. category 가 None 이면 둘 다 본다."""

    @abstractmethod
    def unapproved_software(self, at: str, *, category: RequestableCategory | None, source: str | None, host: str | None, q: str,
                            sort: UnapprovedSort, direction: Direction) -> Rows:
        """유효한 승인도 사전 허용도 없이 설치된 소프트웨어. 버전마다 한 행이고 설치된 서버 수를 센다."""

    @abstractmethod
    def unapproved_installations(self, at: str, *, category: RequestableCategory | None, product: Mapping[str, str], host: str | None, q: str,
                                 sort: UnapprovedHostSort, direction: Direction) -> Rows:
        """그 소프트웨어가 설치된 서버. product 는 정확히 같아야 하는 제품 열이다."""

    @abstractmethod
    def expiring_approvals(self, at: str, until: str, *, host_ids: Collection[str] | None, host: str | None, q: str,
                           requester_id: str | None, include_request_state: bool, sort: ExpiringSort, direction: Direction) -> Rows:
        """until 까지 끝나고 갱신을 승인하지 않은 승인. 지금도 설치돼 있고 승인이 필요한 것만 본다."""

    @abstractmethod
    def approval_counts(self, at: str, until: str) -> dict[str, Any]:
        """승인 없이 쓰는 소프트웨어와 서버의 수(분류별), 곧 끝나는 승인의 수."""
