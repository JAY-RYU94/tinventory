"""승인 상태를 정하는 SQL 식. 서버 화면, 신청·승인 검사, 전체 목록이 같은 식을 쓴다."""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from sqlalchemy import and_, case, exists, func, select

from swinventory.server.repo import schema as S
from swinventory.server.repo.approval import OPEN_STATUSES

PRODUCT_KEY = ("source", "name", "arch")
VERSION_KEY = (*PRODUCT_KEY, "version")
UNCLASSIFIED = "needs_review"
_REPORTED_CATEGORIES = {"os": "os_package", "library": "development_dependency"}


def request_no(request_id: int) -> str:
    return f"SW-{request_id:06d}"


def matches(table: Any, target: Mapping[str, Any], keys: Sequence[str] = VERSION_KEY) -> Any:
    """table 의 행이 target(다른 표의 열 묶음이나 값 사전)과 같은 제품인지."""
    return and_(*(table.c[key] == target[key] for key in keys))


def with_classification(packages: Any) -> Any:
    return packages.outerjoin(S.software_classifications, matches(S.software_classifications, packages.c, PRODUCT_KEY))


def reported_category(package_type: str | None) -> str:
    """관리자가 분류하지 않은 제품의 분류. 에이전트가 보고한 유형으로 정한다."""
    return _REPORTED_CATEGORIES.get(package_type, UNCLASSIFIED)


def effective_category(packages: Any) -> Any:
    """관리자 분류. 없으면 그 서버가 보고한 유형으로 정한다. with_classification 으로 조인한 쿼리에 쓴다."""
    reported = case(_REPORTED_CATEGORIES, value=packages.c.package_type, else_=UNCLASSIFIED)
    return func.coalesce(S.software_classifications.c.category, reported)


def centrally_allowed(target: Mapping[str, Any]) -> Any:
    rules = S.software_preapprovals
    return exists(select(rules.c.id).where(matches(rules, target), rules.c.revoked_at.is_(None)))


def unexpired(at: str) -> Any:
    """취소되지 않았고 at 뒤에 끝나는 승인. 아직 시작하지 않은 갱신도 들어 있다.

    끝나는 시각은 기간에 넣지 않는다. 그 시각에 시작하는 갱신과 겹치지 않게 하기 위해서다.
    """
    approvals = S.software_approvals
    return and_(approvals.c.state == "active", approvals.c.ended_at.is_(None), approvals.c.valid_until > at)


def approved(target: Mapping[str, Any], at: str) -> Any:
    approvals = S.software_approvals
    return exists(select(approvals.c.id).where(approvals.c.host_id == target["host_id"], matches(approvals, target),
                                               unexpired(at), approvals.c.valid_from <= at))


def approved_until(target: Mapping[str, Any], at: str) -> Any:
    """승인이 끝나는 시각. 이어서 시작할 갱신까지 본다. 유효한 승인이 없으면 NULL."""
    approvals = S.software_approvals
    return select(func.max(approvals.c.valid_until)).where(approvals.c.host_id == target["host_id"], matches(approvals, target),
                                                           unexpired(at)).scalar_subquery()


def shown_requests(*conditions: Any) -> Any:
    """서버의 제품 버전마다 보여 줄 신청 하나. 진행 중인 신청이 있으면 그것을, 없으면 가장 최근에 낸 신청을 고른다."""
    requests, targets, items = S.software_requests, S.software_request_hosts, S.software_request_batch_items
    version = [targets.c.host_id, *(requests.c[key] for key in VERSION_KEY)]
    rank = func.row_number().over(partition_by=version, order_by=[case((requests.c.status.in_(OPEN_STATUSES), 0), else_=1),
                                                                 requests.c.created_at.desc(), requests.c.id.desc()])
    ranked = (select(*version, requests.c.id.label("request_id"), requests.c.status.label("request_status"), items.c.batch_id, rank.label("rank"))
              .select_from(requests.join(targets, targets.c.request_id == requests.c.id).join(items, items.c.request_id == requests.c.id))
              .where(*conditions).subquery())
    return select(ranked).where(ranked.c.rank == 1).subquery("shown_requests")
