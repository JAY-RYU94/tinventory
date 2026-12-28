"""저장소 계약이 던지는 예외와 예약 식별자."""
from __future__ import annotations

from functools import wraps
from typing import Callable

ADMIN_TOKEN_ACTOR_ID = "static-admin-token"


class RepositoryError(RuntimeError):
    """저장소가 던지는 예외의 베이스. 문구에 SQL 과 저장하려던 값을 싣지 않는다(응답·로그로 나갈 수 있다)."""


class ConflictError(RepositoryError):
    """동시 요청이 같은 행을 먼저 만들었다(유니크 제약 위반). 트랜잭션은 롤백된 상태다."""


class HostHasRequestsError(ConflictError):
    """신청 범위나 신청·승인 이력이 있는 호스트라 지우지 않았다. 지우면 유효한 승인이 끝나고 처리 중인 신청이 닫힌다."""


class InvalidDataError(RepositoryError):
    """DB 가 값을 받아들이지 않는다(길이·형식·범위). 같은 값으로 다시 시도해도 소용없다."""


class RepositoryBusyError(RepositoryError):
    """지금은 처리할 수 없다(교착·잠금 대기·제한 시간·연결 실패). 잠시 뒤 다시 시도하면 된다."""


class DeadlockError(RepositoryBusyError):
    """서로 기다리던 트랜잭션 가운데 하나로 뽑혀 DB 가 취소했다. 되돌려진 상태이므로 처음부터 다시 하면 된다."""


class TooManyRowsError(RepositoryError):
    """조건에 맞는 행이 한 파일에 담을 수 있는 것보다 많다. count 가 그 수다."""

    def __init__(self, count: int):
        super().__init__("too many rows")
        self.count = count


def retry_once_on(*errors: type[RepositoryError]) -> Callable[[Callable], Callable]:
    """트랜잭션을 여는 함수에 붙인다. errors 로 되돌려졌으면 처음부터 한 번만 다시 한다."""
    def decorate(operation: Callable) -> Callable:
        @wraps(operation)
        def run(*args, **kwargs):
            try:
                return operation(*args, **kwargs)
            except errors:
                return operation(*args, **kwargs)
        return run
    return decorate
