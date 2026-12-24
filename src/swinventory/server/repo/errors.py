"""저장소 계약이 던지는 예외와 예약 식별자."""
from __future__ import annotations

ADMIN_TOKEN_ACTOR_ID = "static-admin-token"


class RepositoryError(RuntimeError):
    """저장소가 던지는 예외의 베이스. 문구에 SQL 과 저장하려던 값을 싣지 않는다(응답·로그로 나갈 수 있다)."""


class ConflictError(RepositoryError):
    """동시 요청이 같은 행을 먼저 만들었다(유니크 제약 위반). 트랜잭션은 롤백된 상태다."""


class InvalidDataError(RepositoryError):
    """DB 가 값을 받아들이지 않는다(길이·형식·범위). 같은 값으로 다시 시도해도 소용없다."""


class RepositoryBusyError(RepositoryError):
    """지금은 처리할 수 없다(교착·잠금 대기·제한 시간·연결 실패). 잠시 뒤 다시 시도하면 된다."""
