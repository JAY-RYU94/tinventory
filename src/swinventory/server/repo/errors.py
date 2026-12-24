"""저장소 계약이 던지는 예외와 예약 식별자."""
from __future__ import annotations

ADMIN_TOKEN_ACTOR_ID = "static-admin-token"


class ConflictError(RuntimeError):
    """동시 요청이 같은 행을 먼저 만들었다(유니크 제약 위반). 트랜잭션은 롤백된 상태다."""
