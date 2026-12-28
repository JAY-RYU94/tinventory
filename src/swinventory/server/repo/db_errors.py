"""DB 드라이버 예외를 저장소 예외로 바꾸는 규칙."""
from __future__ import annotations

from contextlib import contextmanager
from typing import Iterator

from sqlalchemy.exc import DataError, DBAPIError, IntegrityError, OperationalError, TimeoutError as PoolTimeoutError

from swinventory.server.repo.errors import ConflictError, DeadlockError, InvalidDataError, RepositoryBusyError, RepositoryError

# PostgreSQL SQLSTATE. 앞 두 자리가 분류다(22 데이터 예외, 40 트랜잭션 롤백, 53 자원 부족, 57 운영자 개입).
_INVALID_CLASSES = ("22",)
_INVALID_CODES = {"23502", "23514", "54000"}  # 필수값 누락, CHECK 위반, 색인 한 행의 크기 상한 초과
_DEADLOCK_CODES = {"40P01", "40001"}         # 교착, 직렬화 실패
_BUSY_CLASSES = ("40", "53", "57", "08")
_BUSY_CODES = {"55P03"}                       # 잠금 대기 시간 초과


def _sqlstate(exc: DBAPIError) -> str:
    return getattr(exc.orig, "sqlstate", None) or ""


def translate(exc: BaseException) -> RepositoryError | None:
    """대응하는 저장소 예외를 돌려준다. 원인을 모르는 오류는 None(그대로 던져 500 과 로그로 드러낸다)."""
    if isinstance(exc, (UnicodeEncodeError, OverflowError)):  # 드라이버가 값을 묶는 단계에서 던진다
        return InvalidDataError("DB 에 저장할 수 없는 값입니다")
    if isinstance(exc, PoolTimeoutError):
        return RepositoryBusyError("DB 연결이 모두 사용 중입니다")
    if not isinstance(exc, DBAPIError):
        return None
    code = _sqlstate(exc)
    if code in _INVALID_CODES or code[:2] in _INVALID_CLASSES or isinstance(exc, DataError):
        return InvalidDataError("DB 가 값을 거절했습니다")
    if code in _DEADLOCK_CODES:
        return DeadlockError("DB 가 겹친 요청을 취소했습니다")
    if code in _BUSY_CODES or code[:2] in _BUSY_CLASSES:
        return RepositoryBusyError("DB 가 요청을 제시간에 처리하지 못했습니다")
    if isinstance(exc, IntegrityError):
        # SQLite 는 오류 코드 이름으로 구분한다. 나머지(유니크·외래 키)는 동시 변경으로 본다.
        if getattr(exc.orig, "sqlite_errorname", "") in ("SQLITE_CONSTRAINT_NOTNULL", "SQLITE_CONSTRAINT_CHECK"):
            return InvalidDataError("DB 가 값을 거절했습니다")
        return ConflictError("다른 요청이 먼저 바꾼 데이터입니다")
    if isinstance(exc, OperationalError) and not code:  # 연결 실패, SQLite 잠금 대기 초과
        return RepositoryBusyError("DB 에 연결할 수 없거나 잠겨 있습니다")
    return None


@contextmanager
def translated() -> Iterator[None]:
    try:
        yield
    except RepositoryError:
        raise
    except Exception as exc:
        converted = translate(exc)
        if converted is None:
            raise
        raise converted from exc
