"""DB 오류를 원인별 도메인 예외와 HTTP 상태로 바꾼다.

구분이 중요한 이유: 에이전트는 422 를 '이 스냅샷은 다시 보내도 소용없다'로, 5xx 를 '나중에 다시 보낸다'로 읽는다.
값이 원인인 오류를 500 으로 돌려주면 같은 스냅샷이 보관함 맨 앞에서 뒤의 정상 수집을 모두 막는다.
"""
from __future__ import annotations

import random

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import insert, select, text

from swinventory.server.app import ApiSettings, create_app
from swinventory.server.repo import schema as S
from swinventory.server.repo.errors import ConflictError, InvalidDataError, RepositoryBusyError
from swinventory.server.repo.sql import SqlInventoryRepository

SETTING = {"key": "k", "value": "v", "updated_at": "2026-11-05T00:00:00.000000Z"}


@pytest.fixture(params=["transaction", "connection"])
def write(request, repo):
    """트랜잭션 안이든 단독 쓰기든 같은 예외로 바뀌어야 한다."""
    def run(statement, *args):
        if request.param == "transaction":
            with repo.transaction(), repo._conn(write=True) as c:
                return c.execute(statement, *args)
        with repo._conn(write=True) as c:
            return c.execute(statement, *args)
    return run


def test_unique_violation_is_a_conflict(write):
    write(insert(S.app_settings).values(**SETTING))
    with pytest.raises(ConflictError):
        write(insert(S.app_settings).values(**SETTING))


def test_the_cause_does_not_name_the_values(write):
    """원인은 서버 로그에 그대로 남는다. 실패한 문장에는 비밀번호 해시나 암호문이 들어 있을 수 있다."""
    write(insert(S.app_settings).values(**SETTING))
    with pytest.raises(ConflictError) as caught:
        write(insert(S.app_settings).values(**{**SETTING, "value": "pbkdf2_sha256$600000$salt$digest"}))
    assert "INSERT INTO app_settings" in str(caught.value.__cause__) and "pbkdf2" not in str(caught.value.__cause__)


@pytest.mark.parametrize("bad", [
    {"value": None},                    # NOT NULL
    {"value": "\ud800"},                # UTF-8 로 바꿀 수 없는 문자
])
def test_values_the_database_rejects_are_invalid_data(write, bad):
    with pytest.raises(InvalidDataError) as caught:
        write(insert(S.app_settings).values(**{**SETTING, **bad}))
    assert "\ud800" not in str(caught.value) and "INSERT" not in str(caught.value), "값과 SQL 원문을 예외 문구에 싣지 않는다"


def test_integer_out_of_range_is_invalid_data(write):
    with pytest.raises(InvalidDataError):
        write(select(S.assets.c.id).where(S.assets.c.id == 10 ** 30))


def test_postgresql_only_limits_are_invalid_data(write, repo):
    if repo._engine.dialect.name != "postgresql":
        pytest.skip("SQLite 는 길이와 색인 크기를 제한하지 않는다")
    with pytest.raises(InvalidDataError):  # VARCHAR 길이
        write(insert(S.app_settings).values(**{**SETTING, "key": "k" * 65}))
    letters = random.Random(1)  # 반복되는 값은 압축되어 상한에 닿지 않는다
    incompressible = "".join(chr(letters.randrange(0xAC00, 0xD7A3)) for _ in range(4000))
    write(text("CREATE INDEX ix_too_big ON app_settings (value)"))
    with pytest.raises(InvalidDataError):  # btree 색인 한 행의 상한(2,704바이트)
        write(insert(S.app_settings).values(**{**SETTING, "value": incompressible}))


def test_postgresql_timeouts_and_deadlocks_ask_to_retry(write, repo):
    if repo._engine.dialect.name != "postgresql":
        pytest.skip("PostgreSQL 전용 오류 코드")
    with pytest.raises(RepositoryBusyError):
        with repo.transaction(), repo._conn() as c:
            c.execute(text("SET LOCAL statement_timeout = 20"))
            c.execute(text("SELECT pg_sleep(2)"))
    for code in ("40P01", "40001", "55P03"):
        with pytest.raises(RepositoryBusyError):
            write(text(f"DO $$ BEGIN RAISE EXCEPTION USING ERRCODE = '{code}'; END $$"))


def test_unreachable_database_asks_to_retry():
    repo = SqlInventoryRepository.from_url("sqlite://")
    repo._engine.dispose()
    from sqlalchemy.exc import OperationalError, TimeoutError as PoolTimeout

    for error in (OperationalError("SELECT 1", {}, Exception("connection refused")), PoolTimeout()):
        with pytest.raises(RepositoryBusyError):
            with repo.transaction():
                raise error


def test_other_exceptions_pass_through_unchanged(repo):
    for error in (KeyError("x"), ValueError("y")):
        with pytest.raises(type(error)):
            with repo.transaction():
                raise error


@pytest.mark.parametrize("error, status", [(ConflictError("x"), 409), (InvalidDataError("x"), 422), (RepositoryBusyError("x"), 503)])
def test_uncaught_repository_errors_become_client_readable_statuses(repo, clock, monkeypatch, error, status):
    app = create_app(repo, ApiSettings(read_tokens=("rd",)), clock=clock, env={})
    monkeypatch.setattr(repo, "list_hosts", lambda *a, **k: (_ for _ in ()).throw(error))
    response = TestClient(app, raise_server_exceptions=False).get("/v1/hosts", headers={"Authorization": "Bearer rd"})
    assert response.status_code == status and response.json()["detail"] and "x" != response.json()["detail"]
    assert ("retry-after" in response.headers) is (status == 503)


def test_postgresql_sessions_have_a_statement_timeout_that_maintenance_can_turn_off(repo):
    if repo._engine.dialect.name != "postgresql":
        pytest.skip("PostgreSQL 세션 설정")
    from tests.server.conftest import DATA_BOX, TEST_DB_URL

    for limit, expected in ((30_000, "30s"), (0, "0")):
        own = SqlInventoryRepository.from_url(TEST_DB_URL, box=DATA_BOX, statement_timeout_ms=limit)
        with own._conn() as c:
            assert c.execute(text("SHOW statement_timeout")).scalar_one() == expected
            assert c.execute(text("SHOW jit")).scalar_one() == "off"
        own._engine.dispose()
