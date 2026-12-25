"""SQLAlchemy Core 구현. 같은 코드가 SQLite(개발/테스트)와 PostgreSQL 에서 동작한다.

영역별 SQL 은 sql_<영역>.py 에 있고, 이 파일은 그것들을 하나로 묶고 엔진과 스키마를 준비한다.
"""
from __future__ import annotations

from functools import cached_property
from typing import Any

from sqlalchemy import Engine, create_engine, event, select
from sqlalchemy.engine import make_url
from sqlalchemy.pool import StaticPool

from swinventory.server.repo import schema as S
from swinventory.server.repo.base import InventoryRepository
from swinventory.server.repo.migrations import MIGRATIONS, SchemaManager
from swinventory.server.repo.sql_accounts import SqlAccountMethods
from swinventory.server.repo.sql_approval import SqlApprovalMethods
from swinventory.server.repo.sql_approval_status import SqlApprovalStatusMethods
from swinventory.server.repo.sql_assets import SqlAssetMethods
from swinventory.server.repo.sql_audit import SqlAuditMethods
from swinventory.server.repo.sql_hosts import SqlHostMethods
from swinventory.server.repo.sql_ingest import SqlIngestMethods
from swinventory.server.repo.sql_jobs import SqlJobMethods
from swinventory.server.repo.sql_query import upsert
from swinventory.server.repo.sql_settings import SqlSettingMethods
from swinventory.server.repo.sql_software import SqlSoftwareMethods
from swinventory.server.repo.sql_vulnerability import SqlVulnerabilityMethods

_MEMORY_URLS = {"sqlite://", "sqlite:///:memory:"}
_SQLITE_LOCK_WAIT_SECONDS = 30
DEFAULT_STATEMENT_TIMEOUT_MS = 30_000


class SqlInventoryRepository(SqlIngestMethods, SqlHostMethods, SqlSettingMethods, SqlAssetMethods, SqlVulnerabilityMethods,
                             SqlAccountMethods, SqlApprovalMethods, SqlApprovalStatusMethods, SqlSoftwareMethods, SqlAuditMethods, SqlJobMethods,
                             InventoryRepository):
    def __init__(self, engine: Engine):
        super().__init__(engine)
        SchemaManager(engine, S.metadata, MIGRATIONS).upgrade()
        # 인증 상태를 직렬화하는 잠금 행. 여러 프로세스가 동시에 만들어도 하나만 남는다(auth_lock 의 UPDATE 대상).
        with engine.begin() as c:
            c.execute(upsert(c, S.auth_guard).values(id=1, revision=0).on_conflict_do_nothing())

    @cached_property
    def _probe(self) -> Engine:
        """상태 점검만 쓰는 연결. 요청과 나눠 쓰면 요청이 몰린 동안 점검이 멈춰, 바쁜 서버가 죽은 서버로 보인다."""
        if isinstance(self._engine.pool, StaticPool):
            return self._engine
        return create_engine(self._engine.url, hide_parameters=True, pool_size=1, max_overflow=0, pool_timeout=2, pool_pre_ping=True)

    def ping(self) -> None:
        with self._probe.connect() as c:
            c.execute(select(1))

    @classmethod
    def from_url(cls, url: str, *, statement_timeout_ms: int = DEFAULT_STATEMENT_TIMEOUT_MS) -> "SqlInventoryRepository":
        """statement_timeout_ms 는 PostgreSQL 쿼리 하나의 상한이다. 정리·동기화처럼 오래 걸리는 관리 명령은 0(제한 없음)을 준다."""
        options: dict[str, Any] = {"pool_pre_ping": True}
        if url in _MEMORY_URLS:  # 인메모리는 커넥션 하나를 스레드 간 공유해야 테이블이 유지된다
            options = {"connect_args": {"check_same_thread": False}, "poolclass": StaticPool}
        elif make_url(url).get_backend_name() == "sqlite":
            options["connect_args"] = {"timeout": _SQLITE_LOCK_WAIT_SECONDS}
        engine = create_engine(url, hide_parameters=True, **options)  # 비밀번호 해시와 암호문이 오류 로그에 남지 않게 한다
        if engine.dialect.name == "sqlite":
            @event.listens_for(engine, "connect")
            def _like_postgresql(dbapi_conn, _record):  # noqa: ANN001
                dbapi_conn.execute("PRAGMA foreign_keys=ON")
                # SQLite 의 lower() 는 영문자만 바꾼다. 그러면 Ü 처럼 다른 글자의 대문자가 든 이름은 그대로 적어도 찾지 못한다.
                dbapi_conn.create_function("lower", 1, lambda text: text and str(text).lower(), deterministic=True)
        elif engine.dialect.name == "postgresql":
            @event.listens_for(engine, "connect")
            def _session_defaults(dbapi_conn, _record):  # noqa: ANN001
                # jit: 조인이 많은 목록 쿼리는 실행보다 컴파일에 더 오래 걸린다.
                with dbapi_conn.cursor() as cursor:
                    cursor.execute("SELECT set_config('jit', 'off', false), set_config('statement_timeout', %s, false)",
                                   (str(statement_timeout_ms),))
                dbapi_conn.commit()
        return cls(engine)
