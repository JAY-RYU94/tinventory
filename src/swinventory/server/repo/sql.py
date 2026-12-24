"""SQLAlchemy Core 구현. 같은 코드가 SQLite(개발/테스트)와 PostgreSQL 에서 동작한다.

영역별 SQL 은 sql_<영역>.py 에 있고, 이 파일은 그것들을 하나로 묶고 엔진과 스키마를 준비한다.
"""
from __future__ import annotations

from sqlalchemy import Connection, Engine, String, Text, create_engine, event, inspect, text
from sqlalchemy.pool import StaticPool

from swinventory.server.repo import schema as S
from swinventory.server.repo.base import InventoryRepository
from swinventory.server.repo.sql_accounts import SqlAccountMethods
from swinventory.server.repo.sql_approval import SqlApprovalMethods
from swinventory.server.repo.sql_assets import SqlAssetMethods
from swinventory.server.repo.sql_hosts import SqlHostMethods
from swinventory.server.repo.sql_ingest import SqlIngestMethods
from swinventory.server.repo.sql_settings import SqlSettingMethods
from swinventory.server.repo.sql_software import SqlSoftwareMethods
from swinventory.server.repo.sql_vulnerability import SqlVulnerabilityMethods

_MEMORY_URLS = {"sqlite://", "sqlite:///:memory:"}


class SqlInventoryRepository(SqlIngestMethods, SqlHostMethods, SqlSettingMethods, SqlAssetMethods, SqlVulnerabilityMethods,
                             SqlAccountMethods, SqlApprovalMethods, SqlSoftwareMethods, InventoryRepository):
    def __init__(self, engine: Engine):
        super().__init__(engine)
        S.metadata.create_all(engine)
        # create_all 은 기존 테이블의 새 컬럼을 추가하지 않는다. 관리 자산 잠금·담당자 열은
        # 이전 SQLite/PostgreSQL DB 에 값 보존하며 반복 안전하게 추가한다.
        with engine.begin() as c:
            self._migrate_assets(c)
            self._migrate_vulnerability_feed_data_version(c)
            self._migrate_vulnerability_match_origins(c)
            self._migrate_removed_license_evidence(c)
            if "host_id" not in {column["name"] for column in inspect(c).get_columns("access_tokens")}:
                suffix = " IF NOT EXISTS" if c.dialect.name == "postgresql" else ""
                c.execute(text(f"ALTER TABLE access_tokens ADD COLUMN{suffix} host_id VARCHAR(128)"))
        # 첫 행 생성도 여러 프로세스에서 멱등이다. 아래 UPDATE 가 DB 간 공통 쓰기 잠금이다.
        if engine.dialect.name == "postgresql":
            from sqlalchemy.dialects.postgresql import insert as guard_insert
        else:
            from sqlalchemy.dialects.sqlite import insert as guard_insert
        with engine.begin() as c:
            c.execute(guard_insert(S.auth_guard).values(id=1, revision=0).on_conflict_do_nothing())

    @staticmethod
    def _migrate_assets(conn: Connection) -> None:
        """기존 자산 행을 유지하며 누락된 revision·담당자 컬럼을 추가한다."""
        inspector = inspect(conn)
        if "assets" not in inspector.get_table_names():
            return
        columns = {column["name"] for column in inspector.get_columns("assets")}
        if "revision" not in columns:
            conn.execute(text("ALTER TABLE assets ADD COLUMN revision INTEGER NOT NULL DEFAULT 1"))
        if "primary_owner" not in columns:
            conn.execute(text("ALTER TABLE assets ADD COLUMN primary_owner VARCHAR(128) NOT NULL DEFAULT ''"))
        if "secondary_owner" not in columns:
            conn.execute(text("ALTER TABLE assets ADD COLUMN secondary_owner VARCHAR(128) NOT NULL DEFAULT ''"))

    @staticmethod
    def _migrate_vulnerability_feed_data_version(conn: Connection) -> None:
        """기존 PostgreSQL 의 VARCHAR(64) 를 무손실 TEXT 로 넓힌다.

        SQLite 는 VARCHAR(n) 길이를 제한하지 않아 기존 파일도 긴 커서를 저장할 수
        있으므로 재작성하지 않는다. PostgreSQL 에서만 실제 bounded 컬럼일 때 ALTER 한다.
        """
        if conn.dialect.name != "postgresql":
            return
        inspector = inspect(conn)
        if "vulnerability_feed_status" not in inspector.get_table_names():
            return
        columns = {column["name"]: column for column in inspector.get_columns("vulnerability_feed_status")}
        column = columns.get("data_version")
        if column is None:
            return
        column_type = column["type"]
        if isinstance(column_type, String) and not isinstance(column_type, Text) and column_type.length is not None:
            conn.execute(text("ALTER TABLE vulnerability_feed_status ALTER COLUMN data_version TYPE TEXT"))

    @staticmethod
    def _migrate_vulnerability_match_origins(conn: Connection) -> None:
        """기존 수동 판정을 보존하면서 자동 출처와 버전별 검토 상태를 추가한다."""
        inspector = inspect(conn)
        tables = set(inspector.get_table_names())
        if "vulnerability_product_matches" in tables:
            columns = {column["name"] for column in inspector.get_columns("vulnerability_product_matches")}
            if "match_source" not in columns:
                conn.execute(text("ALTER TABLE vulnerability_product_matches ADD COLUMN match_source VARCHAR(16) NOT NULL DEFAULT 'manual'"))
        if "vulnerability_match_versions" in tables:
            columns = {column["name"] for column in inspector.get_columns("vulnerability_match_versions")}
            if "status" not in columns:
                conn.execute(text("ALTER TABLE vulnerability_match_versions ADD COLUMN status VARCHAR(24) NOT NULL DEFAULT 'affected_confirmed'"))
        if "installed_packages" in tables:
            columns = {column["name"] for column in inspector.get_columns("installed_packages")}
            if "source_name" not in columns:
                conn.execute(text("ALTER TABLE installed_packages ADD COLUMN source_name VARCHAR(512) NOT NULL DEFAULT ''"))
            if "source_version" not in columns:
                conn.execute(text("ALTER TABLE installed_packages ADD COLUMN source_version VARCHAR(256) NOT NULL DEFAULT ''"))
            if "package_type" not in columns:
                conn.execute(text("ALTER TABLE installed_packages ADD COLUMN package_type VARCHAR(24) NOT NULL DEFAULT ''"))
            if "dependency_scope" not in columns:
                conn.execute(text("ALTER TABLE installed_packages ADD COLUMN dependency_scope VARCHAR(24) NOT NULL DEFAULT ''"))
            conn.execute(text("""UPDATE installed_packages SET package_type='os'
                WHERE package_type='' AND source IN ('dpkg','rpm','win_hotfix')"""))
            conn.execute(text("""UPDATE installed_packages SET package_type='application'
                WHERE package_type='' AND source='win_registry'"""))
            conn.execute(text("""UPDATE installed_packages SET package_type='library'
                WHERE package_type='' AND source IN ('npm','pypi','cargo','composer','nuget','rubygems','maven')"""))

    @staticmethod
    def _migrate_removed_license_evidence(conn: Connection) -> None:
        """기존 두 요청 테이블에서 사용하지 않는 근거 열만 제거한다."""
        inspector = inspect(conn)
        tables = set(inspector.get_table_names())
        for table_name in ("software_requests", "software_request_batches"):
            if table_name not in tables:
                continue
            columns = {column["name"] for column in inspector.get_columns(table_name)}
            if "license_evidence" in columns:
                conn.execute(text(f"ALTER TABLE {table_name} DROP COLUMN license_evidence"))

    @classmethod
    def from_url(cls, url: str) -> "SqlInventoryRepository":
        if url in _MEMORY_URLS:  # 인메모리는 커넥션 하나를 스레드 간 공유해야 테이블이 유지된다
            engine = create_engine(url, connect_args={"check_same_thread": False}, poolclass=StaticPool)
        else:
            engine = create_engine(url, pool_pre_ping=True)
        if engine.dialect.name == "sqlite":
            @event.listens_for(engine, "connect")
            def _fk_on(dbapi_conn, _record):  # noqa: ANN001
                dbapi_conn.execute("PRAGMA foreign_keys=ON")
        return cls(engine)
