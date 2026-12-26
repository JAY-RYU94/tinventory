"""기존 DB의 스키마·암호화·판정 범위 이전. 성공 표시도 데이터와 함께 커밋한다."""
from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import datetime, timezone

from sqlalchemy import Connection, Engine, String, Text, exists, func, insert, inspect, select, text, update

from swinventory.server.timeutil import normalize_ts
from swinventory.server.repo import schema as S
from swinventory.server.repo.crypto import protect_text, reveal_text
from swinventory.server.repo.sql_impact import PRODUCT, installations, same


def _batches(conn: Connection, query: str):
    # SQLite에서 주소·포트의 PK도 암호화하므로 바뀌지 않는 rowid 순으로만 읽는다.
    if conn.dialect.name == "sqlite":
        query += " ORDER BY rowid"
    stmt = text(query).execution_options(yield_per=256)
    with conn.execute(stmt) as rows:
        yield from rows.mappings().partitions(256)


class SqlMigrations:
    _ENCRYPTED_COLUMNS = (
        (S.hosts, ("last_errors",)),
        (S.access_tokens, ("name",)),
        (S.snapshots, ("errors",)),
        (S.host_source_freshness, ("last_error",)),
        (S.change_events, ("subject_key", "old_value", "new_value", "detail")),
        (S.reports, ("markdown", "facts")),
        (S.software_classifications, ("evidence",)),
        (S.software_classification_events, ("evidence",)),
        (S.software_request_scope_events, ("old_host_ids", "new_host_ids")),
        (S.software_requests, ("purpose", "decision_reason")),
        (S.software_request_batches, ("purpose",)),
        (S.software_request_events, ("reason", "detail")),
        (S.software_approvals, ("reason", "end_reason")),
        (S.vulnerability_feed_status, ("last_error",)),
        (S.vulnerability_product_matches, ("evidence", "conditions")),
        (S.vulnerability_match_events, ("evidence",)),
        (S.host_interfaces, ("mac",)),
        (S.host_addresses, ("address", "ip")),
        (S.host_ports, ("bind",)),
        (S.host_hardware, ("virt", "vendor", "model", "serial", "fqdn", "domain")),
        (S.assets, ("asset_no", "serial", "hostname", "domain", "ip", "note", "primary_owner", "secondary_owner")),
        (S.host_k8s, ("cluster_id", "api_server")),
    )

    def _migrate(self, engine: Engine) -> None:
        # create_all 은 기존 테이블의 새 컬럼을 추가하지 않는다. 관리 자산 잠금·담당자 열은
        # 이전 SQLite/PostgreSQL DB 에 값 보존하며 반복 안전하게 추가한다.
        with engine.begin() as c:
            if c.dialect.name == "postgresql":
                c.execute(select(func.pg_advisory_xact_lock(0x5357494E56435259)))
            self._migrate_assets(c)
            self._migrate_host_error_flag(c)
            self._migrate_vulnerability_feed_data_version(c)
            self._migrate_vulnerability_match_origins(c)
            self._migrate_removed_license_evidence(c)
            self._migrate_approval_expiry(c)
            if "host_id" not in {column["name"] for column in inspect(c).get_columns("access_tokens")}:
                suffix = " IF NOT EXISTS" if c.dialect.name == "postgresql" else ""
                c.execute(text(f"ALTER TABLE access_tokens ADD COLUMN{suffix} host_id VARCHAR(128)"))
            self._migrate_protected_column_types(c)
            self._migrate_data_protection(c)
            self._freeze_manual_versions(c)

    @staticmethod
    def _migrate_approval_expiry(conn: Connection) -> None:
        """기존 유효 기한을 보존하고 새 무기한 승인에 NULL을 허용한다."""
        def required():
            return any(col["name"] == "valid_until" and not col["nullable"]
                       for col in inspect(conn).get_columns("software_approvals"))

        if not required():
            return
        if conn.dialect.name == "postgresql":
            conn.exec_driver_sql("ALTER TABLE software_approvals ALTER COLUMN valid_until DROP NOT NULL")
            return
        # SQLite는 열 제약을 직접 바꿀 수 없다. DDL 전에 쓰기 잠금을 잡아 전체 이전을 한 번에 처리한다.
        if not conn.connection.driver_connection.in_transaction:
            conn.exec_driver_sql("BEGIN IMMEDIATE")
        if required():
            conn.exec_driver_sql("ALTER TABLE software_approvals ADD COLUMN new_expiry VARCHAR(32)")
            conn.exec_driver_sql("UPDATE software_approvals SET new_expiry = valid_until")
            conn.exec_driver_sql("ALTER TABLE software_approvals DROP COLUMN valid_until")
            conn.exec_driver_sql("ALTER TABLE software_approvals RENAME COLUMN new_expiry TO valid_until")

    @staticmethod
    def _freeze_manual_versions(conn: Connection) -> None:
        m, v, p = S.vulnerability_product_matches, S.vulnerability_match_versions, installations()
        key = "migration_manual_versions_v1"
        if conn.scalar(select(S.app_settings.c.value).where(S.app_settings.c.key == key)):
            return
        already_scoped = exists(select(v.c.version).where(same(v, m, ("cve_id", *PRODUCT))))
        rows = (select(m.c.cve_id, m.c.source, m.c.name, m.c.arch, p.c.version, m.c.status).distinct()
                .select_from(m.join(p, same(p, m, PRODUCT)))
                .where(m.c.match_source == "manual", m.c.status.in_(("not_affected", "needs_review")), ~already_scoped))
        conn.execute(insert(v).from_select(["cve_id", *PRODUCT, "version", "status"], rows))
        # 이전 자동 판정에는 설치 환경이 없으므로 다음 동기화 전까지 미평가임을 알린다.
        feed = S.vulnerability_feed_status
        legacy = select(m.c.match_source).where(m.c.match_source != "manual")
        conn.execute(update(feed).where(feed.c.source.in_(legacy), feed.c.state == "ok").values(state="partial"))
        conn.execute(insert(S.app_settings).values(key=key, value="1", updated_at=normalize_ts(datetime.now(timezone.utc))))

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
    def _migrate_host_error_flag(conn: Connection) -> None:
        """Store the health predicate separately so encrypted error details remain queryable."""
        if "hosts" not in inspect(conn).get_table_names():
            return
        columns = {column["name"] for column in inspect(conn).get_columns("hosts")}
        if "has_errors" not in columns:
            suffix = " IF NOT EXISTS" if conn.dialect.name == "postgresql" else ""
            conn.execute(text(f"ALTER TABLE hosts ADD COLUMN{suffix} has_errors BOOLEAN NOT NULL DEFAULT FALSE"))
            conn.execute(text("UPDATE hosts SET has_errors = CASE WHEN last_errors = '{}' THEN FALSE ELSE TRUE END"))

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
        if "vulnerability_contexts" in tables:
            columns = {column["name"] for column in inspector.get_columns("vulnerability_contexts")}
            if "os_build" not in columns:
                conn.execute(text("ALTER TABLE vulnerability_contexts ADD COLUMN os_build VARCHAR(128) NOT NULL DEFAULT ''"))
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
    def _migrate_protected_column_types(cls, conn: Connection) -> None:
        """PostgreSQL VARCHAR limits are too small for authenticated ciphertext."""
        if conn.dialect.name == "postgresql":
            inspector = inspect(conn)
            for table, names in cls._ENCRYPTED_COLUMNS:
                columns = {column["name"]: column["type"] for column in inspector.get_columns(table.name)}
                for name in names:
                    column_type = columns.get(name)
                    if isinstance(column_type, String) and not isinstance(column_type, Text) and column_type.length:
                        conn.execute(text(f"ALTER TABLE {table.name} ALTER COLUMN {name} TYPE TEXT"))
                if table is S.assets:
                    for name in ("primary_owner", "secondary_owner"):
                        conn.execute(text(f"ALTER TABLE assets ALTER COLUMN {name} DROP DEFAULT"))
        # These indexes used to cover cleartext columns. No current query uses them after
        # encryption; retaining them would only index randomized ciphertext.
        for index_name in ("ix_addresses_ip", "ix_events_subject", "ix_host_k8s_cluster"):
            conn.execute(text(f"DROP INDEX IF EXISTS {index_name}"))

    def _asset_no_digest(self, value: str) -> str:
        if self._asset_index_key is None:
            return value.casefold()
        return hmac.new(self._asset_index_key, value.casefold().encode("utf-8"), hashlib.sha256).hexdigest()

    def _migrate_data_protection(self, conn: Connection) -> None:
        """Encrypt legacy plaintext once and verify the same key on every later startup."""
        row = conn.execute(text("SELECT key_check FROM data_protection_state WHERE id = 1")).first()
        if row is not None:
            if self._data_key_check is None:
                raise RuntimeError("암호화된 DB 데이터에는 SWINV_SECRET_KEY 또는 키 파일이 필요하다")
            if not hmac.compare_digest(row[0], self._data_key_check):
                raise RuntimeError("DB 데이터 암호화 키가 다르다. 기존 키를 복원해야 한다")
            return
        if self._data_box is None:
            return  # 테스트·임시 저장소처럼 키를 주입하지 않은 저장소는 평문 호환 모드

        # 기존 자산번호와 충돌하지 않는 임시 키를 먼저 배정한다.
        keys = "SELECT id, asset_no, asset_no_key FROM assets"
        reserved = set()
        for rows in _batches(conn, keys):
            for r in rows:
                reserved.add(r["asset_no_key"])
                reserved.add(self._asset_no_digest(reveal_text(r["asset_no"], self._data_box) or ""))
        for rows in _batches(conn, keys):
            params = []
            for r in rows:
                temp = secrets.token_hex(32)
                while temp in reserved:
                    temp = secrets.token_hex(32)
                reserved.add(temp)
                params.append({"id": r["id"], "value": temp})
            conn.execute(text("UPDATE assets SET asset_no_key = :value WHERE id = :id"), params)
        del reserved

        for table, names in self._ENCRYPTED_COLUMNS:
            primary_keys = [column.name for column in table.primary_key.columns]
            selected = list(dict.fromkeys([*primary_keys, *names]))
            assignments = [f"{name} = :value_{name}" for name in names]
            if table is S.assets:
                assignments.append("asset_no_key = :value_asset_no_key")
            where = " AND ".join(f"{name} = :pk_{name}" for name in primary_keys)
            stmt = text(f"UPDATE {table.name} SET {', '.join(assignments)} WHERE {where}")
            for rows in _batches(conn, f"SELECT {', '.join(selected)} FROM {table.name}"):
                params = []
                for r in rows:
                    values = {f"pk_{name}": r[name] for name in primary_keys}
                    for name in names:
                        plaintext = reveal_text(r[name], self._data_box)
                        values[f"value_{name}"] = protect_text(plaintext, self._data_box)
                    if table is S.assets:
                        values["value_asset_no_key"] = self._asset_no_digest(reveal_text(r["asset_no"], self._data_box) or "")
                    params.append(values)
                conn.execute(stmt, params)

        conn.execute(text("INSERT INTO data_protection_state (id, key_check) VALUES (1, :key_check)"),
                     {"key_check": self._data_key_check})
