"""판정을 원본 패키지마다 나누고, 사람의 판정을 그때 설치된 버전에만 쓰게 한 변경."""
from __future__ import annotations

from sqlalchemy import Connection, inspect, text

from swinventory.server.repo import schema as S
from swinventory.server.repo.migrations.base import Migration


class JudgeEachOrigin(Migration):
    """기본키가 바뀌어 표를 다시 만든다. 피드가 다시 만들 수 있는 자료라 옮기지 않는다. 그때까지는 받은 적이 없는 상태다."""

    version = 600
    name = "피드의 답을 원본 패키지마다 나눔"

    def apply(self, conn: Connection) -> None:
        if "origin" in inspect(conn).get_pk_constraint("vulnerability_lookups")["constrained_columns"]:
            return
        conn.execute(text("DELETE FROM vulnerability_findings"))
        S.vulnerability_lookups.drop(conn)
        S.vulnerability_lookups.create(conn)
        conn.execute(text("DELETE FROM vulnerability_feed_status WHERE source IN ('osv', 'nvd_cpe')"))


class KeepJudgedVersions(Migration):
    """버전을 적지 않은 영향 없음·확인 필요 판정은 모든 버전에 쓰였다. 앞으로 설치될 버전에는 쓰지 않게, 지금 설치된 버전을 적어 둔다."""

    version = 601
    name = "버전을 적지 않은 사람의 판정에 지금 설치된 버전을 적음"

    def apply(self, conn: Connection) -> None:
        # c9cdf51 이 이미 적었다. 그 뒤에 버전이 없는 판정은 판정할 때 설치된 곳이 없던 것이라, 지금 설치된 버전을 적으면 안 된다.
        if conn.execute(text("SELECT 1 FROM app_settings WHERE key = 'migration_manual_versions_v1'")).first():
            return
        conn.execute(text("""INSERT INTO vulnerability_match_versions (cve_id, source, name, arch, version, status)
            SELECT DISTINCT m.cve_id, m.source, m.name, m.arch, i.version, m.status FROM vulnerability_product_matches m JOIN (
                SELECT source, name, arch, version FROM installed_packages
                UNION SELECT 'windows_os', h.os_name, '', k.running FROM hosts h JOIN host_kernel_state k ON k.host_id = h.host_id WHERE k.running <> ''
            ) i ON i.source = m.source AND i.name = m.name AND i.arch = m.arch
            WHERE m.match_source = 'manual' AND m.status IN ('not_affected', 'needs_review') AND NOT EXISTS (
                SELECT 1 FROM vulnerability_match_versions v WHERE v.cve_id = m.cve_id AND v.source = m.source AND v.name = m.name AND v.arch = m.arch)"""))


class DropInstallationContexts(Migration):
    """c9cdf51 이 취약점마다 모든 설치 환경을 적던 표. 판정은 vulnerability_lookups 와 vulnerability_findings 에 있고, 두면 수십만 행이 쓰이지 않은 채 남는다."""

    version = 602
    name = "설치 환경마다 적던 자동 판정 표 제거"

    def apply(self, conn: Connection) -> None:
        if inspect(conn).has_table("vulnerability_contexts"):
            conn.execute(text("DROP TABLE vulnerability_contexts"))
