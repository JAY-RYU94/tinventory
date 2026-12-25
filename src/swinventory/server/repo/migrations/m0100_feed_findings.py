"""자동 판정을 배포판까지 구분하는 표로 옮긴 변경."""
from __future__ import annotations

from sqlalchemy import Connection, inspect, text

from swinventory.server.repo.migrations.base import Migration


class KeepOnlyPersonalJudgements(Migration):
    """옛 자동 판정에는 배포판이 적혀 있지 않아 옮길 수 없다. 다음 동기화가 vulnerability_lookups 와 vulnerability_findings 에 다시 만든다.

    그때까지는 받은 적이 없는 상태다. NVD 는 최근 120일만 받아 두었으므로 전체를 받은 것으로 남기면 안 된다. KEV 는 늘 전체를 받았다.
    """

    version = 100
    name = "배포판을 구분하지 않던 자동 판정을 지우고 사람의 판정만 남김"

    def apply(self, conn: Connection) -> None:
        conn.execute(text("DELETE FROM vulnerability_product_matches WHERE match_source <> 'manual'"))
        conn.execute(text("""DELETE FROM vulnerability_match_versions WHERE NOT EXISTS (SELECT 1 FROM vulnerability_product_matches m
            WHERE m.cve_id = vulnerability_match_versions.cve_id AND m.source = vulnerability_match_versions.source
              AND m.name = vulnerability_match_versions.name AND m.arch = vulnerability_match_versions.arch)"""))
        conn.execute(text("DELETE FROM vulnerability_feed_status WHERE source <> 'cisa_kev'"))
        if "affected_versions" in {column["name"] for column in inspect(conn).get_columns("vulnerability_product_matches")}:
            conn.execute(text("ALTER TABLE vulnerability_product_matches DROP COLUMN affected_versions"))  # 버전은 match_versions 에 있다


class RecordScoreSource(Migration):
    version = 101
    name = "저장돼 있던 CVSS 점수의 출처를 NVD 로 적음"

    def apply(self, conn: Connection) -> None:
        conn.execute(text("UPDATE vulnerability_cves SET cvss_source = 'nvd' WHERE cvss_score IS NOT NULL AND cvss_source = ''"))
