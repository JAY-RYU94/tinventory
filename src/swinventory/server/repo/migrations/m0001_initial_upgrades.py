"""버전 기록을 두기 전에 배포된 DB 를 맞추는 변경. 이미 적용된 DB 에서는 아무 일도 하지 않는다."""
from __future__ import annotations

from sqlalchemy import Connection, String, Text, inspect, text

from swinventory.server.repo.migrations.base import Migration


class WidenFeedCursor(Migration):
    """NVD 페이지 커서는 64자를 넘는다. SQLite 는 VARCHAR 길이를 제한하지 않아 바꿀 것이 없다."""

    version = 1
    name = "취약점 피드 커서를 TEXT 로 확장"

    def apply(self, conn: Connection) -> None:
        if conn.dialect.name != "postgresql":
            return
        column = {c["name"]: c for c in inspect(conn).get_columns("vulnerability_feed_status")}["data_version"]
        if isinstance(column["type"], String) and not isinstance(column["type"], Text) and column["type"].length is not None:
            conn.execute(text("ALTER TABLE vulnerability_feed_status ALTER COLUMN data_version TYPE TEXT"))


class FillPackageTypes(Migration):
    """유형을 보내지 않던 에이전트가 남긴 행을 출처로 채운다."""

    version = 2
    name = "패키지 유형을 출처로 채움"

    _TYPE_BY_SOURCE = {"os": ("dpkg", "rpm", "win_hotfix"), "application": ("win_registry",),
                       "library": ("npm", "pypi", "cargo", "composer", "nuget", "rubygems", "maven")}

    def apply(self, conn: Connection) -> None:
        for package_type, sources in self._TYPE_BY_SOURCE.items():
            names = ", ".join(f"'{source}'" for source in sources)
            conn.execute(text(f"UPDATE installed_packages SET package_type = '{package_type}' "
                              f"WHERE package_type = '' AND source IN ({names})"))


class DropLicenseEvidence(Migration):
    version = 3
    name = "사용하지 않는 라이선스 근거 열 제거"

    def apply(self, conn: Connection) -> None:
        for table in ("software_requests", "software_request_batches"):
            if "license_evidence" in {c["name"] for c in inspect(conn).get_columns(table)}:
                conn.execute(text(f"ALTER TABLE {table} DROP COLUMN license_evidence"))
