"""계정·로그인 표의 변경."""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import Connection, inspect, text

from swinventory.server.repo.migrations.base import Migration
from swinventory.server.timeutil import normalize_ts


class DropUserLockColumns(Migration):
    """실패 횟수는 접속 주소와 함께 login_attempts 에 센다."""

    version = 200
    name = "사용자 단위 로그인 잠금 열 제거"

    def apply(self, conn: Connection) -> None:
        present = {c["name"] for c in inspect(conn).get_columns("users")}
        for column in ("failed_logins", "locked_until"):
            if column in present:
                conn.execute(text(f"ALTER TABLE users DROP COLUMN {column}"))


class RecordRevocationTime(Migration):
    """오래된 행을 정리하려면 언제 회수했는지 알아야 한다. 이미 회수한 토큰은 올린 때에 회수한 것으로 본다."""

    version = 201
    name = "토큰을 회수했는지 대신 회수한 시각을 남김"

    def apply(self, conn: Connection) -> None:
        if "revoked" in {c["name"] for c in inspect(conn).get_columns("access_tokens")}:
            conn.execute(text("UPDATE access_tokens SET revoked_at = :now WHERE revoked"), {"now": normalize_ts(datetime.now(timezone.utc))})
            conn.execute(text("ALTER TABLE access_tokens DROP COLUMN revoked"))
