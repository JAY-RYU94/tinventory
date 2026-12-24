"""계정·로그인 표의 변경."""
from __future__ import annotations

from sqlalchemy import Connection, inspect, text

from swinventory.server.repo.migrations.base import Migration


class DropUserLockColumns(Migration):
    """실패 횟수는 접속 주소와 함께 login_attempts 에 센다."""

    version = 200
    name = "사용자 단위 로그인 잠금 열 제거"

    def apply(self, conn: Connection) -> None:
        present = {c["name"] for c in inspect(conn).get_columns("users")}
        for column in ("failed_logins", "locked_until"):
            if column in present:
                conn.execute(text(f"ALTER TABLE users DROP COLUMN {column}"))
