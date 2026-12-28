"""담당자가 아닌 사람에게 남은 서버 할당."""
from __future__ import annotations

from sqlalchemy import Connection, text

from swinventory.server.repo.migrations.base import Migration


class LeftoverAssignments(Migration):
    """예전에는 담당자의 역할을 바꿔도 할당이 남았다. 할당을 고치는 화면은 담당자의 것만 열어, 남은 것은 뺄 수 없고
    그 서버는 '신청 범위가 연결된 호스트'로 남는다. 다시 담당자가 되면 아무도 할당하지 않은 서버가 보인다."""

    version, name = 510, "담당자가 아닌 사람에게 남은 서버 할당 제거"

    def apply(self, conn: Connection) -> None:
        conn.execute(text("DELETE FROM software_request_host_scopes WHERE user_id IN (SELECT id FROM users WHERE role <> 'request')"))
