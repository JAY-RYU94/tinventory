"""앞선 시계로 적힌 수집 시각."""
from __future__ import annotations

from sqlalchemy import Connection, text

from swinventory.server.repo.migrations.base import Migration


class TimesAhead(Migration):
    """예전에는 모은 시각을 보낸 서버의 시계 그대로 적었다. 시계가 앞선 서버는 멈춰도 그 시각이 올 때까지 정상으로 보인다.
    뒤처진 시계로 적힌 것은 늦게 도착한 자료와 구별할 수 없어 두고, 다음 수집이 바로잡는다."""

    version, name = 610, "받은 때보다 뒤로 적힌 수집 시각을 받은 때로"

    def apply(self, conn: Connection) -> None:
        conn.execute(text("UPDATE hosts SET last_snapshot_at = last_seen WHERE last_snapshot_at > last_seen"))
        arrived = "(SELECT last_seen FROM hosts WHERE hosts.host_id = host_source_freshness.host_id)"
        for column in ("last_success_at", "last_attempt_at"):
            conn.execute(text(f"UPDATE host_source_freshness SET {column} = {arrived} WHERE {column} > {arrived}"))
