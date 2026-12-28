"""암호화한 열을 대신해 SQL 이 견주는 값과, 쓰지 않게 된 색인."""
from __future__ import annotations

from sqlalchemy import Connection, Text, bindparam, inspect, select, text, type_coerce, update

from swinventory.common.net import bind_exposure
from swinventory.server.repo import schema as S
from swinventory.server.repo.crypto import DATA_PREFIX
from swinventory.server.repo.migrations.base import Migration


class PlainFlags(Migration):
    version, name = 500, "암호화하는 열을 대신할 평문 표시를 채움"

    def apply(self, conn: Connection) -> None:
        # c9cdf51 이 먼저 암호화한 DB 에는 이 표시가 이미 맞게 들어 있다
        conn.execute(text("UPDATE hosts SET has_errors = (last_errors <> '{}') WHERE last_errors NOT LIKE :encrypted"), {"encrypted": f"{DATA_PREFIX}%"})
        p, stored = S.host_ports, type_coerce(S.host_ports.c.bind, Text)
        rows = conn.execute(select(p.c.host_id, p.c.proto, p.c.port, stored.label("stored"), p.c.bind)).all()
        params = [{"b_host": r.host_id, "b_proto": r.proto, "b_port": r.port, "b_stored": r.stored, "b_exposure": exposure}
                  for r in rows if (exposure := bind_exposure(r.bind)) != "specific"]
        if params:
            conn.execute(update(p).where(p.c.host_id == bindparam("b_host"), p.c.proto == bindparam("b_proto"), p.c.port == bindparam("b_port"),
                                         stored == bindparam("b_stored", type_=Text)).values(exposure=bindparam("b_exposure")), params)


class UnusedIndexes(Migration):
    version, name = 501, "암호화한 열의 쓰지 않는 색인 제거"

    def apply(self, conn: Connection) -> None:
        for table, index in (("change_events", "ix_events_subject"), ("host_addresses", "ix_addresses_ip"), ("host_k8s", "ix_host_k8s_cluster")):
            if index in {found["name"] for found in inspect(conn).get_indexes(table)}:
                conn.execute(text(f"DROP INDEX {index}"))
