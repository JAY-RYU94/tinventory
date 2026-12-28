"""묶음 없이 저장하던 사용 승인 신청을 서버마다 묶음 하나를 두는 구조로 옮긴다."""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import Connection, MetaData, exists, insert, select, update

from swinventory.server.repo.migrations.base import Migration
from swinventory.server.timeutil import normalize_ts


class RequestsPerServer(Migration):
    """신청 하나가 여러 서버를 가리켰으면 서버별로 나눈다. 첫 서버가 원래 번호를 쓰고, 나머지는 이력과 승인을 가지고 새 번호를 받는다."""

    version = 400
    name = "묶음 없는 사용 승인 신청을 서버별 묶음으로 이관"

    _TABLES = ("software_requests", "software_request_hosts", "software_request_events", "software_approvals",
               "software_request_batches", "software_request_batch_items")

    def apply(self, conn: Connection) -> None:
        metadata = MetaData()
        metadata.reflect(conn, only=self._TABLES, resolve_fks=False)
        requests, targets, events, approvals, batches, batch_items = (metadata.tables[name] for name in self._TABLES)

        def add(table, values) -> int:
            return conn.execute(insert(table).values(**values)).inserted_primary_key[0]

        unbatched = select(requests).where(~exists().where(batch_items.c.request_id == requests.c.id)).order_by(requests.c.id)
        for request in conn.execute(unbatched).mappings().all():
            original = {**request}
            number = original.pop("id")
            host_ids = conn.scalars(select(targets.c.host_id).where(targets.c.request_id == number).order_by(targets.c.host_id)).all()
            history = [{**event} for event in conn.execute(select(events).where(events.c.request_id == number).order_by(events.c.id)).mappings()]
            for host_id in host_ids:
                request_id = number
                if host_id != host_ids[0]:
                    request_id = add(requests, original)
                    for event in history:
                        add(events, {**{key: value for key, value in event.items() if key != "id"}, "request_id": request_id})
                    for table in (targets, approvals):
                        conn.execute(update(table).where(table.c.request_id == number, table.c.host_id == host_id).values(request_id=request_id))
                if len(host_ids) > 1:
                    add(events, dict(request_id=request_id, actor_id=None, action="split", from_status=request["status"], to_status=request["status"],
                                     reason=f"여러 서버를 함께 신청한 SW-{number:06d} 을 서버별 신청으로 나눴습니다.", detail="{}",
                                     revision=request["revision"], occurred_at=normalize_ts(datetime.now(timezone.utc))))
                batch_id = add(batches, dict(requester_id=request["requester_id"], host_id=host_id, purpose=request["purpose"],
                                             created_at=request["created_at"]))
                add(batch_items, dict(batch_id=batch_id, request_id=request_id, item_order=0))
