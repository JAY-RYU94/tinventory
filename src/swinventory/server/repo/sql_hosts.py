"""호스트·커널·이벤트·네트워크 조회와 삭제·보존 기간 정리 SQL."""
from __future__ import annotations

import json
from array import array
from collections import defaultdict
from itertools import batched, chain, islice
from time import sleep
from typing import Any, Collection, Iterable, Iterator, Literal

from sqlalchemy import (
    Column, ColumnElement, Connection, Integer, Select, String, and_, asc, case, delete, desc, distinct, exists, func, insert, select, true, tuple_, update,
)

from swinventory.common.ports import NOTABLE_PORTS
from swinventory.common.versioning import version_key
from swinventory.server.netview import is_internal
from swinventory.server.repo import schema as S
from swinventory.server.repo.errors import DeadlockError, HostHasRequestsError, retry_once_on
from swinventory.server.repo.hosts import EventSort, HostRepository
from swinventory.server.repo.software import Direction
from swinventory.server.repo.sql_base import SqlMethods
from swinventory.server.repo.sql_query import as_dicts, bind_sort_key, ip_sort_key, one_of, read_all, table_of, upsert

# 호스트에 딸린 표. 외래 키에서 뽑으므로 표를 더해도 삭제에서 빠지지 않는다. 참조하는 쪽이 앞에 온다.
_OWNED_BY_HOST = [(table, column) for table in reversed(S.metadata.sorted_tables) for column in table.columns
                  if any(key.column is S.hosts.c.host_id for key in column.foreign_keys)]

_PRUNE_BATCH = 2_000         # 한 트랜잭션에서 지우는 행 수. 쓰기 잠금을 쥔 동안에는 수집이 기다린다
_PRUNE_PAUSE_SECONDS = 0.02  # SQLite 는 기다리는 쪽이 간격을 두고 다시 시도한다. 쉬지 않으면 차례가 가지 않는다


class SqlHostMethods(SqlMethods, HostRepository):
    def set_tags(self, host_id: str, tags: dict[str, str]) -> dict[str, str] | None:
        with self.transaction(), self._conn(write=True) as c:
            if not self._lock_hosts(c, [host_id]):
                return None
            previous = self._tags_for(c, [host_id]).get(host_id, {})
            c.execute(delete(S.host_tags).where(S.host_tags.c.host_id == host_id))
            if tags:
                c.execute(insert(S.host_tags), [{"host_id": host_id, "key": k, "value": v}
                                                for k, v in tags.items()])
        return previous

    def delete_host(self, host_id: str, at: str, *, close_requests: bool = False) -> bool:
        return self._remove_host(host_id, at, close_requests=close_requests)

    @retry_once_on(DeadlockError)
    def _remove_host(self, host_id: str, at: str, *, close_requests: bool = False, silent_since: str | None = None) -> bool:
        """silent_since 를 주면 그 뒤에 보고한 호스트는 지우지 않는다."""
        h = S.hosts
        with self.transaction(), self._conn(write=True) as c:
            self._lock_hosts(c, [host_id])
            host = c.execute(select(h.c.hostname, h.c.last_seen).where(h.c.host_id == host_id)).first()
            if host is None or (silent_since and host.last_seen >= silent_since):
                return False
            if close_requests:
                self.close_host_requests(host_id, at)
            elif self.host_has_requests(host_id):  # 잠근 뒤에 본다. 접수하던 신청이 있으면 여기까지 오기 전에 끝난다
                raise HostHasRequestsError(f"requests are linked to the host: {host_id}")
            for table, column in _OWNED_BY_HOST:
                c.execute(delete(table).where(column == host_id))
            c.execute(delete(h).where(h.c.host_id == host_id))
            name = {"hostname": host.hostname, "deleted_at": at}
            c.execute(upsert(c, S.deleted_hosts).values(host_id=host_id, **name).on_conflict_do_update(index_elements=["host_id"], set_=name))
            return True

    def prune(self, at: str, *, snapshots_before: str | None = None, events_before: str | None = None,
              hosts_before: str | None = None) -> dict[str, int]:
        h, out = S.hosts, {"snapshots": 0, "events": 0, "hosts": 0}
        if hosts_before:
            with self._conn() as c:
                silent = list(c.scalars(select(h.c.host_id).where(h.c.last_seen < hosts_before)))
            for host_id in silent:
                try:
                    out["hosts"] += self._remove_host(host_id, at, silent_since=hosts_before)
                except HostHasRequestsError:
                    out["hosts_skipped"] = out.get("hosts_skipped", 0) + 1
                sleep(_PRUNE_PAUSE_SECONDS)
        if events_before:
            out["events"] = self._delete_older(S.change_events.c.occurred_at, events_before)
        if snapshots_before:
            out["snapshots"] = self._delete_older(S.snapshots.c.received_at, snapshots_before)
        return out

    def received_between(self, since: str, until: str) -> bool:
        received = S.snapshots.c.received_at
        with self._conn() as c:
            return bool(c.scalar(select(exists().where(received > since, received <= until))))

    def latest_report(self) -> int:
        with self._conn() as c:
            return c.execute(select(func.max(S.snapshots.c.id))).scalar() or 0

    def first_reported_after(self, cursor: int, limit: int) -> tuple[int, list[dict[str, Any]]]:
        h, s, earlier = S.hosts, S.snapshots, S.snapshots.alias()
        new = (select(s.c.host_id, func.min(s.c.id).label("first_id")).where(
            s.c.id > cursor, ~exists().where(earlier.c.host_id == s.c.host_id, earlier.c.id <= cursor)).group_by(s.c.host_id).subquery())
        with self._conn() as c:
            total = c.execute(select(func.count()).select_from(new)).scalar_one()
            rows = c.execute(select(h.c.host_id, h.c.hostname, h.c.os_name).join(new, new.c.host_id == h.c.host_id)
                             .order_by(new.c.first_id.desc()).limit(limit)).mappings() if total else ()
            return total, [dict(row) for row in rows]

    def _delete_older(self, column: Column, before: str) -> int:
        total = 0
        while deleted := self._delete_batch(column, before):
            total += deleted
            sleep(_PRUNE_PAUSE_SECONDS)
        return total

    @retry_once_on(DeadlockError)
    def _delete_batch(self, column: Column, before: str) -> int:
        table, e = column.table, S.change_events
        with self.transaction(), self._conn(write=True) as c:
            ids = list(c.scalars(select(table.c.id).where(column < before).order_by(column).limit(_PRUNE_BATCH)))
            if not ids:
                return 0
            if table is S.snapshots:  # 이벤트는 보존 기간이 따로다
                c.execute(update(e).where(e.c.snapshot_id.in_(ids)).values(snapshot_id=None))
            return c.execute(delete(table).where(table.c.id.in_(ids))).rowcount

    @staticmethod
    def _tags_for(c: Connection, host_ids: list[str]) -> dict[str, dict[str, str]]:
        out: dict[str, dict[str, str]] = defaultdict(dict)
        if host_ids:
            for r in c.execute(select(S.host_tags).where(one_of(S.host_tags.c.host_id, host_ids))):
                out[r.host_id][r.key] = r.value
        return out

    @staticmethod
    def _host_dict(row: Any) -> dict[str, Any]:
        d = {name: value for name, value in dict(row).items() if name != "has_errors"}
        d["last_errors"], d["warnings"] = json.loads(d["last_errors"]), json.loads(d.pop("last_warnings"))
        d["identity_conflict"] = json.loads(d["identity_conflict"] or "null")
        return d

    def _host_filters(self, host_col: Any, tags: dict[str, str] | None = None) -> list[Any]:
        """볼 수 있는 서버이고 태그가 모두 맞는가."""
        t = S.host_tags
        return [self._seen(host_col), *(exists().where(and_(t.c.host_id == host_col, t.c.key == k, t.c.value == v)) for k, v in (tags or {}).items())]

    def hostnames(self, host_ids: Collection[str]) -> dict[str, str]:
        with self._conn() as c:
            return {row.host_id: row.hostname for row in c.execute(select(S.hosts.c.host_id, S.hosts.c.hostname).where(S.hosts.c.host_id.in_(host_ids)))}

    def list_hosts(self, tags: dict[str, str] | None = None) -> list[dict[str, Any]]:
        h, k = S.hosts, S.host_kernel_state
        stmt = (select(h, k.c.running, k.c.latest_installed, k.c.reboot_required)
                .select_from(h.outerjoin(k, k.c.host_id == h.c.host_id)).where(*self._host_filters(h.c.host_id, tags)).order_by(h.c.host_id))
        with self._conn() as c:
            rows = c.execute(stmt).mappings().all()
            tags = self._tags_for(c, [r["host_id"] for r in rows])
            a = S.host_addresses
            internal: dict[str, dict[str, bool]] = defaultdict(dict)  # 호스트의 IP → 서버 안에서만 쓰는 장치에만 있는가
            for r in c.execute(select(a.c.host_id, a.c.ip, a.c.interface).where(self._seen(a.c.host_id))):
                internal[r.host_id][r.ip] = internal[r.host_id].get(r.ip, True) and is_internal(r.interface)
        out = []
        for r in rows:
            d = self._host_dict(r)
            d["tags"] = tags.get(d["host_id"], {})
            ips = internal.get(d["host_id"], {})
            d["ips"] = sorted(ips, key=lambda ip: (ips[ip], ip_sort_key(ip)))
            d["internal_ips"] = [ip for ip in d["ips"] if ips[ip]]
            out.append(d)
        return out

    def host_addresses(self) -> list[dict[str, Any]]:
        h, a = S.hosts, S.host_addresses
        ips: dict[str, set[str]] = defaultdict(set)
        with self._conn() as c:
            hosts = c.execute(select(h.c.host_id, h.c.hostname).where(self._seen(h.c.host_id)).order_by(h.c.host_id)).all()
            for host_id, ip, interface in c.execute(select(a.c.host_id, a.c.ip, a.c.interface).where(self._seen(a.c.host_id))):
                if not is_internal(interface):
                    ips[host_id].add(ip)
        return [{"host_id": host_id, "hostname": hostname, "ips": ips.get(host_id, set())} for host_id, hostname in hosts]

    def host_detail(self, host_id: str) -> dict[str, Any] | None:
        with self._conn() as c:
            host = c.execute(select(S.hosts).where(S.hosts.c.host_id == host_id, self._seen(S.hosts.c.host_id))).mappings().first()
            if host is None:
                return None
            ks = c.execute(select(S.host_kernel_state).where(S.host_kernel_state.c.host_id == host_id)).mappings().first()
            kernels = c.execute(select(S.host_kernels.c.version, S.host_kernels.c.is_running)
                                .where(S.host_kernels.c.host_id == host_id)).mappings().all()
            p = S.installed_packages
            pkgs = c.execute(select(p.c.source, p.c.name, p.c.version, p.c.arch)
                             .where(p.c.host_id == host_id).order_by(p.c.name, p.c.version)).mappings().all()
            tags = self._tags_for(c, [host_id]).get(host_id, {})
        hardware = self.get_hardware(host_id)
        k8s = self.get_k8s(host_id)
        return {
            "hardware": hardware.to_dict() if hardware else None,
            "containers": [c.to_dict() for c in self.get_containers(host_id)],
            "k8s": k8s.to_dict() if k8s else None,
            "interfaces": [i.to_dict() for i in self.get_interfaces(host_id)],
            "ports": [p.to_dict() for p in self.get_ports(host_id)],
            "host": self._host_dict(host),
            "kernel": ({"running": ks["running"], "latest_installed": ks["latest_installed"],
                        "reboot_required": ks["reboot_required"]} if ks else None),
            "kernels": sorted(({"version": k["version"], "is_running": bool(k["is_running"])} for k in kernels),
                              key=lambda k: version_key(k["version"]), reverse=True),
            "packages": [dict(r) for r in pkgs],
            "source_freshness": self.source_freshness(host_id),
            "tags": tags,
            "events": self.list_events(host_id=host_id, limit=50),
        }

    def list_snapshots(self, host_id: str, limit: int) -> list[dict[str, Any]]:
        s, t = S.snapshots, S.access_tokens
        stmt = (select(s.c.id, s.c.collected_at, s.c.received_at, s.c.hostname, s.c.address, s.c.token_id, t.c.name.label("token_name"),
                       s.c.collected, s.c.errors)
                .select_from(s.outerjoin(t, t.c.id == s.c.token_id)).where(s.c.host_id == host_id).order_by(s.c.id.desc()).limit(limit))
        with self._conn() as c:
            return [{**row, "collected": json.loads(row["collected"]), "errors": json.loads(row["errors"])} for row in c.execute(stmt).mappings()]

    def overview(self, stale_before: str) -> dict[str, Any]:
        h, k = S.hosts, S.host_kernel_state
        with self._conn() as c:
            total, skewed, conflicted = c.execute(
                select(func.count(), func.count(h.c.clock_skew_seconds), func.count(h.c.identity_conflict)).select_from(h).where(self._seen(h.c.host_id))).one()
            healthy, stale = (c.execute(select(func.count()).select_from(h).where(self._seen(h.c.host_id), *state)).scalar_one()
                              for state in ([h.c.has_errors.is_(False), h.c.last_snapshot_at >= stale_before], [h.c.last_snapshot_at < stale_before]))
            reboot, undecided = (c.execute(select(func.count()).select_from(k).where(self._seen(k.c.host_id), k.c.reboot_required.is_(state))).scalar_one()
                                 for state in (True, None))
        return {
            "host_count": total, "healthy_count": healthy,
            "stale_count": stale, "error_count": total - healthy - stale,  # error = 최근 수집됐지만 실패한 수집기가 있음
            "healthy_rate": (healthy / total) if total else 0.0,
            "reboot_required_count": reboot, "reboot_unknown_count": undecided,
            "clock_skew_count": skewed, "identity_conflict_count": conflicted,
            "kernel_distribution": self.kernel_distribution(),
            "recent_events": self.list_events(limit=20),
        }

    def kernel_distribution(self) -> list[dict[str, Any]]:
        k = S.host_kernel_state
        with self._conn() as c:
            rows = c.execute(select(k.c.running, func.count().label("n")).where(self._seen(k.c.host_id)).group_by(k.c.running)).all()
        return [{"version": r.running, "host_count": r.n}
                for r in sorted(rows, key=lambda r: (-r.n, r.running))]

    def kernel_hosts(self, reboot_required: bool | Literal["unknown"] | None = None, running: str | None = None,
                     tags: dict[str, str] | None = None) -> list[dict[str, Any]]:
        h, k = S.hosts, S.host_kernel_state
        q = (select(h.c.host_id, h.c.hostname, h.c.os_family, h.c.os_name, h.c.os_version,
                    k.c.running, k.c.latest_installed, k.c.reboot_required)
             .select_from(h.join(k, k.c.host_id == h.c.host_id)).where(*self._host_filters(h.c.host_id, tags)).order_by(h.c.host_id))
        if reboot_required is not None:
            q = q.where(k.c.reboot_required.is_(None if reboot_required == "unknown" else reboot_required))
        if running is not None:
            q = q.where(k.c.running == running)
        with self._conn() as c:
            rows = c.execute(q).mappings().all()
            host_tags = self._tags_for(c, [r["host_id"] for r in rows])
        return [{**r, "tags": host_tags.get(r["host_id"], {})} for r in rows]

    def _event_filters(self, host_id: str | None, event_type: str | None, since: str | None, until: str | None) -> list[Any]:
        e = S.change_events
        where = [self._seen(e.c.host_id)]
        if host_id:
            where.append(e.c.host_id == host_id)
        if event_type:
            where.append(e.c.event_type == event_type)
        if since:
            where.append(e.c.occurred_at >= since)
        if until:
            where.append(e.c.occurred_at < until)
        return where

    def _events(self, host_id: str | None, event_type: str | None, since: str | None, until: str | None,
                sort: EventSort, direction: Direction) -> Select:
        e, h = S.change_events, S.hosts
        turn = asc if direction == "asc" else desc
        order = ([turn(e.c.occurred_at), turn(e.c.id)] if sort == "occurred_at" else
                 [turn(h.c.hostname if sort == "hostname" else e.c.event_type), e.c.occurred_at.desc(), e.c.id.desc()])
        return (select(e, h.c.hostname).select_from(e.join(h, h.c.host_id == e.c.host_id))
                .where(*self._event_filters(host_id, event_type, since, until)).order_by(*order))

    def list_events(self, host_id: str | None = None, event_type: str | None = None,
                    since: str | None = None, limit: int = 100, offset: int = 0, *, until: str | None = None,
                    sort: EventSort = "occurred_at", direction: Direction = "desc") -> list[dict[str, Any]]:
        filters = (host_id, event_type, since, until)
        with self._conn() as c:
            if sort == "subject_key":
                return list(self._events_by_id(c, islice(self._ids_by_subject(c, filters, direction), offset, offset + limit)))
            stmt = self._events(*filters, sort, direction).limit(limit).offset(offset)
            return [{**row, "detail": json.loads(row["detail"])} for row in c.execute(stmt).mappings()]

    def _ids_by_subject(self, c: Connection, filters: tuple[Any, ...], direction: Direction) -> Iterator[int]:
        """대상의 이름은 암호문이라 읽은 뒤에 정렬한다. 같은 이름끼리는 새것이 먼저다. 이력이 많아도 되게 번호만 이름별로 모은다."""
        e, ids = S.change_events, defaultdict(lambda: array("q"))
        newest = select(e.c.subject_key, e.c.id).where(*self._event_filters(*filters)).order_by(e.c.occurred_at.desc(), e.c.id.desc())
        for row in read_all(c, newest):
            ids[row["subject_key"]].append(row["id"])
        return chain.from_iterable(ids[subject] for subject in sorted(ids, reverse=direction == "desc"))

    def _events_by_id(self, c: Connection, ids: Iterable[int]) -> Iterator[dict[str, Any]]:
        e, h = S.change_events, S.hosts
        for some in batched(ids, 1000):
            found = {row["id"]: row for row in c.execute(select(e, h.c.hostname).join_from(e, h, h.c.host_id == e.c.host_id).where(e.c.id.in_(some))).mappings()}
            yield from ({**row, "detail": json.loads(row["detail"])} for number in some if (row := found.get(number)))

    def every_event(self, host_id: str | None = None, event_type: str | None = None, since: str | None = None, *,
                    until: str | None = None, sort: EventSort = "occurred_at", direction: Direction = "desc") -> Iterator[dict[str, Any]]:
        filters = (host_id, event_type, since, until)
        with self._conn() as c:
            if sort == "subject_key":
                yield from self._events_by_id(c, self._ids_by_subject(c, filters, direction))
                return
            for row in read_all(c, self._events(*filters, sort, direction)):
                yield {**row, "detail": json.loads(row["detail"])}

    def count_events(self, host_id: str | None = None, event_type: str | None = None,
                     since: str | None = None, *, until: str | None = None) -> int:
        stmt = select(func.count()).select_from(S.change_events).where(*self._event_filters(host_id, event_type, since, until))
        with self._conn() as c:
            return int(c.execute(stmt).scalar_one())

    def package_version_spread(self, min_versions: int, limit: int) -> tuple[int, list[dict[str, Any]]]:
        p = S.installed_packages
        found = select(p.c.source, p.c.name, p.c.version).where(self._seen(p.c.host_id)).distinct().subquery("found")
        versions = func.count()
        shown = (select(found.c.source, found.c.name, versions.label("version_count"), func.count().over().label("total"))
                 .group_by(found.c.source, found.c.name).having(versions >= min_versions)
                 .order_by(versions.desc(), found.c.name, found.c.source).limit(limit).subquery("shown"))
        # 서버는 고른 것만 센다. 모든 패키지의 서버와 버전을 한꺼번에 세면 설치를 모두 정렬해야 한다.
        hosts = (select(func.count(distinct(p.c.host_id))).where(self._seen(p.c.host_id), p.c.source == shown.c.source, p.c.name == shown.c.name)
                 .scalar_subquery())
        stmt = (select(shown.c.source, shown.c.name, shown.c.version_count, hosts.label("host_count"), shown.c.total)
                .order_by(shown.c.version_count.desc(), shown.c.name, shown.c.source))
        with self._conn() as c:
            rows = [dict(row) for row in c.execute(stmt).mappings()]
        return max((row.pop("total") for row in rows), default=0), rows

    def count_events_by_type(self, since: str) -> dict[str, int]:
        e = S.change_events
        with self._conn() as c:
            rows = c.execute(select(e.c.event_type, func.count()).where(self._seen(e.c.host_id), e.c.occurred_at >= since).group_by(e.c.event_type))
            return {r[0]: r[1] for r in rows}

    def list_ips(self, tags: dict[str, str] | None = None) -> list[dict[str, Any]]:
        a, i, h = S.host_addresses, S.host_interfaces, S.hosts
        stmt = (select(a.c.host_id, h.c.hostname, a.c.interface, i.c.mac, i.c.state, a.c.address, a.c.ip, a.c.family)
                .select_from(a.join(h, h.c.host_id == a.c.host_id).join(i, and_(i.c.host_id == a.c.host_id, i.c.name == a.c.interface)))
                .where(*self._host_filters(h.c.host_id, tags)))
        with self._conn() as c:
            rows = as_dicts(c.execute(stmt))
        return sorted(rows, key=lambda r: (r["family"], ip_sort_key(r["ip"])[1], r["hostname"], r["host_id"]))

    def list_ports(self, tags: dict[str, str] | None = None, *, host_id: str | None = None,
                   ports: Collection[tuple[str, int]] | None = None) -> list[dict[str, Any]]:
        p, h = S.host_ports, S.hosts
        stmt = (select(p.c.host_id, h.c.hostname, p.c.proto, p.c.port, p.c.bind).select_from(p.join(h, h.c.host_id == p.c.host_id))
                .where(*self._host_filters(h.c.host_id, tags)))
        if host_id is not None:
            stmt = stmt.where(p.c.host_id == host_id)
        if ports is not None:
            stmt = stmt.where(tuple_(p.c.proto, p.c.port).in_(list(ports)))
        with self._conn() as c:
            rows = as_dicts(c.execute(stmt))
        return sorted(rows, key=lambda r: (r["proto"], r["port"], r["hostname"], bind_sort_key(r["bind"])))

    @staticmethod
    def _port_reach(exposure: str | None) -> tuple[ColumnElement[bool], ColumnElement[bool]]:
        """루프백인지와 exposure 에 드는지. 범위는 저장할 때 bind_exposure 로 정해 둔다."""
        reach = S.host_ports.c.exposure
        loopback = reach == "loopback"
        return loopback, true() if exposure is None else ~loopback if exposure == "exposed" else reach == exposure

    def port_summary(self, tags: dict[str, str] | None = None, *, host_id: str | None = None,
                     exposure: str | None = None) -> list[dict[str, Any]]:
        p = S.host_ports
        with self._conn() as c:
            loopback, within = self._port_reach(exposure)
            # 먼저 호스트마다 한 줄로 묶는다. 기본키의 순서를 따라가므로 정렬이 없다. count(distinct) 는 PostgreSQL 이 모든 행을 정렬한다
            rows = (select(p.c.proto, p.c.port, func.max(case((loopback, 0), else_=1)).label("exposed"))
                    .where(within, *self._host_filters(p.c.host_id, tags)).group_by(p.c.host_id, p.c.proto, p.c.port))
            hosts = (rows if host_id is None else rows.where(p.c.host_id == host_id)).subquery()
            return as_dicts(c.execute(select(hosts.c.proto, hosts.c.port, func.count().label("host_count"), func.sum(hosts.c.exposed).label("exposed_count"))
                                      .group_by(hosts.c.proto, hosts.c.port)))

    def port_hosts(self, tags: dict[str, str] | None = None, *, host_id: str | None = None, exposure: str | None = None,
                   notable: bool = False, ports: Collection[tuple[str, int]] | None = None) -> list[dict[str, Any]]:
        p, h = S.host_ports, S.hosts
        loopback, within = self._port_reach(exposure)
        risky = and_(~loopback, tuple_(p.c.proto, p.c.port).in_(list(NOTABLE_PORTS)))
        with self._snapshot() as c:
            def asked(*columns: ColumnElement[Any]) -> Select[Any]:
                query = select(*columns).select_from(p).where(within, *self._host_filters(p.c.host_id, tags))
                if host_id is not None:
                    query = query.where(p.c.host_id == host_id)
                if ports is not None:
                    wanted = table_of(c, "wanted", {"proto": String, "port": Integer}, ports)
                    query = query.join(wanted, and_(wanted.c.proto == p.c.proto, wanted.c.port == p.c.port))
                return query

            counted = asked(p.c.host_id, func.count().label("port_count"), func.sum(case((loopback, 0), else_=1)).label("exposed_count"),
                            # 주의 포트만 고르면 모두 센 것과 같다. SQLAlchemy 2.0 은 여러 열의 IN 하나를 한 문장의 두 곳에 쓰지 못한다
                            (func.count() if notable else func.sum(case((risky, 1), else_=0))).label("notable_count"))
            hosts = (counted.where(risky) if notable else counted).group_by(p.c.host_id).subquery()
            rows = as_dicts(c.execute(select(hosts, h.c.hostname).join(h, h.c.host_id == hosts.c.host_id)))
            named: dict[str, list[tuple[int, str]]] = defaultdict(list)
            for host, proto, port in c.execute(asked(p.c.host_id, p.c.proto, p.c.port).where(risky).distinct()):
                named[host].append((port, proto))
        return sorted(({**row, "notable_ports": [{"proto": proto, "port": port} for port, proto in sorted(named[row["host_id"]])]} for row in rows),
                      key=lambda r: (r["hostname"], r["host_id"]))
