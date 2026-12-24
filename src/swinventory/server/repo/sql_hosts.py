"""호스트·커널·이벤트·네트워크 조회와 삭제·보존 기간 정리 SQL."""
from __future__ import annotations

import json
from collections import defaultdict
from typing import Any, Collection

from sqlalchemy import Connection, and_, delete, distinct, exists, func, insert, select, update

from swinventory.common.versioning import version_key
from swinventory.server.repo import schema as S
from swinventory.server.repo.hosts import HostRepository
from swinventory.server.repo.sql_base import SqlMethods
from swinventory.server.repo.sql_query import bind_sort_key, ip_sort_key, upsert

# 호스트에 딸린 표. 외래 키에서 뽑으므로 표를 더해도 삭제에서 빠지지 않는다. 참조하는 쪽이 앞에 온다.
_OWNED_BY_HOST = [(table, column) for table in reversed(S.metadata.sorted_tables) for column in table.columns
                  if any(key.column is S.hosts.c.host_id for key in column.foreign_keys)]


class SqlHostMethods(SqlMethods, HostRepository):
    def set_tags(self, host_id: str, tags: dict[str, str]) -> dict[str, str] | None:
        with self.transaction(), self._conn(write=True) as c:
            if c.execute(select(S.hosts.c.host_id).where(S.hosts.c.host_id == host_id)).first() is None:
                return None
            previous = self._tags_for(c, [host_id]).get(host_id, {})
            c.execute(delete(S.host_tags).where(S.host_tags.c.host_id == host_id))
            if tags:
                c.execute(insert(S.host_tags), [{"host_id": host_id, "key": k, "value": v}
                                                for k, v in tags.items()])
        return previous

    def delete_host(self, host_id: str, at: str) -> bool:
        with self.transaction(), self._conn(write=True) as c:
            return self._remove_host(c, host_id, at)

    def _remove_host(self, c: Connection, host_id: str, at: str) -> bool:
        hostname = c.execute(select(S.hosts.c.hostname).where(S.hosts.c.host_id == host_id)).scalar_one_or_none()
        if hostname is None:
            return False
        self.close_host_requests(host_id, at)
        for table, column in _OWNED_BY_HOST:
            c.execute(delete(table).where(column == host_id))
        c.execute(delete(S.hosts).where(S.hosts.c.host_id == host_id))
        name = {"hostname": hostname, "deleted_at": at}
        c.execute(upsert(c, S.deleted_hosts).values(host_id=host_id, **name).on_conflict_do_update(index_elements=["host_id"], set_=name))
        return True

    def prune(self, at: str, *, snapshots_before: str | None = None, events_before: str | None = None,
              hosts_before: str | None = None) -> dict[str, int]:
        out = {"snapshots": 0, "events": 0, "hosts": 0}
        e, s = S.change_events, S.snapshots
        with self.transaction(), self._conn(write=True) as c:
            if hosts_before:
                ids = [r[0] for r in c.execute(select(S.hosts.c.host_id).where(S.hosts.c.last_seen < hosts_before))]
                out["hosts"] = sum(self._remove_host(c, host_id, at) for host_id in ids)
            if events_before:
                out["events"] = c.execute(delete(e).where(e.c.occurred_at < events_before)).rowcount
            if snapshots_before:
                old = select(s.c.id).where(s.c.collected_at < snapshots_before)
                c.execute(update(e).where(e.c.snapshot_id.in_(old)).values(snapshot_id=None))
                out["snapshots"] = c.execute(delete(s).where(s.c.collected_at < snapshots_before)).rowcount
        return out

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

    @staticmethod
    def _tags_for(c: Connection, host_ids: list[str]) -> dict[str, dict[str, str]]:
        out: dict[str, dict[str, str]] = defaultdict(dict)
        if host_ids:
            for r in c.execute(select(S.host_tags).where(S.host_tags.c.host_id.in_(host_ids))):
                out[r.host_id][r.key] = r.value
        return out

    @staticmethod
    def _host_dict(row: Any) -> dict[str, Any]:
        d = dict(row)
        d["last_errors"] = json.loads(d["last_errors"])
        return d

    @staticmethod
    def _tag_filters(host_col: Any, tags: dict[str, str] | None) -> list[Any]:
        t = S.host_tags
        return [exists().where(and_(t.c.host_id == host_col, t.c.key == k, t.c.value == v))
                for k, v in (tags or {}).items()]

    def hostnames(self, host_ids: Collection[str]) -> dict[str, str]:
        with self._conn() as c:
            return {row.host_id: row.hostname for row in c.execute(select(S.hosts.c.host_id, S.hosts.c.hostname).where(S.hosts.c.host_id.in_(host_ids)))}

    def list_hosts(self, tags: dict[str, str] | None = None) -> list[dict[str, Any]]:
        h, k = S.hosts, S.host_kernel_state
        stmt = (select(h, k.c.running, k.c.latest_installed, k.c.reboot_required)
                .select_from(h.outerjoin(k, k.c.host_id == h.c.host_id)).order_by(h.c.host_id))
        for cond in self._tag_filters(h.c.host_id, tags):
            stmt = stmt.where(cond)
        with self._conn() as c:
            rows = c.execute(stmt).mappings().all()
            tags = self._tags_for(c, [r["host_id"] for r in rows])
            ips: dict[str, set[str]] = defaultdict(set)
            for r in c.execute(select(S.host_addresses.c.host_id, S.host_addresses.c.ip)):
                ips[r.host_id].add(r.ip)
        out = []
        for r in rows:
            d = self._host_dict(r)
            d["tags"] = tags.get(d["host_id"], {})
            d["ips"] = sorted(ips.get(d["host_id"], ()), key=lambda ip: ip_sort_key(ip))
            out.append(d)
        return out

    def host_detail(self, host_id: str) -> dict[str, Any] | None:
        with self._conn() as c:
            host = c.execute(select(S.hosts).where(S.hosts.c.host_id == host_id)).mappings().first()
            if host is None:
                return None
            ks = c.execute(select(S.host_kernel_state).where(S.host_kernel_state.c.host_id == host_id)).mappings().first()
            kernels = c.execute(select(S.host_kernels.c.version, S.host_kernels.c.is_running)
                                .where(S.host_kernels.c.host_id == host_id)).mappings().all()
            p = S.installed_packages
            pkgs = c.execute(select(p.c.source, p.c.name, p.c.version, p.c.arch)
                             .where(p.c.host_id == host_id).order_by(p.c.name, p.c.version)).mappings().all()
            tags = self._tags_for(c, [host_id]).get(host_id, {})
            freshness = [dict(r) for r in c.execute(select(S.host_source_freshness).where(
                S.host_source_freshness.c.host_id == host_id).order_by(S.host_source_freshness.c.source)).mappings()]
            events = self.list_events(host_id=host_id, limit=50)
        ifaces, ports = self.get_network(host_id)
        hardware = self.get_hardware(host_id)
        k8s = self.get_k8s(host_id)
        return {
            "hardware": hardware.to_dict() if hardware else None,
            "containers": [c.to_dict() for c in self.get_containers(host_id)],
            "k8s": k8s.to_dict() if k8s else None,
            "interfaces": [{"name": i.name, "mac": i.mac, "state": i.state, "addresses": list(i.addresses)} for i in ifaces],
            "ports": [p.to_dict() for p in ports],
            "host": self._host_dict(host),
            "kernel": ({"running": ks["running"], "latest_installed": ks["latest_installed"],
                        "reboot_required": bool(ks["reboot_required"])} if ks else None),
            "kernels": sorted(({"version": k["version"], "is_running": bool(k["is_running"])} for k in kernels),
                              key=lambda k: version_key(k["version"]), reverse=True),
            "packages": [dict(r) for r in pkgs],
            "source_freshness": freshness,
            "tags": tags,
            "events": events,
        }

    def overview(self, stale_before: str) -> dict[str, Any]:
        h, k = S.hosts, S.host_kernel_state
        with self._conn() as c:
            total = c.execute(select(func.count()).select_from(h)).scalar_one()
            healthy = c.execute(select(func.count()).select_from(h).where(and_(
                h.c.last_errors == "{}", h.c.last_seen >= stale_before))).scalar_one()
            stale = c.execute(select(func.count()).select_from(h).where(h.c.last_seen < stale_before)).scalar_one()
            reboot = c.execute(select(func.count()).select_from(k).where(k.c.reboot_required.is_(True))).scalar_one()
        return {
            "host_count": total, "healthy_count": healthy,
            "stale_count": stale, "error_count": total - healthy - stale,  # error = 최근 수집됐지만 실패한 수집기가 있음
            "healthy_rate": (healthy / total) if total else 0.0,
            "reboot_required_count": reboot,
            "kernel_distribution": self.kernel_distribution(),
            "vulnerability_summary": self.vulnerability_overview(),
            "recent_events": self.list_events(limit=20),
        }

    def kernel_distribution(self) -> list[dict[str, Any]]:
        k = S.host_kernel_state
        with self._conn() as c:
            rows = c.execute(select(k.c.running, func.count().label("n")).group_by(k.c.running)).all()
        return [{"version": r.running, "host_count": r.n}
                for r in sorted(rows, key=lambda r: (-r.n, r.running))]

    def kernel_hosts(self, reboot_required: bool | None = None, running: str | None = None,
                     tags: dict[str, str] | None = None) -> list[dict[str, Any]]:
        h, k = S.hosts, S.host_kernel_state
        q = (select(h.c.host_id, h.c.hostname, h.c.os_family, h.c.os_name, h.c.os_version,
                    k.c.running, k.c.latest_installed, k.c.reboot_required)
             .select_from(h.join(k, k.c.host_id == h.c.host_id)).order_by(h.c.host_id))
        if reboot_required is not None:
            q = q.where(k.c.reboot_required.is_(reboot_required))
        if running is not None:
            q = q.where(k.c.running == running)
        for cond in self._tag_filters(h.c.host_id, tags):
            q = q.where(cond)
        with self._conn() as c:
            rows = c.execute(q).mappings().all()
            host_tags = self._tags_for(c, [r["host_id"] for r in rows])
        return [{**dict(r), "reboot_required": bool(r["reboot_required"]),
                 "tags": host_tags.get(r["host_id"], {})} for r in rows]

    @staticmethod
    def _event_filters(host_id: str | None, event_type: str | None, since: str | None, host_ids: Collection[str] | None) -> list[Any]:
        e = S.change_events
        where = []
        if host_id:
            where.append(e.c.host_id == host_id)
        if event_type:
            where.append(e.c.event_type == event_type)
        if since:
            where.append(e.c.occurred_at >= since)
        if host_ids is not None:
            where.append(e.c.host_id.in_(sorted(host_ids)))
        return where

    def list_events(self, host_id: str | None = None, event_type: str | None = None,
                    since: str | None = None, limit: int | None = 100, offset: int = 0, *,
                    host_ids: Collection[str] | None = None) -> list[dict[str, Any]]:
        e, h = S.change_events, S.hosts
        q = (select(e, h.c.hostname).select_from(e.join(h, h.c.host_id == e.c.host_id))
             .where(*self._event_filters(host_id, event_type, since, host_ids)).order_by(e.c.id.desc()).limit(limit).offset(offset))
        with self._conn() as c:
            return [{**row, "detail": json.loads(row["detail"])} for row in c.execute(q).mappings()]

    def count_events(self, host_id: str | None = None, event_type: str | None = None,
                     since: str | None = None, *, host_ids: Collection[str] | None = None) -> int:
        stmt = select(func.count()).select_from(S.change_events).where(*self._event_filters(host_id, event_type, since, host_ids))
        with self._conn() as c:
            return int(c.execute(stmt).scalar_one())

    def package_version_spread(self, min_versions: int = 3, limit: int = 20) -> list[dict[str, Any]]:
        p = S.installed_packages
        version_count = func.count(distinct(p.c.version))
        stmt = (select(p.c.name, version_count.label("version_count"), func.count(distinct(p.c.host_id)).label("host_count"))
                .group_by(p.c.name).having(version_count >= min_versions)
                .order_by(version_count.desc(), p.c.name).limit(limit))
        with self._conn() as c:
            return [dict(r) for r in c.execute(stmt).mappings()]

    def count_events_by_type(self, since: str) -> dict[str, int]:
        e = S.change_events
        with self._conn() as c:
            rows = c.execute(select(e.c.event_type, func.count()).where(e.c.occurred_at >= since).group_by(e.c.event_type))
            return {r[0]: r[1] for r in rows}

    def list_ips(self, tags: dict[str, str] | None = None) -> list[dict[str, Any]]:
        a, i, h = S.host_addresses, S.host_interfaces, S.hosts
        stmt = (select(a.c.host_id, h.c.hostname, a.c.interface, i.c.mac, i.c.state, a.c.address, a.c.ip, a.c.family)
                .select_from(a.join(h, h.c.host_id == a.c.host_id)
                             .join(i, and_(i.c.host_id == a.c.host_id, i.c.name == a.c.interface))))
        for cond in self._tag_filters(h.c.host_id, tags):
            stmt = stmt.where(cond)
        with self._conn() as c:
            rows = [dict(r) for r in c.execute(stmt).mappings()]
        return sorted(rows, key=lambda r: (r["family"], ip_sort_key(r["ip"])[1], r["hostname"], r["host_id"]))

    def list_ports(self, tags: dict[str, str] | None = None) -> list[dict[str, Any]]:
        p, h = S.host_ports, S.hosts
        stmt = select(p.c.host_id, h.c.hostname, p.c.proto, p.c.port, p.c.bind).select_from(p.join(h, h.c.host_id == p.c.host_id))
        for cond in self._tag_filters(h.c.host_id, tags):
            stmt = stmt.where(cond)
        with self._conn() as c:
            rows = [dict(r) for r in c.execute(stmt).mappings()]
        return sorted(rows, key=lambda r: (r["proto"], r["port"], r["hostname"], bind_sort_key(r["bind"])))
