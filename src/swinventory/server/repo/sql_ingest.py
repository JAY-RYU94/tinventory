"""스냅샷 적재와 호스트별 현재 상태 SQL."""
from __future__ import annotations

import hashlib
import ipaddress
import json
from collections import defaultdict
from contextlib import contextmanager, nullcontext
from operator import itemgetter
from typing import Any, Iterable, Iterator

from sqlalchemy import Table, and_, bindparam, delete, exists, func, insert, select, update

from swinventory.common.models import ContainerRecord, HardwareInfo, K8sNodeInfo, KernelInfo, ListeningPort, NetworkInterface, PackageRecord, Snapshot
from swinventory.common.net import bind_exposure
from swinventory.server.domain import ChangeEvent, HostRecord, KernelState
from swinventory.server.repo import schema as S
from swinventory.server.repo.ingest import IngestRepository
from swinventory.server.repo.sql_base import SqlMethods
from swinventory.server.repo.sql_query import as_dicts, bind_sort_key, ip_sort_key, one_of, upsert

_KEPT_REASON = 100  # 받은 기록에 남기는 실패 사유의 길이. 기록은 계속 쌓인다. 전체 문구는 수집기마다 마지막 것 하나만 둔다

# 꺼진 수집기는 값을 비워도 마지막 성공 시각이 남는다.
_HAS_VALUE = and_(S.host_source_freshness.c.state != "disabled", S.host_source_freshness.c.last_success_at.is_not(None))


class SqlIngestMethods(SqlMethods, IngestRepository):
    @contextmanager
    def ingest_transaction(self, host_id: str) -> Iterator[None]:
        postgres = self._engine.dialect.name == "postgresql"
        # SQLite 인메모리 연결은 스레드가 공유한다.
        with (nullcontext() if postgres else self._auth_thread_lock), self.transaction(), self._conn(write=True) as conn:
            if postgres:  # 처음 보고하는 호스트는 잠글 행이 없다
                key = int.from_bytes(hashlib.sha256(host_id.encode()).digest()[:8], "big", signed=True)
                conn.execute(select(func.pg_advisory_xact_lock(key)))
            self._lock_hosts(conn, [host_id])
            yield

    def get_host(self, host_id: str) -> HostRecord | None:
        with self._conn() as c:
            row = c.execute(select(S.hosts).where(S.hosts.c.host_id == host_id, self._seen(S.hosts.c.host_id))).mappings().first()
        if row is None:
            return None
        kept = {name: value for name, value in row.items() if name != "has_errors"}
        return HostRecord(**{**kept, "last_errors": json.loads(row["last_errors"]), "last_warnings": json.loads(row["last_warnings"]),
                             "identity_conflict": json.loads(row["identity_conflict"] or "null")})

    def upsert_host(self, host: HostRecord) -> None:
        values = {
            "hostname": host.hostname, "os_family": host.os_family, "os_name": host.os_name,
            "os_version": host.os_version, "agent_version": host.agent_version,
            "last_seen": host.last_seen, "last_snapshot_at": host.last_snapshot_at,
            "last_errors": json.dumps(host.last_errors, sort_keys=True), "has_errors": bool(host.last_errors), "last_warnings": json.dumps(host.last_warnings, sort_keys=True),
            "clock_skew_seconds": host.clock_skew_seconds,
            "identity_conflict": json.dumps(host.identity_conflict, sort_keys=True) if host.identity_conflict else None,
        }
        with self._conn(write=True) as c:
            res = c.execute(update(S.hosts).where(S.hosts.c.host_id == host.host_id).values(**values))
            if res.rowcount == 0:
                c.execute(insert(S.hosts).values(host_id=host.host_id, first_seen=host.first_seen, **values))

    def snapshot_exists(self, host_id: str, collected_at: str) -> bool:
        with self._conn() as c:
            return c.execute(select(S.snapshots.c.id).where(and_(
                S.snapshots.c.host_id == host_id, S.snapshots.c.collected_at == collected_at))).first() is not None

    def insert_snapshot(self, snap: Snapshot, *, collected_at: str, received_at: str, token_id: str | None, address: str) -> int:
        with self._conn(write=True) as c:
            res = c.execute(insert(S.snapshots).values(
                host_id=snap.host_id, hostname=snap.hostname, collected_at=collected_at, received_at=received_at, token_id=token_id, address=address,
                collected=json.dumps(snap.collected), errors=json.dumps({name: reason[:_KEPT_REASON] for name, reason in snap.errors.items()}, sort_keys=True)))
            return int(res.inserted_primary_key[0])

    def earlier_hostnames(self, snapshot_id: int, since: str) -> dict[str, tuple[int, int]]:
        this, t = S.snapshots.alias("this"), S.snapshots
        with self._conn() as c:
            rows = c.execute(select(t.c.hostname, func.min(t.c.id), func.max(t.c.id)).select_from(t.join(this, t.c.host_id == this.c.host_id))
                             .where(this.c.id == snapshot_id, t.c.id < snapshot_id, t.c.received_at >= since).group_by(t.c.hostname))
            return {hostname: (first, last) for hostname, first, last in rows}

    def record_source_results(self, host_id: str, collected: Iterable[str], errors: dict[str, str], disabled: Iterable[str], at: str) -> None:
        t = S.host_source_freshness
        results = {**{source: ("disabled", "") for source in disabled}, **{source: ("failed", error) for source, error in errors.items()},
                   **{source: ("ok", "") for source in collected}}
        if not results:
            return
        rows = [{"host_id": host_id, "source": source, "last_attempt_at": at, "last_success_at": at if state == "ok" else None,
                 "state": state, "last_error": error} for source, (state, error) in results.items()]
        with self._conn(write=True) as c:
            stmt = upsert(c, t).values(rows)
            new = stmt.excluded
            c.execute(stmt.on_conflict_do_update(index_elements=[t.c.host_id, t.c.source], set_={
                "last_attempt_at": new.last_attempt_at, "state": new.state, "last_error": new.last_error,
                "last_success_at": func.coalesce(new.last_success_at, t.c.last_success_at)}))

    def source_freshness(self, host_id: str) -> list[dict[str, Any]]:
        t = S.host_source_freshness
        with self._conn() as c:
            return [dict(r) for r in c.execute(select(t).where(t.c.host_id == host_id).order_by(t.c.source)).mappings()]

    def hosts_without(self, collectors: str) -> set[str]:
        h, t = S.hosts, S.host_source_freshness
        with self._conn() as c:
            return set(c.scalars(select(h.c.host_id).where(
                ~exists().where(t.c.host_id == h.c.host_id, t.c.source.startswith(collectors, autoescape=True), _HAS_VALUE))))

    def outdated_sources(self, before: str) -> list[dict[str, Any]]:
        h, t = S.hosts, S.host_source_freshness
        with self._conn() as c:
            rows = as_dicts(c.execute(select(t.c.host_id, t.c.source, t.c.last_success_at).join_from(t, h, h.c.host_id == t.c.host_id)
                                      .where(h.c.last_snapshot_at >= before, _HAS_VALUE, t.c.last_success_at < before)))
        return sorted(rows, key=itemgetter("host_id", "source"))

    def synced_sources(self, host_id: str) -> set[str]:
        with self._conn() as c:
            rows = c.execute(select(S.host_sources.c.source).where(S.host_sources.c.host_id == host_id))
            return {r[0] for r in rows}

    def mark_sources_synced(self, host_id: str, sources: Iterable[str], at: str) -> None:
        rows = [{"host_id": host_id, "source": s, "first_synced_at": at} for s in sorted(set(sources))]
        if rows:
            with self._conn(write=True) as c:
                c.execute(insert(S.host_sources), rows)

    def forget_collectors(self, host_id: str, collectors: Iterable[str]) -> None:
        self._forget(S.host_source_freshness, host_id, collectors)

    def forget_sources(self, host_id: str, sources: Iterable[str]) -> None:
        self._forget(S.host_sources, host_id, sources)

    def clear_packages(self, host_id: str, sources: Iterable[str]) -> None:
        self._forget(S.installed_packages, host_id, sources)

    def _forget(self, table: Table, host_id: str, sources: Iterable[str]) -> None:
        if names := list(sources):
            with self._conn(write=True) as c:
                c.execute(delete(table).where(table.c.host_id == host_id, one_of(table.c.source, names)))

    def package_counts(self, host_id: str) -> dict[str, int]:
        t = S.installed_packages
        with self._conn() as c:
            return {source: count for source, count in c.execute(select(t.c.source, func.count()).where(t.c.host_id == host_id).group_by(t.c.source))}

    def load_packages(self, host_id: str, sources: Iterable[str]) -> list[PackageRecord]:
        srcs = list(sources)
        if not srcs:
            return []
        t = S.installed_packages
        with self._conn() as c:
            rows = c.execute(select(t.c.source, t.c.name, t.c.version, t.c.arch, t.c.source_name, t.c.source_version,
                                    t.c.package_type, t.c.dependency_scope).where(
                and_(t.c.host_id == host_id, t.c.source.in_(srcs))))
            return [PackageRecord(r.source, r.name, r.version, r.arch, r.source_name, r.source_version,
                                  r.package_type, r.dependency_scope) for r in rows]

    def apply_package_changes(self, host_id: str, installed: list[PackageRecord], removed: list[PackageRecord],
                              described: list[PackageRecord]) -> None:
        t = S.installed_packages
        key = ("source", "name", "arch", "version")
        this_one = and_(t.c.host_id == host_id, *(t.c[name] == bindparam(f"old_{name}") for name in key))

        def target(package: PackageRecord) -> dict[str, str]:
            return {f"old_{name}": getattr(package, name) for name in key}

        with self._conn(write=True) as c:
            if removed:
                c.execute(delete(t).where(this_one), [target(p) for p in removed])
            if installed:
                c.execute(insert(t), [{"host_id": host_id, **p.to_dict()} for p in installed])
            if described:
                c.execute(update(t).where(this_one), [{**target(p), "source_name": p.source_name, "source_version": p.source_version,
                                                       "package_type": p.package_type, "dependency_scope": p.dependency_scope} for p in described])

    def get_kernel_state(self, host_id: str) -> KernelState | None:
        t = S.host_kernel_state
        with self._conn() as c:
            r = c.execute(select(t).where(t.c.host_id == host_id)).mappings().first()
        if r is None:
            return None
        return KernelState(r["running"], r["latest_installed"], r["reboot_required"])

    def save_kernel_state(self, host_id: str, kernel: KernelInfo, latest_installed: str, at: str) -> None:
        st, hk = S.host_kernel_state, S.host_kernels
        values = {"running": kernel.running, "latest_installed": latest_installed,
                  "reboot_required": kernel.reboot_required, "updated_at": at}
        with self._conn(write=True) as c:
            if c.execute(update(st).where(st.c.host_id == host_id).values(**values)).rowcount == 0:
                c.execute(insert(st).values(host_id=host_id, **values))
            c.execute(delete(hk).where(hk.c.host_id == host_id))
            if versions := dict.fromkeys(kernel.installed):
                c.execute(insert(hk), [{"host_id": host_id, "version": v, "is_running": v == kernel.running} for v in versions])

    def clear_kernel_state(self, host_id: str) -> None:
        with self._conn(write=True) as c:
            for t in (S.host_kernels, S.host_kernel_state):
                c.execute(delete(t).where(t.c.host_id == host_id))

    def get_interfaces(self, host_id: str) -> list[NetworkInterface]:
        interfaces, addresses = S.host_interfaces, S.host_addresses
        by_interface: dict[str, list[str]] = defaultdict(list)
        with self._conn() as c:
            rows = c.execute(select(interfaces).where(interfaces.c.host_id == host_id)).all()
            for r in c.execute(select(addresses.c.interface, addresses.c.address).where(addresses.c.host_id == host_id)):
                by_interface[r.interface].append(r.address)
        return [NetworkInterface(r.name, r.mac, r.state, tuple(sorted(by_interface[r.name], key=ip_sort_key)))
                for r in sorted(rows, key=lambda r: r.name)]

    def get_ports(self, host_id: str) -> list[ListeningPort]:
        t = S.host_ports
        with self._conn() as c:
            rows = c.execute(select(t.c.proto, t.c.port, t.c.bind).where(t.c.host_id == host_id)).all()
        return sorted((ListeningPort(*r) for r in rows), key=lambda p: (p.proto, p.port, bind_sort_key(p.bind)))

    def replace_interfaces(self, host_id: str, interfaces: list[NetworkInterface]) -> None:
        with self._conn(write=True) as c:
            c.execute(delete(S.host_addresses).where(S.host_addresses.c.host_id == host_id))
            c.execute(delete(S.host_interfaces).where(S.host_interfaces.c.host_id == host_id))
            if interfaces:
                c.execute(insert(S.host_interfaces), [{"host_id": host_id, "name": i.name, "mac": i.mac, "state": i.state} for i in interfaces])
            rows = [{"host_id": host_id, "interface": i.name, "address": a, "ip": a.split("/", 1)[0],
                     "family": ipaddress.ip_interface(a).version} for i in interfaces for a in dict.fromkeys(i.addresses)]
            if rows:
                c.execute(insert(S.host_addresses), rows)

    def replace_ports(self, host_id: str, ports: list[ListeningPort]) -> None:
        with self._conn(write=True) as c:
            c.execute(delete(S.host_ports).where(S.host_ports.c.host_id == host_id))
            unique = dict.fromkeys(ports)
            if unique:
                c.execute(insert(S.host_ports), [{"host_id": host_id, **p.to_dict(), "exposure": bind_exposure(p.bind)} for p in unique])

    def save_hardware(self, host_id: str, hardware: HardwareInfo, at: str) -> None:
        values = {**hardware.to_dict(), "updated_at": at}
        with self._conn(write=True) as c:
            res = c.execute(update(S.host_hardware).where(S.host_hardware.c.host_id == host_id).values(**values))
            if res.rowcount == 0:
                c.execute(insert(S.host_hardware).values(host_id=host_id, **values))

    def clear_hardware(self, host_id: str) -> None:
        with self._conn(write=True) as c:
            c.execute(delete(S.host_hardware).where(S.host_hardware.c.host_id == host_id))

    def get_hardware(self, host_id: str) -> HardwareInfo | None:
        with self._conn() as c:
            row = c.execute(select(S.host_hardware).where(S.host_hardware.c.host_id == host_id)).mappings().first()
        return HardwareInfo.from_dict(dict(row)) if row else None

    def list_hardware(self) -> dict[str, HardwareInfo]:
        t = S.host_hardware
        with self._conn() as c:
            return {r["host_id"]: HardwareInfo.from_dict(dict(r)) for r in c.execute(select(t).where(self._seen(t.c.host_id))).mappings()}

    def get_containers(self, host_id: str) -> list[ContainerRecord]:
        t = S.host_containers
        with self._conn() as c:
            rows = c.execute(select(t).where(t.c.host_id == host_id).order_by(t.c.container_id)).mappings().all()
        return [ContainerRecord.from_dict(dict(r)) for r in rows]

    def replace_containers(self, host_id: str, containers: list[ContainerRecord]) -> None:
        t = S.host_containers
        with self._conn(write=True) as c:
            c.execute(delete(t).where(t.c.host_id == host_id))
            if containers:
                c.execute(insert(t), [{"host_id": host_id, **rec.to_dict()} for rec in containers])

    def get_k8s(self, host_id: str) -> K8sNodeInfo | None:
        with self._conn() as c:
            row = c.execute(select(S.host_k8s).where(S.host_k8s.c.host_id == host_id)).mappings().first()
        return K8sNodeInfo.from_dict(dict(row)) if row else None

    def save_k8s(self, host_id: str, k8s: K8sNodeInfo | None, at: str) -> None:
        t = S.host_k8s
        with self._conn(write=True) as c:
            if k8s is None:
                c.execute(delete(t).where(t.c.host_id == host_id))
                return
            values = {**k8s.to_dict(), "updated_at": at}
            if c.execute(update(t).where(t.c.host_id == host_id).values(**values)).rowcount == 0:
                c.execute(insert(t).values(host_id=host_id, **values))

    def list_containers(self, host_id: str | None = None) -> list[dict[str, Any]]:
        t, h = S.host_containers, S.hosts
        stmt = select(t, h.c.hostname).select_from(t.join(h, h.c.host_id == t.c.host_id)).where(self._seen(t.c.host_id))
        if host_id is not None:
            stmt = stmt.where(t.c.host_id == host_id)
        with self._conn() as c:
            return as_dicts(c.execute(stmt.order_by(h.c.hostname, t.c.host_id, t.c.namespace, t.c.pod, t.c.name, t.c.container_id)))

    def list_k8s_nodes(self) -> list[dict[str, Any]]:
        t, h = S.host_k8s, S.hosts
        with self._conn() as c:
            rows = c.execute(select(t.c.host_id, h.c.hostname, t.c.cluster_id, t.c.api_server, t.c.version, t.c.runtime)
                             .select_from(t.join(h, h.c.host_id == t.c.host_id)).where(self._seen(t.c.host_id)).order_by(h.c.hostname)).mappings().all()
        return [dict(r) for r in rows]

    def add_events(self, host_id: str, snapshot_id: int | None, occurred_at: str,
                   events: list[ChangeEvent]) -> None:
        if not events:
            return
        with self._conn(write=True) as c:
            c.execute(insert(S.change_events), [{
                "host_id": host_id, "snapshot_id": snapshot_id, "occurred_at": occurred_at,
                "event_type": e.event_type.value, "subject_type": e.subject_type,
                "subject_key": e.subject_key, "old_value": e.old_value, "new_value": e.new_value,
                "detail": json.dumps(e.detail, sort_keys=True)} for e in events])

    def events_received_since(self, host_id: str, since: str) -> int:
        e, s = S.change_events, S.snapshots
        with self._conn() as c:
            return c.scalar(select(func.count()).select_from(s.join(e, e.c.snapshot_id == s.c.id)).where(s.c.host_id == host_id, s.c.received_at >= since)) or 0
