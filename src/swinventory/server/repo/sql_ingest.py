"""스냅샷 적재와 호스트별 현재 상태 SQL."""
from __future__ import annotations

import hashlib
import ipaddress
import json
from collections import defaultdict
from contextlib import contextmanager, nullcontext
from typing import Any, Iterable, Iterator

from sqlalchemy import and_, bindparam, case, delete, func, insert, or_, select, update

from swinventory.common.models import ContainerRecord, HardwareInfo, K8sNodeInfo, KernelInfo, ListeningPort, NetworkInterface, PackageRecord
from swinventory.server.domain import ChangeEvent, HostRecord, KernelState
from swinventory.server.repo import schema as S
from swinventory.server.repo.ingest import IngestRepository
from swinventory.server.repo.sql_base import SqlMethods
from swinventory.server.repo.sql_query import bind_sort_key, ip_sort_key


class SqlIngestMethods(SqlMethods, IngestRepository):
    @contextmanager
    def ingest_transaction(self, host_id: str) -> Iterator[None]:
        postgres = self._engine.dialect.name == "postgresql"
        # SQLite 인메모리 연결은 스레드가 공유한다. 파일 DB에서도 읽기 전에 쓰기 잠금을 건다.
        with (nullcontext() if postgres else self._auth_thread_lock), self.transaction(), self._conn(write=True) as conn:
            if postgres:
                key = int.from_bytes(hashlib.sha256(host_id.encode()).digest()[:8], "big", signed=True)
                conn.execute(select(func.pg_advisory_xact_lock(key)))
            else:
                conn.execute(update(S.hosts).where(S.hosts.c.host_id == host_id)
                             .values(last_snapshot_at=S.hosts.c.last_snapshot_at))
            yield

    def get_host(self, host_id: str) -> HostRecord | None:
        with self._conn() as c:
            row = c.execute(select(S.hosts).where(S.hosts.c.host_id == host_id)).mappings().first()
        if row is None:
            return None
        d = dict(row)
        d["last_errors"] = json.loads(d["last_errors"])
        return HostRecord(**d)

    def upsert_host(self, host: HostRecord) -> None:
        values = {
            "hostname": host.hostname, "os_family": host.os_family, "os_name": host.os_name,
            "os_version": host.os_version, "agent_version": host.agent_version,
            "last_seen": host.last_seen, "last_snapshot_at": host.last_snapshot_at,
            "last_errors": json.dumps(host.last_errors, sort_keys=True),
        }
        with self._conn(write=True) as c:
            res = c.execute(update(S.hosts).where(S.hosts.c.host_id == host.host_id).values(**values))
            if res.rowcount == 0:
                c.execute(insert(S.hosts).values(host_id=host.host_id, first_seen=host.first_seen, **values))

    def snapshot_exists(self, host_id: str, collected_at: str) -> bool:
        with self._conn() as c:
            return c.execute(select(S.snapshots.c.id).where(and_(
                S.snapshots.c.host_id == host_id, S.snapshots.c.collected_at == collected_at))).first() is not None

    def insert_snapshot(self, host_id: str, collected_at: str, received_at: str,
                        collected: list[str], errors: dict[str, str]) -> int:
        with self._conn(write=True) as c:
            res = c.execute(insert(S.snapshots).values(
                host_id=host_id, collected_at=collected_at, received_at=received_at,
                collected=json.dumps(collected), errors=json.dumps(errors, sort_keys=True)))
            return int(res.inserted_primary_key[0])

    def record_source_results(self, host_id: str, collected: Iterable[str], errors: dict[str, str], at: str) -> None:
        t = S.host_source_freshness
        if self._engine.dialect.name == "postgresql":
            from sqlalchemy.dialects.postgresql import insert as dialect_insert
        else:
            from sqlalchemy.dialects.sqlite import insert as dialect_insert
        successes = set(collected)
        with self._conn(write=True) as c:
            for source in sorted(successes | set(errors)):
                if source in successes:
                    stmt = dialect_insert(t).values(host_id=host_id, source=source, last_success_at=at,
                        last_attempt_at=at, state="ok", last_error="")
                    updates = {"last_success_at": at, "last_attempt_at": at, "state": "ok", "last_error": ""}
                else:
                    stmt = dialect_insert(t).values(host_id=host_id, source=source, last_success_at=None,
                        last_attempt_at=at, state="failed", last_error=errors[source])
                    updates = {"last_attempt_at": at, "state": "failed", "last_error": errors[source]}
                c.execute(stmt.on_conflict_do_update(index_elements=[t.c.host_id, t.c.source], set_=updates))

    def synced_sources(self, host_id: str) -> set[str]:
        with self._conn() as c:
            rows = c.execute(select(S.host_sources.c.source).where(S.host_sources.c.host_id == host_id))
            return {r[0] for r in rows}

    def mark_sources_synced(self, host_id: str, sources: Iterable[str], at: str) -> None:
        rows = [{"host_id": host_id, "source": s, "first_synced_at": at} for s in sorted(set(sources))]
        if rows:
            with self._conn(write=True) as c:
                c.execute(insert(S.host_sources), rows)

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

    def apply_package_changes(self, host_id: str, installed: list[PackageRecord],
                              removed: list[PackageRecord]) -> None:
        t = S.installed_packages
        with self._conn(write=True) as c:
            for p in removed:
                c.execute(delete(t).where(and_(
                    t.c.host_id == host_id, t.c.source == p.source, t.c.name == p.name,
                    t.c.arch == p.arch, t.c.version == p.version)))
            if installed:
                c.execute(insert(t), [{"host_id": host_id, **p.to_dict()} for p in installed])

    def refresh_package_source_metadata(self, host_id: str, packages: list[PackageRecord]) -> None:
        t = S.installed_packages
        rows = [{"_host": host_id, "_source": p.source, "_name": p.name, "_arch": p.arch,
                 "_version": p.version, "_source_name": p.source_name, "_source_version": p.source_version,
                 "_package_type": p.package_type, "_dependency_scope": p.dependency_scope}
                for p in packages]
        if not rows:
            return
        metadata_changed = or_(
            and_(bindparam("_source_name") != "", t.c.source_name != bindparam("_source_name")),
            and_(bindparam("_source_version") != "", t.c.source_version != bindparam("_source_version")),
            and_(bindparam("_package_type") != "", t.c.package_type != bindparam("_package_type")),
            and_(bindparam("_dependency_scope") != "", t.c.dependency_scope != bindparam("_dependency_scope")),
        )
        statement = (update(t).where(and_(t.c.host_id == bindparam("_host"), t.c.source == bindparam("_source"),
            t.c.name == bindparam("_name"), t.c.arch == bindparam("_arch"), t.c.version == bindparam("_version"),
            metadata_changed))
            .values(source_name=case((bindparam("_source_name") != "", bindparam("_source_name")), else_=t.c.source_name),
                    source_version=case((bindparam("_source_version") != "", bindparam("_source_version")), else_=t.c.source_version),
                    package_type=case((bindparam("_package_type") != "", bindparam("_package_type")), else_=t.c.package_type),
                    dependency_scope=case((bindparam("_dependency_scope") != "", bindparam("_dependency_scope")),
                                          else_=t.c.dependency_scope)))
        with self._conn(write=True) as conn:
            conn.execute(statement, rows)

    def get_kernel_state(self, host_id: str) -> KernelState | None:
        t = S.host_kernel_state
        with self._conn() as c:
            r = c.execute(select(t).where(t.c.host_id == host_id)).mappings().first()
        if r is None:
            return None
        return KernelState(r["running"], r["latest_installed"], bool(r["reboot_required"]))

    def save_kernel_state(self, host_id: str, kernel: KernelInfo, latest_installed: str, at: str) -> None:
        st, hk = S.host_kernel_state, S.host_kernels
        values = {"running": kernel.running, "latest_installed": latest_installed,
                  "reboot_required": kernel.reboot_required, "updated_at": at}
        with self._conn(write=True) as c:
            if c.execute(update(st).where(st.c.host_id == host_id).values(**values)).rowcount == 0:
                c.execute(insert(st).values(host_id=host_id, **values))
            c.execute(delete(hk).where(hk.c.host_id == host_id))
            versions = dict.fromkeys(kernel.installed)
            c.execute(insert(hk), [{"host_id": host_id, "version": v, "is_running": v == kernel.running}
                                   for v in versions])

    def get_network(self, host_id: str) -> tuple[list[NetworkInterface], list[ListeningPort]]:
        with self._conn() as c:
            ifs = sorted(c.execute(select(S.host_interfaces).where(S.host_interfaces.c.host_id == host_id)).mappings().all(),
                         key=lambda i: i["name"])
            addrs: dict[str, list[str]] = defaultdict(list)
            for r in c.execute(select(S.host_addresses.c.interface, S.host_addresses.c.address)
                               .where(S.host_addresses.c.host_id == host_id)):
                addrs[r.interface].append(r.address)
            ports = sorted(c.execute(select(S.host_ports).where(S.host_ports.c.host_id == host_id)).mappings().all(),
                           key=lambda p: (p["proto"], p["port"], bind_sort_key(p["bind"])))
        return ([NetworkInterface(i["name"], i["mac"], i["state"], tuple(sorted(addrs[i["name"]], key=ip_sort_key)))
                 for i in ifs], [ListeningPort(p["proto"], p["port"], p["bind"]) for p in ports])

    def replace_interfaces(self, host_id: str, interfaces: list[NetworkInterface]) -> None:
        with self._conn(write=True) as c:
            c.execute(delete(S.host_addresses).where(S.host_addresses.c.host_id == host_id))
            c.execute(delete(S.host_interfaces).where(S.host_interfaces.c.host_id == host_id))
            unique = {i.name: i for i in interfaces}  # 같은 이름이 중복되면 마지막 것
            if unique:
                c.execute(insert(S.host_interfaces), [{"host_id": host_id, "name": i.name, "mac": i.mac, "state": i.state}
                                                      for i in unique.values()])
            rows = [{"host_id": host_id, "interface": i.name, "address": a, "ip": a.split("/", 1)[0],
                     "family": ipaddress.ip_interface(a).version} for i in unique.values() for a in dict.fromkeys(i.addresses)]
            if rows:
                c.execute(insert(S.host_addresses), rows)

    def replace_ports(self, host_id: str, ports: list[ListeningPort]) -> None:
        with self._conn(write=True) as c:
            c.execute(delete(S.host_ports).where(S.host_ports.c.host_id == host_id))
            unique = dict.fromkeys(ports)
            if unique:
                c.execute(insert(S.host_ports), [{"host_id": host_id, **p.to_dict()} for p in unique])

    def save_hardware(self, host_id: str, hardware: HardwareInfo, at: str) -> None:
        values = {**hardware.to_dict(), "updated_at": at}
        with self._conn(write=True) as c:
            res = c.execute(update(S.host_hardware).where(S.host_hardware.c.host_id == host_id).values(**values))
            if res.rowcount == 0:
                c.execute(insert(S.host_hardware).values(host_id=host_id, **values))

    def get_hardware(self, host_id: str) -> HardwareInfo | None:
        with self._conn() as c:
            row = c.execute(select(S.host_hardware).where(S.host_hardware.c.host_id == host_id)).mappings().first()
        return HardwareInfo.from_dict(dict(row)) if row else None

    def list_hardware(self) -> dict[str, HardwareInfo]:
        with self._conn() as c:
            return {r["host_id"]: HardwareInfo.from_dict(dict(r)) for r in c.execute(select(S.host_hardware)).mappings()}

    def get_containers(self, host_id: str) -> list[ContainerRecord]:
        t = S.host_containers
        with self._conn() as c:
            rows = c.execute(select(t).where(t.c.host_id == host_id).order_by(t.c.container_id)).mappings().all()
        return [ContainerRecord.from_dict(dict(r)) for r in rows]

    def replace_containers(self, host_id: str, containers: list[ContainerRecord]) -> None:
        t = S.host_containers
        with self._conn(write=True) as c:
            c.execute(delete(t).where(t.c.host_id == host_id))
            seen: set[str] = set()
            rows = []
            for rec in containers:                       # 같은 ID 가 둘이면 PK 충돌 — 뒤의 것을 버린다
                if rec.container_id not in seen:
                    seen.add(rec.container_id)
                    rows.append({"host_id": host_id, **rec.to_dict()})
            if rows:
                c.execute(insert(t), rows)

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

    def list_containers(self) -> list[dict[str, Any]]:
        t, h = S.host_containers, S.hosts
        with self._conn() as c:
            rows = c.execute(select(t, h.c.hostname).select_from(t.join(h, h.c.host_id == t.c.host_id))
                             .order_by(h.c.hostname, t.c.namespace, t.c.pod, t.c.name, t.c.container_id)).mappings().all()
        return [dict(r) for r in rows]

    def list_k8s_nodes(self) -> list[dict[str, Any]]:
        t, h = S.host_k8s, S.hosts
        with self._conn() as c:
            rows = c.execute(select(t.c.host_id, h.c.hostname, t.c.cluster_id, t.c.api_server, t.c.version, t.c.runtime)
                             .select_from(t.join(h, h.c.host_id == t.c.host_id)).order_by(h.c.hostname)).mappings().all()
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
