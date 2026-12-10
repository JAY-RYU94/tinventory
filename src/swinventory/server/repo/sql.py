"""SQLAlchemy Core 구현. 같은 코드가 SQLite(개발/테스트)와 PostgreSQL 에서 동작한다."""
from __future__ import annotations

import hashlib
import json
import threading
from collections import defaultdict
from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
from typing import Any, Iterable, Iterator

from sqlalchemy import (
    Connection, Engine, Float, Numeric, String, Text, and_, bindparam, case, cast, create_engine, delete, distinct, event, exists, func, insert, inspect, literal, or_, select, text, union_all, update,
)
from sqlalchemy.exc import IntegrityError
from sqlalchemy.pool import StaticPool

import ipaddress

from swinventory.common.models import ContainerRecord, HardwareInfo, K8sNodeInfo, KernelInfo, ListeningPort, NetworkInterface, PackageRecord
from swinventory.common.versioning import version_key
from swinventory.server.domain import ChangeEvent, HostRecord, KernelState
from swinventory.server.repo import schema as S
from swinventory.server.repo.base import ADMIN_TOKEN_ACTOR_ID, ConflictError, InventoryRepository
from swinventory.server.repo.sql_approval import SqlApprovalMethods
from swinventory.server.repo.sql_query import escape_like
from swinventory.server.repo.sql_software import SqlSoftwareMethods

_MEMORY_URLS = {"sqlite://", "sqlite:///:memory:"}


def _ip_sort_key(address: str) -> tuple[int, int]:
    ip = ipaddress.ip_address(address.split("/", 1)[0])
    return ip.version, int(ip)


def _bind_key(bind: str) -> tuple[int, int]:
    """바인딩 주소의 정렬 키(IP 체계 → 숫자값). SQL 문자열 정렬은 DB 콜레이션마다 달라('::' 와 '0.0.0.0' 의 순서가 PG/SQLite 에서 반대) 파이썬에서 정렬한다."""
    try:
        ip = ipaddress.ip_address(bind)
    except ValueError:
        return 9, 0
    return ip.version, int(ip)


class SqlInventoryRepository(SqlApprovalMethods, SqlSoftwareMethods, InventoryRepository):
    def __init__(self, engine: Engine):
        self._engine = engine
        self._auth_thread_lock = threading.RLock()
        self._tx: ContextVar[Connection | None] = ContextVar(f"inventory_tx_{id(self)}", default=None)
        S.metadata.create_all(engine)
        # create_all 은 기존 테이블의 새 컬럼을 추가하지 않는다. 관리 자산 잠금·담당자 열은
        # 이전 SQLite/PostgreSQL DB 에 값 보존하며 반복 안전하게 추가한다.
        with engine.begin() as c:
            self._migrate_assets(c)
            self._migrate_vulnerability_feed_data_version(c)
            self._migrate_vulnerability_match_origins(c)
            self._migrate_removed_license_evidence(c)
            if "host_id" not in {column["name"] for column in inspect(c).get_columns("access_tokens")}:
                suffix = " IF NOT EXISTS" if c.dialect.name == "postgresql" else ""
                c.execute(text(f"ALTER TABLE access_tokens ADD COLUMN{suffix} host_id VARCHAR(128)"))
        # 첫 행 생성도 여러 프로세스에서 멱등이다. 아래 UPDATE 가 DB 간 공통 쓰기 잠금이다.
        if engine.dialect.name == "postgresql":
            from sqlalchemy.dialects.postgresql import insert as guard_insert
        else:
            from sqlalchemy.dialects.sqlite import insert as guard_insert
        with engine.begin() as c:
            c.execute(guard_insert(S.auth_guard).values(id=1, revision=0).on_conflict_do_nothing())

    @staticmethod
    def _vulnerability_packages():
        """Installed packages plus a CVE-only virtual package for each Windows OS build."""
        p, h, k = S.installed_packages, S.hosts, S.host_kernel_state
        packages = select(p.c.host_id, p.c.source, p.c.name, p.c.arch, p.c.version)
        windows = (select(h.c.host_id, literal("windows_os").label("source"), h.c.os_name.label("name"),
                          literal("").label("arch"), k.c.running.label("version"))
                   .select_from(h.join(k, k.c.host_id == h.c.host_id))
                   .where(and_(func.lower(h.c.os_family) == "windows", h.c.os_name != "", k.c.running != "")))
        return union_all(packages, windows).subquery("vulnerability_packages")

    @staticmethod
    def _migrate_assets(conn: Connection) -> None:
        """기존 자산 행을 유지하며 누락된 revision·담당자 컬럼을 추가한다."""
        inspector = inspect(conn)
        if "assets" not in inspector.get_table_names():
            return
        columns = {column["name"] for column in inspector.get_columns("assets")}
        if "revision" not in columns:
            conn.execute(text("ALTER TABLE assets ADD COLUMN revision INTEGER NOT NULL DEFAULT 1"))
        if "primary_owner" not in columns:
            conn.execute(text("ALTER TABLE assets ADD COLUMN primary_owner VARCHAR(128) NOT NULL DEFAULT ''"))
        if "secondary_owner" not in columns:
            conn.execute(text("ALTER TABLE assets ADD COLUMN secondary_owner VARCHAR(128) NOT NULL DEFAULT ''"))

    @staticmethod
    def _migrate_vulnerability_feed_data_version(conn: Connection) -> None:
        """기존 PostgreSQL 의 VARCHAR(64) 를 무손실 TEXT 로 넓힌다.

        SQLite 는 VARCHAR(n) 길이를 제한하지 않아 기존 파일도 긴 커서를 저장할 수
        있으므로 재작성하지 않는다. PostgreSQL 에서만 실제 bounded 컬럼일 때 ALTER 한다.
        """
        if conn.dialect.name != "postgresql":
            return
        inspector = inspect(conn)
        if "vulnerability_feed_status" not in inspector.get_table_names():
            return
        columns = {column["name"]: column for column in inspector.get_columns("vulnerability_feed_status")}
        column = columns.get("data_version")
        if column is None:
            return
        column_type = column["type"]
        if isinstance(column_type, String) and not isinstance(column_type, Text) and column_type.length is not None:
            conn.execute(text("ALTER TABLE vulnerability_feed_status ALTER COLUMN data_version TYPE TEXT"))

    @staticmethod
    def _migrate_vulnerability_match_origins(conn: Connection) -> None:
        """기존 수동 판정을 보존하면서 자동 출처와 버전별 검토 상태를 추가한다."""
        inspector = inspect(conn)
        tables = set(inspector.get_table_names())
        if "vulnerability_product_matches" in tables:
            columns = {column["name"] for column in inspector.get_columns("vulnerability_product_matches")}
            if "match_source" not in columns:
                conn.execute(text("ALTER TABLE vulnerability_product_matches ADD COLUMN match_source VARCHAR(16) NOT NULL DEFAULT 'manual'"))
        if "vulnerability_match_versions" in tables:
            columns = {column["name"] for column in inspector.get_columns("vulnerability_match_versions")}
            if "status" not in columns:
                conn.execute(text("ALTER TABLE vulnerability_match_versions ADD COLUMN status VARCHAR(24) NOT NULL DEFAULT 'affected_confirmed'"))
        if "installed_packages" in tables:
            columns = {column["name"] for column in inspector.get_columns("installed_packages")}
            if "source_name" not in columns:
                conn.execute(text("ALTER TABLE installed_packages ADD COLUMN source_name VARCHAR(512) NOT NULL DEFAULT ''"))
            if "source_version" not in columns:
                conn.execute(text("ALTER TABLE installed_packages ADD COLUMN source_version VARCHAR(256) NOT NULL DEFAULT ''"))
            if "package_type" not in columns:
                conn.execute(text("ALTER TABLE installed_packages ADD COLUMN package_type VARCHAR(24) NOT NULL DEFAULT ''"))
            if "dependency_scope" not in columns:
                conn.execute(text("ALTER TABLE installed_packages ADD COLUMN dependency_scope VARCHAR(24) NOT NULL DEFAULT ''"))
            conn.execute(text("""UPDATE installed_packages SET package_type='os'
                WHERE package_type='' AND source IN ('dpkg','rpm','win_hotfix')"""))
            conn.execute(text("""UPDATE installed_packages SET package_type='application'
                WHERE package_type='' AND source='win_registry'"""))
            conn.execute(text("""UPDATE installed_packages SET package_type='library'
                WHERE package_type='' AND source IN ('npm','pypi','cargo','composer','nuget','rubygems','maven')"""))

    @staticmethod
    def _migrate_removed_license_evidence(conn: Connection) -> None:
        """기존 두 요청 테이블에서 사용하지 않는 근거 열만 제거한다."""
        inspector = inspect(conn)
        tables = set(inspector.get_table_names())
        for table_name in ("software_requests", "software_request_batches"):
            if table_name not in tables:
                continue
            columns = {column["name"] for column in inspector.get_columns(table_name)}
            if "license_evidence" in columns:
                conn.execute(text(f"ALTER TABLE {table_name} DROP COLUMN license_evidence"))

    @classmethod
    def from_url(cls, url: str) -> "SqlInventoryRepository":
        if url in _MEMORY_URLS:  # 인메모리는 커넥션 하나를 스레드 간 공유해야 테이블이 유지된다
            engine = create_engine(url, connect_args={"check_same_thread": False}, poolclass=StaticPool)
        else:
            engine = create_engine(url, pool_pre_ping=True)
        if engine.dialect.name == "sqlite":
            @event.listens_for(engine, "connect")
            def _fk_on(dbapi_conn, _record):  # noqa: ANN001
                dbapi_conn.execute("PRAGMA foreign_keys=ON")
        return cls(engine)

    # --- 트랜잭션 ---------------------------------------------------------
    @contextmanager
    def transaction(self) -> Iterator[None]:
        if self._tx.get() is not None:
            yield
            return
        try:
            with self._engine.begin() as conn:
                token = self._tx.set(conn)
                try:
                    yield
                finally:
                    self._tx.reset(token)
        except IntegrityError as exc:  # 롤백된 뒤에 도메인 예외로 바꿔 호출자가 재시도를 판단하게 한다
            raise ConflictError(str(exc.orig)) from exc

    @contextmanager
    def _conn(self, write: bool = False) -> Iterator[Connection]:
        active = self._tx.get()
        if active is not None:
            yield active
            return
        with (self._engine.begin() if write else self._engine.connect()) as conn:
            yield conn

    def ping(self) -> None:
        with self._conn() as c:
            c.execute(select(1))

    # --- 적재(쓰기) -------------------------------------------------------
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
                           key=lambda p: (p["proto"], p["port"], _bind_key(p["bind"])))
        return ([NetworkInterface(i["name"], i["mac"], i["state"], tuple(sorted(addrs[i["name"]], key=_ip_sort_key)))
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

    _CONTAINER_FIELDS = ("runtime", "container_id", "name", "image", "image_id", "image_digest", "state", "created_at", "pod", "namespace")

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

    def set_tags(self, host_id: str, tags: dict[str, str]) -> bool:
        with self._conn(write=True) as c:
            if c.execute(select(S.hosts.c.host_id).where(S.hosts.c.host_id == host_id)).first() is None:
                return False
            c.execute(delete(S.host_tags).where(S.host_tags.c.host_id == host_id))
            if tags:
                c.execute(insert(S.host_tags), [{"host_id": host_id, "key": k, "value": v}
                                                for k, v in tags.items()])
        return True

    def delete_host(self, host_id: str) -> bool:
        with self.transaction(), self._conn(write=True) as c:
            if c.execute(select(S.hosts.c.host_id).where(S.hosts.c.host_id == host_id)).first() is None:
                return False
            self._delete_host_rows(c, host_id)
        return True

    @staticmethod
    def _delete_host_rows(c: Connection, host_id: str) -> None:
        # FK 순서: events(→snapshots) → 나머지 자식 → snapshots → hosts
        for t in (S.change_events, S.host_tags, S.host_sources, S.host_source_freshness, S.installed_packages, S.host_addresses,
                  S.host_interfaces, S.host_ports, S.host_kernels, S.host_kernel_state, S.host_hardware, S.host_containers, S.host_k8s, S.snapshots):
            c.execute(delete(t).where(t.c.host_id == host_id))
        c.execute(delete(S.hosts).where(S.hosts.c.host_id == host_id))

    def prune(self, *, snapshots_before: str | None = None, events_before: str | None = None,
              hosts_before: str | None = None) -> dict[str, int]:
        out = {"snapshots": 0, "events": 0, "hosts": 0}
        e, s = S.change_events, S.snapshots
        with self.transaction(), self._conn(write=True) as c:
            if hosts_before:
                ids = [r[0] for r in c.execute(select(S.hosts.c.host_id).where(S.hosts.c.last_seen < hosts_before))]
                for host_id in ids:
                    self._delete_host_rows(c, host_id)
                out["hosts"] = len(ids)
            if events_before:
                out["events"] = c.execute(delete(e).where(e.c.occurred_at < events_before)).rowcount
            if snapshots_before:
                old = select(s.c.id).where(s.c.collected_at < snapshots_before)
                c.execute(update(e).where(e.c.snapshot_id.in_(old)).values(snapshot_id=None))
                out["snapshots"] = c.execute(delete(s).where(s.c.collected_at < snapshots_before)).rowcount
        return out

    def get_setting(self, key: str) -> str | None:
        with self._conn() as c:
            row = c.execute(select(S.app_settings.c.value).where(S.app_settings.c.key == key)).first()
        return row[0] if row else None

    def set_setting(self, key: str, value: str, at: str) -> None:
        t = S.app_settings
        with self._conn(write=True) as c:
            if c.execute(update(t).where(t.c.key == key).values(value=value, updated_at=at)).rowcount == 0:
                c.execute(insert(t).values(key=key, value=value, updated_at=at))

    def replace_setting(self, key: str, expected: str | None, value: str, at: str) -> bool:
        table = S.app_settings
        with self._conn(write=True) as connection:
            if expected is None:
                if connection.dialect.name == "postgresql":
                    from sqlalchemy.dialects.postgresql import insert as insert_if_absent
                else:
                    from sqlalchemy.dialects.sqlite import insert as insert_if_absent
                statement = (insert_if_absent(table).values(key=key, value=value, updated_at=at)
                             .on_conflict_do_nothing(index_elements=[table.c.key]))
            else:
                statement = (update(table).where(table.c.key == key, table.c.value == expected)
                             .values(value=value, updated_at=at))
            return connection.execute(statement.returning(table.c.key)).scalar_one_or_none() is not None

    def add_report(self, created_at: str, model: str, markdown: str, facts: dict[str, Any],
                   prompt_tokens: int | None, completion_tokens: int | None) -> int:
        with self._conn(write=True) as c:
            res = c.execute(insert(S.reports).values(
                created_at=created_at, model=model, markdown=markdown, facts=json.dumps(facts, ensure_ascii=False),
                prompt_tokens=prompt_tokens, completion_tokens=completion_tokens))
            return int(res.inserted_primary_key[0])

    def delete_report(self, report_id: int) -> bool:
        with self._conn(write=True) as c:
            return c.execute(delete(S.reports).where(S.reports.c.id == report_id)).rowcount > 0

    # --- 조회(읽기) -------------------------------------------------------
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
            d["ips"] = sorted(ips.get(d["host_id"], ()), key=lambda ip: _ip_sort_key(ip))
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

    def vulnerability_overview(self) -> dict[str, Any]:
        """현재 설치 버전과 저장된 CVE 제품 판정을 기준으로 개요 집계를 만든다."""
        cve, kev = S.vulnerability_cves, S.kev_entries
        m, v, p = S.vulnerability_product_matches, S.vulnerability_match_versions, self._vulnerability_packages()
        confirmed_from = m.join(v, and_(v.c.cve_id == m.c.cve_id, v.c.source == m.c.source,
            v.c.name == m.c.name, v.c.arch == m.c.arch)).join(p, and_(p.c.source == m.c.source,
            p.c.name == m.c.name, p.c.arch == m.c.arch, p.c.version == v.c.version))
        confirmed = exists(select(m.c.cve_id).select_from(confirmed_from).where(and_(
            m.c.cve_id == cve.c.cve_id, m.c.status == "affected_confirmed",
            v.c.status == "affected_confirmed")).correlate(cve))
        review_from = m.join(p, and_(p.c.source == m.c.source, p.c.name == m.c.name,
            p.c.arch == m.c.arch))
        needs_review_product = exists(select(m.c.cve_id).select_from(review_from).where(and_(
            m.c.cve_id == cve.c.cve_id, m.c.status == "needs_review")).correlate(cve))
        review_version_from = m.join(v, and_(v.c.cve_id == m.c.cve_id, v.c.source == m.c.source,
            v.c.name == m.c.name, v.c.arch == m.c.arch)).join(p, and_(p.c.source == v.c.source,
            p.c.name == v.c.name, p.c.arch == v.c.arch, p.c.version == v.c.version))
        needs_review_version = exists(select(v.c.cve_id).select_from(review_version_from).where(and_(
            m.c.cve_id == cve.c.cve_id, v.c.status == "needs_review")).correlate(cve))
        needs_review = or_(needs_review_product, needs_review_version)
        is_kev = exists(select(kev.c.cve_id).where(kev.c.cve_id == cve.c.cve_id).correlate(cve))
        severity_value = func.upper(func.trim(func.coalesce(cve.c.cvss_severity, "")))
        severity = case((severity_value.in_(("CRITICAL", "HIGH", "MEDIUM", "LOW")), severity_value),
                        else_="UNSCORED").label("severity")
        impact = case((confirmed, "confirmed"), (needs_review, "needs_review"),
                      else_="other").label("impact")
        classified = select(severity, impact, is_kev.label("is_kev")).select_from(cve).subquery()
        stmt = (select(classified.c.severity, classified.c.impact, classified.c.is_kev,
                       func.count().label("cve_count")).group_by(
                           classified.c.severity, classified.c.impact, classified.c.is_kev))
        counts = {name: 0 for name in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNSCORED")}
        confirmed_count = review_count = kev_count = 0
        with self._conn() as c:
            rows = c.execute(stmt).mappings().all()
        for row in rows:
            count = int(row["cve_count"])
            if row["impact"] == "confirmed":
                counts[row["severity"]] += count
                confirmed_count += count
                kev_count += count if row["is_kev"] else 0
            elif row["impact"] == "needs_review":
                review_count += count
        return {
            "confirmed_cve_count": confirmed_count,
            "needs_review_cve_count": review_count,
            "confirmed_kev_cve_count": kev_count,
            "severity_distribution": [
                {"severity": severity, "cve_count": counts[severity]}
                for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNSCORED")
            ],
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

    def list_events(self, host_id: str | None = None, event_type: str | None = None,
                    since: str | None = None, limit: int | None = 100, offset: int = 0) -> list[dict[str, Any]]:
        e, h = S.change_events, S.hosts
        q = select(e, h.c.hostname).select_from(e.join(h, h.c.host_id == e.c.host_id)).order_by(e.c.id.desc())
        if host_id:
            q = q.where(e.c.host_id == host_id)
        if event_type:
            q = q.where(e.c.event_type == event_type)
        if since:
            q = q.where(e.c.occurred_at >= since)
        if limit is not None:
            q = q.limit(limit)
        if offset:
            q = q.offset(offset)
        with self._conn() as c:
            rows = c.execute(q).mappings().all()
        out = []
        for r in rows:
            d = dict(r)
            d["detail"] = json.loads(d["detail"])
            out.append(d)
        return out

    def count_events(self, host_id: str | None = None, event_type: str | None = None,
                     since: str | None = None) -> int:
        e = S.change_events
        stmt = select(func.count()).select_from(e)
        if host_id:
            stmt = stmt.where(e.c.host_id == host_id)
        if event_type:
            stmt = stmt.where(e.c.event_type == event_type)
        if since:
            stmt = stmt.where(e.c.occurred_at >= since)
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

    def list_reports(self, limit: int = 50) -> list[dict[str, Any]]:
        r = S.reports
        with self._conn() as c:
            rows = c.execute(select(r.c.id, r.c.created_at, r.c.model, r.c.prompt_tokens, r.c.completion_tokens)
                             .order_by(r.c.id.desc()).limit(limit)).mappings().all()
        return [dict(x) for x in rows]

    def get_report(self, report_id: int) -> dict[str, Any] | None:
        with self._conn() as c:
            row = c.execute(select(S.reports).where(S.reports.c.id == report_id)).mappings().first()
        if row is None:
            return None
        d = dict(row)
        d["facts"] = json.loads(d["facts"])
        return d

    def list_ips(self, tags: dict[str, str] | None = None) -> list[dict[str, Any]]:
        a, i, h = S.host_addresses, S.host_interfaces, S.hosts
        stmt = (select(a.c.host_id, h.c.hostname, a.c.interface, i.c.mac, i.c.state, a.c.address, a.c.ip, a.c.family)
                .select_from(a.join(h, h.c.host_id == a.c.host_id)
                             .join(i, and_(i.c.host_id == a.c.host_id, i.c.name == a.c.interface))))
        for cond in self._tag_filters(h.c.host_id, tags):
            stmt = stmt.where(cond)
        with self._conn() as c:
            rows = [dict(r) for r in c.execute(stmt).mappings()]
        return sorted(rows, key=lambda r: (r["family"], _ip_sort_key(r["ip"])[1], r["hostname"], r["host_id"]))

    def list_ports(self, tags: dict[str, str] | None = None) -> list[dict[str, Any]]:
        p, h = S.host_ports, S.hosts
        stmt = select(p.c.host_id, h.c.hostname, p.c.proto, p.c.port, p.c.bind).select_from(p.join(h, h.c.host_id == p.c.host_id))
        for cond in self._tag_filters(h.c.host_id, tags):
            stmt = stmt.where(cond)
        with self._conn() as c:
            rows = [dict(r) for r in c.execute(stmt).mappings()]
        return sorted(rows, key=lambda r: (r["proto"], r["port"], r["hostname"], _bind_key(r["bind"])))

    # --- 자산 대장 --------------------------------------------------------
    _ASSET_FIELDS = ("asset_no", "kind", "serial", "hostname", "domain", "ip", "parent_asset_id", "host_id", "note",
                     "primary_owner", "secondary_owner")

    def _asset_values(self, values: dict[str, Any]) -> dict[str, Any]:
        # 구형 저장소 호출자도 담당자 없이 자산을 저장할 수 있다.
        out = {k: values.get(k, "") if k in {"primary_owner", "secondary_owner"} else values[k] for k in self._ASSET_FIELDS}
        out["asset_no_key"] = values["asset_no"].casefold()
        return out

    def list_assets(self) -> list[dict[str, Any]]:
        with self._conn() as c:
            return [{k: v for k, v in r.items() if k != "asset_no_key"}
                    for r in c.execute(select(S.assets).order_by(S.assets.c.id)).mappings()]

    def get_asset(self, asset_id: int) -> dict[str, Any] | None:
        with self._conn() as c:
            row = c.execute(select(S.assets).where(S.assets.c.id == asset_id)).mappings().first()
        return {k: v for k, v in row.items() if k != "asset_no_key"} if row else None

    def create_asset(self, values: dict[str, Any], at: str) -> int:
        with self.transaction(), self._conn(write=True) as c:
            res = c.execute(insert(S.assets).values(**self._asset_values(values), created_at=at, updated_at=at))
            return int(res.inserted_primary_key[0])

    def update_asset(self, asset_id: int, values: dict[str, Any], at: str, expected_revision: int | None = None) -> bool:
        with self.transaction(), self._conn(write=True) as c:
            where = S.assets.c.id == asset_id
            update_values = {**self._asset_values(values), "updated_at": at}
            if expected_revision is not None:
                where = and_(where, S.assets.c.revision == expected_revision)
                update_values["revision"] = expected_revision + 1
            else:  # 구형 클라이언트와의 호환 쓰기도 revision 을 증가시켜 열린 폼을 무효화한다.
                update_values["revision"] = S.assets.c.revision + 1
            res = c.execute(update(S.assets).where(where).values(**update_values))
            if res.rowcount == 0 and expected_revision is not None:
                if c.execute(select(S.assets.c.id).where(S.assets.c.id == asset_id)).first():
                    raise ConflictError("asset revision changed")
            return res.rowcount > 0

    def delete_asset(self, asset_id: int) -> bool:
        with self.transaction(), self._conn(write=True) as c:
            return c.execute(delete(S.assets).where(S.assets.c.id == asset_id)).rowcount > 0

    # --- CVE / KEV -------------------------------------------------------
    def _vulnerability_query(self, q: str, kev_only: bool, impact_status: str | None,
                             host_id: str | None = None, product_source: str | None = None,
                             product_name: str | None = None, product_arch: str | None = None,
                             product_version: str | None = None):
        cve, kev = S.vulnerability_cves, S.kev_entries
        m, v, p = S.vulnerability_product_matches, S.vulnerability_match_versions, self._vulnerability_packages()

        def product_filters(mapping, package, *, include_host: bool = True):
            conditions = [mapping.c.cve_id == cve.c.cve_id,
                package.c.source == mapping.c.source, package.c.name == mapping.c.name,
                package.c.arch == mapping.c.arch]
            for column, value in ((mapping.c.source, product_source), (mapping.c.name, product_name),
                                  (mapping.c.arch, product_arch), (package.c.version, product_version)):
                if value is not None:
                    conditions.append(column == value)
            if include_host and host_id is not None:
                conditions.append(package.c.host_id == host_id)
            return conditions

        mapped_from = m.join(p, and_(p.c.source == m.c.source, p.c.name == m.c.name,
                                     p.c.arch == m.c.arch))
        review_version_from = m.join(v, and_(v.c.cve_id == m.c.cve_id, v.c.source == m.c.source,
            v.c.name == m.c.name, v.c.arch == m.c.arch)).join(p, and_(p.c.source == v.c.source,
            p.c.name == v.c.name, p.c.arch == v.c.arch, p.c.version == v.c.version))
        needs_review_version = exists(select(v.c.cve_id).select_from(review_version_from).where(and_(
            m.c.cve_id == cve.c.cve_id, v.c.status == "needs_review")).correlate(cve))
        scoped_product = host_id is not None or any(value is not None for value in
            (product_source, product_name, product_arch, product_version))
        if scoped_product:
            mapped_conditions = product_filters(m, p)
            has_mapping = exists(select(m.c.cve_id).select_from(mapped_from).where(and_(*mapped_conditions)))
            review_product = exists(select(m.c.cve_id).select_from(mapped_from).where(and_(
                *mapped_conditions, m.c.status == "needs_review")))
            review_version_conditions = product_filters(m, p)
            has_review_version = exists(select(v.c.cve_id).select_from(review_version_from).where(and_(
                *review_version_conditions, v.c.status == "needs_review")))
            has_review = or_(review_product, has_review_version)
            has_non_negative = exists(select(m.c.cve_id).select_from(mapped_from).where(and_(
                *mapped_conditions, m.c.status != "not_affected")))
        else:
            has_mapping = exists(select(m.c.cve_id).where(m.c.cve_id == cve.c.cve_id))
            review_product = exists(select(m.c.cve_id).where(and_(m.c.cve_id == cve.c.cve_id,
                m.c.status == "needs_review")))
            has_review = or_(review_product, needs_review_version)
            has_non_negative = exists(select(m.c.cve_id).where(and_(m.c.cve_id == cve.c.cve_id,
                m.c.status != "not_affected")))

        confirmed_from = m.join(v, and_(v.c.cve_id == m.c.cve_id, v.c.source == m.c.source,
            v.c.name == m.c.name, v.c.arch == m.c.arch)).join(p, and_(p.c.source == v.c.source,
            p.c.name == v.c.name, p.c.arch == v.c.arch, p.c.version == v.c.version))
        confirmed_conditions = product_filters(m, p)
        has_confirmed = exists(select(m.c.cve_id).select_from(confirmed_from).where(and_(
            *confirmed_conditions, m.c.status == "affected_confirmed", v.c.status == "affected_confirmed")))
        impact = case((has_confirmed, "confirmed"), (has_review, "needs_review"),
                      (and_(has_mapping, ~has_non_negative), "not_affected"),
                      (has_mapping, "no_observed_match"), else_="not_assessed").label("impact_status")

        all_confirmed_from = m.join(v, and_(v.c.cve_id == m.c.cve_id, v.c.source == m.c.source,
            v.c.name == m.c.name, v.c.arch == m.c.arch)).join(p, and_(p.c.source == v.c.source,
            p.c.name == v.c.name, p.c.arch == v.c.arch, p.c.version == v.c.version))
        legacy_conditions = product_filters(m, p, include_host=False)
        confirmed_host_count = (select(func.count(distinct(p.c.host_id))).select_from(all_confirmed_from)
            .where(and_(*legacy_conditions, m.c.status == "affected_confirmed", v.c.status == "affected_confirmed"))
            .correlate(cve).scalar_subquery().label("host_count"))
        filtered_confirmed_host_count = (select(func.count(distinct(p.c.host_id))).select_from(all_confirmed_from)
            .where(and_(*product_filters(m, p), m.c.status == "affected_confirmed", v.c.status == "affected_confirmed"))
            .correlate(cve).scalar_subquery().label("confirmed_host_count"))
        install_count = (select(func.count()).select_from(all_confirmed_from)
            .where(and_(*product_filters(m, p), m.c.status == "affected_confirmed", v.c.status == "affected_confirmed"))
            .correlate(cve).scalar_subquery().label("install_count"))

        def mapped_host_count(status: str, *, unmatched: bool = False, label: str):
            conditions = product_filters(m, p)
            conditions.append(m.c.status == status)
            if unmatched:
                has_exact_version = exists(select(v.c.version).where(and_(v.c.cve_id == m.c.cve_id,
                    v.c.source == m.c.source, v.c.name == m.c.name, v.c.arch == m.c.arch,
                    v.c.version == p.c.version, v.c.status == "affected_confirmed")))
                conditions.append(~has_exact_version)
            return (select(func.count(distinct(p.c.host_id))).select_from(mapped_from)
                    .where(and_(*conditions)).correlate(cve).scalar_subquery().label(label))

        review_match_host_count = mapped_host_count("needs_review", label="needs_review_host_count")
        review_version_host_count = (select(func.count(distinct(p.c.host_id))).select_from(review_version_from)
            .where(and_(*product_filters(m, p), v.c.status == "needs_review", m.c.status != "needs_review"))
            .correlate(cve).scalar_subquery())
        review_host_count = (review_match_host_count + review_version_host_count).label("needs_review_host_count")
        not_affected_host_count = mapped_host_count("not_affected", label="not_affected_host_count")
        unmatched_host_count = mapped_host_count("affected_confirmed", unmatched=True,
                                                  label="no_observed_match_host_count")
        stmt = select(cve.c.cve_id, cve.c.description, cve.c.published_at, cve.c.modified_at, cve.c.cvss_score,
                      cve.c.cvss_severity, cve.c.nvd_status, kev.c.vendor, kev.c.product, kev.c.date_added,
                      kev.c.due_date, kev.c.ransomware_use, kev.c.catalog_version, impact,
                      confirmed_host_count, filtered_confirmed_host_count, review_host_count,
                      not_affected_host_count, unmatched_host_count, install_count).select_from(
                          cve.outerjoin(kev, kev.c.cve_id == cve.c.cve_id))
        if q:
            pattern = f"%{escape_like(q.casefold())}%"
            mapped_product_match = exists(select(m.c.cve_id).where(and_(m.c.cve_id == cve.c.cve_id,
                func.lower(m.c.name).like(pattern, escape="\\"))))
            stmt = stmt.where(or_(func.lower(cve.c.cve_id).like(pattern, escape="\\"),
                                  func.lower(cve.c.description).like(pattern, escape="\\"),
                                  func.lower(kev.c.vendor).like(pattern, escape="\\"),
                                  func.lower(kev.c.product).like(pattern, escape="\\"), mapped_product_match))
        if kev_only:
            stmt = stmt.where(kev.c.cve_id.is_not(None))
        if scoped_product:
            stmt = stmt.where(has_mapping)
        if impact_status == "affected":
            stmt = stmt.where(impact.in_(("confirmed", "needs_review")))
        elif impact_status:
            stmt = stmt.where(impact == impact_status)
        return stmt, cve, kev

    def list_vulnerabilities(self, *, q: str = "", kev_only: bool = False, impact_status: str | None = None,
                             offset: int = 0, limit: int = 50, host_id: str | None = None,
                             product_source: str | None = None, product_name: str | None = None,
                             product_arch: str | None = None, product_version: str | None = None) -> tuple[int, list[dict[str, Any]]]:
        stmt, cve, kev = self._vulnerability_query(q, kev_only, impact_status, host_id, product_source,
            product_name, product_arch, product_version)
        total_query = stmt.with_only_columns(cve.c.cve_id).order_by(None).subquery()
        priority = case((kev.c.cve_id.is_not(None), 0), else_=1)
        if self._engine.dialect.name == "postgresql":
            valid_score = cve.c.cvss_score.op("~")(r"^[0-9]+(\.[0-9]+)?$")
            numeric_score = case((valid_score, cast(cve.c.cvss_score, Numeric())), else_=None)
        else:
            score_text = cve.c.cvss_score
            valid_score = and_(score_text.is_not(None), score_text != "",
                score_text.op("NOT GLOB")("*[^0-9.]*"),
                func.length(score_text) - func.length(func.replace(score_text, ".", "")) <= 1,
                func.replace(score_text, ".", "") != "")
            numeric_score = case((valid_score, cast(score_text, Float())), else_=None)

        with self._conn() as c:
            total = int(c.execute(select(func.count()).select_from(total_query)).scalar_one())
            rows = c.execute(stmt.order_by(priority, kev.c.date_added.desc(), numeric_score.desc().nulls_last(),
                                           cve.c.cve_id).offset(offset).limit(limit)).mappings().all()
            return total, [dict(r) for r in rows]

    def vulnerability_detail(self, cve_id: str) -> dict[str, Any] | None:
        c, k, m, v, p, h = (S.vulnerability_cves, S.kev_entries, S.vulnerability_product_matches,
                            S.vulnerability_match_versions, S.installed_packages, S.hosts)
        with self._conn() as conn:
            row = conn.execute(select(c).where(c.c.cve_id == cve_id)).mappings().first()
            if row is None:
                return None
            data = dict(row)
            for key in ("cvss_metrics", "references", "configurations"):
                data[key] = json.loads(data[key] or ("{}" if key == "cvss_metrics" else "[]"))
            kev = conn.execute(select(k).where(k.c.cve_id == cve_id)).mappings().first()
            data["kev"] = dict(kev) if kev else None
            maps = conn.execute(select(m).where(m.c.cve_id == cve_id).order_by(m.c.name, m.c.source)).mappings().all()
            details = []
            for mapping in maps:
                item = dict(mapping)
                version_rows = conn.execute(select(v.c.version, v.c.status).where(and_(v.c.cve_id == cve_id,
                    v.c.source == item["source"], v.c.name == item["name"], v.c.arch == item["arch"])).order_by(v.c.version)).all()
                version_assessments = [dict(version=row[0], status=row[1]) for row in version_rows]
                versions = [row["version"] for row in version_assessments if row["status"] == "affected_confirmed"]
                item["affected_versions"] = versions
                item["needs_review_versions"] = [row["version"] for row in version_assessments if row["status"] == "needs_review"]
                if item["source"] == "windows_os":
                    kernel = S.host_kernel_state
                    stmt = (select(h.c.host_id, h.c.hostname, h.c.last_seen,
                                   literal("windows_os").label("source"), h.c.os_name.label("name"),
                                   literal("").label("arch"), kernel.c.running.label("version"))
                            .select_from(h.join(kernel, kernel.c.host_id == h.c.host_id))
                            .where(and_(func.lower(h.c.os_family) == "windows", h.c.os_name == item["name"],
                                        kernel.c.running != ""))
                            .order_by(h.c.hostname, kernel.c.running))
                else:
                    stmt = (select(p.c.host_id, h.c.hostname, h.c.last_seen, p.c.source, p.c.name, p.c.arch, p.c.version)
                            .select_from(p.join(h, h.c.host_id == p.c.host_id))
                            .where(and_(p.c.source == item["source"], p.c.name == item["name"], p.c.arch == item["arch"]))
                            .order_by(h.c.hostname, p.c.version))
                observed = [dict(r) for r in conn.execute(stmt).mappings()]
                for installation in observed:
                    version_status = next((row["status"] for row in version_assessments
                                           if row["version"] == installation["version"]), None)
                    installation["impact_status"] = ("confirmed" if version_status == "affected_confirmed"
                        else "needs_review" if version_status == "needs_review"
                        else "no_observed_match" if item["status"] == "affected_confirmed" else item["status"])
                item["observed_installations"] = observed
                item["installations"] = ([row.copy() for row in observed if row["impact_status"] == "confirmed"]
                    if item["status"] == "affected_confirmed" and versions else [row.copy() for row in observed])
                details.append(item)
            data["matches"] = details
            data["feed_status"] = [dict(r) for r in conn.execute(select(S.vulnerability_feed_status).order_by(
                S.vulnerability_feed_status.c.source)).mappings()]
            return data

    def update_vulnerability_match(self, cve_id: str, source: str, name: str, arch: str,
                                   values: dict[str, Any], actor_id: str, at: str,
                                   expected_revision: int | None) -> dict[str, Any]:
        m, ev, v, cve, p = (S.vulnerability_product_matches, S.vulnerability_match_events,
                            S.vulnerability_match_versions, S.vulnerability_cves, self._vulnerability_packages())
        with self.transaction(), self._conn(write=True) as conn:
            if conn.execute(select(cve.c.cve_id).where(cve.c.cve_id == cve_id)).first() is None:
                raise KeyError("CVE not found")
            if conn.execute(select(p.c.host_id).where(and_(p.c.source == source, p.c.name == name,
                    p.c.arch == arch)).limit(1)).first() is None:
                raise KeyError("software product not found")
            current = conn.execute(select(m).where(and_(m.c.cve_id == cve_id, m.c.source == source,
                m.c.name == name, m.c.arch == arch))).mappings().first()
            if current is None:
                if expected_revision is not None:
                    raise ConflictError("vulnerability match changed")
                revision, old = 1, None
                conn.execute(insert(m).values(cve_id=cve_id, source=source, name=name, arch=arch,
                    **{k: value for k, value in values.items() if k != "affected_versions"},
                    affected_versions=json.dumps(values.get("affected_versions", [])),
                    match_source="manual", updated_by=actor_id, updated_at=at, revision=revision))
            else:
                if expected_revision is None or current["revision"] != expected_revision:
                    raise ConflictError("vulnerability match changed")
                revision, old = expected_revision + 1, current["status"]
                result = conn.execute(update(m).where(and_(m.c.cve_id == cve_id, m.c.source == source,
                    m.c.name == name, m.c.arch == arch, m.c.revision == expected_revision)).values(
                    **{k: value for k, value in values.items() if k != "affected_versions"},
                    affected_versions=json.dumps(values.get("affected_versions", [])),
                    match_source="manual", updated_by=actor_id, updated_at=at, revision=revision))
                if result.rowcount != 1:
                    raise ConflictError("vulnerability match changed")
            conn.execute(delete(v).where(and_(v.c.cve_id == cve_id, v.c.source == source,
                v.c.name == name, v.c.arch == arch)))
            versions = values.get("affected_versions", [])
            if versions:
                conn.execute(insert(v), [dict(cve_id=cve_id, source=source, name=name, arch=arch, version=version,
                                              status="affected_confirmed")
                                         for version in versions])
            conn.execute(insert(ev).values(cve_id=cve_id, source=source, name=name, arch=arch,
                old_status=old, new_status=values["status"], evidence=values["evidence"],
                changed_by=actor_id, changed_at=at))
            return {"cve_id": cve_id, "source": source, "name": name, "arch": arch, **values,
                    "updated_by": actor_id, "updated_at": at, "revision": revision}

    def vulnerability_feed_status(self) -> list[dict[str, Any]]:
        with self._conn() as c:
            return [dict(r) for r in c.execute(select(S.vulnerability_feed_status).order_by(
                S.vulnerability_feed_status.c.source)).mappings()]

    def replace_cisa_kev(self, values: list[dict[str, Any]], catalog_version: str, fetched_at: str) -> None:
        k, cve = S.kev_entries, S.vulnerability_cves
        with self.transaction(), self._conn(write=True) as conn:
            conn.execute(delete(k))
            for value in values:
                cid = value["cve_id"]
                current = conn.execute(select(cve.c.cve_id).where(cve.c.cve_id == cid)).first()
                if current:
                    conn.execute(update(cve).where(cve.c.cve_id == cid).values(
                        description=value["description"], modified_at=value.get("modified_at"),
                        references=json.dumps(value.get("references", []), sort_keys=True)))
                else:
                    conn.execute(insert(cve).values(cve_id=cid, description=value["description"], published_at=None,
                        modified_at=value.get("modified_at"), cvss_score=None, cvss_severity=None,
                        cvss_metrics="{}", nvd_status="", references=json.dumps(value.get("references", []), sort_keys=True),
                        configurations="[]", nvd_fetched_at=None))
                conn.execute(insert(k).values(cve_id=cid, vendor=value["vendor"], product=value["product"],
                    vulnerability_name=value["vulnerability_name"], date_added=value["date_added"], due_date=value["due_date"],
                    ransomware_use=value["ransomware_use"], required_action=value["required_action"], notes=value["notes"],
                    catalog_version=catalog_version, fetched_at=fetched_at))

    def upsert_nvd_vulnerabilities(self, values: list[dict[str, Any]], fetched_at: str) -> None:
        t = S.vulnerability_cves
        with self.transaction(), self._conn(write=True) as conn:
            for value in values:
                data = {**value, "cvss_metrics": json.dumps(value["cvss_metrics"], sort_keys=True),
                        "references": json.dumps(value["references"], sort_keys=True),
                        "configurations": json.dumps(value["configurations"], sort_keys=True),
                        "nvd_fetched_at": fetched_at}
                if conn.execute(select(t.c.cve_id).where(t.c.cve_id == value["cve_id"])).first():
                    conn.execute(update(t).where(t.c.cve_id == value["cve_id"]).values(**{k: v for k, v in data.items() if k != "cve_id"}))
                else:
                    conn.execute(insert(t).values(**data))

    def vulnerability_mapping_inputs(self) -> list[dict[str, Any]]:
        p, h = S.installed_packages, S.hosts
        stmt = (select(p.c.source, p.c.name, p.c.arch, p.c.version, p.c.source_name, p.c.source_version,
                       h.c.os_family, h.c.os_name, h.c.os_version)
                .select_from(p.join(h, h.c.host_id == p.c.host_id))
                .order_by(p.c.source, p.c.name, p.c.arch, p.c.version, h.c.os_name, h.c.os_version))
        with self._conn() as conn:
            return [dict(row) for row in conn.execute(stmt).mappings()]

    def windows_vulnerability_inputs(self) -> list[dict[str, Any]]:
        h, k = S.hosts, S.host_kernel_state
        stmt = (select(literal("windows_os").label("source"), h.c.os_name.label("name"),
                       literal("").label("arch"), k.c.running.label("version"), h.c.os_family,
                       h.c.os_name, h.c.os_version)
                .select_from(h.join(k, k.c.host_id == h.c.host_id))
                .where(and_(func.lower(h.c.os_family) == "windows", h.c.os_name != "", k.c.running != ""))
                .order_by(h.c.os_name, k.c.running))
        with self._conn() as conn:
            return [dict(row) for row in conn.execute(stmt).mappings()]

    def windows_vulnerability_cves(self) -> list[dict[str, Any]]:
        table = S.vulnerability_cves
        stmt = select(table.c.cve_id, table.c.configurations).where(table.c.configurations != "[]")
        with self._conn() as conn:
            rows = []
            for row in conn.execute(stmt).mappings():
                try:
                    configurations = json.loads(row["configurations"] or "[]")
                except (ValueError, TypeError):
                    continue
                if isinstance(configurations, list) and configurations:
                    rows.append({"cve_id": row["cve_id"], "configurations": configurations})
            return rows

    def vulnerability_product_search(self, q: str, limit: int = 100) -> list[dict[str, Any]]:
        p, h, k = S.installed_packages, S.hosts, S.host_kernel_state
        needle = q.casefold().strip()
        pattern = f"%{escape_like(needle)}%"
        stmt = (select(p.c.source, p.c.name, p.c.arch)
                .group_by(p.c.source, p.c.name, p.c.arch)
                .order_by(p.c.name, p.c.source, p.c.arch))
        if needle:
            stmt = stmt.where(func.lower(p.c.name).like(pattern, escape="\\"))
        windows_stmt = (select(h.c.os_name.label("name"))
                        .select_from(h.join(k, k.c.host_id == h.c.host_id))
                        .where(and_(func.lower(h.c.os_family) == "windows", h.c.os_name != "", k.c.running != ""))
                        .group_by(h.c.os_name))
        if needle:
            windows_stmt = windows_stmt.where(func.lower(h.c.os_name).like(pattern, escape="\\"))
        with self._conn() as conn:
            products = [dict(row) for row in conn.execute(stmt).mappings()]
            products.extend({"source": "windows_os", "name": row["name"], "arch": ""}
                            for row in conn.execute(windows_stmt).mappings())
        return sorted(products, key=lambda row: (row["name"].casefold(), row["source"], row["arch"]))[:limit]

    def upsert_osv_vulnerabilities(self, values: list[dict[str, Any]], fetched_at: str) -> None:
        """OSV에서 발견된 CVE를 조회 가능하게 추가하되 기존 NVD 원자료는 덮지 않는다."""
        table = S.vulnerability_cves
        with self.transaction(), self._conn(write=True) as conn:
            for value in values:
                if conn.execute(select(table.c.cve_id).where(table.c.cve_id == value["cve_id"])).first():
                    continue
                conn.execute(insert(table).values(cve_id=value["cve_id"],
                    description=value.get("description", ""), published_at=None,
                    modified_at=value.get("modified_at"), cvss_score=None, cvss_severity=None,
                    cvss_metrics="{}", nvd_status="", references=json.dumps(value.get("references", []), sort_keys=True),
                    configurations="[]", nvd_fetched_at=None))

    def replace_automated_vulnerability_matches(self, values: list[dict[str, Any]], actor_id: str,
                                                at: str, match_source: str = "osv") -> int:
        matches, versions = S.vulnerability_product_matches, S.vulnerability_match_versions
        with self.transaction(), self._conn(write=True) as conn:
            old = conn.execute(select(matches.c.cve_id, matches.c.source, matches.c.name, matches.c.arch)
                               .where(matches.c.match_source == match_source)).mappings().all()
            for row in old:
                key = and_(versions.c.cve_id == row["cve_id"], versions.c.source == row["source"],
                           versions.c.name == row["name"], versions.c.arch == row["arch"])
                conn.execute(delete(versions).where(key))
            conn.execute(delete(matches).where(matches.c.match_source == match_source))
            inserted = 0
            for value in values:
                key = and_(matches.c.cve_id == value["cve_id"], matches.c.source == value["source"],
                           matches.c.name == value["name"], matches.c.arch == value["arch"])
                # 사람의 판정은 피드 동기화가 수정하거나 제거하지 않는다.
                if conn.execute(select(matches.c.cve_id).where(key)).first():
                    continue
                confirmed = sorted(set(value.get("confirmed_versions", [])))
                review = sorted(set(value.get("review_versions", [])) - set(confirmed))
                if not confirmed and not review:
                    continue
                conn.execute(insert(matches).values(cve_id=value["cve_id"], source=value["source"],
                    name=value["name"], arch=value["arch"],
                    status="affected_confirmed" if confirmed else "needs_review",
                    evidence=value["evidence"], conditions=value.get("conditions", ""),
                    affected_versions=json.dumps(confirmed), match_source=match_source, updated_by=actor_id,
                    updated_at=at, revision=1))
                version_rows = [dict(cve_id=value["cve_id"], source=value["source"], name=value["name"],
                                     arch=value["arch"], version=version, status="affected_confirmed")
                                for version in confirmed]
                version_rows.extend(dict(cve_id=value["cve_id"], source=value["source"], name=value["name"],
                                         arch=value["arch"], version=version, status="needs_review")
                                    for version in review)
                if version_rows:
                    conn.execute(insert(versions), version_rows)
                inserted += 1
            return inserted

    def record_vulnerability_feed(self, source: str, state: str, attempted_at: str, succeeded_at: str | None,
                                  error: str, data_version: str, records: int) -> None:
        t = S.vulnerability_feed_status
        with self.transaction(), self._conn(write=True) as conn:
            current = conn.execute(select(t).where(t.c.source == source)).mappings().first()
            if current is None:
                values = dict(source=source, state=state, last_success_at=succeeded_at,
                    last_attempt_at=attempted_at, last_error=error, data_version=data_version, records=records)
                conn.execute(insert(t).values(**values))
            elif succeeded_at:
                conn.execute(update(t).where(t.c.source == source).values(state=state,
                    last_success_at=succeeded_at, last_attempt_at=attempted_at, last_error=error,
                    data_version=data_version, records=records))
            elif state == "partial":
                conn.execute(update(t).where(t.c.source == source).values(state=state,
                    last_attempt_at=attempted_at, last_error=error, data_version=data_version, records=records))
            else:
                # 실패 시 이전 성공 데이터와 버전은 보존한다.
                conn.execute(update(t).where(t.c.source == source).values(state="failed",
                    last_attempt_at=attempted_at, last_error=error))


    @contextmanager
    def auth_lock(self):
        """계정 변경·최종 관리자 보호·세션 발급을 하나의 DB 직렬화 경계로 묶는다."""
        with self._auth_thread_lock, self.transaction():
            with self._conn(write=True) as c:
                c.execute(update(S.auth_guard).where(S.auth_guard.c.id == 1).values(revision=S.auth_guard.c.revision + 1))
            yield

    def get_user(self, key: str, *, by_name: bool = False) -> dict[str, Any] | None:
        col = S.users.c.username if by_name else S.users.c.id
        with self._conn() as c:
            row = c.execute(select(S.users).where(col == key)).mappings().first()
            return dict(row) if row else None

    def list_users(self) -> list[dict[str, Any]]:
        with self._conn() as c:
            cols = [v for v in S.users.c if v.name not in {"password_hash", "failed_logins", "locked_until"}]
            members = select(*cols).where(S.users.c.id != ADMIN_TOKEN_ACTOR_ID).order_by(S.users.c.username)
            return [dict(row) for row in c.execute(members).mappings()]

    def create_user(self, values: dict[str, Any]) -> None:
        with self._conn(write=True) as c:
            c.execute(insert(S.users).values(**values))

    def update_user(self, user_id: str, values: dict[str, Any]) -> None:
        with self._conn(write=True) as c:
            c.execute(update(S.users).where(S.users.c.id == user_id).values(**values))

    def add_token(self, values: dict[str, Any]) -> None:
        with self._conn(write=True) as c:
            c.execute(insert(S.access_tokens).values(**values))

    def find_token(self, digest: str) -> dict[str, Any] | None:
        with self._conn() as c:
            # 계정의 세대·활성·역할도 동일한 SELECT 스냅샷에서 읽는다.
            t, u = S.access_tokens, S.users
            row = c.execute(select(t, u.c.active.label("user_active"), u.c.generation.label("user_generation"),
                u.c.role.label("user_role"), u.c.username).select_from(t.outerjoin(u, t.c.user_id == u.c.id))
                .where(t.c.token_hash == digest)).mappings().first()
            return dict(row) if row else None

    def list_tokens(self) -> list[dict[str, Any]]:
        with self._conn() as c:
            cols = [v for v in S.access_tokens.c if v.name != "token_hash"]
            return [dict(row) for row in c.execute(select(*cols).where(S.access_tokens.c.kind == "api")
                .order_by(S.access_tokens.c.created_at.desc())).mappings()]

    def revoke_token(self, token_id: str) -> bool:
        with self._conn(write=True) as c:
            return c.execute(update(S.access_tokens).where(S.access_tokens.c.id == token_id).values(revoked=True)).rowcount > 0

    def login_attempt(self, key: str, now: int) -> int:
        """해시된 IP/사용자 키의 15분 창을 센다. 만료 행은 같이 정리한다."""
        with self._conn(write=True) as c:
            c.execute(delete(S.login_attempts).where(S.login_attempts.c.started_at <= now - 900))
            row = c.execute(select(S.login_attempts).where(S.login_attempts.c.key == key)).mappings().first()
            if row:
                count = row["count"] + 1
                c.execute(update(S.login_attempts).where(S.login_attempts.c.key == key).values(count=count))
            else:
                count = 1
                c.execute(insert(S.login_attempts).values(key=key, started_at=now, count=count))
            return count

    def clear_login_attempt(self, key: str) -> None:
        with self._conn(write=True) as c:
            c.execute(delete(S.login_attempts).where(S.login_attempts.c.key == key))
