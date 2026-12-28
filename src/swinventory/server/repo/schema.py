"""테이블 정의(SQLite/PostgreSQL 공용). 시각은 고정 폭 UTC 문자열(timeutil.normalize_ts)."""
from __future__ import annotations

from sqlalchemy import (
    BigInteger, Boolean, Column, ForeignKey, Index, Integer, MetaData, PrimaryKeyConstraint,
    String, Table, Text, UniqueConstraint,
)

from swinventory.server.repo.crypto import EncryptedText

metadata = MetaData()
_TS = String(32)

# 적용한 이관의 번호(migrations/). 번호마다 한 번만 실행한다.
schema_migrations = Table(
    "schema_migrations", metadata,
    Column("version", Integer, primary_key=True, autoincrement=False),
    Column("name", String(100), nullable=False),
    Column("applied_at", _TS, nullable=False),
)

# 민감한 열을 암호화한 키의 확인값과, 암호화를 마친 열. 행이 없으면 아직 평문이다.
data_protection_state = Table(
    "data_protection_state", metadata,
    Column("id", Integer, primary_key=True, autoincrement=False),
    Column("key_check", String(64), nullable=False),
    Column("columns", Text, nullable=False, default="[]"),
)

hosts = Table(
    "hosts", metadata,
    Column("host_id", String(128), primary_key=True),
    Column("hostname", String(255), nullable=False),
    Column("os_family", String(32), nullable=False, default=""),
    Column("os_name", String(255), nullable=False, default=""),
    Column("os_version", String(64), nullable=False, default=""),
    Column("agent_version", String(32), nullable=False, default=""),
    Column("first_seen", _TS, nullable=False),
    Column("last_seen", _TS, nullable=False),
    Column("last_snapshot_at", _TS, nullable=False),
    Column("last_errors", EncryptedText, nullable=False, default="{}"),    # 마지막 수집에서 실패한 수집기 → 사유(JSON)
    Column("has_errors", Boolean, nullable=False, default=False),  # last_errors 가 비어 있지 않은가. 암호문은 SQL 로 견줄 수 없다
    Column("last_warnings", EncryptedText, nullable=False, default="{}"),  # 마지막 수집에서 일부만 모은 수집기 → 사유(JSON)
    Column("clock_skew_seconds", BigInteger, nullable=True),      # 이 서버의 시계보다 앞선 초. 오차가 작거나 모르면 NULL
    Column("identity_conflict", Text, nullable=True),             # 여러 서버가 이 host_id 를 쓰는 것으로 보이면 그 이름과 시각(JSON)
)

host_tags = Table(
    "host_tags", metadata,
    Column("host_id", String(128), ForeignKey("hosts.host_id"), nullable=False),
    Column("key", String(64), nullable=False),
    Column("value", String(255), nullable=False),
    PrimaryKeyConstraint("host_id", "key"),
)

# source 별로 "이 호스트에서 한 번이라도 동기화됐는가" — 처음 성공한 source 는 기준선 취급
host_sources = Table(
    "host_sources", metadata,
    Column("host_id", String(128), ForeignKey("hosts.host_id"), nullable=False),
    Column("source", String(64), nullable=False),
    Column("first_synced_at", _TS, nullable=False),
    PrimaryKeyConstraint("host_id", "source"),
)

# collector 단위 수집 신선도. state: ok | failed(현재 값과 last_success_at 을 유지) | disabled(현재 값을 비움)
host_source_freshness = Table(
    "host_source_freshness", metadata,
    Column("host_id", String(128), ForeignKey("hosts.host_id"), nullable=False),
    Column("source", String(64), nullable=False),
    Column("last_success_at", _TS, nullable=True),
    Column("last_attempt_at", _TS, nullable=False),
    Column("state", String(16), nullable=False),
    Column("last_error", EncryptedText, nullable=False, default=""),
    PrimaryKeyConstraint("host_id", "source"),
)

snapshots = Table(
    "snapshots", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("host_id", String(128), ForeignKey("hosts.host_id"), nullable=False),
    Column("collected_at", _TS, nullable=False),  # 보낸 서버의 시계
    Column("received_at", _TS, nullable=False),   # 이 서버의 시계
    Column("collected", Text, nullable=False, default="[]"),
    Column("errors", EncryptedText, nullable=False, default="{}"),
    Column("hostname", String(255), nullable=False, default=""),
    Column("address", EncryptedText, nullable=False, default=""),
    Column("token_id", String(32), nullable=True),  # NULL: 환경변수 토큰
    UniqueConstraint("host_id", "collected_at", name="uq_snapshot_host_collected_at"),
    sqlite_autoincrement=True,  # SQLite 도 지운 번호를 다시 쓰지 않게 한다. 등록 화면이 번호를 커서로 쓴다
)
Index("ix_snapshots_received", snapshots.c.received_at)

host_kernel_state = Table(
    "host_kernel_state", metadata,
    Column("host_id", String(128), ForeignKey("hosts.host_id"), primary_key=True),
    Column("running", String(128), nullable=False),
    Column("latest_installed", String(128), nullable=False),
    Column("reboot_required", Boolean, nullable=True),  # NULL: 판정 불가
    Column("updated_at", _TS, nullable=False),
)
Index("ix_kernel_state_running", host_kernel_state.c.running)

host_kernels = Table(
    "host_kernels", metadata,
    Column("host_id", String(128), ForeignKey("hosts.host_id"), nullable=False),
    Column("version", String(128), nullable=False),
    Column("is_running", Boolean, nullable=False),
    PrimaryKeyConstraint("host_id", "version"),
)

# 키에 version 을 포함한다 — kernel-core 처럼 같은 (source,name,arch) 다중 버전을 보존
installed_packages = Table(
    "installed_packages", metadata,
    Column("host_id", String(128), ForeignKey("hosts.host_id"), nullable=False),
    Column("source", String(64), nullable=False),
    Column("name", String(512), nullable=False),
    Column("arch", String(32), nullable=False, default=""),
    Column("version", String(256), nullable=False, default=""),
    Column("source_name", String(512), nullable=False, default=""),
    Column("source_version", String(256), nullable=False, default=""),
    Column("package_type", String(24), nullable=False, default=""),
    Column("dependency_scope", String(24), nullable=False, default=""),
    PrimaryKeyConstraint("host_id", "source", "name", "arch", "version"),
)
Index("ix_packages_name_version", installed_packages.c.name, installed_packages.c.version)

change_events = Table(
    "change_events", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("host_id", String(128), ForeignKey("hosts.host_id"), nullable=False),
    Column("snapshot_id", Integer, ForeignKey("snapshots.id"), nullable=True),
    Column("occurred_at", _TS, nullable=False),
    Column("event_type", String(48), nullable=False),
    Column("subject_type", String(32), nullable=False),
    Column("subject_key", EncryptedText, nullable=False),
    Column("old_value", EncryptedText, nullable=True),
    Column("new_value", EncryptedText, nullable=True),
    Column("detail", EncryptedText, nullable=False, default="{}"),
)
Index("ix_events_host_time", change_events.c.host_id, change_events.c.occurred_at)
Index("ix_events_type_time", change_events.c.event_type, change_events.c.occurred_at)
Index("ix_events_time", change_events.c.occurred_at)
Index("ix_events_snapshot", change_events.c.snapshot_id)

# 관리자가 화면에서 바꾸는 설정(커널 하한선, AI 연결 등). 비밀은 SecretBox 로 암호화한 값만 저장한다.
app_settings = Table(
    "app_settings", metadata,
    Column("key", String(64), primary_key=True),
    Column("value", Text, nullable=False),
    Column("updated_at", _TS, nullable=False),
)

reports = Table(
    "reports", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("created_at", _TS, nullable=False),
    Column("model", String(128), nullable=False),
    Column("markdown", EncryptedText, nullable=False),
    Column("facts", EncryptedText, nullable=False),  # 리포트 작성 근거가 된 집계(JSON) — 나중에 검증할 수 있게 보관
    Column("prompt_tokens", Integer, nullable=True),
    Column("completion_tokens", Integer, nullable=True),
    sqlite_autoincrement=True,  # 감사 기록이 번호로 대상을 가리킨다. 지운 번호를 다시 쓰면 지운 것의 기록이 새것의 일로 보인다
)
Index("ix_reports_created", reports.c.created_at)

# 네트워크: 호스트별 현재 상태(전체 교체). 변경은 change_events 에 이력으로 남는다.
host_interfaces = Table(
    "host_interfaces", metadata,
    Column("host_id", String(128), ForeignKey("hosts.host_id"), nullable=False),
    Column("name", String(64), nullable=False),
    Column("mac", EncryptedText, nullable=False, default=""),
    Column("state", String(16), nullable=False, default="unknown"),
    PrimaryKeyConstraint("host_id", "name"),
)

host_addresses = Table(
    "host_addresses", metadata,
    Column("host_id", String(128), ForeignKey("hosts.host_id"), nullable=False),
    Column("interface", String(64), nullable=False),
    Column("address", EncryptedText, nullable=False),   # CIDR (10.0.0.5/24)
    Column("ip", EncryptedText, nullable=False),        # 접두사 없는 주소 — 'IP 가 누구 것인가' 조회·충돌 탐지용
    Column("family", Integer, nullable=False),       # 4 | 6
    PrimaryKeyConstraint("host_id", "interface", "address"),
)

host_ports = Table(
    "host_ports", metadata,
    Column("host_id", String(128), ForeignKey("hosts.host_id"), nullable=False),
    Column("proto", String(8), nullable=False),
    Column("port", Integer, nullable=False),
    Column("bind", EncryptedText, nullable=False),
    Column("exposure", String(8), nullable=False, default="specific"),  # bind 가 여는 범위(common.net.bind_exposure). 암호문은 SQL 로 견줄 수 없다
    PrimaryKeyConstraint("host_id", "proto", "port", "bind"),
)
Index("ix_ports_port", host_ports.c.port)

# 장비 정보: 에이전트가 수집한 현재 상태(전체 교체). kind: physical|virtual|container|unknown
host_hardware = Table(
    "host_hardware", metadata,
    Column("host_id", String(128), ForeignKey("hosts.host_id"), primary_key=True),
    Column("kind", String(16), nullable=False, default="unknown"),
    Column("virt", EncryptedText, nullable=False, default=""),
    Column("vendor", EncryptedText, nullable=False, default=""),
    Column("model", EncryptedText, nullable=False, default=""),
    Column("serial", EncryptedText, nullable=False, default=""),
    Column("fqdn", EncryptedText, nullable=False, default=""),
    Column("domain", EncryptedText, nullable=False, default=""),
    Column("updated_at", _TS, nullable=False),
)

# 자산 대장: 관리자가 웹에서 입력한다. 수집 호스트와의 연결은 저장하지 않고 읽을 때 계산한다(assetview).
# host_id 는 관리자가 '이 호스트다'라고 고정한 명시 연결(FK 없음 — 호스트가 삭제돼도 대장은 남고, 다시 수집되면 이어진다).
assets = Table(
    "assets", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("asset_no", EncryptedText, nullable=False),
    Column("asset_no_key", String(64), nullable=False, unique=True),      # 대소문자 무시 유일성
    Column("kind", String(16), nullable=False),                           # physical | virtual
    Column("serial", EncryptedText, nullable=False, default=""),
    Column("hostname", EncryptedText, nullable=False, default=""),
    Column("domain", EncryptedText, nullable=False, default=""),
    Column("ip", EncryptedText, nullable=False, default=""),
    Column("parent_asset_id", Integer, ForeignKey("assets.id"), nullable=True),   # VM → 올라간 물리 장비
    Column("host_id", String(128), nullable=True, unique=True),
    Column("note", EncryptedText, nullable=False, default=""),
    Column("primary_owner", EncryptedText, nullable=False, default=""),
    Column("secondary_owner", EncryptedText, nullable=False, default=""),
    Column("created_at", _TS, nullable=False),
    Column("updated_at", _TS, nullable=False),
    Column("revision", Integer, nullable=False, server_default="1"),
    sqlite_autoincrement=True,  # 위의 reports 와 같은 까닭이다
)
Index("ix_assets_parent", assets.c.parent_asset_id)

# 컨테이너: 호스트별 현재 상태(전체 교체). 이미지 단위 변경은 change_events 에 남는다. 라벨·환경변수는 저장하지 않는다.
host_containers = Table(
    "host_containers", metadata,
    Column("host_id", String(128), ForeignKey("hosts.host_id"), nullable=False),
    Column("container_id", String(64), nullable=False),
    Column("runtime", String(32), nullable=False, default=""),
    Column("name", String(255), nullable=False, default=""),
    Column("image", String(512), nullable=False, default=""),
    Column("image_id", String(80), nullable=False, default=""),
    Column("image_digest", String(80), nullable=False, default=""),
    Column("state", String(16), nullable=False, default="unknown"),
    Column("created_at", _TS, nullable=False, default=""),
    Column("pod", String(255), nullable=False, default=""),
    Column("namespace", String(255), nullable=False, default=""),
    PrimaryKeyConstraint("host_id", "container_id"),
)
Index("ix_containers_image", host_containers.c.image)

# 이 호스트가 쿠버네티스 노드일 때의 식별 정보. cluster_id = 클러스터 CA 인증서 해시(비어 있으면 '클러스터 미확인').
host_k8s = Table(
    "host_k8s", metadata,
    Column("host_id", String(128), ForeignKey("hosts.host_id"), primary_key=True),
    Column("cluster_id", EncryptedText, nullable=False, default=""),
    Column("api_server", EncryptedText, nullable=False, default=""),
    Column("version", String(64), nullable=False, default=""),
    Column("runtime", String(32), nullable=False, default=""),
    Column("updated_at", _TS, nullable=False),
)


# 사용자 비밀번호는 단방향 해시, 발급 JWT 는 원문 없이 SHA-256 과 회수 상태만 보관한다.
auth_guard = Table("auth_guard", metadata, Column("id", Integer, primary_key=True), Column("revision", Integer, nullable=False))
users = Table("users", metadata,
    Column("id", String(32), primary_key=True), Column("username", String(64), nullable=False, unique=True),
    Column("password_hash", Text, nullable=False), Column("role", String(16), nullable=False),
    Column("active", Boolean, nullable=False), Column("generation", Integer, nullable=False),
    Column("must_change_password", Boolean, nullable=False, default=False),  # 관리자가 정해 준 비밀번호를 아직 바꾸지 않았다
    Column("previous_password_hash", Text),  # 본인이 바로 전에 쓰던 비밀번호
    Column("mfa_secret", Text),              # 인증 앱과 나눈 비밀(암호문). mfa_enabled_at 이 비어 있으면 등록하는 중이다
    Column("mfa_enabled_at", _TS),
    Column("mfa_last_step", Integer, nullable=False, default=0),  # 마지막으로 쓴 코드의 시각 단계. 그때까지의 코드는 다시 받지 않는다
    Column("mfa_recovery_codes", Text, nullable=False, default="[]"),  # 남은 복구 코드의 해시(JSON 목록)
    Column("created_at", _TS, nullable=False))
access_tokens = Table("access_tokens", metadata,
    Column("id", String(32), primary_key=True), Column("token_hash", String(64), nullable=False, unique=True),
    Column("user_id", String(32), ForeignKey("users.id"), nullable=True),
    Column("host_id", String(128), nullable=True),  # 최초 수집 전에도 등록할 수 있다.
    Column("generation", Integer, nullable=False), Column("name", EncryptedText, nullable=False),  # 로그인(session)이면 브라우저 이름
    Column("role", String(16), nullable=False), Column("kind", String(16), nullable=False),
    Column("address", EncryptedText, nullable=False, default=""),  # 로그인한 곳. API 토큰은 빈 값
    Column("created_at", _TS, nullable=False),
    Column("expires_at", Integer),  # NULL = 만료 없음(한 호스트에 고정된 수집 토큰만)
    Column("revoked_at", _TS),  # NULL = 회수하지 않음
    Column("enrolled", Boolean, nullable=False, default=False),  # 에이전트가 등록 토큰으로 바꿔 받았다
    Column("enrolled_with", String(32)),  # 그 등록 토큰의 번호. env = 환경변수의 토큰, NULL = 등록으로 받지 않았거나 기록하기 전
    Column("last_used_at", _TS),
    Column("key_id", String(16)))  # 서명한 키(accounts.keys). NULL = 기록하기 전에 발급하고 그 뒤로 쓰지 않은 토큰
Index("ix_access_tokens_host", access_tokens.c.host_id)
# 비밀번호 확인에 실패한 횟수. key 는 세는 단위(주소, 사용자와 주소 …)의 해시, subject 는 사용자 ID 의 해시(사용자와 무관하면 빈 값)다.
login_attempts = Table("login_attempts", metadata,
    Column("key", String(64), primary_key=True), Column("subject", String(64), nullable=False, default=""),
    Column("started_at", Integer, nullable=False), Column("count", Integer, nullable=False))
Index("ix_login_attempts_started", login_attempts.c.started_at)
Index("ix_login_attempts_subject", login_attempts.c.subject)

# 관리자가 지정한 업무용 분류가 자동 수집된 패키지 유형보다 우선한다.
software_preapprovals = Table("software_preapprovals", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("source", String(64), nullable=False), Column("name", String(512), nullable=False),
    Column("arch", String(32), nullable=False), Column("version", String(256), nullable=False),
    Column("registered_by", String(32), ForeignKey("users.id"), nullable=False),
    Column("registered_at", _TS, nullable=False),
    Column("revoked_by", String(32), ForeignKey("users.id")), Column("revoked_at", _TS),
)
Index("uq_active_software_preapproval", software_preapprovals.c.source, software_preapprovals.c.name,
      software_preapprovals.c.arch, software_preapprovals.c.version, unique=True,
      sqlite_where=software_preapprovals.c.revoked_at.is_(None),
      postgresql_where=software_preapprovals.c.revoked_at.is_(None))

software_version_policies = Table("software_version_policies", metadata,
    Column("source", String(64), nullable=False), Column("name", String(512), nullable=False),
    Column("arch", String(32), nullable=False),
    Column("minimum_versions", Text, nullable=False), Column("blocked_versions", Text, nullable=False),
    Column("updated_by", String(32), ForeignKey("users.id"), nullable=False),
    Column("updated_at", _TS, nullable=False), Column("revision", Integer, nullable=False),
    PrimaryKeyConstraint("source", "name", "arch"),
)

software_classifications = Table("software_classifications", metadata,
    Column("source", String(64), nullable=False), Column("name", String(512), nullable=False),
    Column("arch", String(32), nullable=False), Column("category", String(32), nullable=False),
    Column("product_name", String(512), nullable=False, default=""),
    Column("publisher", String(255), nullable=False, default=""),
    Column("evidence", EncryptedText, nullable=False), Column("updated_by", String(32), ForeignKey("users.id"), nullable=False),
    Column("updated_at", _TS, nullable=False), Column("revision", Integer, nullable=False, default=1),
    PrimaryKeyConstraint("source", "name", "arch"),
)
software_classification_events = Table("software_classification_events", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("source", String(64), nullable=False), Column("name", String(512), nullable=False),
    Column("arch", String(32), nullable=False), Column("old_category", String(32), nullable=True),
    Column("new_category", String(32), nullable=False), Column("evidence", EncryptedText, nullable=False),
    Column("changed_by", String(32), ForeignKey("users.id"), nullable=False), Column("changed_at", _TS, nullable=False),
)
Index("ix_software_class_events", software_classification_events.c.source,
      software_classification_events.c.name, software_classification_events.c.arch, software_classification_events.c.id)

# 지운 호스트의 이름. 신청·승인 이력은 호스트보다 오래 남으므로 이력 화면이 이 이름을 보여 준다.
deleted_hosts = Table("deleted_hosts", metadata,
    Column("host_id", String(128), primary_key=True), Column("hostname", String(255), nullable=False),
    Column("deleted_at", _TS, nullable=False),
)

# 요청 역할은 관리자가 직접 사용자에게 부여한다. 각 사용자의 요청 가능 호스트도 별도로 지정한다.
software_request_host_scopes = Table("software_request_host_scopes", metadata,
    Column("user_id", String(32), ForeignKey("users.id"), nullable=False),
    Column("host_id", String(128), ForeignKey("hosts.host_id"), nullable=False),
    Column("granted_by", String(32), ForeignKey("users.id"), nullable=False), Column("granted_at", _TS, nullable=False),
    PrimaryKeyConstraint("user_id", "host_id"),
)
Index("ix_software_request_scopes_host", software_request_host_scopes.c.host_id)
software_request_scope_events = Table("software_request_scope_events", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("user_id", String(32), ForeignKey("users.id"), nullable=False),
    Column("actor_id", String(32), ForeignKey("users.id"), nullable=True),  # 서버를 지워 할당이 끝났으면 NULL
    Column("old_host_ids", EncryptedText, nullable=False), Column("new_host_ids", EncryptedText, nullable=False),
    Column("occurred_at", _TS, nullable=False),
)
Index("ix_software_request_scope_events", software_request_scope_events.c.user_id,
      software_request_scope_events.c.id)
software_requests = Table("software_requests", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("requester_id", String(32), ForeignKey("users.id"), nullable=False),
    Column("source", String(64), nullable=False), Column("name", String(512), nullable=False),
    Column("arch", String(32), nullable=False), Column("product_name", String(512), nullable=False),
    Column("version", String(256), nullable=False), Column("purpose", EncryptedText, nullable=False),
    Column("status", String(32), nullable=False), Column("assignee_id", String(32), ForeignKey("users.id"), nullable=True),
    Column("due_at", _TS, nullable=True), Column("approval_until", _TS, nullable=True),
    Column("decision_reason", EncryptedText, nullable=False, default=""),
    Column("revision", Integer, nullable=False, default=1),
    Column("created_at", _TS, nullable=False), Column("updated_at", _TS, nullable=False),
)
Index("ix_software_requests_status", software_requests.c.status, software_requests.c.due_at)
Index("ix_software_requests_owner", software_requests.c.requester_id, software_requests.c.created_at)
# 묶음은 서버 한 대에 대해 함께 낸 신청이다. 신청은 저마다 서버 하나를 가리키고 반드시 묶음 하나에 들어간다.
software_request_batches = Table("software_request_batches", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("requester_id", String(32), ForeignKey("users.id"), nullable=False),
    Column("host_id", String(128), nullable=False),
    Column("purpose", EncryptedText, nullable=False),
    Column("created_at", _TS, nullable=False),
)
Index("ix_software_request_batches_owner", software_request_batches.c.requester_id,
      software_request_batches.c.created_at)
software_request_hosts = Table("software_request_hosts", metadata,
    Column("request_id", Integer, ForeignKey("software_requests.id"), nullable=False),
    Column("host_id", String(128), nullable=False),  # 호스트를 지워도 이력은 남는다(hosts 를 참조하지 않는다)
    PrimaryKeyConstraint("request_id", "host_id"),
)
Index("ix_software_request_hosts_host", software_request_hosts.c.host_id)
software_request_events = Table("software_request_events", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("request_id", Integer, ForeignKey("software_requests.id"), nullable=False),
    Column("actor_id", String(32), ForeignKey("users.id"), nullable=True),  # NULL = 서버가 스스로 바꿈(호스트 삭제 등)
    Column("action", String(32), nullable=False), Column("from_status", String(32), nullable=True),
    Column("to_status", String(32), nullable=False), Column("reason", EncryptedText, nullable=False, default=""),
    Column("detail", EncryptedText, nullable=False, default="{}"), Column("revision", Integer, nullable=False),
    Column("occurred_at", _TS, nullable=False),
)
Index("ix_software_request_events", software_request_events.c.request_id, software_request_events.c.id)
software_request_batch_items = Table("software_request_batch_items", metadata,
    Column("batch_id", Integer, ForeignKey("software_request_batches.id"), nullable=False),
    Column("request_id", Integer, ForeignKey("software_requests.id"), nullable=False),
    Column("item_order", Integer, nullable=False),
    PrimaryKeyConstraint("batch_id", "request_id"),
    UniqueConstraint("request_id", name="uq_software_request_batch_item_request"),
)
Index("ix_software_request_batch_items_order", software_request_batch_items.c.batch_id,
      software_request_batch_items.c.item_order)
software_approvals = Table("software_approvals", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("request_id", Integer, ForeignKey("software_requests.id"), nullable=False),
    Column("source", String(64), nullable=False), Column("name", String(512), nullable=False),
    Column("arch", String(32), nullable=False), Column("version", String(256), nullable=False),
    Column("host_id", String(128), nullable=False),
    Column("state", String(16), nullable=False), Column("valid_from", _TS, nullable=False),
    Column("valid_until", _TS, nullable=True), Column("decided_by", String(32), ForeignKey("users.id"), nullable=False),
    Column("reason", EncryptedText, nullable=False), Column("ended_at", _TS, nullable=True),
    Column("end_reason", EncryptedText, nullable=False, default=""),
)
Index("ix_software_approval_scope", software_approvals.c.source, software_approvals.c.name,
      software_approvals.c.arch, software_approvals.c.version, software_approvals.c.host_id, software_approvals.c.state)
Index("ix_software_approvals_host", software_approvals.c.host_id, software_approvals.c.source, software_approvals.c.name, software_approvals.c.arch)

# 취약점 원자료, CISA KEV 기준일, 신선도 상태, 제품별 판정을 인벤토리와 분리해 보관한다. cve_id 에는 CVE 가 없는 공지의 번호도 들어간다.
vulnerability_cves = Table("vulnerability_cves", metadata,
    Column("cve_id", String(32), primary_key=True), Column("description", Text, nullable=False, default=""),
    Column("published_at", _TS, nullable=True), Column("modified_at", _TS, nullable=True),
    Column("cvss_score", String(16), nullable=True), Column("cvss_severity", String(24), nullable=True),
    Column("cvss_source", String(128), nullable=False, default=""),  # nvd 또는 점수를 빌려 온 공지 번호
    Column("cvss_metrics", Text, nullable=False, default="{}"), Column("nvd_status", String(32), nullable=False, default=""),
    Column("references", Text, nullable=False, default="[]"),
    Column("configurations", Text, nullable=False, default="[]"), Column("nvd_fetched_at", _TS, nullable=True),
    Column("malicious", Boolean, nullable=False, default=False),  # 취약한 것이 아니라 공격용으로 올린 패키지
)
kev_entries = Table("kev_entries", metadata,
    Column("cve_id", String(32), ForeignKey("vulnerability_cves.cve_id"), primary_key=True),
    Column("vendor", String(255), nullable=False), Column("product", String(512), nullable=False),
    Column("vulnerability_name", String(512), nullable=False), Column("date_added", String(10), nullable=False),
    Column("due_date", String(10), nullable=False), Column("ransomware_use", String(16), nullable=False),
    Column("required_action", Text, nullable=False), Column("notes", Text, nullable=False, default=""),
    Column("catalog_version", String(32), nullable=False), Column("fetched_at", _TS, nullable=False),
)
# 받은 OSV 공지. 목록 조회가 준 수정 시각이 달라진 공지만 다시 받으려고 둔다. 큰 글은 뒤에 두어 번호만 훑을 때 읽지 않게 한다.
osv_advisories = Table("osv_advisories", metadata,
    Column("id", String(128), primary_key=True), Column("modified", String(64), nullable=False),
    Column("withdrawn", _TS, nullable=True), Column("published", _TS, nullable=True),
    Column("aliases", Text, nullable=False), Column("upstream", Text, nullable=False),
    Column("severity", Text, nullable=False), Column("severity_label", String(32), nullable=False),
    Column("fetched_at", _TS, nullable=False), Column("summary", Text, nullable=False), Column("links", Text, nullable=False),
    Column("module", Text, nullable=False, default="{}"),  # rpm 모듈의 스트림과 고친 버전. 모듈의 공지가 아니면 비어 있다
)
vulnerability_feed_status = Table("vulnerability_feed_status", metadata,
    Column("source", String(16), primary_key=True), Column("state", String(16), nullable=False),
    Column("last_success_at", _TS, nullable=True), Column("last_attempt_at", _TS, nullable=True),
    Column("last_error", EncryptedText, nullable=False, default=""), Column("data_version", Text, nullable=False, default=""),
    Column("records", Integer, nullable=False, default=0),
)
# 설치된 제품 버전마다 피드에 물은 기록. 행이 없으면 아직 묻지 않은 버전이다. 같은 답을 받은 버전들은 finding_set 하나를 함께 쓴다.
vulnerability_lookups = Table("vulnerability_lookups", metadata,
    Column("source", String(64), nullable=False), Column("name", String(512), nullable=False),
    Column("version", String(256), nullable=False), Column("ecosystem", String(96), nullable=False),
    Column("origin", String(96), nullable=False, default=""),  # 같은 버전이라도 판정이 갈리는 점(impact.origin)
    Column("match_source", String(16), nullable=False),
    Column("finding_set", Integer, nullable=True),
    Column("otherwise", String(24), nullable=False),  # 걸리지 않은 취약점의 판정. 답을 다 받지 못했으면 '일치 없음'이 아니다
    Column("checked_at", _TS, nullable=False),
    PrimaryKeyConstraint("source", "name", "version", "ecosystem", "origin"),
)
Index("ix_vulnerability_lookups_set", vulnerability_lookups.c.finding_set)
vulnerability_findings = Table("vulnerability_findings", metadata,
    Column("finding_set", Integer, nullable=False),
    Column("cve_id", String(32), ForeignKey("vulnerability_cves.cve_id"), nullable=False),
    Column("status", String(24), nullable=False), Column("grounds", Text, nullable=False),
    PrimaryKeyConstraint("finding_set", "cve_id"),
)
Index("ix_vulnerability_findings_cve", vulnerability_findings.c.cve_id)
# 사람의 판정(match_source=manual)과, 피드의 판정에 사람이 붙인 근거 문구(match_source=피드 이름).
vulnerability_product_matches = Table("vulnerability_product_matches", metadata,
    Column("cve_id", String(32), ForeignKey("vulnerability_cves.cve_id"), nullable=False),
    Column("source", String(64), nullable=False), Column("name", String(512), nullable=False),
    Column("arch", String(32), nullable=False), Column("status", String(24), nullable=False),
    Column("evidence", EncryptedText, nullable=False), Column("conditions", EncryptedText, nullable=False, default=""),
    Column("match_source", String(16), nullable=False, default="manual"),
    Column("updated_by", String(32), ForeignKey("users.id"), nullable=True),
    Column("updated_at", _TS, nullable=False),
    Column("revision", Integer, nullable=False, default=1),
    PrimaryKeyConstraint("cve_id", "source", "name", "arch"),
)
vulnerability_match_events = Table("vulnerability_match_events", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True), Column("cve_id", String(32), nullable=False),
    Column("source", String(64), nullable=False), Column("name", String(512), nullable=False), Column("arch", String(32), nullable=False),
    Column("old_status", String(24), nullable=True), Column("new_status", String(24), nullable=False),
    Column("evidence", EncryptedText, nullable=False), Column("changed_by", String(32), ForeignKey("users.id"), nullable=True),
    Column("changed_at", _TS, nullable=False),
)
vulnerability_match_versions = Table("vulnerability_match_versions", metadata,
    Column("cve_id", String(32), nullable=False), Column("source", String(64), nullable=False),
    Column("name", String(512), nullable=False), Column("arch", String(32), nullable=False),
    Column("version", String(256), nullable=False), Column("status", String(24), nullable=False, default="affected_confirmed"),
    PrimaryKeyConstraint("cve_id", "source", "name", "arch", "version"),
)

# 서버 작업(피드 동기화·정리)의 마지막 실행. 행 하나가 실행 권리를 겸한다: state=running 이고 신호가 살아 있으면 다른 실행을 막는다.
job_runs = Table("job_runs", metadata,
    Column("name", String(64), primary_key=True), Column("state", String(16), nullable=False),
    Column("owner", String(32), nullable=False), Column("actor_name", String(200), nullable=False),
    Column("started_at", _TS, nullable=False), Column("heartbeat_at", _TS, nullable=False),
    Column("finished_at", _TS, nullable=True), Column("last_success_at", _TS, nullable=True),
    Column("detail", EncryptedText, nullable=False, default="{}"), Column("error", EncryptedText, nullable=False, default=""),
    Column("failures", Integer, nullable=False, default=0),  # 마지막으로 성공한 뒤 끝까지 하지 못한 실행의 수
)

# 관리 변경의 감사 기록. 다른 테이블을 참조하지 않는다(사용자·호스트를 지워도 남아야 한다).
audit_log = Table(
    "audit_log", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("occurred_at", _TS, nullable=False),
    Column("actor_kind", String(16), nullable=False),
    Column("actor_id", String(64), nullable=True),
    Column("actor_name", String(200), nullable=False),
    Column("address", EncryptedText, nullable=False),
    Column("action", String(64), nullable=False),
    Column("target_type", String(32), nullable=False),
    Column("target_id", String(512), nullable=False),
    Column("detail", EncryptedText, nullable=False),
)
Index("ix_audit_log_target", audit_log.c.target_type, audit_log.c.target_id)
