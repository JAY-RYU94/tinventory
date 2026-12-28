-- 스키마 버전 기록이 없던 첫 배포 구조(커밋 0cdd42d). 이 파일은 고치지 않는다: 기존 DB 를 올리는 시험의 출발점이다.

CREATE TABLE app_settings (
  "key" VARCHAR(64) NOT NULL,
  value TEXT NOT NULL,
  updated_at VARCHAR(32) NOT NULL,
  PRIMARY KEY ("key")
);

CREATE TABLE assets (
  id INTEGER NOT NULL,
  asset_no VARCHAR(64) NOT NULL,
  asset_no_key VARCHAR(64) NOT NULL,
  kind VARCHAR(16) NOT NULL,
  serial VARCHAR(128) NOT NULL,
  hostname VARCHAR(255) NOT NULL,
  domain VARCHAR(255) NOT NULL,
  ip VARCHAR(45) NOT NULL,
  parent_asset_id INTEGER,
  host_id VARCHAR(128),
  note VARCHAR(500) NOT NULL,
  primary_owner VARCHAR(128) DEFAULT '' NOT NULL,
  secondary_owner VARCHAR(128) DEFAULT '' NOT NULL,
  created_at VARCHAR(32) NOT NULL,
  updated_at VARCHAR(32) NOT NULL,
  revision INTEGER DEFAULT '1' NOT NULL,
  PRIMARY KEY (id),
  UNIQUE (asset_no_key),
  FOREIGN KEY(parent_asset_id) REFERENCES assets (id),
  UNIQUE (host_id)
);

CREATE INDEX ix_assets_parent ON assets (parent_asset_id);

CREATE TABLE auth_guard (
  id INTEGER NOT NULL,
  revision INTEGER NOT NULL,
  PRIMARY KEY (id)
);

CREATE TABLE hosts (
  host_id VARCHAR(128) NOT NULL,
  hostname VARCHAR(255) NOT NULL,
  os_family VARCHAR(32) NOT NULL,
  os_name VARCHAR(255) NOT NULL,
  os_version VARCHAR(64) NOT NULL,
  agent_version VARCHAR(32) NOT NULL,
  first_seen VARCHAR(32) NOT NULL,
  last_seen VARCHAR(32) NOT NULL,
  last_snapshot_at VARCHAR(32) NOT NULL,
  last_errors TEXT NOT NULL,
  PRIMARY KEY (host_id)
);

CREATE TABLE login_attempts (
  "key" VARCHAR(64) NOT NULL,
  started_at INTEGER NOT NULL,
  count INTEGER NOT NULL,
  PRIMARY KEY ("key")
);

CREATE TABLE reports (
  id INTEGER NOT NULL,
  created_at VARCHAR(32) NOT NULL,
  model VARCHAR(128) NOT NULL,
  markdown TEXT NOT NULL,
  facts TEXT NOT NULL,
  prompt_tokens INTEGER,
  completion_tokens INTEGER,
  PRIMARY KEY (id)
);

CREATE INDEX ix_reports_created ON reports (created_at);

CREATE TABLE users (
  id VARCHAR(32) NOT NULL,
  username VARCHAR(64) NOT NULL,
  password_hash TEXT NOT NULL,
  role VARCHAR(16) NOT NULL,
  active BOOLEAN NOT NULL,
  generation INTEGER NOT NULL,
  failed_logins INTEGER NOT NULL,
  locked_until INTEGER NOT NULL,
  created_at VARCHAR(32) NOT NULL,
  PRIMARY KEY (id),
  UNIQUE (username)
);

CREATE TABLE vulnerability_cves (
  cve_id VARCHAR(32) NOT NULL,
  description TEXT NOT NULL,
  published_at VARCHAR(32),
  modified_at VARCHAR(32),
  cvss_score VARCHAR(16),
  cvss_severity VARCHAR(24),
  cvss_metrics TEXT NOT NULL,
  nvd_status VARCHAR(32) NOT NULL,
  "references" TEXT NOT NULL,
  configurations TEXT NOT NULL,
  nvd_fetched_at VARCHAR(32),
  PRIMARY KEY (cve_id)
);

CREATE TABLE vulnerability_feed_status (
  source VARCHAR(16) NOT NULL,
  state VARCHAR(16) NOT NULL,
  last_success_at VARCHAR(32),
  last_attempt_at VARCHAR(32),
  last_error VARCHAR(500) NOT NULL,
  data_version TEXT NOT NULL,
  records INTEGER NOT NULL,
  PRIMARY KEY (source)
);

CREATE TABLE vulnerability_match_versions (
  cve_id VARCHAR(32) NOT NULL,
  source VARCHAR(64) NOT NULL,
  name VARCHAR(512) NOT NULL,
  arch VARCHAR(32) NOT NULL,
  version VARCHAR(256) NOT NULL,
  status VARCHAR(24) NOT NULL,
  PRIMARY KEY (cve_id, source, name, arch, version)
);

CREATE TABLE access_tokens (
  id VARCHAR(32) NOT NULL,
  token_hash VARCHAR(64) NOT NULL,
  user_id VARCHAR(32),
  host_id VARCHAR(128),
  generation INTEGER NOT NULL,
  name VARCHAR(100) NOT NULL,
  role VARCHAR(16) NOT NULL,
  kind VARCHAR(16) NOT NULL,
  created_at VARCHAR(32) NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked BOOLEAN NOT NULL,
  PRIMARY KEY (id),
  UNIQUE (token_hash),
  FOREIGN KEY(user_id) REFERENCES users (id)
);

CREATE TABLE host_addresses (
  host_id VARCHAR(128) NOT NULL,
  interface VARCHAR(64) NOT NULL,
  address VARCHAR(64) NOT NULL,
  ip VARCHAR(45) NOT NULL,
  family INTEGER NOT NULL,
  PRIMARY KEY (host_id, interface, address),
  FOREIGN KEY(host_id) REFERENCES hosts (host_id)
);

CREATE INDEX ix_addresses_ip ON host_addresses (ip);

CREATE TABLE host_containers (
  host_id VARCHAR(128) NOT NULL,
  container_id VARCHAR(64) NOT NULL,
  runtime VARCHAR(32) NOT NULL,
  name VARCHAR(255) NOT NULL,
  image VARCHAR(512) NOT NULL,
  image_id VARCHAR(80) NOT NULL,
  image_digest VARCHAR(80) NOT NULL,
  state VARCHAR(16) NOT NULL,
  created_at VARCHAR(32) NOT NULL,
  pod VARCHAR(255) NOT NULL,
  namespace VARCHAR(255) NOT NULL,
  PRIMARY KEY (host_id, container_id),
  FOREIGN KEY(host_id) REFERENCES hosts (host_id)
);

CREATE INDEX ix_containers_image ON host_containers (image);

CREATE TABLE host_hardware (
  host_id VARCHAR(128) NOT NULL,
  kind VARCHAR(16) NOT NULL,
  virt VARCHAR(64) NOT NULL,
  vendor VARCHAR(255) NOT NULL,
  model VARCHAR(255) NOT NULL,
  serial VARCHAR(128) NOT NULL,
  fqdn VARCHAR(255) NOT NULL,
  domain VARCHAR(255) NOT NULL,
  updated_at VARCHAR(32) NOT NULL,
  PRIMARY KEY (host_id),
  FOREIGN KEY(host_id) REFERENCES hosts (host_id)
);

CREATE TABLE host_interfaces (
  host_id VARCHAR(128) NOT NULL,
  name VARCHAR(64) NOT NULL,
  mac VARCHAR(17) NOT NULL,
  state VARCHAR(16) NOT NULL,
  PRIMARY KEY (host_id, name),
  FOREIGN KEY(host_id) REFERENCES hosts (host_id)
);

CREATE TABLE host_k8s (
  host_id VARCHAR(128) NOT NULL,
  cluster_id VARCHAR(64) NOT NULL,
  api_server VARCHAR(255) NOT NULL,
  version VARCHAR(64) NOT NULL,
  runtime VARCHAR(32) NOT NULL,
  updated_at VARCHAR(32) NOT NULL,
  PRIMARY KEY (host_id),
  FOREIGN KEY(host_id) REFERENCES hosts (host_id)
);

CREATE INDEX ix_host_k8s_cluster ON host_k8s (cluster_id);

CREATE TABLE host_kernel_state (
  host_id VARCHAR(128) NOT NULL,
  running VARCHAR(128) NOT NULL,
  latest_installed VARCHAR(128) NOT NULL,
  reboot_required BOOLEAN NOT NULL,
  updated_at VARCHAR(32) NOT NULL,
  PRIMARY KEY (host_id),
  FOREIGN KEY(host_id) REFERENCES hosts (host_id)
);

CREATE INDEX ix_kernel_state_running ON host_kernel_state (running);

CREATE TABLE host_kernels (
  host_id VARCHAR(128) NOT NULL,
  version VARCHAR(128) NOT NULL,
  is_running BOOLEAN NOT NULL,
  PRIMARY KEY (host_id, version),
  FOREIGN KEY(host_id) REFERENCES hosts (host_id)
);

CREATE TABLE host_ports (
  host_id VARCHAR(128) NOT NULL,
  proto VARCHAR(8) NOT NULL,
  port INTEGER NOT NULL,
  bind VARCHAR(64) NOT NULL,
  PRIMARY KEY (host_id, proto, port, bind),
  FOREIGN KEY(host_id) REFERENCES hosts (host_id)
);

CREATE INDEX ix_ports_port ON host_ports (port);

CREATE TABLE host_source_freshness (
  host_id VARCHAR(128) NOT NULL,
  source VARCHAR(64) NOT NULL,
  last_success_at VARCHAR(32),
  last_attempt_at VARCHAR(32) NOT NULL,
  state VARCHAR(16) NOT NULL,
  last_error TEXT NOT NULL,
  PRIMARY KEY (host_id, source),
  FOREIGN KEY(host_id) REFERENCES hosts (host_id)
);

CREATE TABLE host_sources (
  host_id VARCHAR(128) NOT NULL,
  source VARCHAR(64) NOT NULL,
  first_synced_at VARCHAR(32) NOT NULL,
  PRIMARY KEY (host_id, source),
  FOREIGN KEY(host_id) REFERENCES hosts (host_id)
);

CREATE TABLE host_tags (
  host_id VARCHAR(128) NOT NULL,
  "key" VARCHAR(64) NOT NULL,
  value VARCHAR(255) NOT NULL,
  PRIMARY KEY (host_id, "key"),
  FOREIGN KEY(host_id) REFERENCES hosts (host_id)
);

CREATE TABLE installed_packages (
  host_id VARCHAR(128) NOT NULL,
  source VARCHAR(64) NOT NULL,
  name VARCHAR(512) NOT NULL,
  arch VARCHAR(32) NOT NULL,
  version VARCHAR(256) NOT NULL,
  source_name VARCHAR(512) NOT NULL,
  source_version VARCHAR(256) NOT NULL,
  package_type VARCHAR(24) NOT NULL,
  dependency_scope VARCHAR(24) NOT NULL,
  PRIMARY KEY (host_id, source, name, arch, version),
  FOREIGN KEY(host_id) REFERENCES hosts (host_id)
);

CREATE INDEX ix_packages_name_version ON installed_packages (name, version);

CREATE TABLE kev_entries (
  cve_id VARCHAR(32) NOT NULL,
  vendor VARCHAR(255) NOT NULL,
  product VARCHAR(512) NOT NULL,
  vulnerability_name VARCHAR(512) NOT NULL,
  date_added VARCHAR(10) NOT NULL,
  due_date VARCHAR(10) NOT NULL,
  ransomware_use VARCHAR(16) NOT NULL,
  required_action TEXT NOT NULL,
  notes TEXT NOT NULL,
  catalog_version VARCHAR(32) NOT NULL,
  fetched_at VARCHAR(32) NOT NULL,
  PRIMARY KEY (cve_id),
  FOREIGN KEY(cve_id) REFERENCES vulnerability_cves (cve_id)
);

CREATE TABLE snapshots (
  id INTEGER NOT NULL,
  host_id VARCHAR(128) NOT NULL,
  collected_at VARCHAR(32) NOT NULL,
  received_at VARCHAR(32) NOT NULL,
  collected TEXT NOT NULL,
  errors TEXT NOT NULL,
  PRIMARY KEY (id),
  CONSTRAINT uq_snapshot_host_collected_at UNIQUE (host_id, collected_at),
  FOREIGN KEY(host_id) REFERENCES hosts (host_id)
);

CREATE TABLE software_classification_events (
  id INTEGER NOT NULL,
  source VARCHAR(64) NOT NULL,
  name VARCHAR(512) NOT NULL,
  arch VARCHAR(32) NOT NULL,
  old_category VARCHAR(32),
  new_category VARCHAR(32) NOT NULL,
  evidence VARCHAR(1000) NOT NULL,
  changed_by VARCHAR(32) NOT NULL,
  changed_at VARCHAR(32) NOT NULL,
  PRIMARY KEY (id),
  FOREIGN KEY(changed_by) REFERENCES users (id)
);

CREATE INDEX ix_software_class_events ON software_classification_events (source, name, arch, id);

CREATE TABLE software_classifications (
  source VARCHAR(64) NOT NULL,
  name VARCHAR(512) NOT NULL,
  arch VARCHAR(32) NOT NULL,
  category VARCHAR(32) NOT NULL,
  product_name VARCHAR(512) NOT NULL,
  publisher VARCHAR(255) NOT NULL,
  evidence VARCHAR(1000) NOT NULL,
  updated_by VARCHAR(32) NOT NULL,
  updated_at VARCHAR(32) NOT NULL,
  revision INTEGER NOT NULL,
  PRIMARY KEY (source, name, arch),
  FOREIGN KEY(updated_by) REFERENCES users (id)
);

CREATE TABLE software_preapprovals (
  id INTEGER NOT NULL,
  source VARCHAR(64) NOT NULL,
  name VARCHAR(512) NOT NULL,
  arch VARCHAR(32) NOT NULL,
  version VARCHAR(256) NOT NULL,
  registered_by VARCHAR(32) NOT NULL,
  registered_at VARCHAR(32) NOT NULL,
  revoked_by VARCHAR(32),
  revoked_at VARCHAR(32),
  PRIMARY KEY (id),
  FOREIGN KEY(registered_by) REFERENCES users (id),
  FOREIGN KEY(revoked_by) REFERENCES users (id)
);

CREATE UNIQUE INDEX uq_active_software_preapproval ON software_preapprovals (source, name, arch, version) WHERE revoked_at IS NULL;

CREATE TABLE software_request_batches (
  id INTEGER NOT NULL,
  requester_id VARCHAR(32) NOT NULL,
  host_id VARCHAR(128) NOT NULL,
  purpose VARCHAR(2000) NOT NULL,
  created_at VARCHAR(32) NOT NULL,
  PRIMARY KEY (id),
  FOREIGN KEY(requester_id) REFERENCES users (id)
);

CREATE INDEX ix_software_request_batches_owner ON software_request_batches (requester_id, created_at);

CREATE TABLE software_request_host_scopes (
  user_id VARCHAR(32) NOT NULL,
  host_id VARCHAR(128) NOT NULL,
  granted_by VARCHAR(32) NOT NULL,
  granted_at VARCHAR(32) NOT NULL,
  PRIMARY KEY (user_id, host_id),
  FOREIGN KEY(user_id) REFERENCES users (id),
  FOREIGN KEY(host_id) REFERENCES hosts (host_id),
  FOREIGN KEY(granted_by) REFERENCES users (id)
);

CREATE TABLE software_request_scope_events (
  id INTEGER NOT NULL,
  user_id VARCHAR(32) NOT NULL,
  actor_id VARCHAR(32) NOT NULL,
  old_host_ids TEXT NOT NULL,
  new_host_ids TEXT NOT NULL,
  occurred_at VARCHAR(32) NOT NULL,
  PRIMARY KEY (id),
  FOREIGN KEY(user_id) REFERENCES users (id),
  FOREIGN KEY(actor_id) REFERENCES users (id)
);

CREATE INDEX ix_software_request_scope_events ON software_request_scope_events (user_id, id);

CREATE TABLE software_requests (
  id INTEGER NOT NULL,
  requester_id VARCHAR(32) NOT NULL,
  source VARCHAR(64) NOT NULL,
  name VARCHAR(512) NOT NULL,
  arch VARCHAR(32) NOT NULL,
  product_name VARCHAR(512) NOT NULL,
  version VARCHAR(256) NOT NULL,
  purpose VARCHAR(2000) NOT NULL,
  status VARCHAR(32) NOT NULL,
  assignee_id VARCHAR(32),
  due_at VARCHAR(32),
  approval_until VARCHAR(32),
  decision_reason VARCHAR(2000) NOT NULL,
  revision INTEGER NOT NULL,
  created_at VARCHAR(32) NOT NULL,
  updated_at VARCHAR(32) NOT NULL,
  PRIMARY KEY (id),
  FOREIGN KEY(requester_id) REFERENCES users (id),
  FOREIGN KEY(assignee_id) REFERENCES users (id)
);

CREATE INDEX ix_software_requests_owner ON software_requests (requester_id, created_at);

CREATE INDEX ix_software_requests_status ON software_requests (status, due_at);

CREATE TABLE vulnerability_match_events (
  id INTEGER NOT NULL,
  cve_id VARCHAR(32) NOT NULL,
  source VARCHAR(64) NOT NULL,
  name VARCHAR(512) NOT NULL,
  arch VARCHAR(32) NOT NULL,
  old_status VARCHAR(24),
  new_status VARCHAR(24) NOT NULL,
  evidence VARCHAR(2000) NOT NULL,
  changed_by VARCHAR(32) NOT NULL,
  changed_at VARCHAR(32) NOT NULL,
  PRIMARY KEY (id),
  FOREIGN KEY(changed_by) REFERENCES users (id)
);

CREATE TABLE vulnerability_product_matches (
  cve_id VARCHAR(32) NOT NULL,
  source VARCHAR(64) NOT NULL,
  name VARCHAR(512) NOT NULL,
  arch VARCHAR(32) NOT NULL,
  status VARCHAR(24) NOT NULL,
  evidence VARCHAR(2000) NOT NULL,
  conditions VARCHAR(1000) NOT NULL,
  affected_versions TEXT NOT NULL,
  match_source VARCHAR(16) NOT NULL,
  updated_by VARCHAR(32) NOT NULL,
  updated_at VARCHAR(32) NOT NULL,
  revision INTEGER NOT NULL,
  PRIMARY KEY (cve_id, source, name, arch),
  FOREIGN KEY(cve_id) REFERENCES vulnerability_cves (cve_id),
  FOREIGN KEY(updated_by) REFERENCES users (id)
);

CREATE TABLE change_events (
  id INTEGER NOT NULL,
  host_id VARCHAR(128) NOT NULL,
  snapshot_id INTEGER,
  occurred_at VARCHAR(32) NOT NULL,
  event_type VARCHAR(48) NOT NULL,
  subject_type VARCHAR(32) NOT NULL,
  subject_key VARCHAR(512) NOT NULL,
  old_value TEXT,
  new_value TEXT,
  detail TEXT NOT NULL,
  PRIMARY KEY (id),
  FOREIGN KEY(host_id) REFERENCES hosts (host_id),
  FOREIGN KEY(snapshot_id) REFERENCES snapshots (id)
);

CREATE INDEX ix_events_host_time ON change_events (host_id, occurred_at);

CREATE INDEX ix_events_subject ON change_events (subject_key);

CREATE INDEX ix_events_type_time ON change_events (event_type, occurred_at);

CREATE TABLE software_approvals (
  id INTEGER NOT NULL,
  request_id INTEGER NOT NULL,
  source VARCHAR(64) NOT NULL,
  name VARCHAR(512) NOT NULL,
  arch VARCHAR(32) NOT NULL,
  version VARCHAR(256) NOT NULL,
  host_id VARCHAR(128) NOT NULL,
  state VARCHAR(16) NOT NULL,
  valid_from VARCHAR(32) NOT NULL,
  valid_until VARCHAR(32) NOT NULL,
  decided_by VARCHAR(32) NOT NULL,
  reason VARCHAR(2000) NOT NULL,
  ended_at VARCHAR(32),
  end_reason VARCHAR(2000) NOT NULL,
  PRIMARY KEY (id),
  FOREIGN KEY(request_id) REFERENCES software_requests (id),
  FOREIGN KEY(host_id) REFERENCES hosts (host_id),
  FOREIGN KEY(decided_by) REFERENCES users (id)
);

CREATE INDEX ix_software_approval_scope ON software_approvals (source, name, arch, version, host_id, state);

CREATE TABLE software_request_batch_items (
  batch_id INTEGER NOT NULL,
  request_id INTEGER NOT NULL,
  item_order INTEGER NOT NULL,
  PRIMARY KEY (batch_id, request_id),
  CONSTRAINT uq_software_request_batch_item_request UNIQUE (request_id),
  FOREIGN KEY(batch_id) REFERENCES software_request_batches (id),
  FOREIGN KEY(request_id) REFERENCES software_requests (id)
);

CREATE INDEX ix_software_request_batch_items_order ON software_request_batch_items (batch_id, item_order);

CREATE TABLE software_request_events (
  id INTEGER NOT NULL,
  request_id INTEGER NOT NULL,
  actor_id VARCHAR(32) NOT NULL,
  action VARCHAR(32) NOT NULL,
  from_status VARCHAR(32),
  to_status VARCHAR(32) NOT NULL,
  reason VARCHAR(2000) NOT NULL,
  detail TEXT NOT NULL,
  revision INTEGER NOT NULL,
  occurred_at VARCHAR(32) NOT NULL,
  PRIMARY KEY (id),
  FOREIGN KEY(request_id) REFERENCES software_requests (id),
  FOREIGN KEY(actor_id) REFERENCES users (id)
);

CREATE INDEX ix_software_request_events ON software_request_events (request_id, id);

CREATE TABLE software_request_hosts (
  request_id INTEGER NOT NULL,
  host_id VARCHAR(128) NOT NULL,
  PRIMARY KEY (request_id, host_id),
  FOREIGN KEY(request_id) REFERENCES software_requests (id),
  FOREIGN KEY(host_id) REFERENCES hosts (host_id)
);
