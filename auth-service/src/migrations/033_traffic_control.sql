CREATE TABLE traffic_control_settings (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  enforce_mode TEXT NOT NULL DEFAULT 'observe_only'
    CHECK (enforce_mode IN ('observe_only', 'auto_enforce')),
  poll_interval_sec INTEGER NOT NULL DEFAULT 60
    CHECK (poll_interval_sec BETWEEN 15 AND 3600),
  webhook_key_version INTEGER,
  webhook_nonce BLOB,
  webhook_ciphertext BLOB,
  webhook_tag BLOB,
  circuit_breaker_tripped_at TEXT,
  circuit_breaker_reason TEXT,
  updated_at TEXT NOT NULL,
  CHECK (
    (webhook_key_version IS NULL AND webhook_nonce IS NULL AND webhook_ciphertext IS NULL AND webhook_tag IS NULL) OR
    (webhook_key_version IS NOT NULL AND length(webhook_nonce) = 12 AND webhook_ciphertext IS NOT NULL AND length(webhook_tag) = 16)
  )
);

INSERT INTO traffic_control_settings (id, enforce_mode, poll_interval_sec, updated_at)
VALUES (1, 'observe_only', 60, '2026-12-01T00:00:00.000Z');

CREATE TABLE xui_nodes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  code TEXT NOT NULL COLLATE NOCASE,
  label TEXT NOT NULL,
  region TEXT,
  relay_domain TEXT,
  relay_ip TEXT,
  public_host TEXT,
  billing_multiplier INTEGER NOT NULL DEFAULT 2 CHECK (billing_multiplier IN (1, 2)),
  is_enabled INTEGER NOT NULL DEFAULT 1 CHECK (is_enabled IN (0, 1)),
  url_key_version INTEGER NOT NULL,
  url_nonce BLOB NOT NULL CHECK (length(url_nonce) = 12),
  url_ciphertext BLOB NOT NULL,
  url_tag BLOB NOT NULL CHECK (length(url_tag) = 16),
  token_key_version INTEGER NOT NULL,
  token_nonce BLOB NOT NULL CHECK (length(token_nonce) = 12),
  token_ciphertext BLOB NOT NULL,
  token_tag BLOB NOT NULL CHECK (length(token_tag) = 16),
  last_synced_at TEXT,
  last_sync_status TEXT NOT NULL DEFAULT 'never'
    CHECK (last_sync_status IN ('never', 'ok', 'error')),
  last_sync_error TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (code)
);

CREATE INDEX idx_xui_nodes_enabled ON xui_nodes(is_enabled);

CREATE TABLE traffic_accounts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  account_key TEXT NOT NULL COLLATE NOCASE,
  display_name TEXT NOT NULL,
  service_id INTEGER REFERENCES services(id) ON DELETE RESTRICT,
  grant_id INTEGER REFERENCES admin_grants(id) ON DELETE RESTRICT,
  monthly_quota_bytes INTEGER NOT NULL DEFAULT 0 CHECK (monthly_quota_bytes >= 0),
  extra_quota_bytes INTEGER NOT NULL DEFAULT 0 CHECK (extra_quota_bytes >= 0),
  cycle_used_2x_bytes INTEGER NOT NULL DEFAULT 0 CHECK (cycle_used_2x_bytes >= 0),
  cycle_days INTEGER NOT NULL DEFAULT 30 CHECK (cycle_days BETWEEN 0 AND 366),
  cycle_started_at TEXT NOT NULL,
  cycle_reset_at TEXT,
  standalone_ends_at TEXT,
  last_synced_ends_at TEXT,
  pending_remote_quota_sync INTEGER NOT NULL DEFAULT 0 CHECK (pending_remote_quota_sync IN (0, 1)),
  is_live_protected INTEGER NOT NULL DEFAULT 0 CHECK (is_live_protected IN (0, 1)),
  auto_enforce INTEGER NOT NULL DEFAULT 0 CHECK (auto_enforce IN (0, 1)),
  status TEXT NOT NULL DEFAULT 'active'
    CHECK (status IN ('active', 'pending_offair_disable', 'disabled_quota', 'disabled_expired', 'disabled_manual')),
  pending_disable_reason TEXT
    CHECK (pending_disable_reason IS NULL OR pending_disable_reason IN ('quota', 'expired')),
  last_live_activity_at TEXT,
  sub_token_hash TEXT,
  sub_token_key_version INTEGER,
  sub_token_nonce BLOB,
  sub_token_ciphertext BLOB,
  sub_token_tag BLOB,
  alert_85_cycle TEXT,
  alert_95_cycle TEXT,
  alert_100_cycle TEXT,
  alert_expiry_target TEXT,
  note TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (account_key),
  UNIQUE (service_id),
  UNIQUE (grant_id),
  UNIQUE (sub_token_hash),
  CHECK (NOT (service_id IS NOT NULL AND grant_id IS NOT NULL)),
  CHECK (
    (sub_token_hash IS NULL AND sub_token_key_version IS NULL AND sub_token_nonce IS NULL AND sub_token_ciphertext IS NULL AND sub_token_tag IS NULL) OR
    (sub_token_hash IS NOT NULL AND sub_token_key_version IS NOT NULL AND length(sub_token_nonce) = 12 AND sub_token_ciphertext IS NOT NULL AND length(sub_token_tag) = 16)
  )
);

CREATE INDEX idx_traffic_accounts_status ON traffic_accounts(status);

CREATE TABLE traffic_account_bindings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  account_id INTEGER NOT NULL REFERENCES traffic_accounts(id) ON DELETE CASCADE,
  node_id INTEGER NOT NULL REFERENCES xui_nodes(id) ON DELETE RESTRICT,
  inbound_id INTEGER NOT NULL CHECK (inbound_id >= 1),
  inbound_port INTEGER NOT NULL CHECK (inbound_port BETWEEN 1 AND 65535 AND inbound_port <> 20001),
  inbound_remark TEXT NOT NULL DEFAULT '',
  client_comment TEXT NOT NULL DEFAULT '',
  client_uuid TEXT NOT NULL,
  client_email TEXT NOT NULL,
  email_mismatch_alert TEXT,
  sub_id TEXT NOT NULL DEFAULT '',
  role TEXT NOT NULL DEFAULT 'primary'
    CHECK (role IN ('primary', 'live', 'app', 'backup')),
  exit_group_key TEXT,
  outbound_tag TEXT,
  route_status TEXT NOT NULL DEFAULT 'unknown'
    CHECK (route_status IN ('unknown', 'routed', 'pending_idle_apply', 'blackhole_blocked', 'direct_datacenter_leak')),
  desired_exit_group_key TEXT,
  exclude_from_sub INTEGER NOT NULL DEFAULT 0 CHECK (exclude_from_sub IN (0, 1)),
  last_raw_up INTEGER NOT NULL DEFAULT 0 CHECK (last_raw_up >= 0),
  last_raw_down INTEGER NOT NULL DEFAULT 0 CHECK (last_raw_down >= 0),
  current_up_kbps INTEGER NOT NULL DEFAULT 0 CHECK (current_up_kbps >= 0),
  current_down_kbps INTEGER NOT NULL DEFAULT 0 CHECK (current_down_kbps >= 0),
  remote_enabled INTEGER NOT NULL DEFAULT 1 CHECK (remote_enabled IN (0, 1)),
  last_polled_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (node_id, client_email)
);

CREATE INDEX idx_traffic_bindings_account ON traffic_account_bindings(account_id);

CREATE TABLE xui_exit_notes (
  exit_key TEXT PRIMARY KEY COLLATE NOCASE,
  label TEXT NOT NULL DEFAULT '',
  region TEXT,
  exit_domain TEXT,
  exit_ip TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE xui_routing_snapshots (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  node_id INTEGER NOT NULL REFERENCES xui_nodes(id) ON DELETE CASCADE,
  actor_admin_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  reason TEXT NOT NULL,
  previous_xray_json TEXT NOT NULL,
  outbound_test_url TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX idx_xui_routing_snapshots_node ON xui_routing_snapshots(node_id, id DESC);

CREATE TABLE traffic_control_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  account_id INTEGER REFERENCES traffic_accounts(id) ON DELETE SET NULL,
  node_id INTEGER REFERENCES xui_nodes(id) ON DELETE SET NULL,
  event_type TEXT NOT NULL,
  actor_admin_id INTEGER REFERENCES users(id) ON DELETE RESTRICT,
  summary TEXT NOT NULL,
  details_json TEXT NOT NULL DEFAULT '{}'
    CHECK (json_valid(details_json) AND json_type(details_json) = 'object'),
  created_at TEXT NOT NULL
);

CREATE INDEX idx_traffic_events_account_created ON traffic_control_events(account_id, created_at DESC);
CREATE INDEX idx_traffic_events_created ON traffic_control_events(created_at DESC);
