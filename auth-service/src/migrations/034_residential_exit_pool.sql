CREATE TABLE residential_exit_hosts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  host_key TEXT NOT NULL COLLATE NOCASE,
  label TEXT NOT NULL,
  region TEXT,
  isp TEXT,
  primary_ip TEXT,
  source_type TEXT NOT NULL DEFAULT 'managed_host'
    CHECK (source_type IN ('managed_host', 'external_proxy', 'discovered_legacy')),
  monthly_cap_bytes INTEGER NOT NULL DEFAULT 0 CHECK (monthly_cap_bytes >= 0),
  billing_reset_day INTEGER NOT NULL DEFAULT 1 CHECK (billing_reset_day BETWEEN 1 AND 31),
  vendor_name TEXT,
  monthly_cost_note TEXT,
  upstream_expires_at TEXT,
  note TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (host_key)
);

CREATE TABLE residential_exits (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  exit_key TEXT NOT NULL COLLATE NOCASE,
  host_id INTEGER REFERENCES residential_exit_hosts(id) ON DELETE SET NULL,
  label TEXT NOT NULL,
  region TEXT,
  isp TEXT,
  exit_class TEXT NOT NULL DEFAULT 'proxy'
    CHECK (exit_class IN ('proxy', 'wg_carrier')),
  protocol TEXT NOT NULL DEFAULT 'socks'
    CHECK (protocol IN ('socks', 'shadowsocks', 'vless', 'freedom_redirect', 'wireguard')),
  connect_host TEXT NOT NULL,
  connect_port INTEGER NOT NULL CHECK (connect_port BETWEEN 1 AND 65535),
  egress_ip TEXT,
  cipher_or_flow TEXT,
  cred_key_version INTEGER,
  cred_nonce BLOB,
  cred_ciphertext BLOB,
  cred_tag BLOB,
  allocation_mode TEXT NOT NULL DEFAULT 'exclusive'
    CHECK (allocation_mode IN ('exclusive', 'shared')),
  max_accounts INTEGER NOT NULL DEFAULT 1 CHECK (max_accounts BETWEEN 1 AND 500),
  purity_status TEXT NOT NULL DEFAULT 'clean'
    CHECK (purity_status IN ('clean', 'polluted_disabled', 'standby')),
  purity_note TEXT,
  health_status TEXT NOT NULL DEFAULT 'untested'
    CHECK (health_status IN ('untested', 'ok', 'degraded', 'down')),
  consecutive_failures INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0),
  last_latency_ms INTEGER,
  last_probe_node_code TEXT,
  last_probe_mode TEXT,
  last_probe_error TEXT,
  last_probed_at TEXT,
  upstream_expires_at TEXT,
  note TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (exit_key),
  CHECK (
    (cred_key_version IS NULL AND cred_nonce IS NULL AND cred_ciphertext IS NULL AND cred_tag IS NULL) OR
    (cred_key_version IS NOT NULL AND length(cred_nonce) = 12 AND cred_ciphertext IS NOT NULL AND length(cred_tag) = 16)
  )
);

CREATE INDEX idx_residential_exits_host ON residential_exits(host_id);
CREATE INDEX idx_residential_exits_purity ON residential_exits(purity_status);

CREATE TABLE residential_exit_node_mounts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  exit_id INTEGER NOT NULL REFERENCES residential_exits(id) ON DELETE CASCADE,
  node_id INTEGER NOT NULL REFERENCES xui_nodes(id) ON DELETE CASCADE,
  outbound_tag TEXT NOT NULL,
  sync_status TEXT NOT NULL DEFAULT 'synced'
    CHECK (sync_status IN ('synced', 'pending_idle_sync', 'drift_detected', 'error')),
  desired_action TEXT NOT NULL DEFAULT 'upsert'
    CHECK (desired_action IN ('upsert', 'remove')),
  last_error TEXT,
  last_synced_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (exit_id, node_id, outbound_tag)
);

CREATE INDEX idx_res_exit_mounts_node ON residential_exit_node_mounts(node_id, sync_status);
