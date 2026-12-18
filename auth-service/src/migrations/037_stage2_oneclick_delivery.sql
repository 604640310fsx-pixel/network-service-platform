-- Stage 2: One-Click XR30 Inventory, Per-App Feishu Bot Pool, Idempotent Delivery & Group Claim State.
-- Never stores plaintext Feishu secrets or plaintext one-time group claim codes.

CREATE TABLE xr30_device_inventory (
  device_id TEXT PRIMARY KEY,
  label TEXT NOT NULL,
  device_commitment TEXT NOT NULL UNIQUE,
  device_worker_kex_public_key TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL DEFAULT 'available' CHECK (status IN ('available', 'assigned', 'retired')),
  assigned_account_id INTEGER UNIQUE REFERENCES traffic_accounts(id) ON DELETE SET NULL,
  worker_kex_pop_verified INTEGER NOT NULL DEFAULT 0 CHECK (worker_kex_pop_verified IN (0, 1)),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE feishu_app_pool (
  app_id_sha256 TEXT PRIMARY KEY,
  bot_name TEXT NOT NULL,
  enterprise_tenant_key TEXT NOT NULL,
  admin_open_ids_json TEXT NOT NULL CHECK (json_valid(admin_open_ids_json)),
  cred_ref TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'available' CHECK (status IN ('available', 'assigned', 'disabled')),
  assigned_account_id INTEGER UNIQUE REFERENCES traffic_accounts(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE stage2_oneclick_deliveries (
  account_id INTEGER PRIMARY KEY REFERENCES traffic_accounts(id) ON DELETE CASCADE,
  request_id TEXT NOT NULL UNIQUE,
  request_payload_sha256 TEXT NOT NULL,
  client_id TEXT NOT NULL UNIQUE,
  delivery_id TEXT NOT NULL UNIQUE,
  generation INTEGER NOT NULL,
  deploy_revision INTEGER NOT NULL DEFAULT 0,
  isolated_menu_port INTEGER NOT NULL UNIQUE,
  worker_socket_path TEXT NOT NULL UNIQUE,
  inventory_device_id TEXT REFERENCES xr30_device_inventory(device_id) ON DELETE SET NULL,
  device_worker_kex_public_key TEXT,
  feishu_app_id_sha256 TEXT UNIQUE REFERENCES feishu_app_pool(app_id_sha256) ON DELETE SET NULL,
  claim_status TEXT NOT NULL CHECK (claim_status IN ('pending_feishu_app', 'awaiting_group_claim', 'active_bound')),
  claim_code_sha256 TEXT,
  claim_expires_at TEXT,
  claim_max_attempts INTEGER NOT NULL DEFAULT 5,
  claim_issued_revision INTEGER NOT NULL DEFAULT 0,
  chat_id_sha256 TEXT UNIQUE,
  claimed_by_open_id_sha256 TEXT,
  claimed_at_cst TEXT,
  group_menu_status TEXT NOT NULL DEFAULT 'pending' CHECK (group_menu_status IN ('pending', 'synced', 'pending_retry')),
  group_menu_item_ids_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(group_menu_item_ids_json)),
  deploy_status TEXT NOT NULL DEFAULT 'pending' CHECK (
    deploy_status IN (
      'pending',
      'pending_feishu_app',
      'installed_verified_on_fnos_disk',
      'idempotent_already_installed',
      'conflict_rejected',
      'pending_transport_unreachable'
    )
  ),
  deploy_reason TEXT,
  unit_file_sha256 TEXT,
  unit_content_sha256 TEXT,
  deploy_key_id TEXT,
  deployed_at TEXT,
  receipt_synced_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
