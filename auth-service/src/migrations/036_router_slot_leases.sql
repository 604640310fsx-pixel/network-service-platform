-- Current ownership and a durable fence around each external operation.
-- Released claims are removed; the lease and operation history remains.
CREATE TABLE router_slot_leases (
  generation INTEGER PRIMARY KEY AUTOINCREMENT,
  request_id TEXT NOT NULL UNIQUE,
  request_digest TEXT NOT NULL,
  account_id INTEGER UNIQUE REFERENCES traffic_accounts(id) ON DELETE RESTRICT,
  state TEXT NOT NULL CHECK (state IN ('applying', 'ready', 'releasing', 'frozen', 'released')),
  binding_plan_json TEXT NOT NULL CHECK (json_valid(binding_plan_json)),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE router_slot_claims (
  generation INTEGER NOT NULL REFERENCES router_slot_leases(generation) ON DELETE RESTRICT,
  kind TEXT NOT NULL CHECK (kind IN ('primary', 'backup', 'peer', 'relay_work', 'exit_work')),
  scope TEXT NOT NULL,
  slot TEXT NOT NULL,
  exclusive INTEGER NOT NULL DEFAULT 0 CHECK (exclusive IN (0, 1)),
  PRIMARY KEY (kind, scope, slot)
);
CREATE INDEX idx_router_slot_claims_generation ON router_slot_claims(generation);

CREATE TABLE router_slot_operations (
  generation INTEGER NOT NULL REFERENCES router_slot_leases(generation) ON DELETE RESTRICT,
  operation TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('intent', 'applied', 'rejected')),
  started_at TEXT NOT NULL,
  finished_at TEXT,
  PRIMARY KEY (generation, operation),
  CHECK ((finished_at IS NULL) = (state = 'intent'))
);
