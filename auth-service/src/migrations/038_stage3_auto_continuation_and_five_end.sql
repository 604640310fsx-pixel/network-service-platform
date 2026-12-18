-- Stage 3: Auto-continuation, per-tenant fnOS Worker KEX key, 4-end registration & 5-end blackbox status.
-- Keeps existing Stage 2 columns intact and adds minimal Stage 3 per-order state on stage2_oneclick_deliveries.

ALTER TABLE stage2_oneclick_deliveries
  ADD COLUMN fnos_worker_kex_public_key TEXT;

ALTER TABLE stage2_oneclick_deliveries
  ADD COLUMN worker_key_version INTEGER NOT NULL DEFAULT 1;

ALTER TABLE stage2_oneclick_deliveries
  ADD COLUMN four_end_reg_json TEXT NOT NULL DEFAULT '{}';

ALTER TABLE stage2_oneclick_deliveries
  ADD COLUMN five_end_status_json TEXT NOT NULL DEFAULT '{}';

ALTER TABLE stage2_oneclick_deliveries
  ADD COLUMN stage3_continuation_json TEXT NOT NULL DEFAULT '{}';
