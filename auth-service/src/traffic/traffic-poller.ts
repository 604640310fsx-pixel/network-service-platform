import { byRouterAccount } from "./router-slot-leases.js";
import { commitRouterMeter, observeRouterMeter, usesRouterManagedMeter, type ManagedMeterObservation } from "./router-managed-meter.js";
import { readRouterMeterAuth } from "./traffic-service.js";
import { createHash } from "node:crypto";
import { routerDeliveryAllowsBilling } from "./router-onboarding-state.js";
import {
  __trafficInternal,
  assertNotProtectedProbe,
  BATCH_DISABLE_CIRCUIT_BREAKER_THRESHOLD,
  evaluateNodeStreamActivity,
  getNodeRoutingEvidence,
  getObservedClientSpeed,
  MIN_TRAFFIC_POLL_INTERVAL_SEC,
  recordNodePollEvidence,
  reconcileAutomaticAccountDisable,
  confirmTrafficAccountEnable,
  pendingTrafficEnableMode,
  pendingTrafficEnableIsRevoked,
  hasPendingManualTrafficDisable,
  EXPIRY_WARNING_WINDOW_MS,
  LIVE_ACTIVE_UP_KBPS,
  MAX_REASONABLE_TICK_RAW_DELTA_BYTES,
  OFFAIR_GRACE_MS,
  OFFAIR_SILENCE_MAX_UP_KBPS,
  recordTrafficEvent,
  type TrafficAccountStatus,
  type TrafficBindingRole,
  type TrafficServiceRuntimeOptions,
} from "./traffic-service.js";
import {
  flushPendingResidentialExitSyncsForNode,
  probeResidentialExitsHealth,
} from "./residential-exit-service.js";
import {
  hasVerifiedXuiCounters,
  indexXuiClients,
  parseXrayResidentialTopology,
  type XuiClientRouteStatus,
  type XuiInboundSummary,
  type XuiParsedResidentialTopology,
} from "./xui-client.js";

const DAY_MS = 24 * 60 * 60 * 1_000;
const GiB = 1024 * 1024 * 1024;
const PERIODIC_EXIT_PROBE_INTERVAL_MS = 5 * 60_000;
const lastPeriodicExitProbeByDb = new WeakMap<object, number>();

export interface TrafficPollTickResult {
  readonly polledNodes: number;
  readonly failedNodes: number;
  readonly evaluatedAccounts: number;
  readonly autoResetAccounts: number;
  readonly holdingOffairAccounts: number;
  readonly autoDisabledAccounts: number;
  readonly dryRunSkippedAccounts: number;
  readonly circuitBreakerTripped: boolean;
}

interface XuiNodeRow {
  readonly id: number;
  readonly code: string;
  readonly label: string;
  readonly relay_domain: string | null;
  readonly relay_ip: string | null;
  readonly billing_multiplier: 1 | 2;
  readonly is_enabled: 0 | 1;
  readonly url_key_version: number;
  readonly url_nonce: Buffer;
  readonly url_ciphertext: Buffer;
  readonly url_tag: Buffer;
  readonly token_key_version: number;
  readonly token_nonce: Buffer;
  readonly token_ciphertext: Buffer;
  readonly token_tag: Buffer;
}

interface PollAccountRow {
  readonly id: number;
  readonly account_key: string;
  readonly display_name: string;
  readonly service_id: number | null;
  readonly grant_id: number | null;
  readonly monthly_quota_bytes: number;
  readonly extra_quota_bytes: number;
  readonly cycle_used_2x_bytes: number;
  readonly cycle_days: number;
  readonly cycle_started_at: string;
  readonly cycle_reset_at: string | null;
  readonly standalone_ends_at: string | null;
  readonly last_synced_ends_at: string | null;
  readonly pending_remote_quota_sync: 0 | 1;
  readonly is_live_protected: 0 | 1;
  readonly auto_enforce: 0 | 1;
  readonly status: TrafficAccountStatus;
  readonly pending_disable_reason: "quota" | "expired" | null;
  readonly last_live_activity_at: string | null;
  readonly sub_token_hash: string | null;
  readonly alert_85_cycle: string | null;
  readonly alert_95_cycle: string | null;
  readonly alert_100_cycle: string | null;
  readonly alert_expiry_target: string | null;
  readonly note: string | null;
  readonly created_at: string;
  readonly updated_at: string;
  readonly service_ends_at: string | null;
  readonly service_status: "pending_open" | "open" | null;
  readonly service_order_ref: string | null;
  readonly service_user_email: string | null;
  readonly grant_ends_at: string | null;
  readonly grant_delivery_status: "pending_open" | "open" | null;
  readonly grant_label: string | null;
  readonly grant_user_email: string | null;
  readonly entitlement_quota_gb: number | null;
}

interface PollBindingRow {
  readonly id: number;
  readonly account_id: number;
  readonly node_id: number;
  readonly node_code: string;
  readonly node_label: string;
  readonly billing_multiplier: 1 | 2;
  readonly inbound_id: number;
  readonly inbound_port: number;
  readonly inbound_remark: string;
  readonly client_comment: string;
  readonly client_uuid: string;
  readonly client_email: string;
  readonly email_mismatch_alert: string | null;
  readonly sub_id: string;
  readonly role: TrafficBindingRole;
  readonly exit_group_key: string | null;
  readonly outbound_tag: string | null;
  readonly route_status: XuiClientRouteStatus;
  readonly desired_exit_group_key: string | null;
  readonly exclude_from_sub: 0 | 1;
  readonly last_raw_up: number;
  readonly last_raw_down: number;
  readonly current_up_kbps: number;
  readonly current_down_kbps: number;
  readonly remote_enabled: 0 | 1;
  readonly last_polled_at: string | null;
  readonly created_at: string;
}

type SilenceWindow = { readonly since: number; readonly last: number; readonly bindings: string };
const silenceByDatabase = new WeakMap<TrafficServiceRuntimeOptions["database"], Map<number, SilenceWindow>>();

function observeOffairSilence(
  windows: Map<number, SilenceWindow>, accountId: number, bindings: readonly PollBindingRow[],
  validSilentSample: boolean, nowMs: number, maximumGapMs: number,
): boolean {
  if (!validSilentSample) {
    windows.delete(accountId);
    return false;
  }
  const identity = bindings.map((b) => `${b.id}:${b.node_id}:${b.inbound_id}:${b.client_uuid}`).join("|");
  const previous = windows.get(accountId);
  const continuous = previous !== undefined && previous.bindings === identity && nowMs >= previous.last &&
    nowMs - previous.last <= maximumGapMs;
  const since = continuous ? previous.since : nowMs;
  windows.set(accountId, { since, last: nowMs, bindings: identity });
  return nowMs - since >= OFFAIR_GRACE_MS;
}

function formatGiB(bytes: number): string {
  return `${(bytes / GiB).toFixed(1)} GiB`;
}

async function dispatchWebhookSafe(
  webhookUrl: string | null,
  sender: TrafficServiceRuntimeOptions["webhookSender"],
  message: string,
): Promise<void> {
  if (webhookUrl === null || sender === undefined) return;
  try {
    await sender(webhookUrl, message);
  } catch {
    // Alert transport failure must never abort quota accounting or state persistence
  }
}

const trafficTickByDatabase = new WeakMap<object, Promise<TrafficPollTickResult>>();

export function runTrafficPollTick(options: TrafficServiceRuntimeOptions): Promise<TrafficPollTickResult> {
  const running = trafficTickByDatabase.get(options.database);
  if (running) return running;
  const next = runTrafficPollTickOnce(options).finally(() => trafficTickByDatabase.delete(options.database));
  trafficTickByDatabase.set(options.database, next);
  return next;
}

async function runTrafficPollTickOnce(
  options: TrafficServiceRuntimeOptions,
): Promise<TrafficPollTickResult> {
  const now = (options.now ?? (() => new Date()))();
  const nowMs = now.getTime();
  const nowIso = now.toISOString();

  const settings = __trafficInternal.readSettingsRow(options.database);
  let webhookUrl: string | null = null;
  try {
    webhookUrl = __trafficInternal.decryptOptionalWebhook(
      settings,
      options.encKeyring,
    );
  } catch {
    webhookUrl = null;
  }

  let silenceWindows = silenceByDatabase.get(options.database);
  if (!silenceWindows) {
    silenceWindows = new Map();
    silenceByDatabase.set(options.database, silenceWindows);
  }

  // Freeze the local identities and billing epoch before awaiting any panel.
  // A short read snapshot releases SQLite before the first remote request.
  const bindingQuery = `SELECT b.*, n.code AS node_code, n.label AS node_label, n.billing_multiplier
       FROM traffic_account_bindings b JOIN xui_nodes n ON n.id = b.node_id`;
  const { enabledNodes, accounts, allBindings } = options.database.transaction(() => ({
    enabledNodes: options.database.prepare("SELECT * FROM xui_nodes WHERE is_enabled = 1 ORDER BY id ASC")
      .all() as XuiNodeRow[],
    accounts: options.database.prepare(`${__trafficInternal.JOINED_ACCOUNTS_QUERY} ORDER BY ta.id ASC`)
      .all() as PollAccountRow[],
    allBindings: options.database.prepare(`${bindingQuery} ORDER BY b.id ASC`).all() as PollBindingRow[],
  }))();
  const sampledNodes = new Map(enabledNodes.map((node) => [node.id, node]));

  const reachableNodeClients = new Map<
    number,
    {
      readonly code: string;
      readonly findBound: ReturnType<typeof indexXuiClients>;
      readonly topology: XuiParsedResidentialTopology | null;
    }
  >();
  let polledNodes = 0;
  let failedNodes = 0;

  for (const node of enabledNodes) {
    try {
      const auth = __trafficInternal.decryptNodeAuth(
        node as never,
        options.encKeyring,
      );
      const inbounds: readonly XuiInboundSummary[] =
        await options.xuiClient.listInbounds(auth);
      if (
        (node.relay_ip === null || node.relay_ip.trim() === "") &&
        node.relay_domain !== null &&
        node.relay_domain.trim() !== ""
      ) {
        const resolvedIp = await __trafficInternal.tryAutoResolvePublicDomainIp(
          node.relay_domain,
        );
        if (resolvedIp !== null) {
          options.database
            .prepare(
              "UPDATE xui_nodes SET relay_ip = ? WHERE id = ? AND (relay_ip IS NULL OR relay_ip = '')",
            )
            .run(resolvedIp, node.id);
        }
      }
      __trafficInternal.recordNodeClientRawSpeeds(
        options.database,
        node.id,
        inbounds,
        nowMs,
      );
      recordNodePollEvidence(options.database, node.id, inbounds, nowMs);
      let topology: XuiParsedResidentialTopology | null = null;
      if (options.xuiClient.getXrayTemplate !== undefined) {
        try {
          const snap = await options.xuiClient.getXrayTemplate(auth);
          if (snap !== null) {
            topology = parseXrayResidentialTopology(snap.xraySettingJson);
            __trafficInternal.setCachedNodeExitGroups(
              options.database,
              node.id,
              topology.exitGroups,
            );
          }
        } catch {
          topology = null;
        }
      }
      reachableNodeClients.set(node.id, {
        code: node.code,
        findBound: indexXuiClients(inbounds),
        topology,
      });
      polledNodes += 1;
      options.database
        .prepare(
          `UPDATE xui_nodes
           SET last_synced_at = ?, last_sync_status = 'ok', last_sync_error = NULL, updated_at = ?
           WHERE id = ?`,
        )
        .run(nowIso, nowIso, node.id);
    } catch (err) {
      recordNodePollEvidence(options.database, node.id, null, nowMs);
      failedNodes += 1;
      const errMsg =
        err instanceof Error ? err.message.slice(0, 180) : "Poll failed";
      options.database
        .prepare(
          `UPDATE xui_nodes
           SET last_sync_status = 'error', last_sync_error = ?, updated_at = ?
           WHERE id = ?`,
        )
        .run(errMsg, nowIso, node.id);
    }
  }

  const bindingsByAccount = new Map<number, PollBindingRow[]>();
  for (const b of allBindings) {
    const arr = bindingsByAccount.get(b.account_id) ?? [];
    arr.push(b);
    bindingsByAccount.set(b.account_id, arr);
  }

  let autoResetAccounts = 0;
  let holdingOffairAccounts = 0;
  let dryRunSkippedAccounts = 0;

  interface DisableCandidate {
    readonly account: PollAccountRow;
    readonly bindings: readonly PollBindingRow[];
    readonly reason: "quota" | "expired";
    readonly currentUsed2xBytes: number;
    readonly totalQuotaBytes: number;
    readonly effectiveEndsAt: string | null;
  }
  const disableCandidates: DisableCandidate[] = [];
  const pendingWebhookAlerts: string[] = [];

  function canDisableNow(
    accountId: number, reason: "quota" | "expired", bindings: readonly PollBindingRow[], restoringRevoked = false,
  ): boolean {
    const policy = __trafficInternal.readSettingsRow(options.database);
    if (policy.enforce_mode !== "auto_enforce" || policy.circuit_breaker_tripped_at !== null) return false;
    const current = __trafficInternal.queryFirst<PollAccountRow>(options.database,
      `${__trafficInternal.JOINED_ACCOUNTS_QUERY} WHERE ta.id = ?`, accountId,
    );
    if (!current || current.auto_enforce !== 1 || current.status === "disabled_manual" && !restoringRevoked) return false;
    const clock = (options.now ?? (() => new Date()))().getTime();
    const currentBindings = options.database.prepare(
      "SELECT id, node_id, inbound_id, client_uuid FROM traffic_account_bindings WHERE account_id = ? ORDER BY id ASC",
    ).all(accountId) as Pick<PollBindingRow, "id" | "node_id" | "inbound_id" | "client_uuid">[];
    if (currentBindings.length !== bindings.length || currentBindings.some((binding, index) => {
      const candidate = bindings[index];
      return !candidate || binding.id !== candidate.id || binding.node_id !== candidate.node_id ||
        binding.inbound_id !== candidate.inbound_id || binding.client_uuid !== candidate.client_uuid;
    })) return false;
    if (current.is_live_protected === 1 && bindings.length > 0) {
      const silence = silenceWindows?.get(accountId);
      if (!silence || clock < silence.last || clock - silence.last > policy.poll_interval_sec * 2000 ||
          silence.last - silence.since < OFFAIR_GRACE_MS ||
          bindings.some((binding) => getNodeRoutingEvidence(options.database, binding.node_id, clock) !== "ready")) {
        return false;
      }
    }
    const expiry = __trafficInternal.computeEffectiveExpiry(current as never).effectiveEndsAt;
    const expired = expiry !== null && Date.parse(expiry) <= clock;
    const quota = current.monthly_quota_bytes + current.extra_quota_bytes;
    const overQuota = quota > 0 && current.cycle_used_2x_bytes >= quota;
    if (restoringRevoked && !pendingTrafficEnableIsRevoked(options.database, accountId, expired, overQuota)) return false;
    return expired ? reason === "expired" : reason === "quota" && overQuota;
  }

  function applyAccountSamples(observedAccount: PollAccountRow, nativeMeter?: ManagedMeterObservation) {
    if (!routerDeliveryAllowsBilling(options.database,observedAccount.id)) return null;
    const observedBindings = new Map((bindingsByAccount.get(observedAccount.id) ?? []).map((b) => [b.id, b]));
    const acct = __trafficInternal.queryFirst<PollAccountRow>(options.database,
      `${__trafficInternal.JOINED_ACCOUNTS_QUERY} WHERE ta.id = ?`, observedAccount.id);
    if (!acct || acct.account_key !== observedAccount.account_key || acct.created_at !== observedAccount.created_at ||
        acct.service_id !== observedAccount.service_id || acct.grant_id !== observedAccount.grant_id ||
        acct.cycle_started_at !== observedAccount.cycle_started_at || acct.cycle_reset_at !== observedAccount.cycle_reset_at ||
        acct.cycle_days !== observedAccount.cycle_days || acct.status !== observedAccount.status) return null;
    const bindings = options.database.prepare(`${bindingQuery} WHERE b.account_id = ? ORDER BY b.id ASC`)
      .all(acct.id) as PollBindingRow[];
    const expiry = __trafficInternal.computeEffectiveExpiry(acct as never);
    const effectiveEndsMs =
      expiry.effectiveEndsAt !== null &&
      Number.isFinite(Date.parse(expiry.effectiveEndsAt))
        ? Date.parse(expiry.effectiveEndsAt)
        : null;
    const isExpired = effectiveEndsMs !== null && effectiveEndsMs <= nowMs;

    if (usesRouterManagedMeter(options.database,acct.id)) {
      if (!nativeMeter) return null;
      const currentUsed2xBytes = commitRouterMeter(options.database,acct.id,nativeMeter,"poll");
      const currentMonthlyQuotaBytes = acct.entitlement_quota_gb !== null && acct.entitlement_quota_gb > 0 &&
        acct.monthly_quota_bytes > 0 ? acct.entitlement_quota_gb * GiB : acct.monthly_quota_bytes;
      if (currentMonthlyQuotaBytes !== acct.monthly_quota_bytes) {
        options.database.prepare("UPDATE traffic_accounts SET monthly_quota_bytes=? WHERE id=?")
          .run(currentMonthlyQuotaBytes,acct.id);
      }
      return {acct,bindings,expiry,effectiveEndsMs,isExpired,alerts:[] as string[],unavailableMeter:false,managed:true,
        incompleteSilenceEvidence:true,updatedLegSpeeds:bindings.map((binding) => binding.current_up_kbps),
        currentMonthlyQuotaBytes,currentUsed2xBytes,lastLiveActivityAt:acct.last_live_activity_at,
        entitlementQuotaChanged:currentMonthlyQuotaBytes !== acct.monthly_quota_bytes};
    }
    if (nativeMeter) return null;

    // 1. Water-meter 2X delta, separate inbound_remark / client_comment sync, & :443 email mismatch watch
    let added2xBytes = 0;
    let sawLiveSpeed = false;
    let unavailableMeter = false;
    let incompleteSilenceEvidence = false;
    const previousCycleStart = Date.parse(acct.cycle_started_at);
    const scheduledBoundary = acct.cycle_reset_at === null ? Number.NaN : Date.parse(acct.cycle_reset_at);
    const updatedLegSpeeds: number[] = [];
    const committedAlerts: string[] = [];
    const currentNodeMatches = new Map<number, boolean>();

    for (const b of bindings) {
      const observedBefore = b.last_polled_at === null ? Number.NaN : Date.parse(b.last_polled_at);
      const nodeClients = reachableNodeClients.get(b.node_id);
      const before = observedBindings.get(b.id);
      const checkpointMatches = before !== undefined && before.created_at === b.created_at &&
        before.node_id === b.node_id && before.inbound_id === b.inbound_id &&
        before.inbound_port === b.inbound_port && before.client_uuid === b.client_uuid &&
        before.client_email === b.client_email && before.billing_multiplier === b.billing_multiplier &&
        before.last_raw_up === b.last_raw_up && before.last_raw_down === b.last_raw_down &&
        before.last_polled_at === b.last_polled_at && !(observedBefore > nowMs);
      if (nodeClients !== undefined && !currentNodeMatches.has(b.node_id)) {
        const sampled = sampledNodes.get(b.node_id);
        const current = __trafficInternal.queryFirst<XuiNodeRow>(options.database,
          "SELECT * FROM xui_nodes WHERE id = ?", b.node_id);
        currentNodeMatches.set(b.node_id, sampled !== undefined && current !== undefined &&
          current.is_enabled === 1 && current.billing_multiplier === sampled.billing_multiplier &&
          current.url_key_version === sampled.url_key_version && current.token_key_version === sampled.token_key_version &&
          current.url_nonce.equals(sampled.url_nonce) && current.url_ciphertext.equals(sampled.url_ciphertext) &&
          current.url_tag.equals(sampled.url_tag) && current.token_nonce.equals(sampled.token_nonce) &&
          current.token_ciphertext.equals(sampled.token_ciphertext) && current.token_tag.equals(sampled.token_tag));
      }
      if (!checkpointMatches || nodeClients === undefined || !currentNodeMatches.get(b.node_id)) {
        unavailableMeter = true;
        updatedLegSpeeds.push(b.current_up_kbps);
        if (b.current_up_kbps >= LIVE_ACTIVE_UP_KBPS) {
          sawLiveSpeed = true;
        }
        continue;
      }
      const remote = nodeClients.findBound(b.inbound_id, b.client_uuid, b.client_email);
      if (remote === undefined || !hasVerifiedXuiCounters(remote)) {
        unavailableMeter = true;
        updatedLegSpeeds.push(b.current_up_kbps);
        continue;
      }

      const existingBaseline = b.last_polled_at !== null;
      const lowerUp = existingBaseline && remote.rawUp < b.last_raw_up;
      const lowerDown = existingBaseline && remote.rawDown < b.last_raw_down;
      // Confirmed physical resets already write zero checkpoints when read back
      // by the reset path. A lower observation alone cannot move either baseline.
      let rawDeltaUp = !existingBaseline || lowerUp ? 0 : remote.rawUp - b.last_raw_up;
      let rawDeltaDown = !existingBaseline || lowerDown ? 0 : remote.rawDown - b.last_raw_down;
      let upBaselineAt = observedBefore;
      let downBaselineAt = observedBefore;
      // Audit the identity without putting the client credential in event details.
      const checkpointIdentity = () => createHash("sha256")
        .update(JSON.stringify([b.id, b.node_id, b.inbound_id, b.created_at, b.client_uuid]))
        .digest("hex");
      if (existingBaseline) {
        // last_polled_at advances for the healthy direction, so retain the age
        // of a held direction here until it next reaches its high-water mark.
        const last = __trafficInternal.queryFirst<{ details_json: string }>(options.database,
          `SELECT details_json FROM traffic_control_events
           WHERE account_id = ? AND node_id = ? AND created_at = ? AND event_type = 'meter_counter_regression'
             AND json_extract(details_json, '$.bindingId') = ?
           ORDER BY id DESC LIMIT 1`, acct.id, b.node_id, b.last_polled_at, b.id);
        if (last !== undefined) {
          const held = JSON.parse(last.details_json) as {
            readonly checkpointIdentity?: string;
            readonly heldUp?: number; readonly heldDown?: number;
            readonly upBaselineAt?: number | null; readonly downBaselineAt?: number | null;
          };
          if (held.checkpointIdentity === checkpointIdentity()) {
            if (held.heldUp === b.last_raw_up) upBaselineAt = held.upBaselineAt ?? Number.NaN;
            if (held.heldDown === b.last_raw_down) downBaselineAt = held.downBaselineAt ?? Number.NaN;
          }
        }
      }
      if (lowerUp || lowerDown) {
        recordTrafficEvent(options.database, {
          accountId: acct.id, nodeId: b.node_id, eventType: "meter_counter_regression",
          summary: "Unconfirmed rollback of a cumulative traffic counter; kept its high-water mark",
          details: {
            bindingId: b.id, checkpointIdentity: checkpointIdentity(),
            ...(lowerUp ? { heldUp: b.last_raw_up, upBaselineAt, observedUp: remote.rawUp } : {}),
            ...(lowerDown ? { heldDown: b.last_raw_down, downBaselineAt, observedDown: remote.rawDown } : {}),
          },
          createdAt: nowIso,
        });
      }

      const rawUnclamped = { up: rawDeltaUp, down: rawDeltaDown };
      if (rawDeltaUp + rawDeltaDown > MAX_REASONABLE_TICK_RAW_DELTA_BYTES) {
        recordTrafficEvent(options.database, {
          accountId: acct.id,
          nodeId: b.node_id,
          eventType: "anomaly_delta_capped",
          summary: `Ignored anomalous single-tick jump on ${b.node_code}/${b.client_email}`,
          details: {
            prevUp: b.last_raw_up,
            prevDown: b.last_raw_down,
            newUp: remote.rawUp,
            newDown: remote.rawDown,
          },
          createdAt: nowIso,
        });
        rawDeltaUp = 0;
        rawDeltaDown = 0;
      }

      const speed = getObservedClientSpeed(options.database, b.node_id, remote);
      const elapsed = b.last_polled_at ? (nowMs - Date.parse(b.last_polled_at)) / 1000 : 0;
      const fromBoundCheckpoint = elapsed >= MIN_TRAFFIC_POLL_INTERVAL_SEC;
      const upKbps = lowerUp ? b.current_up_kbps : speed?.pairedRate ? speed.upKbps :
        fromBoundCheckpoint ? Math.round(rawDeltaUp * 8 / 1000 / elapsed) : b.current_up_kbps;
      const downKbps = lowerDown ? b.current_down_kbps : speed?.pairedRate ? speed.downKbps :
        fromBoundCheckpoint ? Math.round(rawDeltaDown * 8 / 1000 / elapsed) : b.current_down_kbps;
      updatedLegSpeeds.push(upKbps);
      if (upKbps >= LIVE_ACTIVE_UP_KBPS) {
        sawLiveSpeed = true;
      }

      incompleteSilenceEvidence ||= !speed?.pairedRate || nowMs < observedBefore || lowerUp || lowerDown;
      const unplaced = (before: number) => existingBaseline && (
        !Number.isFinite(before) || before > nowMs || before < previousCycleStart ||
        (!isExpired && acct.cycle_days > 0 && before < scheduledBoundary && scheduledBoundary < nowMs)
      );
      const unplacedUp = unplaced(upBaselineAt);
      const unplacedDown = unplaced(downBaselineAt);
      const quarantineUp = unplacedUp ? rawUnclamped.up : 0;
      const quarantineDown = unplacedDown ? rawUnclamped.down : 0;
      added2xBytes += ((unplacedUp ? 0 : rawDeltaUp) + (unplacedDown ? 0 : rawDeltaDown)) * b.billing_multiplier;

      let nextClientEmail = b.client_email;
      let nextEmailAlert = b.email_mismatch_alert;
      if (remote.clientEmail !== b.client_email) {
        const emailConflict = __trafficInternal.queryFirst(
          options.database,
          "SELECT id FROM traffic_account_bindings WHERE node_id = ? AND lower(client_email) = lower(?) AND id <> ?",
          b.node_id,
          remote.clientEmail,
          b.id,
        );
        if (emailConflict === undefined) {
          nextClientEmail = remote.clientEmail;
        }
        if (b.inbound_port === 443) {
          nextEmailAlert = `${b.client_email} -> ${remote.clientEmail}`;
          recordTrafficEvent(options.database, {
            accountId: acct.id,
            nodeId: b.node_id,
            eventType: "port_443_email_changed_warning",
            summary: `WARNING: :443 client email changed in 3x-ui (${b.client_email} -> ${remote.clientEmail}); verify Xray user routing rule!`,
            details: {
              previousEmail: b.client_email,
              newEmail: remote.clientEmail,
              inboundPort: b.inbound_port,
            },
            createdAt: nowIso,
          });
          committedAlerts.push(
            `[路由风险告警] ${b.node_code}:443 客户端 Email 在 3x-ui 被改为 ${remote.clientEmail}（原 ${b.client_email}），请核查 Xray user 路由规则是否失配落入 blocked！`,
          );
        }
      }

      let nextExitGroupKey = b.exit_group_key;
      let nextOutboundTag = b.outbound_tag;
      let nextRouteStatus = b.route_status;
      let nextExcludeFromSub = b.exclude_from_sub;

      if (
        nodeClients.topology !== null &&
        b.route_status !== "pending_idle_apply"
      ) {
        const resolved = nodeClients.topology.resolveClient({
          inboundPort: remote.inboundPort,
          clientEmail: nextClientEmail,
        });
        nextExitGroupKey = resolved.exitGroupKey;
        nextOutboundTag = resolved.outboundTag;
        nextRouteStatus = resolved.routeStatus;
        if (b.exit_group_key === null && resolved.isWgCarrierOnly) {
          nextExcludeFromSub = 1;
        }
      }

      options.database
        .prepare(
          `UPDATE traffic_account_bindings
           SET inbound_remark = ?,
               client_comment = ?,
               client_email = ?,
               email_mismatch_alert = ?,
               sub_id = ?,
               exit_group_key = ?,
               outbound_tag = ?,
               route_status = ?,
               exclude_from_sub = ?,
               last_raw_up = ?,
               last_raw_down = ?,
               current_up_kbps = ?,
               current_down_kbps = ?,
               remote_enabled = ?,
               last_polled_at = ?,
               updated_at = ?
           WHERE id = ?`,
        )
        .run(
          remote.inboundRemark,
          remote.comment,
          nextClientEmail,
          nextEmailAlert,
          remote.subId,
          nextExitGroupKey,
          nextOutboundTag,
          nextRouteStatus,
          nextExcludeFromSub,
          lowerUp ? b.last_raw_up : remote.rawUp,
          lowerDown ? b.last_raw_down : remote.rawDown,
          upKbps,
          downKbps,
          remote.enabled ? 1 : 0,
          nowIso,
          nowIso,
          b.id,
        );
      if (quarantineUp > 0 || quarantineDown > 0) {
        const times = [
          ...(quarantineUp > 0 && Number.isFinite(upBaselineAt) ? [upBaselineAt] : []),
          ...(quarantineDown > 0 && Number.isFinite(downBaselineAt) ? [downBaselineAt] : []),
        ];
        recordTrafficEvent(options.database, {
          accountId: acct.id,
          nodeId: b.node_id,
          eventType: "cycle_meter_quarantined",
          summary: "Meter delta held for billing-cycle attribution",
          details: {
            bindingId: b.id, rawDeltaUp: quarantineUp, rawDeltaDown: quarantineDown,
            weightedDelta: (quarantineUp + quarantineDown) * b.billing_multiplier,
            previousSampleAt: times.length > 0 ? new Date(Math.min(...times)).toISOString() : b.last_polled_at,
            sampleAt: nowIso, cycleStartedAt: acct.cycle_started_at, scheduledCycleResetAt: acct.cycle_reset_at,
          },
          createdAt: nowIso,
        });
      }
    }

    let currentMonthlyQuotaBytes = acct.monthly_quota_bytes;
    const currentUsed2xBytes = acct.cycle_used_2x_bytes + added2xBytes;
    const lastLiveActivityAt = sawLiveSpeed ? nowIso : acct.last_live_activity_at;
    // Sync plan quota automatically if linked service_entitlements upgraded (e.g. 200G -> 500G)
    let entitlementQuotaChanged = false;
    if (
      acct.entitlement_quota_gb !== null &&
      acct.entitlement_quota_gb > 0 &&
      acct.entitlement_quota_gb * GiB !== currentMonthlyQuotaBytes &&
      currentMonthlyQuotaBytes > 0
    ) {
      currentMonthlyQuotaBytes = acct.entitlement_quota_gb * GiB;
      entitlementQuotaChanged = true;
    }

    options.database
      .prepare(
        `UPDATE traffic_accounts
         SET monthly_quota_bytes = ?,
             cycle_used_2x_bytes = ?,
             last_live_activity_at = ?,
             updated_at = ?
         WHERE id = ?`,
      )
      .run(
        currentMonthlyQuotaBytes,
        currentUsed2xBytes,
        lastLiveActivityAt,
        nowIso,
        acct.id,
      );

    return { acct, bindings, expiry, effectiveEndsMs, isExpired, alerts: committedAlerts, unavailableMeter, managed:false,
      incompleteSilenceEvidence, updatedLegSpeeds, currentMonthlyQuotaBytes, currentUsed2xBytes,
      lastLiveActivityAt, entitlementQuotaChanged };
  }

  for (const observedAccount of accounts) {
    let nativeMeter: ManagedMeterObservation | undefined;
    const managed = usesRouterManagedMeter(options.database,observedAccount.id);
    if (managed) {
      if (!routerDeliveryAllowsBilling(options.database,observedAccount.id)) {
        silenceWindows.delete(observedAccount.id);
        continue;
      }
      const lease = byRouterAccount(options.database,observedAccount.id);
      if (!lease) continue;
      try {
        nativeMeter = await observeRouterMeter(options.database,observedAccount.id,lease.generation,options.xuiClient.routerSlotRuntime,
          (nodeId) => readRouterMeterAuth(options.database,options.encKeyring,nodeId),options.now ?? (() => new Date()));
      } catch {
        silenceWindows.delete(observedAccount.id);
        continue;
      }
    }
    let committed: ReturnType<typeof applyAccountSamples>;
    try {
      committed = options.database.transaction(() => applyAccountSamples(observedAccount,nativeMeter)).immediate();
    } catch (error) {
      if (!managed) throw error;
      silenceWindows.delete(observedAccount.id);
      continue;
    }
    if (committed === null) {
      silenceWindows.delete(observedAccount.id);
      continue;
    }
    const { acct, bindings, expiry, effectiveEndsMs, isExpired, alerts, unavailableMeter,
      incompleteSilenceEvidence, updatedLegSpeeds, entitlementQuotaChanged } = committed;
    pendingWebhookAlerts.push(...alerts);
    if (acct.is_live_protected !== 1 || bindings.length === 0) silenceWindows.delete(acct.id);
    const offairConfirmed = !managed && (acct.is_live_protected !== 1 || bindings.length === 0 || observeOffairSilence(
      silenceWindows, acct.id, bindings,
      !unavailableMeter && !incompleteSilenceEvidence &&
        updatedLegSpeeds.every((kbps) => kbps < OFFAIR_SILENCE_MAX_UP_KBPS) &&
        bindings.every((binding) => getNodeRoutingEvidence(options.database, binding.node_id, nowMs) === "ready"),
      nowMs, settings.poll_interval_sec * 2000,
    ));

    const currentMonthlyQuotaBytes = committed.currentMonthlyQuotaBytes;
    let currentUsed2xBytes = committed.currentUsed2xBytes;
    let currentExtraQuotaBytes = acct.extra_quota_bytes;
    let currentStatus = acct.status;
    let currentPendingReason = acct.pending_disable_reason;
    let currentCycleStartedAt = acct.cycle_started_at;
    let currentCycleResetAt = acct.cycle_reset_at;
    const lastLiveActivityAt = committed.lastLiveActivityAt;
    let alert85 = acct.alert_85_cycle;
    let alert95 = acct.alert_95_cycle;
    let alert100 = acct.alert_100_cycle;
    let alertExpiry = acct.alert_expiry_target;

    let didCycleReset = false;

    // The legacy rollover resets panel meters. Native UUID counters may
    // only cross a period with an independently attributable boundary.
    // 2. Automatic 30-day rolling cycle reset (if subscription itself is NOT expired)
    if (
      !managed &&
      !isExpired &&
      acct.cycle_days > 0 &&
      currentCycleResetAt !== null &&
      Number.isFinite(Date.parse(currentCycleResetAt)) &&
      nowMs >= Date.parse(currentCycleResetAt)
    ) {
      didCycleReset = true;
      const shouldReenable =
        currentStatus === "disabled_quota" ||
        (currentStatus === "pending_offair_disable" &&
          currentPendingReason === "quota");

      currentUsed2xBytes = 0;
      currentExtraQuotaBytes = 0;
      currentCycleStartedAt = nowIso;
      currentCycleResetAt = new Date(
        nowMs + acct.cycle_days * DAY_MS,
      ).toISOString();
      alert85 = null;
      alert95 = null;
      alert100 = null;
      if (shouldReenable) {
        currentStatus = "active";
        currentPendingReason = null;
      }
      autoResetAccounts += 1;

      options.database
        .prepare(
          `UPDATE traffic_accounts
           SET cycle_used_2x_bytes = 0,
               extra_quota_bytes = 0,
               cycle_started_at = ?,
               cycle_reset_at = ?,
               alert_85_cycle = NULL,
               alert_95_cycle = NULL,
               alert_100_cycle = NULL,
               status = ?,
               pending_disable_reason = ?,
               updated_at = ?
           WHERE id = ?`,
        )
        .run(
          currentCycleStartedAt,
          currentCycleResetAt,
          currentStatus,
          currentPendingReason,
          nowIso,
          acct.id,
        );

      const canAutoMutateRemoteOnCycleReset =
        acct.is_live_protected === 0 ||
        (settings.enforce_mode === "auto_enforce" &&
          settings.circuit_breaker_tripped_at === null &&
          acct.auto_enforce === 1);
      const physicalReset = canAutoMutateRemoteOnCycleReset
        ? await __trafficInternal.reconcileAccountRemoteCaps(options, acct.id, {
          resetTraffic: true,
          setEnabled: shouldReenable ? true : undefined,
          forceSingleLegCapSync: acct.is_live_protected === 0,
        })
        : undefined;

      recordTrafficEvent(options.database, {
        accountId: acct.id,
        eventType: "cycle_auto_reset",
        summary: `Auto-reset ${acct.cycle_days}-day quota cycle for ${acct.account_key}`,
        details: {
          restoredActive: shouldReenable,
          nextResetAt: currentCycleResetAt,
          remoteResetAttempted: canAutoMutateRemoteOnCycleReset,
          remoteResetConfirmedLegs: physicalReset?.physicalResetConfirmedLegs ?? 0,
          remoteResetExecuted: physicalReset !== undefined && bindings.length > 0 &&
            physicalReset.physicalResetConfirmedLegs === bindings.length,
        },
        createdAt: nowIso,
      });
    }

    const totalQuotaBytes = currentMonthlyQuotaBytes + currentExtraQuotaBytes;
    const isOverQuota =
      totalQuotaBytes > 0 && currentUsed2xBytes >= totalQuotaBytes;

    // 3. Reconcile external Website renewal (even while still active!), plan change, or deferred off-air cap sync
    const externalExpiryChanged =
      expiry.effectiveEndsAt !== acct.last_synced_ends_at;
    const enableRetryMode = pendingTrafficEnableMode(options.database, acct.id);
    const enableRevoked = enableRetryMode !== null &&
      pendingTrafficEnableIsRevoked(options.database, acct.id, isExpired, isOverQuota);
    const shouldRestoreAfterRenewal =
      !isExpired &&
      !isOverQuota &&
      enableRetryMode !== "manual" &&
      currentStatus !== "disabled_manual" &&
      !hasPendingManualTrafficDisable(options.database, acct.id) &&
      (enableRetryMode === "automatic" ||
        currentStatus === "disabled_expired" ||
        (currentStatus === "pending_offair_disable" &&
          currentPendingReason === "expired") ||
        (entitlementQuotaChanged &&
          (currentStatus === "disabled_quota" ||
            (currentStatus === "pending_offair_disable" &&
              currentPendingReason === "quota"))));

    const isCurrentlyDisabled =
      currentStatus === "disabled_manual" ||
      currentStatus === "disabled_quota" ||
      currentStatus === "disabled_expired";
    const canEnforceDisabledRetry =
      currentStatus === "disabled_manual" ||
      ((currentStatus === "disabled_quota" ||
        currentStatus === "disabled_expired") &&
        settings.enforce_mode === "auto_enforce" &&
        settings.circuit_breaker_tripped_at === null &&
        acct.auto_enforce === 1);

    if (
      !managed && !didCycleReset &&
      (shouldRestoreAfterRenewal ||
        externalExpiryChanged ||
        entitlementQuotaChanged ||
        acct.pending_remote_quota_sync === 1)
    ) {
      if (shouldRestoreAfterRenewal) {
        const confirmed = await confirmTrafficAccountEnable(options, acct.id, "automatic");
        currentStatus = confirmed.status;
        currentPendingReason = confirmed.pendingDisableReason;
        if (!confirmed.enableConfirmationPending) alertExpiry = null;
      } else if (enableRevoked && isCurrentlyDisabled) {
        const reason = isExpired ? "expired" : "quota";
        const canUndo = () => !unavailableMeter && offairConfirmed && canDisableNow(acct.id, reason, bindings, true);
        if (canUndo()) {
          const undone = await reconcileAutomaticAccountDisable(options, acct.id, canUndo);
          if (canUndo() && undone.verifiedDisabledLegs === bindings.length) {
            recordTrafficEvent(options.database, {
              accountId: acct.id, eventType: "enable_revocation_confirmed",
              summary: "Revoked reactivation: all relay bindings verified disabled",
              createdAt: nowIso,
            });
          }
        }
      } else if (enableRetryMode === "manual") {
        // A partial manual action needs another explicit operator request.
      } else if (isCurrentlyDisabled) {
        if (acct.pending_remote_quota_sync === 1 && canEnforceDisabledRetry) {
          await __trafficInternal.reconcileAccountRemoteCaps(options, acct.id, {
            setEnabled: false,
            canDisable: currentStatus === "disabled_manual"
              ? undefined : () => canDisableNow(acct.id, isExpired ? "expired" : "quota", bindings),
          });
        }
      } else {
        await __trafficInternal.reconcileAccountRemoteCaps(options, acct.id, {
          forceSingleLegCapSync: acct.is_live_protected === 0,
        });
      }
    }

    if (currentStatus === "disabled_manual") {
      continue;
    }

    // 4. Deduplicated quota & expiry alerts
    if (totalQuotaBytes > 0) {
      const ratio = currentUsed2xBytes / totalQuotaBytes;
      const pct = Math.round(ratio * 100);
      if (ratio >= 1.0 && alert100 !== currentCycleStartedAt) {
        alert100 = currentCycleStartedAt;
        alert95 = currentCycleStartedAt;
        alert85 = currentCycleStartedAt;
        recordTrafficEvent(options.database, {
          accountId: acct.id,
          eventType: "quota_alert_100",
          summary: `${acct.display_name} (${acct.account_key}) reached ${pct}% quota (${formatGiB(currentUsed2xBytes)} / ${formatGiB(totalQuotaBytes)})`,
          createdAt: nowIso,
        });
        pendingWebhookAlerts.push(
          `[流量告警 100%] ${acct.display_name} (${acct.account_key}) 已用 ${formatGiB(currentUsed2xBytes)} / ${formatGiB(totalQuotaBytes)} (${pct}%)`,
        );
      } else if (ratio >= 0.95 && alert95 !== currentCycleStartedAt) {
        alert95 = currentCycleStartedAt;
        alert85 = currentCycleStartedAt;
        recordTrafficEvent(options.database, {
          accountId: acct.id,
          eventType: "quota_alert_95",
          summary: `${acct.display_name} (${acct.account_key}) reached ${pct}% quota (${formatGiB(currentUsed2xBytes)} / ${formatGiB(totalQuotaBytes)})`,
          createdAt: nowIso,
        });
        pendingWebhookAlerts.push(
          `[流量预警 95%] ${acct.display_name} (${acct.account_key}) 已用 ${formatGiB(currentUsed2xBytes)} / ${formatGiB(totalQuotaBytes)} (${pct}%)`,
        );
      } else if (ratio >= 0.85 && alert85 !== currentCycleStartedAt) {
        alert85 = currentCycleStartedAt;
        recordTrafficEvent(options.database, {
          accountId: acct.id,
          eventType: "quota_alert_85",
          summary: `${acct.display_name} (${acct.account_key}) reached ${pct}% quota (${formatGiB(currentUsed2xBytes)} / ${formatGiB(totalQuotaBytes)})`,
          createdAt: nowIso,
        });
        pendingWebhookAlerts.push(
          `[流量提醒 85%] ${acct.display_name} (${acct.account_key}) 已用 ${formatGiB(currentUsed2xBytes)} / ${formatGiB(totalQuotaBytes)} (${pct}%)`,
        );
      }
    }

    if (
      effectiveEndsMs !== null &&
      expiry.effectiveEndsAt !== null &&
      effectiveEndsMs > nowMs &&
      effectiveEndsMs - nowMs <= EXPIRY_WARNING_WINDOW_MS &&
      alertExpiry !== expiry.effectiveEndsAt
    ) {
      alertExpiry = expiry.effectiveEndsAt;
      const daysLeft = Math.max(1, Math.ceil((effectiveEndsMs - nowMs) / DAY_MS));
      recordTrafficEvent(options.database, {
        accountId: acct.id,
        eventType: "expiry_alert_3d",
        summary: `${acct.display_name} (${acct.account_key}) expires in ${daysLeft} day(s) (${expiry.effectiveEndsAt.slice(0, 10)})`,
        createdAt: nowIso,
      });
      pendingWebhookAlerts.push(
        `[到期提醒] ${acct.display_name} (${acct.account_key}) 将于 ${expiry.effectiveEndsAt.slice(0, 10)} 到期（剩余约 ${daysLeft} 天）`,
      );
    }

    options.database
      .prepare(
        `UPDATE traffic_accounts
         SET alert_85_cycle = ?, alert_95_cycle = ?, alert_100_cycle = ?, alert_expiry_target = ?
         WHERE id = ?`,
      )
      .run(alert85, alert95, alert100, alertExpiry, acct.id);

    // 5. Evaluate violation & off-air live broadcast protection
    if (
      currentStatus !== "active" &&
      currentStatus !== "pending_offair_disable"
    ) {
      continue;
    }

    const violationReason: "expired" | "quota" | null = isExpired
      ? "expired"
      : isOverQuota
        ? "quota"
        : null;

    if (violationReason === null) {
      if (currentStatus === "pending_offair_disable") {
        options.database
          .prepare(
            `UPDATE traffic_accounts
             SET status = 'active', pending_disable_reason = NULL, updated_at = ?
             WHERE id = ?`,
          )
          .run(nowIso, acct.id);
      }
      continue;
    }

    if (!offairConfirmed) {
      holdingOffairAccounts += 1;
      if (
        currentStatus !== "pending_offair_disable" ||
        currentPendingReason !== violationReason
      ) {
        options.database
          .prepare(
            `UPDATE traffic_accounts
             SET status = 'pending_offair_disable', pending_disable_reason = ?, updated_at = ?
             WHERE id = ?`,
          )
          .run(violationReason, nowIso, acct.id);
        recordTrafficEvent(options.database, {
          accountId: acct.id,
          eventType: "offair_protection_holding",
          summary: `Deferring ${violationReason} disable for ${acct.account_key} until 10m of verified off-air silence`,
          details: {
            violationReason,
            lastLiveActivityAt,
            maxUpKbps: Math.max(0, ...updatedLegSpeeds),
          },
          createdAt: nowIso,
        });
        pendingWebhookAlerts.push(
          `[直播保护待机] ${acct.display_name} (${acct.account_key}) 已达${violationReason === "expired" ? "到期时间" : "流量上限"}，将等待连续 10 分钟的下播确认后再停机`,
        );
      }
      continue;
    }

    if (unavailableMeter || acct.is_live_protected === 1 && bindings.some((binding) =>
      getNodeRoutingEvidence(options.database, binding.node_id, nowMs) !== "ready")) continue;

    // Hard Safety Lock #3: Check global observe_only mode, circuit breaker, and per-account auto_enforce
    if (
      settings.enforce_mode !== "auto_enforce" ||
      settings.circuit_breaker_tripped_at !== null ||
      acct.auto_enforce === 0
    ) {
      dryRunSkippedAccounts += 1;
      const existingDryRun = __trafficInternal.queryFirst(
        options.database,
        `SELECT id FROM traffic_control_events
         WHERE account_id = ? AND event_type = 'dry_run_would_disable' AND created_at >= ?
         LIMIT 1`,
        acct.id,
        currentCycleStartedAt,
      );
      if (existingDryRun === undefined) {
        recordTrafficEvent(options.database, {
          accountId: acct.id,
          eventType: "dry_run_would_disable",
          summary: `[Dry-Run] Would disable ${acct.account_key} (${violationReason}), skipped because observe_only / auto_enforce=0`,
          details: {
            violationReason,
            globalEnforceMode: settings.enforce_mode,
            accountAutoEnforce: acct.auto_enforce === 1,
            circuitBreakerActive: settings.circuit_breaker_tripped_at !== null,
          },
          createdAt: nowIso,
        });
      }
      continue;
    }

    disableCandidates.push({
      account: acct,
      bindings,
      reason: violationReason,
      currentUsed2xBytes,
      totalQuotaBytes,
      effectiveEndsAt: expiry.effectiveEndsAt,
    });
  }

  // 6. Batch Circuit Breaker Gate (>= 3 simultaneous auto-disables in one tick -> block ALL!)
  let circuitBreakerTripped = false;
  let autoDisabledAccounts = 0;

  if (disableCandidates.length >= BATCH_DISABLE_CIRCUIT_BREAKER_THRESHOLD) {
    circuitBreakerTripped = true;
    const candidateKeys = disableCandidates.map((c) => c.account.account_key);
    const reasonText = `Batch disable circuit breaker tripped: ${disableCandidates.length} accounts (${candidateKeys.join(", ")}) attempted to auto-disable in one tick`;
    options.database
      .prepare(
        `UPDATE traffic_control_settings
         SET circuit_breaker_tripped_at = ?, circuit_breaker_reason = ?, updated_at = ?
         WHERE id = 1`,
      )
      .run(nowIso, reasonText, nowIso);
    recordTrafficEvent(options.database, {
      eventType: "circuit_breaker_tripped",
      summary: reasonText,
      details: {
        candidateCount: disableCandidates.length,
        candidateKeys,
      },
      createdAt: nowIso,
    });
    pendingWebhookAlerts.push(
      `[紧急熔断拦截] 单轮轮询同时命中 ${disableCandidates.length} 个账户停机 (${candidateKeys.join(", ")})，已触发批量熔断锁并拦截全部停机操作，请管理员核查！`,
    );
  } else {
    for (const candidate of disableCandidates) {
      assertNotProtectedProbe({ accountKey: candidate.account.account_key });
      const canDisable = () => canDisableNow(candidate.account.id, candidate.reason, candidate.bindings);
      if (!canDisable()) continue;
      const syncResult = await reconcileAutomaticAccountDisable(options, candidate.account.id, canDisable);
      const stillEligible = canDisable();
      if (stillEligible && syncResult.verifiedDisabledLegs === candidate.bindings.length) {
        const targetStatus: TrafficAccountStatus =
          candidate.reason === "expired" ? "disabled_expired" : "disabled_quota";
        options.database
          .prepare(
            `UPDATE traffic_accounts
             SET status = ?, pending_disable_reason = NULL, updated_at = ?
             WHERE id = ?`,
          )
          .run(targetStatus, nowIso, candidate.account.id);
        autoDisabledAccounts += 1;
        recordTrafficEvent(options.database, {
          accountId: candidate.account.id,
          eventType: "auto_disabled",
          summary: `Auto-disabled ${candidate.account.account_key} (${candidate.reason}, 0 Xray restart)`,
          details: {
            reason: candidate.reason,
            used2xBytes: candidate.currentUsed2xBytes,
            totalQuotaBytes: candidate.totalQuotaBytes,
            effectiveEndsAt: candidate.effectiveEndsAt,
            syncedLegs: syncResult.syncedLegs,
            syncErrors: syncResult.errors,
          },
          createdAt: nowIso,
        });
        pendingWebhookAlerts.push(
          `[自动热停机] ${candidate.account.display_name} (${candidate.account.account_key}) 因${candidate.reason === "expired" ? "服务到期" : "流量耗尽"}已完成零重启热停机`,
        );
      } else {
        options.database.transaction(() => {
          if (stillEligible) {
            options.database.prepare(
              `UPDATE traffic_accounts SET status = 'pending_offair_disable',
                pending_disable_reason = ?, updated_at = ? WHERE id = ?`,
            ).run(candidate.reason, nowIso, candidate.account.id);
          }
          recordTrafficEvent(options.database, {
            accountId: candidate.account.id,
            eventType: "auto_disable_unconfirmed",
            summary: "Automatic disable awaiting verified relay readback",
            details: { bindings: syncResult.disableReadback, expectedLegs: candidate.bindings.length, stillEligible },
            createdAt: nowIso,
          });
        })();
      }
    }
  }

  // 7. Auto-apply any deferred :443 residential routes & pending residential exit mounts once an entire relay node is stream-idle (< 100 kbps + past 10m live grace)
  for (const [nodeId, nodeInfo] of reachableNodeClients.entries()) {
    const nodeRow = enabledNodes.find((n) => n.id === nodeId);
    if (
      nodeRow !== undefined &&
      getNodeRoutingEvidence(options.database, nodeId, nowMs) === "ready" &&
      !evaluateNodeStreamActivity(options.database, nodeId, nowMs).hasActiveStream
    ) {
      try {
        const flushedExits = await flushPendingResidentialExitSyncsForNode({
          database: options.database,
          encKeyring: options.encKeyring,
          xuiClient: options.xuiClient,
          allowLocalLoopback: options.allowLocalLoopback,
          nodeRow: nodeRow as unknown as Record<string, unknown> & {
            id: number;
            code: string;
          },
          nowIso,
          now: options.now ?? (() => new Date()),
        });
        if (flushedExits > 0) {
          pendingWebhookAlerts.push(
            `[空窗期家宽已同步] ${nodeInfo.code} 检测到整机无在播推流，已自动同步 ${flushedExits} 条待生效家宽出站配置`,
          );
        }
      } catch {
        // Keep deferred mounts queued for next idle tick if upstream Xray update fails
      }
    }
    try {
      const applied = await __trafficInternal.applyPendingRoutesForNode(
        options,
        nodeId,
      );
      if (applied.appliedCount > 0) {
        pendingWebhookAlerts.push(
          `[空窗期路由已生效] ${nodeInfo.code} 检测到整机无在播推流，已自动写入 ${applied.appliedCount} 条待生效 :443 住宅出口路由`,
        );
      }
    } catch {
      // Keep deferred routes queued for next idle tick if upstream Xray update fails
    }
  }

  // 8. Throttled background in-region residential exit health probe (every 5 minutes when enabled)
  if (
    options.enablePeriodicExitProbe === true &&
    options.xuiClient.testOutbounds !== undefined
  ) {
    const lastProbedMs = lastPeriodicExitProbeByDb.get(options.database) ?? 0;
    if (nowMs - lastProbedMs >= PERIODIC_EXIT_PROBE_INTERVAL_MS) {
      lastPeriodicExitProbeByDb.set(options.database, nowMs);
      try {
        await probeResidentialExitsHealth({
          database: options.database,
          encKeyring: options.encKeyring,
          xuiClient: options.xuiClient,
          webhookSender: options.webhookSender,
          now: options.now,
        });
      } catch {
        // Non-fatal background probe
      }
    }
  }

  for (const msg of pendingWebhookAlerts) {
    await dispatchWebhookSafe(webhookUrl, options.webhookSender, msg);
  }

  return {
    polledNodes,
    failedNodes,
    evaluatedAccounts: accounts.length,
    autoResetAccounts,
    holdingOffairAccounts,
    autoDisabledAccounts,
    dryRunSkippedAccounts,
    circuitBreakerTripped,
  };
}

export interface TrafficPollerScheduler {
  readonly stop: () => Promise<void>;
}

export function startTrafficPoller(
  options: TrafficServiceRuntimeOptions,
): TrafficPollerScheduler {
  let stopped = false;
  let timer: ReturnType<typeof setTimeout> | null = null;
  let currentRun: Promise<void> | null = null;
  let stopPromise: Promise<void> | null = null;

  const scheduleNext = (): void => {
    if (stopped) return;
    let intervalMs = 60_000;
    try {
      const row = __trafficInternal.readSettingsRow(options.database);
      intervalMs = Math.min(Math.max(row.poll_interval_sec, MIN_TRAFFIC_POLL_INTERVAL_SEC), 3600) * 1_000;
    } catch {
      intervalMs = 60_000;
    }
    timer = setTimeout(() => {
      if (stopped || currentRun !== null) return;
      currentRun = runTrafficPollTick(options)
        .then(() => undefined)
        .catch(() => undefined)
        .finally(() => {
          currentRun = null;
          scheduleNext();
        });
    }, intervalMs);
    timer.unref();
  };

  scheduleNext();

  return {
    stop: (): Promise<void> => {
      if (stopPromise === null) {
        stopped = true;
        if (timer !== null) {
          clearTimeout(timer);
          timer = null;
        }
        stopPromise = currentRun ?? Promise.resolve();
      }
      return stopPromise;
    },
  };
}
