import {
  __trafficInternal,
  assertNotProtectedProbe,
  BATCH_DISABLE_CIRCUIT_BREAKER_THRESHOLD,
  evaluateNodeStreamActivity,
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
  parseXrayResidentialTopology,
  type XuiClientRouteStatus,
  type XuiInboundSummary,
  type XuiParsedResidentialTopology,
  type XuiRemoteClient,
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

export async function runTrafficPollTick(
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

  const enabledNodes = options.database
    .prepare("SELECT * FROM xui_nodes WHERE is_enabled = 1 ORDER BY id ASC")
    .all() as XuiNodeRow[];

  const reachableNodeClients = new Map<
    number,
    {
      readonly code: string;
      readonly byEmail: Map<string, XuiRemoteClient>;
      readonly byInboundUuid: Map<string, XuiRemoteClient>;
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
      const byEmail = new Map<string, XuiRemoteClient>();
      const byInboundUuid = new Map<string, XuiRemoteClient>();
      for (const inbound of inbounds) {
        if (!inbound.enabled) continue;
        for (const c of inbound.clients) {
          byEmail.set(c.clientEmail.toLowerCase(), c);
          if (c.clientUuid.toLowerCase() !== c.clientEmail.toLowerCase()) {
            byInboundUuid.set(
              `${inbound.id}:${c.clientUuid.toLowerCase()}`,
              c,
            );
          }
        }
      }
      reachableNodeClients.set(node.id, {
        code: node.code,
        byEmail,
        byInboundUuid,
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
      failedNodes += 1;
      const errMsg =
        err instanceof Error ? err.message.slice(0, 180) : "Poll failed";
      options.database
        .prepare(
          `UPDATE xui_nodes
           SET last_synced_at = ?, last_sync_status = 'error', last_sync_error = ?, updated_at = ?
           WHERE id = ?`,
        )
        .run(nowIso, errMsg, nowIso, node.id);
    }
  }

  const accounts = options.database
    .prepare(`${__trafficInternal.JOINED_ACCOUNTS_QUERY} ORDER BY ta.id ASC`)
    .all() as PollAccountRow[];
  const allBindings = options.database
    .prepare(
      `SELECT b.*, n.code AS node_code, n.label AS node_label, n.billing_multiplier
       FROM traffic_account_bindings b
       JOIN xui_nodes n ON n.id = b.node_id
       ORDER BY b.id ASC`,
    )
    .all() as PollBindingRow[];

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

  for (const acct of accounts) {
    const bindings = bindingsByAccount.get(acct.id) ?? [];

    // 1. Water-meter 2X delta, separate inbound_remark / client_comment sync, & :443 email mismatch watch
    let added2xBytes = 0;
    let sawLiveSpeed = false;
    const updatedLegSpeeds: number[] = [];

    for (const b of bindings) {
      const nodeClients = reachableNodeClients.get(b.node_id);
      if (nodeClients === undefined) {
        updatedLegSpeeds.push(b.current_up_kbps);
        if (b.current_up_kbps >= LIVE_ACTIVE_UP_KBPS) {
          sawLiveSpeed = true;
        }
        continue;
      }
      const remote =
        nodeClients.byInboundUuid.get(
          `${b.inbound_id}:${b.client_uuid.toLowerCase()}`,
        ) ?? nodeClients.byEmail.get(b.client_email.toLowerCase());
      if (remote === undefined) {
        updatedLegSpeeds.push(0);
        continue;
      }

      const elapsedSec =
        b.last_polled_at !== null && Number.isFinite(Date.parse(b.last_polled_at))
          ? Math.max(1, (nowMs - Date.parse(b.last_polled_at)) / 1000)
          : Math.max(15, settings.poll_interval_sec);

      let rawDeltaUp =
        remote.rawUp >= b.last_raw_up ? remote.rawUp - b.last_raw_up : remote.rawUp;
      let rawDeltaDown =
        remote.rawDown >= b.last_raw_down
          ? remote.rawDown - b.last_raw_down
          : remote.rawDown;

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

      const upKbps = Math.round((rawDeltaUp * 8) / 1000 / elapsedSec);
      const downKbps = Math.round((rawDeltaDown * 8) / 1000 / elapsedSec);
      updatedLegSpeeds.push(upKbps);
      if (upKbps >= LIVE_ACTIVE_UP_KBPS) {
        sawLiveSpeed = true;
      }

      added2xBytes += (rawDeltaUp + rawDeltaDown) * b.billing_multiplier;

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
          pendingWebhookAlerts.push(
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
          remote.rawUp,
          remote.rawDown,
          upKbps,
          downKbps,
          remote.enabled ? 1 : 0,
          nowIso,
          nowIso,
          b.id,
        );
    }

    let currentMonthlyQuotaBytes = acct.monthly_quota_bytes;
    let currentUsed2xBytes = acct.cycle_used_2x_bytes + added2xBytes;
    let currentExtraQuotaBytes = acct.extra_quota_bytes;
    let currentStatus = acct.status;
    let currentPendingReason = acct.pending_disable_reason;
    let currentCycleStartedAt = acct.cycle_started_at;
    let currentCycleResetAt = acct.cycle_reset_at;
    let lastLiveActivityAt = sawLiveSpeed ? nowIso : acct.last_live_activity_at;
    let alert85 = acct.alert_85_cycle;
    let alert95 = acct.alert_95_cycle;
    let alert100 = acct.alert_100_cycle;
    let alertExpiry = acct.alert_expiry_target;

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

    const expiry = __trafficInternal.computeEffectiveExpiry(acct as never);
    const effectiveEndsMs =
      expiry.effectiveEndsAt !== null &&
      Number.isFinite(Date.parse(expiry.effectiveEndsAt))
        ? Date.parse(expiry.effectiveEndsAt)
        : null;
    const isExpired = effectiveEndsMs !== null && effectiveEndsMs <= nowMs;

    let didCycleReset = false;

    // 2. Automatic 30-day rolling cycle reset (if subscription itself is NOT expired)
    if (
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
      if (canAutoMutateRemoteOnCycleReset) {
        await __trafficInternal.reconcileAccountRemoteCaps(options, acct.id, {
          resetTraffic: true,
          setEnabled: shouldReenable ? true : undefined,
          forceSingleLegCapSync: acct.is_live_protected === 0,
        });
      }

      recordTrafficEvent(options.database, {
        accountId: acct.id,
        eventType: "cycle_auto_reset",
        summary: `Auto-reset ${acct.cycle_days}-day quota cycle for ${acct.account_key}`,
        details: {
          restoredActive: shouldReenable,
          nextResetAt: currentCycleResetAt,
          remoteResetExecuted: canAutoMutateRemoteOnCycleReset,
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
    const shouldRestoreAfterRenewal =
      !isExpired &&
      !isOverQuota &&
      (currentStatus === "disabled_expired" ||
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
      !didCycleReset &&
      (shouldRestoreAfterRenewal ||
        externalExpiryChanged ||
        entitlementQuotaChanged ||
        acct.pending_remote_quota_sync === 1)
    ) {
      if (isCurrentlyDisabled && !shouldRestoreAfterRenewal) {
        if (acct.pending_remote_quota_sync === 1 && canEnforceDisabledRetry) {
          await __trafficInternal.reconcileAccountRemoteCaps(options, acct.id, {
            setEnabled: false,
          });
        }
      } else {
        await __trafficInternal.reconcileAccountRemoteCaps(options, acct.id, {
          setEnabled: shouldRestoreAfterRenewal ? true : undefined,
          forceSingleLegCapSync: acct.is_live_protected === 0,
        });
      }
      if (shouldRestoreAfterRenewal) {
        currentStatus = "active";
        currentPendingReason = null;
        alertExpiry = null;
        options.database
          .prepare(
            `UPDATE traffic_accounts
             SET status = 'active', pending_disable_reason = NULL, alert_expiry_target = NULL, updated_at = ?
             WHERE id = ?`,
          )
          .run(nowIso, acct.id);
        recordTrafficEvent(options.database, {
          accountId: acct.id,
          eventType: "auto_reenabled_after_renewal",
          summary: `Restored ${acct.account_key} after service/grant renewal or plan upgrade`,
          details: {
            effectiveEndsAt: expiry.effectiveEndsAt,
            monthlyQuotaBytes: currentMonthlyQuotaBytes,
          },
          createdAt: nowIso,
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

    const anyLegNotSilent = updatedLegSpeeds.some(
      (kbps) => kbps >= OFFAIR_SILENCE_MAX_UP_KBPS,
    );
    const withinLiveGrace =
      lastLiveActivityAt !== null &&
      Number.isFinite(Date.parse(lastLiveActivityAt)) &&
      nowMs - Date.parse(lastLiveActivityAt) < OFFAIR_GRACE_MS;

    if (acct.is_live_protected === 1 && (anyLegNotSilent || withinLiveGrace)) {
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
          summary: `Live stream active on ${acct.account_key}; deferring ${violationReason} disable until 10m off-air silence`,
          details: {
            violationReason,
            lastLiveActivityAt,
            maxUpKbps: Math.max(0, ...updatedLegSpeeds),
          },
          createdAt: nowIso,
        });
        pendingWebhookAlerts.push(
          `[直播保护待机] ${acct.display_name} (${acct.account_key}) 已达${violationReason === "expired" ? "到期时间" : "流量上限"}，检测到直播推流中，已自动挂起等待下播满 10 分钟后再停机`,
        );
      }
      continue;
    }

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
      const syncResult = await __trafficInternal.reconcileAccountRemoteCaps(
        options,
        candidate.account.id,
        { setEnabled: false },
      );
      if (syncResult.syncedLegs > 0 || candidate.bindings.length === 0) {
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
      }
    }
  }

  // 7. Auto-apply any deferred :443 residential routes & pending residential exit mounts once an entire relay node is stream-idle (< 100 kbps + past 10m live grace)
  for (const [nodeId, nodeInfo] of reachableNodeClients.entries()) {
    const nodeRow = enabledNodes.find((n) => n.id === nodeId);
    if (
      nodeRow !== undefined &&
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
      intervalMs = Math.min(Math.max(row.poll_interval_sec, 15), 3600) * 1_000;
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
