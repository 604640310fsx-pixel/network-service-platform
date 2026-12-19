import { commitRouterMeter, composeRouterMeter } from "./router-managed-meter.js";
import {
  appliedRouterOperations, awaitRouterRuntime, byRouterAccount, canonicalRouterIp, finishRouterRelease, freezeRouterLease, performRouterMutation, readRouterRetirement, requireRouterRetirement,
  knownRouterFixedEmails, requireRouterFixedRouting, routerBindingPlan, routerManagementTarget, startRouterRelease, RouterSlotError, type RouterRetirementProof, type RouterManagedMeterProof,
} from "./router-slot-leases.js";
import { readRouterDelivery } from "./router-onboarding-state.js";
import { randomBytes, randomUUID } from "node:crypto";
import { lookup as dnsLookupAsync } from "node:dns/promises";
import { isIP } from "node:net";

import type { DatabaseConnection } from "../db.js";
import type { MonitorTargetCatalog } from "../monitor/target-catalog.js";
import { openGrantForAdmin } from "../payment/admin-services.js";
import { PaymentDomainError } from "../payment/commerce.js";
import {
  encryptGrantDeliveryItem,
  encryptServiceDeliveryItem,
} from "../payment/delivery-crypto.js";
import { openService } from "../payment/orders.js";
import { addCalendarMonths } from "../payment/service-change.js";
import type { TokenHmacKeyring } from "../session/session-token.js";
import {
  decryptTrafficSecret,
  encryptNoCredentialEnvelope,
  encryptTrafficSecret,
  generateSubscriptionToken,
  hashSubscriptionToken,
  isVerifiedNoCredentialEnvelope,
  maskSecretUrl,
} from "./traffic-crypto.js";
import { assertResidentialExitAssignable } from "./residential-exit-service.js";
import {
  applySurgicalPort443ClientRoute,
  hasInboundCatchAllBlackhole,
  hasPort443CatchAllBlackhole,
  hasVerifiedXuiCounters,
  indexXuiClients,
  inferExistingPort443ChannelMode,
  normalizeXuiBaseUrl,
  parseXrayResidentialTopology,
  removeSurgicalPort443ClientRoute,
  XuiClientError,
  type TrafficWebhookSender,
  type XuiClient,
  type XuiClientRouteStatus,
  type XuiExitGroupSummary,
  type XuiInboundSummary,
  type XuiNodeAuth,
  type XuiParsedResidentialTopology,
  type XuiPort443ChannelMode,
  type XuiRemoteClient,
} from "./xui-client.js";

export const PROTECTED_PROBE_PORT = 20001;
export const LIVE_ACTIVE_UP_KBPS = 300;
export const OFFAIR_SILENCE_MAX_UP_KBPS = 100;
export const OFFAIR_GRACE_MS = 10 * 60 * 1_000;
export const MIN_TRAFFIC_POLL_INTERVAL_SEC = 15;
export const BATCH_DISABLE_CIRCUIT_BREAKER_THRESHOLD = 3;
export const MAX_REASONABLE_TICK_RAW_DELTA_BYTES = 500 * 1024 * 1024 * 1024;
export const EXPIRY_WARNING_WINDOW_MS = 3 * 24 * 60 * 60 * 1_000;
const DAY_MS = 24 * 60 * 60 * 1_000;
const GiB = 1024 * 1024 * 1024;

const PROBE_KEYWORD_PATTERN = /(?:监控|\bmonitor\b|\bprobe\b)/i;
const GENERIC_DATE_REMARK_PATTERN = /^(?:\d{1,2}[-/.月]\d{1,2}(?:日)?(?:到期)?|到期|测试|客户)$/i;
const STRUCTURED_EMAIL_PATTERN =
  /^(live|app|bak|backup)-([a-z0-9][a-z0-9_-]{1,48}?)(?:-(?:0\d|\d+|e\d+|old\d+|bak|backup|app|live))?$/i;

export type EnforceMode = "observe_only" | "auto_enforce";
export type TrafficAccountStatus =
  | "active"
  | "pending_offair_disable"
  | "disabled_quota"
  | "disabled_expired"
  | "disabled_manual";
export type TrafficBindingRole = "primary" | "live" | "app" | "backup";
export type NodeRoutingEvidence = "ready" | "never" | "stale" | "failed" | "unreliable";

export class TrafficControlDomainError extends Error {
  constructor(
    public readonly statusCode: 400 | 403 | 404 | 409 | 502 | 503,
    public readonly code: string,
    message?: string,
  ) {
    super(message ?? code);
    this.name = "TrafficControlDomainError";
  }
}

export interface TrafficControlSettingsView {
  readonly enforceMode: EnforceMode;
  readonly pollIntervalSec: number;
  readonly hasWebhook: boolean;
  readonly maskedWebhookUrl: string | null;
  readonly circuitBreakerTrippedAt: string | null;
  readonly circuitBreakerReason: string | null;
  readonly updatedAt: string;
}

export interface XuiNodeExitSummaryView {
  readonly exitKey: string;
  readonly targetHost: string;
  readonly note: string | null;
  readonly region: string | null;
  readonly exitDomain: string | null;
  readonly exitIp: string | null;
  readonly displayLabel: string;
  readonly liveTag: string | null;
  readonly appTag: string | null;
  readonly wgTag: string | null;
  readonly primaryAccountCount: number;
  readonly backupAccountCount: number;
  readonly primaryAccountNames: readonly string[];
  readonly backupAccountNames: readonly string[];
}

export interface ResidentialExitAccountMountView {
  readonly accountId: number;
  readonly accountKey: string;
  readonly displayName: string;
  readonly linkedOwnerEmail: string | null;
  readonly status: TrafficAccountStatus;
  readonly isCurrentlyStreaming: boolean;
  readonly nodeCodes: readonly string[];
  readonly clientEmails: readonly string[];
  readonly isPendingApply: boolean;
}

export interface ResidentialExitRelaySummaryView {
  readonly nodeId: number;
  readonly nodeCode: string;
  readonly nodeLabel: string;
  readonly nodeRegion: string | null;
  readonly nodeDomain: string | null;
  readonly nodeIp: string | null;
  readonly relayHost: string | null;
}

export interface ResidentialExitTopologyView {
  readonly exitKey: string;
  readonly targetHost: string;
  readonly note: string | null;
  readonly region: string | null;
  readonly exitDomain: string | null;
  readonly exitIp: string | null;
  readonly displayLabel: string;
  readonly nodeIds: readonly number[];
  readonly nodeCodes: readonly string[];
  readonly relays: readonly ResidentialExitRelaySummaryView[];
  readonly liveTags: readonly string[];
  readonly appTags: readonly string[];
  readonly wgTags: readonly string[];
  readonly primaryAccounts: readonly ResidentialExitAccountMountView[];
  readonly backupAccounts: readonly ResidentialExitAccountMountView[];
}

export interface CrossNodeClientSearchItem {
  readonly nodeId: number;
  readonly nodeCode: string;
  readonly nodeLabel: string;
  readonly nodeRegion: string | null;
  readonly nodeDomain: string | null;
  readonly nodeIp: string | null;
  readonly nodeRelayHost: string | null;
  readonly inboundId: number;
  readonly inboundPort: number;
  readonly inboundProtocol: string;
  readonly inboundRemark: string;
  readonly clientUuid: string;
  readonly clientEmail: string;
  readonly comment: string;
  readonly remoteEnabled: boolean;
  readonly currentUsed2xBytes: number;
  readonly exitGroupKey: string | null;
  readonly exitLabel: string | null;
  readonly exitRegion: string | null;
  readonly exitDomain: string | null;
  readonly exitIp: string | null;
  readonly outboundTag: string | null;
  readonly routeStatus: XuiClientRouteStatus;
  readonly isWgCarrierOnly: boolean;
  readonly boundAccountId: number | null;
  readonly boundAccountKey: string | null;
  readonly boundDisplayName: string | null;
  readonly boundOwnerEmail: string | null;
}

export interface XuiNodeView {
  readonly id: number;
  readonly code: string;
  readonly label: string;
  readonly region: string | null;
  readonly relayDomain: string | null;
  readonly relayIp: string | null;
  readonly relayHost: string | null;
  readonly publicHost: string | null;
  readonly maskedBaseUrl: string;
  readonly billingMultiplier: 1 | 2;
  readonly isEnabled: boolean;
  readonly bindingCount: number;
  readonly lastSyncedAt: string | null;
  readonly lastSyncStatus: "never" | "ok" | "error";
  readonly lastSyncError: string | null;
  readonly hasActiveStream: boolean;
  readonly hasStreamingTraffic: boolean;
  readonly hasGraceProtection: boolean;
  readonly routingEvidence: NodeRoutingEvidence;
  readonly routingEvidenceExpiresAt: string | null;
  readonly observedUplinkKbps: number | null;
  readonly observedDownlinkKbps: number | null;
  readonly activeStreamSummary: string | null;
  readonly pendingRouteCount: number;
  readonly latestSnapshotAt: string | null;
  readonly exitGroups: readonly XuiNodeExitSummaryView[];
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface TrafficBindingView {
  readonly id: number;
  readonly nodeId: number;
  readonly nodeCode: string;
  readonly nodeLabel: string;
  readonly nodeRegion: string | null;
  readonly nodeDomain: string | null;
  readonly nodeIp: string | null;
  readonly nodeRelayHost: string | null;
  readonly billingMultiplier: 1 | 2;
  readonly inboundId: number;
  readonly inboundPort: number;
  readonly inboundRemark: string;
  readonly clientComment: string;
  readonly clientUuid: string;
  readonly clientEmail: string;
  readonly emailMismatchAlert: string | null;
  readonly subId: string;
  readonly role: TrafficBindingRole;
  readonly exitGroupKey: string | null;
  readonly exitNote: string | null;
  readonly exitRegion: string | null;
  readonly exitDomain: string | null;
  readonly exitIp: string | null;
  readonly exitLabel: string | null;
  readonly outboundTag: string | null;
  readonly routeStatus: XuiClientRouteStatus;
  readonly desiredExitGroupKey: string | null;
  readonly desiredExitLabel: string | null;
  readonly desiredExitRegion: string | null;
  readonly desiredExitDomain: string | null;
  readonly desiredExitIp: string | null;
  readonly excludeFromSub: boolean;
  readonly isBackupExit: boolean;
  readonly lastRawUp: number;
  readonly lastRawDown: number;
  readonly legUsed2xBytes: number;
  readonly currentUpKbps: number;
  readonly currentDownKbps: number;
  readonly remoteEnabled: boolean;
  readonly lastPolledAt: string | null;
}

export interface TrafficAccountView {
  readonly id: number;
  readonly accountKey: string;
  readonly displayName: string;
  readonly serviceId: number | null;
  readonly grantId: number | null;
  readonly linkedOwnerEmail: string | null;
  readonly linkedReferenceLabel: string | null;
  readonly linkedDeliveryStatus: "pending_open" | "open" | null;
  readonly expirySource: "service" | "grant" | "standalone" | "none";
  readonly effectiveEndsAt: string | null;
  readonly standaloneEndsAt: string | null;
  readonly monthlyQuotaBytes: number;
  readonly extraQuotaBytes: number;
  readonly totalQuotaBytes: number;
  readonly cycleUsed2xBytes: number;
  readonly usageRatio: number | null;
  readonly cycleDays: number;
  readonly cycleStartedAt: string;
  readonly cycleResetAt: string | null;
  readonly isLiveProtected: boolean;
  readonly autoEnforce: boolean;
  readonly pendingRemoteQuotaSync: boolean;
  readonly hasUnattributedCycleUsage: boolean;
  readonly latestUnattributedSample: {
    readonly from: string | null; readonly to: string | null;
    readonly rawBytes: number; readonly weightedBytes: number;
  } | null;
  readonly enableConfirmationPending: boolean;
  readonly enableRetryMode: "automatic" | "manual" | null;
  readonly pendingEnableLegs: readonly EnableReadback[];
  readonly disableConfirmationPending: boolean;
  readonly pendingDisableLegs: readonly { readonly bindingId: number; readonly state: "disabled" | "enabled" | "unconfirmed" }[];
  readonly status: TrafficAccountStatus;
  readonly pendingDisableReason: "quota" | "expired" | null;
  readonly lastLiveActivityAt: string | null;
  readonly isCurrentlyStreaming: boolean;
  readonly hasAggregatedSubToken: boolean;
  readonly note: string | null;
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly bindings: readonly TrafficBindingView[];
}

export interface TrafficControlEventView {
  readonly id: number;
  readonly accountId: number | null;
  readonly accountKey: string | null;
  readonly nodeId: number | null;
  readonly nodeCode: string | null;
  readonly eventType: string;
  readonly actorAdminId: number | null;
  readonly summary: string;
  readonly details: Record<string, unknown>;
  readonly createdAt: string;
}

export interface ScanImportCandidate {
  readonly candidateId: string;
  readonly nodeId: number;
  readonly nodeCode: string;
  readonly nodeLabel: string;
  readonly nodeRegion: string | null;
  readonly nodeDomain: string | null;
  readonly nodeIp: string | null;
  readonly nodeRelayHost: string | null;
  readonly billingMultiplier: 1 | 2;
  readonly inboundId: number;
  readonly inboundPort: number;
  readonly inboundProtocol: string;
  readonly inboundRemark: string;
  readonly clientComment: string;
  readonly clientUuid: string;
  readonly clientEmail: string;
  readonly subId: string;
  readonly remoteEnabled: boolean;
  readonly rawUp: number;
  readonly rawDown: number;
  readonly currentUsed2xBytes: number;
  readonly suggestedQuota2xBytes: number | null;
  readonly suggestedCycleDays: number;
  readonly suggestedEndsAt: string | null;
  readonly suggestedAccountKey: string;
  readonly suggestedDisplayName: string;
  readonly suggestedRole: TrafficBindingRole;
  readonly suggestedIsLiveProtected: boolean;
  readonly exitGroupKey: string | null;
  readonly exitLabel: string | null;
  readonly exitRegion: string | null;
  readonly exitDomain: string | null;
  readonly exitIp: string | null;
  readonly outboundTag: string | null;
  readonly routeStatus: XuiClientRouteStatus;
  readonly warnings: readonly string[];
}

export interface ScanNodesForImportResult {
  readonly scannedNodes: number;
  readonly nodeErrors: ReadonlyArray<{
    readonly nodeId: number;
    readonly nodeCode: string;
    readonly error: string;
  }>;
  readonly filteredDisabledInboundClients: number;
  readonly filteredProbeClients: number;
  readonly skippedAlreadyBoundClients: number;
  readonly candidates: readonly ScanImportCandidate[];
}

export interface LinkableServiceTargetItem {
  readonly serviceId: number;
  readonly orderRef: string;
  readonly ownerEmail: string | null;
  readonly contact: string | null;
  readonly serviceStatus: "pending_open" | "open";
  readonly typeId: string;
  readonly regionId: string;
  readonly ispId: string;
  readonly specId: string | null;
  readonly durationId: string;
  readonly suggestedQuota2xBytes: number;
  readonly suggestedDurationMonths: number;
  readonly endsAt: string | null;
  readonly boundAccountId: number | null;
}

export interface LinkableGrantTargetItem {
  readonly grantId: number;
  readonly label: string;
  readonly ownerEmail: string;
  readonly deliveryStatus: "pending_open" | "open";
  readonly typeId: string | null;
  readonly specId: string | null;
  readonly durationId: string | null;
  readonly suggestedQuota2xBytes: number;
  readonly suggestedDurationMonths: number;
  readonly endsAt: string | null;
  readonly boundAccountId: number | null;
}

export interface LinkableTargetView {
  readonly services: readonly LinkableServiceTargetItem[];
  readonly grants: readonly LinkableGrantTargetItem[];
}

export interface DeliverToBuyerInput {
  readonly enabled: boolean;
  readonly monitorTargetKey?: string | null;
  readonly lineLabel?: string;
  readonly allowUnbound?: boolean;
}

export interface TrafficServiceRuntimeOptions {
  readonly database: DatabaseConnection;
  readonly encKeyring: TokenHmacKeyring;
  readonly deliveryEncKeyring?: TokenHmacKeyring | null;
  readonly xuiClient: XuiClient;
  readonly webhookSender?: TrafficWebhookSender;
  readonly monitorTargetCatalog?: MonitorTargetCatalog | null;
  readonly publicWebOrigin?: string;
  readonly allowLocalLoopback?: boolean;
  readonly enablePeriodicExitProbe?: boolean;
  readonly now?: () => Date;
}

function resolveNow(now?: () => Date): Date {
  const value = (now ?? (() => new Date()))();
  if (!Number.isFinite(value.getTime())) {
    throw new Error("Traffic control clock returned invalid Date");
  }
  return value;
}

export function inferCatalogQuota2xBytes(
  typeId: string | null,
  specId: string | null,
): number {
  const s = (specId ?? "").toLowerCase();
  if (/(?:^|-)1t(?:$|-)|1000g/i.test(s)) return 1000 * GiB;
  if (/500g/i.test(s)) return 500 * GiB;
  if (/300g/i.test(s)) return 300 * GiB;
  if (/200g/i.test(s)) return 200 * GiB;
  if (typeId === "local-isp" || typeId === "us-local-carrier") return 200 * GiB;
  return 1000 * GiB;
}

export function inferDurationMonths(
  durationId: string | null,
  explicitMonths?: number | null,
): number {
  if (
    typeof explicitMonths === "number" &&
    Number.isSafeInteger(explicitMonths) &&
    explicitMonths > 0
  ) {
    return explicitMonths;
  }
  const m = /^month-(\d+)$/i.exec(durationId ?? "");
  if (m !== null) {
    const parsed = Number.parseInt(m[1]!, 10);
    if (Number.isSafeInteger(parsed) && parsed > 0 && parsed <= 36) {
      return parsed;
    }
  }
  return 1;
}

function resolveCanonicalHttpsOrigin(publicWebOrigin?: string): string {
  if (publicWebOrigin !== undefined && publicWebOrigin.trim() !== "") {
    try {
      const parsed = new URL(publicWebOrigin.trim());
      if (parsed.protocol === "https:") {
        return parsed.origin;
      }
    } catch {
      // fall through
    }
  }
  return "https://console.example.invalid";
}

function hasConfiguredHttpsPublicWebOrigin(publicWebOrigin?: string): boolean {
  if (publicWebOrigin === undefined || publicWebOrigin.trim() === "") {
    return false;
  }
  try {
    const parsed = new URL(publicWebOrigin.trim());
    const host = parsed.hostname.trim().toLowerCase();
    return (
      parsed.protocol === "https:" &&
      host.length > 0 &&
      host !== "localhost" &&
      !host.endsWith(".invalid")
    );
  } catch {
    return false;
  }
}

const SUB_LINK_CACHE_FRESH_TTL_MS = 30_000;
const SUB_LINK_CACHE_MAX_STALE_MS = 24 * 60 * 60 * 1_000;

interface CachedBindingShareLinks {
  readonly nodeId: number;
  readonly fingerprint: string;
  readonly links: readonly string[];
  readonly fetchedAtMs: number;
}

const BINDING_SHARE_LINKS_CACHE = new WeakMap<
  DatabaseConnection,
  Map<number, CachedBindingShareLinks>
>();

function getBindingShareLinksCacheMap(
  database: DatabaseConnection,
): Map<number, CachedBindingShareLinks> {
  let map = BINDING_SHARE_LINKS_CACHE.get(database);
  if (map === undefined) {
    map = new Map<number, CachedBindingShareLinks>();
    BINDING_SHARE_LINKS_CACHE.set(database, map);
  }
  return map;
}

function invalidateBindingShareLinksCache(
  database: DatabaseConnection,
  bindingId: number,
): void {
  BINDING_SHARE_LINKS_CACHE.get(database)?.delete(bindingId);
}

function invalidateNodeShareLinksCache(
  database: DatabaseConnection,
  nodeId: number,
): void {
  const map = BINDING_SHARE_LINKS_CACHE.get(database);
  if (map === undefined) return;
  for (const [bindingId, entry] of map) {
    if (entry.nodeId === nodeId) {
      map.delete(bindingId);
    }
  }
}

export function isProtectedProbeIdentifier(input: {
  readonly inboundPort?: number;
  readonly inboundRemark?: string;
  readonly clientComment?: string;
  readonly clientEmail?: string;
  readonly accountKey?: string;
}): boolean {
  if (input.inboundPort === PROTECTED_PROBE_PORT) {
    return true;
  }
  const combined = [
    input.inboundRemark ?? "",
    input.clientComment ?? "",
    input.clientEmail ?? "",
    input.accountKey ?? "",
  ].join(" ");
  return PROBE_KEYWORD_PATTERN.test(combined);
}

export function assertNotProtectedProbe(input: {
  readonly inboundPort?: number;
  readonly inboundRemark?: string;
  readonly clientComment?: string;
  readonly clientEmail?: string;
  readonly accountKey?: string;
}): void {
  if (isProtectedProbeIdentifier(input)) {
    throw new TrafficControlDomainError(
      403,
      "protected_probe_account",
      "Port 20001 and monitoring probe accounts are hard-protected from traffic control",
    );
  }
}

export function recordTrafficEvent(
  database: DatabaseConnection,
  input: {
    readonly accountId?: number | null;
    readonly nodeId?: number | null;
    readonly eventType: string;
    readonly actorAdminId?: number | null;
    readonly summary: string;
    readonly details?: Record<string, unknown>;
    readonly createdAt: string;
  },
): void {
  database
    .prepare(
      `INSERT INTO traffic_control_events (
         account_id, node_id, event_type, actor_admin_id, summary, details_json, created_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
    )
    .run(
      input.accountId ?? null,
      input.nodeId ?? null,
      input.eventType,
      input.actorAdminId ?? null,
      input.summary,
      JSON.stringify(input.details ?? {}),
      input.createdAt,
    );
}

interface SettingsRow {
  readonly id: number;
  readonly enforce_mode: EnforceMode;
  readonly poll_interval_sec: number;
  readonly webhook_key_version: number | null;
  readonly webhook_nonce: Buffer | null;
  readonly webhook_ciphertext: Buffer | null;
  readonly webhook_tag: Buffer | null;
  readonly circuit_breaker_tripped_at: string | null;
  readonly circuit_breaker_reason: string | null;
  readonly updated_at: string;
}

function queryFirst<T = Record<string, unknown>>(
  database: DatabaseConnection,
  sql: string,
  ...params: readonly unknown[]
): T | undefined {
  return (database.prepare(sql).all(...params) as T[])[0];
}

function readSettingsRow(database: DatabaseConnection): SettingsRow {
  const row = queryFirst<SettingsRow>(
    database,
    "SELECT * FROM traffic_control_settings WHERE id = 1",
  );
  if (row === undefined) {
    throw new TrafficControlDomainError(503, "traffic_settings_missing");
  }
  return row;
}

function decryptOptionalWebhook(
  row: SettingsRow,
  encKeyring: TokenHmacKeyring,
): string | null {
  if (
    row.webhook_key_version === null ||
    row.webhook_nonce === null ||
    row.webhook_ciphertext === null ||
    row.webhook_tag === null
  ) {
    return null;
  }
  return decryptTrafficSecret(
    {
      keyVersion: row.webhook_key_version,
      nonce: row.webhook_nonce,
      ciphertext: row.webhook_ciphertext,
      tag: row.webhook_tag,
    },
    "traffic_webhook",
    "settings:1",
    encKeyring,
  );
}

export function getTrafficControlSettings(
  database: DatabaseConnection,
  encKeyring: TokenHmacKeyring,
): TrafficControlSettingsView {
  const row = readSettingsRow(database);
  const webhook = decryptOptionalWebhook(row, encKeyring);
  return {
    enforceMode: row.enforce_mode,
    pollIntervalSec: row.poll_interval_sec,
    hasWebhook: webhook !== null,
    maskedWebhookUrl: webhook === null ? null : maskSecretUrl(webhook),
    circuitBreakerTrippedAt: row.circuit_breaker_tripped_at,
    circuitBreakerReason: row.circuit_breaker_reason,
    updatedAt: row.updated_at,
  };
}

export function updateTrafficControlSettings(
  options: Pick<
    TrafficServiceRuntimeOptions,
    "database" | "encKeyring" | "allowLocalLoopback" | "now"
  >,
  patch: {
    readonly enforceMode?: EnforceMode;
    readonly pollIntervalSec?: number;
    readonly webhookUrl?: string | null;
  },
  adminUserId: number,
): TrafficControlSettingsView {
  const nowIso = resolveNow(options.now).toISOString();
  const current = readSettingsRow(options.database);
  const enforceMode = patch.enforceMode ?? current.enforce_mode;
  const pollIntervalSec = patch.pollIntervalSec ?? current.poll_interval_sec;
  if (
    !Number.isSafeInteger(pollIntervalSec) ||
    pollIntervalSec < MIN_TRAFFIC_POLL_INTERVAL_SEC ||
    pollIntervalSec > 3600
  ) {
    throw new TrafficControlDomainError(400, "invalid_poll_interval");
  }

  let webhookKeyVersion = current.webhook_key_version;
  let webhookNonce = current.webhook_nonce;
  let webhookCiphertext = current.webhook_ciphertext;
  let webhookTag = current.webhook_tag;

  if (patch.webhookUrl !== undefined) {
    if (patch.webhookUrl === null || patch.webhookUrl.trim() === "") {
      webhookKeyVersion = null;
      webhookNonce = null;
      webhookCiphertext = null;
      webhookTag = null;
    } else {
      try {
        const normalized = normalizeXuiBaseUrl(
          patch.webhookUrl,
          options.allowLocalLoopback === true,
        );
        const encrypted = encryptTrafficSecret(
          normalized.toString(),
          "traffic_webhook",
          "settings:1",
          options.encKeyring,
        );
        webhookKeyVersion = encrypted.keyVersion;
        webhookNonce = encrypted.nonce;
        webhookCiphertext = encrypted.ciphertext;
        webhookTag = encrypted.tag;
      } catch (err) {
        if (err instanceof XuiClientError) {
          throw new TrafficControlDomainError(400, err.code, err.message);
        }
        throw err;
      }
    }
  }

  const tx = options.database.transaction(() => {
    options.database
      .prepare(
        `UPDATE traffic_control_settings
         SET enforce_mode = ?,
             poll_interval_sec = ?,
             webhook_key_version = ?,
             webhook_nonce = ?,
             webhook_ciphertext = ?,
             webhook_tag = ?,
             updated_at = ?
         WHERE id = 1`,
      )
      .run(
        enforceMode,
        pollIntervalSec,
        webhookKeyVersion,
        webhookNonce,
        webhookCiphertext,
        webhookTag,
        nowIso,
      );
    recordTrafficEvent(options.database, {
      eventType: "settings_updated",
      actorAdminId: adminUserId,
      summary: `Traffic settings updated (mode=${enforceMode}, interval=${pollIntervalSec}s)`,
      details: {
        enforceMode,
        pollIntervalSec,
        webhookConfigured: webhookKeyVersion !== null,
      },
      createdAt: nowIso,
    });
  });
  tx();

  return getTrafficControlSettings(options.database, options.encKeyring);
}

export function resetTrafficCircuitBreaker(
  database: DatabaseConnection,
  encKeyring: TokenHmacKeyring,
  adminUserId: number,
  now?: () => Date,
): TrafficControlSettingsView {
  const nowIso = resolveNow(now).toISOString();
  const tx = database.transaction(() => {
    database
      .prepare(
        `UPDATE traffic_control_settings
         SET circuit_breaker_tripped_at = NULL,
             circuit_breaker_reason = NULL,
             updated_at = ?
         WHERE id = 1`,
      )
      .run(nowIso);
    recordTrafficEvent(database, {
      eventType: "circuit_breaker_reset",
      actorAdminId: adminUserId,
      summary: "Batch disable circuit breaker manually reset by admin",
      createdAt: nowIso,
    });
  });
  tx();
  return getTrafficControlSettings(database, encKeyring);
}

interface XuiNodeRow {
  readonly id: number;
  readonly code: string;
  readonly label: string;
  readonly region: string | null;
  readonly relay_domain: string | null;
  readonly relay_ip: string | null;
  readonly public_host: string | null;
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
  readonly last_synced_at: string | null;
  readonly last_sync_status: "never" | "ok" | "error";
  readonly last_sync_error: string | null;
  readonly created_at: string;
  readonly updated_at: string;
}

function extractSafeRelayHostFromUrl(rawUrl: string): string | null {
  try {
    const parsed = new URL(rawUrl);
    const host = parsed.hostname.replace(/^\[|\]$/g, "").trim();
    return host.length > 0 ? host : null;
  } catch {
    return null;
  }
}

function extractDomainAndIpFromHost(rawHost: string | null): {
  readonly domain: string | null;
  readonly ip: string | null;
} {
  if (rawHost === null || rawHost.trim() === "") {
    return { domain: null, ip: null };
  }
  const host = rawHost.replace(/^\[|\]$/g, "").trim();
  if (isIP(host) !== 0) {
    return { domain: null, ip: host };
  }
  if (host.toLowerCase() === "localhost") {
    return { domain: null, ip: "127.0.0.1" };
  }
  return { domain: host, ip: null };
}

function normalizeOptionalMetaText(
  raw: string | null | undefined,
  maxLen: number,
  errorCode: string,
): string | null {
  if (raw === undefined || raw === null || raw.trim() === "") {
    return null;
  }
  const trimmed = raw.trim();
  if (trimmed.length > maxLen || /[\r\n\t<>'"`]/.test(trimmed)) {
    throw new TrafficControlDomainError(400, errorCode);
  }
  return trimmed;
}

function normalizeOptionalPublicHost(
  raw: string | null | undefined,
  fallbackNormalizedUrl?: string,
): string | null {
  if (raw !== undefined && raw !== null && raw.trim() !== "") {
    return normalizeOptionalMetaText(raw, 120, "invalid_public_host");
  }
  if (fallbackNormalizedUrl !== undefined) {
    return extractSafeRelayHostFromUrl(fallbackNormalizedUrl);
  }
  return null;
}

async function tryAutoResolvePublicDomainIp(domain: string | null): Promise<string | null> {
  if (domain === null) return null;
  const lower = domain.trim().toLowerCase();
  if (
    lower === "" ||
    isIP(lower) !== 0 ||
    lower === "localhost" ||
    lower.endsWith(".localhost") ||
    lower.endsWith(".local") ||
    lower.endsWith(".invalid") ||
    lower.endsWith(".test") ||
    lower.endsWith(".example") ||
    lower.endsWith(".example.com")
  ) {
    return null;
  }
  let timer: ReturnType<typeof setTimeout> | null = null;
  try {
    const res = await Promise.race([
      dnsLookupAsync(lower),
      new Promise<null>((resolve) => {
        timer = setTimeout(() => resolve(null), 1_500);
        timer.unref?.();
      }),
    ]);
    return res !== null && typeof res.address === "string" && res.address !== ""
      ? res.address
      : null;
  } catch {
    return null;
  } finally {
    if (timer !== null) clearTimeout(timer);
  }
}

export function readRouterMeterAuth(db: DatabaseConnection,encKeyring: TokenHmacKeyring,nodeId: number): XuiNodeAuth {
  const node = queryFirst<XuiNodeRow>(db,"SELECT * FROM xui_nodes WHERE id=? AND is_enabled=1",nodeId);
  if (!node) throw new RouterSlotError("router_managed_meter_node_unproven");
  return decryptNodeAuth(node,encKeyring);
}

function decryptNodeAuth(
  row: XuiNodeRow,
  encKeyring: TokenHmacKeyring,
): XuiNodeAuth {
  if (row.token_ciphertext.length === 0) {
    throw new TrafficControlDomainError(
      409,
      "node_evidence_only_no_credential",
      "Evidence-only disabled stock relay has no remote panel credential",
    );
  }
  const baseUrl = decryptTrafficSecret(
    {
      keyVersion: row.url_key_version,
      nonce: row.url_nonce,
      ciphertext: row.url_ciphertext,
      tag: row.url_tag,
    },
    "xui_node_url",
    row.code,
    encKeyring,
  );
  const apiToken = decryptTrafficSecret(
    {
      keyVersion: row.token_key_version,
      nonce: row.token_nonce,
      ciphertext: row.token_ciphertext,
      tag: row.token_tag,
    },
    "xui_node_token",
    row.code,
    encKeyring,
  );
  return { baseUrl, apiToken };
}

function decryptNodeOfflineTarget(
  row: XuiNodeRow,
  encKeyring: TokenHmacKeyring,
): {
  readonly baseUrl: string;
  readonly managementTarget: string;
  readonly evidenceOnlyNoCredential: true;
} {
  if (
    row.is_enabled !== 0 ||
    !isVerifiedNoCredentialEnvelope(
      {
        keyVersion: row.token_key_version,
        nonce: row.token_nonce,
        ciphertext: row.token_ciphertext,
        tag: row.token_tag,
      },
      "xui_node_token",
      row.code,
      encKeyring,
    )
  ) {
    throw new TrafficControlDomainError(
      409,
      "router_stock_sample_node_unavailable",
      "Disabled relay is not a verified evidence-only no-credential stock relay",
    );
  }
  const baseUrl = decryptTrafficSecret(
    {
      keyVersion: row.url_key_version,
      nonce: row.url_nonce,
      ciphertext: row.url_ciphertext,
      tag: row.url_tag,
    },
    "xui_node_url",
    row.code,
    encKeyring,
  );
  let hostname = "";
  try {
    hostname = new URL(baseUrl).hostname.toLowerCase();
  } catch {
    throw new TrafficControlDomainError(409, "router_stock_sample_node_drift");
  }
  if (!hostname.endsWith(".stock-evidence.invalid")) {
    throw new TrafficControlDomainError(409, "router_stock_sample_node_drift");
  }
  return {
    baseUrl,
    managementTarget: routerManagementTarget({ baseUrl, apiToken: "" }),
    evidenceOnlyNoCredential: true,
  };
}

interface TrackedNodeClientSpeed {
  readonly clientEmail: string;
  readonly inboundId: number;
  readonly clientUuid: string;
  readonly rawUp: number;
  readonly rawDown: number;
  readonly measuredAtMs: number;
  readonly pairedRate: boolean;
  readonly upKbps: number;
  readonly downKbps: number;
  readonly lastActiveMs: number | null;
}

const nodeClientSpeedTrackerByDb = new WeakMap<
  DatabaseConnection,
  Map<string, TrackedNodeClientSpeed>
>();

const nodeExitGroupsCacheByDb = new WeakMap<
  DatabaseConnection,
  Map<number, readonly XuiExitGroupSummary[]>
>();

function getNodeClientSpeedMap(
  database: DatabaseConnection,
): Map<string, TrackedNodeClientSpeed> {
  let map = nodeClientSpeedTrackerByDb.get(database);
  if (map === undefined) {
    map = new Map<string, TrackedNodeClientSpeed>();
    nodeClientSpeedTrackerByDb.set(database, map);
  }
  return map;
}

function getNodeExitGroupsMap(
  database: DatabaseConnection,
): Map<number, readonly XuiExitGroupSummary[]> {
  let map = nodeExitGroupsCacheByDb.get(database);
  if (map === undefined) {
    map = new Map<number, readonly XuiExitGroupSummary[]>();
    nodeExitGroupsCacheByDb.set(database, map);
  }
  return map;
}

export function setCachedNodeExitGroups(
  database: DatabaseConnection,
  nodeId: number,
  groups: readonly XuiExitGroupSummary[],
): void {
  getNodeExitGroupsMap(database).set(nodeId, groups);
}

export function getCachedNodeExitGroups(
  database: DatabaseConnection,
  nodeId: number,
): readonly XuiExitGroupSummary[] {
  return getNodeExitGroupsMap(database).get(nodeId) ?? [];
}

export function recordNodeClientRawSpeeds(
  database: DatabaseConnection,
  nodeId: number,
  inbounds: readonly XuiInboundSummary[],
  nowMs: number,
): void {
  const tracker = getNodeClientSpeedMap(database);
  const seenKeys = new Set<string>();
  for (const inbound of inbounds) {
    if (!inbound.enabled) continue;
    for (const c of inbound.clients) {
      if (
        isProtectedProbeIdentifier({
          inboundPort: c.inboundPort,
          inboundRemark: c.inboundRemark,
          clientComment: c.comment,
          clientEmail: c.clientEmail,
        })
      ) {
        continue;
      }
      const key = `${nodeId}:${c.clientEmail.toLowerCase()}`;
      seenKeys.add(key);
      if (!hasVerifiedXuiCounters(c)) continue;
      const prev = tracker.get(key);
      const sameClient = prev?.inboundId === c.inboundId &&
        prev.clientUuid.toLowerCase() === c.clientUuid.toLowerCase();
      if (prev && sameClient && nowMs - prev.measuredAtMs < MIN_TRAFFIC_POLL_INTERVAL_SEC * 1_000) continue;
      let upKbps = 0;
      let downKbps = 0;
      let lastActiveMs = prev?.lastActiveMs ?? null;
      if (prev && sameClient && nowMs > prev.measuredAtMs) {
        const elapsedSec = Math.max(1, (nowMs - prev.measuredAtMs) / 1000);
        let deltaUp = c.rawUp >= prev.rawUp ? c.rawUp - prev.rawUp : c.rawUp;
        if (deltaUp > MAX_REASONABLE_TICK_RAW_DELTA_BYTES) {
          deltaUp = 0;
        }
        upKbps = Math.round((deltaUp * 8) / 1000 / elapsedSec);
        const deltaDown = c.rawDown >= prev.rawDown ? c.rawDown - prev.rawDown : c.rawDown;
        if (deltaDown <= MAX_REASONABLE_TICK_RAW_DELTA_BYTES) {
          downKbps = Math.round((deltaDown * 8) / 1000 / elapsedSec);
        }
        if (upKbps >= LIVE_ACTIVE_UP_KBPS) {
          lastActiveMs = nowMs;
        }
      }
      tracker.set(key, {
        clientEmail: c.clientEmail,
        inboundId: c.inboundId,
        clientUuid: c.clientUuid,
        rawUp: c.rawUp,
        rawDown: c.rawDown,
        measuredAtMs: nowMs,
        pairedRate: sameClient && prev !== undefined && nowMs > prev.measuredAtMs,
        upKbps,
        downKbps,
        lastActiveMs,
      });
    }
  }
  for (const key of Array.from(tracker.keys())) {
    if (key.startsWith(`${nodeId}:`) && !seenKeys.has(key)) {
      tracker.delete(key);
    }
  }
}

export function getObservedClientSpeed(
  database: DatabaseConnection, nodeId: number, client: XuiRemoteClient,
): { readonly upKbps: number; readonly downKbps: number; readonly pairedRate: boolean } | undefined {
  const saved = getNodeClientSpeedMap(database).get(`${nodeId}:${client.clientEmail.toLowerCase()}`);
  return saved?.inboundId === client.inboundId &&
    saved.clientUuid.toLowerCase() === client.clientUuid.toLowerCase() ? saved : undefined;
}

type NodePollEvidence = {
  readonly at: number;
  readonly status: "valid" | "unreliable" | "failed";
  readonly paired: boolean;
  readonly needsQuietPeriod: boolean;
  readonly quietSince: number | null;
  readonly enabledCounters: ReadonlyMap<string, { readonly up: number; readonly down: number }>;
};
const routeEvidenceByDatabase = new WeakMap<DatabaseConnection, Map<number, NodePollEvidence>>();

function routeEvidence(database: DatabaseConnection): Map<number, NodePollEvidence> {
  let entries = routeEvidenceByDatabase.get(database);
  if (!entries) {
    entries = new Map();
    routeEvidenceByDatabase.set(database, entries);
  }
  return entries;
}

function meterFreshnessMs(database: DatabaseConnection): number {
  return Math.min(OFFAIR_GRACE_MS, readSettingsRow(database).poll_interval_sec * 2_000);
}

export function recordNodePollEvidence(
  database: DatabaseConnection, nodeId: number, inbounds: readonly XuiInboundSummary[] | null, nowMs: number,
): void {
  const entries = routeEvidence(database);
  const previous = entries.get(nodeId);
  const priorHold = previous?.needsQuietPeriod ?? queryFirst<{ event_type: string }>(database,
    `SELECT event_type FROM traffic_control_events WHERE node_id = ?
      AND event_type IN ('relay_traffic_silence_pending', 'relay_traffic_silence_complete') ORDER BY id DESC LIMIT 1`,
    nodeId,
  )?.event_type === "relay_traffic_silence_pending";
  const persistHold = (value: boolean) => {
    if (value === priorHold) return;
    recordTrafficEvent(database, {
      nodeId,
      eventType: value ? "relay_traffic_silence_pending" : "relay_traffic_silence_complete",
      summary: value ? "Relay changes held pending continuous quiet samples" : "Relay quiet sample requirement met",
      createdAt: new Date(nowMs).toISOString(),
    });
  };
  const persistedBusy = previous === undefined && queryFirst<{ id: number }>(database,
    "SELECT id FROM traffic_account_bindings WHERE node_id = ? AND remote_enabled = 1 AND current_up_kbps >= ? LIMIT 1",
    nodeId, OFFAIR_SILENCE_MAX_UP_KBPS,
  ) !== undefined;
  if (!inbounds) {
    const needsQuietPeriod = priorHold || persistedBusy;
    persistHold(needsQuietPeriod);
    entries.set(nodeId, { at: nowMs, status: "failed", paired: false,
      needsQuietPeriod, quietSince: null, enabledCounters: new Map() });
    return;
  }
  const clients = inbounds.filter((inbound) => inbound.enabled).flatMap((inbound) => inbound.clients);
  const idx = indexXuiClients(inbounds);
  const managed = database.prepare(
    "SELECT inbound_id, client_uuid, client_email, remote_enabled FROM traffic_account_bindings WHERE node_id = ?",
  ).all(nodeId) as Pick<JoinedBindingRow, "inbound_id" | "client_uuid" | "client_email" | "remote_enabled">[];
  const complete = new Set(clients.map((client) => client.clientEmail.toLowerCase())).size === clients.length &&
    clients.every((client) => hasVerifiedXuiCounters(client) &&
    idx(client.inboundId, client.clientUuid, client.clientEmail) === client) &&
    managed.every((binding) => binding.remote_enabled !== 1 ||
      idx(binding.inbound_id, binding.client_uuid, binding.client_email) !== undefined);
  const enabledCounters = new Map(clients.filter((client) => client.enabled).map((client) => [
    JSON.stringify([client.inboundId, client.clientUuid.toLowerCase(), client.clientEmail.toLowerCase()]),
    { up: client.rawUp, down: client.rawDown },
  ]));
  const sameWindow = !!previous && previous.status === "valid" && previous.at <= nowMs &&
    nowMs - previous.at <= meterFreshnessMs(database) &&
    previous.enabledCounters.size === enabledCounters.size &&
    [...enabledCounters].every(([identity, counters]) => {
      const before = previous.enabledCounters.get(identity);
      return !!before && counters.up >= before.up && counters.down >= before.down &&
        counters.up - before.up + counters.down - before.down <= MAX_REASONABLE_TICK_RAW_DELTA_BYTES;
    });
  const identical = sameWindow && [...enabledCounters].every(([identity, counters]) => {
    const before = previous!.enabledCounters.get(identity)!;
    return before.up === counters.up && before.down === counters.down;
  });
  const fullElapsed = !!previous && nowMs - previous.at >= MIN_TRAFFIC_POLL_INTERVAL_SEC * 1_000;
  if (complete && identical && !fullElapsed && enabledCounters.size > 0) return;
  const paired = enabledCounters.size === 0 || sameWindow && fullElapsed;
  const busy = complete && sameWindow && fullElapsed && clients.some((client) => {
    if (!client.enabled || isProtectedProbeIdentifier({
      inboundPort: client.inboundPort, inboundRemark: client.inboundRemark,
      clientComment: client.comment, clientEmail: client.clientEmail,
    })) return false;
    const identity = JSON.stringify([client.inboundId, client.clientUuid.toLowerCase(), client.clientEmail.toLowerCase()]);
    const before = previous!.enabledCounters.get(identity)!;
    return (client.rawUp - before.up) * 8 / (nowMs - previous!.at) >= OFFAIR_SILENCE_MAX_UP_KBPS;
  });
  const wasGuarded = priorHold || persistedBusy;
  const quietSince = wasGuarded && !busy && complete && paired
    ? (sameWindow ? previous?.quietSince ?? nowMs : nowMs)
    : null;
  const needsQuietPeriod = busy || wasGuarded && (quietSince === null || nowMs - quietSince < OFFAIR_GRACE_MS);
  persistHold(needsQuietPeriod);
  entries.set(nodeId, {
    at: nowMs, status: complete ? "valid" : "unreliable", paired: complete && paired,
    needsQuietPeriod, quietSince, enabledCounters,
  });
}

export function getNodeRoutingEvidence(database: DatabaseConnection, nodeId: number, nowMs: number): NodeRoutingEvidence {
  const observation = routeEvidenceByDatabase.get(database)?.get(nodeId);
  if (!observation) return "never";
  if (observation.status === "failed") return "failed";
  if (nowMs < observation.at || nowMs - observation.at > meterFreshnessMs(database)) return "stale";
  return observation.status === "valid" && observation.paired ? "ready" : "unreliable";
}

export function requireNodeRoutingEvidence(database: DatabaseConnection, nodeId: number, nowMs: number): void {
  const evidence = getNodeRoutingEvidence(database, nodeId, nowMs);
  if (evidence !== "ready") throw new TrafficControlDomainError(409, "relay_routing_evidence_unavailable", evidence);
}

export function isBackupBindingLeg(
  role: TrafficBindingRole,
  clientEmail: string,
): boolean {
  return role === "backup" || /-(?:e[2-9]|bak|backup)$/i.test(clientEmail.trim());
}

interface ExitNoteRecord {
  readonly label: string | null;
  readonly region: string | null;
  readonly exitDomain: string | null;
  readonly exitIp: string | null;
}

function readExitNotesMap(database: DatabaseConnection): Map<string, ExitNoteRecord> {
  const rows = database
    .prepare(
      "SELECT exit_key, label, region, exit_domain, exit_ip FROM xui_exit_notes",
    )
    .all() as Array<{
    readonly exit_key: string;
    readonly label: string;
    readonly region: string | null;
    readonly exit_domain: string | null;
    readonly exit_ip: string | null;
  }>;
  const map = new Map<string, ExitNoteRecord>();
  for (const r of rows) {
    const k = r.exit_key.trim().toLowerCase();
    if (k.length === 0) continue;
    const lbl = r.label.trim();
    const reg = r.region !== null && r.region.trim() !== "" ? r.region.trim() : null;
    const dom =
      r.exit_domain !== null && r.exit_domain.trim() !== ""
        ? r.exit_domain.trim()
        : null;
    const ip =
      r.exit_ip !== null && r.exit_ip.trim() !== "" ? r.exit_ip.trim() : null;
    map.set(k, {
      label: lbl.length > 0 ? lbl : null,
      region: reg,
      exitDomain: dom,
      exitIp: ip,
    });
  }
  return map;
}

function resolveExitAddressMeta(
  exitKeyOrHost: string | null,
  notesMap: ReadonlyMap<string, ExitNoteRecord>,
  explicitTargetHost?: string,
): {
  readonly note: string | null;
  readonly region: string | null;
  readonly exitDomain: string | null;
  readonly exitIp: string | null;
  readonly displayLabel: string | null;
} {
  if (exitKeyOrHost === null || exitKeyOrHost.trim().length === 0) {
    return {
      note: null,
      region: null,
      exitDomain: null,
      exitIp: null,
      displayLabel: null,
    };
  }
  const norm = exitKeyOrHost.trim().toLowerCase();
  const host = (explicitTargetHost ?? exitKeyOrHost).trim();
  const rec = notesMap.get(norm);
  const parsed = extractDomainAndIpFromHost(host);
  const note = rec?.label ?? null;
  const region = rec?.region ?? null;
  const exitIp = rec?.exitIp ?? parsed.ip;
  const exitDomain = rec?.exitDomain ?? parsed.domain;
  const displayLabel = note !== null ? `${note} (${host})` : host;
  return { note, region, exitDomain, exitIp, displayLabel };
}

function formatExitDisplayLabel(
  exitKey: string | null,
  notesMap: ReadonlyMap<string, ExitNoteRecord>,
): string | null {
  return resolveExitAddressMeta(exitKey, notesMap).displayLabel;
}

export function evaluateNodeStreamActivity(
  database: DatabaseConnection,
  nodeId: number,
  nowMs: number,
): {
  readonly hasActiveStream: boolean;
  readonly hasStreamingTraffic: boolean;
  readonly hasGraceProtection: boolean;
  readonly routeSilencePending: boolean;
  readonly isSafeToRestartXray: boolean;
  readonly summary: string | null;
} {
  const managedRows = database
    .prepare(
      `SELECT b.client_email, b.current_up_kbps, ta.account_key, ta.display_name,
              ta.is_live_protected, ta.last_live_activity_at
       FROM traffic_account_bindings b
       JOIN traffic_accounts ta ON ta.id = b.account_id
       WHERE b.node_id = ?`,
    )
    .all(nodeId) as Array<{
    readonly client_email: string;
    readonly current_up_kbps: number;
    readonly account_key: string;
    readonly display_name: string;
    readonly is_live_protected: 0 | 1;
    readonly last_live_activity_at: string | null;
  }>;

  const activeLabels: string[] = [];
  let hasStreamingTraffic = false;
  let hasGraceProtection = false;
  for (const r of managedRows) {
    if (r.current_up_kbps >= OFFAIR_SILENCE_MAX_UP_KBPS) {
      hasStreamingTraffic = true;
      activeLabels.push(`${r.display_name} (${r.current_up_kbps} kbps)`);
      continue;
    }
    if (
      r.is_live_protected === 1 &&
      r.last_live_activity_at !== null &&
      Number.isFinite(Date.parse(r.last_live_activity_at)) &&
      nowMs - Date.parse(r.last_live_activity_at) < OFFAIR_GRACE_MS
    ) {
      hasGraceProtection = true;
      activeLabels.push(`${r.display_name} (下播保护静默期)`);
    }
  }

  const managedEmailSet = new Set(
    managedRows.map((r) => r.client_email.toLowerCase()),
  );
  const tracker = getNodeClientSpeedMap(database);
  const prefix = `${nodeId}:`;
  for (const [key, item] of tracker.entries()) {
    if (!key.startsWith(prefix)) continue;
    const emailLower = key.slice(prefix.length);
    if (managedEmailSet.has(emailLower)) continue;
    if (item.upKbps >= OFFAIR_SILENCE_MAX_UP_KBPS) {
      hasStreamingTraffic = true;
      activeLabels.push(`未纳管客户端 ${item.clientEmail} (${item.upKbps} kbps)`);
    } else if (
      item.lastActiveMs !== null &&
      nowMs - item.lastActiveMs < OFFAIR_GRACE_MS
    ) {
      hasGraceProtection = true;
      activeLabels.push(`未纳管客户端 ${item.clientEmail} (近期推流缓冲期)`);
    }
  }

  const routeSilencePending = routeEvidenceByDatabase.get(database)?.get(nodeId)?.needsQuietPeriod === true;
  if (routeSilencePending && !hasStreamingTraffic) {
    hasGraceProtection = true;
    activeLabels.push("中转连续低流量确认中");
  }
  const deduped = Array.from(new Set(activeLabels));
  return {
    hasActiveStream: deduped.length > 0,
    hasStreamingTraffic,
    hasGraceProtection,
    routeSilencePending,
    isSafeToRestartXray: deduped.length === 0,
    summary: deduped.length > 0 ? deduped.slice(0, 3).join("、") : null,
  };
}

function buildNodeExitSummaryViews(
  database: DatabaseConnection,
  nodeId: number,
  notesMap: ReadonlyMap<string, ExitNoteRecord>,
): readonly XuiNodeExitSummaryView[] {
  const cachedGroups = getCachedNodeExitGroups(database, nodeId);
  const boundOnNode = database
    .prepare(
      `SELECT b.account_id, b.client_email, b.role, b.exit_group_key, b.desired_exit_group_key,
              b.outbound_tag, ta.display_name
       FROM traffic_account_bindings b
       JOIN traffic_accounts ta ON ta.id = b.account_id
       WHERE b.node_id = ?`,
    )
    .all(nodeId) as Array<{
    readonly account_id: number;
    readonly client_email: string;
    readonly role: TrafficBindingRole;
    readonly exit_group_key: string | null;
    readonly desired_exit_group_key: string | null;
    readonly outbound_tag: string | null;
    readonly display_name: string;
  }>;

  const groupMap = new Map<
    string,
    {
      exitKey: string;
      targetHost: string;
      liveTag: string | null;
      appTag: string | null;
      wgTag: string | null;
      primaryAccounts: Map<number, string>;
      backupAccounts: Map<number, string>;
    }
  >();

  for (const g of cachedGroups) {
    const keyLower = g.exitKey.toLowerCase();
    groupMap.set(keyLower, {
      exitKey: g.exitKey,
      targetHost: g.targetHost,
      liveTag: g.liveTag,
      appTag: g.appTag,
      wgTag: g.wgTag,
      primaryAccounts: new Map<number, string>(),
      backupAccounts: new Map<number, string>(),
    });
  }

  for (const b of boundOnNode) {
    const rawKey = (b.exit_group_key ?? b.desired_exit_group_key ?? "").trim();
    if (rawKey.length === 0) continue;
    const keyLower = rawKey.toLowerCase();
    let entry = groupMap.get(keyLower);
    if (entry === undefined) {
      entry = {
        exitKey: rawKey,
        targetHost: rawKey,
        liveTag: b.outbound_tag && /-live$/i.test(b.outbound_tag) ? b.outbound_tag : null,
        appTag: b.outbound_tag && /-app$/i.test(b.outbound_tag) ? b.outbound_tag : null,
        wgTag: b.outbound_tag && /-wg$/i.test(b.outbound_tag) ? b.outbound_tag : null,
        primaryAccounts: new Map<number, string>(),
        backupAccounts: new Map<number, string>(),
      };
      groupMap.set(keyLower, entry);
    }
    if (isBackupBindingLeg(b.role, b.client_email)) {
      if (!entry.primaryAccounts.has(b.account_id)) {
        entry.backupAccounts.set(b.account_id, b.display_name);
      }
    } else {
      entry.backupAccounts.delete(b.account_id);
      entry.primaryAccounts.set(b.account_id, b.display_name);
    }
  }

  return Array.from(groupMap.values()).map((g) => {
    const meta = resolveExitAddressMeta(g.exitKey, notesMap, g.targetHost);
    return {
      exitKey: g.exitKey,
      targetHost: g.targetHost,
      note: meta.note,
      region: meta.region,
      exitDomain: meta.exitDomain,
      exitIp: meta.exitIp,
      displayLabel: meta.displayLabel ?? g.targetHost,
      liveTag: g.liveTag,
      appTag: g.appTag,
      wgTag: g.wgTag,
      primaryAccountCount: g.primaryAccounts.size,
      backupAccountCount: g.backupAccounts.size,
      primaryAccountNames: Array.from(g.primaryAccounts.values()),
      backupAccountNames: Array.from(g.backupAccounts.values()),
    };
  });
}

function toNodeView(
  row: XuiNodeRow,
  bindingCount: number,
  encKeyring: TokenHmacKeyring,
  extras?: {
    readonly database: DatabaseConnection;
    readonly nowMs: number;
    readonly notesMap: ReadonlyMap<string, ExitNoteRecord>;
    readonly pendingRouteCount: number;
    readonly latestSnapshotAt: string | null;
  },
): XuiNodeView {
  let maskedBaseUrl = "***";
  let derivedHost: string | null = null;
  try {
    const baseUrl = decryptTrafficSecret(
      {
        keyVersion: row.url_key_version,
        nonce: row.url_nonce,
        ciphertext: row.url_ciphertext,
        tag: row.url_tag,
      },
      "xui_node_url",
      row.code,
      encKeyring,
    );
    maskedBaseUrl = maskSecretUrl(baseUrl);
    derivedHost = extractSafeRelayHostFromUrl(baseUrl);
  } catch {
    maskedBaseUrl = "***";
  }
  const derivedParts = extractDomainAndIpFromHost(derivedHost);
  const explicitRegion =
    row.region !== null && row.region.trim() !== "" ? row.region.trim() : null;
  const explicitDomain =
    row.relay_domain !== null && row.relay_domain.trim() !== ""
      ? row.relay_domain.trim()
      : derivedParts.domain;
  const explicitIp =
    row.relay_ip !== null && row.relay_ip.trim() !== ""
      ? row.relay_ip.trim()
      : derivedParts.ip;
  const explicitPublicHost =
    row.public_host !== null && row.public_host.trim() !== ""
      ? row.public_host.trim()
      : null;
  const stream =
    extras !== undefined
      ? evaluateNodeStreamActivity(extras.database, row.id, extras.nowMs)
      : { hasActiveStream: false, hasStreamingTraffic: false, hasGraceProtection: false, summary: null };
  const routingEvidence = extras ? getNodeRoutingEvidence(extras.database, row.id, extras.nowMs) : "never";
  const poll = extras && routeEvidenceByDatabase.get(extras.database)?.get(row.id);
  const speeds = extras && routingEvidence === "ready"
    ? [...getNodeClientSpeedMap(extras.database)].filter(([key]) => key.startsWith(`${row.id}:`)).map(([, v]) => v)
    : null;
  const exitGroups =
    extras !== undefined
      ? buildNodeExitSummaryViews(extras.database, row.id, extras.notesMap)
      : [];
  return {
    id: row.id,
    code: row.code,
    label: row.label,
    region: explicitRegion,
    relayDomain: explicitDomain,
    relayIp: explicitIp,
    relayHost: explicitIp ?? explicitDomain ?? explicitPublicHost ?? derivedHost,
    publicHost: explicitPublicHost,
    maskedBaseUrl,
    billingMultiplier: row.billing_multiplier,
    isEnabled: row.is_enabled === 1,
    bindingCount,
    lastSyncedAt: row.last_synced_at,
    lastSyncStatus: row.last_sync_status,
    lastSyncError: row.last_sync_error,
    hasActiveStream: stream.hasActiveStream,
    hasStreamingTraffic: stream.hasStreamingTraffic,
    hasGraceProtection: stream.hasGraceProtection,
    routingEvidence,
    routingEvidenceExpiresAt: extras && poll && routingEvidence === "ready"
      ? new Date(poll.at + meterFreshnessMs(extras.database)).toISOString() : null,
    observedUplinkKbps: speeds ? speeds.reduce((sum, speed) => sum + speed.upKbps, 0) : null,
    observedDownlinkKbps: speeds ? speeds.reduce((sum, speed) => sum + speed.downKbps, 0) : null,
    activeStreamSummary: stream.summary,
    pendingRouteCount: extras?.pendingRouteCount ?? 0,
    latestSnapshotAt: extras?.latestSnapshotAt ?? null,
    exitGroups,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export function listXuiNodes(
  database: DatabaseConnection,
  encKeyring: TokenHmacKeyring,
  now?: () => Date,
): readonly XuiNodeView[] {
  const nowMs = resolveNow(now).getTime();
  const notesMap = readExitNotesMap(database);
  const rows = database
    .prepare("SELECT * FROM xui_nodes ORDER BY code ASC")
    .all() as XuiNodeRow[];
  const counts = new Map<number, number>();
  const pendingCounts = new Map<number, number>();
  const countRows = database
    .prepare(
      `SELECT node_id,
              COUNT(*) AS cnt,
              SUM(CASE WHEN route_status = 'pending_idle_apply' THEN 1 ELSE 0 END) AS pending_cnt
       FROM traffic_account_bindings
       GROUP BY node_id`,
    )
    .all() as Array<{
    readonly node_id: number;
    readonly cnt: number;
    readonly pending_cnt: number | null;
  }>;
  for (const r of countRows) {
    counts.set(r.node_id, r.cnt);
    pendingCounts.set(r.node_id, r.pending_cnt ?? 0);
  }
  const latestSnaps = new Map<number, string>();
  const snapRows = database
    .prepare(
      "SELECT node_id, MAX(created_at) AS latest_at FROM xui_routing_snapshots GROUP BY node_id",
    )
    .all() as Array<{ readonly node_id: number; readonly latest_at: string | null }>;
  for (const s of snapRows) {
    if (s.latest_at !== null) {
      latestSnaps.set(s.node_id, s.latest_at);
    }
  }
  return rows.map((row) =>
    toNodeView(row, counts.get(row.id) ?? 0, encKeyring, {
      database,
      nowMs,
      notesMap,
      pendingRouteCount: pendingCounts.get(row.id) ?? 0,
      latestSnapshotAt: latestSnaps.get(row.id) ?? null,
    }),
  );
}

export function createXuiNode(
  options: Pick<
    TrafficServiceRuntimeOptions,
    "database" | "encKeyring" | "allowLocalLoopback" | "now"
  > & {
    readonly evidenceOnlyNoCredential?: boolean;
    readonly nodeEnv?: "development" | "test" | "production";
  },
  input: {
    readonly code: string;
    readonly label: string;
    readonly region?: string | null;
    readonly relayDomain?: string | null;
    readonly relayIp?: string | null;
    readonly publicHost?: string | null;
    readonly baseUrl: string;
    readonly apiToken: string;
    readonly billingMultiplier?: 1 | 2;
    readonly isEnabled?: boolean;
  },
  adminUserId: number,
): XuiNodeView {
  const evidenceOnly = options.evidenceOnlyNoCredential === true;
  if (evidenceOnly && options.nodeEnv === "production") {
    throw new TrafficControlDomainError(403, "node_evidence_only_disabled");
  }
  const code = input.code.trim().toLowerCase();
  if (!/^[a-z0-9][a-z0-9_-]{1,31}$/.test(code)) {
    throw new TrafficControlDomainError(400, "invalid_node_code");
  }
  const label = input.label.trim();
  if (label.length === 0 || label.length > 80) {
    throw new TrafficControlDomainError(400, "invalid_node_label");
  }
  const apiToken = input.apiToken.trim();
  if (evidenceOnly) {
    if (input.isEnabled !== false) {
      throw new TrafficControlDomainError(400, "evidence_only_node_must_be_disabled");
    }
    if (input.apiToken !== "") {
      throw new TrafficControlDomainError(400, "evidence_only_node_must_not_supply_token");
    }
  } else if (apiToken.length < 8 || apiToken.length > 512 || /\s/.test(apiToken)) {
    throw new TrafficControlDomainError(400, "invalid_api_token");
  }
  const billingMultiplier = input.billingMultiplier ?? 2;
  if (billingMultiplier !== 1 && billingMultiplier !== 2) {
    throw new TrafficControlDomainError(400, "invalid_billing_multiplier");
  }

  let normalizedUrl: string;
  try {
    normalizedUrl = normalizeXuiBaseUrl(
      input.baseUrl,
      evidenceOnly ? false : options.allowLocalLoopback === true,
    ).toString();
  } catch (err) {
    if (err instanceof XuiClientError) {
      throw new TrafficControlDomainError(400, err.code, err.message);
    }
    throw err;
  }
  if (evidenceOnly) {
    const host = new URL(normalizedUrl).hostname.toLowerCase();
    if (!host.endsWith(".stock-evidence.invalid")) {
      throw new TrafficControlDomainError(400, "invalid_evidence_only_target_url");
    }
  }

  const existing = queryFirst(
    options.database,
    "SELECT id FROM xui_nodes WHERE code = ?",
    code,
  );
  if (existing !== undefined) {
    throw new TrafficControlDomainError(409, "node_code_conflict");
  }

  const urlHost = extractSafeRelayHostFromUrl(normalizedUrl);
  const urlHostParts = extractDomainAndIpFromHost(urlHost);
  const pubHostParts = extractDomainAndIpFromHost(
    input.publicHost !== undefined && input.publicHost !== null
      ? input.publicHost
      : null,
  );
  const region = normalizeOptionalMetaText(input.region, 80, "invalid_node_region");
  const relayDomain = evidenceOnly
    ? normalizeOptionalMetaText(input.relayDomain, 120, "invalid_relay_domain")
    : normalizeOptionalMetaText(input.relayDomain, 120, "invalid_relay_domain") ??
      pubHostParts.domain ??
      urlHostParts.domain;
  const relayIp = evidenceOnly
    ? canonicalRouterIp(normalizeOptionalMetaText(input.relayIp, 64, "invalid_relay_ip"))
    : normalizeOptionalMetaText(input.relayIp, 64, "invalid_relay_ip") ??
      pubHostParts.ip ??
      urlHostParts.ip;
  if (evidenceOnly && (!relayIp || isIP(relayIp) !== 4)) {
    throw new TrafficControlDomainError(400, "invalid_relay_ip");
  }
  const publicHost = evidenceOnly
    ? normalizeOptionalPublicHost(input.publicHost) ?? relayIp
    : normalizeOptionalPublicHost(input.publicHost) ??
      relayIp ??
      relayDomain ??
      urlHost;
  const encUrl = encryptTrafficSecret(
    normalizedUrl,
    "xui_node_url",
    code,
    options.encKeyring,
  );
  const encToken = evidenceOnly
    ? encryptNoCredentialEnvelope("xui_node_token", code, options.encKeyring)
    : encryptTrafficSecret(
        apiToken,
        "xui_node_token",
        code,
        options.encKeyring,
      );
  const nowIso = resolveNow(options.now).toISOString();

  let nodeId = 0;
  const tx = options.database.transaction(() => {
    const info = options.database
      .prepare(
        `INSERT INTO xui_nodes (
           code, label, region, relay_domain, relay_ip, public_host, billing_multiplier, is_enabled,
           url_key_version, url_nonce, url_ciphertext, url_tag,
           token_key_version, token_nonce, token_ciphertext, token_tag,
           created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        code,
        label,
        region,
        relayDomain,
        relayIp,
        publicHost,
        billingMultiplier,
        evidenceOnly || input.isEnabled === false ? 0 : 1,
        encUrl.keyVersion,
        encUrl.nonce,
        encUrl.ciphertext,
        encUrl.tag,
        encToken.keyVersion,
        encToken.nonce,
        encToken.ciphertext,
        encToken.tag,
        nowIso,
        nowIso,
      );
    nodeId = Number(info.lastInsertRowid);
    recordTrafficEvent(options.database, {
      nodeId,
      eventType: "node_created",
      actorAdminId: adminUserId,
      summary: evidenceOnly
        ? `Registered evidence-only disabled stock relay ${code} (${label})`
        : `Registered relay node ${code} (${label})`,
      details: {
        code,
        billingMultiplier,
        ...(evidenceOnly ? { evidenceOnlyNoCredential: true } : {}),
      },
      createdAt: nowIso,
    });
  });
  tx();

  const created = queryFirst<XuiNodeRow>(
    options.database,
    "SELECT * FROM xui_nodes WHERE id = ?",
    nodeId,
  )!;
  return toNodeView(created, 0, options.encKeyring);
}

export function updateXuiNode(
  options: Pick<
    TrafficServiceRuntimeOptions,
    "database" | "encKeyring" | "allowLocalLoopback" | "now"
  >,
  nodeId: number,
  patch: {
    readonly label?: string;
    readonly region?: string | null;
    readonly relayDomain?: string | null;
    readonly relayIp?: string | null;
    readonly publicHost?: string | null;
    readonly baseUrl?: string;
    readonly apiToken?: string;
    readonly billingMultiplier?: 1 | 2;
    readonly isEnabled?: boolean;
  },
  adminUserId: number,
): XuiNodeView {
  const row = queryFirst<XuiNodeRow>(
    options.database,
    "SELECT * FROM xui_nodes WHERE id = ?",
    nodeId,
  );
  if (row === undefined) {
    throw new TrafficControlDomainError(404, "node_not_found");
  }

  const label = patch.label === undefined ? row.label : patch.label.trim();
  if (label.length === 0 || label.length > 80) {
    throw new TrafficControlDomainError(400, "invalid_node_label");
  }
  const billingMultiplier = patch.billingMultiplier ?? row.billing_multiplier;
  if (billingMultiplier !== 1 && billingMultiplier !== 2) {
    throw new TrafficControlDomainError(400, "invalid_billing_multiplier");
  }
  const isEnabled =
    patch.isEnabled === undefined ? row.is_enabled : patch.isEnabled ? 1 : 0;

  let urlEnv = {
    keyVersion: row.url_key_version,
    nonce: row.url_nonce,
    ciphertext: row.url_ciphertext,
    tag: row.url_tag,
  };
  let nextNormalizedUrl: string | undefined;
  if (patch.baseUrl !== undefined && patch.baseUrl.trim() !== "") {
    try {
      const normalizedUrl = normalizeXuiBaseUrl(
        patch.baseUrl,
        options.allowLocalLoopback === true,
      ).toString();
      nextNormalizedUrl = normalizedUrl;
      urlEnv = encryptTrafficSecret(
        normalizedUrl,
        "xui_node_url",
        row.code,
        options.encKeyring,
      );
    } catch (err) {
      if (err instanceof XuiClientError) {
        throw new TrafficControlDomainError(400, err.code, err.message);
      }
      throw err;
    }
  }
  const nextUrlParts = extractDomainAndIpFromHost(
    nextNormalizedUrl ? extractSafeRelayHostFromUrl(nextNormalizedUrl) : null,
  );
  const region =
    patch.region !== undefined
      ? normalizeOptionalMetaText(patch.region, 80, "invalid_node_region")
      : row.region;
  const relayDomain =
    patch.relayDomain !== undefined
      ? normalizeOptionalMetaText(patch.relayDomain, 120, "invalid_relay_domain") ??
        nextUrlParts.domain
      : nextUrlParts.domain ?? row.relay_domain;
  const relayIp =
    patch.relayIp !== undefined
      ? normalizeOptionalMetaText(patch.relayIp, 64, "invalid_relay_ip") ??
        nextUrlParts.ip
      : nextUrlParts.ip ?? row.relay_ip;
  const publicHost =
    patch.publicHost !== undefined
      ? normalizeOptionalPublicHost(patch.publicHost, nextNormalizedUrl)
      : relayIp ?? relayDomain ?? row.public_host;

  let tokenEnv = {
    keyVersion: row.token_key_version,
    nonce: row.token_nonce,
    ciphertext: row.token_ciphertext,
    tag: row.token_tag,
  };
  if (patch.apiToken !== undefined && patch.apiToken.trim() !== "") {
    const trimmedToken = patch.apiToken.trim();
    if (trimmedToken.length < 8 || trimmedToken.length > 512 || /\s/.test(trimmedToken)) {
      throw new TrafficControlDomainError(400, "invalid_api_token");
    }
    tokenEnv = encryptTrafficSecret(
      trimmedToken,
      "xui_node_token",
      row.code,
      options.encKeyring,
    );
  }
  if (tokenEnv.ciphertext.length === 0 && isEnabled === 1) {
    throw new TrafficControlDomainError(
      409,
      "node_evidence_only_no_credential",
      "Cannot enable an evidence-only disabled stock relay without configuring a real API credential",
    );
  }

  const nowIso = resolveNow(options.now).toISOString();
  const tx = options.database.transaction(() => {
    options.database
      .prepare(
        `UPDATE xui_nodes
         SET label = ?,
             region = ?,
             relay_domain = ?,
             relay_ip = ?,
             public_host = ?,
             billing_multiplier = ?,
             is_enabled = ?,
             url_key_version = ?,
             url_nonce = ?,
             url_ciphertext = ?,
             url_tag = ?,
             token_key_version = ?,
             token_nonce = ?,
             token_ciphertext = ?,
             token_tag = ?,
             updated_at = ?
         WHERE id = ?`,
      )
      .run(
        label,
        region,
        relayDomain,
        relayIp,
        publicHost,
        billingMultiplier,
        isEnabled,
        urlEnv.keyVersion,
        urlEnv.nonce,
        urlEnv.ciphertext,
        urlEnv.tag,
        tokenEnv.keyVersion,
        tokenEnv.nonce,
        tokenEnv.ciphertext,
        tokenEnv.tag,
        nowIso,
        nodeId,
      );
    recordTrafficEvent(options.database, {
      nodeId,
      eventType: "node_updated",
      actorAdminId: adminUserId,
      summary: `Updated relay node ${row.code}`,
      details: {
        billingMultiplier,
        isEnabled: isEnabled === 1,
        rotatedUrl: patch.baseUrl !== undefined && patch.baseUrl.trim() !== "",
        rotatedToken: patch.apiToken !== undefined && patch.apiToken.trim() !== "",
      },
      createdAt: nowIso,
    });
  });
  tx();

  const updated = queryFirst<XuiNodeRow>(
    options.database,
    "SELECT * FROM xui_nodes WHERE id = ?",
    nodeId,
  )!;
  if (patch.baseUrl !== undefined && patch.baseUrl.trim() !== "") {
    getNodeExitGroupsMap(options.database).delete(nodeId);
  }
  if ((patch.baseUrl !== undefined && patch.baseUrl.trim() !== "") ||
      (patch.apiToken !== undefined && patch.apiToken.trim() !== "") || isEnabled !== row.is_enabled) {
    routeEvidenceByDatabase.get(options.database)?.delete(nodeId);
  }
  invalidateNodeShareLinksCache(options.database, nodeId);
  const countRow = queryFirst<{ readonly cnt: number }>(
    options.database,
    "SELECT COUNT(*) AS cnt FROM traffic_account_bindings WHERE node_id = ?",
    nodeId,
  )!;
  return toNodeView(updated, countRow.cnt, options.encKeyring);
}

export function deleteXuiNode(
  database: DatabaseConnection,
  nodeId: number,
  adminUserId: number,
  now?: () => Date,
): void {
  const row = queryFirst<{ readonly id: number; readonly code: string }>(
    database,
    "SELECT id, code FROM xui_nodes WHERE id = ?",
    nodeId,
  );
  if (row === undefined) {
    throw new TrafficControlDomainError(404, "node_not_found");
  }
  const bound = queryFirst<{ readonly cnt: number }>(
    database,
    "SELECT COUNT(*) AS cnt FROM traffic_account_bindings WHERE node_id = ?",
    nodeId,
  )!;
  if (bound.cnt > 0) {
    throw new TrafficControlDomainError(409, "node_has_bindings");
  }
  const nowIso = resolveNow(now).toISOString();
  const tx = database.transaction(() => {
    recordTrafficEvent(database, {
      eventType: "node_deleted",
      actorAdminId: adminUserId,
      summary: `Deleted relay node ${row.code}`,
      details: { code: row.code },
      createdAt: nowIso,
    });
    database.prepare("DELETE FROM xui_nodes WHERE id = ?").run(nodeId);
  });
  tx();
  invalidateNodeShareLinksCache(database, nodeId);
  getNodeExitGroupsMap(database).delete(nodeId);
}

export async function testXuiNodeConnection(
  options: Pick<
    TrafficServiceRuntimeOptions,
    "database" | "encKeyring" | "xuiClient" | "now"
  >,
  nodeId: number,
): Promise<{
  readonly ok: boolean;
  readonly inboundCount: number;
  readonly enabledInboundCount: number;
  readonly clientCount: number;
  readonly error: string | null;
}> {
  const row = queryFirst<XuiNodeRow>(
    options.database,
    "SELECT * FROM xui_nodes WHERE id = ?",
    nodeId,
  );
  if (row === undefined) {
    throw new TrafficControlDomainError(404, "node_not_found");
  }
  if (row.token_ciphertext.length === 0) {
    return {
      ok: false,
      inboundCount: 0,
      enabledInboundCount: 0,
      clientCount: 0,
      error: "Evidence-only disabled stock relay has no remote panel credential",
    };
  }
  const nowIso = resolveNow(options.now).toISOString();
  try {
    const auth = decryptNodeAuth(row, options.encKeyring);
    const result = await options.xuiClient.testConnection(auth);
    try {
      if (typeof options.xuiClient.listInbounds === "function") {
        const inbounds = await options.xuiClient.listInbounds(auth);
        const nowMs = Date.parse(nowIso);
        recordNodePollEvidence(options.database, nodeId, inbounds, nowMs);
        recordNodeClientRawSpeeds(options.database, nodeId, inbounds, nowMs);
        options.database
          .prepare(
            `UPDATE xui_nodes
             SET last_sync_status = 'ok', last_synced_at = ?, last_sync_error = NULL, updated_at = ?
             WHERE id = ?`,
          )
          .run(nowIso, nowIso, nodeId);
      }
    } catch {
      // Non-fatal for lightweight test stubs that only implement testConnection.
    }
    if (
      (row.relay_ip === null || row.relay_ip.trim() === "") &&
      row.relay_domain !== null &&
      row.relay_domain.trim() !== ""
    ) {
      const resolvedIp = await tryAutoResolvePublicDomainIp(row.relay_domain);
      if (resolvedIp !== null) {
        options.database
          .prepare("UPDATE xui_nodes SET relay_ip = ? WHERE id = ? AND (relay_ip IS NULL OR relay_ip = '')")
          .run(resolvedIp, nodeId);
      }
    }
    return {
      ok: true,
      inboundCount: result.inboundCount,
      enabledInboundCount: result.enabledInboundCount,
      clientCount: result.clientCount,
      error: null,
    };
  } catch (err) {
    recordNodePollEvidence(options.database, nodeId, null, Date.parse(nowIso));
    const errMsg = err instanceof Error ? err.message.slice(0, 180) : "Connection failed";
    options.database
      .prepare(
        `UPDATE xui_nodes
         SET last_sync_status = 'error', last_sync_error = ?, updated_at = ?
         WHERE id = ?`,
      )
      .run(errMsg, nowIso, nodeId);
    return {
      ok: false,
      inboundCount: 0,
      enabledInboundCount: 0,
      clientCount: 0,
      error: errMsg,
    };
  }
}

function suggestGroupingForClient(
  nodeCode: string,
  client: XuiRemoteClient,
): {
  readonly accountKey: string;
  readonly displayName: string;
  readonly role: TrafficBindingRole;
  readonly isStructured: boolean;
} {
  const emailMatch = STRUCTURED_EMAIL_PATTERN.exec(client.clientEmail);
  if (emailMatch !== null) {
    const rawPrefix = (emailMatch[1] ?? "primary").toLowerCase();
    const handle = (emailMatch[2] ?? client.clientEmail).toLowerCase();
    const isEmergencyBackupSuffix = /-(?:e[2-9]|bak|backup)$/i.test(
      client.clientEmail.trim(),
    );
    const role: TrafficBindingRole = isEmergencyBackupSuffix
      ? "backup"
      : rawPrefix === "live"
        ? "live"
        : rawPrefix === "app"
          ? "app"
          : "backup";
    const preferredLabel =
      client.comment.length > 0
        ? client.comment
        : client.inboundRemark.length > 0 &&
            !GENERIC_DATE_REMARK_PATTERN.test(client.inboundRemark)
          ? client.inboundRemark
          : "";
    const displayName = preferredLabel.length > 0 ? `${handle} (${preferredLabel})` : handle;
    return {
      accountKey: handle,
      displayName,
      role,
      isStructured: true,
    };
  }

  const sanitizedEmail =
    client.clientEmail
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 36) || `acct-${client.inboundPort}`;
  const accountKey = `${nodeCode}-${sanitizedEmail}`;
  const labelBase =
    client.comment.length > 0
      ? client.comment
      : client.inboundRemark.length > 0
        ? client.inboundRemark
        : client.clientEmail;
  const displayName = `${labelBase} [${nodeCode}:${client.inboundPort}]`;
  return {
    accountKey,
    displayName,
    role: "primary",
    isStructured: false,
  };
}

export async function scanNodesForImport(
  options: Pick<
    TrafficServiceRuntimeOptions,
    "database" | "encKeyring" | "xuiClient"
  >,
  filterNodeIds?: readonly number[],
): Promise<ScanNodesForImportResult> {
  const allNodes = options.database
    .prepare("SELECT * FROM xui_nodes WHERE is_enabled = 1 ORDER BY code ASC")
    .all() as XuiNodeRow[];
  const targetNodes =
    filterNodeIds === undefined || filterNodeIds.length === 0
      ? allNodes
      : allNodes.filter((n) => filterNodeIds.includes(n.id));

  const existingBindings = new Set<string>();
  const boundRows = options.database
    .prepare("SELECT node_id, client_email, client_uuid FROM traffic_account_bindings")
    .all() as Array<{
    readonly node_id: number;
    readonly client_email: string;
    readonly client_uuid: string;
  }>;
  for (const b of boundRows) {
    existingBindings.add(`${b.node_id}:email:${b.client_email.toLowerCase()}`);
    existingBindings.add(`${b.node_id}:uuid:${b.client_uuid.toLowerCase()}`);
  }

  let filteredDisabledInboundClients = 0;
  let filteredProbeClients = 0;
  let skippedAlreadyBoundClients = 0;
  const nodeErrors: Array<{
    readonly nodeId: number;
    readonly nodeCode: string;
    readonly error: string;
  }> = [];

  interface DraftCandidate {
    readonly node: XuiNodeRow;
    readonly client: XuiRemoteClient;
    readonly accountKey: string;
    readonly displayName: string;
    readonly role: TrafficBindingRole;
    readonly isStructured: boolean;
  }
  const notesMap = readExitNotesMap(options.database);
  const topologyByNodeId = new Map<number, XuiParsedResidentialTopology>();
  const remoteFactorByNodeId = new Map<number, number>();
  const drafts: DraftCandidate[] = [];

  for (const node of targetNodes) {
    let inbounds: readonly XuiInboundSummary[];
    try {
      const auth = decryptNodeAuth(node, options.encKeyring);
      inbounds = await options.xuiClient.listInbounds(auth);
      if (options.xuiClient.getPanelBillingFactor !== undefined) {
        const probeEmail = inbounds
          .flatMap((i) => i.clients)
          .find((c) => c.clientEmail.trim().length > 0)?.clientEmail;
        if (probeEmail !== undefined) {
          try {
            const factor = await options.xuiClient.getPanelBillingFactor(auth, probeEmail);
            if (factor !== null) remoteFactorByNodeId.set(node.id, factor);
          } catch {
            // The quota suggestion stays unavailable without panel evidence.
          }
        }
      }
      if (options.xuiClient.getXrayTemplate !== undefined) {
        try {
          const snap = await options.xuiClient.getXrayTemplate(auth);
          if (snap !== null) {
            const parsedTopo = parseXrayResidentialTopology(snap.xraySettingJson);
            topologyByNodeId.set(node.id, parsedTopo);
            setCachedNodeExitGroups(options.database, node.id, parsedTopo.exitGroups);
          }
        } catch {
          // Non-fatal Xray template enrichment during scan
        }
      }
    } catch (err) {
      nodeErrors.push({
        nodeId: node.id,
        nodeCode: node.code,
        error: err instanceof Error ? err.message.slice(0, 160) : "Scan failed",
      });
      continue;
    }

    for (const inbound of inbounds) {
      if (!inbound.enabled) {
        filteredDisabledInboundClients += inbound.clients.length;
        continue;
      }
      for (const client of inbound.clients) {
        if (
          isProtectedProbeIdentifier({
            inboundPort: client.inboundPort,
            inboundRemark: client.inboundRemark,
            clientComment: client.comment,
            clientEmail: client.clientEmail,
          })
        ) {
          filteredProbeClients += 1;
          continue;
        }
        if (
          existingBindings.has(`${node.id}:email:${client.clientEmail.toLowerCase()}`) ||
          existingBindings.has(`${node.id}:uuid:${client.clientUuid.toLowerCase()}`)
        ) {
          skippedAlreadyBoundClients += 1;
          continue;
        }
        const suggestion = suggestGroupingForClient(node.code, client);
        drafts.push({
          node,
          client,
          ...suggestion,
        });
      }
    }
  }

  const nodesByAccountKey = new Map<string, Set<number>>();
  const legsOnNodeByAccountKey = new Map<string, number>();
  const nodesByRemark = new Map<string, Set<number>>();

  for (const d of drafts) {
    const nodeSet = nodesByAccountKey.get(d.accountKey) ?? new Set<number>();
    nodeSet.add(d.node.id);
    nodesByAccountKey.set(d.accountKey, nodeSet);

    const sameNodeKey = `${d.node.id}:${d.accountKey}`;
    legsOnNodeByAccountKey.set(
      sameNodeKey,
      (legsOnNodeByAccountKey.get(sameNodeKey) ?? 0) + 1,
    );

    const remarkNorm = d.client.inboundRemark.trim().toLowerCase();
    if (remarkNorm.length > 0) {
      const remarkNodes = nodesByRemark.get(remarkNorm) ?? new Set<number>();
      remarkNodes.add(d.node.id);
      nodesByRemark.set(remarkNorm, remarkNodes);
    }
  }

  const candidates: ScanImportCandidate[] = drafts.map((d) => {
    const warnings: string[] = [];
    if ((nodesByAccountKey.get(d.accountKey)?.size ?? 0) > 1) {
      warnings.push("multi_node_same_key");
    }
    if ((legsOnNodeByAccountKey.get(`${d.node.id}:${d.accountKey}`) ?? 0) > 1) {
      warnings.push("multiple_legs_same_node");
    }
    const remarkNorm = d.client.inboundRemark.trim().toLowerCase();
    if (
      !d.isStructured &&
      remarkNorm.length > 0 &&
      (nodesByRemark.get(remarkNorm)?.size ?? 0) > 1
    ) {
      warnings.push("generic_remark_collision");
    }
    if (
      /old\d+|bak|backup|废弃|旧/i.test(
        `${d.client.clientEmail} ${d.client.inboundRemark} ${d.client.comment}`,
      )
    ) {
      warnings.push("possible_legacy_leg");
    }

    const mult = d.node.billing_multiplier;
    const remoteFactor = d.client.panelBillingFactor ?? remoteFactorByNodeId.get(d.node.id);
    const currentUsed2xBytes = (d.client.rawUp + d.client.rawDown) * mult;
    const suggestedQuota2xBytes = d.client.totalBytes === 0 ? 0 : remoteFactor === undefined ? null :
      Math.round((d.client.totalBytes / remoteFactor) * mult);
    if (suggestedQuota2xBytes === null) warnings.push("panel_quota_unit_unproven");
    const suggestedCycleDays = Math.min(366, Math.max(0, d.client.resetDays));
    const suggestedEndsAt =
      d.client.expiryTimeMs > 0
        ? new Date(d.client.expiryTimeMs).toISOString()
        : null;
    const suggestedIsLiveProtected =
      d.role === "live" ||
      /直播|live|tiktok/i.test(
        `${d.client.inboundRemark} ${d.client.comment} ${d.client.clientEmail}`,
      );

    const nodeTopo = topologyByNodeId.get(d.node.id);
    const resolvedRoute =
      nodeTopo !== undefined
        ? nodeTopo.resolveClient({
            inboundPort: d.client.inboundPort,
            clientEmail: d.client.clientEmail,
          })
        : {
            routeStatus: "unknown" as const,
            exitGroupKey: null,
            outboundTag: null,
            isWgCarrierOnly: false,
          };
    const exitMeta = resolveExitAddressMeta(resolvedRoute.exitGroupKey, notesMap);

    return {
      candidateId: `${d.node.id}:${d.client.clientEmail}`,
      nodeId: d.node.id,
      nodeCode: d.node.code,
      nodeLabel: d.node.label,
      nodeRegion: d.node.region ?? null,
      nodeDomain: d.node.relay_domain ?? null,
      nodeIp: d.node.relay_ip ?? null,
      nodeRelayHost: d.node.relay_ip ?? d.node.relay_domain ?? d.node.public_host ?? null,
      billingMultiplier: mult,
      inboundId: d.client.inboundId,
      inboundPort: d.client.inboundPort,
      inboundProtocol: d.client.inboundProtocol,
      inboundRemark: d.client.inboundRemark,
      clientComment: d.client.comment,
      clientUuid: d.client.clientUuid,
      clientEmail: d.client.clientEmail,
      subId: d.client.subId,
      remoteEnabled: d.client.enabled,
      rawUp: d.client.rawUp,
      rawDown: d.client.rawDown,
      currentUsed2xBytes,
      suggestedQuota2xBytes,
      suggestedCycleDays,
      suggestedEndsAt,
      suggestedAccountKey: d.accountKey,
      suggestedDisplayName: d.displayName,
      suggestedRole: d.role,
      suggestedIsLiveProtected,
      exitGroupKey: resolvedRoute.exitGroupKey,
      exitLabel: exitMeta.displayLabel,
      exitRegion: exitMeta.region,
      exitDomain: exitMeta.exitDomain,
      exitIp: exitMeta.exitIp,
      outboundTag: resolvedRoute.outboundTag,
      routeStatus: resolvedRoute.routeStatus,
      warnings,
    };
  });

  return {
    scannedNodes: targetNodes.length,
    nodeErrors,
    filteredDisabledInboundClients,
    filteredProbeClients,
    skippedAlreadyBoundClients,
    candidates,
  };
}

export interface ImportTrafficAccountGroupInput {
  readonly accountKey: string;
  readonly displayName: string;
  readonly monthlyQuotaBytes: number;
  readonly cycleDays?: number;
  readonly standaloneEndsAt?: string | null;
  readonly serviceId?: number | null;
  readonly grantId?: number | null;
  readonly isLiveProtected?: boolean;
  readonly importCurrentUsage?: boolean;
  readonly note?: string | null;
  readonly bindings: ReadonlyArray<{
    readonly nodeId: number;
    readonly clientEmail: string;
    readonly role?: TrafficBindingRole;
  }>;
}

function normalizeAccountKey(raw: string): string {
  const key = raw.trim().toLowerCase();
  if (!/^[a-z0-9][a-z0-9_-]{1,63}$/.test(key)) {
    throw new TrafficControlDomainError(400, "invalid_account_key");
  }
  return key;
}

function validateServiceOrGrantLink(
  database: DatabaseConnection,
  serviceId: number | null,
  grantId: number | null,
  excludeAccountId?: number,
): void {
  if (serviceId !== null && grantId !== null) {
    throw new TrafficControlDomainError(400, "mutually_exclusive_service_grant");
  }
  if (serviceId !== null) {
    const svc = queryFirst(
      database,
      "SELECT id FROM services WHERE id = ?",
      serviceId,
    );
    if (svc === undefined) {
      throw new TrafficControlDomainError(404, "service_not_found");
    }
    const conflict = queryFirst(
      database,
      "SELECT id FROM traffic_accounts WHERE service_id = ? AND (? IS NULL OR id <> ?)",
      serviceId,
      excludeAccountId ?? null,
      excludeAccountId ?? null,
    );
    if (conflict !== undefined) {
      throw new TrafficControlDomainError(409, "service_already_linked");
    }
  }
  if (grantId !== null) {
    const grant = queryFirst(
      database,
      "SELECT id FROM admin_grants WHERE id = ?",
      grantId,
    );
    if (grant === undefined) {
      throw new TrafficControlDomainError(404, "grant_not_found");
    }
    const conflict = queryFirst(
      database,
      "SELECT id FROM traffic_accounts WHERE grant_id = ? AND (? IS NULL OR id <> ?)",
      grantId,
      excludeAccountId ?? null,
      excludeAccountId ?? null,
    );
    if (conflict !== undefined) {
      throw new TrafficControlDomainError(409, "grant_already_linked");
    }
  }
}

export async function importSelectedTrafficAccounts(
  options: Pick<
    TrafficServiceRuntimeOptions,
    "database" | "encKeyring" | "xuiClient" | "now"
  >,
  groups: readonly ImportTrafficAccountGroupInput[],
  adminUserId: number,
): Promise<{
  readonly importedCount: number;
  readonly accounts: readonly TrafficAccountView[];
}> {
  if (groups.length === 0 || groups.length > 100) {
    throw new TrafficControlDomainError(400, "invalid_import_batch");
  }

  const referencedNodeIds = new Set<number>();
  for (const group of groups) {
    if (group.bindings.length === 0) {
      throw new TrafficControlDomainError(400, "empty_account_bindings");
    }
    for (const b of group.bindings) {
      referencedNodeIds.add(b.nodeId);
    }
  }

  const nodeMap = new Map<number, XuiNodeRow>();
  const remoteClientsByNodeAndEmail = new Map<string, XuiRemoteClient>();
  const topologyByNodeId = new Map<number, XuiParsedResidentialTopology>();

  for (const nodeId of referencedNodeIds) {
    const node = queryFirst<XuiNodeRow>(
      options.database,
      "SELECT * FROM xui_nodes WHERE id = ?",
      nodeId,
    );
    if (node === undefined) {
      throw new TrafficControlDomainError(404, "node_not_found");
    }
    nodeMap.set(nodeId, node);
    const auth = decryptNodeAuth(node, options.encKeyring);
    const inbounds = await options.xuiClient.listInbounds(auth);
    for (const inbound of inbounds) {
      if (!inbound.enabled) continue;
      for (const client of inbound.clients) {
        remoteClientsByNodeAndEmail.set(
          `${nodeId}:${client.clientEmail.toLowerCase()}`,
          client,
        );
      }
    }
    if (options.xuiClient.getXrayTemplate !== undefined) {
      try {
        const snap = await options.xuiClient.getXrayTemplate(auth);
        if (snap !== null) {
          const parsedTopo = parseXrayResidentialTopology(snap.xraySettingJson);
          topologyByNodeId.set(nodeId, parsedTopo);
          setCachedNodeExitGroups(options.database, nodeId, parsedTopo.exitGroups);
        }
      } catch {
        // Optional Xray routing enrichment
      }
    }
  }

  const now = resolveNow(options.now);
  const nowIso = now.toISOString();
  const createdAccountIds: number[] = [];

  const tx = options.database.transaction(() => {
    const seenAccountKeys = new Set<string>();
    const seenBindings = new Set<string>();

    for (const group of groups) {
      const accountKey = normalizeAccountKey(group.accountKey);
      assertNotProtectedProbe({ accountKey });
      if (seenAccountKeys.has(accountKey)) {
        throw new TrafficControlDomainError(409, "duplicate_account_key");
      }
      seenAccountKeys.add(accountKey);

      const existingAcct = queryFirst<{ readonly id: number }>(
        options.database,
        "SELECT id FROM traffic_accounts WHERE account_key = ?",
        accountKey,
      );

      const displayName = group.displayName.trim();
      if (displayName.length === 0 || displayName.length > 120) {
        throw new TrafficControlDomainError(400, "invalid_display_name");
      }
      if (
        !Number.isSafeInteger(group.monthlyQuotaBytes) ||
        group.monthlyQuotaBytes < 0
      ) {
        throw new TrafficControlDomainError(400, "invalid_monthly_quota");
      }
      const cycleDays = group.cycleDays ?? 30;
      if (!Number.isSafeInteger(cycleDays) || cycleDays < 0 || cycleDays > 366) {
        throw new TrafficControlDomainError(400, "invalid_cycle_days");
      }

      const serviceId = group.serviceId ?? null;
      const grantId = group.grantId ?? null;
      if (existingAcct === undefined) {
        validateServiceOrGrantLink(options.database, serviceId, grantId);
      }

      let standaloneEndsAt: string | null = null;
      if (
        group.standaloneEndsAt !== undefined &&
        group.standaloneEndsAt !== null &&
        group.standaloneEndsAt !== ""
      ) {
        const parsedMs = Date.parse(group.standaloneEndsAt);
        if (!Number.isFinite(parsedMs)) {
          throw new TrafficControlDomainError(400, "invalid_ends_at");
        }
        standaloneEndsAt = new Date(parsedMs).toISOString();
      }

      const resolvedBindings: Array<{
        readonly node: XuiNodeRow;
        readonly remote: XuiRemoteClient;
        readonly role: TrafficBindingRole;
      }> = [];

      let initialUsed2xBytes = 0;
      for (const b of group.bindings) {
        const lookupKey = `${b.nodeId}:${b.clientEmail.trim().toLowerCase()}`;
        if (seenBindings.has(lookupKey)) {
          throw new TrafficControlDomainError(409, "duplicate_binding_in_batch");
        }
        seenBindings.add(lookupKey);

        const remote = remoteClientsByNodeAndEmail.get(lookupKey);
        if (remote === undefined) {
          throw new TrafficControlDomainError(
            404,
            "remote_client_not_found_on_enabled_inbound",
          );
        }
        assertNotProtectedProbe({
          inboundPort: remote.inboundPort,
          inboundRemark: remote.inboundRemark,
          clientComment: remote.comment,
          clientEmail: remote.clientEmail,
          accountKey,
        });

        const alreadyBound = queryFirst(
          options.database,
          "SELECT id FROM traffic_account_bindings WHERE node_id = ? AND (lower(client_email) = lower(?) OR lower(client_uuid) = lower(?))",
          b.nodeId,
          remote.clientEmail,
          remote.clientUuid,
        );
        if (alreadyBound !== undefined) {
          throw new TrafficControlDomainError(409, "binding_already_exists");
        }

        const node = nodeMap.get(b.nodeId)!;
        const role = b.role ?? "primary";
        if (!["primary", "live", "app", "backup"].includes(role)) {
          throw new TrafficControlDomainError(400, "invalid_binding_role");
        }
        if (!hasVerifiedXuiCounters(remote)) {
          throw new TrafficControlDomainError(409, "panel_raw_counters_unavailable");
        }
        resolvedBindings.push({ node, remote, role });
        if (group.importCurrentUsage !== false) {
          initialUsed2xBytes +=
            (remote.rawUp + remote.rawDown) * node.billing_multiplier;
        }
      }

      let accountId: number;
      if (existingAcct !== undefined) {
        accountId = existingAcct.id;
        if (initialUsed2xBytes > 0) {
          options.database
            .prepare(
              `UPDATE traffic_accounts
               SET cycle_used_2x_bytes = cycle_used_2x_bytes + ?, updated_at = ?
               WHERE id = ?`,
            )
            .run(initialUsed2xBytes, nowIso, accountId);
        } else {
          options.database
            .prepare("UPDATE traffic_accounts SET updated_at = ? WHERE id = ?")
            .run(nowIso, accountId);
        }
      } else {
        const cycleResetAt =
          cycleDays > 0
            ? new Date(now.getTime() + cycleDays * DAY_MS).toISOString()
            : null;

        // Hard Safety Lock #3: imported accounts ALWAYS start with auto_enforce = 0!
        const acctInfo = options.database
          .prepare(
            `INSERT INTO traffic_accounts (
               account_key, display_name, service_id, grant_id,
               monthly_quota_bytes, extra_quota_bytes, cycle_used_2x_bytes,
               cycle_days, cycle_started_at, cycle_reset_at, standalone_ends_at,
               last_synced_ends_at, pending_remote_quota_sync,
               is_live_protected, auto_enforce, status, note, created_at, updated_at
             ) VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, 0, ?, 0, 'active', ?, ?, ?)`,
          )
          .run(
            accountKey,
            displayName,
            serviceId,
            grantId,
            group.monthlyQuotaBytes,
            initialUsed2xBytes,
            cycleDays,
            nowIso,
            cycleResetAt,
            standaloneEndsAt,
            standaloneEndsAt,
            group.isLiveProtected ? 1 : 0,
            group.note?.trim() || null,
            nowIso,
            nowIso,
          );
        accountId = Number(acctInfo.lastInsertRowid);
      }
      createdAccountIds.push(accountId);

      const insertBinding = options.database.prepare(
        `INSERT INTO traffic_account_bindings (
           account_id, node_id, inbound_id, inbound_port, inbound_remark, client_comment,
           client_uuid, client_email, email_mismatch_alert, sub_id, role,
           exit_group_key, outbound_tag, route_status, desired_exit_group_key, exclude_from_sub,
           last_raw_up, last_raw_down, current_up_kbps, current_down_kbps,
           remote_enabled, last_polled_at, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, NULL, ?, ?, ?, 0, 0, ?, ?, ?, ?)`,
      );
      for (const rb of resolvedBindings) {
        const nodeTopo = topologyByNodeId.get(rb.node.id);
        const resolvedRoute =
          nodeTopo !== undefined
            ? nodeTopo.resolveClient({
                inboundPort: rb.remote.inboundPort,
                clientEmail: rb.remote.clientEmail,
              })
            : {
                routeStatus: "unknown" as const,
                exitGroupKey: null,
                outboundTag: null,
                isWgCarrierOnly: false,
              };
        insertBinding.run(
          accountId,
          rb.node.id,
          rb.remote.inboundId,
          rb.remote.inboundPort,
          rb.remote.inboundRemark,
          rb.remote.comment,
          rb.remote.clientUuid,
          rb.remote.clientEmail,
          rb.remote.subId,
          rb.role,
          resolvedRoute.exitGroupKey,
          resolvedRoute.outboundTag,
          resolvedRoute.routeStatus,
          resolvedRoute.isWgCarrierOnly ? 1 : 0,
          rb.remote.rawUp,
          rb.remote.rawDown,
          rb.remote.enabled ? 1 : 0,
          nowIso,
          nowIso,
          nowIso,
        );
      }

      // Record initial effectiveEndsAt as synced baseline so read-only import does ZERO mutation on 3x-ui!
      const createdRow = queryFirst<JoinedAccountRow>(
        options.database,
        `${JOINED_ACCOUNTS_QUERY} WHERE ta.id = ?`,
        accountId,
      );
      if (createdRow !== undefined) {
        const eff = computeEffectiveExpiry(createdRow).effectiveEndsAt;
        options.database
          .prepare("UPDATE traffic_accounts SET last_synced_ends_at = ? WHERE id = ?")
          .run(eff, accountId);
      }

      recordTrafficEvent(options.database, {
        accountId,
        eventType: "account_imported",
        actorAdminId: adminUserId,
        summary: `Read-only imported account ${accountKey} with ${resolvedBindings.length} leg(s) (auto_enforce=0)`,
        details: {
          accountKey,
          bindingCount: resolvedBindings.length,
          initialUsed2xBytes,
          monthlyQuotaBytes: group.monthlyQuotaBytes,
        },
        createdAt: nowIso,
      });
    }
  });
  tx();

  const all = listTrafficAccounts(options.database, options.now);
  return {
    importedCount: createdAccountIds.length,
    accounts: all.filter((a) => createdAccountIds.includes(a.id)),
  };
}

interface JoinedAccountRow {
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
  readonly sub_token_key_version: number | null;
  readonly sub_token_nonce: Buffer | null;
  readonly sub_token_ciphertext: Buffer | null;
  readonly sub_token_tag: Buffer | null;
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

interface JoinedBindingRow {
  readonly id: number;
  readonly account_id: number;
  readonly node_id: number;
  readonly node_code: string;
  readonly node_label: string;
  readonly node_region: string | null;
  readonly node_domain: string | null;
  readonly node_ip: string | null;
  readonly node_public_host: string | null;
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

const JOINED_ACCOUNTS_QUERY = `
  SELECT
    ta.*,
    svc.ends_at AS service_ends_at,
    svc.status AS service_status,
    ord.order_ref AS service_order_ref,
    su.email AS service_user_email,
    ag.ends_at AS grant_ends_at,
    ag.delivery_status AS grant_delivery_status,
    ag.label AS grant_label,
    gu.email AS grant_user_email,
    se.usage_quota_gb AS entitlement_quota_gb
  FROM traffic_accounts ta
  LEFT JOIN services svc ON svc.id = ta.service_id
  LEFT JOIN payments pay ON pay.id = svc.payment_id
  LEFT JOIN orders ord ON ord.id = pay.order_id
  LEFT JOIN users su ON su.id = ord.user_id
  LEFT JOIN service_entitlements se ON se.service_id = ta.service_id
  LEFT JOIN admin_grants ag ON ag.id = ta.grant_id
  LEFT JOIN users gu ON gu.id = ag.user_id
`;

function computeEffectiveExpiry(row: JoinedAccountRow): {
  readonly expirySource: "service" | "grant" | "standalone" | "none";
  readonly effectiveEndsAt: string | null;
  readonly linkedOwnerEmail: string | null;
  readonly linkedReferenceLabel: string | null;
  readonly linkedDeliveryStatus: "pending_open" | "open" | null;
} {
  if (row.service_id !== null) {
    return {
      expirySource: "service",
      effectiveEndsAt: row.service_ends_at,
      linkedOwnerEmail: row.service_user_email,
      linkedReferenceLabel: row.service_order_ref
        ? `订单 ${row.service_order_ref}`
        : `服务 #${row.service_id}`,
      linkedDeliveryStatus: row.service_status ?? null,
    };
  }
  if (row.grant_id !== null) {
    return {
      expirySource: "grant",
      effectiveEndsAt: row.grant_ends_at,
      linkedOwnerEmail: row.grant_user_email,
      linkedReferenceLabel: row.grant_label
        ? `赠送 ${row.grant_label}`
        : `赠送 #${row.grant_id}`,
      linkedDeliveryStatus: row.grant_delivery_status ?? null,
    };
  }
  if (row.standalone_ends_at !== null) {
    return {
      expirySource: "standalone",
      effectiveEndsAt: row.standalone_ends_at,
      linkedOwnerEmail: null,
      linkedReferenceLabel: null,
      linkedDeliveryStatus: null,
    };
  }
  return {
    expirySource: "none",
    effectiveEndsAt: null,
    linkedOwnerEmail: null,
    linkedReferenceLabel: null,
    linkedDeliveryStatus: null,
  };
}

type EnableReadback = { readonly bindingId: number; readonly state: "enabled" | "disabled" | "unconfirmed" };
type EnableMode = "automatic" | "manual";
type EnableRuntime = Pick<TrafficServiceRuntimeOptions, "database" | "encKeyring" | "xuiClient" | "now">;

const enableInFlight = new WeakMap<DatabaseConnection, Map<number, {
  readonly cancel: () => void;
  readonly finished: Promise<void>;
}>>();

function isExpectedEnableLeg(binding: JoinedBindingRow): boolean {
  return binding.remote_enabled === 1 || binding.route_status !== "pending_idle_apply";
}

export function pendingTrafficEnableMode(database: DatabaseConnection, accountId: number): EnableMode | null {
  return readPendingTrafficEnable(database, accountId)?.mode ?? null;
}

export function pendingTrafficEnableIsRevoked(
  database: DatabaseConnection, accountId: number, expired: boolean, overQuota: boolean,
): boolean {
  const pending = readPendingTrafficEnable(database, accountId);
  return pending !== null && (expired && pending.requireUnexpired === true ||
    overQuota && pending.requireAvailableQuota === true);
}

function lastTrafficEnableEvent(database: DatabaseConnection, accountId: number) {
  return queryFirst<{ event_type: string; details_json: string | null }>(database,
    `SELECT event_type, details_json FROM traffic_control_events WHERE account_id = ?
      AND event_type IN ('auto_enable_unconfirmed', 'manual_enable_unconfirmed', 'auto_reenabled_after_renewal',
        'manual_enable', 'manual_disable', 'manual_disable_unconfirmed', 'auto_disabled',
        'enable_revocation_confirmed')
      ORDER BY id DESC LIMIT 1`,
    accountId,
  );
}

export function hasPendingManualTrafficDisable(database: DatabaseConnection, accountId: number): boolean {
  return lastTrafficEnableEvent(database, accountId)?.event_type === "manual_disable_unconfirmed";
}

function readPendingTrafficEnable(database: DatabaseConnection, accountId: number) {
  const event = lastTrafficEnableEvent(database, accountId);
  if (!event || (event.event_type !== "auto_enable_unconfirmed" && event.event_type !== "manual_enable_unconfirmed")) return null;
  const mode: EnableMode = event.event_type === "auto_enable_unconfirmed" ? "automatic" : "manual";
  try {
    const { bindings, requireUnexpired, requireAvailableQuota } = JSON.parse(event.details_json ?? "{}") as {
      bindings?: EnableReadback[]; requireUnexpired?: boolean; requireAvailableQuota?: boolean;
    };
    return { mode, requireUnexpired, requireAvailableQuota, bindings: Array.isArray(bindings) ? bindings.filter((binding) =>
      binding && Number.isSafeInteger(binding.bindingId) &&
      (binding.state === "enabled" || binding.state === "disabled" || binding.state === "unconfirmed")) : [] };
  } catch {
    return { mode, requireUnexpired: undefined, requireAvailableQuota: undefined, bindings: [] };
  }
}

export async function confirmTrafficAccountEnable(
  options: EnableRuntime,
  accountId: number,
  mode: EnableMode,
  actorAdminId?: number,
): Promise<TrafficAccountView> {
  const { database } = options;
  const start = getTrafficAccountOrThrow(database, accountId, options.now);
  const previous = readPendingTrafficEnable(database, accountId);
  let flights = enableInFlight.get(database);
  if (!flights) {
    flights = new Map();
    enableInFlight.set(database, flights);
  }
  if (flights.has(accountId)) return start.view;

  const observedEndsAt = start.view.effectiveEndsAt;
  const originallyUnexpired = observedEndsAt === null || Date.parse(observedEndsAt) > resolveNow(options.now).getTime();
  const originallyWithinQuota = start.view.totalQuotaBytes === 0 || start.view.cycleUsed2xBytes < start.view.totalQuotaBytes;
  const requireUnexpired = mode === "automatic" || (previous?.mode === "manual"
    ? previous.requireUnexpired ?? true : originallyUnexpired);
  const requireAvailableQuota = mode === "automatic" || (previous?.mode === "manual"
    ? previous.requireAvailableQuota ?? true : originallyWithinQuota);
  const expected = start.bindings.filter(isExpectedEnableLeg);
  let cancelled = false;
  function canEnable() {
    if (cancelled || automaticDisableInFlight.get(database)?.has(accountId) === true) return false;
    const current = queryFirst<JoinedAccountRow>(database, `${JOINED_ACCOUNTS_QUERY} WHERE ta.id = ?`, accountId);
    if (!current || current.status !== start.row.status ||
        current.pending_disable_reason !== start.row.pending_disable_reason) return false;
    const expiry = computeEffectiveExpiry(current).effectiveEndsAt;
    const unexpired = expiry === null || Date.parse(expiry) > resolveNow(options.now).getTime();
    const total = current.monthly_quota_bytes + current.extra_quota_bytes;
    if (requireUnexpired && !unexpired || requireAvailableQuota && total > 0 && current.cycle_used_2x_bytes >= total) return false;
    if (mode === "manual" && (expiry !== observedEndsAt || total !== start.view.totalQuotaBytes)) return false;
    const bindings = database.prepare(`SELECT id, node_id, inbound_id, client_uuid, route_status
      FROM traffic_account_bindings WHERE account_id = ? ORDER BY id ASC`).all(accountId) as
      Pick<JoinedBindingRow, "id" | "node_id" | "inbound_id" | "client_uuid" | "route_status">[];
    return bindings.length === start.bindings.length && bindings.every((binding, index) => {
      const original = start.bindings[index];
      return original && binding.id === original.id && binding.node_id === original.node_id &&
        binding.inbound_id === original.inbound_id && binding.client_uuid === original.client_uuid &&
        (binding.route_status === "pending_idle_apply") === (original.route_status === "pending_idle_apply");
    });
  }

  if (!canEnable()) {
    if (mode === "manual") throw new TrafficControlDomainError(409, "enable_confirmation_pending");
    return start.view;
  }
  const pendingType = mode === "automatic" ? "auto_enable_unconfirmed" : "manual_enable_unconfirmed";
  const fallback = expected.map(({ id }) =>
    previous?.bindings.find((entry) => entry.bindingId === id) ?? { bindingId: id, state: "unconfirmed" as const });
  const pendingEvent = (bindings: readonly EnableReadback[]) => recordTrafficEvent(database, {
    accountId, actorAdminId, eventType: pendingType, summary: "Enable awaiting verified relay readback",
    details: { bindings, requireUnexpired, requireAvailableQuota }, createdAt: resolveNow(options.now).toISOString(),
  });
  let finish: () => void = () => {};
  const finished = new Promise<void>((resolve) => { finish = resolve; });
  flights.set(accountId, { cancel: () => { cancelled = true; }, finished });
  try {
    if (previous?.mode !== mode) pendingEvent(fallback);
    const result = await reconcileAccountRemoteCaps(options, accountId, {
      setEnabled: true, verifyEnable: canEnable,
      forceSingleLegCapSync: mode === "automatic" && start.row.is_live_protected === 0,
    });
    const confirmed = canEnable() && !result.deferred &&
      (start.bindings.length === 0 || expected.length > 0) && result.enableReadback.length === expected.length &&
      result.enableReadback.every((entry) => entry.state === "enabled");
    if (!confirmed) {
      database.prepare("UPDATE traffic_accounts SET pending_remote_quota_sync = 1 WHERE id = ?").run(accountId);
      if (!cancelled) pendingEvent(result.enableReadback.length === expected.length ? result.enableReadback : fallback);
    } else {
      const nowIso = resolveNow(options.now).toISOString();
      database.transaction(() => {
        database.prepare(`UPDATE traffic_accounts SET status = 'active',
          pending_disable_reason = NULL, alert_expiry_target = NULL, updated_at = ? WHERE id = ?`).run(nowIso, accountId);
        recordTrafficEvent(database, {
          accountId, actorAdminId, eventType: mode === "automatic" ? "auto_reenabled_after_renewal" : "manual_enable",
          summary: "All eligible relay bindings verified enabled",
          details: { bindings: result.enableReadback, syncedLegs: result.syncedLegs, syncErrors: result.errors },
          createdAt: nowIso,
        });
      })();
    }
  } finally {
    flights.delete(accountId);
    finish();
  }
  return getTrafficAccountOrThrow(database, accountId, options.now).view;
}

const automaticDisableInFlight = new WeakMap<DatabaseConnection, Set<number>>();

export async function reconcileAutomaticAccountDisable(
  options: TrafficServiceRuntimeOptions,
  accountId: number,
  canDisable: () => boolean,
) {
  let active = automaticDisableInFlight.get(options.database);
  if (!active) {
    active = new Set();
    automaticDisableInFlight.set(options.database, active);
  }
  active.add(accountId);
  try {
    return await reconcileAccountRemoteCaps(options, accountId, { setEnabled: false, canDisable });
  } finally {
    active.delete(accountId);
  }
}

function readAccountMeterIssues(database: DatabaseConnection, accountId: number) {
  const held = queryFirst<{ details_json: string | null }>(database,
    `SELECT details_json FROM traffic_control_events WHERE account_id = ? AND event_type = 'cycle_meter_quarantined'
      ORDER BY created_at DESC, id DESC LIMIT 1`,
    accountId,
  );
  let latestUnattributedSample: TrafficAccountView["latestUnattributedSample"] = null;
  if (held?.details_json) {
    try {
      const details = JSON.parse(held.details_json) as {
        rawDeltaUp?: number; rawDeltaDown?: number; weightedDelta?: number;
        previousSampleAt?: string; sampleAt?: string;
      };
      const rawBytes = (details?.rawDeltaUp ?? Number.NaN) + (details?.rawDeltaDown ?? Number.NaN);
      const weightedBytes = details?.weightedDelta ?? Number.NaN;
      if (Number.isSafeInteger(rawBytes) && rawBytes >= 0 && Number.isSafeInteger(weightedBytes) && weightedBytes >= 0) {
        const timestamp = (value?: string) => typeof value === "string" && Number.isFinite(Date.parse(value)) ? value : null;
        latestUnattributedSample = { from: timestamp(details.previousSampleAt), to: timestamp(details.sampleAt), rawBytes, weightedBytes };
      }
    } catch {
      // Old event metadata may prove a hold without proving counts or time bounds.
    }
  }
  const disable = queryFirst<{ event_type: string; details_json: string | null }>(database,
    `SELECT event_type, details_json FROM traffic_control_events WHERE account_id = ? AND (
      event_type IN ('auto_disable_unconfirmed', 'manual_disable_unconfirmed', 'auto_disabled', 'manual_disable',
        'manual_enable', 'auto_reenabled_after_renewal', 'manual_enable_unconfirmed', 'auto_enable_unconfirmed',
        'cycle_auto_reset', 'cycle_reset_manual')
      OR (event_type IN ('quota_topup', 'expiry_extended') AND
        CASE WHEN json_valid(details_json) THEN json_extract(details_json, '$.restoredActive') = 1
          AND COALESCE(json_extract(details_json, '$.deferred'), 0) = 0
          AND json_array_length(details_json, '$.syncErrors') = 0 ELSE 0 END)
    ) ORDER BY id DESC LIMIT 1`,
    accountId,
  );
  const disableConfirmationPending = disable?.event_type === "auto_disable_unconfirmed" ||
    disable?.event_type === "manual_disable_unconfirmed";
  let pendingDisableLegs: TrafficAccountView["pendingDisableLegs"] = [];
  if (disableConfirmationPending && disable?.details_json) {
    try {
      const details = JSON.parse(disable.details_json) as { bindings?: unknown };
      if (Array.isArray(details?.bindings)) {
        pendingDisableLegs = details.bindings.filter((binding) => binding !== null &&
          Number.isSafeInteger(binding.bindingId) &&
          (binding.state === "disabled" || binding.state === "enabled" || binding.state === "unconfirmed"));
      }
    } catch {
      // Older or malformed audit metadata cannot confirm a leg.
    }
  }
  const enable = readPendingTrafficEnable(database, accountId);
  return {
    enableConfirmationPending: enable !== null,
    enableRetryMode: enable?.mode ?? null,
    pendingEnableLegs: enable?.bindings ?? [],
    hasUnattributedCycleUsage: held !== undefined,
    latestUnattributedSample,
    disableConfirmationPending: disableConfirmationPending || automaticDisableInFlight.get(database)?.has(accountId) === true,
    pendingDisableLegs,
  };
}

function toAccountView(
  row: JoinedAccountRow,
  bindings: readonly JoinedBindingRow[],
  nowMs: number,
  notesMap: ReadonlyMap<string, ExitNoteRecord>,
  meterIssues: ReturnType<typeof readAccountMeterIssues>,
): TrafficAccountView {
  const expiry = computeEffectiveExpiry(row);
  const totalQuotaBytes = row.monthly_quota_bytes + row.extra_quota_bytes;
  const usageRatio =
    totalQuotaBytes > 0 ? row.cycle_used_2x_bytes / totalQuotaBytes : null;
  const bindingViews: TrafficBindingView[] = bindings.map((b) => {
    const exitMeta = resolveExitAddressMeta(b.exit_group_key, notesMap);
    const desiredMeta = resolveExitAddressMeta(b.desired_exit_group_key, notesMap);
    return {
      id: b.id,
      nodeId: b.node_id,
      nodeCode: b.node_code,
      nodeLabel: b.node_label,
      nodeRegion: b.node_region ?? null,
      nodeDomain: b.node_domain ?? null,
      nodeIp: b.node_ip ?? null,
      nodeRelayHost:
        b.node_ip ?? b.node_domain ?? b.node_public_host ?? null,
      billingMultiplier: b.billing_multiplier,
      inboundId: b.inbound_id,
      inboundPort: b.inbound_port,
      inboundRemark: b.inbound_remark,
      clientComment: b.client_comment,
      clientUuid: b.client_uuid,
      clientEmail: b.client_email,
      emailMismatchAlert: b.email_mismatch_alert,
      subId: b.sub_id,
      role: b.role,
      exitGroupKey: b.exit_group_key,
      exitNote: exitMeta.note,
      exitRegion: exitMeta.region,
      exitDomain: exitMeta.exitDomain,
      exitIp: exitMeta.exitIp,
      exitLabel: exitMeta.displayLabel,
      outboundTag: b.outbound_tag,
      routeStatus: b.route_status,
      desiredExitGroupKey: b.desired_exit_group_key,
      desiredExitLabel: formatExitDisplayLabel(b.desired_exit_group_key, notesMap),
      desiredExitRegion: desiredMeta.region,
      desiredExitDomain: desiredMeta.exitDomain,
      desiredExitIp: desiredMeta.exitIp,
      excludeFromSub: b.exclude_from_sub === 1,
      isBackupExit: isBackupBindingLeg(b.role, b.client_email),
      lastRawUp: b.last_raw_up,
      lastRawDown: b.last_raw_down,
      legUsed2xBytes: (b.last_raw_up + b.last_raw_down) * b.billing_multiplier,
      currentUpKbps: b.current_up_kbps,
      currentDownKbps: b.current_down_kbps,
      remoteEnabled: b.remote_enabled === 1,
      lastPolledAt: b.last_polled_at,
    };
  });

  const hasLiveSpeed = bindingViews.some(
    (b) => b.currentUpKbps >= LIVE_ACTIVE_UP_KBPS,
  );
  const recentLiveActivity =
    row.last_live_activity_at !== null &&
    nowMs - Date.parse(row.last_live_activity_at) < OFFAIR_GRACE_MS;

  return {
    id: row.id,
    accountKey: row.account_key,
    displayName: row.display_name,
    serviceId: row.service_id,
    grantId: row.grant_id,
    linkedOwnerEmail: expiry.linkedOwnerEmail,
    linkedReferenceLabel: expiry.linkedReferenceLabel,
    linkedDeliveryStatus: expiry.linkedDeliveryStatus,
    expirySource: expiry.expirySource,
    effectiveEndsAt: expiry.effectiveEndsAt,
    standaloneEndsAt: row.standalone_ends_at,
    monthlyQuotaBytes: row.monthly_quota_bytes,
    extraQuotaBytes: row.extra_quota_bytes,
    totalQuotaBytes,
    cycleUsed2xBytes: row.cycle_used_2x_bytes,
    usageRatio,
    cycleDays: row.cycle_days,
    cycleStartedAt: row.cycle_started_at,
    cycleResetAt: row.cycle_reset_at,
    isLiveProtected: row.is_live_protected === 1,
    autoEnforce: row.auto_enforce === 1,
    pendingRemoteQuotaSync: row.pending_remote_quota_sync === 1,
    ...meterIssues,
    status: row.status,
    pendingDisableReason: row.pending_disable_reason,
    lastLiveActivityAt: row.last_live_activity_at,
    isCurrentlyStreaming: hasLiveSpeed || recentLiveActivity,
    hasAggregatedSubToken: row.sub_token_hash !== null,
    note: row.note,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    bindings: bindingViews,
  };
}

export function readTrafficAccountEffectiveState(database: DatabaseConnection, accountId: number) {
  const row = queryFirst<JoinedAccountRow>(database, `${JOINED_ACCOUNTS_QUERY} WHERE ta.id = ?`, accountId);
  if (!row) return null;
  return { status: row.status, effectiveEndsAt: computeEffectiveExpiry(row).effectiveEndsAt };
}

export function listTrafficAccounts(
  database: DatabaseConnection,
  now?: () => Date,
): readonly TrafficAccountView[] {
  const nowMs = resolveNow(now).getTime();
  const notesMap = readExitNotesMap(database);
  const rows = database
    .prepare(`${JOINED_ACCOUNTS_QUERY} ORDER BY ta.updated_at DESC, ta.id DESC`)
    .all() as JoinedAccountRow[];
  const bindingRows = database
    .prepare(
      `SELECT b.*, n.code AS node_code, n.label AS node_label, n.region AS node_region, n.relay_domain AS node_domain, n.relay_ip AS node_ip, n.public_host AS node_public_host, n.billing_multiplier
       FROM traffic_account_bindings b
       JOIN xui_nodes n ON n.id = b.node_id
       ORDER BY b.id ASC`,
    )
    .all() as JoinedBindingRow[];

  const bindingsByAcct = new Map<number, JoinedBindingRow[]>();
  for (const b of bindingRows) {
    const arr = bindingsByAcct.get(b.account_id) ?? [];
    arr.push(b);
    bindingsByAcct.set(b.account_id, arr);
  }
  return rows.map((r) =>
    toAccountView(r, bindingsByAcct.get(r.id) ?? [], nowMs, notesMap, readAccountMeterIssues(database, r.id)),
  );
}

function getTrafficAccountOrThrow(
  database: DatabaseConnection,
  accountId: number,
  now?: () => Date,
): {
  readonly row: JoinedAccountRow;
  readonly bindings: readonly JoinedBindingRow[];
  readonly view: TrafficAccountView;
} {
  const nowMs = resolveNow(now).getTime();
  const notesMap = readExitNotesMap(database);
  const row = queryFirst<JoinedAccountRow>(
    database,
    `${JOINED_ACCOUNTS_QUERY} WHERE ta.id = ?`,
    accountId,
  );
  if (row === undefined) {
    throw new TrafficControlDomainError(404, "account_not_found");
  }
  const bindings = database
    .prepare(
      `SELECT b.*, n.code AS node_code, n.label AS node_label, n.region AS node_region, n.relay_domain AS node_domain, n.relay_ip AS node_ip, n.public_host AS node_public_host, n.billing_multiplier
       FROM traffic_account_bindings b
       JOIN xui_nodes n ON n.id = b.node_id
       WHERE b.account_id = ?
       ORDER BY b.id ASC`,
    )
    .all(accountId) as JoinedBindingRow[];
  return { row, bindings, view: toAccountView(row, bindings, nowMs, notesMap, readAccountMeterIssues(database, row.id)) };
}

export function listLinkableServicesAndGrants(
  database: DatabaseConnection,
): LinkableTargetView {
  const serviceRows = database
    .prepare(
      `SELECT
         svc.id AS service_id,
         svc.status AS service_status,
         ord.order_ref,
         ord.contact,
         ord.type_id,
         ord.region_id,
         ord.isp_id,
         ord.spec_id,
         ord.duration_id,
         u.email AS owner_email,
         svc.ends_at,
         ta.id AS bound_account_id
       FROM services svc
       JOIN payments pay ON pay.id = svc.payment_id
       JOIN orders ord ON ord.id = pay.order_id
       LEFT JOIN users u ON u.id = ord.user_id
       LEFT JOIN traffic_accounts ta ON ta.service_id = svc.id
       WHERE svc.status IN ('pending_open', 'open')
         AND ord.status = 'paid'
       ORDER BY CASE WHEN svc.status = 'pending_open' THEN 0 ELSE 1 END ASC, svc.id DESC
       LIMIT 200`,
    )
    .all() as Array<{
    readonly service_id: number;
    readonly service_status: "pending_open" | "open";
    readonly order_ref: string;
    readonly contact: string | null;
    readonly type_id: string;
    readonly region_id: string;
    readonly isp_id: string;
    readonly spec_id: string | null;
    readonly duration_id: string;
    readonly owner_email: string | null;
    readonly ends_at: string | null;
    readonly bound_account_id: number | null;
  }>;

  const grantRows = database
    .prepare(
      `SELECT
         ag.id AS grant_id,
         ag.label,
         ag.delivery_status,
         ag.type_id,
         ag.spec_id,
         ag.duration_id,
         ag.months,
         u.email AS owner_email,
         ag.ends_at,
         ta.id AS bound_account_id
       FROM admin_grants ag
       JOIN users u ON u.id = ag.user_id
       LEFT JOIN traffic_accounts ta ON ta.grant_id = ag.id
       WHERE ag.status = 'active'
       ORDER BY CASE WHEN ag.delivery_status = 'pending_open' THEN 0 ELSE 1 END ASC, ag.id DESC
       LIMIT 200`,
    )
    .all() as Array<{
    readonly grant_id: number;
    readonly label: string;
    readonly delivery_status: "pending_open" | "open";
    readonly type_id: string | null;
    readonly spec_id: string | null;
    readonly duration_id: string | null;
    readonly months: number | null;
    readonly owner_email: string;
    readonly ends_at: string | null;
    readonly bound_account_id: number | null;
  }>;

  return {
    services: serviceRows.map((r) => ({
      serviceId: r.service_id,
      orderRef: r.order_ref,
      ownerEmail: r.owner_email,
      contact: r.contact,
      serviceStatus: r.service_status,
      typeId: r.type_id,
      regionId: r.region_id,
      ispId: r.isp_id,
      specId: r.spec_id,
      durationId: r.duration_id,
      suggestedQuota2xBytes: inferCatalogQuota2xBytes(r.type_id, r.spec_id),
      suggestedDurationMonths: inferDurationMonths(r.duration_id),
      endsAt: r.ends_at,
      boundAccountId: r.bound_account_id,
    })),
    grants: grantRows.map((r) => ({
      grantId: r.grant_id,
      label: r.label,
      ownerEmail: r.owner_email,
      deliveryStatus: r.delivery_status,
      typeId: r.type_id,
      specId: r.spec_id,
      durationId: r.duration_id,
      suggestedQuota2xBytes: inferCatalogQuota2xBytes(r.type_id, r.spec_id),
      suggestedDurationMonths: inferDurationMonths(r.duration_id, r.months),
      endsAt: r.ends_at,
      boundAccountId: r.bound_account_id,
    })),
  };
}

/**
 * Exact, zero-brain-split remote single-leg vs multi-leg quota/expiry reconciler:
 * - Never calls updateInboundClient while the account is actively pushing >= 300 kbps live stream
 *   (defers via pending_remote_quota_sync = 1 until off-air idle!).
 * - Multi-leg pooled accounts (bindings.length >= 2): clears any single-leg totalBytes/expiryTimeMs to 0
 *   so no single leg unilaterally cuts off before the shared pool is exhausted.
 * - Single-leg accounts (bindings.length === 1): aligns remote totalBytes and expiryTimeMs to exact
 *   current cycle remaining quota + effectiveEndsAt (if !is_live_protected or if remote already had a cap),
 *   preventing stale expiryTime kills on early renewals and removing prior-month top-ups on Day-30 rollover.
 */
const LEGACY_IMPORTED_EXPIRY_TITLE_RE = /^(.*\s·\s)\d{1,2}-\d{1,2}到期$/;

function refreshLegacyExpiryDisplayName(
  currentDisplayName: string,
  newEndsAtIso: string | null,
): string {
  if (newEndsAtIso === null) return currentDisplayName;
  const match = LEGACY_IMPORTED_EXPIRY_TITLE_RE.exec(currentDisplayName.trim());
  if (match === null) return currentDisplayName;
  const ms = Date.parse(newEndsAtIso);
  if (!Number.isFinite(ms)) return currentDisplayName;
  const shanghaiDate = new Date(ms + 8 * 60 * 60 * 1_000);
  const mm = String(shanghaiDate.getUTCMonth() + 1).padStart(2, "0");
  const dd = String(shanghaiDate.getUTCDate()).padStart(2, "0");
  return `${match[1]!}${mm}-${dd}到期`;
}

async function reconcileAccountRemoteCaps(
  options: Pick<
    TrafficServiceRuntimeOptions,
    "database" | "encKeyring" | "xuiClient" | "now"
  >,
  accountId: number,
  action: {
    readonly resetTraffic?: boolean;
    readonly setEnabled?: boolean;
    readonly forceSingleLegCapSync?: boolean;
    readonly canDisable?: () => boolean;
    readonly verifyEnable?: () => boolean;
  } = {},
): Promise<{
  readonly syncedLegs: number;
  readonly enableReadback: readonly EnableReadback[];
  readonly verifiedDisabledLegs: number;
  readonly physicalResetConfirmedLegs: number;
  readonly disableReadback: readonly { readonly bindingId: number; readonly state: "disabled" | "enabled" | "unconfirmed" }[];
  readonly deferred: boolean;
  readonly errors: readonly string[];
}> {
  if (byRouterAccount(options.database, accountId)) {
    return { syncedLegs: 0, verifiedDisabledLegs: 0, physicalResetConfirmedLegs: 0,
      disableReadback: [], enableReadback: [], deferred: true, errors: [] };
  }
  if (action.setEnabled === true && (automaticDisableInFlight.get(options.database)?.has(accountId) === true ||
      !action.verifyEnable && enableInFlight.get(options.database)?.has(accountId) === true)) {
    options.database.prepare("UPDATE traffic_accounts SET pending_remote_quota_sync = 1 WHERE id = ?").run(accountId);
    return { syncedLegs: 0, verifiedDisabledLegs: 0, physicalResetConfirmedLegs: 0,
      disableReadback: [], enableReadback: [], deferred: true, errors: [] };
  }
  const { row, bindings } = getTrafficAccountOrThrow(
    options.database,
    accountId,
    options.now,
  );
  const nowIso = resolveNow(options.now).toISOString();
  const expiry = computeEffectiveExpiry(row);
  const effectiveEndsMs =
    expiry.effectiveEndsAt !== null &&
    Number.isFinite(Date.parse(expiry.effectiveEndsAt))
      ? Date.parse(expiry.effectiveEndsAt)
      : 0;

  if (bindings.length === 0) {
    options.database
      .prepare(
        "UPDATE traffic_accounts SET last_synced_ends_at = ?, pending_remote_quota_sync = 0 WHERE id = ?",
      )
      .run(expiry.effectiveEndsAt, accountId);
    return { syncedLegs: 0, verifiedDisabledLegs: 0, physicalResetConfirmedLegs: 0, disableReadback: [], enableReadback: [], deferred: false, errors: [] };
  }

  for (const b of bindings) {
    assertNotProtectedProbe({
      inboundPort: b.inbound_port,
      inboundRemark: b.inbound_remark,
      clientComment: b.client_comment,
      clientEmail: b.client_email,
    });
  }

  const isActivelyStreaming = bindings.some(
    (b) => b.current_up_kbps >= LIVE_ACTIVE_UP_KBPS,
  );

  const byNode = new Map<number, JoinedBindingRow[]>();
  for (const b of bindings) {
    const list = byNode.get(b.node_id) ?? [];
    list.push(b);
    byNode.set(b.node_id, list);
  }

  let syncedLegs = 0;
  let physicalResetConfirmedLegs = 0;
  const disableReadback = new Map<number, "disabled" | "enabled" | "unconfirmed">(
    action.setEnabled === false ? bindings.map((binding) => [binding.id, "unconfirmed"]) : [],
  );
  let deferredCapWrite = false;
  const errors: string[] = [];
  const enableReadback = new Map<number, EnableReadback["state"]>(
    action.verifyEnable ? bindings.filter(isExpectedEnableLeg).map((binding) => [binding.id, "unconfirmed"]) : [],
  );
  const totalQuota2x = row.monthly_quota_bytes + row.extra_quota_bytes;

  for (const [nodeId, nodeBindings] of byNode) {
    const node = queryFirst<XuiNodeRow>(
      options.database,
      "SELECT * FROM xui_nodes WHERE id = ?",
      nodeId,
    );
    if (node === undefined || node.is_enabled === 0) continue;

    let auth: XuiNodeAuth;
    try {
      auth = decryptNodeAuth(node, options.encKeyring);
    } catch {
      errors.push(`${node.code}: decrypt failed`);
      continue;
    }

    let findBound: ReturnType<typeof indexXuiClients>;
    let supportedFactor: number | null = null;
    let relayClients: readonly XuiRemoteClient[] = [];
    try {
      const inbounds = await options.xuiClient.listInbounds(auth);
      findBound = indexXuiClients(inbounds);
      relayClients = inbounds.flatMap((inbound) => inbound.clients);
      const chosen = nodeBindings[0];
      if (chosen && options.xuiClient.getPanelBillingFactor !== undefined) {
        supportedFactor = await options.xuiClient.getPanelBillingFactor(auth, chosen.client_email).catch(() => null);
      }
    } catch (err) {
      errors.push(`${node.code}: ${err instanceof Error ? err.message.slice(0, 120) : "listInbounds failed"}`);
      continue;
    }

    for (const b of nodeBindings) {
      try {
        const liveRemote = findBound(b.inbound_id, b.client_uuid, b.client_email);
        if (liveRemote === undefined) {
          errors.push(`${node.code}: client identity unverified`);
          continue;
        }
        const targetEmail = liveRemote.clientEmail;
        if (action.setEnabled === false && action.canDisable?.() === false) {
          disableReadback.set(b.id, liveRemote.enabled ? "enabled" : "disabled");
          errors.push(`${node.code}/${targetEmail}: automatic disable is no longer eligible`);
          continue;
        }
        if (action.verifyEnable && !action.verifyEnable()) {
          if (enableReadback.has(b.id)) enableReadback.set(b.id, liveRemote.enabled ? "enabled" : "disabled");
          continue;
        }
        const remoteFactor = liveRemote.panelBillingFactor ?? supportedFactor;
        let rawUsedOnLeg = liveRemote.rawUp + liveRemote.rawDown;

        if (action.resetTraffic === true) {
          if (b.last_polled_at !== null && b.last_polled_at < row.cycle_started_at &&
              hasVerifiedXuiCounters(liveRemote)) {
            const rawDeltaUp = liveRemote.rawUp >= b.last_raw_up ? liveRemote.rawUp - b.last_raw_up : liveRemote.rawUp;
            const rawDeltaDown = liveRemote.rawDown >= b.last_raw_down ? liveRemote.rawDown - b.last_raw_down : liveRemote.rawDown;
            if (rawDeltaUp + rawDeltaDown > 0) {
              options.database.transaction(() => {
                recordTrafficEvent(options.database, {
                  accountId, nodeId, eventType: "cycle_meter_quarantined",
                  summary: "Meter delta held before physical cycle reset",
                  details: { bindingId: b.id, rawDeltaUp, rawDeltaDown,
                    weightedDelta: (rawDeltaUp + rawDeltaDown) * b.billing_multiplier,
                    previousSampleAt: b.last_polled_at, sampleAt: nowIso, cycleStartedAt: row.cycle_started_at },
                  createdAt: nowIso,
                });
                options.database.prepare(`UPDATE traffic_account_bindings
                  SET last_raw_up = ?, last_raw_down = ?, last_polled_at = ? WHERE id = ?`)
                  .run(liveRemote.rawUp, liveRemote.rawDown, nowIso, b.id);
              })();
            }
          }
          await options.xuiClient.resetClientTraffic(auth, targetEmail);
          const resetReadback = indexXuiClients(await options.xuiClient.listInbounds(auth))(
            b.inbound_id, b.client_uuid, targetEmail,
          );
          if (!resetReadback || !hasVerifiedXuiCounters(resetReadback) || resetReadback.rawUp !== 0 || resetReadback.rawDown !== 0) {
            errors.push(`${node.code}/${targetEmail}: physical reset baseline not confirmed`);
            continue;
          }
          rawUsedOnLeg = 0;
          physicalResetConfirmedLegs += 1;
          options.database
            .prepare(
              `UPDATE traffic_account_bindings
               SET last_raw_up = 0, last_raw_down = 0, current_up_kbps = 0, current_down_kbps = 0, last_polled_at = ?
               WHERE id = ?`,
            )
            .run(resolveNow(options.now).toISOString(), b.id);
        }

        // Exact remote cap/expiry sync (never execute updateInboundClient while streaming >= 300 kbps)
        if (liveRemote !== undefined) {
          let desiredTotalBytes: number | undefined;
          let desiredQuotaSync2x:
            | {
                readonly unlimited: boolean;
                readonly rawUsedBytes: number;
                readonly remaining2xBytes: number;
                readonly nodeMultiplier: 1 | 2;
              }
            | undefined;
          let desiredExpiryMs: number | undefined;

          if (bindings.length >= 2 || row.is_live_protected === 1) {
            // Multi-leg shared pool or live-protected account:
            // single leg must not carry unilateral cap (prevents 3x-ui 10s CheckDepletedClients from cutting off active live stream before 10m off-air grace)
            if (liveRemote.totalBytes > 0 || liveRemote.expiryTimeMs > 0) {
              desiredTotalBytes = 0;
              desiredExpiryMs = 0;
            }
          } else {
            // Single-leg ordinary account (row.is_live_protected === 0)
            const shouldManageTotal =
              liveRemote.totalBytes > 0 ||
              (action.forceSingleLegCapSync === true && totalQuota2x > 0);
            const shouldManageExpiry =
              liveRemote.expiryTimeMs > 0 ||
              (action.forceSingleLegCapSync === true && effectiveEndsMs > 0);

            if (shouldManageTotal && totalQuota2x > 0 &&
                (remoteFactor === null || !hasVerifiedXuiCounters(liveRemote))) {
              deferredCapWrite = true;
            } else if (shouldManageTotal) {
              const remaining2x = Math.max(
                0,
                totalQuota2x - row.cycle_used_2x_bytes,
              );
              const targetTotal = totalQuota2x === 0 ? 0 :
                rawUsedOnLeg * remoteFactor! + Math.ceil(remaining2x * remoteFactor! / node.billing_multiplier);
              if (totalQuota2x > 0 && targetTotal <= 0) {
                deferredCapWrite = true;
              } else if (targetTotal !== liveRemote.totalBytes) {
                desiredTotalBytes = targetTotal;
                desiredQuotaSync2x = {
                  unlimited: totalQuota2x === 0,
                  rawUsedBytes: rawUsedOnLeg,
                  remaining2xBytes: remaining2x,
                  nodeMultiplier: node.billing_multiplier,
                };
              }
            }
            if (shouldManageExpiry) {
              if (effectiveEndsMs !== liveRemote.expiryTimeMs) {
                desiredExpiryMs = effectiveEndsMs;
              }
            }
          }

          if (desiredTotalBytes !== undefined || desiredExpiryMs !== undefined) {
            if (isActivelyStreaming) {
              deferredCapWrite = true;
            } else {
              await options.xuiClient.updateInboundClient(auth, {
                inboundId: b.inbound_id,
                clientUuid: b.client_uuid,
                clientEmail: targetEmail,
                patch: {
                  ...(desiredTotalBytes !== undefined
                    ? { totalBytes: desiredTotalBytes }
                    : {}),
                  ...(desiredQuotaSync2x !== undefined
                    ? { quotaSync2x: desiredQuotaSync2x }
                    : {}),
                  ...(desiredExpiryMs !== undefined
                    ? { expiryTimeMs: desiredExpiryMs }
                    : {}),
                },
              });
            }
          }
        }

        if (
          action.setEnabled !== undefined &&
          !(
            action.setEnabled === true &&
            b.remote_enabled === 0 &&
            b.route_status === "pending_idle_apply"
          )
        ) {
          if (action.setEnabled === false) {
            if (liveRemote.enabled) {
              if (action.canDisable?.() === false) {
                disableReadback.set(b.id, "enabled");
                errors.push(`${node.code}/${targetEmail}: automatic disable is no longer eligible`);
                continue;
              }
              await options.xuiClient.bulkSetEnable(auth, [targetEmail], false);
              const readback = indexXuiClients(await options.xuiClient.listInbounds(auth))(
                b.inbound_id, b.client_uuid, targetEmail,
              );
              if (!readback || readback.enabled) {
                disableReadback.set(b.id, readback ? "enabled" : "unconfirmed");
                errors.push(`${node.code}/${targetEmail}: disable readback not confirmed`);
                continue;
              }
            }
            disableReadback.set(b.id, "disabled");
          } else if (action.verifyEnable) {
            if (!liveRemote.enabled) {
              if (!action.verifyEnable() || relayClients.filter((remote) =>
                remote.clientEmail.toLowerCase() === targetEmail.toLowerCase()).length !== 1) {
                enableReadback.set(b.id, "disabled");
                continue;
              }
              await options.xuiClient.bulkSetEnable(auth, [targetEmail], true);
              const readback = indexXuiClients(await options.xuiClient.listInbounds(auth))(
                b.inbound_id, b.client_uuid, targetEmail,
              );
              if (!readback || !readback.enabled) {
                enableReadback.set(b.id, readback ? "disabled" : "unconfirmed");
                if (readback) {
                  options.database.prepare("UPDATE traffic_account_bindings SET remote_enabled = 0, updated_at = ? WHERE id = ?")
                    .run(nowIso, b.id);
                }
                errors.push(`${node.code}/${targetEmail}: enable readback not confirmed`);
                continue;
              }
            }
            enableReadback.set(b.id, "enabled");
          } else {
            await options.xuiClient.bulkSetEnable(auth, [targetEmail], true);
          }
          options.database
            .prepare(
              "UPDATE traffic_account_bindings SET remote_enabled = ?, updated_at = ? WHERE id = ?",
            )
            .run(action.setEnabled ? 1 : 0, nowIso, b.id);
        }

        syncedLegs += 1;
      } catch (err) {
        errors.push(
          `${node.code}/${b.client_email}: ${err instanceof Error ? err.message.slice(0, 120) : "sync failed"}`,
        );
      }
    }
  }

  const verifiedDisabledLegs = Array.from(disableReadback.values()).filter((state) => state === "disabled").length;
  if (deferredCapWrite || errors.length > 0 || verifiedDisabledLegs < disableReadback.size ||
      [...enableReadback.values()].some((state) => state !== "enabled")) {
    options.database
      .prepare(
        "UPDATE traffic_accounts SET pending_remote_quota_sync = 1 WHERE id = ?",
      )
      .run(accountId);
  } else {
    options.database
      .prepare(
        "UPDATE traffic_accounts SET last_synced_ends_at = ?, pending_remote_quota_sync = 0 WHERE id = ?",
      )
      .run(expiry.effectiveEndsAt, accountId);
  }

  return { syncedLegs, verifiedDisabledLegs, physicalResetConfirmedLegs,
    disableReadback: Array.from(disableReadback, ([bindingId, state]) => ({ bindingId, state })),
    enableReadback: Array.from(enableReadback, ([bindingId, state]) => ({ bindingId, state })),
    deferred: deferredCapWrite, errors };
}

async function resolveValidatedBuyerDeliveryTarget(
  options: Pick<
    TrafficServiceRuntimeOptions,
    | "database"
    | "deliveryEncKeyring"
    | "monitorTargetCatalog"
    | "publicWebOrigin"
    | "allowLocalLoopback"
  >,
  serviceId: number | null,
  grantId: number | null,
  delivery: DeliverToBuyerInput,
  fallbackDisplayName: string,
): Promise<{
  readonly monitorTargetKey: string | null;
  readonly finalLabel: string;
}> {
  if (serviceId === null && grantId === null) {
    throw new TrafficControlDomainError(
      400,
      "service_or_grant_required_for_delivery",
    );
  }
  if (options.deliveryEncKeyring === null) {
    throw new TrafficControlDomainError(
      409,
      "delivery_encryption_not_configured",
      "delivery_payload_enc_keyring must be configured before writing Buyer Portal delivery items",
    );
  }
  if (
    options.allowLocalLoopback !== true &&
    !hasConfiguredHttpsPublicWebOrigin(options.publicWebOrigin)
  ) {
    throw new TrafficControlDomainError(
      409,
      "public_web_origin_not_configured",
      "PUBLIC_WEB_ORIGIN (https://...) must be configured before delivering subscriptions to Buyer Portal",
    );
  }

  if (serviceId !== null) {
    const svcCheck = queryFirst<{
      readonly id: number;
      readonly order_id: number;
    }>(
      options.database,
      `SELECT svc.id, pay.order_id
       FROM services svc
       JOIN payments pay ON pay.id = svc.payment_id
       WHERE svc.id = ?`,
      serviceId,
    );
    if (svcCheck === undefined) {
      throw new TrafficControlDomainError(404, "service_not_found");
    }
    const closed =
      options.database
        .prepare("SELECT order_id FROM wallet_order_closures WHERE order_id = ?")
        .all(svcCheck.order_id).length > 0 ||
      options.database
        .prepare("SELECT service_id FROM wallet_termination_cases WHERE service_id = ?")
        .all(serviceId).length > 0;
    if (closed) {
      throw new TrafficControlDomainError(409, "service_closed");
    }
  } else if (grantId !== null) {
    const grCheck = queryFirst<{
      readonly id: number;
      readonly status: "active" | "revoked";
    }>(
      options.database,
      "SELECT id, status FROM admin_grants WHERE id = ?",
      grantId,
    );
    if (grCheck === undefined) {
      throw new TrafficControlDomainError(404, "grant_not_found");
    }
    if (grCheck.status === "revoked") {
      throw new TrafficControlDomainError(409, "grant_revoked");
    }
  }

  let allowedTargets: ReadonlyMap<string, string> | null = null;
  if (
    options.monitorTargetCatalog !== undefined &&
    options.monitorTargetCatalog !== null
  ) {
    try {
      const list = await options.monitorTargetCatalog.list();
      allowedTargets = new Map(
        list
          .filter((item) => item.state === "active")
          .map((item) => [item.key, item.label] as const),
      );
    } catch {
      allowedTargets = null;
    }
  }

  const rawTargetKey = (delivery.monitorTargetKey ?? "").trim();
  const monitorTargetKey = rawTargetKey.length > 0 ? rawTargetKey : null;

  if (allowedTargets === null) {
    if (delivery.allowUnbound !== true) {
      throw new TrafficControlDomainError(503, "monitor_unavailable");
    }
    if (monitorTargetKey !== null) {
      throw new TrafficControlDomainError(400, "invalid_monitor_target");
    }
  } else {
    if (monitorTargetKey === null || !allowedTargets.has(monitorTargetKey)) {
      throw new TrafficControlDomainError(400, "invalid_monitor_target");
    }
  }

  const explicitLineLabel = (delivery.lineLabel ?? "").trim();
  const finalLabel =
    explicitLineLabel.length > 0
      ? explicitLineLabel
      : monitorTargetKey !== null && allowedTargets !== null
        ? allowedTargets.get(monitorTargetKey)!
        : fallbackDisplayName;

  return { monitorTargetKey, finalLabel };
}

export async function deliverTrafficAccountToBuyer(
  options: TrafficServiceRuntimeOptions,
  accountId: number,
  delivery: DeliverToBuyerInput,
  actor: { readonly adminUserId: number; readonly adminEmail: string },
): Promise<TrafficAccountView> {
  if (!delivery.enabled) {
    return getTrafficAccountOrThrow(options.database, accountId, options.now).view;
  }
  requireConfirmedAdminDelivery(options.database, accountId);
  const { row } = getTrafficAccountOrThrow(
    options.database,
    accountId,
    options.now,
  );
  const { monitorTargetKey, finalLabel } = await resolveValidatedBuyerDeliveryTarget(
    options,
    row.service_id,
    row.grant_id,
    delivery,
    row.display_name,
  );

  const now = resolveNow(options.now);
  const nowIso = now.toISOString();

  const buyerDeliveryKeyring =
    options.deliveryEncKeyring === undefined
      ? options.encKeyring
      : options.deliveryEncKeyring;
  if (buyerDeliveryKeyring === null) {
    throw new TrafficControlDomainError(
      409,
      "delivery_encryption_not_configured",
    );
  }

  // Ensure persistent encrypted aggregated subscription URL
  const tokenInfo = ensureOrRotateTrafficAccountSubToken(
    options.database,
    options.encKeyring,
    accountId,
    false,
    actor.adminUserId,
    options.now,
    options.publicWebOrigin,
  );
  const httpsOrigin = resolveCanonicalHttpsOrigin(options.publicWebOrigin);
  const subscriptionUrl = `${httpsOrigin}${tokenInfo.subPath}`;

  if (row.service_id !== null) {
    const svcRow = queryFirst<{
      readonly id: number;
      readonly status: "pending_open" | "open";
      readonly ends_at: string | null;
      readonly duration_id: string;
      readonly order_ref: string;
    }>(
      options.database,
      `SELECT svc.id, svc.status, svc.ends_at, ord.duration_id, ord.order_ref
       FROM services svc
       JOIN payments pay ON pay.id = svc.payment_id
       JOIN orders ord ON ord.id = pay.order_id
       WHERE svc.id = ?`,
      row.service_id,
    );
    if (svcRow === undefined) {
      throw new TrafficControlDomainError(404, "service_not_found");
    }
    const encrypted = encryptServiceDeliveryItem(
      {
        serviceId: svcRow.id,
        position: 1,
        item: {
          label: finalLabel,
          subscriptionUrl,
          monitorTargetKey,
        },
      },
      buyerDeliveryKeyring,
    );
    if (svcRow.status === "pending_open") {
      try {
        openService(options.database, {
          serviceId: svcRow.id,
          adminUserId: actor.adminUserId,
          adminEmail: actor.adminEmail,
          items: [encrypted],
          now: options.now,
        });
      } catch (err) {
        if (err instanceof PaymentDomainError) {
          throw new TrafficControlDomainError(
            err.statusCode as 400 | 403 | 404 | 409,
            err.code,
          );
        }
        throw err;
      }
    } else {
      // Already-open service: upsert position=1 unified subscription line & record audit log
      const upsertTx = options.database.transaction(() => {
        options.database
          .prepare(
            `INSERT INTO service_delivery_items (
               service_id, position, label, monitor_target_key,
               key_version, nonce, ciphertext, tag, created_at, updated_at
             ) VALUES (?, 1, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(service_id, position) DO UPDATE SET
               label = excluded.label,
               monitor_target_key = excluded.monitor_target_key,
               key_version = excluded.key_version,
               nonce = excluded.nonce,
               ciphertext = excluded.ciphertext,
               tag = excluded.tag,
               updated_at = excluded.updated_at`,
          )
          .run(
            svcRow.id,
            encrypted.label,
            encrypted.monitorTargetKey,
            encrypted.keyVersion,
            encrypted.nonce,
            encrypted.ciphertext,
            encrypted.tag,
            nowIso,
            nowIso,
          );
        options.database
          .prepare(
            "INSERT INTO audit_log (actor, action, target_ref, created_at) VALUES (?, 'admin.service.delivery_update', ?, ?)",
          )
          .run(actor.adminEmail, `service:${svcRow.id}#1`, nowIso);
      });
      upsertTx();
    }
    // Auto-populate services.ends_at by exact calendar months if openService left it NULL!
    if (svcRow.ends_at === null) {
      const months = inferDurationMonths(svcRow.duration_id);
      const computedEndsAt = addCalendarMonths(now, months).toISOString();
      options.database
        .prepare("UPDATE services SET ends_at = ?, updated_at = ? WHERE id = ?")
        .run(computedEndsAt, nowIso, svcRow.id);
      options.database
        .prepare(
          "INSERT INTO audit_log (actor, action, target_ref, created_at) VALUES (?, 'admin.service.update', ?, ?)",
        )
        .run(actor.adminEmail, `service:${svcRow.id}`, nowIso);
    }
  } else if (row.grant_id !== null) {
    const grantRow = queryFirst<{
      readonly id: number;
      readonly delivery_status: "pending_open" | "open";
      readonly ends_at: string | null;
      readonly duration_id: string | null;
      readonly months: number | null;
    }>(
      options.database,
      "SELECT id, delivery_status, ends_at, duration_id, months FROM admin_grants WHERE id = ?",
      row.grant_id,
    );
    if (grantRow === undefined) {
      throw new TrafficControlDomainError(404, "grant_not_found");
    }
    const encrypted = encryptGrantDeliveryItem(
      {
        grantId: grantRow.id,
        position: 1,
        item: { label: finalLabel, subscriptionUrl },
      },
      buyerDeliveryKeyring,
    );
    if (grantRow.delivery_status === "pending_open") {
      try {
        openGrantForAdmin(options.database, {
          grantId: grantRow.id,
          items: [{ ...encrypted, monitorTarget: monitorTargetKey }],
          adminEmail: actor.adminEmail,
          now: options.now,
        });
      } catch (err) {
        if (err instanceof PaymentDomainError) {
          throw new TrafficControlDomainError(
            err.statusCode as 400 | 403 | 404 | 409,
            err.code,
          );
        }
        throw err;
      }
    } else {
      const upsertGrantTx = options.database.transaction(() => {
        options.database
          .prepare(
            `INSERT INTO admin_grant_delivery_items (
               grant_id, position, label, key_version, nonce, ciphertext, tag,
               monitor_target, created_at, updated_at
             ) VALUES (?, 1, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(grant_id, position) DO UPDATE SET
               label = excluded.label,
               key_version = excluded.key_version,
               nonce = excluded.nonce,
               ciphertext = excluded.ciphertext,
               tag = excluded.tag,
               monitor_target = excluded.monitor_target,
               updated_at = excluded.updated_at`,
          )
          .run(
            grantRow.id,
            encrypted.label,
            encrypted.keyVersion,
            encrypted.nonce,
            encrypted.ciphertext,
            encrypted.tag,
            monitorTargetKey,
            nowIso,
            nowIso,
          );
        options.database
          .prepare(
            "INSERT INTO audit_log (actor, action, target_ref, created_at) VALUES (?, 'admin.grant.delivery_update', ?, ?)",
          )
          .run(actor.adminEmail, `grant:${grantRow.id}#1`, nowIso);
      });
      upsertGrantTx();
    }
    if (grantRow.ends_at === null) {
      const months = inferDurationMonths(grantRow.duration_id, grantRow.months);
      const computedEndsAt = addCalendarMonths(now, months).toISOString();
      options.database
        .prepare("UPDATE admin_grants SET ends_at = ?, updated_at = ? WHERE id = ?")
        .run(computedEndsAt, nowIso, grantRow.id);
    }
  }

  recordTrafficEvent(options.database, {
    accountId,
    eventType: "buyer_subscription_delivered",
    actorAdminId: actor.adminUserId,
    summary: `Delivered unified subscription to buyer portal (${finalLabel})`,
    details: { monitorTargetKey, label: finalLabel },
    createdAt: nowIso,
  });

  await reconcileAccountRemoteCaps(options, accountId, {
    forceSingleLegCapSync: true,
  });
  return getTrafficAccountOrThrow(options.database, accountId, options.now).view;
}

export async function updateTrafficAccount(
  options: TrafficServiceRuntimeOptions,
  accountId: number,
  patch: {
    readonly displayName?: string;
    readonly monthlyQuotaBytes?: number;
    readonly cycleDays?: number;
    readonly standaloneEndsAt?: string | null;
    readonly serviceId?: number | null;
    readonly grantId?: number | null;
    readonly isLiveProtected?: boolean;
    readonly autoEnforce?: boolean;
    readonly note?: string | null;
    readonly deliverToBuyer?: DeliverToBuyerInput;
  },
  adminUserId: number,
  adminEmail = "admin@local",
): Promise<TrafficAccountView> {
  const { row } = getTrafficAccountOrThrow(
    options.database,
    accountId,
    options.now,
  );
  const now = resolveNow(options.now);
  const nowIso = now.toISOString();

  const displayName =
    patch.displayName === undefined ? row.display_name : patch.displayName.trim();
  if (displayName.length === 0 || displayName.length > 120) {
    throw new TrafficControlDomainError(400, "invalid_display_name");
  }

  const monthlyQuotaBytes = patch.monthlyQuotaBytes ?? row.monthly_quota_bytes;
  if (!Number.isSafeInteger(monthlyQuotaBytes) || monthlyQuotaBytes < 0) {
    throw new TrafficControlDomainError(400, "invalid_monthly_quota");
  }

  const cycleDays = patch.cycleDays ?? row.cycle_days;
  if (!Number.isSafeInteger(cycleDays) || cycleDays < 0 || cycleDays > 366) {
    throw new TrafficControlDomainError(400, "invalid_cycle_days");
  }

  const serviceId =
    patch.serviceId !== undefined ? patch.serviceId : row.service_id;
  const grantId = patch.grantId !== undefined ? patch.grantId : row.grant_id;
  validateServiceOrGrantLink(options.database, serviceId, grantId, accountId);

  let standaloneEndsAt = row.standalone_ends_at;
  if (patch.standaloneEndsAt !== undefined) {
    if (patch.standaloneEndsAt === null || patch.standaloneEndsAt.trim() === "") {
      standaloneEndsAt = null;
    } else {
      const ms = Date.parse(patch.standaloneEndsAt);
      if (!Number.isFinite(ms)) {
        throw new TrafficControlDomainError(400, "invalid_ends_at");
      }
      standaloneEndsAt = new Date(ms).toISOString();
    }
  }

  const cycleResetAt =
    cycleDays === 0
      ? null
      : patch.cycleDays !== undefined && patch.cycleDays !== row.cycle_days
        ? new Date(Date.parse(row.cycle_started_at) + cycleDays * DAY_MS).toISOString()
        : row.cycle_reset_at;

  const isLiveProtected =
    patch.isLiveProtected === undefined
      ? row.is_live_protected
      : patch.isLiveProtected
        ? 1
        : 0;
  const autoEnforce =
    patch.autoEnforce === undefined
      ? row.auto_enforce
      : patch.autoEnforce
        ? 1
        : 0;
  const note =
    patch.note === undefined ? row.note : patch.note?.trim() || null;

  const userManuallyRenamed =
    patch.displayName !== undefined &&
    patch.displayName.trim() !== row.display_name.trim();
  const finalDisplayName =
    !userManuallyRenamed && standaloneEndsAt !== row.standalone_ends_at
      ? refreshLegacyExpiryDisplayName(displayName, standaloneEndsAt)
      : displayName;

  const quotaOrExpiryChanged =
    monthlyQuotaBytes !== row.monthly_quota_bytes ||
    standaloneEndsAt !== row.standalone_ends_at ||
    serviceId !== row.service_id ||
    grantId !== row.grant_id ||
    isLiveProtected !== row.is_live_protected ||
    autoEnforce !== row.auto_enforce;

  const tx = options.database.transaction(() => {
    options.database
      .prepare(
        `UPDATE traffic_accounts
         SET display_name = ?,
             service_id = ?,
             grant_id = ?,
             monthly_quota_bytes = ?,
             cycle_days = ?,
             cycle_reset_at = ?,
             standalone_ends_at = ?,
             is_live_protected = ?,
             auto_enforce = ?,
             note = ?,
             updated_at = ?
         WHERE id = ?`,
      )
      .run(
        finalDisplayName,
        serviceId,
        grantId,
        monthlyQuotaBytes,
        cycleDays,
        cycleResetAt,
        standaloneEndsAt,
        isLiveProtected,
        autoEnforce,
        note,
        nowIso,
        accountId,
      );
    recordTrafficEvent(options.database, {
      accountId,
      eventType: "account_updated",
      actorAdminId: adminUserId,
      summary: `Updated account ${row.account_key} (quota=${monthlyQuotaBytes}, autoEnforce=${autoEnforce === 1})`,
      details: {
        monthlyQuotaBytes,
        cycleDays,
        serviceId,
        grantId,
        isLiveProtected: isLiveProtected === 1,
        autoEnforce: autoEnforce === 1,
      },
      createdAt: nowIso,
    });
  });
  tx();

  if (patch.deliverToBuyer?.enabled === true) {
    await deliverTrafficAccountToBuyer(options, accountId, patch.deliverToBuyer, {
      adminUserId,
      adminEmail,
    });
  }

  const refreshed = getTrafficAccountOrThrow(
    options.database,
    accountId,
    options.now,
  );
  const effectiveEndsMs =
    refreshed.view.effectiveEndsAt !== null
      ? Date.parse(refreshed.view.effectiveEndsAt)
      : null;
  const notExpired = effectiveEndsMs === null || effectiveEndsMs > now.getTime();
  const underQuota =
    refreshed.view.totalQuotaBytes === 0 ||
    refreshed.view.cycleUsed2xBytes < refreshed.view.totalQuotaBytes;
  const shouldRestoreActive =
    notExpired &&
    underQuota &&
    (row.status === "disabled_quota" ||
      row.status === "disabled_expired" ||
      row.status === "pending_offair_disable");

  if (quotaOrExpiryChanged || shouldRestoreActive) {
    await reconcileAccountRemoteCaps(options, accountId, {
      setEnabled: shouldRestoreActive ? true : undefined,
      forceSingleLegCapSync: isLiveProtected === 0,
    });
  }

  if (shouldRestoreActive) {
    options.database
      .prepare(
        `UPDATE traffic_accounts
         SET status = 'active', pending_disable_reason = NULL, updated_at = ?
         WHERE id = ?`,
      )
      .run(nowIso, accountId);
  }

  return getTrafficAccountOrThrow(options.database, accountId, options.now).view;
}

export async function addTrafficAccountTopup(
  options: Pick<
    TrafficServiceRuntimeOptions,
    "database" | "encKeyring" | "xuiClient" | "now"
  >,
  accountId: number,
  addBytes2x: number,
  adminUserId: number,
): Promise<TrafficAccountView> {
  if (!Number.isSafeInteger(addBytes2x) || addBytes2x <= 0) {
    throw new TrafficControlDomainError(400, "invalid_topup_bytes");
  }
  const { row } = getTrafficAccountOrThrow(
    options.database,
    accountId,
    options.now,
  );
  const now = resolveNow(options.now);
  const nowIso = now.toISOString();
  const newExtra = row.extra_quota_bytes + addBytes2x;
  const newTotal = row.monthly_quota_bytes + newExtra;
  const expiry = computeEffectiveExpiry(row);
  const notExpired =
    expiry.effectiveEndsAt === null ||
    Date.parse(expiry.effectiveEndsAt) > now.getTime();
  const shouldRestoreActive =
    notExpired &&
    newTotal > row.cycle_used_2x_bytes &&
    (row.status === "disabled_quota" ||
      (row.status === "pending_offair_disable" &&
        row.pending_disable_reason === "quota"));

  options.database
    .prepare(
      `UPDATE traffic_accounts
       SET extra_quota_bytes = ?,
           status = ?,
           pending_disable_reason = ?,
           alert_100_cycle = NULL,
           updated_at = ?
       WHERE id = ?`,
    )
    .run(
      newExtra,
      shouldRestoreActive ? "active" : row.status,
      shouldRestoreActive ? null : row.pending_disable_reason,
      nowIso,
      accountId,
    );

  const syncResult = await reconcileAccountRemoteCaps(options, accountId, {
    setEnabled: shouldRestoreActive ? true : undefined,
    forceSingleLegCapSync: row.is_live_protected === 0,
  });

  recordTrafficEvent(options.database, {
    accountId,
    eventType: "quota_topup",
    actorAdminId: adminUserId,
    summary: `Added +${Math.round((addBytes2x / GiB) * 10) / 10} GiB (2X) top-up to ${row.account_key}`,
    details: {
      addBytes2x,
      newExtraQuotaBytes: newExtra,
      restoredActive: shouldRestoreActive,
      syncedLegs: syncResult.syncedLegs,
      deferred: syncResult.deferred,
      syncErrors: syncResult.errors,
    },
    createdAt: nowIso,
  });

  return getTrafficAccountOrThrow(options.database, accountId, options.now).view;
}

export async function extendTrafficAccountExpiry(
  options: Pick<
    TrafficServiceRuntimeOptions,
    "database" | "encKeyring" | "xuiClient" | "now"
  >,
  accountId: number,
  addDays: number,
  adminUserId: number,
  extendOptions: { readonly resetCycle?: boolean } = {},
): Promise<TrafficAccountView> {
  if (!Number.isSafeInteger(addDays) || addDays < 1 || addDays > 1095) {
    throw new TrafficControlDomainError(400, "invalid_extend_days");
  }
  const { row, bindings } = getTrafficAccountOrThrow(
    options.database,
    accountId,
    options.now,
  );
  const resetCycle = extendOptions.resetCycle === true;
  if (
    resetCycle &&
    bindings.some((b) => b.current_up_kbps >= LIVE_ACTIVE_UP_KBPS)
  ) {
    throw new TrafficControlDomainError(
      409,
      "reset_blocked_while_streaming",
      "Account is actively live-streaming; uncheck traffic reset or wait until off-air",
    );
  }
  const now = resolveNow(options.now);
  const nowMs = now.getTime();
  const nowIso = now.toISOString();
  const expiry = computeEffectiveExpiry(row);

  const currentBaseMs =
    expiry.effectiveEndsAt !== null && Number.isFinite(Date.parse(expiry.effectiveEndsAt))
      ? Math.max(nowMs, Date.parse(expiry.effectiveEndsAt))
      : nowMs;
  const newEndsAtMs = currentBaseMs + addDays * DAY_MS;
  const newEndsAtIso = new Date(newEndsAtMs).toISOString();
  const nextDisplayName = refreshLegacyExpiryDisplayName(
    row.display_name,
    newEndsAtIso,
  );

  const effectiveExtra = resetCycle ? 0 : row.extra_quota_bytes;
  const effectiveUsed = resetCycle ? 0 : row.cycle_used_2x_bytes;
  const totalQuota = row.monthly_quota_bytes + effectiveExtra;
  const underQuota = totalQuota === 0 || effectiveUsed < totalQuota;
  const shouldRestoreActive =
    underQuota &&
    (row.status === "disabled_expired" ||
      (resetCycle && row.status === "disabled_quota") ||
      (row.status === "pending_offair_disable" &&
        (row.pending_disable_reason === "expired" ||
          (resetCycle && row.pending_disable_reason === "quota"))));

  const nextCycleResetAt =
    resetCycle && row.cycle_days > 0
      ? new Date(nowMs + row.cycle_days * DAY_MS).toISOString()
      : row.cycle_reset_at;

  const tx = options.database.transaction(() => {
    if (row.service_id !== null) {
      options.database
        .prepare("UPDATE services SET ends_at = ?, updated_at = ? WHERE id = ?")
        .run(newEndsAtIso, nowIso, row.service_id);
    } else if (row.grant_id !== null) {
      options.database
        .prepare("UPDATE admin_grants SET ends_at = ?, updated_at = ? WHERE id = ?")
        .run(newEndsAtIso, nowIso, row.grant_id);
    } else {
      options.database
        .prepare(
          "UPDATE traffic_accounts SET standalone_ends_at = ? WHERE id = ?",
        )
        .run(newEndsAtIso, accountId);
    }

    if (resetCycle) {
      options.database
        .prepare(
          `UPDATE traffic_accounts
           SET display_name = ?,
               cycle_used_2x_bytes = 0,
               extra_quota_bytes = 0,
               cycle_started_at = ?,
               cycle_reset_at = ?,
               alert_85_cycle = NULL,
               alert_95_cycle = NULL,
               alert_100_cycle = NULL,
               alert_expiry_target = NULL,
               status = ?,
               pending_disable_reason = ?,
               updated_at = ?
           WHERE id = ?`,
        )
        .run(
          nextDisplayName,
          nowIso,
          nextCycleResetAt,
          shouldRestoreActive ? "active" : row.status,
          shouldRestoreActive ? null : row.pending_disable_reason,
          nowIso,
          accountId,
        );
    } else {
      options.database
        .prepare(
          `UPDATE traffic_accounts
           SET display_name = ?,
               status = ?,
               pending_disable_reason = ?,
               alert_expiry_target = NULL,
               updated_at = ?
           WHERE id = ?`,
        )
        .run(
          nextDisplayName,
          shouldRestoreActive ? "active" : row.status,
          shouldRestoreActive ? null : row.pending_disable_reason,
          nowIso,
          accountId,
        );
    }
  });
  tx();

  const syncResult = await reconcileAccountRemoteCaps(options, accountId, {
    ...(resetCycle ? { resetTraffic: true } : {}),
    setEnabled: shouldRestoreActive ? true : undefined,
    forceSingleLegCapSync: row.is_live_protected === 0,
  });

  recordTrafficEvent(options.database, {
    accountId,
    eventType: "expiry_extended",
    actorAdminId: adminUserId,
    summary: `Extended ${row.account_key} expiry by +${addDays} days to ${newEndsAtIso.slice(0, 10)} (${expiry.expirySource}${resetCycle ? ", cycle reset" : ""})`,
    details: {
      addDays,
      newEndsAt: newEndsAtIso,
      expirySource: expiry.expirySource,
      resetCycle,
      restoredActive: shouldRestoreActive,
      syncedLegs: syncResult.syncedLegs,
      deferred: syncResult.deferred,
      syncErrors: syncResult.errors,
    },
    createdAt: nowIso,
  });

  return getTrafficAccountOrThrow(options.database, accountId, options.now).view;
}

export async function resetTrafficAccountCycle(
  options: Pick<
    TrafficServiceRuntimeOptions,
    "database" | "encKeyring" | "xuiClient" | "now"
  >,
  accountId: number,
  adminUserId: number,
): Promise<TrafficAccountView> {
  if (byRouterAccount(options.database, accountId)) {
    throw new TrafficControlDomainError(409, "router_slot_managed_operation_required");
  }
  const { row } = getTrafficAccountOrThrow(
    options.database,
    accountId,
    options.now,
  );
  const now = resolveNow(options.now);
  const nowIso = now.toISOString();
  const expiry = computeEffectiveExpiry(row);
  const notExpired =
    expiry.effectiveEndsAt === null ||
    Date.parse(expiry.effectiveEndsAt) > now.getTime();
  const shouldRestoreActive =
    notExpired &&
    (row.status === "disabled_quota" ||
      (row.status === "pending_offair_disable" &&
        row.pending_disable_reason === "quota"));

  const nextResetAt =
    row.cycle_days > 0
      ? new Date(now.getTime() + row.cycle_days * DAY_MS).toISOString()
      : null;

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
      nowIso,
      nextResetAt,
      shouldRestoreActive ? "active" : row.status,
      shouldRestoreActive ? null : row.pending_disable_reason,
      nowIso,
      accountId,
    );

  const syncResult = await reconcileAccountRemoteCaps(options, accountId, {
    resetTraffic: true,
    setEnabled: shouldRestoreActive ? true : undefined,
    forceSingleLegCapSync: row.is_live_protected === 0,
  });

  recordTrafficEvent(options.database, {
    accountId,
    eventType: "cycle_reset_manual",
    actorAdminId: adminUserId,
    summary: `Reset current billing cycle usage for ${row.account_key}`,
    details: {
      previousUsed2xBytes: row.cycle_used_2x_bytes,
      restoredActive: shouldRestoreActive,
      syncedLegs: syncResult.syncedLegs,
      deferred: syncResult.deferred,
      syncErrors: syncResult.errors,
    },
    createdAt: nowIso,
  });

  return getTrafficAccountOrThrow(options.database, accountId, options.now).view;
}

export async function setTrafficAccountManualEnable(
  options: Pick<
    TrafficServiceRuntimeOptions,
    "database" | "encKeyring" | "xuiClient" | "now"
  >,
  accountId: number,
  enable: boolean,
  adminUserId: number,
): Promise<TrafficAccountView> {
  if (byRouterAccount(options.database, accountId)) {
    throw new TrafficControlDomainError(409, "router_slot_managed_operation_required");
  }
  if (enable && automaticDisableInFlight.get(options.database)?.has(accountId)) {
    throw new TrafficControlDomainError(409, "shutdown_confirmation_pending");
  }
  const { row, bindings } = getTrafficAccountOrThrow(
    options.database,
    accountId,
    options.now,
  );
  assertNotProtectedProbe({ accountKey: row.account_key });
  for (const b of bindings) {
    assertNotProtectedProbe({
      inboundPort: b.inbound_port,
      inboundRemark: b.inbound_remark,
      clientComment: b.client_comment,
      clientEmail: b.client_email,
    });
  }

  if (enable) return confirmTrafficAccountEnable(options, accountId, "manual", adminUserId);
  recordTrafficEvent(options.database, {
    accountId, eventType: "manual_disable_unconfirmed", actorAdminId: adminUserId,
    summary: "Manual disable requested",
    createdAt: resolveNow(options.now).toISOString(),
  });
  const activation = enableInFlight.get(options.database)?.get(accountId);
  if (activation) {
    activation.cancel();
    await activation.finished;
  }

  const now = resolveNow(options.now);
  const nowIso = now.toISOString();

  const syncResult = await reconcileAccountRemoteCaps(options, accountId, {
    setEnabled: false,
  });
  if (syncResult.verifiedDisabledLegs < bindings.length) {
    recordTrafficEvent(options.database, {
      accountId, eventType: "manual_disable_unconfirmed", actorAdminId: adminUserId,
      summary: "Manual disable awaiting verified relay readback",
      details: { bindings: syncResult.disableReadback, expectedLegs: bindings.length },
      createdAt: nowIso,
    });
    throw new TrafficControlDomainError(502, "remote_sync_failed", "Disable not confirmed on all relay bindings");
  }
  if (syncResult.syncedLegs === 0 && bindings.length > 0) {
    throw new TrafficControlDomainError(
      502,
      "remote_sync_failed",
      syncResult.errors.join("; ") || "Failed to toggle client on relay node",
    );
  }

  const nextStatus: TrafficAccountStatus = "disabled_manual";
  const tx = options.database.transaction(() => {
    options.database
      .prepare(
        `UPDATE traffic_accounts
         SET status = ?, pending_disable_reason = NULL, updated_at = ?
         WHERE id = ?`,
      )
      .run(nextStatus, nowIso, accountId);
    recordTrafficEvent(options.database, {
      accountId,
      eventType: "manual_disable",
      actorAdminId: adminUserId,
      summary: `Hot-disabled ${row.account_key} (0 Xray restart)`,
      details: {
        syncedLegs: syncResult.syncedLegs,
        syncErrors: syncResult.errors,
      },
      createdAt: nowIso,
    });
  });
  tx();

  return getTrafficAccountOrThrow(options.database, accountId, options.now).view;
}

function requireConfirmedAdminDelivery(database: DatabaseConnection, accountId: number): void {
  const state = readAccountMeterIssues(database, accountId);
  if (state.enableConfirmationPending) throw new TrafficControlDomainError(409, "enable_confirmation_pending");
  if (state.disableConfirmationPending) {
    throw new TrafficControlDomainError(409, "shutdown_confirmation_pending");
  }
}

function hasDeliverableMobileBinding(database: DatabaseConnection, accountId: number): boolean {
  const mobileBinding = queryFirst<{ readonly id: number }>(
    database,
    `SELECT b.id FROM traffic_account_bindings b JOIN traffic_accounts a ON a.id = b.account_id
     WHERE b.account_id = ? AND a.status IN ('active', 'pending_offair_disable')
       AND b.exclude_from_sub = 0 AND b.remote_enabled = 1
       AND b.route_status <> 'blackhole_blocked'
       AND (b.route_status <> 'pending_idle_apply' OR b.exit_group_key IS NOT NULL)
     LIMIT 1`,
    accountId,
  );
  return mobileBinding !== undefined;
}

export function ensureOrRotateTrafficAccountSubToken(
  database: DatabaseConnection,
  encKeyring: TokenHmacKeyring,
  accountId: number,
  rotate: boolean,
  adminUserId: number,
  now?: () => Date,
  publicWebOrigin?: string,
): { readonly rawToken: string; readonly subPath: string; readonly rotated: boolean } {
  const acct = queryFirst<{
    readonly id: number;
    readonly account_key: string;
    readonly service_id: number | null;
    readonly grant_id: number | null;
    readonly sub_token_hash: string | null;
    readonly sub_token_key_version: number | null;
    readonly sub_token_nonce: Buffer | null;
    readonly sub_token_ciphertext: Buffer | null;
    readonly sub_token_tag: Buffer | null;
  }>(
    database,
    `SELECT id, account_key, service_id, grant_id, sub_token_hash,
            sub_token_key_version, sub_token_nonce, sub_token_ciphertext, sub_token_tag
     FROM traffic_accounts WHERE id = ?`,
    accountId,
  );
  if (acct === undefined) {
    throw new TrafficControlDomainError(404, "account_not_found");
  }

  requireConfirmedAdminDelivery(database, accountId);
  if (!hasDeliverableMobileBinding(database, accountId)) {
    throw new TrafficControlDomainError(409, "mobile_subscription_unavailable");
  }

  if (
    !rotate &&
    acct.sub_token_hash !== null &&
    acct.sub_token_key_version !== null &&
    acct.sub_token_nonce !== null &&
    acct.sub_token_ciphertext !== null &&
    acct.sub_token_tag !== null
  ) {
    try {
      const existingToken = decryptTrafficSecret(
        {
          keyVersion: acct.sub_token_key_version,
          nonce: acct.sub_token_nonce,
          ciphertext: acct.sub_token_ciphertext,
          tag: acct.sub_token_tag,
        },
        "traffic_sub_token",
        String(accountId),
        encKeyring,
      );
      return {
        rawToken: existingToken,
        subPath: `/api/sub/traffic/${existingToken}`,
        rotated: false,
      };
    } catch {
      // Fall through to issue a fresh encrypted token if decryption fails
    }
  }

  const rawToken = generateSubscriptionToken();
  const subPath = `/api/sub/traffic/${rawToken}`;
  const tokenHash = hashSubscriptionToken(rawToken);
  const enc = encryptTrafficSecret(
    rawToken,
    "traffic_sub_token",
    String(accountId),
    encKeyring,
  );
  const nowIso = resolveNow(now).toISOString();
  const httpsOrigin = resolveCanonicalHttpsOrigin(publicWebOrigin);
  const rotatedSubscriptionUrl = `${httpsOrigin}${subPath}`;

  const tx = database.transaction(() => {
    database
      .prepare(
        `UPDATE traffic_accounts
         SET sub_token_hash = ?,
             sub_token_key_version = ?,
             sub_token_nonce = ?,
             sub_token_ciphertext = ?,
             sub_token_tag = ?,
             updated_at = ?
         WHERE id = ?`,
      )
      .run(
        tokenHash,
        enc.keyVersion,
        enc.nonce,
        enc.ciphertext,
        enc.tag,
        nowIso,
        accountId,
      );

    // If rotating an already-delivered unified subscription, keep buyer portal position=1 encrypted URL in sync!
    if (rotate && acct.sub_token_hash !== null) {
      if (acct.service_id !== null) {
        const existingItem = queryFirst<{
          readonly label: string;
          readonly monitor_target_key: string | null;
        }>(
          database,
          "SELECT label, monitor_target_key FROM service_delivery_items WHERE service_id = ? AND position = 1",
          acct.service_id,
        );
        if (existingItem !== undefined) {
          const reencrypted = encryptServiceDeliveryItem(
            {
              serviceId: acct.service_id,
              position: 1,
              item: {
                label: existingItem.label,
                subscriptionUrl: rotatedSubscriptionUrl,
                monitorTargetKey: existingItem.monitor_target_key,
              },
            },
            encKeyring,
          );
          database
            .prepare(
              `UPDATE service_delivery_items
               SET key_version = ?, nonce = ?, ciphertext = ?, tag = ?, updated_at = ?
               WHERE service_id = ? AND position = 1`,
            )
            .run(
              reencrypted.keyVersion,
              reencrypted.nonce,
              reencrypted.ciphertext,
              reencrypted.tag,
              nowIso,
              acct.service_id,
            );
        }
      } else if (acct.grant_id !== null) {
        const existingGrantItem = queryFirst<{ readonly label: string }>(
          database,
          "SELECT label FROM admin_grant_delivery_items WHERE grant_id = ? AND position = 1",
          acct.grant_id,
        );
        if (existingGrantItem !== undefined) {
          const reencrypted = encryptGrantDeliveryItem(
            {
              grantId: acct.grant_id,
              position: 1,
              item: {
                label: existingGrantItem.label,
                subscriptionUrl: rotatedSubscriptionUrl,
              },
            },
            encKeyring,
          );
          database
            .prepare(
              `UPDATE admin_grant_delivery_items
               SET key_version = ?, nonce = ?, ciphertext = ?, tag = ?, updated_at = ?
               WHERE grant_id = ? AND position = 1`,
            )
            .run(
              reencrypted.keyVersion,
              reencrypted.nonce,
              reencrypted.ciphertext,
              reencrypted.tag,
              nowIso,
              acct.grant_id,
            );
        }
      }
    }

    recordTrafficEvent(database, {
      accountId,
      eventType: rotate && acct.sub_token_hash !== null ? "sub_token_rotated" : "sub_token_created",
      actorAdminId: adminUserId,
      summary: `${rotate && acct.sub_token_hash !== null ? "Rotated (revoked old)" : "Issued persistent"} unified subscription token for ${acct.account_key}`,
      createdAt: nowIso,
    });
  });
  tx();

  return {
    rawToken,
    subPath,
    rotated: true,
  };
}

export function rotateTrafficAccountSubToken(
  database: DatabaseConnection,
  encKeyring: TokenHmacKeyring,
  accountId: number,
  adminUserId: number,
  now?: () => Date,
): { readonly rawToken: string; readonly subPath: string; readonly rotated: boolean } {
  return ensureOrRotateTrafficAccountSubToken(
    database,
    encKeyring,
    accountId,
    true,
    adminUserId,
    now,
  );
}

export function resolveTrafficSubscriptionUsageFromDb(
  database: DatabaseConnection,
  rawToken: string,
): {
  readonly upload: number;
  readonly download: number;
  readonly total: number;
  readonly expire: number | null;
} | null {
  if (!/^[A-Za-z0-9_-]{24,64}$/.test(rawToken)) {
    return null;
  }
  const tokenHash = hashSubscriptionToken(rawToken);
  const row = queryFirst<JoinedAccountRow>(
    database,
    `${JOINED_ACCOUNTS_QUERY} WHERE ta.sub_token_hash = ?`,
    tokenHash,
  );
  if (row === undefined) {
    return null;
  }
  const bindings = database
    .prepare(
      `SELECT b.last_raw_up, b.last_raw_down, n.billing_multiplier
       FROM traffic_account_bindings b
       JOIN xui_nodes n ON n.id = b.node_id
       WHERE b.account_id = ?`,
    )
    .all(row.id) as Array<{
    readonly last_raw_up: number;
    readonly last_raw_down: number;
    readonly billing_multiplier: 1 | 2;
  }>;

  const expiry = computeEffectiveExpiry(row);
  const expireUnixSec =
    expiry.effectiveEndsAt !== null && Number.isFinite(Date.parse(expiry.effectiveEndsAt))
      ? Math.max(1, Math.floor(Date.parse(expiry.effectiveEndsAt) / 1000))
      : null;
  const totalQuota = row.monthly_quota_bytes + row.extra_quota_bytes;

  let sumRawUp = 0;
  let sumRawDown = 0;
  for (const b of bindings) {
    sumRawUp += b.last_raw_up * b.billing_multiplier;
    sumRawDown += b.last_raw_down * b.billing_multiplier;
  }
  const sumRawTotal = sumRawUp + sumRawDown;
  const upload2x =
    sumRawTotal > 0
      ? Math.round((row.cycle_used_2x_bytes * sumRawUp) / sumRawTotal)
      : Math.floor(row.cycle_used_2x_bytes / 2);
  const download2x = Math.max(0, row.cycle_used_2x_bytes - upload2x);

  return {
    upload: upload2x,
    download: download2x,
    total: totalQuota,
    expire: expireUnixSec,
  };
}

export async function resolveAggregatedTrafficSubscription(
  options: Pick<
    TrafficServiceRuntimeOptions,
    "database" | "encKeyring" | "xuiClient" | "now"
  >,
  rawToken: string,
): Promise<{
  readonly userinfoHeader: string;
  readonly bodyBase64: string;
  readonly links: readonly string[];
  readonly accountKey: string;
  readonly displayName: string;
} | null> {
  const usage = resolveTrafficSubscriptionUsageFromDb(options.database, rawToken);
  if (usage === null) {
    return null;
  }
  const tokenHash = hashSubscriptionToken(rawToken);
  const row = queryFirst<JoinedAccountRow>(
    options.database,
    `${JOINED_ACCOUNTS_QUERY} WHERE ta.sub_token_hash = ?`,
    tokenHash,
  )!;

  const bindings = options.database
    .prepare(
      `SELECT b.*, n.code AS node_code, n.label AS node_label, n.region AS node_region, n.relay_domain AS node_domain, n.relay_ip AS node_ip, n.public_host AS node_public_host, n.billing_multiplier
       FROM traffic_account_bindings b
       JOIN xui_nodes n ON n.id = b.node_id
       WHERE b.account_id = ?
       ORDER BY b.id ASC`,
    )
    .all(row.id) as JoinedBindingRow[];

  const userinfoHeader = [
    `upload=${usage.upload}`,
    `download=${usage.download}`,
    `total=${usage.total}`,
    `expire=${usage.expire ?? 0}`,
  ].join("; ");

  const allLinks: string[] = [];
  let eligibleBindingCount = 0;
  let upstreamFailedWithoutFallbackCount = 0;

  if (
    row.status === "active" ||
    row.status === "pending_offair_disable"
  ) {
    const byNode = new Map<number, JoinedBindingRow[]>();
    for (const b of bindings) {
      // Keep an already applied route during off-air deferral, but withhold a new route
      // until its first application. This also protects already-issued subscription URLs.
      if (b.route_status === "pending_idle_apply" && b.exit_group_key === null) continue;
      if (b.remote_enabled === 0 || b.route_status === "blackhole_blocked") continue;
      if (b.exclude_from_sub === 1) continue;
      const list = byNode.get(b.node_id) ?? [];
      list.push(b);
      byNode.set(b.node_id, list);
    }

    const nowMs = resolveNow(options.now).getTime();
    const cacheMap = getBindingShareLinksCacheMap(options.database);

    for (const [nodeId, nodeBindings] of byNode) {
      const node = queryFirst<XuiNodeRow>(
        options.database,
        "SELECT * FROM xui_nodes WHERE id = ?",
        nodeId,
      );
      if (node === undefined || node.is_enabled === 0) continue;

      const fallbackHost =
        node.relay_domain ?? node.relay_ip ?? node.public_host ?? null;
      let auth: XuiNodeAuth | null = null;
      let authDecryptFailed = false;

      for (const b of nodeBindings) {
        eligibleBindingCount += 1;
        const fingerprint = `${b.node_id}|${b.inbound_id}|${b.client_uuid}|${b.client_email}|${fallbackHost ?? ""}`;
        const cached = cacheMap.get(b.id);
        const cacheAgeMs =
          cached !== undefined && cached.fingerprint === fingerprint
            ? nowMs - cached.fetchedAtMs
            : Number.POSITIVE_INFINITY;

        // 30s fresh TTL: strictly read-only, shields 3x-ui panels from subscription refresh storms
        if (
          cached !== undefined &&
          cacheAgeMs >= 0 &&
          cacheAgeMs < SUB_LINK_CACHE_FRESH_TTL_MS
        ) {
          for (const link of cached.links) {
            if (!allLinks.includes(link)) {
              allLinks.push(link);
            }
          }
          continue;
        }

        if (auth === null && !authDecryptFailed) {
          try {
            auth = decryptNodeAuth(node, options.encKeyring);
          } catch {
            authDecryptFailed = true;
          }
        }

        if (auth === null) {
          if (
            cached !== undefined &&
            cacheAgeMs >= 0 &&
            cacheAgeMs <= SUB_LINK_CACHE_MAX_STALE_MS
          ) {
            for (const link of cached.links) {
              if (!allLinks.includes(link)) {
                allLinks.push(link);
              }
            }
          } else {
            upstreamFailedWithoutFallbackCount += 1;
          }
          continue;
        }

        try {
          const links = await options.xuiClient.fetchClientSubLinks(auth, {
            clientEmail: b.client_email,
            subId: b.sub_id,
            filterClientUuid: b.client_uuid,
            filterInboundId: b.inbound_id,
            fallbackHost,
          });
          if (links.length > 0) {
            cacheMap.set(b.id, {
              nodeId: b.node_id,
              fingerprint,
              links: [...links],
              fetchedAtMs: nowMs,
            });
            for (const link of links) {
              if (!allLinks.includes(link)) {
                allLinks.push(link);
              }
            }
          } else {
            cacheMap.delete(b.id);
          }
        } catch {
          // Transient 3x-ui management panel hiccup: fall back to Last-Known-Good links so active customers never get wiped!
          if (
            cached !== undefined &&
            cacheAgeMs >= 0 &&
            cacheAgeMs <= SUB_LINK_CACHE_MAX_STALE_MS
          ) {
            for (const link of cached.links) {
              if (!allLinks.includes(link)) {
                allLinks.push(link);
              }
            }
          } else {
            upstreamFailedWithoutFallbackCount += 1;
          }
        }
      }
    }
  }

  // If the account is active and has eligible client lines, but ALL upstream panels timed out with no Last-Known-Good cache,
  // throw 503 so Clash / Shadowrocket keep the customer's existing working local profile instead of overwriting with 0 nodes!
  if (
    eligibleBindingCount > 0 &&
    allLinks.length === 0 &&
    upstreamFailedWithoutFallbackCount > 0
  ) {
    throw new TrafficControlDomainError(
      503,
      "subscription_upstream_unavailable",
      "Relay panel temporarily unreachable; preserving existing client subscription",
    );
  }

  const bodyBase64 = Buffer.from(allLinks.join("\n"), "utf8").toString("base64");
  return {
    userinfoHeader,
    bodyBase64,
    links: allLinks,
    accountKey: row.account_key,
    displayName: row.display_name,
  };
}

export interface NodeProvisioningInboundOption {
  readonly id: number;
  readonly port: number;
  readonly protocol: string;
  readonly remark: string;
  readonly tag?: string;
  readonly security?: string;
  readonly defaultFlow: string;
  readonly requiresRoutingConfirm: boolean;
  readonly clientCount: number;
}

export interface NodeProvisioningUnboundClientOption {
  readonly inboundId: number;
  readonly inboundPort: number;
  readonly inboundProtocol: string;
  readonly inboundRemark: string;
  readonly clientUuid: string;
  readonly clientEmail: string;
  readonly comment: string;
  readonly currentUsed2xBytes: number;
  readonly exitGroupKey: string | null;
  readonly exitLabel: string | null;
  readonly outboundTag: string | null;
  readonly routeStatus: XuiClientRouteStatus;
  readonly isWgCarrierOnly: boolean;
}

export function getXuiNodePanelUrl(
  database: DatabaseConnection,
  encKeyring: TokenHmacKeyring,
  nodeId: number,
): { readonly panelUrl: string } {
  const row = queryFirst<XuiNodeRow>(
    database,
    "SELECT * FROM xui_nodes WHERE id = ?",
    nodeId,
  );
  if (row === undefined) {
    throw new TrafficControlDomainError(404, "node_not_found");
  }
  const auth = decryptNodeAuth(row, encKeyring);
  return { panelUrl: auth.baseUrl };
}

export async function listXuiNodeProvisioningOptions(
  options: Pick<
    TrafficServiceRuntimeOptions,
    "database" | "encKeyring" | "xuiClient" | "now"
  >,
  nodeId: number,
): Promise<{
  readonly inbounds: readonly NodeProvisioningInboundOption[];
  readonly unboundClients: readonly NodeProvisioningUnboundClientOption[];
  readonly exitGroups: readonly XuiNodeExitSummaryView[];
  readonly hasActiveStream: boolean;
  readonly activeStreamSummary: string | null;
}> {
  const node = queryFirst<XuiNodeRow>(
    options.database,
    "SELECT * FROM xui_nodes WHERE id = ?",
    nodeId,
  );
  if (node === undefined) {
    throw new TrafficControlDomainError(404, "node_not_found");
  }
  const boundRows = options.database
    .prepare(
      "SELECT client_email, client_uuid FROM traffic_account_bindings WHERE node_id = ?",
    )
    .all(nodeId) as Array<{
    readonly client_email: string;
    readonly client_uuid: string;
  }>;
  const boundEmails = new Set(
    boundRows.map((r) => r.client_email.toLowerCase()),
  );
  const boundUuids = new Set(
    boundRows.map((r) => r.client_uuid.toLowerCase()),
  );

  const auth = decryptNodeAuth(node, options.encKeyring);
  let remoteInbounds: readonly XuiInboundSummary[];
  try {
    remoteInbounds = await options.xuiClient.listInbounds(auth);
  } catch (err) {
    throw new TrafficControlDomainError(
      502,
      "remote_sync_failed",
      err instanceof Error ? err.message : "Failed to query 3x-ui inbounds",
    );
  }

  let parsedTopology: XuiParsedResidentialTopology | null = null;
  if (options.xuiClient.getXrayTemplate !== undefined) {
    try {
      const snap = await options.xuiClient.getXrayTemplate(auth);
      if (snap !== null) {
        parsedTopology = parseXrayResidentialTopology(snap.xraySettingJson);
        setCachedNodeExitGroups(options.database, nodeId, parsedTopology.exitGroups);
      }
    } catch {
      parsedTopology = null;
    }
  }

  const notesMap = readExitNotesMap(options.database);
  const inbounds: NodeProvisioningInboundOption[] = [];
  const unboundClients: NodeProvisioningUnboundClientOption[] = [];

  for (const inb of remoteInbounds) {
    if (!inb.enabled) continue;
    if (
      isProtectedProbeIdentifier({
        inboundPort: inb.port,
        inboundRemark: inb.remark,
      })
    ) {
      continue;
    }
    inbounds.push({
      id: inb.id,
      port: inb.port,
      protocol: inb.protocol,
      remark: inb.remark,
      ...(inb.tag !== undefined ? { tag: inb.tag } : {}),
      ...(inb.security !== undefined ? { security: inb.security } : {}),
      defaultFlow: inb.defaultFlow,
      requiresRoutingConfirm: inb.requiresRoutingConfirm,
      clientCount: inb.clients.length,
    });
    for (const c of inb.clients) {
      if (
        isProtectedProbeIdentifier({
          inboundPort: c.inboundPort,
          inboundRemark: c.inboundRemark,
          clientComment: c.comment,
          clientEmail: c.clientEmail,
        })
      ) {
        continue;
      }
      if (
        boundEmails.has(c.clientEmail.toLowerCase()) ||
        boundUuids.has(c.clientUuid.toLowerCase())
      ) {
        continue;
      }
      const resolved =
        parsedTopology !== null
          ? parsedTopology.resolveClient({
              inboundPort: c.inboundPort,
              clientEmail: c.clientEmail,
            })
          : {
              routeStatus: "unknown" as const,
              exitGroupKey: null,
              outboundTag: null,
              isWgCarrierOnly: false,
            };
      unboundClients.push({
        inboundId: c.inboundId,
        inboundPort: c.inboundPort,
        inboundProtocol: c.inboundProtocol,
        inboundRemark: c.inboundRemark,
        clientUuid: c.clientUuid,
        clientEmail: c.clientEmail,
        comment: c.comment,
        currentUsed2xBytes:
          (c.rawUp + c.rawDown) * node.billing_multiplier,
        exitGroupKey: resolved.exitGroupKey,
        exitLabel: formatExitDisplayLabel(resolved.exitGroupKey, notesMap),
        outboundTag: resolved.outboundTag,
        routeStatus: resolved.routeStatus,
        isWgCarrierOnly: resolved.isWgCarrierOnly,
      });
    }
  }

  const nowMs = resolveNow(options.now).getTime();
  const stream = evaluateNodeStreamActivity(options.database, nodeId, nowMs);
  const exitGroups = buildNodeExitSummaryViews(options.database, nodeId, notesMap);

  return {
    inbounds,
    unboundClients,
    exitGroups,
    hasActiveStream: stream.hasActiveStream,
    activeStreamSummary: stream.summary,
  };
}

export type TrafficTerminalProfile = "wg_carrier" | "wireguard_full" | "socks_app";

export type AddTrafficLegInput =
  | {
      readonly mode: "bind_existing";
      readonly nodeId: number;
      readonly clientEmail: string;
      readonly role?: TrafficBindingRole;
      readonly importCurrentUsage?: boolean;
      readonly excludeFromSub?: boolean;
    }
  | {
      readonly mode: "create_remote";
      readonly nodeId: number;
      readonly inboundId: number;
      readonly clientEmail: string;
      readonly comment?: string;
      readonly role?: TrafficBindingRole;
      readonly terminalProfile?: TrafficTerminalProfile;
      readonly targetExitKey?: string | null;
      readonly confirmPort443Routing?: boolean;
      readonly holdUntilRouteApplied?: boolean;
      readonly verifiedOutboundTag?: string;
      readonly excludeFromSub?: boolean;
    };

function validateClientEmailSyntax(raw: string): string {
  const email = raw.trim();
  if (
    email.length < 2 ||
    email.length > 80 ||
    /[\s/\\?#%]/.test(email)
  ) {
    throw new TrafficControlDomainError(400, "invalid_client_email");
  }
  return email;
}

export async function addBindingToTrafficAccount(
  options: Pick<
    TrafficServiceRuntimeOptions,
    "database" | "encKeyring" | "xuiClient" | "now"
  >,
  accountId: number,
  input: AddTrafficLegInput,
  adminUserId: number,
): Promise<TrafficAccountView> {
  if (byRouterAccount(options.database, accountId)) {
    throw new TrafficControlDomainError(409, "router_slot_managed_operation_required");
  }
  const { row: acct, bindings: existingBindings } = getTrafficAccountOrThrow(
    options.database,
    accountId,
    options.now,
  );
  assertNotProtectedProbe({ accountKey: acct.account_key });

  const node = queryFirst<XuiNodeRow>(
    options.database,
    "SELECT * FROM xui_nodes WHERE id = ?",
    input.nodeId,
  );
  if (node === undefined) {
    throw new TrafficControlDomainError(404, "node_not_found");
  }
  const role: TrafficBindingRole = input.role ?? "primary";
  if (!["primary", "live", "app", "backup"].includes(role)) {
    throw new TrafficControlDomainError(400, "invalid_binding_role");
  }

  const auth = decryptNodeAuth(node, options.encKeyring);
  let remoteInbounds: readonly XuiInboundSummary[];
  try {
    remoteInbounds = await options.xuiClient.listInbounds(auth);
  } catch (err) {
    throw new TrafficControlDomainError(
      502,
      "remote_sync_failed",
      err instanceof Error ? err.message : "Failed to read 3x-ui inbounds",
    );
  }

  const now = resolveNow(options.now);
  const nowIso = now.toISOString();

  if (input.mode === "bind_existing") {
    const targetEmail = input.clientEmail.trim();
    let matched: XuiRemoteClient | undefined;
    for (const inb of remoteInbounds) {
      if (!inb.enabled) continue;
      for (const c of inb.clients) {
        if (c.clientEmail.toLowerCase() === targetEmail.toLowerCase()) {
          matched = c;
          break;
        }
      }
      if (matched !== undefined) break;
    }
    if (matched === undefined) {
      throw new TrafficControlDomainError(
        404,
        "remote_client_not_found_on_enabled_inbound",
      );
    }
    assertNotProtectedProbe({
      inboundPort: matched.inboundPort,
      inboundRemark: matched.inboundRemark,
      clientComment: matched.comment,
      clientEmail: matched.clientEmail,
    });
    const alreadyBound = queryFirst(
      options.database,
      "SELECT id FROM traffic_account_bindings WHERE node_id = ? AND (lower(client_email) = lower(?) OR lower(client_uuid) = lower(?))",
      node.id,
      matched.clientEmail,
      matched.clientUuid,
    );
    if (alreadyBound !== undefined) {
      throw new TrafficControlDomainError(409, "binding_already_exists");
    }

    let resolvedRoute: {
      readonly routeStatus: XuiClientRouteStatus;
      readonly exitGroupKey: string | null;
      readonly outboundTag: string | null;
      readonly isWgCarrierOnly: boolean;
    } = {
      routeStatus: "unknown",
      exitGroupKey: null,
      outboundTag: null,
      isWgCarrierOnly: false,
    };
    if (options.xuiClient.getXrayTemplate !== undefined) {
      try {
        const snap = await options.xuiClient.getXrayTemplate(auth);
        if (snap !== null) {
          const parsedTopo = parseXrayResidentialTopology(snap.xraySettingJson);
          setCachedNodeExitGroups(options.database, node.id, parsedTopo.exitGroups);
          resolvedRoute = parsedTopo.resolveClient({
            inboundPort: matched.inboundPort,
            clientEmail: matched.clientEmail,
          });
        }
      } catch {
        // Optional Xray routing inspection
      }
    }

    if (resolvedRoute.exitGroupKey !== null) {
      assertResidentialExitAssignable(options.database, resolvedRoute.exitGroupKey, accountId, {
        sourceIsWgCarrier: resolvedRoute.isWgCarrierOnly,
        expiryOnly: true, nowMs: resolveNow(options.now).getTime(),
      });
    }

    const excludeFromSub =
      input.excludeFromSub !== undefined
        ? input.excludeFromSub
          ? 1
          : 0
        : resolvedRoute.isWgCarrierOnly
          ? 1
          : 0;

    const baselineVerified = hasVerifiedXuiCounters(matched);
    if (!baselineVerified && input.importCurrentUsage === true) {
      throw new TrafficControlDomainError(409, "panel_raw_counters_unavailable");
    }
    const addedUsed2x =
      baselineVerified && input.importCurrentUsage !== false
        ? (matched.rawUp + matched.rawDown) * node.billing_multiplier
        : 0;

    const tx = options.database.transaction(() => {
      options.database
        .prepare(
          `INSERT INTO traffic_account_bindings (
             account_id, node_id, inbound_id, inbound_port, inbound_remark, client_comment,
             client_uuid, client_email, email_mismatch_alert, sub_id, role,
             exit_group_key, outbound_tag, route_status, desired_exit_group_key, exclude_from_sub,
             last_raw_up, last_raw_down, current_up_kbps, current_down_kbps,
             remote_enabled, last_polled_at, created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, NULL, ?, ?, ?, 0, 0, ?, ?, ?, ?)`,
        )
        .run(
          accountId,
          node.id,
          matched.inboundId,
          matched.inboundPort,
          matched.inboundRemark,
          matched.comment,
          matched.clientUuid,
          matched.clientEmail,
          matched.subId,
          role,
          resolvedRoute.exitGroupKey,
          resolvedRoute.outboundTag,
          resolvedRoute.routeStatus,
          excludeFromSub,
          baselineVerified ? matched.rawUp : 0,
          baselineVerified ? matched.rawDown : 0,
          matched.enabled ? 1 : 0,
          baselineVerified ? nowIso : null,
          nowIso,
          nowIso,
        );
      if (addedUsed2x > 0) {
        options.database
          .prepare(
            `UPDATE traffic_accounts
             SET cycle_used_2x_bytes = cycle_used_2x_bytes + ?, updated_at = ?
             WHERE id = ?`,
          )
          .run(addedUsed2x, nowIso, accountId);
      } else {
        options.database
          .prepare("UPDATE traffic_accounts SET updated_at = ? WHERE id = ?")
          .run(nowIso, accountId);
      }
      recordTrafficEvent(options.database, {
        accountId,
        nodeId: node.id,
        eventType: "binding_added",
        actorAdminId: adminUserId,
        summary: `Bound existing 3x-ui client ${node.code}:${matched.inboundPort}/${matched.clientEmail} to ${acct.account_key}`,
        details: {
          mode: "bind_existing",
          clientEmail: matched.clientEmail,
          role,
          addedUsed2x,
          exitGroupKey: resolvedRoute.exitGroupKey,
          routeStatus: resolvedRoute.routeStatus,
          excludeFromSub: excludeFromSub === 1,
        },
        createdAt: nowIso,
      });
    });
    tx();
  } else {
    // mode === "create_remote": zero-restart provision on 3x-ui via addInboundClient
    const clientEmail = validateClientEmailSyntax(input.clientEmail);
    const comment = (input.comment ?? "").trim().slice(0, 120);
    const targetInbound = remoteInbounds.find(
      (inb) => inb.id === input.inboundId && inb.enabled,
    );
    if (targetInbound === undefined) {
      throw new TrafficControlDomainError(404, "inbound_not_found_or_disabled");
    }
    assertNotProtectedProbe({
      inboundPort: targetInbound.port,
      inboundRemark: targetInbound.remark,
      clientComment: comment,
      clientEmail,
    });

    const requestedExitKey = (input.targetExitKey ?? "").trim() || null;

    // Guard :443 multi-tenant routed inbound from blind blackhole creation unless a residential exit is chosen or explicitly confirmed!
    if (
      targetInbound.requiresRoutingConfirm &&
      requestedExitKey === null &&
      input.confirmPort443Routing !== true
    ) {
      throw new TrafficControlDomainError(
        409,
        "port_443_routing_confirm_required",
        "Port 443 inbound requires selecting a residential exit or explicit routing confirmation to prevent blackhole drops",
      );
    }

    for (const inb of remoteInbounds) {
      if (
        inb.clients.some(
          (c) => c.clientEmail.toLowerCase() === clientEmail.toLowerCase(),
        )
      ) {
        throw new TrafficControlDomainError(409, "remote_client_email_exists");
      }
    }
    const alreadyBound = queryFirst(
      options.database,
      "SELECT id FROM traffic_account_bindings WHERE node_id = ? AND lower(client_email) = lower(?)",
      node.id,
      clientEmail,
    );
    if (alreadyBound !== undefined) {
      throw new TrafficControlDomainError(409, "binding_already_exists");
    }

    if (
      input.terminalProfile !== undefined &&
      !["wg_carrier", "wireguard_full", "socks_app"].includes(input.terminalProfile)
    ) {
      throw new TrafficControlDomainError(400, "invalid_terminal_profile");
    }
    const requestedChannelMode: XuiPort443ChannelMode =
      input.terminalProfile ?? "auto";

    // Pre-validate requested residential exit BEFORE creating remote client on 3x-ui!
    let preFetchedTemplate: {
      readonly xraySettingJson: string;
      readonly outboundTestUrl?: string;
    } | null = null;
    let prePatchedRoute: {
      readonly xraySettingJson: string;
      readonly exitGroupKey: string;
      readonly outboundTag: string;
      readonly isWgCarrierOnly: boolean;
    } | null = null;
    let createSafeHoldDisabled = requestedExitKey !== null && input.holdUntilRouteApplied === true;

    if (requestedExitKey !== null) {
      requireNodeRoutingEvidence(options.database, node.id, now.getTime());
      assertResidentialExitAssignable(
        options.database,
        requestedExitKey,
        accountId,
        {
          nowMs: now.getTime(),
          isBackupLeg: isBackupBindingLeg(role, clientEmail),
          sourceIsWgCarrier:
            input.terminalProfile === "wg_carrier"
              ? true
              : input.terminalProfile !== undefined || role === "app"
                ? false
                : undefined,
        },
      );
      if (
        options.xuiClient.getXrayTemplate === undefined ||
        options.xuiClient.updateXrayTemplate === undefined
      ) {
        throw new TrafficControlDomainError(
          409,
          "xray_routing_template_unavailable",
          "3x-ui Xray template API is not available on this node",
        );
      }
      try {
        preFetchedTemplate = await options.xuiClient.getXrayTemplate(auth);
      } catch (err) {
        throw new TrafficControlDomainError(
          502,
          "remote_sync_failed",
          err instanceof Error ? err.message : "Failed to read 3x-ui Xray template",
        );
      }
      if (preFetchedTemplate === null) {
        throw new TrafficControlDomainError(
          409,
          "xray_routing_template_unavailable",
          "3x-ui node did not return an Xray routing template",
        );
      }
      const preStreamState = evaluateNodeStreamActivity(
        options.database,
        node.id,
        now.getTime(),
      );
      if (targetInbound.port === 443) {
        // Hard anti-leak lock on :443: verify that :443 has a trailing -> blocked catch-all so deferred client never leaks datacenter IP!
        if (
          !preStreamState.isSafeToRestartXray &&
          !hasPort443CatchAllBlackhole(preFetchedTemplate.xraySettingJson)
        ) {
          throw new TrafficControlDomainError(
            409,
            "port_443_stream_active_missing_catchall",
            "Active stream on relay node and :443 template lacks catch-all blackhole rule; refusing deferred :443 client creation to prevent datacenter IP leak",
          );
        }
      } else if (
        !preStreamState.isSafeToRestartXray &&
        !hasInboundCatchAllBlackhole(
          preFetchedTemplate.xraySettingJson,
          targetInbound.port,
          targetInbound.tag,
        )
      ) {
        // Safe-hold lock on non-blackholed ports (e.g. xjp1/xg1zx/mg1 :1000x):
        // create client disabled (enable: false) so it can NEVER fall through to another customer's port-wide exit
        // until applyPendingRoutesForNode writes the per-user route and enables the client in the same off-air tick!
        createSafeHoldDisabled = true;
      }
      const blockQuicUdp = shouldBlockQuicUdpForExitKey(
        options.database,
        requestedExitKey,
      );
      try {
        prePatchedRoute = applySurgicalPort443ClientRoute(
          preFetchedTemplate.xraySettingJson,
          {
            clientEmail,
            exitKey: requestedExitKey,
            ...(input.verifiedOutboundTag
              ? { explicitOutboundTag: input.verifiedOutboundTag }
              : {}),
            role,
            channelMode: requestedChannelMode,
            inboundPort: targetInbound.port,
            inboundTag: targetInbound.tag ?? null,
            blockQuicUdp,
          },
        );
        if (input.verifiedOutboundTag && prePatchedRoute.outboundTag !== input.verifiedOutboundTag) {
          throw new Error("Verified residential outbound is missing from the active route");
        }
      } catch (err) {
        throw new TrafficControlDomainError(
          400,
          "invalid_exit_group",
          err instanceof Error ? err.message : "Invalid target residential exit",
        );
      }
    }

    // Iron Law #3: PassWall 2 / daily "socks_app" legs MUST use empty flow "" to prevent HTTP/2 multiplexing reconnect loops,
    // while soft-router WG carrier ("wg_carrier") and Shadowrocket single-line ("wireguard_full") keep vision flow!
    const effectiveFlow =
      input.terminalProfile !== undefined
        ? input.terminalProfile === "socks_app"
          ? ""
          : targetInbound.defaultFlow
        : role === "app"
          ? ""
          : targetInbound.defaultFlow;

    // Iron Law #1: single-leg ordinary accounts get exact converted single-node cap & expiry;
    // multi-leg pooled or live-protected accounts set 0 on single node to prevent unilateral/10s premature cutoff!
    const willBeSingleOrdinaryLeg =
      existingBindings.length === 0 && acct.is_live_protected === 0;
    let remoteFactor: number | null = null;
    if (willBeSingleOrdinaryLeg && options.xuiClient.getPanelBillingFactor !== undefined) {
      const probeEmail = remoteInbounds.flatMap((i) => i.clients)
        .find((c) => c.clientEmail.trim().length > 0)?.clientEmail;
      remoteFactor = await options.xuiClient.getPanelBillingFactor(auth, probeEmail).catch(() => null);
    }
    const expiry = computeEffectiveExpiry(acct);
    const totalQuota2x = acct.monthly_quota_bytes + acct.extra_quota_bytes;
    const initialRemoteTotalBytes = willBeSingleOrdinaryLeg && totalQuota2x > 0 && remoteFactor !== null
      ? Math.ceil(Math.max(0, totalQuota2x - acct.cycle_used_2x_bytes) * remoteFactor / node.billing_multiplier)
      : willBeSingleOrdinaryLeg && totalQuota2x > 0 ? undefined : 0;
    const initialRemoteExpiryMs =
      willBeSingleOrdinaryLeg &&
      expiry.effectiveEndsAt !== null &&
      Number.isFinite(Date.parse(expiry.effectiveEndsAt))
        ? Date.parse(expiry.effectiveEndsAt)
        : 0;

    const requestedUuid = randomUUID();
    const requestedSubId = randomBytes(8).toString("hex");

    if (requestedExitKey !== null) {
      assertResidentialExitAssignable(options.database, requestedExitKey, accountId, {
        sourceIsWgCarrier: input.terminalProfile === "wg_carrier",
        expiryOnly: true, nowMs: resolveNow(options.now).getTime(),
      });
    }

    try {
      await options.xuiClient.addInboundClient(auth, {
        inboundId: targetInbound.id,
        protocol: targetInbound.protocol,
        clientUuid: requestedUuid,
        clientEmail,
        subId: requestedSubId,
        flow: effectiveFlow,
        comment,
        ...(initialRemoteTotalBytes === undefined ? {} : { totalBytes: initialRemoteTotalBytes }),
        expiryTimeMs: initialRemoteExpiryMs,
        ...(createSafeHoldDisabled ? { enable: false } : {}),
      });
    } catch (err) {
      throw new TrafficControlDomainError(
        502,
        "remote_sync_failed",
        err instanceof Error ? err.message : "Failed to create client on 3x-ui",
      );
    }

    if (willBeSingleOrdinaryLeg && totalQuota2x > 0 && remoteFactor === null) {
      options.database.prepare("UPDATE traffic_accounts SET pending_remote_quota_sync = 1 WHERE id = ?").run(accountId);
    }

    // Blueprint §4.1 Warning #1: read back actual persisted UUID & subId from 3x-ui!
    let persistedUuid: string = requestedUuid;
    let persistedSubId: string = requestedSubId;
    try {
      const verifyInbounds = await options.xuiClient.listInbounds(auth);
      const verifyInb = verifyInbounds.find((i) => i.id === targetInbound.id);
      const verifyClient = verifyInb?.clients.find(
        (c) => c.clientEmail.toLowerCase() === clientEmail.toLowerCase(),
      );
      if (verifyClient !== undefined) {
        persistedUuid = verifyClient.clientUuid;
        if (verifyClient.subId.length > 0) {
          persistedSubId = verifyClient.subId;
        }
      }
    } catch {
      // Keep requestedUuid if immediate readback fails
    }

    let finalExitGroupKey: string | null = null;
    let finalOutboundTag: string | null = null;
    let finalRouteStatus: XuiClientRouteStatus = "unknown";
    let finalDesiredExitKey: string | null = null;
    let inferredWgCarrier = false;
    let deferredReason: string | null = null;
    let snapshotPreviousJson: string | null = null;
    let snapshotOutboundTestUrl: string | null = null;

    if (prePatchedRoute !== null && preFetchedTemplate !== null) {
      inferredWgCarrier = prePatchedRoute.isWgCarrierOnly;
      const streamState = evaluateNodeStreamActivity(
        options.database,
        node.id,
        now.getTime(),
      );
      if (streamState.isSafeToRestartXray && getNodeRoutingEvidence(options.database, node.id, resolveNow(options.now).getTime()) === "ready") {
        try {
          await options.xuiClient.updateXrayTemplate!(auth, {
            xraySettingJson: prePatchedRoute.xraySettingJson,
            ...(preFetchedTemplate.outboundTestUrl !== undefined
              ? { outboundTestUrl: preFetchedTemplate.outboundTestUrl }
              : {}),
          });
          snapshotPreviousJson = preFetchedTemplate.xraySettingJson;
          snapshotOutboundTestUrl = preFetchedTemplate.outboundTestUrl ?? null;
          finalExitGroupKey = prePatchedRoute.exitGroupKey;
          finalOutboundTag = prePatchedRoute.outboundTag;
          finalRouteStatus = "routed";
          setCachedNodeExitGroups(
            options.database,
            node.id,
            parseXrayResidentialTopology(prePatchedRoute.xraySettingJson).exitGroups,
          );
          if (createSafeHoldDisabled) {
            await options.xuiClient.bulkSetEnable(auth, [clientEmail], true);
            createSafeHoldDisabled = false;
          }
        } catch (err) {
          // Client was already created via addInboundClient; keep binding tracked as pending_idle_apply so it isn't orphaned!
          finalRouteStatus = "pending_idle_apply";
          if (createSafeHoldDisabled) {
            finalExitGroupKey = null;
            finalOutboundTag = null;
          }
          finalDesiredExitKey = prePatchedRoute.exitGroupKey;
          deferredReason =
            err instanceof Error ? err.message : "Xray route update failed";
        }
      } else {
        finalRouteStatus = "pending_idle_apply";
        finalDesiredExitKey = prePatchedRoute.exitGroupKey;
        deferredReason =
          streamState.summary ?? "Active stream detected on relay node";
      }
    } else if (options.xuiClient.getXrayTemplate !== undefined) {
      try {
        const snap = await options.xuiClient.getXrayTemplate(auth);
        if (snap !== null) {
          const parsedTopo = parseXrayResidentialTopology(snap.xraySettingJson);
          setCachedNodeExitGroups(options.database, node.id, parsedTopo.exitGroups);
          const resolved = parsedTopo.resolveClient({
            inboundPort: targetInbound.port,
            clientEmail,
          });
          finalExitGroupKey = resolved.exitGroupKey;
          finalOutboundTag = resolved.outboundTag;
          finalRouteStatus = resolved.routeStatus;
          inferredWgCarrier = resolved.isWgCarrierOnly;
        }
      } catch {
        // Optional Xray routing inspection
      }
    }

    const excludeFromSub =
      input.excludeFromSub !== undefined
        ? input.excludeFromSub
          ? 1
          : 0
        : input.terminalProfile !== undefined
          ? input.terminalProfile === "wg_carrier"
            ? 1
            : 0
          : inferredWgCarrier
            ? 1
            : 0;

    const tx = options.database.transaction(() => {
      if (snapshotPreviousJson !== null) {
        options.database
          .prepare(
            `INSERT INTO xui_routing_snapshots (
               node_id, actor_admin_id, reason, previous_xray_json, outbound_test_url, created_at
             ) VALUES (?, ?, ?, ?, ?, ?)`,
          )
          .run(
            node.id,
            adminUserId,
            `create_remote:${clientEmail}->${finalExitGroupKey ?? ""}`,
            snapshotPreviousJson,
            snapshotOutboundTestUrl,
            nowIso,
          );
      }

      options.database
        .prepare(
          `INSERT INTO traffic_account_bindings (
             account_id, node_id, inbound_id, inbound_port, inbound_remark, client_comment,
             client_uuid, client_email, email_mismatch_alert, sub_id, role,
             exit_group_key, outbound_tag, route_status, desired_exit_group_key, exclude_from_sub,
             last_raw_up, last_raw_down, current_up_kbps, current_down_kbps,
             remote_enabled, last_polled_at, created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, 0, 0, 0, 0, ?, ?, ?, ?)`,
        )
        .run(
          accountId,
          node.id,
          targetInbound.id,
          targetInbound.port,
          targetInbound.remark,
          comment,
          persistedUuid,
          clientEmail,
          persistedSubId,
          role,
          finalExitGroupKey,
          finalOutboundTag,
          finalRouteStatus,
          finalDesiredExitKey,
          excludeFromSub,
          createSafeHoldDisabled ? 0 : 1,
          nowIso,
          nowIso,
          nowIso,
        );
      options.database
        .prepare(
          "UPDATE traffic_accounts SET last_synced_ends_at = ?, updated_at = ? WHERE id = ?",
        )
        .run(expiry.effectiveEndsAt, nowIso, accountId);
      recordTrafficEvent(options.database, {
        accountId,
        nodeId: node.id,
        eventType: "remote_client_created",
        actorAdminId: adminUserId,
        summary: `Provisioned 3x-ui client ${node.code}:${targetInbound.port}/${clientEmail} (flow=${effectiveFlow || "none"}, route=${finalRouteStatus}${finalExitGroupKey ? `:${finalExitGroupKey}` : finalDesiredExitKey ? `->pending:${finalDesiredExitKey}` : ""}) into ${acct.account_key}`,
        details: {
          mode: "create_remote",
          inboundId: targetInbound.id,
          inboundPort: targetInbound.port,
          clientEmail,
          clientUuid: persistedUuid,
          flow: effectiveFlow,
          role,
          comment,
          exitGroupKey: finalExitGroupKey,
          outboundTag: finalOutboundTag,
          routeStatus: finalRouteStatus,
          desiredExitGroupKey: finalDesiredExitKey,
          excludeFromSub: excludeFromSub === 1,
          initialRemoteTotalBytes,
          initialRemoteExpiryMs,
        },
        createdAt: nowIso,
      });
      if (finalRouteStatus === "pending_idle_apply" && finalDesiredExitKey !== null) {
        recordTrafficEvent(options.database, {
          accountId,
          nodeId: node.id,
          eventType: "route_deferred_live_stream",
          actorAdminId: adminUserId,
          summary: `Deferred Xray :443 route write for ${node.code}/${clientEmail} -> ${finalDesiredExitKey} until node is stream-idle (${deferredReason ?? "live protection"})`,
          details: {
            clientEmail,
            desiredExitGroupKey: finalDesiredExitKey,
            reason: deferredReason,
          },
          createdAt: nowIso,
        });
      }
    });
    tx();
  }

  // If account transitioned from 1 leg -> 2+ pooled legs, clear single-node cap on leg #1!
  if (existingBindings.length === 1) {
    await reconcileAccountRemoteCaps(options, accountId);
  }

  return getTrafficAccountOrThrow(options.database, accountId, options.now).view;
}

export async function createManagedTrafficAccount(
  options: TrafficServiceRuntimeOptions,
  input: {
    readonly accountKey: string;
    readonly displayName: string;
    readonly monthlyQuotaBytes: number;
    readonly cycleDays?: number;
    readonly standaloneEndsAt?: string | null;
    readonly serviceId?: number | null;
    readonly grantId?: number | null;
    readonly isLiveProtected?: boolean;
    readonly autoEnforce?: boolean;
    readonly note?: string | null;
    readonly initialLeg?: AddTrafficLegInput | null;
    readonly deliverToBuyer?: DeliverToBuyerInput;
  },
  adminUserId: number,
  adminEmail = "admin@local",
  onCreated?: (accountId: number, createdAt: string) => void,
): Promise<TrafficAccountView> {
  const accountKey = normalizeAccountKey(input.accountKey);
  assertNotProtectedProbe({ accountKey });
  const existing = queryFirst(
    options.database,
    "SELECT id FROM traffic_accounts WHERE account_key = ?",
    accountKey,
  );
  if (existing !== undefined) {
    throw new TrafficControlDomainError(409, "account_key_conflict");
  }
  const displayName = input.displayName.trim();
  if (displayName.length === 0 || displayName.length > 120) {
    throw new TrafficControlDomainError(400, "invalid_display_name");
  }
  if (
    !Number.isSafeInteger(input.monthlyQuotaBytes) ||
    input.monthlyQuotaBytes < 0
  ) {
    throw new TrafficControlDomainError(400, "invalid_monthly_quota");
  }
  const cycleDays = input.cycleDays ?? 30;
  if (!Number.isSafeInteger(cycleDays) || cycleDays < 0 || cycleDays > 366) {
    throw new TrafficControlDomainError(400, "invalid_cycle_days");
  }
  const serviceId = input.serviceId ?? null;
  const grantId = input.grantId ?? null;
  validateServiceOrGrantLink(options.database, serviceId, grantId);

  // Pre-validate buyer delivery target BEFORE touching SQLite or provisioning remote 3x-ui clients!
  if (input.deliverToBuyer?.enabled === true) {
    await resolveValidatedBuyerDeliveryTarget(
      options,
      serviceId,
      grantId,
      input.deliverToBuyer,
      displayName,
    );
  }

  let standaloneEndsAt: string | null = null;
  if (
    input.standaloneEndsAt !== undefined &&
    input.standaloneEndsAt !== null &&
    input.standaloneEndsAt.trim() !== ""
  ) {
    const ms = Date.parse(input.standaloneEndsAt);
    if (!Number.isFinite(ms)) {
      throw new TrafficControlDomainError(400, "invalid_ends_at");
    }
    standaloneEndsAt = new Date(ms).toISOString();
  }

  const now = resolveNow(options.now);
  const nowIso = now.toISOString();
  const cycleResetAt =
    cycleDays > 0
      ? new Date(now.getTime() + cycleDays * DAY_MS).toISOString()
      : null;

  let accountId = 0;
  const tx = options.database.transaction(() => {
    const info = options.database
      .prepare(
        `INSERT INTO traffic_accounts (
           account_key, display_name, service_id, grant_id,
           monthly_quota_bytes, extra_quota_bytes, cycle_used_2x_bytes,
           cycle_days, cycle_started_at, cycle_reset_at, standalone_ends_at,
           last_synced_ends_at, pending_remote_quota_sync,
           is_live_protected, auto_enforce, status, note, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, 0, 0, ?, ?, ?, ?, ?, 0, ?, ?, 'active', ?, ?, ?)`,
      )
      .run(
        accountKey,
        displayName,
        serviceId,
        grantId,
        input.monthlyQuotaBytes,
        cycleDays,
        nowIso,
        cycleResetAt,
        standaloneEndsAt,
        standaloneEndsAt,
        input.isLiveProtected ? 1 : 0,
        input.autoEnforce ? 1 : 0,
        input.note?.trim() || null,
        nowIso,
        nowIso,
      );
    accountId = Number(info.lastInsertRowid);
    onCreated?.(accountId, nowIso);
    recordTrafficEvent(options.database, {
      accountId,
      eventType: "account_created",
      actorAdminId: adminUserId,
      summary: `Created traffic account ${accountKey} (${displayName})`,
      details: {
        monthlyQuotaBytes: input.monthlyQuotaBytes,
        cycleDays,
        hasInitialLeg: input.initialLeg !== undefined && input.initialLeg !== null,
      },
      createdAt: nowIso,
    });
  });
  tx();

  try {
    if (input.initialLeg !== undefined && input.initialLeg !== null) {
      await addBindingToTrafficAccount(
        options,
        accountId,
        input.initialLeg,
        adminUserId,
      );
    }
    if (input.deliverToBuyer?.enabled === true && hasDeliverableMobileBinding(options.database, accountId)) {
      await deliverTrafficAccountToBuyer(options, accountId, input.deliverToBuyer, {
        adminUserId,
        adminEmail,
      });
    }
  } catch (err) {
    // Roll back newly created account row if initial provisioning or buyer delivery validation failed
    // before any remote leg existed (or if initialLeg itself threw before inserting binding)
    const remainingBindings = options.database
      .prepare("SELECT COUNT(*) AS cnt FROM traffic_account_bindings WHERE account_id = ?")
      .all(accountId) as Array<{ readonly cnt: number }>;
    if ((remainingBindings[0]?.cnt ?? 0) === 0) {
      options.database
        .prepare("DELETE FROM traffic_accounts WHERE id = ?")
        .run(accountId);
    }
    throw err;
  }

  return getTrafficAccountOrThrow(options.database, accountId, options.now).view;
}

function shouldBlockQuicUdpForExitKey(
  database: DatabaseConnection,
  exitKeyRaw: string,
): boolean {
  const key = exitKeyRaw.trim().toLowerCase();
  if (key.length === 0) return false;
  const hostOnly = key.replace(/:\d+$/, "");
  const row = queryFirst<{
    readonly protocol: string;
    readonly cipher_or_flow: string | null;
  }>(
    database,
    `SELECT protocol, cipher_or_flow FROM residential_exits
     WHERE exit_key = ? OR exit_key = ?
     ORDER BY CASE WHEN exit_key = ? THEN 0 ELSE 1 END
     LIMIT 1`,
    key,
    hostOnly,
    key,
  );
  return (
    row !== undefined &&
    row.protocol === "socks" &&
    row.cipher_or_flow === "quic_blocked"
  );
}

async function tryPruneDeletedPort443RoutesWhenIdle(
  options: Pick<
    TrafficServiceRuntimeOptions,
    "database" | "encKeyring" | "xuiClient" | "now"
  >,
  node: XuiNodeRow,
  deletedEmails: readonly string[],
  adminUserId: number,
): Promise<void> {
  if (
    deletedEmails.length === 0 ||
    options.xuiClient.getXrayTemplate === undefined ||
    options.xuiClient.updateXrayTemplate === undefined
  ) {
    return;
  }
  const now = resolveNow(options.now);
  const streamState = evaluateNodeStreamActivity(
    options.database,
    node.id,
    now.getTime(),
  );
  if (!streamState.isSafeToRestartXray || getNodeRoutingEvidence(options.database, node.id, now.getTime()) !== "ready") {
    return;
  }
  try {
    const auth = decryptNodeAuth(node, options.encKeyring);
    const snap = await options.xuiClient.getXrayTemplate(auth);
    if (snap === null) return;
    let workingJson = snap.xraySettingJson;
    for (const email of deletedEmails) {
      workingJson = removeSurgicalPort443ClientRoute(workingJson, email);
    }
    if (workingJson === snap.xraySettingJson) return;
    requireNodeRoutingEvidence(options.database, node.id, resolveNow(options.now).getTime());

    await options.xuiClient.updateXrayTemplate(auth, {
      xraySettingJson: workingJson,
      ...(snap.outboundTestUrl !== undefined
        ? { outboundTestUrl: snap.outboundTestUrl }
        : {}),
    });
    setCachedNodeExitGroups(
      options.database,
      node.id,
      parseXrayResidentialTopology(workingJson).exitGroups,
    );
    const nowIso = now.toISOString();
    options.database
      .prepare(
        `INSERT INTO xui_routing_snapshots (
           node_id, actor_admin_id, reason, previous_xray_json, outbound_test_url, created_at
         ) VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .run(
        node.id,
        adminUserId,
        `prune_deleted_clients:${deletedEmails.slice(0, 3).join(",")}`,
        snap.xraySettingJson,
        snap.outboundTestUrl ?? null,
        nowIso,
      );
  } catch {
    // Best-effort route hygiene; client deletion already succeeded
  }
}

export async function removeBindingFromTrafficAccount(
  options: Pick<
    TrafficServiceRuntimeOptions,
    "database" | "encKeyring" | "xuiClient" | "now"
  >,
  accountId: number,
  bindingId: number,
  deleteRemoteClient: boolean,
  adminUserId: number,
): Promise<TrafficAccountView> {
  if (byRouterAccount(options.database, accountId)) {
    throw new TrafficControlDomainError(409, "router_slot_managed_operation_required");
  }
  const { row: acct, bindings } = getTrafficAccountOrThrow(
    options.database,
    accountId,
    options.now,
  );
  const target = bindings.find((b) => b.id === bindingId);
  if (target === undefined) {
    throw new TrafficControlDomainError(404, "binding_not_found");
  }
  assertNotProtectedProbe({
    inboundPort: target.inbound_port,
    inboundRemark: target.inbound_remark,
    clientComment: target.client_comment,
    clientEmail: target.client_email,
    accountKey: acct.account_key,
  });

  let deletedOnNode: XuiNodeRow | null = null;
  if (deleteRemoteClient) {
    const node = queryFirst<XuiNodeRow>(
      options.database,
      "SELECT * FROM xui_nodes WHERE id = ?",
      target.node_id,
    );
    if (node === undefined) {
      throw new TrafficControlDomainError(404, "node_not_found");
    }
    deletedOnNode = node;
    const auth = decryptNodeAuth(node, options.encKeyring);
    try {
      await options.xuiClient.deleteInboundClient(auth, {
        inboundId: target.inbound_id,
        clientUuid: target.client_uuid,
        clientEmail: target.client_email,
      });
    } catch (err) {
      throw new TrafficControlDomainError(
        502,
        "remote_sync_failed",
        err instanceof Error
          ? err.message
          : "Failed to delete client on remote 3x-ui node",
      );
    }
  }

  const nowIso = resolveNow(options.now).toISOString();
  const tx = options.database.transaction(() => {
    options.database
      .prepare("DELETE FROM traffic_account_bindings WHERE id = ?")
      .run(bindingId);
    options.database
      .prepare("UPDATE traffic_accounts SET updated_at = ? WHERE id = ?")
      .run(nowIso, accountId);
    recordTrafficEvent(options.database, {
      accountId,
      nodeId: target.node_id,
      eventType: deleteRemoteClient
        ? "remote_client_deleted"
        : "binding_unbound",
      actorAdminId: adminUserId,
      summary: `${deleteRemoteClient ? "Deleted remote 3x-ui client & unbound" : "Unbound"} ${target.node_code}:${target.inbound_port}/${target.client_email} from ${acct.account_key}`,
      details: {
        clientEmail: target.client_email,
        deleteRemoteClient,
      },
      createdAt: nowIso,
    });
  });
  tx();
  invalidateBindingShareLinksCache(options.database, bindingId);

  if (deleteRemoteClient && deletedOnNode !== null) {
    await tryPruneDeletedPort443RoutesWhenIdle(
      options,
      deletedOnNode,
      [target.client_email],
      adminUserId,
    );
  }

  if (bindings.length === 2 && acct.is_live_protected === 0) {
    await reconcileAccountRemoteCaps(options, accountId, {
      forceSingleLegCapSync: true,
    });
  }

  return getTrafficAccountOrThrow(options.database, accountId, options.now).view;
}

export async function deleteTrafficAccount(
  options: Pick<
    TrafficServiceRuntimeOptions,
    "database" | "encKeyring" | "xuiClient" | "now"
  >,
  accountId: number,
  deleteRemoteClients: boolean,
  adminUserId: number,
): Promise<void> {
  const { row: acct, bindings } = getTrafficAccountOrThrow(
    options.database,
    accountId,
    options.now,
  );
  assertNotProtectedProbe({ accountKey: acct.account_key });
  for (const b of bindings) {
    assertNotProtectedProbe({
      inboundPort: b.inbound_port,
      inboundRemark: b.inbound_remark,
      clientComment: b.client_comment,
      clientEmail: b.client_email,
    });
  }

  const slot = byRouterAccount(options.database, accountId);
  if (slot) {
    if (!deleteRemoteClients) throw new TrafficControlDomainError(409, "router_slot_remote_release_required");
    const runtime = options.xuiClient.routerSlotRuntime;
    if (!runtime?.readRetiredCounters) throw new TrafficControlDomainError(409, "router_hot_release_unavailable");
    const plan = routerBindingPlan(slot);
    const applied = plan.deferredDevicePeers ? appliedRouterOperations(options.database,slot.generation) : null;
    const pairedForRelease = plan.peers.flatMap((peer) => {
      if (!applied?.has(`add_peer:${peer.role}`)) return [];
      const paired = plan.pairedPeers;
      const owned = paired?.peers.find((entry) => entry.role === peer.role);
      if (paired?.generation !== slot.generation || !owned || owned.cidr !== peer.cidr ||
          owned.serverAddress !== peer.serverAddress || owned.clientAddress !== peer.clientAddress ||
          owned.hostId !== peer.hostId || owned.carrierExitId !== peer.carrierExitId || owned.egressIp !== peer.egressIp ||
          !owned.devicePublicKey || !runtime.writePairedPeer || !runtime.readPairedPeer) {
        throw new TrafficControlDomainError(409,"router_hot_release_unavailable");
      }
      return [owned];
    });
    const getXrayTemplate = options.xuiClient.getXrayTemplate;
    if (plan.fixedGroupId && (!runtime.readFixedTopology || !getXrayTemplate ||
      plan.relays.some((relay) => !relay.fixedRoutingDigest || !relay.fixedInboundTag))) {
      throw new TrafficControlDomainError(409,"router_hot_release_unavailable");
    }
    const ownedRelays = plan.relays.map((relay) => {
      const node = queryFirst<XuiNodeRow>(options.database, "SELECT * FROM xui_nodes WHERE id=?", relay.nodeId);
      if (!node) throw new TrafficControlDomainError(409,"router_relay_unavailable");
      const auth = decryptNodeAuth(node,options.encKeyring);
      if (routerManagementTarget(auth) !== relay.managementTarget ||
          relay.physicalRelayIp !== undefined && canonicalRouterIp(node.relay_ip) !== relay.physicalRelayIp) {
        throw new TrafficControlDomainError(409,"router_relay_changed");
      }
      return {relay,auth};
    });
    const now = () => resolveNow(options.now).toISOString();
    try {
      startRouterRelease(options.database,slot,plan,now());
    } catch (error) {
      if (error instanceof RouterSlotError) throw new TrafficControlDomainError(409,error.code);
      throw error;
    }
    const checkpoints = new Map(bindings.map((b) => [b.client_uuid,b]));
    const deliveryEntry = readRouterDelivery(options.database,accountId);
    const delivery = deliveryEntry?.state;
    const managedFormal = plan.managedMeter === true && delivery?.activatedAt !== undefined;
    let expectedUsed = acct.cycle_used_2x_bytes;
    const settledTrial = delivery && !delivery.activatedAt && delivery.trial?.closedAt
      ? new Map(delivery.trial.finalCounters?.map((counter) => [counter.bindingId,counter])) : null;
    const completed = new Set<string>();
    const settlements = new Map<number,RouterRetirementProof>();
    const matched = new Set<string>();
    const assertLedgerCurrent = () => {
      const currentAccount = getTrafficAccountOrThrow(options.database,accountId,options.now);
      const current = currentAccount.row;
      const lease = byRouterAccount(options.database,accountId);
      if (lease?.state !== "releasing" || lease.generation !== slot.generation ||
          lease.binding_plan_json !== slot.binding_plan_json ||
          readRouterDelivery(options.database,accountId)?.revision !== deliveryEntry?.revision ||
          current.cycle_started_at !== acct.cycle_started_at || current.cycle_reset_at !== acct.cycle_reset_at ||
          current.cycle_days !== acct.cycle_days || current.cycle_used_2x_bytes !== expectedUsed ||
          currentAccount.bindings.length !== checkpoints.size || currentAccount.bindings.some((row) => {
            const before = checkpoints.get(row.client_uuid);
            return !before || row.id !== before.id || row.node_id !== before.node_id ||
              row.inbound_id !== before.inbound_id || row.client_email !== before.client_email ||
              row.sub_id !== before.sub_id || row.billing_multiplier !== before.billing_multiplier ||
              row.last_polled_at !== before.last_polled_at || row.last_raw_up !== before.last_raw_up ||
              row.last_raw_down !== before.last_raw_down;
          })) throw new RouterSlotError("router_retired_meter_unsettled");
    };
    try {
      // Validate the entire group before the first client removal.
      for (const {relay,auth} of ownedRelays) {
        const readPersisted = getXrayTemplate && (() => getXrayTemplate.call(options.xuiClient,auth));
        await requireRouterFixedRouting(runtime,auth,relay,readPersisted,options.xuiClient);
      }
      const closeAdmission = options.xuiClient.closeFixedRouterAdmission;
      if (plan.fixedGroupId && closeAdmission) {
        for (const {relay,auth} of ownedRelays) {
          await performRouterMutation(options.database,slot.generation,"releasing",`close_admission:${relay.nodeId}`,now,
            (fence) => closeAdmission(auth,fence,relay));
        }
      }
      // Close and prove every relay before authorizing any removal.
      // Historic/email checkpoints cannot settle a nonzero native meter.
      for (const {relay,auth} of ownedRelays) {
        const operation = `remove_relay:${relay.nodeId}`;
        const terminal = await readRouterRetirement(runtime,auth,{generation:slot.generation,operation},relay);
        for (const sample of terminal.counters) {
          const bound = checkpoints.get(sample.clientUuid);
          const trial = bound && settledTrial?.get(bound.id);
          if (!bound || matched.has(sample.clientUuid) || bound.node_id !== relay.nodeId ||
              bound.client_email !== sample.clientEmail || bound.sub_id !== sample.subId ||
              bound.inbound_id !== sample.inboundId || bound.last_polled_at === null ||
              (!managedFormal && ((settledTrial && !trial) || sample.rawUp !== (trial?.rawUp ?? bound.last_raw_up) ||
                sample.rawDown !== (trial?.rawDown ?? bound.last_raw_down)))) {
            throw new RouterSlotError("router_retired_meter_unsettled");
          }
          if (!managedFormal && (sample.rawUp !== 0 || sample.rawDown !== 0 || bound.last_raw_up !== 0 || bound.last_raw_down !== 0)) {
            throw new RouterSlotError("router_retirement_meter_source_unproven");
          }
          matched.add(sample.clientUuid);
        }
        settlements.set(relay.nodeId,terminal);
      }
      options.database.transaction(() => {
        assertLedgerCurrent();
        if (matched.size !== checkpoints.size || settlements.size !== ownedRelays.length ||
            (!managedFormal && acct.cycle_used_2x_bytes !== 0) || (plan.deferredDevicePeers === true &&
              [...settlements.values()].some((proof) => !proof.managedInstance))) {
          throw new RouterSlotError("router_retired_meter_unsettled");
        }
        if (managedFormal) {
          const source = new Map<number,RouterManagedMeterProof>();
          for (const [nodeId,proof] of settlements) {
            if (!proof.managedInstance) throw new RouterSlotError("router_retirement_meter_source_unproven");
            source.set(nodeId,{...proof,managedInstance:proof.managedInstance,
              counters:proof.counters.map((counter) => ({...counter,phase:"terminal"}))});
          }
          const terminal = composeRouterMeter(options.database,accountId,slot.generation,source,now());
          expectedUsed = commitRouterMeter(options.database,accountId,terminal,"retirement");
          for (const row of getTrafficAccountOrThrow(options.database,accountId,options.now).bindings) {
            checkpoints.set(row.client_uuid,row);
          }
        }
        recordTrafficEvent(options.database,{accountId,actorAdminId:adminUserId,
          eventType:"router_retirement_settled",summary:"Entire router cohort verified before remote removal",
          details:{generation:slot.generation,bindingCount:matched.size,cycleStartedAt:acct.cycle_started_at,
            addedTerminal2xBytes:expectedUsed-acct.cycle_used_2x_bytes},
          createdAt:now()});
      }).immediate();
      for (const {relay,auth} of ownedRelays) {
        assertLedgerCurrent();
        const settlement = settlements.get(relay.nodeId)!;
        const readPersisted = getXrayTemplate && (() => getXrayTemplate.call(options.xuiClient,auth));
        await performRouterMutation(options.database,slot.generation,"releasing",settlement.operation,now,(fence) =>
          runtime.writeRelay(auth,fence,{ action:plan.fixedGroupId ? "remove_fixed" : "remove",relay,settlement }));
        await requireRouterFixedRouting(runtime,auth,relay,readPersisted,options.xuiClient);
        await requireRouterRetirement(runtime,auth,settlement,relay,
          (sample) => {
            const row = checkpoints.get(sample.clientUuid);
            return row?.last_raw_up === sample.rawUp && row.last_raw_down === sample.rawDown;
          },settlement);
        for (const client of relay.clients) completed.add(client.clientUuid);
      }
      if (plan.deferredDevicePeers) {
        for (const owned of pairedForRelease) {
          await performRouterMutation(options.database,slot.generation,"releasing",`remove_peer:${owned.role}`,now,
            (fence) => runtime.writePairedPeer!(fence,owned,"remove"));
          if (await awaitRouterRuntime(runtime.readPairedPeer!(slot.generation,owned)) !== null) {
            throw new RouterSlotError("router_release_readback_unproven");
          }
        }
      } else {
        for (const peer of plan.peers) {
          await performRouterMutation(options.database,slot.generation,"releasing",`remove_peer:${peer.role}`,now,(fence) =>
            runtime.writePeer(fence,peer,"remove"));
          if (await awaitRouterRuntime(runtime.readPeer(peer)) !== null) {
            throw new RouterSlotError("router_release_readback_unproven");
          }
        }
      }
      finishRouterRelease(options.database,slot.generation,"releasing",now(),() => {
        assertLedgerCurrent();
        if (completed.size !== checkpoints.size) throw new RouterSlotError("router_retired_meter_unsettled");
        recordTrafficEvent(options.database, { accountId, actorAdminId: adminUserId,
          eventType: "router_slot_released", summary: "Router lease released after owned removal and meter settlement",
          details: { generation: slot.generation, cycleUsed2xBytes: getTrafficAccountOrThrow(options.database,accountId,options.now).row.cycle_used_2x_bytes },
          createdAt:now() });
      });
      if (runtime.releaseLocalGenerationScope) {
        for (const { relay, auth } of ownedRelays) {
          await awaitRouterRuntime(
            runtime.releaseLocalGenerationScope(auth, slot.generation, relay),
          ).catch(() => undefined);
        }
      }
      for (const b of bindings) invalidateBindingShareLinksCache(options.database,b.id);
      return;
    } catch (error) {
      freezeRouterLease(options.database,slot.generation,now());
      if (error instanceof RouterSlotError && error.code === "router_retirement_meter_source_unproven") {
        recordTrafficEvent(options.database,{accountId,actorAdminId:adminUserId,
          eventType:"router_retirement_meter_unproven",summary:"Router retirement paused pending same-source accounting",
          details:{generation:slot.generation},createdAt:now()});
      }
      throw new TrafficControlDomainError(502,"router_plan_manual_recovery");
    }
  }

  const deletedPort443ByNode = new Map<
    number,
    { readonly node: XuiNodeRow; readonly emails: string[] }
  >();
  if (deleteRemoteClients) {
    for (const b of bindings) {
      const node = queryFirst<XuiNodeRow>(
        options.database,
        "SELECT * FROM xui_nodes WHERE id = ?",
        b.node_id,
      );
      if (node === undefined) continue;
      const auth = decryptNodeAuth(node, options.encKeyring);
      try {
        await options.xuiClient.deleteInboundClient(auth, {
          inboundId: b.inbound_id,
          clientUuid: b.client_uuid,
          clientEmail: b.client_email,
        });
        const entry = deletedPort443ByNode.get(node.id) ?? {
          node,
          emails: [],
        };
        entry.emails.push(b.client_email);
        deletedPort443ByNode.set(node.id, entry);
      } catch (err) {
        throw new TrafficControlDomainError(
          502,
          "remote_sync_failed",
          err instanceof Error
            ? err.message
            : `Failed to delete ${b.client_email} on ${b.node_code}`,
        );
      }
    }
  }

  const nowIso = resolveNow(options.now).toISOString();
  const tx = options.database.transaction(() => {
    recordTrafficEvent(options.database, {
      eventType: deleteRemoteClients
        ? "account_and_remote_deleted"
        : "account_deleted",
      actorAdminId: adminUserId,
      summary: `${deleteRemoteClients ? "Deleted traffic account & remote 3x-ui client(s)" : "Removed traffic account from controller"}: ${acct.account_key} (${bindings.length} leg(s))`,
      details: {
        accountKey: acct.account_key,
        bindingCount: bindings.length,
        deleteRemoteClients,
      },
      createdAt: nowIso,
    });
    options.database
      .prepare("DELETE FROM traffic_accounts WHERE id = ?")
      .run(accountId);
  });
  tx();
  for (const b of bindings) {
    invalidateBindingShareLinksCache(options.database, b.id);
  }

  for (const { node, emails } of deletedPort443ByNode.values()) {
    await tryPruneDeletedPort443RoutesWhenIdle(
      options,
      node,
      emails,
      adminUserId,
    );
  }
}

export async function updateTrafficBinding(
  options: Pick<
    TrafficServiceRuntimeOptions,
    "database" | "encKeyring" | "xuiClient" | "now"
  >,
  accountId: number,
  bindingId: number,
  patch: {
    readonly comment?: string;
    readonly role?: TrafficBindingRole;
    readonly enabled?: boolean;
    readonly clearEmailAlert?: boolean;
    readonly excludeFromSub?: boolean;
    readonly targetExitKey?: string;
  },
  adminUserId: number,
): Promise<TrafficAccountView> {
  if (byRouterAccount(options.database, accountId)) {
    throw new TrafficControlDomainError(409, "router_slot_managed_operation_required");
  }
  const { bindings } = getTrafficAccountOrThrow(
    options.database,
    accountId,
    options.now,
  );
  const target = bindings.find((b) => b.id === bindingId);
  if (target === undefined) {
    throw new TrafficControlDomainError(404, "binding_not_found");
  }
  assertNotProtectedProbe({
    inboundPort: target.inbound_port,
    inboundRemark: target.inbound_remark,
    clientComment: target.client_comment,
    clientEmail: target.client_email,
  });

  if (
    patch.role !== undefined &&
    !["primary", "live", "app", "backup"].includes(patch.role)
  ) {
    throw new TrafficControlDomainError(400, "invalid_binding_role");
  }

  const node = queryFirst<XuiNodeRow>(
    options.database,
    "SELECT * FROM xui_nodes WHERE id = ?",
    target.node_id,
  );
  if (node === undefined) {
    throw new TrafficControlDomainError(404, "node_not_found");
  }
  const auth = decryptNodeAuth(node, options.encKeyring);

  let nextInboundRemark = target.inbound_remark;
  let nextComment = target.client_comment;
  let nextEnabled = target.remote_enabled === 1;
  const nextRole = patch.role ?? target.role;
  const nextEmailAlert =
    patch.clearEmailAlert === true ? null : target.email_mismatch_alert;
  let nextExitGroupKey = target.exit_group_key;
  let nextOutboundTag = target.outbound_tag;
  let nextRouteStatus = target.route_status;
  let nextDesiredExitKey = target.desired_exit_group_key;
  let nextExcludeFromSub =
    patch.excludeFromSub !== undefined
      ? patch.excludeFromSub
        ? 1
        : 0
      : target.exclude_from_sub;

  const now = resolveNow(options.now);
  const nowIso = now.toISOString();
  let snapshotPreviousJson: string | null = null;
  let snapshotOutboundTestUrl: string | null = null;
  let deferredReason: string | null = null;

  // Changing `role` on an existing leg is pure console business metadata (primary vs backup exit collision counting)
  // and MUST NEVER silently mutate remote 3x-ui flow or rewrite Xray -live / -wg / -app channels!
  const effectiveTargetExitKey =
    patch.targetExitKey !== undefined && patch.targetExitKey.trim() !== ""
      ? patch.targetExitKey.trim()
      : undefined;

  if (effectiveTargetExitKey !== undefined && effectiveTargetExitKey !== "") {
    requireNodeRoutingEvidence(options.database, node.id, now.getTime());
    if (
      options.xuiClient.getXrayTemplate === undefined ||
      options.xuiClient.updateXrayTemplate === undefined
    ) {
      throw new TrafficControlDomainError(
        409,
        "xray_routing_template_unavailable",
      );
    }
    const snap = await options.xuiClient.getXrayTemplate(auth);
    if (snap === null) {
      throw new TrafficControlDomainError(
        409,
        "xray_routing_template_unavailable",
      );
    }
    let remoteClientFlow: string | null = null;
    let remoteInboundTag: string | null = null;
    if (target.outbound_tag === null || target.inbound_port !== 443) {
      try {
        const remoteInbs = await options.xuiClient.listInbounds(auth);
        const matchInb = remoteInbs.find((i) => i.id === target.inbound_id);
        if (matchInb?.tag !== undefined) {
          remoteInboundTag = matchInb.tag;
        }
        const matchClient = matchInb?.clients.find(
          (c) => c.clientEmail.trim().toLowerCase() === target.client_email.trim().toLowerCase(),
        );
        if (matchClient?.flow !== undefined) {
          remoteClientFlow = matchClient.flow;
        }
      } catch {
        // Fallback to outbound_tag / exclude_from_sub inference
      }
    }
    const inheritedChannelMode = inferExistingPort443ChannelMode({
      outboundTag: target.outbound_tag,
      excludeFromSub: target.exclude_from_sub === 1,
      clientFlow: remoteClientFlow,
    });
    assertResidentialExitAssignable(
      options.database,
      effectiveTargetExitKey,
      accountId,
      {
        nowMs: resolveNow(options.now).getTime(),
        isBackupLeg: isBackupBindingLeg(nextRole, target.client_email),
        sourceIsWgCarrier: inheritedChannelMode === "wg_carrier",
      },
    );
    const blockQuicUdp = shouldBlockQuicUdpForExitKey(
      options.database,
      effectiveTargetExitKey,
    );
    let patched;
    try {
      patched = applySurgicalPort443ClientRoute(snap.xraySettingJson, {
        clientEmail: target.client_email,
        exitKey: effectiveTargetExitKey,
        role: nextRole,
        channelMode: inheritedChannelMode,
        inboundPort: target.inbound_port,
        inboundTag: remoteInboundTag,
        blockQuicUdp,
      });
    } catch (err) {
      throw new TrafficControlDomainError(
        400,
        "invalid_exit_group",
        err instanceof Error ? err.message : "Invalid target residential exit",
      );
    }
    if (patched !== null) {
      if (patch.excludeFromSub === undefined) {
        nextExcludeFromSub = patched.isWgCarrierOnly ? 1 : 0;
      }

      const streamState = evaluateNodeStreamActivity(
        options.database,
        node.id,
        now.getTime(),
      );
      if (streamState.isSafeToRestartXray && getNodeRoutingEvidence(options.database, node.id, resolveNow(options.now).getTime()) === "ready") {
        try {
          await options.xuiClient.updateXrayTemplate(auth, {
            xraySettingJson: patched.xraySettingJson,
            ...(snap.outboundTestUrl !== undefined
              ? { outboundTestUrl: snap.outboundTestUrl }
              : {}),
          });
          snapshotPreviousJson = snap.xraySettingJson;
          snapshotOutboundTestUrl = snap.outboundTestUrl ?? null;
          nextExitGroupKey = patched.exitGroupKey;
          nextOutboundTag = patched.outboundTag;
          nextRouteStatus = "routed";
          nextDesiredExitKey = null;
          setCachedNodeExitGroups(
            options.database,
            node.id,
            parseXrayResidentialTopology(patched.xraySettingJson).exitGroups,
          );
        } catch (err) {
          throw new TrafficControlDomainError(
            502,
            "remote_sync_failed",
            err instanceof Error ? err.message : "Failed to update Xray routing",
          );
        }
      } else {
        nextRouteStatus = "pending_idle_apply";
        nextDesiredExitKey = patched.exitGroupKey;
        deferredReason = streamState.summary ?? "Active stream on relay node";
      }
    }
  }

  if (patch.comment !== undefined) {
    nextComment = patch.comment.trim().slice(0, 120);
    try {
      await options.xuiClient.updateInboundClientComment(auth, {
        inboundId: target.inbound_id,
        clientUuid: target.client_uuid,
        clientEmail: target.client_email,
        comment: nextComment,
      });
      const inbounds = await options.xuiClient.listInbounds(auth);
      nextInboundRemark =
        inbounds.find((i) => i.id === target.inbound_id)?.remark ??
        nextInboundRemark;
    } catch (err) {
      throw new TrafficControlDomainError(
        502,
        "remote_sync_failed",
        err instanceof Error ? err.message : "Failed to update comment on 3x-ui",
      );
    }
  }

  if (patch.enabled !== undefined) {
    try {
      await options.xuiClient.bulkSetEnable(
        auth,
        [target.client_email],
        patch.enabled,
      );
      nextEnabled = patch.enabled;
    } catch (err) {
      throw new TrafficControlDomainError(
        502,
        "remote_sync_failed",
        err instanceof Error ? err.message : "Failed to toggle leg on 3x-ui",
      );
    }
  }

  const tx = options.database.transaction(() => {
    if (snapshotPreviousJson !== null) {
      options.database
        .prepare(
          `INSERT INTO xui_routing_snapshots (
             node_id, actor_admin_id, reason, previous_xray_json, outbound_test_url, created_at
           ) VALUES (?, ?, ?, ?, ?, ?)`,
        )
        .run(
          node.id,
          adminUserId,
          `switch_exit:${target.client_email}->${nextExitGroupKey ?? ""}`,
          snapshotPreviousJson,
          snapshotOutboundTestUrl,
          nowIso,
        );
    }
    options.database
      .prepare(
        `UPDATE traffic_account_bindings
         SET inbound_remark = ?,
             client_comment = ?,
             role = ?,
             remote_enabled = ?,
             email_mismatch_alert = ?,
             exit_group_key = ?,
             outbound_tag = ?,
             route_status = ?,
             desired_exit_group_key = ?,
             exclude_from_sub = ?,
             updated_at = ?
         WHERE id = ?`,
      )
      .run(
        nextInboundRemark,
        nextComment,
        nextRole,
        nextEnabled ? 1 : 0,
        nextEmailAlert,
        nextExitGroupKey,
        nextOutboundTag,
        nextRouteStatus,
        nextDesiredExitKey,
        nextExcludeFromSub,
        nowIso,
        bindingId,
      );
    recordTrafficEvent(options.database, {
      accountId,
      nodeId: target.node_id,
      eventType:
        patch.targetExitKey !== undefined
          ? nextRouteStatus === "pending_idle_apply"
            ? "route_deferred_live_stream"
            : "binding_exit_switched"
          : patch.enabled !== undefined
            ? patch.enabled
              ? "binding_enabled"
              : "binding_disabled"
            : patch.comment !== undefined
              ? "binding_comment_synced"
              : "binding_updated",
      actorAdminId: adminUserId,
      summary:
        patch.targetExitKey !== undefined && nextRouteStatus === "pending_idle_apply"
          ? `Deferred exit switch ${target.node_code}/${target.client_email} -> ${nextDesiredExitKey ?? ""} until node is stream-idle (${deferredReason ?? "live protection"})`
          : `Updated leg ${target.node_code}:${target.inbound_port}/${target.client_email} (role=${nextRole}, enabled=${nextEnabled}, exit=${nextExitGroupKey ?? "n/a"}, sub=${nextExcludeFromSub === 0})`,
      details: {
        clientEmail: target.client_email,
        comment: nextComment,
        role: nextRole,
        enabled: nextEnabled,
        exitGroupKey: nextExitGroupKey,
        routeStatus: nextRouteStatus,
        desiredExitGroupKey: nextDesiredExitKey,
        excludeFromSub: nextExcludeFromSub === 1,
      },
      createdAt: nowIso,
    });
  });
  tx();
  invalidateBindingShareLinksCache(options.database, bindingId);

  return getTrafficAccountOrThrow(options.database, accountId, options.now).view;
}

export async function hydrateNodeTopologiesIfUncached(
  options: Pick<
    TrafficServiceRuntimeOptions,
    "database" | "encKeyring" | "xuiClient" | "now"
  >,
): Promise<void> {
  if (options.xuiClient.getXrayTemplate === undefined) return;
  const cacheMap = getNodeExitGroupsMap(options.database);
  const enabledNodes = options.database
    .prepare("SELECT * FROM xui_nodes WHERE is_enabled = 1 ORDER BY id ASC")
    .all() as XuiNodeRow[];
  const uncached = enabledNodes.filter((n) => !cacheMap.has(n.id));
  if (uncached.length === 0) return;

  const nowIso = resolveNow(options.now).toISOString();
  await Promise.all(
    uncached.map(async (node) => {
      try {
        const auth = decryptNodeAuth(node, options.encKeyring);
        if (
          (node.relay_ip === null || node.relay_ip.trim() === "") &&
          node.relay_domain !== null &&
          node.relay_domain.trim() !== ""
        ) {
          const resolvedIp = await tryAutoResolvePublicDomainIp(node.relay_domain);
          if (resolvedIp !== null) {
            options.database
              .prepare("UPDATE xui_nodes SET relay_ip = ? WHERE id = ? AND (relay_ip IS NULL OR relay_ip = '')")
              .run(resolvedIp, node.id);
          }
        }
        const snap = await options.xuiClient.getXrayTemplate!(auth);
        if (snap === null) {
          cacheMap.set(node.id, []);
          return;
        }
        const parsedTopo = parseXrayResidentialTopology(snap.xraySettingJson);
        cacheMap.set(node.id, parsedTopo.exitGroups);

        const nodeBindings = options.database
          .prepare(
            "SELECT id, inbound_port, client_email, route_status, exit_group_key FROM traffic_account_bindings WHERE node_id = ?",
          )
          .all(node.id) as Array<{
          readonly id: number;
          readonly inbound_port: number;
          readonly client_email: string;
          readonly route_status: XuiClientRouteStatus;
          readonly exit_group_key: string | null;
        }>;
        const updateStmt = options.database.prepare(
          `UPDATE traffic_account_bindings
           SET exit_group_key = ?, outbound_tag = ?, route_status = ?,
               exclude_from_sub = CASE WHEN ? = 1 AND exit_group_key IS NULL THEN 1 ELSE exclude_from_sub END,
               updated_at = ?
           WHERE id = ?`,
        );
        for (const b of nodeBindings) {
          if (b.route_status === "pending_idle_apply") continue;
          const resolved = parsedTopo.resolveClient({
            inboundPort: b.inbound_port,
            clientEmail: b.client_email,
          });
          updateStmt.run(
            resolved.exitGroupKey,
            resolved.outboundTag,
            resolved.routeStatus,
            resolved.isWgCarrierOnly ? 1 : 0,
            nowIso,
            b.id,
          );
        }
      } catch {
        cacheMap.set(node.id, []);
      }
    }),
  );
}

export function listResidentialExitTopologies(
  database: DatabaseConnection,
  now?: () => Date,
): readonly ResidentialExitTopologyView[] {
  const notesMap = readExitNotesMap(database);
  const accounts = listTrafficAccounts(database, now);
  const nodes = database
    .prepare(
      "SELECT id, code, label, region, relay_domain, relay_ip, public_host FROM xui_nodes ORDER BY code ASC",
    )
    .all() as Array<{
    readonly id: number;
    readonly code: string;
    readonly label: string;
    readonly region: string | null;
    readonly relay_domain: string | null;
    readonly relay_ip: string | null;
    readonly public_host: string | null;
  }>;
  const nodeInfoById = new Map<number, ResidentialExitRelaySummaryView>();
  for (const n of nodes) {
    nodeInfoById.set(n.id, {
      nodeId: n.id,
      nodeCode: n.code,
      nodeLabel: n.label,
      nodeRegion: n.region ?? null,
      nodeDomain: n.relay_domain ?? null,
      nodeIp: n.relay_ip ?? null,
      relayHost: n.relay_ip ?? n.relay_domain ?? n.public_host ?? null,
    });
  }

  interface MutableAccountMount {
    readonly accountId: number;
    readonly accountKey: string;
    readonly displayName: string;
    readonly linkedOwnerEmail: string | null;
    readonly status: TrafficAccountStatus;
    readonly isCurrentlyStreaming: boolean;
    readonly nodeCodes: Set<string>;
    readonly clientEmails: Set<string>;
    isPendingApply: boolean;
  }

  interface MutableExitEntry {
    readonly exitKey: string;
    targetHost: string;
    readonly nodeIds: Set<number>;
    readonly nodeCodes: Set<string>;
    readonly liveTags: Set<string>;
    readonly appTags: Set<string>;
    readonly wgTags: Set<string>;
    readonly primaryAccounts: Map<number, MutableAccountMount>;
    readonly backupAccounts: Map<number, MutableAccountMount>;
  }

  const exitMap = new Map<string, MutableExitEntry>();
  const ensureExit = (rawKey: string, targetHost?: string): MutableExitEntry => {
    const keyLower = rawKey.trim().toLowerCase();
    let existing = exitMap.get(keyLower);
    if (existing === undefined) {
      existing = {
        exitKey: keyLower,
        targetHost: (targetHost ?? rawKey).trim(),
        nodeIds: new Set<number>(),
        nodeCodes: new Set<string>(),
        liveTags: new Set<string>(),
        appTags: new Set<string>(),
        wgTags: new Set<string>(),
        primaryAccounts: new Map<number, MutableAccountMount>(),
        backupAccounts: new Map<number, MutableAccountMount>(),
      };
      exitMap.set(keyLower, existing);
    }
    return existing;
  };

  for (const n of nodes) {
    const groups = getCachedNodeExitGroups(database, n.id);
    for (const g of groups) {
      const entry = ensureExit(g.exitKey, g.targetHost);
      entry.nodeIds.add(n.id);
      entry.nodeCodes.add(n.code);
      if (g.liveTag !== null) entry.liveTags.add(g.liveTag);
      if (g.appTag !== null) entry.appTags.add(g.appTag);
      if (g.wgTag !== null) entry.wgTags.add(g.wgTag);
    }
  }

  for (const acct of accounts) {
    for (const b of acct.bindings) {
      const effectiveKey = b.exitGroupKey ?? b.desiredExitGroupKey;
      if (effectiveKey === null || effectiveKey.trim().length === 0) continue;
      const entry = ensureExit(effectiveKey);
      entry.nodeIds.add(b.nodeId);
      entry.nodeCodes.add(b.nodeCode);
      if (b.outboundTag !== null) {
        if (/-live$/i.test(b.outboundTag)) entry.liveTags.add(b.outboundTag);
        else if (/-wg$/i.test(b.outboundTag)) entry.wgTags.add(b.outboundTag);
        else entry.appTags.add(b.outboundTag);
      }
      const isPending =
        b.routeStatus === "pending_idle_apply" && b.exitGroupKey === null;

      if (b.isBackupExit) {
        if (!entry.primaryAccounts.has(acct.id)) {
          let m = entry.backupAccounts.get(acct.id);
          if (m === undefined) {
            m = {
              accountId: acct.id,
              accountKey: acct.accountKey,
              displayName: acct.displayName,
              linkedOwnerEmail: acct.linkedOwnerEmail,
              status: acct.status,
              isCurrentlyStreaming: acct.isCurrentlyStreaming,
              nodeCodes: new Set<string>(),
              clientEmails: new Set<string>(),
              isPendingApply: isPending,
            };
            entry.backupAccounts.set(acct.id, m);
          }
          m.nodeCodes.add(b.nodeCode);
          m.clientEmails.add(b.clientEmail);
          if (!isPending) m.isPendingApply = false;
        }
      } else {
        entry.backupAccounts.delete(acct.id);
        let m = entry.primaryAccounts.get(acct.id);
        if (m === undefined) {
          m = {
            accountId: acct.id,
            accountKey: acct.accountKey,
            displayName: acct.displayName,
            linkedOwnerEmail: acct.linkedOwnerEmail,
            status: acct.status,
            isCurrentlyStreaming: acct.isCurrentlyStreaming,
            nodeCodes: new Set<string>(),
            clientEmails: new Set<string>(),
            isPendingApply: isPending,
          };
          entry.primaryAccounts.set(acct.id, m);
        }
        m.nodeCodes.add(b.nodeCode);
        m.clientEmails.add(b.clientEmail);
        if (!isPending) m.isPendingApply = false;
      }
    }
  }

  const toMountList = (
    map: ReadonlyMap<number, MutableAccountMount>,
  ): readonly ResidentialExitAccountMountView[] =>
    Array.from(map.values()).map((m) => ({
      accountId: m.accountId,
      accountKey: m.accountKey,
      displayName: m.displayName,
      linkedOwnerEmail: m.linkedOwnerEmail,
      status: m.status,
      isCurrentlyStreaming: m.isCurrentlyStreaming,
      nodeCodes: Array.from(m.nodeCodes).sort(),
      clientEmails: Array.from(m.clientEmails).sort(),
      isPendingApply: m.isPendingApply,
    }));

  return Array.from(exitMap.values())
    .sort((a, b) => a.exitKey.localeCompare(b.exitKey))
    .map((e) => {
      const exitMeta = resolveExitAddressMeta(e.exitKey, notesMap, e.targetHost);
      const sortedNodeIds = Array.from(e.nodeIds).sort((a, b) => a - b);
      const relays = sortedNodeIds
        .map((nid) => nodeInfoById.get(nid))
        .filter((x): x is ResidentialExitRelaySummaryView => x !== undefined);
      return {
        exitKey: e.exitKey,
        targetHost: e.targetHost,
        note: exitMeta.note,
        region: exitMeta.region,
        exitDomain: exitMeta.exitDomain,
        exitIp: exitMeta.exitIp,
        displayLabel: exitMeta.displayLabel ?? e.targetHost,
        nodeIds: sortedNodeIds,
        nodeCodes: Array.from(e.nodeCodes).sort(),
        relays,
        liveTags: Array.from(e.liveTags),
        appTags: Array.from(e.appTags),
        wgTags: Array.from(e.wgTags),
        primaryAccounts: toMountList(e.primaryAccounts),
        backupAccounts: toMountList(e.backupAccounts),
      };
    });
}

export function upsertResidentialExitNote(
  database: DatabaseConnection,
  exitKeyRaw: string,
  inputOrLabel:
    | string
    | {
        readonly label?: string | null;
        readonly region?: string | null;
        readonly exitDomain?: string | null;
        readonly exitIp?: string | null;
      },
  adminUserId: number,
  now?: () => Date,
): {
  readonly exitKey: string;
  readonly note: string | null;
  readonly region: string | null;
  readonly exitDomain: string | null;
  readonly exitIp: string | null;
} {
  const exitKey = exitKeyRaw.trim().toLowerCase();
  if (exitKey.length === 0 || exitKey.length > 120 || /[\s/\\?#]/.test(exitKey)) {
    throw new TrafficControlDomainError(400, "invalid_exit_key");
  }
  const existing = queryFirst<{
    readonly label: string;
    readonly region: string | null;
    readonly exit_domain: string | null;
    readonly exit_ip: string | null;
  }>(
    database,
    "SELECT label, region, exit_domain, exit_ip FROM xui_exit_notes WHERE exit_key = ?",
    exitKey,
  );
  const inputObj =
    typeof inputOrLabel === "string" ? { label: inputOrLabel } : inputOrLabel;
  const label =
    inputObj.label !== undefined
      ? (normalizeOptionalMetaText(inputObj.label, 80, "invalid_exit_label") ?? "")
      : (existing?.label ?? "");
  const region =
    inputObj.region !== undefined
      ? normalizeOptionalMetaText(inputObj.region, 80, "invalid_exit_region")
      : (existing?.region ?? null);
  const exitDomain =
    inputObj.exitDomain !== undefined
      ? normalizeOptionalMetaText(inputObj.exitDomain, 120, "invalid_exit_domain")
      : (existing?.exit_domain ?? null);
  const exitIp =
    inputObj.exitIp !== undefined
      ? normalizeOptionalMetaText(inputObj.exitIp, 64, "invalid_exit_ip")
      : (existing?.exit_ip ?? null);
  const nowIso = resolveNow(now).toISOString();

  const isEmptyAll =
    label.length === 0 &&
    region === null &&
    exitDomain === null &&
    exitIp === null;

  const tx = database.transaction(() => {
    if (isEmptyAll) {
      database
        .prepare("DELETE FROM xui_exit_notes WHERE exit_key = ?")
        .run(exitKey);
    } else {
      database
        .prepare(
          `INSERT INTO xui_exit_notes (exit_key, label, region, exit_domain, exit_ip, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(exit_key) DO UPDATE SET
             label = excluded.label,
             region = excluded.region,
             exit_domain = excluded.exit_domain,
             exit_ip = excluded.exit_ip,
             updated_at = excluded.updated_at`,
        )
        .run(exitKey, label, region, exitDomain, exitIp, nowIso, nowIso);
    }
    recordTrafficEvent(database, {
      eventType: "exit_note_updated",
      actorAdminId: adminUserId,
      summary: !isEmptyAll
        ? `Updated residential exit metadata ${exitKey} -> ${[label, region, exitDomain, exitIp].filter(Boolean).join(" / ")}`
        : `Cleared residential exit metadata for ${exitKey}`,
      details: {
        exitKey,
        label: label.length > 0 ? label : null,
        region,
        exitDomain,
        exitIp,
      },
      createdAt: nowIso,
    });
  });
  tx();

  return {
    exitKey,
    note: label.length > 0 ? label : null,
    region,
    exitDomain,
    exitIp,
  };
}

export async function searchClientsAcrossNodes(
  options: Pick<
    TrafficServiceRuntimeOptions,
    "database" | "encKeyring" | "xuiClient"
  >,
  rawQuery?: string,
): Promise<{
  readonly items: readonly CrossNodeClientSearchItem[];
  readonly nodeErrors: ReadonlyArray<{
    readonly nodeId: number;
    readonly nodeCode: string;
    readonly error: string;
  }>;
}> {
  const q = (rawQuery ?? "").trim().toLowerCase();
  const notesMap = readExitNotesMap(options.database);
  const enabledNodes = options.database
    .prepare("SELECT * FROM xui_nodes WHERE is_enabled = 1 ORDER BY code ASC")
    .all() as XuiNodeRow[];

  const boundRows = options.database
    .prepare(
      `SELECT b.node_id, b.client_email, b.client_uuid,
              ta.id AS account_id, ta.account_key, ta.display_name,
              COALESCE(su.email, gu.email) AS owner_email
       FROM traffic_account_bindings b
       JOIN traffic_accounts ta ON ta.id = b.account_id
       LEFT JOIN services svc ON svc.id = ta.service_id
       LEFT JOIN payments pay ON pay.id = svc.payment_id
       LEFT JOIN orders ord ON ord.id = pay.order_id
       LEFT JOIN users su ON su.id = ord.user_id
       LEFT JOIN admin_grants ag ON ag.id = ta.grant_id
       LEFT JOIN users gu ON gu.id = ag.user_id`,
    )
    .all() as Array<{
    readonly node_id: number;
    readonly client_email: string;
    readonly client_uuid: string;
    readonly account_id: number;
    readonly account_key: string;
    readonly display_name: string;
    readonly owner_email: string | null;
  }>;

  const boundByNodeEmail = new Map<string, (typeof boundRows)[number]>();
  const boundByNodeUuid = new Map<string, (typeof boundRows)[number]>();
  for (const r of boundRows) {
    boundByNodeEmail.set(`${r.node_id}:${r.client_email.toLowerCase()}`, r);
    boundByNodeUuid.set(`${r.node_id}:${r.client_uuid.toLowerCase()}`, r);
  }

  const items: CrossNodeClientSearchItem[] = [];
  const nodeErrors: Array<{
    readonly nodeId: number;
    readonly nodeCode: string;
    readonly error: string;
  }> = [];

  await Promise.all(
    enabledNodes.map(async (node) => {
      let inbounds: readonly XuiInboundSummary[];
      let parsedTopo: XuiParsedResidentialTopology | null = null;
      try {
        const auth = decryptNodeAuth(node, options.encKeyring);
        inbounds = await options.xuiClient.listInbounds(auth);
        if (options.xuiClient.getXrayTemplate !== undefined) {
          try {
            const snap = await options.xuiClient.getXrayTemplate(auth);
            if (snap !== null) {
              parsedTopo = parseXrayResidentialTopology(snap.xraySettingJson);
              setCachedNodeExitGroups(
                options.database,
                node.id,
                parsedTopo.exitGroups,
              );
            }
          } catch {
            parsedTopo = null;
          }
        }
      } catch (err) {
        nodeErrors.push({
          nodeId: node.id,
          nodeCode: node.code,
          error: err instanceof Error ? err.message.slice(0, 140) : "Query failed",
        });
        return;
      }

      for (const inb of inbounds) {
        if (!inb.enabled) continue;
        for (const c of inb.clients) {
          if (
            isProtectedProbeIdentifier({
              inboundPort: c.inboundPort,
              inboundRemark: c.inboundRemark,
              clientComment: c.comment,
              clientEmail: c.clientEmail,
            })
          ) {
            continue;
          }
          const bound =
            boundByNodeEmail.get(`${node.id}:${c.clientEmail.toLowerCase()}`) ??
            boundByNodeUuid.get(`${node.id}:${c.clientUuid.toLowerCase()}`) ??
            null;
          const resolved =
            parsedTopo !== null
              ? parsedTopo.resolveClient({
                  inboundPort: c.inboundPort,
                  clientEmail: c.clientEmail,
                })
              : {
                  routeStatus: "unknown" as const,
                  exitGroupKey: null,
                  outboundTag: null,
                  isWgCarrierOnly: false,
                };
          const exitMeta = resolveExitAddressMeta(resolved.exitGroupKey, notesMap);
          const exitLabel = exitMeta.displayLabel;

          if (q.length > 0) {
            const haystack = [
              node.code,
              node.label,
              node.region ?? "",
              node.relay_domain ?? "",
              node.relay_ip ?? "",
              node.public_host ?? "",
              c.clientEmail,
              c.comment,
              c.inboundRemark,
              c.clientUuid,
              resolved.exitGroupKey ?? "",
              exitLabel ?? "",
              exitMeta.region ?? "",
              exitMeta.exitDomain ?? "",
              exitMeta.exitIp ?? "",
              resolved.outboundTag ?? "",
              bound?.account_key ?? "",
              bound?.display_name ?? "",
              bound?.owner_email ?? "",
            ]
              .join(" ")
              .toLowerCase();
            if (!haystack.includes(q)) continue;
          }

          items.push({
            nodeId: node.id,
            nodeCode: node.code,
            nodeLabel: node.label,
            nodeRegion: node.region ?? null,
            nodeDomain: node.relay_domain ?? null,
            nodeIp: node.relay_ip ?? null,
            nodeRelayHost:
              node.relay_ip ?? node.relay_domain ?? node.public_host ?? null,
            inboundId: c.inboundId,
            inboundPort: c.inboundPort,
            inboundProtocol: c.inboundProtocol,
            inboundRemark: c.inboundRemark,
            clientUuid: c.clientUuid,
            clientEmail: c.clientEmail,
            comment: c.comment,
            remoteEnabled: c.enabled,
            currentUsed2xBytes: (c.rawUp + c.rawDown) * node.billing_multiplier,
            exitGroupKey: resolved.exitGroupKey,
            exitLabel,
            exitRegion: exitMeta.region,
            exitDomain: exitMeta.exitDomain,
            exitIp: exitMeta.exitIp,
            outboundTag: resolved.outboundTag,
            routeStatus: resolved.routeStatus,
            isWgCarrierOnly: resolved.isWgCarrierOnly,
            boundAccountId: bound?.account_id ?? null,
            boundAccountKey: bound?.account_key ?? null,
            boundDisplayName: bound?.display_name ?? null,
            boundOwnerEmail: bound?.owner_email ?? null,
          });
        }
      }
    }),
  );

  items.sort((a, b) => {
    if ((a.boundAccountId === null) !== (b.boundAccountId === null)) {
      return a.boundAccountId === null ? -1 : 1;
    }
    const nodeCmp = a.nodeCode.localeCompare(b.nodeCode);
    if (nodeCmp !== 0) return nodeCmp;
    return a.clientEmail.localeCompare(b.clientEmail);
  });

  return {
    items: items.slice(0, 120),
    nodeErrors,
  };
}

async function applyPendingRoutesForNode(
  options: Pick<
    TrafficServiceRuntimeOptions,
    "database" | "encKeyring" | "xuiClient" | "now"
  >,
  nodeId: number,
  params: {
    readonly force?: boolean;
    readonly actorAdminId?: number | null;
  } = {},
): Promise<{
  readonly appliedCount: number;
  readonly deferred: boolean;
  readonly reason: string | null;
}> {
  const node = queryFirst<XuiNodeRow>(
    options.database,
    "SELECT * FROM xui_nodes WHERE id = ?",
    nodeId,
  );
  if (node === undefined) {
    throw new TrafficControlDomainError(404, "node_not_found");
  }
  const pendingRows = options.database
    .prepare(
      `SELECT b.id, b.account_id, b.inbound_id, b.inbound_port, b.remote_enabled,
              b.client_email, b.role, b.outbound_tag, b.exclude_from_sub, b.desired_exit_group_key,
              a.status AS account_status
       FROM traffic_account_bindings b
       JOIN traffic_accounts a ON a.id = b.account_id
       WHERE b.node_id = ? AND b.route_status = 'pending_idle_apply' AND b.desired_exit_group_key IS NOT NULL
         AND NOT EXISTS (SELECT 1 FROM router_slot_leases slot WHERE slot.account_id=b.account_id)
       ORDER BY b.id ASC`,
    )
    .all(nodeId) as Array<{
    readonly id: number;
    readonly account_id: number;
    readonly inbound_id: number;
    readonly inbound_port: number;
    readonly remote_enabled: 0 | 1;
    readonly client_email: string;
    readonly role: TrafficBindingRole;
    readonly outbound_tag: string | null;
    readonly exclude_from_sub: 0 | 1;
    readonly desired_exit_group_key: string;
    readonly account_status: TrafficAccountStatus;
  }>;

  if (pendingRows.length === 0) {
    return { appliedCount: 0, deferred: false, reason: null };
  }

  const now = resolveNow(options.now);
  requireNodeRoutingEvidence(options.database, nodeId, now.getTime());
  const nowIso = now.toISOString();
  const streamState = evaluateNodeStreamActivity(
    options.database,
    nodeId,
    now.getTime(),
  );
  if (streamState.routeSilencePending || !streamState.isSafeToRestartXray && params.force !== true) {
    return {
      appliedCount: 0,
      deferred: true,
      reason: streamState.summary ?? "Active stream detected on relay node",
    };
  }

  if (
    options.xuiClient.getXrayTemplate === undefined ||
    options.xuiClient.updateXrayTemplate === undefined
  ) {
    throw new TrafficControlDomainError(
      409,
      "xray_routing_template_unavailable",
    );
  }

  const auth = decryptNodeAuth(node, options.encKeyring);
  const snap = await options.xuiClient.getXrayTemplate(auth);
  if (snap === null) {
    throw new TrafficControlDomainError(
      409,
      "xray_routing_template_unavailable",
    );
  }

  let workingJson = snap.xraySettingJson;

  // Sweep stale per-user entries for clients deleted while the node was streaming, and capture live client flow & inbound tags
  const clientFlowByEmail = new Map<string, string>();
  const inboundTagById = new Map<number, string>();
  try {
    const liveInbounds = await options.xuiClient.listInbounds(auth);
    const activeUsersAllInbounds = new Set<string>();
    for (const inb of liveInbounds) {
      if (!inb.enabled) continue;
      if (inb.tag !== undefined) {
        inboundTagById.set(inb.id, inb.tag);
      }
      for (const c of inb.clients) {
        const emailLower = c.clientEmail.trim().toLowerCase();
        activeUsersAllInbounds.add(emailLower);
        if (c.flow !== undefined) {
          clientFlowByEmail.set(emailLower, c.flow);
        }
      }
    }
    if (activeUsersAllInbounds.size > 0) {
      const fixedEmails = knownRouterFixedEmails(options.database,nodeId);
      const parsedObj = JSON.parse(workingJson) as {
        routing?: { rules?: Array<{ inboundTag?: unknown; user?: unknown }> };
      };
      const deadRuleUsers = new Set<string>();
      for (const rule of parsedObj.routing?.rules ?? []) {
        if (Array.isArray(rule.user)) {
          for (const u of rule.user) {
            const s = String(u).trim();
            if (s !== "" && !activeUsersAllInbounds.has(s.toLowerCase()) && !fixedEmails.has(s.toLowerCase())) {
              deadRuleUsers.add(s);
            }
          }
        }
      }
      for (const deadEmail of deadRuleUsers) {
        workingJson = removeSurgicalPort443ClientRoute(workingJson, deadEmail);
      }
    }
  } catch {
    // Non-fatal hygiene sweep
  }

  const appliedResults: Array<{
    readonly bindingId: number;
    readonly accountId: number;
    readonly clientEmail: string;
    readonly requestedExitKey: string;
    readonly usesWgCarrier: boolean;
    readonly exitGroupKey: string;
    readonly outboundTag: string;
    readonly shouldAutoEnableRemote: boolean;
  }> = [];

  for (const row of pendingRows) {
    const inheritedChannelMode = inferExistingPort443ChannelMode({
      outboundTag: row.outbound_tag,
      excludeFromSub: row.exclude_from_sub === 1,
      clientFlow:
        clientFlowByEmail.get(row.client_email.trim().toLowerCase()) ?? null,
    });
    try {
      assertResidentialExitAssignable(options.database, row.desired_exit_group_key, row.account_id, {
        isBackupLeg: isBackupBindingLeg(row.role, row.client_email),
        sourceIsWgCarrier: inheritedChannelMode === "wg_carrier",
        nowMs: resolveNow(options.now).getTime(),
      });
    } catch (error) {
      if (error instanceof TrafficControlDomainError && error.code === "exit_upstream_expired") continue;
      throw error;
    }
    const patched = applySurgicalPort443ClientRoute(workingJson, {
      clientEmail: row.client_email,
      exitKey: row.desired_exit_group_key,
      role: row.role,
      channelMode: inheritedChannelMode,
      inboundPort: row.inbound_port,
      inboundTag: inboundTagById.get(row.inbound_id) ?? null,
      blockQuicUdp: shouldBlockQuicUdpForExitKey(
        options.database,
        row.desired_exit_group_key,
      ),
    });
    workingJson = patched.xraySettingJson;
    appliedResults.push({
      bindingId: row.id,
      accountId: row.account_id,
      clientEmail: row.client_email,
      requestedExitKey: row.desired_exit_group_key,
      usesWgCarrier: inheritedChannelMode === "wg_carrier",
      exitGroupKey: patched.exitGroupKey,
      outboundTag: patched.outboundTag,
      shouldAutoEnableRemote:
        row.remote_enabled === 0 &&
        row.account_status === "active",
    });
  }

  if (appliedResults.length === 0) {
    return { appliedCount: 0, deferred: true, reason: "exit_upstream_expired" };
  }
  requireNodeRoutingEvidence(options.database, nodeId, resolveNow(options.now).getTime());
  for (const pending of appliedResults) {
    assertResidentialExitAssignable(options.database, pending.requestedExitKey, pending.accountId, {
      sourceIsWgCarrier: pending.usesWgCarrier, expiryOnly: true, nowMs: resolveNow(options.now).getTime(),
    });
  }
  await options.xuiClient.updateXrayTemplate(auth, {
    xraySettingJson: workingJson,
    ...(snap.outboundTestUrl !== undefined
      ? { outboundTestUrl: snap.outboundTestUrl }
      : {}),
  });

  // Auto-enable any safe-hold clients that were created disabled on non-blackholed ports during active broadcasts!
  const emailsToAutoEnable = appliedResults
    .filter((r) => r.shouldAutoEnableRemote)
    .map((r) => r.clientEmail);
  let autoEnabledSucceeded = false;
  if (emailsToAutoEnable.length > 0) {
    try {
      await options.xuiClient.bulkSetEnable(auth, emailsToAutoEnable, true);
      autoEnabledSucceeded = true;
    } catch {
      autoEnabledSucceeded = false;
    }
  }

  setCachedNodeExitGroups(
    options.database,
    nodeId,
    parseXrayResidentialTopology(workingJson).exitGroups,
  );

  const tx = options.database.transaction(() => {
    options.database
      .prepare(
        `INSERT INTO xui_routing_snapshots (
           node_id, actor_admin_id, reason, previous_xray_json, outbound_test_url, created_at
         ) VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .run(
        nodeId,
        params.actorAdminId ?? null,
        `apply_pending_routes:${appliedResults.map((r) => r.clientEmail).join(",")}`,
        snap.xraySettingJson,
        snap.outboundTestUrl ?? null,
        nowIso,
      );

    const updateStmt = options.database.prepare(
      `UPDATE traffic_account_bindings
       SET exit_group_key = ?, outbound_tag = ?, route_status = 'routed',
           desired_exit_group_key = NULL,
           remote_enabled = CASE WHEN ? = 1 THEN 1 ELSE remote_enabled END,
           updated_at = ?
       WHERE id = ?`,
    );
    for (const r of appliedResults) {
      updateStmt.run(
        r.exitGroupKey,
        r.outboundTag,
        autoEnabledSucceeded && r.shouldAutoEnableRemote ? 1 : 0,
        nowIso,
        r.bindingId,
      );
    }

    recordTrafficEvent(options.database, {
      nodeId,
      eventType: "pending_routes_applied",
      actorAdminId: params.actorAdminId ?? null,
      summary: `Applied ${appliedResults.length} deferred :443 residential route(s) on ${node.code} during stream-idle window`,
      details: {
        appliedCount: appliedResults.length,
        clients: appliedResults.map((r) => ({
          clientEmail: r.clientEmail,
          exitGroupKey: r.exitGroupKey,
          outboundTag: r.outboundTag,
        })),
      },
      createdAt: nowIso,
    });
  });
  tx();

  return {
    appliedCount: appliedResults.length,
    deferred: false,
    reason: null,
  };
}

export async function applyPendingNodeRoutesNow(
  options: Pick<
    TrafficServiceRuntimeOptions,
    "database" | "encKeyring" | "xuiClient" | "now"
  >,
  nodeId: number,
  params: { readonly force?: boolean },
  adminUserId: number,
): Promise<{ readonly appliedCount: number }> {
  const res = await applyPendingRoutesForNode(options, nodeId, {
    force: params.force === true,
    actorAdminId: adminUserId,
  });
  if (res.deferred) {
    throw new TrafficControlDomainError(
      409,
      "node_stream_active_cannot_restart_xray",
      res.reason ?? "Active stream on relay node; wait for off-air window",
    );
  }
  return { appliedCount: res.appliedCount };
}

export async function rollbackLatestNodeRoutingSnapshot(
  options: Pick<
    TrafficServiceRuntimeOptions,
    "database" | "encKeyring" | "xuiClient" | "now"
  >,
  nodeId: number,
  params: { readonly force?: boolean },
  adminUserId: number,
): Promise<{ readonly rolledBackSnapshotId: number }> {
  const node = queryFirst<XuiNodeRow>(
    options.database,
    "SELECT * FROM xui_nodes WHERE id = ?",
    nodeId,
  );
  if (node === undefined) {
    throw new TrafficControlDomainError(404, "node_not_found");
  }
  const latestSnap = queryFirst<{
    readonly id: number;
    readonly reason: string;
    readonly previous_xray_json: string;
    readonly outbound_test_url: string | null;
    readonly created_at: string;
  }>(
    options.database,
    `SELECT id, reason, previous_xray_json, outbound_test_url, created_at
     FROM xui_routing_snapshots
     WHERE node_id = ?
     ORDER BY id DESC
     LIMIT 1`,
    nodeId,
  );
  if (latestSnap === undefined) {
    throw new TrafficControlDomainError(404, "routing_snapshot_not_found");
  }

  const now = resolveNow(options.now);
  requireNodeRoutingEvidence(options.database, nodeId, now.getTime());
  const nowIso = now.toISOString();
  const streamState = evaluateNodeStreamActivity(
    options.database,
    nodeId,
    now.getTime(),
  );
  if (!streamState.isSafeToRestartXray && params.force !== true) {
    throw new TrafficControlDomainError(
      409,
      "node_stream_active_cannot_restart_xray",
      streamState.summary ?? "Active stream on relay node; wait for off-air window",
    );
  }

  if (options.xuiClient.updateXrayTemplate === undefined) {
    throw new TrafficControlDomainError(
      409,
      "xray_routing_template_unavailable",
    );
  }

  const auth = decryptNodeAuth(node, options.encKeyring);
  try {
    await options.xuiClient.updateXrayTemplate(auth, {
      xraySettingJson: latestSnap.previous_xray_json,
      ...(latestSnap.outbound_test_url !== null
        ? { outboundTestUrl: latestSnap.outbound_test_url }
        : {}),
    });
  } catch (err) {
    throw new TrafficControlDomainError(
      502,
      "remote_sync_failed",
      err instanceof Error ? err.message : "Failed to rollback Xray routing snapshot",
    );
  }

  const parsedTopo = parseXrayResidentialTopology(latestSnap.previous_xray_json);
  setCachedNodeExitGroups(options.database, nodeId, parsedTopo.exitGroups);

  const tx = options.database.transaction(() => {
    options.database
      .prepare("DELETE FROM xui_routing_snapshots WHERE id = ?")
      .run(latestSnap.id);

    const nodeBindings = options.database
      .prepare(
        "SELECT id, inbound_port, client_email FROM traffic_account_bindings WHERE node_id = ?",
      )
      .all(nodeId) as Array<{
      readonly id: number;
      readonly inbound_port: number;
      readonly client_email: string;
    }>;
    const updateStmt = options.database.prepare(
      `UPDATE traffic_account_bindings
       SET exit_group_key = ?, outbound_tag = ?, route_status = ?,
           desired_exit_group_key = NULL, updated_at = ?
       WHERE id = ?`,
    );
    for (const b of nodeBindings) {
      const resolved = parsedTopo.resolveClient({
        inboundPort: b.inbound_port,
        clientEmail: b.client_email,
      });
      updateStmt.run(
        resolved.exitGroupKey,
        resolved.outboundTag,
        resolved.routeStatus,
        nowIso,
        b.id,
      );
    }

    recordTrafficEvent(options.database, {
      nodeId,
      eventType: "routing_snapshot_rolled_back",
      actorAdminId: adminUserId,
      summary: `Rolled back ${node.code} Xray routing to snapshot #${latestSnap.id} (prior to ${latestSnap.reason})`,
      details: {
        snapshotId: latestSnap.id,
        priorReason: latestSnap.reason,
        snapshotCreatedAt: latestSnap.created_at,
      },
      createdAt: nowIso,
    });
  });
  tx();

  return { rolledBackSnapshotId: latestSnap.id };
}

export async function updateTrafficBindingComment(
  options: Pick<
    TrafficServiceRuntimeOptions,
    "database" | "encKeyring" | "xuiClient" | "now"
  >,
  accountId: number,
  bindingId: number,
  comment: string,
  adminUserId: number,
): Promise<TrafficAccountView> {
  return updateTrafficBinding(
    options,
    accountId,
    bindingId,
    { comment },
    adminUserId,
  );
}

export async function fetchTrafficBindingShareLinks(
  options: Pick<
    TrafficServiceRuntimeOptions,
    "database" | "encKeyring" | "xuiClient" | "now"
  >,
  accountId: number,
  bindingId: number,
): Promise<{ readonly links: readonly string[] }> {
  const { bindings } = getTrafficAccountOrThrow(
    options.database,
    accountId,
    options.now,
  );
  requireConfirmedAdminDelivery(options.database, accountId);
  const target = bindings.find((b) => b.id === bindingId);
  if (target === undefined) {
    throw new TrafficControlDomainError(404, "binding_not_found");
  }
  if (target.exclude_from_sub === 1 || target.remote_enabled === 0 ||
      target.route_status === "blackhole_blocked" ||
      (target.route_status === "pending_idle_apply" && target.exit_group_key === null)) {
    throw new TrafficControlDomainError(409, "mobile_subscription_unavailable");
  }
  const node = queryFirst<XuiNodeRow>(
    options.database,
    "SELECT * FROM xui_nodes WHERE id = ?",
    target.node_id,
  );
  if (node === undefined) {
    throw new TrafficControlDomainError(404, "node_not_found");
  }
  const auth = decryptNodeAuth(node, options.encKeyring);
  let activeSubId = target.sub_id;
  if (activeSubId.trim() === "" && target.current_up_kbps < LIVE_ACTIVE_UP_KBPS) {
    const backfilledSubId = randomBytes(8).toString("hex");
    try {
      await options.xuiClient.updateInboundClient(auth, {
        inboundId: target.inbound_id,
        clientUuid: target.client_uuid,
        clientEmail: target.client_email,
        patch: { subId: backfilledSubId },
      });
      const nowIso = resolveNow(options.now).toISOString();
      options.database
        .prepare(
          "UPDATE traffic_account_bindings SET sub_id = ?, updated_at = ? WHERE id = ?",
        )
        .run(backfilledSubId, nowIso, target.id);
      activeSubId = backfilledSubId;
    } catch {
      // Fall through to clientEmail lookup if backfill fails
    }
  }
  const fallbackHost =
    node.relay_domain ?? node.relay_ip ?? node.public_host ?? null;
  let links: readonly string[];
  try {
    links = await options.xuiClient.fetchClientSubLinks(auth, {
      clientEmail: target.client_email,
      subId: activeSubId,
      filterClientUuid: target.client_uuid,
      filterInboundId: target.inbound_id,
      fallbackHost,
    });
  } catch (err) {
    throw new TrafficControlDomainError(
      502,
      "remote_sync_failed",
      err instanceof Error
        ? err.message
        : "Failed to fetch client share links from remote 3x-ui node",
    );
  }
  if (links.length > 0) {
    const fingerprint = `${target.node_id}|${target.inbound_id}|${target.client_uuid}|${target.client_email}|${fallbackHost ?? ""}`;
    getBindingShareLinksCacheMap(options.database).set(target.id, {
      nodeId: target.node_id,
      fingerprint,
      links: [...links],
      fetchedAtMs: resolveNow(options.now).getTime(),
    });
  }
  return { links };
}

export function listTrafficControlEvents(
  database: DatabaseConnection,
  options: { readonly accountId?: number; readonly limit?: number } = {},
): readonly TrafficControlEventView[] {
  const limit = Math.min(Math.max(options.limit ?? 50, 1), 200);
  const rows =
    options.accountId !== undefined
      ? (database
          .prepare(
            `SELECT e.*, ta.account_key, n.code AS node_code
             FROM traffic_control_events e
             LEFT JOIN traffic_accounts ta ON ta.id = e.account_id
             LEFT JOIN xui_nodes n ON n.id = e.node_id
             WHERE e.account_id = ?
               AND e.event_type NOT IN ('router_fixed_prepare_started','router_fixed_prepared','router_delivery_internal','router_managed_meter_internal','field_fleet_inventory_state','field_fleet_receipt_state')
             ORDER BY e.created_at DESC, e.id DESC
             LIMIT ?`,
          )
          .all(options.accountId, limit) as Array<Record<string, unknown>>)
      : (database
          .prepare(
            `SELECT e.*, ta.account_key, n.code AS node_code
             FROM traffic_control_events e
             LEFT JOIN traffic_accounts ta ON ta.id = e.account_id
             LEFT JOIN xui_nodes n ON n.id = e.node_id
             WHERE e.event_type NOT IN ('router_fixed_prepare_started','router_fixed_prepared','router_delivery_internal','router_managed_meter_internal','field_fleet_inventory_state','field_fleet_receipt_state')
             ORDER BY e.created_at DESC, e.id DESC
             LIMIT ?`,
          )
          .all(limit) as Array<Record<string, unknown>>);

  return rows.map((r) => {
    let details: Record<string, unknown> = {};
    try {
      const parsed: unknown = JSON.parse(String(r.details_json ?? "{}"));
      if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
        details = parsed as Record<string, unknown>;
      }
    } catch {
      details = {};
    }
    return {
      id: Number(r.id),
      accountId: typeof r.account_id === "number" ? r.account_id : null,
      accountKey: typeof r.account_key === "string" ? r.account_key : null,
      nodeId: typeof r.node_id === "number" ? r.node_id : null,
      nodeCode: typeof r.node_code === "string" ? r.node_code : null,
      eventType: String(r.event_type),
      actorAdminId: typeof r.actor_admin_id === "number" ? r.actor_admin_id : null,
      summary: String(r.summary),
      details,
      createdAt: String(r.created_at),
    };
  });
}

// Export internal helpers needed by traffic-poller.ts
export const __trafficInternal = Object.freeze({
  queryFirst,
  readSettingsRow,
  decryptOptionalWebhook,
  decryptNodeAuth,
  decryptNodeOfflineTarget,
  computeEffectiveExpiry,
  reconcileAccountRemoteCaps,
  recordNodeClientRawSpeeds,
  setCachedNodeExitGroups,
  applyPendingRoutesForNode,
  tryAutoResolvePublicDomainIp,
  JOINED_ACCOUNTS_QUERY,
});
