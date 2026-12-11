export type TrafficEnforceMode = "observe_only" | "auto_enforce";
export type TrafficAccountStatus =
  | "active"
  | "pending_offair_disable"
  | "disabled_quota"
  | "disabled_expired"
  | "disabled_manual";
export type TrafficBindingRole = "primary" | "live" | "app" | "backup";
export type TrafficClientRouteStatus =
  | "unknown"
  | "routed"
  | "pending_idle_apply"
  | "blackhole_blocked"
  | "direct_datacenter_leak";

export const PENDING_SERVICE_PREFILL_STORAGE_KEY =
  "nsp.adminTraffic.prefillServiceId";

export interface AdminTrafficSettings {
  readonly enforceMode: TrafficEnforceMode;
  readonly pollIntervalSec: number;
  readonly hasWebhook: boolean;
  readonly maskedWebhookUrl: string | null;
  readonly circuitBreakerTrippedAt: string | null;
  readonly circuitBreakerReason: string | null;
  readonly updatedAt: string;
}

export interface AdminXuiNodeExitSummary {
  readonly exitKey: string;
  readonly targetHost: string;
  readonly note: string | null;
  readonly region?: string | null;
  readonly exitDomain?: string | null;
  readonly exitIp?: string | null;
  readonly displayLabel: string;
  readonly liveTag: string | null;
  readonly appTag: string | null;
  readonly wgTag: string | null;
  readonly primaryAccountCount: number;
  readonly backupAccountCount: number;
  readonly primaryAccountNames: readonly string[];
  readonly backupAccountNames: readonly string[];
}

export interface AdminResidentialExitAccountMount {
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

export interface AdminResidentialExitRelaySummary {
  readonly nodeId: number;
  readonly nodeCode: string;
  readonly nodeLabel: string;
  readonly nodeRegion?: string | null;
  readonly nodeDomain?: string | null;
  readonly nodeIp?: string | null;
  readonly relayHost: string | null;
}

export interface AdminResidentialExitTopology {
  readonly exitKey: string;
  readonly targetHost: string;
  readonly note: string | null;
  readonly region?: string | null;
  readonly exitDomain?: string | null;
  readonly exitIp?: string | null;
  readonly displayLabel: string;
  readonly nodeIds: readonly number[];
  readonly nodeCodes: readonly string[];
  readonly relays?: readonly AdminResidentialExitRelaySummary[];
  readonly liveTags: readonly string[];
  readonly appTags: readonly string[];
  readonly wgTags: readonly string[];
  readonly primaryAccounts: readonly AdminResidentialExitAccountMount[];
  readonly backupAccounts: readonly AdminResidentialExitAccountMount[];
}

export interface AdminCrossNodeClientSearchItem {
  readonly nodeId: number;
  readonly nodeCode: string;
  readonly nodeLabel: string;
  readonly nodeRegion?: string | null;
  readonly nodeDomain?: string | null;
  readonly nodeIp?: string | null;
  readonly nodeRelayHost?: string | null;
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
  readonly exitRegion?: string | null;
  readonly exitDomain?: string | null;
  readonly exitIp?: string | null;
  readonly outboundTag: string | null;
  readonly routeStatus: TrafficClientRouteStatus;
  readonly isWgCarrierOnly: boolean;
  readonly boundAccountId: number | null;
  readonly boundAccountKey: string | null;
  readonly boundDisplayName: string | null;
  readonly boundOwnerEmail: string | null;
}

export interface AdminXuiNode {
  readonly id: number;
  readonly code: string;
  readonly label: string;
  readonly region?: string | null;
  readonly relayDomain?: string | null;
  readonly relayIp?: string | null;
  readonly relayHost?: string | null;
  readonly publicHost?: string | null;
  readonly maskedBaseUrl: string;
  readonly billingMultiplier: 1 | 2;
  readonly isEnabled: boolean;
  readonly bindingCount: number;
  readonly lastSyncedAt: string | null;
  readonly lastSyncStatus: "never" | "ok" | "error";
  readonly lastSyncError: string | null;
  readonly hasActiveStream?: boolean;
  readonly activeStreamSummary?: string | null;
  readonly pendingRouteCount?: number;
  readonly latestSnapshotAt?: string | null;
  readonly exitGroups?: readonly AdminXuiNodeExitSummary[];
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface AdminTrafficBinding {
  readonly id: number;
  readonly nodeId: number;
  readonly nodeCode: string;
  readonly nodeLabel: string;
  readonly nodeRegion?: string | null;
  readonly nodeDomain?: string | null;
  readonly nodeIp?: string | null;
  readonly nodeRelayHost?: string | null;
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
  readonly exitGroupKey?: string | null;
  readonly exitNote?: string | null;
  readonly exitRegion?: string | null;
  readonly exitDomain?: string | null;
  readonly exitIp?: string | null;
  readonly exitLabel?: string | null;
  readonly outboundTag?: string | null;
  readonly routeStatus?: TrafficClientRouteStatus;
  readonly desiredExitGroupKey?: string | null;
  readonly desiredExitLabel?: string | null;
  readonly desiredExitRegion?: string | null;
  readonly desiredExitDomain?: string | null;
  readonly desiredExitIp?: string | null;
  readonly excludeFromSub?: boolean;
  readonly isBackupExit?: boolean;
  readonly lastRawUp: number;
  readonly lastRawDown: number;
  readonly legUsed2xBytes: number;
  readonly currentUpKbps: number;
  readonly currentDownKbps: number;
  readonly remoteEnabled: boolean;
  readonly lastPolledAt: string | null;
}

export interface AdminTrafficAccount {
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
  readonly status: TrafficAccountStatus;
  readonly pendingDisableReason: "quota" | "expired" | null;
  readonly lastLiveActivityAt: string | null;
  readonly isCurrentlyStreaming: boolean;
  readonly hasAggregatedSubToken: boolean;
  readonly note: string | null;
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly bindings: readonly AdminTrafficBinding[];
}

export interface AdminTrafficEvent {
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

export type AdminResidentialPoolSourceType =
  | "managed_host"
  | "external_proxy"
  | "discovered_legacy";
export type AdminResidentialPoolClass = "proxy" | "wg_carrier";
export type AdminResidentialPoolProtocol =
  | "socks"
  | "shadowsocks"
  | "vless"
  | "freedom_redirect"
  | "wireguard";
export type AdminResidentialAllocationMode = "exclusive" | "shared";
export type AdminResidentialPurityStatus =
  | "clean"
  | "polluted_disabled"
  | "standby";
export type AdminResidentialHealthStatus =
  | "untested"
  | "ok"
  | "degraded"
  | "down";
export type AdminResidentialMountSyncStatus =
  | "synced"
  | "pending_idle_sync"
  | "drift_detected"
  | "error";
export type AdminResidentialIpUsageType =
  | "unknown"
  | "residential_isp"
  | "mobile_isp"
  | "business_isp"
  | "hosting_dc";

export interface AdminResidentialPoolAccountSummary {
  readonly accountId: number;
  readonly accountKey: string;
  readonly displayName: string;
  readonly status: string;
  readonly isCurrentlyStreaming: boolean;
  readonly nodeCodes: readonly string[];
  readonly ports: readonly number[];
}

export interface AdminResidentialPoolNodeMount {
  readonly id: number;
  readonly nodeId: number;
  readonly nodeCode: string;
  readonly nodeLabel: string;
  readonly nodeRegion: string | null;
  readonly outboundTag: string;
  readonly syncStatus: AdminResidentialMountSyncStatus;
  readonly desiredAction: "upsert" | "remove";
  readonly lastError: string | null;
  readonly lastSyncedAt: string | null;
}

export interface AdminResidentialPoolExit {
  readonly id: number;
  readonly exitKey: string;
  readonly hostId: number | null;
  readonly hostLabel: string | null;
  readonly label: string;
  readonly region: string | null;
  readonly isp: string | null;
  readonly exitClass: AdminResidentialPoolClass;
  readonly protocol: AdminResidentialPoolProtocol;
  readonly connectHost: string;
  readonly connectPort: number;
  readonly egressIp: string | null;
  readonly cipherOrFlow: string | null;
  readonly hasCredentials: boolean;
  readonly maskedEndpoint: string;
  readonly allocationMode: AdminResidentialAllocationMode;
  readonly maxAccounts: number;
  readonly purityStatus: AdminResidentialPurityStatus;
  readonly purityNote: string | null;
  readonly healthStatus: AdminResidentialHealthStatus;
  readonly consecutiveFailures: number;
  readonly lastLatencyMs: number | null;
  readonly lastProbeNodeCode: string | null;
  readonly lastProbeMode: string | null;
  readonly lastProbeError: string | null;
  readonly lastProbedAt: string | null;
  readonly asnNumber?: string | null;
  readonly asnName?: string | null;
  readonly asnOrg?: string | null;
  readonly geoCountryCode?: string | null;
  readonly geoCountry?: string | null;
  readonly geoRegion?: string | null;
  readonly geoCity?: string | null;
  readonly ipUsageType?: AdminResidentialIpUsageType;
  readonly isProxyFlagged?: boolean;
  readonly ipIntelCheckedAt?: string | null;
  readonly upstreamExpiresAt: string | null;
  readonly note: string | null;
  readonly activePrimaryAccounts: readonly AdminResidentialPoolAccountSummary[];
  readonly activeBackupAccounts: readonly AdminResidentialPoolAccountSummary[];
  readonly nodeMounts: readonly AdminResidentialPoolNodeMount[];
  readonly monthlyUsed2xBytes: number;
  readonly monthlyUsedRawBytes: number;
  readonly isAssignable: boolean;
  readonly unassignableReason: string | null;
  readonly updatedAt: string;
}

export interface AdminResidentialPoolHost {
  readonly id: number;
  readonly hostKey: string;
  readonly label: string;
  readonly region: string | null;
  readonly isp: string | null;
  readonly primaryIp: string | null;
  readonly sourceType: AdminResidentialPoolSourceType;
  readonly monthlyCapBytes: number;
  readonly monthlyUsed2xBytes: number;
  readonly monthlyUsedRawBytes: number;
  readonly billingResetDay: number;
  readonly vendorName: string | null;
  readonly monthlyCostNote: string | null;
  readonly upstreamExpiresAt: string | null;
  readonly daysUntilExpiry: number | null;
  readonly isExpiringSoonWithActiveUsers: boolean;
  readonly isIdleCandidate: boolean;
  readonly note: string | null;
  readonly exits: readonly AdminResidentialPoolExit[];
  readonly updatedAt: string;
}

export interface AdminResidentialDriftWarning {
  readonly kind:
    | "invalid_outbound_host"
    | "region_remark_mismatch"
    | "pending_idle_sync"
    | "geo_country_mismatch"
    | "hosting_datacenter_ip";
  readonly severity: "warn" | "error";
  readonly nodeId: number;
  readonly nodeCode: string;
  readonly exitId?: number;
  readonly suggestedRegion?: string;
  readonly bindingId?: number;
  readonly accountId?: number;
  readonly accountDisplayName?: string;
  readonly inboundPort?: number;
  readonly outboundTag?: string;
  readonly currentExitKey?: string;
  readonly message: string;
}

export interface AdminResidentialPoolOverview {
  readonly hosts: readonly AdminResidentialPoolHost[];
  readonly exits: readonly AdminResidentialPoolExit[];
  readonly driftWarnings: readonly AdminResidentialDriftWarning[];
}

export interface AdminTrafficOverview {
  readonly settings: AdminTrafficSettings;
  readonly nodes: readonly AdminXuiNode[];
  readonly accounts: readonly AdminTrafficAccount[];
  readonly residentialExits?: readonly AdminResidentialExitTopology[];
  readonly residentialPool?: AdminResidentialPoolOverview;
  readonly recentEvents: readonly AdminTrafficEvent[];
}

export interface AdminScanCandidate {
  readonly candidateId: string;
  readonly nodeId: number;
  readonly nodeCode: string;
  readonly nodeLabel: string;
  readonly nodeRegion?: string | null;
  readonly nodeDomain?: string | null;
  readonly nodeIp?: string | null;
  readonly nodeRelayHost?: string | null;
  readonly billingMultiplier: 1 | 2;
  readonly inboundId: number;
  readonly inboundPort: number;
  readonly inboundProtocol: string;
  readonly inboundRemark: string;
  readonly clientComment?: string;
  readonly clientUuid: string;
  readonly clientEmail: string;
  readonly subId: string;
  readonly remoteEnabled: boolean;
  readonly rawUp: number;
  readonly rawDown: number;
  readonly currentUsed2xBytes: number;
  readonly suggestedQuota2xBytes: number;
  readonly suggestedCycleDays?: number;
  readonly suggestedEndsAt: string | null;
  readonly suggestedAccountKey: string;
  readonly suggestedDisplayName: string;
  readonly suggestedRole: TrafficBindingRole;
  readonly suggestedIsLiveProtected: boolean;
  readonly exitGroupKey?: string | null;
  readonly exitLabel?: string | null;
  readonly exitRegion?: string | null;
  readonly exitDomain?: string | null;
  readonly exitIp?: string | null;
  readonly outboundTag?: string | null;
  readonly routeStatus?: TrafficClientRouteStatus;
  readonly warnings: readonly string[];
}

export interface AdminScanNodesResult {
  readonly scannedNodes: number;
  readonly nodeErrors: ReadonlyArray<{
    readonly nodeId: number;
    readonly nodeCode: string;
    readonly error: string;
  }>;
  readonly filteredDisabledInboundClients: number;
  readonly filteredProbeClients: number;
  readonly skippedAlreadyBoundClients: number;
  readonly candidates: readonly AdminScanCandidate[];
}

export interface AdminLinkableServiceTarget {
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

export interface AdminLinkableGrantTarget {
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

export interface AdminLinkableTargets {
  readonly services: readonly AdminLinkableServiceTarget[];
  readonly grants: readonly AdminLinkableGrantTarget[];
}

export interface AdminDeliverToBuyerPayload {
  readonly enabled: boolean;
  readonly monitorTargetKey?: string | null;
  readonly lineLabel?: string;
  readonly allowUnbound?: boolean;
}

export interface AdminImportGroupPayload {
  readonly accountKey: string;
  readonly displayName: string;
  readonly monthlyQuotaBytes: number;
  readonly cycleDays: number;
  readonly standaloneEndsAt: string | null;
  readonly isLiveProtected: boolean;
  readonly importCurrentUsage: boolean;
  readonly bindings: ReadonlyArray<{
    readonly nodeId: number;
    readonly clientEmail: string;
    readonly role: TrafficBindingRole;
  }>;
}

export interface CandidateDraftEdit {
  readonly selected: boolean;
  readonly accountKey: string;
  readonly displayName: string;
  readonly quotaGiB: string;
  readonly role: TrafficBindingRole;
  readonly isLiveProtected: boolean;
}

export const GIB_BYTES = 1024 * 1024 * 1024;

export function formatBytesGiB(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0.0 GiB";
  const gib = bytes / GIB_BYTES;
  if (gib >= 100) return `${gib.toFixed(0)} GiB`;
  if (gib >= 10) return `${gib.toFixed(1)} GiB`;
  return `${gib.toFixed(2)} GiB`;
}

export function gibToBytes(gib: number): number {
  if (!Number.isFinite(gib) || gib <= 0) return 0;
  return Math.round(gib * GIB_BYTES);
}

export function bytesToGiBString(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0";
  const gib = bytes / GIB_BYTES;
  return Number.isInteger(gib) ? String(gib) : gib.toFixed(1);
}

export function suggestClientEmail(
  role: TrafficBindingRole,
  accountKey: string,
  legIndex1Based = 1,
): string {
  const sanitized = accountKey
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, "")
    .slice(0, 36);
  if (sanitized.length === 0) return "";
  const prefix =
    role === "app" ? "app" : role === "backup" ? "bak" : "live";
  const seq = String(Math.max(1, legIndex1Based)).padStart(2, "0");
  return `${prefix}-${sanitized}-${seq}`;
}

export function groupSelectedCandidatesForImport(
  candidates: readonly AdminScanCandidate[],
  edits: Readonly<Record<string, CandidateDraftEdit>>,
  importCurrentUsage: boolean,
): AdminImportGroupPayload[] {
  const byKey = new Map<
    string,
    {
      accountKey: string;
      displayName: string;
      monthlyQuotaBytes: number;
      cycleDays: number;
      standaloneEndsAt: string | null;
      isLiveProtected: boolean;
      bindings: Array<{
        nodeId: number;
        clientEmail: string;
        role: TrafficBindingRole;
      }>;
    }
  >();

  for (const cand of candidates) {
    const draft = edits[cand.candidateId];
    if (draft === undefined || !draft.selected) continue;
    const normalizedKey = draft.accountKey.trim().toLowerCase();
    if (normalizedKey.length === 0) continue;
    const quotaGiBNum = Number.parseFloat(draft.quotaGiB);
    const quotaBytes =
      Number.isFinite(quotaGiBNum) && quotaGiBNum > 0
        ? gibToBytes(quotaGiBNum)
        : 0;
    const candCycleDays =
      cand.suggestedCycleDays !== undefined &&
      Number.isSafeInteger(cand.suggestedCycleDays) &&
      cand.suggestedCycleDays >= 0 &&
      cand.suggestedCycleDays <= 366
        ? cand.suggestedCycleDays
        : 30;

    const existing = byKey.get(normalizedKey);
    if (existing === undefined) {
      byKey.set(normalizedKey, {
        accountKey: normalizedKey,
        displayName: draft.displayName.trim() || normalizedKey,
        monthlyQuotaBytes: quotaBytes,
        cycleDays: candCycleDays,
        standaloneEndsAt: cand.suggestedEndsAt,
        isLiveProtected: draft.isLiveProtected,
        bindings: [
          {
            nodeId: cand.nodeId,
            clientEmail: cand.clientEmail,
            role: draft.role,
          },
        ],
      });
    } else {
      existing.monthlyQuotaBytes = Math.max(
        existing.monthlyQuotaBytes,
        quotaBytes,
      );
      if (candCycleDays > 0 && existing.cycleDays === 0) {
        existing.cycleDays = candCycleDays;
      }
      if (cand.suggestedEndsAt !== null) {
        if (
          existing.standaloneEndsAt === null ||
          Date.parse(cand.suggestedEndsAt) > Date.parse(existing.standaloneEndsAt)
        ) {
          existing.standaloneEndsAt = cand.suggestedEndsAt;
        }
      }
      if (draft.isLiveProtected) {
        existing.isLiveProtected = true;
      }
      existing.bindings.push({
        nodeId: cand.nodeId,
        clientEmail: cand.clientEmail,
        role: draft.role,
      });
    }
  }

  return Array.from(byKey.values()).map((g) => ({
    accountKey: g.accountKey,
    displayName: g.displayName,
    monthlyQuotaBytes: g.monthlyQuotaBytes,
    cycleDays: g.cycleDays,
    standaloneEndsAt: g.standaloneEndsAt,
    isLiveProtected: g.isLiveProtected,
    importCurrentUsage,
    bindings: g.bindings,
  }));
}

export class TrafficAdminApiError extends Error {
  readonly code: string;
  readonly status: number | null;

  constructor(code: string, status: number | null = null) {
    super(code);
    this.name = "TrafficAdminApiError";
    this.code = code;
    this.status = status;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function errorCode(value: unknown): string | null {
  if (
    !isRecord(value) ||
    !isRecord(value.error) ||
    typeof value.error.code !== "string"
  ) {
    return null;
  }
  return value.error.code;
}

async function requestJson<T>(
  url: string,
  init: RequestInit,
  signal?: AbortSignal,
): Promise<T> {
  let response: Response;
  try {
    response = await fetch(url, {
      ...init,
      credentials: "same-origin",
      signal,
    });
  } catch (error) {
    if (error instanceof DOMException && error.name === "AbortError") {
      throw error;
    }
    throw new TrafficAdminApiError("network_error");
  }

  let value: unknown;
  try {
    value = await response.json();
  } catch {
    throw new TrafficAdminApiError("invalid_response", response.status);
  }
  if (!response.ok) {
    throw new TrafficAdminApiError(
      errorCode(value) ?? "request_failed",
      response.status,
    );
  }
  return value as T;
}

function csrfHeaders(csrfToken: string, hasBody = true): Record<string, string> {
  return hasBody
    ? {
        "Content-Type": "application/json",
        "X-CSRF-Token": csrfToken,
      }
    : {
        "X-CSRF-Token": csrfToken,
      };
}

export async function getAdminTrafficOverview(
  signal?: AbortSignal,
): Promise<AdminTrafficOverview> {
  return requestJson<AdminTrafficOverview>(
    "/api/admin/traffic/overview",
    { method: "GET" },
    signal,
  );
}

export async function getAdminTrafficLinkableTargets(
  signal?: AbortSignal,
): Promise<AdminLinkableTargets> {
  return requestJson<AdminLinkableTargets>(
    "/api/admin/traffic/linkable-targets",
    { method: "GET" },
    signal,
  );
}

export async function pollAdminTrafficNow(
  csrfToken: string,
): Promise<AdminTrafficOverview> {
  return requestJson<AdminTrafficOverview>("/api/admin/traffic/poll-now", {
    method: "POST",
    headers: csrfHeaders(csrfToken, false),
  });
}

export async function patchAdminTrafficSettings(
  csrfToken: string,
  patch: {
    readonly enforceMode?: TrafficEnforceMode;
    readonly pollIntervalSec?: number;
    readonly webhookUrl?: string | null;
  },
): Promise<{ readonly settings: AdminTrafficSettings }> {
  return requestJson<{ readonly settings: AdminTrafficSettings }>(
    "/api/admin/traffic/settings",
    {
      method: "PATCH",
      headers: csrfHeaders(csrfToken),
      body: JSON.stringify(patch),
    },
  );
}

export async function resetAdminTrafficCircuitBreaker(
  csrfToken: string,
): Promise<{ readonly settings: AdminTrafficSettings }> {
  return requestJson<{ readonly settings: AdminTrafficSettings }>(
    "/api/admin/traffic/settings/reset-circuit-breaker",
    {
      method: "POST",
      headers: csrfHeaders(csrfToken, false),
    },
  );
}

export async function createAdminXuiNode(
  csrfToken: string,
  input: {
    readonly code: string;
    readonly label: string;
    readonly region?: string;
    readonly relayDomain?: string;
    readonly relayIp?: string;
    readonly publicHost?: string;
    readonly baseUrl: string;
    readonly apiToken: string;
    readonly billingMultiplier: 1 | 2;
  },
): Promise<{ readonly node: AdminXuiNode }> {
  return requestJson<{ readonly node: AdminXuiNode }>(
    "/api/admin/traffic/nodes",
    {
      method: "POST",
      headers: csrfHeaders(csrfToken),
      body: JSON.stringify(input),
    },
  );
}

export async function patchAdminXuiNode(
  csrfToken: string,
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
): Promise<{ readonly node: AdminXuiNode }> {
  return requestJson<{ readonly node: AdminXuiNode }>(
    `/api/admin/traffic/nodes/${nodeId}`,
    {
      method: "PATCH",
      headers: csrfHeaders(csrfToken),
      body: JSON.stringify(patch),
    },
  );
}

export async function deleteAdminXuiNode(
  csrfToken: string,
  nodeId: number,
): Promise<void> {
  await requestJson<{ readonly deleted: boolean }>(
    `/api/admin/traffic/nodes/${nodeId}`,
    {
      method: "DELETE",
      headers: csrfHeaders(csrfToken, false),
    },
  );
}

export async function testAdminXuiNode(
  csrfToken: string,
  nodeId: number,
): Promise<{
  readonly ok: boolean;
  readonly inboundCount: number;
  readonly enabledInboundCount: number;
  readonly clientCount: number;
  readonly error: string | null;
}> {
  return requestJson(`/api/admin/traffic/nodes/${nodeId}/test`, {
    method: "POST",
    headers: csrfHeaders(csrfToken, false),
  });
}

export async function scanAdminTrafficImport(
  csrfToken: string,
): Promise<AdminScanNodesResult> {
  return requestJson<AdminScanNodesResult>("/api/admin/traffic/scan-import", {
    method: "POST",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify({}),
  });
}

export async function importAdminTrafficGroups(
  csrfToken: string,
  groups: readonly AdminImportGroupPayload[],
): Promise<{
  readonly importedCount: number;
  readonly accounts: readonly AdminTrafficAccount[];
}> {
  return requestJson("/api/admin/traffic/import", {
    method: "POST",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify({ groups }),
  });
}

export async function patchAdminTrafficAccount(
  csrfToken: string,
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
    readonly deliverToBuyer?: AdminDeliverToBuyerPayload;
  },
): Promise<{ readonly account: AdminTrafficAccount }> {
  return requestJson(`/api/admin/traffic/accounts/${accountId}`, {
    method: "PATCH",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify(patch),
  });
}

export async function deliverAdminTrafficAccountToBuyer(
  csrfToken: string,
  accountId: number,
  payload: AdminDeliverToBuyerPayload,
): Promise<{ readonly account: AdminTrafficAccount }> {
  return requestJson(`/api/admin/traffic/accounts/${accountId}/deliver`, {
    method: "POST",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify(payload),
  });
}

export async function topupAdminTrafficAccount(
  csrfToken: string,
  accountId: number,
  addBytes2x: number,
): Promise<{ readonly account: AdminTrafficAccount }> {
  return requestJson(`/api/admin/traffic/accounts/${accountId}/topup`, {
    method: "POST",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify({ addBytes2x }),
  });
}

export async function extendAdminTrafficAccountExpiry(
  csrfToken: string,
  accountId: number,
  addDays: number,
  options?: { readonly resetCycle?: boolean },
): Promise<{ readonly account: AdminTrafficAccount }> {
  const payload =
    options?.resetCycle === true ? { addDays, resetCycle: true } : { addDays };
  return requestJson(`/api/admin/traffic/accounts/${accountId}/extend-expiry`, {
    method: "POST",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify(payload),
  });
}

export async function resetAdminTrafficAccountCycle(
  csrfToken: string,
  accountId: number,
): Promise<{ readonly account: AdminTrafficAccount }> {
  return requestJson(`/api/admin/traffic/accounts/${accountId}/reset-cycle`, {
    method: "POST",
    headers: csrfHeaders(csrfToken, false),
  });
}

export async function setAdminTrafficAccountEnable(
  csrfToken: string,
  accountId: number,
  enable: boolean,
): Promise<{ readonly account: AdminTrafficAccount }> {
  const action = enable ? "enable" : "disable";
  return requestJson(`/api/admin/traffic/accounts/${accountId}/${action}`, {
    method: "POST",
    headers: csrfHeaders(csrfToken, false),
  });
}

export async function generateAdminTrafficSubToken(
  csrfToken: string,
  accountId: number,
  rotate = false,
): Promise<{
  readonly rawToken: string;
  readonly subPath: string;
  readonly rotated: boolean;
}> {
  return requestJson(`/api/admin/traffic/accounts/${accountId}/sub-token`, {
    method: "POST",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify({ rotate }),
  });
}

export interface AdminNodeInboundOption {
  readonly id: number;
  readonly port: number;
  readonly protocol: string;
  readonly remark: string;
  readonly defaultFlow: string;
  readonly requiresRoutingConfirm: boolean;
  readonly clientCount: number;
}

export interface AdminNodeUnboundClientOption {
  readonly inboundId: number;
  readonly inboundPort: number;
  readonly inboundProtocol: string;
  readonly inboundRemark: string;
  readonly clientUuid: string;
  readonly clientEmail: string;
  readonly comment: string;
  readonly currentUsed2xBytes: number;
  readonly exitGroupKey?: string | null;
  readonly exitLabel?: string | null;
  readonly outboundTag?: string | null;
  readonly routeStatus?: TrafficClientRouteStatus;
  readonly isWgCarrierOnly?: boolean;
}

export type TrafficTerminalProfile =
  | "wg_carrier"
  | "wireguard_full"
  | "socks_app";

export function defaultTerminalProfileForRole(
  role: TrafficBindingRole,
): TrafficTerminalProfile {
  if (role === "app") return "socks_app";
  if (role === "primary") return "wireguard_full";
  return "wg_carrier";
}

export type AdminAddLegPayload =
  | {
      readonly mode: "bind_existing";
      readonly nodeId: number;
      readonly clientEmail: string;
      readonly role: TrafficBindingRole;
      readonly importCurrentUsage: boolean;
      readonly excludeFromSub?: boolean;
    }
  | {
      readonly mode: "create_remote";
      readonly nodeId: number;
      readonly inboundId: number;
      readonly clientEmail: string;
      readonly comment: string;
      readonly role: TrafficBindingRole;
      readonly terminalProfile?: TrafficTerminalProfile;
      readonly targetExitKey?: string | null;
      readonly confirmPort443Routing?: boolean;
      readonly excludeFromSub?: boolean;
    };

export async function getAdminXuiNodePanelUrl(
  nodeId: number,
): Promise<{ readonly panelUrl: string }> {
  return requestJson(`/api/admin/traffic/nodes/${nodeId}/panel-url`, {
    method: "GET",
  });
}

export async function getAdminXuiNodeProvisioningOptions(
  nodeId: number,
  signal?: AbortSignal,
): Promise<{
  readonly inbounds: readonly AdminNodeInboundOption[];
  readonly unboundClients: readonly AdminNodeUnboundClientOption[];
  readonly exitGroups?: readonly AdminXuiNodeExitSummary[];
  readonly hasActiveStream?: boolean;
  readonly activeStreamSummary?: string | null;
}> {
  return requestJson(
    `/api/admin/traffic/nodes/${nodeId}/inbounds`,
    { method: "GET" },
    signal,
  );
}

export async function createAdminTrafficAccount(
  csrfToken: string,
  input: {
    readonly accountKey: string;
    readonly displayName: string;
    readonly monthlyQuotaBytes: number;
    readonly cycleDays: number;
    readonly standaloneEndsAt: string | null;
    readonly serviceId: number | null;
    readonly grantId: number | null;
    readonly isLiveProtected: boolean;
    readonly autoEnforce?: boolean;
    readonly note: string | null;
    readonly initialLeg: AdminAddLegPayload | null;
    readonly deliverToBuyer?: AdminDeliverToBuyerPayload;
  },
): Promise<{ readonly account: AdminTrafficAccount }> {
  return requestJson("/api/admin/traffic/accounts", {
    method: "POST",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify(input),
  });
}

export async function deleteAdminTrafficAccount(
  csrfToken: string,
  accountId: number,
  deleteRemoteClients: boolean,
): Promise<void> {
  await requestJson(`/api/admin/traffic/accounts/${accountId}`, {
    method: "DELETE",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify({ deleteRemoteClients }),
  });
}

export async function addAdminTrafficAccountBinding(
  csrfToken: string,
  accountId: number,
  leg: AdminAddLegPayload,
): Promise<{ readonly account: AdminTrafficAccount }> {
  return requestJson(`/api/admin/traffic/accounts/${accountId}/bindings`, {
    method: "POST",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify(leg),
  });
}

export async function removeAdminTrafficAccountBinding(
  csrfToken: string,
  accountId: number,
  bindingId: number,
  deleteRemoteClient: boolean,
): Promise<{ readonly account: AdminTrafficAccount }> {
  return requestJson(
    `/api/admin/traffic/accounts/${accountId}/bindings/${bindingId}`,
    {
      method: "DELETE",
      headers: csrfHeaders(csrfToken),
      body: JSON.stringify({ deleteRemoteClient }),
    },
  );
}

export async function patchAdminTrafficBinding(
  csrfToken: string,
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
): Promise<{ readonly account: AdminTrafficAccount }> {
  return requestJson(
    `/api/admin/traffic/accounts/${accountId}/bindings/${bindingId}`,
    {
      method: "PATCH",
      headers: csrfHeaders(csrfToken),
      body: JSON.stringify(patch),
    },
  );
}

export async function searchAdminTrafficClientsAcrossNodes(
  query = "",
  signal?: AbortSignal,
): Promise<{
  readonly items: readonly AdminCrossNodeClientSearchItem[];
  readonly nodeErrors: ReadonlyArray<{
    readonly nodeId: number;
    readonly nodeCode: string;
    readonly error: string;
  }>;
}> {
  const qs = query.trim().length > 0 ? `?q=${encodeURIComponent(query.trim())}` : "";
  return requestJson(
    `/api/admin/traffic/clients/search${qs}`,
    { method: "GET" },
    signal,
  );
}

export async function putAdminResidentialExitNote(
  csrfToken: string,
  exitKey: string,
  inputOrLabel:
    | string
    | {
        readonly label?: string;
        readonly region?: string;
        readonly exitDomain?: string;
        readonly exitIp?: string;
      },
): Promise<{
  readonly exitKey: string;
  readonly note: string | null;
  readonly region?: string | null;
  readonly exitDomain?: string | null;
  readonly exitIp?: string | null;
}> {
  const payload =
    typeof inputOrLabel === "string" ? { label: inputOrLabel } : inputOrLabel;
  return requestJson(
    `/api/admin/traffic/exits/${encodeURIComponent(exitKey)}/note`,
    {
      method: "PUT",
      headers: csrfHeaders(csrfToken),
      body: JSON.stringify(payload),
    },
  );
}

export async function applyAdminNodePendingRoutesNow(
  csrfToken: string,
  nodeId: number,
  force = false,
): Promise<AdminTrafficOverview & { readonly appliedCount: number }> {
  return requestJson(`/api/admin/traffic/nodes/${nodeId}/apply-pending-routes`, {
    method: "POST",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify({ force }),
  });
}

export async function rollbackAdminNodeRoutingSnapshot(
  csrfToken: string,
  nodeId: number,
  force = false,
): Promise<AdminTrafficOverview & { readonly rolledBackSnapshotId: number }> {
  return requestJson(`/api/admin/traffic/nodes/${nodeId}/rollback-routing`, {
    method: "POST",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify({ force }),
  });
}

export async function updateAdminTrafficBindingComment(
  csrfToken: string,
  accountId: number,
  bindingId: number,
  comment: string,
): Promise<{ readonly account: AdminTrafficAccount }> {
  return patchAdminTrafficBinding(csrfToken, accountId, bindingId, { comment });
}

export async function getAdminTrafficBindingLinks(
  accountId: number,
  bindingId: number,
): Promise<{ readonly links: readonly string[] }> {
  return requestJson(
    `/api/admin/traffic/accounts/${accountId}/bindings/${bindingId}/links`,
    { method: "GET" },
  );
}

export async function extractAdminResidentialExits(
  csrfToken: string,
): Promise<
  AdminTrafficOverview & {
    readonly extractedExits: number;
    readonly extractedHosts: number;
    readonly updatedMounts: number;
    readonly invalidOutboundWarnings: readonly string[];
  }
> {
  return requestJson("/api/admin/traffic/residential-pool/extract", {
    method: "POST",
    headers: csrfHeaders(csrfToken, false),
  });
}

export async function generateAdminResidentialInitScript(
  csrfToken: string,
  input: {
    readonly labelPrefix?: string | null;
    readonly region?: string | null;
    readonly isp?: string | null;
    readonly startPort?: number;
    readonly endPort?: number;
  },
): Promise<{ readonly script: string; readonly summary: string }> {
  return requestJson("/api/admin/traffic/residential-pool/init-script", {
    method: "POST",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify(input),
  });
}

export async function importAdminResidentialExits(
  csrfToken: string,
  input: {
    readonly rawText: string;
    readonly defaultRegion?: string | null;
    readonly defaultIsp?: string | null;
    readonly allocationMode?: AdminResidentialAllocationMode;
    readonly maxAccounts?: number;
    readonly vendorName?: string | null;
    readonly monthlyCostNote?: string | null;
    readonly monthlyCapBytes?: number;
    readonly upstreamExpiresAt?: string | null;
  },
): Promise<AdminTrafficOverview & { readonly importedCount: number }> {
  return requestJson("/api/admin/traffic/residential-pool/import", {
    method: "POST",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify(input),
  });
}

export async function probeAdminResidentialExits(
  csrfToken: string,
  exitIds?: readonly number[],
): Promise<
  AdminTrafficOverview & {
    readonly probedCount: number;
    readonly okCount: number;
    readonly failedCount: number;
  }
> {
  return requestJson("/api/admin/traffic/residential-pool/probe", {
    method: "POST",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify(exitIds !== undefined ? { exitIds } : {}),
  });
}

export async function inspectAdminResidentialExitsIpIntel(
  csrfToken: string,
  options?: {
    readonly exitIds?: readonly number[];
    readonly probeSocksEgress?: boolean;
    readonly calibrateRegionAndIsp?: boolean;
  },
): Promise<
  AdminTrafficOverview & {
    readonly inspectedCount: number;
    readonly socksEgressDetectedCount: number;
    readonly calibratedCount: number;
    readonly residentialCount: number;
    readonly hostingCount: number;
  }
> {
  return requestJson("/api/admin/traffic/residential-pool/inspect-ip", {
    method: "POST",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify(options ?? {}),
  });
}

export async function patchAdminResidentialExitHost(
  csrfToken: string,
  hostId: number,
  patch: {
    readonly label?: string;
    readonly region?: string | null;
    readonly isp?: string | null;
    readonly monthlyCapBytes?: number;
    readonly billingResetDay?: number;
    readonly vendorName?: string | null;
    readonly monthlyCostNote?: string | null;
    readonly upstreamExpiresAt?: string | null;
    readonly note?: string | null;
  },
): Promise<AdminTrafficOverview> {
  return requestJson(`/api/admin/traffic/residential-pool/hosts/${hostId}`, {
    method: "PATCH",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify(patch),
  });
}

export async function patchAdminResidentialExitMeta(
  csrfToken: string,
  exitId: number,
  patch: {
    readonly label?: string;
    readonly region?: string | null;
    readonly isp?: string | null;
    readonly egressIp?: string | null;
    readonly allocationMode?: AdminResidentialAllocationMode;
    readonly maxAccounts?: number;
    readonly purityStatus?: AdminResidentialPurityStatus;
    readonly purityNote?: string | null;
    readonly upstreamExpiresAt?: string | null;
    readonly note?: string | null;
  },
): Promise<AdminTrafficOverview> {
  return requestJson(`/api/admin/traffic/residential-pool/exits/${exitId}`, {
    method: "PATCH",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify(patch),
  });
}

export async function deleteAdminResidentialExit(
  csrfToken: string,
  exitId: number,
): Promise<AdminTrafficOverview & { readonly deleted: boolean }> {
  return requestJson(`/api/admin/traffic/residential-pool/exits/${exitId}`, {
    method: "DELETE",
    headers: csrfHeaders(csrfToken, false),
  });
}

export async function syncAdminResidentialExitToNodes(
  csrfToken: string,
  exitId: number,
  nodeIds: readonly number[],
): Promise<
  AdminTrafficOverview & {
    readonly syncedNodes: readonly string[];
    readonly queuedIdleNodes: readonly string[];
  }
> {
  return requestJson(
    `/api/admin/traffic/residential-pool/exits/${exitId}/sync-nodes`,
    {
      method: "POST",
      headers: csrfHeaders(csrfToken),
      body: JSON.stringify({ nodeIds }),
    },
  );
}

export async function replaceAdminResidentialExitEndpoint(
  csrfToken: string,
  exitId: number,
  input: {
    readonly protocol: "socks" | "shadowsocks";
    readonly connectHost: string;
    readonly connectPort: number;
    readonly egressIp?: string | null;
    readonly cipherOrFlow?: string | null;
    readonly username?: string | null;
    readonly password?: string | null;
    readonly label?: string;
    readonly region?: string | null;
  },
): Promise<
  AdminTrafficOverview & {
    readonly syncedNodes: readonly string[];
    readonly queuedIdleNodes: readonly string[];
  }
> {
  return requestJson(
    `/api/admin/traffic/residential-pool/exits/${exitId}/replace`,
    {
      method: "POST",
      headers: csrfHeaders(csrfToken),
      body: JSON.stringify(input),
    },
  );
}

export async function detectAdminResidentialExitEgressIp(
  csrfToken: string,
  exitId: number,
): Promise<
  AdminTrafficOverview & {
    readonly egressIp: string;
    readonly loc: string | null;
  }
> {
  return requestJson(
    `/api/admin/traffic/residential-pool/exits/${exitId}/detect-egress-ip`,
    {
      method: "POST",
      headers: csrfHeaders(csrfToken, false),
    },
  );
}

export async function switchAdminNon443BindingPortExit(
  csrfToken: string,
  bindingId: number,
  targetExitId: number,
): Promise<
  AdminTrafficOverview & {
    readonly appliedImmediately: boolean;
  }
> {
  return requestJson(
    `/api/admin/traffic/bindings/${bindingId}/switch-port-exit`,
    {
      method: "POST",
      headers: csrfHeaders(csrfToken),
      body: JSON.stringify({ targetExitId }),
    },
  );
}
