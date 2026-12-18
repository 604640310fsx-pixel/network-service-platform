import { createHash, timingSafeEqual } from "node:crypto";
import { closeSync, constants, fstatSync, lstatSync, openSync, readFileSync, realpathSync } from "node:fs";
import { isIP } from "node:net";
import { isAbsolute, join } from "node:path";
import type { DatabaseConnection } from "../db.js";
import type { RuntimeEnvironment } from "../config.js";
import type { TokenHmacKeyring } from "../session/session-token.js";
import { createRouterActivationPlan, type RouterLeg } from "./router-device-activation.js";
import { isAuthoritativeTaiwanRegion } from "./router-management-jump.js";
import { appendRouterDelivery, readRouterDelivery } from "./router-onboarding-state.js";
import type { TrustedXr30RuntimeMasterProvider } from "./router-runtime-master.js";
import { assertNoForbiddenReferenceBoard } from "./router-xr30-remote-mgmt.js";
import {
  assertPeerSlot,
  byRouterRequest,
  canonicalRouterIp,
  completeRouterLease,
  finishRouterRelease,
  knownRouterFixedEmails,
  linkRouterAccount,
  reserveRouterSlots,
  routerBindingPlan,
  routerManagementTarget,
  RouterSlotError,
  type RouterExitCapacity,
  type RouterLeasedRelay,
  type RouterPeerCandidates,
  type RouterPeerRole,
  type RouterPeerSlot,
} from "./router-slot-leases.js";
import {
  parseRouterTopologySelection,
  ROUTER_DAILY_PATHS,
  ROUTER_LIVE_PATHS,
  ROUTER_STARTUP_POLICY,
  routerBlueprintHandoff,
  type RouterLivePath,
  type RouterTopologySelection,
} from "./router-topology.js";
import {
  importResidentialExitsBatch,
  listResidentialExitPool,
  type OneClickProvisionResult,
} from "./residential-exit-service.js";
import {
  createManagedTrafficAccount,
  createXuiNode,
  isProtectedProbeIdentifier,
  listTrafficAccounts,
  recordTrafficEvent,
  TrafficControlDomainError,
  __trafficInternal,
} from "./traffic-service.js";
import type { XuiClient } from "./xui-client.js";

export const ROUTER_STOCK_SAMPLE_EVIDENCE_KIND = "xr30_stock_3x_sample_admission_v1" as const;
export const ROUTER_STOCK_SAMPLE_EVIDENCE_FILENAME = "router_stock_sample_evidence" as const;
export const ROUTER_STOCK_SAMPLE_INTAKE_KIND = "xr30_stock_sample_local_intake_v1" as const;
export const ROUTER_STOCK_SAMPLE_INTAKE_FILENAME = "router_stock_sample_intake" as const;
export const ROUTER_STOCK_SAMPLE_CREDENTIAL_ROTATED_EVENT = "router_stock_sample_credential_rotated" as const;
export const ROUTER_STOCK_SAMPLE_CREDENTIAL_RENEWAL_VERIFIED_EVENT =
  "router_stock_sample_credential_renewal_verified" as const;
const MAX_EVIDENCE_BYTES = 512 * 1024;
const MAX_EVIDENCE_TTL_MS = 24 * 60 * 60 * 1_000;
const CLOCK_SKEW_MS = 5 * 60 * 1_000;

const HEX_64_RE = /^[a-f0-9]{64}$/;
const UUID_RE = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
const WG_PUBKEY_RE = /^[A-Za-z0-9+/]{43}=$/;
const SAFE_ID_RE = /^[a-zA-Z0-9._:-]{2,96}$/;
const SAFE_EMAIL_RE = /^[a-z0-9][a-z0-9@._-]{1,95}$/;
const SAFE_TAG_RE = /^[a-zA-Z0-9._-]{1,96}$/;
const SAFE_SUB_RE = /^[a-zA-Z0-9._-]{1,64}$/;
const SAFE_IFACE_RE = /^[a-z][a-z0-9._-]{0,15}$/;
const FORBIDDEN_RAW_PATTERNS = [
  /@@[A-Z0-9_]+@@|<[A-Z0-9_]+>/,
  /PrivateKey\s*=|"privateKey"|"devicePrivateKey"|BEGIN [A-Z ]*PRIVATE KEY/i,
  /LIVE_PSK=|DAILY_PSK=|open\.feishu\.cn|tskey-|--authkey/i,
];

export type StockSampleLegRole = "live_e1" | "live_e2" | "daily_e1";

export interface StockSampleDedicatedClient {
  readonly legRole: StockSampleLegRole;
  readonly clientUuid: string;
  readonly clientEmail: string;
  readonly subId: string;
  readonly flow: string;
  readonly expectedOutboundTag: string;
  readonly exitGroupKey: string;
  readonly runtimePresenceProof: {
    readonly activeInstanceId: string;
    readonly fieldEpochId: string;
    readonly inboundId: number;
    readonly inboundTag: string;
    readonly inboundDigestSha256: string;
    readonly observedAt: string;
  };
}

export interface StockSampleRouteTestProof {
  readonly activeInstanceId: string;
  readonly fieldEpochId: string;
  readonly inboundTag: string;
  readonly clientEmail: string;
  readonly network: "tcp" | "udp";
  readonly matchedOutboundTag: string;
  readonly observedAt: string;
}

export interface StockSampleRelayEvidence {
  readonly role: "R1" | "R2";
  readonly nodeId: number;
  readonly physicalRelayIp: string;
  readonly xuiVersion: "3.4.1";
  readonly activeInstanceId: string;
  readonly inboundId: number;
  readonly inboundTag: string;
  readonly inboundPort: number;
  readonly inboundRemark: string;
  readonly preexistingClientEmails: readonly string[];
  readonly dedicatedClients: readonly StockSampleDedicatedClient[];
  readonly routeTests: readonly StockSampleRouteTestProof[];
  readonly unassignedCanaryRouteTest: StockSampleRouteTestProof & {
    readonly expectedBlackholeTag: string;
  };
}

export interface StockSampleExitWgSlot extends RouterPeerSlot {
  readonly role: RouterPeerRole;
  readonly slotOccupiedByForeignPeer: false;
  readonly placedDevicePublicKey: string;
}

export interface StockSampleDevicePin {
  readonly approvedDeviceCommitment: string;
  readonly placedDevicePublicKeys: Readonly<Record<RouterPeerRole, string>>;
  readonly fieldEpochId: string;
  readonly evidenceSha256: string;
  readonly generation: number;
}

export interface StockSampleExitEvidence {
  readonly role: "E1" | "E2";
  readonly hostId: number;
  /** Mandatory for E1 (verified real dedicated daily listener); omitted/null for WG-only E2. */
  readonly proxyExitId?: number | null;
  readonly carrierExitId: number;
  readonly authoritativeRegion: string | null;
  readonly managementJumpProof?: {
    readonly jumpId: string;
    readonly whitelistEntryId: string;
    readonly whitelistEgressIp: string;
    readonly verifiedAt: string;
    readonly fieldEpochId: string;
  };
  readonly wgInterfaceOwnership: {
    readonly interfaceName: string;
    readonly listenPort: 51820;
    readonly serverPublicKey: string;
    readonly interfaceDigestSha256: string;
    readonly observedAt: string;
    readonly fieldEpochId: string;
    readonly assignedSlots: readonly StockSampleExitWgSlot[];
  };
}

export function stockSampleStandbyExitId(e2: StockSampleExitEvidence): number {
  return typeof e2.proxyExitId === "number" && Number.isSafeInteger(e2.proxyExitId) && e2.proxyExitId >= 1
    ? e2.proxyExitId
    : e2.carrierExitId;
}

export interface StockSampleLocalIntakeRelay {
  readonly role: "R1" | "R2";
  readonly code: string;
  readonly label: string;
  readonly region: string | null;
  readonly physicalRelayIp: string;
  readonly billingMultiplier: 1 | 2;
}

export interface StockSampleLocalIntakeE1 {
  readonly hostLabel: string;
  readonly region: string | null;
  readonly isp: string | null;
  readonly egressIp: string;
  readonly dailyListener: {
    readonly label: string;
    readonly protocol: "vless" | "shadowsocks" | "socks";
    readonly connectPort: number;
    readonly cipherOrFlow?: string | null;
  };
  readonly wgCarrier: {
    readonly label: string;
    readonly connectPort: 51820;
  };
}

export interface StockSampleLocalIntakeE2 {
  readonly hostLabel: string;
  readonly region: string | null;
  readonly isp: string | null;
  readonly egressIp: string;
  readonly wgCarrier: {
    readonly label: string;
    readonly connectPort: 51820;
  };
}

export interface TrustedStockSampleLocalIntake {
  readonly kind: typeof ROUTER_STOCK_SAMPLE_INTAKE_KIND;
  readonly schemaVersion: 1;
  readonly intakeSha256: string;
  readonly relays: readonly [StockSampleLocalIntakeRelay, StockSampleLocalIntakeRelay];
  readonly e1: StockSampleLocalIntakeE1;
  readonly e2: StockSampleLocalIntakeE2;
}

export interface RegisteredStockSampleInventory {
  readonly intakeSha256: string;
  readonly r1NodeId: number;
  readonly r2NodeId: number;
  readonly e1HostId: number;
  readonly e1ProxyExitId: number;
  readonly e1CarrierExitId: number;
  readonly e2HostId: number;
  readonly e2CarrierExitId: number;
  readonly e2HasProxyExit: false;
  readonly relaysEvidenceOnlyDisabled: true;
}

export interface StockSampleIndependentFlowRecord {
  readonly purpose: "live" | "daily";
  readonly path: RouterLivePath;
  readonly witnessSource: "independent_observer";
  readonly fieldEpochId: string;
  readonly observedEgressIp: string;
  readonly observedAt: string;
  readonly proofDigestSha256: string;
}

export type StockSampleIndependentFlowProofs =
  | {
      readonly status: "pending_field_evidence";
      readonly pendingReason: string;
    }
  | {
      readonly status: "verified";
      readonly records: readonly StockSampleIndependentFlowRecord[];
    };

export interface TrustedStockSampleAdmissionEvidence {
  readonly kind: typeof ROUTER_STOCK_SAMPLE_EVIDENCE_KIND;
  readonly schemaVersion: 1;
  readonly evidenceSha256: string;
  readonly fieldIntent: {
    readonly requestId: string;
    readonly fieldEpochId: string;
    readonly fixedGroupId: string;
    readonly operatorRef: string;
    readonly displayName: string;
    readonly approvedDeviceCommitment: string;
    readonly capturedAt: string;
    readonly expiresAt: string;
  };
  readonly relays: readonly [StockSampleRelayEvidence, StockSampleRelayEvidence];
  readonly exits: readonly [StockSampleExitEvidence, StockSampleExitEvidence];
  readonly independentFlowProofs: StockSampleIndependentFlowProofs;
}

export interface StockSampleAdmissionRequestCorrelation {
  readonly requestId: string;
  readonly fieldEpochId: string;
  readonly evidenceSha256: string;
}

export interface VerifiedStockSampleUiSelection {
  readonly routerTopology: RouterTopologySelection;
  readonly nodeIds: readonly [number, number];
  readonly primaryExitId: number;
  readonly displayName: string | null;
  readonly note: string | null;
}

const ALLOWED_UI_ONE_CLICK_KEYS = new Set([
  "mode",
  "exitSource",
  "preset",
  "nodeIds",
  "exitId",
  "routerTopology",
  "displayName",
  "monthlyQuotaBytes",
  "cycleDays",
  "autoEnforce",
  "note",
  "skipPreProbe",
  "autoStageAfterPairing",
]);

/**
 * Matches an ordinary full `/admin#traffic` one-click UI payload (including all 4 role IDs,
 * explicit `confirmedIps`, and incidental browser `routerTopology.requestId`) ONLY against
 * the single sealed local opted-in sample evidence. Partial or mismatched inputs return `null`
 * so the route refuses them without admitting or creating leases.
 */
export function matchSealedStockSampleUiOneClickPayload(
  rawBody: Record<string, unknown>,
  evidence: TrustedStockSampleAdmissionEvidence,
): VerifiedStockSampleUiSelection | null {
  if (rawBody.stockSampleAdmission !== undefined || rawBody.routerTopology === undefined) {
    return null;
  }
  if (Object.keys(rawBody).some((k) => !ALLOWED_UI_ONE_CLICK_KEYS.has(k))) {
    return null;
  }
  if (
    rawBody.mode !== "new_account" ||
    rawBody.exitSource !== "pool" ||
    rawBody.preset !== "router_wg_live" ||
    !Array.isArray(rawBody.nodeIds) ||
    rawBody.nodeIds.length !== 2 ||
    typeof rawBody.exitId !== "number" ||
    !Number.isSafeInteger(rawBody.exitId)
  ) {
    return null;
  }
  const optStr = (v: unknown) => v === undefined || v === null || typeof v === "string";
  const optNonNegInt = (v: unknown) =>
    v === undefined || v === null || (typeof v === "number" && Number.isSafeInteger(v) && v >= 0);
  if (
    !optStr(rawBody.displayName) ||
    !optStr(rawBody.note) ||
    !optNonNegInt(rawBody.monthlyQuotaBytes) ||
    !optNonNegInt(rawBody.cycleDays) ||
    (typeof rawBody.cycleDays === "number" && rawBody.cycleDays > 366) ||
    (rawBody.autoEnforce !== undefined && typeof rawBody.autoEnforce !== "boolean") ||
    (rawBody.skipPreProbe !== undefined && rawBody.skipPreProbe !== false) ||
    (rawBody.autoStageAfterPairing !== undefined && typeof rawBody.autoStageAfterPairing !== "boolean")
  ) {
    return null;
  }
  const routerTopology = parseRouterTopologySelection(rawBody.routerTopology);
  if (routerTopology === null) {
    return null;
  }
  const [r1Ev, r2Ev] = evidence.relays;
  const [e1Ev, e2Ev] = evidence.exits;
  const e1ProxyExitId = e1Ev.proxyExitId;
  if (typeof e1ProxyExitId !== "number" || !Number.isSafeInteger(e1ProxyExitId) || e1ProxyExitId < 1) {
    return null;
  }
  const e2StandbyExitId = stockSampleStandbyExitId(e2Ev);
  if (
    rawBody.nodeIds[0] !== routerTopology.primaryRelayId ||
    rawBody.nodeIds[1] !== routerTopology.secondaryRelayId ||
    rawBody.exitId !== routerTopology.primaryExitId ||
    routerTopology.primaryRelayId !== r1Ev.nodeId ||
    routerTopology.secondaryRelayId !== r2Ev.nodeId ||
    routerTopology.primaryExitId !== e1ProxyExitId ||
    routerTopology.standbyExitId !== e2StandbyExitId
  ) {
    return null;
  }
  return {
    routerTopology,
    nodeIds: [routerTopology.primaryRelayId, routerTopology.secondaryRelayId],
    primaryExitId: routerTopology.primaryExitId,
    displayName: typeof rawBody.displayName === "string" ? rawBody.displayName : null,
    note: typeof rawBody.note === "string" ? rawBody.note : null,
  };
}

function reject(code: string, status: 400 | 403 | 409 = 409): never {
  throw new TrafficControlDomainError(status, code);
}

function sha256Hex(value: string | Buffer): string {
  return createHash("sha256").update(value).digest("hex");
}

function asObj(value: unknown, code: string): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) reject(code, 400);
  return value as Record<string, unknown>;
}

function reqStr(value: unknown, re: RegExp, code: string): string {
  if (typeof value !== "string" || !re.test(value)) reject(code, 400);
  assertNoForbiddenReferenceBoard(value);
  return value;
}

function reqPosInt(value: unknown, code: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 1) reject(code, 400);
  return value;
}

function reqIsoInWindow(value: unknown, minMs: number, maxMs: number, code: string): string {
  if (typeof value !== "string") reject(code, 400);
  const ms = Date.parse(value);
  if (!Number.isFinite(ms) || ms < minMs || ms > maxMs) reject(code, 409);
  return value;
}

function reqWgPubKey(value: unknown, code: string): string {
  if (typeof value !== "string" || !WG_PUBKEY_RE.test(value)) reject(code, 400);
  const raw = Buffer.from(value, "base64");
  if (raw.length !== 32 || raw.toString("base64") !== value || raw.equals(Buffer.alloc(32))) {
    reject(code, 400);
  }
  return value;
}

function readSealedEvidenceFile(directory: string, filename: string): { readonly rawText: string; readonly sha256: string } {
  if (!isAbsolute(directory) || realpathSync(directory) !== directory) {
    reject("router_stock_sample_evidence_dir_untrusted", 403);
  }
  if (!SAFE_TAG_RE.test(filename) || filename.includes("..")) {
    reject("router_stock_sample_evidence_filename_invalid", 400);
  }
  const owner = process.getuid?.();
  const dirSt = lstatSync(directory);
  if (!dirSt.isDirectory() || dirSt.isSymbolicLink() || (owner !== undefined && dirSt.uid !== owner) || (dirSt.mode & 0o777) !== 0o700) {
    reject("router_stock_sample_evidence_dir_untrusted", 403);
  }
  const full = join(directory, filename);
  const fd = openSync(full, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.nlink !== 1 || (owner !== undefined && st.uid !== owner) || (st.mode & 0o777) !== 0o600 || st.size < 2 || st.size > MAX_EVIDENCE_BYTES) {
      reject("router_stock_sample_evidence_file_untrusted", 403);
    }
    const buf = readFileSync(fd);
    return { rawText: buf.toString("utf8"), sha256: sha256Hex(buf) };
  } finally {
    closeSync(fd);
  }
}

/**
 * Loads and strictly validates operator-owned private stock 3X-UI v3.4.1 sample admission evidence
 * from a canonical 0700 CREDENTIALS_DIRECTORY (file mode 0600, non-symlink).
 * Rejects placeholders, private keys/PSKs/webhooks, cross-epoch stitching, foreign clients,
 * non-TW exits lacking verified management jump proofs, and invalid /30 WG slots.
 * Preserves explicit `pending_field_evidence` status when independent flow proofs are not yet available.
 */
export function loadTrustedStockSampleAdmissionEvidence(
  credentialsDirectory: string | undefined,
  filename: string = ROUTER_STOCK_SAMPLE_EVIDENCE_FILENAME,
  now: Date = new Date(),
): TrustedStockSampleAdmissionEvidence {
  if (!credentialsDirectory) reject("router_stock_sample_evidence_missing", 409);
  const { rawText, sha256 } = readSealedEvidenceFile(credentialsDirectory, filename);
  for (const re of FORBIDDEN_RAW_PATTERNS) {
    if (re.test(rawText)) reject("router_stock_sample_forbidden_secret_or_placeholder", 400);
  }
  assertNoForbiddenReferenceBoard(rawText);

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    reject("router_stock_sample_evidence_json_invalid", 400);
  }
  const root = asObj(parsed, "router_stock_sample_evidence_invalid");
  if (root.kind !== ROUTER_STOCK_SAMPLE_EVIDENCE_KIND || root.schemaVersion !== 1) {
    reject("router_stock_sample_evidence_invalid", 400);
  }

  const intentRaw = asObj(root.fieldIntent, "router_stock_sample_intent_invalid");
  const requestId = reqStr(intentRaw.requestId, UUID_RE, "router_stock_sample_intent_invalid");
  const fieldEpochId = reqStr(intentRaw.fieldEpochId, SAFE_ID_RE, "router_stock_sample_intent_invalid");
  const fixedGroupId = reqStr(intentRaw.fixedGroupId, SAFE_TAG_RE, "router_stock_sample_intent_invalid");
  const operatorRef = reqStr(intentRaw.operatorRef, SAFE_ID_RE, "router_stock_sample_intent_invalid");
  const approvedDeviceCommitment = reqStr(
    intentRaw.approvedDeviceCommitment,
    HEX_64_RE,
    "router_stock_sample_device_commitment_required",
  );
  const displayName = typeof intentRaw.displayName === "string" && intentRaw.displayName.trim().length > 0 && intentRaw.displayName.trim().length <= 80
    ? intentRaw.displayName.trim()
    : reject("router_stock_sample_intent_invalid", 400);
  assertNoForbiddenReferenceBoard(displayName);

  const capturedAt = typeof intentRaw.capturedAt === "string" ? intentRaw.capturedAt : reject("router_stock_sample_intent_invalid", 400);
  const expiresAt = typeof intentRaw.expiresAt === "string" ? intentRaw.expiresAt : reject("router_stock_sample_intent_invalid", 400);
  const capturedMs = Date.parse(capturedAt);
  const expiresMs = Date.parse(expiresAt);
  const nowMs = now.getTime();
  if (!Number.isFinite(capturedMs) || !Number.isFinite(expiresMs) || expiresMs <= capturedMs || expiresMs - capturedMs > MAX_EVIDENCE_TTL_MS) {
    reject("router_stock_sample_intent_window_invalid", 400);
  }
  if (nowMs >= expiresMs || capturedMs > nowMs + CLOCK_SKEW_MS) {
    reject("router_stock_sample_evidence_expired", 409);
  }
  const minObsMs = capturedMs - CLOCK_SKEW_MS;
  const maxObsMs = Math.min(expiresMs, nowMs + CLOCK_SKEW_MS);

  // Validate exact 2 distinct relays (R1, R2) running stock 3X-UI v3.4.1 with 6 unique dedicated identities & matching routeTests.
  if (!Array.isArray(root.relays) || root.relays.length !== 2) {
    reject("router_stock_sample_relays_invalid", 400);
  }
  const seenRelayRoles = new Set<string>();
  const seenNodeIds = new Set<number>();
  const seenRelayIps = new Set<string>();
  const seenClientUuids = new Set<string>();
  const seenClientEmails = new Set<string>();
  const validatedRelays: StockSampleRelayEvidence[] = [];

  for (const rawRelay of root.relays) {
    const r = asObj(rawRelay, "router_stock_sample_relay_invalid");
    const role = r.role === "R1" || r.role === "R2" ? r.role : reject("router_stock_sample_relay_invalid", 400);
    if (seenRelayRoles.has(role)) reject("router_stock_sample_relay_duplicate", 400);
    seenRelayRoles.add(role);

    const nodeId = reqPosInt(r.nodeId, "router_stock_sample_relay_invalid");
    if (seenNodeIds.has(nodeId)) reject("router_stock_sample_relay_duplicate", 400);
    seenNodeIds.add(nodeId);

    const physicalRelayIp = typeof r.physicalRelayIp === "string" ? canonicalRouterIp(r.physicalRelayIp.trim()) : null;
    if (!physicalRelayIp || isIP(physicalRelayIp) !== 4 || seenRelayIps.has(physicalRelayIp)) {
      reject("router_stock_sample_relay_ip_invalid", 400);
    }
    seenRelayIps.add(physicalRelayIp);

    if (r.xuiVersion !== "3.4.1") reject("router_stock_sample_xui_version_unsupported", 409);
    const activeInstanceId = reqStr(r.activeInstanceId, SAFE_ID_RE, "router_stock_sample_instance_invalid");
    const inboundId = reqPosInt(r.inboundId, "router_stock_sample_relay_invalid");
    const inboundTag = reqStr(r.inboundTag, SAFE_TAG_RE, "router_stock_sample_relay_invalid");
    const inboundPort = reqPosInt(r.inboundPort, "router_stock_sample_relay_invalid");
    if (inboundPort > 65_535 || (role === "R1" && inboundPort !== 443)) {
      reject("router_stock_sample_inbound_port_invalid", 409);
    }
    const inboundRemark = typeof r.inboundRemark === "string" && r.inboundRemark.length <= 120
      ? r.inboundRemark.trim()
      : `${role}-${inboundTag}`;

    if (!Array.isArray(r.preexistingClientEmails) || r.preexistingClientEmails.length > 4096) {
      reject("router_stock_sample_preexisting_clients_invalid", 400);
    }
    const preexistingSet = new Set<string>();
    for (const item of r.preexistingClientEmails) {
      if (typeof item !== "string" || !item.trim()) reject("router_stock_sample_preexisting_clients_invalid", 400);
      preexistingSet.add(item.trim().toLowerCase());
    }

    if (!Array.isArray(r.dedicatedClients) || r.dedicatedClients.length !== 3) {
      reject("router_stock_sample_clients_count_invalid", 400);
    }
    const seenLegRoles = new Set<StockSampleLegRole>();
    const dedicatedClients: StockSampleDedicatedClient[] = [];
    for (const rawClient of r.dedicatedClients) {
      const c = asObj(rawClient, "router_stock_sample_client_invalid");
      const legRole: StockSampleLegRole =
        c.legRole === "live_e1" || c.legRole === "live_e2" || c.legRole === "daily_e1"
          ? c.legRole
          : reject("router_stock_sample_client_invalid", 400);
      if (seenLegRoles.has(legRole)) reject("router_stock_sample_client_role_duplicate", 400);
      seenLegRoles.add(legRole);

      const clientUuid = reqStr(c.clientUuid, UUID_RE, "router_stock_sample_client_uuid_invalid").toLowerCase();
      const clientEmail = reqStr(
        typeof c.clientEmail === "string" ? c.clientEmail.trim().toLowerCase() : "",
        SAFE_EMAIL_RE,
        "router_stock_sample_client_email_invalid",
      );
      if (
        seenClientUuids.has(clientUuid) ||
        seenClientEmails.has(clientEmail) ||
        preexistingSet.has(clientEmail) ||
        isProtectedProbeIdentifier({ clientEmail })
      ) {
        reject("router_stock_sample_identity_occupied", 409);
      }
      seenClientUuids.add(clientUuid);
      seenClientEmails.add(clientEmail);

      const subId = reqStr(c.subId, SAFE_SUB_RE, "router_stock_sample_client_invalid");
      const flow = typeof c.flow === "string" && c.flow.length <= 64 ? c.flow : reject("router_stock_sample_client_invalid", 400);
      const expectedOutboundTag = reqStr(c.expectedOutboundTag, SAFE_TAG_RE, "router_stock_sample_client_invalid");
      const exitGroupKey = reqStr(c.exitGroupKey, SAFE_TAG_RE, "router_stock_sample_client_invalid");

      const rp = asObj(c.runtimePresenceProof, "router_stock_sample_runtime_presence_missing");
      if (
        rp.activeInstanceId !== activeInstanceId ||
        rp.fieldEpochId !== fieldEpochId ||
        rp.inboundId !== inboundId ||
        rp.inboundTag !== inboundTag
      ) {
        reject("router_stock_sample_runtime_presence_mismatch", 409);
      }
      const inboundDigestSha256 = reqStr(rp.inboundDigestSha256, HEX_64_RE, "router_stock_sample_runtime_presence_mismatch");
      const observedAt = reqIsoInWindow(rp.observedAt, minObsMs, maxObsMs, "router_stock_sample_evidence_epoch_drift");

      dedicatedClients.push(
        Object.freeze({
          legRole,
          clientUuid,
          clientEmail,
          subId,
          flow,
          expectedOutboundTag,
          exitGroupKey,
          runtimePresenceProof: Object.freeze({
            activeInstanceId,
            fieldEpochId,
            inboundId,
            inboundTag,
            inboundDigestSha256,
            observedAt,
          }),
        }),
      );
    }

    // Validate read-only routeTests from the EXACT SAME activeInstanceId & fieldEpochId!
    if (!Array.isArray(r.routeTests) || r.routeTests.length < 4 || r.routeTests.length > 16) {
      reject("router_stock_sample_route_tests_incomplete", 409);
    }
    const routeTests: StockSampleRouteTestProof[] = r.routeTests.map((rawRt) => {
      const rt = asObj(rawRt, "router_stock_sample_route_test_invalid");
      if (rt.activeInstanceId !== activeInstanceId || rt.fieldEpochId !== fieldEpochId || rt.inboundTag !== inboundTag) {
        reject("router_stock_sample_route_test_instance_or_epoch_mismatch", 409);
      }
      const network = rt.network === "tcp" || rt.network === "udp" ? rt.network : reject("router_stock_sample_route_test_invalid", 400);
      const clientEmail = reqStr(
        typeof rt.clientEmail === "string" ? rt.clientEmail.trim().toLowerCase() : "",
        SAFE_EMAIL_RE,
        "router_stock_sample_route_test_invalid",
      );
      const matchedOutboundTag = reqStr(rt.matchedOutboundTag, SAFE_TAG_RE, "router_stock_sample_route_test_invalid");
      const observedAt = reqIsoInWindow(rt.observedAt, minObsMs, maxObsMs, "router_stock_sample_evidence_epoch_drift");
      return Object.freeze({ activeInstanceId, fieldEpochId, inboundTag, clientEmail, network, matchedOutboundTag, observedAt });
    });

    // Every dedicated client must have matching routeTest(s) on the required transport(s)!
    for (const c of dedicatedClients) {
      const reqNets: readonly ("tcp" | "udp")[] = c.legRole === "daily_e1" ? ["tcp", "udp"] : ["udp"];
      for (const net of reqNets) {
        const match = routeTests.find((rt) => rt.clientEmail === c.clientEmail && rt.network === net);
        if (!match || match.matchedOutboundTag !== c.expectedOutboundTag) {
          reject("router_stock_sample_route_test_mismatch", 409);
        }
      }
    }

    // Unassigned canary email routeTest prevents silent fallback leaks.
    const canaryRaw = asObj(r.unassignedCanaryRouteTest, "router_stock_sample_canary_route_test_missing");
    if (
      canaryRaw.activeInstanceId !== activeInstanceId ||
      canaryRaw.fieldEpochId !== fieldEpochId ||
      canaryRaw.inboundTag !== inboundTag
    ) {
      reject("router_stock_sample_route_test_instance_or_epoch_mismatch", 409);
    }
    const canaryEmail = reqStr(
      typeof canaryRaw.clientEmail === "string" ? canaryRaw.clientEmail.trim().toLowerCase() : "",
      SAFE_EMAIL_RE,
      "router_stock_sample_canary_route_test_invalid",
    );
    if (seenClientEmails.has(canaryEmail) || preexistingSet.has(canaryEmail)) {
      reject("router_stock_sample_canary_route_test_invalid", 409);
    }
    const canaryNet = canaryRaw.network === "tcp" || canaryRaw.network === "udp" ? canaryRaw.network : reject("router_stock_sample_canary_route_test_invalid", 400);
    const canaryMatched = reqStr(canaryRaw.matchedOutboundTag, SAFE_TAG_RE, "router_stock_sample_canary_route_test_invalid");
    const canaryExpected = reqStr(canaryRaw.expectedBlackholeTag, SAFE_TAG_RE, "router_stock_sample_canary_route_test_invalid");
    if (canaryMatched !== canaryExpected) {
      reject("router_stock_sample_canary_fallback_unproven", 409);
    }
    const canaryObservedAt = reqIsoInWindow(canaryRaw.observedAt, minObsMs, maxObsMs, "router_stock_sample_evidence_epoch_drift");

    validatedRelays.push(
      Object.freeze({
        role,
        nodeId,
        physicalRelayIp,
        xuiVersion: "3.4.1",
        activeInstanceId,
        inboundId,
        inboundTag,
        inboundPort,
        inboundRemark,
        preexistingClientEmails: Object.freeze([...preexistingSet]),
        dedicatedClients: Object.freeze(dedicatedClients),
        routeTests: Object.freeze(routeTests),
        unassignedCanaryRouteTest: Object.freeze({
          activeInstanceId,
          fieldEpochId,
          inboundTag,
          clientEmail: canaryEmail,
          network: canaryNet,
          matchedOutboundTag: canaryMatched,
          expectedBlackholeTag: canaryExpected,
          observedAt: canaryObservedAt,
        }),
      }),
    );
  }
  const r1 = validatedRelays.find((r) => r.role === "R1");
  const r2 = validatedRelays.find((r) => r.role === "R2");
  if (!r1 || !r2) reject("router_stock_sample_relays_invalid", 400);

  // Validate exact 2 distinct exits (E1, E2) with E-side WG interface ownership (/30s + public keys) & non-TW jump proof.
  if (!Array.isArray(root.exits) || root.exits.length !== 2) {
    reject("router_stock_sample_exits_invalid", 400);
  }
  const seenExitRoles = new Set<string>();
  const seenHostIds = new Set<number>();
  const seenCarrierIds = new Set<number>();
  const seenSlotRoles = new Set<RouterPeerRole>();
  const seenSlotCidrs = new Set<string>();
  const seenPlacedDevicePubKeys = new Set<string>();
  const validatedExits: StockSampleExitEvidence[] = [];

  for (const rawExit of root.exits) {
    const e = asObj(rawExit, "router_stock_sample_exit_invalid");
    const role = e.role === "E1" || e.role === "E2" ? e.role : reject("router_stock_sample_exit_invalid", 400);
    if (seenExitRoles.has(role)) reject("router_stock_sample_exit_duplicate", 400);
    seenExitRoles.add(role);

    const hostId = reqPosInt(e.hostId, "router_stock_sample_exit_invalid");
    const carrierExitId = reqPosInt(e.carrierExitId, "router_stock_sample_exit_invalid");
    let proxyExitId: number | null;
    if (role === "E1") {
      proxyExitId = reqPosInt(e.proxyExitId, "router_stock_sample_exit_invalid");
    } else if (e.proxyExitId === undefined || e.proxyExitId === null) {
      // E2 has WG-only transport in this order; do NOT require or invent an E2 daily proxy exit!
      proxyExitId = null;
    } else {
      proxyExitId = reqPosInt(e.proxyExitId, "router_stock_sample_exit_invalid");
    }
    if (seenHostIds.has(hostId) || seenCarrierIds.has(carrierExitId) || (proxyExitId !== null && proxyExitId === carrierExitId)) {
      reject("router_stock_sample_exit_duplicate", 400);
    }
    seenHostIds.add(hostId);
    seenCarrierIds.add(carrierExitId);

    const authoritativeRegion =
      e.authoritativeRegion === null || e.authoritativeRegion === undefined
        ? null
        : typeof e.authoritativeRegion === "string" && e.authoritativeRegion.trim().length > 0
          ? e.authoritativeRegion.trim()
          : null;

    let managementJumpProof: StockSampleExitEvidence["managementJumpProof"];
    if (!isAuthoritativeTaiwanRegion(authoritativeRegion)) {
      // Non-TW and unknown-region residential nodes MUST prove approved management jump + whitelist egress!
      const jp = asObj(e.managementJumpProof, "router_stock_sample_management_jump_required");
      if (jp.fieldEpochId !== fieldEpochId) reject("router_stock_sample_evidence_epoch_drift", 409);
      const whitelistEgressIp = typeof jp.whitelistEgressIp === "string" ? canonicalRouterIp(jp.whitelistEgressIp.trim()) : null;
      if (!whitelistEgressIp || isIP(whitelistEgressIp) !== 4) reject("router_stock_sample_management_jump_required", 409);
      managementJumpProof = Object.freeze({
        jumpId: reqStr(jp.jumpId, SAFE_ID_RE, "router_stock_sample_management_jump_required"),
        whitelistEntryId: reqStr(jp.whitelistEntryId, SAFE_ID_RE, "router_stock_sample_management_jump_required"),
        whitelistEgressIp,
        verifiedAt: reqIsoInWindow(jp.verifiedAt, minObsMs, maxObsMs, "router_stock_sample_evidence_epoch_drift"),
        fieldEpochId,
      });
    }

    const wgRaw = asObj(e.wgInterfaceOwnership, "router_stock_sample_wg_ownership_invalid");
    if (wgRaw.fieldEpochId !== fieldEpochId || wgRaw.listenPort !== 51820) {
      reject("router_stock_sample_wg_ownership_invalid", 409);
    }
    const interfaceName = reqStr(wgRaw.interfaceName, SAFE_IFACE_RE, "router_stock_sample_wg_ownership_invalid");
    const serverPublicKey = reqWgPubKey(wgRaw.serverPublicKey, "router_stock_sample_wg_ownership_invalid");
    const interfaceDigestSha256 = reqStr(wgRaw.interfaceDigestSha256, HEX_64_RE, "router_stock_sample_wg_ownership_invalid");
    const wgObservedAt = reqIsoInWindow(wgRaw.observedAt, minObsMs, maxObsMs, "router_stock_sample_evidence_epoch_drift");

    const expectedRolesForExit: readonly RouterPeerRole[] = role === "E1" ? ["e1_business", "e1_probe"] : ["e2_business"];
    if (!Array.isArray(wgRaw.assignedSlots) || wgRaw.assignedSlots.length !== expectedRolesForExit.length) {
      reject("router_stock_sample_wg_slots_invalid", 400);
    }
    const assignedSlots: StockSampleExitWgSlot[] = wgRaw.assignedSlots.map((rawSlot) => {
      const s = asObj(rawSlot, "router_stock_sample_wg_slots_invalid");
      const slotRole =
        s.role === "e1_business" || s.role === "e1_probe" || s.role === "e2_business"
          ? s.role
          : reject("router_stock_sample_wg_slots_invalid", 400);
      if (!expectedRolesForExit.includes(slotRole) || seenSlotRoles.has(slotRole)) {
        reject("router_stock_sample_wg_slots_invalid", 400);
      }
      if (s.slotOccupiedByForeignPeer !== false) {
        reject("router_stock_sample_wg_slot_occupied", 409);
      }
      const slot: RouterPeerSlot = {
        cidr: typeof s.cidr === "string" ? s.cidr.trim() : "",
        serverAddress: typeof s.serverAddress === "string" ? s.serverAddress.trim() : "",
        clientAddress: typeof s.clientAddress === "string" ? s.clientAddress.trim() : "",
      };
      try {
        assertPeerSlot(slot);
      } catch {
        reject("router_stock_sample_wg_slots_invalid", 400);
      }
      if (seenSlotCidrs.has(slot.cidr)) reject("router_stock_sample_wg_slots_duplicate", 409);
      const placedDevicePublicKey = reqWgPubKey(
        s.placedDevicePublicKey,
        "router_stock_sample_placed_keys_required",
      );
      if (placedDevicePublicKey === serverPublicKey || seenPlacedDevicePubKeys.has(placedDevicePublicKey)) {
        reject("router_stock_sample_placed_keys_duplicate", 409);
      }
      seenPlacedDevicePubKeys.add(placedDevicePublicKey);
      seenSlotRoles.add(slotRole);
      seenSlotCidrs.add(slot.cidr);
      return Object.freeze({
        role: slotRole,
        ...slot,
        slotOccupiedByForeignPeer: false as const,
        placedDevicePublicKey,
      });
    });

    validatedExits.push(
      Object.freeze({
        role,
        hostId,
        ...(proxyExitId !== null ? { proxyExitId } : { proxyExitId: null }),
        carrierExitId,
        authoritativeRegion,
        ...(managementJumpProof ? { managementJumpProof } : {}),
        wgInterfaceOwnership: Object.freeze({
          interfaceName,
          listenPort: 51820 as const,
          serverPublicKey,
          interfaceDigestSha256,
          observedAt: wgObservedAt,
          fieldEpochId,
          assignedSlots: Object.freeze(assignedSlots),
        }),
      }),
    );
  }
  const e1 = validatedExits.find((e) => e.role === "E1");
  const e2 = validatedExits.find((e) => e.role === "E2");
  if (!e1 || !e2 || seenSlotRoles.size !== 3) reject("router_stock_sample_exits_invalid", 400);

  // Validate independentFlowProofs: retain explicit pending gate when field evidence is not yet available!
  const flowRaw = asObj(root.independentFlowProofs, "router_stock_sample_independent_flow_invalid");
  let independentFlowProofs: StockSampleIndependentFlowProofs;
  if (flowRaw.status === "pending_field_evidence") {
    const pendingReason = typeof flowRaw.pendingReason === "string" && flowRaw.pendingReason.trim()
      ? flowRaw.pendingReason.trim().slice(0, 160)
      : "independent_observer_flow_proof_not_yet_collected";
    independentFlowProofs = Object.freeze({ status: "pending_field_evidence", pendingReason });
  } else if (flowRaw.status === "verified") {
    const expectedKeys = new Set([
      ...ROUTER_LIVE_PATHS.map((p) => `live:${p}`),
      ...ROUTER_DAILY_PATHS.map((p) => `daily:${p}`),
    ]);
    if (!Array.isArray(flowRaw.records) || flowRaw.records.length !== expectedKeys.size) {
      reject("router_stock_sample_independent_flow_incomplete", 409);
    }
    const seenKeys = new Set<string>();
    const records: StockSampleIndependentFlowRecord[] = flowRaw.records.map((rawRec) => {
      const rec = asObj(rawRec, "router_stock_sample_independent_flow_invalid");
      if (rec.witnessSource !== "independent_observer" || rec.fieldEpochId !== fieldEpochId) {
        reject("router_stock_sample_independent_flow_untrusted", 409);
      }
      const purpose = rec.purpose === "live" || rec.purpose === "daily" ? rec.purpose : reject("router_stock_sample_independent_flow_invalid", 400);
      const path =
        rec.path === "R1E1" || rec.path === "R2E1" || rec.path === "R1E2" || rec.path === "R2E2"
          ? rec.path
          : reject("router_stock_sample_independent_flow_invalid", 400);
      const key = `${purpose}:${path}`;
      if (!expectedKeys.has(key) || seenKeys.has(key)) reject("router_stock_sample_independent_flow_incomplete", 409);
      seenKeys.add(key);
      const observedEgressIp = typeof rec.observedEgressIp === "string" ? canonicalRouterIp(rec.observedEgressIp.trim()) : null;
      if (!observedEgressIp || isIP(observedEgressIp) !== 4) reject("router_stock_sample_independent_flow_invalid", 400);
      const observedAt = reqIsoInWindow(rec.observedAt, minObsMs, maxObsMs, "router_stock_sample_evidence_epoch_drift");
      const proofDigestSha256 = reqStr(rec.proofDigestSha256, HEX_64_RE, "router_stock_sample_independent_flow_invalid");
      return Object.freeze({ purpose, path, witnessSource: "independent_observer" as const, fieldEpochId, observedEgressIp, observedAt, proofDigestSha256 });
    });
    if (seenKeys.size !== expectedKeys.size) reject("router_stock_sample_independent_flow_incomplete", 409);
    independentFlowProofs = Object.freeze({ status: "verified", records: Object.freeze(records) });
  } else {
    reject("router_stock_sample_independent_flow_invalid", 400);
  }

  return Object.freeze({
    kind: ROUTER_STOCK_SAMPLE_EVIDENCE_KIND,
    schemaVersion: 1,
    evidenceSha256: sha256,
    fieldIntent: Object.freeze({
      requestId,
      fieldEpochId,
      fixedGroupId,
      operatorRef,
      displayName,
      approvedDeviceCommitment,
      capturedAt,
      expiresAt,
    }),
    relays: Object.freeze([r1, r2] as const),
    exits: Object.freeze([e1, e2] as const),
    independentFlowProofs,
  });
}

/**
 * Reads the immutable approved device commitment + exact 3 placed WG public keys bound at stock sample admission
 * (returns null for all non-stock-sample orders so existing paths remain completely unaffected).
 */
export function readStockSampleDevicePin(
  db: DatabaseConnection,
  accountId: number,
  expectedGeneration?: number,
): StockSampleDevicePin | null {
  const row = db
    .prepare(
      `SELECT details_json FROM traffic_control_events
       WHERE account_id = ? AND event_type = 'router_plan_ready'
       ORDER BY id DESC LIMIT 1`,
    )
    .all(accountId)[0] as { readonly details_json: string } | undefined;
  if (!row) return null;
  try {
    const parsed = JSON.parse(row.details_json) as {
      readonly admissionMode?: unknown;
      readonly generation?: unknown;
      readonly stockSampleDevicePin?: Partial<StockSampleDevicePin>;
    };
    if (parsed.admissionMode !== "stock_3x_sample_evidence_v1" || !parsed.stockSampleDevicePin) return null;
    const pin = parsed.stockSampleDevicePin;
    if (
      typeof pin.approvedDeviceCommitment !== "string" ||
      !HEX_64_RE.test(pin.approvedDeviceCommitment) ||
      typeof pin.fieldEpochId !== "string" ||
      typeof pin.evidenceSha256 !== "string" ||
      !HEX_64_RE.test(pin.evidenceSha256) ||
      typeof pin.generation !== "number" ||
      !pin.placedDevicePublicKeys ||
      typeof pin.placedDevicePublicKeys.e1_business !== "string" ||
      typeof pin.placedDevicePublicKeys.e1_probe !== "string" ||
      typeof pin.placedDevicePublicKeys.e2_business !== "string"
    ) {
      reject("router_stock_sample_device_pin_corrupt", 409);
    }
    if (expectedGeneration !== undefined && pin.generation !== expectedGeneration) {
      reject("router_delivery_stale", 409);
    }
    return Object.freeze({
      approvedDeviceCommitment: pin.approvedDeviceCommitment,
      placedDevicePublicKeys: Object.freeze({
        e1_business: pin.placedDevicePublicKeys.e1_business,
        e1_probe: pin.placedDevicePublicKeys.e1_probe,
        e2_business: pin.placedDevicePublicKeys.e2_business,
      }),
      fieldEpochId: pin.fieldEpochId,
      evidenceSha256: pin.evidenceSha256,
      generation: pin.generation,
    });
  } catch (err) {
    if (err instanceof TrafficControlDomainError) throw err;
    return null;
  }
}

/**
 * Enforces exact approved commitment match BEFORE assign_device binds any device credential to a stock sample order.
 * No-op for all non-stock-sample orders.
 */
export function assertStockSampleApprovedCommitment(
  db: DatabaseConnection,
  accountId: number,
  generation: number,
  candidateCommitment: string,
): void {
  const pin = readStockSampleDevicePin(db, accountId, generation);
  if (!pin) return;
  if (!HEX_64_RE.test(candidateCommitment)) {
    reject("router_stock_sample_device_commitment_mismatch", 409);
  }
  const expectedBuf = Buffer.from(pin.approvedDeviceCommitment, "hex");
  const actualBuf = Buffer.from(candidateCommitment, "hex");
  if (actualBuf.length !== expectedBuf.length || !timingSafeEqual(actualBuf, expectedBuf)) {
    reject("router_stock_sample_device_commitment_mismatch", 409);
  }
}

function readAuthorizedStockSampleCommitment(
  db: DatabaseConnection,
  accountId: number,
  pin: StockSampleDevicePin,
): string {
  const row = db
    .prepare(
      `SELECT details_json FROM traffic_control_events
       WHERE account_id = ? AND event_type = ?
       ORDER BY id DESC LIMIT 1`,
    )
    .all(accountId, ROUTER_STOCK_SAMPLE_CREDENTIAL_ROTATED_EVENT)[0] as { readonly details_json: string } | undefined;
  if (!row) return pin.approvedDeviceCommitment;
  try {
    const parsed = JSON.parse(row.details_json) as {
      readonly generation?: unknown;
      readonly fieldEpochId?: unknown;
      readonly evidenceSha256?: unknown;
      readonly replacementCredentialSha256?: unknown;
    };
    if (
      parsed.generation !== pin.generation ||
      parsed.fieldEpochId !== pin.fieldEpochId ||
      parsed.evidenceSha256 !== pin.evidenceSha256 ||
      typeof parsed.replacementCredentialSha256 !== "string" ||
      !HEX_64_RE.test(parsed.replacementCredentialSha256)
    ) {
      reject("router_stock_sample_device_pin_corrupt", 409);
    }
    return parsed.replacementCredentialSha256;
  } catch (err) {
    if (err instanceof TrafficControlDomainError) throw err;
    reject("router_stock_sample_device_pin_corrupt", 409);
  }
}

/**
 * Enforces exact role-for-role match between device-proven 3-WG public keys and E-side placed keys
 * (and current authorized commitment — immutable initial pin or audited expired-credential replacement)
 * BEFORE preflight acceptance or stage_master_config writes/queues any bundle.
 * No-op for all non-stock-sample orders.
 */
export function assertStockSamplePlacedKeysMatch(
  db: DatabaseConnection,
  accountId: number,
  generation: number,
  candidateKeys: Readonly<Record<RouterPeerRole, string>> | undefined,
  candidateCommitment?: string,
): void {
  const pin = readStockSampleDevicePin(db, accountId, generation);
  if (!pin) return;
  if (candidateCommitment !== undefined) {
    if (!HEX_64_RE.test(candidateCommitment)) {
      reject("router_stock_sample_device_commitment_mismatch", 409);
    }
    const expectedCommitment = readAuthorizedStockSampleCommitment(db, accountId, pin);
    const expectedBuf = Buffer.from(expectedCommitment, "hex");
    const actualBuf = Buffer.from(candidateCommitment, "hex");
    if (actualBuf.length !== expectedBuf.length || !timingSafeEqual(actualBuf, expectedBuf)) {
      reject("router_stock_sample_device_commitment_mismatch", 409);
    }
  }
  if (
    !candidateKeys ||
    candidateKeys.e1_business !== pin.placedDevicePublicKeys.e1_business ||
    candidateKeys.e1_probe !== pin.placedDevicePublicKeys.e1_probe ||
    candidateKeys.e2_business !== pin.placedDevicePublicKeys.e2_business
  ) {
    reject("router_stock_sample_placed_keys_mismatch", 409);
  }
}

/**
 * Checks device preflight PoP keys against the immutable stock sample pin ONLY after timing-safe
 * verification of the caller's device token against the bound credentialSha256 (so wrong tokens
 * still fall through to normal 403 router_device_unauthorized). No-op for non-stock orders.
 */
export function assertStockSamplePreflightKeysMatch(
  db: DatabaseConnection,
  deliveryId: string,
  rawToken: string,
  generation: number,
  candidateKeys: Readonly<Record<RouterPeerRole, string>> | undefined,
): void {
  const row = db
    .prepare(
      `SELECT account_id FROM traffic_control_events
       WHERE event_type = 'router_plan_ready'
         AND json_extract(details_json, '$.routerActivation.deliveryId') = ?
       ORDER BY id DESC LIMIT 1`,
    )
    .all(deliveryId)[0] as { readonly account_id: number } | undefined;
  if (!row) return;
  const device = readRouterDelivery(db, row.account_id)?.state.device;
  if (!device || !HEX_64_RE.test(device.credentialSha256)) return;
  const tokShaBuf = Buffer.from(sha256Hex(rawToken), "hex");
  const expectedBuf = Buffer.from(device.credentialSha256, "hex");
  if (tokShaBuf.length !== expectedBuf.length || !timingSafeEqual(tokShaBuf, expectedBuf)) {
    return;
  }
  assertStockSamplePlacedKeysMatch(db, row.account_id, generation, candidateKeys, device.credentialSha256);
}

function readDbExitCapacity(
  db: DatabaseConnection,
  exitRow: { readonly id: number; readonly allocation_mode: string; readonly max_accounts: number; readonly egress_ip: string },
  use: "primary" | "backup",
): RouterExitCapacity {
  const egressIp = canonicalRouterIp(exitRow.egress_ip);
  if (!egressIp) reject("router_stock_sample_exit_egress_invalid", 409);
  const siblings = (
    db
      .prepare("SELECT id, exit_key, egress_ip, connect_host, allocation_mode FROM residential_exits")
      .all() as {
        readonly id: number;
        readonly exit_key: string;
        readonly egress_ip: string | null;
        readonly connect_host: string;
        readonly allocation_mode: string;
      }[]
  ).filter((row) => canonicalRouterIp(row.egress_ip ?? row.connect_host) === egressIp);

  const ids = new Map(siblings.map((row) => [row.id, row]));
  const names = new Map(siblings.map((row) => [row.exit_key.toLowerCase(), row]));
  for (const row of siblings) {
    const hostKey = row.connect_host.toLowerCase();
    if (!names.has(hostKey) || row.allocation_mode === "exclusive") names.set(hostKey, row);
  }
  const occupants = new Map<number, boolean>();
  if (siblings.length > 0) {
    const idPlaceholders = siblings.map(() => "?").join(",");
    const namePlaceholders = [...names.keys()].map(() => "?").join(",");
    const bindings = db
      .prepare(
        `SELECT b.account_id, m.exit_id,
                lower(COALESCE(b.desired_exit_group_key, b.exit_group_key, '')) AS exit_key
         FROM traffic_account_bindings b
         LEFT JOIN residential_exit_node_mounts m
           ON m.node_id = b.node_id AND lower(m.outbound_tag) = lower(COALESCE(b.outbound_tag, ''))
         WHERE m.exit_id IN (${idPlaceholders})
            OR lower(COALESCE(b.desired_exit_group_key, b.exit_group_key, '')) IN (${namePlaceholders})`,
      )
      .all(...ids.keys(), ...names.keys()) as {
        readonly account_id: number;
        readonly exit_id: number | null;
        readonly exit_key: string;
      }[];
    for (const binding of bindings) {
      const matched = (binding.exit_id === null ? undefined : ids.get(binding.exit_id)) ?? names.get(binding.exit_key);
      occupants.set(binding.account_id, occupants.get(binding.account_id) === true || matched?.allocation_mode === "exclusive");
    }
  }
  const exclusive = exitRow.allocation_mode === "exclusive";
  const limit = exclusive ? 1 : use === "primary" ? Math.min(2, exitRow.max_accounts) : 3;
  return {
    egressIp,
    use,
    exclusive,
    limit,
    existingAccounts: [...occupants].map(([accountId, isExcl]) => ({ accountId, exclusive: isExcl })),
  };
}

/**
 * Isolated, no-remote-write, sample-only stock 3X-UI v3.4.1 order admission.
 * - Hard-disabled in production and requires `noRemoteWrites === true`.
 * - Never calls stock 3X panels or any remote host.
 * - Never softens `provisionRouterTopology`.
 * - Reuses `reserveRouterSlots` / `linkRouterAccount` / `completeRouterLease` / `createManagedTrafficAccount` /
 *   `createRouterActivationPlan` / `appendRouterDelivery` to produce a bona fide staged order (`phase: "staged"`,
 *   `activatedAt: null`, `cycle_used_2x_bytes: 0`) ready for device pairing & single-button `stage_master_config`.
 */
export async function admitVerifiedStockSampleOrder(
  options: {
    readonly database: DatabaseConnection;
    readonly encKeyring: TokenHmacKeyring;
    readonly xuiClient: XuiClient;
    readonly nodeEnv?: RuntimeEnvironment;
    readonly noRemoteWrites: boolean;
    readonly masterProvider?: TrustedXr30RuntimeMasterProvider | null;
    readonly now?: () => Date;
  },
  evidence: TrustedStockSampleAdmissionEvidence,
  correlation: StockSampleAdmissionRequestCorrelation,
  inputScope: {
    readonly nodeIds: readonly number[];
    readonly primaryExitId: number;
    readonly routerTopology?: RouterTopologySelection;
    readonly displayName?: string | null;
    readonly note?: string | null;
  },
  adminUserId: number,
  adminEmail: string,
): Promise<OneClickProvisionResult> {
  if (options.nodeEnv === "production") reject("router_stock_sample_admission_disabled", 403);
  if (options.noRemoteWrites !== true) reject("router_stock_sample_requires_no_remote_writes", 403);

  const { database } = options;
  const nowDate = options.now ? options.now() : new Date();
  const nowMs = nowDate.getTime();
  const at = () => (options.now ? options.now() : new Date()).toISOString();

  // 1) Correlate request IDs against sealed operator-owned evidence (NO request booleans alone!).
  if (
    !UUID_RE.test(correlation.requestId) ||
    !SAFE_ID_RE.test(correlation.fieldEpochId) ||
    !HEX_64_RE.test(correlation.evidenceSha256)
  ) {
    reject("invalid_request", 400);
  }
  const evShaBuf = Buffer.from(evidence.evidenceSha256, "hex");
  const reqShaBuf = Buffer.from(correlation.evidenceSha256, "hex");
  if (
    correlation.requestId !== evidence.fieldIntent.requestId ||
    correlation.fieldEpochId !== evidence.fieldIntent.fieldEpochId ||
    evShaBuf.length !== reqShaBuf.length ||
    !timingSafeEqual(evShaBuf, reqShaBuf)
  ) {
    reject("router_stock_sample_correlation_mismatch", 409);
  }
  if (nowMs >= Date.parse(evidence.fieldIntent.expiresAt)) {
    reject("router_stock_sample_evidence_expired", 409);
  }

  // 2) No circular pre-delivery gate: `pending_field_evidence` is permitted for non-active staged sample
  //    admission (independent device traffic witnesses necessarily happen AFTER claim + config apply).
  //    Formal activation/billing remain strictly gated by existing staged/claimed/independent acceptance.
  const [r1Ev, r2Ev] = evidence.relays;
  const [e1Ev, e2Ev] = evidence.exits;
  const e1ProxyExitId = e1Ev.proxyExitId;
  if (typeof e1ProxyExitId !== "number" || !Number.isSafeInteger(e1ProxyExitId) || e1ProxyExitId < 1) {
    reject("router_stock_sample_exits_invalid", 400);
  }
  const e2StandbyExitId = stockSampleStandbyExitId(e2Ev);
  if (
    inputScope.nodeIds.length !== 2 ||
    inputScope.nodeIds[0] !== r1Ev.nodeId ||
    inputScope.nodeIds[1] !== r2Ev.nodeId ||
    inputScope.primaryExitId !== e1ProxyExitId
  ) {
    reject("router_stock_sample_scope_mismatch", 409);
  }
  if (inputScope.routerTopology) {
    const rt = inputScope.routerTopology;
    if (
      rt.primaryRelayId !== r1Ev.nodeId ||
      rt.secondaryRelayId !== r2Ev.nodeId ||
      rt.primaryExitId !== e1ProxyExitId ||
      rt.standbyExitId !== e2StandbyExitId
    ) {
      reject("router_stock_sample_scope_mismatch", 409);
    }
  }

  const requestDigest = sha256Hex(
    JSON.stringify([
      ROUTER_STOCK_SAMPLE_EVIDENCE_KIND,
      evidence.evidenceSha256,
      evidence.fieldIntent.fieldEpochId,
      evidence.fieldIntent.fixedGroupId,
      r1Ev.nodeId,
      r2Ev.nodeId,
      e1ProxyExitId,
      e2Ev.proxyExitId ?? null,
      e1Ev.carrierExitId,
      e2Ev.carrierExitId,
    ]),
  );

  // 3) Check request digest drift before DB lookup; validate canonical DB & confirmedIps before any idempotent replay!
  const previous = byRouterRequest(database, evidence.fieldIntent.requestId);
  if (previous && previous.request_digest !== requestDigest) {
    reject("router_request_changed", 409);
  }

  // 4) Load & cross-verify real DB nodes, exits, authoritative regions, confirmedIps, independent flow egress IPs, & sealed master combo!
  type DbNode = { readonly id: number; readonly code: string; readonly relay_ip: string | null; readonly public_host: string | null; readonly is_enabled: number };
  type DbExit = {
    readonly id: number; readonly host_id: number | null; readonly exit_class: string;
    readonly connect_host: string; readonly connect_port: number; readonly egress_ip: string | null;
    readonly purity_status: string; readonly allocation_mode: string; readonly max_accounts: number;
    readonly upstream_expires_at: string | null;
  };
  type DbHost = {
    readonly id: number;
    readonly region: string | null;
    readonly primary_ip: string | null;
    readonly source_type: string;
    readonly upstream_expires_at: string | null;
  };

  const readValidatedDbState = () => {
    const loadNode = (ev: StockSampleRelayEvidence) => {
      const row = database
        .prepare("SELECT * FROM xui_nodes WHERE id = ? LIMIT 1")
        .all(ev.nodeId)[0] as (DbNode & Record<string, unknown>) | undefined;
      if (!row) reject("router_stock_sample_node_unavailable", 409);
      const relayIp = canonicalRouterIp((row.relay_ip ?? "").trim());
      const publicIp = canonicalRouterIp((row.public_host ?? "").trim());
      const dbHost = relayIp ?? publicIp;
      if (!dbHost || dbHost !== ev.physicalRelayIp) reject("router_stock_sample_node_drift", 409);
      if (relayIp !== null && publicIp !== null && relayIp !== publicIp) {
        reject("router_stock_sample_node_drift", 409);
      }
      if (row.is_enabled === 1) {
        const auth = __trafficInternal.decryptNodeAuth(row as never, options.encKeyring);
        return { row, relayIp: dbHost, managementTarget: routerManagementTarget(auth), evidenceOnlyNoCredential: false };
      }
      // Explicitly evidence-only disabled stock relay: cryptographically verify authenticated empty token envelope!
      const offline = __trafficInternal.decryptNodeOfflineTarget(row as never, options.encKeyring);
      return { row, relayIp: dbHost, managementTarget: offline.managementTarget, evidenceOnlyNoCredential: true };
    };
    const loadExitPair = (ev: StockSampleExitEvidence) => {
      const host = database
        .prepare("SELECT id, region, primary_ip, source_type, upstream_expires_at FROM residential_exit_hosts WHERE id = ? LIMIT 1")
        .all(ev.hostId)[0] as DbHost | undefined;
      const carrier = database
        .prepare("SELECT id, host_id, exit_class, connect_host, connect_port, egress_ip, purity_status, allocation_mode, max_accounts, upstream_expires_at FROM residential_exits WHERE id = ? LIMIT 1")
        .all(ev.carrierExitId)[0] as DbExit | undefined;
      const hasProxy = typeof ev.proxyExitId === "number" && Number.isSafeInteger(ev.proxyExitId) && ev.proxyExitId >= 1;
      if (ev.role === "E1" && !hasProxy) {
        reject("router_stock_sample_exit_drift", 409);
      }
      const proxy = hasProxy
        ? (database
            .prepare("SELECT id, host_id, exit_class, connect_host, connect_port, egress_ip, purity_status, allocation_mode, max_accounts, upstream_expires_at FROM residential_exits WHERE id = ? LIMIT 1")
            .all(ev.proxyExitId!)[0] as DbExit | undefined) ?? null
        : null;
      if (
        !host || !carrier || (hasProxy && !proxy) ||
        host.source_type !== "managed_host" ||
        carrier.host_id !== host.id ||
        carrier.exit_class !== "wg_carrier" ||
        carrier.connect_port !== 51820 ||
        carrier.purity_status === "polluted_disabled" ||
        (proxy !== null && (proxy.host_id !== host.id || proxy.exit_class !== "proxy" || proxy.purity_status === "polluted_disabled"))
      ) {
        reject("router_stock_sample_exit_drift", 409);
      }
      for (const exp of [host.upstream_expires_at, proxy?.upstream_expires_at ?? null, carrier.upstream_expires_at]) {
        if (exp !== null && !(Date.parse(exp) > nowMs)) reject("router_stock_sample_exit_expired", 409);
      }
      const carrierEgress = canonicalRouterIp(carrier.egress_ip);
      const hostPrimaryIp = canonicalRouterIp(host.primary_ip);
      const proxyEgress = proxy !== null ? canonicalRouterIp(proxy.egress_ip) : carrierEgress;
      if (!carrierEgress || !proxyEgress || proxyEgress !== carrierEgress || hostPrimaryIp !== carrierEgress) {
        reject("router_stock_sample_exit_drift", 409);
      }
      // Fail closed if DB shows non-TW region while evidence claimed TW (cannot bypass jump requirement!).
      if (isAuthoritativeTaiwanRegion(ev.authoritativeRegion) && host.region !== null && !isAuthoritativeTaiwanRegion(host.region)) {
        reject("router_stock_sample_management_jump_required", 409);
      }
      return { host, proxy, carrier, egressIp: carrierEgress };
    };
    const state = { r1: loadNode(r1Ev), r2: loadNode(r2Ev), e1: loadExitPair(e1Ev), e2: loadExitPair(e2Ev) };
    if (inputScope.routerTopology) {
      const cPrimaryRelay = canonicalRouterIp(inputScope.routerTopology.confirmedIps.primaryRelay);
      const cSecondaryRelay = canonicalRouterIp(inputScope.routerTopology.confirmedIps.secondaryRelay);
      const cPrimaryExit = canonicalRouterIp(inputScope.routerTopology.confirmedIps.primaryExit);
      const cStandbyExit = canonicalRouterIp(inputScope.routerTopology.confirmedIps.standbyExit);
      if (
        cPrimaryRelay === null || cPrimaryRelay !== state.r1.relayIp || cPrimaryRelay !== r1Ev.physicalRelayIp ||
        cSecondaryRelay === null || cSecondaryRelay !== state.r2.relayIp || cSecondaryRelay !== r2Ev.physicalRelayIp ||
        cPrimaryExit === null || cPrimaryExit !== state.e1.egressIp ||
        cStandbyExit === null || cStandbyExit !== state.e2.egressIp
      ) {
        reject("router_selection_changed", 409);
      }
    }
    return state;
  };

  const dbState = readValidatedDbState();

  // Complete idempotent replay check via real router_slot_leases AFTER validating canonical DB & confirmedIps!
  if (previous) {
    if (previous.state === "ready" && previous.account_id !== null) {
      const prior = __trafficInternal.queryFirst<{ readonly details_json: string }>(
        database,
        `SELECT details_json FROM traffic_control_events WHERE account_id=? AND event_type='router_plan_ready'
         AND json_extract(details_json,'$.generation')=? ORDER BY id DESC LIMIT 1`,
        previous.account_id,
        previous.generation,
      );
      const account = listTrafficAccounts(database, options.now).find((a) => a.id === previous.account_id) ?? null;
      if (prior && account) {
        const parsed = JSON.parse(prior.details_json) as { readonly result?: Pick<OneClickProvisionResult, "routerHandoff" | "syncedNodes" | "probeResults"> };
        if (parsed.result?.routerHandoff) {
          return {
            ...parsed.result,
            mode: "new_account",
            preset: "router_wg_live",
            account,
            subPath: null,
            subscriptionUrl: null,
            clashSubscriptionUrl: null,
            createdLegs: [],
            preflightStatus: "verified",
            deliveryStatus: "pending",
            queuedIdleNodes: [],
            residentialPool: listResidentialExitPool(database, options.now),
          };
        }
      }
    }
    reject(previous.state === "frozen" ? "router_plan_manual_recovery" : "router_request_already_used", 409);
  }

  // When independent flow proofs claim "verified", strictly cross-check every egress IP against DB (never accept false verified!).
  if (evidence.independentFlowProofs.status === "verified") {
    for (const rec of evidence.independentFlowProofs.records) {
      const expectedIp = rec.path.endsWith("E2") ? dbState.e2.egressIp : dbState.e1.egressIp;
      if (rec.observedEgressIp !== expectedIp) {
        reject("router_stock_sample_independent_flow_egress_mismatch", 409);
      }
    }
  }

  // If sealed master provider is loaded, cross-verify exact R1/R2/E1/E2 hosts, ports & WG server public keys!
  if (options.masterProvider) {
    const matchedCombo = options.masterProvider.boundCombinations.find(
      (c) =>
        c.board === options.masterProvider!.master.softwareBase.board &&
        c.r1Relay.host === r1Ev.physicalRelayIp &&
        c.r1Relay.port === r1Ev.inboundPort &&
        c.r2Relay.host === r2Ev.physicalRelayIp &&
        c.r2Relay.port === r2Ev.inboundPort &&
        c.e1Carrier.host === dbState.e1.carrier.connect_host &&
        c.e1Carrier.port === dbState.e1.carrier.connect_port &&
        c.e1Carrier.serverPublicKey === e1Ev.wgInterfaceOwnership.serverPublicKey &&
        c.e2Carrier.host === dbState.e2.carrier.connect_host &&
        c.e2Carrier.port === dbState.e2.carrier.connect_port &&
        c.e2Carrier.serverPublicKey === e2Ev.wgInterfaceOwnership.serverPublicKey,
    );
    if (!matchedCombo) reject("router_stock_sample_master_combo_mismatch", 409);
  }

  // 5) Dedup & occupation check against ALL existing bindings, UUIDs, known fixed emails, and active leases!
  for (const relayEv of evidence.relays) {
    const knownEmails = knownRouterFixedEmails(database, relayEv.nodeId);
    for (const c of relayEv.dedicatedClients) {
      if (knownEmails.has(c.clientEmail)) reject("router_stock_sample_identity_occupied", 409);
      const existingByEmail = database
        .prepare("SELECT 1 FROM traffic_account_bindings WHERE node_id = ? AND lower(client_email) = ? LIMIT 1")
        .all(relayEv.nodeId, c.clientEmail);
      const existingByUuid = database
        .prepare("SELECT 1 FROM traffic_account_bindings WHERE lower(client_uuid) = ? LIMIT 1")
        .all(c.clientUuid);
      if (existingByEmail.length > 0 || existingByUuid.length > 0) {
        reject("router_stock_sample_identity_occupied", 409);
      }
    }
  }

  // 6) Reserve slots through REAL `reserveRouterSlots` (enforces fixedGroupId, peer /30 claims, and exclusive exit capacity!).
  const relayIdentities: RouterLeasedRelay[] = [
    {
      nodeId: r1Ev.nodeId,
      managementTarget: dbState.r1.managementTarget,
      physicalRelayIp: r1Ev.physicalRelayIp,
      fixedInboundTag: r1Ev.inboundTag,
      ...(r1Ev.inboundPort !== 443 ? { fixtureInboundPort: r1Ev.inboundPort } : {}),
      clients: r1Ev.dedicatedClients.map((c) => ({
        inboundId: r1Ev.inboundId,
        clientUuid: c.clientUuid,
        clientEmail: c.clientEmail,
        subId: c.subId,
        flow: c.flow,
      })),
    },
    {
      nodeId: r2Ev.nodeId,
      managementTarget: dbState.r2.managementTarget,
      physicalRelayIp: r2Ev.physicalRelayIp,
      fixedInboundTag: r2Ev.inboundTag,
      ...(r2Ev.inboundPort !== 443 ? { fixtureInboundPort: r2Ev.inboundPort } : {}),
      clients: r2Ev.dedicatedClients.map((c) => ({
        inboundId: r2Ev.inboundId,
        clientUuid: c.clientUuid,
        clientEmail: c.clientEmail,
        subId: c.subId,
        flow: c.flow,
      })),
    },
  ];

  const slotFor = (ex: StockSampleExitEvidence, role: RouterPeerRole): RouterPeerSlot => {
    const found = ex.wgInterfaceOwnership.assignedSlots.find((s) => s.role === role);
    if (!found) reject("router_stock_sample_wg_slots_invalid", 400);
    return { cidr: found.cidr, serverAddress: found.serverAddress, clientAddress: found.clientAddress };
  };
  const peerCandidates: RouterPeerCandidates[] = [
    { role: "e1_business", hostId: e1Ev.hostId, carrierExitId: e1Ev.carrierExitId, egressIp: dbState.e1.egressIp, slots: [slotFor(e1Ev, "e1_business")] },
    { role: "e1_probe", hostId: e1Ev.hostId, carrierExitId: e1Ev.carrierExitId, egressIp: dbState.e1.egressIp, slots: [slotFor(e1Ev, "e1_probe")] },
    { role: "e2_business", hostId: e2Ev.hostId, carrierExitId: e2Ev.carrierExitId, egressIp: dbState.e2.egressIp, slots: [slotFor(e2Ev, "e2_business")] },
  ];

  let reserved: ReturnType<typeof reserveRouterSlots>;
  try {
    reserved = reserveRouterSlots(database, {
      requestId: evidence.fieldIntent.requestId,
      digest: requestDigest,
      relays: relayIdentities,
      peers: peerCandidates,
      fixedGroupId: evidence.fieldIntent.fixedGroupId,
      deferredDevicePeers: true,
      readCapacity: () => [
        readDbExitCapacity(database, { ...(dbState.e1.proxy ?? dbState.e1.carrier), egress_ip: dbState.e1.egressIp }, "primary"),
        readDbExitCapacity(database, { ...(dbState.e2.proxy ?? dbState.e2.carrier), egress_ip: dbState.e2.egressIp }, "backup"),
      ],
      now: at(),
    });
  } catch (err) {
    if (err instanceof RouterSlotError) reject(err.code, 409);
    throw err;
  }

  const generation = reserved.generation;
  const lease = routerBindingPlan(reserved);
  const accountKey = `stock-sample-${evidence.fieldIntent.requestId}`;

  try {
    const account = await createManagedTrafficAccount(
      { database, encKeyring: options.encKeyring, xuiClient: options.xuiClient, now: options.now },
      {
        accountKey,
        displayName: (inputScope.displayName?.trim() || evidence.fieldIntent.displayName).slice(0, 80),
        monthlyQuotaBytes: 0,
        cycleDays: 30,
        standaloneEndsAt: null,
        isLiveProtected: true,
        autoEnforce: false,
        note: inputScope.note?.trim() || `Stock 3X-UI 3.4.1 sample admission (epoch=${evidence.fieldIntent.fieldEpochId})`,
      },
      adminUserId,
      adminEmail,
      (id, createdAt) => linkRouterAccount(database, generation, id, createdAt),
    );

    const createdAt = at();
    const committed = database.transaction(() => {
      // Re-verify DB state inside the commit transaction to prevent lease drift!
      const fresh = readValidatedDbState();
      if (
        fresh.e1.egressIp !== dbState.e1.egressIp ||
        fresh.e2.egressIp !== dbState.e2.egressIp ||
        fresh.r1.managementTarget !== dbState.r1.managementTarget ||
        fresh.r2.managementTarget !== dbState.r2.managementTarget
      ) {
        throw new RouterSlotError("router_resource_changed");
      }

      const handoffPaths: RouterLeg[] = [];
      const relayPairs: readonly [StockSampleRelayEvidence, "R1" | "R2"][] = [
        [r1Ev, "R1"],
        [r2Ev, "R2"],
      ];
      for (const [relayEv, rLabel] of relayPairs) {
        for (const c of relayEv.dedicatedClients) {
          const purpose: "live" | "daily" = c.legRole === "daily_e1" ? "daily" : "live";
          const path: RouterLivePath =
            c.legRole === "live_e2"
              ? rLabel === "R1" ? "R1E2" : "R2E2"
              : rLabel === "R1" ? "R1E1" : "R2E1";
          const dbRole = purpose === "daily" ? "app" : c.legRole === "live_e2" ? "backup" : "live";
          const exitId = c.legRole === "live_e2" ? e2StandbyExitId : e1ProxyExitId;
          const inserted = database.prepare(
            `INSERT INTO traffic_account_bindings (
              account_id, node_id, inbound_id, inbound_port, inbound_remark, client_comment,
              client_uuid, client_email, sub_id, role, exit_group_key, outbound_tag,
              route_status, exclude_from_sub, remote_enabled, last_raw_up, last_raw_down,
              last_polled_at, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'routed', 1, 0, 0, 0, ?, ?, ?)`,
          ).run(
            account.id,
            relayEv.nodeId,
            relayEv.inboundId,
            relayEv.inboundPort,
            relayEv.inboundRemark,
            `Stock 3X 3.4.1 ${purpose} ${path}`,
            c.clientUuid,
            c.clientEmail,
            c.subId,
            dbRole,
            c.exitGroupKey,
            c.expectedOutboundTag,
            createdAt,
            createdAt,
            createdAt,
          );
          handoffPaths.push({
            purpose,
            path,
            relayId: relayEv.nodeId,
            exitId,
            bindingId: Number(inserted.lastInsertRowid),
          });
        }
      }

      const allowDisabledEvidenceRelays =
        dbState.r1.evidenceOnlyNoCredential || dbState.r2.evidenceOnlyNoCredential;
      const activation = createRouterActivationPlan(
        database,
        account.id,
        handoffPaths,
        createdAt,
        true,
        allowDisabledEvidenceRelays,
      );
      const selection = {
        requestId: evidence.fieldIntent.requestId,
        primaryRelayId: r1Ev.nodeId,
        secondaryRelayId: r2Ev.nodeId,
        primaryExitId: e1ProxyExitId,
        standbyExitId: e2StandbyExitId,
        confirmedIps: {
          primaryRelay: r1Ev.physicalRelayIp,
          secondaryRelay: r2Ev.physicalRelayIp,
          primaryExit: dbState.e1.egressIp,
          standbyExit: dbState.e2.egressIp,
        },
      };
      const routerHandoff: NonNullable<OneClickProvisionResult["routerHandoff"]> = {
        slotGeneration: generation,
        peerSlots: lease.peers,
        blueprint: routerBlueprintHandoff(
          selection,
          {
            R1: { host: r1Ev.physicalRelayIp, port: r1Ev.inboundPort },
            R2: { host: r2Ev.physicalRelayIp, port: r2Ev.inboundPort },
            E1: { host: dbState.e1.carrier.connect_host, port: dbState.e1.carrier.connect_port },
            E2: { host: dbState.e2.carrier.connect_host, port: dbState.e2.carrier.connect_port },
          },
          {
            bundleVersion: `xr30-stock-gen-${generation}`,
            now: new Date(createdAt),
            e1: {
              nodeLabel: `e1-host-${e1Ev.hostId}`,
              hostId: e1Ev.hostId,
              carrierExitId: e1Ev.carrierExitId,
              authoritativeRegion: e1Ev.authoritativeRegion,
            },
            e2: {
              nodeLabel: `e2-host-${e2Ev.hostId}`,
              hostId: e2Ev.hostId,
              carrierExitId: e2Ev.carrierExitId,
              authoritativeRegion: e2Ev.authoritativeRegion,
            },
          },
        ),
        activation: { deliveryId: activation.deliveryId, configurationVersion: activation.configurationVersion },
        live: ROUTER_LIVE_PATHS.map((p) => handoffPaths.find((item) => item.purpose === "live" && item.path === p)!),
        dailyOverseas: ROUTER_DAILY_PATHS.map((p) => ({
          ...handoffPaths.find((item) => item.purpose === "daily" && item.path === p)!,
          path: p,
        })),
        startupPolicy: ROUTER_STARTUP_POLICY,
      };
      const result = {
        routerHandoff,
        probeResults: [],
        syncedNodes: [dbState.r1.row.code, dbState.r2.row.code],
      };

      const placedKeyFor = (ex: StockSampleExitEvidence, role: RouterPeerRole): string => {
        const found = ex.wgInterfaceOwnership.assignedSlots.find((s) => s.role === role);
        if (!found) reject("router_stock_sample_placed_keys_required", 409);
        return found.placedDevicePublicKey;
      };
      const stockSampleDevicePin: StockSampleDevicePin = {
        approvedDeviceCommitment: evidence.fieldIntent.approvedDeviceCommitment,
        placedDevicePublicKeys: {
          e1_business: placedKeyFor(e1Ev, "e1_business"),
          e1_probe: placedKeyFor(e1Ev, "e1_probe"),
          e2_business: placedKeyFor(e2Ev, "e2_business"),
        },
        fieldEpochId: evidence.fieldIntent.fieldEpochId,
        evidenceSha256: evidence.evidenceSha256,
        generation,
      };

      completeRouterLease(database, generation, account.id, createdAt);
      recordTrafficEvent(database, {
        eventType: "router_plan_ready",
        accountId: account.id,
        actorAdminId: adminUserId,
        summary: accountKey,
        details: {
          admissionMode: "stock_3x_sample_evidence_v1",
          fieldEpochId: evidence.fieldIntent.fieldEpochId,
          evidenceSha256: evidence.evidenceSha256,
          independentFlowStatus: evidence.independentFlowProofs.status,
          stockSampleDevicePin,
          generation,
          routerActivation: activation,
          result,
        },
        createdAt,
      });
      appendRouterDelivery(
        database,
        {
          accountId: account.id,
          generation,
          deliveryId: activation.deliveryId,
          configurationVersion: activation.configurationVersion,
          phase: "staged",
        },
        createdAt,
        adminUserId,
      );
      return result;
    }).immediate();

    const finalAccount = listTrafficAccounts(database, options.now).find((a) => a.id === account.id) ?? null;
    if (!finalAccount) reject("router_plan_manual_recovery", 409);
    return {
      ...committed,
      mode: "new_account",
      preset: "router_wg_live",
      account: finalAccount,
      subPath: null,
      subscriptionUrl: null,
      clashSubscriptionUrl: null,
      createdLegs: [],
      preflightStatus: "verified",
      deliveryStatus: "pending",
      queuedIdleNodes: [],
      residentialPool: listResidentialExitPool(database, options.now),
    };
  } catch (err) {
    try {
      finishRouterRelease(database, generation, "applying", at());
    } catch {}
    if (err instanceof RouterSlotError) reject(err.code, 409);
    throw err;
  }
}

const NODE_CODE_RE = /^[a-z0-9][a-z0-9_-]{1,31}$/;
const FORBIDDEN_INTAKE_KEYS = new Set([
  "apiToken",
  "api_token",
  "password",
  "secret",
  "uuid",
  "wgSecretKey",
  "privateKey",
  "tlsCertLines",
  "baseUrl",
  "panelUrl",
  "cookie",
]);

function assertNoForbiddenIntakeKeys(value: unknown, depth = 0): void {
  if (depth > 8 || value === null || typeof value !== "object") return;
  if (Array.isArray(value)) {
    for (const item of value) assertNoForbiddenIntakeKeys(item, depth + 1);
    return;
  }
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (FORBIDDEN_INTAKE_KEYS.has(k)) {
      reject("router_stock_sample_forbidden_secret_or_placeholder", 400);
    }
    assertNoForbiddenIntakeKeys(v, depth + 1);
  }
}

function reqCleanLabel(value: unknown, code: string): string {
  if (typeof value !== "string") reject(code, 400);
  const trimmed = value.trim();
  if (trimmed.length === 0 || trimmed.length > 80 || /[\r\n\t<>'"`]/.test(trimmed)) {
    reject(code, 400);
  }
  assertNoForbiddenReferenceBoard(trimmed);
  return trimmed;
}

function optCleanText(value: unknown, maxLen: number, code: string): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== "string") reject(code, 400);
  const trimmed = value.trim();
  if (trimmed.length === 0) return null;
  if (trimmed.length > maxLen || /[\r\n\t<>'"`]/.test(trimmed)) reject(code, 400);
  assertNoForbiddenReferenceBoard(trimmed);
  return trimmed;
}

function reqIpv4(value: unknown, code: string): string {
  const ip = typeof value === "string" ? canonicalRouterIp(value.trim()) : null;
  if (!ip || isIP(ip) !== 4) reject(code, 400);
  return ip;
}

/**
 * Loads and strictly validates a sanitized local manager intake specification
 * (`CREDENTIALS_DIRECTORY/router_stock_sample_intake`, mode 0600, non-symlink).
 * Rejects any API token, secret, placeholder, or invented E2 daily proxy endpoint.
 */
export function loadTrustedStockSampleLocalIntake(
  credentialsDirectory: string | undefined,
  filename: string = ROUTER_STOCK_SAMPLE_INTAKE_FILENAME,
): TrustedStockSampleLocalIntake {
  if (!credentialsDirectory) reject("router_stock_sample_intake_missing", 409);
  const { rawText, sha256 } = readSealedEvidenceFile(credentialsDirectory, filename);
  for (const re of FORBIDDEN_RAW_PATTERNS) {
    if (re.test(rawText)) reject("router_stock_sample_forbidden_secret_or_placeholder", 400);
  }
  assertNoForbiddenReferenceBoard(rawText);

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    reject("router_stock_sample_intake_invalid", 400);
  }
  assertNoForbiddenIntakeKeys(parsed);
  const root = asObj(parsed, "router_stock_sample_intake_invalid");
  if (root.kind !== ROUTER_STOCK_SAMPLE_INTAKE_KIND || root.schemaVersion !== 1) {
    reject("router_stock_sample_intake_invalid", 400);
  }

  if (!Array.isArray(root.relays) || root.relays.length !== 2) {
    reject("router_stock_sample_relays_invalid", 400);
  }
  const seenRoles = new Set<string>();
  const seenCodes = new Set<string>();
  const seenIps = new Set<string>();
  const relays: StockSampleLocalIntakeRelay[] = [];
  for (const rawRelay of root.relays) {
    const r = asObj(rawRelay, "router_stock_sample_relay_invalid");
    const role = r.role === "R1" || r.role === "R2" ? r.role : reject("router_stock_sample_relay_invalid", 400);
    const code = typeof r.code === "string" ? r.code.trim().toLowerCase() : "";
    if (!NODE_CODE_RE.test(code)) reject("invalid_node_code", 400);
    const physicalRelayIp = reqIpv4(r.physicalRelayIp, "router_stock_sample_relay_ip_invalid");
    if (seenRoles.has(role) || seenCodes.has(code) || seenIps.has(physicalRelayIp)) {
      reject("router_stock_sample_relay_duplicate", 400);
    }
    seenRoles.add(role);
    seenCodes.add(code);
    seenIps.add(physicalRelayIp);
    const billingMultiplier = r.billingMultiplier === undefined ? 2 : r.billingMultiplier;
    if (billingMultiplier !== 1 && billingMultiplier !== 2) {
      reject("invalid_billing_multiplier", 400);
    }
    relays.push(
      Object.freeze({
        role,
        code,
        label: reqCleanLabel(r.label, "invalid_node_label"),
        region: optCleanText(r.region, 80, "invalid_node_region"),
        physicalRelayIp,
        billingMultiplier,
      }),
    );
  }
  const r1 = relays.find((r) => r.role === "R1");
  const r2 = relays.find((r) => r.role === "R2");
  if (!r1 || !r2) reject("router_stock_sample_relays_invalid", 400);

  const e1Raw = asObj(root.e1, "router_stock_sample_exit_invalid");
  const e1EgressIp = reqIpv4(e1Raw.egressIp, "router_stock_sample_exit_invalid");
  const e1DailyRaw = asObj(e1Raw.dailyListener, "router_stock_sample_exit_invalid");
  const e1DailyProto =
    e1DailyRaw.protocol === "vless" || e1DailyRaw.protocol === "shadowsocks" || e1DailyRaw.protocol === "socks"
      ? e1DailyRaw.protocol
      : reject("router_stock_sample_exit_invalid", 400);
  const e1DailyPort = reqPosInt(e1DailyRaw.connectPort, "router_stock_sample_exit_invalid");
  if (e1DailyPort > 65_535 || e1DailyPort === 20001 || e1DailyPort === 51820) {
    reject("router_stock_sample_exit_invalid", 400);
  }
  const e1WgRaw = asObj(e1Raw.wgCarrier, "router_stock_sample_exit_invalid");
  if (e1WgRaw.connectPort !== 51820) reject("router_stock_sample_exit_invalid", 400);

  const e2Raw = asObj(root.e2, "router_stock_sample_exit_invalid");
  if (
    e2Raw.dailyListener !== undefined ||
    e2Raw.proxyExit !== undefined ||
    e2Raw.proxyExitId !== undefined
  ) {
    reject("router_stock_sample_e2_daily_not_permitted", 400);
  }
  const e2EgressIp = reqIpv4(e2Raw.egressIp, "router_stock_sample_exit_invalid");
  if (e2EgressIp === e1EgressIp) reject("router_stock_sample_exit_duplicate", 400);
  const e2WgRaw = asObj(e2Raw.wgCarrier, "router_stock_sample_exit_invalid");
  if (e2WgRaw.connectPort !== 51820) reject("router_stock_sample_exit_invalid", 400);

  return Object.freeze({
    kind: ROUTER_STOCK_SAMPLE_INTAKE_KIND,
    schemaVersion: 1,
    intakeSha256: sha256,
    relays: Object.freeze([r1, r2] as const),
    e1: Object.freeze({
      hostLabel: reqCleanLabel(e1Raw.hostLabel, "router_stock_sample_exit_invalid"),
      region: optCleanText(e1Raw.region, 80, "router_stock_sample_exit_invalid"),
      isp: optCleanText(e1Raw.isp, 80, "router_stock_sample_exit_invalid"),
      egressIp: e1EgressIp,
      dailyListener: Object.freeze({
        label: reqCleanLabel(e1DailyRaw.label, "router_stock_sample_exit_invalid"),
        protocol: e1DailyProto,
        connectPort: e1DailyPort,
        cipherOrFlow: optCleanText(e1DailyRaw.cipherOrFlow, 64, "router_stock_sample_exit_invalid"),
      }),
      wgCarrier: Object.freeze({
        label: reqCleanLabel(e1WgRaw.label, "router_stock_sample_exit_invalid"),
        connectPort: 51820 as const,
      }),
    }),
    e2: Object.freeze({
      hostLabel: reqCleanLabel(e2Raw.hostLabel, "router_stock_sample_exit_invalid"),
      region: optCleanText(e2Raw.region, 80, "router_stock_sample_exit_invalid"),
      isp: optCleanText(e2Raw.isp, 80, "router_stock_sample_exit_invalid"),
      egressIp: e2EgressIp,
      wgCarrier: Object.freeze({
        label: reqCleanLabel(e2WgRaw.label, "router_stock_sample_exit_invalid"),
        connectPort: 51820 as const,
      }),
    }),
  });
}

/**
 * Registers verified isolated stock-sample inventory ONLY through existing domain methods
 * (`createXuiNode` in evidence-only disabled no-credential mode + `importResidentialExitsBatch`),
 * with zero raw SQL inserts, zero API tokens, zero fake E2 daily endpoints, and zero remote calls.
 */
export function registerIsolatedStockSampleInventory(
  options: {
    readonly database: DatabaseConnection;
    readonly encKeyring: TokenHmacKeyring;
    readonly nodeEnv?: RuntimeEnvironment;
    readonly noRemoteWrites: boolean;
    readonly now?: () => Date;
  },
  intake: TrustedStockSampleLocalIntake,
  adminUserId: number,
): RegisteredStockSampleInventory {
  if (options.nodeEnv === "production") reject("router_stock_sample_admission_disabled", 403);
  if (options.noRemoteWrites !== true) reject("router_stock_sample_requires_no_remote_writes", 403);

  const registerRelay = (relay: StockSampleLocalIntakeRelay): number => {
    const existing = options.database
      .prepare("SELECT * FROM xui_nodes WHERE code = ? LIMIT 1")
      .all(relay.code)[0] as (Record<string, unknown> & { readonly id: number; readonly relay_ip: string | null }) | undefined;
    if (existing !== undefined) {
      // Idempotent ONLY if the existing row is already a verified evidence-only disabled stock relay for the same IP!
      __trafficInternal.decryptNodeOfflineTarget(existing as never, options.encKeyring);
      if (canonicalRouterIp(existing.relay_ip) !== relay.physicalRelayIp) {
        reject("node_code_conflict", 409);
      }
      return existing.id;
    }
    const created = createXuiNode(
      {
        database: options.database,
        encKeyring: options.encKeyring,
        evidenceOnlyNoCredential: true,
        nodeEnv: options.nodeEnv,
        now: options.now,
      },
      {
        code: relay.code,
        label: relay.label,
        region: relay.region,
        relayDomain: null,
        relayIp: relay.physicalRelayIp,
        publicHost: relay.physicalRelayIp,
        baseUrl: `https://${relay.code}.stock-evidence.invalid/panel`,
        apiToken: "",
        billingMultiplier: relay.billingMultiplier,
        isEnabled: false,
      },
      adminUserId,
    );
    return created.id;
  };

  const r1NodeId = registerRelay(intake.relays[0]);
  const r2NodeId = registerRelay(intake.relays[1]);

  const encodeNspExitBundle = (bundle: Record<string, unknown>): string =>
    `NSP-EXIT://${Buffer.from(JSON.stringify(bundle), "utf8").toString("base64url")}`;

  const e1Line = encodeNspExitBundle({
    v: 2,
    hostLabel: intake.e1.hostLabel,
    primaryIp: intake.e1.egressIp,
    region: intake.e1.region,
    isp: intake.e1.isp,
    exits: [
      {
        label: intake.e1.dailyListener.label,
        connectHost: intake.e1.egressIp,
        connectPort: intake.e1.dailyListener.connectPort,
        egressIp: intake.e1.egressIp,
        protocol: intake.e1.dailyListener.protocol,
        ...(intake.e1.dailyListener.cipherOrFlow
          ? intake.e1.dailyListener.protocol === "shadowsocks"
            ? { method: intake.e1.dailyListener.cipherOrFlow }
            : { cipherOrFlow: intake.e1.dailyListener.cipherOrFlow }
          : {}),
        evidenceOnlyNoCred: true,
      },
      {
        label: intake.e1.wgCarrier.label,
        connectHost: intake.e1.egressIp,
        connectPort: 51820,
        egressIp: intake.e1.egressIp,
        protocol: "freedom_redirect",
        exitClass: "wg_carrier",
      },
    ],
  });

  // E2 is WG-ONLY: never invent or import an E2 daily proxy exit!
  const e2Line = encodeNspExitBundle({
    v: 2,
    hostLabel: intake.e2.hostLabel,
    primaryIp: intake.e2.egressIp,
    region: intake.e2.region,
    isp: intake.e2.isp,
    exits: [
      {
        label: intake.e2.wgCarrier.label,
        connectHost: intake.e2.egressIp,
        connectPort: 51820,
        egressIp: intake.e2.egressIp,
        protocol: "freedom_redirect",
        exitClass: "wg_carrier",
      },
    ],
  });

  importResidentialExitsBatch(
    {
      database: options.database,
      encKeyring: options.encKeyring,
      allowEvidenceOnlyNoCredProxy: true,
      nodeEnv: options.nodeEnv,
      now: options.now,
    },
    {
      rawText: `${e1Line}\n${e2Line}`,
      allocationMode: "exclusive",
    },
    adminUserId,
  );

  const lookupExit = (exitKey: string) =>
    options.database
      .prepare("SELECT id, host_id, exit_class FROM residential_exits WHERE exit_key = ? COLLATE NOCASE LIMIT 1")
      .all(exitKey)[0] as { readonly id: number; readonly host_id: number | null; readonly exit_class: string } | undefined;

  const e1Proxy = lookupExit(`${intake.e1.egressIp.toLowerCase()}:${intake.e1.dailyListener.connectPort}`);
  const e1Carrier = lookupExit(`${intake.e1.egressIp.toLowerCase()}:wg`);
  const e2Carrier = lookupExit(`${intake.e2.egressIp.toLowerCase()}:wg`);
  if (
    !e1Proxy || !e1Carrier || !e2Carrier ||
    e1Proxy.host_id === null || e1Carrier.host_id === null || e2Carrier.host_id === null ||
    e1Proxy.host_id !== e1Carrier.host_id || e1Proxy.host_id === e2Carrier.host_id ||
    e1Proxy.exit_class !== "proxy" || e1Carrier.exit_class !== "wg_carrier" || e2Carrier.exit_class !== "wg_carrier"
  ) {
    reject("router_stock_sample_exit_drift", 409);
  }
  const e2ProxyCount = (
    options.database
      .prepare("SELECT COUNT(*) AS n FROM residential_exits WHERE host_id = ? AND exit_class = 'proxy'")
      .all(e2Carrier.host_id)[0] as { readonly n: number }
  ).n;
  if (e2ProxyCount !== 0) {
    reject("router_stock_sample_e2_daily_not_permitted", 409);
  }

  return Object.freeze({
    intakeSha256: intake.intakeSha256,
    r1NodeId,
    r2NodeId,
    e1HostId: e1Proxy.host_id,
    e1ProxyExitId: e1Proxy.id,
    e1CarrierExitId: e1Carrier.id,
    e2HostId: e2Carrier.host_id,
    e2CarrierExitId: e2Carrier.id,
    e2HasProxyExit: false,
    relaysEvidenceOnlyDisabled: true,
  });
}
