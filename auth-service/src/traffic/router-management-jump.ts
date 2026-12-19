import { closeSync, constants, fstatSync, lstatSync, openSync, readFileSync, realpathSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import { isDeepStrictEqual } from "node:util";
import type { DatabaseConnection } from "../db.js";
import {
  assertPeerSlot,
  canonicalRouterIp,
  routerManagementTarget,
  type RouterPairedPeer,
  type RouterPeerLease,
  type RouterPeerSlot,
} from "./router-slot-leases.js";
import { TrafficControlDomainError } from "./traffic-service.js";
import { normalizeXuiBaseUrl, type XuiNodeAuth } from "./xui-client.js";

const HEX_64_RE = /^[a-f0-9]{64}$/;
const SAFE_ID_RE = /^[a-zA-Z0-9._:-]{2,96}$/;
const CRED_NAME_RE = /^[a-zA-Z0-9._-]{2,96}$/;

export type ManagementJumpTransportMode =
  | "authorized_management_http_proxy"
  | "external_jump_enforced";

export type SelectedManagementJumpRole = "primary" | "backup";

/**
 * Operator-approved top-level management jump target (primary or optional backup)
 * for ALL non-Taiwan and unknown-region residential nodes. Per-host records cannot
 * select a different jump target even if another jump shares the same egress IP.
 */
export interface PinnedGlobalManagementJump {
  readonly jumpId: string;
  readonly label: string;
  /**
   * - "authorized_management_http_proxy": reuse existing authorized management HTTP/HTTPS proxy.
   * - "external_jump_enforced": deny-to-connect execution constraint (management happens outside this flow; no SSH added).
   */
  readonly transportMode: ManagementJumpTransportMode;
  /** Required ONLY for authorized_management_http_proxy; forbidden for external_jump_enforced. */
  readonly managementBaseUrl?: string;
  /** Optional SHA-256 pin over canonical managementBaseUrl. */
  readonly managementTargetSha256?: string;
  /** Authoritatively verified actual management egress IP of this single approved jump. */
  readonly verifiedEgressIp: string;
  readonly verifiedAt: string;
  readonly jumpReachable: boolean;
}

/**
 * Per-host whitelist binding proving this residential host's approved firewall
 * whitelist permits ONLY the single globally pinned approvedManagementJump.
 */
export interface HostManagementJumpWhitelistProof {
  /** Must equal top-level approvedManagementJump.jumpId. */
  readonly jumpId: string;
  /** Authoritative whitelist source identifier (e.g., firewall inventory/sync source). */
  readonly whitelistSourceId: string;
  readonly whitelistSourceVerified: boolean;
  /** Approved firewall whitelist entry ID on the target residential node. */
  readonly whitelistEntryId: string;
  /** Whitelisted source IP recorded in that approved whitelist entry. Must equal approvedManagementJump.verifiedEgressIp. */
  readonly whitelistedEgressIp: string;
  readonly whitelistApproved: boolean;
  readonly whitelistVerifiedAt: string;
  /** Optional caller/host assertions verified strictly against top-level approvedManagementJump. */
  readonly expectedTransportMode?: ManagementJumpTransportMode;
  readonly expectedManagementBaseUrl?: string;
}

/** Candidate jump route passed for comparison against the single global pin. */
export interface CandidateManagementJumpRoute {
  readonly jumpId: string;
  readonly transportMode?: ManagementJumpTransportMode;
  readonly managementBaseUrl?: string;
  readonly managementTargetSha256?: string;
  readonly verifiedEgressIp?: string;
}

export interface TrustedResidentialHostInventory {
  readonly hostId: number;
  readonly carrierExitId: number;
  readonly egressIp: string;
  /**
   * Authoritative region code from trusted inventory ONLY.
   * Never guessed from IP/ASN/GeoIP. Only exact "TW" keeps direct management.
   */
  readonly authoritativeRegion: string | null;
  /** Direct management endpoint (used ONLY when authoritativeRegion === "TW"). */
  readonly managementBaseUrl: string;
  /** Private credential file inside CREDENTIALS_DIRECTORY or sealed inline token. */
  readonly managementApiTokenRef?: string;
  readonly managementApiToken?: string;
  readonly managementTargetSha256?: string;
  /** Required for every host where authoritativeRegion !== "TW" (including unknown/null). */
  readonly managementWhitelist?: HostManagementJumpWhitelistProof;
  /** Optional per-host whitelist binding for top-level backupApprovedManagementJump. */
  readonly backupManagementWhitelist?: HostManagementJumpWhitelistProof;
  readonly approvedSlots: readonly RouterPeerSlot[];
}

export interface TrustedResidentialInventoryConfig {
  readonly allowLocalLoopback?: boolean;
  readonly maxJumpVerificationAgeMs?: number;
  /**
   * Primary operator-approved global management jump TARGET for ALL non-TW and
   * unknown-region residential hosts. Must be pinned at top level, never per-host.
   */
  readonly approvedManagementJump?: PinnedGlobalManagementJump;
  /**
   * Optional operator-approved backup global management jump TARGET used ONLY when
   * the primary jump is unreachable or explicitly selected, with its own verified
   * per-host source allowlist and NO direct fallback.
   */
  readonly backupApprovedManagementJump?: PinnedGlobalManagementJump;
  readonly hosts: readonly TrustedResidentialHostInventory[];
}

export interface ResidentialExternalJumpConstraint {
  readonly enforced: true;
  readonly denyToConnect: true;
  readonly noDirectFallback: true;
  readonly noSshBackend: true;
  readonly selectedJumpRole: SelectedManagementJumpRole;
  readonly jumpId: string;
  readonly jumpLabel: string;
  readonly verifiedEgressIp: string;
  readonly whitelistSourceId: string;
  readonly whitelistEntryId: string;
  readonly whitelistedEgressIp: string;
  readonly verifiedAt: string;
  readonly whitelistVerifiedAt: string;
}

export interface ResolvedResidentialManagementAccess {
  readonly hostId: number;
  readonly authoritativeRegion: string | null;
  readonly requiresJump: boolean;
  readonly mode: "direct_taiwan" | "authorized_management_http_proxy" | "external_jump_enforced";
  readonly selectedJumpRole: SelectedManagementJumpRole | null;
  readonly effectiveBaseUrl: string | null;
  readonly effectiveAuth: XuiNodeAuth | null;
  readonly pinnedJump: PinnedGlobalManagementJump | null;
  readonly whitelistProof: HostManagementJumpWhitelistProof | null;
  readonly externalConstraint: ResidentialExternalJumpConstraint | null;
}

export type LiveManagementJumpCheck = (
  host: TrustedResidentialHostInventory,
  pinnedJump: PinnedGlobalManagementJump,
) => Promise<{
  readonly reachable: boolean;
  readonly observedJumpId?: string | null;
  readonly observedBaseUrl?: string | null;
  readonly observedEgressIp: string | null;
}>;

const KNOWN_NON_TW_ISO_CODES = new Set([
  "US", "JP", "SG", "MY", "HK", "GB", "DE", "KR", "VN", "TH", "PH", "ID", "TR",
  "FR", "NL", "AU", "CA", "BR", "IN", "MX", "IT", "ES", "SE", "CH", "PL", "RU", "CN",
]);

function readSealedTextFile(directory: string, filename: string, maxBytes: number): string {
  if (!isAbsolute(directory) || realpathSync(directory) !== directory) {
    throw new Error("Private residential inventory directory must be canonical absolute path");
  }
  const owner = process.getuid?.();
  const parent = lstatSync(directory);
  if (!parent.isDirectory() || parent.uid !== owner || (parent.mode & 0o777) !== 0o700) {
    throw new Error("Private residential inventory directory permissions invalid");
  }
  if (!CRED_NAME_RE.test(filename)) {
    throw new Error("Private residential inventory filename invalid");
  }
  // Node.js opens file descriptors with close-on-exec natively; O_NOFOLLOW + O_NONBLOCK prevent symlink/FIFO races.
  const fd = openSync(
    join(directory, filename),
    constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
  );
  try {
    const info = fstatSync(fd);
    if (
      !info.isFile() ||
      info.uid !== owner ||
      info.nlink !== 1 ||
      (info.mode & 0o777) !== 0o600 ||
      info.size < 1 ||
      info.size > maxBytes
    ) {
      throw new Error("Private residential inventory file permissions or size invalid");
    }
    return readFileSync(fd, "utf8");
  } finally {
    closeSync(fd);
  }
}

/**
 * Authoritative Taiwan classification ONLY. Never guesses region from an IP
 * address, ASN, or GeoIP lookup. Missing/empty/unknown regions return false
 * and are treated as restricted.
 */
export function isAuthoritativeTaiwanRegion(region: string | null | undefined): boolean {
  return typeof region === "string" && region.trim().toUpperCase() === "TW";
}

function dbRegionContradictsTaiwan(dbRegion: string | null | undefined): boolean {
  if (typeof dbRegion !== "string") return false;
  const trimmed = dbRegion.trim();
  if (trimmed.length === 0) return false;
  const upper = trimmed.toUpperCase();
  if (upper === "TW" || upper === "TAIWAN" || trimmed.includes("台湾")) {
    return false;
  }
  if (KNOWN_NON_TW_ISO_CODES.has(upper)) {
    return true;
  }
  return true;
}

function parsePinnedGlobalManagementJump(
  raw: unknown,
  allowLocalLoopback: boolean,
): PinnedGlobalManagementJump {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new Error("approvedManagementJump must be a single pinned object");
  }
  const j = raw as Record<string, unknown>;
  const allowedKeys = new Set([
    "jumpId",
    "label",
    "transportMode",
    "managementBaseUrl",
    "managementTargetSha256",
    "verifiedEgressIp",
    "verifiedAt",
    "jumpReachable",
  ]);
  if (Object.keys(j).some((k) => !allowedKeys.has(k))) {
    throw new Error("approvedManagementJump contains unrecognized fields");
  }
  if (
    typeof j.jumpId !== "string" ||
    !SAFE_ID_RE.test(j.jumpId) ||
    typeof j.label !== "string" ||
    j.label.trim().length === 0 ||
    j.label.length > 120 ||
    (j.transportMode !== "authorized_management_http_proxy" &&
      j.transportMode !== "external_jump_enforced") ||
    typeof j.verifiedEgressIp !== "string" ||
    typeof j.verifiedAt !== "string" ||
    typeof j.jumpReachable !== "boolean"
  ) {
    throw new Error("Malformed approvedManagementJump fields");
  }
  let normalizedJumpUrl: string | undefined;
  if (j.managementBaseUrl !== undefined && j.managementBaseUrl !== null) {
    if (typeof j.managementBaseUrl !== "string") {
      throw new Error("approvedManagementJump.managementBaseUrl must be string");
    }
    if (j.transportMode === "external_jump_enforced") {
      throw new Error("external_jump_enforced must not define managementBaseUrl");
    }
    normalizedJumpUrl = normalizeXuiBaseUrl(j.managementBaseUrl, allowLocalLoopback).toString();
  }
  const managementTargetSha256 =
    typeof j.managementTargetSha256 === "string" ? j.managementTargetSha256 : undefined;
  if (managementTargetSha256 !== undefined && !HEX_64_RE.test(managementTargetSha256)) {
    throw new Error("Invalid approvedManagementJump.managementTargetSha256");
  }
  return Object.freeze({
    jumpId: j.jumpId,
    label: j.label.trim(),
    transportMode: j.transportMode,
    ...(normalizedJumpUrl !== undefined ? { managementBaseUrl: normalizedJumpUrl } : {}),
    ...(managementTargetSha256 !== undefined ? { managementTargetSha256 } : {}),
    verifiedEgressIp: j.verifiedEgressIp.trim(),
    verifiedAt: j.verifiedAt.trim(),
    jumpReachable: j.jumpReachable,
  });
}

function parseHostManagementWhitelist(
  raw: unknown,
  allowLocalLoopback: boolean,
): HostManagementJumpWhitelistProof {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new Error("managementWhitelist must be an object");
  }
  const w = raw as Record<string, unknown>;
  const allowedKeys = new Set([
    "jumpId",
    "whitelistSourceId",
    "whitelistSourceVerified",
    "whitelistEntryId",
    "whitelistedEgressIp",
    "whitelistApproved",
    "whitelistVerifiedAt",
    "expectedTransportMode",
    "expectedManagementBaseUrl",
  ]);
  if (Object.keys(w).some((k) => !allowedKeys.has(k))) {
    throw new Error("managementWhitelist contains unrecognized fields");
  }
  if (
    typeof w.jumpId !== "string" ||
    !SAFE_ID_RE.test(w.jumpId) ||
    typeof w.whitelistSourceId !== "string" ||
    !SAFE_ID_RE.test(w.whitelistSourceId) ||
    typeof w.whitelistSourceVerified !== "boolean" ||
    typeof w.whitelistEntryId !== "string" ||
    !SAFE_ID_RE.test(w.whitelistEntryId) ||
    typeof w.whitelistedEgressIp !== "string" ||
    typeof w.whitelistApproved !== "boolean" ||
    typeof w.whitelistVerifiedAt !== "string"
  ) {
    throw new Error("Malformed managementWhitelist fields");
  }
  let expectedTransportMode: ManagementJumpTransportMode | undefined;
  if (w.expectedTransportMode !== undefined) {
    if (
      w.expectedTransportMode !== "authorized_management_http_proxy" &&
      w.expectedTransportMode !== "external_jump_enforced"
    ) {
      throw new Error("Invalid managementWhitelist.expectedTransportMode");
    }
    expectedTransportMode = w.expectedTransportMode;
  }
  let expectedManagementBaseUrl: string | undefined;
  if (w.expectedManagementBaseUrl !== undefined) {
    if (typeof w.expectedManagementBaseUrl !== "string") {
      throw new Error("Invalid managementWhitelist.expectedManagementBaseUrl");
    }
    expectedManagementBaseUrl = normalizeXuiBaseUrl(w.expectedManagementBaseUrl, allowLocalLoopback).toString();
  }
  return Object.freeze({
    jumpId: w.jumpId,
    whitelistSourceId: w.whitelistSourceId,
    whitelistSourceVerified: w.whitelistSourceVerified,
    whitelistEntryId: w.whitelistEntryId,
    whitelistedEgressIp: w.whitelistedEgressIp.trim(),
    whitelistApproved: w.whitelistApproved,
    whitelistVerifiedAt: w.whitelistVerifiedAt.trim(),
    ...(expectedTransportMode !== undefined ? { expectedTransportMode } : {}),
    ...(expectedManagementBaseUrl !== undefined ? { expectedManagementBaseUrl } : {}),
  });
}

export function validateTrustedResidentialInventory(
  raw: unknown,
  credentialDirectory?: string,
): TrustedResidentialInventoryConfig {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new Error("Trusted residential inventory must be an object");
  }
  const obj = raw as Record<string, unknown>;
  const allowedTopKeys = new Set([
    "allowLocalLoopback",
    "maxJumpVerificationAgeMs",
    "approvedManagementJump",
    "backupApprovedManagementJump",
    "hosts",
  ]);
  if (Object.keys(obj).some((k) => !allowedTopKeys.has(k))) {
    throw new Error("Trusted residential inventory contains unrecognized top-level fields");
  }
  const allowLocalLoopback = obj.allowLocalLoopback === true;
  const maxJumpVerificationAgeMs =
    typeof obj.maxJumpVerificationAgeMs === "number" &&
    Number.isSafeInteger(obj.maxJumpVerificationAgeMs) &&
    obj.maxJumpVerificationAgeMs > 0
      ? obj.maxJumpVerificationAgeMs
      : undefined;

  let approvedManagementJump: PinnedGlobalManagementJump | undefined;
  if (obj.approvedManagementJump !== undefined && obj.approvedManagementJump !== null) {
    approvedManagementJump = parsePinnedGlobalManagementJump(
      obj.approvedManagementJump,
      allowLocalLoopback,
    );
  }
  let backupApprovedManagementJump: PinnedGlobalManagementJump | undefined;
  if (obj.backupApprovedManagementJump !== undefined && obj.backupApprovedManagementJump !== null) {
    if (!approvedManagementJump) {
      throw new Error("backupApprovedManagementJump requires a top-level approvedManagementJump");
    }
    backupApprovedManagementJump = parsePinnedGlobalManagementJump(
      obj.backupApprovedManagementJump,
      allowLocalLoopback,
    );
    if (backupApprovedManagementJump.jumpId === approvedManagementJump.jumpId) {
      throw new Error("backupApprovedManagementJump.jumpId must differ from approvedManagementJump.jumpId");
    }
  }

  if (!Array.isArray(obj.hosts) || obj.hosts.length === 0 || obj.hosts.length > 256) {
    throw new Error("Trusted residential inventory requires 1..256 hosts");
  }
  const seenHostIds = new Set<number>();
  const hosts: TrustedResidentialHostInventory[] = [];

  for (const entry of obj.hosts) {
    if (typeof entry !== "object" || entry === null || Array.isArray(entry)) {
      throw new Error("Invalid residential inventory host entry");
    }
    const h = entry as Record<string, unknown>;
    // Explicitly reject per-host jump route selection: only top-level pinned approved jumps are permitted.
    if (
      "managementJump" in h ||
      "approvedManagementJump" in h ||
      "backupManagementJump" in h ||
      "backupApprovedManagementJump" in h
    ) {
      throw new Error(
        "Per-host managementJump selection is forbidden; configure top-level approvedManagementJump / backupApprovedManagementJump and per-host whitelist proofs",
      );
    }
    if (
      typeof h.hostId !== "number" ||
      !Number.isSafeInteger(h.hostId) ||
      h.hostId <= 0 ||
      seenHostIds.has(h.hostId) ||
      typeof h.carrierExitId !== "number" ||
      !Number.isSafeInteger(h.carrierExitId) ||
      h.carrierExitId <= 0 ||
      typeof h.egressIp !== "string" ||
      canonicalRouterIp(h.egressIp) !== h.egressIp ||
      typeof h.managementBaseUrl !== "string" ||
      !Array.isArray(h.approvedSlots) ||
      h.approvedSlots.length === 0 ||
      h.approvedSlots.length > 64
    ) {
      throw new Error("Residential inventory host identity or slot list invalid");
    }
    seenHostIds.add(h.hostId);
    const normalizedDirect = normalizeXuiBaseUrl(h.managementBaseUrl, allowLocalLoopback).toString();

    let apiToken: string | undefined;
    if (typeof h.managementApiTokenRef === "string" && h.managementApiTokenRef.length > 0) {
      if (!credentialDirectory) {
        throw new Error("Private credential directory required for managementApiTokenRef");
      }
      apiToken = readSealedTextFile(credentialDirectory, h.managementApiTokenRef, 1024).trim();
    } else if (typeof h.managementApiToken === "string" && h.managementApiToken.trim().length > 0) {
      apiToken = h.managementApiToken.trim();
    }
    if (!apiToken || apiToken.length < 8 || apiToken.length > 512 || /\s/.test(apiToken)) {
      throw new Error("Residential inventory management credential invalid");
    }

    const authoritativeRegion =
      h.authoritativeRegion === null || h.authoritativeRegion === undefined
        ? null
        : typeof h.authoritativeRegion === "string"
          ? h.authoritativeRegion.trim() || null
          : (() => {
              throw new Error("authoritativeRegion must be string or null");
            })();

    const slots: RouterPeerSlot[] = [];
    const seenCidrs = new Set<string>();
    for (const rawSlot of h.approvedSlots) {
      const slot = rawSlot as RouterPeerSlot;
      assertPeerSlot(slot);
      if (seenCidrs.has(slot.cidr)) {
        throw new Error("Duplicate /30 slot in trusted residential inventory");
      }
      seenCidrs.add(slot.cidr);
      slots.push({
        cidr: slot.cidr,
        serverAddress: slot.serverAddress,
        clientAddress: slot.clientAddress,
      });
    }

    let managementWhitelist: HostManagementJumpWhitelistProof | undefined;
    if (h.managementWhitelist !== undefined && h.managementWhitelist !== null) {
      managementWhitelist = parseHostManagementWhitelist(h.managementWhitelist, allowLocalLoopback);
    }
    let backupManagementWhitelist: HostManagementJumpWhitelistProof | undefined;
    if (h.backupManagementWhitelist !== undefined && h.backupManagementWhitelist !== null) {
      backupManagementWhitelist = parseHostManagementWhitelist(h.backupManagementWhitelist, allowLocalLoopback);
    }

    const managementTargetSha256 =
      typeof h.managementTargetSha256 === "string" ? h.managementTargetSha256 : undefined;
    if (managementTargetSha256 !== undefined && !HEX_64_RE.test(managementTargetSha256)) {
      throw new Error("Invalid managementTargetSha256 in trusted residential inventory");
    }

    hosts.push({
      hostId: h.hostId,
      carrierExitId: h.carrierExitId,
      egressIp: h.egressIp,
      authoritativeRegion,
      managementBaseUrl: normalizedDirect,
      ...(typeof h.managementApiTokenRef === "string"
        ? { managementApiTokenRef: h.managementApiTokenRef }
        : {}),
      managementApiToken: apiToken,
      ...(managementTargetSha256 !== undefined ? { managementTargetSha256 } : {}),
      ...(managementWhitelist !== undefined ? { managementWhitelist } : {}),
      ...(backupManagementWhitelist !== undefined ? { backupManagementWhitelist } : {}),
      approvedSlots: Object.freeze(slots),
    });
  }

  return Object.freeze({
    allowLocalLoopback,
    ...(maxJumpVerificationAgeMs !== undefined ? { maxJumpVerificationAgeMs } : {}),
    ...(approvedManagementJump !== undefined ? { approvedManagementJump } : {}),
    ...(backupApprovedManagementJump !== undefined ? { backupApprovedManagementJump } : {}),
    hosts: Object.freeze(hosts),
  });
}

interface ResidentialInventoryHotReloadState {
  readonly directory: string;
  readonly filename: string;
  mtimeMs: number;
  current: TrustedResidentialInventoryConfig;
}

const residentialInventoryHotReloadMap = new WeakMap<
  TrustedResidentialInventoryConfig,
  ResidentialInventoryHotReloadState
>();

export function loadTrustedResidentialInventory(
  directory: string | undefined,
  filename = "router_residential_inventory",
): TrustedResidentialInventoryConfig {
  if (!directory) {
    throw new Error("Private residential inventory directory required");
  }
  const text = readSealedTextFile(directory, filename, 65_536);
  const loaded = validateTrustedResidentialInventory(JSON.parse(text), directory);
  try {
    const st = lstatSync(join(directory, filename));
    residentialInventoryHotReloadMap.set(loaded, {
      directory,
      filename,
      mtimeMs: st.mtimeMs,
      current: loaded,
    });
  } catch {
    // Non-fatal if stat unavailable
  }
  return loaded;
}

export function resolveLiveResidentialInventory(
  inventory: TrustedResidentialInventoryConfig,
): TrustedResidentialInventoryConfig {
  const tracked = residentialInventoryHotReloadMap.get(inventory);
  if (!tracked) return inventory;
  try {
    const st = lstatSync(join(tracked.directory, tracked.filename));
    if (st.mtimeMs !== tracked.mtimeMs) {
      const text = readSealedTextFile(tracked.directory, tracked.filename, 65_536);
      const reloaded = validateTrustedResidentialInventory(JSON.parse(text), tracked.directory);
      tracked.mtimeMs = st.mtimeMs;
      tracked.current = reloaded;
      residentialInventoryHotReloadMap.set(reloaded, tracked);
    }
  } catch {
    // Preserve last validated inventory if concurrent atomic replace is mid-flight
  }
  return tracked.current;
}

function evaluateSinglePinnedJumpAccess(
  host: TrustedResidentialHostInventory,
  pinnedJump: PinnedGlobalManagementJump,
  wl: HostManagementJumpWhitelistProof | undefined,
  selectedJumpRole: SelectedManagementJumpRole,
  options: {
    readonly forExecution: boolean;
    readonly candidateJump?: CandidateManagementJumpRoute | null;
    readonly allowLocalLoopback: boolean;
    readonly nowMs: number;
    readonly maxJumpVerificationAgeMs?: number;
  },
): ResolvedResidentialManagementAccess {
  const { nowMs, allowLocalLoopback: allowLoopback } = options;

  const pinnedVerifiedIp = canonicalRouterIp(pinnedJump.verifiedEgressIp);
  const pinnedVerifiedAtMs = Date.parse(pinnedJump.verifiedAt);
  if (
    !SAFE_ID_RE.test(pinnedJump.jumpId) ||
    pinnedVerifiedIp === null ||
    !Number.isFinite(pinnedVerifiedAtMs) ||
    pinnedVerifiedAtMs > nowMs + 60_000 ||
    (options.maxJumpVerificationAgeMs !== undefined &&
      nowMs - pinnedVerifiedAtMs > options.maxJumpVerificationAgeMs)
  ) {
    throw new TrafficControlDomainError(409, "residential_management_jump_unverified");
  }
  if (!pinnedJump.jumpReachable) {
    throw new TrafficControlDomainError(409, "residential_management_jump_unreachable");
  }

  let normalizedPinnedUrl: string | undefined;
  let computedPinnedTargetSha256: string | undefined;
  if (pinnedJump.transportMode === "authorized_management_http_proxy") {
    if (!pinnedJump.managementBaseUrl) {
      throw new TrafficControlDomainError(409, "residential_management_jump_required");
    }
    normalizedPinnedUrl = normalizeXuiBaseUrl(pinnedJump.managementBaseUrl, allowLoopback).toString();
    const normalizedDirectUrl = normalizeXuiBaseUrl(host.managementBaseUrl, allowLoopback).toString();
    if (normalizedPinnedUrl === normalizedDirectUrl) {
      throw new TrafficControlDomainError(409, "residential_management_jump_invalid");
    }
    computedPinnedTargetSha256 = routerManagementTarget({ baseUrl: normalizedPinnedUrl, apiToken: "" });
    if (
      pinnedJump.managementTargetSha256 &&
      pinnedJump.managementTargetSha256 !== computedPinnedTargetSha256
    ) {
      throw new TrafficControlDomainError(409, "residential_management_target_mismatch");
    }
  } else if (pinnedJump.managementBaseUrl !== undefined) {
    throw new TrafficControlDomainError(409, "residential_management_jump_invalid");
  }

  // Compare candidate jump route (if supplied) strictly against the matched global pin.
  // Even if another jump has an identical verified egress IP, a mismatched jumpId/mode/URL MUST be refused.
  if (options.candidateJump !== undefined && options.candidateJump !== null) {
    const cand = options.candidateJump;
    if (cand.jumpId !== pinnedJump.jumpId) {
      throw new TrafficControlDomainError(409, "residential_management_jump_unapproved_target");
    }
    if (cand.transportMode !== undefined && cand.transportMode !== pinnedJump.transportMode) {
      throw new TrafficControlDomainError(409, "residential_management_jump_unapproved_target");
    }
    if (cand.managementBaseUrl !== undefined) {
      if (pinnedJump.transportMode !== "authorized_management_http_proxy" || !normalizedPinnedUrl) {
        throw new TrafficControlDomainError(409, "residential_management_jump_unapproved_target");
      }
      const candUrl = normalizeXuiBaseUrl(cand.managementBaseUrl, allowLoopback).toString();
      if (candUrl !== normalizedPinnedUrl) {
        throw new TrafficControlDomainError(409, "residential_management_jump_unapproved_target");
      }
    }
    if (
      cand.managementTargetSha256 !== undefined &&
      cand.managementTargetSha256 !== computedPinnedTargetSha256
    ) {
      throw new TrafficControlDomainError(409, "residential_management_jump_unapproved_target");
    }
    if (
      cand.verifiedEgressIp !== undefined &&
      canonicalRouterIp(cand.verifiedEgressIp) !== pinnedVerifiedIp
    ) {
      throw new TrafficControlDomainError(409, "residential_management_whitelist_unverified");
    }
  }

  // Verify authoritative per-host whitelist proof bound strictly to this pinned jump & verified egress.
  if (!wl) {
    throw new TrafficControlDomainError(409, "residential_management_whitelist_unverified");
  }
  if (wl.jumpId !== pinnedJump.jumpId) {
    throw new TrafficControlDomainError(409, "residential_management_jump_unapproved_target");
  }
  if (wl.expectedTransportMode !== undefined && wl.expectedTransportMode !== pinnedJump.transportMode) {
    throw new TrafficControlDomainError(409, "residential_management_jump_unapproved_target");
  }
  if (wl.expectedManagementBaseUrl !== undefined) {
    if (pinnedJump.transportMode !== "authorized_management_http_proxy" || !normalizedPinnedUrl) {
      throw new TrafficControlDomainError(409, "residential_management_jump_unapproved_target");
    }
    if (normalizeXuiBaseUrl(wl.expectedManagementBaseUrl, allowLoopback).toString() !== normalizedPinnedUrl) {
      throw new TrafficControlDomainError(409, "residential_management_jump_unapproved_target");
    }
  }
  if (!SAFE_ID_RE.test(wl.whitelistSourceId) || !wl.whitelistSourceVerified) {
    throw new TrafficControlDomainError(409, "residential_management_whitelist_source_unverified");
  }
  const whitelistedIp = canonicalRouterIp(wl.whitelistedEgressIp);
  const wlVerifiedAtMs = Date.parse(wl.whitelistVerifiedAt);
  if (
    !SAFE_ID_RE.test(wl.whitelistEntryId) ||
    !wl.whitelistApproved ||
    whitelistedIp === null ||
    whitelistedIp !== pinnedVerifiedIp ||
    !Number.isFinite(wlVerifiedAtMs) ||
    wlVerifiedAtMs > nowMs + 60_000 ||
    (options.maxJumpVerificationAgeMs !== undefined &&
      nowMs - wlVerifiedAtMs > options.maxJumpVerificationAgeMs)
  ) {
    throw new TrafficControlDomainError(409, "residential_management_whitelist_unverified");
  }

  if (pinnedJump.transportMode === "external_jump_enforced") {
    if (options.forExecution) {
      // Deny-to-connect constraint: management must happen via the external approved jump, never direct or SSH here.
      throw new TrafficControlDomainError(409, "residential_management_jump_external_only");
    }
    return {
      hostId: host.hostId,
      authoritativeRegion: host.authoritativeRegion,
      requiresJump: true,
      mode: "external_jump_enforced",
      selectedJumpRole,
      effectiveBaseUrl: null,
      effectiveAuth: null,
      pinnedJump,
      whitelistProof: wl,
      externalConstraint: {
        enforced: true,
        denyToConnect: true,
        noDirectFallback: true,
        noSshBackend: true,
        selectedJumpRole,
        jumpId: pinnedJump.jumpId,
        jumpLabel: pinnedJump.label,
        verifiedEgressIp: pinnedVerifiedIp,
        whitelistSourceId: wl.whitelistSourceId,
        whitelistEntryId: wl.whitelistEntryId,
        whitelistedEgressIp: whitelistedIp,
        verifiedAt: pinnedJump.verifiedAt,
        whitelistVerifiedAt: wl.whitelistVerifiedAt,
      },
    };
  }

  // transportMode === "authorized_management_http_proxy"
  // Effective route comes SOLELY from top-level pinned jump.
  const auth: XuiNodeAuth = {
    baseUrl: normalizedPinnedUrl!,
    apiToken: host.managementApiToken ?? "",
  };
  if (host.managementTargetSha256 && routerManagementTarget(auth) !== host.managementTargetSha256) {
    throw new TrafficControlDomainError(409, "residential_management_target_mismatch");
  }
  return {
    hostId: host.hostId,
    authoritativeRegion: host.authoritativeRegion,
    requiresJump: true,
    mode: "authorized_management_http_proxy",
    selectedJumpRole,
    effectiveBaseUrl: normalizedPinnedUrl!,
    effectiveAuth: auth,
    pinnedJump,
    whitelistProof: wl,
    externalConstraint: null,
  };
}

/**
 * Enforces the user-approved top-level primary/backup management jump TARGET +
 * verified source whitelist policy for ALL non-Taiwan and unknown-region residential
 * nodes. Applies ONLY to management, maintenance, and install/package operations —
 * NEVER to data-plane forwarding or customer live/daily destination routes.
 *
 * Verified egress matching a whitelist is necessary but NOT sufficient:
 * the actual/candidate jump identity & route MUST match either top-level
 * `approvedManagementJump` (primary) or optional `backupApprovedManagementJump`
 * (backup, with distinct jumpId and its own verified per-host whitelist). Another
 * jump with identical verified egress IP is strictly refused before any management
 * connection, and direct fallback is NEVER permitted.
 */
export function resolveResidentialManagementAccess(
  host: TrustedResidentialHostInventory,
  options: {
    readonly forExecution: boolean;
    readonly approvedManagementJump?: PinnedGlobalManagementJump | null;
    readonly backupApprovedManagementJump?: PinnedGlobalManagementJump | null;
    readonly preferredJumpRole?: SelectedManagementJumpRole;
    readonly candidateJump?: CandidateManagementJumpRoute | null;
    readonly allowLocalLoopback?: boolean;
    readonly dbAuthoritativeRegion?: string | null;
    readonly now?: Date;
    readonly maxJumpVerificationAgeMs?: number;
  },
): ResolvedResidentialManagementAccess {
  const nowMs = (options.now ?? new Date()).getTime();
  const allowLoopback = options.allowLocalLoopback === true;
  const authoritativeTaiwan = isAuthoritativeTaiwanRegion(host.authoritativeRegion);

  if (authoritativeTaiwan) {
    if (dbRegionContradictsTaiwan(options.dbAuthoritativeRegion)) {
      throw new TrafficControlDomainError(409, "residential_management_region_conflict");
    }
    const auth: XuiNodeAuth = {
      baseUrl: host.managementBaseUrl,
      apiToken: host.managementApiToken ?? "",
    };
    if (host.managementTargetSha256 && routerManagementTarget(auth) !== host.managementTargetSha256) {
      throw new TrafficControlDomainError(409, "residential_management_target_mismatch");
    }
    return {
      hostId: host.hostId,
      authoritativeRegion: "TW",
      requiresJump: false,
      mode: "direct_taiwan",
      selectedJumpRole: null,
      effectiveBaseUrl: host.managementBaseUrl,
      effectiveAuth: auth,
      pinnedJump: null,
      whitelistProof: null,
      externalConstraint: null,
    };
  }

  // Non-Taiwan OR unknown/missing region: strictly restricted.
  // MUST use top-level approved primary or explicitly approved backup jump. NEVER direct fallback!
  const primaryJump = options.approvedManagementJump ?? null;
  const backupJump = options.backupApprovedManagementJump ?? null;
  if (!primaryJump) {
    throw new TrafficControlDomainError(409, "residential_management_jump_required");
  }
  if (backupJump && backupJump.jumpId === primaryJump.jumpId) {
    throw new TrafficControlDomainError(409, "residential_management_jump_invalid");
  }

  const evalOpts = {
    forExecution: options.forExecution,
    candidateJump: options.candidateJump,
    allowLocalLoopback: allowLoopback,
    nowMs,
    maxJumpVerificationAgeMs: options.maxJumpVerificationAgeMs,
  };

  // If a candidate jump is explicitly passed, it MUST match primary or approved backup by exact jumpId.
  if (options.candidateJump !== undefined && options.candidateJump !== null) {
    if (options.candidateJump.jumpId === primaryJump.jumpId) {
      return evaluateSinglePinnedJumpAccess(host, primaryJump, host.managementWhitelist, "primary", evalOpts);
    }
    if (backupJump && options.candidateJump.jumpId === backupJump.jumpId) {
      return evaluateSinglePinnedJumpAccess(host, backupJump, host.backupManagementWhitelist, "backup", evalOpts);
    }
    throw new TrafficControlDomainError(409, "residential_management_jump_unapproved_target");
  }

  // Explicit backup selection
  if (options.preferredJumpRole === "backup") {
    if (!backupJump) {
      throw new TrafficControlDomainError(409, "residential_management_jump_required");
    }
    return evaluateSinglePinnedJumpAccess(host, backupJump, host.backupManagementWhitelist, "backup", evalOpts);
  }

  // Default: try primary jump first; fail over to approved backup ONLY when primary is unreachable.
  // Never fail over on tampered/unapproved jump mismatch, and NEVER fall back to direct management.
  try {
    return evaluateSinglePinnedJumpAccess(host, primaryJump, host.managementWhitelist, "primary", evalOpts);
  } catch (primaryErr) {
    if (
      backupJump !== null &&
      primaryErr instanceof TrafficControlDomainError &&
      primaryErr.code === "residential_management_jump_unreachable"
    ) {
      return evaluateSinglePinnedJumpAccess(host, backupJump, host.backupManagementWhitelist, "backup", evalOpts);
    }
    throw primaryErr;
  }
}

async function verifySingleJumpLiveOrThrow(
  host: TrustedResidentialHostInventory,
  access: ResolvedResidentialManagementAccess,
  verifyJumpLive: LiveManagementJumpCheck,
  allowLocalLoopback: boolean,
): Promise<void> {
  if (!access.requiresJump || !access.pinnedJump) return;
  let live: {
    readonly reachable: boolean;
    readonly observedJumpId?: string | null;
    readonly observedBaseUrl?: string | null;
    readonly observedEgressIp: string | null;
  };
  try {
    live = await verifyJumpLive(host, access.pinnedJump);
  } catch {
    throw new TrafficControlDomainError(502, "residential_management_jump_unreachable");
  }
  if (
    live.observedJumpId !== undefined &&
    live.observedJumpId !== access.pinnedJump.jumpId
  ) {
    throw new TrafficControlDomainError(502, "residential_management_jump_unapproved_target");
  }
  if (
    live.observedBaseUrl !== undefined &&
    live.observedBaseUrl !== null &&
    access.effectiveBaseUrl !== null &&
    normalizeXuiBaseUrl(live.observedBaseUrl, allowLocalLoopback).toString() !==
      access.effectiveBaseUrl
  ) {
    throw new TrafficControlDomainError(502, "residential_management_jump_unapproved_target");
  }
  const observedIp =
    typeof live.observedEgressIp === "string" ? canonicalRouterIp(live.observedEgressIp) : null;
  if (
    !live.reachable ||
    observedIp === null ||
    observedIp !== canonicalRouterIp(access.pinnedJump.verifiedEgressIp)
  ) {
    throw new TrafficControlDomainError(502, "residential_management_jump_unreachable");
  }
}

export async function authorizeResidentialManagementAuth(
  inventory: TrustedResidentialInventoryConfig,
  target: { readonly hostId: number; readonly carrierExitId: number; readonly egressIp: string },
  options?: {
    readonly database?: DatabaseConnection;
    readonly now?: () => Date;
    readonly preferredJumpRole?: SelectedManagementJumpRole;
    readonly candidateJump?: CandidateManagementJumpRoute | null;
    readonly verifyJumpLive?: LiveManagementJumpCheck;
  },
): Promise<{
  readonly host: TrustedResidentialHostInventory;
  readonly access: ResolvedResidentialManagementAccess;
  readonly auth: XuiNodeAuth;
}> {
  const host = inventory.hosts.find(
    (entry) =>
      entry.hostId === target.hostId &&
      entry.carrierExitId === target.carrierExitId &&
      canonicalRouterIp(entry.egressIp) === canonicalRouterIp(target.egressIp),
  );
  if (!host) {
    throw new TrafficControlDomainError(409, "router_peer_inventory_unproven");
  }
  const dbRow = options?.database
    ?.prepare("SELECT region FROM residential_exit_hosts WHERE id = ? LIMIT 1")
    .all(host.hostId)[0] as { readonly region: string | null } | undefined;
  const now = options?.now?.() ?? new Date();
  const allowLoopback = inventory.allowLocalLoopback === true;

  let access = resolveResidentialManagementAccess(host, {
    forExecution: true,
    approvedManagementJump: inventory.approvedManagementJump,
    backupApprovedManagementJump: inventory.backupApprovedManagementJump,
    preferredJumpRole: options?.preferredJumpRole,
    candidateJump: options?.candidateJump,
    allowLocalLoopback: allowLoopback,
    dbAuthoritativeRegion: dbRow?.region,
    now,
    maxJumpVerificationAgeMs: inventory.maxJumpVerificationAgeMs,
  });

  if (access.requiresJump && access.pinnedJump && options?.verifyJumpLive) {
    try {
      await verifySingleJumpLiveOrThrow(host, access, options.verifyJumpLive, allowLoopback);
    } catch (liveErr) {
      // Only fail over to approved backup jump when primary is genuinely unreachable (not spoofed/unapproved)
      // and caller did not pin primary via candidateJump or explicit backup choice.
      if (
        access.selectedJumpRole === "primary" &&
        !options.candidateJump &&
        options.preferredJumpRole !== "backup" &&
        inventory.backupApprovedManagementJump &&
        liveErr instanceof TrafficControlDomainError &&
        liveErr.code === "residential_management_jump_unreachable"
      ) {
        const backupAccess = resolveResidentialManagementAccess(host, {
          forExecution: true,
          approvedManagementJump: inventory.approvedManagementJump,
          backupApprovedManagementJump: inventory.backupApprovedManagementJump,
          preferredJumpRole: "backup",
          allowLocalLoopback: allowLoopback,
          dbAuthoritativeRegion: dbRow?.region,
          now,
          maxJumpVerificationAgeMs: inventory.maxJumpVerificationAgeMs,
        });
        await verifySingleJumpLiveOrThrow(host, backupAccess, options.verifyJumpLive, allowLoopback);
        access = backupAccess;
      } else {
        throw liveErr;
      }
    }
  }

  if (!access.effectiveAuth) {
    throw new TrafficControlDomainError(409, "residential_management_jump_required");
  }
  return { host, access, auth: access.effectiveAuth };
}

export function assertApprovedResidentialPeerSlot(
  host: TrustedResidentialHostInventory,
  peer: Pick<RouterPeerLease, "hostId" | "carrierExitId" | "egressIp" | "cidr" | "serverAddress" | "clientAddress">,
): void {
  if (
    host.hostId !== peer.hostId ||
    host.carrierExitId !== peer.carrierExitId ||
    canonicalRouterIp(host.egressIp) !== canonicalRouterIp(peer.egressIp)
  ) {
    throw new TrafficControlDomainError(409, "router_peer_inventory_unproven");
  }
  const candidate: RouterPeerSlot = {
    cidr: peer.cidr,
    serverAddress: peer.serverAddress,
    clientAddress: peer.clientAddress,
  };
  assertPeerSlot(candidate);
  if (!host.approvedSlots.some((slot) => isDeepStrictEqual(slot, candidate))) {
    throw new TrafficControlDomainError(409, "router_peer_inventory_unproven");
  }
}

export interface RedactedResidentialHostSummary {
  readonly hostId: number;
  readonly carrierExitId: number;
  readonly authoritativeRegion: string | null;
  readonly policyMode: "direct_taiwan" | "jump_required";
  readonly pinnedGlobalJumpId: string | null;
  readonly backupGlobalJumpId: string | null;
  readonly hostWhitelistJumpId: string | null;
  readonly hostBackupWhitelistJumpId: string | null;
  readonly jumpTransportMode: ManagementJumpTransportMode | null;
  readonly whitelistSourceId: string | null;
  readonly whitelistSourceVerified: boolean;
  readonly whitelistEntryId: string | null;
  readonly whitelistVerified: boolean;
  readonly backupWhitelistVerified: boolean;
  readonly approvedSlotCount: number;
}

/** Redacted view for audit/diagnostics: omits tokens, raw URLs, and raw IPs. */
export function redactResidentialInventorySummary(
  inventory: TrustedResidentialInventoryConfig,
): readonly RedactedResidentialHostSummary[] {
  const pinned = inventory.approvedManagementJump;
  const pinnedIp = pinned ? canonicalRouterIp(pinned.verifiedEgressIp) : null;
  const backup = inventory.backupApprovedManagementJump;
  const backupIp = backup ? canonicalRouterIp(backup.verifiedEgressIp) : null;
  return inventory.hosts.map((host) => {
    const isTw = isAuthoritativeTaiwanRegion(host.authoritativeRegion);
    const wl = host.managementWhitelist;
    const wlIp = wl ? canonicalRouterIp(wl.whitelistedEgressIp) : null;
    const bwl = host.backupManagementWhitelist;
    const bwlIp = bwl ? canonicalRouterIp(bwl.whitelistedEgressIp) : null;
    return {
      hostId: host.hostId,
      carrierExitId: host.carrierExitId,
      authoritativeRegion: host.authoritativeRegion,
      policyMode: isTw ? "direct_taiwan" : "jump_required",
      pinnedGlobalJumpId: pinned?.jumpId ?? null,
      backupGlobalJumpId: backup?.jumpId ?? null,
      hostWhitelistJumpId: wl?.jumpId ?? null,
      hostBackupWhitelistJumpId: bwl?.jumpId ?? null,
      jumpTransportMode: pinned?.transportMode ?? null,
      whitelistSourceId: wl?.whitelistSourceId ?? null,
      whitelistSourceVerified: wl?.whitelistSourceVerified === true,
      whitelistEntryId: wl?.whitelistEntryId ?? null,
      whitelistVerified: Boolean(
        pinned &&
          wl &&
          wl.jumpId === pinned.jumpId &&
          wl.whitelistSourceVerified &&
          wl.whitelistApproved &&
          pinned.jumpReachable &&
          pinnedIp !== null &&
          pinnedIp === wlIp,
      ),
      backupWhitelistVerified: Boolean(
        backup &&
          bwl &&
          bwl.jumpId === backup.jumpId &&
          bwl.whitelistSourceVerified &&
          bwl.whitelistApproved &&
          backup.jumpReachable &&
          backupIp !== null &&
          backupIp === bwlIp,
      ),
      approvedSlotCount: host.approvedSlots.length,
    };
  });
}

export function findTrustedResidentialHost(
  inventory: TrustedResidentialInventoryConfig,
  hostId: number,
  carrierExitId: number,
  egressIp: string,
): TrustedResidentialHostInventory | undefined {
  const canonical = canonicalRouterIp(egressIp);
  return inventory.hosts.find(
    (entry) =>
      entry.hostId === hostId &&
      entry.carrierExitId === carrierExitId &&
      canonicalRouterIp(entry.egressIp) === canonical,
  );
}

export type ManagedPeerRequestExecutor = (
  auth: XuiNodeAuth,
  scope: {
    readonly generation: number;
    readonly role: RouterPeerLease["role"];
    readonly cidr: string;
    readonly serverAddress: string;
    readonly clientAddress: string;
    readonly publicKey?: string;
  },
  action: "read_slot" | "read" | "add" | "remove",
  expectedHost: { readonly hostId: number; readonly carrierExitId: number; readonly egressIp: string },
) => Promise<boolean>;

export function createManagedResidentialPeerHandlers(
  inventory: TrustedResidentialInventoryConfig,
  executeManagedPeer: ManagedPeerRequestExecutor,
  options?: {
    readonly database?: DatabaseConnection;
    readonly now?: () => Date;
    readonly verifyJumpLive?: LiveManagementJumpCheck;
  },
) {
  return {
    async readPeerSlots(target: {
      readonly hostId: number;
      readonly carrierExitId: number;
      readonly egressIp: string;
    }): Promise<readonly RouterPeerSlot[]> {
      // Enforce inventory membership and single global jump/whitelist policy before slot selection.
      const liveInventory = resolveLiveResidentialInventory(inventory);
      const { host } = await authorizeResidentialManagementAuth(liveInventory, target, options);
      return host.approvedSlots.map((slot) => ({ ...slot }));
    },

    async readPeer(peer: RouterPeerLease): Promise<{ readonly generation: number; readonly peer: RouterPeerLease } | null> {
      const liveInventory = resolveLiveResidentialInventory(inventory);
      const { host, auth } = await authorizeResidentialManagementAuth(liveInventory, peer, options);
      assertApprovedResidentialPeerSlot(host, peer);
      const occupied = await executeManagedPeer(
        auth,
        {
          generation: 0,
          role: peer.role,
          cidr: peer.cidr,
          serverAddress: peer.serverAddress,
          clientAddress: peer.clientAddress,
        },
        "read_slot",
        { hostId: host.hostId, carrierExitId: host.carrierExitId, egressIp: host.egressIp },
      );
      return occupied ? { generation: 0, peer } : null;
    },

    async readPairedPeer(generation: number, peer: RouterPairedPeer): Promise<RouterPairedPeer | null> {
      const liveInventory = resolveLiveResidentialInventory(inventory);
      const { host, auth } = await authorizeResidentialManagementAuth(liveInventory, peer, options);
      assertApprovedResidentialPeerSlot(host, peer);
      const present = await executeManagedPeer(
        auth,
        {
          generation,
          role: peer.role,
          cidr: peer.cidr,
          serverAddress: peer.serverAddress,
          clientAddress: peer.clientAddress,
          publicKey: peer.devicePublicKey,
        },
        "read",
        { hostId: host.hostId, carrierExitId: host.carrierExitId, egressIp: host.egressIp },
      );
      return present ? peer : null;
    },

    async writePairedPeer(
      fence: { readonly generation: number; readonly operation: string },
      peer: RouterPairedPeer,
      action: "add" | "remove",
    ): Promise<{ readonly generation: number; readonly operation: string; readonly outcome: "applied" | "rejected"; readonly noSharedRestart: true }> {
      if (fence.operation !== `${action}_peer:${peer.role}`) {
        throw new TrafficControlDomainError(409, "router_peer_operation_invalid");
      }
      const liveInventory = resolveLiveResidentialInventory(inventory);
      const { host, auth } = await authorizeResidentialManagementAuth(liveInventory, peer, options);
      assertApprovedResidentialPeerSlot(host, peer);
      const present = await executeManagedPeer(
        auth,
        {
          generation: fence.generation,
          role: peer.role,
          cidr: peer.cidr,
          serverAddress: peer.serverAddress,
          clientAddress: peer.clientAddress,
          publicKey: peer.devicePublicKey,
        },
        action,
        { hostId: host.hostId, carrierExitId: host.carrierExitId, egressIp: host.egressIp },
      );
      if ((action === "add" && !present) || (action === "remove" && present)) {
        throw new TrafficControlDomainError(502, "router_peer_readback_unproven");
      }
      return {
        generation: fence.generation,
        operation: fence.operation,
        outcome: "applied",
        noSharedRestart: true,
      };
    },
  };
}
