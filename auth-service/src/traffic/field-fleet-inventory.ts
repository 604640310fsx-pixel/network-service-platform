import type { DatabaseConnection } from "../db.js";
import {
  isAuthoritativeTaiwanRegion,
  resolveResidentialManagementAccess,
  type ManagementJumpTransportMode,
  type SelectedManagementJumpRole,
  type TrustedResidentialInventoryConfig,
} from "./router-management-jump.js";
import {
  evaluateNodeStreamActivity,
  getNodeRoutingEvidence,
  TrafficControlDomainError,
} from "./traffic-service.js";

export const FIELD_FLEET_INVENTORY_STATE_EVENT = "field_fleet_inventory_state" as const;
export const FIELD_FLEET_RECEIPT_STATE_EVENT = "field_fleet_receipt_state" as const;
export const FIELD_FLEET_INVENTORY_AUDIT_EVENT = "field_fleet_inventory_imported" as const;
export const FIELD_FLEET_RECEIPT_AUDIT_EVENT = "field_fleet_receipts_ingested" as const;

export const DEFAULT_FLEET_RECEIPT_FRESHNESS_MS = 15 * 60_000;
export const DEFAULT_FLEET_JUMP_FRESHNESS_MS = 60 * 60_000;

const ROLE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$/;
const SAFE_ID_RE = /^[A-Za-z0-9._:-]{2,96}$/;
const HEX_64_RE = /^[a-f0-9]{64}$/;

// Strict sanitization patterns: forbid raw IPv4, IPv6, URLs, emails, and private key markers.
const RAW_IPV4_RE = /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/;
const RAW_IPV6_RE =
  /(?:^|[^0-9A-Za-z:])(?:(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,7}:|:(?::[0-9A-Fa-f]{1,4}){1,7}|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4})(?:$|[^0-9A-Za-z:])/;
const RAW_EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/;
const RAW_URL_RE = /\b(?:https?|socks5h?|vless|vmess|trojan|ss):\/\//i;
const RAW_SECRET_RE = /(?:BEGIN [A-Z ]*PRIVATE KEY|PrivateKey\s*=|\bBearer\s+[A-Za-z0-9._-]{8,})/i;

export type FleetRecorderState = "running" | "degraded" | "stopped" | "unknown";
export type FleetCapacityStatus = "ok" | "low_headroom" | "unknown";
export type FleetAggregateStatus = "known" | "unknown";
export type FleetLiveProtectionState =
  | "streaming"
  | "grace_protected"
  | "idle_confirmed"
  | "unknown";

export interface SanitizedJumpDescriptor {
  readonly jumpId: string;
  readonly label: string;
  readonly transportMode: ManagementJumpTransportMode;
  /** SHA-256 hex fingerprint of the jump's verified management egress (never raw IP). */
  readonly egressSha256: string;
  readonly verifiedAt: string;
  readonly jumpReachable: boolean;
}

export interface SanitizedWhitelistProof {
  readonly jumpId: string;
  readonly whitelistSourceId: string;
  readonly whitelistSourceVerified: boolean;
  readonly whitelistEntryId: string;
  /** SHA-256 hex fingerprint of the whitelisted source egress (never raw IP). */
  readonly whitelistedEgressSha256: string;
  readonly whitelistApproved: boolean;
  readonly whitelistVerifiedAt: string;
}

export interface SanitizedJumpAuthorityPolicy {
  readonly maxVerificationAgeMs?: number;
  readonly primaryJump?: SanitizedJumpDescriptor | null;
  readonly backupJump?: SanitizedJumpDescriptor | null;
}

export interface SanitizedFleetRelayInput {
  readonly roleId: string;
  readonly label: string;
  readonly region?: string | null;
  readonly nodeCode?: string | null;
  /** Opaque group token shared ONLY by roles on the same underlying IP (never raw IP). */
  readonly endpointGroupId: string;
  /** Unique management endpoint token distinguishing multiple endpoints on the same IP. */
  readonly managementEndpointId: string;
  readonly managementPortLabel: string;
  readonly blackBoxInstalled?: boolean;
}

export interface SanitizedFleetResidentialInput {
  readonly roleId: string;
  readonly label: string;
  /** Authoritative region ONLY ("TW" keeps direct management; non-TW/null requires jump). */
  readonly authoritativeRegion: string | null;
  readonly hostKey?: string | null;
  readonly inventoryHostId?: number | null;
  /** Opaque group token shared ONLY by roles on the same underlying IP (never raw IP). */
  readonly endpointGroupId: string;
  /** Unique management endpoint token distinguishing multiple endpoints on the same IP. */
  readonly managementEndpointId: string;
  readonly managementPortLabel: string;
  readonly blackBoxInstalled?: boolean;
  readonly primaryWhitelist?: SanitizedWhitelistProof | null;
  readonly backupWhitelist?: SanitizedWhitelistProof | null;
}

export interface SanitizedFleetInventoryImportInput {
  readonly inventoryVersion?: string;
  readonly receiptFreshnessMs?: number;
  readonly jumpAuthority?: SanitizedJumpAuthorityPolicy | null;
  readonly relays: readonly SanitizedFleetRelayInput[];
  readonly residentials: readonly SanitizedFleetResidentialInput[];
}

export type FleetManagementEvidenceStatus =
  | "ready_both_jumps_key_verified"
  | "ready_primary_jump_key_verified"
  | "direct_taiwan_preserved"
  | "pending"
  | "blocked";

export interface FleetManagementEvidenceInput {
  readonly status: FleetManagementEvidenceStatus;
  readonly checkedAt: string;
  readonly provenance: string;
  readonly primaryJumpKeyVerified?: boolean | null;
  readonly backupJumpKeyVerified?: boolean | null;
  readonly persisted?: boolean | null;
  readonly existingRecorderUnchanged?: boolean | null;
}

export interface FleetPassiveReceiptInput {
  readonly roleId: string;
  readonly sampledAt?: string | null;
  readonly source?: "known_receipt" | "passive_inventory_sample";
  readonly provenance?: string | null;
  readonly recorder?: {
    readonly state: FleetRecorderState;
    readonly version?: string | null;
    readonly retentionDays?: number | null;
    readonly startupVerified?: boolean | null;
  };
  readonly capacity?: {
    readonly diskTotalMb: number | null;
    readonly diskFreeMb: number | null;
    readonly recorderUsedMb: number | null;
    readonly recorderCapMb: number | null;
    readonly minFreeMb?: number | null;
  };
  readonly customerAggregate?: {
    readonly customerCount: number | null;
    readonly aggregateUsed2xBytes: number | null;
  } | null;
  readonly liveProtectionState?: FleetLiveProtectionState | null;
  readonly managementEvidence?: FleetManagementEvidenceInput | null;
}

export interface StoredSanitizedFleetInventory {
  readonly format: "nsp-sanitized-fleet-inventory-v1";
  readonly inventoryVersion: string;
  readonly importedAt: string;
  readonly receiptFreshnessMs: number;
  readonly jumpAuthority: {
    readonly maxVerificationAgeMs: number;
    readonly primaryJump: SanitizedJumpDescriptor | null;
    readonly backupJump: SanitizedJumpDescriptor | null;
  } | null;
  readonly relays: ReadonlyArray<{
    readonly roleId: string;
    readonly label: string;
    readonly region: string | null;
    readonly nodeCode: string | null;
    readonly endpointGroupId: string;
    readonly managementEndpointId: string;
    readonly managementPortLabel: string;
    readonly blackBoxInstalled: boolean;
  }>;
  readonly residentials: ReadonlyArray<{
    readonly roleId: string;
    readonly label: string;
    readonly authoritativeRegion: string | null;
    readonly hostKey: string | null;
    readonly inventoryHostId: number | null;
    readonly endpointGroupId: string;
    readonly managementEndpointId: string;
    readonly managementPortLabel: string;
    readonly blackBoxInstalled: boolean;
    readonly primaryWhitelist: SanitizedWhitelistProof | null;
    readonly backupWhitelist: SanitizedWhitelistProof | null;
  }>;
}

interface StoredFleetManagementEvidence {
  readonly status: FleetManagementEvidenceStatus;
  readonly checkedAt: string;
  readonly provenance: string;
  readonly primaryJumpKeyVerified: boolean | null;
  readonly backupJumpKeyVerified: boolean | null;
  readonly persisted: boolean | null;
  readonly existingRecorderUnchanged: boolean | null;
}

interface StoredFleetReceiptEntry {
  readonly roleId: string;
  readonly sampledAt: string | null;
  readonly source: "known_receipt" | "passive_inventory_sample";
  readonly provenance?: string | null;
  readonly recorder: {
    readonly state: FleetRecorderState;
    readonly version: string | null;
    readonly retentionDays: number | null;
    readonly startupVerified?: boolean | null;
  };
  readonly capacity: {
    readonly diskTotalMb: number | null;
    readonly diskFreeMb: number | null;
    readonly recorderUsedMb: number | null;
    readonly recorderCapMb: number | null;
    readonly minFreeMb: number | null;
  };
  readonly customerAggregate: {
    readonly customerCount: number | null;
    readonly aggregateUsed2xBytes: number | null;
  } | null;
  readonly liveProtectionState: FleetLiveProtectionState | null;
  readonly managementEvidence?: StoredFleetManagementEvidence | null;
}

interface StoredFleetReceiptState {
  readonly format: "nsp-fleet-passive-receipts-v1";
  readonly updatedAt: string;
  readonly byRoleId: Readonly<Record<string, StoredFleetReceiptEntry>>;
}

export interface FleetRoleCapacityView {
  readonly status: FleetCapacityStatus;
  readonly diskTotalMb: number | null;
  readonly diskFreeMb: number | null;
  readonly recorderUsedMb: number | null;
  readonly recorderCapMb: number | null;
  readonly minFreeMb: number | null;
}

export interface FleetRoleCustomerAggregateView {
  readonly status: FleetAggregateStatus;
  readonly customerCount: number | null;
  readonly aggregateUsed2xBytes: number | null;
  readonly source: "local_db_fresh" | "passive_receipt" | "unknown";
  readonly sampledAt: string | null;
}

export interface FleetRoleManagementJumpView {
  readonly policyMode: "direct_taiwan" | "jump_required";
  readonly status:
    | "direct_taiwan"
    | "primary_jump_verified"
    | "backup_jump_verified"
    | "blocked";
  readonly selectedJumpRole: SelectedManagementJumpRole | null;
  readonly jumpId: string | null;
  readonly jumpLabel: string | null;
  readonly transportMode: ManagementJumpTransportMode | null;
  readonly whitelistSourceId: string | null;
  readonly whitelistEntryId: string | null;
  readonly noDirectFallback: boolean;
  readonly destinationRoutesUntouched: true;
  readonly reasonCode: string | null;
}

export interface FleetHistoricalRecorderEvidenceView {
  readonly historicalOnly: true;
  readonly expired: true;
  readonly recorderState: FleetRecorderState;
  readonly recorderVersion: string | null;
  readonly retentionDays: number | null;
  readonly startupVerified: boolean | null;
  readonly checkedAt: string;
  readonly provenance: string;
}

export interface FleetHistoricalManagementEvidenceView {
  readonly historicalOnly: true;
  readonly status: FleetManagementEvidenceStatus;
  readonly checkedAt: string;
  readonly provenance: string;
  readonly primaryJumpKeyVerified: boolean | null;
  readonly backupJumpKeyVerified: boolean | null;
  readonly persisted: boolean | null;
  readonly existingRecorderUnchanged: boolean | null;
}

export interface FleetRelayRoleView {
  readonly roleId: string;
  readonly roleKind: "relay";
  readonly label: string;
  readonly region: string | null;
  readonly nodeCode: string | null;
  readonly endpointGroupId: string;
  readonly managementEndpointId: string;
  readonly managementPortLabel: string;
  readonly sharedAddressGroup: boolean;
  readonly sharedAddressPeerCount: number;
  readonly sharedAddressRoleIds: readonly string[];
  readonly blackBoxInstallation: "preinstalled_external" | "unrecorded";
  readonly recorderState: FleetRecorderState;
  readonly recorderVersion: string | null;
  readonly recorderSampledAt: string | null;
  readonly telemetryFresh: boolean;
  readonly historicalRecorderEvidence: FleetHistoricalRecorderEvidenceView | null;
  readonly capacity: FleetRoleCapacityView;
  readonly customerAggregate: FleetRoleCustomerAggregateView;
  readonly liveProtectionState: FleetLiveProtectionState;
}

export interface FleetResidentialRoleView {
  readonly roleId: string;
  readonly roleKind: "residential";
  readonly label: string;
  readonly authoritativeRegion: string | null;
  readonly hostKey: string | null;
  readonly endpointGroupId: string;
  readonly managementEndpointId: string;
  readonly managementPortLabel: string;
  readonly sharedAddressGroup: boolean;
  readonly sharedAddressPeerCount: number;
  readonly sharedAddressRoleIds: readonly string[];
  readonly blackBoxInstallation: "preinstalled_external" | "unrecorded";
  readonly recorderState: FleetRecorderState;
  readonly recorderVersion: string | null;
  readonly recorderSampledAt: string | null;
  readonly telemetryFresh: boolean;
  readonly historicalRecorderEvidence: FleetHistoricalRecorderEvidenceView | null;
  readonly historicalManagementEvidence: FleetHistoricalManagementEvidenceView | null;
  readonly capacity: FleetRoleCapacityView;
  readonly customerAggregate: FleetRoleCustomerAggregateView;
  readonly liveProtectionState: FleetLiveProtectionState;
  readonly managementJump: FleetRoleManagementJumpView;
}

export interface SanitizedFleetOverview {
  readonly inventoryVersion: string | null;
  readonly importedAt: string | null;
  readonly passiveReadOnly: true;
  readonly noReinstallTriggered: true;
  readonly noRemoteSessionOpened: true;
  readonly receiptFreshnessMs: number;
  readonly jumpAuthoritySummary: {
    readonly primaryJumpId: string | null;
    readonly primaryJumpLabel: string | null;
    readonly primaryReachable: boolean | null;
    readonly backupJumpId: string | null;
    readonly backupJumpLabel: string | null;
    readonly backupReachable: boolean | null;
    readonly noDirectFallbackForNonTwAndUnknown: true;
  };
  readonly counts: {
    readonly relayCount: number;
    readonly residentialCount: number;
    readonly totalRoles: number;
    readonly preinstalledBlackBoxCount: number;
    readonly sharedAddressEndpointCount: number;
    readonly unknownTelemetryCount: number;
    readonly lowHeadroomCount: number;
    readonly jumpBlockedCount: number;
    readonly backupJumpActiveCount: number;
  };
  readonly relays: readonly FleetRelayRoleView[];
  readonly residentials: readonly FleetResidentialRoleView[];
}

function assertSanitizedText(value: string, fieldCode: string, maxLen: number): string {
  const trimmed = value.trim();
  if (trimmed.length === 0 || trimmed.length > maxLen) {
    throw new TrafficControlDomainError(400, `invalid_${fieldCode}`);
  }
  if (
    RAW_IPV4_RE.test(trimmed) ||
    RAW_IPV6_RE.test(trimmed) ||
    RAW_EMAIL_RE.test(trimmed) ||
    RAW_URL_RE.test(trimmed) ||
    RAW_SECRET_RE.test(trimmed)
  ) {
    throw new TrafficControlDomainError(400, `unsanitized_${fieldCode}`);
  }
  return trimmed;
}

function assertOptionalSanitizedText(
  value: string | null | undefined,
  fieldCode: string,
  maxLen: number,
): string | null {
  if (value === undefined || value === null || value.trim() === "") return null;
  return assertSanitizedText(value, fieldCode, maxLen);
}

function assertSafeIdentifier(value: unknown, fieldCode: string, re: RegExp = SAFE_ID_RE): string {
  if (typeof value !== "string" || !re.test(value.trim())) {
    throw new TrafficControlDomainError(400, `invalid_${fieldCode}`);
  }
  const trimmed = value.trim();
  if (RAW_IPV4_RE.test(trimmed) || RAW_EMAIL_RE.test(trimmed) || RAW_URL_RE.test(trimmed)) {
    throw new TrafficControlDomainError(400, `unsanitized_${fieldCode}`);
  }
  return trimmed;
}

function assertIsoTimestamp(value: unknown, fieldCode: string): string {
  if (typeof value !== "string") {
    throw new TrafficControlDomainError(400, `invalid_${fieldCode}`);
  }
  const trimmed = value.trim();
  const parsed = Date.parse(trimmed);
  if (!Number.isFinite(parsed)) {
    throw new TrafficControlDomainError(400, `invalid_${fieldCode}`);
  }
  return new Date(parsed).toISOString();
}

function parseSanitizedJumpDescriptor(
  raw: unknown,
  fieldPrefix: string,
): SanitizedJumpDescriptor {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new TrafficControlDomainError(400, `invalid_${fieldPrefix}`);
  }
  const j = raw as Record<string, unknown>;
  const allowed = new Set([
    "jumpId",
    "label",
    "transportMode",
    "egressSha256",
    "verifiedAt",
    "jumpReachable",
  ]);
  if (Object.keys(j).some((k) => !allowed.has(k))) {
    throw new TrafficControlDomainError(400, `invalid_${fieldPrefix}`);
  }
  if (
    j.transportMode !== "authorized_management_http_proxy" &&
    j.transportMode !== "external_jump_enforced"
  ) {
    throw new TrafficControlDomainError(400, `invalid_${fieldPrefix}_transport_mode`);
  }
  if (typeof j.egressSha256 !== "string" || !HEX_64_RE.test(j.egressSha256)) {
    throw new TrafficControlDomainError(400, `invalid_${fieldPrefix}_egress_fingerprint`);
  }
  if (typeof j.jumpReachable !== "boolean") {
    throw new TrafficControlDomainError(400, `invalid_${fieldPrefix}_reachable`);
  }
  return {
    jumpId: assertSafeIdentifier(j.jumpId, `${fieldPrefix}_id`),
    label: assertSanitizedText(String(j.label ?? ""), `${fieldPrefix}_label`, 96),
    transportMode: j.transportMode,
    egressSha256: j.egressSha256,
    verifiedAt: assertIsoTimestamp(j.verifiedAt, `${fieldPrefix}_verified_at`),
    jumpReachable: j.jumpReachable,
  };
}

function parseSanitizedWhitelistProof(
  raw: unknown,
  fieldPrefix: string,
): SanitizedWhitelistProof {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new TrafficControlDomainError(400, `invalid_${fieldPrefix}`);
  }
  const w = raw as Record<string, unknown>;
  const allowed = new Set([
    "jumpId",
    "whitelistSourceId",
    "whitelistSourceVerified",
    "whitelistEntryId",
    "whitelistedEgressSha256",
    "whitelistApproved",
    "whitelistVerifiedAt",
  ]);
  if (Object.keys(w).some((k) => !allowed.has(k))) {
    throw new TrafficControlDomainError(400, `invalid_${fieldPrefix}`);
  }
  if (
    typeof w.whitelistSourceVerified !== "boolean" ||
    typeof w.whitelistApproved !== "boolean" ||
    typeof w.whitelistedEgressSha256 !== "string" ||
    !HEX_64_RE.test(w.whitelistedEgressSha256)
  ) {
    throw new TrafficControlDomainError(400, `invalid_${fieldPrefix}`);
  }
  return {
    jumpId: assertSafeIdentifier(w.jumpId, `${fieldPrefix}_jump_id`),
    whitelistSourceId: assertSafeIdentifier(w.whitelistSourceId, `${fieldPrefix}_source_id`),
    whitelistSourceVerified: w.whitelistSourceVerified,
    whitelistEntryId: assertSafeIdentifier(w.whitelistEntryId, `${fieldPrefix}_entry_id`),
    whitelistedEgressSha256: w.whitelistedEgressSha256,
    whitelistApproved: w.whitelistApproved,
    whitelistVerifiedAt: assertIsoTimestamp(w.whitelistVerifiedAt, `${fieldPrefix}_verified_at`),
  };
}

function parseOptionalNullableNonNegInt(
  value: unknown,
  fieldCode: string,
  max: number,
): number | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0 || value > max) {
    throw new TrafficControlDomainError(400, `invalid_${fieldCode}`);
  }
  return value;
}

export function assertFleetPayloadSanitized(payload: unknown): void {
  const serialized = JSON.stringify(payload);
  if (
    RAW_IPV4_RE.test(serialized) ||
    RAW_IPV6_RE.test(serialized) ||
    RAW_EMAIL_RE.test(serialized) ||
    RAW_URL_RE.test(serialized) ||
    RAW_SECRET_RE.test(serialized)
  ) {
    throw new TrafficControlDomainError(409, "fleet_sanitization_violation");
  }
}

export function importSanitizedFleetInventory(
  database: DatabaseConnection,
  rawInput: unknown,
  adminUserId: number,
  now?: () => Date,
): StoredSanitizedFleetInventory {
  if (typeof rawInput !== "object" || rawInput === null || Array.isArray(rawInput)) {
    throw new TrafficControlDomainError(400, "invalid_fleet_inventory");
  }
  const input = rawInput as Record<string, unknown>;
  const allowedTop = new Set([
    "inventoryVersion",
    "receiptFreshnessMs",
    "jumpAuthority",
    "relays",
    "residentials",
  ]);
  if (Object.keys(input).some((k) => !allowedTop.has(k))) {
    throw new TrafficControlDomainError(400, "invalid_fleet_inventory");
  }

  const relaysRaw = Array.isArray(input.relays) ? input.relays : null;
  const residentialsRaw = Array.isArray(input.residentials) ? input.residentials : null;
  if (
    relaysRaw === null ||
    residentialsRaw === null ||
    relaysRaw.length > 64 ||
    residentialsRaw.length > 64 ||
    relaysRaw.length + residentialsRaw.length === 0
  ) {
    throw new TrafficControlDomainError(400, "invalid_fleet_inventory_size");
  }

  const inventoryVersion =
    input.inventoryVersion !== undefined && input.inventoryVersion !== null
      ? assertSafeIdentifier(input.inventoryVersion, "inventory_version")
      : "fleet-v1";

  let receiptFreshnessMs = DEFAULT_FLEET_RECEIPT_FRESHNESS_MS;
  if (input.receiptFreshnessMs !== undefined && input.receiptFreshnessMs !== null) {
    if (
      typeof input.receiptFreshnessMs !== "number" ||
      !Number.isSafeInteger(input.receiptFreshnessMs) ||
      input.receiptFreshnessMs < 60_000 ||
      input.receiptFreshnessMs > 86_400_000
    ) {
      throw new TrafficControlDomainError(400, "invalid_receipt_freshness_ms");
    }
    receiptFreshnessMs = input.receiptFreshnessMs;
  }

  let jumpAuthority: StoredSanitizedFleetInventory["jumpAuthority"] = null;
  if (input.jumpAuthority !== undefined && input.jumpAuthority !== null) {
    if (typeof input.jumpAuthority !== "object" || Array.isArray(input.jumpAuthority)) {
      throw new TrafficControlDomainError(400, "invalid_jump_authority");
    }
    const ja = input.jumpAuthority as Record<string, unknown>;
    const allowedJa = new Set(["maxVerificationAgeMs", "primaryJump", "backupJump"]);
    if (Object.keys(ja).some((k) => !allowedJa.has(k))) {
      throw new TrafficControlDomainError(400, "invalid_jump_authority");
    }
    let maxVerificationAgeMs = DEFAULT_FLEET_JUMP_FRESHNESS_MS;
    if (ja.maxVerificationAgeMs !== undefined && ja.maxVerificationAgeMs !== null) {
      if (
        typeof ja.maxVerificationAgeMs !== "number" ||
        !Number.isSafeInteger(ja.maxVerificationAgeMs) ||
        ja.maxVerificationAgeMs < 60_000 ||
        ja.maxVerificationAgeMs > 86_400_000 * 7
      ) {
        throw new TrafficControlDomainError(400, "invalid_jump_freshness_ms");
      }
      maxVerificationAgeMs = ja.maxVerificationAgeMs;
    }
    const primaryJump =
      ja.primaryJump !== undefined && ja.primaryJump !== null
        ? parseSanitizedJumpDescriptor(ja.primaryJump, "primary_jump")
        : null;
    const backupJump =
      ja.backupJump !== undefined && ja.backupJump !== null
        ? parseSanitizedJumpDescriptor(ja.backupJump, "backup_jump")
        : null;
    if (backupJump !== null && primaryJump === null) {
      throw new TrafficControlDomainError(400, "backup_jump_requires_primary_jump");
    }
    if (backupJump !== null && primaryJump !== null && backupJump.jumpId === primaryJump.jumpId) {
      throw new TrafficControlDomainError(400, "duplicate_jump_id");
    }
    jumpAuthority = {
      maxVerificationAgeMs,
      primaryJump,
      backupJump,
    };
  }

  const seenRoleIds = new Set<string>();
  const seenEndpointKeys = new Set<string>();

  const relays: Array<StoredSanitizedFleetInventory["relays"][number]> = [];
  for (const rawRelay of relaysRaw) {
    if (typeof rawRelay !== "object" || rawRelay === null || Array.isArray(rawRelay)) {
      throw new TrafficControlDomainError(400, "invalid_relay_role");
    }
    const r = rawRelay as Record<string, unknown>;
    const allowedR = new Set([
      "roleId",
      "label",
      "region",
      "nodeCode",
      "endpointGroupId",
      "managementEndpointId",
      "managementPortLabel",
      "blackBoxInstalled",
    ]);
    if (Object.keys(r).some((k) => !allowedR.has(k))) {
      throw new TrafficControlDomainError(400, "invalid_relay_role");
    }
    const roleId = assertSafeIdentifier(r.roleId, "role_id", ROLE_ID_RE);
    const roleKey = roleId.toUpperCase();
    if (seenRoleIds.has(roleKey)) {
      throw new TrafficControlDomainError(409, "duplicate_fleet_role_id");
    }
    seenRoleIds.add(roleKey);

    const endpointGroupId = assertSafeIdentifier(r.endpointGroupId, "endpoint_group_id");
    const managementEndpointId = assertSafeIdentifier(
      r.managementEndpointId,
      "management_endpoint_id",
    );
    const endpointPairKey = `${endpointGroupId}::${managementEndpointId}`;
    if (seenEndpointKeys.has(endpointPairKey)) {
      throw new TrafficControlDomainError(409, "duplicate_management_endpoint");
    }
    seenEndpointKeys.add(endpointPairKey);

    relays.push({
      roleId,
      label: assertSanitizedText(String(r.label ?? ""), "relay_label", 80),
      region: assertOptionalSanitizedText(
        typeof r.region === "string" || r.region === null || r.region === undefined
          ? r.region
          : (() => {
              throw new TrafficControlDomainError(400, "invalid_relay_region");
            })(),
        "relay_region",
        40,
      ),
      nodeCode:
        r.nodeCode === undefined || r.nodeCode === null || r.nodeCode === ""
          ? null
          : assertSafeIdentifier(r.nodeCode, "node_code", /^[a-z0-9][a-z0-9_-]{1,31}$/i),
      endpointGroupId,
      managementEndpointId,
      managementPortLabel: assertSanitizedText(
        String(r.managementPortLabel ?? ""),
        "management_port_label",
        48,
      ),
      blackBoxInstalled: r.blackBoxInstalled !== false,
    });
  }

  const residentials: Array<StoredSanitizedFleetInventory["residentials"][number]> = [];
  for (const rawRes of residentialsRaw) {
    if (typeof rawRes !== "object" || rawRes === null || Array.isArray(rawRes)) {
      throw new TrafficControlDomainError(400, "invalid_residential_role");
    }
    const e = rawRes as Record<string, unknown>;
    if ("managementJump" in e || "approvedManagementJump" in e || "backupManagementJump" in e) {
      throw new TrafficControlDomainError(400, "per_host_management_jump_forbidden");
    }
    const allowedE = new Set([
      "roleId",
      "label",
      "authoritativeRegion",
      "hostKey",
      "inventoryHostId",
      "endpointGroupId",
      "managementEndpointId",
      "managementPortLabel",
      "blackBoxInstalled",
      "primaryWhitelist",
      "backupWhitelist",
    ]);
    if (Object.keys(e).some((k) => !allowedE.has(k))) {
      throw new TrafficControlDomainError(400, "invalid_residential_role");
    }
    const roleId = assertSafeIdentifier(e.roleId, "role_id", ROLE_ID_RE);
    const roleKey = roleId.toUpperCase();
    if (seenRoleIds.has(roleKey)) {
      throw new TrafficControlDomainError(409, "duplicate_fleet_role_id");
    }
    seenRoleIds.add(roleKey);

    const endpointGroupId = assertSafeIdentifier(e.endpointGroupId, "endpoint_group_id");
    const managementEndpointId = assertSafeIdentifier(
      e.managementEndpointId,
      "management_endpoint_id",
    );
    const endpointPairKey = `${endpointGroupId}::${managementEndpointId}`;
    if (seenEndpointKeys.has(endpointPairKey)) {
      throw new TrafficControlDomainError(409, "duplicate_management_endpoint");
    }
    seenEndpointKeys.add(endpointPairKey);

    const authoritativeRegion =
      e.authoritativeRegion === undefined || e.authoritativeRegion === null
        ? null
        : typeof e.authoritativeRegion === "string"
          ? assertOptionalSanitizedText(e.authoritativeRegion, "authoritative_region", 32)
          : (() => {
              throw new TrafficControlDomainError(400, "invalid_authoritative_region");
            })();

    let inventoryHostId: number | null = null;
    if (e.inventoryHostId !== undefined && e.inventoryHostId !== null) {
      if (
        typeof e.inventoryHostId !== "number" ||
        !Number.isSafeInteger(e.inventoryHostId) ||
        e.inventoryHostId <= 0
      ) {
        throw new TrafficControlDomainError(400, "invalid_inventory_host_id");
      }
      inventoryHostId = e.inventoryHostId;
    }

    residentials.push({
      roleId,
      label: assertSanitizedText(String(e.label ?? ""), "residential_label", 80),
      authoritativeRegion,
      hostKey:
        e.hostKey === undefined || e.hostKey === null || e.hostKey === ""
          ? null
          : assertSafeIdentifier(e.hostKey, "host_key"),
      inventoryHostId,
      endpointGroupId,
      managementEndpointId,
      managementPortLabel: assertSanitizedText(
        String(e.managementPortLabel ?? ""),
        "management_port_label",
        48,
      ),
      blackBoxInstalled: e.blackBoxInstalled !== false,
      primaryWhitelist:
        e.primaryWhitelist !== undefined && e.primaryWhitelist !== null
          ? parseSanitizedWhitelistProof(e.primaryWhitelist, "primary_whitelist")
          : null,
      backupWhitelist:
        e.backupWhitelist !== undefined && e.backupWhitelist !== null
          ? parseSanitizedWhitelistProof(e.backupWhitelist, "backup_whitelist")
          : null,
    });
  }

  const nowIso = (now ? now() : new Date()).toISOString();
  const state: StoredSanitizedFleetInventory = {
    format: "nsp-sanitized-fleet-inventory-v1",
    inventoryVersion,
    importedAt: nowIso,
    receiptFreshnessMs,
    jumpAuthority,
    relays,
    residentials,
  };
  assertFleetPayloadSanitized(state);

  const tx = database.transaction(() => {
    database
      .prepare(
        `INSERT INTO traffic_control_events (account_id, node_id, event_type, actor_admin_id, summary, details_json, created_at)
         VALUES (NULL, NULL, ?, ?, ?, ?, ?)`,
      )
      .run(
        FIELD_FLEET_INVENTORY_STATE_EVENT,
        adminUserId,
        `Sanitized fleet inventory state (${inventoryVersion})`,
        JSON.stringify(state),
        nowIso,
      );
    database
      .prepare(
        `INSERT INTO traffic_control_events (account_id, node_id, event_type, actor_admin_id, summary, details_json, created_at)
         VALUES (NULL, NULL, ?, ?, ?, ?, ?)`,
      )
      .run(
        FIELD_FLEET_INVENTORY_AUDIT_EVENT,
        adminUserId,
        `Imported sanitized fleet inventory ${inventoryVersion} (${relays.length} relay roles, ${residentials.length} residential roles)`,
        JSON.stringify({
          inventoryVersion,
          relayCount: relays.length,
          residentialCount: residentials.length,
          primaryJumpId: jumpAuthority?.primaryJump?.jumpId ?? null,
          backupJumpId: jumpAuthority?.backupJump?.jumpId ?? null,
        }),
        nowIso,
      );
  });
  tx();

  return state;
}

function readStoredFleetInventory(
  database: DatabaseConnection,
): StoredSanitizedFleetInventory | null {
  const row = database
    .prepare(
      `SELECT details_json FROM traffic_control_events
       WHERE event_type = ?
       ORDER BY id DESC LIMIT 1`,
    )
    .all(FIELD_FLEET_INVENTORY_STATE_EVENT)[0] as { readonly details_json: string } | undefined;
  if (!row) return null;
  try {
    const parsed = JSON.parse(row.details_json) as StoredSanitizedFleetInventory;
    if (parsed?.format !== "nsp-sanitized-fleet-inventory-v1") return null;
    return parsed;
  } catch {
    return null;
  }
}

function readStoredFleetReceipts(
  database: DatabaseConnection,
): StoredFleetReceiptState | null {
  const row = database
    .prepare(
      `SELECT details_json FROM traffic_control_events
       WHERE event_type = ?
       ORDER BY id DESC LIMIT 1`,
    )
    .all(FIELD_FLEET_RECEIPT_STATE_EVENT)[0] as { readonly details_json: string } | undefined;
  if (!row) return null;
  try {
    const parsed = JSON.parse(row.details_json) as StoredFleetReceiptState;
    if (parsed?.format !== "nsp-fleet-passive-receipts-v1" || typeof parsed.byRoleId !== "object") {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export function ingestFleetPassiveReceipts(
  database: DatabaseConnection,
  rawInput: unknown,
  adminUserId: number,
  now?: () => Date,
): { readonly ingestedCount: number; readonly updatedAt: string } {
  if (typeof rawInput !== "object" || rawInput === null || Array.isArray(rawInput)) {
    throw new TrafficControlDomainError(400, "invalid_fleet_receipts");
  }
  const obj = rawInput as Record<string, unknown>;
  const rawReceipts = obj.receipts;
  if (
    Object.keys(obj).some((k) => k !== "receipts" && k !== "replaceAll") ||
    (obj.replaceAll !== undefined && typeof obj.replaceAll !== "boolean") ||
    !Array.isArray(rawReceipts) ||
    rawReceipts.length === 0 ||
    rawReceipts.length > 128
  ) {
    throw new TrafficControlDomainError(400, "invalid_fleet_receipts");
  }
  const receiptsList: readonly unknown[] = rawReceipts;
  const ingestedCount = receiptsList.length;

  const existing = obj.replaceAll === true ? null : readStoredFleetReceipts(database);
  const merged: Record<string, StoredFleetReceiptEntry> = existing
    ? { ...existing.byRoleId }
    : {};

  const parseOptionalNullableBool = (value: unknown, fieldCode: string): boolean | null => {
    if (value === undefined || value === null) return null;
    if (typeof value !== "boolean") {
      throw new TrafficControlDomainError(400, `invalid_${fieldCode}`);
    }
    return value;
  };

  const parseManagementEvidence = (raw: unknown): StoredFleetManagementEvidence => {
    if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
      throw new TrafficControlDomainError(400, "invalid_management_evidence");
    }
    const me = raw as Record<string, unknown>;
    const allowedMe = new Set([
      "status",
      "checkedAt",
      "provenance",
      "primaryJumpKeyVerified",
      "backupJumpKeyVerified",
      "persisted",
      "existingRecorderUnchanged",
    ]);
    if (Object.keys(me).some((k) => !allowedMe.has(k))) {
      throw new TrafficControlDomainError(400, "invalid_management_evidence");
    }
    if (
      me.status !== "ready_both_jumps_key_verified" &&
      me.status !== "ready_primary_jump_key_verified" &&
      me.status !== "direct_taiwan_preserved" &&
      me.status !== "pending" &&
      me.status !== "blocked"
    ) {
      throw new TrafficControlDomainError(400, "invalid_management_evidence_status");
    }
    const checkedAt = assertIsoTimestamp(me.checkedAt, "management_evidence_checked_at");
    if (typeof me.provenance !== "string") {
      throw new TrafficControlDomainError(400, "invalid_management_evidence_provenance");
    }
    const provenance = assertSanitizedText(me.provenance, "management_evidence_provenance", 96);
    return {
      status: me.status,
      checkedAt,
      provenance,
      primaryJumpKeyVerified: parseOptionalNullableBool(
        me.primaryJumpKeyVerified,
        "primary_jump_key_verified",
      ),
      backupJumpKeyVerified: parseOptionalNullableBool(
        me.backupJumpKeyVerified,
        "backup_jump_key_verified",
      ),
      persisted: parseOptionalNullableBool(me.persisted, "management_evidence_persisted"),
      existingRecorderUnchanged: parseOptionalNullableBool(
        me.existingRecorderUnchanged,
        "existing_recorder_unchanged",
      ),
    };
  };

  for (const rawItem of receiptsList) {
    if (typeof rawItem !== "object" || rawItem === null || Array.isArray(rawItem)) {
      throw new TrafficControlDomainError(400, "invalid_fleet_receipt_item");
    }
    const item = rawItem as Record<string, unknown>;
    const allowed = new Set([
      "roleId",
      "sampledAt",
      "source",
      "provenance",
      "recorder",
      "capacity",
      "customerAggregate",
      "liveProtectionState",
      "managementEvidence",
    ]);
    if (Object.keys(item).some((k) => !allowed.has(k))) {
      throw new TrafficControlDomainError(400, "invalid_fleet_receipt_item");
    }
    const roleId = assertSafeIdentifier(item.roleId, "role_id", ROLE_ID_RE);
    const parsedMgmtEvidence =
      item.managementEvidence !== undefined && item.managementEvidence !== null
        ? parseManagementEvidence(item.managementEvidence)
        : null;

    const hasTelemetryFields =
      item.sampledAt !== undefined ||
      item.recorder !== undefined ||
      item.capacity !== undefined ||
      item.customerAggregate !== undefined ||
      item.liveProtectionState !== undefined;

    if (!hasTelemetryFields && parsedMgmtEvidence === null) {
      throw new TrafficControlDomainError(400, "invalid_fleet_receipt_item");
    }

    const normalizedKey = roleId.toUpperCase();
    const prev = merged[normalizedKey];

    const mergeMgmtEvidence = (
      existingMgmt: StoredFleetManagementEvidence | null | undefined,
      incomingMgmt: StoredFleetManagementEvidence | null,
    ): StoredFleetManagementEvidence | null => {
      if (!incomingMgmt) return existingMgmt ?? null;
      if (!existingMgmt || Date.parse(incomingMgmt.checkedAt) >= Date.parse(existingMgmt.checkedAt)) {
        return incomingMgmt;
      }
      return existingMgmt;
    };

    if (!hasTelemetryFields && parsedMgmtEvidence !== null) {
      const nextMgmt = mergeMgmtEvidence(prev?.managementEvidence, parsedMgmtEvidence);
      merged[normalizedKey] = prev
        ? {
            ...prev,
            managementEvidence: nextMgmt,
          }
        : {
            roleId,
            sampledAt: null,
            source: "known_receipt",
            provenance: null,
            recorder: {
              state: "unknown",
              version: null,
              retentionDays: null,
              startupVerified: null,
            },
            capacity: {
              diskTotalMb: null,
              diskFreeMb: null,
              recorderUsedMb: null,
              recorderCapMb: null,
              minFreeMb: null,
            },
            customerAggregate: null,
            liveProtectionState: null,
            managementEvidence: nextMgmt,
          };
      continue;
    }

    const sampledAt = assertIsoTimestamp(item.sampledAt, "sampled_at");
    const source =
      item.source === undefined
        ? "known_receipt"
        : item.source === "known_receipt" || item.source === "passive_inventory_sample"
          ? item.source
          : (() => {
              throw new TrafficControlDomainError(400, "invalid_receipt_source");
            })();
    const provenance =
      item.provenance === undefined || item.provenance === null
        ? null
        : typeof item.provenance === "string"
          ? assertOptionalSanitizedText(item.provenance, "receipt_provenance", 96)
          : (() => {
              throw new TrafficControlDomainError(400, "invalid_receipt_provenance");
            })();

    if (typeof item.recorder !== "object" || item.recorder === null || Array.isArray(item.recorder)) {
      throw new TrafficControlDomainError(400, "invalid_receipt_recorder");
    }
    const rec = item.recorder as Record<string, unknown>;
    const allowedRec = new Set(["state", "version", "retentionDays", "startupVerified"]);
    if (Object.keys(rec).some((k) => !allowedRec.has(k))) {
      throw new TrafficControlDomainError(400, "invalid_receipt_recorder");
    }
    if (
      rec.state !== "running" &&
      rec.state !== "degraded" &&
      rec.state !== "stopped" &&
      rec.state !== "unknown"
    ) {
      throw new TrafficControlDomainError(400, "invalid_recorder_state");
    }
    const recorderVersion =
      rec.version === undefined || rec.version === null || rec.version === ""
        ? null
        : assertSafeIdentifier(rec.version, "recorder_version");
    const retentionDays = parseOptionalNullableNonNegInt(rec.retentionDays, "retention_days", 365);
    const startupVerified = parseOptionalNullableBool(rec.startupVerified, "recorder_startup_verified");

    if (typeof item.capacity !== "object" || item.capacity === null || Array.isArray(item.capacity)) {
      throw new TrafficControlDomainError(400, "invalid_receipt_capacity");
    }
    const cap = item.capacity as Record<string, unknown>;
    const diskTotalMb = parseOptionalNullableNonNegInt(cap.diskTotalMb, "disk_total_mb", 100_000_000);
    const diskFreeMb = parseOptionalNullableNonNegInt(cap.diskFreeMb, "disk_free_mb", 100_000_000);
    const recorderUsedMb = parseOptionalNullableNonNegInt(cap.recorderUsedMb, "recorder_used_mb", 100_000);
    const recorderCapMb = parseOptionalNullableNonNegInt(cap.recorderCapMb, "recorder_cap_mb", 100_000);
    const minFreeMb = parseOptionalNullableNonNegInt(cap.minFreeMb, "min_free_mb", 1_000_000);

    let customerAggregate: StoredFleetReceiptEntry["customerAggregate"] = null;
    if (item.customerAggregate !== undefined && item.customerAggregate !== null) {
      if (typeof item.customerAggregate !== "object" || Array.isArray(item.customerAggregate)) {
        throw new TrafficControlDomainError(400, "invalid_customer_aggregate");
      }
      const ca = item.customerAggregate as Record<string, unknown>;
      if (Object.keys(ca).some((k) => k !== "customerCount" && k !== "aggregateUsed2xBytes")) {
        throw new TrafficControlDomainError(400, "invalid_customer_aggregate");
      }
      customerAggregate = {
        customerCount: parseOptionalNullableNonNegInt(ca.customerCount, "customer_count", 100_000),
        aggregateUsed2xBytes: parseOptionalNullableNonNegInt(
          ca.aggregateUsed2xBytes,
          "aggregate_used_2x_bytes",
          Number.MAX_SAFE_INTEGER,
        ),
      };
    }

    let liveProtectionState: FleetLiveProtectionState | null = null;
    if (item.liveProtectionState !== undefined && item.liveProtectionState !== null) {
      if (
        item.liveProtectionState !== "streaming" &&
        item.liveProtectionState !== "grace_protected" &&
        item.liveProtectionState !== "idle_confirmed" &&
        item.liveProtectionState !== "unknown"
      ) {
        throw new TrafficControlDomainError(400, "invalid_live_protection_state");
      }
      liveProtectionState = item.liveProtectionState;
    }

    const nextMgmt = mergeMgmtEvidence(prev?.managementEvidence, parsedMgmtEvidence);
    const prevSampleMs = prev?.sampledAt ? Date.parse(prev.sampledAt) : Number.NEGATIVE_INFINITY;
    if (!prev || Date.parse(sampledAt) >= prevSampleMs) {
      const keepPriorVerifiedRecorder =
        rec.state === "unknown" &&
        parsedMgmtEvidence?.existingRecorderUnchanged === true &&
        prev !== undefined &&
        prev.sampledAt !== null &&
        prev.recorder.state !== "unknown";
      merged[normalizedKey] = {
        roleId,
        sampledAt: keepPriorVerifiedRecorder ? prev!.sampledAt : sampledAt,
        source: keepPriorVerifiedRecorder ? prev!.source : source,
        provenance: keepPriorVerifiedRecorder ? (prev!.provenance ?? null) : provenance,
        recorder: keepPriorVerifiedRecorder
          ? prev!.recorder
          : {
              state: rec.state,
              version: recorderVersion,
              retentionDays,
              startupVerified,
            },
        capacity: {
          diskTotalMb,
          diskFreeMb,
          recorderUsedMb,
          recorderCapMb,
          minFreeMb,
        },
        customerAggregate,
        liveProtectionState,
        managementEvidence: nextMgmt,
      };
    } else if (parsedMgmtEvidence !== null) {
      merged[normalizedKey] = {
        ...prev,
        managementEvidence: nextMgmt,
      };
    }
  }

  const nowIso = (now ? now() : new Date()).toISOString();
  const nextState: StoredFleetReceiptState = {
    format: "nsp-fleet-passive-receipts-v1",
    updatedAt: nowIso,
    byRoleId: merged,
  };
  assertFleetPayloadSanitized(nextState);

  const tx = database.transaction(() => {
    database
      .prepare(
        `INSERT INTO traffic_control_events (account_id, node_id, event_type, actor_admin_id, summary, details_json, created_at)
         VALUES (NULL, NULL, ?, ?, ?, ?, ?)`,
      )
      .run(
        FIELD_FLEET_RECEIPT_STATE_EVENT,
        adminUserId,
        `Passive fleet receipt state (${Object.keys(merged).length} role(s))`,
        JSON.stringify(nextState),
        nowIso,
      );
    database
      .prepare(
        `INSERT INTO traffic_control_events (account_id, node_id, event_type, actor_admin_id, summary, details_json, created_at)
         VALUES (NULL, NULL, ?, ?, ?, ?, ?)`,
      )
      .run(
        FIELD_FLEET_RECEIPT_AUDIT_EVENT,
        adminUserId,
        `Ingested ${ingestedCount} passive black-box / capacity receipt(s) (no reinstall, no live poll)`,
        JSON.stringify({
          ingestedCount,
          trackedRoleCount: Object.keys(merged).length,
        }),
        nowIso,
      );
  });
  tx();

  return { ingestedCount, updatedAt: nowIso };
}

function evaluateSanitizedJumpPolicyForRole(
  role: StoredSanitizedFleetInventory["residentials"][number],
  jumpAuthority: StoredSanitizedFleetInventory["jumpAuthority"],
  privateInventory: TrustedResidentialInventoryConfig | undefined,
  nowDate: Date,
): FleetRoleManagementJumpView {
  const nowMs = nowDate.getTime();
  if (isAuthoritativeTaiwanRegion(role.authoritativeRegion)) {
    return {
      policyMode: "direct_taiwan",
      status: "direct_taiwan",
      selectedJumpRole: null,
      jumpId: null,
      jumpLabel: null,
      transportMode: null,
      whitelistSourceId: null,
      whitelistEntryId: null,
      noDirectFallback: false,
      destinationRoutesUntouched: true,
      reasonCode: null,
    };
  }

  // If private trusted inventory is mounted and binds this residential host, evaluate via core authority first.
  if (privateInventory && role.inventoryHostId !== null) {
    const privateHost = privateInventory.hosts.find((h) => h.hostId === role.inventoryHostId);
    if (privateHost) {
      try {
        const access = resolveResidentialManagementAccess(privateHost, {
          forExecution: false,
          approvedManagementJump: privateInventory.approvedManagementJump,
          backupApprovedManagementJump: privateInventory.backupApprovedManagementJump,
          allowLocalLoopback: privateInventory.allowLocalLoopback === true,
          now: nowDate,
          maxJumpVerificationAgeMs: privateInventory.maxJumpVerificationAgeMs,
        });
        return {
          policyMode: "jump_required",
          status:
            access.selectedJumpRole === "backup"
              ? "backup_jump_verified"
              : "primary_jump_verified",
          selectedJumpRole: access.selectedJumpRole,
          jumpId: access.pinnedJump?.jumpId ?? null,
          jumpLabel: access.pinnedJump?.label ?? null,
          transportMode: access.pinnedJump?.transportMode ?? null,
          whitelistSourceId: access.whitelistProof?.whitelistSourceId ?? null,
          whitelistEntryId: access.whitelistProof?.whitelistEntryId ?? null,
          noDirectFallback: true,
          destinationRoutesUntouched: true,
          reasonCode: null,
        };
      } catch (err) {
        return {
          policyMode: "jump_required",
          status: "blocked",
          selectedJumpRole: null,
          jumpId: null,
          jumpLabel: null,
          transportMode: null,
          whitelistSourceId: null,
          whitelistEntryId: null,
          noDirectFallback: true,
          destinationRoutesUntouched: true,
          reasonCode:
            err instanceof TrafficControlDomainError
              ? err.code
              : "residential_management_jump_required",
        };
      }
    }
  }

  // Otherwise evaluate sanitized top-level primary/backup jump authority + per-role whitelist fingerprints.
  const maxAgeMs = jumpAuthority?.maxVerificationAgeMs ?? DEFAULT_FLEET_JUMP_FRESHNESS_MS;
  const primaryJump = jumpAuthority?.primaryJump ?? null;
  const backupJump = jumpAuthority?.backupJump ?? null;

  const evalSanitized = (
    jump: SanitizedJumpDescriptor | null,
    wl: SanitizedWhitelistProof | null,
    selectedRole: SelectedManagementJumpRole,
  ):
    | { readonly ok: true; readonly view: FleetRoleManagementJumpView }
    | { readonly ok: false; readonly code: string } => {
    if (!jump) return { ok: false, code: "residential_management_jump_required" };
    const verifiedAtMs = Date.parse(jump.verifiedAt);
    if (
      !Number.isFinite(verifiedAtMs) ||
      verifiedAtMs > nowMs + 60_000 ||
      nowMs - verifiedAtMs > maxAgeMs
    ) {
      return { ok: false, code: "residential_management_jump_unverified" };
    }
    if (!jump.jumpReachable) {
      return { ok: false, code: "residential_management_jump_unreachable" };
    }
    if (!wl) {
      return { ok: false, code: "residential_management_whitelist_unverified" };
    }
    if (wl.jumpId !== jump.jumpId) {
      return { ok: false, code: "residential_management_jump_unapproved_target" };
    }
    if (!wl.whitelistSourceVerified) {
      return { ok: false, code: "residential_management_whitelist_source_unverified" };
    }
    const wlAtMs = Date.parse(wl.whitelistVerifiedAt);
    if (
      !wl.whitelistApproved ||
      wl.whitelistedEgressSha256 !== jump.egressSha256 ||
      !Number.isFinite(wlAtMs) ||
      wlAtMs > nowMs + 60_000 ||
      nowMs - wlAtMs > maxAgeMs
    ) {
      return { ok: false, code: "residential_management_whitelist_unverified" };
    }
    return {
      ok: true,
      view: {
        policyMode: "jump_required",
        status: selectedRole === "backup" ? "backup_jump_verified" : "primary_jump_verified",
        selectedJumpRole: selectedRole,
        jumpId: jump.jumpId,
        jumpLabel: jump.label,
        transportMode: jump.transportMode,
        whitelistSourceId: wl.whitelistSourceId,
        whitelistEntryId: wl.whitelistEntryId,
        noDirectFallback: true,
        destinationRoutesUntouched: true,
        reasonCode: null,
      },
    };
  };

  const primaryEval = evalSanitized(primaryJump, role.primaryWhitelist, "primary");
  if (primaryEval.ok) return primaryEval.view;

  // Fail over to approved backup jump ONLY when primary is unreachable (never on tampered target, never direct fallback).
  if (primaryEval.code === "residential_management_jump_unreachable" && backupJump !== null) {
    const backupEval = evalSanitized(backupJump, role.backupWhitelist, "backup");
    if (backupEval.ok) return backupEval.view;
    return {
      policyMode: "jump_required",
      status: "blocked",
      selectedJumpRole: null,
      jumpId: null,
      jumpLabel: null,
      transportMode: null,
      whitelistSourceId: null,
      whitelistEntryId: null,
      noDirectFallback: true,
      destinationRoutesUntouched: true,
      reasonCode: backupEval.code,
    };
  }

  return {
    policyMode: "jump_required",
    status: "blocked",
    selectedJumpRole: null,
    jumpId: null,
    jumpLabel: null,
    transportMode: null,
    whitelistSourceId: null,
    whitelistEntryId: null,
    noDirectFallback: true,
    destinationRoutesUntouched: true,
    reasonCode: primaryEval.code,
  };
}

function evaluateCapacityFromReceipt(
  receipt: StoredFleetReceiptEntry | undefined,
  isFresh: boolean,
): FleetRoleCapacityView {
  if (!receipt || !isFresh) {
    return {
      status: "unknown",
      diskTotalMb: null,
      diskFreeMb: null,
      recorderUsedMb: null,
      recorderCapMb: null,
      minFreeMb: null,
    };
  }
  const { diskTotalMb, diskFreeMb, recorderUsedMb, recorderCapMb, minFreeMb } = receipt.capacity;
  if (diskTotalMb === null || diskFreeMb === null) {
    return {
      status: "unknown",
      diskTotalMb,
      diskFreeMb,
      recorderUsedMb,
      recorderCapMb,
      minFreeMb,
    };
  }
  const effectiveMinFree = minFreeMb ?? 256;
  const lowDisk = diskFreeMb < effectiveMinFree;
  const lowRecorderCap =
    recorderCapMb !== null &&
    recorderCapMb > 0 &&
    recorderUsedMb !== null &&
    recorderUsedMb >= Math.floor(recorderCapMb * 0.9);
  return {
    status: lowDisk || lowRecorderCap ? "low_headroom" : "ok",
    diskTotalMb,
    diskFreeMb,
    recorderUsedMb,
    recorderCapMb,
    minFreeMb,
  };
}

/**
 * Builds the passive, sanitized fleet inventory & black-box readback view.
 * NEVER opens management sessions, NEVER triggers live polls, NEVER triggers
 * black-box reinstall, NEVER exposes raw IP addresses or customer PII, and
 * strictly reports UNKNOWN whenever sampling/evidence is missing or stale.
 */
export function buildSanitizedFleetOverview(
  database: DatabaseConnection,
  options?: {
    readonly now?: () => Date;
    readonly managedResidentialInventory?: TrustedResidentialInventoryConfig;
  },
): SanitizedFleetOverview {
  const nowDate = options?.now ? options.now() : new Date();
  const nowMs = nowDate.getTime();
  const inventory = readStoredFleetInventory(database);
  const receipts = readStoredFleetReceipts(database);
  const receiptFreshnessMs = inventory?.receiptFreshnessMs ?? DEFAULT_FLEET_RECEIPT_FRESHNESS_MS;

  if (!inventory) {
    const empty: SanitizedFleetOverview = {
      inventoryVersion: null,
      importedAt: null,
      passiveReadOnly: true,
      noReinstallTriggered: true,
      noRemoteSessionOpened: true,
      receiptFreshnessMs,
      jumpAuthoritySummary: {
        primaryJumpId: options?.managedResidentialInventory?.approvedManagementJump?.jumpId ?? null,
        primaryJumpLabel: options?.managedResidentialInventory?.approvedManagementJump?.label ?? null,
        primaryReachable:
          options?.managedResidentialInventory?.approvedManagementJump?.jumpReachable ?? null,
        backupJumpId:
          options?.managedResidentialInventory?.backupApprovedManagementJump?.jumpId ?? null,
        backupJumpLabel:
          options?.managedResidentialInventory?.backupApprovedManagementJump?.label ?? null,
        backupReachable:
          options?.managedResidentialInventory?.backupApprovedManagementJump?.jumpReachable ?? null,
        noDirectFallbackForNonTwAndUnknown: true,
      },
      counts: {
        relayCount: 0,
        residentialCount: 0,
        totalRoles: 0,
        preinstalledBlackBoxCount: 0,
        sharedAddressEndpointCount: 0,
        unknownTelemetryCount: 0,
        lowHeadroomCount: 0,
        jumpBlockedCount: 0,
        backupJumpActiveCount: 0,
      },
      relays: [],
      residentials: [],
    };
    return empty;
  }

  // Group roles by opaque endpointGroupId so same-IP multi-endpoint roles are visibly distinguished without exposing IPs.
  const roleIdsByEndpointGroup = new Map<string, string[]>();
  for (const r of inventory.relays) {
    const arr = roleIdsByEndpointGroup.get(r.endpointGroupId) ?? [];
    arr.push(r.roleId);
    roleIdsByEndpointGroup.set(r.endpointGroupId, arr);
  }
  for (const e of inventory.residentials) {
    const arr = roleIdsByEndpointGroup.get(e.endpointGroupId) ?? [];
    arr.push(e.roleId);
    roleIdsByEndpointGroup.set(e.endpointGroupId, arr);
  }

  // Passive local DB lookup for linked relay nodes (strictly local SQLite read, zero network).
  const nodeRows = database
    .prepare(
      `SELECT id, code, last_synced_at, last_sync_status, billing_multiplier
       FROM xui_nodes`,
    )
    .all() as Array<{
    readonly id: number;
    readonly code: string;
    readonly last_synced_at: string | null;
    readonly last_sync_status: string;
    readonly billing_multiplier: number;
  }>;
  const nodeByCodeLower = new Map(nodeRows.map((n) => [n.code.toLowerCase(), n]));

  const bindingAggByNodeId = new Map<
    number,
    { readonly accountCount: number; readonly used2xBytes: number }
  >();
  const bindingAggRows = database
    .prepare(
      `SELECT b.node_id,
              COUNT(DISTINCT b.account_id) AS acct_cnt,
              COALESCE(SUM((b.last_raw_up + b.last_raw_down) * n.billing_multiplier), 0) AS used_2x
       FROM traffic_account_bindings b
       JOIN xui_nodes n ON n.id = b.node_id
       GROUP BY b.node_id`,
    )
    .all() as Array<{
    readonly node_id: number;
    readonly acct_cnt: number;
    readonly used_2x: number;
  }>;
  for (const row of bindingAggRows) {
    bindingAggByNodeId.set(row.node_id, {
      accountCount: Number(row.acct_cnt),
      used2xBytes: Number(row.used_2x),
    });
  }

  // Passive local DB lookup for linked residential hosts (aggregate only — zero PII/IPs).
  const resHostRows = database
    .prepare(
      `SELECT h.id, h.host_key,
              MAX(e.last_probed_at) AS last_probed_at,
              COUNT(DISTINCT b.account_id) AS acct_cnt,
              COALESCE(SUM((b.last_raw_up + b.last_raw_down) * n.billing_multiplier), 0) AS used_2x,
              MAX(CASE WHEN b.current_up_kbps >= 300 THEN 1 ELSE 0 END) AS has_stream,
              MAX(CASE WHEN ta.is_live_protected = 1 AND ta.last_live_activity_at IS NOT NULL THEN 1 ELSE 0 END) AS has_live_prot
       FROM residential_exit_hosts h
       LEFT JOIN residential_exits e ON e.host_id = h.id
       LEFT JOIN traffic_account_bindings b ON lower(COALESCE(b.exit_group_key, '')) = lower(e.exit_key)
       LEFT JOIN xui_nodes n ON n.id = b.node_id
       LEFT JOIN traffic_accounts ta ON ta.id = b.account_id
       GROUP BY h.id, h.host_key`,
    )
    .all() as Array<{
    readonly id: number;
    readonly host_key: string;
    readonly last_probed_at: string | null;
    readonly acct_cnt: number;
    readonly used_2x: number;
    readonly has_stream: number;
    readonly has_live_prot: number;
  }>;
  const resHostByKeyLower = new Map(resHostRows.map((h) => [h.host_key.toLowerCase(), h]));

  const isFreshTimestamp = (iso: string | null | undefined): boolean => {
    if (!iso) return false;
    const ms = Date.parse(iso);
    return Number.isFinite(ms) && ms <= nowMs + 60_000 && nowMs - ms <= receiptFreshnessMs;
  };

  const buildHistoricalRecorderEvidence = (
    receipt: StoredFleetReceiptEntry | undefined,
    receiptFresh: boolean,
  ): FleetHistoricalRecorderEvidenceView | null => {
    if (!receipt || receiptFresh || !receipt.sampledAt) {
      return null;
    }
    const explicitProvenance =
      typeof receipt.provenance === "string" && receipt.provenance.trim().length > 0
        ? receipt.provenance.trim()
        : null;
    // Expose genuine aged preservation observations (e.g. RECORDER_PROTECTED with
    // unobserved runtime state === "unknown") ONLY when backed by explicit provenance
    // and a real historical timestamp; keep management-only and bare unknown entries null.
    if (receipt.recorder.state === "unknown" && explicitProvenance === null) {
      return null;
    }
    const sampledMs = Date.parse(receipt.sampledAt);
    if (!Number.isFinite(sampledMs) || sampledMs > nowMs + 60_000) {
      return null;
    }
    return {
      historicalOnly: true,
      expired: true,
      recorderState: receipt.recorder.state,
      recorderVersion: receipt.recorder.version,
      retentionDays: receipt.recorder.retentionDays,
      startupVerified:
        typeof receipt.recorder.startupVerified === "boolean"
          ? receipt.recorder.startupVerified
          : null,
      checkedAt: receipt.sampledAt,
      provenance: explicitProvenance ?? receipt.source,
    };
  };

  const buildHistoricalManagementEvidence = (
    receipt: StoredFleetReceiptEntry | undefined,
  ): FleetHistoricalManagementEvidenceView | null => {
    const me = receipt?.managementEvidence;
    if (!me) return null;
    const checkedMs = Date.parse(me.checkedAt);
    if (!Number.isFinite(checkedMs) || checkedMs > nowMs + 60_000) {
      return null;
    }
    return {
      historicalOnly: true,
      status: me.status,
      checkedAt: me.checkedAt,
      provenance: me.provenance,
      primaryJumpKeyVerified: me.primaryJumpKeyVerified,
      backupJumpKeyVerified: me.backupJumpKeyVerified,
      persisted: me.persisted,
      existingRecorderUnchanged: me.existingRecorderUnchanged,
    };
  };

  let unknownTelemetryCount = 0;
  let lowHeadroomCount = 0;
  let jumpBlockedCount = 0;
  let backupJumpActiveCount = 0;
  let sharedAddressEndpointCount = 0;
  let preinstalledBlackBoxCount = 0;

  const relays: FleetRelayRoleView[] = inventory.relays.map((r) => {
    const groupRoles = roleIdsByEndpointGroup.get(r.endpointGroupId) ?? [r.roleId];
    const sharedAddressGroup = groupRoles.length > 1;
    if (sharedAddressGroup) sharedAddressEndpointCount += 1;
    if (r.blackBoxInstalled) preinstalledBlackBoxCount += 1;

    const receipt = receipts?.byRoleId[r.roleId.toUpperCase()];
    const receiptFresh = isFreshTimestamp(receipt?.sampledAt);

    const recorderState: FleetRecorderState = receiptFresh ? receipt!.recorder.state : "unknown";
    const historicalRecorderEvidence = buildHistoricalRecorderEvidence(receipt, receiptFresh);
    const capacity = evaluateCapacityFromReceipt(receipt, receiptFresh);
    if (capacity.status === "low_headroom") lowHeadroomCount += 1;

    // Customer aggregate & live protection: fresh passive receipt OR fresh linked local DB sync.
    // Missing or stale evidence ALWAYS yields UNKNOWN — never guess 0 or idle!
    const linkedNode = r.nodeCode ? nodeByCodeLower.get(r.nodeCode.toLowerCase()) : undefined;
    const linkedNodeFresh =
      linkedNode !== undefined &&
      linkedNode.last_sync_status === "ok" &&
      isFreshTimestamp(linkedNode.last_synced_at);

    let customerAggregate: FleetRoleCustomerAggregateView = {
      status: "unknown",
      customerCount: null,
      aggregateUsed2xBytes: null,
      source: "unknown",
      sampledAt: null,
    };
    if (
      receiptFresh &&
      receipt?.customerAggregate &&
      receipt.customerAggregate.customerCount !== null &&
      receipt.customerAggregate.aggregateUsed2xBytes !== null
    ) {
      customerAggregate = {
        status: "known",
        customerCount: receipt.customerAggregate.customerCount,
        aggregateUsed2xBytes: receipt.customerAggregate.aggregateUsed2xBytes,
        source: "passive_receipt",
        sampledAt: receipt.sampledAt,
      };
    } else if (linkedNodeFresh && linkedNode) {
      const agg = bindingAggByNodeId.get(linkedNode.id);
      customerAggregate = {
        status: "known",
        customerCount: agg?.accountCount ?? 0,
        aggregateUsed2xBytes: agg?.used2xBytes ?? 0,
        source: "local_db_fresh",
        sampledAt: linkedNode.last_synced_at,
      };
    }

    let liveProtectionState: FleetLiveProtectionState = "unknown";
    if (receiptFresh && receipt?.liveProtectionState) {
      liveProtectionState = receipt.liveProtectionState;
    } else if (linkedNode && getNodeRoutingEvidence(database, linkedNode.id, nowMs) === "ready") {
      const stream = evaluateNodeStreamActivity(database, linkedNode.id, nowMs);
      liveProtectionState = stream.hasStreamingTraffic
        ? "streaming"
        : stream.hasGraceProtection
          ? "grace_protected"
          : "idle_confirmed";
    } else if (linkedNodeFresh && linkedNode) {
      const stream = evaluateNodeStreamActivity(database, linkedNode.id, nowMs);
      liveProtectionState = stream.hasStreamingTraffic
        ? "streaming"
        : stream.hasGraceProtection
          ? "grace_protected"
          : "idle_confirmed";
    }

    if (
      recorderState === "unknown" ||
      capacity.status === "unknown" ||
      customerAggregate.status === "unknown" ||
      liveProtectionState === "unknown"
    ) {
      unknownTelemetryCount += 1;
    }

    return {
      roleId: r.roleId,
      roleKind: "relay",
      label: r.label,
      region: r.region,
      nodeCode: r.nodeCode,
      endpointGroupId: r.endpointGroupId,
      managementEndpointId: r.managementEndpointId,
      managementPortLabel: r.managementPortLabel,
      sharedAddressGroup,
      sharedAddressPeerCount: groupRoles.length,
      sharedAddressRoleIds: groupRoles.filter((id) => id !== r.roleId),
      blackBoxInstallation: r.blackBoxInstalled ? "preinstalled_external" : "unrecorded",
      recorderState,
      recorderVersion: receiptFresh ? receipt!.recorder.version : null,
      recorderSampledAt: receipt?.sampledAt ?? null,
      telemetryFresh: receiptFresh,
      historicalRecorderEvidence,
      capacity,
      customerAggregate,
      liveProtectionState,
    };
  });

  const residentials: FleetResidentialRoleView[] = inventory.residentials.map((e) => {
    const groupRoles = roleIdsByEndpointGroup.get(e.endpointGroupId) ?? [e.roleId];
    const sharedAddressGroup = groupRoles.length > 1;
    if (sharedAddressGroup) sharedAddressEndpointCount += 1;
    if (e.blackBoxInstalled) preinstalledBlackBoxCount += 1;

    const receipt = receipts?.byRoleId[e.roleId.toUpperCase()];
    const receiptFresh = isFreshTimestamp(receipt?.sampledAt);

    const recorderState: FleetRecorderState = receiptFresh ? receipt!.recorder.state : "unknown";
    const historicalRecorderEvidence = buildHistoricalRecorderEvidence(receipt, receiptFresh);
    const historicalManagementEvidence = buildHistoricalManagementEvidence(receipt);
    const capacity = evaluateCapacityFromReceipt(receipt, receiptFresh);
    if (capacity.status === "low_headroom") lowHeadroomCount += 1;

    const managementJump = evaluateSanitizedJumpPolicyForRole(
      e,
      inventory.jumpAuthority,
      options?.managedResidentialInventory,
      nowDate,
    );
    if (managementJump.status === "blocked") jumpBlockedCount += 1;
    if (managementJump.status === "backup_jump_verified") backupJumpActiveCount += 1;

    const linkedHost = e.hostKey ? resHostByKeyLower.get(e.hostKey.toLowerCase()) : undefined;
    const linkedHostFresh = linkedHost !== undefined && isFreshTimestamp(linkedHost.last_probed_at);

    let customerAggregate: FleetRoleCustomerAggregateView = {
      status: "unknown",
      customerCount: null,
      aggregateUsed2xBytes: null,
      source: "unknown",
      sampledAt: null,
    };
    if (
      receiptFresh &&
      receipt?.customerAggregate &&
      receipt.customerAggregate.customerCount !== null &&
      receipt.customerAggregate.aggregateUsed2xBytes !== null
    ) {
      customerAggregate = {
        status: "known",
        customerCount: receipt.customerAggregate.customerCount,
        aggregateUsed2xBytes: receipt.customerAggregate.aggregateUsed2xBytes,
        source: "passive_receipt",
        sampledAt: receipt.sampledAt,
      };
    } else if (linkedHostFresh && linkedHost) {
      customerAggregate = {
        status: "known",
        customerCount: Number(linkedHost.acct_cnt),
        aggregateUsed2xBytes: Number(linkedHost.used_2x),
        source: "local_db_fresh",
        sampledAt: linkedHost.last_probed_at,
      };
    }

    let liveProtectionState: FleetLiveProtectionState = "unknown";
    if (receiptFresh && receipt?.liveProtectionState) {
      liveProtectionState = receipt.liveProtectionState;
    } else if (linkedHostFresh && linkedHost) {
      liveProtectionState =
        linkedHost.has_stream === 1
          ? "streaming"
          : linkedHost.has_live_prot === 1
            ? "grace_protected"
            : "idle_confirmed";
    }

    if (
      recorderState === "unknown" ||
      capacity.status === "unknown" ||
      customerAggregate.status === "unknown" ||
      liveProtectionState === "unknown"
    ) {
      unknownTelemetryCount += 1;
    }

    return {
      roleId: e.roleId,
      roleKind: "residential",
      label: e.label,
      authoritativeRegion: e.authoritativeRegion,
      hostKey: e.hostKey,
      endpointGroupId: e.endpointGroupId,
      managementEndpointId: e.managementEndpointId,
      managementPortLabel: e.managementPortLabel,
      sharedAddressGroup,
      sharedAddressPeerCount: groupRoles.length,
      sharedAddressRoleIds: groupRoles.filter((id) => id !== e.roleId),
      blackBoxInstallation: e.blackBoxInstalled ? "preinstalled_external" : "unrecorded",
      recorderState,
      recorderVersion: receiptFresh ? receipt!.recorder.version : null,
      recorderSampledAt: receipt?.sampledAt ?? null,
      telemetryFresh: receiptFresh,
      historicalRecorderEvidence,
      historicalManagementEvidence,
      capacity,
      customerAggregate,
      liveProtectionState,
      managementJump,
    };
  });

  const primarySummary =
    options?.managedResidentialInventory?.approvedManagementJump ??
    inventory.jumpAuthority?.primaryJump ??
    null;
  const backupSummary =
    options?.managedResidentialInventory?.backupApprovedManagementJump ??
    inventory.jumpAuthority?.backupJump ??
    null;

  const overview: SanitizedFleetOverview = {
    inventoryVersion: inventory.inventoryVersion,
    importedAt: inventory.importedAt,
    passiveReadOnly: true,
    noReinstallTriggered: true,
    noRemoteSessionOpened: true,
    receiptFreshnessMs,
    jumpAuthoritySummary: {
      primaryJumpId: primarySummary?.jumpId ?? null,
      primaryJumpLabel: primarySummary?.label ?? null,
      primaryReachable: primarySummary?.jumpReachable ?? null,
      backupJumpId: backupSummary?.jumpId ?? null,
      backupJumpLabel: backupSummary?.label ?? null,
      backupReachable: backupSummary?.jumpReachable ?? null,
      noDirectFallbackForNonTwAndUnknown: true,
    },
    counts: {
      relayCount: relays.length,
      residentialCount: residentials.length,
      totalRoles: relays.length + residentials.length,
      preinstalledBlackBoxCount,
      sharedAddressEndpointCount,
      unknownTelemetryCount,
      lowHeadroomCount,
      jumpBlockedCount,
      backupJumpActiveCount,
    },
    relays,
    residentials,
  };

  assertFleetPayloadSanitized(overview);
  return overview;
}
