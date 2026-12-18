import { createHash, randomBytes } from "node:crypto";
import {
  closeSync,
  constants,
  fchmodSync,
  fstatSync,
  fsyncSync,
  linkSync,
  lstatSync,
  openSync,
  readFileSync,
  realpathSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { isIP } from "node:net";
import { isAbsolute, join } from "node:path";
import type { DatabaseConnection } from "../db.js";
import { readBoundRouterPlan } from "./router-device-activation.js";
import { readRouterDelivery } from "./router-onboarding-state.js";
import {
  canonicalRouterIp,
  routerBindingPlan,
  type RouterPeerRole,
} from "./router-slot-leases.js";
import { ROUTER_DAILY_PATHS, ROUTER_LIVE_PATHS } from "./router-topology.js";
import { TrafficControlDomainError } from "./traffic-service.js";

export const ROUTER_CLONE_DELTA_KIND = "router-clone-delta-v1" as const;
export const ROUTER_CLONE_DELTA_SCHEMA_VERSION = 1 as const;
export const XR30_MISSING_MASTER_INPUT = "sanitized_xr30_master_image_or_runtime_template" as const;
export const XR30_OWNED_DELTA_FILENAME = "nsp-order-delta.json" as const;

export type RouterCloneMasterKind =
  | "xr30_system_image"
  | "xr30_runtime_directory_template";

export interface RouterCloneMasterRef {
  readonly kind: RouterCloneMasterKind;
  readonly masterId: string;
  readonly sha256: string;
  readonly compatibilityModel: "XR30";
  readonly openwrtVersion: string;
  readonly sanitizedProvenanceVerified: true;
  readonly provenanceRef: string;
  readonly verifiedAt: string;
  readonly baseImageContainsCustomerData: false;
  readonly baseImageContainsPrivateKeys: false;
}

export type RouterCloneInstallReadinessStatus =
  | "master_image_missing"
  | "master_image_invalid"
  | "awaiting_device_trust"
  | "ready_for_overlay";

export interface RouterCloneInstallSummary {
  readonly status: RouterCloneInstallReadinessStatus;
  readonly actionAvailable: boolean;
  readonly missingInput: string | null;
  readonly masterKind: RouterCloneMasterKind | null;
  readonly masterSha256: string | null;
  readonly independentSixRequiredForPromotion: true;
}

export interface RouterCloneDeltaTransportInput {
  readonly relayTransports: {
    readonly R1: { readonly host: string; readonly port: number };
    readonly R2: { readonly host: string; readonly port: number };
  };
  readonly exitCarriers: {
    readonly E1: { readonly host: string; readonly port: number; readonly serverPublicKey: string };
    readonly E2: { readonly host: string; readonly port: number; readonly serverPublicKey: string };
  };
}

export interface RouterCloneDeltaLineRole {
  readonly purpose: "live" | "daily";
  readonly path: "R1E1" | "R2E1" | "R1E2" | "R2E2";
  readonly bindingId: number;
  readonly relayId: number;
  readonly exitId: number;
  readonly clientUuid: string;
  readonly relayHost: string;
  readonly relayPort: number;
  readonly carrierHost?: string;
  readonly carrierPort?: number;
}

export interface RouterCloneDeltaWgRole {
  readonly role: RouterPeerRole;
  readonly cidr: string;
  readonly serverAddress: string;
  readonly clientAddress: string;
  readonly devicePublicKey: string;
  readonly exitServerPublicKey: string;
}

export interface RouterCloneDeltaOverlay {
  readonly kind: typeof ROUTER_CLONE_DELTA_KIND;
  readonly schemaVersion: typeof ROUTER_CLONE_DELTA_SCHEMA_VERSION;
  readonly model: "XR30";
  readonly master: {
    readonly kind: RouterCloneMasterKind;
    readonly masterId: string;
    readonly sha256: string;
    readonly openwrtVersion: string;
    readonly provenanceRef: string;
  };
  readonly scope: {
    readonly accountId: number;
    readonly deliveryId: string;
    readonly deviceId: string;
    readonly generation: number;
    readonly configurationVersion: string;
    readonly fixedGroupId: string;
    readonly hardwareCredentialSha256: string;
    readonly pairedKeyProofDigest: string;
  };
  readonly devicePrivateKeysIncluded: false;
  readonly freshDeviceIdentityOnDevice: true;
  readonly rawCustomerPayloadCopied: false;
  readonly independentSixRequiredForPromotion: true;
  readonly lines: readonly RouterCloneDeltaLineRole[];
  readonly wireguardRoles: readonly RouterCloneDeltaWgRole[];
  readonly preparedAt: string;
  readonly overlaySha256: string;
}

export interface RouterCloneDeltaApplyResult {
  readonly status: "applied" | "idempotent_noop" | "rejected";
  readonly applied: boolean;
  readonly promoted: false;
  readonly overlaySha256: string | null;
  readonly deltaFilePath?: string;
  readonly failureCode?: string;
}

const HEX_64_RE = /^[a-f0-9]{64}$/;
const UUID_RE = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
const SAFE_ID_RE = /^[a-z0-9][a-z0-9._:/-]{1,95}$/i;
const SAFE_HOSTNAME_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const SAFE_WG_KEY_RE = /^[A-Za-z0-9+/]{43}=$/;
const SHELL_META_RE = /[;&|`$<>\\\r\n]/;

// Reject any attempt to pass blueprint snippets or disposable lab kits as a clean master image.
const DISALLOWED_MASTER_PROVENANCE_RE =
  /router-blueprint|blueprint-bodies|five-template|field-kit|xr30-fresh|mock-master|synthetic-firmware/i;

const FORBIDDEN_OVERLAY_PATTERNS: readonly { readonly code: string; readonly re: RegExp }[] = [
  { code: "router_clone_private_key_forbidden", re: /PrivateKey\s*=|"privateKey"|"devicePrivateKey"|BEGIN [A-Z ]*PRIVATE KEY/i },
  { code: "router_clone_customer_payload_forbidden", re: /"client_email"|"ownerEmail"|"rawToken"|"password"|"subscriptionUrl"|"subUrl"/i },
];

function sha256Hex(value: string | Buffer): string {
  return createHash("sha256").update(value).digest("hex");
}

function reject(code: string, status: 400 | 403 | 404 | 409 = 409): never {
  throw new TrafficControlDomainError(status, code);
}

function validateHostOrIp(raw: unknown, code: string): string {
  if (typeof raw !== "string") reject(code, 400);
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 253 || SHELL_META_RE.test(trimmed)) reject(code, 400);
  if (isIP(trimmed)) {
    const canon = canonicalRouterIp(trimmed);
    if (!canon) reject(code, 400);
    return canon;
  }
  if (!SAFE_HOSTNAME_RE.test(trimmed)) reject(code, 400);
  return trimmed.toLowerCase();
}

function validatePort(raw: unknown, code: string): number {
  if (typeof raw !== "number" || !Number.isSafeInteger(raw) || raw < 1 || raw > 65_535) {
    reject(code, 400);
  }
  return raw;
}

function validateWgPublicKey(raw: unknown, code: string): string {
  if (typeof raw !== "string" || !SAFE_WG_KEY_RE.test(raw)) reject(code, 400);
  const decoded = Buffer.from(raw, "base64");
  if (decoded.toString("base64") !== raw || decoded.length !== 32 || decoded.equals(Buffer.alloc(32))) {
    reject(code, 400);
  }
  return raw;
}

export function validateRouterCloneMasterRef(raw: unknown): RouterCloneMasterRef {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    reject("router_clone_master_invalid", 400);
  }
  const ref = raw as Partial<RouterCloneMasterRef>;
  if (ref.kind !== "xr30_system_image" && ref.kind !== "xr30_runtime_directory_template") {
    reject("router_clone_master_kind_unsupported", 400);
  }
  if (typeof ref.masterId !== "string" || !SAFE_ID_RE.test(ref.masterId) || DISALLOWED_MASTER_PROVENANCE_RE.test(ref.masterId)) {
    reject("router_clone_master_provenance_untrusted", 400);
  }
  if (typeof ref.sha256 !== "string" || !HEX_64_RE.test(ref.sha256)) {
    reject("router_clone_master_digest_invalid", 400);
  }
  if (ref.compatibilityModel !== "XR30") {
    reject("router_clone_master_model_incompatible", 409);
  }
  if (typeof ref.openwrtVersion !== "string" || !SAFE_ID_RE.test(ref.openwrtVersion)) {
    reject("router_clone_master_invalid", 400);
  }
  if (ref.sanitizedProvenanceVerified !== true) {
    reject("router_clone_master_provenance_unverified", 409);
  }
  if (
    typeof ref.provenanceRef !== "string" ||
    !SAFE_ID_RE.test(ref.provenanceRef) ||
    DISALLOWED_MASTER_PROVENANCE_RE.test(ref.provenanceRef)
  ) {
    reject("router_clone_master_provenance_untrusted", 400);
  }
  if (typeof ref.verifiedAt !== "string" || !Number.isFinite(Date.parse(ref.verifiedAt))) {
    reject("router_clone_master_invalid", 400);
  }
  if (ref.baseImageContainsCustomerData !== false || ref.baseImageContainsPrivateKeys !== false) {
    reject("router_clone_master_unsanitized", 409);
  }
  return Object.freeze({
    kind: ref.kind,
    masterId: ref.masterId,
    sha256: ref.sha256,
    compatibilityModel: "XR30",
    openwrtVersion: ref.openwrtVersion,
    sanitizedProvenanceVerified: true,
    provenanceRef: ref.provenanceRef,
    verifiedAt: ref.verifiedAt,
    baseImageContainsCustomerData: false,
    baseImageContainsPrivateKeys: false,
  });
}

export function evaluateRouterCloneInstallReadiness(
  db: DatabaseConnection,
  accountId: number,
  masterRef?: unknown,
  now: Date = new Date(),
): RouterCloneInstallSummary {
  if (masterRef === undefined || masterRef === null) {
    return Object.freeze({
      status: "master_image_missing",
      actionAvailable: false,
      missingInput: XR30_MISSING_MASTER_INPUT,
      masterKind: null,
      masterSha256: null,
      independentSixRequiredForPromotion: true,
    });
  }

  let validatedMaster: RouterCloneMasterRef;
  try {
    validatedMaster = validateRouterCloneMasterRef(masterRef);
  } catch (error) {
    const code = error instanceof TrafficControlDomainError ? error.code : "router_clone_master_invalid";
    return Object.freeze({
      status: "master_image_invalid",
      actionAvailable: false,
      missingInput: code,
      masterKind: null,
      masterSha256: null,
      independentSixRequiredForPromotion: true,
    });
  }

  const delivery = readRouterDelivery(db, accountId)?.state;
  const device = delivery?.device;
  const bound = delivery ? readBoundRouterPlan(db, accountId, now.getTime()) : null;
  const leasePlan = bound ? routerBindingPlan(bound.lease) : null;

  const deviceTrusted = Boolean(
    delivery &&
      device &&
      device.claimedAt &&
      device.preflightReportedAt &&
      device.pairedKeys &&
      device.pairedKeysVerifiedAt &&
      device.pairedKeyProofDigest &&
      bound &&
      bound.lease.state === "ready" &&
      bound.lease.generation === delivery.generation &&
      bound.plan.deliveryId === delivery.deliveryId &&
      bound.plan.configurationVersion === delivery.configurationVersion &&
      leasePlan?.fixedGroupId &&
      leasePlan.peers.length === 3,
  );

  if (!deviceTrusted) {
    return Object.freeze({
      status: "awaiting_device_trust",
      actionAvailable: false,
      missingInput: "verified_device_claim_and_3wg_pop",
      masterKind: validatedMaster.kind,
      masterSha256: validatedMaster.sha256,
      independentSixRequiredForPromotion: true,
    });
  }

  return Object.freeze({
    status: "ready_for_overlay",
    actionAvailable: true,
    missingInput: null,
    masterKind: validatedMaster.kind,
    masterSha256: validatedMaster.sha256,
    independentSixRequiredForPromotion: true,
  });
}

export function computeCloneDeltaDigest(
  body: Omit<RouterCloneDeltaOverlay, "overlaySha256">,
): string {
  return sha256Hex(JSON.stringify(body));
}

export function prepareRouterCloneDeltaOverlay(
  db: DatabaseConnection,
  accountId: number,
  masterRef: unknown,
  transport: RouterCloneDeltaTransportInput,
  now: Date = new Date(),
): RouterCloneDeltaOverlay {
  if (masterRef === undefined || masterRef === null) {
    reject("router_clone_master_missing", 409);
  }
  const master = validateRouterCloneMasterRef(masterRef);

  const deliveryEntry = readRouterDelivery(db, accountId);
  if (!deliveryEntry) reject("router_delivery_missing", 404);
  const state = deliveryEntry.state;
  const device = state.device;
  if (
    !device ||
    !device.claimedAt ||
    !device.preflightReportedAt ||
    !device.pairedKeys ||
    !device.pairedKeysVerifiedAt ||
    !device.pairedKeyProofDigest
  ) {
    reject("router_clone_device_trust_unproven", 409);
  }

  const bound = readBoundRouterPlan(db, accountId, now.getTime());
  if (
    !bound ||
    bound.lease.state !== "ready" ||
    bound.lease.generation !== state.generation ||
    bound.plan.deliveryId !== state.deliveryId ||
    bound.plan.configurationVersion !== state.configurationVersion
  ) {
    reject("router_delivery_stale", 409);
  }

  const leasePlan = routerBindingPlan(bound.lease);
  if (!leasePlan.fixedGroupId || leasePlan.peers.length !== 3 || leasePlan.relays.length !== 2) {
    reject("router_clone_fixed_plan_required", 409);
  }

  const r1Host = validateHostOrIp(transport.relayTransports.R1.host, "router_clone_transport_invalid");
  const r1Port = validatePort(transport.relayTransports.R1.port, "router_clone_transport_invalid");
  const r2Host = validateHostOrIp(transport.relayTransports.R2.host, "router_clone_transport_invalid");
  const r2Port = validatePort(transport.relayTransports.R2.port, "router_clone_transport_invalid");
  const e1Host = validateHostOrIp(transport.exitCarriers.E1.host, "router_clone_carrier_invalid");
  const e1Port = validatePort(transport.exitCarriers.E1.port, "router_clone_carrier_invalid");
  const e1Pub = validateWgPublicKey(transport.exitCarriers.E1.serverPublicKey, "router_clone_carrier_invalid");
  const e2Host = validateHostOrIp(transport.exitCarriers.E2.host, "router_clone_carrier_invalid");
  const e2Port = validatePort(transport.exitCarriers.E2.port, "router_clone_carrier_invalid");
  const e2Pub = validateWgPublicKey(transport.exitCarriers.E2.serverPublicKey, "router_clone_carrier_invalid");

  const uuidByBinding = new Map<number, string>();
  for (const leg of bound.plan.legs) {
    const row = db
      .prepare("SELECT client_uuid FROM traffic_account_bindings WHERE id = ? AND account_id = ? LIMIT 1")
      .all(leg.bindingId, accountId)[0] as { readonly client_uuid: string } | undefined;
    if (!row || !UUID_RE.test(row.client_uuid)) reject("router_delivery_stale", 409);
    uuidByBinding.set(leg.bindingId, row.client_uuid);
  }

  const lines: RouterCloneDeltaLineRole[] = [];
  for (const path of ROUTER_LIVE_PATHS) {
    const leg = bound.plan.legs.find((entry) => entry.purpose === "live" && entry.path === path);
    if (!leg) reject("router_delivery_stale", 409);
    const isR1 = path.startsWith("R1");
    const isE2 = path.endsWith("E2");
    lines.push(
      Object.freeze({
        purpose: "live",
        path,
        bindingId: leg.bindingId,
        relayId: leg.relayId,
        exitId: leg.exitId,
        clientUuid: uuidByBinding.get(leg.bindingId)!,
        relayHost: isR1 ? r1Host : r2Host,
        relayPort: isR1 ? r1Port : r2Port,
        carrierHost: isE2 ? e2Host : e1Host,
        carrierPort: isE2 ? e2Port : e1Port,
      }),
    );
  }
  for (const path of ROUTER_DAILY_PATHS) {
    const leg = bound.plan.legs.find((entry) => entry.purpose === "daily" && entry.path === path);
    if (!leg) reject("router_delivery_stale", 409);
    const isR1 = path.startsWith("R1");
    lines.push(
      Object.freeze({
        purpose: "daily",
        path,
        bindingId: leg.bindingId,
        relayId: leg.relayId,
        exitId: leg.exitId,
        clientUuid: uuidByBinding.get(leg.bindingId)!,
        relayHost: isR1 ? r1Host : r2Host,
        relayPort: isR1 ? r1Port : r2Port,
      }),
    );
  }

  const wireguardRoles: RouterCloneDeltaWgRole[] = [];
  const seenKeys = new Set<string>();
  for (const role of ["e1_business", "e1_probe", "e2_business"] as const) {
    const peer = leasePlan.peers.find((entry) => entry.role === role);
    if (!peer) reject("router_clone_fixed_plan_required", 409);
    const devicePublicKey = validateWgPublicKey(device.pairedKeys[role], "router_peer_pairing_unproven");
    if (seenKeys.has(devicePublicKey)) reject("router_peer_pairing_unproven", 409);
    seenKeys.add(devicePublicKey);
    wireguardRoles.push(
      Object.freeze({
        role,
        cidr: peer.cidr,
        serverAddress: peer.serverAddress,
        clientAddress: peer.clientAddress,
        devicePublicKey,
        exitServerPublicKey: role === "e2_business" ? e2Pub : e1Pub,
      }),
    );
  }

  const body: Omit<RouterCloneDeltaOverlay, "overlaySha256"> = {
    kind: ROUTER_CLONE_DELTA_KIND,
    schemaVersion: ROUTER_CLONE_DELTA_SCHEMA_VERSION,
    model: "XR30",
    master: Object.freeze({
      kind: master.kind,
      masterId: master.masterId,
      sha256: master.sha256,
      openwrtVersion: master.openwrtVersion,
      provenanceRef: master.provenanceRef,
    }),
    scope: Object.freeze({
      accountId,
      deliveryId: state.deliveryId,
      deviceId: device.id,
      generation: state.generation,
      configurationVersion: state.configurationVersion,
      fixedGroupId: leasePlan.fixedGroupId,
      hardwareCredentialSha256: device.credentialSha256,
      pairedKeyProofDigest: device.pairedKeyProofDigest,
    }),
    devicePrivateKeysIncluded: false,
    freshDeviceIdentityOnDevice: true,
    rawCustomerPayloadCopied: false,
    independentSixRequiredForPromotion: true,
    lines: Object.freeze(lines),
    wireguardRoles: Object.freeze(wireguardRoles),
    preparedAt: now.toISOString(),
  };

  const overlaySha256 = computeCloneDeltaDigest(body);
  const overlay: RouterCloneDeltaOverlay = Object.freeze({ ...body, overlaySha256 });
  const serialized = JSON.stringify(overlay);
  for (const check of FORBIDDEN_OVERLAY_PATTERNS) {
    if (check.re.test(serialized)) reject(check.code, 400);
  }
  return overlay;
}

export function validateRouterCloneDeltaOverlay(
  raw: unknown,
  expected?: {
    readonly masterSha256?: string;
    readonly deliveryId?: string;
    readonly deviceId?: string;
    readonly generation?: number;
    readonly configurationVersion?: string;
  },
): RouterCloneDeltaOverlay {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    reject("router_clone_delta_invalid", 400);
  }
  const overlay = raw as RouterCloneDeltaOverlay;
  const serialized = JSON.stringify(overlay);
  for (const check of FORBIDDEN_OVERLAY_PATTERNS) {
    if (check.re.test(serialized)) reject(check.code, 400);
  }
  if (
    overlay.kind !== ROUTER_CLONE_DELTA_KIND ||
    overlay.schemaVersion !== ROUTER_CLONE_DELTA_SCHEMA_VERSION ||
    overlay.model !== "XR30" ||
    overlay.devicePrivateKeysIncluded !== false ||
    overlay.freshDeviceIdentityOnDevice !== true ||
    overlay.rawCustomerPayloadCopied !== false ||
    overlay.independentSixRequiredForPromotion !== true ||
    !HEX_64_RE.test(overlay.master?.sha256 ?? "") ||
    !UUID_RE.test(overlay.scope?.deliveryId ?? "") ||
    !UUID_RE.test(overlay.scope?.deviceId ?? "") ||
    !Number.isSafeInteger(overlay.scope?.generation) ||
    overlay.scope.generation < 1 ||
    !HEX_64_RE.test(overlay.scope?.configurationVersion ?? "") ||
    !HEX_64_RE.test(overlay.overlaySha256 ?? "") ||
    !Array.isArray(overlay.lines) ||
    overlay.lines.length !== 6 ||
    !Array.isArray(overlay.wireguardRoles) ||
    overlay.wireguardRoles.length !== 3
  ) {
    reject("router_clone_delta_invalid", 400);
  }
  const { overlaySha256, ...rest } = overlay;
  if (computeCloneDeltaDigest(rest) !== overlaySha256) {
    reject("router_clone_delta_digest_mismatch", 409);
  }
  if (expected) {
    if (expected.masterSha256 !== undefined && overlay.master.sha256 !== expected.masterSha256) {
      reject("router_clone_master_mismatch", 409);
    }
    if (expected.deliveryId !== undefined && overlay.scope.deliveryId !== expected.deliveryId) {
      reject("router_clone_scope_mismatch", 409);
    }
    if (expected.deviceId !== undefined && overlay.scope.deviceId !== expected.deviceId) {
      reject("router_clone_scope_mismatch", 409);
    }
    if (expected.generation !== undefined && overlay.scope.generation !== expected.generation) {
      reject("router_clone_scope_mismatch", 409);
    }
    if (expected.configurationVersion !== undefined && overlay.scope.configurationVersion !== expected.configurationVersion) {
      reject("router_clone_scope_mismatch", 409);
    }
  }
  return overlay;
}

function assertPrivateOwnedOverlayDir(targetDir: string): string {
  if (!isAbsolute(targetDir) || targetDir.includes("..")) {
    reject("router_clone_target_dir_untrusted", 400);
  }
  const st = lstatSync(targetDir);
  if (
    !st.isDirectory() ||
    st.isSymbolicLink() ||
    (st.mode & 0o077) !== 0 ||
    (typeof process.getuid === "function" && st.uid !== process.getuid())
  ) {
    reject("router_clone_target_dir_untrusted", 400);
  }
  const real = realpathSync(targetDir);
  if (real !== targetDir) {
    reject("router_clone_target_dir_untrusted", 400);
  }
  return real;
}

/**
 * Applies ONLY the owned typed per-order delta file into an isolated 0700 overlay directory.
 * - Preserves exact same-content idempotence when an existing file verifies for the same
 *   trusted order/device/generation/version/master and digest.
 * - Refuses any different, corrupted, foreign, or symlink collision without mutating existing state.
 * - Publishes a new file atomically via fsynced 0600 temp file + no-clobber linkSync (never unlinking valid state).
 * - Never flashes firmware and never promotes without independent 6/6.
 */
export function applyRouterCloneDeltaOverlay(
  rawOverlay: unknown,
  options: {
    readonly ownedOverlayDir: string;
    readonly expectedMasterSha256: string;
    readonly expectedDeliveryId: string;
    readonly expectedDeviceId: string;
    readonly expectedGeneration: number;
    readonly expectedConfigurationVersion: string;
  },
): RouterCloneDeltaApplyResult {
  const expectedScope = {
    masterSha256: options.expectedMasterSha256,
    deliveryId: options.expectedDeliveryId,
    deviceId: options.expectedDeviceId,
    generation: options.expectedGeneration,
    configurationVersion: options.expectedConfigurationVersion,
  };

  let overlay: RouterCloneDeltaOverlay;
  try {
    overlay = validateRouterCloneDeltaOverlay(rawOverlay, expectedScope);
  } catch (error) {
    const code = error instanceof TrafficControlDomainError ? error.code : "router_clone_delta_invalid";
    return { status: "rejected", applied: false, promoted: false, overlaySha256: null, failureCode: code };
  }

  const root = assertPrivateOwnedOverlayDir(options.ownedOverlayDir);
  const deltaPath = join(root, XR30_OWNED_DELTA_FILENAME);
  const content = JSON.stringify(overlay, null, 2) + "\n";

  let existingStat: ReturnType<typeof lstatSync> | null = null;
  try {
    existingStat = lstatSync(deltaPath);
  } catch (error) {
    if ((error as NodeJS.ErrnoException)?.code !== "ENOENT") {
      throw error;
    }
  }

  if (existingStat !== null) {
    if (
      !existingStat.isFile() ||
      existingStat.isSymbolicLink() ||
      existingStat.nlink !== 1 ||
      (typeof process.getuid === "function" && existingStat.uid !== process.getuid())
    ) {
      reject("router_clone_foreign_or_symlink_collision", 409);
    }
    const fd = openSync(deltaPath, constants.O_RDONLY | constants.O_NOFOLLOW);
    let existingRaw = "";
    try {
      existingRaw = readFileSync(fd, "utf8");
    } finally {
      closeSync(fd);
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(existingRaw);
    } catch {
      reject("router_clone_foreign_or_symlink_collision", 409);
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed) || (parsed as { kind?: unknown }).kind !== ROUTER_CLONE_DELTA_KIND) {
      reject("router_clone_foreign_or_symlink_collision", 409);
    }
    let validatedExisting: RouterCloneDeltaOverlay;
    try {
      validatedExisting = validateRouterCloneDeltaOverlay(parsed, expectedScope);
    } catch {
      reject("router_clone_existing_overlay_conflict", 409);
    }
    if (validatedExisting.overlaySha256 === overlay.overlaySha256 && existingRaw === content) {
      return {
        status: "idempotent_noop",
        applied: false,
        promoted: false,
        overlaySha256: overlay.overlaySha256,
        deltaFilePath: deltaPath,
      };
    }
    // Non-identical overlay in the same directory is refused without clobbering existing valid state.
    reject("router_clone_existing_overlay_conflict", 409);
  }

  const tmpPath = join(root, `.nsp-order-delta.${randomBytes(8).toString("hex")}.tmp`);
  let tmpCreated = false;
  try {
    const fd = openSync(tmpPath, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
    tmpCreated = true;
    try {
      const stat = fstatSync(fd);
      if (!stat.isFile()) reject("router_clone_foreign_or_symlink_collision", 409);
      fchmodSync(fd, 0o600);
      const buf = Buffer.from(content, "utf8");
      let offset = 0;
      while (offset < buf.length) {
        offset += writeSync(fd, buf, offset, buf.length - offset);
      }
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    // Atomic no-clobber publish: fails with EEXIST if another file appeared at deltaPath.
    try {
      linkSync(tmpPath, deltaPath);
    } catch (error) {
      if ((error as NodeJS.ErrnoException)?.code === "EEXIST") {
        reject("router_clone_existing_overlay_conflict", 409);
      }
      throw error;
    }
  } finally {
    if (tmpCreated) {
      try {
        unlinkSync(tmpPath);
      } catch {}
    }
  }

  return {
    status: "applied",
    applied: true,
    promoted: false,
    overlaySha256: overlay.overlaySha256,
    deltaFilePath: deltaPath,
  };
}
