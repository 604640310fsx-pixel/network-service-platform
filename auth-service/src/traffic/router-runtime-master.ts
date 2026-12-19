import { createHash, randomBytes } from "node:crypto";
import {
  closeSync,
  constants,
  fchmodSync,
  fstatSync,
  fsyncSync,
  linkSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  realpathSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { isIP } from "node:net";
import { dirname, isAbsolute, join, posix } from "node:path";
import { ROUTER_BLUEPRINT_BODIES } from "./router-blueprint-bodies.js";
import { readBoundRouterPlan } from "./router-device-activation.js";
import {
  prepareRouterCloneDeltaOverlay,
  validateRouterCloneDeltaOverlay,
  type RouterCloneDeltaOverlay,
  type RouterCloneMasterRef,
} from "./router-device-install.js";
import { readRouterDelivery } from "./router-onboarding-state.js";
import { canonicalRouterIp, routerBindingPlan } from "./router-slot-leases.js";
import type { DatabaseConnection } from "../db.js";
import { ROUTER_BLUEPRINT_REVISION, ROUTER_STARTUP_POLICY } from "./router-topology.js";
import {
  assertNoForbiddenReferenceBoard,
  evaluateXr30RemoteManagementAcceptance,
  materializeXr30RemoteManagementArtifacts,
  summarizeXr30RemoteManagement,
  validateXr30RemoteManagementManifest,
  XR30_REMOTE_MGMT_CAPABILITY_KIND,
  XR30_REMOTE_MGMT_MASTER_OVERLAY_KIND,
  XR30_REMOTE_MGMT_STAGED_RELATIVE_PATHS,
  type Xr30RemoteManagementManifest,
  type Xr30RemoteManagementSummary,
  type Xr30RemoteMgmtMasterOverlay,
} from "./router-xr30-remote-mgmt.js";
import type { Xr30Passwall2OriginalSharedLanProfileInput } from "./router-xr30-master-supplement.js";
import { TrafficControlDomainError } from "./traffic-service.js";

export {
  evaluateXr30RemoteManagementAcceptance,
  materializeXr30RemoteManagementArtifacts,
  XR30_REMOTE_MGMT_STAGED_RELATIVE_PATHS,
};

/**
 * Authoritative read-only software base observed on the selected idle CMCC XR30.
 * This is a clean software base (upper opkg packages only), NOT a tested live
 * customer configuration and NOT a preconfigured whole image.
 */
export const XR30_VERIFIED_SOFTWARE_BASE_PROFILE = Object.freeze({
  board: "cmcc,xr30-emmc",
  target: "mediatek/filogic",
  arch: "aarch64",
  kernelVersion: "6.12.108",
  distro: "Kwrt 09.23.2026",
  release: "25.12-SNAPSHOT",
  revision: "09.21.2026",
  romFilesystem: "squashfs",
  overlayFilesystem: "f2fs",
  requiredBaseArtifacts: Object.freeze(["xray", "wg", "tc", "sch_cake.ko", "wireguard.ko"] as const),
  sourceHasPreconfiguredCustomerServices: false,
} as const);

export type Xr30RequiredBaseArtifactName =
  (typeof XR30_VERIFIED_SOFTWARE_BASE_PROFILE.requiredBaseArtifacts)[number];

export const XR30_APPROVED_SERVICE_NAMES = Object.freeze([
  "sing-box-live",
  "wg-roam",
] as const);
export type Xr30ApprovedServiceName = (typeof XR30_APPROVED_SERVICE_NAMES)[number];

export const XR30_OPKG_MANIFEST_KIND = "xr30_opkg_software_base_manifest_v1" as const;
export const XR30_COMPOSED_MASTER_KIND = "xr30_composed_runtime_master_v1" as const;
export const XR30_STAGED_ORDER_KIND = "xr30_staged_native_configs_v1" as const;
export const XR30_STAGE_MANIFEST_PATH = "stage-manifest.json" as const;

/** Exact WireGuard interface trio required when opt-in XR30 standardProfile is enabled (matches §5.1 + Go agent). */
export const XR30_STANDARD_SAMPLE_WG_LAYOUT = Object.freeze({
  wgPrimaryInterface: "wg0",
  wgProbeInterface: "wg_probe",
  wgStandbyInterface: "wg1",
} as const);

export interface Xr30OpkgArtifactEntry {
  readonly name: Xr30RequiredBaseArtifactName;
  readonly opkgPackage: string;
  readonly opkgVersion?: string;
  readonly installedPath: string;
  readonly sha256: string;
  readonly sizeBytes: number;
}

export interface Xr30OpkgSoftwareBaseManifest {
  readonly kind: typeof XR30_OPKG_MANIFEST_KIND;
  readonly manifestId: string;
  readonly board: typeof XR30_VERIFIED_SOFTWARE_BASE_PROFILE.board;
  readonly target: typeof XR30_VERIFIED_SOFTWARE_BASE_PROFILE.target;
  readonly arch: typeof XR30_VERIFIED_SOFTWARE_BASE_PROFILE.arch;
  readonly kernelVersion: typeof XR30_VERIFIED_SOFTWARE_BASE_PROFILE.kernelVersion;
  readonly distro: string;
  readonly sourceHasPreconfiguredCustomerServices: false;
  readonly provenance: {
    readonly reviewedBy: string;
    readonly reviewRef: string;
    readonly reviewedAt: string;
    readonly opkgOriginVerified: true;
    /** Transport SHA alone never constitutes reviewed opkg provenance. */
    readonly transportShaOnly: false;
  };
  readonly artifacts: readonly Xr30OpkgArtifactEntry[];
  /** Optional reviewed native Tailscale + LuCI remote-management component inventory for cmcc,xr30-emmc. */
  readonly remoteManagement?: Xr30RemoteManagementManifest;
  /** Explicit marker for synthetic offline unit-test fixtures only; never real firmware proof. */
  readonly syntheticTestOnly?: true;
}

export interface Xr30ReusableRuntimeLayoutInput {
  readonly configDir?: string;
  readonly runtimeDir?: string;
  readonly binDir?: string;
  readonly initDir?: string;
  readonly udpTuningScriptPath?: string;
  readonly nftGuardTable?: string;
  readonly wgPrimaryInterface?: string;
  readonly wgProbeInterface?: string;
  readonly wgStandbyInterface?: string;
  readonly livePolicyTable?: number;
  readonly ntpPrimaryHost?: string;
  readonly ntpSecondaryHost?: string;
  readonly wanHealthProbeHost?: string;
}

export interface Xr30ReusableRuntimeLayout {
  readonly configDir: string;
  readonly runtimeDir: string;
  readonly binDir: string;
  readonly initDir: string;
  readonly carrierConfigPath: string;
  readonly carrierServicePath: string;
  readonly routeControllerPath: string;
  readonly watchdogPath: string;
  readonly watchdogServicePath: string;
  readonly udpTuningScriptPath: string;
  readonly nftGuardTable: string;
  readonly wgPrimaryInterface: string;
  readonly wgProbeInterface: string;
  readonly wgStandbyInterface: string;
  readonly livePolicyTable: number;
  readonly ntpPrimaryHost: string;
  readonly ntpSecondaryHost: string;
  readonly wanHealthProbeHost: string;
}

export interface Xr30ComposedRuntimeMaster {
  readonly kind: typeof XR30_COMPOSED_MASTER_KIND;
  readonly schemaVersion: 1;
  readonly compatibilityModel: "XR30";
  readonly blueprintRevision: string;
  readonly approvedServices: readonly Xr30ApprovedServiceName[];
  readonly isSynthetic: boolean;
  readonly containsCustomerData: false;
  readonly containsDevicePrivateKeys: false;
  readonly softwareBase: {
    readonly manifestId: string;
    readonly board: typeof XR30_VERIFIED_SOFTWARE_BASE_PROFILE.board;
    readonly target: typeof XR30_VERIFIED_SOFTWARE_BASE_PROFILE.target;
    readonly arch: typeof XR30_VERIFIED_SOFTWARE_BASE_PROFILE.arch;
    readonly kernelVersion: typeof XR30_VERIFIED_SOFTWARE_BASE_PROFILE.kernelVersion;
    readonly distro: string;
    readonly reviewRef: string;
    readonly reviewedAt: string;
    readonly xrayBinaryPath: string;
    readonly artifacts: readonly Xr30OpkgArtifactEntry[];
  };
  readonly layout: Xr30ReusableRuntimeLayout;
  readonly remoteManagement: Xr30RemoteManagementSummary;
  readonly templates: readonly {
    readonly component: string;
    readonly name: string;
    readonly syntax: "json" | "sh";
    readonly sourceSha256: string;
    readonly templateSha256: string;
  }[];
  readonly masterSha256: string;
  readonly cloneMasterRef: RouterCloneMasterRef;
}

export interface Xr30RuntimeMasterReadiness {
  readonly status: "missing_reviewed_manifest" | "invalid_manifest" | "ready_to_compose";
  readonly softwareBaseProfile: typeof XR30_VERIFIED_SOFTWARE_BASE_PROFILE;
  readonly approvedServices: readonly Xr30ApprovedServiceName[];
  readonly blueprintRevision: string;
  readonly isSynthetic: boolean;
  readonly missingFacts: readonly string[];
  readonly manifestErrorCode: string | null;
  readonly remoteManagement: Xr30RemoteManagementSummary;
}

export interface Xr30PerOrderTemplateBindings {
  readonly r1Reality: {
    readonly serverName: string;
    readonly realityPublicKey: string;
    readonly shortId: string;
  };
  readonly r2Reality: {
    readonly serverName: string;
    readonly realityPublicKey: string;
    readonly shortId: string;
  };
  /** Read-only WAN interface bound ONLY to Xray sockopt.interface & health ping; never modifies WAN config. */
  readonly wanInterface: string;
  readonly liveClientCidr: string;
  readonly e1HealthProbeHost: string;
  readonly e1BackupProbeHost: string;
  readonly e2HealthProbeHost: string;
}

export interface Xr30MaterializedConfigFile {
  readonly relativePath: string;
  readonly mode: "0600" | "0700";
  readonly syntax: "json" | "sh";
  readonly content: string;
  readonly sha256: string;
}

export interface Xr30MaterializedOrderConfigs {
  readonly kind: typeof XR30_STAGED_ORDER_KIND;
  readonly schemaVersion: 1;
  readonly stagedOnly: true;
  readonly activated: false;
  readonly isSynthetic: boolean;
  readonly devicePrivateKeysIncluded: false;
  readonly touchesSystemNetworkConfig: false;
  readonly independentSixRequiredForActivation: true;
  readonly masterSha256: string;
  readonly overlaySha256: string;
  readonly scope: RouterCloneDeltaOverlay["scope"];
  readonly files: readonly Xr30MaterializedConfigFile[];
  readonly materializedAt: string;
  readonly stageBundleSha256: string;
}

export interface Xr30StageWriteResult {
  readonly status: "staged" | "idempotent_noop";
  readonly staged: boolean;
  readonly activated: false;
  readonly stageRoot: string;
  readonly manifestPath: string;
  readonly stageBundleSha256: string;
  readonly fileCount: number;
}

const HEX_64_RE = /^[a-f0-9]{64}$/;
const SAFE_ID_RE = /^[a-z0-9][a-z0-9._:/-]{1,95}$/i;
const SAFE_PKG_RE = /^[a-z0-9][a-z0-9._+-]{1,63}$/i;
const SAFE_IFACE_RE = /^[a-z][a-z0-9._-]{0,15}$/;
const SAFE_NFT_TABLE_RE = /^[a-z][a-z0-9_]{1,31}$/;
const SAFE_HOSTNAME_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const REALITY_PUBKEY_RE = /^[A-Za-z0-9_-]{42,44}={0,2}$/;
const SHORT_ID_RE = /^[a-f0-9]{2,16}$/i;
const SAFE_POSIX_PATH_RE = /^\/[a-zA-Z0-9._/-]{1,127}$/;
const SAFE_REL_PATH_RE = /^[a-z0-9][a-z0-9._/-]{0,95}$/;
const SHELL_META_RE = /[;&|`$<>\\'"\s\r\n]/;

const ALLOWED_OPKG_PATH_PREFIXES = Object.freeze([
  "/usr/bin/",
  "/usr/sbin/",
  "/sbin/",
  `/lib/modules/${XR30_VERIFIED_SOFTWARE_BASE_PROFILE.kernelVersion}/`,
] as const);

const EXACT_TC_FULL_LIBEXEC_PATH = "/usr/libexec/tc-full" as const;

const FORBIDDEN_SYSTEM_NETWORK_PREFIXES = Object.freeze([
  "/etc/config/",
  "/etc/firewall",
  "/etc/init.d/network",
  "/etc/init.d/firewall",
  "/etc/init.d/dnsmasq",
  "/etc/init.d/dropbear",
  "/etc/dropbear",
  "/etc/shadow",
  "/etc/passwd",
] as const);

const FORBIDDEN_ACTIVE_STAGE_ROOTS = Object.freeze([
  "/etc",
  "/usr",
  "/lib",
  "/sbin",
  "/bin",
  "/rom",
  "/overlay",
  "/proc",
  "/sys",
  "/dev",
] as const);

const FORBIDDEN_RENDERED_PATTERNS: readonly { readonly code: string; readonly re: RegExp }[] = [
  { code: "router_stage_unexpanded_placeholder", re: /@@[A-Z0-9_]+@@/ },
  { code: "router_stage_private_key_forbidden", re: /PrivateKey\s*=|"privateKey"|"devicePrivateKey"|BEGIN [A-Z ]*PRIVATE KEY/i },
  { code: "router_stage_customer_secret_forbidden", re: /"client_email"|"ownerEmail"|"rawToken"|"password"|"subscriptionUrl"/i },
];

function sha256Hex(value: string | Buffer): string {
  return createHash("sha256").update(value).digest("hex");
}

function reject(code: string, status: 400 | 403 | 404 | 409 = 409): never {
  throw new TrafficControlDomainError(status, code);
}

function validateSafeHostOrIp(raw: unknown, code: string): string {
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

function validateSafeInterface(raw: unknown, code: string): string {
  if (typeof raw !== "string") reject(code, 400);
  const trimmed = raw.trim();
  if (!SAFE_IFACE_RE.test(trimmed) || SHELL_META_RE.test(trimmed)) reject(code, 400);
  return trimmed;
}

function validateSafePosixPath(raw: unknown, code: string): string {
  if (typeof raw !== "string") reject(code, 400);
  const trimmed = raw.trim();
  if (!SAFE_POSIX_PATH_RE.test(trimmed) || trimmed.includes("..") || trimmed.includes("//") || SHELL_META_RE.test(trimmed)) {
    reject(code, 400);
  }
  const norm = posix.normalize(trimmed);
  if (norm !== trimmed) reject(code, 400);
  for (const forbidden of FORBIDDEN_SYSTEM_NETWORK_PREFIXES) {
    if (norm === forbidden || norm.startsWith(forbidden)) {
      reject("router_stage_system_network_path_forbidden", 400);
    }
  }
  return norm;
}

function validateIpv4Cidr(raw: unknown, code: string): string {
  if (typeof raw !== "string") reject(code, 400);
  const trimmed = raw.trim();
  const match = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/.exec(trimmed);
  if (!match) reject(code, 400);
  const ip = match[1]!;
  const prefix = Number(match[2]!);
  if (isIP(ip) !== 4 || !Number.isSafeInteger(prefix) || prefix < 8 || prefix > 32) {
    reject(code, 400);
  }
  const canon = canonicalRouterIp(ip);
  if (!canon) reject(code, 400);
  return `${canon}/${prefix}`;
}

export function validateXr30OpkgSoftwareBaseManifest(raw: unknown): Xr30OpkgSoftwareBaseManifest {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    reject("router_master_manifest_invalid", 400);
  }
  const m = raw as Partial<Xr30OpkgSoftwareBaseManifest>;
  if (m.kind !== XR30_OPKG_MANIFEST_KIND) {
    reject("router_master_manifest_invalid", 400);
  }
  if (typeof m.manifestId !== "string" || !SAFE_ID_RE.test(m.manifestId)) {
    reject("router_master_manifest_invalid", 400);
  }
  assertNoForbiddenReferenceBoard(m.manifestId);
  if (typeof m.board === "string") assertNoForbiddenReferenceBoard(m.board);
  if (
    m.board !== XR30_VERIFIED_SOFTWARE_BASE_PROFILE.board ||
    m.target !== XR30_VERIFIED_SOFTWARE_BASE_PROFILE.target ||
    m.arch !== XR30_VERIFIED_SOFTWARE_BASE_PROFILE.arch ||
    m.kernelVersion !== XR30_VERIFIED_SOFTWARE_BASE_PROFILE.kernelVersion
  ) {
    reject("router_master_hardware_incompatible", 409);
  }
  if (typeof m.distro !== "string" || m.distro.trim().length < 3 || m.distro.length > 64 || SHELL_META_RE.test(m.distro.replace(/ /g, ""))) {
    reject("router_master_manifest_invalid", 400);
  }
  assertNoForbiddenReferenceBoard(m.distro);
  if (m.sourceHasPreconfiguredCustomerServices !== false) {
    reject("router_master_source_must_not_contain_customer_services", 409);
  }

  const prov = m.provenance;
  if (
    !prov ||
    typeof prov !== "object" ||
    prov.opkgOriginVerified !== true ||
    prov.transportShaOnly !== false ||
    typeof prov.reviewedBy !== "string" ||
    !SAFE_ID_RE.test(prov.reviewedBy) ||
    typeof prov.reviewRef !== "string" ||
    !SAFE_ID_RE.test(prov.reviewRef) ||
    typeof prov.reviewedAt !== "string" ||
    !Number.isFinite(Date.parse(prov.reviewedAt))
  ) {
    reject("router_master_provenance_unverified", 409);
  }

  if (!Array.isArray(m.artifacts) || m.artifacts.length !== XR30_VERIFIED_SOFTWARE_BASE_PROFILE.requiredBaseArtifacts.length) {
    reject("router_master_artifacts_incomplete", 400);
  }

  const requiredSet = new Set<string>(XR30_VERIFIED_SOFTWARE_BASE_PROFILE.requiredBaseArtifacts);
  const seenNames = new Set<string>();
  const validatedArtifacts: Xr30OpkgArtifactEntry[] = [];

  for (const entry of m.artifacts) {
    if (!entry || typeof entry !== "object") reject("router_master_artifact_invalid", 400);
    if (typeof entry.name !== "string" || !requiredSet.has(entry.name) || seenNames.has(entry.name)) {
      reject("router_master_artifact_invalid", 400);
    }
    if (typeof entry.opkgPackage !== "string" || !SAFE_PKG_RE.test(entry.opkgPackage)) {
      reject("router_master_artifact_invalid", 400);
    }
    assertNoForbiddenReferenceBoard(entry.opkgPackage);
    const installedPath = validateSafePosixPath(entry.installedPath, "router_master_artifact_path_disallowed");
    assertNoForbiddenReferenceBoard(installedPath);
    const allowedTcFullLibexec =
      entry.name === "tc" &&
      entry.opkgPackage === "tc-full" &&
      installedPath === EXACT_TC_FULL_LIBEXEC_PATH;
    if (!allowedTcFullLibexec && !ALLOWED_OPKG_PATH_PREFIXES.some((prefix) => installedPath.startsWith(prefix))) {
      reject("router_master_artifact_path_disallowed", 400);
    }
    if (entry.name.endsWith(".ko") && !installedPath.startsWith(`/lib/modules/${XR30_VERIFIED_SOFTWARE_BASE_PROFILE.kernelVersion}/`)) {
      reject("router_master_artifact_path_disallowed", 400);
    }
    let opkgVersion: string | undefined;
    if (entry.opkgVersion !== undefined) {
      if (typeof entry.opkgVersion !== "string" || !SAFE_PKG_RE.test(entry.opkgVersion)) {
        reject("router_master_artifact_invalid", 400);
      }
      assertNoForbiddenReferenceBoard(entry.opkgVersion);
      opkgVersion = entry.opkgVersion;
    }
    if (typeof entry.sha256 !== "string" || !HEX_64_RE.test(entry.sha256)) {
      reject("router_master_artifact_invalid", 400);
    }
    if (typeof entry.sizeBytes !== "number" || !Number.isSafeInteger(entry.sizeBytes) || entry.sizeBytes < 1 || entry.sizeBytes > 64 * 1024 * 1024) {
      reject("router_master_artifact_invalid", 400);
    }
    seenNames.add(entry.name);
    validatedArtifacts.push(
      Object.freeze({
        name: entry.name as Xr30RequiredBaseArtifactName,
        opkgPackage: entry.opkgPackage,
        ...(opkgVersion !== undefined ? { opkgVersion } : {}),
        installedPath,
        sha256: entry.sha256,
        sizeBytes: entry.sizeBytes,
      }),
    );
  }

  if (seenNames.size !== requiredSet.size) {
    reject("router_master_artifacts_incomplete", 400);
  }
  assertNoForbiddenReferenceBoard(prov.reviewRef);
  const validatedRemoteManagement =
    m.remoteManagement !== undefined
      ? validateXr30RemoteManagementManifest(m.remoteManagement)
      : undefined;

  return Object.freeze({
    kind: XR30_OPKG_MANIFEST_KIND,
    manifestId: m.manifestId,
    board: XR30_VERIFIED_SOFTWARE_BASE_PROFILE.board,
    target: XR30_VERIFIED_SOFTWARE_BASE_PROFILE.target,
    arch: XR30_VERIFIED_SOFTWARE_BASE_PROFILE.arch,
    kernelVersion: XR30_VERIFIED_SOFTWARE_BASE_PROFILE.kernelVersion,
    distro: m.distro.trim(),
    sourceHasPreconfiguredCustomerServices: false,
    provenance: Object.freeze({
      reviewedBy: prov.reviewedBy,
      reviewRef: prov.reviewRef,
      reviewedAt: prov.reviewedAt,
      opkgOriginVerified: true,
      transportShaOnly: false,
    }),
    artifacts: Object.freeze(validatedArtifacts),
    ...(validatedRemoteManagement !== undefined ? { remoteManagement: validatedRemoteManagement } : {}),
    ...(m.syntheticTestOnly === true ? { syntheticTestOnly: true as const } : {}),
  });
}

function resolveReusableLayout(input?: Xr30ReusableRuntimeLayoutInput): Xr30ReusableRuntimeLayout {
  const configDir = validateSafePosixPath(input?.configDir ?? "/etc/xray-live", "router_master_layout_invalid");
  const runtimeDir = validateSafePosixPath(input?.runtimeDir ?? "/var/run/nsp-wg-roam", "router_master_layout_invalid");
  const binDir = validateSafePosixPath(input?.binDir ?? "/usr/local/bin", "router_master_layout_invalid");
  const initDir = validateSafePosixPath(input?.initDir ?? "/etc/init.d", "router_master_layout_invalid");
  const udpTuningScriptPath = validateSafePosixPath(
    input?.udpTuningScriptPath ?? `${binDir}/nsp-udp-tuning.sh`,
    "router_master_layout_invalid",
  );
  const nftGuardTable = input?.nftGuardTable ?? "nsp_wg_guard";
  if (!SAFE_NFT_TABLE_RE.test(nftGuardTable)) reject("router_master_layout_invalid", 400);

  const wgPrimaryInterface = validateSafeInterface(input?.wgPrimaryInterface ?? "wg0", "router_master_layout_invalid");
  const wgProbeInterface = validateSafeInterface(input?.wgProbeInterface ?? "wg1", "router_master_layout_invalid");
  const wgStandbyInterface = validateSafeInterface(input?.wgStandbyInterface ?? "wg2", "router_master_layout_invalid");
  if (new Set([wgPrimaryInterface, wgProbeInterface, wgStandbyInterface]).size !== 3) {
    reject("router_master_layout_invalid", 400);
  }

  const livePolicyTable = input?.livePolicyTable ?? ROUTER_STARTUP_POLICY.liveRoutingTable;
  if (!Number.isSafeInteger(livePolicyTable) || livePolicyTable < 1 || livePolicyTable > 252) {
    reject("router_master_layout_invalid", 400);
  }

  const ntpPrimaryHost = validateSafeHostOrIp(input?.ntpPrimaryHost ?? "ntp.ntsc.ac.cn", "router_master_layout_invalid");
  const ntpSecondaryHost = validateSafeHostOrIp(input?.ntpSecondaryHost ?? "time.cloudflare.com", "router_master_layout_invalid");
  const wanHealthProbeHost = validateSafeHostOrIp(input?.wanHealthProbeHost ?? "223.5.5.5", "router_master_layout_invalid");

  return Object.freeze({
    configDir,
    runtimeDir,
    binDir,
    initDir,
    carrierConfigPath: `${configDir}/live-tunnel.json`,
    carrierServicePath: `${initDir}/sing-box-live`,
    routeControllerPath: `${binDir}/wg-roam-ctl.sh`,
    watchdogPath: `${binDir}/wg-roam.sh`,
    watchdogServicePath: `${initDir}/wg-roam`,
    udpTuningScriptPath,
    nftGuardTable,
    wgPrimaryInterface,
    wgProbeInterface,
    wgStandbyInterface,
    livePolicyTable,
    ntpPrimaryHost,
    ntpSecondaryHost,
    wanHealthProbeHost,
  });
}

export function evaluateXr30RuntimeMasterReadiness(
  manifestRaw?: unknown,
): Xr30RuntimeMasterReadiness {
  if (manifestRaw === undefined || manifestRaw === null) {
    return Object.freeze({
      status: "missing_reviewed_manifest",
      softwareBaseProfile: XR30_VERIFIED_SOFTWARE_BASE_PROFILE,
      approvedServices: XR30_APPROVED_SERVICE_NAMES,
      blueprintRevision: ROUTER_BLUEPRINT_REVISION,
      isSynthetic: false,
      missingFacts: Object.freeze([
        "reviewed_xr30_opkg_binary_manifest",
        "device_claim_and_3wg_pop",
        "per_order_template_bindings",
      ] as const),
      manifestErrorCode: null,
      remoteManagement: summarizeXr30RemoteManagement(undefined),
    });
  }

  try {
    const manifest = validateXr30OpkgSoftwareBaseManifest(manifestRaw);
    return Object.freeze({
      status: "ready_to_compose",
      softwareBaseProfile: XR30_VERIFIED_SOFTWARE_BASE_PROFILE,
      approvedServices: XR30_APPROVED_SERVICE_NAMES,
      blueprintRevision: ROUTER_BLUEPRINT_REVISION,
      isSynthetic: manifest.syntheticTestOnly === true,
      missingFacts: Object.freeze([
        "device_claim_and_3wg_pop",
        "per_order_template_bindings",
      ] as const),
      manifestErrorCode: null,
      remoteManagement: summarizeXr30RemoteManagement(manifest.remoteManagement),
    });
  } catch (error) {
    const code = error instanceof TrafficControlDomainError ? error.code : "router_master_manifest_invalid";
    return Object.freeze({
      status: "invalid_manifest",
      softwareBaseProfile: XR30_VERIFIED_SOFTWARE_BASE_PROFILE,
      approvedServices: XR30_APPROVED_SERVICE_NAMES,
      blueprintRevision: ROUTER_BLUEPRINT_REVISION,
      isSynthetic: false,
      missingFacts: Object.freeze([code] as const),
      manifestErrorCode: code,
      remoteManagement: summarizeXr30RemoteManagement(undefined),
    });
  }
}

/**
 * Composes a reusable, customer-free, key-free XR30 runtime configuration master from:
 * 1) the 5 trusted redacted blueprint templates (ROUTER_BLUEPRINT_BODIES),
 * 2) original approved service names (sing-box-live, wg-roam),
 * 3) a reviewed opkg-managed software-base artifact manifest (xray, wg, tc, sch_cake.ko, wireguard.ko).
 */
export function composeXr30RuntimeConfigMaster(
  manifestRaw: unknown,
  layoutInput?: Xr30ReusableRuntimeLayoutInput,
): Xr30ComposedRuntimeMaster {
  if (manifestRaw === undefined || manifestRaw === null) {
    reject("router_master_manifest_missing", 409);
  }
  const manifest = validateXr30OpkgSoftwareBaseManifest(manifestRaw);
  const layout = resolveReusableLayout(layoutInput);
  const xrayArtifact = manifest.artifacts.find((entry) => entry.name === "xray");
  if (!xrayArtifact) reject("router_master_artifacts_incomplete", 400);

  const templates = Object.freeze(
    ROUTER_BLUEPRINT_BODIES.map((tpl) =>
      Object.freeze({
        component: tpl.component,
        name: tpl.name,
        syntax: tpl.syntax,
        sourceSha256: tpl.sourceSha256,
        templateSha256: sha256Hex(tpl.body),
      }),
    ),
  );

  // Keep core master `body` and `masterSha256` bit-for-bit identical whether optional
  // remoteManagement is configured or absent, so existing 7-file order envelopes stay unchanged.
  const remoteManagement = summarizeXr30RemoteManagement(manifest.remoteManagement);

  const body = {
    kind: XR30_COMPOSED_MASTER_KIND,
    schemaVersion: 1 as const,
    compatibilityModel: "XR30" as const,
    blueprintRevision: ROUTER_BLUEPRINT_REVISION,
    approvedServices: XR30_APPROVED_SERVICE_NAMES,
    isSynthetic: manifest.syntheticTestOnly === true,
    containsCustomerData: false as const,
    containsDevicePrivateKeys: false as const,
    softwareBase: Object.freeze({
      manifestId: manifest.manifestId,
      board: manifest.board,
      target: manifest.target,
      arch: manifest.arch,
      kernelVersion: manifest.kernelVersion,
      distro: manifest.distro,
      reviewRef: manifest.provenance.reviewRef,
      reviewedAt: manifest.provenance.reviewedAt,
      xrayBinaryPath: xrayArtifact.installedPath,
      artifacts: manifest.artifacts,
    }),
    layout,
    templates,
  };

  const masterSha256 = sha256Hex(JSON.stringify(body));
  const cloneMasterRef: RouterCloneMasterRef = Object.freeze({
    kind: "xr30_runtime_directory_template",
    masterId: manifest.manifestId,
    sha256: masterSha256,
    compatibilityModel: "XR30",
    openwrtVersion: `kwrt-6.12.108-aarch64`,
    sanitizedProvenanceVerified: true,
    provenanceRef: manifest.provenance.reviewRef,
    verifiedAt: manifest.provenance.reviewedAt,
    baseImageContainsCustomerData: false,
    baseImageContainsPrivateKeys: false,
  });

  return Object.freeze({
    ...body,
    remoteManagement,
    masterSha256,
    cloneMasterRef,
  });
}

function validateRealityBinding(
  raw: { readonly serverName: string; readonly realityPublicKey: string; readonly shortId: string } | undefined,
  prefix: string,
  missing: string[],
): { readonly serverName: string; readonly realityPublicKey: string; readonly shortId: string } | null {
  if (!raw || typeof raw !== "object") {
    missing.push(`${prefix}_SNI`, `${prefix}_REALITY_PUBKEY`, `${prefix}_SHORTID`);
    return null;
  }
  const serverName = raw.serverName ? validateSafeHostOrIp(raw.serverName, "router_stage_placeholder_invalid") : "";
  if (!serverName) missing.push(`${prefix}_SNI`);
  if (typeof raw.realityPublicKey !== "string" || !raw.realityPublicKey) {
    missing.push(`${prefix}_REALITY_PUBKEY`);
  } else if (!REALITY_PUBKEY_RE.test(raw.realityPublicKey) || SHELL_META_RE.test(raw.realityPublicKey)) {
    reject("router_stage_placeholder_invalid", 400);
  }
  if (typeof raw.shortId !== "string" || !raw.shortId) {
    missing.push(`${prefix}_SHORTID`);
  } else if (!SHORT_ID_RE.test(raw.shortId)) {
    reject("router_stage_placeholder_invalid", 400);
  }
  if (missing.length > 0) return null;
  return { serverName, realityPublicKey: raw.realityPublicKey, shortId: raw.shortId };
}

function renderTemplateStrict(
  body: string,
  syntax: "json" | "sh",
  values: Readonly<Record<string, string | number>>,
): string {
  const missing: string[] = [];
  let rendered: string;
  if (syntax === "json") {
    rendered = body.replace(/"@@([A-Z][A-Z0-9_]+)@@"/g, (_slot, key: string) => {
      const value = values[key];
      if (value === undefined) {
        missing.push(key);
        return `@@${key}@@`;
      }
      return JSON.stringify(value);
    });
  } else {
    rendered = body.replace(/@@([A-Z][A-Z0-9_]+)@@/g, (_slot, key: string) => {
      const value = values[key];
      if (value === undefined) {
        missing.push(key);
        return `@@${key}@@`;
      }
      return String(value);
    });
  }
  if (missing.length > 0) {
    reject(`router_stage_placeholders_missing:${[...new Set(missing)].sort().join(",")}`, 409);
  }
  for (const check of FORBIDDEN_RENDERED_PATTERNS) {
    if (check.re.test(rendered)) {
      reject(check.code, 409);
    }
  }
  if (syntax === "json") {
    try {
      JSON.parse(rendered);
    } catch {
      reject("router_stage_rendered_json_invalid", 409);
    }
  }
  return rendered;
}

/**
 * Materializes a securely typed, device/generation/order/version-scoped per-order overlay
 * combined with a composed runtime master into actual consumable native XR30 config files
 * (staged only; never activates, never exports device private keys, never writes to /etc).
 */
export function materializeXr30StagedOrderConfigs(
  master: Xr30ComposedRuntimeMaster,
  rawOverlay: unknown,
  bindings: Partial<Xr30PerOrderTemplateBindings>,
  now: Date = new Date(),
): Xr30MaterializedOrderConfigs {
  if (master.kind !== XR30_COMPOSED_MASTER_KIND || master.blueprintRevision !== ROUTER_BLUEPRINT_REVISION) {
    reject("router_master_invalid", 400);
  }
  const overlay = validateRouterCloneDeltaOverlay(rawOverlay, {
    masterSha256: master.masterSha256,
  });

  const missing: string[] = [];
  const r1Reality = validateRealityBinding(bindings.r1Reality, "R1", missing);
  const r2Reality = validateRealityBinding(bindings.r2Reality, "R2", missing);
  if (!bindings.wanInterface) missing.push("ROUTER_WAN_IF");
  if (!bindings.liveClientCidr) missing.push("LIVE_CLIENT_CIDR");
  if (!bindings.e1HealthProbeHost) missing.push("E1_HEALTH_PROBE_HOST");
  if (!bindings.e1BackupProbeHost) missing.push("E1_BACKUP_PROBE_HOST");
  if (!bindings.e2HealthProbeHost) missing.push("E2_HEALTH_PROBE_HOST");
  if (missing.length > 0 || !r1Reality || !r2Reality) {
    reject(`router_stage_placeholders_missing:${[...new Set(missing)].sort().join(",")}`, 409);
  }

  const wanIf = validateSafeInterface(bindings.wanInterface, "router_stage_placeholder_invalid");
  const liveClientCidr = validateIpv4Cidr(bindings.liveClientCidr, "router_stage_placeholder_invalid");
  const e1HealthProbeHost = validateSafeHostOrIp(bindings.e1HealthProbeHost, "router_stage_placeholder_invalid");
  const e1BackupProbeHost = validateSafeHostOrIp(bindings.e1BackupProbeHost, "router_stage_placeholder_invalid");
  const e2HealthProbeHost = validateSafeHostOrIp(bindings.e2HealthProbeHost, "router_stage_placeholder_invalid");

  const liveByPath = new Map(
    overlay.lines.filter((line) => line.purpose === "live").map((line) => [line.path, line]),
  );
  const r1e1 = liveByPath.get("R1E1");
  const r2e1 = liveByPath.get("R2E1");
  const r1e2 = liveByPath.get("R1E2");
  const r2e2 = liveByPath.get("R2E2");
  if (!r1e1 || !r2e1 || !r1e2 || !r2e2 || !r1e1.carrierHost || !r1e1.carrierPort || !r1e2.carrierHost || !r1e2.carrierPort) {
    reject("router_clone_delta_invalid", 400);
  }

  const e1Role = overlay.wireguardRoles.find((r) => r.role === "e1_business");
  const e2Role = overlay.wireguardRoles.find((r) => r.role === "e2_business");
  if (!e1Role || !e2Role) reject("router_clone_delta_invalid", 400);

  const values: Readonly<Record<string, string | number>> = {
    E1_CARRIER_HOST: r1e1.carrierHost,
    E1_CARRIER_PORT: r1e1.carrierPort,
    E2_CARRIER_HOST: r1e2.carrierHost,
    E2_CARRIER_PORT: r1e2.carrierPort,
    R1_TRANSPORT_HOST: r1e1.relayHost,
    R1_TRANSPORT_PORT: r1e1.relayPort,
    R2_TRANSPORT_HOST: r2e1.relayHost,
    R2_TRANSPORT_PORT: r2e1.relayPort,
    R1_LIVE_E1_UUID: r1e1.clientUuid,
    R2_LIVE_E1_UUID: r2e1.clientUuid,
    R1_LIVE_E2_UUID: r1e2.clientUuid,
    R2_LIVE_E2_UUID: r2e2.clientUuid,
    R1_SNI: r1Reality.serverName,
    R1_REALITY_PUBKEY: r1Reality.realityPublicKey,
    R1_SHORTID: r1Reality.shortId,
    R2_SNI: r2Reality.serverName,
    R2_REALITY_PUBKEY: r2Reality.realityPublicKey,
    R2_SHORTID: r2Reality.shortId,
    ROUTER_WAN_IF: wanIf,
    NTP_PRIMARY_HOST: master.layout.ntpPrimaryHost,
    NTP_SECONDARY_HOST: master.layout.ntpSecondaryHost,
    XRAY_BINARY_PATH: master.softwareBase.xrayBinaryPath,
    CARRIER_CONFIG_PATH: master.layout.carrierConfigPath,
    DEVICE_UDP_TUNING_SCRIPT_PATH: master.layout.udpTuningScriptPath,
    E1_SERVER_PUBKEY: e1Role.exitServerPublicKey,
    E2_SERVER_PUBKEY: e2Role.exitServerPublicKey,
    PRIVATE_RUNTIME_DIRECTORY: master.layout.runtimeDir,
    NFT_GUARD_TABLE: master.layout.nftGuardTable,
    WG_PRIMARY_INTERFACE: master.layout.wgPrimaryInterface,
    WG_PROBE_INTERFACE: master.layout.wgProbeInterface,
    WG_STANDBY_INTERFACE: master.layout.wgStandbyInterface,
    LIVE_POLICY_TABLE: master.layout.livePolicyTable,
    LIVE_CLIENT_CIDR: liveClientCidr,
    E1_HEALTH_PROBE_HOST: e1HealthProbeHost,
    E1_BACKUP_PROBE_HOST: e1BackupProbeHost,
    E2_HEALTH_PROBE_HOST: e2HealthProbeHost,
    WAN_HEALTH_PROBE_HOST: master.layout.wanHealthProbeHost,
    ROUTE_CONTROLLER_PATH: master.layout.routeControllerPath,
    CARRIER_SERVICE_PATH: master.layout.carrierServicePath,
    WATCHDOG_PATH: master.layout.watchdogPath,
  };

  const renderedFiles: Xr30MaterializedConfigFile[] = [];
  const targetRelPathByComponent: Readonly<Record<string, { readonly path: string; readonly mode: "0600" | "0700" }>> = {
    carrierMapping: { path: "xray-live/live-tunnel.json", mode: "0600" },
    carrierService: { path: "init.d/sing-box-live", mode: "0700" },
    routeController: { path: "bin/wg-roam-ctl.sh", mode: "0700" },
    watchdog: { path: "bin/wg-roam.sh", mode: "0700" },
    watchdogService: { path: "init.d/wg-roam", mode: "0700" },
  };

  for (const tpl of ROUTER_BLUEPRINT_BODIES) {
    const target = targetRelPathByComponent[tpl.component];
    if (!target) reject("router_master_template_unknown", 409);
    const content = renderTemplateStrict(tpl.body, tpl.syntax, values);
    renderedFiles.push(
      Object.freeze({
        relativePath: target.path,
        mode: target.mode,
        syntax: tpl.syntax,
        content,
        sha256: sha256Hex(content),
      }),
    );
  }

  // WireGuard public peer manifest (private keys stay strictly on device, never exported).
  const wgPeersPublicContent =
    JSON.stringify(
      {
        schemaVersion: 1,
        devicePrivateKeysIncluded: false,
        freshDeviceIdentityOnDevice: true,
        localPrivateKeyPolicy: "device_generated_local_0600_only",
        interfaces: {
          e1_business: master.layout.wgPrimaryInterface,
          e1_probe: master.layout.wgProbeInterface,
          e2_business: master.layout.wgStandbyInterface,
        },
        roles: overlay.wireguardRoles,
        dailyLines: overlay.lines.filter((line) => line.purpose === "daily"),
      },
      null,
      2,
    ) + "\n";
  for (const check of FORBIDDEN_RENDERED_PATTERNS) {
    if (check.re.test(wgPeersPublicContent)) reject(check.code, 409);
  }
  renderedFiles.push(
    Object.freeze({
      relativePath: "wireguard/peers-public.json",
      mode: "0600",
      syntax: "json",
      content: wgPeersPublicContent,
      sha256: sha256Hex(wgPeersPublicContent),
    }),
  );

  const materializedAt = now.toISOString();
  const stageBundleSha256 = sha256Hex(
    JSON.stringify({
      masterSha256: master.masterSha256,
      overlaySha256: overlay.overlaySha256,
      scope: overlay.scope,
      files: renderedFiles.map((f) => [f.relativePath, f.mode, f.sha256]),
    }),
  );

  const stageManifestContent =
    JSON.stringify(
      {
        kind: XR30_STAGED_ORDER_KIND,
        schemaVersion: 1,
        stagedOnly: true,
        activated: false,
        isSynthetic: master.isSynthetic,
        devicePrivateKeysIncluded: false,
        touchesSystemNetworkConfig: false,
        independentSixRequiredForActivation: true,
        masterSha256: master.masterSha256,
        overlaySha256: overlay.overlaySha256,
        scope: overlay.scope,
        approvedServices: master.approvedServices,
        materializedAt,
        stageBundleSha256,
        files: renderedFiles.map((f) => ({
          relativePath: f.relativePath,
          mode: f.mode,
          sha256: f.sha256,
        })),
      },
      null,
      2,
    ) + "\n";

  renderedFiles.push(
    Object.freeze({
      relativePath: XR30_STAGE_MANIFEST_PATH,
      mode: "0600",
      syntax: "json",
      content: stageManifestContent,
      sha256: sha256Hex(stageManifestContent),
    }),
  );

  return Object.freeze({
    kind: XR30_STAGED_ORDER_KIND,
    schemaVersion: 1,
    stagedOnly: true,
    activated: false,
    isSynthetic: master.isSynthetic,
    devicePrivateKeysIncluded: false,
    touchesSystemNetworkConfig: false,
    independentSixRequiredForActivation: true,
    masterSha256: master.masterSha256,
    overlaySha256: overlay.overlaySha256,
    scope: overlay.scope,
    files: Object.freeze(renderedFiles),
    materializedAt,
    stageBundleSha256,
  });
}

function assertPrivateStagingRoot(stageRoot: string): string {
  if (!isAbsolute(stageRoot) || stageRoot.includes("..")) {
    reject("router_stage_root_untrusted", 400);
  }
  const norm = posix.normalize(stageRoot);
  for (const active of FORBIDDEN_ACTIVE_STAGE_ROOTS) {
    if (norm === active || norm.startsWith(`${active}/`)) {
      reject("router_stage_active_system_path_forbidden", 400);
    }
  }
  const st = lstatSync(stageRoot);
  if (
    !st.isDirectory() ||
    st.isSymbolicLink() ||
    (st.mode & 0o077) !== 0 ||
    (typeof process.getuid === "function" && st.uid !== process.getuid())
  ) {
    reject("router_stage_root_untrusted", 400);
  }
  const real = realpathSync(stageRoot);
  if (real !== stageRoot) {
    reject("router_stage_root_untrusted", 400);
  }
  return real;
}

function ensureOwnedSubdirNoSymlink(root: string, relDir: string): string {
  if (relDir === "." || relDir === "") return root;
  const parts = relDir.split("/").filter(Boolean);
  let cur = root;
  for (const part of parts) {
    if (part === "." || part === ".." || SHELL_META_RE.test(part)) {
      reject("router_stage_path_invalid", 400);
    }
    cur = join(cur, part);
    let st: ReturnType<typeof lstatSync> | null = null;
    try {
      st = lstatSync(cur);
    } catch (error) {
      if ((error as NodeJS.ErrnoException)?.code !== "ENOENT") throw error;
    }
    if (st === null) {
      mkdirSync(cur, { mode: 0o700 });
      st = lstatSync(cur);
    }
    if (
      !st.isDirectory() ||
      st.isSymbolicLink() ||
      (st.mode & 0o077) !== 0 ||
      (typeof process.getuid === "function" && st.uid !== process.getuid())
    ) {
      reject("router_stage_foreign_or_symlink_collision", 409);
    }
  }
  return cur;
}

function readExistingRegularOwnedFile(fullPath: string): string | null {
  let st: ReturnType<typeof lstatSync>;
  try {
    st = lstatSync(fullPath);
  } catch (error) {
    if ((error as NodeJS.ErrnoException)?.code === "ENOENT") return null;
    throw error;
  }
  if (
    !st.isFile() ||
    st.isSymbolicLink() ||
    st.nlink !== 1 ||
    (typeof process.getuid === "function" && st.uid !== process.getuid())
  ) {
    reject("router_stage_foreign_or_symlink_collision", 409);
  }
  const fd = openSync(fullPath, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    return readFileSync(fd, "utf8");
  } finally {
    closeSync(fd);
  }
}

function atomicNoClobberPublish(targetPath: string, content: string, modeOctal: number): void {
  const dir = dirname(targetPath);
  const tmpPath = join(dir, `.nsp-stage.${randomBytes(8).toString("hex")}.tmp`);
  let tmpCreated = false;
  try {
    const fd = openSync(tmpPath, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, modeOctal);
    tmpCreated = true;
    try {
      const stat = fstatSync(fd);
      if (!stat.isFile()) reject("router_stage_foreign_or_symlink_collision", 409);
      fchmodSync(fd, modeOctal);
      const buf = Buffer.from(content, "utf8");
      let offset = 0;
      while (offset < buf.length) {
        offset += writeSync(fd, buf, offset, buf.length - offset);
      }
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    try {
      linkSync(tmpPath, targetPath);
    } catch (error) {
      if ((error as NodeJS.ErrnoException)?.code === "EEXIST") {
        reject("router_stage_existing_conflict", 409);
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
}

/**
 * Atomically stages materialized XR30 config files into an isolated private 0700 staging directory.
 * - Never writes to active /etc or OS directories.
 * - Preserves exact same-bundle idempotence without modifying files.
 * - Refuses any foreign, symlinked, corrupted, or conflicting existing file byte-for-byte unchanged.
 * - Uses O_EXCL + fsyncSync + no-clobber linkSync for every file; never unlinks valid existing state.
 */
export function stageXr30MaterializedConfigs(
  materialized: Xr30MaterializedOrderConfigs,
  options: {
    readonly stageRoot: string;
  },
): Xr30StageWriteResult {
  if (
    materialized.kind !== XR30_STAGED_ORDER_KIND ||
    materialized.stagedOnly !== true ||
    materialized.activated !== false ||
    materialized.devicePrivateKeysIncluded !== false ||
    materialized.touchesSystemNetworkConfig !== false ||
    materialized.independentSixRequiredForActivation !== true
  ) {
    reject("router_stage_bundle_invalid", 400);
  }

  const root = assertPrivateStagingRoot(options.stageRoot);
  for (const f of materialized.files) {
    if (!SAFE_REL_PATH_RE.test(f.relativePath) || f.relativePath.includes("..") || sha256Hex(f.content) !== f.sha256) {
      reject("router_stage_bundle_invalid", 400);
    }
  }

  // Check if target directory already holds files: allow ONLY exact full same-bundle idempotence!
  const manifestPath = join(root, XR30_STAGE_MANIFEST_PATH);
  const existingManifestRaw = readExistingRegularOwnedFile(manifestPath);
  if (existingManifestRaw !== null) {
    let parsed: {
      readonly kind?: unknown;
      readonly stageBundleSha256?: unknown;
      readonly masterSha256?: unknown;
      readonly overlaySha256?: unknown;
      readonly scope?: { readonly deliveryId?: unknown; readonly deviceId?: unknown; readonly generation?: unknown; readonly configurationVersion?: unknown };
    };
    try {
      parsed = JSON.parse(existingManifestRaw) as typeof parsed;
    } catch {
      reject("router_stage_existing_conflict", 409);
    }
    if (
      parsed.kind !== XR30_STAGED_ORDER_KIND ||
      parsed.stageBundleSha256 !== materialized.stageBundleSha256 ||
      parsed.masterSha256 !== materialized.masterSha256 ||
      parsed.overlaySha256 !== materialized.overlaySha256 ||
      parsed.scope?.deliveryId !== materialized.scope.deliveryId ||
      parsed.scope?.deviceId !== materialized.scope.deviceId ||
      parsed.scope?.generation !== materialized.scope.generation ||
      parsed.scope?.configurationVersion !== materialized.scope.configurationVersion
    ) {
      reject("router_stage_existing_conflict", 409);
    }
    for (const f of materialized.files) {
      const existingFile = readExistingRegularOwnedFile(join(root, f.relativePath));
      if (existingFile !== f.content) {
        reject("router_stage_existing_conflict", 409);
      }
    }
    return {
      status: "idempotent_noop",
      staged: false,
      activated: false,
      stageRoot: root,
      manifestPath,
      stageBundleSha256: materialized.stageBundleSha256,
      fileCount: materialized.files.length,
    };
  }

  // Read-only pre-check: ensure NO parent is a symlink/non-owned dir and NO target file collides BEFORE creating subdirs.
  for (const f of materialized.files) {
    const relDir = dirname(f.relativePath);
    const parts = relDir === "." ? [] : relDir.split("/").filter(Boolean);
    let cur = root;
    let dirExists = true;
    for (const part of parts) {
      if (part === "." || part === ".." || SHELL_META_RE.test(part)) {
        reject("router_stage_path_invalid", 400);
      }
      cur = join(cur, part);
      let st: ReturnType<typeof lstatSync> | null = null;
      try {
        st = lstatSync(cur);
      } catch (error) {
        if ((error as NodeJS.ErrnoException)?.code !== "ENOENT") throw error;
      }
      if (st === null) {
        dirExists = false;
        break;
      }
      if (
        !st.isDirectory() ||
        st.isSymbolicLink() ||
        (st.mode & 0o077) !== 0 ||
        (typeof process.getuid === "function" && st.uid !== process.getuid())
      ) {
        reject("router_stage_foreign_or_symlink_collision", 409);
      }
    }
    if (dirExists) {
      const fullPath = join(cur, posix.basename(f.relativePath));
      let st: ReturnType<typeof lstatSync> | null = null;
      try {
        st = lstatSync(fullPath);
      } catch (error) {
        if ((error as NodeJS.ErrnoException)?.code !== "ENOENT") throw error;
      }
      if (st !== null) {
        reject("router_stage_foreign_or_symlink_collision", 409);
      }
    }
  }

  // Publish all non-manifest config files first, then publish stage-manifest.json last as commit marker.
  const ordered = [
    ...materialized.files.filter((f) => f.relativePath !== XR30_STAGE_MANIFEST_PATH),
    ...materialized.files.filter((f) => f.relativePath === XR30_STAGE_MANIFEST_PATH),
  ];
  for (const f of ordered) {
    const parent = ensureOwnedSubdirNoSymlink(root, dirname(f.relativePath));
    const fullPath = join(parent, posix.basename(f.relativePath));
    atomicNoClobberPublish(fullPath, f.content, f.mode === "0700" ? 0o700 : 0o600);
  }

  return {
    status: "staged",
    staged: true,
    activated: false,
    stageRoot: root,
    manifestPath,
    stageBundleSha256: materialized.stageBundleSha256,
    fileCount: materialized.files.length,
  };
}

export interface Xr30BoundCombinationProfile {
  readonly board: typeof XR30_VERIFIED_SOFTWARE_BASE_PROFILE.board;
  readonly r1Relay: {
    readonly host: string;
    readonly port: number;
    readonly serverName: string;
    readonly realityPublicKey: string;
    readonly shortId: string;
  };
  readonly r2Relay: {
    readonly host: string;
    readonly port: number;
    readonly serverName: string;
    readonly realityPublicKey: string;
    readonly shortId: string;
  };
  readonly e1Carrier: {
    readonly host: string;
    readonly port: number;
    readonly serverPublicKey: string;
  };
  readonly e2Carrier: {
    readonly host: string;
    readonly port: number;
    readonly serverPublicKey: string;
  };
  readonly wanInterface: string;
  readonly liveClientCidr: string;
  readonly e1HealthProbeHost?: string;
  readonly e1BackupProbeHost?: string;
  readonly e2HealthProbeHost?: string;
}

export interface Xr30StandardSampleDeviceLayoutConfig {
  readonly liveDnsVip: string;
  readonly liveGatewayIp?: string;
  readonly fallbackGatewayIp: string;
  readonly clientTag: string;
  readonly wanUpMbit?: string;
  readonly freshNewDeviceWlan?: {
    readonly enabled: true;
    readonly freshNewDeviceScope: true;
    readonly radioDevice: "radio1";
    readonly uplinkPinnedByManager: true;
    readonly liveSsidRef: string;
    readonly dailySsidRef: string;
    readonly localPskSecretFile?: string;
  };
  readonly passwall2Options?: {
    readonly probeIntervalSeconds?: number;
    readonly approvedProbeUrl?: string;
    readonly noAppleRelay?: {
      readonly enabled: true;
      readonly approvedDomains: readonly string[];
      readonly targetNode: "_direct" | "nsp_pw_ha" | "_blackhole";
    };
    readonly originalSharedLanProfile?: Xr30Passwall2OriginalSharedLanProfileInput;
  };
  readonly localSecretRefs?: {
    readonly wg0KeyFile?: string;
    readonly wgProbeKeyFile?: string;
    readonly wg1KeyFile?: string;
    readonly alertWebhookSecretFile?: string;
  };
  /**
   * Explicit per-tenant device feature authorizations (ALL default false; never grants real prod privileges
   * when omitted; requires matching device-local 0600 secrets where applicable).
   */
  readonly tenantLocalFeatureAuthorizations?: {
    readonly wlanEnable?: boolean;
    readonly alert?: boolean;
    readonly passwall2GlobalSelection?: boolean;
    readonly recorder?: boolean;
  };
}

/**
 * Opt-in XR30 standard persistent sample profile in the sealed provider config.
 * Default omitted/off keeps legacy 7-file staging/delivery 100% unchanged.
 * Contains ONLY non-secret new-device layout and device-local 0600 secret path refs.
 */
export interface Xr30StandardSampleProfileConfig {
  readonly enabled: true;
  /** Isolated private 0700 staging root for order-bound standard supplements (strictly distinct from 7-file stagingRoot). */
  readonly supplementStagingRoot: string;
  readonly deviceLayout: Xr30StandardSampleDeviceLayoutConfig;
}

export interface Xr30CatalogRelayEndpoint {
  readonly host: string;
  readonly port: number;
  readonly serverName: string;
  readonly realityPublicKey: string;
  readonly shortId: string;
}

export interface Xr30CatalogCarrierEndpoint {
  readonly host: string;
  readonly port: number;
  readonly serverPublicKey: string;
}

export interface TrustedXr30RuntimeMasterProviderConfig {
  readonly manifestPath: string;
  readonly manifestSha256: string;
  readonly stagingRoot: string;
  readonly layout?: Xr30ReusableRuntimeLayoutInput;
  readonly boundCombinations?: readonly Xr30BoundCombinationProfile[];
  /** Non-Cartesian per-node catalogs: any 2 relays + any 2 US residential exits resolve automatically! */
  readonly relays?: readonly Xr30CatalogRelayEndpoint[];
  readonly carriers?: readonly Xr30CatalogCarrierEndpoint[];
  readonly defaultWanInterface?: string;
  readonly defaultLiveClientCidr?: string;
  readonly standardProfile?: Xr30StandardSampleProfileConfig;
}

export interface TrustedXr30RuntimeMasterProvider {
  readonly master: Xr30ComposedRuntimeMaster;
  readonly manifestPath: string;
  readonly manifestSha256: string;
  readonly stagingRoot: string;
  readonly boundCombinations: readonly Xr30BoundCombinationProfile[];
  readonly relays?: readonly Xr30CatalogRelayEndpoint[];
  readonly carriers?: readonly Xr30CatalogCarrierEndpoint[];
  readonly defaultWanInterface?: string;
  readonly defaultLiveClientCidr?: string;
  readonly standardProfile?: Xr30StandardSampleProfileConfig;
}

export interface Xr30StagedOrderReadbackSummary {
  readonly status: "staged_readback_verified" | "readback_mismatch";
  readonly stagedOnly: true;
  readonly activated: false;
  readonly isSynthetic: boolean;
  readonly masterSha256: string;
  readonly overlaySha256: string | null;
  readonly stageBundleSha256: string | null;
  readonly fileCount: number;
  readonly materializedAt: string | null;
  readonly deliveryId: string;
  readonly deviceId: string;
  readonly generation: number;
  readonly configurationVersion: string;
  readonly mismatchReason?: string;
}

export interface Xr30StageBoundOrderInput {
  readonly r1Reality: {
    readonly serverName: string;
    readonly realityPublicKey: string;
    readonly shortId: string;
  };
  readonly r2Reality: {
    readonly serverName: string;
    readonly realityPublicKey: string;
    readonly shortId: string;
  };
  readonly exitServerPublicKeys: {
    readonly E1: string;
    readonly E2: string;
  };
  readonly wanInterface: string;
  readonly liveClientCidr: string;
  readonly e1HealthProbeHost?: string;
  readonly e1BackupProbeHost?: string;
  readonly e2HealthProbeHost?: string;
}

const CRED_FILENAME_RE = /^[a-zA-Z0-9._-]{1,64}$/;
const SAFE_WG_KEY_B64_RE = /^[A-Za-z0-9+/]{43}=$/;

function validateWgPubKeyStrict(raw: unknown, code: string): string {
  if (typeof raw !== "string" || !SAFE_WG_KEY_B64_RE.test(raw)) reject(code, 400);
  const buf = Buffer.from(raw, "base64");
  if (buf.toString("base64") !== raw || buf.length !== 32 || buf.equals(Buffer.alloc(32))) {
    reject(code, 400);
  }
  return raw;
}

function validatePortStrict(raw: unknown, code: string): number {
  if (typeof raw !== "number" || !Number.isSafeInteger(raw) || raw < 1 || raw > 65_535) {
    reject(code, 400);
  }
  return raw;
}

function validateBoundCombinationProfile(raw: unknown): Xr30BoundCombinationProfile {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    reject("router_master_combination_invalid", 400);
  }
  const c = raw as Partial<Xr30BoundCombinationProfile>;
  if (c.board !== XR30_VERIFIED_SOFTWARE_BASE_PROFILE.board) {
    reject("router_master_combination_board_incompatible", 400);
  }
  const missing: string[] = [];
  const r1Reality = validateRealityBinding(c.r1Relay, "R1", missing);
  const r2Reality = validateRealityBinding(c.r2Relay, "R2", missing);
  if (missing.length > 0 || !r1Reality || !r2Reality || !c.r1Relay || !c.r2Relay || !c.e1Carrier || !c.e2Carrier) {
    reject("router_master_combination_invalid", 400);
  }
  const r1Host = validateSafeHostOrIp(c.r1Relay.host, "router_master_combination_invalid");
  const r1Port = validatePortStrict(c.r1Relay.port, "router_master_combination_invalid");
  const r2Host = validateSafeHostOrIp(c.r2Relay.host, "router_master_combination_invalid");
  const r2Port = validatePortStrict(c.r2Relay.port, "router_master_combination_invalid");
  const e1Host = validateSafeHostOrIp(c.e1Carrier.host, "router_master_combination_invalid");
  const e1Port = validatePortStrict(c.e1Carrier.port, "router_master_combination_invalid");
  const e1Pub = validateWgPubKeyStrict(c.e1Carrier.serverPublicKey, "router_master_combination_invalid");
  const e2Host = validateSafeHostOrIp(c.e2Carrier.host, "router_master_combination_invalid");
  const e2Port = validatePortStrict(c.e2Carrier.port, "router_master_combination_invalid");
  const e2Pub = validateWgPubKeyStrict(c.e2Carrier.serverPublicKey, "router_master_combination_invalid");
  const wanInterface = validateSafeInterface(c.wanInterface, "router_master_combination_invalid");
  const liveClientCidr = validateIpv4Cidr(c.liveClientCidr, "router_master_combination_invalid");
  const e1HealthProbeHost =
    c.e1HealthProbeHost !== undefined
      ? validateSafeHostOrIp(c.e1HealthProbeHost, "router_master_combination_invalid")
      : undefined;
  const e1BackupProbeHost =
    c.e1BackupProbeHost !== undefined
      ? validateSafeHostOrIp(c.e1BackupProbeHost, "router_master_combination_invalid")
      : undefined;
  const e2HealthProbeHost =
    c.e2HealthProbeHost !== undefined
      ? validateSafeHostOrIp(c.e2HealthProbeHost, "router_master_combination_invalid")
      : undefined;

  return Object.freeze({
    board: XR30_VERIFIED_SOFTWARE_BASE_PROFILE.board,
    r1Relay: Object.freeze({ host: r1Host, port: r1Port, ...r1Reality }),
    r2Relay: Object.freeze({ host: r2Host, port: r2Port, ...r2Reality }),
    e1Carrier: Object.freeze({ host: e1Host, port: e1Port, serverPublicKey: e1Pub }),
    e2Carrier: Object.freeze({ host: e2Host, port: e2Port, serverPublicKey: e2Pub }),
    wanInterface,
    liveClientCidr,
    ...(e1HealthProbeHost !== undefined ? { e1HealthProbeHost } : {}),
    ...(e1BackupProbeHost !== undefined ? { e1BackupProbeHost } : {}),
    ...(e2HealthProbeHost !== undefined ? { e2HealthProbeHost } : {}),
  });
}

function readSealedPrivateJsonFile(fullPath: string, maxBytes: number): { readonly raw: Buffer; readonly text: string } {
  if (!isAbsolute(fullPath) || fullPath.includes("..")) {
    reject("router_master_provider_config_invalid", 400);
  }
  const st = lstatSync(fullPath);
  if (
    !st.isFile() ||
    st.isSymbolicLink() ||
    st.nlink !== 1 ||
    (st.mode & 0o777) !== 0o600 ||
    (typeof process.getuid === "function" && st.uid !== process.getuid()) ||
    st.size < 2 ||
    st.size > maxBytes
  ) {
    reject("router_master_provider_file_untrusted", 409);
  }
  const fd = openSync(fullPath, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const fstat = fstatSync(fd);
    if (!fstat.isFile() || (fstat.mode & 0o777) !== 0o600 || fstat.size > maxBytes) {
      reject("router_master_provider_file_untrusted", 409);
    }
    const raw = readFileSync(fd);
    return { raw, text: raw.toString("utf8") };
  } finally {
    closeSync(fd);
  }
}

/**
 * Opt-in local trusted provider loader for Auth startup.
 * Reads sealed 0600 provider config from CREDENTIALS_DIRECTORY, verifies exact SHA256
 * and 0600 ownership of the reviewed XR30 opkg manifest file, composes the runtime master,
 * and validates the fixed private 0700 staging root (never active system dirs).
 */
export function loadTrustedXr30RuntimeMasterProvider(
  credentialDirectory: string | undefined,
  filename = "router_xr30_runtime_master",
): TrustedXr30RuntimeMasterProvider {
  if (!credentialDirectory || !isAbsolute(credentialDirectory) || !CRED_FILENAME_RE.test(filename)) {
    reject("router_master_provider_unconfigured", 409);
  }
  const dirStat = lstatSync(credentialDirectory);
  if (
    !dirStat.isDirectory() ||
    dirStat.isSymbolicLink() ||
    (dirStat.mode & 0o077) !== 0 ||
    (typeof process.getuid === "function" && dirStat.uid !== process.getuid())
  ) {
    reject("router_master_provider_file_untrusted", 409);
  }
  const { text } = readSealedPrivateJsonFile(join(credentialDirectory, filename), 32_768);
  const parsed = JSON.parse(text) as Partial<TrustedXr30RuntimeMasterProviderConfig>;
  if (
    !parsed ||
    typeof parsed !== "object" ||
    Array.isArray(parsed) ||
    typeof parsed.manifestPath !== "string" ||
    typeof parsed.manifestSha256 !== "string" ||
    !HEX_64_RE.test(parsed.manifestSha256) ||
    typeof parsed.stagingRoot !== "string"
  ) {
    reject("router_master_provider_config_invalid", 400);
  }
  const stagingRoot = assertPrivateStagingRoot(parsed.stagingRoot);
  const manifestFile = readSealedPrivateJsonFile(parsed.manifestPath, 256 * 1024);
  const actualSha = sha256Hex(manifestFile.raw);
  if (actualSha !== parsed.manifestSha256) {
    reject("router_master_manifest_digest_mismatch", 409);
  }
  const manifestJson: unknown = JSON.parse(manifestFile.text);
  const master = composeXr30RuntimeConfigMaster(manifestJson, parsed.layout);
  const boundCombinations: Xr30BoundCombinationProfile[] = [];
  if (parsed.boundCombinations !== undefined) {
    if (!Array.isArray(parsed.boundCombinations) || parsed.boundCombinations.length > 64) {
      reject("router_master_combination_invalid", 400);
    }
    const seenKeys = new Set<string>();
    for (const rawCombo of parsed.boundCombinations) {
      const combo = validateBoundCombinationProfile(rawCombo);
      const comboKey = [
        combo.board,
        `${combo.r1Relay.host}:${combo.r1Relay.port}`,
        `${combo.r2Relay.host}:${combo.r2Relay.port}`,
        `${combo.e1Carrier.host}:${combo.e1Carrier.port}`,
        `${combo.e2Carrier.host}:${combo.e2Carrier.port}`,
      ].join("|");
      if (seenKeys.has(comboKey)) {
        reject("router_master_combination_duplicate", 400);
      }
      seenKeys.add(comboKey);
      boundCombinations.push(combo);
    }
  }

  let validatedStandardProfile: Xr30StandardSampleProfileConfig | undefined;
  if (parsed.standardProfile !== undefined) {
    const sp = parsed.standardProfile as Partial<Xr30StandardSampleProfileConfig>;
    if (
      !sp ||
      typeof sp !== "object" ||
      Array.isArray(sp) ||
      sp.enabled !== true ||
      typeof sp.supplementStagingRoot !== "string" ||
      !sp.deviceLayout ||
      typeof sp.deviceLayout !== "object" ||
      Array.isArray(sp.deviceLayout)
    ) {
      reject("router_master_standard_profile_invalid", 400);
    }
    const allowedProfileKeys = new Set(["enabled", "supplementStagingRoot", "deviceLayout"]);
    if (Object.keys(sp).some((k) => !allowedProfileKeys.has(k))) {
      reject("router_master_standard_profile_invalid", 400);
    }
    const suppRoot = assertPrivateStagingRoot(sp.supplementStagingRoot);
    if (
      suppRoot === stagingRoot ||
      suppRoot.startsWith(`${stagingRoot}/`) ||
      stagingRoot.startsWith(`${suppRoot}/`)
    ) {
      reject("router_master_standard_profile_root_overlap", 409);
    }
    const dl = sp.deviceLayout as unknown as Record<string, unknown>;
    const allowedLayoutKeys = new Set([
      "liveDnsVip",
      "liveGatewayIp",
      "fallbackGatewayIp",
      "clientTag",
      "wanUpMbit",
      "freshNewDeviceWlan",
      "passwall2Options",
      "localSecretRefs",
      "tenantLocalFeatureAuthorizations",
    ]);
    if (
      Object.keys(dl).some((k) => !allowedLayoutKeys.has(k)) ||
      typeof dl.liveDnsVip !== "string" ||
      typeof dl.fallbackGatewayIp !== "string" ||
      typeof dl.clientTag !== "string"
    ) {
      reject("router_master_standard_profile_invalid", 400);
    }
    if (dl.freshNewDeviceWlan !== undefined && typeof dl.liveGatewayIp !== "string") {
      reject("router_master_standard_profile_invalid", 400);
    }
    if (dl.passwall2Options !== undefined) {
      if (!dl.passwall2Options || typeof dl.passwall2Options !== "object" || Array.isArray(dl.passwall2Options)) {
        reject("router_master_standard_profile_invalid", 400);
      }
      const pw2 = dl.passwall2Options as Record<string, unknown>;
      const allowedPw2Keys = new Set(["probeIntervalSeconds", "approvedProbeUrl", "noAppleRelay", "originalSharedLanProfile"]);
      if (Object.keys(pw2).some((k) => !allowedPw2Keys.has(k))) {
        reject("router_master_standard_profile_invalid", 400);
      }
      if (pw2.originalSharedLanProfile !== undefined) {
        if (
          !pw2.originalSharedLanProfile ||
          typeof pw2.originalSharedLanProfile !== "object" ||
          Array.isArray(pw2.originalSharedLanProfile)
        ) {
          reject("router_master_standard_profile_invalid", 400);
        }
        const shared = pw2.originalSharedLanProfile as Record<string, unknown>;
        const allowedSharedKeys = new Set([
          "enabled",
          "board",
          "passwall2Version",
          "ownerApprovedSharedLanProxy",
          "localhostProxyDisabled",
          "geoviewDisabled",
          "keepManagementAndTailscaleDirect",
        ]);
        if (
          Object.keys(shared).some((k) => !allowedSharedKeys.has(k)) ||
          shared.enabled !== true ||
          shared.board !== "cmcc,xr30-emmc" ||
          shared.passwall2Version !== "26.9.16-r131" ||
          shared.ownerApprovedSharedLanProxy !== true ||
          shared.localhostProxyDisabled !== true ||
          shared.geoviewDisabled !== true ||
          shared.keepManagementAndTailscaleDirect !== true
        ) {
          reject("router_master_standard_profile_invalid", 400);
        }
      }
    }
    if (dl.tenantLocalFeatureAuthorizations !== undefined) {
      if (
        !dl.tenantLocalFeatureAuthorizations ||
        typeof dl.tenantLocalFeatureAuthorizations !== "object" ||
        Array.isArray(dl.tenantLocalFeatureAuthorizations)
      ) {
        reject("router_master_standard_profile_invalid", 400);
      }
      const authz = dl.tenantLocalFeatureAuthorizations as Record<string, unknown>;
      const allowedAuthzKeys = new Set(["wlanEnable", "alert", "passwall2GlobalSelection", "recorder"]);
      if (
        Object.keys(authz).some((k) => !allowedAuthzKeys.has(k)) ||
        Object.values(authz).some((v) => v !== undefined && typeof v !== "boolean")
      ) {
        reject("router_master_standard_profile_invalid", 400);
      }
    }
    validatedStandardProfile = Object.freeze({
      enabled: true,
      supplementStagingRoot: suppRoot,
      deviceLayout: Object.freeze({ ...sp.deviceLayout }),
    });
    // Standard sample profile MUST explicitly declare the §5.1 WireGuard interface trio (wg0 / wg_probe / wg1)
    // in sealed `layout` rather than inheriting legacy defaults (wg0 / wg1 / wg2).
    if (
      parsed.layout?.wgPrimaryInterface !== XR30_STANDARD_SAMPLE_WG_LAYOUT.wgPrimaryInterface ||
      parsed.layout?.wgProbeInterface !== XR30_STANDARD_SAMPLE_WG_LAYOUT.wgProbeInterface ||
      parsed.layout?.wgStandbyInterface !== XR30_STANDARD_SAMPLE_WG_LAYOUT.wgStandbyInterface ||
      master.layout.wgPrimaryInterface !== XR30_STANDARD_SAMPLE_WG_LAYOUT.wgPrimaryInterface ||
      master.layout.wgProbeInterface !== XR30_STANDARD_SAMPLE_WG_LAYOUT.wgProbeInterface ||
      master.layout.wgStandbyInterface !== XR30_STANDARD_SAMPLE_WG_LAYOUT.wgStandbyInterface
    ) {
      reject("router_master_standard_wg_layout_mismatch", 409);
    }
  }

  const catalogRelays: Xr30CatalogRelayEndpoint[] = [];
  if (parsed.relays !== undefined) {
    if (!Array.isArray(parsed.relays) || parsed.relays.length > 256) {
      reject("router_master_combination_invalid", 400);
    }
    for (const rRaw of parsed.relays) {
      const missing: string[] = [];
      const reality = validateRealityBinding(rRaw, "R", missing);
      if (missing.length > 0 || !reality || !rRaw) {
        reject("router_master_combination_invalid", 400);
      }
      catalogRelays.push(
        Object.freeze({
          host: validateSafeHostOrIp(rRaw.host, "router_master_combination_invalid"),
          port: validatePortStrict(rRaw.port, "router_master_combination_invalid"),
          ...reality,
        }),
      );
    }
  }
  const catalogCarriers: Xr30CatalogCarrierEndpoint[] = [];
  if (parsed.carriers !== undefined) {
    if (!Array.isArray(parsed.carriers) || parsed.carriers.length > 1024) {
      reject("router_master_combination_invalid", 400);
    }
    for (const cRaw of parsed.carriers) {
      if (!cRaw || typeof cRaw !== "object" || Array.isArray(cRaw)) {
        reject("router_master_combination_invalid", 400);
      }
      catalogCarriers.push(
        Object.freeze({
          host: validateSafeHostOrIp(cRaw.host, "router_master_combination_invalid"),
          port: validatePortStrict(cRaw.port, "router_master_combination_invalid"),
          serverPublicKey: validateWgPubKeyStrict(cRaw.serverPublicKey, "router_master_combination_invalid"),
        }),
      );
    }
  }
  const defaultWanInterface =
    parsed.defaultWanInterface !== undefined
      ? validateSafeInterface(parsed.defaultWanInterface, "router_master_combination_invalid")
      : "eth1";
  const defaultLiveClientCidr =
    parsed.defaultLiveClientCidr !== undefined
      ? validateIpv4Cidr(parsed.defaultLiveClientCidr, "router_master_combination_invalid")
      : "192.168.50.0/24";

  const loadedProvider: TrustedXr30RuntimeMasterProvider = Object.freeze({
    master,
    manifestPath: parsed.manifestPath,
    manifestSha256: actualSha,
    stagingRoot,
    boundCombinations: Object.freeze(boundCombinations),
    ...(catalogRelays.length > 0 ? { relays: Object.freeze(catalogRelays) } : {}),
    ...(catalogCarriers.length > 0 ? { carriers: Object.freeze(catalogCarriers) } : {}),
    defaultWanInterface,
    defaultLiveClientCidr,
    ...(validatedStandardProfile !== undefined ? { standardProfile: validatedStandardProfile } : {}),
  });
  return trackRuntimeMasterHotReload(loadedProvider, credentialDirectory, filename);
}

interface RuntimeMasterHotReloadState {
  readonly directory: string;
  readonly filename: string;
  mtimeMs: number;
  current: TrustedXr30RuntimeMasterProvider;
}

const runtimeMasterHotReloadMap = new WeakMap<TrustedXr30RuntimeMasterProvider, RuntimeMasterHotReloadState>();

export function trackRuntimeMasterHotReload(
  provider: TrustedXr30RuntimeMasterProvider,
  directory: string | undefined,
  filename = "router_xr30_runtime_master",
): TrustedXr30RuntimeMasterProvider {
  if (!directory) return provider;
  try {
    const st = lstatSync(join(directory, filename));
    runtimeMasterHotReloadMap.set(provider, {
      directory,
      filename,
      mtimeMs: st.mtimeMs,
      current: provider,
    });
  } catch {
    // Non-fatal
  }
  return provider;
}

export function resolveLiveRuntimeMasterProvider(
  provider: TrustedXr30RuntimeMasterProvider,
): TrustedXr30RuntimeMasterProvider {
  const tracked = runtimeMasterHotReloadMap.get(provider);
  if (!tracked) return provider;
  try {
    const st = lstatSync(join(tracked.directory, tracked.filename));
    if (st.mtimeMs !== tracked.mtimeMs) {
      const reloaded = loadTrustedXr30RuntimeMasterProvider(tracked.directory, tracked.filename);
      if (reloaded.master.masterSha256 === provider.master.masterSha256) {
        tracked.mtimeMs = st.mtimeMs;
        tracked.current = reloaded;
        runtimeMasterHotReloadMap.set(reloaded, tracked);
      }
    }
  } catch {
    // Keep last validated provider on transient atomic-rename race
  }
  return tracked.current;
}

export function resolveOrderStageSubdirName(scope: {
  readonly accountId: number;
  readonly generation: number;
  readonly configurationVersion: string;
}): string {
  if (
    !Number.isSafeInteger(scope.accountId) ||
    scope.accountId < 1 ||
    !Number.isSafeInteger(scope.generation) ||
    scope.generation < 1 ||
    !HEX_64_RE.test(scope.configurationVersion)
  ) {
    reject("router_stage_scope_invalid", 400);
  }
  return `order-${scope.accountId}-gen-${scope.generation}-${scope.configurationVersion.slice(0, 16)}`;
}

/**
 * Independently reads back staged native configs from the fixed private staging root,
 * verifying exact scope (account/delivery/device/generation/version/masterSha256),
 * every staged file's on-disk SHA256, and the overall stageBundleSha256.
 * Never returns file contents and never claims device execution.
 */
export function readXr30StagedOrderReadback(
  provider: TrustedXr30RuntimeMasterProvider,
  expected: {
    readonly accountId: number;
    readonly deliveryId: string;
    readonly deviceId: string;
    readonly generation: number;
    readonly configurationVersion: string;
  },
): Xr30StagedOrderReadbackSummary | null {
  const root = assertPrivateStagingRoot(provider.stagingRoot);
  const subName = resolveOrderStageSubdirName(expected);
  const orderDir = join(root, subName);
  let dirStat: ReturnType<typeof lstatSync>;
  try {
    dirStat = lstatSync(orderDir);
  } catch (error) {
    if ((error as NodeJS.ErrnoException)?.code === "ENOENT") return null;
    throw error;
  }
  const mismatch = (reason: string): Xr30StagedOrderReadbackSummary =>
    Object.freeze({
      status: "readback_mismatch",
      stagedOnly: true,
      activated: false,
      isSynthetic: provider.master.isSynthetic,
      masterSha256: provider.master.masterSha256,
      overlaySha256: null,
      stageBundleSha256: null,
      fileCount: 0,
      materializedAt: null,
      deliveryId: expected.deliveryId,
      deviceId: expected.deviceId,
      generation: expected.generation,
      configurationVersion: expected.configurationVersion,
      mismatchReason: reason,
    });

  if (
    !dirStat.isDirectory() ||
    dirStat.isSymbolicLink() ||
    (dirStat.mode & 0o077) !== 0 ||
    (typeof process.getuid === "function" && dirStat.uid !== process.getuid())
  ) {
    return mismatch("order_stage_dir_untrusted");
  }

  const manifestRaw = readExistingRegularOwnedFile(join(orderDir, XR30_STAGE_MANIFEST_PATH));
  if (manifestRaw === null) return null;

  let manifest: {
    readonly kind?: unknown;
    readonly stagedOnly?: unknown;
    readonly activated?: unknown;
    readonly isSynthetic?: unknown;
    readonly devicePrivateKeysIncluded?: unknown;
    readonly touchesSystemNetworkConfig?: unknown;
    readonly independentSixRequiredForActivation?: unknown;
    readonly masterSha256?: unknown;
    readonly overlaySha256?: unknown;
    readonly stageBundleSha256?: unknown;
    readonly materializedAt?: unknown;
    readonly scope?: {
      readonly accountId?: unknown;
      readonly deliveryId?: unknown;
      readonly deviceId?: unknown;
      readonly generation?: unknown;
      readonly configurationVersion?: unknown;
    };
    readonly files?: readonly { readonly relativePath?: unknown; readonly mode?: unknown; readonly sha256?: unknown }[];
  };
  try {
    manifest = JSON.parse(manifestRaw) as typeof manifest;
  } catch {
    return mismatch("stage_manifest_corrupt");
  }

  if (
    manifest.kind !== XR30_STAGED_ORDER_KIND ||
    manifest.stagedOnly !== true ||
    manifest.activated !== false ||
    manifest.devicePrivateKeysIncluded !== false ||
    manifest.touchesSystemNetworkConfig !== false ||
    manifest.independentSixRequiredForActivation !== true ||
    manifest.masterSha256 !== provider.master.masterSha256 ||
    typeof manifest.overlaySha256 !== "string" ||
    !HEX_64_RE.test(manifest.overlaySha256) ||
    typeof manifest.stageBundleSha256 !== "string" ||
    !HEX_64_RE.test(manifest.stageBundleSha256) ||
    typeof manifest.materializedAt !== "string" ||
    manifest.scope?.accountId !== expected.accountId ||
    manifest.scope?.deliveryId !== expected.deliveryId ||
    manifest.scope?.deviceId !== expected.deviceId ||
    manifest.scope?.generation !== expected.generation ||
    manifest.scope?.configurationVersion !== expected.configurationVersion ||
    !Array.isArray(manifest.files) ||
    manifest.files.length !== 6
  ) {
    return mismatch("stage_manifest_scope_or_contract_mismatch");
  }

  const verifiedTuples: [string, string, string][] = [];
  for (const entry of manifest.files) {
    if (
      typeof entry.relativePath !== "string" ||
      !SAFE_REL_PATH_RE.test(entry.relativePath) ||
      entry.relativePath.includes("..") ||
      (entry.mode !== "0600" && entry.mode !== "0700") ||
      typeof entry.sha256 !== "string" ||
      !HEX_64_RE.test(entry.sha256)
    ) {
      return mismatch("stage_file_entry_invalid");
    }
    let content: string | null;
    try {
      content = readExistingRegularOwnedFile(join(orderDir, entry.relativePath));
    } catch {
      return mismatch(`stage_file_untrusted:${entry.relativePath}`);
    }
    if (content === null || sha256Hex(content) !== entry.sha256) {
      return mismatch(`stage_file_digest_mismatch:${entry.relativePath}`);
    }
    verifiedTuples.push([entry.relativePath, entry.mode, entry.sha256]);
  }

  const recomputedBundleSha = sha256Hex(
    JSON.stringify({
      masterSha256: manifest.masterSha256,
      overlaySha256: manifest.overlaySha256,
      scope: manifest.scope,
      files: verifiedTuples,
    }),
  );
  if (recomputedBundleSha !== manifest.stageBundleSha256) {
    return mismatch("stage_bundle_digest_mismatch");
  }

  return Object.freeze({
    status: "staged_readback_verified",
    stagedOnly: true,
    activated: false,
    isSynthetic: manifest.isSynthetic === true,
    masterSha256: manifest.masterSha256,
    overlaySha256: manifest.overlaySha256,
    stageBundleSha256: manifest.stageBundleSha256,
    fileCount: manifest.files.length + 1,
    materializedAt: manifest.materializedAt,
    deliveryId: expected.deliveryId,
    deviceId: expected.deviceId,
    generation: expected.generation,
    configurationVersion: expected.configurationVersion,
  });
}

export const XR30_ALLOWED_STAGED_RELATIVE_PATHS: readonly string[] = Object.freeze([
  "xray-live/live-tunnel.json",
  "init.d/sing-box-live",
  "bin/wg-roam-ctl.sh",
  "bin/wg-roam.sh",
  "init.d/wg-roam",
  "wireguard/peers-public.json",
  XR30_STAGE_MANIFEST_PATH,
]);

export interface Xr30VerifiedStagedBundleForDevice {
  readonly readback: Xr30StagedOrderReadbackSummary;
  readonly files: readonly Xr30MaterializedConfigFile[];
}

/**
 * Re-reads and re-verifies all 7 staged files from the local private staging directory
 * for targeted delivery to the exact paired device. Fails closed on any missing,
 * unexpected, symlinked, or tampered file and never includes private keys.
 */
export function readXr30StagedBundleFilesForDelivery(
  provider: TrustedXr30RuntimeMasterProvider,
  expected: {
    readonly accountId: number;
    readonly deliveryId: string;
    readonly deviceId: string;
    readonly generation: number;
    readonly configurationVersion: string;
    readonly expectedStageBundleSha256: string;
  },
): Xr30VerifiedStagedBundleForDevice {
  const readback = readXr30StagedOrderReadback(provider, expected);
  if (
    !readback ||
    readback.status !== "staged_readback_verified" ||
    readback.stageBundleSha256 !== expected.expectedStageBundleSha256
  ) {
    reject("router_staged_bundle_unverified", 409);
  }
  const root = assertPrivateStagingRoot(provider.stagingRoot);
  const orderDir = join(root, resolveOrderStageSubdirName(expected));
  const manifestRaw = readExistingRegularOwnedFile(join(orderDir, XR30_STAGE_MANIFEST_PATH));
  if (manifestRaw === null) reject("router_staged_bundle_unverified", 409);
  const manifest = JSON.parse(manifestRaw) as {
    readonly files: readonly { readonly relativePath: string; readonly mode: "0600" | "0700"; readonly sha256: string }[];
  };
  const allowedSet = new Set(XR30_ALLOWED_STAGED_RELATIVE_PATHS);
  const files: Xr30MaterializedConfigFile[] = [];
  for (const entry of manifest.files) {
    if (!allowedSet.has(entry.relativePath) || entry.relativePath === XR30_STAGE_MANIFEST_PATH) {
      reject("router_staged_bundle_unverified", 409);
    }
    const content = readExistingRegularOwnedFile(join(orderDir, entry.relativePath));
    if (content === null || sha256Hex(content) !== entry.sha256) {
      reject("router_staged_bundle_unverified", 409);
    }
    for (const check of FORBIDDEN_RENDERED_PATTERNS) {
      if (check.re.test(content)) reject(check.code, 409);
    }
    files.push(
      Object.freeze({
        relativePath: entry.relativePath,
        mode: entry.mode,
        syntax: entry.relativePath.endsWith(".json") ? "json" : "sh",
        content,
        sha256: entry.sha256,
      }),
    );
  }
  files.push(
    Object.freeze({
      relativePath: XR30_STAGE_MANIFEST_PATH,
      mode: "0600",
      syntax: "json",
      content: manifestRaw,
      sha256: sha256Hex(manifestRaw),
    }),
  );
  if (files.length !== XR30_ALLOWED_STAGED_RELATIVE_PATHS.length) {
    reject("router_staged_bundle_unverified", 409);
  }
  return Object.freeze({ readback, files: Object.freeze(files) });
}

export interface Xr30RemoteMgmtMasterStageResult {
  readonly status: "staged" | "idempotent_noop";
  readonly staged: boolean;
  readonly masterOwnedOnly: true;
  readonly customerScopeIncluded: false;
  readonly bundledInCustomerOrderDelivery: false;
  readonly activated: false;
  readonly remoteReady: false;
  readonly masterPrepRoot: string;
  readonly masterSha256: string;
  readonly overlayBundleSha256: string;
  readonly fileCount: 3;
}

/**
 * Composes the separate master-owned remote-management overlay (3 reviewed inert files)
 * bound strictly to reviewed master provenance/SHA — ZERO customer account/device scope,
 * NEVER added to the 7-file per-order delivery bundle.
 */
export function composeXr30RemoteManagementMasterOverlay(
  master: Xr30ComposedRuntimeMaster,
  now: Date = new Date(),
): Xr30RemoteMgmtMasterOverlay {
  if (master.kind !== XR30_COMPOSED_MASTER_KIND || master.blueprintRevision !== ROUTER_BLUEPRINT_REVISION) {
    reject("router_master_invalid", 400);
  }
  return materializeXr30RemoteManagementArtifacts({
    masterSha256: master.masterSha256,
    manifestId: master.softwareBase.manifestId,
    reviewRef: master.softwareBase.reviewRef,
    remoteManagement: master.remoteManagement,
    materializedAt: now.toISOString(),
  });
}

/**
 * Atomically stages ONLY the 3 reviewed inert remote-management files into a separate
 * private 0700 master-owned prep directory (never active /etc, never a customer order dir).
 * Preserves exact same-master idempotence, refuses foreign/symlink/conflicting files unchanged,
 * and never claims device installation or remote reachability.
 */
export function stageXr30RemoteManagementMasterOverlay(
  master: Xr30ComposedRuntimeMaster,
  options: {
    readonly masterPrepRoot: string;
    readonly now?: Date;
  },
): Xr30RemoteMgmtMasterStageResult {
  const overlay = composeXr30RemoteManagementMasterOverlay(master, options.now);
  if (
    overlay.kind !== XR30_REMOTE_MGMT_MASTER_OVERLAY_KIND ||
    overlay.masterOwnedOnly !== true ||
    overlay.customerScopeIncluded !== false ||
    overlay.bundledInCustomerOrderDelivery !== false ||
    overlay.stagedOnly !== true ||
    overlay.activated !== false ||
    overlay.remoteReady !== false ||
    overlay.files.length !== 3
  ) {
    reject("router_remote_mgmt_overlay_invalid", 400);
  }

  const root = assertPrivateStagingRoot(options.masterPrepRoot);
  // Refuse staging inside a customer order delivery directory (detected by stage-manifest.json or order-* basename).
  if (
    posix.basename(root).startsWith("order-") ||
    readExistingRegularOwnedFile(join(root, XR30_STAGE_MANIFEST_PATH)) !== null
  ) {
    reject("router_remote_mgmt_customer_order_dir_forbidden", 409);
  }

  const capabilityRelPath = "remote-mgmt/native-capability.json";
  const capabilityFile = overlay.files.find((f) => f.relativePath === capabilityRelPath)!;
  const capabilityDiskRaw = readExistingRegularOwnedFile(join(root, capabilityRelPath));
  if (capabilityDiskRaw !== null) {
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(capabilityDiskRaw) as Record<string, unknown>;
    } catch {
      reject("router_stage_existing_conflict", 409);
    }
    const freshCapability = JSON.parse(capabilityFile.content) as Record<string, unknown>;
    const uciFile = overlay.files.find((f) => f.relativePath === "remote-mgmt/config/tailscale")!;
    const procdFile = overlay.files.find((f) => f.relativePath === "remote-mgmt/init.d/tailscale")!;
    const prov = parsed.masterProvenance as { readonly masterSha256?: unknown; readonly manifestId?: unknown; readonly reviewRef?: unknown } | undefined;
    if (
      parsed.kind !== XR30_REMOTE_MGMT_CAPABILITY_KIND ||
      parsed.masterOwnedOnly !== true ||
      parsed.customerScopeIncluded !== false ||
      prov?.masterSha256 !== overlay.masterSha256 ||
      prov?.manifestId !== overlay.manifestId ||
      prov?.reviewRef !== overlay.reviewRef ||
      JSON.stringify({ ...parsed, materializedAt: "" }) !== JSON.stringify({ ...freshCapability, materializedAt: "" })
    ) {
      reject("router_stage_existing_conflict", 409);
    }
    const existingUci = readExistingRegularOwnedFile(join(root, uciFile.relativePath));
    const existingProcd = readExistingRegularOwnedFile(join(root, procdFile.relativePath));
    if (existingUci !== uciFile.content || existingProcd !== procdFile.content) {
      reject("router_stage_existing_conflict", 409);
    }
    return {
      status: "idempotent_noop",
      staged: false,
      masterOwnedOnly: true,
      customerScopeIncluded: false,
      bundledInCustomerOrderDelivery: false,
      activated: false,
      remoteReady: false,
      masterPrepRoot: root,
      masterSha256: overlay.masterSha256,
      overlayBundleSha256: overlay.overlayBundleSha256,
      fileCount: 3,
    };
  }

  // Pre-check zero parent symlink or target file collisions before creating any subdirectory.
  for (const f of overlay.files) {
    const relDir = dirname(f.relativePath);
    const parts = relDir === "." ? [] : relDir.split("/").filter(Boolean);
    let cur = root;
    let dirExists = true;
    for (const part of parts) {
      if (part === "." || part === ".." || SHELL_META_RE.test(part)) {
        reject("router_stage_path_invalid", 400);
      }
      cur = join(cur, part);
      let st: ReturnType<typeof lstatSync> | null = null;
      try {
        st = lstatSync(cur);
      } catch (error) {
        if ((error as NodeJS.ErrnoException)?.code !== "ENOENT") throw error;
      }
      if (st === null) {
        dirExists = false;
        break;
      }
      if (
        !st.isDirectory() ||
        st.isSymbolicLink() ||
        (st.mode & 0o077) !== 0 ||
        (typeof process.getuid === "function" && st.uid !== process.getuid())
      ) {
        reject("router_stage_foreign_or_symlink_collision", 409);
      }
    }
    if (dirExists) {
      const fullPath = join(cur, posix.basename(f.relativePath));
      let st: ReturnType<typeof lstatSync> | null = null;
      try {
        st = lstatSync(fullPath);
      } catch (error) {
        if ((error as NodeJS.ErrnoException)?.code !== "ENOENT") throw error;
      }
      if (st !== null) {
        reject("router_stage_foreign_or_symlink_collision", 409);
      }
    }
  }

  // Publish config + procd init first, then native-capability.json last as commit marker (exact 3 files).
  const ordered = [
    ...overlay.files.filter((f) => f.relativePath !== capabilityRelPath),
    ...overlay.files.filter((f) => f.relativePath === capabilityRelPath),
  ];
  for (const f of ordered) {
    const parent = ensureOwnedSubdirNoSymlink(root, dirname(f.relativePath));
    const fullPath = join(parent, posix.basename(f.relativePath));
    atomicNoClobberPublish(fullPath, f.content, f.mode === "0700" ? 0o700 : 0o600);
  }

  return {
    status: "staged",
    staged: true,
    masterOwnedOnly: true,
    customerScopeIncluded: false,
    bundledInCustomerOrderDelivery: false,
    activated: false,
    remoteReady: false,
    masterPrepRoot: root,
    masterSha256: overlay.masterSha256,
    overlayBundleSha256: overlay.overlayBundleSha256,
    fileCount: 3,
  };
}

function resolveAccountBoundCombination(
  db: DatabaseConnection,
  accountId: number,
  provider: TrustedXr30RuntimeMasterProvider,
  now: Date,
):
  | {
      readonly ok: true;
      readonly state: NonNullable<ReturnType<typeof readRouterDelivery>>["state"];
      readonly device: NonNullable<NonNullable<ReturnType<typeof readRouterDelivery>>["state"]["device"]>;
      readonly r1Transport: { readonly host: string; readonly port: number };
      readonly r2Transport: { readonly host: string; readonly port: number };
      readonly e1Carrier: { readonly host: string; readonly port: number };
      readonly e2Carrier: { readonly host: string; readonly port: number };
      readonly combo: Xr30BoundCombinationProfile;
      readonly e1BusServerIp: string;
      readonly e1PrbServerIp: string;
      readonly e2BusServerIp: string;
    }
  | { readonly ok: false; readonly statusCode: 404 | 409; readonly code: string } {
  const deliveryEntry = readRouterDelivery(db, accountId);
  if (!deliveryEntry) return { ok: false, statusCode: 404, code: "router_delivery_missing" };
  const state = deliveryEntry.state;
  const device = state.device;
  if (!device || !device.claimedAt || !device.preflightReportedAt || !device.pairedKeys || !device.pairedKeysVerifiedAt) {
    return { ok: false, statusCode: 409, code: "router_clone_device_trust_unproven" };
  }

  const bound = readBoundRouterPlan(db, accountId, now.getTime());
  if (
    !bound ||
    bound.lease.state !== "ready" ||
    bound.lease.generation !== state.generation ||
    bound.plan.deliveryId !== state.deliveryId ||
    bound.plan.configurationVersion !== state.configurationVersion
  ) {
    return { ok: false, statusCode: 409, code: "router_delivery_stale" };
  }

  const leasePlan = routerBindingPlan(bound.lease);
  const liveR1E1 = bound.plan.legs.find((l) => l.purpose === "live" && l.path === "R1E1");
  const liveR2E1 = bound.plan.legs.find((l) => l.purpose === "live" && l.path === "R2E1");
  const liveR1E2 = bound.plan.legs.find((l) => l.purpose === "live" && l.path === "R1E2");
  if (!liveR1E1 || !liveR2E1 || !liveR1E2) {
    return { ok: false, statusCode: 409, code: "router_delivery_stale" };
  }

  const liveProvider = resolveLiveRuntimeMasterProvider(provider);
  const planEventRow = db
    .prepare(
      `SELECT details_json FROM traffic_control_events
       WHERE account_id = ? AND event_type = 'router_plan_ready'
       ORDER BY id DESC LIMIT 1`,
    )
    .all(accountId)[0] as { readonly details_json: string } | undefined;
  let allowDisabledEvidenceRelays = 0;
  let discoveredCrypto:
    | {
        readonly r1Reality?: { readonly serverName?: unknown; readonly realityPublicKey?: unknown; readonly shortId?: unknown } | null;
        readonly r2Reality?: { readonly serverName?: unknown; readonly realityPublicKey?: unknown; readonly shortId?: unknown } | null;
        readonly e1ServerPublicKey?: unknown;
        readonly e2ServerPublicKey?: unknown;
      }
    | undefined;
  if (planEventRow) {
    try {
      const parsed = JSON.parse(planEventRow.details_json) as {
        readonly admissionMode?: unknown;
        readonly stockSampleDevicePin?: { readonly approvedDeviceCommitment?: unknown };
        readonly discoveredTopologyCrypto?: typeof discoveredCrypto;
      };
      if (
        parsed.admissionMode === "stock_3x_sample_evidence_v1" &&
        typeof parsed.stockSampleDevicePin?.approvedDeviceCommitment === "string"
      ) {
        allowDisabledEvidenceRelays = 1;
      }
      if (parsed.discoveredTopologyCrypto && typeof parsed.discoveredTopologyCrypto === "object") {
        discoveredCrypto = parsed.discoveredTopologyCrypto;
      }
    } catch {
      allowDisabledEvidenceRelays = 0;
    }
  }

  const readBoundRelay = (bindingId: number, nodeId: number): { readonly host: string; readonly port: number } | null => {
    const row = db
      .prepare(
        `SELECT b.inbound_port, n.public_host, n.relay_ip
         FROM traffic_account_bindings b
         JOIN xui_nodes n ON n.id = b.node_id AND (n.is_enabled = 1 OR (? = 1 AND n.is_enabled = 0 AND length(n.token_ciphertext) = 0))
         WHERE b.id = ? AND b.account_id = ? AND b.node_id = ? LIMIT 1`,
      )
      .all(allowDisabledEvidenceRelays, bindingId, accountId, nodeId)[0] as
      | { readonly inbound_port: number; readonly public_host: string | null; readonly relay_ip: string | null }
      | undefined;
    const rawHost = row?.public_host?.trim() || row?.relay_ip?.trim() || "";
    if (!row || !rawHost || !Number.isSafeInteger(row.inbound_port) || row.inbound_port < 1 || row.inbound_port > 65_535) {
      return null;
    }
    try {
      return { host: validateSafeHostOrIp(rawHost, "router_stage_bound_transport_missing"), port: row.inbound_port };
    } catch {
      return null;
    }
  };

  const readBoundCarrier = (
    carrierExitId: number,
    expectedHostId: number,
  ): { readonly host: string; readonly port: number } | null => {
    const row = db
      .prepare(
        `SELECT connect_host, connect_port FROM residential_exits
         WHERE id = ? AND host_id = ? AND exit_class = 'wg_carrier' AND purity_status != 'polluted_disabled'
         LIMIT 1`,
      )
      .all(carrierExitId, expectedHostId)[0] as
      | { readonly connect_host: string | null; readonly connect_port: number | null }
      | undefined;
    if (
      !row ||
      typeof row.connect_host !== "string" ||
      !row.connect_host.trim() ||
      typeof row.connect_port !== "number" ||
      !Number.isSafeInteger(row.connect_port) ||
      row.connect_port < 1 ||
      row.connect_port > 65_535
    ) {
      return null;
    }
    try {
      return { host: validateSafeHostOrIp(row.connect_host.trim(), "router_stage_bound_carrier_missing"), port: row.connect_port };
    } catch {
      return null;
    }
  };

  const e1BusPeer = leasePlan.peers.find((p) => p.role === "e1_business");
  const e1PrbPeer = leasePlan.peers.find((p) => p.role === "e1_probe");
  const e2BusPeer = leasePlan.peers.find((p) => p.role === "e2_business");
  if (
    !e1BusPeer ||
    !e1PrbPeer ||
    !e2BusPeer ||
    e1PrbPeer.carrierExitId !== e1BusPeer.carrierExitId ||
    e1PrbPeer.hostId !== e1BusPeer.hostId ||
    e2BusPeer.carrierExitId === e1BusPeer.carrierExitId
  ) {
    return { ok: false, statusCode: 409, code: "router_clone_fixed_plan_required" };
  }

  const r1Transport = readBoundRelay(liveR1E1.bindingId, liveR1E1.relayId);
  const r2Transport = readBoundRelay(liveR2E1.bindingId, liveR2E1.relayId);
  if (!r1Transport || !r2Transport) {
    return { ok: false, statusCode: 409, code: "router_stage_bound_transport_missing" };
  }
  const e1Carrier = readBoundCarrier(e1BusPeer.carrierExitId, e1BusPeer.hostId);
  const e2Carrier = readBoundCarrier(e2BusPeer.carrierExitId, e2BusPeer.hostId);
  if (!e1Carrier || !e2Carrier) {
    return { ok: false, statusCode: 409, code: "router_stage_bound_carrier_missing" };
  }

  let combo = liveProvider.boundCombinations.find(
    (candidate) =>
      candidate.board === liveProvider.master.softwareBase.board &&
      candidate.r1Relay.host === r1Transport.host &&
      candidate.r1Relay.port === r1Transport.port &&
      candidate.r2Relay.host === r2Transport.host &&
      candidate.r2Relay.port === r2Transport.port &&
      candidate.e1Carrier.host === e1Carrier.host &&
      candidate.e1Carrier.port === e1Carrier.port &&
      candidate.e2Carrier.host === e2Carrier.host &&
      candidate.e2Carrier.port === e2Carrier.port,
  );
  if (!combo) {
    const parseDiscoveredRelay = (
      host: string,
      port: number,
      raw: { readonly serverName?: unknown; readonly realityPublicKey?: unknown; readonly shortId?: unknown } | null | undefined,
    ): Xr30CatalogRelayEndpoint | undefined => {
      if (
        !raw ||
        typeof raw.serverName !== "string" ||
        typeof raw.realityPublicKey !== "string" ||
        typeof raw.shortId !== "string"
      ) {
        return undefined;
      }
      const missing: string[] = [];
      const validated = validateRealityBinding(
        { serverName: raw.serverName, realityPublicKey: raw.realityPublicKey, shortId: raw.shortId },
        "R",
        missing,
      );
      if (missing.length > 0 || !validated) return undefined;
      return Object.freeze({ host, port, ...validated });
    };
    const parseDiscoveredCarrier = (
      host: string,
      port: number,
      rawPk: unknown,
    ): Xr30CatalogCarrierEndpoint | undefined => {
      if (typeof rawPk !== "string" || !rawPk.trim()) return undefined;
      try {
        return Object.freeze({
          host,
          port,
          serverPublicKey: validateWgPubKeyStrict(rawPk.trim(), "router_master_combination_invalid"),
        });
      } catch {
        return undefined;
      }
    };
    const findRelay = (
      host: string,
      port: number,
      disc?: { readonly serverName?: unknown; readonly realityPublicKey?: unknown; readonly shortId?: unknown } | null,
    ) =>
      liveProvider.relays?.find((r) => r.host === host && r.port === port) ??
      liveProvider.boundCombinations
        .flatMap((c) => [c.r1Relay, c.r2Relay])
        .find((r) => r.host === host && r.port === port) ??
      parseDiscoveredRelay(host, port, disc);
    const findCarrier = (host: string, port: number, discPk?: unknown) =>
      liveProvider.carriers?.find((c) => c.host === host && c.port === port) ??
      liveProvider.boundCombinations
        .flatMap((c) => [c.e1Carrier, c.e2Carrier])
        .find((c) => c.host === host && c.port === port) ??
      parseDiscoveredCarrier(host, port, discPk);
    const r1Cat = findRelay(r1Transport.host, r1Transport.port, discoveredCrypto?.r1Reality);
    const r2Cat = findRelay(r2Transport.host, r2Transport.port, discoveredCrypto?.r2Reality);
    const e1Cat = findCarrier(e1Carrier.host, e1Carrier.port, discoveredCrypto?.e1ServerPublicKey);
    const e2Cat = findCarrier(e2Carrier.host, e2Carrier.port, discoveredCrypto?.e2ServerPublicKey);
    if (r1Cat && r2Cat && e1Cat && e2Cat) {
      combo = {
        board: liveProvider.master.softwareBase.board,
        r1Relay: r1Cat,
        r2Relay: r2Cat,
        e1Carrier: e1Cat,
        e2Carrier: e2Cat,
        wanInterface:
          liveProvider.defaultWanInterface ?? liveProvider.boundCombinations[0]?.wanInterface ?? "eth1",
        liveClientCidr:
          liveProvider.defaultLiveClientCidr ?? liveProvider.boundCombinations[0]?.liveClientCidr ?? "192.168.50.0/24",
      };
    }
  }
  if (!combo) {
    return { ok: false, statusCode: 409, code: "router_stage_combination_bindings_missing" };
  }

  const stripCidrSuffix = (addr: string) => addr.split("/")[0] ?? addr;
  return {
    ok: true,
    state,
    device,
    r1Transport,
    r2Transport,
    e1Carrier,
    e2Carrier,
    combo,
    e1BusServerIp: stripCidrSuffix(e1BusPeer.serverAddress),
    e1PrbServerIp: stripCidrSuffix(e1PrbPeer.serverAddress),
    e2BusServerIp: stripCidrSuffix(e2BusPeer.serverAddress),
  };
}

/**
 * Checks whether a matching sealed node-role/board combination exists for this order
 * without revealing any keys, probe IPs, or private parameters to the caller.
 */
export function checkBoundCombinationReadinessForAccount(
  db: DatabaseConnection,
  accountId: number,
  provider: TrustedXr30RuntimeMasterProvider,
  now: Date = new Date(),
): { readonly ready: boolean; readonly missingCode: string | null } {
  const resolved = resolveAccountBoundCombination(db, accountId, provider, now);
  return resolved.ok ? { ready: true, missingCode: null } : { ready: false, missingCode: resolved.code };
}

/**
 * Stages native XR30 configs for a verified bound order using ONLY:
 * - committed DB relay/exit hosts & ports, client UUIDs, and fixed /30 WG slots,
 * - verified device claim + 3-WG PoP public keys,
 * - reviewed local runtime master provider and exact matching sealed node-role/board combination.
 * Accepts ZERO per-order parameters from the browser, never activates, never touches active /etc,
 * and never leaks config contents or keys.
 */
export function stageBoundRouterOrderFromMaster(
  db: DatabaseConnection,
  accountId: number,
  provider: TrustedXr30RuntimeMasterProvider,
  now: Date = new Date(),
): {
  readonly status: "staged" | "idempotent_noop";
  readonly readback: Xr30StagedOrderReadbackSummary;
} {
  const resolved = resolveAccountBoundCombination(db, accountId, provider, now);
  if (!resolved.ok) {
    reject(resolved.code, resolved.statusCode);
  }
  const { state, device, r1Transport, r2Transport, e1Carrier, e2Carrier, combo } = resolved;

  const overlay = prepareRouterCloneDeltaOverlay(
    db,
    accountId,
    provider.master.cloneMasterRef,
    {
      relayTransports: { R1: r1Transport, R2: r2Transport },
      exitCarriers: {
        E1: { ...e1Carrier, serverPublicKey: combo.e1Carrier.serverPublicKey },
        E2: { ...e2Carrier, serverPublicKey: combo.e2Carrier.serverPublicKey },
      },
    },
    now,
  );

  const materialized = materializeXr30StagedOrderConfigs(
    provider.master,
    overlay,
    {
      r1Reality: {
        serverName: combo.r1Relay.serverName,
        realityPublicKey: combo.r1Relay.realityPublicKey,
        shortId: combo.r1Relay.shortId,
      },
      r2Reality: {
        serverName: combo.r2Relay.serverName,
        realityPublicKey: combo.r2Relay.realityPublicKey,
        shortId: combo.r2Relay.shortId,
      },
      wanInterface: combo.wanInterface,
      liveClientCidr: combo.liveClientCidr,
      e1HealthProbeHost: combo.e1HealthProbeHost ?? resolved.e1BusServerIp,
      e1BackupProbeHost: combo.e1BackupProbeHost ?? resolved.e1PrbServerIp,
      e2HealthProbeHost: combo.e2HealthProbeHost ?? resolved.e2BusServerIp,
    },
    now,
  );

  const root = assertPrivateStagingRoot(provider.stagingRoot);
  const orderSubdirName = resolveOrderStageSubdirName({
    accountId,
    generation: state.generation,
    configurationVersion: state.configurationVersion,
  });
  const existingReadback = readXr30StagedOrderReadback(provider, {
    accountId,
    deliveryId: state.deliveryId,
    deviceId: device.id,
    generation: state.generation,
    configurationVersion: state.configurationVersion,
  });
  if (existingReadback && existingReadback.status === "readback_mismatch") {
    reject("router_stage_existing_conflict", 409);
  }
  if (existingReadback && existingReadback.status === "staged_readback_verified") {
    const existingDir = join(root, orderSubdirName);
    const nonManifestFiles = materialized.files.filter((f) => f.relativePath !== XR30_STAGE_MANIFEST_PATH);
    const allMatch = nonManifestFiles.every((f) => {
      const diskContent = readExistingRegularOwnedFile(join(existingDir, f.relativePath));
      return diskContent !== null && sha256Hex(diskContent) === f.sha256;
    });
    if (allMatch) {
      return { status: "idempotent_noop", readback: existingReadback };
    }
    reject("router_stage_existing_conflict", 409);
  }

  const orderSubdir = ensureOwnedSubdirNoSymlink(root, orderSubdirName);
  const stageResult = stageXr30MaterializedConfigs(materialized, { stageRoot: orderSubdir });
  const readback = readXr30StagedOrderReadback(provider, {
    accountId,
    deliveryId: state.deliveryId,
    deviceId: device.id,
    generation: state.generation,
    configurationVersion: state.configurationVersion,
  });
  if (
    !readback ||
    readback.status !== "staged_readback_verified" ||
    readback.stageBundleSha256 !== materialized.stageBundleSha256
  ) {
    reject("router_stage_readback_unproven", 409);
  }

  return {
    status: stageResult.status,
    readback,
  };
}
