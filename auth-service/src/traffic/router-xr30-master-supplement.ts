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
  readdirSync,
  readFileSync,
  realpathSync,
  rmdirSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { isIP } from "node:net";
import { dirname, isAbsolute, join, posix, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  BLACKBOX_ALLOWED_AUDIT_FIELDS,
  BLACKBOX_XR30_MAX_BYTES,
  BLACKBOX_XR30_OFFLINE_REPORT_DELAY_SEC,
  BLACKBOX_XR30_RETENTION_DAYS,
} from "./router-blackbox-package.js";
import { ROUTER_BLUEPRINT_BODIES } from "./router-blueprint-bodies.js";
import {
  XR30_COMPOSED_MASTER_KIND,
  XR30_STAGE_MANIFEST_PATH,
  XR30_VERIFIED_SOFTWARE_BASE_PROFILE,
  type Xr30ComposedRuntimeMaster,
} from "./router-runtime-master.js";
import { canonicalRouterIp } from "./router-slot-leases.js";
import { ROUTER_BLUEPRINT_REVISION, ROUTER_STARTUP_POLICY } from "./router-topology.js";
import {
  XR30_ORIGINAL_SUPPLEMENT_REFERENCE_BODIES,
  type Xr30OriginalSupplementReferenceBody,
} from "./router-xr30-master-supplement-bodies.js";
import {
  assertNoForbiddenReferenceBoard,
  XR30_NATIVE_LUCI_OPENWRT_COMPARATOR_PATHS,
  XR30_REMOTE_MGMT_FORBIDDEN_SECRET_PATTERNS,
} from "./router-xr30-remote-mgmt.js";
import { TrafficControlDomainError } from "./traffic-service.js";

export const XR30_MASTER_SUPPLEMENT_KIND = "xr30_reusable_master_supplement_v1" as const;
export const XR30_MASTER_SUPPLEMENT_MANIFEST_PATH = "master-supplement/supplement-manifest.json" as const;
export const XR30_MASTER_SUPPLEMENT_OWNED_PREFIX = "master-supplement/" as const;

/**
 * Authoritative manager-observed idle target baseline on cmcc,xr30-emmc (read-only snapshot).
 * Installed components are reused untouched; missing/404 packages remain explicitly unacquired.
 */
export const XR30_VERIFIED_IDLE_TARGET_SNAPSHOT = Object.freeze({
  board: "cmcc,xr30-emmc",
  distro: "Kwrt 25.12-SNAPSHOT",
  kernelVersion: "6.12.108",
  cpuArch: "aarch64_cortex-a53",
  installedVerified: Object.freeze({
    tun: Object.freeze({ deviceNode: "/dev/net/tun", opkgPackage: "kmod-tun", opkgVersion: "6.12.108-r1" }),
    luciBase: Object.freeze({ opkgPackage: "luci-base", opkgVersion: "27.263.71925~9c6642b" }),
    luciThemeArgon: Object.freeze({ opkgPackage: "luci-theme-argon", opkgVersion: "2.4.7-r17" }),
    luciSupportPackages: Object.freeze(["luci-lib-uqr", "resolveip", "ucode", "ca-bundle", "base.zh-cn.lmo"] as const),
    luciHttpStack: Object.freeze({
      nginxPackage: "nginx-ssl",
      nginxVersion: "1.26.3-r4",
      uwsgiPackage: "uwsgi2",
      uwsgiVersion: "2.0.30-r1",
      existingPorts: Object.freeze([80, 443] as const),
      reconfigureForbidden: true,
    }),
    passwall2: Object.freeze({
      opkgVersion: "26.9.16-r131",
      chineseTranslationPresent: true,
      globalEnabled: 0,
      reuseWithoutOverwrite: true,
    }),
    wireless5GhzRadio: "radio1",
    kernelTuning: Object.freeze({
      rmemMaxObserved: 131_072,
      rmemMaxTarget: 4_194_304,
      bbrAlreadyEnabled: true,
      logSizeAlready128: true,
      flowOffloading: 1,
      filterAaaa: 0,
    }),
  }),
  missingOnIdleTarget: Object.freeze({
    tailscaleInstalled: false,
    luciAppTailscaleInstalled: false,
    luciProtoWireguardInstalled: false,
    wireguardNativeMenuInstalled: false,
    brLiveConfigured: false,
    dual5GhzSsidConfigured: false,
    blackholeRouteConfigured: false,
    scripts53To57And510Present: false,
    liveOomProtectPresent: false,
  }),
  remotePackageAcquisitionFacts: Object.freeze({
    tailscaleApprovedTargetVersion: "1.106.4-r2",
    tailscaleTargetIpkBundledBySupervisor: true,
    native12StaticComparatorBundledBySupervisor: true,
    existingLuciNginxPermitted: true,
    oldRomBytesUnused: true,
    luciProtoWireguardIndexedVersion: "26.326.69129~cb87fe6",
    luciAppTailscaleOriginalRefVersion: "1.3.0-r7",
    luciAppTailscaleIndexedVersion: "2.0.4-r9",
    luciAppTailscaleVersionMismatchUnverified: true,
    remoteManagementAutoInstallOrStartForbidden: true,
  }),
} as const);

export type Xr30SupplementSectionId = "5.1" | "5.2" | "5.3-5.5" | "5.6" | "5.7" | "5.8" | "5.9" | "5.10";

export type Xr30SupplementSectionStatus =
  | "reused_unchanged"
  | "reused_already_present"
  | "staged_ready"
  | "staged_partial_missing_reference"
  | "pending_inputs"
  | "blocked_packages_or_parity_unverified";

export interface Xr30SupplementSectionPlan {
  readonly section: Xr30SupplementSectionId;
  readonly status: Xr30SupplementSectionStatus;
  readonly operationalReady: boolean;
  readonly reusedWithoutReinstall: readonly string[];
  readonly stagedRelativePaths: readonly string[];
  readonly missingInputs: readonly string[];
  readonly notes: readonly string[];
}

export interface Xr30TypedWgRoleFromPeersPublic {
  readonly role: "e1_business" | "e1_probe" | "e2_business";
  readonly cidr: string;
  readonly serverAddress: string;
  readonly clientAddress: string;
  readonly exitServerPublicKey: string;
}

export interface Xr30SupplementSection51Input {
  readonly enabled: true;
  /** Typed roles sourced from verified 7-file wireguard/peers-public.json equivalent (zero private keys). */
  readonly roles: readonly Xr30TypedWgRoleFromPeersPublic[];
  readonly liveSubnetCidr: string;
  readonly liveDnsVip: string;
  readonly liveInterfaceName?: string;
  /** Optional targeted private destination CIDRs (defaults to E1/E2 server /32). */
  readonly e1PrivateDestCidr?: string;
  readonly e2PrivateDestCidr?: string;
  readonly liveRoutingTable?: number;
  readonly blackholeMetric?: number;
  /** Device-only 0600 private key file paths injected strictly on target device (never embedded). */
  readonly localPrivateKeyFiles?: {
    readonly wg0?: string;
    readonly wg_probe?: string;
    readonly wg1?: string;
  };
}

export interface Xr30SupplementSection52Input {
  readonly enabled: true;
  /** Must be explicitly confirmed fresh new-device scope; never applied blindly to live bridge/management. */
  readonly freshNewDeviceScope: true;
  /** Hardware pin verified on idle target: 5 GHz radio is strictly radio1. */
  readonly radioDevice: "radio1";
  /** Manager hardware authorization confirming uplink separation before any bridge/SSID apply. */
  readonly uplinkPinnedByManager: true;
  readonly liveSubnetCidr: string;
  readonly liveGatewayIp: string;
  /** Once-supplied trusted registered local DNS VIP for scoped forced DNAT 53. */
  readonly liveDnsVip: string;
  /** Live 5 GHz SSID reference mapped to owned `lan_live`. */
  readonly liveSsidRef: string;
  /** Daily 5 GHz SSID reference mapped to existing `lan` (without touching old LAN/WAN/SSID). */
  readonly dailySsidRef: string;
  /** Separately supplied device-local 0600 PSK file path; absence keeps SSIDs disabled (never open). */
  readonly localPskSecretFile?: string;
}

export interface Xr30SupplementSection56Input {
  readonly wanUpMbit?: string;
  readonly ntpPrimaryHost?: string;
}

export interface Xr30SupplementSection57Input {
  readonly enabled: true;
  readonly clientTag: string;
  readonly wanInterface: string;
  readonly r1Ip: string;
  readonly r2Ip: string;
  readonly fallbackGatewayIp: string;
  readonly cnProbeIp: string;
  readonly e1ProbeIp: string;
  readonly e2ProbeIp: string;
  /** Device-local 0600 secret file path (NEVER a literal webhook URL!). */
  readonly localWebhookSecretFile?: string;
  /** Forbidden literal webhook field; rejected fail-closed if supplied. */
  readonly webhookUrl?: never;
}

export interface Xr30TypedDailyLineFromPeersPublic {
  readonly purpose: "daily";
  readonly path: "R1E1" | "R2E1";
  readonly exitId: number;
  readonly clientUuid: string;
  readonly relayHost: string;
  readonly relayPort: number;
}

export interface Xr30DailyRealityParams {
  readonly serverName: string;
  readonly realityPublicKey: string;
  readonly shortId: string;
}

export interface Xr30Passwall2OriginalSharedLanProfileInput {
  readonly enabled: true;
  /** Hardware pin verified on target: strictly cmcc,xr30-emmc (never rax3000me). */
  readonly board: "cmcc,xr30-emmc";
  /** Verified PassWall2 version (list sources via ipairs, CIDR accepted by api.ip_or_mac, CR/LF ip_list). */
  readonly passwall2Version: "26.9.16-r131";
  /** Explicit owner authorization accepting shared br-lan daily shunt (no new daily subnet). */
  readonly ownerApprovedSharedLanProxy: true;
  /** Hard invariant: router itself remains unproxied (localhost_proxy='0'). */
  readonly localhostProxyDisabled: true;
  /** Hard invariant: geoview binary is unavailable on target -> enable_geoview_ip stays '0'. */
  readonly geoviewDisabled: true;
  /** Hard invariant: dedicated owned Private/CGNAT/Tailscale direct shunt_rules kept separate from Live_Relay_Direct. */
  readonly keepManagementAndTailscaleDirect: true;
}

export const XR30_PASSWALL2_PRIVATE_DIRECT_CIDRS = Object.freeze([
  "127.0.0.0/8",
  "10.0.0.0/8",
  "172.16.0.0/12",
  "192.168.0.0/16",
  "100.64.0.0/10",
  "169.254.0.0/16",
  "224.0.0.0/4",
  "255.255.255.255/32",
] as const);

export interface Xr30SupplementSection58Passwall2DailyInput {
  readonly enabled: true;
  /** Same-order 2 daily lines (R2E1 primary + R1E1 fallback, both targeting E1) from verified 7-file peers-public.json. */
  readonly dailyLines?: readonly Xr30TypedDailyLineFromPeersPublic[];
  readonly r1Reality?: Partial<Xr30DailyRealityParams>;
  readonly r2Reality?: Partial<Xr30DailyRealityParams>;
  readonly liveSubnetCidr: string;
  readonly liveInterfaceName?: string;
  readonly probeIntervalSeconds?: number;
  /** Optional explicitly approved connectivity probe URL (omitted if not granted). */
  readonly approvedProbeUrl?: string;
  /** Optional locally granted No_Apple_Relay forward scope; stays pending if not granted. */
  readonly noAppleRelay?: {
    readonly enabled: true;
    readonly approvedDomains: readonly string[];
    readonly targetNode: "_direct" | "nsp_pw_ha" | "_blackhole";
  };
  /** Optional opt-in XR30 original shared-LAN profile (split interface + list-CIDR live bypass ACLs, dedicated Private/TS direct shunt rule, geoview=0, and separate manager-gated enable/rollback helper). */
  readonly originalSharedLanProfile?: Xr30Passwall2OriginalSharedLanProfileInput;
  /** Explicitly states whether real user private values are present (always false in reusable/synthetic tests). */
  readonly usesUserPrivateValues?: false;
}

export interface Xr30SupplementWorkerConfigInput {
  readonly enabled: boolean;
  readonly clientId: string;
  readonly deviceId: string;
  readonly orderScope: {
    readonly accountId: number;
    readonly deliveryId: string;
    readonly generation: number;
  };
  readonly fnosEndpoint: string;
  readonly isolatedNonProdTailscalePort?: number;
  readonly env: string;
  readonly receiverId: string;
  readonly keyVersion: number;
  readonly workerPrivateKeyFile?: string;
  readonly allowedPhoneMacSha256File?: string;
  readonly workerScriptsDir?: string;
  readonly deviceWorkerPublicKey: string;
  readonly fnosWorkerPublicKey: string;
  readonly passiveRecEnabled?: boolean;
  readonly passiveRecIntervalSec?: number;
  readonly passiveRecMaxRows?: number;
  readonly liveIf?: string;
  readonly lanIf?: string;
  readonly mgmtLanPort?: string;
  readonly dailyWdev?: string;
  readonly dailySsid?: string;
}

export interface Xr30SupplementSection510Input {
  readonly enabled: true;
  readonly wanInterface: string;
  readonly r1Ip: string;
  readonly r2Ip: string;
  readonly e1Ip: string;
  readonly e2Ip: string;
  readonly liveSubnetPrefix: string;
  readonly fallbackGatewayIp: string;
  readonly cnProbeIp: string;
  readonly e1ProbeIp: string;
  readonly e1BackupProbeIp: string;
  readonly e2ProbeIp: string;
  readonly workerConfig?: Xr30SupplementWorkerConfigInput;
}

export interface Xr30MasterSupplementInput {
  readonly section51Wireguard?: Xr30SupplementSection51Input;
  readonly section52LiveWlan?: Xr30SupplementSection52Input;
  readonly section56Cake?: Xr30SupplementSection56Input;
  readonly section57Alert?: Xr30SupplementSection57Input;
  readonly section58Passwall2Daily?: Xr30SupplementSection58Passwall2DailyInput;
  readonly section510Observability?: Xr30SupplementSection510Input;
  /** Optional opaque 64-hex commitment binding staged supplement output to an exact verified 7-file order scope + digest. */
  readonly orderBindingCommitment?: string;
}

export interface Xr30MasterSupplementFile {
  readonly section: Exclude<Xr30SupplementSectionId, "5.3-5.5">;
  readonly relativePath: string;
  readonly intendedTargetPath: string;
  readonly mode: "0600" | "0700";
  readonly syntax: "json" | "sh" | "conf";
  readonly origin: "sanitized_original_reference_guarded" | "owned_named_uci_reconcile" | "owned_master_contract";
  readonly referenceFilename?: string;
  readonly referenceSha256?: string;
  readonly rollbackAction: string;
  readonly content: string;
  readonly sha256: string;
}

export interface Xr30MasterSupplementPlan {
  readonly kind: typeof XR30_MASTER_SUPPLEMENT_KIND;
  readonly board: typeof XR30_VERIFIED_SOFTWARE_BASE_PROFILE.board;
  readonly kernelVersion: typeof XR30_VERIFIED_SOFTWARE_BASE_PROFILE.kernelVersion;
  readonly masterSha256: string;
  readonly blueprintRevision: string;
  readonly frozenSevenFileOrderEnvelopeUntouched: true;
  readonly stagedOnly: true;
  readonly activated: false;
  readonly remoteManagementReady: false;
  readonly sections: readonly Xr30SupplementSectionPlan[];
}

export interface Xr30ComposedMasterSupplement {
  readonly kind: typeof XR30_MASTER_SUPPLEMENT_KIND;
  readonly schemaVersion: 1;
  readonly masterOwnedOnly: true;
  readonly customerScopeIncluded: false;
  readonly bundledInCustomerOrderDelivery: false;
  readonly frozenSevenFileOrderEnvelopeUntouched: true;
  readonly stagedOnly: true;
  readonly activated: false;
  readonly remoteManagementReady: false;
  readonly board: typeof XR30_VERIFIED_SOFTWARE_BASE_PROFILE.board;
  readonly kernelVersion: typeof XR30_VERIFIED_SOFTWARE_BASE_PROFILE.kernelVersion;
  readonly masterSha256: string;
  readonly manifestId: string;
  readonly reviewRef: string;
  readonly blueprintRevision: string;
  readonly materializedAt: string;
  readonly orderBindingCommitment?: string;
  readonly supplementBundleSha256: string;
  readonly plan: Xr30MasterSupplementPlan;
  readonly files: readonly Xr30MasterSupplementFile[];
}

export interface Xr30MasterSupplementStageResult {
  readonly status: "staged" | "idempotent_noop";
  readonly staged: boolean;
  readonly activated: false;
  readonly frozenSevenFileOrderEnvelopeUntouched: true;
  readonly masterPrepRoot: string;
  readonly manifestPath: string;
  readonly masterSha256: string;
  readonly supplementBundleSha256: string;
  readonly fileCount: number;
}

export interface Xr30MasterSupplementReadback {
  readonly status: "staged_readback_verified" | "readback_mismatch";
  readonly stagedOnly: true;
  readonly activated: false;
  readonly masterSha256: string;
  readonly orderBindingCommitment?: string | null;
  readonly supplementBundleSha256: string | null;
  readonly fileCount: number;
  readonly materializedAt: string | null;
  readonly mismatchReason?: string;
}

export interface Xr30MasterSupplementRollbackResult {
  readonly status: "rolled_back_owned_only" | "noop_not_staged";
  readonly removedFileCount: number;
  readonly preservedForeignFiles: true;
  readonly masterPrepRoot: string;
}

const HEX_64_RE = /^[a-f0-9]{64}$/;
const UUID_RE = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
const SAFE_WG_PUBKEY_RE = /^[A-Za-z0-9+/]{43}=$/;
const REALITY_PUBKEY_RE = /^[A-Za-z0-9_-]{42,44}={0,2}$/;
const SHORT_ID_RE = /^[a-f0-9]{2,16}$/i;
const SAFE_IFACE_RE = /^[a-z][a-z0-9._-]{0,15}$/;
const SAFE_TAG_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,47}$/;
const SAFE_BW_RE = /^[1-9][0-9]{0,3}(?:kbit|mbit)$/i;
const SAFE_SUBNET_PREFIX_RE = /^(?:\d{1,3}\.){2,3}$/;
const SAFE_POSIX_SECRET_FILE_RE = /^\/etc\/nsp-secrets\/[a-zA-Z0-9._-]{1,64}$/;
const SAFE_REL_PATH_RE = /^master-supplement\/[a-z0-9][a-z0-9._/-]{1,95}$/;
const SAFE_HOSTNAME_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const SAFE_SHUNT_DOMAIN_RE = /^(?:(?:domain|full|geosite):)?[a-z0-9][a-z0-9._-]{1,126}$/i;
const SHELL_META_RE = /[;&|`$<>\\'"\s\r\n]/;

const ALLOWED_BENIGN_PROBE_URLS: ReadonlySet<string> = new Set([
  "https://www.gstatic.com/generate_204",
  "http://www.gstatic.com/generate_204",
  "https://cp.cloudflare.com/generate_204",
  "http://cp.cloudflare.com/generate_204",
]);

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

const FORBIDDEN_SUPPLEMENT_PATTERNS: readonly { readonly code: string; readonly re: RegExp }[] = Object.freeze([
  { code: "router_supplement_unexpanded_placeholder", re: /@@[A-Z0-9_]+@@|<[A-Z0-9_]+>/ },
  { code: "router_supplement_private_key_forbidden", re: /PrivateKey\s*=|"privateKey"|BEGIN [A-Z ]*PRIVATE KEY/i },
  { code: "router_supplement_secret_or_webhook_forbidden", re: /https?:\/\/|open\.feishu\.cn|option\s+key\s+['"][^$]/i },
  { code: "router_supplement_wholesale_uci_forbidden", re: />\s*\/etc\/config\/(?:network|wireless|dhcp|firewall|passwall2)\b/ },
  { code: "router_master_hardware_incompatible", re: /rax3000me/i },
  ...XR30_REMOTE_MGMT_FORBIDDEN_SECRET_PATTERNS,
]);

const REF_BY_ID = new Map<Xr30OriginalSupplementReferenceBody["id"], Xr30OriginalSupplementReferenceBody>(
  XR30_ORIGINAL_SUPPLEMENT_REFERENCE_BODIES.map((r) => [r.id, r]),
);

function sha256Hex(value: string | Buffer): string {
  return createHash("sha256").update(value).digest("hex");
}

function reject(code: string, status: 400 | 409 = 409): never {
  throw new TrafficControlDomainError(status, code);
}

function requireRef(id: Xr30OriginalSupplementReferenceBody["id"]): Xr30OriginalSupplementReferenceBody {
  const ref = REF_BY_ID.get(id);
  if (!ref) reject("router_supplement_reference_missing", 409);
  return ref;
}

function validateSafeIpOrHost(raw: unknown, code: string): string {
  if (typeof raw !== "string") reject(code, 400);
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 253 || SHELL_META_RE.test(trimmed)) reject(code, 400);
  assertNoForbiddenReferenceBoard(trimmed);
  if (isIP(trimmed)) {
    const canon = canonicalRouterIp(trimmed);
    if (!canon) reject(code, 400);
    return canon;
  }
  if (!SAFE_HOSTNAME_RE.test(trimmed)) reject(code, 400);
  return trimmed.toLowerCase();
}

function validateSafeIpv4(raw: unknown, code: string): string {
  if (typeof raw !== "string") reject(code, 400);
  const trimmed = raw.trim();
  if (isIP(trimmed) !== 4 || SHELL_META_RE.test(trimmed)) reject(code, 400);
  const canon = canonicalRouterIp(trimmed);
  if (!canon) reject(code, 400);
  return canon;
}

function validateSafeIpv4Cidr(raw: unknown, code: string): string {
  if (typeof raw !== "string") reject(code, 400);
  const trimmed = raw.trim();
  const match = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/.exec(trimmed);
  if (!match) reject(code, 400);
  const ip = validateSafeIpv4(match[1]!, code);
  const prefix = Number(match[2]!);
  if (!Number.isSafeInteger(prefix) || prefix < 8 || prefix > 32) reject(code, 400);
  return `${ip}/${prefix}`;
}

function validateSafeInterface(raw: unknown, code: string): string {
  if (typeof raw !== "string") reject(code, 400);
  const trimmed = raw.trim();
  if (!SAFE_IFACE_RE.test(trimmed) || SHELL_META_RE.test(trimmed)) reject(code, 400);
  assertNoForbiddenReferenceBoard(trimmed);
  return trimmed;
}

function validateSafeTag(raw: unknown, code: string): string {
  if (typeof raw !== "string") reject(code, 400);
  const trimmed = raw.trim();
  if (!SAFE_TAG_RE.test(trimmed) || SHELL_META_RE.test(trimmed)) reject(code, 400);
  assertNoForbiddenReferenceBoard(trimmed);
  return trimmed;
}

function validateLocalSecretPath(raw: unknown, fallback: string): string {
  if (raw === undefined) return fallback;
  if (typeof raw !== "string" || !SAFE_POSIX_SECRET_FILE_RE.test(raw) || raw.includes("..")) {
    reject("router_supplement_secret_path_invalid", 400);
  }
  return raw;
}

function validateWgPublicKey(raw: unknown, code: string): string {
  if (typeof raw !== "string" || !SAFE_WG_PUBKEY_RE.test(raw)) reject(code, 400);
  const buf = Buffer.from(raw, "base64");
  if (buf.toString("base64") !== raw || buf.length !== 32 || buf.equals(Buffer.alloc(32))) {
    reject(code, 400);
  }
  return raw;
}

function validatePort(raw: unknown, code: string): number {
  if (typeof raw !== "number" || !Number.isSafeInteger(raw) || raw < 1 || raw > 65_535) {
    reject(code, 400);
  }
  return raw;
}

const SAFE_CID_RE = /^[a-z0-9][a-z0-9_-]{1,31}$/;
const SAFE_ENV_RE = /^[a-z0-9][a-z0-9_-]{1,31}$/;
const SAFE_RECEIVER_ID_RE = /^[a-z0-9][a-z0-9._:-]{1,63}$/;
const ALLOWED_WORKER_FNOS_ENDPOINT_JSON_RE =
  /"fnos_endpoint":\s*"http:\/\/(?:100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d):28462|127\.0\.0\.1:(?:[1-9]\d{3,4}))"/g;

const XR30_WORKER_IDLE_SPEEDTEST_REL = "master-supplement/5.10-observability/xr30-idle-speedtest.sh" as const;
const XR30_WORKER_IDLE_SPEEDTEST_TARGET = "/etc/nsp-speedtest/xr30-idle-speedtest.sh" as const;
const XR30_WORKER_IDLE_SPEEDTEST_SHA256 = "2d6677181e261ec673df64eab05d437c84e9f451726192dfcae6412b41781939" as const;
const XR30_WORKER_LIVE_REC_RO_REL = "master-supplement/5.10-observability/xr30-live-rec-readonly.sh" as const;
const XR30_WORKER_LIVE_REC_RO_TARGET = "/etc/nsp-speedtest/xr30-live-rec-readonly.sh" as const;
const XR30_WORKER_LIVE_REC_RO_SHA256 = "b0bf1ed90779ea1c56c796a2a92f06f8e2c3178c39e3ea8b24078a386d61a156" as const;

const PINNED_XR30_WORKER_SCRIPTS_BY_REL: Readonly<Record<string, string>> = Object.freeze({
  [XR30_WORKER_IDLE_SPEEDTEST_REL]: XR30_WORKER_IDLE_SPEEDTEST_SHA256,
  [XR30_WORKER_LIVE_REC_RO_REL]: XR30_WORKER_LIVE_REC_RO_SHA256,
});

function loadPinnedXr30WorkerScript(
  filename: "xr30-idle-speedtest.sh" | "xr30-live-rec-readonly.sh",
  expectedSha256: string,
  overrideDir?: string,
): { readonly content: string; readonly sha256: string } {
  const thisDir = dirname(fileURLToPath(import.meta.url));
  const candidates: string[] = [];
  const pushCandidateDir = (dir: string | undefined) => {
    const trimmed = typeof dir === "string" ? dir.trim() : "";
    if (trimmed && isAbsolute(trimmed) && !trimmed.includes("..")) {
      candidates.push(join(trimmed, filename));
    }
  };
  pushCandidateDir(overrideDir);
  pushCandidateDir(process.env.NSP_XR30_WORKER_SCRIPTS_DIR);
  candidates.push(
    resolve(thisDir, "../../live-guardian/XR30", filename),
    resolve(thisDir, "../../../live-guardian/XR30", filename),
    resolve(thisDir, "../../../../live-guardian/XR30", filename),
    resolve(thisDir, "../../../../src/live-guardian/XR30", filename),
    resolve(thisDir, "../../../../../src/live-guardian/XR30", filename),
  );
  for (const fullPath of candidates) {
    let st: ReturnType<typeof lstatSync>;
    try {
      st = lstatSync(fullPath);
    } catch {
      continue;
    }
    if (!st.isFile() || st.isSymbolicLink() || st.size <= 0 || st.size > 262_144) {
      reject("router_supplement_worker_script_untrusted", 409);
    }
    const fd = openSync(fullPath, constants.O_RDONLY | constants.O_NOFOLLOW);
    let raw: Buffer;
    try {
      raw = readFileSync(fd);
    } finally {
      closeSync(fd);
    }
    const actualSha = sha256Hex(raw);
    if (actualSha !== expectedSha256) {
      reject("router_supplement_worker_script_sha256_mismatch", 409);
    }
    return { content: raw.toString("utf8"), sha256: actualSha };
  }
  reject("router_supplement_worker_script_missing", 409);
}

function assertCleanSupplementFileContent(relativePath: string, content: string): void {
  const pinnedSha = PINNED_XR30_WORKER_SCRIPTS_BY_REL[relativePath];
  if (pinnedSha !== undefined) {
    if (sha256Hex(content) !== pinnedSha) {
      reject("router_supplement_worker_script_sha256_mismatch", 409);
    }
    for (const check of FORBIDDEN_SUPPLEMENT_PATTERNS) {
      if (check.code === "router_supplement_secret_or_webhook_forbidden") continue;
      if (check.re.test(content)) {
        reject(check.code, 409);
      }
    }
    return;
  }
  if (relativePath === "master-supplement/5.10-observability/worker-config.json") {
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(content) as Record<string, unknown>;
    } catch {
      reject("router_supplement_json_invalid", 409);
    }
    if (parsed.kind !== "xr30_speedtest_worker_config_v1" || typeof parsed.fnos_endpoint !== "string") {
      reject("router_supplement_worker_config_invalid", 409);
    }
    const envStr = typeof parsed.env === "string" ? parsed.env.trim().toLowerCase() : "";
    const tsPortMatch = /^http:\/\/100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}:(\d{4,5})$/.exec(
      parsed.fnos_endpoint.trim(),
    );
    const parsedPort = tsPortMatch ? Number(tsPortMatch[1]!) : undefined;
    const isolatedPort =
      parsedPort !== undefined && parsedPort !== 28462 ? parsedPort : undefined;
    const validatedEp = validateWorkerFnosEndpoint(parsed.fnos_endpoint, {
      env: envStr,
      ...(isolatedPort !== undefined ? { isolatedNonProdTailscalePort: isolatedPort } : {}),
    });
    assertCleanRenderedContent(content, validatedEp);
    return;
  }
  assertCleanRenderedContent(content);
}

const FORBIDDEN_ISOLATED_WORKER_PORTS = new Set([18799, 28460, 28461, 28462]);

function validateWorkerFnosEndpoint(
  raw: unknown,
  options?: { readonly env?: string; readonly isolatedNonProdTailscalePort?: number },
): string {
  if (typeof raw !== "string") reject("router_supplement_worker_endpoint_invalid", 400);
  const trimmed = raw.trim();
  const isoPort = options?.isolatedNonProdTailscalePort;
  if (isoPort !== undefined) {
    const envLower = (options?.env ?? "").trim().toLowerCase();
    if (
      envLower === "" ||
      envLower === "prod" ||
      envLower === "production" ||
      !Number.isSafeInteger(isoPort) ||
      isoPort < 1024 ||
      isoPort > 65_535 ||
      FORBIDDEN_ISOLATED_WORKER_PORTS.has(isoPort)
    ) {
      reject("router_supplement_worker_endpoint_invalid", 400);
    }
  }
  const tsMatch = /^http:\/\/(100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}):(\d{4,5})$/.exec(trimmed);
  if (tsMatch) {
    const ip = validateSafeIpv4(tsMatch[1]!, "router_supplement_worker_endpoint_invalid");
    const port = Number(tsMatch[2]!);
    if (port === 28462 || (isoPort !== undefined && port === isoPort)) {
      return `http://${ip}:${port}`;
    }
  }
  const loMatch = /^http:\/\/127\.0\.0\.1:(\d{4,5})$/.exec(trimmed);
  if (loMatch) {
    const port = Number(loMatch[1]!);
    if (Number.isSafeInteger(port) && port >= 1024 && port <= 65_535 && port !== 18799 && port !== 28460) {
      return `http://127.0.0.1:${port}`;
    }
  }
  reject("router_supplement_worker_endpoint_invalid", 400);
}

function assertCleanRenderedContent(content: string, allowedWorkerFnosEndpoint?: string): void {
  // Permit ONLY explicitly allowlisted benign PassWall2 url_test probe URLs when emitted as probeUrl='...',
  // and validated fnOS worker gateway endpoints ("fnos_endpoint": "http://100.64.0.0/10:28462" or explicitly validated non-prod isolated Tailscale port or offline loopback);
  // all other URLs/webhooks remain strictly forbidden.
  let scanText = content;
  for (const allowedUrl of ALLOWED_BENIGN_PROBE_URLS) {
    scanText = scanText.replaceAll(`probeUrl='${allowedUrl}'`, "probeUrl='approved_benign_probe'");
  }
  if (allowedWorkerFnosEndpoint) {
    scanText = scanText.replaceAll(
      `"fnos_endpoint": "${allowedWorkerFnosEndpoint}"`,
      '"fnos_endpoint": "approved_fnos_worker_gateway"',
    );
  }
  scanText = scanText.replace(ALLOWED_WORKER_FNOS_ENDPOINT_JSON_RE, '"fnos_endpoint": "approved_fnos_worker_gateway"');
  for (const check of FORBIDDEN_SUPPLEMENT_PATTERNS) {
    if (check.re.test(scanText)) {
      reject(check.code, 409);
    }
  }
}

function computeOwnerScope(namespace: string, nonSecretInputs: Readonly<Record<string, unknown>>): string {
  return `${namespace}-${sha256Hex(JSON.stringify({ namespace, ...nonSecretInputs })).slice(0, 32)}`;
}

function ownedUciGuardHelpers(): readonly string[] {
  return [
    "assert_owned_or_absent() {",
    "    local target=\"$1\" existing owned scope",
    "    existing=$(uci -q get \"$target\" 2>/dev/null || true)",
    "    if [ -n \"$existing\" ]; then",
    "        owned=$(uci -q get \"${target}.nsp_managed\" 2>/dev/null || true)",
    "        scope=$(uci -q get \"${target}.nsp_owner_scope\" 2>/dev/null || true)",
    "        if [ \"$owned\" != \"1\" ] || [ \"$scope\" != \"$OWNER_SCOPE\" ]; then",
    "            printf 'refusing_nonowned_or_scope_mismatch_uci_section: %s\\n' \"$target\" >&2",
    "            exit 1",
    "        fi",
    "    fi",
    "}",
    "",
    "preflight_all_owned_or_absent() {",
    "    for sec in \"$@\"; do",
    "        assert_owned_or_absent \"$sec\"",
    "    done",
    "}",
    "",
    "delete_owned_only() {",
    "    local target=\"$1\" existing owned scope",
    "    existing=$(uci -q get \"$target\" 2>/dev/null || true)",
    "    [ -n \"$existing\" ] || return 0",
    "    owned=$(uci -q get \"${target}.nsp_managed\" 2>/dev/null || true)",
    "    scope=$(uci -q get \"${target}.nsp_owner_scope\" 2>/dev/null || true)",
    "    if [ \"$owned\" != \"1\" ] || [ \"$scope\" != \"$OWNER_SCOPE\" ]; then",
    "        printf 'refusing_nonowned_or_scope_mismatch_uci_delete: %s\\n' \"$target\" >&2",
    "        exit 1",
    "    fi",
    "    reconcile_uci delete \"$target\"",
    "}",
  ];
}

function renderSection51WireguardScript(input: Xr30SupplementSection51Input): string {
  if (!Array.isArray(input.roles)) reject("router_supplement_51_invalid", 400);
  const e1Bus = input.roles.find((r) => r.role === "e1_business");
  const e1Prb = input.roles.find((r) => r.role === "e1_probe");
  const e2Bus = input.roles.find((r) => r.role === "e2_business");
  if (!e1Bus || !e1Prb || !e2Bus) reject("router_supplement_51_roles_incomplete", 409);

  const wg0ClientIp = validateSafeIpv4(e1Bus.clientAddress, "router_supplement_51_invalid");
  const wg0ServerIp = validateSafeIpv4(e1Bus.serverAddress, "router_supplement_51_invalid");
  validateSafeIpv4Cidr(e1Bus.cidr, "router_supplement_51_invalid");
  const e1Pub = validateWgPublicKey(e1Bus.exitServerPublicKey, "router_supplement_51_invalid");

  const wgProbeClientIp = validateSafeIpv4(e1Prb.clientAddress, "router_supplement_51_invalid");
  const wgProbeServerIp = validateSafeIpv4(e1Prb.serverAddress, "router_supplement_51_invalid");
  validateSafeIpv4Cidr(e1Prb.cidr, "router_supplement_51_invalid");
  const e1ProbePub = validateWgPublicKey(e1Prb.exitServerPublicKey, "router_supplement_51_invalid");
  if (e1ProbePub !== e1Pub) reject("router_supplement_51_invalid", 400);

  const wg1ClientIp = validateSafeIpv4(e2Bus.clientAddress, "router_supplement_51_invalid");
  const wg1ServerIp = validateSafeIpv4(e2Bus.serverAddress, "router_supplement_51_invalid");
  validateSafeIpv4Cidr(e2Bus.cidr, "router_supplement_51_invalid");
  const e2Pub = validateWgPublicKey(e2Bus.exitServerPublicKey, "router_supplement_51_invalid");

  const liveSubnetCidr = validateSafeIpv4Cidr(input.liveSubnetCidr, "router_supplement_51_invalid");
  const liveDnsVip = validateSafeIpv4(input.liveDnsVip, "router_supplement_51_invalid");
  const liveIf = validateSafeInterface(input.liveInterfaceName ?? "lan_live", "router_supplement_51_invalid");
  const e1DestCidr = validateSafeIpv4Cidr(input.e1PrivateDestCidr ?? `${wg0ServerIp}/32`, "router_supplement_51_invalid");
  const e2DestCidr = validateSafeIpv4Cidr(input.e2PrivateDestCidr ?? `${wg1ServerIp}/32`, "router_supplement_51_invalid");

  const table100 = input.liveRoutingTable ?? ROUTER_STARTUP_POLICY.liveRoutingTable;
  const bhMetric = input.blackholeMetric ?? ROUTER_STARTUP_POLICY.liveBlackholeMetric;
  if (!Number.isSafeInteger(table100) || table100 !== 100) reject("router_supplement_51_invalid", 400);
  if (!Number.isSafeInteger(bhMetric) || bhMetric < 100 || bhMetric > 65535) reject("router_supplement_51_invalid", 400);

  const wg0KeyFile = validateLocalSecretPath(input.localPrivateKeyFiles?.wg0, "/etc/nsp-secrets/wg0.key");
  const wgProbeKeyFile = validateLocalSecretPath(input.localPrivateKeyFiles?.wg_probe, "/etc/nsp-secrets/wg_probe.key");
  const wg1KeyFile = validateLocalSecretPath(input.localPrivateKeyFiles?.wg1, "/etc/nsp-secrets/wg1.key");
  const ownerScope = computeOwnerScope("nsp51", {
    wg0ClientIp,
    wg0ServerIp,
    wgProbeClientIp,
    wgProbeServerIp,
    wg1ClientIp,
    wg1ServerIp,
    e1DestCidr,
    e2DestCidr,
    liveDnsVip,
    liveSubnetCidr,
    liveIf,
    table100,
    bhMetric,
  });

  return [
    "#!/bin/sh",
    "# Section 5.1 — Owned named-section UCI reconcile for wg0/wg_probe/wg1 + policy rules (90/91/95/100) + table 100 blackhole.",
    "# Staged-only inert helper: device-only 0600 private key injection; refuses non-owned or cross-scope UCI conflicts;",
    "# never wholesale-replaces /etc/config/network or touches existing wan/lan/default routes.",
    "set -eu",
    "",
    "ACTION=\"${1:-dry-run}\"",
    "APPLY_ALLOWED=\"${NSP_MASTER_APPLY_EXPLICIT:-0}\"",
    `OWNER_SCOPE="${ownerScope}"`,
    `WG0_KEY_FILE="${wg0KeyFile}"`,
    `WG_PROBE_KEY_FILE="${wgProbeKeyFile}"`,
    `WG1_KEY_FILE="${wg1KeyFile}"`,
    "OWNED_SECTIONS=\"network.wg0 network.nsp_peer_wg0 network.wg_probe network.nsp_peer_wg_probe network.wg1 network.nsp_peer_wg1 network.nsp_rule_e1_t101 network.nsp_rule_e2_t102 network.nsp_rule_live_dns_t100 network.nsp_rule_live_src_t100 network.nsp_live_blackhole_t100\"",
    "",
    "reconcile_uci() {",
    "    if [ \"$ACTION\" = \"dry-run\" ] || [ \"$APPLY_ALLOWED\" != \"1\" ]; then",
    "        printf '[dry-run] uci %s\\n' \"$*\"",
    "        return 0",
    "    fi",
    "    uci \"$@\"",
    "}",
    "",
    ...ownedUciGuardHelpers(),
    "",
    "case \"$ACTION\" in",
    "    dry-run|apply)",
    "        if [ \"$ACTION\" = \"apply\" ] && [ \"$APPLY_ALLOWED\" = \"1\" ]; then",
    "            preflight_all_owned_or_absent $OWNED_SECTIONS",
    "            for kf in \"$WG0_KEY_FILE\" \"$WG_PROBE_KEY_FILE\" \"$WG1_KEY_FILE\"; do",
    "                [ -f \"$kf\" ] && [ ! -L \"$kf\" ] || { echo \"missing device-local 0600 wg key file: $kf\" >&2; exit 1; }",
    "            done",
    "        fi",
    "        # wg0 (E1 business): MTU 1256, ip4table 101, listen 51820, peer 127.0.0.1:51821, keepalive 15, default only in table 101",
    "        reconcile_uci set network.wg0=interface",
    "        reconcile_uci set network.wg0.nsp_managed='1'",
    `        reconcile_uci set network.wg0.nsp_owner_scope='${ownerScope}'`,
    "        reconcile_uci set network.wg0.proto='wireguard'",
    "        reconcile_uci set network.wg0.mtu='1256'",
    "        reconcile_uci set network.wg0.ip4table='101'",
    "        reconcile_uci set network.wg0.listen_port='51820'",
    "        reconcile_uci set network.wg0.auto='0'",
    "        reconcile_uci delete network.wg0.addresses 2>/dev/null || true",
    `        reconcile_uci add_list network.wg0.addresses='${wg0ClientIp}/30'`,
    "        if [ \"$ACTION\" = \"apply\" ] && [ \"$APPLY_ALLOWED\" = \"1\" ]; then uci set \"network.wg0.private_key=$(tr -d '\\r\\n' < \"$WG0_KEY_FILE\")\"; fi",
    "        reconcile_uci set network.nsp_peer_wg0=wireguard_wg0",
    "        reconcile_uci set network.nsp_peer_wg0.nsp_managed='1'",
    `        reconcile_uci set network.nsp_peer_wg0.nsp_owner_scope='${ownerScope}'`,
    `        reconcile_uci set network.nsp_peer_wg0.public_key='${e1Pub}'`,
    "        reconcile_uci set network.nsp_peer_wg0.endpoint_host='127.0.0.1'",
    "        reconcile_uci set network.nsp_peer_wg0.endpoint_port='51821'",
    "        reconcile_uci set network.nsp_peer_wg0.persistent_keepalive='15'",
    "        reconcile_uci set network.nsp_peer_wg0.route_allowed_ips='1'",
    "        reconcile_uci delete network.nsp_peer_wg0.allowed_ips 2>/dev/null || true",
    "        reconcile_uci add_list network.nsp_peer_wg0.allowed_ips='0.0.0.0/0'",
    "",
    "        # wg_probe (E1 independent probe): MTU 1256, NO default route, listen 51829, peer 127.0.0.1:51822, keepalive 20, /32 only",
    "        reconcile_uci set network.wg_probe=interface",
    "        reconcile_uci set network.wg_probe.nsp_managed='1'",
    `        reconcile_uci set network.wg_probe.nsp_owner_scope='${ownerScope}'`,
    "        reconcile_uci set network.wg_probe.proto='wireguard'",
    "        reconcile_uci set network.wg_probe.mtu='1256'",
    "        reconcile_uci set network.wg_probe.listen_port='51829'",
    "        reconcile_uci set network.wg_probe.auto='0'",
    "        reconcile_uci delete network.wg_probe.addresses 2>/dev/null || true",
    `        reconcile_uci add_list network.wg_probe.addresses='${wgProbeClientIp}/30'`,
    "        if [ \"$ACTION\" = \"apply\" ] && [ \"$APPLY_ALLOWED\" = \"1\" ]; then uci set \"network.wg_probe.private_key=$(tr -d '\\r\\n' < \"$WG_PROBE_KEY_FILE\")\"; fi",
    "        reconcile_uci set network.nsp_peer_wg_probe=wireguard_wg_probe",
    "        reconcile_uci set network.nsp_peer_wg_probe.nsp_managed='1'",
    `        reconcile_uci set network.nsp_peer_wg_probe.nsp_owner_scope='${ownerScope}'`,
    `        reconcile_uci set network.nsp_peer_wg_probe.public_key='${e1ProbePub}'`,
    "        reconcile_uci set network.nsp_peer_wg_probe.endpoint_host='127.0.0.1'",
    "        reconcile_uci set network.nsp_peer_wg_probe.endpoint_port='51822'",
    "        reconcile_uci set network.nsp_peer_wg_probe.persistent_keepalive='20'",
    "        reconcile_uci set network.nsp_peer_wg_probe.route_allowed_ips='1'",
    "        reconcile_uci delete network.nsp_peer_wg_probe.allowed_ips 2>/dev/null || true",
    `        reconcile_uci add_list network.nsp_peer_wg_probe.allowed_ips='${wgProbeServerIp}/32'`,
    "",
    "        # wg1 (E2 standby): MTU 1256, ip4table 102, listen 51830, peer 127.0.0.1:51831, keepalive 25, default only in table 102",
    "        reconcile_uci set network.wg1=interface",
    "        reconcile_uci set network.wg1.nsp_managed='1'",
    `        reconcile_uci set network.wg1.nsp_owner_scope='${ownerScope}'`,
    "        reconcile_uci set network.wg1.proto='wireguard'",
    "        reconcile_uci set network.wg1.mtu='1256'",
    "        reconcile_uci set network.wg1.ip4table='102'",
    "        reconcile_uci set network.wg1.listen_port='51830'",
    "        reconcile_uci set network.wg1.auto='0'",
    "        reconcile_uci delete network.wg1.addresses 2>/dev/null || true",
    `        reconcile_uci add_list network.wg1.addresses='${wg1ClientIp}/30'`,
    "        if [ \"$ACTION\" = \"apply\" ] && [ \"$APPLY_ALLOWED\" = \"1\" ]; then uci set \"network.wg1.private_key=$(tr -d '\\r\\n' < \"$WG1_KEY_FILE\")\"; fi",
    "        reconcile_uci set network.nsp_peer_wg1=wireguard_wg1",
    "        reconcile_uci set network.nsp_peer_wg1.nsp_managed='1'",
    `        reconcile_uci set network.nsp_peer_wg1.nsp_owner_scope='${ownerScope}'`,
    `        reconcile_uci set network.nsp_peer_wg1.public_key='${e2Pub}'`,
    "        reconcile_uci set network.nsp_peer_wg1.endpoint_host='127.0.0.1'",
    "        reconcile_uci set network.nsp_peer_wg1.endpoint_port='51831'",
    "        reconcile_uci set network.nsp_peer_wg1.persistent_keepalive='25'",
    "        reconcile_uci set network.nsp_peer_wg1.route_allowed_ips='1'",
    "        reconcile_uci delete network.nsp_peer_wg1.allowed_ips 2>/dev/null || true",
    "        reconcile_uci add_list network.nsp_peer_wg1.allowed_ips='0.0.0.0/0'",
    "",
    "        # Policy rules: priority 90 (E1->101), 91 (E2->102), 95 (live DNS VIP/32->100), 100 (live-br src+in->100) + blackhole table 100 metric 9999",
    "        reconcile_uci set network.nsp_rule_e1_t101=rule",
    "        reconcile_uci set network.nsp_rule_e1_t101.nsp_managed='1'",
    `        reconcile_uci set network.nsp_rule_e1_t101.nsp_owner_scope='${ownerScope}'`,
    "        reconcile_uci set network.nsp_rule_e1_t101.priority='90'",
    `        reconcile_uci set network.nsp_rule_e1_t101.dest='${e1DestCidr}'`,
    "        reconcile_uci set network.nsp_rule_e1_t101.lookup='101'",
    "        reconcile_uci set network.nsp_rule_e2_t102=rule",
    "        reconcile_uci set network.nsp_rule_e2_t102.nsp_managed='1'",
    `        reconcile_uci set network.nsp_rule_e2_t102.nsp_owner_scope='${ownerScope}'`,
    "        reconcile_uci set network.nsp_rule_e2_t102.priority='91'",
    `        reconcile_uci set network.nsp_rule_e2_t102.dest='${e2DestCidr}'`,
    "        reconcile_uci set network.nsp_rule_e2_t102.lookup='102'",
    "        reconcile_uci set network.nsp_rule_live_dns_t100=rule",
    "        reconcile_uci set network.nsp_rule_live_dns_t100.nsp_managed='1'",
    `        reconcile_uci set network.nsp_rule_live_dns_t100.nsp_owner_scope='${ownerScope}'`,
    "        reconcile_uci set network.nsp_rule_live_dns_t100.priority='95'",
    `        reconcile_uci set network.nsp_rule_live_dns_t100.in='${liveIf}'`,
    `        reconcile_uci set network.nsp_rule_live_dns_t100.dest='${liveDnsVip}/32'`,
    `        reconcile_uci set network.nsp_rule_live_dns_t100.lookup='${table100}'`,
    "        reconcile_uci set network.nsp_rule_live_src_t100=rule",
    "        reconcile_uci set network.nsp_rule_live_src_t100.nsp_managed='1'",
    `        reconcile_uci set network.nsp_rule_live_src_t100.nsp_owner_scope='${ownerScope}'`,
    "        reconcile_uci set network.nsp_rule_live_src_t100.priority='100'",
    `        reconcile_uci set network.nsp_rule_live_src_t100.src='${liveSubnetCidr}'`,
    `        reconcile_uci set network.nsp_rule_live_src_t100.in='${liveIf}'`,
    `        reconcile_uci set network.nsp_rule_live_src_t100.lookup='${table100}'`,
    "        reconcile_uci set network.nsp_live_blackhole_t100=route",
    "        reconcile_uci set network.nsp_live_blackhole_t100.nsp_managed='1'",
    `        reconcile_uci set network.nsp_live_blackhole_t100.nsp_owner_scope='${ownerScope}'`,
    "        reconcile_uci set network.nsp_live_blackhole_t100.interface='loopback'",
    "        reconcile_uci set network.nsp_live_blackhole_t100.target='0.0.0.0/0'",
    "        reconcile_uci set network.nsp_live_blackhole_t100.type='blackhole'",
    `        reconcile_uci set network.nsp_live_blackhole_t100.table='${table100}'`,
    `        reconcile_uci set network.nsp_live_blackhole_t100.metric='${bhMetric}'`,
    "        reconcile_uci commit network",
    "        ;;",
    "    stop|rollback)",
    "        if [ \"$APPLY_ALLOWED\" = \"1\" ]; then preflight_all_owned_or_absent $OWNED_SECTIONS; fi",
    "        for sec in $OWNED_SECTIONS; do delete_owned_only \"$sec\"; done",
    "        reconcile_uci commit network",
    "        ;;",
    "    *)",
    "        echo \"usage: $0 dry-run|apply|stop|rollback\" >&2; exit 2",
    "        ;;",
    "esac",
    "",
  ].join("\n");
}

function renderSection52LiveWlanScript(input: Xr30SupplementSection52Input): string {
  if (input.freshNewDeviceScope !== true || input.radioDevice !== "radio1" || input.uplinkPinnedByManager !== true) {
    reject("router_supplement_52_hardware_scope_unconfirmed", 409);
  }
  const liveSubnetCidr = validateSafeIpv4Cidr(input.liveSubnetCidr, "router_supplement_52_invalid");
  const liveGw = validateSafeIpv4(input.liveGatewayIp, "router_supplement_52_invalid");
  const liveDnsVip = validateSafeIpv4(input.liveDnsVip, "router_supplement_52_invalid");
  const liveSsidRef = validateSafeTag(input.liveSsidRef, "router_supplement_52_invalid");
  const dailySsidRef = validateSafeTag(input.dailySsidRef, "router_supplement_52_invalid");
  if (liveSsidRef === dailySsidRef) reject("router_supplement_52_invalid", 400);
  const pskSecretFile = validateLocalSecretPath(input.localPskSecretFile, "/etc/nsp-secrets/live-wlan-psk.env");
  const ownerScope = computeOwnerScope("nsp52", {
    radioDevice: "radio1",
    liveSubnetCidr,
    liveGw,
    liveDnsVip,
    liveSsidRef,
    dailySsidRef,
  });

  return [
    "#!/bin/sh",
    "# Section 5.2 — Fresh-new-device ONLY named-section UCI reconcile for br-live/lan_live + dual radio1 SSIDs (lan_live vs existing lan) + live_wg anti-leak firewall.",
    "# NEVER wholesale-replaces UCI files, NEVER embeds SSID passphrases, NEVER creates open Wi-Fi, NEVER touches existing lan/wan/default zone/global DHCP.",
    "set -eu",
    "",
    "ACTION=\"${1:-dry-run}\"",
    "APPLY_ALLOWED=\"${NSP_MASTER_FRESH_DEVICE_APPLY:-0}\"",
    `OWNER_SCOPE="${ownerScope}"`,
    `LOCAL_PSK_FILE="\${NSP_WLAN_PSK_FILE:-${pskSecretFile}}"`,
    "OWNED_NET=\"network.nsp_br_live network.lan_live\"",
    "OWNED_DHCP=\"dhcp.lan_live\"",
    "OWNED_WIFI=\"wireless.nsp_live_5g wireless.nsp_daily_5g\"",
    "OWNED_FW=\"firewall.nsp_zone_lan_live firewall.nsp_zone_live_wg firewall.nsp_fwd_live_to_wg firewall.nsp_rule_live_dhcp67 firewall.nsp_redirect_live_dns53 firewall.nsp_rule_live_reject_dot853 firewall.nsp_rule_live_reject_ipv6\"",
    "",
    "reconcile_uci() {",
    "    if [ \"$ACTION\" = \"dry-run\" ] || [ \"$APPLY_ALLOWED\" != \"1\" ]; then",
    "        printf '[dry-run] uci %s\\n' \"$*\"",
    "        return 0",
    "    fi",
    "    uci \"$@\"",
    "}",
    "",
    ...ownedUciGuardHelpers(),
    "",
    "case \"$ACTION\" in",
    "    dry-run|apply)",
    "        LIVE_SSID_DISABLED='1'",
    "        DAILY_SSID_DISABLED='1'",
    "        LIVE_PSK=''",
    "        DAILY_PSK=''",
    "        WLAN_AUTH_FILE=\"${NSP_WLAN_AUTH_FILE:-/.nsp-standard-state/wlan.authorized}\"",
    "        if [ \"$ACTION\" = \"apply\" ] && [ \"$APPLY_ALLOWED\" = \"1\" ]; then",
    "            preflight_all_owned_or_absent $OWNED_NET $OWNED_DHCP $OWNED_WIFI $OWNED_FW",
    "            if [ -f \"$LOCAL_PSK_FILE\" ] && [ ! -L \"$LOCAL_PSK_FILE\" ]; then",
    "                LIVE_PSK=$(awk '/^LIVE_PSK=/{sub(/^LIVE_PSK=/,\"\"); print; exit}' \"$LOCAL_PSK_FILE\" 2>/dev/null | tr -d '\\r\\n')",
    "                DAILY_PSK=$(awk '/^DAILY_PSK=/{sub(/^DAILY_PSK=/,\"\"); print; exit}' \"$LOCAL_PSK_FILE\" 2>/dev/null | tr -d '\\r\\n')",
    "            fi",
    "            # Missing local private PSK supply or explicit per-tenant authorization keeps SSIDs disabled (never open network).",
    "            if [ \"${NSP_WLAN_ENABLE_ALLOWED:-0}\" = \"1\" ] && [ -f \"$WLAN_AUTH_FILE\" ] && [ ! -L \"$WLAN_AUTH_FILE\" ] && [ \"$(tr -d '\\r\\n' < \"$WLAN_AUTH_FILE\" 2>/dev/null)\" = \"NSP_WLAN_AUTHORIZED=1\" ] && [ \"${#LIVE_PSK}\" -ge 8 ] && [ \"${#DAILY_PSK}\" -ge 8 ]; then",
    "                LIVE_SSID_DISABLED='0'",
    "                DAILY_SSID_DISABLED='0'",
    "            fi",
    "        fi",
    "        # Owned bridge br-live & interface lan_live (existing lan/wan/default untouched)",
    "        reconcile_uci set network.nsp_br_live=device",
    "        reconcile_uci set network.nsp_br_live.nsp_managed='1'",
    `        reconcile_uci set network.nsp_br_live.nsp_owner_scope='${ownerScope}'`,
    "        reconcile_uci set network.nsp_br_live.name='br-live'",
    "        reconcile_uci set network.nsp_br_live.type='bridge'",
    "        reconcile_uci set network.nsp_br_live.bridge_empty='1'",
    "        reconcile_uci set network.nsp_br_live.ipv6='0'",
    "        reconcile_uci set network.lan_live=interface",
    "        reconcile_uci set network.lan_live.nsp_managed='1'",
    `        reconcile_uci set network.lan_live.nsp_owner_scope='${ownerScope}'`,
    "        reconcile_uci set network.lan_live.device='br-live'",
    "        reconcile_uci set network.lan_live.proto='static'",
    `        reconcile_uci set network.lan_live.ipaddr='${liveGw}'`,
    "        reconcile_uci set network.lan_live.netmask='255.255.255.0'",
    "        reconcile_uci set network.lan_live.ipv6='0'",
    "        reconcile_uci set network.lan_live.delegate='0'",
    "        reconcile_uci set network.lan_live.auto='0'",
    "        if [ \"$LIVE_SSID_DISABLED\" = \"0\" ]; then reconcile_uci set network.lan_live.auto='1'; fi",
    "",
    "        # Isolated IPv4 DHCP on lan_live only (100/50 12h); IPv6 RA/DHCPv6/NDP disabled on lan_live only",
    "        reconcile_uci set dhcp.lan_live=dhcp",
    "        reconcile_uci set dhcp.lan_live.nsp_managed='1'",
    `        reconcile_uci set dhcp.lan_live.nsp_owner_scope='${ownerScope}'`,
    "        reconcile_uci set dhcp.lan_live.interface='lan_live'",
    "        reconcile_uci set dhcp.lan_live.start='100'",
    "        reconcile_uci set dhcp.lan_live.limit='50'",
    "        reconcile_uci set dhcp.lan_live.leasetime='12h'",
    "        reconcile_uci set dhcp.lan_live.ra='disabled'",
    "        reconcile_uci set dhcp.lan_live.dhcpv6='disabled'",
    "        reconcile_uci set dhcp.lan_live.ndp='disabled'",
    "        reconcile_uci delete dhcp.lan_live.dhcp_option 2>/dev/null || true",
    `        reconcile_uci add_list dhcp.lan_live.dhcp_option='6,${liveDnsVip}'`,
    "        reconcile_uci set dhcp.lan_live.ignore='1'",
    "        if [ \"$LIVE_SSID_DISABLED\" = \"0\" ]; then reconcile_uci set dhcp.lan_live.ignore='0'; fi",
    "",
    "        # Dual radio1 SSIDs referencing separate networks: nsp_live_5g -> lan_live, nsp_daily_5g -> existing lan",
    "        reconcile_uci set wireless.nsp_live_5g=wifi-iface",
    "        reconcile_uci set wireless.nsp_live_5g.nsp_managed='1'",
    `        reconcile_uci set wireless.nsp_live_5g.nsp_owner_scope='${ownerScope}'`,
    "        reconcile_uci set wireless.nsp_live_5g.device='radio1'",
    "        reconcile_uci set wireless.nsp_live_5g.mode='ap'",
    "        reconcile_uci set wireless.nsp_live_5g.network='lan_live'",
    `        reconcile_uci set wireless.nsp_live_5g.ssid='${liveSsidRef}'`,
    "        reconcile_uci set wireless.nsp_live_5g.encryption='psk2+ccmp'",
    "        reconcile_uci set wireless.nsp_live_5g.disabled=\"$LIVE_SSID_DISABLED\"",
    "        if [ -n \"$LIVE_PSK\" ]; then reconcile_uci set \"wireless.nsp_live_5g.key=$LIVE_PSK\"; fi",
    "        reconcile_uci set wireless.nsp_daily_5g=wifi-iface",
    "        reconcile_uci set wireless.nsp_daily_5g.nsp_managed='1'",
    `        reconcile_uci set wireless.nsp_daily_5g.nsp_owner_scope='${ownerScope}'`,
    "        reconcile_uci set wireless.nsp_daily_5g.device='radio1'",
    "        reconcile_uci set wireless.nsp_daily_5g.mode='ap'",
    "        reconcile_uci set wireless.nsp_daily_5g.network='lan'",
    `        reconcile_uci set wireless.nsp_daily_5g.ssid='${dailySsidRef}'`,
    "        reconcile_uci set wireless.nsp_daily_5g.encryption='psk2+ccmp'",
    "        reconcile_uci set wireless.nsp_daily_5g.disabled=\"$DAILY_SSID_DISABLED\"",
    "        if [ -n \"$DAILY_PSK\" ]; then reconcile_uci set \"wireless.nsp_daily_5g.key=$DAILY_PSK\"; fi",
    "",
    "        # Owned firewall zones & rules (never touches existing default/lan/wan zones)",
    "        reconcile_uci set firewall.nsp_zone_lan_live=zone",
    "        reconcile_uci set firewall.nsp_zone_lan_live.nsp_managed='1'",
    `        reconcile_uci set firewall.nsp_zone_lan_live.nsp_owner_scope='${ownerScope}'`,
    "        reconcile_uci set firewall.nsp_zone_lan_live.name='lan_live'",
    "        reconcile_uci delete firewall.nsp_zone_lan_live.network 2>/dev/null || true",
    "        reconcile_uci add_list firewall.nsp_zone_lan_live.network='lan_live'",
    "        reconcile_uci set firewall.nsp_zone_lan_live.input='REJECT'",
    "        reconcile_uci set firewall.nsp_zone_lan_live.output='ACCEPT'",
    "        reconcile_uci set firewall.nsp_zone_lan_live.forward='REJECT'",
    "        reconcile_uci set firewall.nsp_zone_live_wg=zone",
    "        reconcile_uci set firewall.nsp_zone_live_wg.nsp_managed='1'",
    `        reconcile_uci set firewall.nsp_zone_live_wg.nsp_owner_scope='${ownerScope}'`,
    "        reconcile_uci set firewall.nsp_zone_live_wg.name='live_wg'",
    "        reconcile_uci delete firewall.nsp_zone_live_wg.network 2>/dev/null || true",
    "        reconcile_uci add_list firewall.nsp_zone_live_wg.network='wg0'",
    "        reconcile_uci add_list firewall.nsp_zone_live_wg.network='wg1'",
    "        reconcile_uci add_list firewall.nsp_zone_live_wg.network='wg_probe'",
    "        reconcile_uci set firewall.nsp_zone_live_wg.input='REJECT'",
    "        reconcile_uci set firewall.nsp_zone_live_wg.output='ACCEPT'",
    "        reconcile_uci set firewall.nsp_zone_live_wg.forward='REJECT'",
    "        reconcile_uci set firewall.nsp_zone_live_wg.masq='1'",
    "        reconcile_uci set firewall.nsp_zone_live_wg.mtu_fix='1'",
    "        reconcile_uci set firewall.nsp_fwd_live_to_wg=forwarding",
    "        reconcile_uci set firewall.nsp_fwd_live_to_wg.nsp_managed='1'",
    `        reconcile_uci set firewall.nsp_fwd_live_to_wg.nsp_owner_scope='${ownerScope}'`,
    "        reconcile_uci set firewall.nsp_fwd_live_to_wg.src='lan_live'",
    "        reconcile_uci set firewall.nsp_fwd_live_to_wg.dest='live_wg'",
    "        reconcile_uci set firewall.nsp_rule_live_dhcp67=rule",
    "        reconcile_uci set firewall.nsp_rule_live_dhcp67.nsp_managed='1'",
    `        reconcile_uci set firewall.nsp_rule_live_dhcp67.nsp_owner_scope='${ownerScope}'`,
    "        reconcile_uci set firewall.nsp_rule_live_dhcp67.name='NSP_Live_DHCP_67'",
    "        reconcile_uci set firewall.nsp_rule_live_dhcp67.src='lan_live'",
    "        reconcile_uci set firewall.nsp_rule_live_dhcp67.proto='udp'",
    "        reconcile_uci set firewall.nsp_rule_live_dhcp67.dest_port='67'",
    "        reconcile_uci set firewall.nsp_rule_live_dhcp67.family='ipv4'",
    "        reconcile_uci set firewall.nsp_rule_live_dhcp67.target='ACCEPT'",
    "        reconcile_uci set firewall.nsp_redirect_live_dns53=redirect",
    "        reconcile_uci set firewall.nsp_redirect_live_dns53.nsp_managed='1'",
    `        reconcile_uci set firewall.nsp_redirect_live_dns53.nsp_owner_scope='${ownerScope}'`,
    "        reconcile_uci set firewall.nsp_redirect_live_dns53.name='NSP_Live_Force_DNS_53'",
    "        reconcile_uci set firewall.nsp_redirect_live_dns53.src='lan_live'",
    "        reconcile_uci set firewall.nsp_redirect_live_dns53.proto='tcp udp'",
    "        reconcile_uci set firewall.nsp_redirect_live_dns53.src_dport='53'",
    `        reconcile_uci set firewall.nsp_redirect_live_dns53.dest_ip='${liveDnsVip}'`,
    "        reconcile_uci set firewall.nsp_redirect_live_dns53.dest_port='53'",
    "        reconcile_uci set firewall.nsp_redirect_live_dns53.family='ipv4'",
    "        reconcile_uci set firewall.nsp_redirect_live_dns53.reflection='0'",
    "        reconcile_uci set firewall.nsp_redirect_live_dns53.target='DNAT'",
    "        reconcile_uci set firewall.nsp_rule_live_reject_dot853=rule",
    "        reconcile_uci set firewall.nsp_rule_live_reject_dot853.nsp_managed='1'",
    `        reconcile_uci set firewall.nsp_rule_live_reject_dot853.nsp_owner_scope='${ownerScope}'`,
    "        reconcile_uci set firewall.nsp_rule_live_reject_dot853.name='NSP_Live_Reject_DoT_853'",
    "        reconcile_uci set firewall.nsp_rule_live_reject_dot853.src='lan_live'",
    "        reconcile_uci set firewall.nsp_rule_live_reject_dot853.proto='tcp udp'",
    "        reconcile_uci set firewall.nsp_rule_live_reject_dot853.dest_port='853'",
    "        reconcile_uci set firewall.nsp_rule_live_reject_dot853.target='REJECT'",
    "        reconcile_uci set firewall.nsp_rule_live_reject_ipv6=rule",
    "        reconcile_uci set firewall.nsp_rule_live_reject_ipv6.nsp_managed='1'",
    `        reconcile_uci set firewall.nsp_rule_live_reject_ipv6.nsp_owner_scope='${ownerScope}'`,
    "        reconcile_uci set firewall.nsp_rule_live_reject_ipv6.name='NSP_Live_Reject_IPv6_Leak'",
    "        reconcile_uci set firewall.nsp_rule_live_reject_ipv6.src='lan_live'",
    "        reconcile_uci set firewall.nsp_rule_live_reject_ipv6.family='ipv6'",
    "        reconcile_uci set firewall.nsp_rule_live_reject_ipv6.proto='all'",
    "        reconcile_uci set firewall.nsp_rule_live_reject_ipv6.target='REJECT'",
    "        reconcile_uci commit network",
    "        reconcile_uci commit dhcp",
    "        reconcile_uci commit wireless",
    "        reconcile_uci commit firewall",
    "        ;;",
    "    stop|rollback)",
    "        if [ \"$APPLY_ALLOWED\" = \"1\" ]; then preflight_all_owned_or_absent $OWNED_NET $OWNED_DHCP $OWNED_WIFI $OWNED_FW; fi",
    "        for sec in $OWNED_FW; do delete_owned_only \"$sec\"; done",
    "        for sec in $OWNED_WIFI; do delete_owned_only \"$sec\"; done",
    "        for sec in $OWNED_DHCP; do delete_owned_only \"$sec\"; done",
    "        for sec in $OWNED_NET; do delete_owned_only \"$sec\"; done",
    "        reconcile_uci commit firewall",
    "        reconcile_uci commit wireless",
    "        reconcile_uci commit dhcp",
    "        reconcile_uci commit network",
    "        ;;",
    "    *)",
    "        echo \"usage: $0 dry-run|apply|stop|rollback\" >&2; exit 2",
    "        ;;",
    "esac",
    "",
  ].join("\n");
}

function normalizeBandwidthMbit(bwRaw: string | number): string {
  if (typeof bwRaw === "number" && Number.isFinite(bwRaw) && bwRaw > 0) {
    return `${Math.round(bwRaw)}mbit`;
  }
  const s = String(bwRaw).trim().toLowerCase();
  return /^\d+$/.test(s) ? `${s}mbit` : s;
}

function renderSection56CakeHotplug(
  ref: Xr30OriginalSupplementReferenceBody,
  bwRaw: string | number,
  ntpHost: string,
  layout: Pick<Xr30ComposedRuntimeMaster["layout"], "runtimeDir" | "routeControllerPath">,
): string {
  const bw = normalizeBandwidthMbit(bwRaw);
  if (!SAFE_BW_RE.test(bw)) reject("router_supplement_56_invalid", 400);
  const safeNtp = validateSafeIpOrHost(ntpHost, "router_supplement_56_invalid");
  const roamRuntimeDir = layout.runtimeDir.trim().replace(/\/+$/, "");
  const routeCtlPath = layout.routeControllerPath.trim();
  if (
    !roamRuntimeDir.startsWith("/") ||
    roamRuntimeDir.includes("..") ||
    roamRuntimeDir.includes("//") ||
    !/^\/[A-Za-z0-9._/-]+$/.test(roamRuntimeDir) ||
    SHELL_META_RE.test(roamRuntimeDir) ||
    !routeCtlPath.startsWith("/") ||
    routeCtlPath.includes("..") ||
    routeCtlPath.includes("//") ||
    !/^\/[A-Za-z0-9._/-]+$/.test(routeCtlPath) ||
    SHELL_META_RE.test(routeCtlPath)
  ) {
    reject("router_supplement_56_invalid", 400);
  }

  // Reuse literal sanitized original 95-wg-roam.reference.sh body with explicit placeholder binding,
  // active-order runtime state alignment (/usr/local/bin/wg-roam-ctl.sh + /var/run/nsp-wg-roam + tc-full),
  // and guard keeping unprovisioned/boot-initializing state inert while firing automatically on live WAN/WG hotplug.
  let rendered = ref.body
    .replace("<WAN_UP_MBIT>", bw)
    .replace(/@@ORIGINAL_6_IP_1@@/g, safeNtp)
    .replaceAll("/usr/bin/wg-roam-ctl.sh", routeCtlPath)
    .replaceAll("/var/run/wg-roam-ping.pid", `${roamRuntimeDir}/wg-roam-ping.pid`)
    .replaceAll("/var/run/wg-probe-ping.pid", `${roamRuntimeDir}/wg-probe-ping.pid`)
    .replaceAll("tc qdisc replace", "\"$TC_BIN\" qdisc replace")
    .replace(
      "    wan)\n        (",
      `    wan)\n        [ "\${NSP_MASTER_WAN_REBIND_ENABLED:-0}" = "1" ] || { [ -f /.nsp-standard-state/active-generation.json ] && [ -f "${roamRuntimeDir}/wg-roam.state" ]; } || exit 0\n        (`,
    );
  rendered = rendered.replace(
    "[ \"$ACTION\" = \"ifup\" ] || exit 0",
    [
      `[ "\${NSP_CAKE_HOTPLUG_ENABLED:-0}" = "1" ] || { [ -f /.nsp-standard-state/active-generation.json ] && [ -d "${roamRuntimeDir}" ]; } || exit 0`,
      "[ \"$ACTION\" = \"ifup\" ] || exit 0",
      "TC_BIN=\"/usr/libexec/tc-full\"",
      "[ -x \"$TC_BIN\" ] || TC_BIN=\"tc\"",
    ].join("\n"),
  );
  assertCleanRenderedContent(rendered);
  return rendered;
}

function renderSection56CakeOwnedCtl(bwRaw: string | number): string {
  const bw = normalizeBandwidthMbit(bwRaw);
  if (!SAFE_BW_RE.test(bw)) reject("router_supplement_56_invalid", 400);
  return [
    "#!/bin/sh",
    "# Section 5.6 — Owned-only CAKE apply/stop/rollback helper strictly scoped to wg0 and wg1.",
    "set -eu",
    `BW="${bw}"`,
    "TC_BIN=\"/usr/libexec/tc-full\"",
    "[ -x \"$TC_BIN\" ] || TC_BIN=\"/sbin/tc\"",
    "ACTION=\"${1:-dry-run}\"",
    "for dev in wg0 wg1; do",
    "    case \"$ACTION\" in",
    "        dry-run)",
    "            printf '[dry-run] %s qdisc replace dev %s root cake bandwidth %s rtt 200ms diffserv4 nat\\n' \"$TC_BIN\" \"$dev\" \"$BW\"",
    "            ;;",
    "        apply)",
    "            [ \"${NSP_CAKE_HOTPLUG_ENABLED:-0}\" = \"1\" ] || { echo 'cake apply disabled by default' >&2; exit 0; }",
    "            [ -d \"/sys/class/net/$dev\" ] && \"$TC_BIN\" qdisc replace dev \"$dev\" root cake bandwidth \"$BW\" rtt 200ms diffserv4 nat 2>/dev/null || true",
    "            ;;",
    "        stop|rollback)",
    "            [ -d \"/sys/class/net/$dev\" ] && \"$TC_BIN\" qdisc del dev \"$dev\" root 2>/dev/null || true",
    "            ;;",
    "        *)",
    "            echo \"usage: $0 dry-run|apply|stop|rollback\" >&2; exit 2",
    "            ;;",
    "    esac",
    "done",
    "",
  ].join("\n");
}

function renderSection57AlertFiles(
  daemonRef: Xr30OriginalSupplementReferenceBody,
  initRef: Xr30OriginalSupplementReferenceBody,
  input: Xr30SupplementSection57Input,
  layout: Pick<Xr30ComposedRuntimeMaster["layout"], "runtimeDir">,
): { readonly daemon: string; readonly init: string } {
  if ("webhookUrl" in input && (input as { webhookUrl?: unknown }).webhookUrl !== undefined) {
    reject("router_supplement_secret_or_webhook_forbidden", 400);
  }
  const roamRuntimeDir = layout.runtimeDir.trim().replace(/\/+$/, "");
  if (
    !roamRuntimeDir.startsWith("/") ||
    roamRuntimeDir.includes("..") ||
    roamRuntimeDir.includes("//") ||
    !/^\/[A-Za-z0-9._/-]+$/.test(roamRuntimeDir) ||
    SHELL_META_RE.test(roamRuntimeDir)
  ) {
    reject("router_supplement_57_invalid", 400);
  }
  const clientTag = validateSafeTag(input.clientTag, "router_supplement_57_invalid");
  const wanIf = validateSafeInterface(input.wanInterface, "router_supplement_57_invalid");
  const r1Ip = validateSafeIpOrHost(input.r1Ip, "router_supplement_57_invalid");
  const r2Ip = validateSafeIpOrHost(input.r2Ip, "router_supplement_57_invalid");
  const gwIp = validateSafeIpv4(input.fallbackGatewayIp, "router_supplement_57_invalid");
  const cnIp = validateSafeIpOrHost(input.cnProbeIp, "router_supplement_57_invalid");
  const e1Ip = validateSafeIpOrHost(input.e1ProbeIp, "router_supplement_57_invalid");
  const e2Ip = validateSafeIpOrHost(input.e2ProbeIp, "router_supplement_57_invalid");
  const secretFile = validateLocalSecretPath(input.localWebhookSecretFile, "/etc/nsp-secrets/wg-roam-alert.webhook");

  // Replace literal WEBHOOK_URL slot with device-local 0600 secret loader and default-off guard
  // so no webhook is copied into master artifacts and zero real messages are sent unless explicitly configured locally.
  const localSecretLoader = [
    `NSP_ALERT_SECRET_FILE="\${NSP_ALERT_SECRET_FILE:-${secretFile}}"`,
    "WEBHOOK_URL=\"\"",
    "if [ \"${NSP_ALERT_ENABLED:-0}\" = \"1\" ] && [ -f \"$NSP_ALERT_SECRET_FILE\" ] && [ ! -L \"$NSP_ALERT_SECRET_FILE\" ]; then",
    "    WEBHOOK_URL=$(head -n 1 \"$NSP_ALERT_SECRET_FILE\" 2>/dev/null | tr -d '\\r\\n')",
    "fi",
  ].join("\n");

  const daemon = daemonRef.body
    .replace("WEBHOOK_URL=\"@@WEBHOOK_URL@@\"", localSecretLoader)
    .replace("@@CLIENT_TAG@@", clientTag)
    .replace("<ROUTER_WAN_IF>", wanIf)
    .replace(/@@R1_IP@@/g, r1Ip)
    .replace(/@@R2_IP@@/g, r2Ip)
    .replace(/@@ORIGINAL_7_IP_1@@/g, gwIp)
    .replace(/@@ORIGINAL_7_IP_2@@/g, cnIp)
    .replace(/@@ORIGINAL_7_IP_3@@/g, e1Ip)
    .replace(/@@ORIGINAL_7_IP_4@@/g, e2Ip)
    .replaceAll("/var/run/wg-active.exit", `${roamRuntimeDir}/wg-active.exit`)
    .replaceAll("/var/run/wg-roam.state", `${roamRuntimeDir}/wg-roam.state`)
    .replace(
      "    if [ \"$dry\" = \"1\" ]; then",
      "    if [ \"$dry\" = \"1\" ] || [ \"${NSP_ALERT_ENABLED:-0}\" != \"1\" ] || [ -z \"$WEBHOOK_URL\" ]; then",
    );

  const init = initRef.body
    .replace(
      "start_service() {",
      [
        "start_service() {",
        `    local secret_file="\${NSP_ALERT_SECRET_FILE:-${secretFile}}"`,
        '    local auth_file="${NSP_ALERT_AUTH_FILE:-/.nsp-standard-state/alert.authorized}"',
        '    [ "${NSP_ALERT_ENABLED:-1}" = "1" ] || return 0',
        '    [ -f "$auth_file" ] && [ ! -L "$auth_file" ] && [ "$(tr -d \'\\r\\n\' < "$auth_file" 2>/dev/null)" = "NSP_ALERT_AUTHORIZED=1" ] || return 0',
        '    [ -f "$secret_file" ] && [ ! -L "$secret_file" ] || return 0',
      ].join("\n"),
    )
    .replace(
      "    procd_set_param command /usr/bin/wg-roam-alert.sh",
      '    procd_set_param command /usr/bin/wg-roam-alert.sh\n    procd_set_param env NSP_ALERT_ENABLED=1 "NSP_ALERT_SECRET_FILE=$secret_file"',
    );

  assertCleanRenderedContent(daemon);
  assertCleanRenderedContent(init);
  return { daemon, init };
}

/** Splits a PassWall2 ip_list or domain_list strictly by CR/LF (matching target util_xray.lua:1486; rejects spaces or literal backslash-n). */
export function parsePasswall2CrLfList(raw: string): readonly string[] {
  if (/[ \t\\]/.test(raw)) {
    reject("router_supplement_58_crlf_list_invalid", 400);
  }
  return raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
}

function validateOriginalSharedLanProfile(
  profile: Xr30Passwall2OriginalSharedLanProfileInput | undefined,
): boolean {
  if (!profile) return false;
  assertNoForbiddenReferenceBoard(String(profile.board ?? ""));
  if (
    profile.enabled !== true ||
    profile.board !== "cmcc,xr30-emmc" ||
    profile.passwall2Version !== "26.9.16-r131" ||
    profile.ownerApprovedSharedLanProxy !== true ||
    profile.localhostProxyDisabled !== true ||
    profile.geoviewDisabled !== true ||
    profile.keepManagementAndTailscaleDirect !== true
  ) {
    reject("router_supplement_58_shared_lan_profile_not_approved", 400);
  }
  return true;
}

function checkSection58Passwall2DailyReadiness(
  input: Xr30SupplementSection58Passwall2DailyInput | undefined,
): { readonly ready: boolean; readonly missing: readonly string[] } {
  if (!input?.enabled) {
    return { ready: false, missing: ["section58_daily_lines_and_reality_params"] };
  }
  validateOriginalSharedLanProfile(input.originalSharedLanProfile);
  const missing: string[] = [];
  const dailyLines = Array.isArray(input.dailyLines) ? input.dailyLines : [];
  const r2 = dailyLines.find((l) => l.purpose === "daily" && l.path === "R2E1");
  const r1 = dailyLines.find((l) => l.purpose === "daily" && l.path === "R1E1");
  if (dailyLines.length !== 2 || !r2 || !r1 || r2.exitId !== r1.exitId) {
    missing.push("same_order_two_e1_daily_lines_R2E1_and_R1E1");
  }
  if (!input.r2Reality?.serverName || !input.r2Reality?.realityPublicKey || !input.r2Reality?.shortId) {
    missing.push("r2_daily_reality_params");
  }
  if (!input.r1Reality?.serverName || !input.r1Reality?.realityPublicKey || !input.r1Reality?.shortId) {
    missing.push("r1_daily_reality_params");
  }
  if (!input.liveSubnetCidr) {
    missing.push("live_subnet_cidr_for_passwall2_bypass_acl");
  }
  return { ready: missing.length === 0, missing };
}

interface RenderedSection58Passwall2Daily {
  readonly reconcileScript: string;
  readonly sharedLanEnableScript?: string;
}

function renderSection58SharedLanEnableHelper(
  ownerScope: string,
  liveIf: string,
  liveSubnetCidr: string,
): string {
  const lines = [
    "#!/bin/sh",
    "# Section 5.8 (Opt-In XR30 Original Shared-LAN) — Manager-gated PassWall2 shared-LAN enable & exact rollback.",
    "# Modifies ONLY passwall2.@global[0] (5 explicit switches, localhost_proxy='0'); NEVER wipes nodes, NEVER enables geoview, NEVER modifies signed files or cron.",
    "set -eu",
    "umask 077",
    "",
    "ACTION=\"${1:-dry-run}\"",
    "SNAP_DIR_ARG=\"${2:-}\"",
    "ENABLE_ALLOWED=\"${NSP_PASSWALL2_SHARED_LAN_ENABLE:-0}\"",
    "AUTH_FILE=\"${NSP_PASSWALL2_AUTH_FILE:-}\"",
    `OWNER_SCOPE="${ownerScope}"`,
    `LIVE_IF="${liveIf}"`,
    `LIVE_CIDR="${liveSubnetCidr}"`,
    "SNAP_PARENT=\"${NSP_PW2_SNAP_PARENT:-/tmp}\"",
    "PASSWALL2_CFG=\"${NSP_PW2_CONFIG_PATH:-/etc/config/passwall2}\"",
    "PASSWALL2_INIT=\"${NSP_PW2_INIT_SCRIPT:-/etc/init.d/passwall2}\"",
    "SKIP_SERVICE=\"${NSP_PW2_SKIP_SERVICE_CONTROL:-0}\"",
    "",
    "sha256_file() {",
    "    if command -v sha256sum >/dev/null 2>&1; then sha256sum \"$1\" | awk '{print $1}';",
    "    elif command -v shasum >/dev/null 2>&1; then shasum -a 256 \"$1\" | awk '{print $1}';",
    "    else return 1; fi",
    "}",
    "",
    "is_hex64() {",
    "    [ \"${#1}\" -eq 64 ] || return 1",
    "    case \"$1\" in *[!a-f0-9]*) return 1 ;; *) return 0 ;; esac",
    "}",
    "",
    "read_meta_kv() {",
    "    KV_KEY=\"$1\" awk -F= 'BEGIN{k=ENVIRON[\"KV_KEY\"]} $1==k{v=substr($0,length(k)+2); sub(/\\r$/,\"\",v); val=v; c++} END{if(c==1) print val; else exit 1}' \"$2\"",
    "}",
    "",
    "assert_owned_present() {",
    "    local sec=\"$1\" exp_type=\"$2\" t m s",
    "    t=$(uci -q get \"$sec\" 2>/dev/null || true)",
    "    m=$(uci -q get \"${sec}.nsp_managed\" 2>/dev/null || true)",
    "    s=$(uci -q get \"${sec}.nsp_owner_scope\" 2>/dev/null || true)",
    "    if [ \"$t\" != \"$exp_type\" ] || [ \"$m\" != \"1\" ] || [ \"$s\" != \"$OWNER_SCOPE\" ]; then",
    "        printf 'refusing_missing_or_unowned_section: %s\\n' \"$sec\" >&2",
    "        exit 1",
    "    fi",
    "}",
    "",
    "verify_snapshot_strict() {",
    "    local sd=\"$1\" em am ec ac sv sc os",
    "    case \"$sd\" in /*) ;; *) return 1 ;; esac",
    "    case \"$sd\" in *..*) return 1 ;; esac",
    "    [ -d \"$sd\" ] && [ ! -L \"$sd\" ] || return 1",
    "    for f in meta.env meta.sha256 passwall2.orig passwall2.orig.sha256; do",
    "        [ -f \"${sd}/${f}\" ] && [ ! -L \"${sd}/${f}\" ] && [ -s \"${sd}/${f}\" ] || return 1",
    "    done",
    "    em=$(tr -d ' \\t\\r\\n' < \"${sd}/meta.sha256\")",
    "    is_hex64 \"$em\" || return 1",
    "    am=$(sha256_file \"${sd}/meta.env\") || return 1",
    "    [ \"$am\" = \"$em\" ] || return 1",
    "    ec=$(tr -d ' \\t\\r\\n' < \"${sd}/passwall2.orig.sha256\")",
    "    is_hex64 \"$ec\" || return 1",
    "    ac=$(sha256_file \"${sd}/passwall2.orig\") || return 1",
    "    [ \"$ac\" = \"$ec\" ] || return 1",
    "    sv=$(read_meta_kv SNAPSHOT_VERSION \"${sd}/meta.env\") || return 1",
    "    sc=$(read_meta_kv OWNER_SCOPE \"${sd}/meta.env\") || return 1",
    "    os=$(read_meta_kv ORIG_PASSWALL2_SHA256 \"${sd}/meta.env\") || return 1",
    "    [ \"$sv\" = \"1\" ] && [ \"$sc\" = \"$OWNER_SCOPE\" ] && [ \"$os\" = \"$ec\" ]",
    "}",
    "",
    "restore_exact_cfg() {",
    "    local sd=\"$1\" orig_sha cfg_dir tmp_cfg",
    "    verify_snapshot_strict \"$sd\" || return 1",
    "    orig_sha=$(read_meta_kv ORIG_PASSWALL2_SHA256 \"${sd}/meta.env\") || return 1",
    "    if [ \"$SKIP_SERVICE\" != \"1\" ] && [ -x \"$PASSWALL2_INIT\" ]; then \"$PASSWALL2_INIT\" stop >/dev/null 2>&1 || true; fi",
    "    cfg_dir=$(dirname -- \"$PASSWALL2_CFG\")",
    "    tmp_cfg=\"${cfg_dir}/.passwall2.nsp-restore.$$\"",
    "    cat \"${sd}/passwall2.orig\" > \"$tmp_cfg\" || { rm -f \"$tmp_cfg\"; return 1; }",
    "    chmod 0600 \"$tmp_cfg\" || { rm -f \"$tmp_cfg\"; return 1; }",
    "    [ \"$(sha256_file \"$tmp_cfg\")\" = \"$orig_sha\" ] || { rm -f \"$tmp_cfg\"; return 1; }",
    "    mv -f \"$tmp_cfg\" \"$PASSWALL2_CFG\" || { rm -f \"$tmp_cfg\"; return 1; }",
    "    uci revert passwall2 >/dev/null 2>&1 || true",
    "    [ \"$(sha256_file \"$PASSWALL2_CFG\")\" = \"$orig_sha\" ]",
    "}",
    "",
    "case \"$ACTION\" in",
    "    dry-run)",
    "        printf '[dry-run] uci set passwall2.@global[0].acl_enable=1\\n'",
    "        printf '[dry-run] uci set passwall2.@global[0].localhost_proxy=0\\n'",
    "        printf '[dry-run] uci set passwall2.@global[0].client_proxy=1\\n'",
    "        printf '[dry-run] uci set passwall2.@global[0].node=nsp_pw_shunt\\n'",
    "        printf '[dry-run] uci set passwall2.@global[0].enabled=1\\n'",
    "        printf '[dry-run] uci commit passwall2\\n'",
    "        exit 0",
    "        ;;",
    "    apply)",
    "        [ \"$ENABLE_ALLOWED\" = \"1\" ] || { echo 'refusing_shared_lan_enable_without_explicit_opt_in' >&2; exit 1; }",
    "        if [ -n \"$AUTH_FILE\" ]; then",
    "            [ -f \"$AUTH_FILE\" ] && [ ! -L \"$AUTH_FILE\" ] && [ \"$(tr -d '\\r\\n' < \"$AUTH_FILE\" 2>/dev/null)\" = \"NSP_PASSWALL2_GLOBAL_AUTHORIZED=1\" ] || { echo 'refusing_shared_lan_enable_without_persisted_auth' >&2; exit 1; }",
    "        fi",
    "        [ -f \"$PASSWALL2_CFG\" ] && [ ! -L \"$PASSWALL2_CFG\" ] && [ -s \"$PASSWALL2_CFG\" ] || { echo 'passwall2_config_missing' >&2; exit 1; }",
    "        [ -z \"$(uci changes passwall2 2>/dev/null)\" ] || { echo 'refusing_uncommitted_passwall2_uci_changes' >&2; exit 1; }",
    "        assert_owned_present passwall2.nsp_app_e1_r2 nodes",
    "        assert_owned_present passwall2.nsp_app_e1_r1 nodes",
    "        assert_owned_present passwall2.nsp_pw_ha nodes",
    "        assert_owned_present passwall2.nsp_shunt_live_relay_direct shunt_rules",
    "        assert_owned_present passwall2.nsp_shunt_private_direct shunt_rules",
    "        assert_owned_present passwall2.nsp_shunt_china_direct shunt_rules",
    "        assert_owned_present passwall2.nsp_pw_shunt nodes",
    "        assert_owned_present passwall2.nsp_acl_live_bypass acl_rule",
    "        assert_owned_present passwall2.nsp_acl_live_src acl_rule",
    "        [ \"$(uci -q get passwall2.nsp_pw_shunt.enable_geoview_ip 2>/dev/null || true)\" = \"0\" ] || { echo 'refusing_geoview_must_be_disabled' >&2; exit 1; }",
    "        if uci -q get passwall2.nsp_acl_live_bypass.sources >/dev/null 2>&1; then echo 'refusing_scalar_sources_on_interface_bypass_acl' >&2; exit 1; fi",
    "        [ \"$(uci -q get passwall2.nsp_acl_live_bypass.interface 2>/dev/null || true)\" = \"$LIVE_IF\" ] || { echo 'refusing_live_interface_bypass_mismatch' >&2; exit 1; }",
    "        if uci -q get passwall2.nsp_acl_live_src.interface >/dev/null 2>&1; then echo 'refusing_interface_on_source_bypass_acl' >&2; exit 1; fi",
    "        [ \"$(uci -q get passwall2.nsp_acl_live_src.sources 2>/dev/null || true)\" = \"$LIVE_CIDR\" ] || { echo 'refusing_live_source_cidr_mismatch' >&2; exit 1; }",
    "        PW2_SHOW=$(uci show passwall2 2>/dev/null) || { echo 'uci_show_passwall2_failed' >&2; exit 1; }",
    "        for acl_sec in $(printf '%s\\n' \"$PW2_SHOW\" | sed -n 's/^passwall2\\.\\([^.=]*\\)=acl_rule$/\\1/p'); do",
    "            case \"$acl_sec\" in",
    "                nsp_acl_live_bypass|nsp_acl_live_src) ;;",
    "                *)",
    "                    if [ \"$(uci -q get \"passwall2.${acl_sec}.enabled\" 2>/dev/null || true)\" = \"1\" ]; then",
    "                        printf 'refusing_foreign_enabled_acl_rule: passwall2.%s\\n' \"$acl_sec\" >&2",
    "                        exit 1",
    "                    fi",
    "                    ;;",
    "            esac",
    "        done",
    "        [ -d \"$SNAP_PARENT\" ] && [ ! -L \"$SNAP_PARENT\" ] || { echo 'snapshot_parent_untrusted' >&2; exit 1; }",
    "        SNAP_DIR=$(mktemp -d \"${SNAP_PARENT%/}/nsp-pw2-shared-lan.XXXXXX\")",
    "        chmod 0700 \"$SNAP_DIR\"",
    "        cat \"$PASSWALL2_CFG\" > \"${SNAP_DIR}/passwall2.orig\"",
    "        chmod 0600 \"${SNAP_DIR}/passwall2.orig\"",
    "        ORIG_SHA=$(sha256_file \"${SNAP_DIR}/passwall2.orig\")",
    "        printf '%s\\n' \"$ORIG_SHA\" > \"${SNAP_DIR}/passwall2.orig.sha256\"",
    "        printf 'SNAPSHOT_VERSION=1\\nOWNER_SCOPE=%s\\nORIG_PASSWALL2_SHA256=%s\\n' \"$OWNER_SCOPE\" \"$ORIG_SHA\" > \"${SNAP_DIR}/meta.env\"",
    "        chmod 0600 \"${SNAP_DIR}/passwall2.orig.sha256\" \"${SNAP_DIR}/meta.env\"",
    "        sha256_file \"${SNAP_DIR}/meta.env\" > \"${SNAP_DIR}/meta.sha256\"",
    "        chmod 0600 \"${SNAP_DIR}/meta.sha256\"",
    "        if ! ( uci set passwall2.@global[0].acl_enable='1' && uci set passwall2.@global[0].localhost_proxy='0' && uci set passwall2.@global[0].client_proxy='1' && uci set passwall2.@global[0].node='nsp_pw_shunt' && uci set passwall2.@global[0].enabled='1' && ( ! uci -q get passwall2.@global_delay[0] >/dev/null 2>&1 || uci set passwall2.@global_delay[0].start_delay='10' ) && uci commit passwall2 ); then",
    "            uci revert passwall2 >/dev/null 2>&1 || true",
    "            restore_exact_cfg \"$SNAP_DIR\" || true",
    "            echo 'passwall2_shared_lan_commit_failed_reverted' >&2",
    "            exit 1",
    "        fi",
    "        if [ \"$SKIP_SERVICE\" != \"1\" ] && [ -x \"$PASSWALL2_INIT\" ]; then",
    "            if [ \"$SNAP_PARENT\" = \"/.nsp-standard-state\" ] && [ \"$PASSWALL2_INIT\" = \"/etc/init.d/passwall2\" ]; then",
    "                : # Defer live OpenWrt passwall2 start past pre-commit UCI barrier (passwall2 init updates dhcp.@dnsmasq[0])",
    "            elif ! \"$PASSWALL2_INIT\" start >/dev/null 2>&1; then",
    "                restore_exact_cfg \"$SNAP_DIR\" || true",
    "                echo 'passwall2_shared_lan_start_failed_rolled_back' >&2",
    "                exit 1",
    "            fi",
    "        fi",
    "        printf 'shared_lan_enabled=1 localhost_proxy=0 geoview=0 snapshot_dir=%s\\n' \"$SNAP_DIR\"",
    "        ;;",
    "    rollback)",
    "        [ \"$ENABLE_ALLOWED\" = \"1\" ] || { echo 'refusing_shared_lan_rollback_without_explicit_opt_in' >&2; exit 1; }",
    "        [ -n \"$SNAP_DIR_ARG\" ] || { echo 'snapshot_dir_required' >&2; exit 1; }",
    "        [ -z \"$(uci changes passwall2 2>/dev/null)\" ] || { echo 'refusing_uncommitted_passwall2_uci_changes' >&2; exit 1; }",
    "        verify_snapshot_strict \"$SNAP_DIR_ARG\" || { echo 'refusing_missing_empty_corrupt_or_mismatched_snapshot' >&2; exit 1; }",
    "        restore_exact_cfg \"$SNAP_DIR_ARG\" || { echo 'passwall2_shared_lan_rollback_failed' >&2; exit 1; }",
    "        printf 'shared_lan_rolled_back=1 snapshot_dir=%s\\n' \"$SNAP_DIR_ARG\"",
    "        ;;",
    "    *)",
    "        echo \"usage: $0 dry-run|apply|rollback [snapshot-dir]\" >&2; exit 2",
    "        ;;",
    "esac",
    "",
  ];
  return lines.join("\n");
}

function renderSection58Passwall2Daily(input: Xr30SupplementSection58Passwall2DailyInput): RenderedSection58Passwall2Daily {
  const check = checkSection58Passwall2DailyReadiness(input);
  if (!check.ready) {
    reject(`router_supplement_58_daily_pending:${check.missing.join(",")}`, 409);
  }
  const sharedLanEnabled = validateOriginalSharedLanProfile(input.originalSharedLanProfile);
  const dailyLines = input.dailyLines!;
  const r2Line = dailyLines.find((l) => l.purpose === "daily" && l.path === "R2E1")!;
  const r1Line = dailyLines.find((l) => l.purpose === "daily" && l.path === "R1E1")!;
  if (r2Line.exitId !== r1Line.exitId) reject("router_supplement_58_invalid", 400);

  const r2Host = validateSafeIpv4(r2Line.relayHost, "router_supplement_58_invalid");
  const r2Port = validatePort(r2Line.relayPort, "router_supplement_58_invalid");
  if (!UUID_RE.test(r2Line.clientUuid)) reject("router_supplement_58_invalid", 400);
  const r1Host = validateSafeIpv4(r1Line.relayHost, "router_supplement_58_invalid");
  const r1Port = validatePort(r1Line.relayPort, "router_supplement_58_invalid");
  if (!UUID_RE.test(r1Line.clientUuid)) reject("router_supplement_58_invalid", 400);

  const r2Sni = validateSafeIpOrHost(input.r2Reality!.serverName, "router_supplement_58_invalid");
  const r2Pbk = input.r2Reality!.realityPublicKey!;
  const r2Sid = input.r2Reality!.shortId!;
  if (!REALITY_PUBKEY_RE.test(r2Pbk) || !SHORT_ID_RE.test(r2Sid)) reject("router_supplement_58_invalid", 400);

  const r1Sni = validateSafeIpOrHost(input.r1Reality!.serverName, "router_supplement_58_invalid");
  const r1Pbk = input.r1Reality!.realityPublicKey!;
  const r1Sid = input.r1Reality!.shortId!;
  if (!REALITY_PUBKEY_RE.test(r1Pbk) || !SHORT_ID_RE.test(r1Sid)) reject("router_supplement_58_invalid", 400);

  const liveSubnetCidr = validateSafeIpv4Cidr(input.liveSubnetCidr, "router_supplement_58_invalid");
  const liveIf = validateSafeInterface(input.liveInterfaceName ?? "lan_live", "router_supplement_58_invalid");
  const probeInterval = input.probeIntervalSeconds ?? 20;
  if (!Number.isSafeInteger(probeInterval) || probeInterval < 5 || probeInterval > 300) {
    reject("router_supplement_58_invalid", 400);
  }
  let approvedProbeUrl: string | undefined;
  if (input.approvedProbeUrl !== undefined) {
    if (!ALLOWED_BENIGN_PROBE_URLS.has(input.approvedProbeUrl)) {
      reject("router_supplement_58_probe_url_disallowed", 400);
    }
    approvedProbeUrl = input.approvedProbeUrl;
  }

  let noAppleDomains: string[] | null = null;
  let noAppleTarget: "_direct" | "nsp_pw_ha" | "_blackhole" | null = null;
  if (input.noAppleRelay?.enabled) {
    if (
      !Array.isArray(input.noAppleRelay.approvedDomains) ||
      input.noAppleRelay.approvedDomains.length === 0 ||
      input.noAppleRelay.approvedDomains.length > 32 ||
      (input.noAppleRelay.targetNode !== "_direct" &&
        input.noAppleRelay.targetNode !== "nsp_pw_ha" &&
        input.noAppleRelay.targetNode !== "_blackhole")
    ) {
      reject("router_supplement_58_invalid", 400);
    }
    noAppleDomains = input.noAppleRelay.approvedDomains.map((d) => {
      if (typeof d !== "string" || !SAFE_SHUNT_DOMAIN_RE.test(d.trim()) || SHELL_META_RE.test(d.trim())) {
        reject("router_supplement_58_invalid", 400);
      }
      assertNoForbiddenReferenceBoard(d.trim());
      return d.trim();
    });
    noAppleTarget = input.noAppleRelay.targetNode;
  }

  const ownerScope = computeOwnerScope("nsp58", {
    r2Host,
    r2Port,
    r1Host,
    r1Port,
    r2Sni,
    r1Sni,
    liveSubnetCidr,
    liveIf,
    probeInterval,
    approvedProbeUrl: approvedProbeUrl ?? null,
    noAppleDomains: noAppleDomains ?? [],
    noAppleTarget: noAppleTarget ?? null,
    ...(sharedLanEnabled ? { originalSharedLanProfile: "xr30_26_9_16_r131_shared_lan_v1" } : {}),
  });

  const ownedSections = [
    "passwall2.nsp_app_e1_r2",
    "passwall2.nsp_app_e1_r1",
    "passwall2.nsp_pw_ha",
    "passwall2.nsp_shunt_live_relay_direct",
    ...(sharedLanEnabled ? ["passwall2.nsp_shunt_private_direct"] : []),
    "passwall2.nsp_shunt_china_direct",
    ...(noAppleDomains ? ["passwall2.nsp_shunt_no_apple_relay"] : []),
    "passwall2.nsp_pw_shunt",
    "passwall2.nsp_acl_live_bypass",
    ...(sharedLanEnabled ? ["passwall2.nsp_acl_live_src"] : []),
  ];

  const lines = [
    "#!/bin/sh",
    "# Section 5.8 — Owned PassWall2 daily path-priority reconcile (original lines 2394-2523; NO schedule).",
    "# Uses 2 E1 daily lines: R2 primary (app_e1_r2) + R1 fallback (app_e1_r1), _balancing leastPing, _shunt, live LAN bypass ACL.",
    "# Staged shunt node reference: passwall2.nsp_pw_shunt (explicitly pending approved scoped selection; no global or subscription mutation).",
    "# Note: No user private endpoints/credentials are embedded in reusable source; synthetic/bound inputs only.",
    "set -eu",
    "",
    "ACTION=\"${1:-dry-run}\"",
    "APPLY_ALLOWED=\"${NSP_PASSWALL2_DAILY_APPLY:-0}\"",
    `OWNER_SCOPE="${ownerScope}"`,
    "STAGED_SHUNT_NODE_REF=\"passwall2.nsp_pw_shunt\"",
    `OWNED_SECTIONS="${ownedSections.join(" ")}"`,
    "NL='",
    "'",
    `LIVE_RELAY_DIRECT_IPS="${r1Host}/32\${NL}${r2Host}/32"`,
    ...(sharedLanEnabled
      ? [`PRIVATE_DIRECT_IPS="${XR30_PASSWALL2_PRIVATE_DIRECT_CIDRS.join("${NL}")}"`]
      : []),
    ...(noAppleDomains
      ? [`NO_APPLE_RELAY_DOMAINS="${noAppleDomains.join("${NL}")}"`]
      : []),
    "",
    "reconcile_uci() {",
    "    if [ \"$ACTION\" = \"dry-run\" ] || [ \"$APPLY_ALLOWED\" != \"1\" ]; then",
    "        printf '[dry-run] uci %s\\n' \"$*\"",
    "        return 0",
    "    fi",
    "    uci \"$@\"",
    "}",
    "",
    ...ownedUciGuardHelpers(),
    "",
    "case \"$ACTION\" in",
    "    dry-run|apply)",
    "        if [ \"$ACTION\" = \"apply\" ] && [ \"$APPLY_ALLOWED\" = \"1\" ]; then",
    "            preflight_all_owned_or_absent $OWNED_SECTIONS",
    "        fi",
    "        # R2 Primary daily E1 node (app_e1_r2): VLESS Xray raw + TLS/Reality/uTLS chrome",
    "        reconcile_uci set passwall2.nsp_app_e1_r2=nodes",
    "        reconcile_uci set passwall2.nsp_app_e1_r2.nsp_managed='1'",
    `        reconcile_uci set passwall2.nsp_app_e1_r2.nsp_owner_scope='${ownerScope}'`,
    "        reconcile_uci set passwall2.nsp_app_e1_r2.add_mode='1'",
    "        reconcile_uci set passwall2.nsp_app_e1_r2.remarks='app_e1_r2'",
    "        reconcile_uci set passwall2.nsp_app_e1_r2.type='Xray'",
    "        reconcile_uci set passwall2.nsp_app_e1_r2.protocol='vless'",
    "        reconcile_uci set passwall2.nsp_app_e1_r2.encryption='none'",
    "        reconcile_uci set passwall2.nsp_app_e1_r2.transport='raw'",
    "        reconcile_uci set passwall2.nsp_app_e1_r2.tcp_guise='none'",
    "        reconcile_uci set passwall2.nsp_app_e1_r2.tls='1'",
    "        reconcile_uci set passwall2.nsp_app_e1_r2.reality='1'",
    "        reconcile_uci set passwall2.nsp_app_e1_r2.reality_spiderX='/'",
    "        reconcile_uci set passwall2.nsp_app_e1_r2.utls='1'",
    "        reconcile_uci set passwall2.nsp_app_e1_r2.fingerprint='chrome'",
    `        reconcile_uci set passwall2.nsp_app_e1_r2.address='${r2Host}'`,
    `        reconcile_uci set passwall2.nsp_app_e1_r2.port='${r2Port}'`,
    `        reconcile_uci set passwall2.nsp_app_e1_r2.uuid='${r2Line.clientUuid}'`,
    `        reconcile_uci set passwall2.nsp_app_e1_r2.tls_serverName='${r2Sni}'`,
    `        reconcile_uci set passwall2.nsp_app_e1_r2.reality_publicKey='${r2Pbk}'`,
    `        reconcile_uci set passwall2.nsp_app_e1_r2.reality_shortId='${r2Sid}'`,
    "",
    "        # R1 Fallback daily E1 node (app_e1_r1): VLESS Xray raw + TLS/Reality/uTLS chrome",
    "        reconcile_uci set passwall2.nsp_app_e1_r1=nodes",
    "        reconcile_uci set passwall2.nsp_app_e1_r1.nsp_managed='1'",
    `        reconcile_uci set passwall2.nsp_app_e1_r1.nsp_owner_scope='${ownerScope}'`,
    "        reconcile_uci set passwall2.nsp_app_e1_r1.add_mode='1'",
    "        reconcile_uci set passwall2.nsp_app_e1_r1.remarks='app_e1_r1'",
    "        reconcile_uci set passwall2.nsp_app_e1_r1.type='Xray'",
    "        reconcile_uci set passwall2.nsp_app_e1_r1.protocol='vless'",
    "        reconcile_uci set passwall2.nsp_app_e1_r1.encryption='none'",
    "        reconcile_uci set passwall2.nsp_app_e1_r1.transport='raw'",
    "        reconcile_uci set passwall2.nsp_app_e1_r1.tcp_guise='none'",
    "        reconcile_uci set passwall2.nsp_app_e1_r1.tls='1'",
    "        reconcile_uci set passwall2.nsp_app_e1_r1.reality='1'",
    "        reconcile_uci set passwall2.nsp_app_e1_r1.reality_spiderX='/'",
    "        reconcile_uci set passwall2.nsp_app_e1_r1.utls='1'",
    "        reconcile_uci set passwall2.nsp_app_e1_r1.fingerprint='chrome'",
    `        reconcile_uci set passwall2.nsp_app_e1_r1.address='${r1Host}'`,
    `        reconcile_uci set passwall2.nsp_app_e1_r1.port='${r1Port}'`,
    `        reconcile_uci set passwall2.nsp_app_e1_r1.uuid='${r1Line.clientUuid}'`,
    `        reconcile_uci set passwall2.nsp_app_e1_r1.tls_serverName='${r1Sni}'`,
    `        reconcile_uci set passwall2.nsp_app_e1_r1.reality_publicKey='${r1Pbk}'`,
    `        reconcile_uci set passwall2.nsp_app_e1_r1.reality_shortId='${r1Sid}'`,
    "",
    "        # HA _balancing node: manual leastPing, single balancing_node R2 (nsp_app_e1_r2), fallback_node R1 (nsp_app_e1_r1), probeInterval=20s",
    "        reconcile_uci set passwall2.nsp_pw_ha=nodes",
    "        reconcile_uci set passwall2.nsp_pw_ha.nsp_managed='1'",
    `        reconcile_uci set passwall2.nsp_pw_ha.nsp_owner_scope='${ownerScope}'`,
    "        reconcile_uci set passwall2.nsp_pw_ha.remarks='NSP_Daily_HA'",
    "        reconcile_uci set passwall2.nsp_pw_ha.type='Xray'",
    "        reconcile_uci set passwall2.nsp_pw_ha.protocol='_balancing'",
    "        reconcile_uci set passwall2.nsp_pw_ha.node_add_mode='manual'",
    "        reconcile_uci set passwall2.nsp_pw_ha.balancingStrategy='leastPing'",
    "        reconcile_uci delete passwall2.nsp_pw_ha.balancing_node 2>/dev/null || true",
    "        reconcile_uci add_list passwall2.nsp_pw_ha.balancing_node='nsp_app_e1_r2'",
    "        reconcile_uci set passwall2.nsp_pw_ha.fallback_node='nsp_app_e1_r1'",
    `        reconcile_uci set passwall2.nsp_pw_ha.probeInterval='${probeInterval}s'`,
    ...(approvedProbeUrl
      ? [
          "        reconcile_uci set passwall2.nsp_pw_ha.useCustomProbeUrl='1'",
          `        reconcile_uci set passwall2.nsp_pw_ha.probeUrl='${approvedProbeUrl}'`,
        ]
      : []),
    "",
    "        # Shunt rules: Live_Relay_Direct (exact 2 relay /32 separated by real LF for util_xray.lua), China geosite/geoip cn -> _direct",
    "        reconcile_uci set passwall2.nsp_shunt_live_relay_direct=shunt_rules",
    "        reconcile_uci set passwall2.nsp_shunt_live_relay_direct.nsp_managed='1'",
    `        reconcile_uci set passwall2.nsp_shunt_live_relay_direct.nsp_owner_scope='${ownerScope}'`,
    "        reconcile_uci set passwall2.nsp_shunt_live_relay_direct.remarks='Live_Relay_Direct'",
    "        reconcile_uci set passwall2.nsp_shunt_live_relay_direct.network='tcp,udp'",
    "        reconcile_uci set \"passwall2.nsp_shunt_live_relay_direct.ip_list=${LIVE_RELAY_DIRECT_IPS}\"",
    ...(sharedLanEnabled
      ? [
          "        # Dedicated same-scope management/private/CGNAT/Tailscale direct shunt rule (1 CIDR per real LF; never mixed into Live_Relay_Direct)",
          "        reconcile_uci set passwall2.nsp_shunt_private_direct=shunt_rules",
          "        reconcile_uci set passwall2.nsp_shunt_private_direct.nsp_managed='1'",
          `        reconcile_uci set passwall2.nsp_shunt_private_direct.nsp_owner_scope='${ownerScope}'`,
          "        reconcile_uci set passwall2.nsp_shunt_private_direct.remarks='NSP_Private_Direct'",
          "        reconcile_uci set passwall2.nsp_shunt_private_direct.network='tcp,udp'",
          "        reconcile_uci set \"passwall2.nsp_shunt_private_direct.ip_list=${PRIVATE_DIRECT_IPS}\"",
        ]
      : []),
    "        reconcile_uci set passwall2.nsp_shunt_china_direct=shunt_rules",
    "        reconcile_uci set passwall2.nsp_shunt_china_direct.nsp_managed='1'",
    `        reconcile_uci set passwall2.nsp_shunt_china_direct.nsp_owner_scope='${ownerScope}'`,
    "        reconcile_uci set passwall2.nsp_shunt_china_direct.remarks='China_Direct'",
    "        reconcile_uci set passwall2.nsp_shunt_china_direct.domain_list='geosite:cn'",
    "        reconcile_uci set passwall2.nsp_shunt_china_direct.ip_list='geoip:cn'",
    ...(noAppleDomains
      ? [
          "        reconcile_uci set passwall2.nsp_shunt_no_apple_relay=shunt_rules",
          "        reconcile_uci set passwall2.nsp_shunt_no_apple_relay.nsp_managed='1'",
          `        reconcile_uci set passwall2.nsp_shunt_no_apple_relay.nsp_owner_scope='${ownerScope}'`,
          "        reconcile_uci set passwall2.nsp_shunt_no_apple_relay.remarks='No_Apple_Relay'",
          "        reconcile_uci set \"passwall2.nsp_shunt_no_apple_relay.domain_list=${NO_APPLE_RELAY_DOMAINS}\"",
        ]
      : ["        # No_Apple_Relay remains pending until approved local forward scope is explicitly granted."]),
    "",
    "        # Shunt dispatcher node with domainStrategy=IPOnDemand and default_node HA (nsp_pw_ha); geoview remains OFF",
    "        reconcile_uci set passwall2.nsp_pw_shunt=nodes",
    "        reconcile_uci set passwall2.nsp_pw_shunt.nsp_managed='1'",
    `        reconcile_uci set passwall2.nsp_pw_shunt.nsp_owner_scope='${ownerScope}'`,
    "        reconcile_uci set passwall2.nsp_pw_shunt.remarks='NSP_Daily_Shunt'",
    "        reconcile_uci set passwall2.nsp_pw_shunt.type='Xray'",
    "        reconcile_uci set passwall2.nsp_pw_shunt.protocol='_shunt'",
    ...(sharedLanEnabled
      ? [
          "        reconcile_uci set passwall2.nsp_pw_shunt.add_mode='1'",
          "        reconcile_uci set passwall2.nsp_pw_shunt.domainMatcher='hybrid'",
          "        reconcile_uci set passwall2.nsp_pw_shunt.write_ipset_direct='0'",
          "        reconcile_uci set passwall2.nsp_pw_shunt.enable_geoview_ip='0'",
          "        reconcile_uci set passwall2.nsp_pw_shunt.nsp_shunt_private_direct='_direct'",
        ]
      : []),
    "        reconcile_uci set passwall2.nsp_pw_shunt.domainStrategy='IPOnDemand'",
    "        reconcile_uci set passwall2.nsp_pw_shunt.nsp_shunt_live_relay_direct='_direct'",
    "        reconcile_uci set passwall2.nsp_pw_shunt.nsp_shunt_china_direct='_direct'",
    ...(noAppleTarget ? [`        reconcile_uci set passwall2.nsp_pw_shunt.nsp_shunt_no_apple_relay='${noAppleTarget}'`] : []),
    "        reconcile_uci set passwall2.nsp_pw_shunt.default_node='nsp_pw_ha'",
    "",
    ...(sharedLanEnabled
      ? [
          "        # Opt-in XR30 original shared-LAN live bypass: 2 independent mode=0 ACL rules (interface-only + UCI list CIDR)",
          "        reconcile_uci set passwall2.nsp_acl_live_bypass=acl_rule",
          "        reconcile_uci set passwall2.nsp_acl_live_bypass.nsp_managed='1'",
          `        reconcile_uci set passwall2.nsp_acl_live_bypass.nsp_owner_scope='${ownerScope}'`,
          "        reconcile_uci set passwall2.nsp_acl_live_bypass.remarks='NSP_Live_LAN_Bypass'",
          "        reconcile_uci set passwall2.nsp_acl_live_bypass.enabled='1'",
          `        reconcile_uci set passwall2.nsp_acl_live_bypass.interface='${liveIf}'`,
          "        reconcile_uci delete passwall2.nsp_acl_live_bypass.sources 2>/dev/null || true",
          "        reconcile_uci set passwall2.nsp_acl_live_bypass.mode='0'",
          "        reconcile_uci set passwall2.nsp_acl_live_bypass.tcp_no_redir_ports='1:65535'",
          "        reconcile_uci set passwall2.nsp_acl_live_bypass.udp_no_redir_ports='1:65535'",
          "        reconcile_uci set passwall2.nsp_acl_live_src=acl_rule",
          "        reconcile_uci set passwall2.nsp_acl_live_src.nsp_managed='1'",
          `        reconcile_uci set passwall2.nsp_acl_live_src.nsp_owner_scope='${ownerScope}'`,
          "        reconcile_uci set passwall2.nsp_acl_live_src.remarks='NSP_Live_SRC_Bypass'",
          "        reconcile_uci set passwall2.nsp_acl_live_src.enabled='1'",
          "        reconcile_uci delete passwall2.nsp_acl_live_src.interface 2>/dev/null || true",
          "        reconcile_uci delete passwall2.nsp_acl_live_src.sources 2>/dev/null || true",
          `        reconcile_uci add_list passwall2.nsp_acl_live_src.sources='${liveSubnetCidr}'`,
          "        reconcile_uci set passwall2.nsp_acl_live_src.mode='0'",
          "        reconcile_uci set passwall2.nsp_acl_live_src.tcp_no_redir_ports='1:65535'",
          "        reconcile_uci set passwall2.nsp_acl_live_src.udp_no_redir_ports='1:65535'",
        ]
      : [
          "        # Scoped live LAN bypass ACL rule (mode=0, TCP/UDP no_redir 1:65535)",
          "        reconcile_uci set passwall2.nsp_acl_live_bypass=acl_rule",
          "        reconcile_uci set passwall2.nsp_acl_live_bypass.nsp_managed='1'",
          `        reconcile_uci set passwall2.nsp_acl_live_bypass.nsp_owner_scope='${ownerScope}'`,
          "        reconcile_uci set passwall2.nsp_acl_live_bypass.remarks='NSP_Live_LAN_Bypass'",
          "        reconcile_uci set passwall2.nsp_acl_live_bypass.enabled='1'",
          `        reconcile_uci set passwall2.nsp_acl_live_bypass.interface='${liveIf}'`,
          `        reconcile_uci set passwall2.nsp_acl_live_bypass.sources='${liveSubnetCidr}'`,
          "        reconcile_uci set passwall2.nsp_acl_live_bypass.mode='0'",
          "        reconcile_uci set passwall2.nsp_acl_live_bypass.tcp_no_redir_ports='1:65535'",
          "        reconcile_uci set passwall2.nsp_acl_live_bypass.udp_no_redir_ports='1:65535'",
        ]),
    "        reconcile_uci commit passwall2",
    "        printf 'staged_passwall2_shunt_ref=%s selection_status=pending_approved_scoped_selection\\n' \"$STAGED_SHUNT_NODE_REF\"",
    "        ;;",
    "    stop|rollback)",
    "        if [ \"$APPLY_ALLOWED\" = \"1\" ]; then preflight_all_owned_or_absent $OWNED_SECTIONS; fi",
    "        for sec in $OWNED_SECTIONS; do delete_owned_only \"$sec\"; done",
    "        reconcile_uci commit passwall2",
    "        ;;",
    "    *)",
    "        echo \"usage: $0 dry-run|apply|stop|rollback\" >&2; exit 2",
    "        ;;",
    "esac",
    "",
  ];
  const reconcileScript = lines.join("\n");
  if (!sharedLanEnabled) {
    return { reconcileScript };
  }
  return {
    reconcileScript,
    sharedLanEnableScript: renderSection58SharedLanEnableHelper(ownerScope, liveIf, liveSubnetCidr),
  };
}

function renderSection59RmemSysctl(): string {
  return [
    "# Section 5.9 — XR30 UDP receive buffer & idle TCP slow-start protection (cmcc,xr30-emmc; matches install_router.sh).",
    "# Target already has BBR enabled and log_size=128; those settings are reused untouched.",
    "net.core.rmem_max=4194304",
    "net.ipv4.tcp_slow_start_after_idle=0",
    "",
  ].join("\n");
}

function renderSection59OwnedOomProtect(ref: Xr30OriginalSupplementReferenceBody): string {
  const script = [
    "#!/bin/sh",
    `# Section 5.9 — Full-appliance OOM score & PassWall2 tmpfs log guard derived from ${ref.referenceFilename} (sha256=${ref.referenceSha256}).`,
    "set -eu",
    "",
    "ACTION=\"${1:-apply}\"",
    "CORE_SCORE=\"-900\"",
    "PW2_SCORE=\"-500\"",
    "if [ \"$ACTION\" = \"restore\" ] || [ \"$ACTION\" = \"rollback\" ] || [ \"$ACTION\" = \"stop\" ]; then",
    "    CORE_SCORE=\"0\"",
    "    PW2_SCORE=\"0\"",
    "fi",
    "",
    "if [ \"$ACTION\" != \"dry-run\" ] && [ \"$CORE_SCORE\" = \"-900\" ] && [ -f /etc/sysctl.d/99-nsp-live-rmem.conf ] && command -v sysctl >/dev/null 2>&1; then",
    "    sysctl -e -p /etc/sysctl.d/99-nsp-live-rmem.conf >/dev/null 2>&1 || true",
    "fi",
    "",
    "for p in /proc/[0-9]*; do",
    "    [ -r \"$p/cmdline\" ] || continue",
    "    cmd=$(tr \"\\0\" \" \" < \"$p/cmdline\" 2>/dev/null || true)",
    "    case \"$cmd\" in",
    "        *\"/etc/xray-live/live-tunnel.json\"*|*\"/usr/sbin/tailscaled\"*|*\"/usr/bin/wg-roam\"*|*\"/usr/local/bin/wg-roam\"*|*\"/usr/sbin/hostapd\"*|*\"/sbin/netifd\"*|*\"dropbear\"*)",
    "            if [ \"$ACTION\" = \"dry-run\" ]; then",
    "                printf '[dry-run] oom_score_adj=%s pid=%s\\n' \"$CORE_SCORE\" \"${p##*/}\"",
    "            else",
    "                echo \"$CORE_SCORE\" > \"$p/oom_score_adj\" 2>/dev/null || true",
    "            fi",
    "            ;;",
    "        *\"/tmp/etc/passwall2/bin/xray\"*)",
    "            if [ \"$ACTION\" = \"dry-run\" ]; then",
    "                printf '[dry-run] oom_score_adj=%s pid=%s\\n' \"$PW2_SCORE\" \"${p##*/}\"",
    "            else",
    "                echo \"$PW2_SCORE\" > \"$p/oom_score_adj\" 2>/dev/null || true",
    "            fi",
    "            ;;",
    "    esac",
    "done",
    "",
    "if [ \"$ACTION\" != \"dry-run\" ] && [ \"$CORE_SCORE\" = \"-900\" ]; then",
    "    for lf in /tmp/etc/passwall2/*.log /tmp/etc/passwall2/acl/*.log; do",
    "        [ -f \"$lf\" ] || continue",
    "        sz=$(wc -c < \"$lf\" 2>/dev/null || echo 0)",
    "        [ \"$sz\" -gt 1048576 ] && : > \"$lf\" || true",
    "    done",
    "fi",
    "",
  ].join("\n");
  assertCleanRenderedContent(script);
  return script;
}

function renderSection510ObservabilityFiles(
  checkRef: Xr30OriginalSupplementReferenceBody,
  recRef: Xr30OriginalSupplementReferenceBody,
  recInitRef: Xr30OriginalSupplementReferenceBody,
  input: Xr30SupplementSection510Input,
  layout: Pick<Xr30ComposedRuntimeMaster["layout"], "runtimeDir" | "wgPrimaryInterface" | "wgStandbyInterface">,
): { readonly liveCheck: string; readonly liveRec: string; readonly liveRecInit: string } {
  const wanIf = validateSafeInterface(input.wanInterface, "router_supplement_510_invalid");
  const wgPrimaryIf = validateSafeInterface(layout.wgPrimaryInterface, "router_supplement_510_invalid");
  const wgStandbyIf = validateSafeInterface(layout.wgStandbyInterface, "router_supplement_510_invalid");
  if (wgPrimaryIf === wgStandbyIf) {
    reject("router_supplement_510_invalid", 400);
  }
  const roamRuntimeDir = layout.runtimeDir.trim().replace(/\/+$/, "");
  if (
    !roamRuntimeDir.startsWith("/") ||
    roamRuntimeDir.length > 128 ||
    roamRuntimeDir.includes("..") ||
    roamRuntimeDir.includes("//") ||
    !/^\/[A-Za-z0-9._/-]+$/.test(roamRuntimeDir) ||
    SHELL_META_RE.test(roamRuntimeDir)
  ) {
    reject("router_supplement_510_invalid", 400);
  }
  const r1Ip = validateSafeIpOrHost(input.r1Ip, "router_supplement_510_invalid");
  const r2Ip = validateSafeIpOrHost(input.r2Ip, "router_supplement_510_invalid");
  const e1Ip = validateSafeIpOrHost(input.e1Ip, "router_supplement_510_invalid");
  const e2Ip = validateSafeIpOrHost(input.e2Ip, "router_supplement_510_invalid");
  const gwIp = validateSafeIpv4(input.fallbackGatewayIp, "router_supplement_510_invalid");
  const cnIp = validateSafeIpOrHost(input.cnProbeIp, "router_supplement_510_invalid");
  const e1ProbeIp = validateSafeIpOrHost(input.e1ProbeIp, "router_supplement_510_invalid");
  const e1BackupIp = validateSafeIpOrHost(input.e1BackupProbeIp, "router_supplement_510_invalid");
  const e2ProbeIp = validateSafeIpOrHost(input.e2ProbeIp, "router_supplement_510_invalid");
  const liveSubnet = input.liveSubnetPrefix.trim();
  if (!SAFE_SUBNET_PREFIX_RE.test(liveSubnet) || SHELL_META_RE.test(liveSubnet)) {
    reject("router_supplement_510_invalid", 400);
  }

  const liveCheck = checkRef.body
    .replace("<ROUTER_WAN_IF>", wanIf)
    .replace(/@@R1_IP@@/g, r1Ip)
    .replace(/@@R2_IP@@/g, r2Ip)
    .replace(/@@E1_IP@@/g, e1Ip)
    .replace(/@@E2_IP@@/g, e2Ip)
    .replace(/@@ORIGINAL_10_IP_1@@/g, cnIp)
    .replace(/@@ORIGINAL_10_IP_2@@/g, e1ProbeIp)
    .replace(/@@ORIGINAL_10_IP_3@@/g, e1BackupIp)
    .replace(/@@ORIGINAL_10_IP_4@@/g, e2ProbeIp)
    .replace(
      [
        "ACT_EXIT=$(cat /var/run/wg-active.exit 2>/dev/null || echo wg0)",
        "ACT_EP=$(cat /var/run/wg-roam.state 2>/dev/null || echo 127.0.0.1:51821)",
        "[ \"$ACT_EP\" = \"127.0.0.1:51821\" ] && RELAY_NAME=\"主中转 R1 (${R1_IP})\" || RELAY_NAME=\"备中转 R2 (${R2_IP})\"",
      ].join("\n"),
      [
        `ACT_EXIT=$(cat ${roamRuntimeDir}/wg-active.exit 2>/dev/null || echo ${wgPrimaryIf})`,
        `if [ "$ACT_EXIT" = "${wgStandbyIf}" ]; then`,
        `    ACT_EP=$(cat ${roamRuntimeDir}/wg-e2.state 2>/dev/null || echo 127.0.0.1:51831)`,
        "else",
        `    ACT_EP=$(cat ${roamRuntimeDir}/wg-roam.state 2>/dev/null || echo 127.0.0.1:51821)`,
        "fi",
        "if [ \"$ACT_EP\" = \"127.0.0.1:51821\" ] || [ \"$ACT_EP\" = \"127.0.0.1:51831\" ]; then RELAY_NAME=\"主中转 R1 (${R1_IP})\"; else RELAY_NAME=\"备中转 R2 (${R2_IP})\"; fi",
      ].join("\n"),
    )
    .replace(
      [
        "[ \"$ACT_EP\" = \"127.0.0.1:51821\" ] && R2_TUN_OK=$P_OK || R2_TUN_OK=$E1_OK",
        "[ \"$ACT_EP\" = \"127.0.0.1:51821\" ] && R1_TUN_OK=$E1_OK || R1_TUN_OK=$P_OK",
      ].join("\n"),
      "if [ \"$ACT_EP\" = \"127.0.0.1:51821\" ] || [ \"$ACT_EP\" = \"127.0.0.1:51831\" ]; then R2_TUN_OK=$P_OK; R1_TUN_OK=$E1_OK; else R2_TUN_OK=$E1_OK; R1_TUN_OK=$P_OK; fi",
    );

  // Adapt sanitized original live-rec reference body (preserving referenceSha256 untouched):
  // - Read managed runtime state from master.layout.runtimeDir (wg-active.exit -> wg-roam.state for primary / wg-e2.state for standby).
  // - Map strict 127.0.0.1:51821/51822 (E1) and 127.0.0.1:51831/51832 (E2) to R1/R2; unknown stays ?/- (never logs default wg0 as confirmed exit).
  // - Keep internal counter fallback interface ($ex) separate from published exit column ($ex_col), suppress flow capture by default,
  //   and guard missing /usr/bin/live-rec-report cleanly.
  const epNameOrig = [
    "ep_name() {",
    '    case "$1" in',
    "        *51821) echo R1 ;;",
    "        *51822) echo R2 ;;",
    '        *) echo "?" ;;',
    "    esac",
    "}",
  ].join("\n");
  const epNameManaged = [
    `NSP_ROAM_RUNTIME_DIR="${roamRuntimeDir}"`,
    `NSP_WG_PRIMARY_IF="${wgPrimaryIf}"`,
    `NSP_WG_STANDBY_IF="${wgStandbyIf}"`,
    "",
    "read_safe_state_line() {",
    '    local f="$1" v=""',
    '    [ -f "$f" ] && [ ! -L "$f" ] || return 1',
    '    IFS= read -r v < "$f" 2>/dev/null || return 1',
    "    v=$(printf '%s' \"$v\" | tr -d ' \\t\\r\\n')",
    '    [ -n "$v" ] || return 1',
    "    printf '%s' \"$v\"",
    "}",
    "",
    "ep_name_for_exit() {",
    '    local ex_if="$1" st_val="$2"',
    '    if [ "$ex_if" = "$NSP_WG_PRIMARY_IF" ]; then',
    '        case "$st_val" in',
    "            127.0.0.1:51821) echo R1 ;;",
    "            127.0.0.1:51822) echo R2 ;;",
    '            *) echo "?" ;;',
    "        esac",
    '    elif [ "$ex_if" = "$NSP_WG_STANDBY_IF" ]; then',
    '        case "$st_val" in',
    "            127.0.0.1:51831) echo R1 ;;",
    "            127.0.0.1:51832) echo R2 ;;",
    '            *) echo "?" ;;',
    "        esac",
    "    else",
    '        echo "?"',
    "    fi",
    "}",
  ].join("\n");
  const stateReadOrig = [
    '        { read ex < /var/run/wg-active.exit; } 2>/dev/null; [ -n "$ex" ] || ex=wg0',
    "        { read st < /var/run/wg-roam.state; } 2>/dev/null",
  ].join("\n");
  const stateReadManaged = [
    '        raw_ex=""',
    '        if [ -d "$NSP_ROAM_RUNTIME_DIR" ] && [ ! -L "$NSP_ROAM_RUNTIME_DIR" ]; then',
    '            raw_ex=$(read_safe_state_line "$NSP_ROAM_RUNTIME_DIR/wg-active.exit" 2>/dev/null || true)',
    "        fi",
    '        st=""; rel_col="?"; ex_col="-"',
    '        if [ "$raw_ex" = "$NSP_WG_PRIMARY_IF" ]; then',
    '            ex="$NSP_WG_PRIMARY_IF"; ex_col="$NSP_WG_PRIMARY_IF"',
    '            st=$(read_safe_state_line "$NSP_ROAM_RUNTIME_DIR/wg-roam.state" 2>/dev/null || true)',
    '            rel_col=$(ep_name_for_exit "$ex_col" "$st")',
    '        elif [ "$raw_ex" = "$NSP_WG_STANDBY_IF" ]; then',
    '            ex="$NSP_WG_STANDBY_IF"; ex_col="$NSP_WG_STANDBY_IF"',
    '            st=$(read_safe_state_line "$NSP_ROAM_RUNTIME_DIR/wg-e2.state" 2>/dev/null || true)',
    '            rel_col=$(ep_name_for_exit "$ex_col" "$st")',
    "        else",
    '            ex="$NSP_WG_PRIMARY_IF"; ex_col="-"; rel_col="?"',
    "        fi",
  ].join("\n");
  const recWriteOrig =
    '            echo "$t $mode $(ep_name "$st") $ex $upk $dnk $eup $edn $((rt - lp_rt)) $((os - lp_os)) $dcd $dud $w" >> "$DIR/rec-$day.log"';
  const recWriteManaged =
    '            echo "$t $mode $rel_col $ex_col $upk $dnk $eup $edn $((rt - lp_rt)) $((os - lp_os)) $dcd $dud $w" >> "$DIR/rec-$day.log"';

  if (
    !recRef.body.includes(epNameOrig) ||
    !recRef.body.includes(stateReadOrig) ||
    !recRef.body.includes(recWriteOrig)
  ) {
    reject("router_supplement_510_reference_drift", 409);
  }

  const liveRec = recRef.body
    .replace("<ROUTER_WAN_IF>", wanIf)
    .replace(/@@R1_IP@@/g, r1Ip)
    .replace(/@@R2_IP@@/g, r2Ip)
    .replace(/@@LIVE_SUBNET@@/g, liveSubnet)
    .replace(/@@ORIGINAL_10_IP_1@@/g, gwIp)
    .replace(/@@ORIGINAL_10_IP_2@@/g, cnIp)
    .replace(epNameOrig, epNameManaged)
    .replace(stateReadOrig, stateReadManaged)
    .replace(recWriteOrig, recWriteManaged)
    .replace(
      "            if [ \"$mode\" = live ] && [ $((now % 5)) -eq 0 ]; then\n                flows_s \"$t\" >> \"$DIR/flows-$day.log\"\n            fi",
      "            if [ \"${NSP_LIVE_REC_ALLOW_FLOW_LOG:-0}\" = \"1\" ] && [ \"$mode\" = live ] && [ $((now % 5)) -eq 0 ]; then\n                flows_s \"$t\" >> \"$DIR/flows-$day.log\"\n            fi",
    )
    .replace(
      "            ( sleep 2; nice -n 15 /usr/bin/live-rec-report \"$day\" > \"$DIR/report-$day-$(date +%H%M).txt\" 2>&1 ) &",
      "            if [ -x /usr/bin/live-rec-report ]; then ( sleep 2; nice -n 15 /usr/bin/live-rec-report \"$day\" > \"$DIR/report-$day-$(date +%H%M).txt\" 2>&1 ) & fi",
    );

  const liveRecInit = recInitRef.body.replace(
    "start_service() {",
    [
      "start_service() {",
      '    local auth_file="${NSP_RECORDER_AUTH_FILE:-/.nsp-standard-state/recorder.authorized}"',
      '    [ "${NSP_LIVE_REC_ENABLED:-1}" = "1" ] || return 0',
      '    [ -f "$auth_file" ] && [ ! -L "$auth_file" ] && [ "$(tr -d \'\\r\\n\' < "$auth_file" 2>/dev/null)" = "NSP_RECORDER_AUTHORIZED=1" ] || return 0',
    ].join("\n"),
  );

  assertCleanRenderedContent(liveCheck);
  assertCleanRenderedContent(liveRec);
  assertCleanRenderedContent(liveRecInit);
  return { liveCheck, liveRec, liveRecInit };
}

/**
 * Evaluates the complete XR30 §5.1–§5.10 MASTER supplement matrix against the verified
 * idle cmcc,xr30-emmc baseline and reviewed composed master without touching disk or devices.
 */
export function evaluateXr30MasterSupplementPlan(
  master: Xr30ComposedRuntimeMaster,
  input: Xr30MasterSupplementInput = {},
): Xr30MasterSupplementPlan {
  if (master.kind !== XR30_COMPOSED_MASTER_KIND || master.blueprintRevision !== ROUTER_BLUEPRINT_REVISION) {
    reject("router_master_invalid", 400);
  }
  const s58DailyCheck = checkSection58Passwall2DailyReadiness(input.section58Passwall2Daily);
  const s58SharedLanOptIn = validateOriginalSharedLanProfile(
    input.section58Passwall2Daily?.originalSharedLanProfile,
  );
  const s58Missing: string[] = [
    ...(!s58DailyCheck.ready ? s58DailyCheck.missing : []),
    ...(s58DailyCheck.ready && s58SharedLanOptIn
      ? ["manager_explicit_passwall2_shared_lan_enable_window"]
      : []),
    ...(s58DailyCheck.ready && !input.section58Passwall2Daily?.noAppleRelay?.enabled
      ? ["no_apple_relay_local_fact_not_granted"]
      : []),
    ...master.remoteManagement.missingRequiredComponents,
    ...(master.remoteManagement.luciAppTailscaleParityStatus === "version_mismatch_unverified"
      ? ["luci_app_tailscale_target_2_0_4_r9_vs_original_1_3_0_r7_parity_unverified"]
      : []),
    "owner_interactive_tailscale_auth_and_tailnet_acl_reachability",
  ];

  const sections: Xr30SupplementSectionPlan[] = [
    Object.freeze({
      section: "5.1",
      status: input.section51Wireguard?.enabled ? "staged_ready" : "pending_inputs",
      operationalReady: false,
      reusedWithoutReinstall: Object.freeze(["wireguard-tools", "kmod-wireguard"] as const),
      stagedRelativePaths: input.section51Wireguard?.enabled
        ? Object.freeze(["master-supplement/5.1-wireguard/reconcile-wg-interfaces.sh"] as const)
        : Object.freeze([] as const),
      missingInputs: input.section51Wireguard?.enabled
        ? Object.freeze(["device_local_0600_wg_private_keys"] as const)
        : Object.freeze(["section51_typed_wg_roles_and_live_dns_vip", "device_local_0600_wg_private_keys"] as const),
      notes: Object.freeze([
        "Exact wg0(MTU1256/t101/51820->51821/ka15), wg_probe(MTU1256/no-default/51829->51822/ka20 /32), wg1(MTU1256/t102/51830->51831/ka25), rules 90/91/95/100 + table 100 blackhole 9999; refuses non-owned UCI conflicts.",
      ] as const),
    }),
    Object.freeze({
      section: "5.2",
      status: input.section52LiveWlan?.enabled ? "staged_ready" : "pending_inputs",
      operationalReady: false,
      reusedWithoutReinstall: Object.freeze(["radio1_5ghz_hardware", "existing_lan_and_wan_untouched"] as const),
      stagedRelativePaths: input.section52LiveWlan?.enabled
        ? Object.freeze(["master-supplement/5.2-live-wlan/reconcile-br-live.sh"] as const)
        : Object.freeze([] as const),
      missingInputs: input.section52LiveWlan?.enabled
        ? Object.freeze(["device_local_0600_wlan_psk_file", "manager_fresh_device_hardware_window"] as const)
        : Object.freeze(["fresh_new_device_scope_and_radio1_uplink_confirmation", "section52_live_wlan_and_dns_vip_params"] as const),
      notes: Object.freeze([
        "br-live/lan_live + dual radio1 SSIDs (live->lan_live, daily->existing lan), live_wg masq+mtu_fix, DHCP67/DNAT53/reject 853 & IPv6, IPv4 DHCP 100/50 12h with RA/DHCPv6/NDP disabled on lan_live only; missing PSK keeps SSIDs disabled.",
      ] as const),
    }),
    Object.freeze({
      section: "5.3-5.5",
      status: "reused_unchanged",
      operationalReady: false,
      reusedWithoutReinstall: Object.freeze(ROUTER_BLUEPRINT_BODIES.map((b) => b.name)),
      stagedRelativePaths: Object.freeze([] as const),
      missingInputs: Object.freeze([] as const),
      notes: Object.freeze([
        "Original five blueprint templates and frozen 7-file per-order delivery envelope remain untouched.",
      ] as const),
    }),
    Object.freeze({
      section: "5.6",
      status: "staged_ready",
      operationalReady: false,
      reusedWithoutReinstall: Object.freeze(["tc-full", "kmod-sched-cake"] as const),
      stagedRelativePaths: Object.freeze([
        "master-supplement/5.6-cake/95-wg-roam",
        "master-supplement/5.6-cake/cake-owned-ctl.sh",
      ] as const),
      missingInputs: Object.freeze(["explicit_owner_device_enable_for_hotplug"] as const),
      notes: Object.freeze([
        "Reuses sanitized 95-wg-roam.reference.sh (21mbit / rtt 200ms) with wan-ifup restart suppressed by default and owned-only wg0/wg1 CAKE rollback.",
      ] as const),
    }),
    Object.freeze({
      section: "5.7",
      status: input.section57Alert?.enabled ? "staged_ready" : "pending_inputs",
      operationalReady: false,
      reusedWithoutReinstall: Object.freeze([] as const),
      stagedRelativePaths: input.section57Alert?.enabled
        ? Object.freeze([
            "master-supplement/5.7-alert/wg-roam-alert.sh",
            "master-supplement/5.7-alert/init.d-wg-roam-alert",
          ] as const)
        : Object.freeze([] as const),
      missingInputs: input.section57Alert?.enabled
        ? Object.freeze(["device_local_0600_alert_webhook_secret_file"] as const)
        : Object.freeze(["section57_non_secret_probe_bindings", "device_local_0600_alert_webhook_secret_file"] as const),
      notes: Object.freeze([
        "Reuses sanitized wg-roam-alert.reference.sh + init with literal webhook stripped; defaults off and sends zero messages without local 0600 secret.",
      ] as const),
    }),
    Object.freeze({
      section: "5.8",
      status:
        s58DailyCheck.ready && master.remoteManagement.componentMatrixProven
          ? "staged_ready"
          : !s58DailyCheck.ready && input.section58Passwall2Daily?.enabled
            ? "pending_inputs"
            : "blocked_packages_or_parity_unverified",
      operationalReady: false,
      reusedWithoutReinstall: Object.freeze([
        "passwall2-26.9.16-r131-global-0",
        "nginx-ssl-1.26.3-r4",
        "uwsgi2-2.0.30-r1",
        "luci-base-27.263.71925~9c6642b",
        "kmod-tun-6.12.108-r1",
      ] as const),
      stagedRelativePaths: s58DailyCheck.ready
        ? Object.freeze(
            s58SharedLanOptIn
              ? ([
                  "master-supplement/5.8-passwall2/reconcile-passwall2-daily.sh",
                  "master-supplement/5.8-passwall2/enable-passwall2-shared-lan.sh",
                ] as const)
              : (["master-supplement/5.8-passwall2/reconcile-passwall2-daily.sh"] as const),
          )
        : Object.freeze([] as const),
      missingInputs: Object.freeze(s58Missing),
      notes: Object.freeze([
        s58SharedLanOptIn
          ? "Opt-in XR30 original shared-LAN PassWall2 profile: real-LF Live_Relay_Direct (2 /32), dedicated same-scope nsp_shunt_private_direct (private/CGNAT/TS CIDRs, 1 per real LF), split nsp_acl_live_bypass (interface-only) + nsp_acl_live_src (UCI list CIDR), geoview OFF, zero @global[0] mutation inside reconcile, and separate manager-gated enable/rollback helper."
          : "PassWall2 daily path priority (R2 primary app_e1_r2 -> R1 fallback app_e1_r1, _balancing leastPing 20s, real-LF Live_Relay_Direct & China _direct, live LAN acl_rule mode=0 no_redir 1:65535); never mutates @global[0] or subscriptions; uses no real user private values.",
      ] as const),
    }),
    Object.freeze({
      section: "5.9",
      status: "staged_ready",
      operationalReady: false,
      reusedWithoutReinstall: Object.freeze(["tcp_bbr_already_enabled", "log_size_128_already_matching"] as const),
      stagedRelativePaths: Object.freeze([
        "master-supplement/5.9-sysctl-oom/99-nsp-live-rmem.conf",
        "master-supplement/5.9-sysctl-oom/live-oom-protect.sh",
      ] as const),
      missingInputs: Object.freeze(["explicit_owner_device_apply_window"] as const),
      notes: Object.freeze([
        "Stages net.core.rmem_max=4194304 + net.ipv4.tcp_slow_start_after_idle=0 and full-appliance OOM/PassWall2 tmpfs log guard matching install_router.sh.",
      ] as const),
    }),
    Object.freeze({
      section: "5.10",
      status: input.section510Observability?.enabled ? "staged_ready" : "pending_inputs",
      operationalReady: false,
      reusedWithoutReinstall: Object.freeze(["blackbox_metadata_contract_30d_300mib_120s"] as const),
      stagedRelativePaths: input.section510Observability?.enabled
        ? Object.freeze(
            input.section510Observability.workerConfig
              ? ([
                  "master-supplement/5.10-observability/observability-contract.json",
                  "master-supplement/5.10-observability/live-rec-report",
                  "master-supplement/5.10-observability/live-check.sh",
                  "master-supplement/5.10-observability/live-rec.sh",
                  "master-supplement/5.10-observability/init.d-live-rec",
                  XR30_WORKER_IDLE_SPEEDTEST_REL,
                  XR30_WORKER_LIVE_REC_RO_REL,
                  "master-supplement/5.10-observability/worker-config.json",
                ] as const)
              : ([
                  "master-supplement/5.10-observability/observability-contract.json",
                  "master-supplement/5.10-observability/live-rec-report",
                  "master-supplement/5.10-observability/live-check.sh",
                  "master-supplement/5.10-observability/live-rec.sh",
                  "master-supplement/5.10-observability/init.d-live-rec",
                ] as const),
          )
        : Object.freeze([
            "master-supplement/5.10-observability/observability-contract.json",
            "master-supplement/5.10-observability/live-rec-report",
          ] as const),
      missingInputs: input.section510Observability?.enabled
        ? Object.freeze(["explicit_owner_device_enable_for_live_rec"] as const)
        : Object.freeze(["section510_non_secret_probe_bindings"] as const),
      notes: Object.freeze([
        "Reuses sanitized live-check/live-rec/init + local-only live-rec-report bodies with flow/endpoint capture suppressed and init default-off.",
      ] as const),
    }),
  ];

  return Object.freeze({
    kind: XR30_MASTER_SUPPLEMENT_KIND,
    board: XR30_VERIFIED_SOFTWARE_BASE_PROFILE.board,
    kernelVersion: XR30_VERIFIED_SOFTWARE_BASE_PROFILE.kernelVersion,
    masterSha256: master.masterSha256,
    blueprintRevision: ROUTER_BLUEPRINT_REVISION,
    frozenSevenFileOrderEnvelopeUntouched: true,
    stagedOnly: true,
    activated: false,
    remoteManagementReady: false,
    sections: Object.freeze(sections),
  });
}

/**
 * Composes and materializes the separate reusable XR30 MASTER supplement files (§5.1–§5.10)
 * bound strictly to reviewed master provenance/SHA (ZERO customer/order/device scope,
 * ZERO changes to the frozen 7-file per-order envelope).
 */
export function composeXr30MasterSupplement(
  master: Xr30ComposedRuntimeMaster,
  input: Xr30MasterSupplementInput = {},
  now: Date = new Date(),
): Xr30ComposedMasterSupplement {
  const plan = evaluateXr30MasterSupplementPlan(master, input);
  const materializedAt = now.toISOString();
  const payloadFiles: Xr30MasterSupplementFile[] = [];

  const pushFile = (file: Omit<Xr30MasterSupplementFile, "sha256">) => {
    if (!SAFE_REL_PATH_RE.test(file.relativePath) || file.relativePath.includes("..")) {
      reject("router_supplement_path_invalid", 400);
    }
    assertCleanSupplementFileContent(file.relativePath, file.content);
    if (file.syntax === "json") {
      try {
        JSON.parse(file.content);
      } catch {
        reject("router_supplement_json_invalid", 409);
      }
    }
    payloadFiles.push(Object.freeze({ ...file, sha256: sha256Hex(file.content) }));
  };

  if (input.section51Wireguard?.enabled) {
    pushFile({
      section: "5.1",
      relativePath: "master-supplement/5.1-wireguard/reconcile-wg-interfaces.sh",
      intendedTargetPath: "/usr/local/bin/nsp-reconcile-wg-interfaces.sh",
      mode: "0700",
      syntax: "sh",
      origin: "owned_named_uci_reconcile",
      rollbackAction: "Run rollback mode to delete only owned nsp_managed=1 wg0/wg_probe/wg1, peers, rules 90/91/95/100, and table 100 blackhole.",
      content: renderSection51WireguardScript(input.section51Wireguard),
    });
  }

  if (input.section52LiveWlan?.enabled) {
    pushFile({
      section: "5.2",
      relativePath: "master-supplement/5.2-live-wlan/reconcile-br-live.sh",
      intendedTargetPath: "/usr/local/bin/nsp-reconcile-br-live.sh",
      mode: "0700",
      syntax: "sh",
      origin: "owned_named_uci_reconcile",
      rollbackAction: "Run rollback mode to delete only owned nsp_managed=1 br-live/lan_live, live DHCP, radio1 SSIDs, and lan_live/live_wg firewall sections.",
      content: renderSection52LiveWlanScript(input.section52LiveWlan),
    });
  }

  // §5.6 CAKE hotplug (from literal 95-wg-roam.reference.sh) + owned-only control/rollback script.
  const ref56 = requireRef("hotplugCake");
  const bw56 = input.section56Cake?.wanUpMbit ?? "21mbit";
  const ntp56 = input.section56Cake?.ntpPrimaryHost ?? master.layout.ntpPrimaryHost;
  pushFile({
    section: "5.6",
    relativePath: "master-supplement/5.6-cake/95-wg-roam",
    intendedTargetPath: ref56.intendedTargetPath,
    mode: "0700",
    syntax: "sh",
    origin: "sanitized_original_reference_guarded",
    referenceFilename: ref56.referenceFilename,
    referenceSha256: ref56.referenceSha256,
    rollbackAction: "Remove only owned /etc/hotplug.d/iface/95-wg-roam and run cake-owned-ctl.sh rollback on wg0/wg1.",
    content: renderSection56CakeHotplug(ref56, bw56, ntp56, master.layout),
  });
  pushFile({
    section: "5.6",
    relativePath: "master-supplement/5.6-cake/cake-owned-ctl.sh",
    intendedTargetPath: "/usr/local/bin/nsp-cake-owned-ctl.sh",
    mode: "0700",
    syntax: "sh",
    origin: "owned_master_contract",
    rollbackAction: "Run rollback mode to remove root cake qdisc only on owned wg0/wg1 and remove owned script.",
    content: renderSection56CakeOwnedCtl(bw56),
  });

  // §5.7 Alert daemon + init (from literal wg-roam-alert references, local 0600 secret only, default off).
  if (input.section57Alert?.enabled) {
    const ref57Daemon = requireRef("alertDaemon");
    const ref57Init = requireRef("alertInit");
    const rendered57 = renderSection57AlertFiles(ref57Daemon, ref57Init, input.section57Alert, master.layout);
    pushFile({
      section: "5.7",
      relativePath: "master-supplement/5.7-alert/wg-roam-alert.sh",
      intendedTargetPath: ref57Daemon.intendedTargetPath,
      mode: "0700",
      syntax: "sh",
      origin: "sanitized_original_reference_guarded",
      referenceFilename: ref57Daemon.referenceFilename,
      referenceSha256: ref57Daemon.referenceSha256,
      rollbackAction: "Stop owned wg-roam-alert procd instance and remove only owned /usr/bin/wg-roam-alert.sh.",
      content: rendered57.daemon,
    });
    pushFile({
      section: "5.7",
      relativePath: "master-supplement/5.7-alert/init.d-wg-roam-alert",
      intendedTargetPath: ref57Init.intendedTargetPath,
      mode: "0700",
      syntax: "sh",
      origin: "sanitized_original_reference_guarded",
      referenceFilename: ref57Init.referenceFilename,
      referenceSha256: ref57Init.referenceSha256,
      rollbackAction: "Stop/disable owned /etc/init.d/wg-roam-alert and remove only owned init script.",
      content: rendered57.init,
    });
  }

  // §5.8 PassWall2 daily path priority (original lines 2394-2523; staged only when both E1 daily lines & Reality params are supplied).
  if (input.section58Passwall2Daily?.enabled && checkSection58Passwall2DailyReadiness(input.section58Passwall2Daily).ready) {
    const rendered58 = renderSection58Passwall2Daily(input.section58Passwall2Daily);
    pushFile({
      section: "5.8",
      relativePath: "master-supplement/5.8-passwall2/reconcile-passwall2-daily.sh",
      intendedTargetPath: "/usr/local/bin/nsp-reconcile-passwall2-daily.sh",
      mode: "0700",
      syntax: "sh",
      origin: "owned_named_uci_reconcile",
      rollbackAction: "Run rollback mode to preflight ownership and delete only owned nsp_managed=1 + matching nsp_owner_scope PassWall2 daily nodes, HA balancer, shunt rules, and live LAN ACL (staged shunt ref passwall2.nsp_pw_shunt).",
      content: rendered58.reconcileScript,
    });
    if (rendered58.sharedLanEnableScript) {
      pushFile({
        section: "5.8",
        relativePath: "master-supplement/5.8-passwall2/enable-passwall2-shared-lan.sh",
        intendedTargetPath: "/usr/local/bin/nsp-enable-passwall2-shared-lan.sh",
        mode: "0700",
        syntax: "sh",
        origin: "owned_master_contract",
        rollbackAction: "Run rollback mode with exact snapshot dir to restore exact pre-apply /etc/config/passwall2 bytes without deleting any nodes.",
        content: rendered58.sharedLanEnableScript,
      });
    }
  }

  // §5.9 Staged 4194304 receive buffer + owned-only OOM guard (BBR & log 128 already on target, never duplicated).
  const ref59Oom = requireRef("oomProtect");
  pushFile({
    section: "5.9",
    relativePath: "master-supplement/5.9-sysctl-oom/99-nsp-live-rmem.conf",
    intendedTargetPath: "/etc/sysctl.d/99-nsp-live-rmem.conf",
    mode: "0600",
    syntax: "conf",
    origin: "owned_master_contract",
    rollbackAction: "Remove only owned /etc/sysctl.d/99-nsp-live-rmem.conf without modifying BBR or log_size.",
    content: renderSection59RmemSysctl(),
  });
  pushFile({
    section: "5.9",
    relativePath: "master-supplement/5.9-sysctl-oom/live-oom-protect.sh",
    intendedTargetPath: ref59Oom.intendedTargetPath,
    mode: "0700",
    syntax: "sh",
    origin: "sanitized_original_reference_guarded",
    referenceFilename: ref59Oom.referenceFilename,
    referenceSha256: ref59Oom.referenceSha256,
    rollbackAction: "Run restore mode to reset oom_score_adj=0 only on owned sing-box-live/wg-roam PIDs and remove owned script.",
    content: renderSection59OwnedOomProtect(ref59Oom),
  });

  // §5.10 Observability metadata contract + standalone guarded local-only live-rec-report (always staged) + guarded live-check/live-rec/init when bound.
  const ref510Check = requireRef("liveCheck");
  const ref510Rec = requireRef("liveRec");
  const ref510Init = requireRef("liveRecInit");
  const ref510Report = requireRef("liveRecReport");
  const observabilityContractContent =
    JSON.stringify(
      {
        kind: "xr30_observability_contract_v1",
        schemaVersion: 1,
        stagedOnly: true,
        autoStartEnabled: false,
        sendsRealData: false,
        collectsRawTrafficOrCustomerData: false,
        conntrackFlowLoggingSuppressedByDefault: true,
        localOnlyReportIncluded: true,
        reusedBlackBoxAuditContract: {
          allowedAuditFields: BLACKBOX_ALLOWED_AUDIT_FIELDS,
          retentionDays: BLACKBOX_XR30_RETENTION_DAYS,
          maxBytes: BLACKBOX_XR30_MAX_BYTES,
          offlineReportDelaySec: BLACKBOX_XR30_OFFLINE_REPORT_DELAY_SEC,
        },
        sanitizedReferenceProvenance: {
          liveCheck: { filename: ref510Check.referenceFilename, sha256: ref510Check.referenceSha256 },
          liveRec: { filename: ref510Rec.referenceFilename, sha256: ref510Rec.referenceSha256 },
          liveRecInit: { filename: ref510Init.referenceFilename, sha256: ref510Init.referenceSha256 },
          liveRecReport: { filename: ref510Report.referenceFilename, sha256: ref510Report.referenceSha256 },
        },
        missingOriginalReferences: [],
        tailscaleLuciComparatorBoundary: {
          comparatorReferenceOnly: XR30_NATIVE_LUCI_OPENWRT_COMPARATOR_PATHS.comparatorReferenceOnly,
          confirmedTargetInstalledFiles: XR30_NATIVE_LUCI_OPENWRT_COMPARATOR_PATHS.confirmedTargetInstalledFiles,
          remoteManagementStatus: master.remoteManagement.status,
          luciAppTailscaleParityStatus: master.remoteManagement.luciAppTailscaleParityStatus,
        },
      },
      null,
      2,
    ) + "\n";
  pushFile({
    section: "5.10",
    relativePath: "master-supplement/5.10-observability/observability-contract.json",
    intendedTargetPath: "/etc/nsp-master/observability-contract.json",
    mode: "0600",
    syntax: "json",
    origin: "owned_master_contract",
    rollbackAction: "Remove only owned /etc/nsp-master/observability-contract.json.",
    content: observabilityContractContent,
  });
  pushFile({
    section: "5.10",
    relativePath: "master-supplement/5.10-observability/live-rec-report",
    intendedTargetPath: ref510Report.intendedTargetPath,
    mode: "0700",
    syntax: "sh",
    origin: "sanitized_original_reference_guarded",
    referenceFilename: ref510Report.referenceFilename,
    referenceSha256: ref510Report.referenceSha256,
    rollbackAction: "Remove only owned local-only /usr/bin/live-rec-report.",
    content: ref510Report.body,
  });

  if (input.section510Observability?.enabled) {
    const rendered510 = renderSection510ObservabilityFiles(
      ref510Check,
      ref510Rec,
      ref510Init,
      input.section510Observability,
      master.layout,
    );
    pushFile({
      section: "5.10",
      relativePath: "master-supplement/5.10-observability/live-check.sh",
      intendedTargetPath: ref510Check.intendedTargetPath,
      mode: "0700",
      syntax: "sh",
      origin: "sanitized_original_reference_guarded",
      referenceFilename: ref510Check.referenceFilename,
      referenceSha256: ref510Check.referenceSha256,
      rollbackAction: "Remove only owned /usr/bin/live-check.sh.",
      content: rendered510.liveCheck,
    });
    pushFile({
      section: "5.10",
      relativePath: "master-supplement/5.10-observability/live-rec.sh",
      intendedTargetPath: ref510Rec.intendedTargetPath,
      mode: "0700",
      syntax: "sh",
      origin: "sanitized_original_reference_guarded",
      referenceFilename: ref510Rec.referenceFilename,
      referenceSha256: ref510Rec.referenceSha256,
      rollbackAction: "Stop owned live-rec service and remove only owned /usr/bin/live-rec.sh.",
      content: rendered510.liveRec,
    });
    pushFile({
      section: "5.10",
      relativePath: "master-supplement/5.10-observability/init.d-live-rec",
      intendedTargetPath: ref510Init.intendedTargetPath,
      mode: "0700",
      syntax: "sh",
      origin: "sanitized_original_reference_guarded",
      referenceFilename: ref510Init.referenceFilename,
      referenceSha256: ref510Init.referenceSha256,
      rollbackAction: "Stop/disable owned /etc/init.d/live-rec and remove only owned init script.",
      content: rendered510.liveRecInit,
    });
    if (input.section510Observability.workerConfig) {
      const wc = input.section510Observability.workerConfig;
      const clientId = wc.clientId.trim().toLowerCase();
      const deviceId = wc.deviceId.trim().toLowerCase();
      const deliveryId = wc.orderScope.deliveryId.trim().toLowerCase();
      const env = wc.env.trim().toLowerCase();
      const receiverId = wc.receiverId.trim().toLowerCase();
      if (
        !SAFE_CID_RE.test(clientId) ||
        !UUID_RE.test(deviceId) ||
        !Number.isSafeInteger(wc.orderScope.accountId) ||
        wc.orderScope.accountId < 1 ||
        !UUID_RE.test(deliveryId) ||
        !Number.isSafeInteger(wc.orderScope.generation) ||
        wc.orderScope.generation < 1 ||
        !SAFE_ENV_RE.test(env) ||
        !SAFE_RECEIVER_ID_RE.test(receiverId) ||
        !Number.isSafeInteger(wc.keyVersion) ||
        wc.keyVersion < 1
      ) {
        reject("router_supplement_worker_config_invalid", 400);
      }
      const fnosEndpoint = validateWorkerFnosEndpoint(wc.fnosEndpoint, {
        env,
        ...(wc.isolatedNonProdTailscalePort !== undefined
          ? { isolatedNonProdTailscalePort: wc.isolatedNonProdTailscalePort }
          : {}),
      });
      const devWorkerPub = validateWgPublicKey(wc.deviceWorkerPublicKey, "router_supplement_worker_config_invalid");
      const fnosWorkerPub = validateWgPublicKey(wc.fnosWorkerPublicKey, "router_supplement_worker_config_invalid");
      if (devWorkerPub === fnosWorkerPub) {
        reject("router_supplement_worker_config_invalid", 400);
      }
      const workerPrivPath = validateLocalSecretPath(
        wc.workerPrivateKeyFile,
        "/etc/nsp-secrets/worker_x25519.key",
      );
      const passiveInterval =
        wc.passiveRecIntervalSec !== undefined &&
        Number.isSafeInteger(wc.passiveRecIntervalSec) &&
        wc.passiveRecIntervalSec >= 15 &&
        wc.passiveRecIntervalSec <= 300
          ? wc.passiveRecIntervalSec
          : 30;
      const passiveMaxRows =
        wc.passiveRecMaxRows !== undefined &&
        Number.isSafeInteger(wc.passiveRecMaxRows) &&
        wc.passiveRecMaxRows >= 30 &&
        wc.passiveRecMaxRows <= 600
          ? wc.passiveRecMaxRows
          : 360;
      const idleSpeedtestScript = loadPinnedXr30WorkerScript(
        "xr30-idle-speedtest.sh",
        XR30_WORKER_IDLE_SPEEDTEST_SHA256,
        wc.workerScriptsDir,
      );
      const liveRecReadonlyScript = loadPinnedXr30WorkerScript(
        "xr30-live-rec-readonly.sh",
        XR30_WORKER_LIVE_REC_RO_SHA256,
        wc.workerScriptsDir,
      );
      pushFile({
        section: "5.10",
        relativePath: XR30_WORKER_IDLE_SPEEDTEST_REL,
        intendedTargetPath: XR30_WORKER_IDLE_SPEEDTEST_TARGET,
        mode: "0700",
        syntax: "sh",
        origin: "sanitized_original_reference_guarded",
        referenceFilename: "xr30-idle-speedtest.sh",
        referenceSha256: idleSpeedtestScript.sha256,
        rollbackAction: "Remove only owned /etc/nsp-speedtest/xr30-idle-speedtest.sh.",
        content: idleSpeedtestScript.content,
      });
      pushFile({
        section: "5.10",
        relativePath: XR30_WORKER_LIVE_REC_RO_REL,
        intendedTargetPath: XR30_WORKER_LIVE_REC_RO_TARGET,
        mode: "0700",
        syntax: "sh",
        origin: "sanitized_original_reference_guarded",
        referenceFilename: "xr30-live-rec-readonly.sh",
        referenceSha256: liveRecReadonlyScript.sha256,
        rollbackAction: "Remove only owned /etc/nsp-speedtest/xr30-live-rec-readonly.sh.",
        content: liveRecReadonlyScript.content,
      });
      const allowedPhoneShaPath =
        wc.allowedPhoneMacSha256File !== undefined && wc.allowedPhoneMacSha256File !== ""
          ? validateLocalSecretPath(wc.allowedPhoneMacSha256File, "/etc/nsp-secrets/allowed_phone_mac.sha256")
          : "";
      const workerConfigContent =
        JSON.stringify(
          {
            schema_version: 1,
            kind: "xr30_speedtest_worker_config_v1",
            enabled: wc.enabled === true,
            client_id: clientId,
            device_id: deviceId,
            order_scope: {
              account_id: wc.orderScope.accountId,
              delivery_id: deliveryId,
              generation: wc.orderScope.generation,
            },
            fnos_endpoint: fnosEndpoint,
            auth_mode: "x25519_hkdf_v2_1",
            env,
            receiver_id: receiverId,
            key_version: wc.keyVersion,
            worker_private_key_file: workerPrivPath,
            device_worker_public_key: devWorkerPub,
            fnos_worker_public_key: fnosWorkerPub,
            speedtest_script_path: XR30_WORKER_IDLE_SPEEDTEST_TARGET,
            expected_script_sha256: idleSpeedtestScript.sha256,
            allowed_phone_mac_sha256_file: allowedPhoneShaPath,
            roam_state_dir: master.layout.runtimeDir,
            live_if: validateSafeInterface(wc.liveIf ?? "br-live", "router_supplement_worker_config_invalid"),
            lan_if: validateSafeInterface(wc.lanIf ?? "br-lan", "router_supplement_worker_config_invalid"),
            mgmt_lan_port: validateSafeInterface(wc.mgmtLanPort ?? "lan1", "router_supplement_worker_config_invalid"),
            daily_wdev: validateSafeInterface(wc.dailyWdev ?? "phy1-ap1", "router_supplement_worker_config_invalid"),
            daily_ssid: validateSafeTag(
              wc.dailySsid ?? input.section52LiveWlan?.dailySsidRef ?? "OpenWrt_5G",
              "router_supplement_worker_config_invalid",
            ),
            approved_download_profile: "original_4x50mb_9s",
            approved_max_total_down_kbps: 0,
            approved_max_total_up_kbps: 21000,
            approved_down_bytes_per_stream: 50000000,
            approved_up_bytes_per_stream: 4000000,
            approved_streams: 2,
            approved_curl_max_time_sec: 9,
            poll_interval_sec: 3,
            passive_rec_enabled: wc.passiveRecEnabled !== false,
            passive_rec_script_path: XR30_WORKER_LIVE_REC_RO_TARGET,
            expected_passive_rec_sha256: liveRecReadonlyScript.sha256,
            passive_rec_interval_sec: passiveInterval,
            passive_rec_max_rows: passiveMaxRows,
            ...(wc.passiveRecEnabled !== false
              ? {
                  passive_roam_events_enabled: true,
                  passive_roam_max_events: 200,
                  passive_rec_role_witness_enabled: true,
                  relay_endpoint_roles: {
                    "127.0.0.1:51821": "R1",
                    "127.0.0.1:51822": "R2",
                    "127.0.0.1:51831": "R1",
                    "127.0.0.1:51832": "R2",
                  },
                  rec_raw_relay_tokens: {
                    R1: "R1",
                    R2: "R2",
                  },
                }
              : {}),
          },
          null,
          2,
        ) + "\n";
      assertCleanRenderedContent(workerConfigContent, fnosEndpoint);
      pushFile({
        section: "5.10",
        relativePath: "master-supplement/5.10-observability/worker-config.json",
        intendedTargetPath: "/etc/nsp-speedtest/worker.json",
        mode: "0600",
        syntax: "json",
        origin: "owned_master_contract",
        rollbackAction: "Remove only owned /etc/nsp-speedtest/worker.json (never touches local private key).",
        content: workerConfigContent,
      });
    }
  }

  let orderBindingCommitment: string | undefined;
  if (input.orderBindingCommitment !== undefined) {
    if (typeof input.orderBindingCommitment !== "string" || !HEX_64_RE.test(input.orderBindingCommitment)) {
      reject("router_supplement_order_binding_invalid", 400);
    }
    orderBindingCommitment = input.orderBindingCommitment;
  }

  const supplementBundleSha256 = sha256Hex(
    JSON.stringify({
      kind: XR30_MASTER_SUPPLEMENT_KIND,
      masterSha256: master.masterSha256,
      manifestId: master.softwareBase.manifestId,
      reviewRef: master.softwareBase.reviewRef,
      blueprintRevision: ROUTER_BLUEPRINT_REVISION,
      ...(orderBindingCommitment !== undefined ? { orderBindingCommitment } : {}),
      files: payloadFiles.map((f) => [f.relativePath, f.mode, f.sha256]),
    }),
  );

  const manifestContent =
    JSON.stringify(
      {
        kind: XR30_MASTER_SUPPLEMENT_KIND,
        schemaVersion: 1,
        masterOwnedOnly: true,
        customerScopeIncluded: false,
        bundledInCustomerOrderDelivery: false,
        frozenSevenFileOrderEnvelopeUntouched: true,
        stagedOnly: true,
        activated: false,
        remoteManagementReady: false,
        board: XR30_VERIFIED_SOFTWARE_BASE_PROFILE.board,
        kernelVersion: XR30_VERIFIED_SOFTWARE_BASE_PROFILE.kernelVersion,
        masterProvenance: {
          masterSha256: master.masterSha256,
          manifestId: master.softwareBase.manifestId,
          reviewRef: master.softwareBase.reviewRef,
          blueprintRevision: ROUTER_BLUEPRINT_REVISION,
        },
        ...(orderBindingCommitment !== undefined ? { orderBindingCommitment } : {}),
        materializedAt,
        supplementBundleSha256,
        sections: plan.sections,
        files: payloadFiles.map((f) => ({
          section: f.section,
          relativePath: f.relativePath,
          intendedTargetPath: f.intendedTargetPath,
          mode: f.mode,
          origin: f.origin,
          ...(f.referenceFilename ? { referenceFilename: f.referenceFilename } : {}),
          ...(f.referenceSha256 ? { referenceSha256: f.referenceSha256 } : {}),
          rollbackAction: f.rollbackAction,
          sha256: f.sha256,
        })),
      },
      null,
      2,
    ) + "\n";
  assertCleanRenderedContent(manifestContent);

  const allFiles: readonly Xr30MasterSupplementFile[] = Object.freeze([
    ...payloadFiles,
    Object.freeze({
      section: "5.10" as const,
      relativePath: XR30_MASTER_SUPPLEMENT_MANIFEST_PATH,
      intendedTargetPath: "/etc/nsp-master/supplement-manifest.json",
      mode: "0600" as const,
      syntax: "json" as const,
      origin: "owned_master_contract" as const,
      rollbackAction: "Remove manifest last after verifying and deleting all owned files listed above.",
      content: manifestContent,
      sha256: sha256Hex(manifestContent),
    }),
  ]);

  return Object.freeze({
    kind: XR30_MASTER_SUPPLEMENT_KIND,
    schemaVersion: 1,
    masterOwnedOnly: true,
    customerScopeIncluded: false,
    bundledInCustomerOrderDelivery: false,
    frozenSevenFileOrderEnvelopeUntouched: true,
    stagedOnly: true,
    activated: false,
    remoteManagementReady: false,
    board: XR30_VERIFIED_SOFTWARE_BASE_PROFILE.board,
    kernelVersion: XR30_VERIFIED_SOFTWARE_BASE_PROFILE.kernelVersion,
    masterSha256: master.masterSha256,
    manifestId: master.softwareBase.manifestId,
    reviewRef: master.softwareBase.reviewRef,
    blueprintRevision: ROUTER_BLUEPRINT_REVISION,
    ...(orderBindingCommitment !== undefined ? { orderBindingCommitment } : {}),
    materializedAt,
    supplementBundleSha256,
    plan,
    files: allFiles,
  });
}

function assertPrivateMasterPrepRoot(masterPrepRoot: string): string {
  if (!isAbsolute(masterPrepRoot) || masterPrepRoot.includes("..")) {
    reject("router_stage_root_untrusted", 400);
  }
  const norm = posix.normalize(masterPrepRoot);
  for (const active of FORBIDDEN_ACTIVE_STAGE_ROOTS) {
    if (norm === active || norm.startsWith(`${active}/`)) {
      reject("router_stage_active_system_path_forbidden", 400);
    }
  }
  const st = lstatSync(masterPrepRoot);
  if (
    !st.isDirectory() ||
    st.isSymbolicLink() ||
    (st.mode & 0o077) !== 0 ||
    (typeof process.getuid === "function" && st.uid !== process.getuid())
  ) {
    reject("router_stage_root_untrusted", 400);
  }
  const real = realpathSync(masterPrepRoot);
  if (real !== masterPrepRoot) reject("router_stage_root_untrusted", 400);
  if (
    posix.basename(real).startsWith("order-") ||
    readOwnedRegularFile(join(real, XR30_STAGE_MANIFEST_PATH)) !== null
  ) {
    reject("router_supplement_customer_order_dir_forbidden", 409);
  }
  return real;
}

function readOwnedRegularFile(fullPath: string): string | null {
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

function ensureOwnedSubdirNoSymlink(root: string, relDir: string): string {
  if (!relDir || relDir === ".") return root;
  let cur = root;
  for (const part of relDir.split("/").filter(Boolean)) {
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

function atomicNoClobberPublish(targetPath: string, content: string, modeOctal: number): void {
  const dir = dirname(targetPath);
  const tmpPath = join(dir, `.nsp-supp.${randomBytes(8).toString("hex")}.tmp`);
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
 * Atomically stages the composed XR30 MASTER supplement into a separate private 0700 prep dir.
 * Refuses active OS dirs, customer order dirs, parent symlinks, and foreign/conflicting files unchanged.
 */
export function stageXr30MasterSupplement(
  supplement: Xr30ComposedMasterSupplement,
  options: { readonly masterPrepRoot: string },
): Xr30MasterSupplementStageResult {
  if (
    supplement.kind !== XR30_MASTER_SUPPLEMENT_KIND ||
    supplement.masterOwnedOnly !== true ||
    supplement.customerScopeIncluded !== false ||
    supplement.bundledInCustomerOrderDelivery !== false ||
    supplement.frozenSevenFileOrderEnvelopeUntouched !== true ||
    supplement.stagedOnly !== true ||
    supplement.activated !== false
  ) {
    reject("router_supplement_bundle_invalid", 400);
  }

  const root = assertPrivateMasterPrepRoot(options.masterPrepRoot);
  for (const f of supplement.files) {
    if (!SAFE_REL_PATH_RE.test(f.relativePath) || f.relativePath.includes("..") || sha256Hex(f.content) !== f.sha256) {
      reject("router_supplement_bundle_invalid", 400);
    }
    assertCleanSupplementFileContent(f.relativePath, f.content);
  }

  const manifestPath = join(root, XR30_MASTER_SUPPLEMENT_MANIFEST_PATH);
  const existingManifestRaw = readOwnedRegularFile(manifestPath);
  if (existingManifestRaw !== null) {
    let parsed: {
      readonly kind?: unknown;
      readonly orderBindingCommitment?: unknown;
      readonly supplementBundleSha256?: unknown;
      readonly masterProvenance?: { readonly masterSha256?: unknown };
    };
    try {
      parsed = JSON.parse(existingManifestRaw) as typeof parsed;
    } catch {
      reject("router_stage_existing_conflict", 409);
    }
    if (
      parsed.kind !== XR30_MASTER_SUPPLEMENT_KIND ||
      parsed.orderBindingCommitment !== supplement.orderBindingCommitment ||
      parsed.supplementBundleSha256 !== supplement.supplementBundleSha256 ||
      parsed.masterProvenance?.masterSha256 !== supplement.masterSha256
    ) {
      reject("router_stage_existing_conflict", 409);
    }
    for (const f of supplement.files) {
      if (f.relativePath === XR30_MASTER_SUPPLEMENT_MANIFEST_PATH) continue;
      const disk = readOwnedRegularFile(join(root, f.relativePath));
      if (disk !== f.content) reject("router_stage_existing_conflict", 409);
    }
    return {
      status: "idempotent_noop",
      staged: false,
      activated: false,
      frozenSevenFileOrderEnvelopeUntouched: true,
      masterPrepRoot: root,
      manifestPath,
      masterSha256: supplement.masterSha256,
      supplementBundleSha256: supplement.supplementBundleSha256,
      fileCount: supplement.files.length,
    };
  }

  // Pre-check zero parent symlink or target file collisions before creating any subdirectory.
  for (const f of supplement.files) {
    const relDir = dirname(f.relativePath);
    let cur = root;
    let dirExists = true;
    for (const part of relDir.split("/").filter(Boolean)) {
      if (part === "." || part === ".." || SHELL_META_RE.test(part)) reject("router_stage_path_invalid", 400);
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
      if (st !== null) reject("router_stage_foreign_or_symlink_collision", 409);
    }
  }

  // Publish payload files first, then supplement-manifest.json last as commit marker.
  const ordered = [
    ...supplement.files.filter((f) => f.relativePath !== XR30_MASTER_SUPPLEMENT_MANIFEST_PATH),
    ...supplement.files.filter((f) => f.relativePath === XR30_MASTER_SUPPLEMENT_MANIFEST_PATH),
  ];
  for (const f of ordered) {
    const parent = ensureOwnedSubdirNoSymlink(root, dirname(f.relativePath));
    atomicNoClobberPublish(join(parent, posix.basename(f.relativePath)), f.content, f.mode === "0700" ? 0o700 : 0o600);
  }

  return {
    status: "staged",
    staged: true,
    activated: false,
    frozenSevenFileOrderEnvelopeUntouched: true,
    masterPrepRoot: root,
    manifestPath,
    masterSha256: supplement.masterSha256,
    supplementBundleSha256: supplement.supplementBundleSha256,
    fileCount: supplement.files.length,
  };
}

/**
 * Independently reads back and verifies a staged XR30 MASTER supplement on disk.
 */
export function readXr30MasterSupplementReadback(
  masterPrepRoot: string,
  expectedMasterSha256: string,
  expectedOrderBindingCommitment?: string,
): Xr30MasterSupplementReadback | null {
  if (
    expectedOrderBindingCommitment !== undefined &&
    (typeof expectedOrderBindingCommitment !== "string" || !HEX_64_RE.test(expectedOrderBindingCommitment))
  ) {
    reject("router_supplement_order_binding_invalid", 400);
  }
  const root = assertPrivateMasterPrepRoot(masterPrepRoot);
  const manifestPath = join(root, XR30_MASTER_SUPPLEMENT_MANIFEST_PATH);
  const raw = readOwnedRegularFile(manifestPath);
  if (raw === null) return null;

  const mismatch = (reason: string): Xr30MasterSupplementReadback =>
    Object.freeze({
      status: "readback_mismatch",
      stagedOnly: true,
      activated: false,
      masterSha256: expectedMasterSha256,
      orderBindingCommitment: null,
      supplementBundleSha256: null,
      fileCount: 0,
      materializedAt: null,
      mismatchReason: reason,
    });

  let manifest: {
    readonly kind?: unknown;
    readonly masterOwnedOnly?: unknown;
    readonly customerScopeIncluded?: unknown;
    readonly stagedOnly?: unknown;
    readonly activated?: unknown;
    readonly orderBindingCommitment?: unknown;
    readonly materializedAt?: unknown;
    readonly supplementBundleSha256?: unknown;
    readonly masterProvenance?: {
      readonly masterSha256?: unknown;
      readonly manifestId?: unknown;
      readonly reviewRef?: unknown;
      readonly blueprintRevision?: unknown;
    };
    readonly files?: readonly { readonly relativePath?: unknown; readonly mode?: unknown; readonly sha256?: unknown }[];
  };
  try {
    manifest = JSON.parse(raw) as typeof manifest;
  } catch {
    return mismatch("supplement_manifest_corrupt");
  }

  if (
    manifest.kind !== XR30_MASTER_SUPPLEMENT_KIND ||
    manifest.masterOwnedOnly !== true ||
    manifest.customerScopeIncluded !== false ||
    manifest.stagedOnly !== true ||
    manifest.activated !== false ||
    manifest.masterProvenance?.masterSha256 !== expectedMasterSha256 ||
    typeof manifest.masterProvenance?.manifestId !== "string" ||
    typeof manifest.masterProvenance?.reviewRef !== "string" ||
    manifest.masterProvenance?.blueprintRevision !== ROUTER_BLUEPRINT_REVISION ||
    typeof manifest.supplementBundleSha256 !== "string" ||
    !HEX_64_RE.test(manifest.supplementBundleSha256) ||
    typeof manifest.materializedAt !== "string" ||
    !Array.isArray(manifest.files) ||
    manifest.files.length < 1
  ) {
    return mismatch("supplement_manifest_contract_mismatch");
  }

  // Exact scope commitment match: order-bound supplements refuse unbound or cross-order callers,
  // and unbound supplements refuse mismatched order-bound callers.
  if (expectedOrderBindingCommitment !== undefined) {
    if (manifest.orderBindingCommitment !== expectedOrderBindingCommitment) {
      return mismatch("supplement_order_binding_mismatch");
    }
  } else if (manifest.orderBindingCommitment !== undefined) {
    return mismatch("supplement_order_binding_mismatch");
  }

  const tuples: [string, string, string][] = [];
  const seen = new Set<string>();
  for (const entry of manifest.files) {
    if (
      typeof entry.relativePath !== "string" ||
      !SAFE_REL_PATH_RE.test(entry.relativePath) ||
      entry.relativePath === XR30_MASTER_SUPPLEMENT_MANIFEST_PATH ||
      seen.has(entry.relativePath) ||
      (entry.mode !== "0600" && entry.mode !== "0700") ||
      typeof entry.sha256 !== "string" ||
      !HEX_64_RE.test(entry.sha256)
    ) {
      return mismatch("supplement_file_entry_invalid");
    }
    seen.add(entry.relativePath);
    let content: string | null;
    try {
      content = readOwnedRegularFile(join(root, entry.relativePath));
    } catch {
      return mismatch(`supplement_file_untrusted:${entry.relativePath}`);
    }
    if (content === null || sha256Hex(content) !== entry.sha256) {
      return mismatch(`supplement_file_digest_mismatch:${entry.relativePath}`);
    }
    tuples.push([entry.relativePath, entry.mode, entry.sha256]);
  }

  const recomputed = sha256Hex(
    JSON.stringify({
      kind: XR30_MASTER_SUPPLEMENT_KIND,
      masterSha256: manifest.masterProvenance.masterSha256,
      manifestId: manifest.masterProvenance.manifestId,
      reviewRef: manifest.masterProvenance.reviewRef,
      blueprintRevision: manifest.masterProvenance.blueprintRevision,
      ...(typeof manifest.orderBindingCommitment === "string"
        ? { orderBindingCommitment: manifest.orderBindingCommitment }
        : {}),
      files: tuples,
    }),
  );
  if (recomputed !== manifest.supplementBundleSha256) {
    return mismatch("supplement_bundle_digest_mismatch");
  }

  return Object.freeze({
    status: "staged_readback_verified",
    stagedOnly: true,
    activated: false,
    masterSha256: expectedMasterSha256,
    ...(typeof manifest.orderBindingCommitment === "string"
      ? { orderBindingCommitment: manifest.orderBindingCommitment }
      : {}),
    supplementBundleSha256: manifest.supplementBundleSha256,
    fileCount: manifest.files.length + 1,
    materializedAt: manifest.materializedAt,
  });
}

/**
 * Uninstalls/rolls back ONLY manifest-owned files inside a private master prep directory.
 * Verifies exact manifest ownership, optional order binding commitment, and every owned file's SHA256
 * BEFORE deleting anything; refuses rollback if ownership is unproven and NEVER touches foreign/pre-existing files.
 */
export function rollbackXr30MasterSupplementStage(
  masterPrepRoot: string,
  expectedMasterSha256: string,
  expectedOrderBindingCommitment?: string,
): Xr30MasterSupplementRollbackResult {
  if (
    expectedOrderBindingCommitment !== undefined &&
    (typeof expectedOrderBindingCommitment !== "string" || !HEX_64_RE.test(expectedOrderBindingCommitment))
  ) {
    reject("router_supplement_order_binding_invalid", 400);
  }
  const root = assertPrivateMasterPrepRoot(masterPrepRoot);
  const manifestPath = join(root, XR30_MASTER_SUPPLEMENT_MANIFEST_PATH);
  const raw = readOwnedRegularFile(manifestPath);
  if (raw === null) {
    return {
      status: "noop_not_staged",
      removedFileCount: 0,
      preservedForeignFiles: true,
      masterPrepRoot: root,
    };
  }

  const readback = readXr30MasterSupplementReadback(root, expectedMasterSha256, expectedOrderBindingCommitment);
  if (!readback || readback.status !== "staged_readback_verified") {
    reject("router_supplement_rollback_ownership_unproven", 409);
  }

  const manifest = JSON.parse(raw) as {
    readonly files: readonly { readonly relativePath: string }[];
  };
  const dirsToPrune = new Set<string>();
  let removed = 0;

  for (const entry of manifest.files) {
    const full = join(root, entry.relativePath);
    unlinkSync(full);
    removed += 1;
    dirsToPrune.add(dirname(entry.relativePath));
  }
  unlinkSync(manifestPath);
  removed += 1;
  dirsToPrune.add(dirname(XR30_MASTER_SUPPLEMENT_MANIFEST_PATH));

  // Prune only empty owned subdirectories deepest-first; leave any directory containing foreign files intact.
  const sortedDirs = [...dirsToPrune].sort((a, b) => b.length - a.length);
  for (const relDir of sortedDirs) {
    if (!relDir.startsWith("master-supplement")) continue;
    const fullDir = join(root, relDir);
    try {
      if (readdirSync(fullDir).length === 0) {
        rmdirSync(fullDir);
      }
    } catch {}
  }

  return {
    status: "rolled_back_owned_only",
    removedFileCount: removed,
    preservedForeignFiles: true,
    masterPrepRoot: root,
  };
}
