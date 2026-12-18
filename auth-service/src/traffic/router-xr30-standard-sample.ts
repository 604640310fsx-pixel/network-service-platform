import { createHash, randomBytes } from "node:crypto";
import {
  closeSync,
  constants,
  existsSync,
  fchmodSync,
  fstatSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmdirSync,
  rmSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { dirname, isAbsolute, join, posix } from "node:path";
import {
  readXr30StagedBundleFilesForDelivery,
  readXr30StagedOrderReadback,
  resolveOrderStageSubdirName,
  XR30_ALLOWED_STAGED_RELATIVE_PATHS,
  XR30_STAGE_MANIFEST_PATH,
  XR30_STANDARD_SAMPLE_WG_LAYOUT,
  type TrustedXr30RuntimeMasterProvider,
  type Xr30MaterializedConfigFile,
} from "./router-runtime-master.js";
import {
  composeXr30MasterSupplement,
  readXr30MasterSupplementReadback,
  rollbackXr30MasterSupplementStage,
  stageXr30MasterSupplement,
  XR30_MASTER_SUPPLEMENT_KIND,
  XR30_MASTER_SUPPLEMENT_MANIFEST_PATH,
  type Xr30MasterSupplementFile,
  type Xr30MasterSupplementReadback,
  type Xr30MasterSupplementStageResult,
  type Xr30SupplementWorkerConfigInput,
} from "./router-xr30-master-supplement.js";
import {
  buildXr30SupplementInputFromDerivedOrder,
  computeXr30SupplementOrderBindingCommitment,
  deriveFactsFromVerifiedSevenFileOrder,
  type Xr30MasterSupplementCliOrderScope,
} from "./xr30-master-supplement-cli.js";
import { TrafficControlDomainError } from "./traffic-service.js";

export const XR30_STANDARD_SUPPLEMENT_BUNDLE_KIND = "xr30_standard_supplement_bundle_v1" as const;
export const XR30_STANDARD_STATE_DIR = ".nsp-standard-state" as const;
const LOCK_FILENAME = ".lock";
const ACTIVE_GEN_FILENAME = "active-generation.json";
const PREV_GEN_FILENAME = "previous-generation.json";
const BOOT_MANIFEST_FILENAME = "boot-manifest.json";
const TXN_JOURNAL_FILENAME = ".txn-journal.json";
const PREV_BACKUP_DIR = ".prev-backup";

/**
 * Hard-protected existing management, Tailscale, LuCI, firewall, and wholesale UCI paths
 * already validated on the spare XR30. The standard sample pipeline MUST NEVER install,
 * touch, replace, stop, restart, or widen any of these paths.
 */
export const XR30_PROTECTED_MANAGEMENT_AND_TAILSCALE_PATHS = Object.freeze([
  "/etc/tailscale",
  "/etc/tailscale/tailscaled.state",
  "/etc/init.d/tailscale",
  "/etc/config/tailscale",
  "/usr/share/nftables.d/chain-pre/input/01-ts-xr30.nft",
  "/usr/share/nftables.d/chain-pre/forward/01-ts-xr30.nft",
  "/etc/nginx",
  "/etc/uwsgi",
  "/etc/init.d/nginx",
  "/etc/init.d/uwsgi",
  "/etc/init.d/dropbear",
  "/etc/dropbear",
  "/etc/config/network",
  "/etc/config/wireless",
  "/etc/config/dhcp",
  "/etc/config/firewall",
  "/etc/config/passwall2",
] as const);

const CORE_TARGET_MAP: Readonly<Record<string, string>> = Object.freeze({
  "xray-live/live-tunnel.json": "/etc/xray-live/live-tunnel.json",
  "init.d/sing-box-live": "/etc/init.d/sing-box-live",
  "bin/wg-roam-ctl.sh": "/usr/local/bin/wg-roam-ctl.sh",
  "bin/wg-roam.sh": "/usr/local/bin/wg-roam.sh",
  "init.d/wg-roam": "/etc/init.d/wg-roam",
  "wireguard/peers-public.json": "/etc/nsp-master/wireguard-peers-public.json",
});

const FORBIDDEN_SYSTEM_ROOTS = Object.freeze([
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

const HEX_64_RE = /^[a-f0-9]{64}$/;
const UUID_RE = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
const SAFE_TARGET_POSIX_RE = /^\/(?:etc|usr)\/[a-zA-Z0-9._/-]{1,140}$/;

function sha256Hex(value: string | Buffer): string {
  return createHash("sha256").update(value).digest("hex");
}

function reject(code: string, status: 400 | 409 = 409): never {
  throw new TrafficControlDomainError(status, code);
}

/**
 * Refuses any intended target path that touches, overlaps, or nests under protected
 * Tailscale/LuCI/nftables/management/wholesale-UCI paths.
 */
export function assertNotProtectedXr30ManagementPath(intendedTargetPath: string): string {
  if (!SAFE_TARGET_POSIX_RE.test(intendedTargetPath) || intendedTargetPath.includes("..") || intendedTargetPath.includes("//")) {
    reject("router_standard_target_path_invalid", 400);
  }
  const norm = posix.normalize(intendedTargetPath);
  if (norm !== intendedTargetPath) reject("router_standard_target_path_invalid", 400);
  for (const protectedPath of XR30_PROTECTED_MANAGEMENT_AND_TAILSCALE_PATHS) {
    if (norm === protectedPath || norm.startsWith(`${protectedPath}/`) || protectedPath.startsWith(`${norm}/`)) {
      reject("router_standard_protected_path_forbidden", 409);
    }
  }
  return norm;
}

export interface Xr30StandardSupplementStageOutcome {
  readonly status: Xr30MasterSupplementStageResult["status"];
  readonly orderBindingCommitment: string;
  readonly supplementStageDir: string;
  readonly readback: Xr30MasterSupplementReadback;
  readonly sections: readonly {
    readonly section: string;
    readonly status: string;
    readonly stagedFileCount: number;
  }[];
}

export interface Xr30StandardSupplementDeliveryFile {
  readonly section: Xr30MasterSupplementFile["section"];
  readonly relativePath: string;
  readonly intendedTargetPath: string;
  readonly mode: "0600" | "0700";
  readonly syntax: "json" | "sh" | "conf";
  readonly content: string;
  readonly sha256: string;
}

export interface Xr30TenantFeatureAuthorizations {
  readonly wlanEnable: boolean;
  readonly alert: boolean;
  readonly passwall2GlobalSelection: boolean;
  readonly recorder: boolean;
}

export interface Xr30LocalFeatureLandingEvidence {
  readonly wlanPskValidated: boolean;
  readonly wlanAuthFileSha256: string | null;
  readonly alertWebhookValidated: boolean;
  readonly alertAuthFileSha256: string | null;
  readonly passwall2AuthFileSha256: string | null;
  readonly recorderAuthFileSha256: string | null;
}

export interface Xr30StandardSupplementDeliveryBundle {
  readonly kind: typeof XR30_STANDARD_SUPPLEMENT_BUNDLE_KIND;
  readonly schemaVersion: 1;
  readonly deliveryId: string;
  readonly deviceId: string;
  readonly generation: number;
  readonly configurationVersion: string;
  readonly masterSha256: string;
  readonly stageBundleSha256: string;
  readonly supplementBundleSha256: string;
  readonly orderBindingCommitment: string;
  readonly deliveryNonce: string;
  readonly expiresAt: string;
  readonly stagedOnly: true;
  readonly activated: false;
  readonly devicePrivateKeysIncluded: false;
  readonly independentSixRequiredForActivation: true;
  readonly protectedPaths: readonly string[];
  readonly tenantFeatureAuthorizations?: Xr30TenantFeatureAuthorizations;
  readonly files: readonly Xr30StandardSupplementDeliveryFile[];
}

function ensureOwnedDir(root: string, relDir: string): string {
  if (!relDir || relDir === ".") return root;
  let cur = root;
  for (const part of relDir.split("/").filter(Boolean)) {
    if (part === "." || part === ".." || part.includes("\\") || /[;&|`$<>'"]/.test(part)) {
      reject("router_standard_path_invalid", 400);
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
      reject("router_standard_foreign_or_symlink_collision", 409);
    }
  }
  return cur;
}

function assertPrivateTargetRoot(targetRoot: string): string {
  if (!isAbsolute(targetRoot) || targetRoot.includes("..")) {
    reject("router_standard_target_root_untrusted", 400);
  }
  const norm = posix.normalize(targetRoot);
  for (const forbidden of FORBIDDEN_SYSTEM_ROOTS) {
    if (norm === forbidden || norm.startsWith(`${forbidden}/`)) {
      reject("router_standard_active_system_root_forbidden", 400);
    }
  }
  const st = lstatSync(targetRoot);
  if (
    !st.isDirectory() ||
    st.isSymbolicLink() ||
    (st.mode & 0o077) !== 0 ||
    (typeof process.getuid === "function" && st.uid !== process.getuid())
  ) {
    reject("router_standard_target_root_untrusted", 400);
  }
  const real = realpathSync(targetRoot);
  if (real !== targetRoot) reject("router_standard_target_root_untrusted", 400);
  return real;
}

function readRegularOwnedFile(fullPath: string): string | null {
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
    reject("router_standard_foreign_or_symlink_collision", 409);
  }
  const fd = openSync(fullPath, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    return readFileSync(fd, "utf8");
  } finally {
    closeSync(fd);
  }
}

function writeFsyncedFile(targetPath: string, content: string, modeOctal: number): void {
  const dir = dirname(targetPath);
  const tmpPath = join(dir, `.nsp-std.${randomBytes(8).toString("hex")}.tmp`);
  let created = false;
  try {
    const fd = openSync(tmpPath, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, modeOctal);
    created = true;
    try {
      const st = fstatSync(fd);
      if (!st.isFile()) reject("router_standard_foreign_or_symlink_collision", 409);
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
    renameSync(tmpPath, targetPath);
    created = false;
  } finally {
    if (created) {
      try {
        unlinkSync(tmpPath);
      } catch {}
    }
  }
}

function resolveStandardSupplementDir(
  provider: TrustedXr30RuntimeMasterProvider,
  scope: { readonly accountId: number; readonly generation: number; readonly configurationVersion: string },
): string {
  const sp = provider.standardProfile;
  if (!sp?.enabled) reject("router_standard_profile_disabled", 409);
  const baseRoot = assertPrivateTargetRoot(sp.supplementStagingRoot);
  // Distinct non-`order-` directory prefix so assertPrivateMasterPrepRoot allows it cleanly.
  const subName = `std-${resolveOrderStageSubdirName(scope)}`;
  return join(baseRoot, subName);
}

/**
 * Stages the order-bound standard supplement for an independently verified 7-file order
 * into the provider's isolated `supplementStagingRoot` without modifying any 7-file artifact.
 */
export function stageXr30StandardSupplementForVerifiedOrder(
  provider: TrustedXr30RuntimeMasterProvider,
  orderScope: Xr30MasterSupplementCliOrderScope,
  now: Date = new Date(),
  options?: {
    readonly workerConfig?: Xr30SupplementWorkerConfigInput;
    readonly replaceOwnedIfBindingMatches?: boolean;
  },
): Xr30StandardSupplementStageOutcome {
  const sp = provider.standardProfile;
  if (!sp?.enabled) reject("router_standard_profile_disabled", 409);
  if (
    provider.master.layout.wgPrimaryInterface !== XR30_STANDARD_SAMPLE_WG_LAYOUT.wgPrimaryInterface ||
    provider.master.layout.wgProbeInterface !== XR30_STANDARD_SAMPLE_WG_LAYOUT.wgProbeInterface ||
    provider.master.layout.wgStandbyInterface !== XR30_STANDARD_SAMPLE_WG_LAYOUT.wgStandbyInterface
  ) {
    reject("router_master_standard_wg_layout_mismatch", 409);
  }

  const beforeOrderRb = readXr30StagedOrderReadback(provider, orderScope);
  if (
    !beforeOrderRb ||
    beforeOrderRb.status !== "staged_readback_verified" ||
    beforeOrderRb.fileCount !== 7 ||
    beforeOrderRb.stageBundleSha256 !== orderScope.expectedStageBundleSha256
  ) {
    reject("router_staged_bundle_unverified", 409);
  }
  const verifiedOrder = readXr30StagedBundleFilesForDelivery(provider, orderScope);
  if (verifiedOrder.files.length !== 7) reject("router_staged_bundle_unverified", 409);
  const ctlFile = verifiedOrder.files.find((f) => f.relativePath === "bin/wg-roam-ctl.sh");
  const wdFile = verifiedOrder.files.find((f) => f.relativePath === "bin/wg-roam.sh");
  if (
    !ctlFile ||
    !wdFile ||
    /\bwg2\b/.test(ctlFile.content) ||
    /\bwg2\b/.test(wdFile.content) ||
    !ctlFile.content.includes("wg set wg0 ") ||
    !ctlFile.content.includes("wg set wg_probe ") ||
    !ctlFile.content.includes("wg set wg1 ") ||
    !wdFile.content.includes("ping -I wg_probe") ||
    !wdFile.content.includes("ping -I wg0") ||
    !wdFile.content.includes("ping -I wg1")
  ) {
    reject("router_master_standard_wg_layout_mismatch", 409);
  }
  const beforeDigests = new Map(verifiedOrder.files.map((f) => [f.relativePath, sha256Hex(f.content)]));

  const orderBindingCommitment = computeXr30SupplementOrderBindingCommitment(orderScope);
  const derived = deriveFactsFromVerifiedSevenFileOrder(verifiedOrder.files);
  const suppInput = buildXr30SupplementInputFromDerivedOrder({
    derived,
    deviceLayout: sp.deviceLayout,
    ntpPrimaryHost: provider.master.layout.ntpPrimaryHost,
    wanHealthProbeHost: provider.master.layout.wanHealthProbeHost,
    orderBindingCommitment,
    ...(options?.workerConfig !== undefined ? { workerConfig: options.workerConfig } : {}),
  });

  const composed = composeXr30MasterSupplement(provider.master, suppInput, now);
  for (const file of composed.files) {
    assertNotProtectedXr30ManagementPath(file.intendedTargetPath);
  }

  const baseRoot = assertPrivateTargetRoot(sp.supplementStagingRoot);
  const subName = `std-${resolveOrderStageSubdirName(orderScope)}`;
  const suppDir = ensureOwnedDir(baseRoot, subName);
  if (options?.replaceOwnedIfBindingMatches === true) {
    const existingRb = readXr30MasterSupplementReadback(suppDir, provider.master.masterSha256, orderBindingCommitment);
    if (
      existingRb &&
      existingRb.status === "staged_readback_verified" &&
      existingRb.supplementBundleSha256 !== composed.supplementBundleSha256
    ) {
      rollbackXr30MasterSupplementStage(suppDir, provider.master.masterSha256, orderBindingCommitment);
    }
  }
  const staged = stageXr30MasterSupplement(composed, { masterPrepRoot: suppDir });
  const readback = readXr30MasterSupplementReadback(suppDir, provider.master.masterSha256, orderBindingCommitment);
  if (
    !readback ||
    readback.status !== "staged_readback_verified" ||
    readback.supplementBundleSha256 !== composed.supplementBundleSha256 ||
    readback.orderBindingCommitment !== orderBindingCommitment
  ) {
    reject("router_supplement_readback_unproven", 409);
  }

  // Re-verify all 7 original order files stayed byte-for-byte intact.
  const afterOrder = readXr30StagedBundleFilesForDelivery(provider, orderScope);
  if (
    afterOrder.files.length !== 7 ||
    afterOrder.readback.stageBundleSha256 !== orderScope.expectedStageBundleSha256 ||
    afterOrder.files.some((f) => beforeDigests.get(f.relativePath) !== sha256Hex(f.content))
  ) {
    reject("router_standard_order_integrity_violated", 409);
  }

  return Object.freeze({
    status: staged.status,
    orderBindingCommitment,
    supplementStageDir: suppDir,
    readback,
    sections: Object.freeze(
      composed.plan.sections.map((s) =>
        Object.freeze({
          section: s.section,
          status: s.status,
          stagedFileCount: s.stagedRelativePaths.length,
        }),
      ),
    ),
  });
}

/**
 * Re-reads and re-verifies the order-bound standard supplement from disk for targeted
 * delivery to the exact paired device over the authenticated device channel.
 */
export function readXr30StandardSupplementFilesForDelivery(
  provider: TrustedXr30RuntimeMasterProvider,
  expected: Xr30MasterSupplementCliOrderScope & { readonly expectedSupplementBundleSha256: string },
): {
  readonly readback: Xr30MasterSupplementReadback;
  readonly orderBindingCommitment: string;
  readonly files: readonly Xr30StandardSupplementDeliveryFile[];
} {
  if (!provider.standardProfile?.enabled) reject("router_standard_profile_disabled", 409);
  // Confirm the paired 7-file order itself still verifies intact.
  readXr30StagedBundleFilesForDelivery(provider, expected);

  const orderBindingCommitment = computeXr30SupplementOrderBindingCommitment(expected);
  const suppDir = resolveStandardSupplementDir(provider, expected);
  const readback = readXr30MasterSupplementReadback(suppDir, provider.master.masterSha256, orderBindingCommitment);
  if (
    !readback ||
    readback.status !== "staged_readback_verified" ||
    readback.supplementBundleSha256 !== expected.expectedSupplementBundleSha256 ||
    readback.orderBindingCommitment !== orderBindingCommitment
  ) {
    reject("router_standard_supplement_unverified", 409);
  }

  const manifestRaw = readRegularOwnedFile(join(suppDir, XR30_MASTER_SUPPLEMENT_MANIFEST_PATH));
  if (manifestRaw === null) reject("router_standard_supplement_unverified", 409);
  const manifest = JSON.parse(manifestRaw) as {
    readonly kind?: unknown;
    readonly files?: readonly {
      readonly section: Xr30MasterSupplementFile["section"];
      readonly relativePath: string;
      readonly intendedTargetPath: string;
      readonly mode: "0600" | "0700";
      readonly sha256: string;
    }[];
  };
  if (manifest.kind !== XR30_MASTER_SUPPLEMENT_KIND || !Array.isArray(manifest.files)) {
    reject("router_standard_supplement_unverified", 409);
  }

  const files: Xr30StandardSupplementDeliveryFile[] = [];
  for (const entry of manifest.files) {
    const safeTarget = assertNotProtectedXr30ManagementPath(entry.intendedTargetPath);
    const content = readRegularOwnedFile(join(suppDir, entry.relativePath));
    if (content === null || sha256Hex(content) !== entry.sha256) {
      reject("router_standard_supplement_unverified", 409);
    }
    const syntax: "json" | "sh" | "conf" = entry.relativePath.endsWith(".json")
      ? "json"
      : entry.relativePath.endsWith(".conf")
        ? "conf"
        : "sh";
    files.push(
      Object.freeze({
        section: entry.section,
        relativePath: entry.relativePath,
        intendedTargetPath: safeTarget,
        mode: entry.mode,
        syntax,
        content,
        sha256: entry.sha256,
      }),
    );
  }

  const manifestTarget = assertNotProtectedXr30ManagementPath("/etc/nsp-master/supplement-manifest.json");
  files.push(
    Object.freeze({
      section: "5.10",
      relativePath: XR30_MASTER_SUPPLEMENT_MANIFEST_PATH,
      intendedTargetPath: manifestTarget,
      mode: "0600",
      syntax: "json",
      content: manifestRaw,
      sha256: sha256Hex(manifestRaw),
    }),
  );

  return Object.freeze({ readback, orderBindingCommitment, files: Object.freeze(files) });
}

// =============================================================================
// Fixed, Ownership-Aware, Rollback-Capable Standard Sample Executor & Recovery
// =============================================================================

export type Xr30FixedLocalCommandAction =
  | "reconcile_uci_51"
  | "reconcile_uci_52"
  | "reconcile_uci_58"
  | "ifup_owned_interface"
  | "ifdown_owned_interface"
  | "init_wg_roam_ctl"
  | "apply_cake_56"
  | "apply_oom_59"
  | "start_owned_service"
  | "stop_owned_service"
  | "enable_boot_owner"
  | "disable_boot_owner"
  | "enable_owned_service"
  | "restart_owned_service"
  | "verify_boot_restore"
  | "rollback_uci_51"
  | "rollback_uci_52"
  | "rollback_uci_58"
  | "rollback_cake_56"
  | "restore_oom_59"
  | "disable_owned_service";

export interface Xr30FixedLocalCommandCall {
  readonly action: Xr30FixedLocalCommandAction;
  readonly section: "5.1" | "5.2" | "5.3-5.5" | "5.6" | "5.7" | "5.8" | "5.9" | "5.10";
  readonly targetName: string;
  readonly orderBindingCommitment: string;
  readonly generation: number;
}

/**
 * Fixed local device command adapter — accepts ONLY fixed named enum actions,
 * never arbitrary shell commands or client-chosen scripts.
 */
export type Xr30StandardLocalCommandAdapter = (call: Xr30FixedLocalCommandCall) => void;

export interface Xr30LocalSecretsPresence {
  readonly wgKeysPresent: boolean;
  readonly wlanPskPresent: boolean;
  readonly alertWebhookPresent: boolean;
}

export interface Xr30StandardDurableStateRecord {
  readonly schemaVersion: 1;
  readonly deliveryId: string;
  readonly deviceId: string;
  readonly generation: number;
  readonly configurationVersion: string;
  readonly masterSha256: string;
  readonly stageBundleSha256: string;
  readonly supplementBundleSha256: string;
  readonly orderBindingCommitment: string;
  readonly bootAutonomousWithoutMac: boolean;
  readonly bootOwnerService?: string;
  readonly wlanAuthorized?: boolean;
  readonly alertAuthorized?: boolean;
  readonly passwall2Authorized?: boolean;
  readonly recorderAuthorized?: boolean;
  readonly localFeatureLandingEvidence?: Xr30LocalFeatureLandingEvidence;
  readonly ownedInterfaces?: readonly string[];
  readonly localSecretsPresence: Xr30LocalSecretsPresence;
  readonly enabledOwnedServices: readonly string[];
  readonly pendingLocalSecretFunctions: readonly string[];
  readonly ownedFiles: Readonly<Record<string, { readonly intendedTargetPath: string; readonly mode: "0600" | "0700"; readonly sha256: string }>>;
  readonly appliedAt: string;
}

export interface Xr30StandardSampleApplyResult {
  readonly status:
    | "applied_durable_ready_pending_independent_six"
    | "applied_pending_local_secrets"
    | "idempotent_verified"
    | "failed_reverted"
    | "apply_failed";
  readonly applied: boolean;
  readonly idempotent: boolean;
  readonly rolledBack: boolean;
  readonly rollbackVerified: boolean;
  readonly bootAutonomousWithoutMac: boolean;
  readonly protectedPathsUntouched: true;
  readonly tailscaleAndNftUntouched: true;
  readonly activated: false;
  readonly generation: number;
  readonly orderBindingCommitment: string;
  readonly stageBundleSha256: string;
  readonly supplementBundleSha256: string;
  readonly localSecretsPresence: Xr30LocalSecretsPresence;
  readonly localFeatureLandingEvidence?: Xr30LocalFeatureLandingEvidence;
  readonly pendingLocalSecretFunctions: readonly string[];
  readonly enabledOwnedServices: readonly string[];
  readonly supplementFileDigests: Readonly<Record<string, string>>;
  readonly failureCode?: string;
}

export interface Xr30BootRecoveryResult {
  readonly ok: boolean;
  readonly bootAutonomousWithoutMac: true;
  readonly rebootVerifiedByField: false;
  readonly generation: number | null;
  readonly orderBindingCommitment: string | null;
  readonly restoredServices: readonly string[];
  readonly restoredInterfaces: readonly string[];
  readonly pendingLocalSecretFunctions: readonly string[];
  readonly protectedPathsUntouched: true;
  readonly failureCode?: string;
}

export interface Xr30StandardSampleRollbackResult {
  readonly status: "rolled_back_to_previous_generation" | "rolled_back_clean_owned_only" | "noop_not_applied";
  readonly restoredGeneration: number | null;
  readonly removedFileCount: number;
  readonly protectedPathsUntouched: true;
  readonly preservedForeignFiles: true;
}

function targetRelFromPosix(intendedTargetPath: string): string {
  const safe = assertNotProtectedXr30ManagementPath(intendedTargetPath);
  return safe.replace(/^\/+/, "");
}

function checkPrivate0600SecretExists(fullPath: string): boolean {
  let st: ReturnType<typeof lstatSync>;
  try {
    st = lstatSync(fullPath);
  } catch {
    return false;
  }
  return (
    st.isFile() &&
    !st.isSymbolicLink() &&
    st.nlink === 1 &&
    (st.mode & 0o777) === 0o600 &&
    st.size > 0 &&
    (typeof process.getuid !== "function" || st.uid === process.getuid())
  );
}

function validateWlanPsk0600Content(fullPath: string): boolean {
  if (!checkPrivate0600SecretExists(fullPath)) return false;
  const raw = readRegularOwnedFile(fullPath);
  if (raw === null) return false;
  let livePsk = "";
  let dailyPsk = "";
  for (const line of raw.split(/\r?\n/)) {
    if (line.startsWith("LIVE_PSK=")) livePsk = line.slice("LIVE_PSK=".length).trim();
    else if (line.startsWith("DAILY_PSK=")) dailyPsk = line.slice("DAILY_PSK=".length).trim();
  }
  return livePsk.length >= 8 && dailyPsk.length >= 8 && !/\s/.test(livePsk) && !/\s/.test(dailyPsk);
}

function validateAlertWebhook0600Content(fullPath: string): boolean {
  if (!checkPrivate0600SecretExists(fullPath)) return false;
  const raw = readRegularOwnedFile(fullPath);
  if (raw === null) return false;
  const firstLine = (raw.split(/\r?\n/)[0] ?? "").trim();
  return (
    firstLine.length > 0 &&
    !/\s/.test(firstLine) &&
    (firstLine.startsWith("https://") || /^http:\/\/127\.0\.0\.1:[1-9]\d{3,4}(\/|$)/.test(firstLine))
  );
}

function inspectLocalSecretsPresence(
  targetRoot: string,
  secretRefs?: {
    readonly wg0KeyFile?: string;
    readonly wgProbeKeyFile?: string;
    readonly wg1KeyFile?: string;
    readonly wlanPskFile?: string;
    readonly alertWebhookFile?: string;
  },
): Xr30LocalSecretsPresence {
  const mapInRoot = (posixPath: string) => join(targetRoot, posixPath.replace(/^\/+/, ""));
  const wg0Ok = checkPrivate0600SecretExists(mapInRoot(secretRefs?.wg0KeyFile ?? "/etc/nsp-secrets/wg0.key"));
  const wgProbeOk = checkPrivate0600SecretExists(mapInRoot(secretRefs?.wgProbeKeyFile ?? "/etc/nsp-secrets/wg_probe.key"));
  const wg1Ok = checkPrivate0600SecretExists(mapInRoot(secretRefs?.wg1KeyFile ?? "/etc/nsp-secrets/wg1.key"));
  const wlanPskOk = checkPrivate0600SecretExists(mapInRoot(secretRefs?.wlanPskFile ?? "/etc/nsp-secrets/live-wlan-psk.env"));
  const alertOk = checkPrivate0600SecretExists(mapInRoot(secretRefs?.alertWebhookFile ?? "/etc/nsp-secrets/wg-roam-alert.webhook"));
  return Object.freeze({
    wgKeysPresent: wg0Ok && wgProbeOk && wg1Ok,
    wlanPskPresent: wlanPskOk,
    alertWebhookPresent: alertOk,
  });
}

function snapshotProtectedSentinels(targetRoot: string): ReadonlyMap<string, string | null> {
  const map = new Map<string, string | null>();
  for (const p of XR30_PROTECTED_MANAGEMENT_AND_TAILSCALE_PATHS) {
    const full = join(targetRoot, p.replace(/^\/+/, ""));
    try {
      const st = lstatSync(full);
      if (st.isFile() && !st.isSymbolicLink()) {
        map.set(p, sha256Hex(readFileSync(full)));
      } else {
        map.set(p, null);
      }
    } catch {
      map.set(p, null);
    }
  }
  return map;
}

function assertProtectedSentinelsUnchanged(targetRoot: string, before: ReadonlyMap<string, string | null>): void {
  const after = snapshotProtectedSentinels(targetRoot);
  for (const [p, beforeDigest] of before) {
    if (after.get(p) !== beforeDigest) {
      reject("router_standard_protected_path_mutated", 409);
    }
  }
}

function buildOwnedTargetMap(
  coreFiles: readonly Xr30MaterializedConfigFile[],
  supplementFiles: readonly Xr30StandardSupplementDeliveryFile[],
): readonly {
  readonly bundleKind: "core" | "supplement";
  readonly relativePath: string;
  readonly intendedTargetPath: string;
  readonly mode: "0600" | "0700";
  readonly content: string;
  readonly sha256: string;
}[] {
  const result: {
    readonly bundleKind: "core" | "supplement";
    readonly relativePath: string;
    readonly intendedTargetPath: string;
    readonly mode: "0600" | "0700";
    readonly content: string;
    readonly sha256: string;
  }[] = [];
  const seenTargets = new Set<string>();

  for (const cf of coreFiles) {
    if (cf.relativePath === XR30_STAGE_MANIFEST_PATH) continue;
    const mapped = CORE_TARGET_MAP[cf.relativePath];
    if (!mapped) reject("router_standard_core_path_disallowed", 400);
    const safeTarget = assertNotProtectedXr30ManagementPath(mapped);
    if (sha256Hex(cf.content) !== cf.sha256 || seenTargets.has(safeTarget)) {
      reject("router_standard_bundle_integrity_failed", 400);
    }
    seenTargets.add(safeTarget);
    result.push({
      bundleKind: "core",
      relativePath: cf.relativePath,
      intendedTargetPath: safeTarget,
      mode: cf.mode,
      content: cf.content,
      sha256: cf.sha256,
    });
  }
  for (const sf of supplementFiles) {
    const safeTarget = assertNotProtectedXr30ManagementPath(sf.intendedTargetPath);
    if (sha256Hex(sf.content) !== sf.sha256 || seenTargets.has(safeTarget)) {
      reject("router_standard_bundle_integrity_failed", 400);
    }
    seenTargets.add(safeTarget);
    result.push({
      bundleKind: "supplement",
      relativePath: sf.relativePath,
      intendedTargetPath: safeTarget,
      mode: sf.mode,
      content: sf.content,
      sha256: sf.sha256,
    });
  }
  return Object.freeze(result);
}

function restorePreviousGenerationFromBackup(
  root: string,
  stateDir: string,
  newlyWrittenTargets: readonly string[],
): { readonly ok: boolean; readonly restored: Xr30StandardDurableStateRecord | null } {
  const backupDir = join(stateDir, PREV_BACKUP_DIR);
  const prevRaw = readRegularOwnedFile(join(stateDir, PREV_GEN_FILENAME));
  if (prevRaw !== null) {
    const prev = JSON.parse(prevRaw) as Xr30StandardDurableStateRecord;
    const prevTargets = new Set(Object.values(prev.ownedFiles).map((e) => e.intendedTargetPath));
    // Restore every previous owned file from backup.
    for (const [relKey, meta] of Object.entries(prev.ownedFiles)) {
      const targetRel = targetRelFromPosix(meta.intendedTargetPath);
      const backupContent = readRegularOwnedFile(join(backupDir, targetRel));
      if (backupContent === null || sha256Hex(backupContent) !== meta.sha256) {
        return { ok: false, restored: null };
      }
      const destFull = join(root, targetRel);
      ensureOwnedDir(root, dirname(targetRel));
      writeFsyncedFile(destFull, backupContent, meta.mode === "0700" ? 0o700 : 0o600);
      if (sha256Hex(readRegularOwnedFile(destFull) ?? "") !== meta.sha256) {
        return { ok: false, restored: null };
      }
      void relKey;
    }
    // Remove only newly written files that did NOT belong to previous generation.
    for (const targetPosix of newlyWrittenTargets) {
      if (prevTargets.has(targetPosix)) continue;
      const full = join(root, targetRelFromPosix(targetPosix));
      try {
        const st = lstatSync(full);
        if (st.isFile() && !st.isSymbolicLink()) unlinkSync(full);
      } catch {}
    }
    writeFsyncedFile(join(stateDir, ACTIVE_GEN_FILENAME), prevRaw, 0o600);
    // Consume the restored previous-generation snapshot so a subsequent clean rollback
    // does not self-loop onto the already-restored generation.
    try {
      unlinkSync(join(stateDir, PREV_GEN_FILENAME));
    } catch {}
    rmSync(backupDir, { recursive: true, force: true });
    return { ok: true, restored: prev };
  }

  // No prior generation: cleanly remove only newly written owned files.
  for (const targetPosix of newlyWrittenTargets) {
    const full = join(root, targetRelFromPosix(targetPosix));
    try {
      const st = lstatSync(full);
      if (st.isFile() && !st.isSymbolicLink()) unlinkSync(full);
    } catch {}
  }
  try {
    unlinkSync(join(stateDir, ACTIVE_GEN_FILENAME));
  } catch {}
  try {
    unlinkSync(join(stateDir, BOOT_MANIFEST_FILENAME));
  } catch {}
  return { ok: true, restored: null };
}

/**
 * Ownership-aware, rollback-capable standard persistent sample applicator on an isolated target root.
 * - Verifies BOTH the 7-file core bundle and the order-bound standard supplement bundle.
 * - Never touches protected Tailscale/LuCI/nftables/management/wholesale-UCI paths.
 * - Refuses foreign/non-owned file collisions byte-for-byte unchanged.
 * - Keeps previous valid generation backed up for atomic rollback on failure or crash recovery.
 * - Leaves functions whose device-local 0600 secrets are absent explicitly pending/disabled.
 * - Produces a local-only boot-manifest.json with zero Mac or short-lived token dependency for boot.
 */
export function applyXr30StandardSampleToTargetRoot(input: {
  readonly targetRoot: string;
  readonly coreBundle: {
    readonly deliveryId: string;
    readonly deviceId: string;
    readonly generation: number;
    readonly configurationVersion: string;
    readonly masterSha256: string;
    readonly stageBundleSha256: string;
    readonly files: readonly Xr30MaterializedConfigFile[];
  };
  readonly supplementBundle: Xr30StandardSupplementDeliveryBundle;
  readonly localCommandAdapter?: Xr30StandardLocalCommandAdapter;
  readonly localSecretRefs?: {
    readonly wg0KeyFile?: string;
    readonly wgProbeKeyFile?: string;
    readonly wg1KeyFile?: string;
    readonly wlanPskFile?: string;
    readonly alertWebhookFile?: string;
  };
  /** Explicit persisted opt-in to enable dual 5G WLAN SSIDs (default false; requires valid 0600 live-wlan-psk.env). */
  readonly authorizeWlanEnable?: boolean;
  /** Explicit persisted opt-in for alert daemon (default false; requires local 0600 webhook too). */
  readonly authorizeAlert?: boolean;
  /** Explicit persisted opt-in for PassWall2 global daily shunt selection (default false). */
  readonly authorizePasswall2GlobalSelection?: boolean;
  /** Explicit persisted opt-in for local recorder daemon (default false). */
  readonly authorizeRecorder?: boolean;
  /** Explicitly opt in to apply non-secret per-order authorizations carried in the verified order-bound bundle. */
  readonly useOrderBoundAuthorizations?: boolean;
  /** Controlled offline test fault injection ONLY (never accepts arbitrary commands). */
  readonly injectFault?: "after_file_publish" | "during_command_apply";
  readonly now?: Date;
}): Xr30StandardSampleApplyResult {
  const { coreBundle, supplementBundle } = input;
  if (
    supplementBundle.kind !== XR30_STANDARD_SUPPLEMENT_BUNDLE_KIND ||
    supplementBundle.stagedOnly !== true ||
    supplementBundle.activated !== false ||
    supplementBundle.devicePrivateKeysIncluded !== false ||
    supplementBundle.independentSixRequiredForActivation !== true ||
    !UUID_RE.test(coreBundle.deliveryId) ||
    !UUID_RE.test(coreBundle.deviceId) ||
    !HEX_64_RE.test(coreBundle.configurationVersion) ||
    !HEX_64_RE.test(coreBundle.masterSha256) ||
    !HEX_64_RE.test(coreBundle.stageBundleSha256) ||
    !HEX_64_RE.test(supplementBundle.supplementBundleSha256) ||
    !HEX_64_RE.test(supplementBundle.orderBindingCommitment) ||
    coreBundle.deliveryId !== supplementBundle.deliveryId ||
    coreBundle.deviceId !== supplementBundle.deviceId ||
    coreBundle.generation !== supplementBundle.generation ||
    coreBundle.configurationVersion !== supplementBundle.configurationVersion ||
    coreBundle.masterSha256 !== supplementBundle.masterSha256 ||
    coreBundle.stageBundleSha256 !== supplementBundle.stageBundleSha256 ||
    coreBundle.files.length !== XR30_ALLOWED_STAGED_RELATIVE_PATHS.length
  ) {
    reject("router_standard_bundle_scope_mismatch", 409);
  }

  const root = assertPrivateTargetRoot(input.targetRoot);
  const protectedBefore = snapshotProtectedSentinels(root);
  const stateDir = ensureOwnedDir(root, XR30_STANDARD_STATE_DIR);

  const lockPath = join(stateDir, LOCK_FILENAME);
  let lockFd: number;
  try {
    lockFd = openSync(lockPath, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  } catch {
    reject("router_standard_namespace_lock_busy", 409);
  }
  try {
    fchmodSync(lockFd, 0o600);
    writeSync(lockFd, `${process.pid}\n`);
    fsyncSync(lockFd);
    closeSync(lockFd);

    // Crash recovery: if a prior apply crashed mid-txn, restore previous valid generation first.
    const journalPath = join(stateDir, TXN_JOURNAL_FILENAME);
    const interruptedRaw = readRegularOwnedFile(journalPath);
    if (interruptedRaw !== null) {
      let interruptedTargets: string[] = [];
      try {
        const parsed = JSON.parse(interruptedRaw) as { readonly targetPaths?: readonly string[] };
        if (Array.isArray(parsed.targetPaths)) interruptedTargets = [...parsed.targetPaths];
      } catch {}
      restorePreviousGenerationFromBackup(root, stateDir, interruptedTargets);
      try {
        unlinkSync(journalPath);
      } catch {}
    }

    const mappedFiles = buildOwnedTargetMap(coreBundle.files, supplementBundle.files);
    const localSecretsPresence = inspectLocalSecretsPresence(root, input.localSecretRefs);
    const mapSecretInRoot = (posixPath: string) => join(root, posixPath.replace(/^\/+/, ""));
    const wlanPskValidated = validateWlanPsk0600Content(
      mapSecretInRoot(input.localSecretRefs?.wlanPskFile ?? "/etc/nsp-secrets/live-wlan-psk.env"),
    );
    const alertWebhookValidated = validateAlertWebhook0600Content(
      mapSecretInRoot(input.localSecretRefs?.alertWebhookFile ?? "/etc/nsp-secrets/wg-roam-alert.webhook"),
    );
    const bundleAuthz = input.useOrderBoundAuthorizations === true ? supplementBundle.tenantFeatureAuthorizations : undefined;
    const reqWlanEnable = input.authorizeWlanEnable === true || bundleAuthz?.wlanEnable === true;
    const reqAlert = input.authorizeAlert === true || bundleAuthz?.alert === true;
    const reqPasswall2 = input.authorizePasswall2GlobalSelection === true || bundleAuthz?.passwall2GlobalSelection === true;
    const reqRecorder = input.authorizeRecorder === true || bundleAuthz?.recorder === true;

    const hasSection52 = supplementBundle.files.some((f) => f.section === "5.2");
    const hasSection58 = supplementBundle.files.some((f) => f.section === "5.8");
    const hasSection58SharedLanHelper = supplementBundle.files.some(
      (f) => f.relativePath === "master-supplement/5.8-passwall2/enable-passwall2-shared-lan.sh",
    );
    const wlanAuthorized = hasSection52 && reqWlanEnable && localSecretsPresence.wlanPskPresent && wlanPskValidated;
    const alertAuthorized = reqAlert && localSecretsPresence.alertWebhookPresent && alertWebhookValidated;
    const passwall2Authorized = hasSection58 && hasSection58SharedLanHelper && reqPasswall2;
    const recorderAuthorized = reqRecorder;
    const pendingLocalSecretFunctions: string[] = [];
    if (!localSecretsPresence.wgKeysPresent) pendingLocalSecretFunctions.push("5.1_wg_private_keys_and_live_boot");
    if (hasSection52 && !wlanAuthorized) {
      pendingLocalSecretFunctions.push(
        localSecretsPresence.wlanPskPresent ? "5.2_wlan_ssid_enable_pending" : "5.2_wlan_psk_ssids_disabled",
      );
    }
    if (!localSecretsPresence.alertWebhookPresent || !alertWebhookValidated) {
      pendingLocalSecretFunctions.push("5.7_alert_webhook_inert");
    }
    if (!reqAlert) pendingLocalSecretFunctions.push("5.7_alert_authorization_pending");
    if (hasSection58 && !passwall2Authorized) pendingLocalSecretFunctions.push("5.8_passwall2_global_selection_pending");
    if (!reqRecorder) pendingLocalSecretFunctions.push("5.10_recorder_authorization_pending");

    const supplementFileDigests: Record<string, string> = {};
    for (const sf of supplementBundle.files) {
      supplementFileDigests[sf.relativePath] = sf.sha256;
    }

    const activeRaw = readRegularOwnedFile(join(stateDir, ACTIVE_GEN_FILENAME));
    const activeGen = activeRaw !== null ? (JSON.parse(activeRaw) as Xr30StandardDurableStateRecord) : null;

    // Exact same-scope + same-secret-state + same-authorization-state idempotence check!
    if (
      activeGen !== null &&
      activeGen.orderBindingCommitment === supplementBundle.orderBindingCommitment &&
      activeGen.supplementBundleSha256 === supplementBundle.supplementBundleSha256 &&
      activeGen.stageBundleSha256 === coreBundle.stageBundleSha256 &&
      JSON.stringify(activeGen.localSecretsPresence) === JSON.stringify(localSecretsPresence) &&
      JSON.stringify(activeGen.pendingLocalSecretFunctions) === JSON.stringify(pendingLocalSecretFunctions)
    ) {
      const allDiskMatch = mappedFiles.every((f) => {
        const disk = readRegularOwnedFile(join(root, targetRelFromPosix(f.intendedTargetPath)));
        return disk !== null && sha256Hex(disk) === f.sha256;
      });
      if (allDiskMatch) {
        assertProtectedSentinelsUnchanged(root, protectedBefore);
        return Object.freeze({
          status: "idempotent_verified",
          applied: false,
          idempotent: true,
          rolledBack: false,
          rollbackVerified: false,
          bootAutonomousWithoutMac: activeGen.bootAutonomousWithoutMac,
          protectedPathsUntouched: true,
          tailscaleAndNftUntouched: true,
          activated: false,
          generation: coreBundle.generation,
          orderBindingCommitment: supplementBundle.orderBindingCommitment,
          stageBundleSha256: coreBundle.stageBundleSha256,
          supplementBundleSha256: supplementBundle.supplementBundleSha256,
          localSecretsPresence,
          pendingLocalSecretFunctions: Object.freeze(pendingLocalSecretFunctions),
          enabledOwnedServices: activeGen.enabledOwnedServices,
          supplementFileDigests: Object.freeze(supplementFileDigests),
        });
      }
    }

    // Foreign collision pre-check: any pre-existing file at an intended target path MUST belong
    // to activeGen with matching SHA256; otherwise refuse byte-for-byte unchanged!
    const activeOwnedByTarget = new Map<string, string>();
    if (activeGen) {
      for (const meta of Object.values(activeGen.ownedFiles)) {
        activeOwnedByTarget.set(meta.intendedTargetPath, meta.sha256);
      }
    }
    for (const f of mappedFiles) {
      const destFull = join(root, targetRelFromPosix(f.intendedTargetPath));
      const existing = readRegularOwnedFile(destFull);
      if (existing !== null) {
        const expectedPrevSha = activeOwnedByTarget.get(f.intendedTargetPath);
        if (!expectedPrevSha || sha256Hex(existing) !== expectedPrevSha) {
          reject("router_standard_foreign_file_collision", 409);
        }
      }
    }

    // Snapshot previous valid generation before mutating anything.
    const backupDir = join(stateDir, PREV_BACKUP_DIR);
    rmSync(backupDir, { recursive: true, force: true });
    mkdirSync(backupDir, { mode: 0o700 });
    if (activeGen !== null && activeRaw !== null) {
      for (const meta of Object.values(activeGen.ownedFiles)) {
        const targetRel = targetRelFromPosix(meta.intendedTargetPath);
        const existing = readRegularOwnedFile(join(root, targetRel));
        if (existing === null || sha256Hex(existing) !== meta.sha256) {
          reject("router_standard_previous_generation_corrupt", 409);
        }
        ensureOwnedDir(backupDir, dirname(targetRel));
        writeFsyncedFile(join(backupDir, targetRel), existing, meta.mode === "0700" ? 0o700 : 0o600);
      }
      writeFsyncedFile(join(stateDir, PREV_GEN_FILENAME), activeRaw, 0o600);
    }

    const newlyWrittenTargets = mappedFiles.map((f) => f.intendedTargetPath);
    writeFsyncedFile(
      journalPath,
      JSON.stringify({
        state: "applying",
        orderBindingCommitment: supplementBundle.orderBindingCommitment,
        targetPaths: newlyWrittenTargets,
      }),
      0o600,
    );

    const appliedCommands: Xr30FixedLocalCommandCall[] = [];
    const rollbackAndReturn = (failureCode: string): Xr30StandardSampleApplyResult => {
      // Reverse any fixed commands already invoked in this failed transaction.
      if (input.localCommandAdapter) {
        for (const cmd of [...appliedCommands].reverse()) {
          const undoMap: Partial<Record<Xr30FixedLocalCommandAction, Xr30FixedLocalCommandAction>> = {
            reconcile_uci_51: "rollback_uci_51",
            reconcile_uci_52: "rollback_uci_52",
            reconcile_uci_58: "rollback_uci_58",
            ifup_owned_interface: "ifdown_owned_interface",
            apply_cake_56: "rollback_cake_56",
            apply_oom_59: "restore_oom_59",
            start_owned_service: "stop_owned_service",
            enable_boot_owner: "disable_boot_owner",
            enable_owned_service: "disable_owned_service",
          };
          const undo = undoMap[cmd.action];
          if (undo) {
            try {
              input.localCommandAdapter({ ...cmd, action: undo });
            } catch {}
          }
        }
      }
      const restored = restorePreviousGenerationFromBackup(root, stateDir, newlyWrittenTargets);
      try {
        unlinkSync(journalPath);
      } catch {}
      assertProtectedSentinelsUnchanged(root, protectedBefore);
      return Object.freeze({
        status: restored.ok ? "failed_reverted" : "apply_failed",
        applied: false,
        idempotent: false,
        rolledBack: restored.ok,
        rollbackVerified: restored.ok,
        bootAutonomousWithoutMac: restored.restored?.bootAutonomousWithoutMac ?? false,
        protectedPathsUntouched: true,
        tailscaleAndNftUntouched: true,
        activated: false,
        generation: coreBundle.generation,
        orderBindingCommitment: supplementBundle.orderBindingCommitment,
        stageBundleSha256: coreBundle.stageBundleSha256,
        supplementBundleSha256: supplementBundle.supplementBundleSha256,
        localSecretsPresence,
        pendingLocalSecretFunctions: Object.freeze(pendingLocalSecretFunctions),
        enabledOwnedServices: restored.restored?.enabledOwnedServices ?? Object.freeze([] as const),
        supplementFileDigests: Object.freeze({}),
        failureCode,
      });
    };

    try {
      for (const f of mappedFiles) {
        const targetRel = targetRelFromPosix(f.intendedTargetPath);
        ensureOwnedDir(root, dirname(targetRel));
        writeFsyncedFile(join(root, targetRel), f.content, f.mode === "0700" ? 0o700 : 0o600);
      }
      if (input.injectFault === "after_file_publish") {
        return rollbackAndReturn("injected_fault_after_file_publish");
      }

      // Verify post-write on-disk digests before running fixed owned commands.
      for (const f of mappedFiles) {
        const disk = readRegularOwnedFile(join(root, targetRelFromPosix(f.intendedTargetPath)));
        if (disk === null || sha256Hex(disk) !== f.sha256) {
          return rollbackAndReturn(`post_write_digest_mismatch:${f.relativePath}`);
        }
      }

      const invokeFixed = (
        action: Xr30FixedLocalCommandAction,
        section: Xr30FixedLocalCommandCall["section"],
        targetName: string,
      ) => {
        const call: Xr30FixedLocalCommandCall = Object.freeze({
          action,
          section,
          targetName,
          orderBindingCommitment: supplementBundle.orderBindingCommitment,
          generation: coreBundle.generation,
        });
        input.localCommandAdapter?.(call);
        appliedCommands.push(call);
      };

      const enabledOwnedServices: string[] = [];
      const ownedInterfaces: string[] = [];
      const writeAuthMarker = (filename: string, markerContent: string): string => {
        const payload = `${markerContent}\n`;
        writeFsyncedFile(join(stateDir, filename), payload, 0o600);
        return sha256Hex(payload);
      };
      const removeAuthMarker = (filename: string) => {
        try {
          unlinkSync(join(stateDir, filename));
        } catch {}
      };

      const wlanAuthFileSha256 = wlanAuthorized ? writeAuthMarker("wlan.authorized", "NSP_WLAN_AUTHORIZED=1") : (removeAuthMarker("wlan.authorized"), null);
      const alertAuthFileSha256 = alertAuthorized ? writeAuthMarker("alert.authorized", "NSP_ALERT_AUTHORIZED=1") : (removeAuthMarker("alert.authorized"), null);
      const passwall2AuthFileSha256 = passwall2Authorized ? writeAuthMarker("passwall2.authorized", "NSP_PASSWALL2_GLOBAL_AUTHORIZED=1") : (removeAuthMarker("passwall2.authorized"), null);
      const recorderAuthFileSha256 = recorderAuthorized ? writeAuthMarker("recorder.authorized", "NSP_RECORDER_AUTHORIZED=1") : (removeAuthMarker("recorder.authorized"), null);

      const localFeatureLandingEvidence: Xr30LocalFeatureLandingEvidence = Object.freeze({
        wlanPskValidated,
        wlanAuthFileSha256,
        alertWebhookValidated,
        alertAuthFileSha256,
        passwall2AuthFileSha256,
        recorderAuthFileSha256,
      });

      // 1) Controlled UCI reconcile (5.1, 5.2, 5.8).
      if (localSecretsPresence.wgKeysPresent) {
        invokeFixed("reconcile_uci_51", "5.1", "wg0,wg_probe,wg1,table100");
      }
      if (hasSection52) {
        invokeFixed(
          "reconcile_uci_52",
          "5.2",
          wlanAuthorized
            ? "br-live,lan_live,radio1_psk_enabled"
            : localSecretsPresence.wlanPskPresent
              ? "br-live,lan_live,radio1_psk_staged"
              : "br-live,lan_live,radio1_disabled",
        );
        if (wlanAuthorized) {
          enabledOwnedServices.push("wlan-dual-5g");
        }
      }
      if (hasSection58) {
        invokeFixed(
          "reconcile_uci_58",
          "5.8",
          passwall2Authorized ? "nsp_pw_shunt_selected" : "nsp_pw_shunt_inert",
        );
        if (passwall2Authorized) {
          enabledOwnedServices.push("passwall2-daily-shunt");
        }
      }

      // 2) Data-chain startup order (ONLY when local 0600 WG keys exist; zero per-service boot S* bypass links!).
      if (localSecretsPresence.wgKeysPresent) {
        invokeFixed("start_owned_service", "5.3-5.5", "sing-box-live");
        enabledOwnedServices.push("sing-box-live");
        for (const iface of hasSection52 ? (["wg0", "wg_probe", "wg1", "lan_live"] as const) : (["wg0", "wg_probe", "wg1"] as const)) {
          invokeFixed("ifup_owned_interface", iface === "lan_live" ? "5.2" : "5.1", iface);
          ownedInterfaces.push(iface);
        }
        invokeFixed("apply_cake_56", "5.6", "wg0,wg1");
        if (input.injectFault === "during_command_apply") {
          return rollbackAndReturn("injected_fault_during_command_apply");
        }
        invokeFixed("init_wg_roam_ctl", "5.3-5.5", "wg0,wg_probe,wg1");
        invokeFixed("start_owned_service", "5.3-5.5", "wg-roam");
        enabledOwnedServices.push("wg-roam");
        invokeFixed("apply_oom_59", "5.9", "sing-box-live,wg-roam");
        if (recorderAuthorized) {
          invokeFixed("start_owned_service", "5.10", "live-rec");
          enabledOwnedServices.push("live-rec");
        }
        if (alertAuthorized) {
          invokeFixed("start_owned_service", "5.7", "wg-roam-alert");
          enabledOwnedServices.push("wg-roam-alert");
        }
        invokeFixed("enable_boot_owner", "5.3-5.5", "nsp-xr30-standard");
      } else if (input.injectFault === "during_command_apply") {
        return rollbackAndReturn("injected_fault_during_command_apply");
      }

      const bootAutonomousWithoutMac = localSecretsPresence.wgKeysPresent;
      const nowIso = (input.now ?? new Date()).toISOString();
      const ownedFilesRecord: Record<string, { readonly intendedTargetPath: string; readonly mode: "0600" | "0700"; readonly sha256: string }> = {};
      for (const f of mappedFiles) {
        ownedFilesRecord[f.relativePath] = {
          intendedTargetPath: f.intendedTargetPath,
          mode: f.mode,
          sha256: f.sha256,
        };
      }

      const activeState: Xr30StandardDurableStateRecord = {
        schemaVersion: 1,
        deliveryId: coreBundle.deliveryId,
        deviceId: coreBundle.deviceId,
        generation: coreBundle.generation,
        configurationVersion: coreBundle.configurationVersion,
        masterSha256: coreBundle.masterSha256,
        stageBundleSha256: coreBundle.stageBundleSha256,
        supplementBundleSha256: supplementBundle.supplementBundleSha256,
        orderBindingCommitment: supplementBundle.orderBindingCommitment,
        bootAutonomousWithoutMac,
        bootOwnerService: bootAutonomousWithoutMac ? "nsp-xr30-standard" : "",
        wlanAuthorized,
        alertAuthorized,
        passwall2Authorized,
        recorderAuthorized,
        localFeatureLandingEvidence,
        ownedInterfaces,
        localSecretsPresence,
        enabledOwnedServices,
        pendingLocalSecretFunctions,
        ownedFiles: ownedFilesRecord,
        appliedAt: nowIso,
      };
      const bootManifest = {
        schemaVersion: 1,
        bootAutonomousWithoutMac,
        bootOwnerService: bootAutonomousWithoutMac ? "nsp-xr30-standard" : "",
        requiresMacRuntime: false,
        requiresShortLivedPairingToken: false,
        rebootVerifiedByField: false,
        wlanAuthorized,
        alertAuthorized,
        passwall2Authorized,
        recorderAuthorized,
        localFeatureLandingEvidence,
        generation: coreBundle.generation,
        orderBindingCommitment: supplementBundle.orderBindingCommitment,
        enabledOwnedServices,
        ownedInterfaces,
        protectedPathsUntouched: XR30_PROTECTED_MANAGEMENT_AND_TAILSCALE_PATHS,
        writtenAt: nowIso,
      };

      writeFsyncedFile(join(stateDir, BOOT_MANIFEST_FILENAME), JSON.stringify(bootManifest, null, 2) + "\n", 0o600);
      writeFsyncedFile(join(stateDir, ACTIVE_GEN_FILENAME), JSON.stringify(activeState, null, 2) + "\n", 0o600);
      try {
        unlinkSync(journalPath);
      } catch {}
      assertProtectedSentinelsUnchanged(root, protectedBefore);

      const finalStatus =
        localSecretsPresence.wgKeysPresent && (!hasSection52 || localSecretsPresence.wlanPskPresent)
          ? "applied_durable_ready_pending_independent_six"
          : "applied_pending_local_secrets";

      return Object.freeze({
        status: finalStatus,
        applied: true,
        idempotent: false,
        rolledBack: false,
        rollbackVerified: false,
        bootAutonomousWithoutMac,
        protectedPathsUntouched: true,
        tailscaleAndNftUntouched: true,
        activated: false,
        generation: coreBundle.generation,
        orderBindingCommitment: supplementBundle.orderBindingCommitment,
        stageBundleSha256: coreBundle.stageBundleSha256,
        supplementBundleSha256: supplementBundle.supplementBundleSha256,
        localSecretsPresence,
        localFeatureLandingEvidence,
        pendingLocalSecretFunctions: Object.freeze(pendingLocalSecretFunctions),
        enabledOwnedServices: Object.freeze(enabledOwnedServices),
        supplementFileDigests: Object.freeze(supplementFileDigests),
      });
    } catch (error) {
      const code = error instanceof TrafficControlDomainError ? error.code : "router_standard_apply_error";
      return rollbackAndReturn(code);
    }
  } finally {
    try {
      unlinkSync(lockPath);
    } catch {}
  }
}

/**
 * Verifies post-reboot recovery strictly from on-device persisted state + local 0600 secrets
 * (ZERO dependency on Mac dev host, Auth server, or short-lived pairing credentials).
 */
export function simulateXr30BootRecoveryFromTargetRoot(
  targetRoot: string,
  localCommandAdapter?: Xr30StandardLocalCommandAdapter,
  localSecretRefs?: {
    readonly wg0KeyFile?: string;
    readonly wgProbeKeyFile?: string;
    readonly wg1KeyFile?: string;
    readonly wlanPskFile?: string;
    readonly alertWebhookFile?: string;
  },
): Xr30BootRecoveryResult {
  const root = assertPrivateTargetRoot(targetRoot);
  const protectedBefore = snapshotProtectedSentinels(root);
  const stateDir = join(root, XR30_STANDARD_STATE_DIR);
  const activeRaw = readRegularOwnedFile(join(stateDir, ACTIVE_GEN_FILENAME));
  const bootRaw = readRegularOwnedFile(join(stateDir, BOOT_MANIFEST_FILENAME));
  if (activeRaw === null || bootRaw === null) {
    return Object.freeze({
      ok: false,
      bootAutonomousWithoutMac: true,
      rebootVerifiedByField: false,
      generation: null,
      orderBindingCommitment: null,
      restoredServices: Object.freeze([] as const),
      restoredInterfaces: Object.freeze([] as const),
      pendingLocalSecretFunctions: Object.freeze([] as const),
      protectedPathsUntouched: true,
      failureCode: "boot_state_missing",
    });
  }
  const active = JSON.parse(activeRaw) as Xr30StandardDurableStateRecord;
  const boot = JSON.parse(bootRaw) as {
    readonly requiresMacRuntime?: unknown;
    readonly requiresShortLivedPairingToken?: unknown;
    readonly orderBindingCommitment?: unknown;
    readonly generation?: unknown;
    readonly alertAuthorized?: unknown;
    readonly recorderAuthorized?: unknown;
  };
  if (
    boot.requiresMacRuntime !== false ||
    boot.requiresShortLivedPairingToken !== false ||
    boot.generation !== active.generation ||
    boot.orderBindingCommitment !== active.orderBindingCommitment
  ) {
    return Object.freeze({
      ok: false,
      bootAutonomousWithoutMac: true,
      rebootVerifiedByField: false,
      generation: active.generation,
      orderBindingCommitment: active.orderBindingCommitment,
      restoredServices: Object.freeze([] as const),
      restoredInterfaces: Object.freeze([] as const),
      pendingLocalSecretFunctions: active.pendingLocalSecretFunctions,
      protectedPathsUntouched: true,
      failureCode: "boot_manifest_mismatch",
    });
  }

  for (const [relPath, meta] of Object.entries(active.ownedFiles)) {
    assertNotProtectedXr30ManagementPath(meta.intendedTargetPath);
    const disk = readRegularOwnedFile(join(root, targetRelFromPosix(meta.intendedTargetPath)));
    if (disk === null || sha256Hex(disk) !== meta.sha256) {
      return Object.freeze({
        ok: false,
        bootAutonomousWithoutMac: true,
        rebootVerifiedByField: false,
        generation: active.generation,
        orderBindingCommitment: active.orderBindingCommitment,
        restoredServices: Object.freeze([] as const),
        restoredInterfaces: Object.freeze([] as const),
        pendingLocalSecretFunctions: active.pendingLocalSecretFunctions,
        protectedPathsUntouched: true,
        failureCode: `boot_file_digest_mismatch:${relPath}`,
      });
    }
  }

  const secretsNow = inspectLocalSecretsPresence(root, localSecretRefs);
  const restoredServices: string[] = [];
  const restoredInterfaces: string[] = [];
  if (secretsNow.wgKeysPresent) {
    if (active.enabledOwnedServices.includes("sing-box-live")) {
      localCommandAdapter?.({
        action: "start_owned_service",
        section: "5.3-5.5",
        targetName: "sing-box-live",
        orderBindingCommitment: active.orderBindingCommitment,
        generation: active.generation,
      });
      restoredServices.push("sing-box-live");
    }
    for (const iface of active.ownedInterfaces ?? ["wg0", "wg_probe", "wg1"]) {
      localCommandAdapter?.({
        action: "ifup_owned_interface",
        section: iface === "lan_live" ? "5.2" : "5.1",
        targetName: iface,
        orderBindingCommitment: active.orderBindingCommitment,
        generation: active.generation,
      });
      restoredInterfaces.push(iface);
    }
    if (active.enabledOwnedServices.includes("wg-roam")) {
      localCommandAdapter?.({
        action: "start_owned_service",
        section: "5.3-5.5",
        targetName: "wg-roam",
        orderBindingCommitment: active.orderBindingCommitment,
        generation: active.generation,
      });
      restoredServices.push("wg-roam");
    }
    if (active.recorderAuthorized === true && boot.recorderAuthorized === true && active.enabledOwnedServices.includes("live-rec")) {
      localCommandAdapter?.({
        action: "start_owned_service",
        section: "5.10",
        targetName: "live-rec",
        orderBindingCommitment: active.orderBindingCommitment,
        generation: active.generation,
      });
      restoredServices.push("live-rec");
    }
    if (
      active.alertAuthorized === true &&
      boot.alertAuthorized === true &&
      secretsNow.alertWebhookPresent &&
      active.enabledOwnedServices.includes("wg-roam-alert")
    ) {
      localCommandAdapter?.({
        action: "start_owned_service",
        section: "5.7",
        targetName: "wg-roam-alert",
        orderBindingCommitment: active.orderBindingCommitment,
        generation: active.generation,
      });
      restoredServices.push("wg-roam-alert");
    }
  }
  assertProtectedSentinelsUnchanged(root, protectedBefore);

  return Object.freeze({
    ok: true,
    bootAutonomousWithoutMac: true,
    rebootVerifiedByField: false,
    generation: active.generation,
    orderBindingCommitment: active.orderBindingCommitment,
    restoredServices: Object.freeze(restoredServices),
    restoredInterfaces: Object.freeze(restoredInterfaces),
    pendingLocalSecretFunctions: active.pendingLocalSecretFunctions,
    protectedPathsUntouched: true,
  });
}

/**
 * Exact owned-only rollback on target root:
 * Requires exact `expectedOrderBindingCommitment` match and verifies every owned file's SHA256
 * BEFORE reversing owned services/UCI or deleting/restoring owned files.
 * Never touches foreign/pre-existing files or protected Tailscale/LuCI/nftables paths.
 */
export function rollbackXr30StandardSampleOnTargetRoot(
  targetRoot: string,
  expectedOrderBindingCommitment: string,
  localCommandAdapter?: Xr30StandardLocalCommandAdapter,
): Xr30StandardSampleRollbackResult {
  if (!HEX_64_RE.test(expectedOrderBindingCommitment)) {
    reject("router_standard_order_binding_invalid", 400);
  }
  const root = assertPrivateTargetRoot(targetRoot);
  const protectedBefore = snapshotProtectedSentinels(root);
  const stateDir = join(root, XR30_STANDARD_STATE_DIR);
  const activeRaw = readRegularOwnedFile(join(stateDir, ACTIVE_GEN_FILENAME));
  if (activeRaw === null) {
    return Object.freeze({
      status: "noop_not_applied",
      restoredGeneration: null,
      removedFileCount: 0,
      protectedPathsUntouched: true,
      preservedForeignFiles: true,
    });
  }
  const active = JSON.parse(activeRaw) as Xr30StandardDurableStateRecord;
  if (active.orderBindingCommitment !== expectedOrderBindingCommitment) {
    reject("router_standard_rollback_scope_mismatch", 409);
  }

  // Verify ALL owned files match exact SHA256 before deleting/rolling back anything.
  const ownedEntries = Object.values(active.ownedFiles);
  for (const meta of ownedEntries) {
    assertNotProtectedXr30ManagementPath(meta.intendedTargetPath);
    const disk = readRegularOwnedFile(join(root, targetRelFromPosix(meta.intendedTargetPath)));
    if (disk === null || sha256Hex(disk) !== meta.sha256) {
      reject("router_standard_rollback_ownership_unproven", 409);
    }
  }

  // Reverse owned services & UCI sections in reverse dependency order.
  for (const svc of [...active.enabledOwnedServices].reverse()) {
    localCommandAdapter?.({
      action: "disable_owned_service",
      section: svc === "live-rec" ? "5.10" : svc === "wg-roam-alert" ? "5.7" : "5.3-5.5",
      targetName: svc,
      orderBindingCommitment: active.orderBindingCommitment,
      generation: active.generation,
    });
  }
  localCommandAdapter?.({
    action: "restore_oom_59",
    section: "5.9",
    targetName: "sing-box-live,wg-roam",
    orderBindingCommitment: active.orderBindingCommitment,
    generation: active.generation,
  });
  localCommandAdapter?.({
    action: "rollback_uci_58",
    section: "5.8",
    targetName: "nsp_app_e1_r2,nsp_app_e1_r1,nsp_pw_ha,nsp_pw_shunt",
    orderBindingCommitment: active.orderBindingCommitment,
    generation: active.generation,
  });
  localCommandAdapter?.({
    action: "rollback_cake_56",
    section: "5.6",
    targetName: "wg0,wg1",
    orderBindingCommitment: active.orderBindingCommitment,
    generation: active.generation,
  });
  if (ownedEntries.some((m) => m.intendedTargetPath === "/usr/local/bin/nsp-reconcile-br-live.sh")) {
    localCommandAdapter?.({
      action: "rollback_uci_52",
      section: "5.2",
      targetName: "br-live,lan_live,radio1",
      orderBindingCommitment: active.orderBindingCommitment,
      generation: active.generation,
    });
  }
  localCommandAdapter?.({
    action: "rollback_uci_51",
    section: "5.1",
    targetName: "wg0,wg_probe,wg1,table100",
    orderBindingCommitment: active.orderBindingCommitment,
    generation: active.generation,
  });

  const restored = restorePreviousGenerationFromBackup(
    root,
    stateDir,
    ownedEntries.map((m) => m.intendedTargetPath),
  );
  if (!restored.ok) reject("router_standard_rollback_failed", 409);

  // Prune empty owned parent directories only if clean rollback left no prior generation.
  if (restored.restored === null) {
    const dirsToPrune = new Set<string>(ownedEntries.map((m) => dirname(targetRelFromPosix(m.intendedTargetPath))));
    for (const relDir of [...dirsToPrune].sort((a, b) => b.length - a.length)) {
      const fullDir = join(root, relDir);
      try {
        if (existsSync(fullDir) && readdirSync(fullDir).length === 0) rmdirSync(fullDir);
      } catch {}
    }
  }

  assertProtectedSentinelsUnchanged(root, protectedBefore);
  return Object.freeze({
    status: restored.restored !== null ? "rolled_back_to_previous_generation" : "rolled_back_clean_owned_only",
    restoredGeneration: restored.restored?.generation ?? null,
    removedFileCount: ownedEntries.length,
    protectedPathsUntouched: true,
    preservedForeignFiles: true,
  });
}
