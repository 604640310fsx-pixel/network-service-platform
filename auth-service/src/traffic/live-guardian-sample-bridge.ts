import { execFile, spawn } from "node:child_process";
import { createHash, randomUUID, timingSafeEqual } from "node:crypto";
import {
  chmodSync,
  closeSync,
  constants,
  existsSync,
  fstatSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";
import { promisify } from "node:util";

import type { RuntimeEnvironment } from "../config.js";
import type { DatabaseConnection } from "../db.js";
import { readBoundRouterPlan } from "./router-device-activation.js";
import { readRouterDelivery } from "./router-onboarding-state.js";
import { routerBindingPlan } from "./router-slot-leases.js";
import { readStockSampleDevicePin } from "./router-stock-sample-admission.js";
import { recordTrafficEvent, TrafficControlDomainError } from "./traffic-service.js";

const execFileAsync = promisify(execFile);

export const LIVE_GUARDIAN_SAMPLE_ONBOARD_EVENT = "live_guardian_sample_onboard_executed" as const;
export const LIVE_GUARDIAN_SAMPLE_BINDINGS_FILENAME = "live_guardian_sample_bindings" as const;
export const LIVE_GUARDIAN_SAMPLE_BINDINGS_KIND = "live_guardian_sample_order_bindings_v1" as const;
export const LIVE_GUARDIAN_ADOPTED_READONLY_SIGNAL_KIND = "live_guardian_adopted_readonly_action_signal_v1" as const;
export const LIVE_GUARDIAN_ADOPTED_READONLY_STATUS_KIND = "xr30_5191_admin_button_dual_launcher_status_v1" as const;
export const LIVE_GUARDIAN_SHARED_MENU_ROUTES_KIND = "xr30_feishu_shared_menu_routes_v1" as const;
export const LIVE_GUARDIAN_SHARED_MENU_REMOTE_REGISTER_KIND = "xr30_feishu_shared_menu_route_register_v1" as const;
export const LIVE_GUARDIAN_SHARED_MENU_REMOTE_RECEIPT_KIND = "xr30_feishu_shared_menu_route_receipt_v1" as const;
export const LIVE_GUARDIAN_SHARED_MENU_REMOTE_STATE_KIND = "xr30_auth_shared_menu_remote_sync_state_v1" as const;
export const LIVE_GUARDIAN_FNOS_DEPLOY_UNIT_KIND = "xr30_fnos_tenant_deploy_unit_v1" as const;
export const LIVE_GUARDIAN_FNOS_DEPLOY_REMOTE_PUSH_KIND = "xr30_fnos_deploy_unit_remote_push_v1" as const;
export const LIVE_GUARDIAN_FNOS_DEPLOY_REMOTE_RECEIPT_KIND = "xr30_fnos_deploy_unit_remote_receipt_v1" as const;
export const LIVE_GUARDIAN_FNOS_DEPLOY_REMOTE_STATE_KIND = "xr30_auth_fnos_deploy_remote_sync_state_v1" as const;
export const SHARED_MENU_DISPATCHER_PORT = 28_460;
const MAX_FNOS_DEPLOY_UNIT_BYTES = 64 * 1024;
const MAX_FNOS_DEPLOY_REMOTE_STDIN_BYTES = 96 * 1024;
const SAFE_FNOS_NUMERIC_SSH_USER_RE = /^[0-9]{9}$/;
const SAFE_DEVICE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{1,95}$/;
const FNOS_DEPLOY_UNIT_FORBIDDEN_KEYS = new Set([
  "app_id",
  "app_secret",
  "vip_chat_id",
  "chat_id",
  "private_key",
  "password",
  "api_token",
  "webhook",
  "vip_feishu_webhook",
  "internal_ops_webhook",
  "ssh_key",
  "auth_token",
]);
const FNOS_DEPLOY_UNIT_FORBIDDEN_TEXT_RE =
  /(?:oc_[A-Za-z0-9_-]{8,}|cli_[A-Za-z0-9]{10,}|tskey-[A-Za-z0-9_-]+|sk-[A-Za-z0-9_-]{16,}|Bearer\s+[A-Za-z0-9._-]{16,}|BEGIN [A-Z ]*PRIVATE KEY)/;
const ALLOWED_SSH_BINS = new Set(["/usr/bin/ssh", "/usr/local/bin/ssh", "/opt/homebrew/bin/ssh"]);
const ALLOWED_SSH_HOSTKEY_TYPES = new Set([
  "ssh-ed25519",
  "ecdsa-sha2-nistp256",
  "ecdsa-sha2-nistp384",
  "ecdsa-sha2-nistp521",
  "ssh-rsa",
]);
const SAFE_SSH_USER_RE = /^[a-z_][a-z0-9_-]{0,31}$/;
const SAFE_SSH_HOST_RE = /^[A-Za-z0-9][A-Za-z0-9.-]{0,127}$/;
const SAFE_WINDOW_ID_RE = /^[A-Za-z0-9_-]{12,96}$/;
const DEFAULT_PYTHON_BIN = "/usr/bin/python3";
const DEFAULT_ISOLATED_MENU_PORT = 18899;
const SHARED_PROD_MENU_PORT = 18799;
const PUBLIC_HTTPS_MENU_BASE_RE =
  /^https:\/\/([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)(?::(\d{2,5}))?$/;
const HEX_64_RE = /^[a-f0-9]{64}$/;
const UUID_RE = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;
const SAFE_CID_RE = /^[a-z0-9][a-z0-9_-]{1,31}$/;
const SAFE_OPEN_ID_RE = /^ou_[A-Za-z0-9_-]{4,64}$/;
const SAFE_BOT_NAME_RE = /^[^\x00-\x1f\x7f]{1,64}$/;
const SAFE_EMAIL_RE = /^[a-z0-9][a-z0-9@._-]{1,95}$/i;
const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const TRUSTED_BLACKBOX_MANIFEST_RE = /^trusted_blackbox_(\d{8})\.json$/;
const MAX_BINDINGS_FILE_BYTES = 128 * 1024;
const MAX_ARCHIVE_MANIFEST_BYTES = 512 * 1024;
const MAX_ARCHIVE_EXIT_LOG_BYTES = 32 * 1024 * 1024;
const EXIT_20COL_MAX_SOURCE_AGE_SEC = 180;
const EXIT_20COL_MAX_RECEIVED_AGE_SEC = 900;
const EXIT_20COL_MAX_CLOCK_SKEW_SEC = 120;
const CST_DATETIME_RE = /^(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2}):(\d{2})$/;
const HMS_RE = /^(\d{2}):(\d{2}):(\d{2})$/;
const NON_NEG_INT_RE = /^\d+$/;
const PASSIVE_20COL_MODES = new Set(["idle", "live", "IDLE", "LIVE"]);
const BLACKBOX_ROLE_ORDER = ["XR30", "E1", "E2", "R1", "R2"] as const;
export type LiveGuardianBlackboxRole = (typeof BLACKBOX_ROLE_ORDER)[number];
const REQUIRED_WORKSPACE_TEMPLATES = [
  "AGENTS.md.tpl",
  "SKILL.md.tpl",
  "opencode.json.tpl",
  "vip_diag.py.tpl",
] as const;
const EXPECTED_WORKSPACE_FILES = [
  "AGENTS.md",
  ".opencode/skills/tiktok-live-expert/SKILL.md",
  "opencode.json",
  "vip_diag.py",
  "sanitized_status.json",
  "sanitized_sessions.json",
] as const;
const FORBIDDEN_HOME_PREFIXES = [
  "/etc",
  "/usr",
  "/bin",
  "/sbin",
  "/System",
  "/Library",
  "/opt/offline-path-1",
] as const;

export interface LiveGuardianPreboundOrderBinding {
  readonly accountId: number;
  readonly deliveryId: string;
  readonly generation: number;
  readonly clientId: string;
  readonly chatIdSha256: string;
  readonly mode: "adopt_existing_readonly" | "managed_local_new";
  readonly adminOpenIds?: readonly string[];
  readonly appIdSha256?: string;
  readonly expectedBotName?: string;
  readonly isolatedMenuPort?: number;
  readonly allowAutoClaimGroup?: boolean;
}

export interface SharedMenuRemoteSyncExecutorRequest {
  readonly sshBin: string;
  readonly argv: readonly string[];
  readonly stdinJson: string;
  readonly timeoutMs: number;
}

export interface SharedMenuRemoteSyncExecutorResult {
  readonly exitCode: number | null;
  readonly stdout: string;
  readonly stderr: string;
}

export type SharedMenuRemoteSyncExecutor = (
  req: SharedMenuRemoteSyncExecutorRequest,
) => Promise<SharedMenuRemoteSyncExecutorResult>;

export interface SharedMenuRemoteSyncConfigInput {
  readonly enabled: boolean;
  readonly sshBin?: string;
  readonly sshHost: string;
  readonly sshPort?: number;
  readonly sshUser: string;
  readonly identityFilePath: string;
  readonly knownHostsFilePath: string;
  readonly expectedHostKeySha256: string;
  readonly timeoutMs?: number;
  readonly testExecutor?: SharedMenuRemoteSyncExecutor;
}

export interface TrustedSharedMenuRemoteSyncConfig {
  readonly enabled: true;
  readonly sshBin: string;
  readonly sshHost: string;
  readonly sshPort: number;
  readonly sshUser: string;
  readonly identityFilePath: string;
  readonly knownHostsFilePath: string;
  readonly expectedHostKeySha256: string;
  readonly timeoutMs: number;
  readonly testExecutor?: SharedMenuRemoteSyncExecutor;
}

export type LiveGuardianSharedMenuRouteDeliveryStatusCode =
  | "not_configured"
  | "registered_verified_on_disk"
  | "idempotent_already_registered"
  | "pending_missing_tenant_binding"
  | "pending_fnos_approval_missing"
  | "pending_fnos_workspace_missing"
  | "pending_transport_unreachable"
  | "pending_not_executed"
  | "conflict_rejected";

export interface LiveGuardianSharedMenuRouteDeliveryStatus {
  readonly mode: "disabled" | "local_manifest" | "remote_ssh_forced_command";
  readonly status: LiveGuardianSharedMenuRouteDeliveryStatusCode;
  readonly reason?: string;
  readonly menuPathPrefix?: string;
  readonly loopbackPort?: number;
  readonly manifestSha256?: string | null;
  readonly routeCount?: number | null;
  readonly verifiedAtCst?: string | null;
  readonly feishuGroupBindOrMenuActive: false;
}

export interface TrustedLiveGuardianSampleBridge {
  readonly pythonBin: string;
  readonly onboardScriptPath: string;
  readonly liveGuardianHome: string;
  readonly tenantHomesRoot: string | null;
  readonly bindingsFilePath: string | null;
  readonly bindingsFileRequired: boolean;
  readonly adoptedReadonlySignalPath?: string | null;
  readonly adoptedReadonlyStatusPath?: string | null;
  readonly adoptedReadonlyWindowId?: string | null;
  readonly sharedPublicMenuBaseUrl?: string | null;
  readonly sharedMenuRoutesFilePath?: string | null;
  readonly sharedMenuRemoteSync?: TrustedSharedMenuRemoteSyncConfig | null;
  readonly fnosDeployRemoteSync?: TrustedSharedMenuRemoteSyncConfig | null;
  readonly isolatedMenuPort: number;
  readonly chatIdSha256: string | null;
  readonly adminOpenIds: readonly string[];
  readonly appIdSha256: string | null;
  readonly expectedBotName: string | null;
  readonly existingBindings: readonly LiveGuardianPreboundOrderBinding[];
}

export interface LiveGuardianSampleBridgeInput {
  readonly nodeEnv?: RuntimeEnvironment;
  readonly noRemoteWrites: boolean;
  readonly pythonBin?: string;
  readonly onboardScriptPath: string;
  readonly liveGuardianHome: string;
  readonly tenantHomesRoot?: string | null;
  readonly bindingsFilePath?: string | null;
  readonly bindingsFileRequired?: boolean;
  readonly adoptedReadonlySignalPath?: string | null;
  readonly adoptedReadonlyStatusPath?: string | null;
  readonly adoptedReadonlyWindowId?: string | null;
  readonly sharedPublicMenuBaseUrl?: string | null;
  readonly sharedMenuRoutesFilePath?: string | null;
  readonly sharedMenuRemoteSync?: SharedMenuRemoteSyncConfigInput | null;
  readonly fnosDeployRemoteSync?: SharedMenuRemoteSyncConfigInput | null;
  readonly isolatedMenuPort?: number;
  readonly chatIdSha256?: string | null;
  readonly adminOpenIds?: readonly string[];
  readonly appIdSha256?: string | null;
  readonly expectedBotName?: string | null;
  readonly existingBindings?: readonly LiveGuardianPreboundOrderBinding[];
}

export type LiveGuardianSampleStepStatus =
  | "skipped_existing"
  | "completed_local"
  | "pending"
  | "blocked";

export interface LiveGuardianSampleStepSummary {
  readonly step: number;
  readonly id: string;
  readonly status: LiveGuardianSampleStepStatus;
  readonly reason: string;
  readonly remoteExecuted: false;
}

export interface LiveGuardianAdoptedReadonlyRoleReadback {
  readonly status: string;
  readonly observedAtCst: string | null;
}

export interface LiveGuardianAdoptedReadonlyRuntimeSummary {
  readonly windowSessionId: string;
  readonly adminLinkStatus: string;
  readonly dualProcessStatus: string;
  readonly fiveSourceReadbackStatus:
    | "unknown_not_yet_observed"
    | "partial_or_stale_not_ready"
    | "verified_current_scoped_receipt";
  readonly fiveSourceVerifiedCount: number;
  readonly fiveSourceDateCst: string;
  readonly fiveSourceRoles: Readonly<
    Record<LiveGuardianBlackboxRole, LiveGuardianAdoptedReadonlyRoleReadback>
  >;
  readonly cleanupVerified: boolean | null;
  readonly updatedAtCst: string;
}

export type LiveGuardianFnosDeployUnitStatusCode =
  | "ready_for_manager_fnos_install"
  | "pending_missing_tenant_feishu_binding"
  | "pending_missing_shared_public_menu_url"
  | "not_generated"
  | "readback_mismatch";

export type LiveGuardianFnosDeployRemoteStatusCode =
  | "channel_disabled"
  | "installed_verified_on_fnos_disk"
  | "idempotent_already_installed"
  | "pending_missing_tenant_binding"
  | "pending_missing_device_binding"
  | "pending_missing_shared_public_menu_url"
  | "pending_fnos_approval_missing"
  | "pending_not_executed"
  | "pending_transport_unreachable"
  | "conflict_rejected";

export interface LiveGuardianFnosDeployRemoteStatus {
  readonly mode: "disabled" | "remote_ssh_forced_command";
  readonly status: LiveGuardianFnosDeployRemoteStatusCode;
  readonly reason?: string;
  readonly unitFileSha256?: string | null;
  readonly sharedMenuRouteRegistered?: boolean;
  readonly routesManifestSha256?: string | null;
  readonly verifiedAtCst?: string | null;
  readonly wsServiceStarted: false;
  readonly feishuGroupBindOrMenuActive: false;
  readonly deviceOnlineVerified: false;
  readonly remoteActivated: false;
}

export interface LiveGuardianFnosDeployUnitSummary {
  readonly kind: typeof LIVE_GUARDIAN_FNOS_DEPLOY_UNIT_KIND;
  readonly status: LiveGuardianFnosDeployUnitStatusCode;
  readonly relativePath: string;
  readonly fileSha256: string | null;
  readonly contentSha256: string | null;
  readonly isolatedMenuPort: number;
  readonly pendingItems: readonly string[];
  readonly remoteDelivery?: LiveGuardianFnosDeployRemoteStatus;
  readonly feishuAuthOrServiceReady: false;
}

export interface LiveGuardianSampleSummary {
  readonly enabled: true;
  readonly entrypoint: "bin/onboard_vip_customer.py";
  readonly clientId: string;
  readonly actionAvailable: boolean;
  readonly status:
    | "ready_for_local_onboard"
    | "local_onboard_completed_with_pending_steps"
    | "local_onboard_completed_with_blocked_steps"
    | "all_steps_ready"
    | "readback_mismatch";
  readonly bindingMode: "adopted_existing_readonly" | "managed_local_new";
  readonly orderSource: "stock_sample_evidence" | "standard_router_order";
  readonly generation: number;
  readonly configurationVersion: string;
  readonly adoptedExistingWithoutReceipt: boolean;
  readonly workspaceRegistered: boolean;
  readonly workspaceFileCount: number;
  readonly sandboxL1L4Verified: boolean;
  readonly vipDiagUsesEnvHome: boolean;
  readonly archiveDirReady: boolean;
  readonly blackboxArchiveStatus:
    | "pending_no_trusted_archive"
    | "trusted_archive_present"
    | "archive_readback_error";
  readonly blackboxArchiveDates: readonly string[];
  readonly blackboxArchiveRoles: readonly LiveGuardianBlackboxRole[];
  readonly sixLaneVerificationStatus: "verified_6_of_6" | "incomplete" | "pending_unverified";
  readonly exit20ColStatus: "unknown_not_enabled" | "enabled";
  readonly exit20ColObservedAtCst?: string | null;
  readonly packetLossDisplay: string;
  readonly networkHealthDisplay: string;
  readonly billingAvailable: boolean;
  readonly feishuGroupBindAndMenu:
    | "pending_not_executed"
    | "bound_existing_readonly_verified"
    | "bound_local_synthetic_no_menu"
    | "bound_local_no_menu"
    | "bound_local_synthetic_verified"
    | "bound_local_verified";
  readonly feishuGroupReadyToBind?: boolean;
  readonly feishuBindPendingReasons?: readonly string[];
  readonly orderScopeVerified?: boolean;
  readonly groupMenuConfigured?: boolean;
  readonly authorizedAdminCount?: number;
  readonly isolatedMenuPort: number;
  readonly sharedPublicMenuBaseUrl?: string | null;
  readonly sharedMenuPathPrefix?: string;
  readonly sharedMenuRouteRegistered?: boolean;
  readonly sharedMenuRouteDelivery?: LiveGuardianSharedMenuRouteDeliveryStatus;
  readonly fnosDeployUnit?: LiveGuardianFnosDeployUnitSummary;
  readonly tenantHomeIsolated?: boolean;
  readonly tenantHomeRelPath?: string;
  readonly legacySharedHomeDetected?: boolean;
  readonly localMenuServiceStarted: false;
  readonly remoteActionsExecuted: false;
  readonly steps: readonly LiveGuardianSampleStepSummary[];
  readonly executedAtCst: string | null;
  readonly adoptedReadonlyRuntime?: LiveGuardianAdoptedReadonlyRuntimeSummary;
  readonly mismatchReason?: string;
  readonly bindingConflictCode?: string;
}

export type LiveGuardianSyncOutcomeStatus =
  | "executed"
  | "adopted_existing_readonly"
  | "idempotent_noop";

export interface LiveGuardianSyncOutcome {
  readonly status: LiveGuardianSyncOutcomeStatus;
  readonly summary: LiveGuardianSampleSummary;
}

function sha256Hex(value: string | Buffer): string {
  return createHash("sha256").update(value).digest("hex");
}

function timingSafeHex64Equal(a: string, b: string): boolean {
  if (!HEX_64_RE.test(a) || !HEX_64_RE.test(b)) return false;
  return timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex"));
}

const perHomeExecutionTail = new Map<string, Promise<void>>();

async function withLiveGuardianHomeLock<T>(liveGuardianHome: string, task: () => Promise<T>): Promise<T> {
  const prev = perHomeExecutionTail.get(liveGuardianHome) ?? Promise.resolve();
  let release!: () => void;
  const current = new Promise<void>((res) => {
    release = res;
  });
  const chained = prev.catch(() => undefined).then(() => current);
  perHomeExecutionTail.set(liveGuardianHome, chained);
  await prev.catch(() => undefined);
  try {
    return await task();
  } finally {
    release();
    if (perHomeExecutionTail.get(liveGuardianHome) === chained) {
      perHomeExecutionTail.delete(liveGuardianHome);
    }
  }
}

function reject(code: string, status: 400 | 403 | 409 = 409): never {
  throw new TrafficControlDomainError(status, code);
}

function parseIsolatedPort(raw: unknown): number {
  if (raw === undefined || raw === null || raw === "") {
    return DEFAULT_ISOLATED_MENU_PORT;
  }
  const num = typeof raw === "number" ? raw : Number.parseInt(String(raw).trim(), 10);
  if (
    !Number.isSafeInteger(num) ||
    num < 1024 ||
    num > 65_535 ||
    num === SHARED_PROD_MENU_PORT ||
    num === SHARED_MENU_DISPATCHER_PORT
  ) {
    reject("live_guardian_sample_invalid_isolated_menu_port", 400);
  }
  return num;
}

function assertSafeAbsoluteHomeDir(rawHome: string): string {
  const trimmed = rawHome.trim();
  if (!trimmed || !isAbsolute(trimmed) || trimmed.includes("\0")) {
    reject("live_guardian_sample_home_invalid", 400);
  }
  const normalized = resolve(trimmed);
  if (normalized === "/" || normalized.length < 6) {
    reject("live_guardian_sample_home_invalid", 400);
  }
  for (const forbidden of FORBIDDEN_HOME_PREFIXES) {
    if (normalized === forbidden || normalized.startsWith(`${forbidden}/`)) {
      reject("live_guardian_sample_home_forbidden", 403);
    }
  }
  if (existsSync(normalized)) {
    const lst = lstatSync(normalized);
    if (lst.isSymbolicLink() || !lst.isDirectory()) {
      reject("live_guardian_sample_home_invalid", 400);
    }
    return realpathSync(normalized);
  }
  mkdirSync(normalized, { recursive: true, mode: 0o700 });
  return realpathSync(normalized);
}

function assertManagedOnboardScript(rawScriptPath: string): string {
  const trimmed = rawScriptPath.trim();
  if (!trimmed || !isAbsolute(trimmed) || trimmed.includes("\0")) {
    reject("live_guardian_sample_script_invalid", 400);
  }
  const resolved = resolve(trimmed);
  if (basename(resolved) !== "onboard_vip_customer.py") {
    reject("live_guardian_sample_script_invalid", 400);
  }
  if (!existsSync(resolved)) {
    reject("live_guardian_sample_script_missing", 409);
  }
  const st = lstatSync(resolved);
  if (st.isSymbolicLink() || !st.isFile()) {
    reject("live_guardian_sample_script_invalid", 400);
  }
  const realScript = realpathSync(resolved);
  const copyRoot = dirname(dirname(realScript));
  const tplDir = join(copyRoot, "templates", "vip-workspace");
  for (const tpl of REQUIRED_WORKSPACE_TEMPLATES) {
    if (!existsSync(join(tplDir, tpl))) {
      reject("live_guardian_sample_templates_missing", 409);
    }
  }
  return realScript;
}

function assertPythonBin(rawPythonBin: string): string {
  const trimmed = rawPythonBin.trim();
  if (!trimmed || !isAbsolute(trimmed) || trimmed.includes("\0")) {
    reject("live_guardian_sample_python_invalid", 400);
  }
  if (!existsSync(trimmed)) {
    reject("live_guardian_sample_python_missing", 409);
  }
  return trimmed;
}

function validateAdminOpenIds(raw: readonly string[] | undefined, code: string): readonly string[] {
  if (!raw || raw.length === 0) return Object.freeze([]);
  if (!Array.isArray(raw) || raw.length > 16) reject(code, 400);
  const out: string[] = [];
  const seen = new Set<string>();
  for (const item of raw) {
    if (typeof item !== "string") reject(code, 400);
    const trimmed = item.trim();
    if (!SAFE_OPEN_ID_RE.test(trimmed)) reject(code, 400);
    if (!seen.has(trimmed)) {
      seen.add(trimmed);
      out.push(trimmed);
    }
  }
  return Object.freeze(out);
}

function validateOptionalHex64(raw: string | null | undefined, code: string): string | null {
  if (raw === undefined || raw === null || raw.trim() === "") return null;
  const normalized = raw.trim().toLowerCase();
  if (!HEX_64_RE.test(normalized)) reject(code, 400);
  return normalized;
}

function validateOptionalBotName(raw: string | null | undefined, code: string): string | null {
  if (raw === undefined || raw === null || raw.trim() === "") return null;
  const trimmed = raw.trim();
  if (!SAFE_BOT_NAME_RE.test(trimmed)) reject(code, 400);
  return trimmed;
}

function validatePreboundOrderBindings(
  rawBindings: readonly LiveGuardianPreboundOrderBinding[] | undefined,
): readonly LiveGuardianPreboundOrderBinding[] {
  if (!rawBindings || rawBindings.length === 0) {
    return Object.freeze([]);
  }
  const seenAccounts = new Set<number>();
  const seenClientIds = new Set<string>();
  const seenChatShas = new Set<string>();
  const seenMenuPorts = new Set<number>();
  const validated: LiveGuardianPreboundOrderBinding[] = [];
  for (const item of rawBindings) {
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      reject("live_guardian_sample_bindings_invalid", 400);
    }
    const accountId = item.accountId;
    const generation = item.generation;
    const deliveryId = typeof item.deliveryId === "string" ? item.deliveryId.trim() : "";
    const clientId = typeof item.clientId === "string" ? item.clientId.trim().toLowerCase() : "";
    const chatIdSha256 = typeof item.chatIdSha256 === "string" ? item.chatIdSha256.trim().toLowerCase() : "";
    const mode = item.mode;
    if (
      !Number.isSafeInteger(accountId) ||
      accountId < 1 ||
      !Number.isSafeInteger(generation) ||
      generation < 1 ||
      !UUID_RE.test(deliveryId) ||
      !SAFE_CID_RE.test(clientId) ||
      !HEX_64_RE.test(chatIdSha256) ||
      (mode !== "adopt_existing_readonly" && mode !== "managed_local_new")
    ) {
      reject("live_guardian_sample_bindings_invalid", 400);
    }
    const adminOpenIds = validateAdminOpenIds(item.adminOpenIds, "live_guardian_sample_bindings_invalid");
    const appIdSha256 = validateOptionalHex64(item.appIdSha256, "live_guardian_sample_bindings_invalid");
    const expectedBotName = validateOptionalBotName(item.expectedBotName, "live_guardian_sample_bindings_invalid");
    const isolatedMenuPort =
      item.isolatedMenuPort !== undefined && item.isolatedMenuPort !== null
        ? parseIsolatedPort(item.isolatedMenuPort)
        : undefined;
    if (item.allowAutoClaimGroup !== undefined && typeof item.allowAutoClaimGroup !== "boolean") {
      reject("live_guardian_sample_bindings_invalid", 400);
    }
    const allowAutoClaimGroup = item.allowAutoClaimGroup === true;
    if (mode === "adopt_existing_readonly" && allowAutoClaimGroup) {
      reject("live_guardian_sample_bindings_invalid", 400);
    }
    if (seenAccounts.has(accountId) || seenClientIds.has(clientId) || seenChatShas.has(chatIdSha256)) {
      reject("live_guardian_sample_bindings_duplicate", 409);
    }
    if (isolatedMenuPort !== undefined) {
      if (seenMenuPorts.has(isolatedMenuPort)) {
        reject("live_guardian_sample_menu_port_conflict", 409);
      }
      seenMenuPorts.add(isolatedMenuPort);
    }
    seenAccounts.add(accountId);
    seenClientIds.add(clientId);
    seenChatShas.add(chatIdSha256);
    validated.push(
      Object.freeze({
        accountId,
        deliveryId,
        generation,
        clientId,
        chatIdSha256,
        mode,
        ...(adminOpenIds.length > 0 ? { adminOpenIds } : {}),
        ...(appIdSha256 !== null ? { appIdSha256 } : {}),
        ...(expectedBotName !== null ? { expectedBotName } : {}),
        ...(isolatedMenuPort !== undefined ? { isolatedMenuPort } : {}),
        ...(allowAutoClaimGroup ? { allowAutoClaimGroup: true } : {}),
      }),
    );
  }
  return Object.freeze(validated);
}

function validateBindingsFilePathCandidate(rawPath: string | null | undefined): string | null {
  if (rawPath === undefined || rawPath === null || rawPath.trim() === "") {
    return null;
  }
  const trimmed = rawPath.trim();
  if (!isAbsolute(trimmed) || trimmed.includes("\0") || trimmed.includes("..")) {
    reject("live_guardian_sample_bindings_invalid", 400);
  }
  const normalized = resolve(trimmed);
  for (const forbidden of FORBIDDEN_HOME_PREFIXES) {
    if (normalized === forbidden || normalized.startsWith(`${forbidden}/`)) {
      reject("live_guardian_sample_bindings_forbidden", 403);
    }
  }
  return normalized;
}

function readSealedBindingsFile(fullPath: string): readonly LiveGuardianPreboundOrderBinding[] {
  const trimmed = fullPath.trim();
  if (!trimmed || !isAbsolute(trimmed) || trimmed.includes("\0") || trimmed.includes("..")) {
    reject("live_guardian_sample_bindings_invalid", 400);
  }
  const normalized = resolve(trimmed);
  for (const forbidden of FORBIDDEN_HOME_PREFIXES) {
    if (normalized === forbidden || normalized.startsWith(`${forbidden}/`)) {
      reject("live_guardian_sample_bindings_forbidden", 403);
    }
  }
  let st;
  try {
    st = lstatSync(normalized);
  } catch {
    reject("live_guardian_sample_bindings_missing", 409);
  }
  if (
    !st.isFile() ||
    st.isSymbolicLink() ||
    st.nlink !== 1 ||
    (st.mode & 0o777) !== 0o600 ||
    (typeof process.getuid === "function" && st.uid !== process.getuid()) ||
    st.size < 2 ||
    st.size > MAX_BINDINGS_FILE_BYTES
  ) {
    reject("live_guardian_sample_bindings_untrusted", 409);
  }
  let rawText = "";
  const fd = openSync(normalized, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const fst = fstatSync(fd);
    if (!fst.isFile() || (fst.mode & 0o777) !== 0o600 || fst.size > MAX_BINDINGS_FILE_BYTES) {
      reject("live_guardian_sample_bindings_untrusted", 409);
    }
    rawText = readFileSync(fd, "utf8");
  } finally {
    closeSync(fd);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    reject("live_guardian_sample_bindings_invalid", 400);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    reject("live_guardian_sample_bindings_invalid", 400);
  }
  const doc = parsed as Record<string, unknown>;
  if (
    doc.kind !== LIVE_GUARDIAN_SAMPLE_BINDINGS_KIND ||
    doc.schemaVersion !== 1 ||
    !Array.isArray(doc.bindings)
  ) {
    reject("live_guardian_sample_bindings_invalid", 400);
  }
  return validatePreboundOrderBindings(doc.bindings as readonly LiveGuardianPreboundOrderBinding[]);
}

function validateAdoptedReadonlySignalPathCandidate(
  rawPath: string | null | undefined,
  liveGuardianHome: string,
): string | null {
  if (rawPath === undefined || rawPath === null || rawPath.trim() === "") {
    return null;
  }
  const trimmed = rawPath.trim();
  if (trimmed.includes("\0") || !isAbsolute(trimmed) || trimmed.split("/").includes("..")) {
    reject("live_guardian_adopted_signal_path_invalid", 400);
  }
  const resolved = resolve(trimmed);
  for (const prefix of FORBIDDEN_HOME_PREFIXES) {
    if (resolved === prefix || resolved.startsWith(`${prefix}/`)) {
      reject("live_guardian_adopted_signal_path_invalid", 400);
    }
  }
  const wsDir = join(resolve(liveGuardianHome), "vip-workspaces");
  if (
    resolved === wsDir ||
    resolved.startsWith(`${wsDir}/`) ||
    resolved.includes("/vip-workspaces/")
  ) {
    reject("live_guardian_adopted_signal_path_invalid", 400);
  }
  const parent = dirname(resolved);
  const base = basename(resolved);
  if (!base || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,120}\.json$/.test(base) || base.includes("..")) {
    reject("live_guardian_adopted_signal_path_invalid", 400);
  }
  let parentStat: ReturnType<typeof lstatSync>;
  try {
    parentStat = lstatSync(parent);
  } catch {
    reject("live_guardian_adopted_signal_dir_missing", 409);
  }
  const uid = process.getuid?.();
  if (
    parentStat.isSymbolicLink() ||
    !parentStat.isDirectory() ||
    (uid !== undefined && parentStat.uid !== uid) ||
    (parentStat.mode & 0o777) !== 0o700
  ) {
    reject("live_guardian_adopted_signal_dir_untrusted", 409);
  }
  const realParent = realpathSync(parent);
  const canonicalTarget = join(realParent, base);
  if (pathExistsOrSymlink(canonicalTarget)) {
    const st = lstatSync(canonicalTarget);
    if (
      st.isSymbolicLink() ||
      !st.isFile() ||
      (uid !== undefined && st.uid !== uid) ||
      (st.mode & 0o777) !== 0o600
    ) {
      reject("live_guardian_adopted_signal_untrusted", 409);
    }
  }
  return canonicalTarget;
}

function validateOptionalSharedPublicMenuBaseUrl(rawUrl: string | null | undefined): string | null {
  if (rawUrl === undefined || rawUrl === null || rawUrl.trim() === "") {
    return null;
  }
  const trimmed = rawUrl.trim().replace(/\/+$/, "").toLowerCase();
  const match = PUBLIC_HTTPS_MENU_BASE_RE.exec(trimmed);
  if (!match) {
    reject("live_guardian_shared_public_menu_url_invalid", 400);
  }
  const hostOnly = match[1]!;
  const portPart = match[2];
  if (
    IPV4_RE.test(hostOnly) ||
    hostOnly === "localhost" ||
    hostOnly.endsWith(".localhost") ||
    hostOnly.endsWith(".invalid")
  ) {
    reject("live_guardian_shared_public_menu_url_invalid", 400);
  }
  if (portPart !== undefined) {
    const pNum = Number.parseInt(portPart, 10);
    if (!Number.isSafeInteger(pNum) || pNum < 1 || pNum > 65_535) {
      reject("live_guardian_shared_public_menu_url_invalid", 400);
    }
  }
  return trimmed;
}

function validateSharedMenuRoutesPathCandidate(
  rawPath: string | null | undefined,
  liveGuardianHome: string,
): string | null {
  if (rawPath === undefined || rawPath === null || rawPath.trim() === "") {
    return null;
  }
  const trimmed = rawPath.trim();
  if (trimmed.includes("\0") || !isAbsolute(trimmed) || trimmed.split("/").includes("..")) {
    reject("live_guardian_shared_menu_routes_path_invalid", 400);
  }
  const resolved = resolve(trimmed);
  for (const prefix of FORBIDDEN_HOME_PREFIXES) {
    if (resolved === prefix || resolved.startsWith(`${prefix}/`)) {
      reject("live_guardian_shared_menu_routes_path_invalid", 400);
    }
  }
  const wsDir = join(resolve(liveGuardianHome), "vip-workspaces");
  if (
    resolved === wsDir ||
    resolved.startsWith(`${wsDir}/`) ||
    resolved.includes("/vip-workspaces/")
  ) {
    reject("live_guardian_shared_menu_routes_path_invalid", 400);
  }
  const parent = dirname(resolved);
  const base = basename(resolved);
  if (!base || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,120}\.json$/.test(base) || base.includes("..")) {
    reject("live_guardian_shared_menu_routes_path_invalid", 400);
  }
  let parentStat: ReturnType<typeof lstatSync>;
  try {
    parentStat = lstatSync(parent);
  } catch {
    reject("live_guardian_shared_menu_routes_dir_missing", 409);
  }
  const uid = process.getuid?.();
  if (
    parentStat.isSymbolicLink() ||
    !parentStat.isDirectory() ||
    (uid !== undefined && parentStat.uid !== uid) ||
    (parentStat.mode & 0o777) !== 0o700
  ) {
    reject("live_guardian_shared_menu_routes_dir_untrusted", 409);
  }
  const realParent = realpathSync(parent);
  const canonicalTarget = join(realParent, base);
  if (pathExistsOrSymlink(canonicalTarget)) {
    const st = lstatSync(canonicalTarget);
    if (
      st.isSymbolicLink() ||
      !st.isFile() ||
      st.nlink !== 1 ||
      (uid !== undefined && st.uid !== uid) ||
      (st.mode & 0o777) !== 0o600 ||
      st.size <= 0 ||
      st.size > MAX_BINDINGS_FILE_BYTES
    ) {
      reject("live_guardian_shared_menu_routes_untrusted", 409);
    }
  }
  return canonicalTarget;
}

interface SharedMenuRouteEntry {
  readonly client_id: string;
  readonly loopback_host: "127.0.0.1";
  readonly loopback_port: number;
  readonly binding_mode: "adopted_existing_readonly" | "managed_local_new";
  readonly account_id: number;
  readonly delivery_id: string;
  readonly generation: number;
  readonly menu_path_prefix: string;
}

interface SharedMenuRoutesManifest {
  readonly schema_version: 1;
  readonly kind: typeof LIVE_GUARDIAN_SHARED_MENU_ROUTES_KIND;
  readonly listen_host: "127.0.0.1";
  readonly listen_port: number;
  readonly public_menu_base_url: string;
  readonly routes: Readonly<Record<string, SharedMenuRouteEntry>>;
}

function readSharedMenuRoutesManifest(
  rawPath: string,
  liveGuardianHome: string,
): SharedMenuRoutesManifest | null {
  const verifiedPath = validateSharedMenuRoutesPathCandidate(rawPath, liveGuardianHome);
  if (!verifiedPath || !pathExistsOrSymlink(verifiedPath)) {
    return null;
  }
  const uid = process.getuid?.();
  const fd = openSync(verifiedPath, constants.O_RDONLY | constants.O_NOFOLLOW);
  let rawText = "";
  try {
    const fst = fstatSync(fd);
    if (
      !fst.isFile() ||
      fst.nlink !== 1 ||
      (uid !== undefined && fst.uid !== uid) ||
      (fst.mode & 0o777) !== 0o600 ||
      fst.size <= 0 ||
      fst.size > MAX_BINDINGS_FILE_BYTES
    ) {
      reject("live_guardian_shared_menu_routes_untrusted", 409);
    }
    rawText = readFileSync(fd, "utf8");
  } finally {
    closeSync(fd);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    reject("live_guardian_shared_menu_routes_invalid", 409);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    reject("live_guardian_shared_menu_routes_invalid", 409);
  }
  const doc = parsed as Record<string, unknown>;
  const listenPort = typeof doc.listen_port === "number" ? doc.listen_port : SHARED_MENU_DISPATCHER_PORT;
  if (
    doc.schema_version !== 1 ||
    doc.kind !== LIVE_GUARDIAN_SHARED_MENU_ROUTES_KIND ||
    doc.listen_host !== "127.0.0.1" ||
    !Number.isSafeInteger(listenPort) ||
    listenPort < 1024 ||
    listenPort > 65_535 ||
    listenPort === SHARED_PROD_MENU_PORT ||
    typeof doc.public_menu_base_url !== "string"
  ) {
    reject("live_guardian_shared_menu_routes_invalid", 409);
  }
  const pubUrl = validateOptionalSharedPublicMenuBaseUrl(doc.public_menu_base_url);
  if (!pubUrl) {
    reject("live_guardian_shared_menu_routes_invalid", 409);
  }
  const rawRoutes = doc.routes;
  if (!rawRoutes || typeof rawRoutes !== "object" || Array.isArray(rawRoutes)) {
    reject("live_guardian_shared_menu_routes_invalid", 409);
  }
  const routesOut: Record<string, SharedMenuRouteEntry> = {};
  const seenPorts = new Set<number>();
  for (const [keyCid, val] of Object.entries(rawRoutes as Record<string, unknown>)) {
    if (!SAFE_CID_RE.test(keyCid) || !val || typeof val !== "object" || Array.isArray(val)) {
      reject("live_guardian_shared_menu_routes_invalid", 409);
    }
    const r = val as Record<string, unknown>;
    const port = r.loopback_port;
    const mode = r.binding_mode;
    const acct = r.account_id;
    const deliv = typeof r.delivery_id === "string" ? r.delivery_id.trim().toLowerCase() : "";
    const gen = r.generation;
    if (
      r.client_id !== keyCid ||
      r.loopback_host !== "127.0.0.1" ||
      typeof port !== "number" ||
      !Number.isSafeInteger(port) ||
      port < 1024 ||
      port > 65_535 ||
      port === SHARED_PROD_MENU_PORT ||
      port === SHARED_MENU_DISPATCHER_PORT ||
      port === listenPort ||
      (mode !== "adopted_existing_readonly" && mode !== "managed_local_new") ||
      typeof acct !== "number" ||
      !Number.isSafeInteger(acct) ||
      acct < 1 ||
      !UUID_RE.test(deliv) ||
      typeof gen !== "number" ||
      !Number.isSafeInteger(gen) ||
      gen < 1
    ) {
      reject("live_guardian_shared_menu_routes_invalid", 409);
    }
    if (seenPorts.has(port)) {
      reject("live_guardian_shared_menu_route_conflict", 409);
    }
    seenPorts.add(port);
    routesOut[keyCid] = {
      client_id: keyCid,
      loopback_host: "127.0.0.1",
      loopback_port: port,
      binding_mode: mode,
      account_id: acct,
      delivery_id: deliv,
      generation: gen,
      menu_path_prefix: `/feishu-menu/${keyCid}/`,
    };
  }
  return {
    schema_version: 1,
    kind: LIVE_GUARDIAN_SHARED_MENU_ROUTES_KIND,
    listen_host: "127.0.0.1",
    listen_port: listenPort,
    public_menu_base_url: pubUrl,
    routes: routesOut,
  };
}

function upsertSharedMenuRouteManifest(options: {
  readonly routesFilePath: string;
  readonly liveGuardianHome: string;
  readonly publicMenuBaseUrl: string;
  readonly entry: SharedMenuRouteEntry;
}): { readonly written: boolean } {
  const verifiedPath = validateSharedMenuRoutesPathCandidate(options.routesFilePath, options.liveGuardianHome);
  if (!verifiedPath) {
    reject("live_guardian_shared_menu_routes_path_invalid", 400);
  }
  const existing = readSharedMenuRoutesManifest(verifiedPath, options.liveGuardianHome);
  if (existing && existing.public_menu_base_url !== options.publicMenuBaseUrl) {
    reject("live_guardian_shared_menu_base_url_conflict", 409);
  }
  const listenPort = existing?.listen_port ?? SHARED_MENU_DISPATCHER_PORT;
  if (
    options.entry.loopback_port === listenPort ||
    options.entry.loopback_port === SHARED_MENU_DISPATCHER_PORT ||
    options.entry.loopback_port === SHARED_PROD_MENU_PORT
  ) {
    reject("live_guardian_sample_invalid_isolated_menu_port", 400);
  }
  const merged: Record<string, SharedMenuRouteEntry> = { ...(existing?.routes ?? {}) };
  for (const [otherCid, otherRoute] of Object.entries(merged)) {
    if (otherCid !== options.entry.client_id && otherRoute.loopback_port === options.entry.loopback_port) {
      reject("live_guardian_shared_menu_route_conflict", 409);
    }
  }
  merged[options.entry.client_id] = options.entry;
  const sortedRoutes: Record<string, SharedMenuRouteEntry> = {};
  for (const k of Object.keys(merged).sort()) {
    sortedRoutes[k] = merged[k]!;
  }
  const nextDoc: SharedMenuRoutesManifest = {
    schema_version: 1,
    kind: LIVE_GUARDIAN_SHARED_MENU_ROUTES_KIND,
    listen_host: "127.0.0.1",
    listen_port: listenPort,
    public_menu_base_url: options.publicMenuBaseUrl,
    routes: sortedRoutes,
  };
  const serialized = `${JSON.stringify(nextDoc, null, 2)}\n`;
  if (pathExistsOrSymlink(verifiedPath)) {
    const prevRaw = readFileSync(verifiedPath, "utf8");
    if (prevRaw === serialized) {
      return { written: false };
    }
  }
  const parent = dirname(verifiedPath);
  const tmpPath = join(parent, `.${basename(verifiedPath)}.tmp.${process.pid}.${randomUUID()}`);
  const openFlags =
    constants.O_WRONLY |
    constants.O_CREAT |
    constants.O_EXCL |
    (typeof constants.O_NOFOLLOW === "number" ? constants.O_NOFOLLOW : 0);
  let fd = -1;
  try {
    fd = openSync(tmpPath, openFlags, 0o600);
    writeFileSync(fd, serialized, "utf8");
    fsyncSync(fd);
    closeSync(fd);
    fd = -1;
    chmodSync(tmpPath, 0o600);
    renameSync(tmpPath, verifiedPath);
    return { written: true };
  } catch {
    if (fd >= 0) {
      try {
        closeSync(fd);
      } catch {
        // ignore
      }
    }
    try {
      if (pathExistsOrSymlink(tmpPath)) {
        unlinkSync(tmpPath);
      }
    } catch {
      // ignore
    }
    reject("live_guardian_shared_menu_routes_write_failed", 409);
  }
}

function validatePrivate0600ControlFile(
  rawPath: string | null | undefined,
  liveGuardianHome: string,
  invalidCode: string,
  untrustedCode: string,
): string {
  if (!rawPath || !rawPath.trim()) {
    reject(invalidCode, 400);
  }
  const trimmed = rawPath.trim();
  if (trimmed.includes("\0") || !isAbsolute(trimmed) || trimmed.split("/").includes("..")) {
    reject(invalidCode, 400);
  }
  const resolved = resolve(trimmed);
  for (const prefix of FORBIDDEN_HOME_PREFIXES) {
    if (resolved === prefix || resolved.startsWith(`${prefix}/`)) {
      reject(invalidCode, 400);
    }
  }
  const wsDir = join(resolve(liveGuardianHome), "vip-workspaces");
  if (resolved === wsDir || resolved.startsWith(`${wsDir}/`) || resolved.includes("/vip-workspaces/")) {
    reject(invalidCode, 400);
  }
  const parent = dirname(resolved);
  const uid = process.getuid?.();
  let pStat: ReturnType<typeof lstatSync>;
  try {
    pStat = lstatSync(parent);
  } catch {
    reject(untrustedCode, 409);
  }
  if (
    pStat.isSymbolicLink() ||
    !pStat.isDirectory() ||
    (uid !== undefined && pStat.uid !== uid) ||
    (pStat.mode & 0o777) !== 0o700
  ) {
    reject(untrustedCode, 409);
  }
  const canonical = join(realpathSync(parent), basename(resolved));
  let fStat: ReturnType<typeof lstatSync>;
  try {
    fStat = lstatSync(canonical);
  } catch {
    reject(untrustedCode, 409);
  }
  if (
    fStat.isSymbolicLink() ||
    !fStat.isFile() ||
    fStat.nlink !== 1 ||
    (uid !== undefined && fStat.uid !== uid) ||
    (fStat.mode & 0o777) !== 0o600 ||
    fStat.size <= 0 ||
    fStat.size > 65_536
  ) {
    reject(untrustedCode, 409);
  }
  return canonical;
}

function verifyKnownHostsPinStrict(
  knownHostsPath: string,
  sshHost: string,
  sshPort: number,
  expectedHostKeySha256: string,
): void {
  const uid = process.getuid?.();
  let rawText = "";
  const fd = openSync(knownHostsPath, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const fst = fstatSync(fd);
    if (
      !fst.isFile() ||
      fst.nlink !== 1 ||
      (uid !== undefined && fst.uid !== uid) ||
      (fst.mode & 0o777) !== 0o600 ||
      fst.size <= 0 ||
      fst.size > 65_536
    ) {
      reject("live_guardian_remote_known_hosts_untrusted", 409);
    }
    rawText = readFileSync(fd, "utf8");
  } finally {
    closeSync(fd);
  }
  const targetKey = sshPort === 22 ? sshHost : `[${sshHost}]:${sshPort}`;
  let matchedExact = 0;
  for (const rawLine of rawText.split(/\r?\n/)) {
    const ln = rawLine.trim();
    if (!ln || ln.startsWith("#")) continue;
    const parts = ln.split(/\s+/);
    if (parts[0]?.startsWith("@")) {
      reject("live_guardian_remote_known_hosts_marker_forbidden", 409);
    }
    if (parts.length < 3) {
      reject("live_guardian_remote_known_hosts_invalid", 409);
    }
    const pats = parts[0]!;
    if (pats.includes("*") || pats.includes("?") || pats.includes("!")) {
      reject("live_guardian_remote_known_hosts_wildcard_forbidden", 409);
    }
    const hosts = pats.split(",");
    if (!hosts.includes(targetKey)) continue;
    const keyType = parts[1]!;
    const keyB64 = parts[2]!;
    if (!ALLOWED_SSH_HOSTKEY_TYPES.has(keyType)) {
      reject("live_guardian_remote_known_hosts_keytype_disallowed", 409);
    }
    const blob = Buffer.from(keyB64, "base64");
    if (blob.length < 16 || blob.toString("base64").replace(/=+$/, "") !== keyB64.replace(/=+$/, "")) {
      reject("live_guardian_remote_known_hosts_key_corrupt", 409);
    }
    const fpHex = sha256Hex(blob);
    if (!timingSafeHex64Equal(fpHex, expectedHostKeySha256)) {
      reject("live_guardian_remote_known_hosts_pin_mismatch", 409);
    }
    matchedExact += 1;
    if (matchedExact > 1) {
      reject("live_guardian_remote_known_hosts_multiple_keys_forbidden", 409);
    }
  }
  if (matchedExact !== 1) {
    reject("live_guardian_remote_known_hosts_pin_missing", 409);
  }
}

function validateSharedMenuRemoteSyncConfig(
  raw: SharedMenuRemoteSyncConfigInput | null | undefined,
  options: {
    readonly liveGuardianHome: string;
    readonly sharedPublicMenuBaseUrl: string | null;
    readonly sharedMenuRoutesFilePath: string | null;
    readonly nodeEnv?: RuntimeEnvironment;
    readonly noRemoteWrites: boolean;
  },
): TrustedSharedMenuRemoteSyncConfig | null {
  if (!raw || raw.enabled !== true) {
    return null;
  }
  if (options.sharedMenuRoutesFilePath !== null) {
    reject("live_guardian_shared_menu_mode_conflict", 400);
  }
  if (!options.sharedPublicMenuBaseUrl) {
    reject("live_guardian_shared_public_menu_url_required", 400);
  }
  const sshBin = (raw.sshBin ?? "/usr/bin/ssh").trim();
  if (!ALLOWED_SSH_BINS.has(sshBin)) {
    reject("live_guardian_remote_ssh_bin_forbidden", 400);
  }
  if (!raw.testExecutor) {
    if (!existsSync(sshBin) || lstatSync(sshBin).isSymbolicLink()) {
      reject("live_guardian_remote_ssh_bin_missing", 409);
    }
  }
  const sshHost = (raw.sshHost ?? "").trim();
  if (!SAFE_SSH_HOST_RE.test(sshHost) || sshHost.startsWith("-")) {
    reject("live_guardian_remote_ssh_host_invalid", 400);
  }
  const sshUser = (raw.sshUser ?? "").trim();
  if (!SAFE_SSH_USER_RE.test(sshUser)) {
    reject("live_guardian_remote_ssh_user_invalid", 400);
  }
  const sshPort = raw.sshPort ?? 22;
  if (!Number.isSafeInteger(sshPort) || sshPort < 1 || sshPort > 65_535) {
    reject("live_guardian_remote_ssh_port_invalid", 400);
  }
  const expectedHostKeySha256 = (raw.expectedHostKeySha256 ?? "").trim().toLowerCase();
  if (!HEX_64_RE.test(expectedHostKeySha256)) {
    reject("live_guardian_remote_ssh_host_key_sha_invalid", 400);
  }
  const timeoutMs = raw.timeoutMs ?? 12_000;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1_000 || timeoutMs > 30_000) {
    reject("live_guardian_remote_ssh_timeout_invalid", 400);
  }
  const identityFilePath = validatePrivate0600ControlFile(
    raw.identityFilePath,
    options.liveGuardianHome,
    "live_guardian_remote_ssh_identity_invalid",
    "live_guardian_remote_ssh_identity_untrusted",
  );
  const knownHostsFilePath = validatePrivate0600ControlFile(
    raw.knownHostsFilePath,
    options.liveGuardianHome,
    "live_guardian_remote_known_hosts_invalid",
    "live_guardian_remote_known_hosts_untrusted",
  );
  verifyKnownHostsPinStrict(knownHostsFilePath, sshHost, sshPort, expectedHostKeySha256);

  if (raw.testExecutor !== undefined) {
    if (options.nodeEnv !== "test" || options.noRemoteWrites !== true || typeof raw.testExecutor !== "function") {
      reject("live_guardian_remote_test_executor_forbidden", 403);
    }
  }
  return Object.freeze({
    enabled: true,
    sshBin,
    sshHost,
    sshPort,
    sshUser,
    identityFilePath,
    knownHostsFilePath,
    expectedHostKeySha256,
    timeoutMs,
    ...(raw.testExecutor ? { testExecutor: raw.testExecutor } : {}),
  });
}

function validateFnosDeployRemoteSyncConfig(
  raw: SharedMenuRemoteSyncConfigInput | null | undefined,
  options: {
    readonly liveGuardianHome: string;
    readonly sharedPublicMenuBaseUrl: string | null;
    readonly sharedMenuRoutesFilePath: string | null;
    readonly sharedMenuRemoteSync: TrustedSharedMenuRemoteSyncConfig | null;
    readonly nodeEnv?: RuntimeEnvironment;
    readonly noRemoteWrites: boolean;
  },
): TrustedSharedMenuRemoteSyncConfig | null {
  if (!raw || raw.enabled !== true) {
    return null;
  }
  if (options.sharedMenuRoutesFilePath !== null) {
    reject("live_guardian_fnos_deploy_mode_conflict", 400);
  }
  if (!options.sharedPublicMenuBaseUrl) {
    reject("live_guardian_fnos_deploy_shared_public_menu_url_required", 400);
  }
  const sshBin = (raw.sshBin ?? "/usr/bin/ssh").trim();
  if (!ALLOWED_SSH_BINS.has(sshBin)) {
    reject("live_guardian_fnos_deploy_ssh_bin_forbidden", 400);
  }
  if (!raw.testExecutor) {
    if (!existsSync(sshBin) || lstatSync(sshBin).isSymbolicLink()) {
      reject("live_guardian_fnos_deploy_ssh_bin_missing", 409);
    }
  }
  const sshHost = (raw.sshHost ?? "").trim();
  if (!SAFE_SSH_HOST_RE.test(sshHost) || sshHost.startsWith("-")) {
    reject("live_guardian_fnos_deploy_ssh_host_invalid", 400);
  }
  const sshUser = (raw.sshUser ?? "").trim();
  if (!SAFE_SSH_USER_RE.test(sshUser) && !SAFE_FNOS_NUMERIC_SSH_USER_RE.test(sshUser)) {
    reject("live_guardian_fnos_deploy_ssh_user_invalid", 400);
  }
  const sshPort = raw.sshPort ?? 22;
  if (!Number.isSafeInteger(sshPort) || sshPort < 1 || sshPort > 65_535) {
    reject("live_guardian_fnos_deploy_ssh_port_invalid", 400);
  }
  const expectedHostKeySha256 = (raw.expectedHostKeySha256 ?? "").trim().toLowerCase();
  if (!HEX_64_RE.test(expectedHostKeySha256)) {
    reject("live_guardian_fnos_deploy_ssh_host_key_sha_invalid", 400);
  }
  const timeoutMs = raw.timeoutMs ?? 15_000;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1_000 || timeoutMs > 30_000) {
    reject("live_guardian_fnos_deploy_ssh_timeout_invalid", 400);
  }
  const identityFilePath = validatePrivate0600ControlFile(
    raw.identityFilePath,
    options.liveGuardianHome,
    "live_guardian_fnos_deploy_ssh_identity_invalid",
    "live_guardian_fnos_deploy_ssh_identity_untrusted",
  );
  // Strict key-role separation: deploy-only identity MUST NEVER reuse the route-only SSH key!
  if (
    options.sharedMenuRemoteSync &&
    identityFilePath === options.sharedMenuRemoteSync.identityFilePath
  ) {
    reject("live_guardian_fnos_deploy_ssh_identity_reused_forbidden", 409);
  }
  const knownHostsFilePath = validatePrivate0600ControlFile(
    raw.knownHostsFilePath,
    options.liveGuardianHome,
    "live_guardian_fnos_deploy_known_hosts_invalid",
    "live_guardian_fnos_deploy_known_hosts_untrusted",
  );
  verifyKnownHostsPinStrict(knownHostsFilePath, sshHost, sshPort, expectedHostKeySha256);

  if (raw.testExecutor !== undefined) {
    if (options.nodeEnv !== "test" || options.noRemoteWrites !== true || typeof raw.testExecutor !== "function") {
      reject("live_guardian_fnos_deploy_test_executor_forbidden", 403);
    }
  }
  return Object.freeze({
    enabled: true,
    sshBin,
    sshHost,
    sshPort,
    sshUser,
    identityFilePath,
    knownHostsFilePath,
    expectedHostKeySha256,
    timeoutMs,
    ...(raw.testExecutor ? { testExecutor: raw.testExecutor } : {}),
  });
}

function formatNowCst(now: Date): string {
  const cst = new Date(now.getTime() + 8 * 3600 * 1000);
  const p = (n: number) => String(n).padStart(2, "0");
  return `${cst.getUTCFullYear()}-${p(cst.getUTCMonth() + 1)}-${p(cst.getUTCDate())} ${p(cst.getUTCHours())}:${p(cst.getUTCMinutes())}:${p(cst.getUTCSeconds())}`;
}

function canonicalJsonString(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJsonString(item)).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  const pairs: string[] = [];
  for (const key of keys) {
    if (obj[key] !== undefined) {
      pairs.push(`${JSON.stringify(key)}:${canonicalJsonString(obj[key])}`);
    }
  }
  return `{${pairs.join(",")}}`;
}

function assertFnosDeployUnitSecretFree(value: unknown): void {
  if (typeof value === "string") {
    if (FNOS_DEPLOY_UNIT_FORBIDDEN_TEXT_RE.test(value)) {
      reject("live_guardian_fnos_deploy_unit_secret_forbidden", 409);
    }
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      assertFnosDeployUnitSecretFree(item);
    }
    return;
  }
  if (value && typeof value === "object") {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (FNOS_DEPLOY_UNIT_FORBIDDEN_KEYS.has(k.toLowerCase())) {
        reject("live_guardian_fnos_deploy_unit_secret_forbidden", 409);
      }
      assertFnosDeployUnitSecretFree(v);
    }
  }
}

interface PersistedFnosTenantDeployUnitDoc {
  readonly schema_version: 1;
  readonly kind: typeof LIVE_GUARDIAN_FNOS_DEPLOY_UNIT_KIND;
  readonly binding_mode: "managed_local_new";
  readonly client_id: string;
  readonly display_name: string;
  readonly order_source: "stock_sample_evidence" | "standard_router_order";
  readonly order_scope: {
    readonly account_id: number;
    readonly delivery_id: string;
    readonly generation: number;
    readonly configuration_version: string;
    readonly device_id: string | null;
    readonly device_binding_commitment: string | null;
  };
  readonly facts_digest: string;
  readonly onboard_spec: {
    readonly e1_wg_ip: string;
    readonly e2_wg_ip: string;
    readonly relay_emails: readonly string[];
    readonly app_emails: readonly string[];
    readonly quota_gb: number;
    readonly isolated_menu_port: number;
    readonly public_menu_base_url: string | null;
    readonly menu_path_prefix: string;
    readonly chat_id_sha256: string | null;
    readonly app_id_sha256: string | null;
    readonly admin_open_ids: readonly string[];
    readonly expected_bot_name: string | null;
    readonly allow_scoped_group_auto_claim: boolean;
    readonly existing_keys_on_device: boolean;
    readonly existing_exit_wg: boolean;
    readonly existing_relay_identities: boolean;
    readonly existing_router_applied: boolean;
  };
  readonly guards: {
    readonly sample_guard_mode: true;
    readonly contains_secrets: false;
    readonly self_authorizing_forbidden: true;
    readonly route_key_cannot_install: true;
    readonly feishu_group_bind_or_menu_active: false;
    readonly ws_service_started: false;
  };
  readonly readiness: {
    readonly status:
      | "ready_for_manager_fnos_install"
      | "pending_missing_tenant_feishu_binding"
      | "pending_missing_shared_public_menu_url";
    readonly pending_items: readonly string[];
  };
  readonly unit_content_sha256: string;
  readonly generated_at_cst: string;
}

function fnosDeployUnitPath(tenantHome: string, cid: string): string {
  return join(tenantHome, "state", `fnos_deploy_unit_${cid}.json`);
}

function buildFnosTenantDeployUnitDoc(options: {
  readonly facts: DerivedOrderFacts;
  readonly isolatedMenuPort: number;
  readonly sharedPublicMenuBaseUrl: string | null;
  readonly factsDigest: string;
  readonly now: Date;
}): PersistedFnosTenantDeployUnitDoc {
  const { facts, isolatedMenuPort, sharedPublicMenuBaseUrl, factsDigest, now } = options;
  const pendingItems: string[] = [];
  if (!facts.effectiveChatIdSha256) pendingItems.push("missing_authorized_chat_id_sha256");
  if (!facts.appIdSha256) pendingItems.push("missing_authorized_app_id_sha256");
  if (facts.adminOpenIds.length === 0) pendingItems.push("missing_authorized_admin_open_ids");
  if (!facts.deviceId || !facts.deviceBindingCommitment) pendingItems.push("missing_trusted_device_binding");
  if (!sharedPublicMenuBaseUrl) pendingItems.push("missing_shared_public_menu_base_url");
  const missingFeishuBinding =
    !facts.effectiveChatIdSha256 || !facts.appIdSha256 || facts.adminOpenIds.length === 0;
  const readinessStatus:
    | "ready_for_manager_fnos_install"
    | "pending_missing_tenant_feishu_binding"
    | "pending_missing_shared_public_menu_url" = missingFeishuBinding
    ? "pending_missing_tenant_feishu_binding"
    : !sharedPublicMenuBaseUrl
      ? "pending_missing_shared_public_menu_url"
      : "ready_for_manager_fnos_install";
  pendingItems.push(
    "manager_fnos_independent_approval_required",
    "feishu_app_credentials_and_group_bind_pending",
    "fnos_ws_service_not_started",
  );

  const core = {
    schema_version: 1 as const,
    kind: LIVE_GUARDIAN_FNOS_DEPLOY_UNIT_KIND,
    binding_mode: "managed_local_new" as const,
    client_id: facts.clientId,
    display_name: facts.displayName,
    order_source: facts.orderSource,
    order_scope: {
      account_id: facts.accountId,
      delivery_id: facts.deliveryId.toLowerCase(),
      generation: facts.generation,
      configuration_version: facts.configurationVersion,
      device_id: facts.deviceId,
      device_binding_commitment: facts.deviceBindingCommitment,
    },
    facts_digest: factsDigest,
    onboard_spec: {
      e1_wg_ip: facts.e1WgIp,
      e2_wg_ip: facts.e2WgIp,
      relay_emails: [...facts.relayEmails],
      app_emails: [...facts.appEmails],
      quota_gb: facts.quotaGb,
      isolated_menu_port: isolatedMenuPort,
      public_menu_base_url: sharedPublicMenuBaseUrl,
      menu_path_prefix: `/feishu-menu/${facts.clientId}/`,
      chat_id_sha256: facts.effectiveChatIdSha256,
      app_id_sha256: facts.appIdSha256,
      admin_open_ids: [...facts.adminOpenIds],
      expected_bot_name: facts.expectedBotName,
      allow_scoped_group_auto_claim: facts.allowAutoClaimGroup,
      existing_keys_on_device: facts.existingKeysOnDevice,
      existing_exit_wg: facts.existingExitWg,
      existing_relay_identities: facts.existingRelayIdentities,
      existing_router_applied: facts.existingRouterApplied,
    },
    guards: {
      sample_guard_mode: true as const,
      contains_secrets: false as const,
      self_authorizing_forbidden: true as const,
      route_key_cannot_install: true as const,
      feishu_group_bind_or_menu_active: false as const,
      ws_service_started: false as const,
    },
    readiness: {
      status: readinessStatus,
      pending_items: pendingItems,
    },
  };
  assertFnosDeployUnitSecretFree(core);
  const contentSha = sha256Hex(canonicalJsonString(core));
  return {
    ...core,
    unit_content_sha256: contentSha,
    generated_at_cst: formatNowCst(now),
  };
}

function writeFnosTenantDeployUnit(
  tenantHome: string,
  cid: string,
  unitDoc: PersistedFnosTenantDeployUnitDoc,
): void {
  assertFnosDeployUnitSecretFree(unitDoc);
  const stateDir = join(tenantHome, "state");
  if (!existsSync(stateDir)) {
    mkdirSync(stateDir, { recursive: true, mode: 0o700 });
    chmodSync(stateDir, 0o700);
  }
  const target = fnosDeployUnitPath(tenantHome, cid);
  if (pathExistsOrSymlink(target)) {
    const st = lstatSync(target);
    if (st.isSymbolicLink() || !st.isFile()) {
      reject("live_guardian_fnos_deploy_unit_untrusted", 409);
    }
    if ((st.mode & 0o777) === 0o600 && st.size > 0 && st.size <= MAX_FNOS_DEPLOY_UNIT_BYTES) {
      const existing = readJsonFileSafe(target);
      if (
        existing &&
        existing.kind === LIVE_GUARDIAN_FNOS_DEPLOY_UNIT_KIND &&
        existing.client_id === cid &&
        typeof existing.unit_content_sha256 === "string" &&
        timingSafeHex64Equal(existing.unit_content_sha256, unitDoc.unit_content_sha256)
      ) {
        const existingCore: Record<string, unknown> = { ...existing };
        delete existingCore.unit_content_sha256;
        delete existingCore.generated_at_cst;
        if (timingSafeHex64Equal(sha256Hex(canonicalJsonString(existingCore)), unitDoc.unit_content_sha256)) {
          return;
        }
      }
    }
  }
  const tmpPath = join(stateDir, `.fnos_deploy_unit_${cid}.tmp.${process.pid}.${randomUUID()}`);
  const openFlags =
    constants.O_WRONLY |
    constants.O_CREAT |
    constants.O_EXCL |
    (typeof constants.O_NOFOLLOW === "number" ? constants.O_NOFOLLOW : 0);
  let fd = -1;
  try {
    fd = openSync(tmpPath, openFlags, 0o600);
    writeFileSync(fd, `${JSON.stringify(unitDoc, null, 2)}\n`, "utf8");
    fsyncSync(fd);
    closeSync(fd);
    fd = -1;
    chmodSync(tmpPath, 0o600);
    renameSync(tmpPath, target);
  } catch {
    if (fd >= 0) {
      try {
        closeSync(fd);
      } catch {
        // ignore
      }
    }
    try {
      if (pathExistsOrSymlink(tmpPath)) unlinkSync(tmpPath);
    } catch {
      // ignore
    }
    reject("live_guardian_fnos_deploy_unit_write_failed", 409);
  }
}

function readFnosTenantDeployUnitStatus(options: {
  readonly tenantHome: string;
  readonly tenantHomeRelPath: string;
  readonly facts: DerivedOrderFacts;
  readonly isolatedMenuPort: number;
  readonly sharedPublicMenuBaseUrl: string | null;
  readonly factsDigest: string;
  readonly now: Date;
}): LiveGuardianFnosDeployUnitSummary {
  const expected = buildFnosTenantDeployUnitDoc({
    facts: options.facts,
    isolatedMenuPort: options.isolatedMenuPort,
    sharedPublicMenuBaseUrl: options.sharedPublicMenuBaseUrl,
    factsDigest: options.factsDigest,
    now: options.now,
  });
  const relPath =
    options.tenantHomeRelPath === "."
      ? `state/fnos_deploy_unit_${options.facts.clientId}.json`
      : `${options.tenantHomeRelPath}/state/fnos_deploy_unit_${options.facts.clientId}.json`;
  const target = fnosDeployUnitPath(options.tenantHome, options.facts.clientId);
  if (!pathExistsOrSymlink(target)) {
    return Object.freeze({
      kind: LIVE_GUARDIAN_FNOS_DEPLOY_UNIT_KIND,
      status: "not_generated",
      relativePath: relPath,
      fileSha256: null,
      contentSha256: null,
      isolatedMenuPort: options.isolatedMenuPort,
      pendingItems: Object.freeze([...expected.readiness.pending_items]),
      feishuAuthOrServiceReady: false,
    });
  }
  try {
    const st = lstatSync(target);
    const uid = process.getuid?.();
    if (
      st.isSymbolicLink() ||
      !st.isFile() ||
      st.nlink !== 1 ||
      (st.mode & 0o777) !== 0o600 ||
      (uid !== undefined && st.uid !== uid) ||
      st.size <= 0 ||
      st.size > MAX_FNOS_DEPLOY_UNIT_BYTES
    ) {
      return Object.freeze({
        kind: LIVE_GUARDIAN_FNOS_DEPLOY_UNIT_KIND,
        status: "readback_mismatch",
        relativePath: relPath,
        fileSha256: null,
        contentSha256: null,
        isolatedMenuPort: options.isolatedMenuPort,
        pendingItems: Object.freeze(["deploy_unit_file_untrusted_or_symlink"]),
        feishuAuthOrServiceReady: false,
      });
    }
    const rawBuf = readFileSync(target);
    const parsedRaw = JSON.parse(rawBuf.toString("utf8")) as unknown;
    if (!parsedRaw || typeof parsedRaw !== "object" || Array.isArray(parsedRaw)) {
      throw new Error("invalid_unit_json");
    }
    const parsed = parsedRaw as Record<string, unknown>;
    const guards =
      parsed && typeof parsed.guards === "object" && parsed.guards !== null
        ? (parsed.guards as Record<string, unknown>)
        : null;
    const diskContentSha = typeof parsed.unit_content_sha256 === "string" ? parsed.unit_content_sha256 : "";
    const coreCopy: Record<string, unknown> = { ...parsed };
    delete coreCopy.unit_content_sha256;
    delete coreCopy.generated_at_cst;
    const recomputedSha = sha256Hex(canonicalJsonString(coreCopy));
    if (
      parsed.schema_version !== 1 ||
      parsed.kind !== LIVE_GUARDIAN_FNOS_DEPLOY_UNIT_KIND ||
      parsed.binding_mode !== "managed_local_new" ||
      parsed.client_id !== options.facts.clientId ||
      parsed.facts_digest !== options.factsDigest ||
      guards?.sample_guard_mode !== true ||
      guards?.contains_secrets !== false ||
      guards?.self_authorizing_forbidden !== true ||
      guards?.feishu_group_bind_or_menu_active !== false ||
      guards?.ws_service_started !== false ||
      !timingSafeHex64Equal(diskContentSha, recomputedSha) ||
      !timingSafeHex64Equal(diskContentSha, expected.unit_content_sha256)
    ) {
      return Object.freeze({
        kind: LIVE_GUARDIAN_FNOS_DEPLOY_UNIT_KIND,
        status: "readback_mismatch",
        relativePath: relPath,
        fileSha256: sha256Hex(rawBuf),
        contentSha256: HEX_64_RE.test(diskContentSha) ? diskContentSha : null,
        isolatedMenuPort: options.isolatedMenuPort,
        pendingItems: Object.freeze(["deploy_unit_stale_or_digest_mismatch"]),
        feishuAuthOrServiceReady: false,
      });
    }
    return Object.freeze({
      kind: LIVE_GUARDIAN_FNOS_DEPLOY_UNIT_KIND,
      status: expected.readiness.status,
      relativePath: relPath,
      fileSha256: sha256Hex(rawBuf),
      contentSha256: expected.unit_content_sha256,
      isolatedMenuPort: options.isolatedMenuPort,
      pendingItems: Object.freeze([...expected.readiness.pending_items]),
      feishuAuthOrServiceReady: false,
    });
  } catch {
    return Object.freeze({
      kind: LIVE_GUARDIAN_FNOS_DEPLOY_UNIT_KIND,
      status: "readback_mismatch",
      relativePath: relPath,
      fileSha256: null,
      contentSha256: null,
      isolatedMenuPort: options.isolatedMenuPort,
      pendingItems: Object.freeze(["deploy_unit_readback_failed"]),
      feishuAuthOrServiceReady: false,
    });
  }
}

interface PersistedRemoteFnosDeployReceipt {
  readonly schema_version: 1;
  readonly kind: typeof LIVE_GUARDIAN_FNOS_DEPLOY_REMOTE_STATE_KIND;
  readonly client_id: string;
  readonly account_id: number;
  readonly delivery_id: string;
  readonly generation: number;
  readonly device_id: string | null;
  readonly device_binding_commitment: string | null;
  readonly loopback_port: number;
  readonly public_menu_base_url: string;
  readonly chat_id_sha256: string | null;
  readonly app_id_sha256: string | null;
  readonly unit_file_sha256: string | null;
  readonly unit_content_sha256: string | null;
  readonly status: LiveGuardianFnosDeployRemoteStatusCode;
  readonly reason?: string;
  readonly shared_menu_route_registered: boolean;
  readonly routes_manifest_sha256: string | null;
  readonly verified_at_cst: string;
  readonly ws_service_started: false;
  readonly feishu_group_bind_or_menu_active: false;
  readonly device_online_verified: false;
  readonly remote_activated: false;
}

function remoteFnosDeployReceiptPath(tenantHome: string, cid: string): string {
  return join(tenantHome, "state", `fnos_deploy_remote_sync_${cid}.json`);
}

function writeRemoteFnosDeployReceipt(
  tenantHome: string,
  cid: string,
  receipt: PersistedRemoteFnosDeployReceipt,
): void {
  const stateDir = join(tenantHome, "state");
  if (!existsSync(stateDir)) {
    mkdirSync(stateDir, { recursive: true, mode: 0o700 });
    chmodSync(stateDir, 0o700);
  }
  const target = remoteFnosDeployReceiptPath(tenantHome, cid);
  const tmpPath = join(stateDir, `.fnos_deploy_remote_sync_${cid}.tmp.${process.pid}.${randomUUID()}`);
  const openFlags =
    constants.O_WRONLY |
    constants.O_CREAT |
    constants.O_EXCL |
    (typeof constants.O_NOFOLLOW === "number" ? constants.O_NOFOLLOW : 0);
  let fd = -1;
  try {
    fd = openSync(tmpPath, openFlags, 0o600);
    writeFileSync(fd, `${JSON.stringify(receipt, null, 2)}\n`, "utf8");
    fsyncSync(fd);
    closeSync(fd);
    fd = -1;
    chmodSync(tmpPath, 0o600);
    renameSync(tmpPath, target);
  } catch {
    if (fd >= 0) {
      try {
        closeSync(fd);
      } catch {
        // ignore
      }
    }
    try {
      if (pathExistsOrSymlink(tmpPath)) unlinkSync(tmpPath);
    } catch {
      // ignore
    }
  }
}

function readRemoteFnosDeployStatus(options: {
  readonly tenantHome: string;
  readonly cid: string;
  readonly facts: DerivedOrderFacts;
  readonly loopbackPort: number;
  readonly publicMenuBaseUrl: string;
  readonly unitFileSha256: string | null;
  readonly unitContentSha256: string | null;
}): { readonly verified: boolean; readonly routeRegistered: boolean; readonly delivery: LiveGuardianFnosDeployRemoteStatus } {
  const recPath = remoteFnosDeployReceiptPath(options.tenantHome, options.cid);
  const raw = readJsonFileSafe(recPath);
  const scopeMatches =
    raw !== null &&
    raw.schema_version === 1 &&
    raw.kind === LIVE_GUARDIAN_FNOS_DEPLOY_REMOTE_STATE_KIND &&
    raw.client_id === options.cid &&
    raw.account_id === options.facts.accountId &&
    typeof raw.delivery_id === "string" &&
    raw.delivery_id.trim().toLowerCase() === options.facts.deliveryId.toLowerCase() &&
    raw.generation === options.facts.generation &&
    (raw.device_id ?? null) === (options.facts.deviceId ?? null) &&
    (raw.device_binding_commitment ?? null) === (options.facts.deviceBindingCommitment ?? null) &&
    raw.loopback_port === options.loopbackPort &&
    raw.public_menu_base_url === options.publicMenuBaseUrl &&
    (raw.chat_id_sha256 ?? null) === (options.facts.effectiveChatIdSha256 ?? null) &&
    (raw.app_id_sha256 ?? null) === (options.facts.appIdSha256 ?? null) &&
    (raw.unit_file_sha256 ?? null) === (options.unitFileSha256 ?? null) &&
    (raw.unit_content_sha256 ?? null) === (options.unitContentSha256 ?? null) &&
    raw.ws_service_started === false &&
    raw.feishu_group_bind_or_menu_active === false &&
    raw.device_online_verified === false &&
    raw.remote_activated === false;

  if (!scopeMatches) {
    const missingBinding =
      !options.facts.effectiveChatIdSha256 ||
      !options.facts.appIdSha256 ||
      options.facts.adminOpenIds.length === 0;
    const missingDevice = !options.facts.deviceId || !options.facts.deviceBindingCommitment;
    const preStatus: LiveGuardianFnosDeployRemoteStatusCode = missingBinding
      ? "pending_missing_tenant_binding"
      : missingDevice
        ? "pending_missing_device_binding"
        : "pending_not_executed";
    return {
      verified: false,
      routeRegistered: false,
      delivery: Object.freeze({
        mode: "remote_ssh_forced_command",
        status: preStatus,
        unitFileSha256: options.unitFileSha256,
        sharedMenuRouteRegistered: false,
        routesManifestSha256: null,
        verifiedAtCst: null,
        wsServiceStarted: false,
        feishuGroupBindOrMenuActive: false,
        deviceOnlineVerified: false,
        remoteActivated: false,
      }),
    };
  }
  const st =
    typeof raw.status === "string"
      ? (raw.status as LiveGuardianFnosDeployRemoteStatusCode)
      : "pending_not_executed";
  const routesSha =
    typeof raw.routes_manifest_sha256 === "string" && HEX_64_RE.test(raw.routes_manifest_sha256)
      ? raw.routes_manifest_sha256
      : null;
  const verifiedAt = typeof raw.verified_at_cst === "string" ? raw.verified_at_cst : null;
  const reason = typeof raw.reason === "string" && raw.reason.trim() ? raw.reason.trim() : undefined;
  const verified =
    (st === "installed_verified_on_fnos_disk" || st === "idempotent_already_installed") &&
    options.unitFileSha256 !== null &&
    options.unitContentSha256 !== null &&
    raw.shared_menu_route_registered === true &&
    routesSha !== null;
  return {
    verified,
    routeRegistered: verified && raw.shared_menu_route_registered === true,
    delivery: Object.freeze({
      mode: "remote_ssh_forced_command",
      status: verified
        ? st
        : st === "installed_verified_on_fnos_disk" || st === "idempotent_already_installed"
          ? "pending_not_executed"
          : st,
      ...(reason ? { reason } : {}),
      unitFileSha256: options.unitFileSha256,
      sharedMenuRouteRegistered: verified && raw.shared_menu_route_registered === true,
      routesManifestSha256: routesSha,
      verifiedAtCst: verifiedAt,
      wsServiceStarted: false,
      feishuGroupBindOrMenuActive: false,
      deviceOnlineVerified: false,
      remoteActivated: false,
    }),
  };
}

async function deliverRemoteFnosDeployUnit(options: {
  readonly remoteSync: TrustedSharedMenuRemoteSyncConfig;
  readonly liveGuardianHome: string;
  readonly tenantHome: string;
  readonly publicMenuBaseUrl: string;
  readonly facts: DerivedOrderFacts;
  readonly loopbackPort: number;
  readonly expectedContentSha256: string;
  readonly now: Date;
}): Promise<{
  readonly verified: boolean;
  readonly conflictCode?: string;
  readonly receipt: PersistedRemoteFnosDeployReceipt;
}> {
  const nowCst = formatNowCst(options.now);
  const cid = options.facts.clientId;
  const unitPath = fnosDeployUnitPath(options.tenantHome, cid);
  let unitRawUtf8 = "";
  let unitFileSha256: string | null = null;
  if (pathExistsOrSymlink(unitPath)) {
    const stU = lstatSync(unitPath);
    const uid = process.getuid?.();
    if (
      !stU.isSymbolicLink() &&
      stU.isFile() &&
      stU.nlink === 1 &&
      (stU.mode & 0o777) === 0o600 &&
      (uid === undefined || stU.uid === uid) &&
      stU.size > 0 &&
      stU.size <= MAX_FNOS_DEPLOY_UNIT_BYTES
    ) {
      const fd = openSync(unitPath, constants.O_RDONLY | constants.O_NOFOLLOW);
      try {
        const rawBuf = readFileSync(fd);
        unitFileSha256 = sha256Hex(rawBuf);
        unitRawUtf8 = rawBuf.toString("utf8");
      } finally {
        closeSync(fd);
      }
    }
  }

  const baseReceipt = {
    schema_version: 1 as const,
    kind: LIVE_GUARDIAN_FNOS_DEPLOY_REMOTE_STATE_KIND,
    client_id: cid,
    account_id: options.facts.accountId,
    delivery_id: options.facts.deliveryId.toLowerCase(),
    generation: options.facts.generation,
    device_id: options.facts.deviceId,
    device_binding_commitment: options.facts.deviceBindingCommitment,
    loopback_port: options.loopbackPort,
    public_menu_base_url: options.publicMenuBaseUrl,
    chat_id_sha256: options.facts.effectiveChatIdSha256,
    app_id_sha256: options.facts.appIdSha256,
    unit_file_sha256: unitFileSha256,
    unit_content_sha256: options.expectedContentSha256,
    shared_menu_route_registered: false,
    routes_manifest_sha256: null,
    verified_at_cst: nowCst,
    ws_service_started: false as const,
    feishu_group_bind_or_menu_active: false as const,
    device_online_verified: false as const,
    remote_activated: false as const,
  };

  if (
    !options.facts.effectiveChatIdSha256 ||
    !options.facts.appIdSha256 ||
    options.facts.adminOpenIds.length === 0
  ) {
    const rec: PersistedRemoteFnosDeployReceipt = {
      ...baseReceipt,
      status: "pending_missing_tenant_binding",
      reason: "missing_tenant_chat_app_or_admin_binding",
    };
    writeRemoteFnosDeployReceipt(options.tenantHome, cid, rec);
    return { verified: false, receipt: rec };
  }
  if (!options.facts.deviceId || !options.facts.deviceBindingCommitment) {
    const rec: PersistedRemoteFnosDeployReceipt = {
      ...baseReceipt,
      status: "pending_missing_device_binding",
      reason: "missing_trusted_order_device_binding_commitment",
    };
    writeRemoteFnosDeployReceipt(options.tenantHome, cid, rec);
    return { verified: false, receipt: rec };
  }
  if (!unitRawUtf8 || !unitFileSha256) {
    const rec: PersistedRemoteFnosDeployReceipt = {
      ...baseReceipt,
      status: "conflict_rejected",
      reason: "local_deploy_unit_missing_or_untrusted",
    };
    writeRemoteFnosDeployReceipt(options.tenantHome, cid, rec);
    return { verified: false, conflictCode: "live_guardian_fnos_deploy_unit_untrusted", receipt: rec };
  }

  // Re-verify dedicated deploy-only SSH identity & pinned known_hosts right before exec (never reads private key!)
  validatePrivate0600ControlFile(
    options.remoteSync.identityFilePath,
    options.liveGuardianHome,
    "live_guardian_fnos_deploy_ssh_identity_invalid",
    "live_guardian_fnos_deploy_ssh_identity_untrusted",
  );
  validatePrivate0600ControlFile(
    options.remoteSync.knownHostsFilePath,
    options.liveGuardianHome,
    "live_guardian_fnos_deploy_known_hosts_invalid",
    "live_guardian_fnos_deploy_known_hosts_untrusted",
  );
  verifyKnownHostsPinStrict(
    options.remoteSync.knownHostsFilePath,
    options.remoteSync.sshHost,
    options.remoteSync.sshPort,
    options.remoteSync.expectedHostKeySha256,
  );

  // Bounded secret-free stdin request ONLY (zero remote command/path/host overrides; NEVER supplies expected_unit_sha256!)
  const wirePayload = {
    schema_version: 1,
    kind: LIVE_GUARDIAN_FNOS_DEPLOY_REMOTE_PUSH_KIND,
    client_id: cid,
    account_id: options.facts.accountId,
    delivery_id: options.facts.deliveryId.toLowerCase(),
    generation: options.facts.generation,
    device_id: options.facts.deviceId,
    device_binding_commitment: options.facts.deviceBindingCommitment,
    loopback_port: options.loopbackPort,
    public_menu_base_url: options.publicMenuBaseUrl,
    chat_id_sha256: options.facts.effectiveChatIdSha256,
    app_id_sha256: options.facts.appIdSha256,
    unit_raw_utf8: unitRawUtf8,
  };
  assertFnosDeployUnitSecretFree(wirePayload);
  const stdinJson = `${JSON.stringify(wirePayload)}\n`;
  if (Buffer.byteLength(stdinJson, "utf8") > MAX_FNOS_DEPLOY_REMOTE_STDIN_BYTES) {
    reject("live_guardian_fnos_deploy_payload_oversized", 409);
  }

  const sshArgv: readonly string[] = [
    "-F",
    "/dev/null",
    "-o",
    "BatchMode=yes",
    "-o",
    "KbdInteractiveAuthentication=no",
    "-o",
    "PasswordAuthentication=no",
    "-o",
    "StrictHostKeyChecking=yes",
    "-o",
    "UpdateHostKeys=no",
    "-o",
    "CheckHostIP=no",
    "-o",
    "GlobalKnownHostsFile=/dev/null",
    "-o",
    `UserKnownHostsFile=${options.remoteSync.knownHostsFilePath}`,
    "-o",
    "IdentitiesOnly=yes",
    "-o",
    "ControlMaster=no",
    "-o",
    "ControlPath=none",
    "-o",
    "ControlPersist=no",
    "-o",
    "ForwardAgent=no",
    "-o",
    "ForwardX11=no",
    "-o",
    "ClearAllForwardings=yes",
    "-o",
    "PermitLocalCommand=no",
    "-o",
    "ProxyCommand=none",
    "-o",
    "ProxyJump=none",
    "-o",
    "RemoteCommand=none",
    "-o",
    "RequestTTY=no",
    "-o",
    "ConnectTimeout=8",
    "-o",
    "ServerAliveInterval=5",
    "-o",
    "ServerAliveCountMax=2",
    "-i",
    options.remoteSync.identityFilePath,
    "-p",
    String(options.remoteSync.sshPort),
    "--",
    `${options.remoteSync.sshUser}@${options.remoteSync.sshHost}`,
    ":",
  ];

  const runner = options.remoteSync.testExecutor ?? runSshForcedCommandDefault;
  let res: SharedMenuRemoteSyncExecutorResult;
  try {
    res = await runner({
      sshBin: options.remoteSync.sshBin,
      argv: sshArgv,
      stdinJson,
      timeoutMs: options.remoteSync.timeoutMs,
    });
  } catch {
    const rec: PersistedRemoteFnosDeployReceipt = {
      ...baseReceipt,
      status: "pending_transport_unreachable",
      reason: "ssh_exec_failed",
    };
    writeRemoteFnosDeployReceipt(options.tenantHome, cid, rec);
    return { verified: false, receipt: rec };
  }

  let parsed: Record<string, unknown> | null = null;
  try {
    const lastLine = res.stdout.trim().split(/\r?\n/).pop() ?? "";
    if (lastLine) {
      const obj = JSON.parse(lastLine) as unknown;
      if (obj && typeof obj === "object" && !Array.isArray(obj)) {
        parsed = obj as Record<string, unknown>;
      }
    }
  } catch {
    parsed = null;
  }

  if (
    !parsed ||
    parsed.schema_version !== 1 ||
    parsed.kind !== LIVE_GUARDIAN_FNOS_DEPLOY_REMOTE_RECEIPT_KIND ||
    parsed.ws_service_started !== false ||
    parsed.feishu_group_bind_or_menu_active !== false ||
    parsed.device_online_verified !== false ||
    parsed.remote_activated !== false ||
    parsed.legacy_fsx_touched !== false
  ) {
    const rec: PersistedRemoteFnosDeployReceipt = {
      ...baseReceipt,
      status: "pending_transport_unreachable",
      reason: res.stdout.trim() === "" ? "ssh_empty_or_missing_forced_command" : "ssh_unparseable_receipt",
    };
    writeRemoteFnosDeployReceipt(options.tenantHome, cid, rec);
    return { verified: false, receipt: rec };
  }

  const rStatus = typeof parsed.status === "string" ? parsed.status.trim() : "";
  const rReason = typeof parsed.reason === "string" ? parsed.reason.trim().slice(0, 96) : undefined;
  const gotUnitFileSha = typeof parsed.unit_file_sha256 === "string" ? parsed.unit_file_sha256.trim().toLowerCase() : "";
  const gotUnitContentSha = typeof parsed.unit_content_sha256 === "string" ? parsed.unit_content_sha256.trim().toLowerCase() : "";
  const gotRoutesSha = typeof parsed.routes_manifest_sha256 === "string" ? parsed.routes_manifest_sha256.trim().toLowerCase() : "";
  const gotDevCommit = typeof parsed.device_binding_commitment === "string" ? parsed.device_binding_commitment.trim().toLowerCase() : "";
  if (
    res.exitCode === 0 &&
    parsed.ok === true &&
    (rStatus === "installed_verified_on_fnos_disk" || rStatus === "idempotent_already_installed") &&
    parsed.client_id === cid &&
    parsed.account_id === options.facts.accountId &&
    typeof parsed.delivery_id === "string" &&
    parsed.delivery_id.trim().toLowerCase() === options.facts.deliveryId.toLowerCase() &&
    parsed.generation === options.facts.generation &&
    parsed.device_id === options.facts.deviceId &&
    timingSafeHex64Equal(gotDevCommit, options.facts.deviceBindingCommitment) &&
    parsed.loopback_port === options.loopbackPort &&
    timingSafeHex64Equal(gotUnitFileSha, unitFileSha256) &&
    timingSafeHex64Equal(gotUnitContentSha, options.expectedContentSha256) &&
    parsed.opencode_v2_sandbox_verified === true &&
    parsed.workspace_file_count === 6 &&
    parsed.shared_menu_route_registered === true &&
    HEX_64_RE.test(gotRoutesSha)
  ) {
    const rec: PersistedRemoteFnosDeployReceipt = {
      ...baseReceipt,
      status: rStatus,
      shared_menu_route_registered: true,
      routes_manifest_sha256: gotRoutesSha,
    };
    writeRemoteFnosDeployReceipt(options.tenantHome, cid, rec);
    return { verified: true, receipt: rec };
  }

  if (rStatus === "pending_fnos_approval_missing" || rStatus === "pending_missing_tenant_feishu_binding") {
    const mappedStatus: LiveGuardianFnosDeployRemoteStatusCode =
      rStatus === "pending_fnos_approval_missing"
        ? "pending_fnos_approval_missing"
        : "pending_missing_tenant_binding";
    const rec: PersistedRemoteFnosDeployReceipt = {
      ...baseReceipt,
      status: mappedStatus,
      ...(rReason ? { reason: rReason } : {}),
    };
    writeRemoteFnosDeployReceipt(options.tenantHome, cid, rec);
    return { verified: false, receipt: rec };
  }

  const conflictReason = rStatus.startsWith("conflict_") ? rStatus : rReason || "remote_deploy_rejected";
  const rec: PersistedRemoteFnosDeployReceipt = {
    ...baseReceipt,
    status: "conflict_rejected",
    reason: conflictReason,
  };
  writeRemoteFnosDeployReceipt(options.tenantHome, cid, rec);
  return {
    verified: false,
    conflictCode: `live_guardian_fnos_deploy_remote_${conflictReason}`,
    receipt: rec,
  };
}

interface PersistedRemoteMenuSyncReceipt {
  readonly schema_version: 1;
  readonly kind: typeof LIVE_GUARDIAN_SHARED_MENU_REMOTE_STATE_KIND;
  readonly client_id: string;
  readonly account_id: number;
  readonly delivery_id: string;
  readonly generation: number;
  readonly loopback_port: number;
  readonly public_menu_base_url: string;
  readonly chat_id_sha256: string | null;
  readonly app_id_sha256: string | null;
  readonly status: LiveGuardianSharedMenuRouteDeliveryStatusCode;
  readonly reason?: string;
  readonly manifest_sha256: string | null;
  readonly route_count: number | null;
  readonly verified_at_cst: string;
  readonly feishu_group_bind_or_menu_active: false;
}

function remoteMenuSyncReceiptPath(tenantHome: string, cid: string): string {
  return join(tenantHome, "state", `shared_menu_remote_sync_${cid}.json`);
}

function writeRemoteMenuSyncReceipt(tenantHome: string, cid: string, receipt: PersistedRemoteMenuSyncReceipt): void {
  const stateDir = join(tenantHome, "state");
  if (!existsSync(stateDir)) {
    mkdirSync(stateDir, { recursive: true, mode: 0o700 });
    chmodSync(stateDir, 0o700);
  }
  const target = remoteMenuSyncReceiptPath(tenantHome, cid);
  const tmpPath = join(stateDir, `.shared_menu_remote_sync_${cid}.tmp.${process.pid}.${randomUUID()}`);
  const openFlags =
    constants.O_WRONLY |
    constants.O_CREAT |
    constants.O_EXCL |
    (typeof constants.O_NOFOLLOW === "number" ? constants.O_NOFOLLOW : 0);
  let fd = -1;
  try {
    fd = openSync(tmpPath, openFlags, 0o600);
    writeFileSync(fd, `${JSON.stringify(receipt, null, 2)}\n`, "utf8");
    fsyncSync(fd);
    closeSync(fd);
    fd = -1;
    chmodSync(tmpPath, 0o600);
    renameSync(tmpPath, target);
  } catch {
    if (fd >= 0) {
      try {
        closeSync(fd);
      } catch {
        // ignore
      }
    }
    try {
      if (pathExistsOrSymlink(tmpPath)) unlinkSync(tmpPath);
    } catch {
      // ignore
    }
  }
}

function readRemoteMenuSyncStatus(options: {
  readonly tenantHome: string;
  readonly cid: string;
  readonly accountId: number;
  readonly deliveryId: string;
  readonly generation: number;
  readonly loopbackPort: number;
  readonly publicMenuBaseUrl: string;
  readonly chatIdSha256: string | null;
  readonly appIdSha256: string | null;
}): { readonly registered: boolean; readonly delivery: LiveGuardianSharedMenuRouteDeliveryStatus } {
  const recPath = remoteMenuSyncReceiptPath(options.tenantHome, options.cid);
  const raw = readJsonFileSafe(recPath);
  const prefix = `/feishu-menu/${options.cid}/`;
  const scopeMatches =
    raw !== null &&
    raw.schema_version === 1 &&
    raw.kind === LIVE_GUARDIAN_SHARED_MENU_REMOTE_STATE_KIND &&
    raw.client_id === options.cid &&
    raw.account_id === options.accountId &&
    typeof raw.delivery_id === "string" &&
    raw.delivery_id.trim().toLowerCase() === options.deliveryId.toLowerCase() &&
    raw.generation === options.generation &&
    raw.loopback_port === options.loopbackPort &&
    raw.public_menu_base_url === options.publicMenuBaseUrl &&
    (raw.chat_id_sha256 ?? null) === (options.chatIdSha256 ?? null) &&
    (raw.app_id_sha256 ?? null) === (options.appIdSha256 ?? null) &&
    raw.feishu_group_bind_or_menu_active === false;

  if (!scopeMatches) {
    return {
      registered: false,
      delivery: Object.freeze({
        mode: "remote_ssh_forced_command",
        status: "pending_not_executed",
        menuPathPrefix: prefix,
        loopbackPort: options.loopbackPort,
        manifestSha256: null,
        routeCount: null,
        verifiedAtCst: null,
        feishuGroupBindOrMenuActive: false,
      }),
    };
  }
  const st = typeof raw.status === "string" ? (raw.status as LiveGuardianSharedMenuRouteDeliveryStatusCode) : "pending_not_executed";
  const manifestSha =
    typeof raw.manifest_sha256 === "string" && HEX_64_RE.test(raw.manifest_sha256) ? raw.manifest_sha256 : null;
  const routeCount =
    typeof raw.route_count === "number" && Number.isSafeInteger(raw.route_count) && raw.route_count >= 1
      ? raw.route_count
      : null;
  const verifiedAt = typeof raw.verified_at_cst === "string" ? raw.verified_at_cst : null;
  const reason = typeof raw.reason === "string" && raw.reason.trim() ? raw.reason.trim() : undefined;
  const registered =
    (st === "registered_verified_on_disk" || st === "idempotent_already_registered") && manifestSha !== null;
  return {
    registered,
    delivery: Object.freeze({
      mode: "remote_ssh_forced_command",
      status: registered ? st : st === "registered_verified_on_disk" || st === "idempotent_already_registered" ? "pending_not_executed" : st,
      ...(reason ? { reason } : {}),
      menuPathPrefix: prefix,
      loopbackPort: options.loopbackPort,
      manifestSha256: manifestSha,
      routeCount,
      verifiedAtCst: verifiedAt,
      feishuGroupBindOrMenuActive: false,
    }),
  };
}

function runSshForcedCommandDefault(req: SharedMenuRemoteSyncExecutorRequest): Promise<SharedMenuRemoteSyncExecutorResult> {
  return new Promise((resolveRun, rejectRun) => {
    const child = spawn(req.sshBin, [...req.argv], {
      stdio: ["pipe", "pipe", "pipe"],
      env: { PATH: "/usr/bin:/bin", LANG: "C.UTF-8" },
      windowsHide: true,
    });
    let stdout = "";
    let stderr = "";
    let finished = false;
    const timer = setTimeout(() => {
      if (!finished) {
        finished = true;
        try {
          child.kill("SIGKILL");
        } catch {
          // ignore
        }
        resolveRun({ exitCode: null, stdout, stderr: "ssh_timeout" });
      }
    }, req.timeoutMs);
    child.stdout.on("data", (c: Buffer) => {
      if (stdout.length < 32_768) stdout += c.toString("utf8");
    });
    child.stderr.on("data", (c: Buffer) => {
      if (stderr.length < 16_384) stderr += c.toString("utf8");
    });
    child.on("error", (err) => {
      if (!finished) {
        finished = true;
        clearTimeout(timer);
        rejectRun(err);
      }
    });
    child.on("close", (code) => {
      if (!finished) {
        finished = true;
        clearTimeout(timer);
        resolveRun({ exitCode: code, stdout, stderr });
      }
    });
    child.stdin.end(req.stdinJson, "utf8");
  });
}

async function deliverRemoteSharedMenuRoute(options: {
  readonly remoteSync: TrustedSharedMenuRemoteSyncConfig;
  readonly liveGuardianHome: string;
  readonly tenantHome: string;
  readonly publicMenuBaseUrl: string;
  readonly cid: string;
  readonly accountId: number;
  readonly deliveryId: string;
  readonly generation: number;
  readonly loopbackPort: number;
  readonly chatIdSha256: string | null;
  readonly appIdSha256: string | null;
  readonly now: Date;
}): Promise<{ readonly verified: boolean; readonly conflictCode?: string; readonly receipt: PersistedRemoteMenuSyncReceipt }> {
  const nowCst = formatNowCst(options.now);
  const baseReceipt = {
    schema_version: 1 as const,
    kind: LIVE_GUARDIAN_SHARED_MENU_REMOTE_STATE_KIND,
    client_id: options.cid,
    account_id: options.accountId,
    delivery_id: options.deliveryId.toLowerCase(),
    generation: options.generation,
    loopback_port: options.loopbackPort,
    public_menu_base_url: options.publicMenuBaseUrl,
    chat_id_sha256: options.chatIdSha256,
    app_id_sha256: options.appIdSha256,
    verified_at_cst: nowCst,
    feishu_group_bind_or_menu_active: false as const,
  };

  if (!options.chatIdSha256 || !options.appIdSha256) {
    const rec: PersistedRemoteMenuSyncReceipt = {
      ...baseReceipt,
      status: "pending_missing_tenant_binding",
      reason: "missing_sealed_chat_or_app_sha256",
      manifest_sha256: null,
      route_count: null,
    };
    writeRemoteMenuSyncReceipt(options.tenantHome, options.cid, rec);
    return { verified: false, receipt: rec };
  }

  // Re-verify dedicated 0600 key & known_hosts pin immediately before every invocation (fail closed on tamper!).
  validatePrivate0600ControlFile(
    options.remoteSync.identityFilePath,
    options.liveGuardianHome,
    "live_guardian_remote_ssh_identity_invalid",
    "live_guardian_remote_ssh_identity_untrusted",
  );
  validatePrivate0600ControlFile(
    options.remoteSync.knownHostsFilePath,
    options.liveGuardianHome,
    "live_guardian_remote_known_hosts_invalid",
    "live_guardian_remote_known_hosts_untrusted",
  );
  verifyKnownHostsPinStrict(
    options.remoteSync.knownHostsFilePath,
    options.remoteSync.sshHost,
    options.remoteSync.sshPort,
    options.remoteSync.expectedHostKeySha256,
  );

  // Strictly non-secret wire payload: ZERO app_secret, app_id, plaintext chat_id, HMAC, or raw config!
  const wirePayload = {
    schema_version: 1,
    kind: LIVE_GUARDIAN_SHARED_MENU_REMOTE_REGISTER_KIND,
    client_id: options.cid,
    binding_mode: "managed_local_new",
    loopback_port: options.loopbackPort,
    public_menu_base_url: options.publicMenuBaseUrl,
    account_id: options.accountId,
    delivery_id: options.deliveryId.toLowerCase(),
    generation: options.generation,
    chat_id_sha256: options.chatIdSha256,
    app_id_sha256: options.appIdSha256,
  };
  const stdinJson = `${JSON.stringify(wirePayload)}\n`;
  const sshArgv: readonly string[] = [
    "-F",
    "/dev/null",
    "-o",
    "BatchMode=yes",
    "-o",
    "StrictHostKeyChecking=yes",
    "-o",
    "CheckHostIP=no",
    "-o",
    "IdentitiesOnly=yes",
    "-o",
    "ForwardAgent=no",
    "-o",
    "ForwardX11=no",
    "-o",
    "ClearAllForwardings=yes",
    "-o",
    "PermitLocalCommand=no",
    "-o",
    "RequestTTY=no",
    "-o",
    "ConnectTimeout=8",
    "-o",
    "ServerAliveInterval=5",
    "-o",
    "ServerAliveCountMax=2",
    "-o",
    `UserKnownHostsFile=${options.remoteSync.knownHostsFilePath}`,
    "-i",
    options.remoteSync.identityFilePath,
    "-p",
    String(options.remoteSync.sshPort),
    "--",
    `${options.remoteSync.sshUser}@${options.remoteSync.sshHost}`,
    ":",
  ];

  const runner = options.remoteSync.testExecutor ?? runSshForcedCommandDefault;
  let res: SharedMenuRemoteSyncExecutorResult;
  try {
    res = await runner({
      sshBin: options.remoteSync.sshBin,
      argv: sshArgv,
      stdinJson,
      timeoutMs: options.remoteSync.timeoutMs,
    });
  } catch {
    const rec: PersistedRemoteMenuSyncReceipt = {
      ...baseReceipt,
      status: "pending_transport_unreachable",
      reason: "ssh_exec_failed",
      manifest_sha256: null,
      route_count: null,
    };
    writeRemoteMenuSyncReceipt(options.tenantHome, options.cid, rec);
    return { verified: false, receipt: rec };
  }

  let parsed: Record<string, unknown> | null = null;
  try {
    const lastLine = res.stdout.trim().split(/\r?\n/).pop() ?? "";
    if (lastLine) {
      const obj = JSON.parse(lastLine) as unknown;
      if (obj && typeof obj === "object" && !Array.isArray(obj)) {
        parsed = obj as Record<string, unknown>;
      }
    }
  } catch {
    parsed = null;
  }

  if (
    !parsed ||
    parsed.schema_version !== 1 ||
    parsed.kind !== LIVE_GUARDIAN_SHARED_MENU_REMOTE_RECEIPT_KIND ||
    parsed.feishu_group_bind_or_menu_active !== false
  ) {
    const rec: PersistedRemoteMenuSyncReceipt = {
      ...baseReceipt,
      status: "pending_transport_unreachable",
      reason: res.stdout.trim() === "" ? "ssh_empty_or_missing_forced_command" : "ssh_unparseable_receipt",
      manifest_sha256: null,
      route_count: null,
    };
    writeRemoteMenuSyncReceipt(options.tenantHome, options.cid, rec);
    return { verified: false, receipt: rec };
  }

  const rStatus = typeof parsed.status === "string" ? parsed.status.trim() : "";
  const rReason = typeof parsed.reason === "string" ? parsed.reason.trim().slice(0, 96) : undefined;
  if (
    res.exitCode === 0 &&
    parsed.ok === true &&
    (rStatus === "registered_verified_on_disk" || rStatus === "idempotent_already_registered") &&
    parsed.client_id === options.cid &&
    parsed.loopback_port === options.loopbackPort &&
    parsed.account_id === options.accountId &&
    typeof parsed.delivery_id === "string" &&
    parsed.delivery_id.trim().toLowerCase() === options.deliveryId.toLowerCase() &&
    parsed.generation === options.generation &&
    typeof parsed.manifest_sha256 === "string" &&
    HEX_64_RE.test(parsed.manifest_sha256) &&
    typeof parsed.route_count === "number" &&
    Number.isSafeInteger(parsed.route_count) &&
    parsed.route_count >= 1
  ) {
    const rec: PersistedRemoteMenuSyncReceipt = {
      ...baseReceipt,
      status: rStatus,
      manifest_sha256: parsed.manifest_sha256,
      route_count: parsed.route_count,
    };
    writeRemoteMenuSyncReceipt(options.tenantHome, options.cid, rec);
    return { verified: true, receipt: rec };
  }

  if (rStatus === "pending_fnos_approval_missing" || rStatus === "pending_fnos_workspace_missing") {
    const rec: PersistedRemoteMenuSyncReceipt = {
      ...baseReceipt,
      status: rStatus,
      ...(rReason ? { reason: rReason } : {}),
      manifest_sha256: null,
      route_count: null,
    };
    writeRemoteMenuSyncReceipt(options.tenantHome, options.cid, rec);
    return { verified: false, receipt: rec };
  }

  const conflictReason = rStatus.startsWith("conflict_") ? rStatus : rReason || "remote_route_rejected";
  const rec: PersistedRemoteMenuSyncReceipt = {
    ...baseReceipt,
    status: "conflict_rejected",
    reason: conflictReason,
    manifest_sha256: null,
    route_count: null,
  };
  writeRemoteMenuSyncReceipt(options.tenantHome, options.cid, rec);
  return {
    verified: false,
    conflictCode: `live_guardian_shared_menu_remote_${conflictReason}`,
    receipt: rec,
  };
}

function emitAdoptedReadonlyActionSignal(
  signalPath: string,
  liveGuardianHome: string,
  payload: Record<string, unknown>,
): void {
  const verifiedPath = validateAdoptedReadonlySignalPathCandidate(signalPath, liveGuardianHome);
  if (!verifiedPath) {
    reject("live_guardian_adopted_signal_untrusted", 409);
  }
  const parent = dirname(verifiedPath);
  const tmpPath = join(parent, `.${basename(verifiedPath)}.tmp.${process.pid}.${randomUUID()}`);
  const openFlags =
    constants.O_WRONLY |
    constants.O_CREAT |
    constants.O_EXCL |
    (typeof constants.O_NOFOLLOW === "number" ? constants.O_NOFOLLOW : 0);
  const serialized = `${JSON.stringify(payload, null, 2)}\n`;
  let fd = -1;
  try {
    fd = openSync(tmpPath, openFlags, 0o600);
    writeFileSync(fd, serialized, "utf8");
    closeSync(fd);
    fd = -1;
    chmodSync(tmpPath, 0o600);
    renameSync(tmpPath, verifiedPath);
  } catch {
    if (fd >= 0) {
      try {
        closeSync(fd);
      } catch {
        // ignore close error
      }
    }
    try {
      if (pathExistsOrSymlink(tmpPath) && !lstatSync(tmpPath).isSymbolicLink()) {
        unlinkSync(tmpPath);
      }
    } catch {
      // ignore cleanup error
    }
    reject("live_guardian_adopted_signal_write_failed", 409);
  }
}

function validateOptionalWindowSessionId(rawVal: string | null | undefined): string | null {
  if (rawVal === undefined || rawVal === null || rawVal.trim() === "") {
    return null;
  }
  const trimmed = rawVal.trim();
  if (!SAFE_WINDOW_ID_RE.test(trimmed)) {
    reject("live_guardian_adopted_window_id_invalid", 400);
  }
  return trimmed;
}

function timingSafeAsciiEqual(a: string, b: string): boolean {
  const ba = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  return ba.length === bb.length && timingSafeEqual(ba, bb);
}

function readAdoptedReadonlyRuntimeStatus(options: {
  readonly database: DatabaseConnection;
  readonly bridge: TrustedLiveGuardianSampleBridge;
  readonly accountId: number;
  readonly deliveryId: string;
  readonly generation: number;
  readonly clientId: string;
  readonly expectedChatIdSha256: string | null;
  readonly expectedAppIdSha256: string | null;
}): LiveGuardianAdoptedReadonlyRuntimeSummary | undefined {
  const statusPath = options.bridge.adoptedReadonlyStatusPath;
  if (!statusPath || !options.expectedChatIdSha256 || !options.expectedAppIdSha256) {
    return undefined;
  }
  const currentDeviceId = readRouterDelivery(options.database, options.accountId)?.state.device?.id ?? "";
  if (!currentDeviceId) {
    return undefined;
  }
  let verifiedPath: string | null;
  try {
    verifiedPath = validateAdoptedReadonlySignalPathCandidate(statusPath, options.bridge.liveGuardianHome);
  } catch {
    return undefined;
  }
  if (!verifiedPath || !pathExistsOrSymlink(verifiedPath)) {
    return undefined;
  }
  let rawText: string;
  try {
    const st = lstatSync(verifiedPath);
    const uid = process.getuid?.();
    if (
      st.isSymbolicLink() ||
      !st.isFile() ||
      (uid !== undefined && st.uid !== uid) ||
      (st.mode & 0o777) !== 0o600 ||
      st.size <= 0 ||
      st.size > 256 * 1024
    ) {
      return undefined;
    }
    rawText = readFileSync(verifiedPath, "utf8");
  } catch {
    return undefined;
  }
  let doc: Record<string, unknown>;
  try {
    const parsed = JSON.parse(rawText) as unknown;
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return undefined;
    }
    doc = parsed as Record<string, unknown>;
  } catch {
    return undefined;
  }
  if (doc.schema_version !== 1 || doc.kind !== LIVE_GUARDIAN_ADOPTED_READONLY_STATUS_KIND) {
    return undefined;
  }
  const winId = typeof doc.window_session_id === "string" ? doc.window_session_id.trim() : "";
  if (!SAFE_WINDOW_ID_RE.test(winId)) {
    return undefined;
  }
  if (options.bridge.adoptedReadonlyWindowId && !timingSafeAsciiEqual(winId, options.bridge.adoptedReadonlyWindowId)) {
    return undefined;
  }
  const docDeliv = typeof doc.delivery_id === "string" ? doc.delivery_id.trim().toLowerCase() : "";
  const docDev = typeof doc.device_id === "string" ? doc.device_id.trim() : "";
  const docCid = typeof doc.client_id === "string" ? doc.client_id.trim() : "";
  const docChatSha =
    typeof doc.expected_chat_id_sha256 === "string" ? doc.expected_chat_id_sha256.trim().toLowerCase() : "";
  const docAppSha =
    typeof doc.expected_app_id_sha256 === "string" ? doc.expected_app_id_sha256.trim().toLowerCase() : "";
  if (
    doc.account_id !== options.accountId ||
    docDeliv !== options.deliveryId.toLowerCase() ||
    doc.generation !== options.generation ||
    docCid !== options.clientId ||
    docDev !== currentDeviceId ||
    !timingSafeHex64Equal(docChatSha, options.expectedChatIdSha256) ||
    !timingSafeHex64Equal(docAppSha, options.expectedAppIdSha256)
  ) {
    return undefined;
  }

  const adminLinkStatus =
    typeof doc.admin_link_status === "string" && doc.admin_link_status.trim().length > 0
      ? doc.admin_link_status.trim().slice(0, 64)
      : "unknown";
  let dualProcessStatus =
    typeof doc.dual_process_status === "string" && doc.dual_process_status.trim().length > 0
      ? doc.dual_process_status.trim().slice(0, 64)
      : "unknown";
  const finishedAtCst =
    typeof doc.finished_at_cst === "string" && doc.finished_at_cst.trim().length > 0
      ? doc.finished_at_cst.trim().slice(0, 32)
      : null;
  const updatedAtCst =
    typeof doc.updated_at_cst === "string" && doc.updated_at_cst.trim().length > 0
      ? doc.updated_at_cst.trim().slice(0, 32)
      : typeof doc.window_started_at_cst === "string" && doc.window_started_at_cst.trim().length > 0
        ? doc.window_started_at_cst.trim().slice(0, 32)
        : "UNKNOWN";
  const cleanupVerified = typeof doc.cleanup_verified === "boolean" ? doc.cleanup_verified : null;

  let watcherDeadUnfinished = false;
  if (finishedAtCst === null && typeof doc.watcher_pid === "number" && Number.isSafeInteger(doc.watcher_pid) && doc.watcher_pid > 1) {
    try {
      process.kill(doc.watcher_pid, 0);
    } catch (err: unknown) {
      if ((err as NodeJS.ErrnoException)?.code === "ESRCH") {
        watcherDeadUnfinished = true;
      }
    }
  }

  const fsObj =
    typeof doc.five_source_readback === "object" && doc.five_source_readback !== null && !Array.isArray(doc.five_source_readback)
      ? (doc.five_source_readback as Record<string, unknown>)
      : null;
  const fsDateCst =
    typeof fsObj?.date_cst === "string" && /^\d{4}-\d{2}-\d{2}$/.test(fsObj.date_cst.trim())
      ? fsObj.date_cst.trim()
      : "UNKNOWN";
  const rawRoles =
    typeof fsObj?.roles === "object" && fsObj.roles !== null && !Array.isArray(fsObj.roles)
      ? (fsObj.roles as Record<string, unknown>)
      : {};
  const rawObs =
    typeof fsObj?.role_observed_at_cst === "object" && fsObj.role_observed_at_cst !== null && !Array.isArray(fsObj.role_observed_at_cst)
      ? (fsObj.role_observed_at_cst as Record<string, unknown>)
      : {};

  const rolesList: readonly LiveGuardianBlackboxRole[] = ["XR30", "E1", "E2", "R1", "R2"];
  const fiveSourceRoles = {} as Record<LiveGuardianBlackboxRole, LiveGuardianAdoptedReadonlyRoleReadback>;
  let verifiedCount = 0;
  for (const role of rolesList) {
    const rawR = rawRoles[role];
    const rStatus =
      typeof rawR === "string" && rawR.trim().length > 0 ? rawR.trim().slice(0, 64) : "missing";
    const rawO = rawObs[role];
    const rObs =
      typeof rawO === "string" && rawO.trim().length > 0 ? rawO.trim().slice(0, 32) : null;
    if (rStatus === "fresh_verified") {
      verifiedCount += 1;
    }
    fiveSourceRoles[role] = Object.freeze({ status: rStatus, observedAtCst: rObs });
  }

  let fiveSourceReadbackStatus:
    | "unknown_not_yet_observed"
    | "partial_or_stale_not_ready"
    | "verified_current_scoped_receipt";
  const rawFsStatus = typeof fsObj?.status === "string" ? fsObj.status.trim() : "";
  if (watcherDeadUnfinished) {
    dualProcessStatus = "watcher_exited_unexpectedly_unverified";
    fiveSourceReadbackStatus = "unknown_not_yet_observed";
    verifiedCount = 0;
  } else if (
    rawFsStatus === "verified_current_scoped_receipt" &&
    fsObj?.manifest_updated_after_launch === true &&
    verifiedCount === 5
  ) {
    fiveSourceReadbackStatus = "verified_current_scoped_receipt";
  } else if (verifiedCount > 0) {
    fiveSourceReadbackStatus = "partial_or_stale_not_ready";
  } else {
    fiveSourceReadbackStatus = "unknown_not_yet_observed";
  }

  return Object.freeze({
    windowSessionId: winId,
    adminLinkStatus,
    dualProcessStatus,
    fiveSourceReadbackStatus,
    fiveSourceVerifiedCount: verifiedCount,
    fiveSourceDateCst: fsDateCst,
    fiveSourceRoles: Object.freeze(fiveSourceRoles),
    cleanupVerified,
    updatedAtCst,
  });
}

export function createValidatedLiveGuardianSampleBridge(
  input: LiveGuardianSampleBridgeInput,
): TrustedLiveGuardianSampleBridge {
  if (input.nodeEnv === "production" || input.noRemoteWrites !== true) {
    reject("live_guardian_sample_bridge_disabled", 403);
  }
  const pythonBin = assertPythonBin(input.pythonBin ?? DEFAULT_PYTHON_BIN);
  const onboardScriptPath = assertManagedOnboardScript(input.onboardScriptPath);
  const liveGuardianHome = assertSafeAbsoluteHomeDir(input.liveGuardianHome);
  const tenantHomesRoot =
    input.tenantHomesRoot && input.tenantHomesRoot.trim() !== ""
      ? assertSafeAbsoluteHomeDir(input.tenantHomesRoot)
      : null;
  if (tenantHomesRoot !== null && tenantHomesRoot === liveGuardianHome) {
    reject("live_guardian_sample_home_invalid", 400);
  }
  const bindingsFilePath = validateBindingsFilePathCandidate(input.bindingsFilePath);
  const bindingsFileRequired = Boolean(bindingsFilePath && input.bindingsFileRequired === true);
  const adoptedReadonlySignalPath = validateAdoptedReadonlySignalPathCandidate(
    input.adoptedReadonlySignalPath,
    liveGuardianHome,
  );
  const adoptedReadonlyStatusPath = validateAdoptedReadonlySignalPathCandidate(
    input.adoptedReadonlyStatusPath,
    liveGuardianHome,
  );
  const adoptedReadonlyWindowId = validateOptionalWindowSessionId(input.adoptedReadonlyWindowId);
  const sharedPublicMenuBaseUrl = validateOptionalSharedPublicMenuBaseUrl(input.sharedPublicMenuBaseUrl);
  const sharedMenuRoutesFilePath = validateSharedMenuRoutesPathCandidate(
    input.sharedMenuRoutesFilePath,
    liveGuardianHome,
  );
  const sharedMenuRemoteSync = validateSharedMenuRemoteSyncConfig(input.sharedMenuRemoteSync, {
    liveGuardianHome,
    sharedPublicMenuBaseUrl,
    sharedMenuRoutesFilePath,
    nodeEnv: input.nodeEnv,
    noRemoteWrites: input.noRemoteWrites,
  });
  const fnosDeployRemoteSync = validateFnosDeployRemoteSyncConfig(input.fnosDeployRemoteSync, {
    liveGuardianHome,
    sharedPublicMenuBaseUrl,
    sharedMenuRoutesFilePath,
    sharedMenuRemoteSync,
    nodeEnv: input.nodeEnv,
    noRemoteWrites: input.noRemoteWrites,
  });
  const isolatedMenuPort = parseIsolatedPort(input.isolatedMenuPort);
  const chatIdSha256 = validateOptionalHex64(input.chatIdSha256, "live_guardian_sample_chat_sha_invalid");
  const adminOpenIds = validateAdminOpenIds(input.adminOpenIds, "live_guardian_sample_admin_ids_invalid");
  const appIdSha256 = validateOptionalHex64(input.appIdSha256, "live_guardian_sample_app_sha_invalid");
  const expectedBotName = validateOptionalBotName(input.expectedBotName, "live_guardian_sample_bot_name_invalid");
  const existingBindings = validatePreboundOrderBindings(input.existingBindings);
  return Object.freeze({
    pythonBin,
    onboardScriptPath,
    liveGuardianHome,
    tenantHomesRoot,
    bindingsFilePath,
    bindingsFileRequired,
    adoptedReadonlySignalPath,
    adoptedReadonlyStatusPath,
    adoptedReadonlyWindowId,
    sharedPublicMenuBaseUrl,
    sharedMenuRoutesFilePath,
    sharedMenuRemoteSync,
    fnosDeployRemoteSync,
    isolatedMenuPort,
    chatIdSha256,
    adminOpenIds,
    appIdSha256,
    expectedBotName,
    existingBindings,
  });
}

export function loadTrustedLiveGuardianSampleBridge(
  options: {
    readonly nodeEnv?: RuntimeEnvironment;
    readonly noRemoteWrites: boolean;
    readonly env?: NodeJS.ProcessEnv;
    readonly credentialsDirectory?: string;
  },
): TrustedLiveGuardianSampleBridge | null {
  const env = options.env ?? process.env;
  if (env.LIVE_GUARDIAN_SAMPLE_ONBOARD_ENABLED !== "true") {
    return null;
  }
  if (options.nodeEnv === "production" || options.noRemoteWrites !== true) {
    return null;
  }
  const scriptPath = env.LIVE_GUARDIAN_SAMPLE_ONBOARD_SCRIPT?.trim() ?? "";
  const homeDir = env.LIVE_GUARDIAN_HOME?.trim() ?? "";
  if (!scriptPath || !homeDir) {
    reject("live_guardian_sample_bridge_misconfigured", 409);
  }
  const explicitBindingsFile = env.LIVE_GUARDIAN_SAMPLE_BINDINGS_FILE?.trim() ?? "";
  const credsDir = (options.credentialsDirectory ?? env.CREDENTIALS_DIRECTORY ?? "").trim();
  let existingBindings: readonly LiveGuardianPreboundOrderBinding[] = [];
  let bindingsFilePath: string | null = null;
  let bindingsFileRequired = false;
  if (explicitBindingsFile) {
    bindingsFilePath = validateBindingsFilePathCandidate(explicitBindingsFile);
    bindingsFileRequired = true;
    existingBindings = readSealedBindingsFile(bindingsFilePath!);
  } else if (credsDir) {
    const defaultPath = validateBindingsFilePathCandidate(join(resolve(credsDir), LIVE_GUARDIAN_SAMPLE_BINDINGS_FILENAME));
    bindingsFilePath = defaultPath;
    bindingsFileRequired = false;
    if (defaultPath) {
      let present = false;
      try {
        lstatSync(defaultPath);
        present = true;
      } catch {
        present = false;
      }
      if (present) {
        existingBindings = readSealedBindingsFile(defaultPath);
      }
    }
  }
  const rawAdminEnv = env.LIVE_GUARDIAN_SAMPLE_ADMIN_OPEN_IDS?.trim() ?? "";
  const envAdminOpenIds = rawAdminEnv ? rawAdminEnv.split(",").map((s) => s.trim()).filter(Boolean) : [];
  const rawTenantsRoot = env.LIVE_GUARDIAN_TENANTS_ROOT?.trim() || null;
  const rawAdoptedSignalFile = env.LIVE_GUARDIAN_ADOPTED_READONLY_SIGNAL_FILE?.trim() || null;
  const rawAdoptedStatusFile = env.LIVE_GUARDIAN_ADOPTED_READONLY_STATUS_FILE?.trim() || null;
  const rawAdoptedWindowId = env.LIVE_GUARDIAN_ADOPTED_READONLY_WINDOW_ID?.trim() || null;
  const rawSharedPublicMenuBaseUrl = env.LIVE_GUARDIAN_SHARED_PUBLIC_MENU_BASE_URL?.trim() || null;
  const rawSharedMenuRoutesFile = env.LIVE_GUARDIAN_SHARED_MENU_ROUTES_FILE?.trim() || null;
  const remoteSyncEnabled = env.LIVE_GUARDIAN_SHARED_MENU_REMOTE_SYNC_ENABLED === "true";
  const sharedMenuRemoteSync: SharedMenuRemoteSyncConfigInput | undefined = remoteSyncEnabled
    ? {
        enabled: true,
        ...(env.LIVE_GUARDIAN_SHARED_MENU_REMOTE_SSH_BIN?.trim()
          ? { sshBin: env.LIVE_GUARDIAN_SHARED_MENU_REMOTE_SSH_BIN.trim() }
          : {}),
        sshHost: env.LIVE_GUARDIAN_SHARED_MENU_REMOTE_SSH_HOST?.trim() ?? "",
        ...(env.LIVE_GUARDIAN_SHARED_MENU_REMOTE_SSH_PORT?.trim()
          ? { sshPort: Number.parseInt(env.LIVE_GUARDIAN_SHARED_MENU_REMOTE_SSH_PORT.trim(), 10) }
          : {}),
        sshUser: env.LIVE_GUARDIAN_SHARED_MENU_REMOTE_SSH_USER?.trim() ?? "",
        identityFilePath: env.LIVE_GUARDIAN_SHARED_MENU_REMOTE_SSH_IDENTITY_FILE?.trim() ?? "",
        knownHostsFilePath: env.LIVE_GUARDIAN_SHARED_MENU_REMOTE_SSH_KNOWN_HOSTS_FILE?.trim() ?? "",
        expectedHostKeySha256: env.LIVE_GUARDIAN_SHARED_MENU_REMOTE_SSH_HOST_KEY_SHA256?.trim() ?? "",
        ...(env.LIVE_GUARDIAN_SHARED_MENU_REMOTE_SSH_TIMEOUT_MS?.trim()
          ? { timeoutMs: Number.parseInt(env.LIVE_GUARDIAN_SHARED_MENU_REMOTE_SSH_TIMEOUT_MS.trim(), 10) }
          : {}),
      }
    : undefined;
  const fnosDeployRemoteEnabled = env.LIVE_GUARDIAN_FNOS_DEPLOY_REMOTE_SYNC_ENABLED === "true";
  const fnosDeployRemoteSync: SharedMenuRemoteSyncConfigInput | undefined = fnosDeployRemoteEnabled
    ? {
        enabled: true,
        ...(env.LIVE_GUARDIAN_FNOS_DEPLOY_REMOTE_SSH_BIN?.trim()
          ? { sshBin: env.LIVE_GUARDIAN_FNOS_DEPLOY_REMOTE_SSH_BIN.trim() }
          : {}),
        sshHost: env.LIVE_GUARDIAN_FNOS_DEPLOY_REMOTE_SSH_HOST?.trim() ?? "",
        ...(env.LIVE_GUARDIAN_FNOS_DEPLOY_REMOTE_SSH_PORT?.trim()
          ? { sshPort: Number.parseInt(env.LIVE_GUARDIAN_FNOS_DEPLOY_REMOTE_SSH_PORT.trim(), 10) }
          : {}),
        sshUser: env.LIVE_GUARDIAN_FNOS_DEPLOY_REMOTE_SSH_USER?.trim() ?? "",
        identityFilePath: env.LIVE_GUARDIAN_FNOS_DEPLOY_REMOTE_SSH_IDENTITY_FILE?.trim() ?? "",
        knownHostsFilePath: env.LIVE_GUARDIAN_FNOS_DEPLOY_REMOTE_SSH_KNOWN_HOSTS_FILE?.trim() ?? "",
        expectedHostKeySha256: env.LIVE_GUARDIAN_FNOS_DEPLOY_REMOTE_SSH_HOST_KEY_SHA256?.trim() ?? "",
        ...(env.LIVE_GUARDIAN_FNOS_DEPLOY_REMOTE_SSH_TIMEOUT_MS?.trim()
          ? { timeoutMs: Number.parseInt(env.LIVE_GUARDIAN_FNOS_DEPLOY_REMOTE_SSH_TIMEOUT_MS.trim(), 10) }
          : {}),
      }
    : undefined;
  return createValidatedLiveGuardianSampleBridge({
    nodeEnv: options.nodeEnv,
    noRemoteWrites: options.noRemoteWrites,
    pythonBin: env.LIVE_GUARDIAN_PYTHON_BIN?.trim() || DEFAULT_PYTHON_BIN,
    onboardScriptPath: scriptPath,
    liveGuardianHome: homeDir,
    tenantHomesRoot: rawTenantsRoot,
    bindingsFilePath,
    bindingsFileRequired,
    ...(rawAdoptedSignalFile ? { adoptedReadonlySignalPath: rawAdoptedSignalFile } : {}),
    ...(rawAdoptedStatusFile ? { adoptedReadonlyStatusPath: rawAdoptedStatusFile } : {}),
    ...(rawAdoptedWindowId ? { adoptedReadonlyWindowId: rawAdoptedWindowId } : {}),
    ...(rawSharedPublicMenuBaseUrl ? { sharedPublicMenuBaseUrl: rawSharedPublicMenuBaseUrl } : {}),
    ...(rawSharedMenuRoutesFile ? { sharedMenuRoutesFilePath: rawSharedMenuRoutesFile } : {}),
    ...(sharedMenuRemoteSync ? { sharedMenuRemoteSync } : {}),
    ...(fnosDeployRemoteSync ? { fnosDeployRemoteSync } : {}),
    ...(env.LIVE_GUARDIAN_MENU_PORT?.trim()
      ? { isolatedMenuPort: Number.parseInt(env.LIVE_GUARDIAN_MENU_PORT.trim(), 10) }
      : {}),
    chatIdSha256: env.LIVE_GUARDIAN_SAMPLE_CHAT_ID_SHA256?.trim() || null,
    ...(envAdminOpenIds.length > 0 ? { adminOpenIds: envAdminOpenIds } : {}),
    appIdSha256: env.LIVE_GUARDIAN_SAMPLE_APP_ID_SHA256?.trim() || null,
    expectedBotName: env.LIVE_GUARDIAN_SAMPLE_EXPECTED_BOT_NAME?.trim() || null,
    existingBindings,
  });
}

function resolveCurrentBridgeBindings(
  bridge: TrustedLiveGuardianSampleBridge,
): readonly LiveGuardianPreboundOrderBinding[] {
  if (!bridge.bindingsFilePath) {
    return bridge.existingBindings;
  }
  let present = false;
  try {
    lstatSync(bridge.bindingsFilePath);
    present = true;
  } catch {
    present = false;
  }
  if (!present) {
    if (bridge.bindingsFileRequired) {
      reject("live_guardian_sample_bindings_missing", 409);
    }
    return Object.freeze([]);
  }
  return readSealedBindingsFile(bridge.bindingsFilePath);
}

function resolveTenantsRootPath(bridge: TrustedLiveGuardianSampleBridge): string {
  return bridge.tenantHomesRoot ?? join(bridge.liveGuardianHome, "tenants");
}

function pathExistsOrSymlink(targetPath: string): boolean {
  try {
    lstatSync(targetPath);
    return true;
  } catch {
    return false;
  }
}

function hasLegacySharedRootTenantArtifacts(legacyRoot: string, cid: string): boolean {
  if (
    pathExistsOrSymlink(join(legacyRoot, "vip-workspaces", cid)) ||
    pathExistsOrSymlink(join(legacyRoot, "archive", cid)) ||
    pathExistsOrSymlink(join(legacyRoot, "state", `provision_all_${cid}.json`))
  ) {
    return true;
  }
  const legacyCfg = readJsonFileSafe(join(legacyRoot, "config", "guardian_config.json"));
  const legacyVips =
    legacyCfg && typeof legacyCfg.vip_customers === "object" && legacyCfg.vip_customers !== null && !Array.isArray(legacyCfg.vip_customers)
      ? (legacyCfg.vip_customers as Record<string, unknown>)
      : null;
  if (legacyVips && Object.prototype.hasOwnProperty.call(legacyVips, cid) && legacyVips[cid] !== null && legacyVips[cid] !== undefined) {
    return true;
  }
  return false;
}

interface TenantHomeResolution {
  readonly ok: boolean;
  readonly effectiveHome: string;
  readonly tenantsRoot: string | null;
  readonly tenantHomeIsolated: boolean;
  readonly tenantHomeRelPath: string;
  readonly legacySharedHomeDetected: boolean;
  readonly conflictCode?: string;
  readonly conflictReason?: string;
}

function inspectManagedTenantHomeSubpaths(
  isolatedHome: string,
  realIso: string,
  cid: string,
): string | null {
  const managedDirs: readonly string[] = [
    "config",
    "state",
    "archive",
    join("archive", cid),
    "vip-workspaces",
    join("vip-workspaces", cid),
    join("vip-workspaces", cid, ".opencode"),
    join("vip-workspaces", cid, ".opencode", "skills"),
    join("vip-workspaces", cid, ".opencode", "skills", "tiktok-live-expert"),
    join("vip-workspaces", cid, "inbox_images"),
    "run",
    "logs",
  ];
  for (const relDir of managedDirs) {
    const full = join(isolatedHome, relDir);
    if (!pathExistsOrSymlink(full)) continue;
    try {
      const st = lstatSync(full);
      if (st.isSymbolicLink() || !st.isDirectory()) {
        return `tenant_subpath_symlink_or_not_dir:${relDir}`;
      }
      if (realpathSync(full) !== join(realIso, relDir)) {
        return `tenant_subpath_realpath_mismatch:${relDir}`;
      }
    } catch {
      return `tenant_subpath_unreadable:${relDir}`;
    }
  }

  const managedFiles: readonly string[] = [
    join("config", "guardian_config.json"),
    join("state", `provision_all_${cid}.json`),
    join("state", `shared_menu_remote_sync_${cid}.json`),
    join("state", `fnos_deploy_unit_${cid}.json`),
    join("state", `fnos_deploy_remote_sync_${cid}.json`),
    ...EXPECTED_WORKSPACE_FILES.map((rel) => join("vip-workspaces", cid, rel)),
  ];
  for (const relFile of managedFiles) {
    const full = join(isolatedHome, relFile);
    if (!pathExistsOrSymlink(full)) continue;
    try {
      const st = lstatSync(full);
      if (st.isSymbolicLink() || !st.isFile()) {
        return `tenant_subfile_symlink_or_not_file:${relFile}`;
      }
      if (realpathSync(full) !== join(realIso, relFile)) {
        return `tenant_subfile_realpath_mismatch:${relFile}`;
      }
    } catch {
      return `tenant_subfile_unreadable:${relFile}`;
    }
  }
  return null;
}

function inspectTenantHomeResolution(
  bridge: TrustedLiveGuardianSampleBridge,
  cid: string,
  bindingMode: "adopted_existing_readonly" | "managed_local_new",
): TenantHomeResolution {
  if (!SAFE_CID_RE.test(cid)) {
    return {
      ok: false,
      effectiveHome: bridge.liveGuardianHome,
      tenantsRoot: null,
      tenantHomeIsolated: false,
      tenantHomeRelPath: ".",
      legacySharedHomeDetected: false,
      conflictCode: "live_guardian_sample_client_id_invalid",
      conflictReason: "invalid_client_id",
    };
  }
  // Authoritative adopted_existing_readonly (e.g. xr30-fsx) ALWAYS stays on its legacy root untouched.
  if (bindingMode === "adopted_existing_readonly") {
    return {
      ok: true,
      effectiveHome: bridge.liveGuardianHome,
      tenantsRoot: null,
      tenantHomeIsolated: false,
      tenantHomeRelPath: ".",
      legacySharedHomeDetected: false,
    };
  }

  const tenantsRoot = resolveTenantsRootPath(bridge);
  const isolatedHome = join(tenantsRoot, cid);
  const tenantHomeRelPath = bridge.tenantHomesRoot ? cid : `tenants/${cid}`;

  // Defense-in-depth containment check against path traversal.
  if (dirname(resolve(isolatedHome)) !== resolve(tenantsRoot) || basename(resolve(isolatedHome)) !== cid) {
    return {
      ok: false,
      effectiveHome: isolatedHome,
      tenantsRoot,
      tenantHomeIsolated: false,
      tenantHomeRelPath,
      legacySharedHomeDetected: false,
      conflictCode: "live_guardian_sample_tenant_home_untrusted",
      conflictReason: "tenant_home_path_escape",
    };
  }

  // Verify tenantsRoot (if present) is a real non-symlink directory.
  if (pathExistsOrSymlink(tenantsRoot)) {
    try {
      const stRoot = lstatSync(tenantsRoot);
      if (stRoot.isSymbolicLink() || !stRoot.isDirectory()) {
        return {
          ok: false,
          effectiveHome: isolatedHome,
          tenantsRoot,
          tenantHomeIsolated: false,
          tenantHomeRelPath,
          legacySharedHomeDetected: false,
          conflictCode: "live_guardian_sample_tenant_home_untrusted",
          conflictReason: "tenants_root_symlink_or_not_dir",
        };
      }
    } catch {
      return {
        ok: false,
        effectiveHome: isolatedHome,
        tenantsRoot,
        tenantHomeIsolated: false,
        tenantHomeRelPath,
        legacySharedHomeDetected: false,
        conflictCode: "live_guardian_sample_tenant_home_untrusted",
        conflictReason: "tenants_root_unreadable",
      };
    }
  }

  // Verify isolatedHome (if present) is a real non-symlink directory strictly inside realpath(tenantsRoot).
  const isolatedExists = pathExistsOrSymlink(isolatedHome);
  if (isolatedExists) {
    try {
      const stIso = lstatSync(isolatedHome);
      if (stIso.isSymbolicLink() || !stIso.isDirectory()) {
        return {
          ok: false,
          effectiveHome: isolatedHome,
          tenantsRoot,
          tenantHomeIsolated: false,
          tenantHomeRelPath,
          legacySharedHomeDetected: false,
          conflictCode: "live_guardian_sample_tenant_home_untrusted",
          conflictReason: "tenant_home_symlink_or_not_dir",
        };
      }
      const realRoot = realpathSync(tenantsRoot);
      const realIso = realpathSync(isolatedHome);
      if (realIso !== join(realRoot, cid)) {
        return {
          ok: false,
          effectiveHome: isolatedHome,
          tenantsRoot,
          tenantHomeIsolated: false,
          tenantHomeRelPath,
          legacySharedHomeDetected: false,
          conflictCode: "live_guardian_sample_tenant_home_untrusted",
          conflictReason: "tenant_home_realpath_mismatch",
        };
      }
      const subpathErr = inspectManagedTenantHomeSubpaths(isolatedHome, realIso, cid);
      if (subpathErr !== null) {
        return {
          ok: false,
          effectiveHome: isolatedHome,
          tenantsRoot,
          tenantHomeIsolated: false,
          tenantHomeRelPath,
          legacySharedHomeDetected: false,
          conflictCode: "live_guardian_sample_tenant_home_untrusted",
          conflictReason: subpathErr,
        };
      }
    } catch {
      return {
        ok: false,
        effectiveHome: isolatedHome,
        tenantsRoot,
        tenantHomeIsolated: false,
        tenantHomeRelPath,
        legacySharedHomeDetected: false,
        conflictCode: "live_guardian_sample_tenant_home_untrusted",
        conflictReason: "tenant_home_unreadable",
      };
    }
  }

  // Detect pre-existing tenant provisioned on legacy shared root: preserve in place, NEVER auto-migrate/delete/duplicate!
  const legacyExists = hasLegacySharedRootTenantArtifacts(bridge.liveGuardianHome, cid);
  if (legacyExists) {
    if (isolatedExists) {
      return {
        ok: false,
        effectiveHome: bridge.liveGuardianHome,
        tenantsRoot,
        tenantHomeIsolated: false,
        tenantHomeRelPath: ".",
        legacySharedHomeDetected: true,
        conflictCode: "live_guardian_legacy_shared_home_conflict",
        conflictReason: "legacy_shared_root_and_isolated_home_both_exist",
      };
    }
    return {
      ok: false,
      effectiveHome: bridge.liveGuardianHome,
      tenantsRoot,
      tenantHomeIsolated: false,
      tenantHomeRelPath: ".",
      legacySharedHomeDetected: true,
      conflictCode: "live_guardian_legacy_shared_home_requires_explicit_plan",
      conflictReason: "legacy_shared_root_tenant_preserved_pending_explicit_plan",
    };
  }

  // Guard against multi-tenant directory collision inside this tenant's isolated home.
  if (isolatedExists) {
    const isoCfg = readJsonFileSafe(join(isolatedHome, "config", "guardian_config.json"));
    const isoVips =
      isoCfg && typeof isoCfg.vip_customers === "object" && isoCfg.vip_customers !== null && !Array.isArray(isoCfg.vip_customers)
        ? (isoCfg.vip_customers as Record<string, unknown>)
        : null;
    if (isoVips) {
      for (const otherCid of Object.keys(isoVips)) {
        if (otherCid !== cid) {
          return {
            ok: false,
            effectiveHome: isolatedHome,
            tenantsRoot,
            tenantHomeIsolated: true,
            tenantHomeRelPath,
            legacySharedHomeDetected: false,
            conflictCode: "live_guardian_sample_tenant_home_collision",
            conflictReason: `tenant_home_contains_other_tenant:${otherCid}`,
          };
        }
      }
    }
  }

  return {
    ok: true,
    effectiveHome: isolatedHome,
    tenantsRoot,
    tenantHomeIsolated: true,
    tenantHomeRelPath,
    legacySharedHomeDetected: false,
  };
}

function ensureIsolatedTenantHomeDir(tenantsRoot: string, isolatedHome: string, cid: string): string {
  if (!SAFE_CID_RE.test(cid)) {
    reject("live_guardian_sample_client_id_invalid", 400);
  }
  if (pathExistsOrSymlink(tenantsRoot)) {
    const st = lstatSync(tenantsRoot);
    if (st.isSymbolicLink() || !st.isDirectory()) {
      reject("live_guardian_sample_tenant_home_untrusted", 409);
    }
  } else {
    mkdirSync(tenantsRoot, { recursive: true, mode: 0o700 });
    chmodSync(tenantsRoot, 0o700);
  }
  const realRoot = realpathSync(tenantsRoot);
  if (pathExistsOrSymlink(isolatedHome)) {
    const st = lstatSync(isolatedHome);
    if (st.isSymbolicLink() || !st.isDirectory()) {
      reject("live_guardian_sample_tenant_home_untrusted", 409);
    }
  } else {
    mkdirSync(isolatedHome, { recursive: true, mode: 0o700 });
    chmodSync(isolatedHome, 0o700);
  }
  const realIso = realpathSync(isolatedHome);
  if (realIso !== join(realRoot, cid)) {
    reject("live_guardian_sample_tenant_home_untrusted", 409);
  }
  if (inspectManagedTenantHomeSubpaths(isolatedHome, realIso, cid) !== null) {
    reject("live_guardian_sample_tenant_home_untrusted", 409);
  }
  return realIso;
}

export function deriveLiveGuardianSampleClientId(accountId: number): string {
  const cid = `xr30_acct_${accountId}`;
  if (!Number.isSafeInteger(accountId) || accountId < 1 || !SAFE_CID_RE.test(cid)) {
    reject("invalid_request", 400);
  }
  return cid;
}

interface DerivedOrderFacts {
  readonly accountId: number;
  readonly deliveryId: string;
  readonly generation: number;
  readonly configurationVersion: string;
  readonly deviceId: string | null;
  readonly deviceBindingCommitment: string | null;
  readonly orderSource: "stock_sample_evidence" | "standard_router_order";
  readonly clientId: string;
  readonly bindingMode: "adopted_existing_readonly" | "managed_local_new";
  readonly prebound: LiveGuardianPreboundOrderBinding | null;
  readonly preboundScopeMismatch: boolean;
  readonly effectiveChatIdSha256: string | null;
  readonly adminOpenIds: readonly string[];
  readonly appIdSha256: string | null;
  readonly expectedBotName: string | null;
  readonly allowAutoClaimGroup: boolean;
  readonly displayName: string;
  readonly quotaGb: number;
  readonly e1WgIp: string;
  readonly e2WgIp: string;
  readonly relayEmails: readonly string[];
  readonly appEmails: readonly string[];
  readonly existingKeysOnDevice: boolean;
  readonly existingExitWg: boolean;
  readonly exit20ColEnabled: false;
  readonly existingRelayIdentities: boolean;
  readonly existingRouterApplied: boolean;
  readonly sixLaneVerificationStatus: "verified_6_of_6" | "incomplete" | "pending_unverified";
}

function stripCidrIp(cidr: string | undefined | null): string {
  if (!cidr) return "";
  const ip = cidr.split("/")[0]?.trim() ?? "";
  return IPV4_RE.test(ip) ? ip : "";
}

function deriveOrderFactsForAuthorizedSample(
  db: DatabaseConnection,
  currentBindings: readonly LiveGuardianPreboundOrderBinding[],
  accountId: number,
  now: Date,
): DerivedOrderFacts | null {
  const deliveryEntry = readRouterDelivery(db, accountId);
  if (!deliveryEntry) return null;
  const delivery = deliveryEntry.state;

  const prebound = currentBindings.find((b) => b.accountId === accountId) ?? null;
  let pin: ReturnType<typeof readStockSampleDevicePin> = null;
  try {
    pin = readStockSampleDevicePin(db, accountId, delivery.generation);
  } catch {
    pin = null;
  }
  const boundPlan = readBoundRouterPlan(db, accountId, now.getTime());
  const boundMatchesDelivery =
    boundPlan !== null &&
    boundPlan.lease.generation === delivery.generation &&
    boundPlan.plan.deliveryId === delivery.deliveryId &&
    boundPlan.plan.configurationVersion === delivery.configurationVersion;

  if (!pin && !boundMatchesDelivery && !prebound) {
    return null;
  }
  const orderSource: "stock_sample_evidence" | "standard_router_order" =
    pin !== null ? "stock_sample_evidence" : "standard_router_order";

  const accountRow = db
    .prepare(
      `SELECT id, account_key, display_name, monthly_quota_bytes FROM traffic_accounts WHERE id = ? LIMIT 1`,
    )
    .all(accountId)[0] as
    | {
        readonly id: number;
        readonly account_key: string;
        readonly display_name: string | null;
        readonly monthly_quota_bytes: number;
      }
    | undefined;
  if (!accountRow) return null;

  const bindingRows = db
    .prepare(
      `SELECT node_id, client_email, role FROM traffic_account_bindings WHERE account_id = ? ORDER BY id ASC`,
    )
    .all(accountId) as readonly {
    readonly node_id: number;
    readonly client_email: string;
    readonly role: string;
  }[];

  const relayEmailsSet = new Set<string>();
  const appEmailsSet = new Set<string>();
  const distinctNodeIds = new Set<number>();
  for (const row of bindingRows) {
    const em = row.client_email?.trim() ?? "";
    if (!em || !SAFE_EMAIL_RE.test(em)) continue;
    distinctNodeIds.add(row.node_id);
    relayEmailsSet.add(em);
    if (row.role === "app" || em.toLowerCase().startsWith("app-")) {
      appEmailsSet.add(em);
    }
  }

  const peers = boundPlan ? routerBindingPlan(boundPlan.lease).peers : [];
  const e1Peer = peers.find((p) => p.role === "e1_business");
  const e2Peer = peers.find((p) => p.role === "e2_business");
  const e1WgIp = stripCidrIp(e1Peer?.clientAddress);
  const e2WgIp = stripCidrIp(e2Peer?.clientAddress);

  const safeDisplayRaw = (accountRow.display_name || accountRow.account_key || `XR30 Sample ${accountId}`)
    .replace(/[\r\n\t<>'"`]/g, " ")
    .trim()
    .slice(0, 60);
  const quotaGb =
    Number.isFinite(accountRow.monthly_quota_bytes) && accountRow.monthly_quota_bytes > 0
      ? Math.round((accountRow.monthly_quota_bytes / 1_073_741_824) * 100) / 100
      : 0;

  const preboundScopeMismatch =
    prebound !== null &&
    (prebound.deliveryId !== delivery.deliveryId || prebound.generation !== delivery.generation);
  const preboundMatched = prebound !== null && !preboundScopeMismatch ? prebound : null;
  const clientId = prebound !== null ? prebound.clientId : deriveLiveGuardianSampleClientId(accountId);
  const bindingMode: "adopted_existing_readonly" | "managed_local_new" =
    prebound !== null && prebound.mode === "adopt_existing_readonly"
      ? "adopted_existing_readonly"
      : "managed_local_new";
  // NEVER fall back to root shared chat/admin/app/botName for managed_local_new tenants!
  const effectiveChatIdSha256 = preboundMatched !== null ? preboundMatched.chatIdSha256 : null;
  const adminOpenIds =
    preboundMatched?.adminOpenIds && preboundMatched.adminOpenIds.length > 0
      ? preboundMatched.adminOpenIds
      : Object.freeze([]);
  const appIdSha256 = preboundMatched?.appIdSha256 ?? null;
  const expectedBotName = preboundMatched?.expectedBotName ?? null;
  const allowAutoClaimGroup =
    bindingMode === "managed_local_new" &&
    preboundMatched?.allowAutoClaimGroup === true &&
    effectiveChatIdSha256 !== null &&
    adminOpenIds.length > 0 &&
    appIdSha256 !== null;

  const sixReadback = delivery.device?.stagedDelivery?.sixLaneReadback;
  const sixLaneVerificationStatus: "verified_6_of_6" | "incomplete" | "pending_unverified" =
    sixReadback?.status === "verified_6_of_6"
      ? "verified_6_of_6"
      : sixReadback?.status === "incomplete"
        ? "incomplete"
        : "pending_unverified";

  // Formal device-trust predicate (matches router-device-install.ts evaluateRouterCloneInstallReadiness):
  // assign_device alone creates device.id + credentialSha256 before any real device has claimed!
  // Only expose deviceId / deviceBindingCommitment once the current credential is claimed,
  // preflight has been reported, 3-key possession proof is verified, and no credentialRenewal is pending.
  const dev = delivery.device;
  const rawDevId = typeof dev?.id === "string" ? dev.id.trim() : "";
  const rawDevCommit =
    typeof dev?.credentialSha256 === "string" ? dev.credentialSha256.trim().toLowerCase() : "";
  const rawProofDigest =
    typeof dev?.pairedKeyProofDigest === "string" ? dev.pairedKeyProofDigest.trim().toLowerCase() : "";
  const hasAllThreePairedKeys = Boolean(
    dev?.pairedKeys &&
      typeof dev.pairedKeys.e1_business === "string" &&
      dev.pairedKeys.e1_business.trim().length > 0 &&
      typeof dev.pairedKeys.e1_probe === "string" &&
      dev.pairedKeys.e1_probe.trim().length > 0 &&
      typeof dev.pairedKeys.e2_business === "string" &&
      dev.pairedKeys.e2_business.trim().length > 0,
  );
  const deviceClaimAndPopVerified = Boolean(
    dev &&
      SAFE_DEVICE_ID_RE.test(rawDevId) &&
      HEX_64_RE.test(rawDevCommit) &&
      typeof dev.claimedAt === "string" &&
      dev.claimedAt.trim().length > 0 &&
      typeof dev.preflightReportedAt === "string" &&
      dev.preflightReportedAt.trim().length > 0 &&
      hasAllThreePairedKeys &&
      typeof dev.pairedKeysVerifiedAt === "string" &&
      dev.pairedKeysVerifiedAt.trim().length > 0 &&
      HEX_64_RE.test(rawProofDigest) &&
      dev.credentialRenewal === undefined,
  );
  const deviceId = deviceClaimAndPopVerified ? rawDevId : null;
  const deviceBindingCommitment = deviceClaimAndPopVerified ? rawDevCommit : null;

  return {
    accountId,
    deliveryId: delivery.deliveryId,
    generation: delivery.generation,
    configurationVersion: delivery.configurationVersion,
    deviceId,
    deviceBindingCommitment,
    orderSource,
    clientId,
    bindingMode,
    prebound,
    preboundScopeMismatch,
    effectiveChatIdSha256,
    adminOpenIds,
    appIdSha256,
    expectedBotName,
    allowAutoClaimGroup,
    displayName: safeDisplayRaw || `XR30 Sample ${accountId}`,
    quotaGb,
    e1WgIp,
    e2WgIp,
    relayEmails: [...relayEmailsSet].sort(),
    appEmails: [...appEmailsSet].sort(),
    existingKeysOnDevice:
      delivery.device?.pairedKeys !== undefined && delivery.device.preflightReportedAt !== undefined,
    existingExitWg: e1WgIp !== "" && e2WgIp !== "",
    exit20ColEnabled: false,
    existingRelayIdentities: distinctNodeIds.size >= 2 && bindingRows.length >= 6 && relayEmailsSet.size >= 3,
    existingRouterApplied: delivery.device?.stagedDelivery?.status === "applied_local_verified",
    sixLaneVerificationStatus,
  };
}

function computeOrderFactsDigest(
  facts: DerivedOrderFacts,
  effectiveHome: string,
  isolatedMenuPort: number,
  sharedPublicMenuBaseUrl: string | null = null,
): string {
  return sha256Hex(
    JSON.stringify({
      accountId: facts.accountId,
      deliveryId: facts.deliveryId,
      generation: facts.generation,
      configurationVersion: facts.configurationVersion,
      deviceId: facts.deviceId,
      deviceBindingCommitment: facts.deviceBindingCommitment,
      orderSource: facts.orderSource,
      clientId: facts.clientId,
      bindingMode: facts.bindingMode,
      effectiveHome,
      effectiveChatIdSha256: facts.effectiveChatIdSha256,
      adminOpenIds: facts.adminOpenIds,
      appIdSha256: facts.appIdSha256,
      expectedBotName: facts.expectedBotName,
      allowAutoClaimGroup: facts.allowAutoClaimGroup,
      displayName: facts.displayName,
      quotaGb: facts.quotaGb,
      e1WgIp: facts.e1WgIp,
      e2WgIp: facts.e2WgIp,
      relayEmails: facts.relayEmails,
      appEmails: facts.appEmails,
      existingKeysOnDevice: facts.existingKeysOnDevice,
      existingExitWg: facts.existingExitWg,
      existingRelayIdentities: facts.existingRelayIdentities,
      existingRouterApplied: facts.existingRouterApplied,
      isolatedMenuPort,
      ...(sharedPublicMenuBaseUrl ? { sharedPublicMenuBaseUrl } : {}),
    }),
  );
}

const SAMPLE_OPENCODE_V2_ALLOWED_FILES = [
  "sanitized_status.json",
  "sanitized_sessions.json",
  "latest_blackbox_detail.txt",
] as const;
const SAMPLE_OPENCODE_FORBIDDEN_EXT_KEYS = [
  "mcp",
  "mcpServers",
  "plugins",
  "agents",
  "commands",
  "customTools",
  "providers",
  "tools",
] as const;

function isExactOfficialV2PermissionRule(
  value: unknown,
): value is { readonly action: string; readonly resource: string; readonly effect: string } {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj);
  return (
    keys.length === 3 &&
    typeof obj.action === "string" &&
    typeof obj.resource === "string" &&
    typeof obj.effect === "string"
  );
}

function isWorkspaceOpencodeSandboxVerified(
  ocDoc: Record<string, unknown> | null,
  wsDir: string,
): boolean {
  if (!ocDoc) return false;
  const hasV1 = Object.prototype.hasOwnProperty.call(ocDoc, "permission") && ocDoc.permission !== undefined;
  const hasV2 = Object.prototype.hasOwnProperty.call(ocDoc, "permissions") && ocDoc.permissions !== undefined;
  // Mixed V1 + V2 drops deny-all in OpenCode v2.4.3 and MUST NEVER be treated as isolated.
  if (hasV1 && hasV2) {
    return false;
  }
  if (hasV2) {
    for (const extKey of SAMPLE_OPENCODE_FORBIDDEN_EXT_KEYS) {
      const extVal = ocDoc[extKey];
      if (extVal !== undefined && extVal !== null && extVal !== false) {
        if (Array.isArray(extVal) && extVal.length === 0) continue;
        if (typeof extVal === "object" && Object.keys(extVal as Record<string, unknown>).length === 0) continue;
        return false;
      }
    }
    const perms = ocDoc.permissions;
    if (!Array.isArray(perms) || perms.length < 1 || perms.length > 1 + SAMPLE_OPENCODE_V2_ALLOWED_FILES.length) {
      return false;
    }
    const first = perms[0];
    if (
      !isExactOfficialV2PermissionRule(first) ||
      first.action !== "*" ||
      first.resource !== "*" ||
      first.effect !== "deny"
    ) {
      return false;
    }
    let wsReal: string;
    try {
      wsReal = existsSync(wsDir) ? realpathSync(wsDir) : resolve(wsDir);
    } catch {
      wsReal = resolve(wsDir);
    }
    const allowedAbs = new Set<string>(SAMPLE_OPENCODE_V2_ALLOWED_FILES.map((fn) => join(wsReal, fn)));
    const seenRes = new Set<string>();
    for (let i = 1; i < perms.length; i += 1) {
      const rule = perms[i];
      if (!isExactOfficialV2PermissionRule(rule)) return false;
      if (rule.action !== "read" || rule.effect !== "allow") return false;
      const res = rule.resource;
      if (
        !isAbsolute(res) ||
        /[*?[\]\0]/.test(res) ||
        res.split("/").includes("..") ||
        !allowedAbs.has(res) ||
        seenRes.has(res)
      ) {
        return false;
      }
      seenRes.add(res);
    }
    return true;
  }
  if (hasV1) {
    // Allow historical V1-only config for legacy/existing readback compatibility.
    const perm =
      typeof ocDoc.permission === "object" && ocDoc.permission !== null && !Array.isArray(ocDoc.permission)
        ? (ocDoc.permission as Record<string, unknown>)
        : null;
    return (
      perm !== null &&
      perm.glob === "deny" &&
      perm.grep === "deny" &&
      perm.list === "deny" &&
      perm.external_directory === "deny"
    );
  }
  return false;
}

function readJsonFileSafe(path: string): Record<string, unknown> | null {
  if (!existsSync(path)) return null;
  try {
    const lst = lstatSync(path);
    if (lst.isSymbolicLink() || !lst.isFile() || lst.size > MAX_ARCHIVE_MANIFEST_BYTES) {
      return null;
    }
    const parsed = JSON.parse(readFileSync(path, "utf8")) as unknown;
    return typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

function parseReceiptSteps(raw: unknown): readonly LiveGuardianSampleStepSummary[] {
  if (!Array.isArray(raw)) return [];
  const out: LiveGuardianSampleStepSummary[] = [];
  for (const item of raw) {
    if (typeof item !== "object" || item === null || Array.isArray(item)) continue;
    const obj = item as Record<string, unknown>;
    const step = obj.step;
    const id = obj.id;
    const status = obj.status;
    const reason = obj.reason;
    if (
      typeof step === "number" &&
      typeof id === "string" &&
      (status === "skipped_existing" ||
        status === "completed_local" ||
        status === "pending" ||
        status === "blocked") &&
      typeof reason === "string"
    ) {
      out.push({
        step,
        id,
        status,
        reason,
        remoteExecuted: false,
      });
    }
  }
  return out;
}

function extractCustomerChatSha256(vcfgObj: Record<string, unknown> | null): string | null {
  if (!vcfgObj) return null;
  const rawSha = typeof vcfgObj.vip_chat_id_sha256 === "string" ? vcfgObj.vip_chat_id_sha256.trim().toLowerCase() : "";
  if (HEX_64_RE.test(rawSha)) {
    return rawSha;
  }
  const rawChat = typeof vcfgObj.vip_chat_id === "string" ? vcfgObj.vip_chat_id.trim() : "";
  if (rawChat) {
    return sha256Hex(rawChat);
  }
  return null;
}

interface ActiveTenantRecord {
  readonly clientId: string;
  readonly accountId: number | null;
  readonly chatSha256: string | null;
  readonly menuPort: number | null;
  readonly source: "sealed_binding" | "legacy_root" | "tenant_home";
}

function readValidConfigMenuPort(cfgDoc: Record<string, unknown> | null): {
  readonly present: boolean;
  readonly port: number | null;
  readonly invalid: boolean;
} {
  const fapp =
    cfgDoc && typeof cfgDoc.feishu_app === "object" && cfgDoc.feishu_app !== null && !Array.isArray(cfgDoc.feishu_app)
      ? (cfgDoc.feishu_app as Record<string, unknown>)
      : null;
  if (!fapp || fapp.local_menu_port === undefined || fapp.local_menu_port === null || fapp.local_menu_port === "") {
    return { present: false, port: null, invalid: false };
  }
  const raw = fapp.local_menu_port;
  const num = typeof raw === "number" ? raw : Number.parseInt(String(raw).trim(), 10);
  if (
    !Number.isSafeInteger(num) ||
    num < 1024 ||
    num > 65_535 ||
    num === SHARED_PROD_MENU_PORT ||
    num === SHARED_MENU_DISPATCHER_PORT
  ) {
    return { present: true, port: Number.isSafeInteger(num) ? num : null, invalid: true };
  }
  return { present: true, port: num, invalid: false };
}

function collectActiveRecordsFromConfig(
  cfgDoc: Record<string, unknown> | null,
  source: "legacy_root" | "tenant_home",
  out: ActiveTenantRecord[],
): void {
  if (!cfgDoc) return;
  const vips =
    typeof cfgDoc.vip_customers === "object" && cfgDoc.vip_customers !== null && !Array.isArray(cfgDoc.vip_customers)
      ? (cfgDoc.vip_customers as Record<string, unknown>)
      : null;
  if (!vips) return;
  const portInfo = readValidConfigMenuPort(cfgDoc);
  const cfgPort = !portInfo.invalid ? portInfo.port : null;
  for (const [entryCid, rawEntry] of Object.entries(vips)) {
    if (!rawEntry || typeof rawEntry !== "object" || Array.isArray(rawEntry)) continue;
    const vObj = rawEntry as Record<string, unknown>;
    if (vObj.enabled === false) continue;
    const osObj =
      typeof vObj.order_scope === "object" && vObj.order_scope !== null && !Array.isArray(vObj.order_scope)
        ? (vObj.order_scope as Record<string, unknown>)
        : null;
    const acctId =
      osObj && typeof osObj.account_id === "number" && Number.isSafeInteger(osObj.account_id) && osObj.account_id >= 1
        ? osObj.account_id
        : null;
    out.push({
      clientId: entryCid,
      accountId: acctId,
      chatSha256: extractCustomerChatSha256(vObj),
      menuPort: cfgPort,
      source,
    });
  }
}

function scanAllActiveTenantRecords(
  bridge: TrustedLiveGuardianSampleBridge,
  currentBindings: readonly LiveGuardianPreboundOrderBinding[],
): readonly ActiveTenantRecord[] {
  const out: ActiveTenantRecord[] = [];
  for (const b of currentBindings) {
    out.push({
      clientId: b.clientId,
      accountId: b.accountId,
      chatSha256: b.chatIdSha256,
      menuPort: b.isolatedMenuPort ?? null,
      source: "sealed_binding",
    });
  }
  // Scan legacy shared root (e.g. adopted_existing_readonly like xr30-fsx or legacy tenants)
  collectActiveRecordsFromConfig(
    readJsonFileSafe(join(bridge.liveGuardianHome, "config", "guardian_config.json")),
    "legacy_root",
    out,
  );
  // Scan all isolated sibling tenant homes under tenantsRoot (skip symlinks & invalid names safely)
  const tenantsRoot = resolveTenantsRootPath(bridge);
  if (pathExistsOrSymlink(tenantsRoot)) {
    try {
      const stRoot = lstatSync(tenantsRoot);
      if (!stRoot.isSymbolicLink() && stRoot.isDirectory()) {
        for (const dirName of readdirSync(tenantsRoot)) {
          if (!SAFE_CID_RE.test(dirName)) continue;
          const siblingHome = join(tenantsRoot, dirName);
          const siblingCfgDir = join(siblingHome, "config");
          try {
            const stSib = lstatSync(siblingHome);
            if (stSib.isSymbolicLink() || !stSib.isDirectory()) continue;
            if (pathExistsOrSymlink(siblingCfgDir)) {
              const stCfgDir = lstatSync(siblingCfgDir);
              if (stCfgDir.isSymbolicLink() || !stCfgDir.isDirectory()) continue;
            }
          } catch {
            continue;
          }
          collectActiveRecordsFromConfig(
            readJsonFileSafe(join(siblingCfgDir, "guardian_config.json")),
            "tenant_home",
            out,
          );
        }
      }
    } catch {
      // Unreadable tenantsRoot is handled explicitly by inspectTenantHomeResolution.
    }
  }
  return out;
}

function findChatGroupConflictClientId(
  activeRecords: readonly ActiveTenantRecord[],
  targetAccountId: number,
  targetClientId: string,
  targetChatSha: string | null,
): string | null {
  if (!targetChatSha || !HEX_64_RE.test(targetChatSha)) return null;
  for (const rec of activeRecords) {
    const sameTenant =
      rec.clientId === targetClientId &&
      (rec.accountId === null || rec.accountId === targetAccountId);
    if (sameTenant) continue;
    if (rec.chatSha256 && timingSafeHex64Equal(rec.chatSha256, targetChatSha)) {
      return rec.clientId;
    }
  }
  return null;
}

function deriveDeterministicTenantMenuPort(basePort: number, accountId: number): number {
  const offset = Math.max(0, accountId - 1);
  let cand = basePort + offset;
  if (cand > 65_535) {
    cand = 18_800 + ((cand - 18_800) % 40_000);
  }
  while (cand === SHARED_PROD_MENU_PORT || cand === SHARED_MENU_DISPATCHER_PORT) {
    cand += 1;
  }
  return cand;
}

interface TenantMenuPortResolution {
  readonly port: number;
  readonly conflictCode?: string;
  readonly conflictReason?: string;
}

function resolveTenantMenuPort(
  bridge: TrustedLiveGuardianSampleBridge,
  facts: DerivedOrderFacts,
  cfgDoc: Record<string, unknown> | null,
  activeRecords: readonly ActiveTenantRecord[],
): TenantMenuPortResolution {
  const preboundMatched = facts.prebound !== null && !facts.preboundScopeMismatch ? facts.prebound : null;
  const diskPortInfo = readValidConfigMenuPort(cfgDoc);

  if (facts.bindingMode === "adopted_existing_readonly") {
    const port = preboundMatched?.isolatedMenuPort ?? (!diskPortInfo.invalid && diskPortInfo.port !== null ? diskPortInfo.port : bridge.isolatedMenuPort);
    return { port };
  }

  // Build maps of isolated menu ports held by OTHER active tenants:
  // - occupiedOnDiskByOthers: actually persisted on disk in another tenant's home or legacy root.
  // - occupiedByOthers: disk + sealed bindings (used for explicit sealed requests & new allocations).
  const occupiedOnDiskByOthers = new Map<number, string>();
  const occupiedByOthers = new Map<number, string>();
  for (const rec of activeRecords) {
    const sameTenant =
      rec.clientId === facts.clientId &&
      (rec.accountId === null || rec.accountId === facts.accountId);
    if (sameTenant) continue;
    if (rec.menuPort !== null) {
      if (!occupiedByOthers.has(rec.menuPort)) {
        occupiedByOthers.set(rec.menuPort, rec.clientId);
      }
      if (rec.source !== "sealed_binding" && !occupiedOnDiskByOthers.has(rec.menuPort)) {
        occupiedOnDiskByOthers.set(rec.menuPort, rec.clientId);
      }
    }
  }
  // Reserve legacy shared root default port if legacy root hosts another enabled tenant without explicit local_menu_port.
  const otherLegacy = activeRecords.find(
    (rec) =>
      rec.source === "legacy_root" &&
      !(rec.clientId === facts.clientId && (rec.accountId === null || rec.accountId === facts.accountId)),
  );
  if (otherLegacy) {
    if (!occupiedByOthers.has(bridge.isolatedMenuPort)) {
      occupiedByOthers.set(bridge.isolatedMenuPort, otherLegacy.clientId);
    }
    if (!occupiedOnDiskByOthers.has(bridge.isolatedMenuPort)) {
      occupiedOnDiskByOthers.set(bridge.isolatedMenuPort, otherLegacy.clientId);
    }
  }

  if (diskPortInfo.invalid) {
    return {
      port: diskPortInfo.port ?? SHARED_PROD_MENU_PORT,
      conflictCode: "live_guardian_sample_invalid_isolated_menu_port",
      conflictReason: `disk_menu_port_invalid:${diskPortInfo.port ?? "invalid"}`,
    };
  }

  // Priority 1: Explicit sealed isolatedMenuPort for this tenant (fail-closed on collision with any other tenant!)
  if (preboundMatched?.isolatedMenuPort !== undefined) {
    const chosen = preboundMatched.isolatedMenuPort;
    const owner = occupiedByOthers.get(chosen);
    if (owner !== undefined) {
      return {
        port: chosen,
        conflictCode: "live_guardian_sample_menu_port_conflict",
        conflictReason: `isolated_menu_port_conflict:${owner}:${chosen}`,
      };
    }
    return { port: chosen };
  }

  // Priority 2: Stable persisted port already recorded in THIS tenant's isolated guardian_config.json
  // (never broken by another unprovisioned tenant's bad binding; still fail-closed on real disk collision!)
  if (diskPortInfo.port !== null) {
    const chosen = diskPortInfo.port;
    const owner = occupiedOnDiskByOthers.get(chosen);
    if (owner !== undefined) {
      return {
        port: chosen,
        conflictCode: "live_guardian_sample_menu_port_conflict",
        conflictReason: `isolated_menu_port_conflict:${owner}:${chosen}`,
      };
    }
    return { port: chosen };
  }

  // Priority 3: Deterministic per-tenant port derived from (bridge.isolatedMenuPort, accountId),
  // skipping 18799 and any port already occupied by legacy root or sibling tenants.
  let cand = deriveDeterministicTenantMenuPort(bridge.isolatedMenuPort, facts.accountId);
  for (let probe = 0; probe < 1024; probe += 1) {
    if (
      cand !== SHARED_PROD_MENU_PORT &&
      cand !== SHARED_MENU_DISPATCHER_PORT &&
      !occupiedByOthers.has(cand)
    ) {
      return { port: cand };
    }
    cand = cand >= 58_799 ? 18_800 : cand + 1;
    while (cand === SHARED_PROD_MENU_PORT || cand === SHARED_MENU_DISPATCHER_PORT) {
      cand += 1;
    }
  }
  return {
    port: bridge.isolatedMenuPort,
    conflictCode: "live_guardian_sample_menu_port_conflict",
    conflictReason: "isolated_menu_port_exhausted",
  };
}

interface FreshExitRoleProof {
  readonly role: "E1" | "E2";
  readonly dateCst: string;
  readonly latestRowCst: string;
  readonly latestRowUtcEpoch: number;
}

interface FreshExit20ColReadback {
  readonly bothVerified: boolean;
  readonly e1Verified: boolean;
  readonly e2Verified: boolean;
  readonly observedAtCst: string | null;
}

interface FreshExitVerificationContext {
  readonly now: Date;
  readonly accountId: number;
  readonly deliveryId: string;
  readonly generation: number;
  readonly e1WgIp: string;
  readonly e2WgIp: string;
}

interface TenantArchiveReadback {
  readonly archiveDirReady: boolean;
  readonly blackboxArchiveStatus:
    | "pending_no_trusted_archive"
    | "trusted_archive_present"
    | "archive_readback_error";
  readonly blackboxArchiveDates: readonly string[];
  readonly blackboxArchiveRoles: readonly LiveGuardianBlackboxRole[];
  readonly freshExit20Col: FreshExit20ColReadback;
}

const EMPTY_FRESH_EXIT_READBACK: FreshExit20ColReadback = Object.freeze({
  bothVerified: false,
  e1Verified: false,
  e2Verified: false,
  observedAtCst: null,
});

function parseCstDateTimeToUtcEpoch(cst: string): number | null {
  const m = CST_DATETIME_RE.exec(cst.trim());
  if (!m) return null;
  const y = Number.parseInt(m[1]!, 10);
  const mo = Number.parseInt(m[2]!, 10);
  const d = Number.parseInt(m[3]!, 10);
  const hh = Number.parseInt(m[4]!, 10);
  const mm = Number.parseInt(m[5]!, 10);
  const ss = Number.parseInt(m[6]!, 10);
  if (mo < 1 || mo > 12 || d < 1 || d > 31 || hh > 23 || mm > 59 || ss > 59) {
    return null;
  }
  const utcMs = Date.UTC(y, mo - 1, d, hh, mm, ss) - 8 * 3600 * 1000;
  const check = new Date(utcMs + 8 * 3600 * 1000);
  if (
    check.getUTCFullYear() !== y ||
    check.getUTCMonth() + 1 !== mo ||
    check.getUTCDate() !== d ||
    check.getUTCHours() !== hh ||
    check.getUTCMinutes() !== mm ||
    check.getUTCSeconds() !== ss
  ) {
    return null;
  }
  return Math.floor(utcMs / 1000);
}

function readSafeArchiveFileBytes(tenantArchiveDir: string, relPath: string, maxBytes: number): Buffer | null {
  if (!isSafeRegularArchiveChild(tenantArchiveDir, relPath)) return null;
  const fullPath = join(tenantArchiveDir, relPath);
  let fd: number | null = null;
  try {
    fd = openSync(fullPath, constants.O_RDONLY | constants.O_NOFOLLOW);
    const fst = fstatSync(fd);
    if (!fst.isFile() || fst.size > maxBytes) {
      return null;
    }
    return readFileSync(fd);
  } catch {
    return null;
  } finally {
    if (fd !== null) {
      try {
        closeSync(fd);
      } catch {
        // ignore close error
      }
    }
  }
}

function verifyExitLogHasFreshValid20ColRow(
  rawBytes: Buffer,
  expectedSha256: string,
  expectedLatestRowHms: string,
): boolean {
  if (!timingSafeHex64Equal(sha256Hex(rawBytes), expectedSha256.trim().toLowerCase())) {
    return false;
  }
  const text = rawBytes.toString("utf8");
  let validRows = 0;
  let foundTargetHms = false;
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const parts = line.split(/\s+/);
    if (parts.length !== 20) return false;
    const hms = parts[0]!;
    if (!HMS_RE.test(hms)) return false;
    if (!PASSIVE_20COL_MODES.has(parts[1]!)) return false;
    for (const idx of [2, 3, 4, 5, 6, 7, 15, 16, 17, 18]) {
      if (!NON_NEG_INT_RE.test(parts[idx]!)) return false;
    }
    if (parts[9] !== "-" || parts[19] !== "-") return false;
    validRows += 1;
    if (hms === expectedLatestRowHms) {
      foundTargetHms = true;
    }
  }
  return validRows >= 1 && foundTargetHms;
}

function verifyFreshExitRoleReadback(
  tenantArchiveDir: string,
  exObj: Record<string, unknown>,
  expectedDate: string,
  ymd: string,
  ctx: FreshExitVerificationContext,
): FreshExitRoleProof | null {
  const role = exObj.role;
  if (role !== "E1" && role !== "E2") return null;
  const rawRb = exObj.live_recorder_readback;
  if (!rawRb || typeof rawRb !== "object" || Array.isArray(rawRb)) return null;
  const rb = rawRb as Record<string, unknown>;

  const expectedFile = `${role.toLowerCase()}-passive-${ymd}.log`;
  const expectedStateDir = `/var/lib/nsp-xr30-sample-rec/${role.toLowerCase()}`;
  if (
    rb.schema_version !== 1 ||
    rb.mode !== "passive_sample_continuous" ||
    rb.profile !== "xr30-sample" ||
    rb.role !== role ||
    rb.state !== "running" ||
    rb.wg_if !== "nspxr30wg" ||
    rb.state_dir !== expectedStateDir ||
    rb.date_cst !== expectedDate ||
    rb.active_file !== expectedFile ||
    exObj.file !== expectedFile
  ) {
    return null;
  }

  // Strictly bind to the exact same account + deliveryId + generation (never borrow across orders).
  const rawScope = rb.order_scope;
  if (!rawScope || typeof rawScope !== "object" || Array.isArray(rawScope)) return null;
  const scope = rawScope as Record<string, unknown>;
  if (
    scope.account_id !== ctx.accountId ||
    scope.delivery_id !== ctx.deliveryId ||
    scope.generation !== ctx.generation
  ) {
    return null;
  }

  // Strictly bind client_ip_sha256 to THIS order's exact E1/E2 business peer IP.
  const expectedWgIp = role === "E1" ? ctx.e1WgIp : ctx.e2WgIp;
  const reportedPeerSha = typeof rb.client_ip_sha256 === "string" ? rb.client_ip_sha256.trim().toLowerCase() : "";
  if (!expectedWgIp || !timingSafeHex64Equal(reportedPeerSha, sha256Hex(expectedWgIp))) {
    return null;
  }

  // Verify CST strings match UTC epochs and all freshness bounds hold against Auth `now`.
  const statusUpdatedCst = typeof rb.status_updated_at_cst === "string" ? rb.status_updated_at_cst.trim() : "";
  const latestRowHms = typeof rb.latest_row_hms_cst === "string" ? rb.latest_row_hms_cst.trim() : "";
  const statusUpdatedEpoch = rb.status_updated_utc_epoch;
  const latestRowEpoch = rb.latest_row_utc_epoch;
  const remoteEpoch = rb.remote_observed_utc_epoch;
  const receivedEpoch = rb.received_utc_epoch;
  const validRowCount = rb.valid_row_count;
  if (
    !statusUpdatedCst.startsWith(`${expectedDate} `) ||
    !HMS_RE.test(latestRowHms) ||
    typeof statusUpdatedEpoch !== "number" ||
    !Number.isSafeInteger(statusUpdatedEpoch) ||
    typeof latestRowEpoch !== "number" ||
    !Number.isSafeInteger(latestRowEpoch) ||
    typeof remoteEpoch !== "number" ||
    !Number.isSafeInteger(remoteEpoch) ||
    typeof receivedEpoch !== "number" ||
    !Number.isSafeInteger(receivedEpoch) ||
    typeof validRowCount !== "number" ||
    !Number.isSafeInteger(validRowCount) ||
    validRowCount < 1
  ) {
    return null;
  }

  const parsedStatusEpoch = parseCstDateTimeToUtcEpoch(statusUpdatedCst);
  const latestRowCst = `${expectedDate} ${latestRowHms}`;
  const parsedRowEpoch = parseCstDateTimeToUtcEpoch(latestRowCst);
  if (parsedStatusEpoch !== statusUpdatedEpoch || parsedRowEpoch !== latestRowEpoch) {
    return null;
  }

  const nowEpoch = Math.floor(ctx.now.getTime() / 1000);
  if (
    receivedEpoch < nowEpoch - EXIT_20COL_MAX_RECEIVED_AGE_SEC ||
    receivedEpoch > nowEpoch + EXIT_20COL_MAX_CLOCK_SKEW_SEC ||
    Math.abs(receivedEpoch - remoteEpoch) > EXIT_20COL_MAX_CLOCK_SKEW_SEC ||
    statusUpdatedEpoch < receivedEpoch - EXIT_20COL_MAX_SOURCE_AGE_SEC ||
    statusUpdatedEpoch > receivedEpoch + EXIT_20COL_MAX_CLOCK_SKEW_SEC ||
    statusUpdatedEpoch < nowEpoch - EXIT_20COL_MAX_RECEIVED_AGE_SEC ||
    statusUpdatedEpoch > nowEpoch + EXIT_20COL_MAX_CLOCK_SKEW_SEC ||
    latestRowEpoch < receivedEpoch - EXIT_20COL_MAX_SOURCE_AGE_SEC ||
    latestRowEpoch > receivedEpoch + EXIT_20COL_MAX_CLOCK_SKEW_SEC ||
    latestRowEpoch < nowEpoch - EXIT_20COL_MAX_RECEIVED_AGE_SEC ||
    latestRowEpoch > nowEpoch + EXIT_20COL_MAX_CLOCK_SKEW_SEC
  ) {
    return null;
  }

  // Verify the archived 20-col file on disk matches its SHA-256 and actually contains the fresh valid 20-col row.
  const expectedFileSha = typeof exObj.sha256 === "string" ? exObj.sha256.trim().toLowerCase() : "";
  if (!HEX_64_RE.test(expectedFileSha)) return null;
  const rawLogBytes = readSafeArchiveFileBytes(tenantArchiveDir, expectedFile, MAX_ARCHIVE_EXIT_LOG_BYTES);
  if (!rawLogBytes || !verifyExitLogHasFreshValid20ColRow(rawLogBytes, expectedFileSha, latestRowHms)) {
    return null;
  }

  return {
    role,
    dateCst: expectedDate,
    latestRowCst,
    latestRowUtcEpoch: latestRowEpoch,
  };
}

function isSafeRegularArchiveChild(tenantArchiveDir: string, relPath: unknown): boolean {
  if (typeof relPath !== "string" || !relPath.trim() || relPath.startsWith("/") || relPath.includes("\\") || relPath.includes("\0")) {
    return false;
  }
  const parts = relPath.split("/");
  if (parts.some((seg) => seg === "" || seg === "." || seg === "..")) {
    return false;
  }
  let cur = tenantArchiveDir;
  for (const seg of parts) {
    cur = join(cur, seg);
    try {
      const st = lstatSync(cur);
      if (st.isSymbolicLink()) return false;
    } catch {
      return false;
    }
  }
  try {
    const finalSt = lstatSync(cur);
    return finalSt.isFile();
  } catch {
    return false;
  }
}

function inspectTenantArchiveReadback(
  liveGuardianHome: string,
  cid: string,
  freshExitCtx?: FreshExitVerificationContext,
): TenantArchiveReadback {
  const archiveRoot = join(liveGuardianHome, "archive");
  if (existsSync(archiveRoot)) {
    try {
      const stRoot = lstatSync(archiveRoot);
      if (stRoot.isSymbolicLink() || !stRoot.isDirectory()) {
        return {
          archiveDirReady: false,
          blackboxArchiveStatus: "archive_readback_error",
          blackboxArchiveDates: [],
          blackboxArchiveRoles: [],
          freshExit20Col: EMPTY_FRESH_EXIT_READBACK,
        };
      }
    } catch {
      return {
        archiveDirReady: false,
        blackboxArchiveStatus: "archive_readback_error",
        blackboxArchiveDates: [],
        blackboxArchiveRoles: [],
        freshExit20Col: EMPTY_FRESH_EXIT_READBACK,
      };
    }
  }

  const tenantArchiveDir = join(archiveRoot, cid);
  if (!existsSync(tenantArchiveDir)) {
    return {
      archiveDirReady: false,
      blackboxArchiveStatus: "pending_no_trusted_archive",
      blackboxArchiveDates: [],
      blackboxArchiveRoles: [],
      freshExit20Col: EMPTY_FRESH_EXIT_READBACK,
    };
  }
  try {
    const stDir = lstatSync(tenantArchiveDir);
    if (stDir.isSymbolicLink() || !stDir.isDirectory()) {
      return {
        archiveDirReady: false,
        blackboxArchiveStatus: "archive_readback_error",
        blackboxArchiveDates: [],
        blackboxArchiveRoles: [],
        freshExit20Col: EMPTY_FRESH_EXIT_READBACK,
      };
    }
  } catch {
    return {
      archiveDirReady: false,
      blackboxArchiveStatus: "archive_readback_error",
      blackboxArchiveDates: [],
      blackboxArchiveRoles: [],
      freshExit20Col: EMPTY_FRESH_EXIT_READBACK,
    };
  }

  let entries: string[] = [];
  try {
    entries = readdirSync(tenantArchiveDir);
  } catch {
    return {
      archiveDirReady: false,
      blackboxArchiveStatus: "archive_readback_error",
      blackboxArchiveDates: [],
      blackboxArchiveRoles: [],
      freshExit20Col: EMPTY_FRESH_EXIT_READBACK,
    };
  }

  const dates = new Set<string>();
  const roles = new Set<LiveGuardianBlackboxRole>();
  let bestFreshE1: FreshExitRoleProof | null = null;
  let bestFreshE2: FreshExitRoleProof | null = null;
  for (const name of entries) {
    const match = TRUSTED_BLACKBOX_MANIFEST_RE.exec(name);
    if (!match) continue;
    const ymd = match[1]!;
    const expectedDate = `${ymd.slice(0, 4)}-${ymd.slice(4, 6)}-${ymd.slice(6, 8)}`;
    const fullPath = join(tenantArchiveDir, name);
    const doc = readJsonFileSafe(fullPath);
    if (
      !doc ||
      doc.schema_version !== 1 ||
      doc.kind !== "xr30_trusted_tenant_blackbox_archive_v1" ||
      doc.client_id !== cid ||
      doc.date_cst !== expectedDate ||
      !doc.sources ||
      typeof doc.sources !== "object" ||
      Array.isArray(doc.sources)
    ) {
      return {
        archiveDirReady: true,
        blackboxArchiveStatus: "archive_readback_error",
        blackboxArchiveDates: [],
        blackboxArchiveRoles: [],
        freshExit20Col: EMPTY_FRESH_EXIT_READBACK,
      };
    }
    const sources = doc.sources as Record<string, unknown>;
    let foundAnySource = false;
    if (sources.router !== undefined && sources.router !== null) {
      if (typeof sources.router !== "object" || Array.isArray(sources.router)) {
        return {
          archiveDirReady: true,
          blackboxArchiveStatus: "archive_readback_error",
          blackboxArchiveDates: [],
          blackboxArchiveRoles: [],
          freshExit20Col: EMPTY_FRESH_EXIT_READBACK,
        };
      }
      const rSpec = sources.router as Record<string, unknown>;
      if (!isSafeRegularArchiveChild(tenantArchiveDir, rSpec.file)) {
        return {
          archiveDirReady: true,
          blackboxArchiveStatus: "archive_readback_error",
          blackboxArchiveDates: [],
          blackboxArchiveRoles: [],
          freshExit20Col: EMPTY_FRESH_EXIT_READBACK,
        };
      }
      roles.add("XR30");
      foundAnySource = true;
    }
    if (Array.isArray(sources.exits)) {
      for (const ex of sources.exits) {
        if (!ex || typeof ex !== "object" || Array.isArray(ex)) {
          return {
            archiveDirReady: true,
            blackboxArchiveStatus: "archive_readback_error",
            blackboxArchiveDates: [],
            blackboxArchiveRoles: [],
            freshExit20Col: EMPTY_FRESH_EXIT_READBACK,
          };
        }
        const exObj = ex as Record<string, unknown>;
        if ((exObj.role !== "E1" && exObj.role !== "E2") || !isSafeRegularArchiveChild(tenantArchiveDir, exObj.file)) {
          return {
            archiveDirReady: true,
            blackboxArchiveStatus: "archive_readback_error",
            blackboxArchiveDates: [],
            blackboxArchiveRoles: [],
            freshExit20Col: EMPTY_FRESH_EXIT_READBACK,
          };
        }
        roles.add(exObj.role);
        foundAnySource = true;
        if (freshExitCtx) {
          const proof = verifyFreshExitRoleReadback(tenantArchiveDir, exObj, expectedDate, ymd, freshExitCtx);
          if (proof) {
            if (proof.role === "E1" && (!bestFreshE1 || proof.latestRowUtcEpoch > bestFreshE1.latestRowUtcEpoch)) {
              bestFreshE1 = proof;
            } else if (proof.role === "E2" && (!bestFreshE2 || proof.latestRowUtcEpoch > bestFreshE2.latestRowUtcEpoch)) {
              bestFreshE2 = proof;
            }
          }
        }
      }
    }
    if (Array.isArray(sources.relays)) {
      for (const rel of sources.relays) {
        if (!rel || typeof rel !== "object" || Array.isArray(rel)) {
          return {
            archiveDirReady: true,
            blackboxArchiveStatus: "archive_readback_error",
            blackboxArchiveDates: [],
            blackboxArchiveRoles: [],
            freshExit20Col: EMPTY_FRESH_EXIT_READBACK,
          };
        }
        const relObj = rel as Record<string, unknown>;
        if ((relObj.role !== "R1" && relObj.role !== "R2") || !isSafeRegularArchiveChild(tenantArchiveDir, relObj.file)) {
          return {
            archiveDirReady: true,
            blackboxArchiveStatus: "archive_readback_error",
            blackboxArchiveDates: [],
            blackboxArchiveRoles: [],
            freshExit20Col: EMPTY_FRESH_EXIT_READBACK,
          };
        }
        roles.add(relObj.role);
        foundAnySource = true;
      }
    }
    if (!foundAnySource) {
      return {
        archiveDirReady: true,
        blackboxArchiveStatus: "archive_readback_error",
        blackboxArchiveDates: [],
        blackboxArchiveRoles: [],
        freshExit20Col: EMPTY_FRESH_EXIT_READBACK,
      };
    }
    dates.add(expectedDate);
  }

  const bothVerified = bestFreshE1 !== null && bestFreshE2 !== null;
  const observedAtCst =
    bestFreshE1 !== null && bestFreshE2 !== null
      ? bestFreshE1.latestRowUtcEpoch <= bestFreshE2.latestRowUtcEpoch
        ? bestFreshE1.latestRowCst
        : bestFreshE2.latestRowCst
      : null;

  return {
    archiveDirReady: true,
    blackboxArchiveStatus: dates.size > 0 ? "trusted_archive_present" : "pending_no_trusted_archive",
    blackboxArchiveDates: [...dates].sort(),
    blackboxArchiveRoles: BLACKBOX_ROLE_ORDER.filter((r) => roles.has(r)),
    freshExit20Col: {
      bothVerified,
      e1Verified: bestFreshE1 !== null,
      e2Verified: bestFreshE2 !== null,
      observedAtCst,
    },
  };
}

function buildAdoptedDeployExitStep(
  facts: DerivedOrderFacts,
  archiveInfo: TenantArchiveReadback,
): LiveGuardianSampleStepSummary {
  if (!facts.existingExitWg) {
    return { step: 2, id: "deploy_exit", status: "blocked", reason: "missing_fact_exit_wg_ip", remoteExecuted: false };
  }
  if (archiveInfo.freshExit20Col.bothVerified) {
    return {
      step: 2,
      id: "deploy_exit",
      status: "skipped_existing",
      reason: "wg_and_fresh_e1_e2_passive_20col_verified",
      remoteExecuted: false,
    };
  }
  return {
    step: 2,
    id: "deploy_exit",
    status: "pending",
    reason: "wg_skipped_existing_exit_20col_not_enabled",
    remoteExecuted: false,
  };
}

function buildAdoptedReadonlySteps(
  facts: DerivedOrderFacts,
  archiveInfo: TenantArchiveReadback,
): readonly LiveGuardianSampleStepSummary[] {
  const step1: LiveGuardianSampleStepSummary = facts.existingKeysOnDevice
    ? { step: 1, id: "gen_keys", status: "skipped_existing", reason: "device_local_keys_already_provisioned", remoteExecuted: false }
    : { step: 1, id: "gen_keys", status: "pending", reason: "awaiting_device_local_key_provisioning", remoteExecuted: false };
  const step2 = buildAdoptedDeployExitStep(facts, archiveInfo);
  const step3: LiveGuardianSampleStepSummary =
    facts.relayEmails.length === 0
      ? { step: 3, id: "deploy_relay", status: "blocked", reason: "missing_fact_relay_emails", remoteExecuted: false }
      : facts.existingRelayIdentities
        ? { step: 3, id: "deploy_relay", status: "skipped_existing", reason: "verified_existing_relay_identities", remoteExecuted: false }
        : { step: 3, id: "deploy_relay", status: "blocked", reason: "remote_relay_deploy_disabled_under_sample_guard", remoteExecuted: false };
  const step4: LiveGuardianSampleStepSummary = facts.existingRouterApplied
    ? { step: 4, id: "deploy_router", status: "skipped_existing", reason: "verified_existing_router_deployment", remoteExecuted: false }
    : { step: 4, id: "deploy_router", status: "pending", reason: "awaiting_device_staged_apply_remote_disabled", remoteExecuted: false };
  const step5: LiveGuardianSampleStepSummary = {
    step: 5,
    id: "onboard_workspace",
    status: "skipped_existing",
    reason:
      archiveInfo.blackboxArchiveStatus === "trusted_archive_present"
        ? "adopted_existing_readonly_verified_with_trusted_archive"
        : "adopted_existing_readonly_verified",
    remoteExecuted: false,
  };
  return [step1, step2, step3, step4, step5];
}

function readLatestLiveGuardianAuditWithId(
  db: DatabaseConnection,
  accountId: number,
): { readonly id: number; readonly details: Record<string, unknown> } | null {
  const row = db
    .prepare(
      `SELECT id, details_json FROM traffic_control_events
       WHERE account_id = ? AND event_type = ?
       ORDER BY id DESC LIMIT 1`,
    )
    .all(accountId, LIVE_GUARDIAN_SAMPLE_ONBOARD_EVENT)[0] as
    | { readonly id: number; readonly details_json: string }
    | undefined;
  if (!row) return null;
  try {
    const parsed = JSON.parse(row.details_json) as unknown;
    return typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)
      ? { id: row.id, details: parsed as Record<string, unknown> }
      : null;
  } catch {
    return null;
  }
}

function readLatestLiveGuardianAudit(
  db: DatabaseConnection,
  accountId: number,
): Record<string, unknown> | null {
  return readLatestLiveGuardianAuditWithId(db, accountId)?.details ?? null;
}

export function readLiveGuardianSampleStatus(
  db: DatabaseConnection,
  bridge: TrustedLiveGuardianSampleBridge | null | undefined,
  accountId: number,
  now: Date = new Date(),
): LiveGuardianSampleSummary | undefined {
  if (!bridge) return undefined;
  const deliveryEntry = readRouterDelivery(db, accountId);
  if (!deliveryEntry) return undefined;

  let currentBindings: readonly LiveGuardianPreboundOrderBinding[];
  try {
    currentBindings = resolveCurrentBridgeBindings(bridge);
  } catch (err) {
    const conflictCode =
      err instanceof TrafficControlDomainError ? err.code : "live_guardian_sample_bindings_untrusted";
    const fallbackCid = deriveLiveGuardianSampleClientId(accountId);
    return {
      enabled: true,
      entrypoint: "bin/onboard_vip_customer.py",
      clientId: fallbackCid,
      actionAvailable: false,
      status: "readback_mismatch",
      bindingMode: "managed_local_new",
      orderSource: "standard_router_order",
      generation: deliveryEntry.state.generation,
      configurationVersion: deliveryEntry.state.configurationVersion,
      adoptedExistingWithoutReceipt: false,
      workspaceRegistered: false,
      workspaceFileCount: 0,
      sandboxL1L4Verified: false,
      vipDiagUsesEnvHome: false,
      archiveDirReady: false,
      blackboxArchiveStatus: "pending_no_trusted_archive",
      blackboxArchiveDates: [],
      blackboxArchiveRoles: [],
      sixLaneVerificationStatus: "pending_unverified",
      exit20ColStatus: "unknown_not_enabled",
      packetLossDisplay: "UNKNOWN",
      networkHealthDisplay: "UNKNOWN",
      billingAvailable: false,
      feishuGroupBindAndMenu: "pending_not_executed",
      isolatedMenuPort: bridge.isolatedMenuPort,
      tenantHomeIsolated: false,
      legacySharedHomeDetected: false,
      localMenuServiceStarted: false,
      remoteActionsExecuted: false,
      steps: [],
      executedAtCst: null,
      mismatchReason: conflictCode,
      bindingConflictCode: conflictCode,
    };
  }

  const facts = deriveOrderFactsForAuthorizedSample(db, currentBindings, accountId, now);
  if (!facts) return undefined;

  const cid = facts.clientId;
  const homeRes = inspectTenantHomeResolution(bridge, cid, facts.bindingMode);
  const activeRecords = scanAllActiveTenantRecords(bridge, currentBindings);
  const safeToReadHome = homeRes.conflictCode !== "live_guardian_sample_tenant_home_untrusted";

  const archiveInfo: TenantArchiveReadback = safeToReadHome
    ? inspectTenantArchiveReadback(homeRes.effectiveHome, cid, {
        now,
        accountId: facts.accountId,
        deliveryId: facts.deliveryId,
        generation: facts.generation,
        e1WgIp: facts.e1WgIp,
        e2WgIp: facts.e2WgIp,
      })
    : {
        archiveDirReady: false,
        blackboxArchiveStatus: "archive_readback_error",
        blackboxArchiveDates: [],
        blackboxArchiveRoles: [],
        freshExit20Col: EMPTY_FRESH_EXIT_READBACK,
      };
  const cfgDoc = safeToReadHome
    ? readJsonFileSafe(join(homeRes.effectiveHome, "config", "guardian_config.json"))
    : null;
  const vipsObj =
    cfgDoc && typeof cfgDoc.vip_customers === "object" && cfgDoc.vip_customers !== null
      ? (cfgDoc.vip_customers as Record<string, unknown>)
      : null;
  const vcfgObj =
    vipsObj && typeof vipsObj[cid] === "object" && vipsObj[cid] !== null
      ? (vipsObj[cid] as Record<string, unknown>)
      : null;
  const workspaceRegistered =
    vcfgObj !== null &&
    vcfgObj.sample_guard_mode === true &&
    vcfgObj.allow_remote_ssh === false &&
    vcfgObj.allow_active_probes === false &&
    vcfgObj.allow_remote_writes === false &&
    vcfgObj.allow_external_ai === false;

  const wsDir = join(homeRes.effectiveHome, "vip-workspaces", cid);
  const presentFiles = safeToReadHome
    ? EXPECTED_WORKSPACE_FILES.filter((rel) => {
        const p = join(wsDir, rel);
        if (!existsSync(p)) return false;
        try {
          const st = lstatSync(p);
          return !st.isSymbolicLink() && st.isFile();
        } catch {
          return false;
        }
      })
    : [];

  const ocDoc = safeToReadHome ? readJsonFileSafe(join(wsDir, "opencode.json")) : null;
  const sandboxL1L4Verified = safeToReadHome && isWorkspaceOpencodeSandboxVerified(ocDoc, wsDir);

  let vipDiagUsesEnvHome = false;
  const vipDiagPath = join(wsDir, "vip_diag.py");
  if (safeToReadHome && existsSync(vipDiagPath)) {
    try {
      const st = lstatSync(vipDiagPath);
      if (!st.isSymbolicLink() && st.isFile()) {
        const content = readFileSync(vipDiagPath, "utf8");
        vipDiagUsesEnvHome = content.includes("LIVE_GUARDIAN_HOME") && content.includes("vip_diag_runner.py");
      }
    } catch {
      vipDiagUsesEnvHome = false;
    }
  }

  const stDoc = safeToReadHome ? readJsonFileSafe(join(wsDir, "sanitized_status.json")) : null;
  const quotaObj =
    stDoc && typeof stDoc.quota === "object" && stDoc.quota !== null
      ? (stDoc.quota as Record<string, unknown>)
      : null;
  const packetLossDisplay =
    typeof stDoc?.packet_loss_pct === "string" ? stDoc.packet_loss_pct : "UNKNOWN";
  const networkHealthDisplay =
    typeof stDoc?.network_health === "string" ? stDoc.network_health : "UNKNOWN";
  const billingAvailable = quotaObj?.billing_available === true;

  const receipt = safeToReadHome
    ? readJsonFileSafe(join(homeRes.effectiveHome, "state", `provision_all_${cid}.json`))
    : null;
  const receiptSteps = parseReceiptSteps(receipt?.steps);

  const portRes = resolveTenantMenuPort(bridge, facts, cfgDoc, activeRecords);

  // Hard guard 0: Untrusted/symlink tenant home, directory collision, or pre-existing legacy shared-root tenant preserved pending explicit plan!
  if (!homeRes.ok) {
    return {
      enabled: true,
      entrypoint: "bin/onboard_vip_customer.py",
      clientId: cid,
      actionAvailable: false,
      status: "readback_mismatch",
      bindingMode: facts.bindingMode,
      orderSource: facts.orderSource,
      generation: facts.generation,
      configurationVersion: facts.configurationVersion,
      adoptedExistingWithoutReceipt: false,
      workspaceRegistered,
      workspaceFileCount: presentFiles.length,
      sandboxL1L4Verified,
      vipDiagUsesEnvHome,
      archiveDirReady: archiveInfo.archiveDirReady,
      blackboxArchiveStatus: archiveInfo.blackboxArchiveStatus,
      blackboxArchiveDates: archiveInfo.blackboxArchiveDates,
      blackboxArchiveRoles: archiveInfo.blackboxArchiveRoles,
      sixLaneVerificationStatus: facts.sixLaneVerificationStatus,
      exit20ColStatus: "unknown_not_enabled",
      packetLossDisplay,
      networkHealthDisplay,
      billingAvailable,
      feishuGroupBindAndMenu: "pending_not_executed",
      isolatedMenuPort: portRes.port,
      tenantHomeIsolated: homeRes.tenantHomeIsolated,
      tenantHomeRelPath: homeRes.tenantHomeRelPath,
      legacySharedHomeDetected: homeRes.legacySharedHomeDetected,
      localMenuServiceStarted: false,
      remoteActionsExecuted: false,
      steps: receiptSteps,
      executedAtCst: typeof receipt?.executedAtCst === "string" ? receipt.executedAtCst : null,
      mismatchReason: homeRes.conflictReason ?? "tenant_home_conflict",
      bindingConflictCode: homeRes.conflictCode ?? "live_guardian_sample_tenant_home_untrusted",
    };
  }

  // Hard guard 1: Prebound existing/new order scope mismatch (wrong deliveryId or generation) -> fail-closed!
  if (facts.prebound !== null && facts.preboundScopeMismatch) {
    return {
      enabled: true,
      entrypoint: "bin/onboard_vip_customer.py",
      clientId: cid,
      actionAvailable: false,
      status: "readback_mismatch",
      bindingMode: facts.bindingMode,
      orderSource: facts.orderSource,
      generation: facts.generation,
      configurationVersion: facts.configurationVersion,
      adoptedExistingWithoutReceipt: false,
      workspaceRegistered,
      workspaceFileCount: presentFiles.length,
      sandboxL1L4Verified,
      vipDiagUsesEnvHome,
      archiveDirReady: archiveInfo.archiveDirReady,
      blackboxArchiveStatus: archiveInfo.blackboxArchiveStatus,
      blackboxArchiveDates: archiveInfo.blackboxArchiveDates,
      blackboxArchiveRoles: archiveInfo.blackboxArchiveRoles,
      sixLaneVerificationStatus: facts.sixLaneVerificationStatus,
      exit20ColStatus: "unknown_not_enabled",
      packetLossDisplay,
      networkHealthDisplay,
      billingAvailable,
      feishuGroupBindAndMenu: "pending_not_executed",
      isolatedMenuPort: portRes.port,
      tenantHomeIsolated: homeRes.tenantHomeIsolated,
      tenantHomeRelPath: homeRes.tenantHomeRelPath,
      legacySharedHomeDetected: false,
      localMenuServiceStarted: false,
      remoteActionsExecuted: false,
      steps: [],
      executedAtCst: null,
      mismatchReason: "binding_delivery_or_generation_mismatch",
      bindingConflictCode: "live_guardian_binding_scope_mismatch",
    };
  }

  // Hard guard 1b: Derived clientId collides with another account's prebound clientId -> fail-closed!
  const ownerOfSameCid = currentBindings.find(
    (b) => b.accountId !== accountId && b.clientId === cid,
  );
  if (ownerOfSameCid !== undefined) {
    return {
      enabled: true,
      entrypoint: "bin/onboard_vip_customer.py",
      clientId: cid,
      actionAvailable: false,
      status: "readback_mismatch",
      bindingMode: facts.bindingMode,
      orderSource: facts.orderSource,
      generation: facts.generation,
      configurationVersion: facts.configurationVersion,
      adoptedExistingWithoutReceipt: false,
      workspaceRegistered,
      workspaceFileCount: presentFiles.length,
      sandboxL1L4Verified,
      vipDiagUsesEnvHome,
      archiveDirReady: archiveInfo.archiveDirReady,
      blackboxArchiveStatus: archiveInfo.blackboxArchiveStatus,
      blackboxArchiveDates: archiveInfo.blackboxArchiveDates,
      blackboxArchiveRoles: archiveInfo.blackboxArchiveRoles,
      sixLaneVerificationStatus: facts.sixLaneVerificationStatus,
      exit20ColStatus: "unknown_not_enabled",
      packetLossDisplay,
      networkHealthDisplay,
      billingAvailable,
      feishuGroupBindAndMenu: "pending_not_executed",
      isolatedMenuPort: portRes.port,
      tenantHomeIsolated: homeRes.tenantHomeIsolated,
      tenantHomeRelPath: homeRes.tenantHomeRelPath,
      legacySharedHomeDetected: false,
      localMenuServiceStarted: false,
      remoteActionsExecuted: false,
      steps: [],
      executedAtCst: null,
      mismatchReason: `client_id_reserved_by_account:${ownerOfSameCid.accountId}`,
      bindingConflictCode: "live_guardian_sample_client_id_conflict",
    };
  }

  // Hard guard 2: Same Feishu group SHA-256 already owned by another active tenant across ALL homes/bindings -> fail-closed!
  const diskChatShaPre = extractCustomerChatSha256(vcfgObj);
  const conflictCid =
    findChatGroupConflictClientId(activeRecords, accountId, cid, facts.effectiveChatIdSha256) ??
    findChatGroupConflictClientId(activeRecords, accountId, cid, diskChatShaPre);
  if (conflictCid !== null) {
    return {
      enabled: true,
      entrypoint: "bin/onboard_vip_customer.py",
      clientId: cid,
      actionAvailable: false,
      status: "readback_mismatch",
      bindingMode: facts.bindingMode,
      orderSource: facts.orderSource,
      generation: facts.generation,
      configurationVersion: facts.configurationVersion,
      adoptedExistingWithoutReceipt: false,
      workspaceRegistered,
      workspaceFileCount: presentFiles.length,
      sandboxL1L4Verified,
      vipDiagUsesEnvHome,
      archiveDirReady: archiveInfo.archiveDirReady,
      blackboxArchiveStatus: archiveInfo.blackboxArchiveStatus,
      blackboxArchiveDates: archiveInfo.blackboxArchiveDates,
      blackboxArchiveRoles: archiveInfo.blackboxArchiveRoles,
      sixLaneVerificationStatus: facts.sixLaneVerificationStatus,
      exit20ColStatus: "unknown_not_enabled",
      packetLossDisplay,
      networkHealthDisplay,
      billingAvailable,
      feishuGroupBindAndMenu: "pending_not_executed",
      isolatedMenuPort: portRes.port,
      tenantHomeIsolated: homeRes.tenantHomeIsolated,
      tenantHomeRelPath: homeRes.tenantHomeRelPath,
      legacySharedHomeDetected: false,
      localMenuServiceStarted: false,
      remoteActionsExecuted: false,
      steps: [],
      executedAtCst: null,
      mismatchReason: `chat_group_already_bound_to:${conflictCid}`,
      bindingConflictCode: "live_guardian_sample_chat_group_conflict",
    };
  }

  // Hard guard 2b: Isolated menu port conflict across active tenants or forbidden shared port 18799 -> fail-closed!
  if (portRes.conflictCode) {
    return {
      enabled: true,
      entrypoint: "bin/onboard_vip_customer.py",
      clientId: cid,
      actionAvailable: false,
      status: "readback_mismatch",
      bindingMode: facts.bindingMode,
      orderSource: facts.orderSource,
      generation: facts.generation,
      configurationVersion: facts.configurationVersion,
      adoptedExistingWithoutReceipt: false,
      workspaceRegistered,
      workspaceFileCount: presentFiles.length,
      sandboxL1L4Verified,
      vipDiagUsesEnvHome,
      archiveDirReady: archiveInfo.archiveDirReady,
      blackboxArchiveStatus: archiveInfo.blackboxArchiveStatus,
      blackboxArchiveDates: archiveInfo.blackboxArchiveDates,
      blackboxArchiveRoles: archiveInfo.blackboxArchiveRoles,
      sixLaneVerificationStatus: facts.sixLaneVerificationStatus,
      exit20ColStatus: "unknown_not_enabled",
      packetLossDisplay,
      networkHealthDisplay,
      billingAvailable,
      feishuGroupBindAndMenu: "pending_not_executed",
      isolatedMenuPort: portRes.port,
      tenantHomeIsolated: homeRes.tenantHomeIsolated,
      tenantHomeRelPath: homeRes.tenantHomeRelPath,
      legacySharedHomeDetected: false,
      localMenuServiceStarted: false,
      remoteActionsExecuted: false,
      steps: receiptSteps,
      executedAtCst: typeof receipt?.executedAtCst === "string" ? receipt.executedAtCst : null,
      mismatchReason: portRes.conflictReason ?? "isolated_menu_port_conflict",
      bindingConflictCode: portRes.conflictCode,
    };
  }

  // Hard guard 3: Authoritative prebound existing tenant (e.g. xr30-fsx) — read-only adopt on legacy root, ZERO disk writes!
  if (facts.bindingMode === "adopted_existing_readonly" && facts.prebound !== null) {
    const mismatchReasons: string[] = [];
    let bindingConflictCode: string | undefined;
    if (!vcfgObj && presentFiles.length === 0) {
      mismatchReasons.push("prebound_existing_workspace_missing");
      bindingConflictCode = "live_guardian_prebound_workspace_missing";
    } else {
      if (!workspaceRegistered) {
        mismatchReasons.push("guardian_config_missing_or_unguarded");
        bindingConflictCode ??= "live_guardian_prebound_guard_mismatch";
      }
      const diskChatSha = extractCustomerChatSha256(vcfgObj);
      if (!diskChatSha || !timingSafeHex64Equal(diskChatSha, facts.prebound.chatIdSha256)) {
        mismatchReasons.push("prebound_chat_sha_mismatch");
        bindingConflictCode ??= "live_guardian_binding_chat_sha_mismatch";
      }
      if (presentFiles.length !== EXPECTED_WORKSPACE_FILES.length) {
        mismatchReasons.push("workspace_files_incomplete");
        bindingConflictCode ??= "live_guardian_prebound_workspace_incomplete";
      }
      if (!sandboxL1L4Verified) {
        mismatchReasons.push("sandbox_l1_l4_unverified");
        bindingConflictCode ??= "live_guardian_prebound_sandbox_unverified";
      }
      if (!vipDiagUsesEnvHome) {
        mismatchReasons.push("vip_diag_missing_env_home");
        bindingConflictCode ??= "live_guardian_prebound_workspace_incomplete";
      }
      if (stDoc?.sample_guard_mode !== true) {
        mismatchReasons.push("status_missing_sample_guard");
        bindingConflictCode ??= "live_guardian_prebound_guard_mismatch";
      }
      if (archiveInfo.blackboxArchiveStatus === "archive_readback_error") {
        mismatchReasons.push("archive_readback_error");
        bindingConflictCode ??= "live_guardian_archive_readback_error";
      }
    }

    if (mismatchReasons.length > 0) {
      return {
        enabled: true,
        entrypoint: "bin/onboard_vip_customer.py",
        clientId: cid,
        actionAvailable: false,
        status: "readback_mismatch",
        bindingMode: "adopted_existing_readonly",
        orderSource: facts.orderSource,
        generation: facts.generation,
        configurationVersion: facts.configurationVersion,
        adoptedExistingWithoutReceipt: !receipt,
        workspaceRegistered,
        workspaceFileCount: presentFiles.length,
        sandboxL1L4Verified,
        vipDiagUsesEnvHome,
        archiveDirReady: archiveInfo.archiveDirReady,
        blackboxArchiveStatus: archiveInfo.blackboxArchiveStatus,
        blackboxArchiveDates: archiveInfo.blackboxArchiveDates,
        blackboxArchiveRoles: archiveInfo.blackboxArchiveRoles,
        sixLaneVerificationStatus: facts.sixLaneVerificationStatus,
        exit20ColStatus: "unknown_not_enabled",
        packetLossDisplay,
        networkHealthDisplay,
        billingAvailable,
        feishuGroupBindAndMenu: "pending_not_executed",
        isolatedMenuPort: portRes.port,
        tenantHomeIsolated: false,
        tenantHomeRelPath: ".",
        legacySharedHomeDetected: false,
        localMenuServiceStarted: false,
        remoteActionsExecuted: false,
        steps: receiptSteps,
        executedAtCst: typeof receipt?.executedAtCst === "string" ? receipt.executedAtCst : null,
        mismatchReason: mismatchReasons.join(","),
        ...(bindingConflictCode ? { bindingConflictCode } : {}),
      };
    }

    const freshDeployExitStep = buildAdoptedDeployExitStep(facts, archiveInfo);
    const adoptedSteps =
      receiptSteps.length > 0
        ? receiptSteps.map((s) => (s.id === "deploy_exit" ? freshDeployExitStep : s))
        : buildAdoptedReadonlySteps(facts, archiveInfo);
    const freshExitVerified = facts.existingExitWg && archiveInfo.freshExit20Col.bothVerified;
    const hasBlocked = adoptedSteps.some((s) => s.status === "blocked");
    const hasPending = adoptedSteps.some((s) => s.status === "pending");
    const overallStatus = hasBlocked
      ? "local_onboard_completed_with_blocked_steps"
      : hasPending
        ? "local_onboard_completed_with_pending_steps"
        : "all_steps_ready";

    const fappAdoptedObj =
      cfgDoc && typeof cfgDoc.feishu_app === "object" && cfgDoc.feishu_app !== null
        ? (cfgDoc.feishu_app as Record<string, unknown>)
        : null;
    const rawAdoptedDiskAppSha =
      typeof fappAdoptedObj?.app_id_sha256 === "string" ? fappAdoptedObj.app_id_sha256.trim().toLowerCase() : "";
    const rawAdoptedTenantAppSha =
      typeof vcfgObj?.authorized_app_id_sha256 === "string"
        ? vcfgObj.authorized_app_id_sha256.trim().toLowerCase()
        : "";
    const effAdoptedAppSha =
      facts.appIdSha256 ??
      (HEX_64_RE.test(rawAdoptedDiskAppSha)
        ? rawAdoptedDiskAppSha
        : HEX_64_RE.test(rawAdoptedTenantAppSha)
          ? rawAdoptedTenantAppSha
          : null);
    const adoptedReadonlyRuntime = readAdoptedReadonlyRuntimeStatus({
      database: db,
      bridge,
      accountId,
      deliveryId: facts.deliveryId,
      generation: facts.generation,
      clientId: cid,
      expectedChatIdSha256: facts.effectiveChatIdSha256,
      expectedAppIdSha256: effAdoptedAppSha,
    });

    let adoptedSharedRouteRegistered: boolean | undefined;
    if (bridge.sharedMenuRoutesFilePath) {
      try {
        const manifest = readSharedMenuRoutesManifest(bridge.sharedMenuRoutesFilePath, bridge.liveGuardianHome);
        const rec = manifest?.routes[cid];
        adoptedSharedRouteRegistered = Boolean(
          rec && rec.loopback_host === "127.0.0.1" && rec.loopback_port === portRes.port,
        );
      } catch {
        adoptedSharedRouteRegistered = false;
      }
    }

    return {
      enabled: true,
      entrypoint: "bin/onboard_vip_customer.py",
      clientId: cid,
      actionAvailable: true,
      status: overallStatus,
      bindingMode: "adopted_existing_readonly",
      orderSource: facts.orderSource,
      generation: facts.generation,
      configurationVersion: facts.configurationVersion,
      adoptedExistingWithoutReceipt: !receipt,
      workspaceRegistered: true,
      workspaceFileCount: presentFiles.length,
      sandboxL1L4Verified: true,
      vipDiagUsesEnvHome: true,
      archiveDirReady: archiveInfo.archiveDirReady,
      blackboxArchiveStatus: archiveInfo.blackboxArchiveStatus,
      blackboxArchiveDates: archiveInfo.blackboxArchiveDates,
      blackboxArchiveRoles: archiveInfo.blackboxArchiveRoles,
      sixLaneVerificationStatus: facts.sixLaneVerificationStatus,
      exit20ColStatus: freshExitVerified ? "enabled" : "unknown_not_enabled",
      exit20ColObservedAtCst: freshExitVerified ? archiveInfo.freshExit20Col.observedAtCst : null,
      packetLossDisplay,
      networkHealthDisplay,
      billingAvailable,
      feishuGroupBindAndMenu: "bound_existing_readonly_verified",
      isolatedMenuPort: portRes.port,
      ...(bridge.sharedPublicMenuBaseUrl
        ? {
            sharedPublicMenuBaseUrl: bridge.sharedPublicMenuBaseUrl,
            sharedMenuPathPrefix: `/feishu-menu/${cid}/`,
          }
        : {}),
      ...(adoptedSharedRouteRegistered !== undefined
        ? { sharedMenuRouteRegistered: adoptedSharedRouteRegistered }
        : {}),
      tenantHomeIsolated: false,
      tenantHomeRelPath: ".",
      legacySharedHomeDetected: false,
      localMenuServiceStarted: false,
      remoteActionsExecuted: false,
      steps: adoptedSteps,
      executedAtCst: typeof receipt?.executedAtCst === "string" ? receipt.executedAtCst : null,
      ...(adoptedReadonlyRuntime !== undefined ? { adoptedReadonlyRuntime } : {}),
    };
  }

  // Standard managed local new tenant flow (strictly isolated under <tenantsRoot>/<cid>, ZERO shared root fallback)
  const pendingBindReasonsPre: string[] = [];
  if (!facts.effectiveChatIdSha256) pendingBindReasonsPre.push("missing_authorized_chat_id_sha256");
  if (facts.adminOpenIds.length === 0) pendingBindReasonsPre.push("missing_authorized_admin_open_ids");
  if (!facts.appIdSha256) pendingBindReasonsPre.push("missing_authorized_app_id_sha256");
  pendingBindReasonsPre.push("awaiting_local_onboard");

  if (!receipt && !workspaceRegistered && presentFiles.length === 0) {
    return {
      enabled: true,
      entrypoint: "bin/onboard_vip_customer.py",
      clientId: cid,
      actionAvailable: true,
      status: "ready_for_local_onboard",
      bindingMode: "managed_local_new",
      orderSource: facts.orderSource,
      generation: facts.generation,
      configurationVersion: facts.configurationVersion,
      adoptedExistingWithoutReceipt: false,
      workspaceRegistered: false,
      workspaceFileCount: 0,
      sandboxL1L4Verified: false,
      vipDiagUsesEnvHome: false,
      archiveDirReady: archiveInfo.archiveDirReady,
      blackboxArchiveStatus: archiveInfo.blackboxArchiveStatus,
      blackboxArchiveDates: archiveInfo.blackboxArchiveDates,
      blackboxArchiveRoles: archiveInfo.blackboxArchiveRoles,
      sixLaneVerificationStatus: facts.sixLaneVerificationStatus,
      exit20ColStatus: "unknown_not_enabled",
      packetLossDisplay: "UNKNOWN",
      networkHealthDisplay: "UNKNOWN",
      billingAvailable: false,
      feishuGroupBindAndMenu: "pending_not_executed",
      feishuGroupReadyToBind: false,
      feishuBindPendingReasons: Object.freeze(pendingBindReasonsPre),
      orderScopeVerified: false,
      groupMenuConfigured: false,
      authorizedAdminCount: facts.adminOpenIds.length,
      isolatedMenuPort: portRes.port,
      tenantHomeIsolated: true,
      tenantHomeRelPath: homeRes.tenantHomeRelPath,
      legacySharedHomeDetected: false,
      localMenuServiceStarted: false,
      remoteActionsExecuted: false,
      steps: [],
      executedAtCst: null,
    };
  }

  const mismatchReasons: string[] = [];
  let bindingConflictCode: string | undefined;
  if (!workspaceRegistered) mismatchReasons.push("guardian_config_missing_or_unguarded");
  if (presentFiles.length !== EXPECTED_WORKSPACE_FILES.length) mismatchReasons.push("workspace_files_incomplete");
  if (!sandboxL1L4Verified) mismatchReasons.push("sandbox_l1_l4_unverified");
  if (!vipDiagUsesEnvHome) mismatchReasons.push("vip_diag_missing_env_home");
  if (stDoc?.sample_guard_mode !== true) mismatchReasons.push("status_missing_sample_guard");
  if (archiveInfo.blackboxArchiveStatus === "archive_readback_error") mismatchReasons.push("archive_readback_error");

  // Verify same-order scope on disk if recorded (fail-closed on cross-order / cross-generation reuse!)
  const diskOrderScope =
    vcfgObj && typeof vcfgObj.order_scope === "object" && vcfgObj.order_scope !== null && !Array.isArray(vcfgObj.order_scope)
      ? (vcfgObj.order_scope as Record<string, unknown>)
      : null;
  const orderScopeVerified =
    diskOrderScope !== null &&
    diskOrderScope.account_id === facts.accountId &&
    typeof diskOrderScope.delivery_id === "string" &&
    diskOrderScope.delivery_id.trim().toLowerCase() === facts.deliveryId.toLowerCase() &&
    diskOrderScope.generation === facts.generation;
  if (diskOrderScope !== null && !orderScopeVerified) {
    mismatchReasons.push("order_scope_mismatch");
    bindingConflictCode ??= "live_guardian_binding_scope_mismatch";
  }

  // Verify independent tenant sealed app + admins + Feishu group SHA & real bind/menu readback (NEVER claim bound on partial or disk-only data!)
  const diskChatId = typeof vcfgObj?.vip_chat_id === "string" ? vcfgObj.vip_chat_id.trim() : "";
  const diskChatSha = extractCustomerChatSha256(vcfgObj);
  if (diskChatId && diskChatSha && !timingSafeHex64Equal(sha256Hex(diskChatId), diskChatSha)) {
    mismatchReasons.push("bound_chat_id_sha_mismatch");
    bindingConflictCode ??= "live_guardian_binding_chat_sha_mismatch";
  }
  if (facts.effectiveChatIdSha256 && diskChatSha && !timingSafeHex64Equal(diskChatSha, facts.effectiveChatIdSha256)) {
    mismatchReasons.push("sealed_chat_sha_mismatch");
    bindingConflictCode ??= "live_guardian_binding_chat_sha_mismatch";
  }
  if (facts.effectiveChatIdSha256 && diskChatId && !timingSafeHex64Equal(sha256Hex(diskChatId), facts.effectiveChatIdSha256)) {
    mismatchReasons.push("sealed_chat_id_mismatch");
    bindingConflictCode ??= "live_guardian_binding_chat_sha_mismatch";
  }

  const fappObj =
    cfgDoc && typeof cfgDoc.feishu_app === "object" && cfgDoc.feishu_app !== null
      ? (cfgDoc.feishu_app as Record<string, unknown>)
      : null;
  const rawDiskAppSha = typeof fappObj?.app_id_sha256 === "string" ? fappObj.app_id_sha256.trim().toLowerCase() : "";
  const diskAppSha = HEX_64_RE.test(rawDiskAppSha) ? rawDiskAppSha : null;
  const rawDiskTenantAppSha =
    typeof vcfgObj?.authorized_app_id_sha256 === "string" ? vcfgObj.authorized_app_id_sha256.trim().toLowerCase() : "";
  const diskTenantAppSha = HEX_64_RE.test(rawDiskTenantAppSha) ? rawDiskTenantAppSha : null;
  if (facts.appIdSha256 && diskAppSha && !timingSafeHex64Equal(diskAppSha, facts.appIdSha256)) {
    mismatchReasons.push("sealed_app_sha_mismatch");
    bindingConflictCode ??= "live_guardian_binding_app_sha_mismatch";
  }
  if (facts.appIdSha256 && diskTenantAppSha && !timingSafeHex64Equal(diskTenantAppSha, facts.appIdSha256)) {
    mismatchReasons.push("sealed_tenant_app_sha_mismatch");
    bindingConflictCode ??= "live_guardian_binding_app_sha_mismatch";
  }

  const diskTenantAdmins = Array.isArray(vcfgObj?.authorized_admin_open_ids)
    ? vcfgObj.authorized_admin_open_ids
        .filter((x): x is string => typeof x === "string" && SAFE_OPEN_ID_RE.test(x.trim()))
        .map((x) => x.trim())
    : [];
  const sameAdminSet = (a: readonly string[], b: readonly string[]): boolean => {
    const sa = new Set(a);
    const sb = new Set(b);
    if (sa.size !== sb.size) return false;
    for (const item of sa) {
      if (!sb.has(item)) return false;
    }
    return true;
  };
  if (facts.adminOpenIds.length > 0 && diskTenantAdmins.length > 0 && !sameAdminSet(diskTenantAdmins, facts.adminOpenIds)) {
    mismatchReasons.push("sealed_admin_ids_mismatch");
    bindingConflictCode ??= "live_guardian_binding_admin_mismatch";
  }
  const boundByAdmin = typeof vcfgObj?.bound_by_admin_open_id === "string" ? vcfgObj.bound_by_admin_open_id.trim() : "";
  if (facts.adminOpenIds.length > 0 && boundByAdmin && !facts.adminOpenIds.includes(boundByAdmin)) {
    mismatchReasons.push("bound_by_unauthorized_admin");
    bindingConflictCode ??= "live_guardian_binding_admin_mismatch";
  }

  const sealedChatMatchesDisk =
    facts.effectiveChatIdSha256 !== null &&
    diskChatSha !== null &&
    timingSafeHex64Equal(diskChatSha, facts.effectiveChatIdSha256);
  const sealedAppMatchesDisk =
    facts.appIdSha256 !== null &&
    diskAppSha !== null &&
    timingSafeHex64Equal(diskAppSha, facts.appIdSha256) &&
    diskTenantAppSha !== null &&
    timingSafeHex64Equal(diskTenantAppSha, facts.appIdSha256);
  const sealedAdminsMatchDisk =
    facts.adminOpenIds.length > 0 &&
    sameAdminSet(diskTenantAdmins, facts.adminOpenIds);

  const groupMenuConfigured = vcfgObj?.group_menu_configured === true;
  const diskBindMode = typeof vcfgObj?.sample_bind_mode === "string" ? vcfgObj.sample_bind_mode.trim() : "";
  const autoClaimProofObj =
    vcfgObj && typeof vcfgObj.auto_claim_server_proof === "object" && vcfgObj.auto_claim_server_proof !== null && !Array.isArray(vcfgObj.auto_claim_server_proof)
      ? (vcfgObj.auto_claim_server_proof as Record<string, unknown>)
      : null;
  const autoClaimProofValid =
    diskBindMode !== "scoped_auto_claim_verified" ||
    (autoClaimProofObj !== null &&
      autoClaimProofObj.bot_in_chat_verified === true &&
      autoClaimProofObj.admin_member_verified === true &&
      typeof autoClaimProofObj.verified_bot_open_id_sha256 === "string" &&
      HEX_64_RE.test(autoClaimProofObj.verified_bot_open_id_sha256));
  if (diskBindMode === "scoped_auto_claim_verified" && !autoClaimProofValid) {
    mismatchReasons.push("auto_claim_server_proof_invalid");
    bindingConflictCode ??= "live_guardian_binding_auto_claim_unverified";
  }
  const groupBoundExactVerified =
    sealedChatMatchesDisk &&
    sealedAppMatchesDisk &&
    sealedAdminsMatchDisk &&
    autoClaimProofValid &&
    diskChatId.length > 0 &&
    timingSafeHex64Equal(sha256Hex(diskChatId), facts.effectiveChatIdSha256!) &&
    boundByAdmin.length > 0 &&
    facts.adminOpenIds.includes(boundByAdmin);

  const diskPublicMenuBase = typeof fappObj?.public_menu_base_url === "string" ? fappObj.public_menu_base_url.trim() : "";
  const diskApiBase = typeof fappObj?.feishu_api_base === "string" ? fappObj.feishu_api_base.trim() : "";
  const diskBindTarget = typeof vcfgObj?.sample_bind_target === "string" ? vcfgObj.sample_bind_target.trim() : "";

  const feishuBindPendingReasons: string[] = [];
  if (!facts.effectiveChatIdSha256) feishuBindPendingReasons.push("missing_authorized_chat_id_sha256");
  else if (!sealedChatMatchesDisk) feishuBindPendingReasons.push("disk_chat_sha_not_synced");
  if (facts.adminOpenIds.length === 0) feishuBindPendingReasons.push("missing_authorized_admin_open_ids");
  else if (!sealedAdminsMatchDisk) feishuBindPendingReasons.push("disk_admin_ids_not_synced");
  if (!facts.appIdSha256) feishuBindPendingReasons.push("missing_authorized_app_id_sha256");
  else if (!sealedAppMatchesDisk) feishuBindPendingReasons.push("disk_app_sha_not_synced");
  if (!diskChatId || !boundByAdmin) feishuBindPendingReasons.push("awaiting_admin_bind_in_group");
  if (!groupMenuConfigured && (!groupBoundExactVerified || diskPublicMenuBase.length > 0)) {
    feishuBindPendingReasons.push("awaiting_group_menu_setup");
  }
  const isLoopbackSyntheticBind =
    /^http:\/\/127\.0\.0\.1:\d{4,5}(?:\/|$)/.test(diskPublicMenuBase) ||
    /^http:\/\/127\.0\.0\.1:\d{4,5}(?:\/|$)/.test(diskApiBase) ||
    diskBindTarget === "loopback_synthetic_standin";

  const feishuGroupBindAndMenu:
    | "pending_not_executed"
    | "bound_local_synthetic_no_menu"
    | "bound_local_no_menu"
    | "bound_local_synthetic_verified"
    | "bound_local_verified" =
    mismatchReasons.length === 0 && groupBoundExactVerified && orderScopeVerified
      ? groupMenuConfigured
        ? isLoopbackSyntheticBind
          ? "bound_local_synthetic_verified"
          : "bound_local_verified"
        : isLoopbackSyntheticBind
          ? "bound_local_synthetic_no_menu"
          : "bound_local_no_menu"
      : "pending_not_executed";
  const feishuGroupReadyToBind =
    mismatchReasons.length === 0 &&
    orderScopeVerified &&
    sealedChatMatchesDisk &&
    sealedAppMatchesDisk &&
    sealedAdminsMatchDisk &&
    feishuGroupBindAndMenu === "pending_not_executed";

  const effectiveAdmins = sealedAdminsMatchDisk ? diskTenantAdmins : [];

  const freshExitVerified = facts.existingExitWg && archiveInfo.freshExit20Col.bothVerified;
  const receiptOverall =
    receipt?.overallStatus === "local_onboard_completed_with_blocked_steps" ||
    receipt?.overallStatus === "local_onboard_completed_with_pending_steps" ||
    receipt?.overallStatus === "all_steps_ready"
      ? receipt.overallStatus
      : "local_onboard_completed_with_pending_steps";

  let managedSharedRouteRegistered: boolean | undefined;
  let managedSharedRouteDelivery: LiveGuardianSharedMenuRouteDeliveryStatus | undefined;
  if (bridge.sharedMenuRoutesFilePath) {
    try {
      const manifest = readSharedMenuRoutesManifest(bridge.sharedMenuRoutesFilePath, bridge.liveGuardianHome);
      const rec = manifest?.routes[cid];
      managedSharedRouteRegistered = Boolean(
        rec &&
          rec.loopback_host === "127.0.0.1" &&
          rec.loopback_port === portRes.port &&
          rec.account_id === facts.accountId &&
          rec.delivery_id === facts.deliveryId.toLowerCase() &&
          rec.generation === facts.generation,
      );
    } catch {
      managedSharedRouteRegistered = false;
    }
    managedSharedRouteDelivery = Object.freeze({
      mode: "local_manifest",
      status: managedSharedRouteRegistered ? "registered_verified_on_disk" : "pending_not_executed",
      menuPathPrefix: `/feishu-menu/${cid}/`,
      loopbackPort: portRes.port,
      feishuGroupBindOrMenuActive: false,
    });
  } else if (bridge.sharedMenuRemoteSync && bridge.sharedPublicMenuBaseUrl) {
    const remoteState = readRemoteMenuSyncStatus({
      tenantHome: homeRes.effectiveHome,
      cid,
      accountId: facts.accountId,
      deliveryId: facts.deliveryId,
      generation: facts.generation,
      loopbackPort: portRes.port,
      publicMenuBaseUrl: bridge.sharedPublicMenuBaseUrl,
      chatIdSha256: facts.effectiveChatIdSha256,
      appIdSha256: facts.appIdSha256,
    });
    managedSharedRouteRegistered = remoteState.registered;
    managedSharedRouteDelivery = remoteState.delivery;
  }

  const managedFactsDigest = computeOrderFactsDigest(
    facts,
    homeRes.effectiveHome,
    portRes.port,
    bridge.sharedPublicMenuBaseUrl ?? null,
  );
  const fnosDeployUnitBase = readFnosTenantDeployUnitStatus({
    tenantHome: homeRes.effectiveHome,
    tenantHomeRelPath: homeRes.tenantHomeRelPath,
    facts,
    isolatedMenuPort: portRes.port,
    sharedPublicMenuBaseUrl: bridge.sharedPublicMenuBaseUrl ?? null,
    factsDigest: managedFactsDigest,
    now,
  });
  let fnosDeployRemote: LiveGuardianFnosDeployRemoteStatus;
  if (bridge.fnosDeployRemoteSync && bridge.sharedPublicMenuBaseUrl) {
    const depState = readRemoteFnosDeployStatus({
      tenantHome: homeRes.effectiveHome,
      cid,
      facts,
      loopbackPort: portRes.port,
      publicMenuBaseUrl: bridge.sharedPublicMenuBaseUrl,
      unitFileSha256: fnosDeployUnitBase.fileSha256,
      unitContentSha256: fnosDeployUnitBase.contentSha256,
    });
    fnosDeployRemote = depState.delivery;
    if (managedSharedRouteRegistered === undefined) {
      managedSharedRouteRegistered = depState.routeRegistered;
    }
  } else {
    fnosDeployRemote = Object.freeze({
      mode: "disabled",
      status: "channel_disabled",
      unitFileSha256: fnosDeployUnitBase.fileSha256,
      sharedMenuRouteRegistered: false,
      routesManifestSha256: null,
      verifiedAtCst: null,
      wsServiceStarted: false,
      feishuGroupBindOrMenuActive: false,
      deviceOnlineVerified: false,
      remoteActivated: false,
    });
  }
  const fnosDeployUnit: LiveGuardianFnosDeployUnitSummary = Object.freeze({
    ...fnosDeployUnitBase,
    remoteDelivery: fnosDeployRemote,
  });

  return {
    enabled: true,
    entrypoint: "bin/onboard_vip_customer.py",
    clientId: cid,
    actionAvailable: mismatchReasons.length === 0,
    status: mismatchReasons.length > 0 ? "readback_mismatch" : receiptOverall,
    bindingMode: "managed_local_new",
    orderSource: facts.orderSource,
    generation: facts.generation,
    configurationVersion: facts.configurationVersion,
    adoptedExistingWithoutReceipt: false,
    workspaceRegistered,
    workspaceFileCount: presentFiles.length,
    sandboxL1L4Verified,
    vipDiagUsesEnvHome,
    archiveDirReady: archiveInfo.archiveDirReady,
    blackboxArchiveStatus: archiveInfo.blackboxArchiveStatus,
    blackboxArchiveDates: archiveInfo.blackboxArchiveDates,
    blackboxArchiveRoles: archiveInfo.blackboxArchiveRoles,
    sixLaneVerificationStatus: facts.sixLaneVerificationStatus,
    exit20ColStatus: freshExitVerified ? "enabled" : "unknown_not_enabled",
    ...(freshExitVerified ? { exit20ColObservedAtCst: archiveInfo.freshExit20Col.observedAtCst } : {}),
    packetLossDisplay,
    networkHealthDisplay,
    billingAvailable,
    feishuGroupBindAndMenu,
    feishuGroupReadyToBind,
    feishuBindPendingReasons: Object.freeze(feishuBindPendingReasons),
    orderScopeVerified,
    groupMenuConfigured,
    authorizedAdminCount: effectiveAdmins.length,
    isolatedMenuPort: portRes.port,
    ...(bridge.sharedPublicMenuBaseUrl
      ? {
          sharedPublicMenuBaseUrl: bridge.sharedPublicMenuBaseUrl,
          sharedMenuPathPrefix: `/feishu-menu/${cid}/`,
        }
      : {}),
    ...(managedSharedRouteRegistered !== undefined
      ? { sharedMenuRouteRegistered: managedSharedRouteRegistered }
      : {}),
    ...(managedSharedRouteDelivery !== undefined
      ? { sharedMenuRouteDelivery: managedSharedRouteDelivery }
      : {}),
    fnosDeployUnit,
    tenantHomeIsolated: true,
    tenantHomeRelPath: homeRes.tenantHomeRelPath,
    legacySharedHomeDetected: false,
    localMenuServiceStarted: false,
    remoteActionsExecuted: false,
    steps: receiptSteps,
    executedAtCst: typeof receipt?.executedAtCst === "string" ? receipt.executedAtCst : null,
    ...(mismatchReasons.length > 0 ? { mismatchReason: mismatchReasons.join(",") } : {}),
    ...(bindingConflictCode ? { bindingConflictCode } : {}),
  };
}

export async function syncLiveGuardianSampleProvisionAll(
  options: {
    readonly database: DatabaseConnection;
    readonly bridge: TrustedLiveGuardianSampleBridge;
    readonly nodeEnv?: RuntimeEnvironment;
    readonly noRemoteWrites: boolean;
    readonly now?: () => Date;
    readonly sourceAction?: "stage_master_config" | "provision_live_guardian_sample";
  },
  accountId: number,
  adminUserId: number,
): Promise<LiveGuardianSyncOutcome> {
  if (options.nodeEnv === "production" || options.noRemoteWrites !== true) {
    reject("live_guardian_sample_bridge_disabled", 403);
  }

  return withLiveGuardianHomeLock(options.bridge.liveGuardianHome, async () => {
    const now = (options.now ?? (() => new Date()))();
    const currentBindings = resolveCurrentBridgeBindings(options.bridge);
    const facts = deriveOrderFactsForAuthorizedSample(options.database, currentBindings, accountId, now);
    if (!facts) {
      reject("live_guardian_sample_order_not_authorized", 409);
    }

    const currentStatus = readLiveGuardianSampleStatus(options.database, options.bridge, accountId, now);
    if (!currentStatus) {
      reject("live_guardian_sample_order_not_authorized", 409);
    }

    // Fail-closed on untrusted home, legacy shared-root preservation, scope/chat/port conflict, or archive corruption.
    if (currentStatus.bindingConflictCode) {
      reject(currentStatus.bindingConflictCode, 409);
    }
    if (currentStatus.blackboxArchiveStatus === "archive_readback_error") {
      reject("live_guardian_archive_readback_error", 409);
    }

    const homeRes = inspectTenantHomeResolution(options.bridge, facts.clientId, facts.bindingMode);
    if (!homeRes.ok) {
      reject(homeRes.conflictCode ?? "live_guardian_sample_tenant_home_untrusted", 409);
    }
    const activeRecords = scanAllActiveTenantRecords(options.bridge, currentBindings);
    const cfgDoc = readJsonFileSafe(join(homeRes.effectiveHome, "config", "guardian_config.json"));
    const portRes = resolveTenantMenuPort(options.bridge, facts, cfgDoc, activeRecords);
    if (portRes.conflictCode) {
      reject(portRes.conflictCode, 409);
    }

    const factsDigest = computeOrderFactsDigest(
      facts,
      homeRes.effectiveHome,
      portRes.port,
      options.bridge.sharedPublicMenuBaseUrl ?? null,
    );
    const lastAudit = readLatestLiveGuardianAudit(options.database, accountId);
    const alreadySyncedSameFacts =
      lastAudit !== null &&
      lastAudit.clientId === facts.clientId &&
      lastAudit.generation === facts.generation &&
      lastAudit.configurationVersion === facts.configurationVersion &&
      lastAudit.bindingMode === facts.bindingMode &&
      lastAudit.factsDigest === factsDigest &&
      lastAudit.exit20ColStatus === currentStatus.exit20ColStatus;

    // Authoritative prebound existing tenant (e.g. xr30-fsx): strictly read-only adopt on legacy root, ZERO disk writes!
    if (facts.bindingMode === "adopted_existing_readonly") {
      if (currentStatus.status === "readback_mismatch") {
        reject(currentStatus.bindingConflictCode ?? "live_guardian_sample_readback_mismatch", 409);
      }
      const emitSignalIfConfigured = (syncStatus: "adopted_existing_readonly" | "idempotent_noop"): void => {
        const sigPath = options.bridge.adoptedReadonlySignalPath;
        if (!sigPath || !options.sourceAction) {
          return;
        }
        const latestRow = readLatestLiveGuardianAuditWithId(options.database, accountId);
        const deliveryNow = readRouterDelivery(options.database, accountId)?.state;
        const fappCfg =
          cfgDoc && typeof cfgDoc.feishu_app === "object" && cfgDoc.feishu_app !== null
            ? (cfgDoc.feishu_app as Record<string, unknown>)
            : null;
        const vipsCfg =
          cfgDoc && typeof cfgDoc.vip_customers === "object" && cfgDoc.vip_customers !== null
            ? (cfgDoc.vip_customers as Record<string, unknown>)
            : null;
        const vcfgEntry =
          vipsCfg && typeof vipsCfg[currentStatus.clientId] === "object" && vipsCfg[currentStatus.clientId] !== null
            ? (vipsCfg[currentStatus.clientId] as Record<string, unknown>)
            : null;
        const rawDiskAppSha =
          typeof fappCfg?.app_id_sha256 === "string" ? fappCfg.app_id_sha256.trim().toLowerCase() : "";
        const rawDiskTenantAppSha =
          typeof vcfgEntry?.authorized_app_id_sha256 === "string"
            ? vcfgEntry.authorized_app_id_sha256.trim().toLowerCase()
            : "";
        const effAppSha =
          facts.appIdSha256 ??
          (HEX_64_RE.test(rawDiskAppSha)
            ? rawDiskAppSha
            : HEX_64_RE.test(rawDiskTenantAppSha)
              ? rawDiskTenantAppSha
              : null);
        emitAdoptedReadonlyActionSignal(sigPath, options.bridge.liveGuardianHome, {
          schemaVersion: 1,
          kind: LIVE_GUARDIAN_ADOPTED_READONLY_SIGNAL_KIND,
          windowSessionId: options.bridge.adoptedReadonlyWindowId ?? null,
          signalId: randomUUID(),
          emittedAt: now.toISOString(),
          sourceAction: options.sourceAction,
          syncStatus,
          actorAdminId: adminUserId,
          latestAuditEventId: latestRow?.id ?? null,
          accountId,
          deliveryId: facts.deliveryId,
          generation: facts.generation,
          configurationVersion: facts.configurationVersion,
          deviceId: deliveryNow?.device?.id ?? null,
          clientId: currentStatus.clientId,
          bindingMode: "adopted_existing_readonly",
          chatIdSha256: facts.effectiveChatIdSha256,
          appIdSha256: effAppSha,
          feishuGroupBindAndMenu: currentStatus.feishuGroupBindAndMenu,
          exit20ColStatus: currentStatus.exit20ColStatus,
          blackboxArchiveStatus: currentStatus.blackboxArchiveStatus,
          blackboxArchiveRoles: currentStatus.blackboxArchiveRoles,
          diskWritten: false,
          noRemoteWrites: true,
        });
      };
      if (alreadySyncedSameFacts) {
        emitSignalIfConfigured("idempotent_noop");
        return { status: "idempotent_noop", summary: currentStatus };
      }
      recordTrafficEvent(options.database, {
        eventType: LIVE_GUARDIAN_SAMPLE_ONBOARD_EVENT,
        accountId,
        actorAdminId: adminUserId,
        summary: `${facts.clientId}:adopted_existing_readonly`,
        details: {
          clientId: currentStatus.clientId,
          entrypoint: currentStatus.entrypoint,
          bindingMode: currentStatus.bindingMode,
          orderSource: currentStatus.orderSource,
          generation: currentStatus.generation,
          configurationVersion: currentStatus.configurationVersion,
          deliveryId: facts.deliveryId,
          factsDigest,
          adoptedExistingWithoutReceipt: currentStatus.adoptedExistingWithoutReceipt,
          diskWritten: false,
          status: currentStatus.status,
          workspaceFileCount: currentStatus.workspaceFileCount,
          sandboxL1L4Verified: currentStatus.sandboxL1L4Verified,
          archiveDirReady: currentStatus.archiveDirReady,
          blackboxArchiveStatus: currentStatus.blackboxArchiveStatus,
          blackboxArchiveDates: currentStatus.blackboxArchiveDates,
          blackboxArchiveRoles: currentStatus.blackboxArchiveRoles,
          exit20ColStatus: currentStatus.exit20ColStatus,
          exit20ColObservedAtCst: currentStatus.exit20ColObservedAtCst ?? null,
          feishuGroupBindAndMenu: currentStatus.feishuGroupBindAndMenu,
          isolatedMenuPort: currentStatus.isolatedMenuPort,
          tenantHomeIsolated: false,
          tenantHomeRelPath: ".",
          localMenuServiceStarted: currentStatus.localMenuServiceStarted,
          remoteActionsExecuted: currentStatus.remoteActionsExecuted,
          steps: currentStatus.steps.map((s) => ({ step: s.step, id: s.id, status: s.status, reason: s.reason })),
        },
        createdAt: now.toISOString(),
      });
      emitSignalIfConfigured("adopted_existing_readonly");
      return { status: "adopted_existing_readonly", summary: currentStatus };
    }

    // Managed new local tenant: idempotent skip when already completed & verified for the exact same order facts & home/port.
    if (
      alreadySyncedSameFacts &&
      currentStatus.status !== "ready_for_local_onboard" &&
      currentStatus.status !== "readback_mismatch" &&
      currentStatus.workspaceRegistered &&
      currentStatus.sandboxL1L4Verified &&
      currentStatus.vipDiagUsesEnvHome &&
      currentStatus.archiveDirReady
    ) {
      let deployUnitMaterialized = false;
      const expectedUnitDoc = buildFnosTenantDeployUnitDoc({
        facts,
        isolatedMenuPort: portRes.port,
        sharedPublicMenuBaseUrl: options.bridge.sharedPublicMenuBaseUrl ?? null,
        factsDigest,
        now,
      });
      if (
        !currentStatus.fnosDeployUnit ||
        currentStatus.fnosDeployUnit.status === "not_generated" ||
        currentStatus.fnosDeployUnit.status === "readback_mismatch"
      ) {
        writeFnosTenantDeployUnit(homeRes.effectiveHome, facts.clientId, expectedUnitDoc);
        deployUnitMaterialized = true;
      }
      const deployAlreadyVerified =
        currentStatus.fnosDeployUnit?.remoteDelivery?.status === "installed_verified_on_fnos_disk" ||
        currentStatus.fnosDeployUnit?.remoteDelivery?.status === "idempotent_already_installed";
      if (
        options.bridge.fnosDeployRemoteSync &&
        options.bridge.sharedPublicMenuBaseUrl &&
        !deployAlreadyVerified
      ) {
        const remoteDeployOutcome = await deliverRemoteFnosDeployUnit({
          remoteSync: options.bridge.fnosDeployRemoteSync,
          liveGuardianHome: options.bridge.liveGuardianHome,
          tenantHome: homeRes.effectiveHome,
          publicMenuBaseUrl: options.bridge.sharedPublicMenuBaseUrl,
          facts,
          loopbackPort: portRes.port,
          expectedContentSha256: expectedUnitDoc.unit_content_sha256,
          now,
        });
        if (remoteDeployOutcome.conflictCode) {
          reject(remoteDeployOutcome.conflictCode, 409);
        }
        const refreshed = readLiveGuardianSampleStatus(options.database, options.bridge, accountId, now) ?? currentStatus;
        if (remoteDeployOutcome.verified) {
          recordTrafficEvent(options.database, {
            eventType: LIVE_GUARDIAN_SAMPLE_ONBOARD_EVENT,
            accountId,
            actorAdminId: adminUserId,
            summary: `${facts.clientId}:fnos_deploy_${remoteDeployOutcome.receipt.status}`,
            details: {
              clientId: refreshed.clientId,
              bindingMode: refreshed.bindingMode,
              generation: refreshed.generation,
              configurationVersion: refreshed.configurationVersion,
              deliveryId: facts.deliveryId,
              factsDigest,
              exit20ColStatus: refreshed.exit20ColStatus,
              isolatedMenuPort: refreshed.isolatedMenuPort,
              fnosDeployUnit: refreshed.fnosDeployUnit ?? null,
              feishuGroupBindAndMenu: refreshed.feishuGroupBindAndMenu,
            },
            createdAt: now.toISOString(),
          });
          return { status: "executed", summary: refreshed };
        }
        return { status: "idempotent_noop", summary: refreshed };
      }
      if (
        options.bridge.sharedMenuRoutesFilePath &&
        options.bridge.sharedPublicMenuBaseUrl &&
        currentStatus.sharedMenuRouteRegistered !== true
      ) {
        upsertSharedMenuRouteManifest({
          routesFilePath: options.bridge.sharedMenuRoutesFilePath,
          liveGuardianHome: options.bridge.liveGuardianHome,
          publicMenuBaseUrl: options.bridge.sharedPublicMenuBaseUrl,
          entry: {
            client_id: facts.clientId,
            loopback_host: "127.0.0.1",
            loopback_port: portRes.port,
            binding_mode: "managed_local_new",
            account_id: facts.accountId,
            delivery_id: facts.deliveryId.toLowerCase(),
            generation: facts.generation,
            menu_path_prefix: `/feishu-menu/${facts.clientId}/`,
          },
        });
        const refreshed = readLiveGuardianSampleStatus(options.database, options.bridge, accountId, now) ?? currentStatus;
        return { status: "idempotent_noop", summary: refreshed };
      }
      if (
        options.bridge.sharedMenuRemoteSync &&
        options.bridge.sharedPublicMenuBaseUrl &&
        currentStatus.sharedMenuRouteRegistered !== true
      ) {
        const remoteOutcome = await deliverRemoteSharedMenuRoute({
          remoteSync: options.bridge.sharedMenuRemoteSync,
          liveGuardianHome: options.bridge.liveGuardianHome,
          tenantHome: homeRes.effectiveHome,
          publicMenuBaseUrl: options.bridge.sharedPublicMenuBaseUrl,
          cid: facts.clientId,
          accountId: facts.accountId,
          deliveryId: facts.deliveryId,
          generation: facts.generation,
          loopbackPort: portRes.port,
          chatIdSha256: facts.effectiveChatIdSha256,
          appIdSha256: facts.appIdSha256,
          now,
        });
        if (remoteOutcome.conflictCode) {
          reject(remoteOutcome.conflictCode, 409);
        }
        const refreshed = readLiveGuardianSampleStatus(options.database, options.bridge, accountId, now) ?? currentStatus;
        if (remoteOutcome.verified) {
          recordTrafficEvent(options.database, {
            eventType: LIVE_GUARDIAN_SAMPLE_ONBOARD_EVENT,
            accountId,
            actorAdminId: adminUserId,
            summary: `${facts.clientId}:shared_menu_route_${remoteOutcome.receipt.status}`,
            details: {
              clientId: refreshed.clientId,
              bindingMode: refreshed.bindingMode,
              generation: refreshed.generation,
              configurationVersion: refreshed.configurationVersion,
              deliveryId: facts.deliveryId,
              factsDigest,
              exit20ColStatus: refreshed.exit20ColStatus,
              isolatedMenuPort: refreshed.isolatedMenuPort,
              sharedMenuRouteDelivery: refreshed.sharedMenuRouteDelivery ?? null,
              fnosDeployUnit: refreshed.fnosDeployUnit ?? null,
              feishuGroupBindAndMenu: refreshed.feishuGroupBindAndMenu,
            },
            createdAt: now.toISOString(),
          });
          return { status: "executed", summary: refreshed };
        }
        return { status: "idempotent_noop", summary: refreshed };
      }
      if (deployUnitMaterialized) {
        const refreshed = readLiveGuardianSampleStatus(options.database, options.bridge, accountId, now) ?? currentStatus;
        return { status: "idempotent_noop", summary: refreshed };
      }
      return { status: "idempotent_noop", summary: currentStatus };
    }

    const verifiedTenantHome = ensureIsolatedTenantHomeDir(
      homeRes.tenantsRoot!,
      homeRes.effectiveHome,
      facts.clientId,
    );

    const argv: string[] = [
      options.bridge.onboardScriptPath,
      "provision-all",
      "--client-id",
      facts.clientId,
      "--display-name",
      facts.displayName,
      "--account-id",
      String(facts.accountId),
      "--delivery-id",
      facts.deliveryId,
      "--generation",
      String(facts.generation),
      "--router-ssh",
      "xr30-sample-local-placeholder",
      "--e1-ssh",
      "e1-sample-local-placeholder",
      "--e2-ssh",
      "e2-sample-local-placeholder",
      "--e1-wg-ip",
      facts.e1WgIp,
      "--e2-wg-ip",
      facts.e2WgIp,
      "--relay-emails",
      facts.relayEmails.join(","),
      "--app-emails",
      facts.appEmails.join(","),
      "--quota-gb",
      String(facts.quotaGb),
      "--isolated-menu-port",
      String(portRes.port),
      "--sample-guard",
      "--json",
    ];
    if (options.bridge.sharedPublicMenuBaseUrl) {
      argv.push("--public-menu-base-url", options.bridge.sharedPublicMenuBaseUrl);
    }
    if (facts.effectiveChatIdSha256) {
      argv.push("--chat-id-sha256", facts.effectiveChatIdSha256);
    }
    if (facts.adminOpenIds.length > 0) {
      argv.push("--admin-open-ids", facts.adminOpenIds.join(","));
    }
    if (facts.appIdSha256) {
      argv.push("--app-id-sha256", facts.appIdSha256);
    }
    if (facts.expectedBotName) {
      argv.push("--expected-bot-name", facts.expectedBotName);
    }
    if (facts.allowAutoClaimGroup) {
      argv.push("--allow-scoped-group-auto-claim");
    }
    if (facts.existingKeysOnDevice) argv.push("--existing-keys-on-device");
    if (facts.existingExitWg) argv.push("--existing-exit-wg");
    if (facts.existingRelayIdentities) argv.push("--existing-relay-identities");
    if (facts.existingRouterApplied) argv.push("--existing-router-applied");

    let stdout = "";
    try {
      const res = await execFileAsync(options.bridge.pythonBin, argv, {
        env: {
          PATH: "/usr/bin:/bin",
          LANG: "C.UTF-8",
          LIVE_GUARDIAN_HOME: verifiedTenantHome,
          LIVE_GUARDIAN_MENU_PORT: String(portRes.port),
        },
        timeout: 15_000,
        maxBuffer: 512 * 1024,
        windowsHide: true,
      });
      stdout = res.stdout;
    } catch {
      reject("live_guardian_sample_onboard_exec_failed", 409);
    }

    let parsed: Record<string, unknown> | null = null;
    try {
      const trimmed = stdout.trim();
      const lastLine = trimmed.split("\n").pop() ?? "";
      const obj = JSON.parse(lastLine) as unknown;
      if (typeof obj === "object" && obj !== null && !Array.isArray(obj)) {
        parsed = obj as Record<string, unknown>;
      }
    } catch {
      parsed = null;
    }

    const guards =
      parsed && typeof parsed.downstreamGuards === "object" && parsed.downstreamGuards !== null
        ? (parsed.downstreamGuards as Record<string, unknown>)
        : null;
    if (
      !parsed ||
      parsed.clientId !== facts.clientId ||
      parsed.sampleGuardMode !== true ||
      guards?.remoteActionsExecuted !== false ||
      guards?.localMenuServiceStarted !== false
    ) {
      reject("live_guardian_sample_onboard_output_invalid", 409);
    }

    const unitDoc = buildFnosTenantDeployUnitDoc({
      facts,
      isolatedMenuPort: portRes.port,
      sharedPublicMenuBaseUrl: options.bridge.sharedPublicMenuBaseUrl ?? null,
      factsDigest,
      now,
    });
    writeFnosTenantDeployUnit(verifiedTenantHome, facts.clientId, unitDoc);

    let deployRemoteHandled = false;
    if (options.bridge.fnosDeployRemoteSync && options.bridge.sharedPublicMenuBaseUrl) {
      deployRemoteHandled = true;
      const remoteDeployOutcome = await deliverRemoteFnosDeployUnit({
        remoteSync: options.bridge.fnosDeployRemoteSync,
        liveGuardianHome: options.bridge.liveGuardianHome,
        tenantHome: verifiedTenantHome,
        publicMenuBaseUrl: options.bridge.sharedPublicMenuBaseUrl,
        facts,
        loopbackPort: portRes.port,
        expectedContentSha256: unitDoc.unit_content_sha256,
        now,
      });
      if (remoteDeployOutcome.conflictCode) {
        reject(remoteDeployOutcome.conflictCode, 409);
      }
    }

    if (options.bridge.sharedMenuRoutesFilePath && options.bridge.sharedPublicMenuBaseUrl) {
      upsertSharedMenuRouteManifest({
        routesFilePath: options.bridge.sharedMenuRoutesFilePath,
        liveGuardianHome: options.bridge.liveGuardianHome,
        publicMenuBaseUrl: options.bridge.sharedPublicMenuBaseUrl,
        entry: {
          client_id: facts.clientId,
          loopback_host: "127.0.0.1",
          loopback_port: portRes.port,
          binding_mode: "managed_local_new",
          account_id: facts.accountId,
          delivery_id: facts.deliveryId.toLowerCase(),
          generation: facts.generation,
          menu_path_prefix: `/feishu-menu/${facts.clientId}/`,
        },
      });
    } else if (
      !deployRemoteHandled &&
      options.bridge.sharedMenuRemoteSync &&
      options.bridge.sharedPublicMenuBaseUrl
    ) {
      const remoteOutcome = await deliverRemoteSharedMenuRoute({
        remoteSync: options.bridge.sharedMenuRemoteSync,
        liveGuardianHome: options.bridge.liveGuardianHome,
        tenantHome: verifiedTenantHome,
        publicMenuBaseUrl: options.bridge.sharedPublicMenuBaseUrl,
        cid: facts.clientId,
        accountId: facts.accountId,
        deliveryId: facts.deliveryId,
        generation: facts.generation,
        loopbackPort: portRes.port,
        chatIdSha256: facts.effectiveChatIdSha256,
        appIdSha256: facts.appIdSha256,
        now,
      });
      if (remoteOutcome.conflictCode) {
        reject(remoteOutcome.conflictCode, 409);
      }
    }

    const readback = readLiveGuardianSampleStatus(options.database, options.bridge, accountId, now);
    if (!readback || readback.status === "readback_mismatch") {
      reject("live_guardian_sample_readback_mismatch", 409);
    }

    recordTrafficEvent(options.database, {
      eventType: LIVE_GUARDIAN_SAMPLE_ONBOARD_EVENT,
      accountId,
      actorAdminId: adminUserId,
      summary: `${facts.clientId}:${readback.status}`,
      details: {
        clientId: readback.clientId,
        entrypoint: readback.entrypoint,
        bindingMode: readback.bindingMode,
        orderSource: readback.orderSource,
        generation: readback.generation,
        configurationVersion: readback.configurationVersion,
        deliveryId: facts.deliveryId,
        factsDigest,
        adoptedExistingWithoutReceipt: false,
        diskWritten: true,
        status: readback.status,
        workspaceFileCount: readback.workspaceFileCount,
        sandboxL1L4Verified: readback.sandboxL1L4Verified,
        archiveDirReady: readback.archiveDirReady,
        blackboxArchiveStatus: readback.blackboxArchiveStatus,
        blackboxArchiveDates: readback.blackboxArchiveDates,
        blackboxArchiveRoles: readback.blackboxArchiveRoles,
        exit20ColStatus: readback.exit20ColStatus,
        feishuGroupBindAndMenu: readback.feishuGroupBindAndMenu,
        isolatedMenuPort: readback.isolatedMenuPort,
        ...(readback.sharedMenuRouteDelivery
          ? { sharedMenuRouteDelivery: readback.sharedMenuRouteDelivery }
          : {}),
        ...(readback.fnosDeployUnit ? { fnosDeployUnit: readback.fnosDeployUnit } : {}),
        tenantHomeIsolated: readback.tenantHomeIsolated === true,
        tenantHomeRelPath: readback.tenantHomeRelPath ?? null,
        localMenuServiceStarted: readback.localMenuServiceStarted,
        remoteActionsExecuted: readback.remoteActionsExecuted,
        steps: readback.steps.map((s) => ({ step: s.step, id: s.id, status: s.status, reason: s.reason })),
      },
      createdAt: now.toISOString(),
    });

    return { status: "executed", summary: readback };
  });
}

export async function runLiveGuardianSampleProvisionAll(
  options: {
    readonly database: DatabaseConnection;
    readonly bridge: TrustedLiveGuardianSampleBridge;
    readonly nodeEnv?: RuntimeEnvironment;
    readonly noRemoteWrites: boolean;
    readonly now?: () => Date;
  },
  accountId: number,
  adminUserId: number,
): Promise<LiveGuardianSampleSummary> {
  const outcome = await syncLiveGuardianSampleProvisionAll(options, accountId, adminUserId);
  return outcome.summary;
}
