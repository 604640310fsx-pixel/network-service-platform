import { execFile } from "node:child_process";
import {
  createHash,
  createHmac,
  createPrivateKey,
  createPublicKey,
  randomBytes,
  sign as cryptoSign,
  timingSafeEqual,
  verify as cryptoVerify,
} from "node:crypto";
import {
  chmodSync,
  closeSync,
  constants,
  existsSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  realpathSync,
  renameSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { dirname, isAbsolute, join } from "node:path";
import { promisify } from "node:util";
import type { DatabaseConnection } from "../db.js";
import { assignRouterDevice } from "./router-onboarding.js";
import { readRouterDelivery } from "./router-onboarding-state.js";
import { byRouterAccount, routerBindingPlan } from "./router-slot-leases.js";
import { isValidWireGuardPublicKey } from "./router-wg-key-pairing.js";
import { recordTrafficEvent, TrafficControlDomainError } from "./traffic-service.js";

const execFileAsync = promisify(execFile);

export const STAGE2_CLAIM_CODE_ALPHABET = "23456789ABCDEFGHJKMNPQRSTUVWXYZ" as const;
export const STAGE2_CLAIM_CODE_LENGTH = 20 as const;
export const STAGE2_DEFAULT_CLAIM_TTL_SEC = 30 * 24 * 3600;
export const STAGE2_DEFAULT_CLAIM_MAX_ATTEMPTS = 5 as const;

const HEX_64_RE = /^[a-f0-9]{64}$/;
const UUID_RE = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;
const SAFE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{1,95}$/;
const SAFE_CID_RE = /^[a-z0-9][a-z0-9_-]{1,31}$/;
const OPEN_ID_RE = /^ou_[A-Za-z0-9_-]{4,64}$/;
const CRED_NAME_RE = /^[A-Za-z0-9._-]{2,96}$/;
const SAFE_SSH_HOST_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$/;
const SAFE_SSH_USER_RE = /^[a-z0-9_][a-z0-9_.-]{0,31}$/;
const SAFE_SSH_ALIAS_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const SAFE_FORCED_CMD_RE = /^(?::|[A-Za-z0-9][A-Za-z0-9._:-]{1,63}|\/(?:[A-Za-z0-9._-]+\/){1,12}[A-Za-z0-9._-]{1,63})$/;

function isSafeForcedCommandLiteral(value: string): boolean {
  if (!SAFE_FORCED_CMD_RE.test(value)) {
    return false;
  }
  if (value.startsWith("/") && value.split("/").some((seg) => seg === "." || seg === "..")) {
    return false;
  }
  return true;
}
const SAFE_WG_IF_RE = /^[a-z][a-z0-9._-]{0,15}$/;
const FORBIDDEN_MENU_PORTS = new Set([18799, 28460, 28462]);
const MIN_TENANT_MENU_PORT = 28501;
const MAX_TENANT_MENU_PORT = 29999;

export type Stage3FourEndRole = "R1" | "R2" | "E1" | "E2";

export interface Stage3FourEndNodeRecord {
  readonly role: Stage3FourEndRole;
  readonly status: "pending" | "registered" | "failed";
  readonly generation: number;
  readonly configPath: string | null;
  readonly configSha256: string | null;
  readonly errorCode: string | null;
  readonly updatedAt: string | null;
}

export interface Stage3FourEndRegistrationSummary {
  readonly status: "pending" | "partial_failed" | "registered_all_4";
  readonly generation: number;
  readonly registeredCount: number;
  readonly failedRoles: readonly Stage3FourEndRole[];
  readonly nodes: Readonly<Record<Stage3FourEndRole, Stage3FourEndNodeRecord>>;
  readonly passiveOuterConfigPath: string | null;
  readonly blackboxPackageDigest: string | null;
  readonly updatedAt: string | null;
}

export interface Stage3FiveEndRoleFreshness {
  readonly status: "fresh" | "stale" | "missing" | "pending";
  readonly observedAtCst: string | null;
  readonly detail: string | null;
}

export interface Stage3FiveEndBlackboxSummary {
  readonly status: "pending" | "partial" | "ready_5_of_5";
  readonly readyCount: number;
  readonly generation: number | null;
  readonly dateCst: string | null;
  readonly roles: Readonly<Record<"XR30" | "R1" | "R2" | "E1" | "E2", Stage3FiveEndRoleFreshness>>;
  readonly diagStatus: string | null;
  readonly updatedAt: string | null;
}

export type Stage3AutonomousProgressionStage =
  | "awaiting_device_and_group"
  | "staging_and_four_end"
  | "trial_running"
  | "verifying_six_and_five_end"
  | "trial_closing"
  | "awaiting_signoff"
  | "closed_incomplete";

export interface Stage3ContinuationSummary {
  readonly status:
    | "idle"
    | "in_progress"
    | "awaiting_prerequisites"
    | "auto_advancing"
    | "completed_pending_six_lane"
    | "awaiting_signoff"
    | "closed_incomplete"
    | "partial_failed";
  readonly autoProgressionEnabled?: boolean;
  readonly actorAdminId?: number | null;
  readonly stage?: Stage3AutonomousProgressionStage | null;
  readonly trialTimedOut?: boolean;
  readonly timeoutIncompleteItems?: readonly string[];
  readonly lastAction: string | null;
  readonly failureCode: string | null;
  readonly completedSteps?: readonly string[];
  readonly incompleteItems?: readonly string[];
  readonly updatedAt: string | null;
}

export interface Stage2RemoteSshExecResult {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
}

export type Stage2RemoteSshExecutor = (input: {
  readonly sshBin: string;
  readonly argv: readonly string[];
  readonly stdinJson: string;
  readonly timeoutMs: number;
}) => Promise<Stage2RemoteSshExecResult>;

export interface Stage2RemoteFnosSshConfig {
  readonly sshBin: string;
  readonly sshUser: string;
  readonly sshHost: string;
  readonly sshPort: number;
  readonly identityFilePath: string;
  readonly knownHostsFilePath: string;
  readonly receiveDeployUnitCommand: string;
  readonly retryClaimSyncCommand?: string;
  readonly fiveEndStatusCommand?: string;
  readonly pushOuterConfigCommand?: string;
  readonly stageFeishuPoolCredCommand?: string;
  readonly syncTenantXr30IpCommand?: string;
  readonly retireTenantCommand?: string;
  readonly timeoutMs?: number;
  readonly testExecutor?: Stage2RemoteSshExecutor;
}

export interface Stage3FourEndRemoteJumpSpec {
  readonly sshUser: string;
  readonly sshHost: string;
  readonly sshPort: number;
  readonly identityFilePath: string;
  readonly knownHostsFilePath: string;
  readonly expectedHostKeySha256: string;
}

export interface Stage3FourEndRemoteNodeSpec {
  readonly sshAlias: string;
  readonly sshUser: string;
  readonly sshHost: string;
  readonly sshPort: number;
  readonly expectedHostKeySha256: string;
  readonly identityFilePath: string;
  readonly knownHostsFilePath: string;
  readonly registerTenantCommand: string;
  readonly remoteConfigDir: string;
  readonly remoteDbPath?: string;
  readonly authoritativeRegion?: string | null;
  readonly requiredJumpAlias?: string;
  readonly expectedWgIf?: string;
  readonly remotePassiveStateBaseDir?: string;
  readonly remoteExitRecBaseDir?: string;
}

export interface Stage3FourEndRemoteTransportConfig {
  readonly sshBin?: string;
  readonly timeoutMs?: number;
  readonly fnosOuterSshConfigPath: string;
  readonly fnosOuterKnownHostsPath: string;
  readonly jumpHosts: Readonly<Record<string, Stage3FourEndRemoteJumpSpec>>;
  readonly nodes: Readonly<Record<Stage3FourEndRole, Stage3FourEndRemoteNodeSpec>>;
  /** Optional dynamic multi-relay & multi-exit lookup maps keyed by nodeId / hostId / carrierExitId. */
  readonly relaysByNodeId?: Readonly<Record<string, Stage3FourEndRemoteNodeSpec>>;
  readonly exitsByHostId?: Readonly<Record<string, Stage3FourEndRemoteNodeSpec>>;
  readonly exitsByCarrierExitId?: Readonly<Record<string, Stage3FourEndRemoteNodeSpec>>;
  readonly testExecutor?: Stage2RemoteSshExecutor;
}

export interface Stage2LocalDeployRuntimeConfig {
  readonly env: string;
  readonly receiverId: string;
  readonly signingKeyId: string;
  readonly signingPrivateKeyPem: string;
  readonly trustedReceiptKeys: Readonly<Record<string, { readonly publicKeyPem: string; readonly status: "active" | "revoked" }>>;
  readonly pythonBin: string;
  readonly onboardScriptPath: string;
  readonly botScriptPath: string;
  readonly dispatcherScriptPath: string;
  readonly tenantsRoot: string;
  readonly credsRoot: string;
  readonly stagingDir: string;
  readonly routesFile: string;
  readonly trustKeysFile: string;
  readonly deployLedgerFile: string;
  readonly legacyRoot?: string;
  readonly workerSocketDir: string;
  readonly publicMenuBaseUrl: string;
  readonly claimRegistryDbPath?: string;
  readonly receiptSigningKeyFile?: string;
  readonly receiptSigningKeyId?: string;
  readonly authCallbackUrl?: string;
  readonly feishuApiBase?: string;
  readonly syntheticLoopbackFeishu?: boolean;
  // Stage 3 optional local offline wiring (never touches real servers or :28460/:28462)
  readonly workerRoutesFile?: string;
  readonly workerDispatcherScriptPath?: string;
  readonly workerFnosEndpoint?: string;
  /** Optional explicit non-prod isolated fnOS Tailscale worker port (e.g. 28472); default unset keeps strict :28462. */
  readonly isolatedNonProdTailscaleWorkerPort?: number;
  readonly allowedXr30Ip?: string;
  readonly allowOfflineLoopbackTest?: boolean;
  readonly fourEndRoots?: Readonly<Record<Stage3FourEndRole, string>>;
  readonly outerRelayScriptPath?: string;
  readonly outerExitScriptPath?: string;
  readonly collectorScriptPath?: string;
  readonly diagRunnerScriptPath?: string;
  readonly workerScriptsDir?: string;
  /** Optional autonomous single-order progression polling interval in ms (product reconciler; default 1500ms). */
  readonly autoProgressionIntervalMs?: number;
  /** Optional bounded autonomous trial timeout in ms before safely closing trial lanes as closed_incomplete. */
  readonly autoTrialTimeoutMs?: number;
  readonly fourEndFailureHook?: (role: Stage3FourEndRole, clientId: string, generation: number) => string | null;
  // Stage 4 optional real pinned SSH forced-command transports (non-prod live wiring; never disables guards)
  readonly remoteFnosSsh?: Stage2RemoteFnosSshConfig;
  readonly fourEndRemoteTransport?: Stage3FourEndRemoteTransportConfig;
}

export interface Xr30DeviceInventoryItem {
  readonly deviceId: string;
  readonly label: string;
  readonly deviceCommitment: string;
  readonly deviceWorkerKexPublicKey: string;
  readonly tailscaleIp?: string | null;
  readonly status: "available" | "assigned" | "retired";
  readonly assignedAccountId: number | null;
  readonly workerKexPopVerified: boolean;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface FeishuAppPoolItem {
  readonly appIdSha256: string;
  readonly botName: string;
  readonly enterpriseTenantKey: string;
  readonly adminOpenIds: readonly string[];
  readonly adminCount: number;
  readonly credRef: string;
  readonly status: "available" | "assigned" | "disabled";
  readonly assignedAccountId: number | null;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface Stage2OrderDeliverySummary {
  readonly requestId: string;
  readonly clientId: string;
  readonly deliveryId: string;
  readonly generation: number;
  readonly deployRevision: number;
  readonly isolatedMenuPort: number;
  readonly workerSocketPath: string;
  readonly inventoryDeviceId: string | null;
  readonly deviceWorkerKexPublicKey: string | null;
  readonly fnosWorkerKexPublicKey: string | null;
  readonly workerKeyVersion: number;
  readonly workerKexPopVerified: boolean;
  readonly feishuAppIdSha256: string | null;
  readonly feishuBotName: string | null;
  readonly enterpriseTenantKey: string | null;
  readonly claimStatus: "pending_feishu_app" | "awaiting_group_claim" | "active_bound";
  readonly claimExpiresAt: string | null;
  readonly claimMaxAttempts: number;
  readonly claimIssuedRevision: number;
  readonly chatIdSha256: string | null;
  readonly claimedByOpenIdSha256: string | null;
  readonly claimedAtCst: string | null;
  readonly groupMenuStatus: "pending" | "synced" | "pending_retry";
  readonly groupMenuItemIds: readonly string[];
  readonly deployStatus:
    | "pending"
    | "pending_feishu_app"
    | "installed_verified_on_fnos_disk"
    | "idempotent_already_installed"
    | "conflict_rejected"
    | "pending_transport_unreachable";
  readonly deployReason: string | null;
  readonly unitFileSha256: string | null;
  readonly unitContentSha256: string | null;
  readonly deployKeyId: string | null;
  readonly deployedAt: string | null;
  readonly receiptSyncedAt: string | null;
  readonly fourEndRegistration: Stage3FourEndRegistrationSummary | null;
  readonly fiveEndBlackbox: Stage3FiveEndBlackboxSummary | null;
  readonly stage3Continuation: Stage3ContinuationSummary | null;
  readonly activated: false;
}

export interface GeneratedGroupClaimCode {
  readonly cleanCode: string;
  readonly groupedCode: string;
  readonly claimCodeSha256: string;
}

interface Stage2Row {
  readonly account_id: number;
  readonly request_id: string;
  readonly request_payload_sha256: string;
  readonly client_id: string;
  readonly delivery_id: string;
  readonly generation: number;
  readonly deploy_revision: number;
  readonly isolated_menu_port: number;
  readonly worker_socket_path: string;
  readonly inventory_device_id: string | null;
  readonly device_worker_kex_public_key: string | null;
  readonly fnos_worker_kex_public_key?: string | null;
  readonly worker_key_version?: number;
  readonly feishu_app_id_sha256: string | null;
  readonly claim_status: "pending_feishu_app" | "awaiting_group_claim" | "active_bound";
  readonly claim_code_sha256: string | null;
  readonly claim_expires_at: string | null;
  readonly claim_max_attempts: number;
  readonly claim_issued_revision: number;
  readonly chat_id_sha256: string | null;
  readonly claimed_by_open_id_sha256: string | null;
  readonly claimed_at_cst: string | null;
  readonly group_menu_status: "pending" | "synced" | "pending_retry";
  readonly group_menu_item_ids_json: string;
  readonly deploy_status: Stage2OrderDeliverySummary["deployStatus"];
  readonly deploy_reason: string | null;
  readonly unit_file_sha256: string | null;
  readonly unit_content_sha256: string | null;
  readonly deploy_key_id: string | null;
  readonly deployed_at: string | null;
  readonly receipt_synced_at: string | null;
  readonly four_end_reg_json?: string;
  readonly five_end_status_json?: string;
  readonly stage3_continuation_json?: string;
}

function sha256Hex(input: string | Buffer): string {
  return createHash("sha256").update(input).digest("hex");
}

function formatCstNow(date: Date): string {
  const cstMs = date.getTime() + 8 * 60 * 60 * 1000;
  const d = new Date(cstMs);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}`;
}

export function canonicalJsonCompact(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJsonCompact(item)).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJsonCompact(obj[k])}`).join(",")}}`;
}

/**
 * Generates a 20-character unambiguous CSPRNG group claim code (~99.1 bits entropy, >= 80 bits),
 * excluding 0/O/1/I/L, formatted in 4 groups (`XXXXX-XXXXX-XXXXX-XXXXX`).
 * Caller MUST NEVER persist `cleanCode` or `groupedCode` to DB, disk, or logs — only `claimCodeSha256`.
 */
export function generateGroupClaimCode(): GeneratedGroupClaimCode {
  const alphabet = STAGE2_CLAIM_CODE_ALPHABET;
  const maxUnbiased = Math.floor(256 / alphabet.length) * alphabet.length; // 248 for 31 chars
  const chars: string[] = [];
  while (chars.length < STAGE2_CLAIM_CODE_LENGTH) {
    const buf = randomBytes(32);
    for (let i = 0; i < buf.length && chars.length < STAGE2_CLAIM_CODE_LENGTH; i += 1) {
      const b = buf[i]!;
      if (b < maxUnbiased) {
        chars.push(alphabet[b % alphabet.length]!);
      }
    }
  }
  const cleanCode = chars.join("");
  const groupedCode = `${cleanCode.slice(0, 5)}-${cleanCode.slice(5, 10)}-${cleanCode.slice(10, 15)}-${cleanCode.slice(15, 20)}`;
  const claimCodeSha256 = sha256Hex(cleanCode);
  return { cleanCode, groupedCode, claimCodeSha256 };
}

export function buildDeployUnitSigningPayload(fields: {
  readonly key_id: string;
  readonly env: string;
  readonly receiver_id: string;
  readonly action: string;
  readonly account_id: number;
  readonly delivery_id: string;
  readonly generation: number;
  readonly configuration_version: string;
  readonly revision: number;
  readonly request_id: string;
  readonly client_id: string;
  readonly device_id: string;
  readonly device_commitment: string;
  readonly app_id_sha256: string;
  readonly chat_id_sha256: string;
  readonly isolated_menu_port: number;
  readonly unit_file_sha256: string;
  readonly unit_content_sha256: string;
  readonly issued_at: string;
  readonly expires_at: string;
}): Buffer {
  const lines = [
    "NSP-FNOS-DEPLOY-UNIT-V1",
    `key_id=${fields.key_id.trim()}`,
    `env=${fields.env.trim()}`,
    `receiver_id=${fields.receiver_id.trim()}`,
    `action=${fields.action.trim()}`,
    `account_id=${fields.account_id}`,
    `delivery_id=${fields.delivery_id.trim().toLowerCase()}`,
    `generation=${fields.generation}`,
    `configuration_version=${fields.configuration_version.trim()}`,
    `revision=${fields.revision}`,
    `request_id=${fields.request_id.trim()}`,
    `client_id=${fields.client_id.trim().toLowerCase()}`,
    `device_id=${fields.device_id.trim() || "UNASSIGNED"}`,
    `device_commitment=${fields.device_commitment.trim() || "UNASSIGNED"}`,
    `app_id_sha256=${fields.app_id_sha256.trim().toLowerCase()}`,
    `chat_id_sha256=${fields.chat_id_sha256.trim() || "UNBOUND"}`,
    `isolated_menu_port=${fields.isolated_menu_port}`,
    `unit_file_sha256=${fields.unit_file_sha256.trim().toLowerCase()}`,
    `unit_content_sha256=${fields.unit_content_sha256.trim().toLowerCase()}`,
    `issued_at=${fields.issued_at.trim()}`,
    `expires_at=${fields.expires_at.trim()}`,
  ];
  return Buffer.from(`${lines.join("\n")}\n`, "utf8");
}

export function signDeployUnitEnvelope(
  signingPrivateKeyPem: string,
  fields: Parameters<typeof buildDeployUnitSigningPayload>[0],
): Parameters<typeof buildDeployUnitSigningPayload>[0] & { readonly signature_b64: string } {
  const privKey = createPrivateKey(signingPrivateKeyPem);
  const payload = buildDeployUnitSigningPayload(fields);
  const sig = cryptoSign(null, payload, privKey);
  return {
    ...fields,
    signature_b64: sig.toString("base64"),
  };
}

export function buildGroupClaimReceiptSigningPayload(fields: {
  readonly key_id: string;
  readonly env: string;
  readonly receiver_id: string;
  readonly account_id: number;
  readonly delivery_id: string;
  readonly generation: number;
  readonly revision: number;
  readonly client_id: string;
  readonly app_id_sha256: string;
  readonly chat_id_sha256: string;
  readonly claimed_by_open_id_sha256: string;
  readonly claimed_at_cst: string;
  readonly group_menu_status: string;
  readonly group_menu_item_ids: readonly string[];
}): Buffer {
  const menuIds = [...fields.group_menu_item_ids]
    .map((x) => String(x).trim())
    .filter((x) => x.length > 0)
    .sort()
    .join(",");
  const lines = [
    "NSP-FNOS-GROUP-CLAIM-RECEIPT-V1",
    `key_id=${fields.key_id.trim()}`,
    `env=${fields.env.trim()}`,
    `receiver_id=${fields.receiver_id.trim()}`,
    `account_id=${fields.account_id}`,
    `delivery_id=${fields.delivery_id.trim().toLowerCase()}`,
    `generation=${fields.generation}`,
    `revision=${fields.revision}`,
    `client_id=${fields.client_id.trim().toLowerCase()}`,
    `app_id_sha256=${fields.app_id_sha256.trim().toLowerCase()}`,
    `chat_id_sha256=${fields.chat_id_sha256.trim().toLowerCase()}`,
    `claimed_by_open_id_sha256=${fields.claimed_by_open_id_sha256.trim().toLowerCase()}`,
    `claimed_at_cst=${fields.claimed_at_cst.trim()}`,
    `group_menu_status=${fields.group_menu_status.trim()}`,
    `group_menu_item_ids=${menuIds}`,
  ];
  return Buffer.from(`${lines.join("\n")}\n`, "utf8");
}

export function verifyGroupClaimReceiptSignature(
  publicKeyPem: string,
  receipt: Parameters<typeof buildGroupClaimReceiptSigningPayload>[0] & { readonly signature_b64: string },
): boolean {
  try {
    const sigBuf = Buffer.from(receipt.signature_b64, "base64");
    if (sigBuf.length !== 64) return false;
    const pubKey = createPublicKey(publicKeyPem);
    const payload = buildGroupClaimReceiptSigningPayload(receipt);
    return cryptoVerify(null, payload, pubKey, sigBuf);
  } catch {
    return false;
  }
}

export function computeOneClickBusinessPayloadSha256(input: {
  readonly mode: string;
  readonly exitSource: string;
  readonly preset: string;
  readonly nodeIds: readonly number[];
  readonly exitId: number | null;
  readonly primaryRelayId: number;
  readonly secondaryRelayId: number;
  readonly primaryExitId: number;
  readonly standbyExitId: number;
  readonly displayName: string;
  readonly monthlyQuotaBytes: number;
  readonly cycleDays: number;
  readonly note: string | null;
  readonly inventoryDeviceId: string | null;
  readonly feishuAppIdSha256: string | null;
}): string {
  return sha256Hex(canonicalJsonCompact({
    mode: input.mode,
    exitSource: input.exitSource,
    preset: input.preset,
    nodeIds: [...input.nodeIds],
    exitId: input.exitId,
    primaryRelayId: input.primaryRelayId,
    secondaryRelayId: input.secondaryRelayId,
    primaryExitId: input.primaryExitId,
    standbyExitId: input.standbyExitId,
    displayName: input.displayName.trim(),
    monthlyQuotaBytes: input.monthlyQuotaBytes,
    cycleDays: input.cycleDays,
    note: input.note?.trim() ?? null,
    inventoryDeviceId: input.inventoryDeviceId?.trim() ?? null,
    feishuAppIdSha256: input.feishuAppIdSha256?.trim().toLowerCase() ?? null,
  }));
}

const IPV4_STRICT_RE = /^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

export function listXr30DeviceInventory(db: DatabaseConnection): readonly Xr30DeviceInventoryItem[] {
  const rows = db
    .prepare(
      `SELECT device_id, label, device_commitment, device_worker_kex_public_key, tailscale_ip, status,
              assigned_account_id, worker_kex_pop_verified, created_at, updated_at
       FROM xr30_device_inventory
       ORDER BY created_at ASC, device_id ASC`,
    )
    .all() as Array<{
    readonly device_id: string;
    readonly label: string;
    readonly device_commitment: string;
    readonly device_worker_kex_public_key: string;
    readonly tailscale_ip: string | null;
    readonly status: "available" | "assigned" | "retired";
    readonly assigned_account_id: number | null;
    readonly worker_kex_pop_verified: 0 | 1;
    readonly created_at: string;
    readonly updated_at: string;
  }>;
  return rows.map((r) => ({
    deviceId: r.device_id,
    label: r.label,
    deviceCommitment: r.device_commitment,
    deviceWorkerKexPublicKey: r.device_worker_kex_public_key,
    tailscaleIp: r.tailscale_ip ?? null,
    status: r.status,
    assignedAccountId: r.assigned_account_id,
    workerKexPopVerified: r.worker_kex_pop_verified === 1,
    createdAt: r.created_at,
    updatedAt: r.updated_at,
  }));
}

export function registerXr30DeviceInventory(
  db: DatabaseConnection,
  input: {
    readonly deviceId: string;
    readonly label: string;
    readonly deviceCommitment: string;
    readonly deviceWorkerKexPublicKey: string;
    readonly tailscaleIp?: string | null;
  },
  nowIso: string,
): Xr30DeviceInventoryItem {
  const deviceId = input.deviceId.trim();
  const label = input.label.trim();
  const deviceCommitment = input.deviceCommitment.trim().toLowerCase();
  const deviceWorkerKexPublicKey = input.deviceWorkerKexPublicKey.trim();
  const rawTsIp = typeof input.tailscaleIp === "string" ? input.tailscaleIp.trim() : "";
  const tailscaleIp = rawTsIp.length > 0 ? rawTsIp : null;
  if (
    !SAFE_ID_RE.test(deviceId) ||
    label.length === 0 ||
    label.length > 80 ||
    !HEX_64_RE.test(deviceCommitment) ||
    !isValidWireGuardPublicKey(deviceWorkerKexPublicKey) ||
    (tailscaleIp !== null && (!IPV4_STRICT_RE.test(tailscaleIp) || tailscaleIp === "0.0.0.0"))
  ) {
    throw new TrafficControlDomainError(400, "invalid_xr30_inventory_device");
  }
  try {
    const existing = db
      .prepare("SELECT status, assigned_account_id FROM xr30_device_inventory WHERE device_id = ? LIMIT 1")
      .all(deviceId)[0] as { readonly status: string; readonly assigned_account_id: number | null } | undefined;
    if (existing) {
      if (existing.status === "assigned" || existing.assigned_account_id !== null) {
        throw new TrafficControlDomainError(409, "xr30_inventory_device_conflict");
      }
      db.prepare(
        `UPDATE xr30_device_inventory
         SET label = ?, device_commitment = ?, device_worker_kex_public_key = ?, tailscale_ip = ?,
             status = 'available', assigned_account_id = NULL, worker_kex_pop_verified = 0, updated_at = ?
         WHERE device_id = ? AND status != 'assigned' AND assigned_account_id IS NULL`,
      ).run(label, deviceCommitment, deviceWorkerKexPublicKey, tailscaleIp, nowIso, deviceId);
    } else {
      db.prepare(
        `INSERT INTO xr30_device_inventory
           (device_id, label, device_commitment, device_worker_kex_public_key, tailscale_ip, status, assigned_account_id, worker_kex_pop_verified, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, 'available', NULL, 0, ?, ?)`,
      ).run(deviceId, label, deviceCommitment, deviceWorkerKexPublicKey, tailscaleIp, nowIso, nowIso);
    }
  } catch (err) {
    if (err instanceof TrafficControlDomainError) throw err;
    throw new TrafficControlDomainError(409, "xr30_inventory_device_conflict");
  }
  return listXr30DeviceInventory(db).find((d) => d.deviceId === deviceId)!;
}

const WAREHOUSE_ENROLL_TOKEN_DOMAIN = "nsp-xr30-warehouse-enroll-v1";

export function mintWarehouseXr30EnrollToken(
  secretMaterial: Buffer | string,
  input: { readonly adminId: number; readonly now: Date; readonly ttlSec?: number },
): { readonly enrollToken: string; readonly expiresAt: string } {
  const ttlSec = Math.max(300, Math.min(input.ttlSec ?? 24 * 3600, 7 * 24 * 3600));
  const iat = Math.floor(input.now.getTime() / 1000);
  const exp = iat + ttlSec;
  const payloadObj = {
    v: 1,
    d: WAREHOUSE_ENROLL_TOKEN_DOMAIN,
    aid: input.adminId,
    iat,
    exp,
    jti: randomBytes(8).toString("hex"),
  };
  const payloadB64 = Buffer.from(JSON.stringify(payloadObj), "utf8").toString("base64url");
  const sigB64 = createHmac("sha256", secretMaterial).update(`${WAREHOUSE_ENROLL_TOKEN_DOMAIN}.${payloadB64}`).digest("base64url");
  return {
    enrollToken: `nspxr30e1.${payloadB64}.${sigB64}`,
    expiresAt: new Date(exp * 1000).toISOString(),
  };
}

export function verifyWarehouseXr30EnrollToken(
  secretMaterial: Buffer | string,
  rawToken: string,
  now: Date,
): { readonly ok: true; readonly adminId: number } | { readonly ok: false } {
  const parts = rawToken.trim().split(".");
  if (parts.length !== 3 || parts[0] !== "nspxr30e1" || !parts[1] || !parts[2]) {
    return { ok: false };
  }
  const expectedSig = createHmac("sha256", secretMaterial).update(`${WAREHOUSE_ENROLL_TOKEN_DOMAIN}.${parts[1]}`).digest();
  let gotSig: Buffer;
  try {
    gotSig = Buffer.from(parts[2], "base64url");
  } catch {
    return { ok: false };
  }
  if (gotSig.length !== expectedSig.length || !timingSafeEqual(gotSig, expectedSig)) {
    return { ok: false };
  }
  try {
    const parsed = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8")) as Record<string, unknown>;
    const nowSec = Math.floor(now.getTime() / 1000);
    if (
      parsed.v !== 1 ||
      parsed.d !== WAREHOUSE_ENROLL_TOKEN_DOMAIN ||
      typeof parsed.aid !== "number" ||
      !Number.isSafeInteger(parsed.aid) ||
      parsed.aid < 1 ||
      typeof parsed.exp !== "number" ||
      !(nowSec < parsed.exp)
    ) {
      return { ok: false };
    }
    return { ok: true, adminId: parsed.aid };
  } catch {
    return { ok: false };
  }
}

export function isValidTailscaleCgnatIpv4(ipRaw: string, allowLoopback = false): boolean {
  const ip = ipRaw.trim();
  if (!IPV4_STRICT_RE.test(ip)) return false;
  if (allowLoopback && ip === "127.0.0.1") return true;
  const octets = ip.split(".").map((n) => Number.parseInt(n, 10));
  return octets.length === 4 && octets[0] === 100 && octets[1]! >= 64 && octets[1]! <= 127;
}

function deriveRemoteFnosSubcommand(receiveCmd: string, explicitCmd: string | undefined, suffix: string): string {
  if (explicitCmd && explicitCmd.trim()) return explicitCmd.trim();
  if (receiveCmd.endsWith("receive-deploy-unit")) {
    return `${receiveCmd.slice(0, -"receive-deploy-unit".length)}${suffix}`;
  }
  return "";
}

export async function syncStage2TenantXr30TailscaleIpOnFnos(
  runtime: Stage2LocalDeployRuntimeConfig | null | undefined,
  clientId: string,
  tailscaleIp: string,
): Promise<boolean> {
  if (!runtime || !SAFE_CID_RE.test(clientId)) return false;
  const liveRuntime = resolveLiveStage2DeliveryRuntime(runtime);
  if (!isValidTailscaleCgnatIpv4(tailscaleIp, liveRuntime.allowOfflineLoopbackTest === true)) return false;

  const stdinPayload = JSON.stringify({
    schema_version: 1,
    kind: "xr30_fnos_sync_tenant_xr30_ip_v1",
    client_id: clientId,
    tailscale_ip: tailscaleIp.trim(),
  });

  if (liveRuntime.remoteFnosSsh) {
    const r = liveRuntime.remoteFnosSsh;
    const cmd = deriveRemoteFnosSubcommand(r.receiveDeployUnitCommand, r.syncTenantXr30IpCommand, "sync-tenant-xr30-ip");
    if (!cmd || !isSafeForcedCommandLiteral(cmd)) return false;
    try {
      const sshRes = await runHardenedPinnedSshForcedCommand({
        sshBin: r.sshBin,
        sshUser: r.sshUser,
        sshHost: r.sshHost,
        sshPort: r.sshPort,
        identityFilePath: r.identityFilePath,
        knownHostsFilePath: r.knownHostsFilePath,
        forcedCommandLiteral: cmd,
        stdinJson: stdinPayload,
        timeoutMs: r.timeoutMs ?? 15_000,
        testExecutor: r.testExecutor,
      });
      return sshRes.exitCode === 0;
    } catch {
      return false;
    }
  }

  // Local fnOS workspace sync (guardian_config.json + workerRoutesFile)
  try {
    let changed = false;
    if (liveRuntime.tenantsRoot) {
      const gcfgPath = join(liveRuntime.tenantsRoot, clientId, "config", "guardian_config.json");
      if (existsSync(gcfgPath)) {
        const gcfg = JSON.parse(readFileSync(gcfgPath, "utf8")) as Record<string, unknown>;
        const fapp =
          typeof gcfg.feishu_app === "object" && gcfg.feishu_app !== null && !Array.isArray(gcfg.feishu_app)
            ? (gcfg.feishu_app as Record<string, unknown>)
            : {};
        if (fapp.delegated_speedtest_allowed_xr30_tailscale_ipv4 !== tailscaleIp.trim()) {
          fapp.delegated_speedtest_allowed_xr30_tailscale_ipv4 = tailscaleIp.trim();
          gcfg.feishu_app = fapp;
          const tmp = `${gcfgPath}.tmp.${process.pid}.${randomBytes(4).toString("hex")}`;
          const fd = openSync(tmp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600);
          try {
            writeSync(fd, Buffer.from(`${JSON.stringify(gcfg, null, 2)}\n`, "utf8"));
          } finally {
            closeSync(fd);
          }
          renameSync(tmp, gcfgPath);
          chmodSync(gcfgPath, 0o600);
          changed = true;
        }
      }
    }
    if (liveRuntime.workerRoutesFile && existsSync(liveRuntime.workerRoutesFile)) {
      const wdoc = JSON.parse(readFileSync(liveRuntime.workerRoutesFile, "utf8")) as Record<string, unknown>;
      const routes =
        typeof wdoc.routes === "object" && wdoc.routes !== null && !Array.isArray(wdoc.routes)
          ? (wdoc.routes as Record<string, Record<string, unknown>>)
          : null;
      if (routes && routes[clientId] && typeof routes[clientId] === "object") {
        if (routes[clientId]!.allowed_xr30_ip !== tailscaleIp.trim() || routes[clientId]!.enabled !== true) {
          routes[clientId]!.allowed_xr30_ip = tailscaleIp.trim();
          routes[clientId]!.enabled = true;
          const tmp = `${liveRuntime.workerRoutesFile}.tmp.${process.pid}.${randomBytes(4).toString("hex")}`;
          const fd = openSync(tmp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600);
          try {
            writeSync(fd, Buffer.from(`${JSON.stringify(wdoc, null, 2)}\n`, "utf8"));
          } finally {
            closeSync(fd);
          }
          renameSync(tmp, liveRuntime.workerRoutesFile);
          chmodSync(liveRuntime.workerRoutesFile, 0o600);
          changed = true;
        }
      }
    }
    return changed;
  } catch {
    return false;
  }
}

export async function updateAuthenticatedXr30DeviceTailscaleIp(
  db: DatabaseConnection,
  runtime: Stage2LocalDeployRuntimeConfig | null | undefined,
  deviceId: string,
  reportedTailscaleIp: string | null | undefined,
  nowIso: string,
): Promise<boolean> {
  if (typeof reportedTailscaleIp !== "string" || !reportedTailscaleIp.trim()) return false;
  const tsIp = reportedTailscaleIp.trim();
  const allowLoopback = runtime?.allowOfflineLoopbackTest === true;
  if (!isValidTailscaleCgnatIpv4(tsIp, allowLoopback)) return false;

  const row = db
    .prepare("SELECT device_id, tailscale_ip, assigned_account_id FROM xr30_device_inventory WHERE device_id = ? LIMIT 1")
    .all(deviceId.trim())[0] as
    | { readonly device_id: string; readonly tailscale_ip: string | null; readonly assigned_account_id: number | null }
    | undefined;
  if (!row) return false;
  const dbChanged = row.tailscale_ip !== tsIp;
  if (dbChanged) {
    db.prepare("UPDATE xr30_device_inventory SET tailscale_ip = ?, updated_at = ? WHERE device_id = ?").run(tsIp, nowIso, row.device_id);
  }
  if (row.assigned_account_id !== null) {
    const s2 = db
      .prepare("SELECT client_id FROM stage2_oneclick_deliveries WHERE account_id = ? LIMIT 1")
      .all(row.assigned_account_id)[0] as { readonly client_id: string } | undefined;
    if (s2?.client_id) {
      await syncStage2TenantXr30TailscaleIpOnFnos(runtime, s2.client_id, tsIp);
    }
  }
  return dbChanged;
}

export async function retireStage2TenantOnFnos(
  runtime: Stage2LocalDeployRuntimeConfig | null | undefined,
  clientId: string | null | undefined,
): Promise<boolean> {
  if (!runtime || typeof clientId !== "string" || !SAFE_CID_RE.test(clientId.trim()) || clientId.trim() === "xr30-fsx") {
    return false;
  }
  const cid = clientId.trim();
  const liveRuntime = resolveLiveStage2DeliveryRuntime(runtime);
  const stdinPayload = JSON.stringify({
    schema_version: 1,
    kind: "xr30_fnos_retire_tenant_v1",
    client_id: cid,
  });

  if (liveRuntime.remoteFnosSsh) {
    const r = liveRuntime.remoteFnosSsh;
    const cmd = deriveRemoteFnosSubcommand(r.receiveDeployUnitCommand, r.retireTenantCommand, "retire-tenant");
    if (!cmd || !isSafeForcedCommandLiteral(cmd)) return false;
    try {
      const sshRes = await runHardenedPinnedSshForcedCommand({
        sshBin: r.sshBin,
        sshUser: r.sshUser,
        sshHost: r.sshHost,
        sshPort: r.sshPort,
        identityFilePath: r.identityFilePath,
        knownHostsFilePath: r.knownHostsFilePath,
        forcedCommandLiteral: cmd,
        stdinJson: stdinPayload,
        timeoutMs: r.timeoutMs ?? 20_000,
        testExecutor: r.testExecutor,
      });
      return sshRes.exitCode === 0;
    } catch {
      return false;
    }
  }

  // Local fnOS cleanup via fnos_stage4_forced_cmd.py if available next to onboardScriptPath
  try {
    const forcedCmdPath = join(dirname(liveRuntime.onboardScriptPath), "fnos_stage4_forced_cmd.py");
    if (existsSync(forcedCmdPath)) {
      const child = execFileAsync(
        liveRuntime.pythonBin,
        [
          "-I",
          "-B",
          forcedCmdPath,
          "--action",
          "retire-tenant",
          "--tenants-root",
          liveRuntime.tenantsRoot,
          "--creds-root",
          liveRuntime.credsRoot,
          "--staging-dir",
          liveRuntime.stagingDir,
          "--trust-keys-file",
          liveRuntime.trustKeysFile,
          "--deploy-ledger-file",
          liveRuntime.deployLedgerFile,
          "--routes-file",
          liveRuntime.routesFile,
          "--dispatcher-script",
          liveRuntime.dispatcherScriptPath,
          ...(liveRuntime.workerRoutesFile ? ["--worker-routes-file", liveRuntime.workerRoutesFile] : []),
          ...(liveRuntime.claimRegistryDbPath ? ["--claim-registry-db", liveRuntime.claimRegistryDbPath] : []),
        ],
        { timeout: 15_000, maxBuffer: 256 * 1024 },
      );
      child.child.stdin?.end(stdinPayload, "utf8");
      await child;
      return true;
    }
  } catch {}
  return false;
}

/**
 * Warehouse pre-flashed stock router assignment lookup:
 * Authenticates the router strictly by `deviceId` + constant-time `sha256(credential) === device_commitment`,
 * returning `{ assigned: false }` while sitting in warehouse stock, or the assigned order's
 * `{ assigned: true, deliveryId, generation, configurationVersion }` once assigned in One-Click!
 */
export function resolveAssignedXr30DeviceDelivery(
  db: DatabaseConnection,
  input: { readonly deviceId: string; readonly credential: string },
  now: Date,
):
  | { readonly assigned: false; readonly deviceId: string }
  | {
      readonly assigned: true;
      readonly deviceId: string;
      readonly deliveryId: string;
      readonly generation: number;
      readonly configurationVersion: string;
    } {
  const deviceId = input.deviceId.trim();
  const credential = input.credential.trim().toLowerCase();
  if (!SAFE_ID_RE.test(deviceId) || !HEX_64_RE.test(credential)) {
    throw new TrafficControlDomainError(403, "router_device_unauthorized");
  }
  const credSha = sha256Hex(credential);
  const invRow = db
    .prepare(
      "SELECT device_id, device_commitment, status, assigned_account_id FROM xr30_device_inventory WHERE device_id = ? LIMIT 1",
    )
    .all(deviceId)[0] as
    | {
        readonly device_id: string;
        readonly device_commitment: string;
        readonly status: string;
        readonly assigned_account_id: number | null;
      }
    | undefined;
  if (
    !invRow ||
    !HEX_64_RE.test(invRow.device_commitment) ||
    !timingSafeEqual(Buffer.from(credSha, "hex"), Buffer.from(invRow.device_commitment, "hex"))
  ) {
    throw new TrafficControlDomainError(403, "router_device_unauthorized");
  }
  if (invRow.status !== "assigned" || invRow.assigned_account_id === null) {
    return { assigned: false, deviceId };
  }
  const entry = readRouterDelivery(db, invRow.assigned_account_id);
  const dev = entry?.state.device;
  if (
    !entry ||
    !dev ||
    !(now.getTime() < Date.parse(dev.expiresAt)) ||
    !timingSafeEqual(Buffer.from(credSha, "hex"), Buffer.from(dev.credentialSha256, "hex"))
  ) {
    return { assigned: false, deviceId };
  }
  return {
    assigned: true,
    deviceId: dev.id,
    deliveryId: entry.state.deliveryId,
    generation: entry.state.generation,
    configurationVersion: entry.state.configurationVersion,
  };
}

export function listFeishuAppPool(db: DatabaseConnection): readonly FeishuAppPoolItem[] {
  const rows = db
    .prepare(
      `SELECT app_id_sha256, bot_name, enterprise_tenant_key, admin_open_ids_json, cred_ref,
              status, assigned_account_id, created_at, updated_at
       FROM feishu_app_pool
       ORDER BY created_at ASC, bot_name ASC`,
    )
    .all() as Array<{
    readonly app_id_sha256: string;
    readonly bot_name: string;
    readonly enterprise_tenant_key: string;
    readonly admin_open_ids_json: string;
    readonly cred_ref: string;
    readonly status: "available" | "assigned" | "disabled";
    readonly assigned_account_id: number | null;
    readonly created_at: string;
    readonly updated_at: string;
  }>;
  return rows.map((r) => {
    const admins = JSON.parse(r.admin_open_ids_json) as string[];
    return {
      appIdSha256: r.app_id_sha256,
      botName: r.bot_name,
      enterpriseTenantKey: r.enterprise_tenant_key,
      adminOpenIds: admins,
      adminCount: admins.length,
      credRef: r.cred_ref,
      status: r.status,
      assignedAccountId: r.assigned_account_id,
      createdAt: r.created_at,
      updatedAt: r.updated_at,
    };
  });
}

export function registerFeishuAppPool(
  db: DatabaseConnection,
  input: {
    readonly appIdSha256: string;
    readonly botName: string;
    readonly enterpriseTenantKey: string;
    readonly adminOpenIds: readonly string[];
    readonly credRef: string;
  },
  nowIso: string,
): FeishuAppPoolItem {
  const appIdSha256 = input.appIdSha256.trim().toLowerCase();
  const botName = input.botName.trim();
  const enterpriseTenantKey = input.enterpriseTenantKey.trim();
  const credRef = input.credRef.trim();
  const adminOpenIds = Array.from(new Set(input.adminOpenIds.map((x) => x.trim()).filter((x) => x.length > 0)));
  if (
    !HEX_64_RE.test(appIdSha256) ||
    botName.length === 0 ||
    botName.length > 64 ||
    !SAFE_ID_RE.test(enterpriseTenantKey) ||
    adminOpenIds.length === 0 ||
    adminOpenIds.some((id) => !OPEN_ID_RE.test(id)) ||
    !SAFE_ID_RE.test(credRef)
  ) {
    throw new TrafficControlDomainError(400, "invalid_feishu_app_pool_entry");
  }
  try {
    const existing = db
      .prepare("SELECT status, assigned_account_id FROM feishu_app_pool WHERE app_id_sha256 = ? LIMIT 1")
      .all(appIdSha256)[0] as { readonly status: string; readonly assigned_account_id: number | null } | undefined;
    if (existing) {
      if (existing.status === "assigned" || existing.assigned_account_id !== null) {
        throw new TrafficControlDomainError(409, "feishu_app_pool_conflict");
      }
      db.prepare(
        `UPDATE feishu_app_pool
         SET bot_name = ?, enterprise_tenant_key = ?, admin_open_ids_json = ?, cred_ref = ?,
             status = 'available', assigned_account_id = NULL, updated_at = ?
         WHERE app_id_sha256 = ? AND status != 'assigned' AND assigned_account_id IS NULL`,
      ).run(botName, enterpriseTenantKey, JSON.stringify(adminOpenIds), credRef, nowIso, appIdSha256);
    } else {
      db.prepare(
        `INSERT INTO feishu_app_pool
           (app_id_sha256, bot_name, enterprise_tenant_key, admin_open_ids_json, cred_ref, status, assigned_account_id, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, 'available', NULL, ?, ?)`,
      ).run(appIdSha256, botName, enterpriseTenantKey, JSON.stringify(adminOpenIds), credRef, nowIso, nowIso);
    }
  } catch (err) {
    if (err instanceof TrafficControlDomainError) throw err;
    throw new TrafficControlDomainError(409, "feishu_app_pool_conflict");
  }
  return listFeishuAppPool(db).find((a) => a.appIdSha256 === appIdSha256)!;
}

async function verifyFeishuBotSelfIdentityOpenApi(input: {
  readonly appId: string;
  readonly appSecret: string;
  readonly feishuApiBaseUrl?: string;
}): Promise<{ readonly verifiedBotOpenId: string; readonly verifiedBotName: string }> {
  const baseUrl = (input.feishuApiBaseUrl ?? "https://open.feishu.cn").replace(/\/+$/, "");
  let tokDoc: Record<string, unknown>;
  try {
    const tokResp = await fetch(`${baseUrl}/open-apis/auth/v3/tenant_access_token/internal`, {
      method: "POST",
      headers: { "Content-Type": "application/json; charset=utf-8" },
      body: JSON.stringify({ app_id: input.appId, app_secret: input.appSecret }),
      signal: AbortSignal.timeout(12_000),
    });
    tokDoc = (await tokResp.json()) as Record<string, unknown>;
  } catch {
    throw new TrafficControlDomainError(502, "feishu_openapi_unreachable");
  }
  const tenantToken = typeof tokDoc.tenant_access_token === "string" ? tokDoc.tenant_access_token.trim() : "";
  if (tokDoc.code !== 0 || !tenantToken) {
    throw new TrafficControlDomainError(400, "feishu_app_secret_auth_failed");
  }
  let infoDoc: Record<string, unknown>;
  try {
    const infoResp = await fetch(`${baseUrl}/open-apis/bot/v3/info/`, {
      method: "GET",
      headers: { Authorization: `Bearer ${tenantToken}` },
      signal: AbortSignal.timeout(12_000),
    });
    infoDoc = (await infoResp.json()) as Record<string, unknown>;
  } catch {
    throw new TrafficControlDomainError(502, "feishu_openapi_unreachable");
  }
  const botObj =
    (typeof infoDoc.bot === "object" && infoDoc.bot !== null
      ? (infoDoc.bot as Record<string, unknown>)
      : typeof infoDoc.data === "object" &&
          infoDoc.data !== null &&
          typeof (infoDoc.data as Record<string, unknown>).bot === "object"
        ? ((infoDoc.data as Record<string, unknown>).bot as Record<string, unknown>)
        : null) ?? {};
  const openId = typeof botObj.open_id === "string" ? botObj.open_id.trim() : "";
  const appName =
    typeof botObj.app_name === "string" && botObj.app_name.trim()
      ? botObj.app_name.trim()
      : typeof botObj.name === "string" && botObj.name.trim()
        ? botObj.name.trim()
        : "";
  if (infoDoc.code !== 0 || !OPEN_ID_RE.test(openId) || !appName) {
    throw new TrafficControlDomainError(400, "feishu_bot_capability_not_enabled");
  }
  return { verifiedBotOpenId: openId, verifiedBotName: appName };
}

export async function stageFeishuAppPoolCredentialToFnos(
  runtime: Stage2LocalDeployRuntimeConfig | null | undefined,
  input: {
    readonly appId: string;
    readonly appSecret: string;
    readonly botName?: string;
    readonly verifiedBotOpenId?: string;
    readonly feishuApiBaseUrl?: string;
  },
): Promise<{
  readonly appIdSha256: string;
  readonly credRef: string;
  readonly stagedOnFnos: boolean;
  readonly verifiedBotName: string;
  readonly verifiedBotOpenId: string;
}> {
  const appId = input.appId.trim();
  const appSecret = input.appSecret.trim();
  const requestedBotName = (input.botName ?? "").trim();
  if (!/^cli_[a-zA-Z0-9_-]{6,64}$/.test(appId) || appSecret.length < 8 || appSecret.length > 256 || /\s/.test(appSecret)) {
    throw new TrafficControlDomainError(400, "invalid_feishu_app_credentials");
  }
  const appIdSha256 = sha256Hex(appId);
  const credRef = `feishu_app_${appIdSha256.slice(0, 16)}.secret.json`;

  let verifiedBotOpenId = (input.verifiedBotOpenId ?? "").trim();
  let verifiedBotName = requestedBotName;

  const liveRuntime = runtime ? resolveLiveStage2DeliveryRuntime(runtime) : null;
  const isOfflineSynthetic =
    !liveRuntime || liveRuntime.allowOfflineLoopbackTest === true || liveRuntime.syntheticLoopbackFeishu === true;

  if (!OPEN_ID_RE.test(verifiedBotOpenId) || !verifiedBotName) {
    if (input.feishuApiBaseUrl || (!isOfflineSynthetic && !liveRuntime?.remoteFnosSsh)) {
      const verified = await verifyFeishuBotSelfIdentityOpenApi({
        appId,
        appSecret,
        ...(input.feishuApiBaseUrl ? { feishuApiBaseUrl: input.feishuApiBaseUrl } : {}),
      });
      verifiedBotOpenId = verified.verifiedBotOpenId;
      verifiedBotName = verified.verifiedBotName;
    } else if (isOfflineSynthetic) {
      verifiedBotOpenId = OPEN_ID_RE.test(verifiedBotOpenId) ? verifiedBotOpenId : `ou_offline_${appIdSha256.slice(0, 16)}`;
      verifiedBotName = verifiedBotName || `FeishuBot-${appIdSha256.slice(0, 6)}`;
    }
  }

  if (!liveRuntime) {
    return { appIdSha256, credRef, stagedOnFnos: false, verifiedBotName, verifiedBotOpenId };
  }

  if (liveRuntime.remoteFnosSsh) {
    const r = liveRuntime.remoteFnosSsh;
    const derivedStageCmd = deriveRemoteFnosSubcommand(
      r.receiveDeployUnitCommand,
      r.stageFeishuPoolCredCommand,
      "stage-feishu-pool-cred",
    );
    if (!derivedStageCmd || !isSafeForcedCommandLiteral(derivedStageCmd)) {
      throw new TrafficControlDomainError(409, "fnos_stage_pool_cred_command_unconfigured");
    }
    const sshRes = await runHardenedPinnedSshForcedCommand({
      sshBin: r.sshBin,
      sshUser: r.sshUser,
      sshHost: r.sshHost,
      sshPort: r.sshPort,
      identityFilePath: r.identityFilePath,
      knownHostsFilePath: r.knownHostsFilePath,
      forcedCommandLiteral: derivedStageCmd,
      stdinJson: JSON.stringify({
        schema_version: 1,
        kind: "xr30_fnos_stage_pool_cred_v1",
        app_id: appId,
        app_secret: appSecret,
        app_id_sha256: appIdSha256,
        ...(verifiedBotName ? { expected_bot_name: verifiedBotName } : {}),
        ...(OPEN_ID_RE.test(verifiedBotOpenId) ? { verified_bot_open_id: verifiedBotOpenId } : {}),
      }),
      timeoutMs: r.timeoutMs ?? 20_000,
      testExecutor: r.testExecutor,
    });
    const lastLine = sshRes.stdout.trim().split(/\r?\n/).pop() ?? "";
    let doc: Record<string, unknown> | null = null;
    try {
      doc = lastLine ? (JSON.parse(lastLine) as Record<string, unknown>) : null;
    } catch {
      doc = null;
    }
    if (sshRes.exitCode !== 0 || doc?.ok !== true || doc.app_id_sha256 !== appIdSha256) {
      const reason = typeof doc?.reason === "string" ? doc.reason : "";
      if (reason === "feishu_app_secret_auth_failed" || reason === "feishu_bot_capability_not_enabled") {
        throw new TrafficControlDomainError(400, reason);
      }
      throw new TrafficControlDomainError(502, "fnos_stage_feishu_cred_failed");
    }
    const returnedName = typeof doc.expected_bot_name === "string" && doc.expected_bot_name.trim() ? doc.expected_bot_name.trim() : verifiedBotName;
    const returnedOid = typeof doc.verified_bot_open_id === "string" && OPEN_ID_RE.test(doc.verified_bot_open_id) ? doc.verified_bot_open_id : verifiedBotOpenId;
    return {
      appIdSha256,
      credRef,
      stagedOnFnos: true,
      verifiedBotName: returnedName,
      verifiedBotOpenId: returnedOid,
    };
  }

  if (liveRuntime.credsRoot) {
    const poolDir = join(liveRuntime.credsRoot, "_pool");
    mkdirSync(poolDir, { recursive: true, mode: 0o700 });
    chmodSync(poolDir, 0o700);
    // Exact 7-key SAMPLE_KEYCHAIN_REQUIRED_KEYS schema enforced by feishu_ws_bot.py & stage4_bot2_alert_relay.py
    const secretRaw = `${JSON.stringify(
      {
        schema_version: 1,
        kind: "xr30_feishu_sample_creds_v1",
        app_id_sha256: appIdSha256,
        expected_bot_name: verifiedBotName,
        verified_bot_open_id: verifiedBotOpenId,
        app_id: appId,
        app_secret: appSecret,
      },
      null,
      2,
    )}\n`;
    for (const targetDir of [poolDir, liveRuntime.credsRoot]) {
      const targetPath = join(targetDir, credRef);
      const tmpPath = `${targetPath}.tmp.${process.pid}.${randomBytes(4).toString("hex")}`;
      const fd = openSync(tmpPath, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600);
      try {
        writeSync(fd, Buffer.from(secretRaw, "utf8"));
      } finally {
        closeSync(fd);
      }
      try {
        renameSync(tmpPath, targetPath);
        chmodSync(targetPath, 0o600);
      } catch (err) {
        try {
          unlinkSync(tmpPath);
        } catch {}
        throw err;
      }
    }
    return { appIdSha256, credRef, stagedOnFnos: true, verifiedBotName, verifiedBotOpenId };
  }
  return { appIdSha256, credRef, stagedOnFnos: false, verifiedBotName, verifiedBotOpenId };
}

export function lookupStage2RequestIdempotency(
  db: DatabaseConnection,
  requestId: string,
  payloadSha256: string,
): { readonly hit: false } | { readonly hit: true; readonly accountId: number } {
  const row = db
    .prepare("SELECT account_id, request_payload_sha256 FROM stage2_oneclick_deliveries WHERE request_id = ? LIMIT 1")
    .all(requestId)[0] as { readonly account_id: number; readonly request_payload_sha256: string } | undefined;
  if (!row) return { hit: false };
  const a = Buffer.from(row.request_payload_sha256, "hex");
  const b = Buffer.from(payloadSha256, "hex");
  if (a.length !== b.length || !timingSafeEqual(a, b)) {
    throw new TrafficControlDomainError(409, "request_id_payload_mismatch");
  }
  return { hit: true, accountId: row.account_id };
}

export function readStage2OrderDeliverySummary(
  db: DatabaseConnection,
  accountId: number,
): Stage2OrderDeliverySummary | null {
  const row = db
    .prepare("SELECT * FROM stage2_oneclick_deliveries WHERE account_id = ? LIMIT 1")
    .all(accountId)[0] as Stage2Row | undefined;
  if (!row) return null;
  const appRow = row.feishu_app_id_sha256
    ? (db
        .prepare("SELECT bot_name, enterprise_tenant_key FROM feishu_app_pool WHERE app_id_sha256 = ? LIMIT 1")
        .all(row.feishu_app_id_sha256)[0] as { readonly bot_name: string; readonly enterprise_tenant_key: string } | undefined)
    : undefined;
  const devRow = row.inventory_device_id
    ? (db
        .prepare("SELECT worker_kex_pop_verified FROM xr30_device_inventory WHERE device_id = ? LIMIT 1")
        .all(row.inventory_device_id)[0] as { readonly worker_kex_pop_verified: 0 | 1 } | undefined)
    : undefined;
  let menuIds: string[] = [];
  try {
    const parsed = JSON.parse(row.group_menu_item_ids_json);
    if (Array.isArray(parsed)) menuIds = parsed.map(String);
  } catch {
    menuIds = [];
  }
  const parseJsonObj = <T>(raw: string | undefined): T | null => {
    if (!raw || raw === "{}") return null;
    try {
      const p = JSON.parse(raw);
      return p && typeof p === "object" && !Array.isArray(p) && Object.keys(p).length > 0 ? (p as T) : null;
    } catch {
      return null;
    }
  };
  return {
    requestId: row.request_id,
    clientId: row.client_id,
    deliveryId: row.delivery_id,
    generation: row.generation,
    deployRevision: row.deploy_revision,
    isolatedMenuPort: row.isolated_menu_port,
    workerSocketPath: row.worker_socket_path,
    inventoryDeviceId: row.inventory_device_id,
    deviceWorkerKexPublicKey: row.device_worker_kex_public_key,
    fnosWorkerKexPublicKey: row.fnos_worker_kex_public_key ?? null,
    workerKeyVersion: row.worker_key_version ?? 1,
    workerKexPopVerified: devRow?.worker_kex_pop_verified === 1,
    feishuAppIdSha256: row.feishu_app_id_sha256,
    feishuBotName: appRow?.bot_name ?? null,
    enterpriseTenantKey: appRow?.enterprise_tenant_key ?? null,
    claimStatus: row.claim_status,
    claimExpiresAt: row.claim_expires_at,
    claimMaxAttempts: row.claim_max_attempts,
    claimIssuedRevision: row.claim_issued_revision,
    chatIdSha256: row.chat_id_sha256,
    claimedByOpenIdSha256: row.claimed_by_open_id_sha256,
    claimedAtCst: row.claimed_at_cst,
    groupMenuStatus: row.group_menu_status,
    groupMenuItemIds: menuIds,
    deployStatus: row.deploy_status,
    deployReason: row.deploy_reason,
    unitFileSha256: row.unit_file_sha256,
    unitContentSha256: row.unit_content_sha256,
    deployKeyId: row.deploy_key_id,
    deployedAt: row.deployed_at,
    receiptSyncedAt: row.receipt_synced_at,
    fourEndRegistration: parseJsonObj<Stage3FourEndRegistrationSummary>(row.four_end_reg_json),
    fiveEndBlackbox: parseJsonObj<Stage3FiveEndBlackboxSummary>(row.five_end_status_json),
    stage3Continuation: parseJsonObj<Stage3ContinuationSummary>(row.stage3_continuation_json),
    activated: false,
  };
}

function allocateNextTenantMenuPort(db: DatabaseConnection): number {
  const usedRows = db
    .prepare("SELECT isolated_menu_port FROM stage2_oneclick_deliveries")
    .all() as Array<{ readonly isolated_menu_port: number }>;
  const used = new Set<number>(usedRows.map((r) => r.isolated_menu_port));
  for (let p = MIN_TENANT_MENU_PORT; p <= MAX_TENANT_MENU_PORT; p += 1) {
    if (!FORBIDDEN_MENU_PORTS.has(p) && !used.has(p)) {
      return p;
    }
  }
  throw new TrafficControlDomainError(409, "tenant_menu_port_pool_exhausted");
}

export function isStage2DeployConfirmed(
  deployStatus: Stage2OrderDeliverySummary["deployStatus"],
): boolean {
  return (
    deployStatus === "installed_verified_on_fnos_disk" ||
    deployStatus === "idempotent_already_installed"
  );
}

function visibleOneTimeClaimOutputs(
  summary: Stage2OrderDeliverySummary,
  generatedClaim: GeneratedGroupClaimCode | null,
  botName: string | null,
): {
  readonly oneTimeClaimCode: string | null;
  readonly oneTimeClaimCommand: string | null;
} {
  if (
    !generatedClaim ||
    !botName ||
    summary.claimStatus !== "awaiting_group_claim" ||
    !isStage2DeployConfirmed(summary.deployStatus)
  ) {
    return { oneTimeClaimCode: null, oneTimeClaimCommand: null };
  }
  return {
    oneTimeClaimCode: generatedClaim.groupedCode,
    oneTimeClaimCommand: `@${botName} 绑定订单 ${generatedClaim.groupedCode}`,
  };
}

export async function deliverSignedUnitToLocalFnosReceiver(
  db: DatabaseConnection,
  runtime: Stage2LocalDeployRuntimeConfig,
  accountId: number,
  now: Date,
): Promise<{
  readonly status: Stage2OrderDeliverySummary["deployStatus"];
  readonly reason: string | null;
  readonly unitFileSha256: string;
  readonly unitContentSha256: string;
  readonly fnosWorkerKexPublicKey: string | null;
  readonly workerRouteRegistered: boolean;
}> {
  const row = db
    .prepare("SELECT * FROM stage2_oneclick_deliveries WHERE account_id = ? LIMIT 1")
    .all(accountId)[0] as Stage2Row | undefined;
  if (!row || !row.feishu_app_id_sha256) {
    throw new TrafficControlDomainError(409, "stage2_delivery_missing_feishu_app");
  }
  const appRow = db
    .prepare("SELECT * FROM feishu_app_pool WHERE app_id_sha256 = ? LIMIT 1")
    .all(row.feishu_app_id_sha256)[0] as
    | {
        readonly app_id_sha256: string;
        readonly bot_name: string;
        readonly enterprise_tenant_key: string;
        readonly admin_open_ids_json: string;
      }
    | undefined;
  if (!appRow) {
    throw new TrafficControlDomainError(409, "feishu_app_not_found");
  }
  const acctRow = db
    .prepare("SELECT display_name, monthly_quota_bytes FROM traffic_accounts WHERE id = ? LIMIT 1")
    .all(accountId)[0] as { readonly display_name: string; readonly monthly_quota_bytes: number } | undefined;
  const delivery = readRouterDelivery(db, accountId)?.state;
  const lease = byRouterAccount(db, accountId);
  if (!acctRow || !delivery || !lease) {
    throw new TrafficControlDomainError(409, "router_delivery_not_ready");
  }
  const plan = routerBindingPlan(lease);
  const e1Peer = plan.peers.find((p) => p.role === "e1_business");
  const e2Peer = plan.peers.find((p) => p.role === "e2_business");
  const e1WgIp = e1Peer?.clientAddress ?? "192.0.2.13";
  const e2WgIp = e2Peer?.clientAddress ?? "192.0.2.15";
  const bindingRows = db
    .prepare("SELECT client_email, role FROM traffic_account_bindings WHERE account_id = ? ORDER BY id ASC")
    .all(accountId) as Array<{ readonly client_email: string; readonly role: string }>;
  const relayEmails = bindingRows.map((b) => b.client_email);
  const appEmails = bindingRows.filter((b) => b.role === "app").map((b) => b.client_email);
  const adminOpenIds = JSON.parse(appRow.admin_open_ids_json) as string[];
  const quotaGb = Math.round((acctRow.monthly_quota_bytes / (1024 * 1024 * 1024)) * 10) / 10;

  const devId = delivery.device?.id ?? "";
  const devCommit = delivery.device?.credentialSha256 ?? "";
  const invTsRow = row.inventory_device_id
    ? (db
        .prepare("SELECT tailscale_ip FROM xr30_device_inventory WHERE device_id = ? LIMIT 1")
        .all(row.inventory_device_id)[0] as { readonly tailscale_ip: string | null } | undefined)
    : undefined;
  const devTailscaleIp = invTsRow?.tailscale_ip?.trim() || "";
  const isUnbound = row.claim_status !== "active_bound" || !row.chat_id_sha256;
  const claimExpEpoch = row.claim_expires_at ? Math.floor(Date.parse(row.claim_expires_at) / 1000) : 0;

  const factsCore = {
    account_id: accountId,
    delivery_id: row.delivery_id,
    generation: row.generation,
    revision: row.deploy_revision,
    client_id: row.client_id,
    app_id_sha256: appRow.app_id_sha256,
    chat_id_sha256: isUnbound ? null : row.chat_id_sha256,
    claim_code_sha256: isUnbound ? row.claim_code_sha256 : null,
    isolated_menu_port: row.isolated_menu_port,
    e1_wg_ip: e1WgIp,
    e2_wg_ip: e2WgIp,
    relay_emails: relayEmails,
    app_emails: appEmails,
  };
  const factsDigest = sha256Hex(canonicalJsonCompact(factsCore));

  const coreUnit: Record<string, unknown> = {
    schema_version: 1,
    kind: "xr30_fnos_tenant_deploy_unit_v1",
    binding_mode: "managed_local_new",
    client_id: row.client_id,
    display_name: acctRow.display_name,
    facts_digest: factsDigest,
    order_scope: {
      account_id: accountId,
      delivery_id: row.delivery_id,
      generation: row.generation,
      configuration_version: delivery.configurationVersion,
      revision: row.deploy_revision,
      request_id: `${row.request_id}:r${row.deploy_revision}`,
      device_id: devId || null,
      device_binding_commitment: devCommit || null,
    },
    onboard_spec: {
      e1_wg_ip: e1WgIp,
      e2_wg_ip: e2WgIp,
      relay_emails: relayEmails,
      app_emails: appEmails,
      quota_gb: quotaGb,
      isolated_menu_port: row.isolated_menu_port,
      public_menu_base_url: runtime.publicMenuBaseUrl,
      app_id_sha256: appRow.app_id_sha256,
      chat_id_sha256: isUnbound ? null : row.chat_id_sha256,
      admin_open_ids: adminOpenIds,
      expected_bot_name: appRow.bot_name,
      enterprise_tenant_key: appRow.enterprise_tenant_key,
      ...(isUnbound && row.claim_code_sha256
        ? {
            claim_code_sha256: row.claim_code_sha256,
            claim_expires_at_epoch: claimExpEpoch,
            claim_max_attempts: row.claim_max_attempts,
          }
        : {}),
      ...(row.device_worker_kex_public_key
        ? { device_worker_kex_public_key: row.device_worker_kex_public_key }
        : {}),
      ...(devTailscaleIp ? { device_tailscale_ip: devTailscaleIp } : {}),
      worker_key_version: row.worker_key_version ?? 1,
      worker_socket_path: row.worker_socket_path,
      allow_scoped_group_auto_claim: false,
      existing_keys_on_device: false,
      existing_exit_wg: false,
      existing_relay_identities: false,
      existing_router_applied: false,
    },
    guards: {
      sample_guard_mode: true,
      contains_secrets: false,
      self_authorizing_forbidden: true,
      route_key_cannot_install: true,
      feishu_group_bind_or_menu_active: false,
      ws_service_started: false,
    },
  };

  const unitContentSha256 = sha256Hex(canonicalJsonCompact(coreUnit));
  const fullUnit = {
    ...coreUnit,
    unit_content_sha256: unitContentSha256,
    generated_at_cst: formatCstNow(now),
  };
  const unitRawUtf8 = `${JSON.stringify(fullUnit, null, 2)}\n`;
  const unitFileSha256 = sha256Hex(Buffer.from(unitRawUtf8, "utf8"));

  const issuedAt = now.toISOString();
  const expiresAt = new Date(now.getTime() + 10 * 60 * 1000).toISOString();
  const envelope = signDeployUnitEnvelope(runtime.signingPrivateKeyPem, {
    key_id: runtime.signingKeyId,
    env: runtime.env,
    receiver_id: runtime.receiverId,
    action: "install_or_update_tenant_unit",
    account_id: accountId,
    delivery_id: row.delivery_id,
    generation: row.generation,
    configuration_version: delivery.configurationVersion,
    revision: row.deploy_revision,
    request_id: `${row.request_id}:r${row.deploy_revision}`,
    client_id: row.client_id,
    device_id: devId || "UNASSIGNED",
    device_commitment: devCommit || "UNASSIGNED",
    app_id_sha256: appRow.app_id_sha256,
    chat_id_sha256: isUnbound ? "UNBOUND" : row.chat_id_sha256!,
    isolated_menu_port: row.isolated_menu_port,
    unit_file_sha256: unitFileSha256,
    unit_content_sha256: unitContentSha256,
    issued_at: issuedAt,
    expires_at: expiresAt,
  });

  const wirePayload = JSON.stringify({
    schema_version: 1,
    kind: "xr30_fnos_deploy_unit_signed_push_v1",
    signature_envelope: envelope,
    unit_raw_utf8: unitRawUtf8,
  });

  const isRemoteFnos = runtime.remoteFnosSsh !== undefined;
  let stdout = "";
  if (runtime.remoteFnosSsh) {
    try {
      const sshRes = await runHardenedPinnedSshForcedCommand({
        sshBin: runtime.remoteFnosSsh.sshBin,
        sshUser: runtime.remoteFnosSsh.sshUser,
        sshHost: runtime.remoteFnosSsh.sshHost,
        sshPort: runtime.remoteFnosSsh.sshPort,
        identityFilePath: runtime.remoteFnosSsh.identityFilePath,
        knownHostsFilePath: runtime.remoteFnosSsh.knownHostsFilePath,
        forcedCommandLiteral: runtime.remoteFnosSsh.receiveDeployUnitCommand,
        stdinJson: wirePayload,
        timeoutMs: runtime.remoteFnosSsh.timeoutMs ?? 30_000,
        testExecutor: runtime.remoteFnosSsh.testExecutor,
      });
      stdout = sshRes.stdout;
      if (!stdout.trim()) {
        const nowIso = now.toISOString();
        db.prepare(
          `UPDATE stage2_oneclick_deliveries
           SET deploy_status = 'pending_transport_unreachable', deploy_reason = ?,
               unit_file_sha256 = ?, unit_content_sha256 = ?, deploy_key_id = ?, updated_at = ?
           WHERE account_id = ?`,
        ).run("remote_fnos_ssh_empty_receipt", unitFileSha256, unitContentSha256, runtime.signingKeyId, nowIso, accountId);
        return {
          status: "pending_transport_unreachable",
          reason: "remote_fnos_ssh_empty_receipt",
          unitFileSha256,
          unitContentSha256,
          fnosWorkerKexPublicKey: row.fnos_worker_kex_public_key ?? null,
          workerRouteRegistered: false,
        };
      }
    } catch {
      const nowIso = now.toISOString();
      db.prepare(
        `UPDATE stage2_oneclick_deliveries
         SET deploy_status = 'pending_transport_unreachable', deploy_reason = ?,
             unit_file_sha256 = ?, unit_content_sha256 = ?, deploy_key_id = ?, updated_at = ?
         WHERE account_id = ?`,
      ).run("remote_fnos_ssh_unreachable", unitFileSha256, unitContentSha256, runtime.signingKeyId, nowIso, accountId);
      return {
        status: "pending_transport_unreachable",
        reason: "remote_fnos_ssh_unreachable",
        unitFileSha256,
        unitContentSha256,
        fnosWorkerKexPublicKey: row.fnos_worker_kex_public_key ?? null,
        workerRouteRegistered: false,
      };
    }
  } else {
    const argv = [
      "-I",
      "-B",
      runtime.onboardScriptPath,
      "receive-deploy-unit",
      "--trust-keys-file",
      runtime.trustKeysFile,
      "--deploy-ledger-file",
      runtime.deployLedgerFile,
      "--tenants-root",
      runtime.tenantsRoot,
      "--creds-root",
      runtime.credsRoot,
      "--staging-dir",
      runtime.stagingDir,
      "--routes-file",
      runtime.routesFile,
      "--dispatcher-script",
      runtime.dispatcherScriptPath,
      ...(runtime.legacyRoot ? ["--legacy-root", runtime.legacyRoot] : []),
      ...(runtime.workerRoutesFile ? ["--worker-routes-file", runtime.workerRoutesFile] : []),
      ...(runtime.workerDispatcherScriptPath ? ["--worker-dispatcher-script", runtime.workerDispatcherScriptPath] : []),
      ...(runtime.allowedXr30Ip ? ["--allowed-xr30-ip", runtime.allowedXr30Ip] : []),
      ...(runtime.allowOfflineLoopbackTest ? ["--allow-offline-loopback-test"] : []),
      ...(runtime.isolatedNonProdTailscaleWorkerPort !== undefined
        ? ["--allow-isolated-nonprod-tailscale-port", String(runtime.isolatedNonProdTailscaleWorkerPort)]
        : []),
      "--bot-script",
      runtime.botScriptPath,
    ];

    try {
      const child = execFileAsync(runtime.pythonBin, argv, {
        timeout: 30_000,
        maxBuffer: 1024 * 1024,
        env: {
          PATH: "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
          LANG: "C.UTF-8",
        },
      });
      const proc = child.child;
      proc.stdin?.end(wirePayload, "utf8");
      const res = await child;
      stdout = res.stdout;
    } catch (err) {
      const execErr = err as { stdout?: string; stderr?: string; message?: string };
      stdout = execErr.stdout ?? "";
      if (!stdout.trim()) {
        const nowIso = now.toISOString();
        db.prepare(
          `UPDATE stage2_oneclick_deliveries
           SET deploy_status = 'pending_transport_unreachable', deploy_reason = ?,
               unit_file_sha256 = ?, unit_content_sha256 = ?, deploy_key_id = ?, updated_at = ?
           WHERE account_id = ?`,
        ).run("local_receiver_exec_failed", unitFileSha256, unitContentSha256, runtime.signingKeyId, nowIso, accountId);
        return {
          status: "pending_transport_unreachable",
          reason: "local_receiver_exec_failed",
          unitFileSha256,
          unitContentSha256,
          fnosWorkerKexPublicKey: row.fnos_worker_kex_public_key ?? null,
          workerRouteRegistered: false,
        };
      }
    }
  }

  let parsed: Record<string, unknown> | null = null;
  try {
    const trimmed = stdout.trim();
    const rawCandidate = isRemoteFnos ? (trimmed.split(/\r?\n/).pop() ?? "") : trimmed;
    const candidate = JSON.parse(rawCandidate);
    if (candidate && typeof candidate === "object" && !Array.isArray(candidate)) {
      parsed = candidate as Record<string, unknown>;
    }
  } catch {
    parsed = null;
  }

  const nowIso = now.toISOString();
  const ok = parsed?.ok === true;
  const rStatus = typeof parsed?.status === "string" ? parsed.status : "conflict_rejected";
  const remoteReceiptVerified =
    !isRemoteFnos ||
    (parsed !== null &&
      parsed.schema_version === 1 &&
      parsed.kind === "xr30_fnos_deploy_unit_remote_receipt_v1" &&
      parsed.ws_service_started === false &&
      parsed.feishu_group_bind_or_menu_active === false &&
      parsed.device_online_verified === false &&
      parsed.remote_activated === false &&
      parsed.legacy_fsx_touched === false &&
      parsed.client_id === row.client_id &&
      parsed.account_id === accountId &&
      typeof parsed.delivery_id === "string" &&
      parsed.delivery_id.trim().toLowerCase() === row.delivery_id.toLowerCase() &&
      parsed.generation === row.generation &&
      typeof parsed.unit_file_sha256 === "string" &&
      parsed.unit_file_sha256.trim().toLowerCase() === unitFileSha256 &&
      typeof parsed.unit_content_sha256 === "string" &&
      parsed.unit_content_sha256.trim().toLowerCase() === unitContentSha256);
  const confirmed = ok && remoteReceiptVerified && isStage2DeployConfirmed(rStatus as Stage2OrderDeliverySummary["deployStatus"]);
  const reason = !remoteReceiptVerified
    ? "remote_receipt_digest_or_scope_mismatch"
    : typeof parsed?.reason === "string"
      ? parsed.reason
      : ok
        ? null
        : rStatus;
  const finalStatus: Stage2OrderDeliverySummary["deployStatus"] = confirmed
    ? (rStatus as Stage2OrderDeliverySummary["deployStatus"])
    : "conflict_rejected";
  const fnosWorkerPub =
    confirmed &&
    typeof parsed?.fnos_worker_kex_public_key === "string" &&
    isValidWireGuardPublicKey(parsed.fnos_worker_kex_public_key)
      ? parsed.fnos_worker_kex_public_key
      : row.fnos_worker_kex_public_key ?? null;
  const workerRouteRegistered = confirmed && parsed?.worker_route_registered === true;

  db.prepare(
    `UPDATE stage2_oneclick_deliveries
     SET deploy_status = ?, deploy_reason = ?, unit_file_sha256 = ?, unit_content_sha256 = ?,
         deploy_key_id = ?,
         fnos_worker_kex_public_key = COALESCE(?, fnos_worker_kex_public_key),
         claim_issued_revision = CASE WHEN ? THEN deploy_revision ELSE claim_issued_revision END,
         deployed_at = COALESCE(?, deployed_at), updated_at = ?
     WHERE account_id = ?`,
  ).run(
    finalStatus,
    reason,
    unitFileSha256,
    unitContentSha256,
    runtime.signingKeyId,
    fnosWorkerPub,
    confirmed ? 1 : 0,
    confirmed ? nowIso : null,
    nowIso,
    accountId,
  );

  return {
    status: finalStatus,
    reason,
    unitFileSha256,
    unitContentSha256,
    fnosWorkerKexPublicKey: fnosWorkerPub,
    workerRouteRegistered,
  };
}

export async function initializeStage2OneClickDelivery(params: {
  readonly db: DatabaseConnection;
  readonly runtime?: Stage2LocalDeployRuntimeConfig | null;
  readonly accountId: number;
  readonly requestId: string;
  readonly payloadSha256: string;
  readonly inventoryDeviceId?: string | null;
  readonly feishuAppIdSha256?: string | null;
  readonly now: Date;
  readonly actorAdminId: number;
}): Promise<{
  readonly summary: Stage2OrderDeliverySummary;
  readonly oneTimeClaimCode: string | null;
  readonly oneTimeClaimCommand: string | null;
}> {
  const { db, runtime, accountId, requestId, payloadSha256, now, actorAdminId } = params;
  const nowIso = now.toISOString();
  const delivery = readRouterDelivery(db, accountId)?.state;
  if (!delivery) {
    throw new TrafficControlDomainError(409, "router_delivery_not_found");
  }
  const clientId = `xr30-c${accountId}`;
  if (!SAFE_CID_RE.test(clientId) || clientId === "xr30-fsx") {
    throw new TrafficControlDomainError(409, "invalid_derived_client_id");
  }

  const invDevId = params.inventoryDeviceId?.trim() || null;
  const appSha = params.feishuAppIdSha256?.trim().toLowerCase() || null;

  let generatedClaim: GeneratedGroupClaimCode | null = null;
  let assignedBotName: string | null = null;
  let assignedDevCommit: string | null = null;

  db.transaction(() => {
    let devWorkerKexPub: string | null = null;
    if (invDevId) {
      const dev = db
        .prepare("SELECT * FROM xr30_device_inventory WHERE device_id = ? LIMIT 1")
        .all(invDevId)[0] as
        | {
            readonly device_id: string;
            readonly device_commitment: string;
            readonly device_worker_kex_public_key: string;
            readonly status: string;
            readonly assigned_account_id: number | null;
          }
        | undefined;
      if (!dev) throw new TrafficControlDomainError(404, "xr30_inventory_device_not_found");
      if (dev.status !== "available" || (dev.assigned_account_id !== null && dev.assigned_account_id !== accountId)) {
        throw new TrafficControlDomainError(409, "xr30_inventory_device_already_assigned");
      }
      db.prepare(
        "UPDATE xr30_device_inventory SET status = 'assigned', assigned_account_id = ?, updated_at = ? WHERE device_id = ?",
      ).run(accountId, nowIso, invDevId);
      assignedDevCommit = dev.device_commitment;
      devWorkerKexPub = dev.device_worker_kex_public_key;
    }

    if (appSha) {
      const app = db
        .prepare("SELECT * FROM feishu_app_pool WHERE app_id_sha256 = ? LIMIT 1")
        .all(appSha)[0] as
        | {
            readonly app_id_sha256: string;
            readonly bot_name: string;
            readonly status: string;
            readonly assigned_account_id: number | null;
          }
        | undefined;
      if (!app) throw new TrafficControlDomainError(404, "feishu_app_not_found");
      if (app.status !== "available" || (app.assigned_account_id !== null && app.assigned_account_id !== accountId)) {
        throw new TrafficControlDomainError(409, "feishu_app_already_assigned");
      }
      db.prepare(
        "UPDATE feishu_app_pool SET status = 'assigned', assigned_account_id = ?, updated_at = ? WHERE app_id_sha256 = ?",
      ).run(accountId, nowIso, appSha);
      assignedBotName = app.bot_name;
      generatedClaim = generateGroupClaimCode();
    }

    const menuPort = allocateNextTenantMenuPort(db);
    const workerSocketDir = runtime?.workerSocketDir ?? "/tmp/xr30-workers";
    const workerSocketPath = join(workerSocketDir, `${clientId}.sock`);
    const claimExpiresAt = generatedClaim
      ? new Date(now.getTime() + STAGE2_DEFAULT_CLAIM_TTL_SEC * 1000).toISOString()
      : null;

    db.prepare(
      `INSERT INTO stage2_oneclick_deliveries (
         account_id, request_id, request_payload_sha256, client_id, delivery_id, generation,
         deploy_revision, isolated_menu_port, worker_socket_path,
         inventory_device_id, device_worker_kex_public_key, feishu_app_id_sha256,
         claim_status, claim_code_sha256, claim_expires_at, claim_max_attempts, claim_issued_revision,
         group_menu_status, group_menu_item_ids_json, deploy_status, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', '[]', ?, ?, ?)`,
    ).run(
      accountId,
      requestId,
      payloadSha256,
      clientId,
      delivery.deliveryId,
      delivery.generation,
      appSha ? 1 : 0,
      menuPort,
      workerSocketPath,
      invDevId,
      devWorkerKexPub,
      appSha,
      appSha ? "awaiting_group_claim" : "pending_feishu_app",
      generatedClaim ? (generatedClaim as GeneratedGroupClaimCode).claimCodeSha256 : null,
      claimExpiresAt,
      STAGE2_DEFAULT_CLAIM_MAX_ATTEMPTS,
      0,
      appSha ? "pending" : "pending_feishu_app",
      nowIso,
      nowIso,
    );
  }).immediate();

  if (assignedDevCommit !== null && delivery.phase === "staged") {
    assignRouterDevice(db, accountId, assignedDevCommit, now, actorAdminId, {
      deviceId: invDevId,
      ttlMs: 30 * 24 * 60 * 60 * 1000,
    });
  }

  if (appSha && runtime) {
    await deliverSignedUnitToLocalFnosReceiver(db, runtime, accountId, now);
  } else if (appSha && !runtime) {
    db.prepare(
      `UPDATE stage2_oneclick_deliveries
       SET deploy_status = 'pending_transport_unreachable',
           deploy_reason = 'deploy_runtime_not_configured',
           updated_at = ?
       WHERE account_id = ?`,
    ).run(nowIso, accountId);
  }

  const summary = readStage2OrderDeliverySummary(db, accountId)!;
  const gc = generatedClaim as GeneratedGroupClaimCode | null;
  return {
    summary,
    ...visibleOneTimeClaimOutputs(summary, gc, assignedBotName),
  };
}

export async function bindResourcesToExistingStage2Order(params: {
  readonly db: DatabaseConnection;
  readonly runtime?: Stage2LocalDeployRuntimeConfig | null;
  readonly accountId: number;
  readonly inventoryDeviceId?: string | null;
  readonly feishuAppIdSha256?: string | null;
  readonly now: Date;
  readonly actorAdminId: number;
}): Promise<{
  readonly summary: Stage2OrderDeliverySummary;
  readonly oneTimeClaimCode: string | null;
  readonly oneTimeClaimCommand: string | null;
}> {
  const { db, runtime, accountId, now, actorAdminId } = params;
  const nowIso = now.toISOString();
  const existing = db
    .prepare("SELECT * FROM stage2_oneclick_deliveries WHERE account_id = ? LIMIT 1")
    .all(accountId)[0] as Stage2Row | undefined;
  if (!existing) {
    throw new TrafficControlDomainError(404, "stage2_delivery_not_found");
  }
  const delivery = readRouterDelivery(db, accountId)?.state;
  if (!delivery) {
    throw new TrafficControlDomainError(404, "router_delivery_not_found");
  }

  const invDevId = params.inventoryDeviceId?.trim() || null;
  const appSha = params.feishuAppIdSha256?.trim().toLowerCase() || null;
  if (!invDevId && !appSha) {
    throw new TrafficControlDomainError(400, "no_resources_selected");
  }

  let assignedDevCommit: string | null = null;
  let generatedClaim: GeneratedGroupClaimCode | null = null;
  let assignedBotName: string | null = null;
  let shouldDeliverToFnos = false;

  db.transaction(() => {
    let nextDevId = existing.inventory_device_id;
    let nextDevKex = existing.device_worker_kex_public_key;
    let nextAppSha = existing.feishu_app_id_sha256;
    let nextClaimStatus = existing.claim_status;
    let nextClaimSha = existing.claim_code_sha256;
    let nextClaimExp = existing.claim_expires_at;
    let nextClaimRev = existing.claim_issued_revision;
    let nextDeployRev = existing.deploy_revision;

    if (invDevId && invDevId !== existing.inventory_device_id) {
      if (existing.inventory_device_id !== null) {
        throw new TrafficControlDomainError(409, "order_device_already_assigned");
      }
      const dev = db
        .prepare("SELECT * FROM xr30_device_inventory WHERE device_id = ? LIMIT 1")
        .all(invDevId)[0] as
        | {
            readonly device_id: string;
            readonly device_commitment: string;
            readonly device_worker_kex_public_key: string;
            readonly status: string;
            readonly assigned_account_id: number | null;
          }
        | undefined;
      if (!dev) throw new TrafficControlDomainError(404, "xr30_inventory_device_not_found");
      if (dev.status !== "available" || dev.assigned_account_id !== null) {
        throw new TrafficControlDomainError(409, "xr30_inventory_device_already_assigned");
      }
      db.prepare(
        "UPDATE xr30_device_inventory SET status = 'assigned', assigned_account_id = ?, updated_at = ? WHERE device_id = ?",
      ).run(accountId, nowIso, invDevId);
      nextDevId = invDevId;
      nextDevKex = dev.device_worker_kex_public_key;
      assignedDevCommit = dev.device_commitment;
      if (nextAppSha) {
        nextDeployRev = Math.max(nextDeployRev + 1, 1);
        shouldDeliverToFnos = true;
      }
    }

    if (appSha && appSha !== existing.feishu_app_id_sha256) {
      if (existing.feishu_app_id_sha256 !== null || existing.claim_status === "active_bound") {
        throw new TrafficControlDomainError(409, "order_feishu_app_already_assigned");
      }
      const app = db
        .prepare("SELECT * FROM feishu_app_pool WHERE app_id_sha256 = ? LIMIT 1")
        .all(appSha)[0] as
        | {
            readonly app_id_sha256: string;
            readonly bot_name: string;
            readonly status: string;
            readonly assigned_account_id: number | null;
          }
        | undefined;
      if (!app) throw new TrafficControlDomainError(404, "feishu_app_not_found");
      if (app.status !== "available" || app.assigned_account_id !== null) {
        throw new TrafficControlDomainError(409, "feishu_app_already_assigned");
      }
      db.prepare(
        "UPDATE feishu_app_pool SET status = 'assigned', assigned_account_id = ?, updated_at = ? WHERE app_id_sha256 = ?",
      ).run(accountId, nowIso, appSha);
      nextAppSha = appSha;
      assignedBotName = app.bot_name;
      generatedClaim = generateGroupClaimCode();
      nextClaimStatus = "awaiting_group_claim";
      nextClaimSha = generatedClaim.claimCodeSha256;
      nextClaimExp = new Date(now.getTime() + STAGE2_DEFAULT_CLAIM_TTL_SEC * 1000).toISOString();
      nextDeployRev = Math.max(nextDeployRev + 1, 1);
      shouldDeliverToFnos = true;
    }

    db.prepare(
      `UPDATE stage2_oneclick_deliveries
       SET inventory_device_id = ?, device_worker_kex_public_key = ?, feishu_app_id_sha256 = ?,
           claim_status = ?, claim_code_sha256 = ?, claim_expires_at = ?,
           claim_issued_revision = ?, deploy_revision = ?,
           deploy_status = CASE WHEN ? THEN 'pending' ELSE deploy_status END,
           deploy_reason = CASE WHEN ? THEN NULL ELSE deploy_reason END,
           updated_at = ?
       WHERE account_id = ?`,
    ).run(
      nextDevId,
      nextDevKex,
      nextAppSha,
      nextClaimStatus,
      nextClaimSha,
      nextClaimExp,
      nextClaimRev,
      nextDeployRev,
      shouldDeliverToFnos ? 1 : 0,
      shouldDeliverToFnos ? 1 : 0,
      nowIso,
      accountId,
    );
  }).immediate();

  if (assignedDevCommit !== null && delivery.phase === "staged") {
    assignRouterDevice(db, accountId, assignedDevCommit, now, actorAdminId, {
      deviceId: invDevId,
      ttlMs: 30 * 24 * 60 * 60 * 1000,
    });
  }
  if (shouldDeliverToFnos && runtime) {
    await deliverSignedUnitToLocalFnosReceiver(db, runtime, accountId, now);
  } else if (shouldDeliverToFnos && !runtime) {
    db.prepare(
      `UPDATE stage2_oneclick_deliveries
       SET deploy_status = 'pending_transport_unreachable',
           deploy_reason = 'deploy_runtime_not_configured',
           updated_at = ?
       WHERE account_id = ?`,
    ).run(nowIso, accountId);
  }
  const summary = readStage2OrderDeliverySummary(db, accountId)!;
  const gc = generatedClaim as GeneratedGroupClaimCode | null;
  return {
    summary,
    ...visibleOneTimeClaimOutputs(summary, gc, assignedBotName),
  };
}

export async function reissueStage2GroupClaimCode(params: {
  readonly db: DatabaseConnection;
  readonly runtime?: Stage2LocalDeployRuntimeConfig | null;
  readonly accountId: number;
  readonly now: Date;
}): Promise<{
  readonly summary: Stage2OrderDeliverySummary;
  readonly oneTimeClaimCode: string | null;
  readonly oneTimeClaimCommand: string | null;
}> {
  const { db, runtime, accountId, now } = params;
  const nowIso = now.toISOString();
  const existing = db
    .prepare("SELECT * FROM stage2_oneclick_deliveries WHERE account_id = ? LIMIT 1")
    .all(accountId)[0] as Stage2Row | undefined;
  if (!existing) throw new TrafficControlDomainError(404, "stage2_delivery_not_found");
  if (existing.claim_status === "active_bound") {
    throw new TrafficControlDomainError(409, "group_already_active_bound");
  }
  if (!existing.feishu_app_id_sha256) {
    throw new TrafficControlDomainError(409, "feishu_app_not_assigned");
  }
  const appRow = db
    .prepare("SELECT bot_name FROM feishu_app_pool WHERE app_id_sha256 = ? LIMIT 1")
    .all(existing.feishu_app_id_sha256)[0] as { readonly bot_name: string } | undefined;
  if (!appRow) throw new TrafficControlDomainError(404, "feishu_app_not_found");

  const nextClaim = generateGroupClaimCode();
  const nextRev = existing.deploy_revision + 1;
  const nextExp = new Date(now.getTime() + STAGE2_DEFAULT_CLAIM_TTL_SEC * 1000).toISOString();

  db.prepare(
    `UPDATE stage2_oneclick_deliveries
     SET deploy_revision = ?, claim_code_sha256 = ?, claim_expires_at = ?,
         claim_status = 'awaiting_group_claim',
         deploy_status = ?, deploy_reason = ?, updated_at = ?
     WHERE account_id = ? AND claim_status != 'active_bound'`,
  ).run(
    nextRev,
    nextClaim.claimCodeSha256,
    nextExp,
    runtime ? "pending" : "pending_transport_unreachable",
    runtime ? null : "deploy_runtime_not_configured",
    nowIso,
    accountId,
  );

  if (runtime) {
    await deliverSignedUnitToLocalFnosReceiver(db, runtime, accountId, now);
  }
  const summary = readStage2OrderDeliverySummary(db, accountId)!;
  return {
    summary,
    ...visibleOneTimeClaimOutputs(summary, nextClaim, appRow.bot_name),
  };
}

export function ingestSignedGroupClaimReceipt(params: {
  readonly db: DatabaseConnection;
  readonly runtime: Stage2LocalDeployRuntimeConfig;
  readonly rawBody: unknown;
  readonly now: Date;
}): Stage2OrderDeliverySummary {
  const { db, runtime, rawBody, now } = params;
  if (!rawBody || typeof rawBody !== "object" || Array.isArray(rawBody)) {
    throw new TrafficControlDomainError(400, "invalid_claim_receipt");
  }
  const body = rawBody as Record<string, unknown>;
  if (body.schema_version !== 1 || body.kind !== "xr30_fnos_group_claim_receipt_v1") {
    throw new TrafficControlDomainError(400, "invalid_claim_receipt_kind");
  }
  const keyId = typeof body.key_id === "string" ? body.key_id.trim() : "";
  const envName = typeof body.env === "string" ? body.env.trim() : "";
  const receiverId = typeof body.receiver_id === "string" ? body.receiver_id.trim() : "";
  const accountId = body.account_id;
  const deliveryId = typeof body.delivery_id === "string" ? body.delivery_id.trim().toLowerCase() : "";
  const generation = body.generation;
  const revision = body.revision;
  const clientId = typeof body.client_id === "string" ? body.client_id.trim().toLowerCase() : "";
  const appIdSha256 = typeof body.app_id_sha256 === "string" ? body.app_id_sha256.trim().toLowerCase() : "";
  const chatIdSha256 = typeof body.chat_id_sha256 === "string" ? body.chat_id_sha256.trim().toLowerCase() : "";
  const claimedBySha =
    typeof body.claimed_by_open_id_sha256 === "string" ? body.claimed_by_open_id_sha256.trim().toLowerCase() : "";
  const claimedAtCst = typeof body.claimed_at_cst === "string" ? body.claimed_at_cst.trim() : "";
  const groupMenuStatus = body.group_menu_status;
  const sigB64 = typeof body.signature_b64 === "string" ? body.signature_b64.trim() : "";
  const rawMenuIds = Array.isArray(body.group_menu_item_ids) ? body.group_menu_item_ids : [];
  if (
    !keyId ||
    envName !== runtime.env ||
    receiverId !== runtime.receiverId ||
    typeof accountId !== "number" ||
    !Number.isSafeInteger(accountId) ||
    accountId < 1 ||
    !UUID_RE.test(deliveryId) ||
    typeof generation !== "number" ||
    !Number.isSafeInteger(generation) ||
    generation < 1 ||
    typeof revision !== "number" ||
    !Number.isSafeInteger(revision) ||
    revision < 1 ||
    !SAFE_CID_RE.test(clientId) ||
    !HEX_64_RE.test(appIdSha256) ||
    !HEX_64_RE.test(chatIdSha256) ||
    !HEX_64_RE.test(claimedBySha) ||
    claimedAtCst.length === 0 ||
    (groupMenuStatus !== "synced" && groupMenuStatus !== "pending_retry") ||
    !sigB64 ||
    !rawMenuIds.every((x) => typeof x === "string")
  ) {
    throw new TrafficControlDomainError(400, "invalid_claim_receipt_fields");
  }

  const keyRec = runtime.trustedReceiptKeys[keyId];
  if (!keyRec || keyRec.status !== "active") {
    throw new TrafficControlDomainError(403, "untrusted_or_revoked_receipt_key");
  }
  const menuIds = (rawMenuIds as string[]).map((x) => x.trim()).filter((x) => x.length > 0).sort();
  const sigValid = verifyGroupClaimReceiptSignature(keyRec.publicKeyPem, {
    key_id: keyId,
    env: envName,
    receiver_id: receiverId,
    account_id: accountId,
    delivery_id: deliveryId,
    generation,
    revision,
    client_id: clientId,
    app_id_sha256: appIdSha256,
    chat_id_sha256: chatIdSha256,
    claimed_by_open_id_sha256: claimedBySha,
    claimed_at_cst: claimedAtCst,
    group_menu_status: groupMenuStatus,
    group_menu_item_ids: menuIds,
    signature_b64: sigB64,
  });
  if (!sigValid) {
    throw new TrafficControlDomainError(403, "claim_receipt_signature_invalid");
  }

  const nowIso = now.toISOString();
  db.transaction(() => {
    const existing = db
      .prepare("SELECT * FROM stage2_oneclick_deliveries WHERE account_id = ? LIMIT 1")
      .all(accountId)[0] as Stage2Row | undefined;
    if (
      !existing ||
      existing.delivery_id.toLowerCase() !== deliveryId ||
      existing.generation !== generation ||
      existing.client_id !== clientId ||
      existing.feishu_app_id_sha256?.toLowerCase() !== appIdSha256
    ) {
      throw new TrafficControlDomainError(409, "claim_receipt_order_mismatch");
    }
    if (revision < 1 || revision > existing.deploy_revision) {
      throw new TrafficControlDomainError(409, "claim_receipt_revision_mismatch");
    }
    if (existing.claim_status === "awaiting_group_claim") {
      if (
        isStage2DeployConfirmed(existing.deploy_status) ||
        existing.deploy_status === "conflict_rejected"
      ) {
        if (existing.claim_issued_revision < 1 || revision !== existing.claim_issued_revision) {
          throw new TrafficControlDomainError(409, "claim_receipt_revision_mismatch");
        }
      } else if (revision !== existing.claim_issued_revision && revision !== existing.deploy_revision) {
        throw new TrafficControlDomainError(409, "claim_receipt_revision_mismatch");
      }
    }
    if (existing.chat_id_sha256 && existing.chat_id_sha256 !== chatIdSha256) {
      throw new TrafficControlDomainError(409, "order_already_bound_to_different_group");
    }
    const conflictChat = db
      .prepare("SELECT account_id FROM stage2_oneclick_deliveries WHERE chat_id_sha256 = ? AND account_id != ? LIMIT 1")
      .all(chatIdSha256, accountId);
    if (conflictChat.length > 0) {
      throw new TrafficControlDomainError(409, "group_already_bound_to_other_order");
    }
    db.prepare(
      `UPDATE stage2_oneclick_deliveries
       SET claim_status = 'active_bound',
           claim_code_sha256 = NULL,
           claim_issued_revision = CASE WHEN ? > claim_issued_revision THEN ? ELSE claim_issued_revision END,
           chat_id_sha256 = ?,
           claimed_by_open_id_sha256 = ?,
           claimed_at_cst = ?,
           group_menu_status = ?,
           group_menu_item_ids_json = ?,
           receipt_synced_at = ?,
           updated_at = ?
       WHERE account_id = ?`,
    ).run(
      revision,
      revision,
      chatIdSha256,
      claimedBySha,
      claimedAtCst,
      groupMenuStatus,
      JSON.stringify(menuIds),
      nowIso,
      nowIso,
      accountId,
    );
    recordTrafficEvent(db, {
      eventType: "stage2_group_claim_receipt_verified",
      accountId,
      actorAdminId: null,
      summary: `${clientId} active_bound menu=${groupMenuStatus}`,
      details: {
        clientId,
        deliveryId,
        generation,
        revision,
        chatIdSha256,
        groupMenuStatus,
        groupMenuItemCount: menuIds.length,
        activated: false,
      },
      createdAt: nowIso,
    });
  }).immediate();

  return readStage2OrderDeliverySummary(db, accountId)!;
}

export async function retryStage2PostClaimSync(params: {
  readonly db: DatabaseConnection;
  readonly runtime: Stage2LocalDeployRuntimeConfig;
  readonly accountId: number;
  readonly now: Date;
}): Promise<{
  readonly summary: Stage2OrderDeliverySummary;
  readonly retryResult: Record<string, unknown>;
}> {
  const { db, runtime, accountId, now } = params;
  const row = db
    .prepare("SELECT * FROM stage2_oneclick_deliveries WHERE account_id = ? LIMIT 1")
    .all(accountId)[0] as Stage2Row | undefined;
  if (!row) throw new TrafficControlDomainError(404, "stage2_delivery_not_found");
  if (row.claim_status === "pending_feishu_app") {
    return {
      summary: readStage2OrderDeliverySummary(db, accountId)!,
      retryResult: { ok: true, status: "pending_feishu_app" },
    };
  }
  let stdout = "";
  if (runtime.remoteFnosSsh?.retryClaimSyncCommand) {
    const reqJson = JSON.stringify({
      schema_version: 1,
      kind: "xr30_fnos_retry_claim_sync_req_v1",
      client_id: row.client_id,
      account_id: accountId,
      delivery_id: row.delivery_id,
      generation: row.generation,
    });
    try {
      const sshRes = await runHardenedPinnedSshForcedCommand({
        sshBin: runtime.remoteFnosSsh.sshBin,
        sshUser: runtime.remoteFnosSsh.sshUser,
        sshHost: runtime.remoteFnosSsh.sshHost,
        sshPort: runtime.remoteFnosSsh.sshPort,
        identityFilePath: runtime.remoteFnosSsh.identityFilePath,
        knownHostsFilePath: runtime.remoteFnosSsh.knownHostsFilePath,
        forcedCommandLiteral: runtime.remoteFnosSsh.retryClaimSyncCommand,
        stdinJson: reqJson,
        timeoutMs: runtime.remoteFnosSsh.timeoutMs ?? 20_000,
        testExecutor: runtime.remoteFnosSsh.testExecutor,
      });
      stdout = sshRes.stdout.trim().split(/\r?\n/).pop() ?? "";
    } catch {
      stdout = "";
    }
  } else {
    const tenantHome = join(runtime.tenantsRoot, row.client_id);
    if (!existsSync(join(tenantHome, "config", "guardian_config.json"))) {
      if (row.claim_status === "awaiting_group_claim") {
        return {
          summary: readStage2OrderDeliverySummary(db, accountId)!,
          retryResult: { ok: true, status: "tenant_workspace_not_installed" },
        };
      }
      throw new TrafficControlDomainError(409, "tenant_workspace_not_installed");
    }
    const argv = [
      "-I",
      "-B",
      runtime.botScriptPath,
      "--retry-claim-sync",
      row.client_id,
      ...(runtime.syntheticLoopbackFeishu && runtime.feishuApiBase
        ? ["--synthetic-loopback-api", runtime.feishuApiBase]
        : []),
    ];
    try {
      const res = await execFileAsync(runtime.pythonBin, argv, {
        timeout: 20_000,
        maxBuffer: 512 * 1024,
        env: {
          PATH: "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
          LANG: "C.UTF-8",
          LIVE_GUARDIAN_HOME: tenantHome,
          LIVE_GUARDIAN_TENANTS_ROOT: runtime.tenantsRoot,
          LIVE_GUARDIAN_TENANT_CREDS_DIR: join(runtime.credsRoot, row.client_id),
          LIVE_GUARDIAN_CREDS_ROOT: runtime.credsRoot,
          ...(runtime.legacyRoot ? { LIVE_GUARDIAN_LEGACY_ROOT: runtime.legacyRoot } : {}),
          ...(runtime.claimRegistryDbPath ? { LIVE_GUARDIAN_CLAIM_REGISTRY_DB: runtime.claimRegistryDbPath } : {}),
          ...(runtime.receiptSigningKeyFile ? { LIVE_GUARDIAN_RECEIPT_SIGNING_KEY_FILE: runtime.receiptSigningKeyFile } : {}),
          ...(runtime.receiptSigningKeyId ? { LIVE_GUARDIAN_RECEIPT_KEY_ID: runtime.receiptSigningKeyId } : {}),
          LIVE_GUARDIAN_DEPLOY_ENV: runtime.env,
          LIVE_GUARDIAN_RECEIVER_ID: runtime.receiverId,
          ...(runtime.authCallbackUrl ? { LIVE_GUARDIAN_AUTH_CALLBACK_URL: runtime.authCallbackUrl } : {}),
          ...(runtime.feishuApiBase ? { LIVE_GUARDIAN_FEISHU_API_BASE: runtime.feishuApiBase } : {}),
        },
      });
      stdout = res.stdout;
    } catch (err) {
      const execErr = err as { stdout?: string };
      stdout = execErr.stdout ?? "";
    }
  }
  let parsed: Record<string, unknown> | null = null;
  try {
    const candidate = JSON.parse(stdout.trim());
    if (candidate && typeof candidate === "object" && !Array.isArray(candidate)) {
      parsed = candidate as Record<string, unknown>;
    }
  } catch {
    parsed = null;
  }
  if (!parsed) {
    throw new TrafficControlDomainError(409, "post_claim_retry_failed");
  }
  // When Auth still shows awaiting_group_claim and fnOS confirms the tenant is NOT bound yet,
  // keep awaiting_group_claim untouched (no error, no menu touch, no code reissue).
  if (parsed.ok !== true) {
    if (parsed.status === "not_active_bound" && row.claim_status === "awaiting_group_claim") {
      return {
        summary: readStage2OrderDeliverySummary(db, accountId)!,
        retryResult: parsed,
      };
    }
    throw new TrafficControlDomainError(409, String(parsed.status ?? "post_claim_retry_failed"));
  }
  // Verify and ingest the returned signed receipt directly so lost first callbacks recover cleanly!
  if (parsed.receipt && typeof parsed.receipt === "object") {
    ingestSignedGroupClaimReceipt({
      db,
      runtime,
      rawBody: parsed.receipt,
      now,
    });
  }
  return {
    summary: readStage2OrderDeliverySummary(db, accountId)!,
    retryResult: parsed,
  };
}

export function markStage2WorkerKexPopVerified(
  db: DatabaseConnection,
  accountId: number,
  verifiedWorkerKexPublicKey: string,
  nowIso: string,
): void {
  const row = db
    .prepare(
      "SELECT inventory_device_id, device_worker_kex_public_key FROM stage2_oneclick_deliveries WHERE account_id = ? LIMIT 1",
    )
    .all(accountId)[0] as
    | { readonly inventory_device_id: string | null; readonly device_worker_kex_public_key: string | null }
    | undefined;
  if (!row) return;
  if (row.device_worker_kex_public_key && row.device_worker_kex_public_key !== verifiedWorkerKexPublicKey) {
    throw new TrafficControlDomainError(409, "router_worker_kex_key_mismatch");
  }
  db.prepare(
    "UPDATE stage2_oneclick_deliveries SET device_worker_kex_public_key = ?, updated_at = ? WHERE account_id = ?",
  ).run(verifiedWorkerKexPublicKey, nowIso, accountId);
  if (row.inventory_device_id) {
    db.prepare(
      "UPDATE xr30_device_inventory SET worker_kex_pop_verified = 1, updated_at = ? WHERE device_id = ? AND assigned_account_id = ?",
    ).run(nowIso, row.inventory_device_id, accountId);
  }
}

function assertSafeAbsoluteSshPath(value: string, label: string): string {
  const trimmed = value.trim();
  if (
    !isAbsolute(trimmed) ||
    trimmed.includes("..") ||
    /[\s%\x00'"]/.test(trimmed) ||
    trimmed.startsWith("-")
  ) {
    throw new Error(`Invalid SSH path for ${label}`);
  }
  return trimmed;
}

function assertPrivate0600RegularFile(filePath: string, label: string): void {
  const owner = process.getuid?.();
  const st = lstatSync(filePath);
  if (
    !st.isFile() ||
    st.isSymbolicLink() ||
    st.nlink !== 1 ||
    (owner !== undefined && st.uid !== owner) ||
    (st.mode & 0o777) !== 0o600
  ) {
    throw new Error(`SSH key file ${label} must be regular 0600 same-UID non-symlink`);
  }
}

function readSealedStage2File(directory: string, filename: string, maxBytes: number): string {
  if (!isAbsolute(directory) || realpathSync(directory) !== directory) {
    throw new Error("Stage2 credential directory must be canonical absolute path");
  }
  const owner = process.getuid?.();
  const parent = lstatSync(directory);
  if (!parent.isDirectory() || (owner !== undefined && parent.uid !== owner) || (parent.mode & 0o777) !== 0o700) {
    throw new Error("Stage2 credential directory permissions invalid (must be 0700)");
  }
  if (!CRED_NAME_RE.test(filename)) {
    throw new Error(`Stage2 credential filename invalid: ${filename}`);
  }
  const fd = openSync(
    join(directory, filename),
    constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
  );
  try {
    const info = fstatSync(fd);
    if (
      !info.isFile() ||
      (owner !== undefined && info.uid !== owner) ||
      info.nlink !== 1 ||
      (info.mode & 0o777) !== 0o600 ||
      info.size < 1 ||
      info.size > maxBytes
    ) {
      throw new Error(`Stage2 credential file invalid: ${filename}`);
    }
    return readFileSync(fd, "utf8");
  } finally {
    closeSync(fd);
  }
}

export async function runHardenedPinnedSshForcedCommand(params: {
  readonly sshBin: string;
  readonly sshUser: string;
  readonly sshHost: string;
  readonly sshPort: number;
  readonly identityFilePath: string;
  readonly knownHostsFilePath: string;
  readonly forcedCommandLiteral: string;
  readonly stdinJson: string;
  readonly timeoutMs: number;
  readonly jump?: Stage3FourEndRemoteJumpSpec;
  readonly testExecutor?: Stage2RemoteSshExecutor;
}): Promise<Stage2RemoteSshExecResult> {
  const sshBin = params.sshBin.trim();
  if (!params.testExecutor && sshBin !== "/usr/bin/ssh") {
    throw new Error("Remote SSH transport requires /usr/bin/ssh");
  }
  if (!SAFE_SSH_USER_RE.test(params.sshUser)) {
    throw new Error("Remote SSH user invalid");
  }
  if (!SAFE_SSH_HOST_RE.test(params.sshHost) || params.sshHost.startsWith("-")) {
    throw new Error("Remote SSH host invalid");
  }
  if (!Number.isSafeInteger(params.sshPort) || params.sshPort < 1 || params.sshPort > 65535) {
    throw new Error("Remote SSH port invalid");
  }
  if (!isSafeForcedCommandLiteral(params.forcedCommandLiteral)) {
    throw new Error("Remote SSH forced command literal invalid");
  }
  const idPath = assertSafeAbsoluteSshPath(params.identityFilePath, "identityFilePath");
  const khPath = assertSafeAbsoluteSshPath(params.knownHostsFilePath, "knownHostsFilePath");
  if (!params.testExecutor) {
    assertPrivate0600RegularFile(idPath, "identityFilePath");
  }

  let proxyOptArgs: string[];
  if (params.jump) {
    const j = params.jump;
    if (!SAFE_SSH_USER_RE.test(j.sshUser) || !SAFE_SSH_HOST_RE.test(j.sshHost) || j.sshHost.startsWith("-")) {
      throw new Error("Remote SSH jump user or host invalid");
    }
    if (!Number.isSafeInteger(j.sshPort) || j.sshPort < 1 || j.sshPort > 65535) {
      throw new Error("Remote SSH jump port invalid");
    }
    const jId = assertSafeAbsoluteSshPath(j.identityFilePath, "jump.identityFilePath");
    const jKh = assertSafeAbsoluteSshPath(j.knownHostsFilePath, "jump.knownHostsFilePath");
    if (!params.testExecutor) {
      assertPrivate0600RegularFile(jId, "jump.identityFilePath");
    }
    const jumpCmd = [
      sshBin,
      "-F",
      "/dev/null",
      "-o",
      "BatchMode=yes",
      "-o",
      "PubkeyAuthentication=yes",
      "-o",
      "PreferredAuthentications=publickey",
      "-o",
      "PasswordAuthentication=no",
      "-o",
      "KbdInteractiveAuthentication=no",
      "-o",
      "StrictHostKeyChecking=yes",
      "-o",
      "UpdateHostKeys=no",
      "-o",
      "CheckHostIP=no",
      "-o",
      "GlobalKnownHostsFile=/dev/null",
      "-o",
      `UserKnownHostsFile=${jKh}`,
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
      "RequestTTY=no",
      "-o",
      "ConnectTimeout=8",
      "-i",
      jId,
      "-p",
      String(j.sshPort),
      "-W",
      "%h:%p",
      "--",
      `${j.sshUser}@${j.sshHost}`,
    ].join(" ");
    proxyOptArgs = ["-o", `ProxyCommand=${jumpCmd}`, "-o", "ProxyJump=none"];
  } else {
    proxyOptArgs = ["-o", "ProxyCommand=none", "-o", "ProxyJump=none"];
  }

  const argv: string[] = [
    "-F",
    "/dev/null",
    "-o",
    "BatchMode=yes",
    "-o",
    "PubkeyAuthentication=yes",
    "-o",
    "PreferredAuthentications=publickey",
    "-o",
    "PasswordAuthentication=no",
    "-o",
    "KbdInteractiveAuthentication=no",
    "-o",
    "HostbasedAuthentication=no",
    "-o",
    "GSSAPIAuthentication=no",
    "-o",
    "StrictHostKeyChecking=yes",
    "-o",
    "UpdateHostKeys=no",
    "-o",
    "CheckHostIP=no",
    "-o",
    "GlobalKnownHostsFile=/dev/null",
    "-o",
    `UserKnownHostsFile=${khPath}`,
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
    ...proxyOptArgs,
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
    idPath,
    "-p",
    String(params.sshPort),
    "--",
    `${params.sshUser}@${params.sshHost}`,
    params.forcedCommandLiteral,
  ];

  if (params.testExecutor) {
    return params.testExecutor({
      sshBin,
      argv,
      stdinJson: params.stdinJson,
      timeoutMs: params.timeoutMs,
    });
  }

  try {
    const child = execFileAsync(sshBin, argv, {
      timeout: params.timeoutMs,
      maxBuffer: 1024 * 1024,
      env: {
        PATH: "/usr/bin:/bin",
        LANG: "C.UTF-8",
      },
    });
    child.child.stdin?.end(params.stdinJson, "utf8");
    const res = await child;
    return { exitCode: 0, stdout: res.stdout, stderr: res.stderr };
  } catch (err) {
    const e = err as { code?: number; stdout?: string; stderr?: string };
    return {
      exitCode: typeof e.code === "number" ? e.code : 1,
      stdout: e.stdout ?? "",
      stderr: e.stderr ?? "",
    };
  }
}

/**
 * Loads non-production Stage 2/3/4 one-click delivery configuration strictly from a sealed
 * `0700` `CREDENTIALS_DIRECTORY` (`stage2_oneclick_delivery` `0600` JSON + `0600` Ed25519 key files).
 * Rejects offline/synthetic test shortcuts whenever `remoteFnosSsh` is active and requires
 * `requiredJumpAlias` for every non-Taiwan residential exit in `fourEndRemoteTransport`.
 */
export function loadTrustedStage2DeliveryConfig(
  credentialsDirectory: string | undefined,
): Stage2LocalDeployRuntimeConfig {
  if (!credentialsDirectory) {
    throw new Error("CREDENTIALS_DIRECTORY required when STAGE2_ONECLICK_DELIVERY_ENABLED=true");
  }
  const rawJson = readSealedStage2File(credentialsDirectory, "stage2_oneclick_delivery", 65_536);
  const parsed: unknown = JSON.parse(rawJson);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("stage2_oneclick_delivery must be a JSON object");
  }
  const cfg = parsed as Record<string, unknown>;
  const reqStr = (k: string): string => {
    const v = cfg[k];
    if (typeof v !== "string" || v.trim().length === 0) {
      throw new Error(`stage2_oneclick_delivery missing required string field: ${k}`);
    }
    return v.trim();
  };
  const optStr = (k: string): string | undefined => {
    const v = cfg[k];
    return typeof v === "string" && v.trim().length > 0 ? v.trim() : undefined;
  };

  const env = reqStr("env");
  const receiverId = reqStr("receiverId");
  const signingKeyId = reqStr("signingKeyId");
  const signingPrivateKeyRef = reqStr("signingPrivateKeyRef");
  const signingPrivateKeyPem = readSealedStage2File(credentialsDirectory, signingPrivateKeyRef, 16_384);
  createPrivateKey(signingPrivateKeyPem);

  const rawTrustedKeys = cfg.trustedReceiptKeys;
  if (!rawTrustedKeys || typeof rawTrustedKeys !== "object" || Array.isArray(rawTrustedKeys)) {
    throw new Error("stage2_oneclick_delivery.trustedReceiptKeys must be an object");
  }
  const trustedReceiptKeys: Record<string, { readonly publicKeyPem: string; readonly status: "active" | "revoked" }> = {};
  for (const [kid, val] of Object.entries(rawTrustedKeys as Record<string, unknown>)) {
    if (!SAFE_ID_RE.test(kid) || !val || typeof val !== "object" || Array.isArray(val)) {
      throw new Error(`stage2_oneclick_delivery invalid trustedReceiptKeys entry: ${kid}`);
    }
    const entry = val as Record<string, unknown>;
    const status = entry.status;
    if (status !== "active" && status !== "revoked") {
      throw new Error(`stage2_oneclick_delivery invalid receipt key status for ${kid}`);
    }
    const ref = typeof entry.publicKeyRef === "string" ? entry.publicKeyRef.trim() : "";
    if (!ref) {
      throw new Error(`stage2_oneclick_delivery missing publicKeyRef for ${kid}`);
    }
    const pem = readSealedStage2File(credentialsDirectory, ref, 16_384);
    createPublicKey(pem);
    trustedReceiptKeys[kid] = { publicKeyPem: pem, status };
  }
  if (Object.keys(trustedReceiptKeys).length === 0) {
    throw new Error("stage2_oneclick_delivery requires at least one trustedReceiptKeys entry");
  }

  let remoteFnosSsh: Stage2RemoteFnosSshConfig | undefined;
  if (cfg.remoteFnosSsh !== undefined && cfg.remoteFnosSsh !== null) {
    if (typeof cfg.remoteFnosSsh !== "object" || Array.isArray(cfg.remoteFnosSsh)) {
      throw new Error("stage2_oneclick_delivery.remoteFnosSsh must be an object");
    }
    const r = cfg.remoteFnosSsh as Record<string, unknown>;
    const sshBin = typeof r.sshBin === "string" ? r.sshBin.trim() : "/usr/bin/ssh";
    const sshUser = typeof r.sshUser === "string" ? r.sshUser.trim() : "";
    const sshHost = typeof r.sshHost === "string" ? r.sshHost.trim() : "";
    const sshPort = typeof r.sshPort === "number" ? r.sshPort : 22;
    const identityFilePath = typeof r.identityFilePath === "string" ? r.identityFilePath.trim() : "";
    const knownHostsFilePath = typeof r.knownHostsFilePath === "string" ? r.knownHostsFilePath.trim() : "";
    const receiveDeployUnitCommand =
      typeof r.receiveDeployUnitCommand === "string" ? r.receiveDeployUnitCommand.trim() : "";
    const retryClaimSyncCommand =
      typeof r.retryClaimSyncCommand === "string" && r.retryClaimSyncCommand.trim()
        ? r.retryClaimSyncCommand.trim()
        : undefined;
    const fiveEndStatusCommand =
      typeof r.fiveEndStatusCommand === "string" && r.fiveEndStatusCommand.trim()
        ? r.fiveEndStatusCommand.trim()
        : undefined;
    const pushOuterConfigCommand =
      typeof r.pushOuterConfigCommand === "string" && r.pushOuterConfigCommand.trim()
        ? r.pushOuterConfigCommand.trim()
        : undefined;
    const stageFeishuPoolCredCommand =
      typeof r.stageFeishuPoolCredCommand === "string" && r.stageFeishuPoolCredCommand.trim()
        ? r.stageFeishuPoolCredCommand.trim()
        : undefined;
    const syncTenantXr30IpCommand =
      typeof r.syncTenantXr30IpCommand === "string" && r.syncTenantXr30IpCommand.trim()
        ? r.syncTenantXr30IpCommand.trim()
        : undefined;
    const retireTenantCommand =
      typeof r.retireTenantCommand === "string" && r.retireTenantCommand.trim()
        ? r.retireTenantCommand.trim()
        : undefined;
    if (
      sshBin !== "/usr/bin/ssh" ||
      !SAFE_SSH_USER_RE.test(sshUser) ||
      !SAFE_SSH_HOST_RE.test(sshHost) ||
      !Number.isSafeInteger(sshPort) ||
      sshPort < 1 ||
      sshPort > 65535 ||
      !isSafeForcedCommandLiteral(receiveDeployUnitCommand) ||
      (retryClaimSyncCommand !== undefined && !isSafeForcedCommandLiteral(retryClaimSyncCommand)) ||
      (fiveEndStatusCommand !== undefined && !isSafeForcedCommandLiteral(fiveEndStatusCommand)) ||
      (pushOuterConfigCommand !== undefined && !isSafeForcedCommandLiteral(pushOuterConfigCommand)) ||
      (stageFeishuPoolCredCommand !== undefined && !isSafeForcedCommandLiteral(stageFeishuPoolCredCommand)) ||
      (syncTenantXr30IpCommand !== undefined && !isSafeForcedCommandLiteral(syncTenantXr30IpCommand)) ||
      (retireTenantCommand !== undefined && !isSafeForcedCommandLiteral(retireTenantCommand))
    ) {
      throw new Error("stage2_oneclick_delivery.remoteFnosSsh parameters invalid");
    }
    assertSafeAbsoluteSshPath(identityFilePath, "remoteFnosSsh.identityFilePath");
    assertSafeAbsoluteSshPath(knownHostsFilePath, "remoteFnosSsh.knownHostsFilePath");
    if (cfg.allowOfflineLoopbackTest === true || cfg.syntheticLoopbackFeishu === true) {
      throw new Error("Offline/synthetic loopback flags are forbidden when remoteFnosSsh is configured");
    }
    remoteFnosSsh = {
      sshBin,
      sshUser,
      sshHost,
      sshPort,
      identityFilePath,
      knownHostsFilePath,
      receiveDeployUnitCommand,
      ...(retryClaimSyncCommand ? { retryClaimSyncCommand } : {}),
      ...(fiveEndStatusCommand ? { fiveEndStatusCommand } : {}),
      ...(pushOuterConfigCommand ? { pushOuterConfigCommand } : {}),
      ...(stageFeishuPoolCredCommand ? { stageFeishuPoolCredCommand } : {}),
      ...(syncTenantXr30IpCommand ? { syncTenantXr30IpCommand } : {}),
      ...(retireTenantCommand ? { retireTenantCommand } : {}),
      ...(typeof r.timeoutMs === "number" && Number.isSafeInteger(r.timeoutMs) && r.timeoutMs > 0
        ? { timeoutMs: r.timeoutMs }
        : {}),
    };
  }

  let fourEndRemoteTransport: Stage3FourEndRemoteTransportConfig | undefined;
  if (cfg.fourEndRemoteTransport !== undefined && cfg.fourEndRemoteTransport !== null) {
    if (typeof cfg.fourEndRemoteTransport !== "object" || Array.isArray(cfg.fourEndRemoteTransport)) {
      throw new Error("stage2_oneclick_delivery.fourEndRemoteTransport must be an object");
    }
    const f = cfg.fourEndRemoteTransport as Record<string, unknown>;
    const fnosOuterSshConfigPath =
      typeof f.fnosOuterSshConfigPath === "string" ? assertSafeAbsoluteSshPath(f.fnosOuterSshConfigPath, "fnosOuterSshConfigPath") : "";
    const fnosOuterKnownHostsPath =
      typeof f.fnosOuterKnownHostsPath === "string" ? assertSafeAbsoluteSshPath(f.fnosOuterKnownHostsPath, "fnosOuterKnownHostsPath") : "";
    if (!fnosOuterSshConfigPath || !fnosOuterKnownHostsPath) {
      throw new Error("fourEndRemoteTransport requires fnosOuterSshConfigPath and fnosOuterKnownHostsPath");
    }
    const rawJumps = f.jumpHosts;
    if (!rawJumps || typeof rawJumps !== "object" || Array.isArray(rawJumps)) {
      throw new Error("fourEndRemoteTransport.jumpHosts must be an object");
    }
    const jumpHosts: Record<string, Stage3FourEndRemoteJumpSpec> = {};
    for (const [alias, jRaw] of Object.entries(rawJumps as Record<string, unknown>)) {
      if (!SAFE_SSH_ALIAS_RE.test(alias) || !jRaw || typeof jRaw !== "object" || Array.isArray(jRaw)) {
        throw new Error(`fourEndRemoteTransport invalid jump host: ${alias}`);
      }
      const j = jRaw as Record<string, unknown>;
      const jUser = typeof j.sshUser === "string" ? j.sshUser.trim() : "";
      const jHost = typeof j.sshHost === "string" ? j.sshHost.trim() : "";
      const jPort = typeof j.sshPort === "number" ? j.sshPort : 22;
      const jHk = typeof j.expectedHostKeySha256 === "string" ? j.expectedHostKeySha256.trim().toLowerCase() : "";
      if (
        !SAFE_SSH_USER_RE.test(jUser) ||
        !SAFE_SSH_HOST_RE.test(jHost) ||
        !Number.isSafeInteger(jPort) ||
        jPort < 1 ||
        jPort > 65535 ||
        !HEX_64_RE.test(jHk) ||
        typeof j.identityFilePath !== "string" ||
        typeof j.knownHostsFilePath !== "string"
      ) {
        throw new Error(`fourEndRemoteTransport invalid jump spec for ${alias}`);
      }
      jumpHosts[alias] = {
        sshUser: jUser,
        sshHost: jHost,
        sshPort: jPort,
        identityFilePath: assertSafeAbsoluteSshPath(j.identityFilePath, `jump.${alias}.identityFilePath`),
        knownHostsFilePath: assertSafeAbsoluteSshPath(j.knownHostsFilePath, `jump.${alias}.knownHostsFilePath`),
        expectedHostKeySha256: jHk,
      };
    }

    const parseNodeSpecEntry = (nRaw: unknown, label: string, isExit: boolean): Stage3FourEndRemoteNodeSpec => {
      if (!nRaw || typeof nRaw !== "object" || Array.isArray(nRaw)) {
        throw new Error(`fourEndRemoteTransport missing node ${label}`);
      }
      const n = nRaw as Record<string, unknown>;
      const sshAlias = typeof n.sshAlias === "string" ? n.sshAlias.trim() : "";
      const sshUser = typeof n.sshUser === "string" ? n.sshUser.trim() : "";
      const sshHost = typeof n.sshHost === "string" ? n.sshHost.trim() : "";
      const sshPort = typeof n.sshPort === "number" ? n.sshPort : 22;
      const hk = typeof n.expectedHostKeySha256 === "string" ? n.expectedHostKeySha256.trim().toLowerCase() : "";
      const cmd = typeof n.registerTenantCommand === "string" ? n.registerTenantCommand.trim() : "";
      const remoteConfigDir =
        typeof n.remoteConfigDir === "string" ? assertSafeAbsoluteSshPath(n.remoteConfigDir, `${label}.remoteConfigDir`) : "";
      if (
        !SAFE_SSH_ALIAS_RE.test(sshAlias) ||
        !SAFE_SSH_USER_RE.test(sshUser) ||
        !SAFE_SSH_HOST_RE.test(sshHost) ||
        !Number.isSafeInteger(sshPort) ||
        sshPort < 1 ||
        sshPort > 65535 ||
        !HEX_64_RE.test(hk) ||
        !isSafeForcedCommandLiteral(cmd) ||
        !remoteConfigDir ||
        typeof n.identityFilePath !== "string" ||
        typeof n.knownHostsFilePath !== "string"
      ) {
        throw new Error(`fourEndRemoteTransport invalid node spec for ${label}`);
      }
      const region = typeof n.authoritativeRegion === "string" ? n.authoritativeRegion.trim().toUpperCase() : null;
      const requiredJumpAlias =
        typeof n.requiredJumpAlias === "string" && n.requiredJumpAlias.trim() ? n.requiredJumpAlias.trim() : undefined;
      if (isExit && region !== "TW") {
        if (!requiredJumpAlias || !jumpHosts[requiredJumpAlias]) {
          throw new Error(`Non-Taiwan exit ${label} requires a valid requiredJumpAlias in fourEndRemoteTransport.jumpHosts`);
        }
      }
      const expectedWgIf = typeof n.expectedWgIf === "string" && n.expectedWgIf.trim() ? n.expectedWgIf.trim() : undefined;
      if (expectedWgIf && !SAFE_WG_IF_RE.test(expectedWgIf)) {
        throw new Error(`Invalid expectedWgIf for ${label}`);
      }
      return {
        sshAlias,
        sshUser,
        sshHost,
        sshPort,
        expectedHostKeySha256: hk,
        identityFilePath: assertSafeAbsoluteSshPath(n.identityFilePath, `${label}.identityFilePath`),
        knownHostsFilePath: assertSafeAbsoluteSshPath(n.knownHostsFilePath, `${label}.knownHostsFilePath`),
        registerTenantCommand: cmd,
        remoteConfigDir,
        ...(typeof n.remoteDbPath === "string" && n.remoteDbPath.trim()
          ? { remoteDbPath: assertSafeAbsoluteSshPath(n.remoteDbPath, `${label}.remoteDbPath`) }
          : {}),
        ...(isExit ? { authoritativeRegion: region } : {}),
        ...(requiredJumpAlias ? { requiredJumpAlias } : {}),
        ...(expectedWgIf ? { expectedWgIf } : {}),
        ...(typeof n.remotePassiveStateBaseDir === "string" && n.remotePassiveStateBaseDir.trim()
          ? { remotePassiveStateBaseDir: assertSafeAbsoluteSshPath(n.remotePassiveStateBaseDir, `${label}.remotePassiveStateBaseDir`) }
          : {}),
        ...(typeof n.remoteExitRecBaseDir === "string" && n.remoteExitRecBaseDir.trim()
          ? { remoteExitRecBaseDir: assertSafeAbsoluteSshPath(n.remoteExitRecBaseDir, `${label}.remoteExitRecBaseDir`) }
          : {}),
      };
    };

    const rawNodes = f.nodes;
    if (!rawNodes || typeof rawNodes !== "object" || Array.isArray(rawNodes)) {
      throw new Error("fourEndRemoteTransport.nodes must define R1, R2, E1, E2");
    }
    const nodes = {} as Record<Stage3FourEndRole, Stage3FourEndRemoteNodeSpec>;
    for (const role of ["R1", "R2", "E1", "E2"] as const) {
      nodes[role] = parseNodeSpecEntry((rawNodes as Record<string, unknown>)[role], role, role === "E1" || role === "E2");
    }
    const parseNodeMap = (rawMap: unknown, prefix: string, isExit: boolean): Record<string, Stage3FourEndRemoteNodeSpec> | undefined => {
      if (rawMap === undefined || rawMap === null) return undefined;
      if (typeof rawMap !== "object" || Array.isArray(rawMap)) {
        throw new Error(`fourEndRemoteTransport.${prefix} must be an object`);
      }
      const out: Record<string, Stage3FourEndRemoteNodeSpec> = {};
      for (const [k, v] of Object.entries(rawMap as Record<string, unknown>)) {
        if (!/^[1-9][0-9]{0,9}$/.test(k.trim())) {
          throw new Error(`fourEndRemoteTransport.${prefix} key must be positive integer ID: ${k}`);
        }
        out[k.trim()] = parseNodeSpecEntry(v, `${prefix}.${k.trim()}`, isExit);
      }
      return out;
    };
    const relaysByNodeId = parseNodeMap(f.relaysByNodeId, "relaysByNodeId", false);
    const exitsByHostId = parseNodeMap(f.exitsByHostId, "exitsByHostId", true);
    const exitsByCarrierExitId = parseNodeMap(f.exitsByCarrierExitId, "exitsByCarrierExitId", true);

    fourEndRemoteTransport = {
      sshBin: typeof f.sshBin === "string" ? f.sshBin.trim() : "/usr/bin/ssh",
      ...(typeof f.timeoutMs === "number" && Number.isSafeInteger(f.timeoutMs) && f.timeoutMs > 0
        ? { timeoutMs: f.timeoutMs }
        : {}),
      fnosOuterSshConfigPath,
      fnosOuterKnownHostsPath,
      jumpHosts,
      nodes,
      ...(relaysByNodeId ? { relaysByNodeId } : {}),
      ...(exitsByHostId ? { exitsByHostId } : {}),
      ...(exitsByCarrierExitId ? { exitsByCarrierExitId } : {}),
    };
  }

  let isolatedNonProdTailscaleWorkerPort: number | undefined;
  if (cfg.isolatedNonProdTailscaleWorkerPort !== undefined && cfg.isolatedNonProdTailscaleWorkerPort !== null) {
    const rawIsoPort = cfg.isolatedNonProdTailscaleWorkerPort;
    if (
      typeof rawIsoPort !== "number" ||
      !Number.isSafeInteger(rawIsoPort) ||
      rawIsoPort < 1024 ||
      rawIsoPort > 65535 ||
      rawIsoPort === 18799 ||
      rawIsoPort === 28460 ||
      rawIsoPort === 28461 ||
      rawIsoPort === 28462
    ) {
      throw new Error("stage2_oneclick_delivery.isolatedNonProdTailscaleWorkerPort invalid");
    }
    if (env.toLowerCase() === "prod" || env.toLowerCase() === "production") {
      throw new Error("isolatedNonProdTailscaleWorkerPort is forbidden when env is prod");
    }
    isolatedNonProdTailscaleWorkerPort = rawIsoPort;
  }
  const workerFnosEndpoint = optStr("workerFnosEndpoint");
  if (workerFnosEndpoint) {
    const tsEp = /^http:\/\/100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}:(\d{4,5})$/.exec(workerFnosEndpoint);
    if (tsEp) {
      const epPort = Number(tsEp[1]!);
      if (epPort !== 28462 && epPort !== isolatedNonProdTailscaleWorkerPort) {
        throw new Error("workerFnosEndpoint non-28462 Tailscale port requires matching isolatedNonProdTailscaleWorkerPort");
      }
    }
  }

  const loaded: Stage2LocalDeployRuntimeConfig = {
    env,
    receiverId,
    signingKeyId,
    signingPrivateKeyPem,
    trustedReceiptKeys,
    pythonBin: optStr("pythonBin") ?? "/usr/bin/python3",
    onboardScriptPath: reqStr("onboardScriptPath"),
    botScriptPath: reqStr("botScriptPath"),
    dispatcherScriptPath: reqStr("dispatcherScriptPath"),
    tenantsRoot: reqStr("tenantsRoot"),
    credsRoot: reqStr("credsRoot"),
    stagingDir: reqStr("stagingDir"),
    routesFile: reqStr("routesFile"),
    trustKeysFile: reqStr("trustKeysFile"),
    deployLedgerFile: reqStr("deployLedgerFile"),
    ...(optStr("legacyRoot") ? { legacyRoot: optStr("legacyRoot") } : {}),
    workerSocketDir: reqStr("workerSocketDir"),
    publicMenuBaseUrl: reqStr("publicMenuBaseUrl"),
    ...(optStr("claimRegistryDbPath") ? { claimRegistryDbPath: optStr("claimRegistryDbPath") } : {}),
    ...(optStr("receiptSigningKeyFile") ? { receiptSigningKeyFile: optStr("receiptSigningKeyFile") } : {}),
    ...(optStr("receiptSigningKeyId") ? { receiptSigningKeyId: optStr("receiptSigningKeyId") } : {}),
    ...(optStr("authCallbackUrl") ? { authCallbackUrl: optStr("authCallbackUrl") } : {}),
    ...(optStr("feishuApiBase") ? { feishuApiBase: optStr("feishuApiBase") } : {}),
    ...(optStr("workerRoutesFile") ? { workerRoutesFile: optStr("workerRoutesFile") } : {}),
    ...(optStr("workerDispatcherScriptPath") ? { workerDispatcherScriptPath: optStr("workerDispatcherScriptPath") } : {}),
    ...(workerFnosEndpoint ? { workerFnosEndpoint } : {}),
    ...(isolatedNonProdTailscaleWorkerPort !== undefined ? { isolatedNonProdTailscaleWorkerPort } : {}),
    ...(optStr("allowedXr30Ip") ? { allowedXr30Ip: optStr("allowedXr30Ip") } : {}),
    ...(optStr("workerScriptsDir") ? { workerScriptsDir: optStr("workerScriptsDir") } : {}),
    ...(remoteFnosSsh ? { remoteFnosSsh } : {}),
    ...(fourEndRemoteTransport ? { fourEndRemoteTransport } : {}),
  };
  try {
    const st = lstatSync(join(credentialsDirectory, "stage2_oneclick_delivery"));
    stage2RuntimeHotReloadMap.set(loaded, {
      directory: credentialsDirectory,
      mtimeMs: st.mtimeMs,
      current: loaded,
    });
  } catch {
    // Non-fatal
  }
  return loaded;
}

interface Stage2RuntimeHotReloadState {
  readonly directory: string;
  mtimeMs: number;
  current: Stage2LocalDeployRuntimeConfig;
}

const stage2RuntimeHotReloadMap = new WeakMap<Stage2LocalDeployRuntimeConfig, Stage2RuntimeHotReloadState>();

export function resolveLiveStage2DeliveryRuntime(
  runtime: Stage2LocalDeployRuntimeConfig,
): Stage2LocalDeployRuntimeConfig {
  const tracked = stage2RuntimeHotReloadMap.get(runtime);
  if (!tracked) return runtime;
  try {
    const st = lstatSync(join(tracked.directory, "stage2_oneclick_delivery"));
    if (st.mtimeMs !== tracked.mtimeMs) {
      const reloaded = loadTrustedStage2DeliveryConfig(tracked.directory);
      tracked.mtimeMs = st.mtimeMs;
      tracked.current = reloaded;
      stage2RuntimeHotReloadMap.set(reloaded, tracked);
    }
  } catch {
    // Keep last validated runtime on transient atomic-rename race
  }
  return tracked.current;
}
