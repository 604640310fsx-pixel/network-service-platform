import { execFile } from "node:child_process";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import {
  chmodSync,
  closeSync,
  constants,
  existsSync,
  fchmodSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { promisify } from "node:util";
import type { DatabaseConnection } from "../db.js";
import { renderFiveRoleBlackBoxPackage } from "./router-blackbox-package.js";
import { createRouterActivationPlan, readBoundRouterPlan } from "./router-device-activation.js";
import {
  armRouterDeliveryAutoStageContinuation,
  queueRouterStagedDelivery,
  queueRouterStandardSupplementDelivery,
  resetTimedOutRouterTrialToClaimed,
} from "./router-onboarding.js";
import type { RouterOnboardingRuntime } from "./router-onboarding.js";
import { readRouterDelivery, ROUTER_DELIVERY_EVENT } from "./router-onboarding-state.js";
import {
  stageBoundRouterOrderFromMaster,
  type TrustedXr30RuntimeMasterProvider,
} from "./router-runtime-master.js";
import { byRouterAccount, routerBindingPlan } from "./router-slot-leases.js";
import { ROUTER_BLUEPRINT_REVISION } from "./router-topology.js";
import { revokeDeviceKeyPairingChallenge } from "./router-wg-key-pairing.js";
import type { Xr30SupplementWorkerConfigInput } from "./router-xr30-master-supplement.js";
import { stageXr30StandardSupplementForVerifiedOrder } from "./router-xr30-standard-sample.js";
import {
  deliverSignedUnitToLocalFnosReceiver,
  isStage2DeployConfirmed,
  readStage2OrderDeliverySummary,
  resolveLiveStage2DeliveryRuntime,
  retryStage2PostClaimSync,
  runHardenedPinnedSshForcedCommand,
  type Stage2LocalDeployRuntimeConfig,
  type Stage2OrderDeliverySummary,
  type Stage3ContinuationSummary,
  type Stage3FiveEndBlackboxSummary,
  type Stage3FiveEndRoleFreshness,
  type Stage3FourEndNodeRecord,
  type Stage3FourEndRegistrationSummary,
  type Stage3FourEndRemoteNodeSpec,
  type Stage3FourEndRemoteTransportConfig,
  type Stage3FourEndRole,
} from "./stage2-oneclick-delivery.js";
import { recordTrafficEvent, TrafficControlDomainError } from "./traffic-service.js";

const execFileAsync = promisify(execFile);
const FOUR_END_ROLES: readonly Stage3FourEndRole[] = ["R1", "R2", "E1", "E2"] as const;
const FIVE_END_ROLES = ["XR30", "R1", "R2", "E1", "E2"] as const;
const PASSIVE_FRESH_MAX_AGE_SEC = 180;

function sha256Hex(input: string | Buffer): string {
  return createHash("sha256").update(input).digest("hex");
}

function writeAtomic0600(targetPath: string, content: string): void {
  const dir = dirname(targetPath);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmpPath = join(dir, `.stage3.${randomBytes(8).toString("hex")}.tmp`);
  let created = false;
  try {
    const fd = openSync(tmpPath, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
    created = true;
    try {
      fchmodSync(fd, 0o600);
      const buf = Buffer.from(content, "utf8");
      let off = 0;
      while (off < buf.length) {
        off += writeSync(fd, buf, off, buf.length - off);
      }
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    renameSync(tmpPath, targetPath);
    created = false;
    chmodSync(targetPath, 0o600);
  } finally {
    if (created) {
      try {
        unlinkSync(tmpPath);
      } catch {}
    }
  }
}

function readRegular0600Utf8(filePath: string): string | null {
  try {
    const st = lstatSync(filePath);
    if (!st.isFile() || st.isSymbolicLink() || (st.mode & 0o077) !== 0) return null;
    const fd = openSync(filePath, constants.O_RDONLY | constants.O_NOFOLLOW);
    try {
      return readFileSync(fd, "utf8");
    } finally {
      closeSync(fd);
    }
  } catch {
    return null;
  }
}

function ensurePrivate0700Dir(dirPath: string): void {
  if (!isAbsolute(dirPath) || dirPath.includes("..")) {
    throw new TrafficControlDomainError(400, "stage3_invalid_local_path");
  }
  mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  const st = lstatSync(dirPath);
  if (!st.isDirectory() || st.isSymbolicLink()) {
    throw new TrafficControlDomainError(409, "stage3_untrusted_directory");
  }
  chmodSync(dirPath, 0o700);
}

export function computeStage3ContinuationScopeDigest(
  clientId: string,
  runtime?: Stage2LocalDeployRuntimeConfig | null,
): string {
  return sha256Hex(
    JSON.stringify({
      kind: "stage3_oneclick_order_scope_v1",
      clientId: clientId.trim().toLowerCase(),
      env: runtime?.env ?? "stage3-local",
      receiverId: runtime?.receiverId ?? "fnos-local",
    }),
  );
}

export function armStage3AutoStageContinuationIfReady(
  db: DatabaseConnection,
  runtimeMasterProvider: TrustedXr30RuntimeMasterProvider | null | undefined,
  runtime: Stage2LocalDeployRuntimeConfig | null | undefined,
  accountId: number,
  now: Date,
  actorAdminId: number,
): boolean {
  if (!runtimeMasterProvider) return false;
  const s2 = readStage2OrderDeliverySummary(db, accountId);
  const delivery = readRouterDelivery(db, accountId)?.state;
  if (!s2 || !delivery || delivery.phase !== "assigned" || !delivery.device) {
    return false;
  }
  const scopeDigest = computeStage3ContinuationScopeDigest(s2.clientId, runtime);
  try {
    armRouterDeliveryAutoStageContinuation(
      db,
      accountId,
      {
        source: "stage3_oneclick_order",
        deliveryId: delivery.deliveryId,
        generation: delivery.generation,
        configurationVersion: delivery.configurationVersion,
        deviceId: delivery.device.id,
        deviceCommitment: delivery.device.credentialSha256,
        masterSha256: runtimeMasterProvider.master.masterSha256,
        liveGuardianScopeDigest: scopeDigest,
      },
      now,
      actorAdminId,
    );
    return true;
  } catch {
    return false;
  }
}

export function buildStage3WorkerConfigForOrder(
  db: DatabaseConnection,
  runtime: Stage2LocalDeployRuntimeConfig | null | undefined,
  accountId: number,
): Xr30SupplementWorkerConfigInput | undefined {
  const s2 = readStage2OrderDeliverySummary(db, accountId);
  const delivery = readRouterDelivery(db, accountId)?.state;
  const fnosEndpoint = runtime?.workerFnosEndpoint?.trim() || "";
  if (
    !s2 ||
    !delivery?.device ||
    !s2.deviceWorkerKexPublicKey ||
    !s2.fnosWorkerKexPublicKey ||
    !fnosEndpoint
  ) {
    return undefined;
  }
  const resolvedWorkerScriptsDir =
    runtime?.workerScriptsDir?.trim() ||
    (runtime?.onboardScriptPath ? resolve(dirname(runtime.onboardScriptPath), "../XR30") : undefined);
  return {
    enabled: true,
    clientId: s2.clientId,
    deviceId: delivery.device.id,
    orderScope: {
      accountId,
      deliveryId: delivery.deliveryId,
      generation: delivery.generation,
    },
    fnosEndpoint,
    ...(runtime?.isolatedNonProdTailscaleWorkerPort !== undefined
      ? { isolatedNonProdTailscalePort: runtime.isolatedNonProdTailscaleWorkerPort }
      : {}),
    env: runtime?.env ?? "local",
    receiverId: runtime?.receiverId ?? "fnos-local",
    keyVersion: s2.workerKeyVersion,
    workerPrivateKeyFile: "/etc/nsp-secrets/worker_x25519.key",
    ...(resolvedWorkerScriptsDir ? { workerScriptsDir: resolvedWorkerScriptsDir } : {}),
    deviceWorkerPublicKey: s2.deviceWorkerKexPublicKey,
    fnosWorkerPublicKey: s2.fnosWorkerKexPublicKey,
    passiveRecEnabled: true,
    passiveRecIntervalSec: 30,
    passiveRecMaxRows: 360,
  };
}

/**
 * Stages 7-file core + order-bound standard supplement (including §5.10 worker-config.json ->
 * /etc/nsp-speedtest/worker.json when fnOS worker public key & gateway endpoint are ready)
 * for a verified Stage 3 new-tenant order. NEVER calls legacy xr30-fsx liveGuardianSampleBridge.
 */
export function stage3StageDeviceConfigsForOrder(params: {
  readonly db: DatabaseConnection;
  readonly runtimeMasterProvider: TrustedXr30RuntimeMasterProvider;
  readonly runtime?: Stage2LocalDeployRuntimeConfig | null;
  readonly accountId: number;
  readonly now: Date;
  readonly actorAdminId: number;
}): {
  readonly stageStatus: "staged" | "idempotent_noop";
  readonly stageBundleSha256: string;
  readonly coreFileCount: number;
  readonly supplementStatus: "staged" | "idempotent_noop" | "skipped_standard_profile_disabled";
  readonly supplementFileCount: number;
  readonly workerConfigIncluded: boolean;
  readonly totalFileCount: number;
} {
  const { db, runtimeMasterProvider, runtime, accountId, now, actorAdminId } = params;
  const delivery = readRouterDelivery(db, accountId)?.state;
  if (!delivery?.device?.pairedKeysVerifiedAt) {
    throw new TrafficControlDomainError(409, "router_clone_device_trust_unproven");
  }
  const staged = stageBoundRouterOrderFromMaster(db, accountId, runtimeMasterProvider, now);
  queueRouterStagedDelivery(db, accountId, staged.readback, now, actorAdminId);

  if (!runtimeMasterProvider.standardProfile?.enabled || !staged.readback.stageBundleSha256) {
    return {
      stageStatus: staged.status,
      stageBundleSha256: staged.readback.stageBundleSha256 ?? "",
      coreFileCount: staged.readback.fileCount,
      supplementStatus: "skipped_standard_profile_disabled",
      supplementFileCount: 0,
      workerConfigIncluded: false,
      totalFileCount: staged.readback.fileCount,
    };
  }

  const workerConfig = buildStage3WorkerConfigForOrder(db, runtime, accountId);
  const stdStaged = stageXr30StandardSupplementForVerifiedOrder(
    runtimeMasterProvider,
    {
      accountId,
      deliveryId: delivery.deliveryId,
      deviceId: delivery.device.id,
      generation: delivery.generation,
      configurationVersion: delivery.configurationVersion,
      expectedStageBundleSha256: staged.readback.stageBundleSha256,
    },
    now,
    {
      ...(workerConfig !== undefined ? { workerConfig } : {}),
      replaceOwnedIfBindingMatches: true,
    },
  );
  queueRouterStandardSupplementDelivery(
    db,
    accountId,
    staged.readback,
    stdStaged,
    now,
    actorAdminId,
  );
  return {
    stageStatus: staged.status,
    stageBundleSha256: staged.readback.stageBundleSha256,
    coreFileCount: staged.readback.fileCount,
    supplementStatus: stdStaged.status,
    supplementFileCount: stdStaged.readback.fileCount,
    workerConfigIncluded: workerConfig !== undefined,
    totalFileCount: staged.readback.fileCount + stdStaged.readback.fileCount,
  };
}

function emptyFourEndSummary(generation: number): Stage3FourEndRegistrationSummary {
  const mk = (role: Stage3FourEndRole): Stage3FourEndNodeRecord => ({
    role,
    status: "pending",
    generation,
    configPath: null,
    configSha256: null,
    errorCode: null,
    updatedAt: null,
  });
  return {
    status: "pending",
    generation,
    registeredCount: 0,
    failedRoles: [],
    nodes: { R1: mk("R1"), R2: mk("R2"), E1: mk("E1"), E2: mk("E2") },
    passiveOuterConfigPath: null,
    blackboxPackageDigest: null,
    updatedAt: null,
  };
}

function writeTenantPassiveOuterSourcesConfig(
  runtime: Stage2LocalDeployRuntimeConfig,
  params: {
    readonly clientId: string;
    readonly deviceId: string | null;
    readonly accountId: number;
    readonly deliveryId: string;
    readonly generation: number;
    readonly nodes: Readonly<Record<Stage3FourEndRole, Stage3FourEndNodeRecord>>;
  },
): string | null {
  const tenantHome = join(runtime.tenantsRoot, params.clientId);
  const guardianCfgPath = join(tenantHome, "config", "guardian_config.json");
  if (!existsSync(guardianCfgPath)) return null;
  const stateDir = join(tenantHome, "state");
  ensurePrivate0700Dir(stateDir);
  const outerCfgPath = join(stateDir, "passive_outer_sources.json");
  const relayScript =
    runtime.outerRelayScriptPath ??
    resolve(dirname(runtime.onboardScriptPath), "..", "固定只读返回端", "nsp-outer-relay-ro-idle.py");
  const exitScript =
    runtime.outerExitScriptPath ??
    resolve(dirname(runtime.onboardScriptPath), "..", "固定只读返回端", "nsp-outer-exit-ro-idle.py");
  const outerDoc = {
    schema_version: 1,
    kind: "nsp_fnos_outer_idle_probe_cfg_v1",
    transport: "local_fixed_responder_offline_test",
    client_id: params.clientId,
    device_id: params.deviceId ?? "00000000-0000-4000-8000-000000000000",
    order_scope: {
      account_id: params.accountId,
      delivery_id: params.deliveryId,
      generation: params.generation,
    },
    passive_action_literal: "nsp-xr30-passive-v2",
    relays: {
      R1: { config_path: params.nodes.R1.configPath, script_path: relayScript },
      R2: { config_path: params.nodes.R2.configPath, script_path: relayScript },
    },
    exits: {
      E1: { config_path: params.nodes.E1.configPath, script_path: exitScript },
      E2: { config_path: params.nodes.E2.configPath, script_path: exitScript },
    },
  };
  writeAtomic0600(outerCfgPath, `${JSON.stringify(outerDoc, null, 2)}\n`);

  // Bind sample_passive_outer_config_path on tenant's guardian_config.json WITHOUT touching Feishu bindings/menus
  const rawCfg = readRegular0600Utf8(guardianCfgPath);
  if (rawCfg) {
    try {
      const cfgDoc = JSON.parse(rawCfg) as Record<string, unknown>;
      const vips = cfgDoc.vip_customers as Record<string, Record<string, unknown>> | undefined;
      const vcfg = vips?.[params.clientId];
      if (vcfg && typeof vcfg === "object") {
        vcfg.sample_passive_outer_config_path = outerCfgPath;
        vcfg.allow_sample_passive_collector = true;
        vcfg.allow_xr30_passive_rec_ingest = true;
        vcfg.allow_sample_passive_fixed_action_fetch = true;
        if (params.deviceId) {
          vcfg.delegated_speedtest_device_id = params.deviceId.toLowerCase();
        }
        writeAtomic0600(guardianCfgPath, `${JSON.stringify(cfgDoc, null, 2)}\n`);
      }
    } catch {}
  }
  return outerCfgPath;
}

/**
 * Registers per-tenant 0600 `tenants.d/<cid>.json` configs on R1, R2, E1, E2 reusing the order's
 * already-allocated 6-lane bindings and WG slot plan (plus `renderFiveRoleBlackBoxPackage` digest).
 * Skips nodes already verified for the current generation; records exact failing node on failure.
 */
export function syncStage3FourEndRegistration(params: {
  readonly db: DatabaseConnection;
  readonly runtime: Stage2LocalDeployRuntimeConfig;
  readonly accountId: number;
  readonly now: Date;
}): {
  readonly summary: Stage3FourEndRegistrationSummary;
  readonly executedRoles: readonly Stage3FourEndRole[];
  readonly skippedRoles: readonly Stage3FourEndRole[];
} {
  const { db, runtime, accountId, now } = params;
  if (!runtime.fourEndRoots) {
    throw new TrafficControlDomainError(409, "stage3_four_end_roots_not_configured");
  }
  const s2 = readStage2OrderDeliverySummary(db, accountId);
  const delivery = readRouterDelivery(db, accountId)?.state;
  const bound = readBoundRouterPlan(db, accountId, now.getTime());
  if (!s2 || !delivery || !bound) {
    throw new TrafficControlDomainError(409, "router_delivery_not_ready");
  }
  const leasePlan = routerBindingPlan(bound.lease);
  const e1Peer = leasePlan.peers.find((p) => p.role === "e1_business");
  const e2Peer = leasePlan.peers.find((p) => p.role === "e2_business");
  const liveR1E1 = bound.plan.legs.find((l) => l.purpose === "live" && l.path === "R1E1");
  const liveR2E1 = bound.plan.legs.find((l) => l.purpose === "live" && l.path === "R2E1");
  if (!e1Peer || !e2Peer || !liveR1E1 || !liveR2E1) {
    throw new TrafficControlDomainError(409, "router_binding_plan_incomplete");
  }

  const bindingRows = db
    .prepare(
      `SELECT id, node_id, inbound_id, inbound_port, client_email, role
       FROM traffic_account_bindings
       WHERE account_id = ?
       ORDER BY id ASC`,
    )
    .all(accountId) as Array<{
    readonly id: number;
    readonly node_id: number;
    readonly inbound_id: number;
    readonly inbound_port: number;
    readonly client_email: string;
    readonly role: string;
  }>;

  const relayBindingsForNode = (relayNodeId: number) => {
    const rows = bindingRows.filter((b) => b.node_id === relayNodeId);
    if (rows.length !== 3) {
      throw new TrafficControlDomainError(409, "stage3_relay_bindings_incomplete");
    }
    const roleLabel = (r: string) =>
      r === "live" ? "live_e1" : r === "backup" ? "live_e2" : "daily_e1";
    const sorted = [...rows].sort((a, b) => roleLabel(a.role).localeCompare(roleLabel(b.role)));
    return {
      inboundId: sorted[0]!.inbound_id,
      inboundPort: sorted[0]!.inbound_port,
      emailSha256s: sorted.map((b) => sha256Hex(b.client_email)),
      laneRoles: sorted.map((b) => roleLabel(b.role)),
    };
  };

  const r1B = relayBindingsForNode(liveR1E1.relayId);
  const r2B = relayBindingsForNode(liveR2E1.relayId);

  // Reuse existing five-role blackbox package generator for authoritative provenance digest
  const bbPkg = renderFiveRoleBlackBoxPackage({
    packageVersion: `stage3-v1`,
    bundleVersion: `acct-${accountId}-g${delivery.generation}`,
    now,
    allowBlockedManagementConstraint: true,
    xr30: { nodeLabel: `xr30-${s2.clientId}` },
    r1: { nodeLabel: `r1-node-${liveR1E1.relayId}` },
    r2: { nodeLabel: `r2-node-${liveR2E1.relayId}` },
    e1: {
      nodeLabel: `e1-exit-${e1Peer.carrierExitId}`,
      hostId: e1Peer.hostId,
      carrierExitId: e1Peer.carrierExitId,
      authoritativeRegion: "US",
      wgInterface: "wg0",
    },
    e2: {
      nodeLabel: `e2-exit-${e2Peer.carrierExitId}`,
      hostId: e2Peer.hostId,
      carrierExitId: e2Peer.carrierExitId,
      authoritativeRegion: "US",
      wgInterface: "wg1",
    },
  });

  const prev = s2.fourEndRegistration ?? emptyFourEndSummary(delivery.generation);
  const nowIso = now.toISOString();
  const nextNodes: Record<Stage3FourEndRole, Stage3FourEndNodeRecord> = {
    R1: prev.nodes.R1,
    R2: prev.nodes.R2,
    E1: prev.nodes.E1,
    E2: prev.nodes.E2,
  };
  const executedRoles: Stage3FourEndRole[] = [];
  const skippedRoles: Stage3FourEndRole[] = [];

  const orderScope = {
    account_id: accountId,
    delivery_id: delivery.deliveryId,
    generation: delivery.generation,
  };

  const stripCidr = (ip: string) => ip.split("/")[0] ?? ip;
  const e1ClientIp = stripCidr(e1Peer.clientAddress);
  const e2ClientIp = stripCidr(e2Peer.clientAddress);

  const buildRolePayload = (role: Stage3FourEndRole, nodeRoot: string): string => {
    if (role === "R1" || role === "R2") {
      const rb = role === "R1" ? r1B : r2B;
      return `${JSON.stringify(
        {
          schema_version: 1,
          kind: "nsp_outer_relay_ro_idle_cfg_v1",
          role,
          client_id: s2.clientId,
          order_scope: orderScope,
          db_path: join(nodeRoot, "x-ui.db"),
          inbound_id: rb.inboundId,
          inbound_port: rb.inboundPort,
          own_lane_email_sha256s: rb.emailSha256s,
          own_lane_roles: rb.laneRoles,
          blackbox_package_sha256: bbPkg.roles[role].packageSha256,
        },
        null,
        2,
      )}\n`;
    }
    const clientIp = role === "E1" ? e1ClientIp : e2ClientIp;
    const wgIf = role === "E1" ? "wg0" : "wg1";
    const exitRecDir = join(nodeRoot, "exit-rec", s2.clientId);
    const passiveStateDir = join(nodeRoot, "passive-state", s2.clientId);
    ensurePrivate0700Dir(exitRecDir);
    ensurePrivate0700Dir(passiveStateDir);
    return `${JSON.stringify(
      {
        schema_version: 1,
        kind: "nsp_outer_exit_ro_idle_cfg_v1",
        role,
        client_id: s2.clientId,
        order_scope: orderScope,
        passive_recorder_state_dir: passiveStateDir,
        passive_state_dir: passiveStateDir,
        expected_wg_if: wgIf,
        expected_client_ip_sha256: sha256Hex(clientIp),
        exit_rec_dir: exitRecDir,
        exit_rec_client_wg_ip: clientIp,
        blackbox_package_sha256: bbPkg.roles[role].packageSha256,
      },
      null,
      2,
    )}\n`;
  };

  for (const role of FOUR_END_ROLES) {
    const nodeRoot = runtime.fourEndRoots[role];
    const tenantsDir = join(nodeRoot, "tenants.d");
    const cfgPath = join(tenantsDir, `${s2.clientId}.json`);
    const prevNode = prev.nodes[role];

    const injectedErr = runtime.fourEndFailureHook?.(role, s2.clientId, delivery.generation) ?? null;

    let desiredContent: string;
    let desiredSha: string;
    try {
      ensurePrivate0700Dir(nodeRoot);
      ensurePrivate0700Dir(tenantsDir);
      desiredContent = buildRolePayload(role, nodeRoot);
      desiredSha = sha256Hex(desiredContent);
    } catch (err) {
      const code = err instanceof TrafficControlDomainError ? err.code : "four_end_prepare_failed";
      nextNodes[role] = {
        role,
        status: "failed",
        generation: delivery.generation,
        configPath: cfgPath,
        configSha256: null,
        errorCode: code,
        updatedAt: nowIso,
      };
      executedRoles.push(role);
      continue;
    }

    // Idempotent skip: if already verified on disk for current generation & exact SHA256 -> DO NOT rewrite!
    const existingRaw = readRegular0600Utf8(cfgPath);
    if (
      prevNode.status === "registered" &&
      prevNode.generation === delivery.generation &&
      prevNode.configSha256 === desiredSha &&
      existingRaw !== null &&
      sha256Hex(existingRaw) === desiredSha
    ) {
      skippedRoles.push(role);
      continue;
    }

    executedRoles.push(role);
    if (injectedErr) {
      nextNodes[role] = {
        role,
        status: "failed",
        generation: delivery.generation,
        configPath: cfgPath,
        configSha256: null,
        errorCode: injectedErr,
        updatedAt: nowIso,
      };
      continue;
    }

    try {
      writeAtomic0600(cfgPath, desiredContent);
      const rb = readRegular0600Utf8(cfgPath);
      if (rb === null || sha256Hex(rb) !== desiredSha) {
        throw new TrafficControlDomainError(409, `four_end_${role.toLowerCase()}_readback_mismatch`);
      }
      nextNodes[role] = {
        role,
        status: "registered",
        generation: delivery.generation,
        configPath: cfgPath,
        configSha256: desiredSha,
        errorCode: null,
        updatedAt: nowIso,
      };
    } catch (err) {
      const code = err instanceof TrafficControlDomainError ? err.code : `four_end_${role.toLowerCase()}_write_failed`;
      nextNodes[role] = {
        role,
        status: "failed",
        generation: delivery.generation,
        configPath: cfgPath,
        configSha256: null,
        errorCode: code,
        updatedAt: nowIso,
      };
    }
  }

  const failedRoles = FOUR_END_ROLES.filter((r) => nextNodes[r].status === "failed");
  const registeredCount = FOUR_END_ROLES.filter(
    (r) => nextNodes[r].status === "registered" && nextNodes[r].generation === delivery.generation,
  ).length;
  const status: Stage3FourEndRegistrationSummary["status"] =
    registeredCount === 4 ? "registered_all_4" : failedRoles.length > 0 ? "partial_failed" : "pending";

  let passiveOuterConfigPath = prev.passiveOuterConfigPath;
  if (registeredCount === 4) {
    passiveOuterConfigPath = writeTenantPassiveOuterSourcesConfig(runtime, {
      clientId: s2.clientId,
      deviceId: delivery.device?.id ?? null,
      accountId,
      deliveryId: delivery.deliveryId,
      generation: delivery.generation,
      nodes: nextNodes,
    });
  }

  const summary: Stage3FourEndRegistrationSummary = {
    status,
    generation: delivery.generation,
    registeredCount,
    failedRoles,
    nodes: nextNodes,
    passiveOuterConfigPath,
    blackboxPackageDigest: bbPkg.bundleSha256,
    updatedAt: nowIso,
  };

  db.prepare("UPDATE stage2_oneclick_deliveries SET four_end_reg_json = ?, updated_at = ? WHERE account_id = ?").run(
    JSON.stringify(summary),
    nowIso,
    accountId,
  );

  return { summary, executedRoles, skippedRoles };
}

/**
 * Builds the REAL fnOS passive outer collector config strictly matching
 * `fsx_proto_speedtest_adapter.py:load_validated_post_success_outer_config`
 * (`kind: "xr30_fnos_outer_shared_idle_probe_v1"`, NEVER `local_fixed_responder_offline_test`).
 */
export function buildRealFnosPassiveOuterSourcesConfig(
  transport: Stage3FourEndRemoteTransportConfig,
  params: {
    readonly clientId: string;
    readonly deviceId: string;
    readonly accountId: number;
    readonly deliveryId: string;
    readonly generation: number;
    readonly resolvedNodes?: Readonly<Record<Stage3FourEndRole, Stage3FourEndRemoteNodeSpec>>;
  },
): Record<string, unknown> {
  const effectiveNodes = params.resolvedNodes ?? transport.nodes;
  const jumpHostsOut: Record<string, { readonly expected_host_key_sha256: string }> = {};
  for (const [alias, j] of Object.entries(transport.jumpHosts)) {
    jumpHostsOut[alias] = { expected_host_key_sha256: j.expectedHostKeySha256 };
  }
  return {
    schema_version: 1,
    kind: "xr30_fnos_outer_shared_idle_probe_v1",
    enabled: true,
    client_id: params.clientId,
    device_id: params.deviceId,
    order_scope: {
      account_id: params.accountId,
      delivery_id: params.deliveryId,
      generation: params.generation,
    },
    passive_action_literal: "nsp-xr30-passive-v2",
    outer_ssh_config_path: transport.fnosOuterSshConfigPath,
    outer_known_hosts_path: transport.fnosOuterKnownHostsPath,
    jump_hosts: jumpHostsOut,
    relays: {
      R1: {
        ssh_alias: effectiveNodes.R1.sshAlias,
        expected_host_key_sha256: effectiveNodes.R1.expectedHostKeySha256,
      },
      R2: {
        ssh_alias: effectiveNodes.R2.sshAlias,
        expected_host_key_sha256: effectiveNodes.R2.expectedHostKeySha256,
      },
    },
    exits: {
      E1: {
        ssh_alias: effectiveNodes.E1.sshAlias,
        expected_host_key_sha256: effectiveNodes.E1.expectedHostKeySha256,
        required_jump_alias: effectiveNodes.E1.requiredJumpAlias ?? "",
        expected_wg_if: effectiveNodes.E1.expectedWgIf ?? "nspxr30wg",
      },
      E2: {
        ssh_alias: effectiveNodes.E2.sshAlias,
        expected_host_key_sha256: effectiveNodes.E2.expectedHostKeySha256,
        required_jump_alias: effectiveNodes.E2.requiredJumpAlias ?? "",
        expected_wg_if: effectiveNodes.E2.expectedWgIf ?? "nspxr30wg",
      },
    },
  };
}

/**
 * Real-wiring Stage 4 4-end registration over pinned SSH forced-command:
 * - R1/R2: direct pinned SSH (`ProxyJump=none`) with real `remoteDbPath`
 * - Non-TW E1/E2: mandatory single-hop `ProxyCommand` through verified `requiredJumpAlias` (NEVER direct!)
 * - Verifies exact returned `config_sha256` + `order_scope` on each host
 * - Emits real `xr30_fnos_outer_shared_idle_probe_v1` (NEVER `local_fixed_responder_offline_test`)
 */
export async function syncStage3FourEndRegistrationLive(params: {
  readonly db: DatabaseConnection;
  readonly runtime: Stage2LocalDeployRuntimeConfig;
  readonly accountId: number;
  readonly now: Date;
}): Promise<{
  readonly summary: Stage3FourEndRegistrationSummary;
  readonly executedRoles: readonly Stage3FourEndRole[];
  readonly skippedRoles: readonly Stage3FourEndRole[];
}> {
  const { db, accountId, now } = params;
  const runtime = resolveLiveStage2DeliveryRuntime(params.runtime);
  const transport = runtime.fourEndRemoteTransport;
  if (!transport) {
    throw new TrafficControlDomainError(409, "stage4_four_end_remote_transport_not_configured");
  }
  const s2 = readStage2OrderDeliverySummary(db, accountId);
  const delivery = readRouterDelivery(db, accountId)?.state;
  const bound = readBoundRouterPlan(db, accountId, now.getTime());
  if (!s2 || !delivery || !bound) {
    throw new TrafficControlDomainError(409, "router_delivery_not_ready");
  }
  const leasePlan = routerBindingPlan(bound.lease);
  const e1Peer = leasePlan.peers.find((p) => p.role === "e1_business");
  const e2Peer = leasePlan.peers.find((p) => p.role === "e2_business");
  const liveR1E1 = bound.plan.legs.find((l) => l.purpose === "live" && l.path === "R1E1");
  const liveR2E1 = bound.plan.legs.find((l) => l.purpose === "live" && l.path === "R2E1");
  if (!e1Peer || !e2Peer || !liveR1E1 || !liveR2E1) {
    throw new TrafficControlDomainError(409, "router_binding_plan_incomplete");
  }

  const bindingRows = db
    .prepare(
      `SELECT id, node_id, inbound_id, inbound_port, client_email, role
       FROM traffic_account_bindings
       WHERE account_id = ?
       ORDER BY id ASC`,
    )
    .all(accountId) as Array<{
    readonly id: number;
    readonly node_id: number;
    readonly inbound_id: number;
    readonly inbound_port: number;
    readonly client_email: string;
    readonly role: string;
  }>;

  const relayBindingsForNode = (relayNodeId: number) => {
    const rows = bindingRows.filter((b) => b.node_id === relayNodeId);
    if (rows.length !== 3) {
      throw new TrafficControlDomainError(409, "stage3_relay_bindings_incomplete");
    }
    const roleLabel = (r: string) =>
      r === "live" ? "live_e1" : r === "backup" ? "live_e2" : "daily_e1";
    const sorted = [...rows].sort((a, b) => roleLabel(a.role).localeCompare(roleLabel(b.role)));
    return {
      inboundId: sorted[0]!.inbound_id,
      inboundPort: sorted[0]!.inbound_port,
      emailSha256s: sorted.map((b) => sha256Hex(b.client_email)),
      laneRoles: sorted.map((b) => roleLabel(b.role)),
    };
  };

  const r1B = relayBindingsForNode(liveR1E1.relayId);
  const r2B = relayBindingsForNode(liveR2E1.relayId);

  const resolvedNodes: Record<Stage3FourEndRole, Stage3FourEndRemoteNodeSpec> = {
    R1: transport.relaysByNodeId?.[String(liveR1E1.relayId)] ?? transport.nodes.R1,
    R2: transport.relaysByNodeId?.[String(liveR2E1.relayId)] ?? transport.nodes.R2,
    E1:
      transport.exitsByHostId?.[String(e1Peer.hostId)] ??
      transport.exitsByCarrierExitId?.[String(e1Peer.carrierExitId)] ??
      transport.nodes.E1,
    E2:
      transport.exitsByHostId?.[String(e2Peer.hostId)] ??
      transport.exitsByCarrierExitId?.[String(e2Peer.carrierExitId)] ??
      transport.nodes.E2,
  };

  const bbPkg = renderFiveRoleBlackBoxPackage({
    packageVersion: `stage4-v1`,
    bundleVersion: `acct-${accountId}-g${delivery.generation}`,
    now,
    allowBlockedManagementConstraint: true,
    xr30: { nodeLabel: `xr30-${s2.clientId}` },
    r1: { nodeLabel: `r1-node-${liveR1E1.relayId}` },
    r2: { nodeLabel: `r2-node-${liveR2E1.relayId}` },
    e1: {
      nodeLabel: `e1-exit-${e1Peer.carrierExitId}`,
      hostId: e1Peer.hostId,
      carrierExitId: e1Peer.carrierExitId,
      authoritativeRegion: resolvedNodes.E1.authoritativeRegion ?? "US",
      wgInterface: resolvedNodes.E1.expectedWgIf ?? "nspxr30wg",
    },
    e2: {
      nodeLabel: `e2-exit-${e2Peer.carrierExitId}`,
      hostId: e2Peer.hostId,
      carrierExitId: e2Peer.carrierExitId,
      authoritativeRegion: resolvedNodes.E2.authoritativeRegion ?? "US",
      wgInterface: resolvedNodes.E2.expectedWgIf ?? "nspxr30wg",
    },
  });

  const prev = s2.fourEndRegistration ?? emptyFourEndSummary(delivery.generation);
  const nowIso = now.toISOString();
  const nextNodes: Record<Stage3FourEndRole, Stage3FourEndNodeRecord> = {
    R1: prev.nodes.R1,
    R2: prev.nodes.R2,
    E1: prev.nodes.E1,
    E2: prev.nodes.E2,
  };
  const executedRoles: Stage3FourEndRole[] = [];
  const skippedRoles: Stage3FourEndRole[] = [];

  const orderScope = {
    account_id: accountId,
    delivery_id: delivery.deliveryId,
    generation: delivery.generation,
  };
  const stripCidr = (ip: string) => ip.split("/")[0] ?? ip;
  const e1ClientIp = stripCidr(e1Peer.clientAddress);
  const e2ClientIp = stripCidr(e2Peer.clientAddress);

  const sshBin = transport.sshBin ?? "/usr/bin/ssh";
  const timeoutMs = transport.timeoutMs ?? 20_000;

  for (const role of FOUR_END_ROLES) {
    const spec = resolvedNodes[role];
    const cfgPath = join(spec.remoteConfigDir, `${s2.clientId}.json`);
    const prevNode = prev.nodes[role];
    const isExit = role === "E1" || role === "E2";
    const isTwExit = isExit && (spec.authoritativeRegion ?? "").trim().toUpperCase() === "TW";

    let desiredContent: string;
    if (!isExit) {
      const rb = role === "R1" ? r1B : r2B;
      desiredContent = `${JSON.stringify(
        {
          schema_version: 1,
          kind: "nsp_outer_relay_ro_idle_cfg_v1",
          role,
          client_id: s2.clientId,
          order_scope: orderScope,
          db_path: spec.remoteDbPath ?? "/etc/x-ui/x-ui.db",
          inbound_id: rb.inboundId,
          inbound_port: rb.inboundPort,
          own_lane_email_sha256s: rb.emailSha256s,
          own_lane_roles: rb.laneRoles,
          blackbox_package_sha256: bbPkg.roles[role].packageSha256,
        },
        null,
        2,
      )}\n`;
    } else {
      const clientIp = role === "E1" ? e1ClientIp : e2ClientIp;
      const wgIf = spec.expectedWgIf ?? "nspxr30wg";
      const passiveStateDir = join(spec.remotePassiveStateBaseDir ?? "/var/lib/nsp-exit-passive", s2.clientId);
      const exitRecDir = join(spec.remoteExitRecBaseDir ?? "/var/log/exit-rec", s2.clientId);
      desiredContent = `${JSON.stringify(
        {
          schema_version: 1,
          kind: "nsp_outer_exit_ro_idle_cfg_v1",
          role,
          client_id: s2.clientId,
          order_scope: orderScope,
          passive_recorder_state_dir: passiveStateDir,
          passive_state_dir: passiveStateDir,
          expected_wg_if: wgIf,
          expected_client_ip_sha256: sha256Hex(clientIp),
          exit_rec_dir: exitRecDir,
          exit_rec_client_wg_ip: clientIp,
          blackbox_package_sha256: bbPkg.roles[role].packageSha256,
        },
        null,
        2,
      )}\n`;
    }
    const desiredSha = sha256Hex(desiredContent);

    if (
      prevNode.status === "registered" &&
      prevNode.generation === delivery.generation &&
      prevNode.configPath === cfgPath &&
      prevNode.configSha256 === desiredSha
    ) {
      skippedRoles.push(role);
      continue;
    }

    executedRoles.push(role);
    const jumpSpec = isExit && !isTwExit ? (spec.requiredJumpAlias ? transport.jumpHosts[spec.requiredJumpAlias] : undefined) : undefined;
    if (isExit && !isTwExit && !jumpSpec) {
      nextNodes[role] = {
        role,
        status: "failed",
        generation: delivery.generation,
        configPath: cfgPath,
        configSha256: null,
        errorCode: `four_end_${role.toLowerCase()}_jump_required`,
        updatedAt: nowIso,
      };
      continue;
    }

    const reqPayload = JSON.stringify({
      schema_version: 1,
      kind: "nsp_xr30_four_end_tenant_register_v1",
      role,
      client_id: s2.clientId,
      order_scope: orderScope,
      config_path: cfgPath,
      config_sha256: desiredSha,
      config_raw_utf8: desiredContent,
    });

    try {
      const sshRes = await runHardenedPinnedSshForcedCommand({
        sshBin,
        sshUser: spec.sshUser,
        sshHost: spec.sshHost,
        sshPort: spec.sshPort,
        identityFilePath: spec.identityFilePath,
        knownHostsFilePath: spec.knownHostsFilePath,
        forcedCommandLiteral: spec.registerTenantCommand,
        stdinJson: reqPayload,
        timeoutMs,
        jump: jumpSpec,
        testExecutor: transport.testExecutor,
      });
      const lastLine = sshRes.stdout.trim().split(/\r?\n/).pop() ?? "";
      const parsed = lastLine ? (JSON.parse(lastLine) as Record<string, unknown>) : null;
      const gotSha = typeof parsed?.config_sha256 === "string" ? parsed.config_sha256.trim().toLowerCase() : "";
      const gotOs = parsed?.order_scope as Record<string, unknown> | undefined;
      if (
        sshRes.exitCode !== 0 ||
        !parsed ||
        parsed.ok !== true ||
        parsed.role !== role ||
        parsed.client_id !== s2.clientId ||
        gotSha !== desiredSha ||
        gotOs?.account_id !== accountId ||
        gotOs?.delivery_id !== delivery.deliveryId ||
        gotOs?.generation !== delivery.generation
      ) {
        nextNodes[role] = {
          role,
          status: "failed",
          generation: delivery.generation,
          configPath: cfgPath,
          configSha256: null,
          errorCode:
            typeof parsed?.reason === "string" && parsed.reason.trim()
              ? parsed.reason.trim().slice(0, 64)
              : `four_end_${role.toLowerCase()}_remote_readback_mismatch`,
          updatedAt: nowIso,
        };
        continue;
      }
      nextNodes[role] = {
        role,
        status: "registered",
        generation: delivery.generation,
        configPath: cfgPath,
        configSha256: desiredSha,
        errorCode: null,
        updatedAt: nowIso,
      };
    } catch {
      nextNodes[role] = {
        role,
        status: "failed",
        generation: delivery.generation,
        configPath: cfgPath,
        configSha256: null,
        errorCode: `four_end_${role.toLowerCase()}_ssh_unreachable`,
        updatedAt: nowIso,
      };
    }
  }

  const failedRoles = FOUR_END_ROLES.filter((r) => nextNodes[r].status === "failed");
  const registeredCount = FOUR_END_ROLES.filter(
    (r) => nextNodes[r].status === "registered" && nextNodes[r].generation === delivery.generation,
  ).length;
  let status: Stage3FourEndRegistrationSummary["status"] =
    registeredCount === 4 ? "registered_all_4" : failedRoles.length > 0 ? "partial_failed" : "pending";

  let passiveOuterConfigPath = prev.passiveOuterConfigPath;
  const shouldPushFnosOuterConfig = !runtime.remoteFnosSsh || Boolean(s2.feishuAppIdSha256);
  if (registeredCount === 4 && delivery.device?.id && shouldPushFnosOuterConfig) {
    const outerDoc = buildRealFnosPassiveOuterSourcesConfig(transport, {
      clientId: s2.clientId,
      deviceId: delivery.device.id,
      accountId,
      deliveryId: delivery.deliveryId,
      generation: delivery.generation,
      resolvedNodes,
    });
    const outerRaw = `${JSON.stringify(outerDoc, null, 2)}\n`;
    const outerSha = sha256Hex(outerRaw);
    const remoteOuterPath = join(runtime.tenantsRoot, s2.clientId, "state", "passive_outer_sources.json");

    if (runtime.remoteFnosSsh?.pushOuterConfigCommand) {
      try {
        const pushRes = await runHardenedPinnedSshForcedCommand({
          sshBin: runtime.remoteFnosSsh.sshBin,
          sshUser: runtime.remoteFnosSsh.sshUser,
          sshHost: runtime.remoteFnosSsh.sshHost,
          sshPort: runtime.remoteFnosSsh.sshPort,
          identityFilePath: runtime.remoteFnosSsh.identityFilePath,
          knownHostsFilePath: runtime.remoteFnosSsh.knownHostsFilePath,
          forcedCommandLiteral: runtime.remoteFnosSsh.pushOuterConfigCommand,
          stdinJson: JSON.stringify({
            schema_version: 1,
            kind: "xr30_fnos_push_passive_outer_cfg_v1",
            client_id: s2.clientId,
            order_scope: orderScope,
            config_sha256: outerSha,
            config_raw_utf8: outerRaw,
          }),
          timeoutMs: runtime.remoteFnosSsh.timeoutMs ?? 20_000,
          testExecutor: runtime.remoteFnosSsh.testExecutor,
        });
        const line = pushRes.stdout.trim().split(/\r?\n/).pop() ?? "";
        const doc = line ? (JSON.parse(line) as Record<string, unknown>) : null;
        if (pushRes.exitCode === 0 && doc?.ok === true && doc.config_sha256 === outerSha) {
          passiveOuterConfigPath = typeof doc.config_path === "string" ? doc.config_path : remoteOuterPath;
        } else {
          status = "partial_failed";
        }
      } catch {
        status = "partial_failed";
      }
    } else if (!runtime.remoteFnosSsh) {
      const tenantHome = join(runtime.tenantsRoot, s2.clientId);
      const guardianCfgPath = join(tenantHome, "config", "guardian_config.json");
      if (existsSync(guardianCfgPath)) {
        const stateDir = join(tenantHome, "state");
        ensurePrivate0700Dir(stateDir);
        const outerCfgPath = join(stateDir, "passive_outer_sources.json");
        writeAtomic0600(outerCfgPath, outerRaw);
        const rawCfg = readRegular0600Utf8(guardianCfgPath);
        if (rawCfg) {
          try {
            const cfgDoc = JSON.parse(rawCfg) as Record<string, unknown>;
            const vips = cfgDoc.vip_customers as Record<string, Record<string, unknown>> | undefined;
            const vcfg = vips?.[s2.clientId];
            if (vcfg && typeof vcfg === "object") {
              vcfg.sample_passive_outer_config_path = outerCfgPath;
              vcfg.allow_sample_passive_collector = true;
              vcfg.allow_xr30_passive_rec_ingest = true;
              vcfg.allow_sample_passive_fixed_action_fetch = true;
              vcfg.delegated_speedtest_device_id = delivery.device.id.toLowerCase();
              writeAtomic0600(guardianCfgPath, `${JSON.stringify(cfgDoc, null, 2)}\n`);
            }
          } catch {}
        }
        passiveOuterConfigPath = outerCfgPath;
      }
    }
  }

  const summary: Stage3FourEndRegistrationSummary = {
    status,
    generation: delivery.generation,
    registeredCount,
    failedRoles,
    nodes: nextNodes,
    passiveOuterConfigPath,
    blackboxPackageDigest: bbPkg.bundleSha256,
    updatedAt: nowIso,
  };

  db.prepare("UPDATE stage2_oneclick_deliveries SET four_end_reg_json = ?, updated_at = ? WHERE account_id = ?").run(
    JSON.stringify(summary),
    nowIso,
    accountId,
  );

  return { summary, executedRoles, skippedRoles };
}

/**
 * Reads back real per-tenant 5-end blackbox collection status & per-source freshness from
 * the tenant's actual `sanitized_status.json` (and optional real `vip_diag_runner.py` check).
 * Missing/stale sources mark ONLY that source — never borrows another source or history.
 */
export async function refreshStage3FiveEndStatus(params: {
  readonly db: DatabaseConnection;
  readonly runtime: Stage2LocalDeployRuntimeConfig;
  readonly accountId: number;
  readonly now: Date;
}): Promise<Stage3FiveEndBlackboxSummary> {
  const { db, runtime, accountId, now } = params;
  const s2 = readStage2OrderDeliverySummary(db, accountId);
  if (!s2) throw new TrafficControlDomainError(404, "stage2_delivery_not_found");
  const nowIso = now.toISOString();
  const tenantHome = join(runtime.tenantsRoot, s2.clientId);
  const wsDir = join(tenantHome, "vip-workspaces", s2.clientId);
  const statusPath = join(wsDir, "sanitized_status.json");

  const mkPending = (): Stage3FiveEndRoleFreshness => ({
    status: "pending",
    observedAtCst: null,
    detail: null,
  });
  const roles: Record<"XR30" | "R1" | "R2" | "E1" | "E2", Stage3FiveEndRoleFreshness> = {
    XR30: mkPending(),
    R1: mkPending(),
    R2: mkPending(),
    E1: mkPending(),
    E2: mkPending(),
  };

  let dateCst: string | null = null;
  let observedGeneration: number | null = null;
  let diagStatus: string | null = null;
  let stDoc: Record<string, unknown> | null = null;

  if (runtime.remoteFnosSsh?.fiveEndStatusCommand) {
    try {
      const sshRes = await runHardenedPinnedSshForcedCommand({
        sshBin: runtime.remoteFnosSsh.sshBin,
        sshUser: runtime.remoteFnosSsh.sshUser,
        sshHost: runtime.remoteFnosSsh.sshHost,
        sshPort: runtime.remoteFnosSsh.sshPort,
        identityFilePath: runtime.remoteFnosSsh.identityFilePath,
        knownHostsFilePath: runtime.remoteFnosSsh.knownHostsFilePath,
        forcedCommandLiteral: runtime.remoteFnosSsh.fiveEndStatusCommand,
        stdinJson: JSON.stringify({
          schema_version: 1,
          kind: "xr30_fnos_five_end_status_req_v1",
          client_id: s2.clientId,
          account_id: accountId,
          delivery_id: s2.deliveryId,
          generation: s2.generation,
        }),
        timeoutMs: runtime.remoteFnosSsh.timeoutMs ?? 15_000,
        testExecutor: runtime.remoteFnosSsh.testExecutor,
      });
      const lastLine = sshRes.stdout.trim().split(/\r?\n/).pop() ?? "";
      const resp = lastLine ? (JSON.parse(lastLine) as Record<string, unknown>) : null;
      const respOs = resp?.order_scope as Record<string, unknown> | undefined;
      if (
        sshRes.exitCode === 0 &&
        resp?.ok === true &&
        resp.client_id === s2.clientId &&
        respOs?.account_id === accountId &&
        respOs?.delivery_id === s2.deliveryId &&
        resp.sanitized_status &&
        typeof resp.sanitized_status === "object" &&
        !Array.isArray(resp.sanitized_status)
      ) {
        stDoc = resp.sanitized_status as Record<string, unknown>;
        if (typeof resp.observed_generation === "number") {
          observedGeneration = resp.observed_generation;
        } else if (typeof respOs.generation === "number") {
          observedGeneration = respOs.generation;
        }
        diagStatus = typeof resp.diag_status === "string" ? resp.diag_status : "remote_fnos_readback_ok";
      } else {
        diagStatus = "remote_fnos_status_mismatch";
      }
    } catch {
      diagStatus = "remote_fnos_status_unreachable";
    }
  } else if (existsSync(statusPath)) {
    try {
      stDoc = JSON.parse(readFileSync(statusPath, "utf8")) as Record<string, unknown>;
      if (typeof stDoc.updated_at_cst === "string" && stDoc.updated_at_cst.length >= 10) {
        dateCst = stDoc.updated_at_cst.slice(0, 10);
      }
      // Read exact generation from trusted_blackbox_<YYYYMMDD>.json when present
      if (dateCst && /^\d{4}-\d{2}-\d{2}$/.test(dateCst)) {
        const ymd = dateCst.replaceAll("-", "");
        const mPath = join(tenantHome, "archive", s2.clientId, `trusted_blackbox_${ymd}.json`);
        if (existsSync(mPath)) {
          try {
            const mDoc = JSON.parse(readFileSync(mPath, "utf8")) as Record<string, unknown>;
            const osObj = mDoc.order_scope as Record<string, unknown> | undefined;
            if (osObj && typeof osObj.generation === "number") {
              observedGeneration = osObj.generation;
            }
          } catch {}
        }
      }
    } catch {
      diagStatus = "status_parse_error";
      stDoc = null;
    }
  }

  if (stDoc) {
    try {
      if (!dateCst && typeof stDoc.updated_at_cst === "string" && stDoc.updated_at_cst.length >= 10) {
        dateCst = stDoc.updated_at_cst.slice(0, 10);
      }
      const nowMs = now.getTime();
      const parseCstEndEpochMs = (sampledAt: string): number | null => {
        const trimmed = sampledAt.trim();
        if (!trimmed || trimmed === "UNKNOWN") return null;
        // Formats: "YYYY-MM-DD HH:MM:SS" or "YYYY-MM-DD HH:MM:SS—HH:MM:SS"
        const rangeMatch = /^(\d{4}-\d{2}-\d{2})\s+\d{2}:\d{2}:\d{2}[—-](\d{2}:\d{2}:\d{2})$/.exec(trimmed);
        const isoCst = rangeMatch
          ? `${rangeMatch[1]}T${rangeMatch[2]}+08:00`
          : /^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}$/.test(trimmed)
            ? `${trimmed.replace(" ", "T")}+08:00`
            : null;
        if (!isoCst) return null;
        const parsed = Date.parse(isoCst);
        return Number.isFinite(parsed) ? parsed : null;
      };

      const sampleSources = stDoc.sample_telemetry_sources;
      if (Array.isArray(sampleSources)) {
        const roleFromLabel = (label: string): "XR30" | "R1" | "R2" | "E1" | "E2" | null => {
          if (label.includes("XR30")) return "XR30";
          if (label.includes("E1")) return "E1";
          if (label.includes("E2")) return "E2";
          if (label.includes("R1")) return "R1";
          if (label.includes("R2")) return "R2";
          return null;
        };
        for (const item of sampleSources) {
          if (!item || typeof item !== "object") continue;
          const obj = item as Record<string, unknown>;
          const role = roleFromLabel(String(obj.label ?? ""));
          if (!role) continue;
          const observed = obj.observed === true;
          const sampledAt = typeof obj.sampled_at === "string" ? obj.sampled_at : "UNKNOWN";
          const detail = typeof obj.summary === "string" ? obj.summary : null;
          if (!observed || sampledAt === "UNKNOWN") {
            roles[role] = { status: "missing", observedAtCst: null, detail };
            continue;
          }
          const endMs = parseCstEndEpochMs(sampledAt);
          const staleByAge =
            endMs !== null && (nowMs - endMs) / 1000 > PASSIVE_FRESH_MAX_AGE_SEC;
          const staleByGen = observedGeneration !== null && observedGeneration !== s2.generation;
          roles[role] = {
            status: staleByAge || staleByGen ? "stale" : "fresh",
            observedAtCst: sampledAt,
            detail: staleByGen ? `generation_mismatch_g${observedGeneration}` : detail,
          };
        }
      }
    } catch {
      diagStatus = "status_parse_error";
    }
  }

  // Optional real vip_diag_runner.py readback check if running locally & workspace is populated
  const diagRunner =
    runtime.diagRunnerScriptPath ??
    resolve(dirname(runtime.onboardScriptPath), "vip_diag_runner.py");
  if (!runtime.remoteFnosSsh?.fiveEndStatusCommand && existsSync(diagRunner) && existsSync(statusPath)) {
    try {
      const res = await execFileAsync(
        runtime.pythonBin,
        ["-I", "-B", diagRunner, "--ws", wsDir, "blackbox"],
        {
          timeout: 10_000,
          maxBuffer: 256 * 1024,
          env: {
            PATH: "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
            LANG: "C.UTF-8",
            LIVE_GUARDIAN_HOME: tenantHome,
          },
        },
      );
      diagStatus = res.stdout.trim().length > 0 ? "vip_diag_runner_ok" : "vip_diag_runner_empty";
    } catch {
      diagStatus = "vip_diag_runner_failed";
    }
  }

  const readyCount = FIVE_END_ROLES.filter((r) => roles[r].status === "fresh").length;
  const status: Stage3FiveEndBlackboxSummary["status"] =
    readyCount === 5 ? "ready_5_of_5" : readyCount > 0 ? "partial" : "pending";

  const summary: Stage3FiveEndBlackboxSummary = {
    status,
    readyCount,
    generation: observedGeneration,
    dateCst,
    roles,
    diagStatus,
    updatedAt: nowIso,
  };
  db.prepare("UPDATE stage2_oneclick_deliveries SET five_end_status_json = ?, updated_at = ? WHERE account_id = ?").run(
    JSON.stringify(summary),
    nowIso,
    accountId,
  );
  return summary;
}

/**
 * Same-order continuation orchestrator: inspects durable state and runs ONLY missing/failed steps
 * without recreating accounts, 6-lane slots, Feishu claim codes, or overwriting bound groups/menus.
 */
export async function continueStage3Order(params: {
  readonly db: DatabaseConnection;
  readonly runtimeMasterProvider?: TrustedXr30RuntimeMasterProvider | null;
  readonly runtime?: Stage2LocalDeployRuntimeConfig | null;
  readonly accountId: number;
  readonly now: Date;
  readonly actorAdminId: number;
  readonly runTrialPeerInstall?: boolean;
  readonly runDeliveryCommand?: (
    accountId: number,
    command: "trial_start",
    requestId: string,
    actorAdminId: number,
  ) => Promise<unknown>;
}): Promise<{
  readonly summary: Stage2OrderDeliverySummary;
  readonly stepsExecuted: readonly string[];
  readonly stepsSkipped: readonly string[];
  readonly failureCode: string | null;
}> {
  const { db, runtimeMasterProvider, runtime, accountId, now, actorAdminId } = params;
  const s2Initial = readStage2OrderDeliverySummary(db, accountId);
  if (!s2Initial) throw new TrafficControlDomainError(404, "stage2_delivery_not_found");
  const stepsExecuted: string[] = [];
  const stepsSkipped: string[] = [];
  let failureCode: string | null = null;

  // 1) fnOS deploy unit delivery (retry only if pending/unreachable or missing fnOS worker pubkey)
  if (s2Initial.feishuAppIdSha256 && runtime) {
    if (!isStage2DeployConfirmed(s2Initial.deployStatus) || !s2Initial.fnosWorkerKexPublicKey) {
      const dRes = await deliverSignedUnitToLocalFnosReceiver(db, runtime, accountId, now);
      stepsExecuted.push("fnos_deploy_unit");
      if (!isStage2DeployConfirmed(dRes.status)) {
        failureCode = dRes.reason ?? dRes.status;
      }
    } else {
      stepsSkipped.push("fnos_deploy_unit");
    }
  } else {
    stepsSkipped.push("fnos_deploy_unit");
  }

  // 2) Device 7+N core & supplement staging (including worker-config.json -> /etc/nsp-speedtest/worker.json)
  const delivery = readRouterDelivery(db, accountId)?.state;
  if (runtimeMasterProvider && delivery?.device?.pairedKeysVerifiedAt) {
    try {
      const stRes = stage3StageDeviceConfigsForOrder({
        db,
        runtimeMasterProvider,
        runtime,
        accountId,
        now,
        actorAdminId,
      });
      if (stRes.stageStatus === "staged" || stRes.supplementStatus === "staged") {
        stepsExecuted.push("stage_device_configs_7_plus_n");
      } else {
        stepsSkipped.push("stage_device_configs_7_plus_n");
      }
    } catch (err) {
      failureCode = failureCode ?? (err instanceof TrafficControlDomainError ? err.code : "stage_device_configs_failed");
      stepsExecuted.push("stage_device_configs_7_plus_n");
    }
  } else {
    stepsSkipped.push("stage_device_configs_7_plus_n");
  }

  // 3) 4-end per-tenant registration (R1/R2/E1/E2) — live pinned SSH/Jump when configured, else offline roots
  if (runtime?.fourEndRemoteTransport) {
    try {
      const fourRes = await syncStage3FourEndRegistrationLive({ db, runtime, accountId, now });
      for (const r of fourRes.executedRoles) stepsExecuted.push(`four_end_${r}`);
      for (const r of fourRes.skippedRoles) stepsSkipped.push(`four_end_${r}`);
      if (fourRes.summary.failedRoles.length > 0) {
        const firstFail = fourRes.summary.failedRoles[0]!;
        failureCode =
          failureCode ??
          `${firstFail}:${fourRes.summary.nodes[firstFail].errorCode ?? "registration_failed"}`;
      } else if (fourRes.summary.status === "partial_failed") {
        failureCode = failureCode ?? "fnos_passive_outer_config_push_failed";
      }
    } catch (err) {
      failureCode = failureCode ?? (err instanceof TrafficControlDomainError ? err.code : "four_end_registration_failed");
      stepsExecuted.push("four_end_registration");
    }
  } else if (runtime?.fourEndRoots) {
    try {
      const fourRes = syncStage3FourEndRegistration({ db, runtime, accountId, now });
      for (const r of fourRes.executedRoles) stepsExecuted.push(`four_end_${r}`);
      for (const r of fourRes.skippedRoles) stepsSkipped.push(`four_end_${r}`);
      if (fourRes.summary.failedRoles.length > 0) {
        const firstFail = fourRes.summary.failedRoles[0]!;
        failureCode =
          failureCode ??
          `${firstFail}:${fourRes.summary.nodes[firstFail].errorCode ?? "registration_failed"}`;
      }
    } catch (err) {
      failureCode = failureCode ?? (err instanceof TrafficControlDomainError ? err.code : "four_end_registration_failed");
      stepsExecuted.push("four_end_registration");
    }
  } else {
    stepsSkipped.push("four_end_registration");
  }

  // 4) Optional original WG peer install & readback via existing `trial_start` (`installPairedRouterPeers -> readPairedPeer`)
  const postDelivery = readRouterDelivery(db, accountId)?.state;
  if (
    params.runTrialPeerInstall === true &&
    params.runDeliveryCommand &&
    postDelivery?.phase === "claimed" &&
    postDelivery.device?.pairedKeysVerifiedAt
  ) {
    try {
      const bundleScope = postDelivery.device?.stagedDelivery?.stageBundleSha256 ?? "";
      const priorTrialStartsRow = db
        .prepare(
          `SELECT COUNT(DISTINCT json_extract(details_json, '$.operation.requestId')) AS c
           FROM traffic_control_events
           WHERE account_id = ? AND event_type = ? AND json_extract(details_json, '$.operation.command') = 'trial_start'`,
        )
        .all(accountId, ROUTER_DELIVERY_EVENT)[0] as { readonly c: number } | undefined;
      const trialAttempt = Number(priorTrialStartsRow?.c ?? 0);
      const h = sha256Hex(
        `stage3-trial:${accountId}:${postDelivery.deliveryId}:${postDelivery.generation}${bundleScope ? `:${bundleScope}` : ""}${trialAttempt > 0 ? `:a${trialAttempt}` : ""}`,
      );
      const reqId = `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-8${h.slice(17, 20)}-${h.slice(20, 32)}`;
      await params.runDeliveryCommand(accountId, "trial_start", reqId, actorAdminId);
      stepsExecuted.push("wg_peer_install_trial_start");
    } catch (err) {
      failureCode = failureCode ?? (err instanceof TrafficControlDomainError ? err.code : "trial_start_failed");
      stepsExecuted.push("wg_peer_install_trial_start");
    }
  } else {
    stepsSkipped.push("wg_peer_install_trial_start");
  }

  // 5) Refresh 5-end blackbox collection & freshness readback
  if (runtime) {
    await refreshStage3FiveEndStatus({ db, runtime, accountId, now });
    stepsExecuted.push("five_end_status_readback");
  } else {
    stepsSkipped.push("five_end_status_readback");
  }

  const nowIso = now.toISOString();
  const prevCont = readStage2OrderDeliverySummary(db, accountId)?.stage3Continuation;
  const contSummary: Stage3ContinuationSummary = {
    ...(prevCont?.autoProgressionEnabled ? { autoProgressionEnabled: true } : {}),
    ...(prevCont?.actorAdminId !== undefined ? { actorAdminId: prevCont.actorAdminId } : {}),
    ...(prevCont?.stage ? { stage: prevCont.stage } : {}),
    ...(prevCont?.trialTimedOut ? { trialTimedOut: true } : {}),
    ...(prevCont?.timeoutIncompleteItems ? { timeoutIncompleteItems: prevCont.timeoutIncompleteItems } : {}),
    ...(prevCont?.completedSteps ? { completedSteps: prevCont.completedSteps } : {}),
    ...(prevCont?.incompleteItems ? { incompleteItems: prevCont.incompleteItems } : {}),
    status: failureCode !== null ? "partial_failed" : "completed_pending_six_lane",
    lastAction: "continue_stage3_order",
    failureCode,
    updatedAt: nowIso,
  };
  db.prepare(
    "UPDATE stage2_oneclick_deliveries SET stage3_continuation_json = ?, updated_at = ? WHERE account_id = ?",
  ).run(JSON.stringify(contSummary), nowIso, accountId);

  return {
    summary: readStage2OrderDeliverySummary(db, accountId)!,
    stepsExecuted,
    stepsSkipped,
    failureCode,
  };
}

// =============================================================================
// Autonomous Single-Order Progression (One Click -> Auto Configure, Trial, Close -> awaiting_signoff)
// - Strictly reuses continueStage3Order, trial_start, verifyRouterStagedSixLaneReadback, trial_close
// - Re-entrant mutex + deterministic requestIds (zero duplicate orders/trials)
// - Timeout/failure safely closes trial lanes & preserves honest incompleteItems
// - HARD INVARIANT: NEVER calls activate, NEVER skips checks, NEVER fabricates pass!
// =============================================================================

const inFlightAutoProgressionByAccount = new Map<number, Promise<Stage3AutonomousProgressionResult>>();

function deterministicUuidFromSeed(seed: string): string {
  const h = sha256Hex(seed);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-8${h.slice(17, 20)}-${h.slice(20, 32)}`;
}

function saveStage3ContinuationSummary(
  db: DatabaseConnection,
  accountId: number,
  summary: Stage3ContinuationSummary,
  nowIso: string,
): void {
  db.prepare(
    "UPDATE stage2_oneclick_deliveries SET stage3_continuation_json = ?, updated_at = ? WHERE account_id = ?",
  ).run(JSON.stringify(summary), nowIso, accountId);
}

/**
 * Arms autonomous same-order progression right at one-click order creation.
 * Persisted in stage3_continuation_json so restarts/re-entry continue cleanly without duplicate orders.
 */
export function armStage3AutonomousProgression(params: {
  readonly db: DatabaseConnection;
  readonly accountId: number;
  readonly actorAdminId: number;
  readonly now: Date;
}): Stage3ContinuationSummary | null {
  const { db, accountId, actorAdminId, now } = params;
  const s2 = readStage2OrderDeliverySummary(db, accountId);
  if (!s2) return null;
  const existing = s2.stage3Continuation;
  if (existing?.autoProgressionEnabled && existing.stage && existing.stage !== "awaiting_device_and_group") {
    return existing;
  }
  const nowIso = now.toISOString();
  const next: Stage3ContinuationSummary = {
    status: "awaiting_prerequisites",
    autoProgressionEnabled: true,
    actorAdminId,
    stage: "awaiting_device_and_group",
    lastAction: "one_click_armed_autonomous_progression",
    failureCode: null,
    completedSteps: ["one_click_provision"],
    incompleteItems: s2.feishuAppIdSha256
      ? ["awaiting_device_7_plus_18_ack", "awaiting_feishu_group_claim"]
      : ["awaiting_device_7_plus_18_ack"],
    updatedAt: nowIso,
  };
  saveStage3ContinuationSummary(db, accountId, next, nowIso);
  return next;
}

/**
 * Lists accounts with armed autonomous progression that have not yet reached a terminal state
 * (including already-activated orders whose optional Feishu group claim / menu sync is still pending).
 */
export function listAutonomousStage3PendingAccountIds(db: DatabaseConnection): readonly number[] {
  const rows = db
    .prepare(
      `SELECT account_id, stage3_continuation_json, feishu_app_id_sha256, deploy_status, claim_status, group_menu_status, claim_expires_at
       FROM stage2_oneclick_deliveries
       WHERE stage3_continuation_json IS NOT NULL AND stage3_continuation_json != ''`,
    )
    .all() as Array<{
      readonly account_id: number;
      readonly stage3_continuation_json: string;
      readonly feishu_app_id_sha256: string | null;
      readonly deploy_status: Stage2OrderDeliverySummary["deployStatus"];
      readonly claim_status: string | null;
      readonly group_menu_status: string | null;
      readonly claim_expires_at: string | null;
    }>;
  const nowMs = Date.now();
  const pending: number[] = [];
  for (const row of rows) {
    try {
      const parsed = JSON.parse(row.stage3_continuation_json) as Stage3ContinuationSummary;
      if (parsed?.autoProgressionEnabled !== true) continue;
      const delivery = readRouterDelivery(db, row.account_id)?.state;
      if (!delivery) continue;
      if (delivery.activatedAt || delivery.phase === "active") {
        // Router already activated first: keep polling read-only Feishu claim sync until external group is claimed!
        if (delivery.phase === "active" && row.feishu_app_id_sha256) {
          const claimPending = row.claim_status !== "active_bound" || row.group_menu_status !== "synced";
          const contStaleAfterClaim =
            !claimPending &&
            (!(parsed.completedSteps ?? []).includes("feishu_group_claim_3_menus") ||
              (parsed.incompleteItems ?? []).length > 0);
          const expMs = row.claim_expires_at ? Date.parse(row.claim_expires_at) : Number.POSITIVE_INFINITY;
          const notExpired = !Number.isFinite(expMs) || expMs > nowMs || row.claim_status === "active_bound";
          if ((!isStage2DeployConfirmed(row.deploy_status) || claimPending || contStaleAfterClaim) && notExpired) {
            pending.push(row.account_id);
          }
        }
        continue;
      }
      // Keep reconciling while trial_closing even if trialTimedOut=true so async close readback finishes!
      const isActivePhase =
        delivery.phase === "assigned" ||
        delivery.phase === "claimed" ||
        delivery.phase === "trial_starting" ||
        delivery.phase === "testing" ||
        delivery.phase === "trial_closing";
      if (
        isActivePhase &&
        (delivery.phase === "trial_closing" ||
          (parsed.status !== "awaiting_signoff" && parsed.status !== "closed_incomplete"))
      ) {
        pending.push(row.account_id);
      }
    } catch {
      // Ignore malformed legacy rows
    }
  }
  return pending;
}

export interface Stage3AutonomousProgressionResult {
  readonly accountId: number;
  readonly skippedReason: string | null;
  readonly phase: string | null;
  readonly stage: Stage3ContinuationSummary["stage"];
  readonly status: Stage3ContinuationSummary["status"];
  readonly failureCode: string | null;
  readonly actionsTaken: readonly string[];
  readonly incompleteItems: readonly string[];
}

const lastAutoClaimSyncMsByAccount = new Map<number, number>();
const pendingAutoProgressionByAccount = new Map<number, Parameters<typeof runAutonomousProgressionUnlocked>[0]>();

export async function advanceStage3AutonomousOrderProgression(params: {
  readonly db: DatabaseConnection;
  readonly runtimeMasterProvider?: TrustedXr30RuntimeMasterProvider | null;
  readonly runtime?: Stage2LocalDeployRuntimeConfig | null;
  readonly accountId: number;
  readonly trigger: string;
  readonly now: () => Date;
  readonly directActivationWithoutReceiver?: boolean;
  readonly runDeliveryCommand?: (
    accountId: number,
    command: "trial_start" | "trial_close" | "activate",
    requestId: string,
    actorAdminId: number,
  ) => Promise<unknown>;
  readonly verifySixLanes?: (params: {
    readonly accountId: number;
    readonly actorAdminId: number;
    readonly configurationVersion: string;
    readonly requestId: string;
    readonly stageBundleSha256: string;
  }) => Promise<unknown>;
}): Promise<Stage3AutonomousProgressionResult> {
  const existingLock = inFlightAutoProgressionByAccount.get(params.accountId);
  if (existingLock) {
    pendingAutoProgressionByAccount.set(params.accountId, params);
    return existingLock.then(async (prev) => {
      const queued = pendingAutoProgressionByAccount.get(params.accountId);
      if (!queued) return prev;
      pendingAutoProgressionByAccount.delete(params.accountId);
      return advanceStage3AutonomousOrderProgression(queued);
    });
  }
  const runPromise = (async () => {
    let result = await runAutonomousProgressionUnlocked(params);
    while (pendingAutoProgressionByAccount.has(params.accountId)) {
      const nextParams = pendingAutoProgressionByAccount.get(params.accountId)!;
      pendingAutoProgressionByAccount.delete(params.accountId);
      result = await runAutonomousProgressionUnlocked(nextParams);
    }
    return result;
  })().finally(() => {
    if (inFlightAutoProgressionByAccount.get(params.accountId) === runPromise) {
      inFlightAutoProgressionByAccount.delete(params.accountId);
    }
  });
  inFlightAutoProgressionByAccount.set(params.accountId, runPromise);
  return runPromise;
}

async function runAutonomousProgressionUnlocked(params: {
  readonly db: DatabaseConnection;
  readonly runtimeMasterProvider?: TrustedXr30RuntimeMasterProvider | null;
  readonly runtime?: Stage2LocalDeployRuntimeConfig | null;
  readonly accountId: number;
  readonly trigger: string;
  readonly now: () => Date;
  readonly directActivationWithoutReceiver?: boolean;
  readonly runDeliveryCommand?: (
    accountId: number,
    command: "trial_start" | "trial_close" | "activate",
    requestId: string,
    actorAdminId: number,
  ) => Promise<unknown>;
  readonly verifySixLanes?: (params: {
    readonly accountId: number;
    readonly actorAdminId: number;
    readonly configurationVersion: string;
    readonly requestId: string;
    readonly stageBundleSha256: string;
  }) => Promise<unknown>;
}): Promise<Stage3AutonomousProgressionResult> {
  const { db, runtimeMasterProvider, runtime, accountId, trigger, now } = params;
  const actionsTaken: string[] = [];

  const s2Initial = readStage2OrderDeliverySummary(db, accountId);
  const deliveryInitial = readRouterDelivery(db, accountId)?.state;
  const prevCont = s2Initial?.stage3Continuation ?? null;
  if (!s2Initial || !deliveryInitial || prevCont?.autoProgressionEnabled !== true) {
    return {
      accountId,
      skippedReason: "autonomous_progression_not_armed",
      phase: deliveryInitial?.phase ?? null,
      stage: prevCont?.stage ?? null,
      status: prevCont?.status ?? "idle",
      failureCode: prevCont?.failureCode ?? null,
      actionsTaken,
      incompleteItems: prevCont?.incompleteItems ?? [],
    };
  }

  const actorAdminId = prevCont.actorAdminId && prevCont.actorAdminId > 0 ? prevCont.actorAdminId : 1;
  const standardEnabled = Boolean(runtimeMasterProvider?.standardProfile?.enabled);

  const computeCompletedSteps = (
    s2: Stage2OrderDeliverySummary,
    deliv: NonNullable<ReturnType<typeof readRouterDelivery>>["state"],
  ): string[] => {
    const steps: string[] = ["one_click_provision"];
    if (isStage2DeployConfirmed(s2.deployStatus)) steps.push("fnos_deploy_verified");
    if (s2.workerKexPopVerified && deliv.device?.stagedDelivery?.status === "applied_local_verified") {
      steps.push("xr30_pair_and_core_7");
    }
    const supp = deliv.device?.stagedDelivery?.standardSupplement;
    if (
      supp &&
      (supp.status === "applied_durable_ready_pending_independent_six" || supp.status === "applied_pending_local_secrets")
    ) {
      steps.push(supp.pendingLocalSecretFunctions?.length === 0 ? "xr30_supplement_18_all_ready" : "xr30_supplement_18_staged");
    }
    if (s2.claimStatus === "active_bound" && s2.groupMenuStatus === "synced") steps.push("feishu_group_claim_3_menus");
    if (s2.fourEndRegistration?.status === "registered_all_4") steps.push("four_end_4_of_4");
    if (deliv.phase === "testing" || deliv.phase === "trial_closing" || deliv.phase === "awaiting_signoff") {
      steps.push("wg_3_peers_trial_started");
    }
    if (deliv.phase === "active") steps.push("wg_3_peers_and_6_lanes_activated");
    if (s2.fiveEndBlackbox?.status === "ready_5_of_5") steps.push("five_end_5_of_5");
    if (deliv.device?.stagedDelivery?.sixLaneReadback?.status === "verified_6_of_6") steps.push("six_lane_6_of_6_verified");
    if (deliv.phase === "awaiting_signoff") steps.push("trial_closed_awaiting_signoff");
    return steps;
  };

  // HARD INVARIANT: NEVER touch router delivery state on already-activated or post-signoff orders!
  // Only allow read-only Feishu group claim sync if the router activated BEFORE the external Feishu group was claimed.
  if (
    deliveryInitial.activatedAt ||
    deliveryInitial.phase === "activating" ||
    deliveryInitial.phase === "active" ||
    deliveryInitial.phase === "stopping" ||
    deliveryInitial.phase === "stopped" ||
    deliveryInitial.phase === "resuming" ||
    deliveryInitial.phase === "frozen"
  ) {
    let postActiveS2 = s2Initial;
    const postActiveContNeedsClaimRefresh =
      postActiveS2.claimStatus === "active_bound" &&
      postActiveS2.groupMenuStatus === "synced" &&
      (!(prevCont.completedSteps ?? []).includes("feishu_group_claim_3_menus") ||
        (prevCont.incompleteItems ?? []).length > 0);
    if (
      deliveryInitial.phase === "active" &&
      postActiveS2.feishuAppIdSha256 &&
      (postActiveContNeedsClaimRefresh ||
        (runtime &&
          (!isStage2DeployConfirmed(postActiveS2.deployStatus) ||
            postActiveS2.claimStatus !== "active_bound" ||
            postActiveS2.groupMenuStatus !== "synced" ||
            (postActiveS2.fourEndRegistration?.status === "registered_all_4" &&
              !postActiveS2.fourEndRegistration.passiveOuterConfigPath &&
              Boolean(runtime.fourEndRemoteTransport)))))
    ) {
      const nowMs = now().getTime();
      const lastSyncMs = lastAutoClaimSyncMsByAccount.get(accountId) ?? 0;
      const immediateTrigger =
        postActiveContNeedsClaimRefresh ||
        trigger === "manual_continue" ||
        trigger === "feishu_claim_receipt" ||
        trigger === "stage2_bind_resources";
      if (immediateTrigger || nowMs - lastSyncMs >= 5_000) {
        if (runtime) {
          lastAutoClaimSyncMsByAccount.set(accountId, nowMs);
          if (!isStage2DeployConfirmed(postActiveS2.deployStatus)) {
            try {
              await deliverSignedUnitToLocalFnosReceiver(db, runtime, accountId, now());
              postActiveS2 = readStage2OrderDeliverySummary(db, accountId) ?? postActiveS2;
              if (isStage2DeployConfirmed(postActiveS2.deployStatus)) {
                actionsTaken.push("post_active_fnos_deploy_verified");
              }
            } catch {}
          }
          if (
            isStage2DeployConfirmed(postActiveS2.deployStatus) &&
            postActiveS2.fourEndRegistration?.status === "registered_all_4" &&
            !postActiveS2.fourEndRegistration.passiveOuterConfigPath &&
            runtime.fourEndRemoteTransport
          ) {
            try {
              await syncStage3FourEndRegistrationLive({ db, runtime, accountId, now: now() });
              postActiveS2 = readStage2OrderDeliverySummary(db, accountId) ?? postActiveS2;
              if (postActiveS2.fourEndRegistration?.passiveOuterConfigPath) {
                actionsTaken.push("post_active_fnos_outer_config_pushed");
              }
            } catch {}
          }
          if (
            isStage2DeployConfirmed(postActiveS2.deployStatus) &&
            (postActiveS2.claimStatus !== "active_bound" || postActiveS2.groupMenuStatus !== "synced") &&
            (runtime.remoteFnosSsh?.retryClaimSyncCommand || runtime.tenantsRoot)
          ) {
            try {
              const syncRes = await retryStage2PostClaimSync({
                db,
                runtime,
                accountId,
                now: now(),
              });
              postActiveS2 = syncRes.summary;
              if (postActiveS2.claimStatus === "active_bound" && postActiveS2.groupMenuStatus === "synced") {
                actionsTaken.push("post_active_claim_sync_active_bound");
              }
            } catch {}
          }
        }
        const nextSteps = computeCompletedSteps(postActiveS2, deliveryInitial);
        const nextIncomplete =
          postActiveS2.claimStatus === "active_bound" && postActiveS2.groupMenuStatus === "synced"
            ? []
            : ["awaiting_feishu_group_claim_and_3_menus"];
        if (
          actionsTaken.length > 0 ||
          JSON.stringify(nextSteps) !== JSON.stringify(prevCont.completedSteps ?? []) ||
          JSON.stringify(nextIncomplete) !== JSON.stringify(prevCont.incompleteItems ?? [])
        ) {
          const nowIso = now().toISOString();
          const updatedCont: Stage3ContinuationSummary = {
            ...prevCont,
            status: "awaiting_signoff",
            stage: "awaiting_signoff",
            lastAction: `auto_progression:${trigger}${actionsTaken.length > 0 ? `(${actionsTaken.join(";")})` : ""}`,
            failureCode: null,
            completedSteps: nextSteps,
            incompleteItems: nextIncomplete,
            updatedAt: nowIso,
          };
          saveStage3ContinuationSummary(db, accountId, updatedCont, nowIso);
          return {
            accountId,
            skippedReason: null,
            phase: deliveryInitial.phase,
            stage: updatedCont.stage ?? null,
            status: updatedCont.status,
            failureCode: null,
            actionsTaken,
            incompleteItems: nextIncomplete,
          };
        }
      }
    }
    return {
      accountId,
      skippedReason: `phase_terminal_${deliveryInitial.phase}`,
      phase: deliveryInitial.phase,
      stage: prevCont.stage ?? null,
      status: prevCont.status,
      failureCode: prevCont.failureCode ?? null,
      actionsTaken,
      incompleteItems: prevCont.incompleteItems ?? [],
    };
  }

  let curS2 = s2Initial;
  let curDelivery = deliveryInitial;
  const activeTrialNotExpired =
    curDelivery.phase === "testing" &&
    Boolean(curDelivery.trial?.deadlineAt) &&
    now().getTime() < Date.parse(curDelivery.trial!.deadlineAt) - 5_000;
  let trialTimedOut = activeTrialNotExpired
    ? false
    : prevCont.trialTimedOut === true || prevCont.status === "closed_incomplete";
  let timeoutIncompleteItems: string[] = trialTimedOut ? [...(prevCont.timeoutIncompleteItems ?? [])] : [];
  let failureCode: string | null = trialTimedOut ? (prevCont.failureCode ?? "auto_trial_timeout_closing") : null;
  let incompleteItems: string[] = [];

  // Phase 1: assigned / claimed -> STRICT prerequisites before autonomous trial_start:
  // 1) XR30 7+18 applied with ALL local secret functions cleared (pendingLocalSecretFunctions === [])
  // 2) Feishu group active_bound + 3 menus synced
  // 3) Real 4-end registration channel configured AND registered 4/4 (NEVER pass when unconfigured!)
  // 4) Both trial runtime and independent 6-lane verifier available (verifiable before opening trial!)
  if (curDelivery.phase === "assigned" || curDelivery.phase === "claimed") {
    const coreAcked = curDelivery.device?.stagedDelivery?.status === "applied_local_verified";
    const supp = curDelivery.device?.stagedDelivery?.standardSupplement;
    const suppAppliedAny =
      !standardEnabled ||
      (supp !== undefined &&
        (supp.status === "applied_durable_ready_pending_independent_six" ||
          supp.status === "applied_pending_local_secrets"));
    const suppPendingCleared =
      !standardEnabled ||
      (supp !== undefined &&
        supp.status === "applied_durable_ready_pending_independent_six" &&
        Array.isArray(supp.pendingLocalSecretFunctions) &&
        supp.pendingLocalSecretFunctions.length === 0 &&
        supp.localSecretsPresence?.wgKeysPresent === true &&
        supp.localSecretsPresence?.wlanPskPresent === true &&
        supp.localSecretsPresence?.alertWebhookPresent === true);
    const deviceApplied = Boolean(curS2.workerKexPopVerified && coreAcked && suppAppliedAny);
    const deviceFullyReadyForAutoTrial = Boolean(curS2.workerKexPopVerified && coreAcked && suppPendingCleared);
    if (
      runtime &&
      isStage2DeployConfirmed(curS2.deployStatus) &&
      (curS2.claimStatus !== "active_bound" || curS2.groupMenuStatus !== "synced") &&
      (runtime.remoteFnosSsh?.retryClaimSyncCommand || runtime.tenantsRoot)
    ) {
      const nowMs = now().getTime();
      const lastSyncMs = lastAutoClaimSyncMsByAccount.get(accountId) ?? 0;
      if (trigger === "manual_continue" || nowMs - lastSyncMs >= 5_000) {
        lastAutoClaimSyncMsByAccount.set(accountId, nowMs);
        try {
          const syncRes = await retryStage2PostClaimSync({
            db,
            runtime,
            accountId,
            now: now(),
          });
          curS2 = syncRes.summary;
          if (curS2.claimStatus === "active_bound" && curS2.groupMenuStatus === "synced") {
            actionsTaken.push("auto_claim_sync_active_bound");
          }
        } catch {
          // Group not claimed yet or fnOS temporarily unreachable; remain safely awaiting claim.
        }
      }
    }
    const hasFeishuBot = Boolean(curS2.feishuAppIdSha256);
    const groupReady = !hasFeishuBot || (curS2.claimStatus === "active_bound" && curS2.groupMenuStatus === "synced");
    const hasFourEndChannel = Boolean(runtime?.fourEndRoots || runtime?.fourEndRemoteTransport);

    if (!deviceApplied) incompleteItems.push("awaiting_device_7_plus_18_ack");
    else if (!suppPendingCleared) {
      incompleteItems.push(
        `pending_local_secrets_not_cleared:${(supp?.pendingLocalSecretFunctions ?? []).join(",") || supp?.status || "unproven"}`,
      );
    }
    if (hasFeishuBot && !groupReady) incompleteItems.push("awaiting_feishu_group_claim_and_3_menus");
    if (!hasFourEndChannel) incompleteItems.push("four_end_channel_unavailable");
    if (!params.runDeliveryCommand) incompleteItems.push("trial_runtime_unavailable");
    if (!params.directActivationWithoutReceiver && !params.verifySixLanes) {
      incompleteItems.push("independent_six_verifier_unavailable");
    }

    // Once device 7+18 is applied and 4-end channel exists, run 4-end registration idempotently.
    if (deviceApplied && hasFourEndChannel && curS2.fourEndRegistration?.status !== "registered_all_4") {
      const c1 = await continueStage3Order({
        db,
        runtimeMasterProvider,
        runtime,
        accountId,
        now: now(),
        actorAdminId,
        runTrialPeerInstall: false,
      });
      actionsTaken.push(`continue_four_end:${c1.stepsExecuted.join(",")}`);
      if (c1.failureCode) failureCode = c1.failureCode;
      curS2 = readStage2OrderDeliverySummary(db, accountId)!;
      curDelivery = readRouterDelivery(db, accountId)!.state;
    }

    const groupReadyAfterFourEnd =
      !curS2.feishuAppIdSha256 || (curS2.claimStatus === "active_bound" && curS2.groupMenuStatus === "synced");
    if (groupReadyAfterFourEnd) {
      incompleteItems = incompleteItems.filter((item) => item !== "awaiting_feishu_group_claim_and_3_menus");
    }
    const fourEndReady =
      hasFourEndChannel &&
      curS2.fourEndRegistration?.status === "registered_all_4" &&
      curS2.fourEndRegistration.registeredCount === 4;
    if (hasFourEndChannel && !fourEndReady) incompleteItems.push("four_end_registration_incomplete");

    if (
      params.directActivationWithoutReceiver === true &&
      deviceFullyReadyForAutoTrial &&
      fourEndReady &&
      curDelivery.phase === "claimed" &&
      params.runDeliveryCommand
    ) {
      const bundleScope = curDelivery.device?.stagedDelivery?.stageBundleSha256 ?? "";
      const actReqId = deterministicUuidFromSeed(
        `stage3-auto-direct-activate:${accountId}:${curDelivery.deliveryId}:${curDelivery.generation}:${bundleScope}`,
      );
      try {
        await params.runDeliveryCommand(accountId, "activate", actReqId, actorAdminId);
        actionsTaken.push("auto_direct_activate");
      } catch (err) {
        failureCode = failureCode ?? (err instanceof TrafficControlDomainError ? err.code : "direct_activate_failed");
        actionsTaken.push(`auto_direct_activate_err:${failureCode}`);
      }
      if (runtime) {
        await refreshStage3FiveEndStatus({ db, runtime, accountId, now: now() });
      }
      curS2 = readStage2OrderDeliverySummary(db, accountId)!;
      curDelivery = readRouterDelivery(db, accountId)!.state;
    } else if (
      deviceFullyReadyForAutoTrial &&
      groupReady &&
      fourEndReady &&
      curDelivery.phase === "claimed" &&
      params.runDeliveryCommand &&
      params.verifySixLanes
    ) {
      const c2 = await continueStage3Order({
        db,
        runtimeMasterProvider,
        runtime,
        accountId,
        now: now(),
        actorAdminId,
        runTrialPeerInstall: true,
        runDeliveryCommand: (id, cmd, reqId, actId) => params.runDeliveryCommand!(id, cmd, reqId, actId),
      });
      actionsTaken.push(`auto_trial_start:${c2.stepsExecuted.join(",")}`);
      if (c2.failureCode) failureCode = c2.failureCode;
      curS2 = readStage2OrderDeliverySummary(db, accountId)!;
      curDelivery = readRouterDelivery(db, accountId)!.state;
    }
  }

  // Phase 2: testing -> refresh 5-end -> verify 6-lane independent witnesses -> close when ALL pass (or safe close on timeout)
  if (curDelivery.phase === "testing" && curDelivery.trial) {
    const activeTrial = curDelivery.trial;
    incompleteItems = [];
    if (runtime) {
      await refreshStage3FiveEndStatus({ db, runtime, accountId, now: now() });
      actionsTaken.push("refresh_five_end");
      curS2 = readStage2OrderDeliverySummary(db, accountId)!;
    }
    const fourEndReady =
      Boolean(runtime?.fourEndRoots || runtime?.fourEndRemoteTransport) &&
      curS2.fourEndRegistration?.status === "registered_all_4" &&
      curS2.fourEndRegistration.registeredCount === 4;
    const fiveEndReady = Boolean(runtime) && curS2.fiveEndBlackbox?.status === "ready_5_of_5";
    const deviceTrialReceiptReady = Boolean(curDelivery.device?.verifiedAt);

    const staged = curDelivery.device?.stagedDelivery;
    let sixLaneReady = staged?.sixLaneReadback?.status === "verified_6_of_6";
    if (
      !sixLaneReady &&
      deviceTrialReceiptReady &&
      staged?.stageBundleSha256 &&
      params.verifySixLanes
    ) {
      try {
        await params.verifySixLanes({
          accountId,
          actorAdminId,
          configurationVersion: curDelivery.configurationVersion,
          requestId: activeTrial.requestId,
          stageBundleSha256: staged.stageBundleSha256,
        });
        actionsTaken.push("verify_staged_six_lanes_ok");
        curDelivery = readRouterDelivery(db, accountId)!.state;
        sixLaneReady = curDelivery.device?.stagedDelivery?.sixLaneReadback?.status === "verified_6_of_6";
      } catch {
        // Independent receiver witnesses not complete yet; never fabricate pass.
      }
    }

    if (!fourEndReady) incompleteItems.push("four_end_registration_incomplete");
    if (!fiveEndReady) incompleteItems.push("five_end_blackbox_not_5_of_5");
    if (!deviceTrialReceiptReady) incompleteItems.push("awaiting_device_trial_receipt");
    if (!sixLaneReady) incompleteItems.push("awaiting_six_lane_independent_witnesses");

    const nowMs = now().getTime();
    const deadlineMs = Date.parse(activeTrial.deadlineAt);
    const startedMs = Date.parse(activeTrial.startedAt);
    const timeoutByDeadline = Number.isFinite(deadlineMs) && nowMs >= deadlineMs - 5_000;
    const timeoutByBound =
      typeof runtime?.autoTrialTimeoutMs === "number" &&
      runtime.autoTrialTimeoutMs > 0 &&
      Number.isFinite(startedMs) &&
      nowMs - startedMs >= runtime.autoTrialTimeoutMs;

    const allTrialChecksPassed = fourEndReady && fiveEndReady && deviceTrialReceiptReady && sixLaneReady;

    if ((allTrialChecksPassed || timeoutByDeadline || timeoutByBound) && params.runDeliveryCommand) {
      if (!allTrialChecksPassed) {
        trialTimedOut = true;
        timeoutIncompleteItems = [...incompleteItems];
        failureCode = "auto_trial_timeout_closing";
      }
      const closeReqId = deterministicUuidFromSeed(
        `stage3-auto-trial-close:${accountId}:${curDelivery.deliveryId}:${curDelivery.generation}:${activeTrial.requestId}`,
      );
      try {
        await params.runDeliveryCommand(accountId, "trial_close", closeReqId, actorAdminId);
        actionsTaken.push(allTrialChecksPassed ? "auto_trial_close_step1" : "auto_trial_timeout_close_step1");
        curDelivery = readRouterDelivery(db, accountId)!.state;
      } catch (err) {
        failureCode = failureCode ?? (err instanceof TrafficControlDomainError ? err.code : "auto_trial_close_failed");
        actionsTaken.push(`auto_trial_close_err:${failureCode}`);
      }
    }
  }

  // Phase 3: trial_closing -> re-run trial_close step 2 with EXACT pendingOperation.requestId until real close confirmed!
  if (
    curDelivery.phase === "trial_closing" &&
    curDelivery.operation?.command === "trial_close" &&
    params.runDeliveryCommand
  ) {
    try {
      await params.runDeliveryCommand(accountId, "trial_close", curDelivery.operation.requestId, actorAdminId);
      actionsTaken.push("auto_trial_close_step2");
      curDelivery = readRouterDelivery(db, accountId)!.state;
    } catch {
      // Independent post-pause refusal witnesses not all ready yet; remain safely paused in trial_closing!
    }
    if (curDelivery.phase === "trial_closing") {
      incompleteItems = [
        ...new Set([
          ...(trialTimedOut ? timeoutIncompleteItems : incompleteItems),
          "awaiting_post_pause_6_refusal_witnesses",
        ]),
      ];
    }
  }

  curS2 = readStage2OrderDeliverySummary(db, accountId)!;
  curDelivery = readRouterDelivery(db, accountId)!.state;
  const completedSteps = computeCompletedSteps(curS2, curDelivery);

  let stage: Stage3ContinuationSummary["stage"];
  let status: Stage3ContinuationSummary["status"];
  if (curDelivery.phase === "active") {
    stage = "awaiting_signoff";
    status = "awaiting_signoff";
    failureCode = null;
    incompleteItems =
      curS2.feishuAppIdSha256 && (curS2.claimStatus !== "active_bound" || curS2.groupMenuStatus !== "synced")
        ? ["awaiting_feishu_group_claim_and_3_menus"]
        : [];
  } else if (curDelivery.phase === "awaiting_signoff") {
    if (trialTimedOut) {
      // Only mark closed_incomplete AFTER real trial_close confirmation finished!
      stage = "closed_incomplete";
      status = "closed_incomplete";
      failureCode = "auto_trial_timeout_incomplete";
      incompleteItems = timeoutIncompleteItems.length > 0 ? timeoutIncompleteItems : ["auto_trial_timeout_incomplete"];
    } else {
      stage = "awaiting_signoff";
      status = "awaiting_signoff";
      failureCode = null;
      incompleteItems = [];
    }
  } else if (curDelivery.phase === "trial_closing") {
    // Keep auto_advancing while trial_closing even on timeout so async close readback is NEVER dropped!
    stage = "trial_closing";
    status = "auto_advancing";
    if (trialTimedOut) {
      failureCode = "auto_trial_timeout_closing";
    }
  } else if (curDelivery.phase === "testing") {
    stage = "verifying_six_and_five_end";
    status = "auto_advancing";
  } else if (curS2.fourEndRegistration?.status === "registered_all_4") {
    stage = "staging_and_four_end";
    status = incompleteItems.length > 0 ? "awaiting_prerequisites" : "auto_advancing";
  } else {
    stage = "awaiting_device_and_group";
    status = failureCode ? "partial_failed" : "awaiting_prerequisites";
  }

  const nowIso = now().toISOString();
  const nextSummary: Stage3ContinuationSummary = {
    status,
    autoProgressionEnabled: true,
    actorAdminId,
    stage,
    ...(trialTimedOut ? { trialTimedOut: true, timeoutIncompleteItems } : {}),
    lastAction: `auto_progression:${trigger}${actionsTaken.length > 0 ? `(${actionsTaken.join(";")})` : ""}`,
    failureCode,
    completedSteps,
    incompleteItems,
    updatedAt: nowIso,
  };
  saveStage3ContinuationSummary(db, accountId, nextSummary, nowIso);

  return {
    accountId,
    skippedReason: null,
    phase: curDelivery.phase,
    stage,
    status,
    failureCode,
    actionsTaken,
    incompleteItems,
  };
}

/**
 * Replaces the XR30 device on the SAME order (G1 -> G2):
 * - Preserves exact same account, 6-lane bindings/slots, deliveryId, isolated_menu_port, Feishu app & claimed group!
 * - Atomically bumps generation (G1 -> G2), configurationVersion, deploy_revision, and worker_key_version!
 * - Retires old G1 inventory device, assigns new G2 device, re-arms auto-continuation, and pushes signed update
 *   to fnOS so the shared worker gateway immediately rejects G1 requests!
 */
export async function replaceStage3OrderDevice(params: {
  readonly db: DatabaseConnection;
  readonly runtimeMasterProvider?: TrustedXr30RuntimeMasterProvider | null;
  readonly runtime?: Stage2LocalDeployRuntimeConfig | null;
  readonly accountId: number;
  readonly newInventoryDeviceId: string;
  readonly now: Date;
  readonly actorAdminId: number;
}): Promise<{
  readonly summary: Stage2OrderDeliverySummary;
  readonly previousGeneration: number;
  readonly newGeneration: number;
  readonly newWorkerKeyVersion: number;
  readonly newDeviceId: string;
}> {
  const { db, runtimeMasterProvider, runtime, accountId, now, actorAdminId } = params;
  const newInvDevId = params.newInventoryDeviceId.trim();
  const nowIso = now.toISOString();

  let previousGeneration = 0;
  let newGeneration = 0;
  let newWorkerKeyVersion = 0;
  let newDeviceId = "";
  let hasFeishuApp = false;

  db.transaction(() => {
    const s2Row = db
      .prepare("SELECT * FROM stage2_oneclick_deliveries WHERE account_id = ? LIMIT 1")
      .all(accountId)[0] as
      | {
          readonly account_id: number;
          readonly client_id: string;
          readonly delivery_id: string;
          readonly generation: number;
          readonly deploy_revision: number;
          readonly worker_key_version: number;
          readonly inventory_device_id: string | null;
          readonly feishu_app_id_sha256: string | null;
        }
      | undefined;
    if (!s2Row) throw new TrafficControlDomainError(404, "stage2_delivery_not_found");
    if (s2Row.inventory_device_id === newInvDevId) {
      throw new TrafficControlDomainError(409, "device_already_assigned_to_order");
    }

    const newDev = db
      .prepare("SELECT * FROM xr30_device_inventory WHERE device_id = ? LIMIT 1")
      .all(newInvDevId)[0] as
      | {
          readonly device_id: string;
          readonly device_commitment: string;
          readonly device_worker_kex_public_key: string;
          readonly status: string;
          readonly assigned_account_id: number | null;
        }
      | undefined;
    if (!newDev) throw new TrafficControlDomainError(404, "xr30_inventory_device_not_found");
    if (newDev.status !== "available" || newDev.assigned_account_id !== null) {
      throw new TrafficControlDomainError(409, "xr30_inventory_device_already_assigned");
    }

    const deliveryEntry = readRouterDelivery(db, accountId);
    const bound = readBoundRouterPlan(db, accountId, now.getTime());
    if (!deliveryEntry || !bound) {
      throw new TrafficControlDomainError(409, "router_delivery_not_ready");
    }
    if (deliveryEntry.state.activatedAt) {
      throw new TrafficControlDomainError(409, "cannot_replace_device_on_activated_order");
    }

    previousGeneration = bound.lease.generation;
    const oldLeaseRow = db
      .prepare("SELECT generation, request_id, request_digest, binding_plan_json FROM router_slot_leases WHERE generation = ? LIMIT 1")
      .all(previousGeneration)[0] as
      | {
          readonly generation: number;
          readonly request_id: string;
          readonly request_digest: string;
          readonly binding_plan_json: string;
        }
      | undefined;
    if (!oldLeaseRow) throw new TrafficControlDomainError(409, "router_slot_lease_missing");

    const oldClaims = db
      .prepare("SELECT kind, scope, slot, exclusive FROM router_slot_claims WHERE generation = ?")
      .all(previousGeneration) as Array<{
      readonly kind: string;
      readonly scope: string;
      readonly slot: string;
      readonly exclusive: number;
    }>;

    // Strip stale G1 pairedPeers from binding_plan_json while preserving exact same 6 slots & WG IPs!
    const parsedPlan = JSON.parse(oldLeaseRow.binding_plan_json) as Record<string, unknown>;
    delete parsedPlan.pairedPeers;
    const cleanedPlanJson = JSON.stringify(parsedPlan);

    // Move lease to next monotonic generation atomically without reallocating any slots
    db.prepare("DELETE FROM router_slot_claims WHERE generation = ?").run(previousGeneration);
    db.prepare("UPDATE router_slot_leases SET account_id = NULL, state = 'released', updated_at = ? WHERE generation = ?").run(
      nowIso,
      previousGeneration,
    );
    const insLease = db
      .prepare(
        `INSERT INTO router_slot_leases (request_id, request_digest, account_id, state, binding_plan_json, created_at, updated_at)
         VALUES (?, ?, ?, 'ready', ?, ?, ?)`,
      )
      .run(
        `${oldLeaseRow.request_id}:rep:${randomBytes(4).toString("hex")}`,
        oldLeaseRow.request_digest,
        accountId,
        cleanedPlanJson,
        nowIso,
        nowIso,
      );
    newGeneration = Number(insLease.lastInsertRowid);
    if (!Number.isSafeInteger(newGeneration) || newGeneration <= previousGeneration) {
      throw new TrafficControlDomainError(409, "router_generation_bump_failed");
    }
    const insClaim = db.prepare(
      "INSERT INTO router_slot_claims (generation, kind, scope, slot, exclusive) VALUES (?, ?, ?, ?, ?)",
    );
    for (const c of oldClaims) {
      insClaim.run(newGeneration, c.kind, c.scope, c.slot, c.exclusive);
    }

    // Recompute configurationVersion for new generation while preserving the EXACT SAME deliveryId & 6 legs!
    const computedPlan = createRouterActivationPlan(db, accountId, bound.plan.legs, nowIso, true);
    const nextConfigVersion = computedPlan.configurationVersion;
    recordTrafficEvent(db, {
      eventType: "router_plan_ready",
      accountId,
      actorAdminId,
      summary: deliveryEntry.state.deliveryId,
      details: {
        routerActivation: {
          deliveryId: deliveryEntry.state.deliveryId,
          configurationVersion: nextConfigVersion,
          blueprintRevision: ROUTER_BLUEPRINT_REVISION,
          legs: bound.plan.legs,
        },
        replacedFromGeneration: previousGeneration,
        generation: newGeneration,
      },
      createdAt: nowIso,
    });

    // Retire old G1 inventory device & assign new G2 inventory device
    if (s2Row.inventory_device_id) {
      db.prepare(
        "UPDATE xr30_device_inventory SET status = 'retired', assigned_account_id = NULL, updated_at = ? WHERE device_id = ?",
      ).run(nowIso, s2Row.inventory_device_id);
    }
    db.prepare(
      "UPDATE xr30_device_inventory SET status = 'assigned', assigned_account_id = ?, worker_kex_pop_verified = 0, updated_at = ? WHERE device_id = ?",
    ).run(accountId, nowIso, newInvDevId);

    // Save fresh router_delivery_state at G2 with new device credential commitment (keeping same deliveryId!)
    newDeviceId = randomUUID();
    const expiresAt = new Date(now.getTime() + 48 * 60 * 60 * 1000).toISOString();
    const nextState = {
      accountId,
      generation: newGeneration,
      deliveryId: deliveryEntry.state.deliveryId,
      configurationVersion: nextConfigVersion,
      phase: "assigned" as const,
      device: {
        id: newDeviceId,
        credentialSha256: newDev.device_commitment,
        expiresAt,
      },
    };
    recordTrafficEvent(db, {
      eventType: ROUTER_DELIVERY_EVENT,
      accountId,
      actorAdminId,
      summary: `${deliveryEntry.state.deliveryId}:assigned:g${newGeneration}`,
      details: nextState,
      createdAt: nowIso,
    });
    revokeDeviceKeyPairingChallenge(db, accountId);

    // Update stage2_oneclick_deliveries monotonically (preserving Feishu app, group binding, menu, port!)
    newWorkerKeyVersion = (s2Row.worker_key_version || 1) + 1;
    const nextDeployRev = Math.max(s2Row.deploy_revision + 1, 1);
    hasFeishuApp = s2Row.feishu_app_id_sha256 !== null;
    db.prepare(
      `UPDATE stage2_oneclick_deliveries
       SET generation = ?, deploy_revision = ?, worker_key_version = ?,
           inventory_device_id = ?, device_worker_kex_public_key = ?,
           deploy_status = CASE WHEN feishu_app_id_sha256 IS NOT NULL THEN 'pending' ELSE deploy_status END,
           deploy_reason = NULL,
           updated_at = ?
       WHERE account_id = ?`,
    ).run(
      newGeneration,
      nextDeployRev,
      newWorkerKeyVersion,
      newInvDevId,
      newDev.device_worker_kex_public_key,
      nowIso,
      accountId,
    );
  }).immediate();

  // Re-arm Stage 3 auto-continuation for G2 pairing
  armStage3AutoStageContinuationIfReady(
    db,
    runtimeMasterProvider,
    runtime,
    accountId,
    now,
    actorAdminId,
  );

  // Immediately push signed Ed25519 deploy unit to fnOS to bump generation & worker gateway route to G2
  if (hasFeishuApp && runtime) {
    await deliverSignedUnitToLocalFnosReceiver(db, runtime, accountId, now);
  }

  return {
    summary: readStage2OrderDeliverySummary(db, accountId)!,
    previousGeneration,
    newGeneration,
    newWorkerKeyVersion,
    newDeviceId,
  };
}

export async function resetTimedOutStage3TrialForSameOrder(params: {
  readonly db: DatabaseConnection;
  readonly routerRuntime: RouterOnboardingRuntime;
  readonly accountId: number;
  readonly now: () => Date;
  readonly actorAdminId: number;
}): Promise<{
  readonly delivery: ReturnType<typeof readRouterDelivery>;
  readonly summary: Stage2OrderDeliverySummary;
}> {
  const { db, routerRuntime, accountId, now, actorAdminId } = params;
  await resetTimedOutRouterTrialToClaimed(db, routerRuntime, accountId, now, actorAdminId);
  const s2 = readStage2OrderDeliverySummary(db, accountId);
  if (!s2) throw new TrafficControlDomainError(404, "stage2_delivery_not_found");
  const prev = s2.stage3Continuation;
  const nowIso = now().toISOString();
  const nextCont: Stage3ContinuationSummary = {
    status: "auto_advancing",
    stage: "staging_and_four_end",
    autoProgressionEnabled: true,
    actorAdminId,
    lastAction: "same_order_timed_out_trial_reset",
    completedSteps: prev?.completedSteps?.filter((s) => s !== "wg_3_peers_trial_started" && s !== "trial_closed_awaiting_signoff") ?? [
      "one_click_provision",
    ],
    incompleteItems: [],
    failureCode: null,
    updatedAt: nowIso,
    trialTimedOut: false,
    timeoutIncompleteItems: [],
  };
  db.prepare(
    "UPDATE stage2_oneclick_deliveries SET stage3_continuation_json = ?, updated_at = ? WHERE account_id = ?",
  ).run(JSON.stringify(nextCont), nowIso, accountId);
  return {
    delivery: readRouterDelivery(db, accountId),
    summary: readStage2OrderDeliverySummary(db, accountId)!,
  };
}
