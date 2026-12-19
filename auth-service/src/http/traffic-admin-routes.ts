import { execFile as execFileCb } from "node:child_process";
import { createHash, timingSafeEqual } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const execFileAsync = promisify(execFileCb);
import { readRouterDelivery, type RouterDeliveryCommand, type RouterDeliveryState } from "../traffic/router-onboarding-state.js";
import { readRouterMeterAuth } from "../traffic/traffic-service.js";
import { readBoundRouterPlan, readRouterActivations, type ReadRouterDeviceObservation } from "../traffic/router-device-activation.js";
import {
  buildSanitizedFleetOverview,
  importSanitizedFleetInventory,
  ingestFleetPassiveReceipts,
} from "../traffic/field-fleet-inventory.js";
import type { TrustedResidentialInventoryConfig } from "../traffic/router-management-jump.js";
import {
  acknowledgeRouterStagedDelivery,
  acknowledgeRouterStandardSupplementDelivery,
  armRouterDeliveryAutoStageContinuation,
  assignRouterDevice,
  claimRouterDevice,
  fetchRouterStagedDeliveryBundle,
  fetchRouterStandardSupplementBundle,
  issueRouterDeviceTrialChallenge,
  queueRouterStagedDelivery,
  queueRouterStandardSupplementDelivery,
  recordRouterDeliveryAutoStageContinuationOutcome,
  reportRouterDevice,
  revokeRouterDevice,
  rotateExpiredStockSampleDeviceCredential,
  routerDeliverySummary,
  runRouterDeliveryCommand,
  verifyRouterStagedSixLaneReadback,
  type RouterDeviceBundleReader,
  type RouterOnboardingRuntime,
} from "../traffic/router-onboarding.js";
import { stageXr30StandardSupplementForVerifiedOrder } from "../traffic/router-xr30-standard-sample.js";
import type { ReadLocalIndependentTrialChecks } from "../traffic/router-local-trial-runtime.js";
import {
  stageBoundRouterOrderFromMaster,
  type TrustedXr30RuntimeMasterProvider,
} from "../traffic/router-runtime-master.js";
import type {
  FastifyInstance,
  FastifyReply,
  FastifyRequest,
} from "fastify";
import { isIP } from "node:net";
import { TLSSocket } from "node:tls";

import type { DatabaseConnection } from "../db.js";
import type { MonitorTargetCatalog } from "../monitor/target-catalog.js";
import { readPaymentSession } from "../payment/http-auth.js";
import type { TokenHmacKeyring } from "../session/session-token.js";
import { runTrafficPollTick } from "../traffic/traffic-poller.js";
import { parseRouterTopologySelection } from "../traffic/router-topology.js";
import {
  __trafficInternal,
  addBindingToTrafficAccount,
  addTrafficAccountTopup,
  applyPendingNodeRoutesNow,
  createManagedTrafficAccount,
  createXuiNode,
  deleteTrafficAccount,
  deleteXuiNode,
  deliverTrafficAccountToBuyer,
  ensureOrRotateTrafficAccountSubToken,
  extendTrafficAccountExpiry,
  fetchTrafficBindingShareLinks,
  getTrafficControlSettings,
  getXuiNodePanelUrl,
  hydrateNodeTopologiesIfUncached,
  importSelectedTrafficAccounts,
  listLinkableServicesAndGrants,
  listResidentialExitTopologies,
  listTrafficAccounts,
  listTrafficControlEvents,
  listXuiNodeProvisioningOptions,
  listXuiNodes,
  removeBindingFromTrafficAccount,
  resetTrafficAccountCycle,
  resetTrafficCircuitBreaker,
  resolveAggregatedTrafficSubscription,
  rollbackLatestNodeRoutingSnapshot,
  scanNodesForImport,
  searchClientsAcrossNodes,
  setTrafficAccountManualEnable,
  testXuiNodeConnection,
  TrafficControlDomainError,
  updateTrafficAccount,
  updateTrafficBinding,
  updateTrafficBindingComment,
  updateTrafficControlSettings,
  updateXuiNode,
  upsertResidentialExitNote,
  type AddTrafficLegInput,
  type DeliverToBuyerInput,
  type EnforceMode,
  type ImportTrafficAccountGroupInput,
  type TrafficBindingRole,
} from "../traffic/traffic-service.js";
import {
  buildClashMetaSubscriptionYaml,
  detectSubscriptionFormat,
} from "../traffic/clash-sub.js";
import {
  collectEnabledRelayWhitelistIps,
  deleteResidentialExit,
  detectResidentialExitEgressIp,
  extractResidentialExitsFromNodes,
  generateResidentialInitScript,
  importResidentialExitsBatch,
  inspectResidentialExitsIpIntel,
  listResidentialExitPool,
  oneClickProvisionResidentialLine,
  probeResidentialExitsHealth,
  replaceResidentialExitEndpoint,
  switchNon443InboundPortResidentialExit,
  syncResidentialExitToNodes,
  updateResidentialExitHost,
  updateResidentialExitMeta,
  upgradeResidentialHostWithBundle,
  type IpIntelBatchLookup,
  type OneClickProvisionExitSource,
  type OneClickProvisionMode,
  type OneClickProvisionPreset,
  type ResidentialAllocationMode,
  type ResidentialPurityStatus,
} from "../traffic/residential-exit-service.js";
import {
  createHttpTrafficWebhookSender,
  HttpXuiClient,
  type TrafficWebhookSender,
  type XuiClient,
} from "../traffic/xui-client.js";
import {
  admitVerifiedStockSampleOrder,
  assertStockSampleApprovedCommitment,
  assertStockSamplePlacedKeysMatch,
  assertStockSamplePreflightKeysMatch,
  matchSealedStockSampleUiOneClickPayload,
  stockSampleStandbyExitId,
  type StockSampleAdmissionRequestCorrelation,
  type TrustedStockSampleAdmissionEvidence,
} from "../traffic/router-stock-sample-admission.js";
import {
  readLiveGuardianSampleStatus,
  syncLiveGuardianSampleProvisionAll,
  type LiveGuardianSyncOutcomeStatus,
  type TrustedLiveGuardianSampleBridge,
} from "../traffic/live-guardian-sample-bridge.js";
import {
  bindResourcesToExistingStage2Order,
  computeOneClickBusinessPayloadSha256,
  ingestSignedGroupClaimReceipt,
  initializeStage2OneClickDelivery,
  listFeishuAppPool,
  listXr30DeviceInventory,
  lookupStage2RequestIdempotency,
  mintWarehouseXr30EnrollToken,
  readStage2OrderDeliverySummary,
  registerFeishuAppPool,
  registerXr30DeviceInventory,
  reissueStage2GroupClaimCode,
  resolveAssignedXr30DeviceDelivery,
  retireStage2TenantOnFnos,
  retryStage2PostClaimSync,
  stageFeishuAppPoolCredentialToFnos,
  updateAuthenticatedXr30DeviceTailscaleIp,
  verifyWarehouseXr30EnrollToken,
  type Stage2LocalDeployRuntimeConfig,
} from "../traffic/stage2-oneclick-delivery.js";
import {
  advanceStage3AutonomousOrderProgression,
  armStage3AutoStageContinuationIfReady,
  armStage3AutonomousProgression,
  computeStage3ContinuationScopeDigest,
  continueStage3Order,
  listAutonomousStage3PendingAccountIds,
  replaceStage3OrderDevice,
  stage3StageDeviceConfigsForOrder,
} from "../traffic/stage3-delivery-orchestrator.js";
import type { RuntimeEnvironment } from "../config.js";
import { verifyCsrfToken } from "./csrf.js";

export interface InstalledReadonlyOrderLock {
  readonly accountId: number;
  readonly deliveryId: string;
  readonly generation: number;
  readonly deviceId: string;
  readonly clientId: string;
}

export interface TrafficAdminHttpDependencies {
  readonly database: DatabaseConnection;
  readonly tokenHmacKeyring: TokenHmacKeyring;
  readonly encKeyring: TokenHmacKeyring;
  readonly deliveryEncKeyring?: TokenHmacKeyring | null;
  readonly csrfSigningKey: Buffer;
  readonly xuiClient?: XuiClient;
  readonly readRouterDeviceObservation?: ReadRouterDeviceObservation;
  readonly routerOnboarding?: {
    readonly runtime?: RouterOnboardingRuntime;
    readonly prepareDeviceBundle?: RouterDeviceBundleReader;
    readonly deviceKeyPairingEnabled?: boolean;
    readonly xr30RuntimeMasterProvider?: TrustedXr30RuntimeMasterProvider | null;
    readonly readLocalIndependentTrialChecks?: ReadLocalIndependentTrialChecks;
    // An authenticated, separately configured device transport. Request
    // headers cannot authorize the transport themselves.
    readonly authorizeDeviceTransport: (request: FastifyRequest) => boolean | Promise<boolean>;
  };
  readonly webhookSender?: TrafficWebhookSender;
  readonly ipIntelLookup?: IpIntelBatchLookup;
  readonly monitorTargetCatalog?: MonitorTargetCatalog | null;
  readonly publicWebOrigin?: string;
  readonly allowLocalLoopback?: boolean;
  readonly noRemoteWrites?: boolean;
  readonly nodeEnv?: RuntimeEnvironment;
  readonly stockSampleAdmissionEvidence?: TrustedStockSampleAdmissionEvidence | null;
  readonly liveGuardianSampleBridge?: TrustedLiveGuardianSampleBridge | null;
  readonly stage2Delivery?: Stage2LocalDeployRuntimeConfig | null;
  readonly managedResidentialInventory?: TrustedResidentialInventoryConfig;
  readonly installedReadonlyLock?: InstalledReadonlyOrderLock;
  readonly now?: () => Date;
}

export function authorizeRouterDeviceDirectTls(localAddress: string, peerAddress: string) {
  if (isIP(localAddress) !== 4 || isIP(peerAddress) !== 4 || localAddress === "0.0.0.0" || peerAddress === "0.0.0.0") {
    throw new Error("An explicit IPv4 device and dedicated ingress are required");
  }
  return (request: FastifyRequest): boolean => {
    const socket = request.raw.socket;
    return socket instanceof TLSSocket && socket.encrypted && socket.getProtocol() === "TLSv1.3" &&
      socket.localAddress === localAddress && socket.remoteAddress === peerAddress;
  };
}

/**
 * Multi-customer production router device transport authorizer:
 * - Accepts direct TLSv1.3 connections from any customer router IP (optional `localAddress` bind check), OR
 * - Accepts local reverse-proxy loopback ingress (`127.0.0.1` / `::1`) when `allowReverseProxyLoopback` is true
 *   and upstream Nginx/Caddy terminated HTTPS (`x-forwarded-proto: https`).
 * Every device endpoint independently enforces constant-time pairing token + X25519 key possession verification.
 */
export function authorizeRouterDeviceAuthenticatedTransport(options?: {
  readonly localAddress?: string;
  readonly allowReverseProxyLoopback?: boolean;
}) {
  const expectedLocal = options?.localAddress?.trim() || "";
  const allowProxyLoopback = options?.allowReverseProxyLoopback === true;
  return (request: FastifyRequest): boolean => {
    const socket = request.raw.socket;
    if (socket instanceof TLSSocket && socket.encrypted && socket.getProtocol() === "TLSv1.3") {
      if (expectedLocal && socket.localAddress !== expectedLocal) {
        return false;
      }
      return true;
    }
    if (allowProxyLoopback) {
      const remote = (socket.remoteAddress ?? "").replace(/^::ffff:/, "");
      if (remote === "127.0.0.1" || remote === "::1") {
        const fwdProto = String(request.headers["x-forwarded-proto"] ?? "")
          .split(",")[0]
          ?.trim()
          .toLowerCase();
        return fwdProto === "https";
      }
    }
    return false;
  };
}

interface AdminIdentity {
  readonly userId: number;
  readonly email: string;
  readonly sessionTokenHash: string;
}

type AdminAuthOutcome =
  | { readonly ok: true; readonly admin: AdminIdentity }
  | {
      readonly ok: false;
      readonly statusCode: 401 | 403 | 503;
      readonly code: string;
    };

function errorBody(code: string): { readonly error: { readonly code: string } } {
  return { error: { code } };
}

function setNoStore(reply: FastifyReply): void {
  void reply.header("Cache-Control", "no-store");
}

function plainObject(body: unknown): Record<string, unknown> | null {
  return typeof body === "object" && body !== null && !Array.isArray(body)
    ? (body as Record<string, unknown>)
    : null;
}

function positiveId(value: string): number | null {
  if (!/^[1-9][0-9]*$/.test(value)) return null;
  const parsed = Number(value);
  return Number.isSafeInteger(parsed) ? parsed : null;
}

function authorizeAdmin(
  request: FastifyRequest,
  dependencies: TrafficAdminHttpDependencies,
): AdminAuthOutcome {
  let session;
  try {
    session = readPaymentSession(request, dependencies);
  } catch {
    return {
      ok: false,
      statusCode: 503,
      code: "traffic_control_unavailable",
    };
  }
  if (session === null) {
    return { ok: false, statusCode: 401, code: "unauthorized" };
  }
  if (session.principal.role !== "admin") {
    return { ok: false, statusCode: 403, code: "forbidden" };
  }
  return {
    ok: true,
    admin: {
      userId: session.principal.userId,
      email: session.principal.email,
      sessionTokenHash: session.sessionTokenHash,
    },
  };
}

function verifyAdminCsrf(
  request: FastifyRequest,
  dependencies: TrafficAdminHttpDependencies,
  sessionTokenHash: string,
): boolean {
  return verifyCsrfToken(
    dependencies.csrfSigningKey,
    sessionTokenHash,
    request.headers["x-csrf-token"],
  );
}

function domainErrorReply(
  error: unknown,
  reply: FastifyReply,
): FastifyReply {
  if (error instanceof TrafficControlDomainError) {
    return reply.code(error.statusCode).send(errorBody(error.code));
  }
  return reply.code(503).send(errorBody("traffic_control_unavailable"));
}

export function registerTrafficAdminHttpRoutes(
  app: FastifyInstance,
  dependencies: TrafficAdminHttpDependencies,
): void {
  const allowLocalLoopback = dependencies.allowLocalLoopback === true;
  const noRemoteWrites = dependencies.noRemoteWrites === true;
  const baseXuiClient =
    dependencies.xuiClient ?? new HttpXuiClient({ allowLocalLoopback });
  const xuiClient: XuiClient = noRemoteWrites
    ? new Proxy(baseXuiClient, {
        get(target, prop, receiver) {
          if (prop === "readResidentialManagementPackageContext") {
            return Reflect.get(target, prop, receiver);
          }
          const value = Reflect.get(target, prop, receiver);
          if (typeof value === "function") {
            return async () => {
              throw new TrafficControlDomainError(409, "remote_writes_disabled");
            };
          }
          return value;
        },
      })
    : baseXuiClient;
  const onboarding = dependencies.routerOnboarding;
  const prepareDeviceBundle = onboarding?.prepareDeviceBundle ?? onboarding?.runtime?.prepareDeviceBundle.bind(onboarding.runtime);
  const baseWebhookSender =
    dependencies.webhookSender ??
    createHttpTrafficWebhookSender({ allowLocalLoopback });
  const webhookSender: TrafficWebhookSender = noRemoteWrites
    ? async () => {
        throw new TrafficControlDomainError(409, "remote_writes_disabled");
      }
    : baseWebhookSender;

  const blockIfNoRemoteWrites = (reply: FastifyReply): boolean => {
    if (!noRemoteWrites) return false;
    void reply.code(409).send(errorBody("remote_writes_disabled"));
    return true;
  };

  const serviceOptions = {
    database: dependencies.database,
    encKeyring: dependencies.encKeyring,
    ...(dependencies.deliveryEncKeyring !== undefined
      ? { deliveryEncKeyring: dependencies.deliveryEncKeyring }
      : {}),
    xuiClient,
    webhookSender,
    ...(dependencies.ipIntelLookup !== undefined
      ? { ipIntelLookup: dependencies.ipIntelLookup }
      : {}),
    monitorTargetCatalog: dependencies.monitorTargetCatalog ?? null,
    ...(dependencies.publicWebOrigin !== undefined
      ? { publicWebOrigin: dependencies.publicWebOrigin }
      : {}),
    allowLocalLoopback,
    ...(dependencies.now !== undefined ? { now: dependencies.now } : {}),
  };

  function parseDeliverToBuyerBody(raw: unknown): DeliverToBuyerInput | null {
    const obj = plainObject(raw);
    if (obj === null || typeof obj.enabled !== "boolean") return null;
    if (
      obj.monitorTargetKey !== undefined &&
      obj.monitorTargetKey !== null &&
      typeof obj.monitorTargetKey !== "string"
    ) {
      return null;
    }
    if (obj.lineLabel !== undefined && typeof obj.lineLabel !== "string") {
      return null;
    }
    if (obj.allowUnbound !== undefined && typeof obj.allowUnbound !== "boolean") {
      return null;
    }
    return {
      enabled: obj.enabled,
      ...(obj.monitorTargetKey !== undefined
        ? { monitorTargetKey: obj.monitorTargetKey }
        : {}),
      ...(obj.lineLabel !== undefined ? { lineLabel: obj.lineLabel } : {}),
      ...(obj.allowUnbound !== undefined
        ? { allowUnbound: obj.allowUnbound }
        : {}),
    };
  }

  const deliveryClock = dependencies.now ?? (() => new Date());
  const installedReadonlyLock = dependencies.installedReadonlyLock ?? null;
  if (installedReadonlyLock !== null && (dependencies.nodeEnv === "production" || !noRemoteWrites)) {
    throw new TrafficControlDomainError(403, "installed_readonly_mode_disallowed");
  }
  const runtimeMasterProvider = onboarding?.xr30RuntimeMasterProvider ?? null;
  const liveGuardianSampleBridge =
    dependencies.nodeEnv !== "production" && noRemoteWrites
      ? dependencies.liveGuardianSampleBridge ?? null
      : null;
  const computeLiveGuardianScopeDigest = (): string => {
    if (!liveGuardianSampleBridge) return "none";
    return createHash("sha256")
      .update(
        JSON.stringify({
          liveGuardianHome: liveGuardianSampleBridge.liveGuardianHome,
          onboardScriptPath: liveGuardianSampleBridge.onboardScriptPath,
          isolatedMenuPort: liveGuardianSampleBridge.isolatedMenuPort,
          chatIdSha256: liveGuardianSampleBridge.chatIdSha256,
          existingBindings: liveGuardianSampleBridge.existingBindings,
        }),
      )
      .digest("hex");
  };
  const checkAutoStageContinuationRuntimeReady = ():
    | { readonly ok: true }
    | { readonly ok: false; readonly statusCode: 403 | 409; readonly code: string } => {
    if (dependencies.nodeEnv === "production" || !noRemoteWrites) {
      return { ok: false, statusCode: 403, code: "router_auto_stage_continuation_disabled" };
    }
    if (!prepareDeviceBundle) {
      return { ok: false, statusCode: 409, code: "router_onboarding_runtime_unavailable" };
    }
    if (!runtimeMasterProvider) {
      return { ok: false, statusCode: 409, code: "router_clone_master_missing" };
    }
    if (runtimeMasterProvider.standardProfile?.enabled !== true) {
      return { ok: false, statusCode: 409, code: "router_standard_profile_disabled" };
    }
    if (!liveGuardianSampleBridge) {
      return { ok: false, statusCode: 409, code: "live_guardian_sample_bridge_disabled" };
    }
    return { ok: true };
  };
  const executeAuthorizedStageMasterAndGuardian = async (
    accountId: number,
    currentDelivery: RouterDeliveryState,
    actorAdminId: number,
  ) => {
    if (!runtimeMasterProvider) {
      throw new TrafficControlDomainError(409, "router_clone_master_missing");
    }
    if (installedReadonlyLock !== null) {
      if (
        accountId !== installedReadonlyLock.accountId ||
        currentDelivery.deliveryId.toLowerCase() !== installedReadonlyLock.deliveryId.toLowerCase() ||
        currentDelivery.generation !== installedReadonlyLock.generation ||
        currentDelivery.activatedAt !== undefined ||
        currentDelivery.device?.id !== installedReadonlyLock.deviceId
      ) {
        throw new TrafficControlDomainError(409, "installed_readonly_scope_mismatch");
      }
    }
    assertStockSamplePlacedKeysMatch(
      dependencies.database,
      accountId,
      currentDelivery.generation,
      currentDelivery.device?.pairedKeys,
      currentDelivery.device?.credentialSha256,
    );
    const stageNow = deliveryClock();
    const existingDevice = currentDelivery.device;
    const existingStaged = existingDevice?.stagedDelivery;
    const existingSupp = existingStaged?.standardSupplement;
    const HEX_64 = /^[a-f0-9]{64}$/;
    const coreAlreadyApplied =
      existingDevice !== undefined &&
      existingDevice.claimedAt !== undefined &&
      existingDevice.preflightReportedAt !== undefined &&
      existingDevice.pairedKeys !== undefined &&
      existingDevice.pairedKeysVerifiedAt !== undefined &&
      existingDevice.credentialRenewal === undefined &&
      existingStaged !== undefined &&
      existingStaged.status === "applied_local_verified" &&
      existingStaged.acknowledgedAt !== undefined &&
      existingStaged.appliedFileCount === 7 &&
      existingStaged.rolledBack !== true &&
      HEX_64.test(existingStaged.stageBundleSha256) &&
      HEX_64.test(existingStaged.masterSha256) &&
      HEX_64.test(existingStaged.overlaySha256);
    const standardProfileEnabled = runtimeMasterProvider.standardProfile?.enabled === true;
    const standardAlreadyApplied =
      !standardProfileEnabled ||
      (existingSupp !== undefined &&
        (existingSupp.status === "applied_pending_local_secrets" ||
          existingSupp.status === "applied_durable_ready_pending_independent_six") &&
        existingSupp.acknowledgedAt !== undefined &&
        existingSupp.rolledBack !== true &&
        existingSupp.protectedPathsUntouched === true &&
        existingSupp.tailscaleAndNftUntouched === true &&
        HEX_64.test(existingSupp.supplementBundleSha256) &&
        HEX_64.test(existingSupp.orderBindingCommitment) &&
        Number.isSafeInteger(existingSupp.fileCount) &&
        existingSupp.fileCount > 0);

    if (coreAlreadyApplied && standardAlreadyApplied && existingDevice && existingStaged) {
      // Verify same-generation bound router plan BEFORE read-only return (never bypass same-gen checks).
      const boundPlan = readBoundRouterPlan(dependencies.database, accountId, stageNow.getTime());
      if (
        !boundPlan ||
        boundPlan.lease.state !== "ready" ||
        boundPlan.lease.generation !== currentDelivery.generation ||
        boundPlan.plan.deliveryId !== currentDelivery.deliveryId ||
        boundPlan.plan.configurationVersion !== currentDelivery.configurationVersion
      ) {
        throw new TrafficControlDomainError(409, "router_delivery_stale");
      }

      // Already applied for this generation: NEVER re-stage, re-sign with newer master, or re-queue!
      let liveGuardianStatus: LiveGuardianSyncOutcomeStatus | "pending_unverified_readonly" | undefined;
      if (liveGuardianSampleBridge) {
        const lgPreview = readLiveGuardianSampleStatus(
          dependencies.database,
          liveGuardianSampleBridge,
          accountId,
          stageNow,
        );
        if (lgPreview?.bindingConflictCode) {
          throw new TrafficControlDomainError(409, lgPreview.bindingConflictCode);
        }
        if (
          lgPreview?.bindingMode === "adopted_existing_readonly" &&
          lgPreview.status !== "readback_mismatch" &&
          (installedReadonlyLock === null ||
            (lgPreview.clientId === installedReadonlyLock.clientId &&
              lgPreview.feishuGroupBindAndMenu === "bound_existing_readonly_verified" &&
              lgPreview.workspaceRegistered === true &&
              lgPreview.sandboxL1L4Verified === true))
        ) {
          const synced = await syncLiveGuardianSampleProvisionAll(
            {
              database: dependencies.database,
              bridge: liveGuardianSampleBridge,
              nodeEnv: dependencies.nodeEnv,
              noRemoteWrites,
              now: () => stageNow,
              sourceAction: "stage_master_config",
            },
            accountId,
            actorAdminId,
          );
          liveGuardianStatus = synced.status;
        } else if (installedReadonlyLock !== null) {
          throw new TrafficControlDomainError(
            409,
            lgPreview?.bindingConflictCode ?? "installed_readonly_guardian_binding_unverified",
          );
        } else {
          liveGuardianStatus = "pending_unverified_readonly";
        }
      } else if (installedReadonlyLock !== null) {
        throw new TrafficControlDomainError(409, "live_guardian_sample_bridge_disabled");
      }

      return {
        stagedConfig: {
          status: "staged_readback_verified" as const,
          stagedOnly: true as const,
          activated: false as const,
          isSynthetic: runtimeMasterProvider.master.isSynthetic,
          masterSha256: existingStaged.masterSha256,
          overlaySha256: existingStaged.overlaySha256,
          stageBundleSha256: existingStaged.stageBundleSha256,
          fileCount: existingStaged.appliedFileCount ?? 7,
          materializedAt: existingStaged.acknowledgedAt ?? existingStaged.queuedAt,
          deliveryId: currentDelivery.deliveryId,
          deviceId: existingDevice.id,
          generation: currentDelivery.generation,
          configurationVersion: currentDelivery.configurationVersion,
        },
        stageStatus: "applied_readonly_preserved" as const,
        ...(standardProfileEnabled && existingSupp !== undefined
          ? {
              standardSupplement: {
                status: "applied_readonly_preserved" as const,
                orderBindingCommitment: existingSupp.orderBindingCommitment,
                supplementBundleSha256: existingSupp.supplementBundleSha256,
                fileCount: existingSupp.fileCount,
              },
            }
          : {}),
        ...(liveGuardianStatus !== undefined ? { liveGuardianStatus } : {}),
      };
    }

    if (installedReadonlyLock !== null) {
      // NEVER fall through to stageBoundRouterOrderFromMaster / queueRouterStagedDelivery under installed_readonly lock!
      throw new TrafficControlDomainError(409, "installed_readonly_stage_mutation_forbidden");
    }

    const staged = stageBoundRouterOrderFromMaster(
      dependencies.database,
      accountId,
      runtimeMasterProvider,
      stageNow,
    );
    queueRouterStagedDelivery(
      dependencies.database,
      accountId,
      staged.readback,
      deliveryClock(),
      actorAdminId,
    );
    let standardSupplementResult: {
      readonly status: "staged" | "idempotent_noop";
      readonly orderBindingCommitment: string;
      readonly supplementBundleSha256: string | null;
      readonly fileCount: number;
    } | undefined;
    if (runtimeMasterProvider.standardProfile?.enabled && staged.readback.stageBundleSha256) {
      const stdStaged = stageXr30StandardSupplementForVerifiedOrder(
        runtimeMasterProvider,
        {
          accountId,
          deliveryId: staged.readback.deliveryId,
          deviceId: staged.readback.deviceId,
          generation: staged.readback.generation,
          configurationVersion: staged.readback.configurationVersion,
          expectedStageBundleSha256: staged.readback.stageBundleSha256,
        },
        deliveryClock(),
      );
      queueRouterStandardSupplementDelivery(
        dependencies.database,
        accountId,
        staged.readback,
        stdStaged,
        deliveryClock(),
        actorAdminId,
      );
      standardSupplementResult = {
        status: stdStaged.status,
        orderBindingCommitment: stdStaged.orderBindingCommitment,
        supplementBundleSha256: stdStaged.readback.supplementBundleSha256,
        fileCount: stdStaged.readback.fileCount,
      };
    }
    let liveGuardianStatus: LiveGuardianSyncOutcomeStatus | undefined;
    if (liveGuardianSampleBridge) {
      const synced = await syncLiveGuardianSampleProvisionAll(
        {
          database: dependencies.database,
          bridge: liveGuardianSampleBridge,
          nodeEnv: dependencies.nodeEnv,
          noRemoteWrites,
          now: deliveryClock,
        },
        accountId,
        actorAdminId,
      );
      liveGuardianStatus = synced.status;
    }
    return {
      stagedConfig: staged.readback,
      stageStatus: staged.status,
      ...(standardSupplementResult !== undefined ? { standardSupplement: standardSupplementResult } : {}),
      ...(liveGuardianStatus !== undefined ? { liveGuardianStatus } : {}),
    };
  };
  const stage2DeliveryRuntime = dependencies.stage2Delivery ?? null;
  const summarizeRouterDelivery = (accountId: number) => {
    const base = routerDeliverySummary(
      dependencies.database,
      accountId,
      runtimeMasterProvider?.master.cloneMasterRef,
      runtimeMasterProvider,
    );
    if (!base) return undefined;
    const liveGuardianSample = readLiveGuardianSampleStatus(
      dependencies.database,
      liveGuardianSampleBridge,
      accountId,
      deliveryClock(),
    );
    const stage2Delivery = readStage2OrderDeliverySummary(dependencies.database, accountId);
    return {
      ...base,
      ...(liveGuardianSample !== undefined ? { liveGuardianSample } : {}),
      ...(stage2Delivery !== null ? { stage2Delivery } : {}),
    };
  };

  function resolveAccountIdByDeliveryId(deliveryId: string): number | null {
    const row = dependencies.database
      .prepare("SELECT account_id FROM stage2_oneclick_deliveries WHERE delivery_id = ? LIMIT 1")
      .all(deliveryId)[0] as { readonly account_id: number } | undefined;
    return row ? row.account_id : null;
  }

  let autoProgressionClosed = false;
  async function triggerStage3AutonomousProgression(accountId: number, trigger: string): Promise<void> {
    if (autoProgressionClosed || noRemoteWrites) return;
    try {
      await advanceStage3AutonomousOrderProgression({
        db: dependencies.database,
        runtimeMasterProvider,
        runtime: stage2DeliveryRuntime,
        accountId,
        trigger,
        now: deliveryClock,
        directActivationWithoutReceiver: onboarding?.runtime?.directActivationWithoutReceiver === true,
        ...(onboarding?.runtime
          ? {
              runDeliveryCommand: async (id, command, requestId, actorId) =>
                runRouterDeliveryCommand(
                  dependencies.database,
                  onboarding.runtime!,
                  id,
                  command,
                  requestId,
                  deliveryClock,
                  actorId,
                  xuiClient.routerSlotRuntime,
                  (nodeId) => readRouterMeterAuth(dependencies.database, dependencies.encKeyring, nodeId),
                ),
            }
          : {}),
        ...(runtimeMasterProvider && onboarding?.readLocalIndependentTrialChecks
          ? {
              verifySixLanes: async ({
                accountId: targetAccountId,
                actorAdminId,
                configurationVersion,
                requestId,
                stageBundleSha256,
              }) =>
                verifyRouterStagedSixLaneReadback(
                  dependencies.database,
                  runtimeMasterProvider,
                  onboarding.readLocalIndependentTrialChecks,
                  { mode: "admin", accountId: targetAccountId, actor: actorAdminId },
                  { configurationVersion, requestId, stageBundleSha256 },
                  deliveryClock,
                ),
            }
          : {}),
      });
    } catch {
      // Never crash request handlers or timers on transient progression errors; real state remains persisted in DB.
    }
  }

  if (!noRemoteWrites && stage2DeliveryRuntime && onboarding?.runtime) {
    const intervalMs = Math.max(
      400,
      Math.min(30_000, stage2DeliveryRuntime.autoProgressionIntervalMs ?? 1200),
    );
    const autoProgTimer = setInterval(() => {
      if (autoProgressionClosed) return;
      try {
        const pendingIds = listAutonomousStage3PendingAccountIds(dependencies.database);
        for (const accountId of pendingIds) {
          void triggerStage3AutonomousProgression(accountId, "reconciler_tick");
        }
      } catch {
        // Ignore transient read errors while closing DB
      }
    }, intervalMs);
    autoProgTimer.unref?.();
    app.addHook("onClose", async () => {
      autoProgressionClosed = true;
      clearInterval(autoProgTimer);
    });
  } else {
    app.addHook("onClose", async () => {
      autoProgressionClosed = true;
    });
  }

  function buildOverviewPayload() {
    const rawAccounts = listTrafficAccounts(dependencies.database, dependencies.now);
    const accounts = rawAccounts.map((account) => {
      const delivery = summarizeRouterDelivery(account.id);
      return delivery ? { ...account, routerDelivery: delivery } : account;
    });
    const sealedStockScope =
      dependencies.nodeEnv !== "production" &&
      noRemoteWrites &&
      dependencies.stockSampleAdmissionEvidence
        ? (() => {
            const ev = dependencies.stockSampleAdmissionEvidence;
            const e1ProxyExitId = ev.exits[0].proxyExitId;
            if (typeof e1ProxyExitId !== "number" || !Number.isSafeInteger(e1ProxyExitId) || e1ProxyExitId < 1) {
              return undefined;
            }
            return {
              r1NodeId: ev.relays[0].nodeId,
              r2NodeId: ev.relays[1].nodeId,
              e1ExitId: e1ProxyExitId,
              e2ExitId: stockSampleStandbyExitId(ev.exits[1]),
            };
          })()
        : undefined;
    return {
      noRemoteWrites,
      ...(sealedStockScope !== undefined ? { stockSampleWizardScope: sealedStockScope } : {}),
      routerOnboardingAvailable: prepareDeviceBundle !== undefined,
      routerOnboardingCanExecute: !noRemoteWrites && onboarding?.runtime !== undefined,
      xr30DeviceInventory: listXr30DeviceInventory(dependencies.database),
      feishuAppPool: listFeishuAppPool(dependencies.database),
      settings: getTrafficControlSettings(
        dependencies.database,
        dependencies.encKeyring,
      ),
      nodes: listXuiNodes(
        dependencies.database,
        dependencies.encKeyring,
        dependencies.now,
      ),
      accounts,
      residentialExits: listResidentialExitTopologies(
        dependencies.database,
        dependencies.now,
      ),
      residentialPool: listResidentialExitPool(
        dependencies.database,
        dependencies.now,
      ),
      fleetOverview: buildSanitizedFleetOverview(dependencies.database, {
        ...(dependencies.now !== undefined ? { now: dependencies.now } : {}),
        ...(dependencies.managedResidentialInventory !== undefined
          ? { managedResidentialInventory: dependencies.managedResidentialInventory }
          : {}),
      }),
      recentEvents: listTrafficControlEvents(dependencies.database, {
        limit: 40,
      }),
    };
  }

  app.get("/api/admin/traffic/overview", async (request, reply) => {
    setNoStore(reply);
    const auth = authorizeAdmin(request, dependencies);
    if (!auth.ok) {
      return reply.code(auth.statusCode).send(errorBody(auth.code));
    }
    try {
      if (!noRemoteWrites) {
        await hydrateNodeTopologiesIfUncached(serviceOptions);
      }
      const overview = buildOverviewPayload();
      const accounts = await readRouterActivations(
        dependencies.database, overview.accounts, dependencies.readRouterDeviceObservation, dependencies.now,
      );
      return reply.code(200).send({ ...overview, accounts: accounts.map((account) => ({
        ...account,routerDelivery:summarizeRouterDelivery(account.id),
      })) });
    } catch (error) {
      return domainErrorReply(error, reply);
    }
  });

  app.post<{ Body: unknown }>(
    "/api/admin/traffic/fleet-inventory/import",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      try {
        const imported = importSanitizedFleetInventory(
          dependencies.database,
          request.body,
          auth.admin.userId,
          dependencies.now,
        );
        return reply.code(200).send({
          imported: {
            inventoryVersion: imported.inventoryVersion,
            relayCount: imported.relays.length,
            residentialCount: imported.residentials.length,
          },
          ...buildOverviewPayload(),
        });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Body: unknown }>(
    "/api/admin/traffic/fleet-inventory/receipts",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      try {
        const ingested = ingestFleetPassiveReceipts(
          dependencies.database,
          request.body,
          auth.admin.userId,
          dependencies.now,
        );
        return reply.code(200).send({
          ...ingested,
          ...buildOverviewPayload(),
        });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{Params:{id:string;action:string}}>("/api/admin/traffic/accounts/:id/router-delivery/:action",async (request,reply) => {
    setNoStore(reply);
    const auth = authorizeAdmin(request,dependencies);
    if (!auth.ok) return reply.code(auth.statusCode).send(errorBody(auth.code));
    if (!verifyAdminCsrf(request,dependencies,auth.admin.sessionTokenHash)) return reply.code(403).send(errorBody("csrf_invalid"));
    const accountId = positiveId(request.params.id);
    const body = plainObject(request.body);
    if (!accountId || !body) return reply.code(400).send(errorBody("invalid_request"));
    const action = request.params.action;
    if (action !== "provision_live_guardian_sample" && !prepareDeviceBundle) {
      return reply.code(409).send(errorBody("router_onboarding_runtime_unavailable"));
    }
    const expected = routerDeliverySummary(dependencies.database,accountId);
    const currentDelivery = readRouterDelivery(dependencies.database,accountId)?.state;
    if (
      !expected ||
      !currentDelivery ||
      currentDelivery.deliveryId !== expected.deliveryId ||
      currentDelivery.configurationVersion !== expected.configurationVersion ||
      body.configurationVersion !== expected.configurationVersion
    ) {
      return reply.code(409).send(errorBody("router_delivery_stale"));
    }
    try {
      if (action === "provision_live_guardian_sample") {
        if (installedReadonlyLock !== null) {
          return reply.code(403).send(errorBody("installed_readonly_mode_action_forbidden"));
        }
        // Strictly accept ONLY configurationVersion; script path, LIVE_GUARDIAN_HOME, and argv are server-managed only.
        const bodyKeys = Object.keys(body);
        if (bodyKeys.length !== 1 || bodyKeys[0] !== "configurationVersion") {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        if (
          dependencies.nodeEnv === "production" ||
          !noRemoteWrites ||
          !liveGuardianSampleBridge
        ) {
          return reply.code(403).send(errorBody("live_guardian_sample_bridge_disabled"));
        }
        const synced = await syncLiveGuardianSampleProvisionAll(
          {
            database: dependencies.database,
            bridge: liveGuardianSampleBridge,
            nodeEnv: dependencies.nodeEnv,
            noRemoteWrites,
            now: deliveryClock,
            sourceAction: "provision_live_guardian_sample",
          },
          accountId,
          auth.admin.userId,
        );
        return reply.send({
          delivery: summarizeRouterDelivery(accountId),
          liveGuardianStatus: synced.status,
        });
      }
      if (action === "assign_device" && typeof body.deviceCommitment === "string") {
        const allowedAssignKeys = new Set(["configurationVersion", "deviceCommitment", "autoStageAfterPairing"]);
        if (
          Object.keys(body).some((k) => !allowedAssignKeys.has(k)) ||
          (body.autoStageAfterPairing !== undefined && typeof body.autoStageAfterPairing !== "boolean")
        ) {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        const autoStageOptIn = body.autoStageAfterPairing === true;
        if (autoStageOptIn) {
          const autoReady = checkAutoStageContinuationRuntimeReady();
          if (!autoReady.ok) {
            return reply.code(autoReady.statusCode).send(errorBody(autoReady.code));
          }
        }
        assertStockSampleApprovedCommitment(
          dependencies.database,
          accountId,
          currentDelivery.generation,
          body.deviceCommitment,
        );
        assignRouterDevice(dependencies.database,accountId,body.deviceCommitment,deliveryClock(),auth.admin.userId);
        if (autoStageOptIn && runtimeMasterProvider && liveGuardianSampleBridge) {
          const assignedState = readRouterDelivery(dependencies.database, accountId)?.state;
          if (!assignedState?.device) {
            return reply.code(409).send(errorBody("router_delivery_stale"));
          }
          armRouterDeliveryAutoStageContinuation(
            dependencies.database,
            accountId,
            {
              source: "assign_device",
              deliveryId: assignedState.deliveryId,
              generation: assignedState.generation,
              configurationVersion: assignedState.configurationVersion,
              deviceId: assignedState.device.id,
              deviceCommitment: assignedState.device.credentialSha256,
              masterSha256: runtimeMasterProvider.master.masterSha256,
              liveGuardianScopeDigest: computeLiveGuardianScopeDigest(),
            },
            deliveryClock(),
            auth.admin.userId,
          );
        }
        return reply.send({delivery:summarizeRouterDelivery(accountId)});
      }
      if (action === "rotate_expired_device_credential") {
        const allowedKeys = new Set([
          "configurationVersion",
          "deliveryId",
          "deviceId",
          "generation",
          "fieldEpochId",
          "evidenceSha256",
          "previousDeviceCommitment",
          "replacementDeviceCommitment",
          "stageBundleSha256",
          "supplementBundleSha256",
          "orderBindingCommitment",
        ]);
        if (
          Object.keys(body).some((k) => !allowedKeys.has(k)) ||
          typeof body.configurationVersion !== "string" ||
          typeof body.deliveryId !== "string" ||
          typeof body.deviceId !== "string" ||
          typeof body.generation !== "number" ||
          typeof body.fieldEpochId !== "string" ||
          typeof body.evidenceSha256 !== "string" ||
          typeof body.previousDeviceCommitment !== "string" ||
          typeof body.replacementDeviceCommitment !== "string" ||
          typeof body.stageBundleSha256 !== "string" ||
          (body.supplementBundleSha256 !== undefined && typeof body.supplementBundleSha256 !== "string") ||
          (body.orderBindingCommitment !== undefined && typeof body.orderBindingCommitment !== "string")
        ) {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        const rotated = rotateExpiredStockSampleDeviceCredential(
          dependencies.database,
          {
            ...(dependencies.nodeEnv !== undefined ? { nodeEnv: dependencies.nodeEnv } : {}),
            noRemoteWrites,
            stockSampleAdmissionEvidence: dependencies.stockSampleAdmissionEvidence ?? null,
            runtimeMasterProvider,
          },
          accountId,
          {
            configurationVersion: body.configurationVersion,
            deliveryId: body.deliveryId,
            deviceId: body.deviceId,
            generation: body.generation,
            fieldEpochId: body.fieldEpochId,
            evidenceSha256: body.evidenceSha256,
            previousDeviceCommitment: body.previousDeviceCommitment,
            replacementDeviceCommitment: body.replacementDeviceCommitment,
            stageBundleSha256: body.stageBundleSha256,
            ...(typeof body.supplementBundleSha256 === "string"
              ? { supplementBundleSha256: body.supplementBundleSha256 }
              : {}),
            ...(typeof body.orderBindingCommitment === "string"
              ? { orderBindingCommitment: body.orderBindingCommitment }
              : {}),
          },
          deliveryClock(),
          auth.admin.userId,
        );
        return reply.send(rotated);
      }
      if (action === "stage_master_config") {
        if (!runtimeMasterProvider) {
          return reply.code(409).send(errorBody("router_clone_master_missing"));
        }
        // Only configurationVersion is accepted; all node-role/board bindings come strictly from
        // the committed DB plan and sealed local provider (zero per-order inputs from browser).
        const bodyKeys = Object.keys(body);
        if (bodyKeys.length !== 1 || bodyKeys[0] !== "configurationVersion") {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        const stageOutcome = await executeAuthorizedStageMasterAndGuardian(
          accountId,
          currentDelivery,
          auth.admin.userId,
        );
        return reply.send({
          delivery: summarizeRouterDelivery(accountId),
          ...stageOutcome,
        });
      }
      if (action === "verify_staged_six_lanes") {
        if (!runtimeMasterProvider) {
          return reply.code(409).send(errorBody("router_clone_master_missing"));
        }
        const allowedKeys = new Set(["configurationVersion", "requestId", "stageBundleSha256"]);
        if (
          Object.keys(body).some((k) => !allowedKeys.has(k)) ||
          typeof body.requestId !== "string" ||
          (body.stageBundleSha256 !== undefined && typeof body.stageBundleSha256 !== "string")
        ) {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        const delivery = await verifyRouterStagedSixLaneReadback(
          dependencies.database,
          runtimeMasterProvider,
          onboarding?.readLocalIndependentTrialChecks,
          { mode: "admin", accountId, actor: auth.admin.userId },
          {
            configurationVersion: body.configurationVersion as string,
            requestId: body.requestId,
            ...(typeof body.stageBundleSha256 === "string" ? { stageBundleSha256: body.stageBundleSha256 } : {}),
          },
          deliveryClock,
        );
        return reply.send({ delivery });
      }
      if (action === "revoke_device") {
        if (onboarding?.runtime?.localBoundedTrial &&
            (expected.phase === "testing" || expected.phase === "trial_starting" || expected.phase === "trial_closing")) {
          const pending = readRouterDelivery(dependencies.database,accountId)?.state;
          const requestId = pending?.phase === "trial_closing" ? pending.operation?.requestId : pending?.device?.id;
          if (!requestId) return reply.code(409).send(errorBody("router_delivery_stale"));
          return reply.send({delivery:await runRouterDeliveryCommand(dependencies.database,onboarding.runtime,accountId,
            "trial_close",requestId,deliveryClock,auth.admin.userId,xuiClient.routerSlotRuntime,
            (nodeId) => readRouterMeterAuth(dependencies.database,dependencies.encKeyring,nodeId))});
        }
        return reply.send({delivery:revokeRouterDevice(dependencies.database,accountId,deliveryClock(),auth.admin.userId)});
      }
      if (!["trial_start","trial_close","activate","stop","resume"].includes(action) || typeof body.requestId !== "string") {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (!onboarding?.runtime) return reply.code(409).send(errorBody("router_onboarding_runtime_unavailable"));
      const delivery = await runRouterDeliveryCommand(dependencies.database,onboarding.runtime,accountId,
        action as RouterDeliveryCommand,body.requestId,deliveryClock,auth.admin.userId,xuiClient.routerSlotRuntime,
        (nodeId) => readRouterMeterAuth(dependencies.database,dependencies.encKeyring,nodeId));
      return reply.send({delivery});
    } catch (error) {
      return domainErrorReply(error,reply);
    }
  });
  if (onboarding && prepareDeviceBundle) {
    app.post<{ Body: unknown }>("/api/router-deliveries/resolve-assignment", async (request, reply) => {
      setNoStore(reply);
      try {
        if (!(await onboarding.authorizeDeviceTransport(request))) {
          return reply.code(403).send(errorBody("router_device_transport_untrusted"));
        }
        const token = /^Bearer ([a-f0-9]{64})$/.exec(request.headers.authorization ?? "")?.[1];
        if (!token) {
          return reply.code(403).send(errorBody("router_device_unauthorized"));
        }
        const body = plainObject(request.body);
        if (!body || typeof body.deviceId !== "string" || body.deviceId.trim().length === 0) {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        const resolved = resolveAssignedXr30DeviceDelivery(
          dependencies.database,
          { deviceId: body.deviceId, credential: token },
          deliveryClock(),
        );
        if (typeof body.tailscaleIp === "string" && body.tailscaleIp.trim()) {
          await updateAuthenticatedXr30DeviceTailscaleIp(
            dependencies.database,
            stage2DeliveryRuntime,
            resolved.deviceId,
            body.tailscaleIp,
            deliveryClock().toISOString(),
          );
        }
        return reply.send(resolved);
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    });
    app.post<{Params:{deliveryId:string}}>("/api/router-deliveries/:deliveryId/trial-challenge", async (request, reply) => {
      setNoStore(reply);
      try {
        if (!await onboarding.authorizeDeviceTransport(request)) return reply.code(403).send(errorBody("router_device_transport_untrusted"));
        const token = /^Bearer ([a-f0-9]{64})$/.exec(request.headers.authorization ?? "")?.[1];
        if (!token) return reply.code(403).send(errorBody("router_device_unauthorized"));
        return reply.send(
          issueRouterDeviceTrialChallenge(
            dependencies.database,
            request.params.deliveryId,
            token,
            deliveryClock(),
          ),
        );
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    });
    for (const action of ["claim","receipt"] as const) {
      app.post<{Params:{deliveryId:string}}>(`/api/router-deliveries/:deliveryId/${action}`,async (request,reply) => {
        setNoStore(reply);
        try {
          if (!await onboarding.authorizeDeviceTransport(request)) return reply.code(403).send(errorBody("router_device_transport_untrusted"));
          const token = /^Bearer ([a-f0-9]{64})$/.exec(request.headers.authorization ?? "")?.[1];
          if (!token) return reply.code(403).send(errorBody("router_device_unauthorized"));
          const {deliveryId} = request.params;
          const stockSampleRenewalAllowed =
            dependencies.nodeEnv !== "production" &&
            noRemoteWrites &&
            dependencies.stockSampleAdmissionEvidence != null;
          if (action === "claim") {
            const claimed = await claimRouterDevice(
              dependencies.database,
              prepareDeviceBundle,
              deliveryId,
              token,
              deliveryClock,
              {
                ...(onboarding.deviceKeyPairingEnabled ? { requireDeviceKeyPairing: true } : {}),
                ...(stockSampleRenewalAllowed ? { stockSampleRenewalAllowed: true } : {}),
              },
            );
            const claimBody = plainObject(request.body);
            if (claimBody && typeof claimBody.tailscaleIp === "string" && claimBody.tailscaleIp.trim()) {
              await updateAuthenticatedXr30DeviceTailscaleIp(
                dependencies.database,
                stage2DeliveryRuntime,
                claimed.deviceId,
                claimBody.tailscaleIp,
                deliveryClock().toISOString(),
              );
            }
            return reply.send(claimed);
          }
          const body = plainObject(request.body);
          const allowedReceiptKeys = new Set([
            "challenge",
            "deviceId",
            "generation",
            "configurationVersion",
            "kind",
            "bundleSha256",
            "legs",
            "wgKeyPairing",
          ]);
          if (!body || Object.keys(body).some((key) => !allowedReceiptKeys.has(key)) ||
            typeof body.challenge !== "string" || typeof body.deviceId !== "string" ||
            typeof body.generation !== "number" || typeof body.configurationVersion !== "string" ||
            (body.kind !== undefined && body.kind !== "preflight" && body.kind !== "trial") ||
            (body.bundleSha256 !== undefined && typeof body.bundleSha256 !== "string") ||
            !Array.isArray(body.legs) || body.legs.length > 6 || !body.legs.every((leg) => plainObject(leg))) {
            return reply.code(400).send(errorBody("invalid_router_device_receipt"));
          }
          const payload = {challenge:body.challenge,deviceId:body.deviceId,generation:body.generation,
            configurationVersion:body.configurationVersion,kind:body.kind as "preflight" | "trial" | undefined,
            bundleSha256:body.bundleSha256 as string | undefined,
            ...(body.wgKeyPairing !== undefined ? {wgKeyPairing:body.wgKeyPairing} : {}),
            legs:body.legs};
          if (payload.kind === "preflight") {
            const rawPairing = plainObject(body.wgKeyPairing);
            const rawKeys = rawPairing ? plainObject(rawPairing.keys) : null;
            const keysCandidate =
              rawKeys &&
              typeof rawKeys.e1_business === "string" &&
              typeof rawKeys.e1_probe === "string" &&
              typeof rawKeys.e2_business === "string"
                ? {
                    e1_business: rawKeys.e1_business,
                    e1_probe: rawKeys.e1_probe,
                    e2_business: rawKeys.e2_business,
                  }
                : undefined;
            assertStockSamplePreflightKeysMatch(
              dependencies.database,
              deliveryId,
              token,
              body.generation,
              keysCandidate,
            );
          }
          const reportedDelivery = reportRouterDevice(
            dependencies.database,
            deliveryId,
            token,
            payload,
            deliveryClock(),
            stockSampleRenewalAllowed ? { stockSampleRenewalAllowed: true } : undefined,
          );

          // Opt-in same-order automatic continuation: ONLY after genuine 3-WG-key preflight PoP
          // commits, if the authenticated admin previously armed a matching pending_pairing scope.
          // Never borrows user sessions, never fakes admin, never activates/bills, and preserves
          // already-committed pairing & 7+15 staging honestly on partial failure.
          if (payload.kind === "preflight") {
            const planRow = dependencies.database
              .prepare(
                `SELECT account_id FROM traffic_control_events
                 WHERE event_type = 'router_plan_ready'
                   AND json_extract(details_json, '$.routerActivation.deliveryId') = ?
                 ORDER BY id DESC LIMIT 1`,
              )
              .all(deliveryId)[0] as { readonly account_id: number } | undefined;
            if (planRow) {
              const postState = readRouterDelivery(dependencies.database, planRow.account_id)?.state;
              const cont = postState?.autoStageContinuation;
              if (
                postState &&
                cont &&
                cont.status === "pending_pairing" &&
                postState.phase === "claimed" &&
                postState.device !== undefined &&
                postState.device.preflightReportedAt !== undefined &&
                postState.device.pairedKeys !== undefined &&
                postState.device.pairedKeysVerifiedAt !== undefined &&
                postState.device.credentialRenewal === undefined
              ) {
                const expectedCommitBuf = Buffer.from(cont.deviceCommitment, "hex");
                const actualCommitBuf = Buffer.from(postState.device.credentialSha256, "hex");
                const commitMatches =
                  expectedCommitBuf.length === 32 &&
                  actualCommitBuf.length === 32 &&
                  timingSafeEqual(expectedCommitBuf, actualCommitBuf);
                const isStage3OrderCont = cont.source === "stage3_oneclick_order";
                const stage3OrderSummary = isStage3OrderCont
                  ? readStage2OrderDeliverySummary(dependencies.database, planRow.account_id)
                  : null;
                const autoReadyAtReceipt = isStage3OrderCont
                  ? runtimeMasterProvider
                    ? { ok: true as const, code: null }
                    : { ok: false as const, code: "auto_stage_continuation_master_missing" }
                  : checkAutoStageContinuationRuntimeReady();
                const expectedScopeDigest = isStage3OrderCont
                  ? stage3OrderSummary
                    ? computeStage3ContinuationScopeDigest(stage3OrderSummary.clientId, stage2DeliveryRuntime)
                    : ""
                  : computeLiveGuardianScopeDigest();
                const scopeMismatchCode =
                  cont.accountId !== postState.accountId ||
                  cont.deliveryId !== postState.deliveryId ||
                  cont.generation !== postState.generation ||
                  cont.configurationVersion !== postState.configurationVersion ||
                  cont.deviceId !== postState.device.id ||
                  !commitMatches
                    ? "auto_stage_continuation_order_or_device_mismatch"
                    : !autoReadyAtReceipt.ok
                      ? autoReadyAtReceipt.code
                      : !runtimeMasterProvider || cont.masterSha256 !== runtimeMasterProvider.master.masterSha256
                        ? "auto_stage_continuation_master_mismatch"
                        : cont.liveGuardianScopeDigest !== expectedScopeDigest
                          ? "auto_stage_continuation_workspace_scope_mismatch"
                          : null;

                const expectedRef = {
                  deliveryId: postState.deliveryId,
                  generation: postState.generation,
                  configurationVersion: postState.configurationVersion,
                  deviceId: postState.device.id,
                };
                if (scopeMismatchCode !== null) {
                  recordRouterDeliveryAutoStageContinuationOutcome(
                    dependencies.database,
                    planRow.account_id,
                    expectedRef,
                    { status: "rejected_mismatch", failureCode: scopeMismatchCode },
                    deliveryClock(),
                    cont.authorizedByAdminId,
                  );
                  return reply.send({
                    delivery: summarizeRouterDelivery(planRow.account_id) ?? reportedDelivery,
                    autoStageContinuation: {
                      status: "rejected_mismatch" as const,
                      failureCode: scopeMismatchCode,
                    },
                  });
                }

                try {
                  if (isStage3OrderCont && runtimeMasterProvider) {
                    const s3Staged = stage3StageDeviceConfigsForOrder({
                      db: dependencies.database,
                      runtimeMasterProvider,
                      runtime: stage2DeliveryRuntime,
                      accountId: planRow.account_id,
                      now: deliveryClock(),
                      actorAdminId: cont.authorizedByAdminId,
                    });
                    const lgLabel = s3Staged.workerConfigIncluded
                      ? "stage3_worker_config_staged"
                      : "stage3_core_staged_pending_fnos_key";
                    recordRouterDeliveryAutoStageContinuationOutcome(
                      dependencies.database,
                      planRow.account_id,
                      expectedRef,
                      {
                        status: "completed",
                        stageStatus: s3Staged.stageStatus,
                        liveGuardianStatus: lgLabel,
                      },
                      deliveryClock(),
                      cont.authorizedByAdminId,
                    );
                    return reply.send({
                      delivery: summarizeRouterDelivery(planRow.account_id) ?? reportedDelivery,
                      autoStageContinuation: {
                        status: "completed" as const,
                        stageStatus: s3Staged.stageStatus,
                        liveGuardianStatus: lgLabel,
                        workerConfigIncluded: s3Staged.workerConfigIncluded,
                        totalFileCount: s3Staged.totalFileCount,
                      },
                    });
                  }
                  const stagedOutcome = await executeAuthorizedStageMasterAndGuardian(
                    planRow.account_id,
                    postState,
                    cont.authorizedByAdminId,
                  );
                  const lgStatus = stagedOutcome.liveGuardianStatus;
                  if (
                    !stagedOutcome.standardSupplement ||
                    (lgStatus !== "executed" &&
                      lgStatus !== "adopted_existing_readonly" &&
                      lgStatus !== "idempotent_noop")
                  ) {
                    const incompleteCode = !stagedOutcome.standardSupplement
                      ? "auto_stage_continuation_standard_supplement_missing"
                      : "auto_stage_continuation_live_guardian_incomplete";
                    recordRouterDeliveryAutoStageContinuationOutcome(
                      dependencies.database,
                      planRow.account_id,
                      expectedRef,
                      { status: "failed", failureCode: incompleteCode },
                      deliveryClock(),
                      cont.authorizedByAdminId,
                    );
                    return reply.send({
                      delivery: summarizeRouterDelivery(planRow.account_id) ?? reportedDelivery,
                      autoStageContinuation: {
                        status: "failed" as const,
                        failureCode: incompleteCode,
                      },
                    });
                  }
                  recordRouterDeliveryAutoStageContinuationOutcome(
                    dependencies.database,
                    planRow.account_id,
                    expectedRef,
                    {
                      status: "completed",
                      stageStatus: stagedOutcome.stageStatus,
                      liveGuardianStatus: lgStatus,
                    },
                    deliveryClock(),
                    cont.authorizedByAdminId,
                  );
                  return reply.send({
                    delivery: summarizeRouterDelivery(planRow.account_id) ?? reportedDelivery,
                    autoStageContinuation: {
                      status: "completed" as const,
                      stageStatus: stagedOutcome.stageStatus,
                      liveGuardianStatus: lgStatus,
                    },
                  });
                } catch (contErr) {
                  const failureCode =
                    contErr instanceof TrafficControlDomainError
                      ? contErr.code
                      : "auto_stage_continuation_failed";
                  recordRouterDeliveryAutoStageContinuationOutcome(
                    dependencies.database,
                    planRow.account_id,
                    expectedRef,
                    { status: "failed", failureCode },
                    deliveryClock(),
                    cont.authorizedByAdminId,
                  );
                  return reply.send({
                    delivery: summarizeRouterDelivery(planRow.account_id) ?? reportedDelivery,
                    autoStageContinuation: {
                      status: "failed" as const,
                      failureCode,
                    },
                  });
                }
              }
            }
          }
          if (payload.kind === "trial") {
            const trialAcctId = resolveAccountIdByDeliveryId(deliveryId);
            if (trialAcctId !== null) {
              void triggerStage3AutonomousProgression(trialAcctId, "device_trial_receipt");
            }
          }
          return reply.send({ delivery: reportedDelivery });
        } catch (error) {
          return domainErrorReply(error,reply);
        }
      });
    }
    if (runtimeMasterProvider) {
      app.post<{Params:{deliveryId:string}}>("/api/router-deliveries/:deliveryId/staged-bundle",async (request,reply) => {
        setNoStore(reply);
        try {
          if (!await onboarding.authorizeDeviceTransport(request)) return reply.code(403).send(errorBody("router_device_transport_untrusted"));
          const token = /^Bearer ([a-f0-9]{64})$/.exec(request.headers.authorization ?? "")?.[1];
          if (!token) return reply.code(403).send(errorBody("router_device_unauthorized"));
          return reply.send(
            fetchRouterStagedDeliveryBundle(
              dependencies.database,
              runtimeMasterProvider,
              request.params.deliveryId,
              token,
              deliveryClock(),
            ),
          );
        } catch (error) {
          return domainErrorReply(error,reply);
        }
      });
      app.post<{Params:{deliveryId:string}}>("/api/router-deliveries/:deliveryId/staged-ack",async (request,reply) => {
        setNoStore(reply);
        try {
          if (!await onboarding.authorizeDeviceTransport(request)) return reply.code(403).send(errorBody("router_device_transport_untrusted"));
          const token = /^Bearer ([a-f0-9]{64})$/.exec(request.headers.authorization ?? "")?.[1];
          if (!token) return reply.code(403).send(errorBody("router_device_unauthorized"));
          const body = plainObject(request.body);
          const allowedAckKeys = new Set([
            "deviceId",
            "generation",
            "configurationVersion",
            "stageBundleSha256",
            "deliveryNonce",
            "outcome",
            "fileDigests",
            "systemUntouched",
            "rolledBack",
            "evidenceOrigin",
            "capabilityGap",
            "failureCode",
            "xrayRuntimeProof",
          ]);
          const fileDigests = body ? plainObject(body.fileDigests) : null;
          const rawXrayProof = body?.xrayRuntimeProof !== undefined ? plainObject(body.xrayRuntimeProof) : null;
          const allowedXrayProofKeys = new Set([
            "status",
            "binaryPath",
            "binarySha256",
            "configSha256",
            "verifiedUdpListeners",
            "procInodesVerified",
            "loopbackOnlyValidated",
            "cleanedUp",
            "observedAt",
          ]);
          const xrayProofValid =
            body?.xrayRuntimeProof === undefined ||
            (rawXrayProof !== null &&
              Object.keys(rawXrayProof).every((k) => allowedXrayProofKeys.has(k)) &&
              (rawXrayProof.status === "verified_linux_proc" || rawXrayProof.status === "local_non_linux_config_test_only") &&
              typeof rawXrayProof.binaryPath === "string" &&
              (rawXrayProof.binarySha256 === undefined || typeof rawXrayProof.binarySha256 === "string") &&
              typeof rawXrayProof.configSha256 === "string" &&
              Array.isArray(rawXrayProof.verifiedUdpListeners) &&
              rawXrayProof.verifiedUdpListeners.every((v) => typeof v === "string") &&
              typeof rawXrayProof.procInodesVerified === "boolean" &&
              typeof rawXrayProof.loopbackOnlyValidated === "boolean" &&
              typeof rawXrayProof.cleanedUp === "boolean" &&
              typeof rawXrayProof.observedAt === "string");
          if (
            !body ||
            !fileDigests ||
            !xrayProofValid ||
            Object.keys(body).some((key) => !allowedAckKeys.has(key)) ||
            typeof body.deviceId !== "string" ||
            typeof body.generation !== "number" ||
            typeof body.configurationVersion !== "string" ||
            typeof body.stageBundleSha256 !== "string" ||
            typeof body.deliveryNonce !== "string" ||
            (body.outcome !== "applied_local_verified" && body.outcome !== "failed_reverted" && body.outcome !== "apply_failed") ||
            typeof body.systemUntouched !== "boolean" ||
            typeof body.rolledBack !== "boolean" ||
            (body.evidenceOrigin !== "openwrt_host" && body.evidenceOrigin !== "local_isolated_consumer") ||
            (body.capabilityGap !== undefined && typeof body.capabilityGap !== "string") ||
            (body.failureCode !== undefined && typeof body.failureCode !== "string") ||
            Object.values(fileDigests).some((v) => typeof v !== "string")
          ) {
            return reply.code(400).send(errorBody("invalid_router_staged_ack"));
          }
          return reply.send({
            delivery: acknowledgeRouterStagedDelivery(
              dependencies.database,
              runtimeMasterProvider,
              request.params.deliveryId,
              token,
              {
                deviceId: body.deviceId,
                generation: body.generation,
                configurationVersion: body.configurationVersion,
                stageBundleSha256: body.stageBundleSha256,
                deliveryNonce: body.deliveryNonce,
                outcome: body.outcome,
                fileDigests: fileDigests as Readonly<Record<string, string>>,
                systemUntouched: body.systemUntouched,
                rolledBack: body.rolledBack,
                evidenceOrigin: body.evidenceOrigin,
                ...(typeof body.capabilityGap === "string" ? { capabilityGap: body.capabilityGap } : {}),
                ...(typeof body.failureCode === "string" ? { failureCode: body.failureCode } : {}),
                ...(rawXrayProof !== null
                  ? {
                      xrayRuntimeProof: {
                        status: rawXrayProof.status as "verified_linux_proc" | "local_non_linux_config_test_only",
                        binaryPath: rawXrayProof.binaryPath as string,
                        ...(typeof rawXrayProof.binarySha256 === "string" ? { binarySha256: rawXrayProof.binarySha256 } : {}),
                        configSha256: rawXrayProof.configSha256 as string,
                        verifiedUdpListeners: rawXrayProof.verifiedUdpListeners as readonly string[],
                        procInodesVerified: rawXrayProof.procInodesVerified as boolean,
                        loopbackOnlyValidated: rawXrayProof.loopbackOnlyValidated as boolean,
                        cleanedUp: rawXrayProof.cleanedUp as boolean,
                        observedAt: rawXrayProof.observedAt as string,
                      },
                    }
                  : {}),
              },
              deliveryClock(),
            ),
          });
        } catch (error) {
          return domainErrorReply(error,reply);
        }
      });
      if (runtimeMasterProvider.standardProfile?.enabled) {
        app.post<{Params:{deliveryId:string}}>("/api/router-deliveries/:deliveryId/standard-bundle",async (request,reply) => {
          setNoStore(reply);
          try {
            if (!await onboarding.authorizeDeviceTransport(request)) return reply.code(403).send(errorBody("router_device_transport_untrusted"));
            const token = /^Bearer ([a-f0-9]{64})$/.exec(request.headers.authorization ?? "")?.[1];
            if (!token) return reply.code(403).send(errorBody("router_device_unauthorized"));
            return reply.send(
              fetchRouterStandardSupplementBundle(
                dependencies.database,
                runtimeMasterProvider,
                request.params.deliveryId,
                token,
                deliveryClock(),
              ),
            );
          } catch (error) {
            return domainErrorReply(error,reply);
          }
        });
        app.post<{Params:{deliveryId:string}}>("/api/router-deliveries/:deliveryId/standard-ack",async (request,reply) => {
          setNoStore(reply);
          try {
            if (!await onboarding.authorizeDeviceTransport(request)) return reply.code(403).send(errorBody("router_device_transport_untrusted"));
            const token = /^Bearer ([a-f0-9]{64})$/.exec(request.headers.authorization ?? "")?.[1];
            if (!token) return reply.code(403).send(errorBody("router_device_unauthorized"));
            const body = plainObject(request.body);
            const allowedStdAckKeys = new Set([
              "deviceId",
              "generation",
              "configurationVersion",
              "stageBundleSha256",
              "supplementBundleSha256",
              "orderBindingCommitment",
              "deliveryNonce",
              "outcome",
              "supplementFileDigests",
              "bootAutonomousWithoutMac",
              "protectedPathsUntouched",
              "tailscaleAndNftUntouched",
              "localSecretsPresence",
              "pendingLocalSecretFunctions",
              "enabledOwnedServices",
              "rolledBack",
              "evidenceOrigin",
              "failureCode",
            ]);
            const digests = body ? plainObject(body.supplementFileDigests) : null;
            const secrets = body ? plainObject(body.localSecretsPresence) : null;
            if (
              !body ||
              !digests ||
              !secrets ||
              Object.keys(body).some((k) => !allowedStdAckKeys.has(k)) ||
              typeof body.deviceId !== "string" ||
              typeof body.generation !== "number" ||
              typeof body.configurationVersion !== "string" ||
              typeof body.stageBundleSha256 !== "string" ||
              typeof body.supplementBundleSha256 !== "string" ||
              typeof body.orderBindingCommitment !== "string" ||
              typeof body.deliveryNonce !== "string" ||
              (body.outcome !== "applied_pending_local_secrets" &&
                body.outcome !== "applied_durable_ready_pending_independent_six" &&
                body.outcome !== "failed_reverted" &&
                body.outcome !== "apply_failed") ||
              typeof body.bootAutonomousWithoutMac !== "boolean" ||
              typeof body.protectedPathsUntouched !== "boolean" ||
              typeof body.tailscaleAndNftUntouched !== "boolean" ||
              typeof secrets.wgKeysPresent !== "boolean" ||
              typeof secrets.wlanPskPresent !== "boolean" ||
              typeof secrets.alertWebhookPresent !== "boolean" ||
              !Array.isArray(body.pendingLocalSecretFunctions) ||
              body.pendingLocalSecretFunctions.some((v) => typeof v !== "string") ||
              !Array.isArray(body.enabledOwnedServices) ||
              body.enabledOwnedServices.some((v) => typeof v !== "string") ||
              typeof body.rolledBack !== "boolean" ||
              (body.evidenceOrigin !== "openwrt_host" && body.evidenceOrigin !== "local_isolated_consumer") ||
              (body.failureCode !== undefined && typeof body.failureCode !== "string") ||
              Object.values(digests).some((v) => typeof v !== "string")
            ) {
              return reply.code(400).send(errorBody("invalid_router_standard_ack"));
            }
            const stdAckDelivery = acknowledgeRouterStandardSupplementDelivery(
              dependencies.database,
              runtimeMasterProvider,
              request.params.deliveryId,
              token,
              {
                deviceId: body.deviceId,
                generation: body.generation,
                configurationVersion: body.configurationVersion,
                stageBundleSha256: body.stageBundleSha256,
                supplementBundleSha256: body.supplementBundleSha256,
                orderBindingCommitment: body.orderBindingCommitment,
                deliveryNonce: body.deliveryNonce,
                outcome: body.outcome,
                supplementFileDigests: digests as Readonly<Record<string, string>>,
                bootAutonomousWithoutMac: body.bootAutonomousWithoutMac,
                protectedPathsUntouched: body.protectedPathsUntouched,
                tailscaleAndNftUntouched: body.tailscaleAndNftUntouched,
                localSecretsPresence: {
                  wgKeysPresent: secrets.wgKeysPresent,
                  wlanPskPresent: secrets.wlanPskPresent,
                  alertWebhookPresent: secrets.alertWebhookPresent,
                },
                pendingLocalSecretFunctions: body.pendingLocalSecretFunctions as readonly string[],
                enabledOwnedServices: body.enabledOwnedServices as readonly string[],
                rolledBack: body.rolledBack,
                evidenceOrigin: body.evidenceOrigin,
                ...(typeof body.failureCode === "string" ? { failureCode: body.failureCode } : {}),
              },
              deliveryClock(),
            );
            const ackAcctId = resolveAccountIdByDeliveryId(request.params.deliveryId);
            if (ackAcctId !== null) {
              void triggerStage3AutonomousProgression(ackAcctId, "device_standard_ack");
            }
            return reply.send({ delivery: stdAckDelivery });
          } catch (error) {
            return domainErrorReply(error,reply);
          }
        });
      }
      if (onboarding.readLocalIndependentTrialChecks) {
        app.post<{Params:{deliveryId:string}}>("/api/router-deliveries/:deliveryId/staged-six-verify",async (request,reply) => {
          setNoStore(reply);
          try {
            if (!await onboarding.authorizeDeviceTransport(request)) return reply.code(403).send(errorBody("router_device_transport_untrusted"));
            const token = /^Bearer ([a-f0-9]{64})$/.exec(request.headers.authorization ?? "")?.[1];
            if (!token) return reply.code(403).send(errorBody("router_device_unauthorized"));
            const body = plainObject(request.body);
            const allowedVerifyKeys = new Set(["deviceId", "generation", "configurationVersion", "stageBundleSha256", "requestId"]);
            if (
              !body ||
              Object.keys(body).some((k) => !allowedVerifyKeys.has(k)) ||
              typeof body.deviceId !== "string" ||
              typeof body.generation !== "number" ||
              typeof body.configurationVersion !== "string" ||
              typeof body.stageBundleSha256 !== "string" ||
              typeof body.requestId !== "string"
            ) {
              return reply.code(400).send(errorBody("invalid_request"));
            }
            const delivery = await verifyRouterStagedSixLaneReadback(
              dependencies.database,
              runtimeMasterProvider,
              onboarding.readLocalIndependentTrialChecks,
              {
                mode: "device",
                deliveryId: request.params.deliveryId,
                credential: token,
                deviceId: body.deviceId,
                generation: body.generation,
              },
              {
                configurationVersion: body.configurationVersion,
                stageBundleSha256: body.stageBundleSha256,
                requestId: body.requestId,
              },
              deliveryClock,
            );
            return reply.send({ delivery });
          } catch (error) {
            return domainErrorReply(error,reply);
          }
        });
      }
    }
  }

  app.get("/api/admin/traffic/linkable-targets", async (request, reply) => {
    setNoStore(reply);
    const auth = authorizeAdmin(request, dependencies);
    if (!auth.ok) {
      return reply.code(auth.statusCode).send(errorBody(auth.code));
    }
    try {
      return reply
        .code(200)
        .send(listLinkableServicesAndGrants(dependencies.database));
    } catch (error) {
      return domainErrorReply(error, reply);
    }
  });

  app.get<{ Querystring: { accountId?: string; limit?: string } }>(
    "/api/admin/traffic/events",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      let accountId: number | undefined;
      if (request.query.accountId !== undefined) {
        const parsed = positiveId(request.query.accountId);
        if (parsed === null) {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        accountId = parsed;
      }
      let limit: number | undefined;
      if (request.query.limit !== undefined) {
        const parsed = positiveId(request.query.limit);
        if (parsed === null) {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        limit = parsed;
      }
      try {
        return reply.code(200).send({
          events: listTrafficControlEvents(dependencies.database, {
            ...(accountId !== undefined ? { accountId } : {}),
            ...(limit !== undefined ? { limit } : {}),
          }),
        });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.patch<{ Body: unknown }>(
    "/api/admin/traffic/settings",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const body = plainObject(request.body);
      if (body === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      const allowed = new Set(["enforceMode", "pollIntervalSec", "webhookUrl"]);
      if (
        Object.keys(body).length === 0 ||
        Object.keys(body).some((k) => !allowed.has(k))
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      let enforceMode: EnforceMode | undefined;
      if ("enforceMode" in body) {
        if (
          body.enforceMode !== "observe_only" &&
          body.enforceMode !== "auto_enforce"
        ) {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        enforceMode = body.enforceMode;
      }
      let pollIntervalSec: number | undefined;
      if ("pollIntervalSec" in body) {
        if (
          typeof body.pollIntervalSec !== "number" ||
          !Number.isSafeInteger(body.pollIntervalSec)
        ) {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        pollIntervalSec = body.pollIntervalSec;
      }
      let webhookUrl: string | null | undefined;
      if ("webhookUrl" in body) {
        if (body.webhookUrl !== null && typeof body.webhookUrl !== "string") {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        webhookUrl = body.webhookUrl;
      }
      try {
        const settings = updateTrafficControlSettings(
          serviceOptions,
          {
            ...(enforceMode !== undefined ? { enforceMode } : {}),
            ...(pollIntervalSec !== undefined ? { pollIntervalSec } : {}),
            ...(webhookUrl !== undefined ? { webhookUrl } : {}),
          },
          auth.admin.userId,
        );
        return reply.code(200).send({ settings });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post(
    "/api/admin/traffic/settings/reset-circuit-breaker",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      try {
        const settings = resetTrafficCircuitBreaker(
          dependencies.database,
          dependencies.encKeyring,
          auth.admin.userId,
          dependencies.now,
        );
        return reply.code(200).send({ settings });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post("/api/admin/traffic/poll-now", async (request, reply) => {
    setNoStore(reply);
    const auth = authorizeAdmin(request, dependencies);
    if (!auth.ok) {
      return reply.code(auth.statusCode).send(errorBody(auth.code));
    }
    if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
      return reply.code(403).send(errorBody("csrf_invalid"));
    }
    if (blockIfNoRemoteWrites(reply)) return;
    try {
      const tick = await runTrafficPollTick(serviceOptions);
      return reply.code(200).send({
        tick,
        ...buildOverviewPayload(),
      });
    } catch (error) {
      return domainErrorReply(error, reply);
    }
  });

  app.get("/api/admin/traffic/nodes", async (request, reply) => {
    setNoStore(reply);
    const auth = authorizeAdmin(request, dependencies);
    if (!auth.ok) {
      return reply.code(auth.statusCode).send(errorBody(auth.code));
    }
    try {
      return reply.code(200).send({
        nodes: listXuiNodes(dependencies.database, dependencies.encKeyring),
      });
    } catch (error) {
      return domainErrorReply(error, reply);
    }
  });

  app.post<{ Body: unknown }>(
    "/api/admin/traffic/nodes",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const body = plainObject(request.body);
      if (body === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      const allowed = new Set([
        "code",
        "label",
        "region",
        "relayDomain",
        "relayIp",
        "publicHost",
        "baseUrl",
        "apiToken",
        "billingMultiplier",
        "isEnabled",
      ]);
      const optStr = (v: unknown) =>
        v === undefined || v === null || typeof v === "string";
      if (
        Object.keys(body).some((k) => !allowed.has(k)) ||
        typeof body.code !== "string" ||
        typeof body.label !== "string" ||
        typeof body.baseUrl !== "string" ||
        typeof body.apiToken !== "string" ||
        !optStr(body.region) ||
        !optStr(body.relayDomain) ||
        !optStr(body.relayIp) ||
        !optStr(body.publicHost)
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (
        body.billingMultiplier !== undefined &&
        body.billingMultiplier !== 1 &&
        body.billingMultiplier !== 2
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (
        body.isEnabled !== undefined &&
        typeof body.isEnabled !== "boolean"
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        const node = createXuiNode(
          serviceOptions,
          {
            code: body.code,
            label: body.label,
            ...(body.region !== undefined
              ? { region: body.region as string | null }
              : {}),
            ...(body.relayDomain !== undefined
              ? { relayDomain: body.relayDomain as string | null }
              : {}),
            ...(body.relayIp !== undefined
              ? { relayIp: body.relayIp as string | null }
              : {}),
            ...(body.publicHost !== undefined
              ? { publicHost: body.publicHost as string | null }
              : {}),
            baseUrl: body.baseUrl,
            apiToken: body.apiToken,
            ...(body.billingMultiplier !== undefined
              ? { billingMultiplier: body.billingMultiplier }
              : {}),
            ...(body.isEnabled !== undefined
              ? { isEnabled: body.isEnabled }
              : {}),
          },
          auth.admin.userId,
        );
        return reply.code(201).send({ node });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.patch<{ Params: { id: string }; Body: unknown }>(
    "/api/admin/traffic/nodes/:id",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const nodeId = positiveId(request.params.id);
      const body = plainObject(request.body);
      if (nodeId === null || body === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      const allowed = new Set([
        "label",
        "region",
        "relayDomain",
        "relayIp",
        "publicHost",
        "baseUrl",
        "apiToken",
        "billingMultiplier",
        "isEnabled",
      ]);
      const optStr = (v: unknown) =>
        v === undefined || v === null || typeof v === "string";
      if (
        Object.keys(body).length === 0 ||
        Object.keys(body).some((k) => !allowed.has(k))
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (body.label !== undefined && typeof body.label !== "string") {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (
        !optStr(body.region) ||
        !optStr(body.relayDomain) ||
        !optStr(body.relayIp) ||
        !optStr(body.publicHost)
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (body.baseUrl !== undefined && typeof body.baseUrl !== "string") {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (body.apiToken !== undefined && typeof body.apiToken !== "string") {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (
        body.billingMultiplier !== undefined &&
        body.billingMultiplier !== 1 &&
        body.billingMultiplier !== 2
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (body.isEnabled !== undefined && typeof body.isEnabled !== "boolean") {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        const node = updateXuiNode(
          serviceOptions,
          nodeId,
          {
            ...(body.label !== undefined ? { label: body.label } : {}),
            ...(body.region !== undefined
              ? { region: body.region as string | null }
              : {}),
            ...(body.relayDomain !== undefined
              ? { relayDomain: body.relayDomain as string | null }
              : {}),
            ...(body.relayIp !== undefined
              ? { relayIp: body.relayIp as string | null }
              : {}),
            ...(body.publicHost !== undefined
              ? { publicHost: body.publicHost as string | null }
              : {}),
            ...(body.baseUrl !== undefined ? { baseUrl: body.baseUrl } : {}),
            ...(body.apiToken !== undefined ? { apiToken: body.apiToken } : {}),
            ...(body.billingMultiplier !== undefined
              ? { billingMultiplier: body.billingMultiplier }
              : {}),
            ...(body.isEnabled !== undefined
              ? { isEnabled: body.isEnabled }
              : {}),
          },
          auth.admin.userId,
        );
        return reply.code(200).send({ node });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.delete<{ Params: { id: string } }>(
    "/api/admin/traffic/nodes/:id",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const nodeId = positiveId(request.params.id);
      if (nodeId === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        deleteXuiNode(
          dependencies.database,
          nodeId,
          auth.admin.userId,
          dependencies.now,
        );
        return reply.code(200).send({ deleted: true });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Params: { id: string } }>(
    "/api/admin/traffic/nodes/:id/test",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const nodeId = positiveId(request.params.id);
      if (nodeId === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (blockIfNoRemoteWrites(reply)) return;
      try {
        const result = await testXuiNodeConnection(serviceOptions, nodeId);
        return reply.code(200).send(result);
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Body: unknown }>(
    "/api/admin/traffic/scan-import",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      if (blockIfNoRemoteWrites(reply)) return;
      let nodeIds: number[] | undefined;
      if (request.body !== undefined && request.body !== null) {
        const body = plainObject(request.body);
        if (
          body === null ||
          Object.keys(body).some((k) => k !== "nodeIds")
        ) {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        if (body.nodeIds !== undefined) {
          if (
            !Array.isArray(body.nodeIds) ||
            body.nodeIds.some(
              (id) => typeof id !== "number" || !Number.isSafeInteger(id) || id < 1,
            )
          ) {
            return reply.code(400).send(errorBody("invalid_request"));
          }
          nodeIds = body.nodeIds as number[];
        }
      }
      try {
        const scan = await scanNodesForImport(serviceOptions, nodeIds);
        return reply.code(200).send(scan);
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Body: unknown }>(
    "/api/admin/traffic/import",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      if (blockIfNoRemoteWrites(reply)) return;
      const body = plainObject(request.body);
      if (
        body === null ||
        Object.keys(body).some((k) => k !== "groups") ||
        !Array.isArray(body.groups)
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }

      const groups: ImportTrafficAccountGroupInput[] = [];
      for (const rawGroup of body.groups) {
        const g = plainObject(rawGroup);
        if (
          g === null ||
          typeof g.accountKey !== "string" ||
          typeof g.displayName !== "string" ||
          typeof g.monthlyQuotaBytes !== "number" ||
          !Array.isArray(g.bindings)
        ) {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        const bindings: Array<{
          readonly nodeId: number;
          readonly clientEmail: string;
          readonly role?: TrafficBindingRole;
        }> = [];
        for (const rawB of g.bindings) {
          const b = plainObject(rawB);
          if (
            b === null ||
            typeof b.nodeId !== "number" ||
            !Number.isSafeInteger(b.nodeId) ||
            typeof b.clientEmail !== "string"
          ) {
            return reply.code(400).send(errorBody("invalid_request"));
          }
          if (
            b.role !== undefined &&
            b.role !== "primary" &&
            b.role !== "live" &&
            b.role !== "app" &&
            b.role !== "backup"
          ) {
            return reply.code(400).send(errorBody("invalid_request"));
          }
          bindings.push({
            nodeId: b.nodeId,
            clientEmail: b.clientEmail,
            ...(b.role !== undefined ? { role: b.role } : {}),
          });
        }
        groups.push({
          accountKey: g.accountKey,
          displayName: g.displayName,
          monthlyQuotaBytes: g.monthlyQuotaBytes,
          ...(typeof g.cycleDays === "number" ? { cycleDays: g.cycleDays } : {}),
          ...(g.standaloneEndsAt === null || typeof g.standaloneEndsAt === "string"
            ? { standaloneEndsAt: g.standaloneEndsAt }
            : {}),
          ...(g.serviceId === null || typeof g.serviceId === "number"
            ? { serviceId: g.serviceId }
            : {}),
          ...(g.grantId === null || typeof g.grantId === "number"
            ? { grantId: g.grantId }
            : {}),
          ...(typeof g.isLiveProtected === "boolean"
            ? { isLiveProtected: g.isLiveProtected }
            : {}),
          ...(typeof g.importCurrentUsage === "boolean"
            ? { importCurrentUsage: g.importCurrentUsage }
            : {}),
          ...(g.note === null || typeof g.note === "string"
            ? { note: g.note }
            : {}),
          bindings,
        });
      }

      try {
        const result = await importSelectedTrafficAccounts(
          serviceOptions,
          groups,
          auth.admin.userId,
        );
        return reply.code(201).send(result);
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.patch<{ Params: { id: string }; Body: unknown }>(
    "/api/admin/traffic/accounts/:id",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const accountId = positiveId(request.params.id);
      const body = plainObject(request.body);
      if (accountId === null || body === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      const allowed = new Set([
        "displayName",
        "monthlyQuotaBytes",
        "cycleDays",
        "standaloneEndsAt",
        "serviceId",
        "grantId",
        "isLiveProtected",
        "autoEnforce",
        "note",
        "deliverToBuyer",
      ]);
      if (
        Object.keys(body).length === 0 ||
        Object.keys(body).some((k) => !allowed.has(k))
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (body.displayName !== undefined && typeof body.displayName !== "string") {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (
        body.monthlyQuotaBytes !== undefined &&
        (typeof body.monthlyQuotaBytes !== "number" ||
          !Number.isSafeInteger(body.monthlyQuotaBytes))
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (
        body.cycleDays !== undefined &&
        (typeof body.cycleDays !== "number" ||
          !Number.isSafeInteger(body.cycleDays))
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (
        body.standaloneEndsAt !== undefined &&
        body.standaloneEndsAt !== null &&
        typeof body.standaloneEndsAt !== "string"
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (
        body.serviceId !== undefined &&
        body.serviceId !== null &&
        (typeof body.serviceId !== "number" ||
          !Number.isSafeInteger(body.serviceId) ||
          body.serviceId < 1)
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (
        body.grantId !== undefined &&
        body.grantId !== null &&
        (typeof body.grantId !== "number" ||
          !Number.isSafeInteger(body.grantId) ||
          body.grantId < 1)
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (
        body.isLiveProtected !== undefined &&
        typeof body.isLiveProtected !== "boolean"
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (
        body.autoEnforce !== undefined &&
        typeof body.autoEnforce !== "boolean"
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (
        body.note !== undefined &&
        body.note !== null &&
        typeof body.note !== "string"
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      let deliverToBuyer: DeliverToBuyerInput | undefined;
      if (body.deliverToBuyer !== undefined && body.deliverToBuyer !== null) {
        const parsedDeliver = parseDeliverToBuyerBody(body.deliverToBuyer);
        if (parsedDeliver === null) {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        deliverToBuyer = parsedDeliver;
      }

      try {
        const account = await updateTrafficAccount(
          serviceOptions,
          accountId,
          {
            ...(body.displayName !== undefined
              ? { displayName: body.displayName }
              : {}),
            ...(body.monthlyQuotaBytes !== undefined
              ? { monthlyQuotaBytes: body.monthlyQuotaBytes }
              : {}),
            ...(body.cycleDays !== undefined
              ? { cycleDays: body.cycleDays }
              : {}),
            ...(body.standaloneEndsAt !== undefined
              ? { standaloneEndsAt: body.standaloneEndsAt }
              : {}),
            ...(body.serviceId !== undefined
              ? { serviceId: body.serviceId }
              : {}),
            ...(body.grantId !== undefined ? { grantId: body.grantId } : {}),
            ...(body.isLiveProtected !== undefined
              ? { isLiveProtected: body.isLiveProtected }
              : {}),
            ...(body.autoEnforce !== undefined
              ? { autoEnforce: body.autoEnforce }
              : {}),
            ...(body.note !== undefined ? { note: body.note } : {}),
            ...(deliverToBuyer !== undefined ? { deliverToBuyer } : {}),
          },
          auth.admin.userId,
          auth.admin.email,
        );
        return reply.code(200).send({ account });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Params: { id: string }; Body: unknown }>(
    "/api/admin/traffic/accounts/:id/topup",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const accountId = positiveId(request.params.id);
      const body = plainObject(request.body);
      if (
        accountId === null ||
        body === null ||
        Object.keys(body).some((k) => k !== "addBytes2x") ||
        typeof body.addBytes2x !== "number"
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        const account = await addTrafficAccountTopup(
          serviceOptions,
          accountId,
          body.addBytes2x,
          auth.admin.userId,
        );
        return reply.code(200).send({ account });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Params: { id: string }; Body: unknown }>(
    "/api/admin/traffic/accounts/:id/extend-expiry",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const accountId = positiveId(request.params.id);
      const body = plainObject(request.body);
      if (
        accountId === null ||
        body === null ||
        Object.keys(body).some((k) => k !== "addDays" && k !== "resetCycle") ||
        typeof body.addDays !== "number" ||
        (body.resetCycle !== undefined && typeof body.resetCycle !== "boolean")
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        const account = await extendTrafficAccountExpiry(
          serviceOptions,
          accountId,
          body.addDays,
          auth.admin.userId,
          { resetCycle: body.resetCycle === true },
        );
        return reply.code(200).send({ account });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Params: { id: string } }>(
    "/api/admin/traffic/accounts/:id/reset-cycle",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const accountId = positiveId(request.params.id);
      if (accountId === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        const account = await resetTrafficAccountCycle(
          serviceOptions,
          accountId,
          auth.admin.userId,
        );
        return reply.code(200).send({ account });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Params: { id: string } }>(
    "/api/admin/traffic/accounts/:id/enable",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const accountId = positiveId(request.params.id);
      if (accountId === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        const account = await setTrafficAccountManualEnable(
          serviceOptions,
          accountId,
          true,
          auth.admin.userId,
        );
        return reply.code(200).send({ account });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Params: { id: string } }>(
    "/api/admin/traffic/accounts/:id/disable",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const accountId = positiveId(request.params.id);
      if (accountId === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        const account = await setTrafficAccountManualEnable(
          serviceOptions,
          accountId,
          false,
          auth.admin.userId,
        );
        return reply.code(200).send({ account });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  function parseAddLegBody(raw: unknown): AddTrafficLegInput | null {
    const obj = plainObject(raw);
    if (obj === null) return null;
    const role = obj.role;
    if (
      role !== undefined &&
      role !== "primary" &&
      role !== "live" &&
      role !== "app" &&
      role !== "backup"
    ) {
      return null;
    }
    if (obj.mode === "bind_existing") {
      if (
        typeof obj.nodeId !== "number" ||
        !Number.isSafeInteger(obj.nodeId) ||
        obj.nodeId < 1 ||
        typeof obj.clientEmail !== "string"
      ) {
        return null;
      }
      if (
        obj.importCurrentUsage !== undefined &&
        typeof obj.importCurrentUsage !== "boolean"
      ) {
        return null;
      }
      if (
        obj.excludeFromSub !== undefined &&
        typeof obj.excludeFromSub !== "boolean"
      ) {
        return null;
      }
      return {
        mode: "bind_existing",
        nodeId: obj.nodeId,
        clientEmail: obj.clientEmail,
        ...(role !== undefined ? { role } : {}),
        ...(obj.importCurrentUsage !== undefined
          ? { importCurrentUsage: obj.importCurrentUsage }
          : {}),
        ...(obj.excludeFromSub !== undefined
          ? { excludeFromSub: obj.excludeFromSub }
          : {}),
      };
    }
    if (obj.mode === "create_remote") {
      if (
        typeof obj.nodeId !== "number" ||
        !Number.isSafeInteger(obj.nodeId) ||
        obj.nodeId < 1 ||
        typeof obj.inboundId !== "number" ||
        !Number.isSafeInteger(obj.inboundId) ||
        obj.inboundId < 1 ||
        typeof obj.clientEmail !== "string"
      ) {
        return null;
      }
      if (obj.comment !== undefined && typeof obj.comment !== "string") {
        return null;
      }
      if (
        obj.targetExitKey !== undefined &&
        obj.targetExitKey !== null &&
        typeof obj.targetExitKey !== "string"
      ) {
        return null;
      }
      if (
        obj.confirmPort443Routing !== undefined &&
        typeof obj.confirmPort443Routing !== "boolean"
      ) {
        return null;
      }
      if (
        obj.excludeFromSub !== undefined &&
        typeof obj.excludeFromSub !== "boolean"
      ) {
        return null;
      }
      if (
        obj.terminalProfile !== undefined &&
        obj.terminalProfile !== "wg_carrier" &&
        obj.terminalProfile !== "wireguard_full" &&
        obj.terminalProfile !== "socks_app"
      ) {
        return null;
      }
      return {
        mode: "create_remote",
        nodeId: obj.nodeId,
        inboundId: obj.inboundId,
        clientEmail: obj.clientEmail,
        ...(obj.comment !== undefined ? { comment: obj.comment } : {}),
        ...(role !== undefined ? { role } : {}),
        ...(obj.terminalProfile !== undefined
          ? { terminalProfile: obj.terminalProfile }
          : {}),
        ...(obj.targetExitKey !== undefined
          ? { targetExitKey: obj.targetExitKey }
          : {}),
        ...(obj.confirmPort443Routing !== undefined
          ? { confirmPort443Routing: obj.confirmPort443Routing }
          : {}),
        ...(obj.excludeFromSub !== undefined
          ? { excludeFromSub: obj.excludeFromSub }
          : {}),
      };
    }
    return null;
  }

  app.get<{ Params: { id: string } }>(
    "/api/admin/traffic/nodes/:id/panel-url",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      const nodeId = positiveId(request.params.id);
      if (nodeId === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        return reply.code(200).send(
          getXuiNodePanelUrl(
            dependencies.database,
            dependencies.encKeyring,
            nodeId,
          ),
        );
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.get<{ Params: { id: string } }>(
    "/api/admin/traffic/nodes/:id/inbounds",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      const nodeId = positiveId(request.params.id);
      if (nodeId === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (blockIfNoRemoteWrites(reply)) return;
      try {
        const result = await listXuiNodeProvisioningOptions(
          serviceOptions,
          nodeId,
        );
        return reply.code(200).send(result);
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Body: unknown }>(
    "/api/admin/traffic/accounts",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const body = plainObject(request.body);
      if (
        body === null ||
        typeof body.accountKey !== "string" ||
        typeof body.displayName !== "string" ||
        typeof body.monthlyQuotaBytes !== "number" ||
        !Number.isSafeInteger(body.monthlyQuotaBytes)
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      let initialLeg: AddTrafficLegInput | null | undefined;
      if (body.initialLeg !== undefined && body.initialLeg !== null) {
        const parsedLeg = parseAddLegBody(body.initialLeg);
        if (parsedLeg === null) {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        initialLeg = parsedLeg;
      }
      let deliverToBuyer: DeliverToBuyerInput | undefined;
      if (body.deliverToBuyer !== undefined && body.deliverToBuyer !== null) {
        const parsedDeliver = parseDeliverToBuyerBody(body.deliverToBuyer);
        if (parsedDeliver === null) {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        deliverToBuyer = parsedDeliver;
      }
      try {
        const account = await createManagedTrafficAccount(
          serviceOptions,
          {
            accountKey: body.accountKey,
            displayName: body.displayName,
            monthlyQuotaBytes: body.monthlyQuotaBytes,
            ...(typeof body.cycleDays === "number"
              ? { cycleDays: body.cycleDays }
              : {}),
            ...(body.standaloneEndsAt === null ||
            typeof body.standaloneEndsAt === "string"
              ? { standaloneEndsAt: body.standaloneEndsAt }
              : {}),
            ...(body.serviceId === null || typeof body.serviceId === "number"
              ? { serviceId: body.serviceId }
              : {}),
            ...(body.grantId === null || typeof body.grantId === "number"
              ? { grantId: body.grantId }
              : {}),
            ...(typeof body.isLiveProtected === "boolean"
              ? { isLiveProtected: body.isLiveProtected }
              : {}),
            ...(typeof body.autoEnforce === "boolean"
              ? { autoEnforce: body.autoEnforce }
              : {}),
            ...(body.note === null || typeof body.note === "string"
              ? { note: body.note }
              : {}),
            ...(initialLeg !== undefined ? { initialLeg } : {}),
            ...(deliverToBuyer !== undefined ? { deliverToBuyer } : {}),
          },
          auth.admin.userId,
          auth.admin.email,
        );
        return reply.code(201).send({ account });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Params: { id: string }; Body: unknown }>(
    "/api/admin/traffic/accounts/:id/deliver",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const accountId = positiveId(request.params.id);
      const deliverPayload = parseDeliverToBuyerBody(request.body);
      if (accountId === null || deliverPayload === null || !deliverPayload.enabled) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        const account = await deliverTrafficAccountToBuyer(
          serviceOptions,
          accountId,
          deliverPayload,
          { adminUserId: auth.admin.userId, adminEmail: auth.admin.email },
        );
        return reply.code(200).send({ account });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.delete<{ Params: { id: string }; Body: unknown }>(
    "/api/admin/traffic/accounts/:id",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const accountId = positiveId(request.params.id);
      if (accountId === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      let deleteRemoteClients = false;
      if (request.body !== undefined && request.body !== null) {
        const body = plainObject(request.body);
        if (
          body === null ||
          (body.deleteRemoteClients !== undefined &&
            typeof body.deleteRemoteClients !== "boolean")
        ) {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        deleteRemoteClients = body.deleteRemoteClients === true;
      }
      try {
        const s2ClientRow = dependencies.database
          .prepare("SELECT client_id FROM stage2_oneclick_deliveries WHERE account_id = ? LIMIT 1")
          .all(accountId)[0] as { readonly client_id: string } | undefined;
        await deleteTrafficAccount(
          serviceOptions,
          accountId,
          deleteRemoteClients,
          auth.admin.userId,
        );
        if (s2ClientRow?.client_id) {
          await retireStage2TenantOnFnos(stage2DeliveryRuntime, s2ClientRow.client_id);
        }
        return reply.code(200).send({ deleted: true });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Params: { id: string }; Body: unknown }>(
    "/api/admin/traffic/accounts/:id/bindings",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const accountId = positiveId(request.params.id);
      const legInput = parseAddLegBody(request.body);
      if (accountId === null || legInput === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        const account = await addBindingToTrafficAccount(
          serviceOptions,
          accountId,
          legInput,
          auth.admin.userId,
        );
        return reply.code(201).send({ account });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.delete<{ Params: { id: string; bindingId: string }; Body: unknown }>(
    "/api/admin/traffic/accounts/:id/bindings/:bindingId",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const accountId = positiveId(request.params.id);
      const bindingId = positiveId(request.params.bindingId);
      if (accountId === null || bindingId === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      let deleteRemoteClient = false;
      if (request.body !== undefined && request.body !== null) {
        const body = plainObject(request.body);
        if (
          body === null ||
          (body.deleteRemoteClient !== undefined &&
            typeof body.deleteRemoteClient !== "boolean")
        ) {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        deleteRemoteClient = body.deleteRemoteClient === true;
      }
      try {
        const account = await removeBindingFromTrafficAccount(
          serviceOptions,
          accountId,
          bindingId,
          deleteRemoteClient,
          auth.admin.userId,
        );
        return reply.code(200).send({ account });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.patch<{ Params: { id: string; bindingId: string }; Body: unknown }>(
    "/api/admin/traffic/accounts/:id/bindings/:bindingId",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const accountId = positiveId(request.params.id);
      const bindingId = positiveId(request.params.bindingId);
      const body = plainObject(request.body);
      const allowed = new Set([
        "comment",
        "role",
        "enabled",
        "clearEmailAlert",
        "excludeFromSub",
        "targetExitKey",
      ]);
      if (
        accountId === null ||
        bindingId === null ||
        body === null ||
        Object.keys(body).length === 0 ||
        Object.keys(body).some((k) => !allowed.has(k))
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (body.comment !== undefined && typeof body.comment !== "string") {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (
        body.role !== undefined &&
        body.role !== "primary" &&
        body.role !== "live" &&
        body.role !== "app" &&
        body.role !== "backup"
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (body.enabled !== undefined && typeof body.enabled !== "boolean") {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (
        body.clearEmailAlert !== undefined &&
        typeof body.clearEmailAlert !== "boolean"
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (
        body.excludeFromSub !== undefined &&
        typeof body.excludeFromSub !== "boolean"
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (
        body.targetExitKey !== undefined &&
        typeof body.targetExitKey !== "string"
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        const account = await updateTrafficBinding(
          serviceOptions,
          accountId,
          bindingId,
          {
            ...(body.comment !== undefined ? { comment: body.comment } : {}),
            ...(body.role !== undefined ? { role: body.role } : {}),
            ...(body.enabled !== undefined ? { enabled: body.enabled } : {}),
            ...(body.clearEmailAlert !== undefined
              ? { clearEmailAlert: body.clearEmailAlert }
              : {}),
            ...(body.excludeFromSub !== undefined
              ? { excludeFromSub: body.excludeFromSub }
              : {}),
            ...(body.targetExitKey !== undefined
              ? { targetExitKey: body.targetExitKey }
              : {}),
          },
          auth.admin.userId,
        );
        return reply.code(200).send({ account });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.patch<{ Params: { id: string; bindingId: string }; Body: unknown }>(
    "/api/admin/traffic/accounts/:id/bindings/:bindingId/comment",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const accountId = positiveId(request.params.id);
      const bindingId = positiveId(request.params.bindingId);
      const body = plainObject(request.body);
      if (
        accountId === null ||
        bindingId === null ||
        body === null ||
        Object.keys(body).some((k) => k !== "comment") ||
        typeof body.comment !== "string"
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        const account = await updateTrafficBindingComment(
          serviceOptions,
          accountId,
          bindingId,
          body.comment,
          auth.admin.userId,
        );
        return reply.code(200).send({ account });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.get<{ Params: { id: string; bindingId: string } }>(
    "/api/admin/traffic/accounts/:id/bindings/:bindingId/links",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      const accountId = positiveId(request.params.id);
      const bindingId = positiveId(request.params.bindingId);
      if (accountId === null || bindingId === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        const result = await fetchTrafficBindingShareLinks(
          serviceOptions,
          accountId,
          bindingId,
        );
        return reply.code(200).send(result);
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Params: { id: string }; Body: unknown }>(
    "/api/admin/traffic/accounts/:id/sub-token",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const accountId = positiveId(request.params.id);
      if (accountId === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      let rotate = false;
      if (request.body !== undefined && request.body !== null) {
        const body = plainObject(request.body);
        if (
          body === null ||
          Object.keys(body).some((k) => k !== "rotate") ||
          (body.rotate !== undefined && typeof body.rotate !== "boolean")
        ) {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        rotate = body.rotate === true;
      }
      try {
        const tokenInfo = ensureOrRotateTrafficAccountSubToken(
          dependencies.database,
          dependencies.encKeyring,
          accountId,
          rotate,
          auth.admin.userId,
          dependencies.now,
          dependencies.publicWebOrigin,
        );
        return reply.code(200).send(tokenInfo);
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.get<{ Querystring: { q?: string } }>(
    "/api/admin/traffic/clients/search",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (
        request.query.q !== undefined &&
        typeof request.query.q !== "string"
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (blockIfNoRemoteWrites(reply)) return;
      try {
        const result = await searchClientsAcrossNodes(
          serviceOptions,
          request.query.q,
        );
        return reply.code(200).send(result);
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.put<{ Params: { exitKey: string }; Body: unknown }>(
    "/api/admin/traffic/exits/:exitKey/note",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const body = plainObject(request.body);
      const allowedExitKeys = new Set(["label", "region", "exitDomain", "exitIp"]);
      const optStr = (v: unknown) =>
        v === undefined || v === null || typeof v === "string";
      if (
        body === null ||
        Object.keys(body).length === 0 ||
        Object.keys(body).some((k) => !allowedExitKeys.has(k)) ||
        !optStr(body.label) ||
        !optStr(body.region) ||
        !optStr(body.exitDomain) ||
        !optStr(body.exitIp)
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        const result = upsertResidentialExitNote(
          dependencies.database,
          request.params.exitKey,
          {
            ...(body.label !== undefined
              ? { label: body.label as string | null }
              : {}),
            ...(body.region !== undefined
              ? { region: body.region as string | null }
              : {}),
            ...(body.exitDomain !== undefined
              ? { exitDomain: body.exitDomain as string | null }
              : {}),
            ...(body.exitIp !== undefined
              ? { exitIp: body.exitIp as string | null }
              : {}),
          },
          auth.admin.userId,
          dependencies.now,
        );
        return reply.code(200).send(result);
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Params: { id: string }; Body: unknown }>(
    "/api/admin/traffic/nodes/:id/apply-pending-routes",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      if (blockIfNoRemoteWrites(reply)) return;
      const nodeId = positiveId(request.params.id);
      if (nodeId === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      let force = false;
      if (request.body !== undefined && request.body !== null) {
        const body = plainObject(request.body);
        if (
          body === null ||
          Object.keys(body).some((k) => k !== "force") ||
          (body.force !== undefined && typeof body.force !== "boolean")
        ) {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        force = body.force === true;
      }
      try {
        const result = await applyPendingNodeRoutesNow(
          serviceOptions,
          nodeId,
          { force },
          auth.admin.userId,
        );
        return reply.code(200).send({
          ...result,
          ...buildOverviewPayload(),
        });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Params: { id: string }; Body: unknown }>(
    "/api/admin/traffic/nodes/:id/rollback-routing",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      if (blockIfNoRemoteWrites(reply)) return;
      const nodeId = positiveId(request.params.id);
      if (nodeId === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      let force = false;
      if (request.body !== undefined && request.body !== null) {
        const body = plainObject(request.body);
        if (
          body === null ||
          Object.keys(body).some((k) => k !== "force") ||
          (body.force !== undefined && typeof body.force !== "boolean")
        ) {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        force = body.force === true;
      }
      try {
        const result = await rollbackLatestNodeRoutingSnapshot(
          serviceOptions,
          nodeId,
          { force },
          auth.admin.userId,
        );
        return reply.code(200).send({
          ...result,
          ...buildOverviewPayload(),
        });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  // =========================================================================
  // Centralized Residential Exit Pool Management Routes
  // =========================================================================
  app.get("/api/admin/traffic/residential-pool", async (request, reply) => {
    setNoStore(reply);
    const auth = authorizeAdmin(request, dependencies);
    if (!auth.ok) {
      return reply.code(auth.statusCode).send(errorBody(auth.code));
    }
    try {
      return reply.code(200).send({
        residentialPool: listResidentialExitPool(
          dependencies.database,
          dependencies.now,
        ),
      });
    } catch (error) {
      return domainErrorReply(error, reply);
    }
  });

  app.post(
    "/api/admin/traffic/residential-pool/extract",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      if (blockIfNoRemoteWrites(reply)) return;
      try {
        const result = await extractResidentialExitsFromNodes(
          serviceOptions,
          auth.admin.userId,
        );
        return reply.code(200).send({
          ...result,
          ...buildOverviewPayload(),
        });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Body: unknown }>(
    "/api/admin/traffic/residential-pool/init-script",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const body =
        request.body === undefined || request.body === null
          ? {}
          : plainObject(request.body);
      if (body === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      const optStr = (v: unknown) =>
        v === undefined || v === null || typeof v === "string";
      const optNum = (v: unknown) =>
        v === undefined || (typeof v === "number" && Number.isSafeInteger(v));
      const optBool = (v: unknown) =>
        v === undefined || typeof v === "boolean";
      if (
        !optStr(body.labelPrefix) ||
        !optStr(body.region) ||
        !optStr(body.isp) ||
        !optStr(body.whitelistIps) ||
        !optNum(body.startPort) ||
        !optNum(body.endPort) ||
        !optNum(body.wgPort) ||
        !optBool(body.enableWireguardLive) ||
        !optBool(body.autoWhitelistRelays)
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        const relayWhitelistIps = collectEnabledRelayWhitelistIps(
          dependencies.database,
        );
        const effectiveWhitelist =
          typeof body.whitelistIps === "string" && body.whitelistIps.trim().length > 0
            ? body.whitelistIps
            : body.autoWhitelistRelays === true
              ? relayWhitelistIps.join(", ")
              : null;
        const generated = generateResidentialInitScript({
          labelPrefix: (body.labelPrefix as string | null | undefined) ?? null,
          region: (body.region as string | null | undefined) ?? null,
          isp: (body.isp as string | null | undefined) ?? null,
          ...(typeof body.startPort === "number"
            ? { startPort: body.startPort }
            : {}),
          ...(typeof body.endPort === "number"
            ? { endPort: body.endPort }
            : {}),
          ...(typeof body.enableWireguardLive === "boolean"
            ? { enableWireguardLive: body.enableWireguardLive }
            : {}),
          ...(typeof body.wgPort === "number" ? { wgPort: body.wgPort } : {}),
          whitelistIps: effectiveWhitelist,
        });
        return reply.code(200).send({
          ...generated,
          relayWhitelistIps,
        });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Body: unknown }>(
    "/api/admin/traffic/residential-pool/import",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const body = plainObject(request.body);
      if (body === null || typeof body.rawText !== "string") {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      const optStr = (v: unknown) =>
        v === undefined || v === null || typeof v === "string";
      if (
        !optStr(body.defaultRegion) ||
        !optStr(body.defaultIsp) ||
        !optStr(body.vendorName) ||
        !optStr(body.monthlyCostNote) ||
        !optStr(body.upstreamExpiresAt) ||
        (body.allocationMode !== undefined &&
          body.allocationMode !== "exclusive" &&
          body.allocationMode !== "shared") ||
        (body.maxAccounts !== undefined &&
          (typeof body.maxAccounts !== "number" ||
            !Number.isSafeInteger(body.maxAccounts))) ||
        (body.monthlyCapBytes !== undefined &&
          (typeof body.monthlyCapBytes !== "number" ||
            !Number.isSafeInteger(body.monthlyCapBytes)))
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        const result = importResidentialExitsBatch(
          serviceOptions,
          {
            rawText: body.rawText,
            defaultRegion:
              (body.defaultRegion as string | null | undefined) ?? null,
            defaultIsp: (body.defaultIsp as string | null | undefined) ?? null,
            ...(body.allocationMode !== undefined
              ? {
                  allocationMode:
                    body.allocationMode as ResidentialAllocationMode,
                }
              : {}),
            ...(typeof body.maxAccounts === "number"
              ? { maxAccounts: body.maxAccounts }
              : {}),
            vendorName: (body.vendorName as string | null | undefined) ?? null,
            monthlyCostNote:
              (body.monthlyCostNote as string | null | undefined) ?? null,
            ...(typeof body.monthlyCapBytes === "number"
              ? { monthlyCapBytes: body.monthlyCapBytes }
              : {}),
            upstreamExpiresAt:
              (body.upstreamExpiresAt as string | null | undefined) ?? null,
          },
          auth.admin.userId,
        );
        if (!noRemoteWrites) {
          await inspectResidentialExitsIpIntel(
            serviceOptions,
            { probeSocksEgress: false },
            null,
          );
        }
        return reply.code(200).send({
          importedCount: result.importedCount,
          ...buildOverviewPayload(),
        });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Body: unknown }>(
    "/api/admin/traffic/residential-pool/inspect-ip",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      if (blockIfNoRemoteWrites(reply)) return;
      let exitIds: number[] | undefined;
      let probeSocksEgress: boolean | undefined;
      let calibrateRegionAndIsp: boolean | undefined;
      if (request.body !== undefined && request.body !== null) {
        const body = plainObject(request.body);
        if (body === null) {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        if (body.exitIds !== undefined) {
          if (
            !Array.isArray(body.exitIds) ||
            body.exitIds.some(
              (id) =>
                typeof id !== "number" || !Number.isSafeInteger(id) || id < 1,
            )
          ) {
            return reply.code(400).send(errorBody("invalid_request"));
          }
          exitIds = body.exitIds as number[];
        }
        if (body.probeSocksEgress !== undefined) {
          if (typeof body.probeSocksEgress !== "boolean") {
            return reply.code(400).send(errorBody("invalid_request"));
          }
          probeSocksEgress = body.probeSocksEgress;
        }
        if (body.calibrateRegionAndIsp !== undefined) {
          if (typeof body.calibrateRegionAndIsp !== "boolean") {
            return reply.code(400).send(errorBody("invalid_request"));
          }
          calibrateRegionAndIsp = body.calibrateRegionAndIsp;
        }
      }
      try {
        const result = await inspectResidentialExitsIpIntel(
          serviceOptions,
          {
            ...(exitIds !== undefined ? { exitIds } : {}),
            ...(probeSocksEgress !== undefined ? { probeSocksEgress } : {}),
            ...(calibrateRegionAndIsp !== undefined
              ? { calibrateRegionAndIsp }
              : {}),
          },
          auth.admin.userId,
        );
        return reply.code(200).send({
          ...result,
          ...buildOverviewPayload(),
        });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Body: unknown }>(
    "/api/admin/traffic/residential-pool/probe",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      if (blockIfNoRemoteWrites(reply)) return;
      let exitIds: number[] | undefined;
      if (request.body !== undefined && request.body !== null) {
        const body = plainObject(request.body);
        if (body === null) {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        if (body.exitIds !== undefined) {
          if (
            !Array.isArray(body.exitIds) ||
            body.exitIds.some(
              (id) =>
                typeof id !== "number" || !Number.isSafeInteger(id) || id < 1,
            )
          ) {
            return reply.code(400).send(errorBody("invalid_request"));
          }
          exitIds = body.exitIds as number[];
        }
      }
      try {
        const result = await probeResidentialExitsHealth(
          serviceOptions,
          exitIds,
        );
        return reply.code(200).send({
          ...result,
          ...buildOverviewPayload(),
        });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.patch<{ Params: { hostId: string }; Body: unknown }>(
    "/api/admin/traffic/residential-pool/hosts/:hostId",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const hostId = positiveId(request.params.hostId);
      const body = plainObject(request.body);
      if (hostId === null || body === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      const optStr = (v: unknown) =>
        v === undefined || v === null || typeof v === "string";
      if (
        (body.label !== undefined && typeof body.label !== "string") ||
        !optStr(body.region) ||
        !optStr(body.isp) ||
        !optStr(body.vendorName) ||
        !optStr(body.monthlyCostNote) ||
        !optStr(body.upstreamExpiresAt) ||
        !optStr(body.note) ||
        (body.monthlyCapBytes !== undefined &&
          (typeof body.monthlyCapBytes !== "number" ||
            !Number.isSafeInteger(body.monthlyCapBytes))) ||
        (body.billingResetDay !== undefined &&
          (typeof body.billingResetDay !== "number" ||
            !Number.isSafeInteger(body.billingResetDay)))
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        updateResidentialExitHost(
          dependencies.database,
          hostId,
          {
            ...(typeof body.label === "string" ? { label: body.label } : {}),
            ...(body.region !== undefined
              ? { region: body.region as string | null }
              : {}),
            ...(body.isp !== undefined
              ? { isp: body.isp as string | null }
              : {}),
            ...(typeof body.monthlyCapBytes === "number"
              ? { monthlyCapBytes: body.monthlyCapBytes }
              : {}),
            ...(typeof body.billingResetDay === "number"
              ? { billingResetDay: body.billingResetDay }
              : {}),
            ...(body.vendorName !== undefined
              ? { vendorName: body.vendorName as string | null }
              : {}),
            ...(body.monthlyCostNote !== undefined
              ? { monthlyCostNote: body.monthlyCostNote as string | null }
              : {}),
            ...(body.upstreamExpiresAt !== undefined
              ? { upstreamExpiresAt: body.upstreamExpiresAt as string | null }
              : {}),
            ...(body.note !== undefined
              ? { note: body.note as string | null }
              : {}),
          },
          auth.admin.userId,
          dependencies.now,
        );
        return reply.code(200).send(buildOverviewPayload());
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.patch<{ Params: { exitId: string }; Body: unknown }>(
    "/api/admin/traffic/residential-pool/exits/:exitId",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const exitId = positiveId(request.params.exitId);
      const body = plainObject(request.body);
      if (exitId === null || body === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      const optStr = (v: unknown) =>
        v === undefined || v === null || typeof v === "string";
      if (
        (body.label !== undefined && typeof body.label !== "string") ||
        !optStr(body.region) ||
        !optStr(body.isp) ||
        !optStr(body.egressIp) ||
        !optStr(body.purityNote) ||
        !optStr(body.upstreamExpiresAt) ||
        !optStr(body.note) ||
        (body.allocationMode !== undefined &&
          body.allocationMode !== "exclusive" &&
          body.allocationMode !== "shared") ||
        (body.maxAccounts !== undefined &&
          (typeof body.maxAccounts !== "number" ||
            !Number.isSafeInteger(body.maxAccounts))) ||
        (body.purityStatus !== undefined &&
          body.purityStatus !== "clean" &&
          body.purityStatus !== "polluted_disabled" &&
          body.purityStatus !== "standby")
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        updateResidentialExitMeta(
          dependencies.database,
          exitId,
          {
            ...(typeof body.label === "string" ? { label: body.label } : {}),
            ...(body.region !== undefined
              ? { region: body.region as string | null }
              : {}),
            ...(body.isp !== undefined
              ? { isp: body.isp as string | null }
              : {}),
            ...(body.egressIp !== undefined
              ? { egressIp: body.egressIp as string | null }
              : {}),
            ...(body.allocationMode !== undefined
              ? {
                  allocationMode:
                    body.allocationMode as ResidentialAllocationMode,
                }
              : {}),
            ...(typeof body.maxAccounts === "number"
              ? { maxAccounts: body.maxAccounts }
              : {}),
            ...(body.purityStatus !== undefined
              ? { purityStatus: body.purityStatus as ResidentialPurityStatus }
              : {}),
            ...(body.purityNote !== undefined
              ? { purityNote: body.purityNote as string | null }
              : {}),
            ...(body.upstreamExpiresAt !== undefined
              ? { upstreamExpiresAt: body.upstreamExpiresAt as string | null }
              : {}),
            ...(body.note !== undefined
              ? { note: body.note as string | null }
              : {}),
          },
          auth.admin.userId,
          dependencies.now,
        );
        return reply.code(200).send(buildOverviewPayload());
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.delete<{ Params: { exitId: string } }>(
    "/api/admin/traffic/residential-pool/exits/:exitId",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const exitId = positiveId(request.params.exitId);
      if (exitId === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        deleteResidentialExit(
          dependencies.database,
          exitId,
          auth.admin.userId,
          dependencies.now,
        );
        return reply.code(200).send({
          deleted: true,
          ...buildOverviewPayload(),
        });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Params: { exitId: string }; Body: unknown }>(
    "/api/admin/traffic/residential-pool/exits/:exitId/sync-nodes",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const exitId = positiveId(request.params.exitId);
      const body = plainObject(request.body);
      if (
        exitId === null ||
        body === null ||
        !Array.isArray(body.nodeIds) ||
        body.nodeIds.some(
          (id) => typeof id !== "number" || !Number.isSafeInteger(id) || id < 1,
        )
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (blockIfNoRemoteWrites(reply)) return;
      try {
        const result = await syncResidentialExitToNodes(
          serviceOptions,
          exitId,
          body.nodeIds as number[],
          auth.admin.userId,
        );
        return reply.code(200).send({
          ...result,
          ...buildOverviewPayload(),
        });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Params: { exitId: string }; Body: unknown }>(
    "/api/admin/traffic/residential-pool/exits/:exitId/replace",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const exitId = positiveId(request.params.exitId);
      const body = plainObject(request.body);
      if (
        exitId === null ||
        body === null ||
        (body.protocol !== "socks" && body.protocol !== "shadowsocks") ||
        typeof body.connectHost !== "string" ||
        typeof body.connectPort !== "number" ||
        !Number.isSafeInteger(body.connectPort)
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      const optStr = (v: unknown) =>
        v === undefined || v === null || typeof v === "string";
      if (
        !optStr(body.egressIp) ||
        !optStr(body.cipherOrFlow) ||
        !optStr(body.username) ||
        !optStr(body.password) ||
        !optStr(body.label) ||
        !optStr(body.region)
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (blockIfNoRemoteWrites(reply)) return;
      try {
        const result = await replaceResidentialExitEndpoint(
          serviceOptions,
          exitId,
          {
            protocol: body.protocol,
            connectHost: body.connectHost,
            connectPort: body.connectPort,
            ...(body.egressIp !== undefined
              ? { egressIp: body.egressIp as string | null }
              : {}),
            ...(body.cipherOrFlow !== undefined
              ? { cipherOrFlow: body.cipherOrFlow as string | null }
              : {}),
            ...(body.username !== undefined
              ? { username: body.username as string | null }
              : {}),
            ...(body.password !== undefined
              ? { password: body.password as string | null }
              : {}),
            ...(typeof body.label === "string" ? { label: body.label } : {}),
            ...(body.region !== undefined
              ? { region: body.region as string | null }
              : {}),
          },
          auth.admin.userId,
        );
        return reply.code(200).send({
          ...result,
          ...buildOverviewPayload(),
        });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Params: { exitId: string } }>(
    "/api/admin/traffic/residential-pool/exits/:exitId/detect-egress-ip",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const exitId = positiveId(request.params.exitId);
      if (exitId === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (blockIfNoRemoteWrites(reply)) return;
      try {
        const result = await detectResidentialExitEgressIp(
          serviceOptions,
          exitId,
          auth.admin.userId,
        );
        return reply.code(200).send({
          ...result,
          ...buildOverviewPayload(),
        });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Params: { bindingId: string }; Body: unknown }>(
    "/api/admin/traffic/bindings/:bindingId/switch-port-exit",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const bindingId = positiveId(request.params.bindingId);
      const body = plainObject(request.body);
      if (
        bindingId === null ||
        body === null ||
        typeof body.targetExitId !== "number" ||
        !Number.isSafeInteger(body.targetExitId) ||
        body.targetExitId < 1
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (blockIfNoRemoteWrites(reply)) return;
      try {
        const result = await switchNon443InboundPortResidentialExit(
          serviceOptions,
          bindingId,
          body.targetExitId,
          auth.admin.userId,
        );
        return reply.code(200).send({
          ...result,
          ...buildOverviewPayload(),
        });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Params: { hostId: string }; Body: unknown }>(
    "/api/admin/traffic/residential-pool/hosts/:hostId/upgrade-bundle",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const hostId = positiveId(request.params.hostId);
      const body = plainObject(request.body);
      if (
        hostId === null ||
        body === null ||
        typeof body.rawBundle !== "string" ||
        (body.skipPreProbe !== undefined &&
          typeof body.skipPreProbe !== "boolean")
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (blockIfNoRemoteWrites(reply)) return;
      try {
        const result = await upgradeResidentialHostWithBundle(
          serviceOptions,
          hostId,
          {
            rawBundle: body.rawBundle,
            ...(typeof body.skipPreProbe === "boolean"
              ? { skipPreProbe: body.skipPreProbe }
              : {}),
          },
          auth.admin.userId,
        );
        return reply.code(200).send({
          ...result,
          ...buildOverviewPayload(),
        });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Body: unknown }>(
    "/api/admin/traffic/one-click-provision",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const rawBody = plainObject(request.body);
      const sealedStockEv =
        dependencies.nodeEnv !== "production" && noRemoteWrites
          ? dependencies.stockSampleAdmissionEvidence ?? null
          : null;
      // Allow EITHER explicit stockSampleAdmission correlation OR an ordinary full `/admin#traffic`
      // one-click UI payload (including routerTopology with all 4 role IDs, confirmedIps, and
      // incidental browser requestId) ONLY when it matches the single sealed local opted-in sample.
      // Wrong role/order/exit or partial input stays refused (409) with zero leases created.
      const matchedUiStockSelection =
        rawBody !== null &&
        rawBody.stockSampleAdmission === undefined &&
        sealedStockEv !== null
          ? matchSealedStockSampleUiOneClickPayload(rawBody, sealedStockEv)
          : null;
      if (rawBody !== null && (rawBody.stockSampleAdmission !== undefined || matchedUiStockSelection !== null)) {
        if (
          dependencies.nodeEnv === "production" ||
          !noRemoteWrites ||
          !dependencies.stockSampleAdmissionEvidence
        ) {
          return reply.code(403).send(errorBody("router_stock_sample_admission_disabled"));
        }
        let correlation: StockSampleAdmissionRequestCorrelation;
        if (rawBody.stockSampleAdmission !== undefined) {
          const corrObj = plainObject(rawBody.stockSampleAdmission);
          const allowedCorrKeys = new Set(["requestId", "fieldEpochId", "evidenceSha256"]);
          if (
            corrObj === null ||
            Object.keys(corrObj).some((k) => !allowedCorrKeys.has(k)) ||
            typeof corrObj.requestId !== "string" ||
            typeof corrObj.fieldEpochId !== "string" ||
            typeof corrObj.evidenceSha256 !== "string" ||
            rawBody.mode !== "new_account" ||
            rawBody.exitSource !== "pool" ||
            rawBody.preset !== "router_wg_live" ||
            !Array.isArray(rawBody.nodeIds) ||
            rawBody.nodeIds.length !== 2 ||
            rawBody.nodeIds.some((id) => typeof id !== "number" || !Number.isSafeInteger(id) || id < 1) ||
            typeof rawBody.exitId !== "number" ||
            !Number.isSafeInteger(rawBody.exitId) ||
            rawBody.exitId < 1 ||
            rawBody.deliverToBuyer !== undefined ||
            rawBody.serviceId != null ||
            rawBody.grantId != null ||
            rawBody.accountId != null ||
            rawBody.routerTopology !== undefined ||
            (rawBody.autoStageAfterPairing !== undefined && typeof rawBody.autoStageAfterPairing !== "boolean")
          ) {
            return reply.code(400).send(errorBody("invalid_request"));
          }
          correlation = {
            requestId: corrObj.requestId,
            fieldEpochId: corrObj.fieldEpochId,
            evidenceSha256: corrObj.evidenceSha256,
          };
        } else {
          correlation = {
            requestId: dependencies.stockSampleAdmissionEvidence.fieldIntent.requestId,
            fieldEpochId: dependencies.stockSampleAdmissionEvidence.fieldIntent.fieldEpochId,
            evidenceSha256: dependencies.stockSampleAdmissionEvidence.evidenceSha256,
          };
        }
        const oneClickAutoStageOptIn = rawBody.autoStageAfterPairing === true;
        if (oneClickAutoStageOptIn) {
          const autoReady = checkAutoStageContinuationRuntimeReady();
          if (!autoReady.ok) {
            return reply.code(autoReady.statusCode).send(errorBody(autoReady.code));
          }
        }
        try {
          const result = await admitVerifiedStockSampleOrder(
            {
              database: dependencies.database,
              encKeyring: dependencies.encKeyring,
              xuiClient,
              nodeEnv: dependencies.nodeEnv,
              noRemoteWrites,
              masterProvider: runtimeMasterProvider,
              now: dependencies.now,
            },
            dependencies.stockSampleAdmissionEvidence,
            correlation,
            matchedUiStockSelection !== null
              ? {
                  nodeIds: matchedUiStockSelection.nodeIds,
                  primaryExitId: matchedUiStockSelection.primaryExitId,
                  routerTopology: matchedUiStockSelection.routerTopology,
                  displayName: matchedUiStockSelection.displayName,
                  note: matchedUiStockSelection.note,
                }
              : {
                  nodeIds: rawBody.nodeIds as number[],
                  primaryExitId: rawBody.exitId as number,
                  displayName: typeof rawBody.displayName === "string" ? rawBody.displayName : null,
                  note: typeof rawBody.note === "string" ? rawBody.note : null,
                },
            auth.admin.userId,
            auth.admin.email,
          );
          if (oneClickAutoStageOptIn && runtimeMasterProvider && result.account) {
            const accountId = result.account.id;
            const approvedCommit = dependencies.stockSampleAdmissionEvidence.fieldIntent.approvedDeviceCommitment;
            const curState = readRouterDelivery(dependencies.database, accountId)?.state;
            if (curState && curState.phase === "staged") {
              assertStockSampleApprovedCommitment(
                dependencies.database,
                accountId,
                curState.generation,
                approvedCommit,
              );
              assignRouterDevice(
                dependencies.database,
                accountId,
                approvedCommit,
                deliveryClock(),
                auth.admin.userId,
              );
            }
            const assignedState = readRouterDelivery(dependencies.database, accountId)?.state;
            if (assignedState && assignedState.phase === "assigned" && assignedState.device) {
              armRouterDeliveryAutoStageContinuation(
                dependencies.database,
                accountId,
                {
                  source: "one_click_stock_sample",
                  deliveryId: assignedState.deliveryId,
                  generation: assignedState.generation,
                  configurationVersion: assignedState.configurationVersion,
                  deviceId: assignedState.device.id,
                  deviceCommitment: assignedState.device.credentialSha256,
                  masterSha256: runtimeMasterProvider.master.masterSha256,
                  liveGuardianScopeDigest: computeLiveGuardianScopeDigest(),
                },
                deliveryClock(),
                auth.admin.userId,
              );
            }
          }
          const overview = buildOverviewPayload();
          if (result.routerHandoff && result.account) {
            const accountId = result.account.id;
            const account = {
              ...result.account,
              bindings: result.account.bindings.map(({ clientUuid: _clientUuid, subId: _subId, ...binding }) => binding),
              routerDelivery: summarizeRouterDelivery(accountId),
            };
            return reply.code(200).send({
              ...result,
              ...overview,
              account,
              accounts: overview.accounts.map((item) => (item.id === accountId ? account : item)),
            });
          }
          return reply.code(200).send({ ...result, ...overview });
        } catch (error) {
          return domainErrorReply(error, reply);
        }
      }
      if (blockIfNoRemoteWrites(reply)) return;
      const body = plainObject(request.body);
      if (body === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      const optStr = (v: unknown) =>
        v === undefined || v === null || typeof v === "string";
      const optNullableInt = (v: unknown) =>
        v === undefined ||
        v === null ||
        (typeof v === "number" && Number.isSafeInteger(v));
      if (
        (body.mode !== "new_account" &&
          body.mode !== "attach_account" &&
          body.mode !== "mount_only") ||
        (body.exitSource !== "pool" &&
          body.exitSource !== "inline_import" &&
          body.exitSource !== "direct_node") ||
        (body.preset !== "daily_ai" &&
          body.preset !== "mobile_live" &&
          body.preset !== "router_wg_live" &&
          body.preset !== "combo_live_and_ai" &&
          body.preset !== "backup_line") ||
        !Array.isArray(body.nodeIds) ||
        body.nodeIds.length === 0 ||
        body.nodeIds.some(
          (id) => typeof id !== "number" || !Number.isSafeInteger(id) || id < 1,
        ) ||
        !optNullableInt(body.exitId) ||
        !optNullableInt(body.accountId) ||
        !optNullableInt(body.monthlyQuotaBytes) ||
        !optNullableInt(body.cycleDays) ||
        !optNullableInt(body.serviceId) ||
        !optNullableInt(body.grantId) ||
        !optStr(body.inlineRawText) ||
        !optStr(body.inlineRegion) ||
        !optStr(body.inlineIsp) ||
        !optStr(body.accountKey) ||
        !optStr(body.displayName) ||
        !optStr(body.standaloneEndsAt) ||
        !optStr(body.note) ||
        !optStr(body.inventoryDeviceId) ||
        !optStr(body.feishuAppIdSha256) ||
        (body.inlineAllocationMode !== undefined &&
          body.inlineAllocationMode !== "exclusive" &&
          body.inlineAllocationMode !== "shared") ||
        (body.autoEnforce !== undefined &&
          typeof body.autoEnforce !== "boolean") ||
        (body.skipPreProbe !== undefined &&
          typeof body.skipPreProbe !== "boolean")
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }

      let inboundIdByNodeId: Record<string, number> | undefined;
      if (
        body.inboundIdByNodeId !== undefined &&
        body.inboundIdByNodeId !== null
      ) {
        const rawMap = plainObject(body.inboundIdByNodeId);
        if (rawMap === null) {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        inboundIdByNodeId = {};
        for (const [k, v] of Object.entries(rawMap)) {
          if (typeof v !== "number" || !Number.isSafeInteger(v) || v < 1) {
            return reply.code(400).send(errorBody("invalid_request"));
          }
          inboundIdByNodeId[k] = v;
        }
      }

      let deliverToBuyer: DeliverToBuyerInput | undefined;
      if (body.deliverToBuyer !== undefined && body.deliverToBuyer !== null) {
        const parsedDeliver = parseDeliverToBuyerBody(body.deliverToBuyer);
        if (parsedDeliver === null) {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        deliverToBuyer = parsedDeliver;
      }

      try {
        const protoHeader = request.headers["x-forwarded-proto"];
        const hostHeader = request.headers.host;
        const reqOrigin =
          dependencies.publicWebOrigin ??
          (typeof hostHeader === "string" && hostHeader.trim().length > 0
            ? `${protoHeader === "https" ? "https" : "http"}://${hostHeader.trim()}`
            : undefined);

        const routerTopology = body.routerTopology === undefined
          ? undefined : parseRouterTopologySelection(body.routerTopology);
        if (routerTopology === null) return reply.code(400).send(errorBody("invalid_router_topology"));

        const stage2InventoryDeviceId =
          typeof body.inventoryDeviceId === "string" && body.inventoryDeviceId.trim().length > 0
            ? body.inventoryDeviceId.trim()
            : null;
        const stage2FeishuAppIdSha256 =
          typeof body.feishuAppIdSha256 === "string" && body.feishuAppIdSha256.trim().length > 0
            ? body.feishuAppIdSha256.trim().toLowerCase()
            : null;
        const stage2PayloadSha =
          routerTopology !== undefined
            ? computeOneClickBusinessPayloadSha256({
                mode: body.mode as string,
                exitSource: body.exitSource as string,
                preset: body.preset as string,
                nodeIds: body.nodeIds as number[],
                exitId: (body.exitId as number | null | undefined) ?? null,
                primaryRelayId: routerTopology.primaryRelayId,
                secondaryRelayId: routerTopology.secondaryRelayId,
                primaryExitId: routerTopology.primaryExitId,
                standbyExitId: routerTopology.standbyExitId,
                displayName: (body.displayName as string | null | undefined) ?? "",
                monthlyQuotaBytes:
                  typeof body.monthlyQuotaBytes === "number"
                    ? body.monthlyQuotaBytes
                    : 500 * 1024 * 1024 * 1024,
                cycleDays: typeof body.cycleDays === "number" ? body.cycleDays : 30,
                note: (body.note as string | null | undefined) ?? null,
                inventoryDeviceId: stage2InventoryDeviceId,
                feishuAppIdSha256: stage2FeishuAppIdSha256,
              })
            : null;

        if (routerTopology !== undefined && stage2PayloadSha !== null) {
          const idem = lookupStage2RequestIdempotency(
            dependencies.database,
            routerTopology.requestId,
            stage2PayloadSha,
          );
          if (idem.hit) {
            const overview = buildOverviewPayload();
            const existingAcct = overview.accounts.find((a) => a.id === idem.accountId) ?? null;
            const priorEvent = dependencies.database
              .prepare(
                `SELECT details_json FROM traffic_control_events
                 WHERE account_id = ? AND event_type = 'router_plan_ready'
                 ORDER BY id DESC LIMIT 1`,
              )
              .all(idem.accountId)[0] as { readonly details_json: string } | undefined;
            const priorResult = priorEvent
              ? ((JSON.parse(priorEvent.details_json) as { readonly result?: Record<string, unknown> }).result ?? {})
              : {};
            return reply.code(200).send({
              mode: body.mode,
              preset: body.preset,
              idempotentReplay: true,
              ...priorResult,
              subPath: null,
              subscriptionUrl: null,
              clashSubscriptionUrl: null,
              createdLegs: [],
              preflightStatus: "verified",
              deliveryStatus: "pending",
              queuedIdleNodes: [],
              syncedNodes: [],
              probeResults: [],
              ...overview,
              account: existingAcct,
            });
          }
          // Pre-validate optional device/bot pool availability BEFORE mutating relays or creating account.
          if (stage2InventoryDeviceId) {
            const dev = listXr30DeviceInventory(dependencies.database).find(
              (d) => d.deviceId === stage2InventoryDeviceId,
            );
            if (!dev) return reply.code(404).send(errorBody("xr30_inventory_device_not_found"));
            if (dev.status !== "available" || dev.assignedAccountId !== null) {
              return reply.code(409).send(errorBody("xr30_inventory_device_already_assigned"));
            }
          }
          if (stage2FeishuAppIdSha256) {
            const app = listFeishuAppPool(dependencies.database).find(
              (a) => a.appIdSha256 === stage2FeishuAppIdSha256,
            );
            if (!app) return reply.code(404).send(errorBody("feishu_app_not_found"));
            if (app.status !== "available" || app.assignedAccountId !== null) {
              return reply.code(409).send(errorBody("feishu_app_already_assigned"));
            }
          }
        }

        const result = await oneClickProvisionResidentialLine(
          serviceOptions,
          {
            mode: body.mode as OneClickProvisionMode,
            exitSource: body.exitSource as OneClickProvisionExitSource,
            preset: body.preset as OneClickProvisionPreset,
            nodeIds: body.nodeIds as number[],
            ...(routerTopology !== undefined ? { routerTopology } : {}),
            exitId: (body.exitId as number | null | undefined) ?? null,
            inlineRawText:
              (body.inlineRawText as string | null | undefined) ?? null,
            inlineRegion:
              (body.inlineRegion as string | null | undefined) ?? null,
            inlineIsp: (body.inlineIsp as string | null | undefined) ?? null,
            ...(body.inlineAllocationMode !== undefined
              ? {
                  inlineAllocationMode:
                    body.inlineAllocationMode as ResidentialAllocationMode,
                }
              : {}),
            ...(inboundIdByNodeId !== undefined ? { inboundIdByNodeId } : {}),
            accountId: (body.accountId as number | null | undefined) ?? null,
            accountKey: (body.accountKey as string | null | undefined) ?? null,
            displayName:
              (body.displayName as string | null | undefined) ?? null,
            ...(typeof body.monthlyQuotaBytes === "number"
              ? { monthlyQuotaBytes: body.monthlyQuotaBytes }
              : {}),
            ...(typeof body.cycleDays === "number"
              ? { cycleDays: body.cycleDays }
              : {}),
            standaloneEndsAt:
              (body.standaloneEndsAt as string | null | undefined) ?? null,
            serviceId: (body.serviceId as number | null | undefined) ?? null,
            grantId: (body.grantId as number | null | undefined) ?? null,
            ...(typeof body.autoEnforce === "boolean"
              ? { autoEnforce: body.autoEnforce }
              : {}),
            note: (body.note as string | null | undefined) ?? null,
            ...(deliverToBuyer !== undefined ? { deliverToBuyer } : {}),
            ...(typeof body.skipPreProbe === "boolean"
              ? { skipPreProbe: body.skipPreProbe }
              : {}),
            ...(reqOrigin !== undefined ? { publicWebOrigin: reqOrigin } : {}),
          },
          auth.admin.userId,
          auth.admin.email,
        );
        let stage2OneTimeClaimCode: string | null = null;
        let stage2OneTimeClaimCommand: string | null = null;
        if (result.routerHandoff && result.account && routerTopology !== undefined && stage2PayloadSha !== null) {
          const s2 = await initializeStage2OneClickDelivery({
            db: dependencies.database,
            runtime: stage2DeliveryRuntime,
            accountId: result.account.id,
            requestId: routerTopology.requestId,
            payloadSha256: stage2PayloadSha,
            inventoryDeviceId: stage2InventoryDeviceId,
            feishuAppIdSha256: stage2FeishuAppIdSha256,
            now: deliveryClock(),
            actorAdminId: auth.admin.userId,
          });
          armStage3AutoStageContinuationIfReady(
            dependencies.database,
            runtimeMasterProvider,
            stage2DeliveryRuntime,
            result.account.id,
            deliveryClock(),
            auth.admin.userId,
          );
          if (stage2DeliveryRuntime && onboarding?.runtime) {
            armStage3AutonomousProgression({
              db: dependencies.database,
              accountId: result.account.id,
              actorAdminId: auth.admin.userId,
              now: deliveryClock(),
            });
          }
          stage2OneTimeClaimCode = s2.oneTimeClaimCode;
          stage2OneTimeClaimCommand = s2.oneTimeClaimCommand;
        }
        const overview = buildOverviewPayload();
        if (result.routerHandoff && result.account) {
          const accountId = result.account.id;
          const account = {
            ...result.account,
            bindings: result.account.bindings.map(({ clientUuid: _clientUuid, subId: _subId, ...binding }) => binding),
            routerDelivery:summarizeRouterDelivery(accountId),
          };
          return reply.code(200).send({
            ...result,
            ...overview,
            account,
            accounts: overview.accounts.map((item) => item.id === accountId ? account : item),
            ...(stage2OneTimeClaimCode !== null ? { stage2OneTimeClaimCode } : {}),
            ...(stage2OneTimeClaimCommand !== null ? { stage2OneTimeClaimCommand } : {}),
          });
        }
        return reply.code(200).send({ ...result, ...overview });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  // Stage 2: Pre-registered XR30 inventory & per-app Feishu bot pool registration
  app.post<{ Body: unknown }>("/api/admin/traffic/xr30-inventory", async (request, reply) => {
    setNoStore(reply);
    const auth = authorizeAdmin(request, dependencies);
    if (!auth.ok) return reply.code(auth.statusCode).send(errorBody(auth.code));
    if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
      return reply.code(403).send(errorBody("csrf_invalid"));
    }
    const body = plainObject(request.body);
    if (
      !body ||
      typeof body.deviceId !== "string" ||
      typeof body.label !== "string" ||
      typeof body.deviceCommitment !== "string" ||
      typeof body.deviceWorkerKexPublicKey !== "string" ||
      (body.tailscaleIp !== undefined && body.tailscaleIp !== null && typeof body.tailscaleIp !== "string")
    ) {
      return reply.code(400).send(errorBody("invalid_request"));
    }
    try {
      const device = registerXr30DeviceInventory(
        dependencies.database,
        {
          deviceId: body.deviceId,
          label: body.label,
          deviceCommitment: body.deviceCommitment,
          deviceWorkerKexPublicKey: body.deviceWorkerKexPublicKey,
          tailscaleIp: typeof body.tailscaleIp === "string" ? body.tailscaleIp : null,
        },
        deliveryClock().toISOString(),
      );
      return reply.code(200).send({ device, xr30DeviceInventory: listXr30DeviceInventory(dependencies.database) });
    } catch (error) {
      return domainErrorReply(error, reply);
    }
  });

  function resolveLiveGuardianBinScript(scriptName: string): string {
    const hereDir = dirname(fileURLToPath(import.meta.url));
    const envDir = (process.env.NSP_LIVE_GUARDIAN_BIN_DIR ?? "").trim();
    const candidates = [
      ...(envDir ? [join(envDir, scriptName)] : []),
      resolve(hereDir, "../../live-guardian/bin", scriptName),
      resolve(hereDir, "../../../live-guardian/bin", scriptName),
      resolve(hereDir, "../../../../live-guardian/bin", scriptName),
    ];
    for (const c of candidates) {
      if (existsSync(c)) return c;
    }
    throw new TrafficControlDomainError(503, "ops_script_not_found");
  }

  function resolveMainSqliteFilePath(): string {
    try {
      const rows = dependencies.database.prepare("PRAGMA database_list").all() as Array<{
        readonly name?: string;
        readonly file?: string;
      }>;
      const mainRow = rows.find((r) => r.name === "main" && typeof r.file === "string" && r.file.length > 0 && r.file !== ":memory:");
      if (mainRow?.file) return mainRow.file;
    } catch {}
    if (process.env.DB_PATH && process.env.DB_PATH !== ":memory:") {
      return process.env.DB_PATH;
    }
    throw new TrafficControlDomainError(409, "persistent_sqlite_path_required");
  }

  app.post<{ Body: unknown }>("/api/admin/traffic/feishu-apps", async (request, reply) => {
    setNoStore(reply);
    const auth = authorizeAdmin(request, dependencies);
    if (!auth.ok) return reply.code(auth.statusCode).send(errorBody(auth.code));
    if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
      return reply.code(403).send(errorBody("csrf_invalid"));
    }
    const body = plainObject(request.body);
    if (!body || (body.botName !== undefined && typeof body.botName !== "string")) {
      return reply.code(400).send(errorBody("invalid_request"));
    }

    // Mode A: 1-Click Web UI registration with plain { botName?, appId, appSecret } -> verifies /bot/v3/info/ & stages 0600 7-key JSON on fnOS _pool/
    if (typeof body.appId === "string" && typeof body.appSecret === "string") {
      try {
        const existingPool = listFeishuAppPool(dependencies.database);
        const rawTenantKey =
          typeof body.enterpriseTenantKey === "string" && body.enterpriseTenantKey.trim()
            ? body.enterpriseTenantKey.trim()
            : existingPool[0]?.enterpriseTenantKey ?? "nsp-enterprise";
        const rawAdmins = Array.isArray(body.adminOpenIds) && body.adminOpenIds.every((id) => typeof id === "string")
          ? (body.adminOpenIds as string[]).map((s) => s.trim()).filter(Boolean)
          : [];
        const effectiveAdmins = rawAdmins.length > 0 ? rawAdmins : [...(existingPool[0]?.adminOpenIds ?? [])];
        if (effectiveAdmins.length === 0) {
          return reply.code(400).send(errorBody("admin_open_id_required_for_first_bot"));
        }
        const staged = await stageFeishuAppPoolCredentialToFnos(stage2DeliveryRuntime, {
          appId: body.appId,
          appSecret: body.appSecret,
          ...(typeof body.botName === "string" && body.botName.trim() ? { botName: body.botName.trim() } : {}),
          ...(typeof body.verifiedBotOpenId === "string" && body.verifiedBotOpenId.trim()
            ? { verifiedBotOpenId: body.verifiedBotOpenId.trim() }
            : {}),
          ...(typeof body.feishuApiBaseUrl === "string" && body.feishuApiBaseUrl.trim() && dependencies.allowLocalLoopback === true
            ? { feishuApiBaseUrl: body.feishuApiBaseUrl.trim() }
            : {}),
        });
        const effBotName = staged.verifiedBotName || (typeof body.botName === "string" ? body.botName.trim() : "");
        const appItem = registerFeishuAppPool(
          dependencies.database,
          {
            appIdSha256: staged.appIdSha256,
            botName: effBotName,
            enterpriseTenantKey: rawTenantKey,
            adminOpenIds: effectiveAdmins,
            credRef: staged.credRef,
          },
          deliveryClock().toISOString(),
        );
        return reply.code(200).send({
          feishuApp: appItem,
          stagedOnFnos: staged.stagedOnFnos,
          verifiedBotOpenId: staged.verifiedBotOpenId,
          feishuAppPool: listFeishuAppPool(dependencies.database),
        });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    }

    // Mode B: Legacy pre-staged { appIdSha256, botName, enterpriseTenantKey, adminOpenIds, credRef }
    if (
      typeof body.botName !== "string" ||
      typeof body.appIdSha256 !== "string" ||
      typeof body.enterpriseTenantKey !== "string" ||
      !Array.isArray(body.adminOpenIds) ||
      !body.adminOpenIds.every((id) => typeof id === "string") ||
      typeof body.credRef !== "string"
    ) {
      return reply.code(400).send(errorBody("invalid_request"));
    }
    try {
      const appItem = registerFeishuAppPool(
        dependencies.database,
        {
          appIdSha256: body.appIdSha256,
          botName: body.botName,
          enterpriseTenantKey: body.enterpriseTenantKey,
          adminOpenIds: body.adminOpenIds as string[],
          credRef: body.credRef,
        },
        deliveryClock().toISOString(),
      );
      return reply.code(200).send({ feishuApp: appItem, feishuAppPool: listFeishuAppPool(dependencies.database) });
    } catch (error) {
      return domainErrorReply(error, reply);
    }
  });

  // Cloud-compatible Warehouse Enrollment Token (mints 24h HMAC token + ready-to-paste Mac desk Ethernet flash one-liner)
  app.post<{ Body: unknown }>("/api/admin/traffic/xr30-inventory/enroll-token", async (request, reply) => {
    setNoStore(reply);
    const auth = authorizeAdmin(request, dependencies);
    if (!auth.ok) return reply.code(auth.statusCode).send(errorBody(auth.code));
    if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
      return reply.code(403).send(errorBody("csrf_invalid"));
    }
    const body = plainObject(request.body) ?? {};
    const label = typeof body.label === "string" && body.label.trim() ? body.label.trim().slice(0, 64) : "XR30-VIP-NEW";
    const routerHost = typeof body.routerHost === "string" && isIP(body.routerHost.trim()) === 4 ? body.routerHost.trim() : "192.168.6.1";
    const reqProto = (request.headers["x-forwarded-proto"] === "https" || request.protocol === "https") ? "https" : request.protocol;
    const reqHost = typeof request.headers.host === "string" ? request.headers.host : "127.0.0.1:8787";
    const authOrigin =
      typeof body.authUrl === "string" && body.authUrl.trim()
        ? body.authUrl.trim().replace(/\/+$/, "")
        : dependencies.publicWebOrigin && dependencies.publicWebOrigin.startsWith("https://")
          ? dependencies.publicWebOrigin.replace(/\/+$/, "")
          : `${reqProto}://${reqHost}`;
    const allowWebPki = authOrigin.startsWith("https://") && !authOrigin.includes(".invalid") && !authOrigin.includes("127.0.0.1") && !authOrigin.includes("localhost");
    const minted = mintWarehouseXr30EnrollToken(dependencies.csrfSigningKey, {
      adminId: auth.admin.userId,
      now: deliveryClock(),
      ttlSec: 24 * 3600,
    });
    const fnosAlertHost =
      stage2DeliveryRuntime?.workerFnosEndpoint
        ? new URL(stage2DeliveryRuntime.workerFnosEndpoint).hostname
        : "100.99.104.108";
    let caCertPemB64 = "";
    const credsDir = process.env.CREDENTIALS_DIRECTORY ?? "";
    if (!allowWebPki && credsDir) {
      for (const cand of ["router_device_tls_ca.crt", "router_preflight_tls_ca.crt"]) {
        const p = join(credsDir, cand);
        if (existsSync(p)) {
          caCertPemB64 = readFileSync(p).toString("base64");
          break;
        }
      }
    }
    const shQuote = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;
    const flashParts = [
      "python3 live-guardian/bin/flash_and_enroll_xr30.py",
      `--router-host ${shQuote(routerHost)}`,
      `--label ${shQuote(label)}`,
      `--auth-url ${shQuote(authOrigin)}`,
      ...(allowWebPki ? ["--allow-public-webpki"] : []),
      ...(caCertPemB64 ? [`--ca-cert-pem-b64 ${shQuote(caCertPemB64)}`] : []),
      `--fnos-alert-url ${shQuote(`http://${fnosAlertHost}:28473/alert`)}`,
      ...(stage2DeliveryRuntime?.isolatedNonProdTailscaleWorkerPort
        ? [`--isolated-nonprod-worker-port ${stage2DeliveryRuntime.isolatedNonProdTailscaleWorkerPort}`]
        : []),
      ...(typeof body.livePsk === "string" && body.livePsk.trim().length >= 8 ? [`--live-psk ${shQuote(body.livePsk.trim())}`] : []),
      ...(typeof body.dailyPsk === "string" && body.dailyPsk.trim().length >= 8 ? [`--daily-psk ${shQuote(body.dailyPsk.trim())}`] : []),
      `--enroll-token ${shQuote(minted.enrollToken)}`,
      "--print-customer-card-stderr",
    ];
    return reply.code(200).send({
      enrollToken: minted.enrollToken,
      expiresAt: minted.expiresAt,
      enrollApiUrl: `${authOrigin}/api/router-deliveries/enroll-inventory`,
      flashCommand: flashParts.join(" "),
    });
  });

  // Bearer-token HTTPS warehouse inventory enrollment endpoint (called by flash_and_enroll_xr30.py from Mac desk -> Cloud Auth)
  app.post<{ Body: unknown }>("/api/router-deliveries/enroll-inventory", async (request, reply) => {
    setNoStore(reply);
    const bearer = /^Bearer\s+(\S+)$/i.exec(request.headers.authorization ?? "")?.[1] ?? "";
    const verified = verifyWarehouseXr30EnrollToken(dependencies.csrfSigningKey, bearer, deliveryClock());
    if (!verified.ok) {
      return reply.code(403).send(errorBody("warehouse_enroll_token_invalid"));
    }
    const body = plainObject(request.body);
    if (
      !body ||
      typeof body.deviceId !== "string" ||
      typeof body.label !== "string" ||
      typeof body.deviceCommitment !== "string" ||
      typeof body.deviceWorkerKexPublicKey !== "string" ||
      (body.tailscaleIp !== undefined && body.tailscaleIp !== null && typeof body.tailscaleIp !== "string")
    ) {
      return reply.code(400).send(errorBody("invalid_request"));
    }
    try {
      const device = registerXr30DeviceInventory(
        dependencies.database,
        {
          deviceId: body.deviceId,
          label: body.label,
          deviceCommitment: body.deviceCommitment,
          deviceWorkerKexPublicKey: body.deviceWorkerKexPublicKey,
          tailscaleIp: typeof body.tailscaleIp === "string" ? body.tailscaleIp : null,
        },
        deliveryClock().toISOString(),
      );
      return reply.code(200).send({ ok: true, device });
    } catch (error) {
      return domainErrorReply(error, reply);
    }
  });

  // 1-Click Web UI: Bootstrap 3x-ui Relay for XR30 (4-end + fnOS outer probe + whitelist IP across all US exit firewalls + prime connection)
  app.post<{ Params: { id: string }; Body: unknown }>(
    "/api/admin/traffic/nodes/:id/bootstrap-xr30-relay",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) return reply.code(auth.statusCode).send(errorBody(auth.code));
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      if (blockIfNoRemoteWrites(reply)) return;
      const nodeId = positiveId(request.params.id);
      const body = plainObject(request.body) ?? {};
      if (!nodeId) return reply.code(400).send(errorBody("invalid_request"));
      try {
        const nodeRow = dependencies.database
          .prepare("SELECT id, code, relay_ip, public_host FROM xui_nodes WHERE id = ? LIMIT 1")
          .all(nodeId)[0] as
          | { readonly id: number; readonly code: string; readonly relay_ip: string | null; readonly public_host: string | null }
          | undefined;
        if (!nodeRow) return reply.code(404).send(errorBody("node_not_found"));
        const rawHost =
          typeof body.sshHost === "string" && body.sshHost.trim()
            ? body.sshHost.trim()
            : (nodeRow.relay_ip ?? nodeRow.public_host ?? "").trim();
        if (!rawHost || /^127\./.test(rawHost) || !/^[A-Za-z0-9._-]+$/.test(rawHost)) {
          return reply.code(400).send(errorBody("relay_ssh_host_required"));
        }
        const sshPort =
          typeof body.sshPort === "number" && Number.isSafeInteger(body.sshPort) && body.sshPort >= 1 && body.sshPort <= 65535
            ? body.sshPort
            : 22;
        const sshUser =
          typeof body.sshUser === "string" && /^[a-z0-9_][a-z0-9_.-]{0,31}$/.test(body.sshUser.trim())
            ? body.sshUser.trim()
            : "root";
        const remoteDbPath =
          typeof body.remoteDbPath === "string" && body.remoteDbPath.trim().startsWith("/")
            ? body.remoteDbPath.trim()
            : "/etc/x-ui/x-ui.db";
        const sshPassword = typeof body.sshPassword === "string" ? body.sshPassword.trim() : "";
        const scriptPath = resolveLiveGuardianBinScript("provision_relay_for_xr30.py");
        const dbPath = resolveMainSqliteFilePath();
        const credsDir = process.env.CREDENTIALS_DIRECTORY ?? "";
        const args = [
          scriptPath,
          "--ssh-target",
          `${sshUser}@${rawHost}`,
          "--ssh-port",
          String(sshPort),
          "--node-id",
          String(nodeId),
          "--remote-db-path",
          remoteDbPath,
          "--register-sqlite",
          dbPath,
          ...(credsDir ? ["--register-creds-dir", credsDir] : []),
        ];
        const childEnv = sshPassword
          ? { ...process.env, NSP_BOOTSTRAP_SSH_PASSWORD: sshPassword }
          : process.env;
        const { stdout } = await execFileAsync("python3", args, { timeout: 150_000, maxBuffer: 2 * 1024 * 1024, env: childEnv });
        const bootstrap = JSON.parse(stdout.trim()) as Record<string, unknown>;
        let autoCreatedRealityInbound443 = false;
        try {
          if (typeof serviceOptions.xuiClient.ensureDefaultRealityInbound443 === "function") {
            const fullNode = dependencies.database
              .prepare("SELECT * FROM xui_nodes WHERE id = ? LIMIT 1")
              .all(nodeId)[0];
            if (fullNode) {
              const nodeAuth = __trafficInternal.decryptNodeAuth(fullNode as never, serviceOptions.encKeyring);
              const ensured = await serviceOptions.xuiClient.ensureDefaultRealityInbound443(nodeAuth);
              autoCreatedRealityInbound443 = ensured.created;
            }
          }
          await testXuiNodeConnection(serviceOptions, nodeId);
        } catch {}
        return reply.code(200).send({
          ok: true,
          bootstrap: { ...bootstrap, autoCreatedRealityInbound443 },
          ...buildOverviewPayload(),
        });
      } catch (error) {
        if (error instanceof TrafficControlDomainError) return domainErrorReply(error, reply);
        return reply.code(502).send(errorBody("relay_xr30_bootstrap_failed"));
      }
    },
  );

  // 1-Click Web UI: Bootstrap brand-new US Residential Exit VPS (WireGuard + Unbound + BBR + Daily :51828 + nftables + R11 Jump + fnOS + SQLite)
  app.post<{ Body: unknown }>(
    "/api/admin/traffic/residential-exits/bootstrap-us-host",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) return reply.code(auth.statusCode).send(errorBody(auth.code));
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      if (blockIfNoRemoteWrites(reply)) return;
      const body = plainObject(request.body);
      if (!body || typeof body.sshHost !== "string") {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      const sshHost = body.sshHost.trim();
      if (isIP(sshHost) !== 4 || sshHost.startsWith("127.")) {
        return reply.code(400).send(errorBody("invalid_exit_ipv4"));
      }
      const sshPort =
        typeof body.sshPort === "number" && Number.isSafeInteger(body.sshPort) && body.sshPort >= 1 && body.sshPort <= 65535
          ? body.sshPort
          : 22;
      const sshUser =
        typeof body.sshUser === "string" && /^[a-z0-9_][a-z0-9_.-]{0,31}$/.test(body.sshUser.trim())
          ? body.sshUser.trim()
          : "root";
      const label = typeof body.label === "string" && body.label.trim() ? body.label.trim().slice(0, 64) : "";
      const region = typeof body.region === "string" && body.region.trim() ? body.region.trim().slice(0, 32) : "US-LA";
      const isp = typeof body.isp === "string" && body.isp.trim() ? body.isp.trim().slice(0, 48) : "AT&T Fiber";
      const allocationMode = body.allocationMode === "shared" ? "shared" : "exclusive";
      const maxAccounts =
        typeof body.maxAccounts === "number" && Number.isSafeInteger(body.maxAccounts) && body.maxAccounts >= 1 && body.maxAccounts <= 32
          ? body.maxAccounts
          : 16;
      const standbyWgOnly = body.standbyWgOnly === true;
      const sshPassword = typeof body.sshPassword === "string" ? body.sshPassword.trim() : "";
      try {
        const scriptPath = resolveLiveGuardianBinScript("provision_us_residential_exit.py");
        const dbPath = resolveMainSqliteFilePath();
        const credsDir = process.env.CREDENTIALS_DIRECTORY ?? "";
        if (!credsDir) {
          return reply.code(409).send(errorBody("credentials_directory_required"));
        }
        const args = [
          scriptPath,
          "--ssh-target",
          `${sshUser}@${sshHost}`,
          "--ssh-port",
          String(sshPort),
          ...(label ? ["--label", label] : []),
          "--region",
          region,
          "--isp",
          isp,
          "--allocation-mode",
          allocationMode,
          "--max-accounts",
          String(maxAccounts),
          ...(standbyWgOnly ? ["--standby-wg-only"] : []),
          "--register-sqlite",
          dbPath,
          "--register-creds-dir",
          credsDir,
          "--register-jump-targets",
        ];
        const childEnv = sshPassword
          ? { ...process.env, NSP_BOOTSTRAP_SSH_PASSWORD: sshPassword }
          : process.env;
        const { stdout } = await execFileAsync("python3", args, { timeout: 360_000, maxBuffer: 2 * 1024 * 1024, env: childEnv });
        const bootstrap = JSON.parse(stdout.trim()) as Record<string, unknown>;
        return reply.code(200).send({
          ok: true,
          bootstrap,
          ...buildOverviewPayload(),
        });
      } catch (error) {
        if (error instanceof TrafficControlDomainError) return domainErrorReply(error, reply);
        return reply.code(502).send(errorBody("us_exit_bootstrap_failed"));
      }
    },
  );

  // 1-Click Web UI: Flash local Ethernet-connected Kwrt XR30 & enroll into inventory + return one-time Wi-Fi sticker card
  app.post<{ Body: unknown }>(
    "/api/admin/traffic/xr30-inventory/flash-local",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) return reply.code(auth.statusCode).send(errorBody(auth.code));
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      if (blockIfNoRemoteWrites(reply)) return;
      const body = plainObject(request.body);
      if (!body || typeof body.label !== "string" || !body.label.trim()) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      const routerHost =
        typeof body.routerHost === "string" && body.routerHost.trim() ? body.routerHost.trim() : "192.168.6.1";
      if (isIP(routerHost) !== 4) {
        return reply.code(400).send(errorBody("invalid_router_lan_ip"));
      }
      const defaultAuthUrl =
        typeof body.authUrl === "string" && body.authUrl.trim()
          ? body.authUrl.trim()
          : dependencies.publicWebOrigin && dependencies.publicWebOrigin.startsWith("https://")
            ? dependencies.publicWebOrigin
            : "https://stage4-auth.invalid:44943";
      const allowPublicWebpki =
        typeof body.allowPublicWebpki === "boolean"
          ? body.allowPublicWebpki
          : !defaultAuthUrl.includes(".invalid");
      const credsDir = process.env.CREDENTIALS_DIRECTORY ?? "";
      let caCertFile = "";
      if (!allowPublicWebpki && credsDir) {
        for (const cand of ["router_device_tls_ca.crt", "router_preflight_tls_ca.crt"]) {
          const p = join(credsDir, cand);
          if (existsSync(p)) {
            caCertFile = p;
            break;
          }
        }
      }
      let tsAuthKeyFile = "";
      if (credsDir) {
        const candTs = join(credsDir, "tailscale_preauth.key");
        if (existsSync(candTs)) tsAuthKeyFile = candTs;
      }
      const sshPassword = typeof body.sshPassword === "string" ? body.sshPassword.trim() : "";
      const tmpCardDir = mkdtempSync(join(tmpdir(), "xr30-card-"));
      const cardFile = join(tmpCardDir, "card.json");
      try {
        const scriptPath = resolveLiveGuardianBinScript("flash_and_enroll_xr30.py");
        const dbPath = resolveMainSqliteFilePath();
        const fnosAlertPort = stage2DeliveryRuntime?.isolatedNonProdTailscaleWorkerPort ? 28473 : 28473;
        const fnosAlertHost =
          stage2DeliveryRuntime?.workerFnosEndpoint
            ? new URL(stage2DeliveryRuntime.workerFnosEndpoint).hostname
            : "100.99.104.108";
        const args = [
          scriptPath,
          "--router-host",
          routerHost,
          "--label",
          body.label.trim().slice(0, 64),
          "--auth-url",
          defaultAuthUrl,
          ...(allowPublicWebpki ? ["--allow-public-webpki"] : []),
          ...(caCertFile ? ["--ca-cert-file", caCertFile] : []),
          ...(tsAuthKeyFile ? ["--tailscale-authkey-file", tsAuthKeyFile] : []),
          ...(typeof body.connectIp === "string" && body.connectIp.trim() ? ["--connect-ip", body.connectIp.trim()] : []),
          "--fnos-alert-url",
          `http://${fnosAlertHost}:${fnosAlertPort}/alert`,
          ...(stage2DeliveryRuntime?.isolatedNonProdTailscaleWorkerPort
            ? ["--isolated-nonprod-worker-port", String(stage2DeliveryRuntime.isolatedNonProdTailscaleWorkerPort)]
            : []),
          ...(typeof body.livePsk === "string" && body.livePsk.trim() ? ["--live-psk", body.livePsk.trim()] : []),
          ...(typeof body.dailyPsk === "string" && body.dailyPsk.trim() ? ["--daily-psk", body.dailyPsk.trim()] : []),
          "--output-customer-card-file",
          cardFile,
          "--register-sqlite",
          dbPath,
        ];
        const childEnv = sshPassword
          ? { ...process.env, NSP_BOOTSTRAP_SSH_PASSWORD: sshPassword }
          : process.env;
        const { stdout } = await execFileAsync("python3", args, { timeout: 180_000, maxBuffer: 2 * 1024 * 1024, env: childEnv });
        const flashed = JSON.parse(stdout.trim()) as Record<string, unknown>;
        const customerCard = existsSync(cardFile)
          ? (JSON.parse(readFileSync(cardFile, "utf8")) as Record<string, unknown>)
          : null;
        return reply.code(200).send({
          ok: true,
          flashed,
          customerCard,
          xr30DeviceInventory: listXr30DeviceInventory(dependencies.database),
        });
      } catch (error) {
        if (error instanceof TrafficControlDomainError) return domainErrorReply(error, reply);
        return reply.code(502).send(errorBody("xr30_local_flash_failed"));
      } finally {
        rmSync(tmpCardDir, { recursive: true, force: true });
      }
    },
  );

  // Stage 2: Same-order continuation (back-select XR30 / Feishu bot, reissue unbound claim code, retry post-claim menu/receipt)
  app.post<{ Params: { id: string }; Body: unknown }>(
    "/api/admin/traffic/accounts/:id/stage2/bind-resources",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) return reply.code(auth.statusCode).send(errorBody(auth.code));
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const accountId = positiveId(request.params.id);
      const body = plainObject(request.body);
      if (
        !accountId ||
        !body ||
        (body.inventoryDeviceId !== undefined && body.inventoryDeviceId !== null && typeof body.inventoryDeviceId !== "string") ||
        (body.feishuAppIdSha256 !== undefined && body.feishuAppIdSha256 !== null && typeof body.feishuAppIdSha256 !== "string")
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        const res = await bindResourcesToExistingStage2Order({
          db: dependencies.database,
          runtime: stage2DeliveryRuntime,
          accountId,
          inventoryDeviceId: (body.inventoryDeviceId as string | null | undefined) ?? null,
          feishuAppIdSha256: (body.feishuAppIdSha256 as string | null | undefined) ?? null,
          now: deliveryClock(),
          actorAdminId: auth.admin.userId,
        });
        armStage3AutoStageContinuationIfReady(
          dependencies.database,
          runtimeMasterProvider,
          stage2DeliveryRuntime,
          accountId,
          deliveryClock(),
          auth.admin.userId,
        );
        if (stage2DeliveryRuntime && onboarding?.runtime) {
          armStage3AutonomousProgression({
            db: dependencies.database,
            accountId,
            actorAdminId: auth.admin.userId,
            now: deliveryClock(),
          });
        }
        // Device-first order: if device already paired before Feishu/fnOS was bound, immediately refresh 7+N supplement with worker-config.json
        const postBindState = readRouterDelivery(dependencies.database, accountId)?.state;
        if (
          runtimeMasterProvider &&
          postBindState?.device?.pairedKeysVerifiedAt &&
          res.summary.fnosWorkerKexPublicKey
        ) {
          try {
            stage3StageDeviceConfigsForOrder({
              db: dependencies.database,
              runtimeMasterProvider,
              runtime: stage2DeliveryRuntime,
              accountId,
              now: deliveryClock(),
              actorAdminId: auth.admin.userId,
            });
          } catch {}
        }
        void triggerStage3AutonomousProgression(accountId, "stage2_bind_resources");
        return reply.code(200).send({
          delivery: summarizeRouterDelivery(accountId),
          stage2Delivery: res.summary,
          ...(res.oneTimeClaimCode !== null ? { stage2OneTimeClaimCode: res.oneTimeClaimCode } : {}),
          ...(res.oneTimeClaimCommand !== null ? { stage2OneTimeClaimCommand: res.oneTimeClaimCommand } : {}),
          xr30DeviceInventory: listXr30DeviceInventory(dependencies.database),
          feishuAppPool: listFeishuAppPool(dependencies.database),
        });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Params: { id: string } }>(
    "/api/admin/traffic/accounts/:id/stage2/reissue-claim-code",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) return reply.code(auth.statusCode).send(errorBody(auth.code));
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const accountId = positiveId(request.params.id);
      if (!accountId) return reply.code(400).send(errorBody("invalid_request"));
      try {
        const res = await reissueStage2GroupClaimCode({
          db: dependencies.database,
          runtime: stage2DeliveryRuntime,
          accountId,
          now: deliveryClock(),
        });
        return reply.code(200).send({
          delivery: summarizeRouterDelivery(accountId),
          stage2Delivery: res.summary,
          ...(res.oneTimeClaimCode !== null ? { stage2OneTimeClaimCode: res.oneTimeClaimCode } : {}),
          ...(res.oneTimeClaimCommand !== null ? { stage2OneTimeClaimCommand: res.oneTimeClaimCommand } : {}),
        });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Params: { id: string } }>(
    "/api/admin/traffic/accounts/:id/stage2/retry-post-claim",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) return reply.code(auth.statusCode).send(errorBody(auth.code));
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const accountId = positiveId(request.params.id);
      if (!accountId) return reply.code(400).send(errorBody("invalid_request"));
      if (!stage2DeliveryRuntime) {
        return reply.code(409).send(errorBody("stage2_delivery_runtime_unavailable"));
      }
      try {
        const res = await retryStage2PostClaimSync({
          db: dependencies.database,
          runtime: stage2DeliveryRuntime,
          accountId,
          now: deliveryClock(),
        });
        return reply.code(200).send({
          delivery: summarizeRouterDelivery(accountId),
          stage2Delivery: res.summary,
        });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  // Stage 3: Same-order continuation (executes ONLY pending/failed steps; preserves existing slots/bindings/menus)
  app.post<{ Params: { id: string }; Body: unknown }>(
    "/api/admin/traffic/accounts/:id/stage3/continue",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) return reply.code(auth.statusCode).send(errorBody(auth.code));
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const accountId = positiveId(request.params.id);
      if (!accountId) return reply.code(400).send(errorBody("invalid_request"));
      const body = request.body === undefined || request.body === null ? {} : plainObject(request.body);
      if (body === null) return reply.code(400).send(errorBody("invalid_request"));
      const runTrialPeerInstall = body.runTrialPeerInstall === true;
      try {
        const res = await continueStage3Order({
          db: dependencies.database,
          runtimeMasterProvider,
          runtime: stage2DeliveryRuntime,
          accountId,
          now: deliveryClock(),
          actorAdminId: auth.admin.userId,
          runTrialPeerInstall,
          ...(onboarding?.runtime
            ? {
                runDeliveryCommand: async (acctId, cmd, reqId, actor) =>
                  runRouterDeliveryCommand(
                    dependencies.database,
                    onboarding.runtime!,
                    acctId,
                    cmd,
                    reqId,
                    deliveryClock,
                    actor,
                    xuiClient.routerSlotRuntime,
                    (nodeId) => readRouterMeterAuth(dependencies.database, dependencies.encKeyring, nodeId),
                  ),
              }
            : {}),
        });
        return reply.code(200).send({
          delivery: summarizeRouterDelivery(accountId),
          stage2Delivery: res.summary,
          stepsExecuted: res.stepsExecuted,
          stepsSkipped: res.stepsSkipped,
          failureCode: res.failureCode,
        });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  // Stage 3: Same-order device replacement (G1 -> G2; bumps generation & worker_key_version, preserves group/slots/account)
  app.post<{ Params: { id: string }; Body: unknown }>(
    "/api/admin/traffic/accounts/:id/stage3/replace-device",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) return reply.code(auth.statusCode).send(errorBody(auth.code));
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const accountId = positiveId(request.params.id);
      const body = plainObject(request.body);
      if (!accountId || !body || typeof body.inventoryDeviceId !== "string" || !body.inventoryDeviceId.trim()) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        const res = await replaceStage3OrderDevice({
          db: dependencies.database,
          runtimeMasterProvider,
          runtime: stage2DeliveryRuntime,
          accountId,
          newInventoryDeviceId: body.inventoryDeviceId,
          now: deliveryClock(),
          actorAdminId: auth.admin.userId,
        });
        return reply.code(200).send({
          delivery: summarizeRouterDelivery(accountId),
          stage2Delivery: res.summary,
          previousGeneration: res.previousGeneration,
          newGeneration: res.newGeneration,
          newWorkerKeyVersion: res.newWorkerKeyVersion,
          newDeviceId: res.newDeviceId,
          xr30DeviceInventory: listXr30DeviceInventory(dependencies.database),
        });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  // Stage 2: Cryptographically signed fnOS -> Auth group-claim receipt callback (`xr30_fnos_group_claim_receipt_v1`)
  app.post<{ Body: unknown }>(
    "/api/admin/traffic/live-guardian/claim-receipt",
    async (request, reply) => {
      setNoStore(reply);
      if (!stage2DeliveryRuntime) {
        return reply.code(403).send(errorBody("stage2_delivery_runtime_unavailable"));
      }
      try {
        const summary = ingestSignedGroupClaimReceipt({
          db: dependencies.database,
          runtime: stage2DeliveryRuntime,
          rawBody: request.body,
          now: deliveryClock(),
        });
        const claimAcctId = resolveAccountIdByDeliveryId(summary.deliveryId);
        if (claimAcctId !== null) {
          void triggerStage3AutonomousProgression(claimAcctId, "feishu_claim_receipt");
        }
        return reply.code(200).send({ ok: true, stage2Delivery: summary });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  // Public token-authenticated aggregated subscription endpoint (pooled 2X Subscription-Userinfo + multi-node Base64 or Clash.Meta YAML)
  app.get<{
    Params: { token: string };
    Querystring: { format?: string; target?: string; client?: string };
  }>(
    "/api/sub/traffic/:token",
    async (request, reply) => {
      setNoStore(reply);
      try {
        const resolved = await resolveAggregatedTrafficSubscription(
          serviceOptions,
          request.params.token,
        );
        if (resolved === null) {
          return reply.code(404).send(errorBody("subscription_not_found"));
        }
        const format = detectSubscriptionFormat({
          queryFormat:
            request.query.format ??
            request.query.target ??
            request.query.client ??
            null,
          userAgent:
            typeof request.headers["user-agent"] === "string"
              ? request.headers["user-agent"]
              : null,
        });
        void reply.header("Subscription-Userinfo", resolved.userinfoHeader);
        void reply.header("Profile-Update-Interval", "6");
        if (format === "clash") {
          const safeAscii =
            resolved.accountKey.replace(/[^A-Za-z0-9_-]/g, "") || "traffic-sub";
          const utf8Title = encodeURIComponent(
            (resolved.displayName || resolved.accountKey).trim().slice(0, 60) ||
              safeAscii,
          );
          void reply.header(
            "Content-Disposition",
            `attachment; filename="${safeAscii}.yaml"; filename*=UTF-8''${utf8Title}.yaml`,
          );
          void reply.header("Content-Type", "text/yaml; charset=utf-8");
          return reply
            .code(200)
            .send(
              buildClashMetaSubscriptionYaml(resolved.links, {
                publicWebOrigin: dependencies.publicWebOrigin ?? null,
              }),
            );
        }
        void reply.header("Content-Type", "text/plain; charset=utf-8");
        return reply.code(200).send(resolved.bodyBase64);
      } catch {
        return reply.code(503).send(errorBody("subscription_unavailable"));
      }
    },
  );
}
