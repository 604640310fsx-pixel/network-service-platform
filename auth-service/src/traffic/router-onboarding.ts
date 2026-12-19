import { createHash, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import type { RuntimeEnvironment } from "../config.js";
import type { DatabaseConnection } from "../db.js";
import { readBoundRouterPlan, type RouterActivationPlan } from "./router-device-activation.js";
import {
  appendRouterDelivery, readRouterDelivery, ROUTER_DELIVERY_EVENT,
  type RouterDeliveryAutoStageContinuation,
  type RouterDeliveryCommand, type RouterDeliveryCounter, type RouterDeliveryOperation, type RouterDeliveryPhase,
  type RouterDeliveryState,
} from "./router-onboarding-state.js";
import {
  appliedRouterOperations, awaitRouterRuntime, byRouterAccount, canonicalRouterIp, performRouterMutation, routerBindingPlan,
  unresolvedRouterOperations, type RouterPairedPeer, type RouterPeerPairing, type RouterPeerPairingProof, type RouterSlotRuntime,
} from "./router-slot-leases.js";
import type { ReadLocalIndependentTrialChecks } from "./router-local-trial-runtime.js";
import { isDeepStrictEqual } from "node:util";
import {
  assertManagedMeterTransition, initializeRouterMeter, observeRouterMeter, usesRouterManagedMeter,
  type ManagedMeterObservation, type RouterMeterAuth,
} from "./router-managed-meter.js";
import {
  createDeviceKeyPairingChallenge, revokeDeviceKeyPairingChallenge, verifyAndConsumeDeviceKeyPossessionProof,
} from "./router-wg-key-pairing.js";
import { markStage2WorkerKexPopVerified } from "./stage2-oneclick-delivery.js";
import { evaluateRouterCloneInstallReadiness, type RouterCloneMasterRef } from "./router-device-install.js";
import {
  checkBoundCombinationReadinessForAccount,
  readXr30StagedBundleFilesForDelivery,
  readXr30StagedOrderReadback,
  XR30_ALLOWED_STAGED_RELATIVE_PATHS,
  type TrustedXr30RuntimeMasterProvider,
  type Xr30StagedOrderReadbackSummary,
} from "./router-runtime-master.js";
import {
  readXr30StandardSupplementFilesForDelivery,
  XR30_PROTECTED_MANAGEMENT_AND_TAILSCALE_PATHS,
  XR30_STANDARD_SUPPLEMENT_BUNDLE_KIND,
  type Xr30StandardSupplementStageOutcome,
} from "./router-xr30-standard-sample.js";
import {
  readStockSampleDevicePin,
  ROUTER_STOCK_SAMPLE_CREDENTIAL_RENEWAL_VERIFIED_EVENT,
  ROUTER_STOCK_SAMPLE_CREDENTIAL_ROTATED_EVENT,
  type TrustedStockSampleAdmissionEvidence,
} from "./router-stock-sample-admission.js";
import { getNodeRoutingEvidence, OFFAIR_GRACE_MS, OFFAIR_SILENCE_MAX_UP_KBPS, readTrafficAccountEffectiveState,
  recordTrafficEvent, TrafficControlDomainError } from "./traffic-service.js";

const TRIAL_MS = 15 * 60_000;
const TRIAL_BYTES = 100 * 1024 * 1024;
const OPERATION_MS = 90_000;
const DAY_MS = 86_400_000;
const hex = /^[a-f0-9]{64}$/;
const laneNonce = /^[a-f0-9]{32}$/;
const id = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
const sha = (value: string) => createHash("sha256").update(value).digest("hex");
const time = (value?: string) => value ? Date.parse(value) : Number.NaN;

function reject(code: string, status: 400 | 403 | 404 | 409 = 409): never {
  throw new TrafficControlDomainError(status,code);
}

type Entry = NonNullable<ReturnType<typeof readRouterDelivery>>;
type Plan = ReturnType<typeof requirePlan>;
type ScopedLeg = RouterActivationPlan["legs"][number] & {readonly clientUuid: string; readonly clientEmail: string};
export interface RouterOnboardingScope {
  readonly accountId: number;
  readonly generation: number;
  readonly deliveryId: string;
  readonly configurationVersion: string;
  readonly deviceId: string;
  readonly legs: readonly ScopedLeg[];
  readonly claimedEvidence?: {
    readonly bundleSha256: string;
    readonly challengeSha256: string;
    readonly laneChallengeDigests: readonly { readonly bindingId: number; readonly sha256: string }[];
  };
}

export interface RouterIndependentPathWitness {
  readonly bindingId: number;
  readonly clientUuid: string;
  readonly relayId: number;
  readonly exitId: number;
  readonly purpose: "live" | "daily";
  readonly path: string;
  readonly nonceSha256: string;
  readonly observedAt: string;
}

interface ObservedLeg extends RouterDeliveryCounter {
  readonly clientUuid: string;
  readonly relayId: number;
  readonly exitId: number;
  readonly mode: "closed" | "trial" | "open";
  readonly drained: boolean;
  readonly independentReachability: boolean;
  readonly independentTrafficBlocked: boolean;
}

export interface RouterOnboardingEvidence {
  readonly generation: number;
  readonly deliveryId: string;
  readonly configurationVersion: string;
  readonly deviceId: string;
  readonly requestId: string | null;
  readonly observedAt: string;
  readonly completedAt?: string;
  readonly terminal: boolean;
  readonly safeToContinue: boolean;
  readonly noSharedRestart: true;
  readonly legs: readonly ObservedLeg[];
  readonly boundedTrial?: {readonly deadlineAt: string; readonly combinedRawByteLimit: number;
    readonly enforcedAtExecutor: true; readonly controlledTargetsOnly: true};
  readonly independentTrial?: {
    readonly requestId: string;
    readonly verifiedAt: string;
    readonly bundleSha256: string;
    readonly challengeSha256: string;
    readonly legs: readonly RouterIndependentPathWitness[];
  };
  readonly verifiedQuietMs?: number;
}

/** Installed only with an independent, device-bound maintenance executor. */
export interface RouterOnboardingRuntime {
  readonly localTrialOnly?: true;
  readonly localBoundedTrial?: true;
  /** Route A production direct activation/resume without temporary E13 receiver probes. */
  readonly directActivationWithoutReceiver?: true;
  /** No inferred counters or transport state. Null means evidence unavailable. */
  inspect(scope: RouterOnboardingScope, operation?: RouterDeliveryOperation): Promise<RouterOnboardingEvidence | null>;
  /**
   * Each operation is idempotent in the executor's durable journal, scoped
   * to these identities, and keeps the on-host traffic guard fail-closed
   * if its own absolute deadline or the trial's shared byte ceiling is hit.
   * The formal enable guard must retain the same baselines on a retry.
   */
  apply(scope: RouterOnboardingScope, operation: RouterDeliveryOperation,
    limits: {readonly trialBytes: number; readonly trialDeadline?: string}): Promise<void>;
  /** Data only, sealed to this device and the exact configuration version. */
  prepareDeviceBundle(scope: RouterOnboardingScope): Promise<{
    readonly deviceId: string; readonly deliveryId: string; readonly generation: number;
    readonly configurationVersion: string; readonly content: string; readonly sha256: string;
  } | null>;
}
export type RouterDeviceBundleReader = RouterOnboardingRuntime["prepareDeviceBundle"];

export async function prepareRouterDevicePreflightBundle(scope: RouterOnboardingScope) {
  const {deliveryId,generation,configurationVersion,deviceId} = scope;
  const content = JSON.stringify({model:"XR30",kind:"device-preflight",executionAllowed:false,verifiedLegCount:0,
    deliveryId,generation,configurationVersion});
  return {deliveryId,generation,configurationVersion,deviceId,content,sha256:sha(content)};
}

function requireEntry(db: DatabaseConnection, accountId: number): Entry {
  return readRouterDelivery(db,accountId) ?? reject("router_delivery_missing",404);
}

function requirePlan(db: DatabaseConnection, entry: Entry, now: number) {
  const {state} = entry;
  const bound = readBoundRouterPlan(db,state.accountId,now);
  if (!bound || bound.lease.generation !== state.generation || bound.plan.deliveryId !== state.deliveryId ||
    bound.plan.configurationVersion !== state.configurationVersion) reject("router_delivery_stale");
  const legs = bound.plan.legs.map((leg) => {
    const row = db.prepare(`SELECT client_uuid,client_email FROM traffic_account_bindings WHERE id=? AND account_id=?`)
      .all(leg.bindingId,state.accountId)[0] as {client_uuid:string;client_email:string} | undefined;
    if (!row || !id.test(row.client_uuid)) reject("router_delivery_stale");
    return {...leg,clientUuid:row.client_uuid,clientEmail:row.client_email};
  });
  return {bound,legs};
}

function scope(entry: Entry, plan: Plan): RouterOnboardingScope {
  const {accountId,generation,deliveryId,configurationVersion,device} = entry.state;
  if (!device) reject("router_device_unassigned");
  const {bundleSha256,challengeSha256,laneChallengeDigests,trialChallenge} = device;
  const effectiveLaneDigests = trialChallenge?.laneChallengeDigests ?? laneChallengeDigests;
  const claimedEvidence = bundleSha256 && challengeSha256 && effectiveLaneDigests
    ? {bundleSha256,challengeSha256,laneChallengeDigests:effectiveLaneDigests} : undefined;
  return {accountId,generation,deliveryId,configurationVersion,deviceId:device.id,legs:plan.legs,claimedEvidence};
}

function save(db: DatabaseConnection, prior: Entry, state: RouterDeliveryState, now: string, actor?: number): Entry {
  if (readRouterDelivery(db,state.accountId)?.revision !== prior.revision) reject("router_delivery_changed");
  appendRouterDelivery(db,state,now,actor);
  return requireEntry(db,state.accountId);
}

export function routerDeliverySummary(
  db: DatabaseConnection,
  accountId: number,
  cloneMasterRef?: RouterCloneMasterRef | null,
  runtimeMasterProvider?: TrustedXr30RuntimeMasterProvider | null,
) {
  const current = readRouterDelivery(db,accountId)?.state;
  if (!current) return undefined;
  const effectiveMasterRef = cloneMasterRef ?? runtimeMasterProvider?.master.cloneMasterRef ?? null;
  const cloneBase = evaluateRouterCloneInstallReadiness(db,accountId,effectiveMasterRef);
  const comboCheck =
    runtimeMasterProvider && cloneBase.status === "ready_for_overlay"
      ? checkBoundCombinationReadinessForAccount(db, accountId, runtimeMasterProvider)
      : null;
  const effectiveClone =
    comboCheck && !comboCheck.ready
      ? { ...cloneBase, actionAvailable: false, missingInput: comboCheck.missingCode }
      : cloneBase;
  const stagedReadback =
    runtimeMasterProvider && current.device
      ? readXr30StagedOrderReadback(runtimeMasterProvider, {
          accountId,
          deliveryId: current.deliveryId,
          deviceId: current.device.id,
          generation: current.generation,
          configurationVersion: current.configurationVersion,
        })
      : null;
  const stagedDeliverySummary = current.device?.stagedDelivery
    ? {
        status: current.device.stagedDelivery.status,
        stageBundleSha256: current.device.stagedDelivery.stageBundleSha256,
        masterSha256: current.device.stagedDelivery.masterSha256,
        overlaySha256: current.device.stagedDelivery.overlaySha256,
        previousStageBundleSha256: current.device.stagedDelivery.previousStageBundleSha256 ?? null,
        queuedAt: current.device.stagedDelivery.queuedAt,
        fetchedAt: current.device.stagedDelivery.fetchedAt ?? null,
        acknowledgedAt: current.device.stagedDelivery.acknowledgedAt ?? null,
        appliedFileCount: current.device.stagedDelivery.appliedFileCount ?? null,
        evidenceOrigin: current.device.stagedDelivery.evidenceOrigin ?? null,
        capabilityGap: current.device.stagedDelivery.capabilityGap ?? null,
        rolledBack: current.device.stagedDelivery.rolledBack ?? false,
        failureCode: current.device.stagedDelivery.failureCode ?? null,
        xrayRuntimeProof: current.device.stagedDelivery.xrayRuntimeProof ?? null,
        sixLaneReadback: current.device.stagedDelivery.sixLaneReadback ?? null,
        standardSupplement: current.device.stagedDelivery.standardSupplement
          ? {
              status: current.device.stagedDelivery.standardSupplement.status,
              supplementBundleSha256: current.device.stagedDelivery.standardSupplement.supplementBundleSha256,
              orderBindingCommitment: current.device.stagedDelivery.standardSupplement.orderBindingCommitment,
              fileCount: current.device.stagedDelivery.standardSupplement.fileCount,
              queuedAt: current.device.stagedDelivery.standardSupplement.queuedAt,
              fetchedAt: current.device.stagedDelivery.standardSupplement.fetchedAt ?? null,
              acknowledgedAt: current.device.stagedDelivery.standardSupplement.acknowledgedAt ?? null,
              appliedFileCount: current.device.stagedDelivery.standardSupplement.appliedFileCount ?? null,
              bootAutonomousWithoutMac: current.device.stagedDelivery.standardSupplement.bootAutonomousWithoutMac ?? false,
              protectedPathsUntouched: current.device.stagedDelivery.standardSupplement.protectedPathsUntouched ?? true,
              tailscaleAndNftUntouched: current.device.stagedDelivery.standardSupplement.tailscaleAndNftUntouched ?? true,
              localSecretsPresence: current.device.stagedDelivery.standardSupplement.localSecretsPresence ?? null,
              pendingLocalSecretFunctions: current.device.stagedDelivery.standardSupplement.pendingLocalSecretFunctions ?? [],
              enabledOwnedServices: current.device.stagedDelivery.standardSupplement.enabledOwnedServices ?? [],
              rolledBack: current.device.stagedDelivery.standardSupplement.rolledBack ?? false,
              evidenceOrigin: current.device.stagedDelivery.standardSupplement.evidenceOrigin ?? null,
              failureCode: current.device.stagedDelivery.standardSupplement.failureCode ?? null,
            }
          : null,
      }
    : null;
  const standardSampleSummary =
    runtimeMasterProvider?.standardProfile?.enabled
      ? {
          profileEnabled: true as const,
          status: stagedDeliverySummary?.standardSupplement?.status ?? "profile_ready_not_staged",
          stagedOnly: true as const,
          activated: false as const,
          independentSixRequiredForActivation: true as const,
          supplementBundleSha256: stagedDeliverySummary?.standardSupplement?.supplementBundleSha256 ?? null,
          orderBindingCommitment: stagedDeliverySummary?.standardSupplement?.orderBindingCommitment ?? null,
          fileCount: stagedDeliverySummary?.standardSupplement?.fileCount ?? 0,
          bootAutonomousWithoutMac: stagedDeliverySummary?.standardSupplement?.bootAutonomousWithoutMac ?? false,
          protectedTailscaleAndNftUntouched: stagedDeliverySummary?.standardSupplement?.tailscaleAndNftUntouched ?? true,
          pendingLocalSecretFunctions: stagedDeliverySummary?.standardSupplement?.pendingLocalSecretFunctions ?? [],
          enabledOwnedServices: stagedDeliverySummary?.standardSupplement?.enabledOwnedServices ?? [],
          failureCode: stagedDeliverySummary?.standardSupplement?.failureCode ?? null,
        }
      : undefined;
  return {
    phase:current.phase,deliveryId:current.deliveryId,configurationVersion:current.configurationVersion,
    deviceAssigned:current.device !== undefined,reportedLegs:current.device?.reportedLegs ?? 0,
    preflightReported:current.device?.preflightReportedAt !== undefined,
    isolatedVerifiedLegs:current.device?.isolatedVerifiedAt ? 6 : 0,
    trialDeadline:current.trial?.deadlineAt ?? null,trialRawBytes:current.trial?.rawBytes ?? null,
    activatedAt:current.activatedAt ?? null,
    pendingOperation:current.operation && Object.values(pendingPhase).includes(current.phase)
      ? {command:current.operation.command,requestId:current.operation.requestId} : null,
    cloneInstall:{
      ...effectiveClone,
      ...(runtimeMasterProvider
        ? {
            stagedReadback,
            remoteManagement: {
              status: runtimeMasterProvider.master.remoteManagement.status,
              remoteReady: false as const,
              componentMatrixProven: runtimeMasterProvider.master.remoteManagement.componentMatrixProven,
              masterOverlayEligible: runtimeMasterProvider.master.remoteManagement.masterOverlayEligible,
              bundledInCustomerOrderDelivery: false as const,
              localDaemonAndLuciRuntimeProven: false as const,
              ownerAuthAndTailnetReachabilityProven: false as const,
              missingRequiredComponents: runtimeMasterProvider.master.remoteManagement.missingRequiredComponents,
              tailscaleLuciInstalled: runtimeMasterProvider.master.remoteManagement.nativeLuciViews.tailscale.installed,
              wireguardLuciInstalled: runtimeMasterProvider.master.remoteManagement.nativeLuciViews.wireguard.installed,
              tailscaleZhCnInstalled: runtimeMasterProvider.master.remoteManagement.chineseTranslations.tailscaleZhCnInstalled,
              wireguardZhCnInstalled: runtimeMasterProvider.master.remoteManagement.chineseTranslations.wireguardZhCnInstalled,
              wireguardInterfaces: runtimeMasterProvider.master.remoteManagement.nativeLuciViews.wireguard.interfaces,
            },
            ...(standardSampleSummary !== undefined ? { standardSample: standardSampleSummary } : {}),
          }
        : {}),
      ...(stagedDeliverySummary !== null ? { stagedDelivery: stagedDeliverySummary } : {}),
    },
    ...(current.autoStageContinuation !== undefined
      ? {
          autoStageContinuation: {
            status: current.autoStageContinuation.status,
            source: current.autoStageContinuation.source,
            stageStatus: current.autoStageContinuation.stageStatus ?? null,
            liveGuardianStatus: current.autoStageContinuation.liveGuardianStatus ?? null,
            failureCode: current.autoStageContinuation.failureCode ?? null,
          },
        }
      : {}),
  };
}

export function assignRouterDevice(
  db: DatabaseConnection,
  accountId: number,
  commitment: string,
  now: Date,
  actor: number,
  options?: { readonly deviceId?: string | null; readonly ttlMs?: number },
) {
  if (!hex.test(commitment)) reject("invalid_router_device_commitment",400);
  return db.transaction(() => {
    const entry = requireEntry(db,accountId);
    requirePlan(db,entry,now.getTime());
    if (entry.state.phase !== "staged") reject("router_device_transition_invalid");
    if (db.prepare(`SELECT 1 FROM traffic_control_events WHERE event_type=?
      AND json_extract(details_json,'$.device.credentialSha256')=? LIMIT 1`).all(ROUTER_DELIVERY_EVENT,commitment).length) {
      reject("router_device_commitment_reused");
    }
    const assignedId =
      typeof options?.deviceId === "string" && id.test(options.deviceId.trim())
        ? options.deviceId.trim()
        : randomUUID();
    const ttlMs =
      typeof options?.ttlMs === "number" && Number.isSafeInteger(options.ttlMs) && options.ttlMs > 0
        ? options.ttlMs
        : 2 * TRIAL_MS;
    const device = {id:assignedId,credentialSha256:commitment,expiresAt:new Date(now.getTime()+ttlMs).toISOString()};
    save(db,entry,{...entry.state,device,phase:"assigned"},now.toISOString(),actor);
    return routerDeliverySummary(db,accountId)!;
  }).immediate();
}

export function renewUnclaimedAssignedDeviceWindow(
  db: DatabaseConnection,
  accountId: number,
  now: Date,
  actor: number,
  ttlMs = 8 * TRIAL_MS,
) {
  if (!Number.isSafeInteger(actor) || actor < 1 || !Number.isSafeInteger(ttlMs) || ttlMs < TRIAL_MS || ttlMs > 24 * 60 * 60 * 1000) {
    reject("invalid_request", 400);
  }
  return db.transaction(() => {
    const entry = requireEntry(db, accountId);
    requirePlan(db, entry, now.getTime());
    const { state } = entry;
    const dev = state.device;
    if (
      state.phase !== "assigned" ||
      !dev ||
      dev.claimedAt !== undefined ||
      state.activatedAt !== undefined ||
      state.trial !== undefined ||
      state.operation !== undefined
    ) {
      reject("router_device_transition_invalid");
    }
    const newExpiresAt = new Date(now.getTime() + ttlMs).toISOString();
    const nowIso = now.toISOString();
    save(
      db,
      entry,
      {
        ...state,
        device: {
          ...dev,
          expiresAt: newExpiresAt,
        },
      },
      nowIso,
      actor,
    );
    recordTrafficEvent(db, {
      eventType: "router_unclaimed_device_window_renewed",
      accountId,
      actorAdminId: actor,
      summary: state.deliveryId,
      details: {
        generation: state.generation,
        deliveryId: state.deliveryId,
        deviceId: dev.id,
        previousExpiresAt: dev.expiresAt,
        newExpiresAt,
      },
      createdAt: nowIso,
    });
    return routerDeliverySummary(db, accountId)!;
  }).immediate();
}

export function revokeRouterDevice(db: DatabaseConnection, accountId: number, now: Date, actor: number) {
  return db.transaction(() => {
    const entry = requireEntry(db,accountId);
    if (!["assigned","claimed","awaiting_signoff","stopped"].includes(entry.state.phase)) reject("router_device_transition_invalid");
    const {device: _device,operation: _operation,autoStageContinuation: _autoStageContinuation,...retained} = entry.state;
    // A formally started account stays stopped; it must not get a second
    // trial or formal billing origin when its device credential is revoked.
    save(db,entry,{...retained,phase:retained.activatedAt ? "stopped" : "staged"},now.toISOString(),actor);
    revokeDeviceKeyPairingChallenge(db,accountId);
    return routerDeliverySummary(db,accountId)!;
  }).immediate();
}

export function armRouterDeliveryAutoStageContinuation(
  db: DatabaseConnection,
  accountId: number,
  input: {
    readonly source: "one_click_stock_sample" | "assign_device" | "stage3_oneclick_order";
    readonly deliveryId: string;
    readonly generation: number;
    readonly configurationVersion: string;
    readonly deviceId: string;
    readonly deviceCommitment: string;
    readonly masterSha256: string;
    readonly liveGuardianScopeDigest: string;
  },
  now: Date,
  actor: number,
): RouterDeliveryAutoStageContinuation {
  if (!hex.test(input.deviceCommitment) || !hex.test(input.masterSha256) || !Number.isSafeInteger(actor) || actor < 1) {
    reject("invalid_request", 400);
  }
  return db.transaction(() => {
    const entry = requireEntry(db, accountId);
    requirePlan(db, entry, now.getTime());
    const { state } = entry;
    if (
      state.phase !== "assigned" ||
      state.activatedAt !== undefined ||
      state.trial !== undefined ||
      state.device === undefined ||
      state.deliveryId !== input.deliveryId ||
      state.generation !== input.generation ||
      state.configurationVersion !== input.configurationVersion ||
      state.device.id !== input.deviceId ||
      !timingSafeHex64Equal(state.device.credentialSha256, input.deviceCommitment)
    ) {
      reject("router_auto_stage_continuation_scope_mismatch", 409);
    }
    const existing = state.autoStageContinuation;
    if (existing !== undefined) {
      if (
        existing.status === "pending_pairing" &&
        existing.accountId === accountId &&
        existing.deliveryId === input.deliveryId &&
        existing.generation === input.generation &&
        existing.configurationVersion === input.configurationVersion &&
        existing.deviceId === input.deviceId &&
        timingSafeHex64Equal(existing.deviceCommitment, input.deviceCommitment) &&
        existing.masterSha256 === input.masterSha256 &&
        existing.liveGuardianScopeDigest === input.liveGuardianScopeDigest
      ) {
        return existing;
      }
      reject("router_auto_stage_continuation_conflict", 409);
    }
    const armed: RouterDeliveryAutoStageContinuation = {
      status: "pending_pairing",
      source: input.source,
      accountId,
      deliveryId: input.deliveryId,
      generation: input.generation,
      configurationVersion: input.configurationVersion,
      deviceId: input.deviceId,
      deviceCommitment: input.deviceCommitment,
      masterSha256: input.masterSha256,
      liveGuardianScopeDigest: input.liveGuardianScopeDigest,
      authorizedByAdminId: actor,
      authorizedAt: now.toISOString(),
    };
    save(db, entry, { ...state, autoStageContinuation: armed }, now.toISOString(), actor);
    return armed;
  }).immediate();
}

export function recordRouterDeliveryAutoStageContinuationOutcome(
  db: DatabaseConnection,
  accountId: number,
  expected: {
    readonly deliveryId: string;
    readonly generation: number;
    readonly configurationVersion: string;
    readonly deviceId: string;
  },
  outcome:
    | {
        readonly status: "completed";
        readonly stageStatus: "staged" | "idempotent_noop" | "applied_readonly_preserved";
        readonly liveGuardianStatus?: string;
      }
    | {
        readonly status: "failed" | "rejected_mismatch";
        readonly failureCode: string;
      },
  now: Date,
  actor: number,
): RouterDeliveryAutoStageContinuation | null {
  return db.transaction(() => {
    const entry = requireEntry(db, accountId);
    const { state } = entry;
    const prev = state.autoStageContinuation;
    if (
      !prev ||
      prev.status !== "pending_pairing" ||
      state.deliveryId !== expected.deliveryId ||
      state.generation !== expected.generation ||
      state.configurationVersion !== expected.configurationVersion ||
      state.device?.id !== expected.deviceId
    ) {
      return null;
    }
    const updated: RouterDeliveryAutoStageContinuation =
      outcome.status === "completed"
        ? {
            ...prev,
            status: "completed",
            completedAt: now.toISOString(),
            stageStatus: outcome.stageStatus,
            ...(outcome.liveGuardianStatus !== undefined ? { liveGuardianStatus: outcome.liveGuardianStatus } : {}),
          }
        : {
            ...prev,
            status: outcome.status,
            completedAt: now.toISOString(),
            failureCode: outcome.failureCode,
          };
    save(db, entry, { ...state, autoStageContinuation: updated }, now.toISOString(), actor);
    return updated;
  }).immediate();
}

function timingSafeHex64Equal(a: string, b: string): boolean {
  if (!hex.test(a) || !hex.test(b)) return false;
  return timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex"));
}

/**
 * Isolated non-production, noRemoteWrites, stock-sample-only replacement of an EXPIRED device
 * credential commitment for an already-paired, already-claimed order whose fresh core (+ standard)
 * bundles are queued without any in-transit fetch, partial apply, trial, or billing activity.
 *
 * Security boundaries:
 * - Never reactivates or extends an expired or still-active old credential; requires a brand-new
 *   unique SHA-256 commitment generated from fresh device-RAM entropy (raw token never leaves device).
 * - Preserves exact accountId, deviceId, deliveryId, generation, configurationVersion, verified
 *   3-WG public keys (re-checked against immutable E-side placed keys), queued bundle digests,
 *   and all historical terminal `failed_reverted` events.
 * - Sets a prospective 30-minute expiry ONLY for the replacement commitment, clears any residual
 *   pairing challenge, leaves formal activation/billing untouched, and appends an immutable audit row.
 */
export function rotateExpiredStockSampleDeviceCredential(
  db: DatabaseConnection,
  options: {
    readonly nodeEnv?: RuntimeEnvironment | undefined;
    readonly noRemoteWrites: boolean;
    readonly stockSampleAdmissionEvidence?: TrustedStockSampleAdmissionEvidence | null;
    readonly runtimeMasterProvider?: TrustedXr30RuntimeMasterProvider | null;
  },
  accountId: number,
  input: {
    readonly configurationVersion: string;
    readonly deliveryId: string;
    readonly deviceId: string;
    readonly generation: number;
    readonly fieldEpochId: string;
    readonly evidenceSha256: string;
    readonly previousDeviceCommitment: string;
    readonly replacementDeviceCommitment: string;
    readonly stageBundleSha256: string;
    readonly supplementBundleSha256?: string;
    readonly orderBindingCommitment?: string;
  },
  now: Date,
  actor: number,
) {
  if (options.nodeEnv === "production") reject("router_stock_sample_admission_disabled", 403);
  if (options.noRemoteWrites !== true) reject("router_stock_sample_requires_no_remote_writes", 403);
  const evidence = options.stockSampleAdmissionEvidence;
  if (!evidence) reject("router_stock_sample_evidence_missing", 409);
  const provider = options.runtimeMasterProvider;
  if (!provider) reject("router_clone_master_missing", 409);

  if (
    !id.test(input.deliveryId) ||
    !id.test(input.deviceId) ||
    !Number.isSafeInteger(input.generation) ||
    input.generation < 1 ||
    typeof input.configurationVersion !== "string" ||
    input.configurationVersion.length === 0 ||
    typeof input.fieldEpochId !== "string" ||
    input.fieldEpochId.length === 0 ||
    !hex.test(input.evidenceSha256) ||
    !hex.test(input.previousDeviceCommitment) ||
    !hex.test(input.replacementDeviceCommitment) ||
    !hex.test(input.stageBundleSha256) ||
    (input.supplementBundleSha256 !== undefined && !hex.test(input.supplementBundleSha256)) ||
    (input.orderBindingCommitment !== undefined && !hex.test(input.orderBindingCommitment))
  ) {
    reject("invalid_router_device_commitment", 400);
  }

  return db.transaction(() => {
    const nowMs = now.getTime();
    const nowIso = now.toISOString();
    const evidenceExpiresMs = time(evidence.fieldIntent.expiresAt);
    if (!Number.isFinite(evidenceExpiresMs) || nowMs >= evidenceExpiresMs) {
      reject("router_stock_sample_evidence_expired", 409);
    }

    const entry = requireEntry(db, accountId);
    requirePlan(db, entry, nowMs);
    const { state } = entry;
    const pin = readStockSampleDevicePin(db, accountId, state.generation);
    if (!pin) reject("router_stock_sample_order_required", 409);

    if (
      pin.fieldEpochId !== evidence.fieldIntent.fieldEpochId ||
      !timingSafeHex64Equal(pin.evidenceSha256, evidence.evidenceSha256) ||
      input.fieldEpochId !== pin.fieldEpochId ||
      !timingSafeHex64Equal(input.evidenceSha256, pin.evidenceSha256)
    ) {
      reject("router_stock_sample_correlation_mismatch", 409);
    }

    if (
      state.deliveryId !== input.deliveryId ||
      state.generation !== input.generation ||
      state.configurationVersion !== input.configurationVersion
    ) {
      reject("router_delivery_stale", 409);
    }

    if (
      state.phase !== "claimed" ||
      state.activatedAt !== undefined ||
      state.trial !== undefined ||
      state.operation !== undefined
    ) {
      reject("router_device_transition_invalid", 409);
    }

    const accountRow = db
      .prepare("SELECT cycle_used_2x_bytes FROM traffic_accounts WHERE id = ? LIMIT 1")
      .all(accountId)[0] as { readonly cycle_used_2x_bytes: number } | undefined;
    if (!accountRow || Number(accountRow.cycle_used_2x_bytes) !== 0) {
      reject("router_billing_already_started", 409);
    }

    const device = state.device;
    if (
      !device ||
      device.id !== input.deviceId ||
      !device.claimedAt ||
      !device.preflightReportedAt ||
      !device.pairedKeysVerifiedAt ||
      !device.pairedKeys ||
      !device.pairedKeyProofDigest ||
      device.isolatedVerifiedAt !== undefined ||
      device.verifiedAt !== undefined
    ) {
      reject("router_device_transition_invalid", 409);
    }

    if (
      device.pairedKeys.e1_business !== pin.placedDevicePublicKeys.e1_business ||
      device.pairedKeys.e1_probe !== pin.placedDevicePublicKeys.e1_probe ||
      device.pairedKeys.e2_business !== pin.placedDevicePublicKeys.e2_business
    ) {
      reject("router_stock_sample_placed_keys_mismatch", 409);
    }

    if (!timingSafeHex64Equal(input.previousDeviceCommitment, device.credentialSha256)) {
      reject("router_device_credential_mismatch", 409);
    }

    const previousExpiresMs = time(device.expiresAt);
    if (!Number.isFinite(previousExpiresMs) || nowMs < previousExpiresMs) {
      reject("router_device_credential_not_expired", 409);
    }

    if (
      timingSafeHex64Equal(input.replacementDeviceCommitment, device.credentialSha256) ||
      timingSafeHex64Equal(input.replacementDeviceCommitment, pin.approvedDeviceCommitment)
    ) {
      reject("router_device_commitment_reused", 409);
    }

    const priorDeliveryMatch = db
      .prepare(
        `SELECT 1 FROM traffic_control_events
         WHERE event_type = ?
           AND json_extract(details_json, '$.device.credentialSha256') = ?
         LIMIT 1`,
      )
      .all(ROUTER_DELIVERY_EVENT, input.replacementDeviceCommitment);
    const priorRotationMatch = db
      .prepare(
        `SELECT 1 FROM traffic_control_events
         WHERE event_type = ?
           AND (
             json_extract(details_json, '$.previousCredentialSha256') = ?
             OR json_extract(details_json, '$.replacementCredentialSha256') = ?
           )
         LIMIT 1`,
      )
      .all(
        ROUTER_STOCK_SAMPLE_CREDENTIAL_ROTATED_EVENT,
        input.replacementDeviceCommitment,
        input.replacementDeviceCommitment,
      );
    if (priorDeliveryMatch.length > 0 || priorRotationMatch.length > 0) {
      reject("router_device_commitment_reused", 409);
    }

    const staged = device.stagedDelivery;
    if (
      !staged ||
      staged.status !== "queued" ||
      staged.fetchedAt !== undefined ||
      staged.acknowledgedAt !== undefined ||
      staged.deliveryNonceSha256 !== undefined ||
      staged.sixLaneReadback !== undefined ||
      staged.xrayRuntimeProof !== undefined
    ) {
      reject("router_staged_delivery_not_idle_queued", 409);
    }
    if (!timingSafeHex64Equal(input.stageBundleSha256, staged.stageBundleSha256)) {
      reject("router_staged_bundle_mismatch", 409);
    }

    const coreReadback = readXr30StagedOrderReadback(provider, {
      accountId,
      deliveryId: state.deliveryId,
      deviceId: device.id,
      generation: state.generation,
      configurationVersion: state.configurationVersion,
    });
    if (
      !coreReadback ||
      coreReadback.status !== "staged_readback_verified" ||
      !coreReadback.stageBundleSha256 ||
      !timingSafeHex64Equal(coreReadback.stageBundleSha256, staged.stageBundleSha256)
    ) {
      reject("router_staged_bundle_unverified", 409);
    }

    const stdEnabled = provider.standardProfile?.enabled === true;
    const supp = staged.standardSupplement;
    if (stdEnabled) {
      if (
        !supp ||
        supp.status !== "queued" ||
        supp.fetchedAt !== undefined ||
        supp.acknowledgedAt !== undefined ||
        supp.supplementNonceSha256 !== undefined
      ) {
        reject("router_standard_supplement_not_idle_queued", 409);
      }
      if (
        input.supplementBundleSha256 === undefined ||
        input.orderBindingCommitment === undefined ||
        !timingSafeHex64Equal(input.supplementBundleSha256, supp.supplementBundleSha256) ||
        !timingSafeHex64Equal(input.orderBindingCommitment, supp.orderBindingCommitment)
      ) {
        reject("router_standard_supplement_mismatch", 409);
      }
      const verifiedSupp = readXr30StandardSupplementFilesForDelivery(provider, {
        accountId,
        deliveryId: state.deliveryId,
        deviceId: device.id,
        generation: state.generation,
        configurationVersion: state.configurationVersion,
        expectedStageBundleSha256: staged.stageBundleSha256,
        expectedSupplementBundleSha256: supp.supplementBundleSha256,
      });
      if (!timingSafeHex64Equal(verifiedSupp.orderBindingCommitment, supp.orderBindingCommitment)) {
        reject("router_standard_supplement_unverified", 409);
      }
    } else if (
      supp !== undefined ||
      input.supplementBundleSha256 !== undefined ||
      input.orderBindingCommitment !== undefined
    ) {
      reject("router_standard_profile_disabled", 409);
    }

    // Clear any residual in-memory pairing challenge before issuing the prospective replacement window.
    revokeDeviceKeyPairingChallenge(db, accountId);

    const newExpiresAt = new Date(nowMs + 2 * TRIAL_MS).toISOString();
    const { deliveryNonceSha256: _dropCoreNonce, ...cleanStaged } = staged;
    const cleanSupp = supp
      ? (() => {
          const { supplementNonceSha256: _dropSuppNonce, ...restSupp } = supp;
          return restSupp;
        })()
      : undefined;

    const nextState: RouterDeliveryState = {
      ...state,
      device: {
        ...device,
        credentialSha256: input.replacementDeviceCommitment,
        expiresAt: newExpiresAt,
        credentialRenewal: {
          status: "awaiting_claim",
          rotatedAt: nowIso,
          previousCredentialSha256: device.credentialSha256,
        },
        stagedDelivery: {
          ...cleanStaged,
          ...(cleanSupp !== undefined ? { standardSupplement: cleanSupp } : {}),
        },
      },
    };

    save(db, entry, nextState, nowIso, actor);
    recordTrafficEvent(db, {
      eventType: ROUTER_STOCK_SAMPLE_CREDENTIAL_ROTATED_EVENT,
      accountId,
      actorAdminId: actor,
      summary: state.deliveryId,
      details: {
        generation: state.generation,
        deliveryId: state.deliveryId,
        configurationVersion: state.configurationVersion,
        deviceId: device.id,
        fieldEpochId: pin.fieldEpochId,
        evidenceSha256: pin.evidenceSha256,
        previousCredentialSha256: device.credentialSha256,
        previousExpiresAt: device.expiresAt,
        replacementCredentialSha256: input.replacementDeviceCommitment,
        newExpiresAt,
        renewalProofStatus: "awaiting_claim",
        stageBundleSha256: staged.stageBundleSha256,
        supplementBundleSha256: supp?.supplementBundleSha256 ?? null,
        orderBindingCommitment: supp?.orderBindingCommitment ?? null,
        preservedPairedKeyProofDigest: device.pairedKeyProofDigest,
      },
      createdAt: nowIso,
    });

    return {
      delivery: routerDeliverySummary(db, accountId, provider.master.cloneMasterRef, provider)!,
      credentialRotation: {
        rotated: true as const,
        deviceId: device.id,
        deliveryId: state.deliveryId,
        generation: state.generation,
        configurationVersion: state.configurationVersion,
        previousExpiresAt: device.expiresAt,
        expiresAt: newExpiresAt,
        previousCredentialInvalidated: true as const,
        freshX25519PopRequired: true as const,
        renewalProofStatus: "awaiting_claim" as const,
        preservedQueuedCoreDigestPrefix: staged.stageBundleSha256.slice(0, 12),
        preservedQueuedSupplementDigestPrefix: supp ? supp.supplementBundleSha256.slice(0, 12) : null,
      },
    };
  }).immediate();
}

function deviceEntry(db: DatabaseConnection, deliveryId: string, credential: string, now: number): Entry {
  if (!id.test(deliveryId) || !hex.test(credential)) reject("router_device_unauthorized",403);
  const row = db.prepare(`SELECT account_id FROM traffic_control_events WHERE event_type=? AND summary=?
    AND account_id IS NOT NULL ORDER BY id DESC LIMIT 1`).all(ROUTER_DELIVERY_EVENT,deliveryId)[0] as {account_id:number} | undefined;
  const entry = row ? readRouterDelivery(db,row.account_id) : null;
  const device = entry?.state.device;
  if (!entry || entry.state.deliveryId !== deliveryId || !device || !(now < time(device.expiresAt)) ||
    !timingSafeEqual(Buffer.from(sha(credential),"hex"),Buffer.from(device.credentialSha256,"hex"))) {
    reject("router_device_unauthorized",403);
  }
  return entry;
}

export async function claimRouterDevice(db: DatabaseConnection, prepareBundle: RouterDeviceBundleReader,
  deliveryId: string, credential: string, clock: () => Date,
  options?: { readonly requireDeviceKeyPairing?: boolean; readonly stockSampleRenewalAllowed?: boolean }) {
  const entry = deviceEntry(db,deliveryId,credential,clock().getTime());
  const isRenewalClaim =
    options?.stockSampleRenewalAllowed === true &&
    options?.requireDeviceKeyPairing === true &&
    entry.state.phase === "claimed" &&
    entry.state.activatedAt === undefined &&
    entry.state.trial === undefined &&
    entry.state.operation === undefined &&
    entry.state.device?.claimedAt !== undefined &&
    entry.state.device?.preflightReportedAt !== undefined &&
    entry.state.device?.pairedKeysVerifiedAt !== undefined &&
    entry.state.device?.pairedKeys !== undefined &&
    entry.state.device?.credentialRenewal?.status === "awaiting_claim" &&
    readStockSampleDevicePin(db, entry.state.accountId, entry.state.generation) !== null;
  if (!isRenewalClaim && (entry.state.phase !== "assigned" || entry.state.device?.claimedAt || entry.state.device?.credentialRenewal)) {
    reject("router_device_claim_used");
  }
  const plan = requirePlan(db,entry,clock().getTime());
  const bound = scope(entry,plan);
  const bundle = await awaitRouterRuntime(prepareBundle(bound));
  if (!bundle || bundle.deviceId !== bound.deviceId || bundle.deliveryId !== deliveryId || bundle.generation !== bound.generation ||
    bundle.configurationVersion !== bound.configurationVersion || typeof bundle.content !== "string" ||
    Buffer.byteLength(bundle.content) > 512 * 1024 || !hex.test(bundle.sha256) || sha(bundle.content) !== bundle.sha256) {
    reject("router_device_bundle_unproven");
  }
  try {
    const data: unknown = JSON.parse(bundle.content);
    if (!data || typeof data !== "object" || Array.isArray(data)) reject("router_device_bundle_unproven");
  } catch {
    reject("router_device_bundle_unproven");
  }
  const challenge = randomBytes(32).toString("hex");
  const laneChallenges = isRenewalClaim
    ? []
    : plan.bound.plan.legs.map(({bindingId}) => ({bindingId,nonce:randomBytes(16).toString("hex")}));
  return db.transaction(() => {
    const now = clock();
    const current = deviceEntry(db,deliveryId,credential,now.getTime());
    if (current.revision !== entry.revision) reject("router_device_claim_used");
    requirePlan(db,current,now.getTime());
    const challengeSha256 = sha(challenge);
    if (isRenewalClaim) {
      const renewal = current.state.device?.credentialRenewal;
      if (!renewal || renewal.status !== "awaiting_claim" || challengeSha256 === current.state.device?.challengeSha256) {
        reject("router_device_claim_used");
      }
      const keyPairingChallenge = createDeviceKeyPairingChallenge(db,current.state.accountId,{
        deviceId:bound.deviceId,deliveryId:bound.deliveryId,generation:bound.generation,
        configurationVersion:bound.configurationVersion,bundleSha256:bundle.sha256,challengeSha256,
      },current.state.device!.expiresAt,now.getTime());
      save(db,current,{...current.state,device:{...current.state.device!,
        credentialRenewal:{
          ...renewal,
          status:"awaiting_pop",
          challengeSha256,
          bundleSha256:bundle.sha256,
          keyPairingChallenge:{
            algorithm:keyPairingChallenge.algorithm,
            serverPublicKey:keyPairingChallenge.serverPublicKey,
            serverPublicKeySha256:keyPairingChallenge.serverPublicKeySha256,
          },
        }}},now.toISOString());
      return {deviceId:bound.deviceId,deliveryId:bound.deliveryId,generation:bound.generation,
        configurationVersion:bound.configurationVersion,content:bundle.content,sha256:bundle.sha256,
        model:"XR30",expiresAt:current.state.device!.expiresAt,challenge,
        legs:plan.bound.plan.legs,laneChallenges:[],
        keyPairingChallenge};
    }
    const keyPairingChallenge = options?.requireDeviceKeyPairing === true
      ? createDeviceKeyPairingChallenge(db,current.state.accountId,{
        deviceId:bound.deviceId,deliveryId:bound.deliveryId,generation:bound.generation,
        configurationVersion:bound.configurationVersion,bundleSha256:bundle.sha256,challengeSha256,
      },current.state.device!.expiresAt,now.getTime())
      : undefined;
    save(db,current,{...current.state,phase:"claimed",device:{...current.state.device!,
      claimedAt:now.toISOString(),challengeSha256,bundleSha256:bundle.sha256,
      laneChallengeDigests:laneChallenges.map(({bindingId,nonce}) => ({bindingId,sha256:sha(nonce)})),
      ...(keyPairingChallenge ? {keyPairingChallenge:{
        algorithm:keyPairingChallenge.algorithm,
        serverPublicKey:keyPairingChallenge.serverPublicKey,
        serverPublicKeySha256:keyPairingChallenge.serverPublicKeySha256,
        workerKexChallenge:keyPairingChallenge.workerKexChallenge,
      }} : {})}},now.toISOString());
    return {deviceId:bound.deviceId,deliveryId:bound.deliveryId,generation:bound.generation,
      configurationVersion:bound.configurationVersion,content:bundle.content,sha256:bundle.sha256,
      model:"XR30",expiresAt:current.state.device!.expiresAt,challenge,
      legs:plan.bound.plan.legs,laneChallenges,
      ...(keyPairingChallenge ? {keyPairingChallenge} : {})};
  }).immediate();
}

/**
 * Issues a fresh cryptographic trial challenge + 6 per-lane nonces strictly to the already
 * authenticated & key-paired device (never mutating device.challengeSha256 or pairedKeyProofDigest).
 * Used when a separate post-claim device invocation (e.g. after reboot or separate CLI process)
 * executes real 6-lane trial probes and submits the authenticated trial receipt.
 */
export function issueRouterDeviceTrialChallenge(
  db: DatabaseConnection,
  deliveryId: string,
  credential: string,
  now: Date,
) {
  return db.transaction(() => {
    const entry = deviceEntry(db, deliveryId, credential, now.getTime());
    const { device, generation, configurationVersion, phase, trial, activatedAt } = entry.state;
    if (
      !device ||
      !device.claimedAt ||
      !device.preflightReportedAt ||
      !device.pairedKeysVerifiedAt ||
      !device.bundleSha256 ||
      !device.challengeSha256 ||
      device.credentialRenewal !== undefined ||
      device.verifiedAt !== undefined ||
      activatedAt !== undefined
    ) {
      reject("router_device_trial_challenge_unavailable");
    }
    const validPhase =
      phase === "claimed" ||
      (phase === "testing" && trial !== undefined && now.getTime() < time(trial.deadlineAt));
    if (!validPhase) {
      reject("router_device_trial_challenge_unavailable");
    }
    const plan = requirePlan(db, entry, now.getTime()).bound.plan;
    const challenge = randomBytes(32).toString("hex");
    const laneChallenges = plan.legs.map(({ bindingId }) => ({
      bindingId,
      nonce: randomBytes(16).toString("hex"),
    }));
    const nowIso = now.toISOString();
    save(
      db,
      entry,
      {
        ...entry.state,
        device: {
          ...device,
          trialChallenge: {
            challengeSha256: sha(challenge),
            laneChallengeDigests: laneChallenges.map(({ bindingId, nonce }) => ({
              bindingId,
              sha256: sha(nonce),
            })),
            issuedAt: nowIso,
          },
        },
      },
      nowIso,
    );
    return {
      deviceId: device.id,
      deliveryId,
      generation,
      configurationVersion,
      bundleSha256: device.bundleSha256,
      challenge,
      legs: plan.legs,
      laneChallenges,
      ...(trial ? { trialRequestId: trial.requestId, trialDeadlineAt: trial.deadlineAt } : {}),
    };
  }).immediate();
}

export function reportRouterDevice(db: DatabaseConnection, deliveryId: string, credential: string, input: {
  readonly challenge: string; readonly deviceId: string; readonly generation: number; readonly configurationVersion: string;
  readonly kind?: "preflight" | "trial";
  readonly bundleSha256?: string;
  readonly wgKeyPairing?: unknown;
  readonly legs: readonly {readonly bindingId: number;readonly purpose: string;readonly path: string;
    readonly relayId: number;readonly exitId: number;readonly reachable: boolean;readonly nonce?: string}[];
}, now: Date, options?: { readonly stockSampleRenewalAllowed?: boolean }) {
  return db.transaction(() => {
    const entry = deviceEntry(db,deliveryId,credential,now.getTime());
    const {device,generation,configurationVersion,trial,phase} = entry.state;
    if (!device?.claimedAt || device.id !== input.deviceId || generation !== input.generation || configurationVersion !== input.configurationVersion ||
      !hex.test(input.challenge)) reject("router_device_report_unbound");
    const plan = requirePlan(db,entry,now.getTime()).bound.plan;

    // Scoped same-device renewal preflight proof (stock isolated noRemoteWrites only).
    if (device.credentialRenewal !== undefined) {
      if (input.kind !== "preflight") {
        reject("router_device_renewal_pop_required", 403);
      }
      const renewal = device.credentialRenewal;
      if (
        options?.stockSampleRenewalAllowed !== true ||
        phase !== "claimed" ||
        entry.state.activatedAt !== undefined ||
        entry.state.trial !== undefined ||
        entry.state.operation !== undefined ||
        input.legs.length !== 0 ||
        !device.preflightReportedAt ||
        !device.pairedKeysVerifiedAt ||
        !device.pairedKeys ||
        renewal.status !== "awaiting_pop" ||
        !renewal.challengeSha256 ||
        !renewal.bundleSha256 ||
        !renewal.keyPairingChallenge ||
        !timingSafeHex64Equal(sha(input.challenge), renewal.challengeSha256) ||
        input.bundleSha256 !== renewal.bundleSha256
      ) {
        reject("router_device_report_unbound");
      }
      const pin = readStockSampleDevicePin(db, entry.state.accountId, generation);
      if (
        !pin ||
        device.pairedKeys.e1_business !== pin.placedDevicePublicKeys.e1_business ||
        device.pairedKeys.e1_probe !== pin.placedDevicePublicKeys.e1_probe ||
        device.pairedKeys.e2_business !== pin.placedDevicePublicKeys.e2_business
      ) {
        reject("router_stock_sample_placed_keys_mismatch");
      }
      const verified = verifyAndConsumeDeviceKeyPossessionProof(
        db,
        entry.state.accountId,
        {
          deviceId: device.id,
          deliveryId,
          generation,
          configurationVersion,
          bundleSha256: renewal.bundleSha256,
          challengeSha256: renewal.challengeSha256,
        },
        renewal.keyPairingChallenge.serverPublicKeySha256,
        input.wgKeyPairing,
        now.getTime(),
        device.pairedKeys,
      );
      if (!verified.ok) {
        reject(verified.code);
      }
      const verifiedAt = now.toISOString();
      const { credentialRenewal: _clearedRenewal, ...deviceWithoutRenewal } = device;
      save(db, entry, { ...entry.state, device: deviceWithoutRenewal }, verifiedAt);
      recordTrafficEvent(db, {
        eventType: ROUTER_STOCK_SAMPLE_CREDENTIAL_RENEWAL_VERIFIED_EVENT,
        accountId: entry.state.accountId,
        actorAdminId: null,
        summary: deliveryId,
        details: {
          generation,
          deliveryId,
          configurationVersion,
          deviceId: device.id,
          credentialSha256: device.credentialSha256,
          previousCredentialSha256: renewal.previousCredentialSha256,
          renewalChallengeSha256: renewal.challengeSha256,
          renewalProofDigest: verified.bindingDigest,
          preservedPairedKeyProofDigest: device.pairedKeyProofDigest ?? null,
        },
        createdAt: verifiedAt,
      });
      return routerDeliverySummary(db, entry.state.accountId)!;
    }

    const expectedChallengeSha =
      input.kind === "preflight"
        ? device?.challengeSha256
        : (device?.trialChallenge?.challengeSha256 ?? device?.challengeSha256);
    if (sha(input.challenge) !== expectedChallengeSha) reject("router_device_report_unbound");
    if (input.kind === "preflight") {
      if (phase !== "claimed" || device.preflightReportedAt || input.legs.length !== 0) reject("router_device_report_unbound");
      if (device.keyPairingChallenge) {
        if (!device.bundleSha256 || !device.challengeSha256 || input.bundleSha256 !== device.bundleSha256) {
          reject("router_device_report_unbound");
        }
        const stage2WorkerRow = db
          .prepare("SELECT device_worker_kex_public_key FROM stage2_oneclick_deliveries WHERE account_id = ? LIMIT 1")
          .all(entry.state.accountId)[0] as { readonly device_worker_kex_public_key: string | null } | undefined;
        const verified = verifyAndConsumeDeviceKeyPossessionProof(
          db,
          entry.state.accountId,
          {
            deviceId:device.id,
            deliveryId,
            generation,
            configurationVersion,
            bundleSha256:device.bundleSha256,
            challengeSha256:device.challengeSha256,
          },
          device.keyPairingChallenge.serverPublicKeySha256,
          input.wgKeyPairing,
          now.getTime(),
          undefined,
          {
            requiredWorkerKexPublicKey: stage2WorkerRow?.device_worker_kex_public_key ?? null,
            expectedWorkerKexServerPublicKeySha256: device.keyPairingChallenge.workerKexChallenge?.serverPublicKeySha256,
          },
        );
        if (!verified.ok) {
          reject(verified.code);
        }
        const verifiedAt = now.toISOString();
        if (verified.verifiedWorkerKexPublicKey) {
          markStage2WorkerKexPopVerified(
            db,
            entry.state.accountId,
            verified.verifiedWorkerKexPublicKey,
            verifiedAt,
          );
        }
        save(db,entry,{...entry.state,device:{...device,
          preflightReportedAt:verifiedAt,
          pairedKeys:verified.proof.keys,
          pairedKeysVerifiedAt:verifiedAt,
          pairedKeyProofDigest:verified.bindingDigest,
        }},verifiedAt);
        return routerDeliverySummary(db,entry.state.accountId)!;
      }
      if (input.wgKeyPairing !== undefined) {
        reject("router_device_report_unbound");
      }
      save(db,entry,{...entry.state,device:{...device,preflightReportedAt:now.toISOString()}},now.toISOString());
      return routerDeliverySummary(db,entry.state.accountId)!;
    }
    if (input.wgKeyPairing !== undefined) {
      reject("router_device_report_unbound");
    }
    if (phase !== "testing" || !trial || !(now.getTime() < time(trial.deadlineAt)) || device.verifiedAt) {
      reject("router_device_report_unbound");
    }
    if (!device.bundleSha256 || input.bundleSha256 !== device.bundleSha256) reject("router_device_report_unbound");
    const seen = new Set<number>();
    let successes = 0;
    const activeLaneDigests = device.trialChallenge?.laneChallengeDigests ?? device.laneChallengeDigests;
    for (const leg of input.legs) {
      const challenge = activeLaneDigests?.find((item) => item.bindingId === leg?.bindingId);
      if (!leg || !challenge || typeof leg.nonce !== "string" || !laneNonce.test(leg.nonce) ||
        sha(leg.nonce) !== challenge.sha256 || seen.has(leg.bindingId) || typeof leg.reachable !== "boolean" ||
        !plan.legs.some((expected) => expected.bindingId === leg.bindingId && expected.path === leg.path &&
          expected.purpose === leg.purpose && expected.relayId === leg.relayId && expected.exitId === leg.exitId)) {
        reject("router_device_report_unbound");
      }
      seen.add(leg.bindingId);
      if (leg.reachable) successes++;
    }
    save(db,entry,{...entry.state,device:{...device!,reportedLegs:successes,
      ...(successes === plan.legs.length ? {verifiedAt:now.toISOString()} : {})}},now.toISOString());
    return routerDeliverySummary(db,entry.state.accountId)!;
  }).immediate();
}

function exactIndependentPaths(bound: RouterOnboardingScope, legs: readonly RouterIndependentPathWitness[],
  after: number, before: number): boolean {
  return legs.length === bound.legs.length && bound.legs.every((leg) => legs.some((sample) =>
    sample.bindingId === leg.bindingId && sample.clientUuid === leg.clientUuid &&
    sample.relayId === leg.relayId && sample.exitId === leg.exitId && sample.purpose === leg.purpose && sample.path === leg.path &&
    sample.nonceSha256 === bound.claimedEvidence?.laneChallengeDigests.find((item) => item.bindingId === leg.bindingId)?.sha256 &&
    hex.test(sample.nonceSha256) && time(sample.observedAt) >= after && time(sample.observedAt) <= before));
}

/** Internal isolated receiver only. Never promotes a trial or starts charging. */
export function recordIsolatedRouterPaths(db: DatabaseConnection, deliveryId: string, credential: string,
  proof: {
    readonly generation: number; readonly deviceId: string; readonly configurationVersion: string;
    readonly bundleSha256: string; readonly challenge: string; readonly legs: readonly RouterIndependentPathWitness[];
  }, now: Date) {
  return db.transaction(() => {
    const entry = deviceEntry(db,deliveryId,credential,now.getTime());
    const {device,statePhase} = {device:entry.state.device,statePhase:entry.state.phase};
    const bound = scope(entry,requirePlan(db,entry,now.getTime()));
    if (statePhase !== "claimed" || !device?.claimedAt || device.isolatedVerifiedAt ||
      device.credentialRenewal !== undefined ||
      proof.generation !== bound.generation || proof.deviceId !== bound.deviceId ||
      proof.configurationVersion !== bound.configurationVersion || proof.bundleSha256 !== device.bundleSha256 ||
      !hex.test(proof.challenge) || sha(proof.challenge) !== device.challengeSha256 ||
      !exactIndependentPaths(bound,proof.legs,time(device.claimedAt),now.getTime())) {
      reject("router_device_report_unbound");
    }
    save(db,entry,{...entry.state,device:{...device,isolatedVerifiedAt:now.toISOString()}},now.toISOString());
    return routerDeliverySummary(db,entry.state.accountId)!;
  }).immediate();
}

/**
 * Queues an already-staged & verified 7-file bundle for targeted fetch by the exact paired device.
 * Never alters delivery phase, activation state, or independent 6-route gates.
 */
export function queueRouterStagedDelivery(
  db: DatabaseConnection,
  accountId: number,
  readback: Xr30StagedOrderReadbackSummary,
  now: Date,
  actor: number,
): void {
  if (
    readback.status !== "staged_readback_verified" ||
    !readback.stageBundleSha256 ||
    !readback.overlaySha256
  ) {
    reject("router_staged_bundle_unverified");
  }
  db.transaction(() => {
    const entry = requireEntry(db, accountId);
    const device = entry.state.device;
    if (
      !device ||
      !device.claimedAt ||
      !device.preflightReportedAt ||
      !device.pairedKeysVerifiedAt ||
      device.credentialRenewal !== undefined ||
      device.id !== readback.deviceId ||
      entry.state.deliveryId !== readback.deliveryId ||
      entry.state.generation !== readback.generation ||
      entry.state.configurationVersion !== readback.configurationVersion
    ) {
      reject("router_delivery_stale");
    }
    const existing = device.stagedDelivery;
    if (existing && existing.stageBundleSha256 === readback.stageBundleSha256) {
      if (existing.status === "failed_reverted" || existing.status === "apply_failed") {
        reject("router_staged_retry_requires_fresh_bundle_digest");
      }
      return;
    }
    if (existing) {
      const supp = existing.standardSupplement;
      const hadFailure =
        existing.status === "failed_reverted" ||
        existing.status === "apply_failed" ||
        supp?.status === "failed_reverted" ||
        supp?.status === "apply_failed";
      if (hadFailure) {
        const coreRolledBack = existing.status === "failed_reverted" && existing.rolledBack === true;
        const suppRolledBack =
          supp === undefined ||
          (supp.status === "failed_reverted" &&
            supp.rolledBack === true &&
            supp.protectedPathsUntouched === true &&
            supp.tailscaleAndNftUntouched === true);
        if (!coreRolledBack || !suppRolledBack) {
          reject("router_staged_retry_requires_verified_rollback");
        }
      }
    }
    const nowIso = now.toISOString();
    save(
      db,
      entry,
      {
        ...entry.state,
        device: {
          ...device,
          stagedDelivery: {
            status: "queued",
            stageBundleSha256: readback.stageBundleSha256!,
            masterSha256: readback.masterSha256,
            overlaySha256: readback.overlaySha256!,
            queuedAt: nowIso,
            ...(existing && (existing.status === "applied_local_verified" || existing.status === "failed_reverted")
              ? { previousStageBundleSha256: existing.stageBundleSha256 }
              : {}),
          },
        },
      },
      nowIso,
      actor,
    );
  }).immediate();
}

/**
 * Paired device fetches ONLY its exact current queued staged 7-file bundle with a fresh
 * single-use deliveryNonce bound to this device/generation/version/bundle.
 */
export function fetchRouterStagedDeliveryBundle(
  db: DatabaseConnection,
  provider: TrustedXr30RuntimeMasterProvider,
  deliveryId: string,
  credential: string,
  now: Date,
) {
  return db.transaction(() => {
    const entry = deviceEntry(db, deliveryId, credential, now.getTime());
    const { device, accountId, generation, configurationVersion } = entry.state;
    if (device?.credentialRenewal !== undefined) {
      reject("router_device_renewal_pop_required", 403);
    }
    if (!device || !device.claimedAt || !device.preflightReportedAt || !device.pairedKeysVerifiedAt) {
      reject("router_clone_device_trust_unproven");
    }
    requirePlan(db, entry, now.getTime());
    const staged = device.stagedDelivery;
    if (!staged || !hex.test(staged.stageBundleSha256)) {
      reject("router_staged_delivery_not_queued");
    }
    const verified = readXr30StagedBundleFilesForDelivery(provider, {
      accountId,
      deliveryId,
      deviceId: device.id,
      generation,
      configurationVersion,
      expectedStageBundleSha256: staged.stageBundleSha256,
    });
    const deliveryNonce = randomBytes(32).toString("hex");
    const deliveryNonceSha256 = sha(deliveryNonce);
    const nowIso = now.toISOString();
    const nextStatus = staged.status === "applied_local_verified" ? "applied_local_verified" : "fetched";
    save(
      db,
      entry,
      {
        ...entry.state,
        device: {
          ...device,
          stagedDelivery: {
            ...staged,
            status: nextStatus,
            deliveryNonceSha256,
            fetchedAt: nowIso,
          },
        },
      },
      nowIso,
    );
    return {
      kind: "xr30_staged_delivery_bundle_v1" as const,
      schemaVersion: 1 as const,
      deliveryId,
      deviceId: device.id,
      generation,
      configurationVersion,
      masterSha256: verified.readback.masterSha256,
      overlaySha256: verified.readback.overlaySha256!,
      stageBundleSha256: verified.readback.stageBundleSha256!,
      deliveryNonce,
      expiresAt: device.expiresAt,
      devicePrivateKeysIncluded: false as const,
      independentSixRequiredForActivation: true as const,
      files: verified.files,
    };
  }).immediate();
}

/**
 * Records consumer-verified local apply or rollback readback bound to the current fresh
 * single-use deliveryNonce and exact 7-file digests.
 * NEVER activates the account, NEVER starts 2X billing, and NEVER satisfies 6-route proof.
 */
export function acknowledgeRouterStagedDelivery(
  db: DatabaseConnection,
  provider: TrustedXr30RuntimeMasterProvider,
  deliveryId: string,
  credential: string,
  input: {
    readonly deviceId: string;
    readonly generation: number;
    readonly configurationVersion: string;
    readonly stageBundleSha256: string;
    readonly deliveryNonce: string;
    readonly outcome: "applied_local_verified" | "failed_reverted" | "apply_failed";
    readonly fileDigests: Readonly<Record<string, string>>;
    readonly systemUntouched: boolean;
    readonly rolledBack: boolean;
    readonly evidenceOrigin: "openwrt_host" | "local_isolated_consumer";
    readonly capabilityGap?: string;
    readonly failureCode?: string;
    readonly xrayRuntimeProof?: {
      readonly status: "verified_linux_proc" | "local_non_linux_config_test_only";
      readonly binaryPath: string;
      readonly binarySha256?: string;
      readonly configSha256: string;
      readonly verifiedUdpListeners: readonly string[];
      readonly procInodesVerified: boolean;
      readonly loopbackOnlyValidated: boolean;
      readonly cleanedUp: boolean;
      readonly observedAt: string;
    };
  },
  now: Date,
) {
  return db.transaction(() => {
    const entry = deviceEntry(db, deliveryId, credential, now.getTime());
    const { device, accountId, generation, configurationVersion } = entry.state;
    if (device?.credentialRenewal !== undefined) {
      reject("router_device_renewal_pop_required", 403);
    }
    if (
      !device ||
      !device.claimedAt ||
      !device.preflightReportedAt ||
      !device.pairedKeysVerifiedAt ||
      device.id !== input.deviceId ||
      generation !== input.generation ||
      configurationVersion !== input.configurationVersion
    ) {
      reject("router_device_report_unbound");
    }
    requirePlan(db, entry, now.getTime());
    const staged = device.stagedDelivery;
    if (!staged || staged.stageBundleSha256 !== input.stageBundleSha256) {
      reject("router_device_report_unbound");
    }
    if (!staged.deliveryNonceSha256 || !hex.test(input.deliveryNonce)) {
      reject("router_staged_ack_replay");
    }
    const providedNonceDigest = sha(input.deliveryNonce);
    if (!timingSafeEqual(Buffer.from(providedNonceDigest, "hex"), Buffer.from(staged.deliveryNonceSha256, "hex"))) {
      reject("router_staged_ack_replay");
    }

    const verified = readXr30StagedBundleFilesForDelivery(provider, {
      accountId,
      deliveryId,
      deviceId: device.id,
      generation,
      configurationVersion,
      expectedStageBundleSha256: staged.stageBundleSha256,
    });

    if (input.outcome === "applied_local_verified") {
      if (input.systemUntouched !== true || input.rolledBack !== false) {
        reject("router_staged_ack_invalid", 400);
      }
      const reportedKeys = Object.keys(input.fileDigests);
      if (reportedKeys.length !== XR30_ALLOWED_STAGED_RELATIVE_PATHS.length) {
        reject("router_staged_ack_digest_mismatch");
      }
      for (const expectedFile of verified.files) {
        const reportedDigest = input.fileDigests[expectedFile.relativePath];
        if (typeof reportedDigest !== "string" || reportedDigest !== expectedFile.sha256) {
          reject("router_staged_ack_digest_mismatch");
        }
      }
    } else {
      if (input.outcome === "failed_reverted" && input.rolledBack !== true) {
        reject("router_staged_ack_invalid", 400);
      }
    }

    let validatedXrayProof: NonNullable<NonNullable<RouterDeliveryState["device"]>["stagedDelivery"]>["xrayRuntimeProof"] | undefined;
    if (input.xrayRuntimeProof !== undefined) {
      if (input.outcome !== "applied_local_verified") {
        reject("router_staged_ack_invalid", 400);
      }
      const xp = input.xrayRuntimeProof;
      const liveTunnelFile = verified.files.find((f) => f.relativePath === "xray-live/live-tunnel.json");
      const reviewedXrayArtifact = provider.master.softwareBase.artifacts.find((a) => a.name === "xray");
      const expectedListeners = ["127.0.0.1:51821", "127.0.0.1:51822", "127.0.0.1:51831", "127.0.0.1:51832"];
      if (
        !liveTunnelFile ||
        xp.configSha256 !== liveTunnelFile.sha256 ||
        xp.loopbackOnlyValidated !== true ||
        xp.cleanedUp !== true ||
        !Number.isFinite(Date.parse(xp.observedAt)) ||
        typeof xp.binaryPath !== "string" ||
        !/^\/[a-zA-Z0-9._/-]{1,127}$/.test(xp.binaryPath) ||
        xp.binaryPath.includes("..")
      ) {
        reject("router_staged_xray_proof_invalid", 400);
      }
      if (xp.binarySha256 !== undefined && !hex.test(xp.binarySha256)) {
        reject("router_staged_xray_proof_invalid", 400);
      }
      if (xp.status === "verified_linux_proc") {
        if (
          input.evidenceOrigin !== "openwrt_host" ||
          xp.procInodesVerified !== true ||
          xp.binaryPath !== "/usr/bin/xray" ||
          xp.binarySha256 === undefined ||
          !reviewedXrayArtifact ||
          !Array.isArray(xp.verifiedUdpListeners) ||
          xp.verifiedUdpListeners.length !== expectedListeners.length ||
          expectedListeners.some((ep) => !xp.verifiedUdpListeners.includes(ep))
        ) {
          reject("router_staged_xray_proof_invalid", 400);
        }
        if (xp.binarySha256 !== reviewedXrayArtifact.sha256) {
          reject("router_staged_xray_binary_mismatch", 409);
        }
      } else if (xp.status === "local_non_linux_config_test_only") {
        if (
          input.evidenceOrigin !== "local_isolated_consumer" ||
          xp.procInodesVerified !== false ||
          !Array.isArray(xp.verifiedUdpListeners) ||
          xp.verifiedUdpListeners.some((ep) => !/^127\.0\.0\.1:\d{1,5}$/.test(ep))
        ) {
          reject("router_staged_xray_proof_invalid", 400);
        }
      } else {
        reject("router_staged_xray_proof_invalid", 400);
      }
      validatedXrayProof = {
        status: xp.status,
        binaryPath: xp.binaryPath,
        ...(xp.binarySha256 !== undefined ? { binarySha256: xp.binarySha256 } : {}),
        configSha256: xp.configSha256,
        verifiedUdpListeners: [...xp.verifiedUdpListeners],
        procInodesVerified: xp.procInodesVerified,
        loopbackOnlyValidated: true,
        cleanedUp: true,
        observedAt: xp.observedAt,
      };
    }

    const safeCapabilityGap =
      typeof input.capabilityGap === "string" && /^[a-z0-9._:-]{1,96}$/i.test(input.capabilityGap)
        ? input.capabilityGap
        : undefined;
    const safeFailureCode =
      typeof input.failureCode === "string" && /^[a-z0-9._:-]{1,96}$/i.test(input.failureCode)
        ? input.failureCode
        : undefined;

    const nowIso = now.toISOString();
    const { deliveryNonceSha256: _consumedNonce, ...withoutNonce } = staged;
    save(
      db,
      entry,
      {
        ...entry.state,
        device: {
          ...device,
          stagedDelivery: {
            ...withoutNonce,
            status: input.outcome,
            acknowledgedAt: nowIso,
            appliedFileCount: input.outcome === "applied_local_verified" ? verified.files.length : 0,
            evidenceOrigin: input.evidenceOrigin,
            rolledBack: input.rolledBack,
            ...(safeCapabilityGap !== undefined ? { capabilityGap: safeCapabilityGap } : {}),
            ...(safeFailureCode !== undefined ? { failureCode: safeFailureCode } : {}),
            ...(validatedXrayProof !== undefined ? { xrayRuntimeProof: validatedXrayProof } : {}),
          },
        },
      },
      nowIso,
    );
    return routerDeliverySummary(db, accountId, provider.master.cloneMasterRef, provider)!;
  }).immediate();
}

/**
 * Records an opt-in order-bound standard supplement as queued for the exact paired device,
 * bound strictly to the verified 7-file staged order and orderBindingCommitment.
 * NEVER alters legacy 7-file delivery or activates the account.
 */
export function queueRouterStandardSupplementDelivery(
  db: DatabaseConnection,
  accountId: number,
  staged7Readback: Xr30StagedOrderReadbackSummary,
  supplementOutcome: Xr30StandardSupplementStageOutcome,
  now: Date,
  actor: number,
): void {
  if (
    staged7Readback.status !== "staged_readback_verified" ||
    !staged7Readback.stageBundleSha256 ||
    supplementOutcome.readback.status !== "staged_readback_verified" ||
    !supplementOutcome.readback.supplementBundleSha256 ||
    !hex.test(supplementOutcome.orderBindingCommitment)
  ) {
    reject("router_standard_supplement_unverified");
  }
  db.transaction(() => {
    const entry = requireEntry(db, accountId);
    const device = entry.state.device;
    const staged = device?.stagedDelivery;
    if (
      !device ||
      !staged ||
      !device.claimedAt ||
      !device.preflightReportedAt ||
      !device.pairedKeysVerifiedAt ||
      device.credentialRenewal !== undefined ||
      device.id !== staged7Readback.deviceId ||
      entry.state.deliveryId !== staged7Readback.deliveryId ||
      entry.state.generation !== staged7Readback.generation ||
      entry.state.configurationVersion !== staged7Readback.configurationVersion ||
      staged.stageBundleSha256 !== staged7Readback.stageBundleSha256
    ) {
      reject("router_delivery_stale");
    }
    const existingSupp = staged.standardSupplement;
    if (
      existingSupp &&
      existingSupp.supplementBundleSha256 === supplementOutcome.readback.supplementBundleSha256 &&
      existingSupp.orderBindingCommitment === supplementOutcome.orderBindingCommitment
    ) {
      if (existingSupp.status === "failed_reverted" || existingSupp.status === "apply_failed") {
        reject("router_staged_retry_requires_fresh_bundle_digest");
      }
      return;
    }
    const nowIso = now.toISOString();
    save(
      db,
      entry,
      {
        ...entry.state,
        device: {
          ...device,
          stagedDelivery: {
            ...staged,
            standardSupplement: {
              status: "queued",
              supplementBundleSha256: supplementOutcome.readback.supplementBundleSha256!,
              orderBindingCommitment: supplementOutcome.orderBindingCommitment,
              fileCount: supplementOutcome.readback.fileCount,
              queuedAt: nowIso,
            },
          },
        },
      },
      nowIso,
      actor,
    );
  }).immediate();
}

/**
 * Paired device fetches its exact current order-bound standard supplement over the same
 * authenticated device transport with a fresh single-use deliveryNonce.
 */
export function fetchRouterStandardSupplementBundle(
  db: DatabaseConnection,
  provider: TrustedXr30RuntimeMasterProvider,
  deliveryId: string,
  credential: string,
  now: Date,
) {
  if (!provider.standardProfile?.enabled) reject("router_standard_profile_disabled");
  return db.transaction(() => {
    const entry = deviceEntry(db, deliveryId, credential, now.getTime());
    const { device, accountId, generation, configurationVersion } = entry.state;
    if (device?.credentialRenewal !== undefined) {
      reject("router_device_renewal_pop_required", 403);
    }
    if (!device || !device.claimedAt || !device.preflightReportedAt || !device.pairedKeysVerifiedAt) {
      reject("router_clone_device_trust_unproven");
    }
    requirePlan(db, entry, now.getTime());
    const staged = device.stagedDelivery;
    const supp = staged?.standardSupplement;
    if (!staged || !supp || !hex.test(supp.supplementBundleSha256) || !hex.test(supp.orderBindingCommitment)) {
      reject("router_standard_supplement_not_queued");
    }
    const verified = readXr30StandardSupplementFilesForDelivery(provider, {
      accountId,
      deliveryId,
      deviceId: device.id,
      generation,
      configurationVersion,
      expectedStageBundleSha256: staged.stageBundleSha256,
      expectedSupplementBundleSha256: supp.supplementBundleSha256,
    });
    if (verified.orderBindingCommitment !== supp.orderBindingCommitment) {
      reject("router_standard_supplement_unverified");
    }
    const deliveryNonce = randomBytes(32).toString("hex");
    const supplementNonceSha256 = sha(deliveryNonce);
    const nowIso = now.toISOString();
    const nextStatus =
      supp.status === "applied_pending_local_secrets" || supp.status === "applied_durable_ready_pending_independent_six"
        ? supp.status
        : "fetched";
    save(
      db,
      entry,
      {
        ...entry.state,
        device: {
          ...device,
          stagedDelivery: {
            ...staged,
            standardSupplement: {
              ...supp,
              status: nextStatus,
              supplementNonceSha256,
              fetchedAt: nowIso,
            },
          },
        },
      },
      nowIso,
    );
    return {
      kind: XR30_STANDARD_SUPPLEMENT_BUNDLE_KIND,
      schemaVersion: 1 as const,
      deliveryId,
      deviceId: device.id,
      generation,
      configurationVersion,
      masterSha256: provider.master.masterSha256,
      stageBundleSha256: staged.stageBundleSha256,
      supplementBundleSha256: verified.readback.supplementBundleSha256!,
      orderBindingCommitment: verified.orderBindingCommitment,
      deliveryNonce,
      expiresAt: device.expiresAt,
      stagedOnly: true as const,
      activated: false as const,
      devicePrivateKeysIncluded: false as const,
      independentSixRequiredForActivation: true as const,
      protectedPaths: XR30_PROTECTED_MANAGEMENT_AND_TAILSCALE_PATHS,
      tenantFeatureAuthorizations: {
        wlanEnable: provider.standardProfile?.deviceLayout.tenantLocalFeatureAuthorizations?.wlanEnable === true,
        alert: provider.standardProfile?.deviceLayout.tenantLocalFeatureAuthorizations?.alert === true,
        passwall2GlobalSelection:
          provider.standardProfile?.deviceLayout.tenantLocalFeatureAuthorizations?.passwall2GlobalSelection === true &&
          provider.standardProfile?.deviceLayout.passwall2Options?.originalSharedLanProfile?.enabled === true,
        recorder: provider.standardProfile?.deviceLayout.tenantLocalFeatureAuthorizations?.recorder === true,
      },
      files: verified.files,
    };
  }).immediate();
}

/**
 * Records verified local standard-sample apply/rollback readback bound to the fresh single-use
 * supplement deliveryNonce and exact orderBindingCommitment + per-file SHA256s.
 * NEVER activates the order, NEVER starts 2X billing, and NEVER satisfies independent 6-route proof.
 */
export function acknowledgeRouterStandardSupplementDelivery(
  db: DatabaseConnection,
  provider: TrustedXr30RuntimeMasterProvider,
  deliveryId: string,
  credential: string,
  input: {
    readonly deviceId: string;
    readonly generation: number;
    readonly configurationVersion: string;
    readonly stageBundleSha256: string;
    readonly supplementBundleSha256: string;
    readonly orderBindingCommitment: string;
    readonly deliveryNonce: string;
    readonly outcome:
      | "applied_pending_local_secrets"
      | "applied_durable_ready_pending_independent_six"
      | "failed_reverted"
      | "apply_failed";
    readonly supplementFileDigests: Readonly<Record<string, string>>;
    readonly bootAutonomousWithoutMac: boolean;
    readonly protectedPathsUntouched: boolean;
    readonly tailscaleAndNftUntouched: boolean;
    readonly localSecretsPresence: {
      readonly wgKeysPresent: boolean;
      readonly wlanPskPresent: boolean;
      readonly alertWebhookPresent: boolean;
    };
    readonly pendingLocalSecretFunctions: readonly string[];
    readonly enabledOwnedServices: readonly string[];
    readonly rolledBack: boolean;
    readonly evidenceOrigin: "openwrt_host" | "local_isolated_consumer";
    readonly failureCode?: string;
  },
  now: Date,
) {
  if (!provider.standardProfile?.enabled) reject("router_standard_profile_disabled");
  return db.transaction(() => {
    const entry = deviceEntry(db, deliveryId, credential, now.getTime());
    const { device, accountId, generation, configurationVersion } = entry.state;
    if (device?.credentialRenewal !== undefined) {
      reject("router_device_renewal_pop_required", 403);
    }
    if (
      !device ||
      !device.claimedAt ||
      !device.preflightReportedAt ||
      !device.pairedKeysVerifiedAt ||
      device.id !== input.deviceId ||
      generation !== input.generation ||
      configurationVersion !== input.configurationVersion
    ) {
      reject("router_device_report_unbound");
    }
    requirePlan(db, entry, now.getTime());
    const staged = device.stagedDelivery;
    const supp = staged?.standardSupplement;
    if (
      !staged ||
      !supp ||
      staged.stageBundleSha256 !== input.stageBundleSha256 ||
      supp.supplementBundleSha256 !== input.supplementBundleSha256 ||
      supp.orderBindingCommitment !== input.orderBindingCommitment
    ) {
      reject("router_device_report_unbound");
    }
    if (!supp.supplementNonceSha256 || !hex.test(input.deliveryNonce)) {
      reject("router_staged_ack_replay");
    }
    const providedNonceDigest = sha(input.deliveryNonce);
    if (!timingSafeEqual(Buffer.from(providedNonceDigest, "hex"), Buffer.from(supp.supplementNonceSha256, "hex"))) {
      reject("router_staged_ack_replay");
    }
    if (input.protectedPathsUntouched !== true || input.tailscaleAndNftUntouched !== true) {
      reject("router_standard_protected_path_mutated");
    }

    const verified = readXr30StandardSupplementFilesForDelivery(provider, {
      accountId,
      deliveryId,
      deviceId: device.id,
      generation,
      configurationVersion,
      expectedStageBundleSha256: staged.stageBundleSha256,
      expectedSupplementBundleSha256: supp.supplementBundleSha256,
    });

    const isAppliedOutcome =
      input.outcome === "applied_pending_local_secrets" ||
      input.outcome === "applied_durable_ready_pending_independent_six";
    if (isAppliedOutcome) {
      if (input.rolledBack !== false) reject("router_staged_ack_invalid", 400);
      if (
        input.outcome === "applied_durable_ready_pending_independent_six" &&
        (input.bootAutonomousWithoutMac !== true || input.localSecretsPresence.wgKeysPresent !== true)
      ) {
        reject("router_standard_ack_secrets_unproven", 409);
      }
      if (
        input.pendingLocalSecretFunctions.length === 0 &&
        (input.outcome !== "applied_durable_ready_pending_independent_six" ||
          input.localSecretsPresence.wgKeysPresent !== true ||
          input.localSecretsPresence.wlanPskPresent !== true ||
          input.localSecretsPresence.alertWebhookPresent !== true)
      ) {
        reject("router_standard_ack_secrets_unproven", 409);
      }
      const keys = Object.keys(input.supplementFileDigests);
      if (keys.length !== verified.files.length) reject("router_staged_ack_digest_mismatch");
      for (const f of verified.files) {
        if (input.supplementFileDigests[f.relativePath] !== f.sha256) {
          reject("router_staged_ack_digest_mismatch");
        }
      }
    } else if (input.outcome === "failed_reverted" && input.rolledBack !== true) {
      reject("router_staged_ack_invalid", 400);
    }

    const safeList = (items: readonly string[]) =>
      items.filter((v) => typeof v === "string" && /^[a-z0-9._:-]{1,80}$/i.test(v)).slice(0, 16);
    const safeFailure =
      typeof input.failureCode === "string" && /^[a-z0-9._:-]{1,96}$/i.test(input.failureCode)
        ? input.failureCode
        : undefined;

    const nowIso = now.toISOString();
    const { supplementNonceSha256: _consumed, ...withoutNonce } = supp;
    save(
      db,
      entry,
      {
        ...entry.state,
        device: {
          ...device,
          stagedDelivery: {
            ...staged,
            standardSupplement: {
              ...withoutNonce,
              status: input.outcome,
              acknowledgedAt: nowIso,
              appliedFileCount: isAppliedOutcome ? verified.files.length : 0,
              bootAutonomousWithoutMac: isAppliedOutcome ? input.bootAutonomousWithoutMac : false,
              protectedPathsUntouched: true,
              tailscaleAndNftUntouched: true,
              localSecretsPresence: {
                wgKeysPresent: Boolean(input.localSecretsPresence.wgKeysPresent),
                wlanPskPresent: Boolean(input.localSecretsPresence.wlanPskPresent),
                alertWebhookPresent: Boolean(input.localSecretsPresence.alertWebhookPresent),
              },
              pendingLocalSecretFunctions: safeList(input.pendingLocalSecretFunctions),
              enabledOwnedServices: isAppliedOutcome ? safeList(input.enabledOwnedServices) : [],
              rolledBack: input.rolledBack,
              evidenceOrigin: input.evidenceOrigin,
              ...(safeFailure !== undefined ? { failureCode: safeFailure } : {}),
            },
          },
        },
      },
      nowIso,
    );
    return routerDeliverySummary(db, accountId, provider.master.cloneMasterRef, provider)!;
  }).immediate();
}

/**
 * Independent 6-lane staged-config readback oracle (4 live R1E1/R2E1/R1E2/R2E2 + 2 daily R2E1/R1E1).
 * Queries ONLY the trusted server-side independent receiver (`readIndependent`), NEVER trusts
 * device self-reports, enforces exact scope/nonces/egress IPs/time window/anti-replay, and
 * NEVER promotes, activates, or starts 2X billing.
 */
export async function verifyRouterStagedSixLaneReadback(
  db: DatabaseConnection,
  provider: TrustedXr30RuntimeMasterProvider,
  readIndependent: ReadLocalIndependentTrialChecks | undefined,
  target:
    | { readonly mode: "admin"; readonly accountId: number; readonly actor: number }
    | { readonly mode: "device"; readonly deliveryId: string; readonly credential: string; readonly deviceId: string; readonly generation: number },
  input: {
    readonly configurationVersion: string;
    readonly stageBundleSha256?: string;
    readonly requestId: string;
  },
  clock: () => Date = () => new Date(),
) {
  if (!readIndependent) {
    reject("router_independent_receiver_unavailable", 409);
  }
  if (!id.test(input.requestId)) {
    reject("invalid_request", 400);
  }

  const now0 = clock();
  const initial = db.transaction(() => {
    const entry =
      target.mode === "device"
        ? deviceEntry(db, target.deliveryId, target.credential, now0.getTime())
        : requireEntry(db, target.accountId);
    const { state } = entry;
    const device = state.device;
    if (
      !device ||
      !device.claimedAt ||
      !device.preflightReportedAt ||
      !device.pairedKeysVerifiedAt ||
      device.credentialRenewal !== undefined ||
      !device.bundleSha256 ||
      !device.challengeSha256 ||
      !device.laneChallengeDigests ||
      state.configurationVersion !== input.configurationVersion
    ) {
      reject("router_delivery_stale", 409);
    }
    if (target.mode === "device" && (device.id !== target.deviceId || state.generation !== target.generation)) {
      reject("router_device_report_unbound", 409);
    }
    const staged = device.stagedDelivery;
    if (!staged || staged.status !== "applied_local_verified" || !Number.isFinite(time(staged.acknowledgedAt))) {
      reject("router_staged_apply_required", 409);
    }
    if (input.stageBundleSha256 !== undefined && staged.stageBundleSha256 !== input.stageBundleSha256) {
      reject("router_staged_bundle_mismatch", 409);
    }
    const plan = requirePlan(db, entry, now0.getTime());
    const bound = scope(entry, plan);
    const readback = readXr30StagedOrderReadback(provider, {
      accountId: state.accountId,
      deliveryId: state.deliveryId,
      deviceId: device.id,
      generation: state.generation,
      configurationVersion: state.configurationVersion,
    });
    if (!readback || readback.status !== "staged_readback_verified" || readback.stageBundleSha256 !== staged.stageBundleSha256) {
      reject("router_staged_bundle_unverified", 409);
    }
    return {
      revision: entry.revision,
      accountId: state.accountId,
      bound,
      staged,
      existingSix: staged.sixLaneReadback,
    };
  }).immediate();

  // Safe idempotent replay ONLY for the exact same already-verified (stageBundleSha256, requestId).
  if (
    initial.existingSix &&
    initial.existingSix.status === "verified_6_of_6" &&
    initial.existingSix.stageBundleSha256 === initial.staged.stageBundleSha256 &&
    initial.existingSix.requestId === input.requestId
  ) {
    return routerDeliverySummary(db, initial.accountId, provider.master.cloneMasterRef, provider)!;
  }

  let observed: Awaited<ReturnType<ReadLocalIndependentTrialChecks>> = null;
  try {
    observed = await awaitRouterRuntime(readIndependent(initial.bound));
  } catch {
    observed = null;
  }

  const now = clock();
  const nowMs = now.getTime();
  const nowIso = now.toISOString();
  const ackMs = time(initial.staged.acknowledgedAt);
  if (!Number.isFinite(ackMs)) {
    reject("router_staged_apply_required", 409);
  }
  const notBeforeMs = Math.max(
    time(initial.staged.queuedAt) || 0,
    time(initial.staged.fetchedAt) || 0,
    ackMs,
  );
  const claimed = initial.bound.claimedEvidence;

  const expectedPathLabels = initial.bound.legs.map((leg) => `${leg.purpose}:${leg.path}`);
  const failAndRecord = (failureCode: string, verifiedPaths: readonly string[], missingPaths: readonly string[]): never => {
    db.transaction(() => {
      const current = readRouterDelivery(db, initial.accountId);
      if (!current || current.revision !== initial.revision || !current.state.device?.stagedDelivery) return;
      save(
        db,
        current,
        {
          ...current.state,
          device: {
            ...current.state.device,
            stagedDelivery: {
              ...current.state.device.stagedDelivery,
              sixLaneReadback: {
                status: "incomplete",
                verifiedCount: verifiedPaths.length,
                requiredCount: 6,
                verifiedPaths: [...verifiedPaths],
                missingPaths: [...missingPaths],
                requestId: input.requestId,
                stageBundleSha256: initial.staged.stageBundleSha256,
                witnessSource: "independent_receiver",
                verifiedAt: nowIso,
                failureCode,
              },
            },
          },
        },
        nowIso,
        target.mode === "admin" ? target.actor : undefined,
      );
    }).immediate();
    reject(failureCode, 409);
  };

  if (
    !claimed ||
    !observed ||
    observed.receiverHealthy !== true ||
    (observed.witnessSource !== undefined && observed.witnessSource !== "independent_receiver") ||
    observed.generation !== initial.bound.generation ||
    observed.deliveryId !== initial.bound.deliveryId ||
    observed.configurationVersion !== initial.bound.configurationVersion ||
    observed.deviceId !== initial.bound.deviceId ||
    observed.bundleSha256 !== claimed.bundleSha256 ||
    observed.challengeSha256 !== claimed.challengeSha256
  ) {
    return failAndRecord("router_staged_six_lane_unproven", [], expectedPathLabels);
  }

  const verifiedPaths: string[] = [];
  const missingPaths: string[] = [];

  for (const leg of initial.bound.legs) {
    const label = `${leg.purpose}:${leg.path}`;
    const expectedNonceSha = claimed.laneChallengeDigests.find((d) => d.bindingId === leg.bindingId)?.sha256;
    const exitRow = db
      .prepare("SELECT egress_ip FROM residential_exits WHERE id = ? LIMIT 1")
      .all(leg.exitId)[0] as { readonly egress_ip: string | null } | undefined;
    const prescribedEgress = typeof exitRow?.egress_ip === "string" ? canonicalRouterIp(exitRow.egress_ip) : null;

    if (!expectedNonceSha || !hex.test(expectedNonceSha) || prescribedEgress === null) {
      missingPaths.push(label);
      continue;
    }

    const matches = observed.checks.filter((check) => {
      if (check.kind !== "received") return false;
      if (check.requestId !== input.requestId) return false;
      if (check.receiverHealthy === false) return false;
      if (check.witnessSource !== undefined && check.witnessSource !== "independent_receiver") return false;
      const obsEgress = typeof check.observedEgressIp === "string" ? canonicalRouterIp(check.observedEgressIp) : null;
      if (obsEgress !== prescribedEgress) return false;
      const attMs = Date.parse(check.attemptedAt);
      const obsMs = Date.parse(check.observedAt);
      if (!Number.isFinite(attMs) || !Number.isFinite(obsMs)) return false;
      if (attMs < notBeforeMs || obsMs < attMs || obsMs > nowMs) return false;
      return (
        check.bindingId === leg.bindingId &&
        check.clientUuid === leg.clientUuid &&
        check.relayId === leg.relayId &&
        check.exitId === leg.exitId &&
        check.purpose === leg.purpose &&
        check.path === leg.path &&
        check.nonceSha256 === expectedNonceSha
      );
    });

    if (matches.length === 1) {
      verifiedPaths.push(label);
    } else {
      missingPaths.push(label);
    }
  }

  if (verifiedPaths.length !== initial.bound.legs.length || missingPaths.length !== 0) {
    return failAndRecord("router_staged_six_lane_incomplete", verifiedPaths, missingPaths);
  }

  // Record verified_6_of_6 readback ONLY — NEVER promotes phase, NEVER sets activatedAt or 2X billing!
  return db.transaction(() => {
    const current = readRouterDelivery(db, initial.accountId);
    if (!current || current.revision !== initial.revision || !current.state.device?.stagedDelivery) {
      reject("router_delivery_changed", 409);
    }
    requirePlan(db, current, nowMs);
    save(
      db,
      current,
      {
        ...current.state,
        device: {
          ...current.state.device,
          stagedDelivery: {
            ...current.state.device.stagedDelivery,
            sixLaneReadback: {
              status: "verified_6_of_6",
              verifiedCount: 6,
              requiredCount: 6,
              verifiedPaths,
              missingPaths: [],
              requestId: input.requestId,
              stageBundleSha256: initial.staged.stageBundleSha256,
              witnessSource: "independent_receiver",
              verifiedAt: nowIso,
            },
          },
        },
      },
      nowIso,
      target.mode === "admin" ? target.actor : undefined,
    );
    return routerDeliverySummary(db, initial.accountId, provider.master.cloneMasterRef, provider)!;
  }).immediate();
}

const sourcePhase: Record<RouterDeliveryCommand,RouterDeliveryPhase> = {
  trial_start:"claimed",trial_close:"testing",activate:"awaiting_signoff",stop:"active",resume:"stopped",
};
const pendingPhase: Record<RouterDeliveryCommand,RouterDeliveryPhase> = {
  trial_start:"trial_starting",trial_close:"trial_closing",activate:"activating",stop:"stopping",resume:"resuming",
};
const terminalPhase: Record<RouterDeliveryCommand,RouterDeliveryPhase> = {
  trial_start:"testing",trial_close:"awaiting_signoff",activate:"active",stop:"stopped",resume:"active",
};

function readEvidence(observed: RouterOnboardingEvidence | null, expected: RouterOnboardingScope, now: number,
  operation?: RouterDeliveryOperation): RouterOnboardingEvidence | null {
  if (!observed || observed.noSharedRestart !== true || observed.generation !== expected.generation ||
    observed.deliveryId !== expected.deliveryId || observed.configurationVersion !== expected.configurationVersion ||
    observed.deviceId !== expected.deviceId || observed.requestId !== (operation?.requestId ?? null) ||
    time(observed.observedAt) > now || !(time(observed.observedAt) > now-30_000) ||
    (operation && time(observed.observedAt) < time(operation.initiatedAt)) ||
    observed.legs.length !== expected.legs.length) return null;
  if (operation && observed.terminal && !(time(observed.completedAt) >= time(operation.initiatedAt) &&
    time(observed.completedAt) <= time(observed.observedAt))) return null;
  if (operation && observed.terminal && (operation.command === "trial_start" || operation.command === "activate" ||
    operation.command === "resume") && !(time(observed.completedAt) < time(operation.deadlineAt))) return null;
  for (const leg of expected.legs) {
    const rows = observed.legs.filter((candidate) => candidate.bindingId === leg.bindingId);
    if (rows.length !== 1 || rows[0]!.clientUuid !== leg.clientUuid ||
      rows[0]!.relayId !== leg.relayId || rows[0]!.exitId !== leg.exitId ||
      ![rows[0]!.rawUp,rows[0]!.rawDown].every((v) => Number.isSafeInteger(v) && v >= 0)) return null;
  }
  return observed;
}

function counters(evidence: RouterOnboardingEvidence): RouterDeliveryCounter[] {
  return evidence.legs.map(({bindingId,rawUp,rawDown}) => ({bindingId,rawUp,rawDown}));
}

function sameCounters(a: readonly RouterDeliveryCounter[], b: readonly RouterDeliveryCounter[]): boolean {
  return a.length === b.length && a.every((x) => b.some((y) => x.bindingId === y.bindingId && x.rawUp === y.rawUp && x.rawDown === y.rawDown));
}

function trialBytes(a: readonly RouterDeliveryCounter[], b: readonly RouterDeliveryCounter[]): number | null {
  let bytes = 0;
  for (const x of a) {
    const ready = b.find((row) => row.bindingId === x.bindingId);
    if (!ready || ready.rawUp < x.rawUp || ready.rawDown < x.rawDown) return null;
    bytes += ready.rawUp-x.rawUp+ready.rawDown-x.rawDown;
  }
  return Number.isSafeInteger(bytes) ? bytes : null;
}

function eligible(db: DatabaseConnection, state: RouterDeliveryState, command: RouterDeliveryCommand, now: number,
  directWithoutReceiver = false) {
  if (command !== "activate" && command !== "resume") return;
  const account = readTrafficAccountEffectiveState(db,state.accountId);
  const p = db.prepare(`SELECT monthly_quota_bytes,extra_quota_bytes,cycle_used_2x_bytes FROM traffic_accounts WHERE id=?`)
    .all(state.accountId)[0] as {monthly_quota_bytes:number;extra_quota_bytes:number;cycle_used_2x_bytes:number} | undefined;
  const deviceReady = Boolean(
    state.device?.verifiedAt ||
      (directWithoutReceiver &&
        state.device?.pairedKeysVerifiedAt &&
        state.device?.stagedDelivery?.status === "applied_local_verified" &&
        (!state.device.stagedDelivery.standardSupplement ||
          (state.device.stagedDelivery.standardSupplement.status === "applied_durable_ready_pending_independent_six" &&
            state.device.stagedDelivery.standardSupplement.pendingLocalSecretFunctions?.length === 0))),
  );
  if (!account || !p || (account.effectiveEndsAt !== null && !(now < time(account.effectiveEndsAt))) ||
      (p.monthly_quota_bytes+p.extra_quota_bytes > 0 && p.cycle_used_2x_bytes >= p.monthly_quota_bytes+p.extra_quota_bytes) ||
      !deviceReady) reject("router_delivery_not_eligible");
}

function requireScopedQuiet(db: DatabaseConnection, target: RouterOnboardingScope,
  evidence: RouterOnboardingEvidence, now: number, directWithoutReceiver = false): void {
  const policy = db.prepare("SELECT poll_interval_sec FROM traffic_control_settings WHERE id=1")
    .all()[0] as {poll_interval_sec:number} | undefined;
  const current = db.prepare(`SELECT b.current_up_kbps,b.last_polled_at,b.client_uuid,
    a.is_live_protected,a.last_live_activity_at FROM traffic_account_bindings b JOIN traffic_accounts a ON a.id=b.account_id
    WHERE b.id=? AND b.account_id=?`);
  if (directWithoutReceiver) {
    const busy = target.legs.some((leg) => {
      const legState = current.all(leg.bindingId, target.accountId)[0] as {
        current_up_kbps: number;
        client_uuid: string;
        is_live_protected: number;
        last_live_activity_at: string | null;
      } | undefined;
      if (!legState || legState.client_uuid !== leg.clientUuid) return true;
      if (!(legState.current_up_kbps < OFFAIR_SILENCE_MAX_UP_KBPS)) return true;
      if (
        legState.is_live_protected === 1 &&
        legState.last_live_activity_at !== null &&
        !(now - time(legState.last_live_activity_at) >= OFFAIR_GRACE_MS)
      ) {
        return true;
      }
      return false;
    });
    if (busy) reject("router_delivery_offair_unproven");
    return;
  }
  if (!policy || !(Number(evidence.verifiedQuietMs) >= OFFAIR_GRACE_MS) || target.legs.some((leg) => {
    const legState = current.all(leg.bindingId,target.accountId)[0] as {
      current_up_kbps:number;last_polled_at:string | null;client_uuid:string;
      is_live_protected:number;last_live_activity_at:string | null;
    } | undefined;
    const sampledAt = legState?.last_polled_at ? time(legState.last_polled_at) : NaN;
    return !legState || legState.client_uuid !== leg.clientUuid ||
      !(now >= sampledAt && now-sampledAt <= policy.poll_interval_sec*2_000) ||
      !(legState.current_up_kbps < OFFAIR_SILENCE_MAX_UP_KBPS) ||
      (legState.is_live_protected === 1 && legState.last_live_activity_at !== null &&
        !(now-time(legState.last_live_activity_at) >= OFFAIR_GRACE_MS)) ||
      getNodeRoutingEvidence(db,leg.relayId,now) !== "ready";
  })) reject("router_delivery_offair_unproven");
}

function routerPeerPairing(target: RouterOnboardingScope): RouterPeerPairing {
  const {generation,deviceId,deliveryId,configurationVersion,claimedEvidence} = target;
  if (!claimedEvidence) reject("router_peer_pairing_unavailable");
  return {generation,deviceId,deliveryId,configurationVersion,bundleSha256:claimedEvidence.bundleSha256,
    challengeSha256:claimedEvidence.challengeSha256};
}

function isPairing(proof: RouterPeerPairing, expected: RouterPeerPairing): boolean {
  return proof.generation === expected.generation && proof.deviceId === expected.deviceId &&
    proof.deliveryId === expected.deliveryId && proof.configurationVersion === expected.configurationVersion &&
    proof.bundleSha256 === expected.bundleSha256 && proof.challengeSha256 === expected.challengeSha256;
}

async function trustedRouterPeerKeys(db: DatabaseConnection, target: RouterOnboardingScope,
  runtime: RouterSlotRuntime | undefined): Promise<RouterPeerPairingProof | undefined> {
  const lease = byRouterAccount(db,target.accountId);
  if (!lease || !routerBindingPlan(lease).deferredDevicePeers) return undefined;
  const pairing = routerPeerPairing(target);
  const attached = routerBindingPlan(lease).pairedPeers;
  if (attached && !isPairing(attached,pairing)) reject("router_peer_binding_pending");
  if (!runtime?.readPairedDeviceKeys || !runtime.writePairedPeer || !runtime.readPairedPeer) {
    reject("router_peer_pairing_unavailable");
  }
  let observed: RouterPeerPairingProof | null;
  try {
    observed = await awaitRouterRuntime(runtime.readPairedDeviceKeys(pairing));
  } catch {
    return reject("router_peer_pairing_unavailable");
  }
  const roles = ["e1_business","e1_probe","e2_business"] as const;
  if (!observed || !isPairing(observed,pairing) || !observed.keys || Object.keys(observed.keys).length !== roles.length) {
    reject("router_peer_pairing_unproven");
  }
  const keys = roles.map((role) => observed.keys[role]);
  if (keys.some((key) => typeof key !== "string" || !/^[A-Za-z0-9+/]{43}=$/.test(key) ||
      Buffer.from(key,"base64").toString("base64") !== key || Buffer.from(key,"base64").equals(Buffer.alloc(32))) ||
      new Set(keys).size !== roles.length) reject("router_peer_pairing_unproven");
  return observed;
}

async function installPairedRouterPeers(db: DatabaseConnection, entry: Entry, target: RouterOnboardingScope,
  clock: () => Date, runtime: RouterSlotRuntime | undefined, verified?: RouterPeerPairingProof): Promise<void> {
  const current = byRouterAccount(db,target.accountId);
  if (!current || !routerBindingPlan(current).deferredDevicePeers) return;
  const pairing = routerPeerPairing(target);
  if (!runtime?.writePairedPeer || !runtime.readPairedPeer) reject("router_peer_pairing_unavailable");
  const plan = routerBindingPlan(current);
  const previous = plan.pairedPeers;
  const now = () => clock().toISOString();
  if (previous) {
    const applied = appliedRouterOperations(db,current.generation);
    if (!isPairing(previous,pairing) || previous.peers.length !== 3 ||
        unresolvedRouterOperations(db,current.generation) ||
        !previous.peers.every((peer) => applied.has(`add_peer:${peer.role}`))) {
      reject("router_peer_binding_pending");
    }
    try {
      for (const peer of previous.peers) {
        if (!isDeepStrictEqual(await awaitRouterRuntime(runtime.readPairedPeer(pairing.generation,peer)),peer)) {
          throw new Error("router_peer_readback_unproven");
        }
      }
      return;
    } catch {
      db.prepare("UPDATE router_slot_leases SET state='frozen',updated_at=? WHERE generation=? AND state='ready'")
        .run(now(),pairing.generation);
      reject("router_peer_readback_unproven");
    }
  }
  const proof = verified ?? await trustedRouterPeerKeys(db,target,runtime);
  if (!proof || !isPairing(proof,pairing)) reject("router_peer_pairing_unproven");
  const peers: RouterPairedPeer[] = plan.peers.map((peer) => ({...peer,devicePublicKey:proof.keys[peer.role]}));
  if (peers.length !== 3 || new Set(peers.map((peer) => peer.role)).size !== 3) reject("router_peer_pairing_unproven");
  db.transaction(() => {
    const checked = byRouterAccount(db,target.accountId);
    if (!checked || checked.generation !== pairing.generation || checked.state !== "ready" ||
        checked.binding_plan_json !== current.binding_plan_json || unresolvedRouterOperations(db,checked.generation) ||
        readRouterDelivery(db,target.accountId)?.revision !== entry.revision) reject("router_delivery_changed");
    db.prepare("UPDATE router_slot_leases SET binding_plan_json=?,updated_at=? WHERE generation=? AND state='ready'")
      .run(JSON.stringify({...plan,pairedPeers:{...pairing,peers}}),now(),pairing.generation);
  }).immediate();

  try {
    for (const peer of peers) {
      if (await awaitRouterRuntime(runtime.readPairedPeer(pairing.generation,peer)) !== null) {
        throw new Error("router_peer_slot_occupied");
      }
    }
    for (const peer of peers) {
      if (!(clock().getTime() < time(entry.state.operation?.deadlineAt)) ||
          !(clock().getTime() < time(entry.state.device?.expiresAt)) ||
          readRouterDelivery(db,target.accountId)?.revision !== entry.revision) {
        throw new Error("router_delivery_changed");
      }
      await performRouterMutation(db,pairing.generation,"ready",`add_peer:${peer.role}`,now,
        (fence) => runtime.writePairedPeer!(fence,peer,"add"));
      if (!isDeepStrictEqual(await awaitRouterRuntime(runtime.readPairedPeer(pairing.generation,peer)),peer)) {
        throw new Error("router_peer_readback_unproven");
      }
    }
  } catch {
    db.prepare("UPDATE router_slot_leases SET state='frozen',updated_at=? WHERE generation=? AND state='ready'")
      .run(now(),pairing.generation);
    reject("router_peer_readback_unproven");
  }
}

export async function runRouterDeliveryCommand(db: DatabaseConnection, runtime: RouterOnboardingRuntime,
  accountId: number, command: RouterDeliveryCommand, requestId: string, clock: () => Date, actor: number,
  peerRuntime?: RouterSlotRuntime, meterAuth?: RouterMeterAuth) {
  if (!id.test(requestId) || !Object.hasOwn(sourcePhase,command)) reject("invalid_router_delivery_request",400);
  if (runtime.localTrialOnly && (command === "activate" || command === "resume")) {
    reject("router_formal_execution_authority_unavailable");
  }
  let entry = requireEntry(db,accountId);
  if (entry.state.device?.credentialRenewal !== undefined) {
    reject("router_device_renewal_pop_required", 409);
  }
  let plan = requirePlan(db,entry,clock().getTime());
  let bound = scope(entry,plan);
  const previous = entry.state.operation;
  let peerKeys: RouterPeerPairingProof | undefined;
  let managedBaseline: ManagedMeterObservation | undefined;
  const managed = usesRouterManagedMeter(db,accountId);
  const directWithoutReceiver = runtime.directActivationWithoutReceiver === true;
  const directActivateFromClaimed =
    directWithoutReceiver && command === "activate" && entry.state.phase === "claimed";
  const sameRequest = previous?.requestId === requestId;
  const localSafetyPause = runtime.localBoundedTrial && command === "trial_close";
  if (sameRequest && previous.command !== command) reject("router_delivery_request_reused");
  if (sameRequest && entry.state.phase === terminalPhase[command]) return routerDeliverySummary(db,accountId)!;

  if (!sameRequest) {
    if (entry.state.phase !== sourcePhase[command] &&
        !directActivateFromClaimed &&
        !(runtime.localBoundedTrial && command === "trial_close" && entry.state.phase === "trial_starting")) {
      reject("router_delivery_transition_invalid");
    }
    if (command === "trial_start" && entry.state.device?.isolatedVerifiedAt) {
      reject("router_delivery_new_trial_required");
    }
    if (command === "trial_start" || directActivateFromClaimed) {
      peerKeys = await trustedRouterPeerKeys(db,bound,peerRuntime);
    }
    const before = localSafetyPause ? null :
      readEvidence(await awaitRouterRuntime(runtime.inspect(bound)),bound,clock().getTime());
    if (!localSafetyPause && !before?.terminal) reject("router_delivery_runtime_unproven");
    const needsClosed = command === "trial_start" || command === "activate" || command === "resume";
    const localTrialStart = runtime.localBoundedTrial && command === "trial_start";
    // Entering a bounded local trial from a verified prepared executor does
    // not require independent receipts that can only arrive during it.
    if (needsClosed && before!.legs.some((leg) => leg.mode !== "closed" || !leg.drained ||
        (!localTrialStart && !leg.independentTrafficBlocked))) {
      reject("router_delivery_runtime_unproven");
    }
    if (command === "stop") requireScopedQuiet(db,bound,before!,clock().getTime(),directWithoutReceiver);
    if (command === "activate" && !directWithoutReceiver && (!entry.state.device?.verifiedAt ||
      !entry.state.trial?.finalCounters || !sameCounters(counters(before!),entry.state.trial.finalCounters))) {
      reject("router_delivery_baseline_unproven");
    }

    if (command === "activate" && managed) {
      try {
        managedBaseline = await observeRouterMeter(db,accountId,bound.generation,peerRuntime,meterAuth,clock);
        if (managedBaseline.legs.some((sample) => sample.phase !== "prepared")) {
          reject("router_managed_meter_unproven");
        }
      } catch {reject("router_managed_meter_unproven");}
    }
    entry = db.transaction(() => {
      const now = clock();
      if (readRouterDelivery(db,accountId)?.revision !== entry.revision) reject("router_delivery_changed");
      plan = requirePlan(db,entry,now.getTime());
      eligible(db,entry.state,command,now.getTime(),directWithoutReceiver);
      if (db.prepare(`SELECT 1 FROM traffic_control_events WHERE account_id=? AND event_type=?
        AND json_extract(details_json,'$.operation.requestId')=? LIMIT 1`).all(accountId,ROUTER_DELIVERY_EVENT,requestId).length) {
        reject("router_delivery_request_reused");
      }
      const deadlineAt = new Date(now.getTime()+(command === "trial_start" ? TRIAL_MS : OPERATION_MS)).toISOString();
      if (command === "trial_start" && !(time(deadlineAt) <= time(entry.state.device?.expiresAt))) {
        reject("router_device_claim_expired");
      }
      const operation = {requestId,command,initiatedAt:now.toISOString(),deadlineAt,
        baselines:command === "activate" ? (managedBaseline?.legs.map(({bindingId,rawUp,rawDown}) => ({bindingId,rawUp,rawDown}))
          ?? entry.state.trial?.finalCounters ?? counters(before!)) : localSafetyPause ? entry.state.trial!.baselines : counters(before!),
        ...(managedBaseline ? {managedBaseline} : {})};
      const trial = command === "trial_start"
        ? {requestId,startedAt:now.toISOString(),deadlineAt,baselines:operation.baselines} : entry.state.trial;
      return save(db,entry,{...entry.state,phase:pendingPhase[command],operation,trial},now.toISOString(),actor);
    }).immediate();
    bound = scope(entry,plan);
  }
  const operation = entry.state.operation!;
  if (entry.state.phase !== pendingPhase[command]) reject("router_delivery_transition_invalid");

  let evidence: RouterOnboardingEvidence | null=null;
  if (sameRequest) {
    try {
      evidence = readEvidence(await awaitRouterRuntime(runtime.inspect(bound,operation)),bound,clock().getTime(),operation);
    } catch (error) {
      if (!localSafetyPause) throw error;
    }
  }
  if (!evidence?.terminal) {
    if (command === "trial_start" && !(clock().getTime() < time(operation.deadlineAt))) {
      const lease = byRouterAccount(db,accountId);
      if (lease?.state === "ready") {
        const attached = routerBindingPlan(lease).pairedPeers;
        const applied = appliedRouterOperations(db,lease.generation);
        if (attached && (unresolvedRouterOperations(db,lease.generation) ||
            attached.peers.some((peer) => !applied.has(`add_peer:${peer.role}`)))) {
          db.prepare("UPDATE router_slot_leases SET state='frozen',updated_at=? WHERE generation=? AND state='ready'")
            .run(clock().toISOString(),lease.generation);
          reject("router_peer_binding_pending");
        }
      }
    }
    if (!localSafetyPause &&
        (!(clock().getTime() < time(operation.deadlineAt)) || (sameRequest && evidence?.safeToContinue !== true))) {
      return routerDeliverySummary(db,accountId)!;
    }
    eligible(db,entry.state,command,clock().getTime(),directWithoutReceiver);
    if (readRouterDelivery(db,accountId)?.revision !== entry.revision) reject("router_delivery_changed");
    requirePlan(db,entry,clock().getTime());
    if (command === "stop") {
      const quiet = sameRequest ? evidence : readEvidence(await awaitRouterRuntime(runtime.inspect(bound)),bound,clock().getTime());
      if (!quiet) reject("router_delivery_offair_unproven");
      requireScopedQuiet(db,bound,quiet,clock().getTime(),directWithoutReceiver);
    }
    if (command === "trial_start" || (command === "activate" && directWithoutReceiver)) {
      await installPairedRouterPeers(db,entry,bound,clock,peerRuntime,peerKeys);
      if (!(clock().getTime() < time(operation.deadlineAt))) return routerDeliverySummary(db,accountId)!;
    }
    try {
      const applyTimeoutMs = command === "activate" || command === "resume" ? 45_000 : 15_000;
      await awaitRouterRuntime(runtime.apply(bound,operation,{trialBytes:TRIAL_BYTES,trialDeadline:entry.state.trial?.deadlineAt}), applyTimeoutMs);
      evidence = readEvidence(await awaitRouterRuntime(runtime.inspect(bound,operation)),bound,clock().getTime(),operation);
    } catch {
      return routerDeliverySummary(db,accountId)!;
    }
  }
  if (!evidence?.terminal) return routerDeliverySummary(db,accountId)!;

  if (command === "trial_start" || (command === "activate" && directWithoutReceiver)) {
    const lease = byRouterAccount(db,accountId);
    if (lease && routerBindingPlan(lease).deferredDevicePeers) {
      const paired = routerBindingPlan(lease).pairedPeers;
      const applied = appliedRouterOperations(db,lease.generation);
      if (lease.state !== "ready" || !paired || !isPairing(paired,routerPeerPairing(bound)) ||
          paired.peers.length !== 3 || unresolvedRouterOperations(db,lease.generation) ||
          paired.peers.some((peer) => !applied.has(`add_peer:${peer.role}`))) reject("router_peer_binding_pending");
    }
  }
  const closed = evidence.legs.every((leg) => leg.mode === "closed" && leg.drained && leg.independentTrafficBlocked);
  const opened = evidence.legs.every((leg) => leg.mode === "open" && leg.independentReachability);
  const test = evidence.boundedTrial;
  const testing = evidence.legs.every((leg) => leg.mode === "trial") && test?.enforcedAtExecutor === true &&
    test.controlledTargetsOnly === true &&
    test.deadlineAt === operation.deadlineAt && Number.isSafeInteger(test.combinedRawByteLimit) &&
    test.combinedRawByteLimit > 0 && test.combinedRawByteLimit <= TRIAL_BYTES &&
    clock().getTime() < time(operation.deadlineAt);
  const closedTrialBytes = command === "trial_close" ? trialBytes(entry.state.trial?.baselines ?? [],counters(evidence)) : null;
  const independent = evidence.independentTrial;
  const trial = entry.state.trial;
  const claimed = bound.claimedEvidence;
  const independentlyVerified = independent && trial && independent.requestId === trial.requestId &&
    claimed && independent.bundleSha256 === claimed.bundleSha256 && independent.challengeSha256 === claimed.challengeSha256 &&
    time(independent.verifiedAt) >= time(trial.startedAt) && time(independent.verifiedAt) < time(trial.deadlineAt) &&
    time(independent.verifiedAt) <= clock().getTime() && exactIndependentPaths(bound,independent.legs,time(trial.startedAt),
      Math.min(time(independent.verifiedAt),time(entry.state.device?.verifiedAt)));
  const accepted = command === "trial_start" ? testing : command === "trial_close"
    ? closed && Boolean(entry.state.device?.verifiedAt) && independentlyVerified &&
      closedTrialBytes !== null && closedTrialBytes <= TRIAL_BYTES
    : command === "stop" ? closed : opened;
  if (!accepted) return routerDeliverySummary(db,accountId)!;
  if (command === "activate" && managed) {
    if (!operation.managedBaseline || operation.managedBaseline.legs.some((leg) => leg.phase !== "prepared")) {
      return routerDeliverySummary(db,accountId)!;
    }
    try {
      const live = await observeRouterMeter(db,accountId,bound.generation,peerRuntime,meterAuth,clock);
      if (live.legs.some((leg) => leg.phase !== "open")) return routerDeliverySummary(db,accountId)!;
      assertManagedMeterTransition(operation.managedBaseline,live);
    } catch {return routerDeliverySummary(db,accountId)!;}
  }

  db.transaction(() => {
    const now = clock();
    if (readRouterDelivery(db,accountId)?.revision !== entry.revision) reject("router_delivery_changed");
    requirePlan(db,entry,now.getTime());
    eligible(db,entry.state,command,now.getTime(),directWithoutReceiver);
    let next: RouterDeliveryState = {...entry.state,phase:terminalPhase[command]};
    if (command === "trial_close") {
      next = {...next,trial:{...next.trial!,closedAt:now.toISOString(),finalCounters:counters(evidence),rawBytes:closedTrialBytes!}};
    }
    if (command === "activate") {
      const account = db.prepare("SELECT cycle_days,cycle_used_2x_bytes FROM traffic_accounts WHERE id=?")
        .all(accountId)[0] as {cycle_days:number;cycle_used_2x_bytes:number} | undefined;
      if (!account || account.cycle_used_2x_bytes !== 0 || next.activatedAt) reject("router_delivery_billing_already_started");
      const startedAt = operation.initiatedAt;
      for (const row of operation.baselines) {
        if (db.prepare(`UPDATE traffic_account_bindings SET last_raw_up=?,last_raw_down=?,last_polled_at=?,remote_enabled=1
          WHERE id=? AND account_id=?`).run(row.rawUp,row.rawDown,startedAt,row.bindingId,accountId).changes !== 1) {
          reject("router_delivery_baseline_unproven");
        }
      }
      db.prepare("UPDATE traffic_accounts SET cycle_started_at=?,cycle_reset_at=?,updated_at=? WHERE id=?")
        .run(startedAt,new Date(time(startedAt)+account.cycle_days*DAY_MS).toISOString(),now.toISOString(),accountId);
      if (operation.managedBaseline) initializeRouterMeter(db,accountId,operation.managedBaseline,startedAt);
      next = {...next,activatedAt:startedAt};
    }
    if (command === "stop" || command === "resume") {
      db.prepare("UPDATE traffic_account_bindings SET remote_enabled=? WHERE account_id=?").run(command === "resume" ? 1 : 0,accountId);
    }
    save(db,entry,next,now.toISOString(),actor);
  }).immediate();
  return routerDeliverySummary(db,accountId)!;
}

export async function resetTimedOutRouterTrialToClaimed(
  db: DatabaseConnection,
  runtime: RouterOnboardingRuntime,
  accountId: number,
  clock: () => Date,
  actor: number,
) {
  const entry = requireEntry(db, accountId);
  if (entry.state.activatedAt) reject("router_delivery_already_activated");
  if (entry.state.phase !== "trial_closing" || entry.state.operation?.command !== "trial_close") {
    reject("router_delivery_transition_invalid");
  }
  if (entry.state.device?.verifiedAt) reject("router_delivery_trial_already_verified");
  const trial = entry.state.trial;
  if (!trial || !(clock().getTime() >= time(trial.deadlineAt))) {
    reject("router_delivery_trial_not_expired");
  }
  const account = db
    .prepare("SELECT cycle_used_2x_bytes FROM traffic_accounts WHERE id = ?")
    .all(accountId)[0] as { readonly cycle_used_2x_bytes: number } | undefined;
  if (!account || account.cycle_used_2x_bytes !== 0) {
    reject("router_delivery_billing_already_started");
  }
  const plan = requirePlan(db, entry, clock().getTime());
  const bound = scope(entry, plan);
  const inspected = readEvidence(await awaitRouterRuntime(runtime.inspect(bound)), bound, clock().getTime());
  if (!inspected?.terminal || inspected.legs.some((leg) => leg.mode !== "closed" || !leg.drained)) {
    reject("router_delivery_runtime_unproven");
  }
  return db.transaction(() => {
    const now = clock();
    if (readRouterDelivery(db, accountId)?.revision !== entry.revision) reject("router_delivery_changed");
    const curDev = entry.state.device;
    const minWindowMs = 2 * 60 * 60 * 1000;
    const nextExpiresAt =
      curDev && !(time(curDev.expiresAt) - now.getTime() > minWindowMs)
        ? new Date(now.getTime() + DAY_MS).toISOString()
        : curDev?.expiresAt;
    const nextState: RouterDeliveryState = {
      ...entry.state,
      phase: "claimed",
      operation: undefined,
      trial: undefined,
      ...(curDev && nextExpiresAt ? { device: { ...curDev, expiresAt: nextExpiresAt } } : {}),
    };
    save(db, entry, nextState, now.toISOString(), actor);
    return routerDeliverySummary(db, accountId)!;
  }).immediate();
}
