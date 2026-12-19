import type { DatabaseConnection } from "../db.js";
import type { RouterIndependentPathWitness, RouterOnboardingRuntime, RouterOnboardingScope } from "./router-onboarding.js";
import { prepareRouterDevicePreflightBundle } from "./router-onboarding.js";
import {
  awaitRouterRuntime, byRouterAccount, canonicalRouterIp, routerBindingPlan, routerManagementTarget, RouterSlotError,
  type RouterLeasedClient, type RouterLocalLifecycleCommand, type RouterLeasedRelay,
} from "./router-slot-leases.js";
import { readRouterDelivery, type RouterDeliveryOperation } from "./router-onboarding-state.js";
import type { XuiClient, XuiNodeAuth } from "./xui-client.js";

interface Lane {
  readonly relay: RouterLeasedRelay;
  readonly client: RouterLeasedClient;
  readonly auth: XuiNodeAuth;
  readonly bound: RouterOnboardingScope["legs"][number];
}

const MANAGED_METER_EVENT = "router_managed_meter_internal";
const MANAGED_OFFAIR_SILENCE_MAX_UP_KBPS = 100;

interface StoredMeterCheckpoint {
  readonly generation: number;
  readonly sampledAt: string;
  readonly legs: readonly {
    readonly bindingId: number;
    readonly instance: string;
    readonly rawUp: number;
    readonly rawDown: number;
    readonly phase: "prepared" | "open" | "terminal";
  }[];
}

/**
 * Computes genuine quiet duration strictly from committed same-instance
 * managed-meter checkpoints and current live samples. Never fabricates quiet
 * time across restarts, gaps with nonzero traffic, or missing checkpoints.
 */
function computeManagedQuietMs(
  db: DatabaseConnection,
  scope: RouterOnboardingScope,
  group: readonly Lane[],
  samples: readonly Awaited<ReturnType<NonNullable<import("./router-slot-leases.js").RouterSlotRuntime["runLocalLifecycle"]>>>[],
  nowMs: number,
): number {
  const policy = db
    .prepare("SELECT poll_interval_sec FROM traffic_control_settings WHERE id = 1")
    .all()[0] as { readonly poll_interval_sec: number } | undefined;
  if (!policy || !Number.isSafeInteger(policy.poll_interval_sec) || policy.poll_interval_sec <= 0) {
    return 0;
  }
  const maxRateIntervalMs = policy.poll_interval_sec * 2_000;
  const rows = db
    .prepare(
      `SELECT details_json FROM traffic_control_events
       WHERE account_id = ? AND event_type = ?
       ORDER BY id DESC LIMIT 64`,
    )
    .all(scope.accountId, MANAGED_METER_EVENT) as Array<{ readonly details_json: string }>;
  if (rows.length === 0) return 0;

  let currMs = nowMs;
  let currByBinding = new Map<number, { readonly instance: string; readonly rawUp: number; readonly rawDown: number }>();
  for (const [index, lane] of group.entries()) {
    const s = samples[index]!;
    currByBinding.set(lane.bound.bindingId, {
      instance: s.managedInstance,
      rawUp: s.rawUp,
      rawDown: s.rawDown,
    });
  }

  let quietSinceMs: number | null = null;
  for (const row of rows) {
    let cp: StoredMeterCheckpoint;
    try {
      cp = JSON.parse(row.details_json) as StoredMeterCheckpoint;
    } catch {
      break;
    }
    if (!cp || cp.generation !== scope.generation || !Array.isArray(cp.legs) || cp.legs.length !== group.length) {
      break;
    }
    const prevMs = Date.parse(cp.sampledAt);
    if (!Number.isFinite(prevMs) || prevMs > currMs) {
      break;
    }
    const dtMs = currMs - prevMs;
    const prevByBinding = new Map<number, StoredMeterCheckpoint["legs"][number]>();
    for (const leg of cp.legs) {
      prevByBinding.set(leg.bindingId, leg);
    }
    let stepQuiet = true;
    let isActivationOrigin = false;
    for (const lane of group) {
      const curr = currByBinding.get(lane.bound.bindingId);
      const prev = prevByBinding.get(lane.bound.bindingId);
      if (
        !curr ||
        !prev ||
        prev.instance !== curr.instance ||
        (prev.phase !== "open" && prev.phase !== "prepared") ||
        curr.rawUp < prev.rawUp ||
        curr.rawDown < prev.rawDown
      ) {
        stepQuiet = false;
        break;
      }
      if (prev.phase === "prepared") {
        isActivationOrigin = true;
      }
      const rawUpDelta = curr.rawUp - prev.rawUp;
      if (rawUpDelta > 0) {
        if (dtMs <= 0 || dtMs > maxRateIntervalMs) {
          stepQuiet = false;
          break;
        }
        const upKbps = (rawUpDelta * 8) / dtMs;
        if (!(upKbps < MANAGED_OFFAIR_SILENCE_MAX_UP_KBPS)) {
          stepQuiet = false;
          break;
        }
      }
    }
    if (!stepQuiet) {
      break;
    }
    quietSinceMs = prevMs;
    currMs = prevMs;
    currByBinding = new Map(
      cp.legs.map((leg) => [
        leg.bindingId,
        { instance: leg.instance, rawUp: leg.rawUp, rawDown: leg.rawDown },
      ]),
    );
    if (isActivationOrigin) {
      break;
    }
  }

  return quietSinceMs !== null && nowMs >= quietSinceMs ? nowMs - quietSinceMs : 0;
}

/**
 * Installed only by the existing trusted receiver/attempt recorder. Never
 * derives a receipt from a native handler state or the device's self report.
 */
export interface LocalIndependentTrialChecks {
  readonly generation: number;
  readonly deliveryId: string;
  readonly configurationVersion: string;
  readonly deviceId: string;
  readonly bundleSha256: string;
  readonly challengeSha256: string;
  readonly witnessSource?: "independent_receiver" | "device_self_report" | "native_closed_flag";
  readonly receiverHealthy?: boolean;
  readonly requireEgressProof?: boolean;
  readonly checks: readonly (RouterIndependentPathWitness & {
    readonly kind: "received" | "refused" | "formal_reached";
    readonly requestId: string;
    readonly coreInstance: string;
    readonly attemptedAt: string;
    readonly observedEgressIp?: string | null;
    readonly receiverHealthy?: boolean;
    readonly witnessSource?: "independent_receiver" | "device_self_report" | "native_closed_flag";
    readonly refusal?: {
      readonly transportClosedAt: string;
      readonly receiverHealthyBeforeAt: string;
      readonly receiverHealthyAfterAt: string;
    };
  })[];
}

export type ReadLocalIndependentTrialChecks = (scope: RouterOnboardingScope) => Promise<LocalIndependentTrialChecks | null>;

function exactLocalIndependentChecks(db: DatabaseConnection, scope: RouterOnboardingScope, list: readonly Lane[],
  samples: Awaited<ReturnType<NonNullable<import("./router-slot-leases.js").RouterSlotRuntime["runLocalLifecycle"]>>>[],
  observed: LocalIndependentTrialChecks | null, operation: RouterDeliveryOperation | undefined,
  trial: NonNullable<ReturnType<typeof readRouterDelivery>>["state"]["trial"], now: string) {
  const claimed=scope.claimedEvidence;
  if (!claimed || !observed || observed.generation!==scope.generation || observed.deliveryId!==scope.deliveryId ||
      observed.configurationVersion!==scope.configurationVersion || observed.deviceId!==scope.deviceId ||
      observed.bundleSha256!==claimed.bundleSha256 || observed.challengeSha256!==claimed.challengeSha256 ||
      (observed.witnessSource !== undefined && observed.witnessSource !== "independent_receiver") ||
      observed.receiverHealthy === false) return null;
  const current=Date.parse(now);
  return list.map(({bound,client},index) => {
    const native=samples[index]!;
    const nonce=claimed.laneChallengeDigests.find((entry) => entry.bindingId===bound.bindingId)?.sha256;
    const exitRow = db.prepare("SELECT egress_ip FROM residential_exits WHERE id = ? LIMIT 1")
      .all(bound.exitId)[0] as { readonly egress_ip: string | null } | undefined;
    const rawExitEgress = exitRow?.egress_ip;
    const prescribedEgressIp = typeof rawExitEgress === "string" ? canonicalRouterIp(rawExitEgress) : null;
    const checks=observed.checks.filter((check) => {
      if (check.witnessSource !== undefined && check.witnessSource !== "independent_receiver") return false;
      if (check.receiverHealthy === false) return false;
      if (check.kind === "received" || check.kind === "formal_reached") {
        const rawObservedEgress = check.observedEgressIp;
        const observedEgressIp = typeof rawObservedEgress === "string" ? canonicalRouterIp(rawObservedEgress) : null;
        if (observed.requireEgressProof === true) {
          if (prescribedEgressIp === null || observedEgressIp === null || observedEgressIp !== prescribedEgressIp) {
            return false;
          }
        } else if (rawObservedEgress !== undefined && rawObservedEgress !== null) {
          if (prescribedEgressIp === null || observedEgressIp === null || observedEgressIp !== prescribedEgressIp) {
            return false;
          }
        }
      }
      return check.bindingId===bound.bindingId && check.clientUuid===client.clientUuid &&
        check.relayId===bound.relayId && check.exitId===bound.exitId && check.purpose===bound.purpose &&
        check.path===bound.path && check.coreInstance===native.managedInstance && check.nonceSha256===nonce &&
        /^[a-f0-9]{64}$/.test(check.nonceSha256) && Date.parse(check.attemptedAt)<=Date.parse(check.observedAt) &&
        Date.parse(check.observedAt)<=current;
    });
    const exact=(kind: LocalIndependentTrialChecks["checks"][number]["kind"],filter: (entry: LocalIndependentTrialChecks["checks"][number]) => boolean) => {
      const result=checks.filter((check) => check.kind===kind && filter(check));
      return result.length===1 ? result[0] : undefined;
    };
    return {
      trial:trial && exact("received",(entry) => entry.requestId===trial.requestId &&
        Date.parse(entry.attemptedAt)>=Date.parse(trial.startedAt) && Date.parse(entry.observedAt)<Date.parse(trial.deadlineAt)),
      refusal:operation && native.phase==="prepared" && native.preparedMillis!==undefined &&
        exact("refused",(entry) => {
          const attempt=Date.parse(entry.attemptedAt);
          const observedAt=Date.parse(entry.observedAt);
          return entry.requestId===operation.requestId && attempt>=native.preparedMillis! &&
            attempt>=Date.parse(operation.initiatedAt) && entry.refusal!==undefined &&
            Date.parse(entry.refusal.receiverHealthyBeforeAt)>=native.preparedMillis! &&
            Date.parse(entry.refusal.receiverHealthyBeforeAt)<=attempt &&
            Date.parse(entry.refusal.transportClosedAt)>=attempt &&
            Date.parse(entry.refusal.transportClosedAt)<=Date.parse(entry.refusal.receiverHealthyAfterAt) &&
            Date.parse(entry.refusal.receiverHealthyAfterAt)<=observedAt;
        }),
      reached:operation && native.phase==="open" && exact("formal_reached",(entry) => entry.requestId===operation.requestId &&
        Date.parse(entry.attemptedAt)>=Date.parse(operation.initiatedAt) && Date.parse(entry.observedAt)<Date.parse(operation.deadlineAt)),
    };
  });
}

export function createLocalTrialRuntime(db: DatabaseConnection,xui: XuiClient,
  authFor: (nodeId: number) => XuiNodeAuth,clock: () => Date = () => new Date(),
  readIndependent?: ReadLocalIndependentTrialChecks,
  options?: { readonly directActivationWithoutReceiver?: boolean }): RouterOnboardingRuntime {
  const control=xui.routerSlotRuntime?.runLocalLifecycle;
  if (!control) throw new Error("Concrete local router lifecycle unavailable");
  const directWithoutReceiver = options?.directActivationWithoutReceiver === true && readIndependent === undefined;
  const run = control.bind(xui.routerSlotRuntime);
  const fail = () => new RouterSlotError("router_local_trial_scope_unproven");
  function lanes(scope: RouterOnboardingScope): Lane[] {
    const lease=byRouterAccount(db,scope.accountId);
    if (!lease || lease.state !== "ready" || lease.generation !== scope.generation || scope.legs.length !== 6) throw fail();
    const plan=routerBindingPlan(lease);
    if (!plan.fixedGroupId || !plan.managedMeter || plan.relays.length !== 2) throw fail();
    const matched: Lane[]=[];
    for (const relay of plan.relays) {
      const auth=authFor(relay.nodeId);
      if (routerManagementTarget(auth) !== relay.managementTarget || relay.clients.length !== 3) throw fail();
      for (const client of relay.clients) {
        const items=scope.legs.filter((bound) => bound.relayId===relay.nodeId &&
          bound.clientUuid===client.clientUuid && bound.clientEmail===client.clientEmail);
        if (items.length!==1) throw fail();
        matched.push({relay,auth,client,bound:items[0]!});
      }
    }
    if (new Set(matched.map((item) => item.bound.bindingId)).size !== 6) throw fail();
    return matched;
  }
  function read(scope: RouterOnboardingScope, lane: Lane, command: RouterLocalLifecycleCommand,
    input?: {readonly deadlineMillis: number; readonly rawBytes: number}) {
    return awaitRouterRuntime(run(lane.auth,{generation:scope.generation,operation:`${command}:${lane.relay.nodeId}`},
      lane.relay,command,{clientUuid:lane.client.clientUuid,...input}));
  }
  async function observations(scope: RouterOnboardingScope, list: readonly Lane[]) {
    const all=await Promise.all(list.map((lane) => read(scope,lane,"meter_lifecycle_local")));
    const perRelay=new Map<number,string>();
    for (const [index,sample] of all.entries()) {
      const node=list[index]!.relay.nodeId;
      if (perRelay.has(node) && perRelay.get(node)!==sample.managedInstance) throw fail();
      perRelay.set(node,sample.managedInstance);
    }
    return all;
  }
  const adapter: RouterOnboardingRuntime = {
    localBoundedTrial:true,
    ...(readIndependent === undefined && !directWithoutReceiver ? {localTrialOnly:true as const} : {}),
    ...(directWithoutReceiver ? {directActivationWithoutReceiver:true as const} : {}),
    prepareDeviceBundle:prepareRouterDevicePreflightBundle,
    async inspect(scope,operation) {
      const group=lanes(scope);
      let samples=await observations(scope,group);
      const delivery=readRouterDelivery(db,scope.accountId)?.state;
      const activeOperation=operation ?? delivery?.operation;
      let observed: LocalIndependentTrialChecks | null=null;
      if (readIndependent) {
        const readTimeoutMs =
          activeOperation && (activeOperation.command === "activate" || activeOperation.command === "resume")
            ? 45_000
            : 15_000;
        try {observed=await awaitRouterRuntime(readIndependent(scope), readTimeoutMs);} catch {}
        if (observed) {
          const latest=await observations(scope,group);
          if (latest.some((sample,index) => sample.managedInstance!==samples[index]?.managedInstance ||
              sample.phase!==samples[index]?.phase || sample.preparedMillis!==samples[index]?.preparedMillis)) observed=null;
          samples=latest;
        }
      }
      const timestamp=clock().toISOString();
      const nowMs=Date.parse(timestamp);
      const prepared=samples.every((sample) => sample.phase==="prepared");
      const live=samples.every((sample) => sample.phase==="trial");
      const allOpen=samples.every((sample) => sample.phase==="open");
      const deadline=operation?.command==="trial_start" ? Date.parse(operation.deadlineAt) : NaN;
      const limited=live && samples.every((sample) => sample.trialDeadlineMillis===deadline &&
        sample.trialRawBytes!==undefined && sample.trialRawBytes>0);
      const total=limited ? samples.reduce((sum,sample) => sum+sample.trialRawBytes!,0) : 0;
      const checks=exactLocalIndependentChecks(db,scope,group,samples,observed,activeOperation,delivery?.trial,timestamp);
      const inspectingActiveForStop =
        !operation && (delivery?.phase === "active" || delivery?.phase === "stopping");
      const done = !operation
        ? inspectingActiveForStop
          ? allOpen
          : delivery?.phase === "testing"
            ? live
            : prepared
        : operation.command === "trial_start"
          ? limited
          : operation.command === "activate" || operation.command === "resume"
            ? allOpen
            : prepared;
      const verifiedQuietMs =
        inspectingActiveForStop && allOpen
          ? computeManagedQuietMs(db, scope, group, samples, nowMs)
          : undefined;
      const witnesses=checks?.flatMap((lane) => lane.trial ? [lane.trial] : []);
      const trial=delivery?.trial;
      return {...scope,requestId:operation?.requestId??null,observedAt:timestamp,...(operation && done ? {completedAt:timestamp} : {}),
        terminal:done,safeToContinue:false,noSharedRestart:true,
        legs:group.map(({bound},index) => {
          const sample=samples[index]!;
          const closed=sample.phase==="prepared" || sample.phase==="terminal";
          return {...bound,rawUp:sample.rawUp,rawDown:sample.rawDown,
            mode:closed?"closed":sample.phase==="trial"?"trial":"open",
            drained:closed,independentTrafficBlocked:closed && (directWithoutReceiver || checks?.[index]?.refusal!==undefined),
            independentReachability:sample.phase==="open" && (directWithoutReceiver || checks?.[index]?.reached!==undefined)};
        }),
        ...(verifiedQuietMs !== undefined ? { verifiedQuietMs } : {}),
        ...(trial && witnesses?.length===group.length && checks?.every((lane)=>lane.refusal) ? {
          independentTrial:{requestId:trial.requestId,
            verifiedAt:new Date(Math.max(...witnesses.map((witness)=>Date.parse(witness.observedAt)))).toISOString(),
            bundleSha256:scope.claimedEvidence!.bundleSha256,challengeSha256:scope.claimedEvidence!.challengeSha256,
            legs:witnesses},
        } : {}),
        ...(limited ? {boundedTrial:{deadlineAt:operation!.deadlineAt,combinedRawByteLimit:total,
          enforcedAtExecutor:true as const,controlledTargetsOnly:true as const}} : {}),
      };
    },
    async apply(scope,operation,limits) {
      const group=lanes(scope);
      if (operation.command==="trial_close" || operation.command==="stop") {
        // A failed read on one lane must not stop the other lanes from
        // receiving their exact, idempotent safety pause.
        const stopped=await Promise.allSettled(group.map((lane) => read(scope,lane,"pause_local")));
        if (stopped.some((item) => item.status!=="fulfilled")) throw fail();
        return;
      }
      const current=await observations(scope,group);
      if (operation.command==="trial_start") {
        const deadlineMillis=Date.parse(limits.trialDeadline??"");
        const share=Math.floor(limits.trialBytes/group.length);
        if (deadlineMillis <= clock().getTime() || !Number.isSafeInteger(deadlineMillis) || share<1 ||
            current.some((sample) => sample.phase!=="prepared" || sample.rawLimit<1)) throw fail();
        const grants=current.map((sample) => Math.min(share,sample.rawLimit));
        const opened=await Promise.all(group.map((lane,index) =>
          read(scope,lane,"trial_open_local",{deadlineMillis,rawBytes:grants[index]!})));
        if (opened.some((sample,index) => sample.phase!=="trial" || sample.managedInstance!==current[index]!.managedInstance ||
            sample.trialDeadlineMillis!==deadlineMillis || sample.trialRawBytes!==grants[index])) throw fail();
        return;
      }
      if ((operation.command==="activate" || operation.command==="resume") && (readIndependent || directWithoutReceiver) &&
          current.every((sample) => sample.phase==="prepared")) {
        if (!(clock().getTime() < Date.parse(operation.deadlineAt))) throw fail();
        // Paired core `open_local` has no execution-side deadline, so fail closed
        // immediately via `pause_local` unless independent reachability is proven
        // before returning (never relying on a later user retry or Auth surviving).
        try {
          const opened = await Promise.allSettled(group.map((lane)=>read(scope,lane,"open_local")));
          if (opened.some((item,index) => item.status !== "fulfilled" || item.value.phase !== "open" ||
              item.value.managedInstance !== current[index]?.managedInstance)) throw fail();
          const observed = await adapter.inspect(scope,operation);
          if (!observed?.terminal || observed.legs.some((leg) => leg.mode !== "open" || !leg.independentReachability)) {
            throw fail();
          }
        } catch (error) {
          await Promise.allSettled(group.map((lane)=>read(scope,lane,"pause_local")));
          throw error;
        }
        return;
      }
      throw fail();
    },
  };
  return adapter;
}
