import { createHash } from "node:crypto";
import type { DatabaseConnection } from "../db.js";
import { readRouterDelivery } from "./router-onboarding-state.js";
import {
  awaitRouterRuntime, byRouterAccount, routerBindingPlan, routerManagementTarget, RouterSlotError,
  type RouterLeasedRelay, type RouterManagedMeterProof, type RouterSlotRuntime,
} from "./router-slot-leases.js";
import type { XuiNodeAuth } from "./xui-client.js";

const meterEvent = "router_managed_meter_internal";
const MANAGED_LIVE_ACTIVE_UP_KBPS = 300;

interface Binding {
  id: number; node_id: number; inbound_id: number; client_uuid: string; client_email: string; sub_id: string;
  billing_multiplier: number; last_raw_up: number; last_raw_down: number; last_polled_at: string | null;
}
interface Period {
  cycle_started_at: string; cycle_reset_at: string | null; cycle_days: number; cycle_used_2x_bytes: number;
}
interface MeterLeg {
  bindingId: number;
  source: string;
  instance: string;
  multiplier: number;
  rawUp: number;
  rawDown: number;
  phase: "prepared" | "open" | "terminal";
}
export interface ManagedMeterObservation {
  generation: number;
  sampledAt: string;
  legs: readonly MeterLeg[];
}
interface Checkpoint extends ManagedMeterObservation {
  cycleStartedAt: string;
  cycleResetAt: string | null;
  cycleDays: number;
  used: number;
}
export type RouterMeterAuth = (nodeId: number) => XuiNodeAuth;

function fail(code = "router_managed_meter_unproven"): never {
  throw new RouterSlotError(code);
}

function bindings(db: DatabaseConnection, accountId: number): Binding[] {
  return db.prepare(`SELECT b.id,b.node_id,b.inbound_id,b.client_uuid,b.client_email,b.sub_id,
      n.billing_multiplier,b.last_raw_up,b.last_raw_down,b.last_polled_at
    FROM traffic_account_bindings b JOIN xui_nodes n ON n.id=b.node_id WHERE b.account_id=? ORDER BY b.id`)
    .all(accountId) as Binding[];
}

function fingerprint(binding: Binding): string {
  return createHash("sha256").update(JSON.stringify([binding.id,binding.node_id,binding.inbound_id,
    binding.client_uuid,binding.client_email,binding.sub_id])).digest("hex");
}

function period(db: DatabaseConnection,accountId: number): Period {
  return (db.prepare("SELECT cycle_started_at,cycle_reset_at,cycle_days,cycle_used_2x_bytes FROM traffic_accounts WHERE id=?")
    .all(accountId)[0] as Period | undefined) ?? fail();
}

export function usesRouterManagedMeter(db: DatabaseConnection, accountId: number): boolean {
  const lease = byRouterAccount(db,accountId);
  return lease !== undefined && routerBindingPlan(lease).managedMeter === true;
}

export function composeRouterMeter(db: DatabaseConnection, accountId: number, generation: number,
  proofs: ReadonlyMap<number,RouterManagedMeterProof>, sampledAt: string): ManagedMeterObservation {
  const lease = byRouterAccount(db,accountId);
  if (!lease || lease.generation !== generation || !routerBindingPlan(lease).managedMeter) fail();
  const relays = routerBindingPlan(lease).relays;
  const rows = bindings(db,accountId);
  if (rows.length !== 6 || relays.length !== 2 || proofs.size !== relays.length) fail();
  const legs: MeterLeg[] = [];
  for (const relay of relays) {
    const proof = proofs.get(relay.nodeId);
    if (!proof || proof.generation !== generation || !/^[a-f0-9]{32}$/.test(proof.managedInstance) ||
        proof.counters.length !== relay.clients.length) fail();
    for (const client of relay.clients) {
      const found = proof.counters.filter((x) => x.clientUuid === client.clientUuid);
      const sample = found[0];
      const matches = rows.filter((row) => row.node_id === relay.nodeId && row.inbound_id === client.inboundId &&
        row.client_uuid === client.clientUuid && row.client_email === client.clientEmail && row.sub_id === client.subId);
      const row = matches[0];
      if (found.length !== 1 || !sample || matches.length !== 1 || !row ||
          sample.clientEmail !== client.clientEmail || sample.subId !== client.subId || sample.flow !== client.flow ||
          sample.inboundId !== client.inboundId || (row.billing_multiplier !== 1 && row.billing_multiplier !== 2) ||
          ![sample.rawUp,sample.rawDown].every((v) => Number.isSafeInteger(v) && v >= 0) ||
          !["prepared","open","terminal"].includes(sample.phase)) fail();
      legs.push({bindingId:row.id,source:fingerprint(row),instance:proof.managedInstance,multiplier:row.billing_multiplier,
        rawUp:sample.rawUp,rawDown:sample.rawDown,phase:sample.phase});
    }
  }
  if (legs.length !== rows.length || new Set(legs.map((leg) => leg.bindingId)).size !== rows.length) fail();
  return {generation,sampledAt,legs:legs.sort((a,b) => a.bindingId-b.bindingId)};
}

export async function observeRouterMeter(db: DatabaseConnection, accountId: number, generation: number,
  runtime: RouterSlotRuntime | undefined, authFor: RouterMeterAuth | undefined,
  now: () => Date): Promise<ManagedMeterObservation> {
  const lease = byRouterAccount(db,accountId);
  if (!lease || lease.generation !== generation || lease.state !== "ready" || !runtime?.readManagedMeter || !authFor ||
      !routerBindingPlan(lease).managedMeter) fail();
  const read = runtime.readManagedMeter.bind(runtime);
  const proofs = await Promise.all(routerBindingPlan(lease).relays.map(async (relay: RouterLeasedRelay) => {
    const auth = authFor(relay.nodeId);
    if (routerManagementTarget(auth) !== relay.managementTarget) fail();
    return [relay.nodeId,await awaitRouterRuntime(read(auth,{generation,operation:`meter_relay:${relay.nodeId}`},relay))] as const;
  }));
  const current = byRouterAccount(db,accountId);
  if (current?.state !== "ready" || current.binding_plan_json !== lease.binding_plan_json || current.generation !== generation) fail();
  return composeRouterMeter(db,accountId,generation,new Map(proofs),now().toISOString());
}

export function assertManagedMeterTransition(initial: ManagedMeterObservation, present: ManagedMeterObservation) {
  if (initial.generation !== present.generation || initial.legs.length !== present.legs.length ||
      initial.legs.some((before,index) => {
        const after=present.legs[index];
        return !after || before.bindingId !== after.bindingId || before.source !== after.source ||
          before.instance !== after.instance || before.multiplier !== after.multiplier ||
          after.rawUp < before.rawUp || after.rawDown < before.rawDown;
      })) fail();
}

function checkpoint(db: DatabaseConnection, accountId: number): Checkpoint | undefined {
  const event = db.prepare(`SELECT details_json FROM traffic_control_events
    WHERE account_id=? AND event_type=? ORDER BY id DESC LIMIT 1`).all(accountId,meterEvent)[0] as
    {details_json:string} | undefined;
  return event ? JSON.parse(event.details_json) as Checkpoint : undefined;
}
function saveCheckpoint(db: DatabaseConnection, accountId: number, current: Checkpoint, now: string): void {
  db.prepare(`INSERT INTO traffic_control_events(account_id,event_type,summary,details_json,created_at)
    VALUES(?,?,?,?,?)`).run(accountId,meterEvent,"Managed router native meter checkpoint",JSON.stringify(current),now);
}

/** Runs inside the existing activation transaction, after the watermarks are written. */
export function initializeRouterMeter(db: DatabaseConnection, accountId: number, source: ManagedMeterObservation, startedAt: string) {
  const current = period(db,accountId);
  const rows = bindings(db,accountId);
  if (checkpoint(db,accountId) || current.cycle_started_at !== startedAt || current.cycle_used_2x_bytes !== 0 ||
      source.legs.some((leg,index) => {
        const row=rows[index];
        return !row || fingerprint(row) !== leg.source || row.last_raw_up !== leg.rawUp || row.last_raw_down !== leg.rawDown ||
          row.last_polled_at !== startedAt || row.billing_multiplier !== leg.multiplier;
      })) fail();
  saveCheckpoint(db,accountId,{...source,sampledAt:startedAt,cycleStartedAt:current.cycle_started_at,
    cycleResetAt:current.cycle_reset_at,cycleDays:current.cycle_days,used:0},startedAt);
}

/** Caller holds the account transaction; never await between meter checks and commits. */
export function commitRouterMeter(db: DatabaseConnection, accountId: number, sample: ManagedMeterObservation,
  reason: "poll" | "retirement"): number {
  const delivery = readRouterDelivery(db,accountId)?.state;
  const lease = byRouterAccount(db,accountId);
  const expectedState = reason === "poll" ? "ready" : "releasing";
  if (!delivery?.activatedAt || !lease || lease.state !== expectedState ||
      lease.generation !== sample.generation || delivery.generation !== sample.generation ||
      (reason === "retirement" && !["active","stopped"].includes(delivery.phase)) ||
      (reason === "poll" && !["active","stopped"].includes(delivery.phase))) fail();
  const previous = checkpoint(db,accountId);
  if (!previous) fail("router_retirement_meter_source_unproven");
  assertManagedMeterTransition(previous,sample);
  const allowedPhases: readonly MeterLeg["phase"][] =
    reason === "retirement"
      ? ["terminal"]
      : delivery.phase === "stopped"
        ? ["prepared", "terminal"]
        : ["open"];
  if (sample.legs.some((leg) => !allowedPhases.includes(leg.phase))) fail();
  const current = period(db,accountId);
  const rows = bindings(db,accountId);
  if (previous.cycleStartedAt !== current.cycle_started_at || previous.cycleResetAt !== current.cycle_reset_at || previous.cycleDays !== current.cycle_days ||
      previous.used !== current.cycle_used_2x_bytes || rows.length !== sample.legs.length ||
      sample.legs.some((leg,index) => {
        const row = rows[index];
        const before = previous.legs[index];
        return !row || !before || fingerprint(row) !== leg.source || row.billing_multiplier !== leg.multiplier ||
          row.last_raw_up !== before.rawUp || row.last_raw_down !== before.rawDown || row.last_polled_at !== previous.sampledAt;
      })) fail();
  const start = Date.parse(previous.cycleStartedAt);
  const before = Date.parse(previous.sampledAt);
  const observed = Date.parse(sample.sampledAt);
  const end = current.cycle_days === 0 || current.cycle_reset_at === null ? Infinity : Date.parse(current.cycle_reset_at);
  if (!(start <= before && before <= observed && (reason === "retirement" || observed < end))) fail("router_managed_meter_period_unproven");
  const dtMs = observed - before;
  let delta = 0;
  let sawLiveSpeed = false;
  const legRates: Array<{ readonly upKbps: number; readonly downKbps: number }> = [];
  for (const [i,leg] of sample.legs.entries()) {
    const prior = previous.legs[i]!;
    const rawUpDelta = leg.rawUp - prior.rawUp;
    const rawDownDelta = leg.rawDown - prior.rawDown;
    delta += (rawUpDelta + rawDownDelta) * leg.multiplier;
    const upKbps = dtMs > 0 ? Math.round(((rawUpDelta * 8) / dtMs) * 10) / 10 : 0;
    const downKbps = dtMs > 0 ? Math.round(((rawDownDelta * 8) / dtMs) * 10) / 10 : 0;
    if (upKbps >= MANAGED_LIVE_ACTIVE_UP_KBPS) sawLiveSpeed = true;
    legRates.push({ upKbps, downKbps });
  }
  if (!Number.isSafeInteger(delta) || !Number.isSafeInteger(current.cycle_used_2x_bytes+delta) ||
      (delta > 0 && observed <= before)) fail();
  if (delta === 0 && observed === before) return current.cycle_used_2x_bytes;
  const used = current.cycle_used_2x_bytes+delta;
  const update = db.prepare(`UPDATE traffic_account_bindings SET last_raw_up=?,last_raw_down=?,current_up_kbps=?,current_down_kbps=?,last_polled_at=?,updated_at=?
    WHERE account_id=? AND id=?`);
  for (const [i,leg] of sample.legs.entries()) {
    const rates = legRates[i]!;
    if (update.run(leg.rawUp,leg.rawDown,rates.upKbps,rates.downKbps,sample.sampledAt,sample.sampledAt,accountId,leg.bindingId).changes !== 1) fail();
  }
  if (db.prepare(`UPDATE traffic_accounts
    SET cycle_used_2x_bytes=?,
        last_live_activity_at=CASE WHEN ?=1 THEN ? ELSE last_live_activity_at END,
        updated_at=?
    WHERE id=?`)
    .run(used,sawLiveSpeed ? 1 : 0,sample.sampledAt,sample.sampledAt,accountId).changes !== 1) fail();
  saveCheckpoint(db,accountId,{...sample,cycleStartedAt:current.cycle_started_at,
    cycleResetAt:current.cycle_reset_at,cycleDays:current.cycle_days,used},sample.sampledAt);
  return used;
}
