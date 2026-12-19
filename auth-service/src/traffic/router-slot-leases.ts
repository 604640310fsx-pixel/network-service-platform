import { createHash, randomBytes } from "node:crypto";
import { isIP } from "node:net";
import type { DatabaseConnection } from "../db.js";
import { readRouterDelivery } from "./router-onboarding-state.js";
import type { XuiClient, XuiNodeAuth, XuiRemoteClient, XuiXrayTemplateSnapshot } from "./xui-client.js";

export type RouterPeerRole = "e1_business" | "e1_probe" | "e2_business";

export interface RouterPeerSlot {
  readonly cidr: string;
  readonly serverAddress: string;
  readonly clientAddress: string;
}

export interface RouterPeerLease extends RouterPeerSlot {
  readonly role: RouterPeerRole;
  readonly hostId: number;
  readonly carrierExitId: number;
  readonly egressIp: string;
}

export interface RouterPairedPeer extends RouterPeerLease {
  readonly devicePublicKey: string;
}

export interface RouterPeerPairing {
  readonly generation: number;
  readonly deviceId: string;
  readonly deliveryId: string;
  readonly configurationVersion: string;
  readonly bundleSha256: string;
  readonly challengeSha256: string;
}

export interface RouterPeerPairingProof extends RouterPeerPairing {
  readonly keys: Readonly<Record<RouterPeerRole,string>>;
}

export interface RouterLeasedClient {
  readonly inboundId: number;
  readonly clientUuid: string;
  readonly clientEmail: string;
  readonly subId: string;
  readonly flow: string;
}

interface RouterRetiredClient extends RouterLeasedClient {
  readonly rawUp: number;
  readonly rawDown: number;
  // True only when the adapter proves all previously admitted sessions for
  // this exact retired identity have ended after new admissions were closed.
  readonly sessionsEnded?: boolean;
}

export interface RouterRetirementProof extends RouterMutationFence {
  readonly managedInstance?: string;
  readonly counters: readonly RouterRetiredClient[];
}

export interface RouterManagedMeterProof extends RouterMutationFence {
  readonly managedInstance: string;
  readonly counters: readonly (RouterInitialCounter & {readonly phase: "prepared" | "open" | "terminal"})[];
}

export interface RouterLeasedRelay {
  readonly nodeId: number;
  readonly managementTarget: string;
  readonly physicalRelayIp?: string;
  readonly clients: readonly RouterLeasedClient[];
  readonly fixedRoutingDigest?: string;
  readonly fixedInboundTag?: string;
  /** Private high-port core fixture only; product fixed admission remains on 443. */
  readonly fixtureInboundPort?: number;
  readonly initialCounters?: readonly RouterInitialCounter[];
}

interface RouterInitialCounter extends RouterLeasedClient {
  readonly rawUp: number;
  readonly rawDown: number;
}

export interface RouterFixedRelayLocation {
  readonly nodeId: number;
  readonly managementTarget: string;
  readonly physicalRelayIp: string;
  readonly inboundId: number;
  readonly inboundTag: string;
}

interface RouterFixedRelaySlot extends RouterFixedRelayLocation {
  readonly emails: Readonly<Record<"liveE1" | "liveE2" | "dailyE1", string>>;
}

export interface RouterFixedSlotGroup {
  readonly id: string;
  readonly relays: readonly RouterFixedRelaySlot[];
  readonly peers: readonly RouterPeerLease[];
}

export interface PreparedRouterFixedGroup {
  readonly group: RouterFixedSlotGroup;
  readonly routingDigests: readonly { readonly nodeId: number; readonly digest: string }[];
}

export function canonicalRouterIp(value: string | null): string | null {
  if (!value || !isIP(value) || value.includes("%")) return null;
  const canonical = isIP(value) === 6 ? new URL(`https://[${value}]`).hostname.slice(1, -1) : value;
  const mapped = /^::ffff:([a-f\d]+):([a-f\d]+)$/.exec(canonical);
  if (!mapped) return canonical;
  return mapped.slice(1).flatMap((part) => {
    const value16 = Number.parseInt(part, 16);
    return [value16 >> 8, value16 & 255];
  }).join(".");
}

export function routerManagementTarget(auth: XuiNodeAuth): string {
  return createHash("sha256").update(auth.baseUrl).digest("hex");
}

export interface RouterBindingPlan {
  readonly peers: readonly RouterPeerLease[];
  readonly relays: readonly RouterLeasedRelay[];
  readonly fixedGroupId?: string;
  readonly deferredDevicePeers?: true;
  readonly managedMeter?: true;
  readonly pairedPeers?: RouterPeerPairing & {readonly peers: readonly RouterPairedPeer[]};
}

export interface RouterMutationFence {
  readonly generation: number;
  readonly operation: string;
}

export interface RouterMutationTerminal extends RouterMutationFence {
  // "rejected" means definitively no effect and no write still in flight.
  // A missing, timed-out, or ambiguous response is neither terminal value.
  readonly outcome: "applied" | "rejected";
  readonly noSharedRestart: true;
}

export type RouterLocalLifecycleCommand =
  "trial_open_local" | "pause_local" | "open_local" | "meter_lifecycle_local";

export interface RouterLocalLifecycleRequest {
  readonly clientUuid: string;
  readonly deadlineMillis?: number;
  readonly rawBytes?: number;
}

export interface RouterLocalLifecycleEvidence {
  readonly managedInstance: string;
  readonly clientUuid: string;
  readonly phase: "prepared" | "trial" | "pausing" | "open" | "terminal";
  readonly rawUp: number;
  readonly rawDown: number;
  readonly rawLimit: number;
  readonly trialDeadlineMillis?: number;
  readonly trialRawBytes?: number;
  readonly preparedMillis?: number;
}

export interface RouterSlotRuntime {
  // Internal maintenance only. The adapter must verify isolated maintenance
  // scope and compare the actual current template before applying the change.
  // Success must mean terminal application, persistence and no live impact.
  prepareFixedTopology?(auth: XuiNodeAuth, input: {
    readonly groupId: string;
    readonly relay: RouterFixedRelayLocation;
    readonly previous: XuiXrayTemplateSnapshot;
    readonly next: XuiXrayTemplateSnapshot;
  }): Promise<{readonly groupId: string; readonly managementTarget: string; readonly isolatedMaintenance: true}>;
  readFixedTopology?(auth: XuiNodeAuth, relay: Pick<RouterLeasedRelay,"nodeId" | "managementTarget">,
    expected?: XuiXrayTemplateSnapshot | null): Promise<XuiXrayTemplateSnapshot | null>;
  // This is an authoritative no-admission/no-session baseline before writing
  // the new identity. Nonzero is safe only with independently settled prior
  // usage, never inferred from the counter value or the absent username.
  readFixedBaseline?(auth: XuiNodeAuth, fence: RouterMutationFence, relay: RouterLeasedRelay): Promise<
    (RouterMutationFence & {readonly priorUsageSettled: true; readonly admissionClosed: true;
      readonly sessionsEnded: true; readonly counters: readonly RouterInitialCounter[]}) | null
  >;
  // Only the runtime owner's vetted inventory is eligible, never admin-supplied
  // address text or the presence of an exit row alone.
  readPeerSlots(host: {
    readonly hostId: number; readonly carrierExitId: number; readonly egressIp: string;
  }): Promise<readonly RouterPeerSlot[]>;
  writePeer(fence: RouterMutationFence, peer: RouterPeerLease, action: "add" | "remove"): Promise<RouterMutationTerminal>;
  readPeer(peer: RouterPeerLease): Promise<{ readonly generation: number; readonly peer: RouterPeerLease } | null>;
  /** The trusted device pairing authority owns this evidence; request bodies do not. */
  readPairedDeviceKeys?(pairing: RouterPeerPairing): Promise<RouterPeerPairingProof | null>;
  writePairedPeer?(fence: RouterMutationFence, peer: RouterPairedPeer, action: "add" | "remove"): Promise<RouterMutationTerminal>;
  readPairedPeer?(generation: number, peer: RouterPairedPeer): Promise<RouterPairedPeer | null>;
  // Fixed actions only touch the owned identity, never shared rules or
  // outbounds. Stage requires an atomic compare of the saved closed baseline
  // and installs the new identity with admission still closed.
  writeRelay(auth: XuiNodeAuth, fence: RouterMutationFence, input:
    { readonly action: "stage_fixed" | "remove_fixed" | "remove"; readonly relay: RouterLeasedRelay;
      readonly settlement?: RouterRetirementProof }
  ): Promise<RouterMutationTerminal>;
  // Null means the adapter verified that both persisted and running
  // owner-scoped temporary state is absent. Fixed slot routes are permanent.
  // A failed read must reject.
  readRelay(auth: XuiNodeAuth, relay: RouterLeasedRelay, generation?: number): Promise<{
    readonly generation: number;
    readonly clients: readonly XuiRemoteClient[];
  } | null>;
  // A terminal readback must attest drain and final counters for every exact
  // retired identity. A missing user or a stable counter cannot attest drain.
  readManagedMeter?(auth: XuiNodeAuth,fence: RouterMutationFence,relay: RouterLeasedRelay):
    Promise<RouterManagedMeterProof>;
  runLocalLifecycle?(auth: XuiNodeAuth,fence: RouterMutationFence,relay: RouterLeasedRelay,
    command: RouterLocalLifecycleCommand,request: RouterLocalLifecycleRequest): Promise<RouterLocalLifecycleEvidence>;
  readRetiredCounters?(auth: XuiNodeAuth, fence: RouterMutationFence, relay: RouterLeasedRelay): Promise<
    RouterRetirementProof | null
  >;
  /** Opt-in isolated local 3X owner-configuration generation binder (default undefined). */
  bindLocalGenerationScope?(auth: XuiNodeAuth, generation: number, relay: RouterLeasedRelay): Promise<void>;
  releaseLocalGenerationScope?(auth: XuiNodeAuth, generation: number, relay: RouterLeasedRelay): Promise<void>;
}

export type RouterLeaseState = "applying" | "ready" | "releasing" | "frozen" | "released";

interface RouterLeaseRow {
  readonly generation: number;
  readonly request_id: string;
  readonly request_digest: string;
  readonly account_id: number | null;
  readonly state: RouterLeaseState;
  readonly binding_plan_json: string;
}

export class RouterSlotError extends Error {
  constructor(readonly code: string) {
    super(code);
  }
}

// The remote may still finish after this deadline. Keep the existing durable
// intent unresolved so a late completion cannot free a slot or write locally.
export async function awaitRouterRuntime<T>(pending: Promise<T>, timeoutMs = 15_000): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([pending, new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => reject(new RouterSlotError("router_runtime_deadline")), timeoutMs);
    })]);
  } finally {
    clearTimeout(timer);
  }
}

export async function readRouterRetirement(runtime: RouterSlotRuntime, auth: XuiNodeAuth,
  fence: RouterMutationFence, relay: RouterLeasedRelay): Promise<RouterRetirementProof> {
  const readback = runtime.readRetiredCounters &&
    await awaitRouterRuntime(runtime.readRetiredCounters(auth,fence,relay));
  if (!readback || readback.generation !== fence.generation || readback.operation !== fence.operation ||
      (readback.managedInstance !== undefined && !/^[a-f0-9]{32}$/.test(readback.managedInstance)) ||
      !Array.isArray(readback.counters) || readback.counters.length !== relay.clients.length) {
    throw new RouterSlotError("router_retirement_unproven");
  }
  const counters = exactRouterCounters(relay,readback.counters);
  if (counters.some((sample) => sample.sessionsEnded !== true)) {
    throw new RouterSlotError("router_session_drain_unproven");
  }
  return {...readback,counters};
}

export async function requireRouterRetirement(runtime: RouterSlotRuntime, auth: XuiNodeAuth,
  fence: RouterMutationFence, relay: RouterLeasedRelay,
  settled: (sample: RouterRetiredClient) => boolean, expected?: RouterRetirementProof): Promise<void> {
  if (await awaitRouterRuntime(runtime.readRelay(auth,relay,fence.generation)) !== null) {
    throw new RouterSlotError("router_release_readback_unproven");
  }
  const observed = await readRouterRetirement(runtime,auth,fence,relay);
  if (observed.counters.some((sample) => !settled(sample)) || expected &&
      (observed.managedInstance !== expected.managedInstance || observed.counters.some((sample,index) =>
        sample.rawUp !== expected.counters[index]?.rawUp || sample.rawDown !== expected.counters[index]?.rawDown))) {
    throw new RouterSlotError("router_retired_meter_unsettled");
  }
}

function exactRouterCounters<T extends RouterInitialCounter>(relay: RouterLeasedRelay,
  counters: readonly T[]): T[] {
  if (!Array.isArray(counters) || counters.length !== relay.clients.length) {
    throw new RouterSlotError("router_slot_counters_unproven");
  }
  return relay.clients.map((expected) => {
    const matches = counters.filter((candidate) => candidate.clientUuid === expected.clientUuid);
    const sample = matches[0];
    if (matches.length !== 1 || !sample || sample.inboundId !== expected.inboundId ||
      sample.clientEmail !== expected.clientEmail || sample.subId !== expected.subId || sample.flow !== expected.flow ||
      ![sample.rawUp,sample.rawDown].every((value) => Number.isSafeInteger(value) && value >= 0)) {
      throw new RouterSlotError("router_slot_counters_unproven");
    }
    return sample;
  });
}

export async function readRouterFixedBaseline(runtime: RouterSlotRuntime, auth: XuiNodeAuth,
  fence: RouterMutationFence, relay: RouterLeasedRelay): Promise<RouterLeasedRelay> {
  const proof = runtime.readFixedBaseline && await awaitRouterRuntime(runtime.readFixedBaseline(auth,fence,relay));
  if (!proof || proof.generation !== fence.generation || proof.operation !== fence.operation ||
      proof.priorUsageSettled !== true || proof.admissionClosed !== true || proof.sessionsEnded !== true) {
    throw new RouterSlotError("router_fixed_baseline_unproven");
  }
  const initialCounters = exactRouterCounters(relay,proof.counters).map(({clientUuid,rawUp,rawDown}) => ({
    ...relay.clients.find((client) => client.clientUuid === clientUuid)!,rawUp,rawDown,
  }));
  return {...relay,initialCounters};
}

export function fixedRouterRoutingDigest(snapshot: XuiXrayTemplateSnapshot,
  relay: { readonly fixedInboundTag?: string; readonly clients: readonly {readonly clientEmail: string}[] }): string {
  const {outbounds,routing} = JSON.parse(snapshot.xraySettingJson);
  const emails = new Set(relay.clients.map((client) => client.clientEmail));
  const rules = (routing.rules as Record<string,unknown>[]).filter((rule) => {
    const inbound = rule.inboundTag;
    const users = rule.user;
    return (!Array.isArray(inbound) || inbound.length === 0 || inbound.includes(relay.fixedInboundTag)) &&
      (!Array.isArray(users) || users.length === 0 || users.some((email) =>
        typeof email === "string" && emails.has(email.trim().toLowerCase())));
  });
  const tags = new Set(rules.map((rule) => rule.outboundTag));
  const scoped = (outbounds as Record<string,unknown>[]).filter((row) => tags.has(row.tag));
  function ordered(value: unknown): unknown {
    if (Array.isArray(value)) return value.map(ordered);
    if (value && typeof value === "object") return Object.fromEntries(Object.entries(value)
      .sort(([a],[b]) => a.localeCompare(b)).map(([key,entry]) => [key,ordered(entry)]));
    return value;
  }
  return createHash("sha256").update(JSON.stringify(ordered([scoped,{...routing,rules}]))).digest("hex");
}

export async function requireRouterFixedRouting(runtime: RouterSlotRuntime, auth: XuiNodeAuth, relay: RouterLeasedRelay,
  readPersisted: (() => Promise<XuiXrayTemplateSnapshot | null>) | undefined, xuiClient: XuiClient): Promise<void> {
  if (!relay.fixedRoutingDigest) return;
  const persisted = readPersisted ? await awaitRouterRuntime(readPersisted()) : undefined;
  const runtimeSnapshot = runtime.readFixedTopology
    ? await awaitRouterRuntime(runtime.readFixedTopology(auth,relay,persisted)) : undefined;
  if (![runtimeSnapshot,persisted].every((snapshot) =>
    snapshot && fixedRouterRoutingDigest(snapshot,relay) === relay.fixedRoutingDigest)) {
    throw new RouterSlotError("router_fixed_routes_changed");
  }
  requireRouterFixedCatchAll(runtimeSnapshot!,relay.fixedInboundTag);
  await requireNativeFixedRouting(xuiClient,auth,relay,persisted!);
}

// Fixed-slot rules may coexist with other inbounds and with literal old
// account routes. For any unassigned identity, both transports must reach
// a destination-independent blackhole before a rule can send either out.
export function requireRouterFixedCatchAll(snapshot: XuiXrayTemplateSnapshot, inboundTag: string | undefined): void {
  // Xray's JSON decoder matches field names case-insensitively. Refuse
  // ambiguous spellings instead of proving a rule different from the core's.
  const fields = (value: unknown): Record<string,unknown> => {
    if (!value || typeof value !== "object" || Array.isArray(value)) throw new RouterSlotError("router_fixed_routes_changed");
    const entries = Object.entries(value).map(([key,item]) => [key.toLowerCase(),item] as const);
    if (new Set(entries.map(([key]) => key)).size !== entries.length) throw new RouterSlotError("router_fixed_routes_changed");
    return Object.fromEntries(entries);
  };
  const strings = (value: unknown): string[] | null => {
    if (value === undefined || value === null) return [];
    if (typeof value === "string") return value.split(",");
    return Array.isArray(value) && value.every((item) => typeof item === "string") ? value : null;
  };
  const root = fields(JSON.parse(snapshot.xraySettingJson));
  const {rules} = fields(root.routing);
  if (!inboundTag || !Array.isArray(root.outbounds) || !Array.isArray(rules)) {
    throw new RouterSlotError("router_fixed_routes_changed");
  }
  const outbounds = root.outbounds.map(fields);
  const blackholes = new Set(outbounds.filter((item) => item.protocol === "blackhole" &&
    typeof item.tag === "string" && outbounds.filter((row) => row.tag === item.tag).length === 1)
    .map((item) => item.tag));
  const uncovered = new Set(["tcp","udp"] as const);
  for (const entry of rules) {
    const rule = fields(entry);
    const tags = strings(rule.inboundtag);
    if (tags?.length && tags.every((tag) => tag.length > 0 && tag !== inboundTag)) continue;
    const users = strings(rule.user);
    if (users?.length && users.every((user) => user.length > 0 && !user.startsWith("regexp:"))) continue;

    const networks = rule.network === undefined || rule.network === null
      ? ["tcp","udp"] : strings(rule.network)?.map((network) => network.toLowerCase());
    const knownNetworks = !!networks?.length && networks.every((network) => network === "tcp" || network === "udp");
    const affected = [...uncovered].filter((network) => !knownNetworks || networks!.includes(network));
    if (affected.length === 0) continue;
    if (!blackholes.has(rule.outboundtag) || rule.balancertag !== undefined) {
      throw new RouterSlotError("router_fixed_routes_changed");
    }
    // An IP, domain, source, protocol or any other qualifier cannot prove
    // fallback coverage, even when this particular rule safely blackholes.
    const unconditional = rule.type === "field" && Object.keys(rule).every((key) =>
      ["type","ruletag","inboundtag","user","network","outboundtag"].includes(key)) &&
      users?.length === 0 && tags !== null && (tags.length === 0 || tags.includes(inboundTag));
    if (unconditional && knownNetworks) {
      for (const network of affected) uncovered.delete(network);
      if (uncovered.size === 0) return;
    }
  }
  throw new RouterSlotError("router_fixed_routes_changed");
}

// This is an additional live decision check. A selected tag does not attest
// handler contents, ownership, drained sessions, counters or a WG peer.
export async function requireNativeFixedRouting(xuiClient: XuiClient, auth: XuiNodeAuth,
  scope: { readonly fixedInboundTag?: string; readonly clients: readonly { readonly clientEmail: string }[] },
  snapshot: XuiXrayTemplateSnapshot): Promise<void> {
  const inboundTag = scope.fixedInboundTag;
  requireRouterFixedCatchAll(snapshot,inboundTag);
  const read = xuiClient.readRunningFixedRoute;
  if (!read) return;
  if (!inboundTag) throw new RouterSlotError("router_fixed_routes_changed");
  const root = JSON.parse(snapshot.xraySettingJson) as {
    routing: {rules: {inboundTag?: string[];user?: string[];network?: string;outboundTag?: string}[]};
    outbounds: {tag:string;protocol:string}[];
  };
  const block = root.outbounds.filter((outbound) => outbound.protocol === "blackhole").map((item) => item.tag);
  const fallbackEmail = `fixed-observe-${randomBytes(12).toString("hex")}`;
  const checks = (["tcp","udp"] as const).flatMap((network) => [
    {network,clientEmail:fallbackEmail,expected:block},
    ...scope.clients.map(({clientEmail}) => {
      const own = root.routing.rules.filter((rule) => rule.inboundTag?.length === 1 && rule.inboundTag[0] === inboundTag &&
        rule.user?.length === 1 && rule.user[0] === clientEmail && (rule.network ?? "tcp,udp").split(",").includes(network));
      if (own.length !== 1 || !own[0]!.outboundTag) throw new RouterSlotError("router_fixed_routes_changed");
      return {network,clientEmail,expected:[own[0]!.outboundTag]};
    }),
  ]);
  try {
    // This panel shares one gRPC client between routeTest calls.
    const deadline = performance.now() + 15_000;
    for (const {network,clientEmail,expected} of checks) {
      if (performance.now() >= deadline) throw new RouterSlotError("router_fixed_routes_changed");
      const tag = await read.call(xuiClient,auth,{inboundTag,clientEmail,network});
      if (tag === null || !expected.includes(tag)) throw new RouterSlotError("router_fixed_routes_changed");
    }
  } catch {
    throw new RouterSlotError("router_fixed_routes_changed");
  }
}

export function saveRouterFixedBaselines(db: DatabaseConnection, generation: number, plan: RouterBindingPlan, now: string): void {
  db.transaction(() => {
    requireState(db,generation,"applying");
    if (!plan.fixedGroupId || plan.relays.some((relay) => relay.initialCounters?.length !== relay.clients.length) ||
      db.prepare("SELECT 1 FROM router_slot_operations WHERE generation=? LIMIT 1").all(generation).length > 0) {
      throw new RouterSlotError("router_fixed_baseline_unproven");
    }
    db.prepare("UPDATE router_slot_leases SET binding_plan_json=?,updated_at=? WHERE generation=?")
      .run(JSON.stringify(plan),now,generation);
  }).immediate();
}

export function byRouterRequest(db: DatabaseConnection, requestId: string): RouterLeaseRow | undefined {
  return db.prepare("SELECT * FROM router_slot_leases WHERE request_id = ?").all(requestId)[0] as RouterLeaseRow | undefined;
}

export function byRouterAccount(db: DatabaseConnection, accountId: number): RouterLeaseRow | undefined {
  return db.prepare("SELECT * FROM router_slot_leases WHERE account_id = ?").all(accountId)[0] as RouterLeaseRow | undefined;
}

export function routerBindingPlan(lease: RouterLeaseRow): RouterBindingPlan {
  return JSON.parse(lease.binding_plan_json) as RouterBindingPlan;
}

function addressNumber(value: string): number {
  const octets = value.split(".");
  if (octets.length !== 4 || octets.some((octet) => !/^(?:0|[1-9]\d{0,2})$/.test(octet) || Number(octet) > 255)) {
    throw new RouterSlotError("router_peer_slot_invalid");
  }
  return octets.reduce((result, octet) => result * 256 + Number(octet), 0);
}

export function assertPeerSlot(slot: RouterPeerSlot): void {
  if (!slot || typeof slot.cidr !== "string" || typeof slot.serverAddress !== "string" ||
      typeof slot.clientAddress !== "string" || !slot.cidr.endsWith("/30")) {
    throw new RouterSlotError("router_peer_slot_invalid");
  }
  const network = addressNumber(slot.cidr.slice(0, -3));
  const server = addressNumber(slot.serverAddress);
  const client = addressNumber(slot.clientAddress);
  const first = network >>> 24;
  const second = (network >>> 16) & 255;
  if (network % 4 !== 0 || ![network + 1, network + 2].includes(server) ||
      ![network + 1, network + 2].includes(client) || server === client ||
      !(first === 10 || first === 172 && second >= 16 && second <= 31 || first === 192 && second === 168)) {
    throw new RouterSlotError("router_peer_slot_invalid");
  }
}

export interface RouterExitCapacity {
  readonly egressIp: string;
  readonly use: "primary" | "backup";
  readonly exclusive: boolean;
  readonly limit: number;
  readonly existingAccounts: readonly { readonly accountId: number; readonly exclusive: boolean }[];
}

export interface RouterPeerCandidates {
  readonly role: RouterPeerRole;
  readonly hostId: number;
  readonly carrierExitId: number;
  readonly egressIp: string;
  readonly slots: readonly RouterPeerSlot[];
}

export function liveRouterExitClaims(db: DatabaseConnection, egressIp: string) {
  return db.prepare(`SELECT c.generation, l.account_id AS accountId, c.exclusive, c.kind
    FROM router_slot_claims c JOIN router_slot_leases l ON l.generation = c.generation
    WHERE c.scope = ? AND c.kind IN ('primary', 'backup')`).all(egressIp) as
    { generation: number; accountId: number | null; exclusive: 0 | 1; kind: "primary" | "backup" }[];
}

function claim(db: DatabaseConnection, id: number, kind: string, scope: string, slot: string, exclusive = false) {
  const inserted = db.prepare(`INSERT INTO router_slot_claims (generation,kind,scope,slot,exclusive)
    VALUES (?,?,?,?,?) ON CONFLICT(kind,scope,slot) DO NOTHING`).run(id, kind, scope, slot, exclusive ? 1 : 0);
  if (inserted.changes !== 1) throw new RouterSlotError("router_slot_busy");
}

function claimWork(db: DatabaseConnection, generation: number, plan: RouterBindingPlan) {
  for (const relay of plan.relays) claim(db, generation, "relay_work", String(relay.nodeId), "mutation");
  for (const id of new Set(plan.peers.map((p) => p.hostId))) claim(db, generation, "exit_work", String(id), "mutation");
}

export function reserveRouterSlots(db: DatabaseConnection, request: {
  readonly requestId: string;
  readonly digest: string;
  readonly relays: readonly RouterLeasedRelay[];
  readonly peers: readonly RouterPeerCandidates[];
  readonly fixedGroupId?: string;
  readonly deferredDevicePeers?: true;
  readonly managedMeter?: true;
  readonly readCapacity: () => readonly RouterExitCapacity[];
  readonly now: string;
}): RouterLeaseRow {
  return db.transaction(() => {
    const old = byRouterRequest(db, request.requestId);
    if (old) {
      if (old.request_digest !== request.digest) throw new RouterSlotError("router_request_changed");
      throw new RouterSlotError(old.state === "frozen" ? "router_plan_manual_recovery" : "router_request_already_used");
    }
    if (request.fixedGroupId) {
      const activeGroup = db.prepare(`SELECT 1 FROM router_slot_leases WHERE state<>'released'
        AND json_extract(binding_plan_json,'$.fixedGroupId')=? LIMIT 1`).all(request.fixedGroupId);
      if (activeGroup.length) throw new RouterSlotError("router_fixed_group_occupied");
      for (const relay of request.relays) for (const client of relay.clients) {
        const sameTarget = db.prepare(`SELECT 1 FROM router_slot_leases l
          JOIN json_each(l.binding_plan_json,'$.relays') r
          JOIN json_each(r.value,'$.clients') c
          WHERE l.state<>'released' AND (json_extract(r.value,'$.managementTarget')=? OR
            json_extract(r.value,'$.physicalRelayIp')=?)
          AND lower(json_extract(c.value,'$.clientEmail'))=? LIMIT 1`)
          .all(relay.managementTarget,relay.physicalRelayIp ?? null,client.clientEmail);
        const bound = db.prepare("SELECT 1 FROM traffic_account_bindings WHERE node_id=? AND lower(client_email)=? LIMIT 1")
          .all(relay.nodeId,client.clientEmail);
        if (sameTarget.length || bound.length) throw new RouterSlotError("router_fixed_group_occupied");
      }
    }
    const capacities = request.readCapacity();
    const chosen = new Map<RouterPeerRole, string>();
    const selected = request.peers.map((role, index): RouterPeerLease => {
      if (!Array.isArray(role.slots) || role.slots.length > 1024) {
        throw new RouterSlotError("router_peer_inventory_unproven");
      }
      const scopes = (db.prepare("SELECT slot FROM router_slot_claims WHERE kind = 'peer' AND scope = ?")
        .all(String(role.hostId)) as { slot: string }[]).map((row) => row.slot);
      const occupied = new Set(scopes);
      // Select later peers inside the same SQLite transaction. Keep the whole
      // device's three subnets distinct even when the exit machines differ.
      const prior = request.peers.slice(0, index).map((entry) => entry.role);
      const eligible = [...role.slots];
      for (const slot of eligible) assertPeerSlot(slot);
      eligible.sort((a,b) => a.cidr.localeCompare(b.cidr));
      if (new Set(eligible.map((slot) => slot.cidr)).size !== eligible.length) {
        throw new RouterSlotError("router_peer_inventory_unproven");
      }
      const slot = eligible.find((candidate) => !occupied.has(candidate.cidr) &&
        !prior.some((key) => chosen.get(key) === candidate.cidr));
      if (!slot) throw new RouterSlotError("router_peer_slots_full");
      chosen.set(role.role, slot.cidr);
      return { role: role.role, hostId: role.hostId, carrierExitId: role.carrierExitId,
        egressIp: role.egressIp, cidr: slot.cidr, serverAddress: slot.serverAddress, clientAddress: slot.clientAddress };
    });
    const plan: RouterBindingPlan = { peers: selected, relays: request.relays, fixedGroupId: request.fixedGroupId,
      deferredDevicePeers: request.deferredDevicePeers,managedMeter:request.managedMeter };
    const inserted = db.prepare(`INSERT INTO router_slot_leases(request_id,request_digest,state,binding_plan_json,created_at,updated_at)
      VALUES (?,?,'applying',?,?,?)`).run(request.requestId, request.digest, JSON.stringify(plan), request.now, request.now);
    const id = Number(inserted.lastInsertRowid);
    for (const capacity of capacities) {
      const claims = liveRouterExitClaims(db, capacity.egressIp);
      const others = new Set([
        ...capacity.existingAccounts.map((member) => `account:${member.accountId}`),
        ...claims.map((member) => member.accountId === null ? `lease:${member.generation}` : `account:${member.accountId}`),
      ]);
      if (others.size > 0 && (capacity.exclusive || capacity.existingAccounts.some((member) => member.exclusive) ||
        claims.some((member) => member.exclusive === 1))) {
        throw new RouterSlotError("exit_exclusive_already_occupied");
      }
      if (others.size >= capacity.limit) throw new RouterSlotError("exit_shared_capacity_full");
      claim(db, id, capacity.use, capacity.egressIp, String(id), capacity.exclusive);
    }
    for (const peer of selected) claim(db, id, "peer", String(peer.hostId), peer.cidr);
    claimWork(db, id, plan);
    return byRouterRequest(db, request.requestId)!;
  }).immediate();
}

export function knownRouterFixedEmails(db: DatabaseConnection, nodeId: number): ReadonlySet<string> {
  const rows = db.prepare(`SELECT json_extract(c.value,'$.clientEmail') AS email
    FROM router_slot_leases l JOIN json_each(l.binding_plan_json,'$.relays') r JOIN json_each(r.value,'$.clients') c
    WHERE json_extract(l.binding_plan_json,'$.fixedGroupId') IS NOT NULL AND json_extract(r.value,'$.nodeId')=?
    UNION SELECT e.value AS email FROM router_slot_leases l JOIN json_each(l.binding_plan_json,'$.fixedRoutes') r
    JOIN json_each(r.value,'$.emails') e WHERE json_extract(r.value,'$.nodeId')=?
    UNION SELECT e.value AS email FROM traffic_control_events t JOIN json_each(t.details_json,'$.group.relays') r
    JOIN json_each(r.value,'$.emails') e WHERE t.event_type='router_fixed_prepare_started'
    AND json_extract(r.value,'$.nodeId')=?`).all(nodeId,nodeId,nodeId) as {email:string}[];
  return new Set(rows.map((row) => row.email));
}

export function readPreparedRouterFixedGroup(db: DatabaseConnection, key: string): PreparedRouterFixedGroup | null {
  const [row] = db.prepare(`SELECT details_json FROM traffic_control_events
    WHERE summary=? AND event_type='router_fixed_prepared' ORDER BY id DESC LIMIT 1`)
    .all(key) as {details_json:string}[];
  return row ? JSON.parse(row.details_json) as PreparedRouterFixedGroup : null;
}

export function pendingRouterFixedPreparation(db: DatabaseConnection, relayIds: readonly [number,number],
  physicalIps: readonly (string | null)[]): boolean {
  return db.prepare(`SELECT 1 FROM traffic_control_events t JOIN json_each(t.details_json,'$.group.relays') r
    WHERE t.event_type='router_fixed_prepare_started' AND (
      json_extract(r.value,'$.nodeId') IN (?,?) OR json_extract(r.value,'$.physicalRelayIp') IN (?,?))
      AND NOT EXISTS(SELECT 1 FROM traffic_control_events p
        WHERE p.summary=t.summary AND p.id>t.id AND p.event_type='router_fixed_prepared') LIMIT 1`)
    .all(...relayIds,...physicalIps).length > 0;
}

function stateIs(db: DatabaseConnection, id: number, state: RouterLeaseState): boolean {
  return db.prepare("SELECT generation FROM router_slot_leases WHERE generation = ? AND state = ?").all(id,state).length === 1;
}

function requireState(db: DatabaseConnection, id: number, state: RouterLeaseState) {
  if (!stateIs(db,id,state)) throw new RouterSlotError("router_lease_state_changed");
}

export async function performRouterMutation(db: DatabaseConnection, generation: number,
  state: "applying" | "ready" | "releasing", operation: string, now: () => string,
  write: (input: RouterMutationFence) => Promise<RouterMutationTerminal>,
): Promise<void> {
  const intent = { generation, operation };
  db.transaction(() => {
    requireState(db,generation,state);
    db.prepare("INSERT INTO router_slot_operations(generation,operation,state,started_at) VALUES (?,?,'intent',?)")
      .run(generation,operation,now());
  }).immediate();
  const reply = await awaitRouterRuntime(write(intent));
  if (!reply || reply.generation !== generation || reply.operation !== operation || reply.noSharedRestart !== true ||
      (reply.outcome !== "applied" && reply.outcome !== "rejected")) {
    throw new RouterSlotError("router_operation_completion_unknown");
  }
  db.transaction(() => {
    requireState(db,generation,state);
    const updated = db.prepare(`UPDATE router_slot_operations SET state = ?, finished_at = ?
       WHERE generation = ? AND operation = ? AND state = 'intent'`).run(reply.outcome,now(),generation,operation);
    if (updated.changes !== 1) throw new RouterSlotError("router_operation_completion_unknown");
  }).immediate();
  if (reply.outcome === "rejected") throw new RouterSlotError("router_operation_rejected");
}

export function unresolvedRouterOperations(db: DatabaseConnection, generation: number): boolean {
  return db.prepare("SELECT 1 FROM router_slot_operations WHERE generation = ? AND state = 'intent' LIMIT 1")
    .all(generation).length !== 0;
}

export function appliedRouterOperations(db: DatabaseConnection, generation: number): Set<string> {
  const rows = db.prepare("SELECT operation FROM router_slot_operations WHERE generation = ? AND state = 'applied'")
    .all(generation) as { operation: string }[];
  return new Set(rows.map((row) => row.operation));
}

export function linkRouterAccount(db: DatabaseConnection, generation: number, accountId: number, now: string) {
  const changed = db.prepare(`UPDATE router_slot_leases SET account_id=?,updated_at=?
    WHERE generation=? AND account_id IS NULL AND state='applying'`).run(accountId,now,generation);
  if (changed.changes !== 1) throw new RouterSlotError("router_lease_state_changed");
}

export function completeRouterLease(db: DatabaseConnection, generation: number, accountId: number, now: string) {
  if (unresolvedRouterOperations(db,generation)) throw new RouterSlotError("router_operation_completion_unknown");
  const changed = db.prepare(`UPDATE router_slot_leases SET state='ready',updated_at=?
    WHERE generation=? AND account_id=? AND state='applying'`).run(now,generation,accountId);
  if (changed.changes !== 1) throw new RouterSlotError("router_lease_state_changed");
  db.prepare("DELETE FROM router_slot_claims WHERE generation=? AND kind IN ('relay_work','exit_work')").run(generation);
}

export function freezeRouterLease(db: DatabaseConnection, generation: number, now: string) {
  db.transaction(() => {
    db.prepare(`UPDATE traffic_accounts SET status='disabled_manual',updated_at=?
      WHERE id=(SELECT account_id FROM router_slot_leases WHERE generation=? AND state='applying')`).run(now,generation);
    db.prepare(`UPDATE router_slot_leases SET state='frozen',updated_at=?
      WHERE generation=? AND state IN ('applying','releasing')`).run(now,generation);
    // Peer mutations are /30-scoped. Retain the leases, with no extra lock on
    // unused peers. Preserve a relay work lock where a shared mount write may
    // still land or its exact readback was unavailable.
    db.prepare("DELETE FROM router_slot_claims WHERE generation=? AND kind='exit_work'").run(generation);
  }).immediate();
}

export function startRouterRelease(db: DatabaseConnection, lease: RouterLeaseRow, plan: RouterBindingPlan, now: string) {
  db.transaction(() => {
    requireState(db,lease.generation,"ready");
    const delivery = lease.account_id === null ? null : readRouterDelivery(db,lease.account_id);
    if (delivery && !["staged","claimed","awaiting_signoff","active","stopped"].includes(delivery.state.phase)) {
      throw new RouterSlotError("router_delivery_close_first");
    }
    if (unresolvedRouterOperations(db,lease.generation)) throw new RouterSlotError("router_operation_completion_unknown");
    claimWork(db,lease.generation,plan);
    db.prepare("UPDATE router_slot_leases SET state='releasing',updated_at=? WHERE generation=?").run(now,lease.generation);
  }).immediate();
}

export function finishRouterRelease(db: DatabaseConnection, generation: number,
  state: "applying" | "releasing", now: string, beforeDelete?: () => void) {
  db.transaction(() => {
    requireState(db,generation,state);
    if (unresolvedRouterOperations(db,generation)) throw new RouterSlotError("router_operation_completion_unknown");
    const lease = db.prepare("SELECT * FROM router_slot_leases WHERE generation=?")
      .all(generation)[0] as RouterLeaseRow;
    beforeDelete?.();
    const plan = routerBindingPlan(lease);
    const fixedRoutes = plan.fixedGroupId ? plan.relays.map((relay) => ({
      nodeId:relay.nodeId,emails:relay.clients.map((client) => client.clientEmail),
    })) : undefined;
    db.prepare(`UPDATE router_slot_leases SET account_id=NULL,state='released',updated_at=?,
      binding_plan_json=? WHERE generation=?`)
      .run(now,JSON.stringify({peers:[],relays:[],fixedRoutes}),generation);
    if (lease.account_id !== null) {
      db.prepare(
        `UPDATE feishu_app_pool
         SET status = 'available', assigned_account_id = NULL, updated_at = ?
         WHERE assigned_account_id = ? AND status = 'assigned'`,
      ).run(now, lease.account_id);
      db.prepare(
        `UPDATE xr30_device_inventory
         SET status = CASE WHEN worker_kex_pop_verified = 0 THEN 'available' ELSE 'retired' END,
             assigned_account_id = NULL,
             updated_at = ?
         WHERE assigned_account_id = ?`,
      ).run(now, lease.account_id);
      db.prepare("DELETE FROM traffic_accounts WHERE id=?").run(lease.account_id);
    }
    db.prepare("DELETE FROM router_slot_claims WHERE generation=?").run(generation);
  }).immediate();
}
