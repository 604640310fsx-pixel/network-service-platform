import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import { chmodSync, copyFileSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { DatabaseSync } from "node:sqlite";
import { join, isAbsolute } from "node:path";
import test from "node:test";
import { buildApp } from "../src/app.js";
import { prepareRouterFixedGroup } from "../src/traffic/residential-exit-service.js";
import type { TrafficAdminHttpDependencies } from "../src/http/traffic-admin-routes.js";
import { prepareRouterDevicePreflightBundle, recordIsolatedRouterPaths, type RouterOnboardingRuntime } from "../src/traffic/router-onboarding.js";
import { readRouterDelivery, ROUTER_DELIVERY_EVENT } from "../src/traffic/router-onboarding-state.js";
import type { DatabaseConnection } from "../src/db.js";
import { initializeDatabase, openAndVerifyDatabase } from "../src/db.js";
import { byRouterRequest, fixedRouterRoutingDigest, performRouterMutation, requireRouterFixedCatchAll,
  reserveRouterSlots, routerBindingPlan, type RouterPeerPairingProof } from "../src/traffic/router-slot-leases.js";
import { HttpXuiClient, hasPort443CatchAllBlackhole, parseXrayResidentialTopology, type XuiLocalRouterPeerScope, type XuiNodeAuth } from "../src/traffic/xui-client.js";
import { __trafficInternal, evaluateNodeStreamActivity, getNodeRoutingEvidence, recordNodeClientRawSpeeds, recordNodePollEvidence } from "../src/traffic/traffic-service.js";
import { runTrafficPollTick } from "../src/traffic/traffic-poller.js";
import type { ReadRouterDeviceObservation } from "../src/traffic/router-device-activation.js";
import { routerBlueprintTemplateExport } from "../src/traffic/router-blueprint-export.js";
import { ROUTER_BLUEPRINT_BODIES } from "../src/traffic/router-blueprint-bodies.js";
import { ROUTER_BLUEPRINT_REVISION, ROUTER_STARTUP_POLICY, routerBlueprintHandoff, selectRouterLivePath, type RouterConfirmedIps, type RouterLivePath } from "../src/traffic/router-topology.js";
import { insertAuthenticationUser, withAuthenticationDatabase } from "./auth/helpers.js";
import { CSRF_KEY, DELIVERY_KEYRING, insertWebSession, TEST_NOW, TOKEN_KEYRING } from "./payment/helpers.js";
import { createRouterFixture, ROUTER_FIXTURE_IPS, ROUTER_FIXTURE_TEMPLATE, seedRouterFixture } from "./support/router-topology-fixture.js";

const endpoint = "/api/admin/traffic/one-click-provision";
type Fixture = Awaited<ReturnType<typeof createSetup>>;

async function createSetup(
  db: DatabaseConnection, available: boolean | "no_hot_runtime" = true, readRouterDeviceObservation?: ReadRouterDeviceObservation,
  now: () => Date = () => TEST_NOW, preinstall = true,
  onboarding?: (sim: ReturnType<typeof createRouterFixture>) => NonNullable<TrafficAdminHttpDependencies["routerOnboarding"]>,
) {
  const adminId = insertAuthenticationUser(db, {
    email: "router-admin@example.invalid", passwordHash: "synthetic-hash", role: "admin", status: "active",
  });
  const userId = insertAuthenticationUser(db, {
    email: "router-user@example.invalid", passwordHash: "synthetic-hash", role: "user", status: "active",
  });
  const session = insertWebSession(db, adminId);
  const user = insertWebSession(db, userId);
  const headers = { cookie: session.cookie, "x-csrf-token": session.csrfToken };
  const sim = createRouterFixture();
  const client = available === true ? sim.xuiClient : available === "no_hot_runtime"
    ? {...sim.xuiClient,routerSlotRuntime:undefined} : {...sim.xuiClient,verifyRouterWireGuardPath:undefined};
  const app = buildApp({ trafficAdmin: {
    database: db, tokenHmacKeyring: TOKEN_KEYRING, encKeyring: TOKEN_KEYRING,
    deliveryEncKeyring: DELIVERY_KEYRING, csrfSigningKey: CSRF_KEY,
    allowLocalLoopback: true, xuiClient: client,
    now, readRouterDeviceObservation, routerOnboarding: onboarding?.(sim),
  } });
  const { relayIds, exitIds } = await seedRouterFixture(app, headers);
  const confirmedIps: RouterConfirmedIps = { primaryRelay: "203.0.113.10", secondaryRelay: "203.0.113.11",
    primaryExit: ROUTER_FIXTURE_IPS[0], standbyExit: ROUTER_FIXTURE_IPS[1] };
  const payload = {
    mode: "new_account", preset: "router_wg_live", exitSource: "pool", nodeIds: relayIds,
    exitId: exitIds[0], displayName: "演示数据 · 软路由", cycleDays: 30, monthlyQuotaBytes: 12 * 1024 ** 3,
    routerTopology: { primaryRelayId: relayIds[0]!, secondaryRelayId: relayIds[1]!,
      primaryExitId: exitIds[0]!, standbyExitId: exitIds[1]!, requestId: randomUUID(), confirmedIps },
  };
  const exitHost = (id: number) => (db.prepare("SELECT host_id FROM residential_exits WHERE id=?")
    .all(id)[0] as {host_id:number}).host_id;
  const primary = sim.availablePeers(exitHost(payload.routerTopology.primaryExitId));
  const standby = sim.availablePeers(exitHost(payload.routerTopology.standbyExitId));
  const prepare = () => prepareRouterFixedGroup({database:db,xuiClient:sim.xuiClient,encKeyring:TOKEN_KEYRING,
    allowLocalLoopback:true,now},payload.routerTopology,{e1_business:primary[0]!,e1_probe:primary[1]!,e2_business:standby[0]!},adminId);
  if (preinstall) await prepare();
  const provision = (patch: Partial<typeof payload> = {}) => app.inject({
    method: "POST", url: endpoint, headers, payload: { ...payload, ...patch },
  });
  return { app, db, headers, payload, relayIds, exitIds, prepare, provision, sim, user };
}

async function withFixture(run: (f: Fixture) => Promise<void>, available: boolean | "no_hot_runtime" = true) {
  await withAuthenticationDatabase(async (db) => {
    const fixture = await createSetup(db, available);
    try { await run(fixture); } finally { await fixture.app.close(); }
  });
}

function count(db: DatabaseConnection, table: "traffic_accounts" | "traffic_account_bindings" | "residential_exit_node_mounts") {
  return (db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).all()[0] as { n: number }).n;
}

test("isolated internal preparation supplies a durable fixed group to normal HTTP with no template writes during lease or deletion", async () => {
  await withAuthenticationDatabase(async (db) => {
    const {app,headers,provision,prepare,sim} = await createSetup(db,true,undefined,() => TEST_NOW,false);
    try {
      assert.equal(sim.templates.size,0);
      assert.equal(count(db,"residential_exit_node_mounts"),0);
      assert.equal((await provision()).json().error.code,"router_fixed_inventory_unproven");
      const existingRelay = "https://relay-a.example.invalid/panel";
      const existingRule = {type:"field",inboundTag:["inbound-443"],user:["existing-synthetic-owner"],outboundTag:"direct"};
      const initialConfig = JSON.parse(ROUTER_FIXTURE_TEMPLATE);
      initialConfig.routing.rules.unshift(existingRule);
      sim.templates.set(existingRelay,{xraySettingJson:JSON.stringify(initialConfig)});
      const first = await prepare();
      const preparedTemplates = [...sim.templates.values()].map((entry) => entry.xraySettingJson);
      assert.ok(JSON.parse(sim.templates.get(existingRelay)!.xraySettingJson).routing.rules.some(
        (rule: Record<string,unknown>) => JSON.stringify(rule)===JSON.stringify(existingRule)));
      assert.equal(sim.preparedWrites.length,2);
      assert.equal(count(db,"residential_exit_node_mounts"),6);
      assert.equal(count(db,"traffic_account_bindings"),0);
      assert.deepEqual(await prepare(),first);
      assert.equal(sim.preparedWrites.length,2);
      assert.equal(db.prepare("SELECT 1 FROM traffic_control_events WHERE event_type='router_fixed_prepared'").all().length,1);
      const opened = await provision();
      assert.equal(opened.statusCode,200,opened.body);
      const active = opened.json();
      assert.equal(active.deliveryStatus,"pending");
      assert.ok(active.recentEvents.every((event: {eventType:string}) => !event.eventType.startsWith("router_fixed_prepar")));
      assert.equal(count(db,"traffic_account_bindings"),6);
      assert.equal((await app.inject({method:"DELETE",url:`/api/admin/traffic/accounts/${active.account.id}`,headers,
        payload:{deleteRemoteClients:true}})).statusCode,200);
      assert.deepEqual([...sim.templates.values()].map((entry) => entry.xraySettingJson),preparedTemplates);
      assert.equal(sim.preparedWrites.length,2);
      assert.equal(sim.changes.length,0);
      assert.equal(count(db,"residential_exit_node_mounts"),6);
    } finally { await app.close(); }
  });
});

test("incomplete maintenance and mismatched running routes do not produce a usable fixed group", async () => {
  for (const failure of ["prepareInterrupted","prepareRuntimeDrift"] as const) {
    await withAuthenticationDatabase(async (db) => {
      const {app,prepare,provision,sim} = await createSetup(db,true,undefined,() => TEST_NOW,false);
      try {
        sim.controls[failure] = true;
        await assert.rejects(prepare(),{code:"router_fixed_prepare_manual_recovery"});
        assert.equal(db.prepare("SELECT 1 FROM traffic_control_events WHERE event_type='router_fixed_prepare_started'").all().length,1);
        assert.equal(db.prepare("SELECT 1 FROM traffic_control_events WHERE event_type='router_fixed_prepared'").all().length,0);
        assert.equal(count(db,"residential_exit_node_mounts"),0);
        const attempted = sim.preparedWrites.length;
        assert.equal((await provision()).json().error.code,"router_plan_manual_recovery");
        await assert.rejects(prepare(),{code:"router_plan_manual_recovery"});
        assert.equal(sim.preparedWrites.length,attempted);
        assert.equal(sim.added.length,0);
      } finally { await app.close(); }
    });
  }
});

test("maintenance skips a missing adapter or pre-existing outband conflict without creating a group", async () => {
  await withAuthenticationDatabase(async (db) => {
    const {app,prepare,sim} = await createSetup(db,true,undefined,() => TEST_NOW,false);
    try {
      const runtime = sim.xuiClient.routerSlotRuntime!;
      const writer = runtime.prepareFixedTopology;
      runtime.prepareFixedTopology = undefined;
      await assert.rejects(prepare(),{code:"router_fixed_maintenance_unavailable"});
      runtime.prepareFixedTopology = writer;
      const carrier = db.prepare("SELECT id FROM residential_exits WHERE exit_class='wg_carrier' AND egress_ip=?")
        .all(ROUTER_FIXTURE_IPS[0])[0] as {id:number};
      const root = JSON.parse(ROUTER_FIXTURE_TEMPLATE);
      root.outbounds.push({tag:`nsp-exit-${carrier.id}-live`,protocol:"blackhole"});
      sim.templates.set("https://relay-a.example.invalid/panel",{xraySettingJson:JSON.stringify(root)});
      await assert.rejects(prepare(),{code:"router_outbound_drift"});
      assert.equal(sim.preparedWrites.length,0);
      assert.equal(db.prepare("SELECT 1 FROM traffic_control_events WHERE event_type LIKE 'router_fixed_prepar%'").all().length,0);
    } finally { await app.close(); }
  });
});

test("running route witness gates isolated preparation and the normal HTTP fixed slot before any writes", async () => {
  await withAuthenticationDatabase(async (db) => {
    const {app,prepare,provision,sim} = await createSetup(db,true,undefined,() => TEST_NOW,false);
    try {
      const probes: Array<{email:string;network:string}> = [];
      let mismatch = true;
      sim.xuiClient.readRunningFixedRoute = async ({baseUrl},{inboundTag,clientEmail,network}) => {
        probes.push({email:clientEmail,network});
        if (mismatch) return "direct";
        const config = JSON.parse(sim.runtimeTemplates.get(baseUrl)?.xraySettingJson ?? ROUTER_FIXTURE_TEMPLATE);
        const rule = config.routing.rules.find((candidate: {inboundTag?: string[];user?: string[];network?: string}) =>
          candidate.inboundTag?.includes(inboundTag) && (!candidate.user || candidate.user.includes(clientEmail)) &&
          (candidate.network ?? "tcp,udp").split(",").includes(network));
        return rule?.outboundTag ?? null;
      };
      await assert.rejects(prepare(),{code:"router_fixed_routes_changed"});
      assert.equal(sim.preparedWrites.length,0);
      mismatch = false;
      await prepare();
      const relevant = probes.filter((probe) => !probe.email.startsWith("fixed-observe-"));
      assert.equal(relevant.length,12);
      assert.deepEqual([...new Set(relevant.map((probe) => probe.network))].sort(),["tcp","udp"]);
      mismatch = true;
      const rejected = await provision();
      assert.equal(rejected.statusCode,409,rejected.body);
      assert.equal(rejected.json().error.code,"router_fixed_routes_changed");
      assert.equal(sim.peers.size,0);
      assert.equal(sim.added.length,0);
      assert.equal(sim.changes.length,0);
    } finally { await app.close(); }
  });
});

for (const phase of ["open","release"] as const) {
  test(`fixed slot ${phase} rejects a previously recorded direct rule ahead of the unmatched 443 catchall`, async () => {
    await withFixture(async ({app,headers,db,sim,provision,payload}) => {
      const opened = phase === "release" ? await provision() : null;
      if (opened) assert.equal(opened.statusCode,200,opened.body);
      const side = phase === "release" ? 1 : 0;
      const [address,snapshot] = [...sim.templates][side]!;
      const parsed = JSON.parse(snapshot.xraySettingJson);
      const directsDestination = {type:"field",inboundTag:["inbound-443"],ip:["203.0.113.42/32"],outboundTag:"direct"};
      parsed.routing.rules.splice(-1,0,directsDestination);
      const unsafe = {xraySettingJson:JSON.stringify(parsed)};
      assert.equal(hasPort443CatchAllBlackhole(unsafe.xraySettingJson),true);
      sim.templates.set(address,unsafe);
      sim.runtimeTemplates.set(address,unsafe);
      // Model a preparation written by the earlier guard, not an unrecorded
      // configuration mutation. The old single native witness misses this IP.
      const row = db.prepare("SELECT id,details_json FROM traffic_control_events WHERE event_type='router_fixed_prepared'")
        .all()[0] as {id:number;details_json:string};
      const record = JSON.parse(row.details_json);
      const relay = record.group.relays[side];
      record.routingDigests[side].digest = fixedRouterRoutingDigest(unsafe,{fixedInboundTag:relay.inboundTag,
        clients:Object.values(relay.emails).map((clientEmail) => ({clientEmail:String(clientEmail)}))});
      db.prepare("UPDATE traffic_control_events SET details_json=? WHERE id=?").run(JSON.stringify(record),row.id);
      sim.xuiClient.readRunningFixedRoute = async ({baseUrl},{inboundTag,clientEmail,network}) => {
        const runtime = JSON.parse(sim.runtimeTemplates.get(baseUrl)!.xraySettingJson);
        const atSentinel = runtime.routing.rules.find((rule: {inboundTag?:string[];user?:string[];network?:string;ip?:string[]}) =>
          rule.inboundTag?.includes(inboundTag) && !rule.ip && (!rule.user || rule.user.includes(clientEmail)) &&
          (rule.network ?? "tcp,udp").split(",").includes(network));
        return atSentinel?.outboundTag ?? null;
      };
      if (phase === "open") {
        const result = await provision();
        assert.equal(result.json().error?.code,"router_fixed_routes_changed",result.body);
        assert.equal(sim.added.length,0);
        assert.equal(sim.peers.size,0);
      } else {
        const lease = byRouterRequest(db,payload.routerTopology.requestId)!;
        const plan = routerBindingPlan(lease);
        const plans = plan.relays.map((entry,index) => index === side
          ? {...entry,fixedRoutingDigest:record.routingDigests[side].digest} : entry);
        db.prepare("UPDATE router_slot_leases SET binding_plan_json=? WHERE generation=?")
          .run(JSON.stringify({...plan,relays:plans}),lease.generation);
        const response = await app.inject({method:"DELETE",url:`/api/admin/traffic/accounts/${opened!.json().account.id}`,
          headers,payload:{deleteRemoteClients:true}});
        assert.equal(response.json().error?.code,"router_plan_manual_recovery",response.body);
        assert.equal([...sim.nodes.values()].flat().length,6);
        assert.equal(sim.peers.size,0);
        assert.equal(byRouterRequest(db,payload.routerTopology.requestId)?.state,"frozen");
      }
    });
  });
}

test("fixed catchall preserves literal owners and disjoint inbounds and requires destination-independent TCP and UDP coverage", () => {
  const before = JSON.parse(ROUTER_FIXTURE_TEMPLATE);
  const check = (rules: Record<string,unknown>[]) =>
    requireRouterFixedCatchAll({xraySettingJson:JSON.stringify({...before,routing:{rules}})},"inbound-443");
  const block = {type:"field",inboundTag:["inbound-443"],outboundTag:"blocked"};
  const direct = {...block,outboundTag:"direct"};
  const restricted = {...direct,ip:["203.0.113.42/32"]};
  const previousOwner = {...restricted,user:["old-owner@example.invalid"]};
  const alternate = {...restricted,inboundTag:["other-inbound"]};
  const tcp = {...block,network:["tcp"]};
  const udp = {...block,network:"udp"};
  assert.doesNotThrow(() => check([previousOwner,alternate,tcp,{...restricted,network:"tcp"},udp,restricted]));
  assert.throws(() => check([previousOwner,tcp,{...restricted,network:"udp"},udp]),{code:"router_fixed_routes_changed"});
  assert.throws(() => check([{...block,network:"tcp, udp"}]),{code:"router_fixed_routes_changed"});
  assert.throws(() => check([{...block,ip:["203.0.113.42/32"]}]),{code:"router_fixed_routes_changed"});
  assert.throws(() => check([{...restricted,user:["regexp:.*"]},block]),{code:"router_fixed_routes_changed"});
  assert.throws(() => check([{...block,OutboundTag:"direct"},block]),{code:"router_fixed_routes_changed"});
});

test("router HTTP planner returns all six routes with device activation pending", async () => {
  await withFixture(async ({ db, app, headers, user, payload, provision, sim, relayIds, exitIds }) => {
    assert.equal((await app.inject({ method: "POST", url: endpoint, payload })).statusCode, 401);
    assert.equal((await app.inject({ method: "POST", url: endpoint, payload,
      headers: { cookie: user.cookie, "x-csrf-token": user.csrfToken } })).statusCode, 403);
    const url = await app.listen({ host: "127.0.0.1", port: 0 });
    const send = () => fetch(url + endpoint, {
      method: "POST", headers: { ...headers, "content-type": "application/json" },
      body: JSON.stringify(payload),
    });
    const [first, second] = await Promise.all([send(), send()]);
    const result = [first, second].find((reply) => reply.status === 200);
    assert.ok(result, `unexpected HTTP statuses: ${first.status}, ${second.status}`);
    const duplicate = [first, second].find((reply) => reply !== result);
    const data = await result.json();
    if (duplicate?.status === 200) {
      const replay = await duplicate.json();
      assert.equal(replay.account.id,data.account.id);
      assert.equal(replay.routerHandoff.slotGeneration,data.routerHandoff.slotGeneration);
    } else {
      assert.equal(duplicate?.status,409);
      await duplicate?.arrayBuffer();
    }
    assert.equal(data.preflightStatus, "verified");
    assert.equal(data.deliveryStatus, "pending");
    assert.equal(data.subscriptionUrl, null);
    assert.equal(data.clashSubscriptionUrl, null);
    assert.deepEqual(data.createdLegs, []);
    assert.deepEqual(data.routerHandoff.live.map((row: { path: string }) => row.path), ["R1E1", "R2E1", "R1E2", "R2E2"]);
    assert.deepEqual(data.routerHandoff.dailyOverseas.map((row: { exitId: number; relayId: number }) =>
      [row.exitId, row.relayId]), [[exitIds[0], relayIds[1]], [exitIds[0], relayIds[0]]]);
    assert.deepEqual(data.routerHandoff.startupPolicy, ROUTER_STARTUP_POLICY);
    assert.deepEqual(data.routerHandoff.peerSlots.map((peer: {role: string; cidr: string}) => peer.role),
      ["e1_business","e1_probe","e2_business"]);
    assert.equal(new Set(data.routerHandoff.peerSlots.map((peer: {cidr: string}) => peer.cidr)).size,3);
    assert.equal(data.routerHandoff.blueprint.source, "user_tested_blueprint");
    assert.equal(data.routerHandoff.blueprint.format, "openwrt_router_binding_manifest");
    assert.deepEqual(data.routerHandoff.blueprint.roleIds, {
      R1: relayIds[0], R2: relayIds[1], E1: exitIds[0], E2: exitIds[1],
    });
    assert.match(data.routerHandoff.blueprint.revision, /^[0-9a-f]{64}$/);
    assert.equal(Object.keys(data.routerHandoff.blueprint.componentSha256).length, 5);
    assert.equal(data.routerHandoff.blueprint.requiredDeviceInputs.includes("trusted_device_assignment"), true);
    const templates = data.routerHandoff.blueprint.templateExport;
    assert.equal(templates.status, "trusted_binding_required");
    assert.equal(templates.executable, false);
    assert.equal(templates.files.length, 5);
    assert.equal(templates.missingBindings.includes("R1_LIVE_E1_UUID"), true);
    assert.equal(templates.missingBindings.includes("E2_SERVER_PUBKEY"), true);
    assert.equal(templates.missingBindings.includes("PRIVATE_RUNTIME_DIRECTORY"), true);
    assert.deepEqual(
      [templates.verifiedConnections.R1_TRANSPORT_HOST, templates.verifiedConnections.R2_TRANSPORT_HOST],
      [payload.routerTopology.confirmedIps.primaryRelay, payload.routerTopology.confirmedIps.secondaryRelay],
    );
    const transport = db.prepare(
      "SELECT connect_host,connect_port FROM residential_exits WHERE exit_class='wg_carrier' AND egress_ip=?",
    );
    const primaryCarrier = transport.all(payload.routerTopology.confirmedIps.primaryExit)[0] as { connect_host: string; connect_port: number };
    const standbyCarrier = transport.all(payload.routerTopology.confirmedIps.standbyExit)[0] as { connect_host: string; connect_port: number };
    const carrier = JSON.parse(templates.files.find((file: {component: string}) => file.component === "carrierMapping").body);
    assert.deepEqual(carrier.inbounds.map((inbound: {settings: {address: string; port: number}}) =>
      [inbound.settings.address, inbound.settings.port]), [
      [primaryCarrier.connect_host, primaryCarrier.connect_port],
      [primaryCarrier.connect_host, primaryCarrier.connect_port],
      [standbyCarrier.connect_host, standbyCarrier.connect_port],
      [standbyCarrier.connect_host, standbyCarrier.connect_port],
    ]);
    assert.deepEqual(carrier.outbounds.map((outbound: {settings: {vnext: {address: string; port: number}[]}}) =>
      [outbound.settings.vnext[0]!.address, outbound.settings.vnext[0]!.port]), [
      [payload.routerTopology.confirmedIps.primaryRelay, 443], [payload.routerTopology.confirmedIps.secondaryRelay, 443],
      [payload.routerTopology.confirmedIps.primaryRelay, 443], [payload.routerTopology.confirmedIps.secondaryRelay, 443],
    ]);
    assert.deepEqual(carrier.routing.rules.map((rule: {inboundTag: string[]; outboundTag: string}) =>
      [rule.inboundTag[0], rule.outboundTag]), carrier.inbounds.map((inbound: {tag: string}, index: number) =>
      [inbound.tag, carrier.outbounds[index].tag]));
    const allowedAddresses = new Set(["127.0.0.1", "0.0.0.0", ...Object.values(payload.routerTopology.confirmedIps),
      primaryCarrier.connect_host, standbyCarrier.connect_host]);
    for (const file of templates.files) {
      assert.equal(file.sourceSha256, data.routerHandoff.blueprint.componentSha256[file.component]);
      assert.equal(file.templateSha256, createHash("sha256").update(file.body).digest("hex"));
      assert.equal(file.name.endsWith(".template"), true);
      assert.equal(/\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b/i.test(file.body), false);
      const addresses = file.body.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) ?? [];
      assert.ok(addresses.every((address: string) => allowedAddresses.has(address)), "unexpected literal address in template");
    }
    const scopedCredentials = db.prepare("SELECT client_uuid,sub_id FROM traffic_account_bindings WHERE account_id=?")
      .all(data.account.id) as { client_uuid: string; sub_id: string }[];
    assert.equal(scopedCredentials.length, 6);
    const responseBody = JSON.stringify(data);
    for (const { client_uuid, sub_id } of scopedCredentials) {
      assert.ok(!responseBody.includes(client_uuid) && !responseBody.includes(sub_id), "router credential in provisioning response");
    }
    assert.ok(data.account.bindings.every((binding: object) => !("clientUuid" in binding) && !("subId" in binding)));

    const overview = await fetch(url + "/api/admin/traffic/overview", { headers });
    assert.equal(overview.status, 200);
    const savedAccount = (await overview.json()).accounts.find((item: { id: number }) => item.id === data.account.id);
    assert.deepEqual(savedAccount.routerActivation, { status: "pending", identity: data.routerHandoff.activation });
    assert.ok([4,8].includes(sim.proof.filter((check) => check.method === "wg").length));
    assert.deepEqual([...new Set(sim.proof.filter((check) => check.method === "http").map((check) => check.exit))],
      [ROUTER_FIXTURE_IPS[0]]);
    assert.equal(sim.added.filter((client) => client.enabledAtCreation).length, 0);
    assert.equal(sim.added.filter((client) => client.flow === "").length, 2);
    assert.equal(count(db, "traffic_account_bindings"), 6);
    assert.equal(count(db, "residential_exit_node_mounts"), 6);
    for (const [url, clients] of sim.nodes) {
      const template = sim.templates.get(url)!;
      const topology = parseXrayResidentialTopology(template.xraySettingJson);
      for (const client of clients) {
        const route = topology.resolveClient({ inboundPort: 443, clientEmail: client.clientEmail });
        assert.equal(route.routeStatus, "routed");
        assert.equal(route.isWgCarrierOnly, !client.clientEmail.endsWith("-daily"));
        assert.equal(client.enabled,false);
      }
    }
    assert.equal(data.account.bindings.every((row: { excludeFromSub: boolean }) => row.excludeFromSub), true);
    const replay = await provision();
    assert.equal(replay.statusCode,200);
    assert.equal(replay.json().routerHandoff.activation.deliveryId,data.routerHandoff.activation.deliveryId);
    assert.equal(sim.added.length,6);
    const reselected = await provision({ routerTopology: { ...payload.routerTopology, requestId: randomUUID() } });
    assert.equal(reselected.statusCode, 409);
    assert.equal(count(db, "traffic_accounts"), 1);
  });
});

async function startIsolatedFixedPeerPanel(scope: XuiLocalRouterPeerScope, panel: string, core: string) {
  assert.ok(isAbsolute(panel) && isAbsolute(core));
  const dir = mkdtempSync(join(realpathSync(tmpdir()),"nsp-router-paired-peer-"));
  const listener = createServer();
  listener.listen(0,"127.0.0.1");
  await once(listener,"listening");
  const address = listener.address();
  assert.ok(address && typeof address !== "string");
  await new Promise<void>((resolve,reject) => listener.close((error) => error ? reject(error) : resolve()));
  mkdirSync(join(dir,"bin"),{mode:0o700});
  const localCore = join(dir,"bin","xray-darwin-arm64");
  copyFileSync(core,localCore);
  chmodSync(localCore,0o700);
  const scopePath = join(dir,"scope.json");
  writeFileSync(scopePath,JSON.stringify(scope),{flag:"wx",mode:0o600});
  const env = {...process.env,XUI_DB_TYPE:"sqlite",XUI_LOG_LEVEL:"error",XUI_DB_FOLDER:dir,
    XUI_LOG_FOLDER:dir,XUI_BIN_FOLDER:join(dir,"bin"),XUI_ROUTER_WG_LOCAL_SCOPE:scopePath,HOME:dir,TMPDIR:dir};
  const settings = spawnSync(panel,["setting","-port",String(address.port),"-listenIP","127.0.0.1",
    "-webBasePath","/lab/","-getApiToken"],{cwd:dir,env,encoding:"utf8",timeout:10_000});
  const apiToken = /apiToken:\s*(\S+)/.exec(settings.stdout ?? "")?.[1];
  if (settings.status!==0 || !apiToken) {
    rmSync(dir,{recursive:true,force:true});
    throw new Error("private 3X auth initialization failed");
  }
  const auth = {baseUrl:`http://127.0.0.1:${address.port}/lab`,apiToken};
  const state = new DatabaseSync(join(dir,"x-ui.db"));
  try {
    for (const [key,value] of Object.entries({subEnable:"false",tgBotEnable:"false"})) {
      state.prepare("DELETE FROM settings WHERE key=?").run(key);
      state.prepare("INSERT INTO settings(key,value) VALUES(?,?)").run(key,value);
    }
  } finally { state.close(); }
  const server = spawn(panel,["run"],{cwd:dir,env,detached:true,stdio:["ignore","pipe","pipe"]});
  let category = "none";
  for (const stream of [server.stdout,server.stderr]) stream.on("data",(data: Buffer) => {
    const text = data.toString();
    if (/address already in use/i.test(text)) category = "bind_conflict";
    else if (/permission denied|operation not permitted/i.test(text)) category = "permission";
    else if (/panic/i.test(text)) category = "panic";
  });
  const stop = async () => {
    if (server.exitCode === null && server.pid) {
      const exited = once(server,"exit");
      try { process.kill(-server.pid,"SIGTERM"); } catch {}
      const timer = setTimeout(() => {
        try { process.kill(-server.pid!,"SIGKILL"); } catch {}
      },3_000);
      try { await exited; } finally { clearTimeout(timer); }
    }
    rmSync(dir,{recursive:true,force:true});
  };
  try {
    for (let index=0;index<80;index++) {
      if (server.exitCode !== null) break;
      try {
        const result = await fetch(auth.baseUrl+"/panel/api/inbounds/list",{
          headers:{authorization:`Bearer ${apiToken}`},signal:AbortSignal.timeout(500),
        });
        if (result.ok) return {auth,stop};
      } catch {}
      await new Promise((resolve) => setTimeout(resolve,75));
    }
    throw new Error("private 3X panel not ready: "+category);
  } catch (error) {
    await stop();
    throw error;
  }
}

test("fixed peers stay local through claim, then exact paired keys install before trial", async () => {
  await withAuthenticationDatabase(async (db) => {
    const panel = process.env.NSP_TEST_PAIRED_PEER_3X;
    const core = process.env.NSP_TEST_PAIRED_PEER_XRAY;
    assert.equal(Boolean(panel),Boolean(core));
    if (panel) assert.equal(process.platform,"darwin");
    const authorities = new Map<XuiLocalRouterPeerScope["role"],XuiNodeAuth>();
    const localNodes: Awaited<ReturnType<typeof startIsolatedFixedPeerPanel>>[] = [];
    let proof: RouterPeerPairingProof | null = null;
    let pairingReads = 0;
    let trialCalls = 0;
    const {app,headers,provision,payload,sim} = await createSetup(db,true,undefined,() => TEST_NOW,true,(fixture) => {
      const slot = fixture.xuiClient.routerSlotRuntime!;
      slot.readPairedDeviceKeys = async () => { pairingReads++; return proof; };
      if (panel && core) {
        const http = new HttpXuiClient({allowLocalLoopback:true,nativeLocalFixedPeer:true,routerSlotRuntime:slot,
          localFixedPeerAuthority: async (generation,peer) => generation === proof?.generation
            ? authorities.get(peer.role) ?? null : null});
        Object.assign(fixture.xuiClient,{routerSlotRuntime:http.routerSlotRuntime});
      }
      return {authorizeDeviceTransport:()=>true,runtime:{
        prepareDeviceBundle:prepareRouterDevicePreflightBundle,
        async inspect(scope) {
          return {...scope,requestId:null,observedAt:TEST_NOW.toISOString(),terminal:true,safeToContinue:true,noSharedRestart:true,
            legs:scope.legs.map((leg) => ({...leg,rawUp:28_672,rawDown:0,mode:"closed",drained:true,
              independentReachability:false,independentTrafficBlocked:true}))};
        },
        async apply() {trialCalls++; throw new Error("test keeps the whole trial disabled");},
      }};
    });
    try {
      const opened = await provision();
      assert.equal(opened.statusCode,200,opened.body);
      const result = opened.json();
      const account = result.account;
      const lease = byRouterRequest(db,payload.routerTopology.requestId)!;
      const plan = routerBindingPlan(lease);
      const ops = `/api/admin/traffic/accounts/${account.id}/router-delivery/`;
      const admin = (action: string, data: object) => app.inject({method:"POST",url:ops+action,headers,
        payload:{configurationVersion:account.routerDelivery.configurationVersion,...data}});
      const applied = () => db.prepare("SELECT operation,state FROM router_slot_operations WHERE generation=? AND operation LIKE 'add_peer:%' ORDER BY operation").all(lease.generation);
      assert.equal(plan.peers.length,3);
      assert.equal(db.prepare("SELECT 1 FROM router_slot_claims WHERE generation=? AND kind='peer'").all(lease.generation).length,3);
      assert.deepEqual(applied(),[]);
      assert.equal(sim.peers.size,0);
      const token = randomBytes(32).toString("hex");
      assert.equal((await admin("assign_device",{deviceCommitment:createHash("sha256").update(token).digest("hex")})).statusCode,200);
      const received = await app.inject({method:"POST",url:`/api/router-deliveries/${account.routerDelivery.deliveryId}/claim`,
        headers:{authorization:`Bearer ${token}`},payload:{}});
      assert.equal(received.statusCode,200,received.body);
      const claim = received.json();
      assert.equal(JSON.parse(claim.content).executionAllowed,false);
      assert.deepEqual(applied(),[]);
      assert.equal(pairingReads,0);
      const missing = await admin("trial_start",{requestId:randomUUID()});
      assert.equal(missing.json().error.code,"router_peer_pairing_unproven",missing.body);
      assert.equal(readRouterDelivery(db,account.id)?.state.phase,"claimed");
      assert.deepEqual(applied(),[]);
      const gen = claim.generation as number;
      const keys = {e1_business:randomBytes(32).toString("base64"),e1_probe:randomBytes(32).toString("base64"),
        e2_business:randomBytes(32).toString("base64")};
      proof = {generation:gen,deviceId:randomUUID(),deliveryId:claim.deliveryId,configurationVersion:claim.configurationVersion,
        bundleSha256:claim.sha256,challengeSha256:createHash("sha256").update(claim.challenge).digest("hex"),keys};
      const wrong = await admin("trial_start",{requestId:randomUUID()});
      assert.equal(wrong.json().error.code,"router_peer_pairing_unproven",wrong.body);
      assert.deepEqual(applied(),[]);
      proof = {...proof,deviceId:claim.deviceId};
      if (panel && core) for (const peer of plan.peers) {
        const scope = {generation:gen,role:peer.role,cidr:peer.cidr,serverAddress:peer.serverAddress,
          clientAddress:peer.clientAddress,publicKey:keys[peer.role]};
        const owned = await startIsolatedFixedPeerPanel(scope,panel,core);
        authorities.set(peer.role,owned.auth);
        localNodes.push(owned);
      }
      if (panel) {
        for (const peer of plan.peers) {
          const owned = {...peer,devicePublicKey:keys[peer.role]};
          const initial = await sim.xuiClient.routerSlotRuntime!.readPairedPeer!(gen,owned);
          assert.equal(initial,null);
        }
      }
      const tested = await admin("trial_start",{requestId:randomUUID()});
      assert.equal(tested.statusCode,200,JSON.stringify({error:tested.json().error,operations:applied()}));
      assert.equal(tested.json().delivery.phase,"trial_starting");
      assert.equal(trialCalls,1);
      assert.deepEqual(applied().map((row) => (row as {state:string}).state),["applied","applied","applied"]);
      assert.equal(routerBindingPlan(byRouterRequest(db,payload.routerTopology.requestId)!).pairedPeers?.deviceId,claim.deviceId);
      if (panel) {
        assert.equal(sim.peers.size,0);
        const native = sim.xuiClient.routerSlotRuntime!;
        const paired = routerBindingPlan(byRouterRequest(db,payload.routerTopology.requestId)!).pairedPeers!;
        for (const peer of paired.peers) {
          assert.deepEqual(await native.readPairedPeer!(gen,peer),peer);
        }
      }
    } finally {
      await app.close();
      for (const local of localNodes.reverse()) await local.stop();
    }
  });
});

test("normal authenticated onboarding claims once, separates trial usage, and resumes formal activation with the original six baselines", async () => {
  await withAuthenticationDatabase(async (db) => {
    let clock = TEST_NOW;
    let mode: "closed" | "trial" | "open" = "closed";
    let openedLegs = 0;
    let interruptions = 0;
    let writes = 0;
    let bundleReads = 0;
    let trialRequest = "";
    let quietMs = 0;
    let terminalRaw = 28_672;
    let skipIndependentTrial = true;
    let wrongWitness = false;
    let witnessedAt = "";
    const time = () => clock;
    const setup = await createSetup(db,true,undefined,time,true,(sim) => {
      const runtime: RouterOnboardingRuntime = {
        async prepareDeviceBundle(scope) {
          bundleReads++;
          const content = JSON.stringify({model:"XR30",synthetic:true,configurationVersion:scope.configurationVersion});
          return {...scope,content,sha256:createHash("sha256").update(content).digest("hex")};
        },
        async inspect(scope,op) {
          return {...scope,requestId:op?.requestId ?? null,observedAt:clock.toISOString(),
            terminal:!op || op.command !== "activate" || openedLegs === 6,safeToContinue:true,noSharedRestart:true,
            completedAt:op ? clock.toISOString() : undefined,
            legs:scope.legs.map((leg,index) => ({bindingId:leg.bindingId,clientUuid:leg.clientUuid,
              relayId:leg.relayId,exitId:leg.exitId,
              rawUp:index === 0 ? terminalRaw : 28_672,rawDown:0,
              mode:op?.command === "activate" && index >= openedLegs ? "closed" : mode,
              independentReachability:mode === "open",independentTrafficBlocked:mode === "closed",drained:mode === "closed"})),
            ...(op?.command === "trial_start" ? {boundedTrial:{deadlineAt:op.deadlineAt,combinedRawByteLimit:100*1024**2,
              enforcedAtExecutor:true as const,controlledTargetsOnly:true as const}} : {}),
            ...(op?.command === "trial_close" && !skipIndependentTrial ? {independentTrial:
              {requestId:trialRequest,verifiedAt:witnessedAt,bundleSha256:scope.claimedEvidence!.bundleSha256,
                challengeSha256:scope.claimedEvidence!.challengeSha256,legs:scope.legs.map((leg,index) => ({
                  ...leg,observedAt:witnessedAt,nonceSha256:wrongWitness && index===0 ? "0".repeat(64)
                    : scope.claimedEvidence!.laneChallengeDigests.find((challenge) => challenge.bindingId === leg.bindingId)!.sha256,
                }))}} : {}),
            verifiedQuietMs:quietMs};
        },
        async apply(_scope,op,limits) {
          writes++;
          if (op.command === "trial_start") {
            assert.equal(limits.trialBytes,100*1024**2);
            assert.equal(limits.trialDeadline,op.deadlineAt);
            trialRequest = op.requestId;
            mode = "trial";
          }
          if (op.command === "trial_close" || op.command === "stop") mode = "closed";
          if (op.command === "activate" && interruptions++ < 2) {
            assert.equal(op.baselines.some((b) => b.rawUp === terminalRaw),true);
            openedLegs = interruptions * 3;
            mode = "open";
            throw new Error("synthetic transport exited after its scoped writes");
          }
          if (op.command === "activate" || op.command === "resume") {
            openedLegs = 6;
            mode = "open";
          }
          for (const clients of sim.nodes.values()) {
            clients.forEach((client,index) => {clients[index] = {...client,enabled:mode !== "closed"};});
          }
        },
      };
      return {runtime,authorizeDeviceTransport:(request) =>
        request.ip === "127.0.0.1" && request.headers["x-test-device-channel"] === "trusted-synthetic-ingress"};
    });
    const {app,headers,provision,sim,user} = setup;
    try {
      const origin = await app.listen({host:"127.0.0.1",port:0});
      const created = await provision();
      assert.equal(created.statusCode,200,created.body);
      const result = created.json();
      const accountId = result.account.id as number;
      const initial = result.account.routerDelivery;
      const config = initial.configurationVersion;
      const ops = `/api/admin/traffic/accounts/${accountId}/router-delivery/`;
      const device = `/api/router-deliveries/${initial.deliveryId}/`;
      const post = (url:string,body:object,head:Record<string,string>) => fetch(origin+url,{
        method:"POST",headers:{...head,"content-type":"application/json"},body:JSON.stringify(body),
      });
      const admin = async (action:string,body:object = {},head = headers) => {
        const response = await post(ops+action,{configurationVersion:config,...body},head);
        return {status:response.status,body:await response.json()};
      };
      const token = "34".repeat(32);
      const commitment = createHash("sha256").update(token).digest("hex");
      const deviceHeaders = {authorization:`Bearer ${token}`,"x-test-device-channel":"trusted-synthetic-ingress"};
      assert.equal((await admin("assign_device",{deviceCommitment:commitment},{cookie:user.cookie,"x-csrf-token":user.csrfToken})).status,403);
      assert.equal((await admin("assign_device",{deviceCommitment:commitment})).body.delivery.phase,"assigned");
      assert.equal((await post(device+"claim",{},{authorization:`Bearer ${token}`})).status,403);
      assert.equal((await post(device+"claim",{},{...deviceHeaders,authorization:`Bearer ${"56".repeat(32)}`})).status,403);
      const response = await post(device+"claim",{},deviceHeaders);
      assert.equal(response.status,200);
      const claim = await response.json();
      assert.equal(createHash("sha256").update(claim.content).digest("hex"),claim.sha256);
      assert.equal(claim.model,"XR30");
      assert.equal(claim.legs.length,6);
      assert.equal((await post(device+"claim",{},deviceHeaders)).status,409);
      assert.equal(bundleReads,1);
      assert.equal((await admin("trial_start",{requestId:randomUUID()})).body.delivery.phase,"testing");
      const report = {deviceId:claim.deviceId,generation:claim.generation,configurationVersion:claim.configurationVersion,
        bundleSha256:claim.sha256,challenge:claim.challenge,legs:claim.legs.map((leg: {bindingId:number}) => ({
          ...leg,reachable:true,nonce:claim.laneChallenges.find((challenge: {bindingId:number}) => challenge.bindingId===leg.bindingId).nonce,
        }))};
      assert.equal((await post(device+"receipt",{...report,configurationVersion:"0".repeat(64)},deviceHeaders)).status,409);
      assert.equal((await post(device+"receipt",{...report,bundleSha256:"0".repeat(64)},deviceHeaders)).status,409);
      assert.equal((await post(device+"receipt",{...report,legs:[{...report.legs[0],nonce:"0".repeat(64)}]},deviceHeaders)).status,409);
      assert.equal((await (await post(device+"receipt",{...report,legs:report.legs.slice(0,2)},deviceHeaders)).json()).delivery.reportedLegs,2);
      assert.equal((await (await post(device+"receipt",report,deviceHeaders)).json()).delivery.reportedLegs,6);
      witnessedAt = clock.toISOString();
      assert.equal((await post(device+"receipt",report,deviceHeaders)).status,409);
      const used = () => db.prepare("SELECT cycle_used_2x_bytes AS used FROM traffic_accounts WHERE id=?").all(accountId);
      const mounted = [...sim.nodes.values()][0]!;
      const route = mounted[0]!;
      const MB = 1024**2;
      terminalRaw += 100*MB;
      mounted[0] = {...route,rawUp:terminalRaw,rawCountersVerified:true};
      clock = new Date(clock.getTime()+15_000);
      await runTrafficPollTick({database:db,encKeyring:TOKEN_KEYRING,xuiClient:sim.xuiClient,now:time});
      assert.deepEqual(used(),[{used:0}]);
      const closeId = randomUUID();
      assert.equal((await admin("trial_close",{requestId:closeId})).body.delivery.phase,"trial_closing");
      skipIndependentTrial = false;
      wrongWitness = true;
      assert.equal((await admin("trial_close",{requestId:closeId})).body.delivery.phase,"trial_closing");
      wrongWitness = false;
      const closed = await admin("trial_close",{requestId:closeId});
      assert.equal(closed.body.delivery.phase,"awaiting_signoff");
      assert.equal(closed.body.delivery.trialRawBytes,100*MB);
      assert.ok([...sim.nodes.values()].flat().every((client) => !client.enabled));
      const authorizeId = randomUUID();
      assert.equal((await admin("activate",{requestId:authorizeId})).body.delivery.phase,"activating");
      assert.equal(openedLegs,3);
      assert.equal((await admin("activate",{requestId:randomUUID()})).status,409);
      const filename = (db.pragma("database_list") as {file:string}[])[0]!.file;
      const reopened = openAndVerifyDatabase(filename);
      try {
        const persisted = readRouterDelivery(reopened,accountId)!;
        assert.equal(persisted.state.phase,"activating");
        assert.equal(persisted.state.operation?.requestId,authorizeId);
        assert.ok(persisted.state.operation?.baselines.some((b) => b.rawUp === terminalRaw));
      } finally {reopened.close();}
      assert.equal((await admin("activate",{requestId:authorizeId})).body.delivery.phase,"activating");
      assert.equal(openedLegs,6);
      const active = await admin("activate",{requestId:authorizeId});
      assert.equal(active.body.delivery.phase,"active");
      assert.equal((await admin("activate",{requestId:authorizeId})).body.delivery.activatedAt,active.body.delivery.activatedAt);
      assert.equal(writes,4);
      const binding = db.prepare("SELECT node_id FROM traffic_account_bindings WHERE account_id=? ORDER BY id LIMIT 1")
        .all(accountId)[0] as {node_id:number};
      db.prepare("UPDATE xui_nodes SET billing_multiplier=2 WHERE id=?").run(binding.node_id);
      mounted[0] = {...mounted[0]!,rawUp:terminalRaw+50*MB,rawCountersVerified:true};
      clock = new Date(clock.getTime()+30_000);
      await runTrafficPollTick({database:db,encKeyring:TOKEN_KEYRING,xuiClient:sim.xuiClient,now:time});
      clock = new Date(clock.getTime()+30_000);
      await runTrafficPollTick({database:db,encKeyring:TOKEN_KEYRING,xuiClient:sim.xuiClient,now:time});
      assert.deepEqual(used(),[{used:100*MB}]);
      assert.equal((await admin("stop",{requestId:randomUUID()})).body.error.code,"router_delivery_offair_unproven");
      quietMs = 600_000;
      clock = new Date(clock.getTime()+601_000);
      // A quiet assertion cannot override old on-box routing/stream evidence.
      assert.equal((await admin("stop",{requestId:randomUUID()})).body.error.code,"router_delivery_offair_unproven");
      terminalRaw += 50*MB;
      for (let index=0; index<4; index++) {
        clock = new Date(clock.getTime()+15_000);
        await runTrafficPollTick({database:db,encKeyring:TOKEN_KEYRING,xuiClient:sim.xuiClient,now:time});
      }
      const stopId = randomUUID();
      const stopped = await admin("stop",{requestId:stopId});
      assert.equal(stopped.body.delivery.phase,"stopped",JSON.stringify(stopped));
      assert.ok([...sim.nodes.values()].flat().every((client) => !client.enabled));
      const resumed = await admin("resume",{requestId:randomUUID()});
      assert.equal(resumed.body.delivery.phase,"active",JSON.stringify(resumed));
      assert.equal(resumed.body.delivery.activatedAt,active.body.delivery.activatedAt);
      assert.deepEqual(used(),[{used:100*MB}]);
      assert.equal((await admin("stop",{requestId:stopId})).body.error.code,"router_delivery_request_reused");
      const overview = await (await fetch(origin+"/api/admin/traffic/overview",{headers})).json();
      assert.equal(overview.accounts.find((a: {id:number}) => a.id === accountId).routerDelivery.phase,"active");
      assert.doesNotMatch(JSON.stringify(overview),new RegExp(commitment));
    } finally {await app.close();}
  });
});

test("isolated six-path receipt binds the exact package and lanes but cannot start a formal trial", async () => {
  await withAuthenticationDatabase(async (db) => {
    const {app,headers,provision} = await createSetup(db,true,undefined,() => TEST_NOW,true,() => ({
      prepareDeviceBundle:prepareRouterDevicePreflightBundle,authorizeDeviceTransport:() => true,
    }));
    try {
      const opened = await provision();
      assert.equal(opened.statusCode,200,opened.body);
      const {account} = opened.json();
      const s = account.routerDelivery;
      const token = "67".repeat(32);
      const assign = await app.inject({method:"POST",url:`/api/admin/traffic/accounts/${account.id}/router-delivery/assign_device`,headers,
        payload:{configurationVersion:s.configurationVersion,deviceCommitment:createHash("sha256").update(token).digest("hex")}});
      assert.equal(assign.statusCode,200,assign.body);
      const claim = await app.inject({method:"POST",url:`/api/router-deliveries/${s.deliveryId}/claim`,headers:{authorization:`Bearer ${token}`}});
      assert.equal(claim.statusCode,200,claim.body);
      const c = claim.json();
      const legs = c.legs.map((leg: {bindingId:number}) => ({...leg,
        clientUuid:(db.prepare("SELECT client_uuid FROM traffic_account_bindings WHERE id=?").all(leg.bindingId)[0] as {client_uuid:string}).client_uuid,
        nonceSha256:createHash("sha256").update(c.laneChallenges.find((v:{bindingId:number}) => v.bindingId===leg.bindingId).nonce).digest("hex"),
        observedAt:TEST_NOW.toISOString(),
      }));
      const proof = {generation:c.generation,deviceId:c.deviceId,configurationVersion:c.configurationVersion,
        bundleSha256:c.sha256,challenge:c.challenge,legs};
      assert.throws(() => recordIsolatedRouterPaths(db,s.deliveryId,token,
        {...proof,legs:[{...legs[0],relayId:1000},...legs.slice(1)]},TEST_NOW),{code:"router_device_report_unbound"});
      const verified = recordIsolatedRouterPaths(db,s.deliveryId,token,proof,TEST_NOW);
      assert.equal(verified.phase,"claimed");
      assert.equal(verified.isolatedVerifiedLegs,6);
      assert.equal(verified.reportedLegs,0);
      assert.equal(verified.activatedAt,null);
      assert.throws(() => recordIsolatedRouterPaths(db,s.deliveryId,token,proof,TEST_NOW),{code:"router_device_report_unbound"});
    } finally {await app.close();}
  });
});

test("blueprint bodies leave unknown transports pending and can be checked offline with synthetic bindings", () => {
  const exportData = routerBlueprintTemplateExport({
    R1: { host: "203.0.113.20", port: 443 },
    R2: { host: "invalid host; echo no", port: null },
    E1: { host: "198.51.100.31", port: 51820 },
    E2: { host: null, port: null },
  });
  assert.equal(exportData.status, "trusted_binding_required");
  assert.equal(exportData.executable, false);
  for (const name of ["R2_TRANSPORT_HOST", "R2_TRANSPORT_PORT", "E2_CARRIER_HOST", "E2_CARRIER_PORT"]) {
    assert.ok(exportData.missingBindings.includes(name));
  }
  assert.ok(exportData.files.every((file) => !file.body.includes("invalid host")));
  const syntheticValue = (binding: string) => {
    if (binding.endsWith("_PORT") || binding === "LIVE_POLICY_TABLE") {
      return binding === "LIVE_POLICY_TABLE" ? "101" : binding.endsWith("_CARRIER_PORT") ? "51820" : "443";
    }
    if (binding.endsWith("_UUID")) return "00000000-0000-4000-8000-000000000001";
    if (binding.endsWith("_PUBKEY")) return Buffer.alloc(32, 7).toString("base64");
    if (binding.endsWith("_SHORTID")) return "3a";
    if (binding.endsWith("_INTERFACE") || binding === "ROUTER_WAN_IF") return `wg-${binding.toLowerCase().slice(0, 8)}`;
    if (binding.endsWith("_PATH") || binding === "PRIVATE_RUNTIME_DIRECTORY") return "/tmp/isolated-blueprint";
    if (binding === "LIVE_CLIENT_CIDR") return "198.18.0.0/24";
    if (binding === "NFT_GUARD_TABLE") return "test_blueprint_guard";
    if (binding.endsWith("_SNI")) return "example.invalid";
    return "192.0.2.14";
  };
  for (const file of exportData.files) {
    const completed = file.body
      .replace(/"@@([A-Z][A-Z0-9_]+_PORT)@@"/g, (_, key: string) => syntheticValue(key))
      .replace(/@@([A-Z][A-Z0-9_]+)@@/g, (_, key: string) => syntheticValue(key));
    assert.equal(completed.includes("@@"), false);
    if (file.syntax === "json") {
      const native = JSON.parse(completed);
      assert.equal(native.inbounds.length, 4);
      assert.equal(native.outbounds.length, 4);
      assert.equal(native.routing.rules.length, 4);
    } else {
      assert.equal(spawnSync("/bin/sh", ["-n"], { input: completed }).status, 0, file.name);
    }
  }
});

test("authenticated HTTP readback confirms only current complete evidence from the internal device observer", async () => {
  await withAuthenticationDatabase(async (db) => {
    let observation: Awaited<ReturnType<ReadRouterDeviceObservation>> = null;
    const observedPlans: Parameters<ReadRouterDeviceObservation>[0][] = [];
    let waitForObservation: ((signal: AbortSignal) => Promise<void>) | undefined;
    let observerRejects = false;
    let clock = TEST_NOW;
    const setup = await createSetup(db, true, async (plan, signal) => {
      observedPlans.push(plan);
      if (observerRejects) throw new Error("fixture cannot reach trusted observation");
      await waitForObservation?.(signal);
      return observation;
    }, () => clock);
    const { app, headers, payload } = setup;
    try {
      const origin = await app.listen({ host: "127.0.0.1", port: 0 });
      const overview = "/api/admin/traffic/overview";
      const anonymous = await fetch(origin + overview);
      assert.equal(anonymous.status, 401);
      await anonymous.arrayBuffer();
      assert.equal(observedPlans.length, 0);

      const created = await fetch(origin + endpoint, {
        method: "POST", headers: { ...headers, "content-type": "application/json" },
        body: JSON.stringify({ ...payload, deliveryStatus: "ready", routerActivation: { status: "confirmed" },
          deviceReceipt: { deviceId: "synthetic-untrusted-admin-body", applied: true, verifiedPaths: 6 } }),
      });
      assert.equal(created.status, 200);
      const result = await created.json();
      // A pre-onboarding account retains the existing observational workflow.
      db.prepare("DELETE FROM traffic_control_events WHERE account_id=? AND event_type=?")
        .run(result.account.id,ROUTER_DELIVERY_EVENT);
      assert.equal(result.deliveryStatus, "pending");
      assert.equal(result.routerHandoff.live.length, 4);
      assert.equal(result.routerHandoff.dailyOverseas.length, 2);
      const getActivation = async () => {
        const response = await fetch(origin + overview, { headers });
        assert.equal(response.status, 200);
        const body = await response.json();
        return body.accounts.find((account: {id: number}) => account.id === result.account.id).routerActivation;
      };
      assert.deepEqual(await getActivation(), { status: "pending", identity: result.routerHandoff.activation });
      assert.equal(observedPlans.length,0);
      // Model an already enabled account to keep testing the existing observer.
      db.prepare("UPDATE traffic_account_bindings SET remote_enabled=1 WHERE account_id=?").run(result.account.id);
      await getActivation();
      const plan = observedPlans.at(-1);
      assert.ok(plan);
      assert.equal(plan.accountId, result.account.id);
      assert.equal(plan.deliveryId, result.routerHandoff.activation.deliveryId);
      assert.ok(plan.blueprintRevision);
      assert.equal(plan.blueprintRevision, result.routerHandoff.blueprint.revision);
      const known = {
        blueprintRevision: plan.blueprintRevision,
        accountId: plan.accountId, deliveryId: plan.deliveryId, configurationVersion: plan.configurationVersion,
        deviceId: "synthetic-trusted-observer-device",
      };
      const deadline = new Date(TEST_NOW.getTime() + 60_000).toISOString();
      const past = new Date(TEST_NOW.getTime() - 1).toISOString();
      const valid = {
        assignment: { ...known, assignedAt: past, expiresAt: deadline },
        receipt: { ...known, appliedAt: TEST_NOW.toISOString(), verifiedAt: TEST_NOW.toISOString(),
          expiresAt: deadline, legs: plan.legs.map((leg) => ({ ...leg, reachable: true })) },
      };
      const { blueprintRevision: _, ...receiptWithoutRevision } = valid.receipt;
      const historicalBlueprintRevision = createHash("sha256")
        .update(JSON.stringify(Object.entries(result.routerHandoff.blueprint.componentSha256))).digest("hex");
      const cases: NonNullable<Awaited<ReturnType<ReadRouterDeviceObservation>>>[] = [
        { ...valid, receipt: receiptWithoutRevision },
        { ...valid, receipt: { ...valid.receipt, blueprintRevision: historicalBlueprintRevision } },
        { ...valid, assignment: { ...valid.assignment, blueprintRevision: "0".repeat(64) } },
        { ...valid, assignment: { ...valid.assignment, accountId: known.accountId + 10 } },
        { ...valid, assignment: { ...valid.assignment, deliveryId: randomUUID() } },
        { ...valid, assignment: { ...valid.assignment, expiresAt: past } },
        { ...valid, receipt: { ...valid.receipt, accountId: known.accountId + 10 } },
        { ...valid, receipt: { ...valid.receipt, deviceId: "another-synthetic-device" } },
        { ...valid, receipt: { ...valid.receipt, configurationVersion: "0".repeat(64) } },
        { ...valid, receipt: { ...valid.receipt, expiresAt: past } },
        { ...valid, receipt: { ...valid.receipt, appliedAt: past } },
        { ...valid, receipt: { ...valid.receipt, verifiedAt: deadline } },
        { ...valid, receipt: { ...valid.receipt, legs: valid.receipt.legs.slice(1) } },
        { ...valid, receipt: { ...valid.receipt, legs: [valid.receipt.legs[1]!, ...valid.receipt.legs.slice(1)] } },
        { ...valid, receipt: { ...valid.receipt, legs: [
          { ...valid.receipt.legs[0]!, exitId: 999, reachable: false }, ...valid.receipt.legs.slice(1),
        ] } },
      ];
      for (observation of cases) assert.equal((await getActivation()).status, "pending");
      observerRejects = true;
      observation = valid;
      assert.equal((await getActivation()).status, "pending");
      observerRejects = false;
      assert.deepEqual(await getActivation(), { status: "confirmed", identity: result.routerHandoff.activation });
      assert.equal((await getActivation()).status, "confirmed");

      let canceled = false;
      waitForObservation = (signal) => new Promise<void>(() => {
        signal.addEventListener("abort", () => { canceled = true; }, { once: true });
      });
      assert.equal((await getActivation()).status, "pending");
      assert.equal(canceled, true);
      waitForObservation = undefined;

      db.prepare("UPDATE traffic_accounts SET standalone_ends_at = ? WHERE id = ?")
        .run(new Date(TEST_NOW.getTime() + 1_000).toISOString(), plan.accountId);
      let expiryRead!: () => void;
      let expiryRelease!: () => void;
      const expiryEntered = new Promise<void>((resolve) => { expiryRead = resolve; });
      const expiryReleased = new Promise<void>((resolve) => { expiryRelease = resolve; });
      waitForObservation = async () => { expiryRead(); await expiryReleased; };
      const expiring = getActivation();
      await expiryEntered;
      clock = new Date(TEST_NOW.getTime() + 2_000);
      expiryRelease();
      assert.equal((await expiring).status, "pending");
      db.prepare("UPDATE traffic_accounts SET standalone_ends_at = NULL WHERE id = ?").run(plan.accountId);

      let enter!: () => void;
      let release!: () => void;
      const entered = new Promise<void>((resolve) => { enter = resolve; });
      const released = new Promise<void>((resolve) => { release = resolve; });
      waitForObservation = async () => { enter(); await released; };
      const whileReading = getActivation();
      await entered;
      db.prepare("UPDATE traffic_account_bindings SET desired_exit_group_key = ? WHERE id = ?")
        .run("synthetic-drift", plan.legs[0]!.bindingId);
      release();
      assert.equal((await whileReading).status, "pending");
      waitForObservation = undefined;
      assert.equal((await getActivation()).status, "pending");
      assert.equal(count(db, "traffic_account_bindings"), 6);
    } finally {
      await app.close();
    }
  });
});

test("expired exit or host blocks new shared and router backup lanes before touching relays", async () => {
  await withFixture(async ({ db, app, headers, payload, provision, sim, exitIds, relayIds }) => {
    const now = TEST_NOW.toISOString();
    const future = new Date(TEST_NOW.getTime() + 15 * 60_000).toISOString();
    const primary = exitIds[0];
    const backup = exitIds[1];
    db.prepare("UPDATE residential_exits SET allocation_mode='shared', upstream_expires_at=? WHERE id=?")
      .run(now, primary);
    const { routerTopology: _routerTopology, ...regular } = payload;
    const shared = await app.inject({ method: "POST", url: endpoint, headers,
      payload: { ...regular, preset: "daily_ai", nodeIds: [relayIds[0]!] } });
    assert.equal(shared.statusCode, 409, shared.body);
    assert.equal(shared.json().error.code, "exit_upstream_expired");
    db.prepare("UPDATE residential_exits SET upstream_expires_at=? WHERE id=?").run(future, primary);
    db.prepare("UPDATE residential_exits SET upstream_expires_at=? WHERE id=?").run(now, backup);
    const expiredStandby = await provision();
    assert.equal(expiredStandby.statusCode, 409, expiredStandby.body);
    assert.equal(expiredStandby.json().error.code, "exit_upstream_expired");
    db.prepare("UPDATE residential_exits SET upstream_expires_at=? WHERE id=?").run(future, backup);
    db.prepare(`UPDATE residential_exit_hosts SET upstream_expires_at=?
      WHERE id=(SELECT host_id FROM residential_exits WHERE id=?)`).run(now, backup);
    const backupResult = await provision();
    assert.equal(backupResult.statusCode, 409, backupResult.body);
    assert.equal(backupResult.json().error.code, "exit_upstream_expired");
    assert.equal(sim.proof.length, 0);
    assert.equal(sim.added.length, 0);
    assert.equal(sim.changes.length, 0);
    assert.equal(count(db, "traffic_accounts"), 0);
  });
});

test("legacy pending-route processing cannot open staged lease bindings", async () => {
  await withFixture(async ({ db, app, headers, provision, sim, exitIds, relayIds }) => {
    const created = await provision();
    assert.equal(created.statusCode, 200, created.body);
    const accountId = created.json().account.id as number;
    const exit = db.prepare("SELECT exit_key FROM residential_exits WHERE id=?").all(exitIds[1])[0] as { exit_key: string };
    const pending = db.prepare("SELECT id FROM traffic_account_bindings WHERE account_id=? AND node_id=? AND role='app'")
      .all(accountId, relayIds[0])[0] as { id: number };
    db.prepare(`UPDATE traffic_account_bindings SET route_status='pending_idle_apply',desired_exit_group_key=?
      WHERE id=?`).run(exit.exit_key, pending.id);
    const now = new Date(TEST_NOW.getTime() + 15_000);
    db.prepare("UPDATE residential_exits SET upstream_expires_at=? WHERE id=?")
      .run(now.toISOString(), exitIds[1]);
    const relay = [...sim.nodes.keys()][0]!;
    const inbounds = await sim.xuiClient.listInbounds({ baseUrl: relay, apiToken: "synthetic-router-fixture" });
    recordNodePollEvidence(db, relayIds[0]!, inbounds, now.getTime() - 15_000);
    recordNodePollEvidence(db, relayIds[0]!, inbounds, now.getTime());
    const changes = sim.changes.length;
    const processed = await __trafficInternal.applyPendingRoutesForNode({
      database: db, encKeyring: TOKEN_KEYRING, xuiClient: sim.xuiClient, now: () => now,
    }, relayIds[0]!, { force: true });
    assert.deepEqual(processed, { appliedCount: 0, deferred: false, reason: null });
    assert.equal(sim.changes.length, changes);
    const overview = await app.inject({ method: "GET", url: "/api/admin/traffic/overview", headers });
    assert.equal(overview.statusCode, 200);
    const existing = overview.json().accounts.find((row: { id: number }) => row.id === accountId);
    assert.equal(existing.bindings.length, 6);
    assert.equal(existing.bindings.every((row: { remoteEnabled: boolean }) => !row.remoteEnabled), true);
  });
});

test("route and mount idle gate waits after 150 kbps even when the next sample is zero", async () => {
  await withFixture(async ({ db, sim, relayIds }) => {
    const relayId = relayIds[0]!;
    const auth = { baseUrl: "https://relay-a.example.invalid/panel", apiToken: "synthetic-router-fixture" };
    await sim.xuiClient.addInboundClient(auth, { inboundId: 1, protocol: "vless",
      clientUuid: "00000000-0000-4000-8000-000000000001", clientEmail: "synthetic-route-check",
      subId: "", flow: "", comment: "" });
    const initial = await sim.xuiClient.listInbounds(auth);
    const epoch = TEST_NOW.getTime();
    const sample = (seconds: number, rawUp: number, database = db) => {
      const inbounds = initial.map((inbound) => ({ ...inbound,
        clients: inbound.clients.map((client) => ({ ...client, rawUp })) }));
      const at = epoch + seconds * 1000;
      recordNodeClientRawSpeeds(database, relayId, inbounds, at);
      recordNodePollEvidence(database, relayId, inbounds, at);
      return evaluateNodeStreamActivity(database, relayId, at).isSafeToRestartXray;
    };
    sample(0, 0);
    assert.equal(sample(15, 0), true);
    assert.equal(sample(30, 281_250), false);
    assert.equal(sample(45, 281_250), false);
    for (let second = 60; second < 645; second += 15) {
      assert.equal(sample(second, 281_250), false);
    }
    const files = db.pragma("database_list") as { name: string; file: string }[];
    const localPath = files.find((entry) => entry.name === "main")?.file;
    assert.ok(localPath);
    const reopened = initializeDatabase(localPath);
    try {
      assert.equal(sample(645, 281_250, reopened), false);
      assert.equal(sample(660, 281_250, reopened), false);
      for (let second = 675; second < 1260; second += 15) {
        assert.equal(sample(second, 281_250, reopened), false);
      }
      assert.equal(sample(1260, 281_250, reopened), true);
    } finally {
      reopened.close();
    }
  });
});

test("identity and path ambiguity stop the router planner before mutations", async () => {
  await withFixture(async ({ db, relayIds, payload, provision, sim }) => {
    assert.equal((await provision({ routerTopology: {
      ...payload.routerTopology, standbyExitId: payload.exitId!,
    } })).statusCode, 400);
    const setIp = db.prepare("UPDATE xui_nodes SET relay_ip = ? WHERE id = ?");
    setIp.run(null, relayIds[1]);
    assert.equal((await provision()).json().error.code, "router_selection_changed");
    const duplicatedRelayPlan = { routerTopology: { ...payload.routerTopology, confirmedIps: {
      ...payload.routerTopology.confirmedIps, secondaryRelay: "203.0.113.10",
    } } };
    setIp.run("203.0.113.10", relayIds[1]);
    assert.equal((await provision(duplicatedRelayPlan)).json().error.code, "router_relays_must_be_independent");
    setIp.run("::ffff:203.0.113.10", relayIds[1]);
    assert.equal((await provision(duplicatedRelayPlan)).json().error.code, "router_relays_must_be_independent");
    setIp.run("203.0.113.11", relayIds[1]);
    const e2 = db.prepare("SELECT host_id FROM residential_exits WHERE id = ?").all(payload.routerTopology.standbyExitId)[0] as { host_id: number };
    const restoreIp = (ip: string) => {
      db.prepare("UPDATE residential_exit_hosts SET primary_ip = ? WHERE id = ?").run(ip, e2.host_id);
      db.prepare("UPDATE residential_exits SET egress_ip = ? WHERE host_id = ?").run(ip, e2.host_id);
    };
    restoreIp(ROUTER_FIXTURE_IPS[0]);
    assert.equal((await provision({ routerTopology: { ...payload.routerTopology, confirmedIps: {
      ...payload.routerTopology.confirmedIps, standbyExit: ROUTER_FIXTURE_IPS[0],
    } } })).json().error.code, "router_exits_must_be_independent");
    restoreIp(ROUTER_FIXTURE_IPS[1]);
    sim.controls.failWireGuard = true;
    assert.equal((await provision()).json().error.code, "router_wireguard_path_unverified");
    sim.controls.failWireGuard = false;
    sim.controls.wrongDailyIp = true;
    assert.equal((await provision()).json().error.code, "router_daily_path_unverified");
    assert.equal(sim.added.length, 0);
    assert.equal(sim.changes.length, 0);
    assert.equal(count(db, "traffic_accounts"), 0);
  });
  await withFixture(async ({ provision, sim }) => {
    assert.equal((await provision()).json().error.code, "router_path_evidence_unavailable");
    assert.equal(sim.proof.length, 0);
  }, false);
});

const selectedIp = "198.51.100.71";
const otherIp = "198.51.100.72";

function wgFixtureExit(ip: string, egressIp = ip) {
  return {
    connectHost: ip, egressIp, connectPort: 51821, protocol: "wireguard",
    wgSecretKey: Buffer.alloc(32, 9).toString("base64"),
    wgPublicKey: Buffer.alloc(32, 10).toString("base64"),
  };
}

async function seedMultiIpHost(
  { app, headers }: Fixture,
  beforeSelectedProxy: readonly Record<string, unknown>[],
) {
  const rawText = "NSP-EXIT://" + Buffer.from(JSON.stringify({
    v: 1, primaryIp: selectedIp, hostLabel: "Synthetic multi-IP host",
    exits: [...beforeSelectedProxy, {
      connectHost: selectedIp, egressIp: selectedIp, connectPort: 26001, protocol: "shadowsocks",
      method: "2022-blake3-aes-128-gcm", password: Buffer.alloc(16, 33).toString("base64"),
    }],
  })).toString("base64url");
  const pool = await app.inject({ method: "POST", url: "/api/admin/traffic/residential-pool/import", headers,
    payload: { rawText, allocationMode: "exclusive" } });
  assert.equal(pool.statusCode, 200, pool.body);
  return pool.json().residentialPool.exits as { id: number; egressIp: string; protocol: string }[];
}

function openSelectedMobileOrCombo(f: Fixture, exitId: number, preset = "mobile_live") {
  return f.app.inject({ method: "POST", url: endpoint, headers: f.headers, payload: {
    mode: "new_account", preset, exitSource: "pool", nodeIds: [f.relayIds[0]],
    exitId, displayName: "Synthetic selected-IP phone",
  } });
}

function selectedOutbounds(f: Fixture) {
  const template = [...f.sim.templates.values()][0]!.xraySettingJson;
  const topology = parseXrayResidentialTopology(template);
  return [...f.sim.nodes.values()].flat().map((client) => {
    const route = topology.resolveClient({ inboundPort: 443, clientEmail: client.clientEmail });
    assert.equal(route.routeStatus, "routed");
    return JSON.parse(template).outbounds.find((row: { tag: string }) => row.tag === route.outboundTag);
  });
}

test("mobile provisioning routes the selected IP even when another WG sibling was imported first", async () => {
  await withFixture(async (f) => {
    const exits = await seedMultiIpHost(f, [wgFixtureExit(otherIp), wgFixtureExit(selectedIp)]);
    const exit = exits.find((row) => row.egressIp === selectedIp && row.protocol === "shadowsocks")!;
    const res = await openSelectedMobileOrCombo(f, exit.id);
    assert.equal(res.statusCode, 200, res.body);
    const [outbound] = selectedOutbounds(f);
    assert.equal(outbound.settings.peers[0].endpoint, `${selectedIp}:51821`);
    assert.ok(f.sim.proof.every(({ exit: address }) => address !== otherIp));
  });
});

test("a valid explicitly chosen proxy is preserved when no sibling has proven same-IP egress", async () => {
  for (const scenario of ["different", "unknown", "false-declared-match", "unsupported-proof", "legacy-combo"] as const) {
    await withFixture(async (f) => {
      const alternatives = scenario === "different" ? [wgFixtureExit(otherIp)] :
        scenario === "false-declared-match" ? [wgFixtureExit(otherIp, selectedIp)] :
        scenario === "legacy-combo" ? [
          wgFixtureExit(otherIp),
          { connectHost: otherIp, egressIp: otherIp, connectPort: 51820, protocol: "freedom_redirect" },
        ] : [wgFixtureExit(selectedIp)];
      const exits = await seedMultiIpHost(f, alternatives);
      if (scenario === "unknown") {
        f.db.prepare("UPDATE residential_exits SET egress_ip = NULL WHERE id = ?")
          .run(exits.find((row) => row.protocol === "wireguard")!.id);
      }
      if (scenario === "unsupported-proof") delete f.sim.xuiClient.verifyRouterDailyPath;
      const exit = exits.find((row) => row.egressIp === selectedIp && row.protocol === "shadowsocks")!;
      const res = await openSelectedMobileOrCombo(f, exit.id, scenario === "legacy-combo" ? "combo_live_and_ai" : undefined);
      assert.equal(res.statusCode, 200, scenario + ": " + res.body);
      const outbounds = selectedOutbounds(f);
      assert.equal(outbounds.length, scenario === "legacy-combo" ? 2 : 1);
      for (const outbound of outbounds) assert.equal(outbound.settings.servers[0].address, selectedIp);
      assert.ok(![...f.sim.templates.values()].some((template) => template.xraySettingJson.includes(otherIp)));
    });
  }
});

test("multiple plausible same-IP siblings stop before probing, mounting or opening any routes", async () => {
  await withFixture(async (f) => {
    const exits = await seedMultiIpHost(f, [wgFixtureExit(otherIp, selectedIp), wgFixtureExit(selectedIp)]);
    const exit = exits.find((row) => row.egressIp === selectedIp && row.protocol === "shadowsocks")!;
    const res = await openSelectedMobileOrCombo(f, exit.id);
    assert.equal(res.statusCode, 409, res.body);
    assert.equal(res.json().error.code, "residential_exit_sibling_ambiguous");
    assert.equal(f.sim.proof.length, 0);
    assert.equal(f.sim.added.length, 0);
    assert.equal(f.sim.changes.length, 0);
    assert.equal(count(f.db, "traffic_accounts"), 0);
  });
});

test("an explicitly selected WG exit keeps its existing path without a substitution proof capability", async () => {
  await withFixture(async (f) => {
    const exits = await seedMultiIpHost(f, [wgFixtureExit(otherIp), wgFixtureExit(selectedIp)]);
    delete f.sim.xuiClient.verifyRouterDailyPath;
    const chosen = exits.find((row) => row.egressIp === otherIp && row.protocol === "wireguard")!;
    const res = await openSelectedMobileOrCombo(f, chosen.id);
    assert.equal(res.statusCode, 200, res.body);
    const [outbound] = selectedOutbounds(f);
    assert.equal(outbound.settings.peers[0].endpoint, `${otherIp}:51821`);
  });
});

test("a fresh confirmation cannot reuse a fixed group prepared for an old relay address", async () => {
  await withFixture(async ({ app, headers, db, payload, provision, sim }) => {
    const unbound = await app.inject({ method: "POST", url: endpoint, headers, payload: {
      ...payload, routerTopology: { ...payload.routerTopology, confirmedIps: undefined },
    } });
    assert.equal(unbound.json().error.code, "invalid_router_topology");
    db.prepare("UPDATE xui_nodes SET relay_ip = ? WHERE id = ?").run("203.0.113.88", payload.routerTopology.secondaryRelayId);
    const res = await provision();
    assert.equal(res.statusCode, 409, JSON.stringify({ status: res.statusCode,
      probes: sim.proof.length, panelCreates: sim.added.length, panelWrites: sim.changes.length }));
    assert.equal(res.json().error.code, "router_selection_changed");
    assert.equal(sim.proof.length, 0);
    assert.equal(sim.added.length, 0);
    assert.equal(sim.changes.length, 0);
    assert.equal(count(db, "traffic_accounts"), 0);
    assert.equal(db.prepare("SELECT COUNT(*) AS n FROM traffic_control_events WHERE event_type = 'router_plan_started'").all()
      .map((row) => (row as { n: number }).n)[0], 0);
    const reselected = await provision({ routerTopology: { ...payload.routerTopology, confirmedIps: {
      ...payload.routerTopology.confirmedIps, secondaryRelay: "203.0.113.88",
    } } });
    assert.equal(reselected.statusCode,409,reselected.body);
    assert.equal(reselected.json().error.code,"router_fixed_inventory_unproven");
    assert.equal(sim.proof.length,0);
    assert.equal(sim.added.length,0);
  });
});

test("an exit IP changed in the inventory also invalidates the four-role preview without mutations", async () => {
  await withFixture(async ({ db, payload, provision, sim }) => {
    db.prepare("UPDATE residential_exits SET egress_ip = ? WHERE id = ?")
      .run("198.51.100.231", payload.routerTopology.standbyExitId);
    const res = await provision();
    assert.equal(res.statusCode, 409, res.body);
    assert.equal(res.json().error.code, "router_selection_changed");
    assert.equal(sim.proof.length, 0);
    assert.equal(sim.added.length, 0);
    assert.equal(sim.changes.length, 0);
    assert.equal(count(db, "residential_exit_node_mounts"), 6);
  });
});

test("unconfirmed template updates are not reported as rolled back on an early unchanged readback", async () => {
  await withFixture(async ({ db, provision, sim }) => {
    sim.controls.unknownUpdate = true;
    assert.equal((await provision()).json().error.code, "router_plan_manual_recovery");
    assert.equal([...sim.nodes.values()].flat().length, 3);
    assert.equal(count(db, "traffic_account_bindings"), 0);
    assert.equal(count(db, "residential_exit_node_mounts"), 6);
    assert.deepEqual(db.prepare("SELECT status FROM traffic_accounts").all(), [{ status: "disabled_manual" }]);
    assert.deepEqual(db.prepare("SELECT state FROM router_slot_leases").all(),[{state:"frozen"}]);
    assert.equal(db.prepare("SELECT 1 FROM router_slot_operations WHERE state='intent'").all().length,1);
    assert.equal(sim.peers.size,0);
  });
});

test("working path probes alone cannot authorize a legacy template reload or reserve a router slot", async () => {
  await withFixture(async ({db,provision,sim}) => {
    const result = await provision();
    assert.equal(result.statusCode,409);
    assert.equal(result.json().error.code,"router_hot_runtime_unavailable");
    assert.equal(count(db,"traffic_accounts"),0);
    assert.equal(db.prepare("SELECT 1 FROM router_slot_leases").all().length,0);
    assert.equal(sim.changes.length,0);
    assert.equal(sim.added.length,0);
    assert.equal(sim.peers.size,0);
  },"no_hot_runtime");
});

test("daily and mobile keep subscriptions and occupied backup egress is not available for an exclusive lease", async () => {
  await withFixture(async ({ app, headers, db, exitIds, relayIds, provision, sim }) => {
    for (const [index, preset] of ["daily_ai", "mobile_live"].entries()) {
      const res = await app.inject({ method: "POST", url: endpoint, headers, payload: {
        mode: "new_account", preset, exitSource: "pool", exitId: exitIds[index + 1], nodeIds: [relayIds[index]],
        displayName: `演示数据 ${preset}`,
      } });
      assert.equal(res.statusCode, 200, res.body);
      assert.equal(res.json().deliveryStatus, "ready");
      assert.match(res.json().subscriptionUrl, /\/api\/sub\/traffic\//);
      assert.equal(res.json().routerHandoff, undefined);
    }
    const before = sim.added.length;
    db.prepare("UPDATE traffic_account_bindings SET current_up_kbps = 20000 WHERE node_id = ?").run(relayIds[0]);
    assert.equal((await provision()).json().error.code, "exit_exclusive_already_occupied");
    assert.equal(sim.added.length, before);
  });
});

test("router planner rolls back owned changes and holds unknown create results for review", async () => {
  await withFixture(async ({ db, payload, provision, sim }) => {
    sim.controls.failUpdate = true;
    const runtime = sim.xuiClient.routerSlotRuntime!;
    const write = runtime.writeRelay;
    let persistedBeforeWrite = false;
    runtime.writeRelay = async (...args) => {
      if (args[2].action === "stage_fixed") {
        const durablePlan = routerBindingPlan(byRouterRequest(db,payload.routerTopology.requestId)!);
        persistedBeforeWrite = durablePlan.relays.length === 2 && durablePlan.relays.every((relay) =>
          relay.initialCounters?.length === 3 && relay.initialCounters.every((counter) => counter.rawUp === 28_672));
      }
      return write(...args);
    };
    const result = await provision();
    assert.equal(result.json().error.code, "router_plan_rolled_back", result.body);
    assert.equal(persistedBeforeWrite,true);
    assert.equal([...sim.nodes.values()].flat().length, 0);
    assert.ok([...sim.templates.values()].every((snapshot) =>
      JSON.parse(snapshot.xraySettingJson).routing.rules.filter((rule: {user?: string[]}) => rule.user !== undefined).length === 5));
    assert.equal(count(db, "traffic_accounts"), 0);
    assert.equal(count(db, "traffic_account_bindings"), 0);
    assert.equal(count(db, "residential_exit_node_mounts"), 6);
    assert.equal((await provision()).json().error.code, "router_request_already_used");
    sim.controls.failUpdate = false;
    sim.controls.unknownCreate = true;
    const retry = { routerTopology: { ...payload.routerTopology, requestId: randomUUID() } };
    const unresolved = await provision(retry);
    assert.equal(unresolved.json().error.code, "router_plan_manual_recovery", unresolved.body);
    assert.equal((await provision(retry)).json().error.code, "router_plan_manual_recovery");
    assert.equal((await provision({ routerTopology: { ...payload.routerTopology, requestId: randomUUID() } }))
      .json().error.code, "exit_exclusive_already_occupied");
    assert.equal(count(db, "traffic_account_bindings"), 0);
    assert.deepEqual(db.prepare("SELECT status, sub_token_hash FROM traffic_accounts").all(),
      [{ status: "disabled_manual", sub_token_hash: null }]);
  });
});

test("normal account deletion retains shared exits and reuses fixed emails only with fresh UUIDs and settled counters", async () => {
  await withFixture(async ({app, headers, db, sim, provision, payload}) => {
    const first = await provision();
    assert.equal(first.statusCode,200,first.body);
    const a = first.json();
    const identities = () => db.prepare("SELECT client_uuid,client_email FROM traffic_account_bindings ORDER BY id")
      .all() as {client_uuid: string; client_email: string}[];
    const old = identities();
    const templateBytes = [...sim.templates.values()].map((row) => row.xraySettingJson);
    assert.equal(sim.changes.length,0);
    const remove = (id: number) => app.inject({method:"DELETE", url:`/api/admin/traffic/accounts/${id}`, headers,
      payload:{deleteRemoteClients:true}});
    const sharedCount = () => [...sim.templates.values()].map((snapshot) => JSON.parse(snapshot.xraySettingJson).outbounds.length);
    const before = sharedCount();
    // Hold one actual poll of A across release and re-provisioning. The delayed
    // sample has an increment, but the authoritative retiring read has none.
    const listInbounds = sim.xuiClient.listInbounds;
    let sampled!: () => void;
    let returnSample!: () => void;
    const observed = new Promise<void>((resolve) => { sampled = resolve; });
    const delayed = new Promise<void>((resolve) => { returnSample = resolve; });
    let hold = true;
    sim.xuiClient.listInbounds = async (auth) => {
      const snapshot = await listInbounds(auth);
      if (!hold) return snapshot;
      hold = false;
      sampled();
      await delayed;
      return snapshot.map((inbound) => ({...inbound,clients:inbound.clients.map((client) => ({...client,rawUp:28_672+700}))}));
    };
    const poll = (seconds: number) => runTrafficPollTick({database:db,xuiClient:sim.xuiClient,
      encKeyring:TOKEN_KEYRING,now:() => new Date(TEST_NOW.getTime()+seconds*1_000)});
    const oldPoll = poll(1);
    await observed;
    try {
      assert.equal((await remove(a.account.id)).statusCode,200);
      assert.equal(sim.peers.size,0);
      assert.equal(identities().length,0);
      assert.deepEqual(sharedCount(),before);
      assert.equal(count(db,"residential_exit_node_mounts"),6);
      const next = await provision({routerTopology:{...payload.routerTopology,requestId:randomUUID()}});
      assert.equal(next.statusCode,200,next.body);
      const b = next.json();
      assert.ok(b.routerHandoff.slotGeneration > a.routerHandoff.slotGeneration);
      assert.deepEqual(b.routerHandoff.peerSlots,a.routerHandoff.peerSlots);
      assert.notEqual(b.routerHandoff.activation.configurationVersion,a.routerHandoff.activation.configurationVersion);
      assert.deepEqual(identities().map((item) => item.client_email),old.map((item) => item.client_email));
      assert.ok(identities().every((client) => old.every((entry) => entry.client_uuid !== client.client_uuid)));
      assert.deepEqual([...sim.templates.values()].map((row) => row.xraySettingJson),templateBytes);
      assert.equal(sim.changes.length,0);
      assert.equal((await provision()).json().error.code,"router_request_already_used");
      assert.equal((await remove(a.account.id)).statusCode,404);
      assert.equal(identities().length,6);
      assert.deepEqual(sharedCount(),before);
      // This is the legacy metering regression, not the new delivery workflow.
      db.prepare("DELETE FROM traffic_control_events WHERE account_id=? AND event_type=?")
        .run(b.account.id,ROUTER_DELIVERY_EVENT);
      assert.deepEqual(db.prepare("SELECT DISTINCT last_raw_up AS baseline FROM traffic_account_bindings WHERE account_id=?")
        .all(b.account.id),[{baseline:28_672}]);
      returnSample();
      await oldPoll;
      const used = () => db.prepare("SELECT cycle_used_2x_bytes AS bytes FROM traffic_accounts WHERE id=?").all(b.account.id);
      assert.deepEqual(used(),[{bytes:0}]);
      const clients = [...sim.nodes.values()].find((list) => list.length > 0)!;
      clients[0] = {...clients[0]!,rawUp:28_672+25,rawDown:15,rawCountersVerified:true};
      await poll(2);
      await poll(3);
      assert.deepEqual(used(),[{bytes:40}]);
      // A sound terminal delete with unsettled new bytes freezes the resources.
      const runtime = sim.xuiClient.routerSlotRuntime!;
      const read = runtime.readRetiredCounters!;
      runtime.readRetiredCounters = async (...args) => {
        const observed = await read(...args);
        return observed && {...observed, counters:observed.counters.map((counter) => ({...counter,rawUp:counter.rawUp+1}))};
      };
      assert.equal((await remove(b.account.id)).json().error.code,"router_plan_manual_recovery");
      assert.deepEqual(db.prepare("SELECT state FROM router_slot_leases WHERE generation=?")
        .all(b.routerHandoff.slotGeneration),[{state:"frozen"}]);
      assert.equal(identities().length,6);
      assert.equal(sim.peers.size,0);
    } finally {
      returnSample();
      await oldPoll;
      sim.xuiClient.listInbounds = listInbounds;
    }
  });
});

test("router retirement freezes old monetary provenance before any remote identity deletion", async () => {
  for (const condition of ["equal_old_nonzero","second_relay_tail_unproven","zero_whole_cohort"] as const) {
    await withFixture(async ({db,app,headers,provision,sim,payload}) => {
      const opened = await provision();
      assert.equal(opened.statusCode,200,opened.body);
      const accountId = opened.json().account.id as number;
      const lease = byRouterRequest(db,payload.routerTopology.requestId)!;
      const plan = routerBindingPlan(lease);
      const runtime = sim.xuiClient.routerSlotRuntime!;
      const currentWrite = runtime.writeRelay;
      const firstNode = plan.relays[0]!.nodeId;
      const checkpoint = condition === "equal_old_nonzero" ? 40 : 0;
      db.prepare("UPDATE traffic_account_bindings SET last_raw_up=?,last_raw_down=0 WHERE account_id=?").run(checkpoint,accountId);
      if (checkpoint) db.prepare("UPDATE traffic_accounts SET cycle_used_2x_bytes=? WHERE id=?").run(80,accountId);
      const delivery = readRouterDelivery(db,accountId)!.state;
      const formal = {...delivery,phase:"stopped" as const,activatedAt:TEST_NOW.toISOString()};
      db.prepare("INSERT INTO traffic_control_events(account_id,event_type,summary,details_json,created_at) VALUES(?,?,?,?,?)")
        .run(accountId,ROUTER_DELIVERY_EVENT,formal.deliveryId,JSON.stringify(formal),TEST_NOW.toISOString());
      let removals = 0;
      const checked: number[] = [];
      runtime.readRetiredCounters = async (_auth,fence,relay) => {
        checked.push(relay.nodeId);
        return {...fence,managedInstance:"a".repeat(32),counters:relay.clients.map((client) => ({
          ...client,sessionsEnded:true,rawDown:0,
          rawUp:condition === "second_relay_tail_unproven" && relay.nodeId !== firstNode ? 1 : checkpoint,
        }))};
      };
      runtime.writeRelay = async (auth,fence,input) => {
        if (input.action === "remove_fixed") {
          assert.equal(new Set(checked).size,2);
          assert.equal(db.prepare("SELECT 1 FROM traffic_control_events WHERE event_type='router_retirement_settled'").all().length,1);
          assert.equal(input.settlement?.managedInstance,"a".repeat(32));
          removals++;
        }
        return currentWrite(auth,fence,input);
      };
      const request = {method:"DELETE" as const,url:`/api/admin/traffic/accounts/${accountId}`,headers,payload:{deleteRemoteClients:true}};
      const result = await app.inject(request);
      if (condition === "zero_whole_cohort") {
        assert.equal(result.statusCode,200,result.body);
        assert.equal(removals,2);
        assert.equal((await app.inject(request)).statusCode,404);
        assert.equal(removals,2);
      } else {
        assert.equal(result.json().error.code,"router_plan_manual_recovery",result.body);
        assert.equal(removals,0);
        assert.equal(byRouterRequest(db,payload.routerTopology.requestId)?.state,"frozen");
        assert.equal(db.prepare("SELECT 1 FROM traffic_account_bindings WHERE account_id=?").all(accountId).length,6);
        if (condition === "equal_old_nonzero") {
          assert.equal(db.prepare("SELECT 1 FROM traffic_control_events WHERE event_type='router_retirement_meter_unproven'").all().length,1);
          assert.deepEqual(db.prepare("SELECT cycle_used_2x_bytes FROM traffic_accounts WHERE id=?").all(accountId),[{cycle_used_2x_bytes:80}]);
        }
      }
    });
  }
});

test("an absent old client with equal counters needs exact current drain evidence to release", async () => {
  for (const rejectedEvidence of ["missing_drain", "active", "generation", "operation", "identity"] as const) {
    await withFixture(async ({ app, headers, db, sim, provision }) => {
      const created = await provision();
      assert.equal(created.statusCode, 200, created.body);
      const { account, routerHandoff } = created.json();
      const runtime = sim.xuiClient.routerSlotRuntime!;
      const read = runtime.readRetiredCounters!;
      runtime.readRetiredCounters = async (...args) => {
        const observed = await read(...args);
        if (!observed) return observed;
        if (rejectedEvidence === "generation") return { ...observed, generation: observed.generation + 1 };
        if (rejectedEvidence === "operation") return { ...observed, operation: "another_remove" };
        const counters = [...observed.counters];
        const { sessionsEnded: _drained, ...observedClient } = counters[1]!;
        if (rejectedEvidence === "missing_drain") counters[1] = observedClient;
        if (rejectedEvidence === "active") counters[1] = { ...observedClient, sessionsEnded: false };
        if (rejectedEvidence === "identity") counters[1] = { ...counters[1]!, subId: "other_identity" };
        return { ...observed, counters };
      };
      const removed = await app.inject({ method: "DELETE", url: `/api/admin/traffic/accounts/${account.id}`, headers,
        payload: { deleteRemoteClients: true } });
      assert.equal(removed.json().error?.code, "router_plan_manual_recovery");
      assert.equal(sim.peers.size, 0);
      assert.equal(count(db, "traffic_account_bindings"), 6);
      const path = (db.pragma("database_list") as { file: string }[])[0]!.file;
      const reopened = openAndVerifyDatabase(path);
      try {
        assert.deepEqual(reopened.prepare("SELECT state FROM router_slot_leases WHERE generation=?")
          .all(routerHandoff.slotGeneration), [{ state: "frozen" }]);
        assert.equal(reopened.prepare("SELECT 1 FROM router_slot_claims WHERE generation=? AND kind='peer'")
          .all(routerHandoff.slotGeneration).length, 3);
      } finally { reopened.close(); }
    });
  }
});

test("rollback cannot return slots when a previously applied relay has an unproven drain", async () => {
  await withFixture(async ({ db, sim, provision, payload }) => {
    sim.controls.failUpdate = true;
    const runtime = sim.xuiClient.routerSlotRuntime!;
    const read = runtime.readRetiredCounters!;
    runtime.readRetiredCounters = async (...args) => {
      const observed = await read(...args);
      return observed && {...observed, counters: observed.counters.map((counter) => ({...counter, sessionsEnded:false}))};
    };
    const attempted = await provision();
    assert.equal(attempted.json().error?.code, "router_plan_manual_recovery");
    assert.equal(sim.peers.size, 0);
    assert.equal(count(db, "traffic_account_bindings"), 0);
    assert.equal(byRouterRequest(db, payload.routerTopology.requestId)?.state, "frozen");
  });
});

test("rollback of a definitively rejected first relay does not need retirement for an identity never created", async () => {
  await withFixture(async ({ db, sim, provision, payload }) => {
    const runtime = sim.xuiClient.routerSlotRuntime!;
    const write = runtime.writeRelay;
    runtime.writeRelay = (auth,fence,operation) => operation.action === "stage_fixed"
      ? Promise.resolve({...fence,outcome:"rejected",noSharedRestart:true})
      : write(auth,fence,operation);
    let retirementReads = 0;
    runtime.readRetiredCounters = async () => {
      retirementReads++;
      return null;
    };
    const result = await provision();
    assert.equal(result.json().error?.code,"router_plan_rolled_back");
    assert.equal(retirementReads,0);
    assert.equal(sim.added.length,0);
    assert.equal(sim.peers.size,0);
    assert.equal(byRouterRequest(db,payload.routerTopology.requestId)?.state,"released");
  });
});

test("unverified fixed baseline or role cannot cause a client or public template write", async () => {
  await withFixture(async ({db,provision,sim,payload}) => {
    sim.controls.baselineUnproven=true;
    assert.equal((await provision()).json().error.code,"router_fixed_baseline_unproven");
    assert.equal(byRouterRequest(db,payload.routerTopology.requestId)?.state,"released");
    assert.equal(sim.added.length,0);
    assert.equal(sim.peers.size,0);
    sim.controls.baselineUnproven=false;
    const [key,stored] = [...sim.templates.entries()][0]!;
    const template = JSON.parse(stored.xraySettingJson);
    template.routing.rules[0].outboundTag=template.routing.rules[2].outboundTag;
    sim.templates.set(key,{xraySettingJson:JSON.stringify(template)});
    assert.equal((await provision({routerTopology:{...payload.routerTopology,requestId:randomUUID()}}))
      .json().error.code,"router_fixed_role_unproven");
    assert.equal(sim.added.length,0);
    assert.equal(sim.changes.length,0);
  });
});

test("fixed slot release and known-applied rollback freeze if rules or inherited terminal counters drift", async () => {
  for (const scenario of ["release_routes","rollback_routes","rollback_counter"] as const) {
    await withFixture(async ({app,headers,db,sim,provision,payload}) => {
      let outcome;
      if (scenario === "release_routes") {
        const opened = await provision();
        assert.equal(opened.statusCode,200,opened.body);
        sim.controls.staticRouteLost=true;
        outcome = await app.inject({method:"DELETE",url:`/api/admin/traffic/accounts/${opened.json().account.id}`,headers,
          payload:{deleteRemoteClients:true}});
      } else {
        sim.controls.failUpdate=true;
        if (scenario === "rollback_routes") sim.controls.staticRouteLost=true;
        else {
          const runtime = sim.xuiClient.routerSlotRuntime!;
          const retired = runtime.readRetiredCounters!;
          runtime.readRetiredCounters = async (...args) => {
            const value = await retired(...args);
            return value && {...value,counters:value.counters.map((counter,index) =>
              index === 0 ? {...counter,rawUp:28_673} : counter)};
          };
        }
        outcome = await provision();
      }
      assert.equal(outcome.json().error.code,"router_plan_manual_recovery",scenario);
      assert.equal(byRouterRequest(db,payload.routerTopology.requestId)?.state,"frozen");
      assert.equal(sim.peers.size,0);
    });
  }
});

test("independent processes atomically contend for the same physical fixed emails and three peers", async () => {
  await withAuthenticationDatabase(async (db) => {
    const path = (db.pragma("database_list") as {file:string}[])[0]!.file;
    const worker = `
      import {readFileSync} from 'node:fs';
      import {openAndVerifyDatabase} from ${JSON.stringify(new URL("../src/db.js",import.meta.url).href)};
      import {reserveRouterSlots} from ${JSON.stringify(new URL("../src/traffic/router-slot-leases.js",import.meta.url).href)};
      const {path,...input}=JSON.parse(readFileSync(0,'utf8'));
      const db=openAndVerifyDatabase(path);
      try {
        reserveRouterSlots(db,{...input,readCapacity:()=>[]});
        process.stdout.write("reserved");
      } catch(error) { process.stdout.write(error.code); }
      finally { db.close(); }
    `;
    const tryLease = (group: number) => new Promise<string>((resolve,reject) => {
      const child = spawn(process.execPath,["--input-type=module","-e",worker],{stdio:["pipe","pipe","inherit"]});
      let result = "";
      child.on("error",reject);
      child.stdout.on("data",(chunk) => {result += String(chunk);});
      child.on("close",(code) => code === 0 ? resolve(result) : reject(new Error("slot child failed")));
      const relays = [1,2].map((nodeId) => ({nodeId:nodeId+group*10,managementTarget:`fixed-target-${nodeId}-${group}`,
        physicalRelayIp:`203.0.113.${nodeId}`,clients:
        [1,2,3].map((n) => ({inboundId:1,clientUuid:randomUUID(),clientEmail:`fixed-${nodeId}-${n}`,subId:randomUUID(),flow:""}))}));
      const peers = ["e1_business","e1_probe","e2_business"].map((role,index) => ({
        role,hostId:index < 2 ? 1 : 2,carrierExitId:index < 2 ? 1 : 2,egressIp:ROUTER_FIXTURE_IPS[index < 2 ? 0 : 1],
        slots:[{cidr:`10.91.0.${index*4}/30`,serverAddress:`10.91.0.${index*4+1}`,clientAddress:`10.91.0.${index*4+2}`}],
      }));
      // Independent aliases for the advertised group still share the physical emails.
      child.stdin.end(JSON.stringify({path,requestId:randomUUID(),digest:"test",fixedGroupId:`alias-${group}`,
        relays,peers,now:TEST_NOW.toISOString()}));
    });
    assert.deepEqual((await Promise.all([tryLease(1),tryLease(2)])).sort(),["reserved","router_fixed_group_occupied"]);
    assert.equal(db.prepare("SELECT 1 FROM router_slot_leases").all().length,1);
    assert.equal(db.prepare("SELECT 1 FROM router_slot_claims WHERE kind='peer'").all().length,3);
  });
});

test("two SQLite connections cannot claim the same /30 group, and interrupted intent fences later work", async () => {
  await withAuthenticationDatabase(async (db) => {
    const path = (db.pragma("database_list") as {name:string;file:string}[]).find((entry) => entry.name === "main")!.file;
    const contender = openAndVerifyDatabase(path);
    const slot = (base: number) => ({
      cidr:`10.82.0.${base}/30`,serverAddress:`10.82.0.${base+1}`,clientAddress:`10.82.0.${base+2}`,
    });
    const entry = (requestId: string, relay: number, exclusive: boolean) => ({
      requestId,digest:requestId,now:TEST_NOW.toISOString(),
      relays:[{nodeId:relay,managementTarget:"synthetic-one",clients:[]},
        {nodeId:relay+1,managementTarget:"synthetic-two",clients:[]}],
      peers:[
        {role:"e1_business" as const,hostId:1,carrierExitId:1,egressIp:ROUTER_FIXTURE_IPS[0],slots:[slot(0),slot(4)]},
        {role:"e1_probe" as const,hostId:1,carrierExitId:1,egressIp:ROUTER_FIXTURE_IPS[0],slots:[slot(0),slot(4)]},
        {role:"e2_business" as const,hostId:2,carrierExitId:2,egressIp:ROUTER_FIXTURE_IPS[1],slots:[slot(8)]},
      ],
      readCapacity:()=>[
        {use:"primary" as const,egressIp:ROUTER_FIXTURE_IPS[0],exclusive,limit:exclusive?1:2,existingAccounts:[]},
        {use:"backup" as const,egressIp:ROUTER_FIXTURE_IPS[1],exclusive,limit:exclusive?1:3,existingAccounts:[]},
      ],
    });
    const ids = [randomUUID(),randomUUID()];
    let generation: number;
    try {
      const settled = await Promise.allSettled([
        Promise.resolve().then(() => reserveRouterSlots(db,entry(ids[0]!,1,false))),
        Promise.resolve().then(() => reserveRouterSlots(contender,entry(ids[1]!,3,false))),
      ]);
      assert.equal(settled[0]!.status,"fulfilled");
      assert.equal(settled[1]!.status,"rejected");
      const lease = byRouterRequest(contender,ids[0]!)!;
      generation = lease.generation;
      assert.equal(routerBindingPlan(lease).peers.length,3);
      await assert.rejects(performRouterMutation(db,generation,"applying","scope",() => TEST_NOW.toISOString(),
        async (fence) => ({...fence,generation:generation+1,outcome:"applied",noSharedRestart:true})),
      /router_operation_completion_unknown/);
    } finally { contender.close(); }
    const reopened = openAndVerifyDatabase(path);
    try {
      assert.equal(byRouterRequest(reopened,ids[0]!)?.state,"applying");
      assert.deepEqual(reopened.prepare("SELECT state FROM router_slot_operations WHERE generation=?")
        .all(generation),[{state:"intent"}]);
      assert.throws(() => reserveRouterSlots(reopened,entry(ids[1]!,3,true)),/router_peer_slots_full/);
    } finally { reopened.close(); }
  });
});

test("router startup policy gates E2 and returns to E1 without leaking on total loss", () => {
  const all = { R1E1: true, R2E1: true, R1E2: true, R2E2: true };
  const check = (current: RouterLivePath | "blackhole", reachable: typeof all, down: number, stable: number) =>
    selectRouterLivePath({ current, reachable, primaryUnavailableSeconds: down, primaryStableSeconds: stable });
  assert.equal(check("R1E1", { ...all, R1E1: false }, 4, 0), "R2E1");
  assert.equal(check("R2E1", all, 0, 0), "R2E1");
  assert.equal(check("R1E1", { ...all, R1E1: false, R2E1: false }, 29, 0), "blackhole");
  assert.equal(check("blackhole", { ...all, R1E1: false, R2E1: false }, 30, 0), "R1E2");
  assert.equal(check("R1E2", all, 0, 59), "R1E2");
  assert.equal(check("R1E2", all, 0, 60), "R1E1");
  assert.equal(check("R2E2", { ...all, R1E2: false, R2E2: false }, 0, 0), "R1E1");
  assert.equal(check("R2E2", { R1E1: false, R2E1: false, R1E2: false, R2E2: false }, 90, 0), "blackhole");
});

test("a newly visible unmanaged client blocks routing until a paired, consistent stage", async () => {
  await withFixture(async ({ db, relayIds, sim }) => {
    const id = relayIds[0]!;
    const when = TEST_NOW.getTime();
    const auth = { baseUrl: "https://relay-a.example.invalid/panel", apiToken: "fixture" };
    assert.equal(getNodeRoutingEvidence(db, id, when), "ready");
    await sim.xuiClient.addInboundClient(auth, {
      inboundId: 1, protocol: "vless", clientUuid: "00000000-0000-4000-8000-000000000099",
      clientEmail: "new-unmanaged-fixture", subId: "synthetic", flow: "", comment: "演示",
    });
    const sample = await sim.xuiClient.listInbounds(auth);
    recordNodePollEvidence(db, id, sample, when + 1_000);
    assert.equal(getNodeRoutingEvidence(db, id, when + 1_000), "unreliable");
    recordNodePollEvidence(db, id, sample, when + 2_000);
    assert.equal(getNodeRoutingEvidence(db, id, when + 2_000), "unreliable");
    recordNodePollEvidence(db, id, sample, when + 16_000);
    assert.equal(getNodeRoutingEvidence(db, id, when + 16_000), "ready");
    recordNodePollEvidence(db, id, sample, when + 16_000);
    assert.equal(getNodeRoutingEvidence(db, id, when + 16_000), "ready");
    recordNodePollEvidence(db, id, null, when + 17_000);
    assert.equal(getNodeRoutingEvidence(db, id, when + 17_000), "failed");
  });
});

test("2× bills raw 3+7 GiB once across polling, and missing counter evidence preserves the checkpoint", async () => {
  await withFixture(async ({ db, relayIds, sim, app, headers, exitIds }) => {
    db.prepare("UPDATE xui_nodes SET billing_multiplier = 2 WHERE id = ?").run(relayIds[0]);
    const open = await app.inject({ method: "POST", url: endpoint, headers, payload: {
      mode: "new_account", preset: "daily_ai", exitSource: "pool",
      nodeIds: [relayIds[0]], exitId: exitIds[0], displayName: "演示计费",
    } });
    assert.equal(open.statusCode, 200, open.body);
    const bytes = 1024 ** 3;
    const rows = [...sim.nodes.values()][0]!;
    const counter = rows[0]!;
    rows[0] = { ...counter, rawUp: 3 * bytes, rawDown: 7 * bytes };
    const poll = async () => {
      const reply = await app.inject({ method: "POST", url: "/api/admin/traffic/poll-now", headers });
      assert.equal(reply.statusCode, 200, reply.body);
      return reply.json().accounts[0].cycleUsed2xBytes;
    };
    assert.equal(await poll(), 20 * bytes);
    assert.equal(await poll(), 20 * bytes);
    rows[0] = { ...counter, rawUp: 0, rawDown: 0, rawCountersVerified: false };
    assert.equal(await poll(), 20 * bytes);
    rows[0] = { ...counter, rawUp: 3 * bytes, rawDown: 7 * bytes };
    assert.equal(await poll(), 20 * bytes);
    const file = (db.pragma("database_list") as { file: string }[])[0]!.file;
    const reopened = initializeDatabase(file);
    try {
      assert.equal(getNodeRoutingEvidence(reopened, relayIds[0]!, TEST_NOW.getTime()), "never");
      await runTrafficPollTick({ database: reopened, xuiClient: sim.xuiClient, encKeyring: TOKEN_KEYRING,
        now: () => new Date(TEST_NOW.getTime() + 60_000) });
      const after = reopened.prepare("SELECT cycle_used_2x_bytes FROM traffic_accounts").all()[0] as { cycle_used_2x_bytes: number };
      assert.equal(after.cycle_used_2x_bytes, 20 * bytes);
      assert.equal(getNodeRoutingEvidence(reopened, relayIds[0]!, TEST_NOW.getTime() + 60_000), "unreliable");
    } finally { reopened.close(); }
  });
});

test("the administrative mount endpoint refuses stale and failed evidence without mutating the panel", async () => {
  await withFixture(async ({ app, headers, db, relayIds, exitIds, sim }) => {
    const id = relayIds[0]!;
    const now = TEST_NOW.getTime();
    const auth = { baseUrl: "https://relay-a.example.invalid/panel", apiToken: "fixture" };
    const sample = await sim.xuiClient.listInbounds(auth);
    recordNodePollEvidence(db, id, sample, now - 15 * 60_000);
    assert.equal(getNodeRoutingEvidence(db, id, now), "stale");
    const mount = () => app.inject({ method: "POST", headers,
      url: `/api/admin/traffic/residential-pool/exits/${exitIds[0]}/sync-nodes`,
      payload: { nodeIds: [id] },
    });
    const stale = await mount();
    assert.equal(stale.statusCode, 409);
    assert.equal(stale.json().error.code, "relay_routing_evidence_unavailable");
    recordNodePollEvidence(db, id, null, now);
    assert.equal(getNodeRoutingEvidence(db, id, now), "failed");
    assert.equal((await mount()).statusCode, 409);
    assert.equal(sim.changes.length, 0);
    assert.equal(count(db, "residential_exit_node_mounts"), 6);
  });
});

test("blueprint revision is tied to the unbound body and independent of the selected customer", () => {
  const first = {
    primaryRelayId: 1, secondaryRelayId: 2, primaryExitId: 3, standbyExitId: 4,
    requestId: randomUUID(),
    confirmedIps: { primaryRelay: "192.0.2.10", secondaryRelay: "192.0.2.11",
      primaryExit: "198.51.100.10", standbyExit: "198.51.100.11" },
  };
  const unbound = {
    R1: { host: null, port: null }, R2: { host: null, port: null },
    E1: { host: null, port: null }, E2: { host: null, port: null },
  };
  const firstResult = routerBlueprintHandoff(first, unbound);
  const secondResult = routerBlueprintHandoff({ ...first, requestId: randomUUID(), primaryRelayId: 5 },
    { ...unbound, R1: { host: "203.0.113.31", port: 443 } });
  const oldSourceDigest = createHash("sha256").update(JSON.stringify(Object.entries(firstResult.componentSha256))).digest("hex");
  assert.notEqual(ROUTER_BLUEPRINT_REVISION, oldSourceDigest);
  assert.equal(ROUTER_BLUEPRINT_REVISION, createHash("sha256").update(
    JSON.stringify(ROUTER_BLUEPRINT_BODIES.map(({ component, body }) => [component, body])),
  ).digest("hex"));
  assert.equal(firstResult.revision, secondResult.revision);
  assert.notEqual(firstResult.templateExport.files[0]!.templateSha256, secondResult.templateExport.files[0]!.templateSha256);
  assert.deepEqual(firstResult.componentSha256, secondResult.componentSha256);
});

test("the actual watchdog parser recognizes 325 exact replies for each selected primary", () => {
  const source = routerBlueprintTemplateExport({
    R1: { host: null, port: null }, R2: { host: null, port: null },
    E1: { host: null, port: null }, E2: { host: null, port: null },
  }).files.find((file) => file.component === "watchdog")!.body;
  const hosts = ["10.99.0.1", "192.0.2.5", "198.51.100.1"];
  const runProbe = (address: string, includeRejected: boolean) => {
    const rendered = source.replaceAll("@@E1_HEALTH_PROBE_HOST@@", address);
    const program = rendered.match(/^[ \t]+awk -v pfile=.* '\n([\s\S]*?)^[ \t]+\}' <"\$FIFO" &/m)?.[1];
    assert.ok(program, "the shipped AWK program must be present");
    const lastObservation = program.indexOf("\n            read_probe(now)\n");
    assert.ok(lastObservation > 0);
    // Keep the actual clock consumers, receive parser, RTT/window logic and loss counter.
    // Stop before the section that can invoke switch/restart commands.
    const clockBody = /function mono_now\([^\n]*\) \{\n[\s\S]*?^        \}/m;
    assert.match(program, clockBody);
    const safeProgram = program.slice(0, lastObservation)
      .replace(clockBody, "function mono_now() { return 1000 + NR }") +
      "\nif (last_reply_ts == now) { replies++; newest = NR }\n}\n" +
      "END { count_loss(15); print replies+0, newest+0, lost_cnt+0, last_reply_ts }\n";
    const valid = (host: string, n: number) => `64 bytes from ${host}: icmp_seq=${n} ttl=64 time=154.5 ms`;
    const lines = Array.from({ length: 325 }, (_, i) => valid(address, i + 1));
    for (let n = 326; includeRejected && n < 346; n++) {
      const wrong = address === hosts[0] ? "192.0.2.200" : hosts[0]!;
      lines.push([valid(wrong, n), valid(address + "0", n),
        `${valid(wrong, n)} bytes from ${address}:`, `no answer yet for icmp_seq=${n}`][n % 4]!);
    }
    const result = spawnSync("/usr/bin/awk", ["-v", `e1_probe_host=${address}`, "-v", "swfile=/dev/null", safeProgram],
      { input: lines.join("\n") + "\n", encoding: "utf8", timeout: 2_000 });
    assert.equal(result.status, 0, result.stderr);
    return result.stdout.trim().split(/\s+/).map(Number);
  };
  assert.deepEqual(hosts.map((host) => runProbe(host, false)), hosts.map(() => [325, 325, 0, 1325]));
  assert.deepEqual(hosts.map((host) => runProbe(host, true)), hosts.map(() => [325, 325, 15, 1325]));
  assert.match(source, /E1_HEALTH_PROBE_HOST="@@E1_HEALTH_PROBE_HOST@@"/);
  assert.match(source, /-v e1_probe_host="\$E1_HEALTH_PROBE_HOST"/);
  assert.match(source, /ping [^\n]+ -O "\$E1_HEALTH_PROBE_HOST"/);
});
