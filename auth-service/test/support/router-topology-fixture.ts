import type { FastifyInstance } from "fastify";
import type { RouterLeasedClient, RouterPairedPeer } from "../../src/traffic/router-slot-leases.js";
import type { XuiClient, XuiInboundSummary, XuiRemoteClient, XuiXrayTemplateSnapshot } from "../../src/traffic/xui-client.js";

export const ROUTER_FIXTURE_IPS = ["198.51.100.220", "198.51.100.230", "198.51.100.240"] as const;
export const ROUTER_FIXTURE_TEMPLATE = JSON.stringify({
  outbounds: [{ tag: "direct", protocol: "freedom" }, { tag: "blocked", protocol: "blackhole" }],
  routing: { rules: [{ type: "field", inboundTag: ["inbound-443"], outboundTag: "blocked" }] },
});

export function createRouterFixture() {
  const templates = new Map<string, XuiXrayTemplateSnapshot>();
  const nodes = new Map<string, XuiRemoteClient[]>();
  const proof: Array<{ method: "wg" | "http"; node: string; exit: string }> = [];
  const added: Array<{ node: string; enabledAtCreation: boolean; flow: string }> = [];
  const changes: string[] = [];
  const peers = new Map<string, { generation: number; peer: import("../../src/traffic/router-slot-leases.js").RouterPeerLease }>();
  const generations = new Map<string, number>();
  const retired = new Map<string, (RouterLeasedClient & { rawUp: number; rawDown: number; sessionsEnded: boolean })[]>();
  const parkedCounters = new Map<string, {rawUp: number;rawDown: number}>();
  const controls = { failWireGuard: false, wrongDailyIp: false, failUpdate: false, unknownUpdate: false, unknownCreate: false,
    baselineUnproven:false, staticRouteLost:false, prepareInterrupted:false, prepareRuntimeDrift:false };
  const availablePeers = (hostId: number) => Array.from({length:12}, (_,index) => {
    const prefix = `10.81.${hostId}.`;
    return {cidr:prefix+(index*4)+"/30",serverAddress:prefix+(index*4+1),clientAddress:prefix+(index*4+2)};
  });
  const preparedWrites: string[] = [];
  const runtimeTemplates = new Map<string,XuiXrayTemplateSnapshot>();
  const clients = (url: string) => {
    const existing = nodes.get(url);
    if (existing) return existing;
    const empty: XuiRemoteClient[] = [];
    nodes.set(url, empty);
    return empty;
  };
  const inbound = (url: string): XuiInboundSummary => ({
    id: 1, port: 443, protocol: "vless", remark: "演示入站", enabled: true,
    tag: "inbound-443", security: "reality", defaultFlow: "xtls-rprx-vision",
    requiresRoutingConfirm: true, clients: [...clients(url)],
  });
  const xuiClient: XuiClient = {
    routerSlotRuntime: {
      async prepareFixedTopology({baseUrl},{groupId,relay,previous,next}) {
        const current = templates.get(baseUrl) ?? {xraySettingJson:ROUTER_FIXTURE_TEMPLATE};
        if (current.xraySettingJson !== previous.xraySettingJson) throw new Error("Fixture maintenance compare failed");
        preparedWrites.push(baseUrl);
        if (controls.prepareInterrupted && baseUrl.includes("relay-b")) throw new Error("Fixture maintenance completion unknown");
        templates.set(baseUrl,next);
        runtimeTemplates.set(baseUrl,controls.prepareRuntimeDrift ? current : next);
        return {groupId,managementTarget:relay.managementTarget,isolatedMaintenance:true};
      },
      async readFixedTopology({baseUrl}) {
        return runtimeTemplates.get(baseUrl) ?? templates.get(baseUrl) ?? {xraySettingJson:ROUTER_FIXTURE_TEMPLATE};
      },
      async readFixedBaseline({baseUrl},fence,relay) {
        if (controls.baselineUnproven || relay.clients.some((item) =>
          clients(baseUrl).some((running) => running.clientEmail === item.clientEmail))) return null;
        return {...fence,priorUsageSettled:true,admissionClosed:true,sessionsEnded:true,
          counters:relay.clients.map((item) => ({
            ...item,...(parkedCounters.get(item.clientEmail) ?? {rawUp:28_672,rawDown:0}),
          }))};
      },
      async readPeerSlots({ hostId }) {
        return availablePeers(hostId);
      },
      async writePeer(fence, peer, action) {
        const key = `${peer.hostId}/${peer.cidr}`;
        if (action === "add") peers.set(key, {generation: fence.generation, peer});
        else if (peers.get(key)?.generation === fence.generation) peers.delete(key);
        return {...fence, outcome: "applied", noSharedRestart: true};
      },
      async readPeer(peer) { return peers.get(`${peer.hostId}/${peer.cidr}`) ?? null; },
      async readPairedDeviceKeys(pairing) {
        const encode = (number: number) => Buffer.alloc(32,number).toString("base64");
        return {...pairing,keys:{e1_business:encode(1),e1_probe:encode(2),e2_business:encode(3)}};
      },
      async writePairedPeer(fence,peer,action) {
        return xuiClient.routerSlotRuntime!.writePeer(fence,peer,action);
      },
      async readPairedPeer(generation,peer) {
        const stored = peers.get(`${peer.hostId}/${peer.cidr}`);
        if (!stored) return null;
        if (stored.generation !== generation || (stored.peer as RouterPairedPeer).devicePublicKey !== peer.devicePublicKey) {
          throw new Error("fixture peer identity unconfirmed");
        }
        return stored.peer as RouterPairedPeer;
      },
      async writeRelay(auth, fence, input) {
        const {baseUrl} = auth;
        const root = JSON.parse(templates.get(baseUrl)?.xraySettingJson ?? ROUTER_FIXTURE_TEMPLATE);
        if (input.action === "stage_fixed") {
          if (controls.unknownCreate || controls.unknownUpdate && baseUrl.includes("relay-b")) throw new Error("Fixture completion unknown");
          if (controls.failUpdate && baseUrl.includes("relay-b")) return {...fence, outcome: "rejected", noSharedRestart: true};
          for (const client of input.relay.clients) {
            const baseline = input.relay.initialCounters?.find((sample) => sample.clientUuid === client.clientUuid);
            if (!baseline) throw new Error("Fixture missing closed baseline");
            await xuiClient.addInboundClient(auth, {...client, protocol: "vless", comment: "", enable: false});
            const added = clients(baseUrl).at(-1)!;
            clients(baseUrl)[clients(baseUrl).length-1] = {...added,rawUp:baseline.rawUp,rawDown:baseline.rawDown};
            generations.set(client.clientUuid, fence.generation);
          }
        } else {
          const own = new Set(input.relay.clients.filter((client) => generations.get(client.clientUuid) === fence.generation)
            .map((client) => client.clientUuid));
          const final = clients(baseUrl).filter((client) => own.has(client.clientUuid));
          const emails = new Set(final.map((client) => client.clientEmail));
          retired.set(`${fence.generation}/${fence.operation}`, final.map(({clientUuid,rawUp,rawDown}) => ({
            ...input.relay.clients.find((client) => client.clientUuid === clientUuid)!,
            rawUp,rawDown,sessionsEnded:true,
          })));
          for (const client of final) {
            parkedCounters.set(client.clientEmail,{rawUp:client.rawUp,rawDown:client.rawDown});
            clients(baseUrl).splice(clients(baseUrl).indexOf(client), 1);
            generations.delete(client.clientUuid);
          }
          if (input.action === "remove" || controls.staticRouteLost) {
            root.routing.rules = root.routing.rules.filter((rule: {user?: string[]}) =>
              !(rule.user?.length === 1 && emails.has(rule.user[0]!)));
            const updated = {xraySettingJson:JSON.stringify(root)};
            templates.set(baseUrl,updated);
            runtimeTemplates.set(baseUrl,updated);
          }
        }
        return {...fence, outcome: "applied", noSharedRestart: true};
      },
      async readRelay({baseUrl}, relay) {
        const ids = new Set(relay.clients.map((row) => row.clientUuid));
        const owned = clients(baseUrl).filter((row) => ids.has(row.clientUuid));
        if (owned.length === 0) return null;
        return {generation: generations.get(owned[0]!.clientUuid) ?? -1,
          clients: owned.map((client) => ({...client, rawCountersVerified: true}))};
      },
      async readRetiredCounters(_auth, fence) {
        const counters = retired.get(`${fence.generation}/${fence.operation}`);
        return counters ? {...fence, counters} : null;
      },
    },
    async testConnection() { return { ok: true, inboundCount: 1, enabledInboundCount: 1, clientCount: 0 }; },
    async listInbounds({ baseUrl }) { return [inbound(baseUrl)]; },
    async getXrayTemplate({ baseUrl }) {
      return templates.get(baseUrl) ?? { xraySettingJson: ROUTER_FIXTURE_TEMPLATE };
    },
    async updateXrayTemplate({ baseUrl }, template) {
      changes.push(baseUrl);
      const candidateB = baseUrl.includes("relay-b") && template.xraySettingJson !== ROUTER_FIXTURE_TEMPLATE;
      if (controls.unknownUpdate && candidateB) throw new Error("Fixture template completion unknown");
      templates.set(baseUrl, template);
      runtimeTemplates.set(baseUrl, template);
      if (controls.failUpdate && candidateB) throw new Error("Fixture applied template, response lost");
    },
    async testOutbounds({ baseUrl }, { outbounds, mode }) {
      return outbounds.map((outbound) => {
        const settings = outbound.settings as { servers?: Array<{ address: string }> };
        const exit = settings.servers?.[0]?.address ?? "";
        proof.push({ method: "http", node: new URL(baseUrl).hostname, exit });
        return { tag: String(outbound.tag), mode, delayMs: 18, error: null, success: true, httpStatus: 204 };
      });
    },
    async verifyRouterWireGuardPath({ baseUrl }, { outbound, expectedEgressIp }) {
      const settings = outbound.settings as { redirect?: string };
      proof.push({ method: "wg", node: new URL(baseUrl).hostname, exit: expectedEgressIp });
      return { tag: String(outbound.tag), observedEgressIp: expectedEgressIp,
        handshake: !controls.failWireGuard && settings.redirect === `${expectedEgressIp}:51820` };
    },
    async verifyRouterDailyPath({ baseUrl }, { outbound, expectedEgressIp }) {
      const settings = outbound.settings as { servers?: Array<{ address: string }>; peers?: Array<{ endpoint: string }> };
      const endpoint = settings.peers?.[0]?.endpoint;
      const exit = settings.servers?.[0]?.address ?? (endpoint ? new URL(`http://${endpoint}`).hostname : "");
      proof.push({ method: "http", node: new URL(baseUrl).hostname, exit });
      return { tag: String(outbound.tag), httpStatus: exit === expectedEgressIp ? 204 : 502, delayMs: 18,
        observedEgressIp: controls.wrongDailyIp ? ROUTER_FIXTURE_IPS[1] : exit };
    },
    async addInboundClient({ baseUrl }, input) {
      added.push({ node: baseUrl, enabledAtCreation: input.enable !== false, flow: input.flow });
      if (controls.unknownCreate) throw new Error("Fixture transport completion unknown");
      clients(baseUrl).push({
        inboundId: input.inboundId, inboundPort: 443, inboundProtocol: input.protocol,
        inboundRemark: "演示入站", inboundEnabled: true,
        clientUuid: input.clientUuid, clientEmail: input.clientEmail, subId: input.subId,
        flow: input.flow, comment: input.comment, enabled: input.enable !== false, rawUp: 0, rawDown: 0,
        totalBytes: input.totalBytes ?? 0, expiryTimeMs: input.expiryTimeMs ?? 0, resetDays: 0,
      });
    },
    async deleteInboundClient({ baseUrl }, input) {
      const list = clients(baseUrl);
      const index = list.findIndex((client) => client.clientUuid === input.clientUuid);
      if (index >= 0) list.splice(index, 1);
    },
    async bulkSetEnable({ baseUrl }, emails, enabled) {
      const list = clients(baseUrl);
      list.forEach((client, index) => {
        if (emails.includes(client.clientEmail)) list[index] = { ...client, enabled };
      });
    },
    async fetchClientSubLinks({ baseUrl }, input) {
      const client = clients(baseUrl).find((entry) => entry.clientEmail === input.clientEmail && entry.enabled);
      return client ? [`vless://${client.clientUuid}@fixture.example.invalid:443?security=reality#demo`] : [];
    },
    async updateInboundClient() { throw new Error("Not used in this isolated fixture"); },
    async updateInboundClientComment() { throw new Error("Not used in this isolated fixture"); },
    async bulkAdjust() { throw new Error("Not used in this isolated fixture"); },
    async resetClientTraffic() { throw new Error("Not used in this isolated fixture"); },
  };
  return {xuiClient,nodes,templates,runtimeTemplates,proof,added,changes,controls,peers,preparedWrites,availablePeers};
}

export async function seedRouterFixture(app: FastifyInstance, headers: Record<string, string>) {
  async function seed(path: string, payload: object, status: number) {
    const response = await app.inject({ method: "POST", url: `/api/admin/traffic/${path}`, headers, payload });
    if (response.statusCode !== status) throw new Error(`Fixture setup failed at ${path}: ${response.body}`);
    return response.json();
  }
  const relayIds: number[] = [];
  for (const [index, letter] of ["a", "b"].entries()) {
    const response = await seed("nodes", { code: `relay-${letter}`, label: `中转 ${index + 1} · 演示数据`,
      baseUrl: `https://relay-${letter}.example.invalid/panel`, relayIp: `203.0.113.${10 + index}`,
      apiToken: "synthetic-router-fixture", billingMultiplier: 1 }, 201);
    relayIds.push(response.node.id);
  }
  await seed("poll-now", {}, 200);
  const exitIds: number[] = [];
  for (const [index, ip] of ROUTER_FIXTURE_IPS.entries()) {
    const rawText = "NSP-EXIT://" + Buffer.from(JSON.stringify({
      v: 1, hostLabel: `家宽 ${index + 1} · 演示数据`, primaryIp: ip,
      exits: [
        { label: `家宽 ${index + 1} · 演示数据`, connectHost: ip, connectPort: 26001, protocol: "shadowsocks",
          method: "2022-blake3-aes-128-gcm", password: Buffer.alloc(16, index + 20).toString("base64") },
        { connectHost: ip, connectPort: 51820, protocol: "freedom_redirect" },
      ],
    })).toString("base64url");
    const response = await seed("residential-pool/import", { rawText, allocationMode: "exclusive" }, 200);
    exitIds.push(response.residentialPool.exits.find((item: { egressIp: string; exitClass: string }) =>
      item.egressIp === ip && item.exitClass === "proxy").id);
  }
  return { relayIds, exitIds };
}
