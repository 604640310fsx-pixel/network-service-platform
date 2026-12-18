import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash, generateKeyPairSync, randomUUID, sign as cryptoSign } from "node:crypto";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { buildApp } from "../src/app.js";
import type { DatabaseConnection } from "../src/db.js";
import { issueCsrfToken } from "../src/http/csrf.js";
import { computeSessionTokenHash, generateSessionToken } from "../src/session/session-token.js";
import { prepareRouterFixedGroup } from "../src/traffic/residential-exit-service.js";
import { prepareRouterDevicePreflightBundle } from "../src/traffic/router-onboarding.js";
import type { RouterLeasedRelay, RouterPeerSlot, RouterSlotRuntime } from "../src/traffic/router-slot-leases.js";
import {
  createWireGuardKeyPossessionProof,
  generateWireGuardKeyPair,
} from "../src/traffic/router-wg-key-pairing.js";
import {
  buildGroupClaimReceiptSigningPayload,
  type Stage2LocalDeployRuntimeConfig,
} from "../src/traffic/stage2-oneclick-delivery.js";
import { encryptTrafficSecret } from "../src/traffic/traffic-crypto.js";
import { recordNodePollEvidence } from "../src/traffic/traffic-service.js";
import type { XuiClient, XuiInboundSummary, XuiNodeAuth, XuiRemoteClient, XuiXrayTemplateSnapshot } from "../src/traffic/xui-client.js";
import { insertAuthenticationUser, withAuthenticationDatabase } from "./auth/helpers.js";
import { CSRF_KEY, DELIVERY_KEYRING, TOKEN_KEYRING } from "./payment/helpers.js";

const sha256 = (value: string) => createHash("sha256").update(value).digest("hex");
const THIS_DIR = dirname(fileURLToPath(import.meta.url));
// dist/test -> auth-service -> src -> live-guardian/bin
const LIVE_GUARDIAN_BIN = resolve(THIS_DIR, "../../../live-guardian/bin");
const PYTHON_BIN =
  process.env.STAGE2_PYTHON_BIN ??
  "/Users/fangsixiao/.local/bin/python3.11";

function createAdminSession(database: DatabaseConnection, userId: number, now: Date) {
  const token = generateSessionToken(TOKEN_KEYRING, () => Buffer.alloc(32, (userId % 200) + 41));
  const familyId = `stage2-family-${userId}-${randomUUID().slice(0, 8)}`;
  const nowIso = now.toISOString();
  const expiresIso = new Date(now.getTime() + 7 * 24 * 60 * 60 * 1_000).toISOString();
  database.prepare("INSERT INTO session_families (id, user_id, created_at) VALUES (?, ?, ?)").run(familyId, userId, nowIso);
  database
    .prepare(
      `INSERT INTO sessions (
         token_hash, hmac_key_version, user_id, session_family_id, audience,
         created_at, expires_at, last_seen_at, revoked_at
       ) VALUES (?, ?, ?, ?, 'web', ?, ?, ?, NULL)`,
    )
    .run(token.tokenHash, token.hmacKeyVersion, userId, familyId, nowIso, expiresIso, nowIso);
  return {
    cookie: `__Host-web_session=${token.rawToken}`,
    csrfToken: issueCsrfToken(CSRF_KEY, computeSessionTokenHash(token.rawToken, TOKEN_KEYRING).tokenHash),
  };
}

function makeInitialXrayTemplate(inboundTag: string): XuiXrayTemplateSnapshot {
  return {
    xraySettingJson: JSON.stringify({
      log: { loglevel: "warning" },
      outbounds: [
        { tag: "direct", protocol: "freedom" },
        { tag: "blocked", protocol: "blackhole" },
      ],
      routing: {
        domainStrategy: "AsIs",
        rules: [
          { type: "field", inboundTag: [inboundTag], outboundTag: "blocked" },
        ],
      },
    }),
  };
}

function createInMemoryStage2XuiAndRuntime(
  peerSlotsByHost: ReadonlyMap<number, readonly RouterPeerSlot[]>,
): XuiClient {
  const templates = new Map<string, XuiXrayTemplateSnapshot>();
  const stagedRelays = new Map<string, { generation: number; clients: XuiRemoteClient[] }>();
  const inboundFor = (baseUrl: string): XuiInboundSummary => ({
    id: 1,
    port: 443,
    protocol: "vless",
    security: "reality",
    defaultFlow: "xtls-rprx-vision",
    requiresRoutingConfirm: false,
    tag: "inbound-443",
    remark: "XR30-Reality-443",
    enabled: true,
    clients: [],
  });
  const getTpl = (baseUrl: string) => {
    let tpl = templates.get(baseUrl);
    if (!tpl) {
      tpl = makeInitialXrayTemplate(inboundFor(baseUrl).tag!);
      templates.set(baseUrl, tpl);
    }
    return tpl;
  };
  const routerSlotRuntime: RouterSlotRuntime = {
    async prepareFixedTopology(auth, input) {
      templates.set(auth.baseUrl, input.next);
      return {
        groupId: input.groupId,
        managementTarget: input.relay.managementTarget,
        isolatedMaintenance: true,
      };
    },
    async readFixedTopology(auth) {
      return getTpl(auth.baseUrl);
    },
    async readFixedBaseline(_auth, fence, relay) {
      return {
        ...fence,
        priorUsageSettled: true,
        admissionClosed: true,
        sessionsEnded: true,
        counters: relay.clients.map((c) => ({ ...c, rawUp: 0, rawDown: 0 })),
      };
    },
    async readPeerSlots(host) {
      return peerSlotsByHost.get(host.hostId) ?? [];
    },
    async writePeer(fence) {
      return { ...fence, outcome: "applied", noSharedRestart: true };
    },
    async readPeer() {
      return null;
    },
    async writeRelay(auth, fence, input) {
      if (input.action === "stage_fixed") {
        stagedRelays.set(`${auth.baseUrl}:${fence.generation}`, {
          generation: fence.generation,
          clients: input.relay.clients.map((c) => ({
            inboundId: c.inboundId,
            inboundPort: 443,
            inboundProtocol: "vless",
            inboundRemark: "XR30-Reality-443",
            inboundEnabled: true,
            clientUuid: c.clientUuid,
            clientEmail: c.clientEmail,
            subId: c.subId,
            flow: c.flow,
            comment: "",
            enabled: false,
            rawCountersVerified: true,
            rawUp: 0,
            rawDown: 0,
            totalBytes: 0,
            expiryTimeMs: 0,
            resetDays: 0,
          })),
        });
      }
      return { ...fence, outcome: "applied", noSharedRestart: true };
    },
    async readRelay(auth, _relay, generation) {
      if (generation === undefined) return null;
      return stagedRelays.get(`${auth.baseUrl}:${generation}`) ?? null;
    },
    async readRetiredCounters(_auth, fence, relay) {
      return {
        ...fence,
        counters: relay.clients.map((c) => ({ ...c, rawUp: 0, rawDown: 0, sessionsEnded: true })),
      };
    },
  };

  return {
    routerSlotRuntime,
    async testConnection() {
      return { ok: true, inboundCount: 1, enabledInboundCount: 1, clientCount: 0, latencyMs: 5, error: null };
    },
    async listInbounds(auth: XuiNodeAuth) {
      return [inboundFor(auth.baseUrl)];
    },
    async addInboundClient() {
      return undefined;
    },
    async updateInboundClient() {
      return undefined;
    },
    async updateInboundClientComment() {
      return undefined;
    },
    async deleteInboundClient() {
      return undefined;
    },
    async bulkSetEnable() {
      return undefined;
    },
    async bulkAdjust() {
      return undefined;
    },
    async resetClientTraffic() {
      return undefined;
    },
    async fetchClientSubLinks() {
      return [];
    },
    async getXrayTemplate(auth: XuiNodeAuth) {
      return getTpl(auth.baseUrl);
    },
    async verifyRouterDailyPath(_auth, input) {
      return {
        tag: String(input.outbound.tag),
        httpStatus: 204,
        delayMs: 12,
        observedEgressIp: input.expectedEgressIp,
      };
    },
    async verifyRouterWireGuardPath(_auth, input) {
      return {
        tag: String(input.outbound.tag),
        handshake: true,
        observedEgressIp: input.expectedEgressIp,
      };
    },
  };
}

function seedPureWgStandbyTopology(
  db: DatabaseConnection,
  nowIso: string,
  suffix: string,
  e1Ip: string,
  e2Ip: string,
  r1Ip: string,
  r2Ip: string,
) {
  const nowMs = Date.parse(nowIso);
  const insertNode = (code: string, relayIp: string, baseUrl: string): number => {
    const encUrl = encryptTrafficSecret(baseUrl, "xui_node_url", code.toLowerCase(), TOKEN_KEYRING);
    const encTok = encryptTrafficSecret(`tok-${code}`, "xui_node_token", code.toLowerCase(), TOKEN_KEYRING);
    const r = db
      .prepare(
        `INSERT INTO xui_nodes (
           code, label, region, relay_ip, public_host, billing_multiplier, is_enabled,
           url_key_version, url_nonce, url_ciphertext, url_tag,
           token_key_version, token_nonce, token_ciphertext, token_tag,
           last_synced_at, last_sync_status, created_at, updated_at
         ) VALUES (?, ?, 'US-West', ?, ?, 1, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'ok', ?, ?)`,
      )
      .run(
        code,
        `Relay ${code}`,
        relayIp,
        relayIp,
        encUrl.keyVersion,
        encUrl.nonce,
        encUrl.ciphertext,
        encUrl.tag,
        encTok.keyVersion,
        encTok.nonce,
        encTok.ciphertext,
        encTok.tag,
        nowIso,
        nowIso,
        nowIso,
      );
    const id = Number(r.lastInsertRowid);
    // Two consecutive quiet polls mark routingEvidence = 'ready'
    recordNodePollEvidence(db, id, [], nowMs - 60_000);
    recordNodePollEvidence(db, id, [], nowMs);
    return id;
  };
  const r1 = insertNode(`r1-${suffix}`, r1Ip, `https://panel-r1-${suffix}.example.test:2053`);
  const r2 = insertNode(`r2-${suffix}`, r2Ip, `https://panel-r2-${suffix}.example.test:2053`);

  const h1 = Number(
    db
      .prepare(
        `INSERT INTO residential_exit_hosts (host_key, label, region, isp, source_type, primary_ip, created_at, updated_at)
         VALUES (?, ?, 'US-LA', 'ATT', 'managed_host', ?, ?, ?)`,
      )
      .run(`e1-host-${suffix}`, `Primary E1 ${suffix}`, e1Ip, nowIso, nowIso).lastInsertRowid,
  );
  const h2 = Number(
    db
      .prepare(
        `INSERT INTO residential_exit_hosts (host_key, label, region, isp, source_type, primary_ip, created_at, updated_at)
         VALUES (?, ?, 'US-SJ', 'Comcast', 'managed_host', ?, ?, ?)`,
      )
      .run(`e2-host-${suffix}`, `PureWG E2 ${suffix}`, e2Ip, nowIso, nowIso).lastInsertRowid,
  );

  // E1 has BOTH proxy (for dailyE1) AND wg_carrier (for liveE1)
  const e1Proxy = Number(
    db
      .prepare(
        `INSERT INTO residential_exits (
           exit_key, host_id, label, region, isp, exit_class, protocol, connect_host, connect_port,
           egress_ip, allocation_mode, max_accounts, purity_status, health_status, last_probed_at, created_at, updated_at
         ) VALUES (?, ?, ?, 'US-LA', 'ATT', 'proxy', 'socks', ?, 26001, ?, 'shared', 2, 'clean', 'ok', ?, ?, ?)`,
      )
      .run(`e1-${suffix}:26001`, h1, `E1 Proxy ${suffix}`, `e1-proxy-${suffix}.example.test`, e1Ip, nowIso, nowIso, nowIso).lastInsertRowid,
  );
  const e1Carrier = Number(
    db
      .prepare(
        `INSERT INTO residential_exits (
           exit_key, host_id, label, region, isp, exit_class, protocol, connect_host, connect_port,
           egress_ip, allocation_mode, max_accounts, purity_status, health_status, last_probed_at, created_at, updated_at
         ) VALUES (?, ?, ?, 'US-LA', 'ATT', 'wg_carrier', 'freedom_redirect', ?, 51820, ?, 'shared', 2, 'clean', 'ok', ?, ?, ?)`,
      )
      .run(`e1-${suffix}:wg`, h1, `E1 WG ${suffix}`, e1Ip, e1Ip, nowIso, nowIso, nowIso).lastInsertRowid,
  );
  // E2 is PURE wg_carrier ONLY (ZERO proxy row on E2!)
  const e2Carrier = Number(
    db
      .prepare(
        `INSERT INTO residential_exits (
           exit_key, host_id, label, region, isp, exit_class, protocol, connect_host, connect_port,
           egress_ip, allocation_mode, max_accounts, purity_status, health_status, last_probed_at, created_at, updated_at
         ) VALUES (?, ?, ?, 'US-SJ', 'Comcast', 'wg_carrier', 'freedom_redirect', ?, 51820, ?, 'shared', 3, 'clean', 'ok', ?, ?, ?)`,
      )
      .run(`e2-${suffix}:wg`, h2, `E2 Pure WG ${suffix}`, e2Ip, e2Ip, nowIso, nowIso, nowIso).lastInsertRowid,
  );

  return { r1, r2, h1, h2, e1Proxy, e1Carrier, e2Carrier, r1Ip, r2Ip, e1Ip, e2Ip };
}

test("Stage 2 E2E: Pure WG E2, A-tenant one-click signed deploy + Worker KEX PoP + claim receipt, B-tenant idempotency/mismatch/back-select/reissue", async () => {
  const workDir = mkdtempSync(join(tmpdir(), "xr30-stage2-auth-"));
  chmodSync(workDir, 0o700);
  const tenantsRoot = join(workDir, "tenants");
  const credsRoot = join(workDir, "creds");
  const stagingDir = join(workDir, "staging");
  const metaDir = join(workDir, "meta");
  const legacyRoot = join(workDir, "legacy-fsx");
  const workerSockDir = join(workDir, "socks");
  for (const d of [tenantsRoot, credsRoot, stagingDir, metaDir, join(legacyRoot, "config"), workerSockDir]) {
    mkdirSync(d, { recursive: true, mode: 0o700 });
    chmodSync(d, 0o700);
  }

  // Legacy xr30-fsx read-only fixture
  const legacyCfgPath = join(legacyRoot, "config", "guardian_config.json");
  writeFileSync(
    legacyCfgPath,
    JSON.stringify({
      sample_guard_mode: true,
      feishu_app: { local_menu_port: 28499, app_id_sha256: sha256("cli_legacy_fsx_001") },
      vip_customers: {
        "xr30-fsx": {
          enabled: true,
          binding_mode: "adopted_existing_readonly",
          vip_chat_id_sha256: sha256("oc_legacy_fsx_chat"),
        },
      },
    }),
    { mode: 0o600 },
  );
  const legacyBefore = readFileSync(legacyCfgPath, "utf8");

  // Ephemeral Ed25519 keypairs (Auth deploy key + fnOS receipt key)
  const authPair = generateKeyPairSync("ed25519");
  const authPrivPem = authPair.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const authPubPem = authPair.publicKey.export({ type: "spki", format: "pem" }).toString();
  const fnosPair = generateKeyPairSync("ed25519");
  const fnosPrivPem = fnosPair.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const fnosPubPem = fnosPair.publicKey.export({ type: "spki", format: "pem" }).toString();
  const fnosPrivFile = join(metaDir, "fnos_receipt.priv.pem");
  writeFileSync(fnosPrivFile, fnosPrivPem, { mode: 0o600 });

  const trustKeysFile = join(metaDir, "trust_keys.json");
  writeFileSync(
    trustKeysFile,
    JSON.stringify({
      schema_version: 1,
      kind: "xr30_fnos_deploy_trust_keys_v1",
      env: "stage2_local",
      receiver_id: "fnos-local-1",
      keys: {
        "auth-deploy-key-1": { status: "active", public_key_pem: authPubPem },
      },
    }),
    { mode: 0o600 },
  );

  // Local loopback Feishu stand-in HTTP server
  const feishuMenuPosts: Array<{ chatId: string; names: string[] }> = [];
  const fakeFeishu = createServer((req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const body = chunks.length > 0 ? (JSON.parse(Buffer.concat(chunks).toString("utf8")) as Record<string, unknown>) : {};
      const send = (code: number, payload: unknown) => {
        const raw = Buffer.from(JSON.stringify(payload), "utf8");
        res.writeHead(code, { "Content-Type": "application/json", "Content-Length": String(raw.length) });
        res.end(raw);
      };
      if (req.url === "/open-apis/auth/v3/tenant_access_token/internal") {
        return send(200, { code: 0, tenant_access_token: "t-stage2-local", expire: 7200 });
      }
      if (req.method === "GET" && req.url?.endsWith("/menu_tree")) {
        return send(200, { code: 0, data: { menu_tree: { chat_menu_top_levels: [] } } });
      }
      if (req.method === "POST" && req.url?.endsWith("/menu_tree")) {
        const chatId = req.url.split("/chats/")[1]?.split("/")[0] ?? "unknown";
        const lvls = (((body.menu_tree as Record<string, unknown> | undefined)?.chat_menu_top_levels) ?? []) as Array<Record<string, unknown>>;
        const out = lvls.map((item, idx) => ({
          chat_menu_top_level_id: `menu_${chatId}_${idx + 1}`,
          chat_menu_item: item.chat_menu_item,
        }));
        feishuMenuPosts.push({
          chatId,
          names: out.map((x) => String((x.chat_menu_item as Record<string, unknown>).name)),
        });
        return send(200, { code: 0, msg: "ok", data: { menu_tree: { chat_menu_top_levels: out } } });
      }
      return send(200, { code: 0, data: {} });
    });
  });
  await new Promise<void>((resolveListen) => fakeFeishu.listen(0, "127.0.0.1", resolveListen));
  const feishuBaseUrl = `http://127.0.0.1:${(fakeFeishu.address() as AddressInfo).port}`;

  try {
    await withAuthenticationDatabase(async (database) => {
      const now = new Date();
      const nowIso = now.toISOString();
      const adminId = await insertAuthenticationUser(database, {
        email: "ops-stage2@example.test",
        passwordHash: "$argon2id$v=19$m=65536,t=3,p=1$dummyhashfordemo$dummyhashfordemo",
        role: "admin",
        status: "active",
      });
      const session = createAdminSession(database, adminId, now);

      // Seed 2 independent pure-WG-E2 topologies (A and B)
      const topoA = seedPureWgStandbyTopology(database, nowIso, "a", "198.51.100.11", "203.0.113.21", "192.0.2.101", "192.0.2.102");
      const topoB = seedPureWgStandbyTopology(database, nowIso, "b", "198.51.100.12", "203.0.113.22", "192.0.2.103", "192.0.2.104");

      const peerSlots = new Map<number, readonly RouterPeerSlot[]>([
        [topoA.h1, [
          { cidr: "10.66.1.0/30", serverAddress: "10.66.1.1", clientAddress: "10.66.1.2" },
          { cidr: "10.66.1.4/30", serverAddress: "10.66.1.5", clientAddress: "10.66.1.6" },
        ]],
        [topoA.h2, [
          { cidr: "10.66.2.0/30", serverAddress: "10.66.2.1", clientAddress: "10.66.2.2" },
        ]],
        [topoB.h1, [
          { cidr: "10.66.3.0/30", serverAddress: "10.66.3.1", clientAddress: "10.66.3.2" },
          { cidr: "10.66.3.4/30", serverAddress: "10.66.3.5", clientAddress: "10.66.3.6" },
        ]],
        [topoB.h2, [
          { cidr: "10.66.4.0/30", serverAddress: "10.66.4.1", clientAddress: "10.66.4.2" },
        ]],
      ]);
      const xuiClient = createInMemoryStage2XuiAndRuntime(peerSlots);

      // Prepare fixed groups using REAL prepareRouterFixedGroup (proves pure WG E2 works end-to-end in backend!)
      await prepareRouterFixedGroup(
        { database, encKeyring: TOKEN_KEYRING, xuiClient, now: () => now },
        {
          primaryRelayId: topoA.r1,
          secondaryRelayId: topoA.r2,
          primaryExitId: topoA.e1Proxy,
          standbyExitId: topoA.e2Carrier, // PURE WG E2!
          requestId: "prep-a",
          confirmedIps: {
            primaryRelay: topoA.r1Ip,
            secondaryRelay: topoA.r2Ip,
            primaryExit: topoA.e1Ip,
            standbyExit: topoA.e2Ip,
          },
        },
        {
          e1_business: peerSlots.get(topoA.h1)![0]!,
          e1_probe: peerSlots.get(topoA.h1)![1]!,
          e2_business: peerSlots.get(topoA.h2)![0]!,
        },
        adminId,
      );
      await prepareRouterFixedGroup(
        { database, encKeyring: TOKEN_KEYRING, xuiClient, now: () => now },
        {
          primaryRelayId: topoB.r1,
          secondaryRelayId: topoB.r2,
          primaryExitId: topoB.e1Proxy,
          standbyExitId: topoB.e2Carrier, // PURE WG E2!
          requestId: "prep-b",
          confirmedIps: {
            primaryRelay: topoB.r1Ip,
            secondaryRelay: topoB.r2Ip,
            primaryExit: topoB.e1Ip,
            standbyExit: topoB.e2Ip,
          },
        },
        {
          e1_business: peerSlots.get(topoB.h1)![0]!,
          e1_probe: peerSlots.get(topoB.h1)![1]!,
          e2_business: peerSlots.get(topoB.h2)![0]!,
        },
        adminId,
      );

      const stage2Delivery: Stage2LocalDeployRuntimeConfig = {
        env: "stage2_local",
        receiverId: "fnos-local-1",
        signingKeyId: "auth-deploy-key-1",
        signingPrivateKeyPem: authPrivPem,
        trustedReceiptKeys: {
          "fnos-receipt-key-1": { publicKeyPem: fnosPubPem, status: "active" },
        },
        pythonBin: PYTHON_BIN,
        onboardScriptPath: join(LIVE_GUARDIAN_BIN, "onboard_vip_customer.py"),
        botScriptPath: join(LIVE_GUARDIAN_BIN, "feishu_ws_bot.py"),
        dispatcherScriptPath: join(LIVE_GUARDIAN_BIN, "feishu_menu_dispatcher.py"),
        tenantsRoot,
        credsRoot,
        stagingDir,
        routesFile: join(metaDir, "shared_menu_routes.json"),
        trustKeysFile,
        deployLedgerFile: join(metaDir, "deploy_ledger.json"),
        legacyRoot,
        workerSocketDir: workerSockDir,
        publicMenuBaseUrl: "https://menu.example.test:8443",
        claimRegistryDbPath: join(metaDir, "claim_registry.sqlite3"),
        receiptSigningKeyFile: fnosPrivFile,
        receiptSigningKeyId: "fnos-receipt-key-1",
        feishuApiBase: feishuBaseUrl,
        syntheticLoopbackFeishu: true,
      };

      const app = buildApp({
        trafficAdmin: {
          database,
          tokenHmacKeyring: TOKEN_KEYRING,
          encKeyring: TOKEN_KEYRING,
          deliveryEncKeyring: DELIVERY_KEYRING,
          csrfSigningKey: CSRF_KEY,
          xuiClient,
          stage2Delivery,
          routerOnboarding: {
            deviceKeyPairingEnabled: true,
            prepareDeviceBundle: async (scope) => prepareRouterDevicePreflightBundle(scope),
            authorizeDeviceTransport: () => true,
          },
          now: () => now,
        },
      });
      await app.ready();

      try {
        const headers = {
          cookie: session.cookie,
          "x-csrf-token": session.csrfToken,
        };

        // 1) Register pre-registered XR30 devices (A & B) and Feishu bot apps (A & B)
        const devAWorkerPair = generateWireGuardKeyPair();
        const devAToken = "11".repeat(32);
        const devACommit = sha256(devAToken);
        const devBWorkerPair = generateWireGuardKeyPair();
        const devBCommit = sha256("22".repeat(32));

        const regDevA = await app.inject({
          method: "POST",
          url: "/api/admin/traffic/xr30-inventory",
          headers,
          payload: {
            deviceId: "xr30-inv-a",
            label: "XR30 Stock A",
            deviceCommitment: devACommit,
            deviceWorkerKexPublicKey: devAWorkerPair.publicKey,
          },
        });
        assert.equal(regDevA.statusCode, 200);
        const regDevB = await app.inject({
          method: "POST",
          url: "/api/admin/traffic/xr30-inventory",
          headers,
          payload: {
            deviceId: "xr30-inv-b",
            label: "XR30 Stock B",
            deviceCommitment: devBCommit,
            deviceWorkerKexPublicKey: devBWorkerPair.publicKey,
          },
        });
        assert.equal(regDevB.statusCode, 200);

        const appAId = "cli_stage2_alpha_e2e";
        const appASha = sha256(appAId);
        const appBId = "cli_stage2_beta_e2e";
        const appBSha = sha256(appBId);
        const regAppA = await app.inject({
          method: "POST",
          url: "/api/admin/traffic/feishu-apps",
          headers,
          payload: {
            appIdSha256: appASha,
            botName: "Bot-Alpha",
            enterpriseTenantKey: "ent-alpha-01",
            adminOpenIds: ["ou_alpha_admin_01"],
            credRef: `feishu_app_${appASha.slice(0, 16)}.secret.json`,
          },
        });
        assert.equal(regAppA.statusCode, 200);
        const regAppB = await app.inject({
          method: "POST",
          url: "/api/admin/traffic/feishu-apps",
          headers,
          payload: {
            appIdSha256: appBSha,
            botName: "Bot-Beta",
            enterpriseTenantKey: "ent-beta-02",
            adminOpenIds: ["ou_beta_admin_02"],
            credRef: `feishu_app_${appBSha.slice(0, 16)}.secret.json`,
          },
        });
        assert.equal(regAppB.statusCode, 200);

        // 2) A-Tenant: ONE-CLICK provision with pure WG E2 + XR30 A + Feishu Bot A
        const reqIdA = randomUUID();
        const resA = await app.inject({
          method: "POST",
          url: "/api/admin/traffic/one-click-provision",
          headers,
          payload: {
            mode: "new_account",
            exitSource: "pool",
            preset: "router_wg_live",
            nodeIds: [topoA.r1, topoA.r2],
            exitId: topoA.e1Proxy,
            displayName: "Customer A Live",
            monthlyQuotaBytes: 500 * 1024 * 1024 * 1024,
            cycleDays: 30,
            note: "Stage 2 A-tenant",
            inventoryDeviceId: "xr30-inv-a",
            feishuAppIdSha256: appASha,
            routerTopology: {
              primaryRelayId: topoA.r1,
              secondaryRelayId: topoA.r2,
              primaryExitId: topoA.e1Proxy,
              standbyExitId: topoA.e2Carrier,
              requestId: reqIdA,
              confirmedIps: {
                primaryRelay: topoA.r1Ip,
                secondaryRelay: topoA.r2Ip,
                primaryExit: topoA.e1Ip,
                standbyExit: topoA.e2Ip,
              },
            },
          },
        });
        assert.equal(resA.statusCode, 200, resA.body);
        const bodyA = resA.json() as Record<string, unknown>;
        const acctA = bodyA.account as Record<string, unknown>;
        const delivA = acctA.routerDelivery as Record<string, unknown>;
        const s2A = delivA.stage2Delivery as Record<string, unknown>;
        assert.equal(delivA.phase, "assigned");
        assert.equal(delivA.activatedAt, null);
        assert.equal(s2A.claimStatus, "awaiting_group_claim");
        assert.equal(s2A.deployStatus, "installed_verified_on_fnos_disk", `deployReason=${String(s2A.deployReason)}`);
        assert.equal(s2A.workerKexPopVerified, false); // Pre-registration alone is NOT verified pairing!
        assert.equal(s2A.activated, false);
        assert.match(String(bodyA.stage2OneTimeClaimCode), /^[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{5}(-[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{5}){3}$/);
        assert.ok(String(bodyA.stage2OneTimeClaimCommand).startsWith("@Bot-Alpha 绑定订单 "));

        // Verify plaintext claim code is NOT persisted anywhere in Auth SQLite DB!
        const cleanCodeA = String(bodyA.stage2OneTimeClaimCode).replace(/-/g, "");
        const dbRowA = database
          .prepare("SELECT claim_code_sha256, isolated_menu_port FROM stage2_oneclick_deliveries WHERE account_id = ?")
          .all(acctA.id)[0] as { claim_code_sha256: string; isolated_menu_port: number };
        assert.equal(dbRowA.claim_code_sha256, sha256(cleanCodeA));
        assert.notEqual(dbRowA.claim_code_sha256, cleanCodeA);

        // 3) V2.1 Device Pairing + Worker X25519 Key PoP Verification (must succeed ONLY with independent key PoP!)
        const claimRes = await app.inject({
          method: "POST",
          url: `/api/router-deliveries/${String(delivA.deliveryId)}/claim`,
          headers: { authorization: `Bearer ${devAToken}` },
        });
        assert.equal(claimRes.statusCode, 200, claimRes.body);
        const claimDoc = claimRes.json() as {
          deviceId: string;
          generation: number;
          configurationVersion: string;
          challenge: string;
          sha256: string;
          keyPairingChallenge: {
            serverPublicKey: string;
            workerKexChallenge: { serverPublicKey: string; serverPublicKeySha256: string };
          };
        };
        const wgPairs = {
          e1_business: generateWireGuardKeyPair(),
          e1_probe: generateWireGuardKeyPair(),
          e2_business: generateWireGuardKeyPair(),
        };
        const wgProof = createWireGuardKeyPossessionProof({
          scope: {
            deviceId: claimDoc.deviceId,
            deliveryId: String(delivA.deliveryId),
            generation: claimDoc.generation,
            configurationVersion: claimDoc.configurationVersion,
            bundleSha256: claimDoc.sha256,
            challenge: claimDoc.challenge,
          },
          serverPublicKey: claimDoc.keyPairingChallenge.serverPublicKey,
          workerKexServerPublicKey: claimDoc.keyPairingChallenge.workerKexChallenge.serverPublicKey,
          keyPairs: wgPairs,
          workerKexKeyPair: devAWorkerPair,
        });
        const receiptRes = await app.inject({
          method: "POST",
          url: `/api/router-deliveries/${String(delivA.deliveryId)}/receipt`,
          headers: { authorization: `Bearer ${devAToken}` },
          payload: {
            challenge: claimDoc.challenge,
            deviceId: claimDoc.deviceId,
            generation: claimDoc.generation,
            configurationVersion: claimDoc.configurationVersion,
            kind: "preflight",
            bundleSha256: claimDoc.sha256,
            wgKeyPairing: wgProof,
            legs: [],
          },
        });
        assert.equal(receiptRes.statusCode, 200, receiptRes.body);
        const ovAfterPair = (await app.inject({ method: "GET", url: "/api/admin/traffic/overview", headers })).json() as Record<string, unknown>;
        const acctAAfterPair = (ovAfterPair.accounts as Array<Record<string, unknown>>).find((a) => a.id === acctA.id)!;
        assert.equal(((acctAAfterPair.routerDelivery as Record<string, unknown>).stage2Delivery as Record<string, unknown>).workerKexPopVerified, true);

        // 4) Signed fnOS group-claim receipt callback -> reject bad sig, accept valid fnOS Ed25519 sig!
        const chatASha = sha256("oc_customer_a_live_group");
        const receiptFields = {
          schema_version: 1,
          kind: "xr30_fnos_group_claim_receipt_v1",
          key_id: "fnos-receipt-key-1",
          env: "stage2_local",
          receiver_id: "fnos-local-1",
          account_id: Number(acctA.id),
          delivery_id: String(delivA.deliveryId),
          generation: Number(s2A.generation),
          revision: Number(s2A.deployRevision),
          client_id: String(s2A.clientId),
          app_id_sha256: appASha,
          chat_id_sha256: chatASha,
          claimed_by_open_id_sha256: sha256("ou_alpha_admin_01"),
          claimed_at_cst: "2026-12-18 06:41:00",
          group_menu_status: "synced",
          group_menu_item_ids: ["menu_1", "menu_2", "menu_3"],
          activated: false,
        };
        const badCb = await app.inject({
          method: "POST",
          url: "/api/admin/traffic/live-guardian/claim-receipt",
          payload: { ...receiptFields, signature_b64: Buffer.alloc(64, 7).toString("base64") },
        });
        assert.equal(badCb.statusCode, 403);

        const validSig = cryptoSign(null, buildGroupClaimReceiptSigningPayload(receiptFields), fnosPair.privateKey).toString("base64");
        const okCb = await app.inject({
          method: "POST",
          url: "/api/admin/traffic/live-guardian/claim-receipt",
          payload: { ...receiptFields, signature_b64: validSig },
        });
        assert.equal(okCb.statusCode, 200, okCb.body);
        const cbJson = okCb.json() as { stage2Delivery: Record<string, unknown> };
        assert.equal(cbJson.stage2Delivery.claimStatus, "active_bound");
        assert.equal(cbJson.stage2Delivery.groupMenuStatus, "synced");
        assert.equal(cbJson.stage2Delivery.activated, false);

        // Reissuing claim code on already active_bound order MUST be rejected (409)!
        const reissueBound = await app.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${acctA.id}/stage2/reissue-claim-code`,
          headers,
          payload: {},
        });
        assert.equal(reissueBound.statusCode, 409);

        // 5) B-Tenant: created WITHOUT XR30 and WITHOUT Feishu bot -> pending_feishu_app
        const reqIdB = randomUUID();
        const payloadB = {
          mode: "new_account",
          exitSource: "pool",
          preset: "router_wg_live",
          nodeIds: [topoB.r1, topoB.r2],
          exitId: topoB.e1Proxy,
          displayName: "Customer B Deferred",
          monthlyQuotaBytes: 300 * 1024 * 1024 * 1024,
          cycleDays: 30,
          note: "No bot initially",
          routerTopology: {
            primaryRelayId: topoB.r1,
            secondaryRelayId: topoB.r2,
            primaryExitId: topoB.e1Proxy,
            standbyExitId: topoB.e2Carrier,
            requestId: reqIdB,
            confirmedIps: {
              primaryRelay: topoB.r1Ip,
              secondaryRelay: topoB.r2Ip,
              primaryExit: topoB.e1Ip,
              standbyExit: topoB.e2Ip,
            },
          },
        };
        const resB1 = await app.inject({ method: "POST", url: "/api/admin/traffic/one-click-provision", headers, payload: payloadB });
        assert.equal(resB1.statusCode, 200, resB1.body);
        const bodyB1 = resB1.json() as Record<string, unknown>;
        const acctB1 = bodyB1.account as Record<string, unknown>;
        const s2B1 = (acctB1.routerDelivery as Record<string, unknown>).stage2Delivery as Record<string, unknown>;
        assert.equal(s2B1.claimStatus, "pending_feishu_app");
        assert.equal(s2B1.deployStatus, "pending_feishu_app");
        assert.notEqual(s2B1.isolatedMenuPort, dbRowA.isolated_menu_port);

        // 5a) Idempotent duplicate submit (same requestId + same payload) -> SAME account, ZERO duplicate accounts/ports!
        const resBReplay = await app.inject({ method: "POST", url: "/api/admin/traffic/one-click-provision", headers, payload: payloadB });
        assert.equal(resBReplay.statusCode, 200, resBReplay.body);
        const bodyBReplay = resBReplay.json() as Record<string, unknown>;
        assert.equal(bodyBReplay.idempotentReplay, true);
        assert.equal((bodyBReplay.account as Record<string, unknown>).id, acctB1.id);
        assert.equal((bodyBReplay.accounts as unknown[]).length, 2);

        // 5b) Same requestId + DIFFERENT payload -> 409 request_id_payload_mismatch!
        const resBMismatch = await app.inject({
          method: "POST",
          url: "/api/admin/traffic/one-click-provision",
          headers,
          payload: { ...payloadB, displayName: "Tampered B Name" },
        });
        assert.equal(resBMismatch.statusCode, 409);
        assert.equal((resBMismatch.json() as { error: { code: string } }).error.code, "request_id_payload_mismatch");

        // 5c) Back-select XR30 B + Feishu Bot B on the SAME order -> reuses SAME account & SAME isolatedMenuPort!
        const resBBind = await app.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${acctB1.id}/stage2/bind-resources`,
          headers,
          payload: { inventoryDeviceId: "xr30-inv-b", feishuAppIdSha256: appBSha },
        });
        assert.equal(resBBind.statusCode, 200, resBBind.body);
        const bodyBBind = resBBind.json() as Record<string, unknown>;
        const s2B2 = bodyBBind.stage2Delivery as Record<string, unknown>;
        assert.equal(s2B2.isolatedMenuPort, s2B1.isolatedMenuPort);
        assert.equal(s2B2.claimStatus, "awaiting_group_claim");
        assert.equal(s2B2.deployStatus, "installed_verified_on_fnos_disk");
        assert.equal(s2B2.deployRevision, 1);
        assert.ok(String(bodyBBind.stage2OneTimeClaimCommand).startsWith("@Bot-Beta 绑定订单 "));

        // 5d) Reissue claim code on unbound B -> bumps deployRevision to 2 & delivers updated signed unit to fnOS!
        const resBReissue = await app.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${acctB1.id}/stage2/reissue-claim-code`,
          headers,
          payload: {},
        });
        assert.equal(resBReissue.statusCode, 200, resBReissue.body);
        const bodyBReissue = resBReissue.json() as Record<string, unknown>;
        assert.equal((bodyBReissue.stage2Delivery as Record<string, unknown>).deployRevision, 2);
        assert.notEqual(bodyBReissue.stage2OneTimeClaimCode, bodyBBind.stage2OneTimeClaimCode);

        // 5e) Verify legacy xr30-fsx untouched and shared_menu_routes.json valid via --validate-only!
        assert.equal(readFileSync(legacyCfgPath, "utf8"), legacyBefore);
        const valOut = execFileSync(
          PYTHON_BIN,
          ["-I", "-B", join(LIVE_GUARDIAN_BIN, "feishu_menu_dispatcher.py"), "--routes-file", stage2Delivery.routesFile, "--validate-only"],
          { encoding: "utf8" },
        );
        const valDoc = JSON.parse(valOut) as { status: string; route_count: number };
        assert.equal(valDoc.status, "valid");
        assert.equal(valDoc.route_count, 2);
      } finally {
        await app.close();
      }
    });
  } finally {
    fakeFeishu.close();
    rmSync(workDir, { recursive: true, force: true });
  }
});
