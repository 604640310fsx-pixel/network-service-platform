import assert from "node:assert/strict";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import test from "node:test";

import { buildApp } from "../src/app.js";
import type { DatabaseConnection } from "../src/db.js";
import { __trafficInternal, recordNodePollEvidence } from "../src/traffic/traffic-service.js";

import { parseSubscriptionUserinfo } from "../src/subscription/userinfo.js";
import {
  classifyIpUsageType,
  type IpIntelRecord,
} from "../src/traffic/residential-exit-service.js";
import {
  calibrateDeadShareLinkHosts,
  HttpXuiClient,
  normalizeXuiBaseUrl,
  parseXrayResidentialTopology,
} from "../src/traffic/xui-client.js";
import { insertAuthenticationUser, withAuthenticationDatabase } from "./auth/helpers.js";
import {
  CSRF_KEY,
  DELIVERY_KEYRING,
  insertWebSession,
  TEST_NOW,
  TOKEN_KEYRING,
} from "./payment/helpers.js";

const GiB = 1024 * 1024 * 1024;

async function observeMockRelays(
  db: DatabaseConnection,
  nodeIds: readonly number[],
  observed: Date,
  encKeyring: Parameters<typeof __trafficInternal.decryptNodeAuth>[1] = TOKEN_KEYRING,
) {
  const client = new HttpXuiClient({ allowLocalLoopback: true });
  for (const nodeId of nodeIds) {
    const row = db.prepare("SELECT * FROM xui_nodes WHERE id = ?").all(nodeId)[0];
    const auth = __trafficInternal.decryptNodeAuth(row as never, encKeyring);
    const time = observed.getTime();
    recordNodePollEvidence(db, nodeId, await client.listInbounds(auth), time - 15_000);
    recordNodePollEvidence(db, nodeId, await client.listInbounds(auth), time);
  }
}

interface MockXuiClientRecord {
  id: string;
  email: string;
  subId: string;
  flow?: string;
  comment?: string;
  limitIp?: number;
  enable: boolean;
  up: number;
  down: number;
  totalBytes: number;
  expiryTimeMs: number;
  shareLink: string;
}

interface MockXuiInboundRecord {
  id: number;
  port: number;
  protocol: string;
  remark: string;
  enable: boolean;
  streamSettings?: string;
  clients: MockXuiClientRecord[];
}

async function startMockXuiServer(options: {
  readonly expectedToken: string;
  readonly basePath: string;
  readonly inbounds: MockXuiInboundRecord[];
  readonly overrideAddedClientUuid?: string;
  readonly observedPanelFactor?: 1 | 2;
  readonly initialXraySetting?: Record<string, unknown>;
  readonly outboundProbeHandler?: (
    outbound: Record<string, unknown>,
    mode: string,
  ) => { success: boolean; delay?: number; error?: string };
}) {
  let currentXraySetting: Record<string, unknown> | null =
    options.initialXraySetting !== undefined
      ? structuredClone(options.initialXraySetting)
      : null;

  const calls = {
    listCount: 0,
    addClient: [] as Array<{ inboundId: number; client: Record<string, unknown> }>,
    updateClient: [] as Array<{ clientId: string; inboundId: number; client: Record<string, unknown> }>,
    delClient: [] as Array<{ inboundId: number; clientId: string }>,
    bulkDisable: [] as string[][],
    bulkEnable: [] as string[][],
    bulkAdjust: [] as Array<{ emails: string[]; addDays: number; addBytes: number }>,
    resetTraffic: [] as string[],
    subLinks: [] as string[],
    xrayUpdates: [] as Array<Record<string, unknown>>,
    failNextList: false,
  };

  const readBody = (req: IncomingMessage): Promise<string> =>
    new Promise((resolve, reject) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
      req.on("error", reject);
    });

  const sendJson = (res: ServerResponse, status: number, payload: unknown) => {
    const body = Buffer.from(JSON.stringify(payload), "utf8");
    res.writeHead(status, {
      "Content-Type": "application/json",
      "Content-Length": String(body.byteLength),
    });
    res.end(body);
  };

  const server = createServer(async (req, res) => {
    const auth = req.headers.authorization;
    if (auth !== `Bearer ${options.expectedToken}`) {
      sendJson(res, 401, { success: false, msg: "Unauthorized" });
      return;
    }

    const url = req.url ?? "";
    const prefix = `${options.basePath}/panel/api`;
    if (!url.startsWith(prefix)) {
      sendJson(res, 404, { success: false, msg: "Not found" });
      return;
    }
    const subPath = url.slice(prefix.length);

    if (req.method === "GET" && subPath === "/inbounds/list") {
      calls.listCount += 1;
      if (calls.failNextList) {
        calls.failNextList = false;
        sendJson(res, 500, { success: false, msg: "Simulated temporary outage" });
        return;
      }
      const obj = options.inbounds.map((inb) => ({
        id: inb.id,
        port: inb.port,
        protocol: inb.protocol,
        remark: inb.remark,
        enable: inb.enable,
        ...(inb.streamSettings !== undefined ? { streamSettings: inb.streamSettings } : {}),
        settings: JSON.stringify({
          clients: inb.clients.map((c) => ({
            id: c.id,
            email: c.email,
            subId: c.subId,
            flow: c.flow ?? "",
            comment: c.comment ?? "",
            limitIp: c.limitIp ?? 0,
            enable: c.enable,
            totalGB: c.totalBytes,
            expiryTime: c.expiryTimeMs,
            reset: 0,
          })),
        }),
        clientStats: inb.clients.map((c, idx) => ({
          id: idx + 1,
          inboundId: inb.id,
          email: c.email,
          enable: c.enable,
          up: c.up,
          down: c.down,
          total: c.totalBytes,
          billing: {
            factor: options.observedPanelFactor ?? 1,
            up: c.up * (options.observedPanelFactor ?? 1),
            down: c.down * (options.observedPanelFactor ?? 1),
            used: (c.up + c.down) * (options.observedPanelFactor ?? 1),
          },
          expiryTime: c.expiryTimeMs,
          reset: 0,
        })),
      }));
      sendJson(res, 200, { success: true, obj });
      return;
    }

    if (req.method === "POST" && subPath === "/inbounds/addClient") {
      const parsed = JSON.parse(await readBody(req)) as { id: number; settings: string };
      const settingsObj = JSON.parse(parsed.settings) as { clients: Array<Record<string, unknown>> };
      const rawClient = settingsObj.clients[0]!;
      calls.addClient.push({ inboundId: parsed.id, client: rawClient });
      const targetInb = options.inbounds.find((i) => i.id === parsed.id)!;
      const persistedId = options.overrideAddedClientUuid ?? String(rawClient.id);
      targetInb.clients.push({
        id: persistedId,
        email: String(rawClient.email),
        subId: String(rawClient.subId ?? ""),
        flow: String(rawClient.flow ?? ""),
        comment: String(rawClient.comment ?? ""),
        limitIp: Number(rawClient.limitIp ?? 0),
        enable: rawClient.enable !== false,
        up: 0,
        down: 0,
        totalBytes: Number(rawClient.totalGB ?? 0),
        expiryTimeMs: Number(rawClient.expiryTime ?? 0),
        shareLink: `vless://${persistedId}@198.51.100.30:${targetInb.port}#${encodeURIComponent(String(rawClient.email))}`,
      });
      sendJson(res, 200, { success: true });
      return;
    }

    if (req.method === "POST" && subPath.startsWith("/inbounds/updateClient/")) {
      const clientId = decodeURIComponent(subPath.slice("/inbounds/updateClient/".length));
      const parsed = JSON.parse(await readBody(req)) as { id: number; settings: string };
      const settingsObj = JSON.parse(parsed.settings) as { clients: Array<Record<string, unknown>> };
      const rawClient = settingsObj.clients[0]!;
      calls.updateClient.push({ clientId, inboundId: parsed.id, client: rawClient });
      const targetInb = options.inbounds.find((i) => i.id === parsed.id)!;
      const existing = targetInb.clients.find((c) => c.id === clientId || c.email === String(rawClient.email))!;
      existing.comment = String(rawClient.comment ?? "");
      existing.subId = String(rawClient.subId ?? existing.subId);
      existing.flow = String(rawClient.flow ?? "");
      existing.limitIp = Number(rawClient.limitIp ?? 0);
      if (rawClient.totalGB !== undefined) {
        existing.totalBytes = Number(rawClient.totalGB);
      }
      if (rawClient.expiryTime !== undefined) {
        existing.expiryTimeMs = Number(rawClient.expiryTime);
      }
      if (rawClient.enable !== undefined) {
        existing.enable = rawClient.enable !== false;
      }
      sendJson(res, 200, { success: true });
      return;
    }

    const delMatch = /^\/inbounds\/(\d+)\/delClient\/(.+)$/.exec(subPath);
    if (req.method === "POST" && delMatch !== null) {
      const inboundId = Number(delMatch[1]);
      const clientId = decodeURIComponent(delMatch[2]!);
      calls.delClient.push({ inboundId, clientId });
      const targetInb = options.inbounds.find((i) => i.id === inboundId)!;
      targetInb.clients = targetInb.clients.filter(
        (c) => c.id !== clientId && c.email !== clientId,
      );
      sendJson(res, 200, { success: true });
      return;
    }

    if (req.method === "POST" && (subPath === "/clients/bulkDisable" || subPath === "/clients/bulkEnable")) {
      const parsed = JSON.parse(await readBody(req)) as { emails: string[] };
      const enable = subPath === "/clients/bulkEnable";
      if (enable) calls.bulkEnable.push(parsed.emails);
      else calls.bulkDisable.push(parsed.emails);
      for (const inb of options.inbounds) {
        for (const c of inb.clients) {
          if (parsed.emails.includes(c.email)) {
            c.enable = enable;
          }
        }
      }
      sendJson(res, 200, { success: true });
      return;
    }

    if (req.method === "POST" && subPath === "/clients/bulkAdjust") {
      const parsed = JSON.parse(await readBody(req)) as {
        emails: string[];
        addDays: number;
        addBytes: number;
      };
      calls.bulkAdjust.push(parsed);
      for (const inb of options.inbounds) {
        for (const c of inb.clients) {
          if (parsed.emails.includes(c.email)) {
            if (parsed.addBytes > 0) c.totalBytes += parsed.addBytes;
            if (parsed.addDays > 0 && c.expiryTimeMs > 0) {
              c.expiryTimeMs += parsed.addDays * 86_400_000;
            }
          }
        }
      }
      sendJson(res, 200, { success: true });
      return;
    }

    if (req.method === "POST" && subPath.startsWith("/clients/resetTraffic/")) {
      const email = decodeURIComponent(subPath.slice("/clients/resetTraffic/".length));
      calls.resetTraffic.push(email);
      for (const inb of options.inbounds) {
        for (const c of inb.clients) {
          if (c.email === email) {
            c.up = 0;
            c.down = 0;
          }
        }
      }
      sendJson(res, 200, { success: true });
      return;
    }

    if (req.method === "GET" && subPath.startsWith("/clients/subLinks/")) {
      const ident = decodeURIComponent(subPath.slice("/clients/subLinks/".length));
      calls.subLinks.push(ident);
      const links: string[] = [];
      for (const inb of options.inbounds) {
        if (!inb.enable) continue;
        for (const c of inb.clients) {
          if (c.email === ident || (c.subId !== "" && c.subId === ident)) {
            links.push(c.shareLink);
          }
        }
      }
      sendJson(res, 200, { success: true, obj: links });
      return;
    }

    if (
      currentXraySetting !== null &&
      (req.method === "POST" || req.method === "GET") &&
      subPath === "/xray/"
    ) {
      sendJson(res, 200, {
        success: true,
        obj: JSON.stringify({
          xraySetting: currentXraySetting,
          outboundTestUrl: "https://www.gstatic.com/generate_204",
        }),
      });
      return;
    }

    if (
      currentXraySetting !== null &&
      req.method === "POST" &&
      subPath === "/xray/update"
    ) {
      const rawBody = await readBody(req);
      const ct = String(req.headers["content-type"] ?? "");
      let xraySettingStr = "";
      if (ct.includes("application/x-www-form-urlencoded")) {
        const form = new URLSearchParams(rawBody);
        xraySettingStr = form.get("xraySetting") ?? "";
      } else {
        const parsed = JSON.parse(rawBody) as { xraySetting: string };
        xraySettingStr = parsed.xraySetting;
      }
      const nextObj = JSON.parse(xraySettingStr) as Record<string, unknown>;
      currentXraySetting = nextObj;
      calls.xrayUpdates.push(structuredClone(nextObj));
      sendJson(res, 200, { success: true });
      return;
    }

    if (req.method === "POST" && subPath === "/xray/testOutbounds") {
      const rawBody = await readBody(req);
      const ct = String(req.headers["content-type"] ?? "");
      let outboundsArr: Array<Record<string, unknown>> = [];
      let mode = "http";
      if (ct.includes("application/x-www-form-urlencoded")) {
        const form = new URLSearchParams(rawBody);
        outboundsArr = JSON.parse(form.get("outbounds") ?? "[]") as Array<
          Record<string, unknown>
        >;
        mode = form.get("mode") ?? "http";
      } else {
        const parsed = JSON.parse(rawBody) as {
          outbounds: string | Array<Record<string, unknown>>;
          mode?: string;
        };
        outboundsArr =
          typeof parsed.outbounds === "string"
            ? (JSON.parse(parsed.outbounds) as Array<Record<string, unknown>>)
            : parsed.outbounds;
        mode = parsed.mode ?? "http";
      }
      const probeResults = outboundsArr.map((ob) => {
        const tag = String(ob.tag ?? "probe");
        const custom = options.outboundProbeHandler
          ? options.outboundProbeHandler(ob, mode)
          : { success: true, delay: 185 };
        return custom.success
          ? {
              tag,
              success: true,
              delay: custom.delay ?? 185,
              mode,
              httpStatus: 204,
            }
          : {
              tag,
              success: false,
              delay: 0,
              mode,
              error: custom.error ?? "dial tcp timeout",
            };
      });
      sendJson(res, 200, { success: true, obj: probeResults });
      return;
    }

    sendJson(res, 404, { success: false, msg: "Unhandled route" });
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as AddressInfo).port;
  return {
    baseUrl: `http://127.0.0.1:${port}${options.basePath}`,
    inbounds: options.inbounds,
    calls,
    getXraySetting: () => currentXraySetting,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

test("SSRF guard rejects non-HTTPS and private/loopback URLs unless allowLocalLoopback is explicitly enabled", () => {
  assert.throws(
    () => normalizeXuiBaseUrl("http://relay-demo.example.test:2053/panelpath", false),
    /must use HTTPS/,
  );
  assert.throws(
    () => normalizeXuiBaseUrl("https://127.0.0.1:2053/panelpath", false),
    /blocked by SSRF/,
  );
  assert.throws(
    () => normalizeXuiBaseUrl("https://10.0.0.12:2053/panelpath", true),
    /blocked by SSRF/,
  );
  const localAllowed = normalizeXuiBaseUrl("http://127.0.0.1:18080/panelpath/", true);
  assert.equal(localAllowed.toString(), "http://127.0.0.1:18080/panelpath");
});

test("end-to-end traffic control: encrypted nodes, selective scan-import, 2X pooling, 10m off-air live protection, top-up, 30d rollover, website service expiry sync & aggregated sub", async () => {
  let currentNow = new Date("2026-12-10T01:00:00.000Z");

  const nodeA = await startMockXuiServer({
    expectedToken: "synthetic-token-relay-a-0001",
    basePath: "/synthetic-path-a",
    inbounds: [
      {
        id: 1,
        port: 20001,
        protocol: "vless",
        remark: "监控",
        enable: true,
        clients: [
          {
            id: "00000000-0000-4000-8000-000000002001",
            email: "probe-ctc-01",
            subId: "probesub1",
            enable: true,
            up: 1024,
            down: 2048,
            totalBytes: 0,
            expiryTimeMs: 0,
            shareLink: "vless://probe@198.51.100.10:20001#probe",
          },
        ],
      },
      {
        id: 2,
        port: 443,
        protocol: "vless",
        remark: "演示直播专线 · 非报价",
        enable: true,
        clients: [
          {
            id: "00000000-0000-4000-8000-000000000101",
            email: "live-demoalpha-01",
            subId: "subalpha1",
            enable: true,
            up: 200 * GiB,
            down: 50 * GiB, // 250 GiB raw => 500 GiB 2X
            totalBytes: 500 * GiB, // 500 GiB raw single-node cap => 1000 GiB 2X
            expiryTimeMs: Date.parse("2027-03-10T00:00:00.000Z"),
            shareLink: "vless://00000000-0000-4000-8000-000000000101@198.51.100.11:443#DemoAlpha-Live",
          },
          {
            id: "00000000-0000-4000-8000-000000000102",
            email: "app-demoalpha-01",
            subId: "subalpha1",
            enable: true,
            up: 30 * GiB,
            down: 120 * GiB, // 150 GiB raw => 300 GiB 2X (combined = 800 GiB 2X = 80%)
            totalBytes: 0, // unlimited on single node
            expiryTimeMs: 0,
            shareLink: "vless://00000000-0000-4000-8000-000000000102@198.51.100.11:443#DemoAlpha-App",
          },
        ],
      },
      {
        id: 3,
        port: 8443,
        protocol: "vless",
        remark: "12-30到期",
        enable: true,
        clients: [
          {
            id: "00000000-0000-4000-8000-000000000103",
            email: "rndclient111",
            subId: "rndsub1",
            enable: true,
            up: 5 * GiB,
            down: 5 * GiB,
            totalBytes: 100 * GiB,
            expiryTimeMs: Date.parse("2026-12-30T00:00:00.000Z"),
            shareLink: "vless://00000000-0000-4000-8000-000000000103@198.51.100.11:8443#DemoDateA",
          },
        ],
      },
    ],
  });

  const nodeB = await startMockXuiServer({
    expectedToken: "synthetic-token-relay-b-0002",
    basePath: "/synthetic-path-b",
    inbounds: [
      {
        // Cloned disabled zombie inbound (must be filtered out automatically!)
        id: 1,
        port: 10443,
        protocol: "vless",
        remark: "历史克隆禁用入站",
        enable: false,
        clients: [
          {
            id: "00000000-0000-4000-8000-000000000201",
            email: "zombie-client-01",
            subId: "",
            enable: true,
            up: 80 * GiB,
            down: 20 * GiB,
            totalBytes: 0,
            expiryTimeMs: 0,
            shareLink: "vless://zombie@198.51.100.12:10443#Zombie",
          },
        ],
      },
      {
        // Stale migrated historical leg with same structured handle demoalpha + distinct 12-30到期 customer
        id: 2,
        port: 443,
        protocol: "vless",
        remark: "12-30到期",
        enable: true,
        clients: [
          {
            id: "00000000-0000-4000-8000-000000000202",
            email: "live-demoalpha-01",
            subId: "",
            enable: true,
            up: 20 * GiB,
            down: 6 * GiB,
            totalBytes: 0,
            expiryTimeMs: 0,
            shareLink: "vless://stale@198.51.100.12:443#Stale",
          },
          {
            id: "00000000-0000-4000-8000-000000000203",
            email: "rndclient222",
            subId: "rndsub2",
            enable: true,
            up: 10 * GiB,
            down: 10 * GiB,
            totalBytes: 150 * GiB,
            expiryTimeMs: Date.parse("2026-12-30T00:00:00.000Z"),
            shareLink: "vless://00000000-0000-4000-8000-000000000203@198.51.100.12:443#DemoDateB",
          },
        ],
      },
    ],
  });

  const sentWebhooks: string[] = [];

  try {
    await withAuthenticationDatabase(async (db) => {
      const adminId = insertAuthenticationUser(db, {
        email: "traffic-admin@example.invalid",
        passwordHash: "synthetic-hash",
        role: "admin",
        status: "active",
      });
      const normalUserId = insertAuthenticationUser(db, {
        email: "normal-buyer@example.invalid",
        passwordHash: "synthetic-hash",
        role: "user",
        status: "active",
      });
      const adminSession = insertWebSession(db, adminId);
      const userSession = insertWebSession(db, normalUserId);
      db.prepare(
        "UPDATE sessions SET created_at = ?, last_seen_at = ?, expires_at = '2027-12-31T00:00:00.000Z'",
      ).run(currentNow.toISOString(), currentNow.toISOString());

      // Seed a Website service row so we can verify Single-Book-of-Record expiry binding
      db.prepare(
        `INSERT INTO orders (
           order_ref, idempotency_key, request_fingerprint, user_id,
           type_id, region_id, isp_id, spec_id, duration_id, catalog_version,
           amount_fen, currency, contact, scenarios, notes, status, created_at, updated_at
         ) VALUES ('ORDTRAFFIC01', 'idem-tr-01', 'fp-tr-01', ?, 'local-isp', 'us', 'us-verizon', NULL, 'month-3',
           'SUBSCRIBE-CATALOG-V1', 19900, 'CNY', '演示数据 · 非报价', '[]', NULL, 'paid', ?, ?)`,
      ).run(normalUserId, currentNow.toISOString(), currentNow.toISOString());
      const orderId = (db.prepare("SELECT id FROM orders WHERE order_ref = 'ORDTRAFFIC01'").all()[0] as { id: number }).id;
      db.prepare(
        `INSERT INTO payments (
           order_id, out_trade_no, channel, app_id, amount_fen, currency, status,
           trade_no, alipay_trade_status, paid_at, created_at, updated_at
         ) VALUES (?, 'ORDTRAFFIC01', 'alipay_page', 'demo-app', 19900, 'CNY', 'paid',
           'tr-01', 'TRADE_SUCCESS', ?, ?, ?)`,
      ).run(orderId, currentNow.toISOString(), currentNow.toISOString(), currentNow.toISOString());
      const paymentId = (db.prepare("SELECT id FROM payments WHERE order_id = ?").all(orderId)[0] as { id: number }).id;
      db.prepare(
        `INSERT INTO services (payment_id, status, opened_by_admin_id, opened_at, ends_at, created_at, updated_at)
         VALUES (?, 'open', ?, ?, '2027-03-10T00:00:00.000Z', ?, ?)`,
      ).run(paymentId, adminId, currentNow.toISOString(), currentNow.toISOString(), currentNow.toISOString());
      const serviceId = (db.prepare("SELECT id FROM services WHERE payment_id = ?").all(paymentId)[0] as { id: number }).id;

      const app = buildApp({
        trafficAdmin: {
          database: db,
          tokenHmacKeyring: TOKEN_KEYRING,
          encKeyring: DELIVERY_KEYRING,
          csrfSigningKey: CSRF_KEY,
          xuiClient: new HttpXuiClient({ allowLocalLoopback: true }),
          webhookSender: async (_url, text) => {
            sentWebhooks.push(text);
          },
          allowLocalLoopback: true,
          now: () => currentNow,
        },
      });

      const adminHeaders = {
        cookie: adminSession.cookie,
        "x-csrf-token": adminSession.csrfToken,
      };

      // 1. Auth & CSRF enforcement
      const unauthRes = await app.inject({ method: "GET", url: "/api/admin/traffic/overview" });
      assert.equal(unauthRes.statusCode, 401);

      const nonAdminRes = await app.inject({
        method: "GET",
        url: "/api/admin/traffic/overview",
        headers: { cookie: userSession.cookie },
      });
      assert.equal(nonAdminRes.statusCode, 403);

      const badCsrfRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/poll-now",
        headers: { cookie: adminSession.cookie, "x-csrf-token": "wrong" },
      });
      assert.equal(badCsrfRes.statusCode, 403);

      // 2. Register Relay Nodes A & B (encrypted in SQLite)
      const createARes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/nodes",
        headers: adminHeaders,
        payload: {
          code: "relay-a",
          label: "演示中转节点 A · 非报价",
          baseUrl: nodeA.baseUrl,
          apiToken: "synthetic-token-relay-a-0001",
          billingMultiplier: 2,
        },
      });
      assert.equal(createARes.statusCode, 201);
      const nodeAId = (createARes.json() as { node: { id: number; maskedBaseUrl: string } }).node.id;
      assert.doesNotMatch(createARes.body, /synthetic-token-relay-a-0001/);
      assert.doesNotMatch(createARes.body, /synthetic-path-a/);

      const createBRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/nodes",
        headers: adminHeaders,
        payload: {
          code: "relay-b",
          label: "演示中转节点 B · 非报价",
          baseUrl: nodeB.baseUrl,
          apiToken: "synthetic-token-relay-b-0002",
          billingMultiplier: 2,
        },
      });
      assert.equal(createBRes.statusCode, 201);
      const nodeBId = (createBRes.json() as { node: { id: number } }).node.id;

      const testARes = await app.inject({
        method: "POST",
        url: `/api/admin/traffic/nodes/${nodeAId}/test`,
        headers: adminHeaders,
      });
      assert.equal(testARes.statusCode, 200);
      assert.equal((testARes.json() as { ok: boolean }).ok, true);

      // 3. Safe Read-Only Scan: excludes disabled zombie inbound & port-20001 probe, flags multi-node & generic remark collisions
      const scanRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/scan-import",
        headers: adminHeaders,
        payload: {},
      });
      assert.equal(scanRes.statusCode, 200);
      const scanBody = scanRes.json() as {
        filteredDisabledInboundClients: number;
        filteredProbeClients: number;
        candidates: Array<{
          nodeId: number;
          clientEmail: string;
          suggestedAccountKey: string;
          warnings: string[];
        }>;
      };
      assert.equal(scanBody.filteredDisabledInboundClients, 1); // zombie-client-01 excluded!
      assert.equal(scanBody.filteredProbeClients, 1); // port 20001 probe-ctc-01 excluded!
      assert.equal(scanBody.candidates.some((c) => c.clientEmail === "probe-ctc-01"), false);
      assert.equal(scanBody.candidates.some((c) => c.clientEmail === "zombie-client-01"), false);

      // Verify multi_node_same_key warning on demoalpha and distinct default keys on 12-30到期
      const alphaCandA = scanBody.candidates.find(
        (c) => c.nodeId === nodeAId && c.clientEmail === "live-demoalpha-01",
      )!;
      assert.ok(alphaCandA.warnings.includes("multi_node_same_key"));
      assert.ok(alphaCandA.warnings.includes("multiple_legs_same_node"));

      const dateCandA = scanBody.candidates.find((c) => c.clientEmail === "rndclient111")!;
      const dateCandB = scanBody.candidates.find((c) => c.clientEmail === "rndclient222")!;
      assert.notEqual(dateCandA.suggestedAccountKey, dateCandB.suggestedAccountKey);
      assert.ok(dateCandA.warnings.includes("generic_remark_collision"));

      // Hard Safety Lock #4: Direct attempt to import port-20001 probe account fails with 403 protected_probe_account
      const probeImportAttempt = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/import",
        headers: adminHeaders,
        payload: {
          groups: [
            {
              accountKey: "illegal-probe",
              displayName: "Illegal Probe",
              monthlyQuotaBytes: 100 * GiB,
              bindings: [{ nodeId: nodeAId, clientEmail: "probe-ctc-01" }],
            },
          ],
        },
      });
      assert.equal(probeImportAttempt.statusCode, 403);
      assert.equal(
        (probeImportAttempt.json() as { error: { code: string } }).error.code,
        "protected_probe_account",
      );

      // 4. Import demoalpha (pooling ONLY nodeA's live + app legs, excluding nodeB stale leg!)
      // Zero mutations on 3x-ui, auto_enforce defaults to false
      const importRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/import",
        headers: adminHeaders,
        payload: {
          groups: [
            {
              accountKey: "demoalpha",
              displayName: "演示主播 Alpha · 非报价",
              monthlyQuotaBytes: 1000 * GiB,
              cycleDays: 30,
              serviceId,
              isLiveProtected: true,
              importCurrentUsage: true,
              bindings: [
                { nodeId: nodeAId, clientEmail: "live-demoalpha-01", role: "live" },
                { nodeId: nodeAId, clientEmail: "app-demoalpha-01", role: "app" },
              ],
            },
          ],
        },
      });
      assert.equal(importRes.statusCode, 201);
      assert.equal(nodeA.calls.bulkDisable.length, 0);
      assert.equal(nodeA.calls.bulkAdjust.length, 0);

      const importedAcct = (
        importRes.json() as {
          accounts: Array<{
            id: number;
            cycleUsed2xBytes: number;
            autoEnforce: boolean;
            effectiveEndsAt: string | null;
            expirySource: string;
          }>;
        }
      ).accounts[0]!;
      assert.equal(importedAcct.cycleUsed2xBytes, 800 * GiB); // (250 + 150) * 2 = 800 GiB
      assert.equal(importedAcct.autoEnforce, false);
      assert.equal(importedAcct.expirySource, "service");
      assert.equal(importedAcct.effectiveEndsAt, "2027-03-10T00:00:00.000Z");

      // Configure webhook while STILL in observe_only mode
      const setHookRes = await app.inject({
        method: "PATCH",
        url: "/api/admin/traffic/settings",
        headers: adminHeaders,
        payload: {
          webhookUrl: "http://127.0.0.1:19999/synthetic-webhook",
        },
      });
      assert.equal(setHookRes.statusCode, 200);

      // 5. Dry-run safety check: push usage to 102% while in observe_only / autoEnforce=false -> 0 bulkDisable!
      currentNow = new Date(currentNow.getTime() + 60_000);
      nodeA.inbounds[1]!.clients[0]!.up += 110 * GiB; // +110 GiB raw => +220 GiB 2X => 1020 GiB / 1000 GiB (102%)
      const dryPollRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/poll-now",
        headers: adminHeaders,
      });
      assert.equal(dryPollRes.statusCode, 200);
      assert.equal(nodeA.calls.bulkDisable.length, 0);
      assert.equal(sentWebhooks.length, 2); // 100% alert + live off-air holding notice
      assert.match(sentWebhooks[0]!, /100%/);
      assert.match(sentWebhooks[1]!, /直播保护待机/);

      // 6. Enable global auto_enforce + account autoEnforce while streamer is LIVE (>= 300 kbps)
      await app.inject({
        method: "PATCH",
        url: "/api/admin/traffic/settings",
        headers: adminHeaders,
        payload: { enforceMode: "auto_enforce" },
      });
      await app.inject({
        method: "PATCH",
        url: `/api/admin/traffic/accounts/${importedAcct.id}`,
        headers: adminHeaders,
        payload: { autoEnforce: true },
      });

      // Streamer actively streaming at ~4000 kbps (30 MB over 60s = 4000 kbps >= 300 kbps)
      currentNow = new Date(currentNow.getTime() + 60_000);
      nodeA.inbounds[1]!.clients[0]!.up += 30 * 1024 * 1024;
      const liveHoldPoll = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/poll-now",
        headers: adminHeaders,
      });
      const liveHoldAcct = (
        liveHoldPoll.json() as {
          accounts: Array<{ id: number; status: string }>;
        }
      ).accounts[0]!;
      assert.equal(liveHoldAcct.status, "pending_offair_disable");
      assert.equal(nodeA.calls.bulkDisable.length, 0); // Must NEVER cut active live broadcast!

      // Temporary outage on nodeA must NOT reset counters or crash poll
      currentNow = new Date(currentNow.getTime() + 60_000);
      nodeA.calls.failNextList = true;
      const outagePoll = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/poll-now",
        headers: adminHeaders,
      });
      assert.equal(outagePoll.statusCode, 200);
      assert.equal(
        (outagePoll.json() as { tick: { failedNodes: number } }).tick.failedNodes,
        1,
      );

      // Streamer stops streaming (0 bytes delta => 0 kbps). At +5 minutes (< 10m grace), STILL holding!
      currentNow = new Date(currentNow.getTime() + 4 * 60_000); // +5 min since last live activity
      const grace5mPoll = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/poll-now",
        headers: adminHeaders,
      });
      assert.equal(
        (grace5mPoll.json() as { accounts: Array<{ status: string }> }).accounts[0]!
          .status,
        "pending_offair_disable",
      );
      assert.equal(nodeA.calls.bulkDisable.length, 0);

      // The outage and large gaps break silence evidence. Reestablish observation, then poll for 10 full minutes.
      currentNow = new Date(currentNow.getTime() + 6 * 60_000);
      await app.inject({ method: "POST", url: "/api/admin/traffic/poll-now", headers: adminHeaders });
      for (let second = 0; second < 600; second += 15) {
        currentNow = new Date(currentNow.getTime() + 15_000);
        await app.inject({ method: "POST", url: "/api/admin/traffic/poll-now", headers: adminHeaders });
      }
      assert.equal(nodeA.calls.bulkDisable.length, 0);
      currentNow = new Date(currentNow.getTime() + 15_000);
      const offairDisablePoll = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/poll-now",
        headers: adminHeaders,
      });
      const disabledAcct = (
        offairDisablePoll.json() as {
          accounts: Array<{ status: string }>;
        }
      ).accounts[0]!;
      assert.equal(disabledAcct.status, "disabled_quota");
      assert.equal(nodeA.calls.bulkDisable.length, 2);
      assert.equal(nodeA.inbounds[1]!.clients[0]!.enable, false);
      assert.equal(nodeA.inbounds[1]!.clients[1]!.enable, false);

      // 7. Top-up +100G restores active; on multi-leg shared pool (2+ legs), single-leg unilateral cap is cleared to 0 so neither leg cuts off the pooled 1100G total!
      const topupRes = await app.inject({
        method: "POST",
        url: `/api/admin/traffic/accounts/${importedAcct.id}/topup`,
        headers: adminHeaders,
        payload: { addBytes2x: 100 * GiB },
      });
      assert.equal(topupRes.statusCode, 200);
      assert.equal(
        (topupRes.json() as { account: { status: string; totalQuotaBytes: number } })
          .account.status,
        "active",
      );
      assert.equal(nodeA.inbounds[1]!.clients[0]!.enable, true);
      assert.equal(nodeA.inbounds[1]!.clients[1]!.enable, true);
      assert.equal(nodeA.inbounds[1]!.clients[0]!.totalBytes, 0);
      assert.equal(nodeA.inbounds[1]!.clients[1]!.totalBytes, 0);

      // 8. Extend expiry +30d updates Website services.ends_at directly (Single Book of Record!)
      const extendRes = await app.inject({
        method: "POST",
        url: `/api/admin/traffic/accounts/${importedAcct.id}/extend-expiry`,
        headers: adminHeaders,
        payload: { addDays: 30 },
      });
      assert.equal(extendRes.statusCode, 200);
      const updatedServiceEnds = (
        db.prepare("SELECT ends_at FROM services WHERE id = ?").all(serviceId)[0] as {
          ends_at: string;
        }
      ).ends_at;
      assert.equal(updatedServiceEnds, "2027-04-09T00:00:00.000Z");

      // 9. Unified Aggregated Subscription (/api/sub/traffic/:token) outputs pooled 2X Subscription-Userinfo + share links
      const subTokenRes = await app.inject({
        method: "POST",
        url: `/api/admin/traffic/accounts/${importedAcct.id}/sub-token`,
        headers: adminHeaders,
      });
      assert.equal(subTokenRes.statusCode, 200);
      const { subPath } = subTokenRes.json() as { subPath: string };
      const subFetchRes = await app.inject({ method: "GET", url: subPath });
      assert.equal(subFetchRes.statusCode, 200);
      const parsedUserinfo = parseSubscriptionUserinfo(
        String(subFetchRes.headers["subscription-userinfo"] ?? ""),
      )!;
      assert.equal(
        (parsedUserinfo.upload ?? 0) + (parsedUserinfo.download ?? 0),
        1020 * GiB + 60 * 1024 * 1024,
      );
      assert.equal(parsedUserinfo.total, 1100 * GiB);
      assert.equal(
        parsedUserinfo.expire,
        Math.floor(Date.parse("2027-04-09T00:00:00.000Z") / 1000),
      );
      const decodedLinks = Buffer.from(subFetchRes.body, "base64").toString("utf8");
      assert.match(decodedLinks, /DemoAlpha-Live/);
      assert.match(decodedLinks, /DemoAlpha-App/);

      // 10. Automatic 30-day rolling cycle reset (while quarterly/annual subscription is still active!)
      currentNow = new Date(currentNow.getTime() + 31 * 86_400_000);
      db.prepare("UPDATE sessions SET last_seen_at = ?").run(currentNow.toISOString());
      const rolloverPoll = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/poll-now",
        headers: adminHeaders,
      });
      assert.equal(rolloverPoll.statusCode, 200);
      const rolledAcct = (
        rolloverPoll.json() as {
          tick: { autoResetAccounts: number };
          accounts: Array<{ cycleUsed2xBytes: number; extraQuotaBytes: number }>;
        }
      );
      assert.equal(rolledAcct.tick.autoResetAccounts, 1);
      assert.equal(rolledAcct.accounts[0]!.cycleUsed2xBytes, 0);
      assert.equal(rolledAcct.accounts[0]!.extraQuotaBytes, 0);
      assert.ok(nodeA.calls.resetTraffic.includes("live-demoalpha-01"));
      assert.ok(nodeA.calls.resetTraffic.includes("app-demoalpha-01"));
    });
  } finally {
    await nodeA.close();
    await nodeB.close();
  }
});

test("batch disable circuit breaker trips when >= 3 accounts attempt to auto-disable in a single poll tick", async () => {
  const now = new Date("2026-12-10T02:00:00.000Z");
  const mockNode = await startMockXuiServer({
    expectedToken: "synthetic-token-cb-0003",
    basePath: "/synthetic-cb",
    inbounds: [
      {
        id: 1,
        port: 443,
        protocol: "vless",
        remark: "演示熔断测试 · 非报价",
        enable: true,
        clients: [1, 2, 3].map((i) => ({
          id: `00000000-0000-4000-8000-00000000030${i}`,
          email: `cb-user-0${i}`,
          subId: `cbsub${i}`,
          enable: true,
          up: 60 * GiB,
          down: 60 * GiB, // 120 GiB raw => 240 GiB 2X (> 200 GiB quota!)
          totalBytes: 0,
          expiryTimeMs: 0,
          shareLink: `vless://cb${i}@198.51.100.20:443#CB${i}`,
        })),
      },
    ],
  });

  const alerts: string[] = [];
  try {
    await withAuthenticationDatabase(async (db) => {
      const adminId = insertAuthenticationUser(db, {
        email: "cb-admin@example.invalid",
        passwordHash: "synthetic",
        role: "admin",
        status: "active",
      });
      const adminSession = insertWebSession(db, adminId);
      db.prepare(
        "UPDATE sessions SET created_at = ?, last_seen_at = ?, expires_at = '2027-12-31T00:00:00.000Z'",
      ).run(now.toISOString(), now.toISOString());
      const headers = {
        cookie: adminSession.cookie,
        "x-csrf-token": adminSession.csrfToken,
      };

      const app = buildApp({
        trafficAdmin: {
          database: db,
          tokenHmacKeyring: TOKEN_KEYRING,
          encKeyring: DELIVERY_KEYRING,
          csrfSigningKey: CSRF_KEY,
          xuiClient: new HttpXuiClient({ allowLocalLoopback: true }),
          webhookSender: async (_url, text) => {
            alerts.push(text);
          },
          allowLocalLoopback: true,
          now: () => now,
        },
      });

      const nodeRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/nodes",
        headers,
        payload: {
          code: "relay-cb",
          label: "演示熔断节点 · 非报价",
          baseUrl: mockNode.baseUrl,
          apiToken: "synthetic-token-cb-0003",
          billingMultiplier: 2,
        },
      });
      const nodeId = (nodeRes.json() as { node: { id: number } }).node.id;

      const importRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/import",
        headers,
        payload: {
          groups: [1, 2, 3].map((i) => ({
            accountKey: `cb-acct-${i}`,
            displayName: `演示熔断账户 ${i} · 非报价`,
            monthlyQuotaBytes: 200 * GiB,
            isLiveProtected: false,
            importCurrentUsage: true,
            bindings: [{ nodeId, clientEmail: `cb-user-0${i}`, role: "primary" }],
          })),
        },
      });
      assert.equal(importRes.statusCode, 201);
      const createdAccounts = (
        importRes.json() as { accounts: Array<{ id: number }> }
      ).accounts;

      await app.inject({
        method: "PATCH",
        url: "/api/admin/traffic/settings",
        headers,
        payload: {
          enforceMode: "auto_enforce",
          webhookUrl: "http://127.0.0.1:19998/cb-hook",
        },
      });
      for (const acct of createdAccounts) {
        await app.inject({
          method: "PATCH",
          url: `/api/admin/traffic/accounts/${acct.id}`,
          headers,
          payload: { autoEnforce: true },
        });
      }

      const pollRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/poll-now",
        headers,
      });
      assert.equal(pollRes.statusCode, 200);
      const body = pollRes.json() as {
        tick: { circuitBreakerTripped: boolean; autoDisabledAccounts: number };
        settings: { circuitBreakerTrippedAt: string | null };
      };
      assert.equal(body.tick.circuitBreakerTripped, true);
      assert.equal(body.tick.autoDisabledAccounts, 0);
      assert.notEqual(body.settings.circuitBreakerTrippedAt, null);
      assert.equal(mockNode.calls.bulkDisable.length, 0); // Zero clients disabled!
      assert.ok(alerts.some((a) => a.includes("熔断")));

      // Reset circuit breaker manually
      const resetRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/settings/reset-circuit-breaker",
        headers,
      });
      assert.equal(resetRes.statusCode, 200);
      assert.equal(
        (resetRes.json() as { settings: { circuitBreakerTrippedAt: string | null } })
          .settings.circuitBreakerTrippedAt,
        null,
      );
    });
  } finally {
    await mockNode.close();
  }
});

test("dual-mode CRUD & bidirectional 3x-ui remark/UUID sync: remote addClient, bind_existing, share link fetch, comment writeback, direct 3x-ui rename sync, unbind vs remote delClient", async () => {
  let now = new Date("2026-12-10T03:00:00.000Z");
  const mockNode = await startMockXuiServer({
    expectedToken: "synthetic-token-crud-0004",
    basePath: "/synthetic-crud",
    inbounds: [
      {
        id: 1,
        port: 20001,
        protocol: "vless",
        remark: "监控",
        enable: true,
        clients: [],
      },
      {
        id: 2,
        port: 443,
        protocol: "vless",
        remark: "演示直播专线 · 非报价",
        enable: true,
        streamSettings: JSON.stringify({ network: "tcp", security: "reality" }),
        clients: [
          {
            id: "00000000-0000-4000-8000-000000000401",
            email: "preexisting-app-01",
            subId: "subpre01",
            flow: "xtls-rprx-vision",
            comment: "原3x-ui备注",
            limitIp: 3,
            enable: true,
            up: 10 * GiB,
            down: 15 * GiB, // 25 GiB raw => 50 GiB 2X
            totalBytes: 0,
            expiryTimeMs: 0,
            shareLink: "vless://00000000-0000-4000-8000-000000000401@198.51.100.30:443#preexisting-app-01",
          },
        ],
      },
    ],
  });

  try {
    await withAuthenticationDatabase(async (db) => {
      const adminId = insertAuthenticationUser(db, {
        email: "crud-admin@example.invalid",
        passwordHash: "synthetic",
        role: "admin",
        status: "active",
      });
      const adminSession = insertWebSession(db, adminId);
      db.prepare(
        "UPDATE sessions SET created_at = ?, last_seen_at = ?, expires_at = '2027-12-31T00:00:00.000Z'",
      ).run(now.toISOString(), now.toISOString());

      const headers = {
        cookie: adminSession.cookie,
        "x-csrf-token": adminSession.csrfToken,
      };

      const app = buildApp({
        trafficAdmin: {
          database: db,
          tokenHmacKeyring: TOKEN_KEYRING,
          encKeyring: DELIVERY_KEYRING,
          csrfSigningKey: CSRF_KEY,
          xuiClient: new HttpXuiClient({ allowLocalLoopback: true }),
          allowLocalLoopback: true,
          now: () => now,
        },
      });

      const nodeRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/nodes",
        headers,
        payload: {
          code: "relay-crud",
          label: "演示全控节点 · 非报价",
          baseUrl: mockNode.baseUrl,
          apiToken: "synthetic-token-crud-0004",
          billingMultiplier: 2,
        },
      });
      assert.equal(nodeRes.statusCode, 201);
      const nodeId = (nodeRes.json() as { node: { id: number } }).node.id;

      // 1. Admin panel-url endpoint returns exact decrypted 3x-ui URL
      const panelUrlRes = await app.inject({
        method: "GET",
        url: `/api/admin/traffic/nodes/${nodeId}/panel-url`,
        headers: { cookie: adminSession.cookie },
      });
      assert.equal(panelUrlRes.statusCode, 200);
      assert.equal(
        (panelUrlRes.json() as { panelUrl: string }).panelUrl,
        mockNode.baseUrl,
      );

      // 2. Provisioning options exclude port-20001 probe inbound and list inbound #2 with xtls-rprx-vision
      const optsRes = await app.inject({
        method: "GET",
        url: `/api/admin/traffic/nodes/${nodeId}/inbounds`,
        headers: { cookie: adminSession.cookie },
      });
      assert.equal(optsRes.statusCode, 200);
      const optsBody = optsRes.json() as {
        inbounds: Array<{ id: number; port: number; defaultFlow: string }>;
        unboundClients: Array<{ clientEmail: string }>;
      };
      assert.equal(optsBody.inbounds.length, 1);
      assert.equal(optsBody.inbounds[0]!.id, 2);
      assert.equal(optsBody.inbounds[0]!.defaultFlow, "xtls-rprx-vision");
      assert.equal(optsBody.unboundClients.length, 1);
      assert.equal(optsBody.unboundClients[0]!.clientEmail, "preexisting-app-01");

      // 3. Port :443 routing safety check rejects blind create_remote without confirmPort443Routing, then succeeds when confirmed
      const blocked443Res = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/accounts",
        headers,
        payload: {
          accountKey: "vip-streamer",
          displayName: "演示直开主播 · 非报价",
          monthlyQuotaBytes: 1000 * GiB,
          cycleDays: 30,
          isLiveProtected: true,
          initialLeg: {
            mode: "create_remote",
            nodeId,
            inboundId: 2,
            clientEmail: "live-vipstreamer-01",
            comment: "控制台直开直播线",
            role: "live",
          },
        },
      });
      assert.equal(blocked443Res.statusCode, 409);
      assert.equal(
        (blocked443Res.json() as { error: { code: string } }).error.code,
        "port_443_routing_confirm_required",
      );

      const createAcctRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/accounts",
        headers,
        payload: {
          accountKey: "vip-streamer",
          displayName: "演示直开主播 · 非报价",
          monthlyQuotaBytes: 1000 * GiB,
          cycleDays: 30,
          isLiveProtected: true,
          initialLeg: {
            mode: "create_remote",
            nodeId,
            inboundId: 2,
            clientEmail: "live-vipstreamer-01",
            comment: "控制台直开直播线",
            role: "live",
            confirmPort443Routing: true,
          },
        },
      });
      assert.equal(createAcctRes.statusCode, 201);
      assert.equal(mockNode.calls.addClient.length, 1);
      assert.equal(mockNode.calls.addClient[0]!.client.flow, "xtls-rprx-vision");
      assert.equal(mockNode.calls.addClient[0]!.client.comment, "控制台直开直播线");

      const createdAcct = (
        createAcctRes.json() as {
          account: {
            id: number;
            bindings: Array<{ id: number; clientEmail: string; inboundRemark: string; clientComment: string }>;
          };
        }
      ).account;
      assert.equal(createdAcct.bindings.length, 1);
      assert.equal(createdAcct.bindings[0]!.clientComment, "控制台直开直播线");
      const leg1Id = createdAcct.bindings[0]!.id;

      // 4. Add second leg to existing account using bind_existing
      const bindLeg2Res = await app.inject({
        method: "POST",
        url: `/api/admin/traffic/accounts/${createdAcct.id}/bindings`,
        headers,
        payload: {
          mode: "bind_existing",
          nodeId,
          clientEmail: "preexisting-app-01",
          role: "app",
          importCurrentUsage: true,
        },
      });
      assert.equal(bindLeg2Res.statusCode, 201);
      const acctWith2Legs = (
        bindLeg2Res.json() as {
          account: {
            cycleUsed2xBytes: number;
            bindings: Array<{ id: number; clientEmail: string }>;
          };
        }
      ).account;
      assert.equal(acctWith2Legs.bindings.length, 2);
      assert.equal(acctWith2Legs.cycleUsed2xBytes, 50 * GiB);
      const leg2Id = acctWith2Legs.bindings.find(
        (b) => b.clientEmail === "preexisting-app-01",
      )!.id;

      // 5. Fetch single-leg share links
      const legLinksRes = await app.inject({
        method: "GET",
        url: `/api/admin/traffic/accounts/${createdAcct.id}/bindings/${leg1Id}/links`,
        headers: { cookie: adminSession.cookie },
      });
      assert.equal(legLinksRes.statusCode, 200);
      assert.match(
        (legLinksRes.json() as { links: string[] }).links[0]!,
        /^vless:\/\/.+live-vipstreamer-01/,
      );

      // 6. Write comment from console directly to 3x-ui without losing limitIp=3 or flow, and without snowballing inboundRemark!
      const commentRes = await app.inject({
        method: "PATCH",
        url: `/api/admin/traffic/accounts/${createdAcct.id}/bindings/${leg2Id}/comment`,
        headers,
        payload: { comment: "手机看播线-已改备注" },
      });
      assert.equal(commentRes.statusCode, 200);
      assert.equal(mockNode.calls.updateClient.length, 1);
      assert.equal(mockNode.calls.updateClient[0]!.client.limitIp, 3);
      assert.equal(mockNode.calls.updateClient[0]!.client.flow, "xtls-rprx-vision");
      assert.equal(mockNode.calls.updateClient[0]!.client.comment, "手机看播线-已改备注");

      // 7. Admin logs into 3x-ui directly and edits inbound.remark, client.comment, AND renames client.email on port :443!
      // Poll must match by client_uuid, preserve 100% of water-meter usage, keep inboundRemark & clientComment separate, and flag emailMismatchAlert!
      const remoteLeg2 = mockNode.inbounds[1]!.clients.find(
        (c) => c.id === "00000000-0000-4000-8000-000000000401",
      )!;
      mockNode.inbounds[1]!.remark = "3x-ui面板改后新入站名";
      remoteLeg2.comment = "3x-ui内直接改的备注";
      remoteLeg2.email = "renamed-in-xui-app-01";
      remoteLeg2.down += 5 * GiB; // +5 GiB raw => +10 GiB 2X => total 60 GiB 2X

      now = new Date(now.getTime() + 60_000);
      const syncPollRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/poll-now",
        headers,
      });
      assert.equal(syncPollRes.statusCode, 200);
      const syncedAcct = (
        syncPollRes.json() as {
          accounts: Array<{
            cycleUsed2xBytes: number;
            bindings: Array<{
              id: number;
              clientEmail: string;
              inboundRemark: string;
              clientComment: string;
              emailMismatchAlert: string | null;
            }>;
          }>;
        }
      ).accounts[0]!;
      assert.equal(syncedAcct.cycleUsed2xBytes, 60 * GiB);
      const syncedLeg2 = syncedAcct.bindings.find((b) => b.id === leg2Id)!;
      assert.equal(syncedLeg2.clientEmail, "renamed-in-xui-app-01");
      assert.equal(syncedLeg2.inboundRemark, "3x-ui面板改后新入站名");
      assert.equal(syncedLeg2.clientComment, "3x-ui内直接改的备注");
      assert.equal(
        syncedLeg2.emailMismatchAlert,
        "preexisting-app-01 -> renamed-in-xui-app-01",
      );

      // Clear :443 emailMismatchAlert + toggle single-leg enable + change role via PATCH .../bindings/:bindingId
      const patchLegRes = await app.inject({
        method: "PATCH",
        url: `/api/admin/traffic/accounts/${createdAcct.id}/bindings/${leg2Id}`,
        headers,
        payload: { clearEmailAlert: true, role: "backup", enabled: false },
      });
      assert.equal(patchLegRes.statusCode, 200);
      const patchedLeg2 = (
        patchLegRes.json() as {
          account: {
            bindings: Array<{
              id: number;
              role: string;
              remoteEnabled: boolean;
              emailMismatchAlert: string | null;
            }>;
          };
        }
      ).account.bindings.find((b) => b.id === leg2Id)!;
      assert.equal(patchedLeg2.emailMismatchAlert, null);
      assert.equal(patchedLeg2.role, "backup");
      assert.equal(patchedLeg2.remoteEnabled, false);

      // 8. Remove leg2 with deleteRemoteClient=false (safe unbind: stays on 3x-ui!)
      const unbindRes = await app.inject({
        method: "DELETE",
        url: `/api/admin/traffic/accounts/${createdAcct.id}/bindings/${leg2Id}`,
        headers,
        payload: { deleteRemoteClient: false },
      });
      assert.equal(unbindRes.statusCode, 200);
      assert.equal(mockNode.calls.delClient.length, 0);
      assert.equal(
        mockNode.inbounds[1]!.clients.some((c) => c.email === "renamed-in-xui-app-01"),
        true,
      );

      // 9. Delete account with deleteRemoteClients=true (deletes remaining leg1 on 3x-ui via delClient!)
      const delAcctRes = await app.inject({
        method: "DELETE",
        url: `/api/admin/traffic/accounts/${createdAcct.id}`,
        headers,
        payload: { deleteRemoteClients: true },
      });
      assert.equal(delAcctRes.statusCode, 200);
      assert.equal(mockNode.calls.delClient.length, 1);
      assert.equal(
        mockNode.inbounds[1]!.clients.some((c) => c.email === "live-vipstreamer-01"),
        false,
      );
    });
  } finally {
    await mockNode.close();
  }
});

test("4-pillar full-console integration: 1-click pending order fulfillment -> buyer /api/me/subscription-info direct DB bridge, single-leg converted cap & streaming deferral, app empty flow, UUID readback, persistent sub-token & subId backfill", async () => {
  let now = new Date("2026-12-10T04:00:00.000Z");
  const overriddenUuid = "99999999-8888-4777-8666-555555555555";
  const mockNode = await startMockXuiServer({
    expectedToken: "synthetic-token-pillar-0005",
    basePath: "/synthetic-pillar",
    overrideAddedClientUuid: overriddenUuid,
    inbounds: [
      {
        id: 1,
        port: 10001,
        protocol: "vless",
        remark: "演示独享订阅入站 · 非报价",
        enable: true,
        streamSettings: JSON.stringify({ network: "tcp", security: "reality" }),
        clients: [
          {
            id: "11111111-2222-4333-8444-555555555555",
            email: "legacy-nosubid-01",
            subId: "", // Empty subId to test automatic zero-restart backfill!
            flow: "xtls-rprx-vision",
            comment: "无SubId存量号",
            enable: true,
            up: 10 * GiB,
            down: 15 * GiB,
            totalBytes: 0,
            expiryTimeMs: 0,
            shareLink: "vless://11111111-2222-4333-8444-555555555555@198.51.100.40:10001#legacy-nosubid-01",
          },
        ],
      },
    ],
  });

  try {
    await withAuthenticationDatabase(async (db) => {
      const adminId = insertAuthenticationUser(db, {
        email: "pillar-admin@example.invalid",
        passwordHash: "synthetic",
        role: "admin",
        status: "active",
      });
      const buyerId = insertAuthenticationUser(db, {
        email: "pillar-buyer@example.invalid",
        passwordHash: "synthetic",
        role: "user",
        status: "active",
      });
      const adminSession = insertWebSession(db, adminId);
      const buyerSession = insertWebSession(db, buyerId);
      db.prepare(
        "UPDATE sessions SET created_at = ?, last_seen_at = ?, expires_at = '2027-12-31T00:00:00.000Z'",
      ).run(now.toISOString(), now.toISOString());

      // Seed a paid Website order in pending_open state (ends_at is NULL, optimized-500g, month-3)
      db.prepare(
        `INSERT INTO orders (
           order_ref, idempotency_key, request_fingerprint, user_id,
           type_id, region_id, isp_id, spec_id, duration_id, catalog_version,
           amount_fen, currency, contact, scenarios, notes, status, created_at, updated_at
         ) VALUES ('DLPENDING500G01', 'idem-p500', 'fp-p500', ?, 'us-local-carrier', 'us', 'att', 'optimized-500g', 'month-3',
           'SUBSCRIBE-CATALOG-V1', 59900, 'CNY', '演示数据 · 非报价', '[]', NULL, 'paid', ?, ?)`,
      ).run(buyerId, now.toISOString(), now.toISOString());
      const orderId = (
        db.prepare("SELECT id FROM orders WHERE order_ref = 'DLPENDING500G01'").all()[0] as {
          id: number;
        }
      ).id;
      db.prepare(
        `INSERT INTO payments (
           order_id, out_trade_no, channel, app_id, amount_fen, currency, status,
           trade_no, alipay_trade_status, paid_at, created_at, updated_at
         ) VALUES (?, 'DLPENDING500G01', 'alipay_page', 'demo-app', 59900, 'CNY', 'paid',
           'tr-p500', 'TRADE_SUCCESS', ?, ?, ?)`,
      ).run(orderId, now.toISOString(), now.toISOString(), now.toISOString());
      const paymentId = (
        db.prepare("SELECT id FROM payments WHERE order_id = ?").all(orderId)[0] as {
          id: number;
        }
      ).id;
      db.prepare(
        `INSERT INTO services (payment_id, status, opened_by_admin_id, opened_at, ends_at, created_at, updated_at)
         VALUES (?, 'pending_open', NULL, NULL, NULL, ?, ?)`,
      ).run(paymentId, now.toISOString(), now.toISOString());
      const pendingServiceId = (
        db.prepare("SELECT id FROM services WHERE payment_id = ?").all(paymentId)[0] as {
          id: number;
        }
      ).id;

      const app = buildApp({
        trafficAdmin: {
          database: db,
          tokenHmacKeyring: TOKEN_KEYRING,
          encKeyring: DELIVERY_KEYRING,
          csrfSigningKey: CSRF_KEY,
          xuiClient: new HttpXuiClient({ allowLocalLoopback: true }),
          monitorTargetCatalog: {
            list: async () => [
              {
                key: "vps-us-demo-01",
                label: "美西优化专线 A · 演示数据 · 非报价",
                state: "active" as const,
              },
            ],
          },
          publicWebOrigin: "https://console.example.test",
          allowLocalLoopback: true,
          now: () => now,
        },
        subscriptionInfo: {
          database: db,
          tokenHmacKeyring: TOKEN_KEYRING,
          rateLimitKeyring: TOKEN_KEYRING,
          deliveryEncKeyring: DELIVERY_KEYRING,
          fetcher: async () => {
            throw new Error("Must resolve /api/sub/traffic/:token directly from DB without outbound HTTP!");
          },
          now: () => now,
        },
      });

      const adminHeaders = {
        cookie: adminSession.cookie,
        "x-csrf-token": adminSession.csrfToken,
      };

      const nodeRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/nodes",
        headers: adminHeaders,
        payload: {
          code: "relay-p5",
          label: "演示节点 P5 · 非报价",
          baseUrl: mockNode.baseUrl,
          apiToken: "synthetic-token-pillar-0005",
          billingMultiplier: 2,
        },
      });
      assert.equal(nodeRes.statusCode, 201);
      const nodeId = (nodeRes.json() as { node: { id: number } }).node.id;

      // 1. Linkable targets expose pending_open order with inferred 500G 2X quota and 3 months duration
      const targetsRes = await app.inject({
        method: "GET",
        url: "/api/admin/traffic/linkable-targets",
        headers: { cookie: adminSession.cookie },
      });
      assert.equal(targetsRes.statusCode, 200);
      const pendingTarget = (
        targetsRes.json() as {
          services: Array<{
            serviceId: number;
            serviceStatus: string;
            suggestedQuota2xBytes: number;
            suggestedDurationMonths: number;
          }>;
        }
      ).services.find((s) => s.serviceId === pendingServiceId)!;
      assert.equal(pendingTarget.serviceStatus, "pending_open");
      assert.equal(pendingTarget.suggestedQuota2xBytes, 500 * GiB);
      assert.equal(pendingTarget.suggestedDurationMonths, 3);

      // 2a. Pre-validation: missing monitorTargetKey on deliverToBuyer fails BEFORE touching SQLite or remote 3x-ui!
      const badDeliverCreate = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/accounts",
        headers: adminHeaders,
        payload: {
          accountKey: "ord-pending500g",
          displayName: "演示买家 500G · 非报价",
          monthlyQuotaBytes: 500 * GiB,
          cycleDays: 30,
          serviceId: pendingServiceId,
          isLiveProtected: false,
          initialLeg: {
            mode: "create_remote",
            nodeId,
            inboundId: 1,
            clientEmail: "app-ord500g-01",
            comment: "演示买家日常线",
            role: "app",
          },
          deliverToBuyer: {
            enabled: true,
            monitorTargetKey: "",
          },
        },
      });
      assert.equal(badDeliverCreate.statusCode, 400);
      assert.equal(mockNode.calls.addClient.length, 0); // Zero orphaned remote 3x-ui clients!

      // 2b. 1-Click create single-leg ordinary account (!isLiveProtected, role="app") + deliverToBuyer!
      // Verifies: role="app" forces flow="", UUID readback captures overriddenUuid, single-leg 3x-ui cap = 500G / 2 = 250G raw,
      // services.ends_at auto-calculated (+3 calendar months), service opened, encrypted unified sub delivered!
      const createDeliverRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/accounts",
        headers: adminHeaders,
        payload: {
          accountKey: "ord-pending500g",
          displayName: "演示买家 500G · 非报价",
          monthlyQuotaBytes: 500 * GiB,
          cycleDays: 30,
          serviceId: pendingServiceId,
          isLiveProtected: false,
          initialLeg: {
            mode: "create_remote",
            nodeId,
            inboundId: 1,
            clientEmail: "app-ord500g-01",
            comment: "演示买家日常线",
            role: "app",
          },
          deliverToBuyer: {
            enabled: true,
            monitorTargetKey: "vps-us-demo-01",
          },
        },
      });
      assert.equal(createDeliverRes.statusCode, 201);
      assert.equal(mockNode.calls.addClient[0]!.client.flow, ""); // App role forced empty flow!
      const created = (
        createDeliverRes.json() as {
          account: {
            id: number;
            linkedDeliveryStatus: string;
            effectiveEndsAt: string | null;
            bindings: Array<{ id: number; clientUuid: string }>;
          };
        }
      ).account;
      assert.equal(created.bindings[0]!.clientUuid, overriddenUuid); // Captured true 3x-ui UUID!
      assert.equal(created.linkedDeliveryStatus, "open");
      assert.equal(created.effectiveEndsAt, "2027-03-10T04:00:00.000Z");

      // Remote single-leg client received exact converted single-node cap (500 GiB 2X / 2 = 250 GiB raw) and expiryTimeMs!
      const remoteSingleLeg = mockNode.inbounds[0]!.clients.find(
        (c) => c.email === "app-ord500g-01",
      )!;
      assert.equal(remoteSingleLeg.totalBytes, 250 * GiB);
      assert.equal(
        remoteSingleLeg.expiryTimeMs,
        Date.parse("2027-03-10T04:00:00.000Z"),
      );

      // 3. Buyer calls GET /api/me/subscription-info?line=service:DLPENDING500G01:1 -> resolves in-process from SQLite!
      const buyerSubInfoRes = await app.inject({
        method: "GET",
        url: "/api/me/subscription-info?line=service:DLPENDING500G01:1",
        headers: { cookie: buyerSession.cookie },
      });
      assert.equal(buyerSubInfoRes.statusCode, 200);
      const buyerInfo = (
        buyerSubInfoRes.json() as {
          info: { upload: number; download: number; total: number; expire: number };
        }
      ).info;
      assert.equal(buyerInfo.total, 500 * GiB);
      assert.equal(
        buyerInfo.expire,
        Math.floor(Date.parse("2027-03-10T04:00:00.000Z") / 1000),
      );

      // 4. Persistent sub-token: calling sub-token with rotate=false returns the EXACT same token; rotate=true revokes old token
      const tok1 = (
        await app.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${created.id}/sub-token`,
          headers: adminHeaders,
          payload: { rotate: false },
        })
      ).json() as { rawToken: string; subPath: string; rotated: boolean };
      const tok2 = (
        await app.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${created.id}/sub-token`,
          headers: adminHeaders,
          payload: { rotate: false },
        })
      ).json() as { rawToken: string; subPath: string; rotated: boolean };
      assert.equal(tok1.rawToken, tok2.rawToken);
      assert.equal(tok2.rotated, false);

      const tokRotated = (
        await app.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${created.id}/sub-token`,
          headers: adminHeaders,
          payload: { rotate: true },
        })
      ).json() as { rawToken: string; subPath: string; rotated: boolean };
      assert.notEqual(tokRotated.rawToken, tok1.rawToken);
      assert.equal(tokRotated.rotated, true);
      const oldSubFetch = await app.inject({ method: "GET", url: tok1.subPath });
      assert.equal(oldSubFetch.statusCode, 404);

      // Buyer portal encrypted delivery item automatically synced to rotated sub-token (verified after 60s cache TTL)!
      now = new Date(now.getTime() + 65_000);
      const buyerAfterRotate = await app.inject({
        method: "GET",
        url: "/api/me/subscription-info?line=service:DLPENDING500G01:1",
        headers: { cookie: buyerSession.cookie },
      });
      assert.equal(buyerAfterRotate.statusCode, 200);
      assert.equal(
        (buyerAfterRotate.json() as { info: { total: number } }).info.total,
        500 * GiB,
      );

      // 5. Ordinary 60s poll performs ZERO updateClient writes; external renewal on services.ends_at syncs to 3x-ui!
      const updatesBeforeOrdinaryPoll = mockNode.calls.updateClient.length;
      now = new Date(now.getTime() + 60_000);
      await app.inject({
        method: "POST",
        url: "/api/admin/traffic/poll-now",
        headers: adminHeaders,
      });
      assert.equal(mockNode.calls.updateClient.length, updatesBeforeOrdinaryPoll);

      // Simulate Wallet auto-renewal or /admin#users updating services.ends_at while active
      db.prepare("UPDATE services SET ends_at = '2027-06-10T04:00:00.000Z' WHERE id = ?").run(
        pendingServiceId,
      );
      now = new Date(now.getTime() + 60_000);
      await app.inject({
        method: "POST",
        url: "/api/admin/traffic/poll-now",
        headers: adminHeaders,
      });
      assert.equal(
        remoteSingleLeg.expiryTimeMs,
        Date.parse("2027-06-10T04:00:00.000Z"),
      );

      // 6. Streaming deferral: while pushing >= 300 kbps, top-up +100G defers updateClient (pendingRemoteQuotaSync=true), then flushes once idle!
      now = new Date(now.getTime() + 60_000);
      remoteSingleLeg.up += 30 * 1024 * 1024; // ~4000 kbps >= 300 kbps
      await app.inject({
        method: "POST",
        url: "/api/admin/traffic/poll-now",
        headers: adminHeaders,
      });
      const updatesBeforeLiveTopup = mockNode.calls.updateClient.length;
      const liveTopupRes = await app.inject({
        method: "POST",
        url: `/api/admin/traffic/accounts/${created.id}/topup`,
        headers: adminHeaders,
        payload: { addBytes2x: 100 * GiB },
      });
      assert.equal(liveTopupRes.statusCode, 200);
      assert.equal(
        (liveTopupRes.json() as { account: { pendingRemoteQuotaSync: boolean } }).account
          .pendingRemoteQuotaSync,
        true,
      );
      assert.equal(mockNode.calls.updateClient.length, updatesBeforeLiveTopup); // Zero mid-stream Xray reload!

      // Next poll is idle (0 kbps) -> deferred cap write flushes automatically (600G 2X / 2 = 300G raw)!
      now = new Date(now.getTime() + 60_000);
      const flushPoll = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/poll-now",
        headers: adminHeaders,
      });
      assert.equal(
        (
          flushPoll.json() as {
            accounts: Array<{ pendingRemoteQuotaSync: boolean }>;
          }
        ).accounts[0]!.pendingRemoteQuotaSync,
        false,
      );
      assert.equal(remoteSingleLeg.totalBytes, 300 * GiB);

      // 7. 30-day rolling reset clears Month-1's one-time +100G top-up from 3x-ui back to base 250G raw!
      now = new Date(now.getTime() + 31 * 86_400_000);
      db.prepare("UPDATE sessions SET last_seen_at = ?").run(now.toISOString());
      await app.inject({
        method: "POST",
        url: "/api/admin/traffic/poll-now",
        headers: adminHeaders,
      });
      assert.equal(remoteSingleLeg.totalBytes, 250 * GiB);

      // 8. Binding a 2nd leg (legacy-nosubid-01) transitions 1 -> 2 legs (clearing leg #1's single-node cap to 0),
      // and fetching leg #2 share links automatically backfills its empty subId on 3x-ui!
      const add2ndLegRes = await app.inject({
        method: "POST",
        url: `/api/admin/traffic/accounts/${created.id}/bindings`,
        headers: adminHeaders,
        payload: {
          mode: "bind_existing",
          nodeId,
          clientEmail: "legacy-nosubid-01",
          role: "backup",
          importCurrentUsage: false,
        },
      });
      assert.equal(add2ndLegRes.statusCode, 201);
      assert.equal(remoteSingleLeg.totalBytes, 0);
      assert.equal(remoteSingleLeg.expiryTimeMs, 0);

      const legacyLegId = (
        add2ndLegRes.json() as {
          account: { bindings: Array<{ id: number; clientEmail: string }> };
        }
      ).account.bindings.find((b) => b.clientEmail === "legacy-nosubid-01")!.id;

      const legacyLinksRes = await app.inject({
        method: "GET",
        url: `/api/admin/traffic/accounts/${created.id}/bindings/${legacyLegId}/links`,
        headers: { cookie: adminSession.cookie },
      });
      assert.equal(legacyLinksRes.statusCode, 200);
      const remoteLegacy = mockNode.inbounds[0]!.clients.find(
        (c) => c.email === "legacy-nosubid-01",
      )!;
      assert.notEqual(remoteLegacy.subId, ""); // Empty subId backfilled automatically!

      // 9. Removing 2nd leg (2 -> 1 legs) restores converted single-node cap on leg #1;
      // toggling isLiveProtected ON clears single-node cap to 0 (protecting live streams from 3x-ui 10s job)!
      const remove2ndLegRes = await app.inject({
        method: "DELETE",
        url: `/api/admin/traffic/accounts/${created.id}/bindings/${legacyLegId}`,
        headers: adminHeaders,
        payload: { deleteRemoteClient: false },
      });
      assert.equal(remove2ndLegRes.statusCode, 200);
      assert.ok(remoteSingleLeg.totalBytes > 200 * GiB);

      const toggleLiveOnRes = await app.inject({
        method: "PATCH",
        url: `/api/admin/traffic/accounts/${created.id}`,
        headers: adminHeaders,
        payload: { isLiveProtected: true },
      });
      assert.equal(toggleLiveOnRes.statusCode, 200);
      assert.equal(remoteSingleLeg.totalBytes, 0);
      assert.equal(remoteSingleLeg.expiryTimeMs, 0);
    });
  } finally {
    await mockNode.close();
  }
});

test("Multi-residential-exit Xray topology, WG-carrier mobile sub exclusion, cross-node search, full-machine zero-stream route lock, idle auto-apply, rollback, and custom buyer line label", async () => {
  const initialXray = {
    dns: {
      servers: ["1.1.1.1", "8.8.8.8"],
      queryStrategy: "UseIPv4",
    },
    outbounds: [
      {
        tag: "direct",
        protocol: "freedom",
        settings: { domainStrategy: "AsIs" },
      },
      {
        tag: "198.51.100.10-live",
        protocol: "freedom",
        settings: { domainStrategy: "AsIs", redirect: "198.51.100.10:51820" },
      },
      {
        tag: "198.51.100.20-live",
        protocol: "freedom",
        settings: { domainStrategy: "AsIs", redirect: "198.51.100.20:51820" },
      },
      {
        tag: "198.51.100.30-live",
        protocol: "freedom",
        settings: { domainStrategy: "AsIs", redirect: "198.51.100.30:51820" },
      },
      {
        tag: "198.51.100.10-app",
        protocol: "vless",
        settings: {
          vnext: [{ address: "198.51.100.10", port: 51828, users: [{ id: "e1-uuid" }] }],
        },
      },
      {
        tag: "198.51.100.20-app",
        protocol: "vless",
        settings: {
          vnext: [{ address: "198.51.100.20", port: 51828, users: [{ id: "e2-uuid" }] }],
        },
      },
      {
        tag: "198.51.100.30-app",
        protocol: "vless",
        settings: {
          vnext: [{ address: "198.51.100.30", port: 51828, users: [{ id: "e3-uuid" }] }],
        },
      },
      {
        tag: "blocked",
        protocol: "blackhole",
        settings: {},
      },
    ],
    routing: {
      domainStrategy: "AsIs",
      rules: [
        { type: "field", inboundTag: ["api"], outboundTag: "api" },
        {
          type: "field",
          network: "udp",
          user: ["live-alpha-01"],
          inboundTag: ["inbound-443", "in-443-tcp"],
          outboundTag: "198.51.100.10-live",
        },
        {
          type: "field",
          network: "tcp",
          user: ["live-alpha-01"],
          inboundTag: ["inbound-443", "in-443-tcp"],
          outboundTag: "blocked",
        },
        {
          type: "field",
          network: "udp",
          user: ["live-alpha-e2"],
          inboundTag: ["inbound-443", "in-443-tcp"],
          outboundTag: "198.51.100.20-live",
        },
        {
          type: "field",
          network: "tcp",
          user: ["live-alpha-e2"],
          inboundTag: ["inbound-443", "in-443-tcp"],
          outboundTag: "blocked",
        },
        {
          type: "field",
          ip: ["127.0.0.0/8", "10.0.0.0/8", "192.168.0.0/16"],
          outboundTag: "blocked",
        },
        {
          type: "field",
          protocol: ["bittorrent"],
          outboundTag: "blocked",
        },
        {
          type: "field",
          network: "tcp,udp",
          user: ["app-alpha-01"],
          inboundTag: ["inbound-443", "in-443-tcp"],
          outboundTag: "198.51.100.10-app",
        },
        {
          type: "field",
          network: "tcp,udp",
          inboundTag: ["inbound-443", "in-443-tcp"],
          outboundTag: "blocked",
        },
        {
          type: "field",
          inboundTag: ["in-20001-tcp", "inbound-20001"],
          outboundTag: "direct",
        },
      ],
    },
  };

  const relay1 = await startMockXuiServer({
    expectedToken: "tok-multi-exit-r1-0001",
    basePath: "/xui-r1",
    initialXraySetting: initialXray,
    inbounds: [
      {
        id: 1,
        port: 443,
        protocol: "vless",
        remark: "美国直播专网-CN2 · 演示数据 · 非报价",
        enable: true,
        streamSettings: JSON.stringify({ network: "tcp", security: "reality" }),
        clients: [
          {
            id: "uuid-alpha-live-01",
            email: "live-alpha-01",
            subId: "sub-alpha-live",
            flow: "xtls-rprx-vision",
            comment: "主播 Alpha 主线 · 演示数据 · 非报价",
            enable: true,
            up: 10 * GiB,
            down: 2 * GiB,
            totalBytes: 0,
            expiryTimeMs: 0,
            shareLink: "vless://uuid-alpha-live-01@198.51.100.1:443#live-alpha-01",
          },
          {
            id: "uuid-alpha-live-e2",
            email: "live-alpha-e2",
            subId: "sub-alpha-e2",
            flow: "xtls-rprx-vision",
            comment: "主播 Alpha 应急备线 · 演示数据 · 非报价",
            enable: true,
            up: 1 * GiB,
            down: 0,
            totalBytes: 0,
            expiryTimeMs: 0,
            shareLink: "vless://uuid-alpha-live-e2@198.51.100.1:443#live-alpha-e2",
          },
          {
            id: "uuid-alpha-app-01",
            email: "app-alpha-01",
            subId: "sub-alpha-app",
            flow: "",
            comment: "主播 Alpha 手机看播 · 演示数据 · 非报价",
            enable: true,
            up: 1 * GiB,
            down: 6 * GiB,
            totalBytes: 0,
            expiryTimeMs: 0,
            shareLink: "vless://uuid-alpha-app-01@198.51.100.1:443#app-alpha-01",
          },
          {
            id: "uuid-orphan-blackhole",
            email: "orphan-unrouted-01",
            subId: "sub-orphan",
            flow: "xtls-rprx-vision",
            comment: "漏配路由测试号 · 演示数据 · 非报价",
            enable: true,
            up: 0,
            down: 0,
            totalBytes: 0,
            expiryTimeMs: 0,
            shareLink: "vless://uuid-orphan-blackhole@198.51.100.1:443#orphan-unrouted-01",
          },
        ],
      },
      {
        id: 2,
        port: 20001,
        protocol: "vless",
        remark: "三网监控探针",
        enable: true,
        clients: [
          {
            id: "uuid-probe-20001",
            email: "probe-20001",
            subId: "",
            enable: true,
            up: 0,
            down: 0,
            totalBytes: 0,
            expiryTimeMs: 0,
            shareLink: "vless://uuid-probe-20001@198.51.100.1:20001#probe",
          },
        ],
      },
    ],
  });

  try {
    await withAuthenticationDatabase(async (database) => {
      let currentNow = new Date("2026-12-10T01:00:00.000Z");
      const adminId = insertAuthenticationUser(database, {
        email: "admin-multiexit@demo.local",
        passwordHash: "synthetic",
        role: "admin",
        status: "active",
      });
      const buyerId = insertAuthenticationUser(database, {
        email: "buyer-multiexit@demo.local",
        passwordHash: "synthetic",
        role: "user",
        status: "active",
      });
      const adminSession = insertWebSession(database, adminId);
      database
        .prepare(
          "UPDATE sessions SET created_at = ?, last_seen_at = ?, expires_at = '2027-12-31T00:00:00.000Z'",
        )
        .run(currentNow.toISOString(), currentNow.toISOString());

      database
        .prepare(
          `INSERT INTO admin_grants (
             user_id, granted_by_admin_id, label, starts_at, ends_at, status, reason,
             created_at, updated_at, delivery_status, type_id, region_id, isp_id, spec_id, duration_id, months, value_fen
           ) VALUES (?, ?, '测试多出口买家赠送 · 演示数据 · 非报价', ?, NULL, 'active', 'synthetic multi-exit test',
                     ?, ?, 'pending_open', 'dedicated', 'us', 'triple-cn2', 'live-1t', 'month-1', 1, 0)`,
        )
        .run(
          buyerId,
          adminId,
          currentNow.toISOString(),
          currentNow.toISOString(),
          currentNow.toISOString(),
        );
      const grantId = Number(
        (database.prepare("SELECT id FROM admin_grants LIMIT 1").all()[0] as { id: number }).id,
      );

      const app = buildApp({
        trafficAdmin: {
          database,
          tokenHmacKeyring: TOKEN_KEYRING,
          encKeyring: DELIVERY_KEYRING,
          csrfSigningKey: CSRF_KEY,
          xuiClient: new HttpXuiClient({ allowLocalLoopback: true }),
          monitorTargetCatalog: {
            list: async () => [
              {
                key: "relay-r1-mon",
                label: "美西中转 R1 监控 · 演示数据 · 非报价",
                state: "active" as const,
              },
            ],
          },
          publicWebOrigin: "https://console.demo.invalid",
          allowLocalLoopback: true,
          now: () => currentNow,
        },
        subscriptionInfo: {
          database,
          tokenHmacKeyring: TOKEN_KEYRING,
          rateLimitKeyring: TOKEN_KEYRING,
          deliveryEncKeyring: DELIVERY_KEYRING,
          fetcher: async () => {
            throw new Error("Should resolve traffic sub locally");
          },
          now: () => currentNow,
        },
      });

      const adminHeaders = {
        cookie: adminSession.cookie,
        "x-csrf-token": adminSession.csrfToken,
      };

      const createNodeRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/nodes",
        headers: adminHeaders,
        payload: {
          code: "relay-r1",
          label: "演示中转 R1 · 非报价",
          baseUrl: relay1.baseUrl,
          apiToken: "tok-multi-exit-r1-0001",
          billingMultiplier: 2,
        },
      });
      assert.equal(createNodeRes.statusCode, 201);
      const nodeId = (createNodeRes.json() as { node: { id: number } }).node.id;

      // 1. Set Chinese exit notes (stored locally in xui_exit_notes, never written to 3x-ui)
      for (const [exitKey, label] of [
        ["198.51.100.10", "加州家宽 E1 · 演示数据 · 非报价"],
        ["198.51.100.20", "德州家宽 E2 · 演示数据 · 非报价"],
        ["198.51.100.30", "空闲家宽 E3 · 演示数据 · 非报价"],
      ] as const) {
        const noteRes = await app.inject({
          method: "PUT",
          url: `/api/admin/traffic/exits/${exitKey}/note`,
          headers: adminHeaders,
          payload: { label },
        });
        assert.equal(noteRes.statusCode, 200);
      }

      // 2. Cross-node client search resolves residential exit labels & detects blackhole unrouted :443 client
      const searchAlphaRes = await app.inject({
        method: "GET",
        url: "/api/admin/traffic/clients/search?q=alpha",
        headers: { cookie: adminSession.cookie },
      });
      assert.equal(searchAlphaRes.statusCode, 200);
      const alphaItems = (
        searchAlphaRes.json() as {
          items: Array<{
            clientEmail: string;
            exitGroupKey: string | null;
            exitLabel: string | null;
            outboundTag: string | null;
            routeStatus: string;
            isWgCarrierOnly: boolean;
          }>;
        }
      ).items;
      assert.equal(alphaItems.length, 3);
      const foundLive = alphaItems.find((i) => i.clientEmail === "live-alpha-01")!;
      assert.equal(foundLive.exitGroupKey, "198.51.100.10");
      assert.match(foundLive.exitLabel ?? "", /加州家宽 E1/);
      assert.equal(foundLive.outboundTag, "198.51.100.10-live");
      assert.equal(foundLive.isWgCarrierOnly, true);

      const foundApp = alphaItems.find((i) => i.clientEmail === "app-alpha-01")!;
      assert.equal(foundApp.exitGroupKey, "198.51.100.10");
      assert.equal(foundApp.outboundTag, "198.51.100.10-app");
      assert.equal(foundApp.isWgCarrierOnly, false);

      const searchOrphanRes = await app.inject({
        method: "GET",
        url: "/api/admin/traffic/clients/search?q=orphan",
        headers: { cookie: adminSession.cookie },
      });
      assert.equal(searchOrphanRes.statusCode, 200);
      const orphanItem = (
        searchOrphanRes.json() as { items: Array<{ routeStatus: string }> }
      ).items[0]!;
      assert.equal(orphanItem.routeStatus, "blackhole_blocked");

      // 3. Scan & Import Alpha's 3 legs: live-alpha-e2 auto-suggests role="backup",
      // WG carrier legs auto-set excludeFromSub=true, and E1/E2 separate primary vs backup counts!
      const scanRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/scan-import",
        headers: adminHeaders,
        payload: {},
      });
      assert.equal(scanRes.statusCode, 200);
      const scanCands = (
        scanRes.json() as {
          candidates: Array<{
            clientEmail: string;
            suggestedRole: string;
            exitGroupKey: string | null;
            outboundTag: string | null;
            routeStatus: string;
          }>;
        }
      ).candidates;
      const e2ScanCand = scanCands.find((c) => c.clientEmail === "live-alpha-e2");
      assert.equal(e2ScanCand?.suggestedRole, "backup");
      assert.equal(e2ScanCand?.exitGroupKey, "198.51.100.20");
      assert.equal(e2ScanCand?.outboundTag, "198.51.100.20-live");
      assert.equal(e2ScanCand?.routeStatus, "routed");

      const importRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/import",
        headers: adminHeaders,
        payload: {
          groups: [
            {
              accountKey: "alpha",
              displayName: "主播 Alpha · 演示数据 · 非报价",
              monthlyQuotaBytes: 1000 * GiB,
              cycleDays: 30,
              isLiveProtected: true,
              importCurrentUsage: true,
              bindings: [
                { nodeId, clientEmail: "live-alpha-01", role: "live" },
                { nodeId, clientEmail: "live-alpha-e2", role: "backup" },
                { nodeId, clientEmail: "app-alpha-01", role: "app" },
              ],
            },
          ],
        },
      });
      assert.equal(importRes.statusCode, 201);
      const alphaAcct = (
        importRes.json() as {
          accounts: Array<{
            id: number;
            cycleUsed2xBytes: number;
            bindings: Array<{
              id: number;
              clientEmail: string;
              excludeFromSub: boolean;
              isBackupExit: boolean;
              exitGroupKey: string | null;
            }>;
          }>;
        }
      ).accounts[0]!;
      // Combined 2X usage across all 3 legs: (12 + 1 + 7) * 2 = 40 GiB
      assert.equal(alphaAcct.cycleUsed2xBytes, 40 * GiB);
      assert.equal(
        alphaAcct.bindings.find((b) => b.clientEmail === "live-alpha-01")!.excludeFromSub,
        true,
      );
      assert.equal(
        alphaAcct.bindings.find((b) => b.clientEmail === "live-alpha-e2")!.excludeFromSub,
        true,
      );
      assert.equal(
        alphaAcct.bindings.find((b) => b.clientEmail === "app-alpha-01")!.excludeFromSub,
        false,
      );

      // Verify unified phone subscription excludes WG carrier legs while reporting full 40 GiB 2X usage!
      const subTokRes = await app.inject({
        method: "POST",
        url: `/api/admin/traffic/accounts/${alphaAcct.id}/sub-token`,
        headers: adminHeaders,
        payload: { rotate: false },
      });
      assert.equal(subTokRes.statusCode, 200);
      const { subPath } = subTokRes.json() as { subPath: string };
      const fetchSubRes = await app.inject({ method: "GET", url: subPath });
      assert.equal(fetchSubRes.statusCode, 200);
      const parsedUserinfo = parseSubscriptionUserinfo(
        String(fetchSubRes.headers["subscription-userinfo"]),
      );
      assert.equal(
        (parsedUserinfo?.upload ?? 0) + (parsedUserinfo?.download ?? 0),
        40 * GiB,
      );
      const decodedLinks = Buffer.from(fetchSubRes.body, "base64").toString("utf8");
      assert.match(decodedLinks, /#app-alpha-01/);
      assert.doesNotMatch(decodedLinks, /#live-alpha-01/);
      assert.doesNotMatch(decodedLinks, /#live-alpha-e2/);

      // Verify overview residentialExits separates Primary (E1: 1, E2: 0, E3: 0) vs Backup (E2: 1)
      const ovRes = await app.inject({
        method: "GET",
        url: "/api/admin/traffic/overview",
        headers: { cookie: adminSession.cookie },
      });
      assert.equal(ovRes.statusCode, 200);
      const ovExits = (
        ovRes.json() as {
          residentialExits: Array<{
            exitKey: string;
            primaryAccounts: Array<{ accountKey: string }>;
            backupAccounts: Array<{ accountKey: string }>;
          }>;
        }
      ).residentialExits;
      const e1 = ovExits.find((e) => e.exitKey === "198.51.100.10")!;
      const e2 = ovExits.find((e) => e.exitKey === "198.51.100.20")!;
      const e3 = ovExits.find((e) => e.exitKey === "198.51.100.30")!;
      assert.deepEqual(
        e1.primaryAccounts.map((a) => a.accountKey),
        ["alpha"],
      );
      assert.equal(e1.backupAccounts.length, 0);
      assert.equal(e2.primaryAccounts.length, 0);
      assert.deepEqual(
        e2.backupAccounts.map((a) => a.accountKey),
        ["alpha"],
      );
      assert.equal(e3.primaryAccounts.length, 0);

      // 4. Node is currently stream-idle -> remote :443 creation with targetExitKey="198.51.100.30"
      // immediately snapshots Xray config and writes surgical WG carrier route above 127.0.0.0/8 block!
      await observeMockRelays(database, [nodeId], currentNow, DELIVERY_KEYRING);
      const createBetaRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/accounts",
        headers: adminHeaders,
        payload: {
          accountKey: "beta",
          displayName: "主播 Beta · 演示数据 · 非报价",
          monthlyQuotaBytes: 1000 * GiB,
          cycleDays: 30,
          isLiveProtected: true,
          initialLeg: {
            mode: "create_remote",
            nodeId,
            inboundId: 1,
            clientEmail: "live-beta-01",
            comment: "主播 Beta · 演示数据 · 非报价",
            role: "live",
            targetExitKey: "198.51.100.30",
          },
        },
      });
      assert.equal(createBetaRes.statusCode, 201);
      assert.equal(relay1.calls.xrayUpdates.length, 1);
      const betaBinding = (
        createBetaRes.json() as {
          account: {
            bindings: Array<{
              routeStatus: string;
              exitGroupKey: string | null;
              outboundTag: string | null;
              excludeFromSub: boolean;
            }>;
          };
        }
      ).account.bindings[0]!;
      assert.equal(betaBinding.routeStatus, "routed");
      assert.equal(betaBinding.exitGroupKey, "198.51.100.30");
      assert.equal(betaBinding.outboundTag, "198.51.100.30-live");
      assert.equal(betaBinding.excludeFromSub, true);

      const updatedRulesAfterBeta = (
        (relay1.getXraySetting()!.routing as { rules: Array<Record<string, unknown>> }).rules
      );
      const betaUdpIdx = updatedRulesAfterBeta.findIndex(
        (r) =>
          Array.isArray(r.user) &&
          r.user.includes("live-beta-01") &&
          r.network === "udp",
      );
      const privIpBlockIdx = updatedRulesAfterBeta.findIndex(
        (r) => Array.isArray(r.ip) && r.ip.includes("127.0.0.0/8"),
      );
      assert.ok(betaUdpIdx > 0 && betaUdpIdx < privIpBlockIdx);

      // 5. Simulate active live stream on relay1 (Alpha pushing >= 300 kbps), then create Client Gamma on :443!
      // Full-machine zero-stream lock MUST defer Xray restart (xrayUpdates stays 1!) while still creating client via addClient!
      await app.inject({
        method: "POST",
        url: "/api/admin/traffic/poll-now",
        headers: adminHeaders,
      });
      currentNow = new Date(currentNow.getTime() + 60_000);
      relay1.inbounds[0]!.clients.find((c) => c.email === "live-alpha-01")!.up +=
        15 * 1024 * 1024; // 15 MiB in 60s = ~2097 kbps live broadcast!
      await app.inject({
        method: "POST",
        url: "/api/admin/traffic/poll-now",
        headers: adminHeaders,
      });

      const createGammaRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/accounts",
        headers: adminHeaders,
        payload: {
          accountKey: "gamma",
          displayName: "主播 Gamma · 演示数据 · 非报价",
          monthlyQuotaBytes: 500 * GiB,
          cycleDays: 30,
          grantId,
          isLiveProtected: true,
          initialLeg: {
            mode: "create_remote",
            nodeId,
            inboundId: 1,
            clientEmail: "app-gamma-01",
            comment: "主播 Gamma 手机线 · 演示数据 · 非报价",
            role: "app",
            targetExitKey: "198.51.100.20",
          },
          deliverToBuyer: {
            enabled: true,
            monitorTargetKey: "relay-r1-mon",
            lineLabel: "美西德州独享住宅专线 · 演示数据 · 非报价",
          },
        },
      });
      assert.equal(createGammaRes.statusCode, 201);
      // CRITICAL: Xray was NOT restarted during Alpha's active broadcast!
      assert.equal(relay1.calls.xrayUpdates.length, 1);
      const gammaAcct = (
        createGammaRes.json() as {
          account: {
            id: number;
            linkedDeliveryStatus: string | null;
            bindings: Array<{
              id: number;
              routeStatus: string;
              exitGroupKey: string | null;
              desiredExitGroupKey: string | null;
              excludeFromSub: boolean;
            }>;
          };
        }
      ).account;
      assert.equal(gammaAcct.linkedDeliveryStatus, "pending_open");
      assert.equal(gammaAcct.bindings[0]!.routeStatus, "pending_idle_apply");
      assert.equal(gammaAcct.bindings[0]!.desiredExitGroupKey, "198.51.100.20");
      assert.equal(gammaAcct.bindings[0]!.excludeFromSub, false);

      assert.equal(database.prepare("SELECT id FROM admin_grant_delivery_items WHERE grant_id = ?").all(grantId).length, 0);

      // Manual apply-pending-routes while node is still in active stream / 10m live grace is blocked with 409!
      const prematureApplyRes = await app.inject({
        method: "POST",
        url: `/api/admin/traffic/nodes/${nodeId}/apply-pending-routes`,
        headers: adminHeaders,
        payload: { force: false },
      });
      assert.equal(prematureApplyRes.statusCode, 409);
      assert.equal(
        (prematureApplyRes.json() as { error: { code: string } }).error.code,
        "node_stream_active_cannot_restart_xray",
      );

      // A gap cannot establish off-air continuity. After a valid pair, observe ten full minutes.
      currentNow = new Date(currentNow.getTime() + 11 * 60_000);
      await app.inject({ method: "POST", url: "/api/admin/traffic/poll-now", headers: adminHeaders });
      for (let second = 0; second < 600; second += 15) {
        currentNow = new Date(currentNow.getTime() + 15_000);
        await app.inject({ method: "POST", url: "/api/admin/traffic/poll-now", headers: adminHeaders });
      }
      assert.equal(relay1.calls.xrayUpdates.length, 1);
      currentNow = new Date(currentNow.getTime() + 15_000);
      const idlePollRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/poll-now",
        headers: adminHeaders,
      });
      assert.equal(idlePollRes.statusCode, 200);
      assert.equal(relay1.calls.xrayUpdates.length, 2);

      const postIdleGamma = (
        idlePollRes.json() as {
          accounts: Array<{
            accountKey: string;
            bindings: Array<{
              routeStatus: string;
              exitGroupKey: string | null;
              outboundTag: string | null;
              desiredExitGroupKey: string | null;
            }>;
          }>;
        }
      ).accounts.find((a) => a.accountKey === "gamma")!;
      assert.equal(postIdleGamma.bindings[0]!.routeStatus, "routed");
      assert.equal(postIdleGamma.bindings[0]!.exitGroupKey, "198.51.100.20");
      assert.equal(postIdleGamma.bindings[0]!.outboundTag, "198.51.100.20-app");
      assert.equal(postIdleGamma.bindings[0]!.desiredExitGroupKey, null);

      const deliveredGamma = await app.inject({
        method: "POST", url: `/api/admin/traffic/accounts/${gammaAcct.id}/deliver`, headers: adminHeaders,
        payload: { enabled: true, monitorTargetKey: "relay-r1-mon", lineLabel: "美西德州独享住宅专线 · 演示数据 · 非报价" },
      });
      assert.equal(deliveredGamma.statusCode, 200, deliveredGamma.body);
      // Verify custom buyer lineLabel took precedence once routed and bound to 3002 monitorTargetKey!
      const deliveredItem = database
        .prepare(
          "SELECT label, monitor_target FROM admin_grant_delivery_items WHERE grant_id = ? AND position = 1",
        )
        .all(grantId)[0] as { label: string; monitor_target: string | null };
      assert.equal(deliveredItem.label, "美西德州独享住宅专线 · 演示数据 · 非报价");
      assert.equal(deliveredItem.monitor_target, "relay-r1-mon");

      // Verify app-gamma-01 rule was placed BELOW bittorrent/private-IP blocks and ABOVE :443 -> blocked catch-all!
      const rulesAfterGamma = (
        (relay1.getXraySetting()!.routing as { rules: Array<Record<string, unknown>> }).rules
      );
      const btBlockIdx = rulesAfterGamma.findIndex(
        (r) => Array.isArray(r.protocol) && r.protocol.includes("bittorrent"),
      );
      const gammaRuleIdx = rulesAfterGamma.findIndex(
        (r) => Array.isArray(r.user) && r.user.includes("app-gamma-01"),
      );
      const catchAll443Idx = rulesAfterGamma.findIndex(
        (r) =>
          !Array.isArray(r.user) &&
          Array.isArray(r.inboundTag) &&
          r.inboundTag.includes("inbound-443") &&
          r.outboundTag === "blocked",
      );
      assert.ok(gammaRuleIdx > btBlockIdx && gammaRuleIdx < catchAll443Idx);

      // 7. 1-Click Snapshot Rollback restores Xray template prior to Gamma's route write!
      const rollbackRes = await app.inject({
        method: "POST",
        url: `/api/admin/traffic/nodes/${nodeId}/rollback-routing`,
        headers: adminHeaders,
        payload: { force: false },
      });
      assert.equal(rollbackRes.statusCode, 200);
      assert.equal(relay1.calls.xrayUpdates.length, 3);
      const rolledBackGamma = (
        rollbackRes.json() as {
          accounts: Array<{
            accountKey: string;
            bindings: Array<{ routeStatus: string; exitGroupKey: string | null }>;
          }>;
        }
      ).accounts.find((a) => a.accountKey === "gamma")!;
      assert.equal(rolledBackGamma.bindings[0]!.routeStatus, "blackhole_blocked");
      assert.equal(rolledBackGamma.bindings[0]!.exitGroupKey, null);

      // 8. Re-route Gamma to E2 (app -> 198.51.100.20-app), then switch role from "app" to "live" on idle node ->
      // automatically re-matches Xray outbound channel to "198.51.100.20-live" + UDP-only rule!
      const gammaBindingId = gammaAcct.bindings[0]!.id;
      const rerouteGammaRes = await app.inject({
        method: "PATCH",
        url: `/api/admin/traffic/accounts/${gammaAcct.id}/bindings/${gammaBindingId}`,
        headers: adminHeaders,
        payload: { targetExitKey: "198.51.100.20" },
      });
      assert.equal(rerouteGammaRes.statusCode, 200);

      const xrayWritesBeforeRoleChange = relay1.calls.xrayUpdates.length;
      const roleSwitchRes = await app.inject({
        method: "PATCH",
        url: `/api/admin/traffic/accounts/${gammaAcct.id}/bindings/${gammaBindingId}`,
        headers: adminHeaders,
        payload: { role: "live" },
      });
      assert.equal(roleSwitchRes.statusCode, 200);
      const roleSwitchedBinding = (
        roleSwitchRes.json() as {
          account: {
            bindings: Array<{
              role: string;
              routeStatus: string;
              exitGroupKey: string | null;
              outboundTag: string | null;
            }>;
          };
        }
      ).account.bindings[0]!;
      // Role change on existing leg MUST be pure console classification metadata:
      // ZERO remote Xray route rewrite and ZERO forced -app -> -live channel mutation!
      assert.equal(roleSwitchedBinding.role, "live");
      assert.equal(roleSwitchedBinding.routeStatus, "routed");
      assert.equal(roleSwitchedBinding.exitGroupKey, "198.51.100.20");
      assert.equal(roleSwitchedBinding.outboundTag, "198.51.100.20-app");
      assert.equal(relay1.calls.xrayUpdates.length, xrayWritesBeforeRoleChange);

      // Switching exit on that existing -app leg (even while role === "live") MUST inherit -app channel!
      const inheritChannelSwitchRes = await app.inject({
        method: "PATCH",
        url: `/api/admin/traffic/accounts/${gammaAcct.id}/bindings/${gammaBindingId}`,
        headers: adminHeaders,
        payload: { targetExitKey: "198.51.100.30" },
      });
      assert.equal(inheritChannelSwitchRes.statusCode, 200);
      const inheritedBinding = (
        inheritChannelSwitchRes.json() as {
          account: { bindings: Array<{ outboundTag: string | null; excludeFromSub: boolean }> };
        }
      ).account.bindings[0]!;
      assert.equal(inheritedBinding.outboundTag, "198.51.100.30-app");
      assert.equal(inheritedBinding.excludeFromSub, false);

      // 9. Delete Gamma with deleteRemoteClients=true while node is idle -> auto-prunes app-gamma-01 from Xray routing.rules!
      const deleteGammaRes = await app.inject({
        method: "DELETE",
        url: `/api/admin/traffic/accounts/${gammaAcct.id}`,
        headers: adminHeaders,
        payload: { deleteRemoteClients: true },
      });
      assert.equal(deleteGammaRes.statusCode, 200);
      const rulesAfterGammaDelete = (
        relay1.getXraySetting()!.routing as { rules: Array<Record<string, unknown>> }
      ).rules;
      assert.equal(
        rulesAfterGammaDelete.some(
          (r) => Array.isArray(r.user) && r.user.includes("app-gamma-01"),
        ),
        false,
      );

      // 10. Post-delete scan-import succeeds cleanly with orphan :443 client flagged as blackhole_blocked!
      const postDeleteScanRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/scan-import",
        headers: adminHeaders,
        payload: { nodeIds: [nodeId] },
      });
      assert.equal(postDeleteScanRes.statusCode, 200);
    });
  } finally {
    await relay1.close();
  }
});

test("3x-ui v3.4.1 /panel/api/clients/* endpoints, wireguard_full terminal mode, deferred channel inheritance, offline URI synthesis, and in-stream :443 anti-leak lock", async () => {
  const v3Clients: Array<{
    uuid: string;
    email: string;
    subId: string;
    flow: string;
    comment: string;
    enable: boolean;
    totalGB: number;
    expiryTime: number;
    up: number;
    down: number;
  }> = [
    {
      uuid: "11111111-2222-4333-8444-555555555555",
      email: "live-anchor-01",
      subId: "anchorsub01",
      flow: "xtls-rprx-vision",
      comment: "Anchor Streamer",
      enable: true,
      totalGB: 0,
      expiryTime: 0,
      up: 5 * GiB,
      down: 1 * GiB,
    },
  ];
  let currentXray: Record<string, unknown> = {
    outbounds: [
      { tag: "direct", protocol: "freedom", settings: {} },
      {
        tag: "198.51.100.10-live",
        protocol: "freedom",
        settings: { redirect: "198.51.100.10:51820" },
      },
      {
        tag: "198.51.100.10-wg",
        protocol: "wireguard",
        settings: { peers: [{ endpoint: "198.51.100.10:51828" }] },
      },
      {
        tag: "198.51.100.10-app",
        protocol: "socks",
        settings: { servers: [{ address: "198.51.100.10", port: 10808 }] },
      },
      {
        tag: "198.51.100.20-live",
        protocol: "freedom",
        settings: { redirect: "198.51.100.20:51820" },
      },
      {
        tag: "198.51.100.20-wg",
        protocol: "wireguard",
        settings: { peers: [{ endpoint: "198.51.100.20:51828" }] },
      },
      {
        tag: "198.51.100.20-app",
        protocol: "socks",
        settings: { servers: [{ address: "198.51.100.20", port: 10808 }] },
      },
      { tag: "blocked", protocol: "blackhole", settings: {} },
    ],
    routing: {
      domainStrategy: "AsIs",
      rules: [
        {
          type: "field",
          network: "udp",
          user: ["live-anchor-01"],
          inboundTag: ["inbound-443"],
          outboundTag: "198.51.100.10-live",
        },
        {
          type: "field",
          network: "tcp",
          user: ["live-anchor-01"],
          inboundTag: ["inbound-443"],
          outboundTag: "blocked",
        },
        {
          type: "field",
          network: "tcp,udp",
          inboundTag: ["inbound-443", "in-443-tcp"],
          outboundTag: "blocked",
        },
      ],
    },
  };

  let v3AddCount = 0;
  let v3UpdateCount = 0;
  let v3DelCount = 0;
  let v3BulkResetCount = 0;
  let restartXrayCount = 0;
  let formEncodedXrayUpdates = 0;
  let disableNativeLinksEndpoint = false;

  const readReqBody = (req: IncomingMessage): Promise<string> =>
    new Promise((resolve, reject) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
      req.on("error", reject);
    });

  const v3Server = createServer(async (req, res) => {
    if (req.headers.authorization !== "Bearer tok_v341_secret_demo") {
      res.writeHead(401, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ success: false, msg: "Unauthorized" }));
      return;
    }
    const urlObj = new URL(req.url ?? "/", "http://127.0.0.1");
    const sub = urlObj.pathname.replace(/^\/v3path\/panel\/api/, "");
    const send = (code: number, body: unknown) => {
      res.writeHead(code, { "Content-Type": "application/json" });
      res.end(JSON.stringify(body));
    };

    // Pure 3x-ui v3.4.1: all legacy /inbounds/addClient, updateClient, delClient return 404!
    if (
      sub === "/inbounds/addClient" ||
      sub.startsWith("/inbounds/updateClient/") ||
      /\/inbounds\/\d+\/delClient\//.test(sub)
    ) {
      send(404, { success: false, msg: "404 page not found" });
      return;
    }

    if (req.method === "GET" && sub === "/inbounds/list") {
      send(200, {
        success: true,
        obj: [
          {
            id: 1,
            port: 443,
            protocol: "vless",
            remark: "美国直播专网-演示数据-非报价",
            enable: true,
            streamSettings: JSON.stringify({
              network: "tcp",
              security: "reality",
              realitySettings: {
                serverNames: ["learn.microsoft.com"],
                shortIds: ["1a2b3c4d"],
                settings: {
                  publicKey: "DemoRealityPubKey_1234567890abcdef",
                  fingerprint: "chrome",
                  spiderX: "/",
                },
              },
            }),
            settings: JSON.stringify({
              decryption: "none",
              clients: v3Clients.map((c) => ({
                id: c.uuid,
                email: c.email,
                subId: c.subId,
                flow: c.flow,
                comment: c.comment,
                enable: c.enable,
                totalGB: c.totalGB,
                expiryTime: c.expiryTime,
                reset: 0,
              })),
            }),
            clientStats: v3Clients.map((c, idx) => ({
              id: idx + 1,
              inboundId: 1,
              email: c.email,
              enable: c.enable,
              up: c.up,
              down: c.down,
              total: c.totalGB,
              expiryTime: c.expiryTime,
              reset: 0,
            })),
          },
        ],
      });
      return;
    }

    if (req.method === "POST" && sub === "/clients/add") {
      v3AddCount += 1;
      const body = JSON.parse(await readReqBody(req)) as {
        client: Record<string, unknown>;
        inboundIds: number[];
      };
      assert.deepEqual(body.inboundIds, [1]);
      // Simulate 3x-ui v3.4.1 auto-generating its own UUID to verify readback!
      v3Clients.push({
        uuid: "99999999-8888-4777-8666-555555555555",
        email: String(body.client.email),
        subId: String(body.client.subId ?? ""),
        flow: String(body.client.flow ?? ""),
        comment: String(body.client.comment ?? ""),
        enable: body.client.enable !== false,
        totalGB: Number(body.client.totalGB ?? 0),
        expiryTime: Number(body.client.expiryTime ?? 0),
        up: 0,
        down: 0,
      });
      send(200, { success: true });
      return;
    }

    if (req.method === "GET" && sub.startsWith("/clients/get/")) {
      const email = decodeURIComponent(sub.slice("/clients/get/".length));
      const found = v3Clients.find((c) => c.email === email);
      if (!found) {
        send(404, { success: false });
        return;
      }
      send(200, {
        success: true,
        obj: {
          email: found.email,
          uuid: found.uuid,
          subId: found.subId,
          flow: found.flow,
          comment: found.comment,
          enable: found.enable,
          totalGB: found.totalGB,
          expiryTime: found.expiryTime,
        },
      });
      return;
    }

    if (req.method === "POST" && sub.startsWith("/clients/update/")) {
      v3UpdateCount += 1;
      const email = decodeURIComponent(sub.slice("/clients/update/".length));
      const found = v3Clients.find((c) => c.email === email);
      if (!found) {
        send(404, { success: false });
        return;
      }
      const patch = JSON.parse(await readReqBody(req)) as Record<string, unknown>;
      if (typeof patch.comment === "string") found.comment = patch.comment;
      if (typeof patch.subId === "string") found.subId = patch.subId;
      if (typeof patch.totalGB === "number") found.totalGB = patch.totalGB;
      if (typeof patch.expiryTime === "number") found.expiryTime = patch.expiryTime;
      if (typeof patch.enable === "boolean") found.enable = patch.enable;
      send(200, { success: true });
      return;
    }

    if (req.method === "POST" && sub.startsWith("/clients/del/")) {
      v3DelCount += 1;
      const email = decodeURIComponent(sub.slice("/clients/del/".length));
      const idx = v3Clients.findIndex((c) => c.email === email);
      if (idx >= 0) v3Clients.splice(idx, 1);
      send(200, { success: true });
      return;
    }

    if (req.method === "POST" && (sub === "/clients/bulkDisable" || sub === "/clients/bulkEnable")) {
      const body = JSON.parse(await readReqBody(req)) as { emails: string[] };
      const enable = sub === "/clients/bulkEnable";
      for (const c of v3Clients) {
        if (body.emails.includes(c.email)) c.enable = enable;
      }
      send(200, { success: true });
      return;
    }

    if (req.method === "POST" && sub === "/clients/bulkResetTraffic") {
      v3BulkResetCount += 1;
      const body = JSON.parse(await readReqBody(req)) as { emails: string[] };
      for (const c of v3Clients) {
        if (body.emails.includes(c.email)) {
          c.up = 0;
          c.down = 0;
        }
      }
      send(200, { success: true });
      return;
    }

    if (req.method === "GET" && sub.startsWith("/clients/links/")) {
      if (disableNativeLinksEndpoint) {
        send(404, { success: false });
        return;
      }
      const email = decodeURIComponent(sub.slice("/clients/links/".length));
      const found = v3Clients.find((c) => c.email === email);
      send(200, {
        success: true,
        obj: found
          ? [`vless://${found.uuid}@relay-v341.demo.invalid:443?security=reality#${encodeURIComponent(found.email)}`]
          : [],
      });
      return;
    }

    if (req.method === "POST" && sub === "/xray/") {
      send(200, {
        success: true,
        obj: JSON.stringify({ xraySetting: currentXray }),
      });
      return;
    }

    if (req.method === "POST" && sub === "/xray/update") {
      const ct = String(req.headers["content-type"] ?? "");
      if (!ct.includes("application/x-www-form-urlencoded")) {
        // Mimic Gin PostForm("xraySetting") rejecting non-form payloads!
        send(400, { success: false, msg: "PostForm xraySetting empty" });
        return;
      }
      formEncodedXrayUpdates += 1;
      const form = new URLSearchParams(await readReqBody(req));
      currentXray = JSON.parse(form.get("xraySetting") ?? "{}") as Record<string, unknown>;
      send(200, { success: true });
      return;
    }

    if (req.method === "POST" && sub === "/server/restartXrayService") {
      restartXrayCount += 1;
      send(200, { success: true });
      return;
    }

    send(404, { success: false, msg: "Not found" });
  });

  await new Promise<void>((resolve) => v3Server.listen(0, "127.0.0.1", resolve));
  const v3Port = (v3Server.address() as AddressInfo).port;
  let nowMs = Date.parse("2026-12-10T00:00:00.000Z");

  try {
    await withAuthenticationDatabase(async (database) => {
      const adminId = insertAuthenticationUser(database, {
        email: "admin-v341@demo.local",
        passwordHash: "synthetic",
        role: "admin",
        status: "active",
      });
      const adminSession = insertWebSession(database, adminId);
      database
        .prepare(
          "UPDATE sessions SET created_at = ?, last_seen_at = ?, expires_at = '2027-12-31T00:00:00.000Z'",
        )
        .run(new Date(nowMs).toISOString(), new Date(nowMs).toISOString());
      const app = buildApp({
        trafficAdmin: {
          database,
          tokenHmacKeyring: TOKEN_KEYRING,
          encKeyring: DELIVERY_KEYRING,
          csrfSigningKey: CSRF_KEY,
          xuiClient: new HttpXuiClient({ allowLocalLoopback: true }),
          publicWebOrigin: "https://console.demo.invalid",
          allowLocalLoopback: true,
          now: () => new Date(nowMs),
        },
      });
      const adminHeaders = {
        cookie: adminSession.cookie,
        "x-csrf-token": adminSession.csrfToken,
      };
      const nodeRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/nodes",
        headers: adminHeaders,
        payload: {
          code: "relay-v341",
          label: "演示 v3.4.1 中转 · 非报价",
          region: "美国 · 加州",
          relayDomain: "relay-v341.demo.invalid",
          relayIp: "203.0.113.77",
          baseUrl: `http://127.0.0.1:${v3Port}/v3path`,
          apiToken: "tok_v341_secret_demo",
          billingMultiplier: 2,
        },
      });
      assert.equal(nodeRes.statusCode, 201);
      const nodeId = (nodeRes.json() as { node: { id: number } }).node.id;

      // Import anchor streamer so we can simulate active streaming on relay-v341
      const impRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/import",
        headers: adminHeaders,
        payload: {
          groups: [
            {
              accountKey: "anchor",
              displayName: "在播主播 Anchor · 演示数据 · 非报价",
              monthlyQuotaBytes: 1000 * GiB,
              cycleDays: 30,
              isLiveProtected: true,
              importCurrentUsage: true,
              bindings: [{ nodeId, clientEmail: "live-anchor-01", role: "live" }],
            },
          ],
        },
      });
      assert.equal(impRes.statusCode, 201);

      // 1. Create a Shadowrocket single-line streamer (role="live", terminalProfile="wireguard_full") via v3.4.1 API!
      await observeMockRelays(database, [nodeId], new Date(nowMs), DELIVERY_KEYRING);
      const createSrRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/accounts",
        headers: adminHeaders,
        payload: {
          accountKey: "sr-phone",
          displayName: "手机小火箭直播户 · 演示数据 · 非报价",
          monthlyQuotaBytes: 500 * GiB,
          cycleDays: 30,
          isLiveProtected: true,
          initialLeg: {
            mode: "create_remote",
            nodeId,
            inboundId: 1,
            clientEmail: "live-srphone-01",
            comment: "小火箭单线推流",
            role: "live",
            terminalProfile: "wireguard_full",
            targetExitKey: "198.51.100.10",
          },
        },
      });
      assert.equal(createSrRes.statusCode, 201);
      assert.equal(v3AddCount, 1);
      assert.equal(formEncodedXrayUpdates, 1);
      assert.equal(restartXrayCount, 1);

      const srAcct = (
        createSrRes.json() as {
          account: {
            id: number;
            bindings: Array<{
              id: number;
              clientUuid: string;
              outboundTag: string | null;
              excludeFromSub: boolean;
            }>;
          };
        }
      ).account;
      const srLeg = srAcct.bindings[0]!;
      // Must read back v3.4.1 server-generated UUID, pick -wg over -app, and keep excludeFromSub=false!
      assert.equal(srLeg.clientUuid, "99999999-8888-4777-8666-555555555555");
      assert.equal(srLeg.outboundTag, "198.51.100.10-wg");
      assert.equal(srLeg.excludeFromSub, false);

      // 2. Update comment & reset cycle via v3.4.1 (/clients/update/:email & /clients/bulkResetTraffic)
      const commentRes = await app.inject({
        method: "PATCH",
        url: `/api/admin/traffic/accounts/${srAcct.id}/bindings/${srLeg.id}`,
        headers: adminHeaders,
        payload: { comment: "小火箭单线推流-已改备注" },
      });
      assert.equal(commentRes.statusCode, 200);
      assert.equal(v3UpdateCount, 1);

      const resetRes = await app.inject({
        method: "POST",
        url: `/api/admin/traffic/accounts/${srAcct.id}/reset-cycle`,
        headers: adminHeaders,
      });
      assert.equal(resetRes.statusCode, 200);
      assert.equal(v3BulkResetCount, 1);

      // 3. Share links: Tier 1 (/clients/links/:email) AND Tier 3 (offline VLESS REALITY synthesis when links/subLinks 404)
      const nativeLinkRes = await app.inject({
        method: "GET",
        url: `/api/admin/traffic/accounts/${srAcct.id}/bindings/${srLeg.id}/links`,
        headers: { cookie: adminSession.cookie },
      });
      assert.equal(nativeLinkRes.statusCode, 200);
      assert.match(
        (nativeLinkRes.json() as { links: string[] }).links[0] ?? "",
        /^vless:\/\/99999999-8888-4777-8666-555555555555@relay-v341\.demo\.invalid:443/,
      );

      disableNativeLinksEndpoint = true;
      const synthLinkRes = await app.inject({
        method: "GET",
        url: `/api/admin/traffic/accounts/${srAcct.id}/bindings/${srLeg.id}/links`,
        headers: { cookie: adminSession.cookie },
      });
      assert.equal(synthLinkRes.statusCode, 200);
      const synthUrl = (synthLinkRes.json() as { links: string[] }).links[0] ?? "";
      assert.match(synthUrl, /^vless:\/\/99999999-8888-4777-8666-555555555555@relay-v341\.demo\.invalid:443\?/);
      assert.match(synthUrl, /pbk=DemoRealityPubKey_1234567890abcdef/);
      assert.match(synthUrl, /sni=learn\.microsoft\.com/);
      assert.match(synthUrl, /sid=1a2b3c4d/);
      assert.match(synthUrl, /flow=xtls-rprx-vision/);

      // 3b. Unified aggregated subscription URL auto-serves Base64 for Shadowrocket/v2rayN AND Clash.Meta YAML for Clash/Mihomo/FlClash/Stash or ?format=clash!
      const subTokenRes = await app.inject({
        method: "POST",
        url: `/api/admin/traffic/accounts/${srAcct.id}/sub-token`,
        headers: adminHeaders,
        payload: { rotate: false },
      });
      assert.equal(subTokenRes.statusCode, 200);
      const { subPath: srSubPath } = subTokenRes.json() as { subPath: string };

      const srBase64Res = await app.inject({
        method: "GET",
        url: srSubPath,
        headers: { "user-agent": "Shadowrocket/2490 CFNetwork/1568.200.51 Darwin/24.1.0" },
      });
      assert.equal(srBase64Res.statusCode, 200);
      assert.match(String(srBase64Res.headers["content-type"]), /^text\/plain/);
      assert.match(
        Buffer.from(srBase64Res.body, "base64").toString("utf8"),
        /^vless:\/\/99999999-8888-4777-8666-555555555555@relay-v341\.demo\.invalid:443/,
      );

      for (const clashUa of [
        "clash-verge/v2.0.3",
        "FlClash/v0.8.68 Platform/android",
        "ClashMetaForAndroid/2.11.5.Meta",
        "Stash/2.6.4 Clash/1.18.0",
      ]) {
        const clashRes = await app.inject({
          method: "GET",
          url: srSubPath,
          headers: { "user-agent": clashUa },
        });
        assert.equal(clashRes.statusCode, 200);
        assert.match(String(clashRes.headers["content-type"]), /^text\/yaml/);
        assert.match(String(clashRes.headers["subscription-userinfo"]), /total=/);
        assert.match(String(clashRes.headers["content-disposition"]), /filename\*=UTF-8''/);
        assert.match(clashRes.body, /type: vless/);
        assert.match(clashRes.body, /server: "relay-v341\.demo\.invalid"/);
        assert.match(clashRes.body, /flow: "xtls-rprx-vision"/);
        assert.match(clashRes.body, /servername: "learn\.microsoft\.com"/);
        assert.match(clashRes.body, /client-fingerprint: "chrome"/);
        assert.match(clashRes.body, /public-key: "DemoRealityPubKey_1234567890abcdef"/);
        assert.match(clashRes.body, /short-id: "1a2b3c4d"/);
        assert.match(clashRes.body, /type: select/);
        assert.doesNotMatch(clashRes.body, /type: url-test/);
        assert.match(clashRes.body, /"MATCH,🚀 节点选择"/);
      }

      // Explicit ?format=clash overrides generic browser UA, and ?format=base64 overrides Clash UA
      const forcedClashRes = await app.inject({
        method: "GET",
        url: `${srSubPath}?format=clash`,
        headers: { "user-agent": "Mozilla/5.0" },
      });
      assert.equal(forcedClashRes.statusCode, 200);
      assert.match(String(forcedClashRes.headers["content-type"]), /^text\/yaml/);
      assert.match(forcedClashRes.body, /proxies:/);

      const forcedBase64Res = await app.inject({
        method: "GET",
        url: `${srSubPath}?format=base64`,
        headers: { "user-agent": "clash-verge/v2.0.3" },
      });
      assert.equal(forcedBase64Res.statusCode, 200);
      assert.match(String(forcedBase64Res.headers["content-type"]), /^text\/plain/);

      // Hot-disabled account in Clash format fails closed to REJECT (never leaks DIRECT!) while keeping Subscription-Userinfo!
      const disableSrRes = await app.inject({
        method: "POST",
        url: `/api/admin/traffic/accounts/${srAcct.id}/disable`,
        headers: adminHeaders,
      });
      assert.equal(disableSrRes.statusCode, 200);
      const disabledClashRes = await app.inject({
        method: "GET",
        url: `${srSubPath}?format=clash`,
      });
      assert.equal(disabledClashRes.statusCode, 200);
      assert.match(disabledClashRes.body, /proxies: \[\]/);
      assert.match(disabledClashRes.body, /- REJECT/);
      const enableSrRes = await app.inject({
        method: "POST",
        url: `/api/admin/traffic/accounts/${srAcct.id}/enable`,
        headers: adminHeaders,
      });
      assert.equal(enableSrRes.statusCode, 200);

      // 4. Simulate active livestream on Anchor -> queue exit switch for Shadowrocket leg -> verify active exit stays visible AND deferred apply preserves -wg!
      await app.inject({
        method: "POST",
        url: "/api/admin/traffic/poll-now",
        headers: adminHeaders,
      });
      nowMs += 15_000;
      v3Clients[0]!.up += 8_000_000; // > 300 kbps active uplink!
      await app.inject({
        method: "POST",
        url: "/api/admin/traffic/poll-now",
        headers: adminHeaders,
      });

      const deferSwitchRes = await app.inject({
        method: "PATCH",
        url: `/api/admin/traffic/accounts/${srAcct.id}/bindings/${srLeg.id}`,
        headers: adminHeaders,
        payload: { targetExitKey: "198.51.100.20" },
      });
      assert.equal(deferSwitchRes.statusCode, 200);
      const deferredLeg = (
        deferSwitchRes.json() as {
          account: {
            bindings: Array<{
              routeStatus: string;
              exitGroupKey: string | null;
              outboundTag: string | null;
              desiredExitGroupKey: string | null;
            }>;
          };
        }
      ).account.bindings[0]!;
      assert.equal(deferredLeg.routeStatus, "pending_idle_apply");
      assert.equal(deferredLeg.exitGroupKey, "198.51.100.10");
      assert.equal(deferredLeg.outboundTag, "198.51.100.10-wg");
      assert.equal(deferredLeg.desiredExitGroupKey, "198.51.100.20");

      // Also verify in-stream :443 anti-datacenter-leak lock: if catch-all blocked rule is missing while streaming, reject 409!
      const savedRules = structuredClone(
        (currentXray.routing as { rules: unknown[] }).rules,
      );
      (currentXray.routing as { rules: Array<Record<string, unknown>> }).rules = (
        savedRules as Array<Record<string, unknown>>
      ).filter((r) => Array.isArray(r.user) && r.user.length > 0);

      const unsafeCreateRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/accounts",
        headers: adminHeaders,
        payload: {
          accountKey: "unsafe-during-live",
          displayName: "防漏拦截测试 · 演示数据 · 非报价",
          monthlyQuotaBytes: 200 * GiB,
          cycleDays: 30,
          initialLeg: {
            mode: "create_remote",
            nodeId,
            inboundId: 1,
            clientEmail: "live-unsafe-01",
            role: "live",
            targetExitKey: "198.51.100.20",
          },
        },
      });
      assert.equal(unsafeCreateRes.statusCode, 409);
      assert.equal(
        (unsafeCreateRes.json() as { error: { code: string } }).error.code,
        "port_443_stream_active_missing_catchall",
      );
      (currentXray.routing as { rules: unknown[] }).rules = savedRules;

      // The queued switch preserves -wg after ten minutes of continuous quiet evidence.
      nowMs += 11 * 60_000;
      await app.inject({ method: "POST", url: "/api/admin/traffic/poll-now", headers: adminHeaders });
      for (let second = 0; second <= 600; second += 15) {
        nowMs += 15_000;
        await app.inject({ method: "POST", url: "/api/admin/traffic/poll-now", headers: adminHeaders });
      }

      const afterIdleOv = await app.inject({
        method: "GET",
        url: "/api/admin/traffic/overview",
        headers: { cookie: adminSession.cookie },
      });
      const updatedSr = (
        afterIdleOv.json() as {
          accounts: Array<{
            accountKey: string;
            bindings: Array<{
              routeStatus: string;
              exitGroupKey: string | null;
              outboundTag: string | null;
              excludeFromSub: boolean;
            }>;
          }>;
        }
      ).accounts.find((a) => a.accountKey === "sr-phone")!.bindings[0]!;
      assert.equal(updatedSr.routeStatus, "routed");
      assert.equal(updatedSr.exitGroupKey, "198.51.100.20");
      assert.equal(updatedSr.outboundTag, "198.51.100.20-wg");
      assert.equal(updatedSr.excludeFromSub, false);

      // 5. Delete account with deleteRemoteClients=true via v3.4.1 /panel/api/clients/del/:email
      const delRes = await app.inject({
        method: "DELETE",
        url: `/api/admin/traffic/accounts/${srAcct.id}`,
        headers: adminHeaders,
        payload: { deleteRemoteClients: true },
      });
      assert.equal(delRes.statusCode, 200);
      assert.equal(v3DelCount, 1);
    });
  } finally {
    await new Promise<void>((resolve) => v3Server.close(() => resolve()));
  }
});

test("subscription hardening: read-only GET, 30s TTL + Last-Known-Good outage shield, 503 cold-outage guard, dead-host calibration, renewal DIRECT rules, and production publicWebOrigin guard", async () => {
  // 1. Unit verification of calibrateDeadShareLinkHosts across VLESS, VMess, and SS
  const rawVmessDead = `vmess://${Buffer.from(
    JSON.stringify({
      v: "2",
      ps: "KeepNativeRemark-01",
      add: "0.0.0.0",
      port: "443",
      id: "11111111-2222-4333-8444-555555555555",
      aid: "0",
      net: "ws",
      tls: "tls",
    }),
    "utf8",
  ).toString("base64")}`;
  const rawVmessPublic = `vmess://${Buffer.from(
    JSON.stringify({
      v: "2",
      ps: "ExternalCdnKeep",
      add: "cdn-entry.example.test",
      port: "8443",
      id: "11111111-2222-4333-8444-555555555555",
    }),
    "utf8",
  ).toString("base64")}`;

  const calibrated = calibrateDeadShareLinkHosts(
    [
      "vless://11111111-2222-4333-8444-555555555555@0.0.0.0:443?type=tcp&security=reality&pbk=DemoKey123#NativeInbound-app-01",
      "vless://11111111-2222-4333-8444-555555555555@127.0.0.1:443?type=tcp&security=reality&pbk=DemoKey123#LoopbackListen",
      "vless://11111111-2222-4333-8444-555555555555@[::]:443?type=tcp&security=reality&pbk=DemoKey123#Ipv6Wildcard",
      "vless://11111111-2222-4333-8444-555555555555@custom-bgp.example.test:8443?type=tcp&security=reality&pbk=DemoKey123#KeepExternalProxy",
      rawVmessDead,
      rawVmessPublic,
    ],
    "relay-pub.example.test",
  );
  assert.match(calibrated[0]!, /@relay-pub\.example\.test:443\?.*#NativeInbound-app-01$/);
  assert.match(calibrated[1]!, /@relay-pub\.example\.test:443\?.*#LoopbackListen$/);
  assert.match(calibrated[2]!, /@relay-pub\.example\.test:443\?.*#Ipv6Wildcard$/);
  assert.match(calibrated[3]!, /@custom-bgp\.example\.test:8443\?.*#KeepExternalProxy$/);
  const decodedVmessDead = JSON.parse(
    Buffer.from(calibrated[4]!.slice("vmess://".length), "base64").toString("utf8"),
  ) as { add: string; ps: string };
  assert.equal(decodedVmessDead.add, "relay-pub.example.test");
  assert.equal(decodedVmessDead.ps, "KeepNativeRemark-01");
  const decodedVmessPub = JSON.parse(
    Buffer.from(calibrated[5]!.slice("vmess://".length), "base64").toString("utf8"),
  ) as { add: string };
  assert.equal(decodedVmessPub.add, "cdn-entry.example.test");

  // 2. End-to-end server verification
  let panelSimulateOutage = false;
  let subFetchCount = 0;
  let updateClientCallCount = 0;
  let nowMs = Date.parse("2026-12-10T12:00:00.000Z");

  let legacyEnabled = true;
  let coldEnabled = true;
  const panelServer = createServer(async (req: IncomingMessage, res: ServerResponse) => {
    if (panelSimulateOutage) {
      res.writeHead(502, { "content-type": "application/json" });
      res.end(JSON.stringify({ success: false, msg: "panel maintenance blip" }));
      return;
    }
    const urlPath = (req.url ?? "").split("?")[0] ?? "";
    if (urlPath === "/secret/panel/api/inbounds/list") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          success: true,
          obj: [
            {
              id: 1,
              port: 443,
              protocol: "vless",
              remark: "US-West-Relay",
              enable: true,
              settings: JSON.stringify({
                clients: [
                  {
                    id: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                    email: "app-legacy-nosub",
                    subId: "", // Intentionally empty subId to prove GET /api/sub never mutates 3x-ui!
                    flow: "xtls-rprx-vision",
                    enable: legacyEnabled,
                    comment: "内部供应商备注绝不可外泄",
                  },
                  {
                    id: "ffffffff-1111-4222-8333-444444444444",
                    email: "app-cold-01",
                    subId: "",
                    flow: "xtls-rprx-vision",
                    enable: coldEnabled,
                    comment: "",
                  },
                ],
              }),
              streamSettings: JSON.stringify({
                network: "tcp",
                security: "reality",
                realitySettings: {
                  serverNames: ["learn.microsoft.com"],
                  shortIds: ["1a2b"],
                  settings: {
                    publicKey: "DemoRealityPubKey_1234567890abcdef",
                    fingerprint: "chrome",
                  },
                },
              }),
              clientStats: [],
            },
          ],
        }),
      );
      return;
    }
    if (urlPath.startsWith("/secret/panel/api/clients/links/")) {
      subFetchCount += 1;
      const email = decodeURIComponent(urlPath.slice("/secret/panel/api/clients/links/".length));
      // Simulate 3x-ui returning dead 0.0.0.0 listen host so calibration converts it to relayDomain!
      const uuid =
        email === "app-legacy-nosub"
          ? "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
          : "ffffffff-1111-4222-8333-444444444444";
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          success: true,
          obj: [
            `vless://${uuid}@0.0.0.0:443?type=tcp&security=reality&pbk=DemoRealityPubKey_1234567890abcdef&fp=chrome&sni=learn.microsoft.com&sid=1a2b&flow=xtls-rprx-vision#US-West-Relay-${email}`,
          ],
        }),
      );
      return;
    }
    if (
      urlPath.includes("/clients/update/") ||
      urlPath.includes("/inbounds/updateClient/")
    ) {
      updateClientCallCount += 1;
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ success: true }));
      return;
    }
    if (
      urlPath === "/secret/panel/api/clients/bulkDisable" ||
      urlPath === "/secret/panel/api/clients/bulkEnable"
    ) {
      const chunks: Buffer[] = [];
      for await (const chunk of req) chunks.push(Buffer.from(chunk));
      const payload = JSON.parse(Buffer.concat(chunks).toString()) as { emails: string[] };
      const enabled = urlPath.endsWith("/bulkEnable");
      if (payload.emails.includes("app-legacy-nosub")) legacyEnabled = enabled;
      if (payload.emails.includes("app-cold-01")) coldEnabled = enabled;
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ success: true }));
      return;
    }
    res.writeHead(404, { "content-type": "application/json" });
    res.end(JSON.stringify({ success: false }));
  });

  await new Promise<void>((resolve) => panelServer.listen(0, "127.0.0.1", () => resolve()));
  const panelPort = (panelServer.address() as AddressInfo).port;

  try {
    await withAuthenticationDatabase(async (database) => {
      const adminId = insertAuthenticationUser(database, {
        email: "admin-sub-harden@example.test",
        passwordHash: "hash",
        status: "active",
        role: "admin",
      });
      const adminSession = insertWebSession(database, adminId);
      database
        .prepare(
          "UPDATE sessions SET created_at = ?, last_seen_at = ?, expires_at = '2027-12-31T00:00:00.000Z'",
        )
        .run(new Date(nowMs).toISOString(), new Date(nowMs).toISOString());
      const adminHeaders = {
        cookie: adminSession.cookie,
        "x-csrf-token": adminSession.csrfToken,
      };

      const app = buildApp({
        trafficAdmin: {
          database,
          tokenHmacKeyring: TOKEN_KEYRING,
          encKeyring: DELIVERY_KEYRING,
          csrfSigningKey: CSRF_KEY,
          xuiClient: new HttpXuiClient({ allowLocalLoopback: true }),
          publicWebOrigin: "https://www.portal-demo.example",
          allowLocalLoopback: true,
          now: () => new Date(nowMs),
        },
      });

      const addNodeRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/nodes",
        headers: adminHeaders,
        payload: {
          code: "harden-n1",
          label: "加固测试节点 · 演示数据 · 非报价",
          relayDomain: "relay-edge.portal-demo.example",
          baseUrl: `http://127.0.0.1:${panelPort}/secret`,
          apiToken: "tok-harden-123456",
          billingMultiplier: 2,
        },
      });
      assert.equal(addNodeRes.statusCode, 201);
      const nodeId = (addNodeRes.json() as { node: { id: number } }).node.id;

      // Bind legacy client with empty subId=""
      const createAcctRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/accounts",
        headers: adminHeaders,
        payload: {
          accountKey: "legacy-nosub-acct",
          displayName: "无SubId老客户 · 演示数据 · 非报价",
          monthlyQuotaBytes: 300 * GiB,
          cycleDays: 30,
          initialLeg: {
            mode: "bind_existing",
            nodeId,
            inboundId: 1,
            clientUuid: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
            clientEmail: "app-legacy-nosub",
            role: "app",
          },
        },
      });
      assert.equal(createAcctRes.statusCode, 201);
      const acctId = (createAcctRes.json() as { account: { id: number } }).account.id;

      const subTokRes = await app.inject({
        method: "POST",
        url: `/api/admin/traffic/accounts/${acctId}/sub-token`,
        headers: adminHeaders,
        payload: { rotate: false },
      });
      assert.equal(subTokRes.statusCode, 200);
      const subPath = (subTokRes.json() as { subPath: string }).subPath;

      // A. First Clash fetch (with spoofed Host: tiktok.com header to verify zero Host-header injection!)
      const firstSub = await app.inject({
        method: "GET",
        url: `${subPath}?format=clash`,
        headers: {
          host: "tiktok.com",
          "user-agent": "clash-verge/v2.2.0",
        },
      });
      assert.equal(firstSub.statusCode, 200);
      assert.equal(updateClientCallCount, 0, "Public GET /api/sub must NEVER write to 3x-ui");
      assert.equal(subFetchCount, 1);
      // Dead 0.0.0.0 calibrated to relay-edge.portal-demo.example, internal comment NEVER leaked!
      assert.match(firstSub.body, /server: "relay-edge\.portal-demo\.example"/);
      assert.doesNotMatch(firstSub.body, /server: "0\.0\.0\.0"/);
      assert.doesNotMatch(firstSub.body, /内部供应商备注/);
      // Quoted fake-ip-filter + safe DNS + renewal DIRECT whitelist + zero spoofed tiktok.com DIRECT!
      assert.match(firstSub.body, /- "\*\.lan"/);
      assert.match(firstSub.body, /- "\+\.msftconnecttest\.com"/);
      assert.match(firstSub.body, /proxy-server-nameserver:/);
      assert.match(firstSub.body, /direct-nameserver:/);
      assert.match(firstSub.body, /"DOMAIN,portal-demo\.example,DIRECT"/);
      assert.match(firstSub.body, /"DOMAIN,www\.portal-demo\.example,DIRECT"/);
      assert.match(firstSub.body, /DOMAIN-SUFFIX,alipayobjects\.com,DIRECT/);
      assert.match(firstSub.body, /DOMAIN-SUFFIX,tenpay\.com,DIRECT/);
      assert.match(firstSub.body, /DOMAIN-SUFFIX,alidns\.com,DIRECT/);
      assert.match(firstSub.body, /DOMAIN-SUFFIX,doh\.pub,DIRECT/);
      assert.doesNotMatch(firstSub.body, /tiktok\.com/);

      // B. Rapid second fetch within 30s hits fresh TTL cache (0 extra 3x-ui calls!)
      nowMs += 10_000;
      const cachedSub = await app.inject({
        method: "GET",
        url: subPath,
        headers: { "user-agent": "Shadowrocket/2090" },
      });
      assert.equal(cachedSub.statusCode, 200);
      assert.equal(subFetchCount, 1, "30s TTL must shield 3x-ui from rapid subscription refreshes");
      const decodedB64 = Buffer.from(cachedSub.body, "base64").toString("utf8");
      assert.match(decodedB64, /@relay-edge\.portal-demo\.example:443/);

      // C. After 30s TTL expires, simulate 3x-ui panel management port outage -> Last-Known-Good preserves nodes!
      nowMs += 45_000;
      panelSimulateOutage = true;
      const outageProtectedSub = await app.inject({
        method: "GET",
        url: `${subPath}?format=clash`,
      });
      assert.equal(outageProtectedSub.statusCode, 200);
      assert.match(
        outageProtectedSub.body,
        /server: "relay-edge\.portal-demo\.example"/,
        "Last-Known-Good fallback must protect active customer from 3x-ui panel blip wiping nodes",
      );

      // D. Restore panel -> hot-disable account -> 0-second immediate REJECT despite warm link cache, while keeping portal DIRECT!
      panelSimulateOutage = false;
      const disableRes = await app.inject({
        method: "POST",
        url: `/api/admin/traffic/accounts/${acctId}/disable`,
        headers: adminHeaders,
      });
      assert.equal(disableRes.statusCode, 200);
      const instantDisabledSub = await app.inject({
        method: "GET",
        url: `${subPath}?format=clash`,
      });
      assert.equal(instantDisabledSub.statusCode, 200);
      assert.match(instantDisabledSub.body, /proxies: \[\]/);
      assert.match(instantDisabledSub.body, /- REJECT/);
      // Portal & payment gateways stay DIRECT so suspended user can renew and click Update Subscription without self-lock!
      assert.match(instantDisabledSub.body, /"DOMAIN,portal-demo\.example,DIRECT"/);
      assert.match(instantDisabledSub.body, /"DOMAIN,www\.portal-demo\.example,DIRECT"/);

      // E. Brand-new cold-cache account during 3x-ui panel outage returns 503 (never 200 empty wipe!)
      const coldAcctRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/accounts",
        headers: adminHeaders,
        payload: {
          accountKey: "cold-cache-acct",
          displayName: "冷缓存断连测试 · 演示数据 · 非报价",
          monthlyQuotaBytes: 200 * GiB,
          cycleDays: 30,
          initialLeg: {
            mode: "bind_existing",
            nodeId,
            inboundId: 1,
            clientUuid: "ffffffff-1111-4222-8333-444444444444",
            clientEmail: "app-cold-01",
            role: "app",
          },
        },
      });
      assert.equal(coldAcctRes.statusCode, 201);
      const coldAcctId = (coldAcctRes.json() as { account: { id: number } }).account.id;
      const coldTokRes = await app.inject({
        method: "POST",
        url: `/api/admin/traffic/accounts/${coldAcctId}/sub-token`,
        headers: adminHeaders,
        payload: { rotate: false },
      });
      const coldSubPath = (coldTokRes.json() as { subPath: string }).subPath;

      panelSimulateOutage = true;
      const coldOutageSub = await app.inject({
        method: "GET",
        url: `${coldSubPath}?format=clash`,
      });
      assert.equal(
        coldOutageSub.statusCode,
        503,
        "Active account with 0 cached links during panel outage must return 503 so clients keep old profile",
      );

      // F. Production Buyer Delivery (allowLocalLoopback: false) without valid https:// PUBLIC_WEB_ORIGIN fails closed 409!
      const buyerId = insertAuthenticationUser(database, {
        email: "buyer-prod-origin@example.test",
        passwordHash: "hash",
        status: "active",
        role: "user",
      });
      const nowIso = new Date(nowMs).toISOString();
      const grantId = Number(
        database
          .prepare(
            `INSERT INTO admin_grants (
               user_id, granted_by_admin_id, label, starts_at, ends_at, status, reason,
               created_at, updated_at, delivery_status, type_id, region_id, isp_id, spec_id, duration_id, months, value_fen
             ) VALUES (?, ?, '演示赠送测试 · 非报价', ?, NULL, 'active', 'synthetic origin guard test',
                       ?, ?, 'pending_open', 'dedicated', 'us', 'triple-cn2', 'live-1t', 'month-1', 1, 0)`,
          )
          .run(buyerId, adminId, nowIso, nowIso, nowIso).lastInsertRowid,
      );

      const prodAppMissingOrigin = buildApp({
        trafficAdmin: {
          database,
          tokenHmacKeyring: TOKEN_KEYRING,
          encKeyring: DELIVERY_KEYRING,
          csrfSigningKey: CSRF_KEY,
          xuiClient: new HttpXuiClient({ allowLocalLoopback: false }),
          monitorTargetCatalog: {
            list: async () => [
              {
                key: "vps-prod-01",
                label: "美西节点 · 演示数据 · 非报价",
                state: "active" as const,
              },
            ],
          },
          // Intentionally missing publicWebOrigin in production mode (allowLocalLoopback: false)
          allowLocalLoopback: false,
          now: () => new Date(nowMs),
        },
      });

      const linkGrantRes = await prodAppMissingOrigin.inject({
        method: "PATCH",
        url: `/api/admin/traffic/accounts/${coldAcctId}`,
        headers: adminHeaders,
        payload: { grantId },
      });
      assert.equal(linkGrantRes.statusCode, 200);

      const blockedDeliverRes = await prodAppMissingOrigin.inject({
        method: "POST",
        url: `/api/admin/traffic/accounts/${coldAcctId}/deliver`,
        headers: adminHeaders,
        payload: {
          enabled: true,
          monitorTargetKey: "vps-prod-01",
        },
      });
      assert.equal(blockedDeliverRes.statusCode, 409);
      assert.equal(
        (blockedDeliverRes.json() as { error: { code: string } }).error.code,
        "public_web_origin_not_configured",
      );

      // G. Single-leg link fetch returns 502 remote_sync_failed during outage, and disabled_manual pending_remote_quota_sync self-heals on recovery!
      const coldBindings = (
        coldAcctRes.json() as { account: { bindings: Array<{ id: number }> } }
      ).account.bindings;
      const outageLinksRes = await app.inject({
        method: "GET",
        url: `/api/admin/traffic/accounts/${coldAcctId}/bindings/${coldBindings[0]!.id}/links`,
        headers: { cookie: adminSession.cookie },
      });
      assert.equal(outageLinksRes.statusCode, 502);
      assert.equal(
        (outageLinksRes.json() as { error: { code: string } }).error.code,
        "remote_sync_failed",
      );

      // Simulate disabled_manual account whose second node was offline during disable (pending_remote_quota_sync = 1)
      database
        .prepare(
          "UPDATE traffic_accounts SET status = 'disabled_manual', pending_remote_quota_sync = 1 WHERE id = ?",
        )
        .run(coldAcctId);
      panelSimulateOutage = false;
      nowMs += 60_000;
      const selfHealPoll = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/poll-now",
        headers: adminHeaders,
      });
      assert.equal(selfHealPoll.statusCode, 200);
      const healedRow = (
        database
          .prepare(
            "SELECT pending_remote_quota_sync FROM traffic_accounts WHERE id = ?",
          )
          .all(coldAcctId) as Array<{ pending_remote_quota_sync: number }>
      )[0]!;
      const healedLeg = (
        database
          .prepare(
            "SELECT remote_enabled FROM traffic_account_bindings WHERE id = ?",
          )
          .all(coldBindings[0]!.id) as Array<{ remote_enabled: number }>
      )[0]!;
      assert.equal(healedRow.pending_remote_quota_sync, 0);
      assert.equal(healedLeg.remote_enabled, 0);
    });
  } finally {
    await new Promise<void>((resolve) => panelServer.close(() => resolve()));
  }
});

test("3x-ui v3.4.1 json.RawMessage native object settings & streamSettings parse cleanly in listInbounds and offline share-link synthesis", async () => {
  const rawPanel = createServer((req, res) => {
    const u = req.url ?? "";
    if (u.endsWith("/panel/api/inbounds/list")) {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          success: true,
          obj: [
            {
              id: 11,
              port: 443,
              protocol: "vless",
              remark: "美国直播专网-演示数据-非报价",
              enable: true,
              // Native JSON objects (not JSON-encoded strings!) as emitted by 3x-ui v3.4.1 json.RawMessage
              settings: {
                clients: [
                  {
                    id: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                    email: "live-rawmsg-01",
                    flow: "xtls-rprx-vision",
                    subId: "subrawmsg01",
                    enable: true,
                    totalGB: 0,
                    expiryTime: 0,
                    comment: "演示数据 · 非报价",
                  },
                ],
                decryption: "none",
              },
              streamSettings: {
                network: "tcp",
                security: "reality",
                realitySettings: {
                  serverNames: ["www.example.com"],
                  shortIds: ["1a2b3c4d"],
                  settings: {
                    publicKey: "DemoPubKeyRawMsg_1234567890",
                    fingerprint: "chrome",
                  },
                },
              },
              clientStats: [
                {
                  id: 1,
                  inboundId: 11,
                  enable: true,
                  email: "live-rawmsg-01",
                  up: 10 * GiB,
                  down: 5 * GiB,
                  total: 1000 * GiB,
                  expiryTime: 1800000000000,
                  reset: 0,
                },
              ],
            },
          ],
        }),
      );
      return;
    }
    res.writeHead(404, { "content-type": "application/json" });
    res.end(JSON.stringify({ success: false }));
  });
  await new Promise<void>((resolve) => rawPanel.listen(0, "127.0.0.1", () => resolve()));
  const port = (rawPanel.address() as AddressInfo).port;
  try {
    const client = new HttpXuiClient({ allowLocalLoopback: true });
    const auth = { baseUrl: `http://127.0.0.1:${port}`, apiToken: "demo-tok" };
    const inbounds = await client.listInbounds(auth);
    assert.equal(inbounds.length, 1);
    assert.equal(inbounds[0]!.defaultFlow, "xtls-rprx-vision");
    assert.equal(inbounds[0]!.clients.length, 1);
    assert.equal(inbounds[0]!.clients[0]!.clientEmail, "live-rawmsg-01");
    assert.equal(inbounds[0]!.clients[0]!.totalBytes, 1000 * GiB);
    assert.equal(inbounds[0]!.clients[0]!.expiryTimeMs, 1800000000000);

    const links = await client.fetchClientSubLinks(auth, {
      clientEmail: "live-rawmsg-01",
      subId: "subrawmsg01",
      fallbackHost: "relay-rawmsg.demo.invalid",
    });
    assert.equal(links.length, 1);
    assert.match(
      links[0]!,
      /^vless:\/\/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee@relay-rawmsg\.demo\.invalid:443\?/,
    );
  } finally {
    await new Promise<void>((resolve) => rawPanel.close(() => resolve()));
  }
});

test("3x-ui ClientRecord numeric id + billing.factor=2 panel syncs exact 2X single-leg cap/expiry in observe_only, refreshes legacy MM-DD display title, supports extend+resetCycle, and blocks observe_only auto remote reset", async () => {
  let remoteUp = 10 * GiB;
  let remoteDown = 20 * GiB;
  let remoteTotalGB = 200 * GiB;
  let remoteExpiryMs = Date.parse("2026-12-12T16:00:00.000Z"); // 2026-12-13 00:00 Asia/Shanghai
  let remoteLimitIp = 3;
  let remoteResetCount = 0;
  const seenUpdates: Array<Record<string, unknown>> = [];

  const strictPanel = createServer(async (req, res) => {
    const readBody = async (): Promise<string> => {
      const chunks: Buffer[] = [];
      for await (const ch of req) chunks.push(Buffer.from(ch as Uint8Array));
      return Buffer.concat(chunks).toString("utf8");
    };
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    const p = url.pathname;
    const send = (code: number, obj: unknown) => {
      res.writeHead(code, { "content-type": "application/json" });
      res.end(JSON.stringify(obj));
    };

    if (req.method === "GET" && p === "/panel/api/inbounds/list") {
      send(200, {
        success: true,
        obj: [
          {
            id: 11,
            port: 10006,
            protocol: "vless",
            remark: "演示单线 · 非报价",
            enable: true,
            settings: JSON.stringify({
              clients: [
                {
                  id: "11111111-2222-4333-8444-555555555555",
                  email: "12-13到期",
                  flow: "xtls-rprx-vision",
                  subId: "demosub10006",
                  comment: "演示月付 · 非报价",
                  limitIp: remoteLimitIp,
                  totalGB: remoteTotalGB,
                  expiryTime: remoteExpiryMs,
                  enable: true,
                  reset: 0,
                },
              ],
            }),
            streamSettings: JSON.stringify({ network: "tcp", security: "none" }),
            clientStats: [
              {
                id: 11,
                inboundId: 11,
                enable: true,
                email: "12-13到期",
                up: remoteUp,
                down: remoteDown,
                total: remoteTotalGB,
                expiryTime: remoteExpiryMs,
                reset: 0,
              },
            ],
          },
        ],
      });
      return;
    }

    if (req.method === "GET" && p.startsWith("/panel/api/clients/get/")) {
      send(200, {
        success: true,
        obj: {
          billing: {
            factor: 2,
            up: remoteUp * 2,
            down: remoteDown * 2,
            used: (remoteUp + remoteDown) * 2,
            remaining: Math.max(0, remoteTotalGB - (remoteUp + remoteDown) * 2),
          },
          client: {
            id: 11, // Numeric SQLite row ID in ClientRecord (would fail Go model.Client string unmarshal if echoed as number!)
            email: "12-13到期",
            subId: "demosub10006",
            uuid: "11111111-2222-4333-8444-555555555555",
            password: "",
            auth: "",
            flow: "xtls-rprx-vision",
            security: "auto",
            limitIp: remoteLimitIp,
            totalGB: remoteTotalGB,
            expiryTime: remoteExpiryMs,
            enable: true,
            tgId: 0,
            group: "",
            comment: "演示月付 · 非报价",
            reset: 0,
            createdAt: 1780000000000,
            updatedAt: 1790000000000,
            reverse: null,
          },
          inboundIds: [11],
          usedTraffic: remoteUp + remoteDown,
        },
      });
      return;
    }

    if (req.method === "POST" && p.startsWith("/panel/api/clients/update/")) {
      const body = JSON.parse(await readBody()) as Record<string, unknown>;
      // Mimic Go's strict `ShouldBindJSON(&model.Client)` + `UpdateByEmailJSON`
      if (typeof body.id === "number") {
        send(200, {
          success: false,
          msg: "Something went wrong (json: cannot unmarshal number into Go struct field Client.id of type string)",
        });
        return;
      }
      if (typeof body.email !== "string" || body.email.trim() === "") {
        send(200, {
          success: false,
          msg: "Something went wrong (client email is required\n)",
        });
        return;
      }
      seenUpdates.push(body);
      if (typeof body.totalGB === "number") remoteTotalGB = body.totalGB;
      if (typeof body.expiryTime === "number") remoteExpiryMs = body.expiryTime;
      if (typeof body.limitIp === "number") remoteLimitIp = body.limitIp;
      send(200, { success: true });
      return;
    }

    if (
      req.method === "POST" &&
      (p.startsWith("/panel/api/clients/resetTraffic/") ||
        p === "/panel/api/clients/bulkResetTraffic")
    ) {
      remoteResetCount += 1;
      remoteUp = 0;
      remoteDown = 0;
      send(200, { success: true });
      return;
    }

    send(404, { success: false });
  });

  await new Promise<void>((resolve) => strictPanel.listen(0, "127.0.0.1", () => resolve()));
  const port = (strictPanel.address() as AddressInfo).port;
  let nowMs = Date.parse("2026-12-11T00:00:00.000Z");

  try {
    await withAuthenticationDatabase(async (database) => {
      const adminId = insertAuthenticationUser(database, {
        email: "admin-bf2@demo.local",
        passwordHash: "synthetic",
        role: "admin",
        status: "active",
      });
      const adminSession = insertWebSession(database, adminId);
      database
        .prepare(
          "UPDATE sessions SET created_at = ?, last_seen_at = ?, expires_at = '2027-12-31T00:00:00.000Z'",
        )
        .run(new Date(nowMs).toISOString(), new Date(nowMs).toISOString());

      const xuiClient = new HttpXuiClient({ allowLocalLoopback: true });
      const app = buildApp({
        trafficAdmin: {
          database,
          tokenHmacKeyring: TOKEN_KEYRING,
          encKeyring: DELIVERY_KEYRING,
          csrfSigningKey: CSRF_KEY,
          xuiClient,
          publicWebOrigin: "https://console.demo.invalid",
          allowLocalLoopback: true,
          now: () => new Date(nowMs),
        },
      });
      const headers = {
        cookie: adminSession.cookie,
        "x-csrf-token": adminSession.csrfToken,
      };

      const nodeRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/nodes",
        headers,
        payload: {
          code: "relay-bf",
          label: "演示 2X 面板 · 非报价",
          baseUrl: `http://127.0.0.1:${port}`,
          apiToken: "tok_bf2_demo",
          billingMultiplier: 2,
        },
      });
      assert.equal(nodeRes.statusCode, 201);
      const nodeId = (nodeRes.json() as { node: { id: number } }).node.id;

      // 1. Scan recognizes panel billing.factor=2 (200 GiB stays 200 GiB, not 400 GiB) and reset=0 -> suggestedCycleDays=0
      const scanRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/scan-import",
        headers,
      });
      assert.equal(scanRes.statusCode, 200);
      const cand = (
        scanRes.json() as {
          candidates: Array<{
            suggestedQuota2xBytes: number;
            suggestedCycleDays: number;
          }>;
        }
      ).candidates[0]!;
      assert.equal(cand.suggestedQuota2xBytes, 200 * GiB);
      assert.equal(cand.suggestedCycleDays, 0);

      // 2. Import single-leg ordinary account (isLiveProtected=false, matching scan suggestion for primary role) with legacy `· 12-13到期` title
      const importRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/import",
        headers,
        payload: {
          groups: [
            {
              accountKey: "relay-bf-10006-12-13exp",
              displayName: "relay-bf:10006 · 12-13到期",
              monthlyQuotaBytes: 200 * GiB,
              cycleDays: 0,
              standaloneEndsAt: "2026-12-12T16:00:00.000Z",
              isLiveProtected: false,
              importCurrentUsage: true,
              bindings: [{ nodeId, clientEmail: "12-13到期", role: "primary" }],
            },
          ],
        },
      });
      assert.equal(importRes.statusCode, 201);
      const acctId = (
        importRes.json() as { accounts: Array<{ id: number }> }
      ).accounts[0]!.id;

      // 3. Extend +30d WITHOUT resetCycle: syncs new expiry to 3x-ui, keeps totalGB=200 GiB & limitIp=3, omits flow, updates title to 01-12到期
      const extRes = await app.inject({
        method: "POST",
        url: `/api/admin/traffic/accounts/${acctId}/extend-expiry`,
        headers,
        payload: { addDays: 30 },
      });
      assert.equal(extRes.statusCode, 200);
      const extAcct = (
        extRes.json() as {
          account: {
            displayName: string;
            pendingRemoteQuotaSync: boolean;
            cycleUsed2xBytes: number;
          };
        }
      ).account;
      assert.equal(extAcct.displayName, "relay-bf:10006 · 01-12到期");
      assert.equal(extAcct.pendingRemoteQuotaSync, false);
      assert.equal(extAcct.cycleUsed2xBytes, 60 * GiB);
      assert.equal(seenUpdates.length, 1);
      assert.equal(seenUpdates[0]!.id, "11111111-2222-4333-8444-555555555555");
      assert.equal("flow" in seenUpdates[0]!, false);
      assert.equal(remoteLimitIp, 3);
      assert.equal(remoteTotalGB, 200 * GiB);
      assert.equal(remoteExpiryMs, Date.parse("2027-01-11T16:00:00.000Z"));
      assert.equal(remoteResetCount, 0);

      // 4. With cycleDays=0 (matching 3x-ui reset=0), 31-day poller tick MUST NOT wipe local or remote 3x-ui traffic
      nowMs += 31 * 24 * 60 * 60 * 1_000;
      database
        .prepare("UPDATE sessions SET last_seen_at = ?")
        .run(new Date(nowMs).toISOString());
      const pollRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/poll-now",
        headers,
      });
      assert.equal(pollRes.statusCode, 200);
      assert.equal(remoteResetCount, 0);
      assert.equal(remoteUp, 10 * GiB);

      // 5. Explicit admin extend-expiry WITH resetCycle=true zeroes both local and remote 3x-ui traffic
      const extResetRes = await app.inject({
        method: "POST",
        url: `/api/admin/traffic/accounts/${acctId}/extend-expiry`,
        headers,
        payload: { addDays: 30, resetCycle: true },
      });
      assert.equal(extResetRes.statusCode, 200);
      const resetAcct = (
        extResetRes.json() as {
          account: {
            displayName: string;
            cycleUsed2xBytes: number;
            pendingRemoteQuotaSync: boolean;
          };
        }
      ).account;
      assert.equal(resetAcct.cycleUsed2xBytes, 0);
      assert.equal(resetAcct.pendingRemoteQuotaSync, false);
      assert.equal(remoteResetCount, 1);
      assert.equal(remoteUp, 0);
      assert.equal(remoteTotalGB, 200 * GiB);
    });
  } finally {
    await new Promise<void>((resolve) => strictPanel.close(() => resolve()));
  }
});

test("legacy x-ui v2.x session-cookie auth & multi-port Socks residential exit discrimination", async () => {
  let activeSessionToken = "sess-v2-0001";
  let loginCount = 0;

  const legacyPanel = createServer((req: IncomingMessage, res: ServerResponse) => {
    const url = req.url ?? "";
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const rawBody = Buffer.concat(chunks).toString("utf8");
      if (req.method === "POST" && url === "/legacy-base/login") {
        loginCount += 1;
        const params = new URLSearchParams(rawBody);
        if (
          params.get("username") === "demo_admin" &&
          params.get("password") === "demo_pass_v2"
        ) {
          res.writeHead(200, {
            "Content-Type": "application/json",
            "Set-Cookie": `3x-ui=${activeSessionToken}; Path=/; HttpOnly`,
          });
          res.end(JSON.stringify({ success: true, msg: "ok" }));
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ success: false, msg: "invalid credentials" }));
        return;
      }

      const cookieHdr = String(req.headers.cookie ?? "");
      if (!cookieHdr.includes(`3x-ui=${activeSessionToken}`)) {
        res.writeHead(302, { Location: "/legacy-base/login" });
        res.end();
        return;
      }

      if (req.method === "GET" && url === "/legacy-base/panel/api/inbounds/list") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            success: true,
            obj: [
              {
                id: 7,
                port: 10007,
                protocol: "vless",
                remark: "演示新加坡A · 非报价",
                enable: true,
                settings: JSON.stringify({
                  clients: [
                    {
                      id: "22222222-2222-4222-8222-222222222221",
                      email: "demo-sg-a",
                      subId: "demosga01",
                      enable: true,
                      totalGB: 200 * GiB,
                      expiryTime: 0,
                    },
                  ],
                }),
                clientStats: [
                  {
                    email: "demo-sg-a",
                    enable: true,
                    up: 1 * GiB,
                    down: 2 * GiB,
                    total: 200 * GiB,
                    expiryTime: 0,
                    reset: 0,
                  },
                ],
              },
              {
                id: 11,
                port: 10011,
                protocol: "vless",
                remark: "演示新加坡B · 非报价",
                enable: true,
                settings: JSON.stringify({
                  clients: [
                    {
                      id: "22222222-2222-4222-8222-222222222222",
                      email: "demo-sg-b",
                      subId: "demosgb02",
                      enable: true,
                      totalGB: 0,
                      expiryTime: 0,
                    },
                  ],
                }),
                clientStats: [
                  {
                    email: "demo-sg-b",
                    enable: true,
                    up: 3 * GiB,
                    down: 4 * GiB,
                    total: 0,
                    expiryTime: 0,
                    reset: 0,
                  },
                ],
              },
            ],
          }),
        );
        return;
      }

      if (req.method === "POST" && url === "/legacy-base/panel/xray/") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            success: true,
            obj: JSON.stringify({
              xraySetting: {
                outbounds: [
                  { tag: "direct", protocol: "freedom" },
                  {
                    tag: "residential-7",
                    protocol: "socks",
                    settings: { servers: [{ address: "203.0.113.10", port: 6001 }] },
                  },
                  {
                    tag: "residential-11",
                    protocol: "socks",
                    settings: { servers: [{ address: "203.0.113.10", port: 6002 }] },
                  },
                  {
                    tag: "residential-8",
                    protocol: "socks",
                    settings: { servers: [{ address: "198.51.100.55", port: 6001 }] },
                  },
                  { tag: "blocked", protocol: "blackhole" },
                ],
                routing: {
                  rules: [
                    {
                      type: "field",
                      inboundTag: ["inbound-10007"],
                      outboundTag: "residential-7",
                    },
                    {
                      type: "field",
                      inboundTag: ["inbound-10011"],
                      outboundTag: "residential-11",
                    },
                    {
                      type: "field",
                      inboundTag: ["inbound-10008"],
                      outboundTag: "residential-8",
                    },
                  ],
                },
              },
            }),
          }),
        );
        return;
      }

      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ success: false, msg: "not found" }));
    });
  });

  await new Promise<void>((resolve) =>
    legacyPanel.listen(0, "127.0.0.1", () => resolve()),
  );
  const panelPort = (legacyPanel.address() as AddressInfo).port;
  const baseUrl = `http://127.0.0.1:${panelPort}/legacy-base`;

  try {
    const client = new HttpXuiClient({ allowLocalLoopback: true });
    const auth = { baseUrl, apiToken: "demo_admin:demo_pass_v2" };

    const inbounds1 = await client.listInbounds(auth);
    assert.equal(inbounds1.length, 2);
    assert.equal(loginCount, 1);

    // Cached cookie reused without re-login
    const tmpl = await client.getXrayTemplate!(auth);
    assert.ok(tmpl !== null);
    assert.equal(loginCount, 1);

    // Multi-port Socks gateway keeps distinct :6001 vs :6002 exitKeys, while single-port stays bare IP
    const topo = parseXrayResidentialTopology(tmpl.xraySettingJson);
    const exitKeys = topo.exitGroups.map((g) => g.exitKey);
    assert.deepEqual(exitKeys, [
      "203.0.113.10:6001",
      "203.0.113.10:6002",
      "198.51.100.55",
    ]);
    assert.equal(
      topo.resolveClient({ inboundPort: 10007, clientEmail: "demo-sg-a" }).exitGroupKey,
      "203.0.113.10:6001",
    );
    assert.equal(
      topo.resolveClient({ inboundPort: 10011, clientEmail: "demo-sg-b" }).exitGroupKey,
      "203.0.113.10:6002",
    );

    // Server rotates session -> client automatically re-authenticates and succeeds
    activeSessionToken = "sess-v2-0002";
    const inbounds2 = await client.listInbounds(auth);
    assert.equal(inbounds2.length, 2);
    assert.equal(loginCount, 2);
  } finally {
    await new Promise<void>((resolve) => legacyPanel.close(() => resolve()));
  }
});

test("centralized residential exit pool: legacy extraction, malformed IP & region drift detection, NSP-EXIT SS-2022 & Socks5 import, 1-customer-1-IP / purity / WG locks, live-stream deferred sync & 3-strike health probing", async () => {
  let currentNow = new Date("2026-12-11T08:00:00.000Z");
  let failPort6002Probe = false;

  // Relay 1 (Streaming US node with dual-channel :443 WG + Proxy, plus malformed .299 outbound)
  const relayLive = await startMockXuiServer({
    expectedToken: "synthetic-res-pool-token-1",
    basePath: "/res-live",
    outboundProbeHandler: (ob) => {
      const st = (ob.settings ?? {}) as {
        servers?: Array<{ address?: string; port?: number }>;
      };
      const srv = st.servers?.[0];
      if (failPort6002Probe && srv?.port === 6002) {
        return { success: false, error: "upstream connection refused" };
      }
      return { success: true, delay: 142 };
    },
    inbounds: [
      {
        id: 1,
        port: 443,
        protocol: "vless",
        remark: "美西443总入站 · 演示数据 · 非报价",
        enable: true,
        clients: [
          {
            id: "00000000-0000-4000-8000-000000000901",
            email: "live-streamer1-wg",
            subId: "subwg1",
            comment: "主播一号软路由 · 演示数据 · 非报价",
            enable: true,
            up: 10 * GiB,
            down: 1 * GiB,
            totalBytes: 0,
            expiryTimeMs: 0,
            shareLink: "vless://00000000-0000-4000-8000-000000000901@198.51.100.61:443#LiveWG1",
          },
          {
            id: "00000000-0000-4000-8000-000000000902",
            email: "app-streamer1-phone",
            subId: "subapp1",
            comment: "主播一号手机 · 演示数据 · 非报价",
            enable: true,
            up: 1 * GiB,
            down: 2 * GiB,
            totalBytes: 0,
            expiryTimeMs: 0,
            shareLink: "vless://00000000-0000-4000-8000-000000000902@198.51.100.61:443#App1",
          },
        ],
      },
    ],
    initialXraySetting: {
      outbounds: [
        { tag: "direct", protocol: "freedom", settings: {} },
        {
          tag: "198.51.100.88-live",
          protocol: "freedom",
          settings: { redirect: "198.51.100.88:51820" },
        },
        {
          tag: "198.51.100.88-app",
          protocol: "socks",
          settings: {
            servers: [
              {
                address: "198.51.100.88",
                port: 1080,
                users: [{ user: "res1", pass: "sec1" }],
              },
            ],
          },
        },
        {
          tag: "residential-bad",
          protocol: "socks",
          settings: {
            servers: [{ address: "203.0.113.299", port: 6001 }],
          },
        },
        { tag: "blocked", protocol: "blackhole", settings: {} },
      ],
      routing: {
        domainStrategy: "AsIs",
        rules: [
          {
            type: "field",
            inboundTag: ["inbound-443"],
            user: ["live-streamer1-wg"],
            outboundTag: "198.51.100.88-live",
          },
          {
            type: "field",
            inboundTag: ["inbound-443"],
            user: ["app-streamer1-phone"],
            outboundTag: "198.51.100.88-app",
          },
          {
            type: "field",
            inboundTag: ["inbound-443"],
            outboundTag: "blocked",
          },
        ],
      },
    },
  });

  // Relay 2 (Idle Asia node with multi-port Malaysia Socks + Taiwan remark mismatch on :10008)
  const relayIdle = await startMockXuiServer({
    expectedToken: "synthetic-res-pool-token-2",
    basePath: "/res-idle",
    outboundProbeHandler: (ob) => {
      const st = (ob.settings ?? {}) as {
        servers?: Array<{ address?: string; port?: number }>;
      };
      const srv = st.servers?.[0];
      if (failPort6002Probe && srv?.port === 6002) {
        return { success: false, error: "socks5 handshake timeout" };
      }
      return { success: true, delay: 68 };
    },
    inbounds: [
      {
        id: 1,
        port: 10008,
        protocol: "vless",
        remark: "台湾独享专线 · 演示数据 · 非报价",
        enable: true,
        clients: [
          {
            id: "00000000-0000-4000-8000-000000000903",
            email: "tw-customer-08",
            subId: "subtw08",
            comment: "台湾买家 · 演示数据 · 非报价",
            enable: true,
            up: 2 * GiB,
            down: 3 * GiB,
            totalBytes: 0,
            expiryTimeMs: 0,
            shareLink: "vless://00000000-0000-4000-8000-000000000903@198.51.100.62:10008#TW08",
          },
        ],
      },
      {
        id: 2,
        port: 443,
        protocol: "vless",
        remark: "亚太443共享入站 · 演示数据 · 非报价",
        enable: true,
        clients: [],
      },
    ],
    initialXraySetting: {
      outbounds: [
        { tag: "direct", protocol: "freedom", settings: {} },
        {
          tag: "residential-1",
          protocol: "socks",
          settings: {
            servers: [
              {
                address: "203.0.113.40",
                port: 6001,
                users: [{ user: "myuser", pass: "mypass1" }],
              },
            ],
          },
        },
        {
          tag: "residential-2",
          protocol: "socks",
          settings: {
            servers: [
              {
                address: "203.0.113.40",
                port: 6002,
                users: [{ user: "myuser", pass: "mypass2" }],
              },
            ],
          },
        },
        { tag: "blocked", protocol: "blackhole", settings: {} },
      ],
      routing: {
        domainStrategy: "AsIs",
        rules: [
          {
            type: "field",
            inboundTag: ["inbound-10008"],
            outboundTag: "residential-1",
          },
          {
            type: "field",
            inboundTag: ["inbound-443"],
            outboundTag: "blocked",
          },
        ],
      },
    },
  });

  const sentWebhooks: string[] = [];

  try {
    await withAuthenticationDatabase(async (db) => {
      const adminId = insertAuthenticationUser(db, {
        email: "respool-admin@example.invalid",
        passwordHash: "synthetic-hash",
        role: "admin",
        status: "active",
      });
      const adminSession = insertWebSession(db, adminId);
      db.prepare(
        "UPDATE sessions SET created_at = ?, last_seen_at = ?, expires_at = '2027-12-31T00:00:00.000Z'",
      ).run(currentNow.toISOString(), currentNow.toISOString());

      const app = buildApp({
        trafficAdmin: {
          database: db,
          tokenHmacKeyring: TOKEN_KEYRING,
          encKeyring: TOKEN_KEYRING,
          deliveryEncKeyring: DELIVERY_KEYRING,
          csrfSigningKey: CSRF_KEY,
          xuiClient: new HttpXuiClient({ allowLocalLoopback: true }),
          webhookSender: async (_url, message) => {
            sentWebhooks.push(message);
          },
          allowLocalLoopback: true,
          now: () => currentNow,
        },
      });

      const headers = {
        cookie: adminSession.cookie,
        "x-csrf-token": adminSession.csrfToken,
      };

      // Configure webhook for down alerts
      const settingsRes = await app.inject({
        method: "PATCH",
        url: "/api/admin/traffic/settings",
        headers,
        payload: { webhookUrl: "http://127.0.0.1:19999/webhook-demo" },
      });
      assert.equal(settingsRes.statusCode, 200);

      // Register both relay nodes
      const n1Res = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/nodes",
        headers,
        payload: {
          code: "relay-live",
          label: "美西直播节点 · 演示数据 · 非报价",
          region: "美国",
          baseUrl: relayLive.baseUrl,
          apiToken: "synthetic-res-pool-token-1",
          billingMultiplier: 2,
        },
      });
      assert.equal(n1Res.statusCode, 201);
      const relayLiveId = (n1Res.json() as { node: { id: number } }).node.id;

      const n2Res = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/nodes",
        headers,
        payload: {
          code: "relay-idle",
          label: "新加坡空闲节点 · 演示数据 · 非报价",
          region: "新加坡",
          baseUrl: relayIdle.baseUrl,
          apiToken: "synthetic-res-pool-token-2",
          billingMultiplier: 2,
        },
      });
      assert.equal(n2Res.statusCode, 201);
      const relayIdleId = (n2Res.json() as { node: { id: number } }).node.id;

      // Seed exit note labeling 203.0.113.40:6001 as Malaysia so region mismatch on :10008 (台湾) is caught
      await app.inject({
        method: "PUT",
        url: "/api/admin/traffic/exits/203.0.113.40%3A6001/note",
        headers,
        payload: {
          label: "马来多口家宽 :6001 · 演示数据 · 非报价",
          region: "马来西亚",
          exitIp: "203.0.113.40",
        },
      });

      // Import the 2 existing accounts
      const importRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/import",
        headers,
        payload: {
          groups: [
            {
              accountKey: "streamer-alpha",
              displayName: "美西主播一号 · 演示数据 · 非报价",
              monthlyQuotaBytes: 1000 * GiB,
              isLiveProtected: true,
              bindings: [
                { nodeId: relayLiveId, clientEmail: "live-streamer1-wg", role: "live" },
                { nodeId: relayLiveId, clientEmail: "app-streamer1-phone", role: "app" },
              ],
            },
            {
              accountKey: "tw-buyer-08",
              displayName: "台湾专线客户 · 演示数据 · 非报价",
              monthlyQuotaBytes: 200 * GiB,
              bindings: [
                { nodeId: relayIdleId, clientEmail: "tw-customer-08", role: "primary" },
              ],
            },
          ],
        },
      });
      assert.equal(importRes.statusCode, 201);

      // 1. Extract legacy residential exits from all relays
      const extractRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/residential-pool/extract",
        headers,
      });
      assert.equal(extractRes.statusCode, 200);
      const extractBody = extractRes.json() as {
        extractedExits: number;
        extractedHosts: number;
        invalidOutboundWarnings: string[];
        residentialPool: {
          hosts: Array<{ id: number; primaryIp: string; exits: Array<{ id: number; exitKey: string; exitClass: string }> }>;
          exits: Array<{
            id: number;
            exitKey: string;
            exitClass: string;
            protocol: string;
            healthStatus: string;
            activePrimaryAccounts: Array<{ accountKey: string }>;
          }>;
          driftWarnings: Array<{ kind: string; bindingId?: number; message: string }>;
        };
      };
      // 4 valid exits: 198.51.100.88:wg (wg_carrier), 198.51.100.88 (proxy), 203.0.113.40:6001, 203.0.113.40:6002
      assert.equal(extractBody.extractedExits, 4);
      assert.equal(extractBody.extractedHosts, 2);
      assert.equal(extractBody.invalidOutboundWarnings.length, 1);
      assert.match(extractBody.invalidOutboundWarnings[0]!, /203\.0\.113\.299:6001/);

      // Verify WG carrier vs Proxy sibling separation on 198.51.100.88
      const wgExit = extractBody.residentialPool.exits.find(
        (e) => e.exitKey === "198.51.100.88:wg",
      )!;
      const appProxyExit = extractBody.residentialPool.exits.find(
        (e) => e.exitKey === "198.51.100.88",
      )!;
      assert.equal(wgExit.exitClass, "wg_carrier");
      assert.equal(appProxyExit.exitClass, "proxy");
      assert.deepEqual(
        wgExit.activePrimaryAccounts.map((a) => a.accountKey),
        ["streamer-alpha"],
      );
      assert.deepEqual(
        appProxyExit.activePrimaryAccounts.map((a) => a.accountKey),
        ["streamer-alpha"],
      );

      // Verify region mismatch drift warning caught on :10008 (remark 台湾 -> routed to 马来西亚)
      const mismatchWarn = extractBody.residentialPool.driftWarnings.find(
        (w) => w.kind === "region_remark_mismatch",
      );
      assert.ok(mismatchWarn !== undefined);
      assert.ok(typeof mismatchWarn.bindingId === "number");

      // 2. Generate the current VLESS + TLS script; retain legacy SS-2022 and Socks5 import coverage below.
      const scriptRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/residential-pool/init-script",
        headers,
        payload: {
          labelPrefix: "台湾家宽母机 · 演示数据 · 非报价",
          region: "中国台湾",
          isp: "HiNet",
          startPort: 26001,
          endPort: 26010,
        },
      });
      assert.equal(scriptRes.statusCode, 200);
      const scriptText = (scriptRes.json() as { script: string }).script;
      assert.match(scriptText, /"protocol": "vless"/);
      assert.match(scriptText, /"security": "tls"/);
      assert.match(scriptText, /1\.1\.1\.1\/cdn-cgi\/trace/);
      assert.doesNotMatch(scriptText, /siqiapparel\.com/);

      // Invalid SS-2022 non-16-byte key must fail closed with 400
      const badBundle =
        "NSP-EXIT://" +
        Buffer.from(
          JSON.stringify({
            v: 1,
            hostLabel: "坏密钥测试 · 演示数据 · 非报价",
            primaryIp: "198.51.100.99",
            exits: [
              {
                connectHost: "198.51.100.99",
                connectPort: 26001,
                method: "2022-blake3-aes-128-gcm",
                password: "not-16-byte-base64",
              },
            ],
          }),
          "utf8",
        ).toString("base64url");
      const badImportRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/residential-pool/import",
        headers,
        payload: { rawText: badBundle },
      });
      assert.equal(badImportRes.statusCode, 400);
      assert.equal(
        (badImportRes.json() as { error: { code: string } }).error.code,
        "invalid_ss2022_base64_key",
      );

      // Valid 16-byte Base64 PSK NSP-EXIT bundle + third-party Socks5 line
      const validPsk16 = Buffer.alloc(16, 0x42).toString("base64");
      const validBundle =
        "NSP-EXIT://" +
        Buffer.from(
          JSON.stringify({
            v: 1,
            hostLabel: "台湾多IP母机 · 演示数据 · 非报价",
            primaryIp: "203.0.113.77",
            region: "中国台湾",
            isp: "HiNet",
            exits: [
              {
                label: "台湾新家宽 #1 · 演示数据 · 非报价",
                connectHost: "203.0.113.77",
                connectPort: 26001,
                egressIp: "203.0.113.77",
                method: "2022-blake3-aes-128-gcm",
                password: validPsk16,
              },
            ],
          }),
          "utf8",
        ).toString("base64url");

      const importPoolRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/residential-pool/import",
        headers,
        payload: {
          rawText: `${validBundle}\n203.0.113.78:1080:twuser:twsecret:台湾外采家宽 · 演示数据 · 非报价`,
          defaultRegion: "中国台湾",
          allocationMode: "exclusive",
          vendorName: "演示供应商 · 非报价",
          monthlyCapBytes: 2000 * GiB,
        },
      });
      assert.equal(importPoolRes.statusCode, 200);
      const afterImportPool = (
        importPoolRes.json() as {
          importedCount: number;
          residentialPool: {
            exits: Array<{ id: number; exitKey: string; allocationMode: string }>;
          };
        }
      );
      assert.equal(afterImportPool.importedCount, 2);

      // Verify credentials are encrypted in SQLite (never stored in plaintext)
      const rawDbText = JSON.stringify(
        db
          .prepare(
            "SELECT exit_key, cred_key_version, length(cred_ciphertext) AS clen FROM residential_exits WHERE exit_key IN ('203.0.113.77:26001', '203.0.113.78:1080')",
          )
          .all(),
      );
      assert.doesNotMatch(rawDbText, /twsecret/);
      assert.match(rawDbText, /"cred_key_version":1/);

      const twNewExit = afterImportPool.residentialPool.exits.find(
        (e) => e.exitKey === "203.0.113.77:26001",
      )!;
      const twSpareExit = afterImportPool.residentialPool.exits.find(
        (e) => e.exitKey === "203.0.113.78:1080",
      )!;

      // 3. Switch :10008 non-443 port exit from Malaysia to Taiwan SS-2022 exit -> fixes region mismatch!
      await observeMockRelays(db, [relayIdleId], currentNow);
      const switchPortRes = await app.inject({
        method: "POST",
        url: `/api/admin/traffic/bindings/${mismatchWarn!.bindingId!}/switch-port-exit`,
        headers,
        payload: { targetExitId: twNewExit.id },
      });
      assert.equal(switchPortRes.statusCode, 200);
      const switchPortBody = switchPortRes.json() as {
        appliedImmediately: boolean;
        residentialPool: {
          driftWarnings: Array<{ kind: string }>;
        };
      };
      assert.equal(switchPortBody.appliedImmediately, true);
      assert.equal(
        switchPortBody.residentialPool.driftWarnings.filter(
          (w) => w.kind === "region_remark_mismatch",
        ).length,
        0,
      );

      // 4. Hard Safety Locks:
      // 4a. Exclusive 1-customer-1-IP lock blocks assigning twNewExit (now occupied by tw-buyer-08) to another primary customer!
      const secondAcctRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/accounts",
        headers,
        payload: {
          accountKey: "second-buyer",
          displayName: "二号买家 · 演示数据 · 非报价",
          monthlyQuotaBytes: 200 * GiB,
          initialLeg: {
            mode: "create_remote",
            nodeId: relayIdleId,
            inboundId: 2,
            clientEmail: "second-buyer-443",
            role: "app",
            targetExitKey: "203.0.113.77:26001",
          },
        },
      });
      assert.equal(secondAcctRes.statusCode, 409);
      assert.equal(
        (secondAcctRes.json() as { error: { code: string } }).error.code,
        "exit_exclusive_already_occupied",
      );

      // 4b. Polluted exit lock blocks new assignment
      const polluteRes = await app.inject({
        method: "PATCH",
        url: `/api/admin/traffic/residential-pool/exits/${twSpareExit.id}`,
        headers,
        payload: {
          purityStatus: "polluted_disabled",
          purityNote: "TikTok 送中 · 演示数据 · 非报价",
        },
      });
      assert.equal(polluteRes.statusCode, 200);

      const pollutedAssignRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/accounts",
        headers,
        payload: {
          accountKey: "polluted-test-buyer",
          displayName: "测试污染拦截 · 演示数据 · 非报价",
          monthlyQuotaBytes: 200 * GiB,
          initialLeg: {
            mode: "create_remote",
            nodeId: relayIdleId,
            inboundId: 2,
            clientEmail: "polluted-test-443",
            role: "app",
            targetExitKey: "203.0.113.78:1080",
          },
        },
      });
      assert.equal(pollutedAssignRes.statusCode, 409);
      assert.equal(
        (pollutedAssignRes.json() as { error: { code: string } }).error.code,
        "exit_polluted_disabled",
      );

      // 4c. WG carrier immutability lock blocks syncing/replacing WG carrier row
      const wgSyncAttempt = await app.inject({
        method: "POST",
        url: `/api/admin/traffic/residential-pool/exits/${wgExit.id}/sync-nodes`,
        headers,
        payload: { nodeIds: [relayIdleId] },
      });
      assert.equal(wgSyncAttempt.statusCode, 409);
      assert.equal(
        (wgSyncAttempt.json() as { error: { code: string } }).error.code,
        "wg_carrier_tunnel_immutable",
      );

      // 4d. Deletion guard blocks deleting occupied twNewExit, allows deleting idle twSpareExit
      const blockedDelRes = await app.inject({
        method: "DELETE",
        url: `/api/admin/traffic/residential-pool/exits/${twNewExit.id}`,
        headers,
      });
      assert.equal(blockedDelRes.statusCode, 409);
      assert.equal(
        (blockedDelRes.json() as { error: { code: string } }).error.code,
        "exit_in_use_by_accounts",
      );

      const okDelRes = await app.inject({
        method: "DELETE",
        url: `/api/admin/traffic/residential-pool/exits/${twSpareExit.id}`,
        headers,
      });
      assert.equal(okDelRes.statusCode, 200);

      // 5. Live-stream protection defers sync on relay-live, then auto-flushes when stream goes idle!
      // Simulate active 3.6 Mbps broadcast on relay-live
      await observeMockRelays(db, [relayLiveId], currentNow);
      relayLive.inbounds[0]!.clients[0]!.up += 27 * 1024 * 1024; // ~3600 kbps over 60s
      currentNow = new Date("2026-12-11T08:01:00.000Z");
      await app.inject({
        method: "POST",
        url: "/api/admin/traffic/poll-now",
        headers,
      });

      const syncWhileLiveRes = await app.inject({
        method: "POST",
        url: `/api/admin/traffic/residential-pool/exits/${twNewExit.id}/sync-nodes`,
        headers,
        payload: { nodeIds: [relayLiveId] },
      });
      assert.equal(syncWhileLiveRes.statusCode, 200);
      const syncWhileLiveBody = syncWhileLiveRes.json() as {
        syncedNodes: string[];
        queuedIdleNodes: string[];
      };
      assert.deepEqual(syncWhileLiveBody.syncedNodes, []);
      assert.deepEqual(syncWhileLiveBody.queuedIdleNodes, ["relay-live"]);

      // The first zero-speed pair cannot flush a mount. A sampled quiet interval can.
      currentNow = new Date("2026-12-11T08:13:00.000Z");
      await app.inject({ method: "POST", url: "/api/admin/traffic/poll-now", headers });
      for (let second = 0; second < 600; second += 15) {
        currentNow = new Date(currentNow.getTime() + 15_000);
        await app.inject({ method: "POST", url: "/api/admin/traffic/poll-now", headers });
      }
      currentNow = new Date(currentNow.getTime() + 15_000);
      const idlePollRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/poll-now",
        headers,
      });
      assert.equal(idlePollRes.statusCode, 200);
      const flushedExit = (
        idlePollRes.json() as {
          residentialPool: {
            exits: Array<{
              id: number;
              nodeMounts: Array<{ nodeCode: string; syncStatus: string }>;
            }>;
          };
        }
      ).residentialPool.exits.find((e) => e.id === twNewExit.id)!;
      assert.equal(
        flushedExit.nodeMounts.find((m) => m.nodeCode === "relay-live")?.syncStatus,
        "synced",
      );

      // 6. In-region testOutbounds health probing with 3-strike debounce -> down + webhook alert
      failPort6002Probe = true;
      const my6002 = extractBody.residentialPool.exits.find(
        (e) => e.exitKey === "203.0.113.40:6002",
      )!;
      const statuses: string[] = [];
      for (let attempt = 1; attempt <= 3; attempt += 1) {
        const probeRes = await app.inject({
          method: "POST",
          url: "/api/admin/traffic/residential-pool/probe",
          headers,
        });
        assert.equal(probeRes.statusCode, 200);
        const poolAfterProbe = (
          probeRes.json() as {
            residentialPool: {
              exits: Array<{ id: number; healthStatus: string; lastLatencyMs: number | null }>;
            };
          }
        ).residentialPool;
        statuses.push(
          poolAfterProbe.exits.find((e) => e.id === my6002.id)!.healthStatus,
        );
        if (attempt === 1) {
          const healthyTw = poolAfterProbe.exits.find((e) => e.id === twNewExit.id)!;
          assert.equal(healthyTw.healthStatus, "ok");
          assert.ok((healthyTw.lastLatencyMs ?? 0) > 0);
        }
      }
      assert.deepEqual(statuses, ["degraded", "degraded", "down"]);
      assert.ok(sentWebhooks.some((msg) => msg.includes("家宽离线告警") && msg.includes("203.0.113.40:6002")));

      await app.close();
    });
  } finally {
    await relayLive.close();
    await relayIdle.close();
  }
});

test("one-click opens only verified residential routes, retains existing subscription tokens and rejects cross-customer reuse", async () => {
  const relay = await startMockXuiServer({
    expectedToken: "synthetic-oneclick-token",
    basePath: "/oneclick",
    inbounds: [{
      id: 1, port: 443, protocol: "vless", remark: "演示数据 · 非报价", enable: true,
      clients: [],
      streamSettings: JSON.stringify({ security: "tls", network: "tcp", tlsSettings: { serverName: "relay.example.invalid" } }),
    }],
    initialXraySetting: {
      outbounds: [{ tag: "direct", protocol: "freedom" }, { tag: "blocked", protocol: "blackhole" }],
      routing: { rules: [{ type: "field", inboundTag: ["inbound-443"], outboundTag: "blocked" }] },
    },
  });
  try {
    await withAuthenticationDatabase(async (db) => {
      const adminId = insertAuthenticationUser(db, {
        email: "oneclick-admin@example.invalid", passwordHash: "synthetic-hash", role: "admin", status: "active",
      });
      const session = insertWebSession(db, adminId);
      let probe: "empty" | "throw" | "ready" = "empty";
      let failRouteUpdate = false;
      class ProbeClient extends HttpXuiClient {
        override async testOutbounds(...args: Parameters<HttpXuiClient["testOutbounds"]>) {
          if (probe === "empty") return [];
          if (probe === "throw") throw new Error("synthetic unavailable");
          return super.testOutbounds(...args);
        }
        override async updateXrayTemplate(...args: Parameters<HttpXuiClient["updateXrayTemplate"]>) {
          if (failRouteUpdate) throw new Error("synthetic route update refused");
          return super.updateXrayTemplate(...args);
        }
      }
      const app = buildApp({
        trafficAdmin: { database: db, tokenHmacKeyring: TOKEN_KEYRING, encKeyring: TOKEN_KEYRING,
          deliveryEncKeyring: DELIVERY_KEYRING, csrfSigningKey: CSRF_KEY,
          allowLocalLoopback: true, xuiClient: new ProbeClient({ allowLocalLoopback: true }), now: () => TEST_NOW },
      });
      try {
        const headers = { cookie: session.cookie, "x-csrf-token": session.csrfToken };
        const node = await app.inject({ method: "POST", url: "/api/admin/traffic/nodes", headers,
          payload: { code: "oneclick", label: "演示数据 · 非报价", baseUrl: relay.baseUrl,
            apiToken: "synthetic-oneclick-token", billingMultiplier: 1 } });
        assert.equal(node.statusCode, 201, node.body);
        await observeMockRelays(db, [node.json().node.id], TEST_NOW);
        const nodeIds = [node.json().node.id];
        const pool = await app.inject({ method: "POST", url: "/api/admin/traffic/residential-pool/import", headers,
          payload: { rawText: "198.51.100.210:1080", allocationMode: "exclusive" } });
        assert.equal(pool.statusCode, 200, pool.body);
        const exitId = pool.json().residentialPool.exits[0].id;
        const payload = { mode: "new_account", exitSource: "pool", preset: "daily_ai", nodeIds,
          exitId, accountKey: "oneclick-a", displayName: "演示数据 · 非报价" };
        const provision = (patch = {}) => app.inject({ method: "POST",
          url: "/api/admin/traffic/one-click-provision", headers, payload: { ...payload, ...patch } });
        for (const state of ["empty", "throw"] as const) {
          probe = state;
          const result = await provision();
          assert.equal(result.statusCode, 502, result.body);
          assert.equal(result.json().error.code, "exit_preprobe_unavailable");
          assert.equal(relay.calls.addClient.length, 0);
          assert.equal(relay.calls.xrayUpdates.length, 0);
        }
        const skippedDelivery = await provision({ skipPreProbe: true });
        assert.equal(skippedDelivery.statusCode, 409);
        const staged = await provision({ mode: "mount_only", skipPreProbe: true });
        assert.equal(staged.statusCode, 200, staged.body);
        assert.equal(staged.json().preflightStatus, "skipped");
        assert.equal(staged.json().subscriptionUrl, null);
        assert.equal(relay.calls.addClient.length, 0);
        probe = "ready";
        const opened = await provision();
        assert.equal(opened.statusCode, 200, opened.body);
        const first = opened.json();
        assert.equal(first.deliveryStatus, "ready");
        assert.equal(first.preflightStatus, "verified");
        assert.match(first.subscriptionUrl, /\/api\/sub\/traffic\//);
        const subscription = await app.inject({ method: "GET", url: first.subPath });
        assert.equal(subscription.statusCode, 200, subscription.body);
        assert.match(Buffer.from(subscription.body, "base64").toString(), /vless:\/\//);
        const rejected = await provision({ accountKey: "oneclick-b" });
        assert.equal(rejected.statusCode, 409, rejected.body);
        assert.equal(relay.calls.addClient.length, 1);
        const reused = await provision({ mode: "attach_account", accountId: first.account.id });
        assert.equal(reused.statusCode, 200, reused.body);
        assert.equal(reused.json().subscriptionUrl, first.subscriptionUrl);
        const beforePending = await app.inject({ method: "GET", url: first.subPath });
        assert.equal(beforePending.statusCode, 200, beforePending.body);
        failRouteUpdate = true;
        const pending = await provision({ mode: "attach_account", accountId: first.account.id });
        assert.equal(pending.statusCode, 200, pending.body);
        assert.equal(pending.json().deliveryStatus, "pending");
        assert.equal(pending.json().subscriptionUrl, null);
        const held = pending.json().createdLegs[0];
        assert.equal(held.routeStatus, "pending_idle_apply");
        assert.deepEqual(held.shareLinks, []);
        assert.equal(relay.calls.addClient.at(-1)?.client.enable, false);
        const continued = await app.inject({ method: "GET", url: first.subPath });
        assert.equal(continued.statusCode, 200, continued.body);
        assert.equal(continued.body, beforePending.body);
        failRouteUpdate = false;
        const rawText = "NSP-EXIT://" + Buffer.from(JSON.stringify({
          v: 1, primaryIp: "198.51.100.211", hostLabel: "路由专用 · 演示数据 · 非报价",
          exits: [
            { connectHost: "198.51.100.211", connectPort: 26001, protocol: "shadowsocks",
              method: "2022-blake3-aes-128-gcm", password: Buffer.alloc(16, 9).toString("base64") },
            { connectHost: "198.51.100.211", connectPort: 51820, protocol: "freedom_redirect" },
          ],
        })).toString("base64url");
        const routerPool = await app.inject({ method: "POST", url: "/api/admin/traffic/residential-pool/import", headers,
          payload: { rawText, allocationMode: "exclusive" } });
        assert.equal(routerPool.statusCode, 200, routerPool.body);
        const routerExitId = routerPool.json().residentialPool.exits.find(
          (exit: { exitKey: string }) => exit.exitKey === "198.51.100.211:26001",
        ).id;
        const router = await provision({ exitId: routerExitId, preset: "router_wg_live", accountKey: "oneclick-router" });
        assert.equal(router.statusCode, 200, router.body);
        assert.equal(router.json().deliveryStatus, "ready");
        assert.equal(router.json().preflightStatus, "not_applicable");
        assert.equal(router.json().createdLegs[0].excludeFromSub, true);
        assert.deepEqual(router.json().createdLegs[0].shareLinks, []);
        assert.equal(router.json().subscriptionUrl, null);
      } finally {
        await app.close();
      }
    });
  } finally {
    await relay.close();
  }
});

test("Residential IP intelligence classifies ASN/ISP usage types and calibrates BGP geo mismatches", async () => {
  assert.equal(
    classifyIpUsageType({
      asnNumber: "AS5650",
      asnName: "FRONTIER-FRTR",
      asnOrg: "Verizon Business",
      isp: "Frontier Communications",
      hosting: false,
      mobile: false,
    }),
    "residential_isp",
  );
  assert.equal(
    classifyIpUsageType({
      asnNumber: "AS7018",
      asnName: "ATT-INTERNET4",
      asnOrg: "AT&T Enterprises, LLC",
      isp: "AT&T Internet",
      hosting: false,
      mobile: false,
    }),
    "residential_isp",
  );
  assert.equal(
    classifyIpUsageType({
      asnNumber: "AS4775",
      asnName: "GLOBE-TELECOM-AS",
      asnOrg: "Globe Telecom Inc.",
      isp: "Globe Telecoms",
      hosting: false,
      mobile: true,
    }),
    "mobile_isp",
  );
  assert.equal(
    classifyIpUsageType({
      asnNumber: "AS14061",
      asnName: "DIGITALOCEAN-ASN",
      asnOrg: "DigitalOcean, LLC",
      isp: "DigitalOcean, LLC",
      hosting: true,
      mobile: false,
    }),
    "hosting_dc",
  );
  assert.equal(
    classifyIpUsageType({
      asnNumber: "AS2914",
      asnName: "NTT-LTD-2914",
      asnOrg: "NTT America, Inc.",
      isp: "NTT America, Inc.",
      hosting: false,
      mobile: false,
    }),
    "business_isp",
  );

  const syntheticIntel = new Map<string, IpIntelRecord>([
    [
      "198.51.100.21",
      {
        ip: "198.51.100.21",
        asnNumber: "AS7018",
        asnName: "ATT-INTERNET4",
        asnOrg: "AT&T Enterprises, LLC",
        isp: "AT&T Enterprises, LLC",
        countryCode: "US",
        country: "美国",
        region: "加利福尼亚州",
        city: "尔湾",
        ipUsageType: "residential_isp",
        isProxyFlagged: false,
      },
    ],
    [
      "198.51.100.22",
      {
        ip: "198.51.100.22",
        asnNumber: "AS4775",
        asnName: "GLOBE-TELECOM-AS",
        asnOrg: "Globe Telecoms",
        isp: "Globe Telecoms",
        countryCode: "PH",
        country: "菲律宾",
        region: "Metro Manila",
        city: "马尼拉",
        ipUsageType: "mobile_isp",
        isProxyFlagged: false,
      },
    ],
    [
      "198.51.100.23",
      {
        ip: "198.51.100.23",
        asnNumber: "AS14061",
        asnName: "DIGITALOCEAN-ASN",
        asnOrg: "DigitalOcean, LLC",
        isp: "DigitalOcean, LLC",
        countryCode: "SG",
        country: "新加坡",
        region: "新加坡",
        city: "新加坡",
        ipUsageType: "hosting_dc",
        isProxyFlagged: true,
      },
    ],
  ]);

  await withAuthenticationDatabase(async (database) => {
    const adminId = insertAuthenticationUser(database, {
      email: "admin-ip-intel@demo.invalid",
      passwordHash: "synthetic-hash",
      role: "admin",
      status: "active",
    });
    const session = insertWebSession(database, adminId);
    const fixedNow = new Date("2026-12-11T08:00:00.000Z");
    database
      .prepare(
        "UPDATE sessions SET created_at = ?, last_seen_at = ?, expires_at = '2027-12-31T00:00:00.000Z'",
      )
      .run(fixedNow.toISOString(), fixedNow.toISOString());
    const app = buildApp({
      trafficAdmin: {
        database,
        tokenHmacKeyring: TOKEN_KEYRING,
        encKeyring: DELIVERY_KEYRING,
        csrfSigningKey: CSRF_KEY,
        allowLocalLoopback: true,
        now: () => fixedNow,
        ipIntelLookup: async (ips: readonly string[]) => {
          const out = new Map<string, IpIntelRecord>();
          for (const ip of ips) {
            const found = syntheticIntel.get(ip);
            if (found) out.set(ip, found);
          }
          return out;
        },
      },
    });
    const headers = {
      cookie: session.cookie,
      "x-csrf-token": session.csrfToken,
    };

    const importRes = await app.inject({
      method: "POST",
      url: "/api/admin/traffic/residential-pool/import",
      headers,
      payload: {
        rawText: [
          "198.51.100.21:6001:demo:pass:美西直播一号·演示数据·非报价",
          "198.51.100.22:6001:demo:pass:土耳其住宅出口 (198.51.100.22)",
          "198.51.100.23:6001:demo:pass:外采新加坡测试线·演示数据·非报价",
        ].join("\n"),
      },
    });
    assert.equal(importRes.statusCode, 200);
    const importBody = importRes.json() as {
      importedCount: number;
      residentialPool: {
        exits: Array<{
          id: number;
          exitKey: string;
          label: string;
          region: string | null;
          isp: string | null;
          asnNumber: string | null;
          asnName: string | null;
          asnOrg: string | null;
          geoCountryCode: string | null;
          geoCountry: string | null;
          geoRegion: string | null;
          geoCity: string | null;
          ipUsageType: string;
          isProxyFlagged: boolean;
          ipIntelCheckedAt: string | null;
        }>;
        driftWarnings: Array<{
          kind: string;
          exitId?: number;
          suggestedRegion?: string;
          message: string;
        }>;
      };
    };
    assert.equal(importBody.importedCount, 3);

    const usExit = importBody.residentialPool.exits.find(
      (e) => e.exitKey === "198.51.100.21:6001",
    )!;
    assert.equal(usExit.asnNumber, "AS7018");
    assert.equal(usExit.asnName, "ATT-INTERNET4");
    assert.equal(usExit.geoCountryCode, "US");
    assert.equal(usExit.geoCity, "尔湾");
    assert.equal(usExit.region, "美国 · 加利福尼亚州 · 尔湾");
    assert.equal(usExit.isp, "AT&T Enterprises, LLC");
    assert.equal(usExit.ipUsageType, "residential_isp");
    assert.equal(usExit.isProxyFlagged, false);
    assert.ok(usExit.ipIntelCheckedAt);

    const phMislabeled = importBody.residentialPool.exits.find(
      (e) => e.exitKey === "198.51.100.22:6001",
    )!;
    // Simulate legacy pre-existing Turkey region remark before calibration
    await app.inject({
      method: "PATCH",
      url: `/api/admin/traffic/residential-pool/exits/${phMislabeled.id}`,
      headers,
      payload: { region: "土耳其" },
    });

    const ovBeforeCalibrate = (
      await app.inject({
        method: "GET",
        url: "/api/admin/traffic/overview",
        headers: { cookie: session.cookie },
      })
    ).json() as typeof importBody;

    const geoMismatchWarn = ovBeforeCalibrate.residentialPool.driftWarnings.find(
      (w) => w.kind === "geo_country_mismatch" && w.exitId === phMislabeled.id,
    );
    assert.ok(geoMismatchWarn);
    assert.equal(geoMismatchWarn.suggestedRegion, "菲律宾 · Metro Manila · 马尼拉");

    const hostingWarn = ovBeforeCalibrate.residentialPool.driftWarnings.find(
      (w) => w.kind === "hosting_datacenter_ip",
    );
    assert.ok(hostingWarn);
    assert.ok(hostingWarn.message.includes("AS14061"));

    // One-click calibration fixes region, ISP, and legacy auto-generated country prefix!
    const calibrateRes = await app.inject({
      method: "POST",
      url: "/api/admin/traffic/residential-pool/inspect-ip",
      headers,
      payload: {
        exitIds: [phMislabeled.id],
        calibrateRegionAndIsp: true,
      },
    });
    assert.equal(calibrateRes.statusCode, 200);
    const calBody = calibrateRes.json() as typeof importBody & {
      calibratedCount: number;
      inspectedCount: number;
    };
    assert.equal(calBody.inspectedCount, 1);
    assert.equal(calBody.calibratedCount, 1);

    const phFixed = calBody.residentialPool.exits.find(
      (e) => e.id === phMislabeled.id,
    )!;
    assert.equal(phFixed.region, "菲律宾 · Metro Manila · 马尼拉");
    assert.equal(phFixed.isp, "Globe Telecoms");
    assert.equal(phFixed.label, "菲律宾住宅出口 (198.51.100.22)");
    assert.equal(
      calBody.residentialPool.driftWarnings.some(
        (w) => w.kind === "geo_country_mismatch" && w.exitId === phMislabeled.id,
      ),
      false,
    );

    await app.close();
  });
});

test("legacy panel-cap writes use the confirmed 2× projection and current raw leg, including reset", async () => {
  const id = "00000000-0000-4000-8000-000000000219";
  const email = "quota-unit-fixture";
  const relay = await startMockXuiServer({
    expectedToken: "synthetic-legacy-quota", basePath: "/legacy-2x", observedPanelFactor: 2,
    inbounds: [{ id: 1, port: 443, protocol: "vless", remark: "演示", enable: true,
      clients: [{ id, email, subId: "synthetic", enable: true, up: 3 * GiB, down: 7 * GiB,
        totalBytes: 96 * GiB, expiryTimeMs: 0, shareLink: "" }] }],
  });
  try {
    const client = new HttpXuiClient({ allowLocalLoopback: true });
    const auth = { baseUrl: relay.baseUrl, apiToken: "synthetic-legacy-quota" };
    const [inbound] = await client.listInbounds(auth);
    assert.equal(inbound?.clients[0]?.rawUp, 3 * GiB);
    assert.equal(inbound?.clients[0]?.rawDown, 7 * GiB);
    assert.equal(await client.getPanelBillingFactor(auth, email), 2);
    for (const [used, expected] of [[10 * GiB, 60 * GiB], [0, 40 * GiB]] as const) {
      await client.updateInboundClient(auth, { inboundId: 1, clientUuid: id, clientEmail: email, patch: {
        quotaSync2x: { unlimited: false, rawUsedBytes: used, remaining2xBytes: 40 * GiB, nodeMultiplier: 2 },
      } });
      assert.equal(relay.calls.updateClient.at(-1)?.client.totalGB, expected);
    }
  } finally { await relay.close(); }
});
