import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  createHash,
  generateKeyPairSync,
  randomBytes,
  randomUUID,
  sign as cryptoSign,
} from "node:crypto";
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { buildApp } from "../src/app.js";
import { initializeDatabase, type DatabaseConnection } from "../src/db.js";
import { issueCsrfToken } from "../src/http/csrf.js";
import { authorizeRouterDeviceAuthenticatedTransport } from "../src/http/traffic-admin-routes.js";
import { computeSessionTokenHash, generateSessionToken } from "../src/session/session-token.js";
import { createAuthTrafficXuiClient } from "../src/server.js";
import {
  loadTrustedResidentialInventory,
} from "../src/traffic/router-management-jump.js";
import { createLocalTrialRuntime } from "../src/traffic/router-local-trial-runtime.js";
import { prepareRouterDevicePreflightBundle } from "../src/traffic/router-onboarding.js";
import {
  loadTrustedXr30RuntimeMasterProvider,
  XR30_OPKG_MANIFEST_KIND,
  XR30_STANDARD_SAMPLE_WG_LAYOUT,
} from "../src/traffic/router-runtime-master.js";
import {
  createWireGuardKeyPossessionProof,
  generateWireGuardKeyPair,
} from "../src/traffic/router-wg-key-pairing.js";
import { applyXr30StandardSampleToTargetRoot } from "../src/traffic/router-xr30-standard-sample.js";
import {
  buildGroupClaimReceiptSigningPayload,
  type Stage2LocalDeployRuntimeConfig,
  type Stage2RemoteSshExecutor,
} from "../src/traffic/stage2-oneclick-delivery.js";
import { encryptTrafficSecret } from "../src/traffic/traffic-crypto.js";
import { readRouterMeterAuth, recordNodePollEvidence } from "../src/traffic/traffic-service.js";
import { insertAuthenticationUser } from "./auth/helpers.js";
import { CSRF_KEY, DELIVERY_KEYRING, TOKEN_KEYRING } from "./payment/helpers.js";

const sha256 = (value: string | Buffer) => createHash("sha256").update(value).digest("hex");
const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const LIVE_GUARDIAN_DIR = resolve(THIS_DIR, "../../../live-guardian");
const LIVE_GUARDIAN_BIN = join(LIVE_GUARDIAN_DIR, "bin");
const PYTHON_BIN = process.env.STAGE3_PYTHON_BIN ?? "/Users/fangsixiao/.local/bin/python3.11";

function writePrivate0600(filePath: string, content: string): void {
  writeFileSync(filePath, content, { mode: 0o600 });
  chmodSync(filePath, 0o600);
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolveBody, rejectBody) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => resolveBody(Buffer.concat(chunks).toString("utf8")));
    req.on("error", rejectBody);
  });
}

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  const raw = Buffer.from(JSON.stringify(payload), "utf8");
  res.writeHead(status, {
    "Content-Type": "application/json",
    "Content-Length": String(raw.byteLength),
  });
  res.end(raw);
}

function createAdminSession(database: DatabaseConnection, userId: number, now: Date) {
  const token = generateSessionToken(TOKEN_KEYRING, () => Buffer.alloc(32, (userId % 200) + 71));
  const familyId = `prod-mc-family-${userId}-${randomUUID().slice(0, 8)}`;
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

interface UpstreamStandard3xUiMock {
  readonly baseUrl: string;
  readonly apiToken: string;
  readonly clients: Map<
    string,
    {
      id: string;
      email: string;
      subId: string;
      flow: string;
      enable: boolean;
      comment: string;
      up: number;
      down: number;
    }
  >;
  getTemplateJson(): string;
  close(): Promise<void>;
}

/**
 * Pure upstream 3x-ui HTTP server:
 * - Implements ONLY standard 3x-ui endpoints (`/panel/api/inbounds/list`, `/panel/api/xray/`,
 *   `/panel/api/xray/update`, `/panel/api/clients/add`, `/panel/api/clients/update`, `/panel/api/clients/del`).
 * - Deliberately returns 404 on `/panel/api/router-admission`, `/panel/api/xray/routeTest`,
 *   `/panel/api/router-path-verify`, and `/panel/api/xray/testOutbounds`!
 */
async function startUpstreamStandard3xUiRelay(params: {
  readonly inboundTag: string;
  readonly realityPublicKey?: string;
  readonly realityPrivateKeyOnly?: string;
  readonly freshVanillaTemplateWithoutBlackhole?: boolean;
  readonly shortId: string;
  readonly sni: string;
}): Promise<UpstreamStandard3xUiMock> {
  const apiToken = randomBytes(16).toString("hex");
  const clients = new Map<
    string,
    {
      id: string;
      email: string;
      subId: string;
      flow: string;
      enable: boolean;
      comment: string;
      up: number;
      down: number;
    }
  >();

  let templateJson = JSON.stringify(
    {
      log: { loglevel: "warning" },
      inbounds: [],
      outbounds: params.freshVanillaTemplateWithoutBlackhole
        ? [{ tag: "direct", protocol: "freedom", settings: {} }]
        : [
            { tag: "direct", protocol: "freedom", settings: {} },
            { tag: "blocked", protocol: "blackhole", settings: {} },
          ],
      routing: {
        domainStrategy: "AsIs",
        rules: params.freshVanillaTemplateWithoutBlackhole
          ? []
          : [
              {
                type: "field",
                inboundTag: [params.inboundTag],
                network: "tcp,udp",
                outboundTag: "blocked",
              },
            ],
      },
    },
    null,
    2,
  );

  const server = createServer(async (req, res) => {
    const url = (req.url ?? "/").split("?")[0]!;
    // Strictly reject ALL Stage-4 custom sidecar endpoints with 404!
    if (
      url.includes("router-admission") ||
      url.includes("routeTest") ||
      url.includes("router-path-verify") ||
      url.includes("testOutbounds")
    ) {
      return sendJson(res, 404, { success: false, msg: "not_found_on_standard_3x_ui" });
    }

    if (url === "/panel/api/inbounds/list") {
      const clientSettings = [...clients.values()].map((c) => ({
        id: c.id,
        email: c.email,
        subId: c.subId,
        flow: c.flow,
        enable: c.enable,
        comment: c.comment,
        totalGB: 0,
        expiryTime: 0,
      }));
      const clientStats = [...clients.values()].map((c, idx) => ({
        id: idx + 1,
        inboundId: 1,
        enable: c.enable,
        email: c.email,
        up: c.up,
        down: c.down,
        total: 0,
        expiryTime: 0,
      }));
      return sendJson(res, 200, {
        success: true,
        obj: [
          {
            id: 1,
            enable: true,
            port: 443,
            protocol: "vless",
            remark: "VIP-Port443-Reality",
            tag: params.inboundTag,
            settings: JSON.stringify({ clients: clientSettings, decryption: "none" }),
            streamSettings: JSON.stringify({
              network: "tcp",
              security: "reality",
              realitySettings: {
                serverNames: [params.sni],
                shortIds: [params.shortId],
                ...(params.realityPrivateKeyOnly ? { privateKey: params.realityPrivateKeyOnly } : {}),
                settings: {
                  ...(params.realityPublicKey ? { publicKey: params.realityPublicKey } : {}),
                  fingerprint: "chrome",
                },
              },
            }),
            clientStats,
          },
        ],
      });
    }

    if (url === "/panel/api/xray/") {
      return sendJson(res, 200, {
        success: true,
        obj: JSON.stringify({ xraySetting: JSON.parse(templateJson) }),
      });
    }

    if (url === "/panel/api/xray/update") {
      const raw = await readBody(req);
      let nextSetting = "";
      if (raw.trim().startsWith("{")) {
        const parsed = JSON.parse(raw) as Record<string, unknown>;
        nextSetting = String(parsed.xraySetting ?? "");
      } else {
        const form = new URLSearchParams(raw);
        nextSetting = form.get("xraySetting") ?? "";
      }
      JSON.parse(nextSetting);
      templateJson = nextSetting;
      return sendJson(res, 200, { success: true, msg: "updated" });
    }

    if (url === "/panel/api/service/restartXrayService" || url === "/panel/api/server/restartXrayService") {
      return sendJson(res, 200, { success: true });
    }

    if (url === "/panel/api/clients/add") {
      const body = JSON.parse(await readBody(req)) as Record<string, unknown>;
      const rawClient =
        typeof body.client === "string"
          ? (JSON.parse(body.client) as Record<string, unknown>)
          : (body.client as Record<string, unknown>);
      const id = String(rawClient.id || rawClient.uuid || "");
      clients.set(id, {
        id,
        email: String(rawClient.email || ""),
        subId: String(rawClient.subId || ""),
        flow: String(rawClient.flow || ""),
        enable: rawClient.enable !== false,
        comment: String(rawClient.comment || ""),
        up: 0,
        down: 0,
      });
      return sendJson(res, 200, { success: true });
    }

    if (url.startsWith("/panel/api/clients/get/")) {
      const targetEmail = decodeURIComponent(url.slice("/panel/api/clients/get/".length)).toLowerCase();
      const found = [...clients.values()].find((c) => c.email.toLowerCase() === targetEmail);
      if (!found) return sendJson(res, 404, { success: false, msg: "client_not_found" });
      return sendJson(res, 200, {
        success: true,
        obj: {
          id: found.id,
          uuid: found.id,
          email: found.email,
          subId: found.subId,
          flow: found.flow,
          enable: found.enable,
          comment: found.comment,
          totalGB: 0,
          expiryTime: 0,
        },
      });
    }

    if (url === "/panel/api/clients/update" || url.startsWith("/panel/api/clients/update/")) {
      const body = JSON.parse(await readBody(req)) as Record<string, unknown>;
      const rawClient =
        typeof body.client === "string"
          ? (JSON.parse(body.client) as Record<string, unknown>)
          : body.client && typeof body.client === "object"
            ? (body.client as Record<string, unknown>)
            : body;
      const emailSuffix = url.startsWith("/panel/api/clients/update/")
        ? decodeURIComponent(url.slice("/panel/api/clients/update/".length)).toLowerCase()
        : String(rawClient.email || "").toLowerCase();
      const id = String(rawClient.id || rawClient.uuid || body.id || "");
      const existing =
        (id ? clients.get(id) : undefined) ??
        [...clients.values()].find((c) => c.email.toLowerCase() === emailSuffix);
      if (!existing) return sendJson(res, 404, { success: false, msg: "client_not_found" });
      if (typeof rawClient.enable === "boolean") existing.enable = rawClient.enable;
      if (typeof rawClient.comment === "string") existing.comment = rawClient.comment;
      return sendJson(res, 200, { success: true });
    }

    if (url.startsWith("/panel/api/inbounds/updateClient/")) {
      const targetId = decodeURIComponent(url.slice("/panel/api/inbounds/updateClient/".length));
      const body = JSON.parse(await readBody(req)) as Record<string, unknown>;
      const settings = JSON.parse(String(body.settings ?? "{}")) as { clients?: Array<Record<string, unknown>> };
      const rawClient = settings.clients?.[0] ?? {};
      const existing = clients.get(targetId) ?? clients.get(String(rawClient.id || ""));
      if (!existing) return sendJson(res, 404, { success: false, msg: "client_not_found" });
      if (typeof rawClient.enable === "boolean") existing.enable = rawClient.enable;
      if (typeof rawClient.comment === "string") existing.comment = rawClient.comment;
      return sendJson(res, 200, { success: true });
    }

    if (url === "/panel/api/clients/del" || url.startsWith("/panel/api/clients/del/") || url.includes("/delClient/")) {
      if (url.startsWith("/panel/api/clients/del/")) {
        const targetEmail = decodeURIComponent(url.slice("/panel/api/clients/del/".length)).toLowerCase();
        for (const [k, v] of clients.entries()) {
          if (v.email.toLowerCase() === targetEmail) clients.delete(k);
        }
      } else if (url.includes("/delClient/")) {
        const targetId = decodeURIComponent(url.split("/delClient/")[1] ?? "");
        clients.delete(targetId);
      } else {
        const body = JSON.parse(await readBody(req)) as Record<string, unknown>;
        const id = String(body.id || body.uuid || body.clientId || "");
        clients.delete(id);
      }
      return sendJson(res, 200, { success: true });
    }

    return sendJson(res, 404, { success: false, msg: `unhandled:${url}` });
  });

  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const port = (server.address() as AddressInfo).port;
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    apiToken,
    clients,
    getTemplateJson: () => templateJson,
    close: () => new Promise<void>((r) => server.close(() => r())),
  };
}

async function startManagedExitPeerServer(params: {
  readonly hostId: number;
  readonly carrierExitId: number;
  readonly egressIp: string;
  readonly secondOctet: number;
  readonly serverPublicKey: string;
}) {
  const apiToken = randomBytes(16).toString("hex");
  const slots = [
    {
      cidr: `10.${params.secondOctet}.1.0/30`,
      serverAddress: `10.${params.secondOctet}.1.1`,
      clientAddress: `10.${params.secondOctet}.1.2`,
    },
    {
      cidr: `10.${params.secondOctet}.1.4/30`,
      serverAddress: `10.${params.secondOctet}.1.5`,
      clientAddress: `10.${params.secondOctet}.1.6`,
    },
    {
      cidr: `10.${params.secondOctet}.1.8/30`,
      serverAddress: `10.${params.secondOctet}.1.9`,
      clientAddress: `10.${params.secondOctet}.1.10`,
    },
  ];
  const peersByClientIp = new Map<string, { publicKey: string; generation: number }>();

  const server = createServer(async (req, res) => {
    const body = JSON.parse(await readBody(req)) as Record<string, unknown>;
    const action = String(body.action || "");
    const operation = String(body.operation || "");
    const scope = (body.scope ?? {}) as Record<string, unknown>;
    const clientAddr = String(scope.clientAddress || "");
    const pubKey = String(scope.publicKey || "");
    const gen = Number(scope.generation || 0);

    if (action === "read_slot") {
      return sendJson(res, 200, {
        success: true,
        obj: {
          scope: "managed_residential_wg",
          hostId: params.hostId,
          carrierExitId: params.carrierExitId,
          egressIp: params.egressIp,
          operation,
          present: peersByClientIp.has(clientAddr),
          serverPublicKey: params.serverPublicKey,
        },
      });
    }
    if (action === "add") {
      peersByClientIp.set(clientAddr, { publicKey: pubKey, generation: gen });
      return sendJson(res, 200, {
        success: true,
        obj: {
          scope: "managed_residential_wg",
          hostId: params.hostId,
          carrierExitId: params.carrierExitId,
          egressIp: params.egressIp,
          generation: gen,
          operation,
          present: true,
        },
      });
    }
    if (action === "read") {
      const cur = peersByClientIp.get(clientAddr);
      return sendJson(res, 200, {
        success: true,
        obj: {
          scope: "managed_residential_wg",
          hostId: params.hostId,
          carrierExitId: params.carrierExitId,
          egressIp: params.egressIp,
          generation: gen,
          operation,
          present: Boolean(cur && cur.publicKey === pubKey),
        },
      });
    }
    if (action === "remove") {
      peersByClientIp.delete(clientAddr);
      return sendJson(res, 200, {
        success: true,
        obj: {
          scope: "managed_residential_wg",
          hostId: params.hostId,
          carrierExitId: params.carrierExitId,
          egressIp: params.egressIp,
          generation: gen,
          operation,
          present: false,
        },
      });
    }
    return sendJson(res, 400, { success: false });
  });

  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const port = (server.address() as AddressInfo).port;
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    apiToken,
    slots,
    peersByClientIp,
    close: () => new Promise<void>((r) => server.close(() => r())),
  };
}

test("Production Multi-Customer One-Click: 10yr TLS cert, shared standard 3x-ui relays, stock router resolve-assignment, dynamic exits/Tailscale IPs, and Route A zero-E13 direct activation", async () => {
  const prevStdEnv = process.env.ROUTER_STANDARD_XUI_RUNTIME;
  const prevAutoPrepEnv = process.env.ROUTER_AUTO_PREPARE_ON_PROVISION;
  const prevDirectEnv = process.env.ROUTER_DIRECT_ACTIVATE_WITHOUT_RECEIVER;
  const prevMockEnv = process.env.TRAFFIC_ALLOW_LOCAL_MOCK;
  process.env.ROUTER_STANDARD_XUI_RUNTIME = "true";
  process.env.ROUTER_AUTO_PREPARE_ON_PROVISION = "true";
  process.env.ROUTER_DIRECT_ACTIVATE_WITHOUT_RECEIVER = "true";
  process.env.TRAFFIC_ALLOW_LOCAL_MOCK = "true";

  const rawTmp = mkdtempSync(join(tmpdir(), "nsp-prod-mc-e2e-"));
  const rootDir = realpathSync(rawTmp);
  chmodSync(rootDir, 0o700);

  const r1RealityKp = generateWireGuardKeyPair();
  const r2RealityKp = generateWireGuardKeyPair();
  const r1RealityPub = Buffer.from(r1RealityKp.publicKey, "base64").toString("base64url");
  const r2RealityPub = Buffer.from(r2RealityKp.publicKey, "base64").toString("base64url");
  const e1WgKp = generateWireGuardKeyPair();
  const e2WgKp = generateWireGuardKeyPair();
  const e3WgKp = generateWireGuardKeyPair();
  const e4WgKp = generateWireGuardKeyPair();

  const relay1 = await startUpstreamStandard3xUiRelay({
    inboundTag: "inbound-443",
    realityPublicKey: r1RealityPub,
    shortId: "a1b2c3d4",
    sni: "www.microsoft.com",
  });
  // Relay 2 simulates a brand-new freshly installed standard 3x-ui VPS:
  // - NO pre-edited :443 catch-all blackhole rule
  // - Only privateKey in streamSettings.realitySettings (auto-derives X25519 publicKey)
  // - NOT listed in router_xr30_runtime_master.relays (auto-discovered live during One-Click!)
  const relay2 = await startUpstreamStandard3xUiRelay({
    inboundTag: "inbound-443",
    realityPrivateKeyOnly: Buffer.from(r2RealityKp.privateKey, "base64").toString("base64url"),
    freshVanillaTemplateWithoutBlackhole: true,
    shortId: "e5f60718",
    sni: "www.apple.com",
  });

  const exit1 = await startManagedExitPeerServer({ hostId: 1, carrierExitId: 102, egressIp: "198.51.100.11", secondOctet: 201, serverPublicKey: e1WgKp.publicKey });
  const exit2 = await startManagedExitPeerServer({ hostId: 2, carrierExitId: 201, egressIp: "198.51.100.22", secondOctet: 202, serverPublicKey: e2WgKp.publicKey });
  const exit3 = await startManagedExitPeerServer({ hostId: 3, carrierExitId: 302, egressIp: "203.0.113.33", secondOctet: 203, serverPublicKey: e3WgKp.publicKey });
  const exit4 = await startManagedExitPeerServer({ hostId: 4, carrierExitId: 401, egressIp: "203.0.113.44", secondOctet: 204, serverPublicKey: e4WgKp.publicKey });

  // Jump management proxy (dispatches `/panel/api/router-peer` by exit Bearer token, mirroring R11 mgmt proxy) + synthetic Feishu API
  const jumpServer = createServer(async (req, res) => {
    const url = req.url ?? "/";
    if (url === "/panel/api/router-peer") {
      const authHdr = String(req.headers.authorization ?? "");
      const targetExit = [exit1, exit2, exit3, exit4].find((ex) => authHdr === `Bearer ${ex.apiToken}`);
      if (!targetExit) {
        return sendJson(res, 403, { success: false, msg: "unknown_exit_token_on_jump_proxy" });
      }
      const raw = await readBody(req);
      const upstream = await fetch(`${targetExit.baseUrl}/panel/api/router-peer`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: authHdr },
        body: raw,
      });
      const text = await upstream.text();
      res.writeHead(upstream.status, { "content-type": "application/json" });
      res.end(text);
      return;
    }
    sendJson(res, 200, {
      ok: true,
      code: 0,
      tenant_access_token: "t-prod-mc-synth",
      expire: 7200,
      data: { chat_menu_tree: { chat_menu_top_levels: [] } },
      path: url,
    });
  });
  await new Promise<void>((r) => jumpServer.listen(0, "127.0.0.1", r));
  const jumpBaseUrl = `http://127.0.0.1:${(jumpServer.address() as AddressInfo).port}`;

  let db: DatabaseConnection | null = null;
  let app: Awaited<ReturnType<typeof buildApp>> | null = null;

  try {
    // 1. Verify 10-year Device Direct TLS generator (`flash_and_enroll_xr30.py --gen-10yr-device-tls`)
    const tlsDir = join(rootDir, "tls-10yr");
    const tlsOut = JSON.parse(
      execFileSync(
        PYTHON_BIN,
        [
          "-I",
          "-B",
          join(LIVE_GUARDIAN_BIN, "flash_and_enroll_xr30.py"),
          "--gen-10yr-device-tls",
          tlsDir,
          "--tls-server-name",
          "device-auth.nsp.example.com",
        ],
        { encoding: "utf8" },
      ),
    ) as { ok: boolean; validityDays: number; leafSpkiPin: string; dates: string[] };
    assert.equal(tlsOut.ok, true);
    assert.equal(tlsOut.validityDays, 3650);
    assert.match(tlsOut.leafSpkiPin, /^sha256\/\//);
    assert.ok(tlsOut.dates.some((d) => d.includes("2036")), `expected 10-year expiry in 2036, got ${tlsOut.dates.join(" ")}`);

    // 2. Database + Trusted Runtime Master with non-Cartesian `relays` + `carriers` catalogs (4 exits, 2 relays!)
    const credsDir = join(rootDir, "creds");
    const stageCoreDir = join(rootDir, "stage-core");
    const stageSuppDir = join(rootDir, "stage-supp");
    const tenantsRoot = join(rootDir, "fnos-tenants");
    const fnosCredsRoot = join(rootDir, "fnos-creds");
    const stagingDir = join(rootDir, "fnos-staging");
    const workerDir = join(rootDir, "fnos-worker");
    const targetRoot1 = join(rootDir, "xr30-root-1");
    const targetRoot2 = join(rootDir, "xr30-root-2");
    for (const d of [credsDir, stageCoreDir, stageSuppDir, tenantsRoot, fnosCredsRoot, stagingDir, workerDir, targetRoot1, targetRoot2]) {
      mkdirSync(d, { recursive: true, mode: 0o700 });
      chmodSync(d, 0o700);
    }

    const opkgManifest = {
      kind: XR30_OPKG_MANIFEST_KIND,
      manifestId: "xr30-opkg-prod-mc-20261219",
      board: "cmcc,xr30-emmc",
      target: "mediatek/filogic",
      arch: "aarch64",
      kernelVersion: "6.12.108",
      distro: "Kwrt 09.23.2026",
      sourceHasPreconfiguredCustomerServices: false,
      provenance: {
        reviewedBy: "prod-mc-verifier",
        reviewRef: "opkg-review/xr30-prod-mc-20261219",
        reviewedAt: "2026-12-19T00:00:00.000Z",
        opkgOriginVerified: true,
        transportShaOnly: false,
      },
      artifacts: [
        { name: "xray", opkgPackage: "xray-core", installedPath: "/usr/bin/xray", sha256: sha256("syn-xray"), sizeBytes: 18_500_000 },
        { name: "wg", opkgPackage: "wireguard-tools", installedPath: "/usr/bin/wg", sha256: sha256("syn-wg"), sizeBytes: 120_000 },
        { name: "tc", opkgPackage: "tc-full", installedPath: "/usr/libexec/tc-full", sha256: sha256("syn-tc"), sizeBytes: 420_000 },
        { name: "sch_cake.ko", opkgPackage: "kmod-sched-cake", installedPath: "/lib/modules/6.12.108/sch_cake.ko", sha256: sha256("syn-cake"), sizeBytes: 58_000 },
        { name: "wireguard.ko", opkgPackage: "kmod-wireguard", installedPath: "/lib/modules/6.12.108/wireguard.ko", sha256: sha256("syn-wgko"), sizeBytes: 98_000 },
      ],
      syntheticTestOnly: true,
    };
    const manifestRaw = JSON.stringify(opkgManifest, null, 2) + "\n";
    const manifestPath = join(credsDir, "xr30_manifest.json");
    writePrivate0600(manifestPath, manifestRaw);

    // Notice: Relay 2 (198.18.0.12) AND Exits 3 & 4 (203.0.113.33 / 203.0.113.44) are intentionally OMITTED
    // from `router_xr30_runtime_master` to prove zero-JSON-edit live Reality + WG public key auto-discovery!
    writePrivate0600(
      join(credsDir, "router_xr30_runtime_master"),
      JSON.stringify(
        {
          manifestPath,
          manifestSha256: sha256(manifestRaw),
          stagingRoot: stageCoreDir,
          layout: { ...XR30_STANDARD_SAMPLE_WG_LAYOUT },
          defaultWanInterface: "eth1",
          defaultLiveClientCidr: "192.168.50.0/24",
          relays: [
            {
              host: "198.18.0.11",
              port: 443,
              serverName: "www.microsoft.com",
              realityPublicKey: r1RealityPub,
              shortId: "a1b2c3d4",
            },
          ],
          carriers: [
            { host: "198.51.100.11", port: 51820, serverPublicKey: e1WgKp.publicKey },
            { host: "198.51.100.22", port: 51820, serverPublicKey: e2WgKp.publicKey },
          ],
          standardProfile: {
            enabled: true,
            supplementStagingRoot: stageSuppDir,
            deviceLayout: {
              liveDnsVip: "10.99.255.53",
              liveGatewayIp: "192.168.50.1",
              fallbackGatewayIp: "192.168.1.1",
              clientTag: "prodmc",
              wanUpMbit: "21mbit",
              freshNewDeviceWlan: {
                enabled: true,
                freshNewDeviceScope: true,
                radioDevice: "radio1",
                uplinkPinnedByManager: true,
                liveSsidRef: "TK-Live-5G",
                dailySsidRef: "OpenWrt_5G",
              },
              passwall2Options: {
                probeIntervalSeconds: 20,
                approvedProbeUrl: "https://www.gstatic.com/generate_204",
                originalSharedLanProfile: {
                  enabled: true,
                  board: "cmcc,xr30-emmc",
                  passwall2Version: "26.9.16-r131",
                  ownerApprovedSharedLanProxy: true,
                  localhostProxyDisabled: true,
                  geoviewDisabled: true,
                  keepManagementAndTailscaleDirect: true,
                },
                noAppleRelay: {
                  enabled: true,
                  targetNode: "_blackhole",
                  approvedDomains: [
                    "domain:mask.icloud.com",
                    "domain:mask-h2.icloud.com",
                    "domain:mask-api.icloud.com",
                    "domain:doh.dns.apple.com",
                  ],
                },
              },
              tenantLocalFeatureAuthorizations: {
                wlanEnable: true,
                alert: true,
                passwall2GlobalSelection: true,
                recorder: true,
              },
            },
          },
        },
        null,
        2,
      ) + "\n",
    );
    const runtimeMasterProvider = loadTrustedXr30RuntimeMasterProvider(credsDir);

    for (const [idx, ex] of [exit1, exit2, exit3, exit4].entries()) {
      writePrivate0600(join(credsDir, `exit_${idx + 1}_token`), ex.apiToken + "\n");
    }
    const now0 = new Date();
    const nowIso = now0.toISOString();
    const writeResidentialInventoryDisk = (hostEntries: Array<{ hostId: number; carrierExitId: number; egressIp: string; srv: typeof exit1; ref: string }>) => {
      writePrivate0600(
        join(credsDir, "router_residential_inventory"),
        JSON.stringify(
          {
            allowLocalLoopback: true,
            maxJumpVerificationAgeMs: 7 * 24 * 3600 * 1000,
            approvedManagementJump: {
              jumpId: "r11-jump",
              label: "R11 Jump",
              transportMode: "authorized_management_http_proxy",
              managementBaseUrl: jumpBaseUrl,
              verifiedEgressIp: "198.18.99.11",
              verifiedAt: nowIso,
              jumpReachable: true,
            },
            hosts: hostEntries.map((h) => ({
              hostId: h.hostId,
              carrierExitId: h.carrierExitId,
              egressIp: h.egressIp,
              authoritativeRegion: "US",
              managementBaseUrl: h.hostId === 3 ? jumpBaseUrl : h.srv.baseUrl,
              managementApiTokenRef: h.ref,
              managementWhitelist: {
                jumpId: "r11-jump",
                whitelistSourceId: `fw-${h.hostId}`,
                whitelistSourceVerified: true,
                whitelistEntryId: `entry-${h.hostId}`,
                whitelistedEgressIp: "198.18.99.11",
                whitelistApproved: true,
                whitelistVerifiedAt: nowIso,
                expectedTransportMode: "authorized_management_http_proxy",
                expectedManagementBaseUrl: jumpBaseUrl,
              },
              approvedSlots: h.srv.slots,
            })),
          },
          null,
          2,
        ) + "\n",
      );
    };
    // Initially start auth-service with ONLY E1 & E2 in router_residential_inventory; E3 & E4 will be added at runtime with ZERO restart!
    writeResidentialInventoryDisk([
      { hostId: 1, carrierExitId: 102, egressIp: "198.51.100.11", srv: exit1, ref: "exit_1_token" },
      { hostId: 2, carrierExitId: 201, egressIp: "198.51.100.22", srv: exit2, ref: "exit_2_token" },
    ]);
    const managedInventory = loadTrustedResidentialInventory(credsDir);

    db = initializeDatabase(join(rootDir, "prod-mc.sqlite"));
    const adminId = insertAuthenticationUser(db, {
      email: "admin@nsp.example.com",
      passwordHash: "$argon2id$v=19$m=65536,t=3,p=1$abcdefgh$abcdefgh",
      status: "active",
      role: "admin",
    });
    const session = createAdminSession(db, adminId, now0);

    // Seed 2 shared relays (R1=id 1, R2=id 2) + 4 US residential exit hosts (E1+E2 for Order 1, E3+E4 for Order 2)
    const insertRelay = (code: string, ip: string, relay: UpstreamStandard3xUiMock) => {
      const uEnc = encryptTrafficSecret(relay.baseUrl, "xui_node_url", code.toLowerCase(), DELIVERY_KEYRING);
      const tEnc = encryptTrafficSecret(relay.apiToken, "xui_node_token", code.toLowerCase(), DELIVERY_KEYRING);
      return Number(
        db!
          .prepare(
            `INSERT INTO xui_nodes (
               code, label, region, relay_ip, public_host, billing_multiplier, is_enabled,
               url_key_version, url_nonce, url_ciphertext, url_tag,
               token_key_version, token_nonce, token_ciphertext, token_tag,
               last_synced_at, last_sync_status, created_at, updated_at
             ) VALUES (?, ?, 'HK', ?, ?, 2, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'ok', ?, ?)`,
          )
          .run(
            code,
            code.toUpperCase(),
            ip,
            ip,
            uEnc.keyVersion,
            uEnc.nonce,
            uEnc.ciphertext,
            uEnc.tag,
            tEnc.keyVersion,
            tEnc.nonce,
            tEnc.ciphertext,
            tEnc.tag,
            nowIso,
            nowIso,
            nowIso,
          ).lastInsertRowid,
      );
    };
    const r1Id = insertRelay("dmit-r1", "198.18.0.11", relay1);
    const r2Id = insertRelay("dmit-r2", "198.18.0.12", relay2);

    const seedExitPair = (hostId: number, dailyId: number, carrierId: number, ip: string, label: string, isPrimaryCapable: boolean) => {
      db!.prepare(
        `INSERT INTO residential_exit_hosts (
           id, host_key, label, region, isp, primary_ip, source_type, created_at, updated_at
         ) VALUES (?, ?, ?, 'US', 'AT&T Fiber', ?, 'managed_host', ?, ?)`,
      ).run(hostId, `host-${hostId}`, label, ip, nowIso, nowIso);
      if (isPrimaryCapable) {
        const exitKey = `exit-daily-${hostId}:51828`;
        const sEnc = encryptTrafficSecret(JSON.stringify({ username: "u", password: "p" }), "res_exit_cred", exitKey, DELIVERY_KEYRING);
        db!.prepare(
          `INSERT INTO residential_exits (
             id, exit_key, host_id, label, region, isp, exit_class, protocol,
             connect_host, connect_port, egress_ip,
             cred_key_version, cred_nonce, cred_ciphertext, cred_tag,
             allocation_mode, max_accounts, purity_status, health_status, last_probed_at, created_at, updated_at
           ) VALUES (?, ?, ?, ?, 'US', 'AT&T Fiber', 'proxy', 'socks', ?, 51828, ?, ?, ?, ?, ?, 'exclusive', 1, 'clean', 'ok', ?, ?, ?)`,
        ).run(dailyId, exitKey, hostId, `${label}-Daily`, `e${hostId}-proxy.nsp.example.test`, ip, sEnc.keyVersion, sEnc.nonce, sEnc.ciphertext, sEnc.tag, nowIso, nowIso, nowIso);
      }
      db!.prepare(
        `INSERT INTO residential_exits (
           id, exit_key, host_id, label, region, isp, exit_class, protocol,
           connect_host, connect_port, egress_ip,
           allocation_mode, max_accounts, purity_status, health_status, last_probed_at, created_at, updated_at
         ) VALUES (?, ?, ?, ?, 'US', 'AT&T Fiber', 'wg_carrier', 'freedom_redirect', ?, 51820, ?, 'exclusive', 1, 'clean', 'ok', ?, ?, ?)`,
      ).run(carrierId, `exit-wg-${hostId}`, hostId, `${label}-WG`, ip, ip, nowIso, nowIso, nowIso);
    };
    seedExitPair(1, 101, 102, "198.51.100.11", "US-LA-E1", true);
    seedExitPair(2, 0, 201, "198.51.100.22", "US-LA-E2", false);
    seedExitPair(3, 301, 302, "203.0.113.33", "US-LA-E3", true);
    seedExitPair(4, 0, 401, "203.0.113.44", "US-LA-E4", false);

    // 3. Build HttpXuiClient in STANDARD 3x-ui mode + Route A zero-E13 runtime!
    const xuiClient = createAuthTrafficXuiClient(
      { nodeEnv: "test", host: "127.0.0.1" },
      {
        managedResidentialInventory: managedInventory,
        deviceKeyPairingEnabled: true,
        verifyManagementJumpLive: async () => ({
          reachable: true,
          observedJumpId: "r11-jump",
          observedBaseUrl: jumpBaseUrl,
          observedEgressIp: "198.18.99.11",
        }),
      },
      (nodeId) => readRouterMeterAuth(db!, DELIVERY_KEYRING, nodeId),
      db,
    );

    // Intentionally leave R1 with ZERO pre-seeded poll ticks (cold-start auth-service!) and prime R2 via /nodes/:id/test!

    // 4. Configure Stage2/3 local fnOS signing & dynamic multi-exit 4-end SSH transport
    const authSignKp = generateKeyPairSync("ed25519");
    const fnosReceiptKp = generateKeyPairSync("ed25519");
    const authSignPrivPem = authSignKp.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    const authSignPubPem = authSignKp.publicKey.export({ type: "spki", format: "pem" }).toString();
    const fnosReceiptPrivPem = fnosReceiptKp.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    const fnosReceiptPubPem = fnosReceiptKp.publicKey.export({ type: "spki", format: "pem" }).toString();

    const trustKeysFile = join(rootDir, "deploy_trust_keys.json");
    const deployLedgerFile = join(rootDir, "deploy_ledger.json");
    const routesFile = join(rootDir, "shared_menu_routes.json");
    const workerRoutesFile = join(workerDir, "worker_gateway_routes.json");
    const receiptKeyFile = join(rootDir, "fnos_receipt.key");
    const sshIdFile = join(rootDir, "id_ed25519_mock");
    const sshKhFile = join(rootDir, "known_hosts_mock");
    writePrivate0600(
      trustKeysFile,
      JSON.stringify(
        {
          schema_version: 1,
          kind: "xr30_fnos_deploy_trust_keys_v1",
          env: "prod-mc-test",
          receiver_id: "fnos-prod-1",
          keys: { "auth-k1": { status: "active", public_key_pem: authSignPubPem } },
        },
        null,
        2,
      ) + "\n",
    );
    writePrivate0600(receiptKeyFile, fnosReceiptPrivPem);
    writePrivate0600(
      workerRoutesFile,
      JSON.stringify(
        {
          schema_version: 1,
          kind: "xr30_worker_gateway_routes_v1",
          env: "prod-mc-test",
          receiver_id: "fnos-prod-1",
          listen_ip: "127.0.0.1",
          listen_port: 28462,
          routes: {},
        },
        null,
        2,
      ) + "\n",
    );
    writePrivate0600(sshIdFile, "mock-key\n");
    writePrivate0600(sshKhFile, "mock-kh\n");

    const observedFourEndSshCalls: Array<{ host: string; cid: string; role: string }> = [];
    const sshTestExecutor: Stage2RemoteSshExecutor = async ({ argv, stdinJson }) => {
      const req = JSON.parse(stdinJson) as Record<string, unknown>;
      const targetArg = argv.find((a) => a.startsWith("root@")) ?? "";
      const host = targetArg.replace(/^root@/, "");
      observedFourEndSshCalls.push({
        host,
        cid: String(req.client_id ?? ""),
        role: String(req.role ?? ""),
      });
      return {
        exitCode: 0,
        stdout:
          JSON.stringify({
            ok: true,
            role: req.role,
            client_id: req.client_id,
            order_scope: req.order_scope,
            config_sha256: req.config_sha256,
          }) + "\n",
        stderr: "",
      };
    };

    const mkNodeSpec = (alias: string, host: string, cmd: string, isExit: boolean) => ({
      sshAlias: alias,
      sshUser: "root",
      sshHost: host,
      sshPort: 22,
      expectedHostKeySha256: "a".repeat(64),
      identityFilePath: sshIdFile,
      knownHostsFilePath: sshKhFile,
      registerTenantCommand: cmd,
      remoteConfigDir: "/etc/nsp-outer-ro/tenants.d",
      ...(isExit
        ? { authoritativeRegion: "US", requiredJumpAlias: "r11-jump", expectedWgIf: "nspxr30wg" }
        : { remoteDbPath: "/etc/x-ui/x-ui.db" }),
    });

    const stage2Runtime: Stage2LocalDeployRuntimeConfig = {
      env: "prod-mc-test",
      receiverId: "fnos-prod-1",
      signingKeyId: "auth-k1",
      signingPrivateKeyPem: authSignPrivPem,
      trustedReceiptKeys: { "fnos-r1": { publicKeyPem: fnosReceiptPubPem, status: "active" } },
      pythonBin: PYTHON_BIN,
      onboardScriptPath: join(LIVE_GUARDIAN_BIN, "onboard_vip_customer.py"),
      botScriptPath: join(LIVE_GUARDIAN_BIN, "feishu_ws_bot.py"),
      dispatcherScriptPath: join(LIVE_GUARDIAN_BIN, "feishu_menu_dispatcher.py"),
      tenantsRoot,
      credsRoot: fnosCredsRoot,
      stagingDir,
      routesFile,
      trustKeysFile,
      deployLedgerFile,
      workerSocketDir: join(workerDir, "sockets"),
      publicMenuBaseUrl: "https://menu.nsp.example.com",
      receiptSigningKeyFile: receiptKeyFile,
      receiptSigningKeyId: "fnos-r1",
      feishuApiBase: `${jumpBaseUrl}/feishu-mock`,
      syntheticLoopbackFeishu: true,
      workerRoutesFile,
      workerDispatcherScriptPath: join(LIVE_GUARDIAN_BIN, "xr30_worker_dispatcher.py"),
      workerFnosEndpoint: "http://100.99.104.108:28462",
      allowOfflineLoopbackTest: true,
      autoProgressionIntervalMs: 30_000, // driven explicitly in test for determinism
      fourEndRemoteTransport: {
        fnosOuterSshConfigPath: join(rootDir, "outer_ssh_cfg"),
        fnosOuterKnownHostsPath: join(rootDir, "outer_kh"),
        jumpHosts: {
          "r11-jump": {
            sshUser: "root",
            sshHost: "198.18.99.11",
            sshPort: 22,
            identityFilePath: sshIdFile,
            knownHostsFilePath: sshKhFile,
            expectedHostKeySha256: "b".repeat(64),
          },
        },
        nodes: {
          R1: mkNodeSpec("dmit-r1", "198.18.0.11", "register-r1", false),
          R2: mkNodeSpec("dmit-r2", "198.18.0.12", "register-r2", false),
          E1: mkNodeSpec("us-e1", "198.51.100.11", "register-e1", true),
          E2: mkNodeSpec("us-e2", "198.51.100.22", "register-e2", true),
        },
        relaysByNodeId: {
          [String(r1Id)]: mkNodeSpec("dmit-r1", "198.18.0.11", "register-r1", false),
          [String(r2Id)]: mkNodeSpec("dmit-r2", "198.18.0.12", "register-r2", false),
        },
        exitsByHostId: {
          "1": mkNodeSpec("us-e1", "198.51.100.11", "register-e1", true),
          "2": mkNodeSpec("us-e2", "198.51.100.22", "register-e2", true),
          "3": mkNodeSpec("us-e3", "203.0.113.33", "register-e1", true),
          "4": mkNodeSpec("us-e4", "203.0.113.44", "register-e2", true),
        },
        testExecutor: sshTestExecutor,
      },
    };

    const routeATrialRuntime = createLocalTrialRuntime(
      db,
      xuiClient,
      (nodeId) => readRouterMeterAuth(db!, DELIVERY_KEYRING, nodeId),
      () => new Date(),
      undefined, // ZERO E13 independent receiver!
      { directActivationWithoutReceiver: true },
    );

    const builtApp = buildApp({
      auth: {
        database: db,
        nodeEnv: "production",
        tokenHmacKeyring: TOKEN_KEYRING,
        rateLimitKeyring: TOKEN_KEYRING,
        csrfSigningKey: CSRF_KEY,
      },
      trafficAdmin: {
        database: db,
        nodeEnv: "production",
        allowLocalLoopback: true,
        tokenHmacKeyring: TOKEN_KEYRING,
        encKeyring: DELIVERY_KEYRING,
        deliveryEncKeyring: DELIVERY_KEYRING,
        csrfSigningKey: CSRF_KEY,
        publicWebOrigin: "https://nsp.example.com",
        xuiClient,
        managedResidentialInventory: managedInventory,
        stage2Delivery: stage2Runtime,
        routerOnboarding: {
          runtime: routeATrialRuntime,
          prepareDeviceBundle: prepareRouterDevicePreflightBundle,
          deviceKeyPairingEnabled: true,
          xr30RuntimeMasterProvider: runtimeMasterProvider,
          authorizeDeviceTransport: authorizeRouterDeviceAuthenticatedTransport({
            allowReverseProxyLoopback: true,
          }),
        },
      },
    });
    app = builtApp;
    await builtApp.ready();

    const adminHeaders = {
      cookie: session.cookie,
      "x-csrf-token": session.csrfToken,
    };

    // Clicking "测试连接" once on a newly added empty 3x-ui relay immediately primes routingEvidence='ready'!
    const testR2Res = await builtApp.inject({
      method: "POST",
      url: `/api/admin/traffic/nodes/${r2Id}/test`,
      headers: adminHeaders,
      payload: {},
    });
    assert.equal(testR2Res.statusCode, 200, testR2Res.body);
    assert.equal(testR2Res.json().ok, true);

    // 5. Warehouse pre-flashes 2 XR30 stock routers & 2 Feishu bots BEFORE any customer order exists!
    const dev1Id = randomUUID();
    const dev1Token = randomBytes(32).toString("hex");
    const dev1WorkerKp = generateWireGuardKeyPair();
    const dev2Id = randomUUID();
    const dev2Token = randomBytes(32).toString("hex");
    const dev2WorkerKp = generateWireGuardKeyPair();

    for (const [devId, lbl, tok, wkp, tsIp] of [
      [dev1Id, "XR30-Warehouse-01", dev1Token, dev1WorkerKp, "100.115.89.17"],
      [dev2Id, "XR30-Warehouse-02", dev2Token, dev2WorkerKp, "100.115.89.18"],
    ] as const) {
      const invRes = await builtApp.inject({
        method: "POST",
        url: "/api/admin/traffic/xr30-inventory",
        headers: adminHeaders,
        payload: {
          deviceId: devId,
          label: lbl,
          deviceCommitment: sha256(tok),
          deviceWorkerKexPublicKey: wkp.publicKey,
          tailscaleIp: tsIp,
        },
      });
      assert.equal(invRes.statusCode, 200, invRes.body);
      assert.equal(invRes.json().device.tailscaleIp, tsIp);
    }

    const app1Sha = sha256("cli_prod_bot_1");
    const app2Sha = sha256("cli_prod_bot_2");
    writePrivate0600(
      join(fnosCredsRoot, `feishu_app_${app1Sha.slice(0, 16)}.secret.json`),
      JSON.stringify({ app_id: "cli_prod_bot_1", app_secret: "sec_mock_1" }) + "\n",
    );
    const bot1Res = await builtApp.inject({
      method: "POST",
      url: "/api/admin/traffic/feishu-apps",
      headers: adminHeaders,
      payload: {
        appIdSha256: app1Sha,
        botName: "VIP专线管家一号",
        enterpriseTenantKey: "ent_nsp_prod",
        adminOpenIds: ["ou_admin_engineer_01"],
        credRef: `feishu_app_${app1Sha.slice(0, 16)}.secret.json`,
      },
    });
    assert.equal(bot1Res.statusCode, 200, bot1Res.body);

    // Bot #2 enrolled via 1-Click Web UI payload `{ botName, appId, appSecret }` -> auto-stages 0600 into fnOS `_pool/` & inherits adminOpenIds!
    const bot2Res = await builtApp.inject({
      method: "POST",
      url: "/api/admin/traffic/feishu-apps",
      headers: adminHeaders,
      payload: {
        botName: "VIP专线管家二号",
        appId: "cli_prod_bot_2",
        appSecret: "sec_oneclick_bot_2_secret",
      },
    });
    assert.equal(bot2Res.statusCode, 200, bot2Res.body);
    assert.equal(bot2Res.json().feishuApp.appIdSha256, app2Sha);
    assert.equal(bot2Res.json().feishuApp.enterpriseTenantKey, "ent_nsp_prod");
    assert.equal(bot2Res.json().stagedOnFnos, true);
    assert.equal(bot2Res.body.includes("sec_oneclick_bot_2_secret"), false, "appSecret must never leak in API response");
    assert.equal(
      JSON.parse(readFileSync(join(fnosCredsRoot, "_pool", `feishu_app_${app2Sha.slice(0, 16)}.secret.json`), "utf8")).app_id,
      "cli_prod_bot_2",
    );

    // Before order creation, pre-flashed stock router querying `/api/router-deliveries/resolve-assignment` over public HTTPS proxy gets `{ assigned: false }`
    const preAssignRes = await builtApp.inject({
      method: "POST",
      url: "/api/router-deliveries/resolve-assignment",
      remoteAddress: "127.0.0.1",
      headers: {
        authorization: `Bearer ${dev1Token}`,
        "x-forwarded-proto": "https",
      },
      payload: { deviceId: dev1Id },
    });
    assert.equal(preAssignRes.statusCode, 200, preAssignRes.body);
    assert.equal(preAssignRes.json().assigned, false);

    // Wrong token is strictly rejected 403
    const badTokenRes = await app.inject({
      method: "POST",
      url: "/api/router-deliveries/resolve-assignment",
      remoteAddress: "127.0.0.1",
      headers: {
        authorization: `Bearer ${"f".repeat(64)}`,
        "x-forwarded-proto": "https",
      },
      payload: { deviceId: dev1Id },
    });
    assert.equal(badTokenRes.statusCode, 403);

    // Helper that simulates customer plugging in pre-flashed XR30 at home + external Feishu group claim -> verifies Route A direct activation!
    const completeCustomerOnboarding = async (params: {
      readonly orderIdx: number;
      readonly primaryExitId: number;
      readonly standbyExitId: number;
      readonly primaryExitIp: string;
      readonly standbyExitIp: string;
      readonly devId: string;
      readonly devToken: string;
      readonly devWorkerKp: { privateKey: string; publicKey: string };
      readonly expectedTsIp: string;
      readonly appSha: string;
      readonly targetRoot: string;
      readonly claimGroupAfterRouterActive?: boolean;
    }) => {
      // Refresh relay poll evidence right before one-click
      const tickMs = Date.now();
      for (const [nid, rSrv] of [
        [r1Id, relay1],
        [r2Id, relay2],
      ] as const) {
        const inbs = await xuiClient.listInbounds({ baseUrl: rSrv.baseUrl, apiToken: rSrv.apiToken });
        recordNodePollEvidence(db!, nid, inbs, tickMs - 15_000);
        recordNodePollEvidence(db!, nid, inbs, tickMs);
      }

      // A) Single click on `/api/admin/traffic/one-click-provision` (auto-prepares 3x-ui outbounds/routes + /30 slots!)
      const ocRes = await builtApp.inject({
        method: "POST",
        url: "/api/admin/traffic/one-click-provision",
        headers: adminHeaders,
        payload: {
          mode: "new_account",
          preset: "router_wg_live",
          exitSource: "pool",
          nodeIds: [r1Id, r2Id],
          exitId: params.primaryExitId,
          displayName: `TikTok美区客户-${params.orderIdx}`,
          monthlyQuotaBytes: 500 * 1024 * 1024 * 1024,
          cycleDays: 30,
          inventoryDeviceId: params.devId,
          feishuAppIdSha256: params.appSha,
          routerTopology: {
            requestId: randomUUID(),
            primaryRelayId: r1Id,
            secondaryRelayId: r2Id,
            primaryExitId: params.primaryExitId,
            standbyExitId: params.standbyExitId,
            confirmedIps: {
              primaryRelay: "198.18.0.11",
              secondaryRelay: "198.18.0.12",
              primaryExit: params.primaryExitIp,
              standbyExit: params.standbyExitIp,
            },
          },
        },
      });
      assert.equal(ocRes.statusCode, 200, `Order #${params.orderIdx} one-click failed: ${ocRes.body}`);
      const ocJson = ocRes.json();
      const accountId = ocJson.account.id as number;
      const cid = `xr30-c${accountId}`;
      assert.ok(ocJson.stage2OneTimeClaimCommand, "expected one-time Feishu claim command");

      // Verify per-device Tailscale IP landed in fnOS `worker_gateway_routes.json`!
      const wRoutes = JSON.parse(readFileSync(workerRoutesFile, "utf8")) as {
        routes: Record<string, { allowed_xr30_ip: string }>;
      };
      assert.equal(wRoutes.routes[cid]?.allowed_xr30_ip, params.expectedTsIp);

      // B) Boxed stock XR30 boots at customer's home and calls `/api/router-deliveries/resolve-assignment`
      const resolveRes = await app!.inject({
        method: "POST",
        url: "/api/router-deliveries/resolve-assignment",
        remoteAddress: "127.0.0.1",
        headers: {
          authorization: `Bearer ${params.devToken}`,
          "x-forwarded-proto": "https",
        },
        payload: { deviceId: params.devId },
      });
      assert.equal(resolveRes.statusCode, 200, resolveRes.body);
      const resolved = resolveRes.json() as {
        assigned: boolean;
        deliveryId: string;
        generation: number;
        configurationVersion: string;
      };
      assert.equal(resolved.assigned, true);

      const devHeaders = {
        authorization: `Bearer ${params.devToken}`,
        "x-forwarded-proto": "https",
      };

      // C) Device runs `claim` + X25519 3-WG + Worker PoP (`receipt`)
      const claimRes = await app!.inject({
        method: "POST",
        url: `/api/router-deliveries/${resolved.deliveryId}/claim`,
        remoteAddress: "127.0.0.1",
        headers: devHeaders,
        payload: {},
      });
      assert.equal(claimRes.statusCode, 200, claimRes.body);
      const claimDoc = claimRes.json();

      const k1 = generateWireGuardKeyPair();
      const kPrb = generateWireGuardKeyPair();
      const k2 = generateWireGuardKeyPair();
      const wgPop = createWireGuardKeyPossessionProof({
        scope: {
          deviceId: params.devId,
          deliveryId: resolved.deliveryId,
          generation: resolved.generation,
          configurationVersion: resolved.configurationVersion,
          bundleSha256: claimDoc.sha256,
          challenge: claimDoc.challenge,
        },
        serverPublicKey: claimDoc.keyPairingChallenge.serverPublicKey,
        workerKexServerPublicKey: claimDoc.keyPairingChallenge.workerKexChallenge.serverPublicKey,
        keyPairs: {
          e1_business: k1,
          e1_probe: kPrb,
          e2_business: k2,
        },
        workerKexKeyPair: params.devWorkerKp,
      });

      const popRes = await builtApp.inject({
        method: "POST",
        url: `/api/router-deliveries/${resolved.deliveryId}/receipt`,
        remoteAddress: "127.0.0.1",
        headers: devHeaders,
        payload: {
          kind: "preflight",
          deviceId: params.devId,
          generation: resolved.generation,
          configurationVersion: resolved.configurationVersion,
          bundleSha256: claimDoc.sha256,
          challenge: claimDoc.challenge,
          wgKeyPairing: wgPop,
          legs: [],
        },
      });
      assert.equal(popRes.statusCode, 200, popRes.body);

      // D) Device fetches & acknowledges 7+18 bundles
      const b7Res = await builtApp.inject({
        method: "POST",
        url: `/api/router-deliveries/${resolved.deliveryId}/staged-bundle`,
        remoteAddress: "127.0.0.1",
        headers: devHeaders,
        payload: {},
      });
      assert.equal(b7Res.statusCode, 200, b7Res.body);
      const b7 = b7Res.json();

      const b18Res = await builtApp.inject({
        method: "POST",
        url: `/api/router-deliveries/${resolved.deliveryId}/standard-bundle`,
        remoteAddress: "127.0.0.1",
        headers: devHeaders,
        payload: {},
      });
      assert.equal(b18Res.statusCode, 200, b18Res.body);
      const b18 = b18Res.json();

      const secretsDir = join(params.targetRoot, "etc/nsp-secrets");
      mkdirSync(secretsDir, { recursive: true, mode: 0o700 });
      chmodSync(params.targetRoot, 0o700);
      chmodSync(secretsDir, 0o700);
      writePrivate0600(join(secretsDir, "wg0.key"), k1.privateKey + "\n");
      writePrivate0600(join(secretsDir, "wg_probe.key"), kPrb.privateKey + "\n");
      writePrivate0600(join(secretsDir, "wg1.key"), k2.privateKey + "\n");
      writePrivate0600(join(secretsDir, "worker_x25519.key"), params.devWorkerKp.privateKey + "\n");
      writePrivate0600(join(secretsDir, "live-wlan-psk.env"), "LIVE_PSK=StrongPass1234\nDAILY_PSK=StrongPass5678\n");
      writePrivate0600(join(secretsDir, "wg-roam-alert.webhook"), "https://100.99.104.108:28473/alert\n");

      const applied = applyXr30StandardSampleToTargetRoot({
        targetRoot: params.targetRoot,
        coreBundle: {
          deliveryId: b7.deliveryId,
          deviceId: b7.deviceId,
          generation: b7.generation,
          configurationVersion: b7.configurationVersion,
          masterSha256: runtimeMasterProvider.master.masterSha256,
          stageBundleSha256: b7.stageBundleSha256,
          files: b7.files,
        },
        supplementBundle: b18,
        localCommandAdapter: () => undefined,
        useOrderBoundAuthorizations: true,
      });
      assert.equal(applied.status, "applied_durable_ready_pending_independent_six");

      const ack7 = await builtApp.inject({
        method: "POST",
        url: `/api/router-deliveries/${resolved.deliveryId}/staged-ack`,
        remoteAddress: "127.0.0.1",
        headers: devHeaders,
        payload: {
          deviceId: params.devId,
          generation: resolved.generation,
          configurationVersion: resolved.configurationVersion,
          stageBundleSha256: b7.stageBundleSha256,
          deliveryNonce: b7.deliveryNonce,
          outcome: "applied_local_verified",
          fileDigests: Object.fromEntries(b7.files.map((f: { relativePath: string; sha256: string }) => [f.relativePath, f.sha256])),
          systemUntouched: true,
          rolledBack: false,
          evidenceOrigin: "local_isolated_consumer",
        },
      });
      assert.equal(ack7.statusCode, 200, ack7.body);

      const ack18 = await builtApp.inject({
        method: "POST",
        url: `/api/router-deliveries/${resolved.deliveryId}/standard-ack`,
        remoteAddress: "127.0.0.1",
        headers: devHeaders,
        payload: {
          deviceId: params.devId,
          generation: resolved.generation,
          configurationVersion: resolved.configurationVersion,
          stageBundleSha256: b7.stageBundleSha256,
          supplementBundleSha256: b18.supplementBundleSha256,
          orderBindingCommitment: b18.orderBindingCommitment,
          deliveryNonce: b18.deliveryNonce,
          outcome: applied.status,
          supplementFileDigests: applied.supplementFileDigests,
          bootAutonomousWithoutMac: applied.bootAutonomousWithoutMac,
          protectedPathsUntouched: true,
          tailscaleAndNftUntouched: true,
          localSecretsPresence: applied.localSecretsPresence,
          pendingLocalSecretFunctions: applied.pendingLocalSecretFunctions,
          enabledOwnedServices: applied.enabledOwnedServices,
          rolledBack: false,
          evidenceOrigin: "local_isolated_consumer",
        },
      });
      assert.equal(ack18.statusCode, 200, ack18.body);

      const waitForRouterActive = async () => {
        let phase = "";
        for (let i = 0; i < 25; i++) {
          const ov = await app!.inject({
            method: "GET",
            url: "/api/admin/traffic/overview",
            headers: { cookie: session.cookie },
          });
          const acct = ov.json().accounts.find((a: { id: number }) => a.id === accountId);
          phase = acct?.routerDelivery?.phase ?? "";
          if (phase === "active") break;
          await new Promise((r) => setTimeout(r, 120));
        }
        assert.equal(phase, "active", `Expected Customer #${params.orderIdx} to reach 'active' automatically without E13, got '${phase}'`);
      };

      // If customer plugs in router at home BEFORE pulling bot into external Feishu group,
      // router MUST still auto-activate immediately with full internet (6 Xray lanes + 3 WG peers)!
      if (params.claimGroupAfterRouterActive) {
        await waitForRouterActive();
      }

      // E) External Feishu group claim receipt arrives (either before or AFTER router activation!)
      const chatSha = sha256(`oc_external_vip_group_${params.orderIdx}`);
      const claimerSha = sha256("ou_admin_engineer_01");
      const claimedAtCst = "2026-12-19 09:30:00";
      const menuItems = ["menu-live", "menu-speed", "menu-diag"];
      const receiptFields = {
        key_id: "fnos-r1",
        env: "prod-mc-test",
        receiver_id: "fnos-prod-1",
        account_id: accountId,
        delivery_id: resolved.deliveryId,
        generation: resolved.generation,
        revision: 1,
        client_id: cid,
        app_id_sha256: params.appSha,
        chat_id_sha256: chatSha,
        claimed_by_open_id_sha256: claimerSha,
        claimed_at_cst: claimedAtCst,
        group_menu_status: "synced" as const,
        group_menu_item_ids: menuItems,
        activated: false,
      };
      const sigB64 = cryptoSign(null, buildGroupClaimReceiptSigningPayload(receiptFields), fnosReceiptKp.privateKey).toString("base64");

      const gCfgPath = join(tenantsRoot, cid, "config", "guardian_config.json");
      const gDoc = JSON.parse(readFileSync(gCfgPath, "utf8")) as Record<string, unknown>;
      const vips = gDoc.vip_customers as Record<string, Record<string, unknown>>;
      vips[cid]!.vip_chat_id_sha256 = chatSha;
      vips[cid]!.group_claim_state = "active_bound";
      vips[cid]!.group_menu_status = "synced";
      vips[cid]!.group_menu_item_ids = menuItems;
      vips[cid]!.claimed_by_open_id_sha256 = claimerSha;
      vips[cid]!.claimed_at_cst = claimedAtCst;
      writePrivate0600(gCfgPath, `${JSON.stringify(gDoc, null, 2)}\n`);

      const recHttp = await builtApp.inject({
        method: "POST",
        url: "/api/admin/traffic/live-guardian/claim-receipt",
        payload: {
          schema_version: 1,
          kind: "xr30_fnos_group_claim_receipt_v1",
          ...receiptFields,
          signature_b64: sigB64,
        },
      });
      assert.equal(recHttp.statusCode, 200, recHttp.body);

      if (!params.claimGroupAfterRouterActive) {
        await waitForRouterActive();
      } else {
        // Verify post-activation Feishu claim sync updated stage3Continuation.completedSteps & cleared incompleteItems!
        let claimSynced = false;
        for (let i = 0; i < 15; i++) {
          const ov = await builtApp.inject({
            method: "GET",
            url: "/api/admin/traffic/overview",
            headers: { cookie: session.cookie },
          });
          const acct = ov.json().accounts.find((a: { id: number }) => a.id === accountId);
          const s2Summary = acct?.routerDelivery?.stage2Delivery;
          if (
            s2Summary?.claimStatus === "active_bound" &&
            s2Summary?.groupMenuStatus === "synced" &&
            s2Summary?.stage3Continuation?.incompleteItems?.length === 0 &&
            s2Summary?.stage3Continuation?.completedSteps?.includes("feishu_group_claim_3_menus")
          ) {
            claimSynced = true;
            break;
          }
          await new Promise((r) => setTimeout(r, 120));
        }
        assert.equal(claimSynced, true, "Expected post-activation external Feishu group claim to sync cleanly into stage3Continuation");
      }
      return { accountId, cid, resolved };
    };

    // 6. Onboard Customer #1 on (R1, R2, E1, E2)
    const cust1 = await completeCustomerOnboarding({
      orderIdx: 1,
      primaryExitId: 101,
      standbyExitId: 201,
      primaryExitIp: "198.51.100.11",
      standbyExitIp: "198.51.100.22",
      devId: dev1Id,
      devToken: dev1Token,
      devWorkerKp: dev1WorkerKp,
      expectedTsIp: "100.115.89.17",
      appSha: app1Sha,
      targetRoot: targetRoot1,
    });

    assert.equal(relay1.clients.size, 3);
    assert.equal([...relay1.clients.values()].every((c) => c.enable === true), true);
    assert.equal(exit1.peersByClientIp.size, 2); // e1_business + e1_probe
    assert.equal(exit2.peersByClientIp.size, 1); // e2_business

    // 7. Dynamically add brand-new US residential servers E3 & E4 to `router_residential_inventory` on disk
    // WITHOUT restarting `app` (`auth-service`), then onboard Customer #2 on shared R1 & R2 + hot-added E3 & E4!
    await new Promise((r) => setTimeout(r, 20));
    writeResidentialInventoryDisk([
      { hostId: 1, carrierExitId: 102, egressIp: "198.51.100.11", srv: exit1, ref: "exit_1_token" },
      { hostId: 2, carrierExitId: 201, egressIp: "198.51.100.22", srv: exit2, ref: "exit_2_token" },
      { hostId: 3, carrierExitId: 302, egressIp: "203.0.113.33", srv: exit3, ref: "exit_3_token" },
      { hostId: 4, carrierExitId: 401, egressIp: "203.0.113.44", srv: exit4, ref: "exit_4_token" },
    ]);
    // Configure E4 (id=401) as a shared hot-standby carrier (max_accounts=16) already backing up 3 other accounts,
    // proving shared hot-standby scales beyond the legacy 3-account cap without forcing 1:1 standby server purchases!
    db.prepare("UPDATE residential_exits SET allocation_mode = 'shared', max_accounts = 16 WHERE id = 401").run();
    for (const priorIdx of [1, 2, 3]) {
      const priorAcctId = Number(
        db.prepare(
          `INSERT INTO traffic_accounts (
             account_key, display_name, status, monthly_quota_bytes, extra_quota_bytes,
             cycle_days, cycle_started_at, created_at, updated_at
           ) VALUES (?, ?, 'active', 0, 0, 30, ?, ?, ?)`,
        ).run(`prior-sb-${priorIdx}`, `Prior Standby ${priorIdx}`, nowIso, nowIso, nowIso).lastInsertRowid,
      );
      db.prepare(
        `INSERT INTO traffic_account_bindings (
           account_id, node_id, inbound_id, inbound_port, client_uuid, client_email,
           role, exit_group_key, desired_exit_group_key, remote_enabled, created_at, updated_at
         ) VALUES (?, ?, 1, 443, ?, ?, 'backup', 'exit-wg-4', 'exit-wg-4', 0, ?, ?)`,
      ).run(priorAcctId, r1Id, randomUUID(), `prior-sb-${priorIdx}@nsp.test`, nowIso, nowIso);
    }

    const cust2 = await completeCustomerOnboarding({
      orderIdx: 2,
      primaryExitId: 301,
      standbyExitId: 401,
      primaryExitIp: "203.0.113.33",
      standbyExitIp: "203.0.113.44",
      devId: dev2Id,
      devToken: dev2Token,
      devWorkerKp: dev2WorkerKp,
      expectedTsIp: "100.115.89.18",
      appSha: app2Sha,
      targetRoot: targetRoot2,
      claimGroupAfterRouterActive: true,
    });

    // Verify BOTH customers' 6 clients (3 + 3) coexist & are enabled on R1 and R2, and WG peers landed on E3 & E4!
    assert.equal(relay1.clients.size, 6, "Expected 6 coexisting clients (Customer 1 + Customer 2) on R1 :443");
    assert.equal(relay2.clients.size, 6, "Expected 6 coexisting clients (Customer 1 + Customer 2) on R2 :443");
    assert.equal([...relay1.clients.values()].every((c) => c.enable === true), true);
    assert.equal([...relay2.clients.values()].every((c) => c.enable === true), true);
    assert.equal(exit3.peersByClientIp.size, 2, "Expected Customer 2 WG peers on E3");
    assert.equal(exit4.peersByClientIp.size, 1, "Expected Customer 2 standby WG peer on E4");

    // Verify dynamic 4-end SSH registration targeted E1/E2 for Customer #1 AND E3/E4 for Customer #2!
    const c1Exits = observedFourEndSshCalls.filter((c) => c.cid === cust1.cid && (c.role === "E1" || c.role === "E2")).map((c) => c.host);
    const c2Exits = observedFourEndSshCalls.filter((c) => c.cid === cust2.cid && (c.role === "E1" || c.role === "E2")).map((c) => c.host);
    assert.deepEqual(c1Exits.sort(), ["198.51.100.11", "198.51.100.22"]);
    assert.deepEqual(c2Exits.sort(), ["203.0.113.33", "203.0.113.44"]);

    // 8. Verify Route A zero-E13 `stop` -> `resume` on Customer #2 leaves Customer #1 100% active!
    const stopRes = await builtApp.inject({
      method: "POST",
      url: `/api/admin/traffic/accounts/${cust2.accountId}/router-delivery/stop`,
      headers: adminHeaders,
      payload: {
        requestId: randomUUID(),
        configurationVersion: cust2.resolved.configurationVersion,
      },
    });
    assert.equal(stopRes.statusCode, 200, stopRes.body);
    assert.equal(stopRes.json().delivery.phase, "stopped");
    assert.equal([...relay1.clients.values()].filter((c) => c.enable).length, 3, "Customer 1 must stay enabled when Customer 2 stops");

    const resumeRes = await builtApp.inject({
      method: "POST",
      url: `/api/admin/traffic/accounts/${cust2.accountId}/router-delivery/resume`,
      headers: adminHeaders,
      payload: {
        requestId: randomUUID(),
        configurationVersion: cust2.resolved.configurationVersion,
      },
    });
    assert.equal(resumeRes.statusCode, 200, resumeRes.body);
    assert.equal(resumeRes.json().delivery.phase, "active");
    assert.equal([...relay1.clients.values()].filter((c) => c.enable).length, 6, "Both customers enabled after Customer 2 resumes");

    // 9. Verify 1-Click active order deletion recycles Xray clients, WG peers, US exit slot, fnOS routes, AND Feishu bot pool!
    const delCust2Res = await builtApp.inject({
      method: "DELETE",
      url: `/api/admin/traffic/accounts/${cust2.accountId}`,
      headers: adminHeaders,
      payload: { deleteRemoteClients: true },
    });
    assert.equal(delCust2Res.statusCode, 200, delCust2Res.body);
    assert.equal(relay1.clients.size, 3, "Customer 2 clients removed on R1 while Customer 1 stays untouched");
    assert.equal(relay2.clients.size, 3, "Customer 2 clients removed on R2 while Customer 1 stays untouched");
    assert.equal([...relay1.clients.values()].every((c) => c.enable === true), true);
    assert.equal(exit1.peersByClientIp.size, 2, "Customer 1 WG peers untouched on E1");
    assert.equal(exit3.peersByClientIp.size, 0, "Customer 2 WG peers freed on E3");
    assert.equal(exit4.peersByClientIp.size, 0, "Customer 2 standby WG peer freed on E4");
    const recycledBot2 = db
      .prepare("SELECT status, assigned_account_id FROM feishu_app_pool WHERE app_id_sha256 = ?")
      .all(app2Sha)[0] as { status: string; assigned_account_id: number | null };
    assert.equal(recycledBot2.status, "available", "Feishu bot #2 must return to available pool on account delete");
    assert.equal(recycledBot2.assigned_account_id, null);

    // 10. Verify 1-Click Feishu Bot onboarding writes exact 7-key `xr30_feishu_sample_creds_v1` 0600 file!
    const addBot3Res = await builtApp.inject({
      method: "POST",
      url: "/api/admin/traffic/feishu-apps",
      headers: adminHeaders,
      payload: {
        botName: "VIP专线管家三号",
        appId: "cli_prod_bot_three_003",
        appSecret: "sec_prod_bot_three_secret_003",
      },
    });
    assert.equal(addBot3Res.statusCode, 200, addBot3Res.body);
    const bot3Sha = addBot3Res.json().feishuApp.appIdSha256 as string;
    const bot3PoolFile = join(fnosCredsRoot, "_pool", `feishu_app_${bot3Sha.slice(0, 16)}.secret.json`);
    const bot3SecretDoc = JSON.parse(readFileSync(bot3PoolFile, "utf8")) as Record<string, unknown>;
    assert.deepEqual(
      Object.keys(bot3SecretDoc).sort(),
      ["app_id", "app_id_sha256", "app_secret", "expected_bot_name", "kind", "schema_version", "verified_bot_open_id"],
    );
    assert.equal(bot3SecretDoc.kind, "xr30_feishu_sample_creds_v1");
    assert.equal(bot3SecretDoc.schema_version, 1);

    // 11. Verify Cloud->Mac signed warehouse enrollment token + offline-flashed router (`tailscaleIp: null`)
    //     reusing the recycled US exit E3 + recycled Feishu bot #2, then auto-syncing `tailscaleIp` on WAN boot!
    const tokRes = await builtApp.inject({
      method: "POST",
      url: "/api/admin/traffic/xr30-inventory/enroll-token",
      headers: adminHeaders,
      payload: { label: "XR30-Offline-Desk-03", routerHost: "192.168.6.1" },
    });
    assert.equal(tokRes.statusCode, 200, tokRes.body);
    const enrollToken = tokRes.json().enrollToken as string;
    assert.match(tokRes.json().flashCommand as string, /--enroll-token/);

    const dev3Id = randomUUID();
    const dev3Token = randomBytes(32).toString("hex");
    const dev3Commit = createHash("sha256").update(dev3Token, "utf8").digest("hex");
    const dev3WorkerKp = generateWireGuardKeyPair();
    const enrollRes = await builtApp.inject({
      method: "POST",
      url: "/api/router-deliveries/enroll-inventory",
      headers: { authorization: `Bearer ${enrollToken}` },
      payload: {
        deviceId: dev3Id,
        label: "XR30-Offline-Desk-03",
        deviceCommitment: dev3Commit,
        deviceWorkerKexPublicKey: dev3WorkerKp.publicKey,
        tailscaleIp: null,
      },
    });
    assert.equal(enrollRes.statusCode, 200, enrollRes.body);
    assert.equal(enrollRes.json().device.tailscaleIp, null);

    // Provision Customer #3 onto the JUST-FREED US exit E3 (`301`) AND recycled Feishu bot `app2Sha`!
    const tick3Ms = Date.now();
    for (const [nid, rSrv] of [
      [r1Id, relay1],
      [r2Id, relay2],
    ] as const) {
      const inbs = await xuiClient.listInbounds({ baseUrl: rSrv.baseUrl, apiToken: rSrv.apiToken });
      recordNodePollEvidence(db!, nid, inbs, tick3Ms - 15_000);
      recordNodePollEvidence(db!, nid, inbs, tick3Ms);
    }
    const oc3Res = await builtApp.inject({
      method: "POST",
      url: "/api/admin/traffic/one-click-provision",
      headers: adminHeaders,
      payload: {
        mode: "new_account",
        preset: "router_wg_live",
        exitSource: "pool",
        nodeIds: [r1Id, r2Id],
        exitId: 301,
        displayName: "TikTok美区客户-3",
        monthlyQuotaBytes: 500 * 1024 * 1024 * 1024,
        cycleDays: 30,
        inventoryDeviceId: dev3Id,
        feishuAppIdSha256: app2Sha,
        routerTopology: {
          requestId: randomUUID(),
          primaryRelayId: r1Id,
          secondaryRelayId: r2Id,
          primaryExitId: 301,
          standbyExitId: 401,
          confirmedIps: {
            primaryRelay: "198.18.0.11",
            secondaryRelay: "198.18.0.12",
            primaryExit: "203.0.113.33",
            standbyExit: "203.0.113.44",
          },
        },
      },
    });
    assert.equal(oc3Res.statusCode, 200, oc3Res.body);
    const cust3Cid = `xr30-c${oc3Res.json().account.id as number}`;

    // Router #3 plugs into WAN at customer's home, joins Tailscale (`100.115.89.99`), and calls resolve-assignment!
    const resAssign3 = await builtApp.inject({
      method: "POST",
      url: "/api/router-deliveries/resolve-assignment",
      remoteAddress: "127.0.0.1",
      headers: {
        authorization: `Bearer ${dev3Token}`,
        "x-forwarded-proto": "https",
      },
      payload: { deviceId: dev3Id, tailscaleIp: "100.115.89.99" },
    });
    assert.equal(resAssign3.statusCode, 200, resAssign3.body);
    assert.equal(resAssign3.json().assigned, true);
    const updatedInv3 = db
      .prepare("SELECT tailscale_ip FROM xr30_device_inventory WHERE device_id = ?")
      .all(dev3Id)[0] as { tailscale_ip: string | null };
    assert.equal(updatedInv3.tailscale_ip, "100.115.89.99", "Router Tailscale IP must auto-backfill into SQLite");
    const updatedWorkerRoutes = JSON.parse(readFileSync(workerRoutesFile, "utf8")) as {
      routes: Record<string, { allowed_xr30_ip?: string }>;
    };
    assert.equal(
      updatedWorkerRoutes.routes[cust3Cid]?.allowed_xr30_ip,
      "100.115.89.99",
      "fnOS worker_gateway_routes.json must auto-authorize offline-flashed router's new Tailscale IP",
    );
  } finally {
    if (prevStdEnv === undefined) delete process.env.ROUTER_STANDARD_XUI_RUNTIME;
    else process.env.ROUTER_STANDARD_XUI_RUNTIME = prevStdEnv;
    if (prevAutoPrepEnv === undefined) delete process.env.ROUTER_AUTO_PREPARE_ON_PROVISION;
    else process.env.ROUTER_AUTO_PREPARE_ON_PROVISION = prevAutoPrepEnv;
    if (prevDirectEnv === undefined) delete process.env.ROUTER_DIRECT_ACTIVATE_WITHOUT_RECEIVER;
    else process.env.ROUTER_DIRECT_ACTIVATE_WITHOUT_RECEIVER = prevDirectEnv;
    if (prevMockEnv === undefined) delete process.env.TRAFFIC_ALLOW_LOCAL_MOCK;
    else process.env.TRAFFIC_ALLOW_LOCAL_MOCK = prevMockEnv;
    await app?.close().catch(() => {});
    db?.close();
    await Promise.all([
      relay1.close(),
      relay2.close(),
      exit1.close(),
      exit2.close(),
      exit3.close(),
      exit4.close(),
      new Promise<void>((r) => jumpServer.close(() => r())),
    ]);
    rmSync(rootDir, { recursive: true, force: true });
  }
});
