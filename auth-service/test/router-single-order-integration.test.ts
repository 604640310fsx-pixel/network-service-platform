import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { buildApp } from "../src/app.js";
import type { DatabaseConnection } from "../src/db.js";
import { issueCsrfToken } from "../src/http/csrf.js";
import { computeSessionTokenHash, generateSessionToken } from "../src/session/session-token.js";
import { createAuthTrafficXuiClient } from "../src/server.js";
import { prepareRouterFixedGroup } from "../src/traffic/residential-exit-service.js";
import {
  createConfiguredIndependentTrialReader,
  validateTrustedIndependentReceiverConfig,
  validateTrustedPathVerifierConfig,
} from "../src/traffic/router-independent-verifier.js";
import {
  createLocalRouterSlotBinder,
  validateLocalRouterSlotBindings,
} from "../src/traffic/router-local-slot-binding.js";
import { createLocalTrialRuntime } from "../src/traffic/router-local-trial-runtime.js";
import { validateTrustedResidentialInventory } from "../src/traffic/router-management-jump.js";
import { prepareRouterDevicePreflightBundle } from "../src/traffic/router-onboarding.js";
import { byRouterRequest, routerManagementTarget } from "../src/traffic/router-slot-leases.js";
import {
  createWireGuardKeyPossessionProof,
  generateWireGuardKeyPair,
} from "../src/traffic/router-wg-key-pairing.js";
import { readRouterMeterAuth, recordNodePollEvidence } from "../src/traffic/traffic-service.js";
import { normalizeXuiBaseUrl, type XuiNodeAuth } from "../src/traffic/xui-client.js";
import { insertAuthenticationUser, withAuthenticationDatabase } from "./auth/helpers.js";
import { CSRF_KEY, DELIVERY_KEYRING, TOKEN_KEYRING } from "./payment/helpers.js";

const sha256 = (value: string) => createHash("sha256").update(value).digest("hex");

function canonicalTemplateSha256(jsonText: string): string {
  const sorted = (entry: unknown): unknown => {
    if (Array.isArray(entry)) return entry.map(sorted);
    if (entry && typeof entry === "object") {
      const rec = entry as Record<string, unknown>;
      return Object.fromEntries(Object.keys(rec).sort().map((k) => [k, sorted(rec[k])]));
    }
    return entry;
  };
  const canonical = JSON.stringify(sorted(JSON.parse(jsonText)))
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029");
  return sha256(canonical);
}

function wrapXuiWithPrepareFixedTopology<T extends { readonly routerSlotRuntime?: import("../src/traffic/router-slot-leases.js").RouterSlotRuntime }>(
  xui: T,
  prepareFixedTopology: NonNullable<import("../src/traffic/router-slot-leases.js").RouterSlotRuntime["prepareFixedTopology"]>,
): T {
  const clone = Object.create(Object.getPrototypeOf(xui) as object) as T;
  return Object.assign(clone, xui, {
    routerSlotRuntime: {
      ...xui.routerSlotRuntime!,
      prepareFixedTopology,
    },
  });
}

function createFreshAdminSession(
  database: DatabaseConnection,
  userId: number,
  now: Date,
): { readonly cookie: string; readonly csrfToken: string } {
  const token = generateSessionToken(TOKEN_KEYRING, () => Buffer.alloc(32, (userId % 200) + 23));
  const familyId = `single-order-family-${userId}`;
  const nowIso = now.toISOString();
  const expiresIso = new Date(now.getTime() + 7 * 24 * 60 * 60 * 1_000).toISOString();
  database
    .prepare("INSERT INTO session_families (id, user_id, created_at) VALUES (?, ?, ?)")
    .run(familyId, userId, nowIso);
  database
    .prepare(
      `INSERT INTO sessions (
         token_hash, hmac_key_version, user_id, session_family_id, audience,
         created_at, expires_at, last_seen_at, revoked_at
       ) VALUES (?, ?, ?, ?, 'web', ?, ?, ?, NULL)`,
    )
    .run(
      token.tokenHash,
      token.hmacKeyVersion,
      userId,
      familyId,
      nowIso,
      expiresIso,
      nowIso,
    );
  return {
    cookie: `__Host-web_session=${token.rawToken}`,
    csrfToken: issueCsrfToken(
      CSRF_KEY,
      computeSessionTokenHash(token.rawToken, TOKEN_KEYRING).tokenHash,
    ),
  };
}

function readJsonBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  const body = Buffer.from(JSON.stringify(payload), "utf8");
  res.writeHead(status, {
    "Content-Type": "application/json",
    "Content-Length": String(body.byteLength),
  });
  res.end(body);
}

interface LaneRuntimeState {
  readonly clientUuid: string;
  readonly clientEmail: string;
  readonly subId: string;
  readonly flow: string;
  phase: "prepared" | "trial" | "open" | "terminal";
  rawUp: number;
  rawDown: number;
  rawLimit: number;
  trialDeadlineMillis?: number;
  trialRawBytes?: number;
  preparedMillis: number;
}

/**
 * Isolated loopback 3X + paired-core HTTP test harness speaking the exact
 * `/panel/api/*` endpoints consumed by `HttpXuiClient` (distinct loopback port
 * and high-port Reality inbound per relay).
 */
async function startLoopbackManagedRelayHarness(options: {
  readonly token: string;
  readonly inboundPort: number;
  readonly inboundTag: string;
  readonly instanceId: string;
  readonly nowMs: () => number;
}) {
  let templateJson = JSON.stringify({
    outbounds: [
      { tag: "direct", protocol: "freedom" },
      { tag: "blocked", protocol: "blackhole" },
    ],
    routing: {
      rules: [{ type: "field", inboundTag: [options.inboundTag], outboundTag: "blocked" }],
    },
  });
  let runningTemplateJson = templateJson;
  let restartCount = 0;
  let simulateDigestDriftOnRestart = false;
  let stagedGen = 0;
  let stagePhase: "vacant" | "prepared" | "removed" = "vacant";
  const lanes = new Map<string, LaneRuntimeState>();
  const retiredLanes = new Map<string, LaneRuntimeState>();

  const server = createServer(async (req, res) => {
    if (req.headers.authorization !== `Bearer ${options.token}`) {
      sendJson(res, 403, { success: false, msg: "forbidden" });
      return;
    }
    const url = req.url ?? "";

    if (req.method === "GET" && url === "/panel/api/inbounds/list") {
      const clients = [...lanes.values()].map((lane) => ({
        id: lane.clientUuid,
        email: lane.clientEmail,
        subId: lane.subId,
        flow: lane.flow,
        enable: lane.phase === "trial" || lane.phase === "open",
        totalGB: 0,
        expiryTime: 0,
        reset: 0,
      }));
      const clientStats = [...lanes.values()].map((lane, idx) => ({
        id: idx + 1,
        inboundId: 1,
        email: lane.clientEmail,
        enable: lane.phase === "trial" || lane.phase === "open",
        up: 0,
        down: 0,
        total: 0,
      }));
      sendJson(res, 200, {
        success: true,
        obj: [
          {
            id: 1,
            port: options.inboundPort,
            protocol: "vless",
            tag: options.inboundTag,
            remark: "Loopback Reality Inbound",
            enable: true,
            streamSettings: JSON.stringify({ security: "reality", network: "tcp", realitySettings: {} }),
            settings: JSON.stringify({
              clients,
              decryption: "none",
              flow: "xtls-rprx-vision",
            }),
            clientStats,
          },
        ],
      });
      return;
    }

    if ((req.method === "POST" || req.method === "GET") && url === "/panel/api/xray/") {
      sendJson(res, 200, {
        success: true,
        obj: JSON.stringify({
          xraySetting: JSON.parse(templateJson),
          outboundTestUrl: "https://www.gstatic.com/generate_204",
        }),
      });
      return;
    }

    if (req.method === "POST" && url === "/panel/api/xray/update") {
      const raw = await readJsonBody(req);
      let nextSetting = "";
      if ((req.headers["content-type"] ?? "").includes("application/json")) {
        const parsed = JSON.parse(raw) as { xraySetting?: string };
        nextSetting = parsed.xraySetting ?? "";
      } else {
        const form = new URLSearchParams(raw);
        nextSetting = form.get("xraySetting") ?? "";
      }
      if (!nextSetting) {
        sendJson(res, 400, { success: false, msg: "missing xraySetting" });
        return;
      }
      JSON.parse(nextSetting);
      templateJson = nextSetting;
      sendJson(res, 200, { success: true, msg: "updated" });
      return;
    }

    if (req.method === "POST" && url === "/panel/api/server/restartXrayService") {
      restartCount += 1;
      if (!simulateDigestDriftOnRestart) {
        runningTemplateJson = templateJson;
      }
      sendJson(res, 200, { success: true, msg: "restarted" });
      return;
    }

    if (req.method === "POST" && url === "/panel/api/xray/routeTest") {
      const raw = await readJsonBody(req);
      const form = new URLSearchParams(raw);
      const inboundTag = form.get("inboundTag") ?? "";
      const email = form.get("email") ?? "";
      const network = form.get("network") ?? "tcp";
      const parsed = JSON.parse(runningTemplateJson) as {
        routing: {
          rules: Array<{
            inboundTag?: string[];
            user?: string[];
            network?: string;
            outboundTag?: string;
          }>;
        };
      };
      const matched = parsed.routing.rules.find(
        (rule) =>
          (!rule.inboundTag || rule.inboundTag.includes(inboundTag)) &&
          (!rule.user || rule.user.length === 0 || rule.user.includes(email)) &&
          (rule.network ?? "tcp,udp").split(",").includes(network),
      );
      sendJson(res, 200, {
        success: true,
        obj: { matched: matched !== undefined, outboundTag: matched?.outboundTag ?? "", groupTags: [] },
      });
      return;
    }

    if (req.method === "POST" && url === "/panel/api/router-path-verify") {
      const body = JSON.parse(await readJsonBody(req)) as {
        scope: string;
        kind: "daily" | "wireguard";
        nonce: string;
        expectedEgressIp: string;
        outbound: Record<string, unknown>;
      };
      sendJson(res, 200, {
        success: true,
        obj: {
          kind: body.kind,
          scope: body.scope,
          tag: body.outbound.tag,
          nonceSha256: sha256(body.nonce),
          observedEgressIp: body.expectedEgressIp,
          receiverHealthy: true,
          observedAt: new Date().toISOString(),
          instance: options.instanceId,
          ...(body.kind === "daily"
            ? { httpStatus: 204, delayMs: 12 }
            : { handshake: true, handshakeUnixSec: Math.floor(Date.now() / 1000) }),
        },
      });
      return;
    }

    if (req.method === "POST" && url === "/panel/api/router-admission") {
      const body = JSON.parse(await readJsonBody(req)) as {
        action: string;
        operation?: string;
        scope?: {
          generation: number;
          operation: string;
          inboundId: number;
          inboundPort: number;
          inboundTag: string;
          clients: Array<{ clientUuid: string; clientEmail: string; subId: string; flow: string }>;
        };
        lifecycle?: { clientUuid: string; deadlineMillis?: number; rawBytes?: number };
      };
      const templateSha = canonicalTemplateSha256(templateJson);

      if (body.action === "fixed_topology") {
        const runningSha = canonicalTemplateSha256(runningTemplateJson);
        if (runningSha !== templateSha) {
          sendJson(res, 409, { success: false, code: "router_fixed_topology_unconfirmed" });
          return;
        }
        sendJson(res, 200, {
          success: true,
          obj: {
            operation: body.operation,
            templateSha256: templateSha,
            runningSha256: runningSha,
            instance: options.instanceId,
          },
        });
        return;
      }

      const scope = body.scope!;
      if (body.action === "fixed_baseline") {
        sendJson(res, 200, {
          success: true,
          obj: {
            generation: scope.generation,
            operation: scope.operation,
            phase: stagePhase,
            clients: scope.clients.map((c) => ({ ...c, rawUp: 0, rawDown: 0 })),
          },
        });
        return;
      }

      if (body.action === "stage_fixed") {
        stagedGen = scope.generation;
        stagePhase = "prepared";
        lanes.clear();
        for (const c of scope.clients) {
          lanes.set(c.clientUuid, {
            ...c,
            phase: "prepared",
            rawUp: 0,
            rawDown: 0,
            rawLimit: 100 * 1024 * 1024,
            preparedMillis: options.nowMs(),
          });
        }
        sendJson(res, 200, {
          success: true,
          obj: {
            generation: scope.generation,
            operation: scope.operation,
            phase: "prepared",
            clients: scope.clients.map((c) => ({ ...c, rawUp: 0, rawDown: 0 })),
          },
        });
        return;
      }

      if (body.action === "inspect_fixed") {
        sendJson(res, 200, {
          success: true,
          obj: {
            generation: scope.generation,
            operation: scope.operation,
            phase: stagePhase === "removed" ? "removed" : stagePhase,
            clients: scope.clients.map((c) => ({ ...c, rawUp: 0, rawDown: 0 })),
          },
        });
        return;
      }

      if (body.action === "close_managed") {
        for (const lane of lanes.values()) {
          lane.phase = "terminal";
        }
        sendJson(res, 200, {
          success: true,
          obj: {
            generation: scope.generation,
            operation: scope.operation,
            persistedDisabled: true,
            nativeAdmissionAbsent: true,
          },
        });
        return;
      }

      if (body.action === "read_managed" || body.action === "read_managed_meter") {
        sendJson(res, 200, {
          success: true,
          obj: {
            generation: scope.generation,
            operation: scope.operation,
            instance: options.instanceId,
            nativeAdmissionAbsent: true,
            clients: scope.clients.map((c) => {
              const l = lanes.get(c.clientUuid) ?? retiredLanes.get(c.clientUuid)!;
              return {
                ...c,
                rawUp: l.rawUp,
                rawDown: l.rawDown,
                phase: l.phase,
              };
            }),
          },
        });
        return;
      }

      if (body.action === "remove_fixed") {
        stagePhase = "removed";
        retiredLanes.clear();
        for (const [k, v] of lanes.entries()) {
          retiredLanes.set(k, { ...v, phase: "terminal" });
        }
        lanes.clear();
        sendJson(res, 200, {
          success: true,
          obj: {
            generation: scope.generation,
            operation: scope.operation,
            phase: "removed",
          },
        });
        return;
      }

      // Local lifecycle commands: trial_open_local, pause_local, open_local, meter_lifecycle_local
      const lc = body.lifecycle!;
      const lane = lanes.get(lc.clientUuid);
      if (!lane || stagedGen !== scope.generation) {
        sendJson(res, 409, { success: false, code: "router_local_lifecycle_unconfirmed" });
        return;
      }
      if (body.action === "trial_open_local") {
        lane.phase = "trial";
        lane.trialDeadlineMillis = lc.deadlineMillis;
        lane.trialRawBytes = lc.rawBytes;
      } else if (body.action === "pause_local") {
        lane.phase = "prepared";
        lane.preparedMillis = options.nowMs();
      } else if (body.action === "open_local") {
        lane.phase = "open";
      }
      sendJson(res, 200, {
        success: true,
        obj: {
          generation: scope.generation,
          operation: scope.operation,
          instance: options.instanceId,
          clientUuid: lane.clientUuid,
          phase: lane.phase,
          rawUp: lane.rawUp,
          rawDown: lane.rawDown,
          rawLimit: lane.rawLimit,
          ...(lane.phase === "trial"
            ? { trialDeadlineMillis: lane.trialDeadlineMillis, trialRawBytes: lane.trialRawBytes }
            : {}),
          ...(lane.phase === "prepared" ? { preparedMillis: lane.preparedMillis } : {}),
        },
      });
      return;
    }

    sendJson(res, 404, { success: false });
  });

  const rawBaseUrl = await new Promise<string>((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      resolve(`http://127.0.0.1:${(server.address() as AddressInfo).port}`);
    });
  });
  const baseUrl = normalizeXuiBaseUrl(rawBaseUrl, true).toString();

  return {
    baseUrl,
    auth: { baseUrl, apiToken: options.token } satisfies XuiNodeAuth,
    instanceId: options.instanceId,
    setTemplate: (json: string) => {
      templateJson = json;
      runningTemplateJson = json;
    },
    getTemplate: () => templateJson,
    getRestartCount: () => restartCount,
    setSimulateDigestDriftOnRestart: (flag: boolean) => {
      simulateDigestDriftOnRestart = flag;
    },
    addTraffic: (deltaUp: number, deltaDown: number) => {
      const first = lanes.values().next().value as LaneRuntimeState | undefined;
      if (!first) throw new Error("No staged lane to add traffic to");
      first.rawUp += deltaUp;
      first.rawDown += deltaDown;
    },
    getLanes: () => [...lanes.values()],
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

async function startManagedPeerHarness(options: {
  readonly hostId: number;
  readonly carrierExitId: number;
  readonly egressIp: string;
  readonly token: string;
}) {
  const slots = new Map<string, { generation: number; publicKey: string }>();
  const server = createServer(async (req, res) => {
    if (req.headers.authorization !== `Bearer ${options.token}` || req.url !== "/panel/api/router-peer") {
      sendJson(res, 403, { success: false });
      return;
    }
    const body = JSON.parse(await readJsonBody(req)) as {
      action: string;
      operation: string;
      scope: { cidr: string; generation: number; publicKey?: string };
    };
    const { cidr, generation, publicKey } = body.scope;
    if (body.action === "read_slot") {
      sendJson(res, 200, {
        success: true,
        obj: {
          scope: "managed_residential_wg",
          hostId: options.hostId,
          carrierExitId: options.carrierExitId,
          egressIp: options.egressIp,
          generation: 0,
          operation: body.operation,
          present: slots.has(cidr),
        },
      });
      return;
    }
    if (body.action === "read") {
      const cur = slots.get(cidr);
      sendJson(res, 200, {
        success: true,
        obj: {
          scope: "managed_residential_wg",
          hostId: options.hostId,
          carrierExitId: options.carrierExitId,
          egressIp: options.egressIp,
          generation,
          operation: body.operation,
          present: Boolean(cur && cur.generation === generation && cur.publicKey === publicKey),
        },
      });
      return;
    }
    if (body.action === "add") {
      slots.set(cidr, { generation, publicKey: publicKey! });
      sendJson(res, 200, {
        success: true,
        obj: {
          scope: "managed_residential_wg",
          hostId: options.hostId,
          carrierExitId: options.carrierExitId,
          egressIp: options.egressIp,
          generation,
          operation: body.operation,
          present: true,
        },
      });
      return;
    }
    if (body.action === "remove") {
      slots.delete(cidr);
      sendJson(res, 200, {
        success: true,
        obj: {
          scope: "managed_residential_wg",
          hostId: options.hostId,
          carrierExitId: options.carrierExitId,
          egressIp: options.egressIp,
          generation,
          operation: body.operation,
          present: false,
        },
      });
      return;
    }
    sendJson(res, 400, { success: false });
  });
  const rawPeerBaseUrl = await new Promise<string>((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      resolve(`http://127.0.0.1:${(server.address() as AddressInfo).port}`);
    });
  });
  const baseUrl = normalizeXuiBaseUrl(rawPeerBaseUrl, true).toString();
  return {
    baseUrl,
    getActivePeerCount: () => slots.size,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

test("Single-order normal one-click lifecycle: 5 inputs -> claim + WG PoP -> trial -> awaiting_signoff -> activate -> 2x meter -> pause -> resume -> cleanup", async () => {
  let currentMs = Date.now();
  const clock = () => new Date(currentMs);
  const advance = (ms: number) => {
    currentMs += ms;
  };
  const cleanups: Array<() => Promise<void>> = [];

  const r1 = await startLoopbackManagedRelayHarness({
    token: "tok-single-r1",
    inboundPort: 24443,
    inboundTag: "inbound-24443",
    instanceId: "11111111111111111111111111111111",
    nowMs: () => currentMs,
  });
  cleanups.push(() => r1.close());
  const r2 = await startLoopbackManagedRelayHarness({
    token: "tok-single-r2",
    inboundPort: 25443,
    inboundTag: "inbound-25443",
    instanceId: "22222222222222222222222222222222",
    nowMs: () => currentMs,
  });
  cleanups.push(() => r2.close());

  // Independent trial/refusal/formal-reach witness receiver. For activate/resume,
  // an optional live probe hook verifies all 6 lanes are genuinely open before
  // emitting formal_reached (never fabricating reachability when closed!).
  const recordedChecks: Array<Record<string, unknown>> = [];
  let onQueryWitness: (() => void) | null = null;
  const receiverServer = createServer(async (req, res) => {
    if (req.headers.authorization !== "Bearer tok-single-receiver" || req.url !== "/api/v1/trial-witnesses/query") {
      sendJson(res, 403, { success: false });
      return;
    }
    onQueryWitness?.();
    const body = JSON.parse(await readJsonBody(req)) as Record<string, unknown>;
    sendJson(res, 200, {
      success: true,
      obj: {
        queryNonce: body.queryNonce,
        witnessSource: "independent_receiver",
        receiverHealth: { healthy: true, checkedAt: clock().toISOString() },
        generation: body.generation,
        deliveryId: body.deliveryId,
        configurationVersion: body.configurationVersion,
        deviceId: body.deviceId,
        bundleSha256: body.bundleSha256,
        challengeSha256: body.challengeSha256,
        checks: recordedChecks,
      },
    });
  });
  const receiverUrl = await new Promise<string>((resolve) => {
    receiverServer.listen(0, "127.0.0.1", () => {
      resolve(`http://127.0.0.1:${(receiverServer.address() as AddressInfo).port}`);
    });
  });
  cleanups.push(() => new Promise<void>((r) => receiverServer.close(() => r())));

  try {
    await withAuthenticationDatabase(async (db) => {
      const adminId = insertAuthenticationUser(db, {
        email: "admin-single-order@demo.invalid",
        passwordHash: "synthetic",
        role: "admin",
        status: "active",
      });
      const session = createFreshAdminSession(db, adminId, clock());
      const headers = { cookie: session.cookie, "x-csrf-token": session.csrfToken };

      // Pre-create nodes & exits via real Admin HTTP routes so IDs match exact DB rows.
      const bootstrapApp = buildApp({
        trafficAdmin: {
          database: db,
          tokenHmacKeyring: TOKEN_KEYRING,
          encKeyring: TOKEN_KEYRING,
          deliveryEncKeyring: DELIVERY_KEYRING,
          csrfSigningKey: CSRF_KEY,
          allowLocalLoopback: true,
          now: clock,
        },
      });
      let relayIds: [number, number];
      let exitIds: { e1Proxy: number; e1Carrier: number; e1Host: number; e2Proxy: number; e2Carrier: number; e2Host: number };
      try {
        const createNode = async (code: string, relayIp: string, baseUrl: string, apiToken: string) => {
          const res = await bootstrapApp.inject({
            method: "POST",
            url: "/api/admin/traffic/nodes",
            headers,
            payload: { code, label: `合成中转 ${code}`, baseUrl, relayIp, apiToken, billingMultiplier: 2 },
          });
          assert.equal(res.statusCode, 201, res.body);
          return (res.json() as { node: { id: number } }).node.id;
        };
        const r1Id = await createNode("sr1", "203.0.113.101", r1.baseUrl, "tok-single-r1");
        const r2Id = await createNode("sr2", "203.0.113.102", r2.baseUrl, "tok-single-r2");
        relayIds = [r1Id, r2Id];

        const importExit = async (primaryIp: string, region: string, seedByte: number) => {
          const rawText =
            "NSP-EXIT://" +
            Buffer.from(
              JSON.stringify({
                v: 1,
                hostLabel: `合成家宽 ${region}`,
                primaryIp,
                region,
                exits: [
                  {
                    label: `合成家宽代理 ${region}`,
                    connectHost: primaryIp,
                    connectPort: 26001,
                    protocol: "shadowsocks",
                    method: "2022-blake3-aes-128-gcm",
                    password: Buffer.alloc(16, seedByte).toString("base64"),
                  },
                  { connectHost: primaryIp, connectPort: 51820, protocol: "freedom_redirect" },
                ],
              }),
            ).toString("base64url");
          const res = await bootstrapApp.inject({
            method: "POST",
            url: "/api/admin/traffic/residential-pool/import",
            headers,
            payload: { rawText, allocationMode: "exclusive" },
          });
          assert.equal(res.statusCode, 200, res.body);
          const exits = (
            res.json() as {
              residentialPool: {
                exits: Array<{ id: number; hostId: number; egressIp: string; exitClass: string }>;
              };
            }
          ).residentialPool.exits;
          const proxy = exits.find((e) => e.egressIp === primaryIp && e.exitClass === "proxy")!;
          const carrier = exits.find((e) => e.egressIp === primaryIp && e.exitClass === "wg_carrier")!;
          return { proxy: proxy.id, carrier: carrier.id, host: proxy.hostId };
        };
        const e1 = await importExit("198.51.100.11", "TW", 41);
        const e2 = await importExit("198.51.100.22", "JP", 42);
        exitIds = {
          e1Proxy: e1.proxy,
          e1Carrier: e1.carrier,
          e1Host: e1.host,
          e2Proxy: e2.proxy,
          e2Carrier: e2.carrier,
          e2Host: e2.host,
        };
      } finally {
        await bootstrapApp.close();
      }

      const e1PeerServer = await startManagedPeerHarness({
        hostId: exitIds.e1Host,
        carrierExitId: exitIds.e1Carrier,
        egressIp: "198.51.100.11",
        token: "tok-e1-tw-peer",
      });
      cleanups.push(() => e1PeerServer.close());
      const e2PeerServer = await startManagedPeerHarness({
        hostId: exitIds.e2Host,
        carrierExitId: exitIds.e2Carrier,
        egressIp: "198.51.100.22",
        token: "tok-e2-jp-peer",
      });
      cleanups.push(() => e2PeerServer.close());

      const jumpUrl = normalizeXuiBaseUrl(e2PeerServer.baseUrl, true).toString();
      const verifiedAt = new Date(currentMs - 60_000).toISOString();
      const managedInventory = validateTrustedResidentialInventory({
        allowLocalLoopback: true,
        maxJumpVerificationAgeMs: 4 * 60 * 60_000,
        approvedManagementJump: {
          jumpId: "jump-single-primary-01",
          label: "Single-Order Primary Jump",
          transportMode: "authorized_management_http_proxy",
          managementBaseUrl: jumpUrl,
          managementTargetSha256: routerManagementTarget({ baseUrl: jumpUrl, apiToken: "" }),
          verifiedEgressIp: "198.51.100.250",
          verifiedAt,
          jumpReachable: true,
        },
        hosts: [
          {
            hostId: exitIds.e1Host,
            carrierExitId: exitIds.e1Carrier,
            egressIp: "198.51.100.11",
            authoritativeRegion: "TW",
            managementBaseUrl: e1PeerServer.baseUrl,
            managementApiToken: "tok-e1-tw-peer",
            approvedSlots: [
              { cidr: "10.199.11.0/30", serverAddress: "10.199.11.1", clientAddress: "10.199.11.2" },
              { cidr: "10.199.11.4/30", serverAddress: "10.199.11.5", clientAddress: "10.199.11.6" },
            ],
          },
          {
            hostId: exitIds.e2Host,
            carrierExitId: exitIds.e2Carrier,
            egressIp: "198.51.100.22",
            authoritativeRegion: "JP",
            managementBaseUrl: "http://127.0.0.1:19999",
            managementApiToken: "tok-e2-jp-peer",
            managementWhitelist: {
              jumpId: "jump-single-primary-01",
              whitelistSourceId: "fw-src-01",
              whitelistSourceVerified: true,
              whitelistEntryId: "wl-e2-01",
              whitelistedEgressIp: "198.51.100.250",
              whitelistApproved: true,
              whitelistVerifiedAt: verifiedAt,
            },
            approvedSlots: [
              { cidr: "10.199.22.0/30", serverAddress: "10.199.22.1", clientAddress: "10.199.22.2" },
            ],
          },
        ],
      });

      const prevEnv = {
        TRAFFIC_ALLOW_LOCAL_MOCK: process.env.TRAFFIC_ALLOW_LOCAL_MOCK,
        ROUTER_LOCAL_MANAGED_CORE: process.env.ROUTER_LOCAL_MANAGED_CORE,
        ROUTER_LOCAL_TRIAL_LIFECYCLE: process.env.ROUTER_LOCAL_TRIAL_LIFECYCLE,
        ROUTER_DEVICE_KEY_PAIRING_ENABLED: process.env.ROUTER_DEVICE_KEY_PAIRING_ENABLED,
      };
      process.env.TRAFFIC_ALLOW_LOCAL_MOCK = "true";
      process.env.ROUTER_LOCAL_MANAGED_CORE = "true";
      process.env.ROUTER_LOCAL_TRIAL_LIFECYCLE = "true";
      process.env.ROUTER_DEVICE_KEY_PAIRING_ENABLED = "true";

      let xui: ReturnType<typeof createAuthTrafficXuiClient>;
      try {
        xui = createAuthTrafficXuiClient(
          { nodeEnv: "test", host: "127.0.0.1" },
          {
            managedResidentialInventory: managedInventory,
            routerPathVerifier: validateTrustedPathVerifierConfig({
              mode: "relay_panel_api",
              scope: "router_path_verify_v1",
              allowLocalLoopback: true,
            }),
            deviceKeyPairingEnabled: true,
          },
          (nodeId) => readRouterMeterAuth(db, TOKEN_KEYRING, nodeId),
          db,
        );
      } finally {
        for (const [k, v] of Object.entries(prevEnv)) {
          if (v === undefined) delete process.env[k];
          else process.env[k] = v;
        }
      }

      // Attach isolated maintenance prepareFixedTopology strictly for pre-provisioning fixed group preparation,
      // matching canonical URLs with ownership checks preserved.
      const relayHarnessByUrl = new Map([
        [normalizeXuiBaseUrl(r1.baseUrl, true).toString(), r1],
        [normalizeXuiBaseUrl(r2.baseUrl, true).toString(), r2],
      ]);
      const prepXui = wrapXuiWithPrepareFixedTopology(xui, async (auth, input) => {
        const canonical = normalizeXuiBaseUrl(auth.baseUrl, true).toString();
        const harness = relayHarnessByUrl.get(canonical);
        if (!harness || routerManagementTarget({ baseUrl: canonical, apiToken: auth.apiToken }) !== input.relay.managementTarget) {
          throw new Error(`Unexpected relay management target in prepareFixedTopology: ${canonical}`);
        }
        harness.setTemplate(input.next.xraySettingJson);
        return {
          groupId: input.groupId,
          managementTarget: input.relay.managementTarget,
          isolatedMaintenance: true as const,
        };
      });

      const recordReadyRelayEvidence = async () => {
        for (const [idx, nodeId] of relayIds.entries()) {
          const auth = idx === 0 ? r1.auth : r2.auth;
          const inbounds = await xui.listInbounds(auth);
          recordNodePollEvidence(db, nodeId, inbounds, currentMs - 15_000);
          recordNodePollEvidence(db, nodeId, inbounds, currentMs);
        }
      };
      await recordReadyRelayEvidence();

      const selection = {
        primaryRelayId: relayIds[0],
        secondaryRelayId: relayIds[1],
        primaryExitId: exitIds.e1Proxy,
        standbyExitId: exitIds.e2Proxy,
        requestId: randomUUID(),
        confirmedIps: {
          primaryRelay: "203.0.113.101",
          secondaryRelay: "203.0.113.102",
          primaryExit: "198.51.100.11",
          standbyExit: "198.51.100.22",
        },
      };
      const inboundIdByNodeId = {
        [String(relayIds[0])]: 1,
        [String(relayIds[1])]: 1,
      };

      await prepareRouterFixedGroup(
        { database: db, encKeyring: TOKEN_KEYRING, xuiClient: prepXui, allowLocalLoopback: true, now: clock },
        selection,
        {
          e1_business: { cidr: "10.199.11.0/30", serverAddress: "10.199.11.1", clientAddress: "10.199.11.2" },
          e1_probe: { cidr: "10.199.11.4/30", serverAddress: "10.199.11.5", clientAddress: "10.199.11.6" },
          e2_business: { cidr: "10.199.22.0/30", serverAddress: "10.199.22.1", clientAddress: "10.199.22.2" },
        },
        adminId,
        inboundIdByNodeId,
      );

      const receiverConfig = validateTrustedIndependentReceiverConfig({
        receiverBaseUrl: receiverUrl,
        apiToken: "tok-single-receiver",
        allowLocalLoopback: true,
      });
      const independentReader = createConfiguredIndependentTrialReader(receiverConfig, db, { now: clock });
      const trialRuntime = createLocalTrialRuntime(
        db,
        xui,
        (nodeId) => readRouterMeterAuth(db, TOKEN_KEYRING, nodeId),
        clock,
        independentReader,
      );

      const app = buildApp({
        trafficAdmin: {
          database: db,
          tokenHmacKeyring: TOKEN_KEYRING,
          encKeyring: TOKEN_KEYRING,
          deliveryEncKeyring: DELIVERY_KEYRING,
          csrfSigningKey: CSRF_KEY,
          xuiClient: xui,
          allowLocalLoopback: true,
          managedResidentialInventory: managedInventory,
          now: clock,
          routerOnboarding: {
            runtime: trialRuntime,
            prepareDeviceBundle: prepareRouterDevicePreflightBundle,
            deviceKeyPairingEnabled: true,
            authorizeDeviceTransport: () => true,
          },
        },
      });

      try {
        // 1. Five inputs & allocation through real normal /api/admin/traffic/one-click-provision!
        const provRes = await app.inject({
          method: "POST",
          url: "/api/admin/traffic/one-click-provision",
          headers,
          payload: {
            mode: "new_account",
            preset: "router_wg_live",
            exitSource: "pool",
            nodeIds: relayIds,
            exitId: exitIds.e1Proxy,
            inboundIdByNodeId,
            displayName: "单笔闭环演示客户 · 非报价",
            monthlyQuotaBytes: 500 * 1024 * 1024 * 1024,
            cycleDays: 30,
            routerTopology: selection,
          },
        });
        assert.equal(provRes.statusCode, 200, provRes.body);
        const prov = provRes.json() as {
          account: {
            id: number;
            routerDelivery: { deliveryId: string; configurationVersion: string; phase: string };
          };
          routerHandoff: { slotGeneration: number };
        };
        const accountId = prov.account.id;
        const { deliveryId, configurationVersion } = prov.account.routerDelivery;
        assert.equal(prov.account.routerDelivery.phase, "staged");

        const deliveryAction = (action: string, body: Record<string, unknown>) =>
          app.inject({
            method: "POST",
            url: `/api/admin/traffic/accounts/${accountId}/router-delivery/${action}`,
            headers,
            payload: { configurationVersion, ...body },
          });

        // 2. Assign device + claim bundle + submit cryptographic 3-WG key possession proof!
        const deviceToken = randomBytes(32).toString("hex");
        const assignRes = await deliveryAction("assign_device", {
          deviceCommitment: sha256(deviceToken),
        });
        assert.equal(assignRes.statusCode, 200, assignRes.body);

        const claimRes = await app.inject({
          method: "POST",
          url: `/api/router-deliveries/${deliveryId}/claim`,
          headers: { authorization: `Bearer ${deviceToken}` },
          payload: {},
        });
        assert.equal(claimRes.statusCode, 200, claimRes.body);
        const claim = claimRes.json() as {
          deviceId: string;
          generation: number;
          configurationVersion: string;
          sha256: string;
          challenge: string;
          legs: Array<{ bindingId: number; purpose: "live" | "daily"; path: string; relayId: number; exitId: number }>;
          laneChallenges: Array<{ bindingId: number; nonce: string }>;
          keyPairingChallenge: { serverPublicKey: string };
        };
        assert.equal(claim.generation, prov.routerHandoff.slotGeneration);

        const wgPairs = {
          e1_business: generateWireGuardKeyPair(),
          e1_probe: generateWireGuardKeyPair(),
          e2_business: generateWireGuardKeyPair(),
        };
        const wgProof = createWireGuardKeyPossessionProof({
          scope: {
            deviceId: claim.deviceId,
            deliveryId,
            generation: claim.generation,
            configurationVersion: claim.configurationVersion,
            bundleSha256: claim.sha256,
            challenge: claim.challenge,
          },
          serverPublicKey: claim.keyPairingChallenge.serverPublicKey,
          keyPairs: wgPairs,
        });
        const preflightRes = await app.inject({
          method: "POST",
          url: `/api/router-deliveries/${deliveryId}/receipt`,
          headers: { authorization: `Bearer ${deviceToken}` },
          payload: {
            challenge: claim.challenge,
            deviceId: claim.deviceId,
            generation: claim.generation,
            configurationVersion: claim.configurationVersion,
            kind: "preflight",
            bundleSha256: claim.sha256,
            wgKeyPairing: wgProof,
            legs: [],
          },
        });
        assert.equal(preflightRes.statusCode, 200, preflightRes.body);

        const bindingRows = db
          .prepare("SELECT id, client_uuid, node_id FROM traffic_account_bindings WHERE account_id = ?")
          .all(accountId) as Array<{ id: number; client_uuid: string; node_id: number }>;
        const uuidByBinding = new Map(bindingRows.map((b) => [b.id, b.client_uuid]));
        const instanceForRelay = (relayId: number) =>
          relayId === relayIds[0] ? r1.instanceId : r2.instanceId;
        const egressForExit = (exitId: number) =>
          exitId === exitIds.e2Proxy || exitId === exitIds.e2Carrier
            ? "198.51.100.22"
            : "198.51.100.11";

        // 3. Trial start -> installs 3 WG peers & opens bounded trial on all 6 lanes!
        const trialReqId = randomUUID();
        const trialStartRes = await deliveryAction("trial_start", { requestId: trialReqId });
        assert.equal(trialStartRes.statusCode, 200, trialStartRes.body);
        assert.equal((trialStartRes.json() as { delivery: { phase: string } }).delivery.phase, "testing");
        assert.equal(e1PeerServer!.getActivePeerCount(), 2);
        assert.equal(e2PeerServer!.getActivePeerCount(), 1);

        // 4. Independent receiver observes 6 real trial lanes + device posts trial receipt; trial traffic does NOT bill!
        advance(2_000);
        const trialAttemptIso = clock().toISOString();
        advance(1_000);
        const trialObservedIso = clock().toISOString();
        for (const leg of claim.legs) {
          const nonce = claim.laneChallenges.find((c) => c.bindingId === leg.bindingId)!.nonce;
          recordedChecks.push({
            kind: "received",
            bindingId: leg.bindingId,
            clientUuid: uuidByBinding.get(leg.bindingId)!,
            relayId: leg.relayId,
            exitId: leg.exitId,
            purpose: leg.purpose,
            path: leg.path,
            nonceSha256: sha256(nonce),
            requestId: trialReqId,
            coreInstance: instanceForRelay(leg.relayId),
            attemptedAt: trialAttemptIso,
            observedAt: trialObservedIso,
            observedEgressIp: egressForExit(leg.exitId),
            receiverHealthy: true,
            witnessSource: "independent_receiver",
          });
        }
        r1.addTraffic(4096, 8192);
        advance(1_000);
        const trialReceiptRes = await app.inject({
          method: "POST",
          url: `/api/router-deliveries/${deliveryId}/receipt`,
          headers: { authorization: `Bearer ${deviceToken}` },
          payload: {
            challenge: claim.challenge,
            deviceId: claim.deviceId,
            generation: claim.generation,
            configurationVersion: claim.configurationVersion,
            kind: "trial",
            bundleSha256: claim.sha256,
            legs: claim.legs.map((leg) => ({
              ...leg,
              reachable: true,
              nonce: claim.laneChallenges.find((c) => c.bindingId === leg.bindingId)!.nonce,
            })),
          },
        });
        assert.equal(trialReceiptRes.statusCode, 200, trialReceiptRes.body);

        // Poll during trial -> billing MUST remain 0!
        const trialPollRes = await app.inject({ method: "POST", url: "/api/admin/traffic/poll-now", headers });
        assert.equal(trialPollRes.statusCode, 200);
        const usedNow = () =>
          (
            db
              .prepare("SELECT cycle_used_2x_bytes FROM traffic_accounts WHERE id = ?")
              .all(accountId)[0] as { cycle_used_2x_bytes: number }
          ).cycle_used_2x_bytes;
        assert.equal(usedNow(), 0);

        // 5. Trial close (2-step async) -> pause lanes -> independent refusal checks -> awaiting_signoff!
        const closeReqId = randomUUID();
        advance(1_000);
        const close1 = await deliveryAction("trial_close", { requestId: closeReqId });
        assert.equal(close1.statusCode, 200, close1.body);
        assert.equal((close1.json() as { delivery: { phase: string } }).delivery.phase, "trial_closing");
        assert.equal(r1.getLanes().every((l) => l.phase === "prepared"), true);

        const pushRefusalChecks = (reqId: string) => {
          const base = currentMs;
          for (const leg of claim.legs) {
            const nonce = claim.laneChallenges.find((c) => c.bindingId === leg.bindingId)!.nonce;
            recordedChecks.push({
              kind: "refused",
              bindingId: leg.bindingId,
              clientUuid: uuidByBinding.get(leg.bindingId)!,
              relayId: leg.relayId,
              exitId: leg.exitId,
              purpose: leg.purpose,
              path: leg.path,
              nonceSha256: sha256(nonce),
              requestId: reqId,
              coreInstance: instanceForRelay(leg.relayId),
              attemptedAt: new Date(base + 200).toISOString(),
              observedAt: new Date(base + 600).toISOString(),
              receiverHealthy: true,
              witnessSource: "independent_receiver",
              refusal: {
                receiverHealthyBeforeAt: new Date(base + 100).toISOString(),
                transportClosedAt: new Date(base + 300).toISOString(),
                receiverHealthyAfterAt: new Date(base + 500).toISOString(),
              },
            });
          }
          advance(1_000);
        };
        pushRefusalChecks(closeReqId);

        const close2 = await deliveryAction("trial_close", { requestId: closeReqId });
        assert.equal(close2.statusCode, 200, close2.body);
        const closedDelivery = (close2.json() as { delivery: { phase: string; trialRawBytes: number } }).delivery;
        assert.equal(closedDelivery.phase, "awaiting_signoff");
        assert.equal(closedDelivery.trialRawBytes, 4096 + 8192);
        assert.equal(usedNow(), 0);

        // 6. Sign off / activate: live independent probe confirms all 6 lanes are genuinely open inside activate,
        // completing atomically without leaving unbilled lanes open if reachability were absent!
        const pushFormalReachedWhenAllOpen = (reqId: string) => {
          let emitted = false;
          onQueryWitness = () => {
            if (emitted) return;
            const bothOpen =
              r1.getLanes().length === 3 &&
              r2.getLanes().length === 3 &&
              r1.getLanes().every((l) => l.phase === "open") &&
              r2.getLanes().every((l) => l.phase === "open");
            if (!bothOpen) return;
            emitted = true;
            const atIso = clock().toISOString();
            for (const leg of claim.legs) {
              const nonce = claim.laneChallenges.find((c) => c.bindingId === leg.bindingId)!.nonce;
              recordedChecks.push({
                kind: "formal_reached",
                bindingId: leg.bindingId,
                clientUuid: uuidByBinding.get(leg.bindingId)!,
                relayId: leg.relayId,
                exitId: leg.exitId,
                purpose: leg.purpose,
                path: leg.path,
                nonceSha256: sha256(nonce),
                requestId: reqId,
                coreInstance: instanceForRelay(leg.relayId),
                attemptedAt: atIso,
                observedAt: atIso,
                observedEgressIp: egressForExit(leg.exitId),
                receiverHealthy: true,
                witnessSource: "independent_receiver",
              });
            }
          };
        };

        const activateReqId = randomUUID();
        advance(1_000);
        pushFormalReachedWhenAllOpen(activateReqId);
        const actRes = await deliveryAction("activate", { requestId: activateReqId });
        onQueryWitness = null;
        assert.equal(actRes.statusCode, 200, actRes.body);
        const activeDelivery = (actRes.json() as { delivery: { phase: string; activatedAt: string } }).delivery;
        assert.equal(activeDelivery.phase, "active");
        assert.ok(activeDelivery.activatedAt);

        // 7. Real 2x metering on managed source + verify stop is refused during active/grace window!
        advance(30_000);
        r1.addTraffic(15 * 1024 * 1024, 5 * 1024 * 1024); // ~4096 kbps uplink -> triggers live protection!
        const poll1 = await app.inject({ method: "POST", url: "/api/admin/traffic/poll-now", headers });
        assert.equal(poll1.statusCode, 200, poll1.body);
        assert.equal(usedNow(), 2 * (15 + 5) * 1024 * 1024);

        // Two real polls 15s apart confirm relay routing evidence is ready while live grace still blocks stop.
        advance(15_000);
        const poll1b = await app.inject({ method: "POST", url: "/api/admin/traffic/poll-now", headers });
        assert.equal(poll1b.statusCode, 200, poll1b.body);
        const stopTooEarly = await deliveryAction("stop", { requestId: randomUUID() });
        assert.equal(stopTooEarly.statusCode, 409);
        assert.equal(
          (stopTooEarly.json() as { error: { code: string } }).error.code,
          "router_delivery_offair_unproven",
        );

        // 8. After 10+ min of genuine quiet on the exact same managedInstance + paired real polls -> pause (stop) succeeds!
        advance(590_000);
        const quietPollA = await app.inject({ method: "POST", url: "/api/admin/traffic/poll-now", headers });
        assert.equal(quietPollA.statusCode, 200, quietPollA.body);
        advance(15_000);
        const quietPollB = await app.inject({ method: "POST", url: "/api/admin/traffic/poll-now", headers });
        assert.equal(quietPollB.statusCode, 200, quietPollB.body);

        const stopReq1 = randomUUID();
        advance(1_000);
        const stop1a = await deliveryAction("stop", { requestId: stopReq1 });
        assert.equal(stop1a.statusCode, 200, stop1a.body);
        assert.equal((stop1a.json() as { delivery: { phase: string } }).delivery.phase, "stopping");
        assert.equal(r1.getLanes().every((l) => l.phase === "prepared"), true);

        pushRefusalChecks(stopReq1);
        const stop1b = await deliveryAction("stop", { requestId: stopReq1 });
        assert.equal(stop1b.statusCode, 200, stop1b.body);
        assert.equal((stop1b.json() as { delivery: { phase: string } }).delivery.phase, "stopped");

        // Polling while stopped (lanes in "prepared") succeeds cleanly without error or ledger drift!
        advance(15_000);
        const pausedPoll = await app.inject({ method: "POST", url: "/api/admin/traffic/poll-now", headers });
        assert.equal(pausedPoll.statusCode, 200, pausedPoll.body);
        assert.equal(usedNow(), 2 * 20 * 1024 * 1024);

        // 9. Resume (stopped -> active with live open verification) preserves activatedAt & cumulative 2x ledger!
        const resumeReqId = randomUUID();
        advance(1_000);
        pushFormalReachedWhenAllOpen(resumeReqId);
        const resRes = await deliveryAction("resume", { requestId: resumeReqId });
        onQueryWitness = null;
        assert.equal(resRes.statusCode, 200, resRes.body);
        const resumedDelivery = (resRes.json() as { delivery: { phase: string; activatedAt: string } }).delivery;
        assert.equal(resumedDelivery.phase, "active");
        assert.equal(resumedDelivery.activatedAt, activeDelivery.activatedAt);

        // Second traffic burst -> 2x poll -> 10m quiet + paired polls -> stop -> full cleanup (deleteTrafficAccount)!
        advance(30_000);
        r2.addTraffic(100_000, 200_000);
        const poll2 = await app.inject({ method: "POST", url: "/api/admin/traffic/poll-now", headers });
        assert.equal(poll2.statusCode, 200, poll2.body);
        assert.equal(usedNow(), 2 * 20 * 1024 * 1024 + 2 * 300_000);

        advance(590_000);
        await app.inject({ method: "POST", url: "/api/admin/traffic/poll-now", headers });
        advance(15_000);
        await app.inject({ method: "POST", url: "/api/admin/traffic/poll-now", headers });

        const stopReq2 = randomUUID();
        advance(1_000);
        await deliveryAction("stop", { requestId: stopReq2 });
        pushRefusalChecks(stopReq2);
        const stop2b = await deliveryAction("stop", { requestId: stopReq2 });
        assert.equal((stop2b.json() as { delivery: { phase: string } }).delivery.phase, "stopped");

        // 10. Cleanup via normal DELETE /api/admin/traffic/accounts/:id (with deleteRemoteClients=true)!
        const delRes = await app.inject({
          method: "DELETE",
          url: `/api/admin/traffic/accounts/${accountId}`,
          headers,
          payload: { deleteRemoteClients: true },
        });
        assert.equal(delRes.statusCode, 200, delRes.body);
        assert.equal(byRouterRequest(db, selection.requestId)?.state, "released");
        assert.equal(r1.getLanes().length, 0);
        assert.equal(r2.getLanes().length, 0);
        assert.equal(e1PeerServer.getActivePeerCount(), 0);
        assert.equal(e2PeerServer.getActivePeerCount(), 0);
        assert.equal(
          (db.prepare("SELECT COUNT(*) AS n FROM traffic_accounts WHERE id = ?").all(accountId)[0] as { n: number }).n,
          0,
        );
      } finally {
        await app.close();
      }
    });
  } finally {
    await Promise.all(cleanups.map((closeFn) => closeFn()));
  }
});

test("Activate without independent formal_reached fails closed immediately via pause_local (no unbilled open lanes if no later user request arrives)", async () => {
  let currentMs = Date.now();
  const clock = () => new Date(currentMs);
  const cleanups: Array<() => Promise<void>> = [];

  const r1 = await startLoopbackManagedRelayHarness({
    token: "tok-exp-r1",
    inboundPort: 26443,
    inboundTag: "inbound-26443",
    instanceId: "33333333333333333333333333333333",
    nowMs: () => currentMs,
  });
  cleanups.push(() => r1.close());
  const r2 = await startLoopbackManagedRelayHarness({
    token: "tok-exp-r2",
    inboundPort: 27443,
    inboundTag: "inbound-27443",
    instanceId: "44444444444444444444444444444444",
    nowMs: () => currentMs,
  });
  cleanups.push(() => r2.close());

  const recordedChecks: Array<Record<string, unknown>> = [];
  const receiverServer = createServer(async (req, res) => {
    const body = JSON.parse(await readJsonBody(req)) as Record<string, unknown>;
    sendJson(res, 200, {
      success: true,
      obj: {
        queryNonce: body.queryNonce,
        witnessSource: "independent_receiver",
        receiverHealth: { healthy: true, checkedAt: clock().toISOString() },
        generation: body.generation,
        deliveryId: body.deliveryId,
        configurationVersion: body.configurationVersion,
        deviceId: body.deviceId,
        bundleSha256: body.bundleSha256,
        challengeSha256: body.challengeSha256,
        checks: recordedChecks,
      },
    });
  });
  const receiverUrl = await new Promise<string>((resolve) => {
    receiverServer.listen(0, "127.0.0.1", () => {
      resolve(`http://127.0.0.1:${(receiverServer.address() as AddressInfo).port}`);
    });
  });
  cleanups.push(() => new Promise<void>((r) => receiverServer.close(() => r())));

  try {
    await withAuthenticationDatabase(async (db) => {
      const adminId = insertAuthenticationUser(db, {
        email: "admin-exp@demo.invalid",
        passwordHash: "synthetic",
        role: "admin",
        status: "active",
      });
      const session = createFreshAdminSession(db, adminId, clock());
      const headers = { cookie: session.cookie, "x-csrf-token": session.csrfToken };

      const seedApp = buildApp({
        trafficAdmin: {
          database: db,
          tokenHmacKeyring: TOKEN_KEYRING,
          encKeyring: TOKEN_KEYRING,
          deliveryEncKeyring: DELIVERY_KEYRING,
          csrfSigningKey: CSRF_KEY,
          allowLocalLoopback: true,
          now: clock,
        },
      });
      let relayIds: [number, number];
      let e1Ids: { proxy: number; carrier: number; host: number };
      let e2Ids: { proxy: number; carrier: number; host: number };
      try {
        const r1Id = (
          (
            await seedApp.inject({
              method: "POST",
              url: "/api/admin/traffic/nodes",
              headers,
              payload: {
                code: "er1",
                label: "er1",
                baseUrl: r1.baseUrl,
                relayIp: "203.0.113.111",
                apiToken: "tok-exp-r1",
                billingMultiplier: 2,
              },
            })
          ).json() as { node: { id: number } }
        ).node.id;
        const r2Id = (
          (
            await seedApp.inject({
              method: "POST",
              url: "/api/admin/traffic/nodes",
              headers,
              payload: {
                code: "er2",
                label: "er2",
                baseUrl: r2.baseUrl,
                relayIp: "203.0.113.112",
                apiToken: "tok-exp-r2",
                billingMultiplier: 2,
              },
            })
          ).json() as { node: { id: number } }
        ).node.id;
        relayIds = [r1Id, r2Id];

        const imp = async (ip: string, region: string, seed: number) => {
          const rawText =
            "NSP-EXIT://" +
            Buffer.from(
              JSON.stringify({
                v: 1,
                hostLabel: `h-${region}`,
                primaryIp: ip,
                region,
                exits: [
                  {
                    label: `p-${region}`,
                    connectHost: ip,
                    connectPort: 26001,
                    protocol: "shadowsocks",
                    method: "2022-blake3-aes-128-gcm",
                    password: Buffer.alloc(16, seed).toString("base64"),
                  },
                  { connectHost: ip, connectPort: 51820, protocol: "freedom_redirect" },
                ],
              }),
            ).toString("base64url");
          const res = await seedApp.inject({
            method: "POST",
            url: "/api/admin/traffic/residential-pool/import",
            headers,
            payload: { rawText, allocationMode: "exclusive" },
          });
          const exits = (
            res.json() as { residentialPool: { exits: Array<{ id: number; hostId: number; egressIp: string; exitClass: string }> } }
          ).residentialPool.exits;
          const p = exits.find((e) => e.egressIp === ip && e.exitClass === "proxy")!;
          const c = exits.find((e) => e.egressIp === ip && e.exitClass === "wg_carrier")!;
          return { proxy: p.id, carrier: c.id, host: p.hostId };
        };
        e1Ids = await imp("198.51.100.31", "TW", 51);
        e2Ids = await imp("198.51.100.32", "TW", 52);
      } finally {
        await seedApp.close();
      }

      const e1Peer = await startManagedPeerHarness({ hostId: e1Ids.host, carrierExitId: e1Ids.carrier, egressIp: "198.51.100.31", token: "tok-e1-exp" });
      cleanups.push(() => e1Peer.close());
      const e2Peer = await startManagedPeerHarness({ hostId: e2Ids.host, carrierExitId: e2Ids.carrier, egressIp: "198.51.100.32", token: "tok-e2-exp" });
      cleanups.push(() => e2Peer.close());

      const inv = validateTrustedResidentialInventory({
        allowLocalLoopback: true,
        hosts: [
          {
            hostId: e1Ids.host,
            carrierExitId: e1Ids.carrier,
            egressIp: "198.51.100.31",
            authoritativeRegion: "TW",
            managementBaseUrl: e1Peer.baseUrl,
            managementApiToken: "tok-e1-exp",
            approvedSlots: [
              { cidr: "10.198.1.0/30", serverAddress: "10.198.1.1", clientAddress: "10.198.1.2" },
              { cidr: "10.198.1.4/30", serverAddress: "10.198.1.5", clientAddress: "10.198.1.6" },
            ],
          },
          {
            hostId: e2Ids.host,
            carrierExitId: e2Ids.carrier,
            egressIp: "198.51.100.32",
            authoritativeRegion: "TW",
            managementBaseUrl: e2Peer.baseUrl,
            managementApiToken: "tok-e2-exp",
            approvedSlots: [
              { cidr: "10.198.2.0/30", serverAddress: "10.198.2.1", clientAddress: "10.198.2.2" },
            ],
          },
        ],
      });

      const prev = {
        TRAFFIC_ALLOW_LOCAL_MOCK: process.env.TRAFFIC_ALLOW_LOCAL_MOCK,
        ROUTER_LOCAL_MANAGED_CORE: process.env.ROUTER_LOCAL_MANAGED_CORE,
        ROUTER_LOCAL_TRIAL_LIFECYCLE: process.env.ROUTER_LOCAL_TRIAL_LIFECYCLE,
        ROUTER_DEVICE_KEY_PAIRING_ENABLED: process.env.ROUTER_DEVICE_KEY_PAIRING_ENABLED,
      };
      process.env.TRAFFIC_ALLOW_LOCAL_MOCK = "true";
      process.env.ROUTER_LOCAL_MANAGED_CORE = "true";
      process.env.ROUTER_LOCAL_TRIAL_LIFECYCLE = "true";
      process.env.ROUTER_DEVICE_KEY_PAIRING_ENABLED = "true";
      let xui: ReturnType<typeof createAuthTrafficXuiClient>;
      try {
        xui = createAuthTrafficXuiClient(
          { nodeEnv: "test", host: "127.0.0.1" },
          {
            managedResidentialInventory: inv,
            routerPathVerifier: validateTrustedPathVerifierConfig({ mode: "relay_panel_api", allowLocalLoopback: true }),
            deviceKeyPairingEnabled: true,
          },
          (nodeId) => readRouterMeterAuth(db, TOKEN_KEYRING, nodeId),
          db,
        );
      } finally {
        for (const [k, v] of Object.entries(prev)) {
          if (v === undefined) delete process.env[k];
          else process.env[k] = v;
        }
      }

      for (const [i, id] of relayIds.entries()) {
        const inbs = await xui.listInbounds(i === 0 ? r1.auth : r2.auth);
        recordNodePollEvidence(db, id, inbs, currentMs - 15_000);
        recordNodePollEvidence(db, id, inbs, currentMs);
      }
      const selection = {
        primaryRelayId: relayIds[0],
        secondaryRelayId: relayIds[1],
        primaryExitId: e1Ids.proxy,
        standbyExitId: e2Ids.proxy,
        requestId: randomUUID(),
        confirmedIps: {
          primaryRelay: "203.0.113.111",
          secondaryRelay: "203.0.113.112",
          primaryExit: "198.51.100.31",
          standbyExit: "198.51.100.32",
        },
      };
      const inboundIdByNodeId = { [String(relayIds[0])]: 1, [String(relayIds[1])]: 1 };
      const harnesses = new Map([
        [normalizeXuiBaseUrl(r1.baseUrl, true).toString(), r1],
        [normalizeXuiBaseUrl(r2.baseUrl, true).toString(), r2],
      ]);
      await prepareRouterFixedGroup(
        {
          database: db,
          encKeyring: TOKEN_KEYRING,
          xuiClient: wrapXuiWithPrepareFixedTopology(xui, async (auth, input) => {
            const canonical = normalizeXuiBaseUrl(auth.baseUrl, true).toString();
            const harness = harnesses.get(canonical);
            if (!harness || routerManagementTarget({ baseUrl: canonical, apiToken: auth.apiToken }) !== input.relay.managementTarget) {
              throw new Error(`Unexpected relay management target in prepareFixedTopology: ${canonical}`);
            }
            harness.setTemplate(input.next.xraySettingJson);
            return { groupId: input.groupId, managementTarget: input.relay.managementTarget, isolatedMaintenance: true as const };
          }),
          allowLocalLoopback: true,
          now: clock,
        },
        selection,
        {
          e1_business: { cidr: "10.198.1.0/30", serverAddress: "10.198.1.1", clientAddress: "10.198.1.2" },
          e1_probe: { cidr: "10.198.1.4/30", serverAddress: "10.198.1.5", clientAddress: "10.198.1.6" },
          e2_business: { cidr: "10.198.2.0/30", serverAddress: "10.198.2.1", clientAddress: "10.198.2.2" },
        },
        adminId,
        inboundIdByNodeId,
      );

      const reader = createConfiguredIndependentTrialReader(
        validateTrustedIndependentReceiverConfig({ receiverBaseUrl: receiverUrl, apiToken: "tok-exp-rx", allowLocalLoopback: true }),
        db,
        { now: clock },
      );
      const app = buildApp({
        trafficAdmin: {
          database: db,
          tokenHmacKeyring: TOKEN_KEYRING,
          encKeyring: TOKEN_KEYRING,
          deliveryEncKeyring: DELIVERY_KEYRING,
          csrfSigningKey: CSRF_KEY,
          xuiClient: xui,
          allowLocalLoopback: true,
          now: clock,
          routerOnboarding: {
            runtime: createLocalTrialRuntime(db, xui, (nodeId) => readRouterMeterAuth(db, TOKEN_KEYRING, nodeId), clock, reader),
            prepareDeviceBundle: prepareRouterDevicePreflightBundle,
            deviceKeyPairingEnabled: true,
            authorizeDeviceTransport: () => true,
          },
        },
      });
      try {
        const prov = (
          await app.inject({
            method: "POST",
            url: "/api/admin/traffic/one-click-provision",
            headers,
            payload: {
              mode: "new_account",
              preset: "router_wg_live",
              exitSource: "pool",
              nodeIds: relayIds,
              exitId: e1Ids.proxy,
              inboundIdByNodeId,
              displayName: "超时失败关闭测试 · 非报价",
              routerTopology: selection,
            },
          })
        ).json() as { account: { id: number; routerDelivery: { deliveryId: string; configurationVersion: string } } };
        const accountId = prov.account.id;
        const { deliveryId, configurationVersion } = prov.account.routerDelivery;
        const act = (action: string, body: Record<string, unknown>) =>
          app.inject({
            method: "POST",
            url: `/api/admin/traffic/accounts/${accountId}/router-delivery/${action}`,
            headers,
            payload: { configurationVersion, ...body },
          });

        const token = randomBytes(32).toString("hex");
        await act("assign_device", { deviceCommitment: sha256(token) });
        const claim = (
          await app.inject({
            method: "POST",
            url: `/api/router-deliveries/${deliveryId}/claim`,
            headers: { authorization: `Bearer ${token}` },
            payload: {},
          })
        ).json() as {
          deviceId: string;
          generation: number;
          configurationVersion: string;
          sha256: string;
          challenge: string;
          legs: Array<{ bindingId: number; purpose: "live" | "daily"; path: string; relayId: number; exitId: number }>;
          laneChallenges: Array<{ bindingId: number; nonce: string }>;
          keyPairingChallenge: { serverPublicKey: string };
        };
        const proof = createWireGuardKeyPossessionProof({
          scope: {
            deviceId: claim.deviceId,
            deliveryId,
            generation: claim.generation,
            configurationVersion: claim.configurationVersion,
            bundleSha256: claim.sha256,
            challenge: claim.challenge,
          },
          serverPublicKey: claim.keyPairingChallenge.serverPublicKey,
          keyPairs: {
            e1_business: generateWireGuardKeyPair(),
            e1_probe: generateWireGuardKeyPair(),
            e2_business: generateWireGuardKeyPair(),
          },
        });
        await app.inject({
          method: "POST",
          url: `/api/router-deliveries/${deliveryId}/receipt`,
          headers: { authorization: `Bearer ${token}` },
          payload: {
            challenge: claim.challenge,
            deviceId: claim.deviceId,
            generation: claim.generation,
            configurationVersion: claim.configurationVersion,
            kind: "preflight",
            bundleSha256: claim.sha256,
            wgKeyPairing: proof,
            legs: [],
          },
        });
        const trialId = randomUUID();
        await act("trial_start", { requestId: trialId });
        const uuids = new Map(
          (
            db
              .prepare("SELECT id, client_uuid FROM traffic_account_bindings WHERE account_id = ?")
              .all(accountId) as Array<{ id: number; client_uuid: string }>
          ).map((r) => [r.id, r.client_uuid]),
        );
        currentMs += 2_000;
        for (const leg of claim.legs) {
          const nonce = claim.laneChallenges.find((c) => c.bindingId === leg.bindingId)!.nonce;
          recordedChecks.push({
            kind: "received",
            bindingId: leg.bindingId,
            clientUuid: uuids.get(leg.bindingId)!,
            relayId: leg.relayId,
            exitId: leg.exitId,
            purpose: leg.purpose,
            path: leg.path,
            nonceSha256: sha256(nonce),
            requestId: trialId,
            coreInstance: leg.relayId === relayIds[0] ? r1.instanceId : r2.instanceId,
            attemptedAt: new Date(currentMs - 1_000).toISOString(),
            observedAt: clock().toISOString(),
            observedEgressIp: leg.exitId === e2Ids.proxy || leg.exitId === e2Ids.carrier ? "198.51.100.32" : "198.51.100.31",
            receiverHealthy: true,
            witnessSource: "independent_receiver",
          });
        }
        currentMs += 1_000;
        await app.inject({
          method: "POST",
          url: `/api/router-deliveries/${deliveryId}/receipt`,
          headers: { authorization: `Bearer ${token}` },
          payload: {
            challenge: claim.challenge,
            deviceId: claim.deviceId,
            generation: claim.generation,
            configurationVersion: claim.configurationVersion,
            kind: "trial",
            bundleSha256: claim.sha256,
            legs: claim.legs.map((leg) => ({
              ...leg,
              reachable: true,
              nonce: claim.laneChallenges.find((c) => c.bindingId === leg.bindingId)!.nonce,
            })),
          },
        });
        const closeId = randomUUID();
        currentMs += 1_000;
        await act("trial_close", { requestId: closeId });
        const base = currentMs;
        for (const leg of claim.legs) {
          const nonce = claim.laneChallenges.find((c) => c.bindingId === leg.bindingId)!.nonce;
          recordedChecks.push({
            kind: "refused",
            bindingId: leg.bindingId,
            clientUuid: uuids.get(leg.bindingId)!,
            relayId: leg.relayId,
            exitId: leg.exitId,
            purpose: leg.purpose,
            path: leg.path,
            nonceSha256: sha256(nonce),
            requestId: closeId,
            coreInstance: leg.relayId === relayIds[0] ? r1.instanceId : r2.instanceId,
            attemptedAt: new Date(base + 200).toISOString(),
            observedAt: new Date(base + 600).toISOString(),
            receiverHealthy: true,
            witnessSource: "independent_receiver",
            refusal: {
              receiverHealthyBeforeAt: new Date(base + 100).toISOString(),
              transportClosedAt: new Date(base + 300).toISOString(),
              receiverHealthyAfterAt: new Date(base + 500).toISOString(),
            },
          });
        }
        currentMs += 1_000;
        const closed = await act("trial_close", { requestId: closeId });
        assert.equal((closed.json() as { delivery: { phase: string } }).delivery.phase, "awaiting_signoff");

        // Start activate WITHOUT any formal_reached witness -> MUST fail closed immediately via pause_local
        // (no unbilled open lanes left behind even if no second user request ever arrives or Auth crashes!).
        const actId = randomUUID();
        const openAttempt = await act("activate", { requestId: actId });
        assert.equal(openAttempt.statusCode, 200);
        const afterFailClosed = openAttempt.json() as { delivery: { phase: string; activatedAt: string | null } };
        assert.equal(afterFailClosed.delivery.phase, "activating");
        assert.equal(afterFailClosed.delivery.activatedAt, null);
        // MUST have already failed closed back to "prepared" on BOTH relays right inside the first call!
        assert.equal(r1.getLanes().every((l) => l.phase === "prepared"), true);
        assert.equal(r2.getLanes().every((l) => l.phase === "prepared"), true);
      } finally {
        await app.close();
      }
    });
  } finally {
    await Promise.all(cleanups.map((closeFn) => closeFn()));
  }
});

test("Opt-in local owner slot binder writes exact generation scope atomically, refuses occupied/wrong scope, and releases only matching generation", async () => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "nsp-local-slot-binder-")));
  try {
    chmodSync(root, 0o700);
    const dir1 = join(root, "r1");
    const dir2 = join(root, "r2");
    mkdirSync(dir1, { mode: 0o700 });
    mkdirSync(dir2, { mode: 0o700 });
    chmodSync(dir1, 0o700);
    chmodSync(dir2, 0o700);

    const writeManifest = (dir: string, op: string, port: number, tag: string, stem: string) => {
      const manifest = {
        operation: op,
        inboundId: 1,
        inboundTag: tag,
        inboundPort: port,
        minGeneration: 1,
        roles: [
          { email: `${stem}-a`, flow: "xtls-rprx-vision", target: "127.0.0.1:28001", maxRawBytes: 16 * 1024 * 1024 },
          { email: `${stem}-b`, flow: "xtls-rprx-vision", target: "127.0.0.1:28002", maxRawBytes: 16 * 1024 * 1024 },
          { email: `${stem}-daily`, flow: "", target: "127.0.0.1:28003", maxRawBytes: 16 * 1024 * 1024 },
        ],
      };
      const file = join(dir, "manifest.json");
      writeFileSync(file, JSON.stringify(manifest), { mode: 0o600 });
      chmodSync(file, 0o600);
    };
    writeManifest(dir1, "close_admission:1", 24443, "inbound-24443", "fixed-bind-r1");
    writeManifest(dir2, "close_admission:2", 25443, "inbound-25443", "fixed-bind-r2");

    const auth1: XuiNodeAuth = { baseUrl: "http://127.0.0.1:24001/", apiToken: "tok-1" };
    const auth2: XuiNodeAuth = { baseUrl: "http://127.0.0.1:25001/", apiToken: "tok-2" };
    const target1 = routerManagementTarget(auth1);
    const target2 = routerManagementTarget(auth2);

    const cfg = validateLocalRouterSlotBindings({
      relays: [
        {
          managementTarget: target1,
          manifestDir: dir1,
          operation: "close_admission:1",
          inboundId: 1,
          inboundTag: "inbound-24443",
          inboundPort: 24443,
          emails: ["fixed-bind-r1-a", "fixed-bind-r1-b", "fixed-bind-r1-daily"],
        },
        {
          managementTarget: target2,
          manifestDir: dir2,
          operation: "close_admission:2",
          inboundId: 1,
          inboundTag: "inbound-25443",
          inboundPort: 25443,
          emails: ["fixed-bind-r2-a", "fixed-bind-r2-b", "fixed-bind-r2-daily"],
        },
      ],
    });
    const binder = createLocalRouterSlotBinder(cfg);
    const relay1 = {
      nodeId: 1,
      managementTarget: target1,
      fixedInboundTag: "inbound-24443",
      fixtureInboundPort: 24443,
      clients: [
        { inboundId: 1, clientUuid: "11111111-1111-4111-8111-111111111111", clientEmail: "fixed-bind-r1-a", subId: "sub-a", flow: "xtls-rprx-vision" },
        { inboundId: 1, clientUuid: "22222222-2222-4222-8222-222222222222", clientEmail: "fixed-bind-r1-b", subId: "sub-b", flow: "xtls-rprx-vision" },
        { inboundId: 1, clientUuid: "33333333-3333-4333-8333-333333333333", clientEmail: "fixed-bind-r1-daily", subId: "sub-d", flow: "" },
      ],
    };

    // 1. Bind generation 1 succeeds and writes active-generation.json (0600).
    await binder.bindLocalGenerationScope(auth1, 1, relay1);
    const activeFile = join(dir1, "active-generation.json");
    assert.equal(existsSync(activeFile), true);
    const written = JSON.parse(readFileSync(activeFile, "utf8")) as { generation: number; clients: unknown[] };
    assert.equal(written.generation, 1);
    assert.equal(written.clients.length, 3);

    // 2. Existing active scope MUST refuse overwrite (O_CREAT|O_EXCL -> router_fixed_group_occupied).
    await assert.rejects(
      () => binder.bindLocalGenerationScope(auth1, 2, relay1),
      (err: unknown) => (err as { code?: string })?.code === "router_fixed_group_occupied",
    );

    // 3. Wrong generation release MUST fail closed and preserve active-generation.json!
    await assert.rejects(
      () => binder.releaseLocalGenerationScope(auth1, 99, relay1),
      (err: unknown) => (err as { code?: string })?.code === "router_release_readback_unproven",
    );
    assert.equal(existsSync(activeFile), true);

    // 4. Matching generation release removes active-generation.json cleanly; wrong email refused.
    await binder.releaseLocalGenerationScope(auth1, 1, relay1);
    assert.equal(existsSync(activeFile), false);
    await assert.rejects(
      () =>
        binder.bindLocalGenerationScope(auth1, 2, {
          ...relay1,
          clients: [
            { ...relay1.clients[0]!, clientEmail: "rogue-email" },
            relay1.clients[1]!,
            relay1.clients[2]!,
          ],
        }),
      (err: unknown) => (err as { code?: string })?.code === "router_fixed_inventory_unproven",
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("Native local operator maintenance prepareRouterFixedGroup: default off, opt-in updateXrayTemplate + readback succeeds without wrapper, fails closed on active generation or restart digest drift", async () => {
  let currentMs = Date.now();
  const clock = () => new Date(currentMs);
  const cleanups: Array<() => Promise<void>> = [];
  const root = realpathSync(mkdtempSync(join(tmpdir(), "nsp-local-native-prep-")));
  chmodSync(root, 0o700);
  cleanups.push(async () => {
    rmSync(root, { recursive: true, force: true });
  });

  const r1 = await startLoopbackManagedRelayHarness({
    token: "tok-prep-r1",
    inboundPort: 28443,
    inboundTag: "inbound-28443",
    instanceId: "55555555555555555555555555555555",
    nowMs: () => currentMs,
  });
  cleanups.push(() => r1.close());
  const r2 = await startLoopbackManagedRelayHarness({
    token: "tok-prep-r2",
    inboundPort: 29443,
    inboundTag: "inbound-29443",
    instanceId: "66666666666666666666666666666666",
    nowMs: () => currentMs,
  });
  cleanups.push(() => r2.close());

  try {
    await withAuthenticationDatabase(async (db) => {
      const adminId = insertAuthenticationUser(db, {
        email: "admin-native-prep@demo.invalid",
        passwordHash: "synthetic",
        role: "admin",
        status: "active",
      });
      const session = createFreshAdminSession(db, adminId, clock());
      const headers = { cookie: session.cookie, "x-csrf-token": session.csrfToken };

      const seedApp = buildApp({
        trafficAdmin: {
          database: db,
          tokenHmacKeyring: TOKEN_KEYRING,
          encKeyring: TOKEN_KEYRING,
          deliveryEncKeyring: DELIVERY_KEYRING,
          csrfSigningKey: CSRF_KEY,
          allowLocalLoopback: true,
          now: clock,
        },
      });
      let relayIds: [number, number];
      let e1Ids: { proxy: number; carrier: number; host: number };
      let e2Ids: { proxy: number; carrier: number; host: number };
      try {
        const mkNode = async (code: string, ip: string, baseUrl: string, apiToken: string) => {
          const res = await seedApp.inject({
            method: "POST",
            url: "/api/admin/traffic/nodes",
            headers,
            payload: { code, label: code, baseUrl, relayIp: ip, apiToken, billingMultiplier: 2 },
          });
          assert.equal(res.statusCode, 201, res.body);
          return (res.json() as { node: { id: number } }).node.id;
        };
        relayIds = [
          await mkNode("pr1", "203.0.113.121", r1.baseUrl, "tok-prep-r1"),
          await mkNode("pr2", "203.0.113.122", r2.baseUrl, "tok-prep-r2"),
        ];
        const imp = async (ip: string, region: string, seed: number) => {
          const rawText =
            "NSP-EXIT://" +
            Buffer.from(
              JSON.stringify({
                v: 1,
                hostLabel: `prep-${region}`,
                primaryIp: ip,
                region,
                exits: [
                  {
                    label: `prep-p-${region}`,
                    connectHost: ip,
                    connectPort: 26001,
                    protocol: "shadowsocks",
                    method: "2022-blake3-aes-128-gcm",
                    password: Buffer.alloc(16, seed).toString("base64"),
                  },
                  { connectHost: ip, connectPort: 51820, protocol: "freedom_redirect" },
                ],
              }),
            ).toString("base64url");
          const res = await seedApp.inject({
            method: "POST",
            url: "/api/admin/traffic/residential-pool/import",
            headers,
            payload: { rawText, allocationMode: "exclusive" },
          });
          const exits = (
            res.json() as { residentialPool: { exits: Array<{ id: number; hostId: number; egressIp: string; exitClass: string }> } }
          ).residentialPool.exits;
          const p = exits.find((e) => e.egressIp === ip && e.exitClass === "proxy")!;
          const c = exits.find((e) => e.egressIp === ip && e.exitClass === "wg_carrier")!;
          return { proxy: p.id, carrier: c.id, host: p.hostId };
        };
        e1Ids = await imp("198.51.100.61", "TW", 61);
        e2Ids = await imp("198.51.100.62", "TW", 62);
      } finally {
        await seedApp.close();
      }

      const e1Peer = await startManagedPeerHarness({ hostId: e1Ids.host, carrierExitId: e1Ids.carrier, egressIp: "198.51.100.61", token: "tok-e1-prep" });
      cleanups.push(() => e1Peer.close());
      const e2Peer = await startManagedPeerHarness({ hostId: e2Ids.host, carrierExitId: e2Ids.carrier, egressIp: "198.51.100.62", token: "tok-e2-prep" });
      cleanups.push(() => e2Peer.close());

      const inv = validateTrustedResidentialInventory({
        allowLocalLoopback: true,
        hosts: [
          {
            hostId: e1Ids.host,
            carrierExitId: e1Ids.carrier,
            egressIp: "198.51.100.61",
            authoritativeRegion: "TW",
            managementBaseUrl: e1Peer.baseUrl,
            managementApiToken: "tok-e1-prep",
            approvedSlots: [
              { cidr: "10.197.1.0/30", serverAddress: "10.197.1.1", clientAddress: "10.197.1.2" },
              { cidr: "10.197.1.4/30", serverAddress: "10.197.1.5", clientAddress: "10.197.1.6" },
            ],
          },
          {
            hostId: e2Ids.host,
            carrierExitId: e2Ids.carrier,
            egressIp: "198.51.100.62",
            authoritativeRegion: "TW",
            managementBaseUrl: e2Peer.baseUrl,
            managementApiToken: "tok-e2-prep",
            approvedSlots: [
              { cidr: "10.197.2.0/30", serverAddress: "10.197.2.1", clientAddress: "10.197.2.2" },
            ],
          },
        ],
      });

      const selection = {
        primaryRelayId: relayIds[0],
        secondaryRelayId: relayIds[1],
        primaryExitId: e1Ids.proxy,
        standbyExitId: e2Ids.proxy,
        requestId: randomUUID(),
        confirmedIps: {
          primaryRelay: "203.0.113.121",
          secondaryRelay: "203.0.113.122",
          primaryExit: "198.51.100.61",
          standbyExit: "198.51.100.62",
        },
      };
      const inboundIdByNodeId = { [String(relayIds[0])]: 1, [String(relayIds[1])]: 1 };
      const groupId = sha256(
        JSON.stringify([
          selection.primaryRelayId,
          selection.secondaryRelayId,
          selection.primaryExitId,
          selection.standbyExitId,
          "203.0.113.121",
          "203.0.113.122",
          "198.51.100.61",
          "198.51.100.62",
        ]),
      );
      const r1Emails = [
        `fixed-${groupId.slice(0, 24)}-r1-a`,
        `fixed-${groupId.slice(0, 24)}-r1-b`,
        `fixed-${groupId.slice(0, 24)}-r1-daily`,
      ] as const;
      const r2Emails = [
        `fixed-${groupId.slice(0, 24)}-r2-a`,
        `fixed-${groupId.slice(0, 24)}-r2-b`,
        `fixed-${groupId.slice(0, 24)}-r2-daily`,
      ] as const;

      const dir1 = join(root, "r1-slot");
      const dir2 = join(root, "r2-slot");
      mkdirSync(dir1, { mode: 0o700 });
      mkdirSync(dir2, { mode: 0o700 });
      chmodSync(dir1, 0o700);
      chmodSync(dir2, 0o700);
      const writeManifest = (dir: string, nodeId: number, port: number, tag: string, emails: readonly [string, string, string]) => {
        const f = join(dir, "manifest.json");
        writeFileSync(
          f,
          JSON.stringify({
            operation: `close_admission:${nodeId}`,
            inboundId: 1,
            inboundTag: tag,
            inboundPort: port,
            minGeneration: 1,
            roles: [
              { email: emails[0], flow: "xtls-rprx-vision", target: "127.0.0.1:28101", maxRawBytes: 16 * 1024 * 1024 },
              { email: emails[1], flow: "xtls-rprx-vision", target: "127.0.0.1:28102", maxRawBytes: 16 * 1024 * 1024 },
              { email: emails[2], flow: "", target: "127.0.0.1:28103", maxRawBytes: 16 * 1024 * 1024 },
            ],
          }),
          { mode: 0o600 },
        );
        chmodSync(f, 0o600);
      };
      writeManifest(dir1, relayIds[0], 28443, "inbound-28443", r1Emails);
      writeManifest(dir2, relayIds[1], 29443, "inbound-29443", r2Emails);

      const binder = createLocalRouterSlotBinder(
        validateLocalRouterSlotBindings({
          relays: [
            {
              managementTarget: routerManagementTarget(r1.auth),
              manifestDir: dir1,
              operation: `close_admission:${relayIds[0]}`,
              inboundId: 1,
              inboundTag: "inbound-28443",
              inboundPort: 28443,
              emails: r1Emails,
            },
            {
              managementTarget: routerManagementTarget(r2.auth),
              manifestDir: dir2,
              operation: `close_admission:${relayIds[1]}`,
              inboundId: 1,
              inboundTag: "inbound-29443",
              inboundPort: 29443,
              emails: r2Emails,
            },
          ],
        }),
      );

      const requestedPeers = {
        e1_business: { cidr: "10.197.1.0/30", serverAddress: "10.197.1.1", clientAddress: "10.197.1.2" },
        e1_probe: { cidr: "10.197.1.4/30", serverAddress: "10.197.1.5", clientAddress: "10.197.1.6" },
        e2_business: { cidr: "10.197.2.0/30", serverAddress: "10.197.2.1", clientAddress: "10.197.2.2" },
      };

      const prevEnv = {
        TRAFFIC_ALLOW_LOCAL_MOCK: process.env.TRAFFIC_ALLOW_LOCAL_MOCK,
        ROUTER_LOCAL_MANAGED_CORE: process.env.ROUTER_LOCAL_MANAGED_CORE,
        ROUTER_LOCAL_FIXED_MAINTENANCE: process.env.ROUTER_LOCAL_FIXED_MAINTENANCE,
      };
      process.env.TRAFFIC_ALLOW_LOCAL_MOCK = "true";
      process.env.ROUTER_LOCAL_MANAGED_CORE = "true";
      delete process.env.ROUTER_LOCAL_FIXED_MAINTENANCE;

      let defaultXui: ReturnType<typeof createAuthTrafficXuiClient>;
      let maintXui: ReturnType<typeof createAuthTrafficXuiClient>;
      try {
        // 1. Default runtime (without nativeLocalFixedMaintenance) MUST NOT expose prepareFixedTopology.
        defaultXui = createAuthTrafficXuiClient(
          { nodeEnv: "test", host: "127.0.0.1" },
          { managedResidentialInventory: inv, localSlotBinder: binder },
          (nodeId) => readRouterMeterAuth(db, TOKEN_KEYRING, nodeId),
          db,
        );
        assert.equal(defaultXui.routerSlotRuntime?.prepareFixedTopology, undefined);

        // 2. Opt-in isolated local maintenance client exposes native prepareFixedTopology using updateXrayTemplate.
        maintXui = createAuthTrafficXuiClient(
          { nodeEnv: "test", host: "127.0.0.1" },
          { managedResidentialInventory: inv, localSlotBinder: binder, nativeLocalFixedMaintenance: true },
          (nodeId) => readRouterMeterAuth(db, TOKEN_KEYRING, nodeId),
          db,
        );
        assert.equal(typeof maintXui.routerSlotRuntime?.prepareFixedTopology, "function");
      } finally {
        for (const [k, v] of Object.entries(prevEnv)) {
          if (v === undefined) delete process.env[k];
          else process.env[k] = v;
        }
      }

      for (const [i, id] of relayIds.entries()) {
        const inbs = await defaultXui.listInbounds(i === 0 ? r1.auth : r2.auth);
        recordNodePollEvidence(db, id, inbs, currentMs - 15_000);
        recordNodePollEvidence(db, id, inbs, currentMs);
      }

      await assert.rejects(
        () =>
          prepareRouterFixedGroup(
            { database: db, encKeyring: TOKEN_KEYRING, xuiClient: defaultXui, allowLocalLoopback: true, now: clock },
            selection,
            requestedPeers,
            adminId,
            inboundIdByNodeId,
          ),
        (err: unknown) => (err as { code?: string })?.code === "router_fixed_maintenance_unavailable",
      );

      // 3. Active generation file on disk MUST refuse maintenance before writing template!
      const activeMarker = join(dir1, "active-generation.json");
      writeFileSync(activeMarker, JSON.stringify({ generation: 1 }), { mode: 0o600 });
      chmodSync(activeMarker, 0o600);
      const beforeR1Tpl = r1.getTemplate();
      await assert.rejects(
        () =>
          prepareRouterFixedGroup(
            { database: db, encKeyring: TOKEN_KEYRING, xuiClient: maintXui, allowLocalLoopback: true, now: clock },
            selection,
            requestedPeers,
            adminId,
            inboundIdByNodeId,
          ),
        (err: unknown) => (err as { code?: string })?.code === "router_fixed_prepare_manual_recovery",
      );
      assert.equal(r1.getTemplate(), beforeR1Tpl);
      assert.equal(r1.getRestartCount(), 0);
      rmSync(activeMarker);
      // Clear the rejected prepare_started marker so we can verify the clean path in the same isolated DB.
      db.prepare("DELETE FROM traffic_control_events WHERE event_type = 'router_fixed_prepare_started'").run();

      // 4. Restart digest drift MUST fail closed and never commit router_fixed_prepared!
      r2.setSimulateDigestDriftOnRestart(true);
      await assert.rejects(
        () =>
          prepareRouterFixedGroup(
            { database: db, encKeyring: TOKEN_KEYRING, xuiClient: maintXui, allowLocalLoopback: true, now: clock },
            selection,
            requestedPeers,
            adminId,
            inboundIdByNodeId,
          ),
        (err: unknown) => (err as { code?: string })?.code === "router_fixed_prepare_manual_recovery",
      );
      assert.equal(
        (db.prepare("SELECT COUNT(*) AS n FROM traffic_control_events WHERE event_type = 'router_fixed_prepared'").all()[0] as { n: number }).n,
        0,
      );

      // Reset r1/r2 templates cleanly and re-run native prepareRouterFixedGroup cleanly (zero wrapXuiWithPrepareFixedTopology!).
      r2.setSimulateDigestDriftOnRestart(false);
      r1.setTemplate(beforeR1Tpl);
      r2.setTemplate(
        JSON.stringify({
          outbounds: [
            { tag: "direct", protocol: "freedom" },
            { tag: "blocked", protocol: "blackhole" },
          ],
          routing: {
            rules: [{ type: "field", inboundTag: ["inbound-29443"], outboundTag: "blocked" }],
          },
        }),
      );
      db.prepare("DELETE FROM traffic_control_events WHERE event_type = 'router_fixed_prepare_started'").run();

      const prepared = await prepareRouterFixedGroup(
        { database: db, encKeyring: TOKEN_KEYRING, xuiClient: maintXui, allowLocalLoopback: true, now: clock },
        selection,
        requestedPeers,
        adminId,
        inboundIdByNodeId,
      );
      assert.equal(prepared.group.id, groupId);
      assert.equal(prepared.routingDigests.length, 2);
      assert.ok(r1.getRestartCount() >= 1);
      assert.ok(r2.getRestartCount() >= 1);
      assert.equal(
        (db.prepare("SELECT COUNT(*) AS n FROM traffic_control_events WHERE event_type = 'router_fixed_prepared'").all()[0] as { n: number }).n,
        1,
      );
    });
  } finally {
    await Promise.all(cleanups.map((closeFn) => closeFn()));
  }
});
