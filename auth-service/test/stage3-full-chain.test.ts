import assert from "node:assert/strict";
import { execFile, execFileSync, spawn, type ChildProcess } from "node:child_process";
import { promisify } from "node:util";
import {
  createHash,
  createHmac,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  randomUUID,
  sign as cryptoSign,
} from "node:crypto";
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { buildApp } from "../src/app.js";
import { initializeDatabase, openAndVerifyDatabase, type DatabaseConnection } from "../src/db.js";
import { issueCsrfToken } from "../src/http/csrf.js";
import { computeSessionTokenHash, generateSessionToken } from "../src/session/session-token.js";
import { prepareRouterFixedGroup } from "../src/traffic/residential-exit-service.js";
import {
  prepareRouterDevicePreflightBundle,
  type RouterOnboardingEvidence,
  type RouterOnboardingRuntime,
  type RouterOnboardingScope,
} from "../src/traffic/router-onboarding.js";
import type { RouterDeliveryOperation } from "../src/traffic/router-onboarding-state.js";
import {
  loadTrustedXr30RuntimeMasterProvider,
  XR30_OPKG_MANIFEST_KIND,
  XR30_STANDARD_SAMPLE_WG_LAYOUT,
  type Xr30OpkgSoftwareBaseManifest,
} from "../src/traffic/router-runtime-master.js";
import type {
  RouterPairedPeer,
  RouterPeerPairing,
  RouterPeerSlot,
  RouterSlotRuntime,
} from "../src/traffic/router-slot-leases.js";
import {
  computeWorkerKexPossessionProofHex,
  createWireGuardKeyPossessionProof,
  generateWireGuardKeyPair,
  readAuthenticatedPairedDeviceKeys,
} from "../src/traffic/router-wg-key-pairing.js";
import {
  applyXr30StandardSampleToTargetRoot,
  type Xr30StandardSupplementDeliveryBundle,
} from "../src/traffic/router-xr30-standard-sample.js";
import {
  buildGroupClaimReceiptSigningPayload,
  type Stage2LocalDeployRuntimeConfig,
  type Stage3FourEndRole,
} from "../src/traffic/stage2-oneclick-delivery.js";
import { encryptTrafficSecret } from "../src/traffic/traffic-crypto.js";
import { recordNodePollEvidence } from "../src/traffic/traffic-service.js";
import type {
  XuiClient,
  XuiInboundSummary,
  XuiNodeAuth,
  XuiRemoteClient,
  XuiXrayTemplateSnapshot,
} from "../src/traffic/xui-client.js";
import { insertAuthenticationUser } from "./auth/helpers.js";
import { CSRF_KEY, DELIVERY_KEYRING, TOKEN_KEYRING } from "./payment/helpers.js";

const execFileAsync = promisify(execFile);
const sha256 = (value: string | Buffer) => createHash("sha256").update(value).digest("hex");
const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const LIVE_GUARDIAN_DIR = resolve(THIS_DIR, "../../../live-guardian");
const LIVE_GUARDIAN_BIN = join(LIVE_GUARDIAN_DIR, "bin");
const LIVE_GUARDIAN_RO = join(LIVE_GUARDIAN_DIR, "固定只读返回端");
const PYTHON_BIN = process.env.STAGE3_PYTHON_BIN ?? "/Users/fangsixiao/.local/bin/python3.11";
const PY_ENV_PATH = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin";

const X25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b656e04220420", "hex");
const X25519_SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");

function formatCstNow(date: Date = new Date()): { dateDash: string; dateNoDash: string; hms: string; full: string } {
  const cstMs = date.getTime() + 8 * 60 * 60 * 1000;
  const d = new Date(cstMs);
  const pad = (n: number) => String(n).padStart(2, "0");
  const dateDash = `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}`;
  const dateNoDash = dateDash.replaceAll("-", "");
  const hms = `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}`;
  return { dateDash, dateNoDash, hms, full: `${dateDash} ${hms}` };
}

function createAdminSession(database: DatabaseConnection, userId: number, now: Date) {
  const token = generateSessionToken(TOKEN_KEYRING, () => Buffer.alloc(32, (userId % 200) + 61));
  const familyId = `stage3-family-${userId}-${randomUUID().slice(0, 8)}`;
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

function makeSyntheticOpkgManifest(): Xr30OpkgSoftwareBaseManifest {
  return {
    kind: XR30_OPKG_MANIFEST_KIND,
    manifestId: "xr30-opkg-stage3-20261218",
    board: "cmcc,xr30-emmc",
    target: "mediatek/filogic",
    arch: "aarch64",
    kernelVersion: "6.12.108",
    distro: "Kwrt 09.23.2026",
    sourceHasPreconfiguredCustomerServices: false,
    provenance: {
      reviewedBy: "stage3-offline-verifier",
      reviewRef: "opkg-review/xr30-stage3-20261218",
      reviewedAt: "2026-12-18T02:00:00.000Z",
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
        rules: [{ type: "field", inboundTag: [inboundTag], outboundTag: "blocked" }],
      },
    }),
  };
}

function createStage3XuiAndPeerRuntime(
  peerSlotsByHost: ReadonlyMap<number, readonly RouterPeerSlot[]>,
  getDb: () => DatabaseConnection,
  clock: () => Date,
): {
  readonly xuiClient: XuiClient;
  readonly peerWriteLog: Array<{ readonly action: string; readonly hostId: number; readonly role: string; readonly generation: number; readonly pubKey: string }>;
  readonly installedPeers: Map<string, RouterPairedPeer>;
  readonly deliveryRuntime: RouterOnboardingRuntime;
} {
  const templates = new Map<string, XuiXrayTemplateSnapshot>();
  const stagedRelays = new Map<string, { generation: number; clients: XuiRemoteClient[] }>();
  const peerWriteLog: Array<{ readonly action: string; readonly hostId: number; readonly role: string; readonly generation: number; readonly pubKey: string }> = [];
  const installedPeers = new Map<string, RouterPairedPeer>();

  const peerKey = (generation: number, hostId: number, role: string, clientAddress: string) =>
    `${generation}:${hostId}:${role}:${clientAddress}`;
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
    clients: [...stagedRelays.entries()].filter(([k]) => k.startsWith(`${baseUrl}:`)).flatMap(([, v]) => v.clients),
  });
  const getTpl = (baseUrl: string) => {
    let tpl = templates.get(baseUrl);
    if (!tpl) {
      tpl = makeInitialXrayTemplate("inbound-443");
      templates.set(baseUrl, tpl);
    }
    return tpl;
  };

  const routerSlotRuntime: RouterSlotRuntime = {
    async prepareFixedTopology(auth, input) {
      templates.set(auth.baseUrl, input.next);
      return { groupId: input.groupId, managementTarget: input.relay.managementTarget, isolatedMaintenance: true };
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
    async readPairedDeviceKeys(pairing: RouterPeerPairing) {
      return readAuthenticatedPairedDeviceKeys(getDb(), pairing);
    },
    async writePairedPeer(fence, peer, action) {
      peerWriteLog.push({
        action,
        hostId: peer.hostId,
        role: peer.role,
        generation: fence.generation,
        pubKey: peer.devicePublicKey,
      });
      const k = peerKey(fence.generation, peer.hostId, peer.role, peer.clientAddress);
      if (action === "add") {
        installedPeers.set(k, { ...peer });
      } else {
        installedPeers.delete(k);
      }
      return { ...fence, outcome: "applied", noSharedRestart: true };
    },
    async readPairedPeer(generation, peer) {
      const k = peerKey(generation, peer.hostId, peer.role, peer.clientAddress);
      return installedPeers.get(k) ?? null;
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

  const xuiClient: XuiClient = {
    routerSlotRuntime,
    async testConnection() {
      return { ok: true, inboundCount: 1, enabledInboundCount: 1, clientCount: 0, latencyMs: 5, error: null };
    },
    async listInbounds(auth: XuiNodeAuth) { return [inboundFor(auth.baseUrl)]; },
    async addInboundClient() { return undefined; },
    async updateInboundClient() { return undefined; },
    async updateInboundClientComment() { return undefined; },
    async deleteInboundClient() { return undefined; },
    async bulkSetEnable() { return undefined; },
    async bulkAdjust() { return undefined; },
    async resetClientTraffic() { return undefined; },
    async fetchClientSubLinks() { return []; },
    async getXrayTemplate(auth: XuiNodeAuth) { return getTpl(auth.baseUrl); },
    async verifyRouterDailyPath(_auth, input) {
      return { tag: String(input.outbound.tag), httpStatus: 204, delayMs: 12, observedEgressIp: input.expectedEgressIp };
    },
    async verifyRouterWireGuardPath(_auth, input) {
      return { tag: String(input.outbound.tag), handshake: true, observedEgressIp: input.expectedEgressIp };
    },
  };

  const appliedOps = new Map<string, {
    readonly mode: "closed" | "trial" | "open";
    readonly completedAt: string;
    readonly trialBytes: number;
    readonly trialDeadline?: string;
  }>();

  const deliveryRuntime: RouterOnboardingRuntime = {
    localBoundedTrial: true,
    prepareDeviceBundle: prepareRouterDevicePreflightBundle,
    async apply(scope: RouterOnboardingScope, operation: RouterDeliveryOperation, limits) {
      const mode = operation.command === "trial_start" ? "trial" : operation.command === "activate" || operation.command === "resume" ? "open" : "closed";
      appliedOps.set(`${scope.accountId}:${scope.generation}:${operation.requestId}`, {
        mode,
        completedAt: clock().toISOString(),
        trialBytes: limits.trialBytes,
        ...(limits.trialDeadline ? { trialDeadline: limits.trialDeadline } : {}),
      });
    },
    async inspect(scope: RouterOnboardingScope, operation?: RouterDeliveryOperation): Promise<RouterOnboardingEvidence> {
      const nowIso = clock().toISOString();
      if (!operation) {
        return {
          generation: scope.generation,
          deliveryId: scope.deliveryId,
          configurationVersion: scope.configurationVersion,
          deviceId: scope.deviceId,
          requestId: null,
          observedAt: nowIso,
          terminal: true,
          safeToContinue: true,
          noSharedRestart: true,
          legs: scope.legs.map((l) => ({
            bindingId: l.bindingId,
            clientUuid: l.clientUuid,
            relayId: l.relayId,
            exitId: l.exitId,
            rawUp: 0,
            rawDown: 0,
            mode: "closed",
            drained: true,
            independentReachability: false,
            independentTrafficBlocked: true,
          })),
        };
      }
      const applied = appliedOps.get(`${scope.accountId}:${scope.generation}:${operation.requestId}`);
      if (!applied) {
        return {
          generation: scope.generation,
          deliveryId: scope.deliveryId,
          configurationVersion: scope.configurationVersion,
          deviceId: scope.deviceId,
          requestId: operation.requestId,
          observedAt: nowIso,
          terminal: false,
          safeToContinue: true,
          noSharedRestart: true,
          legs: scope.legs.map((l) => ({
            bindingId: l.bindingId,
            clientUuid: l.clientUuid,
            relayId: l.relayId,
            exitId: l.exitId,
            rawUp: 0,
            rawDown: 0,
            mode: "closed",
            drained: true,
            independentReachability: false,
            independentTrafficBlocked: true,
          })),
        };
      }
      return {
        generation: scope.generation,
        deliveryId: scope.deliveryId,
        configurationVersion: scope.configurationVersion,
        deviceId: scope.deviceId,
        requestId: operation.requestId,
        observedAt: nowIso,
        completedAt: applied.completedAt,
        terminal: true,
        safeToContinue: true,
        noSharedRestart: true,
        legs: scope.legs.map((l) => ({
          bindingId: l.bindingId,
          clientUuid: l.clientUuid,
          relayId: l.relayId,
          exitId: l.exitId,
          rawUp: 0,
          rawDown: 0,
          mode: applied.mode,
          drained: applied.mode === "closed",
          independentReachability: applied.mode === "open",
          independentTrafficBlocked: applied.mode === "closed",
        })),
        ...(operation.command === "trial_start"
          ? {
              boundedTrial: {
                deadlineAt: operation.deadlineAt,
                combinedRawByteLimit: applied.trialBytes,
                enforcedAtExecutor: true,
                controlledTargetsOnly: true,
              },
            }
          : {}),
      };
    },
  };

  return { xuiClient, peerWriteLog, installedPeers, deliveryRuntime };
}

function seedStage3Topology(db: DatabaseConnection, nowIso: string) {
  const nowMs = Date.parse(nowIso);
  const r1Ip = "198.51.100.11";
  const r2Ip = "198.51.100.12";
  const e1Ip = "203.0.113.21";
  const e2Ip = "203.0.113.22";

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
        code, `Relay ${code}`, relayIp, relayIp,
        encUrl.keyVersion, encUrl.nonce, encUrl.ciphertext, encUrl.tag,
        encTok.keyVersion, encTok.nonce, encTok.ciphertext, encTok.tag,
        nowIso, nowIso, nowIso,
      );
    const id = Number(r.lastInsertRowid);
    recordNodePollEvidence(db, id, [], nowMs - 60_000);
    recordNodePollEvidence(db, id, [], nowMs);
    return id;
  };
  const r1 = insertNode("r1-s3", r1Ip, "https://panel-r1-s3.example.test:2053");
  const r2 = insertNode("r2-s3", r2Ip, "https://panel-r2-s3.example.test:2053");

  const h1 = Number(
    db.prepare(`INSERT INTO residential_exit_hosts (host_key, label, region, isp, source_type, primary_ip, created_at, updated_at) VALUES ('e1-host-s3', 'Primary E1', 'US-LA', 'ATT', 'managed_host', ?, ?, ?)`)
      .run(e1Ip, nowIso, nowIso).lastInsertRowid,
  );
  const h2 = Number(
    db.prepare(`INSERT INTO residential_exit_hosts (host_key, label, region, isp, source_type, primary_ip, created_at, updated_at) VALUES ('e2-host-s3', 'Standby E2', 'US-SJ', 'Comcast', 'managed_host', ?, ?, ?)`)
      .run(e2Ip, nowIso, nowIso).lastInsertRowid,
  );

  const e1ProxyA = Number(
    db.prepare(
      `INSERT INTO residential_exits (
         exit_key, host_id, label, region, isp, exit_class, protocol, connect_host, connect_port,
         egress_ip, allocation_mode, max_accounts, purity_status, health_status, last_probed_at, created_at, updated_at
       ) VALUES ('e1-s3-a:26001', ?, 'E1 Daily Proxy A', 'US-LA', 'ATT', 'proxy', 'socks', 'e1-proxy-a.example.test', 26001, ?, 'shared', 4, 'clean', 'ok', ?, ?, ?)`,
    ).run(h1, e1Ip, nowIso, nowIso, nowIso).lastInsertRowid,
  );
  const e1ProxyB = Number(
    db.prepare(
      `INSERT INTO residential_exits (
         exit_key, host_id, label, region, isp, exit_class, protocol, connect_host, connect_port,
         egress_ip, allocation_mode, max_accounts, purity_status, health_status, last_probed_at, created_at, updated_at
       ) VALUES ('e1-s3-b:26002', ?, 'E1 Daily Proxy B', 'US-LA', 'ATT', 'proxy', 'socks', 'e1-proxy-b.example.test', 26002, ?, 'shared', 4, 'clean', 'ok', ?, ?, ?)`,
    ).run(h1, e1Ip, nowIso, nowIso, nowIso).lastInsertRowid,
  );
  const e1Wg = Number(
    db.prepare(
      `INSERT INTO residential_exits (
         exit_key, host_id, label, region, isp, exit_class, protocol, connect_host, connect_port,
         egress_ip, allocation_mode, max_accounts, purity_status, health_status, last_probed_at, created_at, updated_at
       ) VALUES ('e1-s3:wg', ?, 'E1 WG Carrier', 'US-LA', 'ATT', 'wg_carrier', 'freedom_redirect', ?, 51820, ?, 'shared', 6, 'clean', 'ok', ?, ?, ?)`,
    ).run(h1, e1Ip, e1Ip, nowIso, nowIso, nowIso).lastInsertRowid,
  );
  const e2Wg = Number(
    db.prepare(
      `INSERT INTO residential_exits (
         exit_key, host_id, label, region, isp, exit_class, protocol, connect_host, connect_port,
         egress_ip, allocation_mode, max_accounts, purity_status, health_status, last_probed_at, created_at, updated_at
       ) VALUES ('e2-s3:wg', ?, 'E2 WG Carrier', 'US-SJ', 'Comcast', 'wg_carrier', 'freedom_redirect', ?, 51820, ?, 'shared', 6, 'clean', 'ok', ?, ?, ?)`,
    ).run(h2, e2Ip, e2Ip, nowIso, nowIso, nowIso).lastInsertRowid,
  );

  // Pool of distinct WG peer slots on shared E1 & E2 hosts for Tenant A and Tenant B
  const peerSlotsByHost = new Map<number, RouterPeerSlot[]>([
    [
      h1,
      [
        { cidr: "10.66.1.0/30", serverAddress: "10.66.1.1", clientAddress: "10.66.1.2" },
        { cidr: "10.66.1.4/30", serverAddress: "10.66.1.5", clientAddress: "10.66.1.6" },
        { cidr: "10.66.1.8/30", serverAddress: "10.66.1.9", clientAddress: "10.66.1.10" },
        { cidr: "10.66.1.12/30", serverAddress: "10.66.1.13", clientAddress: "10.66.1.14" },
      ],
    ],
    [
      h2,
      [
        { cidr: "10.66.2.0/30", serverAddress: "10.66.2.1", clientAddress: "10.66.2.2" },
        { cidr: "10.66.2.4/30", serverAddress: "10.66.2.5", clientAddress: "10.66.2.6" },
      ],
    ],
  ]);

  const e1ServerWgPub = generateWireGuardKeyPair().publicKey;
  const e2ServerWgPub = generateWireGuardKeyPair().publicKey;
  const sealedCombo = {
    board: "cmcc,xr30-emmc" as const,
    r1Relay: { host: r1Ip, port: 443, serverName: "r1-s3.example.test", realityPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", shortId: "11223344" },
    r2Relay: { host: r2Ip, port: 443, serverName: "r2-s3.example.test", realityPublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", shortId: "55667788" },
    e1Carrier: { host: e1Ip, port: 51820, serverPublicKey: e1ServerWgPub },
    e2Carrier: { host: e2Ip, port: 51820, serverPublicKey: e2ServerWgPub },
    wanInterface: "eth1",
    liveClientCidr: "192.168.50.0/24",
  };

  return { r1, r2, h1, h2, r1Ip, r2Ip, e1Ip, e2Ip, e1ProxyA, e1ProxyB, e1Wg, e2Wg, peerSlotsByHost, sealedCombo };
}

function seedRelaySqliteDb(
  dbPath: string,
  inboundId: number,
  inboundPort: number,
  rows: ReadonlyArray<{ readonly email: string; readonly up: number; readonly down: number; readonly enable: number }>,
): void {
  const pyCode = `
import json, os, sqlite3, sys
db_path, inb_id, inb_port, rows_json = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
rows = json.loads(rows_json)
conn = sqlite3.connect(db_path)
conn.execute("CREATE TABLE IF NOT EXISTS inbounds (id INTEGER PRIMARY KEY, port INTEGER, protocol TEXT, remark TEXT, settings TEXT)")
conn.execute("CREATE TABLE IF NOT EXISTS client_traffics (id INTEGER PRIMARY KEY AUTOINCREMENT, inbound_id INTEGER, enable INTEGER, email TEXT UNIQUE, up INTEGER, down INTEGER, expiry_time INTEGER, total INTEGER, reset INTEGER)")
cur_inb = conn.execute("SELECT settings FROM inbounds WHERE id=?", (inb_id,)).fetchone()
clients = json.loads(cur_inb[0]).get("clients", []) if cur_inb else []
existing_emails = {c.get("email") for c in clients}
for r in rows:
    if r["email"] not in existing_emails:
        clients.append({"email": r["email"], "enable": bool(r["enable"])})
        existing_emails.add(r["email"])
    conn.execute(
        "INSERT INTO client_traffics (inbound_id, enable, email, up, down, expiry_time, total, reset) VALUES (?, ?, ?, ?, ?, 0, 0, 0) "
        "ON CONFLICT(email) DO UPDATE SET up=excluded.up, down=excluded.down, enable=excluded.enable",
        (inb_id, r["enable"], r["email"], r["up"], r["down"]),
    )
settings_str = json.dumps({"clients": clients})
conn.execute("INSERT INTO inbounds (id, port, protocol, remark, settings) VALUES (?, ?, 'vless', 'XR30', ?) ON CONFLICT(id) DO UPDATE SET settings=excluded.settings", (inb_id, inb_port, settings_str))
conn.commit()
conn.close()
os.chmod(db_path, 0o600)
`;
  execFileSync(PYTHON_BIN, ["-I", "-B", "-c", pyCode, dbPath, String(inboundId), String(inboundPort), JSON.stringify(rows)], {
    env: { PATH: PY_ENV_PATH, LANG: "C.UTF-8" },
  });
}

function seedExitPassiveFiles(params: {
  readonly passiveStateDir: string;
  readonly role: "E1" | "E2";
  readonly wgIf: "wg0" | "wg1";
  readonly clientWgIp: string;
  readonly nowCst: { dateNoDash: string; full: string; hms: string };
  readonly rxPkts: number;
  readonly txPkts: number;
}): void {
  const { passiveStateDir, role, wgIf, clientWgIp, nowCst, rxPkts, txPkts } = params;
  mkdirSync(passiveStateDir, { recursive: true, mode: 0o700 });
  const activeFile = `${role.toLowerCase()}-passive-${nowCst.dateNoDash}.log`;
  const row = `${nowCst.hms} idle ${rxPkts} ${txPkts} ${rxPkts * 1000} ${txPkts * 1000} 0 0 12.5 - - - - 14.2 15.1 2 1 1 0 -`;
  const logContent = `# passive 20-col synthetic sample\n${row}\n`;
  const logPath = join(passiveStateDir, activeFile);
  writeFileSync(logPath, logContent, { mode: 0o600 });
  chmodSync(logPath, 0o600);
  const logBuf = readFileSync(logPath);
  const statusObj = {
    status: "ok",
    state: "running",
    mode: "passive_sample_continuous",
    profile: "xr30-sample",
    role,
    wg_if: wgIf,
    date_cst: nowCst.dateNoDash,
    active_file: activeFile,
    active_file_bytes: logBuf.length,
    active_file_sha256: sha256(logBuf),
    client_ip_sha256: sha256(clientWgIp),
    started_at_cst: nowCst.full,
    updated_at_cst: nowCst.full,
    current_cadence_mode: "idle",
    active_probes_disabled: true,
    payload_captured: false,
    host_metrics_unknown: true,
  };
  const statusPath = join(passiveStateDir, "status.json");
  writeFileSync(statusPath, `${JSON.stringify(statusObj, null, 2)}\n`, { mode: 0o600 });
  chmodSync(statusPath, 0o600);
}

function sendSignedWorkerRecStatusViaGateway(params: {
  readonly gatewayPort: number;
  readonly workerConfigPath: string;
  readonly deviceWorkerPrivB64: string;
  readonly nowCst: { dateNoDash: string; hms: string };
  readonly wgRttMs: number;
  readonly r1RttMs: number;
  readonly overrideClientId?: string;
  readonly overrideDeviceId?: string;
  readonly overrideGeneration?: number;
  readonly overrideKeyVersion?: number;
}): { readonly statusCode: number; readonly body: Record<string, unknown>; readonly respSigVerified: boolean } {
  const pyCode = `
import hashlib, http.client, json, os, sys, time
sys.path.insert(0, sys.argv[1])
import xr30_worker_crypto as wc

gw_port = int(sys.argv[2])
cfg_path = sys.argv[3]
dev_priv_b64 = sys.argv[4]
date_nodash = sys.argv[5]
hms = sys.argv[6]
wg_rtt = sys.argv[7]
r1_rtt = sys.argv[8]
ov = json.loads(sys.argv[9])

with open(cfg_path, "r", encoding="utf-8") as f:
    wcfg = json.load(f)

cid = ov.get("client_id") or wcfg["client_id"]
dev_id = ov.get("device_id") or wcfg["device_id"]
order_scope = dict(wcfg["order_scope"])
if "generation" in ov and ov["generation"] is not None:
    order_scope["generation"] = int(ov["generation"])
key_ver = int(ov["key_version"]) if ("key_version" in ov and ov["key_version"] is not None) else int(wcfg["key_version"])

derived = wc.derive_worker_keys_v21(
    local_private_key=dev_priv_b64,
    peer_public_key=wcfg["fnos_worker_public_key"],
    local_role="device",
    env=wcfg["env"],
    receiver_id=wcfg["receiver_id"],
    account_id=order_scope["account_id"],
    delivery_id=order_scope["delivery_id"],
    generation=order_scope["generation"],
    device_id=dev_id,
    client_id=cid,
    key_version=key_ver,
    expected_local_public_key=wcfg["device_worker_public_key"],
)

row_line = f"{hms} idle - - {r1_rtt} 0 {wg_rtt} 0 42 0 18 0 - - 100 -"
rows = [row_line]
rows_sha = hashlib.sha256(("\\n".join(rows) + "\\n").encode("utf-8")).hexdigest()
payload = {
    "schema_version": 1,
    "kind": "xr30_passive_rec_status_v1",
    "client_id": cid,
    "device_id": dev_id,
    "order_scope": order_scope,
    "status": "ok",
    "date_nodash": date_nodash,
    "file_bytes": len(row_line) + 1,
    "remote_utc_epoch": int(time.time()),
    "remote_local_date": date_nodash,
    "remote_local_hms": hms,
    "remote_tz_offset": "+0800",
    "time_source": "system_utc",
    "total_rows": 1,
    "returned_rows": 1,
    "truncated_to_tail": False,
    "first_row_hms": hms,
    "latest_row_hms": hms,
    "rows_sha256": rows_sha,
    "rows": rows,
}
body_bytes = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
ts_s = str(int(time.time()))
nonce_s = os.urandom(16).hex()
path = "/v1/xr30-speedtest/rec-status"
sig_hex = wc.compute_request_sig(derived["k_req"], path, ts_s, nonce_s, cid, dev_id, body_bytes)

conn = http.client.HTTPConnection("127.0.0.1", gw_port, timeout=10)
conn.request("POST", path, body=body_bytes, headers={
    "Content-Type": "application/json",
    "X-NSP-Worker-Client": cid,
    "X-NSP-Worker-Device": dev_id,
    "X-NSP-Worker-TS": ts_s,
    "X-NSP-Worker-Nonce": nonce_s,
    "X-NSP-Worker-Sig": sig_hex,
    "X-NSP-Worker-Key-Ver": str(key_ver),
})
resp = conn.getresponse()
resp_raw = resp.read()
resp_ts = resp.getheader("X-NSP-Worker-Resp-TS") or ""
resp_sig = resp.getheader("X-NSP-Worker-Resp-Sig") or ""
resp_sig_ok = False
if resp.status == 200 and resp_sig and resp_ts:
    exp_resp = wc.compute_response_sig(
        derived["k_resp"], path, nonce_s, resp.status, resp_ts, cid, dev_id, order_scope["generation"], key_ver, resp_raw
    )
    resp_sig_ok = (resp_sig.lower() == exp_resp.lower())
print(json.dumps({
    "statusCode": resp.status,
    "body": json.loads(resp_raw.decode("utf-8")),
    "respSigVerified": resp_sig_ok,
}, ensure_ascii=False))
`;
  const overrides = {
    ...(params.overrideClientId ? { client_id: params.overrideClientId } : {}),
    ...(params.overrideDeviceId ? { device_id: params.overrideDeviceId } : {}),
    ...(params.overrideGeneration !== undefined ? { generation: params.overrideGeneration } : {}),
    ...(params.overrideKeyVersion !== undefined ? { key_version: params.overrideKeyVersion } : {}),
  };
  const out = execFileSync(
    PYTHON_BIN,
    [
      "-I",
      "-B",
      "-c",
      pyCode,
      LIVE_GUARDIAN_BIN,
      String(params.gatewayPort),
      params.workerConfigPath,
      params.deviceWorkerPrivB64,
      params.nowCst.dateNoDash,
      params.nowCst.hms,
      String(params.wgRttMs),
      String(params.r1RttMs),
      JSON.stringify(overrides),
    ],
    { env: { PATH: PY_ENV_PATH, LANG: "C.UTF-8" }, encoding: "utf8" },
  );
  return JSON.parse(out.trim()) as { readonly statusCode: number; readonly body: Record<string, unknown>; readonly respSigVerified: boolean };
}

async function startWorkerGatewayProcess(routesFile: string): Promise<{ readonly proc: ChildProcess; readonly port: number }> {
  const proc = spawn(
    PYTHON_BIN,
    ["-I", "-B", join(LIVE_GUARDIAN_BIN, "xr30_worker_dispatcher.py"), "--routes-file", routesFile, "--allow-offline-loopback-test"],
    {
      env: { PATH: PY_ENV_PATH, LANG: "C.UTF-8" },
      stdio: ["ignore", "pipe", "pipe"],
    },
  );
  const port = await new Promise<number>((resolvePort, rejectPort) => {
    let buf = "";
    let errBuf = "";
    const timer = setTimeout(() => rejectPort(new Error(`gateway startup timeout: ${errBuf}`)), 10_000);
    proc.stdout?.on("data", (chunk: Buffer) => {
      buf += chunk.toString("utf8");
      const nl = buf.indexOf("\n");
      if (nl >= 0) {
        clearTimeout(timer);
        try {
          const doc = JSON.parse(buf.slice(0, nl)) as { listen_port: number };
          resolvePort(doc.listen_port);
        } catch (err) {
          rejectPort(err);
        }
      }
    });
    proc.stderr?.on("data", (chunk: Buffer) => { errBuf += chunk.toString("utf8"); });
    proc.on("exit", (code) => {
      clearTimeout(timer);
      rejectPort(new Error(`gateway exited ${code}: ${errBuf}`));
    });
  });
  return { proc, port };
}

async function startTenantUdsWorkerListener(tenantHome: string, credsDir: string): Promise<{ readonly proc: ChildProcess; readonly sockPath: string }> {
  const runnerCode = `
import asyncio, json, os, signal, stat, sys
sys.path.insert(0, sys.argv[1])
import feishu_ws_bot as bot

async def main():
    cfg = bot.load_json(bot.CFG_PATH, {})
    ok, why, wcfg = bot._validate_delegated_speedtest_worker_listener_config(cfg)
    if not ok or not wcfg:
        sys.stderr.write(f"INVALID_WORKER_CFG:{why}\\n")
        sys.exit(2)
    sock_p = wcfg["unix_socket_path"]
    os.makedirs(os.path.dirname(sock_p), mode=0o700, exist_ok=True)
    if os.path.exists(sock_p):
        os.unlink(sock_p)
    srv = await asyncio.start_unix_server(bot._handle_delegated_speedtest_worker_http, path=sock_p)
    os.chmod(sock_p, 0o600)
    print(json.dumps({"status": "ready", "sock": sock_p}), flush=True)
    stop_ev = asyncio.Event()
    loop = asyncio.get_running_loop()
    for s in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(s, stop_ev.set)
        except Exception:
            pass
    await stop_ev.wait()
    srv.close()
    await srv.wait_closed()
    if os.path.exists(sock_p):
        os.unlink(sock_p)

asyncio.run(main())
`;
  const proc = spawn(PYTHON_BIN, ["-I", "-B", "-c", runnerCode, LIVE_GUARDIAN_BIN], {
    env: {
      PATH: PY_ENV_PATH,
      LANG: "C.UTF-8",
      LIVE_GUARDIAN_HOME: tenantHome,
      LIVE_GUARDIAN_TENANT_CREDS_DIR: credsDir,
      LIVE_GUARDIAN_ALLOW_OFFLINE_LOOPBACK_WORKER_TEST: "1",
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  const sockPath = await new Promise<string>((resolveSock, rejectSock) => {
    let buf = "";
    let errBuf = "";
    const timer = setTimeout(() => rejectSock(new Error(`uds listener timeout: ${errBuf}`)), 10_000);
    proc.stdout?.on("data", (chunk: Buffer) => {
      buf += chunk.toString("utf8");
      const nl = buf.indexOf("\n");
      if (nl >= 0) {
        clearTimeout(timer);
        try {
          const doc = JSON.parse(buf.slice(0, nl)) as { sock: string };
          resolveSock(doc.sock);
        } catch (err) {
          rejectSock(err);
        }
      }
    });
    proc.stderr?.on("data", (chunk: Buffer) => { errBuf += chunk.toString("utf8"); });
    proc.on("exit", (code) => {
      clearTimeout(timer);
      rejectSock(new Error(`uds listener exited ${code}: ${errBuf}`));
    });
  });
  return { proc, sockPath };
}

function stopChild(proc: ChildProcess | null | undefined): Promise<void> {
  if (!proc || proc.exitCode !== null) return Promise.resolve();
  return new Promise((resolveStop) => {
    const timer = setTimeout(() => {
      try { proc.kill("SIGKILL"); } catch {}
      resolveStop();
    }, 3000);
    proc.once("exit", () => {
      clearTimeout(timer);
      resolveStop();
    });
    try { proc.kill("SIGTERM"); } catch { clearTimeout(timer); resolveStop(); }
  });
}

test("Stage 3 cross-language Worker KEX PoP vector matches Go xr30_standard_agent.go", () => {
  const devPrivRaw = Buffer.from("AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=", "base64");
  const devPriv = createPrivateKey({ key: Buffer.concat([X25519_PKCS8_PREFIX, devPrivRaw]), format: "der", type: "pkcs8" });
  const devPub = createPublicKey(devPriv).export({ format: "der", type: "spki" }).subarray(-32).toString("base64");
  assert.equal(devPub, "B6N8vBQgk8i3VdwbEOhstCY3StFqqFPtC9/AsrhtHHw=");
  const srvPub = "WGmv9FBUlzLLqu1eXfmzCm2jHLDldCutWtShp2jxpns=";
  const srvPubObj = createPublicKey({ key: Buffer.concat([X25519_SPKI_PREFIX, Buffer.from(srvPub, "base64")]), format: "der", type: "spki" });
  const shared = diffieHellman({ privateKey: devPriv, publicKey: srvPubObj });
  const proof = computeWorkerKexPossessionProofHex(
    shared,
    {
      deviceId: "11111111-2222-4333-8444-555555555555",
      deliveryId: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
      generation: 1,
      configurationVersion: "a".repeat(64),
      bundleSha256: "b".repeat(64),
      challengeSha256: "c".repeat(64),
    },
    srvPub,
    devPub,
    "d".repeat(64),
  );
  // Exact cross-language vector asserted in xr30_standard_agent_test.go!
  assert.equal(proof, "d019f124ce132f753a6af6888da6b8df8a1c98f3ddbb30ece9e0acaceb422dc4");
});

test("Stage 3 full offline integration: Tenant A happy path + Tenant B failure/restart/G1->G2 replacement", async () => {
  const workRoot = realpathSync(mkdtempSync(join(tmpdir(), "xr30-stage3-full-")));
  chmodSync(workRoot, 0o700);
  const shortSockRoot = realpathSync(mkdtempSync("/tmp/xs3-"));
  chmodSync(shortSockRoot, 0o700);
  const procsToKill: ChildProcess[] = [];
  let fakeFeishuSrv: ReturnType<typeof createServer> | null = null;
  let db: DatabaseConnection | null = null;

  try {
    const dbPath = join(workRoot, "auth-stage3.sqlite");
    const credDir = join(workRoot, "creds-master");
    const orderStageRoot = join(workRoot, "order-stage");
    const suppStageRoot = join(workRoot, "supp-stage");
    const tenantsRoot = join(workRoot, "fnos-tenants");
    const credsRoot = join(workRoot, "fnos-creds");
    const stagingDir = join(workRoot, "fnos-staging");
    const routesDir = join(workRoot, "fnos-routes");
    const workerSocketDir = shortSockRoot;
    const fourEndBase = join(workRoot, "four-end");
    const r1Root = join(fourEndBase, "R1");
    const r2Root = join(fourEndBase, "R2");
    const e1Root = join(fourEndBase, "E1");
    const e2Root = join(fourEndBase, "E2");
    for (const d of [credDir, orderStageRoot, suppStageRoot, tenantsRoot, credsRoot, stagingDir, routesDir, workerSocketDir, fourEndBase, r1Root, r2Root, e1Root, e2Root]) {
      mkdirSync(d, { recursive: true, mode: 0o700 });
      chmodSync(d, 0o700);
    }

    // Ed25519 signing keys (Auth deploy unit + fnOS receipt)
    const authSignPair = generateKeyPairSync("ed25519");
    const authSignPrivPem = authSignPair.privateKey.export({ format: "pem", type: "pkcs8" }).toString();
    const authSignPubPem = authSignPair.publicKey.export({ format: "pem", type: "spki" }).toString();
    const fnosReceiptPair = generateKeyPairSync("ed25519");
    const fnosReceiptPrivPem = fnosReceiptPair.privateKey.export({ format: "pem", type: "pkcs8" }).toString();
    const fnosReceiptPubPem = fnosReceiptPair.publicKey.export({ format: "pem", type: "spki" }).toString();

    const trustKeysFile = join(routesDir, "deploy_trust_keys.json");
    const deployLedgerFile = join(routesDir, "deploy_ledger.json");
    const routesFile = join(routesDir, "shared_menu_routes.json");
    const workerRoutesFile = join(routesDir, "xr30_worker_routes.json");
    const receiptKeyFile = join(routesDir, "fnos_receipt_ed25519.pem");
    writeFileSync(
      trustKeysFile,
      JSON.stringify({
        schema_version: 1,
        kind: "xr30_fnos_deploy_trust_keys_v1",
        env: "stage3-offline",
        receiver_id: "fnos-stage3-sim",
        keys: { "auth-s3-k1": { status: "active", public_key_pem: authSignPubPem } },
      }),
      { mode: 0o600 },
    );
    chmodSync(trustKeysFile, 0o600);
    writeFileSync(receiptKeyFile, fnosReceiptPrivPem, { mode: 0o600 });
    chmodSync(receiptKeyFile, 0o600);

    // Initialize empty worker routes manifest on 127.0.0.1:0 so xr30_worker_dispatcher.py binds an ephemeral loopback port
    writeFileSync(
      workerRoutesFile,
      JSON.stringify({
        schema_version: 1,
        kind: "xr30_worker_gateway_routes_v1",
        env: "stage3-offline",
        receiver_id: "fnos-stage3-sim",
        listen_ip: "127.0.0.1",
        listen_port: 0,
        routes: {},
      }),
      { mode: 0o600 },
    );
    chmodSync(workerRoutesFile, 0o600);

    // Start real xr30_worker_dispatcher.py on ephemeral loopback port (NEVER :28460 / :28462!)
    let gatewayProc = await startWorkerGatewayProcess(workerRoutesFile);
    procsToKill.push(gatewayProc.proc);
    assert.ok(gatewayProc.port > 1024 && gatewayProc.port !== 28460 && gatewayProc.port !== 28462);

    // Minimal loopback synthetic Feishu API server for group-claim menu sync
    fakeFeishuSrv = createServer((req: IncomingMessage, res: ServerResponse) => {
      const url = req.url ?? "/";
      res.setHeader("content-type", "application/json");
      if (url.includes("tenant_access_token")) {
        res.end(JSON.stringify({ code: 0, tenant_access_token: "t-stage3-synth", expire: 7200 }));
        return;
      }
      res.end(JSON.stringify({ code: 0, data: { chat_menu_tree: { chat_menu_top_levels: [] } } }));
    });
    await new Promise<void>((r) => fakeFeishuSrv!.listen(0, "127.0.0.1", r));
    const feishuPort = (fakeFeishuSrv.address() as AddressInfo).port;

    // Seed persistent SQLite DB (so we can close & reopen to simulate Auth process restart!)
    let activeDb: DatabaseConnection = initializeDatabase(dbPath);
    db = activeDb;
    const now = new Date();
    const nowIso = now.toISOString();
    const adminId = await insertAuthenticationUser(activeDb, {
      email: "admin-stage3@example.test",
      passwordHash: "$argon2id$v=19$m=65536,t=3,p=1$dummyhashfordemo$dummyhashfordemo",
      role: "admin",
      status: "active",
    });
    const adminSession = createAdminSession(activeDb, adminId, now);
    const headers = { cookie: adminSession.cookie, "x-csrf-token": adminSession.csrfToken };

    const topo = seedStage3Topology(activeDb, nowIso);
    const { xuiClient, peerWriteLog, installedPeers, deliveryRuntime } = createStage3XuiAndPeerRuntime(
      topo.peerSlotsByHost,
      () => activeDb,
      () => now,
    );
    await prepareRouterFixedGroup(
      { database: activeDb, encKeyring: TOKEN_KEYRING, xuiClient, now: () => now },
      {
        primaryRelayId: topo.r1,
        secondaryRelayId: topo.r2,
        primaryExitId: topo.e1ProxyA,
        standbyExitId: topo.e2Wg,
        requestId: randomUUID(),
        confirmedIps: {
          primaryRelay: topo.r1Ip,
          secondaryRelay: topo.r2Ip,
          primaryExit: topo.e1Ip,
          standbyExit: topo.e2Ip,
        },
      },
      {
        e1_business: topo.peerSlotsByHost.get(topo.h1)![0]!,
        e1_probe: topo.peerSlotsByHost.get(topo.h1)![1]!,
        e2_business: topo.peerSlotsByHost.get(topo.h2)![0]!,
      },
      adminId,
    );
    await prepareRouterFixedGroup(
      { database: activeDb, encKeyring: TOKEN_KEYRING, xuiClient, now: () => now },
      {
        primaryRelayId: topo.r1,
        secondaryRelayId: topo.r2,
        primaryExitId: topo.e1ProxyB,
        standbyExitId: topo.e2Wg,
        requestId: randomUUID(),
        confirmedIps: {
          primaryRelay: topo.r1Ip,
          secondaryRelay: topo.r2Ip,
          primaryExit: topo.e1Ip,
          standbyExit: topo.e2Ip,
        },
      },
      {
        e1_business: topo.peerSlotsByHost.get(topo.h1)![2]!,
        e1_probe: topo.peerSlotsByHost.get(topo.h1)![3]!,
        e2_business: topo.peerSlotsByHost.get(topo.h2)![1]!,
      },
      adminId,
    );

    // Sealed synthetic XR30 runtime master provider (7+N with §5.1–§5.10 + worker-config.json)
    const manifestPath = join(credDir, "xr30_opkg_manifest.json");
    const manifestText = JSON.stringify(makeSyntheticOpkgManifest());
    writeFileSync(manifestPath, manifestText, { mode: 0o600 });
    chmodSync(manifestPath, 0o600);
    writeFileSync(
      join(credDir, "router_xr30_runtime_master"),
      JSON.stringify({
        manifestPath,
        manifestSha256: sha256(manifestText),
        stagingRoot: orderStageRoot,
        layout: { ...XR30_STANDARD_SAMPLE_WG_LAYOUT },
        boundCombinations: [topo.sealedCombo],
        standardProfile: {
          enabled: true,
          supplementStagingRoot: suppStageRoot,
          deviceLayout: {
            liveDnsVip: "10.199.11.53",
            liveGatewayIp: "192.168.50.1",
            fallbackGatewayIp: "192.0.2.1",
            clientTag: "xr30-stage3",
            wanUpMbit: "21mbit",
            freshNewDeviceWlan: {
              enabled: true,
              freshNewDeviceScope: true,
              radioDevice: "radio1",
              uplinkPinnedByManager: true,
              liveSsidRef: "NSP-LIVE-5G",
              dailySsidRef: "NSP-DAILY-5G",
            },
            passwall2Options: {
              probeIntervalSeconds: 20,
              approvedProbeUrl: "https://www.gstatic.com/generate_204",
            },
          },
        },
      }),
      { mode: 0o600 },
    );
    chmodSync(join(credDir, "router_xr30_runtime_master"), 0o600);
    const runtimeMasterProvider = loadTrustedXr30RuntimeMasterProvider(credDir);

    let injectedFourEndFail: { role: Stage3FourEndRole; clientId: string; code: string } | null = null;
    const makeStage2Runtime = (gwPort: number): Stage2LocalDeployRuntimeConfig => ({
      env: "stage3-offline",
      receiverId: "fnos-stage3-sim",
      signingKeyId: "auth-s3-k1",
      signingPrivateKeyPem: authSignPrivPem,
      trustedReceiptKeys: { "fnos-s3-r1": { publicKeyPem: fnosReceiptPubPem, status: "active" } },
      pythonBin: PYTHON_BIN,
      onboardScriptPath: join(LIVE_GUARDIAN_BIN, "onboard_vip_customer.py"),
      botScriptPath: join(LIVE_GUARDIAN_BIN, "feishu_ws_bot.py"),
      dispatcherScriptPath: join(LIVE_GUARDIAN_BIN, "feishu_menu_dispatcher.py"),
      tenantsRoot,
      credsRoot,
      stagingDir,
      routesFile,
      trustKeysFile,
      deployLedgerFile,
      workerSocketDir,
      publicMenuBaseUrl: "https://menu-stage3.example.test:8443",
      receiptSigningKeyFile: receiptKeyFile,
      receiptSigningKeyId: "fnos-s3-r1",
      feishuApiBase: `http://127.0.0.1:${feishuPort}`,
      syntheticLoopbackFeishu: true,
      workerRoutesFile,
      workerDispatcherScriptPath: join(LIVE_GUARDIAN_BIN, "xr30_worker_dispatcher.py"),
      workerFnosEndpoint: `http://127.0.0.1:${gwPort}`,
      allowedXr30Ip: "127.0.0.1",
      allowOfflineLoopbackTest: true,
      fourEndRoots: { R1: r1Root, R2: r2Root, E1: e1Root, E2: e2Root },
      outerRelayScriptPath: join(LIVE_GUARDIAN_RO, "nsp-outer-relay-ro-idle.py"),
      outerExitScriptPath: join(LIVE_GUARDIAN_RO, "nsp-outer-exit-ro-idle.py"),
      collectorScriptPath: join(LIVE_GUARDIAN_BIN, "collector_and_guard.py"),
      diagRunnerScriptPath: join(LIVE_GUARDIAN_BIN, "vip_diag_runner.py"),
      fourEndFailureHook: (role, cid) =>
        injectedFourEndFail && injectedFourEndFail.role === role && injectedFourEndFail.clientId === cid
          ? injectedFourEndFail.code
          : null,
    });

    const buildStage3App = (database: DatabaseConnection, gwPort: number) =>
      buildApp({
        trafficAdmin: {
          database,
          tokenHmacKeyring: TOKEN_KEYRING,
          encKeyring: TOKEN_KEYRING,
          deliveryEncKeyring: DELIVERY_KEYRING,
          csrfSigningKey: CSRF_KEY,
          publicWebOrigin: "https://admin-stage3.example.test",
          xuiClient,
          routerOnboarding: {
            authorizeDeviceTransport: async () => true,
            prepareDeviceBundle: prepareRouterDevicePreflightBundle,
            deviceKeyPairingEnabled: true,
            xr30RuntimeMasterProvider: runtimeMasterProvider,
            runtime: deliveryRuntime,
          },
          stage2Delivery: makeStage2Runtime(gwPort),
          now: () => now,
        },
      });

    let app = buildStage3App(activeDb, gatewayProc.port);
    await app.ready();

    // Pre-register 3 XR30 devices (A, B-G1, B-G2) + 2 Feishu bots (A, B)
    const devAToken = randomBytes(32).toString("hex");
    const devAWorker = generateWireGuardKeyPair();
    const devBG1Token = randomBytes(32).toString("hex");
    const devBG1Worker = generateWireGuardKeyPair();
    const devBG2Token = randomBytes(32).toString("hex");
    const devBG2Worker = generateWireGuardKeyPair();

    for (const [deviceId, label, tok, wpub] of [
      ["xr30-dev-a1", "XR30 客户A 样机", devAToken, devAWorker.publicKey],
      ["xr30-dev-b1", "XR30 客户B 一代机", devBG1Token, devBG1Worker.publicKey],
      ["xr30-dev-b2", "XR30 客户B 二代备机", devBG2Token, devBG2Worker.publicKey],
    ] as const) {
      const r = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/xr30-inventory",
        headers,
        payload: { deviceId, label, deviceCommitment: sha256(tok), deviceWorkerKexPublicKey: wpub },
      });
      assert.equal(r.statusCode, 200, r.body);
    }

    const appASha = sha256("cli_stage3_bot_a");
    const appBSha = sha256("cli_stage3_bot_b");
    for (const [appIdSha256, botName, enterpriseTenantKey, adminOpenIds, credRef] of [
      [appASha, "专线管家A", "tenant-a-ent", ["ou_admin_a_1111"], "cred-app-a"],
      [appBSha, "专线管家B", "tenant-b-ent", ["ou_admin_b_2222"], "cred-app-b"],
    ] as const) {
      const r = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/feishu-apps",
        headers,
        payload: { appIdSha256, botName, enterpriseTenantKey, adminOpenIds: [...adminOpenIds], credRef },
      });
      assert.equal(r.statusCode, 200, r.body);
    }

    // Helper: claim + pair XR30 device with independent workerKexChallenge (`nsp-xr30-worker-key-pop-v1`)
    const pairDevice = async (
      curApp: typeof app,
      deliveryId: string,
      rawToken: string,
      workerPair: { readonly privateKey: string; readonly publicKey: string },
    ) => {
      const claimRes = await curApp.inject({
        method: "POST",
        url: `/api/router-deliveries/${deliveryId}/claim`,
        headers: { authorization: `Bearer ${rawToken}` },
        payload: {},
      });
      assert.equal(claimRes.statusCode, 200, claimRes.body);
      const claim = claimRes.json() as {
        deviceId: string;
        deliveryId: string;
        generation: number;
        configurationVersion: string;
        sha256: string;
        challenge: string;
        keyPairingChallenge: {
          serverPublicKey: string;
          workerKexChallenge: { serverPublicKey: string; serverPublicKeySha256: string };
        };
      };
      assert.ok(claim.keyPairingChallenge.workerKexChallenge.serverPublicKey !== claim.keyPairingChallenge.serverPublicKey);
      const wgPairs = {
        e1_business: generateWireGuardKeyPair(),
        e1_probe: generateWireGuardKeyPair(),
        e2_business: generateWireGuardKeyPair(),
      };
      const wgProof = createWireGuardKeyPossessionProof({
        scope: {
          deviceId: claim.deviceId,
          deliveryId: claim.deliveryId,
          generation: claim.generation,
          configurationVersion: claim.configurationVersion,
          bundleSha256: claim.sha256,
          challenge: claim.challenge,
        },
        serverPublicKey: claim.keyPairingChallenge.serverPublicKey,
        workerKexServerPublicKey: claim.keyPairingChallenge.workerKexChallenge.serverPublicKey,
        keyPairs: wgPairs,
        workerKexKeyPair: workerPair,
      });
      const recRes = await curApp.inject({
        method: "POST",
        url: `/api/router-deliveries/${deliveryId}/receipt`,
        headers: { authorization: `Bearer ${rawToken}` },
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
      assert.equal(recRes.statusCode, 200, recRes.body);
      return { claim, wgPairs, receipt: recRes.json() as Record<string, unknown> };
    };

    // Helper: sign & submit Feishu group claim receipt for a tenant
    const bindFeishuGroup = async (
      curApp: typeof app,
      acctId: number,
      s2: Record<string, unknown>,
      chatId: string,
      adminOpenId: string,
    ) => {
      const chatSha = sha256(chatId);
      const adminSha = sha256(adminOpenId);
      const nowCst = formatCstNow();
      const fields = {
        key_id: "fnos-s3-r1",
        env: "stage3-offline",
        receiver_id: "fnos-stage3-sim",
        account_id: acctId,
        delivery_id: String(s2.deliveryId),
        generation: Number(s2.generation),
        revision: Number(s2.deployRevision),
        client_id: String(s2.clientId),
        app_id_sha256: String(s2.feishuAppIdSha256),
        chat_id_sha256: chatSha,
        claimed_by_open_id_sha256: adminSha,
        claimed_at_cst: nowCst.full,
        group_menu_status: "synced",
        group_menu_item_ids: ["menu-live", "menu-speed", "menu-diag"],
        activated: false,
      };
      const sigB64 = cryptoSign(null, buildGroupClaimReceiptSigningPayload(fields), fnosReceiptPair.privateKey).toString("base64");
      const res = await curApp.inject({
        method: "POST",
        url: "/api/admin/traffic/live-guardian/claim-receipt",
        payload: { schema_version: 1, kind: "xr30_fnos_group_claim_receipt_v1", ...fields, signature_b64: sigB64 },
      });
      assert.equal(res.statusCode, 200, res.body);
      // Also reflect active_bound in tenant guardian_config.json (as feishu_ws_bot claim handler does)
      const gCfgPath = join(tenantsRoot, String(s2.clientId), "config", "guardian_config.json");
      const gDoc = JSON.parse(readFileSync(gCfgPath, "utf8")) as Record<string, unknown>;
      const vips = gDoc.vip_customers as Record<string, Record<string, unknown>>;
      vips[String(s2.clientId)]!.vip_chat_id_sha256 = chatSha;
      vips[String(s2.clientId)]!.group_claim_state = "active_bound";
      vips[String(s2.clientId)]!.group_menu_status = "synced";
      writeFileSync(gCfgPath, `${JSON.stringify(gDoc, null, 2)}\n`, { mode: 0o600 });
      chmodSync(gCfgPath, 0o600);
    };

    // =========================================================================
    // SCENARIO 1: TENANT A HAPPY PATH
    // =========================================================================
    const createARes = await app.inject({
      method: "POST",
      url: "/api/admin/traffic/one-click-provision",
      headers,
      payload: {
        mode: "new_account",
        exitSource: "pool",
        preset: "router_wg_live",
        nodeIds: [topo.r1, topo.r2],
        exitId: topo.e1ProxyA,
        displayName: "测试客户A-Stage3",
        monthlyQuotaBytes: 500 * 1024 * 1024 * 1024,
        cycleDays: 30,
        inventoryDeviceId: "xr30-dev-a1",
        feishuAppIdSha256: appASha,
        routerTopology: {
          requestId: randomUUID(),
          primaryRelayId: topo.r1,
          secondaryRelayId: topo.r2,
          primaryExitId: topo.e1ProxyA,
          standbyExitId: topo.e2Wg,
          confirmedIps: {
            primaryRelay: topo.r1Ip,
            secondaryRelay: topo.r2Ip,
            primaryExit: topo.e1Ip,
            standbyExit: topo.e2Ip,
          },
        },
      },
    });
    assert.equal(createARes.statusCode, 200, createARes.body);
    const createADoc = createARes.json() as { account: { id: number; routerDelivery: Record<string, unknown> } };
    const acctAId = createADoc.account.id;
    const s2A0 = createADoc.account.routerDelivery.stage2Delivery as Record<string, unknown>;
    assert.equal(s2A0.clientId, `xr30-c${acctAId}`);
    assert.equal(s2A0.deployStatus, "installed_verified_on_fnos_disk");
    assert.ok(typeof s2A0.fnosWorkerKexPublicKey === "string" && s2A0.fnosWorkerKexPublicKey.length === 44);
    assert.equal(s2A0.activated, false);
    // ZERO WG peers written at order creation!
    assert.equal(peerWriteLog.length, 0);

    // Bind Tenant A's Feishu group (group-first order)
    await bindFeishuGroup(app, acctAId, s2A0, "oc_stage3_group_a", "ou_admin_a_1111");

    // Pair Tenant A XR30 -> automatic continuation stages 7+N (including worker-config.json -> /etc/nsp-speedtest/worker.json)!
    const pairA = await pairDevice(app, String(s2A0.deliveryId), devAToken, devAWorker);
    const autoContA = pairA.receipt.autoStageContinuation as Record<string, unknown>;
    assert.equal(autoContA.status, "completed");
    assert.equal(autoContA.workerConfigIncluded, true);
    assert.equal(peerWriteLog.length, 0, "Pairing MUST NOT write WG peers yet");

    // Fetch 7-file core + N-file supplement and install to Tenant A temp device root!
    const coreARes = await app.inject({
      method: "POST",
      url: `/api/router-deliveries/${String(s2A0.deliveryId)}/staged-bundle`,
      headers: { authorization: `Bearer ${devAToken}` },
      payload: {},
    });
    assert.equal(coreARes.statusCode, 200, coreARes.body);
    const coreABundle = coreARes.json() as {
      deliveryId: string; deviceId: string; generation: number; configurationVersion: string;
      stageBundleSha256: string; deliveryNonce: string; files: Array<{ relativePath: string; mode: "0600" | "0700"; syntax: "json" | "sh"; content: string; sha256: string }>;
    };
    assert.equal(coreABundle.files.length, 7);

    const suppARes = await app.inject({
      method: "POST",
      url: `/api/router-deliveries/${String(s2A0.deliveryId)}/standard-bundle`,
      headers: { authorization: `Bearer ${devAToken}` },
      payload: {},
    });
    assert.equal(suppARes.statusCode, 200, suppARes.body);
    const suppABundle = suppARes.json() as Xr30StandardSupplementDeliveryBundle;
    const workerFileEntry = suppABundle.files.find((f) => f.relativePath === "master-supplement/5.10-observability/worker-config.json");
    assert.ok(workerFileEntry, "worker-config.json must be delivered in §5.10 supplement");
    assert.equal(workerFileEntry.intendedTargetPath, "/etc/nsp-speedtest/worker.json");
    assert.equal(workerFileEntry.mode, "0600");
    // WG MTU 1256 preserved!
    const wg51 = suppABundle.files.find((f) => f.relativePath === "master-supplement/5.1-wireguard/reconcile-wg-interfaces.sh");
    assert.ok(wg51?.content.includes("1256"), "WG MTU 1256 must stay unchanged");

    // Apply 7+N to temp device root & verify /etc/nsp-speedtest/worker.json permissions & fields
    const devARoot = join(workRoot, "device-a-root");
    mkdirSync(join(devARoot, "etc/nsp-secrets"), { recursive: true, mode: 0o700 });
    chmodSync(devARoot, 0o700);
    chmodSync(join(devARoot, "etc/nsp-secrets"), 0o700);
    for (const [fname, val] of [
      ["wg0.key", pairA.wgPairs.e1_business.privateKey],
      ["wg_probe.key", pairA.wgPairs.e1_probe.privateKey],
      ["wg1.key", pairA.wgPairs.e2_business.privateKey],
      ["worker_x25519.key", devAWorker.privateKey],
    ] as const) {
      const p = join(devARoot, "etc/nsp-secrets", fname);
      writeFileSync(p, `${val}\n`, { mode: 0o600 });
      chmodSync(p, 0o600);
    }
    const applyARes = applyXr30StandardSampleToTargetRoot({
      targetRoot: devARoot,
      coreBundle: {
        deliveryId: coreABundle.deliveryId,
        deviceId: coreABundle.deviceId,
        generation: coreABundle.generation,
        configurationVersion: coreABundle.configurationVersion,
        masterSha256: runtimeMasterProvider.master.masterSha256,
        stageBundleSha256: coreABundle.stageBundleSha256,
        files: coreABundle.files,
      },
      supplementBundle: suppABundle,
      localCommandAdapter: () => undefined,
      now,
    });
    assert.equal(applyARes.applied, true);
    assert.equal(applyARes.activated, false);
    const installedWorkerJsonPath = join(devARoot, "etc/nsp-speedtest/worker.json");
    const installedIdleScriptPath = join(devARoot, "etc/nsp-speedtest/xr30-idle-speedtest.sh");
    const installedRecRoScriptPath = join(devARoot, "etc/nsp-speedtest/xr30-live-rec-readonly.sh");
    assert.equal(lstatSync(join(devARoot, "etc/nsp-speedtest")).mode & 0o777, 0o700);
    assert.equal(lstatSync(installedWorkerJsonPath).mode & 0o777, 0o600);
    assert.equal(lstatSync(installedIdleScriptPath).mode & 0o777, 0o700);
    assert.equal(lstatSync(installedRecRoScriptPath).mode & 0o777, 0o700);
    const workerJsonA = JSON.parse(readFileSync(installedWorkerJsonPath, "utf8")) as Record<string, unknown>;
    assert.equal(workerJsonA.client_id, `xr30-c${acctAId}`);
    assert.equal(workerJsonA.device_id, pairA.claim.deviceId);
    assert.equal(workerJsonA.auth_mode, "x25519_hkdf_v2_1");
    assert.equal(workerJsonA.worker_private_key_file, "/etc/nsp-secrets/worker_x25519.key");
    assert.equal(workerJsonA.device_worker_public_key, devAWorker.publicKey);
    assert.equal(workerJsonA.fnos_worker_public_key, s2A0.fnosWorkerKexPublicKey);
    assert.equal(workerJsonA.fnos_endpoint, `http://127.0.0.1:${gatewayProc.port}`);
    assert.equal(workerJsonA.approved_download_profile, "original_4x50mb_9s");
    assert.equal(workerJsonA.approved_max_total_down_kbps, 0);
    assert.equal(workerJsonA.approved_max_total_up_kbps, 21000);
    assert.equal(workerJsonA.approved_down_bytes_per_stream, 50000000);
    assert.equal(workerJsonA.approved_up_bytes_per_stream, 4000000);
    assert.equal(workerJsonA.approved_streams, 2);
    assert.equal(workerJsonA.speedtest_script_path, "/etc/nsp-speedtest/xr30-idle-speedtest.sh");
    assert.equal(workerJsonA.expected_script_sha256, sha256(readFileSync(installedIdleScriptPath)));
    assert.equal(workerJsonA.passive_rec_script_path, "/etc/nsp-speedtest/xr30-live-rec-readonly.sh");
    assert.equal(workerJsonA.expected_passive_rec_sha256, sha256(readFileSync(installedRecRoScriptPath)));
    assert.equal(workerJsonA.allowed_phone_mac_sha256_file, "");
    // ZERO private keys in worker.json!
    assert.ok(!readFileSync(installedWorkerJsonPath, "utf8").includes(devAWorker.privateKey));

    // Device acks (staged-ack + standard-supplement-ack)
    const coreDigestsA: Record<string, string> = {};
    for (const f of coreABundle.files) coreDigestsA[f.relativePath] = f.sha256;
    const stagedAckA = await app.inject({
      method: "POST",
      url: `/api/router-deliveries/${String(s2A0.deliveryId)}/staged-ack`,
      headers: { authorization: `Bearer ${devAToken}` },
      payload: {
        deviceId: coreABundle.deviceId,
        generation: coreABundle.generation,
        configurationVersion: coreABundle.configurationVersion,
        stageBundleSha256: coreABundle.stageBundleSha256,
        deliveryNonce: coreABundle.deliveryNonce,
        outcome: "applied_local_verified",
        fileDigests: coreDigestsA,
        systemUntouched: true,
        rolledBack: false,
        evidenceOrigin: "local_isolated_consumer",
      },
    });
    assert.equal(stagedAckA.statusCode, 200, stagedAckA.body);

    const stdAckA = await app.inject({
      method: "POST",
      url: `/api/router-deliveries/${String(s2A0.deliveryId)}/standard-ack`,
      headers: { authorization: `Bearer ${devAToken}` },
      payload: {
        deviceId: suppABundle.deviceId,
        generation: suppABundle.generation,
        configurationVersion: suppABundle.configurationVersion,
        stageBundleSha256: suppABundle.stageBundleSha256,
        supplementBundleSha256: suppABundle.supplementBundleSha256,
        orderBindingCommitment: suppABundle.orderBindingCommitment,
        deliveryNonce: suppABundle.deliveryNonce,
        outcome: applyARes.status,
        supplementFileDigests: applyARes.supplementFileDigests,
        bootAutonomousWithoutMac: applyARes.bootAutonomousWithoutMac,
        protectedPathsUntouched: true,
        tailscaleAndNftUntouched: true,
        localSecretsPresence: applyARes.localSecretsPresence,
        pendingLocalSecretFunctions: applyARes.pendingLocalSecretFunctions,
        enabledOwnedServices: applyARes.enabledOwnedServices,
        rolledBack: false,
        evidenceOrigin: "local_isolated_consumer",
      },
    });
    assert.equal(stdAckA.statusCode, 200, stdAckA.body);

    // Same-order Stage 3 continuation: 4-end registration (R1/R2/E1/E2) + original `trial_start` WG 3-peer install & readback!
    const contARes = await app.inject({
      method: "POST",
      url: `/api/admin/traffic/accounts/${acctAId}/stage3/continue`,
      headers,
      payload: { runTrialPeerInstall: true },
    });
    assert.equal(contARes.statusCode, 200, contARes.body);
    const contADoc = contARes.json() as {
      delivery: Record<string, unknown>;
      stage2Delivery: {
        clientId: string;
        fourEndRegistration: { status: string; registeredCount: number; nodes: Record<Stage3FourEndRole, { configPath: string }> };
      };
      failureCode: string | null;
    };
    assert.equal(contADoc.failureCode, null);
    assert.equal(contADoc.stage2Delivery.fourEndRegistration.status, "registered_all_4");
    assert.equal(contADoc.stage2Delivery.fourEndRegistration.registeredCount, 4);
    assert.equal(contADoc.delivery.phase, "testing");
    assert.equal(contADoc.delivery.activatedAt, null, "Must remain activated: false");
    // Exact 3 WG peers installed ONCE via original installPairedRouterPeers -> readPairedPeer!
    assert.equal(peerWriteLog.length, 3);
    assert.equal(installedPeers.size, 3);

    // Seed synthetic 4-end data for Tenant A (plus bystander rows on R1/R2 to prove per-tenant filtering!)
    const cidA = `xr30-c${acctAId}`;
    const bindingsA = activeDb
      .prepare("SELECT node_id, inbound_id, inbound_port, client_email FROM traffic_account_bindings WHERE account_id = ?")
      .all(acctAId) as Array<{ node_id: number; inbound_id: number; inbound_port: number; client_email: string }>;
    const r1EmailsA = bindingsA.filter((b) => b.node_id === topo.r1).map((b) => b.client_email);
    const r2EmailsA = bindingsA.filter((b) => b.node_id === topo.r2).map((b) => b.client_email);
    seedRelaySqliteDb(join(r1Root, "x-ui.db"), 1, 443, [
      { email: r1EmailsA[0]!, up: 100_000, down: 200_000, enable: 1 },
      { email: r1EmailsA[1]!, up: 50_000, down: 80_000, enable: 1 },
      { email: r1EmailsA[2]!, up: 30_000, down: 40_000, enable: 1 },
      { email: "bystander-other@example.test", up: 9_999_999, down: 9_999_999, enable: 1 },
    ]);
    seedRelaySqliteDb(join(r2Root, "x-ui.db"), 1, 443, [
      { email: r2EmailsA[0]!, up: 11_000, down: 22_000, enable: 1 },
      { email: r2EmailsA[1]!, up: 33_000, down: 44_000, enable: 1 },
      { email: r2EmailsA[2]!, up: 55_000, down: 66_000, enable: 1 },
      { email: "bystander-other@example.test", up: 8_888_888, down: 8_888_888, enable: 1 },
    ]);
    const e1CfgA = JSON.parse(readFileSync(contADoc.stage2Delivery.fourEndRegistration.nodes.E1.configPath, "utf8")) as {
      passive_state_dir: string; exit_rec_client_wg_ip: string;
    };
    const e2CfgA = JSON.parse(readFileSync(contADoc.stage2Delivery.fourEndRegistration.nodes.E2.configPath, "utf8")) as {
      passive_state_dir: string; exit_rec_client_wg_ip: string;
    };
    const nowCstA = formatCstNow();
    seedExitPassiveFiles({ passiveStateDir: e1CfgA.passive_state_dir, role: "E1", wgIf: "wg0", clientWgIp: e1CfgA.exit_rec_client_wg_ip, nowCst: nowCstA, rxPkts: 111, txPkts: 222 });
    seedExitPassiveFiles({ passiveStateDir: e2CfgA.passive_state_dir, role: "E2", wgIf: "wg1", clientWgIp: e2CfgA.exit_rec_client_wg_ip, nowCst: nowCstA, rxPkts: 333, txPkts: 444 });

    // Start REAL Tenant A UDS worker listener -> send V2.1 X25519+HKDF signed XR30 rec-status via REAL xr30_worker_dispatcher.py!
    const tenantAHome = join(tenantsRoot, cidA);
    const udsA = await startTenantUdsWorkerListener(tenantAHome, join(credsRoot, cidA));
    procsToKill.push(udsA.proc);
    const pushA = sendSignedWorkerRecStatusViaGateway({
      gatewayPort: gatewayProc.port,
      workerConfigPath: installedWorkerJsonPath,
      deviceWorkerPrivB64: devAWorker.privateKey,
      nowCst: nowCstA,
      wgRttMs: 145,
      r1RttMs: 36,
    });
    assert.equal(pushA.statusCode, 200, JSON.stringify(pushA));
    assert.equal(pushA.respSigVerified, true, "Response HMAC-SHA256 k_resp signature must verify");

    // Run REAL collector_and_guard.py --sample-passive-collector --once --allow-offline-local-outer-responder
    const collectAOut = execFileSync(
      PYTHON_BIN,
      ["-I", "-B", join(LIVE_GUARDIAN_BIN, "collector_and_guard.py"), "--sample-passive-collector", "--once", "--allow-offline-local-outer-responder"],
      { env: { PATH: PY_ENV_PATH, LANG: "C.UTF-8", LIVE_GUARDIAN_HOME: tenantAHome }, encoding: "utf8" },
    );
    const collectADoc = JSON.parse(collectAOut.trim().split("\n").pop()!) as Record<string, unknown>;
    assert.equal(collectADoc.native_sync_status, "ingested", collectAOut);

    // Read back via REAL vip_diag_runner.py AND verify bystander traffic was NOT included!
    const diagABlackbox = execFileSync(
      PYTHON_BIN,
      ["-I", "-B", join(LIVE_GUARDIAN_BIN, "vip_diag_runner.py"), "--ws", join(tenantAHome, "vip-workspaces", cidA), "blackbox"],
      { env: { PATH: PY_ENV_PATH, LANG: "C.UTF-8", LIVE_GUARDIAN_HOME: tenantAHome }, encoding: "utf8" },
    );
    assert.ok(diagABlackbox.includes("XR30") || diagABlackbox.includes("黑匣子"), diagABlackbox);
    const stAJson = JSON.parse(readFileSync(join(tenantAHome, "vip-workspaces", cidA, "sanitized_status.json"), "utf8")) as {
      sample_telemetry_sources: Array<{ label: string; observed: boolean; summary: string }>;
    };
    const r1SrcA = stAJson.sample_telemetry_sources.find((s) => s.label.includes("R1"))!;
    assert.equal(r1SrcA.observed, true, JSON.stringify({ collectADoc, sources: stAJson.sample_telemetry_sources }));
    assert.ok(!r1SrcA.summary.includes("9999999"), "Bystander relay traffic must NEVER leak into Tenant A");
    assert.ok(r1SrcA.summary.includes("100000"), "Tenant A own R1 bytes must appear");

    // Refresh 5-end status in Auth -> confirm 5/5 fresh!
    const ref5A = await app.inject({
      method: "POST",
      url: `/api/admin/traffic/accounts/${acctAId}/stage3/continue`,
      headers,
      payload: {},
    });
    assert.equal(ref5A.statusCode, 200, ref5A.body);
    const ref5ADoc = ref5A.json() as {
      stage2Delivery: { fiveEndBlackbox: { status: string; readyCount: number; diagStatus: string } };
      stepsSkipped: string[];
    };
    assert.equal(ref5ADoc.stage2Delivery.fiveEndBlackbox.readyCount, 5);
    assert.equal(ref5ADoc.stage2Delivery.fiveEndBlackbox.status, "ready_5_of_5");
    assert.equal(ref5ADoc.stage2Delivery.fiveEndBlackbox.diagStatus, "vip_diag_runner_ok");
    // All 4-end nodes skipped idempotently!
    assert.ok(ref5ADoc.stepsSkipped.includes("four_end_R1"));
    assert.ok(ref5ADoc.stepsSkipped.includes("four_end_E2"));

    // Verify single-source missing isolation: temporarily remove E2 log, confirm ONLY E2 fails while XR30/R1/R2/E1 remain intact!
    const e2LogFileA = join(e2CfgA.passive_state_dir, `e2-passive-${nowCstA.dateNoDash}.log`);
    const e2SavedBytes = readFileSync(e2LogFileA);
    unlinkSync(e2LogFileA);
    const probeCheckPy = `
import json, sys
sys.path.insert(0, sys.argv[1])
import collector_and_guard as cg, fsx_proto_speedtest_adapter as ad
cfg = cg.load_json(sys.argv[2], {})
vcfg = cfg["vip_customers"][sys.argv[3]]
res = ad.collect_passive_outer_sources_via_fixed_action(cfg, vcfg, sys.argv[4], sys.argv[5], allow_offline_local_responder=True)
print(json.dumps({"exits": sorted(res["exits"].keys()), "relays": sorted(res["relays"].keys()), "errors": res["role_errors"]}))
`;
    const missingE2Out = execFileSync(
      PYTHON_BIN,
      ["-I", "-B", "-c", probeCheckPy, LIVE_GUARDIAN_BIN, join(tenantAHome, "config", "guardian_config.json"), cidA, join(tenantAHome, "state"), join(tenantAHome, "vip-workspaces")],
      { env: { PATH: PY_ENV_PATH, LANG: "C.UTF-8" }, encoding: "utf8" },
    );
    const missingE2Doc = JSON.parse(missingE2Out.trim()) as { exits: string[]; relays: string[]; errors: Record<string, string> };
    assert.deepEqual(missingE2Doc.relays, ["R1", "R2"]);
    assert.deepEqual(missingE2Doc.exits, ["E1"]);
    assert.ok(missingE2Doc.errors.E2, "Only missing E2 should report error; never borrow E1");
    writeFileSync(e2LogFileA, e2SavedBytes, { mode: 0o600 });
    chmodSync(e2LogFileA, 0o600);

    // =========================================================================
    // SCENARIO 2: TENANT B FAILURE RECOVERY, RESTARTS & G1 -> G2 REPLACEMENT
    // =========================================================================
    // 2.1) Create Tenant B WITHOUT pre-selecting XR30, then back-select XR30 B-G1 on same order
    const createBRes = await app.inject({
      method: "POST",
      url: "/api/admin/traffic/one-click-provision",
      headers,
      payload: {
        mode: "new_account",
        exitSource: "pool",
        preset: "router_wg_live",
        nodeIds: [topo.r1, topo.r2],
        exitId: topo.e1ProxyB,
        displayName: "测试客户B-Stage3",
        monthlyQuotaBytes: 500 * 1024 * 1024 * 1024,
        cycleDays: 30,
        feishuAppIdSha256: appBSha,
        routerTopology: {
          requestId: randomUUID(),
          primaryRelayId: topo.r1,
          secondaryRelayId: topo.r2,
          primaryExitId: topo.e1ProxyB,
          standbyExitId: topo.e2Wg,
          confirmedIps: {
            primaryRelay: topo.r1Ip,
            secondaryRelay: topo.r2Ip,
            primaryExit: topo.e1Ip,
            standbyExit: topo.e2Ip,
          },
        },
      },
    });
    assert.equal(createBRes.statusCode, 200, createBRes.body);
    const acctBId = (createBRes.json() as { account: { id: number } }).account.id;
    const cidB = `xr30-c${acctBId}`;

    // Back-select XR30 B-G1 on Tenant B's SAME order!
    const bindBRes = await app.inject({
      method: "POST",
      url: `/api/admin/traffic/accounts/${acctBId}/stage2/bind-resources`,
      headers,
      payload: { inventoryDeviceId: "xr30-dev-b1" },
    });
    assert.equal(bindBRes.statusCode, 200, bindBRes.body);
    const s2BG1 = (bindBRes.json() as { stage2Delivery: Record<string, unknown> }).stage2Delivery;
    assert.equal(s2BG1.inventoryDeviceId, "xr30-dev-b1");
    assert.equal(s2BG1.deployStatus, "installed_verified_on_fnos_disk");

    // Device-first, Feishu-group-second ordering on Tenant B (opposite of Tenant A's group-first ordering!)
    const pairBG1 = await pairDevice(app, String(s2BG1.deliveryId), devBG1Token, devBG1Worker);
    assert.equal((pairBG1.receipt.autoStageContinuation as Record<string, unknown>).status, "completed");
    assert.equal((pairBG1.receipt.autoStageContinuation as Record<string, unknown>).workerConfigIncluded, true);
    await bindFeishuGroup(app, acctBId, s2BG1, "oc_stage3_group_b", "ou_admin_b_2222");

    // Fetch & install B-G1 worker.json (so we can test G1 rejection after G1 -> G2 replacement!)
    const suppBG1Res = await app.inject({
      method: "POST",
      url: `/api/router-deliveries/${String(s2BG1.deliveryId)}/standard-bundle`,
      headers: { authorization: `Bearer ${devBG1Token}` },
      payload: {},
    });
    assert.equal(suppBG1Res.statusCode, 200, suppBG1Res.body);
    const suppBG1Bundle = suppBG1Res.json() as Xr30StandardSupplementDeliveryBundle;
    const workerBG1Content = suppBG1Bundle.files.find((f) => f.relativePath === "master-supplement/5.10-observability/worker-config.json")!.content;
    const workerBG1Path = join(workRoot, "worker-b-g1.json");
    writeFileSync(workerBG1Path, workerBG1Content, { mode: 0o600 });
    chmodSync(workerBG1Path, 0o600);

    // 2.2) Inject E2 registration failure on Tenant B -> verify R1/R2/E1 succeed & ONLY E2 fails!
    injectedFourEndFail = { role: "E2", clientId: cidB, code: "simulated_e2_offline" };
    const contBFail1 = await app.inject({
      method: "POST",
      url: `/api/admin/traffic/accounts/${acctBId}/stage3/continue`,
      headers,
      payload: {},
    });
    assert.equal(contBFail1.statusCode, 200, contBFail1.body);
    const contBFail1Doc = contBFail1.json() as {
      failureCode: string | null;
      stage2Delivery: { fourEndRegistration: { status: string; registeredCount: number; failedRoles: string[] } };
    };
    assert.equal(contBFail1Doc.failureCode, "E2:simulated_e2_offline");
    assert.equal(contBFail1Doc.stage2Delivery.fourEndRegistration.status, "partial_failed");
    assert.equal(contBFail1Doc.stage2Delivery.fourEndRegistration.registeredCount, 3);
    assert.deepEqual(contBFail1Doc.stage2Delivery.fourEndRegistration.failedRoles, ["E2"]);

    // Duplicate click while E2 is still failing -> R1/R2/E1 MUST be skipped, zero duplicates!
    const contBDup = await app.inject({
      method: "POST",
      url: `/api/admin/traffic/accounts/${acctBId}/stage3/continue`,
      headers,
      payload: {},
    });
    assert.equal(contBDup.statusCode, 200);
    const contBDupDoc = contBDup.json() as { stepsExecuted: string[]; stepsSkipped: string[] };
    assert.ok(contBDupDoc.stepsSkipped.includes("four_end_R1"));
    assert.ok(contBDupDoc.stepsSkipped.includes("four_end_R2"));
    assert.ok(contBDupDoc.stepsSkipped.includes("four_end_E1"));
    assert.ok(contBDupDoc.stepsExecuted.includes("four_end_E2"));

    // 2.3) RESTART BOTH local Auth process (close DB & reopen fresh app!) AND fnOS worker gateway process!
    await app.close();
    activeDb.close();
    db = null;
    await stopChild(gatewayProc.proc);
    // Keep same worker_routes.json on disk & restart dispatcher on a fresh loopback port
    gatewayProc = await startWorkerGatewayProcess(workerRoutesFile);
    procsToKill.push(gatewayProc.proc);
    activeDb = openAndVerifyDatabase(dbPath);
    db = activeDb;
    app = buildStage3App(activeDb, gatewayProc.port);
    await app.ready();

    // Clear E2 failure & resume Tenant B on the SAME order -> ONLY E2 runs!
    injectedFourEndFail = null;
    const contBRecover = await app.inject({
      method: "POST",
      url: `/api/admin/traffic/accounts/${acctBId}/stage3/continue`,
      headers,
      payload: {},
    });
    assert.equal(contBRecover.statusCode, 200, contBRecover.body);
    const contBRecoverDoc = contBRecover.json() as {
      failureCode: string | null;
      stepsExecuted: string[];
      stepsSkipped: string[];
      stage2Delivery: { fourEndRegistration: { status: string; registeredCount: number } };
    };
    assert.equal(contBRecoverDoc.failureCode, null);
    assert.equal(contBRecoverDoc.stage2Delivery.fourEndRegistration.status, "registered_all_4");
    assert.equal(contBRecoverDoc.stage2Delivery.fourEndRegistration.registeredCount, 4);
    assert.ok(contBRecoverDoc.stepsExecuted.includes("four_end_E2"));
    assert.ok(contBRecoverDoc.stepsSkipped.includes("four_end_R1"));
    assert.ok(contBRecoverDoc.stepsSkipped.includes("four_end_R2"));
    assert.ok(contBRecoverDoc.stepsSkipped.includes("four_end_E1"));
    assert.ok(contBRecoverDoc.stepsSkipped.includes("fnos_deploy_unit"));

    // 2.4) DEVICE REPLACEMENT G1 -> G2 on Tenant B's SAME order!
    const repBRes = await app.inject({
      method: "POST",
      url: `/api/admin/traffic/accounts/${acctBId}/stage3/replace-device`,
      headers,
      payload: { inventoryDeviceId: "xr30-dev-b2" },
    });
    assert.equal(repBRes.statusCode, 200, repBRes.body);
    const repBDoc = repBRes.json() as {
      previousGeneration: number;
      newGeneration: number;
      newWorkerKeyVersion: number;
      newDeviceId: string;
      stage2Delivery: Record<string, unknown>;
    };
    assert.ok(repBDoc.newGeneration > repBDoc.previousGeneration, "G2 must be strictly > G1");
    assert.equal(repBDoc.newWorkerKeyVersion, 2);
    assert.equal(repBDoc.stage2Delivery.deliveryId, s2BG1.deliveryId, "Same order deliveryId preserved");
    assert.equal(repBDoc.stage2Delivery.claimStatus, "active_bound", "Feishu bound group preserved");
    assert.equal(repBDoc.stage2Delivery.isolatedMenuPort, s2BG1.isolatedMenuPort, "Same isolated menu port preserved");
    assert.equal(repBDoc.stage2Delivery.deployStatus, "installed_verified_on_fnos_disk", JSON.stringify(repBDoc.stage2Delivery));

    // Start Tenant B UDS worker listener (now configured for G2 & key_version=2!)
    const tenantBHome = join(tenantsRoot, cidB);
    const udsB = await startTenantUdsWorkerListener(tenantBHome, join(credsRoot, cidB));
    procsToKill.push(udsB.proc);

    // Old B-G1 Worker request MUST BE REJECTED by shared gateway & NEVER write into G2!
    const nowCstB = formatCstNow();
    const staleG1Push = sendSignedWorkerRecStatusViaGateway({
      gatewayPort: gatewayProc.port,
      workerConfigPath: workerBG1Path,
      deviceWorkerPrivB64: devBG1Worker.privateKey,
      nowCst: nowCstB,
      wgRttMs: 999,
      r1RttMs: 999,
    });
    assert.ok(staleG1Push.statusCode === 401 || staleG1Push.statusCode === 403, `Old G1 must be rejected, got ${staleG1Push.statusCode}`);
    assert.equal(existsSync(join(tenantBHome, "state", `xr30_passive_rec_${cidB}.json`)), false, "Old G1 MUST NOT write into G2 state!");

    // Pair B-G2 -> auto-stages G2 7+N with worker-config.json (generation=G2, key_version=2, device_id=G2)!
    const pairBG2 = await pairDevice(app, String(repBDoc.stage2Delivery.deliveryId), devBG2Token, devBG2Worker);
    assert.equal((pairBG2.receipt.autoStageContinuation as Record<string, unknown>).status, "completed");

    const suppBG2Res = await app.inject({
      method: "POST",
      url: `/api/router-deliveries/${String(repBDoc.stage2Delivery.deliveryId)}/standard-bundle`,
      headers: { authorization: `Bearer ${devBG2Token}` },
      payload: {},
    });
    assert.equal(suppBG2Res.statusCode, 200, suppBG2Res.body);
    const suppBG2Bundle = suppBG2Res.json() as Xr30StandardSupplementDeliveryBundle;
    const workerBG2Content = suppBG2Bundle.files.find((f) => f.relativePath === "master-supplement/5.10-observability/worker-config.json")!.content;
    const workerBG2Obj = JSON.parse(workerBG2Content) as Record<string, unknown>;
    assert.equal((workerBG2Obj.order_scope as Record<string, unknown>).generation, repBDoc.newGeneration);
    assert.equal(workerBG2Obj.key_version, 2);
    assert.equal(workerBG2Obj.device_id, pairBG2.claim.deviceId);
    const workerBG2Path = join(workRoot, "worker-b-g2.json");
    writeFileSync(workerBG2Path, workerBG2Content, { mode: 0o600 });
    chmodSync(workerBG2Path, 0o600);

    // Continue B-G2: re-registers 4-end configs to G2 + installs G2's 3 WG peers!
    const contBG2Res = await app.inject({
      method: "POST",
      url: `/api/admin/traffic/accounts/${acctBId}/stage3/continue`,
      headers,
      payload: { runTrialPeerInstall: true },
    });
    assert.equal(contBG2Res.statusCode, 200, contBG2Res.body);
    const contBG2Doc = contBG2Res.json() as {
      failureCode: string | null;
      stage2Delivery: {
        fourEndRegistration: { generation: number; status: string; nodes: Record<Stage3FourEndRole, { configPath: string }> };
      };
    };
    assert.equal(contBG2Doc.failureCode, null);
    assert.equal(contBG2Doc.stage2Delivery.fourEndRegistration.generation, repBDoc.newGeneration);
    assert.equal(contBG2Doc.stage2Delivery.fourEndRegistration.status, "registered_all_4");

    // Seed distinct 4-end synthetic data for Tenant B (G2) & push signed B-G2 rec-status via shared gateway!
    const bindingsB = activeDb
      .prepare("SELECT node_id, client_email FROM traffic_account_bindings WHERE account_id = ?")
      .all(acctBId) as Array<{ node_id: number; client_email: string }>;
    const r1EmailsB = bindingsB.filter((b) => b.node_id === topo.r1).map((b) => b.client_email);
    const r2EmailsB = bindingsB.filter((b) => b.node_id === topo.r2).map((b) => b.client_email);
    seedRelaySqliteDb(join(r1Root, "x-ui.db"), 1, 443, [
      { email: r1EmailsB[0]!, up: 777_000, down: 888_000, enable: 1 },
      { email: r1EmailsB[1]!, up: 123_000, down: 234_000, enable: 1 },
      { email: r1EmailsB[2]!, up: 345_000, down: 456_000, enable: 1 },
    ]);
    seedRelaySqliteDb(join(r2Root, "x-ui.db"), 1, 443, [
      { email: r2EmailsB[0]!, up: 61_000, down: 71_000, enable: 1 },
      { email: r2EmailsB[1]!, up: 81_000, down: 91_000, enable: 1 },
      { email: r2EmailsB[2]!, up: 101_000, down: 111_000, enable: 1 },
    ]);
    const e1CfgB = JSON.parse(readFileSync(contBG2Doc.stage2Delivery.fourEndRegistration.nodes.E1.configPath, "utf8")) as {
      passive_state_dir: string; exit_rec_client_wg_ip: string;
    };
    const e2CfgB = JSON.parse(readFileSync(contBG2Doc.stage2Delivery.fourEndRegistration.nodes.E2.configPath, "utf8")) as {
      passive_state_dir: string; exit_rec_client_wg_ip: string;
    };
    seedExitPassiveFiles({ passiveStateDir: e1CfgB.passive_state_dir, role: "E1", wgIf: "wg0", clientWgIp: e1CfgB.exit_rec_client_wg_ip, nowCst: nowCstB, rxPkts: 555, txPkts: 666 });
    seedExitPassiveFiles({ passiveStateDir: e2CfgB.passive_state_dir, role: "E2", wgIf: "wg1", clientWgIp: e2CfgB.exit_rec_client_wg_ip, nowCst: nowCstB, rxPkts: 777, txPkts: 888 });

    const pushBG2 = sendSignedWorkerRecStatusViaGateway({
      gatewayPort: gatewayProc.port,
      workerConfigPath: workerBG2Path,
      deviceWorkerPrivB64: devBG2Worker.privateKey,
      nowCst: nowCstB,
      wgRttMs: 162,
      r1RttMs: 41,
    });
    assert.equal(pushBG2.statusCode, 200, JSON.stringify(pushBG2));
    assert.equal(pushBG2.respSigVerified, true);

    const collectBOut = execFileSync(
      PYTHON_BIN,
      ["-I", "-B", join(LIVE_GUARDIAN_BIN, "collector_and_guard.py"), "--sample-passive-collector", "--once", "--allow-offline-local-outer-responder"],
      { env: { PATH: PY_ENV_PATH, LANG: "C.UTF-8", LIVE_GUARDIAN_HOME: tenantBHome }, encoding: "utf8" },
    );
    const collectBDoc = JSON.parse(collectBOut.trim().split("\n").pop()!) as Record<string, unknown>;
    assert.equal(collectBDoc.native_sync_status, "ingested", collectBOut);

    // Refresh B-G2 5-end status -> 5/5 fresh with B's own distinct counters (777000, NOT A's 100000!)
    const ref5B = await app.inject({
      method: "POST",
      url: `/api/admin/traffic/accounts/${acctBId}/stage3/continue`,
      headers,
      payload: {},
    });
    assert.equal(ref5B.statusCode, 200, ref5B.body);
    const ref5BDoc = ref5B.json() as { stage2Delivery: { fiveEndBlackbox: { readyCount: number; status: string; diagStatus: string } } };
    assert.equal(ref5BDoc.stage2Delivery.fiveEndBlackbox.readyCount, 5);
    assert.equal(ref5BDoc.stage2Delivery.fiveEndBlackbox.status, "ready_5_of_5");
    assert.equal(ref5BDoc.stage2Delivery.fiveEndBlackbox.diagStatus, "vip_diag_runner_ok");
    const stBJson = JSON.parse(readFileSync(join(tenantBHome, "vip-workspaces", cidB, "sanitized_status.json"), "utf8")) as {
      sample_telemetry_sources: Array<{ label: string; summary: string }>;
    };
    const r1SrcB = stBJson.sample_telemetry_sources.find((s) => s.label.includes("R1"))!;
    assert.ok(r1SrcB.summary.includes("777000") && !r1SrcB.summary.includes("100000"), "Tenant B must read ONLY B's own data");

    // 2.5) Final cross-tenant verification: Tenant A stayed 100% healthy & unaffected throughout B's failures, restarts & G1->G2 swap!
    const diagAAfterB = execFileSync(
      PYTHON_BIN,
      ["-I", "-B", join(LIVE_GUARDIAN_BIN, "vip_diag_runner.py"), "--ws", join(tenantAHome, "vip-workspaces", cidA), "blackbox"],
      { env: { PATH: PY_ENV_PATH, LANG: "C.UTF-8", LIVE_GUARDIAN_HOME: tenantAHome }, encoding: "utf8" },
    );
    assert.ok(diagAAfterB.trim().length > 0);
    const stAAfter = JSON.parse(readFileSync(join(tenantAHome, "vip-workspaces", cidA, "sanitized_status.json"), "utf8")) as {
      sample_telemetry_sources: Array<{ label: string; summary: string }>;
    };
    const r1SrcAAfter = stAAfter.sample_telemetry_sources.find((s) => s.label.includes("R1"))!;
    assert.ok(r1SrcAAfter.summary.includes("100000") && !r1SrcAAfter.summary.includes("777000"), "Tenant A must stay 100% isolated from B");

    // Verify Tenant A's worker route still works through the restarted shared gateway!
    const pushAAfterRestart = sendSignedWorkerRecStatusViaGateway({
      gatewayPort: gatewayProc.port,
      workerConfigPath: installedWorkerJsonPath,
      deviceWorkerPrivB64: devAWorker.privateKey,
      nowCst: formatCstNow(),
      wgRttMs: 142,
      r1RttMs: 35,
    });
    assert.equal(pushAAfterRestart.statusCode, 200, JSON.stringify(pushAAfterRestart));
    assert.equal(pushAAfterRestart.respSigVerified, true);

    await app.close();
  } finally {
    for (const p of procsToKill) {
      await stopChild(p);
    }
    if (fakeFeishuSrv) {
      await new Promise<void>((r) => fakeFeishuSrv!.close(() => r()));
    }
    if (db) {
      try { db.close(); } catch {}
    }
    rmSync(workRoot, { recursive: true, force: true });
    rmSync(shortSockRoot, { recursive: true, force: true });
  }
});

test("Stage 3 real Go device chain: Go standard-agent claim-pop + §5.10 loadConfig + collectPassiveRecSnapshot + signedPostJSON", async () => {
  const goRoot = process.env.STAGE3_GOROOT ?? "/Users/fangsixiao/.local/opt/go1.27.5";
  const goBin = process.env.STAGE3_GO_BIN ?? join(goRoot, "bin/go");
  assert.ok(existsSync(goBin), `Fixed Go toolchain not found at ${goBin}`);

  const workRoot = realpathSync(mkdtempSync("/private/tmp/xr30-s3-go-"));
  chmodSync(workRoot, 0o700);
  const shortSockRoot = realpathSync(mkdtempSync("/private/tmp/xs3g-"));
  chmodSync(shortSockRoot, 0o700);
  const procsToKill: ChildProcess[] = [];
  let fakeFeishuSrv: ReturnType<typeof createServer> | null = null;
  let db: DatabaseConnection | null = null;

  try {
    const goEnv: NodeJS.ProcessEnv = {
      PATH: `${join(goRoot, "bin")}:${PY_ENV_PATH}`,
      LANG: "C.UTF-8",
      GOROOT: goRoot,
      GOPATH: join(workRoot, "gopath"),
      GOCACHE: join(workRoot, "gocache"),
      TMPDIR: join(workRoot, "gotmp"),
      GOWORK: "off",
      GOTOOLCHAIN: "local",
      GOPROXY: "off",
      GOSUMDB: "off",
      GOENV: "off",
      GOTELEMETRY: "off",
      CGO_ENABLED: "0",
    };
    for (const d of [goEnv.GOPATH!, goEnv.GOCACHE!, goEnv.TMPDIR!]) {
      mkdirSync(d, { recursive: true, mode: 0o700 });
      chmodSync(d, 0o700);
    }

    // 1) Compile REAL macOS xr30_standard_agent binary with fixed Go 1.27.5
    const agentSrcDir = resolve(THIS_DIR, "../../src/traffic/native/xr30-standard-agent");
    const agentBin = join(workRoot, "xr30-standard-agent");
    execFileSync(goBin, ["build", "-trimpath", "-o", agentBin, "xr30_standard_agent.go"], {
      cwd: agentSrcDir,
      env: goEnv,
      encoding: "utf8",
    });

    const credDir = join(workRoot, "creds-master");
    const orderStageRoot = join(workRoot, "order-stage");
    const suppStageRoot = join(workRoot, "supp-stage");
    const tenantsRoot = join(workRoot, "fnos-tenants");
    const credsRoot = join(workRoot, "fnos-creds");
    const stagingDir = join(workRoot, "fnos-staging");
    const routesDir = join(workRoot, "fnos-routes");
    const devRoot = join(workRoot, "device-go-root");
    for (const d of [credDir, orderStageRoot, suppStageRoot, tenantsRoot, credsRoot, stagingDir, routesDir, devRoot]) {
      mkdirSync(d, { recursive: true, mode: 0o700 });
      chmodSync(d, 0o700);
    }

    const authSignPair = generateKeyPairSync("ed25519");
    const fnosReceiptPair = generateKeyPairSync("ed25519");
    const trustKeysFile = join(routesDir, "deploy_trust_keys.json");
    const deployLedgerFile = join(routesDir, "deploy_ledger.json");
    const routesFile = join(routesDir, "shared_menu_routes.json");
    const workerRoutesFile = join(routesDir, "xr30_worker_routes.json");
    const receiptKeyFile = join(routesDir, "fnos_receipt.pem");
    writeFileSync(
      trustKeysFile,
      JSON.stringify({
        schema_version: 1,
        kind: "xr30_fnos_deploy_trust_keys_v1",
        env: "stage3-go-e2e",
        receiver_id: "fnos-go-e2e",
        keys: { "auth-go-k1": { status: "active", public_key_pem: authSignPair.publicKey.export({ format: "pem", type: "spki" }).toString() } },
      }),
      { mode: 0o600 },
    );
    chmodSync(trustKeysFile, 0o600);
    writeFileSync(receiptKeyFile, fnosReceiptPair.privateKey.export({ format: "pem", type: "pkcs8" }).toString(), { mode: 0o600 });
    chmodSync(receiptKeyFile, 0o600);
    writeFileSync(
      workerRoutesFile,
      JSON.stringify({
        schema_version: 1,
        kind: "xr30_worker_gateway_routes_v1",
        env: "stage3-go-e2e",
        receiver_id: "fnos-go-e2e",
        listen_ip: "127.0.0.1",
        listen_port: 0,
        routes: {},
      }),
      { mode: 0o600 },
    );
    chmodSync(workerRoutesFile, 0o600);

    const gatewayProc = await startWorkerGatewayProcess(workerRoutesFile);
    procsToKill.push(gatewayProc.proc);
    assert.ok(gatewayProc.port > 1024 && gatewayProc.port !== 28460 && gatewayProc.port !== 28462);

    fakeFeishuSrv = createServer((req: IncomingMessage, res: ServerResponse) => {
      res.setHeader("content-type", "application/json");
      if ((req.url ?? "").includes("tenant_access_token")) {
        res.end(JSON.stringify({ code: 0, tenant_access_token: "t-go-e2e", expire: 7200 }));
        return;
      }
      res.end(JSON.stringify({ code: 0, data: { chat_menu_tree: { chat_menu_top_levels: [] } } }));
    });
    await new Promise<void>((r) => fakeFeishuSrv!.listen(0, "127.0.0.1", r));
    const feishuPort = (fakeFeishuSrv.address() as AddressInfo).port;

    const activeDb = initializeDatabase(join(workRoot, "auth-go-e2e.sqlite"));
    db = activeDb;
    const now = new Date();
    const nowIso = now.toISOString();
    const adminId = await insertAuthenticationUser(activeDb, {
      email: "admin-go-e2e@example.test",
      passwordHash: "$argon2id$v=19$m=65536,t=3,p=1$dummyhashfordemo$dummyhashfordemo",
      role: "admin",
      status: "active",
    });
    const adminSession = createAdminSession(activeDb, adminId, now);
    const headers = { cookie: adminSession.cookie, "x-csrf-token": adminSession.csrfToken };

    const topo = seedStage3Topology(activeDb, nowIso);
    const { xuiClient, deliveryRuntime } = createStage3XuiAndPeerRuntime(topo.peerSlotsByHost, () => activeDb, () => now);
    await prepareRouterFixedGroup(
      { database: activeDb, encKeyring: TOKEN_KEYRING, xuiClient, now: () => now },
      {
        primaryRelayId: topo.r1,
        secondaryRelayId: topo.r2,
        primaryExitId: topo.e1ProxyA,
        standbyExitId: topo.e2Wg,
        requestId: randomUUID(),
        confirmedIps: { primaryRelay: topo.r1Ip, secondaryRelay: topo.r2Ip, primaryExit: topo.e1Ip, standbyExit: topo.e2Ip },
      },
      {
        e1_business: topo.peerSlotsByHost.get(topo.h1)![0]!,
        e1_probe: topo.peerSlotsByHost.get(topo.h1)![1]!,
        e2_business: topo.peerSlotsByHost.get(topo.h2)![0]!,
      },
      adminId,
    );

    const manifestPath = join(credDir, "xr30_opkg_manifest.json");
    const manifestText = JSON.stringify(makeSyntheticOpkgManifest());
    writeFileSync(manifestPath, manifestText, { mode: 0o600 });
    chmodSync(manifestPath, 0o600);
    writeFileSync(
      join(credDir, "router_xr30_runtime_master"),
      JSON.stringify({
        manifestPath,
        manifestSha256: sha256(manifestText),
        stagingRoot: orderStageRoot,
        layout: { ...XR30_STANDARD_SAMPLE_WG_LAYOUT },
        boundCombinations: [topo.sealedCombo],
        standardProfile: {
          enabled: true,
          supplementStagingRoot: suppStageRoot,
          deviceLayout: {
            liveDnsVip: "10.199.11.53",
            liveGatewayIp: "192.168.50.1",
            fallbackGatewayIp: "192.0.2.1",
            clientTag: "xr30-go-e2e",
            wanUpMbit: "21mbit",
            freshNewDeviceWlan: {
              enabled: true,
              freshNewDeviceScope: true,
              radioDevice: "radio1",
              uplinkPinnedByManager: true,
              liveSsidRef: "NSP-LIVE-5G",
              dailySsidRef: "NSP-DAILY-5G",
            },
            passwall2Options: { probeIntervalSeconds: 20, approvedProbeUrl: "https://www.gstatic.com/generate_204" },
          },
        },
      }),
      { mode: 0o600 },
    );
    chmodSync(join(credDir, "router_xr30_runtime_master"), 0o600);
    const runtimeMasterProvider = loadTrustedXr30RuntimeMasterProvider(credDir);

    const app = buildApp({
      trafficAdmin: {
        database: activeDb,
        tokenHmacKeyring: TOKEN_KEYRING,
        encKeyring: TOKEN_KEYRING,
        deliveryEncKeyring: DELIVERY_KEYRING,
        csrfSigningKey: CSRF_KEY,
        publicWebOrigin: "https://admin-go-e2e.example.test",
        xuiClient,
        routerOnboarding: {
          authorizeDeviceTransport: async () => true,
          prepareDeviceBundle: prepareRouterDevicePreflightBundle,
          deviceKeyPairingEnabled: true,
          xr30RuntimeMasterProvider: runtimeMasterProvider,
          runtime: deliveryRuntime,
        },
        stage2Delivery: {
          env: "stage3-go-e2e",
          receiverId: "fnos-go-e2e",
          signingKeyId: "auth-go-k1",
          signingPrivateKeyPem: authSignPair.privateKey.export({ format: "pem", type: "pkcs8" }).toString(),
          trustedReceiptKeys: { "fnos-go-r1": { publicKeyPem: fnosReceiptPair.publicKey.export({ format: "pem", type: "spki" }).toString(), status: "active" } },
          pythonBin: PYTHON_BIN,
          onboardScriptPath: join(LIVE_GUARDIAN_BIN, "onboard_vip_customer.py"),
          botScriptPath: join(LIVE_GUARDIAN_BIN, "feishu_ws_bot.py"),
          dispatcherScriptPath: join(LIVE_GUARDIAN_BIN, "feishu_menu_dispatcher.py"),
          tenantsRoot,
          credsRoot,
          stagingDir,
          routesFile,
          trustKeysFile,
          deployLedgerFile,
          workerSocketDir: shortSockRoot,
          publicMenuBaseUrl: "https://menu-go-e2e.example.test:8443",
          receiptSigningKeyFile: receiptKeyFile,
          receiptSigningKeyId: "fnos-go-r1",
          feishuApiBase: `http://127.0.0.1:${feishuPort}`,
          syntheticLoopbackFeishu: true,
          workerRoutesFile,
          workerDispatcherScriptPath: join(LIVE_GUARDIAN_BIN, "xr30_worker_dispatcher.py"),
          workerFnosEndpoint: `http://127.0.0.1:${gatewayProc.port}`,
          allowedXr30Ip: "127.0.0.1",
          allowOfflineLoopbackTest: true,
        },
        now: () => now,
      },
    });
    const authUrl = await app.listen({ host: "127.0.0.1", port: 0 });

    try {
      // 2) Pre-register device & Feishu app, create synthetic order, bind Feishu group
      const devToken = randomBytes(32).toString("hex");
      const devWorker = generateWireGuardKeyPair();
      const wg0 = generateWireGuardKeyPair();
      const wgProbe = generateWireGuardKeyPair();
      const wg1 = generateWireGuardKeyPair();
      const regDev = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/xr30-inventory",
        headers,
        payload: {
          deviceId: "xr30-go-e2e-1",
          label: "XR30 Go E2E",
          deviceCommitment: sha256(devToken),
          deviceWorkerKexPublicKey: devWorker.publicKey,
        },
      });
      assert.equal(regDev.statusCode, 200, regDev.body);
      const appSha = sha256("cli_stage3_go_e2e");
      const regApp = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/feishu-apps",
        headers,
        payload: { appIdSha256: appSha, botName: "专线管家GoE2E", enterpriseTenantKey: "ent-go-e2e", adminOpenIds: ["ou_go_e2e_admin"], credRef: "cred-go" },
      });
      assert.equal(regApp.statusCode, 200, regApp.body);

      const createRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/one-click-provision",
        headers,
        payload: {
          mode: "new_account",
          exitSource: "pool",
          preset: "router_wg_live",
          nodeIds: [topo.r1, topo.r2],
          exitId: topo.e1ProxyA,
          displayName: "Go真程序闭环客户",
          monthlyQuotaBytes: 500 * 1024 * 1024 * 1024,
          cycleDays: 30,
          inventoryDeviceId: "xr30-go-e2e-1",
          feishuAppIdSha256: appSha,
          routerTopology: {
            requestId: randomUUID(),
            primaryRelayId: topo.r1,
            secondaryRelayId: topo.r2,
            primaryExitId: topo.e1ProxyA,
            standbyExitId: topo.e2Wg,
            confirmedIps: { primaryRelay: topo.r1Ip, secondaryRelay: topo.r2Ip, primaryExit: topo.e1Ip, standbyExit: topo.e2Ip },
          },
        },
      });
      assert.equal(createRes.statusCode, 200, createRes.body);
      const acctDoc = createRes.json() as { account: { id: number; routerDelivery: { stage2Delivery: Record<string, unknown> } } };
      const acctId = acctDoc.account.id;
      const s2 = acctDoc.account.routerDelivery.stage2Delivery;
      const cid = String(s2.clientId);
      const deliveryId = String(s2.deliveryId);
      assert.equal(s2.deployStatus, "installed_verified_on_fnos_disk");
      assert.equal(s2.workerKexPopVerified, false);

      // Bind Feishu group so tenant UDS listener passes strict single-tenant authorization
      const chatSha = sha256("oc_go_e2e_group");
      const receiptFields = {
        key_id: "fnos-go-r1",
        env: "stage3-go-e2e",
        receiver_id: "fnos-go-e2e",
        account_id: acctId,
        delivery_id: deliveryId,
        generation: Number(s2.generation),
        revision: Number(s2.deployRevision),
        client_id: cid,
        app_id_sha256: appSha,
        chat_id_sha256: chatSha,
        claimed_by_open_id_sha256: sha256("ou_go_e2e_admin"),
        claimed_at_cst: formatCstNow().full,
        group_menu_status: "synced",
        group_menu_item_ids: ["menu-live", "menu-speed", "menu-diag"],
        activated: false,
      };
      const receiptSig = cryptoSign(null, buildGroupClaimReceiptSigningPayload(receiptFields), fnosReceiptPair.privateKey).toString("base64");
      const claimCb = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/live-guardian/claim-receipt",
        payload: { schema_version: 1, kind: "xr30_fnos_group_claim_receipt_v1", ...receiptFields, signature_b64: receiptSig },
      });
      assert.equal(claimCb.statusCode, 200, claimCb.body);
      const gCfgPath = join(tenantsRoot, cid, "config/guardian_config.json");
      const gDoc = JSON.parse(readFileSync(gCfgPath, "utf8")) as Record<string, unknown>;
      const vips = gDoc.vip_customers as Record<string, Record<string, unknown>>;
      vips[cid]!.vip_chat_id_sha256 = chatSha;
      vips[cid]!.group_claim_state = "active_bound";
      vips[cid]!.group_menu_status = "synced";
      writeFileSync(gCfgPath, `${JSON.stringify(gDoc, null, 2)}\n`, { mode: 0o600 });
      chmodSync(gCfgPath, 0o600);

      // 3) Stage local 0600 device keys (3 WG + 4th independent Worker X25519) & run REAL Go `agent -mode claim-pop`!
      const secretsDir = join(devRoot, "etc/nsp-secrets");
      mkdirSync(secretsDir, { recursive: true, mode: 0o700 });
      chmodSync(join(devRoot, "etc"), 0o700);
      chmodSync(secretsDir, 0o700);
      for (const [fname, val] of [
        ["wg0.key", wg0.privateKey],
        ["wg_probe.key", wgProbe.privateKey],
        ["wg1.key", wg1.privateKey],
        ["worker_x25519.key", devWorker.privateKey],
      ] as const) {
        const kp = join(secretsDir, fname);
        writeFileSync(kp, `${val}\n`, { mode: 0o600 });
        chmodSync(kp, 0o600);
      }
      const tokenFile = join(workRoot, "device.token");
      writeFileSync(tokenFile, devToken, { mode: 0o600 });
      chmodSync(tokenFile, 0o600);

      const { stdout: agentOut } = await execFileAsync(
        agentBin,
        [
          "-mode", "claim-pop",
          "-allow-loopback-http",
          "-auth-url", authUrl,
          "-delivery-id", deliveryId,
          "-token-file", tokenFile,
          "-target-root", devRoot,
        ],
        { env: { PATH: PY_ENV_PATH, LANG: "C.UTF-8" }, encoding: "utf8" },
      );
      const agentJson = JSON.parse(agentOut.trim()) as Record<string, unknown>;
      assert.equal(agentJson.ok, true, agentOut);
      assert.equal(agentJson.preflightReported, true, agentOut);
      assert.equal(agentJson.workerKexPoPSubmitted, true, agentOut);
      assert.equal(agentJson.activated, false, agentOut);

      // Confirm Auth verified the pre-registered Worker public key & auto-staged 7+N!
      const ovRes = await app.inject({ method: "GET", url: "/api/admin/traffic/overview", headers });
      assert.equal(ovRes.statusCode, 200);
      const acctAfter = (ovRes.json().accounts as Array<{ id: number; routerDelivery: { stage2Delivery: Record<string, unknown> } }>).find((a) => a.id === acctId)!;
      assert.equal(acctAfter.routerDelivery.stage2Delivery.workerKexPopVerified, true, "Auth must record workerKexPopVerified=true from real Go claim-pop");

      // 4) Fetch & install the real §5.10 7+N bundle verbatim into devRoot (ZERO hand-edits to worker.json!)
      const coreRes = await app.inject({ method: "POST", url: `/api/router-deliveries/${deliveryId}/staged-bundle`, headers: { authorization: `Bearer ${devToken}` }, payload: {} });
      assert.equal(coreRes.statusCode, 200, coreRes.body);
      const coreB = coreRes.json() as {
        deliveryId: string; deviceId: string; generation: number; configurationVersion: string;
        stageBundleSha256: string; files: Array<{ relativePath: string; mode: "0600" | "0700"; syntax: "json" | "sh"; content: string; sha256: string }>;
      };
      const suppRes = await app.inject({ method: "POST", url: `/api/router-deliveries/${deliveryId}/standard-bundle`, headers: { authorization: `Bearer ${devToken}` }, payload: {} });
      assert.equal(suppRes.statusCode, 200, suppRes.body);
      const suppB = suppRes.json() as Xr30StandardSupplementDeliveryBundle;

      const applied = applyXr30StandardSampleToTargetRoot({
        targetRoot: devRoot,
        coreBundle: {
          deliveryId: coreB.deliveryId,
          deviceId: coreB.deviceId,
          generation: coreB.generation,
          configurationVersion: coreB.configurationVersion,
          masterSha256: runtimeMasterProvider.master.masterSha256,
          stageBundleSha256: coreB.stageBundleSha256,
          files: coreB.files,
        },
        supplementBundle: suppB,
        localCommandAdapter: () => undefined,
        now,
      });
      assert.equal(applied.applied, true);
      assert.equal(applied.activated, false);

      // 5) Synthesize 1 tenant passive log row inside isolated devRoot/root/live-rec (NEVER host /root!)
      const nowCst = formatCstNow();
      const fakeRootDir = join(devRoot, "root");
      const fakeRecDir = join(fakeRootDir, "live-rec");
      mkdirSync(fakeRecDir, { recursive: true, mode: 0o700 });
      chmodSync(fakeRootDir, 0o700);
      chmodSync(fakeRecDir, 0o700);
      const recLogPath = join(fakeRecDir, `rec-${nowCst.dateNoDash}.log`);
      writeFileSync(recLogPath, `# synthetic stage3 go-worker rec\n${nowCst.hms} idle R1 wg0 38 0 149 0 44 0 19 0 - - 100 -\n`, { mode: 0o600 });
      chmodSync(recLogPath, 0o600);

      // Start real Tenant UDS listener behind real xr30_worker_dispatcher.py
      const tenantHome = join(tenantsRoot, cid);
      const udsProc = await startTenantUdsWorkerListener(tenantHome, join(credsRoot, cid));
      procsToKill.push(udsProc.proc);

      // 6) Run REAL `live-guardian/XR30` Go module via `go test -overlay` (loadConfig + verifyPinnedScript + collectPassiveRecSnapshot + signedPostJSON)!
      const xr30ModDir = join(LIVE_GUARDIAN_DIR, "XR30");
      const origMainGo = readFileSync(join(xr30ModDir, "main.go"), "utf8");
      const readStrictAnchor = 'func readPrivateFileStrict(filePath string, allowedModes []os.FileMode, maxBytes int64) ([]byte, error) {\n\tif !filepath.IsAbs(filePath) || strings.Contains(filePath, "..") {';
      const collectExecAnchor = '\t// Fixed root-owned read-only script with ZERO args and closed stdin (never accepts remote options/commands)\n\tcmd := exec.Command("/bin/sh", cfg.PassiveRecScriptPath)';
      assert.ok(origMainGo.includes(readStrictAnchor), "main.go readPrivateFileStrict anchor missing");
      assert.ok(origMainGo.includes(collectExecAnchor), "main.go collectPassiveRecSnapshotWithWitness anchor missing");

      const overlayMainGo = origMainGo
        .replace(
          readStrictAnchor,
          `func readPrivateFileStrict(filePath string, allowedModes []os.FileMode, maxBytes int64) ([]byte, error) {
	if !filepath.IsAbs(filePath) || strings.Contains(filePath, "..") {
		return nil, errors.New("file_path_invalid")
	}
	if devRoot := os.Getenv("STAGE3_TEST_DEV_ROOT"); devRoot != "" && (strings.HasPrefix(filePath, "/etc/nsp-speedtest/") || strings.HasPrefix(filePath, "/etc/nsp-secrets/")) {
		filePath = filepath.Join(devRoot, strings.TrimPrefix(filePath, "/"))
	}
	if !filepath.IsAbs(filePath) || strings.Contains(filePath, "..") {`,
        )
        .replace(
          collectExecAnchor,
          `	// Fixed root-owned read-only script with ZERO args and closed stdin (never accepts remote options/commands)
	execScriptPath := cfg.PassiveRecScriptPath
	if devRoot := os.Getenv("STAGE3_TEST_DEV_ROOT"); devRoot != "" {
		rawVerified, errR := readPrivateFileStrict(cfg.PassiveRecScriptPath, []os.FileMode{0o700, 0o500}, 262144)
		if errR != nil {
			return nil, errR
		}
		mapped := strings.ReplaceAll(string(rawVerified), "/root", filepath.Join(devRoot, "root"))
		tmpExec := filepath.Join(os.TempDir(), "stage3-mapped-live-rec-ro.sh")
		if errW := os.WriteFile(tmpExec, []byte(mapped), 0o700); errW != nil {
			return nil, errW
		}
		execScriptPath = tmpExec
	}
	cmd := exec.Command("/bin/sh", execScriptPath)`,
        );
      const overlayMainPath = join(workRoot, "main_overlay.go");
      writeFileSync(overlayMainPath, overlayMainGo, { mode: 0o600 });

      const overlayTestPath = join(workRoot, "stage3_overlay_test.go");
      writeFileSync(
        overlayTestPath,
        `package main

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestStage3RealWorkerConfigLoadAndSignedPassivePush(t *testing.T) {
	if os.Getenv("STAGE3_TEST_DEV_ROOT") == "" {
		t.Fatal("STAGE3_TEST_DEV_ROOT is required")
	}
	cfg, authKeys, err := loadConfig("/etc/nsp-speedtest/worker.json", true)
	if err != nil {
		t.Fatalf("loadConfig failed on real §5.10 worker.json: %v", err)
	}
	if cfg.ApprovedDownloadProfile != originalDownloadProfile || cfg.ApprovedMaxTotalDownKbps != 0 {
		t.Fatalf("unexpected download profile/cap: profile=%q down=%d", cfg.ApprovedDownloadProfile, cfg.ApprovedMaxTotalDownKbps)
	}
	if !cfg.PassiveRecEnabled || cfg.AuthMode != authModeV21 || !authKeys.verifyRespSig {
		t.Fatalf("unexpected worker auth/passive flags: passive=%v mode=%s verifyResp=%v", cfg.PassiveRecEnabled, cfg.AuthMode, authKeys.verifyRespSig)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	snap, err := collectPassiveRecSnapshot(ctx, cfg)
	if err != nil {
		t.Fatalf("collectPassiveRecSnapshot failed: %v", err)
	}
	if snap.Status != "ok" || snap.ReturnedRows != 1 || len(snap.Rows) != 1 {
		t.Fatalf("unexpected passive snapshot: status=%q returned=%d total=%d", snap.Status, snap.ReturnedRows, snap.TotalRows)
	}
	var respObj struct {
		OK     bool   \`json:"ok"\`
		Status string \`json:"status"\`
	}
	if err := signedPostJSON(ctx, newHTTPClient(), cfg, authKeys, "/v1/xr30-speedtest/rec-status", snap, &respObj); err != nil {
		t.Fatalf("signedPostJSON /v1/xr30-speedtest/rec-status failed: %v", err)
	}
	if !respObj.OK {
		t.Fatalf("receiver returned ok=false: %+v", respObj)
	}
}
`,
        { mode: 0o600 },
      );

      const overlayJsonPath = join(workRoot, "overlay.json");
      writeFileSync(
        overlayJsonPath,
        JSON.stringify({
          Replace: {
            [join(xr30ModDir, "main.go")]: overlayMainPath,
            [join(xr30ModDir, "stage3_overlay_test.go")]: overlayTestPath,
          },
        }),
        { mode: 0o600 },
      );

      const { stdout: goTestOut } = await execFileAsync(
        goBin,
        [
          "test",
          "-overlay", overlayJsonPath,
          "-count=1",
          "-v",
          "-run", "^TestStage3RealWorkerConfigLoadAndSignedPassivePush$",
          ".",
        ],
        {
          cwd: xr30ModDir,
          env: { ...goEnv, STAGE3_TEST_DEV_ROOT: devRoot },
          encoding: "utf8",
        },
      );
      assert.ok(goTestOut.includes("--- PASS: TestStage3RealWorkerConfigLoadAndSignedPassivePush"), goTestOut);

      // Verify the REAL Go Worker's signed passive push was actually ingested by tenant feishu_ws_bot.py!
      const ingestedPath = join(tenantHome, "state", `xr30_passive_rec_${cid}.json`);
      assert.ok(existsSync(ingestedPath), `Expected ingested passive rec state at ${ingestedPath}`);
      const ingested = JSON.parse(readFileSync(ingestedPath, "utf8")) as {
        client_id: string;
        status: string;
        total_rows: number;
        merged_row_count: number;
        merged_log_file: string;
      };
      assert.equal(ingested.client_id, cid);
      assert.equal(ingested.status, "ok");
      assert.equal(ingested.total_rows, 1);
      assert.equal(ingested.merged_row_count, 1);
      const mergedLogText = readFileSync(join(tenantHome, "state", ingested.merged_log_file), "utf8");
      assert.ok(mergedLogText.includes("idle - - 38 0 149 0 44 0 19 0 - - 100 -"), mergedLogText);
    } finally {
      await app.close();
    }
  } finally {
    for (const p of procsToKill) {
      await stopChild(p);
    }
    if (fakeFeishuSrv) {
      await new Promise<void>((r) => fakeFeishuSrv!.close(() => r()));
    }
    if (db) {
      try { db.close(); } catch {}
    }
    rmSync(workRoot, { recursive: true, force: true });
    rmSync(shortSockRoot, { recursive: true, force: true });
  }
});
