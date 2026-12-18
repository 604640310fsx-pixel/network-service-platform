import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { buildApp } from "../src/app.js";
import type { DatabaseConnection } from "../src/db.js";
import { createAuthTrafficXuiClient } from "../src/server.js";
import { generateResidentialInitScript } from "../src/traffic/residential-exit-service.js";
import {
  BLACKBOX_EXIT_MAX_BYTES,
  BLACKBOX_EXIT_RETENTION_DAYS,
  BLACKBOX_INSTALL_MANIFEST_NAME,
  BLACKBOX_ROLES,
  BLACKBOX_XR30_MAX_BYTES,
  BLACKBOX_XR30_OFFLINE_REPORT_DELAY_SEC,
  BLACKBOX_XR30_RETENTION_DAYS,
  renderFiveRoleBlackBoxPackage,
  simulateBlackBoxLocalInstall,
} from "../src/traffic/router-blackbox-package.js";
import { routerBlueprintHandoff } from "../src/traffic/router-topology.js";
import { createRouterActivationPlan, type RouterLeg } from "../src/traffic/router-device-activation.js";
import {
  createConfiguredIndependentTrialReader,
  validateTrustedIndependentReceiverConfig,
  validateTrustedPathVerifierConfig,
} from "../src/traffic/router-independent-verifier.js";
import { createLocalTrialRuntime } from "../src/traffic/router-local-trial-runtime.js";
import {
  authorizeResidentialManagementAuth,
  isAuthoritativeTaiwanRegion,
  redactResidentialInventorySummary,
  resolveResidentialManagementAccess,
  validateTrustedResidentialInventory,
  type HostManagementJumpWhitelistProof,
  type PinnedGlobalManagementJump,
} from "../src/traffic/router-management-jump.js";
import { appendRouterDelivery, readRouterDelivery } from "../src/traffic/router-onboarding-state.js";
import {
  assignRouterDevice,
  claimRouterDevice,
  prepareRouterDevicePreflightBundle,
  reportRouterDevice,
  type RouterOnboardingScope,
} from "../src/traffic/router-onboarding.js";
import {
  routerManagementTarget,
  type RouterBindingPlan,
  type RouterLocalLifecycleEvidence,
  type RouterPairedPeer,
  type RouterPeerLease,
  type RouterSlotRuntime,
} from "../src/traffic/router-slot-leases.js";
import { encryptTrafficSecret } from "../src/traffic/traffic-crypto.js";
import { TrafficControlDomainError } from "../src/traffic/traffic-service.js";
import {
  createWireGuardKeyPossessionProof,
  generateWireGuardKeyPair,
  readAuthenticatedPairedDeviceKeys,
  ROUTER_WG_POP_ALGORITHM,
} from "../src/traffic/router-wg-key-pairing.js";
import { HttpXuiClient, normalizeXuiBaseUrl, type XuiNodeAuth } from "../src/traffic/xui-client.js";
import { insertAuthenticationUser, withAuthenticationDatabase } from "./auth/helpers.js";
import { CSRF_KEY, DELIVERY_KEYRING, TOKEN_KEYRING } from "./payment/helpers.js";

const sha256 = (value: string) => createHash("sha256").update(value).digest("hex");

function makeTempDir(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

function readHttpJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}") as Record<string, unknown>;
        resolve(parsed);
      } catch (err) {
        reject(err);
      }
    });
    req.on("error", reject);
  });
}

function sendHttpJson(res: ServerResponse, status: number, payload: unknown): void {
  const body = Buffer.from(JSON.stringify(payload), "utf8");
  res.writeHead(status, {
    "Content-Type": "application/json",
    "Content-Length": String(body.byteLength),
  });
  res.end(body);
}

interface SeededRouterAccount {
  readonly accountId: number;
  readonly generation: number;
  readonly deliveryId: string;
  readonly configurationVersion: string;
  readonly relayIds: readonly [number, number];
  readonly exitIds: { readonly e1Proxy: number; readonly e1Carrier: number; readonly e2Carrier: number };
  readonly legs: readonly (RouterLeg & { readonly clientUuid: string; readonly clientEmail: string })[];
  readonly relayAuths: ReadonlyMap<number, XuiNodeAuth>;
  readonly peers: readonly RouterPeerLease[];
}

function seedRouterDeliveryFixture(
  db: DatabaseConnection,
  options: {
    readonly suffix: string;
    readonly nowIso: string;
    readonly adminId: number;
    readonly e1Region?: string | null;
    readonly e2Region?: string | null;
    readonly e1EgressIp?: string;
    readonly e2EgressIp?: string;
  },
): SeededRouterAccount {
  const now = options.nowIso;
  const e1Ip = options.e1EgressIp ?? "198.51.100.11";
  const e2Ip = options.e2EgressIp ?? "203.0.113.22";

  const insertNode = (code: string, relayIp: string, baseUrl: string, apiToken: string): number => {
    const encUrl = encryptTrafficSecret(baseUrl, "xui_node_url", code.toLowerCase(), TOKEN_KEYRING);
    const encTok = encryptTrafficSecret(apiToken, "xui_node_token", code.toLowerCase(), TOKEN_KEYRING);
    const res = db
      .prepare(
        `INSERT INTO xui_nodes (
          code, label, region, relay_ip, public_host, billing_multiplier, is_enabled,
          url_key_version, url_nonce, url_ciphertext, url_tag,
          token_key_version, token_nonce, token_ciphertext, token_tag,
          created_at, updated_at
        ) VALUES (?, ?, 'SG', ?, ?, 2, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        code,
        `演示中转 ${code} · 非报价`,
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
        now,
        now,
      );
    return Number(res.lastInsertRowid);
  };

  const r1Auth: XuiNodeAuth = { baseUrl: "http://127.0.0.1:21001", apiToken: `tok-r1-${options.suffix}` };
  const r2Auth: XuiNodeAuth = { baseUrl: "http://127.0.0.1:21002", apiToken: `tok-r2-${options.suffix}` };
  const r1Id = insertNode(`r1-${options.suffix}`, "192.0.2.101", r1Auth.baseUrl, r1Auth.apiToken);
  const r2Id = insertNode(`r2-${options.suffix}`, "192.0.2.102", r2Auth.baseUrl, r2Auth.apiToken);

  const insertHost = (key: string, region: string | null, ip: string): number => {
    const res = db
      .prepare(
        `INSERT INTO residential_exit_hosts (
          host_key, label, region, isp, primary_ip, source_type, created_at, updated_at
        ) VALUES (?, ?, ?, 'SyntheticISP', ?, 'managed_host', ?, ?)`,
      )
      .run(key, `演示家宽 ${key} · 非报价`, region, ip, now, now);
    return Number(res.lastInsertRowid);
  };
  const h1Id = insertHost(`host-e1-${options.suffix}`, options.e1Region ?? "TW", e1Ip);
  const h2Id = insertHost(`host-e2-${options.suffix}`, options.e2Region ?? "JP", e2Ip);

  const insertExit = (
    key: string,
    hostId: number,
    exitClass: "proxy" | "wg_carrier",
    protocol: "socks" | "freedom_redirect",
    ip: string,
    port: number,
  ): number => {
    const res = db
      .prepare(
        `INSERT INTO residential_exits (
          exit_key, host_id, label, region, exit_class, protocol, connect_host, connect_port,
          egress_ip, allocation_mode, max_accounts, purity_status, health_status, created_at, updated_at
        ) VALUES (?, ?, ?, 'TW', ?, ?, ?, ?, ?, 'exclusive', 1, 'clean', 'ok', ?, ?)`,
      )
      .run(key, hostId, `演示出口 ${key}`, exitClass, protocol, ip, port, ip, now, now);
    return Number(res.lastInsertRowid);
  };

  const e1Proxy = insertExit(`e1-proxy-${options.suffix}`, h1Id, "proxy", "socks", e1Ip, 26001);
  const e1Carrier = insertExit(`e1-wg-${options.suffix}`, h1Id, "wg_carrier", "freedom_redirect", e1Ip, 51820);
  const e2Carrier = insertExit(`e2-wg-${options.suffix}`, h2Id, "wg_carrier", "freedom_redirect", e2Ip, 51820);

  const accRes = db
    .prepare(
      `INSERT INTO traffic_accounts (
        account_key, display_name, monthly_quota_bytes, extra_quota_bytes, cycle_used_2x_bytes,
        cycle_days, cycle_started_at, status, created_at, updated_at
      ) VALUES (?, ?, 0, 0, 0, 30, ?, 'active', ?, ?)`,
    )
    .run(`xr30-acc-${options.suffix}`, `演示 XR30 账号 ${options.suffix} · 非报价`, now, now, now);
  const accountId = Number(accRes.lastInsertRowid);

  const bindingSpecs: readonly {
    readonly purpose: "live" | "daily";
    readonly path: "R1E1" | "R1E2" | "R2E1" | "R2E2";
    readonly relayId: number;
    readonly exitId: number;
    readonly role: "live" | "backup" | "app";
    readonly email: string;
    readonly uuid: string;
  }[] = [
    { purpose: "live", path: "R1E1", relayId: r1Id, exitId: e1Carrier, role: "live", email: `r1e1-${options.suffix}`, uuid: randomUUID() },
    { purpose: "live", path: "R1E2", relayId: r1Id, exitId: e2Carrier, role: "backup", email: `r1e2-${options.suffix}`, uuid: randomUUID() },
    { purpose: "live", path: "R2E1", relayId: r2Id, exitId: e1Carrier, role: "live", email: `r2e1-${options.suffix}`, uuid: randomUUID() },
    { purpose: "live", path: "R2E2", relayId: r2Id, exitId: e2Carrier, role: "backup", email: `r2e2-${options.suffix}`, uuid: randomUUID() },
    { purpose: "daily", path: "R1E1", relayId: r1Id, exitId: e1Proxy, role: "app", email: `r1d1-${options.suffix}`, uuid: randomUUID() },
    { purpose: "daily", path: "R2E1", relayId: r2Id, exitId: e1Proxy, role: "app", email: `r2d1-${options.suffix}`, uuid: randomUUID() },
  ];

  const legs: (RouterLeg & { readonly clientUuid: string; readonly clientEmail: string })[] = [];
  for (const spec of bindingSpecs) {
    const bRes = db
      .prepare(
        `INSERT INTO traffic_account_bindings (
          account_id, node_id, inbound_id, inbound_port, client_uuid, client_email, sub_id,
          role, exit_group_key, outbound_tag, route_status, exclude_from_sub, remote_enabled,
          created_at, updated_at
        ) VALUES (?, ?, 1, 443, ?, ?, 'sub-demo', ?, 'eg-demo', 'out-demo', 'routed', 1, 0, ?, ?)`,
      )
      .run(accountId, spec.relayId, spec.uuid, spec.email, spec.role, now, now);
    legs.push({
      purpose: spec.purpose,
      path: spec.path,
      relayId: spec.relayId,
      exitId: spec.exitId,
      bindingId: Number(bRes.lastInsertRowid),
      clientUuid: spec.uuid,
      clientEmail: spec.email,
    });
  }

  const peers: RouterPeerLease[] = [
    { role: "e1_business", hostId: h1Id, carrierExitId: e1Carrier, egressIp: e1Ip, cidr: "10.199.1.0/30", serverAddress: "10.199.1.1/30", clientAddress: "10.199.1.2/30" },
    { role: "e1_probe", hostId: h1Id, carrierExitId: e1Carrier, egressIp: e1Ip, cidr: "10.199.1.4/30", serverAddress: "10.199.1.5/30", clientAddress: "10.199.1.6/30" },
    { role: "e2_business", hostId: h2Id, carrierExitId: e2Carrier, egressIp: e2Ip, cidr: "10.199.2.0/30", serverAddress: "10.199.2.1/30", clientAddress: "10.199.2.2/30" },
  ];

  const planJson: RouterBindingPlan = {
    relays: [
      {
        nodeId: r1Id,
        managementTarget: routerManagementTarget(r1Auth),
        physicalRelayIp: "192.0.2.101",
        fixedInboundTag: "inbound-443",
        clients: legs
          .filter((l) => l.relayId === r1Id)
          .map((l) => ({ inboundId: 1, clientUuid: l.clientUuid, clientEmail: l.clientEmail, subId: "sub-demo", flow: "" })),
      },
      {
        nodeId: r2Id,
        managementTarget: routerManagementTarget(r2Auth),
        physicalRelayIp: "192.0.2.102",
        fixedInboundTag: "inbound-443",
        clients: legs
          .filter((l) => l.relayId === r2Id)
          .map((l) => ({ inboundId: 1, clientUuid: l.clientUuid, clientEmail: l.clientEmail, subId: "sub-demo", flow: "" })),
      },
    ],
    peers,
    deferredDevicePeers: true,
    fixedGroupId: `grp-${options.suffix}`,
    managedMeter: true,
  };

  const leaseRes = db
    .prepare(
      `INSERT INTO router_slot_leases (
        request_id, request_digest, account_id, state, binding_plan_json, created_at, updated_at
      ) VALUES (?, ?, ?, 'ready', ?, ?, ?)`,
    )
    .run(randomUUID(), sha256(`req-${options.suffix}`), accountId, JSON.stringify(planJson), now, now);
  const generation = Number(leaseRes.lastInsertRowid);

  const activationPlan = createRouterActivationPlan(
    db,
    accountId,
    legs.map(({ purpose, path, relayId, exitId, bindingId }) => ({ purpose, path, relayId, exitId, bindingId })),
    now,
    true,
  );

  db.prepare(
    `INSERT INTO traffic_control_events (
      account_id, event_type, actor_admin_id, summary, details_json, created_at
    ) VALUES (?, 'router_plan_ready', ?, ?, ?, ?)`,
  ).run(
    accountId,
    options.adminId,
    activationPlan.deliveryId,
    JSON.stringify({ generation, routerActivation: activationPlan }),
    now,
  );

  appendRouterDelivery(
    db,
    {
      accountId,
      generation,
      deliveryId: activationPlan.deliveryId,
      configurationVersion: activationPlan.configurationVersion,
      phase: "staged",
    },
    now,
    options.adminId,
  );

  return {
    accountId,
    generation,
    deliveryId: activationPlan.deliveryId,
    configurationVersion: activationPlan.configurationVersion,
    relayIds: [r1Id, r2Id],
    exitIds: { e1Proxy, e1Carrier, e2Carrier },
    legs,
    relayAuths: new Map([
      [r1Id, r1Auth],
      [r2Id, r2Auth],
    ]),
    peers,
  };
}

test("1. Authenticated same-device 3-WG X25519 possession proof, replay/authority rejection, and default-off compatibility", async () => {
  await withAuthenticationDatabase(async (db) => {
    const now = new Date("2026-12-15T01:00:00.000Z");
    const adminId = insertAuthenticationUser(db, {
      email: "admin-wg-pop@demo.invalid",
      passwordHash: "synthetic",
      role: "admin",
      status: "active",
    });

    // A. Default-off non-managed flow remains untouched and rejects unsolicited wgKeyPairing.
    const defaultOffFixture = seedRouterDeliveryFixture(db, { suffix: "off", nowIso: now.toISOString(), adminId });
    const credOff = randomBytes(32).toString("hex");
    assignRouterDevice(db, defaultOffFixture.accountId, sha256(credOff), now, adminId);
    const claimOff = await claimRouterDevice(db, prepareRouterDevicePreflightBundle, defaultOffFixture.deliveryId, credOff, () => now);
    assert.equal("keyPairingChallenge" in claimOff, false);

    const kOff = {
      e1_business: generateWireGuardKeyPair(),
      e1_probe: generateWireGuardKeyPair(),
      e2_business: generateWireGuardKeyPair(),
    };
    assert.throws(
      () =>
        reportRouterDevice(
          db,
          defaultOffFixture.deliveryId,
          credOff,
          {
            challenge: claimOff.challenge,
            deviceId: claimOff.deviceId,
            generation: claimOff.generation,
            configurationVersion: claimOff.configurationVersion,
            kind: "preflight",
            bundleSha256: claimOff.sha256,
            wgKeyPairing: { keys: { e1_business: kOff.e1_business.publicKey, e1_probe: kOff.e1_probe.publicKey, e2_business: kOff.e2_business.publicKey }, proofs: { e1_business: "a".repeat(64), e1_probe: "b".repeat(64), e2_business: "c".repeat(64) } },
            legs: [],
          },
          now,
        ),
      (err: unknown) => err instanceof TrafficControlDomainError && err.code === "router_device_report_unbound",
    );
    const summaryOff = reportRouterDevice(
      db,
      defaultOffFixture.deliveryId,
      credOff,
      {
        challenge: claimOff.challenge,
        deviceId: claimOff.deviceId,
        generation: claimOff.generation,
        configurationVersion: claimOff.configurationVersion,
        kind: "preflight",
        legs: [],
      },
      now,
    );
    assert.equal(summaryOff.preflightReported, true);

    // B. Opt-in authenticated 3-WG X25519 key possession over HTTP claim/receipt routes.
    const fixtureA = seedRouterDeliveryFixture(db, { suffix: "pop-a", nowIso: now.toISOString(), adminId });
    const credA = randomBytes(32).toString("hex");
    assignRouterDevice(db, fixtureA.accountId, sha256(credA), now, adminId);

    const app = buildApp({
      trafficAdmin: {
        database: db,
        tokenHmacKeyring: TOKEN_KEYRING,
        encKeyring: DELIVERY_KEYRING,
        csrfSigningKey: CSRF_KEY,
        now: () => now,
        routerOnboarding: {
          prepareDeviceBundle: prepareRouterDevicePreflightBundle,
          deviceKeyPairingEnabled: true,
          authorizeDeviceTransport: () => true,
        },
      },
    });

    try {
      const claimRes = await app.inject({
        method: "POST",
        url: `/api/router-deliveries/${fixtureA.deliveryId}/claim`,
        headers: { authorization: `Bearer ${credA}` },
      });
      assert.equal(claimRes.statusCode, 200);
      const claim = claimRes.json() as {
        deviceId: string;
        deliveryId: string;
        generation: number;
        configurationVersion: string;
        sha256: string;
        challenge: string;
        keyPairingChallenge: {
          algorithm: string;
          serverPublicKey: string;
          serverPublicKeySha256: string;
          roles: string[];
        };
      };
      assert.equal(claim.keyPairingChallenge.algorithm, ROUTER_WG_POP_ALGORITHM);
      assert.deepEqual(claim.keyPairingChallenge.roles, ["e1_business", "e1_probe", "e2_business"]);

      const revisionAfterClaim = readRouterDelivery(db, fixtureA.accountId)!.revision;
      const deviceKeys = {
        e1_business: generateWireGuardKeyPair(),
        e1_probe: generateWireGuardKeyPair(),
        e2_business: generateWireGuardKeyPair(),
      };
      const validProof = createWireGuardKeyPossessionProof({
        scope: {
          deviceId: claim.deviceId,
          deliveryId: claim.deliveryId,
          generation: claim.generation,
          configurationVersion: claim.configurationVersion,
          bundleSha256: claim.sha256,
          challenge: claim.challenge,
        },
        serverPublicKey: claim.keyPairingChallenge.serverPublicKey,
        keyPairs: deviceKeys,
      });

      const authorityInjectRes = await app.inject({
        method: "POST",
        url: `/api/router-deliveries/${fixtureA.deliveryId}/receipt`,
        headers: { authorization: `Bearer ${credA}` },
        payload: {
          challenge: claim.challenge,
          deviceId: claim.deviceId,
          generation: claim.generation,
          configurationVersion: claim.configurationVersion,
          kind: "preflight",
          bundleSha256: claim.sha256,
          wgKeyPairing: validProof,
          cidr: "10.199.1.0/30",
          legs: [],
        },
      });
      assert.equal(authorityInjectRes.statusCode, 400);
      assert.equal(readRouterDelivery(db, fixtureA.accountId)!.revision, revisionAfterClaim);

      const missingRes = await app.inject({
        method: "POST",
        url: `/api/router-deliveries/${fixtureA.deliveryId}/receipt`,
        headers: { authorization: `Bearer ${credA}` },
        payload: {
          challenge: claim.challenge,
          deviceId: claim.deviceId,
          generation: claim.generation,
          configurationVersion: claim.configurationVersion,
          kind: "preflight",
          bundleSha256: claim.sha256,
          legs: [],
        },
      });
      assert.equal(missingRes.statusCode, 409);
      assert.equal(missingRes.json().error.code, "router_device_key_proof_missing");
      assert.equal(readRouterDelivery(db, fixtureA.accountId)!.revision, revisionAfterClaim);

      const extraFieldRes = await app.inject({
        method: "POST",
        url: `/api/router-deliveries/${fixtureA.deliveryId}/receipt`,
        headers: { authorization: `Bearer ${credA}` },
        payload: {
          challenge: claim.challenge,
          deviceId: claim.deviceId,
          generation: claim.generation,
          configurationVersion: claim.configurationVersion,
          kind: "preflight",
          bundleSha256: claim.sha256,
          wgKeyPairing: { ...validProof, hostId: 999 },
          legs: [],
        },
      });
      assert.equal(extraFieldRes.statusCode, 409);
      assert.equal(extraFieldRes.json().error.code, "router_device_key_proof_invalid");
      assert.equal(readRouterDelivery(db, fixtureA.accountId)!.revision, revisionAfterClaim);

      const okRes = await app.inject({
        method: "POST",
        url: `/api/router-deliveries/${fixtureA.deliveryId}/receipt`,
        headers: { authorization: `Bearer ${credA}` },
        payload: {
          challenge: claim.challenge,
          deviceId: claim.deviceId,
          generation: claim.generation,
          configurationVersion: claim.configurationVersion,
          kind: "preflight",
          bundleSha256: claim.sha256,
          wgKeyPairing: validProof,
          legs: [],
        },
      });
      assert.equal(okRes.statusCode, 200);

      const stored = readAuthenticatedPairedDeviceKeys(db, {
        generation: claim.generation,
        deviceId: claim.deviceId,
        deliveryId: claim.deliveryId,
        configurationVersion: claim.configurationVersion,
        bundleSha256: claim.sha256,
        challengeSha256: sha256(claim.challenge),
      });
      assert.ok(stored);
      assert.deepEqual(stored.keys, {
        e1_business: deviceKeys.e1_business.publicKey,
        e1_probe: deviceKeys.e1_probe.publicKey,
        e2_business: deviceKeys.e2_business.publicKey,
      });

      assert.equal(
        readAuthenticatedPairedDeviceKeys(db, {
          generation: claim.generation,
          deviceId: randomUUID(),
          deliveryId: claim.deliveryId,
          configurationVersion: claim.configurationVersion,
          bundleSha256: claim.sha256,
          challengeSha256: sha256(claim.challenge),
        }),
        null,
      );

      const replayRes = await app.inject({
        method: "POST",
        url: `/api/router-deliveries/${fixtureA.deliveryId}/receipt`,
        headers: { authorization: `Bearer ${credA}` },
        payload: {
          challenge: claim.challenge,
          deviceId: claim.deviceId,
          generation: claim.generation,
          configurationVersion: claim.configurationVersion,
          kind: "preflight",
          bundleSha256: claim.sha256,
          wgKeyPairing: validProof,
          legs: [],
        },
      });
      assert.equal(replayRes.statusCode, 409);

      // Cross-delivery public key reuse rejected.
      const fixtureB = seedRouterDeliveryFixture(db, { suffix: "pop-b", nowIso: now.toISOString(), adminId });
      const credB = randomBytes(32).toString("hex");
      assignRouterDevice(db, fixtureB.accountId, sha256(credB), now, adminId);
      const claimB = (
        await app.inject({
          method: "POST",
          url: `/api/router-deliveries/${fixtureB.deliveryId}/claim`,
          headers: { authorization: `Bearer ${credB}` },
        })
      ).json() as typeof claim;
      const reusedProof = createWireGuardKeyPossessionProof({
        scope: {
          deviceId: claimB.deviceId,
          deliveryId: claimB.deliveryId,
          generation: claimB.generation,
          configurationVersion: claimB.configurationVersion,
          bundleSha256: claimB.sha256,
          challenge: claimB.challenge,
        },
        serverPublicKey: claimB.keyPairingChallenge.serverPublicKey,
        keyPairs: {
          e1_business: deviceKeys.e1_business,
          e1_probe: generateWireGuardKeyPair(),
          e2_business: generateWireGuardKeyPair(),
        },
      });
      const reuseRes = await app.inject({
        method: "POST",
        url: `/api/router-deliveries/${fixtureB.deliveryId}/receipt`,
        headers: { authorization: `Bearer ${credB}` },
        payload: {
          challenge: claimB.challenge,
          deviceId: claimB.deviceId,
          generation: claimB.generation,
          configurationVersion: claimB.configurationVersion,
          kind: "preflight",
          bundleSha256: claimB.sha256,
          wgKeyPairing: reusedProof,
          legs: [],
        },
      });
      assert.equal(reuseRes.statusCode, 409);
      assert.equal(reuseRes.json().error.code, "router_device_key_reused");

      // Swapped role proof consumes challenge and fails closed on replay.
      const fixtureC = seedRouterDeliveryFixture(db, { suffix: "pop-c", nowIso: now.toISOString(), adminId });
      const credC = randomBytes(32).toString("hex");
      assignRouterDevice(db, fixtureC.accountId, sha256(credC), now, adminId);
      const claimC = (
        await app.inject({
          method: "POST",
          url: `/api/router-deliveries/${fixtureC.deliveryId}/claim`,
          headers: { authorization: `Bearer ${credC}` },
        })
      ).json() as typeof claim;
      const proofC = createWireGuardKeyPossessionProof({
        scope: {
          deviceId: claimC.deviceId,
          deliveryId: claimC.deliveryId,
          generation: claimC.generation,
          configurationVersion: claimC.configurationVersion,
          bundleSha256: claimC.sha256,
          challenge: claimC.challenge,
        },
        serverPublicKey: claimC.keyPairingChallenge.serverPublicKey,
        keyPairs: {
          e1_business: generateWireGuardKeyPair(),
          e1_probe: generateWireGuardKeyPair(),
          e2_business: generateWireGuardKeyPair(),
        },
      });
      const swappedRes = await app.inject({
        method: "POST",
        url: `/api/router-deliveries/${fixtureC.deliveryId}/receipt`,
        headers: { authorization: `Bearer ${credC}` },
        payload: {
          challenge: claimC.challenge,
          deviceId: claimC.deviceId,
          generation: claimC.generation,
          configurationVersion: claimC.configurationVersion,
          kind: "preflight",
          bundleSha256: claimC.sha256,
          wgKeyPairing: {
            keys: {
              e1_business: proofC.keys.e1_probe,
              e1_probe: proofC.keys.e1_business,
              e2_business: proofC.keys.e2_business,
            },
            proofs: proofC.proofs,
          },
          legs: [],
        },
      });
      assert.equal(swappedRes.statusCode, 409);
      assert.equal(swappedRes.json().error.code, "router_device_key_proof_invalid");

      const retryAfterTamperRes = await app.inject({
        method: "POST",
        url: `/api/router-deliveries/${fixtureC.deliveryId}/receipt`,
        headers: { authorization: `Bearer ${credC}` },
        payload: {
          challenge: claimC.challenge,
          deviceId: claimC.deviceId,
          generation: claimC.generation,
          configurationVersion: claimC.configurationVersion,
          kind: "preflight",
          bundleSha256: claimC.sha256,
          wgKeyPairing: proofC,
          legs: [],
        },
      });
      assert.equal(retryAfterTamperRes.statusCode, 409);
      assert.equal(retryAfterTamperRes.json().error.code, "router_device_key_proof_replayed");
    } finally {
      await app.close();
    }
  });
});

test("2. Single global operator-approved management jump target + verified whitelist egress (another jump with identical egress refused)", async () => {
  assert.equal(isAuthoritativeTaiwanRegion("TW"), true);
  assert.equal(isAuthoritativeTaiwanRegion("tw"), true);
  assert.equal(isAuthoritativeTaiwanRegion("JP"), false);
  assert.equal(isAuthoritativeTaiwanRegion(null), false);
  assert.equal(isAuthoritativeTaiwanRegion(""), false);
  assert.equal(isAuthoritativeTaiwanRegion("unknown"), false);

  const createManagedPeerServer = (hostId: number, carrierExitId: number, egressIp: string, expectedToken: string) => {
    const slots = new Map<string, { generation: number; publicKey: string }>();
    const retiredGen = new Map<string, number>();
    let requestCount = 0;

    const server = createServer(async (req, res) => {
      requestCount += 1;
      if (req.headers.authorization !== `Bearer ${expectedToken}` || req.url !== "/panel/api/router-peer") {
        sendHttpJson(res, 403, { success: false, msg: "forbidden" });
        return;
      }
      const body = await readHttpJsonBody(req);
      const action = body.action as string;
      const scope = body.scope as Record<string, unknown>;
      const operation = body.operation as string;
      const cidr = scope.cidr as string;
      const generation = scope.generation as number;
      const publicKey = scope.publicKey as string | undefined;

      if (action === "read_slot") {
        sendHttpJson(res, 200, {
          success: true,
          obj: { scope: "managed_residential_wg", hostId, carrierExitId, egressIp, generation: 0, operation, present: slots.has(cidr) },
        });
        return;
      }
      if (action === "read") {
        const cur = slots.get(cidr);
        const present = Boolean(cur && cur.generation === generation && cur.publicKey === publicKey);
        sendHttpJson(res, 200, {
          success: true,
          obj: { scope: "managed_residential_wg", hostId, carrierExitId, egressIp, generation, operation, present },
        });
        return;
      }
      if (action === "add") {
        const minRetired = retiredGen.get(cidr) ?? 0;
        if (generation <= minRetired) {
          sendHttpJson(res, 409, { success: false, msg: "stale generation" });
          return;
        }
        const cur = slots.get(cidr);
        if (cur && (cur.generation !== generation || cur.publicKey !== publicKey)) {
          sendHttpJson(res, 409, { success: false, msg: "slot conflict" });
          return;
        }
        slots.set(cidr, { generation, publicKey: publicKey! });
        sendHttpJson(res, 200, {
          success: true,
          obj: { scope: "managed_residential_wg", hostId, carrierExitId, egressIp, generation, operation, present: true },
        });
        return;
      }
      if (action === "remove") {
        const cur = slots.get(cidr);
        if (cur) {
          if (cur.generation !== generation || cur.publicKey !== publicKey) {
            sendHttpJson(res, 409, { success: false, msg: "generation mismatch" });
            return;
          }
          slots.delete(cidr);
        }
        retiredGen.set(cidr, Math.max(retiredGen.get(cidr) ?? 0, generation));
        sendHttpJson(res, 200, {
          success: true,
          obj: { scope: "managed_residential_wg", hostId, carrierExitId, egressIp, generation, operation, present: false },
        });
        return;
      }
      sendHttpJson(res, 400, { success: false, msg: "invalid action" });
    });

    return {
      server,
      getRequestCount: () => requestCount,
      start: async (): Promise<string> =>
        new Promise((resolve) => {
          server.listen(0, "127.0.0.1", () => {
            const addr = server.address() as AddressInfo;
            resolve(`http://127.0.0.1:${addr.port}`);
          });
        }),
      close: async (): Promise<void> =>
        new Promise((resolve) => {
          server.close(() => resolve());
        }),
    };
  };

  const twDirect = createManagedPeerServer(101, 201, "198.51.100.10", "tok-tw-direct-secret");
  const jpDirectNeverTouch = createManagedPeerServer(102, 202, "203.0.113.20", "tok-jp-direct-secret");
  const singleApprovedJump = createManagedPeerServer(102, 202, "203.0.113.20", "tok-jp-direct-secret");
  const alternateUnapprovedJump = createManagedPeerServer(102, 202, "203.0.113.20", "tok-jp-direct-secret");
  const unknownDirectNeverTouch = createManagedPeerServer(103, 203, "192.0.2.30", "tok-unk-direct-secret");

  const twUrl = await twDirect.start();
  const jpDirectUrl = await jpDirectNeverTouch.start();
  const approvedJumpUrl = await singleApprovedJump.start();
  const altJumpUrl = await alternateUnapprovedJump.start();
  const unkDirectUrl = await unknownDirectNeverTouch.start();

  try {
    const now = new Date();
    const verifiedAt = new Date(now.getTime() - 5 * 60_000).toISOString();

    // Per-host `managementJump` selection MUST be rejected at inventory validation time!
    assert.throws(
      () =>
        validateTrustedResidentialInventory({
          allowLocalLoopback: true,
          hosts: [
            {
              hostId: 102,
              carrierExitId: 202,
              egressIp: "203.0.113.20",
              authoritativeRegion: "JP",
              managementBaseUrl: jpDirectUrl,
              managementApiToken: "tok-jp-direct-secret",
              managementJump: { jumpId: "rogue-per-host-jump" },
              approvedSlots: [
                { cidr: "10.199.20.0/30", serverAddress: "10.199.20.1", clientAddress: "10.199.20.2" },
              ],
            },
          ],
        }),
      /Per-host managementJump selection is forbidden/,
    );

    const canonicalApprovedJumpUrl = normalizeXuiBaseUrl(approvedJumpUrl, true).toString();
    const inventory = validateTrustedResidentialInventory({
      allowLocalLoopback: true,
      maxJumpVerificationAgeMs: 3600_000,
      approvedManagementJump: {
        jumpId: "jump-global-primary-01",
        label: "Single Approved Global Mgmt Jump (Synthetic)",
        transportMode: "authorized_management_http_proxy",
        managementBaseUrl: approvedJumpUrl,
        managementTargetSha256: routerManagementTarget({ baseUrl: canonicalApprovedJumpUrl, apiToken: "" }),
        verifiedEgressIp: "198.51.100.250",
        verifiedAt,
        jumpReachable: true,
      },
      hosts: [
        {
          hostId: 101,
          carrierExitId: 201,
          egressIp: "198.51.100.10",
          authoritativeRegion: "TW",
          managementBaseUrl: twUrl,
          managementApiToken: "tok-tw-direct-secret",
          approvedSlots: [
            { cidr: "10.199.10.0/30", serverAddress: "10.199.10.1", clientAddress: "10.199.10.2" },
          ],
        },
        {
          hostId: 102,
          carrierExitId: 202,
          egressIp: "203.0.113.20",
          authoritativeRegion: "JP",
          managementBaseUrl: jpDirectUrl,
          managementApiToken: "tok-jp-direct-secret",
          managementWhitelist: {
            jumpId: "jump-global-primary-01",
            whitelistSourceId: "fw-inventory-src-01",
            whitelistSourceVerified: true,
            whitelistEntryId: "wl-jp-102-01",
            whitelistedEgressIp: "198.51.100.250",
            whitelistApproved: true,
            whitelistVerifiedAt: verifiedAt,
          },
          approvedSlots: [
            { cidr: "10.199.20.0/30", serverAddress: "10.199.20.1", clientAddress: "10.199.20.2" },
          ],
        },
        {
          hostId: 103,
          carrierExitId: 203,
          egressIp: "192.0.2.30",
          authoritativeRegion: null, // Unknown region -> restricted!
          managementBaseUrl: unkDirectUrl,
          managementApiToken: "tok-unk-direct-secret",
          // Missing managementWhitelist -> refused!
          approvedSlots: [
            { cidr: "10.199.30.0/30", serverAddress: "10.199.30.1", clientAddress: "10.199.30.2" },
          ],
        },
      ],
    });

    const redactedJson = JSON.stringify(redactResidentialInventorySummary(inventory));
    assert.equal(redactedJson.includes("tok-tw-direct-secret"), false);
    assert.equal(redactedJson.includes("198.51.100.250"), false);
    assert.equal(redactedJson.includes(approvedJumpUrl), false);

    // Normal Auth client (nodeEnv="production", NO TRAFFIC_ALLOW_LOCAL_MOCK).
    const xui = createAuthTrafficXuiClient(
      { nodeEnv: "production", host: "127.0.0.1" },
      { managedResidentialInventory: inventory },
    );
    const runtime = xui.routerSlotRuntime!;
    assert.ok(runtime);

    // A. Taiwan authoritative host keeps direct behavior.
    const twSlots = await runtime.readPeerSlots({ hostId: 101, carrierExitId: 201, egressIp: "198.51.100.10" });
    const twKey = generateWireGuardKeyPair().publicKey;
    const twPeer: RouterPairedPeer = {
      role: "e1_business",
      hostId: 101,
      carrierExitId: 201,
      egressIp: "198.51.100.10",
      ...twSlots[0]!,
      devicePublicKey: twKey,
    };
    assert.equal(await runtime.readPeer(twPeer), null);
    await runtime.writePairedPeer!({ generation: 1, operation: "add_peer:e1_business" }, twPeer, "add");
    assert.deepEqual(await runtime.readPairedPeer!(1, twPeer), twPeer);
    await runtime.writePairedPeer!({ generation: 1, operation: "remove_peer:e1_business" }, twPeer, "remove");
    assert.ok(twDirect.getRequestCount() >= 4);

    // B. Non-TW (JP) host routes SOLELY through single top-level approvedManagementJump; direct & alt jump get ZERO hits!
    const jpSlots = await runtime.readPeerSlots({ hostId: 102, carrierExitId: 202, egressIp: "203.0.113.20" });
    const jpKey = generateWireGuardKeyPair().publicKey;
    const jpPeer: RouterPairedPeer = {
      role: "e2_business",
      hostId: 102,
      carrierExitId: 202,
      egressIp: "203.0.113.20",
      ...jpSlots[0]!,
      devicePublicKey: jpKey,
    };
    assert.equal(await runtime.readPeer(jpPeer), null);
    await runtime.writePairedPeer!({ generation: 5, operation: "add_peer:e2_business" }, jpPeer, "add");
    assert.deepEqual(await runtime.readPairedPeer!(5, jpPeer), jpPeer);
    await runtime.writePairedPeer!({ generation: 5, operation: "remove_peer:e2_business" }, jpPeer, "remove");
    await assert.rejects(() => runtime.writePairedPeer!({ generation: 5, operation: "add_peer:e2_business" }, jpPeer, "add"));
    assert.ok(singleApprovedJump.getRequestCount() >= 5);
    assert.equal(jpDirectNeverTouch.getRequestCount(), 0);
    assert.equal(alternateUnapprovedJump.getRequestCount(), 0);

    // C. FOCUSED TEST: Another jump with IDENTICAL verified egress IP MUST BE REFUSED!
    const jpHost = inventory.hosts[1]!;
    const pinnedGlobal = inventory.approvedManagementJump!;
    // C1: Different jumpId, identical verifiedEgressIp -> refused!
    assert.throws(
      () =>
        resolveResidentialManagementAccess(jpHost, {
          forExecution: true,
          approvedManagementJump: pinnedGlobal,
          candidateJump: {
            jumpId: "jump-another-unapproved-02",
            transportMode: "authorized_management_http_proxy",
            managementBaseUrl: approvedJumpUrl,
            verifiedEgressIp: "198.51.100.250", // IDENTICAL verified egress IP!
          },
          allowLocalLoopback: true,
          now,
        }),
      (err: unknown) => err instanceof TrafficControlDomainError && err.code === "residential_management_jump_unapproved_target",
    );
    // C2: Same jumpId + identical verifiedEgressIp, but different jump URL -> refused!
    assert.throws(
      () =>
        resolveResidentialManagementAccess(jpHost, {
          forExecution: true,
          approvedManagementJump: pinnedGlobal,
          candidateJump: {
            jumpId: "jump-global-primary-01",
            transportMode: "authorized_management_http_proxy",
            managementBaseUrl: altJumpUrl, // Different target URL!
            verifiedEgressIp: "198.51.100.250", // IDENTICAL verified egress IP!
          },
          allowLocalLoopback: true,
          now,
        }),
      (err: unknown) => err instanceof TrafficControlDomainError && err.code === "residential_management_jump_unapproved_target",
    );
    // C3: Per-host whitelist referencing another jumpId even with identical whitelistedEgressIp -> refused!
    assert.throws(
      () =>
        resolveResidentialManagementAccess(
          {
            ...jpHost,
            managementWhitelist: { ...jpHost.managementWhitelist!, jumpId: "jump-another-unapproved-02" },
          },
          {
            forExecution: true,
            approvedManagementJump: pinnedGlobal,
            allowLocalLoopback: true,
            now,
          },
        ),
      (err: unknown) => err instanceof TrafficControlDomainError && err.code === "residential_management_jump_unapproved_target",
    );
    // C4: Live check reports another jumpId despite identical observedEgressIp -> refused!
    await assert.rejects(
      () =>
        authorizeResidentialManagementAuth(
          inventory,
          { hostId: 102, carrierExitId: 202, egressIp: "203.0.113.20" },
          {
            now: () => now,
            verifyJumpLive: async () => ({
              reachable: true,
              observedJumpId: "jump-another-unapproved-02",
              observedEgressIp: "198.51.100.250",
            }),
          },
        ),
      (err: unknown) => err instanceof TrafficControlDomainError && err.code === "residential_management_jump_unapproved_target",
    );

    // D. Unknown region host (null) without verified whitelist/jump refuses with ZERO direct requests!
    await assert.rejects(
      () => runtime.readPeerSlots({ hostId: 103, carrierExitId: 203, egressIp: "192.0.2.30" }),
      (err: unknown) => err instanceof TrafficControlDomainError && err.code === "residential_management_whitelist_unverified",
    );
    assert.equal(unknownDirectNeverTouch.getRequestCount(), 0);

    // E. Missing top-level approvedManagementJump, unverified whitelist source, mismatched egress, unreachable jump, external_jump_enforced.
    assert.throws(
      () =>
        resolveResidentialManagementAccess(jpHost, {
          forExecution: true,
          approvedManagementJump: null,
          allowLocalLoopback: true,
          now,
        }),
      (err: unknown) => err instanceof TrafficControlDomainError && err.code === "residential_management_jump_required",
    );
    assert.throws(
      () =>
        resolveResidentialManagementAccess(
          {
            ...jpHost,
            managementWhitelist: { ...jpHost.managementWhitelist!, whitelistSourceVerified: false },
          },
          { forExecution: true, approvedManagementJump: pinnedGlobal, allowLocalLoopback: true, now },
        ),
      (err: unknown) => err instanceof TrafficControlDomainError && err.code === "residential_management_whitelist_source_unverified",
    );
    assert.throws(
      () =>
        resolveResidentialManagementAccess(
          {
            ...jpHost,
            managementWhitelist: { ...jpHost.managementWhitelist!, whitelistedEgressIp: "198.51.100.251" },
          },
          { forExecution: true, approvedManagementJump: pinnedGlobal, allowLocalLoopback: true, now },
        ),
      (err: unknown) => err instanceof TrafficControlDomainError && err.code === "residential_management_whitelist_unverified",
    );
    assert.throws(
      () =>
        resolveResidentialManagementAccess(jpHost, {
          forExecution: true,
          approvedManagementJump: { ...pinnedGlobal, jumpReachable: false },
          allowLocalLoopback: true,
          now,
        }),
      (err: unknown) => err instanceof TrafficControlDomainError && err.code === "residential_management_jump_unreachable",
    );

    // external_jump_enforced: deny-to-connect on execution; valid constraint for local install/package rendering.
    const externalPinnedJump: PinnedGlobalManagementJump = {
      jumpId: "jump-global-primary-01",
      label: "Single Approved External Mgmt Jump (Synthetic)",
      transportMode: "external_jump_enforced",
      verifiedEgressIp: "198.51.100.250",
      verifiedAt,
      jumpReachable: true,
    };
    assert.throws(
      () =>
        resolveResidentialManagementAccess(jpHost, {
          forExecution: true,
          approvedManagementJump: externalPinnedJump,
          now,
        }),
      (err: unknown) => err instanceof TrafficControlDomainError && err.code === "residential_management_jump_external_only",
    );
    const pkgAccess = resolveResidentialManagementAccess(jpHost, {
      forExecution: false,
      approvedManagementJump: externalPinnedJump,
      now,
    });
    assert.equal(pkgAccess.mode, "external_jump_enforced");
    assert.equal(pkgAccess.externalConstraint?.denyToConnect, true);
    assert.equal(pkgAccess.externalConstraint?.noDirectFallback, true);
    assert.equal(pkgAccess.externalConstraint?.noSshBackend, true);

    // TW inventory host contradicted by non-TW DB region fails closed.
    assert.throws(
      () =>
        resolveResidentialManagementAccess(inventory.hosts[0]!, {
          forExecution: true,
          allowLocalLoopback: true,
          dbAuthoritativeRegion: "JP",
          now,
        }),
      (err: unknown) => err instanceof TrafficControlDomainError && err.code === "residential_management_region_conflict",
    );

    // generateResidentialInitScript enforces single global jump + whitelist proof when opted in.
    assert.throws(
      () => generateResidentialInitScript({ enforceManagementJump: true, authoritativeRegion: "JP" }),
      (err: unknown) => err instanceof TrafficControlDomainError && err.code === "residential_management_jump_required",
    );
    const twInit = generateResidentialInitScript({ enforceManagementJump: true, authoritativeRegion: "TW" });
    assert.equal(twInit.managementAccess?.mode, "direct_taiwan");
    const jpInit = generateResidentialInitScript({
      enforceManagementJump: true,
      authoritativeRegion: "JP",
      approvedManagementJump: externalPinnedJump,
      managementWhitelist: jpHost.managementWhitelist,
    });
    assert.equal(jpInit.managementAccess?.mode, "external_jump_enforced");
    assert.match(jpInit.script, /MANAGEMENT_POLICY=non_tw_single_global_jump_required/);
    assert.equal(jpDirectNeverTouch.getRequestCount(), 0);
    assert.equal(alternateUnapprovedJump.getRequestCount(), 0);
  } finally {
    await Promise.all([
      twDirect.close(),
      jpDirectNeverTouch.close(),
      singleApprovedJump.close(),
      alternateUnapprovedJump.close(),
      unknownDirectNeverTouch.close(),
    ]);
  }
});

test("3. Normal-Auth configurable path verifiers and independent trial receiver (no mock fallback, strict witness checks)", async () => {
  const defaultClient = new HttpXuiClient();
  assert.equal(defaultClient.verifyRouterDailyPath, undefined);
  assert.equal(defaultClient.verifyRouterWireGuardPath, undefined);

  let verifierMode: "ok" | "wrong_nonce" | "unhealthy" | "self_report" | "wrong_egress" = "ok";
  const verifierServer = createServer(async (req, res) => {
    if (req.headers.authorization !== "Bearer tok-relay-verify" || req.url !== "/panel/api/router-path-verify") {
      sendHttpJson(res, 403, { success: false });
      return;
    }
    const body = await readHttpJsonBody(req);
    if (body.scope !== "router_path_verify_v1") {
      sendHttpJson(res, 403, { success: false, code: "router_path_verify_unauthorized" });
      return;
    }
    const kind = body.kind as "daily" | "wireguard";
    const nonce = body.nonce as string;
    const outbound = body.outbound as Record<string, unknown>;
    const expectedEgressIp = body.expectedEgressIp as string;
    const observedIp = verifierMode === "wrong_egress" ? "198.51.100.99" : expectedEgressIp;
    sendHttpJson(res, 200, {
      success: true,
      obj: {
        kind,
        scope: body.scope,
        tag: outbound.tag,
        nonceSha256: verifierMode === "wrong_nonce" ? sha256("stale-nonce") : sha256(nonce),
        observedEgressIp: observedIp,
        receiverHealthy: verifierMode !== "unhealthy",
        observedAt: new Date().toISOString(),
        instance: "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
        ...(verifierMode === "self_report" ? { witnessSource: "device_self_report" } : {}),
        ...(kind === "daily" ? { httpStatus: 204, delayMs: 18 } : { handshake: true, handshakeUnixSec: Math.floor(Date.now() / 1000) }),
      },
    });
  });
  const verifierBaseUrl = await new Promise<string>((resolve) => {
    verifierServer.listen(0, "127.0.0.1", () => {
      resolve(`http://127.0.0.1:${(verifierServer.address() as AddressInfo).port}`);
    });
  });

  let receiverMode: "ok" | "device_self_report" | "native_closed_flag" | "unhealthy" | "wrong_query_nonce" | "wrong_egress" | "missing_refusal" = "ok";
  const coreInstance = "0123456789abcdef0123456789abcdef";
  let activeTrialRequestId = "";
  let activeCloseRequestId = "";
  let trialStartIso = "";
  let closeInitIso = "";
  let preparedMs = 0;

  const receiverServer = createServer(async (req, res) => {
    if (req.headers.authorization !== "Bearer tok-indep-receiver" || req.url !== "/api/v1/trial-witnesses/query") {
      sendHttpJson(res, 403, { success: false });
      return;
    }
    const body = await readHttpJsonBody(req);
    const expectedLegs = body.expectedLegs as Array<{
      bindingId: number;
      clientUuid: string;
      relayId: number;
      exitId: number;
      purpose: "live" | "daily";
      path: string;
      expectedEgressIp: string;
      nonceSha256: string;
    }>;
    const nowIso = new Date().toISOString();
    const checks: Record<string, unknown>[] = [];
    for (const leg of expectedLegs) {
      checks.push({
        kind: "received",
        bindingId: leg.bindingId,
        clientUuid: leg.clientUuid,
        relayId: leg.relayId,
        exitId: leg.exitId,
        purpose: leg.purpose,
        path: leg.path,
        nonceSha256: leg.nonceSha256,
        requestId: activeTrialRequestId,
        coreInstance,
        attemptedAt: trialStartIso,
        observedAt: new Date(Date.parse(trialStartIso) + 2_000).toISOString(),
        observedEgressIp: receiverMode === "wrong_egress" ? "192.0.2.254" : leg.expectedEgressIp,
        receiverHealthy: true,
        witnessSource: receiverMode === "device_self_report" ? "device_self_report" : "independent_receiver",
      });
      if (receiverMode !== "missing_refusal") {
        checks.push({
          kind: "refused",
          bindingId: leg.bindingId,
          clientUuid: leg.clientUuid,
          relayId: leg.relayId,
          exitId: leg.exitId,
          purpose: leg.purpose,
          path: leg.path,
          nonceSha256: leg.nonceSha256,
          requestId: activeCloseRequestId,
          coreInstance,
          attemptedAt: new Date(preparedMs + 200).toISOString(),
          observedAt: new Date(preparedMs + 600).toISOString(),
          receiverHealthy: true,
          witnessSource: receiverMode === "native_closed_flag" ? "native_closed_flag" : "independent_receiver",
          refusal: {
            receiverHealthyBeforeAt: new Date(preparedMs + 100).toISOString(),
            transportClosedAt: new Date(preparedMs + 300).toISOString(),
            receiverHealthyAfterAt: new Date(preparedMs + 500).toISOString(),
          },
        });
      }
    }
    sendHttpJson(res, 200, {
      success: true,
      obj: {
        queryNonce: receiverMode === "wrong_query_nonce" ? "0".repeat(32) : body.queryNonce,
        witnessSource:
          receiverMode === "device_self_report"
            ? "device_self_report"
            : receiverMode === "native_closed_flag"
              ? "native_closed_flag"
              : "independent_receiver",
        receiverHealth: {
          healthy: receiverMode !== "unhealthy",
          checkedAt: nowIso,
        },
        generation: body.generation,
        deliveryId: body.deliveryId,
        configurationVersion: body.configurationVersion,
        deviceId: body.deviceId,
        bundleSha256: body.bundleSha256,
        challengeSha256: body.challengeSha256,
        checks,
      },
    });
  });
  const receiverBaseUrl = await new Promise<string>((resolve) => {
    receiverServer.listen(0, "127.0.0.1", () => {
      resolve(`http://127.0.0.1:${(receiverServer.address() as AddressInfo).port}`);
    });
  });

  try {
    const pathConfig = validateTrustedPathVerifierConfig({
      mode: "relay_panel_api",
      scope: "router_path_verify_v1",
      allowLocalLoopback: true,
    });
    const xui = createAuthTrafficXuiClient(
      { nodeEnv: "production", host: "127.0.0.1" },
      { routerPathVerifier: pathConfig },
    );
    const relayAuth: XuiNodeAuth = { baseUrl: verifierBaseUrl, apiToken: "tok-relay-verify" };

    const dailyRes = await xui.verifyRouterDailyPath!(relayAuth, {
      outbound: { tag: "res-daily-1", protocol: "socks", settings: { servers: [{ address: "127.0.0.1", port: 1080 }] } },
      expectedEgressIp: "198.51.100.11",
    });
    assert.equal(dailyRes.tag, "res-daily-1");
    assert.equal(dailyRes.httpStatus, 204);
    assert.equal(dailyRes.observedEgressIp, "198.51.100.11");

    const wgRes = await xui.verifyRouterWireGuardPath!(relayAuth, {
      outbound: { tag: "res-wg-1", protocol: "freedom", settings: { redirect: "127.0.0.1:51820" } },
      expectedEgressIp: "198.51.100.11",
    });
    assert.equal(wgRes.tag, "res-wg-1");
    assert.equal(wgRes.handshake, true);
    assert.equal(wgRes.observedEgressIp, "198.51.100.11");

    for (const badMode of ["wrong_nonce", "unhealthy", "self_report"] as const) {
      verifierMode = badMode;
      await assert.rejects(() =>
        xui.verifyRouterDailyPath!(relayAuth, {
          outbound: { tag: "res-daily-1", protocol: "socks" },
          expectedEgressIp: "198.51.100.11",
        }),
      );
    }
    verifierMode = "wrong_egress";
    const mismatchRes = await xui.verifyRouterDailyPath!(relayAuth, {
      outbound: { tag: "res-daily-1", protocol: "socks" },
      expectedEgressIp: "198.51.100.11",
    });
    assert.notEqual(mismatchRes.observedEgressIp, "198.51.100.11");

    await withAuthenticationDatabase(async (db) => {
      const nowMs = Date.now();
      const baseIso = new Date(nowMs - 10_000).toISOString();
      const adminId = insertAuthenticationUser(db, {
        email: "admin-trial-rx@demo.invalid",
        passwordHash: "synthetic",
        role: "admin",
        status: "active",
      });
      const fixture = seedRouterDeliveryFixture(db, {
        suffix: "rx",
        nowIso: baseIso,
        adminId,
        e1EgressIp: "198.51.100.11",
        e2EgressIp: "203.0.113.22",
      });
      const cred = randomBytes(32).toString("hex");
      assignRouterDevice(db, fixture.accountId, sha256(cred), new Date(nowMs - 9_000), adminId);
      const claimed = await claimRouterDevice(
        db,
        prepareRouterDevicePreflightBundle,
        fixture.deliveryId,
        cred,
        () => new Date(nowMs - 8_000),
      );
      activeTrialRequestId = randomUUID();
      activeCloseRequestId = randomUUID();
      trialStartIso = new Date(nowMs - 5_000).toISOString();
      closeInitIso = new Date(nowMs - 2_000).toISOString();
      preparedMs = nowMs - 1_500;

      const currentDelivery = readRouterDelivery(db, fixture.accountId)!.state;
      appendRouterDelivery(
        db,
        {
          ...currentDelivery,
          phase: "trial_closing",
          trial: {
            requestId: activeTrialRequestId,
            startedAt: trialStartIso,
            deadlineAt: new Date(nowMs + 600_000).toISOString(),
            baselines: fixture.legs.map((l) => ({ bindingId: l.bindingId, rawUp: 0, rawDown: 0 })),
          },
          operation: {
            requestId: activeCloseRequestId,
            command: "trial_close",
            initiatedAt: closeInitIso,
            deadlineAt: new Date(nowMs + 60_000).toISOString(),
            baselines: fixture.legs.map((l) => ({ bindingId: l.bindingId, rawUp: 0, rawDown: 0 })),
          },
        },
        closeInitIso,
        adminId,
      );

      const mockLifecycleRuntime: RouterSlotRuntime = {
        readPeerSlots: async () => [],
        writePeer: async () => {
          throw new Error("unused");
        },
        readPeer: async () => null,
        writeRelay: async () => {
          throw new Error("unused");
        },
        readRelay: async () => null,
        runLocalLifecycle: async (_auth, _fence, _relay, _cmd, request): Promise<RouterLocalLifecycleEvidence> => ({
          managedInstance: coreInstance,
          clientUuid: request.clientUuid,
          phase: "prepared",
          rawUp: 1024,
          rawDown: 2048,
          rawLimit: 100 * 1024 * 1024,
          preparedMillis: preparedMs,
        }),
      };

      const receiverConfig = validateTrustedIndependentReceiverConfig({
        receiverBaseUrl,
        apiToken: "tok-indep-receiver",
        allowLocalLoopback: true,
      });
      const reader = createConfiguredIndependentTrialReader(receiverConfig, db);
      const trialRuntime = createLocalTrialRuntime(
        db,
        new HttpXuiClient({ routerSlotRuntime: mockLifecycleRuntime }),
        (nodeId) => fixture.relayAuths.get(nodeId)!,
        () => new Date(),
        reader,
      );
      const scope: RouterOnboardingScope = {
        accountId: fixture.accountId,
        generation: fixture.generation,
        deliveryId: fixture.deliveryId,
        configurationVersion: fixture.configurationVersion,
        deviceId: claimed.deviceId,
        legs: fixture.legs,
        claimedEvidence: {
          bundleSha256: claimed.sha256,
          challengeSha256: sha256(claimed.challenge),
          laneChallengeDigests: claimed.laneChallenges.map((c) => ({ bindingId: c.bindingId, sha256: sha256(c.nonce) })),
        },
      };

      receiverMode = "ok";
      const okEvidence = await trialRuntime.inspect(scope, readRouterDelivery(db, fixture.accountId)!.state.operation);
      assert.ok(okEvidence?.independentTrial);
      assert.equal(okEvidence.independentTrial.legs.length, 6);
      assert.equal(okEvidence.legs.every((l) => l.independentTrafficBlocked), true);

      for (const bad of [
        "device_self_report",
        "native_closed_flag",
        "unhealthy",
        "wrong_query_nonce",
        "wrong_egress",
        "missing_refusal",
      ] as const) {
        receiverMode = bad;
        const badEvidence = await trialRuntime.inspect(scope, readRouterDelivery(db, fixture.accountId)!.state.operation);
        assert.equal(badEvidence?.independentTrial, undefined, `Must reject independentTrial when receiverMode=${bad}`);
        assert.equal(
          badEvidence?.legs.every((l) => l.independentTrafficBlocked),
          false,
          `Must NOT mark independentTrafficBlocked when receiverMode=${bad}`,
        );
      }
    });
  } finally {
    await Promise.all([
      new Promise<void>((r) => verifierServer.close(() => r())),
      new Promise<void>((r) => receiverServer.close(() => r())),
    ]);
  }
});

test("4. Five-role black-box export integration (redaction, missing non-TW blocked constraint) and safe symlink/foreign-collision local install simulation", () => {
  const now = new Date();
  const verifiedAt = new Date(now.getTime() - 10 * 60_000).toISOString();
  const pinnedGlobalJump: PinnedGlobalManagementJump = {
    jumpId: "jump-global-primary-01",
    label: "Single Approved Global Mgmt Jump (Synthetic)",
    transportMode: "external_jump_enforced",
    verifiedEgressIp: "198.51.100.240",
    verifiedAt,
    jumpReachable: true,
  };
  const pinnedApprovedProxyJump: PinnedGlobalManagementJump = {
    jumpId: "jump-global-proxy-01",
    label: "Single Approved Proxy Mgmt Jump (Synthetic)",
    transportMode: "authorized_management_http_proxy",
    managementBaseUrl: "https://approved-jump.demo.invalid:2053/mgmt",
    verifiedEgressIp: "198.51.100.240",
    verifiedAt,
    jumpReachable: true,
  };
  const validE2Whitelist: HostManagementJumpWhitelistProof = {
    jumpId: "jump-global-primary-01",
    whitelistSourceId: "fw-inventory-src-01",
    whitelistSourceVerified: true,
    whitelistEntryId: "wl-sg-e2-01",
    whitelistedEgressIp: "198.51.100.240",
    whitelistApproved: true,
    whitelistVerifiedAt: verifiedAt,
  };
  const validE2ProxyWhitelist: HostManagementJumpWhitelistProof = {
    jumpId: "jump-global-proxy-01",
    whitelistSourceId: "fw-inventory-src-01",
    whitelistSourceVerified: true,
    whitelistEntryId: "wl-sg-e2-proxy-01",
    whitelistedEgressIp: "198.51.100.240",
    whitelistApproved: true,
    whitelistVerifiedAt: verifiedAt,
  };

  // A. Strict renderer still refuses missing/mismatched non-TW jump or unknown region when allowBlockedManagementConstraint is false.
  assert.throws(
    () =>
      renderFiveRoleBlackBoxPackage({
        packageVersion: "nsp-bb-v1",
        bundleVersion: "xr30-20261215",
        now,
        xr30: { nodeLabel: "xr30-demo" },
        r1: { nodeLabel: "r1-demo" },
        r2: { nodeLabel: "r2-demo" },
        e1: { nodeLabel: "e1-tw", hostId: 1, carrierExitId: 11, egressIp: "198.51.100.11", authoritativeRegion: "TW" },
        e2: { nodeLabel: "e2-sg", hostId: 2, carrierExitId: 22, egressIp: "203.0.113.22", authoritativeRegion: "SG", managementWhitelist: validE2Whitelist },
      }),
    (err: unknown) => err instanceof TrafficControlDomainError && err.code === "residential_management_jump_required",
  );
  assert.throws(
    () =>
      renderFiveRoleBlackBoxPackage({
        packageVersion: "nsp-bb-v1",
        bundleVersion: "xr30-20261215",
        now,
        approvedManagementJump: pinnedGlobalJump,
        xr30: { nodeLabel: "xr30-demo" },
        r1: { nodeLabel: "r1-demo" },
        r2: { nodeLabel: "r2-demo" },
        e1: { nodeLabel: "e1-tw", hostId: 1, carrierExitId: 11, egressIp: "198.51.100.11", authoritativeRegion: "TW" },
        e2: {
          nodeLabel: "e2-sg",
          hostId: 2,
          carrierExitId: 22,
          egressIp: "203.0.113.22",
          authoritativeRegion: "SG",
          managementWhitelist: validE2Whitelist,
          candidateJump: {
            jumpId: "jump-rogue-same-egress-99",
            verifiedEgressIp: "198.51.100.240",
          },
        },
      }),
    (err: unknown) => err instanceof TrafficControlDomainError && err.code === "residential_management_jump_unapproved_target",
  );

  // B. Real current Auth blueprint export (routerBlueprintHandoff) includes all 5 roles, redacted of raw IPs/secrets.
  const selection = {
    primaryRelayId: 11,
    secondaryRelayId: 12,
    primaryExitId: 21,
    standbyExitId: 22,
    requestId: randomUUID(),
    confirmedIps: {
      primaryRelay: "192.0.2.101",
      secondaryRelay: "192.0.2.102",
      primaryExit: "198.51.100.11",
      standbyExit: "203.0.113.22",
    },
  };
  const connections = {
    R1: { host: "192.0.2.101", port: 443 },
    R2: { host: "192.0.2.102", port: 443 },
    E1: { host: "198.51.100.11", port: 51820 },
    E2: { host: "203.0.113.22", port: 51820 },
  };

  // B1a: Verified TW E1 + verified non-TW E2 with approved external-only jump constraint (denyToConnect=true).
  const verifiedHandoff = routerBlueprintHandoff(selection, connections, {
    bundleVersion: "xr30-gen-7",
    approvedManagementJump: pinnedGlobalJump,
    e1: { nodeLabel: "e1-host-1", hostId: 1, carrierExitId: 11, authoritativeRegion: "TW" },
    e2: {
      nodeLabel: "e2-host-2",
      hostId: 2,
      carrierExitId: 22,
      authoritativeRegion: "SG",
      managementWhitelist: validE2Whitelist,
    },
  });
  const bbVerified = verifiedHandoff.templateExport.blackBoxPackage;
  assert.equal(bbVerified.status, "inert_local_package_ready");
  assert.equal(bbVerified.executable, false);
  assert.equal(bbVerified.packagePreparationOnly, true);
  assert.deepEqual(Object.keys(bbVerified.roles), [...BLACKBOX_ROLES]);
  assert.equal(bbVerified.roles.XR30.policy.retentionDays, BLACKBOX_XR30_RETENTION_DAYS);
  assert.equal(bbVerified.roles.XR30.policy.maxBytes, BLACKBOX_XR30_MAX_BYTES);
  assert.equal(bbVerified.roles.XR30.policy.offlineReportDelaySec, BLACKBOX_XR30_OFFLINE_REPORT_DELAY_SEC);
  assert.equal(bbVerified.roles.E1.policy.retentionDays, BLACKBOX_EXIT_RETENTION_DAYS);
  assert.equal(bbVerified.roles.E1.policy.maxBytes, BLACKBOX_EXIT_MAX_BYTES);
  assert.equal(bbVerified.roles.E1.managementPolicy.managementDeliveryStatus, "direct_taiwan_authoritative");
  assert.equal(bbVerified.roles.E2.managementPolicy.mode, "external_jump_enforced");
  assert.equal(bbVerified.roles.E2.managementPolicy.managementDeliveryStatus, "approved_global_jump_verified");
  assert.equal(bbVerified.roles.E2.managementPolicy.denyToConnect, true);
  assert.equal(bbVerified.roles.E2.managementPolicy.noDirectFallback, true);
  assert.equal(bbVerified.roles.E2.managementPolicy.pinnedGlobalJumpId, "jump-global-primary-01");
  assert.equal(bbVerified.roles.E2.managementPolicy.externalConstraint, null);

  // Public blackBoxPackage scripts & manifest MUST NOT leak ANY raw IP addresses!
  const bbVerifiedSerialized = JSON.stringify(bbVerified);
  for (const sensitiveIp of ["192.0.2.101", "192.0.2.102", "198.51.100.11", "203.0.113.22", "198.51.100.240"]) {
    assert.equal(bbVerifiedSerialized.includes(sensitiveIp), false, `blackBoxPackage must not leak raw IP ${sensitiveIp}`);
  }

  // B1b: Verified TW E1 + verified non-TW E2 with truly approved configured HTTP management jump transport (denyToConnect=false).
  const verifiedProxyHandoff = routerBlueprintHandoff(selection, connections, {
    bundleVersion: "xr30-gen-7b",
    approvedManagementJump: pinnedApprovedProxyJump,
    e1: { nodeLabel: "e1-host-1", hostId: 1, carrierExitId: 11, authoritativeRegion: "TW" },
    e2: {
      nodeLabel: "e2-host-2",
      hostId: 2,
      carrierExitId: 22,
      authoritativeRegion: "SG",
      managementWhitelist: validE2ProxyWhitelist,
    },
  });
  const bbProxyVerified = verifiedProxyHandoff.templateExport.blackBoxPackage;
  assert.equal(bbProxyVerified.status, "inert_local_package_ready");
  assert.equal(bbProxyVerified.executable, false);
  assert.equal(bbProxyVerified.roles.E2.managementPolicy.mode, "authorized_management_http_proxy");
  assert.equal(bbProxyVerified.roles.E2.managementPolicy.managementDeliveryStatus, "approved_global_jump_verified");
  assert.equal(bbProxyVerified.roles.E2.managementPolicy.denyToConnect, false);
  assert.equal(bbProxyVerified.roles.E2.managementPolicy.noDirectFallback, true);
  assert.equal(bbProxyVerified.roles.E2.managementPolicy.pinnedGlobalJumpId, "jump-global-proxy-01");
  const bbProxySerialized = JSON.stringify(bbProxyVerified);
  assert.equal(bbProxySerialized.includes("approved-jump.demo.invalid"), false);
  assert.equal(bbProxySerialized.includes("198.51.100.240"), false);

  // B2: Missing authorized non-TW management info preserves all 5 roles' non-connection package content
  //     and shows fixed external-only/blocked constraint with NO invented jump and NO direct fallback.
  const blockedHandoff = routerBlueprintHandoff(selection, connections, {
    bundleVersion: "xr30-gen-8",
    e1: { nodeLabel: "e1-host-1", hostId: 1, carrierExitId: 11, authoritativeRegion: "TW" },
    e2: { nodeLabel: "e2-host-2", hostId: 2, carrierExitId: 22, authoritativeRegion: "SG" },
  });
  const bbBlocked = blockedHandoff.templateExport.blackBoxPackage;
  assert.equal(bbBlocked.status, "external_management_jump_required");
  assert.equal(bbBlocked.executable, false);
  assert.deepEqual(Object.keys(bbBlocked.roles), [...BLACKBOX_ROLES]);
  assert.equal(bbBlocked.roles.E1.managementPolicy.managementDeliveryStatus, "direct_taiwan_authoritative");
  assert.equal(bbBlocked.roles.E2.managementPolicy.mode, "external_jump_enforced");
  assert.equal(bbBlocked.roles.E2.managementPolicy.managementDeliveryStatus, "blocked_external_jump_required");
  assert.equal(bbBlocked.roles.E2.managementPolicy.blockedReasonCode, "residential_management_jump_required");
  assert.equal(bbBlocked.roles.E2.managementPolicy.requiresJump, true);
  assert.equal(bbBlocked.roles.E2.managementPolicy.denyToConnect, true);
  assert.equal(bbBlocked.roles.E2.managementPolicy.noDirectFallback, true);
  assert.equal(bbBlocked.roles.E2.managementPolicy.noSshBackend, true);
  assert.equal(bbBlocked.roles.E2.managementPolicy.pinnedGlobalJumpId, null);
  assert.ok(bbBlocked.roles.E2.files.some((f) => f.path === "/usr/local/bin/nsp-exit-rec.sh"));
  const e2PolicyFile = bbBlocked.roles.E2.files.find((f) => f.path === "/etc/nsp-blackbox/management-delivery-policy.json");
  assert.ok(e2PolicyFile);
  assert.match(e2PolicyFile.content, /"status": "blocked_external_jump_required"/);

  // C. Safe local simulation checks: canonical non-temp root, symlink root, 0700 root, owned idempotent reinstall, parent symlink refusal, foreign leaf preservation.
  assert.throws(
    () => simulateBlackBoxLocalInstall(bbVerified.roles.XR30, "/"),
    (err: unknown) => err instanceof TrafficControlDomainError && err.code === "blackbox_install_root_not_private_temp",
  );
  assert.throws(
    () => simulateBlackBoxLocalInstall(bbVerified.roles.XR30, "/etc"),
    (err: unknown) =>
      err instanceof TrafficControlDomainError &&
      (err.code === "blackbox_install_root_not_private_temp" || err.code === "blackbox_install_root_untrusted"),
  );

  const syntheticSymlinkHost = makeTempDir("nsp-bb-rootlink-");
  try {
    const realRoot = join(syntheticSymlinkHost, "real-root");
    const linkRoot = join(syntheticSymlinkHost, "link-root");
    mkdirSync(realRoot, { mode: 0o700 });
    symlinkSync(realRoot, linkRoot);
    assert.throws(
      () => simulateBlackBoxLocalInstall(bbVerified.roles.XR30, linkRoot),
      (err: unknown) => err instanceof TrafficControlDomainError && err.code === "blackbox_install_root_untrusted",
    );
  } finally {
    rmSync(syntheticSymlinkHost, { recursive: true, force: true });
  }

  const nonPrivateRoot = makeTempDir("nsp-bb-mode-");
  try {
    chmodSync(nonPrivateRoot, 0o755);
    assert.throws(
      () => simulateBlackBoxLocalInstall(bbVerified.roles.XR30, nonPrivateRoot),
      (err: unknown) => err instanceof TrafficControlDomainError && err.code === "blackbox_install_root_permissions_invalid",
    );
  } finally {
    rmSync(nonPrivateRoot, { recursive: true, force: true });
  }

  // C1: Repeated owned simulation stays unchanged & preserves pre-existing shared services.
  const ownedRoot = makeTempDir("nsp-bb-owned-");
  try {
    chmodSync(ownedRoot, 0o700);
    const sharedSentinel = "# SHARED_EXISTING_SERVICE_DO_NOT_OVERWRITE\n";
    const sharedSeeds = [
      join(ownedRoot, "xr30", "etc/init.d/sing-box-live"),
      join(ownedRoot, "r1", "etc/systemd/system/x-ui.service"),
      join(ownedRoot, "e1", "etc/systemd/system/nsp-exit-xray.service"),
    ];
    for (const seedPath of sharedSeeds) {
      mkdirSync(join(seedPath, ".."), { recursive: true });
      writeFileSync(seedPath, sharedSentinel, "utf8");
    }

    for (const role of BLACKBOX_ROLES) {
      const first = simulateBlackBoxLocalInstall(bbVerified.roles[role], ownedRoot);
      assert.equal(first.writtenFiles.length, bbVerified.roles[role].files.length);
      assert.equal(first.unchangedFiles.length, 0);
      assert.equal(existsSync(first.manifestPath), true);

      const second = simulateBlackBoxLocalInstall(bbVerified.roles[role], ownedRoot);
      assert.equal(second.writtenFiles.length, 0);
      assert.equal(second.unchangedFiles.length, bbVerified.roles[role].files.length);
    }

    for (const seedPath of sharedSeeds) {
      assert.equal(readFileSync(seedPath, "utf8"), sharedSentinel);
    }

    // Externally modifying a previously owned file MUST cause next simulation to refuse without overwriting.
    const ownedConf = join(ownedRoot, "xr30", "etc/nsp-blackbox/xr30.conf");
    const externalEdit = "# EXTERNALLY_MODIFIED_BY_OPERATOR\n";
    writeFileSync(ownedConf, externalEdit, "utf8");
    assert.throws(
      () => simulateBlackBoxLocalInstall(bbVerified.roles.XR30, ownedRoot),
      (err: unknown) => err instanceof TrafficControlDomainError && err.code === "blackbox_install_foreign_collision",
    );
    assert.equal(readFileSync(ownedConf, "utf8"), externalEdit);
  } finally {
    rmSync(ownedRoot, { recursive: true, force: true });
  }

  // C2: Symlink at ANY parent directory (shallow or deep) refuses and writes ZERO files outside root.
  const symlinkRoot = makeTempDir("nsp-bb-sym-");
  const escapeTarget = makeTempDir("nsp-bb-escape-");
  try {
    chmodSync(symlinkRoot, 0o700);
    // Shallow parent symlink: xr30/etc -> escapeTarget
    mkdirSync(join(symlinkRoot, "xr30"), { mode: 0o700 });
    symlinkSync(escapeTarget, join(symlinkRoot, "xr30", "etc"));
    assert.throws(
      () => simulateBlackBoxLocalInstall(bbVerified.roles.XR30, symlinkRoot),
      (err: unknown) => err instanceof TrafficControlDomainError && err.code === "blackbox_install_symlink_parent",
    );
    assert.deepEqual(readdirSync(escapeTarget), []);

    // Deeper parent symlink: r1/etc/systemd -> escapeTarget
    mkdirSync(join(symlinkRoot, "r1"), { mode: 0o700 });
    mkdirSync(join(symlinkRoot, "r1", "etc"), { mode: 0o755 });
    symlinkSync(escapeTarget, join(symlinkRoot, "r1", "etc", "systemd"));
    assert.throws(
      () => simulateBlackBoxLocalInstall(bbVerified.roles.R1, symlinkRoot),
      (err: unknown) => err instanceof TrafficControlDomainError && err.code === "blackbox_install_symlink_parent",
    );
    assert.deepEqual(readdirSync(escapeTarget), []);
  } finally {
    rmSync(symlinkRoot, { recursive: true, force: true });
    rmSync(escapeTarget, { recursive: true, force: true });
  }

  // C3: Same-name foreign file already present outside package manifest refuses and remains 100% unchanged.
  const foreignRoot = makeTempDir("nsp-bb-foreign-");
  try {
    chmodSync(foreignRoot, 0o700);
    const foreignLeaf = join(foreignRoot, "xr30", "etc/nsp-blackbox/xr30.conf");
    const foreignSentinel = "# FOREIGN_PREEXISTING_FILE_DO_NOT_OVERWRITE\n";
    mkdirSync(join(foreignLeaf, ".."), { recursive: true });
    writeFileSync(foreignLeaf, foreignSentinel, "utf8");

    assert.throws(
      () => simulateBlackBoxLocalInstall(bbVerified.roles.XR30, foreignRoot),
      (err: unknown) => err instanceof TrafficControlDomainError && err.code === "blackbox_install_foreign_collision",
    );
    // Foreign file MUST remain untouched and preflight must have prevented creating manifest or sibling files.
    assert.equal(readFileSync(foreignLeaf, "utf8"), foreignSentinel);
    assert.equal(existsSync(join(foreignRoot, "xr30", BLACKBOX_INSTALL_MANIFEST_NAME)), false);
    assert.equal(existsSync(join(foreignRoot, "xr30", "usr/local/bin/nsp-xr30-live-rec.sh")), false);
  } finally {
    rmSync(foreignRoot, { recursive: true, force: true });
  }
});
