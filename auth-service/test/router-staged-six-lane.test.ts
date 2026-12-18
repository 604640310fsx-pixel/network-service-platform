import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { chmodSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import type { DatabaseConnection } from "../src/db.js";
import { buildApp } from "../src/app.js";
import { issueCsrfToken } from "../src/http/csrf.js";
import { computeSessionTokenHash, generateSessionToken } from "../src/session/session-token.js";
import { createRouterActivationPlan, type RouterLeg } from "../src/traffic/router-device-activation.js";
import {
  createConfiguredIndependentTrialReader,
  validateTrustedIndependentReceiverConfig,
} from "../src/traffic/router-independent-verifier.js";
import { appendRouterDelivery } from "../src/traffic/router-onboarding-state.js";
import {
  assignRouterDevice,
  claimRouterDevice,
  prepareRouterDevicePreflightBundle,
  reportRouterDevice,
} from "../src/traffic/router-onboarding.js";
import {
  loadTrustedXr30RuntimeMasterProvider,
  XR30_OPKG_MANIFEST_KIND,
  type Xr30OpkgSoftwareBaseManifest,
} from "../src/traffic/router-runtime-master.js";
import { routerManagementTarget, type RouterBindingPlan, type RouterPeerLease } from "../src/traffic/router-slot-leases.js";
import { encryptTrafficSecret } from "../src/traffic/traffic-crypto.js";
import { createWireGuardKeyPossessionProof, generateWireGuardKeyPair } from "../src/traffic/router-wg-key-pairing.js";
import type { XuiNodeAuth } from "../src/traffic/xui-client.js";
import { insertAuthenticationUser, withAuthenticationDatabase } from "./auth/helpers.js";
import { CSRF_KEY, DELIVERY_KEYRING, TOKEN_KEYRING } from "./payment/helpers.js";

const sha256 = (value: string) => createHash("sha256").update(value).digest("hex");
const consumerCliPath = resolve(fileURLToPath(new URL("../src/traffic/xr30-staged-consumer.js", import.meta.url)));
const CORE_INSTANCE_HEX = "a".repeat(32);

function makeSyntheticOpkgManifest(): Xr30OpkgSoftwareBaseManifest {
  return {
    kind: XR30_OPKG_MANIFEST_KIND,
    manifestId: "xr30-opkg-base-20261215",
    board: "cmcc,xr30-emmc",
    target: "mediatek/filogic",
    arch: "aarch64",
    kernelVersion: "6.12.108",
    distro: "Kwrt 09.23.2026",
    sourceHasPreconfiguredCustomerServices: false,
    provenance: {
      reviewedBy: "manager-synthetic-unit",
      reviewRef: "opkg-review/xr30-20261215",
      reviewedAt: "2026-12-15T14:00:00.000Z",
      opkgOriginVerified: true,
      transportShaOnly: false,
    },
    artifacts: [
      { name: "xray", opkgPackage: "xray-core", installedPath: "/usr/bin/xray", sha256: sha256("synthetic-xray"), sizeBytes: 18_500_000 },
      { name: "wg", opkgPackage: "wireguard-tools", installedPath: "/usr/bin/wg", sha256: sha256("synthetic-wg"), sizeBytes: 120_000 },
      { name: "tc", opkgPackage: "tc-full", opkgVersion: "6.18.0-r2", installedPath: "/usr/libexec/tc-full", sha256: sha256("synthetic-tc"), sizeBytes: 420_000 },
      { name: "sch_cake.ko", opkgPackage: "kmod-sched-cake", installedPath: "/lib/modules/6.12.108/sch_cake.ko", sha256: sha256("synthetic-cake"), sizeBytes: 88_000 },
      { name: "wireguard.ko", opkgPackage: "kmod-wireguard", installedPath: "/lib/modules/6.12.108/wireguard.ko", sha256: sha256("synthetic-wg-ko"), sizeBytes: 240_000 },
    ],
    syntheticTestOnly: true,
  };
}

function seedSixLaneOrder(db: DatabaseConnection, suffix: string, now: Date, adminId: number) {
  const nowIso = now.toISOString();
  const insertNode = (code: string, relayIp: string, baseUrl: string, apiToken: string): number => {
    const encUrl = encryptTrafficSecret(baseUrl, "xui_node_url", code.toLowerCase(), TOKEN_KEYRING);
    const encTok = encryptTrafficSecret(apiToken, "xui_node_token", code.toLowerCase(), TOKEN_KEYRING);
    return Number(
      db.prepare(
        `INSERT INTO xui_nodes (
          code, label, region, relay_ip, public_host, billing_multiplier, is_enabled,
          url_key_version, url_nonce, url_ciphertext, url_tag,
          token_key_version, token_nonce, token_ciphertext, token_tag,
          created_at, updated_at
        ) VALUES (?, ?, 'SG', ?, ?, 2, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).run(
        code, `演示中转 ${code}`, relayIp, relayIp,
        encUrl.keyVersion, encUrl.nonce, encUrl.ciphertext, encUrl.tag,
        encTok.keyVersion, encTok.nonce, encTok.ciphertext, encTok.tag,
        nowIso, nowIso,
      ).lastInsertRowid,
    );
  };
  const r1Auth: XuiNodeAuth = { baseUrl: "http://127.0.0.1:24401", apiToken: `tok-r1-${suffix}` };
  const r2Auth: XuiNodeAuth = { baseUrl: "http://127.0.0.1:24402", apiToken: `tok-r2-${suffix}` };
  const r1Id = insertNode(`r1-${suffix}`, "192.0.2.121", r1Auth.baseUrl, r1Auth.apiToken);
  const r2Id = insertNode(`r2-${suffix}`, "192.0.2.122", r2Auth.baseUrl, r2Auth.apiToken);

  const insertHost = (key: string, region: string, ip: string): number =>
    Number(
      db.prepare(
        `INSERT INTO residential_exit_hosts (
          host_key, label, region, isp, primary_ip, source_type, created_at, updated_at
        ) VALUES (?, ?, ?, 'SyntheticISP', ?, 'managed_host', ?, ?)`,
      ).run(key, `演示家宽 ${key}`, region, ip, nowIso, nowIso).lastInsertRowid,
    );
  const h1Id = insertHost(`host-e1-${suffix}`, "TW", "198.51.100.11");
  const h2Id = insertHost(`host-e2-${suffix}`, "JP", "203.0.113.22");

  const insertExit = (key: string, hostId: number, exitClass: "proxy" | "wg_carrier", protocol: "socks" | "freedom_redirect", ip: string, port: number): number =>
    Number(
      db.prepare(
        `INSERT INTO residential_exits (
          exit_key, host_id, label, region, exit_class, protocol, connect_host, connect_port,
          egress_ip, allocation_mode, max_accounts, purity_status, health_status, created_at, updated_at
        ) VALUES (?, ?, ?, 'TW', ?, ?, ?, ?, ?, 'exclusive', 1, 'clean', 'ok', ?, ?)`,
      ).run(key, hostId, `演示出口 ${key}`, exitClass, protocol, ip, port, ip, nowIso, nowIso).lastInsertRowid,
    );
  const e1Proxy = insertExit(`e1-proxy-${suffix}`, h1Id, "proxy", "socks", "198.51.100.11", 26001);
  const e2Proxy = insertExit(`e2-proxy-${suffix}`, h2Id, "proxy", "socks", "203.0.113.22", 26002);
  const e1Carrier = insertExit(`e1-wg-${suffix}`, h1Id, "wg_carrier", "freedom_redirect", "198.51.100.11", 51820);
  const e2Carrier = insertExit(`e2-wg-${suffix}`, h2Id, "wg_carrier", "freedom_redirect", "203.0.113.22", 51820);

  const accountId = Number(
    db.prepare(
      `INSERT INTO traffic_accounts (
        account_key, display_name, monthly_quota_bytes, extra_quota_bytes, cycle_used_2x_bytes,
        cycle_days, cycle_started_at, status, created_at, updated_at
      ) VALUES (?, ?, 0, 0, 0, 30, ?, 'active', ?, ?)`,
    ).run(`xr30-six-${suffix}`, `XR30 六路接管回读演示 ${suffix}`, nowIso, nowIso, nowIso).lastInsertRowid,
  );

  // Match normal one-click-provision plan: live legs bind proxy exitIds while leasePlan.peers
  // uniquely bind the wg_carrier exitIds (port 51820).
  const specs = [
    { purpose: "live" as const, path: "R1E1" as const, relayId: r1Id, exitId: e1Proxy, role: "live" as const, email: `r1e1-${suffix}`, uuid: randomUUID(), egressIp: "198.51.100.11" },
    { purpose: "live" as const, path: "R1E2" as const, relayId: r1Id, exitId: e2Proxy, role: "backup" as const, email: `r1e2-${suffix}`, uuid: randomUUID(), egressIp: "203.0.113.22" },
    { purpose: "live" as const, path: "R2E1" as const, relayId: r2Id, exitId: e1Proxy, role: "live" as const, email: `r2e1-${suffix}`, uuid: randomUUID(), egressIp: "198.51.100.11" },
    { purpose: "live" as const, path: "R2E2" as const, relayId: r2Id, exitId: e2Proxy, role: "backup" as const, email: `r2e2-${suffix}`, uuid: randomUUID(), egressIp: "203.0.113.22" },
    { purpose: "daily" as const, path: "R1E1" as const, relayId: r1Id, exitId: e1Proxy, role: "app" as const, email: `r1d1-${suffix}`, uuid: randomUUID(), egressIp: "198.51.100.11" },
    { purpose: "daily" as const, path: "R2E1" as const, relayId: r2Id, exitId: e1Proxy, role: "app" as const, email: `r2d1-${suffix}`, uuid: randomUUID(), egressIp: "198.51.100.11" },
  ];

  const legs: (RouterLeg & { readonly clientUuid: string; readonly clientEmail: string; readonly egressIp: string })[] = [];
  for (const s of specs) {
    const bindingId = Number(
      db.prepare(
        `INSERT INTO traffic_account_bindings (
          account_id, node_id, inbound_id, inbound_port, client_uuid, client_email, sub_id,
          role, exit_group_key, outbound_tag, route_status, exclude_from_sub, remote_enabled,
          created_at, updated_at
        ) VALUES (?, ?, 1, 443, ?, ?, 'sub-demo', ?, 'eg-demo', 'out-demo', 'routed', 1, 0, ?, ?)`,
      ).run(accountId, s.relayId, s.uuid, s.email, s.role, nowIso, nowIso).lastInsertRowid,
    );
    legs.push({ purpose: s.purpose, path: s.path, relayId: s.relayId, exitId: s.exitId, bindingId, clientUuid: s.uuid, clientEmail: s.email, egressIp: s.egressIp });
  }

  const peers: RouterPeerLease[] = [
    { role: "e1_business", hostId: h1Id, carrierExitId: e1Carrier, egressIp: "198.51.100.11", cidr: "10.199.11.0/30", serverAddress: "10.199.11.1", clientAddress: "10.199.11.2" },
    { role: "e1_probe", hostId: h1Id, carrierExitId: e1Carrier, egressIp: "198.51.100.11", cidr: "10.199.11.4/30", serverAddress: "10.199.11.5", clientAddress: "10.199.11.6" },
    { role: "e2_business", hostId: h2Id, carrierExitId: e2Carrier, egressIp: "203.0.113.22", cidr: "10.199.22.0/30", serverAddress: "10.199.22.1", clientAddress: "10.199.22.2" },
  ];

  const planJson: RouterBindingPlan = {
    relays: [
      {
        nodeId: r1Id, managementTarget: routerManagementTarget(r1Auth), physicalRelayIp: "192.0.2.121", fixedInboundTag: "inbound-443",
        clients: legs.filter((l) => l.relayId === r1Id).map((l) => ({ inboundId: 1, clientUuid: l.clientUuid, clientEmail: l.clientEmail, subId: "sub-demo", flow: "" })),
      },
      {
        nodeId: r2Id, managementTarget: routerManagementTarget(r2Auth), physicalRelayIp: "192.0.2.122", fixedInboundTag: "inbound-443",
        clients: legs.filter((l) => l.relayId === r2Id).map((l) => ({ inboundId: 1, clientUuid: l.clientUuid, clientEmail: l.clientEmail, subId: "sub-demo", flow: "" })),
      },
    ],
    peers,
    deferredDevicePeers: true,
    fixedGroupId: `grp-six-${suffix}`,
    managedMeter: true,
  };

  const generation = Number(
    db.prepare(
      `INSERT INTO router_slot_leases (
        request_id, request_digest, account_id, state, binding_plan_json, created_at, updated_at
      ) VALUES (?, ?, ?, 'ready', ?, ?, ?)`,
    ).run(randomUUID(), sha256(`req-${suffix}`), accountId, JSON.stringify(planJson), nowIso, nowIso).lastInsertRowid,
  );

  const activationPlan = createRouterActivationPlan(
    db, accountId,
    legs.map(({ purpose, path, relayId, exitId, bindingId }) => ({ purpose, path, relayId, exitId, bindingId })),
    nowIso, true,
  );
  db.prepare(
    `INSERT INTO traffic_control_events (
      account_id, event_type, actor_admin_id, summary, details_json, created_at
    ) VALUES (?, 'router_plan_ready', ?, ?, ?, ?)`,
  ).run(accountId, adminId, activationPlan.deliveryId, JSON.stringify({ generation, routerActivation: activationPlan }), nowIso);
  appendRouterDelivery(db, {
    accountId, generation, deliveryId: activationPlan.deliveryId,
    configurationVersion: activationPlan.configurationVersion, phase: "staged",
  }, nowIso, adminId);

  return { accountId, generation, deliveryId: activationPlan.deliveryId, configurationVersion: activationPlan.configurationVersion, legs };
}

test("Staged six-lane independent oracle: real Auth + real createConfiguredIndependentTrialReader + spawned consumer process enforces 6/6, rejects missing/stale/wrong-target/no-receiver, and NEVER activates or bills", async () => {
  await withAuthenticationDatabase(async (database) => {
    let clockNow = new Date("2026-12-15T16:00:00.000Z");
    const adminId = insertAuthenticationUser(database, {
      email: "admin-six-oracle@demo.invalid",
      passwordHash: "synthetic-test-only",
      role: "admin",
      status: "active",
    });
    const seeded = seedSixLaneOrder(database, "oracle", clockNow, adminId);

    const session = generateSessionToken(TOKEN_KEYRING);
    const famId = `fam-${randomUUID()}`;
    database.prepare("INSERT INTO session_families (id, user_id, created_at) VALUES (?, ?, ?)").run(famId, adminId, clockNow.toISOString());
    database.prepare(
      `INSERT INTO sessions (token_hash, hmac_key_version, user_id, session_family_id, audience, created_at, expires_at, last_seen_at, revoked_at)
       VALUES (?, ?, ?, ?, 'web', ?, ?, ?, NULL)`,
    ).run(
      session.tokenHash, session.hmacKeyVersion, adminId, famId, clockNow.toISOString(),
      new Date(clockNow.getTime() + 3600_000).toISOString(), clockNow.toISOString(),
    );
    const csrfToken = issueCsrfToken(CSRF_KEY, computeSessionTokenHash(session.rawToken, TOKEN_KEYRING).tokenHash);
    const adminHeaders = { cookie: `__Host-web_session=${session.rawToken}`, "x-csrf-token": csrfToken };

    const credDir = realpathSync(mkdtempSync(join(tmpdir(), "nsp-six-cred-")));
    const stageRoot = realpathSync(mkdtempSync(join(tmpdir(), "nsp-six-stage-")));
    const deviceTargetRoot = realpathSync(mkdtempSync(join(tmpdir(), "nsp-six-target-")));
    const tokenDir = realpathSync(mkdtempSync(join(tmpdir(), "nsp-six-tok-")));
    for (const d of [credDir, stageRoot, deviceTargetRoot, tokenDir]) chmodSync(d, 0o700);

    // Local independent receiver HTTP server speaking the exact real /api/v1/trial-witnesses/query contract!
    const receiverToken = "tok-indep-six-receiver-01";
    let receiverHealthy = true;
    let receiverChecks: Record<string, unknown>[] = [];
    const receiverSrv = createServer((req: IncomingMessage, res: ServerResponse) => {
      if (req.headers.authorization !== `Bearer ${receiverToken}`) {
        res.writeHead(403).end();
        return;
      }
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        const q = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}") as Record<string, unknown>;
        const payload = JSON.stringify({
          success: true,
          obj: {
            queryNonce: q.queryNonce,
            witnessSource: "independent_receiver",
            receiverHealth: { healthy: receiverHealthy, checkedAt: clockNow.toISOString() },
            generation: q.generation,
            deliveryId: q.deliveryId,
            configurationVersion: q.configurationVersion,
            deviceId: q.deviceId,
            bundleSha256: q.bundleSha256,
            challengeSha256: q.challengeSha256,
            checks: receiverChecks,
          },
        });
        res.writeHead(200, { "Content-Type": "application/json" }).end(payload);
      });
    });
    await new Promise<void>((res) => receiverSrv.listen(0, "127.0.0.1", () => res()));
    const receiverPort = (receiverSrv.address() as AddressInfo).port;

    try {
      const manifestPath = join(credDir, "reviewed-manifest.json");
      const manifestText = JSON.stringify(makeSyntheticOpkgManifest(), null, 2) + "\n";
      writeFileSync(manifestPath, manifestText, { mode: 0o600 });
      chmodSync(manifestPath, 0o600);

      const combo = {
        board: "cmcc,xr30-emmc" as const,
        r1Relay: { host: "192.0.2.121", port: 443, serverName: "r1.demo.invalid", realityPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", shortId: "0123456789abcdef" },
        r2Relay: { host: "192.0.2.122", port: 443, serverName: "r2.demo.invalid", realityPublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", shortId: "fedcba9876543210" },
        e1Carrier: { host: "198.51.100.11", port: 51820, serverPublicKey: generateWireGuardKeyPair().publicKey },
        e2Carrier: { host: "203.0.113.22", port: 51820, serverPublicKey: generateWireGuardKeyPair().publicKey },
        wanInterface: "eth1",
        liveClientCidr: "192.168.50.0/24",
      };
      writeFileSync(
        join(credDir, "router_xr30_runtime_master"),
        JSON.stringify({ manifestPath, manifestSha256: sha256(manifestText), stagingRoot: stageRoot, boundCombinations: [combo] }),
        { mode: 0o600 },
      );
      chmodSync(join(credDir, "router_xr30_runtime_master"), 0o600);
      const provider = loadTrustedXr30RuntimeMasterProvider(credDir);

      const receiverCfg = validateTrustedIndependentReceiverConfig({
        receiverBaseUrl: `http://127.0.0.1:${receiverPort}`,
        apiToken: receiverToken,
        allowLocalLoopback: true,
      });
      const independentReader = createConfiguredIndependentTrialReader(receiverCfg, database, { now: () => clockNow });

      // Pair device + real claim + 3-WG X25519 PoP (default preflight stays executionAllowed:false!).
      const rawToken = randomBytes(32).toString("hex");
      const tokenFile = join(tokenDir, "device-token");
      writeFileSync(tokenFile, rawToken, { mode: 0o600 });
      chmodSync(tokenFile, 0o600);

      assignRouterDevice(database, seeded.accountId, sha256(rawToken), clockNow, adminId);
      const claimed = await claimRouterDevice(
        database, prepareRouterDevicePreflightBundle, seeded.deliveryId, rawToken, () => clockNow, { requireDeviceKeyPairing: true },
      );
      assert.equal(JSON.parse(claimed.content).executionAllowed, false);
      const wgPairs = {
        e1_business: generateWireGuardKeyPair(),
        e1_probe: generateWireGuardKeyPair(),
        e2_business: generateWireGuardKeyPair(),
      };
      const proof = createWireGuardKeyPossessionProof({
        scope: {
          deviceId: claimed.deviceId, deliveryId: claimed.deliveryId, generation: claimed.generation,
          configurationVersion: claimed.configurationVersion, bundleSha256: claimed.sha256, challenge: claimed.challenge,
        },
        serverPublicKey: claimed.keyPairingChallenge!.serverPublicKey,
        keyPairs: wgPairs,
      });
      reportRouterDevice(database, seeded.deliveryId, rawToken, {
        challenge: claimed.challenge, deviceId: claimed.deviceId, generation: claimed.generation,
        configurationVersion: claimed.configurationVersion, kind: "preflight", bundleSha256: claimed.sha256,
        wgKeyPairing: proof, legs: [],
      }, clockNow);

      // App WITHOUT independent receiver -> bounded fail-closed 409 router_independent_receiver_unavailable!
      const noReceiverApp = buildApp({
        trafficAdmin: {
          database, tokenHmacKeyring: TOKEN_KEYRING, encKeyring: TOKEN_KEYRING,
          deliveryEncKeyring: DELIVERY_KEYRING, csrfSigningKey: CSRF_KEY,
          allowLocalLoopback: true, noRemoteWrites: true, now: () => clockNow,
          routerOnboarding: {
            prepareDeviceBundle: prepareRouterDevicePreflightBundle,
            deviceKeyPairingEnabled: true,
            xr30RuntimeMasterProvider: provider,
            authorizeDeviceTransport: () => true,
          },
        },
      });

      const app = buildApp({
        trafficAdmin: {
          database, tokenHmacKeyring: TOKEN_KEYRING, encKeyring: TOKEN_KEYRING,
          deliveryEncKeyring: DELIVERY_KEYRING, csrfSigningKey: CSRF_KEY,
          allowLocalLoopback: true, noRemoteWrites: true, now: () => clockNow,
          routerOnboarding: {
            prepareDeviceBundle: prepareRouterDevicePreflightBundle,
            deviceKeyPairingEnabled: true,
            xr30RuntimeMasterProvider: provider,
            readLocalIndependentTrialChecks: independentReader,
            authorizeDeviceTransport: () => true,
          },
        },
      });
      await app.listen({ host: "127.0.0.1", port: 0 });
      const authUrl = `http://127.0.0.1:${(app.server.address() as AddressInfo).port}`;

      try {
        // 1. Admin one-click stages 7 files & queues delivery; spawned fixed consumer pulls, applies, and acks.
        const stageRes = await app.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${seeded.accountId}/router-delivery/stage_master_config`,
          headers: adminHeaders,
          payload: { configurationVersion: seeded.configurationVersion },
        });
        assert.equal(stageRes.statusCode, 200, stageRes.body);
        const stageBundleSha = stageRes.json().stagedConfig.stageBundleSha256 as string;

        const consumerResult = await new Promise<{ exitCode: number | null; json: Record<string, unknown> }>((resolveProc, rejectProc) => {
          execFile(
            process.execPath,
            [
              consumerCliPath,
              "--auth-url", authUrl,
              "--delivery-id", seeded.deliveryId,
              "--device-id", claimed.deviceId,
              "--generation", String(seeded.generation),
              "--config-version", seeded.configurationVersion,
              "--token-file", tokenFile,
              "--target-root", deviceTargetRoot,
            ],
            { encoding: "utf8", timeout: 15_000 },
            (err, stdout, stderr) => {
              if (err && "killed" in err && err.killed === true) {
                rejectProc(new Error(`consumer timed out: ${stderr}`));
                return;
              }
              const exitCode = err ? (typeof (err as { code?: unknown }).code === "number" ? (err as { code: number }).code : 1) : 0;
              resolveProc({ exitCode, json: JSON.parse(stdout.trim() || "{}") as Record<string, unknown> });
            },
          );
        });
        assert.equal(consumerResult.exitCode, 0);
        assert.equal(consumerResult.json.status, "applied_local_verified");

        const reqId = randomUUID();

        // 2. No independent receiver configured -> fails closed 409 router_independent_receiver_unavailable.
        const noRecvRes = await noReceiverApp.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${seeded.accountId}/router-delivery/verify_staged_six_lanes`,
          headers: adminHeaders,
          payload: { configurationVersion: seeded.configurationVersion, requestId: reqId },
        });
        assert.equal(noRecvRes.statusCode, 409);
        assert.equal(noRecvRes.json().error.code, "router_independent_receiver_unavailable");

        // Advance clock by 2s after consumer fetched/applied.
        clockNow = new Date(clockNow.getTime() + 2_000);
        const nonceShaByBinding = new Map(claimed.laneChallenges.map((c) => [c.bindingId, sha256(c.nonce)]));
        const makeCheck = (
          leg: (typeof seeded.legs)[number],
          overrides: Partial<Record<string, unknown>> = {},
        ) => ({
          kind: "received",
          bindingId: leg.bindingId,
          clientUuid: leg.clientUuid,
          relayId: leg.relayId,
          exitId: leg.exitId,
          purpose: leg.purpose,
          path: leg.path,
          nonceSha256: nonceShaByBinding.get(leg.bindingId)!,
          requestId: reqId,
          coreInstance: CORE_INSTANCE_HEX,
          attemptedAt: new Date(clockNow.getTime() - 1_000).toISOString(),
          observedAt: new Date(clockNow.getTime() - 500).toISOString(),
          observedEgressIp: leg.egressIp,
          receiverHealthy: true,
          witnessSource: "independent_receiver",
          ...overrides,
        });

        // 3. Negative: missing 1 lane (5/6) MUST fail closed with exact missingPaths!
        receiverChecks = seeded.legs.filter((l) => !(l.purpose === "daily" && l.path === "R2E1")).map((l) => makeCheck(l));
        const missingLaneRes = await app.inject({
          method: "POST",
          url: `/api/router-deliveries/${seeded.deliveryId}/staged-six-verify`,
          headers: { authorization: `Bearer ${rawToken}` },
          payload: {
            deviceId: claimed.deviceId, generation: seeded.generation,
            configurationVersion: seeded.configurationVersion, stageBundleSha256: stageBundleSha, requestId: reqId,
          },
        });
        assert.equal(missingLaneRes.statusCode, 409);
        assert.equal(missingLaneRes.json().error.code, "router_staged_six_lane_incomplete");
        const ovMissing = await app.inject({ method: "GET", url: "/api/admin/traffic/overview", headers: adminHeaders });
        const accMissing = ovMissing.json().accounts.find((a: { id: number }) => a.id === seeded.accountId);
        assert.equal(accMissing.routerDelivery.cloneInstall.stagedDelivery.sixLaneReadback.status, "incomplete");
        assert.equal(accMissing.routerDelivery.cloneInstall.stagedDelivery.sixLaneReadback.verifiedCount, 5);
        assert.deepEqual(accMissing.routerDelivery.cloneInstall.stagedDelivery.sixLaneReadback.missingPaths, ["daily:R2E1"]);

        // 4. Negative: foreign target/egress IP on one lane MUST fail closed!
        receiverChecks = seeded.legs.map((l, idx) =>
          makeCheck(l, idx === 0 ? { observedEgressIp: "198.51.100.250" } : {}),
        );
        const wrongTargetRes = await app.inject({
          method: "POST",
          url: `/api/router-deliveries/${seeded.deliveryId}/staged-six-verify`,
          headers: { authorization: `Bearer ${rawToken}` },
          payload: {
            deviceId: claimed.deviceId, generation: seeded.generation,
            configurationVersion: seeded.configurationVersion, stageBundleSha256: stageBundleSha, requestId: reqId,
          },
        });
        assert.equal(wrongTargetRes.statusCode, 409);
        assert.equal(wrongTargetRes.json().error.code, "router_staged_six_lane_unproven");

        // 5. Negative: stale receipt predating staged fetch MUST fail closed!
        receiverChecks = seeded.legs.map((l) =>
          makeCheck(l, { attemptedAt: "2026-12-15T15:50:00.000Z", observedAt: "2026-12-15T15:50:01.000Z" }),
        );
        const staleRes = await app.inject({
          method: "POST",
          url: `/api/router-deliveries/${seeded.deliveryId}/staged-six-verify`,
          headers: { authorization: `Bearer ${rawToken}` },
          payload: {
            deviceId: claimed.deviceId, generation: seeded.generation,
            configurationVersion: seeded.configurationVersion, stageBundleSha256: stageBundleSha, requestId: reqId,
          },
        });
        assert.equal(staleRes.statusCode, 409);
        assert.equal(staleRes.json().error.code, "router_staged_six_lane_incomplete");

        // 6. Negative: unhealthy receiver MUST fail closed!
        receiverHealthy = false;
        receiverChecks = seeded.legs.map((l) => makeCheck(l));
        const unhealthyRes = await app.inject({
          method: "POST",
          url: `/api/router-deliveries/${seeded.deliveryId}/staged-six-verify`,
          headers: { authorization: `Bearer ${rawToken}` },
          payload: {
            deviceId: claimed.deviceId, generation: seeded.generation,
            configurationVersion: seeded.configurationVersion, stageBundleSha256: stageBundleSha, requestId: reqId,
          },
        });
        assert.equal(unhealthyRes.statusCode, 409);
        receiverHealthy = true;

        // 7. Positive: all 6 current independent endpoint receipts pass -> verified_6_of_6,
        //    AND phase stays "claimed", activatedAt === null, cycle_used_2x_bytes === 0 (NEVER activates/bills)!
        const okRes = await app.inject({
          method: "POST",
          url: `/api/router-deliveries/${seeded.deliveryId}/staged-six-verify`,
          headers: { authorization: `Bearer ${rawToken}` },
          payload: {
            deviceId: claimed.deviceId, generation: seeded.generation,
            configurationVersion: seeded.configurationVersion, stageBundleSha256: stageBundleSha, requestId: reqId,
          },
        });
        assert.equal(okRes.statusCode, 200, okRes.body);
        const okDelivery = okRes.json().delivery;
        assert.equal(okDelivery.phase, "claimed");
        assert.equal(okDelivery.activatedAt, null);
        assert.equal(okDelivery.cloneInstall.stagedDelivery.sixLaneReadback.status, "verified_6_of_6");
        assert.equal(okDelivery.cloneInstall.stagedDelivery.sixLaneReadback.verifiedCount, 6);
        assert.deepEqual(okDelivery.cloneInstall.stagedDelivery.sixLaneReadback.missingPaths, []);

        // Same-request repeat is safely idempotent; overview matches; zero 2X billed!
        const repeatRes = await app.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${seeded.accountId}/router-delivery/verify_staged_six_lanes`,
          headers: adminHeaders,
          payload: { configurationVersion: seeded.configurationVersion, requestId: reqId, stageBundleSha256: stageBundleSha },
        });
        assert.equal(repeatRes.statusCode, 200);
        assert.equal(repeatRes.json().delivery.cloneInstall.stagedDelivery.sixLaneReadback.status, "verified_6_of_6");

        const accRow = database
          .prepare("SELECT cycle_used_2x_bytes FROM traffic_accounts WHERE id = ?")
          .all(seeded.accountId)[0] as { readonly cycle_used_2x_bytes: number };
        assert.equal(accRow.cycle_used_2x_bytes, 0);
      } finally {
        await noReceiverApp.close();
        await app.close();
      }
    } finally {
      await new Promise<void>((res) => receiverSrv.close(() => res()));
      for (const d of [credDir, stageRoot, deviceTargetRoot, tokenDir]) {
        rmSync(d, { recursive: true, force: true });
      }
    }
  });
});
