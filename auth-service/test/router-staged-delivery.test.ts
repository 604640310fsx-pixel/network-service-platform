import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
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

function seedOrder(db: DatabaseConnection, suffix: string, now: Date, adminId: number) {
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
  const r1Auth: XuiNodeAuth = { baseUrl: "http://127.0.0.1:24201", apiToken: `tok-r1-${suffix}` };
  const r2Auth: XuiNodeAuth = { baseUrl: "http://127.0.0.1:24202", apiToken: `tok-r2-${suffix}` };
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
  const e1Carrier = insertExit(`e1-wg-${suffix}`, h1Id, "wg_carrier", "freedom_redirect", "198.51.100.11", 51820);
  const e2Carrier = insertExit(`e2-wg-${suffix}`, h2Id, "wg_carrier", "freedom_redirect", "203.0.113.22", 51820);

  const accountId = Number(
    db.prepare(
      `INSERT INTO traffic_accounts (
        account_key, display_name, monthly_quota_bytes, extra_quota_bytes, cycle_used_2x_bytes,
        cycle_days, cycle_started_at, status, created_at, updated_at
      ) VALUES (?, ?, 0, 0, 0, 30, ?, 'active', ?, ?)`,
    ).run(`xr30-deliv-${suffix}`, `XR30 定向投递演示 ${suffix}`, nowIso, nowIso, nowIso).lastInsertRowid,
  );

  const specs = [
    { purpose: "live" as const, path: "R1E1" as const, relayId: r1Id, exitId: e1Carrier, role: "live" as const, email: `r1e1-${suffix}`, uuid: randomUUID() },
    { purpose: "live" as const, path: "R1E2" as const, relayId: r1Id, exitId: e2Carrier, role: "backup" as const, email: `r1e2-${suffix}`, uuid: randomUUID() },
    { purpose: "live" as const, path: "R2E1" as const, relayId: r2Id, exitId: e1Carrier, role: "live" as const, email: `r2e1-${suffix}`, uuid: randomUUID() },
    { purpose: "live" as const, path: "R2E2" as const, relayId: r2Id, exitId: e2Carrier, role: "backup" as const, email: `r2e2-${suffix}`, uuid: randomUUID() },
    { purpose: "daily" as const, path: "R1E1" as const, relayId: r1Id, exitId: e1Proxy, role: "app" as const, email: `r1d1-${suffix}`, uuid: randomUUID() },
    { purpose: "daily" as const, path: "R2E1" as const, relayId: r2Id, exitId: e1Proxy, role: "app" as const, email: `r2d1-${suffix}`, uuid: randomUUID() },
  ];

  const legs: (RouterLeg & { readonly clientUuid: string; readonly clientEmail: string })[] = [];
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
    legs.push({ purpose: s.purpose, path: s.path, relayId: s.relayId, exitId: s.exitId, bindingId, clientUuid: s.uuid, clientEmail: s.email });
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
    fixedGroupId: `grp-deliv-${suffix}`,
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

  return { accountId, generation, deliveryId: activationPlan.deliveryId, configurationVersion: activationPlan.configurationVersion };
}

test("Real Auth device route + real spawned fixed consumer process: fetch, apply, readback ack, idempotence, wrong identity/replay rejection, failure rollback, and zero fake activation", async () => {
  await withAuthenticationDatabase(async (database) => {
    const now = new Date("2026-12-15T15:00:00.000Z");
    const adminId = insertAuthenticationUser(database, {
      email: "admin-deliv@demo.invalid",
      passwordHash: "synthetic-test-only",
      role: "admin",
      status: "active",
    });
    const seeded = seedOrder(database, "e2e", now, adminId);

    const session = generateSessionToken(TOKEN_KEYRING);
    const famId = `fam-${randomUUID()}`;
    database.prepare("INSERT INTO session_families (id, user_id, created_at) VALUES (?, ?, ?)").run(famId, adminId, now.toISOString());
    database.prepare(
      `INSERT INTO sessions (token_hash, hmac_key_version, user_id, session_family_id, audience, created_at, expires_at, last_seen_at, revoked_at)
       VALUES (?, ?, ?, ?, 'web', ?, ?, ?, NULL)`,
    ).run(
      session.tokenHash, session.hmacKeyVersion, adminId, famId, now.toISOString(),
      new Date(now.getTime() + 3600_000).toISOString(), now.toISOString(),
    );
    const csrfToken = issueCsrfToken(CSRF_KEY, computeSessionTokenHash(session.rawToken, TOKEN_KEYRING).tokenHash);
    const adminHeaders = { cookie: `__Host-web_session=${session.rawToken}`, "x-csrf-token": csrfToken };

    const credDir = realpathSync(mkdtempSync(join(tmpdir(), "nsp-deliv-cred-")));
    const stageRoot = realpathSync(mkdtempSync(join(tmpdir(), "nsp-deliv-stage-")));
    const deviceTargetRoot = realpathSync(mkdtempSync(join(tmpdir(), "nsp-deliv-target-")));
    const tokenDir = realpathSync(mkdtempSync(join(tmpdir(), "nsp-deliv-tok-")));
    for (const d of [credDir, stageRoot, deviceTargetRoot, tokenDir]) chmodSync(d, 0o700);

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

      // Pair device + real claim + 3-WG X25519 PoP (preflight executionAllowed:false preserved!).
      const rawToken = randomBytes(32).toString("hex");
      const tokenFile = join(tokenDir, "device-token");
      writeFileSync(tokenFile, rawToken, { mode: 0o600 });
      chmodSync(tokenFile, 0o600);

      assignRouterDevice(database, seeded.accountId, sha256(rawToken), now, adminId);
      const claimed = await claimRouterDevice(
        database, prepareRouterDevicePreflightBundle, seeded.deliveryId, rawToken, () => now, { requireDeviceKeyPairing: true },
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
      }, now);

      // Listen on real local loopback socket so the REAL fixed consumer process talks over HTTP!
      const app = buildApp({
        trafficAdmin: {
          database,
          tokenHmacKeyring: TOKEN_KEYRING,
          encKeyring: TOKEN_KEYRING,
          deliveryEncKeyring: DELIVERY_KEYRING,
          csrfSigningKey: CSRF_KEY,
          allowLocalLoopback: true,
          noRemoteWrites: true,
          now: () => now,
          routerOnboarding: {
            prepareDeviceBundle: prepareRouterDevicePreflightBundle,
            deviceKeyPairingEnabled: true,
            xr30RuntimeMasterProvider: provider,
            authorizeDeviceTransport: () => true,
          },
        },
      });
      await app.listen({ host: "127.0.0.1", port: 0 });
      const addr = app.server.address() as AddressInfo;
      const authUrl = `http://127.0.0.1:${addr.port}`;

      try {
        // 1. Before admin stages, paired device fetch MUST fail closed (409 router_staged_delivery_not_queued).
        const preFetch = await app.inject({
          method: "POST",
          url: `/api/router-deliveries/${seeded.deliveryId}/staged-bundle`,
          headers: { authorization: `Bearer ${rawToken}` },
          payload: {},
        });
        assert.equal(preFetch.statusCode, 409);
        assert.equal(preFetch.json().error.code, "router_staged_delivery_not_queued");

        // 2. Admin one-click stage_master_config stages 7 files AND queues targeted delivery!
        const stageRes = await app.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${seeded.accountId}/router-delivery/stage_master_config`,
          headers: adminHeaders,
          payload: { configurationVersion: seeded.configurationVersion },
        });
        assert.equal(stageRes.statusCode, 200, stageRes.body);
        assert.equal(stageRes.json().delivery.cloneInstall.stagedDelivery.status, "queued");
        assert.equal(stageRes.json().delivery.phase, "claimed");
        assert.equal(stageRes.json().delivery.activatedAt, null);

        // 3. Wrong device token or wrong deliveryId MUST fail closed (403)!
        const wrongTokRes = await app.inject({
          method: "POST",
          url: `/api/router-deliveries/${seeded.deliveryId}/staged-bundle`,
          headers: { authorization: `Bearer ${"a".repeat(64)}` },
          payload: {},
        });
        assert.equal(wrongTokRes.statusCode, 403);

        const wrongDelivRes = await app.inject({
          method: "POST",
          url: `/api/router-deliveries/${randomUUID()}/staged-bundle`,
          headers: { authorization: `Bearer ${rawToken}` },
          payload: {},
        });
        assert.equal(wrongDelivRes.statusCode, 403);

        const runConsumerProcess = (extraArgs: readonly string[] = []) =>
          new Promise<{ readonly exitCode: number | null; readonly json: Record<string, unknown>; readonly stderr: string }>(
            (resolveProc, rejectProc) => {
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
                  ...extraArgs,
                ],
                { encoding: "utf8", timeout: 15_000 },
                (err, stdout, stderr) => {
                  if (err && "killed" in err && err.killed === true) {
                    rejectProc(new Error(`consumer process timed out: ${stderr}`));
                    return;
                  }
                  const exitCode = err ? (typeof (err as { code?: unknown }).code === "number" ? (err as { code: number }).code : 1) : 0;
                  let parsed: Record<string, unknown> = {};
                  try {
                    parsed = JSON.parse(stdout.trim() || "{}") as Record<string, unknown>;
                  } catch {
                    parsed = {};
                  }
                  resolveProc({ exitCode, json: parsed, stderr });
                },
              );
            },
          );

        // 4. Spawn REAL fixed consumer process asynchronously (no parent event-loop deadlock!):
        //    fetches, verifies 7 files, applies, reads back, acks Auth!
        const firstRun = await runConsumerProcess();
        assert.equal(firstRun.exitCode, 0, firstRun.stderr);
        assert.equal(firstRun.json.status, "applied_local_verified");
        assert.equal(firstRun.json.applied, true);
        assert.equal(firstRun.json.ackSent, true);
        assert.equal(firstRun.json.ackStatus, 200);
        assert.equal(existsSync(join(deviceTargetRoot, "xray-live/live-tunnel.json")), true);
        assert.equal(existsSync(join(deviceTargetRoot, "init.d/sing-box-live")), true);
        assert.equal(existsSync(join(deviceTargetRoot, "wireguard/peers-public.json")), true);

        // Overview reflects applied_local_verified WITHOUT falsely promoting phase or activatedAt!
        const ovAfterApply = await app.inject({ method: "GET", url: "/api/admin/traffic/overview", headers: adminHeaders });
        const accAfterApply = ovAfterApply.json().accounts.find((a: { id: number }) => a.id === seeded.accountId);
        assert.equal(accAfterApply.routerDelivery.phase, "claimed");
        assert.equal(accAfterApply.routerDelivery.activatedAt, null);
        assert.equal(accAfterApply.routerDelivery.reportedLegs, 0);
        assert.equal(accAfterApply.routerDelivery.cloneInstall.stagedDelivery.status, "applied_local_verified");
        assert.equal(accAfterApply.routerDelivery.cloneInstall.stagedDelivery.appliedFileCount, 7);

        // 5. Same-scope repeat retry is strictly idempotent_verified!
        const secondRun = await runConsumerProcess();
        assert.equal(secondRun.exitCode, 0, secondRun.stderr);
        assert.equal(secondRun.json.status, "idempotent_verified");
        assert.equal(secondRun.json.idempotent, true);
        assert.equal(secondRun.json.applied, false);

        // 6. Replay of an old/consumed deliveryNonce or wrong version in staged-ack MUST fail closed!
        const fetchForReplay = await app.inject({
          method: "POST",
          url: `/api/router-deliveries/${seeded.deliveryId}/staged-bundle`,
          headers: { authorization: `Bearer ${rawToken}` },
          payload: {},
        });
        assert.equal(fetchForReplay.statusCode, 200);
        const fetchedBundle = fetchForReplay.json();
        const validDigests: Record<string, string> = {};
        for (const f of fetchedBundle.files) validDigests[f.relativePath] = f.sha256;

        // Wrong configurationVersion rejected 409 router_device_report_unbound.
        const badVerAck = await app.inject({
          method: "POST",
          url: `/api/router-deliveries/${seeded.deliveryId}/staged-ack`,
          headers: { authorization: `Bearer ${rawToken}` },
          payload: {
            deviceId: claimed.deviceId, generation: seeded.generation, configurationVersion: "0".repeat(64),
            stageBundleSha256: fetchedBundle.stageBundleSha256, deliveryNonce: fetchedBundle.deliveryNonce,
            outcome: "applied_local_verified", fileDigests: validDigests, systemUntouched: true,
            rolledBack: false, evidenceOrigin: "local_isolated_consumer",
          },
        });
        assert.equal(badVerAck.statusCode, 409);
        assert.equal(badVerAck.json().error.code, "router_device_report_unbound");

        // Tampered file digest rejected 409 router_staged_ack_digest_mismatch.
        const badDigestAck = await app.inject({
          method: "POST",
          url: `/api/router-deliveries/${seeded.deliveryId}/staged-ack`,
          headers: { authorization: `Bearer ${rawToken}` },
          payload: {
            deviceId: claimed.deviceId, generation: seeded.generation, configurationVersion: seeded.configurationVersion,
            stageBundleSha256: fetchedBundle.stageBundleSha256, deliveryNonce: fetchedBundle.deliveryNonce,
            outcome: "applied_local_verified", fileDigests: { ...validDigests, "init.d/wg-roam": "f".repeat(64) },
            systemUntouched: true, rolledBack: false, evidenceOrigin: "local_isolated_consumer",
          },
        });
        assert.equal(badDigestAck.statusCode, 409);
        assert.equal(badDigestAck.json().error.code, "router_staged_ack_digest_mismatch");

        // Valid ack consumes deliveryNonce; immediate replay of SAME nonce MUST fail 409 router_staged_ack_replay!
        const goodAck = await app.inject({
          method: "POST",
          url: `/api/router-deliveries/${seeded.deliveryId}/staged-ack`,
          headers: { authorization: `Bearer ${rawToken}` },
          payload: {
            deviceId: claimed.deviceId, generation: seeded.generation, configurationVersion: seeded.configurationVersion,
            stageBundleSha256: fetchedBundle.stageBundleSha256, deliveryNonce: fetchedBundle.deliveryNonce,
            outcome: "applied_local_verified", fileDigests: validDigests, systemUntouched: true,
            rolledBack: false, evidenceOrigin: "local_isolated_consumer",
          },
        });
        assert.equal(goodAck.statusCode, 200);
        const replayAck = await app.inject({
          method: "POST",
          url: `/api/router-deliveries/${seeded.deliveryId}/staged-ack`,
          headers: { authorization: `Bearer ${rawToken}` },
          payload: {
            deviceId: claimed.deviceId, generation: seeded.generation, configurationVersion: seeded.configurationVersion,
            stageBundleSha256: fetchedBundle.stageBundleSha256, deliveryNonce: fetchedBundle.deliveryNonce,
            outcome: "applied_local_verified", fileDigests: validDigests, systemUntouched: true,
            rolledBack: false, evidenceOrigin: "local_isolated_consumer",
          },
        });
        assert.equal(replayAck.statusCode, 409);
        assert.equal(replayAck.json().error.code, "router_staged_ack_replay");

        // 7. Controlled apply failure -> automatic previous-generation restore + failed_reverted ack!
        // Perturb active manifest hash so consumer performs a real apply transaction rather than idempotent no-op,
        // while keeping valid prior active files on disk as previous generation.
        const savedLiveBytes = readFileSync(join(deviceTargetRoot, "xray-live/live-tunnel.json"));
        const activeManifestPath = join(deviceTargetRoot, ".active-manifest.json");
        const prevMan = JSON.parse(readFileSync(activeManifestPath, "utf8")) as Record<string, unknown>;
        writeFileSync(activeManifestPath, JSON.stringify({ ...prevMan, stageBundleSha256: "1".repeat(64) }, null, 2) + "\n", { mode: 0o600 });

        const failRun = await runConsumerProcess(["--inject-fault", "after_publish"]);
        assert.equal(failRun.exitCode, 2);
        assert.equal(failRun.json.status, "failed_reverted");
        assert.equal(failRun.json.rolledBack, true);
        assert.equal(failRun.json.rollbackVerified, true);
        assert.equal(failRun.json.ackSent, true);
        assert.equal(failRun.json.ackStatus, 200);
        assert.deepEqual(readFileSync(join(deviceTargetRoot, "xray-live/live-tunnel.json")), savedLiveBytes);

        const ovAfterFail = await app.inject({ method: "GET", url: "/api/admin/traffic/overview", headers: adminHeaders });
        const accAfterFail = ovAfterFail.json().accounts.find((a: { id: number }) => a.id === seeded.accountId);
        assert.equal(accAfterFail.routerDelivery.cloneInstall.stagedDelivery.status, "failed_reverted");
        assert.equal(accAfterFail.routerDelivery.cloneInstall.stagedDelivery.rolledBack, true);
        assert.equal(accAfterFail.routerDelivery.phase, "claimed");

        // 8. No-receipt failure path: --inject-fault after_stage --skip-ack-on-failure leaves backend in "fetched" (never fake green!).
        const noAckFail = await runConsumerProcess(["--inject-fault", "after_stage", "--skip-ack-on-failure"]);
        assert.equal(noAckFail.exitCode, 2);
        assert.equal(noAckFail.json.rolledBack, true);
        assert.equal(noAckFail.json.ackSent, false);
        const ovNoAck = await app.inject({ method: "GET", url: "/api/admin/traffic/overview", headers: adminHeaders });
        const accNoAck = ovNoAck.json().accounts.find((a: { id: number }) => a.id === seeded.accountId);
        assert.equal(accNoAck.routerDelivery.cloneInstall.stagedDelivery.status, "fetched");

        // 9. Crash recovery: orphaned .txn-journal.json + .txn-staging/ cleaned & restored cleanly on next run!
        mkdirSync(join(deviceTargetRoot, ".txn-staging"), { mode: 0o700 });
        writeFileSync(join(deviceTargetRoot, ".txn-journal.json"), JSON.stringify({ state: "applying" }), { mode: 0o600 });
        const recoveredRun = await runConsumerProcess();
        assert.equal(recoveredRun.exitCode, 0, recoveredRun.stderr);
        assert.equal(recoveredRun.json.status, "applied_local_verified");
        assert.equal(existsSync(join(deviceTargetRoot, ".txn-journal.json")), false);
        assert.equal(existsSync(join(deviceTargetRoot, ".txn-staging")), false);

        // 10. Distinct xrayRuntimeProof contract: rejects forged linux /proc claim on non-Linux origin,
        //     mismatched binary/config hash, or non-loopback listener; accepts valid local config test proof
        //     WITHOUT advancing phase or activatedAt.
        const fetchForXray = await app.inject({
          method: "POST",
          url: `/api/router-deliveries/${seeded.deliveryId}/staged-bundle`,
          headers: { authorization: `Bearer ${rawToken}` },
          payload: {},
        });
        assert.equal(fetchForXray.statusCode, 200);
        const xb = fetchForXray.json();
        const xDigests: Record<string, string> = {};
        for (const f of xb.files) xDigests[f.relativePath] = f.sha256;
        const liveConfigSha = xDigests["xray-live/live-tunnel.json"]!;

        // Forged verified_linux_proc under local_isolated_consumer origin MUST fail 400!
        const forgedLinuxProof = await app.inject({
          method: "POST",
          url: `/api/router-deliveries/${seeded.deliveryId}/staged-ack`,
          headers: { authorization: `Bearer ${rawToken}` },
          payload: {
            deviceId: claimed.deviceId, generation: seeded.generation, configurationVersion: seeded.configurationVersion,
            stageBundleSha256: xb.stageBundleSha256, deliveryNonce: xb.deliveryNonce,
            outcome: "applied_local_verified", fileDigests: xDigests, systemUntouched: true,
            rolledBack: false, evidenceOrigin: "local_isolated_consumer",
            xrayRuntimeProof: {
              status: "verified_linux_proc", binaryPath: "/usr/bin/xray",
              binarySha256: sha256("synthetic-xray"), configSha256: liveConfigSha,
              verifiedUdpListeners: ["127.0.0.1:51821", "127.0.0.1:51822", "127.0.0.1:51831", "127.0.0.1:51832"],
              procInodesVerified: true, loopbackOnlyValidated: true, cleanedUp: true,
              observedAt: now.toISOString(),
            },
          },
        });
        assert.equal(forgedLinuxProof.statusCode, 400);
        assert.equal(forgedLinuxProof.json().error.code, "router_staged_xray_proof_invalid");

        // Omitted binarySha256 under verified_linux_proc MUST fail 400 router_staged_xray_proof_invalid!
        const missingBinShaProof = await app.inject({
          method: "POST",
          url: `/api/router-deliveries/${seeded.deliveryId}/staged-ack`,
          headers: { authorization: `Bearer ${rawToken}` },
          payload: {
            deviceId: claimed.deviceId, generation: seeded.generation, configurationVersion: seeded.configurationVersion,
            stageBundleSha256: xb.stageBundleSha256, deliveryNonce: xb.deliveryNonce,
            outcome: "applied_local_verified", fileDigests: xDigests, systemUntouched: true,
            rolledBack: false, evidenceOrigin: "openwrt_host",
            xrayRuntimeProof: {
              status: "verified_linux_proc", binaryPath: "/usr/bin/xray",
              configSha256: liveConfigSha,
              verifiedUdpListeners: ["127.0.0.1:51821", "127.0.0.1:51822", "127.0.0.1:51831", "127.0.0.1:51832"],
              procInodesVerified: true, loopbackOnlyValidated: true, cleanedUp: true,
              observedAt: now.toISOString(),
            },
          },
        });
        assert.equal(missingBinShaProof.statusCode, 400);
        assert.equal(missingBinShaProof.json().error.code, "router_staged_xray_proof_invalid");

        // Mismatched binarySha256 under openwrt_host MUST fail 409 router_staged_xray_binary_mismatch!
        const wrongBinProof = await app.inject({
          method: "POST",
          url: `/api/router-deliveries/${seeded.deliveryId}/staged-ack`,
          headers: { authorization: `Bearer ${rawToken}` },
          payload: {
            deviceId: claimed.deviceId, generation: seeded.generation, configurationVersion: seeded.configurationVersion,
            stageBundleSha256: xb.stageBundleSha256, deliveryNonce: xb.deliveryNonce,
            outcome: "applied_local_verified", fileDigests: xDigests, systemUntouched: true,
            rolledBack: false, evidenceOrigin: "openwrt_host",
            xrayRuntimeProof: {
              status: "verified_linux_proc", binaryPath: "/usr/bin/xray",
              binarySha256: "f".repeat(64), configSha256: liveConfigSha,
              verifiedUdpListeners: ["127.0.0.1:51821", "127.0.0.1:51822", "127.0.0.1:51831", "127.0.0.1:51832"],
              procInodesVerified: true, loopbackOnlyValidated: true, cleanedUp: true,
              observedAt: now.toISOString(),
            },
          },
        });
        assert.equal(wrongBinProof.statusCode, 409);
        assert.equal(wrongBinProof.json().error.code, "router_staged_xray_binary_mismatch");

        // Valid controlled local_non_linux_config_test_only ack succeeds and leaves phase="claimed", activatedAt=null.
        const localXrayAck = await app.inject({
          method: "POST",
          url: `/api/router-deliveries/${seeded.deliveryId}/staged-ack`,
          headers: { authorization: `Bearer ${rawToken}` },
          payload: {
            deviceId: claimed.deviceId, generation: seeded.generation, configurationVersion: seeded.configurationVersion,
            stageBundleSha256: xb.stageBundleSha256, deliveryNonce: xb.deliveryNonce,
            outcome: "applied_local_verified", fileDigests: xDigests, systemUntouched: true,
            rolledBack: false, evidenceOrigin: "local_isolated_consumer",
            capabilityGap: "linux_proc_listener_proof_requires_xr30_device",
            xrayRuntimeProof: {
              status: "local_non_linux_config_test_only", binaryPath: "/usr/local/bin/xray",
              configSha256: liveConfigSha, verifiedUdpListeners: [],
              procInodesVerified: false, loopbackOnlyValidated: true, cleanedUp: true,
              observedAt: now.toISOString(),
            },
          },
        });
        assert.equal(localXrayAck.statusCode, 200, localXrayAck.body);
        assert.equal(localXrayAck.json().delivery.phase, "claimed");
        assert.equal(localXrayAck.json().delivery.activatedAt, null);
        assert.equal(localXrayAck.json().delivery.cloneInstall.stagedDelivery.xrayRuntimeProof.status, "local_non_linux_config_test_only");
        assert.equal(localXrayAck.json().delivery.cloneInstall.stagedDelivery.xrayRuntimeProof.configSha256, liveConfigSha);
      } finally {
        await app.close();
      }
    } finally {
      for (const d of [credDir, stageRoot, deviceTargetRoot, tokenDir]) {
        rmSync(d, { recursive: true, force: true });
      }
    }
  });
});
