import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readlinkSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import type { DatabaseConnection } from "../src/db.js";
import { buildApp } from "../src/app.js";
import { issueCsrfToken } from "../src/http/csrf.js";
import { computeSessionTokenHash, generateSessionToken } from "../src/session/session-token.js";
import { createRouterActivationPlan, readBoundRouterPlan, type RouterLeg } from "../src/traffic/router-device-activation.js";
import { ROUTER_BLUEPRINT_BODIES } from "../src/traffic/router-blueprint-bodies.js";
import { ROUTER_BLUEPRINT_REVISION } from "../src/traffic/router-topology.js";
import { appendRouterDelivery } from "../src/traffic/router-onboarding-state.js";
import {
  assignRouterDevice,
  claimRouterDevice,
  prepareRouterDevicePreflightBundle,
  reportRouterDevice,
} from "../src/traffic/router-onboarding.js";
import {
  loadTrustedXr30RuntimeMasterProvider,
  resolveOrderStageSubdirName,
  XR30_ALLOWED_STAGED_RELATIVE_PATHS,
  XR30_OPKG_MANIFEST_KIND,
  XR30_STANDARD_SAMPLE_WG_LAYOUT,
  type Xr30OpkgSoftwareBaseManifest,
} from "../src/traffic/router-runtime-master.js";
import { routerManagementTarget, type RouterBindingPlan, type RouterPeerLease } from "../src/traffic/router-slot-leases.js";
import {
  applyXr30StandardSampleToTargetRoot,
  assertNotProtectedXr30ManagementPath,
  rollbackXr30StandardSampleOnTargetRoot,
  simulateXr30BootRecoveryFromTargetRoot,
  XR30_PROTECTED_MANAGEMENT_AND_TAILSCALE_PATHS,
  type Xr30FixedLocalCommandCall,
  type Xr30StandardSupplementDeliveryBundle,
} from "../src/traffic/router-xr30-standard-sample.js";
import { encryptTrafficSecret } from "../src/traffic/traffic-crypto.js";
import { TrafficControlDomainError } from "../src/traffic/traffic-service.js";
import { createWireGuardKeyPossessionProof, generateWireGuardKeyPair } from "../src/traffic/router-wg-key-pairing.js";
import type { XuiNodeAuth } from "../src/traffic/xui-client.js";
import { insertAuthenticationUser, withAuthenticationDatabase } from "./auth/helpers.js";
import { CSRF_KEY, DELIVERY_KEYRING, TOKEN_KEYRING } from "./payment/helpers.js";

const sha256 = (value: string | Buffer) => createHash("sha256").update(value).digest("hex");

function makeSyntheticOpkgManifest(): Xr30OpkgSoftwareBaseManifest {
  return {
    kind: XR30_OPKG_MANIFEST_KIND,
    manifestId: "xr30-opkg-std-20261216",
    board: "cmcc,xr30-emmc",
    target: "mediatek/filogic",
    arch: "aarch64",
    kernelVersion: "6.12.108",
    distro: "Kwrt 09.23.2026",
    sourceHasPreconfiguredCustomerServices: false,
    provenance: {
      reviewedBy: "manager-synthetic-std",
      reviewRef: "opkg-review/xr30-std-20261216",
      reviewedAt: "2026-12-16T02:00:00.000Z",
      opkgOriginVerified: true,
      transportShaOnly: false,
    },
    artifacts: [
      { name: "xray", opkgPackage: "xray-core", installedPath: "/usr/bin/xray", sha256: sha256("syn-xray"), sizeBytes: 18_500_000 },
      { name: "wg", opkgPackage: "wireguard-tools", installedPath: "/usr/bin/wg", sha256: sha256("syn-wg"), sizeBytes: 120_000 },
      { name: "tc", opkgPackage: "tc-full", opkgVersion: "6.18.0-r2", installedPath: "/usr/libexec/tc-full", sha256: sha256("syn-tc"), sizeBytes: 420_000 },
      { name: "sch_cake.ko", opkgPackage: "kmod-sched-cake", installedPath: "/lib/modules/6.12.108/sch_cake.ko", sha256: sha256("syn-cake"), sizeBytes: 88_000 },
      { name: "wireguard.ko", opkgPackage: "kmod-wireguard", installedPath: "/lib/modules/6.12.108/wireguard.ko", sha256: sha256("syn-wg-ko"), sizeBytes: 240_000 },
    ],
    syntheticTestOnly: true,
  };
}

function seedNormalBoundOrder(db: DatabaseConnection, suffix: string, now: Date, adminId: number) {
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
  const r1Auth: XuiNodeAuth = { baseUrl: "http://127.0.0.1:24701", apiToken: `tok-r1-${suffix}` };
  const r2Auth: XuiNodeAuth = { baseUrl: "http://127.0.0.1:24702", apiToken: `tok-r2-${suffix}` };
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
    ).run(`xr30-std-${suffix}`, `XR30 标准样机演示 ${suffix}`, nowIso, nowIso, nowIso).lastInsertRowid,
  );

  const specs = [
    { purpose: "live" as const, path: "R1E1" as const, relayId: r1Id, exitId: e1Proxy, role: "live" as const, email: `r1e1-${suffix}`, uuid: randomUUID() },
    { purpose: "live" as const, path: "R1E2" as const, relayId: r1Id, exitId: e2Proxy, role: "backup" as const, email: `r1e2-${suffix}`, uuid: randomUUID() },
    { purpose: "live" as const, path: "R2E1" as const, relayId: r2Id, exitId: e1Proxy, role: "live" as const, email: `r2e1-${suffix}`, uuid: randomUUID() },
    { purpose: "live" as const, path: "R2E2" as const, relayId: r2Id, exitId: e2Proxy, role: "backup" as const, email: `r2e2-${suffix}`, uuid: randomUUID() },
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
    fixedGroupId: `grp-std-${suffix}`,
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

test("XR30 standard persistent sample: opt-in single-button stage + authenticated standard-bundle/ack + protected Tailscale/01-ts-xr30.nft guard + autonomous boot recovery + generation fault rollback + exact owned rollback", async () => {
  // Protected existing Tailscale & nftables paths MUST always fail closed.
  for (const p of [
    "/etc/tailscale/tailscaled.state",
    "/etc/init.d/tailscale",
    "/etc/config/tailscale",
    "/usr/share/nftables.d/chain-pre/input/01-ts-xr30.nft",
    "/usr/share/nftables.d/chain-pre/forward/01-ts-xr30.nft",
  ]) {
    assert.throws(
      () => assertNotProtectedXr30ManagementPath(p),
      (err) => err instanceof TrafficControlDomainError && err.code === "router_standard_protected_path_forbidden",
    );
  }
  assert.ok(XR30_PROTECTED_MANAGEMENT_AND_TAILSCALE_PATHS.includes("/usr/share/nftables.d/chain-pre/input/01-ts-xr30.nft"));
  assert.ok(XR30_PROTECTED_MANAGEMENT_AND_TAILSCALE_PATHS.includes("/usr/share/nftables.d/chain-pre/forward/01-ts-xr30.nft"));

  await withAuthenticationDatabase(async (database) => {
    const now = new Date("2026-12-16T02:20:00.000Z");
    const adminId = insertAuthenticationUser(database, {
      email: "admin-std-sample@demo.invalid",
      passwordHash: "synthetic-test-only",
      role: "admin",
      status: "active",
    });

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

    const credDir = realpathSync(mkdtempSync(join(tmpdir(), "nsp-std-cred-")));
    const orderStageRoot = realpathSync(mkdtempSync(join(tmpdir(), "nsp-std-order-")));
    const suppStageRoot = realpathSync(mkdtempSync(join(tmpdir(), "nsp-std-supp-")));
    const deviceRoot = realpathSync(mkdtempSync(join(tmpdir(), "nsp-std-device-")));
    for (const d of [credDir, orderStageRoot, suppStageRoot, deviceRoot]) chmodSync(d, 0o700);

    try {
      const manifestPath = join(credDir, "manifest.json");
      const manifestText = JSON.stringify(makeSyntheticOpkgManifest(), null, 2) + "\n";
      writeFileSync(manifestPath, manifestText, { mode: 0o600 });
      chmodSync(manifestPath, 0o600);

      const sealedCombo = {
        board: "cmcc,xr30-emmc" as const,
        r1Relay: { host: "192.0.2.121", port: 443, serverName: "r1-cover.demo.invalid", realityPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", shortId: "0123456789abcdef" },
        r2Relay: { host: "192.0.2.122", port: 443, serverName: "r2-cover.demo.invalid", realityPublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", shortId: "fedcba9876543210" },
        e1Carrier: { host: "198.51.100.11", port: 51820, serverPublicKey: generateWireGuardKeyPair().publicKey },
        e2Carrier: { host: "203.0.113.22", port: 51820, serverPublicKey: generateWireGuardKeyPair().publicKey },
        wanInterface: "eth1",
        liveClientCidr: "192.168.50.0/24",
      };

      // Legacy provider WITHOUT standardProfile (proves default legacy behavior stays unchanged!).
      writeFileSync(
        join(credDir, "legacy_provider"),
        JSON.stringify({ manifestPath, manifestSha256: sha256(manifestText), stagingRoot: orderStageRoot, boundCombinations: [sealedCombo] }),
        { mode: 0o600 },
      );
      chmodSync(join(credDir, "legacy_provider"), 0o600);
      const legacyProvider = loadTrustedXr30RuntimeMasterProvider(credDir, "legacy_provider");

      // Opt-in standard profile provider with explicit §5.1 WireGuard layout (wg0 / wg_probe / wg1) and isolated supplementStagingRoot.
      writeFileSync(
        join(credDir, "router_xr30_runtime_master"),
        JSON.stringify({
          manifestPath,
          manifestSha256: sha256(manifestText),
          stagingRoot: orderStageRoot,
          layout: { ...XR30_STANDARD_SAMPLE_WG_LAYOUT },
          boundCombinations: [sealedCombo],
          standardProfile: {
            enabled: true,
            supplementStagingRoot: suppStageRoot,
            deviceLayout: {
              liveDnsVip: "10.199.11.53",
              liveGatewayIp: "192.168.50.1",
              fallbackGatewayIp: "192.0.2.1",
              clientTag: "std-sample-xr30",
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
      const stdProvider = loadTrustedXr30RuntimeMasterProvider(credDir);

      // Seed Order 1 (Gen 1) + Order 2 (Gen 2) with real claim + 3-WG X25519 PoP.
      const pairOrder = async (suffix: string) => {
        const seeded = seedNormalBoundOrder(database, suffix, now, adminId);
        const rawToken = randomBytes(32).toString("hex");
        assignRouterDevice(database, seeded.accountId, sha256(rawToken), now, adminId);
        const claimed = await claimRouterDevice(
          database, prepareRouterDevicePreflightBundle, seeded.deliveryId, rawToken, () => now, { requireDeviceKeyPairing: true },
        );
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
        return { seeded, rawToken, claimed, wgPairs };
      };

      const order1 = await pairOrder("std1");
      const order2 = await pairOrder("std2");

      const legacyApp = buildApp({
        trafficAdmin: {
          database, tokenHmacKeyring: TOKEN_KEYRING, encKeyring: TOKEN_KEYRING,
          deliveryEncKeyring: DELIVERY_KEYRING, csrfSigningKey: CSRF_KEY,
          allowLocalLoopback: true, now: () => now,
          routerOnboarding: {
            prepareDeviceBundle: prepareRouterDevicePreflightBundle,
            deviceKeyPairingEnabled: true,
            xr30RuntimeMasterProvider: legacyProvider,
            authorizeDeviceTransport: () => true,
          },
        },
      });
      const stdApp = buildApp({
        trafficAdmin: {
          database, tokenHmacKeyring: TOKEN_KEYRING, encKeyring: TOKEN_KEYRING,
          deliveryEncKeyring: DELIVERY_KEYRING, csrfSigningKey: CSRF_KEY,
          allowLocalLoopback: true, now: () => now,
          routerOnboarding: {
            prepareDeviceBundle: prepareRouterDevicePreflightBundle,
            deviceKeyPairingEnabled: true,
            xr30RuntimeMasterProvider: stdProvider,
            authorizeDeviceTransport: () => true,
          },
        },
      });

      try {
        // Legacy app without standardProfile MUST NOT expose /standard-bundle (404).
        const legacyStdRes = await legacyApp.inject({
          method: "POST",
          url: `/api/router-deliveries/${order1.seeded.deliveryId}/standard-bundle`,
          headers: { authorization: `Bearer ${order1.rawToken}` },
        });
        assert.equal(legacyStdRes.statusCode, 404);

        // 1) Single admin button POST stage_master_config ({ configurationVersion } ONLY!) stages BOTH unchanged 7-file order AND order-bound standard supplement!
        const stageRes1 = await stdApp.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${order1.seeded.accountId}/router-delivery/stage_master_config`,
          headers: adminHeaders,
          payload: { configurationVersion: order1.seeded.configurationVersion },
        });
        assert.equal(stageRes1.statusCode, 200, stageRes1.body);
        const stageBody1 = stageRes1.json();
        assert.equal(stageBody1.stagedConfig.fileCount, 7);
        assert.equal(stageBody1.standardSupplement.status, "staged");
        assert.equal(stageBody1.delivery.phase, "claimed");
        assert.equal(stageBody1.delivery.activatedAt, null);
        assert.equal(stageBody1.delivery.cloneInstall.standardSample.status, "queued");
        assert.equal(stageRes1.body.includes("reconcile_uci"), false);
        assert.equal(stageRes1.body.includes(order1.wgPairs.e1_business.privateKey), false);

        // Snapshot all 7 original order bytes on disk to verify zero mutation.
        const order1Dir = join(orderStageRoot, resolveOrderStageSubdirName(order1.seeded));
        const original7Bytes = new Map<string, Buffer>(
          XR30_ALLOWED_STAGED_RELATIVE_PATHS.map((rel) => [rel, readFileSync(join(order1Dir, rel))]),
        );

        // 2) Device fetches BOTH verified 7-file core bundle AND order-bound standard supplement bundle over authenticated transport!
        //    Wrong token on standard-bundle fails closed (403).
        const badTokRes = await stdApp.inject({
          method: "POST",
          url: `/api/router-deliveries/${order1.seeded.deliveryId}/standard-bundle`,
          headers: { authorization: `Bearer ${order2.rawToken}` },
        });
        assert.equal(badTokRes.statusCode, 403);

        const coreFetch1 = await stdApp.inject({
          method: "POST",
          url: `/api/router-deliveries/${order1.seeded.deliveryId}/staged-bundle`,
          headers: { authorization: `Bearer ${order1.rawToken}` },
        });
        assert.equal(coreFetch1.statusCode, 200);
        const coreBundle1 = coreFetch1.json();
        assert.equal(coreBundle1.files.length, 7);

        const stdFetch1 = await stdApp.inject({
          method: "POST",
          url: `/api/router-deliveries/${order1.seeded.deliveryId}/standard-bundle`,
          headers: { authorization: `Bearer ${order1.rawToken}` },
        });
        assert.equal(stdFetch1.statusCode, 200);
        const stdBundle1 = stdFetch1.json() as Xr30StandardSupplementDeliveryBundle;
        assert.equal(stdBundle1.stagedOnly, true);
        assert.equal(stdBundle1.activated, false);
        assert.equal(stdBundle1.devicePrivateKeysIncluded, false);

        // Prepare isolated synthetic deviceRoot with PROTECTED Tailscale/LuCI/01-ts-xr30.nft sentinels + a foreign file!
        const protectedSentinels: readonly [string, string][] = [
          ["etc/tailscale/tailscaled.state", "existing-live-tailscale-state-do-not-touch\n"],
          ["etc/init.d/tailscale", "#!/bin/sh /etc/rc.common\n# existing enabled tailscale\n"],
          ["etc/config/tailscale", "config config 'settings'\n\toption enabled '0'\n"],
          ["usr/share/nftables.d/chain-pre/input/01-ts-xr30.nft", "iifname \"tailscale0\" accept\n"],
          ["usr/share/nftables.d/chain-pre/forward/01-ts-xr30.nft", "iifname \"tailscale0\" accept\n"],
          ["etc/nsp-master/foreign-operator.txt", "foreign-must-survive\n"],
        ];
        for (const [rel, body] of protectedSentinels) {
          mkdirSync(join(deviceRoot, rel.split("/").slice(0, -1).join("/")), { recursive: true, mode: 0o700 });
          writeFileSync(join(deviceRoot, rel), body, { mode: 0o600 });
        }

        // 3) Apply WITHOUT local 0600 secrets -> applied_pending_local_secrets (safe pending, no open Wi-Fi, no live WG/alert enable!).
        const commandLog: Xr30FixedLocalCommandCall[] = [];
        const adapter = (call: Xr30FixedLocalCommandCall) => {
          commandLog.push(call);
        };
        const applyPending = applyXr30StandardSampleToTargetRoot({
          targetRoot: deviceRoot,
          coreBundle: coreBundle1,
          supplementBundle: stdBundle1,
          localCommandAdapter: adapter,
          now,
        });
        assert.equal(applyPending.status, "applied_pending_local_secrets");
        assert.equal(applyPending.activated, false);
        assert.equal(applyPending.bootAutonomousWithoutMac, false);
        assert.equal(applyPending.protectedPathsUntouched, true);
        assert.equal(applyPending.tailscaleAndNftUntouched, true);
        assert.ok(applyPending.pendingLocalSecretFunctions.includes("5.1_wg_private_keys_and_live_boot"));
        assert.ok(applyPending.pendingLocalSecretFunctions.includes("5.2_wlan_psk_ssids_disabled"));
        assert.ok(applyPending.pendingLocalSecretFunctions.includes("5.7_alert_webhook_inert"));

        // Send real /standard-ack; replay of same single-use deliveryNonce MUST be rejected!
        const ackPayloadPending = {
          deviceId: order1.claimed.deviceId,
          generation: order1.seeded.generation,
          configurationVersion: order1.seeded.configurationVersion,
          stageBundleSha256: coreBundle1.stageBundleSha256,
          supplementBundleSha256: stdBundle1.supplementBundleSha256,
          orderBindingCommitment: stdBundle1.orderBindingCommitment,
          deliveryNonce: stdBundle1.deliveryNonce,
          outcome: applyPending.status,
          supplementFileDigests: applyPending.supplementFileDigests,
          bootAutonomousWithoutMac: applyPending.bootAutonomousWithoutMac,
          protectedPathsUntouched: applyPending.protectedPathsUntouched,
          tailscaleAndNftUntouched: applyPending.tailscaleAndNftUntouched,
          localSecretsPresence: applyPending.localSecretsPresence,
          pendingLocalSecretFunctions: applyPending.pendingLocalSecretFunctions,
          enabledOwnedServices: applyPending.enabledOwnedServices,
          rolledBack: applyPending.rolledBack,
          evidenceOrigin: "local_isolated_consumer" as const,
        };
        const ackRes1 = await stdApp.inject({
          method: "POST",
          url: `/api/router-deliveries/${order1.seeded.deliveryId}/standard-ack`,
          headers: { authorization: `Bearer ${order1.rawToken}` },
          payload: ackPayloadPending,
        });
        assert.equal(ackRes1.statusCode, 200, ackRes1.body);
        assert.equal(ackRes1.json().delivery.phase, "claimed");
        assert.equal(ackRes1.json().delivery.activatedAt, null);
        assert.equal(ackRes1.json().delivery.cloneInstall.standardSample.status, "applied_pending_local_secrets");

        const replayAck = await stdApp.inject({
          method: "POST",
          url: `/api/router-deliveries/${order1.seeded.deliveryId}/standard-ack`,
          headers: { authorization: `Bearer ${order1.rawToken}` },
          payload: ackPayloadPending,
        });
        assert.equal(replayAck.statusCode, 409);
        assert.equal(replayAck.json().error.code, "router_staged_ack_replay");

        // 4) Provision ONLY device-local 0600 WG keys + WLAN PSK (alert webhook still absent -> stays inert!), re-fetch & apply!
        const secretsDir = join(deviceRoot, "etc/nsp-secrets");
        mkdirSync(secretsDir, { recursive: true, mode: 0o700 });
        chmodSync(secretsDir, 0o700);
        for (const [name, content] of [
          ["wg0.key", `${order1.wgPairs.e1_business.privateKey}\n`],
          ["wg_probe.key", `${order1.wgPairs.e1_probe.privateKey}\n`],
          ["wg1.key", `${order1.wgPairs.e2_business.privateKey}\n`],
          ["live-wlan-psk.env", "LIVE_PSK=synthetic-local-only-psk-1\nDAILY_PSK=synthetic-local-only-psk-2\n"],
        ] as const) {
          writeFileSync(join(secretsDir, name), content, { mode: 0o600 });
          chmodSync(join(secretsDir, name), 0o600);
        }

        const stdFetch1b = await stdApp.inject({
          method: "POST",
          url: `/api/router-deliveries/${order1.seeded.deliveryId}/standard-bundle`,
          headers: { authorization: `Bearer ${order1.rawToken}` },
        });
        assert.equal(stdFetch1b.statusCode, 200);
        const stdBundle1b = stdFetch1b.json() as Xr30StandardSupplementDeliveryBundle;

        const applyDurable = applyXr30StandardSampleToTargetRoot({
          targetRoot: deviceRoot,
          coreBundle: coreBundle1,
          supplementBundle: stdBundle1b,
          localCommandAdapter: adapter,
          now,
        });
        assert.equal(applyDurable.status, "applied_durable_ready_pending_independent_six");
        assert.equal(applyDurable.bootAutonomousWithoutMac, true);
        assert.equal(applyDurable.activated, false);
        assert.deepEqual(applyDurable.enabledOwnedServices, ["sing-box-live", "wg-roam"]);
        assert.equal(applyDurable.enabledOwnedServices.includes("wg-roam-alert"), false);
        assert.equal(applyDurable.enabledOwnedServices.includes("live-rec"), false);
        assert.ok(applyDurable.pendingLocalSecretFunctions.includes("5.2_wlan_ssid_enable_pending"));
        assert.ok(applyDurable.pendingLocalSecretFunctions.includes("5.7_alert_webhook_inert"));
        assert.ok(applyDurable.pendingLocalSecretFunctions.includes("5.7_alert_authorization_pending"));
        assert.ok(applyDurable.pendingLocalSecretFunctions.includes("5.8_passwall2_global_selection_pending"));
        assert.ok(applyDurable.pendingLocalSecretFunctions.includes("5.10_recorder_authorization_pending"));
        assert.ok(commandLog.some((c) => c.action === "enable_boot_owner" && c.targetName === "nsp-xr30-standard"));
        assert.equal(commandLog.some((c) => c.action === "enable_owned_service"), false);
        assert.ok(commandLog.some((c) => c.action === "ifup_owned_interface" && c.targetName === "wg0"));
        assert.ok(commandLog.some((c) => c.action === "ifup_owned_interface" && c.targetName === "lan_live"));

        const ackDurableRes = await stdApp.inject({
          method: "POST",
          url: `/api/router-deliveries/${order1.seeded.deliveryId}/standard-ack`,
          headers: { authorization: `Bearer ${order1.rawToken}` },
          payload: {
            deviceId: order1.claimed.deviceId,
            generation: order1.seeded.generation,
            configurationVersion: order1.seeded.configurationVersion,
            stageBundleSha256: coreBundle1.stageBundleSha256,
            supplementBundleSha256: stdBundle1b.supplementBundleSha256,
            orderBindingCommitment: stdBundle1b.orderBindingCommitment,
            deliveryNonce: stdBundle1b.deliveryNonce,
            outcome: applyDurable.status,
            supplementFileDigests: applyDurable.supplementFileDigests,
            bootAutonomousWithoutMac: applyDurable.bootAutonomousWithoutMac,
            protectedPathsUntouched: true,
            tailscaleAndNftUntouched: true,
            localSecretsPresence: applyDurable.localSecretsPresence,
            pendingLocalSecretFunctions: applyDurable.pendingLocalSecretFunctions,
            enabledOwnedServices: applyDurable.enabledOwnedServices,
            rolledBack: false,
            evidenceOrigin: "local_isolated_consumer",
          },
        });
        assert.equal(ackDurableRes.statusCode, 200, ackDurableRes.body);
        assert.equal(ackDurableRes.json().delivery.phase, "claimed");
        assert.equal(ackDurableRes.json().delivery.activatedAt, null);
        assert.equal(ackDurableRes.json().delivery.cloneInstall.standardSample.status, "applied_durable_ready_pending_independent_six");
        assert.equal(ackDurableRes.json().delivery.cloneInstall.standardSample.bootAutonomousWithoutMac, true);

        // Zero billing check: cycle_used_2x_bytes stays 0!
        const accRow = database.prepare("SELECT cycle_used_2x_bytes FROM traffic_accounts WHERE id = ?").all(order1.seeded.accountId)[0] as { cycle_used_2x_bytes: number };
        assert.equal(accRow.cycle_used_2x_bytes, 0);

        // 5) Reboot / autonomous boot recovery simulation WITHOUT Mac, Auth server, or pairing token!
        //    Does NOT claim physical hardware reboot (rebootVerifiedByField === false); alert & recorder stay OFF without explicit auth.
        const bootRecovery = simulateXr30BootRecoveryFromTargetRoot(deviceRoot, adapter);
        assert.equal(bootRecovery.ok, true);
        assert.equal(bootRecovery.bootAutonomousWithoutMac, true);
        assert.equal(bootRecovery.rebootVerifiedByField, false);
        assert.equal(bootRecovery.generation, order1.seeded.generation);
        assert.deepEqual(bootRecovery.restoredServices, ["sing-box-live", "wg-roam"]);
        assert.deepEqual(bootRecovery.restoredInterfaces, ["wg0", "wg_probe", "wg1", "lan_live"]);

        // 6) Generation 2 upgrade with injected command failure -> MUST atomically revert back to Generation 1 byte-for-byte!
        const stageRes2 = await stdApp.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${order2.seeded.accountId}/router-delivery/stage_master_config`,
          headers: adminHeaders,
          payload: { configurationVersion: order2.seeded.configurationVersion },
        });
        assert.equal(stageRes2.statusCode, 200);
        const coreBundle2 = (await stdApp.inject({
          method: "POST",
          url: `/api/router-deliveries/${order2.seeded.deliveryId}/staged-bundle`,
          headers: { authorization: `Bearer ${order2.rawToken}` },
        })).json();
        const stdBundle2 = (await stdApp.inject({
          method: "POST",
          url: `/api/router-deliveries/${order2.seeded.deliveryId}/standard-bundle`,
          headers: { authorization: `Bearer ${order2.rawToken}` },
        })).json() as Xr30StandardSupplementDeliveryBundle;

        const gen1LiveTunnelBytes = readFileSync(join(deviceRoot, "etc/xray-live/live-tunnel.json"));
        const failedGen2 = applyXr30StandardSampleToTargetRoot({
          targetRoot: deviceRoot,
          coreBundle: coreBundle2,
          supplementBundle: stdBundle2,
          localCommandAdapter: adapter,
          injectFault: "during_command_apply",
          now,
        });
        assert.equal(failedGen2.status, "failed_reverted");
        assert.equal(failedGen2.rolledBack, true);
        assert.equal(failedGen2.rollbackVerified, true);
        assert.deepEqual(readFileSync(join(deviceRoot, "etc/xray-live/live-tunnel.json")), gen1LiveTunnelBytes);

        // 7) Owned-only rollback refuses wrong commitment, then cleanly removes ONLY owned files for Gen 1!
        assert.equal(existsSync(join(deviceRoot, "etc/xray-live/live-tunnel.json")), true);
        assert.throws(
          () => rollbackXr30StandardSampleOnTargetRoot(deviceRoot, stdBundle2.orderBindingCommitment, adapter),
          (err) => err instanceof TrafficControlDomainError && err.code === "router_standard_rollback_scope_mismatch",
        );
        const rolledClean = rollbackXr30StandardSampleOnTargetRoot(deviceRoot, stdBundle1b.orderBindingCommitment, adapter);
        assert.equal(rolledClean.status, "rolled_back_clean_owned_only");
        assert.equal(existsSync(join(deviceRoot, "etc/xray-live/live-tunnel.json")), false);
        assert.equal(existsSync(join(deviceRoot, "usr/local/bin/nsp-reconcile-wg-interfaces.sh")), false);
        assert.equal(existsSync(join(deviceRoot, "usr/local/bin/nsp-reconcile-passwall2-daily.sh")), false);

        // ALL protected Tailscale, LuCI, 01-ts-xr30.nft sentinels, foreign file, AND all 7 original order bytes stay 100% UNCHANGED!
        for (const [rel, expectedBody] of protectedSentinels) {
          assert.equal(readFileSync(join(deviceRoot, rel), "utf8"), expectedBody, `Protected/foreign file altered: ${rel}`);
        }
        for (const [rel, origBuf] of original7Bytes) {
          assert.deepEqual(readFileSync(join(order1Dir, rel)), origBuf, `Original 7-file order altered: ${rel}`);
        }
      } finally {
        await legacyApp.close();
        await stdApp.close();
      }
    } finally {
      rmSync(credDir, { recursive: true, force: true });
      rmSync(orderStageRoot, { recursive: true, force: true });
      rmSync(suppStageRoot, { recursive: true, force: true });
      rmSync(deviceRoot, { recursive: true, force: true });
    }
  });
});

function execFileAsync(
  file: string,
  args: readonly string[],
  options: { readonly timeout?: number; readonly env?: NodeJS.ProcessEnv } = {},
): Promise<{ readonly exitCode: number; readonly stdout: string; readonly stderr: string }> {
  return new Promise((resolvePromise) => {
    execFile(file, [...args], { timeout: options.timeout ?? 25_000, env: options.env ?? process.env }, (error, stdout, stderr) => {
      const code =
        error && typeof (error as { code?: unknown }).code === "number"
          ? ((error as { code: number }).code)
          : error
            ? 1
            : 0;
      resolvePromise({ exitCode: code, stdout: String(stdout ?? ""), stderr: String(stderr ?? "") });
    });
  });
}

function resolveNativeGoAgentPaths(): { readonly goSrc: string; readonly initSrc: string } {
  const candidates = [
    resolve(fileURLToPath(new URL("../../src/traffic/native/xr30-standard-agent", import.meta.url))),
    resolve(fileURLToPath(new URL("../src/traffic/native/xr30-standard-agent", import.meta.url))),
  ];
  for (const dir of candidates) {
    const goSrc = join(dir, "xr30_standard_agent.go");
    const initSrc = join(dir, "init.d-nsp-xr30-standard");
    if (existsSync(goSrc) && existsSync(initSrc)) {
      return { goSrc, initSrc };
    }
  }
  throw new Error("native_xr30_standard_agent_source_not_found");
}

test("Real Auth native HTTP entry smoke: compiled Go xr30_standard_agent performs claim-pop, real stage_master_config, rc.common sync-apply, offline boot-recover, and owned-only rollback without fake protocol", async () => {
  await withAuthenticationDatabase(async (database) => {
    const now = new Date("2026-12-16T02:20:00.000Z");
    const adminId = insertAuthenticationUser(database, {
      email: "admin-std-go-smoke@demo.invalid",
      passwordHash: "synthetic-test-only",
      role: "admin",
      status: "active",
    });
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
    const adminHeaders = {
      cookie: `__Host-web_session=${session.rawToken}`,
      "x-csrf-token": csrfToken,
    };

    const mkPrivateDir = (prefix: string) => {
      const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
      chmodSync(dir, 0o700);
      return dir;
    };
    const credDir = mkPrivateDir("nsp-gosmk-cred-");
    const orderStageRoot = mkPrivateDir("nsp-gosmk-ord-");
    const suppStageRoot = mkPrivateDir("nsp-gosmk-supp-");
    const deviceRoot = mkPrivateDir("nsp-gosmk-dev-");
    const actuatorDir = mkPrivateDir("nsp-gosmk-act-");
    const buildDir = mkPrivateDir("nsp-gosmk-bin-");

    try {
      const { goSrc, initSrc } = resolveNativeGoAgentPaths();
      let agentBin = process.env.NSP_TEST_XR30_STANDARD_AGENT_BIN?.trim() || "";
      if (!agentBin) {
        agentBin = join(buildDir, "xr30-standard-agent");
        const buildRes = await execFileAsync("go", ["build", "-o", agentBin, goSrc], { timeout: 60_000 });
        assert.equal(buildRes.exitCode, 0, `go build failed: ${buildRes.stderr}`);
      }
      assert.equal(existsSync(agentBin), true, `missing compiled agent binary at ${agentBin}`);

      const manifestPath = join(credDir, "manifest.json");
      const manifestText = JSON.stringify(makeSyntheticOpkgManifest(), null, 2) + "\n";
      writeFileSync(manifestPath, manifestText, { mode: 0o600 });
      chmodSync(manifestPath, 0o600);

      const sealedCombo = {
        board: "cmcc,xr30-emmc" as const,
        r1Relay: { host: "192.0.2.121", port: 443, serverName: "r1-cover.demo.invalid", realityPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", shortId: "0123456789abcdef" },
        r2Relay: { host: "192.0.2.122", port: 443, serverName: "r2-cover.demo.invalid", realityPublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", shortId: "fedcba9876543210" },
        e1Carrier: { host: "198.51.100.11", port: 51820, serverPublicKey: generateWireGuardKeyPair().publicKey },
        e2Carrier: { host: "203.0.113.22", port: 51820, serverPublicKey: generateWireGuardKeyPair().publicKey },
        wanInterface: "eth1",
        liveClientCidr: "192.168.50.0/24",
      };
      writeFileSync(
        join(credDir, "router_xr30_runtime_master"),
        JSON.stringify({
          manifestPath,
          manifestSha256: sha256(manifestText),
          stagingRoot: orderStageRoot,
          layout: { ...XR30_STANDARD_SAMPLE_WG_LAYOUT },
          boundCombinations: [sealedCombo],
          standardProfile: {
            enabled: true,
            supplementStagingRoot: suppStageRoot,
            deviceLayout: {
              liveDnsVip: "10.199.11.53",
              liveGatewayIp: "192.168.50.1",
              fallbackGatewayIp: "192.0.2.1",
              clientTag: "std-smoke-xr30",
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
      const stdProvider = loadTrustedXr30RuntimeMasterProvider(credDir);

      // Seed normal bound order and bind ONLY SHA256 commitment of device-local 0600 raw token!
      const seeded = seedNormalBoundOrder(database, "gosmk", now, adminId);
      const rawToken = randomBytes(32).toString("hex");
      const tokenFile = join(buildDir, "device.token");
      writeFileSync(tokenFile, rawToken, { mode: 0o600 });
      chmodSync(tokenFile, 0o600);
      assignRouterDevice(database, seeded.accountId, sha256(rawToken), now, adminId);

      // Prepare device-local 0600 WG private keys + WLAN PSK (alert webhook intentionally absent, alert/recorder unauthorized).
      const secretsDir = join(deviceRoot, "etc/nsp-secrets");
      mkdirSync(secretsDir, { recursive: true, mode: 0o700 });
      chmodSync(secretsDir, 0o700);
      for (const name of ["wg0.key", "wg_probe.key", "wg1.key"]) {
        writeFileSync(join(secretsDir, name), `${generateWireGuardKeyPair().privateKey}\n`, { mode: 0o600 });
        chmodSync(join(secretsDir, name), 0o600);
      }
      writeFileSync(join(secretsDir, "live-wlan-psk.env"), "LIVE_PSK=syn-smoke-1\nDAILY_PSK=syn-smoke-2\n", { mode: 0o600 });
      chmodSync(join(secretsDir, "live-wlan-psk.env"), 0o600);

      // Install protected Tailscale/LuCI/01-ts-xr30.nft sentinels + preexisting S99tailscale + real POSIX rc.common test double + owned boot owner!
      const protectedSentinels: readonly [string, string][] = [
        ["etc/tailscale/tailscaled.state", "live-tailscale-state-smoke\n"],
        ["etc/init.d/tailscale", "#!/bin/sh /etc/rc.common\n# running tailscale\n"],
        ["etc/config/tailscale", "config config 'settings'\n\toption enabled '0'\n"],
        ["usr/share/nftables.d/chain-pre/input/01-ts-xr30.nft", "iifname \"tailscale0\" accept\n"],
        ["usr/share/nftables.d/chain-pre/forward/01-ts-xr30.nft", "iifname \"tailscale0\" accept\n"],
      ];
      for (const [rel, body] of protectedSentinels) {
        mkdirSync(join(deviceRoot, rel.split("/").slice(0, -1).join("/")), { recursive: true, mode: 0o700 });
        writeFileSync(join(deviceRoot, rel), body, { mode: 0o600 });
      }
      mkdirSync(join(deviceRoot, "etc/rc.d"), { recursive: true, mode: 0o700 });
      symlinkSync("../init.d/tailscale", join(deviceRoot, "etc/rc.d/S99tailscale"));
      writeFileSync(join(deviceRoot, "etc/init.d/nsp-xr30-standard"), readFileSync(initSrc), { mode: 0o700 });
      chmodSync(join(deviceRoot, "etc/init.d/nsp-xr30-standard"), 0o700);

      const rcEventsLog = join(actuatorDir, "rc-events.log");
      const procdStateDir = join(actuatorDir, "procd-state");
      mkdirSync(procdStateDir, { mode: 0o700 });
      const rcCommonBody = [
        "#!/bin/sh",
        'INIT_SCRIPT="${1:-}"',
        'ACTION="${2:-}"',
        '[ -n "$INIT_SCRIPT" ] && [ -x "$INIT_SCRIPT" ] || { echo "not executable: $INIT_SCRIPT" >&2; exit 126; }',
        'ROOT="${IPKG_INSTROOT:?}"',
        'NAME=$(basename "$INIT_SCRIPT")',
        'START=""; STOP=""; USE_PROCD=0',
        `procd_open_instance() { echo "procd_start $NAME \${1:-default}" >> "${rcEventsLog}"; printf '%s\\n' "\${1:-default}" >> "${procdStateDir}/$NAME.running"; }`,
        'procd_set_param() { :; }',
        'procd_close_instance() { :; }',
        'start_service() { :; }',
        'stop_service() { :; }',
        '. "$INIT_SCRIPT"',
        'case "$ACTION" in',
        '  enable) mkdir -m 0700 -p "$ROOT/etc/rc.d"; if [ -n "$START" ]; then ln -sf "../init.d/$NAME" "$ROOT/etc/rc.d/S${START}${NAME}"; fi; if [ -n "$STOP" ]; then ln -sf "../init.d/$NAME" "$ROOT/etc/rc.d/K${STOP}${NAME}"; fi ;;',
        '  disable) if [ -n "$START" ]; then rm -f "$ROOT/etc/rc.d/S${START}${NAME}"; fi; if [ -n "$STOP" ]; then rm -f "$ROOT/etc/rc.d/K${STOP}${NAME}"; fi ;;',
        `  start) echo "rc_start $NAME" >> "${rcEventsLog}"; start_service ;;`,
        `  stop) echo "rc_stop $NAME" >> "${rcEventsLog}"; stop_service; rm -f "${procdStateDir}/$NAME.running" ;;`,
        '  *) exit 2 ;;',
        'esac',
      ].join("\n") + "\n";
      writeFileSync(join(deviceRoot, "etc/rc.common"), rcCommonBody, { mode: 0o700 });
      chmodSync(join(deviceRoot, "etc/rc.common"), 0o700);
      writeFileSync(join(actuatorDir, "ifup"), `#!/bin/sh\necho "ifup $1" >> "${rcEventsLog}"\n`, { mode: 0o700 });
      writeFileSync(join(actuatorDir, "ifdown"), `#!/bin/sh\necho "ifdown $1" >> "${rcEventsLog}"\n`, { mode: 0o700 });
      writeFileSync(join(actuatorDir, "ip"), "#!/bin/sh\necho 'default via 192.0.2.1 dev eth1 proto static'\n", { mode: 0o700 });
      // Verify real Auth-rendered shell scripts pass POSIX `sh -n` syntax check without touching host /etc or /var/run!
      writeFileSync(
        join(actuatorDir, "run-owned-script"),
        `#!/bin/sh\nset -eu\nACT="$1"; SCRIPT="$2"; shift 2\n/bin/sh -n "$SCRIPT"\necho "script $ACT $*" >> "${rcEventsLog}"\n`,
        { mode: 0o700 },
      );

      // Start REAL Auth Fastify server on loopback 127.0.0.1:0!
      const stdApp = buildApp({
        trafficAdmin: {
          database, tokenHmacKeyring: TOKEN_KEYRING, encKeyring: TOKEN_KEYRING,
          deliveryEncKeyring: DELIVERY_KEYRING, csrfSigningKey: CSRF_KEY,
          allowLocalLoopback: true, now: () => now,
          routerOnboarding: {
            prepareDeviceBundle: prepareRouterDevicePreflightBundle,
            deviceKeyPairingEnabled: true,
            xr30RuntimeMasterProvider: stdProvider,
            authorizeDeviceTransport: () => true,
          },
        },
      });
      const baseUrl = await stdApp.listen({ host: "127.0.0.1", port: 0 });
      let authClosed = false;
      try {
        // 1) Real Go agent claim-pop against REAL Auth /claim + /receipt!
        const claimRun = await execFileAsync(agentBin, [
          "-mode", "claim-pop",
          "-auth-url", baseUrl,
          "-allow-loopback-http",
          "-delivery-id", seeded.deliveryId,
          "-token-file", tokenFile,
          "-target-root", deviceRoot,
        ]);
        assert.equal(claimRun.exitCode, 0, `go claim-pop failed: ${claimRun.stdout} ${claimRun.stderr}`);
        const claimOut = JSON.parse(claimRun.stdout);
        assert.equal(claimOut.ok, true);
        assert.equal(claimOut.preflightReported, true);

        // 2) Single admin button POST stage_master_config ({ configurationVersion } only!) on REAL Auth!
        const stageRes = await stdApp.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${seeded.accountId}/router-delivery/stage_master_config`,
          headers: adminHeaders,
          payload: { configurationVersion: seeded.configurationVersion },
        });
        assert.equal(stageRes.statusCode, 200, stageRes.body);

        // 3) Real Go agent sync-apply against REAL Auth /staged-bundle + /standard-bundle + /staged-ack + /standard-ack!
        const syncRun = await execFileAsync(agentBin, [
          "-mode", "sync-apply",
          "-auth-url", baseUrl,
          "-allow-loopback-http",
          "-delivery-id", seeded.deliveryId,
          "-device-id", claimOut.deviceId,
          "-generation", String(claimOut.generation),
          "-config-version", claimOut.configurationVersion,
          "-token-file", tokenFile,
          "-target-root", deviceRoot,
          "-test-actuator-dir", actuatorDir,
        ]);
        assert.equal(syncRun.exitCode, 0, `go sync-apply failed: ${syncRun.stdout} ${syncRun.stderr}`);
        const syncOut = JSON.parse(syncRun.stdout);
        assert.equal(syncOut.ok, true);
        assert.equal(syncOut.status, "applied_durable_ready_pending_independent_six");
        assert.equal(syncOut.activated, false);
        assert.equal(syncOut.rebootVerifiedByField, false);
        assert.equal(syncOut.bootOwnerService, "nsp-xr30-standard");
        assert.equal(readlinkSync(join(deviceRoot, "etc/rc.d/S94nsp-xr30-standard")), "../init.d/nsp-xr30-standard");
        assert.equal(existsSync(join(procdStateDir, "sing-box-live.running")), true);
        assert.equal(existsSync(join(procdStateDir, "wg-roam.running")), true);
        assert.equal(existsSync(join(procdStateDir, "wg-roam-alert.running")), false);
        assert.equal(existsSync(join(procdStateDir, "live-rec.running")), false);

        // 4) Real Auth overview readback confirms truthful non-activated state and pending items!
        const ovRes = await stdApp.inject({ method: "GET", url: "/api/admin/traffic/overview", headers: adminHeaders });
        assert.equal(ovRes.statusCode, 200);
        const accView = ovRes.json().accounts.find((a: { id: number }) => a.id === seeded.accountId);
        assert.equal(accView.routerDelivery.phase, "claimed");
        assert.equal(accView.routerDelivery.activatedAt, null);
        assert.equal(accView.routerDelivery.cloneInstall.stagedDelivery.status, "applied_local_verified");
        assert.equal(accView.routerDelivery.cloneInstall.standardSample.status, "applied_durable_ready_pending_independent_six");
        assert.deepEqual(accView.routerDelivery.cloneInstall.standardSample.enabledOwnedServices, ["sing-box-live", "wg-roam"]);
        assert.ok(accView.routerDelivery.cloneInstall.standardSample.pendingLocalSecretFunctions.includes("5.8_passwall2_global_selection_pending"));
        assert.ok(accView.routerDelivery.cloneInstall.standardSample.pendingLocalSecretFunctions.includes("5.7_alert_authorization_pending"));
        assert.ok(accView.routerDelivery.cloneInstall.standardSample.pendingLocalSecretFunctions.includes("5.10_recorder_authorization_pending"));

        // 5) Shut down Auth server completely -> run Go binary -mode boot-recover offline (ZERO Auth URL, ZERO token)!
        await stdApp.close();
        authClosed = true;
        const bootRun = await execFileAsync(agentBin, [
          "-mode", "boot-recover",
          "-target-root", deviceRoot,
          "-test-actuator-dir", actuatorDir,
        ]);
        assert.equal(bootRun.exitCode, 0, `go boot-recover failed: ${bootRun.stdout} ${bootRun.stderr}`);
        const bootOut = JSON.parse(bootRun.stdout);
        assert.equal(bootOut.ok, true);
        assert.equal(bootOut.rebootVerifiedByField, false);
        assert.deepEqual(bootOut.restoredServices, ["sing-box-live", "wg-roam"]);
        assert.deepEqual(bootOut.restoredInterfaces, ["wg0", "wg_probe", "wg1", "lan_live"]);
        assert.equal(bootOut.passwall2GlobalState, "inert_pending_scoped_selection");

        // 6) Clean owned-only rollback removes owned files + S94 symlink and preserves S99tailscale + protected sentinels!
        const rbRun = await execFileAsync(agentBin, [
          "-mode", "rollback",
          "-target-root", deviceRoot,
          "-test-actuator-dir", actuatorDir,
          "-expected-commitment", syncOut.orderBindingCommitment,
        ]);
        assert.equal(rbRun.exitCode, 0, `go rollback failed: ${rbRun.stdout} ${rbRun.stderr}`);
        assert.equal(JSON.parse(rbRun.stdout).status, "rolled_back_clean_owned_only");
        assert.throws(() => lstatSync(join(deviceRoot, "etc/rc.d/S94nsp-xr30-standard")));
        assert.equal(readlinkSync(join(deviceRoot, "etc/rc.d/S99tailscale")), "../init.d/tailscale");
        for (const [rel, body] of protectedSentinels) {
          assert.equal(readFileSync(join(deviceRoot, rel), "utf8"), body);
        }
      } finally {
        if (!authClosed) await stdApp.close();
      }
    } finally {
      rmSync(credDir, { recursive: true, force: true });
      rmSync(orderStageRoot, { recursive: true, force: true });
      rmSync(suppStageRoot, { recursive: true, force: true });
      rmSync(deviceRoot, { recursive: true, force: true });
      rmSync(actuatorDir, { recursive: true, force: true });
      rmSync(buildDir, { recursive: true, force: true });
    }
  });
});

test("XR30 standard wg-roam-ctl runtime dir + explicit wg0/wg_probe/wg1 layout guard + same-order failed_reverted fresh-root recovery", async () => {
  await withAuthenticationDatabase(async (database) => {
    const now = new Date("2026-12-16T04:50:00.000Z");
    const adminId = insertAuthenticationUser(database, {
      email: "admin-std-recovery@demo.invalid",
      passwordHash: "synthetic-test-only",
      role: "admin",
      status: "active",
    });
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

    const mkPrivateDir = (prefix: string) => {
      const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
      chmodSync(dir, 0o700);
      return dir;
    };
    const credDir = mkPrivateDir("nsp-recov-cred-");
    const orderRootV1 = mkPrivateDir("nsp-recov-ord1-");
    const suppRootV1 = mkPrivateDir("nsp-recov-sup1-");
    const orderRootV2 = mkPrivateDir("nsp-recov-ord2-");
    const suppRootV2 = mkPrivateDir("nsp-recov-sup2-");
    const shellWork = mkPrivateDir("nsp-recov-sh-");

    try {
      const manifestPath = join(credDir, "manifest.json");
      const manifestText = JSON.stringify(makeSyntheticOpkgManifest(), null, 2) + "\n";
      writeFileSync(manifestPath, manifestText, { mode: 0o600 });
      chmodSync(manifestPath, 0o600);

      const sealedCombo = {
        board: "cmcc,xr30-emmc" as const,
        r1Relay: { host: "192.0.2.121", port: 443, serverName: "r1-cover.demo.invalid", realityPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", shortId: "0123456789abcdef" },
        r2Relay: { host: "192.0.2.122", port: 443, serverName: "r2-cover.demo.invalid", realityPublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", shortId: "fedcba9876543210" },
        e1Carrier: { host: "198.51.100.11", port: 51820, serverPublicKey: generateWireGuardKeyPair().publicKey },
        e2Carrier: { host: "203.0.113.22", port: 51820, serverPublicKey: generateWireGuardKeyPair().publicKey },
        wanInterface: "eth1",
        liveClientCidr: "192.168.50.0/24",
      };

      const writeProviderFile = (name: string, obj: unknown) => {
        const p = join(credDir, name);
        writeFileSync(p, JSON.stringify(obj, null, 2) + "\n", { mode: 0o600 });
        chmodSync(p, 0o600);
      };

      // 0) Blueprint revision checksum regression: original signed templates stay byte-for-byte unchanged
      //    so existing admitted orders retain exact ROUTER_BLUEPRINT_REVISION and configurationVersion!
      const recomputedBlueprintRev = sha256(
        JSON.stringify(ROUTER_BLUEPRINT_BODIES.map(({ component, body }) => [component, body])),
      );
      assert.equal(ROUTER_BLUEPRINT_REVISION, recomputedBlueprintRev);
      const ctlTemplate = ROUTER_BLUEPRINT_BODIES.find((b) => b.component === "routeController");
      const wdTemplate = ROUTER_BLUEPRINT_BODIES.find((b) => b.component === "watchdog");
      assert.ok(ctlTemplate && wdTemplate);
      assert.equal(ctlTemplate.body.includes("ensure_runtime_dir"), false);
      assert.equal(wdTemplate.body.includes("ensure_runtime_dir"), false);
      assert.ok(ctlTemplate.body.includes('exec 9>"$LOCK_FILE"\n/usr/bin/flock -x -w 10 9 || true\n'));

      // 1) Legacy provider without standardProfile keeps default wg0/wg1/wg2 untouched.
      writeProviderFile("legacy_default", {
        manifestPath, manifestSha256: sha256(manifestText), stagingRoot: orderRootV1, boundCombinations: [sealedCombo],
      });
      const legacyProv = loadTrustedXr30RuntimeMasterProvider(credDir, "legacy_default");
      assert.equal(legacyProv.master.layout.wgPrimaryInterface, "wg0");
      assert.equal(legacyProv.master.layout.wgProbeInterface, "wg1");
      assert.equal(legacyProv.master.layout.wgStandbyInterface, "wg2");

      // 2) Standard profile WITHOUT explicit wg0/wg_probe/wg1 layout (or with legacy wg1/wg2) MUST fail closed!
      const baseStdProfile = (suppRoot: string) => ({
        enabled: true as const,
        supplementStagingRoot: suppRoot,
        deviceLayout: {
          liveDnsVip: "10.199.11.53",
          liveGatewayIp: "192.168.50.1",
          fallbackGatewayIp: "192.0.2.1",
          clientTag: "std-recov-xr30",
          wanUpMbit: "21mbit",
        },
      });
      writeProviderFile("std_missing_layout", {
        manifestPath, manifestSha256: sha256(manifestText), stagingRoot: orderRootV1,
        boundCombinations: [sealedCombo], standardProfile: baseStdProfile(suppRootV1),
      });
      assert.throws(
        () => loadTrustedXr30RuntimeMasterProvider(credDir, "std_missing_layout"),
        (err) => err instanceof TrafficControlDomainError && err.code === "router_master_standard_wg_layout_mismatch",
      );
      writeProviderFile("std_legacy_wg2", {
        manifestPath, manifestSha256: sha256(manifestText), stagingRoot: orderRootV1,
        layout: { wgPrimaryInterface: "wg0", wgProbeInterface: "wg1", wgStandbyInterface: "wg2" },
        boundCombinations: [sealedCombo], standardProfile: baseStdProfile(suppRootV1),
      });
      assert.throws(
        () => loadTrustedXr30RuntimeMasterProvider(credDir, "std_legacy_wg2"),
        (err) => err instanceof TrafficControlDomainError && err.code === "router_master_standard_wg_layout_mismatch",
      );

      // 3) Valid V1 & V2 providers (explicit wg0/wg_probe/wg1) with isolated runtimeDir under /tmp -> /private/tmp.
      const rtDirV1 = join(shellWork, "rt-v1");
      const rtDirV2 = join(shellWork, "rt-v2");
      writeProviderFile("std_v1", {
        manifestPath, manifestSha256: sha256(manifestText), stagingRoot: orderRootV1,
        layout: { ...XR30_STANDARD_SAMPLE_WG_LAYOUT, runtimeDir: rtDirV1 },
        boundCombinations: [sealedCombo], standardProfile: baseStdProfile(suppRootV1),
      });
      writeProviderFile("std_v2", {
        manifestPath, manifestSha256: sha256(manifestText), stagingRoot: orderRootV2,
        layout: { ...XR30_STANDARD_SAMPLE_WG_LAYOUT, runtimeDir: rtDirV2 },
        boundCombinations: [sealedCombo], standardProfile: baseStdProfile(suppRootV2),
      });
      const provV1 = loadTrustedXr30RuntimeMasterProvider(credDir, "std_v1");
      const provV2 = loadTrustedXr30RuntimeMasterProvider(credDir, "std_v2");
      assert.notEqual(provV1.master.masterSha256, provV2.master.masterSha256);

      const pairOrder = async (suffix: string) => {
        const seeded = seedNormalBoundOrder(database, suffix, now, adminId);
        const rawToken = randomBytes(32).toString("hex");
        assignRouterDevice(database, seeded.accountId, sha256(rawToken), now, adminId);
        const claimed = await claimRouterDevice(
          database, prepareRouterDevicePreflightBundle, seeded.deliveryId, rawToken, () => now, { requireDeviceKeyPairing: true },
        );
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
        return { seeded, rawToken, claimed };
      };
      const orderA = await pairOrder("recA");
      const orderB = await pairOrder("recB");

      const makeApp = (provider: ReturnType<typeof loadTrustedXr30RuntimeMasterProvider>, clockMs: number) =>
        buildApp({
          trafficAdmin: {
            database, tokenHmacKeyring: TOKEN_KEYRING, encKeyring: TOKEN_KEYRING,
            deliveryEncKeyring: DELIVERY_KEYRING, csrfSigningKey: CSRF_KEY,
            allowLocalLoopback: true, noRemoteWrites: true, now: () => new Date(clockMs),
            routerOnboarding: {
              prepareDeviceBundle: prepareRouterDevicePreflightBundle,
              deviceKeyPairingEnabled: true,
              xr30RuntimeMasterProvider: provider,
              authorizeDeviceTransport: () => true,
            },
          },
        });

      const appV1 = makeApp(provV1, now.getTime());
      let oldStageSha = "";
      let oldCommit = "";
      let oldCoreBytes = new Map<string, Buffer>();

      try {
        const st1 = await appV1.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${orderA.seeded.accountId}/router-delivery/stage_master_config`,
          headers: adminHeaders,
          payload: { configurationVersion: orderA.seeded.configurationVersion },
        });
        assert.equal(st1.statusCode, 200, st1.body);
        oldStageSha = st1.json().stagedConfig.stageBundleSha256;
        oldCommit = st1.json().standardSupplement.orderBindingCommitment;

        const orderADirV1 = join(orderRootV1, resolveOrderStageSubdirName(orderA.seeded));
        oldCoreBytes = new Map(
          XR30_ALLOWED_STAGED_RELATIVE_PATHS.map((rel) => [rel, readFileSync(join(orderADirV1, rel))]),
        );
        const renderedCtlPath = join(orderADirV1, "bin/wg-roam-ctl.sh");
        const renderedWdPath = join(orderADirV1, "bin/wg-roam.sh");
        const renderedCtlText = readFileSync(renderedCtlPath, "utf8");
        const renderedWdText = readFileSync(renderedWdPath, "utf8");
        assert.equal(/\bwg2\b/.test(renderedCtlText), false);
        assert.equal(/\bwg2\b/.test(renderedWdText), false);
        assert.ok(renderedCtlText.includes("wg set wg0 "));
        assert.ok(renderedCtlText.includes("wg set wg_probe "));
        assert.ok(renderedCtlText.includes("wg set wg1 "));
        assert.ok(renderedWdText.includes("ping -I wg_probe"));
        assert.ok(renderedWdText.includes("ping -I wg0"));
        assert.ok(renderedWdText.includes("ping -I wg1"));

        // Confirm existing admitted order stays readable with unchanged configurationVersion at current ROUTER_BLUEPRINT_REVISION!
        const boundBefore = readBoundRouterPlan(database, orderA.seeded.accountId, now.getTime());
        assert.ok(boundBefore);
        assert.equal(boundBefore.plan.configurationVersion, orderA.seeded.configurationVersion);

        // 4) Focused synthetic shell verification of literal rendered ORIGINAL bin/wg-roam-ctl.sh:
        //    - Original template does NOT create runtimeDir itself (native Go creates /var/run/nsp-wg-roam 0700 first).
        //    - Once native prepares runtimeDir 0700, rendered script runs cleanly with exact wg0/wg_probe/wg1 and ZERO wg2!
        const stubBin = mkPrivateDir("nsp-recov-stub-");
        const callLog = join(shellWork, "calls.log");
        const writeStub = (name: string, body: string) => {
          const p = join(stubBin, name);
          writeFileSync(p, body, { mode: 0o700 });
          chmodSync(p, 0o700);
        };
        writeStub("wg", `#!/bin/sh\nprintf 'wg %s\\n' "$*" >> "${callLog}"\nexit 0\n`);
        writeStub("ip", `#!/bin/sh\nprintf 'ip %s\\n' "$*" >> "${callLog}"\nexit 0\n`);
        writeStub("nft", `#!/bin/sh\ncat >/dev/null\nprintf 'nft %s\\n' "$*" >> "${callLog}"\nexit 0\n`);
        writeStub("logger", `#!/bin/sh\nexit 0\n`);

        try {
          const shSyntax = await execFileAsync("/bin/sh", ["-n", renderedCtlPath]);
          assert.equal(shSyntax.exitCode, 0, shSyntax.stderr);
          const wdSyntax = await execFileAsync("/bin/sh", ["-n", renderedWdPath]);
          assert.equal(wdSyntax.exitCode, 0, wdSyntax.stderr);
          assert.equal(existsSync(rtDirV1), false);

          // 4a) Direct run WITHOUT native runtime dir creation fails & produces NO dir (original signed template unchanged).
          const missingDirRun = await execFileAsync("/bin/sh", [renderedCtlPath, "init"], {
            env: { PATH: `${stubBin}:/usr/bin:/bin` },
          });
          assert.notEqual(missingDirRun.exitCode, 0);
          assert.equal(existsSync(rtDirV1), false);

          // 4b) After native owner creates private 0700 runtime dir, rendered original wg-roam-ctl.sh init succeeds with wg0/wg_probe/wg1 & ZERO wg2!
          mkdirSync(rtDirV1, { mode: 0o700 });
          chmodSync(rtDirV1, 0o700);
          const ctlRun = await execFileAsync("/bin/sh", [renderedCtlPath, "init"], {
            env: { PATH: `${stubBin}:/usr/bin:/bin` },
          });
          assert.equal(ctlRun.exitCode, 0, `${ctlRun.stdout} ${ctlRun.stderr}`);
          assert.equal(lstatSync(rtDirV1).mode & 0o777, 0o700);
          assert.equal(existsSync(join(rtDirV1, "wg-roam-ctl.lock")), true);
          const callsText = readFileSync(callLog, "utf8");
          assert.ok(callsText.includes("wg set wg0 peer "));
          assert.ok(callsText.includes("wg set wg_probe peer "));
          assert.ok(callsText.includes("wg set wg1 peer "));
          assert.ok(callsText.includes("ip -4 route replace default dev wg0 metric 10 table 100"));
          assert.equal(/\bwg2\b/.test(callsText), false);
        } finally {
          rmSync(stubBin, { recursive: true, force: true });
        }

        // 5) Fetch V1 core + supplement for Order A and submit BOTH authenticated `failed_reverted` ACKs.
        const cFetchA = await appV1.inject({
          method: "POST", url: `/api/router-deliveries/${orderA.seeded.deliveryId}/staged-bundle`,
          headers: { authorization: `Bearer ${orderA.rawToken}` },
        });
        assert.equal(cFetchA.statusCode, 200);
        const sFetchA = await appV1.inject({
          method: "POST", url: `/api/router-deliveries/${orderA.seeded.deliveryId}/standard-bundle`,
          headers: { authorization: `Bearer ${orderA.rawToken}` },
        });
        assert.equal(sFetchA.statusCode, 200);
        const cAckFailA = await appV1.inject({
          method: "POST", url: `/api/router-deliveries/${orderA.seeded.deliveryId}/staged-ack`,
          headers: { authorization: `Bearer ${orderA.rawToken}` },
          payload: {
            deviceId: orderA.claimed.deviceId, generation: orderA.seeded.generation,
            configurationVersion: orderA.seeded.configurationVersion,
            stageBundleSha256: cFetchA.json().stageBundleSha256,
            deliveryNonce: cFetchA.json().deliveryNonce,
            outcome: "failed_reverted", fileDigests: {}, systemUntouched: true,
            rolledBack: true, evidenceOrigin: "openwrt_host", failureCode: "init_wg_roam_ctl_failed",
          },
        });
        assert.equal(cAckFailA.statusCode, 200, cAckFailA.body);
        const sAckFailA = await appV1.inject({
          method: "POST", url: `/api/router-deliveries/${orderA.seeded.deliveryId}/standard-ack`,
          headers: { authorization: `Bearer ${orderA.rawToken}` },
          payload: {
            deviceId: orderA.claimed.deviceId, generation: orderA.seeded.generation,
            configurationVersion: orderA.seeded.configurationVersion,
            stageBundleSha256: cFetchA.json().stageBundleSha256,
            supplementBundleSha256: sFetchA.json().supplementBundleSha256,
            orderBindingCommitment: sFetchA.json().orderBindingCommitment,
            deliveryNonce: sFetchA.json().deliveryNonce,
            outcome: "failed_reverted", supplementFileDigests: {},
            bootAutonomousWithoutMac: false, protectedPathsUntouched: true, tailscaleAndNftUntouched: true,
            localSecretsPresence: { wgKeysPresent: true, wlanPskPresent: true, alertWebhookPresent: false },
            pendingLocalSecretFunctions: [], enabledOwnedServices: [],
            rolledBack: true, evidenceOrigin: "openwrt_host", failureCode: "init_wg_roam_ctl_failed",
          },
        });
        assert.equal(sAckFailA.statusCode, 200, sAckFailA.body);

        // Re-staging the EXACT same failed V1 digest MUST fail closed!
        const retrySameDigest = await appV1.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${orderA.seeded.accountId}/router-delivery/stage_master_config`,
          headers: adminHeaders,
          payload: { configurationVersion: orderA.seeded.configurationVersion },
        });
        assert.equal(retrySameDigest.statusCode, 409);
        assert.equal(retrySameDigest.json().error.code, "router_staged_retry_requires_fresh_bundle_digest");

        // Order B: report unverified `apply_failed` (rolledBack: false) -> MUST refuse retry even with fresh V2 digest!
        const stB1 = await appV1.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${orderB.seeded.accountId}/router-delivery/stage_master_config`,
          headers: adminHeaders,
          payload: { configurationVersion: orderB.seeded.configurationVersion },
        });
        assert.equal(stB1.statusCode, 200);
        const cFetchB = await appV1.inject({
          method: "POST", url: `/api/router-deliveries/${orderB.seeded.deliveryId}/staged-bundle`,
          headers: { authorization: `Bearer ${orderB.rawToken}` },
        });
        const cAckUnverB = await appV1.inject({
          method: "POST", url: `/api/router-deliveries/${orderB.seeded.deliveryId}/staged-ack`,
          headers: { authorization: `Bearer ${orderB.rawToken}` },
          payload: {
            deviceId: orderB.claimed.deviceId, generation: orderB.seeded.generation,
            configurationVersion: orderB.seeded.configurationVersion,
            stageBundleSha256: cFetchB.json().stageBundleSha256,
            deliveryNonce: cFetchB.json().deliveryNonce,
            outcome: "apply_failed", fileDigests: {}, systemUntouched: false,
            rolledBack: false, evidenceOrigin: "openwrt_host", failureCode: "rollback_unverified",
          },
        });
        assert.equal(cAckUnverB.statusCode, 200);
      } finally {
        await appV1.close();
      }

      // 6) Restart isolated Auth with V2 empty staging roots + fresh master ->
      //    Order A (verified failed_reverted) queues fresh digest while preserving old ACK history & V1 dirs;
      //    Order B (unverified apply_failed) is REFUSED fail-closed!
      const appV2 = makeApp(provV2, now.getTime() + 60_000);
      try {
        const retryB = await appV2.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${orderB.seeded.accountId}/router-delivery/stage_master_config`,
          headers: adminHeaders,
          payload: { configurationVersion: orderB.seeded.configurationVersion },
        });
        assert.equal(retryB.statusCode, 409);
        assert.equal(retryB.json().error.code, "router_staged_retry_requires_verified_rollback");

        const retryA = await appV2.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${orderA.seeded.accountId}/router-delivery/stage_master_config`,
          headers: adminHeaders,
          payload: { configurationVersion: orderA.seeded.configurationVersion },
        });
        assert.equal(retryA.statusCode, 200, retryA.body);
        const bodyA = retryA.json();
        assert.notEqual(bodyA.stagedConfig.stageBundleSha256, oldStageSha);
        assert.notEqual(bodyA.standardSupplement.orderBindingCommitment, oldCommit);
        assert.equal(bodyA.delivery.cloneInstall.stagedDelivery.status, "queued");
        assert.equal(bodyA.delivery.cloneInstall.standardSample.status, "queued");
        assert.equal(bodyA.delivery.activatedAt, null);

        // Confirm same order remains verifiable at unchanged ROUTER_BLUEPRINT_REVISION (same configurationVersion)!
        const boundAfter = readBoundRouterPlan(database, orderA.seeded.accountId, now.getTime() + 60_000);
        assert.ok(boundAfter);
        assert.equal(boundAfter.plan.configurationVersion, orderA.seeded.configurationVersion);

        // Confirm old V1 staging directory stayed 100% byte-for-byte immutable!
        const orderADirV1 = join(orderRootV1, resolveOrderStageSubdirName(orderA.seeded));
        for (const [rel, expectedBuf] of oldCoreBytes) {
          assert.deepEqual(readFileSync(join(orderADirV1, rel)), expectedBuf);
        }

        // Confirm prior `failed_reverted` ACK history is STILL preserved in append-only traffic_control_events!
        const historyRows = database
          .prepare(`SELECT details_json FROM traffic_control_events WHERE account_id = ? AND event_type = 'router_delivery_internal' ORDER BY id ASC`)
          .all(orderA.seeded.accountId) as { readonly details_json: string }[];
        assert.ok(historyRows.some((r) => r.details_json.includes('"status":"failed_reverted"') && r.details_json.includes(oldStageSha)));
        assert.ok(historyRows[historyRows.length - 1]!.details_json.includes(`"previousStageBundleSha256":"${oldStageSha}"`));
      } finally {
        await appV2.close();
      }
    } finally {
      rmSync(credDir, { recursive: true, force: true });
      rmSync(orderRootV1, { recursive: true, force: true });
      rmSync(suppRootV1, { recursive: true, force: true });
      rmSync(orderRootV2, { recursive: true, force: true });
      rmSync(suppRootV2, { recursive: true, force: true });
      rmSync(shellWork, { recursive: true, force: true });
    }
  });
});
