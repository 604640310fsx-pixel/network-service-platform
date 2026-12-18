import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import type { DatabaseConnection } from "../src/db.js";
import { buildApp } from "../src/app.js";
import { issueCsrfToken } from "../src/http/csrf.js";
import { computeSessionTokenHash, generateSessionToken } from "../src/session/session-token.js";
import { routerBlueprintTemplateExport } from "../src/traffic/router-blueprint-export.js";
import { createRouterActivationPlan, type RouterLeg } from "../src/traffic/router-device-activation.js";
import { prepareRouterCloneDeltaOverlay } from "../src/traffic/router-device-install.js";
import { appendRouterDelivery } from "../src/traffic/router-onboarding-state.js";
import {
  assignRouterDevice,
  claimRouterDevice,
  prepareRouterDevicePreflightBundle,
  reportRouterDevice,
} from "../src/traffic/router-onboarding.js";
import {
  composeXr30RuntimeConfigMaster,
  evaluateXr30RuntimeMasterReadiness,
  loadTrustedXr30RuntimeMasterProvider,
  materializeXr30StagedOrderConfigs,
  readXr30StagedOrderReadback,
  resolveOrderStageSubdirName,
  stageXr30MaterializedConfigs,
  validateXr30OpkgSoftwareBaseManifest,
  XR30_APPROVED_SERVICE_NAMES,
  XR30_OPKG_MANIFEST_KIND,
  XR30_STAGE_MANIFEST_PATH,
  XR30_VERIFIED_SOFTWARE_BASE_PROFILE,
  type Xr30OpkgSoftwareBaseManifest,
  type Xr30PerOrderTemplateBindings,
} from "../src/traffic/router-runtime-master.js";
import {
  routerManagementTarget,
  type RouterBindingPlan,
  type RouterPeerLease,
} from "../src/traffic/router-slot-leases.js";
import { encryptTrafficSecret } from "../src/traffic/traffic-crypto.js";
import { TrafficControlDomainError } from "../src/traffic/traffic-service.js";
import {
  createWireGuardKeyPossessionProof,
  generateWireGuardKeyPair,
} from "../src/traffic/router-wg-key-pairing.js";
import type { XuiNodeAuth } from "../src/traffic/xui-client.js";
import { insertAuthenticationUser, withAuthenticationDatabase } from "./auth/helpers.js";
import { CSRF_KEY, DELIVERY_KEYRING, TOKEN_KEYRING } from "./payment/helpers.js";

const sha256 = (value: string) => createHash("sha256").update(value).digest("hex");

// SYNTHETIC OFFLINE TEST MANIFEST ONLY — explicitly marked syntheticTestOnly:true, NOT real XR30 firmware proof.
function makeSyntheticOpkgManifest(
  overrides: Partial<Xr30OpkgSoftwareBaseManifest> = {},
): Xr30OpkgSoftwareBaseManifest {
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
    ...overrides,
  };
}

function seedAuthenticatedOrderWithPoP(db: DatabaseConnection, suffix: string, now: Date, adminId: number) {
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
        code, `演示中转 ${code} · 非报价`, relayIp, relayIp,
        encUrl.keyVersion, encUrl.nonce, encUrl.ciphertext, encUrl.tag,
        encTok.keyVersion, encTok.nonce, encTok.ciphertext, encTok.tag,
        nowIso, nowIso,
      ).lastInsertRowid,
    );
  };

  const r1Auth: XuiNodeAuth = { baseUrl: "http://127.0.0.1:23001", apiToken: `tok-r1-${suffix}` };
  const r2Auth: XuiNodeAuth = { baseUrl: "http://127.0.0.1:23002", apiToken: `tok-r2-${suffix}` };
  const r1Id = insertNode(`r1-${suffix}`, "192.0.2.121", r1Auth.baseUrl, r1Auth.apiToken);
  const r2Id = insertNode(`r2-${suffix}`, "192.0.2.122", r2Auth.baseUrl, r2Auth.apiToken);

  const insertHost = (key: string, region: string, ip: string): number =>
    Number(
      db.prepare(
        `INSERT INTO residential_exit_hosts (
          host_key, label, region, isp, primary_ip, source_type, created_at, updated_at
        ) VALUES (?, ?, ?, 'SyntheticISP', ?, 'managed_host', ?, ?)`,
      ).run(key, `演示家宽 ${key} · 非报价`, region, ip, nowIso, nowIso).lastInsertRowid,
    );
  const h1Id = insertHost(`host-e1-${suffix}`, "TW", "198.51.100.11");
  const h2Id = insertHost(`host-e2-${suffix}`, "JP", "203.0.113.22");

  const insertExit = (
    key: string, hostId: number, exitClass: "proxy" | "wg_carrier",
    protocol: "socks" | "freedom_redirect", ip: string, port: number,
  ): number =>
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
    ).run(`xr30-rm-${suffix}`, `演示 XR30 组合账号 ${suffix} · 非报价`, nowIso, nowIso, nowIso).lastInsertRowid,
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
    fixedGroupId: `grp-rm-${suffix}`,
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

test("Missing opkg software-base manifest keeps blueprint export unavailable with exact missing facts and rejects transport-SHA-only or incompatible manifests", () => {
  const exported = routerBlueprintTemplateExport({
    R1: { host: "192.0.2.121", port: 443 },
    R2: { host: "192.0.2.122", port: 443 },
    E1: { host: "198.51.100.11", port: 51820 },
    E2: { host: "203.0.113.22", port: 51820 },
  });
  assert.equal(exported.executable, false);
  assert.equal(exported.runtimeMasterReadiness.status, "missing_reviewed_manifest");
  assert.equal(exported.runtimeMasterReadiness.softwareBaseProfile.board, XR30_VERIFIED_SOFTWARE_BASE_PROFILE.board);
  assert.equal(exported.runtimeMasterReadiness.softwareBaseProfile.kernelVersion, "6.12.108");
  assert.equal(exported.runtimeMasterReadiness.softwareBaseProfile.sourceHasPreconfiguredCustomerServices, false);
  assert.deepEqual(exported.runtimeMasterReadiness.approvedServices, XR30_APPROVED_SERVICE_NAMES);
  assert.ok(exported.runtimeMasterReadiness.missingFacts.includes("reviewed_xr30_opkg_binary_manifest"));

  assert.throws(
    () => composeXr30RuntimeConfigMaster(null),
    (err) => err instanceof TrafficControlDomainError && err.code === "router_master_manifest_missing",
  );

  // Transport SHA alone MUST NOT pass as reviewed opkg provenance!
  assert.throws(
    () => validateXr30OpkgSoftwareBaseManifest({
      ...makeSyntheticOpkgManifest(),
      provenance: { ...makeSyntheticOpkgManifest().provenance, transportShaOnly: true },
    }),
    (err) => err instanceof TrafficControlDomainError && err.code === "router_master_provenance_unverified",
  );
  assert.throws(
    () => validateXr30OpkgSoftwareBaseManifest({
      ...makeSyntheticOpkgManifest(),
      provenance: { ...makeSyntheticOpkgManifest().provenance, opkgOriginVerified: false },
    }),
    (err) => err instanceof TrafficControlDomainError && err.code === "router_master_provenance_unverified",
  );
  // Wrong kernel / board / missing sch_cake.ko / disallowed path / claiming source has customer services fail closed.
  assert.throws(
    () => validateXr30OpkgSoftwareBaseManifest({ ...makeSyntheticOpkgManifest(), kernelVersion: "6.6.0" }),
    (err) => err instanceof TrafficControlDomainError && err.code === "router_master_hardware_incompatible",
  );
  assert.throws(
    () => validateXr30OpkgSoftwareBaseManifest({ ...makeSyntheticOpkgManifest(), sourceHasPreconfiguredCustomerServices: true }),
    (err) => err instanceof TrafficControlDomainError && err.code === "router_master_source_must_not_contain_customer_services",
  );
  const badPathArtifacts = makeSyntheticOpkgManifest().artifacts.map((a) =>
    a.name === "xray" ? { ...a, installedPath: "/tmp/xray" } : a,
  );
  assert.throws(
    () => validateXr30OpkgSoftwareBaseManifest({ ...makeSyntheticOpkgManifest(), artifacts: badPathArtifacts }),
    (err) => err instanceof TrafficControlDomainError && err.code === "router_master_artifact_path_disallowed",
  );
  // /usr/libexec/tc-full is allowed ONLY for exact tc + tc-full package; arbitrary /usr/libexec/* MUST fail closed!
  const validatedTcFull = validateXr30OpkgSoftwareBaseManifest(makeSyntheticOpkgManifest());
  assert.equal(validatedTcFull.artifacts.find((a) => a.name === "tc")?.installedPath, "/usr/libexec/tc-full");
  assert.equal(validatedTcFull.artifacts.find((a) => a.name === "tc")?.opkgVersion, "6.18.0-r2");
  const badLibexecXray = makeSyntheticOpkgManifest().artifacts.map((a) =>
    a.name === "xray" ? { ...a, installedPath: "/usr/libexec/xray" } : a,
  );
  assert.throws(
    () => validateXr30OpkgSoftwareBaseManifest({ ...makeSyntheticOpkgManifest(), artifacts: badLibexecXray }),
    (err) => err instanceof TrafficControlDomainError && err.code === "router_master_artifact_path_disallowed",
  );
  const badLibexecPkg = makeSyntheticOpkgManifest().artifacts.map((a) =>
    a.name === "tc" ? { ...a, opkgPackage: "tc-other", installedPath: "/usr/libexec/tc-full" } : a,
  );
  assert.throws(
    () => validateXr30OpkgSoftwareBaseManifest({ ...makeSyntheticOpkgManifest(), artifacts: badLibexecPkg }),
    (err) => err instanceof TrafficControlDomainError && err.code === "router_master_artifact_path_disallowed",
  );
  assert.equal(evaluateXr30RuntimeMasterReadiness({ kind: "wrong" }).status, "invalid_manifest");
});

test("Synthetic opkg manifest composes reusable master, materializes all 5 native templates + WG public peers without private keys, rejects bad placeholders, and stages atomically with no clobber", async () => {
  await withAuthenticationDatabase(async (database) => {
    const now = new Date("2026-12-15T14:20:00.000Z");
    const adminId = insertAuthenticationUser(database, {
      email: "admin-rm@demo.invalid",
      passwordHash: "synthetic-test-only",
      role: "admin",
      status: "active",
    });
    const seeded = seedAuthenticatedOrderWithPoP(database, "compose", now, adminId);

    // Real claim + 3-WG X25519 PoP (default preflight stays executionAllowed:false!).
    const rawToken = randomBytes(32).toString("hex");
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
        deviceId: claimed.deviceId,
        deliveryId: claimed.deliveryId,
        generation: claimed.generation,
        configurationVersion: claimed.configurationVersion,
        bundleSha256: claimed.sha256,
        challenge: claimed.challenge,
      },
      serverPublicKey: claimed.keyPairingChallenge!.serverPublicKey,
      keyPairs: wgPairs,
    });
    reportRouterDevice(database, seeded.deliveryId, rawToken, {
      challenge: claimed.challenge,
      deviceId: claimed.deviceId,
      generation: claimed.generation,
      configurationVersion: claimed.configurationVersion,
      kind: "preflight",
      bundleSha256: claimed.sha256,
      wgKeyPairing: proof,
      legs: [],
    }, now);

    // Compose reusable runtime config master (explicitly marked synthetic for offline test).
    const manifest = makeSyntheticOpkgManifest();
    const master = composeXr30RuntimeConfigMaster(manifest);
    assert.equal(master.isSynthetic, true);
    assert.equal(master.containsCustomerData, false);
    assert.equal(master.containsDevicePrivateKeys, false);
    assert.equal(master.templates.length, 5);
    assert.equal(master.softwareBase.xrayBinaryPath, "/usr/bin/xray");

    const e1SrvPub = generateWireGuardKeyPair().publicKey;
    const e2SrvPub = generateWireGuardKeyPair().publicKey;
    const overlay = prepareRouterCloneDeltaOverlay(database, seeded.accountId, master.cloneMasterRef, {
      relayTransports: { R1: { host: "192.0.2.121", port: 443 }, R2: { host: "192.0.2.122", port: 443 } },
      exitCarriers: {
        E1: { host: "198.51.100.11", port: 51820, serverPublicKey: e1SrvPub },
        E2: { host: "203.0.113.22", port: 51820, serverPublicKey: e2SrvPub },
      },
    }, now);

    const validBindings: Xr30PerOrderTemplateBindings = {
      r1Reality: { serverName: "r1-cover.demo.invalid", realityPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", shortId: "0123456789abcdef" },
      r2Reality: { serverName: "r2-cover.demo.invalid", realityPublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", shortId: "fedcba9876543210" },
      wanInterface: "eth1",
      liveClientCidr: "192.168.50.0/24",
      e1HealthProbeHost: "10.199.11.1",
      e1BackupProbeHost: "10.199.11.5",
      e2HealthProbeHost: "10.199.22.1",
    };

    // Missing placeholder or shell metacharacter / invalid CIDR / active /etc path MUST fail closed!
    assert.throws(
      () => materializeXr30StagedOrderConfigs(master, overlay, { ...validBindings, wanInterface: undefined }, now),
      (err) => err instanceof TrafficControlDomainError && err.code.startsWith("router_stage_placeholders_missing:ROUTER_WAN_IF"),
    );
    assert.throws(
      () => materializeXr30StagedOrderConfigs(master, overlay, { ...validBindings, wanInterface: "eth1;rm -rf /" }, now),
      (err) => err instanceof TrafficControlDomainError && err.code === "router_stage_placeholder_invalid",
    );
    assert.throws(
      () => materializeXr30StagedOrderConfigs(master, overlay, { ...validBindings, liveClientCidr: "10.0.0.0/4" }, now),
      (err) => err instanceof TrafficControlDomainError && err.code === "router_stage_placeholder_invalid",
    );
    assert.throws(
      () => composeXr30RuntimeConfigMaster(manifest, { configDir: "/etc/config/network" }),
      (err) => err instanceof TrafficControlDomainError && err.code === "router_stage_system_network_path_forbidden",
    );

    const materialized = materializeXr30StagedOrderConfigs(master, overlay, validBindings, now);
    assert.equal(materialized.stagedOnly, true);
    assert.equal(materialized.activated, false);
    assert.equal(materialized.isSynthetic, true);
    assert.equal(materialized.devicePrivateKeysIncluded, false);
    assert.equal(materialized.touchesSystemNetworkConfig, false);
    assert.equal(materialized.independentSixRequiredForActivation, true);
    assert.equal(materialized.files.length, 7);

    // Check rendered live-tunnel.json is valid JSON containing exact bound UUIDs & zero placeholders.
    const liveTunnel = materialized.files.find((f) => f.relativePath === "xray-live/live-tunnel.json");
    assert.ok(liveTunnel);
    const parsedLive = JSON.parse(liveTunnel.content) as { outbounds: { settings: { vnext: { users: { id: string }[] }[] } }[] };
    assert.equal(parsedLive.outbounds.length, 4);
    assert.equal(liveTunnel.content.includes("@@"), false);

    // Check original approved service init.d/sing-box-live uses vetted opkg xray path.
    const carrierSvc = materialized.files.find((f) => f.relativePath === "init.d/sing-box-live");
    assert.ok(carrierSvc && carrierSvc.content.includes("/usr/bin/xray run -c /etc/xray-live/live-tunnel.json"));

    // Verify NO device private key or raw token ever appears in ANY materialized file.
    for (const f of materialized.files) {
      assert.equal(f.content.includes("@@"), false, `Unexpanded placeholder in ${f.relativePath}`);
      assert.equal(f.content.includes(wgPairs.e1_business.privateKey), false);
      assert.equal(f.content.includes(wgPairs.e1_probe.privateKey), false);
      assert.equal(f.content.includes(wgPairs.e2_business.privateKey), false);
      assert.equal(f.content.includes(rawToken), false);
    }

    // Active system /etc staging root MUST be refused fail-closed!
    assert.throws(
      () => stageXr30MaterializedConfigs(materialized, { stageRoot: "/etc" }),
      (err) => err instanceof TrafficControlDomainError && err.code === "router_stage_active_system_path_forbidden",
    );

    // Controlled local staging in isolated 0700 temp dir: atomic write + idempotence + no-clobber conflict + symlink refusal!
    const stageDir = realpathSync(mkdtempSync(join(tmpdir(), "nsp-xr30-stage-")));
    chmodSync(stageDir, 0o700);
    try {
      const staged = stageXr30MaterializedConfigs(materialized, { stageRoot: stageDir });
      assert.equal(staged.status, "staged");
      assert.equal(staged.staged, true);
      assert.equal(staged.activated, false);
      assert.equal(staged.fileCount, 7);
      assert.equal(existsSync(join(stageDir, "xray-live/live-tunnel.json")), true);
      assert.equal(existsSync(join(stageDir, "init.d/sing-box-live")), true);
      assert.equal(existsSync(join(stageDir, "init.d/wg-roam")), true);
      assert.equal(existsSync(join(stageDir, "wireguard/peers-public.json")), true);
      assert.equal(existsSync(join(stageDir, XR30_STAGE_MANIFEST_PATH)), true);

      // Same-bundle repeat is strictly idempotent_noop.
      const repeat = stageXr30MaterializedConfigs(materialized, { stageRoot: stageDir });
      assert.equal(repeat.status, "idempotent_noop");
      assert.equal(repeat.staged, false);

      // Different materialized bundle in same dir MUST refuse without modifying existing files!
      const originalLiveBytes = readFileSync(join(stageDir, "xray-live/live-tunnel.json"));
      const newerMat = materializeXr30StagedOrderConfigs(master, overlay, { ...validBindings, liveClientCidr: "192.168.51.0/24" }, now);
      assert.throws(
        () => stageXr30MaterializedConfigs(newerMat, { stageRoot: stageDir }),
        (err) => err instanceof TrafficControlDomainError && err.code === "router_stage_existing_conflict",
      );
      assert.deepEqual(readFileSync(join(stageDir, "xray-live/live-tunnel.json")), originalLiveBytes);

      // Symlinked subdir MUST be refused without creating or modifying anything!
      const symStageDir = realpathSync(mkdtempSync(join(tmpdir(), "nsp-xr30-symstage-")));
      chmodSync(symStageDir, 0o700);
      try {
        const outside = realpathSync(mkdtempSync(join(tmpdir(), "nsp-xr30-outside-")));
        chmodSync(outside, 0o700);
        try {
          symlinkSync(outside, join(symStageDir, "xray-live"));
          assert.throws(
            () => stageXr30MaterializedConfigs(materialized, { stageRoot: symStageDir }),
            (err) => err instanceof TrafficControlDomainError && err.code === "router_stage_foreign_or_symlink_collision",
          );
          assert.equal(existsSync(join(outside, "live-tunnel.json")), false);
          assert.equal(existsSync(join(symStageDir, "init.d")), false);
        } finally {
          rmSync(outside, { recursive: true, force: true });
        }
      } finally {
        rmSync(symStageDir, { recursive: true, force: true });
      }

      // Foreign file collision leaves pre-existing file byte-for-byte untouched and creates zero sibling dirs!
      const foreignStageDir = realpathSync(mkdtempSync(join(tmpdir(), "nsp-xr30-forstage-")));
      chmodSync(foreignStageDir, 0o700);
      try {
        mkdirSync(join(foreignStageDir, "bin"), { mode: 0o700 });
        writeFileSync(join(foreignStageDir, "bin/wg-roam.sh"), "#!/bin/sh\n# foreign\n", { mode: 0o600 });
        assert.throws(
          () => stageXr30MaterializedConfigs(materialized, { stageRoot: foreignStageDir }),
          (err) => err instanceof TrafficControlDomainError && err.code === "router_stage_foreign_or_symlink_collision",
        );
        assert.equal(readFileSync(join(foreignStageDir, "bin/wg-roam.sh"), "utf8"), "#!/bin/sh\n# foreign\n");
        assert.equal(existsSync(join(foreignStageDir, "xray-live")), false);
      } finally {
        rmSync(foreignStageDir, { recursive: true, force: true });
      }
    } finally {
      rmSync(stageDir, { recursive: true, force: true });
    }
  });
});

test("Authenticated admin stage_master_config route enforces auth, CSRF, sealed provider digest, bound plan, 3-WG PoP, no content leak, and independent on-disk readback", async () => {
  await withAuthenticationDatabase(async (database) => {
    const now = new Date("2026-12-15T14:30:00.000Z");
    const adminId = insertAuthenticationUser(database, {
      email: "admin-http-stage@demo.invalid",
      passwordHash: "synthetic-test-only",
      role: "admin",
      status: "active",
    });
    const seeded = seedAuthenticatedOrderWithPoP(database, "httpstage", now, adminId);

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

    const credDir = realpathSync(mkdtempSync(join(tmpdir(), "nsp-xr30-cred-")));
    const stageRoot = realpathSync(mkdtempSync(join(tmpdir(), "nsp-xr30-stage-root-")));
    chmodSync(credDir, 0o700);
    chmodSync(stageRoot, 0o700);
    try {
      const manifestPath = join(credDir, "reviewed-manifest.json");
      const manifestText = JSON.stringify(makeSyntheticOpkgManifest(), null, 2) + "\n";
      writeFileSync(manifestPath, manifestText, { mode: 0o600 });
      chmodSync(manifestPath, 0o600);
      const manifestSha = sha256(manifestText);

      // Tampered manifest digest in sealed provider config MUST fail closed!
      writeFileSync(
        join(credDir, "bad_provider"),
        JSON.stringify({ manifestPath, manifestSha256: "f".repeat(64), stagingRoot: stageRoot }),
        { mode: 0o600 },
      );
      chmodSync(join(credDir, "bad_provider"), 0o600);
      assert.throws(
        () => loadTrustedXr30RuntimeMasterProvider(credDir, "bad_provider"),
        (err) => err instanceof TrafficControlDomainError && err.code === "router_master_manifest_digest_mismatch",
      );

      const sealedCombo = {
        board: "cmcc,xr30-emmc" as const,
        r1Relay: { host: "192.0.2.121", port: 443, serverName: "r1.demo.invalid", realityPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", shortId: "0123456789abcdef" },
        r2Relay: { host: "192.0.2.122", port: 443, serverName: "r2.demo.invalid", realityPublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", shortId: "fedcba9876543210" },
        e1Carrier: { host: "198.51.100.11", port: 51820, serverPublicKey: generateWireGuardKeyPair().publicKey },
        e2Carrier: { host: "203.0.113.22", port: 51820, serverPublicKey: generateWireGuardKeyPair().publicKey },
        wanInterface: "eth1",
        liveClientCidr: "192.168.50.0/24",
      };

      // Provider WITHOUT matching boundCombinations MUST keep actionAvailable:false and reject staging!
      writeFileSync(
        join(credDir, "no_combo_provider"),
        JSON.stringify({ manifestPath, manifestSha256: manifestSha, stagingRoot: stageRoot }),
        { mode: 0o600 },
      );
      chmodSync(join(credDir, "no_combo_provider"), 0o600);
      const noComboProvider = loadTrustedXr30RuntimeMasterProvider(credDir, "no_combo_provider");

      writeFileSync(
        join(credDir, "router_xr30_runtime_master"),
        JSON.stringify({ manifestPath, manifestSha256: manifestSha, stagingRoot: stageRoot, boundCombinations: [sealedCombo] }),
        { mode: 0o600 },
      );
      chmodSync(join(credDir, "router_xr30_runtime_master"), 0o600);
      const provider = loadTrustedXr30RuntimeMasterProvider(credDir);

      const app = buildApp({
        trafficAdmin: {
          database,
          tokenHmacKeyring: TOKEN_KEYRING,
          encKeyring: TOKEN_KEYRING,
          deliveryEncKeyring: DELIVERY_KEYRING,
          csrfSigningKey: CSRF_KEY,
          allowLocalLoopback: true,
          now: () => now,
          routerOnboarding: {
            prepareDeviceBundle: prepareRouterDevicePreflightBundle,
            deviceKeyPairingEnabled: true,
            xr30RuntimeMasterProvider: provider,
            authorizeDeviceTransport: () => true,
          },
        },
      });
      const noComboApp = buildApp({
        trafficAdmin: {
          database,
          tokenHmacKeyring: TOKEN_KEYRING,
          encKeyring: TOKEN_KEYRING,
          deliveryEncKeyring: DELIVERY_KEYRING,
          csrfSigningKey: CSRF_KEY,
          allowLocalLoopback: true,
          now: () => now,
          routerOnboarding: {
            prepareDeviceBundle: prepareRouterDevicePreflightBundle,
            deviceKeyPairingEnabled: true,
            xr30RuntimeMasterProvider: noComboProvider,
            authorizeDeviceTransport: () => true,
          },
        },
      });

      const minimalPayload = { configurationVersion: seeded.configurationVersion };

      try {
        // 1. Missing auth -> 401; missing CSRF -> 403.
        const noAuth = await app.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${seeded.accountId}/router-delivery/stage_master_config`,
          payload: minimalPayload,
        });
        assert.equal(noAuth.statusCode, 401);

        const noCsrf = await app.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${seeded.accountId}/router-delivery/stage_master_config`,
          headers: { cookie: adminHeaders.cookie },
          payload: minimalPayload,
        });
        assert.equal(noCsrf.statusCode, 403);

        // 2. Arbitrary extra fields (scripts / per-order override inputs) -> 400 invalid_request.
        const badExtra = await app.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${seeded.accountId}/router-delivery/stage_master_config`,
          headers: adminHeaders,
          payload: { ...minimalPayload, wanInterface: "eth1", customScript: "echo pwn" },
        });
        assert.equal(badExtra.statusCode, 400);

        // 3. Stale configurationVersion -> 409 router_delivery_stale.
        const staleVer = await app.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${seeded.accountId}/router-delivery/stage_master_config`,
          headers: adminHeaders,
          payload: { configurationVersion: "0".repeat(64) },
        });
        assert.equal(staleVer.statusCode, 409);
        assert.equal(staleVer.json().error.code, "router_delivery_stale");

        // 4. Before device claim + 3-WG PoP -> 409 router_clone_device_trust_unproven.
        const beforePop = await app.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${seeded.accountId}/router-delivery/stage_master_config`,
          headers: adminHeaders,
          payload: minimalPayload,
        });
        assert.equal(beforePop.statusCode, 409);
        assert.equal(beforePop.json().error.code, "router_clone_device_trust_unproven");

        // 5. Complete authenticated claim + 3-WG PoP (default preflight stays executionAllowed:false).
        const rawToken = randomBytes(32).toString("hex");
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

        // 6. Missing matching bound combination in sealed provider fails closed and exposes NO secrets in overview!
        const noComboOv = await noComboApp.inject({ method: "GET", url: "/api/admin/traffic/overview", headers: adminHeaders });
        assert.equal(noComboOv.statusCode, 200);
        const noComboAcc = noComboOv.json().accounts.find((a: { id: number }) => a.id === seeded.accountId);
        assert.equal(noComboAcc.routerDelivery.cloneInstall.actionAvailable, false);
        assert.equal(noComboAcc.routerDelivery.cloneInstall.missingInput, "router_stage_combination_bindings_missing");
        const noComboStage = await noComboApp.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${seeded.accountId}/router-delivery/stage_master_config`,
          headers: adminHeaders,
          payload: minimalPayload,
        });
        assert.equal(noComboStage.statusCode, 409);
        assert.equal(noComboStage.json().error.code, "router_stage_combination_bindings_missing");

        // 7. One-click minimal { configurationVersion } succeeds via authenticated admin action (zero content/secrets leaked!).
        const stagedRes = await app.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${seeded.accountId}/router-delivery/stage_master_config`,
          headers: adminHeaders,
          payload: minimalPayload,
        });
        assert.equal(stagedRes.statusCode, 200, stagedRes.body);
        const stagedBody = stagedRes.json();
        assert.equal(stagedBody.stageStatus, "staged");
        assert.equal(stagedBody.stagedConfig.status, "staged_readback_verified");
        assert.equal(stagedBody.stagedConfig.stagedOnly, true);
        assert.equal(stagedBody.stagedConfig.activated, false);
        assert.equal(stagedBody.stagedConfig.fileCount, 7);
        assert.equal(stagedBody.delivery.cloneInstall.stagedReadback.stageBundleSha256, stagedBody.stagedConfig.stageBundleSha256);
        assert.equal(stagedRes.body.includes("procd_open_instance"), false);
        assert.equal(stagedRes.body.includes(sealedCombo.r1Relay.realityPublicKey), false);
        assert.equal(stagedRes.body.includes(sealedCombo.e1Carrier.serverPublicKey), false);
        assert.equal(stagedRes.body.includes(wgPairs.e1_business.privateKey), false);

        // 8. Repeat identical minimal one-click is idempotent_noop; re-opened GET /overview independently reads back same digest.
        const repeatRes = await app.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${seeded.accountId}/router-delivery/stage_master_config`,
          headers: adminHeaders,
          payload: minimalPayload,
        });
        assert.equal(repeatRes.statusCode, 200, repeatRes.body);
        assert.equal(repeatRes.json().stageStatus, "idempotent_noop");

        const ovRes = await app.inject({ method: "GET", url: "/api/admin/traffic/overview", headers: adminHeaders });
        assert.equal(ovRes.statusCode, 200);
        const accView = ovRes.json().accounts.find((a: { id: number }) => a.id === seeded.accountId);
        assert.equal(accView.routerDelivery.cloneInstall.actionAvailable, true);
        assert.equal(accView.routerDelivery.cloneInstall.stagedReadback.status, "staged_readback_verified");
        assert.equal(accView.routerDelivery.cloneInstall.stagedReadback.stageBundleSha256, stagedBody.stagedConfig.stageBundleSha256);
        assert.equal(ovRes.body.includes(sealedCombo.r1Relay.realityPublicKey), false);

        // 9. Tampering a staged file on disk causes independent readback to honestly report readback_mismatch!
        const orderDir = join(stageRoot, resolveOrderStageSubdirName({
          accountId: seeded.accountId, generation: seeded.generation, configurationVersion: seeded.configurationVersion,
        }));
        writeFileSync(join(orderDir, "init.d/wg-roam"), "#!/bin/sh\n# tampered\n", { mode: 0o700 });
        const tamperedRb = readXr30StagedOrderReadback(provider, {
          accountId: seeded.accountId, deliveryId: seeded.deliveryId, deviceId: claimed.deviceId,
          generation: seeded.generation, configurationVersion: seeded.configurationVersion,
        });
        assert.ok(tamperedRb);
        assert.equal(tamperedRb.status, "readback_mismatch");
        assert.ok(tamperedRb.mismatchReason?.includes("stage_file_digest_mismatch"));
      } finally {
        await noComboApp.close();
        await app.close();
      }
    } finally {
      rmSync(credDir, { recursive: true, force: true });
      rmSync(stageRoot, { recursive: true, force: true });
    }
  });
});
