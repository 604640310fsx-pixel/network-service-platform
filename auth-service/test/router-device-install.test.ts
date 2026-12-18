import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { chmodSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import type { DatabaseConnection } from "../src/db.js";
import { createRouterActivationPlan, type RouterLeg } from "../src/traffic/router-device-activation.js";
import {
  applyRouterCloneDeltaOverlay,
  evaluateRouterCloneInstallReadiness,
  prepareRouterCloneDeltaOverlay,
  ROUTER_CLONE_DELTA_KIND,
  validateRouterCloneDeltaOverlay,
  validateRouterCloneMasterRef,
  XR30_MISSING_MASTER_INPUT,
  XR30_OWNED_DELTA_FILENAME,
  type RouterCloneDeltaTransportInput,
  type RouterCloneMasterRef,
} from "../src/traffic/router-device-install.js";
import { appendRouterDelivery } from "../src/traffic/router-onboarding-state.js";
import {
  assignRouterDevice,
  claimRouterDevice,
  prepareRouterDevicePreflightBundle,
  reportRouterDevice,
  routerDeliverySummary,
} from "../src/traffic/router-onboarding.js";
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
import { TOKEN_KEYRING } from "./payment/helpers.js";

const sha256 = (value: string) => createHash("sha256").update(value).digest("hex");

function seedCloneFixture(db: DatabaseConnection, suffix: string, nowIso: string, adminId: number) {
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
        code, `演示中转 ${code} · 非报价`, relayIp, relayIp,
        encUrl.keyVersion, encUrl.nonce, encUrl.ciphertext, encUrl.tag,
        encTok.keyVersion, encTok.nonce, encTok.ciphertext, encTok.tag,
        nowIso, nowIso,
      );
    return Number(res.lastInsertRowid);
  };

  const r1Auth: XuiNodeAuth = { baseUrl: "http://127.0.0.1:22001", apiToken: `tok-r1-${suffix}` };
  const r2Auth: XuiNodeAuth = { baseUrl: "http://127.0.0.1:22002", apiToken: `tok-r2-${suffix}` };
  const r1Id = insertNode(`r1-${suffix}`, "192.0.2.111", r1Auth.baseUrl, r1Auth.apiToken);
  const r2Id = insertNode(`r2-${suffix}`, "192.0.2.112", r2Auth.baseUrl, r2Auth.apiToken);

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
    ).run(`xr30-clone-${suffix}`, `演示 XR30 克隆账号 ${suffix} · 非报价`, nowIso, nowIso, nowIso).lastInsertRowid,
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
        nodeId: r1Id, managementTarget: routerManagementTarget(r1Auth), physicalRelayIp: "192.0.2.111", fixedInboundTag: "inbound-443",
        clients: legs.filter((l) => l.relayId === r1Id).map((l) => ({ inboundId: 1, clientUuid: l.clientUuid, clientEmail: l.clientEmail, subId: "sub-demo", flow: "" })),
      },
      {
        nodeId: r2Id, managementTarget: routerManagementTarget(r2Auth), physicalRelayIp: "192.0.2.112", fixedInboundTag: "inbound-443",
        clients: legs.filter((l) => l.relayId === r2Id).map((l) => ({ inboundId: 1, clientUuid: l.clientUuid, clientEmail: l.clientEmail, subId: "sub-demo", flow: "" })),
      },
    ],
    peers,
    deferredDevicePeers: true,
    fixedGroupId: `grp-clone-${suffix}`,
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

// Contract-only metadata fixture for unit tests (explicitly NOT firmware proof!).
function makeContractMasterRef(overrides: Partial<RouterCloneMasterRef> = {}): RouterCloneMasterRef {
  return {
    kind: "xr30_runtime_directory_template",
    masterId: "xr30-clean-master-20261215",
    sha256: sha256("contract-test-metadata-only-not-firmware"),
    compatibilityModel: "XR30",
    openwrtVersion: "kwrt-24.10-aarch64",
    sanitizedProvenanceVerified: true,
    provenanceRef: "signed-release/xr30-clean-20261215",
    verifiedAt: "2026-12-15T12:00:00.000Z",
    baseImageContainsCustomerData: false,
    baseImageContainsPrivateKeys: false,
    ...overrides,
  };
}

function makeSampleTransport(): RouterCloneDeltaTransportInput {
  return {
    relayTransports: {
      R1: { host: "192.0.2.111", port: 443 },
      R2: { host: "192.0.2.112", port: 443 },
    },
    exitCarriers: {
      E1: { host: "198.51.100.11", port: 51820, serverPublicKey: generateWireGuardKeyPair().publicKey },
      E2: { host: "203.0.113.22", port: 51820, serverPublicKey: generateWireGuardKeyPair().publicKey },
    },
  };
}

test("Missing clean XR30 master keeps clone action unavailable with exact missing input and preserves preflight executionAllowed:false", async () => {
  await withAuthenticationDatabase(async (database) => {
    const now = new Date("2026-12-15T14:00:00.000Z");
    const adminId = insertAuthenticationUser(database, {
      email: "admin-missing@demo.invalid",
      passwordHash: "synthetic-test-only",
      role: "admin",
      status: "active",
    });
    const seeded = seedCloneFixture(database, "missing", now.toISOString(), adminId);

    const summary = routerDeliverySummary(database, seeded.accountId);
    assert.ok(summary);
    assert.equal(summary.cloneInstall.status, "master_image_missing");
    assert.equal(summary.cloneInstall.actionAvailable, false);
    assert.equal(summary.cloneInstall.missingInput, XR30_MISSING_MASTER_INPUT);
    assert.equal(summary.cloneInstall.independentSixRequiredForPromotion, true);

    assert.throws(
      () => prepareRouterCloneDeltaOverlay(database, seeded.accountId, null, makeSampleTransport(), now),
      (err) => err instanceof TrafficControlDomainError && err.statusCode === 409 && err.code === "router_clone_master_missing",
    );

    const rawToken = randomBytes(32).toString("hex");
    assignRouterDevice(database, seeded.accountId, sha256(rawToken), now, adminId);
    const claimed = await claimRouterDevice(
      database, prepareRouterDevicePreflightBundle, seeded.deliveryId, rawToken, () => now, { requireDeviceKeyPairing: true },
    );
    const preflightBody = JSON.parse(claimed.content) as { kind: string; executionAllowed: boolean };
    assert.equal(preflightBody.kind, "device-preflight");
    assert.equal(preflightBody.executionAllowed, false);
  });
});

test("Wrong master source, blueprint snippet impersonation, unverified provenance, or wrong model fail closed", () => {
  assert.throws(
    () => validateRouterCloneMasterRef(makeContractMasterRef({ provenanceRef: "router-blueprint-bodies-5" })),
    (err) => err instanceof TrafficControlDomainError && err.code === "router_clone_master_provenance_untrusted",
  );
  assert.throws(
    () => validateRouterCloneMasterRef(makeContractMasterRef({ masterId: "xr30-fresh-field-kit" })),
    (err) => err instanceof TrafficControlDomainError && err.code === "router_clone_master_provenance_untrusted",
  );
  assert.throws(
    () => validateRouterCloneMasterRef({ ...makeContractMasterRef(), compatibilityModel: "OTHER_ROUTER" }),
    (err) => err instanceof TrafficControlDomainError && err.code === "router_clone_master_model_incompatible",
  );
  assert.throws(
    () => validateRouterCloneMasterRef({ ...makeContractMasterRef(), sanitizedProvenanceVerified: false }),
    (err) => err instanceof TrafficControlDomainError && err.code === "router_clone_master_provenance_unverified",
  );
  assert.throws(
    () => validateRouterCloneMasterRef({ ...makeContractMasterRef(), baseImageContainsPrivateKeys: true }),
    (err) => err instanceof TrafficControlDomainError && err.code === "router_clone_master_unsanitized",
  );
  assert.throws(
    () => validateRouterCloneMasterRef(makeContractMasterRef({ sha256: "not-a-hex-digest" })),
    (err) => err instanceof TrafficControlDomainError && err.code === "router_clone_master_digest_invalid",
  );
});

test("Verified claim + 3-WG PoP builds minimal per-order clone delta (no private keys / no raw customer payload), applies idempotently in isolated dir, and rejects wrong scope or foreign/symlink collision", async () => {
  await withAuthenticationDatabase(async (database) => {
    const now = new Date("2026-12-15T14:05:00.000Z");
    const adminId = insertAuthenticationUser(database, {
      email: "admin-delta@demo.invalid",
      passwordHash: "synthetic-test-only",
      role: "admin",
      status: "active",
    });
    const seeded = seedCloneFixture(database, "delta", now.toISOString(), adminId);
    const master = makeContractMasterRef();

    // Before device claim + 3-WG PoP, readiness must stay awaiting_device_trust.
    const beforeTrust = evaluateRouterCloneInstallReadiness(database, seeded.accountId, master, now);
    assert.equal(beforeTrust.status, "awaiting_device_trust");
    assert.equal(beforeTrust.actionAvailable, false);
    assert.throws(
      () => prepareRouterCloneDeltaOverlay(database, seeded.accountId, master, makeSampleTransport(), now),
      (err) => err instanceof TrafficControlDomainError && err.code === "router_clone_device_trust_unproven",
    );

    // Authenticated claim + real 3-WG X25519 key possession proof.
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

    const ready = evaluateRouterCloneInstallReadiness(database, seeded.accountId, master, now);
    assert.equal(ready.status, "ready_for_overlay");
    assert.equal(ready.actionAvailable, true);
    assert.equal(ready.independentSixRequiredForPromotion, true);

    const overlay = prepareRouterCloneDeltaOverlay(database, seeded.accountId, master, makeSampleTransport(), now);
    assert.equal(overlay.kind, ROUTER_CLONE_DELTA_KIND);
    assert.equal(overlay.devicePrivateKeysIncluded, false);
    assert.equal(overlay.freshDeviceIdentityOnDevice, true);
    assert.equal(overlay.rawCustomerPayloadCopied, false);
    assert.equal(overlay.independentSixRequiredForPromotion, true);
    assert.equal(overlay.lines.length, 6);
    assert.equal(overlay.wireguardRoles.length, 3);
    assert.equal(overlay.master.sha256, master.sha256);

    // Ensure no device private key or raw token ever enters the overlay JSON.
    const rawOverlayJson = JSON.stringify(overlay);
    assert.equal(rawOverlayJson.includes(wgPairs.e1_business.privateKey), false);
    assert.equal(rawOverlayJson.includes(wgPairs.e1_probe.privateKey), false);
    assert.equal(rawOverlayJson.includes(wgPairs.e2_business.privateKey), false);
    assert.equal(rawOverlayJson.includes(rawToken), false);

    // Wrong generation / wrong device / wrong master rejected fail-closed.
    assert.throws(
      () => validateRouterCloneDeltaOverlay(overlay, { generation: seeded.generation + 1 }),
      (err) => err instanceof TrafficControlDomainError && err.code === "router_clone_scope_mismatch",
    );
    assert.throws(
      () => validateRouterCloneDeltaOverlay(overlay, { deviceId: randomUUID() }),
      (err) => err instanceof TrafficControlDomainError && err.code === "router_clone_scope_mismatch",
    );
    assert.throws(
      () => validateRouterCloneDeltaOverlay(overlay, { masterSha256: sha256("other-master") }),
      (err) => err instanceof TrafficControlDomainError && err.code === "router_clone_master_mismatch",
    );

    // Isolated owned-delta apply + idempotent repeat + symlink & foreign-file refusal.
    const workDir = realpathSync(mkdtempSync(join(tmpdir(), "nsp-clone-delta-")));
    chmodSync(workDir, 0o700);
    try {
      const first = applyRouterCloneDeltaOverlay(overlay, {
        ownedOverlayDir: workDir,
        expectedMasterSha256: master.sha256,
        expectedDeliveryId: seeded.deliveryId,
        expectedDeviceId: claimed.deviceId,
        expectedGeneration: seeded.generation,
        expectedConfigurationVersion: seeded.configurationVersion,
      });
      assert.equal(first.status, "applied");
      assert.equal(first.applied, true);
      assert.equal(first.promoted, false);
      assert.equal(JSON.parse(readFileSync(join(workDir, XR30_OWNED_DELTA_FILENAME), "utf8")).overlaySha256, overlay.overlaySha256);

      const repeat = applyRouterCloneDeltaOverlay(overlay, {
        ownedOverlayDir: workDir,
        expectedMasterSha256: master.sha256,
        expectedDeliveryId: seeded.deliveryId,
        expectedDeviceId: claimed.deviceId,
        expectedGeneration: seeded.generation,
        expectedConfigurationVersion: seeded.configurationVersion,
      });
      assert.equal(repeat.status, "idempotent_noop");
      assert.equal(repeat.applied, false);
      assert.equal(repeat.promoted, false);
      assert.deepEqual(readdirSync(workDir), [XR30_OWNED_DELTA_FILENAME]);

      // Different non-identical overlay (e.g. newer preparedAt timestamp) in same directory MUST refuse
      // without clobbering existing valid file (new versions use their own order/version dirs).
      const existingBytes = readFileSync(join(workDir, XR30_OWNED_DELTA_FILENAME));
      const newerOverlay = prepareRouterCloneDeltaOverlay(
        database, seeded.accountId, master, makeSampleTransport(), new Date(now.getTime() + 1_000),
      );
      assert.notEqual(newerOverlay.overlaySha256, overlay.overlaySha256);
      assert.throws(
        () => applyRouterCloneDeltaOverlay(newerOverlay, {
          ownedOverlayDir: workDir,
          expectedMasterSha256: master.sha256,
          expectedDeliveryId: seeded.deliveryId,
          expectedDeviceId: claimed.deviceId,
          expectedGeneration: seeded.generation,
          expectedConfigurationVersion: seeded.configurationVersion,
        }),
        (err) => err instanceof TrafficControlDomainError && err.code === "router_clone_existing_overlay_conflict",
      );
      assert.deepEqual(readFileSync(join(workDir, XR30_OWNED_DELTA_FILENAME)), existingBytes);
      assert.deepEqual(readdirSync(workDir), [XR30_OWNED_DELTA_FILENAME]);

      // Corrupted existing file claiming our kind (invalid digest) or belonging to another order/generation
      // MUST refuse without mutating a single byte.
      const corruptDir = realpathSync(mkdtempSync(join(tmpdir(), "nsp-clone-corrupt-")));
      chmodSync(corruptDir, 0o700);
      try {
        const corruptedJson = JSON.stringify({ ...overlay, overlaySha256: "0".repeat(64) }, null, 2) + "\n";
        writeFileSync(join(corruptDir, XR30_OWNED_DELTA_FILENAME), corruptedJson, { mode: 0o600 });
        assert.throws(
          () => applyRouterCloneDeltaOverlay(overlay, {
            ownedOverlayDir: corruptDir,
            expectedMasterSha256: master.sha256,
            expectedDeliveryId: seeded.deliveryId,
            expectedDeviceId: claimed.deviceId,
            expectedGeneration: seeded.generation,
            expectedConfigurationVersion: seeded.configurationVersion,
          }),
          (err) => err instanceof TrafficControlDomainError && err.code === "router_clone_existing_overlay_conflict",
        );
        assert.equal(readFileSync(join(corruptDir, XR30_OWNED_DELTA_FILENAME), "utf8"), corruptedJson);
      } finally {
        rmSync(corruptDir, { recursive: true, force: true });
      }

      // Foreign file collision refused without overwriting.
      const foreignDir = realpathSync(mkdtempSync(join(tmpdir(), "nsp-clone-foreign-")));
      chmodSync(foreignDir, 0o700);
      try {
        writeFileSync(join(foreignDir, XR30_OWNED_DELTA_FILENAME), "foreign-owned-content\n", { mode: 0o600 });
        assert.throws(
          () => applyRouterCloneDeltaOverlay(overlay, {
            ownedOverlayDir: foreignDir,
            expectedMasterSha256: master.sha256,
            expectedDeliveryId: seeded.deliveryId,
            expectedDeviceId: claimed.deviceId,
            expectedGeneration: seeded.generation,
            expectedConfigurationVersion: seeded.configurationVersion,
          }),
          (err) => err instanceof TrafficControlDomainError && err.code === "router_clone_foreign_or_symlink_collision",
        );
        assert.equal(readFileSync(join(foreignDir, XR30_OWNED_DELTA_FILENAME), "utf8"), "foreign-owned-content\n");
      } finally {
        rmSync(foreignDir, { recursive: true, force: true });
      }

      // Symlink target refused fail-closed.
      const symDir = realpathSync(mkdtempSync(join(tmpdir(), "nsp-clone-sym-")));
      chmodSync(symDir, 0o700);
      try {
        const decoy = join(symDir, "decoy.txt");
        writeFileSync(decoy, "untouched", { mode: 0o600 });
        symlinkSync(decoy, join(symDir, XR30_OWNED_DELTA_FILENAME));
        assert.throws(
          () => applyRouterCloneDeltaOverlay(overlay, {
            ownedOverlayDir: symDir,
            expectedMasterSha256: master.sha256,
            expectedDeliveryId: seeded.deliveryId,
            expectedDeviceId: claimed.deviceId,
            expectedGeneration: seeded.generation,
            expectedConfigurationVersion: seeded.configurationVersion,
          }),
          (err) => err instanceof TrafficControlDomainError && err.code === "router_clone_foreign_or_symlink_collision",
        );
        assert.equal(readFileSync(decoy, "utf8"), "untouched");
      } finally {
        rmSync(symDir, { recursive: true, force: true });
      }
    } finally {
      rmSync(workDir, { recursive: true, force: true });
    }
  });
});
