import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { chmodSync, existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import type { DatabaseConnection } from "../src/db.js";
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
  resolveOrderStageSubdirName,
  stageBoundRouterOrderFromMaster,
  XR30_ALLOWED_STAGED_RELATIVE_PATHS,
  XR30_OPKG_MANIFEST_KIND,
  type Xr30OpkgSoftwareBaseManifest,
} from "../src/traffic/router-runtime-master.js";
import { routerManagementTarget, type RouterBindingPlan, type RouterPeerLease } from "../src/traffic/router-slot-leases.js";
import { encryptTrafficSecret } from "../src/traffic/traffic-crypto.js";
import { TrafficControlDomainError } from "../src/traffic/traffic-service.js";
import { createWireGuardKeyPossessionProof, generateWireGuardKeyPair } from "../src/traffic/router-wg-key-pairing.js";
import {
  readXr30MasterSupplementReadback,
  rollbackXr30MasterSupplementStage,
} from "../src/traffic/router-xr30-master-supplement.js";
import {
  parseXr30MasterSupplementCliArgs,
  runXr30MasterSupplementFromVerifiedOrder,
  type Xr30MasterSupplementCliConfig,
} from "../src/traffic/xr30-master-supplement-cli.js";
import type { XuiNodeAuth } from "../src/traffic/xui-client.js";
import { insertAuthenticationUser, withAuthenticationDatabase } from "./auth/helpers.js";
import { TOKEN_KEYRING } from "./payment/helpers.js";

const sha256 = (value: string | Buffer) => createHash("sha256").update(value).digest("hex");
const cliExecutablePath = resolve(fileURLToPath(new URL("../src/traffic/xr30-master-supplement-cli.js", import.meta.url)));

function runBuiltCliSubprocess(argv: readonly string[]): Promise<{ readonly exitCode: number; readonly stdout: string }> {
  return new Promise((resolvePromise) => {
    execFile(process.execPath, [cliExecutablePath, ...argv], { timeout: 15_000 }, (error, stdout) => {
      const code =
        error && typeof (error as { code?: unknown }).code === "number"
          ? ((error as { code: number }).code)
          : error
            ? 1
            : 0;
      resolvePromise({ exitCode: code, stdout });
    });
  });
}

function makeSyntheticOpkgManifest(): Xr30OpkgSoftwareBaseManifest {
  return {
    kind: XR30_OPKG_MANIFEST_KIND,
    manifestId: "xr30-opkg-base-20261216",
    board: "cmcc,xr30-emmc",
    target: "mediatek/filogic",
    arch: "aarch64",
    kernelVersion: "6.12.108",
    distro: "Kwrt 09.23.2026",
    sourceHasPreconfiguredCustomerServices: false,
    provenance: {
      reviewedBy: "manager-synthetic-cli",
      reviewRef: "opkg-review/xr30-cli-20261216",
      reviewedAt: "2026-12-16T01:30:00.000Z",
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
  const r1Auth: XuiNodeAuth = { baseUrl: "http://127.0.0.1:24601", apiToken: `tok-r1-${suffix}` };
  const r2Auth: XuiNodeAuth = { baseUrl: "http://127.0.0.1:24602", apiToken: `tok-r2-${suffix}` };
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
    ).run(`xr30-cli-${suffix}`, `XR30 离线补充 CLI 演示 ${suffix}`, nowIso, nowIso, nowIso).lastInsertRowid,
  );

  // Normal 6-leg plan (live legs bind proxy exits while peers uniquely bind wg_carrier exits).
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
    fixedGroupId: `grp-cli-${suffix}`,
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

test("Offline supplement CLI composes, stages, reads back, and rolls back from a real production-emitted 7-file order while keeping all 7 original bytes untouched and rejecting mismatched identity/digest/overrides", async () => {
  await withAuthenticationDatabase(async (database) => {
    const now = new Date("2026-12-16T01:36:00.000Z");
    const adminId = insertAuthenticationUser(database, {
      email: "admin-cli-supp@demo.invalid",
      passwordHash: "synthetic-test-only",
      role: "admin",
      status: "active",
    });
    const seeded = seedNormalBoundOrder(database, "cli01", now, adminId);

    // Complete real authenticated claim + 3-WG X25519 PoP (preflight executionAllowed:false preserved).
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

    const credDir = realpathSync(mkdtempSync(join(tmpdir(), "nsp-cli-cred-")));
    const orderStageRoot = realpathSync(mkdtempSync(join(tmpdir(), "nsp-cli-order-stage-")));
    const suppOutputDir = realpathSync(mkdtempSync(join(tmpdir(), "nsp-cli-supp-out-")));
    const cfgDir = realpathSync(mkdtempSync(join(tmpdir(), "nsp-cli-cfg-")));
    for (const d of [credDir, orderStageRoot, suppOutputDir, cfgDir]) chmodSync(d, 0o700);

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
      writeFileSync(
        join(credDir, "router_xr30_runtime_master"),
        JSON.stringify({ manifestPath, manifestSha256: sha256(manifestText), stagingRoot: orderStageRoot, boundCombinations: [sealedCombo] }),
        { mode: 0o600 },
      );
      chmodSync(join(credDir, "router_xr30_runtime_master"), 0o600);
      const provider = loadTrustedXr30RuntimeMasterProvider(credDir);

      // Produce the REAL 7-file staged order via production stageBoundRouterOrderFromMaster!
      const stagedOrder = stageBoundRouterOrderFromMaster(database, seeded.accountId, provider, now);
      assert.equal(stagedOrder.status, "staged");
      assert.equal(stagedOrder.readback.fileCount, 7);
      const orderDir = join(orderStageRoot, resolveOrderStageSubdirName(seeded));

      // Snapshot EVERY byte of all 7 original staged order files BEFORE invoking the supplement CLI!
      const originalSevenBytes = new Map<string, Buffer>(
        XR30_ALLOWED_STAGED_RELATIVE_PATHS.map((rel) => [rel, readFileSync(join(orderDir, rel))]),
      );

      // Write single local private 0600 config containing ONLY new-device public layout + local secret refs (NO node/key/UUID retyping!).
      const cliConfig: Xr30MasterSupplementCliConfig = {
        orderScope: {
          accountId: seeded.accountId,
          deliveryId: seeded.deliveryId,
          deviceId: claimed.deviceId,
          generation: seeded.generation,
          configurationVersion: seeded.configurationVersion,
          expectedStageBundleSha256: stagedOrder.readback.stageBundleSha256!,
        },
        deviceLayout: {
          liveDnsVip: "10.199.11.53",
          liveGatewayIp: "192.168.50.1",
          fallbackGatewayIp: "192.0.2.1",
          clientTag: "demo-cli-xr30",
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
      };
      const cfgPath = join(cfgDir, "supplement-config.json");
      writeFileSync(cfgPath, JSON.stringify(cliConfig, null, 2) + "\n", { mode: 0o600 });
      chmodSync(cfgPath, 0o600);

      // Place a foreign file in suppOutputDir to prove owned-only rollback preserves it.
      const foreignNote = join(suppOutputDir, "keep-operator-note.txt");
      writeFileSync(foreignNote, "preserve-me\n", { mode: 0o600 });

      // 1) Run the real CLI argument parser + entrypoint to compose, stage, and read back all supplementary features!
      const parsedArgs = parseXr30MasterSupplementCliArgs([
        "--action", "stage",
        "--credentials-dir", credDir,
        "--config-file", cfgPath,
        "--output-dir", suppOutputDir,
        "--now", now.toISOString(),
      ]);
      const result = runXr30MasterSupplementFromVerifiedOrder(parsedArgs);
      assert.equal(result.ok, true);
      assert.equal(result.stagedOnly, true);
      assert.equal(result.activated, false);
      assert.equal(result.sevenFileOrderPreserved, true);
      assert.equal(result.stageStatus, "staged");
      assert.equal(result.readbackStatus, "staged_readback_verified");
      assert.ok(result.supplementBundleSha256);

      // Verify sanitized stdout payload leaks ZERO keys, UUIDs, Reality pubkeys, or script bodies!
      const resultText = JSON.stringify(result);
      assert.equal(resultText.includes(sealedCombo.r1Relay.realityPublicKey), false);
      assert.equal(resultText.includes(sealedCombo.e1Carrier.serverPublicKey), false);
      assert.equal(resultText.includes(wgPairs.e1_business.privateKey), false);
      assert.equal(resultText.includes("reconcile_uci"), false);

      // 2) Verify ALL staged supplementary files derived cleanly from the real 7-file order:
      const wgSh = readFileSync(join(suppOutputDir, "master-supplement/5.1-wireguard/reconcile-wg-interfaces.sh"), "utf8");
      assert.ok(wgSh.includes("network.wg0.mtu='1256'") && wgSh.includes("network.wg0.ip4table='101'") && wgSh.includes("network.wg0.listen_port='51820'") && wgSh.includes("network.nsp_peer_wg0.endpoint_port='51821'") && wgSh.includes("network.nsp_peer_wg0.persistent_keepalive='15'"));
      assert.ok(wgSh.includes("network.wg_probe.mtu='1256'") && wgSh.includes("network.wg_probe.listen_port='51829'") && wgSh.includes("network.nsp_peer_wg_probe.endpoint_port='51822'") && wgSh.includes("network.nsp_peer_wg_probe.allowed_ips='10.199.11.5/32'"));
      assert.ok(wgSh.includes("network.wg1.mtu='1256'") && wgSh.includes("network.wg1.ip4table='102'") && wgSh.includes("network.wg1.listen_port='51830'") && wgSh.includes("network.nsp_peer_wg1.endpoint_port='51831'") && wgSh.includes("network.nsp_peer_wg1.persistent_keepalive='25'"));
      assert.ok(wgSh.includes("network.nsp_rule_e1_t101.priority='90'") && wgSh.includes("network.nsp_rule_e2_t102.priority='91'") && wgSh.includes("network.nsp_rule_live_dns_t100.priority='95'") && wgSh.includes("network.nsp_rule_live_src_t100.priority='100'") && wgSh.includes("network.nsp_live_blackhole_t100.metric='9999'"));

      const wlanSh = readFileSync(join(suppOutputDir, "master-supplement/5.2-live-wlan/reconcile-br-live.sh"), "utf8");
      assert.ok(wlanSh.includes("wireless.nsp_live_5g.network='lan_live'") && wlanSh.includes("wireless.nsp_daily_5g.network='lan'") && wlanSh.includes("firewall.nsp_redirect_live_dns53.dest_ip='10.199.11.53'"));

      const pwSh = readFileSync(join(suppOutputDir, "master-supplement/5.8-passwall2/reconcile-passwall2-daily.sh"), "utf8");
      const dailyR2Uuid = seeded.legs.find((l) => l.purpose === "daily" && l.path === "R2E1")!.clientUuid;
      const dailyR1Uuid = seeded.legs.find((l) => l.purpose === "daily" && l.path === "R1E1")!.clientUuid;
      assert.ok(pwSh.includes(`passwall2.nsp_app_e1_r2.uuid='${dailyR2Uuid}'`));
      assert.ok(pwSh.includes(`passwall2.nsp_app_e1_r1.uuid='${dailyR1Uuid}'`));
      assert.ok(pwSh.includes("passwall2.nsp_pw_ha.balancing_node='nsp_app_e1_r2'") && pwSh.includes("passwall2.nsp_pw_ha.fallback_node='nsp_app_e1_r1'") && pwSh.includes("passwall2.nsp_pw_ha.probeInterval='20s'"));
      assert.ok(pwSh.includes("passwall2.nsp_pw_shunt.domainStrategy='IPOnDemand'") && pwSh.includes("passwall2.nsp_pw_shunt.default_node='nsp_pw_ha'"));

      const alertSh = readFileSync(join(suppOutputDir, "master-supplement/5.7-alert/wg-roam-alert.sh"), "utf8");
      assert.ok(alertSh.includes('R1_IP="192.0.2.121"') && alertSh.includes('R2_IP="192.0.2.122"') && alertSh.includes("NSP_ALERT_ENABLED:-0"));

      const checkSh = readFileSync(join(suppOutputDir, "master-supplement/5.10-observability/live-check.sh"), "utf8");
      const recSh = readFileSync(join(suppOutputDir, "master-supplement/5.10-observability/live-rec.sh"), "utf8");
      const reportSh = readFileSync(join(suppOutputDir, "master-supplement/5.10-observability/live-rec-report"), "utf8");
      assert.ok(checkSh.includes('E1_IP="198.51.100.11"') && checkSh.includes('E2_IP="203.0.113.22"'));
      assert.ok(recSh.includes('LIVE_SUBNET="192.168.50."') && recSh.includes("NSP_LIVE_REC_ALLOW_FLOW_LOG:-0"));
      assert.ok(reportSh.includes(': > "$FLW" # Flow/endpoint details disabled in the reusable master'));

      // 3) ALL 7 original staged order files MUST be byte-for-byte unchanged!
      for (const [rel, origBuf] of originalSevenBytes) {
        assert.deepEqual(readFileSync(join(orderDir, rel)), origBuf, `Original 7-file order mutated: ${rel}`);
      }

      // 4) Cross-order & unbound-scope protection: a valid SECOND synthetic order sharing the exact same master
      //    MUST be refused on stage, readback, and rollback against Order A's output dir, leaving Order A's files untouched!
      const seededB = seedNormalBoundOrder(database, "cli02", now, adminId);
      const rawTokenB = randomBytes(32).toString("hex");
      assignRouterDevice(database, seededB.accountId, sha256(rawTokenB), now, adminId);
      const claimedB = await claimRouterDevice(
        database, prepareRouterDevicePreflightBundle, seededB.deliveryId, rawTokenB, () => now, { requireDeviceKeyPairing: true },
      );
      const wgPairsB = {
        e1_business: generateWireGuardKeyPair(),
        e1_probe: generateWireGuardKeyPair(),
        e2_business: generateWireGuardKeyPair(),
      };
      const proofB = createWireGuardKeyPossessionProof({
        scope: {
          deviceId: claimedB.deviceId, deliveryId: claimedB.deliveryId, generation: claimedB.generation,
          configurationVersion: claimedB.configurationVersion, bundleSha256: claimedB.sha256, challenge: claimedB.challenge,
        },
        serverPublicKey: claimedB.keyPairingChallenge!.serverPublicKey,
        keyPairs: wgPairsB,
      });
      reportRouterDevice(database, seededB.deliveryId, rawTokenB, {
        challenge: claimedB.challenge, deviceId: claimedB.deviceId, generation: claimedB.generation,
        configurationVersion: claimedB.configurationVersion, kind: "preflight", bundleSha256: claimedB.sha256,
        wgKeyPairing: proofB, legs: [],
      }, now);
      const stagedOrderB = stageBoundRouterOrderFromMaster(database, seededB.accountId, provider, now);
      assert.equal(stagedOrderB.readback.fileCount, 7);

      const cfgPathB = join(cfgDir, "supplement-config-order-b.json");
      writeFileSync(
        cfgPathB,
        JSON.stringify({
          orderScope: {
            accountId: seededB.accountId,
            deliveryId: seededB.deliveryId,
            deviceId: claimedB.deviceId,
            generation: seededB.generation,
            configurationVersion: seededB.configurationVersion,
            expectedStageBundleSha256: stagedOrderB.readback.stageBundleSha256!,
          },
          deviceLayout: cliConfig.deviceLayout,
        }),
        { mode: 0o600 },
      );
      chmodSync(cfgPathB, 0o600);

      const orderASupplementManifestBefore = readFileSync(join(suppOutputDir, "master-supplement/supplement-manifest.json"));
      const orderAWgBefore = readFileSync(join(suppOutputDir, "master-supplement/5.1-wireguard/reconcile-wg-interfaces.sh"));

      // Order B cannot stage/clobber, readback, or roll back Order A's supplement output!
      assert.throws(
        () => runXr30MasterSupplementFromVerifiedOrder({ action: "stage", credentialsDir: credDir, configFile: cfgPathB, outputDir: suppOutputDir, now }),
        (err) => err instanceof TrafficControlDomainError && err.code === "router_stage_existing_conflict",
      );
      assert.throws(
        () => runXr30MasterSupplementFromVerifiedOrder({ action: "readback", credentialsDir: credDir, configFile: cfgPathB, outputDir: suppOutputDir }),
        (err) => err instanceof TrafficControlDomainError && err.code === "supplement_order_binding_mismatch",
      );
      assert.throws(
        () => runXr30MasterSupplementFromVerifiedOrder({ action: "rollback", credentialsDir: credDir, configFile: cfgPathB, outputDir: suppOutputDir }),
        (err) => err instanceof TrafficControlDomainError && err.code === "router_supplement_rollback_ownership_unproven",
      );

      // Unbound (missing scope commitment) readback/rollback also refuses order-bound supplement!
      const unboundRb = readXr30MasterSupplementReadback(suppOutputDir, provider.master.masterSha256);
      assert.ok(unboundRb && unboundRb.status === "readback_mismatch" && unboundRb.mismatchReason === "supplement_order_binding_mismatch");
      assert.throws(
        () => rollbackXr30MasterSupplementStage(suppOutputDir, provider.master.masterSha256),
        (err) => err instanceof TrafficControlDomainError && err.code === "router_supplement_rollback_ownership_unproven",
      );

      // Order A's supplement files remain byte-for-byte intact after all rejected cross-order / unbound attempts!
      assert.deepEqual(readFileSync(join(suppOutputDir, "master-supplement/supplement-manifest.json")), orderASupplementManifestBefore);
      assert.deepEqual(readFileSync(join(suppOutputDir, "master-supplement/5.1-wireguard/reconcile-wg-interfaces.sh")), orderAWgBefore);

      // 5) Exercise the actual built executable CLI entry (dist/src/traffic/xr30-master-supplement-cli.js) via subprocess:
      //    Order A readback succeeds (exit 0), Order B readback fails closed (exit 2), Order A rollback succeeds (exit 0)!
      if (existsSync(cliExecutablePath)) {
        const cliRbA = await runBuiltCliSubprocess([
          "--action", "readback",
          "--credentials-dir", credDir,
          "--config-file", cfgPath,
          "--output-dir", suppOutputDir,
        ]);
        assert.equal(cliRbA.exitCode, 0, cliRbA.stdout);
        const cliRbAJson = JSON.parse(cliRbA.stdout) as { ok: boolean; readbackStatus: string; supplementBundleSha256: string; orderBindingCommitment: string };
        assert.equal(cliRbAJson.ok, true);
        assert.equal(cliRbAJson.readbackStatus, "staged_readback_verified");
        assert.equal(cliRbAJson.supplementBundleSha256, result.supplementBundleSha256);
        assert.equal(cliRbAJson.orderBindingCommitment, result.orderBindingCommitment);

        const cliRbB = await runBuiltCliSubprocess([
          "--action", "readback",
          "--credentials-dir", credDir,
          "--config-file", cfgPathB,
          "--output-dir", suppOutputDir,
        ]);
        assert.notEqual(cliRbB.exitCode, 0);
        const cliRbBJson = JSON.parse(cliRbB.stdout) as { ok: boolean; errorCode: string };
        assert.equal(cliRbBJson.ok, false);
        assert.equal(cliRbBJson.errorCode, "supplement_order_binding_mismatch");

        const cliRollbackB = await runBuiltCliSubprocess([
          "--action", "rollback",
          "--credentials-dir", credDir,
          "--config-file", cfgPathB,
          "--output-dir", suppOutputDir,
        ]);
        assert.notEqual(cliRollbackB.exitCode, 0);
        const cliRollbackBJson = JSON.parse(cliRollbackB.stdout) as { ok: boolean; errorCode: string };
        assert.equal(cliRollbackBJson.ok, false);
        assert.equal(cliRollbackBJson.errorCode, "router_supplement_rollback_ownership_unproven");
        assert.deepEqual(readFileSync(join(suppOutputDir, "master-supplement/supplement-manifest.json")), orderASupplementManifestBefore);

        const cliRollbackA = await runBuiltCliSubprocess([
          "--action", "rollback",
          "--credentials-dir", credDir,
          "--config-file", cfgPath,
          "--output-dir", suppOutputDir,
        ]);
        assert.equal(cliRollbackA.exitCode, 0, cliRollbackA.stdout);
        const cliRollbackAJson = JSON.parse(cliRollbackA.stdout) as { ok: boolean; rollbackStatus: string; removedFileCount: number };
        assert.equal(cliRollbackAJson.ok, true);
        assert.equal(cliRollbackAJson.rollbackStatus, "rolled_back_owned_only");
        assert.equal(cliRollbackAJson.removedFileCount, result.fileCount);
      } else {
        const rbRes = runXr30MasterSupplementFromVerifiedOrder({
          action: "readback", credentialsDir: credDir, configFile: cfgPath, outputDir: suppOutputDir,
        });
        assert.equal(rbRes.readbackStatus, "staged_readback_verified");
        assert.equal(rbRes.supplementBundleSha256, result.supplementBundleSha256);

        const rollbackRes = runXr30MasterSupplementFromVerifiedOrder({
          action: "rollback", credentialsDir: credDir, configFile: cfgPath, outputDir: suppOutputDir,
        });
        assert.equal(rollbackRes.rollbackStatus, "rolled_back_owned_only");
        assert.equal(rollbackRes.removedFileCount, result.fileCount);
      }
      assert.equal(existsSync(join(suppOutputDir, "master-supplement")), false);
      assert.equal(readFileSync(foreignNote, "utf8"), "preserve-me\n");

      // 5) Negative checks: mismatched deviceId, mismatched digest, forbidden override field, or targeting orderDir MUST fail closed!
      const badDeviceCfg = join(cfgDir, "bad-device.json");
      writeFileSync(badDeviceCfg, JSON.stringify({ ...cliConfig, orderScope: { ...cliConfig.orderScope, deviceId: randomUUID() } }), { mode: 0o600 });
      chmodSync(badDeviceCfg, 0o600);
      assert.throws(
        () => runXr30MasterSupplementFromVerifiedOrder({ action: "stage", credentialsDir: credDir, configFile: badDeviceCfg, outputDir: suppOutputDir }),
        (err) => err instanceof TrafficControlDomainError && err.code === "router_staged_bundle_unverified",
      );

      const badDigestCfg = join(cfgDir, "bad-digest.json");
      writeFileSync(badDigestCfg, JSON.stringify({ ...cliConfig, orderScope: { ...cliConfig.orderScope, expectedStageBundleSha256: "f".repeat(64) } }), { mode: 0o600 });
      chmodSync(badDigestCfg, 0o600);
      assert.throws(
        () => runXr30MasterSupplementFromVerifiedOrder({ action: "stage", credentialsDir: credDir, configFile: badDigestCfg, outputDir: suppOutputDir }),
        (err) => err instanceof TrafficControlDomainError && err.code === "router_staged_bundle_unverified",
      );

      const badOverrideCfg = join(cfgDir, "bad-override.json");
      writeFileSync(badOverrideCfg, JSON.stringify({ ...cliConfig, deviceLayout: { ...cliConfig.deviceLayout, dailyLines: [] } }), { mode: 0o600 });
      chmodSync(badOverrideCfg, 0o600);
      assert.throws(
        () => runXr30MasterSupplementFromVerifiedOrder({ action: "stage", credentialsDir: credDir, configFile: badOverrideCfg, outputDir: suppOutputDir }),
        (err) => err instanceof TrafficControlDomainError && err.code === "router_cli_forbidden_override_field",
      );

      assert.throws(
        () => runXr30MasterSupplementFromVerifiedOrder({ action: "stage", credentialsDir: credDir, configFile: cfgPath, outputDir: orderDir }),
        (err) => err instanceof TrafficControlDomainError && err.code === "router_supplement_customer_order_dir_forbidden",
      );
      assert.equal(existsSync(join(suppOutputDir, "master-supplement")), false);
    } finally {
      rmSync(credDir, { recursive: true, force: true });
      rmSync(orderStageRoot, { recursive: true, force: true });
      rmSync(suppOutputDir, { recursive: true, force: true });
      rmSync(cfgDir, { recursive: true, force: true });
    }
  });
});

test("XR30 offline supplement CLI wires explicit opt-in originalSharedLanProfile cleanly while keeping 7-file order untouched and rejecting invalid opt-in", async () => {
  await withAuthenticationDatabase(async (database) => {
    const now = new Date("2026-12-16T06:35:00.000Z");
    const adminId = insertAuthenticationUser(database, {
      email: "admin-cli-sharedlan@example.com",
      passwordHash: "synthetic-test-only",
      role: "admin",
      status: "active",
    });
    const seeded = seedNormalBoundOrder(database, "cli-sharedlan", now, adminId);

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

    const credDir = realpathSync(mkdtempSync(join(tmpdir(), "nsp-cli-sl-cred-")));
    const orderStageRoot = realpathSync(mkdtempSync(join(tmpdir(), "nsp-cli-sl-order-")));
    const suppOutputDir = realpathSync(mkdtempSync(join(tmpdir(), "nsp-cli-sl-out-")));
    const cfgDir = realpathSync(mkdtempSync(join(tmpdir(), "nsp-cli-sl-cfg-")));
    for (const d of [credDir, orderStageRoot, suppOutputDir, cfgDir]) chmodSync(d, 0o700);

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
      writeFileSync(
        join(credDir, "router_xr30_runtime_master"),
        JSON.stringify({ manifestPath, manifestSha256: sha256(manifestText), stagingRoot: orderStageRoot, boundCombinations: [sealedCombo] }),
        { mode: 0o600 },
      );
      chmodSync(join(credDir, "router_xr30_runtime_master"), 0o600);
      const provider = loadTrustedXr30RuntimeMasterProvider(credDir);

      const stagedOrder = stageBoundRouterOrderFromMaster(database, seeded.accountId, provider, now);
      const orderDir = join(orderStageRoot, resolveOrderStageSubdirName(seeded));
      const originalSevenBytes = new Map<string, Buffer>(
        XR30_ALLOWED_STAGED_RELATIVE_PATHS.map((rel) => [rel, readFileSync(join(orderDir, rel))]),
      );

      const cliConfig: Xr30MasterSupplementCliConfig = {
        orderScope: {
          accountId: seeded.accountId,
          deliveryId: seeded.deliveryId,
          deviceId: claimed.deviceId,
          generation: seeded.generation,
          configurationVersion: seeded.configurationVersion,
          expectedStageBundleSha256: stagedOrder.readback.stageBundleSha256!,
        },
        deviceLayout: {
          liveDnsVip: "10.199.11.53",
          liveGatewayIp: "192.168.50.1",
          fallbackGatewayIp: "192.0.2.1",
          clientTag: "demo-next-xr30",
          passwall2Options: {
            originalSharedLanProfile: {
              enabled: true,
              board: "cmcc,xr30-emmc",
              passwall2Version: "26.9.16-r131",
              ownerApprovedSharedLanProxy: true,
              localhostProxyDisabled: true,
              geoviewDisabled: true,
              keepManagementAndTailscaleDirect: true,
            },
          },
        },
      };
      const cfgPath = join(cfgDir, "optin-shared-lan.json");
      writeFileSync(cfgPath, JSON.stringify(cliConfig, null, 2) + "\n", { mode: 0o600 });
      chmodSync(cfgPath, 0o600);

      const staged = runXr30MasterSupplementFromVerifiedOrder({
        action: "stage",
        credentialsDir: credDir,
        configFile: cfgPath,
        outputDir: suppOutputDir,
        now,
      });
      assert.equal(staged.ok, true);
      assert.equal(staged.stagedOnly, true);
      assert.equal(staged.activated, false);
      assert.equal(staged.readbackStatus, "staged_readback_verified");

      const pwReconcile = readFileSync(join(suppOutputDir, "master-supplement/5.8-passwall2/reconcile-passwall2-daily.sh"), "utf8");
      const pwEnable = readFileSync(join(suppOutputDir, "master-supplement/5.8-passwall2/enable-passwall2-shared-lan.sh"), "utf8");
      assert.ok(pwReconcile.includes('LIVE_RELAY_DIRECT_IPS="192.0.2.121/32${NL}192.0.2.122/32"'));
      assert.ok(pwReconcile.includes("passwall2.nsp_shunt_private_direct=shunt_rules"));
      assert.ok(pwReconcile.includes("reconcile_uci add_list passwall2.nsp_acl_live_src.sources='192.168.50.0/24'"));
      assert.ok(pwReconcile.includes("passwall2.nsp_pw_shunt.enable_geoview_ip='0'"));
      assert.equal(pwReconcile.includes("enable_geoview_ip='1'"), false);
      assert.equal(/uci\s+(?:set|add|delete|del_list|add_list)\s+passwall2\.@?global/i.test(pwReconcile), false);
      assert.ok(pwEnable.includes("NSP_PASSWALL2_SHARED_LAN_ENABLE"));
      assert.ok(pwEnable.includes("passwall2.@global[0].localhost_proxy='0'"));

      // All 7 original order files stayed byte-for-byte unchanged!
      for (const [rel, origBuf] of originalSevenBytes) {
        assert.deepEqual(readFileSync(join(orderDir, rel)), origBuf);
      }

      // Unknown extra key inside originalSharedLanProfile MUST fail closed!
      const badOptInCfg = join(cfgDir, "bad-optin.json");
      writeFileSync(
        badOptInCfg,
        JSON.stringify({
          ...cliConfig,
          deviceLayout: {
            ...cliConfig.deviceLayout,
            passwall2Options: {
              originalSharedLanProfile: {
                ...cliConfig.deviceLayout.passwall2Options!.originalSharedLanProfile!,
                arbitraryExtraField: true,
              },
            },
          },
        }),
        { mode: 0o600 },
      );
      chmodSync(badOptInCfg, 0o600);
      assert.throws(
        () => runXr30MasterSupplementFromVerifiedOrder({ action: "stage", credentialsDir: credDir, configFile: badOptInCfg, outputDir: suppOutputDir, now }),
        (err) => err instanceof TrafficControlDomainError && err.code === "router_cli_forbidden_override_field",
      );

      const rb = runXr30MasterSupplementFromVerifiedOrder({
        action: "readback",
        credentialsDir: credDir,
        configFile: cfgPath,
        outputDir: suppOutputDir,
      });
      assert.equal(rb.readbackStatus, "staged_readback_verified");
      assert.equal(rb.supplementBundleSha256, staged.supplementBundleSha256);

      const rolled = runXr30MasterSupplementFromVerifiedOrder({
        action: "rollback",
        credentialsDir: credDir,
        configFile: cfgPath,
        outputDir: suppOutputDir,
      });
      assert.equal(rolled.rollbackStatus, "rolled_back_owned_only");
      assert.equal(rolled.removedFileCount, staged.fileCount);
    } finally {
      rmSync(credDir, { recursive: true, force: true });
      rmSync(orderStageRoot, { recursive: true, force: true });
      rmSync(suppOutputDir, { recursive: true, force: true });
      rmSync(cfgDir, { recursive: true, force: true });
    }
  });
});
