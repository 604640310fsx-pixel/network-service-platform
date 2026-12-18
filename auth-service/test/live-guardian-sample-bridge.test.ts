import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { buildApp } from "../src/app.js";
import type { DatabaseConnection } from "../src/db.js";
import { issueCsrfToken } from "../src/http/csrf.js";
import { computeSessionTokenHash, generateSessionToken } from "../src/session/session-token.js";
import {
  createValidatedLiveGuardianSampleBridge,
  deriveLiveGuardianSampleClientId,
  LIVE_GUARDIAN_SAMPLE_BINDINGS_FILENAME,
  LIVE_GUARDIAN_SAMPLE_BINDINGS_KIND,
  LIVE_GUARDIAN_SAMPLE_ONBOARD_EVENT,
  loadTrustedLiveGuardianSampleBridge,
  readLiveGuardianSampleStatus,
  type LiveGuardianSampleSummary,
} from "../src/traffic/live-guardian-sample-bridge.js";
import { createRouterActivationPlan } from "../src/traffic/router-device-activation.js";
import { appendRouterDelivery } from "../src/traffic/router-onboarding-state.js";
import {
  acknowledgeRouterStagedDelivery,
  acknowledgeRouterStandardSupplementDelivery,
  assignRouterDevice,
  claimRouterDevice,
  fetchRouterStagedDeliveryBundle,
  fetchRouterStandardSupplementBundle,
  prepareRouterDevicePreflightBundle,
  reportRouterDevice,
} from "../src/traffic/router-onboarding.js";
import {
  loadTrustedXr30RuntimeMasterProvider,
  XR30_OPKG_MANIFEST_KIND,
  XR30_STANDARD_SAMPLE_WG_LAYOUT,
} from "../src/traffic/router-runtime-master.js";
import { routerManagementTarget } from "../src/traffic/router-slot-leases.js";
import {
  loadTrustedStockSampleAdmissionEvidence,
  ROUTER_STOCK_SAMPLE_EVIDENCE_FILENAME,
  ROUTER_STOCK_SAMPLE_EVIDENCE_KIND,
} from "../src/traffic/router-stock-sample-admission.js";
import { createWireGuardKeyPossessionProof, generateWireGuardKeyPair } from "../src/traffic/router-wg-key-pairing.js";
import { encryptTrafficSecret } from "../src/traffic/traffic-crypto.js";
import { recordTrafficEvent, TrafficControlDomainError } from "../src/traffic/traffic-service.js";
import { insertAuthenticationUser, withAuthenticationDatabase } from "./auth/helpers.js";
import { CSRF_KEY, DELIVERY_KEYRING, TOKEN_KEYRING } from "./payment/helpers.js";

const ORIGINAL_COPY_ONBOARD_SCRIPT =
  process.env.LIVE_GUARDIAN_SAMPLE_ONBOARD_SCRIPT ??
  "/private/tmp/nsp-admin12-vq86x06s/workspace/xr30-live-guardian-original-copy/bin/onboard_vip_customer.py";

const sha256 = (value: string | Buffer) => createHash("sha256").update(value).digest("hex");

function seedStockSampleInventory(db: DatabaseConnection, now: Date) {
  const nowIso = now.toISOString();
  const insertNode = (code: string, ip: string, baseUrl: string) => {
    const encUrl = encryptTrafficSecret(baseUrl, "xui_node_url", code, TOKEN_KEYRING);
    const encTok = encryptTrafficSecret(`tok-${code}`, "xui_node_token", code, TOKEN_KEYRING);
    return Number(
      db.prepare(
        `INSERT INTO xui_nodes (
          code, label, region, relay_ip, public_host, billing_multiplier, is_enabled,
          url_key_version, url_nonce, url_ciphertext, url_tag,
          token_key_version, token_nonce, token_ciphertext, token_tag,
          created_at, updated_at
        ) VALUES (?, ?, 'HK', ?, ?, 2, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).run(
        code, `Stock Relay ${code}`, ip, ip,
        encUrl.keyVersion, encUrl.nonce, encUrl.ciphertext, encUrl.tag,
        encTok.keyVersion, encTok.nonce, encTok.ciphertext, encTok.tag,
        nowIso, nowIso,
      ).lastInsertRowid,
    );
  };
  const r1Id = insertNode("r1-lg-bridge", "192.0.2.141", "https://192.0.2.141:2053/panel");
  const r2Id = insertNode("r2-lg-bridge", "192.0.2.142", "https://192.0.2.142:2053/panel");

  const insertHost = (key: string, region: string, ip: string) =>
    Number(
      db.prepare(
        `INSERT INTO residential_exit_hosts (
          host_key, label, region, isp, primary_ip, source_type, created_at, updated_at
        ) VALUES (?, ?, ?, 'SynISP', ?, 'managed_host', ?, ?)`,
      ).run(key, `Exit Host ${key}`, region, ip, nowIso, nowIso).lastInsertRowid,
    );
  const h1Id = insertHost("host-lg-e1", "US", "198.51.100.41");
  const h2Id = insertHost("host-lg-e2", "TW", "203.0.113.42");

  const insertExit = (
    key: string, hostId: number, region: string,
    exitClass: "proxy" | "wg_carrier", protocol: "socks" | "freedom_redirect",
    ip: string, port: number,
  ) =>
    Number(
      db.prepare(
        `INSERT INTO residential_exits (
          exit_key, host_id, label, region, exit_class, protocol, connect_host, connect_port,
          egress_ip, allocation_mode, max_accounts, purity_status, health_status, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'exclusive', 1, 'clean', 'ok', ?, ?)`,
      ).run(key, hostId, `Exit ${key}`, region, exitClass, protocol, ip, port, ip, nowIso, nowIso).lastInsertRowid,
    );
  const e1Proxy = insertExit("lg-e1-proxy", h1Id, "US", "proxy", "socks", "198.51.100.41", 26001);
  const e1Carrier = insertExit("lg-e1-wg", h1Id, "US", "wg_carrier", "freedom_redirect", "198.51.100.41", 51820);
  const e2Carrier = insertExit("lg-e2-wg", h2Id, "TW", "wg_carrier", "freedom_redirect", "203.0.113.42", 51820);

  return { r1Id, r2Id, h1Id, h2Id, e1Proxy, e1Carrier, e2Carrier };
}

function buildStockEvidence(
  ids: ReturnType<typeof seedStockSampleInventory>,
  now: Date,
) {
  const requestId = randomUUID();
  const fieldEpochId = "epoch-lg-bridge-20261216";
  const approvedDeviceCommitment = sha256("synthetic-lg-bridge-device-token");
  const e1ServerPub = generateWireGuardKeyPair().publicKey;
  const e2ServerPub = generateWireGuardKeyPair().publicKey;
  const placedKeys = {
    e1Bus: generateWireGuardKeyPair().publicKey,
    e1Prb: generateWireGuardKeyPair().publicKey,
    e2Bus: generateWireGuardKeyPair().publicKey,
  };
  const capturedAt = new Date(now.getTime() - 60_000).toISOString();
  const expiresAt = new Date(now.getTime() + 3_600_000).toISOString();
  const obsAt = new Date(now.getTime() - 10_000).toISOString();

  const makeRelay = (
    role: "R1" | "R2",
    nodeId: number,
    ip: string,
    inst: string,
    liveE1: string,
    liveE2: string,
    dailyE1: string,
  ) => ({
    role,
    nodeId,
    physicalRelayIp: ip,
    xuiVersion: "3.4.1",
    activeInstanceId: inst,
    inboundId: 1,
    inboundTag: "inbound-443",
    inboundPort: 443,
    inboundRemark: `${role}-443`,
    preexistingClientEmails: ["legacy-other-cust"],
    dedicatedClients: [
      { legRole: "live_e1", clientUuid: randomUUID(), clientEmail: liveE1, subId: "sub-lg", flow: "xtls-rprx-vision", expectedOutboundTag: "out-e1-wg", exitGroupKey: "eg-e1-wg" },
      { legRole: "live_e2", clientUuid: randomUUID(), clientEmail: liveE2, subId: "sub-lg", flow: "xtls-rprx-vision", expectedOutboundTag: "out-e2-wg", exitGroupKey: "eg-e2-wg" },
      { legRole: "daily_e1", clientUuid: randomUUID(), clientEmail: dailyE1, subId: "sub-lg", flow: "", expectedOutboundTag: "out-e1-proxy", exitGroupKey: "eg-e1-proxy" },
    ].map((c) => ({
      ...c,
      runtimePresenceProof: {
        activeInstanceId: inst,
        fieldEpochId,
        inboundId: 1,
        inboundTag: "inbound-443",
        inboundDigestSha256: sha256(`${role}-${c.clientEmail}`),
        observedAt: obsAt,
      },
    })),
    routeTests: [
      { activeInstanceId: inst, fieldEpochId, inboundTag: "inbound-443", clientEmail: liveE1, network: "udp", matchedOutboundTag: "out-e1-wg", observedAt: obsAt },
      { activeInstanceId: inst, fieldEpochId, inboundTag: "inbound-443", clientEmail: liveE2, network: "udp", matchedOutboundTag: "out-e2-wg", observedAt: obsAt },
      { activeInstanceId: inst, fieldEpochId, inboundTag: "inbound-443", clientEmail: dailyE1, network: "tcp", matchedOutboundTag: "out-e1-proxy", observedAt: obsAt },
      { activeInstanceId: inst, fieldEpochId, inboundTag: "inbound-443", clientEmail: dailyE1, network: "udp", matchedOutboundTag: "out-e1-proxy", observedAt: obsAt },
    ],
    unassignedCanaryRouteTest: {
      activeInstanceId: inst,
      fieldEpochId,
      inboundTag: "inbound-443",
      clientEmail: `canary-${role.toLowerCase()}`,
      network: "tcp",
      matchedOutboundTag: "blackhole",
      expectedBlackholeTag: "blackhole",
      observedAt: obsAt,
    },
  });

  return {
    kind: ROUTER_STOCK_SAMPLE_EVIDENCE_KIND,
    schemaVersion: 1,
    fieldIntent: {
      requestId,
      fieldEpochId,
      fixedGroupId: "grp-lg-bridge-01",
      operatorRef: "mgr-lg-bridge-20261216",
      displayName: "XR30 Sample Bridge Demo",
      approvedDeviceCommitment,
      capturedAt,
      expiresAt,
    },
    relays: [
      makeRelay("R1", ids.r1Id, "192.0.2.141", "r1-inst-lg", "live-sample-r1-e1", "live-sample-r1-e2", "app-sample-r1-e1"),
      makeRelay("R2", ids.r2Id, "192.0.2.142", "r2-inst-lg", "live-sample-r2-e1", "live-sample-r2-e2", "app-sample-r2-e1"),
    ],
    exits: [
      {
        role: "E1",
        hostId: ids.h1Id,
        proxyExitId: ids.e1Proxy,
        carrierExitId: ids.e1Carrier,
        authoritativeRegion: "US",
        managementJumpProof: {
          jumpId: "jump-lg-e1",
          whitelistEntryId: "wl-lg-e1",
          whitelistEgressIp: "198.51.100.200",
          verifiedAt: obsAt,
          fieldEpochId,
        },
        wgInterfaceOwnership: {
          interfaceName: "nspxr30wg",
          listenPort: 51820,
          serverPublicKey: e1ServerPub,
          interfaceDigestSha256: sha256("e1-nspxr30wg"),
          observedAt: obsAt,
          fieldEpochId,
          assignedSlots: [
            {
              role: "e1_business",
              cidr: "10.99.210.0/30",
              serverAddress: "10.99.210.1",
              clientAddress: "10.99.210.2",
              slotOccupiedByForeignPeer: false,
              placedDevicePublicKey: placedKeys.e1Bus,
            },
            {
              role: "e1_probe",
              cidr: "10.99.210.4/30",
              serverAddress: "10.99.210.5",
              clientAddress: "10.99.210.6",
              slotOccupiedByForeignPeer: false,
              placedDevicePublicKey: placedKeys.e1Prb,
            },
          ],
        },
      },
      {
        role: "E2",
        hostId: ids.h2Id,
        proxyExitId: null,
        carrierExitId: ids.e2Carrier,
        authoritativeRegion: "TW",
        wgInterfaceOwnership: {
          interfaceName: "nspxr30wg",
          listenPort: 51820,
          serverPublicKey: e2ServerPub,
          interfaceDigestSha256: sha256("e2-nspxr30wg"),
          observedAt: obsAt,
          fieldEpochId,
          assignedSlots: [
            {
              role: "e2_business",
              cidr: "10.99.211.0/30",
              serverAddress: "10.99.211.1",
              clientAddress: "10.99.211.2",
              slotOccupiedByForeignPeer: false,
              placedDevicePublicKey: placedKeys.e2Bus,
            },
          ],
        },
      },
    ],
    independentFlowProofs: {
      status: "pending_field_evidence",
      pendingReason: "awaiting_device_shipment",
    },
  };
}

test("Live-Guardian sample bridge enforces strict server-side gates, executes sole onboard_vip_customer.py provision-all 1->5 locally, preserves UNKNOWN 20-col & isolated port, and reports missing facts honestly", async () => {
  assert.equal(existsSync(ORIGINAL_COPY_ONBOARD_SCRIPT), true, `Missing original copy script: ${ORIGINAL_COPY_ONBOARD_SCRIPT}`);

  const tempRoot = realpathSync(mkdtempSync(join(tmpdir(), "nsp-lg-bridge-")));
  chmodSync(tempRoot, 0o700);
  const credDir = join(tempRoot, "creds");
  const lgHome = join(tempRoot, "live-guardian-home");
  chmodSync(tempRoot, 0o700);

  try {
    // 1. Server-side bridge validation gates
    assert.throws(
      () =>
        createValidatedLiveGuardianSampleBridge({
          nodeEnv: "production",
          noRemoteWrites: true,
          onboardScriptPath: ORIGINAL_COPY_ONBOARD_SCRIPT,
          liveGuardianHome: lgHome,
        }),
      (err: unknown) => err instanceof TrafficControlDomainError && err.statusCode === 403,
    );
    assert.throws(
      () =>
        createValidatedLiveGuardianSampleBridge({
          nodeEnv: "test",
          noRemoteWrites: false,
          onboardScriptPath: ORIGINAL_COPY_ONBOARD_SCRIPT,
          liveGuardianHome: lgHome,
        }),
      (err: unknown) => err instanceof TrafficControlDomainError && err.statusCode === 403,
    );
    assert.throws(
      () =>
        createValidatedLiveGuardianSampleBridge({
          nodeEnv: "test",
          noRemoteWrites: true,
          onboardScriptPath: ORIGINAL_COPY_ONBOARD_SCRIPT,
          liveGuardianHome: lgHome,
          isolatedMenuPort: 18799,
        }),
      (err: unknown) => err instanceof TrafficControlDomainError && err.code === "live_guardian_sample_invalid_isolated_menu_port",
    );
    assert.throws(
      () =>
        createValidatedLiveGuardianSampleBridge({
          nodeEnv: "test",
          noRemoteWrites: true,
          onboardScriptPath: "/bin/sh",
          liveGuardianHome: lgHome,
        }),
      (err: unknown) => err instanceof TrafficControlDomainError && err.code === "live_guardian_sample_script_invalid",
    );

    const bridge = createValidatedLiveGuardianSampleBridge({
      nodeEnv: "test",
      noRemoteWrites: true,
      onboardScriptPath: ORIGINAL_COPY_ONBOARD_SCRIPT,
      liveGuardianHome: lgHome,
      isolatedMenuPort: 18911,
      chatIdSha256: sha256("oc_synth_fsx_group_only"),
    });

    await withAuthenticationDatabase(async (database) => {
      const now = new Date("2026-12-16T08:30:00.000Z");
      const adminId = insertAuthenticationUser(database, {
        email: "admin-lg-bridge@demo.invalid",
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
        session.tokenHash,
        session.hmacKeyVersion,
        adminId,
        famId,
        now.toISOString(),
        new Date(now.getTime() + 3600_000).toISOString(),
        now.toISOString(),
      );
      const csrfToken = issueCsrfToken(CSRF_KEY, computeSessionTokenHash(session.rawToken, TOKEN_KEYRING).tokenHash);
      const adminHeaders = {
        cookie: `__Host-web_session=${session.rawToken}`,
        "x-csrf-token": csrfToken,
      };

      const ids = seedStockSampleInventory(database, now);
      const evJson = buildStockEvidence(ids, now);
      const evText = JSON.stringify(evJson, null, 2) + "\n";
      mkdirSync(credDir, { recursive: true, mode: 0o700 });
      chmodSync(credDir, 0o700);
      writeFileSync(join(credDir, ROUTER_STOCK_SAMPLE_EVIDENCE_FILENAME), evText, { mode: 0o600 });
      chmodSync(join(credDir, ROUTER_STOCK_SAMPLE_EVIDENCE_FILENAME), 0o600);
      const evidence = loadTrustedStockSampleAdmissionEvidence(
        credDir,
        ROUTER_STOCK_SAMPLE_EVIDENCE_FILENAME,
        now,
      );

      const app = buildApp({
        trafficAdmin: {
          database,
          tokenHmacKeyring: TOKEN_KEYRING,
          encKeyring: TOKEN_KEYRING,
          deliveryEncKeyring: DELIVERY_KEYRING,
          csrfSigningKey: CSRF_KEY,
          allowLocalLoopback: true,
          noRemoteWrites: true,
          nodeEnv: "test",
          stockSampleAdmissionEvidence: evidence,
          liveGuardianSampleBridge: bridge,
          routerOnboarding: {
            prepareDeviceBundle: prepareRouterDevicePreflightBundle,
            authorizeDeviceTransport: () => false,
          },
          now: () => now,
        },
      });

      try {
        // 2. Admit authorized stock-sample order through existing /admin#traffic one-click route
        const admitRes = await app.inject({
          method: "POST",
          url: "/api/admin/traffic/one-click-provision",
          headers: adminHeaders,
          payload: {
            mode: "new_account",
            exitSource: "pool",
            preset: "router_wg_live",
            nodeIds: [ids.r1Id, ids.r2Id],
            exitId: ids.e1Proxy,
            displayName: "XR30 Sample Bridge Demo",
            stockSampleAdmission: {
              requestId: evidence.fieldIntent.requestId,
              fieldEpochId: evidence.fieldIntent.fieldEpochId,
              evidenceSha256: evidence.evidenceSha256,
            },
          },
        });
        assert.equal(admitRes.statusCode, 200, admitRes.body);
        const admitted = admitRes.json() as {
          readonly account: {
            readonly id: number;
            readonly routerDelivery: {
              readonly configurationVersion: string;
              readonly liveGuardianSample?: LiveGuardianSampleSummary;
            };
          };
        };
        const accountId = admitted.account.id;
        const cfgVer = admitted.account.routerDelivery.configurationVersion;
        assert.equal(admitted.account.routerDelivery.liveGuardianSample?.status, "ready_for_local_onboard");
        assert.equal(admitted.account.routerDelivery.liveGuardianSample?.isolatedMenuPort, 18911);
        assert.equal(admitted.account.routerDelivery.liveGuardianSample?.localMenuServiceStarted, false);

        // 3. Reject client-supplied extra path/command/home fields
        const badBodyRes = await app.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${accountId}/router-delivery/provision_live_guardian_sample`,
          headers: adminHeaders,
          payload: {
            configurationVersion: cfgVer,
            liveGuardianHome: "/tmp/attacker",
          },
        });
        assert.equal(badBodyRes.statusCode, 400);

        // 4. Execute sole original onboard_vip_customer.py provision-all 1->5 locally via admin action
        const provRes = await app.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${accountId}/router-delivery/provision_live_guardian_sample`,
          headers: adminHeaders,
          payload: { configurationVersion: cfgVer },
        });
        assert.equal(provRes.statusCode, 200, provRes.body);
        const provBody = provRes.json() as {
          readonly delivery: { readonly liveGuardianSample?: LiveGuardianSampleSummary };
        };
        const lg = provBody.delivery.liveGuardianSample;
        assert.ok(lg);
        assert.equal(lg.entrypoint, "bin/onboard_vip_customer.py");
        assert.equal(lg.clientId, deriveLiveGuardianSampleClientId(accountId));
        assert.equal(lg.status, "local_onboard_completed_with_pending_steps");
        assert.equal(lg.workspaceRegistered, true);
        assert.equal(lg.workspaceFileCount, 6);
        assert.equal(lg.sandboxL1L4Verified, true);
        assert.equal(lg.vipDiagUsesEnvHome, true);
        assert.equal(lg.exit20ColStatus, "unknown_not_enabled");
        assert.equal(lg.packetLossDisplay, "UNKNOWN");
        assert.equal(lg.networkHealthDisplay, "UNKNOWN");
        assert.equal(lg.billingAvailable, false);
        assert.equal(lg.feishuGroupBindAndMenu, "pending_not_executed");
        assert.equal(lg.isolatedMenuPort, 18911);
        assert.equal(lg.localMenuServiceStarted, false);
        assert.equal(lg.remoteActionsExecuted, false);

        const stepById = new Map(lg.steps.map((s) => [s.id, s]));
        assert.equal(stepById.get("gen_keys")?.status, "pending");
        assert.equal(stepById.get("deploy_exit")?.status, "pending");
        assert.equal(stepById.get("deploy_exit")?.reason, "wg_skipped_existing_exit_20col_not_enabled");
        assert.equal(stepById.get("deploy_relay")?.status, "skipped_existing");
        assert.equal(stepById.get("deploy_router")?.status, "pending");
        assert.equal(stepById.get("onboard_workspace")?.status, "completed_local");

        // 5. Verify actual disk artifacts in dedicated LIVE_GUARDIAN_HOME & vip_diag.py LIVE_GUARDIAN_HOME resolution
        const wsDir = join(lgHome, "vip-workspaces", lg.clientId);
        const stDisk = JSON.parse(readFileSync(join(wsDir, "sanitized_status.json"), "utf8")) as Record<string, unknown>;
        assert.equal(stDisk.sample_guard_mode, true);
        assert.equal(stDisk.packet_loss_pct, "UNKNOWN");
        assert.equal(stDisk.network_health, "UNKNOWN");
        const diagOut = execFileSync(
          "/usr/bin/python3",
          [join(wsDir, "vip_diag.py"), "switch_relay", "--target", "backup"],
          { env: { PATH: "/usr/bin:/bin", LIVE_GUARDIAN_HOME: lgHome }, encoding: "utf8" },
        );
        assert.ok(diagOut.includes("已拦截"), diagOut);

        // 6. Overview readback reflects disk state & recorded audit event
        const ovRes = await app.inject({
          method: "GET",
          url: "/api/admin/traffic/overview",
          headers: adminHeaders,
        });
        assert.equal(ovRes.statusCode, 200);
        const ov = ovRes.json() as {
          readonly accounts: readonly { readonly id: number; readonly routerDelivery?: { readonly liveGuardianSample?: LiveGuardianSampleSummary } }[];
        };
        const ovAcct = ov.accounts.find((a) => a.id === accountId);
        assert.equal(ovAcct?.routerDelivery?.liveGuardianSample?.workspaceFileCount, 6);
        assert.equal(ovAcct?.routerDelivery?.liveGuardianSample?.exit20ColStatus, "unknown_not_enabled");

        const evCount = (
          database
            .prepare("SELECT COUNT(*) AS n FROM traffic_control_events WHERE account_id = ? AND event_type = ?")
            .all(accountId, LIVE_GUARDIAN_SAMPLE_ONBOARD_EVENT)[0] as { readonly n: number }
        ).n;
        assert.equal(evCount, 1);

        // 7. Missing-fact order (stock pin present, but no WG lease peers -> Step 2 blocked, zero fake 192.0.2.13)
        const missingAcctId = Number(
          database.prepare(
            `INSERT INTO traffic_accounts (
              account_key, display_name, monthly_quota_bytes, extra_quota_bytes, cycle_used_2x_bytes,
              cycle_days, cycle_started_at, status, created_at, updated_at
            ) VALUES ('xr30-missing-wg', 'XR30 Missing WG Fact', 0, 0, 0, 30, ?, 'active', ?, ?)`,
          ).run(now.toISOString(), now.toISOString(), now.toISOString()).lastInsertRowid,
        );
        const missDelId = randomUUID();
        const missCfgVer = sha256("missing-wg-cfg-ver");
        recordTrafficEvent(database, {
          eventType: "router_plan_ready",
          accountId: missingAcctId,
          actorAdminId: adminId,
          summary: "xr30-missing-wg",
          details: {
            admissionMode: "stock_3x_sample_evidence_v1",
            generation: 99,
            stockSampleDevicePin: {
              approvedDeviceCommitment: sha256("miss-tok"),
              placedDevicePublicKeys: {
                e1_business: generateWireGuardKeyPair().publicKey,
                e1_probe: generateWireGuardKeyPair().publicKey,
                e2_business: generateWireGuardKeyPair().publicKey,
              },
              fieldEpochId: "epoch-missing",
              evidenceSha256: sha256("miss-ev"),
              generation: 99,
            },
          },
          createdAt: now.toISOString(),
        });
        appendRouterDelivery(
          database,
          { accountId: missingAcctId, generation: 99, deliveryId: missDelId, configurationVersion: missCfgVer, phase: "staged" },
          now.toISOString(),
          adminId,
        );
        const missRes = await app.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${missingAcctId}/router-delivery/provision_live_guardian_sample`,
          headers: adminHeaders,
          payload: { configurationVersion: missCfgVer },
        });
        assert.equal(missRes.statusCode, 200, missRes.body);
        const missLg = (missRes.json() as { readonly delivery: { readonly liveGuardianSample?: LiveGuardianSampleSummary } }).delivery.liveGuardianSample;
        assert.ok(missLg);
        assert.equal(missLg.status, "local_onboard_completed_with_blocked_steps");
        const missStep2 = missLg.steps.find((s) => s.id === "deploy_exit");
        assert.equal(missStep2?.status, "blocked");
        assert.equal(missStep2?.reason, "missing_fact_exit_wg_ip");
        const missCfg = JSON.parse(readFileSync(join(lgHome, "config", "guardian_config.json"), "utf8")) as {
          readonly vip_customers: Record<string, { readonly exits: readonly { readonly wg_ip: string }[] }>;
        };
        assert.equal(missCfg.vip_customers[missLg.clientId]?.exits[0]?.wg_ip, "");
      } finally {
        await app.close();
      }
    });
  } finally {
    rmSync(tempRoot, { recursive: true, force: true });
  }
});

async function seedPairedStandardRouterOrder(
  db: DatabaseConnection,
  suffix: string,
  now: Date,
  adminId: number,
  userNote: string,
  relayIpPair: readonly [string, string],
  exitIpPair: readonly [string, string],
  wgBaseThirdOctet: number,
) {
  const nowIso = now.toISOString();
  const insertNode = (code: string, ip: string, port: number) => {
    const baseUrl = `http://127.0.0.1:${port}`;
    const apiToken = `tok-${code}`;
    const encUrl = encryptTrafficSecret(baseUrl, "xui_node_url", code, TOKEN_KEYRING);
    const encTok = encryptTrafficSecret(apiToken, "xui_node_token", code, TOKEN_KEYRING);
    return {
      id: Number(
        db.prepare(
          `INSERT INTO xui_nodes (
            code, label, region, relay_ip, public_host, billing_multiplier, is_enabled,
            url_key_version, url_nonce, url_ciphertext, url_tag,
            token_key_version, token_nonce, token_ciphertext, token_tag,
            created_at, updated_at
          ) VALUES (?, ?, 'SG', ?, ?, 2, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        ).run(
          code, `Standard Relay ${code}`, ip, ip,
          encUrl.keyVersion, encUrl.nonce, encUrl.ciphertext, encUrl.tag,
          encTok.keyVersion, encTok.nonce, encTok.ciphertext, encTok.tag,
          nowIso, nowIso,
        ).lastInsertRowid,
      ),
      auth: { baseUrl, apiToken },
      ip,
    };
  };
  const r1 = insertNode(`r1-${suffix}`, relayIpPair[0], 24801);
  const r2 = insertNode(`r2-${suffix}`, relayIpPair[1], 24802);

  const insertHost = (key: string, region: string, ip: string) =>
    Number(
      db.prepare(
        `INSERT INTO residential_exit_hosts (
          host_key, label, region, isp, primary_ip, source_type, created_at, updated_at
        ) VALUES (?, ?, ?, 'SynISP', ?, 'managed_host', ?, ?)`,
      ).run(key, `Exit Host ${key}`, region, ip, nowIso, nowIso).lastInsertRowid,
    );
  const h1Id = insertHost(`host-e1-${suffix}`, "US", exitIpPair[0]);
  const h2Id = insertHost(`host-e2-${suffix}`, "TW", exitIpPair[1]);

  const insertExit = (
    key: string,
    hostId: number,
    exitClass: "proxy" | "wg_carrier",
    protocol: "socks" | "freedom_redirect",
    ip: string,
    port: number,
  ) =>
    Number(
      db.prepare(
        `INSERT INTO residential_exits (
          exit_key, host_id, label, region, exit_class, protocol, connect_host, connect_port,
          egress_ip, allocation_mode, max_accounts, purity_status, health_status, created_at, updated_at
        ) VALUES (?, ?, ?, 'US', ?, ?, ?, ?, ?, 'exclusive', 1, 'clean', 'ok', ?, ?)`,
      ).run(key, hostId, `Exit ${key}`, exitClass, protocol, ip, port, ip, nowIso, nowIso).lastInsertRowid,
    );
  const e1Proxy = insertExit(`e1-proxy-${suffix}`, h1Id, "proxy", "socks", exitIpPair[0], 26101);
  const e2Proxy = insertExit(`e2-proxy-${suffix}`, h2Id, "proxy", "socks", exitIpPair[1], 26102);
  const e1Carrier = insertExit(`e1-wg-${suffix}`, h1Id, "wg_carrier", "freedom_redirect", exitIpPair[0], 51820);
  const e2Carrier = insertExit(`e2-wg-${suffix}`, h2Id, "wg_carrier", "freedom_redirect", exitIpPair[1], 51820);

  const accountId = Number(
    db.prepare(
      `INSERT INTO traffic_accounts (
        account_key, display_name, monthly_quota_bytes, extra_quota_bytes, cycle_used_2x_bytes,
        cycle_days, cycle_started_at, status, note, created_at, updated_at
      ) VALUES (?, ?, ?, 0, 0, 30, ?, 'active', ?, ?, ?)`,
    ).run(
      `xr30-unified-${suffix}`,
      `XR30 Unified ${suffix}`,
      300 * 1_073_741_824,
      nowIso,
      userNote,
      nowIso,
      nowIso,
    ).lastInsertRowid,
  );

  const specs = [
    { purpose: "live" as const, path: "R1E1" as const, relayId: r1.id, exitId: e1Proxy, role: "live" as const, email: `live-${suffix}-r1e1`, uuid: randomUUID() },
    { purpose: "live" as const, path: "R1E2" as const, relayId: r1.id, exitId: e2Proxy, role: "backup" as const, email: `live-${suffix}-r1e2`, uuid: randomUUID() },
    { purpose: "live" as const, path: "R2E1" as const, relayId: r2.id, exitId: e1Proxy, role: "live" as const, email: `live-${suffix}-r2e1`, uuid: randomUUID() },
    { purpose: "live" as const, path: "R2E2" as const, relayId: r2.id, exitId: e2Proxy, role: "backup" as const, email: `live-${suffix}-r2e2`, uuid: randomUUID() },
    { purpose: "daily" as const, path: "R1E1" as const, relayId: r1.id, exitId: e1Proxy, role: "app" as const, email: `app-${suffix}-r1e1`, uuid: randomUUID() },
    { purpose: "daily" as const, path: "R2E1" as const, relayId: r2.id, exitId: e1Proxy, role: "app" as const, email: `app-${suffix}-r2e1`, uuid: randomUUID() },
  ];
  const legs = [];
  for (const s of specs) {
    const bindingId = Number(
      db.prepare(
        `INSERT INTO traffic_account_bindings (
          account_id, node_id, inbound_id, inbound_port, client_uuid, client_email, sub_id,
          role, exit_group_key, outbound_tag, route_status, exclude_from_sub, remote_enabled,
          created_at, updated_at
        ) VALUES (?, ?, 1, 443, ?, ?, 'sub-uni', ?, 'eg-uni', 'out-uni', 'routed', 1, 0, ?, ?)`,
      ).run(accountId, s.relayId, s.uuid, s.email, s.role, nowIso, nowIso).lastInsertRowid,
    );
    legs.push({ purpose: s.purpose, path: s.path, relayId: s.relayId, exitId: s.exitId, bindingId, clientUuid: s.uuid, clientEmail: s.email });
  }

  const peers = [
    { role: "e1_business", hostId: h1Id, carrierExitId: e1Carrier, egressIp: exitIpPair[0], cidr: `10.198.${wgBaseThirdOctet}.0/30`, serverAddress: `10.198.${wgBaseThirdOctet}.1`, clientAddress: `10.198.${wgBaseThirdOctet}.2` },
    { role: "e1_probe", hostId: h1Id, carrierExitId: e1Carrier, egressIp: exitIpPair[0], cidr: `10.198.${wgBaseThirdOctet}.4/30`, serverAddress: `10.198.${wgBaseThirdOctet}.5`, clientAddress: `10.198.${wgBaseThirdOctet}.6` },
    { role: "e2_business", hostId: h2Id, carrierExitId: e2Carrier, egressIp: exitIpPair[1], cidr: `10.198.${wgBaseThirdOctet + 1}.0/30`, serverAddress: `10.198.${wgBaseThirdOctet + 1}.1`, clientAddress: `10.198.${wgBaseThirdOctet + 1}.2` },
  ];
  const planJson = {
    relays: [
      {
        nodeId: r1.id,
        managementTarget: routerManagementTarget(r1.auth),
        physicalRelayIp: r1.ip,
        fixedInboundTag: "inbound-443",
        clients: legs.filter((l) => l.relayId === r1.id).map((l) => ({ inboundId: 1, clientUuid: l.clientUuid, clientEmail: l.clientEmail, subId: "sub-uni", flow: "" })),
      },
      {
        nodeId: r2.id,
        managementTarget: routerManagementTarget(r2.auth),
        physicalRelayIp: r2.ip,
        fixedInboundTag: "inbound-443",
        clients: legs.filter((l) => l.relayId === r2.id).map((l) => ({ inboundId: 1, clientUuid: l.clientUuid, clientEmail: l.clientEmail, subId: "sub-uni", flow: "" })),
      },
    ],
    peers,
    deferredDevicePeers: true,
    fixedGroupId: `grp-uni-${suffix}`,
    managedMeter: true,
  };
  const generation = Number(
    db.prepare(
      `INSERT INTO router_slot_leases (
        request_id, request_digest, account_id, state, binding_plan_json, created_at, updated_at
      ) VALUES (?, ?, ?, 'ready', ?, ?, ?)`,
    ).run(randomUUID(), sha256(`req-uni-${suffix}`), accountId, JSON.stringify(planJson), nowIso, nowIso).lastInsertRowid,
  );
  const activationPlan = createRouterActivationPlan(
    db,
    accountId,
    legs.map(({ purpose, path, relayId, exitId, bindingId }) => ({ purpose, path, relayId, exitId, bindingId })),
    nowIso,
    true,
  );
  db.prepare(
    `INSERT INTO traffic_control_events (
      account_id, event_type, actor_admin_id, summary, details_json, created_at
    ) VALUES (?, 'router_plan_ready', ?, ?, ?, ?)`,
  ).run(accountId, adminId, activationPlan.deliveryId, JSON.stringify({ generation, routerActivation: activationPlan }), nowIso);
  appendRouterDelivery(
    db,
    {
      accountId,
      generation,
      deliveryId: activationPlan.deliveryId,
      configurationVersion: activationPlan.configurationVersion,
      phase: "staged",
    },
    nowIso,
    adminId,
  );

  const rawDeviceToken = randomBytes(32).toString("hex");
  assignRouterDevice(db, accountId, sha256(rawDeviceToken), now, adminId);
  const claimed = await claimRouterDevice(
    db,
    prepareRouterDevicePreflightBundle,
    activationPlan.deliveryId,
    rawDeviceToken,
    () => now,
    { requireDeviceKeyPairing: true },
  );
  const wgPairs = {
    e1_business: generateWireGuardKeyPair(),
    e1_probe: generateWireGuardKeyPair(),
    e2_business: generateWireGuardKeyPair(),
  };
  const popProof = createWireGuardKeyPossessionProof({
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
  reportRouterDevice(
    db,
    activationPlan.deliveryId,
    rawDeviceToken,
    {
      challenge: claimed.challenge,
      deviceId: claimed.deviceId,
      generation: claimed.generation,
      configurationVersion: claimed.configurationVersion,
      kind: "preflight",
      bundleSha256: claimed.sha256,
      wgKeyPairing: popProof,
      legs: [],
    },
    now,
  );

  return {
    accountId,
    generation,
    deliveryId: activationPlan.deliveryId,
    configurationVersion: activationPlan.configurationVersion,
    deviceId: claimed.deviceId,
    rawDeviceToken,
  };
}

function buildSyntheticStandardMasterProvider(
  rootDir: string,
  combos: readonly {
    readonly r1Host: string;
    readonly r2Host: string;
    readonly e1Host: string;
    readonly e2Host: string;
  }[],
  manifestVariant = "v1",
) {
  const credDir = join(rootDir, "master-creds");
  const stageRoot = join(rootDir, "stage-core-7");
  const suppRoot = join(rootDir, "stage-std-15");
  for (const d of [credDir, stageRoot, suppRoot]) {
    mkdirSync(d, { recursive: true, mode: 0o700 });
    chmodSync(d, 0o700);
  }
  const manifestPath = join(credDir, "manifest.json");
  const manifestText =
    JSON.stringify(
      {
        kind: XR30_OPKG_MANIFEST_KIND,
        manifestId: "xr30-opkg-unified-syn-20261216",
        board: "cmcc,xr30-emmc",
        target: "mediatek/filogic",
        arch: "aarch64",
        kernelVersion: "6.12.108",
        distro: "Kwrt 09.23.2026",
        sourceHasPreconfiguredCustomerServices: false,
        provenance: {
          reviewedBy: "manager-synthetic-unified",
          reviewRef: "opkg-review/xr30-unified-syn",
          reviewedAt: "2026-12-16T02:00:00.000Z",
          opkgOriginVerified: true,
          transportShaOnly: false,
        },
        artifacts: [
          { name: "xray", opkgPackage: "xray-core", installedPath: "/usr/bin/xray", sha256: sha256(`syn-xray-${manifestVariant}`), sizeBytes: 18_500_000 },
          { name: "wg", opkgPackage: "wireguard-tools", installedPath: "/usr/bin/wg", sha256: sha256(`syn-wg-${manifestVariant}`), sizeBytes: 120_000 },
          { name: "tc", opkgPackage: "tc-full", opkgVersion: "6.18.0-r2", installedPath: "/usr/libexec/tc-full", sha256: sha256(`syn-tc-${manifestVariant}`), sizeBytes: 420_000 },
          { name: "sch_cake.ko", opkgPackage: "kmod-sched-cake", installedPath: "/lib/modules/6.12.108/sch_cake.ko", sha256: sha256(`syn-cake-${manifestVariant}`), sizeBytes: 88_000 },
          { name: "wireguard.ko", opkgPackage: "kmod-wireguard", installedPath: "/lib/modules/6.12.108/wireguard.ko", sha256: sha256(`syn-wg-ko-${manifestVariant}`), sizeBytes: 240_000 },
        ],
        syntheticTestOnly: true,
      },
      null,
      2,
    ) + "\n";
  writeFileSync(manifestPath, manifestText, { mode: 0o600 });
  chmodSync(manifestPath, 0o600);

  const providerPath = join(credDir, "router_xr30_runtime_master");
  writeFileSync(
    providerPath,
    JSON.stringify(
      {
        manifestPath,
        manifestSha256: sha256(manifestText),
        stagingRoot: stageRoot,
        layout: { ...XR30_STANDARD_SAMPLE_WG_LAYOUT },
        boundCombinations: combos.map((c) => ({
          board: "cmcc,xr30-emmc",
          r1Relay: { host: c.r1Host, port: 443, serverName: "r1-syn.invalid", realityPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", shortId: "0123456789abcdef" },
          r2Relay: { host: c.r2Host, port: 443, serverName: "r2-syn.invalid", realityPublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", shortId: "fedcba9876543210" },
          e1Carrier: { host: c.e1Host, port: 51820, serverPublicKey: generateWireGuardKeyPair().publicKey },
          e2Carrier: { host: c.e2Host, port: 51820, serverPublicKey: generateWireGuardKeyPair().publicKey },
          wanInterface: "eth1",
          liveClientCidr: "192.168.50.0/24",
        })),
        standardProfile: {
          enabled: true,
          supplementStagingRoot: suppRoot,
          deviceLayout: {
            liveDnsVip: "10.198.11.53",
            liveGatewayIp: "192.168.50.1",
            fallbackGatewayIp: "192.0.2.1",
            clientTag: "std-unified-xr30",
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
            },
          },
        },
      },
      null,
      2,
    ) + "\n",
    { mode: 0o600 },
  );
  chmodSync(providerPath, 0o600);
  return { credDir, provider: loadTrustedXr30RuntimeMasterProvider(credDir) };
}

function seedAuthoritativeExistingTenant(
  lgHome: string,
  cid: string,
  chatIdSha256: string,
  withFiveSourceArchive: boolean,
): Map<string, string> {
  const cfgDir = join(lgHome, "config");
  const wsDir = join(lgHome, "vip-workspaces", cid);
  const skillDir = join(wsDir, ".opencode", "skills", "tiktok-live-expert");
  const archDir = join(lgHome, "archive", cid);
  for (const d of [cfgDir, wsDir, skillDir, archDir]) {
    mkdirSync(d, { recursive: true, mode: 0o700 });
    chmodSync(d, 0o700);
  }
  const files = new Map<string, string>();
  const writeTracked = (fullPath: string, content: string, mode = 0o600) => {
    writeFileSync(fullPath, content, { mode });
    chmodSync(fullPath, mode);
    files.set(fullPath, sha256(content));
  };
  writeTracked(
    join(cfgDir, "guardian_config.json"),
    JSON.stringify(
      {
        sample_guard_mode: true,
        enforce_zero_restart_rmu: false,
        vip_customers: {
          [cid]: {
            client_id: cid,
            display_name: "XR30 FSX Authoritative Existing",
            enabled: true,
            vip_chat_id_sha256: chatIdSha256,
            sample_guard_mode: true,
            allow_remote_ssh: false,
            allow_active_probes: false,
            allow_remote_writes: false,
            allow_external_ai: false,
            operator_note: "keep-existing-note",
          },
        },
      },
      null,
      2,
    ) + "\n",
  );
  writeTracked(join(wsDir, "AGENTS.md"), "# Authoritative existing AGENTS\n");
  writeTracked(join(skillDir, "SKILL.md"), "# Authoritative existing SKILL\n");
  writeTracked(
    join(wsDir, "opencode.json"),
    JSON.stringify({ permission: { glob: "deny", grep: "deny", list: "deny", external_directory: "deny" } }) + "\n",
  );
  writeTracked(
    join(wsDir, "vip_diag.py"),
    '#!/usr/bin/env python3\nimport os\n# LIVE_GUARDIAN_HOME -> vip_diag_runner.py\n',
    0o700,
  );
  writeTracked(
    join(wsDir, "sanitized_status.json"),
    JSON.stringify({
      client_id: cid,
      sample_guard_mode: true,
      packet_loss_pct: "UNKNOWN",
      network_health: "UNKNOWN",
      quota: { billing_available: false },
    }) + "\n",
  );
  writeTracked(
    join(wsDir, "sanitized_sessions.json"),
    JSON.stringify({ client_id: cid, recent_sessions: [] }) + "\n",
  );
  if (withFiveSourceArchive) {
    const rec = "08:10:00 IDLE 127.0.0.1:51821 wg0 10 20 12 22 0 100 0 0 nowifi - 0 ok\n";
    const e1 = "09:20:01 IDLE 10 20 30 40 0 0 - - - - - - - 0 0 0 0 -\n";
    const e2 = "09:20:01 IDLE 50 60 70 80 0 0 - - - - - - - 0 0 0 0 -\n";
    const r1 = JSON.stringify({ relay_role: "R1", sampled_utc_epoch: 1797384002, roles: [{ lane_role: "live_e1", up_bytes: 10, down_bytes: 20, enabled: true }] }) + "\n";
    const r2 = JSON.stringify({ relay_role: "R2", sampled_utc_epoch: 1797384300, roles: [{ lane_role: "live_e1", up_bytes: 30, down_bytes: 40, enabled: true }] }) + "\n";
    writeTracked(join(archDir, "rec-20261216.log"), rec);
    writeTracked(join(archDir, "e1-20261216.log"), e1);
    writeTracked(join(archDir, "e2-20261216.log"), e2);
    writeTracked(join(archDir, "r1-20261216.json"), r1);
    writeTracked(join(archDir, "r2-20261216.json"), r2);
    writeTracked(
      join(archDir, "trusted_blackbox_20261216.json"),
      JSON.stringify({
        schema_version: 1,
        kind: "xr30_trusted_tenant_blackbox_archive_v1",
        client_id: cid,
        date_cst: "2026-12-16",
        sources: {
          router: { role: "XR30", file: "rec-20261216.log", sha256: sha256(rec) },
          exits: [
            { role: "E1", format: "passive_20col", file: "e1-20261216.log", sha256: sha256(e1) },
            { role: "E2", format: "passive_20col", file: "e2-20261216.log", sha256: sha256(e2) },
          ],
          relays: [
            { role: "R1", file: "r1-20261216.json", sha256: sha256(r1) },
            { role: "R2", file: "r2-20261216.json", sha256: sha256(r2) },
          ],
        },
      }) + "\n",
    );
  }
  return files;
}

test("Prebound authoritative existing tenant (xr30-fsx) adopts read-only via single stage_master_config click without overwriting files/archive, blocks second bot on same group, and rejects wrong generation or missing workspace", async () => {
  assert.equal(existsSync(ORIGINAL_COPY_ONBOARD_SCRIPT), true);
  const tempRoot = realpathSync(mkdtempSync(join(tmpdir(), "nsp-lg-prebound-")));
  chmodSync(tempRoot, 0o700);
  const lgHome = join(tempRoot, "live-guardian-home");
  mkdirSync(lgHome, { recursive: true, mode: 0o700 });
  chmodSync(lgHome, 0o700);
  const fsxChatSha = sha256("oc_synth_fsx_authoritative_group");

  try {
    const beforeDigests = seedAuthoritativeExistingTenant(lgHome, "xr30-fsx", fsxChatSha, true);

    await withAuthenticationDatabase(async (database) => {
      const now = new Date("2026-12-16T09:10:00.000Z");
      const adminId = insertAuthenticationUser(database, {
        email: "admin-prebound@demo.invalid",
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
        session.tokenHash,
        session.hmacKeyVersion,
        adminId,
        famId,
        now.toISOString(),
        new Date(now.getTime() + 3600_000).toISOString(),
        now.toISOString(),
      );
      const csrfToken = issueCsrfToken(CSRF_KEY, computeSessionTokenHash(session.rawToken, TOKEN_KEYRING).tokenHash);
      const adminHeaders = {
        cookie: `__Host-web_session=${session.rawToken}`,
        "x-csrf-token": csrfToken,
      };

      const order1 = await seedPairedStandardRouterOrder(
        database,
        "fsx1",
        now,
        adminId,
        "用户手填备注-fsx原单",
        ["192.0.2.151", "192.0.2.152"],
        ["198.51.100.51", "203.0.113.52"],
        21,
      );
      const order2SameGroup = await seedPairedStandardRouterOrder(
        database,
        "dupgrp",
        now,
        adminId,
        "同群冲突测试单",
        ["192.0.2.161", "192.0.2.162"],
        ["198.51.100.61", "203.0.113.62"],
        31,
      );

      const { credDir, provider } = buildSyntheticStandardMasterProvider(tempRoot, [
        { r1Host: "192.0.2.151", r2Host: "192.0.2.152", e1Host: "198.51.100.51", e2Host: "203.0.113.52" },
        { r1Host: "192.0.2.161", r2Host: "192.0.2.162", e1Host: "198.51.100.61", e2Host: "203.0.113.62" },
      ]);

      // Seal 0600 authoritative prebound config file inside CREDENTIALS_DIRECTORY.
      const bindingsPath = join(credDir, LIVE_GUARDIAN_SAMPLE_BINDINGS_FILENAME);
      writeFileSync(
        bindingsPath,
        JSON.stringify(
          {
            kind: LIVE_GUARDIAN_SAMPLE_BINDINGS_KIND,
            schemaVersion: 1,
            bindings: [
              {
                accountId: order1.accountId,
                deliveryId: order1.deliveryId,
                generation: order1.generation,
                clientId: "xr30-fsx",
                chatIdSha256: fsxChatSha,
                mode: "adopt_existing_readonly",
              },
            ],
          },
          null,
          2,
        ) + "\n",
        { mode: 0o600 },
      );
      chmodSync(bindingsPath, 0o600);

      const bridge = loadTrustedLiveGuardianSampleBridge({
        nodeEnv: "test",
        noRemoteWrites: true,
        credentialsDirectory: credDir,
        env: {
          LIVE_GUARDIAN_SAMPLE_ONBOARD_ENABLED: "true",
          LIVE_GUARDIAN_SAMPLE_ONBOARD_SCRIPT: ORIGINAL_COPY_ONBOARD_SCRIPT,
          LIVE_GUARDIAN_HOME: lgHome,
          LIVE_GUARDIAN_MENU_PORT: "18921",
          // Deliberately set same group SHA as default to verify second order cannot create a second bot for the same group!
          LIVE_GUARDIAN_SAMPLE_CHAT_ID_SHA256: fsxChatSha,
        },
      });
      assert.ok(bridge);

      const app = buildApp({
        trafficAdmin: {
          database,
          tokenHmacKeyring: TOKEN_KEYRING,
          encKeyring: TOKEN_KEYRING,
          deliveryEncKeyring: DELIVERY_KEYRING,
          csrfSigningKey: CSRF_KEY,
          allowLocalLoopback: true,
          noRemoteWrites: true,
          nodeEnv: "test",
          liveGuardianSampleBridge: bridge,
          routerOnboarding: {
            prepareDeviceBundle: prepareRouterDevicePreflightBundle,
            deviceKeyPairingEnabled: true,
            xr30RuntimeMasterProvider: provider,
            authorizeDeviceTransport: () => false,
          },
          now: () => now,
        },
      });

      try {
        // 1. Concurrent double-click on single `stage_master_config` action: 7 + 15 + read-only adopt xr30-fsx, zero overwrite!
        const [rA, rB] = await Promise.all([
          app.inject({
            method: "POST",
            url: `/api/admin/traffic/accounts/${order1.accountId}/router-delivery/stage_master_config`,
            headers: adminHeaders,
            payload: { configurationVersion: order1.configurationVersion },
          }),
          app.inject({
            method: "POST",
            url: `/api/admin/traffic/accounts/${order1.accountId}/router-delivery/stage_master_config`,
            headers: adminHeaders,
            payload: { configurationVersion: order1.configurationVersion },
          }),
        ]);
        assert.equal(rA.statusCode, 200, rA.body);
        assert.equal(rB.statusCode, 200, rB.body);
        const bA = rA.json() as {
          readonly stageStatus: string;
          readonly standardSupplement?: { readonly fileCount: number };
          readonly liveGuardianStatus?: string;
          readonly delivery: { readonly liveGuardianSample?: LiveGuardianSampleSummary };
        };
        const bB = rB.json() as { readonly liveGuardianStatus?: string };
        assert.deepEqual(
          [bA.liveGuardianStatus, bB.liveGuardianStatus].sort(),
          ["adopted_existing_readonly", "idempotent_noop"],
        );
        assert.equal(bA.standardSupplement?.fileCount, 15);
        assert.equal(bA.delivery.liveGuardianSample?.clientId, "xr30-fsx");
        assert.equal(bA.delivery.liveGuardianSample?.bindingMode, "adopted_existing_readonly");
        assert.equal(bA.delivery.liveGuardianSample?.adoptedExistingWithoutReceipt, true);
        assert.equal(bA.delivery.liveGuardianSample?.blackboxArchiveStatus, "trusted_archive_present");
        assert.deepEqual(bA.delivery.liveGuardianSample?.blackboxArchiveRoles, ["XR30", "E1", "E2", "R1", "R2"]);
        assert.equal(bA.delivery.liveGuardianSample?.feishuGroupBindAndMenu, "bound_existing_readonly_verified");

        // Zero second workspace created, zero bytes modified on xr30-fsx, only 1 audit event recorded!
        assert.equal(existsSync(join(lgHome, "vip-workspaces", deriveLiveGuardianSampleClientId(order1.accountId))), false);
        assert.equal(existsSync(join(lgHome, "state", "provision_all_xr30-fsx.json")), false);
        for (const [fullPath, expectedSha] of beforeDigests.entries()) {
          assert.equal(sha256(readFileSync(fullPath)), expectedSha, `Existing file unexpectedly mutated: ${fullPath}`);
        }
        const evCnt = (
          database
            .prepare("SELECT COUNT(*) AS n FROM traffic_control_events WHERE account_id = ? AND event_type = ?")
            .all(order1.accountId, LIVE_GUARDIAN_SAMPLE_ONBOARD_EVENT)[0] as { readonly n: number }
        ).n;
        assert.equal(evCnt, 1);

        // 2. Second account targeting the SAME Feishu group SHA MUST fail-closed (no second bot on fsx group)!
        const conflictRes = await app.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${order2SameGroup.accountId}/router-delivery/provision_live_guardian_sample`,
          headers: adminHeaders,
          payload: { configurationVersion: order2SameGroup.configurationVersion },
        });
        assert.equal(conflictRes.statusCode, 409);
        assert.equal(
          (conflictRes.json() as { readonly error: { readonly code: string } }).error.code,
          "live_guardian_sample_chat_group_conflict",
        );
        assert.equal(existsSync(join(lgHome, "vip-workspaces", deriveLiveGuardianSampleClientId(order2SameGroup.accountId))), false);
      } finally {
        await app.close();
      }

      // 3. Wrong generation in prebound binding -> fail-closed 409, never falls back to xr30_acct_<id>!
      const wrongGenBridge = createValidatedLiveGuardianSampleBridge({
        nodeEnv: "test",
        noRemoteWrites: true,
        onboardScriptPath: ORIGINAL_COPY_ONBOARD_SCRIPT,
        liveGuardianHome: lgHome,
        isolatedMenuPort: 18922,
        existingBindings: [
          {
            accountId: order1.accountId,
            deliveryId: order1.deliveryId,
            generation: order1.generation + 99,
            clientId: "xr30-fsx",
            chatIdSha256: fsxChatSha,
            mode: "adopt_existing_readonly",
          },
        ],
      });
      const wrongGenApp = buildApp({
        trafficAdmin: {
          database,
          tokenHmacKeyring: TOKEN_KEYRING,
          encKeyring: TOKEN_KEYRING,
          deliveryEncKeyring: DELIVERY_KEYRING,
          csrfSigningKey: CSRF_KEY,
          allowLocalLoopback: true,
          noRemoteWrites: true,
          nodeEnv: "test",
          liveGuardianSampleBridge: wrongGenBridge,
          now: () => now,
        },
      });
      try {
        const res = await wrongGenApp.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${order1.accountId}/router-delivery/provision_live_guardian_sample`,
          headers: adminHeaders,
          payload: { configurationVersion: order1.configurationVersion },
        });
        assert.equal(res.statusCode, 409);
        assert.equal(
          (res.json() as { readonly error: { readonly code: string } }).error.code,
          "live_guardian_binding_scope_mismatch",
        );
      } finally {
        await wrongGenApp.close();
      }

      // 4. Prebound existing clientId missing on disk -> fail-closed 409, never silently creates a new workspace!
      const missingExistingBridge = createValidatedLiveGuardianSampleBridge({
        nodeEnv: "test",
        noRemoteWrites: true,
        onboardScriptPath: ORIGINAL_COPY_ONBOARD_SCRIPT,
        liveGuardianHome: lgHome,
        isolatedMenuPort: 18923,
        existingBindings: [
          {
            accountId: order2SameGroup.accountId,
            deliveryId: order2SameGroup.deliveryId,
            generation: order2SameGroup.generation,
            clientId: "xr30-missing-auth",
            chatIdSha256: sha256("oc_missing_group"),
            mode: "adopt_existing_readonly",
          },
        ],
      });
      const missingApp = buildApp({
        trafficAdmin: {
          database,
          tokenHmacKeyring: TOKEN_KEYRING,
          encKeyring: TOKEN_KEYRING,
          deliveryEncKeyring: DELIVERY_KEYRING,
          csrfSigningKey: CSRF_KEY,
          allowLocalLoopback: true,
          noRemoteWrites: true,
          nodeEnv: "test",
          liveGuardianSampleBridge: missingExistingBridge,
          now: () => now,
        },
      });
      try {
        const res = await missingApp.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${order2SameGroup.accountId}/router-delivery/provision_live_guardian_sample`,
          headers: adminHeaders,
          payload: { configurationVersion: order2SameGroup.configurationVersion },
        });
        assert.equal(res.statusCode, 409);
        assert.equal(
          (res.json() as { readonly error: { readonly code: string } }).error.code,
          "live_guardian_prebound_workspace_missing",
        );
        assert.equal(existsSync(join(lgHome, "vip-workspaces", "xr30-missing-auth")), false);
      } finally {
        await missingApp.close();
      }
    });
  } finally {
    rmSync(tempRoot, { recursive: true, force: true });
  }
});

test("Standard new router order (without stock-sample pin) advances 7 + 15 + Live-Guardian 1->5 via single stage_master_config click, recovers after failure without losing prior 7+15, stays idempotent, and preserves user note", async () => {
  assert.equal(existsSync(ORIGINAL_COPY_ONBOARD_SCRIPT), true);
  const tempRoot = realpathSync(mkdtempSync(join(tmpdir(), "nsp-lg-newstd-")));
  chmodSync(tempRoot, 0o700);
  const lgHome = join(tempRoot, "live-guardian-home");
  mkdirSync(lgHome, { recursive: true, mode: 0o700 });
  chmodSync(lgHome, 0o700);

  try {
    await withAuthenticationDatabase(async (database) => {
      const now = new Date("2026-12-16T09:20:00.000Z");
      const adminId = insertAuthenticationUser(database, {
        email: "admin-newstd@demo.invalid",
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
        session.tokenHash,
        session.hmacKeyVersion,
        adminId,
        famId,
        now.toISOString(),
        new Date(now.getTime() + 3600_000).toISOString(),
        now.toISOString(),
      );
      const csrfToken = issueCsrfToken(CSRF_KEY, computeSessionTokenHash(session.rawToken, TOKEN_KEYRING).tokenHash);
      const adminHeaders = {
        cookie: `__Host-web_session=${session.rawToken}`,
        "x-csrf-token": csrfToken,
      };

      const preservedNote = "用户手填备注-新标准软路由单";
      const order = await seedPairedStandardRouterOrder(
        database,
        "newstd",
        now,
        adminId,
        preservedNote,
        ["192.0.2.171", "192.0.2.172"],
        ["198.51.100.71", "203.0.113.72"],
        41,
      );
      const { provider } = buildSyntheticStandardMasterProvider(tempRoot, [
        { r1Host: "192.0.2.171", r2Host: "192.0.2.172", e1Host: "198.51.100.71", e2Host: "203.0.113.72" },
      ]);
      const bridge = createValidatedLiveGuardianSampleBridge({
        nodeEnv: "test",
        noRemoteWrites: true,
        onboardScriptPath: ORIGINAL_COPY_ONBOARD_SCRIPT,
        liveGuardianHome: lgHome,
        isolatedMenuPort: 18924,
      });

      const app = buildApp({
        trafficAdmin: {
          database,
          tokenHmacKeyring: TOKEN_KEYRING,
          encKeyring: TOKEN_KEYRING,
          deliveryEncKeyring: DELIVERY_KEYRING,
          csrfSigningKey: CSRF_KEY,
          allowLocalLoopback: true,
          noRemoteWrites: true,
          nodeEnv: "test",
          liveGuardianSampleBridge: bridge,
          routerOnboarding: {
            prepareDeviceBundle: prepareRouterDevicePreflightBundle,
            deviceKeyPairingEnabled: true,
            xr30RuntimeMasterProvider: provider,
            authorizeDeviceTransport: () => false,
          },
          now: () => now,
        },
      });

      try {
        // Inject a symlink fault at archive/<cid> so tail Live-Guardian fails while 7+15 succeed and persist.
        const newCid = deriveLiveGuardianSampleClientId(order.accountId);
        mkdirSync(join(lgHome, "archive"), { recursive: true, mode: 0o700 });
        const badArchLink = join(lgHome, "archive", newCid);
        symlinkSync(tempRoot, badArchLink);

        const failRes = await app.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${order.accountId}/router-delivery/stage_master_config`,
          headers: adminHeaders,
          payload: { configurationVersion: order.configurationVersion },
        });
        assert.equal(failRes.statusCode, 409);
        assert.equal(
          (failRes.json() as { readonly error: { readonly code: string } }).error.code,
          "live_guardian_archive_readback_error",
        );

        // Remove fault and click the SAME button again: 7+15 are idempotent_noop, Live-Guardian completes!
        unlinkSync(badArchLink);
        const recoverRes = await app.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${order.accountId}/router-delivery/stage_master_config`,
          headers: adminHeaders,
          payload: { configurationVersion: order.configurationVersion },
        });
        assert.equal(recoverRes.statusCode, 200, recoverRes.body);
        const recBody = recoverRes.json() as {
          readonly stageStatus: string;
          readonly standardSupplement?: { readonly status: string; readonly fileCount: number };
          readonly liveGuardianStatus?: string;
          readonly delivery: { readonly liveGuardianSample?: LiveGuardianSampleSummary };
        };
        assert.equal(recBody.stageStatus, "idempotent_noop");
        assert.equal(recBody.standardSupplement?.status, "idempotent_noop");
        assert.equal(recBody.standardSupplement?.fileCount, 15);
        assert.equal(recBody.liveGuardianStatus, "executed");
        assert.equal(recBody.delivery.liveGuardianSample?.orderSource, "standard_router_order");
        assert.equal(recBody.delivery.liveGuardianSample?.bindingMode, "managed_local_new");
        assert.equal(recBody.delivery.liveGuardianSample?.clientId, newCid);
        assert.equal(recBody.delivery.liveGuardianSample?.workspaceFileCount, 6);
        assert.equal(recBody.delivery.liveGuardianSample?.archiveDirReady, true);
        assert.equal(recBody.delivery.liveGuardianSample?.blackboxArchiveStatus, "pending_no_trusted_archive");
        assert.equal(recBody.delivery.liveGuardianSample?.sixLaneVerificationStatus, "pending_unverified");

        // Third click is 100% idempotent across all 3 stages and leaves user note untouched!
        const replayRes = await app.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${order.accountId}/router-delivery/stage_master_config`,
          headers: adminHeaders,
          payload: { configurationVersion: order.configurationVersion },
        });
        assert.equal(replayRes.statusCode, 200);
        const repBody = replayRes.json() as {
          readonly stageStatus: string;
          readonly standardSupplement?: { readonly status: string };
          readonly liveGuardianStatus?: string;
        };
        assert.equal(repBody.stageStatus, "idempotent_noop");
        assert.equal(repBody.standardSupplement?.status, "idempotent_noop");
        assert.equal(repBody.liveGuardianStatus, "idempotent_noop");

        const noteRow = database
          .prepare("SELECT note FROM traffic_accounts WHERE id = ? LIMIT 1")
          .all(order.accountId)[0] as { readonly note: string | null };
        assert.equal(noteRow.note, preservedNote);
      } finally {
        await app.close();
      }
    });
  } finally {
    rmSync(tempRoot, { recursive: true, force: true });
  }
});

test("Already-applied same-generation order short-circuits read-only when master changes: preserves prior digests, zero re-stage/re-queue, adopts prebound xr30-fsx read-only, leaves unbound pending, and rejects tampered same-gen plan", async () => {
  assert.equal(existsSync(ORIGINAL_COPY_ONBOARD_SCRIPT), true);
  const tempRoot = realpathSync(mkdtempSync(join(tmpdir(), "nsp-lg-applied-ro-")));
  chmodSync(tempRoot, 0o700);
  const v1Root = join(tempRoot, "master-v1");
  const v2Root = join(tempRoot, "master-v2");
  const lgHome = join(tempRoot, "live-guardian-home");
  for (const d of [v1Root, v2Root, lgHome]) {
    mkdirSync(d, { recursive: true, mode: 0o700 });
    chmodSync(d, 0o700);
  }
  const fsxChatSha = sha256("oc_synth_fsx_applied_ro_group");

  try {
    const beforeFsxDigests = seedAuthoritativeExistingTenant(lgHome, "xr30-fsx", fsxChatSha, true);

    await withAuthenticationDatabase(async (database) => {
      const now = new Date("2026-12-16T09:30:00.000Z");
      const adminId = insertAuthenticationUser(database, {
        email: "admin-applied-ro@demo.invalid",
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
        session.tokenHash,
        session.hmacKeyVersion,
        adminId,
        famId,
        now.toISOString(),
        new Date(now.getTime() + 3600_000).toISOString(),
        now.toISOString(),
      );
      const csrfToken = issueCsrfToken(CSRF_KEY, computeSessionTokenHash(session.rawToken, TOKEN_KEYRING).tokenHash);
      const adminHeaders = {
        cookie: `__Host-web_session=${session.rawToken}`,
        "x-csrf-token": csrfToken,
      };

      const appliedPrebound = await seedPairedStandardRouterOrder(
        database,
        "appro1",
        now,
        adminId,
        "已装机-预置fsx单",
        ["192.0.2.181", "192.0.2.182"],
        ["198.51.100.81", "203.0.113.82"],
        51,
      );
      const appliedUnbound = await seedPairedStandardRouterOrder(
        database,
        "appro2",
        now,
        adminId,
        "已装机-未绑定单",
        ["192.0.2.191", "192.0.2.192"],
        ["198.51.100.91", "203.0.113.92"],
        61,
      );

      const combos = [
        { r1Host: "192.0.2.181", r2Host: "192.0.2.182", e1Host: "198.51.100.81", e2Host: "203.0.113.82" },
        { r1Host: "192.0.2.191", r2Host: "192.0.2.192", e1Host: "198.51.100.91", e2Host: "203.0.113.92" },
      ];
      const { provider: providerV1 } = buildSyntheticStandardMasterProvider(v1Root, combos, "v1");
      const { provider: providerV2 } = buildSyntheticStandardMasterProvider(v2Root, combos, "v2");
      assert.notEqual(providerV1.master.masterSha256, providerV2.master.masterSha256);

      // Stage & genuinely ACK both 7-file core and 15-file standard supplement using master V1 (without Live-Guardian bridge yet).
      const appV1 = buildApp({
        trafficAdmin: {
          database,
          tokenHmacKeyring: TOKEN_KEYRING,
          encKeyring: TOKEN_KEYRING,
          deliveryEncKeyring: DELIVERY_KEYRING,
          csrfSigningKey: CSRF_KEY,
          allowLocalLoopback: true,
          noRemoteWrites: true,
          nodeEnv: "test",
          routerOnboarding: {
            prepareDeviceBundle: prepareRouterDevicePreflightBundle,
            deviceKeyPairingEnabled: true,
            xr30RuntimeMasterProvider: providerV1,
            authorizeDeviceTransport: () => false,
          },
          now: () => now,
        },
      });

      const applyWithV1 = async (order: typeof appliedPrebound) => {
        const stRes = await appV1.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${order.accountId}/router-delivery/stage_master_config`,
          headers: adminHeaders,
          payload: { configurationVersion: order.configurationVersion },
        });
        assert.equal(stRes.statusCode, 200, stRes.body);
        const coreBundle = fetchRouterStagedDeliveryBundle(database, providerV1, order.deliveryId, order.rawDeviceToken, now);
        const coreDigests: Record<string, string> = {};
        for (const f of coreBundle.files) coreDigests[f.relativePath] = f.sha256;
        acknowledgeRouterStagedDelivery(
          database,
          providerV1,
          order.deliveryId,
          order.rawDeviceToken,
          {
            deviceId: coreBundle.deviceId,
            generation: coreBundle.generation,
            configurationVersion: coreBundle.configurationVersion,
            stageBundleSha256: coreBundle.stageBundleSha256,
            deliveryNonce: coreBundle.deliveryNonce,
            outcome: "applied_local_verified",
            fileDigests: coreDigests,
            systemUntouched: true,
            rolledBack: false,
            evidenceOrigin: "local_isolated_consumer",
          },
          now,
        );
        const suppBundle = fetchRouterStandardSupplementBundle(database, providerV1, order.deliveryId, order.rawDeviceToken, now);
        const suppDigests: Record<string, string> = {};
        for (const f of suppBundle.files) suppDigests[f.relativePath] = f.sha256;
        acknowledgeRouterStandardSupplementDelivery(
          database,
          providerV1,
          order.deliveryId,
          order.rawDeviceToken,
          {
            deviceId: suppBundle.deviceId,
            generation: suppBundle.generation,
            configurationVersion: suppBundle.configurationVersion,
            stageBundleSha256: suppBundle.stageBundleSha256,
            supplementBundleSha256: suppBundle.supplementBundleSha256,
            orderBindingCommitment: suppBundle.orderBindingCommitment,
            deliveryNonce: suppBundle.deliveryNonce,
            outcome: "applied_durable_ready_pending_independent_six",
            supplementFileDigests: suppDigests,
            bootAutonomousWithoutMac: true,
            protectedPathsUntouched: true,
            tailscaleAndNftUntouched: true,
            localSecretsPresence: { wgKeysPresent: true, wlanPskPresent: true, alertWebhookPresent: false },
            pendingLocalSecretFunctions: ["5.7_alert_webhook"],
            enabledOwnedServices: ["sing-box-live", "wg-roam", "nsp-xr30-standard"],
            rolledBack: false,
            evidenceOrigin: "local_isolated_consumer",
          },
          now,
        );
        return {
          oldMasterSha256: coreBundle.masterSha256,
          oldStageBundleSha256: coreBundle.stageBundleSha256,
          oldSuppSha256: suppBundle.supplementBundleSha256,
          oldCommitment: suppBundle.orderBindingCommitment,
        };
      };

      let v1PreboundDigests: Awaited<ReturnType<typeof applyWithV1>>;
      let v1UnboundDigests: Awaited<ReturnType<typeof applyWithV1>>;
      try {
        v1PreboundDigests = await applyWithV1(appliedPrebound);
        v1UnboundDigests = await applyWithV1(appliedUnbound);
      } finally {
        await appV1.close();
      }

      // Now switch server to CHANGED master V2 + fresh empty staging roots, plus prebound xr30-fsx bridge!
      const bridgeV2 = createValidatedLiveGuardianSampleBridge({
        nodeEnv: "test",
        noRemoteWrites: true,
        onboardScriptPath: ORIGINAL_COPY_ONBOARD_SCRIPT,
        liveGuardianHome: lgHome,
        isolatedMenuPort: 18928,
        existingBindings: [
          {
            accountId: appliedPrebound.accountId,
            deliveryId: appliedPrebound.deliveryId,
            generation: appliedPrebound.generation,
            clientId: "xr30-fsx",
            chatIdSha256: fsxChatSha,
            mode: "adopt_existing_readonly",
          },
        ],
      });
      const appV2 = buildApp({
        trafficAdmin: {
          database,
          tokenHmacKeyring: TOKEN_KEYRING,
          encKeyring: TOKEN_KEYRING,
          deliveryEncKeyring: DELIVERY_KEYRING,
          csrfSigningKey: CSRF_KEY,
          allowLocalLoopback: true,
          noRemoteWrites: true,
          nodeEnv: "test",
          liveGuardianSampleBridge: bridgeV2,
          routerOnboarding: {
            prepareDeviceBundle: prepareRouterDevicePreflightBundle,
            deviceKeyPairingEnabled: true,
            xr30RuntimeMasterProvider: providerV2,
            authorizeDeviceTransport: () => false,
          },
          now: () => now,
        },
      });

      try {
        // 1. Prebound xr30-fsx already-applied order with CHANGED master V2 -> read-only preserves V1 digests,
        //    ZERO writes into V2 staging roots, ZERO re-queue, and read-only adopts xr30-fsx with 0 disk mutations!
        const resPre = await appV2.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${appliedPrebound.accountId}/router-delivery/stage_master_config`,
          headers: adminHeaders,
          payload: { configurationVersion: appliedPrebound.configurationVersion },
        });
        assert.equal(resPre.statusCode, 200, resPre.body);
        const bodyPre = resPre.json() as {
          readonly stageStatus: string;
          readonly stagedConfig: { readonly masterSha256: string; readonly stageBundleSha256: string; readonly fileCount: number };
          readonly standardSupplement: { readonly status: string; readonly supplementBundleSha256: string; readonly orderBindingCommitment: string };
          readonly liveGuardianStatus?: string;
          readonly delivery: {
            readonly cloneInstall: { readonly stagedDelivery: { readonly status: string; readonly masterSha256: string } };
            readonly liveGuardianSample?: LiveGuardianSampleSummary;
          };
        };
        assert.equal(bodyPre.stageStatus, "applied_readonly_preserved");
        assert.equal(bodyPre.stagedConfig.masterSha256, v1PreboundDigests.oldMasterSha256);
        assert.equal(bodyPre.stagedConfig.stageBundleSha256, v1PreboundDigests.oldStageBundleSha256);
        assert.equal(bodyPre.stagedConfig.fileCount, 7);
        assert.equal(bodyPre.standardSupplement.status, "applied_readonly_preserved");
        assert.equal(bodyPre.standardSupplement.supplementBundleSha256, v1PreboundDigests.oldSuppSha256);
        assert.equal(bodyPre.standardSupplement.orderBindingCommitment, v1PreboundDigests.oldCommitment);
        assert.equal(bodyPre.delivery.cloneInstall.stagedDelivery.status, "applied_local_verified");
        assert.equal(bodyPre.delivery.cloneInstall.stagedDelivery.masterSha256, v1PreboundDigests.oldMasterSha256);
        assert.equal(bodyPre.liveGuardianStatus, "adopted_existing_readonly");
        assert.equal(bodyPre.delivery.liveGuardianSample?.clientId, "xr30-fsx");
        // Verify ZERO files staged into V2 staging roots and ZERO mutations on xr30-fsx!
        assert.equal(existsSync(join(v2Root, "stage-core-7", `order-${appliedPrebound.accountId}-gen-${appliedPrebound.generation}-${appliedPrebound.configurationVersion.slice(0, 16)}`)), false);
        for (const [fullPath, expectedSha] of beforeFsxDigests.entries()) {
          assert.equal(sha256(readFileSync(fullPath)), expectedSha);
        }

        // 2. Unbound already-applied order with CHANGED master V2 -> preserves V1 digests AND refuses to silently create xr30_acct_<id>!
        const resUnb = await appV2.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${appliedUnbound.accountId}/router-delivery/stage_master_config`,
          headers: adminHeaders,
          payload: { configurationVersion: appliedUnbound.configurationVersion },
        });
        assert.equal(resUnb.statusCode, 200, resUnb.body);
        const bodyUnb = resUnb.json() as {
          readonly stageStatus: string;
          readonly stagedConfig: { readonly masterSha256: string; readonly stageBundleSha256: string };
          readonly liveGuardianStatus?: string;
        };
        assert.equal(bodyUnb.stageStatus, "applied_readonly_preserved");
        assert.equal(bodyUnb.stagedConfig.masterSha256, v1UnboundDigests.oldMasterSha256);
        assert.equal(bodyUnb.stagedConfig.stageBundleSha256, v1UnboundDigests.oldStageBundleSha256);
        assert.equal(bodyUnb.liveGuardianStatus, "pending_unverified_readonly");
        assert.equal(existsSync(join(lgHome, "vip-workspaces", deriveLiveGuardianSampleClientId(appliedUnbound.accountId))), false);

        // 3. Same-gen check is NEVER bypassed: corrupting lease state forces 409 router_delivery_stale!
        database.prepare("UPDATE router_slot_leases SET state = 'released' WHERE account_id = ?").run(appliedUnbound.accountId);
        const staleRes = await appV2.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${appliedUnbound.accountId}/router-delivery/stage_master_config`,
          headers: adminHeaders,
          payload: { configurationVersion: appliedUnbound.configurationVersion },
        });
        assert.equal(staleRes.statusCode, 409);
        assert.equal(
          (staleRes.json() as { readonly error: { readonly code: string } }).error.code,
          "router_delivery_stale",
        );
      } finally {
        await appV2.close();
      }
    });
  } finally {
    rmSync(tempRoot, { recursive: true, force: true });
  }
});

test("Adopted existing tenant promotes exit20ColStatus and deploy_exit=skipped_existing ONLY when BOTH E1 and E2 have fresh same-order continuous 20-col readback, staying unknown_not_enabled on history-only, single-exit, stale, stopped, or mismatched scope/peer", async () => {
  assert.equal(existsSync(ORIGINAL_COPY_ONBOARD_SCRIPT), true);
  const tempRoot = realpathSync(mkdtempSync(join(tmpdir(), "nsp-lg-fresh-exit-")));
  chmodSync(tempRoot, 0o700);
  const lgHome = join(tempRoot, "live-guardian-home");
  mkdirSync(lgHome, { recursive: true, mode: 0o700 });
  chmodSync(lgHome, 0o700);
  const fsxChatSha = sha256("oc_synth_fsx_fresh_exit_group");

  try {
    seedAuthoritativeExistingTenant(lgHome, "xr30-fsx", fsxChatSha, false);

    await withAuthenticationDatabase(async (database) => {
      const now = new Date("2026-12-16T09:10:30.000Z"); // 2026-12-16 17:10:30 CST
      const adminId = insertAuthenticationUser(database, {
        email: "admin-fresh-exit@demo.invalid",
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
        session.tokenHash,
        session.hmacKeyVersion,
        adminId,
        famId,
        now.toISOString(),
        new Date(now.getTime() + 3600_000).toISOString(),
        now.toISOString(),
      );
      const csrfToken = issueCsrfToken(CSRF_KEY, computeSessionTokenHash(session.rawToken, TOKEN_KEYRING).tokenHash);
      const adminHeaders = {
        cookie: `__Host-web_session=${session.rawToken}`,
        "x-csrf-token": csrfToken,
      };

      const order = await seedPairedStandardRouterOrder(
        database,
        "freshexit",
        now,
        adminId,
        "新鲜双家宽20列回读测试单",
        ["192.0.2.211", "192.0.2.212"],
        ["198.51.100.111", "203.0.113.112"],
        71,
      );
      const e1PeerSha = sha256("10.198.71.2");
      const e2PeerSha = sha256("10.198.72.2");

      const bridge = createValidatedLiveGuardianSampleBridge({
        nodeEnv: "test",
        noRemoteWrites: true,
        onboardScriptPath: ORIGINAL_COPY_ONBOARD_SCRIPT,
        liveGuardianHome: lgHome,
        isolatedMenuPort: 18931,
        existingBindings: [
          {
            accountId: order.accountId,
            deliveryId: order.deliveryId,
            generation: order.generation,
            clientId: "xr30-fsx",
            chatIdSha256: fsxChatSha,
            mode: "adopt_existing_readonly",
          },
        ],
      });

      const archDir = join(lgHome, "archive", "xr30-fsx");
      const exitHdr =
        "# time mode tcp_up_k udp_up_k tcp_dn_k udp_dn_k tk_udp_up_k tk_udp_dn_k " +
        "udp_gap_ms udp_sport wan_qdrop cf_rtt_ms cf_loss tk_rtt_avg_ms tk_rtt_max_ms " +
        "exit_retx pre_ooo pre_gap dl_dupack top_flow\n";
      const e1Log = `${exitHdr}17:10:00 idle 10 20 30 40 0 0 - - - - - - - 0 0 0 0 -\n`;
      const e2Log = `${exitHdr}17:10:10 idle 15 25 35 45 0 0 - - - - - - - 0 0 0 0 -\n`;
      const e1LogPath = join(archDir, "e1-passive-20261216.log");
      const e2LogPath = join(archDir, "e2-passive-20261216.log");
      writeFileSync(e1LogPath, e1Log, { mode: 0o600 });
      writeFileSync(e2LogPath, e2Log, { mode: 0o600 });

      const statusUpdatedEpoch = Math.floor(Date.parse("2026-12-16T09:10:05.000Z") / 1000);
      const e1RowEpoch = Math.floor(Date.parse("2026-12-16T09:10:00.000Z") / 1000);
      const e2RowEpoch = Math.floor(Date.parse("2026-12-16T09:10:10.000Z") / 1000);
      const remoteObsEpoch = Math.floor(Date.parse("2026-12-16T09:10:20.000Z") / 1000);
      const receivedEpoch = Math.floor(Date.parse("2026-12-16T09:10:22.000Z") / 1000);

      const makeLiveRb = (
        role: "E1" | "E2",
        overrides?: Record<string, unknown>,
      ): Record<string, unknown> => ({
        schema_version: 1,
        mode: "passive_sample_continuous",
        profile: "xr30-sample",
        role,
        state: "running",
        wg_if: "nspxr30wg",
        state_dir: `/var/lib/nsp-xr30-sample-rec/${role.toLowerCase()}`,
        date_cst: "2026-12-16",
        active_file: `${role.toLowerCase()}-passive-20261216.log`,
        client_ip_sha256: role === "E1" ? e1PeerSha : e2PeerSha,
        status_updated_at_cst: "2026-12-16 17:10:05",
        status_updated_utc_epoch: statusUpdatedEpoch,
        latest_row_hms_cst: role === "E1" ? "17:10:00" : "17:10:10",
        latest_row_utc_epoch: role === "E1" ? e1RowEpoch : e2RowEpoch,
        valid_row_count: 1,
        remote_observed_utc_epoch: remoteObsEpoch,
        received_utc_epoch: receivedEpoch,
        service_unit_check: "not_queried_status_and_active_row_only",
        order_scope: {
          account_id: order.accountId,
          delivery_id: order.deliveryId,
          generation: order.generation,
        },
        ...overrides,
      });

      const writeManifest = (exits: readonly Record<string, unknown>[]) => {
        writeFileSync(
          join(archDir, "trusted_blackbox_20261216.json"),
          JSON.stringify(
            {
              schema_version: 1,
              kind: "xr30_trusted_tenant_blackbox_archive_v1",
              client_id: "xr30-fsx",
              date_cst: "2026-12-16",
              sources: { exits },
            },
            null,
            2,
          ) + "\n",
          { mode: 0o600 },
        );
      };

      const assertUnknownPending = (label: string, at: Date = now) => {
        const st = readLiveGuardianSampleStatus(database, bridge, order.accountId, at);
        assert.ok(st, `${label}: status missing`);
        assert.equal(st.blackboxArchiveStatus, "trusted_archive_present", label);
        assert.equal(st.exit20ColStatus, "unknown_not_enabled", label);
        assert.equal(st.exit20ColObservedAtCst, null, label);
        const step2 = st.steps.find((s) => s.id === "deploy_exit");
        assert.equal(step2?.status, "pending", label);
        assert.equal(step2?.reason, "wg_skipped_existing_exit_20col_not_enabled", label);
      };

      // 1. History-only archive (no live_recorder_readback) -> stays unknown_not_enabled + deploy_exit pending
      writeManifest([
        { role: "E1", format: "passive_20col", file: "e1-passive-20261216.log", sha256: sha256(e1Log) },
        { role: "E2", format: "passive_20col", file: "e2-passive-20261216.log", sha256: sha256(e2Log) },
      ]);
      assertUnknownPending("history_only");

      // 2. Only E1 fresh while E2 is history-only -> stays unknown_not_enabled + deploy_exit pending
      writeManifest([
        { role: "E1", format: "passive_20col", file: "e1-passive-20261216.log", sha256: sha256(e1Log), live_recorder_readback: makeLiveRb("E1") },
        { role: "E2", format: "passive_20col", file: "e2-passive-20261216.log", sha256: sha256(e2Log) },
      ]);
      assertUnknownPending("only_e1_fresh");

      // 3. Both present, but E2 stopped -> stays unknown_not_enabled
      writeManifest([
        { role: "E1", format: "passive_20col", file: "e1-passive-20261216.log", sha256: sha256(e1Log), live_recorder_readback: makeLiveRb("E1") },
        { role: "E2", format: "passive_20col", file: "e2-passive-20261216.log", sha256: sha256(e2Log), live_recorder_readback: makeLiveRb("E2", { state: "stopped" }) },
      ]);
      assertUnknownPending("e2_stopped");

      // 4. Both present, but wrong order_scope (borrowed from another generation) -> stays unknown_not_enabled
      writeManifest([
        { role: "E1", format: "passive_20col", file: "e1-passive-20261216.log", sha256: sha256(e1Log), live_recorder_readback: makeLiveRb("E1", { order_scope: { account_id: order.accountId, delivery_id: order.deliveryId, generation: order.generation + 1 } }) },
        { role: "E2", format: "passive_20col", file: "e2-passive-20261216.log", sha256: sha256(e2Log), live_recorder_readback: makeLiveRb("E2") },
      ]);
      assertUnknownPending("wrong_order_scope");

      // 5. Both present, but wrong E1 peer SHA -> stays unknown_not_enabled
      writeManifest([
        { role: "E1", format: "passive_20col", file: "e1-passive-20261216.log", sha256: sha256(e1Log), live_recorder_readback: makeLiveRb("E1", { client_ip_sha256: sha256("10.198.71.6") }) },
        { role: "E2", format: "passive_20col", file: "e2-passive-20261216.log", sha256: sha256(e2Log), live_recorder_readback: makeLiveRb("E2") },
      ]);
      assertUnknownPending("wrong_peer_sha");

      // 6. Both fresh & exact same-order E1 + E2 -> promotes exit20ColStatus="enabled" & deploy_exit="skipped_existing",
      //    while keeping 6/6, packetLossDisplay=UNKNOWN, billingAvailable=false untouched!
      writeManifest([
        { role: "E1", format: "passive_20col", file: "e1-passive-20261216.log", sha256: sha256(e1Log), live_recorder_readback: makeLiveRb("E1") },
        { role: "E2", format: "passive_20col", file: "e2-passive-20261216.log", sha256: sha256(e2Log), live_recorder_readback: makeLiveRb("E2") },
      ]);

      // 6a. Same manifest becomes stale once `now` advances past 15 min -> reverts to unknown_not_enabled automatically
      assertUnknownPending("stale_after_16min", new Date(now.getTime() + 16 * 60 * 1000));

      // 6b. Within freshness window via real HTTP overview readback
      const app = buildApp({
        trafficAdmin: {
          database,
          tokenHmacKeyring: TOKEN_KEYRING,
          encKeyring: TOKEN_KEYRING,
          deliveryEncKeyring: DELIVERY_KEYRING,
          csrfSigningKey: CSRF_KEY,
          allowLocalLoopback: true,
          noRemoteWrites: true,
          nodeEnv: "test",
          liveGuardianSampleBridge: bridge,
          now: () => now,
        },
      });
      try {
        const ovRes = await app.inject({
          method: "GET",
          url: "/api/admin/traffic/overview",
          headers: adminHeaders,
        });
        assert.equal(ovRes.statusCode, 200, ovRes.body);
        const ov = ovRes.json() as {
          readonly accounts: readonly { readonly id: number; readonly routerDelivery?: { readonly liveGuardianSample?: LiveGuardianSampleSummary } }[];
        };
        const lg = ov.accounts.find((a) => a.id === order.accountId)?.routerDelivery?.liveGuardianSample;
        assert.ok(lg);
        assert.equal(lg.clientId, "xr30-fsx");
        assert.equal(lg.bindingMode, "adopted_existing_readonly");
        assert.equal(lg.exit20ColStatus, "enabled");
        assert.equal(lg.exit20ColObservedAtCst, "2026-12-16 17:10:00");
        assert.equal(lg.packetLossDisplay, "UNKNOWN");
        assert.equal(lg.networkHealthDisplay, "UNKNOWN");
        assert.equal(lg.billingAvailable, false);
        assert.equal(lg.sixLaneVerificationStatus, "pending_unverified");
        assert.equal(lg.remoteActionsExecuted, false);
        const step2 = lg.steps.find((s) => s.id === "deploy_exit");
        assert.equal(step2?.status, "skipped_existing");
        assert.equal(step2?.reason, "wg_and_fresh_e1_e2_passive_20col_verified");
      } finally {
        await app.close();
      }
    });
  } finally {
    rmSync(tempRoot, { recursive: true, force: true });
  }
});

test("Same-order opt-in auto-continuation chains one-click/assign_device -> genuine 3-key PoP -> automatic 7+15 + V2 workspace without second admin click, cancels on revoke, keeps default non-opt-in unchanged, and preserves pairing+7+15 on partial workspace failure", async () => {
  assert.equal(existsSync(ORIGINAL_COPY_ONBOARD_SCRIPT), true);
  const tempRoot = realpathSync(mkdtempSync(join(tmpdir(), "nsp-lg-autocont-")));
  chmodSync(tempRoot, 0o700);
  const credDir = join(tempRoot, "ev-creds");
  const lgHome = join(tempRoot, "live-guardian-home");
  for (const d of [credDir, lgHome]) {
    mkdirSync(d, { recursive: true, mode: 0o700 });
    chmodSync(d, 0o700);
  }

  try {
    await withAuthenticationDatabase(async (database) => {
      const now = new Date("2026-12-16T09:40:00.000Z");
      const adminId = insertAuthenticationUser(database, {
        email: "admin-autocont@demo.invalid",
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
        session.tokenHash,
        session.hmacKeyVersion,
        adminId,
        famId,
        now.toISOString(),
        new Date(now.getTime() + 3600_000).toISOString(),
        now.toISOString(),
      );
      const csrfToken = issueCsrfToken(CSRF_KEY, computeSessionTokenHash(session.rawToken, TOKEN_KEYRING).tokenHash);
      const adminHeaders = {
        cookie: `__Host-web_session=${session.rawToken}`,
        "x-csrf-token": csrfToken,
      };

      const ids = seedStockSampleInventory(database, now);
      const { provider } = buildSyntheticStandardMasterProvider(tempRoot, [
        { r1Host: "192.0.2.141", r2Host: "192.0.2.142", e1Host: "198.51.100.41", e2Host: "203.0.113.42" },
        { r1Host: "192.0.2.221", r2Host: "192.0.2.222", e1Host: "198.51.100.121", e2Host: "203.0.113.122" },
        { r1Host: "192.0.2.231", r2Host: "192.0.2.232", e1Host: "198.51.100.131", e2Host: "203.0.113.132" },
      ]);
      const stockCombo = provider.boundCombinations[0]!;

      const rawStockDeviceToken = randomBytes(32).toString("hex");
      const stockApprovedCommit = sha256(rawStockDeviceToken);
      const stockWgPairs = {
        e1_business: generateWireGuardKeyPair(),
        e1_probe: generateWireGuardKeyPair(),
        e2_business: generateWireGuardKeyPair(),
      };
      const evJson = buildStockEvidence(ids, now);
      evJson.fieldIntent.approvedDeviceCommitment = stockApprovedCommit;
      evJson.exits[0]!.wgInterfaceOwnership.serverPublicKey = stockCombo.e1Carrier.serverPublicKey;
      evJson.exits[1]!.wgInterfaceOwnership.serverPublicKey = stockCombo.e2Carrier.serverPublicKey;
      evJson.exits[0]!.wgInterfaceOwnership.assignedSlots[0]!.placedDevicePublicKey = stockWgPairs.e1_business.publicKey;
      evJson.exits[0]!.wgInterfaceOwnership.assignedSlots[1]!.placedDevicePublicKey = stockWgPairs.e1_probe.publicKey;
      evJson.exits[1]!.wgInterfaceOwnership.assignedSlots[0]!.placedDevicePublicKey = stockWgPairs.e2_business.publicKey;
      writeFileSync(join(credDir, ROUTER_STOCK_SAMPLE_EVIDENCE_FILENAME), JSON.stringify(evJson, null, 2) + "\n", { mode: 0o600 });
      chmodSync(join(credDir, ROUTER_STOCK_SAMPLE_EVIDENCE_FILENAME), 0o600);
      const evidence = loadTrustedStockSampleAdmissionEvidence(credDir, ROUTER_STOCK_SAMPLE_EVIDENCE_FILENAME, now);

      const bridge = createValidatedLiveGuardianSampleBridge({
        nodeEnv: "test",
        noRemoteWrites: true,
        onboardScriptPath: ORIGINAL_COPY_ONBOARD_SCRIPT,
        liveGuardianHome: lgHome,
        isolatedMenuPort: 18941,
      });

      const app = buildApp({
        trafficAdmin: {
          database,
          tokenHmacKeyring: TOKEN_KEYRING,
          encKeyring: TOKEN_KEYRING,
          deliveryEncKeyring: DELIVERY_KEYRING,
          csrfSigningKey: CSRF_KEY,
          allowLocalLoopback: true,
          noRemoteWrites: true,
          nodeEnv: "test",
          stockSampleAdmissionEvidence: evidence,
          liveGuardianSampleBridge: bridge,
          routerOnboarding: {
            prepareDeviceBundle: prepareRouterDevicePreflightBundle,
            deviceKeyPairingEnabled: true,
            xr30RuntimeMasterProvider: provider,
            authorizeDeviceTransport: () => true,
          },
          now: () => now,
        },
      });

      try {
        // 1) Opted-in sealed stock one-click -> binds approvedDeviceCommitment & arms pending_pairing in ONE admin click!
        const oneClickRes = await app.inject({
          method: "POST",
          url: "/api/admin/traffic/one-click-provision",
          headers: adminHeaders,
          payload: {
            mode: "new_account",
            exitSource: "pool",
            preset: "router_wg_live",
            nodeIds: [ids.r1Id, ids.r2Id],
            exitId: ids.e1Proxy,
            displayName: "XR30 OneClick Auto-Continuation",
            autoStageAfterPairing: true,
            stockSampleAdmission: {
              requestId: evidence.fieldIntent.requestId,
              fieldEpochId: evidence.fieldIntent.fieldEpochId,
              evidenceSha256: evidence.evidenceSha256,
            },
          },
        });
        assert.equal(oneClickRes.statusCode, 200, oneClickRes.body);
        const ocBody = oneClickRes.json() as {
          readonly account: {
            readonly id: number;
            readonly routerDelivery: {
              readonly phase: string;
              readonly deliveryId: string;
              readonly configurationVersion: string;
              readonly deviceAssigned: boolean;
              readonly autoStageContinuation?: { readonly status: string; readonly source: string };
            };
          };
        };
        const acctId = ocBody.account.id;
        const deliveryId = ocBody.account.routerDelivery.deliveryId;
        assert.equal(ocBody.account.routerDelivery.phase, "assigned");
        assert.equal(ocBody.account.routerDelivery.deviceAssigned, true);
        assert.equal(ocBody.account.routerDelivery.autoStageContinuation?.status, "pending_pairing");
        assert.equal(ocBody.account.routerDelivery.autoStageContinuation?.source, "one_click_stock_sample");

        // Device executes genuine claim + 3-WG-key PoP receipt -> automatically runs 7+15 + V2 workspace!
        const claimRes = await app.inject({
          method: "POST",
          url: `/api/router-deliveries/${deliveryId}/claim`,
          headers: { authorization: `Bearer ${rawStockDeviceToken}` },
        });
        assert.equal(claimRes.statusCode, 200, claimRes.body);
        const claimed = claimRes.json() as {
          readonly deviceId: string;
          readonly deliveryId: string;
          readonly generation: number;
          readonly configurationVersion: string;
          readonly sha256: string;
          readonly challenge: string;
          readonly keyPairingChallenge: { readonly serverPublicKey: string };
        };
        const popProof = createWireGuardKeyPossessionProof({
          scope: {
            deviceId: claimed.deviceId,
            deliveryId: claimed.deliveryId,
            generation: claimed.generation,
            configurationVersion: claimed.configurationVersion,
            bundleSha256: claimed.sha256,
            challenge: claimed.challenge,
          },
          serverPublicKey: claimed.keyPairingChallenge.serverPublicKey,
          keyPairs: stockWgPairs,
        });
        const recRes = await app.inject({
          method: "POST",
          url: `/api/router-deliveries/${deliveryId}/receipt`,
          headers: { authorization: `Bearer ${rawStockDeviceToken}` },
          payload: {
            challenge: claimed.challenge,
            deviceId: claimed.deviceId,
            generation: claimed.generation,
            configurationVersion: claimed.configurationVersion,
            kind: "preflight",
            bundleSha256: claimed.sha256,
            wgKeyPairing: popProof,
            legs: [],
          },
        });
        assert.equal(recRes.statusCode, 200, recRes.body);
        const recBody = recRes.json() as {
          readonly autoStageContinuation?: { readonly status: string; readonly stageStatus?: string; readonly liveGuardianStatus?: string };
          readonly delivery: {
            readonly phase: string;
            readonly activatedAt: string | null;
            readonly cloneInstall: {
              readonly stagedDelivery?: { readonly status: string } | null;
              readonly standardSample?: { readonly status: string; readonly fileCount: number };
            };
            readonly liveGuardianSample?: LiveGuardianSampleSummary;
          };
        };
        assert.equal(recBody.autoStageContinuation?.status, "completed");
        assert.equal(recBody.autoStageContinuation?.stageStatus, "staged");
        assert.equal(recBody.autoStageContinuation?.liveGuardianStatus, "executed");
        assert.equal(recBody.delivery.phase, "claimed");
        assert.equal(recBody.delivery.activatedAt, null);
        assert.equal(recBody.delivery.cloneInstall.stagedDelivery?.status, "queued");
        assert.equal(recBody.delivery.cloneInstall.standardSample?.status, "queued");
        assert.equal(recBody.delivery.cloneInstall.standardSample?.fileCount, 15);
        assert.equal(recBody.delivery.liveGuardianSample?.workspaceFileCount, 6);
        assert.equal(recBody.delivery.liveGuardianSample?.sandboxL1L4Verified, true);

        // Verify generated sample opencode.json is strictly official V2-only (NO V1 permission key)!
        const newCid = deriveLiveGuardianSampleClientId(acctId);
        const ocOnDisk = JSON.parse(readFileSync(join(lgHome, "vip-workspaces", newCid, "opencode.json"), "utf8")) as Record<string, unknown>;
        assert.equal("permission" in ocOnDisk, false);
        assert.ok(Array.isArray(ocOnDisk.permissions));

        // 2) Revoke cancels arming, and default non-opt-in assign_device does NOT auto-stage!
        const revOrder = await seedPairedStandardRouterOrder(
          database, "revcont", now, adminId, "revoke-cancel",
          ["192.0.2.221", "192.0.2.222"], ["198.51.100.121", "203.0.113.122"], 81,
        );
        // Revoke initial paired device back to staged, arm via assign_device(opt-in), then revoke again -> clears arming!
        assert.equal(
          (await app.inject({
            method: "POST",
            url: `/api/admin/traffic/accounts/${revOrder.accountId}/router-delivery/revoke_device`,
            headers: adminHeaders,
            payload: { configurationVersion: revOrder.configurationVersion },
          })).statusCode,
          200,
        );
        const tokArm = randomBytes(32).toString("hex");
        const armRes = await app.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${revOrder.accountId}/router-delivery/assign_device`,
          headers: adminHeaders,
          payload: { configurationVersion: revOrder.configurationVersion, deviceCommitment: sha256(tokArm), autoStageAfterPairing: true },
        });
        assert.equal(armRes.statusCode, 200, armRes.body);
        assert.equal((armRes.json() as { readonly delivery: { readonly autoStageContinuation?: { readonly status: string } } }).delivery.autoStageContinuation?.status, "pending_pairing");
        const afterRevRes = await app.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${revOrder.accountId}/router-delivery/revoke_device`,
          headers: adminHeaders,
          payload: { configurationVersion: revOrder.configurationVersion },
        });
        assert.equal(afterRevRes.statusCode, 200);
        assert.equal((afterRevRes.json() as { readonly delivery: { readonly autoStageContinuation?: unknown } }).delivery.autoStageContinuation, undefined);

        // Re-assign WITHOUT opt-in -> genuine PoP leaves stagedDelivery=null (old default preserved!).
        const tokPlain = randomBytes(32).toString("hex");
        assert.equal(
          (await app.inject({
            method: "POST",
            url: `/api/admin/traffic/accounts/${revOrder.accountId}/router-delivery/assign_device`,
            headers: adminHeaders,
            payload: { configurationVersion: revOrder.configurationVersion, deviceCommitment: sha256(tokPlain) },
          })).statusCode,
          200,
        );
        const plainClaim = (await app.inject({
          method: "POST",
          url: `/api/router-deliveries/${revOrder.deliveryId}/claim`,
          headers: { authorization: `Bearer ${tokPlain}` },
        })).json() as typeof claimed;
        const plainPairs = { e1_business: generateWireGuardKeyPair(), e1_probe: generateWireGuardKeyPair(), e2_business: generateWireGuardKeyPair() };
        const plainPop = createWireGuardKeyPossessionProof({
          scope: { deviceId: plainClaim.deviceId, deliveryId: plainClaim.deliveryId, generation: plainClaim.generation, configurationVersion: plainClaim.configurationVersion, bundleSha256: plainClaim.sha256, challenge: plainClaim.challenge },
          serverPublicKey: plainClaim.keyPairingChallenge.serverPublicKey,
          keyPairs: plainPairs,
        });
        const plainRec = (await app.inject({
          method: "POST",
          url: `/api/router-deliveries/${revOrder.deliveryId}/receipt`,
          headers: { authorization: `Bearer ${tokPlain}` },
          payload: { challenge: plainClaim.challenge, deviceId: plainClaim.deviceId, generation: plainClaim.generation, configurationVersion: plainClaim.configurationVersion, kind: "preflight", bundleSha256: plainClaim.sha256, wgKeyPairing: plainPop, legs: [] },
        })).json() as { readonly autoStageContinuation?: unknown; readonly delivery: { readonly phase: string; readonly cloneInstall: { readonly stagedDelivery?: unknown } } };
        assert.equal(plainRec.autoStageContinuation, undefined);
        assert.equal(plainRec.delivery.phase, "claimed");
        assert.equal(plainRec.delivery.cloneInstall.stagedDelivery ?? null, null);

        // 3) Partial failure during continuation (symlink fault at archive/<cid>) preserves pairing + 7+15 truthfully!
        const failOrder = await seedPairedStandardRouterOrder(
          database, "failcont", now, adminId, "partial-fail-preserve",
          ["192.0.2.231", "192.0.2.232"], ["198.51.100.131", "203.0.113.132"], 91,
        );
        assert.equal(
          (await app.inject({
            method: "POST",
            url: `/api/admin/traffic/accounts/${failOrder.accountId}/router-delivery/revoke_device`,
            headers: adminHeaders,
            payload: { configurationVersion: failOrder.configurationVersion },
          })).statusCode,
          200,
        );
        const tokFail = randomBytes(32).toString("hex");
        assert.equal(
          (await app.inject({
            method: "POST",
            url: `/api/admin/traffic/accounts/${failOrder.accountId}/router-delivery/assign_device`,
            headers: adminHeaders,
            payload: { configurationVersion: failOrder.configurationVersion, deviceCommitment: sha256(tokFail), autoStageAfterPairing: true },
          })).statusCode,
          200,
        );
        const failCid = deriveLiveGuardianSampleClientId(failOrder.accountId);
        mkdirSync(join(lgHome, "archive"), { recursive: true, mode: 0o700 });
        const badLink = join(lgHome, "archive", failCid);
        symlinkSync(tempRoot, badLink);

        const failClaim = (await app.inject({
          method: "POST",
          url: `/api/router-deliveries/${failOrder.deliveryId}/claim`,
          headers: { authorization: `Bearer ${tokFail}` },
        })).json() as typeof claimed;
        const failPairs = { e1_business: generateWireGuardKeyPair(), e1_probe: generateWireGuardKeyPair(), e2_business: generateWireGuardKeyPair() };
        const failPop = createWireGuardKeyPossessionProof({
          scope: { deviceId: failClaim.deviceId, deliveryId: failClaim.deliveryId, generation: failClaim.generation, configurationVersion: failClaim.configurationVersion, bundleSha256: failClaim.sha256, challenge: failClaim.challenge },
          serverPublicKey: failClaim.keyPairingChallenge.serverPublicKey,
          keyPairs: failPairs,
        });
        const failRecRes = await app.inject({
          method: "POST",
          url: `/api/router-deliveries/${failOrder.deliveryId}/receipt`,
          headers: { authorization: `Bearer ${tokFail}` },
          payload: { challenge: failClaim.challenge, deviceId: failClaim.deviceId, generation: failClaim.generation, configurationVersion: failClaim.configurationVersion, kind: "preflight", bundleSha256: failClaim.sha256, wgKeyPairing: failPop, legs: [] },
        });
        assert.equal(failRecRes.statusCode, 200, failRecRes.body);
        const failRecBody = failRecRes.json() as typeof recBody;
        assert.equal(failRecBody.delivery.phase, "claimed");
        assert.equal(failRecBody.delivery.cloneInstall.stagedDelivery?.status, "queued");
        assert.equal(failRecBody.delivery.cloneInstall.standardSample?.status, "queued");
        assert.equal(failRecBody.autoStageContinuation?.status, "failed");
        assert.equal(
          (failRecBody.autoStageContinuation as { readonly failureCode?: string } | undefined)?.failureCode,
          "live_guardian_archive_readback_error",
        );
        unlinkSync(badLink);

        // 4) Missing prerequisites MUST reject auto opt-in BEFORE arming/staging, and mid-flight loss keeps pairing without false completed!
        const { standardProfile: _omitStd, ...nonStdProvider } = provider;
        const mkNarrowApp = (overrides: {
          readonly noRemoteWrites?: boolean;
          readonly liveGuardianSampleBridge?: typeof bridge | null;
          readonly providerOverride?: typeof provider | typeof nonStdProvider;
        }) =>
          buildApp({
            trafficAdmin: {
              database,
              tokenHmacKeyring: TOKEN_KEYRING,
              encKeyring: TOKEN_KEYRING,
              deliveryEncKeyring: DELIVERY_KEYRING,
              csrfSigningKey: CSRF_KEY,
              allowLocalLoopback: true,
              noRemoteWrites: overrides.noRemoteWrites ?? true,
              nodeEnv: "test",
              stockSampleAdmissionEvidence: evidence,
              liveGuardianSampleBridge:
                overrides.liveGuardianSampleBridge === undefined ? bridge : overrides.liveGuardianSampleBridge,
              routerOnboarding: {
                prepareDeviceBundle: prepareRouterDevicePreflightBundle,
                deviceKeyPairingEnabled: true,
                xr30RuntimeMasterProvider: overrides.providerOverride ?? provider,
                authorizeDeviceTransport: () => true,
              },
              now: () => now,
            },
          });

        const gateOrder = await seedPairedStandardRouterOrder(
          database, "gatecont", now, adminId, "missing-prereq-gate",
          ["192.0.2.231", "192.0.2.232"], ["198.51.100.131", "203.0.113.132"], 95,
        );
        assert.equal(
          (await app.inject({
            method: "POST",
            url: `/api/admin/traffic/accounts/${gateOrder.accountId}/router-delivery/revoke_device`,
            headers: adminHeaders,
            payload: { configurationVersion: gateOrder.configurationVersion },
          })).statusCode,
          200,
        );
        const tokGate = randomBytes(32).toString("hex");
        const appNoBridge = mkNarrowApp({ liveGuardianSampleBridge: null });
        const appNoStd = mkNarrowApp({ providerOverride: nonStdProvider });
        const appRemoteOn = mkNarrowApp({ noRemoteWrites: false });
        try {
          // 4a) Missing liveGuardianSampleBridge -> 409 live_guardian_sample_bridge_disabled (neither one-click nor assign_device arms!)
          const ocNoBridge = await appNoBridge.inject({
            method: "POST",
            url: "/api/admin/traffic/one-click-provision",
            headers: adminHeaders,
            payload: {
              mode: "new_account",
              exitSource: "pool",
              preset: "router_wg_live",
              nodeIds: [ids.r1Id, ids.r2Id],
              exitId: ids.e1Proxy,
              displayName: "Blocked Without Bridge",
              autoStageAfterPairing: true,
              stockSampleAdmission: {
                requestId: evidence.fieldIntent.requestId,
                fieldEpochId: evidence.fieldIntent.fieldEpochId,
                evidenceSha256: evidence.evidenceSha256,
              },
            },
          });
          assert.equal(ocNoBridge.statusCode, 409);
          assert.equal((ocNoBridge.json() as { readonly error: { readonly code: string } }).error.code, "live_guardian_sample_bridge_disabled");

          // 4b) Disabled standardProfile -> 409 router_standard_profile_disabled
          const assignNoStd = await appNoStd.inject({
            method: "POST",
            url: `/api/admin/traffic/accounts/${gateOrder.accountId}/router-delivery/assign_device`,
            headers: adminHeaders,
            payload: { configurationVersion: gateOrder.configurationVersion, deviceCommitment: sha256(tokGate), autoStageAfterPairing: true },
          });
          assert.equal(assignNoStd.statusCode, 409);
          assert.equal((assignNoStd.json() as { readonly error: { readonly code: string } }).error.code, "router_standard_profile_disabled");

          // 4c) Non-isolated env (noRemoteWrites=false) -> 403 router_auto_stage_continuation_disabled
          const assignRemoteOn = await appRemoteOn.inject({
            method: "POST",
            url: `/api/admin/traffic/accounts/${gateOrder.accountId}/router-delivery/assign_device`,
            headers: adminHeaders,
            payload: { configurationVersion: gateOrder.configurationVersion, deviceCommitment: sha256(tokGate), autoStageAfterPairing: true },
          });
          assert.equal(assignRemoteOn.statusCode, 403);
          assert.equal((assignRemoteOn.json() as { readonly error: { readonly code: string } }).error.code, "router_auto_stage_continuation_disabled");

          // 4d) Armed legitimately, then bridge disappears mid-flight before PoP receipt -> pairing commits, continuation rejected_mismatch, ZERO 7-file staging!
          assert.equal(
            (await app.inject({
              method: "POST",
              url: `/api/admin/traffic/accounts/${gateOrder.accountId}/router-delivery/assign_device`,
              headers: adminHeaders,
              payload: { configurationVersion: gateOrder.configurationVersion, deviceCommitment: sha256(tokGate), autoStageAfterPairing: true },
            })).statusCode,
            200,
          );
          const midClaim = (await appNoBridge.inject({
            method: "POST",
            url: `/api/router-deliveries/${gateOrder.deliveryId}/claim`,
            headers: { authorization: `Bearer ${tokGate}` },
          })).json() as typeof claimed;
          const midPairs = { e1_business: generateWireGuardKeyPair(), e1_probe: generateWireGuardKeyPair(), e2_business: generateWireGuardKeyPair() };
          const midPop = createWireGuardKeyPossessionProof({
            scope: { deviceId: midClaim.deviceId, deliveryId: midClaim.deliveryId, generation: midClaim.generation, configurationVersion: midClaim.configurationVersion, bundleSha256: midClaim.sha256, challenge: midClaim.challenge },
            serverPublicKey: midClaim.keyPairingChallenge.serverPublicKey,
            keyPairs: midPairs,
          });
          const midRec = (await appNoBridge.inject({
            method: "POST",
            url: `/api/router-deliveries/${gateOrder.deliveryId}/receipt`,
            headers: { authorization: `Bearer ${tokGate}` },
            payload: { challenge: midClaim.challenge, deviceId: midClaim.deviceId, generation: midClaim.generation, configurationVersion: midClaim.configurationVersion, kind: "preflight", bundleSha256: midClaim.sha256, wgKeyPairing: midPop, legs: [] },
          })).json() as {
            readonly autoStageContinuation?: { readonly status: string; readonly failureCode?: string };
            readonly delivery: { readonly phase: string; readonly cloneInstall: { readonly stagedDelivery?: unknown } };
          };
          assert.equal(midRec.delivery.phase, "claimed");
          assert.equal(midRec.delivery.cloneInstall.stagedDelivery ?? null, null);
          assert.equal(midRec.autoStageContinuation?.status, "rejected_mismatch");
          assert.equal(midRec.autoStageContinuation?.failureCode, "live_guardian_sample_bridge_disabled");
        } finally {
          await appNoBridge.close();
          await appNoStd.close();
          await appRemoteOn.close();
        }
      } finally {
        await app.close();
      }
    });
  } finally {
    rmSync(tempRoot, { recursive: true, force: true });
  }
});
