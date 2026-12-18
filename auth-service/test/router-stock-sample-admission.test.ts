import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import type { DatabaseConnection } from "../src/db.js";
import { buildApp } from "../src/app.js";
import { issueCsrfToken } from "../src/http/csrf.js";
import { computeSessionTokenHash, generateSessionToken } from "../src/session/session-token.js";
import {
  loadTrustedXr30RuntimeMasterProvider,
  XR30_OPKG_MANIFEST_KIND,
  type Xr30OpkgSoftwareBaseManifest,
} from "../src/traffic/router-runtime-master.js";
import {
  loadTrustedStockSampleAdmissionEvidence,
  loadTrustedStockSampleLocalIntake,
  registerIsolatedStockSampleInventory,
  ROUTER_STOCK_SAMPLE_CREDENTIAL_RENEWAL_VERIFIED_EVENT,
  ROUTER_STOCK_SAMPLE_CREDENTIAL_ROTATED_EVENT,
  ROUTER_STOCK_SAMPLE_EVIDENCE_FILENAME,
  ROUTER_STOCK_SAMPLE_EVIDENCE_KIND,
  ROUTER_STOCK_SAMPLE_INTAKE_FILENAME,
  ROUTER_STOCK_SAMPLE_INTAKE_KIND,
} from "../src/traffic/router-stock-sample-admission.js";
import { ROUTER_DELIVERY_EVENT } from "../src/traffic/router-onboarding-state.js";
import {
  applyXr30StandardSampleToTargetRoot,
  type Xr30StandardSupplementDeliveryBundle,
} from "../src/traffic/router-xr30-standard-sample.js";
import { readBoundRouterPlan } from "../src/traffic/router-device-activation.js";
import { prepareRouterDevicePreflightBundle } from "../src/traffic/router-onboarding.js";
import { RouterSlotError } from "../src/traffic/router-slot-leases.js";
import { encryptTrafficSecret } from "../src/traffic/traffic-crypto.js";
import { runTrafficPollTick } from "../src/traffic/traffic-poller.js";
import {
  listXuiNodes,
  readRouterMeterAuth,
  testXuiNodeConnection,
  TrafficControlDomainError,
  updateXuiNode,
} from "../src/traffic/traffic-service.js";
import type { XuiClient } from "../src/traffic/xui-client.js";
import { createWireGuardKeyPossessionProof, generateWireGuardKeyPair } from "../src/traffic/router-wg-key-pairing.js";
import { insertAuthenticationUser, withAuthenticationDatabase } from "./auth/helpers.js";
import { CSRF_KEY, DELIVERY_KEYRING, TOKEN_KEYRING } from "./payment/helpers.js";

const sha256 = (value: string | Buffer) => createHash("sha256").update(value).digest("hex");

function makeSyntheticOpkgManifest(): Xr30OpkgSoftwareBaseManifest {
  return {
    kind: XR30_OPKG_MANIFEST_KIND,
    manifestId: "xr30-opkg-stock-adm-20261216",
    board: "cmcc,xr30-emmc",
    target: "mediatek/filogic",
    arch: "aarch64",
    kernelVersion: "6.12.108",
    distro: "Kwrt 09.23.2026",
    sourceHasPreconfiguredCustomerServices: false,
    provenance: {
      reviewedBy: "manager-synthetic-stock-adm",
      reviewRef: "opkg-review/xr30-stock-adm-20261216",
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

function seedIsolatedInventoryWithExistingOldCustomer(db: DatabaseConnection, now: Date) {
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
  const r1Id = insertNode("r1-stock", "192.0.2.121", "https://192.0.2.121:2053/panel");
  const r2Id = insertNode("r2-stock", "192.0.2.122", "https://192.0.2.122:2053/panel");

  const insertHost = (key: string, region: string, ip: string) =>
    Number(
      db.prepare(
        `INSERT INTO residential_exit_hosts (
          host_key, label, region, isp, primary_ip, source_type, created_at, updated_at
        ) VALUES (?, ?, ?, 'SynISP', ?, 'managed_host', ?, ?)`,
      ).run(key, `Exit Host ${key}`, region, ip, nowIso, nowIso).lastInsertRowid,
    );
  const h1Id = insertHost("host-e1", "US", "198.51.100.11");
  const h2Id = insertHost("host-e2", "TW", "203.0.113.22");
  const hOldId = insertHost("host-old-cust", "US", "198.51.100.99");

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
  const e1Proxy = insertExit("e1-proxy", h1Id, "US", "proxy", "socks", "198.51.100.11", 26001);
  const e1Carrier = insertExit("e1-wg", h1Id, "US", "wg_carrier", "freedom_redirect", "198.51.100.11", 51820);
  const e2Proxy = insertExit("e2-proxy", h2Id, "TW", "proxy", "socks", "203.0.113.22", 26002);
  const e2Carrier = insertExit("e2-wg", h2Id, "TW", "wg_carrier", "freedom_redirect", "203.0.113.22", 51820);
  const oldCustExit = insertExit("old-cust-proxy", hOldId, "US", "proxy", "socks", "198.51.100.99", 26099);

  // Pre-existing old customer account that MUST remain 100% untouched!
  const oldAccountId = Number(
    db.prepare(
      `INSERT INTO traffic_accounts (
        account_key, display_name, monthly_quota_bytes, extra_quota_bytes, cycle_used_2x_bytes,
        cycle_days, cycle_started_at, status, created_at, updated_at
      ) VALUES ('existing-old-cust', 'Existing Customer Keep', 500000, 0, 12345, 30, ?, 'active', ?, ?)`,
    ).run(nowIso, nowIso, nowIso).lastInsertRowid,
  );
  const oldUuid = randomUUID();
  db.prepare(
    `INSERT INTO traffic_account_bindings (
      account_id, node_id, inbound_id, inbound_port, client_uuid, client_email, sub_id,
      role, exit_group_key, outbound_tag, route_status, exclude_from_sub, remote_enabled,
      created_at, updated_at
    ) VALUES (?, ?, 1, 443, ?, 'existing-cust-r1', 'sub-old', 'live', 'old-cust-proxy', 'out-old', 'routed', 0, 1, ?, ?)`,
  ).run(oldAccountId, r1Id, oldUuid, nowIso, nowIso);

  void oldCustExit;
  return { r1Id, r2Id, h1Id, h2Id, e1Proxy, e1Carrier, e2Proxy, e2Carrier, oldAccountId, oldUuid };
}

function buildValidStockEvidenceJson(
  ids: ReturnType<typeof seedIsolatedInventoryWithExistingOldCustomer>,
  e1ServerPub: string,
  e2ServerPub: string,
  now: Date,
  overrides: {
    readonly requestId?: string;
    readonly fieldEpochId?: string;
    readonly fixedGroupId?: string;
    readonly flowStatus?: "verified" | "pending_field_evidence";
    readonly falseVerifiedEgressIp?: string;
    readonly r1RouteTestInstanceOverride?: string;
    readonly omitE1Jump?: boolean;
    readonly collidingClientEmail?: string;
    readonly expired?: boolean;
    readonly approvedDeviceCommitment?: string;
    readonly placedDevicePubKeys?: { readonly e1Bus: string; readonly e1Prb: string; readonly e2Bus: string };
  } = {},
) {
  const requestId = overrides.requestId ?? randomUUID();
  const fieldEpochId = overrides.fieldEpochId ?? "epoch-stock-20261216-01";
  const fixedGroupId = overrides.fixedGroupId ?? "grp-stock-sample-01";
  const approvedDeviceCommitment = overrides.approvedDeviceCommitment ?? sha256("default-synthetic-device-token");
  const defaultPlacedKeys = overrides.placedDevicePubKeys ?? {
    e1Bus: generateWireGuardKeyPair().publicKey,
    e1Prb: generateWireGuardKeyPair().publicKey,
    e2Bus: generateWireGuardKeyPair().publicKey,
  };
  const capturedAt = new Date(now.getTime() - 60_000).toISOString();
  const expiresAt = new Date(now.getTime() + (overrides.expired ? -1_000 : 3_600_000)).toISOString();
  const obsAt = new Date(now.getTime() - 10_000).toISOString();

  const r1Inst = "r1-xray-boot-20261216a";
  const r2Inst = "r2-xray-boot-20261216b";
  const r1LiveE1Email = overrides.collidingClientEmail ?? "sample-r1-live-e1";

  const makeRelay = (
    role: "R1" | "R2", nodeId: number, ip: string, inst: string,
    liveE1Email: string, liveE2Email: string, dailyE1Email: string,
    rtInstOverride?: string,
  ) => {
    const clients = [
      { legRole: "live_e1", clientUuid: randomUUID(), clientEmail: liveE1Email, subId: "sub-std-1", flow: "xtls-rprx-vision", expectedOutboundTag: "out-e1-wg", exitGroupKey: "eg-e1-wg" },
      { legRole: "live_e2", clientUuid: randomUUID(), clientEmail: liveE2Email, subId: "sub-std-1", flow: "xtls-rprx-vision", expectedOutboundTag: "out-e2-wg", exitGroupKey: "eg-e2-wg" },
      { legRole: "daily_e1", clientUuid: randomUUID(), clientEmail: dailyE1Email, subId: "sub-std-1", flow: "", expectedOutboundTag: "out-e1-proxy", exitGroupKey: "eg-e1-proxy" },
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
    }));

    const rtInst = rtInstOverride ?? inst;
    return {
      role,
      nodeId,
      physicalRelayIp: ip,
      xuiVersion: "3.4.1",
      activeInstanceId: inst,
      inboundId: 1,
      inboundTag: "inbound-443",
      inboundPort: 443,
      inboundRemark: `${role}-orig-443`,
      preexistingClientEmails: ["existing-cust-r1", "legacy-vip-a"],
      dedicatedClients: clients,
      routeTests: [
        { activeInstanceId: rtInst, fieldEpochId, inboundTag: "inbound-443", clientEmail: liveE1Email, network: "udp", matchedOutboundTag: "out-e1-wg", observedAt: obsAt },
        { activeInstanceId: rtInst, fieldEpochId, inboundTag: "inbound-443", clientEmail: liveE2Email, network: "udp", matchedOutboundTag: "out-e2-wg", observedAt: obsAt },
        { activeInstanceId: rtInst, fieldEpochId, inboundTag: "inbound-443", clientEmail: dailyE1Email, network: "tcp", matchedOutboundTag: "out-e1-proxy", observedAt: obsAt },
        { activeInstanceId: rtInst, fieldEpochId, inboundTag: "inbound-443", clientEmail: dailyE1Email, network: "udp", matchedOutboundTag: "out-e1-proxy", observedAt: obsAt },
      ],
      unassignedCanaryRouteTest: {
        activeInstanceId: inst,
        fieldEpochId,
        inboundTag: "inbound-443",
        clientEmail: `canary-${role.toLowerCase()}-unassigned`,
        network: "tcp",
        matchedOutboundTag: "blocked",
        expectedBlackholeTag: "blocked",
        observedAt: obsAt,
      },
    };
  };

  return {
    kind: ROUTER_STOCK_SAMPLE_EVIDENCE_KIND,
    schemaVersion: 1,
    fieldIntent: {
      requestId,
      fieldEpochId,
      fixedGroupId,
      operatorRef: "mgr-window-20261216",
      displayName: "XR30 Stock 3X Sample",
      approvedDeviceCommitment,
      capturedAt,
      expiresAt,
    },
    relays: [
      makeRelay("R1", ids.r1Id, "192.0.2.121", r1Inst, r1LiveE1Email, "sample-r1-live-e2", "sample-r1-daily-e1", overrides.r1RouteTestInstanceOverride),
      makeRelay("R2", ids.r2Id, "192.0.2.122", r2Inst, "sample-r2-live-e1", "sample-r2-live-e2", "sample-r2-daily-e1"),
    ],
    exits: [
      {
        role: "E1",
        hostId: ids.h1Id,
        proxyExitId: ids.e1Proxy,
        carrierExitId: ids.e1Carrier,
        authoritativeRegion: "US",
        ...(!overrides.omitE1Jump
          ? {
              managementJumpProof: {
                jumpId: "jump-global-primary",
                whitelistEntryId: "wl-e1-jump-01",
                whitelistEgressIp: "198.51.100.250",
                verifiedAt: obsAt,
                fieldEpochId,
              },
            }
          : {}),
        wgInterfaceOwnership: {
          interfaceName: "wg0",
          listenPort: 51820,
          serverPublicKey: e1ServerPub,
          interfaceDigestSha256: sha256("e1-wg0-iface"),
          observedAt: obsAt,
          fieldEpochId,
          assignedSlots: [
            {
              role: "e1_business", cidr: "10.199.11.0/30", serverAddress: "10.199.11.1", clientAddress: "10.199.11.2", slotOccupiedByForeignPeer: false,
              placedDevicePublicKey: defaultPlacedKeys.e1Bus,
            },
            {
              role: "e1_probe", cidr: "10.199.11.4/30", serverAddress: "10.199.11.5", clientAddress: "10.199.11.6", slotOccupiedByForeignPeer: false,
              placedDevicePublicKey: defaultPlacedKeys.e1Prb,
            },
          ],
        },
      },
      {
        role: "E2",
        hostId: ids.h2Id,
        proxyExitId: ids.e2Proxy,
        carrierExitId: ids.e2Carrier,
        authoritativeRegion: "TW",
        wgInterfaceOwnership: {
          interfaceName: "wg0",
          listenPort: 51820,
          serverPublicKey: e2ServerPub,
          interfaceDigestSha256: sha256("e2-wg0-iface"),
          observedAt: obsAt,
          fieldEpochId,
          assignedSlots: [
            {
              role: "e2_business", cidr: "10.199.22.0/30", serverAddress: "10.199.22.1", clientAddress: "10.199.22.2", slotOccupiedByForeignPeer: false,
              placedDevicePublicKey: defaultPlacedKeys.e2Bus,
            },
          ],
        },
      },
    ],
    independentFlowProofs:
      overrides.flowStatus === "pending_field_evidence"
        ? { status: "pending_field_evidence", pendingReason: "awaiting_post_apply_independent_six_witness" }
        : {
            status: "verified",
            records: [
              { purpose: "live", path: "R1E1", witnessSource: "independent_observer", fieldEpochId, observedEgressIp: overrides.falseVerifiedEgressIp ?? "198.51.100.11", observedAt: obsAt, proofDigestSha256: sha256("fl-r1e1") },
              { purpose: "live", path: "R2E1", witnessSource: "independent_observer", fieldEpochId, observedEgressIp: "198.51.100.11", observedAt: obsAt, proofDigestSha256: sha256("fl-r2e1") },
              { purpose: "live", path: "R1E2", witnessSource: "independent_observer", fieldEpochId, observedEgressIp: "203.0.113.22", observedAt: obsAt, proofDigestSha256: sha256("fl-r1e2") },
              { purpose: "live", path: "R2E2", witnessSource: "independent_observer", fieldEpochId, observedEgressIp: "203.0.113.22", observedAt: obsAt, proofDigestSha256: sha256("fl-r2e2") },
              { purpose: "daily", path: "R1E1", witnessSource: "independent_observer", fieldEpochId, observedEgressIp: "198.51.100.11", observedAt: obsAt, proofDigestSha256: sha256("fd-r1e1") },
              { purpose: "daily", path: "R2E1", witnessSource: "independent_observer", fieldEpochId, observedEgressIp: "198.51.100.11", observedAt: obsAt, proofDigestSha256: sha256("fd-r2e1") },
            ],
          },
  };
}

test("Stock 3X-UI v3.4.1 opt-in isolated sample admission: prod-disabled default, explicit pending/negative gates, genuine reserveRouterSlots->completeRouterLease->staged, single-button stage_master_config, and old-account preservation", async () => {
  await withAuthenticationDatabase(async (database) => {
    const now = new Date("2026-12-16T03:00:00.000Z");
    const adminId = insertAuthenticationUser(database, {
      email: "admin-stock-sample@demo.invalid",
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

    const ids = seedIsolatedInventoryWithExistingOldCustomer(database, now);
    const e1ServerPub = generateWireGuardKeyPair().publicKey;
    const e2ServerPub = generateWireGuardKeyPair().publicKey;

    const mkPrivate = (prefix: string) => {
      const d = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
      chmodSync(d, 0o700);
      return d;
    };
    const credDir = mkPrivate("nsp-stock-cred-");
    const orderStageRoot = mkPrivate("nsp-stock-ord-");
    const suppStageRoot = mkPrivate("nsp-stock-supp-");
    const deviceRoot = mkPrivate("nsp-stock-dev-");

    try {
      const manifestPath = join(credDir, "manifest.json");
      const manifestText = JSON.stringify(makeSyntheticOpkgManifest(), null, 2) + "\n";
      writeFileSync(manifestPath, manifestText, { mode: 0o600 });
      chmodSync(manifestPath, 0o600);

      writeFileSync(
        join(credDir, "router_xr30_runtime_master"),
        JSON.stringify({
          manifestPath,
          manifestSha256: sha256(manifestText),
          stagingRoot: orderStageRoot,
          layout: { wgPrimaryInterface: "wg0", wgProbeInterface: "wg_probe", wgStandbyInterface: "wg1" },
          boundCombinations: [{
            board: "cmcc,xr30-emmc",
            r1Relay: { host: "192.0.2.121", port: 443, serverName: "r1-cover.demo.invalid", realityPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", shortId: "0123456789abcdef" },
            r2Relay: { host: "192.0.2.122", port: 443, serverName: "r2-cover.demo.invalid", realityPublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", shortId: "fedcba9876543210" },
            e1Carrier: { host: "198.51.100.11", port: 51820, serverPublicKey: e1ServerPub },
            e2Carrier: { host: "203.0.113.22", port: 51820, serverPublicKey: e2ServerPub },
            wanInterface: "eth1",
            liveClientCidr: "192.168.50.0/24",
          }],
          standardProfile: {
            enabled: true,
            supplementStagingRoot: suppStageRoot,
            deviceLayout: {
              liveDnsVip: "10.199.11.53",
              liveGatewayIp: "192.168.50.1",
              fallbackGatewayIp: "192.0.2.1",
              clientTag: "stock-sample-xr30",
              wanUpMbit: "21mbit",
            },
          },
        }),
        { mode: 0o600 },
      );
      chmodSync(join(credDir, "router_xr30_runtime_master"), 0o600);
      const masterProvider = loadTrustedXr30RuntimeMasterProvider(credDir);

      const writeEvidence = (name: string, obj: unknown) => {
        writeFileSync(join(credDir, name), JSON.stringify(obj, null, 2) + "\n", { mode: 0o600 });
        chmodSync(join(credDir, name), 0o600);
      };

      // 1) Loader negatives: mismatched activeInstanceId, missing non-TW jump proof, preexisting client collision, expired epoch!
      writeEvidence("ev_bad_inst", buildValidStockEvidenceJson(ids, e1ServerPub, e2ServerPub, now, { r1RouteTestInstanceOverride: "stale-other-instance" }));
      assert.throws(
        () => loadTrustedStockSampleAdmissionEvidence(credDir, "ev_bad_inst", now),
        (err) => err instanceof TrafficControlDomainError && err.code === "router_stock_sample_route_test_instance_or_epoch_mismatch",
      );
      writeEvidence("ev_no_jump", buildValidStockEvidenceJson(ids, e1ServerPub, e2ServerPub, now, { omitE1Jump: true }));
      assert.throws(
        () => loadTrustedStockSampleAdmissionEvidence(credDir, "ev_no_jump", now),
        (err) => err instanceof TrafficControlDomainError && err.code === "router_stock_sample_management_jump_required",
      );
      writeEvidence("ev_collide_pre", buildValidStockEvidenceJson(ids, e1ServerPub, e2ServerPub, now, { collidingClientEmail: "existing-cust-r1" }));
      assert.throws(
        () => loadTrustedStockSampleAdmissionEvidence(credDir, "ev_collide_pre", now),
        (err) => err instanceof TrafficControlDomainError && err.code === "router_stock_sample_identity_occupied",
      );
      writeEvidence("ev_expired", buildValidStockEvidenceJson(ids, e1ServerPub, e2ServerPub, now, { expired: true }));
      assert.throws(
        () => loadTrustedStockSampleAdmissionEvidence(credDir, "ev_expired", now),
        (err) => err instanceof TrafficControlDomainError && err.code === "router_stock_sample_evidence_expired",
      );

      // Physically pre-generated device WG keys & token commitment (for E-side placement before local claim!).
      const rawDeviceToken = randomBytes(32).toString("hex");
      const approvedCommitment = sha256(rawDeviceToken);
      const wgPairs = {
        e1_business: generateWireGuardKeyPair(),
        e1_probe: generateWireGuardKeyPair(),
        e2_business: generateWireGuardKeyPair(),
      };

      // 2) False "verified" independent flow proof (egress mismatch) MUST still fail closed (never accept false verified)!
      writeEvidence(
        "ev_false_verified",
        buildValidStockEvidenceJson(ids, e1ServerPub, e2ServerPub, now, {
          flowStatus: "verified",
          falseVerifiedEgressIp: "198.51.100.222",
          approvedDeviceCommitment: approvedCommitment,
          placedDevicePubKeys: {
            e1Bus: wgPairs.e1_business.publicKey,
            e1Prb: wgPairs.e1_probe.publicKey,
            e2Bus: wgPairs.e2_business.publicKey,
          },
        }),
      );
      const falseVerifiedEvidence = loadTrustedStockSampleAdmissionEvidence(credDir, "ev_false_verified", now);

      // 3) Valid pre-delivery evidence with independentFlowProofs = pending_field_evidence AND physically placed device pubkeys + commitment!
      //    No circular gate: admission -> assign_device -> claim/PoP -> single-button stage_master_config MUST succeed without activating!
      const pendingRaw = buildValidStockEvidenceJson(ids, e1ServerPub, e2ServerPub, now, {
        flowStatus: "pending_field_evidence",
        approvedDeviceCommitment: approvedCommitment,
        placedDevicePubKeys: {
          e1Bus: wgPairs.e1_business.publicKey,
          e1Prb: wgPairs.e1_probe.publicKey,
          e2Bus: wgPairs.e2_business.publicKey,
        },
      });
      writeEvidence(ROUTER_STOCK_SAMPLE_EVIDENCE_FILENAME, pendingRaw);
      const validEvidence = loadTrustedStockSampleAdmissionEvidence(credDir, ROUTER_STOCK_SAMPLE_EVIDENCE_FILENAME, now);
      assert.equal(validEvidence.independentFlowProofs.status, "pending_field_evidence");

      const mkApp = (opts: {
        readonly nodeEnv: "development" | "test" | "production";
        readonly noRemoteWrites: boolean;
        readonly evidence?: ReturnType<typeof loadTrustedStockSampleAdmissionEvidence> | null;
      }) =>
        buildApp({
          trafficAdmin: {
            database,
            tokenHmacKeyring: TOKEN_KEYRING,
            encKeyring: TOKEN_KEYRING,
            deliveryEncKeyring: DELIVERY_KEYRING,
            csrfSigningKey: CSRF_KEY,
            allowLocalLoopback: true,
            noRemoteWrites: opts.noRemoteWrites,
            nodeEnv: opts.nodeEnv,
            stockSampleAdmissionEvidence: opts.evidence,
            now: () => now,
            routerOnboarding: {
              prepareDeviceBundle: prepareRouterDevicePreflightBundle,
              deviceKeyPairingEnabled: true,
              xr30RuntimeMasterProvider: masterProvider,
              authorizeDeviceTransport: () => true,
            },
          },
        });

      // Production MUST hard-disable stock sample admission even if evidence is passed!
      const prodApp = mkApp({ nodeEnv: "production", noRemoteWrites: true, evidence: validEvidence });
      const falseVerApp = mkApp({ nodeEnv: "development", noRemoteWrites: true, evidence: falseVerifiedEvidence });
      const activeApp = mkApp({ nodeEnv: "development", noRemoteWrites: true, evidence: validEvidence });

      try {
        const makePayload = (ev: typeof validEvidence, shaOverride?: string) => ({
          mode: "new_account",
          exitSource: "pool",
          preset: "router_wg_live",
          nodeIds: [ids.r1Id, ids.r2Id],
          exitId: ids.e1Proxy,
          displayName: "XR30 Stock Sample E2E",
          stockSampleAdmission: {
            requestId: ev.fieldIntent.requestId,
            fieldEpochId: ev.fieldIntent.fieldEpochId,
            evidenceSha256: shaOverride ?? ev.evidenceSha256,
          },
        });

        // 3a) Prod disabled by default -> 403!
        const prodRes = await prodApp.inject({
          method: "POST",
          url: "/api/admin/traffic/one-click-provision",
          headers: adminHeaders,
          payload: makePayload(validEvidence),
        });
        assert.equal(prodRes.statusCode, 403);
        assert.equal(prodRes.json().error.code, "router_stock_sample_admission_disabled");

        // 3b) False verified independent flow proof (wrong egress IP) -> rejected 409, ZERO lease created!
        const falseVerRes = await falseVerApp.inject({
          method: "POST",
          url: "/api/admin/traffic/one-click-provision",
          headers: adminHeaders,
          payload: makePayload(falseVerifiedEvidence),
        });
        assert.equal(falseVerRes.statusCode, 409);
        assert.equal(falseVerRes.json().error.code, "router_stock_sample_independent_flow_egress_mismatch");
        assert.equal((database.prepare("SELECT COUNT(*) AS n FROM router_slot_leases").all()[0] as { n: number }).n, 0);

        // 3c) Wrong correlation digest -> 409!
        const badCorrRes = await activeApp.inject({
          method: "POST",
          url: "/api/admin/traffic/one-click-provision",
          headers: adminHeaders,
          payload: makePayload(validEvidence, "0".repeat(64)),
        });
        assert.equal(badCorrRes.statusCode, 409);
        assert.equal(badCorrRes.json().error.code, "router_stock_sample_correlation_mismatch");

        const makeRealUiPayload = (opts?: {
          readonly primaryRelayId?: number;
          readonly secondaryRelayId?: number;
          readonly primaryExitId?: number;
          readonly standbyExitId?: number;
          readonly primaryRelayIp?: string;
          readonly secondaryRelayIp?: string;
          readonly primaryExitIp?: string;
          readonly standbyExitIp?: string;
          readonly requestId?: string;
          readonly displayName?: string;
        }) => {
          const r1 = opts?.primaryRelayId ?? ids.r1Id;
          const r2 = opts?.secondaryRelayId ?? ids.r2Id;
          const e1 = opts?.primaryExitId ?? ids.e1Proxy;
          const e2 = opts?.standbyExitId ?? ids.e2Proxy;
          return {
            mode: "new_account",
            exitSource: "pool",
            preset: "router_wg_live",
            nodeIds: [r1, r2],
            exitId: e1,
            routerTopology: {
              primaryRelayId: r1,
              secondaryRelayId: r2,
              primaryExitId: e1,
              standbyExitId: e2,
              requestId: opts?.requestId ?? randomUUID(),
              confirmedIps: {
                primaryRelay: opts?.primaryRelayIp ?? "192.0.2.121",
                secondaryRelay: opts?.secondaryRelayIp ?? "192.0.2.122",
                primaryExit: opts?.primaryExitIp ?? "198.51.100.11",
                standbyExit: opts?.standbyExitIp ?? "203.0.113.22",
              },
            },
            displayName: opts?.displayName ?? "XR30 Stock Sample E2E",
            monthlyQuotaBytes: 0,
            cycleDays: 30,
            autoEnforce: true,
            note: null,
            skipPreProbe: false,
          };
        };

        const leaseCount = () =>
          (database.prepare("SELECT COUNT(*) AS n FROM router_slot_leases").all()[0] as { n: number }).n;

        // 3d) Real full UI payload with WRONG role order (swapped R2/R1) MUST stay blocked (409 remote_writes_disabled) & ZERO leases!
        const wrongUiSelection = await activeApp.inject({
          method: "POST",
          url: "/api/admin/traffic/one-click-provision",
          headers: adminHeaders,
          payload: makeRealUiPayload({
            primaryRelayId: ids.r2Id,
            secondaryRelayId: ids.r1Id,
            primaryRelayIp: "192.0.2.122",
            secondaryRelayIp: "192.0.2.121",
            displayName: "Wrong Role Order",
          }),
        });
        assert.equal(wrongUiSelection.statusCode, 409);
        assert.equal(wrongUiSelection.json().error.code, "remote_writes_disabled");
        assert.equal(leaseCount(), 0);

        // 3e) Partial UI payload (omitting routerTopology / standbyExitId / confirmedIps) MUST be refused (409) & ZERO leases!
        const partialUiSelection = await activeApp.inject({
          method: "POST",
          url: "/api/admin/traffic/one-click-provision",
          headers: adminHeaders,
          payload: {
            mode: "new_account",
            exitSource: "pool",
            preset: "router_wg_live",
            nodeIds: [ids.r1Id, ids.r2Id],
            exitId: ids.e1Proxy,
            displayName: "Partial Missing RouterTopology",
          },
        });
        assert.equal(partialUiSelection.statusCode, 409);
        assert.equal(partialUiSelection.json().error.code, "remote_writes_disabled");
        assert.equal(leaseCount(), 0);

        // 3f) Full UI payload with matching 4 role IDs but stale/wrong confirmedIps MUST fail closed (409 router_selection_changed) & ZERO leases!
        const wrongConfirmedIpRes = await activeApp.inject({
          method: "POST",
          url: "/api/admin/traffic/one-click-provision",
          headers: adminHeaders,
          payload: makeRealUiPayload({ standbyExitIp: "203.0.113.99" }),
        });
        assert.equal(wrongConfirmedIpRes.statusCode, 409);
        assert.equal(wrongConfirmedIpRes.json().error.code, "router_selection_changed");
        assert.equal(leaseCount(), 0);

        // 3g) Production MUST NOT auto-match ordinary full UI payload into stock sample admission (ZERO leases)
        //     and GET /api/admin/traffic/overview MUST omit stockSampleWizardScope in production!
        const prodOvRes = await prodApp.inject({
          method: "GET",
          url: "/api/admin/traffic/overview",
          headers: adminHeaders,
        });
        assert.equal(prodOvRes.statusCode, 200);
        assert.equal("stockSampleWizardScope" in prodOvRes.json(), false);

        const prodFullUiRes = await prodApp.inject({
          method: "POST",
          url: "/api/admin/traffic/one-click-provision",
          headers: adminHeaders,
          payload: makeRealUiPayload(),
        });
        assert.equal(prodFullUiRes.statusCode, 409);
        assert.equal(prodFullUiRes.json().error.code, "remote_writes_disabled");
        assert.equal(leaseCount(), 0);

        // 4) Trigger via EXACT real AdminTrafficPanel.tsx full one-click payload (routerTopology with all 4 role IDs,
        //    confirmedIps, incidental browser requestId, monthlyQuotaBytes/cycleDays/autoEnforce/note/skipPreProbe;
        //    NO stockSampleAdmission field in body, NO new UI)!
        const incidentalBrowserRequestId = randomUUID();
        assert.notEqual(incidentalBrowserRequestId, validEvidence.fieldIntent.requestId);
        const admitRes = await activeApp.inject({
          method: "POST",
          url: "/api/admin/traffic/one-click-provision",
          headers: adminHeaders,
          payload: makeRealUiPayload({ requestId: incidentalBrowserRequestId }),
        });
        assert.equal(admitRes.statusCode, 200, admitRes.body);
        const admitted = admitRes.json();
        const sampleAccountId = admitted.account.id as number;
        assert.notEqual(sampleAccountId, ids.oldAccountId);
        assert.equal(admitted.account.routerDelivery.phase, "staged");
        assert.equal(admitted.account.routerDelivery.activatedAt, null);
        assert.equal(admitted.account.cycleUsed2xBytes, 0);

        // Verify real product readBoundRouterPlan recognizes the bona fide ready lease bound to SEALED requestId!
        const bound = readBoundRouterPlan(database, sampleAccountId, now.getTime());
        assert.ok(bound);
        assert.equal(bound.lease.state, "ready");
        assert.equal(bound.plan.legs.length, 6);
        assert.equal(leaseCount(), 1);
        const storedLeaseReq = database
          .prepare("SELECT request_id FROM router_slot_leases WHERE account_id = ? LIMIT 1")
          .all(sampleAccountId)[0] as { readonly request_id: string } | undefined;
        assert.equal(storedLeaseReq?.request_id, validEvidence.fieldIntent.requestId);

        // Second real UI click with a DIFFERENT incidental browser requestId stays idempotent (same account, 1 lease)!
        const uiReplayRes = await activeApp.inject({
          method: "POST",
          url: "/api/admin/traffic/one-click-provision",
          headers: adminHeaders,
          payload: makeRealUiPayload({ requestId: randomUUID() }),
        });
        assert.equal(uiReplayRes.statusCode, 200);
        assert.equal(uiReplayRes.json().account.id, sampleAccountId);
        assert.equal(leaseCount(), 1);

        // Idempotent replay of exact same correlation returns SAME account without duplicating!
        const replayRes = await activeApp.inject({
          method: "POST",
          url: "/api/admin/traffic/one-click-provision",
          headers: adminHeaders,
          payload: makePayload(validEvidence),
        });
        assert.equal(replayRes.statusCode, 200);
        assert.equal(replayRes.json().account.id, sampleAccountId);

        // Replay of same requestId with altered evidence digest MUST fail closed with router_request_changed!
        writeEvidence("ev_drift", buildValidStockEvidenceJson(ids, e1ServerPub, e2ServerPub, now, { requestId: validEvidence.fieldIntent.requestId, fixedGroupId: "grp-drift-99", flowStatus: "pending_field_evidence", approvedDeviceCommitment: approvedCommitment }));
        const driftEvidence = loadTrustedStockSampleAdmissionEvidence(credDir, "ev_drift", now);
        const driftApp = mkApp({ nodeEnv: "development", noRemoteWrites: true, evidence: driftEvidence });
        try {
          const driftRes = await driftApp.inject({
            method: "POST",
            url: "/api/admin/traffic/one-click-provision",
            headers: adminHeaders,
            payload: makePayload(driftEvidence),
          });
          assert.equal(driftRes.statusCode, 409);
          assert.equal(driftRes.json().error.code, "router_request_changed");
        } finally {
          await driftApp.close();
        }

        // 5) Enforce approved deviceCommitment + exact placed 3-WG public keys BEFORE stage_master_config!
        const cfgVer = bound.plan.configurationVersion;
        const deliveryId = bound.plan.deliveryId;

        // 5a) Unrelated deviceCommitment MUST be rejected BEFORE assign_device binds it!
        const badAssign = await activeApp.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${sampleAccountId}/router-delivery/assign_device`,
          headers: adminHeaders,
          payload: { configurationVersion: cfgVer, deviceCommitment: sha256("unrelated-other-device-token") },
        });
        assert.equal(badAssign.statusCode, 409);
        assert.equal(badAssign.json().error.code, "router_stock_sample_device_commitment_mismatch");

        // 5b) Exact approved deviceCommitment succeeds!
        const assignRes = await activeApp.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${sampleAccountId}/router-delivery/assign_device`,
          headers: adminHeaders,
          payload: { configurationVersion: cfgVer, deviceCommitment: approvedCommitment },
        });
        assert.equal(assignRes.statusCode, 200, assignRes.body);

        const claimRes = await activeApp.inject({
          method: "POST",
          url: `/api/router-deliveries/${deliveryId}/claim`,
          headers: { authorization: `Bearer ${rawDeviceToken}` },
        });
        assert.equal(claimRes.statusCode, 200, claimRes.body);
        const claimed = claimRes.json();

        // 5c) Independently valid but WRONG device WG keys MUST fail closed at preflight receipt!
        const unrelatedWgPairs = {
          e1_business: generateWireGuardKeyPair(),
          e1_probe: generateWireGuardKeyPair(),
          e2_business: generateWireGuardKeyPair(),
        };
        const wrongPop = createWireGuardKeyPossessionProof({
          scope: {
            deviceId: claimed.deviceId,
            deliveryId: claimed.deliveryId,
            generation: claimed.generation,
            configurationVersion: claimed.configurationVersion,
            bundleSha256: claimed.sha256,
            challenge: claimed.challenge,
          },
          serverPublicKey: claimed.keyPairingChallenge.serverPublicKey,
          keyPairs: unrelatedWgPairs,
        });
        const wrongRecRes = await activeApp.inject({
          method: "POST",
          url: `/api/router-deliveries/${deliveryId}/receipt`,
          headers: { authorization: `Bearer ${rawDeviceToken}` },
          payload: {
            challenge: claimed.challenge,
            deviceId: claimed.deviceId,
            generation: claimed.generation,
            configurationVersion: claimed.configurationVersion,
            kind: "preflight",
            bundleSha256: claimed.sha256,
            wgKeyPairing: wrongPop,
            legs: [],
          },
        });
        assert.equal(wrongRecRes.statusCode, 409);
        assert.equal(wrongRecRes.json().error.code, "router_stock_sample_placed_keys_mismatch");

        // 5d) Swapped role association (e1_business <-> e2_business) MUST also fail closed!
        const swappedPop = createWireGuardKeyPossessionProof({
          scope: {
            deviceId: claimed.deviceId,
            deliveryId: claimed.deliveryId,
            generation: claimed.generation,
            configurationVersion: claimed.configurationVersion,
            bundleSha256: claimed.sha256,
            challenge: claimed.challenge,
          },
          serverPublicKey: claimed.keyPairingChallenge.serverPublicKey,
          keyPairs: {
            e1_business: wgPairs.e2_business,
            e1_probe: wgPairs.e1_probe,
            e2_business: wgPairs.e1_business,
          },
        });
        const swappedRecRes = await activeApp.inject({
          method: "POST",
          url: `/api/router-deliveries/${deliveryId}/receipt`,
          headers: { authorization: `Bearer ${rawDeviceToken}` },
          payload: {
            challenge: claimed.challenge,
            deviceId: claimed.deviceId,
            generation: claimed.generation,
            configurationVersion: claimed.configurationVersion,
            kind: "preflight",
            bundleSha256: claimed.sha256,
            wgKeyPairing: swappedPop,
            legs: [],
          },
        });
        assert.equal(swappedRecRes.statusCode, 409);
        assert.equal(swappedRecRes.json().error.code, "router_stock_sample_placed_keys_mismatch");

        // 5e) Calling stage_master_config BEFORE exact placed keys pass PoP MUST be refused!
        const earlyStage = await activeApp.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${sampleAccountId}/router-delivery/stage_master_config`,
          headers: adminHeaders,
          payload: { configurationVersion: cfgVer },
        });
        assert.equal(earlyStage.statusCode, 409);
        assert.equal(earlyStage.json().error.code, "router_stock_sample_placed_keys_mismatch");

        // 5f) Exact placed 3-WG keys pass real X25519 PoP -> original single admin button stage_master_config succeeds!
        const pop = createWireGuardKeyPossessionProof({
          scope: {
            deviceId: claimed.deviceId,
            deliveryId: claimed.deliveryId,
            generation: claimed.generation,
            configurationVersion: claimed.configurationVersion,
            bundleSha256: claimed.sha256,
            challenge: claimed.challenge,
          },
          serverPublicKey: claimed.keyPairingChallenge.serverPublicKey,
          keyPairs: wgPairs,
        });
        const recRes = await activeApp.inject({
          method: "POST",
          url: `/api/router-deliveries/${deliveryId}/receipt`,
          headers: { authorization: `Bearer ${rawDeviceToken}` },
          payload: {
            challenge: claimed.challenge,
            deviceId: claimed.deviceId,
            generation: claimed.generation,
            configurationVersion: claimed.configurationVersion,
            kind: "preflight",
            bundleSha256: claimed.sha256,
            wgKeyPairing: pop,
            legs: [],
          },
        });
        assert.equal(recRes.statusCode, 200, recRes.body);

        // Original single admin button stage_master_config ({ configurationVersion } ONLY)!
        const stageRes = await activeApp.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${sampleAccountId}/router-delivery/stage_master_config`,
          headers: adminHeaders,
          payload: { configurationVersion: cfgVer },
        });
        assert.equal(stageRes.statusCode, 200, stageRes.body);
        assert.equal(stageRes.json().stagedConfig.fileCount, 7);
        assert.equal(stageRes.json().standardSupplement.status, "staged");

        const coreBundle = (await activeApp.inject({
          method: "POST",
          url: `/api/router-deliveries/${deliveryId}/staged-bundle`,
          headers: { authorization: `Bearer ${rawDeviceToken}` },
        })).json();
        const stdBundle = (await activeApp.inject({
          method: "POST",
          url: `/api/router-deliveries/${deliveryId}/standard-bundle`,
          headers: { authorization: `Bearer ${rawDeviceToken}` },
        })).json() as Xr30StandardSupplementDeliveryBundle;

        // Provision local 0600 WG keys on isolated deviceRoot and apply!
        const secDir = join(deviceRoot, "etc/nsp-secrets");
        mkdirSync(secDir, { recursive: true, mode: 0o700 });
        chmodSync(secDir, 0o700);
        for (const [f, k] of [
          ["wg0.key", wgPairs.e1_business.privateKey],
          ["wg_probe.key", wgPairs.e1_probe.privateKey],
          ["wg1.key", wgPairs.e2_business.privateKey],
        ] as const) {
          writeFileSync(join(secDir, f), `${k}\n`, { mode: 0o600 });
          chmodSync(join(secDir, f), 0o600);
        }
        const applied = applyXr30StandardSampleToTargetRoot({
          targetRoot: deviceRoot,
          coreBundle,
          supplementBundle: stdBundle,
          now,
        });
        assert.equal(applied.status, "applied_durable_ready_pending_independent_six");
        assert.equal(applied.activated, false);

        const coreDigests = Object.fromEntries(
          (coreBundle.files as readonly { relativePath: string; sha256: string }[]).map((f) => [f.relativePath, f.sha256]),
        );
        const ack7 = await activeApp.inject({
          method: "POST",
          url: `/api/router-deliveries/${deliveryId}/staged-ack`,
          headers: { authorization: `Bearer ${rawDeviceToken}` },
          payload: {
            deviceId: claimed.deviceId,
            generation: claimed.generation,
            configurationVersion: cfgVer,
            stageBundleSha256: coreBundle.stageBundleSha256,
            deliveryNonce: coreBundle.deliveryNonce,
            outcome: "applied_local_verified",
            fileDigests: coreDigests,
            systemUntouched: true,
            rolledBack: false,
            evidenceOrigin: "local_isolated_consumer",
          },
        });
        assert.equal(ack7.statusCode, 200, ack7.body);

        const ackStd = await activeApp.inject({
          method: "POST",
          url: `/api/router-deliveries/${deliveryId}/standard-ack`,
          headers: { authorization: `Bearer ${rawDeviceToken}` },
          payload: {
            deviceId: claimed.deviceId,
            generation: claimed.generation,
            configurationVersion: cfgVer,
            stageBundleSha256: coreBundle.stageBundleSha256,
            supplementBundleSha256: stdBundle.supplementBundleSha256,
            orderBindingCommitment: stdBundle.orderBindingCommitment,
            deliveryNonce: stdBundle.deliveryNonce,
            outcome: applied.status,
            supplementFileDigests: applied.supplementFileDigests,
            bootAutonomousWithoutMac: applied.bootAutonomousWithoutMac,
            protectedPathsUntouched: true,
            tailscaleAndNftUntouched: true,
            localSecretsPresence: applied.localSecretsPresence,
            pendingLocalSecretFunctions: applied.pendingLocalSecretFunctions,
            enabledOwnedServices: applied.enabledOwnedServices,
            rolledBack: false,
            evidenceOrigin: "local_isolated_consumer",
          },
        });
        assert.equal(ackStd.statusCode, 200, ackStd.body);

        // Verify old customer account remained 100% untouched and sample stays unactivated + zero billing!
        const oldAcct = database.prepare("SELECT status, cycle_used_2x_bytes FROM traffic_accounts WHERE id = ?").all(ids.oldAccountId)[0] as { status: string; cycle_used_2x_bytes: number };
        assert.equal(oldAcct.status, "active");
        assert.equal(oldAcct.cycle_used_2x_bytes, 12345);
        const sampleAcct = database.prepare("SELECT cycle_used_2x_bytes FROM traffic_accounts WHERE id = ?").all(sampleAccountId)[0] as { cycle_used_2x_bytes: number };
        assert.equal(sampleAcct.cycle_used_2x_bytes, 0);
        assert.equal(ackStd.json().delivery.phase, "claimed");
        assert.equal(ackStd.json().delivery.activatedAt, null);
      } finally {
        await prodApp.close();
        await falseVerApp.close();
        await activeApp.close();
      }
    } finally {
      rmSync(credDir, { recursive: true, force: true });
      rmSync(orderStageRoot, { recursive: true, force: true });
      rmSync(suppStageRoot, { recursive: true, force: true });
      rmSync(deviceRoot, { recursive: true, force: true });
    }
  });
});

test("Isolated stock intake: evidence-only disabled relays (empty encrypted token rejected by all normal mgmt/poll), WG-only E2 (zero invented E2 daily proxy), domain intake -> ready lease -> stage_master_config", async () => {
  await withAuthenticationDatabase(async (database) => {
    const now = new Date("2026-12-16T03:45:00.000Z");
    const adminId = insertAuthenticationUser(database, {
      email: "admin-intake-e2wg@demo.invalid",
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

    const mkPrivate = (prefix: string) => {
      const d = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
      chmodSync(d, 0o700);
      return d;
    };
    const credDir = mkPrivate("nsp-intake-cred-");
    const orderStageRoot = mkPrivate("nsp-intake-ord-");
    const suppStageRoot = mkPrivate("nsp-intake-supp-");

    try {
      const writePrivateJson = (name: string, obj: unknown) => {
        const p = join(credDir, name);
        writeFileSync(p, JSON.stringify(obj, null, 2) + "\n", { mode: 0o600 });
        chmodSync(p, 0o600);
        return p;
      };

      const baseIntake = {
        kind: ROUTER_STOCK_SAMPLE_INTAKE_KIND,
        schemaVersion: 1,
        relays: [
          { role: "R1", code: "r1-ev-only", label: "Stock R1 (Evidence-Only)", region: "HK", physicalRelayIp: "192.0.2.131", billingMultiplier: 2 },
          { role: "R2", code: "r2-ev-only", label: "Stock R2 (Evidence-Only)", region: "HK", physicalRelayIp: "192.0.2.132", billingMultiplier: 2 },
        ],
        e1: {
          hostLabel: "E1 Sample Host",
          region: "US",
          isp: "SynISP",
          egressIp: "198.51.100.31",
          dailyListener: { label: "E1 Dedicated Daily (:51828)", protocol: "vless", connectPort: 51828 },
          wgCarrier: { label: "E1 WG Carrier (:51820)", connectPort: 51820 },
        },
        e2: {
          hostLabel: "E2 WG-Only Sample Host",
          region: "TW",
          isp: "SynTW",
          egressIp: "203.0.113.32",
          wgCarrier: { label: "E2 WG Carrier (:51820)", connectPort: 51820 },
        },
      };

      // 1) Intake loader negatives: reject API tokens / secrets and forbid invented E2 daily endpoint!
      writePrivateJson("intake_with_secret", {
        ...baseIntake,
        relays: [{ ...baseIntake.relays[0], apiToken: "must-never-be-allowed" }, baseIntake.relays[1]],
      });
      assert.throws(
        () => loadTrustedStockSampleLocalIntake(credDir, "intake_with_secret"),
        (err) => err instanceof TrafficControlDomainError && err.code === "router_stock_sample_forbidden_secret_or_placeholder",
      );
      writePrivateJson("intake_e2_daily", {
        ...baseIntake,
        e2: { ...baseIntake.e2, dailyListener: { label: "Forbidden E2 Daily", protocol: "vless", connectPort: 51828 } },
      });
      assert.throws(
        () => loadTrustedStockSampleLocalIntake(credDir, "intake_e2_daily"),
        (err) => err instanceof TrafficControlDomainError && err.code === "router_stock_sample_e2_daily_not_permitted",
      );

      writePrivateJson(ROUTER_STOCK_SAMPLE_INTAKE_FILENAME, baseIntake);
      const intake = loadTrustedStockSampleLocalIntake(credDir);

      // Production & remote-writes-enabled modes MUST refuse isolated intake registration!
      assert.throws(
        () => registerIsolatedStockSampleInventory({ database, encKeyring: TOKEN_KEYRING, nodeEnv: "production", noRemoteWrites: true, now: () => now }, intake, adminId),
        (err) => err instanceof TrafficControlDomainError && err.code === "router_stock_sample_admission_disabled",
      );
      assert.throws(
        () => registerIsolatedStockSampleInventory({ database, encKeyring: TOKEN_KEYRING, nodeEnv: "development", noRemoteWrites: false, now: () => now }, intake, adminId),
        (err) => err instanceof TrafficControlDomainError && err.code === "router_stock_sample_requires_no_remote_writes",
      );

      // 2) Register inventory strictly via existing domain methods (createXuiNode + importResidentialExitsBatch) — idempotent!
      const reg1 = registerIsolatedStockSampleInventory(
        { database, encKeyring: TOKEN_KEYRING, nodeEnv: "development", noRemoteWrites: true, now: () => now },
        intake,
        adminId,
      );
      const reg2 = registerIsolatedStockSampleInventory(
        { database, encKeyring: TOKEN_KEYRING, nodeEnv: "development", noRemoteWrites: true, now: () => now },
        intake,
        adminId,
      );
      assert.deepEqual(reg2, reg1);
      assert.equal(reg1.e2HasProxyExit, false);
      assert.equal(reg1.relaysEvidenceOnlyDisabled, true);

      // Verify DB facts: R1/R2 disabled + 0-byte authenticated token_ciphertext; E1 daily has NULL creds; E2 has WG carrier ONLY!
      const nodeRows = database
        .prepare("SELECT id, is_enabled, length(token_ciphertext) AS tok_len FROM xui_nodes WHERE id IN (?, ?) ORDER BY id ASC")
        .all(reg1.r1NodeId, reg1.r2NodeId) as { id: number; is_enabled: number; tok_len: number }[];
      assert.equal(nodeRows.length, 2);
      assert.ok(nodeRows.every((r) => r.is_enabled === 0 && r.tok_len === 0));
      const e1ProxyRow = database
        .prepare("SELECT exit_class, protocol, connect_port, cred_ciphertext FROM residential_exits WHERE id = ?")
        .all(reg1.e1ProxyExitId)[0] as { exit_class: string; protocol: string; connect_port: number; cred_ciphertext: Buffer | null };
      assert.equal(e1ProxyRow.exit_class, "proxy");
      assert.equal(e1ProxyRow.protocol, "vless");
      assert.equal(e1ProxyRow.connect_port, 51828);
      assert.equal(e1ProxyRow.cred_ciphertext, null);
      const e2HostExits = database
        .prepare("SELECT id, exit_class, protocol, connect_port FROM residential_exits WHERE host_id = ?")
        .all(reg1.e2HostId) as { id: number; exit_class: string; protocol: string; connect_port: number }[];
      assert.deepEqual(e2HostExits, [{ id: reg1.e2CarrierExitId, exit_class: "wg_carrier", protocol: "freedom_redirect", connect_port: 51820 }]);

      // 3) All normal management / poll / meter / enable paths MUST reject evidence-only disabled relays with ZERO remote calls!
      let remoteCalls = 0;
      const neverCallClient = new Proxy({} as XuiClient, {
        get() {
          return async () => {
            remoteCalls += 1;
            throw new Error("remote_host_must_never_be_called");
          };
        },
      });
      const listedBefore = listXuiNodes(database, TOKEN_KEYRING, () => now);
      assert.equal(listedBefore.length, 2);
      assert.ok(listedBefore.every((n) => n.isEnabled === false && n.routingEvidence === "never" && n.lastSyncStatus === "never"));

      const testConnRes = await testXuiNodeConnection(
        { database, encKeyring: TOKEN_KEYRING, xuiClient: neverCallClient, now: () => now },
        reg1.r1NodeId,
      );
      assert.equal(testConnRes.ok, false);
      assert.match(testConnRes.error ?? "", /no remote panel credential/i);
      const pollRes = await runTrafficPollTick({
        database,
        encKeyring: TOKEN_KEYRING,
        xuiClient: neverCallClient,
        now: () => now,
      });
      assert.equal(pollRes.polledNodes, 0);
      assert.equal(pollRes.failedNodes, 0);
      assert.equal(remoteCalls, 0);
      assert.throws(
        () => readRouterMeterAuth(database, TOKEN_KEYRING, reg1.r1NodeId),
        (err) => err instanceof RouterSlotError && err.code === "router_managed_meter_node_unproven",
      );
      assert.throws(
        () => updateXuiNode({ database, encKeyring: TOKEN_KEYRING, now: () => now }, reg1.r1NodeId, { isEnabled: true }, adminId),
        (err) => err instanceof TrafficControlDomainError && err.code === "node_evidence_only_no_credential",
      );
      const listed = listXuiNodes(database, TOKEN_KEYRING, () => now);
      assert.equal(listed.length, 2);
      assert.ok(listed.every((n) => n.isEnabled === false && n.routingEvidence === "never" && n.lastSyncStatus === "never"));

      // 4) Prepare sealed master + stock evidence with WG-only E2 (e2.proxyExitId OMITTED!) and disabled evidence-only R1/R2!
      const e1ServerPub = generateWireGuardKeyPair().publicKey;
      const e2ServerPub = generateWireGuardKeyPair().publicKey;
      const rawDeviceToken = randomBytes(32).toString("hex");
      const approvedCommitment = sha256(rawDeviceToken);
      const wgPairs = {
        e1_business: generateWireGuardKeyPair(),
        e1_probe: generateWireGuardKeyPair(),
        e2_business: generateWireGuardKeyPair(),
      };

      const manifestPath = writePrivateJson("manifest.json", makeSyntheticOpkgManifest());
      const manifestText = JSON.stringify(makeSyntheticOpkgManifest(), null, 2) + "\n";
      writePrivateJson("router_xr30_runtime_master", {
        manifestPath,
        manifestSha256: sha256(manifestText),
        stagingRoot: orderStageRoot,
        layout: { wgPrimaryInterface: "wg0", wgProbeInterface: "wg_probe", wgStandbyInterface: "wg1" },
        boundCombinations: [{
          board: "cmcc,xr30-emmc",
          r1Relay: { host: "192.0.2.131", port: 443, serverName: "r1-cover.demo.invalid", realityPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", shortId: "0123456789abcdef" },
          r2Relay: { host: "192.0.2.132", port: 443, serverName: "r2-cover.demo.invalid", realityPublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", shortId: "fedcba9876543210" },
          e1Carrier: { host: "198.51.100.31", port: 51820, serverPublicKey: e1ServerPub },
          e2Carrier: { host: "203.0.113.32", port: 51820, serverPublicKey: e2ServerPub },
          wanInterface: "eth1",
          liveClientCidr: "192.168.50.0/24",
        }],
        standardProfile: {
          enabled: true,
          supplementStagingRoot: suppStageRoot,
          deviceLayout: {
            liveDnsVip: "10.199.11.53",
            liveGatewayIp: "192.168.50.1",
            fallbackGatewayIp: "192.0.2.1",
            clientTag: "stock-intake-xr30",
            wanUpMbit: "21mbit",
          },
        },
      });
      const masterProvider = loadTrustedXr30RuntimeMasterProvider(credDir);

      const evRaw = buildValidStockEvidenceJson(
        {
          r1Id: reg1.r1NodeId,
          r2Id: reg1.r2NodeId,
          h1Id: reg1.e1HostId,
          h2Id: reg1.e2HostId,
          e1Proxy: reg1.e1ProxyExitId,
          e1Carrier: reg1.e1CarrierExitId,
          e2Proxy: reg1.e2CarrierExitId,
          e2Carrier: reg1.e2CarrierExitId,
          oldAccountId: 0,
          oldUuid: randomUUID(),
        },
        e1ServerPub,
        e2ServerPub,
        now,
        {
          flowStatus: "pending_field_evidence",
          approvedDeviceCommitment: approvedCommitment,
          placedDevicePubKeys: {
            e1Bus: wgPairs.e1_business.publicKey,
            e1Prb: wgPairs.e1_probe.publicKey,
            e2Bus: wgPairs.e2_business.publicKey,
          },
        },
      );
      // Use real intake IPs and explicitly OMIT e2.proxyExitId (WG-only E2)!
      evRaw.relays[0]!.physicalRelayIp = "192.0.2.131";
      evRaw.relays[1]!.physicalRelayIp = "192.0.2.132";
      delete (evRaw.exits[1] as { proxyExitId?: number }).proxyExitId;
      writePrivateJson(ROUTER_STOCK_SAMPLE_EVIDENCE_FILENAME, evRaw);
      const validEvidence = loadTrustedStockSampleAdmissionEvidence(credDir, ROUTER_STOCK_SAMPLE_EVIDENCE_FILENAME, now);
      assert.equal(validEvidence.exits[1].proxyExitId, null);

      const app = buildApp({
        trafficAdmin: {
          database,
          tokenHmacKeyring: TOKEN_KEYRING,
          encKeyring: TOKEN_KEYRING,
          deliveryEncKeyring: DELIVERY_KEYRING,
          csrfSigningKey: CSRF_KEY,
          allowLocalLoopback: true,
          noRemoteWrites: true,
          nodeEnv: "development",
          stockSampleAdmissionEvidence: validEvidence,
          now: () => now,
          routerOnboarding: {
            prepareDeviceBundle: prepareRouterDevicePreflightBundle,
            deviceKeyPairingEnabled: true,
            xr30RuntimeMasterProvider: masterProvider,
            authorizeDeviceTransport: () => true,
          },
        },
      });
      try {
        // Overview exposes ONLY exact 4 sealed stock sample IDs in non-prod noRemoteWrites mode (zero secrets/IPs, honest node state)!
        const ovRes = await app.inject({
          method: "GET",
          url: "/api/admin/traffic/overview",
          headers: adminHeaders,
        });
        assert.equal(ovRes.statusCode, 200);
        const ovBody = ovRes.json();
        assert.deepEqual(ovBody.stockSampleWizardScope, {
          r1NodeId: reg1.r1NodeId,
          r2NodeId: reg1.r2NodeId,
          e1ExitId: reg1.e1ProxyExitId,
          e2ExitId: reg1.e2CarrierExitId,
        });
        assert.deepEqual(Object.keys(ovBody.stockSampleWizardScope).sort(), [
          "e1ExitId",
          "e2ExitId",
          "r1NodeId",
          "r2NodeId",
        ]);
        const ovR1 = ovBody.nodes.find((n: { id: number }) => n.id === reg1.r1NodeId);
        const ovR2 = ovBody.nodes.find((n: { id: number }) => n.id === reg1.r2NodeId);
        assert.equal(ovR1?.isEnabled, false);
        assert.equal(ovR1?.routingEvidence, "never");
        assert.equal(ovR2?.isEnabled, false);
        assert.equal(ovR2?.routingEvidence, "never");

        // Admit via full routerTopology payload with standbyExitId === e2CarrierExitId (WG-only E2)!
        const admitRes = await app.inject({
          method: "POST",
          url: "/api/admin/traffic/one-click-provision",
          headers: adminHeaders,
          payload: {
            mode: "new_account",
            exitSource: "pool",
            preset: "router_wg_live",
            nodeIds: [reg1.r1NodeId, reg1.r2NodeId],
            exitId: reg1.e1ProxyExitId,
            routerTopology: {
              primaryRelayId: reg1.r1NodeId,
              secondaryRelayId: reg1.r2NodeId,
              primaryExitId: reg1.e1ProxyExitId,
              standbyExitId: reg1.e2CarrierExitId,
              requestId: randomUUID(),
              confirmedIps: {
                primaryRelay: "192.0.2.131",
                secondaryRelay: "192.0.2.132",
                primaryExit: "198.51.100.31",
                standbyExit: "203.0.113.32",
              },
            },
            displayName: "XR30 Evidence-Only Intake Sample",
            monthlyQuotaBytes: 0,
            cycleDays: 30,
            autoEnforce: true,
            note: null,
            skipPreProbe: false,
          },
        });
        assert.equal(admitRes.statusCode, 200, admitRes.body);
        const sampleAccountId = admitRes.json().account.id as number;
        assert.equal(admitRes.json().account.routerDelivery.phase, "staged");
        assert.equal(admitRes.json().account.routerDelivery.activatedAt, null);
        assert.equal(admitRes.json().account.cycleUsed2xBytes, 0);

        // readBoundRouterPlan MUST recognize the bona fide ready lease with disabled evidence-only relays & WG-only E2!
        const bound = readBoundRouterPlan(database, sampleAccountId, now.getTime());
        assert.ok(bound);
        assert.equal(bound.lease.state, "ready");
        assert.equal(bound.plan.legs.length, 6);
        assert.equal(bound.plan.legs.find((l) => l.purpose === "live" && l.path === "R1E2")?.exitId, reg1.e2CarrierExitId);

        // Full assign_device -> claim -> 3-WG PoP -> original single-button stage_master_config!
        const cfgVer = bound.plan.configurationVersion;
        const deliveryId = bound.plan.deliveryId;
        const assignRes = await app.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${sampleAccountId}/router-delivery/assign_device`,
          headers: adminHeaders,
          payload: { configurationVersion: cfgVer, deviceCommitment: approvedCommitment },
        });
        assert.equal(assignRes.statusCode, 200, assignRes.body);
        const claimRes = await app.inject({
          method: "POST",
          url: `/api/router-deliveries/${deliveryId}/claim`,
          headers: { authorization: `Bearer ${rawDeviceToken}` },
        });
        assert.equal(claimRes.statusCode, 200, claimRes.body);
        const claimed = claimRes.json();
        const pop = createWireGuardKeyPossessionProof({
          scope: {
            deviceId: claimed.deviceId,
            deliveryId: claimed.deliveryId,
            generation: claimed.generation,
            configurationVersion: claimed.configurationVersion,
            bundleSha256: claimed.sha256,
            challenge: claimed.challenge,
          },
          serverPublicKey: claimed.keyPairingChallenge.serverPublicKey,
          keyPairs: wgPairs,
        });
        const recRes = await app.inject({
          method: "POST",
          url: `/api/router-deliveries/${deliveryId}/receipt`,
          headers: { authorization: `Bearer ${rawDeviceToken}` },
          payload: {
            challenge: claimed.challenge,
            deviceId: claimed.deviceId,
            generation: claimed.generation,
            configurationVersion: claimed.configurationVersion,
            kind: "preflight",
            bundleSha256: claimed.sha256,
            wgKeyPairing: pop,
            legs: [],
          },
        });
        assert.equal(recRes.statusCode, 200, recRes.body);
        const stageRes = await app.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${sampleAccountId}/router-delivery/stage_master_config`,
          headers: adminHeaders,
          payload: { configurationVersion: cfgVer },
        });
        assert.equal(stageRes.statusCode, 200, stageRes.body);
        assert.equal(stageRes.json().stagedConfig.fileCount, 7);
        assert.equal(stageRes.json().standardSupplement.status, "staged");
        assert.equal(stageRes.json().delivery.activatedAt, null);
      } finally {
        await app.close();
      }
    } finally {
      rmSync(credDir, { recursive: true, force: true });
      rmSync(orderStageRoot, { recursive: true, force: true });
      rmSync(suppStageRoot, { recursive: true, force: true });
    }
  });
});

test("isolated stock sample expired-credential rotation preserves same order/keys/queued bundles and rejects replay/non-expired/wrong-scope", async () => {
  await withAuthenticationDatabase(async (database) => {
    let clockNow = new Date("2026-12-16T05:00:00.000Z");
    const adminId = insertAuthenticationUser(database, {
      email: "admin-stock-rot@demo.invalid",
      passwordHash: "synthetic-test-only",
      role: "admin",
      status: "active",
    });
    const makeAdminHeaders = (at: Date) => {
      const session = generateSessionToken(TOKEN_KEYRING);
      const famId = `fam-${randomUUID()}`;
      database.prepare("INSERT INTO session_families (id, user_id, created_at) VALUES (?, ?, ?)").run(famId, adminId, at.toISOString());
      database.prepare(
        `INSERT INTO sessions (token_hash, hmac_key_version, user_id, session_family_id, audience, created_at, expires_at, last_seen_at, revoked_at)
         VALUES (?, ?, ?, ?, 'web', ?, ?, ?, NULL)`,
      ).run(
        session.tokenHash, session.hmacKeyVersion, adminId, famId, at.toISOString(),
        new Date(at.getTime() + 8 * 3_600_000).toISOString(), at.toISOString(),
      );
      const csrfToken = issueCsrfToken(CSRF_KEY, computeSessionTokenHash(session.rawToken, TOKEN_KEYRING).tokenHash);
      return { cookie: `__Host-web_session=${session.rawToken}`, "x-csrf-token": csrfToken };
    };
    const adminHeaders = makeAdminHeaders(clockNow);

    const credDir = realpathSync(mkdtempSync(join(tmpdir(), "nsp-stock-rot-creds-")));
    const orderStageRootV1 = realpathSync(mkdtempSync(join(tmpdir(), "nsp-stock-rot-stage1-")));
    const suppStageRootV1 = realpathSync(mkdtempSync(join(tmpdir(), "nsp-stock-rot-supp1-")));
    const orderStageRootV2 = realpathSync(mkdtempSync(join(tmpdir(), "nsp-stock-rot-stage2-")));
    const suppStageRootV2 = realpathSync(mkdtempSync(join(tmpdir(), "nsp-stock-rot-supp2-")));
    chmodSync(credDir, 0o700);
    chmodSync(orderStageRootV1, 0o700);
    chmodSync(suppStageRootV1, 0o700);
    chmodSync(orderStageRootV2, 0o700);
    chmodSync(suppStageRootV2, 0o700);

    const writePrivateJson = (name: string, obj: unknown): string => {
      const p = join(credDir, name);
      writeFileSync(p, JSON.stringify(obj, null, 2) + "\n", { mode: 0o600 });
      chmodSync(p, 0o600);
      return p;
    };

    try {
      const intakeRaw = {
        kind: ROUTER_STOCK_SAMPLE_INTAKE_KIND,
        schemaVersion: 1,
        relays: [
          { role: "R1", code: "stock-rot-r1", label: "Stock Rot R1", region: "CN-South", physicalRelayIp: "192.0.2.141", billingMultiplier: 2 },
          { role: "R2", code: "stock-rot-r2", label: "Stock Rot R2", region: "CN-South", physicalRelayIp: "192.0.2.142", billingMultiplier: 2 },
        ],
        e1: {
          hostLabel: "Stock Rot E1",
          region: "US",
          isp: "Sample ISP E1",
          egressIp: "198.51.100.41",
          dailyListener: { label: "Stock Rot E1 Daily", protocol: "shadowsocks", connectPort: 24443, cipherOrFlow: "2022-blake3-aes-128-gcm" },
          wgCarrier: { label: "Stock Rot E1 WG", connectPort: 51820 },
        },
        e2: {
          hostLabel: "Stock Rot E2",
          region: "TW",
          isp: "Sample ISP E2",
          egressIp: "203.0.113.42",
          wgCarrier: { label: "Stock Rot E2 WG", connectPort: 51820 },
        },
      };
      writePrivateJson(ROUTER_STOCK_SAMPLE_INTAKE_FILENAME, intakeRaw);
      const intake = loadTrustedStockSampleLocalIntake(credDir);
      const reg = registerIsolatedStockSampleInventory(
        { database, encKeyring: TOKEN_KEYRING, nodeEnv: "development", noRemoteWrites: true, now: () => clockNow },
        intake,
        adminId,
      );

      const e1ServerPub = generateWireGuardKeyPair().publicKey;
      const e2ServerPub = generateWireGuardKeyPair().publicKey;
      const rawOldToken = randomBytes(32).toString("hex");
      const oldCommitment = sha256(rawOldToken);
      const rawFreshToken = randomBytes(32).toString("hex");
      const freshCommitment = sha256(rawFreshToken);
      const rawThirdToken = randomBytes(32).toString("hex");
      const thirdCommitment = sha256(rawThirdToken);
      const rawFourthToken = randomBytes(32).toString("hex");
      const fourthCommitment = sha256(rawFourthToken);
      const wgPairs = {
        e1_business: generateWireGuardKeyPair(),
        e1_probe: generateWireGuardKeyPair(),
        e2_business: generateWireGuardKeyPair(),
      };

      const makeMasterConfig = (stageRoot: string, suppRoot: string, clientTag: string, manifestSuffix: string) => {
        const manifestObj = { ...makeSyntheticOpkgManifest(), manifestId: `xr30-opkg-stock-rot-${manifestSuffix}` };
        const mPath = writePrivateJson(`manifest-${manifestSuffix}.json`, manifestObj);
        const mText = JSON.stringify(manifestObj, null, 2) + "\n";
        return {
          manifestPath: mPath,
          manifestSha256: sha256(mText),
          stagingRoot: stageRoot,
          layout: { wgPrimaryInterface: "wg0", wgProbeInterface: "wg_probe", wgStandbyInterface: "wg1" },
          boundCombinations: [{
            board: "cmcc,xr30-emmc",
            r1Relay: { host: "192.0.2.141", port: 443, serverName: "r1-cover.demo.invalid", realityPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", shortId: "0123456789abcdef" },
            r2Relay: { host: "192.0.2.142", port: 443, serverName: "r2-cover.demo.invalid", realityPublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", shortId: "fedcba9876543210" },
            e1Carrier: { host: "198.51.100.41", port: 51820, serverPublicKey: e1ServerPub },
            e2Carrier: { host: "203.0.113.42", port: 51820, serverPublicKey: e2ServerPub },
            wanInterface: "eth1",
            liveClientCidr: "192.168.50.0/24",
          }],
          standardProfile: {
            enabled: true,
            supplementStagingRoot: suppRoot,
            deviceLayout: {
              liveDnsVip: "10.199.11.53",
              liveGatewayIp: "192.168.50.1",
              fallbackGatewayIp: "192.0.2.1",
              clientTag,
              wanUpMbit: "21mbit",
            },
          },
        };
      };
      writePrivateJson("router_xr30_runtime_master", makeMasterConfig(orderStageRootV1, suppStageRootV1, "stock-rot-v1", "v1"));
      const masterProviderV1 = loadTrustedXr30RuntimeMasterProvider(credDir);

      const evRaw = buildValidStockEvidenceJson(
        {
          r1Id: reg.r1NodeId,
          r2Id: reg.r2NodeId,
          h1Id: reg.e1HostId,
          h2Id: reg.e2HostId,
          e1Proxy: reg.e1ProxyExitId,
          e1Carrier: reg.e1CarrierExitId,
          e2Proxy: reg.e2CarrierExitId,
          e2Carrier: reg.e2CarrierExitId,
          oldAccountId: 0,
          oldUuid: randomUUID(),
        },
        e1ServerPub,
        e2ServerPub,
        clockNow,
        {
          flowStatus: "pending_field_evidence",
          approvedDeviceCommitment: oldCommitment,
          placedDevicePubKeys: {
            e1Bus: wgPairs.e1_business.publicKey,
            e1Prb: wgPairs.e1_probe.publicKey,
            e2Bus: wgPairs.e2_business.publicKey,
          },
        },
      );
      evRaw.fieldIntent.expiresAt = new Date(clockNow.getTime() + 6 * 3_600_000).toISOString();
      evRaw.relays[0]!.physicalRelayIp = "192.0.2.141";
      evRaw.relays[1]!.physicalRelayIp = "192.0.2.142";
      delete (evRaw.exits[1] as { proxyExitId?: number }).proxyExitId;
      writePrivateJson(ROUTER_STOCK_SAMPLE_EVIDENCE_FILENAME, evRaw);
      const validEvidence = loadTrustedStockSampleAdmissionEvidence(credDir, ROUTER_STOCK_SAMPLE_EVIDENCE_FILENAME, clockNow);

      const makeIsolatedApp = (
        provider: ReturnType<typeof loadTrustedXr30RuntimeMasterProvider>,
        overrides?: { readonly nodeEnv?: "development" | "production"; readonly noRemoteWrites?: boolean },
      ) =>
        buildApp({
          trafficAdmin: {
            database,
            tokenHmacKeyring: TOKEN_KEYRING,
            encKeyring: TOKEN_KEYRING,
            deliveryEncKeyring: DELIVERY_KEYRING,
            csrfSigningKey: CSRF_KEY,
            allowLocalLoopback: true,
            noRemoteWrites: overrides?.noRemoteWrites ?? true,
            nodeEnv: overrides?.nodeEnv ?? "development",
            stockSampleAdmissionEvidence: validEvidence,
            now: () => clockNow,
            routerOnboarding: {
              prepareDeviceBundle: prepareRouterDevicePreflightBundle,
              deviceKeyPairingEnabled: true,
              xr30RuntimeMasterProvider: provider,
              authorizeDeviceTransport: () => true,
            },
          },
        });

      let sampleAccountId = 0;
      let deliveryId = "";
      let cfgVer = "";
      let deviceId = "";
      let generation = 0;
      let initialClaimChallenge = "";
      let initialClaimSha = "";

      // Phase 1: Admit -> assign -> claim + 3-WG PoP -> stage v1 -> fetch -> both failed_reverted ACKs!
      const app1 = makeIsolatedApp(masterProviderV1);
      try {
        const admitRes = await app1.inject({
          method: "POST",
          url: "/api/admin/traffic/one-click-provision",
          headers: adminHeaders,
          payload: {
            mode: "new_account",
            exitSource: "pool",
            preset: "router_wg_live",
            nodeIds: [reg.r1NodeId, reg.r2NodeId],
            exitId: reg.e1ProxyExitId,
            routerTopology: {
              primaryRelayId: reg.r1NodeId,
              secondaryRelayId: reg.r2NodeId,
              primaryExitId: reg.e1ProxyExitId,
              standbyExitId: reg.e2CarrierExitId,
              requestId: randomUUID(),
              confirmedIps: {
                primaryRelay: "192.0.2.141",
                secondaryRelay: "192.0.2.142",
                primaryExit: "198.51.100.41",
                standbyExit: "203.0.113.42",
              },
            },
            displayName: "XR30 Expired Cred Rotation Test",
            monthlyQuotaBytes: 0,
            cycleDays: 30,
            autoEnforce: true,
            note: null,
            skipPreProbe: false,
          },
        });
        assert.equal(admitRes.statusCode, 200, admitRes.body);
        sampleAccountId = admitRes.json().account.id as number;
        const bound = readBoundRouterPlan(database, sampleAccountId, clockNow.getTime())!;
        cfgVer = bound.plan.configurationVersion;
        deliveryId = bound.plan.deliveryId;
        generation = bound.lease.generation;

        assert.equal(
          (await app1.inject({
            method: "POST",
            url: `/api/admin/traffic/accounts/${sampleAccountId}/router-delivery/assign_device`,
            headers: adminHeaders,
            payload: { configurationVersion: cfgVer, deviceCommitment: oldCommitment },
          })).statusCode,
          200,
        );
        const claimRes = await app1.inject({
          method: "POST",
          url: `/api/router-deliveries/${deliveryId}/claim`,
          headers: { authorization: `Bearer ${rawOldToken}` },
        });
        assert.equal(claimRes.statusCode, 200, claimRes.body);
        const claimed = claimRes.json();
        deviceId = claimed.deviceId as string;
        initialClaimChallenge = claimed.challenge as string;
        initialClaimSha = claimed.sha256 as string;

        const pop = createWireGuardKeyPossessionProof({
          scope: {
            deviceId,
            deliveryId,
            generation,
            configurationVersion: cfgVer,
            bundleSha256: claimed.sha256,
            challenge: claimed.challenge,
          },
          serverPublicKey: claimed.keyPairingChallenge.serverPublicKey,
          keyPairs: wgPairs,
        });
        assert.equal(
          (await app1.inject({
            method: "POST",
            url: `/api/router-deliveries/${deliveryId}/receipt`,
            headers: { authorization: `Bearer ${rawOldToken}` },
            payload: {
              challenge: claimed.challenge,
              deviceId,
              generation,
              configurationVersion: cfgVer,
              kind: "preflight",
              bundleSha256: claimed.sha256,
              wgKeyPairing: pop,
              legs: [],
            },
          })).statusCode,
          200,
        );
        assert.equal(
          (await app1.inject({
            method: "POST",
            url: `/api/admin/traffic/accounts/${sampleAccountId}/router-delivery/stage_master_config`,
            headers: adminHeaders,
            payload: { configurationVersion: cfgVer },
          })).statusCode,
          200,
        );
        const coreFetch1 = await app1.inject({
          method: "POST",
          url: `/api/router-deliveries/${deliveryId}/staged-bundle`,
          headers: { authorization: `Bearer ${rawOldToken}` },
        });
        assert.equal(coreFetch1.statusCode, 200, coreFetch1.body);
        const coreB1 = coreFetch1.json();
        const suppFetch1 = await app1.inject({
          method: "POST",
          url: `/api/router-deliveries/${deliveryId}/standard-bundle`,
          headers: { authorization: `Bearer ${rawOldToken}` },
        });
        assert.equal(suppFetch1.statusCode, 200, suppFetch1.body);
        const suppB1 = suppFetch1.json();

        assert.equal(
          (await app1.inject({
            method: "POST",
            url: `/api/router-deliveries/${deliveryId}/staged-ack`,
            headers: { authorization: `Bearer ${rawOldToken}` },
            payload: {
              deviceId,
              generation,
              configurationVersion: cfgVer,
              stageBundleSha256: coreB1.stageBundleSha256,
              deliveryNonce: coreB1.deliveryNonce,
              outcome: "failed_reverted",
              fileDigests: {},
              systemUntouched: false,
              rolledBack: true,
              evidenceOrigin: "openwrt_host",
              failureCode: "init_wg_roam_ctl_failed",
            },
          })).statusCode,
          200,
        );
        assert.equal(
          (await app1.inject({
            method: "POST",
            url: `/api/router-deliveries/${deliveryId}/standard-ack`,
            headers: { authorization: `Bearer ${rawOldToken}` },
            payload: {
              deviceId,
              generation,
              configurationVersion: cfgVer,
              stageBundleSha256: coreB1.stageBundleSha256,
              supplementBundleSha256: suppB1.supplementBundleSha256,
              orderBindingCommitment: suppB1.orderBindingCommitment,
              deliveryNonce: suppB1.deliveryNonce,
              outcome: "failed_reverted",
              supplementFileDigests: {},
              bootAutonomousWithoutMac: false,
              protectedPathsUntouched: true,
              tailscaleAndNftUntouched: true,
              localSecretsPresence: { wgKeysPresent: true, wlanPskPresent: false, alertWebhookPresent: false },
              pendingLocalSecretFunctions: [],
              enabledOwnedServices: [],
              rolledBack: true,
              evidenceOrigin: "openwrt_host",
              failureCode: "init_wg_roam_ctl_failed",
            },
          })).statusCode,
          200,
        );
      } finally {
        await app1.close();
      }

      // Phase 2: Fresh core + standard queued on same order (new staging roots / updated master), then 30m expiry!
      writePrivateJson("router_xr30_runtime_master", makeMasterConfig(orderStageRootV2, suppStageRootV2, "stock-rot-v2", "v2"));
      const masterProviderV2 = loadTrustedXr30RuntimeMasterProvider(credDir);

      const app2 = makeIsolatedApp(masterProviderV2);
      try {
        const restageRes = await app2.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${sampleAccountId}/router-delivery/stage_master_config`,
          headers: adminHeaders,
          payload: { configurationVersion: cfgVer },
        });
        assert.equal(restageRes.statusCode, 200, restageRes.body);
        const queuedStageSha = restageRes.json().stagedConfig.stageBundleSha256 as string;
        const queuedSuppSha = restageRes.json().standardSupplement.supplementBundleSha256 as string;
        const queuedOrderCommit = restageRes.json().standardSupplement.orderBindingCommitment as string;

        const validRotateBody = {
          configurationVersion: cfgVer,
          deliveryId,
          deviceId,
          generation,
          fieldEpochId: validEvidence.fieldIntent.fieldEpochId,
          evidenceSha256: validEvidence.evidenceSha256,
          previousDeviceCommitment: oldCommitment,
          replacementDeviceCommitment: freshCommitment,
          stageBundleSha256: queuedStageSha,
          supplementBundleSha256: queuedSuppSha,
          orderBindingCommitment: queuedOrderCommit,
        };

        // (a) Before expiry -> MUST reject fail-closed (no extending non-expired credential)
        const notExpiredRes = await app2.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${sampleAccountId}/router-delivery/rotate_expired_device_credential`,
          headers: adminHeaders,
          payload: validRotateBody,
        });
        assert.equal(notExpiredRes.statusCode, 409, notExpiredRes.body);
        assert.equal(notExpiredRes.json().error.code, "router_device_credential_not_expired");

        // Advance clock +31 minutes -> 30-min device credential expired, 6h evidence still valid!
        clockNow = new Date(clockNow.getTime() + 31 * 60_000);
        const adminHeadersAfterExpiry = makeAdminHeaders(clockNow);

        // Confirm exact field symptom: expired old token fails HTTP 403 router_device_unauthorized with zero fetch!
        const expiredFetch = await app2.inject({
          method: "POST",
          url: `/api/router-deliveries/${deliveryId}/staged-bundle`,
          headers: { authorization: `Bearer ${rawOldToken}` },
        });
        assert.equal(expiredFetch.statusCode, 403);
        assert.equal(expiredFetch.json().error.code, "router_device_unauthorized");

        // (b) Replaying old commitment as replacement -> rejected 409 router_device_commitment_reused
        const replayRes = await app2.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${sampleAccountId}/router-delivery/rotate_expired_device_credential`,
          headers: adminHeadersAfterExpiry,
          payload: { ...validRotateBody, replacementDeviceCommitment: oldCommitment },
        });
        assert.equal(replayRes.statusCode, 409);
        assert.equal(replayRes.json().error.code, "router_device_commitment_reused");

        // (c) Wrong-scope mutations -> all rejected fail-closed
        for (const [patch, expectedCode] of [
          [{ deviceId: randomUUID() }, "router_device_transition_invalid"],
          [{ previousDeviceCommitment: sha256("wrong-old-token") }, "router_device_credential_mismatch"],
          [{ stageBundleSha256: sha256("wrong-stage") }, "router_staged_bundle_mismatch"],
          [{ supplementBundleSha256: sha256("wrong-supp") }, "router_standard_supplement_mismatch"],
          [{ evidenceSha256: sha256("wrong-evidence") }, "router_stock_sample_correlation_mismatch"],
        ] as const) {
          const badRes = await app2.inject({
            method: "POST",
            url: `/api/admin/traffic/accounts/${sampleAccountId}/router-delivery/rotate_expired_device_credential`,
            headers: adminHeadersAfterExpiry,
            payload: { ...validRotateBody, ...patch },
          });
          assert.equal(badRes.statusCode, 409, `${expectedCode}: ${badRes.body}`);
          assert.equal(badRes.json().error.code, expectedCode);
        }

        // (d) Production or remote-writes-enabled runtime -> rejected 403
        for (const [overrides, expectedCode] of [
          [{ nodeEnv: "production" as const, noRemoteWrites: true }, "router_stock_sample_admission_disabled"],
          [{ nodeEnv: "development" as const, noRemoteWrites: false }, "router_stock_sample_requires_no_remote_writes"],
        ] as const) {
          const guardApp = makeIsolatedApp(masterProviderV2, overrides);
          try {
            const res = await guardApp.inject({
              method: "POST",
              url: `/api/admin/traffic/accounts/${sampleAccountId}/router-delivery/rotate_expired_device_credential`,
              headers: adminHeadersAfterExpiry,
              payload: validRotateBody,
            });
            assert.equal(res.statusCode, 403, res.body);
            assert.equal(res.json().error.code, expectedCode);
          } finally {
            await guardApp.close();
          }
        }

        // (e) Nonzero billing usage -> rejected 409 router_billing_already_started (restored cleanly afterward)
        database.prepare("UPDATE traffic_accounts SET cycle_used_2x_bytes = 1024 WHERE id = ?").run(sampleAccountId);
        try {
          const billedRes = await app2.inject({
            method: "POST",
            url: `/api/admin/traffic/accounts/${sampleAccountId}/router-delivery/rotate_expired_device_credential`,
            headers: adminHeadersAfterExpiry,
            payload: validRotateBody,
          });
          assert.equal(billedRes.statusCode, 409, billedRes.body);
          assert.equal(billedRes.json().error.code, "router_billing_already_started");
        } finally {
          database.prepare("UPDATE traffic_accounts SET cycle_used_2x_bytes = 0 WHERE id = ?").run(sampleAccountId);
        }

        // (f) Positive rotation: prospective 30m window with renewal PoP PENDING -> fetch/ack MUST be denied before proof!
        const okRes = await app2.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${sampleAccountId}/router-delivery/rotate_expired_device_credential`,
          headers: adminHeadersAfterExpiry,
          payload: validRotateBody,
        });
        assert.equal(okRes.statusCode, 200, okRes.body);
        const okJson = okRes.json();
        assert.equal(okJson.credentialRotation.rotated, true);
        assert.equal(okJson.credentialRotation.previousCredentialInvalidated, true);
        assert.equal(okJson.credentialRotation.freshX25519PopRequired, true);
        assert.equal(okJson.credentialRotation.renewalProofStatus, "awaiting_claim");
        assert.equal(okJson.credentialRotation.deviceId, deviceId);
        assert.equal(okJson.credentialRotation.deliveryId, deliveryId);
        assert.equal(okJson.credentialRotation.generation, generation);
        assert.equal(okJson.credentialRotation.configurationVersion, cfgVer);
        assert.equal(okJson.credentialRotation.expiresAt, new Date(clockNow.getTime() + 30 * 60_000).toISOString());
        assert.equal(okJson.delivery.phase, "claimed");
        assert.equal(okJson.delivery.activatedAt, null);
        assert.equal(okJson.delivery.cloneInstall.stagedDelivery.status, "queued");
        assert.equal(okJson.delivery.cloneInstall.stagedDelivery.stageBundleSha256, queuedStageSha);
        assert.equal(okJson.delivery.cloneInstall.stagedDelivery.standardSupplement.status, "queued");
        assert.equal(okJson.delivery.cloneInstall.stagedDelivery.standardSupplement.supplementBundleSha256, queuedSuppSha);

        // Old token MUST remain permanently invalid (403) on /claim, /staged-bundle, /standard-bundle!
        for (const ep of ["claim", "staged-bundle", "standard-bundle"] as const) {
          assert.equal(
            (await app2.inject({
              method: "POST",
              url: `/api/router-deliveries/${deliveryId}/${ep}`,
              headers: { authorization: `Bearer ${rawOldToken}` },
            })).statusCode,
            403,
          );
        }

        // New token BEFORE fresh X25519 PoP MUST be denied 403 on fetch AND privileged ack (no nonces issued, fetchedAt remains null)!
        const preProofCoreFetch = await app2.inject({
          method: "POST",
          url: `/api/router-deliveries/${deliveryId}/staged-bundle`,
          headers: { authorization: `Bearer ${rawFreshToken}` },
        });
        assert.equal(preProofCoreFetch.statusCode, 403);
        assert.equal(preProofCoreFetch.json().error.code, "router_device_renewal_pop_required");

        const preProofSuppFetch = await app2.inject({
          method: "POST",
          url: `/api/router-deliveries/${deliveryId}/standard-bundle`,
          headers: { authorization: `Bearer ${rawFreshToken}` },
        });
        assert.equal(preProofSuppFetch.statusCode, 403);
        assert.equal(preProofSuppFetch.json().error.code, "router_device_renewal_pop_required");

        const preProofAck = await app2.inject({
          method: "POST",
          url: `/api/router-deliveries/${deliveryId}/staged-ack`,
          headers: { authorization: `Bearer ${rawFreshToken}` },
          payload: {
            deviceId,
            generation,
            configurationVersion: cfgVer,
            stageBundleSha256: queuedStageSha,
            deliveryNonce: sha256("fake-nonce"),
            outcome: "applied_local_verified",
            fileDigests: {},
            systemUntouched: true,
            rolledBack: false,
            evidenceOrigin: "openwrt_host",
          },
        });
        assert.equal(preProofAck.statusCode, 403);
        assert.equal(preProofAck.json().error.code, "router_device_renewal_pop_required");

        // Receipt before renewal /claim -> rejected fail-closed
        const preClaimReceipt = await app2.inject({
          method: "POST",
          url: `/api/router-deliveries/${deliveryId}/receipt`,
          headers: { authorization: `Bearer ${rawFreshToken}` },
          payload: {
            challenge: initialClaimChallenge,
            deviceId,
            generation,
            configurationVersion: cfgVer,
            kind: "preflight",
            bundleSha256: initialClaimSha,
            wgKeyPairing: { keys: { e1_business: wgPairs.e1_business.publicKey, e1_probe: wgPairs.e1_probe.publicKey, e2_business: wgPairs.e2_business.publicKey }, proofs: { e1_business: sha256("a"), e1_probe: sha256("b"), e2_business: sha256("c") } },
            legs: [],
          },
        });
        assert.equal(preClaimReceipt.statusCode, 409);
        assert.equal(preClaimReceipt.json().error.code, "router_device_report_unbound");

        // (g) Renewal /claim issues ONE fresh bounded X25519 challenge; second /claim fails closed!
        const renewClaim1 = await app2.inject({
          method: "POST",
          url: `/api/router-deliveries/${deliveryId}/claim`,
          headers: { authorization: `Bearer ${rawFreshToken}` },
        });
        assert.equal(renewClaim1.statusCode, 200, renewClaim1.body);
        const rc1 = renewClaim1.json();
        assert.equal(rc1.deviceId, deviceId);
        assert.equal(rc1.generation, generation);
        assert.equal(rc1.configurationVersion, cfgVer);
        assert.notEqual(rc1.challenge, initialClaimChallenge);
        assert.equal(rc1.keyPairingChallenge.algorithm, "x25519-hkdf-sha256-hmac-sha256");

        const duplicateClaim = await app2.inject({
          method: "POST",
          url: `/api/router-deliveries/${deliveryId}/claim`,
          headers: { authorization: `Bearer ${rawFreshToken}` },
        });
        assert.equal(duplicateClaim.statusCode, 409);
        assert.equal(duplicateClaim.json().error.code, "router_device_claim_used");

        // Replaying old initial challenge -> rejected; wrong WG key -> rejected; tampered HMAC proof -> rejected & burns single-use challenge!
        const oldChalReceipt = await app2.inject({
          method: "POST",
          url: `/api/router-deliveries/${deliveryId}/receipt`,
          headers: { authorization: `Bearer ${rawFreshToken}` },
          payload: {
            challenge: initialClaimChallenge,
            deviceId,
            generation,
            configurationVersion: cfgVer,
            kind: "preflight",
            bundleSha256: rc1.sha256,
            wgKeyPairing: createWireGuardKeyPossessionProof({
              scope: { deviceId, deliveryId, generation, configurationVersion: cfgVer, bundleSha256: rc1.sha256, challenge: rc1.challenge },
              serverPublicKey: rc1.keyPairingChallenge.serverPublicKey,
              keyPairs: wgPairs,
            }),
            legs: [],
          },
        });
        assert.equal(oldChalReceipt.statusCode, 409);
        assert.equal(oldChalReceipt.json().error.code, "router_device_report_unbound");

        const wrongWgPairs = { ...wgPairs, e2_business: generateWireGuardKeyPair() };
        const wrongKeyReceipt = await app2.inject({
          method: "POST",
          url: `/api/router-deliveries/${deliveryId}/receipt`,
          headers: { authorization: `Bearer ${rawFreshToken}` },
          payload: {
            challenge: rc1.challenge,
            deviceId,
            generation,
            configurationVersion: cfgVer,
            kind: "preflight",
            bundleSha256: rc1.sha256,
            wgKeyPairing: createWireGuardKeyPossessionProof({
              scope: { deviceId, deliveryId, generation, configurationVersion: cfgVer, bundleSha256: rc1.sha256, challenge: rc1.challenge },
              serverPublicKey: rc1.keyPairingChallenge.serverPublicKey,
              keyPairs: wrongWgPairs,
            }),
            legs: [],
          },
        });
        assert.equal(wrongKeyReceipt.statusCode, 409);
        assert.equal(wrongKeyReceipt.json().error.code, "router_stock_sample_placed_keys_mismatch");

        const validPop1 = createWireGuardKeyPossessionProof({
          scope: { deviceId, deliveryId, generation, configurationVersion: cfgVer, bundleSha256: rc1.sha256, challenge: rc1.challenge },
          serverPublicKey: rc1.keyPairingChallenge.serverPublicKey,
          keyPairs: wgPairs,
        });
        const tamperedPop1 = {
          keys: validPop1.keys,
          proofs: { ...validPop1.proofs, e1_business: sha256("tampered-proof") },
        };
        const badProofReceipt = await app2.inject({
          method: "POST",
          url: `/api/router-deliveries/${deliveryId}/receipt`,
          headers: { authorization: `Bearer ${rawFreshToken}` },
          payload: {
            challenge: rc1.challenge,
            deviceId,
            generation,
            configurationVersion: cfgVer,
            kind: "preflight",
            bundleSha256: rc1.sha256,
            wgKeyPairing: tamperedPop1,
            legs: [],
          },
        });
        assert.equal(badProofReceipt.statusCode, 409);
        assert.equal(badProofReceipt.json().error.code, "router_device_key_proof_invalid");

        // Replaying the same challenge with even the real proof MUST fail closed (single-use challenge destroyed)!
        const replayedChallengeReceipt = await app2.inject({
          method: "POST",
          url: `/api/router-deliveries/${deliveryId}/receipt`,
          headers: { authorization: `Bearer ${rawFreshToken}` },
          payload: {
            challenge: rc1.challenge,
            deviceId,
            generation,
            configurationVersion: cfgVer,
            kind: "preflight",
            bundleSha256: rc1.sha256,
            wgKeyPairing: validPop1,
            legs: [],
          },
        });
        assert.equal(replayedChallengeReceipt.statusCode, 409);
        assert.equal(replayedChallengeReceipt.json().error.code, "router_device_key_proof_replayed");

        // Fetch MUST STILL be denied 403 because renewal proof never succeeded!
        assert.equal(
          (await app2.inject({
            method: "POST",
            url: `/api/router-deliveries/${deliveryId}/staged-bundle`,
            headers: { authorization: `Bearer ${rawFreshToken}` },
          })).statusCode,
          403,
        );

        // (h) After burned renewal window expires (+31m), rotate to fresh third token -> fresh /claim -> valid 3-WG X25519 PoP!
        clockNow = new Date(clockNow.getTime() + 31 * 60_000);
        const adminHeadersRotate2 = makeAdminHeaders(clockNow);
        const okRes2 = await app2.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${sampleAccountId}/router-delivery/rotate_expired_device_credential`,
          headers: adminHeadersRotate2,
          payload: {
            ...validRotateBody,
            previousDeviceCommitment: freshCommitment,
            replacementDeviceCommitment: thirdCommitment,
          },
        });
        assert.equal(okRes2.statusCode, 200, okRes2.body);

        const renewClaim2 = await app2.inject({
          method: "POST",
          url: `/api/router-deliveries/${deliveryId}/claim`,
          headers: { authorization: `Bearer ${rawThirdToken}` },
        });
        assert.equal(renewClaim2.statusCode, 200, renewClaim2.body);
        const rc2 = renewClaim2.json();
        const validPop2 = createWireGuardKeyPossessionProof({
          scope: { deviceId, deliveryId, generation, configurationVersion: cfgVer, bundleSha256: rc2.sha256, challenge: rc2.challenge },
          serverPublicKey: rc2.keyPairingChallenge.serverPublicKey,
          keyPairs: wgPairs,
        });
        const renewReceiptOk = await app2.inject({
          method: "POST",
          url: `/api/router-deliveries/${deliveryId}/receipt`,
          headers: { authorization: `Bearer ${rawThirdToken}` },
          payload: {
            challenge: rc2.challenge,
            deviceId,
            generation,
            configurationVersion: cfgVer,
            kind: "preflight",
            bundleSha256: rc2.sha256,
            wgKeyPairing: validPop2,
            legs: [],
          },
        });
        assert.equal(renewReceiptOk.statusCode, 200, renewReceiptOk.body);

        // Replaying the just-completed renewal receipt MUST fail closed!
        const replayDoneReceipt = await app2.inject({
          method: "POST",
          url: `/api/router-deliveries/${deliveryId}/receipt`,
          headers: { authorization: `Bearer ${rawThirdToken}` },
          payload: {
            challenge: rc2.challenge,
            deviceId,
            generation,
            configurationVersion: cfgVer,
            kind: "preflight",
            bundleSha256: rc2.sha256,
            wgKeyPairing: validPop2,
            legs: [],
          },
        });
        assert.equal(replayDoneReceipt.statusCode, 409);

        // Audit trail preserved both prior failed_reverted terminal records AND appended rotation + renewal-verified audits!
        const allDeliveryRows = database
          .prepare("SELECT details_json FROM traffic_control_events WHERE account_id = ? AND event_type = ? ORDER BY id ASC")
          .all(sampleAccountId, ROUTER_DELIVERY_EVENT) as { readonly details_json: string }[];
        const revertedCoreCount = allDeliveryRows.filter(
          (r) => JSON.parse(r.details_json).device?.stagedDelivery?.status === "failed_reverted",
        ).length;
        const revertedSuppCount = allDeliveryRows.filter(
          (r) => JSON.parse(r.details_json).device?.stagedDelivery?.standardSupplement?.status === "failed_reverted",
        ).length;
        assert.ok(revertedCoreCount >= 1);
        assert.ok(revertedSuppCount >= 1);

        const auditRows = database
          .prepare("SELECT details_json FROM traffic_control_events WHERE account_id = ? AND event_type = ? ORDER BY id ASC")
          .all(sampleAccountId, ROUTER_STOCK_SAMPLE_CREDENTIAL_ROTATED_EVENT) as { readonly details_json: string }[];
        assert.equal(auditRows.length, 2);
        const verifiedRows = database
          .prepare("SELECT details_json FROM traffic_control_events WHERE account_id = ? AND event_type = ?")
          .all(sampleAccountId, ROUTER_STOCK_SAMPLE_CREDENTIAL_RENEWAL_VERIFIED_EVENT) as { readonly details_json: string }[];
        assert.equal(verifiedRows.length, 1);
        assert.equal(JSON.parse(verifiedRows[0]!.details_json).credentialSha256, thirdCommitment);

        // Old tokens remain permanently denied 403; proven third token immediately fetches exact preserved queued 7+15 bundles!
        assert.equal(
          (await app2.inject({
            method: "POST",
            url: `/api/router-deliveries/${deliveryId}/staged-bundle`,
            headers: { authorization: `Bearer ${rawOldToken}` },
          })).statusCode,
          403,
        );
        const freshCoreFetch = await app2.inject({
          method: "POST",
          url: `/api/router-deliveries/${deliveryId}/staged-bundle`,
          headers: { authorization: `Bearer ${rawThirdToken}` },
        });
        assert.equal(freshCoreFetch.statusCode, 200, freshCoreFetch.body);
        assert.equal(freshCoreFetch.json().deviceId, deviceId);
        assert.equal(freshCoreFetch.json().stageBundleSha256, queuedStageSha);
        assert.equal(freshCoreFetch.json().files.length, 7);

        const freshSuppFetch = await app2.inject({
          method: "POST",
          url: `/api/router-deliveries/${deliveryId}/standard-bundle`,
          headers: { authorization: `Bearer ${rawThirdToken}` },
        });
        assert.equal(freshSuppFetch.statusCode, 200, freshSuppFetch.body);
        assert.equal(freshSuppFetch.json().deviceId, deviceId);
        assert.equal(freshSuppFetch.json().supplementBundleSha256, queuedSuppSha);
        assert.equal(freshSuppFetch.json().orderBindingCommitment, queuedOrderCommit);

        // Advance clock past expiry -> in-transit/fetched state MUST block rotation!
        clockNow = new Date(clockNow.getTime() + 31 * 60_000);
        const adminHeadersLater = makeAdminHeaders(clockNow);
        const inTransitRotate = await app2.inject({
          method: "POST",
          url: `/api/admin/traffic/accounts/${sampleAccountId}/router-delivery/rotate_expired_device_credential`,
          headers: adminHeadersLater,
          payload: {
            ...validRotateBody,
            previousDeviceCommitment: thirdCommitment,
            replacementDeviceCommitment: fourthCommitment,
          },
        });
        assert.equal(inTransitRotate.statusCode, 409, inTransitRotate.body);
        assert.equal(inTransitRotate.json().error.code, "router_staged_delivery_not_idle_queued");
      } finally {
        await app2.close();
      }
    } finally {
      rmSync(credDir, { recursive: true, force: true });
      rmSync(orderStageRootV1, { recursive: true, force: true });
      rmSync(suppStageRootV1, { recursive: true, force: true });
      rmSync(orderStageRootV2, { recursive: true, force: true });
      rmSync(suppStageRootV2, { recursive: true, force: true });
    }
  });
});
