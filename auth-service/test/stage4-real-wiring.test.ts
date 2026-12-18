import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  createHash,
  createPrivateKey,
  generateKeyPairSync,
  randomUUID,
  sign as cryptoSign,
} from "node:crypto";
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { initializeDatabase, type DatabaseConnection } from "../src/db.js";
import {
  buildGroupClaimReceiptSigningPayload,
  deliverSignedUnitToLocalFnosReceiver,
  initializeStage2OneClickDelivery,
  loadTrustedStage2DeliveryConfig,
  readStage2OrderDeliverySummary,
  registerFeishuAppPool,
  registerXr30DeviceInventory,
  retryStage2PostClaimSync,
  type Stage2LocalDeployRuntimeConfig,
  type Stage2RemoteSshExecutor,
} from "../src/traffic/stage2-oneclick-delivery.js";
import {
  buildRealFnosPassiveOuterSourcesConfig,
  refreshStage3FiveEndStatus,
  syncStage3FourEndRegistrationLive,
} from "../src/traffic/stage3-delivery-orchestrator.js";
import { createRouterActivationPlan } from "../src/traffic/router-device-activation.js";
import { ROUTER_DELIVERY_EVENT } from "../src/traffic/router-onboarding-state.js";
import { recordTrafficEvent } from "../src/traffic/traffic-service.js";
import { generateWireGuardKeyPair } from "../src/traffic/router-wg-key-pairing.js";
import { insertAuthenticationUser } from "./auth/helpers.js";

const sha256 = (value: string | Buffer) => createHash("sha256").update(value).digest("hex");
const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const LIVE_GUARDIAN_BIN = resolve(THIS_DIR, "../../../live-guardian/bin");
const PYTHON_BIN = process.env.STAGE3_PYTHON_BIN ?? "/Users/fangsixiao/.local/bin/python3.11";

function writePrivate0600(filePath: string, content: string): void {
  writeFileSync(filePath, content, { mode: 0o600 });
  chmodSync(filePath, 0o600);
}

function seedMinimalStage4Order(db: DatabaseConnection, now: Date) {
  const nowIso = now.toISOString();
  const deliveryId = randomUUID();
  const deviceUuid = randomUUID();
  const cfgVer = `cfg-stage4-${randomUUID().slice(0, 8)}`;

  const actorAdminId = insertAuthenticationUser(db, {
    email: `s4-admin-${randomUUID().slice(0, 6)}@test.invalid`,
    passwordHash: "$argon2id$v=19$m=65536,t=3,p=1$stage4test$stage4test",
    status: "active",
    role: "admin",
  });

  const acctIns = db
    .prepare(
      `INSERT INTO traffic_accounts (
         account_key, display_name, monthly_quota_bytes, extra_quota_bytes, cycle_days,
         cycle_started_at, cycle_used_2x_bytes, status, created_at, updated_at
       ) VALUES (?, ?, ?, 0, 30, ?, 0, 'active', ?, ?)`,
    )
    .run(`s4-acct-${randomUUID().slice(0, 8)}`, "Stage4 真实接线测试单", 500 * 1024 * 1024 * 1024, nowIso, nowIso, nowIso);
  const accountId = Number(acctIns.lastInsertRowid);

  // 2 relays + 6 bindings
  const dummyNonce = Buffer.alloc(12, 1);
  const dummyCipher = Buffer.from("cipher");
  const dummyTag = Buffer.alloc(16, 2);
  const insertNode = (code: string, label: string) =>
    Number(
      db
        .prepare(
          `INSERT INTO xui_nodes (
             code, label, region, is_enabled,
             url_key_version, url_nonce, url_ciphertext, url_tag,
             token_key_version, token_nonce, token_ciphertext, token_tag,
             created_at, updated_at
           ) VALUES (?, ?, 'US', 1, 1, ?, ?, ?, 1, ?, ?, ?, ?, ?)`,
        )
        .run(code, label, dummyNonce, dummyCipher, dummyTag, dummyNonce, dummyCipher, dummyTag, nowIso, nowIso)
        .lastInsertRowid,
    );
  const n1 = insertNode("r1-s4", "R1-Test");
  const n2 = insertNode("r2-s4", "R2-Test");

  const insertExit = (id: number, key: string, label: string, ip: string) => {
    db.prepare(
      `INSERT INTO residential_exits (
         id, exit_key, label, region, exit_class, protocol,
         connect_host, connect_port, egress_ip, purity_status, created_at, updated_at
       ) VALUES (?, ?, ?, 'US', 'wg_carrier', 'wireguard', ?, 51820, ?, 'clean', ?, ?)`,
    ).run(id, key, label, ip, ip, nowIso, nowIso);
  };
  insertExit(101, "e1-s4", "E1-Test", "198.51.100.11");
  insertExit(102, "e2-s4", "E2-Test", "198.51.100.22");

  const legs: Array<{
    readonly bindingId: number;
    readonly relayId: number;
    readonly exitId: number;
    readonly purpose: "live" | "daily";
    readonly path: "R1E1" | "R1E2" | "R2E1" | "R2E2";
    readonly clientUuid: string;
    readonly clientEmail: string;
  }> = [];

  const bindSpecs: Array<{ nodeId: number; role: "live" | "backup" | "app"; purpose: "live" | "daily"; path: "R1E1" | "R1E2" | "R2E1" | "R2E2"; exitId: number }> = [
    { nodeId: n1, role: "live", purpose: "live", path: "R1E1", exitId: 101 },
    { nodeId: n1, role: "backup", purpose: "live", path: "R1E2", exitId: 102 },
    { nodeId: n1, role: "app", purpose: "daily", path: "R1E1", exitId: 101 },
    { nodeId: n2, role: "live", purpose: "live", path: "R2E1", exitId: 101 },
    { nodeId: n2, role: "backup", purpose: "live", path: "R2E2", exitId: 102 },
    { nodeId: n2, role: "app", purpose: "daily", path: "R2E1", exitId: 101 },
  ];
  for (const spec of bindSpecs) {
    const cuuid = randomUUID();
    const cemail = `s4-${accountId}-${spec.nodeId}-${spec.role}@test.invalid`;
    const bIns = db
      .prepare(
        `INSERT INTO traffic_account_bindings (
           account_id, node_id, inbound_id, inbound_port, client_uuid, client_email,
           sub_id, role, route_status, exclude_from_sub, remote_enabled, created_at, updated_at
         ) VALUES (?, ?, 1, 443, ?, ?, ?, ?, 'routed', 1, 0, ?, ?)`,
      )
      .run(accountId, spec.nodeId, cuuid, cemail, `sub-${accountId}`, spec.role, nowIso, nowIso);
    legs.push({
      bindingId: Number(bIns.lastInsertRowid),
      relayId: spec.nodeId,
      exitId: spec.exitId,
      purpose: spec.purpose,
      path: spec.path,
      clientUuid: cuuid,
      clientEmail: cemail,
    });
  }

  const leasePlan = {
    fixedGroupId: "fg-stage4",
    managedMeter: true,
    deferredDevicePeers: true,
    peers: [
      {
        role: "e1_business",
        hostId: 1,
        carrierExitId: 101,
        egressIp: "198.51.100.11",
        cidr: "10.66.0.0/24",
        serverAddress: "10.66.0.1/24",
        clientAddress: "10.66.0.11/32",
      },
      {
        role: "e1_probe",
        hostId: 1,
        carrierExitId: 101,
        egressIp: "198.51.100.11",
        cidr: "10.66.1.0/24",
        serverAddress: "10.66.1.1/24",
        clientAddress: "10.66.1.11/32",
      },
      {
        role: "e2_business",
        hostId: 2,
        carrierExitId: 102,
        egressIp: "198.51.100.22",
        cidr: "10.67.0.0/24",
        serverAddress: "10.67.0.1/24",
        clientAddress: "10.67.0.11/32",
      },
    ],
    relays: [n1, n2].map((nodeId) => ({
      nodeId,
      managementTarget: `https://r${nodeId}.example.invalid:2053`,
      fixedInboundTag: "fixed-443",
      clients: legs
        .filter((l) => l.relayId === nodeId)
        .map((l) => ({
          inboundId: 1,
          clientUuid: l.clientUuid,
          clientEmail: l.clientEmail,
          subId: `sub-${accountId}`,
          flow: "xtls-rprx-vision",
        })),
    })),
  };

  const leaseIns = db
    .prepare(
      `INSERT INTO router_slot_leases (
         request_id, request_digest, account_id, state, binding_plan_json, created_at, updated_at
       ) VALUES (?, ?, ?, 'ready', ?, ?, ?)`,
    )
    .run(randomUUID(), sha256(`lease:${accountId}`), accountId, JSON.stringify(leasePlan), nowIso, nowIso);
  const generation = Number(leaseIns.lastInsertRowid);

  const computedPlan = createRouterActivationPlan(
    db,
    accountId,
    legs.map(({ bindingId, relayId, exitId, purpose, path }) => ({ bindingId, relayId, exitId, purpose, path })),
    nowIso,
    true,
  );
  const effectiveDeliveryId = computedPlan.deliveryId;
  const effectiveCfgVer = computedPlan.configurationVersion;

  recordTrafficEvent(db, {
    eventType: "router_plan_ready",
    accountId,
    actorAdminId,
    summary: effectiveDeliveryId,
    details: {
      routerActivation: computedPlan,
      generation,
    },
    createdAt: nowIso,
  });

  const devCommit = sha256(`stage4-dev-commit-${deviceUuid}`);
  recordTrafficEvent(db, {
    eventType: ROUTER_DELIVERY_EVENT,
    accountId,
    actorAdminId,
    summary: `${effectiveDeliveryId}:assigned:g${generation}`,
    details: {
      accountId,
      generation,
      deliveryId: effectiveDeliveryId,
      configurationVersion: effectiveCfgVer,
      phase: "assigned",
      device: {
        id: deviceUuid,
        credentialSha256: devCommit,
        expiresAt: new Date(now.getTime() + 48 * 3600 * 1000).toISOString(),
      },
    },
    createdAt: nowIso,
  });

  return { accountId, actorAdminId, deliveryId: effectiveDeliveryId, generation, deviceUuid, devCommit, cfgVer: effectiveCfgVer };
}

test("Stage 4 sealed loader validates permissions, forbids offline flags on remote fnOS, and requires jump for non-TW exits", () => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "nsp-s4-loader-")));
  try {
    const credDir = join(root, "creds");
    mkdirSync(credDir, { mode: 0o700 });
    chmodSync(credDir, 0o700);

    const deployKp = generateKeyPairSync("ed25519");
    const receiptKp = generateKeyPairSync("ed25519");
    writePrivate0600(
      join(credDir, "auth_deploy_ed25519.pem"),
      deployKp.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    );
    writePrivate0600(
      join(credDir, "fnos_receipt_pub.pem"),
      receiptKp.publicKey.export({ type: "spki", format: "pem" }).toString(),
    );

    const baseCfg = {
      env: "stage4-nonprod",
      receiverId: "fnos-live-test",
      signingKeyId: "auth-ed25519-k1",
      signingPrivateKeyRef: "auth_deploy_ed25519.pem",
      trustedReceiptKeys: {
        "fnos-rcpt-k1": { publicKeyRef: "fnos_receipt_pub.pem", status: "active" },
      },
      onboardScriptPath: "/opt/live-guardian/bin/onboard_vip_customer.py",
      botScriptPath: "/opt/live-guardian/bin/feishu_ws_bot.py",
      dispatcherScriptPath: "/opt/live-guardian/bin/feishu_menu_dispatcher.py",
      tenantsRoot: "/home/fnos/.local/xr30-tenants",
      credsRoot: "/home/fnos/.local/xr30-creds",
      stagingDir: "/home/fnos/.local/xr30-staging",
      routesFile: "/home/fnos/.local/xr30-feishu-menu/routes.json",
      trustKeysFile: "/home/fnos/.local/xr30-feishu-menu/trust_keys.json",
      deployLedgerFile: "/home/fnos/.local/xr30-feishu-menu/deploy_ledger.json",
      workerSocketDir: "/home/fnos/.local/xr30-worker-socks",
      publicMenuBaseUrl: "https://menu.example.invalid:8443/feishu-menu",
      remoteFnosSsh: {
        sshBin: "/usr/bin/ssh",
        sshUser: "fnosdeploy",
        sshHost: "100.64.0.10",
        sshPort: 22,
        identityFilePath: "/tmp/fnos_deploy_ed25519",
        knownHostsFilePath: "/tmp/fnos_known_hosts",
        receiveDeployUnitCommand: "nsp-xr30-receive-deploy-unit-v1",
        retryClaimSyncCommand: "nsp-xr30-retry-claim-sync-v1",
        fiveEndStatusCommand: "nsp-xr30-five-end-status-v1",
      },
      fourEndRemoteTransport: {
        fnosOuterSshConfigPath: "/home/fnos/.local/xr30-creds/outer_ssh_config",
        fnosOuterKnownHostsPath: "/home/fnos/.local/xr30-creds/outer_known_hosts",
        jumpHosts: {
          "jump-hk": {
            sshUser: "nspjump",
            sshHost: "198.51.100.9",
            sshPort: 22,
            identityFilePath: "/tmp/jump_key",
            knownHostsFilePath: "/tmp/jump_kh",
            expectedHostKeySha256: "a".repeat(64),
          },
        },
        nodes: {
          R1: {
            sshAlias: "relay-r1",
            sshUser: "root",
            sshHost: "198.51.100.1",
            sshPort: 22,
            expectedHostKeySha256: "1".repeat(64),
            identityFilePath: "/tmp/r1_key",
            knownHostsFilePath: "/tmp/r1_kh",
            registerTenantCommand: "nsp-xr30-register-tenant-v1",
            remoteConfigDir: "/etc/nsp-ro-idle/tenants.d",
            remoteDbPath: "/etc/x-ui/x-ui.db",
          },
          R2: {
            sshAlias: "relay-r2",
            sshUser: "root",
            sshHost: "198.51.100.2",
            sshPort: 22,
            expectedHostKeySha256: "2".repeat(64),
            identityFilePath: "/tmp/r2_key",
            knownHostsFilePath: "/tmp/r2_kh",
            registerTenantCommand: "nsp-xr30-register-tenant-v1",
            remoteConfigDir: "/etc/nsp-ro-idle/tenants.d",
            remoteDbPath: "/etc/x-ui/x-ui.db",
          },
          E1: {
            sshAlias: "exit-e1",
            sshUser: "root",
            sshHost: "198.51.100.11",
            sshPort: 22,
            expectedHostKeySha256: "3".repeat(64),
            identityFilePath: "/tmp/e1_key",
            knownHostsFilePath: "/tmp/e1_kh",
            registerTenantCommand: "nsp-xr30-register-tenant-v1",
            remoteConfigDir: "/etc/nsp-ro-idle/tenants.d",
            authoritativeRegion: "US",
            requiredJumpAlias: "jump-hk",
            expectedWgIf: "nspxr30wg",
          },
          E2: {
            sshAlias: "exit-e2",
            sshUser: "root",
            sshHost: "198.51.100.22",
            sshPort: 22,
            expectedHostKeySha256: "4".repeat(64),
            identityFilePath: "/tmp/e2_key",
            knownHostsFilePath: "/tmp/e2_kh",
            registerTenantCommand: "nsp-xr30-register-tenant-v1",
            remoteConfigDir: "/etc/nsp-ro-idle/tenants.d",
            authoritativeRegion: "US",
            requiredJumpAlias: "jump-hk",
            expectedWgIf: "nspxr30wg",
          },
        },
      },
    };

    const cfgFile = join(credDir, "stage2_oneclick_delivery");
    writePrivate0600(cfgFile, JSON.stringify(baseCfg, null, 2));

    const loaded = loadTrustedStage2DeliveryConfig(credDir);
    assert.equal(loaded.env, "stage4-nonprod");
    assert.equal(loaded.remoteFnosSsh?.sshHost, "100.64.0.10");
    assert.equal(loaded.fourEndRemoteTransport?.nodes.E1.requiredJumpAlias, "jump-hk");

    // Reject loose 0644 file permissions
    chmodSync(cfgFile, 0o644);
    assert.throws(() => loadTrustedStage2DeliveryConfig(credDir), /invalid/i);
    chmodSync(cfgFile, 0o600);

    // Reject offline shortcut when remoteFnosSsh is active
    writePrivate0600(cfgFile, JSON.stringify({ ...baseCfg, allowOfflineLoopbackTest: true }));
    assert.throws(() => loadTrustedStage2DeliveryConfig(credDir), /forbidden/i);

    // Reject non-TW exit missing requiredJumpAlias
    const badExitCfg = structuredClone(baseCfg);
    delete (badExitCfg.fourEndRemoteTransport.nodes.E1 as Record<string, unknown>).requiredJumpAlias;
    writePrivate0600(cfgFile, JSON.stringify(badExitCfg));
    assert.throws(() => loadTrustedStage2DeliveryConfig(credDir), /requiredJumpAlias/i);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("Stage 4 remote fnOS SSH transport verifies hardened argv, SHA-256 readback, and signed claim recovery", async () => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "nsp-s4-fnos-")));
  const db = initializeDatabase(join(root, "auth.sqlite"));
  try {
    const now = new Date("2026-12-18T08:00:00.000Z");
    const seeded = seedMinimalStage4Order(db, now);
    const deployKp = generateKeyPairSync("ed25519");
    const receiptKp = generateKeyPairSync("ed25519");
    const devKex = generateWireGuardKeyPair();
    const fnosKex = generateWireGuardKeyPair();
    const appSha = sha256("cli_stage4_real_bot");
    const chatSha = sha256("oc_stage4_brand_new_group");
    const adminOpenId = "ou_stage4admin0001";

    registerXr30DeviceInventory(db, {
      deviceId: "xr30-new-blank-01",
      label: "新拆封 XR30-01",
      deviceCommitment: seeded.devCommit,
      deviceWorkerKexPublicKey: devKex.publicKey,
    }, now.toISOString());
    registerFeishuAppPool(db, {
      appIdSha256: appSha,
      botName: "XR30 新群测试管家",
      enterpriseTenantKey: "tenant-stage4",
      adminOpenIds: [adminOpenId],
      credRef: "fnos:creds:s4-bot",
    }, now.toISOString());

    const calls: Array<{ sshBin: string; argv: readonly string[]; stdinJson: string }> = [];
    let forgeDigestMismatch = true;

    const fakeSshExec: Stage2RemoteSshExecutor = async ({ sshBin, argv, stdinJson }) => {
      calls.push({ sshBin, argv, stdinJson });
      const cmd = argv[argv.length - 1]!;
      const body = JSON.parse(stdinJson) as Record<string, unknown>;
      if (cmd === "nsp-xr30-receive-deploy-unit-v1") {
        const envObj = body.signature_envelope as Record<string, unknown>;
        return {
          exitCode: 0,
          stderr: "",
          stdout: `${JSON.stringify({
            schema_version: 1,
            kind: "xr30_fnos_deploy_unit_remote_receipt_v1",
            ok: true,
            status: "installed_verified_on_fnos_disk",
            ws_service_started: false,
            feishu_group_bind_or_menu_active: false,
            device_online_verified: false,
            remote_activated: false,
            legacy_fsx_touched: false,
            client_id: envObj.client_id,
            account_id: envObj.account_id,
            delivery_id: envObj.delivery_id,
            generation: envObj.generation,
            unit_file_sha256: forgeDigestMismatch ? "0".repeat(64) : envObj.unit_file_sha256,
            unit_content_sha256: envObj.unit_content_sha256,
            fnos_worker_kex_public_key: fnosKex.publicKey,
            worker_route_registered: true,
          })}\n`,
        };
      }
      if (cmd === "nsp-xr30-retry-claim-sync-v1") {
        const receiptFields = {
          key_id: "fnos-rcpt-k1",
          env: "stage4-nonprod",
          receiver_id: "fnos-live-test",
          account_id: seeded.accountId,
          delivery_id: seeded.deliveryId,
          generation: seeded.generation,
          revision: 1,
          client_id: String(body.client_id),
          app_id_sha256: appSha,
          chat_id_sha256: chatSha,
          claimed_by_open_id_sha256: sha256(adminOpenId),
          claimed_at_cst: "2026-12-18 16:05:00",
          group_menu_status: "synced" as const,
          group_menu_item_ids: ["m_speed", "m_recap", "m_ask"],
        };
        const sig = cryptoSign(
          null,
          buildGroupClaimReceiptSigningPayload(receiptFields),
          receiptKp.privateKey,
        ).toString("base64");
        return {
          exitCode: 0,
          stderr: "",
          stdout: `${JSON.stringify({
            ok: true,
            status: "synced_from_remote_fnos",
            receipt: {
              schema_version: 1,
              kind: "xr30_fnos_group_claim_receipt_v1",
              ...receiptFields,
              signature_b64: sig,
            },
          })}\n`,
        };
      }
      throw new Error(`Unexpected command: ${cmd}`);
    };

    const runtime: Stage2LocalDeployRuntimeConfig = {
      env: "stage4-nonprod",
      receiverId: "fnos-live-test",
      signingKeyId: "auth-ed25519-k1",
      signingPrivateKeyPem: deployKp.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
      trustedReceiptKeys: {
        "fnos-rcpt-k1": {
          publicKeyPem: receiptKp.publicKey.export({ type: "spki", format: "pem" }).toString(),
          status: "active",
        },
      },
      pythonBin: PYTHON_BIN,
      onboardScriptPath: "/unused/local/onboard_vip_customer.py",
      botScriptPath: "/unused/local/feishu_ws_bot.py",
      dispatcherScriptPath: "/unused/local/feishu_menu_dispatcher.py",
      tenantsRoot: "/remote/fnos/tenants",
      credsRoot: "/remote/fnos/creds",
      stagingDir: "/remote/fnos/staging",
      routesFile: "/remote/fnos/routes.json",
      trustKeysFile: "/remote/fnos/trust_keys.json",
      deployLedgerFile: "/remote/fnos/deploy_ledger.json",
      workerSocketDir: "/remote/fnos/worker-socks",
      publicMenuBaseUrl: "https://menu.example.invalid:8443/feishu-menu",
      remoteFnosSsh: {
        sshBin: "/usr/bin/ssh",
        sshUser: "fnosdeploy",
        sshHost: "100.64.0.10",
        sshPort: 22,
        identityFilePath: "/tmp/fnos_deploy_ed25519",
        knownHostsFilePath: "/tmp/fnos_known_hosts",
        receiveDeployUnitCommand: "nsp-xr30-receive-deploy-unit-v1",
        retryClaimSyncCommand: "nsp-xr30-retry-claim-sync-v1",
        testExecutor: fakeSshExec,
      },
    };

    // 1) Forged receipt SHA-256 MUST fail closed -> conflict_rejected & NO claim code returned!
    const initForged = await initializeStage2OneClickDelivery({
      db,
      runtime,
      accountId: seeded.accountId,
      requestId: randomUUID(),
      payloadSha256: sha256("req-1"),
      inventoryDeviceId: "xr30-new-blank-01",
      feishuAppIdSha256: appSha,
      now,
      actorAdminId: seeded.actorAdminId,
    });
    assert.equal(initForged.summary.deployStatus, "conflict_rejected");
    assert.equal(initForged.summary.deployReason, "remote_receipt_digest_or_scope_mismatch");
    assert.equal(initForged.oneTimeClaimCode, null);

    // Verify hardened SSH flags on call #1
    const firstArgv = calls[0]!.argv;
    assert.ok(firstArgv.includes("StrictHostKeyChecking=yes"));
    assert.ok(firstArgv.includes("BatchMode=yes"));
    assert.ok(firstArgv.includes("IdentitiesOnly=yes"));
    assert.ok(firstArgv.includes("ProxyCommand=none"));
    assert.ok(firstArgv.includes("ProxyJump=none"));
    assert.ok(firstArgv.includes("ForwardAgent=no"));
    assert.ok(firstArgv.includes("ClearAllForwardings=yes"));
    assert.ok(firstArgv.includes("RequestTTY=no"));
    assert.equal(firstArgv[firstArgv.length - 1], "nsp-xr30-receive-deploy-unit-v1");

    // 2) Authentic remote fnOS receipt succeeds & records fnosWorkerKexPublicKey
    forgeDigestMismatch = false;
    const redeliver = await deliverSignedUnitToLocalFnosReceiver(db, runtime, seeded.accountId, now);
    assert.equal(redeliver.status, "installed_verified_on_fnos_disk");
    assert.equal(redeliver.fnosWorkerKexPublicKey, fnosKex.publicKey);
    assert.equal(redeliver.workerRouteRegistered, true);

    // 3) Remote retryStage2PostClaimSync recovers signed group claim receipt -> active_bound
    const recovered = await retryStage2PostClaimSync({
      db,
      runtime,
      accountId: seeded.accountId,
      now: new Date(now.getTime() + 60_000),
    });
    assert.equal(recovered.summary.claimStatus, "active_bound");
    assert.equal(recovered.summary.chatIdSha256, chatSha);
    assert.equal(recovered.summary.groupMenuStatus, "synced");
    assert.equal(recovered.summary.activated, false);
  } finally {
    db.close();
    rmSync(root, { recursive: true, force: true });
  }
});

test("Stage 4 live 4-end SSH/Jump registration emits real fnOS passive outer config verified by fsx_proto_speedtest_adapter.py and reads remote 5-end freshness", async () => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "nsp-s4-4end-")));
  const db = initializeDatabase(join(root, "auth.sqlite"));
  try {
    const now = new Date("2026-12-18T08:00:00.000Z"); // 16:00:00 CST
    const seeded = seedMinimalStage4Order(db, now);
    const deployKp = generateKeyPairSync("ed25519");
    const receiptKp = generateKeyPairSync("ed25519");
    const appSha = sha256("cli_stage4_4end_bot");
    const devKex = generateWireGuardKeyPair();

    registerXr30DeviceInventory(db, {
      deviceId: "xr30-new-blank-02",
      label: "新拆封 XR30-02",
      deviceCommitment: seeded.devCommit,
      deviceWorkerKexPublicKey: devKex.publicKey,
    }, now.toISOString());
    registerFeishuAppPool(db, {
      appIdSha256: appSha,
      botName: "XR30 四端实测管家",
      enterpriseTenantKey: "tenant-stage4",
      adminOpenIds: ["ou_stage4admin0002"],
      credRef: "fnos:creds:s4-bot2",
    }, now.toISOString());

    await initializeStage2OneClickDelivery({
      db,
      runtime: null,
      accountId: seeded.accountId,
      requestId: randomUUID(),
      payloadSha256: sha256("req-4end"),
      inventoryDeviceId: "xr30-new-blank-02",
      feishuAppIdSha256: appSha,
      now,
      actorAdminId: seeded.actorAdminId,
    });

    // Build real-format SSH config + known_hosts OUTSIDE vip-workspaces (matching real fnOS L1-L4 sandbox)!
    const fnosTenantHome = join(root, "fnos-tenant-home");
    const vipRoot = join(fnosTenantHome, "vip-workspaces");
    const credsDir = join(fnosTenantHome, "creds");
    const stateDir = join(fnosTenantHome, "state");
    mkdirSync(vipRoot, { recursive: true, mode: 0o700 });
    mkdirSync(credsDir, { recursive: true, mode: 0o700 });
    mkdirSync(stateDir, { recursive: true, mode: 0o700 });
    chmodSync(fnosTenantHome, 0o700);
    chmodSync(vipRoot, 0o700);
    chmodSync(credsDir, 0o700);
    chmodSync(stateDir, 0o700);

    const dummyKey = join(credsDir, "ro_ed25519");
    writePrivate0600(dummyKey, "-----BEGIN OPENSSH PRIVATE KEY-----\ndummy\n-----END OPENSSH PRIVATE KEY-----\n");

    const mkPubKeyLine = (host: string, seedByte: number) => {
      const blob = Buffer.alloc(32, seedByte);
      const b64 = blob.toString("base64");
      const digest = sha256(blob);
      return { line: `${host} ssh-ed25519 ${b64}`, digest };
    };
    const khJump = mkPubKeyLine("198.51.100.9", 0x10);
    const khR1 = mkPubKeyLine("198.51.100.1", 0x21);
    const khR2 = mkPubKeyLine("198.51.100.2", 0x22);
    const khE1 = mkPubKeyLine("198.51.100.11", 0x31);
    const khE2 = mkPubKeyLine("198.51.100.22", 0x32);

    const outerKhPath = join(credsDir, "outer_known_hosts");
    writePrivate0600(
      outerKhPath,
      [khJump.line, khR1.line, khR2.line, khE1.line, khE2.line].join("\n") + "\n",
    );
    const outerSshCfgPath = join(credsDir, "outer_ssh_config");
    writePrivate0600(
      outerSshCfgPath,
      [
        "Host jump-hk",
        "  HostName 198.51.100.9",
        "  User nspjump",
        "  Port 22",
        `  IdentityFile ${dummyKey}`,
        "Host relay-r1",
        "  HostName 198.51.100.1",
        "  User root",
        "  Port 22",
        `  IdentityFile ${dummyKey}`,
        "Host relay-r2",
        "  HostName 198.51.100.2",
        "  User root",
        "  Port 22",
        `  IdentityFile ${dummyKey}`,
        "Host exit-e1",
        "  HostName 198.51.100.11",
        "  User root",
        "  Port 22",
        `  IdentityFile ${dummyKey}`,
        "  ProxyJump jump-hk",
        "Host exit-e2",
        "  HostName 198.51.100.22",
        "  User root",
        "  Port 22",
        `  IdentityFile ${dummyKey}`,
        "  ProxyJump jump-hk",
      ].join("\n") + "\n",
    );

    const fourEndCalls: Array<{ role: string; argv: readonly string[]; payload: Record<string, unknown> }> = [];
    let pushedOuterRaw = "";

    const fourEndExec: Stage2RemoteSshExecutor = async ({ argv, stdinJson }) => {
      const payload = JSON.parse(stdinJson) as Record<string, unknown>;
      fourEndCalls.push({ role: String(payload.role), argv, payload });
      return {
        exitCode: 0,
        stderr: "",
        stdout: `${JSON.stringify({
          ok: true,
          role: payload.role,
          client_id: payload.client_id,
          order_scope: payload.order_scope,
          config_sha256: payload.config_sha256,
        })}\n`,
      };
    };

    const fnosExec: Stage2RemoteSshExecutor = async ({ argv, stdinJson }) => {
      const cmd = argv[argv.length - 1]!;
      const body = JSON.parse(stdinJson) as Record<string, unknown>;
      if (cmd === "nsp-xr30-push-outer-cfg-v1") {
        pushedOuterRaw = String(body.config_raw_utf8);
        return {
          exitCode: 0,
          stderr: "",
          stdout: `${JSON.stringify({
            ok: true,
            config_path: join(stateDir, "passive_outer_sources.json"),
            config_sha256: body.config_sha256,
          })}\n`,
        };
      }
      if (cmd === "nsp-xr30-five-end-status-v1") {
        return {
          exitCode: 0,
          stderr: "",
          stdout: `${JSON.stringify({
            ok: true,
            client_id: body.client_id,
            order_scope: {
              account_id: seeded.accountId,
              delivery_id: seeded.deliveryId,
              generation: seeded.generation,
            },
            observed_generation: seeded.generation,
            diag_status: "vip_diag_runner_ok",
            sanitized_status: {
              updated_at_cst: "2026-12-18 15:59:45",
              sample_telemetry_sources: [
                { label: "XR30 软路由", observed: true, sampled_at: "2026-12-18 15:59:30", summary: "ok" },
                { label: "中转 R1", observed: true, sampled_at: "2026-12-18 15:59:35", summary: "ok" },
                { label: "中转 R2", observed: true, sampled_at: "2026-12-18 15:59:36", summary: "ok" },
                { label: "家宽 E1", observed: true, sampled_at: "2026-12-18 15:59:40", summary: "ok" },
                { label: "家宽 E2", observed: true, sampled_at: "2026-12-18 15:59:42", summary: "ok" },
              ],
            },
          })}\n`,
        };
      }
      throw new Error(`Unexpected fnOS command: ${cmd}`);
    };

    const runtime: Stage2LocalDeployRuntimeConfig = {
      env: "stage4-nonprod",
      receiverId: "fnos-live-test",
      signingKeyId: "auth-ed25519-k1",
      signingPrivateKeyPem: deployKp.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
      trustedReceiptKeys: {
        "fnos-rcpt-k1": {
          publicKeyPem: receiptKp.publicKey.export({ type: "spki", format: "pem" }).toString(),
          status: "active",
        },
      },
      pythonBin: PYTHON_BIN,
      onboardScriptPath: "/unused/onboard.py",
      botScriptPath: "/unused/bot.py",
      dispatcherScriptPath: "/unused/disp.py",
      tenantsRoot: "/nonexistent/mac/tenants",
      credsRoot: "/nonexistent/mac/creds",
      stagingDir: "/nonexistent/mac/staging",
      routesFile: "/nonexistent/mac/routes.json",
      trustKeysFile: "/nonexistent/mac/trust.json",
      deployLedgerFile: "/nonexistent/mac/ledger.json",
      workerSocketDir: "/nonexistent/mac/socks",
      publicMenuBaseUrl: "https://menu.example.invalid:8443/feishu-menu",
      remoteFnosSsh: {
        sshBin: "/usr/bin/ssh",
        sshUser: "fnosdeploy",
        sshHost: "100.64.0.10",
        sshPort: 22,
        identityFilePath: dummyKey,
        knownHostsFilePath: outerKhPath,
        receiveDeployUnitCommand: "nsp-xr30-receive-deploy-unit-v1",
        pushOuterConfigCommand: "nsp-xr30-push-outer-cfg-v1",
        fiveEndStatusCommand: "nsp-xr30-five-end-status-v1",
        testExecutor: fnosExec,
      },
      fourEndRemoteTransport: {
        sshBin: "/usr/bin/ssh",
        fnosOuterSshConfigPath: outerSshCfgPath,
        fnosOuterKnownHostsPath: outerKhPath,
        jumpHosts: {
          "jump-hk": {
            sshUser: "nspjump",
            sshHost: "198.51.100.9",
            sshPort: 22,
            identityFilePath: dummyKey,
            knownHostsFilePath: outerKhPath,
            expectedHostKeySha256: khJump.digest,
          },
        },
        nodes: {
          R1: {
            sshAlias: "relay-r1",
            sshUser: "root",
            sshHost: "198.51.100.1",
            sshPort: 22,
            expectedHostKeySha256: khR1.digest,
            identityFilePath: dummyKey,
            knownHostsFilePath: outerKhPath,
            registerTenantCommand: "nsp-xr30-register-tenant-v1",
            remoteConfigDir: "/etc/nsp-ro-idle/tenants.d",
            remoteDbPath: "/etc/x-ui/x-ui.db",
          },
          R2: {
            sshAlias: "relay-r2",
            sshUser: "root",
            sshHost: "198.51.100.2",
            sshPort: 22,
            expectedHostKeySha256: khR2.digest,
            identityFilePath: dummyKey,
            knownHostsFilePath: outerKhPath,
            registerTenantCommand: "nsp-xr30-register-tenant-v1",
            remoteConfigDir: "/etc/nsp-ro-idle/tenants.d",
            remoteDbPath: "/etc/x-ui/x-ui.db",
          },
          E1: {
            sshAlias: "exit-e1",
            sshUser: "root",
            sshHost: "198.51.100.11",
            sshPort: 22,
            expectedHostKeySha256: khE1.digest,
            identityFilePath: dummyKey,
            knownHostsFilePath: outerKhPath,
            registerTenantCommand: "nsp-xr30-register-tenant-v1",
            remoteConfigDir: "/etc/nsp-ro-idle/tenants.d",
            authoritativeRegion: "US",
            requiredJumpAlias: "jump-hk",
            expectedWgIf: "nspxr30wg",
          },
          E2: {
            sshAlias: "exit-e2",
            sshUser: "root",
            sshHost: "198.51.100.22",
            sshPort: 22,
            expectedHostKeySha256: khE2.digest,
            identityFilePath: dummyKey,
            knownHostsFilePath: outerKhPath,
            registerTenantCommand: "nsp-xr30-register-tenant-v1",
            remoteConfigDir: "/etc/nsp-ro-idle/tenants.d",
            authoritativeRegion: "US",
            requiredJumpAlias: "jump-hk",
            expectedWgIf: "nspxr30wg",
          },
        },
        testExecutor: fourEndExec,
      },
    };

    const res1 = await syncStage3FourEndRegistrationLive({ db, runtime, accountId: seeded.accountId, now });
    assert.equal(res1.summary.status, "registered_all_4");
    assert.equal(res1.summary.registeredCount, 4);
    assert.deepEqual(res1.executedRoles, ["R1", "R2", "E1", "E2"]);
    assert.deepEqual(res1.skippedRoles, []);

    // Verify R1/R2 used direct SSH (ProxyCommand=none) while non-TW E1/E2 used pinned ProxyCommand via jump-hk!
    for (const call of fourEndCalls) {
      if (call.role === "R1" || call.role === "R2") {
        assert.ok(call.argv.includes("ProxyCommand=none"), `${call.role} must use ProxyCommand=none`);
        const cfgObj = JSON.parse(String(call.payload.config_raw_utf8)) as Record<string, unknown>;
        assert.equal(cfgObj.db_path, "/etc/x-ui/x-ui.db");
      } else {
        const pc = call.argv.find((a) => a.startsWith("ProxyCommand="));
        assert.ok(pc && pc.includes("nspjump@198.51.100.9") && pc.includes("-W %h:%p"), `${call.role} must route via pinned jump`);
        const cfgObj = JSON.parse(String(call.payload.config_raw_utf8)) as Record<string, unknown>;
        assert.equal(cfgObj.expected_wg_if, "nspxr30wg");
      }
    }

    // Second invocation skips all 4 already-registered same-generation roles idempotently!
    const res2 = await syncStage3FourEndRegistrationLive({ db, runtime, accountId: seeded.accountId, now });
    assert.deepEqual(res2.executedRoles, []);
    assert.deepEqual(res2.skippedRoles, ["R1", "R2", "E1", "E2"]);

    // Verify pushed passive_outer_sources.json passes REAL fsx_proto_speedtest_adapter.py with allow_offline_local_responder=False!
    assert.ok(pushedOuterRaw.length > 0);
    const parsedOuter = JSON.parse(pushedOuterRaw) as Record<string, unknown>;
    assert.equal(parsedOuter.kind, "xr30_fnos_outer_shared_idle_probe_v1");
    assert.equal(parsedOuter.transport, undefined);

    const realOuterPath = join(stateDir, "passive_outer_sources.json");
    writePrivate0600(realOuterPath, pushedOuterRaw);
    const s2 = readStage2OrderDeliverySummary(db, seeded.accountId)!;
    const pyCheck = execFileSync(
      PYTHON_BIN,
      [
        "-I",
        "-B",
        "-c",
        `
import json, sys
sys.path.insert(0, ${JSON.stringify(LIVE_GUARDIAN_BIN)})
import fsx_proto_speedtest_adapter as mod
vcfg = {
  "client_id": ${JSON.stringify(s2.clientId)},
  "order_scope": {"account_id": ${seeded.accountId}, "delivery_id": ${JSON.stringify(seeded.deliveryId)}, "generation": ${seeded.generation}},
  "delegated_speedtest_device_id": ${JSON.stringify(seeded.deviceUuid)},
  "allow_sample_passive_fixed_action_fetch": True,
  "sample_passive_outer_config_path": ${JSON.stringify(realOuterPath)},
}
ok, why, cfg = mod.load_validated_passive_outer_config({"feishu_app": {}}, vcfg, ${JSON.stringify(vipRoot)}, allow_offline_local_responder=False)
print(json.dumps({"ok": ok, "why": why, "action": (cfg or {}).get("passive_action_literal"), "relays": sorted(list(((cfg or {}).get("relays") or {}).keys())), "exits": sorted(list(((cfg or {}).get("exits") or {}).keys()))}))
`,
      ],
      { encoding: "utf8" },
    ).trim();
    const pyResult = JSON.parse(pyCheck) as { ok: boolean; why: string; action: string; relays: string[]; exits: string[] };
    assert.equal(pyResult.ok, true, `Python real parser rejected config: ${pyResult.why}`);
    assert.equal(pyResult.action, "nsp-xr30-passive-v2");
    assert.deepEqual(pyResult.relays, ["R1", "R2"]);
    assert.deepEqual(pyResult.exits, ["E1", "E2"]);

    // Verify helper produces exact same real schema directly
    const directDoc = buildRealFnosPassiveOuterSourcesConfig(runtime.fourEndRemoteTransport!, {
      clientId: s2.clientId,
      deviceId: seeded.deviceUuid,
      accountId: seeded.accountId,
      deliveryId: seeded.deliveryId,
      generation: seeded.generation,
    });
    assert.equal(directDoc.kind, "xr30_fnos_outer_shared_idle_probe_v1");

    // Verify remote 5-end status readback succeeds without any local files under /nonexistent/mac/tenants!
    const fiveRes = await refreshStage3FiveEndStatus({ db, runtime, accountId: seeded.accountId, now });
    assert.equal(fiveRes.status, "ready_5_of_5");
    assert.equal(fiveRes.readyCount, 5);
    assert.equal(fiveRes.generation, seeded.generation);
    assert.equal(fiveRes.diagStatus, "vip_diag_runner_ok");
    for (const r of ["XR30", "R1", "R2", "E1", "E2"] as const) {
      assert.equal(fiveRes.roles[r].status, "fresh", `${r} must be fresh`);
    }
  } finally {
    db.close();
    rmSync(root, { recursive: true, force: true });
  }
});
