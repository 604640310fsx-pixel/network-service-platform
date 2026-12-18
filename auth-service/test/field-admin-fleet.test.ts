import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";

import { buildApp } from "../src/app.js";
import type { DatabaseConnection } from "../src/db.js";
import { issueCsrfToken } from "../src/http/csrf.js";
import {
  computeSessionTokenHash,
  generateSessionToken,
} from "../src/session/session-token.js";
import {
  assertFleetPayloadSanitized,
  type SanitizedFleetInventoryImportInput,
  type SanitizedFleetOverview,
} from "../src/traffic/field-fleet-inventory.js";
import {
  authorizeResidentialManagementAuth,
  redactResidentialInventorySummary,
  resolveResidentialManagementAccess,
  validateTrustedResidentialInventory,
  type PinnedGlobalManagementJump,
} from "../src/traffic/router-management-jump.js";
import { routerManagementTarget } from "../src/traffic/router-slot-leases.js";
import {
  createXuiNode,
  TrafficControlDomainError,
} from "../src/traffic/traffic-service.js";
import { normalizeXuiBaseUrl, type XuiClient } from "../src/traffic/xui-client.js";
import {
  insertAuthenticationUser,
  withAuthenticationDatabase,
} from "./auth/helpers.js";
import { CSRF_KEY, TOKEN_KEYRING } from "./payment/helpers.js";

const sha256 = (value: string) => createHash("sha256").update(value).digest("hex");

function createFreshAdminSession(
  database: DatabaseConnection,
  userId: number,
  now: Date,
): { readonly cookie: string; readonly csrfToken: string } {
  const token = generateSessionToken(TOKEN_KEYRING, () => Buffer.alloc(32, (userId % 200) + 11));
  const familyId = `fleet-family-${userId}`;
  const nowIso = now.toISOString();
  const expiresIso = new Date(now.getTime() + 7 * 24 * 60 * 60 * 1_000).toISOString();
  database
    .prepare("INSERT INTO session_families (id, user_id, created_at) VALUES (?, ?, ?)")
    .run(familyId, userId, nowIso);
  database
    .prepare(
      `INSERT INTO sessions (
         token_hash, hmac_key_version, user_id, session_family_id, audience,
         created_at, expires_at, last_seen_at, revoked_at
       ) VALUES (?, ?, ?, ?, 'web', ?, ?, ?, NULL)`,
    )
    .run(
      token.tokenHash,
      token.hmacKeyVersion,
      userId,
      familyId,
      nowIso,
      expiresIso,
      nowIso,
    );
  return {
    cookie: `__Host-web_session=${token.rawToken}`,
    csrfToken: issueCsrfToken(
      CSRF_KEY,
      computeSessionTokenHash(token.rawToken, TOKEN_KEYRING).tokenHash,
    ),
  };
}

function createZeroTouchSpyXuiClient(): {
  readonly client: XuiClient;
  readonly getCallCount: () => number;
} {
  let calls = 0;
  const fail = async (): Promise<never> => {
    calls += 1;
    throw new Error("remote_xui_should_never_be_called_in_passive_mode");
  };
  const client: XuiClient = {
    testConnection: fail,
    listInbounds: fail,
    getXrayTemplate: fail,
    updateXrayTemplate: fail,
    testOutbounds: fail,
    addInboundClient: fail,
    updateInboundClient: fail,
    updateInboundClientComment: fail,
    deleteInboundClient: fail,
    bulkSetEnable: fail,
    bulkAdjust: fail,
    resetClientTraffic: fail,
    fetchClientSubLinks: fail,
  };
  return { client, getCallCount: () => calls };
}

test("1. Optional trusted primary/backup management jump authority (non-TW & unknown failover, TW direct, no direct fallback, stale/unapproved rejected)", async () => {
  const now = new Date();
  const freshAt = new Date(now.getTime() - 4 * 60_000).toISOString();
  const staleAt = new Date(now.getTime() - 3 * 60 * 60_000).toISOString();

  const twDirectUrl = normalizeXuiBaseUrl("http://127.0.0.1:21001", true).toString();
  const jpDirectUrl = normalizeXuiBaseUrl("http://127.0.0.1:21002", true).toString();
  const unkDirectUrl = normalizeXuiBaseUrl("http://127.0.0.1:21003", true).toString();
  const primaryJumpUrl = normalizeXuiBaseUrl("http://127.0.0.1:22001", true).toString();
  const backupJumpUrl = normalizeXuiBaseUrl("http://127.0.0.1:22002", true).toString();

  const primaryJump: PinnedGlobalManagementJump = {
    jumpId: "jump-global-primary-01",
    label: "Synthetic Primary Management Jump",
    transportMode: "authorized_management_http_proxy",
    managementBaseUrl: primaryJumpUrl,
    managementTargetSha256: routerManagementTarget({ baseUrl: primaryJumpUrl, apiToken: "" }),
    verifiedEgressIp: "198.51.100.240",
    verifiedAt: freshAt,
    jumpReachable: true,
  };
  const backupJump: PinnedGlobalManagementJump = {
    jumpId: "jump-global-backup-02",
    label: "Synthetic Backup Management Jump",
    transportMode: "authorized_management_http_proxy",
    managementBaseUrl: backupJumpUrl,
    managementTargetSha256: routerManagementTarget({ baseUrl: backupJumpUrl, apiToken: "" }),
    verifiedEgressIp: "198.51.100.241",
    verifiedAt: freshAt,
    jumpReachable: true,
  };

  // Backup without primary is forbidden; duplicate jumpId is forbidden; per-host backup jump is forbidden.
  assert.throws(
    () =>
      validateTrustedResidentialInventory({
        allowLocalLoopback: true,
        backupApprovedManagementJump: backupJump,
        hosts: [
          {
            hostId: 10,
            carrierExitId: 100,
            egressIp: "203.0.113.10",
            authoritativeRegion: "JP",
            managementBaseUrl: jpDirectUrl,
            managementApiToken: "tok-synthetic-jp-10",
            approvedSlots: [{ cidr: "10.199.10.0/30", serverAddress: "10.199.10.1", clientAddress: "10.199.10.2" }],
          },
        ],
      }),
    /backupApprovedManagementJump requires/,
  );
  assert.throws(
    () =>
      validateTrustedResidentialInventory({
        allowLocalLoopback: true,
        approvedManagementJump: primaryJump,
        backupApprovedManagementJump: { ...backupJump, jumpId: primaryJump.jumpId },
        hosts: [
          {
            hostId: 10,
            carrierExitId: 100,
            egressIp: "203.0.113.10",
            authoritativeRegion: "JP",
            managementBaseUrl: jpDirectUrl,
            managementApiToken: "tok-synthetic-jp-10",
            approvedSlots: [{ cidr: "10.199.10.0/30", serverAddress: "10.199.10.1", clientAddress: "10.199.10.2" }],
          },
        ],
      }),
    /must differ/,
  );
  assert.throws(
    () =>
      validateTrustedResidentialInventory({
        allowLocalLoopback: true,
        approvedManagementJump: primaryJump,
        hosts: [
          {
            hostId: 10,
            carrierExitId: 100,
            egressIp: "203.0.113.10",
            authoritativeRegion: "JP",
            managementBaseUrl: jpDirectUrl,
            managementApiToken: "tok-synthetic-jp-10",
            backupManagementJump: { jumpId: "rogue-host-backup" },
            approvedSlots: [{ cidr: "10.199.10.0/30", serverAddress: "10.199.10.1", clientAddress: "10.199.10.2" }],
          },
        ],
      }),
    /Per-host managementJump selection is forbidden/,
  );

  const inventory = validateTrustedResidentialInventory({
    allowLocalLoopback: true,
    maxJumpVerificationAgeMs: 3600_000,
    approvedManagementJump: primaryJump,
    backupApprovedManagementJump: backupJump,
    hosts: [
      {
        hostId: 1,
        carrierExitId: 11,
        egressIp: "198.51.100.19",
        authoritativeRegion: "TW",
        managementBaseUrl: twDirectUrl,
        managementApiToken: "tok-synthetic-tw-19",
        approvedSlots: [{ cidr: "10.199.19.0/30", serverAddress: "10.199.19.1", clientAddress: "10.199.19.2" }],
      },
      {
        hostId: 2,
        carrierExitId: 12,
        egressIp: "203.0.113.18",
        authoritativeRegion: "JP",
        managementBaseUrl: jpDirectUrl,
        managementApiToken: "tok-synthetic-jp-18",
        managementWhitelist: {
          jumpId: primaryJump.jumpId,
          whitelistSourceId: "fw-src-authoritative-01",
          whitelistSourceVerified: true,
          whitelistEntryId: "wl-e18-primary",
          whitelistedEgressIp: primaryJump.verifiedEgressIp,
          whitelistApproved: true,
          whitelistVerifiedAt: freshAt,
        },
        backupManagementWhitelist: {
          jumpId: backupJump.jumpId,
          whitelistSourceId: "fw-src-authoritative-01",
          whitelistSourceVerified: true,
          whitelistEntryId: "wl-e18-backup",
          whitelistedEgressIp: backupJump.verifiedEgressIp,
          whitelistApproved: true,
          whitelistVerifiedAt: freshAt,
        },
        approvedSlots: [{ cidr: "10.199.18.0/30", serverAddress: "10.199.18.1", clientAddress: "10.199.18.2" }],
      },
      {
        hostId: 3,
        carrierExitId: 13,
        egressIp: "192.0.2.13",
        authoritativeRegion: null, // Unknown region -> strictly restricted!
        managementBaseUrl: unkDirectUrl,
        managementApiToken: "tok-synthetic-unk-13",
        managementWhitelist: {
          jumpId: primaryJump.jumpId,
          whitelistSourceId: "fw-src-authoritative-01",
          whitelistSourceVerified: true,
          whitelistEntryId: "wl-unk-primary",
          whitelistedEgressIp: primaryJump.verifiedEgressIp,
          whitelistApproved: true,
          whitelistVerifiedAt: freshAt,
        },
        // Deliberately NO backupManagementWhitelist on host 3
        approvedSlots: [{ cidr: "10.199.13.0/30", serverAddress: "10.199.13.1", clientAddress: "10.199.13.2" }],
      },
    ],
  });

  // Redacted summary exposes neither raw IPs, URLs, nor tokens.
  const summaryJson = JSON.stringify(redactResidentialInventorySummary(inventory));
  assert.equal(summaryJson.includes("tok-synthetic"), false);
  assert.equal(summaryJson.includes("198.51.100.240"), false);
  assert.equal(summaryJson.includes("198.51.100.241"), false);
  assert.equal(summaryJson.includes("127.0.0.1"), false);

  const [twHost, jpHost, unkHost] = inventory.hosts;

  // A. Taiwan keeps direct management unchanged.
  const twAccess = resolveResidentialManagementAccess(twHost!, {
    forExecution: true,
    approvedManagementJump: primaryJump,
    backupApprovedManagementJump: backupJump,
    allowLocalLoopback: true,
    now,
    maxJumpVerificationAgeMs: 3600_000,
  });
  assert.equal(twAccess.mode, "direct_taiwan");
  assert.equal(twAccess.selectedJumpRole, null);
  assert.equal(twAccess.effectiveBaseUrl, twDirectUrl);

  // B. Non-TW uses primary when reachable.
  const jpPrimary = resolveResidentialManagementAccess(jpHost!, {
    forExecution: true,
    approvedManagementJump: primaryJump,
    backupApprovedManagementJump: backupJump,
    allowLocalLoopback: true,
    now,
    maxJumpVerificationAgeMs: 3600_000,
  });
  assert.equal(jpPrimary.selectedJumpRole, "primary");
  assert.equal(jpPrimary.effectiveBaseUrl, primaryJumpUrl);

  // C. Primary unreachable -> automatically selects approved backup jump with verified backup allowlist; NEVER direct!
  const jpBackupFailover = resolveResidentialManagementAccess(jpHost!, {
    forExecution: true,
    approvedManagementJump: { ...primaryJump, jumpReachable: false },
    backupApprovedManagementJump: backupJump,
    allowLocalLoopback: true,
    now,
    maxJumpVerificationAgeMs: 3600_000,
  });
  assert.equal(jpBackupFailover.selectedJumpRole, "backup");
  assert.equal(jpBackupFailover.pinnedJump?.jumpId, backupJump.jumpId);
  assert.equal(jpBackupFailover.effectiveBaseUrl, backupJumpUrl);
  assert.notEqual(jpBackupFailover.effectiveBaseUrl, jpDirectUrl);

  // D. Live failover when verifyJumpLive reports primary unreachable -> cleanly switches to verified backup!
  const liveAuth = await authorizeResidentialManagementAuth(
    inventory,
    { hostId: 2, carrierExitId: 12, egressIp: "203.0.113.18" },
    {
      now: () => now,
      verifyJumpLive: async (_host, jump) => {
        if (jump.jumpId === primaryJump.jumpId) {
          return { reachable: false, observedJumpId: primaryJump.jumpId, observedEgressIp: null };
        }
        return {
          reachable: true,
          observedJumpId: backupJump.jumpId,
          observedBaseUrl: backupJumpUrl,
          observedEgressIp: backupJump.verifiedEgressIp,
        };
      },
    },
  );
  assert.equal(liveAuth.access.selectedJumpRole, "backup");
  assert.equal(liveAuth.auth.baseUrl, backupJumpUrl);

  // E. Live spoofing (wrong observedJumpId even with identical egress IP) refuses immediately without failover!
  await assert.rejects(
    () =>
      authorizeResidentialManagementAuth(
        inventory,
        { hostId: 2, carrierExitId: 12, egressIp: "203.0.113.18" },
        {
          now: () => now,
          verifyJumpLive: async () => ({
            reachable: true,
            observedJumpId: "jump-rogue-impostor",
            observedEgressIp: primaryJump.verifiedEgressIp,
          }),
        },
      ),
    (err: unknown) =>
      err instanceof TrafficControlDomainError &&
      err.code === "residential_management_jump_unapproved_target",
  );

  // F. Unknown-region host when primary unreachable and backup whitelist is missing -> refuses, NEVER falls back direct!
  assert.throws(
    () =>
      resolveResidentialManagementAccess(unkHost!, {
        forExecution: true,
        approvedManagementJump: { ...primaryJump, jumpReachable: false },
        backupApprovedManagementJump: backupJump,
        allowLocalLoopback: true,
        now,
        maxJumpVerificationAgeMs: 3600_000,
      }),
    (err: unknown) =>
      err instanceof TrafficControlDomainError &&
      err.code === "residential_management_whitelist_unverified",
  );

  // G. Stale primary jump evidence or stale backup whitelist evidence -> strictly rejected!
  assert.throws(
    () =>
      resolveResidentialManagementAccess(jpHost!, {
        forExecution: true,
        approvedManagementJump: { ...primaryJump, verifiedAt: staleAt },
        backupApprovedManagementJump: backupJump,
        allowLocalLoopback: true,
        now,
        maxJumpVerificationAgeMs: 3600_000,
      }),
    (err: unknown) =>
      err instanceof TrafficControlDomainError &&
      err.code === "residential_management_jump_unverified",
  );
  assert.throws(
    () =>
      resolveResidentialManagementAccess(
        {
          ...jpHost!,
          backupManagementWhitelist: {
            ...jpHost!.backupManagementWhitelist!,
            whitelistVerifiedAt: staleAt,
          },
        },
        {
          forExecution: true,
          approvedManagementJump: { ...primaryJump, jumpReachable: false },
          backupApprovedManagementJump: backupJump,
          allowLocalLoopback: true,
          now,
          maxJumpVerificationAgeMs: 3600_000,
        },
      ),
    (err: unknown) =>
      err instanceof TrafficControlDomainError &&
      err.code === "residential_management_whitelist_unverified",
  );
});

test("2. Real Auth sanitized 11-relay + 20-residential fleet import, same-IP multi-endpoint distinction, passive 31 black-box readback, UNKNOWN-not-zero, and noRemoteWrites enforcement", async () => {
  const fixedNow = new Date();
  const freshIso = new Date(fixedNow.getTime() - 2 * 60_000).toISOString();
  const staleIso = new Date(fixedNow.getTime() - 2 * 60 * 60_000).toISOString();
  const primaryEgressFp = sha256("synthetic-primary-jump-egress");
  const backupEgressFp = sha256("synthetic-backup-jump-egress");

  await withAuthenticationDatabase(async (db) => {
    const adminId = insertAuthenticationUser(db, {
      email: "admin-fleet@preview.invalid",
      passwordHash: "synthetic-not-used",
      role: "admin",
      status: "active",
    });
    const session = createFreshAdminSession(db, adminId, fixedNow);

    // Seed one synthetic xui_node so we also prove GET /overview skips hydrateNodeTopologiesIfUncached!
    createXuiNode(
      {
        database: db,
        encKeyring: TOKEN_KEYRING,
        allowLocalLoopback: true,
        now: () => fixedNow,
      },
      {
        code: "r1",
        label: "合成中转 R1",
        region: "US-West",
        baseUrl: "http://127.0.0.1:29001",
        apiToken: "synthetic-token-r1-0001",
      },
      adminId,
    );

    const spy = createZeroTouchSpyXuiClient();
    const app = buildApp({
      trafficAdmin: {
        database: db,
        tokenHmacKeyring: TOKEN_KEYRING,
        encKeyring: TOKEN_KEYRING,
        csrfSigningKey: CSRF_KEY,
        xuiClient: spy.client,
        allowLocalLoopback: true,
        noRemoteWrites: true,
        now: () => fixedNow,
      },
    });

    try {
      const headers = {
        cookie: session.cookie,
        "x-csrf-token": session.csrfToken,
      };

      // A. Overview works passively with zero remote calls.
      const initRes = await app.inject({
        method: "GET",
        url: "/api/admin/traffic/overview",
        headers: { cookie: session.cookie },
      });
      assert.equal(initRes.statusCode, 200);
      const initBody = initRes.json() as {
        readonly noRemoteWrites: boolean;
        readonly fleetOverview: { readonly counts: { readonly totalRoles: number } };
      };
      assert.equal(initBody.noRemoteWrites, true);
      assert.equal(initBody.fleetOverview.counts.totalRoles, 0);
      assert.equal(spy.getCallCount(), 0);

      // B. Active remote operations are blocked cleanly in noRemoteWrites preview mode.
      for (const route of [
        { url: "/api/admin/traffic/poll-now", payload: undefined },
        { url: "/api/admin/traffic/residential-pool/extract", payload: undefined },
        { url: "/api/admin/traffic/residential-pool/probe", payload: {} },
        { url: "/api/admin/traffic/residential-pool/inspect-ip", payload: {} },
        {
          url: "/api/admin/traffic/one-click-provision",
          payload: {
            mode: "new_account",
            exitSource: "direct_node",
            preset: "daily_ai",
            nodeIds: [1],
            displayName: "Synthetic Test",
          },
        },
      ]) {
        const blocked = await app.inject({
          method: "POST",
          url: route.url,
          headers,
          ...(route.payload !== undefined ? { payload: route.payload } : {}),
        });
        assert.equal(blocked.statusCode, 409, `Expected 409 for ${route.url}`);
        assert.equal(
          (blocked.json() as { error: { code: string } }).error.code,
          "remote_writes_disabled",
        );
      }
      assert.equal(spy.getCallCount(), 0);

      // C. Unsanitized import containing raw IPv4, email, or per-host managementJump is rejected.
      const badIpRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/fleet-inventory/import",
        headers,
        payload: {
          relays: [
            {
              roleId: "R1",
              label: "Leak 198.51.100.77",
              endpointGroupId: "addr-grp-r1",
              managementEndpointId: "mgmt-ep-r1",
              managementPortLabel: "管理口 A",
            },
          ],
          residentials: [],
        },
      });
      assert.equal(badIpRes.statusCode, 400);

      const badEmailRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/fleet-inventory/import",
        headers,
        payload: {
          relays: [
            {
              roleId: "R1",
              label: "Owner leak@example.com",
              endpointGroupId: "addr-grp-r1",
              managementEndpointId: "mgmt-ep-r1",
              managementPortLabel: "管理口 A",
            },
          ],
          residentials: [],
        },
      });
      assert.equal(badEmailRes.statusCode, 400);

      // D. Import full 11 relay + 20 residential sanitized inventory (with same-IP distinct management endpoints).
      const buildInventoryPayload = (primaryReachable: boolean): SanitizedFleetInventoryImportInput => {
        const relays = Array.from({ length: 11 }, (_, idx) => {
          const n = idx + 1;
          const shared = n === 4 || n === 5;
          return {
            roleId: `R${n}`,
            label: shared ? `同机双端点中转 R${n}` : `合成中转节点 R${n}`,
            region: n <= 6 ? "US-West" : "SG-Core",
            nodeCode: n === 1 ? "r1" : null,
            endpointGroupId: shared ? "addr-grp-relay-shared-45" : `addr-grp-relay-${n}`,
            managementEndpointId: `mgmt-ep-r${n}`,
            managementPortLabel: n === 4 ? "管理面板主口 A" : n === 5 ? "管理面板隔离口 B" : `管理口 R${n}`,
            blackBoxInstalled: true,
          };
        });

        const residentials = Array.from({ length: 20 }, (_, idx) => {
          const n = idx + 1;
          const shared = n === 6 || n === 7;
          // Only TW19 (E19) is confirmed authoritative Taiwan; E20 is unverified and treated as restricted.
          const isTw = n === 19;
          const isUnknownRegion = n === 15 || n === 20;
          const hasStaleWhitelist = n === 16;
          const hasBackupWhitelist = !isTw && !isUnknownRegion && !hasStaleWhitelist && n !== 17;
          return {
            roleId: `E${n}`,
            label: shared ? `同机异端点家宽 E${n}` : `合成家宽角色 E${n}`,
            authoritativeRegion: isTw ? "TW" : isUnknownRegion ? null : n <= 10 ? "US" : "JP",
            endpointGroupId: shared ? "addr-grp-exit-shared-67" : `addr-grp-exit-${n}`,
            managementEndpointId: `mgmt-ep-e${n}`,
            managementPortLabel: n === 6 ? "管理口 A" : n === 7 ? "管理口 B" : `管理口 E${n}`,
            blackBoxInstalled: true,
            primaryWhitelist:
              isTw || isUnknownRegion
                ? null
                : {
                    jumpId: "jump-primary-01",
                    whitelistSourceId: "fw-inventory-src-01",
                    whitelistSourceVerified: true,
                    whitelistEntryId: `wl-e${n}-primary`,
                    whitelistedEgressSha256: primaryEgressFp,
                    whitelistApproved: true,
                    whitelistVerifiedAt: hasStaleWhitelist ? staleIso : freshIso,
                  },
            backupWhitelist: hasBackupWhitelist
              ? {
                  jumpId: "jump-backup-02",
                  whitelistSourceId: "fw-inventory-src-01",
                  whitelistSourceVerified: true,
                  whitelistEntryId: `wl-e${n}-backup`,
                  whitelistedEgressSha256: backupEgressFp,
                  whitelistApproved: true,
                  whitelistVerifiedAt: freshIso,
                }
              : null,
          };
        });

        return {
          inventoryVersion: "field-admin12-v1",
          receiptFreshnessMs: 15 * 60_000,
          jumpAuthority: {
            maxVerificationAgeMs: 60 * 60_000,
            primaryJump: {
              jumpId: "jump-primary-01",
              label: "主管理跳板 (合成)",
              transportMode: "external_jump_enforced",
              egressSha256: primaryEgressFp,
              verifiedAt: freshIso,
              jumpReachable: primaryReachable,
            },
            backupJump: {
              jumpId: "jump-backup-02",
              label: "备管理跳板 (合成)",
              transportMode: "external_jump_enforced",
              egressSha256: backupEgressFp,
              verifiedAt: freshIso,
              jumpReachable: true,
            },
          },
          relays,
          residentials,
        };
      };

      const importRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/fleet-inventory/import",
        headers,
        payload: buildInventoryPayload(true),
      });
      assert.equal(importRes.statusCode, 200);
      const afterImport = importRes.json() as {
        readonly imported: { readonly relayCount: number; readonly residentialCount: number };
        readonly fleetOverview: SanitizedFleetOverview;
      };

      assert.equal(afterImport.imported.relayCount, 11);
      assert.equal(afterImport.imported.residentialCount, 20);
      assert.equal(afterImport.fleetOverview.counts.totalRoles, 31);
      assert.equal(afterImport.fleetOverview.counts.preinstalledBlackBoxCount, 31);
      assert.equal(afterImport.fleetOverview.counts.sharedAddressEndpointCount, 4); // R4, R5, E6, E7
      assert.equal(afterImport.fleetOverview.passiveReadOnly, true);
      assert.equal(afterImport.fleetOverview.noReinstallTriggered, true);
      assert.equal(afterImport.fleetOverview.noRemoteSessionOpened, true);

      // Same-IP multi-endpoint roles share opaque endpointGroupId while keeping distinct managementEndpointId.
      const r4 = afterImport.fleetOverview.relays.find((r) => r.roleId === "R4")!;
      const r5 = afterImport.fleetOverview.relays.find((r) => r.roleId === "R5")!;
      assert.equal(r4.endpointGroupId, r5.endpointGroupId);
      assert.notEqual(r4.managementEndpointId, r5.managementEndpointId);
      assert.equal(r4.sharedAddressGroup, true);
      assert.deepEqual(r4.sharedAddressRoleIds, ["R5"]);

      const e6 = afterImport.fleetOverview.residentials.find((e) => e.roleId === "E6")!;
      const e7 = afterImport.fleetOverview.residentials.find((e) => e.roleId === "E7")!;
      assert.equal(e6.endpointGroupId, e7.endpointGroupId);
      assert.notEqual(e6.managementEndpointId, e7.managementEndpointId);
      assert.equal(e6.sharedAddressGroup, true);
      assert.deepEqual(e6.sharedAddressRoleIds, ["E7"]);

      // Strict UNKNOWN-not-zero when receipts are absent (all 31 roles unknown!).
      assert.equal(afterImport.fleetOverview.counts.unknownTelemetryCount, 31);
      assert.equal(r4.recorderState, "unknown");
      assert.equal(r4.capacity.status, "unknown");
      assert.equal(r4.capacity.diskFreeMb, null);
      assert.equal(r4.customerAggregate.status, "unknown");
      assert.equal(r4.customerAggregate.customerCount, null);
      assert.equal(r4.liveProtectionState, "unknown");

      // Jump policy checks: only TW19 (E19) is confirmed Taiwan direct; E20 is unverified/restricted (never labeled TW).
      const e19 = afterImport.fleetOverview.residentials.find((e) => e.roleId === "E19")!;
      const e20 = afterImport.fleetOverview.residentials.find((e) => e.roleId === "E20")!;
      assert.equal(e19.managementJump.status, "direct_taiwan");
      assert.equal(e19.managementJump.noDirectFallback, false);
      assert.notEqual(e20.authoritativeRegion, "TW");
      assert.equal(e20.managementJump.status, "blocked");
      assert.equal(e20.managementJump.noDirectFallback, true);
      const e1 = afterImport.fleetOverview.residentials.find((e) => e.roleId === "E1")!;
      assert.equal(e1.managementJump.status, "primary_jump_verified");
      assert.equal(e1.managementJump.selectedJumpRole, "primary");
      assert.equal(e1.managementJump.noDirectFallback, true);
      assert.equal(e1.managementJump.destinationRoutesUntouched, true);
      const e15 = afterImport.fleetOverview.residentials.find((e) => e.roleId === "E15")!;
      const e16 = afterImport.fleetOverview.residentials.find((e) => e.roleId === "E16")!;
      assert.equal(e15.managementJump.status, "blocked");
      assert.equal(e15.managementJump.noDirectFallback, true);
      assert.equal(e16.managementJump.status, "blocked");
      assert.equal(e16.managementJump.noDirectFallback, true);

      assertFleetPayloadSanitized(afterImport.fleetOverview);

      // E. Ingest passive receipts (fresh vs stale vs low-headroom) with ZERO remote calls.
      const receiptsRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/fleet-inventory/receipts",
        headers,
        payload: {
          receipts: [
            {
              roleId: "R1",
              sampledAt: freshIso,
              source: "known_receipt",
              recorder: { state: "running", version: "nsp-bb-1.0", retentionDays: 30 },
              capacity: { diskTotalMb: 40960, diskFreeMb: 28500, recorderUsedMb: 42, recorderCapMb: 200, minFreeMb: 512 },
              customerAggregate: { customerCount: 6, aggregateUsed2xBytes: 120 * 1024 * 1024 * 1024 },
              liveProtectionState: "streaming",
            },
            {
              roleId: "R9",
              sampledAt: freshIso,
              source: "passive_inventory_sample",
              recorder: { state: "running", version: "nsp-bb-1.0", retentionDays: 30 },
              capacity: { diskTotalMb: 20480, diskFreeMb: 180, recorderUsedMb: 190, recorderCapMb: 200, minFreeMb: 512 },
              customerAggregate: { customerCount: 2, aggregateUsed2xBytes: 25 * 1024 * 1024 * 1024 },
              liveProtectionState: "grace_protected",
            },
            {
              roleId: "R2",
              sampledAt: staleIso, // Stale sample (>15m) MUST evaluate as UNKNOWN, never 0 or idle!
              source: "known_receipt",
              recorder: { state: "running", version: "nsp-bb-1.0", retentionDays: 30 },
              capacity: { diskTotalMb: 40960, diskFreeMb: 20000, recorderUsedMb: 10, recorderCapMb: 200, minFreeMb: 512 },
              customerAggregate: { customerCount: 0, aggregateUsed2xBytes: 0 },
              liveProtectionState: "idle_confirmed",
            },
          ],
        },
      });
      assert.equal(receiptsRes.statusCode, 200);
      const afterReceipts = receiptsRes.json() as typeof afterImport;
      const r1View = afterReceipts.fleetOverview.relays.find((r) => r.roleId === "R1")!;
      const r9View = afterReceipts.fleetOverview.relays.find((r) => r.roleId === "R9")!;
      const r2View = afterReceipts.fleetOverview.relays.find((r) => r.roleId === "R2")!;
      assert.equal(r1View.recorderState, "running");
      assert.equal(r1View.capacity.status, "ok");
      assert.equal(r1View.capacity.diskFreeMb, 28500);
      assert.equal(r1View.customerAggregate.customerCount, 6);
      assert.equal(r1View.liveProtectionState, "streaming");
      assert.equal(r9View.capacity.status, "low_headroom");
      // Stale R2 MUST report UNKNOWN across all fields!
      assert.equal(r2View.recorderState, "unknown");
      assert.equal(r2View.capacity.status, "unknown");
      assert.equal(r2View.capacity.diskFreeMb, null);
      assert.equal(r2View.customerAggregate.status, "unknown");
      assert.equal(r2View.customerAggregate.customerCount, null);
      assert.equal(r2View.liveProtectionState, "unknown");

      // F. Primary jump unreachable -> non-TW roles with valid backup whitelist fail over to backup jump;
      // role E17 (without backup whitelist) stays blocked; TW (E19) stays direct_taiwan!
      const failoverRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/fleet-inventory/import",
        headers,
        payload: buildInventoryPayload(false),
      });
      assert.equal(failoverRes.statusCode, 200);
      const afterFailover = failoverRes.json() as typeof afterImport;
      const e1Backup = afterFailover.fleetOverview.residentials.find((e) => e.roleId === "E1")!;
      const e17Blocked = afterFailover.fleetOverview.residentials.find((e) => e.roleId === "E17")!;
      const e19Tw = afterFailover.fleetOverview.residentials.find((e) => e.roleId === "E19")!;
      assert.equal(e1Backup.managementJump.status, "backup_jump_verified");
      assert.equal(e1Backup.managementJump.selectedJumpRole, "backup");
      assert.equal(e17Blocked.managementJump.status, "blocked");
      assert.equal(e17Blocked.managementJump.noDirectFallback, true);
      assert.equal(e19Tw.managementJump.status, "direct_taiwan");

      assertFleetPayloadSanitized(afterFailover.fleetOverview);
      assert.equal(spy.getCallCount(), 0);
    } finally {
      await app.close();
    }
  });
});

test("3. Expired historical recorder/startup evidence + sanitized E18 dual-jump management evidence preserve UNKNOWN current state, Taiwan policy, and old recorders", async () => {
  const fixedNow = new Date();
  const staleStartupIso = new Date(fixedNow.getTime() - 2 * 60 * 60_000).toISOString();
  const mgmtCheckedIso = new Date(fixedNow.getTime() - 20 * 60_000).toISOString();
  const primaryEgressFp = sha256("synthetic-hist-primary-egress");
  const backupEgressFp = sha256("synthetic-hist-backup-egress");
  const freshWlIso = new Date(fixedNow.getTime() - 5 * 60_000).toISOString();

  await withAuthenticationDatabase(async (db) => {
    const adminId = insertAuthenticationUser(db, {
      email: "admin-fleet-hist@preview.invalid",
      passwordHash: "synthetic-not-used",
      role: "admin",
      status: "active",
    });
    const session = createFreshAdminSession(db, adminId, fixedNow);
    const spy = createZeroTouchSpyXuiClient();
    const app = buildApp({
      trafficAdmin: {
        database: db,
        tokenHmacKeyring: TOKEN_KEYRING,
        encKeyring: TOKEN_KEYRING,
        csrfSigningKey: CSRF_KEY,
        xuiClient: spy.client,
        allowLocalLoopback: true,
        noRemoteWrites: true,
        now: () => fixedNow,
      },
    });
    const headers = {
      cookie: session.cookie,
      "x-csrf-token": session.csrfToken,
    };

    try {
      const importRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/fleet-inventory/import",
        headers,
        payload: {
          inventoryVersion: "fleet-hist-v1",
          receiptFreshnessMs: 15 * 60_000,
          jumpAuthority: {
            maxVerificationAgeMs: 60 * 60_000,
            primaryJump: {
              jumpId: "jump-primary-01",
              label: "主管理跳板 (合成)",
              transportMode: "external_jump_enforced",
              egressSha256: primaryEgressFp,
              verifiedAt: freshWlIso,
              jumpReachable: true,
            },
            backupJump: {
              jumpId: "jump-backup-02",
              label: "备管理跳板 (合成)",
              transportMode: "external_jump_enforced",
              egressSha256: backupEgressFp,
              verifiedAt: freshWlIso,
              jumpReachable: true,
            },
          },
          relays: [
            {
              roleId: "R1",
              label: "合成中转 R1",
              region: "US-West",
              endpointGroupId: "addr-grp-r1",
              managementEndpointId: "mgmt-ep-r1",
              managementPortLabel: "管理口 R1",
              blackBoxInstalled: true,
            },
            {
              roleId: "R3",
              label: "合成中转 R3 (保护留证)",
              region: "US-West",
              endpointGroupId: "addr-grp-r3",
              managementEndpointId: "mgmt-ep-r3",
              managementPortLabel: "管理口 R3",
              blackBoxInstalled: true,
            },
            {
              roleId: "R4",
              label: "合成中转 R4 (无来源未知)",
              region: "US-West",
              endpointGroupId: "addr-grp-r4",
              managementEndpointId: "mgmt-ep-r4",
              managementPortLabel: "管理口 R4",
              blackBoxInstalled: true,
            },
          ],
          residentials: [
            {
              roleId: "E18",
              label: "合成非台家宽 E18",
              authoritativeRegion: "JP",
              endpointGroupId: "addr-grp-e18",
              managementEndpointId: "mgmt-ep-e18",
              managementPortLabel: "管理口 E18",
              blackBoxInstalled: true,
              primaryWhitelist: {
                jumpId: "jump-primary-01",
                whitelistSourceId: "fw-src-01",
                whitelistSourceVerified: true,
                whitelistEntryId: "wl-e18-p",
                whitelistedEgressSha256: primaryEgressFp,
                whitelistApproved: true,
                whitelistVerifiedAt: freshWlIso,
              },
              backupWhitelist: {
                jumpId: "jump-backup-02",
                whitelistSourceId: "fw-src-01",
                whitelistSourceVerified: true,
                whitelistEntryId: "wl-e18-b",
                whitelistedEgressSha256: backupEgressFp,
                whitelistApproved: true,
                whitelistVerifiedAt: freshWlIso,
              },
            },
            {
              roleId: "E17",
              label: "合成非台家宽 E17 (仅管理留证)",
              authoritativeRegion: "JP",
              endpointGroupId: "addr-grp-e17",
              managementEndpointId: "mgmt-ep-e17",
              managementPortLabel: "管理口 E17",
              blackBoxInstalled: true,
            },
            {
              roleId: "E19",
              label: "台湾权威直连 TW19",
              authoritativeRegion: "TW",
              endpointGroupId: "addr-grp-e19",
              managementEndpointId: "mgmt-ep-e19",
              managementPortLabel: "管理口 E19",
              blackBoxInstalled: true,
            },
          ],
        },
      });
      assert.equal(importRes.statusCode, 200);

      // 1. Ingest expired historical recorder/startup receipts (existing valid contract + optional provenance/startupVerified).
      const histRecRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/fleet-inventory/receipts",
        headers,
        payload: {
          receipts: [
            {
              roleId: "R1",
              sampledAt: staleStartupIso,
              source: "known_receipt",
              provenance: "field-bb-startup-check-v1",
              recorder: { state: "running", version: "nsp-bb-1.0", retentionDays: 30, startupVerified: true },
              capacity: { diskTotalMb: 40960, diskFreeMb: 28000, recorderUsedMb: 20, recorderCapMb: 200, minFreeMb: 512 },
            },
            {
              roleId: "R3",
              sampledAt: staleStartupIso,
              source: "known_receipt",
              provenance: "RECORDER_PROTECTED:existing-install-preserved",
              recorder: { state: "unknown", version: null, retentionDays: null },
              capacity: { diskTotalMb: null, diskFreeMb: null, recorderUsedMb: null, recorderCapMb: null },
            },
            {
              roleId: "R4",
              sampledAt: staleStartupIso,
              source: "known_receipt",
              recorder: { state: "unknown", version: null, retentionDays: null },
              capacity: { diskTotalMb: null, diskFreeMb: null, recorderUsedMb: null, recorderCapMb: null },
            },
            {
              roleId: "E18",
              sampledAt: staleStartupIso,
              source: "known_receipt",
              recorder: { state: "running", version: "nsp-bb-1.0", retentionDays: 30 },
              capacity: { diskTotalMb: 20480, diskFreeMb: 12000, recorderUsedMb: 18, recorderCapMb: 200, minFreeMb: 256 },
            },
          ],
        },
      });
      assert.equal(histRecRes.statusCode, 200);

      // 2. Ingest incremental sanitized management-ready historical evidence for E18 (preserving recorder) and E17 (management-only).
      const mgmtRes = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/fleet-inventory/receipts",
        headers,
        payload: {
          receipts: [
            {
              roleId: "E18",
              managementEvidence: {
                status: "ready_both_jumps_key_verified",
                checkedAt: mgmtCheckedIso,
                provenance: "field-e18-dual-jump-key-verify",
                primaryJumpKeyVerified: true,
                backupJumpKeyVerified: true,
                persisted: true,
                existingRecorderUnchanged: true,
              },
            },
            {
              roleId: "E17",
              managementEvidence: {
                status: "pending",
                checkedAt: mgmtCheckedIso,
                provenance: "field-e17-mgmt-only-synthetic",
              },
            },
          ],
        },
      });
      assert.equal(mgmtRes.statusCode, 200);
      const afterMgmt = mgmtRes.json() as { readonly fleetOverview: SanitizedFleetOverview };

      const r1 = afterMgmt.fleetOverview.relays.find((r) => r.roleId === "R1")!;
      const r3 = afterMgmt.fleetOverview.relays.find((r) => r.roleId === "R3")!;
      const r4 = afterMgmt.fleetOverview.relays.find((r) => r.roleId === "R4")!;
      const e18 = afterMgmt.fleetOverview.residentials.find((e) => e.roleId === "E18")!;
      const e17 = afterMgmt.fleetOverview.residentials.find((e) => e.roleId === "E17")!;
      const e19 = afterMgmt.fleetOverview.residentials.find((e) => e.roleId === "E19")!;

      // Current runtime, capacity, customers, and live protection MUST stay strictly UNKNOWN after expiry!
      for (const role of [r1, r3, r4, e18, e17, e19]) {
        assert.equal(role.recorderState, "unknown");
        assert.equal(role.telemetryFresh, false);
        assert.equal(role.capacity.status, "unknown");
        assert.equal(role.capacity.diskFreeMb, null);
        assert.equal(role.customerAggregate.status, "unknown");
        assert.equal(role.customerAggregate.customerCount, null);
        assert.equal(role.liveProtectionState, "unknown");
      }

      // Expired verified recorder/startup evidence surfaces strictly as historical.
      assert.deepEqual(r1.historicalRecorderEvidence, {
        historicalOnly: true,
        expired: true,
        recorderState: "running",
        recorderVersion: "nsp-bb-1.0",
        retentionDays: 30,
        startupVerified: true,
        checkedAt: staleStartupIso,
        provenance: "field-bb-startup-check-v1",
      });

      // Genuine aged RECORDER_PROTECTED entry with explicit provenance exposes timestamp & source while leaving historical runtime unknown!
      assert.deepEqual(r3.historicalRecorderEvidence, {
        historicalOnly: true,
        expired: true,
        recorderState: "unknown",
        recorderVersion: null,
        retentionDays: null,
        startupVerified: null,
        checkedAt: staleStartupIso,
        provenance: "RECORDER_PROTECTED:existing-install-preserved",
      });

      // Bare unknown without explicit provenance (R4) and management-only receipt (E17) keep historicalRecorderEvidence null!
      assert.equal(r4.historicalRecorderEvidence, null);
      assert.equal(e17.historicalRecorderEvidence, null);
      assert.equal(e17.historicalManagementEvidence?.status, "pending");

      // E18 preserves its prior historical recorder unchanged AND displays the new management-ready historical evidence!
      assert.deepEqual(e18.historicalRecorderEvidence, {
        historicalOnly: true,
        expired: true,
        recorderState: "running",
        recorderVersion: "nsp-bb-1.0",
        retentionDays: 30,
        startupVerified: null,
        checkedAt: staleStartupIso,
        provenance: "known_receipt",
      });
      assert.deepEqual(e18.historicalManagementEvidence, {
        historicalOnly: true,
        status: "ready_both_jumps_key_verified",
        checkedAt: mgmtCheckedIso,
        provenance: "field-e18-dual-jump-key-verify",
        primaryJumpKeyVerified: true,
        backupJumpKeyVerified: true,
        persisted: true,
        existingRecorderUnchanged: true,
      });

      // Taiwan E19 keeps separate direct policy untouched and has no fabricated historical evidence!
      assert.equal(e19.managementJump.status, "direct_taiwan");
      assert.equal(e19.managementJump.noDirectFallback, false);
      assert.equal(e19.historicalRecorderEvidence, null);
      assert.equal(e19.historicalManagementEvidence, null);

      // 3. Reject unsanitized raw IP/email in provenance or missing checkedAt!
      const badIpProv = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/fleet-inventory/receipts",
        headers,
        payload: {
          receipts: [
            {
              roleId: "E18",
              managementEvidence: {
                status: "ready_both_jumps_key_verified",
                checkedAt: mgmtCheckedIso,
                provenance: "verified from 198.51.100.44",
              },
            },
          ],
        },
      });
      assert.equal(badIpProv.statusCode, 400);

      const missingCheckedAt = await app.inject({
        method: "POST",
        url: "/api/admin/traffic/fleet-inventory/receipts",
        headers,
        payload: {
          receipts: [
            {
              roleId: "E18",
              managementEvidence: {
                status: "ready_both_jumps_key_verified",
                provenance: "field-e18-missing-ts",
              },
            },
          ],
        },
      });
      assert.equal(missingCheckedAt.statusCode, 400);

      assertFleetPayloadSanitized(afterMgmt.fleetOverview);
      assert.equal(spy.getCallCount(), 0);
    } finally {
      await app.close();
    }
  });
});
