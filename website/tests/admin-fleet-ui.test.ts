import assert from "node:assert/strict";
import test from "node:test";

import {
  collectFleetAttentionItems,
  formatFleetCapacitySummary,
  formatFleetCustomerAggregateSummary,
  isSanitizedFleetPayloadSafe,
  type AdminSanitizedFleetOverview,
} from "../app/lib/admin-traffic-api.ts";
import { zh } from "../app/i18n/zh.ts";
import { en } from "../app/i18n/en.ts";

test("Sanitized 11-relay + 20-residential fleet UI helpers preserve UNKNOWN-not-zero, same-IP endpoint distinction, and zero raw IP/PII", () => {
  const relays = Array.from({ length: 11 }, (_, idx) => {
    const n = idx + 1;
    const shared = n === 4 || n === 5;
    const unknown = n === 2;
    const lowHeadroom = n === 9;
    return {
      roleId: `R${n}`,
      roleKind: "relay" as const,
      label: `合成中转 R${n}`,
      region: "US-West",
      nodeCode: n === 1 ? "r1" : null,
      endpointGroupId: shared ? "addr-grp-relay-shared-45" : `addr-grp-relay-${n}`,
      managementEndpointId: `mgmt-ep-r${n}`,
      managementPortLabel: n === 4 ? "管理主口 A" : n === 5 ? "管理副口 B" : `管理口 R${n}`,
      sharedAddressGroup: shared,
      sharedAddressPeerCount: shared ? 2 : 1,
      sharedAddressRoleIds: n === 4 ? ["R5"] : n === 5 ? ["R4"] : [],
      blackBoxInstallation: "preinstalled_external" as const,
      recorderState: unknown ? ("unknown" as const) : ("running" as const),
      recorderVersion: unknown ? null : "nsp-bb-1.0",
      recorderSampledAt: unknown ? null : "2026-12-15T06:00:00.000Z",
      telemetryFresh: !unknown,
      capacity: unknown
        ? { status: "unknown" as const, diskTotalMb: null, diskFreeMb: null, recorderUsedMb: null, recorderCapMb: null, minFreeMb: null }
        : { status: lowHeadroom ? ("low_headroom" as const) : ("ok" as const), diskTotalMb: 20480, diskFreeMb: lowHeadroom ? 150 : 12000, recorderUsedMb: 40, recorderCapMb: 200, minFreeMb: 512 },
      customerAggregate: unknown
        ? { status: "unknown" as const, customerCount: null, aggregateUsed2xBytes: null, source: "unknown" as const, sampledAt: null }
        : { status: "known" as const, customerCount: 3, aggregateUsed2xBytes: 50 * 1024 * 1024 * 1024, source: "passive_receipt" as const, sampledAt: "2026-12-15T06:00:00.000Z" },
      liveProtectionState: unknown ? ("unknown" as const) : ("grace_protected" as const),
    };
  });

  const residentials = Array.from({ length: 20 }, (_, idx) => {
    const n = idx + 1;
    const shared = n === 6 || n === 7;
    const isTw = n === 19 || n === 20;
    const blocked = n === 15;
    const backup = n === 18;
    return {
      roleId: `E${n}`,
      roleKind: "residential" as const,
      label: `合成家宽 E${n}`,
      authoritativeRegion: isTw ? "TW" : blocked ? null : "JP",
      hostKey: null,
      endpointGroupId: shared ? "addr-grp-exit-shared-67" : `addr-grp-exit-${n}`,
      managementEndpointId: `mgmt-ep-e${n}`,
      managementPortLabel: n === 6 ? "管理口 A" : n === 7 ? "管理口 B" : `管理口 E${n}`,
      sharedAddressGroup: shared,
      sharedAddressPeerCount: shared ? 2 : 1,
      sharedAddressRoleIds: n === 6 ? ["E7"] : n === 7 ? ["E6"] : [],
      blackBoxInstallation: "preinstalled_external" as const,
      recorderState: "running" as const,
      recorderVersion: "nsp-bb-1.0",
      recorderSampledAt: "2026-12-15T06:00:00.000Z",
      telemetryFresh: true,
      capacity: { status: "ok" as const, diskTotalMb: 20480, diskFreeMb: 14000, recorderUsedMb: 25, recorderCapMb: 200, minFreeMb: 512 },
      customerAggregate: { status: "known" as const, customerCount: 1, aggregateUsed2xBytes: 10 * 1024 * 1024 * 1024, source: "passive_receipt" as const, sampledAt: "2026-12-15T06:00:00.000Z" },
      liveProtectionState: "idle_confirmed" as const,
      managementJump: {
        policyMode: isTw ? ("direct_taiwan" as const) : ("jump_required" as const),
        status: isTw
          ? ("direct_taiwan" as const)
          : blocked
            ? ("blocked" as const)
            : backup
              ? ("backup_jump_verified" as const)
              : ("primary_jump_verified" as const),
        selectedJumpRole: isTw || blocked ? null : backup ? ("backup" as const) : ("primary" as const),
        jumpId: isTw || blocked ? null : backup ? "jump-backup-02" : "jump-primary-01",
        jumpLabel: isTw || blocked ? null : backup ? "备跳板" : "主跳板",
        transportMode: isTw || blocked ? null : ("external_jump_enforced" as const),
        whitelistSourceId: isTw || blocked ? null : "fw-src-01",
        whitelistEntryId: isTw || blocked ? null : `wl-e${n}`,
        noDirectFallback: !isTw,
        destinationRoutesUntouched: true as const,
        reasonCode: blocked ? "residential_management_whitelist_unverified" : null,
      },
    };
  });

  const fleet: AdminSanitizedFleetOverview = {
    inventoryVersion: "field-admin12-v1",
    importedAt: "2026-12-15T06:00:00.000Z",
    passiveReadOnly: true,
    noReinstallTriggered: true,
    noRemoteSessionOpened: true,
    receiptFreshnessMs: 900_000,
    jumpAuthoritySummary: {
      primaryJumpId: "jump-primary-01",
      primaryJumpLabel: "主跳板",
      primaryReachable: true,
      backupJumpId: "jump-backup-02",
      backupJumpLabel: "备跳板",
      backupReachable: true,
      noDirectFallbackForNonTwAndUnknown: true,
    },
    counts: {
      relayCount: 11,
      residentialCount: 20,
      totalRoles: 31,
      preinstalledBlackBoxCount: 31,
      sharedAddressEndpointCount: 4,
      unknownTelemetryCount: 1,
      lowHeadroomCount: 1,
      jumpBlockedCount: 1,
      backupJumpActiveCount: 1,
    },
    relays,
    residentials,
  };

  assert.equal(isSanitizedFleetPayloadSafe(fleet), true);
  assert.equal(isSanitizedFleetPayloadSafe({ leak: "198.51.100.10" }), false);
  assert.equal(isSanitizedFleetPayloadSafe({ leak: "customer@example.com" }), false);

  // Unknown capacity / customer usage MUST render UNKNOWN label, NEVER "0".
  const r2 = relays[1]!;
  assert.equal(
    formatFleetCapacitySummary(r2.capacity, zh.adminTraffic.fleet.unknownValue),
    zh.adminTraffic.fleet.unknownValue,
  );
  assert.equal(
    formatFleetCustomerAggregateSummary(
      r2.customerAggregate,
      zh.adminTraffic.fleet.unknownValue,
      zh.adminTraffic.fleet.customerUsageFmt,
    ),
    zh.adminTraffic.fleet.unknownValue,
  );

  // Attention items surface R2 (unknown telemetry), R9 (low headroom), and E15 (jump blocked).
  const attention = collectFleetAttentionItems(fleet);
  assert.deepEqual(
    attention.map((item) => item.roleId),
    ["R2", "R9", "E15"],
  );
  assert.deepEqual(attention[0]!.reasons, ["unknown_telemetry"]);
  assert.deepEqual(attention[1]!.reasons, ["low_headroom"]);
  assert.deepEqual(attention[2]!.reasons, ["jump_blocked"]);

  // Verify Chinese & English i18n fleet key parity, explicit null->unknown jump wording, and 4 original tabs.
  assert.deepEqual(
    Object.keys(zh.adminTraffic.fleet).sort(),
    Object.keys(en.adminTraffic.fleet).sort(),
  );
  assert.match(zh.adminTraffic.fleet.jumpPrimaryLabel("Jump-A", null), /未知/);
  assert.match(en.adminTraffic.fleet.jumpPrimaryLabel("Jump-A", null), /unknown/);
  assert.match(zh.adminTraffic.fleet.jumpBackupLabel("Jump-B", null), /未知/);
  assert.match(en.adminTraffic.fleet.jumpBackupLabel("Jump-B", null), /unknown/);
  assert.match(
    zh.adminTraffic.fleet.historicalRecorderSummary(
      zh.adminTraffic.fleet.historicalRuntimeUnknown,
      "2026-12-15 06:00",
      "RECORDER_PROTECTED:synthetic",
      null,
    ),
    /历史运行态未知.*RECORDER_PROTECTED:synthetic/,
  );
  assert.match(
    en.adminTraffic.fleet.historicalRecorderSummary(
      en.adminTraffic.fleet.historicalRuntimeUnknown,
      "2026-12-15 06:00",
      "RECORDER_PROTECTED:synthetic",
      null,
    ),
    /historical runtime unknown.*RECORDER_PROTECTED:synthetic/,
  );
  assert.equal(typeof zh.adminTraffic.subviews.accounts, "string");
  assert.equal(typeof zh.adminTraffic.subviews.nodes, "string");
  assert.equal(typeof zh.adminTraffic.subviews.residentialPool, "string");
  assert.equal(typeof zh.adminTraffic.subviews.exceptions, "string");
});
