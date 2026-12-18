import assert from "node:assert/strict";
import test from "node:test";
import {
  ROUTER_STAGED_AUTO_REFRESH_WINDOW_MS,
  resolveStockSampleRouterWizard,
  routerCloneInstallStatusText,
  routerLiveGuardianSampleStatusText,
  routerRemoteManagementStatusText,
  routerStagedAutoRefreshRemainingMs,
  routerStagedDeliveryStateText,
  routerStagedReadbackText,
  routerStandardSampleStatusText,
  shouldShowLegacyReportedLegsRow,
  shouldShowStandaloneLiveGuardianButton,
  type AdminResidentialPoolExit,
  type AdminResidentialPoolHost,
  type AdminRouterCloneInstallSummary,
  type AdminRouterDelivery,
  type AdminRouterLiveGuardianSampleSummary,
  type AdminRouterRemoteManagementSummary,
  type AdminRouterStagedConfigReadback,
  type AdminRouterStagedDeliverySnapshot,
  type AdminRouterStandardSampleSummary,
  type AdminXuiNode,
} from "../app/lib/admin-traffic-api.ts";

test("routerCloneInstallStatusText renders honest missing-master, blocked, awaiting-trust, and ready states without fabricating readiness", () => {
  assert.equal(routerCloneInstallStatusText(undefined, true), null);

  const missing: AdminRouterCloneInstallSummary = {
    status: "master_image_missing",
    actionAvailable: false,
    missingInput: "sanitized_xr30_master_image_or_runtime_template",
    masterKind: null,
    masterSha256: null,
    independentSixRequiredForPromotion: true,
  };
  const zhMissing = routerCloneInstallStatusText(missing, true);
  const enMissing = routerCloneInstallStatusText(missing, false);
  assert.ok(zhMissing && zhMissing.includes("暂不可用") && zhMissing.includes("母版"));
  assert.ok(enMissing && enMissing.includes("unavailable") && enMissing.includes("sanitized XR30 master"));

  const invalid: AdminRouterCloneInstallSummary = {
    ...missing,
    status: "master_image_invalid",
    missingInput: "router_clone_master_provenance_untrusted",
  };
  assert.ok(routerCloneInstallStatusText(invalid, true)?.includes("已阻断"));
  assert.ok(routerCloneInstallStatusText(invalid, false)?.includes("blocked"));

  const awaiting: AdminRouterCloneInstallSummary = {
    ...missing,
    status: "awaiting_device_trust",
    missingInput: "verified_device_claim_and_3wg_pop",
    masterKind: "xr30_system_image",
    masterSha256: "a".repeat(64),
  };
  assert.ok(routerCloneInstallStatusText(awaiting, true)?.includes("三键持钥证明"));
  assert.ok(routerCloneInstallStatusText(awaiting, false)?.includes("3-WG key PoP"));

  const missingCombo: AdminRouterCloneInstallSummary = {
    ...awaiting,
    status: "ready_for_overlay",
    actionAvailable: false,
    missingInput: "router_stage_combination_bindings_missing",
  };
  assert.ok(routerCloneInstallStatusText(missingCombo, true)?.includes("未配置已审核绑定参数"));
  assert.ok(routerCloneInstallStatusText(missingCombo, false)?.includes("No reviewed node-role/board combination"));

  const ready: AdminRouterCloneInstallSummary = {
    ...awaiting,
    status: "ready_for_overlay",
    actionAvailable: true,
    missingInput: null,
  };
  assert.ok(routerCloneInstallStatusText(ready, true)?.includes("独立六路"));
  assert.ok(routerCloneInstallStatusText(ready, false)?.includes("independent 6/6"));

  assert.equal(routerStagedReadbackText(null, true), null);
  const verifiedRb: AdminRouterStagedConfigReadback = {
    status: "staged_readback_verified",
    stagedOnly: true,
    activated: false,
    isSynthetic: false,
    masterSha256: "b".repeat(64),
    overlaySha256: "c".repeat(64),
    stageBundleSha256: "deadbeef1234" + "0".repeat(52),
    fileCount: 7,
    materializedAt: "2026-12-15T14:30:00.000Z",
    deliveryId: "00000000-0000-0000-0000-000000000001",
    deviceId: "00000000-0000-0000-0000-000000000002",
    generation: 1,
    configurationVersion: "d".repeat(64),
  };
  const zhRb = routerStagedReadbackText(verifiedRb, true);
  const enRb = routerStagedReadbackText(verifiedRb, false);
  assert.equal(zhRb, "本单配置已暂存 · 7 项 · 摘要 deadbeef1234");
  assert.equal(enRb, "Order config staged · 7 files · digest deadbeef1234");
  const mismatchRb: AdminRouterStagedConfigReadback = {
    ...verifiedRb,
    status: "readback_mismatch",
    mismatchReason: "stage_file_digest_mismatch:init.d/wg-roam",
  };
  assert.ok(routerStagedReadbackText(mismatchRb, true)?.includes("回读异常"));
  assert.ok(routerStagedReadbackText(mismatchRb, false)?.includes("mismatch"));

  // Distinguish queued, fetched, local apply verified (not active!), failed/reverted, apply_failed, and no-evidence.
  assert.equal(routerStagedDeliveryStateText(null, null, true), null);
  assert.ok(routerStagedDeliveryStateText(null, verifiedRb, true)?.includes("尚无设备投递"));
  assert.ok(routerStagedDeliveryStateText(null, mismatchRb, true)?.includes("已阻断"));

  const baseDelivery: AdminRouterStagedDeliverySnapshot = {
    status: "queued",
    stageBundleSha256: verifiedRb.stageBundleSha256!,
    masterSha256: verifiedRb.masterSha256,
    overlaySha256: verifiedRb.overlaySha256!,
    queuedAt: "2026-12-15T15:00:00.000Z",
    fetchedAt: null,
    acknowledgedAt: null,
    appliedFileCount: null,
    evidenceOrigin: null,
    capabilityGap: null,
    rolledBack: false,
    failureCode: null,
  };
  assert.ok(routerStagedDeliveryStateText(baseDelivery, verifiedRb, true)?.includes("已入队"));
  assert.ok(routerStagedDeliveryStateText({ ...baseDelivery, status: "fetched" }, verifiedRb, true)?.includes("设备已拉取"));
  const appliedZh = routerStagedDeliveryStateText(
    { ...baseDelivery, status: "applied_local_verified", appliedFileCount: 7, evidenceOrigin: "local_isolated_consumer", capabilityGap: "openwrt_linux_service_lifecycle_unavailable_on_host" },
    verifiedRb,
    true,
  );
  assert.ok(appliedZh && appliedZh.includes("未正式激活") && appliedZh.includes("独立六路") && appliedZh.includes("隔离消费端"));
  assert.ok(routerStagedDeliveryStateText({ ...baseDelivery, status: "failed_reverted", rolledBack: true, failureCode: "injected_fail" }, verifiedRb, true)?.includes("已自动回滚"));
  assert.ok(routerStagedDeliveryStateText({ ...baseDelivery, status: "apply_failed", rolledBack: false }, verifiedRb, true)?.includes("回滚未确认"));

  const linuxProcZh = routerStagedDeliveryStateText(
    {
      ...baseDelivery,
      status: "applied_local_verified",
      evidenceOrigin: "openwrt_host",
      xrayRuntimeProof: {
        status: "verified_linux_proc",
        binaryPath: "/usr/bin/xray",
        configSha256: "e".repeat(64),
        verifiedUdpListeners: ["127.0.0.1:51821", "127.0.0.1:51822", "127.0.0.1:51831", "127.0.0.1:51832"],
        procInodesVerified: true,
        loopbackOnlyValidated: true,
        cleanedUp: true,
        observedAt: "2026-12-15T15:15:00.000Z",
      },
    },
    verifiedRb,
    true,
  );
  assert.ok(linuxProcZh && linuxProcZh.includes("/proc") && linuxProcZh.includes("未激活") && linuxProcZh.includes("4"));
  const macLocalZh = routerStagedDeliveryStateText(
    {
      ...baseDelivery,
      status: "applied_local_verified",
      evidenceOrigin: "local_isolated_consumer",
      xrayRuntimeProof: {
        status: "local_non_linux_config_test_only",
        binaryPath: "/usr/local/bin/xray",
        configSha256: "e".repeat(64),
        verifiedUdpListeners: [],
        procInodesVerified: false,
        loopbackOnlyValidated: true,
        cleanedUp: true,
        observedAt: "2026-12-15T15:15:00.000Z",
      },
    },
    verifiedRb,
    true,
  );
  assert.ok(macLocalZh && macLocalZh.includes("非 XR30 真机 /proc 证明"));

  const sixOkZh = routerStagedDeliveryStateText(
    {
      ...baseDelivery,
      status: "applied_local_verified",
      sixLaneReadback: {
        status: "verified_6_of_6",
        verifiedCount: 6,
        requiredCount: 6,
        verifiedPaths: ["live:R1E1", "live:R2E1", "live:R1E2", "live:R2E2", "daily:R2E1", "daily:R1E1"],
        missingPaths: [],
        requestId: "00000000-0000-0000-0000-000000000099",
        stageBundleSha256: verifiedRb.stageBundleSha256!,
        witnessSource: "independent_receiver",
        verifiedAt: "2026-12-15T16:00:00.000Z",
      },
    },
    verifiedRb,
    true,
  );
  assert.ok(sixOkZh && sixOkZh.includes("6/6") && sixOkZh.includes("未正式激活") && sixOkZh.includes("未计费"));

  const sixIncompleteEn = routerStagedDeliveryStateText(
    {
      ...baseDelivery,
      status: "applied_local_verified",
      sixLaneReadback: {
        status: "incomplete",
        verifiedCount: 5,
        requiredCount: 6,
        verifiedPaths: ["live:R1E1", "live:R2E1", "live:R1E2", "live:R2E2", "daily:R1E1"],
        missingPaths: ["daily:R2E1"],
        requestId: "00000000-0000-0000-0000-000000000099",
        stageBundleSha256: verifiedRb.stageBundleSha256!,
        witnessSource: "independent_receiver",
        verifiedAt: "2026-12-15T16:00:00.000Z",
        failureCode: "router_staged_six_lane_incomplete",
      },
    },
    verifiedRb,
    false,
  );
  assert.ok(sixIncompleteEn && sixIncompleteEn.includes("5/6") && sixIncompleteEn.includes("daily:R2E1") && sixIncompleteEn.includes("not active"));

  // Legacy reportedLegs/6 suppression in claimed non-formal phase when independent sixLaneReadback exists.
  const baseDeliveryView: Pick<AdminRouterDelivery, "deviceAssigned" | "phase" | "activatedAt" | "cloneInstall"> = {
    deviceAssigned: true,
    phase: "claimed",
    activatedAt: null,
    cloneInstall: {
      ...ready,
      stagedDelivery: { ...baseDelivery, status: "applied_local_verified" },
    },
  };
  assert.equal(shouldShowLegacyReportedLegsRow(baseDeliveryView), true);
  assert.equal(
    shouldShowLegacyReportedLegsRow({
      ...baseDeliveryView,
      cloneInstall: {
        ...ready,
        stagedDelivery: {
          ...baseDelivery,
          status: "applied_local_verified",
          sixLaneReadback: {
            status: "verified_6_of_6", verifiedCount: 6, requiredCount: 6,
            verifiedPaths: ["live:R1E1", "live:R2E1", "live:R1E2", "live:R2E2", "daily:R2E1", "daily:R1E1"],
            missingPaths: [], requestId: "00000000-0000-0000-0000-000000000099",
            stageBundleSha256: verifiedRb.stageBundleSha256!, witnessSource: "independent_receiver",
            verifiedAt: "2026-12-15T16:00:00.000Z",
          },
        },
      },
    }),
    false,
  );
  assert.equal(
    shouldShowLegacyReportedLegsRow({
      ...baseDeliveryView,
      cloneInstall: {
        ...ready,
        stagedDelivery: {
          ...baseDelivery,
          status: "applied_local_verified",
          sixLaneReadback: {
            status: "incomplete", verifiedCount: 5, requiredCount: 6,
            verifiedPaths: ["live:R1E1", "live:R2E1", "live:R1E2", "live:R2E2", "daily:R1E1"],
            missingPaths: ["daily:R2E1"], requestId: "00000000-0000-0000-0000-000000000099",
            stageBundleSha256: verifiedRb.stageBundleSha256!, witnessSource: "independent_receiver",
            verifiedAt: "2026-12-15T16:00:00.000Z", failureCode: "router_staged_six_lane_incomplete",
          },
        },
      },
    }),
    false,
  );
  assert.equal(shouldShowLegacyReportedLegsRow({ ...baseDeliveryView, phase: "testing" }), true);
  assert.equal(
    shouldShowLegacyReportedLegsRow({
      ...baseDeliveryView,
      phase: "testing",
      cloneInstall: {
        ...ready,
        stagedDelivery: {
          ...baseDelivery,
          status: "applied_local_verified",
          sixLaneReadback: {
            status: "verified_6_of_6", verifiedCount: 6, requiredCount: 6,
            verifiedPaths: ["live:R1E1", "live:R2E1", "live:R1E2", "live:R2E2", "daily:R2E1", "daily:R1E1"],
            missingPaths: [], requestId: "00000000-0000-0000-0000-000000000099",
            stageBundleSha256: verifiedRb.stageBundleSha256!, witnessSource: "independent_receiver",
            verifiedAt: "2026-12-15T16:00:00.000Z",
          },
        },
      },
    }),
    true,
  );
  assert.equal(shouldShowLegacyReportedLegsRow({ ...baseDeliveryView, phase: "active" }), false);

  // Bounded 180s auto-refresh anchored to stable queuedAt across queued -> fetched -> applied_local_verified -> sixLaneReadback.
  const qMs = Date.parse("2026-12-15T15:00:00.000Z");
  assert.equal(routerStagedAutoRefreshRemainingMs(baseDelivery, qMs + 30_000), ROUTER_STAGED_AUTO_REFRESH_WINDOW_MS - 30_000);
  assert.equal(
    routerStagedAutoRefreshRemainingMs({ ...baseDelivery, status: "applied_local_verified" }, qMs + 60_000),
    ROUTER_STAGED_AUTO_REFRESH_WINDOW_MS - 60_000,
  );
  assert.equal(routerStagedAutoRefreshRemainingMs({ ...baseDelivery, status: "applied_local_verified" }, qMs + 180_000), 0);
  assert.equal(
    routerStagedAutoRefreshRemainingMs(
      {
        ...baseDelivery,
        status: "applied_local_verified",
        sixLaneReadback: {
          status: "verified_6_of_6", verifiedCount: 6, requiredCount: 6,
          verifiedPaths: ["live:R1E1", "live:R2E1", "live:R1E2", "live:R2E2", "daily:R2E1", "daily:R1E1"],
          missingPaths: [], requestId: "00000000-0000-0000-0000-000000000099",
          stageBundleSha256: verifiedRb.stageBundleSha256!, witnessSource: "independent_receiver",
          verifiedAt: "2026-12-15T15:01:00.000Z",
        },
      },
      qMs + 65_000,
    ),
    0,
  );
  assert.equal(
    routerStagedAutoRefreshRemainingMs(
      {
        ...baseDelivery,
        status: "applied_local_verified",
        sixLaneReadback: {
          status: "incomplete", verifiedCount: 5, requiredCount: 6,
          verifiedPaths: ["live:R1E1", "live:R2E1", "live:R1E2", "live:R2E2", "daily:R1E1"],
          missingPaths: ["daily:R2E1"], requestId: "00000000-0000-0000-0000-000000000099",
          stageBundleSha256: verifiedRb.stageBundleSha256!, witnessSource: "independent_receiver",
          verifiedAt: "2026-12-15T15:01:00.000Z", failureCode: "router_staged_six_lane_incomplete",
        },
      },
      qMs + 65_000,
    ),
    0,
  );
  assert.equal(routerStagedAutoRefreshRemainingMs({ ...baseDelivery, status: "failed_reverted", rolledBack: true }, qMs + 10_000), 0);
  assert.equal(routerStagedAutoRefreshRemainingMs({ ...baseDelivery, queuedAt: "not-a-timestamp" }, qMs + 10_000), 0);

  // Remote LuCI (Tailscale + native WireGuard status) display stays honest: missing packages => not ready;
  // verified components => staged-only & still not remote-ready until separate local + owner tailnet proof.
  assert.equal(routerRemoteManagementStatusText(null, true), null);
  const missingRm: AdminRouterRemoteManagementSummary = {
    status: "missing_native_components",
    remoteReady: false,
    componentMatrixProven: false,
    masterOverlayEligible: false,
    bundledInCustomerOrderDelivery: false,
    localDaemonAndLuciRuntimeProven: false,
    ownerAuthAndTailnetReachabilityProven: false,
    missingRequiredComponents: ["tailscaled", "luci_app_tailscale", "luci_proto_wireguard"],
    tailscaleLuciInstalled: false,
    wireguardLuciInstalled: false,
    tailscaleZhCnInstalled: false,
    wireguardZhCnInstalled: false,
    wireguardInterfaces: ["wg0", "wg1", "wg_probe"],
  };
  const missingRmZh = routerRemoteManagementStatusText(missingRm, true);
  const missingRmEn = routerRemoteManagementStatusText(missingRm, false);
  assert.ok(missingRmZh && missingRmZh.includes("未就绪") && missingRmZh.includes("tailscaled") && missingRmZh.includes("不影响基础配置暂存"));
  assert.ok(missingRmEn && missingRmEn.includes("not ready") && missingRmEn.includes("luci_app_tailscale"));

  const eligibleRmNoZh: AdminRouterRemoteManagementSummary = {
    status: "components_verified_pending_owner_auth_and_reachability",
    remoteReady: false,
    componentMatrixProven: true,
    masterOverlayEligible: true,
    bundledInCustomerOrderDelivery: false,
    localDaemonAndLuciRuntimeProven: false,
    ownerAuthAndTailnetReachabilityProven: false,
    missingRequiredComponents: [],
    tailscaleLuciInstalled: true,
    wireguardLuciInstalled: true,
    tailscaleZhCnInstalled: false,
    wireguardZhCnInstalled: false,
    wireguardInterfaces: ["wg0", "wg1", "wg_probe"],
  };
  const stagedRmZh = routerRemoteManagementStatusText(eligibleRmNoZh, true);
  const stagedRmEn = routerRemoteManagementStatusText(eligibleRmNoZh, false);
  assert.ok(stagedRmZh && stagedRmZh.includes("wg0/wg1/wg_probe") && stagedRmZh.includes("未随客户订单下发") && stagedRmZh.includes("仍未就绪") && !stagedRmZh.includes("中文语言包"));
  assert.ok(stagedRmEn && stagedRmEn.includes("VPN -> Tailscale") && stagedRmEn.includes("wg0/wg1/wg_probe") && stagedRmEn.includes("not in customer order delivery") && stagedRmEn.includes("not ready") && !stagedRmEn.includes("zh-cn"));

  // Standard persistent sample summary stays honest: distinguishes device-reported persistence
  // from verified physical reboot, surfaces pending unproved/unauthorized items, and separates formal activation.
  assert.equal(routerStandardSampleStatusText(null, true), null);
  const pendingSecretsStd: AdminRouterStandardSampleSummary = {
    profileEnabled: true,
    status: "applied_pending_local_secrets",
    stagedOnly: true,
    activated: false,
    independentSixRequiredForActivation: true,
    supplementBundleSha256: "a".repeat(64),
    orderBindingCommitment: "b".repeat(64),
    fileCount: 14,
    bootAutonomousWithoutMac: false,
    protectedTailscaleAndNftUntouched: true,
    pendingLocalSecretFunctions: ["5.1_wg_private_keys_and_live_boot", "5.7_alert_webhook_inert", "5.8_passwall2_global_selection_pending"],
    enabledOwnedServices: [],
    failureCode: null,
  };
  const pendingStdZh = routerStandardSampleStatusText(pendingSecretsStd, true);
  assert.ok(
    pendingStdZh &&
      pendingStdZh.includes("设备自报落盘") &&
      pendingStdZh.includes("未完成实机断电重启验证") &&
      pendingStdZh.includes("5.1_wg_private_keys_and_live_boot") &&
      pendingStdZh.includes("未正式激活"),
  );
  const durableSample: AdminRouterStandardSampleSummary = {
    ...pendingSecretsStd,
    status: "applied_durable_ready_pending_independent_six",
    bootAutonomousWithoutMac: true,
    pendingLocalSecretFunctions: [
      "5.7_alert_authorization_pending",
      "5.8_passwall2_global_selection_pending",
      "5.10_recorder_authorization_pending",
    ],
    enabledOwnedServices: ["sing-box-live", "wg-roam"],
  };
  const durableStdZh = routerStandardSampleStatusText(durableSample, true);
  const durableStdEn = routerStandardSampleStatusText(durableSample, false);
  assert.ok(
    durableStdZh &&
      durableStdZh.includes("设备自报持久化回执") &&
      durableStdZh.includes("未完成实机断电重启验证") &&
      durableStdZh.includes("5.8_passwall2_global_selection_pending") &&
      durableStdZh.includes("未正式激活") &&
      !durableStdZh.includes("持久化已核验"),
  );
  assert.ok(
    durableStdEn &&
      durableStdEn.includes("Device-reported standard persistence") &&
      durableStdEn.includes("physical reboot unverified") &&
      durableStdEn.includes("5.8_passwall2_global_selection_pending") &&
      durableStdEn.includes("not formally active"),
  );

  // Scoped stock-sample wizard options: ONLY active when noRemoteWrites + sealed scope + router_wg_live;
  // exposes exact evidence-only disabled R1/R2 & WG-only E2 without faking isEnabled/routingEvidence,
  // enables submit ONLY for exact [R1, R2, E1, E2] order, and blocks wrong order or normal/prod mode.
  const mkNode = (id: number, code: string, ip: string): AdminXuiNode => ({
    id,
    code,
    label: `Stock ${code}`,
    relayIp: ip,
    maskedBaseUrl: `https://${code}.stock-evidence.invalid/pan***`,
    billingMultiplier: 2,
    isEnabled: false,
    bindingCount: 0,
    lastSyncedAt: null,
    lastSyncStatus: "never",
    lastSyncError: null,
    routingEvidence: "never",
    createdAt: "2026-12-16T03:00:00.000Z",
    updatedAt: "2026-12-16T03:00:00.000Z",
  });
  const mkExit = (
    id: number,
    hostId: number,
    hostLabel: string,
    exitClass: "proxy" | "wg_carrier",
    protocol: "vless" | "freedom_redirect",
    ip: string,
    port: number,
  ): AdminResidentialPoolExit => ({
    id,
    exitKey: exitClass === "wg_carrier" ? `${ip}:wg` : `${ip}:${port}`,
    hostId,
    hostLabel,
    label: `Exit ${id}`,
    region: hostId === 10 ? "US" : "TW",
    isp: "SynISP",
    exitClass,
    protocol,
    connectHost: ip,
    connectPort: port,
    egressIp: ip,
    egressEvidenceAt: null,
    cipherOrFlow: null,
    hasCredentials: false,
    maskedEndpoint: `${protocol}://${ip}:${port}`,
    allocationMode: "exclusive",
    maxAccounts: 1,
    purityStatus: "clean",
    purityNote: null,
    healthStatus: "untested",
    consecutiveFailures: 0,
    lastLatencyMs: null,
    lastProbeNodeCode: null,
    lastProbeMode: null,
    lastProbeError: null,
    lastProbedAt: null,
    upstreamExpiresAt: null,
    note: null,
    activePrimaryAccounts: [],
    activeBackupAccounts: [],
    nodeMounts: [],
    monthlyUsed2xBytes: 0,
    monthlyUsedRawBytes: 0,
    isAssignable: exitClass === "proxy",
    unassignableReason: exitClass === "wg_carrier" ? "WG 软路由专网载体" : null,
    updatedAt: "2026-12-16T03:00:00.000Z",
  });
  const r1 = mkNode(11, "r1-ev", "192.0.2.151");
  const r2 = mkNode(12, "r2-ev", "192.0.2.152");
  const e1Daily = mkExit(21, 10, "E1", "proxy", "vless", "198.51.100.51", 51828);
  const e1Wg = mkExit(22, 10, "E1", "wg_carrier", "freedom_redirect", "198.51.100.51", 51820);
  const e2WgOnly = mkExit(31, 20, "E2", "wg_carrier", "freedom_redirect", "203.0.113.52", 51820);
  const hosts: readonly AdminResidentialPoolHost[] = [
    {
      id: 10, hostKey: "host-e1", label: "E1", region: "US", isp: "SynISP", primaryIp: "198.51.100.51",
      sourceType: "managed_host", monthlyCapBytes: 0, monthlyUsed2xBytes: 0, monthlyUsedRawBytes: 0,
      billingResetDay: 1, vendorName: null, monthlyCostNote: null, upstreamExpiresAt: null,
      daysUntilExpiry: null, isExpiringSoonWithActiveUsers: false, isIdleCandidate: true,
      note: null, exits: [e1Daily, e1Wg], updatedAt: "2026-12-16T03:00:00.000Z",
    },
    {
      id: 20, hostKey: "host-e2", label: "E2", region: "TW", isp: "SynTW", primaryIp: "203.0.113.52",
      sourceType: "managed_host", monthlyCapBytes: 0, monthlyUsed2xBytes: 0, monthlyUsedRawBytes: 0,
      billingResetDay: 1, vendorName: null, monthlyCostNote: null, upstreamExpiresAt: null,
      daysUntilExpiry: null, isExpiringSoonWithActiveUsers: false, isIdleCandidate: true,
      note: null, exits: [e2WgOnly], updatedAt: "2026-12-16T03:00:00.000Z",
    },
  ];
  const scope = { r1NodeId: 11, r2NodeId: 12, e1ExitId: 21, e2ExitId: 31 };

  // Without sealed scope or when noRemoteWrites=false, disabled nodes & WG-only E2 stay hidden and blocked!
  const normalRes = resolveStockSampleRouterWizard({
    noRemoteWrites: false,
    stockSampleWizardScope: scope,
    nodes: [r1, r2],
    hosts,
    exits: [e1Daily, e1Wg, e2WgOnly],
    baseRouterExits: [e1Daily],
    baseRouterNodes: [],
    preset: "router_wg_live",
    mode: "new_account",
    exitSource: "pool",
    routerRelayIds: [11, 12],
    primaryExitId: 21,
    standbyExitId: 31,
  });
  assert.equal(normalRes.activeScope, null);
  assert.equal(normalRes.routerNodes.length, 0);
  assert.equal(normalRes.standbyExits.length, 1);
  assert.equal(normalRes.isExactSampleSelection, false);

  // With sealed scope + noRemoteWrites + exact [R1, R2, E1, E2 WG-only]: selectable with honest disabled state & clear label!
  const sampleMatch = resolveStockSampleRouterWizard({
    noRemoteWrites: true,
    stockSampleWizardScope: scope,
    nodes: [r1, r2],
    hosts,
    exits: [e1Daily, e1Wg, e2WgOnly],
    baseRouterExits: [e1Daily],
    baseRouterNodes: [],
    preset: "router_wg_live",
    mode: "new_account",
    exitSource: "pool",
    routerRelayIds: [11, 12],
    primaryExitId: 21,
    standbyExitId: 31,
  });
  assert.deepEqual(sampleMatch.routerNodes.map((n) => n.id), [11, 12]);
  assert.ok(sampleMatch.routerNodes.every((n) => n.isEnabled === false && n.routingEvidence === "never"));
  assert.deepEqual(sampleMatch.standbyExits.map((e) => e.id), [21, 31]);
  assert.equal(sampleMatch.isSampleRelayNode(11), true);
  assert.equal(sampleMatch.isSampleStandbyExit(31), true);
  assert.equal(sampleMatch.isExactSampleSelection, true);
  assert.equal(sampleMatch.sampleBadgeLabel(true), "仅样机、待现场回读");

  // Swapped relay order [R2, R1] MUST NOT satisfy isExactSampleSelection!
  const swappedOrder = resolveStockSampleRouterWizard({
    noRemoteWrites: true,
    stockSampleWizardScope: scope,
    nodes: [r1, r2],
    hosts,
    exits: [e1Daily, e1Wg, e2WgOnly],
    baseRouterExits: [e1Daily],
    baseRouterNodes: [],
    preset: "router_wg_live",
    mode: "new_account",
    exitSource: "pool",
    routerRelayIds: [12, 11],
    primaryExitId: 21,
    standbyExitId: 31,
  });
  assert.equal(swappedOrder.isExactSampleSelection, false);

  // Non-router preset MUST NOT expose disabled sample nodes or WG-only E2!
  const dailyPreset = resolveStockSampleRouterWizard({
    noRemoteWrites: true,
    stockSampleWizardScope: scope,
    nodes: [r1, r2],
    hosts,
    exits: [e1Daily, e1Wg, e2WgOnly],
    baseRouterExits: [e1Daily],
    baseRouterNodes: [],
    preset: "daily_ai",
    mode: "new_account",
    exitSource: "pool",
    routerRelayIds: [11, 12],
    primaryExitId: 21,
    standbyExitId: 31,
  });
  assert.equal(dailyPreset.activeScope, null);
  assert.equal(dailyPreset.routerNodes.length, 0);
  assert.equal(dailyPreset.isExactSampleSelection, false);
});

test("routerLiveGuardianSampleStatusText renders honest 1->5 readback, UNKNOWN 20-col exit status, and isolated unstarted menu port", () => {
  assert.equal(routerLiveGuardianSampleStatusText(undefined, true), null);
  const ready: AdminRouterLiveGuardianSampleSummary = {
    enabled: true,
    entrypoint: "bin/onboard_vip_customer.py",
    clientId: "xr30_acct_7",
    actionAvailable: true,
    status: "ready_for_local_onboard",
    workspaceRegistered: false,
    workspaceFileCount: 0,
    sandboxL1L4Verified: false,
    vipDiagUsesEnvHome: false,
    exit20ColStatus: "unknown_not_enabled",
    packetLossDisplay: "UNKNOWN",
    networkHealthDisplay: "UNKNOWN",
    billingAvailable: false,
    feishuGroupBindAndMenu: "pending_not_executed",
    isolatedMenuPort: 18899,
    localMenuServiceStarted: false,
    remoteActionsExecuted: false,
    steps: [],
    executedAtCst: null,
  };
  const zhReady = routerLiveGuardianSampleStatusText(ready, true);
  assert.ok(zhReady && zhReady.includes("bin/onboard_vip_customer.py") && zhReady.includes("18899") && zhReady.includes("未启动"));

  const donePending: AdminRouterLiveGuardianSampleSummary = {
    ...ready,
    status: "local_onboard_completed_with_pending_steps",
    workspaceRegistered: true,
    workspaceFileCount: 6,
    sandboxL1L4Verified: true,
    vipDiagUsesEnvHome: true,
    steps: [
      { step: 1, id: "gen_keys", status: "skipped_existing", reason: "device_local_keys_already_provisioned", remoteExecuted: false },
      { step: 2, id: "deploy_exit", status: "pending", reason: "wg_skipped_existing_exit_20col_not_enabled", remoteExecuted: false },
      { step: 3, id: "deploy_relay", status: "skipped_existing", reason: "verified_existing_relay_identities", remoteExecuted: false },
      { step: 4, id: "deploy_router", status: "pending", reason: "awaiting_device_staged_apply_remote_disabled", remoteExecuted: false },
      { step: 5, id: "onboard_workspace", status: "completed_local", reason: "workspace_and_isolated_config_ready", remoteExecuted: false },
    ],
    executedAtCst: "2026-12-16 08:30:00",
  };
  const zhDone = routerLiveGuardianSampleStatusText(donePending, true);
  const enDone = routerLiveGuardianSampleStatusText(donePending, false);
  assert.ok(zhDone && zhDone.includes("6/6") && zhDone.includes("UNKNOWN") && zhDone.includes("2:pending") && zhDone.includes("5:completed_local") && zhDone.includes("未启动"));
  assert.ok(enDone && enDone.includes("UNKNOWN") && enDone.includes("port 18899 stopped"));

  // Single-button consolidation: hide standalone Live-Guardian button whenever stage_master_config already drives it.
  assert.equal(shouldShowStandaloneLiveGuardianButton(true, ready), false);
  assert.equal(shouldShowStandaloneLiveGuardianButton(false, ready), true);

  // Read-only adopted authoritative existing tenant with 5-source blackbox archive & conflict fail-closed text.
  const adoptedFsx: AdminRouterLiveGuardianSampleSummary = {
    ...donePending,
    clientId: "xr30-fsx",
    bindingMode: "adopted_existing_readonly",
    adoptedExistingWithoutReceipt: true,
    archiveDirReady: true,
    blackboxArchiveStatus: "trusted_archive_present",
    blackboxArchiveDates: ["2026-12-16"],
    blackboxArchiveRoles: ["XR30", "E1", "E2", "R1", "R2"],
    feishuGroupBindAndMenu: "bound_existing_readonly_verified",
  };
  const zhAdopted = routerLiveGuardianSampleStatusText(adoptedFsx, true);
  assert.ok(
    zhAdopted &&
      zhAdopted.includes("xr30-fsx") &&
      zhAdopted.includes("只读认领既有权威客服") &&
      zhAdopted.includes("XR30/E1/E2/R1/R2") &&
      zhAdopted.includes("既有飞书群绑定已核(未发消息)") &&
      zhAdopted.includes("未启动"),
  );

  const conflictSummary: AdminRouterLiveGuardianSampleSummary = {
    ...ready,
    clientId: "xr30-fsx",
    actionAvailable: false,
    status: "readback_mismatch",
    mismatchReason: "binding_delivery_or_generation_mismatch",
    bindingConflictCode: "live_guardian_binding_scope_mismatch",
  };
  const zhConflict = routerLiveGuardianSampleStatusText(conflictSummary, true);
  assert.ok(zhConflict && zhConflict.includes("live_guardian_binding_scope_mismatch") && zhConflict.includes("已拒写"));
});
