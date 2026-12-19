import { useEffect, useRef, useState } from "react";
import {
  bindStage2OrderResources,
  canOfferAssignDeviceAutoStageContinuation,
  changeAdminRouterDelivery,
  continueStage3OrderDelivery,
  getAdminTrafficOverview,
  reissueStage2OrderClaimCode,
  retryStage2OrderPostClaimSync,
  routerAutoStageContinuationText,
  routerCloneInstallStatusText,
  routerFnosDeployUnitStatusText,
  routerLiveGuardianSampleStatusText,
  routerRemoteManagementStatusText,
  routerStagedAutoRefreshRemainingMs,
  routerStagedDeliveryStateText,
  routerStagedReadbackText,
  routerStandardSampleStatusText,
  shouldShowLegacyReportedLegsRow,
  shouldShowStandaloneLiveGuardianButton,
  type AdminFeishuAppPoolItem,
  type AdminRouterDelivery,
  type AdminRouterDeliveryAction,
  type AdminXr30DeviceInventoryItem,
} from "../../lib/admin-traffic-api";

const copy = {
  zh:{
    title:"设备交付",unavailable:"可信设备与线路执行端未连接",commitment:"设备配对承诺（SHA-256）",
    reported:"设备上报",independent:"独立回读待验",preflight:"设备已回读领取版本",isolated:"隔离挑战通过，未正式启用",executionUnavailable:"六路执行端未连接",
    resumePending:"继续原操作",waiting:"提交中…",failed:"操作未获确认",
    phase:{staged:"待配对",assigned:"待设备领取",claimed:"待限时验收",trial_starting:"验收权限待核",testing:"限时验收中",
      trial_closing:"关停与末账待核",awaiting_signoff:"已关停，待签收",activating:"正式启用待核",active:"已正式启用",
      stopping:"停用回读待核",stopped:"已停用",resuming:"复机待核",frozen:"待人工对账"},
    action:{assign_device:"允许配对",revoke_device:"撤销配对",trial_start:"开始限时验收",trial_close:"结束验收",
      activate:"签收并启用",stop:"停用",resume:"复机",stage_master_config:"按母版生成本单配置",
      stage_master_config_with_guardian:"按母版生成本单配置并关联客服工作区",
      provision_live_guardian_sample:"本地开户 Live-Guardian 样机 (1→5)"},
    refreshReadback:"刷新设备回读",
    fnosUnitPath:"相对路径",
    fnosUnitSha:"文件SHA-256",
    autoStageOptIn:"配对后自动续接：设备完成三钥持钥证明后自动生成并入队 7+15 配置及本地 Live-Guardian 工作区（默认关闭，不自动激活、不计费）",
  },
  en:{
    title:"Device handoff",unavailable:"Trusted device and relay executors are unavailable",commitment:"Device pairing commitment (SHA-256)",
    reported:"Device reported",independent:"Independent verification pending",preflight:"Device acknowledged the claimed version",isolated:"Isolated paths verified; service is not active",executionUnavailable:"The six-leg executor is unavailable",
    resumePending:"Continue the same operation",waiting:"Submitting…",failed:"Operation unconfirmed",
    phase:{staged:"Awaiting pairing",assigned:"Awaiting device claim",claimed:"Awaiting trial",trial_starting:"Trial authorization pending",testing:"Trial in progress",
      trial_closing:"Closure and final counters pending",awaiting_signoff:"Closed, awaiting sign-off",activating:"Activation pending",active:"Activated",
      stopping:"Stop verification pending",stopped:"Stopped",resuming:"Resume verification pending",frozen:"Requires reconciliation"},
    action:{assign_device:"Allow pairing",revoke_device:"Revoke pairing",trial_start:"Start limited trial",trial_close:"End trial",
      activate:"Sign off and activate",stop:"Stop",resume:"Resume",stage_master_config:"Stage order config from master",
      stage_master_config_with_guardian:"Stage order config & sync Live-Guardian workspace",
      provision_live_guardian_sample:"Local onboard Live-Guardian sample (1->5)"},
    refreshReadback:"Refresh device readback",
    fnosUnitPath:"Relative path",
    fnosUnitSha:"File SHA-256",
    autoStageOptIn:"Auto-continue after pairing: after device 3-key PoP, automatically stage/queue 7+15 configs and sync local Live-Guardian workspace (off by default; no activation or billing)",
  },
} as const;

const actions: Partial<Record<AdminRouterDelivery["phase"], readonly AdminRouterDeliveryAction[]>> = {
  staged:["assign_device"],assigned:["revoke_device"],claimed:["activate","trial_start","revoke_device"],
  testing:["trial_close"],awaiting_signoff:["activate","revoke_device"],active:["stop"],stopped:["resume","revoke_device"],
};

export function routerDeliveryPhaseLabel(phase: AdminRouterDelivery["phase"], chinese: boolean): string {
  return copy[chinese ? "zh" : "en"].phase[phase];
}

export function RouterDeliveryControls({
  accountId,
  delivery,
  csrfToken,
  available,
  canExecute,
  noRemoteWrites = false,
  chinese,
  onUpdated,
  xr30DeviceInventory = [],
  feishuAppPool = [],
  oneTimeClaimCommand = null,
  onOneTimeClaimCommand,
  onPoolsUpdated,
}: {
  readonly accountId: number;
  readonly delivery: AdminRouterDelivery;
  readonly csrfToken: string | null;
  readonly available: boolean;
  readonly canExecute: boolean;
  readonly noRemoteWrites?: boolean;
  readonly chinese: boolean;
  readonly onUpdated: (delivery: AdminRouterDelivery) => void;
  readonly xr30DeviceInventory?: readonly AdminXr30DeviceInventoryItem[];
  readonly feishuAppPool?: readonly AdminFeishuAppPoolItem[];
  readonly oneTimeClaimCommand?: string | null;
  readonly onOneTimeClaimCommand?: (command: string | null) => void;
  readonly onPoolsUpdated?: (pools: {
    readonly xr30DeviceInventory: readonly AdminXr30DeviceInventoryItem[];
    readonly feishuAppPool: readonly AdminFeishuAppPoolItem[];
  }) => void;
}) {
  const strings = copy[chinese ? "zh" : "en"];
  const s2 = delivery.stage2Delivery ?? null;
  const cloneStatusText = routerCloneInstallStatusText(delivery.cloneInstall, chinese);
  const stagedReadbackText = routerStagedReadbackText(delivery.cloneInstall?.stagedReadback, chinese);
  const remoteMgmtText = routerRemoteManagementStatusText(delivery.cloneInstall?.remoteManagement, chinese);
  const standardSampleText = routerStandardSampleStatusText(delivery.cloneInstall?.standardSample, chinese);
  const liveGuardianSampleText = routerLiveGuardianSampleStatusText(delivery.liveGuardianSample, chinese);
  const fnosDeployUnit = delivery.liveGuardianSample?.fnosDeployUnit ?? null;
  const fnosDeployUnitText = routerFnosDeployUnitStatusText(fnosDeployUnit, chinese);
  const autoStageContinuationText = routerAutoStageContinuationText(delivery.autoStageContinuation, chinese);
  const canProvisionLiveGuardianSample = delivery.liveGuardianSample?.actionAvailable === true;
  const stagedDelivery = delivery.cloneInstall?.stagedDelivery ?? null;
  const stagedDeliveryText = routerStagedDeliveryStateText(stagedDelivery, delivery.cloneInstall?.stagedReadback, chinese);
  const showLegacyReportedRow = shouldShowLegacyReportedLegsRow(delivery);
  const canStageFromMaster = available && delivery.cloneInstall?.status === "ready_for_overlay" && delivery.cloneInstall.actionAvailable;
  const showStandaloneLiveGuardian = shouldShowStandaloneLiveGuardianButton(canStageFromMaster, delivery.liveGuardianSample);
  const stageMasterButtonLabel = delivery.liveGuardianSample?.enabled
    ? strings.action.stage_master_config_with_guardian
    : strings.action.stage_master_config;
  const [commitment,setCommitment] = useState("");
  const [autoStageAfterPairing,setAutoStageAfterPairing] = useState(false);
  const [bindDeviceId, setBindDeviceId] = useState("");
  const [bindFeishuAppSha, setBindFeishuAppSha] = useState("");
  const [copiedClaim, setCopiedClaim] = useState(false);
  const [localClaimCmd, setLocalClaimCmd] = useState<string | null>(null);
  const [stage2ActionNotice, setStage2ActionNotice] = useState<string | null>(null);
  const [busy,setBusy] = useState(false);
  const [refreshing,setRefreshing] = useState(false);
  const [failed,setFailed] = useState(false);
  const s2DeployConfirmed =
    s2 !== null &&
    (s2.deployStatus === "installed_verified_on_fnos_disk" ||
      s2.deployStatus === "idempotent_already_installed");
  const effectiveClaimCmd = s2DeployConfirmed ? (oneTimeClaimCommand ?? localClaimCmd) : null;
  const mountedRef = useRef(true);
  const inFlightRef = useRef(false);
  const onUpdatedRef = useRef(onUpdated);
  onUpdatedRef.current = onUpdated;

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  async function refreshDeliverySnapshot(
    signal?: AbortSignal,
    isActive?: () => boolean,
    opts?: { readonly syncFnosReceipt?: boolean },
  ) {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    setRefreshing(true);
    try {
      if (
        opts?.syncFnosReceipt &&
        csrfToken &&
        s2 !== null &&
        (s2.claimStatus === "awaiting_group_claim" ||
          (s2.claimStatus === "active_bound" && (s2.groupMenuStatus !== "synced" || !s2.receiptSyncedAt)))
      ) {
        try {
          const synced = await retryStage2OrderPostClaimSync(csrfToken, accountId);
          if (!mountedRef.current || signal?.aborted || (isActive && !isActive())) return;
          if (synced.stage2Delivery.claimStatus === "active_bound") {
            setLocalClaimCmd(null);
            onOneTimeClaimCommand?.(null);
            setStage2ActionNotice(null);
          }
          onUpdatedRef.current(synced.delivery);
        } catch {
          // Fall through to Auth overview refresh; never fabricate bound status on error.
        }
      }
      const overview = await getAdminTrafficOverview(signal);
      if (!mountedRef.current || signal?.aborted || (isActive && !isActive())) return;
      const updated = overview.accounts.find((item) => item.id === accountId)?.routerDelivery;
      if (updated) {
        if (updated.stage2Delivery?.claimStatus === "active_bound") {
          setLocalClaimCmd(null);
          onOneTimeClaimCommand?.(null);
        }
        onUpdatedRef.current(updated);
      }
    } catch {
      // Keep last confirmed snapshot on transient refresh errors; never fabricate status.
    } finally {
      inFlightRef.current = false;
      if (mountedRef.current) setRefreshing(false);
    }
  }

  const stagedStatus = stagedDelivery?.status ?? null;
  const stagedQueuedAt = stagedDelivery?.queuedAt ?? null;
  const hasSixLaneResult = Boolean(stagedDelivery?.sixLaneReadback);
  const autoProg = s2?.stage3Continuation ?? null;
  const autoProgActive =
    autoProg?.autoProgressionEnabled === true &&
    delivery.phase !== "awaiting_signoff" &&
    delivery.phase !== "active" &&
    delivery.phase !== "stopped" &&
    delivery.phase !== "frozen" &&
    autoProg.status !== "closed_incomplete";

  useEffect(() => {
    if (!autoProgActive) return;
    const controller = new AbortController();
    let active = true;
    const pollTimer = window.setInterval(() => {
      if (!active) return;
      void refreshDeliverySnapshot(controller.signal, () => active);
    }, 2_000);
    return () => {
      active = false;
      window.clearInterval(pollTimer);
      controller.abort();
    };
  }, [accountId, autoProgActive, delivery.phase, autoProg?.stage, autoProg?.status]);

  useEffect(() => {
    if (!stagedDelivery || autoProgActive) return;
    const remainingMs = routerStagedAutoRefreshRemainingMs(stagedDelivery);
    if (remainingMs <= 0) return;
    const controller = new AbortController();
    let active = true;
    const pollTimer = window.setInterval(() => {
      if (!active) return;
      if (routerStagedAutoRefreshRemainingMs(stagedDelivery) <= 0) {
        active = false;
        window.clearInterval(pollTimer);
        controller.abort();
        return;
      }
      void refreshDeliverySnapshot(controller.signal, () => active);
    }, 5_000);
    const stopTimer = window.setTimeout(() => {
      active = false;
      window.clearInterval(pollTimer);
      controller.abort();
    }, remainingMs);
    return () => {
      active = false;
      window.clearInterval(pollTimer);
      window.clearTimeout(stopTimer);
      controller.abort();
    };
  }, [accountId, stagedStatus, stagedQueuedAt, hasSixLaneResult]);
  const pending = delivery.pendingOperation;
  const isolated = (delivery.isolatedVerifiedLegs ?? 0) > 0;
  const availableActions = (pending ? [pending.command] : actions[delivery.phase] ?? []).filter((action) =>
    (canExecute && !(isolated && action === "trial_start")) || action === "assign_device" || action === "revoke_device");
  const trimmedCommitment = commitment.trim();
  const hasValidCommitment = /^[a-f0-9]{64}$/.test(trimmedCommitment);
  const canOptInAutoStage =
    availableActions.includes("assign_device") &&
    canOfferAssignDeviceAutoStageContinuation({
      noRemoteWrites,
      available,
      delivery,
      commitment: trimmedCommitment,
    });

  useEffect(() => {
    setCommitment("");
    setAutoStageAfterPairing(false);
  }, [accountId, delivery.deliveryId, delivery.configurationVersion]);

  useEffect(() => {
    if (!canOptInAutoStage) {
      setAutoStageAfterPairing(false);
    }
  }, [canOptInAutoStage]);

  async function submit(action: AdminRouterDeliveryAction) {
    if (!csrfToken || busy) return;
    setBusy(true);
    setFailed(false);
    try {
      const fields = action === "assign_device"
        ? {
            deviceCommitment: trimmedCommitment,
            ...(canOptInAutoStage && autoStageAfterPairing ? { autoStageAfterPairing: true } : {}),
          }
        : action === "revoke_device"
          ? {}
          : { requestId: pending?.requestId ?? crypto.randomUUID() };
      const result = await changeAdminRouterDelivery(csrfToken, accountId, action, {
        configurationVersion: delivery.configurationVersion,
        ...fields,
      });
      setCommitment("");
      setAutoStageAfterPairing(false);
      onUpdated(result.delivery);
    } catch {
      setFailed(true);
    } finally {
      setBusy(false);
    }
  }

  async function submitStageFromMaster() {
    if (!csrfToken || busy || !canStageFromMaster) return;
    setBusy(true);
    setFailed(false);
    try {
      const result = await changeAdminRouterDelivery(csrfToken, accountId, "stage_master_config", {
        configurationVersion: delivery.configurationVersion,
      });
      onUpdated(result.delivery);
    } catch {
      setFailed(true);
      void refreshDeliverySnapshot();
    } finally {
      setBusy(false);
    }
  }

  async function submitLiveGuardianSampleProvision() {
    if (!csrfToken || busy || !canProvisionLiveGuardianSample) return;
    setBusy(true);
    setFailed(false);
    try {
      const result = await changeAdminRouterDelivery(csrfToken, accountId, "provision_live_guardian_sample", {
        configurationVersion: delivery.configurationVersion,
      });
      onUpdated(result.delivery);
    } catch {
      setFailed(true);
    } finally {
      setBusy(false);
    }
  }

  async function submitStage2BindResources() {
    if (!csrfToken || busy || (!bindDeviceId && !bindFeishuAppSha)) return;
    setBusy(true);
    setFailed(false);
    setStage2ActionNotice(null);
    try {
      const result = await bindStage2OrderResources(csrfToken, accountId, {
        ...(bindDeviceId ? { inventoryDeviceId: bindDeviceId } : {}),
        ...(bindFeishuAppSha ? { feishuAppIdSha256: bindFeishuAppSha } : {}),
      });
      setBindDeviceId("");
      setBindFeishuAppSha("");
      const confirmed =
        result.stage2Delivery.deployStatus === "installed_verified_on_fnos_disk" ||
        result.stage2Delivery.deployStatus === "idempotent_already_installed";
      if (confirmed && result.stage2Delivery.claimStatus === "awaiting_group_claim" && result.stage2OneTimeClaimCommand) {
        setLocalClaimCmd(result.stage2OneTimeClaimCommand);
        onOneTimeClaimCommand?.(result.stage2OneTimeClaimCommand);
        setCopiedClaim(false);
      } else {
        setLocalClaimCmd(null);
        onOneTimeClaimCommand?.(null);
        if (!confirmed && result.stage2Delivery.feishuAppIdSha256 !== null) {
          const reasonSuffix = result.stage2Delivery.deployReason ? ` (${result.stage2Delivery.deployReason})` : "";
          setStage2ActionNotice(
            chinese
              ? `投递未获接收端确认（${result.stage2Delivery.deployStatus}${reasonSuffix}），未展示新认领指令。`
              : `Deploy not confirmed (${result.stage2Delivery.deployStatus}${reasonSuffix}); claim command hidden.`,
          );
        }
      }
      onPoolsUpdated?.({
        xr30DeviceInventory: result.xr30DeviceInventory,
        feishuAppPool: result.feishuAppPool,
      });
      onUpdated(result.delivery);
    } catch {
      setFailed(true);
    } finally {
      setBusy(false);
    }
  }

  async function submitStage2ReissueClaimCode() {
    if (!csrfToken || busy) return;
    setBusy(true);
    setFailed(false);
    setStage2ActionNotice(null);
    try {
      const result = await reissueStage2OrderClaimCode(csrfToken, accountId);
      const confirmed =
        result.stage2Delivery.deployStatus === "installed_verified_on_fnos_disk" ||
        result.stage2Delivery.deployStatus === "idempotent_already_installed";
      if (confirmed && result.stage2Delivery.claimStatus === "awaiting_group_claim" && result.stage2OneTimeClaimCommand) {
        setLocalClaimCmd(result.stage2OneTimeClaimCommand);
        onOneTimeClaimCommand?.(result.stage2OneTimeClaimCommand);
        setCopiedClaim(false);
        setStage2ActionNotice(
          chinese
            ? "新认领码已确认落盘，旧认领码已作废。"
            : "New claim code installed; previous claim code invalidated.",
        );
      } else {
        setLocalClaimCmd(null);
        onOneTimeClaimCommand?.(null);
        setCopiedClaim(false);
        const reasonSuffix = result.stage2Delivery.deployReason ? ` (${result.stage2Delivery.deployReason})` : "";
        setStage2ActionNotice(
          chinese
            ? `重发投递未获接收端确认（${result.stage2Delivery.deployStatus}${reasonSuffix}），未展示新认领指令，不宣称旧码已失效。`
            : `Reissue deploy not confirmed (${result.stage2Delivery.deployStatus}${reasonSuffix}); claim command hidden and previous code invalidation is not asserted.`,
        );
      }
      onUpdated(result.delivery);
    } catch {
      setLocalClaimCmd(null);
      onOneTimeClaimCommand?.(null);
      setFailed(true);
    } finally {
      setBusy(false);
    }
  }

  async function submitStage2RetryPostClaim() {
    if (!csrfToken || busy) return;
    setBusy(true);
    setFailed(false);
    setStage2ActionNotice(null);
    try {
      const result = await retryStage2OrderPostClaimSync(csrfToken, accountId);
      if (result.stage2Delivery.claimStatus === "active_bound") {
        setLocalClaimCmd(null);
        onOneTimeClaimCommand?.(null);
      }
      onUpdated(result.delivery);
    } catch {
      setFailed(true);
    } finally {
      setBusy(false);
    }
  }

  async function submitStage3Continue() {
    if (!csrfToken || busy) return;
    setBusy(true);
    setFailed(false);
    setStage2ActionNotice(null);
    try {
      const result = await continueStage3OrderDelivery(csrfToken, accountId);
      if (result.failureCode) {
        setStage2ActionNotice(
          chinese
            ? `同单续接存在未完成项：${result.failureCode}（已完成项已跳过，未重复创建）。`
            : `Same-order continuation incomplete: ${result.failureCode}.`,
        );
      } else {
        setStage2ActionNotice(
          chinese
            ? `同单续接已执行（执行 ${result.stepsExecuted.length} 项 · 跳过 ${result.stepsSkipped.length} 项 · 独立6路验通待定 · activated: false）。`
            : `Same-order continuation completed (${result.stepsExecuted.length} ran, ${result.stepsSkipped.length} skipped · activated: false).`,
        );
      }
      onUpdated(result.delivery);
    } catch {
      setFailed(true);
    } finally {
      setBusy(false);
    }
  }

  const availableInventoryDevices = xr30DeviceInventory.filter((d) => d.status === "available" && d.assignedAccountId === null);
  const availableFeishuApps = feishuAppPool.filter((a) => a.status === "available" && a.assignedAccountId === null);
  const s2CanBackSelect =
    s2 !== null &&
    ((s2.inventoryDeviceId === null && availableInventoryDevices.length > 0) ||
      (s2.feishuAppIdSha256 === null && s2.claimStatus === "pending_feishu_app" && availableFeishuApps.length > 0));

  return (
    <section className="dash-traffic-router-result" aria-label={strings.title}>
      <p role="status">{strings.phase[delivery.phase]}</p>
      {s2 && (
        <div className="dash-traffic-stage2-box" data-testid={`stage2-delivery-${accountId}`} style={{ border: "1px solid rgba(99, 102, 241, 0.35)", borderRadius: 8, padding: "10px 12px", margin: "8px 0" }}>
          <p role="status" data-testid={`stage2-claim-status-${accountId}`}>
            <strong>{chinese ? "飞书客服群绑定" : "Feishu group claim"}:</strong>{" "}
            {s2.claimStatus === "active_bound"
              ? (chinese ? `已绑定 (active_bound · 租户 ${s2.clientId} · 端口 ${s2.isolatedMenuPort})` : `Active bound (${s2.clientId} · port ${s2.isolatedMenuPort})`)
              : s2.claimStatus === "awaiting_group_claim"
                ? (chinese ? `待入群认领 (awaiting_group_claim · 租户 ${s2.clientId} · 端口 ${s2.isolatedMenuPort} · 告警与AI已静默)` : `Awaiting group claim (${s2.clientId} · port ${s2.isolatedMenuPort})`)
                : (chinese ? `待补选飞书机器人 (pending_feishu_app · 租户 ${s2.clientId} · 端口 ${s2.isolatedMenuPort} · 未启动客服)` : `Pending Feishu bot (${s2.clientId} · port ${s2.isolatedMenuPort})`)}
          </p>
          <p role="status" data-testid={`stage2-deploy-status-${accountId}`}>
            <strong>{chinese ? "自动签名投递" : "Signed fnOS deploy"}:</strong>{" "}
            {s2.deployStatus}
            {!s2DeployConfirmed && s2.deployReason ? ` (${s2.deployReason})` : ""}
            {s2.deployRevision > 0 ? ` · rev=${s2.deployRevision}` : ""}
            {s2.feishuBotName ? ` · ${s2.feishuBotName}` : ""}
          </p>
          <p role="status" data-testid={`stage2-menu-status-${accountId}`}>
            <strong>{chinese ? "群菜单与回执" : "Group menu & receipt"}:</strong>{" "}
            {s2.groupMenuStatus === "synced"
              ? (chinese ? `群底部 3 项菜单已同步 (${s2.groupMenuItemIds.length} 项)` : `3 group menus synced (${s2.groupMenuItemIds.length})`)
              : s2.groupMenuStatus === "pending_retry"
                ? (chinese ? "群已绑定，菜单或回执待重试同步（无需重新认领）" : "Group bound; menu/receipt retry pending")
                : (chinese ? "待群认领后自动同步" : "Pending group claim")}
            {s2.receiptSyncedAt ? (chinese ? " · 回执已同步" : " · Receipt synced") : ""}
          </p>
          <p role="status" data-testid={`stage2-device-status-${accountId}`}>
            <strong>{chinese ? "设备配对与正式启用" : "Device pairing & activation"}:</strong>{" "}
            {s2.inventoryDeviceId
              ? (s2.workerKexPopVerified
                  ? (chinese ? `设备 ${s2.inventoryDeviceId} 已完成配对与 Worker 密钥 PoP` : `Device ${s2.inventoryDeviceId} paired & Worker KEX PoP verified`)
                  : (chinese ? `已预选设备 ${s2.inventoryDeviceId}（待真实配对持钥证明）` : `Pre-selected ${s2.inventoryDeviceId} (awaiting real pairing PoP)`))
              : (chinese ? "未预选 XR30 设备（待补选配对）" : "No XR30 pre-selected (awaiting device)")}
            {" · "}
            {delivery.activatedAt
              ? (chinese ? `已正式启用 (${delivery.activatedAt})` : `Activated (${delivery.activatedAt})`)
              : (chinese ? "未正式启用 · activated: false（不计费）" : "Not activated · activated: false (no billing)")}
          </p>
          <p role="status" data-testid={`stage3-config-wg-${accountId}`}>
            <strong>{chinese ? "配置下发与 WG 对端" : "Config delivery & WG peers"}:</strong>{" "}
            {stagedDelivery
              ? (chinese
                  ? `7+${delivery.cloneInstall?.standardSample?.fileCount ?? 0} (${stagedDelivery.status}${delivery.cloneInstall?.standardSample ? ` · 补充件 ${delivery.cloneInstall.standardSample.status} · 待本地项 ${delivery.cloneInstall.standardSample.pendingLocalSecretFunctions.length}` : ""})`
                  : `7+${delivery.cloneInstall?.standardSample?.fileCount ?? 0} (${stagedDelivery.status} · pending ${delivery.cloneInstall?.standardSample?.pendingLocalSecretFunctions.length ?? 0})`)
              : (chinese ? "待配对后自动生成 7+N（含 worker.json）" : "Pending auto-staging 7+N after pairing")}
            {" · "}
            {chinese ? `代次 G${s2.generation} / key_ver=${s2.workerKeyVersion ?? 1}` : `G${s2.generation} / kv=${s2.workerKeyVersion ?? 1}`}
            {" · "}
            {delivery.phase === "testing" || delivery.phase === "trial_closing" || delivery.phase === "awaiting_signoff"
              ? (chinese ? "WG 3 对端已试跑回读" : "WG 3 peers readback verified")
              : (chinese ? "WG 对端待试跑回读" : "WG peers pending trial_start")}
          </p>
          {delivery.cloneInstall?.standardSample && (
            <p role="status" data-testid={`stage3-local-secrets-${accountId}`}>
              <strong>{chinese ? "按户本地特性落地" : "Per-tenant local features"}:</strong>{" "}
              {delivery.cloneInstall.standardSample.pendingLocalSecretFunctions.length === 0
                ? (chinese
                    ? `待配置项 0（Wi-Fi/告警/PassWall2/采集已全落地：${delivery.cloneInstall.standardSample.enabledOwnedServices.join(", ") || "—"}）`
                    : `0 pending (all ready: ${delivery.cloneInstall.standardSample.enabledOwnedServices.join(", ") || "—"})`)
                : (chinese
                    ? `待配置项 ${delivery.cloneInstall.standardSample.pendingLocalSecretFunctions.length}：${delivery.cloneInstall.standardSample.pendingLocalSecretFunctions.join(", ")}`
                    : `${delivery.cloneInstall.standardSample.pendingLocalSecretFunctions.length} pending: ${delivery.cloneInstall.standardSample.pendingLocalSecretFunctions.join(", ")}`)}
            </p>
          )}
          <p role="status" data-testid={`stage3-four-end-${accountId}`}>
            <strong>{chinese ? "四端分户登记 (R1/R2/E1/E2)" : "4-end registration (R1/R2/E1/E2)"}:</strong>{" "}
            {s2.fourEndRegistration
              ? (s2.fourEndRegistration.status === "registered_all_4"
                  ? (chinese ? `4/4 已登记 (G${s2.fourEndRegistration.generation})` : `4/4 registered (G${s2.fourEndRegistration.generation})`)
                  : (chinese
                      ? `${s2.fourEndRegistration.registeredCount}/4 已登记 · 失败节点: ${
                          s2.fourEndRegistration.failedRoles
                            .map((r) => `${r}(${s2.fourEndRegistration?.nodes[r]?.errorCode ?? "failed"})`)
                            .join(", ") || "无"
                        }`
                      : `${s2.fourEndRegistration.registeredCount}/4 registered · failed: ${
                          s2.fourEndRegistration.failedRoles
                            .map((r) => `${r}(${s2.fourEndRegistration?.nodes[r]?.errorCode ?? "failed"})`)
                            .join(", ") || "none"
                        }`))
              : (chinese ? "待四端分户登记" : "Pending 4-end registration")}
          </p>
          <p role="status" data-testid={`stage3-five-end-${accountId}`}>
            <strong>{chinese ? "五端黑匣子采集与六路独立验收" : "5-end blackbox & 6-lane verification"}:</strong>{" "}
            {s2.fiveEndBlackbox
              ? `${s2.fiveEndBlackbox.readyCount}/5 (${(["XR30", "R1", "R2", "E1", "E2"] as const)
                  .map((r) => `${r}:${s2.fiveEndBlackbox?.roles[r]?.status ?? "pending"}`)
                  .join(" ")})`
              : (chinese ? "0/5 待采集" : "0/5 pending")}
            {" · "}
            {stagedDelivery?.sixLaneReadback?.status === "verified_6_of_6"
              ? (chinese
                  ? `独立 6 路已核验 (${stagedDelivery.sixLaneReadback.verifiedCount}/${stagedDelivery.sixLaneReadback.requiredCount})`
                  : `Independent 6-lane verified (${stagedDelivery.sixLaneReadback.verifiedCount}/${stagedDelivery.sixLaneReadback.requiredCount})`)
              : (chinese ? "独立 6 路验通待定" : "Independent 6-lane pending")}
            {delivery.trialRawBytes !== null && delivery.trialRawBytes !== undefined
              ? (chinese ? ` · 末账 ${delivery.trialRawBytes} B（未计费）` : ` · Trial raw ${delivery.trialRawBytes} B (unbilled)`)
              : ""}
          </p>
          {autoProg?.autoProgressionEnabled && (
            <p role="status" data-testid={`stage3-auto-progress-${accountId}`}>
              <strong>{chinese ? "一键全自动推进进度" : "Autonomous one-click progression"}:</strong>{" "}
              {delivery.phase === "active"
                ? (chinese
                    ? "自动开通已完成：六路专线与双端 WG 已放行启用"
                    : "Autonomous provisioning complete: 6 lanes & dual-exit WG active")
                : autoProg.stage === "closed_incomplete" || autoProg.status === "closed_incomplete"
                ? (chinese
                    ? `已安全关停（存在未完成项：${(autoProg.incompleteItems ?? []).join(", ") || autoProg.failureCode || "timeout"}）`
                    : `Safely closed incomplete (${(autoProg.incompleteItems ?? []).join(", ") || autoProg.failureCode || "timeout"})`)
                : autoProg.stage === "awaiting_signoff" || delivery.phase === "awaiting_signoff"
                  ? (chinese
                      ? "自动闭环完成：已关停，待签收（未启用、零计费，人工确认后方可签收）"
                      : "Autonomous flow complete: closed, awaiting sign-off (not activated, 0 billing)")
                  : autoProg.stage === "trial_closing" || delivery.phase === "trial_closing"
                    ? (chinese
                        ? `自动推进中：已暂停六路，等待停机拒连复核（6/6）${autoProg.failureCode === "auto_trial_timeout_closing" ? " · 超时关停中" : ""}`
                        : `Auto-advancing: lanes paused, awaiting 6/6 refusal checks${autoProg.failureCode === "auto_trial_timeout_closing" ? " (timeout closing)" : ""}`)
                    : autoProg.stage === "verifying_six_and_five_end" || delivery.phase === "testing"
                      ? (chinese ? "自动推进中：限时验收中，等待五端 5/5 与六路独立验通 6/6" : "Auto-advancing: trial running, verifying 5/5 & 6/6")
                      : autoProg.stage === "staging_and_four_end"
                        ? (chinese ? "自动推进中：四端已登记，待条件齐备自动开启限时验收" : "Auto-advancing: 4-end ready, awaiting prerequisites for trial")
                        : (chinese ? "自动推进已就绪：等待设备配对(7+18)与飞书群认领回执" : "Autonomous progression armed: awaiting device 7+18 & Feishu group claim")}
              {autoProg.completedSteps && autoProg.completedSteps.length > 0
                ? (chinese ? ` · 已完成 ${autoProg.completedSteps.length} 步` : ` · ${autoProg.completedSteps.length} steps done`)
                : ""}
            </p>
          )}
          {s2.claimStatus === "awaiting_group_claim" && !s2DeployConfirmed && (
            <p role="alert" data-testid={`stage2-deploy-unconfirmed-${accountId}`} style={{ marginTop: 8, color: "#b45309" }}>
              {chinese
                ? `本次投递尚未获接收端确认（${s2.deployStatus}${s2.deployReason ? ` · ${s2.deployReason}` : ""}），暂不展示认领指令；不宣称旧认领码已失效。`
                : `Deploy not confirmed by receiver (${s2.deployStatus}${s2.deployReason ? ` · ${s2.deployReason}` : ""}); claim command is hidden and previous code invalidation is not asserted.`}
            </p>
          )}
          {stage2ActionNotice && (
            <p role="status" data-testid={`stage2-action-notice-${accountId}`} style={{ marginTop: 6 }}>
              {stage2ActionNotice}
            </p>
          )}
          {s2.claimStatus === "awaiting_group_claim" && s2DeployConfirmed && effectiveClaimCmd && (
            <div data-testid={`stage2-claim-command-box-${accountId}`} style={{ marginTop: 8, padding: "8px 10px", background: "rgba(99, 102, 241, 0.08)", borderRadius: 6 }}>
              <p style={{ margin: "0 0 4px 0" }}>
                <strong>{chinese ? "下一步：在客户飞书群（支持外部客户群）发送以下一次性认领指令（仅展示一次，不落盘）" : "Next step: send this one-time command in the customer Feishu group (external groups supported)"}:</strong>
              </p>
              <p className="dash-usvc-meta" style={{ margin: "0 0 6px 0" }}>
                {chinese
                  ? "注：外部群添加机器人需在飞书开放平台「应用能力 → 机器人」开启「对外共享」；认领后群内客户与工程师均可使用测速、复盘、AI 咨询与呼叫人工。"
                  : "Note: enable Bot 'External Sharing' in Feishu Open Platform to add the bot to an external group; once claimed, both customer and engineer members can use speedtest, review, AI Q&A, and human support."}
              </p>
              <code data-testid={`stage2-claim-command-${accountId}`} style={{ display: "inline-block", marginRight: 8 }}>{effectiveClaimCmd}</code>
              <button
                type="button"
                className="dash-traffic-mini-btn"
                onClick={() => {
                  void navigator.clipboard?.writeText(effectiveClaimCmd).catch(() => undefined);
                  setCopiedClaim(true);
                }}
              >
                {copiedClaim ? (chinese ? "已复制" : "Copied") : (chinese ? "复制认领指令" : "Copy claim command")}
              </button>
            </div>
          )}
          {s2CanBackSelect && (
            <div style={{ marginTop: 8, display: "flex", flexWrap: "wrap", gap: 8, alignItems: "center" }}>
              {s2.inventoryDeviceId === null && availableInventoryDevices.length > 0 && (
                <select
                  aria-label={chinese ? "同单补选待领 XR30" : "Back-select XR30 device"}
                  value={bindDeviceId}
                  onChange={(e) => setBindDeviceId(e.target.value)}
                >
                  <option value="">{chinese ? "补选待领 XR30（可选）" : "Select XR30 (optional)"}</option>
                  {availableInventoryDevices.map((d) => (
                    <option key={d.deviceId} value={d.deviceId}>{d.label} ({d.deviceId})</option>
                  ))}
                </select>
              )}
              {s2.feishuAppIdSha256 === null && s2.claimStatus === "pending_feishu_app" && availableFeishuApps.length > 0 && (
                <select
                  aria-label={chinese ? "同单补选飞书机器人" : "Back-select Feishu bot"}
                  value={bindFeishuAppSha}
                  onChange={(e) => setBindFeishuAppSha(e.target.value)}
                >
                  <option value="">{chinese ? "补选飞书机器人（可选）" : "Select Feishu bot (optional)"}</option>
                  {availableFeishuApps.map((a) => (
                    <option key={a.appIdSha256} value={a.appIdSha256}>
                      {a.botName} · {a.enterpriseTenantKey} ({a.adminCount}{chinese ? "位管理员" : " admins"})
                    </option>
                  ))}
                </select>
              )}
              <button
                type="button"
                className="dash-traffic-mini-btn"
                disabled={busy || !csrfToken || (!bindDeviceId && !bindFeishuAppSha)}
                onClick={() => void submitStage2BindResources()}
              >
                {busy ? strings.waiting : (chinese ? "同单补选并续接" : "Bind & continue same order")}
              </button>
            </div>
          )}
          <div style={{ marginTop: 8, display: "flex", flexWrap: "wrap", gap: 8 }}>
            {s2.claimStatus === "awaiting_group_claim" && (
              <button
                type="button"
                className="dash-traffic-mini-btn"
                disabled={busy || !csrfToken}
                onClick={() => void submitStage2ReissueClaimCode()}
              >
                {busy ? strings.waiting : (chinese ? "重发认领码" : "Reissue claim code")}
              </button>
            )}
            {s2.claimStatus === "active_bound" && (s2.groupMenuStatus !== "synced" || !s2.receiptSyncedAt) && (
              <button
                type="button"
                className="dash-traffic-mini-btn"
                disabled={busy || !csrfToken}
                onClick={() => void submitStage2RetryPostClaim()}
              >
                {busy ? strings.waiting : (chinese ? "仅重试菜单/回执同步" : "Retry menu/receipt sync")}
              </button>
            )}
            <button
              type="button"
              className="dash-traffic-mini-btn"
              data-testid={`stage3-continue-${accountId}`}
              disabled={busy || !csrfToken}
              onClick={() => void submitStage3Continue()}
            >
              {busy ? strings.waiting : (chinese ? "续接未完成步骤" : "Continue pending steps")}
            </button>
            <button
              type="button"
              className="dash-traffic-mini-btn"
              disabled={busy || refreshing}
              onClick={() => void refreshDeliverySnapshot(undefined, undefined, { syncFnosReceipt: true })}
            >
              {refreshing ? strings.waiting : (chinese ? "刷新回读" : strings.refreshReadback)}
            </button>
          </div>
        </div>
      )}
      {showLegacyReportedRow && (
        <p>{strings.reported} {delivery.reportedLegs}/6 · {strings.independent}</p>
      )}
      {!available && <p>{strings.unavailable}</p>}
      {available && !canExecute && <p>{strings.executionUnavailable}</p>}
      {delivery.preflightReported && <p>{strings.preflight}</p>}
      {isolated && <p>{strings.isolated} · {delivery.isolatedVerifiedLegs}/6</p>}
      {cloneStatusText && <p>{cloneStatusText}</p>}
      {stagedReadbackText && <p role="status">{stagedReadbackText}</p>}
      {remoteMgmtText && <p role="status">{remoteMgmtText}</p>}
      {standardSampleText && <p role="status">{standardSampleText}</p>}
      {liveGuardianSampleText && <p role="status">{liveGuardianSampleText}</p>}
      {fnosDeployUnit && fnosDeployUnitText && (
        <p role="status">
          {fnosDeployUnitText} · {strings.fnosUnitPath}: <code>{fnosDeployUnit.relativePath}</code> ·{" "}
          {strings.fnosUnitSha}: <code>{fnosDeployUnit.fileSha256 ?? "—"}</code>
        </p>
      )}
      {autoStageContinuationText && <p role="status">{autoStageContinuationText}</p>}
      {stagedDeliveryText && <p role="status">{stagedDeliveryText}</p>}
      {canStageFromMaster && (
        <button type="button" className="dash-traffic-mini-btn" disabled={busy || !csrfToken}
          onClick={() => void submitStageFromMaster()}>
          {busy ? strings.waiting : stageMasterButtonLabel}
        </button>
      )}
      {showStandaloneLiveGuardian && (
        <button type="button" className="dash-traffic-mini-btn" disabled={busy || !csrfToken}
          onClick={() => void submitLiveGuardianSampleProvision()}>
          {busy ? strings.waiting : strings.action.provision_live_guardian_sample}
        </button>
      )}
      {(stagedDelivery || delivery.autoStageContinuation?.status === "pending_pairing") && (
        <button type="button" className="dash-traffic-mini-btn" disabled={busy || refreshing}
          onClick={() => void refreshDeliverySnapshot()}>
          {refreshing ? strings.waiting : strings.refreshReadback}
        </button>
      )}
      {available && delivery.phase === "staged" && (
        <label>{strings.commitment}
          <input autoComplete="off" spellCheck={false} maxLength={64} value={commitment}
            onChange={(event) => {
              setCommitment(event.target.value);
              setAutoStageAfterPairing(false);
            }} />
        </label>
      )}
      {canOptInAutoStage && (
        <label className="dash-traffic-inline-row" style={{ cursor: "pointer" }}>
          <input
            type="checkbox"
            checked={autoStageAfterPairing}
            disabled={busy}
            onChange={(event) => setAutoStageAfterPairing(event.target.checked)}
          />
          <span className="dash-usvc-meta">{strings.autoStageOptIn}</span>
        </label>
      )}
      {available && availableActions.map((action) => (
        <button key={action} type="button" className="dash-traffic-mini-btn"
          disabled={busy || !csrfToken || (action === "assign_device" && !hasValidCommitment)}
          onClick={() => void submit(action)}>
          {busy ? strings.waiting : pending ? strings.resumePending : strings.action[action]}
        </button>
      ))}
      {failed && <p role="alert">{strings.failed}</p>}
    </section>
  );
}
