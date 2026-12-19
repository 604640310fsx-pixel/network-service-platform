export type TrafficEnforceMode = "observe_only" | "auto_enforce";
export type TrafficAccountStatus =
  | "active"
  | "pending_offair_disable"
  | "disabled_quota"
  | "disabled_expired"
  | "disabled_manual";
export type TrafficBindingRole = "primary" | "live" | "app" | "backup";
export type TrafficClientRouteStatus =
  | "unknown"
  | "routed"
  | "pending_idle_apply"
  | "blackhole_blocked"
  | "direct_datacenter_leak";

export const PENDING_SERVICE_PREFILL_STORAGE_KEY =
  "nsp.adminTraffic.prefillServiceId";

export interface AdminTrafficSettings {
  readonly enforceMode: TrafficEnforceMode;
  readonly pollIntervalSec: number;
  readonly hasWebhook: boolean;
  readonly maskedWebhookUrl: string | null;
  readonly circuitBreakerTrippedAt: string | null;
  readonly circuitBreakerReason: string | null;
  readonly updatedAt: string;
}

export interface AdminXuiNodeExitSummary {
  readonly exitKey: string;
  readonly targetHost: string;
  readonly note: string | null;
  readonly region?: string | null;
  readonly exitDomain?: string | null;
  readonly exitIp?: string | null;
  readonly displayLabel: string;
  readonly liveTag: string | null;
  readonly appTag: string | null;
  readonly wgTag: string | null;
  readonly primaryAccountCount: number;
  readonly backupAccountCount: number;
  readonly primaryAccountNames: readonly string[];
  readonly backupAccountNames: readonly string[];
}

export interface AdminResidentialExitAccountMount {
  readonly accountId: number;
  readonly accountKey: string;
  readonly displayName: string;
  readonly linkedOwnerEmail: string | null;
  readonly status: TrafficAccountStatus;
  readonly isCurrentlyStreaming: boolean;
  readonly nodeCodes: readonly string[];
  readonly clientEmails: readonly string[];
  readonly isPendingApply: boolean;
}

export interface AdminResidentialExitRelaySummary {
  readonly nodeId: number;
  readonly nodeCode: string;
  readonly nodeLabel: string;
  readonly nodeRegion?: string | null;
  readonly nodeDomain?: string | null;
  readonly nodeIp?: string | null;
  readonly relayHost: string | null;
}

export interface AdminResidentialExitTopology {
  readonly exitKey: string;
  readonly targetHost: string;
  readonly note: string | null;
  readonly region?: string | null;
  readonly exitDomain?: string | null;
  readonly exitIp?: string | null;
  readonly displayLabel: string;
  readonly nodeIds: readonly number[];
  readonly nodeCodes: readonly string[];
  readonly relays?: readonly AdminResidentialExitRelaySummary[];
  readonly liveTags: readonly string[];
  readonly appTags: readonly string[];
  readonly wgTags: readonly string[];
  readonly primaryAccounts: readonly AdminResidentialExitAccountMount[];
  readonly backupAccounts: readonly AdminResidentialExitAccountMount[];
}

export interface AdminCrossNodeClientSearchItem {
  readonly nodeId: number;
  readonly nodeCode: string;
  readonly nodeLabel: string;
  readonly nodeRegion?: string | null;
  readonly nodeDomain?: string | null;
  readonly nodeIp?: string | null;
  readonly nodeRelayHost?: string | null;
  readonly inboundId: number;
  readonly inboundPort: number;
  readonly inboundProtocol: string;
  readonly inboundRemark: string;
  readonly clientUuid?: string;
  readonly clientEmail: string;
  readonly comment: string;
  readonly remoteEnabled: boolean;
  readonly currentUsed2xBytes: number;
  readonly exitGroupKey: string | null;
  readonly exitLabel: string | null;
  readonly exitRegion?: string | null;
  readonly exitDomain?: string | null;
  readonly exitIp?: string | null;
  readonly outboundTag: string | null;
  readonly routeStatus: TrafficClientRouteStatus;
  readonly isWgCarrierOnly: boolean;
  readonly boundAccountId: number | null;
  readonly boundAccountKey: string | null;
  readonly boundDisplayName: string | null;
  readonly boundOwnerEmail: string | null;
}

export interface AdminXuiNode {
  readonly id: number;
  readonly code: string;
  readonly label: string;
  readonly region?: string | null;
  readonly relayDomain?: string | null;
  readonly relayIp?: string | null;
  readonly relayHost?: string | null;
  readonly publicHost?: string | null;
  readonly maskedBaseUrl: string;
  readonly billingMultiplier: 1 | 2;
  readonly isEnabled: boolean;
  readonly bindingCount: number;
  readonly lastSyncedAt: string | null;
  readonly lastSyncStatus: "never" | "ok" | "error";
  readonly lastSyncError: string | null;
  readonly hasActiveStream?: boolean;
  readonly hasStreamingTraffic?: boolean;
  readonly hasGraceProtection?: boolean;
  readonly routingEvidence?: "ready" | "never" | "stale" | "failed" | "unreliable";
  readonly routingEvidenceExpiresAt?: string | null;
  readonly observedUplinkKbps?: number | null;
  readonly observedDownlinkKbps?: number | null;
  readonly activeStreamSummary?: string | null;
  readonly pendingRouteCount?: number;
  readonly latestSnapshotAt?: string | null;
  readonly exitGroups?: readonly AdminXuiNodeExitSummary[];
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface AdminTrafficBinding {
  readonly id: number;
  readonly nodeId: number;
  readonly nodeCode: string;
  readonly nodeLabel: string;
  readonly nodeRegion?: string | null;
  readonly nodeDomain?: string | null;
  readonly nodeIp?: string | null;
  readonly nodeRelayHost?: string | null;
  readonly billingMultiplier: 1 | 2;
  readonly inboundId: number;
  readonly inboundPort: number;
  readonly inboundRemark: string;
  readonly clientComment: string;
  readonly clientUuid?: string;
  readonly clientEmail: string;
  readonly emailMismatchAlert: string | null;
  readonly subId?: string;
  readonly role: TrafficBindingRole;
  readonly exitGroupKey?: string | null;
  readonly exitNote?: string | null;
  readonly exitRegion?: string | null;
  readonly exitDomain?: string | null;
  readonly exitIp?: string | null;
  readonly exitLabel?: string | null;
  readonly outboundTag?: string | null;
  readonly routeStatus?: TrafficClientRouteStatus;
  readonly desiredExitGroupKey?: string | null;
  readonly desiredExitLabel?: string | null;
  readonly desiredExitRegion?: string | null;
  readonly desiredExitDomain?: string | null;
  readonly desiredExitIp?: string | null;
  readonly excludeFromSub?: boolean;
  readonly isBackupExit?: boolean;
  readonly lastRawUp: number;
  readonly lastRawDown: number;
  readonly legUsed2xBytes: number;
  readonly currentUpKbps: number;
  readonly currentDownKbps: number;
  readonly remoteEnabled: boolean;
  readonly lastPolledAt: string | null;
}

export type AdminRouterDeliveryCommand = "trial_start" | "trial_close" | "activate" | "stop" | "resume";
export type AdminRouterDeliveryAction =
  | AdminRouterDeliveryCommand
  | "assign_device"
  | "revoke_device"
  | "stage_master_config"
  | "provision_live_guardian_sample";

export interface AdminRouterLiveGuardianSampleStep {
  readonly step: number;
  readonly id: string;
  readonly status: "skipped_existing" | "completed_local" | "pending" | "blocked";
  readonly reason: string;
  readonly remoteExecuted: false;
}

export interface AdminRouterAdoptedReadonlyRuntimeSummary {
  readonly windowSessionId: string;
  readonly adminLinkStatus: string;
  readonly dualProcessStatus: string;
  readonly fiveSourceReadbackStatus:
    | "unknown_not_yet_observed"
    | "partial_or_stale_not_ready"
    | "verified_current_scoped_receipt";
  readonly fiveSourceVerifiedCount: number;
  readonly fiveSourceDateCst: string;
  readonly fiveSourceRoles: Readonly<
    Record<
      "XR30" | "E1" | "E2" | "R1" | "R2",
      {
        readonly status: string;
        readonly observedAtCst: string | null;
      }
    >
  >;
  readonly cleanupVerified: boolean | null;
  readonly updatedAtCst: string;
}

export interface AdminRouterLiveGuardianFnosDeployRemoteStatus {
  readonly mode: "disabled" | "remote_ssh_forced_command";
  readonly status:
    | "channel_disabled"
    | "installed_verified_on_fnos_disk"
    | "idempotent_already_installed"
    | "pending_missing_tenant_binding"
    | "pending_missing_device_binding"
    | "pending_missing_shared_public_menu_url"
    | "pending_fnos_approval_missing"
    | "pending_not_executed"
    | "pending_transport_unreachable"
    | "conflict_rejected";
  readonly reason?: string;
  readonly unitFileSha256?: string | null;
  readonly sharedMenuRouteRegistered?: boolean;
  readonly routesManifestSha256?: string | null;
  readonly verifiedAtCst?: string | null;
  readonly wsServiceStarted: false;
  readonly feishuGroupBindOrMenuActive: false;
  readonly deviceOnlineVerified: false;
  readonly remoteActivated: false;
}

export interface AdminRouterLiveGuardianFnosDeployUnitSummary {
  readonly kind: "xr30_fnos_tenant_deploy_unit_v1";
  readonly status:
    | "ready_for_manager_fnos_install"
    | "pending_missing_tenant_feishu_binding"
    | "pending_missing_shared_public_menu_url"
    | "not_generated"
    | "readback_mismatch";
  readonly relativePath: string;
  readonly fileSha256: string | null;
  readonly contentSha256: string | null;
  readonly isolatedMenuPort: number;
  readonly pendingItems: readonly string[];
  readonly remoteDelivery?: AdminRouterLiveGuardianFnosDeployRemoteStatus;
  readonly feishuAuthOrServiceReady: false;
}

export interface AdminRouterLiveGuardianSampleSummary {
  readonly enabled: true;
  readonly entrypoint: "bin/onboard_vip_customer.py";
  readonly clientId: string;
  readonly actionAvailable: boolean;
  readonly status:
    | "ready_for_local_onboard"
    | "local_onboard_completed_with_pending_steps"
    | "local_onboard_completed_with_blocked_steps"
    | "all_steps_ready"
    | "readback_mismatch";
  readonly bindingMode?: "adopted_existing_readonly" | "managed_local_new";
  readonly orderSource?: "stock_sample_evidence" | "standard_router_order";
  readonly generation?: number;
  readonly configurationVersion?: string;
  readonly adoptedExistingWithoutReceipt?: boolean;
  readonly workspaceRegistered: boolean;
  readonly workspaceFileCount: number;
  readonly sandboxL1L4Verified: boolean;
  readonly vipDiagUsesEnvHome: boolean;
  readonly archiveDirReady?: boolean;
  readonly blackboxArchiveStatus?:
    | "pending_no_trusted_archive"
    | "trusted_archive_present"
    | "archive_readback_error";
  readonly blackboxArchiveDates?: readonly string[];
  readonly blackboxArchiveRoles?: readonly ("XR30" | "E1" | "E2" | "R1" | "R2")[];
  readonly sixLaneVerificationStatus?: "verified_6_of_6" | "incomplete" | "pending_unverified";
  readonly exit20ColStatus: "unknown_not_enabled" | "enabled";
  readonly exit20ColObservedAtCst?: string | null;
  readonly packetLossDisplay: string;
  readonly networkHealthDisplay: string;
  readonly billingAvailable: boolean;
  readonly feishuGroupBindAndMenu:
    | "pending_not_executed"
    | "bound_existing_readonly_verified"
    | "bound_local_synthetic_no_menu"
    | "bound_local_no_menu"
    | "bound_local_synthetic_verified"
    | "bound_local_verified";
  readonly feishuGroupReadyToBind?: boolean;
  readonly feishuBindPendingReasons?: readonly string[];
  readonly orderScopeVerified?: boolean;
  readonly groupMenuConfigured?: boolean;
  readonly authorizedAdminCount?: number;
  readonly isolatedMenuPort: number;
  readonly fnosDeployUnit?: AdminRouterLiveGuardianFnosDeployUnitSummary;
  readonly localMenuServiceStarted: false;
  readonly remoteActionsExecuted: false;
  readonly steps: readonly AdminRouterLiveGuardianSampleStep[];
  readonly executedAtCst: string | null;
  readonly adoptedReadonlyRuntime?: AdminRouterAdoptedReadonlyRuntimeSummary;
  readonly mismatchReason?: string;
  readonly bindingConflictCode?: string;
}

export interface AdminRouterStagedConfigReadback {
  readonly status: "staged_readback_verified" | "readback_mismatch";
  readonly stagedOnly: true;
  readonly activated: false;
  readonly isSynthetic: boolean;
  readonly masterSha256: string;
  readonly overlaySha256: string | null;
  readonly stageBundleSha256: string | null;
  readonly fileCount: number;
  readonly materializedAt: string | null;
  readonly deliveryId: string;
  readonly deviceId: string;
  readonly generation: number;
  readonly configurationVersion: string;
  readonly mismatchReason?: string;
}

export interface AdminRouterRemoteManagementSummary {
  readonly status:
    | "missing_native_components"
    | "components_verified_pending_owner_auth_and_reachability";
  readonly remoteReady: false;
  readonly componentMatrixProven: boolean;
  readonly masterOverlayEligible: boolean;
  readonly bundledInCustomerOrderDelivery: false;
  readonly localDaemonAndLuciRuntimeProven: false;
  readonly ownerAuthAndTailnetReachabilityProven: false;
  readonly missingRequiredComponents: readonly string[];
  readonly tailscaleLuciInstalled: boolean;
  readonly wireguardLuciInstalled: boolean;
  readonly tailscaleZhCnInstalled: boolean;
  readonly wireguardZhCnInstalled: boolean;
  readonly wireguardInterfaces: readonly string[];
}

export type AdminRouterStagedDeliveryStatus =
  | "queued"
  | "fetched"
  | "applied_local_verified"
  | "failed_reverted"
  | "apply_failed";

export interface AdminRouterXrayRuntimeProof {
  readonly status: "verified_linux_proc" | "local_non_linux_config_test_only";
  readonly binaryPath: string;
  readonly binarySha256?: string;
  readonly configSha256: string;
  readonly verifiedUdpListeners: readonly string[];
  readonly procInodesVerified: boolean;
  readonly loopbackOnlyValidated: true;
  readonly cleanedUp: true;
  readonly observedAt: string;
}

export interface AdminRouterStagedSixLaneReadback {
  readonly status: "verified_6_of_6" | "incomplete";
  readonly verifiedCount: number;
  readonly requiredCount: 6;
  readonly verifiedPaths: readonly string[];
  readonly missingPaths: readonly string[];
  readonly requestId: string;
  readonly stageBundleSha256: string;
  readonly witnessSource: "independent_receiver";
  readonly verifiedAt: string;
  readonly failureCode?: string;
}

export interface AdminRouterStagedDeliverySnapshot {
  readonly status: AdminRouterStagedDeliveryStatus;
  readonly stageBundleSha256: string;
  readonly masterSha256: string;
  readonly overlaySha256: string;
  readonly queuedAt: string;
  readonly fetchedAt: string | null;
  readonly acknowledgedAt: string | null;
  readonly appliedFileCount: number | null;
  readonly evidenceOrigin: "openwrt_host" | "local_isolated_consumer" | null;
  readonly capabilityGap: string | null;
  readonly rolledBack: boolean;
  readonly failureCode: string | null;
  readonly xrayRuntimeProof?: AdminRouterXrayRuntimeProof | null;
  readonly sixLaneReadback?: AdminRouterStagedSixLaneReadback | null;
}

export interface AdminRouterStandardSampleSummary {
  readonly profileEnabled: true;
  readonly status:
    | "profile_ready_not_staged"
    | "queued"
    | "fetched"
    | "applied_pending_local_secrets"
    | "applied_durable_ready_pending_independent_six"
    | "failed_reverted"
    | "apply_failed";
  readonly stagedOnly: true;
  readonly activated: false;
  readonly independentSixRequiredForActivation: true;
  readonly supplementBundleSha256: string | null;
  readonly orderBindingCommitment: string | null;
  readonly fileCount: number;
  readonly bootAutonomousWithoutMac: boolean;
  readonly protectedTailscaleAndNftUntouched: boolean;
  readonly pendingLocalSecretFunctions: readonly string[];
  readonly enabledOwnedServices: readonly string[];
  readonly failureCode: string | null;
}

export interface AdminRouterCloneInstallSummary {
  readonly status:
    | "master_image_missing"
    | "master_image_invalid"
    | "awaiting_device_trust"
    | "ready_for_overlay";
  readonly actionAvailable: boolean;
  readonly missingInput: string | null;
  readonly masterKind: "xr30_system_image" | "xr30_runtime_directory_template" | null;
  readonly masterSha256: string | null;
  readonly independentSixRequiredForPromotion: true;
  readonly stagedReadback?: AdminRouterStagedConfigReadback | null;
  readonly remoteManagement?: AdminRouterRemoteManagementSummary | null;
  readonly standardSample?: AdminRouterStandardSampleSummary | null;
  readonly stagedDelivery?: AdminRouterStagedDeliverySnapshot | null;
}

export interface AdminRouterAutoStageContinuationSummary {
  readonly status: "pending_pairing" | "completed" | "failed" | "rejected_mismatch";
  readonly source: "one_click_stock_sample" | "assign_device";
  readonly stageStatus: "staged" | "idempotent_noop" | "applied_readonly_preserved" | null;
  readonly liveGuardianStatus: string | null;
  readonly failureCode: string | null;
}

export interface AdminXr30DeviceInventoryItem {
  readonly deviceId: string;
  readonly label: string;
  readonly deviceCommitment: string;
  readonly deviceWorkerKexPublicKey: string;
  readonly tailscaleIp?: string | null;
  readonly status: "available" | "assigned" | "retired";
  readonly assignedAccountId: number | null;
  readonly workerKexPopVerified: boolean;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface AdminFeishuAppPoolItem {
  readonly appIdSha256: string;
  readonly botName: string;
  readonly enterpriseTenantKey: string;
  readonly adminOpenIds: readonly string[];
  readonly adminCount: number;
  readonly credRef: string;
  readonly status: "available" | "assigned" | "disabled";
  readonly assignedAccountId: number | null;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export type AdminStage3FourEndRole = "R1" | "R2" | "E1" | "E2";

export interface AdminStage3FourEndNodeRecord {
  readonly role: AdminStage3FourEndRole;
  readonly status: "pending" | "registered" | "failed";
  readonly generation: number;
  readonly configPath: string | null;
  readonly configSha256: string | null;
  readonly errorCode: string | null;
  readonly updatedAt: string | null;
}

export interface AdminStage3FourEndRegistrationSummary {
  readonly status: "pending" | "partial_failed" | "registered_all_4";
  readonly generation: number;
  readonly registeredCount: number;
  readonly failedRoles: readonly AdminStage3FourEndRole[];
  readonly nodes: Readonly<Record<AdminStage3FourEndRole, AdminStage3FourEndNodeRecord>>;
  readonly passiveOuterConfigPath: string | null;
  readonly blackboxPackageDigest: string | null;
  readonly updatedAt: string | null;
}

export interface AdminStage3FiveEndRoleFreshness {
  readonly status: "fresh" | "stale" | "missing" | "pending";
  readonly observedAtCst: string | null;
  readonly detail: string | null;
}

export interface AdminStage3FiveEndBlackboxSummary {
  readonly status: "pending" | "partial" | "ready_5_of_5";
  readonly readyCount: number;
  readonly generation: number | null;
  readonly dateCst: string | null;
  readonly roles: Readonly<Record<"XR30" | "R1" | "R2" | "E1" | "E2", AdminStage3FiveEndRoleFreshness>>;
  readonly diagStatus: string | null;
  readonly updatedAt: string | null;
}

export type AdminStage3AutonomousProgressionStage =
  | "awaiting_device_and_group"
  | "staging_and_four_end"
  | "trial_running"
  | "verifying_six_and_five_end"
  | "trial_closing"
  | "awaiting_signoff"
  | "closed_incomplete";

export interface AdminStage3ContinuationSummary {
  readonly status:
    | "idle"
    | "in_progress"
    | "awaiting_prerequisites"
    | "auto_advancing"
    | "completed_pending_six_lane"
    | "awaiting_signoff"
    | "closed_incomplete"
    | "partial_failed";
  readonly autoProgressionEnabled?: boolean;
  readonly actorAdminId?: number | null;
  readonly stage?: AdminStage3AutonomousProgressionStage | null;
  readonly lastAction: string | null;
  readonly failureCode: string | null;
  readonly completedSteps?: readonly string[];
  readonly incompleteItems?: readonly string[];
  readonly updatedAt: string | null;
}

export interface AdminRouterStage2DeliverySummary {
  readonly requestId: string;
  readonly clientId: string;
  readonly deliveryId: string;
  readonly generation: number;
  readonly deployRevision: number;
  readonly isolatedMenuPort: number;
  readonly workerSocketPath: string;
  readonly inventoryDeviceId: string | null;
  readonly deviceWorkerKexPublicKey: string | null;
  readonly fnosWorkerKexPublicKey?: string | null;
  readonly workerKeyVersion?: number;
  readonly workerKexPopVerified: boolean;
  readonly feishuAppIdSha256: string | null;
  readonly feishuBotName: string | null;
  readonly enterpriseTenantKey: string | null;
  readonly claimStatus: "pending_feishu_app" | "awaiting_group_claim" | "active_bound";
  readonly claimExpiresAt: string | null;
  readonly claimMaxAttempts: number;
  readonly claimIssuedRevision: number;
  readonly chatIdSha256: string | null;
  readonly claimedByOpenIdSha256: string | null;
  readonly claimedAtCst: string | null;
  readonly groupMenuStatus: "pending" | "synced" | "pending_retry";
  readonly groupMenuItemIds: readonly string[];
  readonly deployStatus:
    | "pending"
    | "pending_feishu_app"
    | "installed_verified_on_fnos_disk"
    | "idempotent_already_installed"
    | "conflict_rejected"
    | "pending_transport_unreachable";
  readonly deployReason: string | null;
  readonly unitFileSha256: string | null;
  readonly unitContentSha256: string | null;
  readonly deployKeyId: string | null;
  readonly deployedAt: string | null;
  readonly receiptSyncedAt: string | null;
  readonly fourEndRegistration?: AdminStage3FourEndRegistrationSummary | null;
  readonly fiveEndBlackbox?: AdminStage3FiveEndBlackboxSummary | null;
  readonly stage3Continuation?: AdminStage3ContinuationSummary | null;
  readonly activated: false;
}

export interface AdminRouterDelivery {
  readonly phase: "staged" | "assigned" | "claimed" | "trial_starting" | "testing" | "trial_closing" |
    "awaiting_signoff" | "activating" | "active" | "stopping" | "stopped" | "resuming" | "frozen";
  readonly deliveryId: string;
  readonly configurationVersion: string;
  readonly deviceAssigned: boolean;
  readonly reportedLegs: number;
  readonly preflightReported: boolean;
  readonly isolatedVerifiedLegs?: number;
  readonly trialDeadline: string | null;
  readonly trialRawBytes: number | null;
  readonly activatedAt: string | null;
  readonly pendingOperation: {readonly command:AdminRouterDeliveryCommand; readonly requestId:string} | null;
  readonly cloneInstall?: AdminRouterCloneInstallSummary;
  readonly liveGuardianSample?: AdminRouterLiveGuardianSampleSummary | null;
  readonly autoStageContinuation?: AdminRouterAutoStageContinuationSummary | null;
  readonly stage2Delivery?: AdminRouterStage2DeliverySummary | null;
}

export interface AdminTrafficAccount {
  readonly routerDelivery?: AdminRouterDelivery;
  readonly routerActivation?: {
    readonly status: "pending" | "confirmed";
    readonly identity: { readonly deliveryId: string; readonly configurationVersion: string } | null;
  };
  readonly id: number;
  readonly accountKey: string;
  readonly displayName: string;
  readonly serviceId: number | null;
  readonly grantId: number | null;
  readonly linkedOwnerEmail: string | null;
  readonly linkedReferenceLabel: string | null;
  readonly linkedDeliveryStatus: "pending_open" | "open" | null;
  readonly expirySource: "service" | "grant" | "standalone" | "none";
  readonly effectiveEndsAt: string | null;
  readonly standaloneEndsAt: string | null;
  readonly monthlyQuotaBytes: number;
  readonly extraQuotaBytes: number;
  readonly totalQuotaBytes: number;
  readonly cycleUsed2xBytes: number;
  readonly usageRatio: number | null;
  readonly cycleDays: number;
  readonly cycleStartedAt: string;
  readonly cycleResetAt: string | null;
  readonly isLiveProtected: boolean;
  readonly autoEnforce: boolean;
  readonly pendingRemoteQuotaSync: boolean;
  readonly hasUnattributedCycleUsage?: boolean;
  readonly latestUnattributedSample?: {
    readonly from: string | null; readonly to: string | null;
    readonly rawBytes: number; readonly weightedBytes: number;
  } | null;
  readonly enableConfirmationPending?: boolean;
  readonly enableRetryMode?: "automatic" | "manual" | null;
  readonly pendingEnableLegs?: readonly { readonly bindingId: number; readonly state: "disabled" | "enabled" | "unconfirmed" }[];
  readonly disableConfirmationPending?: boolean;
  readonly pendingDisableLegs?: readonly { readonly bindingId: number; readonly state: "disabled" | "enabled" | "unconfirmed" }[];
  readonly status: TrafficAccountStatus;
  readonly pendingDisableReason: "quota" | "expired" | null;
  readonly lastLiveActivityAt: string | null;
  readonly isCurrentlyStreaming: boolean;
  readonly hasAggregatedSubToken: boolean;
  readonly note: string | null;
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly bindings: readonly AdminTrafficBinding[];
}

export interface AdminTrafficEvent {
  readonly id: number;
  readonly accountId: number | null;
  readonly accountKey: string | null;
  readonly nodeId: number | null;
  readonly nodeCode: string | null;
  readonly eventType: string;
  readonly actorAdminId: number | null;
  readonly summary: string;
  readonly details: Record<string, unknown>;
  readonly createdAt: string;
}

export type AdminResidentialPoolSourceType =
  | "managed_host"
  | "external_proxy"
  | "discovered_legacy";
export type AdminResidentialPoolClass = "proxy" | "wg_carrier";
export type AdminResidentialPoolProtocol =
  | "socks"
  | "shadowsocks"
  | "vless"
  | "freedom_redirect"
  | "wireguard";
export type AdminResidentialAllocationMode = "exclusive" | "shared";
export type AdminResidentialPurityStatus =
  | "clean"
  | "polluted_disabled"
  | "standby";
export type AdminResidentialHealthStatus =
  | "untested"
  | "ok"
  | "degraded"
  | "down";
export type AdminResidentialMountSyncStatus =
  | "synced"
  | "pending_idle_sync"
  | "drift_detected"
  | "error";
export type AdminResidentialIpUsageType =
  | "unknown"
  | "residential_isp"
  | "mobile_isp"
  | "business_isp"
  | "hosting_dc";

export interface AdminResidentialPoolAccountSummary {
  readonly accountId: number;
  readonly accountKey: string;
  readonly displayName: string;
  readonly status: string;
  readonly isCurrentlyStreaming: boolean;
  readonly nodeCodes: readonly string[];
  readonly ports: readonly number[];
}

export interface AdminResidentialPoolNodeMount {
  readonly id: number;
  readonly nodeId: number;
  readonly nodeCode: string;
  readonly nodeLabel: string;
  readonly nodeRegion: string | null;
  readonly outboundTag: string;
  readonly syncStatus: AdminResidentialMountSyncStatus;
  readonly desiredAction: "upsert" | "remove";
  readonly lastError: string | null;
  readonly lastSyncedAt: string | null;
}

export interface AdminResidentialPoolExit {
  readonly id: number;
  readonly exitKey: string;
  readonly hostId: number | null;
  readonly hostLabel: string | null;
  readonly label: string;
  readonly region: string | null;
  readonly isp: string | null;
  readonly exitClass: AdminResidentialPoolClass;
  readonly protocol: AdminResidentialPoolProtocol;
  readonly connectHost: string;
  readonly connectPort: number;
  readonly egressIp: string | null;
  readonly egressEvidenceAt?: string | null;
  readonly cipherOrFlow: string | null;
  readonly hasCredentials: boolean;
  readonly maskedEndpoint: string;
  readonly allocationMode: AdminResidentialAllocationMode;
  readonly maxAccounts: number;
  readonly purityStatus: AdminResidentialPurityStatus;
  readonly purityNote: string | null;
  readonly healthStatus: AdminResidentialHealthStatus;
  readonly consecutiveFailures: number;
  readonly lastLatencyMs: number | null;
  readonly lastProbeNodeCode: string | null;
  readonly lastProbeMode: string | null;
  readonly lastProbeError: string | null;
  readonly lastProbedAt: string | null;
  readonly asnNumber?: string | null;
  readonly asnName?: string | null;
  readonly asnOrg?: string | null;
  readonly geoCountryCode?: string | null;
  readonly geoCountry?: string | null;
  readonly geoRegion?: string | null;
  readonly geoCity?: string | null;
  readonly ipUsageType?: AdminResidentialIpUsageType;
  readonly isProxyFlagged?: boolean;
  readonly ipIntelCheckedAt?: string | null;
  readonly upstreamExpiresAt: string | null;
  readonly note: string | null;
  readonly activePrimaryAccounts: readonly AdminResidentialPoolAccountSummary[];
  readonly activeBackupAccounts: readonly AdminResidentialPoolAccountSummary[];
  readonly nodeMounts: readonly AdminResidentialPoolNodeMount[];
  readonly monthlyUsed2xBytes: number;
  readonly monthlyUsedRawBytes: number;
  readonly isAssignable: boolean;
  readonly unassignableReason: string | null;
  readonly updatedAt: string;
}

export interface AdminResidentialPoolHost {
  readonly id: number;
  readonly hostKey: string;
  readonly label: string;
  readonly region: string | null;
  readonly isp: string | null;
  readonly primaryIp: string | null;
  readonly sourceType: AdminResidentialPoolSourceType;
  readonly monthlyCapBytes: number;
  readonly monthlyUsed2xBytes: number;
  readonly monthlyUsedRawBytes: number;
  readonly billingResetDay: number;
  readonly vendorName: string | null;
  readonly monthlyCostNote: string | null;
  readonly upstreamExpiresAt: string | null;
  readonly daysUntilExpiry: number | null;
  readonly isExpiringSoonWithActiveUsers: boolean;
  readonly isIdleCandidate: boolean;
  readonly note: string | null;
  readonly exits: readonly AdminResidentialPoolExit[];
  readonly updatedAt: string;
}

export interface AdminResidentialDriftWarning {
  readonly kind:
    | "invalid_outbound_host"
    | "region_remark_mismatch"
    | "pending_idle_sync"
    | "geo_country_mismatch"
    | "hosting_datacenter_ip";
  readonly severity: "warn" | "error";
  readonly nodeId: number;
  readonly nodeCode: string;
  readonly exitId?: number;
  readonly suggestedRegion?: string;
  readonly bindingId?: number;
  readonly accountId?: number;
  readonly accountDisplayName?: string;
  readonly inboundPort?: number;
  readonly outboundTag?: string;
  readonly currentExitKey?: string;
  readonly message: string;
}

export interface AdminResidentialPoolOverview {
  readonly hosts: readonly AdminResidentialPoolHost[];
  readonly exits: readonly AdminResidentialPoolExit[];
  readonly driftWarnings: readonly AdminResidentialDriftWarning[];
}

export type AdminFleetRecorderState = "running" | "degraded" | "stopped" | "unknown";
export type AdminFleetCapacityStatus = "ok" | "low_headroom" | "unknown";
export type AdminFleetLiveProtectionState =
  | "streaming"
  | "grace_protected"
  | "idle_confirmed"
  | "unknown";

export interface AdminFleetRoleCapacity {
  readonly status: AdminFleetCapacityStatus;
  readonly diskTotalMb: number | null;
  readonly diskFreeMb: number | null;
  readonly recorderUsedMb: number | null;
  readonly recorderCapMb: number | null;
  readonly minFreeMb: number | null;
}

export interface AdminFleetCustomerAggregate {
  readonly status: "known" | "unknown";
  readonly customerCount: number | null;
  readonly aggregateUsed2xBytes: number | null;
  readonly source: "local_db_fresh" | "passive_receipt" | "unknown";
  readonly sampledAt: string | null;
}

export interface AdminFleetManagementJump {
  readonly policyMode: "direct_taiwan" | "jump_required";
  readonly status:
    | "direct_taiwan"
    | "primary_jump_verified"
    | "backup_jump_verified"
    | "blocked";
  readonly selectedJumpRole: "primary" | "backup" | null;
  readonly jumpId: string | null;
  readonly jumpLabel: string | null;
  readonly transportMode: "authorized_management_http_proxy" | "external_jump_enforced" | null;
  readonly whitelistSourceId: string | null;
  readonly whitelistEntryId: string | null;
  readonly noDirectFallback: boolean;
  readonly destinationRoutesUntouched: true;
  readonly reasonCode: string | null;
}

export type AdminFleetManagementEvidenceStatus =
  | "ready_both_jumps_key_verified"
  | "ready_primary_jump_key_verified"
  | "direct_taiwan_preserved"
  | "pending"
  | "blocked";

export interface AdminFleetHistoricalRecorderEvidence {
  readonly historicalOnly: true;
  readonly expired: true;
  readonly recorderState: AdminFleetRecorderState;
  readonly recorderVersion: string | null;
  readonly retentionDays: number | null;
  readonly startupVerified: boolean | null;
  readonly checkedAt: string;
  readonly provenance: string;
}

export interface AdminFleetHistoricalManagementEvidence {
  readonly historicalOnly: true;
  readonly status: AdminFleetManagementEvidenceStatus;
  readonly checkedAt: string;
  readonly provenance: string;
  readonly primaryJumpKeyVerified: boolean | null;
  readonly backupJumpKeyVerified: boolean | null;
  readonly persisted: boolean | null;
  readonly existingRecorderUnchanged: boolean | null;
}

export interface AdminFleetRelayRole {
  readonly roleId: string;
  readonly roleKind: "relay";
  readonly label: string;
  readonly region: string | null;
  readonly nodeCode: string | null;
  readonly endpointGroupId: string;
  readonly managementEndpointId: string;
  readonly managementPortLabel: string;
  readonly sharedAddressGroup: boolean;
  readonly sharedAddressPeerCount: number;
  readonly sharedAddressRoleIds: readonly string[];
  readonly blackBoxInstallation: "preinstalled_external" | "unrecorded";
  readonly recorderState: AdminFleetRecorderState;
  readonly recorderVersion: string | null;
  readonly recorderSampledAt: string | null;
  readonly telemetryFresh: boolean;
  readonly historicalRecorderEvidence?: AdminFleetHistoricalRecorderEvidence | null;
  readonly capacity: AdminFleetRoleCapacity;
  readonly customerAggregate: AdminFleetCustomerAggregate;
  readonly liveProtectionState: AdminFleetLiveProtectionState;
}

export interface AdminFleetResidentialRole {
  readonly roleId: string;
  readonly roleKind: "residential";
  readonly label: string;
  readonly authoritativeRegion: string | null;
  readonly hostKey: string | null;
  readonly endpointGroupId: string;
  readonly managementEndpointId: string;
  readonly managementPortLabel: string;
  readonly sharedAddressGroup: boolean;
  readonly sharedAddressPeerCount: number;
  readonly sharedAddressRoleIds: readonly string[];
  readonly blackBoxInstallation: "preinstalled_external" | "unrecorded";
  readonly recorderState: AdminFleetRecorderState;
  readonly recorderVersion: string | null;
  readonly recorderSampledAt: string | null;
  readonly telemetryFresh: boolean;
  readonly historicalRecorderEvidence?: AdminFleetHistoricalRecorderEvidence | null;
  readonly historicalManagementEvidence?: AdminFleetHistoricalManagementEvidence | null;
  readonly capacity: AdminFleetRoleCapacity;
  readonly customerAggregate: AdminFleetCustomerAggregate;
  readonly liveProtectionState: AdminFleetLiveProtectionState;
  readonly managementJump: AdminFleetManagementJump;
}

export interface AdminSanitizedFleetOverview {
  readonly inventoryVersion: string | null;
  readonly importedAt: string | null;
  readonly passiveReadOnly: true;
  readonly noReinstallTriggered: true;
  readonly noRemoteSessionOpened: true;
  readonly receiptFreshnessMs: number;
  readonly jumpAuthoritySummary: {
    readonly primaryJumpId: string | null;
    readonly primaryJumpLabel: string | null;
    readonly primaryReachable: boolean | null;
    readonly backupJumpId: string | null;
    readonly backupJumpLabel: string | null;
    readonly backupReachable: boolean | null;
    readonly noDirectFallbackForNonTwAndUnknown: true;
  };
  readonly counts: {
    readonly relayCount: number;
    readonly residentialCount: number;
    readonly totalRoles: number;
    readonly preinstalledBlackBoxCount: number;
    readonly sharedAddressEndpointCount: number;
    readonly unknownTelemetryCount: number;
    readonly lowHeadroomCount: number;
    readonly jumpBlockedCount: number;
    readonly backupJumpActiveCount: number;
  };
  readonly relays: readonly AdminFleetRelayRole[];
  readonly residentials: readonly AdminFleetResidentialRole[];
}

export interface AdminStockSampleWizardScope {
  readonly r1NodeId: number;
  readonly r2NodeId: number;
  readonly e1ExitId: number;
  readonly e2ExitId: number;
}

export interface AdminTrafficOverview {
  readonly noRemoteWrites?: boolean;
  readonly stockSampleWizardScope?: AdminStockSampleWizardScope;
  readonly routerOnboardingAvailable?: boolean;
  readonly routerOnboardingCanExecute?: boolean;
  readonly xr30DeviceInventory?: readonly AdminXr30DeviceInventoryItem[];
  readonly feishuAppPool?: readonly AdminFeishuAppPoolItem[];
  readonly settings: AdminTrafficSettings;
  readonly nodes: readonly AdminXuiNode[];
  readonly accounts: readonly AdminTrafficAccount[];
  readonly residentialExits?: readonly AdminResidentialExitTopology[];
  readonly residentialPool?: AdminResidentialPoolOverview;
  readonly fleetOverview?: AdminSanitizedFleetOverview;
  readonly recentEvents: readonly AdminTrafficEvent[];
}

export interface AdminScanCandidate {
  readonly candidateId: string;
  readonly nodeId: number;
  readonly nodeCode: string;
  readonly nodeLabel: string;
  readonly nodeRegion?: string | null;
  readonly nodeDomain?: string | null;
  readonly nodeIp?: string | null;
  readonly nodeRelayHost?: string | null;
  readonly billingMultiplier: 1 | 2;
  readonly inboundId: number;
  readonly inboundPort: number;
  readonly inboundProtocol: string;
  readonly inboundRemark: string;
  readonly clientComment?: string;
  readonly clientUuid: string;
  readonly clientEmail: string;
  readonly subId: string;
  readonly remoteEnabled: boolean;
  readonly rawUp: number;
  readonly rawDown: number;
  readonly currentUsed2xBytes: number;
  readonly suggestedQuota2xBytes: number | null;
  readonly suggestedCycleDays?: number;
  readonly suggestedEndsAt: string | null;
  readonly suggestedAccountKey: string;
  readonly suggestedDisplayName: string;
  readonly suggestedRole: TrafficBindingRole;
  readonly suggestedIsLiveProtected: boolean;
  readonly exitGroupKey?: string | null;
  readonly exitLabel?: string | null;
  readonly exitRegion?: string | null;
  readonly exitDomain?: string | null;
  readonly exitIp?: string | null;
  readonly outboundTag?: string | null;
  readonly routeStatus?: TrafficClientRouteStatus;
  readonly warnings: readonly string[];
}

export interface AdminScanNodesResult {
  readonly scannedNodes: number;
  readonly nodeErrors: ReadonlyArray<{
    readonly nodeId: number;
    readonly nodeCode: string;
    readonly error: string;
  }>;
  readonly filteredDisabledInboundClients: number;
  readonly filteredProbeClients: number;
  readonly skippedAlreadyBoundClients: number;
  readonly candidates: readonly AdminScanCandidate[];
}

export interface AdminLinkableServiceTarget {
  readonly serviceId: number;
  readonly orderRef: string;
  readonly ownerEmail: string | null;
  readonly contact: string | null;
  readonly serviceStatus: "pending_open" | "open";
  readonly typeId: string;
  readonly regionId: string;
  readonly ispId: string;
  readonly specId: string | null;
  readonly durationId: string;
  readonly suggestedQuota2xBytes: number;
  readonly suggestedDurationMonths: number;
  readonly endsAt: string | null;
  readonly boundAccountId: number | null;
}

export interface AdminLinkableGrantTarget {
  readonly grantId: number;
  readonly label: string;
  readonly ownerEmail: string;
  readonly deliveryStatus: "pending_open" | "open";
  readonly typeId: string | null;
  readonly specId: string | null;
  readonly durationId: string | null;
  readonly suggestedQuota2xBytes: number;
  readonly suggestedDurationMonths: number;
  readonly endsAt: string | null;
  readonly boundAccountId: number | null;
}

export interface AdminLinkableTargets {
  readonly services: readonly AdminLinkableServiceTarget[];
  readonly grants: readonly AdminLinkableGrantTarget[];
}

export interface AdminDeliverToBuyerPayload {
  readonly enabled: boolean;
  readonly monitorTargetKey?: string | null;
  readonly lineLabel?: string;
  readonly allowUnbound?: boolean;
}

export interface AdminImportGroupPayload {
  readonly accountKey: string;
  readonly displayName: string;
  readonly monthlyQuotaBytes: number;
  readonly cycleDays: number;
  readonly standaloneEndsAt: string | null;
  readonly isLiveProtected: boolean;
  readonly importCurrentUsage: boolean;
  readonly bindings: ReadonlyArray<{
    readonly nodeId: number;
    readonly clientEmail: string;
    readonly role: TrafficBindingRole;
  }>;
}

export interface CandidateDraftEdit {
  readonly selected: boolean;
  readonly accountKey: string;
  readonly displayName: string;
  readonly quotaGiB: string;
  readonly role: TrafficBindingRole;
  readonly isLiveProtected: boolean;
}

export const GIB_BYTES = 1024 * 1024 * 1024;

export function formatBytesGiB(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0.0 GiB";
  const gib = bytes / GIB_BYTES;
  if (gib >= 100) return `${gib.toFixed(0)} GiB`;
  if (gib >= 10) return `${gib.toFixed(1)} GiB`;
  return `${gib.toFixed(2)} GiB`;
}

export function gibToBytes(gib: number): number {
  if (!Number.isFinite(gib) || gib <= 0) return 0;
  return Math.round(gib * GIB_BYTES);
}

export function bytesToGiBString(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0";
  const gib = bytes / GIB_BYTES;
  return Number.isInteger(gib) ? String(gib) : gib.toFixed(1);
}

export function suggestClientEmail(
  role: TrafficBindingRole,
  accountKey: string,
  legIndex1Based = 1,
): string {
  const sanitized = accountKey
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, "")
    .slice(0, 36);
  if (sanitized.length === 0) return "";
  const prefix =
    role === "app" ? "app" : role === "backup" ? "bak" : "live";
  const seq = String(Math.max(1, legIndex1Based)).padStart(2, "0");
  return `${prefix}-${sanitized}-${seq}`;
}

export function groupSelectedCandidatesForImport(
  candidates: readonly AdminScanCandidate[],
  edits: Readonly<Record<string, CandidateDraftEdit>>,
  importCurrentUsage: boolean,
): AdminImportGroupPayload[] {
  // A blank, unverified remote cap must never become an unlimited account.
  if (candidates.some((candidate) => {
    const draft = edits[candidate.candidateId];
    return draft?.selected && candidate.suggestedQuota2xBytes == null &&
      (draft.quotaGiB.trim() === "" || !Number.isFinite(Number(draft.quotaGiB)) || Number(draft.quotaGiB) < 0);
  })) return [];
  const byKey = new Map<
    string,
    {
      accountKey: string;
      displayName: string;
      monthlyQuotaBytes: number;
      cycleDays: number;
      standaloneEndsAt: string | null;
      isLiveProtected: boolean;
      bindings: Array<{
        nodeId: number;
        clientEmail: string;
        role: TrafficBindingRole;
      }>;
    }
  >();

  for (const cand of candidates) {
    const draft = edits[cand.candidateId];
    if (draft === undefined || !draft.selected) continue;
    const normalizedKey = draft.accountKey.trim().toLowerCase();
    if (normalizedKey.length === 0) continue;
    const quotaGiBNum = Number.parseFloat(draft.quotaGiB);
    const quotaBytes =
      Number.isFinite(quotaGiBNum) && quotaGiBNum > 0
        ? gibToBytes(quotaGiBNum)
        : 0;
    const candCycleDays =
      cand.suggestedCycleDays !== undefined &&
      Number.isSafeInteger(cand.suggestedCycleDays) &&
      cand.suggestedCycleDays >= 0 &&
      cand.suggestedCycleDays <= 366
        ? cand.suggestedCycleDays
        : 30;

    const existing = byKey.get(normalizedKey);
    if (existing === undefined) {
      byKey.set(normalizedKey, {
        accountKey: normalizedKey,
        displayName: draft.displayName.trim() || normalizedKey,
        monthlyQuotaBytes: quotaBytes,
        cycleDays: candCycleDays,
        standaloneEndsAt: cand.suggestedEndsAt,
        isLiveProtected: draft.isLiveProtected,
        bindings: [
          {
            nodeId: cand.nodeId,
            clientEmail: cand.clientEmail,
            role: draft.role,
          },
        ],
      });
    } else {
      existing.monthlyQuotaBytes = Math.max(
        existing.monthlyQuotaBytes,
        quotaBytes,
      );
      if (candCycleDays > 0 && existing.cycleDays === 0) {
        existing.cycleDays = candCycleDays;
      }
      if (cand.suggestedEndsAt !== null) {
        if (
          existing.standaloneEndsAt === null ||
          Date.parse(cand.suggestedEndsAt) > Date.parse(existing.standaloneEndsAt)
        ) {
          existing.standaloneEndsAt = cand.suggestedEndsAt;
        }
      }
      if (draft.isLiveProtected) {
        existing.isLiveProtected = true;
      }
      existing.bindings.push({
        nodeId: cand.nodeId,
        clientEmail: cand.clientEmail,
        role: draft.role,
      });
    }
  }

  return Array.from(byKey.values()).map((g) => ({
    accountKey: g.accountKey,
    displayName: g.displayName,
    monthlyQuotaBytes: g.monthlyQuotaBytes,
    cycleDays: g.cycleDays,
    standaloneEndsAt: g.standaloneEndsAt,
    isLiveProtected: g.isLiveProtected,
    importCurrentUsage,
    bindings: g.bindings,
  }));
}

export class TrafficAdminApiError extends Error {
  readonly code: string;
  readonly status: number | null;

  constructor(code: string, status: number | null = null) {
    super(code);
    this.name = "TrafficAdminApiError";
    this.code = code;
    this.status = status;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function errorCode(value: unknown): string | null {
  if (
    !isRecord(value) ||
    !isRecord(value.error) ||
    typeof value.error.code !== "string"
  ) {
    return null;
  }
  return value.error.code;
}

async function requestJson<T>(
  url: string,
  init: RequestInit,
  signal?: AbortSignal,
): Promise<T> {
  let response: Response;
  try {
    response = await fetch(url, {
      ...init,
      credentials: "same-origin",
      signal,
    });
  } catch (error) {
    if (error instanceof DOMException && error.name === "AbortError") {
      throw error;
    }
    throw new TrafficAdminApiError("network_error");
  }

  let value: unknown;
  try {
    value = await response.json();
  } catch {
    throw new TrafficAdminApiError("invalid_response", response.status);
  }
  if (!response.ok) {
    throw new TrafficAdminApiError(
      errorCode(value) ?? "request_failed",
      response.status,
    );
  }
  return value as T;
}

function csrfHeaders(csrfToken: string, hasBody = true): Record<string, string> {
  return hasBody
    ? {
        "Content-Type": "application/json",
        "X-CSRF-Token": csrfToken,
      }
    : {
        "X-CSRF-Token": csrfToken,
      };
}

export async function getAdminTrafficOverview(
  signal?: AbortSignal,
): Promise<AdminTrafficOverview> {
  return requestJson<AdminTrafficOverview>(
    "/api/admin/traffic/overview",
    { method: "GET" },
    signal,
  );
}

export async function getAdminTrafficLinkableTargets(
  signal?: AbortSignal,
): Promise<AdminLinkableTargets> {
  return requestJson<AdminLinkableTargets>(
    "/api/admin/traffic/linkable-targets",
    { method: "GET" },
    signal,
  );
}

export async function pollAdminTrafficNow(
  csrfToken: string,
): Promise<AdminTrafficOverview> {
  return requestJson<AdminTrafficOverview>("/api/admin/traffic/poll-now", {
    method: "POST",
    headers: csrfHeaders(csrfToken, false),
  });
}

export async function patchAdminTrafficSettings(
  csrfToken: string,
  patch: {
    readonly enforceMode?: TrafficEnforceMode;
    readonly pollIntervalSec?: number;
    readonly webhookUrl?: string | null;
  },
): Promise<{ readonly settings: AdminTrafficSettings }> {
  return requestJson<{ readonly settings: AdminTrafficSettings }>(
    "/api/admin/traffic/settings",
    {
      method: "PATCH",
      headers: csrfHeaders(csrfToken),
      body: JSON.stringify(patch),
    },
  );
}

export async function resetAdminTrafficCircuitBreaker(
  csrfToken: string,
): Promise<{ readonly settings: AdminTrafficSettings }> {
  return requestJson<{ readonly settings: AdminTrafficSettings }>(
    "/api/admin/traffic/settings/reset-circuit-breaker",
    {
      method: "POST",
      headers: csrfHeaders(csrfToken, false),
    },
  );
}

export async function createAdminXuiNode(
  csrfToken: string,
  input: {
    readonly code: string;
    readonly label: string;
    readonly region?: string;
    readonly relayDomain?: string;
    readonly relayIp?: string;
    readonly publicHost?: string;
    readonly baseUrl: string;
    readonly apiToken: string;
    readonly billingMultiplier: 1 | 2;
  },
): Promise<{ readonly node: AdminXuiNode }> {
  return requestJson<{ readonly node: AdminXuiNode }>(
    "/api/admin/traffic/nodes",
    {
      method: "POST",
      headers: csrfHeaders(csrfToken),
      body: JSON.stringify(input),
    },
  );
}

export async function patchAdminXuiNode(
  csrfToken: string,
  nodeId: number,
  patch: {
    readonly label?: string;
    readonly region?: string | null;
    readonly relayDomain?: string | null;
    readonly relayIp?: string | null;
    readonly publicHost?: string | null;
    readonly baseUrl?: string;
    readonly apiToken?: string;
    readonly billingMultiplier?: 1 | 2;
    readonly isEnabled?: boolean;
  },
): Promise<{ readonly node: AdminXuiNode }> {
  return requestJson<{ readonly node: AdminXuiNode }>(
    `/api/admin/traffic/nodes/${nodeId}`,
    {
      method: "PATCH",
      headers: csrfHeaders(csrfToken),
      body: JSON.stringify(patch),
    },
  );
}

export async function deleteAdminXuiNode(
  csrfToken: string,
  nodeId: number,
): Promise<void> {
  await requestJson<{ readonly deleted: boolean }>(
    `/api/admin/traffic/nodes/${nodeId}`,
    {
      method: "DELETE",
      headers: csrfHeaders(csrfToken, false),
    },
  );
}

export async function testAdminXuiNode(
  csrfToken: string,
  nodeId: number,
): Promise<{
  readonly ok: boolean;
  readonly inboundCount: number;
  readonly enabledInboundCount: number;
  readonly clientCount: number;
  readonly error: string | null;
}> {
  return requestJson(`/api/admin/traffic/nodes/${nodeId}/test`, {
    method: "POST",
    headers: csrfHeaders(csrfToken, false),
  });
}

export async function scanAdminTrafficImport(
  csrfToken: string,
): Promise<AdminScanNodesResult> {
  return requestJson<AdminScanNodesResult>("/api/admin/traffic/scan-import", {
    method: "POST",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify({}),
  });
}

export async function importAdminTrafficGroups(
  csrfToken: string,
  groups: readonly AdminImportGroupPayload[],
): Promise<{
  readonly importedCount: number;
  readonly accounts: readonly AdminTrafficAccount[];
}> {
  return requestJson("/api/admin/traffic/import", {
    method: "POST",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify({ groups }),
  });
}

export async function patchAdminTrafficAccount(
  csrfToken: string,
  accountId: number,
  patch: {
    readonly displayName?: string;
    readonly monthlyQuotaBytes?: number;
    readonly cycleDays?: number;
    readonly standaloneEndsAt?: string | null;
    readonly serviceId?: number | null;
    readonly grantId?: number | null;
    readonly isLiveProtected?: boolean;
    readonly autoEnforce?: boolean;
    readonly note?: string | null;
    readonly deliverToBuyer?: AdminDeliverToBuyerPayload;
  },
): Promise<{ readonly account: AdminTrafficAccount }> {
  return requestJson(`/api/admin/traffic/accounts/${accountId}`, {
    method: "PATCH",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify(patch),
  });
}

export async function deliverAdminTrafficAccountToBuyer(
  csrfToken: string,
  accountId: number,
  payload: AdminDeliverToBuyerPayload,
): Promise<{ readonly account: AdminTrafficAccount }> {
  return requestJson(`/api/admin/traffic/accounts/${accountId}/deliver`, {
    method: "POST",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify(payload),
  });
}

export async function topupAdminTrafficAccount(
  csrfToken: string,
  accountId: number,
  addBytes2x: number,
): Promise<{ readonly account: AdminTrafficAccount }> {
  return requestJson(`/api/admin/traffic/accounts/${accountId}/topup`, {
    method: "POST",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify({ addBytes2x }),
  });
}

export async function extendAdminTrafficAccountExpiry(
  csrfToken: string,
  accountId: number,
  addDays: number,
  options?: { readonly resetCycle?: boolean },
): Promise<{ readonly account: AdminTrafficAccount }> {
  const payload =
    options?.resetCycle === true ? { addDays, resetCycle: true } : { addDays };
  return requestJson(`/api/admin/traffic/accounts/${accountId}/extend-expiry`, {
    method: "POST",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify(payload),
  });
}

export async function resetAdminTrafficAccountCycle(
  csrfToken: string,
  accountId: number,
): Promise<{ readonly account: AdminTrafficAccount }> {
  return requestJson(`/api/admin/traffic/accounts/${accountId}/reset-cycle`, {
    method: "POST",
    headers: csrfHeaders(csrfToken, false),
  });
}

export async function setAdminTrafficAccountEnable(
  csrfToken: string,
  accountId: number,
  enable: boolean,
): Promise<{ readonly account: AdminTrafficAccount }> {
  const action = enable ? "enable" : "disable";
  return requestJson(`/api/admin/traffic/accounts/${accountId}/${action}`, {
    method: "POST",
    headers: csrfHeaders(csrfToken, false),
  });
}

export async function generateAdminTrafficSubToken(
  csrfToken: string,
  accountId: number,
  rotate = false,
): Promise<{
  readonly rawToken: string;
  readonly subPath: string;
  readonly rotated: boolean;
}> {
  return requestJson(`/api/admin/traffic/accounts/${accountId}/sub-token`, {
    method: "POST",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify({ rotate }),
  });
}

export interface AdminNodeInboundOption {
  readonly id: number;
  readonly port: number;
  readonly protocol: string;
  readonly remark: string;
  readonly defaultFlow: string;
  readonly requiresRoutingConfirm: boolean;
  readonly clientCount: number;
}

export interface AdminNodeUnboundClientOption {
  readonly inboundId: number;
  readonly inboundPort: number;
  readonly inboundProtocol: string;
  readonly inboundRemark: string;
  readonly clientUuid: string;
  readonly clientEmail: string;
  readonly comment: string;
  readonly currentUsed2xBytes: number;
  readonly exitGroupKey?: string | null;
  readonly exitLabel?: string | null;
  readonly outboundTag?: string | null;
  readonly routeStatus?: TrafficClientRouteStatus;
  readonly isWgCarrierOnly?: boolean;
}

export type TrafficTerminalProfile =
  | "wg_carrier"
  | "wireguard_full"
  | "socks_app";

export function defaultTerminalProfileForRole(
  role: TrafficBindingRole,
): TrafficTerminalProfile {
  if (role === "app") return "socks_app";
  if (role === "primary") return "wireguard_full";
  return "wg_carrier";
}

export type AdminAddLegPayload =
  | {
      readonly mode: "bind_existing";
      readonly nodeId: number;
      readonly clientEmail: string;
      readonly role: TrafficBindingRole;
      readonly importCurrentUsage: boolean;
      readonly excludeFromSub?: boolean;
    }
  | {
      readonly mode: "create_remote";
      readonly nodeId: number;
      readonly inboundId: number;
      readonly clientEmail: string;
      readonly comment: string;
      readonly role: TrafficBindingRole;
      readonly terminalProfile?: TrafficTerminalProfile;
      readonly targetExitKey?: string | null;
      readonly confirmPort443Routing?: boolean;
      readonly excludeFromSub?: boolean;
    };

export async function getAdminXuiNodePanelUrl(
  nodeId: number,
): Promise<{ readonly panelUrl: string }> {
  return requestJson(`/api/admin/traffic/nodes/${nodeId}/panel-url`, {
    method: "GET",
  });
}

export async function getAdminXuiNodeProvisioningOptions(
  nodeId: number,
  signal?: AbortSignal,
): Promise<{
  readonly inbounds: readonly AdminNodeInboundOption[];
  readonly unboundClients: readonly AdminNodeUnboundClientOption[];
  readonly exitGroups?: readonly AdminXuiNodeExitSummary[];
  readonly hasActiveStream?: boolean;
  readonly activeStreamSummary?: string | null;
}> {
  return requestJson(
    `/api/admin/traffic/nodes/${nodeId}/inbounds`,
    { method: "GET" },
    signal,
  );
}

export async function createAdminTrafficAccount(
  csrfToken: string,
  input: {
    readonly accountKey: string;
    readonly displayName: string;
    readonly monthlyQuotaBytes: number;
    readonly cycleDays: number;
    readonly standaloneEndsAt: string | null;
    readonly serviceId: number | null;
    readonly grantId: number | null;
    readonly isLiveProtected: boolean;
    readonly autoEnforce?: boolean;
    readonly note: string | null;
    readonly initialLeg: AdminAddLegPayload | null;
    readonly deliverToBuyer?: AdminDeliverToBuyerPayload;
  },
): Promise<{ readonly account: AdminTrafficAccount }> {
  return requestJson("/api/admin/traffic/accounts", {
    method: "POST",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify(input),
  });
}

export async function deleteAdminTrafficAccount(
  csrfToken: string,
  accountId: number,
  deleteRemoteClients: boolean,
): Promise<void> {
  await requestJson(`/api/admin/traffic/accounts/${accountId}`, {
    method: "DELETE",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify({ deleteRemoteClients }),
  });
}

export async function addAdminTrafficAccountBinding(
  csrfToken: string,
  accountId: number,
  leg: AdminAddLegPayload,
): Promise<{ readonly account: AdminTrafficAccount }> {
  return requestJson(`/api/admin/traffic/accounts/${accountId}/bindings`, {
    method: "POST",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify(leg),
  });
}

export async function removeAdminTrafficAccountBinding(
  csrfToken: string,
  accountId: number,
  bindingId: number,
  deleteRemoteClient: boolean,
): Promise<{ readonly account: AdminTrafficAccount }> {
  return requestJson(
    `/api/admin/traffic/accounts/${accountId}/bindings/${bindingId}`,
    {
      method: "DELETE",
      headers: csrfHeaders(csrfToken),
      body: JSON.stringify({ deleteRemoteClient }),
    },
  );
}

export async function patchAdminTrafficBinding(
  csrfToken: string,
  accountId: number,
  bindingId: number,
  patch: {
    readonly comment?: string;
    readonly role?: TrafficBindingRole;
    readonly enabled?: boolean;
    readonly clearEmailAlert?: boolean;
    readonly excludeFromSub?: boolean;
    readonly targetExitKey?: string;
  },
): Promise<{ readonly account: AdminTrafficAccount }> {
  return requestJson(
    `/api/admin/traffic/accounts/${accountId}/bindings/${bindingId}`,
    {
      method: "PATCH",
      headers: csrfHeaders(csrfToken),
      body: JSON.stringify(patch),
    },
  );
}

export async function searchAdminTrafficClientsAcrossNodes(
  query = "",
  signal?: AbortSignal,
): Promise<{
  readonly items: readonly AdminCrossNodeClientSearchItem[];
  readonly nodeErrors: ReadonlyArray<{
    readonly nodeId: number;
    readonly nodeCode: string;
    readonly error: string;
  }>;
}> {
  const qs = query.trim().length > 0 ? `?q=${encodeURIComponent(query.trim())}` : "";
  return requestJson(
    `/api/admin/traffic/clients/search${qs}`,
    { method: "GET" },
    signal,
  );
}

export async function putAdminResidentialExitNote(
  csrfToken: string,
  exitKey: string,
  inputOrLabel:
    | string
    | {
        readonly label?: string;
        readonly region?: string;
        readonly exitDomain?: string;
        readonly exitIp?: string;
      },
): Promise<{
  readonly exitKey: string;
  readonly note: string | null;
  readonly region?: string | null;
  readonly exitDomain?: string | null;
  readonly exitIp?: string | null;
}> {
  const payload =
    typeof inputOrLabel === "string" ? { label: inputOrLabel } : inputOrLabel;
  return requestJson(
    `/api/admin/traffic/exits/${encodeURIComponent(exitKey)}/note`,
    {
      method: "PUT",
      headers: csrfHeaders(csrfToken),
      body: JSON.stringify(payload),
    },
  );
}

export async function applyAdminNodePendingRoutesNow(
  csrfToken: string,
  nodeId: number,
  force = false,
): Promise<AdminTrafficOverview & { readonly appliedCount: number }> {
  return requestJson(`/api/admin/traffic/nodes/${nodeId}/apply-pending-routes`, {
    method: "POST",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify({ force }),
  });
}

export async function rollbackAdminNodeRoutingSnapshot(
  csrfToken: string,
  nodeId: number,
  force = false,
): Promise<AdminTrafficOverview & { readonly rolledBackSnapshotId: number }> {
  return requestJson(`/api/admin/traffic/nodes/${nodeId}/rollback-routing`, {
    method: "POST",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify({ force }),
  });
}

export async function updateAdminTrafficBindingComment(
  csrfToken: string,
  accountId: number,
  bindingId: number,
  comment: string,
): Promise<{ readonly account: AdminTrafficAccount }> {
  return patchAdminTrafficBinding(csrfToken, accountId, bindingId, { comment });
}

export async function getAdminTrafficBindingLinks(
  accountId: number,
  bindingId: number,
): Promise<{ readonly links: readonly string[] }> {
  return requestJson(
    `/api/admin/traffic/accounts/${accountId}/bindings/${bindingId}/links`,
    { method: "GET" },
  );
}

export async function extractAdminResidentialExits(
  csrfToken: string,
): Promise<
  AdminTrafficOverview & {
    readonly extractedExits: number;
    readonly extractedHosts: number;
    readonly updatedMounts: number;
    readonly invalidOutboundWarnings: readonly string[];
  }
> {
  return requestJson("/api/admin/traffic/residential-pool/extract", {
    method: "POST",
    headers: csrfHeaders(csrfToken, false),
  });
}

export async function generateAdminResidentialInitScript(
  csrfToken: string,
  input: {
    readonly labelPrefix?: string | null;
    readonly region?: string | null;
    readonly isp?: string | null;
    readonly startPort?: number;
    readonly endPort?: number;
    readonly enableWireguardLive?: boolean;
    readonly wgPort?: number;
    readonly whitelistIps?: string | null;
    readonly autoWhitelistRelays?: boolean;
  },
): Promise<{
  readonly script: string;
  readonly summary: string;
  readonly relayWhitelistIps?: readonly string[];
}> {
  return requestJson("/api/admin/traffic/residential-pool/init-script", {
    method: "POST",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify(input),
  });
}

export async function importAdminResidentialExits(
  csrfToken: string,
  input: {
    readonly rawText: string;
    readonly defaultRegion?: string | null;
    readonly defaultIsp?: string | null;
    readonly allocationMode?: AdminResidentialAllocationMode;
    readonly maxAccounts?: number;
    readonly vendorName?: string | null;
    readonly monthlyCostNote?: string | null;
    readonly monthlyCapBytes?: number;
    readonly upstreamExpiresAt?: string | null;
  },
): Promise<AdminTrafficOverview & { readonly importedCount: number }> {
  return requestJson("/api/admin/traffic/residential-pool/import", {
    method: "POST",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify(input),
  });
}

export async function probeAdminResidentialExits(
  csrfToken: string,
  exitIds?: readonly number[],
): Promise<
  AdminTrafficOverview & {
    readonly probedCount: number;
    readonly okCount: number;
    readonly failedCount: number;
  }
> {
  return requestJson("/api/admin/traffic/residential-pool/probe", {
    method: "POST",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify(exitIds !== undefined ? { exitIds } : {}),
  });
}

export async function inspectAdminResidentialExitsIpIntel(
  csrfToken: string,
  options?: {
    readonly exitIds?: readonly number[];
    readonly probeSocksEgress?: boolean;
    readonly calibrateRegionAndIsp?: boolean;
  },
): Promise<
  AdminTrafficOverview & {
    readonly inspectedCount: number;
    readonly socksEgressDetectedCount: number;
    readonly calibratedCount: number;
    readonly residentialCount: number;
    readonly hostingCount: number;
  }
> {
  return requestJson("/api/admin/traffic/residential-pool/inspect-ip", {
    method: "POST",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify(options ?? {}),
  });
}

export async function patchAdminResidentialExitHost(
  csrfToken: string,
  hostId: number,
  patch: {
    readonly label?: string;
    readonly region?: string | null;
    readonly isp?: string | null;
    readonly monthlyCapBytes?: number;
    readonly billingResetDay?: number;
    readonly vendorName?: string | null;
    readonly monthlyCostNote?: string | null;
    readonly upstreamExpiresAt?: string | null;
    readonly note?: string | null;
  },
): Promise<AdminTrafficOverview> {
  return requestJson(`/api/admin/traffic/residential-pool/hosts/${hostId}`, {
    method: "PATCH",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify(patch),
  });
}

export async function patchAdminResidentialExitMeta(
  csrfToken: string,
  exitId: number,
  patch: {
    readonly label?: string;
    readonly region?: string | null;
    readonly isp?: string | null;
    readonly egressIp?: string | null;
    readonly allocationMode?: AdminResidentialAllocationMode;
    readonly maxAccounts?: number;
    readonly purityStatus?: AdminResidentialPurityStatus;
    readonly purityNote?: string | null;
    readonly upstreamExpiresAt?: string | null;
    readonly note?: string | null;
  },
): Promise<AdminTrafficOverview> {
  return requestJson(`/api/admin/traffic/residential-pool/exits/${exitId}`, {
    method: "PATCH",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify(patch),
  });
}

export async function deleteAdminResidentialExit(
  csrfToken: string,
  exitId: number,
): Promise<AdminTrafficOverview & { readonly deleted: boolean }> {
  return requestJson(`/api/admin/traffic/residential-pool/exits/${exitId}`, {
    method: "DELETE",
    headers: csrfHeaders(csrfToken, false),
  });
}

export async function syncAdminResidentialExitToNodes(
  csrfToken: string,
  exitId: number,
  nodeIds: readonly number[],
): Promise<
  AdminTrafficOverview & {
    readonly syncedNodes: readonly string[];
    readonly queuedIdleNodes: readonly string[];
  }
> {
  return requestJson(
    `/api/admin/traffic/residential-pool/exits/${exitId}/sync-nodes`,
    {
      method: "POST",
      headers: csrfHeaders(csrfToken),
      body: JSON.stringify({ nodeIds }),
    },
  );
}

export async function replaceAdminResidentialExitEndpoint(
  csrfToken: string,
  exitId: number,
  input: {
    readonly protocol: "socks" | "shadowsocks";
    readonly connectHost: string;
    readonly connectPort: number;
    readonly egressIp?: string | null;
    readonly cipherOrFlow?: string | null;
    readonly username?: string | null;
    readonly password?: string | null;
    readonly label?: string;
    readonly region?: string | null;
  },
): Promise<
  AdminTrafficOverview & {
    readonly syncedNodes: readonly string[];
    readonly queuedIdleNodes: readonly string[];
  }
> {
  return requestJson(
    `/api/admin/traffic/residential-pool/exits/${exitId}/replace`,
    {
      method: "POST",
      headers: csrfHeaders(csrfToken),
      body: JSON.stringify(input),
    },
  );
}

export async function detectAdminResidentialExitEgressIp(
  csrfToken: string,
  exitId: number,
): Promise<
  AdminTrafficOverview & {
    readonly egressIp: string;
    readonly loc: string | null;
  }
> {
  return requestJson(
    `/api/admin/traffic/residential-pool/exits/${exitId}/detect-egress-ip`,
    {
      method: "POST",
      headers: csrfHeaders(csrfToken, false),
    },
  );
}

export async function switchAdminNon443BindingPortExit(
  csrfToken: string,
  bindingId: number,
  targetExitId: number,
): Promise<
  AdminTrafficOverview & {
    readonly appliedImmediately: boolean;
  }
> {
  return requestJson(
    `/api/admin/traffic/bindings/${bindingId}/switch-port-exit`,
    {
      method: "POST",
      headers: csrfHeaders(csrfToken),
      body: JSON.stringify({ targetExitId }),
    },
  );
}

export async function upgradeAdminResidentialHostBundle(
  csrfToken: string,
  hostId: number,
  input: {
    readonly rawBundle: string;
    readonly skipPreProbe?: boolean;
  },
): Promise<
  AdminTrafficOverview & {
    readonly upgradedExitId: number;
    readonly consolidatedDuplicateCount: number;
    readonly addedLiveChannelCount: number;
    readonly syncedNodes: readonly string[];
    readonly queuedIdleNodes: readonly string[];
  }
> {
  return requestJson(
    `/api/admin/traffic/residential-pool/hosts/${hostId}/upgrade-bundle`,
    {
      method: "POST",
      headers: csrfHeaders(csrfToken),
      body: JSON.stringify(input),
    },
  );
}

export type AdminOneClickProvisionMode =
  | "new_account"
  | "attach_account"
  | "mount_only";
export type AdminOneClickProvisionExitSource =
  | "pool"
  | "inline_import"
  | "direct_node";
export type AdminOneClickProvisionPreset =
  | "daily_ai"
  | "mobile_live"
  | "router_wg_live"
  | "combo_live_and_ai"
  | "backup_line";

export interface AdminRouterConfirmedIps {
  readonly primaryRelay: string;
  readonly secondaryRelay: string;
  readonly primaryExit: string;
  readonly standbyExit: string;
}

export interface AdminOneClickProvisionPayload {
  readonly mode: AdminOneClickProvisionMode;
  readonly exitSource: AdminOneClickProvisionExitSource;
  readonly preset: AdminOneClickProvisionPreset;
  readonly nodeIds: readonly number[];
  readonly exitId?: number | null;
  readonly routerTopology?: {
    readonly primaryRelayId: number;
    readonly secondaryRelayId: number;
    readonly primaryExitId: number;
    readonly standbyExitId: number;
    readonly requestId: string;
    readonly confirmedIps: AdminRouterConfirmedIps;
  };
  readonly inlineRawText?: string | null;
  readonly inlineRegion?: string | null;
  readonly inlineIsp?: string | null;
  readonly inlineAllocationMode?: AdminResidentialAllocationMode;
  readonly inboundIdByNodeId?: Readonly<Record<string, number>> | null;
  readonly accountId?: number | null;
  readonly accountKey?: string | null;
  readonly displayName?: string | null;
  readonly monthlyQuotaBytes?: number;
  readonly cycleDays?: number;
  readonly standaloneEndsAt?: string | null;
  readonly serviceId?: number | null;
  readonly grantId?: number | null;
  readonly autoEnforce?: boolean;
  readonly note?: string | null;
  readonly deliverToBuyer?: AdminDeliverToBuyerPayload;
  readonly skipPreProbe?: boolean;
  readonly autoStageAfterPairing?: boolean;
  readonly inventoryDeviceId?: string | null;
  readonly feishuAppIdSha256?: string | null;
}

export interface AdminOneClickProvisionCreatedLeg {
  readonly bindingId: number;
  readonly nodeId: number;
  readonly nodeCode: string;
  readonly nodeLabel: string;
  readonly inboundPort: number;
  readonly clientEmail: string;
  readonly role: TrafficBindingRole;
  readonly routeStatus: string;
  readonly exitLabel: string | null;
  readonly excludeFromSub: boolean;
  readonly shareLinks: readonly string[];
}

export interface AdminOneClickProvisionProbeItem {
  readonly nodeId: number;
  readonly nodeCode: string;
  readonly success: boolean;
  readonly delayMs: number | null;
  readonly error: string | null;
}

export interface AdminOneClickProvisionResponse extends AdminTrafficOverview {
  readonly mode: AdminOneClickProvisionMode;
  readonly preset: AdminOneClickProvisionPreset;
  readonly idempotentReplay?: boolean;
  readonly stage2OneTimeClaimCode?: string | null;
  readonly stage2OneTimeClaimCommand?: string | null;
  readonly account: AdminTrafficAccount | null;
  readonly subPath: string | null;
  readonly subscriptionUrl: string | null;
  readonly clashSubscriptionUrl: string | null;
  readonly createdLegs: readonly AdminOneClickProvisionCreatedLeg[];
  readonly probeResults: readonly AdminOneClickProvisionProbeItem[];
  readonly preflightStatus: "verified" | "skipped" | "not_applicable";
  readonly deliveryStatus: "ready" | "pending" | "mount_only";
  readonly syncedNodes: readonly string[];
  readonly queuedIdleNodes: readonly string[];
  readonly routerHandoff?: {
    readonly activation?: { readonly deliveryId: string; readonly configurationVersion: string };
    readonly blueprint?: {
      readonly source: "user_tested_blueprint";
      readonly revision: string;
      readonly componentSha256: Readonly<Record<string, string>>;
      readonly format: "openwrt_router_binding_manifest";
      readonly roleIds: Readonly<Record<"R1" | "R2" | "E1" | "E2", number>>;
      readonly requiredDeviceInputs: readonly string[];
      readonly templateExport?: {
        readonly status: "trusted_binding_required";
        readonly executable: false;
        readonly verifiedConnections: Readonly<Record<string, string | number>>;
        readonly missingBindings: readonly string[];
        readonly files: readonly {
          readonly name: string;
          readonly body: string;
          readonly sourceSha256: string;
          readonly templateSha256: string;
          readonly missingBindings: readonly string[];
        }[];
      };
    };
    readonly live: readonly { readonly path: string; readonly relayId: number; readonly exitId: number; readonly bindingId: number }[];
    readonly dailyOverseas: readonly { readonly path: string; readonly relayId: number; readonly exitId: number; readonly bindingId: number }[];
    readonly startupPolicy: {
      readonly e1FailureBeforeStandbySeconds: number;
      readonly e1StableBeforeReturnSeconds: number;
    };
  };
}

export function invalidateRouterActivationReadbacks(overview: AdminTrafficOverview | null): AdminTrafficOverview | null {
  if (!overview?.accounts.some((account) => account.routerActivation?.status === "confirmed")) return overview;
  return {
    ...overview,
    accounts: overview.accounts.map((account) => account.routerActivation?.status === "confirmed"
      ? { ...account, routerActivation: { ...account.routerActivation, status: "pending" } }
      : account),
  };
}

export function isRouterActivationConfirmed(
  plan: NonNullable<AdminOneClickProvisionResponse["routerHandoff"]>["activation"],
  accountId: number | undefined,
  accounts: readonly Pick<AdminTrafficAccount, "id" | "routerActivation">[],
): boolean {
  if (!plan || accountId === undefined) return false;
  const activation = accounts.find((account) => account.id === accountId)?.routerActivation;
  return activation?.status === "confirmed" &&
    activation.identity?.deliveryId === plan.deliveryId &&
    activation.identity.configurationVersion === plan.configurationVersion;
}

export function canDeliverOneClickSubscription(
  result: Pick<AdminOneClickProvisionResponse, "deliveryStatus" | "preflightStatus" | "subscriptionUrl">,
): boolean {
  return result.deliveryStatus === "ready" && Boolean(result.subscriptionUrl) &&
    (result.preflightStatus === "verified" || result.preflightStatus === "not_applicable");
}

export function trafficIpLiteral(value: string | null | undefined): string | null {
  const ip = value?.trim().replace(/^\[([^\]]+)\]$/, "$1") ?? "";
  if (/^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(ip)) {
    return ip.split(".").every((part) => Number(part) <= 255) ? ip : null;
  }
  if (!ip.includes(":") || !/^[a-f\d:.]+$/i.test(ip)) return null;
  try {
    return new URL(`http://[${ip}]/`).hostname.slice(1, -1);
  } catch {
    return null;
  }
}

export type AdminAccountActivity = "streaming" | "grace" | "stale" | "idle";
export type AdminBusinessScenario = "daily" | "mobile" | "router" | "mixed" | "unknown";

export function localExitMountUse(primary: number, standby: number): "primary" | "standbyOnly" | "noLocalPrimary" | "unknown" {
  if (![primary, standby].every((value) => Number.isSafeInteger(value) && value >= 0)) return "unknown";
  if (primary > 0) return "primary";
  return standby > 0 ? "standbyOnly" : "noLocalPrimary";
}

export function isFreshRelayEvidence(node: AdminXuiNode | undefined, nowMs: number): boolean {
  return node?.isEnabled === true && node.lastSyncStatus === "ok" &&
    node.routingEvidence === "ready" && Date.parse(node.routingEvidenceExpiresAt ?? "") >= nowMs;
}

export function isFreshTrafficBinding(
  binding: AdminTrafficBinding,
  nodes: ReadonlyMap<number, AdminXuiNode>,
  nowMs: number,
): boolean {
  const node = nodes.get(binding.nodeId);
  return isFreshRelayEvidence(node, nowMs) && !!binding.lastPolledAt && binding.lastPolledAt === node?.lastSyncedAt;
}

export function adminAccountActivity(
  account: AdminTrafficAccount, nodes: ReadonlyMap<number, AdminXuiNode>, nowMs: number,
): AdminAccountActivity {
  const legs = account.bindings.filter((binding) => binding.remoteEnabled);
  if (legs.some((binding) => binding.currentUpKbps >= 300 && isFreshTrafficBinding(binding, nodes, nowMs))) {
    return "streaming";
  }
  if (legs.some((binding) => !isFreshTrafficBinding(binding, nodes, nowMs))) return "stale";
  const last = Date.parse(account.lastLiveActivityAt ?? "");
  if (legs.length > 0 && account.isLiveProtected && nowMs >= last && nowMs - last < 10 * 60_000) return "grace";
  return "idle";
}

export function adminCarrierRouteEvidence(exits: readonly AdminResidentialPoolExit[]): ReadonlySet<string> {
  return new Set(exits.filter((entry) => entry.exitClass === "wg_carrier")
    .flatMap((entry) => entry.nodeMounts
      .filter((mount) => mount.syncStatus === "synced" && mount.desiredAction === "upsert")
      .map((mount) => `${mount.nodeId}:${mount.outboundTag.toLowerCase()}`)));
}

export function adminBusinessScenario(
  bindings: readonly AdminTrafficBinding[], carriers: ReadonlySet<string>,
): AdminBusinessScenario {
  let router = false;
  let daily = false;
  let mobile = false;
  for (const binding of bindings) {
    if (binding.excludeFromSub && binding.outboundTag &&
        binding.routeStatus === "routed" && carriers.has(`${binding.nodeId}:${binding.outboundTag.toLowerCase()}`)) {
      router = true;
    } else if (binding.excludeFromSub === false && binding.role === "live") {
      mobile = true;
    } else if (binding.excludeFromSub === false && binding.role === "app") {
      daily = true;
    }
  }
  return Number(router) + Number(mobile) + Number(daily) > 1 ? "mixed" :
    router ? "router" : mobile ? "mobile" : daily ? "daily" : "unknown";
}

export function getAccountEnforcement(
  settings: AdminTrafficSettings | undefined, enabled: boolean,
): "auto" | "observe" | "breaker" | "off" {
  if (!settings || settings.enforceMode !== "auto_enforce") return "observe";
  if (settings.circuitBreakerTrippedAt !== null) return "breaker";
  return enabled ? "auto" : "off";
}

export interface AdminResidentialEvidenceGroup {
  readonly key: string;
  readonly verifiedIp: string | null;
  readonly exits: readonly AdminResidentialPoolExit[];
  readonly accountsPrimary: number;
  readonly accountsStandby: number;
  readonly availability: "free" | "occupied" | "unknown";
}

export function groupResidentialEvidence(
  exits: readonly AdminResidentialPoolExit[],
  nowMs = Date.now(),
): readonly AdminResidentialEvidenceGroup[] {
  const groups = new Map<string, AdminResidentialPoolExit[]>();
  for (const exit of exits) {
    const ip = exit.egressEvidenceAt ? trafficIpLiteral(exit.egressIp) : null;
    const key = ip ? `ip:${ip}` : `unconfirmed:${exit.id}`;
    const group = groups.get(key);
    if (group) group.push(exit);
    else groups.set(key, [exit]);
  }
  return [...groups].map(([key, members]) => {
    const verifiedIp = key.startsWith("ip:") ? key.slice(3) : null;
    const accountsPrimary = new Set(members.flatMap((exit) =>
      exit.activePrimaryAccounts.map((account) => account.accountId))).size;
    const accountsStandby = new Set(members.flatMap((exit) =>
      exit.activeBackupAccounts.map((account) => account.accountId))).size;
    const availability = accountsPrimary > 0 || accountsStandby > 0 ? "occupied" :
      verifiedIp !== null && members.some((exit) => exit.isAssignable && exit.healthStatus === "ok" &&
        (exit.upstreamExpiresAt == null || Date.parse(exit.upstreamExpiresAt) > nowMs)) &&
        members.every((exit) => exit.purityStatus !== "polluted_disabled") ? "free" : "unknown";
    return { key, verifiedIp, exits: members, accountsPrimary, accountsStandby, availability };
  });
}

export function wizardRecordedExitIp(
  exit: Pick<AdminResidentialPoolExit, "egressIp" | "connectHost" | "protocol" | "egressEvidenceAt" | "hostId">,
): string | null {
  const ip = trafficIpLiteral(exit.egressIp);
  // A plain SOCKS import also populates egressIp with the connection IP.
  // Permit a direct managed-host SOCKS exit ONLY when backed by real verified egress evidence (`egressEvidenceAt`).
  if (
    exit.protocol === "socks" &&
    ip === trafficIpLiteral(exit.connectHost) &&
    !(exit.hostId != null && typeof exit.egressEvidenceAt === "string" && exit.egressEvidenceAt.length > 0)
  ) {
    return null;
  }
  return ip;
}

export function wizardRecordedRelayIp(
  node: Pick<AdminXuiNode, "relayIp" | "maskedBaseUrl">,
): string | null {
  const ip = trafficIpLiteral(node.relayIp);
  if (!ip || ip.startsWith("127.")) return null;
  try {
    const parsed = new URL(node.maskedBaseUrl);
    const hostIp = trafficIpLiteral(parsed.hostname);
    const effectivePort = Number(parsed.port || (parsed.protocol === "https:" ? "443" : "80"));
    // Withhold IPv6 management endpoints or :443 panel hosts auto-copied into relayIp; dedicated IPv4 management ports are valid.
    if (ip === hostIp && (ip.includes(":") || effectivePort === 443)) return null;
    return ip;
  } catch {
    return null;
  }
}

type RelayOccupancyNode = Pick<
  AdminXuiNode, "id" | "bindingCount" | "lastSyncStatus" | "lastSyncedAt"
>;
type RelayOccupancyAccount = Pick<AdminTrafficAccount, "id" | "status"> & {
  readonly bindings: readonly Pick<
    AdminTrafficBinding, "nodeId" | "remoteEnabled" | "lastPolledAt"
  >[];
};

export function wizardRelayOccupancy(
  nodes: readonly RelayOccupancyNode[],
  accounts: readonly RelayOccupancyAccount[] | null | undefined,
): ReadonlyMap<number, number | null> {
  const counts = new Map<number, number | null>();
  if (!Array.isArray(accounts) || accounts.some((account) => !Array.isArray(account.bindings))) {
    return counts;
  }
  const relays = new Map(nodes.map((node) => [
    node.id, { bindingRows: 0, confirmed: new Set<number>(), uncertain: new Set<number>(), node },
  ]));
  for (const account of accounts as readonly RelayOccupancyAccount[]) {
    const canOccupy = account.status === "active" || account.status === "pending_offair_disable";
    for (const binding of account.bindings) {
      const relay = relays.get(binding.nodeId);
      if (!relay) continue;
      relay.bindingRows += 1;
      if (!canOccupy || !Number.isSafeInteger(account.id) || account.id <= 0) continue;
      const syncedAt = Date.parse(relay.node.lastSyncedAt ?? "");
      const polledAt = Date.parse(binding.lastPolledAt ?? "");
      if (relay.node.lastSyncStatus !== "ok" || !Number.isFinite(syncedAt) ||
          !Number.isFinite(polledAt) || polledAt < syncedAt ||
          typeof binding.remoteEnabled !== "boolean") {
        relay.uncertain.add(account.id);
      } else if (binding.remoteEnabled) {
        relay.confirmed.add(account.id);
      }
    }
  }
  for (const [id, relay] of relays) {
    const incomplete = relay.bindingRows !== relay.node.bindingCount ||
      [...relay.uncertain].some((id) => !relay.confirmed.has(id));
    counts.set(id, incomplete ? null : relay.confirmed.size);
  }
  return counts;
}

export async function oneClickProvisionAdminTrafficLine(
  csrfToken: string,
  input: AdminOneClickProvisionPayload,
): Promise<AdminOneClickProvisionResponse> {
  return requestJson<AdminOneClickProvisionResponse>(
    "/api/admin/traffic/one-click-provision",
    {
      method: "POST",
      headers: csrfHeaders(csrfToken),
      body: JSON.stringify(input),
    },
  );
}

export const STAGE2_PENDING_ONECLICK_STORAGE_KEY =
  "nsp.adminTraffic.stage2PendingOneClick";

export interface Stage2PendingOneClickRecord {
  readonly requestId: string;
  readonly payloadFingerprint: string;
  readonly displayName: string;
  readonly createdAt: string;
}

export function loadPendingStage2OneClick(): Stage2PendingOneClickRecord | null {
  try {
    const raw = window.sessionStorage.getItem(STAGE2_PENDING_ONECLICK_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    if (
      typeof parsed.requestId === "string" &&
      typeof parsed.payloadFingerprint === "string" &&
      typeof parsed.displayName === "string" &&
      typeof parsed.createdAt === "string"
    ) {
      return {
        requestId: parsed.requestId,
        payloadFingerprint: parsed.payloadFingerprint,
        displayName: parsed.displayName,
        createdAt: parsed.createdAt,
      };
    }
    return null;
  } catch {
    return null;
  }
}

export function savePendingStage2OneClick(record: Stage2PendingOneClickRecord): void {
  try {
    // Strictly stores non-secret request correlation metadata only (NEVER secrets or claim codes).
    window.sessionStorage.setItem(STAGE2_PENDING_ONECLICK_STORAGE_KEY, JSON.stringify(record));
  } catch {
    // Ignore storage quota / private-mode restrictions.
  }
}

export function clearPendingStage2OneClick(): void {
  try {
    window.sessionStorage.removeItem(STAGE2_PENDING_ONECLICK_STORAGE_KEY);
  } catch {
    // Ignore storage restrictions.
  }
}

export async function bindStage2OrderResources(
  csrfToken: string,
  accountId: number,
  input: {
    readonly inventoryDeviceId?: string | null;
    readonly feishuAppIdSha256?: string | null;
  },
): Promise<{
  readonly delivery: AdminRouterDelivery;
  readonly stage2Delivery: AdminRouterStage2DeliverySummary;
  readonly stage2OneTimeClaimCode?: string | null;
  readonly stage2OneTimeClaimCommand?: string | null;
  readonly xr30DeviceInventory: readonly AdminXr30DeviceInventoryItem[];
  readonly feishuAppPool: readonly AdminFeishuAppPoolItem[];
}> {
  return requestJson(`/api/admin/traffic/accounts/${accountId}/stage2/bind-resources`, {
    method: "POST",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify(input),
  });
}

export async function reissueStage2OrderClaimCode(
  csrfToken: string,
  accountId: number,
): Promise<{
  readonly delivery: AdminRouterDelivery;
  readonly stage2Delivery: AdminRouterStage2DeliverySummary;
  readonly stage2OneTimeClaimCode?: string | null;
  readonly stage2OneTimeClaimCommand?: string | null;
}> {
  return requestJson(`/api/admin/traffic/accounts/${accountId}/stage2/reissue-claim-code`, {
    method: "POST",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify({}),
  });
}

export async function retryStage2OrderPostClaimSync(
  csrfToken: string,
  accountId: number,
): Promise<{
  readonly delivery: AdminRouterDelivery;
  readonly stage2Delivery: AdminRouterStage2DeliverySummary;
}> {
  return requestJson(`/api/admin/traffic/accounts/${accountId}/stage2/retry-post-claim`, {
    method: "POST",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify({}),
  });
}

export async function registerFeishuBotOneClick(
  csrfToken: string,
  input: {
    readonly botName?: string;
    readonly appId: string;
    readonly appSecret: string;
    readonly adminOpenIds?: readonly string[];
    readonly enterpriseTenantKey?: string;
  },
): Promise<{
  readonly feishuApp: AdminFeishuAppPoolItem;
  readonly stagedOnFnos?: boolean;
  readonly verifiedBotOpenId?: string;
  readonly feishuAppPool: readonly AdminFeishuAppPoolItem[];
}> {
  return requestJson("/api/admin/traffic/feishu-apps", {
    method: "POST",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify(input),
  });
}

export async function bootstrapXr30RelayNode(
  csrfToken: string,
  nodeId: number,
  input: {
    readonly sshHost?: string;
    readonly sshPort?: number;
    readonly sshPassword?: string;
  } = {},
): Promise<AdminTrafficOverview & { readonly ok: boolean; readonly bootstrap: Record<string, unknown> }> {
  return requestJson(`/api/admin/traffic/nodes/${nodeId}/bootstrap-xr30-relay`, {
    method: "POST",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify(input),
  });
}

export async function bootstrapUsResidentialExitHost(
  csrfToken: string,
  input: {
    readonly sshHost: string;
    readonly sshPort?: number;
    readonly sshPassword?: string;
    readonly label?: string;
    readonly region?: string;
    readonly isp?: string;
    readonly allocationMode?: "exclusive" | "shared";
    readonly maxAccounts?: number;
    readonly standbyWgOnly?: boolean;
  },
): Promise<AdminTrafficOverview & { readonly ok: boolean; readonly bootstrap: Record<string, unknown> }> {
  return requestJson("/api/admin/traffic/residential-exits/bootstrap-us-host", {
    method: "POST",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify(input),
  });
}

export interface FlashedXr30CustomerWifiCard {
  readonly deviceId: string;
  readonly label: string;
  readonly lanAdminIp: string;
  readonly liveWifi: { readonly ssid: string; readonly password: string; readonly gateway: string };
  readonly dailyWifi: { readonly ssid: string; readonly password: string; readonly gateway: string };
  readonly tailscaleIp?: string | null;
}

export async function flashLocalXr30IntoInventory(
  csrfToken: string,
  input: {
    readonly label: string;
    readonly routerHost?: string;
    readonly sshPassword?: string;
    readonly livePsk?: string;
    readonly dailyPsk?: string;
  },
): Promise<{
  readonly ok: boolean;
  readonly flashed: { readonly deviceId: string; readonly label: string };
  readonly customerCard: FlashedXr30CustomerWifiCard | null;
  readonly xr30DeviceInventory: readonly AdminXr30DeviceInventoryItem[];
}> {
  return requestJson("/api/admin/traffic/xr30-inventory/flash-local", {
    method: "POST",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify(input),
  });
}

export async function mintWarehouseXr30EnrollCommand(
  csrfToken: string,
  input: {
    readonly label: string;
    readonly routerHost?: string;
    readonly livePsk?: string;
    readonly dailyPsk?: string;
  },
): Promise<{
  readonly enrollToken: string;
  readonly expiresAt: string;
  readonly enrollApiUrl: string;
  readonly flashCommand: string;
}> {
  return requestJson("/api/admin/traffic/xr30-inventory/enroll-token", {
    method: "POST",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify(input),
  });
}

export async function continueStage3OrderDelivery(
  csrfToken: string,
  accountId: number,
  options?: { readonly runTrialPeerInstall?: boolean },
): Promise<{
  readonly delivery: AdminRouterDelivery;
  readonly stage2Delivery: AdminRouterStage2DeliverySummary;
  readonly stepsExecuted: readonly string[];
  readonly stepsSkipped: readonly string[];
  readonly failureCode: string | null;
}> {
  return requestJson(`/api/admin/traffic/accounts/${accountId}/stage3/continue`, {
    method: "POST",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify({
      ...(options?.runTrialPeerInstall === true ? { runTrialPeerInstall: true } : {}),
    }),
  });
}

export function routerCloneInstallStatusText(
  cloneInstall: AdminRouterCloneInstallSummary | undefined,
  chinese: boolean,
): string | null {
  if (!cloneInstall) return null;
  if (cloneInstall.status === "master_image_missing") {
    return chinese
      ? "整机克隆准备暂不可用：缺少已脱敏 XR30 母版镜像或完整运行目录模板"
      : "Clone preparation unavailable: missing sanitized XR30 master image or runtime directory template";
  }
  if (cloneInstall.status === "master_image_invalid") {
    return chinese
      ? "整机克隆准备已阻断：母版来源、型号或摘要未通过校验"
      : "Clone preparation blocked: master provenance, model, or digest check failed";
  }
  if (cloneInstall.status === "awaiting_device_trust") {
    return chinese
      ? "母版已核验，待设备完成配对领取与三键持钥证明后生成本单增量"
      : "Master verified; awaiting authenticated device claim and 3-WG key PoP before delta overlay";
  }
  if (!cloneInstall.actionAvailable) {
    return chinese
      ? "当前节点与板型组合未配置已审核绑定参数，暂不可生成本单配置"
      : "No reviewed node-role/board combination parameters configured for this order; staging unavailable";
  }
  return chinese
    ? "母版与本单绑定组合已就绪，可一键生成本地暂存配置（晋升仍须独立六路回读）"
    : "Master and bound combination ready for one-click local staging (promotion requires independent 6/6 readback)";
}

export function routerStagedReadbackText(
  readback: AdminRouterStagedConfigReadback | null | undefined,
  chinese: boolean,
): string | null {
  if (!readback) return null;
  if (readback.status === "readback_mismatch") {
    return chinese
      ? `本地暂存配置回读异常（未激活）：${readback.mismatchReason ?? "digest_mismatch"}`
      : `Local staged config readback mismatch (not activated): ${readback.mismatchReason ?? "digest_mismatch"}`;
  }
  const shortDigest = readback.stageBundleSha256 ? readback.stageBundleSha256.slice(0, 12) : "—";
  return chinese
    ? `本单配置已暂存 · ${readback.fileCount} 项 · 摘要 ${shortDigest}`
    : `Order config staged · ${readback.fileCount} files · digest ${shortDigest}`;
}

export function routerStagedDeliveryStateText(
  stagedDelivery: AdminRouterStagedDeliverySnapshot | null | undefined,
  stagedReadback: AdminRouterStagedConfigReadback | null | undefined,
  chinese: boolean,
): string | null {
  if (stagedReadback?.status === "readback_mismatch") {
    return chinese
      ? "本地暂存校验异常，设备拉取已阻断（无有效投递证据）"
      : "Local staged verification mismatch; device fetch blocked (no valid delivery evidence)";
  }
  if (!stagedDelivery) {
    return stagedReadback
      ? chinese
        ? "尚无设备投递或本地应用回执证据"
        : "No device delivery or local apply readback evidence yet"
      : null;
  }
  if (stagedDelivery.status === "queued") {
    return chinese
      ? "已入队待配对设备自动拉取（未应用、未激活，仍须独立六路验收）"
      : "Queued for paired device pull (not applied, not active; independent 6-route proof required)";
  }
  if (stagedDelivery.status === "fetched") {
    return chinese
      ? "设备已拉取当前暂存包，等待本地应用与回读确认（未激活）"
      : "Fetched by paired device; awaiting local apply and readback acknowledgment (not active)";
  }
  if (stagedDelivery.status === "applied_local_verified") {
    const six = stagedDelivery.sixLaneReadback;
    if (six?.status === "verified_6_of_6") {
      return chinese
        ? "独立接收端已核验 6/6（4 路直播 + 2 路日常），本单未正式激活、未计费"
        : "Independent receiver verified 6/6 (4 live + 2 daily); order not activated and not billed";
    }
    if (six?.status === "incomplete") {
      const missingText = six.missingPaths.length > 0 ? six.missingPaths.join(", ") : "unknown";
      return chinese
        ? `独立六路回读未通过：仅核验 ${six.verifiedCount}/6（缺 ${missingText}），未激活`
        : `Independent 6-lane readback incomplete: ${six.verifiedCount}/6 verified (missing ${missingText}); not active`;
    }
    const xp = stagedDelivery.xrayRuntimeProof;
    if (xp?.status === "verified_linux_proc" && xp.procInodesVerified) {
      return chinese
        ? `XR30 真机 Xray 进程与 ${xp.verifiedUdpListeners.length} 个回环 UDP 监听（/proc）已核验并退出（非六路通联、未激活，仍须独立六路验收）`
        : `XR30 native Xray process & ${xp.verifiedUdpListeners.length} loopback UDP listeners (/proc) verified and torn down (not 6-route proof, not active)`;
    }
    if (xp?.status === "local_non_linux_config_test_only") {
      return chinese
        ? "已本地暂存应用并通过本机受控 Xray 配置检查（非 XR30 真机 /proc 证明、未激活）"
        : "Applied locally with controlled host Xray config check only (not XR30 /proc proof, not active)";
    }
    const gapNote =
      stagedDelivery.evidenceOrigin === "local_isolated_consumer" || stagedDelivery.capabilityGap
        ? chinese
          ? " · 仅隔离消费端回读（非 OpenWrt 运行态）"
          : " · isolated local consumer readback only (not OpenWrt runtime)"
        : "";
    return chinese
      ? `设备本地应用回读已核验（未正式激活，仍待独立六路运行态验证）${gapNote}`
      : `Device local apply readback verified (not activated; awaiting independent 6-route runtime proof)${gapNote}`;
  }
  if (stagedDelivery.status === "failed_reverted") {
    const reason = stagedDelivery.failureCode ? ` · ${stagedDelivery.failureCode}` : "";
    return chinese
      ? `设备应用失败并已自动回滚至上一版本（未激活）${reason}`
      : `Device apply failed and safely reverted to prior version (not active)${reason}`;
  }
  const reason = stagedDelivery.failureCode ? ` · ${stagedDelivery.failureCode}` : "";
  return chinese
    ? `设备应用失败且回滚未确认，请人工核查${reason}`
    : `Device apply failed; rollback unconfirmed — manual inspection required${reason}`;
}

export function routerRemoteManagementStatusText(
  remoteManagement: AdminRouterRemoteManagementSummary | null | undefined,
  chinese: boolean,
): string | null {
  if (!remoteManagement) return null;
  if (!remoteManagement.componentMatrixProven || remoteManagement.missingRequiredComponents.length > 0) {
    const missingList = remoteManagement.missingRequiredComponents.join(", ");
    return chinese
      ? `远程 LuCI（Tailscale / 原生 WireGuard 状态）未就绪：缺少已核验原生组件（${missingList || "组件清单缺失"}），不影响基础配置暂存`
      : `Remote LuCI (Tailscale / native WireGuard status) not ready: missing verified native components (${missingList || "manifest missing"}); core staging remains unaffected`;
  }
  const wgIfaces = remoteManagement.wireguardInterfaces.join("/");
  const zhStatus =
    remoteManagement.tailscaleZhCnInstalled && remoteManagement.wireguardZhCnInstalled
      ? chinese ? " · 含已核验中文语言包" : " · verified zh-cn i18n"
      : remoteManagement.tailscaleZhCnInstalled || remoteManagement.wireguardZhCnInstalled
        ? chinese ? " · 仅部分已核验中文语言包" : " · partial verified zh-cn i18n"
        : "";
  const prepTag = remoteManagement.masterOverlayEligible
    ? chinese ? "可单独准备母版覆盖（未随客户订单下发、未启用）" : "eligible for separate master overlay prep (not in customer order delivery; disabled)"
    : chinese ? "母版组件未完整" : "master components incomplete";
  return chinese
    ? `原生 LuCI（VPN -> Tailscale / Status -> WireGuard ${wgIfaces}）${prepTag}${zhStatus}；远程管理仍未就绪（须单独核验本地守护进程、机主交互认证与尾网远端可达）`
    : `Native LuCI (VPN -> Tailscale / Status -> WireGuard ${wgIfaces}) ${prepTag}${zhStatus}; remote access not ready (separate local daemon, owner interactive auth, and tailnet LuCI reachability proof required)`;
}

export function routerStandardSampleStatusText(
  standardSample: AdminRouterStandardSampleSummary | null | undefined,
  chinese: boolean,
): string | null {
  if (!standardSample) return null;
  const shortDigest = standardSample.supplementBundleSha256 ? standardSample.supplementBundleSha256.slice(0, 12) : "—";
  if (standardSample.status === "profile_ready_not_staged") {
    return chinese
      ? "标准持久化补充已开启（待按母版生成本单配置后同步暂存；不触动现有 Tailscale/LuCI 与 01-ts-xr30.nft）"
      : "Standard persistent supplement enabled (staged alongside order config; existing Tailscale/LuCI & 01-ts-xr30.nft untouched)";
  }
  if (standardSample.status === "queued" || standardSample.status === "fetched") {
    return chinese
      ? `标准持久化补充已暂存 · ${standardSample.fileCount} 项 · 摘要 ${shortDigest}（${standardSample.status === "fetched" ? "设备已拉取" : "待设备拉取"}，未激活）`
      : `Standard supplement staged · ${standardSample.fileCount} files · digest ${shortDigest} (${standardSample.status === "fetched" ? "fetched by device" : "awaiting device fetch"}, not active)`;
  }
  if (standardSample.status === "applied_pending_local_secrets") {
    const pending = standardSample.pendingLocalSecretFunctions.join(", ");
    return chinese
      ? `标准样机配置已设备自报落盘（未完成实机断电重启验证；待本机密文/显式授权项：${pending || "本机密文"}；未正式激活，现有 Tailscale/LuCI 未触动）`
      : `Device-reported local apply only (physical reboot unverified; pending local secrets/explicit authorization: ${pending || "local secrets"}; not formally active; Tailscale/LuCI untouched)`;
  }
  if (standardSample.status === "applied_durable_ready_pending_independent_six") {
    const pendingNote =
      standardSample.pendingLocalSecretFunctions.length > 0
        ? chinese
          ? ` · 待显式授权/未启用项：${standardSample.pendingLocalSecretFunctions.join(", ")}`
          : ` · pending explicit authorization/inert: ${standardSample.pendingLocalSecretFunctions.join(", ")}`
        : "";
    return chinese
      ? `标准样机已收到设备自报持久化回执（未完成实机断电重启验证 · ${standardSample.enabledOwnedServices.length} 项自有服务${pendingNote}；未正式激活，独立六路与计费仍独立验证）`
      : `Device-reported standard persistence received (physical reboot unverified · ${standardSample.enabledOwnedServices.length} owned services${pendingNote}; not formally active; independent 6-route proof & billing remain separate)`;
  }
  const reason = standardSample.failureCode ? ` · ${standardSample.failureCode}` : "";
  if (standardSample.status === "failed_reverted") {
    return chinese
      ? `标准样机应用失败并已自动回滚至上一有效代次（未激活）${reason}`
      : `Standard sample apply failed and safely reverted to prior valid generation (not active)${reason}`;
  }
  return chinese
    ? `标准样机应用失败且回滚未确认，请人工核查${reason}`
    : `Standard sample apply failed; rollback unconfirmed — manual check required${reason}`;
}

export function routerLiveGuardianSampleStatusText(
  sample: AdminRouterLiveGuardianSampleSummary | null | undefined,
  chinese: boolean,
): string | null {
  if (!sample) return null;
  if (sample.status === "readback_mismatch") {
    const conflictTag = sample.bindingConflictCode ? ` · ${sample.bindingConflictCode}` : "";
    return chinese
      ? `本地 Live-Guardian 样机工作区回读异常（${sample.clientId} · ${sample.mismatchReason ?? "mismatch"}${conflictTag}；已拒写，远端未执行）`
      : `Local Live-Guardian sample workspace readback mismatch (${sample.clientId} · ${sample.mismatchReason ?? "mismatch"}${conflictTag}; write blocked, no remote actions)`;
  }
  if (sample.status === "ready_for_local_onboard") {
    return chinese
      ? `本地 Live-Guardian 样机托管待初始化（${sample.clientId} · 入口 ${sample.entrypoint} 1→5；仅本地隔离执行，远端/飞书群菜单未启用，隔离端口 ${sample.isolatedMenuPort} 未启动）`
      : `Local Live-Guardian sample ready for 1->5 local onboard (${sample.clientId} · ${sample.entrypoint}; isolated local only, remote/Feishu menu disabled, isolated port ${sample.isolatedMenuPort} not started)`;
  }
  const stepParts = sample.steps.map((s) => `${s.step}:${s.status}`).join(", ");
  const exitText =
    sample.exit20ColStatus === "enabled"
      ? sample.exit20ColObservedAtCst
        ? chinese
          ? `E1/E2分户20列运行中已回读(${sample.exit20ColObservedAtCst} · 未断言systemd开机自启)`
          : `E1/E2 20-col fresh running readback (${sample.exit20ColObservedAtCst}; systemd enablement not auto-claimed)`
        : chinese ? "出口20列已启用" : "exit 20-col enabled"
      : chinese ? "E1/E2分户20列未启(UNKNOWN)" : "E1/E2 20-col UNKNOWN (not enabled)";
  const adoptText =
    sample.bindingMode === "adopted_existing_readonly"
      ? chinese
        ? sample.adoptedExistingWithoutReceipt
          ? "只读认领既有权威客服(无原回执·不覆写) · "
          : "只读认领既有权威客服(不覆写) · "
        : sample.adoptedExistingWithoutReceipt
          ? "Read-only adopted existing tenant (no prior receipt, zero overwrite) · "
          : "Read-only adopted existing tenant (zero overwrite) · "
      : "";
  const archiveText =
    sample.blackboxArchiveStatus === "trusted_archive_present"
      ? chinese
        ? ` · 黑匣子归档已核(${(sample.blackboxArchiveRoles ?? []).join("/") || "已归档"} · ${(sample.blackboxArchiveDates ?? []).join(",")})`
        : ` · trusted blackbox archive verified (${(sample.blackboxArchiveRoles ?? []).join("/") || "present"})`
      : sample.blackboxArchiveStatus === "pending_no_trusted_archive"
        ? chinese
          ? sample.archiveDirReady
            ? " · 按户归档目录就绪(黑匣子待摄入)"
            : " · 按户归档待初始化"
          : sample.archiveDirReady
            ? " · tenant archive dir ready (blackbox pending)"
            : " · tenant archive pending"
        : "";
  const feishuText =
    sample.feishuGroupBindAndMenu === "bound_existing_readonly_verified"
      ? chinese
        ? `既有飞书群绑定已核(未发消息) · 端口 ${sample.isolatedMenuPort} 未启动`
        : `existing Feishu bind verified (no outbound send) · port ${sample.isolatedMenuPort} stopped`
      : sample.feishuGroupBindAndMenu === "bound_local_synthetic_no_menu"
        ? chinese
          ? `本户飞书群已关联(本地回环替身 · 非真实飞书群)，菜单未启 · 端口 ${sample.isolatedMenuPort} 未启动`
          : `tenant Feishu group linked (local loopback stand-in · not real Feishu), menu disabled · port ${sample.isolatedMenuPort} stopped`
        : sample.feishuGroupBindAndMenu === "bound_local_no_menu"
          ? chinese
            ? `本户独立飞书群已关联(真实证据 · 真实外发未验)，菜单未启 · 端口 ${sample.isolatedMenuPort} 未启动`
            : `tenant Feishu group linked (real evidence · real outbound unverified), menu disabled · port ${sample.isolatedMenuPort} stopped`
          : sample.feishuGroupBindAndMenu === "bound_local_synthetic_verified"
        ? chinese
          ? `本地回环替身绑定/菜单已核(非真实飞书群 · 真实外发未验) · 端口 ${sample.isolatedMenuPort} 未启动`
          : `local loopback stand-in bind/menu verified (not real Feishu; real outbound unverified) · port ${sample.isolatedMenuPort} stopped`
        : sample.feishuGroupBindAndMenu === "bound_local_verified"
          ? chinese
            ? `本户独立飞书群绑定/菜单本地已核(真实外发未验) · 端口 ${sample.isolatedMenuPort} 未启动`
            : `tenant Feishu bind/menu locally verified (real outbound unverified) · port ${sample.isolatedMenuPort} stopped`
          : sample.feishuGroupReadyToBind === true
            ? chinese
              ? `已备受信参数待管理员入群绑定/建菜单(飞书群绑定/菜单未执行 · 未外发) · 端口 ${sample.isolatedMenuPort} 未启动`
              : `trusted binding params ready, awaiting admin /bind & menu (Feishu bind/menu pending; no outbound) · port ${sample.isolatedMenuPort} stopped`
            : (sample.feishuBindPendingReasons?.length ?? 0) > 0
              ? chinese
                ? `飞书群绑定/菜单未执行(待补本户受信群/管理员/应用参数) · 端口 ${sample.isolatedMenuPort} 未启动`
                : `Feishu bind/menu pending (missing tenant trusted group/admin/app params) · port ${sample.isolatedMenuPort} stopped`
              : chinese
                ? `飞书群绑定/菜单未执行 · 端口 ${sample.isolatedMenuPort} 未启动`
                : `Feishu bind/menu pending · port ${sample.isolatedMenuPort} stopped`;
  const rt = sample.adoptedReadonlyRuntime;
  const runtimeText = rt
    ? (() => {
        const fsLabel =
          rt.fiveSourceReadbackStatus === "verified_current_scoped_receipt" && rt.fiveSourceVerifiedCount === 5
            ? chinese
              ? `同单本窗五源5/5已核(${rt.fiveSourceDateCst})`
              : `current-window 5/5 scoped receipt verified (${rt.fiveSourceDateCst})`
            : rt.fiveSourceReadbackStatus === "partial_or_stale_not_ready"
              ? chinese
                ? `同单本窗五源部分待齐(${rt.fiveSourceVerifiedCount}/5 · 未就绪)`
                : `current-window 5-source partial (${rt.fiveSourceVerifiedCount}/5, not ready)`
              : chinese
                ? "同单本窗五源未知/等待本次采集(UNKNOWN)"
                : "current-window 5-source unknown/awaiting fresh capture (UNKNOWN)";
        return chinese
          ? ` · 本窗联动=${rt.adminLinkStatus} · 双进程=${rt.dualProcessStatus} · ${fsLabel}`
          : ` · window-link=${rt.adminLinkStatus} · dual-proc=${rt.dualProcessStatus} · ${fsLabel}`;
      })()
    : "";
  return chinese
    ? `本地 Live-Guardian 样机已回读（${adoptText}${sample.clientId} · ${sample.workspaceFileCount}/6 文件 · L1-L4=${sample.sandboxL1L4Verified ? "通过" : "异常"} · ${stepParts || sample.status} · ${exitText}${archiveText} · ${feishuText}${runtimeText}）`
    : `Local Live-Guardian sample readback (${adoptText}${sample.clientId} · ${sample.workspaceFileCount}/6 files · L1-L4=${sample.sandboxL1L4Verified ? "ok" : "fail"} · ${stepParts || sample.status} · ${exitText}${archiveText} · ${feishuText}${runtimeText})`;
}

export function routerFnosDeployUnitStatusText(
  unit: AdminRouterLiveGuardianFnosDeployUnitSummary | null | undefined,
  chinese: boolean,
): string | null {
  if (!unit) return null;
  const rd = unit.remoteDelivery;
  const remoteSuffix = (() => {
    if (!rd || rd.mode === "disabled" || rd.status === "channel_disabled") {
      return chinese ? " · 远端部署通道=关闭(默认)" : " · remote deploy channel=disabled (default)";
    }
    if (rd.status === "installed_verified_on_fnos_disk" || rd.status === "idempotent_already_installed") {
      return chinese
        ? ` · fnOS远端落盘回读=成功${rd.verifiedAtCst ? `(${rd.verifiedAtCst})` : ""}(不等于客服上线/设备上线/群菜单已点/远端激活)`
        : ` · fnOS remote disk readback=verified${rd.verifiedAtCst ? ` (${rd.verifiedAtCst})` : ""} (not service/device online, menu active, or activated)`;
    }
    if (rd.status === "pending_fnos_approval_missing") {
      return chinese ? " · fnOS远端部署=待授权(缺fnOS独立预批准)" : " · fnOS remote deploy=pending authorization (fnOS pre-approval missing)";
    }
    if (rd.status === "pending_missing_device_binding") {
      return chinese ? " · fnOS远端部署=待授权(缺可信订单设备绑定承诺)" : " · fnOS remote deploy=pending authorization (missing trusted order device binding)";
    }
    if (rd.status === "pending_missing_tenant_binding" || rd.status === "pending_missing_shared_public_menu_url") {
      return chinese ? " · fnOS远端部署=待授权(缺本户群/应用/共享域名)" : " · fnOS remote deploy=pending authorization (missing tenant/shared URL binding)";
    }
    if (rd.status === "pending_transport_unreachable") {
      return chinese ? " · fnOS远端部署=无回读/通道不可达(可重试续接)" : " · fnOS remote deploy=no readback/unreachable (resumable)";
    }
    if (rd.status === "conflict_rejected") {
      return chinese
        ? ` · fnOS远端部署=冲突拒绝(${rd.reason ?? "conflict"})`
        : ` · fnOS remote deploy=conflict rejected (${rd.reason ?? "conflict"})`;
    }
    return chinese ? " · fnOS远端部署=待触发" : " · fnOS remote deploy=pending execution";
  })();

  if (unit.status === "ready_for_manager_fnos_install") {
    return chinese
      ? `fnOS 分户部署单元：待安装（需 fnOS 独立预批准并校验下方原后台摘要，不等于飞书授权或客服已上线）${remoteSuffix}`
      : `fnOS tenant deploy unit: ready for install (requires independent fnOS approval & exact file SHA below; service not online)${remoteSuffix}`;
  }
  if (unit.status === "pending_missing_tenant_feishu_binding") {
    return chinese
      ? `fnOS 分户部署单元：待授权（缺本户封存群/应用/管理员参数，不等于飞书授权或客服已上线）${remoteSuffix}`
      : `fnOS tenant deploy unit: pending authorization (missing sealed tenant group/app/admin params; service not online)${remoteSuffix}`;
  }
  if (unit.status === "pending_missing_shared_public_menu_url") {
    return chinese
      ? `fnOS 分户部署单元：待授权（缺服务端共享 HTTPS 菜单地址，不等于飞书授权或客服已上线）${remoteSuffix}`
      : `fnOS tenant deploy unit: pending authorization (missing server shared HTTPS menu base URL; service not online)${remoteSuffix}`;
  }
  if (unit.status === "readback_mismatch") {
    return chinese
      ? `fnOS 分户部署单元：摘要不符（文件或摘要回读异常，禁止安装，不等于客服已上线）${remoteSuffix}`
      : `fnOS tenant deploy unit: digest mismatch (file or digest readback mismatch; install blocked, service not online)${remoteSuffix}`;
  }
  return chinese
    ? `fnOS 分户部署单元：待生成（尚未落盘，不等于飞书授权或客服已上线）${remoteSuffix}`
    : `fnOS tenant deploy unit: not generated yet (not on disk; service not online)${remoteSuffix}`;
}

export function routerAutoStageContinuationText(
  continuation: AdminRouterAutoStageContinuationSummary | null | undefined,
  chinese: boolean,
): string | null {
  if (!continuation) return null;
  if (continuation.status === "pending_pairing") {
    return chinese
      ? "同单配对后自动续接已就绪：当前等待设备领取并完成三钥持钥证明（未暂存、未激活、未计费）"
      : "Same-order post-pairing auto-continuation armed: awaiting device claim & 3-key PoP (not staged, not active, not billed)";
  }
  if (continuation.status === "completed") {
    const details = [continuation.stageStatus, continuation.liveGuardianStatus].filter(Boolean).join(" · ");
    return chinese
      ? `设备配对后已自动续接本单暂存与工作区${details ? `（${details}）` : ""}（未激活、未计费）`
      : `Post-pairing auto-stage continuation completed${details ? ` (${details})` : ""} (not activated, not billed)`;
  }
  const code = continuation.failureCode ?? continuation.status;
  if (continuation.status === "rejected_mismatch") {
    return chinese
      ? `设备配对已保留；自动续接因同单范围或摘要不一致已拒绝（${code}）`
      : `Device pairing preserved; auto-stage continuation rejected due to scope/digest mismatch (${code})`;
  }
  return chinese
    ? `设备配对已保留；自动续接暂存或工作区未完成（${code}，已落盘部分保持不变）`
    : `Device pairing preserved; auto-stage continuation failed (${code}; already-committed artifacts preserved)`;
}

export function shouldShowStandaloneLiveGuardianButton(
  canStageFromMaster: boolean,
  liveGuardianSample: AdminRouterLiveGuardianSampleSummary | null | undefined,
): boolean {
  return !canStageFromMaster && liveGuardianSample?.actionAvailable === true;
}

export const ROUTER_STAGED_AUTO_REFRESH_WINDOW_MS = 180_000;

export function shouldShowLegacyReportedLegsRow(
  delivery: Pick<AdminRouterDelivery, "deviceAssigned" | "phase" | "activatedAt" | "cloneInstall">,
): boolean {
  if (!delivery.deviceAssigned || delivery.phase === "active") return false;
  const six = delivery.cloneInstall?.stagedDelivery?.sixLaneReadback;
  if (
    delivery.phase === "claimed" &&
    delivery.activatedAt === null &&
    (six?.status === "verified_6_of_6" || six?.status === "incomplete")
  ) {
    return false;
  }
  return true;
}

export function resolveStockSampleRouterWizard(params: {
  readonly noRemoteWrites: boolean;
  readonly stockSampleWizardScope?: AdminStockSampleWizardScope | null;
  readonly nodes: readonly AdminXuiNode[];
  readonly hosts: readonly AdminResidentialPoolHost[];
  readonly exits: readonly AdminResidentialPoolExit[];
  readonly baseRouterExits: readonly AdminResidentialPoolExit[];
  readonly baseRouterNodes: readonly AdminXuiNode[];
  readonly preset: AdminOneClickProvisionPreset;
  readonly mode: AdminOneClickProvisionMode;
  readonly exitSource: AdminOneClickProvisionExitSource;
  readonly routerRelayIds: readonly [number, number];
  readonly primaryExitId: number;
  readonly standbyExitId: number;
}): {
  readonly activeScope: AdminStockSampleWizardScope | null;
  readonly standbyExits: readonly AdminResidentialPoolExit[];
  readonly routerNodes: readonly AdminXuiNode[];
  readonly isSampleRelayNode: (nodeId: number) => boolean;
  readonly isSampleStandbyExit: (exitId: number) => boolean;
  readonly isExactSampleSelection: boolean;
  readonly sampleBadgeLabel: (chinese: boolean) => string;
} {
  const raw = params.stockSampleWizardScope;
  const posInt = (v: unknown): v is number =>
    typeof v === "number" && Number.isSafeInteger(v) && v >= 1;
  const activeScope: AdminStockSampleWizardScope | null =
    params.noRemoteWrites &&
    params.preset === "router_wg_live" &&
    raw != null &&
    posInt(raw.r1NodeId) &&
    posInt(raw.r2NodeId) &&
    posInt(raw.e1ExitId) &&
    posInt(raw.e2ExitId) &&
    raw.r1NodeId !== raw.r2NodeId &&
    raw.e1ExitId !== raw.e2ExitId
      ? raw
      : null;

  let standbyExits = params.baseRouterExits;
  let sampleStandbyWgExitId: number | null = null;
  if (activeScope !== null && !params.baseRouterExits.some((e) => e.id === activeScope.e2ExitId)) {
    const wgStandby = params.exits.find(
      (e) =>
        e.id === activeScope.e2ExitId &&
        e.exitClass === "wg_carrier" &&
        wizardRecordedExitIp(e) !== null &&
        params.hosts.some((h) => h.id === e.hostId && h.sourceType === "managed_host"),
    );
    if (wgStandby !== undefined) {
      standbyExits = [...params.baseRouterExits, wgStandby];
      sampleStandbyWgExitId = wgStandby.id;
    }
  }

  let routerNodes = params.baseRouterNodes;
  const sampleRelayIds = new Set<number>();
  if (activeScope !== null) {
    const extraRelays: AdminXuiNode[] = [];
    for (const targetId of [activeScope.r1NodeId, activeScope.r2NodeId]) {
      const node = params.nodes.find((n) => n.id === targetId && wizardRecordedRelayIp(n) !== null);
      if (node !== undefined) {
        sampleRelayIds.add(node.id);
        if (!params.baseRouterNodes.some((existing) => existing.id === node.id)) {
          extraRelays.push(node);
        }
      }
    }
    if (extraRelays.length > 0) {
      routerNodes = [...params.baseRouterNodes, ...extraRelays];
    }
  }

  const r1Node = activeScope ? routerNodes.find((n) => n.id === activeScope.r1NodeId) : undefined;
  const r2Node = activeScope ? routerNodes.find((n) => n.id === activeScope.r2NodeId) : undefined;
  const e1Exit = activeScope ? params.baseRouterExits.find((e) => e.id === activeScope.e1ExitId) : undefined;
  const e2Exit = activeScope ? standbyExits.find((e) => e.id === activeScope.e2ExitId) : undefined;
  const r1Ip = r1Node ? wizardRecordedRelayIp(r1Node) : null;
  const r2Ip = r2Node ? wizardRecordedRelayIp(r2Node) : null;
  const e1Ip = e1Exit ? wizardRecordedExitIp(e1Exit) : null;
  const e2Ip = e2Exit ? wizardRecordedExitIp(e2Exit) : null;

  const isExactSampleSelection =
    activeScope !== null &&
    params.mode === "new_account" &&
    params.exitSource === "pool" &&
    params.routerRelayIds[0] === activeScope.r1NodeId &&
    params.routerRelayIds[1] === activeScope.r2NodeId &&
    params.primaryExitId === activeScope.e1ExitId &&
    params.standbyExitId === activeScope.e2ExitId &&
    r1Node !== undefined &&
    r2Node !== undefined &&
    e1Exit !== undefined &&
    e2Exit !== undefined &&
    r1Ip !== null &&
    r2Ip !== null &&
    r1Ip !== r2Ip &&
    e1Ip !== null &&
    e2Ip !== null &&
    e1Ip !== e2Ip &&
    e1Exit.hostId !== e2Exit.hostId;

  return {
    activeScope,
    standbyExits,
    routerNodes,
    isSampleRelayNode: (nodeId: number) =>
      activeScope !== null && sampleRelayIds.has(nodeId),
    isSampleStandbyExit: (exitId: number) =>
      activeScope !== null && (sampleStandbyWgExitId === exitId || activeScope.e2ExitId === exitId),
    isExactSampleSelection,
    sampleBadgeLabel: (chinese: boolean) =>
      chinese ? "仅样机、待现场回读" : "Sample only · awaiting field readback",
  };
}

export function routerStagedAutoRefreshRemainingMs(
  stagedDelivery: AdminRouterStagedDeliverySnapshot | null | undefined,
  nowMs = Date.now(),
): number {
  if (!stagedDelivery) return 0;
  const awaitingTakeoverResult =
    stagedDelivery.status === "queued" ||
    stagedDelivery.status === "fetched" ||
    (stagedDelivery.status === "applied_local_verified" && !stagedDelivery.sixLaneReadback);
  if (!awaitingTakeoverResult) return 0;
  const queuedMs = Date.parse(stagedDelivery.queuedAt);
  if (!Number.isFinite(queuedMs)) return 0;
  const remaining = queuedMs + ROUTER_STAGED_AUTO_REFRESH_WINDOW_MS - nowMs;
  if (remaining <= 0) return 0;
  return Math.min(remaining, ROUTER_STAGED_AUTO_REFRESH_WINDOW_MS);
}

const ROUTER_ASSIGN_HEX64_RE = /^[a-f0-9]{64}$/;

export function canOfferAssignDeviceAutoStageContinuation(params: {
  readonly noRemoteWrites: boolean;
  readonly available: boolean;
  readonly delivery: AdminRouterDelivery;
  readonly commitment: string;
}): boolean {
  if (!params.noRemoteWrites || !params.available) return false;
  const { delivery } = params;
  if (
    delivery.phase !== "staged" ||
    delivery.pendingOperation !== null ||
    delivery.deviceAssigned ||
    delivery.activatedAt !== null ||
    delivery.trialDeadline !== null ||
    delivery.autoStageContinuation != null
  ) {
    return false;
  }
  const clone = delivery.cloneInstall;
  if (
    !clone ||
    (clone.status !== "awaiting_device_trust" && clone.status !== "ready_for_overlay") ||
    typeof clone.masterSha256 !== "string" ||
    !ROUTER_ASSIGN_HEX64_RE.test(clone.masterSha256) ||
    clone.standardSample?.profileEnabled !== true
  ) {
    return false;
  }
  const guardian = delivery.liveGuardianSample;
  if (
    guardian?.enabled !== true ||
    guardian.actionAvailable !== true ||
    guardian.status === "readback_mismatch" ||
    Boolean(guardian.bindingConflictCode)
  ) {
    return false;
  }
  return ROUTER_ASSIGN_HEX64_RE.test(params.commitment.trim());
}

export function changeAdminRouterDelivery(
  csrfToken: string,
  accountId: number,
  action: AdminRouterDeliveryAction,
  input: {
    readonly configurationVersion: string;
    readonly requestId?: string;
    readonly deviceCommitment?: string;
    readonly autoStageAfterPairing?: boolean;
  },
) {
  return requestJson<{
    readonly delivery: AdminRouterDelivery;
    readonly stagedConfig?: AdminRouterStagedConfigReadback;
    readonly stageStatus?: "staged" | "idempotent_noop" | "applied_readonly_preserved";
    readonly liveGuardianStatus?:
      | "executed"
      | "adopted_existing_readonly"
      | "idempotent_noop"
      | "pending_unverified_readonly";
  }>(
    `/api/admin/traffic/accounts/${accountId}/router-delivery/${action}`,
    { method: "POST", headers: csrfHeaders(csrfToken), body: JSON.stringify(input) },
  );
}

export async function importAdminFleetInventory(
  csrfToken: string,
  payload: unknown,
): Promise<
  AdminTrafficOverview & {
    readonly imported: {
      readonly inventoryVersion: string;
      readonly relayCount: number;
      readonly residentialCount: number;
    };
  }
> {
  return requestJson("/api/admin/traffic/fleet-inventory/import", {
    method: "POST",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify(payload),
  });
}

export async function ingestAdminFleetReceipts(
  csrfToken: string,
  payload: unknown,
): Promise<
  AdminTrafficOverview & {
    readonly ingestedCount: number;
    readonly updatedAt: string;
  }
> {
  return requestJson("/api/admin/traffic/fleet-inventory/receipts", {
    method: "POST",
    headers: csrfHeaders(csrfToken),
    body: JSON.stringify(payload),
  });
}

const FLEET_RAW_IPV4_RE =
  /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/;
const FLEET_RAW_IPV6_RE =
  /(?:^|[^0-9A-Za-z:])(?:(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,7}:|:(?::[0-9A-Fa-f]{1,4}){1,7}|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4})(?:$|[^0-9A-Za-z:])/;
const FLEET_RAW_EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/;
const FLEET_RAW_URL_RE = /\b(?:https?|socks5h?|vless|vmess|trojan|ss):\/\//i;

export function isSanitizedFleetPayloadSafe(payload: unknown): boolean {
  const serialized = JSON.stringify(payload);
  return (
    !FLEET_RAW_IPV4_RE.test(serialized) &&
    !FLEET_RAW_IPV6_RE.test(serialized) &&
    !FLEET_RAW_EMAIL_RE.test(serialized) &&
    !FLEET_RAW_URL_RE.test(serialized)
  );
}

export function formatFleetCapacitySummary(
  cap: AdminFleetRoleCapacity,
  unknownLabel: string,
): string {
  if (cap.status === "unknown" || cap.diskFreeMb === null || cap.diskTotalMb === null) {
    return unknownLabel;
  }
  const diskText = `${cap.diskFreeMb} / ${cap.diskTotalMb} MB`;
  if (cap.recorderUsedMb !== null && cap.recorderCapMb !== null) {
    return `${diskText} (黑盒 ${cap.recorderUsedMb}/${cap.recorderCapMb} MB)`;
  }
  return diskText;
}

export function formatFleetCustomerAggregateSummary(
  agg: AdminFleetCustomerAggregate,
  unknownLabel: string,
  countFormatter: (count: number, usedLabel: string) => string,
): string {
  if (
    agg.status !== "known" ||
    agg.customerCount === null ||
    agg.aggregateUsed2xBytes === null
  ) {
    return unknownLabel;
  }
  return countFormatter(agg.customerCount, formatBytesGiB(agg.aggregateUsed2xBytes));
}

export type AdminFleetAttentionReason =
  | "unknown_telemetry"
  | "low_headroom"
  | "recorder_degraded"
  | "jump_blocked";

export interface AdminFleetAttentionItem {
  readonly roleId: string;
  readonly roleKind: "relay" | "residential";
  readonly label: string;
  readonly managementEndpointId: string;
  readonly jumpReasonCode: string | null;
  readonly reasons: readonly AdminFleetAttentionReason[];
}

export function collectFleetAttentionItems(
  fleet: AdminSanitizedFleetOverview | undefined,
): readonly AdminFleetAttentionItem[] {
  if (!fleet) return [];
  const items: AdminFleetAttentionItem[] = [];
  for (const r of fleet.relays) {
    const reasons: AdminFleetAttentionReason[] = [];
    if (
      r.recorderState === "unknown" ||
      r.capacity.status === "unknown" ||
      r.customerAggregate.status === "unknown" ||
      r.liveProtectionState === "unknown"
    ) {
      reasons.push("unknown_telemetry");
    }
    if (r.capacity.status === "low_headroom") reasons.push("low_headroom");
    if (r.recorderState === "degraded" || r.recorderState === "stopped") {
      reasons.push("recorder_degraded");
    }
    if (reasons.length > 0) {
      items.push({
        roleId: r.roleId,
        roleKind: "relay",
        label: r.label,
        managementEndpointId: r.managementEndpointId,
        jumpReasonCode: null,
        reasons,
      });
    }
  }
  for (const e of fleet.residentials) {
    const reasons: AdminFleetAttentionReason[] = [];
    if (e.managementJump.status === "blocked") reasons.push("jump_blocked");
    if (
      e.recorderState === "unknown" ||
      e.capacity.status === "unknown" ||
      e.customerAggregate.status === "unknown" ||
      e.liveProtectionState === "unknown"
    ) {
      reasons.push("unknown_telemetry");
    }
    if (e.capacity.status === "low_headroom") reasons.push("low_headroom");
    if (e.recorderState === "degraded" || e.recorderState === "stopped") {
      reasons.push("recorder_degraded");
    }
    if (reasons.length > 0) {
      items.push({
        roleId: e.roleId,
        roleKind: "residential",
        label: e.label,
        managementEndpointId: e.managementEndpointId,
        jumpReasonCode: e.managementJump.reasonCode,
        reasons,
      });
    }
  }
  return items;
}
