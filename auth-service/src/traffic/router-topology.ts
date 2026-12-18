import { isIP } from "node:net";
import { createHash } from "node:crypto";
import { ROUTER_BLUEPRINT_BODIES } from "./router-blueprint-bodies.js";
import {
  routerBlueprintTemplateExport,
  type RouterBlackBoxExportContext,
  type RouterBlueprintConnections,
} from "./router-blueprint-export.js";

export interface RouterConfirmedIps {
  readonly primaryRelay: string;
  readonly secondaryRelay: string;
  readonly primaryExit: string;
  readonly standbyExit: string;
}

export interface RouterTopologySelection {
  readonly primaryRelayId: number;
  readonly secondaryRelayId: number;
  readonly primaryExitId: number;
  readonly standbyExitId: number;
  readonly requestId: string;
  readonly confirmedIps: RouterConfirmedIps;
}

export const ROUTER_LIVE_PATHS = ["R1E1", "R2E1", "R1E2", "R2E2"] as const;
export const ROUTER_DAILY_PATHS = ["R2E1", "R1E1"] as const;
export type RouterLivePath = typeof ROUTER_LIVE_PATHS[number];
export type RouterDailyPath = typeof ROUTER_DAILY_PATHS[number];

export interface RouterHandoffPath {
  readonly path: RouterLivePath;
  readonly relayId: number;
  readonly exitId: number;
  readonly bindingId: number;
}

export const ROUTER_STARTUP_POLICY = {
  livePreference: ROUTER_LIVE_PATHS,
  dailyOverseasPreference: ROUTER_DAILY_PATHS,
  dailyDomestic: "local_direct",
  e1FailureBeforeStandbySeconds: 30,
  e1StableBeforeReturnSeconds: 60,
  standbyRequiresVerifiedPath: true,
  standbyLossWithReachablePrimary: "return_to_e1_immediately",
  totalTunnelLoss: "blackhole",
  liveRoutingTable: 100,
  liveBlackholeMetric: 9999,
  diagnostics: "existing_layer_recorders",
  sameExitTransportRecovery: "existing_relay_quality_guard",
} as const;

// Fingerprints of the user-provided field blueprint blocks (§5.3–5.5). The
// Raw blocks contain site-specific values. Only their sanitized templates are returned.
const ROUTER_BLUEPRINT_COMPONENTS = {
  carrierMapping: "6efa38883fa2192333ef17a70524b275d50cb45e9d5d4f62b6a9980dc4ac25a1",
  carrierService: "e4a46b215ad4fa7c1872ab93d7adb7604c52875edce254feed4502e813e6c46e",
  routeController: "d5be8513e9361b9455be5256d94b1326a4326268c7634172d2d313de2f813543",
  watchdog: "2e754cbc1708feb2625eea977936192a1559a6dd5cbe5d7ec126a145a8f16e5f",
  watchdogService: "73176a19ae515def2e5b8c48d608610e1306c7181bc5885b917c316cbb6d493a",
} as const;

// A deployed template revision tracks the sanitized bodies before any device/site bindings.
export const ROUTER_BLUEPRINT_REVISION = createHash("sha256")
  .update(JSON.stringify(ROUTER_BLUEPRINT_BODIES.map(({ component, body }) => [component, body]))).digest("hex");

export function routerBlueprintHandoff(
  selection: RouterTopologySelection,
  connections: RouterBlueprintConnections,
  blackBoxContext?: RouterBlackBoxExportContext,
) {
  const mergedBlackBoxContext: RouterBlackBoxExportContext = {
    bundleVersion: blackBoxContext?.bundleVersion ?? `xr30-rev-${ROUTER_BLUEPRINT_REVISION.slice(0, 12)}`,
    ...(blackBoxContext?.now !== undefined ? { now: blackBoxContext.now } : {}),
    ...(blackBoxContext?.maxJumpVerificationAgeMs !== undefined
      ? { maxJumpVerificationAgeMs: blackBoxContext.maxJumpVerificationAgeMs }
      : {}),
    approvedManagementJump: blackBoxContext?.approvedManagementJump ?? null,
    backupApprovedManagementJump: blackBoxContext?.backupApprovedManagementJump ?? null,
    xr30Label: blackBoxContext?.xr30Label ?? "xr30",
    r1Label: blackBoxContext?.r1Label ?? `r1-node-${selection.primaryRelayId}`,
    r2Label: blackBoxContext?.r2Label ?? `r2-node-${selection.secondaryRelayId}`,
    e1: {
      nodeLabel: blackBoxContext?.e1?.nodeLabel ?? `e1-exit-${selection.primaryExitId}`,
      hostId: blackBoxContext?.e1?.hostId ?? selection.primaryExitId,
      carrierExitId: blackBoxContext?.e1?.carrierExitId ?? selection.primaryExitId,
      authoritativeRegion: blackBoxContext?.e1?.authoritativeRegion ?? null,
      managementWhitelist: blackBoxContext?.e1?.managementWhitelist ?? null,
      backupManagementWhitelist: blackBoxContext?.e1?.backupManagementWhitelist ?? null,
      ...(blackBoxContext?.e1?.allowLocalLoopback === true ? { allowLocalLoopback: true } : {}),
    },
    e2: {
      nodeLabel: blackBoxContext?.e2?.nodeLabel ?? `e2-exit-${selection.standbyExitId}`,
      hostId: blackBoxContext?.e2?.hostId ?? selection.standbyExitId,
      carrierExitId: blackBoxContext?.e2?.carrierExitId ?? selection.standbyExitId,
      authoritativeRegion: blackBoxContext?.e2?.authoritativeRegion ?? null,
      managementWhitelist: blackBoxContext?.e2?.managementWhitelist ?? null,
      backupManagementWhitelist: blackBoxContext?.e2?.backupManagementWhitelist ?? null,
      ...(blackBoxContext?.e2?.allowLocalLoopback === true ? { allowLocalLoopback: true } : {}),
    },
  };
  return {
    source: "user_tested_blueprint",
    revision: ROUTER_BLUEPRINT_REVISION,
    componentSha256: ROUTER_BLUEPRINT_COMPONENTS,
    format: "openwrt_router_binding_manifest",
    templateExport: routerBlueprintTemplateExport(connections, mergedBlackBoxContext),
    roleIds: {
      R1: selection.primaryRelayId,
      R2: selection.secondaryRelayId,
      E1: selection.primaryExitId,
      E2: selection.standbyExitId,
    },
    requiredDeviceInputs: [
      "trusted_device_assignment",
      "bound_client_identities",
      "wireguard_and_policy_routing",
      "xray_udp_carriers",
      "watchdog_runtime",
    ],
  } as const;
}

export interface RouterHandoff {
  readonly activation: { readonly deliveryId: string; readonly configurationVersion: string };
  readonly live: readonly RouterHandoffPath[];
  readonly dailyOverseas: readonly (RouterHandoffPath & { readonly path: RouterDailyPath })[];
  readonly startupPolicy: typeof ROUTER_STARTUP_POLICY;
  readonly blueprint: ReturnType<typeof routerBlueprintHandoff>;
}

export function parseRouterTopologySelection(raw: unknown): RouterTopologySelection | null {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return null;
  const value = raw as Record<string, unknown>;
  const ids = [value.primaryRelayId, value.secondaryRelayId, value.primaryExitId, value.standbyExitId];
  if (Object.keys(value).length !== 6 ||
      !ids.every((id) => typeof id === "number" && Number.isSafeInteger(id) && id > 0) ||
      ids[0] === ids[1] || ids[2] === ids[3] ||
      typeof value.requestId !== "string" ||
      !/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(value.requestId)) return null;
  const confirmed = value.confirmedIps;
  if (typeof confirmed !== "object" || confirmed === null || Array.isArray(confirmed) ||
      Object.keys(confirmed).length !== 4) return null;
  const { primaryRelay, secondaryRelay, primaryExit, standbyExit } = confirmed as Record<string, unknown>;
  const isIp = (ip: unknown): ip is string => typeof ip === "string" && isIP(ip) !== 0 && !ip.includes("%");
  if (!isIp(primaryRelay) || !isIp(secondaryRelay) || !isIp(primaryExit) || !isIp(standbyExit)) return null;
  return {
    primaryRelayId: ids[0] as number,
    secondaryRelayId: ids[1] as number,
    primaryExitId: ids[2] as number,
    standbyExitId: ids[3] as number,
    requestId: value.requestId.toLowerCase(),
    confirmedIps: { primaryRelay, secondaryRelay, primaryExit, standbyExit },
  };
}

export function selectRouterLivePath(state: {
  readonly current: RouterLivePath | "blackhole";
  readonly reachable: Readonly<Record<RouterLivePath, boolean>>;
  readonly primaryUnavailableSeconds: number;
  readonly primaryStableSeconds: number;
  readonly primaryRelayReturnVerified?: boolean;
}): RouterLivePath | "blackhole" {
  const keepE1Transport = state.current === "R2E1" && state.reachable.R2E1 &&
    state.primaryRelayReturnVerified !== true;
  const keepE2Transport = state.current === "R2E2" && state.reachable.R2E2 &&
    state.primaryRelayReturnVerified !== true;
  const primary = keepE1Transport ? "R2E1" : state.reachable.R1E1
    ? "R1E1" : state.reachable.R2E1 ? "R2E1" : null;
  const standby = keepE2Transport ? "R2E2" : state.reachable.R1E2 ? "R1E2" : state.reachable.R2E2 ? "R2E2" : null;
  const onStandby = state.current === "R1E2" || state.current === "R2E2";
  if (onStandby) {
    if (primary && (!standby ||
        state.primaryStableSeconds >= ROUTER_STARTUP_POLICY.e1StableBeforeReturnSeconds)) return primary;
    return standby ?? "blackhole";
  }
  if (primary) return primary;
  return state.primaryUnavailableSeconds >= ROUTER_STARTUP_POLICY.e1FailureBeforeStandbySeconds
    ? standby ?? "blackhole" : "blackhole";
}
