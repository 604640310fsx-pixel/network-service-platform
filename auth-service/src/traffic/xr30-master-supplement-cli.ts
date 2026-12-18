import { createHash } from "node:crypto";
import { closeSync, constants, fstatSync, lstatSync, openSync, readFileSync, realpathSync } from "node:fs";
import { isAbsolute, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  loadTrustedXr30RuntimeMasterProvider,
  readXr30StagedBundleFilesForDelivery,
  readXr30StagedOrderReadback,
  resolveOrderStageSubdirName,
  type Xr30MaterializedConfigFile,
} from "./router-runtime-master.js";
import {
  composeXr30MasterSupplement,
  readXr30MasterSupplementReadback,
  rollbackXr30MasterSupplementStage,
  stageXr30MasterSupplement,
  type Xr30DailyRealityParams,
  type Xr30MasterSupplementInput,
  type Xr30Passwall2OriginalSharedLanProfileInput,
  type Xr30SupplementWorkerConfigInput,
  type Xr30TypedDailyLineFromPeersPublic,
  type Xr30TypedWgRoleFromPeersPublic,
} from "./router-xr30-master-supplement.js";
import { TrafficControlDomainError } from "./traffic-service.js";

export interface Xr30MasterSupplementCliOrderScope {
  readonly accountId: number;
  readonly deliveryId: string;
  readonly deviceId: string;
  readonly generation: number;
  readonly configurationVersion: string;
  readonly expectedStageBundleSha256: string;
}

export interface Xr30MasterSupplementCliConfig {
  readonly orderScope: Xr30MasterSupplementCliOrderScope;
  readonly deviceLayout: {
    readonly liveDnsVip: string;
    readonly liveGatewayIp?: string;
    readonly fallbackGatewayIp: string;
    readonly clientTag: string;
    readonly wanUpMbit?: string;
    readonly freshNewDeviceWlan?: {
      readonly enabled: true;
      readonly freshNewDeviceScope: true;
      readonly radioDevice: "radio1";
      readonly uplinkPinnedByManager: true;
      readonly liveSsidRef: string;
      readonly dailySsidRef: string;
      readonly localPskSecretFile?: string;
    };
    readonly passwall2Options?: {
      readonly probeIntervalSeconds?: number;
      readonly approvedProbeUrl?: string;
      readonly noAppleRelay?: {
        readonly enabled: true;
        readonly approvedDomains: readonly string[];
        readonly targetNode: "_direct" | "nsp_pw_ha" | "_blackhole";
      };
      readonly originalSharedLanProfile?: Xr30Passwall2OriginalSharedLanProfileInput;
    };
    readonly localSecretRefs?: {
      readonly wg0KeyFile?: string;
      readonly wgProbeKeyFile?: string;
      readonly wg1KeyFile?: string;
      readonly alertWebhookSecretFile?: string;
    };
  };
}

export interface Xr30MasterSupplementCliOptions {
  readonly action: "stage" | "readback" | "rollback";
  readonly credentialsDir: string;
  readonly providerFilename?: string;
  readonly configFile: string;
  readonly outputDir: string;
  readonly now?: Date;
}

export interface Xr30MasterSupplementCliResult {
  readonly ok: true;
  readonly action: "stage" | "readback" | "rollback";
  readonly stagedOnly: true;
  readonly activated: false;
  readonly sevenFileOrderPreserved: true;
  readonly orderStageBundleSha256: string;
  readonly orderBindingCommitment: string;
  readonly masterSha256: string;
  readonly outputDir: string;
  readonly stageStatus?: "staged" | "idempotent_noop";
  readonly readbackStatus?: "staged_readback_verified" | "readback_mismatch" | null;
  readonly rollbackStatus?: "rolled_back_owned_only" | "noop_not_staged";
  readonly supplementBundleSha256: string | null;
  readonly fileCount: number;
  readonly removedFileCount?: number;
  readonly sections?: readonly {
    readonly section: string;
    readonly status: string;
    readonly stagedFileCount: number;
  }[];
}

const HEX_64_RE = /^[a-f0-9]{64}$/;
const UUID_RE = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;

const ALLOWED_TOP_CONFIG_KEYS = new Set(["orderScope", "deviceLayout"]);
const ALLOWED_SCOPE_KEYS = new Set([
  "accountId",
  "deliveryId",
  "deviceId",
  "generation",
  "configurationVersion",
  "expectedStageBundleSha256",
]);
const ALLOWED_LAYOUT_KEYS = new Set([
  "liveDnsVip",
  "liveGatewayIp",
  "fallbackGatewayIp",
  "clientTag",
  "wanUpMbit",
  "freshNewDeviceWlan",
  "passwall2Options",
  "localSecretRefs",
]);
const ALLOWED_WLAN_KEYS = new Set([
  "enabled",
  "freshNewDeviceScope",
  "radioDevice",
  "uplinkPinnedByManager",
  "liveSsidRef",
  "dailySsidRef",
  "localPskSecretFile",
]);
const ALLOWED_PW2_KEYS = new Set(["probeIntervalSeconds", "approvedProbeUrl", "noAppleRelay", "originalSharedLanProfile"]);
const ALLOWED_PW2_SHARED_LAN_KEYS = new Set([
  "enabled",
  "board",
  "passwall2Version",
  "ownerApprovedSharedLanProxy",
  "localhostProxyDisabled",
  "geoviewDisabled",
  "keepManagementAndTailscaleDirect",
]);
const ALLOWED_SECRET_REF_KEYS = new Set([
  "wg0KeyFile",
  "wgProbeKeyFile",
  "wg1KeyFile",
  "alertWebhookSecretFile",
]);

function sha256Hex(value: string | Buffer): string {
  return createHash("sha256").update(value).digest("hex");
}

function fail(code: string, status: 400 | 409 = 409): never {
  throw new TrafficControlDomainError(status, code);
}

function assertOnlyAllowedKeys(obj: Record<string, unknown>, allowed: ReadonlySet<string>): void {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      fail("router_cli_forbidden_override_field", 400);
    }
  }
}

function readPrivate0600Json(filePath: string, maxBytes = 32_768): unknown {
  if (!isAbsolute(filePath) || filePath.includes("..")) {
    fail("router_cli_config_untrusted", 400);
  }
  const st = lstatSync(filePath);
  if (
    !st.isFile() ||
    st.isSymbolicLink() ||
    st.nlink !== 1 ||
    (st.mode & 0o777) !== 0o600 ||
    (typeof process.getuid === "function" && st.uid !== process.getuid()) ||
    st.size < 2 ||
    st.size > maxBytes
  ) {
    fail("router_cli_config_untrusted", 409);
  }
  const fd = openSync(filePath, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const fstat = fstatSync(fd);
    if (!fstat.isFile() || (fstat.mode & 0o777) !== 0o600 || fstat.size > maxBytes) {
      fail("router_cli_config_untrusted", 409);
    }
    return JSON.parse(readFileSync(fd, "utf8")) as unknown;
  } finally {
    closeSync(fd);
  }
}

function validateCliConfig(raw: unknown): Xr30MasterSupplementCliConfig {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    fail("router_cli_config_invalid", 400);
  }
  const top = raw as Record<string, unknown>;
  assertOnlyAllowedKeys(top, ALLOWED_TOP_CONFIG_KEYS);

  const rawScope = top.orderScope;
  if (!rawScope || typeof rawScope !== "object" || Array.isArray(rawScope)) {
    fail("router_cli_order_scope_invalid", 400);
  }
  const scopeObj = rawScope as Record<string, unknown>;
  assertOnlyAllowedKeys(scopeObj, ALLOWED_SCOPE_KEYS);
  if (
    typeof scopeObj.accountId !== "number" ||
    !Number.isSafeInteger(scopeObj.accountId) ||
    scopeObj.accountId < 1 ||
    typeof scopeObj.deliveryId !== "string" ||
    !UUID_RE.test(scopeObj.deliveryId) ||
    typeof scopeObj.deviceId !== "string" ||
    !UUID_RE.test(scopeObj.deviceId) ||
    typeof scopeObj.generation !== "number" ||
    !Number.isSafeInteger(scopeObj.generation) ||
    scopeObj.generation < 1 ||
    typeof scopeObj.configurationVersion !== "string" ||
    !HEX_64_RE.test(scopeObj.configurationVersion) ||
    typeof scopeObj.expectedStageBundleSha256 !== "string" ||
    !HEX_64_RE.test(scopeObj.expectedStageBundleSha256)
  ) {
    fail("router_cli_order_scope_invalid", 400);
  }

  const rawLayout = top.deviceLayout;
  if (!rawLayout || typeof rawLayout !== "object" || Array.isArray(rawLayout)) {
    fail("router_cli_config_invalid", 400);
  }
  const layoutObj = rawLayout as Record<string, unknown>;
  assertOnlyAllowedKeys(layoutObj, ALLOWED_LAYOUT_KEYS);
  if (
    typeof layoutObj.liveDnsVip !== "string" ||
    typeof layoutObj.fallbackGatewayIp !== "string" ||
    typeof layoutObj.clientTag !== "string"
  ) {
    fail("router_cli_config_invalid", 400);
  }
  if (layoutObj.freshNewDeviceWlan !== undefined) {
    if (!layoutObj.freshNewDeviceWlan || typeof layoutObj.freshNewDeviceWlan !== "object" || Array.isArray(layoutObj.freshNewDeviceWlan)) {
      fail("router_cli_config_invalid", 400);
    }
    assertOnlyAllowedKeys(layoutObj.freshNewDeviceWlan as Record<string, unknown>, ALLOWED_WLAN_KEYS);
    if (typeof layoutObj.liveGatewayIp !== "string") {
      fail("router_cli_live_gateway_required_for_wlan", 400);
    }
  }
  if (layoutObj.passwall2Options !== undefined) {
    if (!layoutObj.passwall2Options || typeof layoutObj.passwall2Options !== "object" || Array.isArray(layoutObj.passwall2Options)) {
      fail("router_cli_config_invalid", 400);
    }
    const pw2Obj = layoutObj.passwall2Options as Record<string, unknown>;
    assertOnlyAllowedKeys(pw2Obj, ALLOWED_PW2_KEYS);
    if (pw2Obj.originalSharedLanProfile !== undefined) {
      if (
        !pw2Obj.originalSharedLanProfile ||
        typeof pw2Obj.originalSharedLanProfile !== "object" ||
        Array.isArray(pw2Obj.originalSharedLanProfile)
      ) {
        fail("router_cli_config_invalid", 400);
      }
      assertOnlyAllowedKeys(
        pw2Obj.originalSharedLanProfile as Record<string, unknown>,
        ALLOWED_PW2_SHARED_LAN_KEYS,
      );
    }
  }
  if (layoutObj.localSecretRefs !== undefined) {
    if (!layoutObj.localSecretRefs || typeof layoutObj.localSecretRefs !== "object" || Array.isArray(layoutObj.localSecretRefs)) {
      fail("router_cli_config_invalid", 400);
    }
    assertOnlyAllowedKeys(layoutObj.localSecretRefs as Record<string, unknown>, ALLOWED_SECRET_REF_KEYS);
  }

  return top as unknown as Xr30MasterSupplementCliConfig;
}

export interface DerivedOrderFacts {
  readonly roles: readonly Xr30TypedWgRoleFromPeersPublic[];
  readonly dailyLines: readonly Xr30TypedDailyLineFromPeersPublic[];
  readonly r1Ip: string;
  readonly r2Ip: string;
  readonly e1Ip: string;
  readonly e2Ip: string;
  readonly r1Reality: Xr30DailyRealityParams;
  readonly r2Reality: Xr30DailyRealityParams;
  readonly wanInterface: string;
  readonly liveSubnetCidr: string;
  readonly liveSubnetPrefix: string;
  readonly e1ProbeIp: string;
  readonly e1BackupProbeIp: string;
  readonly e2ProbeIp: string;
}

function deriveSubnetPrefix(cidr: string): string {
  const [ip, prefixStr] = cidr.split("/");
  const octets = (ip ?? "").split(".");
  const prefix = Number(prefixStr);
  if (octets.length !== 4 || !Number.isSafeInteger(prefix)) {
    fail("router_cli_order_extract_failed", 409);
  }
  return prefix <= 16 ? `${octets[0]}.${octets[1]}.` : `${octets[0]}.${octets[1]}.${octets[2]}.`;
}

/**
 * Extracts all already-bound order routing/WG/daily/Reality/probe facts strictly from
 * the independently re-verified 7-file staged order bundle (never from caller overrides).
 */
export function deriveFactsFromVerifiedSevenFileOrder(
  files: readonly Xr30MaterializedConfigFile[],
): DerivedOrderFacts {
  const byPath = new Map(files.map((f) => [f.relativePath, f]));
  const peersFile = byPath.get("wireguard/peers-public.json");
  const liveTunnelFile = byPath.get("xray-live/live-tunnel.json");
  const ctlFile = byPath.get("bin/wg-roam-ctl.sh");
  const watchdogFile = byPath.get("bin/wg-roam.sh");
  if (!peersFile || !liveTunnelFile || !ctlFile || !watchdogFile) {
    fail("router_cli_order_files_incomplete", 409);
  }

  const peersJson = JSON.parse(peersFile.content) as {
    readonly devicePrivateKeysIncluded?: unknown;
    readonly roles?: readonly Xr30TypedWgRoleFromPeersPublic[];
    readonly dailyLines?: readonly Xr30TypedDailyLineFromPeersPublic[];
  };
  if (
    peersJson.devicePrivateKeysIncluded !== false ||
    !Array.isArray(peersJson.roles) ||
    peersJson.roles.length !== 3 ||
    !Array.isArray(peersJson.dailyLines) ||
    peersJson.dailyLines.length !== 2
  ) {
    fail("router_cli_order_extract_failed", 409);
  }

  const tunnelJson = JSON.parse(liveTunnelFile.content) as {
    readonly inbounds?: readonly { readonly tag?: string; readonly settings?: { readonly address?: string } }[];
    readonly outbounds?: readonly {
      readonly tag?: string;
      readonly settings?: { readonly vnext?: readonly { readonly address?: string; readonly port?: number }[] };
      readonly streamSettings?: {
        readonly realitySettings?: { readonly serverName?: string; readonly publicKey?: string; readonly shortId?: string };
        readonly sockopt?: { readonly interface?: string };
      };
    }[];
  };
  const inE1 = tunnelJson.inbounds?.find((i) => i.tag === "in-wg-a");
  const inE2 = tunnelJson.inbounds?.find((i) => i.tag === "in-e2-a");
  const outR1 = tunnelJson.outbounds?.find((o) => o.tag === "out-relay-a");
  const outR2 = tunnelJson.outbounds?.find((o) => o.tag === "out-relay-b");
  const r1Vnext = outR1?.settings?.vnext?.[0];
  const r2Vnext = outR2?.settings?.vnext?.[0];
  const r1Real = outR1?.streamSettings?.realitySettings;
  const r2Real = outR2?.streamSettings?.realitySettings;
  const wanIf1 = outR1?.streamSettings?.sockopt?.interface;
  const wanIf2 = outR2?.streamSettings?.sockopt?.interface;

  if (
    !inE1?.settings?.address ||
    !inE2?.settings?.address ||
    !r1Vnext?.address ||
    typeof r1Vnext.port !== "number" ||
    !r2Vnext?.address ||
    typeof r2Vnext.port !== "number" ||
    !r1Real?.serverName ||
    !r1Real.publicKey ||
    !r1Real.shortId ||
    !r2Real?.serverName ||
    !r2Real.publicKey ||
    !r2Real.shortId ||
    !wanIf1 ||
    wanIf1 !== wanIf2
  ) {
    fail("router_cli_order_extract_failed", 409);
  }

  // Cross-verify dailyLines relay hosts/ports match the verified live-tunnel.json relay bindings.
  const dailyR1 = peersJson.dailyLines.find((l) => l.purpose === "daily" && l.path === "R1E1");
  const dailyR2 = peersJson.dailyLines.find((l) => l.purpose === "daily" && l.path === "R2E1");
  if (
    !dailyR1 ||
    !dailyR2 ||
    dailyR1.exitId !== dailyR2.exitId ||
    dailyR1.relayHost !== r1Vnext.address ||
    dailyR1.relayPort !== r1Vnext.port ||
    dailyR2.relayHost !== r2Vnext.address ||
    dailyR2.relayPort !== r2Vnext.port
  ) {
    fail("router_cli_order_extract_mismatch", 409);
  }

  const liveCidrMatch = /\/usr\/sbin\/conntrack -D -s (\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2})\b/.exec(ctlFile.content);
  const e1ProbeMatch = /\/usr\/bin\/ping -I [a-z0-9._-]+ -n -c 4 -i 0\.25 -W 1 ([^\s"']+)/.exec(ctlFile.content);
  const e2ProbeMatch = /\/usr\/bin\/ping -I [a-z0-9._-]+ -n -c 5 -i 0\.3 -W 1 ([^\s"']+)/.exec(ctlFile.content);
  const wdE1ProbeMatch = /^E1_HEALTH_PROBE_HOST="([^"]+)"$/m.exec(watchdogFile.content);
  const wdWanIfMatch = /^WAN_IF="([^"]+)"$/m.exec(watchdogFile.content);
  const e1BackupMatch = /\/usr\/bin\/ping -I [a-z0-9._-]+ -n -c 5 -i 0\.2 -W 1 ([^\s"']+) >"\$PROBE_TMP"/.exec(
    watchdogFile.content,
  );
  if (
    !liveCidrMatch?.[1] ||
    !e1ProbeMatch?.[1] ||
    !e2ProbeMatch?.[1] ||
    !wdE1ProbeMatch?.[1] ||
    !wdWanIfMatch?.[1] ||
    !e1BackupMatch?.[1] ||
    wdE1ProbeMatch[1] !== e1ProbeMatch[1] ||
    wdWanIfMatch[1] !== wanIf1
  ) {
    fail("router_cli_order_extract_mismatch", 409);
  }

  return Object.freeze({
    roles: peersJson.roles,
    dailyLines: peersJson.dailyLines,
    r1Ip: r1Vnext.address,
    r2Ip: r2Vnext.address,
    e1Ip: inE1.settings.address,
    e2Ip: inE2.settings.address,
    r1Reality: Object.freeze({
      serverName: r1Real.serverName,
      realityPublicKey: r1Real.publicKey,
      shortId: r1Real.shortId,
    }),
    r2Reality: Object.freeze({
      serverName: r2Real.serverName,
      realityPublicKey: r2Real.publicKey,
      shortId: r2Real.shortId,
    }),
    wanInterface: wanIf1,
    liveSubnetCidr: liveCidrMatch[1],
    liveSubnetPrefix: deriveSubnetPrefix(liveCidrMatch[1]),
    e1ProbeIp: e1ProbeMatch[1],
    e1BackupProbeIp: e1BackupMatch[1],
    e2ProbeIp: e2ProbeMatch[1],
  });
}

function assertOutputDirIsolatedFromOrderStaging(outputDir: string, orderStagingRoot: string, orderSubdir: string): string {
  if (!isAbsolute(outputDir) || outputDir.includes("..")) {
    fail("router_stage_root_untrusted", 400);
  }
  const st = lstatSync(outputDir);
  if (
    !st.isDirectory() ||
    st.isSymbolicLink() ||
    (st.mode & 0o077) !== 0 ||
    (typeof process.getuid === "function" && st.uid !== process.getuid())
  ) {
    fail("router_stage_root_untrusted", 400);
  }
  const realOut = realpathSync(outputDir);
  if (realOut !== outputDir) {
    fail("router_stage_root_untrusted", 400);
  }
  const realOrderRoot = realpathSync(orderStagingRoot);
  const realOrderDir = resolve(realOrderRoot, orderSubdir);
  if (
    realOut === realOrderRoot ||
    realOut.startsWith(`${realOrderRoot}/`) ||
    realOrderRoot.startsWith(`${realOut}/`) ||
    realOut === realOrderDir ||
    realOut.startsWith(`${realOrderDir}/`)
  ) {
    fail("router_supplement_customer_order_dir_forbidden", 409);
  }
  return realOut;
}

export function computeXr30SupplementOrderBindingCommitment(
  orderScope: Xr30MasterSupplementCliOrderScope,
): string {
  return sha256Hex(
    JSON.stringify({
      kind: "xr30_supplement_order_binding_v1",
      accountId: orderScope.accountId,
      deliveryId: orderScope.deliveryId,
      deviceId: orderScope.deviceId,
      generation: orderScope.generation,
      configurationVersion: orderScope.configurationVersion,
      stageBundleSha256: orderScope.expectedStageBundleSha256,
    }),
  );
}

export function buildXr30SupplementInputFromDerivedOrder(input: {
  readonly derived: DerivedOrderFacts;
  readonly deviceLayout: Xr30MasterSupplementCliConfig["deviceLayout"];
  readonly ntpPrimaryHost: string;
  readonly wanHealthProbeHost: string;
  readonly orderBindingCommitment: string;
  readonly workerConfig?: Xr30SupplementWorkerConfigInput;
}): Xr30MasterSupplementInput {
  const { derived, deviceLayout, ntpPrimaryHost, wanHealthProbeHost, orderBindingCommitment, workerConfig } = input;
  return {
    section51Wireguard: {
      enabled: true,
      roles: derived.roles,
      liveSubnetCidr: derived.liveSubnetCidr,
      liveDnsVip: deviceLayout.liveDnsVip,
      ...(deviceLayout.localSecretRefs
        ? {
            localPrivateKeyFiles: {
              ...(deviceLayout.localSecretRefs.wg0KeyFile ? { wg0: deviceLayout.localSecretRefs.wg0KeyFile } : {}),
              ...(deviceLayout.localSecretRefs.wgProbeKeyFile ? { wg_probe: deviceLayout.localSecretRefs.wgProbeKeyFile } : {}),
              ...(deviceLayout.localSecretRefs.wg1KeyFile ? { wg1: deviceLayout.localSecretRefs.wg1KeyFile } : {}),
            },
          }
        : {}),
    },
    ...(deviceLayout.freshNewDeviceWlan?.enabled && deviceLayout.liveGatewayIp
      ? {
          section52LiveWlan: {
            enabled: true,
            freshNewDeviceScope: deviceLayout.freshNewDeviceWlan.freshNewDeviceScope,
            radioDevice: deviceLayout.freshNewDeviceWlan.radioDevice,
            uplinkPinnedByManager: deviceLayout.freshNewDeviceWlan.uplinkPinnedByManager,
            liveSubnetCidr: derived.liveSubnetCidr,
            liveGatewayIp: deviceLayout.liveGatewayIp,
            liveDnsVip: deviceLayout.liveDnsVip,
            liveSsidRef: deviceLayout.freshNewDeviceWlan.liveSsidRef,
            dailySsidRef: deviceLayout.freshNewDeviceWlan.dailySsidRef,
            ...(deviceLayout.freshNewDeviceWlan.localPskSecretFile
              ? { localPskSecretFile: deviceLayout.freshNewDeviceWlan.localPskSecretFile }
              : {}),
          },
        }
      : {}),
    section56Cake: {
      ...(deviceLayout.wanUpMbit ? { wanUpMbit: deviceLayout.wanUpMbit } : {}),
      ntpPrimaryHost,
    },
    section57Alert: {
      enabled: true,
      clientTag: deviceLayout.clientTag,
      wanInterface: derived.wanInterface,
      r1Ip: derived.r1Ip,
      r2Ip: derived.r2Ip,
      fallbackGatewayIp: deviceLayout.fallbackGatewayIp,
      cnProbeIp: wanHealthProbeHost,
      e1ProbeIp: derived.e1ProbeIp,
      e2ProbeIp: derived.e2ProbeIp,
      ...(deviceLayout.localSecretRefs?.alertWebhookSecretFile
        ? { localWebhookSecretFile: deviceLayout.localSecretRefs.alertWebhookSecretFile }
        : {}),
    },
    section58Passwall2Daily: {
      enabled: true,
      dailyLines: derived.dailyLines,
      r1Reality: derived.r1Reality,
      r2Reality: derived.r2Reality,
      liveSubnetCidr: derived.liveSubnetCidr,
      ...(deviceLayout.passwall2Options?.probeIntervalSeconds !== undefined
        ? { probeIntervalSeconds: deviceLayout.passwall2Options.probeIntervalSeconds }
        : {}),
      ...(deviceLayout.passwall2Options?.approvedProbeUrl !== undefined
        ? { approvedProbeUrl: deviceLayout.passwall2Options.approvedProbeUrl }
        : {}),
      ...(deviceLayout.passwall2Options?.noAppleRelay !== undefined
        ? { noAppleRelay: deviceLayout.passwall2Options.noAppleRelay }
        : {}),
      ...(deviceLayout.passwall2Options?.originalSharedLanProfile !== undefined
        ? { originalSharedLanProfile: deviceLayout.passwall2Options.originalSharedLanProfile }
        : {}),
      usesUserPrivateValues: false,
    },
    section510Observability: {
      enabled: true,
      wanInterface: derived.wanInterface,
      r1Ip: derived.r1Ip,
      r2Ip: derived.r2Ip,
      e1Ip: derived.e1Ip,
      e2Ip: derived.e2Ip,
      liveSubnetPrefix: derived.liveSubnetPrefix,
      fallbackGatewayIp: deviceLayout.fallbackGatewayIp,
      cnProbeIp: wanHealthProbeHost,
      e1ProbeIp: derived.e1ProbeIp,
      e1BackupProbeIp: derived.e1BackupProbeIp,
      e2ProbeIp: derived.e2ProbeIp,
      ...(workerConfig !== undefined
        ? {
            workerConfig: {
              ...workerConfig,
              ...(workerConfig.dailySsid === undefined && deviceLayout.freshNewDeviceWlan?.dailySsidRef
                ? { dailySsid: deviceLayout.freshNewDeviceWlan.dailySsidRef }
                : {}),
            },
          }
        : {}),
    },
    orderBindingCommitment,
  };
}

/**
 * Private local offline entrypoint:
 * 1) Loads sealed trusted runtime master provider and independently verifies the exact
 *    already-generated 7-file staged order (scope + all 7 on-disk digests + aggregate SHA256).
 * 2) Derives all existing WG peers, relays, exits, daily lines, Reality params, and probes
 *    directly from those verified 7 files (never trusting arbitrary caller-supplied node lists).
 * 3) Composes, stages, reads back, or rolls back ONLY the separate supplementary master files
 *    in an isolated private 0700 output directory while proving all 7 original order files stay unchanged.
 */
export function runXr30MasterSupplementFromVerifiedOrder(
  options: Xr30MasterSupplementCliOptions,
): Xr30MasterSupplementCliResult {
  const provider = loadTrustedXr30RuntimeMasterProvider(
    options.credentialsDir,
    options.providerFilename ?? "router_xr30_runtime_master",
  );
  const config = validateCliConfig(readPrivate0600Json(options.configFile));
  const { orderScope, deviceLayout } = config;

  // Verify exact authenticated 7-file order readback & all 7 files on disk BEFORE touching anything!
  const beforeOrderReadback = readXr30StagedOrderReadback(provider, orderScope);
  if (
    !beforeOrderReadback ||
    beforeOrderReadback.status !== "staged_readback_verified" ||
    beforeOrderReadback.fileCount !== 7 ||
    beforeOrderReadback.stageBundleSha256 !== orderScope.expectedStageBundleSha256
  ) {
    fail("router_staged_bundle_unverified", 409);
  }
  const verifiedOrder = readXr30StagedBundleFilesForDelivery(provider, orderScope);
  if (verifiedOrder.files.length !== 7) {
    fail("router_staged_bundle_unverified", 409);
  }
  const beforeOrderDigestMap = new Map(verifiedOrder.files.map((f) => [f.relativePath, sha256Hex(f.content)]));

  const orderSubdir = resolveOrderStageSubdirName(orderScope);
  const isolatedOutDir = assertOutputDirIsolatedFromOrderStaging(options.outputDir, provider.stagingRoot, orderSubdir);
  const orderBindingCommitment = computeXr30SupplementOrderBindingCommitment(orderScope);

  if (options.action === "readback") {
    const rb = readXr30MasterSupplementReadback(isolatedOutDir, provider.master.masterSha256, orderBindingCommitment);
    if (rb !== null && rb.status !== "staged_readback_verified") {
      fail(rb.mismatchReason ?? "router_supplement_readback_mismatch", 409);
    }
    return Object.freeze({
      ok: true,
      action: "readback",
      stagedOnly: true,
      activated: false,
      sevenFileOrderPreserved: true,
      orderStageBundleSha256: orderScope.expectedStageBundleSha256,
      orderBindingCommitment,
      masterSha256: provider.master.masterSha256,
      outputDir: isolatedOutDir,
      readbackStatus: rb?.status ?? null,
      supplementBundleSha256: rb?.supplementBundleSha256 ?? null,
      fileCount: rb?.fileCount ?? 0,
    });
  }

  if (options.action === "rollback") {
    const rolled = rollbackXr30MasterSupplementStage(isolatedOutDir, provider.master.masterSha256, orderBindingCommitment);
    const afterOrder = readXr30StagedBundleFilesForDelivery(provider, orderScope);
    if (
      afterOrder.readback.stageBundleSha256 !== orderScope.expectedStageBundleSha256 ||
      afterOrder.files.some((f) => beforeOrderDigestMap.get(f.relativePath) !== sha256Hex(f.content))
    ) {
      fail("router_cli_order_integrity_violated", 409);
    }
    return Object.freeze({
      ok: true,
      action: "rollback",
      stagedOnly: true,
      activated: false,
      sevenFileOrderPreserved: true,
      orderStageBundleSha256: orderScope.expectedStageBundleSha256,
      orderBindingCommitment,
      masterSha256: provider.master.masterSha256,
      outputDir: isolatedOutDir,
      rollbackStatus: rolled.status,
      supplementBundleSha256: null,
      fileCount: 0,
      removedFileCount: rolled.removedFileCount,
    });
  }

  const derived = deriveFactsFromVerifiedSevenFileOrder(verifiedOrder.files);
  const supplementInput = buildXr30SupplementInputFromDerivedOrder({
    derived,
    deviceLayout,
    ntpPrimaryHost: provider.master.layout.ntpPrimaryHost,
    wanHealthProbeHost: provider.master.layout.wanHealthProbeHost,
    orderBindingCommitment,
  });

  const composed = composeXr30MasterSupplement(provider.master, supplementInput, options.now);
  const staged = stageXr30MasterSupplement(composed, { masterPrepRoot: isolatedOutDir });
  const readback = readXr30MasterSupplementReadback(isolatedOutDir, provider.master.masterSha256, orderBindingCommitment);
  if (
    !readback ||
    readback.status !== "staged_readback_verified" ||
    readback.supplementBundleSha256 !== composed.supplementBundleSha256
  ) {
    fail("router_supplement_readback_unproven", 409);
  }

  // Re-verify all 7 original order files stayed byte-for-byte intact after staging supplement.
  const afterOrder = readXr30StagedBundleFilesForDelivery(provider, orderScope);
  if (
    afterOrder.files.length !== 7 ||
    afterOrder.readback.stageBundleSha256 !== orderScope.expectedStageBundleSha256 ||
    afterOrder.files.some((f) => beforeOrderDigestMap.get(f.relativePath) !== sha256Hex(f.content))
  ) {
    fail("router_cli_order_integrity_violated", 409);
  }

  return Object.freeze({
    ok: true,
    action: "stage",
    stagedOnly: true,
    activated: false,
    sevenFileOrderPreserved: true,
    orderStageBundleSha256: orderScope.expectedStageBundleSha256,
    orderBindingCommitment,
    masterSha256: provider.master.masterSha256,
    outputDir: isolatedOutDir,
    stageStatus: staged.status,
    readbackStatus: readback.status,
    supplementBundleSha256: readback.supplementBundleSha256,
    fileCount: readback.fileCount,
    sections: Object.freeze(
      composed.plan.sections.map((s) =>
        Object.freeze({
          section: s.section,
          status: s.status,
          stagedFileCount: s.stagedRelativePaths.length,
        }),
      ),
    ),
  });
}

export function parseXr30MasterSupplementCliArgs(argv: readonly string[]): Xr30MasterSupplementCliOptions {
  const flags = new Map<string, string>();
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg.startsWith("--") && i + 1 < argv.length) {
      flags.set(arg.slice(2), argv[++i]!);
    } else {
      fail("router_cli_args_invalid", 400);
    }
  }
  const actionRaw = flags.get("action") ?? "stage";
  if (actionRaw !== "stage" && actionRaw !== "readback" && actionRaw !== "rollback") {
    fail("router_cli_args_invalid", 400);
  }
  const credentialsDir = flags.get("credentials-dir") ?? "";
  const configFile = flags.get("config-file") ?? "";
  const outputDir = flags.get("output-dir") ?? "";
  if (!credentialsDir || !configFile || !outputDir) {
    fail("router_cli_args_invalid", 400);
  }
  const nowRaw = flags.get("now");
  const now = nowRaw ? new Date(nowRaw) : undefined;
  if (now && !Number.isFinite(now.getTime())) {
    fail("router_cli_args_invalid", 400);
  }
  return {
    action: actionRaw,
    credentialsDir,
    ...(flags.get("provider-file") ? { providerFilename: flags.get("provider-file")! } : {}),
    configFile,
    outputDir,
    ...(now ? { now } : {}),
  };
}

let isMain = false;
try {
  const entryArg = process.argv[1];
  isMain = entryArg !== undefined && realpathSync(entryArg) === realpathSync(fileURLToPath(import.meta.url));
} catch {
  isMain = false;
}

if (isMain) {
  try {
    const opts = parseXr30MasterSupplementCliArgs(process.argv.slice(2));
    const result = runXr30MasterSupplementFromVerifiedOrder(opts);
    process.stdout.write(`${JSON.stringify(result)}\n`);
  } catch (error) {
    const code = error instanceof TrafficControlDomainError ? error.code : "router_cli_error";
    process.stdout.write(`${JSON.stringify({ ok: false, errorCode: code })}\n`);
    process.exitCode = 2;
  }
}
