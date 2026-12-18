import { createHash } from "node:crypto";
import { posix } from "node:path";
import { TrafficControlDomainError } from "./traffic-service.js";

export const XR30_REMOTE_MGMT_MANIFEST_KIND = "xr30_remote_mgmt_native_manifest_v1" as const;
export const XR30_REMOTE_MGMT_CAPABILITY_KIND = "xr30_remote_management_capability_v1" as const;
export const XR30_REMOTE_MGMT_MASTER_OVERLAY_KIND = "xr30_remote_mgmt_master_overlay_v1" as const;

export const XR30_REMOTE_MGMT_TARGET_PROFILE = Object.freeze({
  board: "cmcc,xr30-emmc",
  target: "mediatek/filogic",
  arch: "aarch64",
  kernelVersion: "6.12.108",
  distro: "Kwrt 09.23.2026",
  /**
   * The original reference screenshot happened to show rax3000me;
   * rax3000me MUST NEVER be accepted as firmware, ABI, or component authority for XR30.
   */
  forbiddenReferenceBoards: Object.freeze(["rax3000me", "cmcc,rax3000me"] as const),
  tailscaleUdpPort: 41641,
  tailscaleStatePath: "/etc/tailscale/tailscaled.state",
  tailscaleUciTargetPath: "/etc/config/tailscale",
  tailscaleProcdTargetPath: "/etc/init.d/tailscale",
  nativeTailscaleMenu: "VPN -> Tailscale",
  nativeTailscaleTabs: Object.freeze(["Global Settings", "Interface Information", "Logs"] as const),
  nativeWireguardMenu: "Status -> WireGuard",
  nativeWireguardDefaultInterfaces: Object.freeze(["wg0", "wg1", "wg_probe"] as const),
  nativeWireguardInspectedFields: Object.freeze([
    "peer",
    "endpoint",
    "transfer_counters",
    "latest_handshake",
  ] as const),
} as const);

/**
 * Verified sanitized OpenWrt native LuCI comparator paths (from static reference inspection ONLY).
 * These are comparator references — NEVER confirmed target XR30 installed files or source bytes
 * until factually read and hash-verified from the target cmcc,xr30-emmc device.
 */
export const XR30_NATIVE_LUCI_OPENWRT_COMPARATOR_PATHS = Object.freeze({
  comparatorReferenceOnly: true as const,
  confirmedTargetInstalledFiles: false as const,
  tailscale: Object.freeze({
    cliPath: "/usr/sbin/tailscale",
    cliRelativeSymlinkTarget: "tailscaled",
    daemonPath: "/usr/sbin/tailscaled",
    originalReferenceVersion: "1.3.0-r7",
    uciSectionType: "config",
    uciSectionName: "settings",
    uciDefaultPort: "41641",
    uciDefaultConfigPath: "/etc/tailscale",
    menuPath: "/usr/share/luci/menu.d/luci-app-tailscale.json",
    menuNode: "admin/vpn/tailscale",
    aclName: "luci-app-tailscale",
    uciConfig: "tailscale",
    views: Object.freeze([
      "/www/luci-static/resources/view/tailscale/setting.js",
      "/www/luci-static/resources/view/tailscale/interface.js",
      "/www/luci-static/resources/view/tailscale/log.js",
    ] as const),
    viewRefs: Object.freeze(["tailscale/setting", "tailscale/interface", "tailscale/log"] as const),
    rpcdAclPath: "/usr/share/rpcd/acl.d/luci-app-tailscale.json",
    helperPath: "/usr/sbin/tailscale_helper",
    samePackageZhCnLmoPath: "/usr/lib/lua/luci/i18n/tailscale.zh-cn.lmo",
  }),
  wireguard: Object.freeze({
    menuPath: "/usr/share/luci/menu.d/luci-proto-wireguard.json",
    menuNode: "admin/status/wireguard",
    viewRef: "wireguard/status",
    aclName: "luci-proto-wireguard",
    uciConfig: "network",
    statusViewPath: "/www/luci-static/resources/view/wireguard/status.js",
    rpcdUcodePath: "/usr/share/rpcd/ucode/luci.wireguard",
    rpcdStatusMethod: "getWgInstances",
    rpcdAclPath: "/usr/share/rpcd/acl.d/luci-wireguard.json",
    protocolScriptPath: "/www/luci-static/resources/protocol/wireguard.js",
  }),
} as const);

/** Components already verified in the XR30 base software manifest that native WireGuard status depends on. */
export const XR30_REMOTE_MGMT_BASE_PRESENT_COMPONENTS = Object.freeze([
  "wg",
  "wireguard.ko",
] as const);

/** Additional native opkg/kernel components required before remote management master assets may be staged. */
export const XR30_REMOTE_MGMT_REQUIRED_COMPONENTS = Object.freeze([
  "tailscaled",
  "tailscale",
  "luci_base",
  "luci_http_server",
  "luci_app_tailscale",
  "luci_proto_wireguard",
  "ca_bundle",
  "tun_support",
] as const);
export type Xr30RemoteMgmtRequiredComponent =
  (typeof XR30_REMOTE_MGMT_REQUIRED_COMPONENTS)[number];

/** Optional native Chinese translation packages; NEVER claimed installed unless factually verified. */
export const XR30_REMOTE_MGMT_OPTIONAL_I18N_COMPONENTS = Object.freeze([
  "luci_i18n_tailscale_zh_cn",
  "luci_i18n_wireguard_zh_cn",
] as const);
export type Xr30RemoteMgmtOptionalI18nComponent =
  (typeof XR30_REMOTE_MGMT_OPTIONAL_I18N_COMPONENTS)[number];

export type Xr30LuciHttpServerKind = "uhttpd" | "nginx";

export type Xr30RemoteMgmtComponentName =
  | Exclude<Xr30RemoteMgmtRequiredComponent, "tun_support">
  | "uhttpd"
  | "nginx"
  | Xr30RemoteMgmtOptionalI18nComponent;

/** Fixed allowlisted relative paths staged inside the isolated 0700 order staging dir (never active /etc). */
export const XR30_REMOTE_MGMT_STAGED_RELATIVE_PATHS = Object.freeze([
  "remote-mgmt/config/tailscale",
  "remote-mgmt/init.d/tailscale",
  "remote-mgmt/native-capability.json",
] as const);

/** Exact read-only minimum facts the manager must collect from real cmcc,xr30-emmc before claiming native readiness. */
export const XR30_REMOTE_MGMT_MANAGER_READONLY_FACTS = Object.freeze([
  Object.freeze({
    id: "board_and_kernel_identity",
    fact: "Confirm /tmp/sysinfo/board_name is exactly cmcc,xr30-emmc (never rax3000me), uname -m is aarch64, uname -r is 6.12.108, and /etc/openwrt_release matches mediatek/filogic Kwrt.",
    mutatesDevice: false,
  }),
  Object.freeze({
    id: "tailscale_opkg_and_elf",
    fact: "Confirm opkg package/version and ELF aarch64 SHA256/size for /usr/sbin/tailscaled, and whether /usr/sbin/tailscale is a standalone binary or relative symlink 'tailscaled' in the same package (do not start, stop, restart, or run --cleanup against any live daemon or inspect /etc/tailscale/tailscaled.state).",
    mutatesDevice: false,
  }),
  Object.freeze({
    id: "kernel_tun_and_ca_bundle",
    fact: "Confirm /dev/net/tun presence and whether TUN is kernel built-in (CONFIG_TUN=y on 6.12.108) or loadable kmod-tun (/lib/modules/6.12.108/tun.ko SHA256/size), plus ca-bundle/ca-certificates SHA256/size at /etc/ssl/certs/ca-certificates.crt.",
    mutatesDevice: false,
  }),
  Object.freeze({
    id: "native_luci_runtime_and_apps",
    fact: "Confirm opkg package/version, LuCI ABI ref, and target file SHA256/size for luci-base, existing native LuCI HTTP server (nginx or uhttpd; do not force server change), luci-app-tailscale (menu/views/ACL/helper), and luci-proto-wireguard (menu/status view/protocol/ucode/ACL).",
    mutatesDevice: false,
  }),
  Object.freeze({
    id: "optional_zh_cn_i18n",
    fact: "Check whether /usr/lib/lua/luci/i18n/tailscale.zh-cn.lmo is bundled by luci-app-tailscale itself or via separate luci-i18n-tailscale-zh-cn, and whether luci-i18n-wireguard-zh-cn/luci-i18n-proto-wireguard-zh-cn actually exists; omit if absent.",
    mutatesDevice: false,
  }),
  Object.freeze({
    id: "luci_http_and_existing_tailscale_state_readonly",
    fact: "Read-only check of existing LuCI HTTP server (nginx or uhttpd) listen addresses (confirm no public WAN LuCI port expansion) and whether a live tailscaled PID or /etc/config/tailscale already exists (never copy raw state, keys, or tokens).",
    mutatesDevice: false,
  }),
] as const);

export interface Xr30RemoteMgmtArtifactEntry {
  readonly name: Xr30RemoteMgmtComponentName;
  readonly opkgPackage: string;
  readonly opkgVersion?: string;
  readonly installedPath: string;
  /**
   * Default/omitted is a standalone regular file (`"regular_file"`).
   * `"relative_symlink"` is allowed ONLY for `name: "tailscale"` at `/usr/sbin/tailscale`
   * pointing to exact `"tailscaled"` in the same package, with SHA/size matching `/usr/sbin/tailscaled`.
   */
  readonly entryKind?: "regular_file" | "relative_symlink";
  readonly symlinkTarget?: string;
  readonly resolvedPayloadRelation?: "same_as_tailscaled_payload";
  readonly sha256: string;
  readonly sizeBytes: number;
}

export interface Xr30VerifiedNativeFileDigest {
  readonly installedPath: string;
  readonly sha256: string;
  readonly sizeBytes: number;
}

export interface Xr30TailscaleNativeLuciEvidence {
  readonly menu: Xr30VerifiedNativeFileDigest;
  readonly views: readonly Xr30VerifiedNativeFileDigest[];
  readonly rpcdAcl: Xr30VerifiedNativeFileDigest;
  readonly helper: Xr30VerifiedNativeFileDigest;
  readonly menuNode: typeof XR30_NATIVE_LUCI_OPENWRT_COMPARATOR_PATHS.tailscale.menuNode;
  readonly aclName: typeof XR30_NATIVE_LUCI_OPENWRT_COMPARATOR_PATHS.tailscale.aclName;
  readonly uciConfig: typeof XR30_NATIVE_LUCI_OPENWRT_COMPARATOR_PATHS.tailscale.uciConfig;
}

export interface Xr30WireguardNativeLuciEvidence {
  readonly menu: Xr30VerifiedNativeFileDigest;
  readonly statusView: Xr30VerifiedNativeFileDigest;
  readonly protocolScript: Xr30VerifiedNativeFileDigest;
  readonly rpcdUcode: Xr30VerifiedNativeFileDigest;
  readonly rpcdAcl: Xr30VerifiedNativeFileDigest;
  readonly menuNode: typeof XR30_NATIVE_LUCI_OPENWRT_COMPARATOR_PATHS.wireguard.menuNode;
  readonly viewRef: typeof XR30_NATIVE_LUCI_OPENWRT_COMPARATOR_PATHS.wireguard.viewRef;
  readonly aclName: typeof XR30_NATIVE_LUCI_OPENWRT_COMPARATOR_PATHS.wireguard.aclName;
  readonly uciConfig: typeof XR30_NATIVE_LUCI_OPENWRT_COMPARATOR_PATHS.wireguard.uciConfig;
  readonly rpcdStatusMethod: typeof XR30_NATIVE_LUCI_OPENWRT_COMPARATOR_PATHS.wireguard.rpcdStatusMethod;
}

export interface Xr30NativeLuciComponentEvidence {
  readonly tailscale?: Xr30TailscaleNativeLuciEvidence;
  readonly wireguard?: Xr30WireguardNativeLuciEvidence;
}

export type Xr30TunSupportEvidence =
  | {
      readonly mode: "kmod_tun";
      readonly artifact: {
        readonly name: "tun.ko";
        readonly opkgPackage: "kmod-tun";
        readonly opkgVersion?: string;
        readonly installedPath: string;
        readonly sha256: string;
        readonly sizeBytes: number;
      };
    }
  | {
      readonly mode: "kernel_builtin";
      readonly kernelVersion: typeof XR30_REMOTE_MGMT_TARGET_PROFILE.kernelVersion;
      readonly deviceNodePath: "/dev/net/tun";
    };

export interface Xr30LuciAppTailscaleParityReview {
  readonly targetVersion: string;
  readonly reviewedBy: string;
  readonly reviewRef: string;
  readonly verifiedAt: string;
  readonly menuViewsAndAclCompatible: true;
}

export type Xr30LuciAppTailscaleParityStatus =
  | "missing"
  | "matches_original_reference_1_3_0_r7"
  | "reviewed_compatible_on_target_abi"
  | "version_mismatch_unverified";

export interface Xr30RemoteManagementManifest {
  readonly kind: typeof XR30_REMOTE_MGMT_MANIFEST_KIND;
  readonly board: typeof XR30_REMOTE_MGMT_TARGET_PROFILE.board;
  readonly target: typeof XR30_REMOTE_MGMT_TARGET_PROFILE.target;
  readonly arch: typeof XR30_REMOTE_MGMT_TARGET_PROFILE.arch;
  readonly kernelVersion: typeof XR30_REMOTE_MGMT_TARGET_PROFILE.kernelVersion;
  readonly luciAbiRef: string;
  readonly provenance: {
    readonly reviewedBy: string;
    readonly reviewRef: string;
    readonly reviewedAt: string;
    readonly opkgOriginVerified: true;
    readonly transportShaOnly: false;
  };
  readonly securityBoundaries: {
    readonly rawStateOrCredentialsExcluded: true;
    readonly directLuciOverOwnerTailnetOnly: true;
    readonly noPublicPortExpansion: true;
    readonly noGenericCommandOrSshProxy: true;
  };
  readonly tunSupport?: Xr30TunSupportEvidence;
  readonly components: readonly Xr30RemoteMgmtArtifactEntry[];
  /** Optional target-verified native OpenWrt menu/view/ACL/RPC evidence (never inferred from reference comparators). */
  readonly nativeEvidence?: Xr30NativeLuciComponentEvidence;
  /** Required when luci-app-tailscale opkgVersion differs from original 1.3.0-r7 (e.g. target index 2.0.4-r9). */
  readonly luciAppTailscaleParityReviewed?: Xr30LuciAppTailscaleParityReview;
}

export type Xr30RemoteManagementMasterStatus =
  | "missing_native_components"
  | "components_verified_pending_owner_auth_and_reachability";

export interface Xr30RemoteManagementSummary {
  readonly status: Xr30RemoteManagementMasterStatus;
  /**
   * Always false from master/staging alone: requires BOTH full component inventory
   * AND separate local daemon/LuCI runtime proof AND separate owner auth/tailnet ACL/remote session proof.
   */
  readonly remoteReady: false;
  readonly componentMatrixProven: boolean;
  /** Eligible for separate master-owned remote overlay prep (never bundled into 7-file customer order delivery). */
  readonly masterOverlayEligible: boolean;
  readonly bundledInCustomerOrderDelivery: false;
  readonly localDaemonAndLuciRuntimeProven: false;
  readonly ownerAuthAndTailnetReachabilityProven: false;
  readonly board: typeof XR30_REMOTE_MGMT_TARGET_PROFILE.board;
  readonly kernelVersion: typeof XR30_REMOTE_MGMT_TARGET_PROFILE.kernelVersion;
  readonly luciAbiRef: string | null;
  readonly presentBaseWireguardComponents: readonly string[];
  readonly presentRequiredComponents: readonly string[];
  readonly missingRequiredComponents: readonly string[];
  readonly luciHttpServer: Xr30LuciHttpServerKind | null;
  readonly tailscaleCliEntryKind: "regular_file" | "relative_symlink" | null;
  readonly luciAppTailscaleParityStatus: Xr30LuciAppTailscaleParityStatus;
  readonly tunSupportMode: "kmod_tun" | "kernel_builtin" | null;
  readonly chineseTranslations: {
    readonly tailscaleZhCnInstalled: boolean;
    readonly wireguardZhCnInstalled: boolean;
  };
  readonly nativeLuciViews: {
    readonly tailscale: {
      readonly menuPath: typeof XR30_REMOTE_MGMT_TARGET_PROFILE.nativeTailscaleMenu;
      readonly tabs: readonly string[];
      readonly installed: boolean;
      readonly fullMenuAclRpcEvidenceVerified: boolean;
      readonly chineseTranslationInstalled: boolean;
      readonly substitutePageAllowed: false;
    };
    readonly wireguard: {
      readonly menuPath: typeof XR30_REMOTE_MGMT_TARGET_PROFILE.nativeWireguardMenu;
      readonly interfaces: readonly string[];
      readonly inspectedFields: readonly string[];
      readonly readOnly: true;
      readonly exposesPrivateKeys: false;
      readonly installed: boolean;
      readonly fullMenuAclRpcEvidenceVerified: boolean;
      readonly chineseTranslationInstalled: boolean;
      readonly substitutePageAllowed: false;
    };
  };
  readonly stagedArtifactRelativePaths: readonly string[];
  readonly securityBoundaries: {
    readonly stagedOnly: true;
    readonly vendorInitNetworkFirewallDisabled: true;
    readonly dryPrepareNeverStopsOrCleansLiveDaemon: true;
    readonly explicitPerDeviceEnableAndUniqueHostnameRequired: true;
    readonly interactiveOwnerAuthOnly: true;
    readonly directOriginalLuciOverOwnerTailnetOnly: true;
    readonly noPublicPortExpansion: true;
    readonly noNewSshOrApiProxy: true;
    readonly noRawStateOrEnrollmentSecrets: true;
  };
}

export interface Xr30RemoteMgmtMaterializedFile {
  readonly relativePath: (typeof XR30_REMOTE_MGMT_STAGED_RELATIVE_PATHS)[number];
  readonly mode: "0600" | "0700";
  readonly syntax: "json" | "sh" | "conf";
  readonly content: string;
  readonly sha256: string;
}

export interface Xr30RemoteMgmtMasterOverlay {
  readonly kind: typeof XR30_REMOTE_MGMT_MASTER_OVERLAY_KIND;
  readonly schemaVersion: 1;
  readonly masterOwnedOnly: true;
  readonly customerScopeIncluded: false;
  readonly bundledInCustomerOrderDelivery: false;
  readonly stagedOnly: true;
  readonly activated: false;
  readonly remoteReady: false;
  readonly board: typeof XR30_REMOTE_MGMT_TARGET_PROFILE.board;
  readonly kernelVersion: typeof XR30_REMOTE_MGMT_TARGET_PROFILE.kernelVersion;
  readonly masterSha256: string;
  readonly manifestId: string;
  readonly reviewRef: string;
  readonly luciAbiRef: string;
  readonly materializedAt: string;
  readonly overlayBundleSha256: string;
  readonly files: readonly Xr30RemoteMgmtMaterializedFile[];
}

export interface Xr30LocalDaemonAndLuciRuntimeEvidence {
  readonly masterSha256: string;
  readonly board: typeof XR30_REMOTE_MGMT_TARGET_PROFILE.board;
  readonly tailscaledRunning: boolean;
  readonly tailscaledUdpPort: number;
  /** Preferred server-independent native LuCI HTTP listener check (nginx or uhttpd). */
  readonly luciHttpListening?: boolean;
  /** Optional verified local HTTP server kind serving native LuCI ("nginx" | "uhttpd"). */
  readonly luciHttpServer?: Xr30LuciHttpServerKind;
  /** Legacy uhttpd listener flag; retained for compatibility with uhttpd callers. */
  readonly uhttpdLuciListening?: boolean;
  readonly nativeTailscaleLuciMenuPresent: boolean;
  readonly nativeWireguardStatusViewPresent: boolean;
  readonly wireguardInterfacesObserved: readonly string[];
  readonly wireguardPrivateKeysExposed: boolean;
  readonly dryPrepareLeftLiveStateUntouched: boolean;
  readonly observedAt: string;
}

export interface Xr30OwnerTailnetReachabilityEvidence {
  readonly masterSha256: string;
  readonly board: typeof XR30_REMOTE_MGMT_TARGET_PROFILE.board;
  readonly explicitPerDeviceEnableConfirmed: boolean;
  readonly uniquePerDeviceNodeName: string;
  readonly ownerInteractiveAuthCompleted: boolean;
  readonly automatedLoginUsed: boolean;
  readonly ownerTailnetAclVerified: boolean;
  readonly remoteLuciSessionReachableOverTailnet: boolean;
  readonly publicPortExpansionObserved: boolean;
  readonly verifiedBy: string;
  readonly verifiedAt: string;
}

export interface Xr30RemoteManagementAcceptanceEvaluation {
  readonly remoteReady: boolean;
  readonly status:
    | "blocked_missing_native_components"
    | "blocked_local_daemon_or_luci_unproven"
    | "blocked_owner_auth_or_tailnet_reachability_unproven"
    | "remote_luci_over_tailnet_verified";
  readonly componentMatrixProven: boolean;
  readonly localDaemonAndLuciRuntimeProven: boolean;
  readonly ownerAuthAndTailnetReachabilityProven: boolean;
  readonly blockingReasons: readonly string[];
}

export const XR30_REMOTE_MGMT_FORBIDDEN_SECRET_PATTERNS: readonly {
  readonly code: string;
  readonly re: RegExp;
}[] = Object.freeze([
  {
    code: "router_remote_mgmt_secret_forbidden",
    re: /tskey-|--authkey|--auth-key|TAILSCALE_AUTHKEY|nodekey:|mkey:|privkey:|"PrivateNodeKey"|"MachineKey"|"ControlKey"/i,
  },
]);

const HEX_64_RE = /^[a-f0-9]{64}$/;
const SAFE_ID_RE = /^[a-z0-9][a-z0-9._:/-]{1,95}$/i;
const SAFE_PKG_RE = /^[a-z0-9][a-z0-9._+-]{1,63}$/i;
const SAFE_PKG_VERSION_RE = /^[a-z0-9][a-z0-9._+~-]{1,63}$/i;
const SAFE_NODE_NAME_RE = /^[a-z0-9][a-z0-9-]{1,62}$/;
const SAFE_POSIX_PATH_RE = /^\/[a-zA-Z0-9._/-]{1,160}$/;
const SHELL_META_RE = /[;&|`$<>\\'"\s\r\n]/;
const FORBIDDEN_BOARD_RE = /rax3000me/i;

const LUCI_COMPONENT_PREFIXES = Object.freeze([
  "/usr/share/luci/",
  "/www/luci-static/resources/",
  "/usr/lib/lua/luci/",
] as const);

const LUCI_I18N_PREFIXES = Object.freeze([
  "/usr/lib/lua/luci/i18n/",
  "/www/luci-static/resources/po/",
  "/usr/share/luci/i18n/",
] as const);

const FORBIDDEN_COMPONENT_PREFIXES = Object.freeze([
  "/etc/config/",
  "/etc/tailscale",
  "/tmp/",
  "/var/",
  "/root/",
  "/home/",
] as const);

function sha256Hex(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

function reject(code: string, status: 400 | 409 = 409): never {
  throw new TrafficControlDomainError(status, code);
}

export function assertNoForbiddenReferenceBoard(value: string, code = "router_master_hardware_incompatible"): void {
  if (FORBIDDEN_BOARD_RE.test(value)) {
    reject(code, 409);
  }
}

function validateSafeComponentPath(raw: unknown): string {
  if (typeof raw !== "string") reject("router_remote_mgmt_artifact_path_disallowed", 400);
  const trimmed = raw.trim();
  if (
    !SAFE_POSIX_PATH_RE.test(trimmed) ||
    trimmed.includes("..") ||
    trimmed.includes("//") ||
    SHELL_META_RE.test(trimmed)
  ) {
    reject("router_remote_mgmt_artifact_path_disallowed", 400);
  }
  assertNoForbiddenReferenceBoard(trimmed);
  const norm = posix.normalize(trimmed);
  if (norm !== trimmed) reject("router_remote_mgmt_artifact_path_disallowed", 400);
  for (const forbidden of FORBIDDEN_COMPONENT_PREFIXES) {
    if (norm === forbidden || norm.startsWith(forbidden)) {
      reject("router_remote_mgmt_artifact_path_disallowed", 400);
    }
  }
  return norm;
}

const NGINX_PKG_RE = /^nginx(?:-(?:ssl|full|all-module))?$/;
const TAILSCALE_APP_PKG_RE = /^luci-app-tailscale(?:-[a-z0-9-]+)?$/;
const TAILSCALE_I18N_PKG_RE = /^luci-i18n-tailscale(?:-[a-z0-9-]+)?-zh-cn$/;

function resolveLuciHttpServerKind(entry: Pick<Xr30RemoteMgmtArtifactEntry, "name" | "opkgPackage" | "installedPath">): Xr30LuciHttpServerKind | null {
  if (entry.name === "uhttpd" || (entry.name === "luci_http_server" && entry.installedPath === "/usr/sbin/uhttpd")) {
    return "uhttpd";
  }
  if (entry.name === "nginx" || (entry.name === "luci_http_server" && entry.installedPath === "/usr/sbin/nginx")) {
    return "nginx";
  }
  return null;
}

function validateVerifiedNativeFileDigest(raw: unknown, expectedPath: string): Xr30VerifiedNativeFileDigest {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    reject("router_remote_mgmt_native_evidence_invalid", 400);
  }
  const f = raw as Partial<Xr30VerifiedNativeFileDigest>;
  const installedPath = validateSafeComponentPath(f.installedPath);
  if (installedPath !== expectedPath) {
    reject("router_remote_mgmt_native_evidence_invalid", 400);
  }
  if (typeof f.sha256 !== "string" || !HEX_64_RE.test(f.sha256)) {
    reject("router_remote_mgmt_native_evidence_invalid", 400);
  }
  if (typeof f.sizeBytes !== "number" || !Number.isSafeInteger(f.sizeBytes) || f.sizeBytes < 1 || f.sizeBytes > 16 * 1024 * 1024) {
    reject("router_remote_mgmt_native_evidence_invalid", 400);
  }
  return Object.freeze({ installedPath, sha256: f.sha256, sizeBytes: f.sizeBytes });
}

function validateComponentPackageAndPath(name: Xr30RemoteMgmtComponentName, opkgPackage: string, installedPath: string): void {
  assertNoForbiddenReferenceBoard(opkgPackage);
  switch (name) {
    case "tailscaled":
      if (opkgPackage !== "tailscale" && opkgPackage !== "tailscaled") {
        reject("router_remote_mgmt_artifact_invalid", 400);
      }
      if (installedPath !== "/usr/sbin/tailscaled") {
        reject("router_remote_mgmt_artifact_path_disallowed", 400);
      }
      return;
    case "tailscale":
      if (opkgPackage !== "tailscale" && opkgPackage !== "tailscale-cli") {
        reject("router_remote_mgmt_artifact_invalid", 400);
      }
      if (installedPath !== "/usr/sbin/tailscale") {
        reject("router_remote_mgmt_artifact_path_disallowed", 400);
      }
      return;
    case "uhttpd":
      if (opkgPackage !== "uhttpd") {
        reject("router_remote_mgmt_artifact_invalid", 400);
      }
      if (installedPath !== "/usr/sbin/uhttpd") {
        reject("router_remote_mgmt_artifact_path_disallowed", 400);
      }
      return;
    case "nginx":
      if (!NGINX_PKG_RE.test(opkgPackage)) {
        reject("router_remote_mgmt_artifact_invalid", 400);
      }
      if (installedPath !== "/usr/sbin/nginx") {
        reject("router_remote_mgmt_artifact_path_disallowed", 400);
      }
      return;
    case "luci_http_server":
      if (opkgPackage === "uhttpd") {
        if (installedPath !== "/usr/sbin/uhttpd") {
          reject("router_remote_mgmt_artifact_path_disallowed", 400);
        }
        return;
      }
      if (NGINX_PKG_RE.test(opkgPackage)) {
        if (installedPath !== "/usr/sbin/nginx") {
          reject("router_remote_mgmt_artifact_path_disallowed", 400);
        }
        return;
      }
      reject("router_remote_mgmt_artifact_invalid", 400);
    case "luci_base":
      if (opkgPackage !== "luci-base" && opkgPackage !== "luci-light" && opkgPackage !== "luci") {
        reject("router_remote_mgmt_artifact_invalid", 400);
      }
      if (!LUCI_COMPONENT_PREFIXES.some((prefix) => installedPath.startsWith(prefix))) {
        reject("router_remote_mgmt_artifact_path_disallowed", 400);
      }
      return;
    case "luci_app_tailscale":
      if (!TAILSCALE_APP_PKG_RE.test(opkgPackage)) {
        reject("router_remote_mgmt_artifact_invalid", 400);
      }
      if (!LUCI_COMPONENT_PREFIXES.some((prefix) => installedPath.startsWith(prefix))) {
        reject("router_remote_mgmt_artifact_path_disallowed", 400);
      }
      return;
    case "luci_proto_wireguard":
      if (opkgPackage !== "luci-proto-wireguard") {
        reject("router_remote_mgmt_artifact_invalid", 400);
      }
      if (!LUCI_COMPONENT_PREFIXES.some((prefix) => installedPath.startsWith(prefix))) {
        reject("router_remote_mgmt_artifact_path_disallowed", 400);
      }
      return;
    case "ca_bundle":
      if (opkgPackage !== "ca-bundle" && opkgPackage !== "ca-certificates") {
        reject("router_remote_mgmt_artifact_invalid", 400);
      }
      if (installedPath !== "/etc/ssl/certs/ca-certificates.crt" && installedPath !== "/etc/ssl/cert.pem") {
        reject("router_remote_mgmt_artifact_path_disallowed", 400);
      }
      return;
    case "luci_i18n_tailscale_zh_cn":
      if (TAILSCALE_I18N_PKG_RE.test(opkgPackage)) {
        if (!LUCI_I18N_PREFIXES.some((prefix) => installedPath.startsWith(prefix))) {
          reject("router_remote_mgmt_artifact_path_disallowed", 400);
        }
        return;
      }
      // Original luci-app-tailscale bundles /usr/lib/lua/luci/i18n/tailscale.zh-cn.lmo directly;
      // allow ONLY this exact file path and require matching parent app package identity below.
      if (TAILSCALE_APP_PKG_RE.test(opkgPackage)) {
        if (installedPath !== XR30_NATIVE_LUCI_OPENWRT_COMPARATOR_PATHS.tailscale.samePackageZhCnLmoPath) {
          reject("router_remote_mgmt_artifact_path_disallowed", 400);
        }
        return;
      }
      reject("router_remote_mgmt_artifact_invalid", 400);
    case "luci_i18n_wireguard_zh_cn":
      if (opkgPackage !== "luci-i18n-wireguard-zh-cn" && opkgPackage !== "luci-i18n-proto-wireguard-zh-cn") {
        reject("router_remote_mgmt_artifact_invalid", 400);
      }
      if (!LUCI_I18N_PREFIXES.some((prefix) => installedPath.startsWith(prefix))) {
        reject("router_remote_mgmt_artifact_path_disallowed", 400);
      }
      return;
  }
}

const ALL_KNOWN_COMPONENT_NAMES = new Set<string>([
  ...XR30_REMOTE_MGMT_REQUIRED_COMPONENTS.filter((c) => c !== "tun_support"),
  "uhttpd",
  "nginx",
  ...XR30_REMOTE_MGMT_OPTIONAL_I18N_COMPONENTS,
]);

/**
 * Strictly validates an optional XR30 remote-management native component manifest.
 * - Rejects any foreign board (including reference screenshot rax3000me), wrong ABI/kernel,
 *   unverified opkg provenance (transportShaOnly:true), disallowed path, or tampered metadata.
 * - Permits a partial component inventory without throwing so core 7-file staging can stay
 *   available while `summarizeXr30RemoteManagement` holds `remoteReady: false` until all
 *   required native packages are verified.
 */
export function validateXr30RemoteManagementManifest(raw: unknown): Xr30RemoteManagementManifest {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    reject("router_remote_mgmt_manifest_invalid", 400);
  }
  const m = raw as Partial<Xr30RemoteManagementManifest>;
  if (m.kind !== XR30_REMOTE_MGMT_MANIFEST_KIND) {
    reject("router_remote_mgmt_manifest_invalid", 400);
  }
  if (typeof m.board === "string") assertNoForbiddenReferenceBoard(m.board);
  if (
    m.board !== XR30_REMOTE_MGMT_TARGET_PROFILE.board ||
    m.target !== XR30_REMOTE_MGMT_TARGET_PROFILE.target ||
    m.arch !== XR30_REMOTE_MGMT_TARGET_PROFILE.arch ||
    m.kernelVersion !== XR30_REMOTE_MGMT_TARGET_PROFILE.kernelVersion
  ) {
    reject("router_master_hardware_incompatible", 409);
  }
  if (typeof m.luciAbiRef !== "string" || !SAFE_ID_RE.test(m.luciAbiRef)) {
    reject("router_remote_mgmt_manifest_invalid", 400);
  }
  assertNoForbiddenReferenceBoard(m.luciAbiRef);

  const prov = m.provenance;
  if (
    !prov ||
    typeof prov !== "object" ||
    prov.opkgOriginVerified !== true ||
    prov.transportShaOnly !== false ||
    typeof prov.reviewedBy !== "string" ||
    !SAFE_ID_RE.test(prov.reviewedBy) ||
    typeof prov.reviewRef !== "string" ||
    !SAFE_ID_RE.test(prov.reviewRef) ||
    typeof prov.reviewedAt !== "string" ||
    !Number.isFinite(Date.parse(prov.reviewedAt))
  ) {
    reject("router_master_provenance_unverified", 409);
  }
  assertNoForbiddenReferenceBoard(prov.reviewRef);

  const bounds = m.securityBoundaries;
  if (
    !bounds ||
    typeof bounds !== "object" ||
    bounds.rawStateOrCredentialsExcluded !== true ||
    bounds.directLuciOverOwnerTailnetOnly !== true ||
    bounds.noPublicPortExpansion !== true ||
    bounds.noGenericCommandOrSshProxy !== true
  ) {
    reject("router_remote_mgmt_security_boundary_violated", 409);
  }

  let validatedTun: Xr30TunSupportEvidence | undefined;
  if (m.tunSupport !== undefined) {
    const tun = m.tunSupport;
    if (!tun || typeof tun !== "object" || Array.isArray(tun)) {
      reject("router_remote_mgmt_artifact_invalid", 400);
    }
    if (tun.mode === "kernel_builtin") {
      if (
        tun.kernelVersion !== XR30_REMOTE_MGMT_TARGET_PROFILE.kernelVersion ||
        tun.deviceNodePath !== "/dev/net/tun"
      ) {
        reject("router_master_hardware_incompatible", 409);
      }
      validatedTun = Object.freeze({
        mode: "kernel_builtin",
        kernelVersion: XR30_REMOTE_MGMT_TARGET_PROFILE.kernelVersion,
        deviceNodePath: "/dev/net/tun",
      });
    } else if (tun.mode === "kmod_tun") {
      const a = tun.artifact;
      if (
        !a ||
        typeof a !== "object" ||
        a.name !== "tun.ko" ||
        a.opkgPackage !== "kmod-tun" ||
        typeof a.sha256 !== "string" ||
        !HEX_64_RE.test(a.sha256) ||
        typeof a.sizeBytes !== "number" ||
        !Number.isSafeInteger(a.sizeBytes) ||
        a.sizeBytes < 1 ||
        a.sizeBytes > 16 * 1024 * 1024
      ) {
        reject("router_remote_mgmt_artifact_invalid", 400);
      }
      const tunPath = validateSafeComponentPath(a.installedPath);
      if (tunPath !== `/lib/modules/${XR30_REMOTE_MGMT_TARGET_PROFILE.kernelVersion}/tun.ko`) {
        reject("router_remote_mgmt_artifact_path_disallowed", 400);
      }
      let opkgVersion: string | undefined;
      if (a.opkgVersion !== undefined) {
        if (typeof a.opkgVersion !== "string" || !SAFE_PKG_VERSION_RE.test(a.opkgVersion)) {
          reject("router_remote_mgmt_artifact_invalid", 400);
        }
        assertNoForbiddenReferenceBoard(a.opkgVersion);
        opkgVersion = a.opkgVersion;
      }
      validatedTun = Object.freeze({
        mode: "kmod_tun",
        artifact: Object.freeze({
          name: "tun.ko",
          opkgPackage: "kmod-tun",
          ...(opkgVersion !== undefined ? { opkgVersion } : {}),
          installedPath: tunPath,
          sha256: a.sha256,
          sizeBytes: a.sizeBytes,
        }),
      });
    } else {
      reject("router_remote_mgmt_artifact_invalid", 400);
    }
  }

  if (!Array.isArray(m.components) || m.components.length > ALL_KNOWN_COMPONENT_NAMES.size) {
    reject("router_remote_mgmt_manifest_invalid", 400);
  }
  const seen = new Set<string>();
  let seenHttpServerCount = 0;
  const validatedComponents: Xr30RemoteMgmtArtifactEntry[] = [];
  for (const entry of m.components) {
    if (!entry || typeof entry !== "object") {
      reject("router_remote_mgmt_artifact_invalid", 400);
    }
    if (typeof entry.name !== "string" || !ALL_KNOWN_COMPONENT_NAMES.has(entry.name) || seen.has(entry.name)) {
      reject("router_remote_mgmt_artifact_invalid", 400);
    }
    const compName = entry.name as Xr30RemoteMgmtComponentName;
    if (compName === "luci_http_server" || compName === "uhttpd" || compName === "nginx") {
      seenHttpServerCount += 1;
      if (seenHttpServerCount > 1) {
        reject("router_remote_mgmt_artifact_invalid", 400);
      }
    }
    if (typeof entry.opkgPackage !== "string" || !SAFE_PKG_RE.test(entry.opkgPackage)) {
      reject("router_remote_mgmt_artifact_invalid", 400);
    }
    const installedPath = validateSafeComponentPath(entry.installedPath);
    validateComponentPackageAndPath(compName, entry.opkgPackage, installedPath);
    let opkgVersion: string | undefined;
    if (entry.opkgVersion !== undefined) {
      if (typeof entry.opkgVersion !== "string" || !SAFE_PKG_VERSION_RE.test(entry.opkgVersion)) {
        reject("router_remote_mgmt_artifact_invalid", 400);
      }
      assertNoForbiddenReferenceBoard(entry.opkgVersion);
      opkgVersion = entry.opkgVersion;
    }

    const entryKind = entry.entryKind ?? "regular_file";
    if (entryKind !== "regular_file" && entryKind !== "relative_symlink") {
      reject("router_remote_mgmt_artifact_invalid", 400);
    }
    let symlinkTarget: string | undefined;
    let resolvedPayloadRelation: "same_as_tailscaled_payload" | undefined;
    if (entryKind === "relative_symlink") {
      if (compName !== "tailscale" || installedPath !== XR30_NATIVE_LUCI_OPENWRT_COMPARATOR_PATHS.tailscale.cliPath) {
        reject("router_remote_mgmt_symlink_disallowed", 400);
      }
      if (
        typeof entry.symlinkTarget !== "string" ||
        entry.symlinkTarget !== XR30_NATIVE_LUCI_OPENWRT_COMPARATOR_PATHS.tailscale.cliRelativeSymlinkTarget
      ) {
        reject("router_remote_mgmt_symlink_target_invalid", 400);
      }
      if (entry.resolvedPayloadRelation !== "same_as_tailscaled_payload") {
        reject("router_remote_mgmt_symlink_payload_unverified", 400);
      }
      symlinkTarget = entry.symlinkTarget;
      resolvedPayloadRelation = entry.resolvedPayloadRelation;
    } else if (entry.symlinkTarget !== undefined || entry.resolvedPayloadRelation !== undefined) {
      reject("router_remote_mgmt_symlink_disallowed", 400);
    }

    if (typeof entry.sha256 !== "string" || !HEX_64_RE.test(entry.sha256)) {
      reject("router_remote_mgmt_artifact_invalid", 400);
    }
    if (
      typeof entry.sizeBytes !== "number" ||
      !Number.isSafeInteger(entry.sizeBytes) ||
      entry.sizeBytes < 1 ||
      entry.sizeBytes > 64 * 1024 * 1024
    ) {
      reject("router_remote_mgmt_artifact_invalid", 400);
    }
    seen.add(compName);
    validatedComponents.push(
      Object.freeze({
        name: compName,
        opkgPackage: entry.opkgPackage,
        ...(opkgVersion !== undefined ? { opkgVersion } : {}),
        installedPath,
        ...(entry.entryKind !== undefined ? { entryKind } : {}),
        ...(symlinkTarget !== undefined ? { symlinkTarget } : {}),
        ...(resolvedPayloadRelation !== undefined ? { resolvedPayloadRelation } : {}),
        sha256: entry.sha256,
        sizeBytes: entry.sizeBytes,
      }),
    );
  }

  // Cross-component invariants:
  // 1) Relative-symlink CLI `/usr/sbin/tailscale -> tailscaled` must match same-package real `/usr/sbin/tailscaled` payload.
  const byName = new Map<Xr30RemoteMgmtComponentName, Xr30RemoteMgmtArtifactEntry>(
    validatedComponents.map((c) => [c.name, c]),
  );
  const cliEntry = byName.get("tailscale");
  if (cliEntry?.entryKind === "relative_symlink") {
    const daemonEntry = byName.get("tailscaled");
    if (
      !daemonEntry ||
      daemonEntry.installedPath !== XR30_NATIVE_LUCI_OPENWRT_COMPARATOR_PATHS.tailscale.daemonPath ||
      daemonEntry.entryKind === "relative_symlink" ||
      daemonEntry.opkgPackage !== cliEntry.opkgPackage ||
      (daemonEntry.opkgVersion !== undefined && cliEntry.opkgVersion !== undefined && daemonEntry.opkgVersion !== cliEntry.opkgVersion) ||
      (daemonEntry.opkgVersion !== undefined) !== (cliEntry.opkgVersion !== undefined)
    ) {
      reject("router_remote_mgmt_symlink_daemon_mismatch", 409);
    }
    if (cliEntry.sha256 !== daemonEntry.sha256 || cliEntry.sizeBytes !== daemonEntry.sizeBytes) {
      reject("router_remote_mgmt_symlink_payload_mismatch", 409);
    }
  }

  // 2) Same-package Chinese lmo `/usr/lib/lua/luci/i18n/tailscale.zh-cn.lmo` requires matching parent `luci-app-tailscale` identity.
  const tsZhEntry = byName.get("luci_i18n_tailscale_zh_cn");
  if (tsZhEntry && TAILSCALE_APP_PKG_RE.test(tsZhEntry.opkgPackage)) {
    const parentApp = byName.get("luci_app_tailscale");
    if (
      !parentApp ||
      parentApp.opkgPackage !== tsZhEntry.opkgPackage ||
      (parentApp.opkgVersion !== undefined && tsZhEntry.opkgVersion !== undefined && parentApp.opkgVersion !== tsZhEntry.opkgVersion) ||
      (parentApp.opkgVersion !== undefined) !== (tsZhEntry.opkgVersion !== undefined)
    ) {
      reject("router_remote_mgmt_i18n_parent_mismatch", 409);
    }
  }

  // 3) Optional target-verified native OpenWrt LuCI menu/view/ACL/RPC evidence.
  let validatedNativeEvidence: Xr30NativeLuciComponentEvidence | undefined;
  if (m.nativeEvidence !== undefined) {
    if (!m.nativeEvidence || typeof m.nativeEvidence !== "object" || Array.isArray(m.nativeEvidence)) {
      reject("router_remote_mgmt_native_evidence_invalid", 400);
    }
    const rawEv = m.nativeEvidence as Partial<Xr30NativeLuciComponentEvidence>;
    let validatedTsEv: Xr30TailscaleNativeLuciEvidence | undefined;
    let validatedWgEv: Xr30WireguardNativeLuciEvidence | undefined;

    if (rawEv.tailscale !== undefined) {
      const tsComp = byName.get("luci_app_tailscale");
      if (!tsComp || !rawEv.tailscale || typeof rawEv.tailscale !== "object" || Array.isArray(rawEv.tailscale)) {
        reject("router_remote_mgmt_native_evidence_invalid", 400);
      }
      const ref = XR30_NATIVE_LUCI_OPENWRT_COMPARATOR_PATHS.tailscale;
      const ev = rawEv.tailscale as Partial<Xr30TailscaleNativeLuciEvidence>;
      if (ev.menuNode !== ref.menuNode || ev.aclName !== ref.aclName || ev.uciConfig !== ref.uciConfig) {
        reject("router_remote_mgmt_native_evidence_invalid", 400);
      }
      const menu = validateVerifiedNativeFileDigest(ev.menu, ref.menuPath);
      if (tsComp.installedPath === menu.installedPath && (tsComp.sha256 !== menu.sha256 || tsComp.sizeBytes !== menu.sizeBytes)) {
        reject("router_remote_mgmt_native_evidence_invalid", 400);
      }
      if (!Array.isArray(ev.views) || ev.views.length !== ref.views.length) {
        reject("router_remote_mgmt_native_evidence_invalid", 400);
      }
      const expectedViewSet = new Set<string>(ref.views);
      const seenViews = new Set<string>();
      const validatedViews: Xr30VerifiedNativeFileDigest[] = [];
      for (const rawView of ev.views) {
        const viewPath = rawView && typeof rawView === "object" ? (rawView as { installedPath?: unknown }).installedPath : undefined;
        if (typeof viewPath !== "string" || !expectedViewSet.has(viewPath) || seenViews.has(viewPath)) {
          reject("router_remote_mgmt_native_evidence_invalid", 400);
        }
        seenViews.add(viewPath);
        validatedViews.push(validateVerifiedNativeFileDigest(rawView, viewPath));
      }
      const rpcdAcl = validateVerifiedNativeFileDigest(ev.rpcdAcl, ref.rpcdAclPath);
      const helper = validateVerifiedNativeFileDigest(ev.helper, ref.helperPath);
      validatedTsEv = Object.freeze({
        menu,
        views: Object.freeze(validatedViews),
        rpcdAcl,
        helper,
        menuNode: ref.menuNode,
        aclName: ref.aclName,
        uciConfig: ref.uciConfig,
      });
    }

    if (rawEv.wireguard !== undefined) {
      const wgComp = byName.get("luci_proto_wireguard");
      if (!wgComp || !rawEv.wireguard || typeof rawEv.wireguard !== "object" || Array.isArray(rawEv.wireguard)) {
        reject("router_remote_mgmt_native_evidence_invalid", 400);
      }
      const ref = XR30_NATIVE_LUCI_OPENWRT_COMPARATOR_PATHS.wireguard;
      const ev = rawEv.wireguard as Partial<Xr30WireguardNativeLuciEvidence>;
      if (
        ev.menuNode !== ref.menuNode ||
        ev.viewRef !== ref.viewRef ||
        ev.aclName !== ref.aclName ||
        ev.uciConfig !== ref.uciConfig ||
        ev.rpcdStatusMethod !== ref.rpcdStatusMethod
      ) {
        reject("router_remote_mgmt_native_evidence_invalid", 400);
      }
      const menu = validateVerifiedNativeFileDigest(ev.menu, ref.menuPath);
      if (wgComp.installedPath === menu.installedPath && (wgComp.sha256 !== menu.sha256 || wgComp.sizeBytes !== menu.sizeBytes)) {
        reject("router_remote_mgmt_native_evidence_invalid", 400);
      }
      const statusView = validateVerifiedNativeFileDigest(ev.statusView, ref.statusViewPath);
      const protocolScript = validateVerifiedNativeFileDigest(ev.protocolScript, ref.protocolScriptPath);
      const rpcdUcode = validateVerifiedNativeFileDigest(ev.rpcdUcode, ref.rpcdUcodePath);
      const rpcdAcl = validateVerifiedNativeFileDigest(ev.rpcdAcl, ref.rpcdAclPath);
      validatedWgEv = Object.freeze({
        menu,
        statusView,
        protocolScript,
        rpcdUcode,
        rpcdAcl,
        menuNode: ref.menuNode,
        viewRef: ref.viewRef,
        aclName: ref.aclName,
        uciConfig: ref.uciConfig,
        rpcdStatusMethod: ref.rpcdStatusMethod,
      });
    }

    if (validatedTsEv !== undefined || validatedWgEv !== undefined) {
      validatedNativeEvidence = Object.freeze({
        ...(validatedTsEv !== undefined ? { tailscale: validatedTsEv } : {}),
        ...(validatedWgEv !== undefined ? { wireguard: validatedWgEv } : {}),
      });
    }
  }

  let validatedParityReview: Xr30LuciAppTailscaleParityReview | undefined;
  if (m.luciAppTailscaleParityReviewed !== undefined) {
    const pr = m.luciAppTailscaleParityReviewed as Partial<Xr30LuciAppTailscaleParityReview>;
    if (
      !pr ||
      typeof pr !== "object" ||
      Array.isArray(pr) ||
      typeof pr.targetVersion !== "string" ||
      !SAFE_PKG_VERSION_RE.test(pr.targetVersion) ||
      typeof pr.reviewedBy !== "string" ||
      !SAFE_ID_RE.test(pr.reviewedBy) ||
      typeof pr.reviewRef !== "string" ||
      !SAFE_ID_RE.test(pr.reviewRef) ||
      typeof pr.verifiedAt !== "string" ||
      !Number.isFinite(Date.parse(pr.verifiedAt)) ||
      pr.menuViewsAndAclCompatible !== true
    ) {
      reject("router_remote_mgmt_manifest_invalid", 400);
    }
    assertNoForbiddenReferenceBoard(pr.targetVersion);
    assertNoForbiddenReferenceBoard(pr.reviewRef);
    validatedParityReview = Object.freeze({
      targetVersion: pr.targetVersion,
      reviewedBy: pr.reviewedBy,
      reviewRef: pr.reviewRef,
      verifiedAt: pr.verifiedAt,
      menuViewsAndAclCompatible: true,
    });
  }

  return Object.freeze({
    kind: XR30_REMOTE_MGMT_MANIFEST_KIND,
    board: XR30_REMOTE_MGMT_TARGET_PROFILE.board,
    target: XR30_REMOTE_MGMT_TARGET_PROFILE.target,
    arch: XR30_REMOTE_MGMT_TARGET_PROFILE.arch,
    kernelVersion: XR30_REMOTE_MGMT_TARGET_PROFILE.kernelVersion,
    luciAbiRef: m.luciAbiRef,
    provenance: Object.freeze({
      reviewedBy: prov.reviewedBy,
      reviewRef: prov.reviewRef,
      reviewedAt: prov.reviewedAt,
      opkgOriginVerified: true,
      transportShaOnly: false,
    }),
    securityBoundaries: Object.freeze({
      rawStateOrCredentialsExcluded: true,
      directLuciOverOwnerTailnetOnly: true,
      noPublicPortExpansion: true,
      noGenericCommandOrSshProxy: true,
    }),
    ...(validatedTun !== undefined ? { tunSupport: validatedTun } : {}),
    components: Object.freeze(validatedComponents),
    ...(validatedNativeEvidence !== undefined ? { nativeEvidence: validatedNativeEvidence } : {}),
    ...(validatedParityReview !== undefined ? { luciAppTailscaleParityReviewed: validatedParityReview } : {}),
  });
}

export function summarizeXr30RemoteManagement(
  manifest: Xr30RemoteManagementManifest | undefined,
  wireguardInterfaces: readonly string[] = XR30_REMOTE_MGMT_TARGET_PROFILE.nativeWireguardDefaultInterfaces,
): Xr30RemoteManagementSummary {
  const presentNames = new Set<string>();
  let luciHttpServer: Xr30LuciHttpServerKind | null = null;
  let tailscaleCliEntryKind: "regular_file" | "relative_symlink" | null = null;
  for (const c of manifest?.components ?? []) {
    const httpKind = resolveLuciHttpServerKind(c);
    if (httpKind !== null) {
      luciHttpServer = httpKind;
      presentNames.add("luci_http_server");
    } else {
      presentNames.add(c.name);
    }
    if (c.name === "tailscale") {
      tailscaleCliEntryKind = c.entryKind ?? "regular_file";
    }
  }
  if (manifest?.tunSupport) presentNames.add("tun_support");

  const tsAppComp = manifest?.components.find((c) => c.name === "luci_app_tailscale");
  const luciAppTailscaleParityStatus: Xr30LuciAppTailscaleParityStatus = !tsAppComp
    ? "missing"
    : tsAppComp.opkgVersion === undefined ||
        tsAppComp.opkgVersion === XR30_NATIVE_LUCI_OPENWRT_COMPARATOR_PATHS.tailscale.originalReferenceVersion
      ? "matches_original_reference_1_3_0_r7"
      : manifest?.luciAppTailscaleParityReviewed?.targetVersion === tsAppComp.opkgVersion &&
          manifest.luciAppTailscaleParityReviewed.menuViewsAndAclCompatible === true
        ? "reviewed_compatible_on_target_abi"
        : "version_mismatch_unverified";

  const presentRequired = XR30_REMOTE_MGMT_REQUIRED_COMPONENTS.filter((name) => presentNames.has(name));
  const missingRequired: string[] = XR30_REMOTE_MGMT_REQUIRED_COMPONENTS.filter((name) => !presentNames.has(name));
  if (luciAppTailscaleParityStatus === "version_mismatch_unverified") {
    missingRequired.push("luci_app_tailscale_version_parity_unverified");
  }
  const componentMatrixProven = Boolean(manifest) && missingRequired.length === 0;
  const tailscaleLuciInstalled =
    presentNames.has("luci_base") &&
    presentNames.has("luci_http_server") &&
    presentNames.has("luci_app_tailscale") &&
    presentNames.has("tailscaled") &&
    presentNames.has("tailscale");
  const wireguardLuciInstalled =
    presentNames.has("luci_base") &&
    presentNames.has("luci_http_server") &&
    presentNames.has("luci_proto_wireguard");
  const tailscaleZhCnInstalled = tailscaleLuciInstalled && presentNames.has("luci_i18n_tailscale_zh_cn");
  const wireguardZhCnInstalled = wireguardLuciInstalled && presentNames.has("luci_i18n_wireguard_zh_cn");
  const tailscaleFullEvidence = tailscaleLuciInstalled && Boolean(manifest?.nativeEvidence?.tailscale);
  const wireguardFullEvidence = wireguardLuciInstalled && Boolean(manifest?.nativeEvidence?.wireguard);

  return Object.freeze({
    status: componentMatrixProven
      ? "components_verified_pending_owner_auth_and_reachability"
      : "missing_native_components",
    remoteReady: false,
    componentMatrixProven,
    masterOverlayEligible: componentMatrixProven,
    bundledInCustomerOrderDelivery: false,
    localDaemonAndLuciRuntimeProven: false,
    ownerAuthAndTailnetReachabilityProven: false,
    board: XR30_REMOTE_MGMT_TARGET_PROFILE.board,
    kernelVersion: XR30_REMOTE_MGMT_TARGET_PROFILE.kernelVersion,
    luciAbiRef: manifest?.luciAbiRef ?? null,
    presentBaseWireguardComponents: XR30_REMOTE_MGMT_BASE_PRESENT_COMPONENTS,
    presentRequiredComponents: Object.freeze(presentRequired),
    missingRequiredComponents: Object.freeze(missingRequired),
    luciHttpServer,
    tailscaleCliEntryKind,
    luciAppTailscaleParityStatus,
    tunSupportMode: manifest?.tunSupport?.mode ?? null,
    chineseTranslations: Object.freeze({
      tailscaleZhCnInstalled,
      wireguardZhCnInstalled,
    }),
    nativeLuciViews: Object.freeze({
      tailscale: Object.freeze({
        menuPath: XR30_REMOTE_MGMT_TARGET_PROFILE.nativeTailscaleMenu,
        tabs: XR30_REMOTE_MGMT_TARGET_PROFILE.nativeTailscaleTabs,
        installed: tailscaleLuciInstalled,
        fullMenuAclRpcEvidenceVerified: tailscaleFullEvidence,
        chineseTranslationInstalled: tailscaleZhCnInstalled,
        substitutePageAllowed: false,
      }),
      wireguard: Object.freeze({
        menuPath: XR30_REMOTE_MGMT_TARGET_PROFILE.nativeWireguardMenu,
        interfaces: Object.freeze([...wireguardInterfaces]),
        inspectedFields: XR30_REMOTE_MGMT_TARGET_PROFILE.nativeWireguardInspectedFields,
        readOnly: true,
        exposesPrivateKeys: false,
        installed: wireguardLuciInstalled,
        fullMenuAclRpcEvidenceVerified: wireguardFullEvidence,
        chineseTranslationInstalled: wireguardZhCnInstalled,
        substitutePageAllowed: false,
      }),
    }),
    stagedArtifactRelativePaths: componentMatrixProven
      ? XR30_REMOTE_MGMT_STAGED_RELATIVE_PATHS
      : Object.freeze([] as const),
    securityBoundaries: Object.freeze({
      stagedOnly: true,
      vendorInitNetworkFirewallDisabled: true,
      dryPrepareNeverStopsOrCleansLiveDaemon: true,
      explicitPerDeviceEnableAndUniqueHostnameRequired: true,
      interactiveOwnerAuthOnly: true,
      directOriginalLuciOverOwnerTailnetOnly: true,
      noPublicPortExpansion: true,
      noNewSshOrApiProxy: true,
      noRawStateOrEnrollmentSecrets: true,
    }),
  });
}

/**
 * Renders the exact sanitized staged UCI `/etc/config/tailscale` artifact matching original
 * same-package 1.3.0-r7 `setting.js` (`form.NamedSection('settings', 'config')`,
 * defaults: `port 41641`, `config_path /etc/tailscale`, `enabled '0'`).
 * Keeps `enabled='0'` so vendor init network/firewall scripts do NOT run.
 */
export function renderStagedXr30TailscaleUciConfig(): string {
  return [
    "# Staged-only XR30 Tailscale UCI config (cmcc,xr30-emmc; never auto-written to /etc/config/tailscale).",
    "# Vendor init network/firewall actions stay disabled (enabled='0').",
    "# Credentials and device state are provisioned locally.",
    "config config 'settings'",
    "\toption enabled '0'",
    "\toption port '41641'",
    "\toption config_path '/etc/tailscale'",
    "",
  ].join("\n");
}

/**
 * Renders the exact sanitized proven minimal procd `/etc/init.d/tailscale` artifact
 * preserving the original minimal shape while guaranteeing owner-supervised dry/prepared mode
 * never blindly stops/restarts an installed daemon or runs `--cleanup` against live shared state.
 */
export function renderStagedXr30TailscaleProcdInit(): string {
  return [
    "#!/bin/sh /etc/rc.common",
    "# Staged-only candidate procd init for cmcc,xr30-emmc (never auto-installed or auto-started).",
    "# Preserves minimal procd shape while refusing --cleanup/start during owner-supervised",
    "# dry/prepared mode (NSP_TAILSCALE_DRY_PREPARE=1) or when tailscaled is already running.",
    "",
    "START=90",
    "USE_PROCD=1",
    "",
    "start_service() {",
    "\tif [ \"${NSP_TAILSCALE_DRY_PREPARE:-0}\" = \"1\" ]; then",
    "\t\treturn 0",
    "\tfi",
    "\tif pidof tailscaled >/dev/null 2>&1; then",
    "\t\treturn 0",
    "\tfi",
    "\tmkdir -p /etc/tailscale",
    "\t/usr/sbin/tailscaled --cleanup >/dev/null 2>&1",
    "\tprocd_open_instance instance1",
    "\tprocd_set_param command /usr/sbin/tailscaled --port 41641 --state /etc/tailscale/tailscaled.state",
    "\tprocd_set_param respawn 3600 5 0",
    "\tprocd_set_param stdout 0",
    "\tprocd_set_param stderr 0",
    "\tprocd_close_instance",
    "}",
    "",
  ].join("\n");
}

/**
 * Materializes the 3 fixed inert master-owned remote-management artifacts bound ONLY to
 * reviewed master provenance/SHA (NO customer account, order, or device scope; NEVER bundled
 * into the 7-file per-order delivery envelope).
 * Fails closed (`router_remote_mgmt_components_incomplete`) if ANY required native package is absent.
 */
export function materializeXr30RemoteManagementArtifacts(input: {
  readonly masterSha256: string;
  readonly manifestId: string;
  readonly reviewRef: string;
  readonly remoteManagement: Xr30RemoteManagementSummary;
  readonly materializedAt?: string;
}): Xr30RemoteMgmtMasterOverlay {
  if (!HEX_64_RE.test(input.masterSha256) || !SAFE_ID_RE.test(input.manifestId) || !SAFE_ID_RE.test(input.reviewRef)) {
    reject("router_remote_mgmt_manifest_invalid", 400);
  }
  assertNoForbiddenReferenceBoard(input.manifestId);
  assertNoForbiddenReferenceBoard(input.reviewRef);
  if (
    !input.remoteManagement.componentMatrixProven ||
    input.remoteManagement.missingRequiredComponents.length > 0 ||
    !input.remoteManagement.luciAbiRef
  ) {
    reject("router_remote_mgmt_components_incomplete", 409);
  }
  const materializedAt = input.materializedAt ?? new Date().toISOString();
  if (!Number.isFinite(Date.parse(materializedAt))) {
    reject("router_remote_mgmt_manifest_invalid", 400);
  }

  const uciContent = renderStagedXr30TailscaleUciConfig();
  const procdContent = renderStagedXr30TailscaleProcdInit();
  const uciSha256 = sha256Hex(uciContent);
  const procdSha256 = sha256Hex(procdContent);

  const capabilityContent =
    JSON.stringify(
      {
        kind: XR30_REMOTE_MGMT_CAPABILITY_KIND,
        schemaVersion: 1,
        masterOwnedOnly: true,
        customerScopeIncluded: false,
        bundledInCustomerOrderDelivery: false,
        stagedOnly: true,
        activated: false,
        remoteReady: false,
        board: XR30_REMOTE_MGMT_TARGET_PROFILE.board,
        target: XR30_REMOTE_MGMT_TARGET_PROFILE.target,
        arch: XR30_REMOTE_MGMT_TARGET_PROFILE.arch,
        kernelVersion: XR30_REMOTE_MGMT_TARGET_PROFILE.kernelVersion,
        exactBoardOnly: true,
        luciAbiRef: input.remoteManagement.luciAbiRef,
        masterProvenance: {
          masterSha256: input.masterSha256,
          manifestId: input.manifestId,
          reviewRef: input.reviewRef,
        },
        materializedAt,
        artifactDigests: {
          "remote-mgmt/config/tailscale": uciSha256,
          "remote-mgmt/init.d/tailscale": procdSha256,
        },
        tailscale: {
          uciTargetPath: XR30_REMOTE_MGMT_TARGET_PROFILE.tailscaleUciTargetPath,
          uciSectionType: XR30_NATIVE_LUCI_OPENWRT_COMPARATOR_PATHS.tailscale.uciSectionType,
          uciSectionName: XR30_NATIVE_LUCI_OPENWRT_COMPARATOR_PATHS.tailscale.uciSectionName,
          uciEnabledValue: "0",
          uciPort: XR30_NATIVE_LUCI_OPENWRT_COMPARATOR_PATHS.tailscale.uciDefaultPort,
          uciConfigPath: XR30_NATIVE_LUCI_OPENWRT_COMPARATOR_PATHS.tailscale.uciDefaultConfigPath,
          vendorInitNetworkFirewallDisabled: true,
          procdTargetPath: XR30_REMOTE_MGMT_TARGET_PROFILE.tailscaleProcdTargetPath,
          daemonBinaryPath: "/usr/sbin/tailscaled",
          cliBinaryPath: "/usr/sbin/tailscale",
          cliEntryKind: input.remoteManagement.tailscaleCliEntryKind,
          udpPort: XR30_REMOTE_MGMT_TARGET_PROFILE.tailscaleUdpPort,
          statePath: XR30_REMOTE_MGMT_TARGET_PROFILE.tailscaleStatePath,
          tunSupportMode: input.remoteManagement.tunSupportMode,
          dryPrepareProtections: {
            skipOnDryPrepareEnvVar: "NSP_TAILSCALE_DRY_PREPARE=1",
            skipIfTailscaledRunning: true,
            forbidBlindStopOrRestart: true,
            forbidCleanupAgainstLiveSharedState: true,
          },
          ownerEnrollmentBoundary: {
            explicitPerDeviceEnableRequired: true,
            uniquePerDeviceHostnameRequired: true,
            interactiveOwnerAuthRequired: true,
            automatedLoginForbidden: true,
            rawStateOrAuthKeyIncluded: false,
          },
          directLuciAccessPolicy: {
            target: "original_luci_only",
            httpServer: input.remoteManagement.luciHttpServer,
            forceHttpServerChangeForbidden: true,
            transport: "owner_authorized_tailnet_acl_only",
            noPublicPortExpansion: true,
            noNewSshOrApiProxy: true,
            noGenericCommandRelay: true,
          },
          nativeLuci: input.remoteManagement.nativeLuciViews.tailscale,
        },
        wireguardLuciStatus: {
          presentBaseComponents: input.remoteManagement.presentBaseWireguardComponents,
          nativeLuci: input.remoteManagement.nativeLuciViews.wireguard,
        },
        proofSeparation: {
          componentMatrixProven: true,
          localDaemonAndLuciRuntimeProven: false,
          ownerAuthAndTailnetReachabilityProven: false,
          remoteReady: false,
        },
      },
      null,
      2,
    ) + "\n";

  const files: Xr30RemoteMgmtMaterializedFile[] = [
    Object.freeze({
      relativePath: "remote-mgmt/config/tailscale",
      mode: "0600",
      syntax: "conf",
      content: uciContent,
      sha256: uciSha256,
    }),
    Object.freeze({
      relativePath: "remote-mgmt/init.d/tailscale",
      mode: "0700",
      syntax: "sh",
      content: procdContent,
      sha256: procdSha256,
    }),
    Object.freeze({
      relativePath: "remote-mgmt/native-capability.json",
      mode: "0600",
      syntax: "json",
      content: capabilityContent,
      sha256: sha256Hex(capabilityContent),
    }),
  ];

  for (const file of files) {
    for (const check of XR30_REMOTE_MGMT_FORBIDDEN_SECRET_PATTERNS) {
      if (check.re.test(file.content)) {
        reject(check.code, 409);
      }
    }
    if (FORBIDDEN_BOARD_RE.test(file.content)) {
      reject("router_master_hardware_incompatible", 409);
    }
  }

  const overlayBundleSha256 = sha256Hex(
    JSON.stringify({
      kind: XR30_REMOTE_MGMT_MASTER_OVERLAY_KIND,
      masterSha256: input.masterSha256,
      manifestId: input.manifestId,
      reviewRef: input.reviewRef,
      luciAbiRef: input.remoteManagement.luciAbiRef,
      files: files.map((f) => [f.relativePath, f.mode, f.sha256]),
    }),
  );

  return Object.freeze({
    kind: XR30_REMOTE_MGMT_MASTER_OVERLAY_KIND,
    schemaVersion: 1,
    masterOwnedOnly: true,
    customerScopeIncluded: false,
    bundledInCustomerOrderDelivery: false,
    stagedOnly: true,
    activated: false,
    remoteReady: false,
    board: XR30_REMOTE_MGMT_TARGET_PROFILE.board,
    kernelVersion: XR30_REMOTE_MGMT_TARGET_PROFILE.kernelVersion,
    masterSha256: input.masterSha256,
    manifestId: input.manifestId,
    reviewRef: input.reviewRef,
    luciAbiRef: input.remoteManagement.luciAbiRef,
    materializedAt,
    overlayBundleSha256,
    files: Object.freeze(files),
  });
}

/**
 * Evaluates full remote-management readiness by strictly separating:
 * 1) reviewed component/ABI/origin matrix proof (never passes if any required package is absent),
 * 2) device-local tailscaled + native LuCI runtime proof (never sufficient for tailnet ACL/reachability),
 * 3) owner interactive login + unique device identity + tailnet ACL + manager-completed remote LuCI session proof.
 */
export function evaluateXr30RemoteManagementAcceptance(input: {
  readonly masterSha256: string;
  readonly remoteManagement: Xr30RemoteManagementSummary;
  readonly localRuntime?: Xr30LocalDaemonAndLuciRuntimeEvidence | null;
  readonly ownerTailnetSession?: Xr30OwnerTailnetReachabilityEvidence | null;
}): Xr30RemoteManagementAcceptanceEvaluation {
  const blockingReasons: string[] = [];

  const componentMatrixProven =
    input.remoteManagement.componentMatrixProven === true &&
    input.remoteManagement.missingRequiredComponents.length === 0 &&
    input.remoteManagement.board === XR30_REMOTE_MGMT_TARGET_PROFILE.board;
  if (!componentMatrixProven) {
    blockingReasons.push("missing_or_unverified_native_components");
  }

  const expectedWg = new Set(input.remoteManagement.nativeLuciViews.wireguard.interfaces);
  const local = input.localRuntime ?? null;
  const expectedHttpServer = input.remoteManagement.luciHttpServer;
  const luciHttpListeningOk = Boolean(
    local &&
      (local.luciHttpListening !== undefined
        ? local.luciHttpListening === true &&
          (local.luciHttpServer === undefined ||
            expectedHttpServer === null ||
            local.luciHttpServer === expectedHttpServer)
        : local.uhttpdLuciListening === true &&
          (expectedHttpServer === null || expectedHttpServer === "uhttpd")),
  );
  const localDaemonAndLuciRuntimeProven = Boolean(
    local &&
      local.masterSha256 === input.masterSha256 &&
      local.board === XR30_REMOTE_MGMT_TARGET_PROFILE.board &&
      local.tailscaledRunning === true &&
      local.tailscaledUdpPort === XR30_REMOTE_MGMT_TARGET_PROFILE.tailscaleUdpPort &&
      luciHttpListeningOk &&
      local.nativeTailscaleLuciMenuPresent === true &&
      local.nativeWireguardStatusViewPresent === true &&
      local.wireguardPrivateKeysExposed === false &&
      local.dryPrepareLeftLiveStateUntouched === true &&
      Number.isFinite(Date.parse(local.observedAt)) &&
      expectedWg.size > 0 &&
      [...expectedWg].every((iface) => local.wireguardInterfacesObserved.includes(iface)),
  );
  if (!localDaemonAndLuciRuntimeProven) {
    blockingReasons.push("local_daemon_or_native_luci_runtime_unproven");
  }

  const owner = input.ownerTailnetSession ?? null;
  const ownerAuthAndTailnetReachabilityProven = Boolean(
    owner &&
      owner.masterSha256 === input.masterSha256 &&
      owner.board === XR30_REMOTE_MGMT_TARGET_PROFILE.board &&
      owner.explicitPerDeviceEnableConfirmed === true &&
      SAFE_NODE_NAME_RE.test(owner.uniquePerDeviceNodeName) &&
      !FORBIDDEN_BOARD_RE.test(owner.uniquePerDeviceNodeName) &&
      owner.ownerInteractiveAuthCompleted === true &&
      owner.automatedLoginUsed === false &&
      owner.ownerTailnetAclVerified === true &&
      owner.remoteLuciSessionReachableOverTailnet === true &&
      owner.publicPortExpansionObserved === false &&
      SAFE_ID_RE.test(owner.verifiedBy) &&
      Number.isFinite(Date.parse(owner.verifiedAt)),
  );
  if (!ownerAuthAndTailnetReachabilityProven) {
    blockingReasons.push("owner_auth_and_tailnet_reachability_unproven");
  }

  if (!componentMatrixProven) {
    return Object.freeze({
      remoteReady: false,
      status: "blocked_missing_native_components",
      componentMatrixProven: false,
      localDaemonAndLuciRuntimeProven,
      ownerAuthAndTailnetReachabilityProven,
      blockingReasons: Object.freeze(blockingReasons),
    });
  }
  if (!localDaemonAndLuciRuntimeProven) {
    return Object.freeze({
      remoteReady: false,
      status: "blocked_local_daemon_or_luci_unproven",
      componentMatrixProven: true,
      localDaemonAndLuciRuntimeProven: false,
      ownerAuthAndTailnetReachabilityProven,
      blockingReasons: Object.freeze(blockingReasons),
    });
  }
  if (!ownerAuthAndTailnetReachabilityProven) {
    return Object.freeze({
      remoteReady: false,
      status: "blocked_owner_auth_or_tailnet_reachability_unproven",
      componentMatrixProven: true,
      localDaemonAndLuciRuntimeProven: true,
      ownerAuthAndTailnetReachabilityProven: false,
      blockingReasons: Object.freeze(blockingReasons),
    });
  }

  return Object.freeze({
    remoteReady: true,
    status: "remote_luci_over_tailnet_verified",
    componentMatrixProven: true,
    localDaemonAndLuciRuntimeProven: true,
    ownerAuthAndTailnetReachabilityProven: true,
    blockingReasons: Object.freeze([] as const),
  });
}
