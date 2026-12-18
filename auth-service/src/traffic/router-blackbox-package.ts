import { createHash } from "node:crypto";
import {
  closeSync,
  constants,
  fchmodSync,
  fstatSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  realpathSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { isAbsolute, join, posix } from "node:path";
import {
  isAuthoritativeTaiwanRegion,
  resolveResidentialManagementAccess,
  type CandidateManagementJumpRoute,
  type HostManagementJumpWhitelistProof,
  type PinnedGlobalManagementJump,
  type ResidentialExternalJumpConstraint,
  type SelectedManagementJumpRole,
} from "./router-management-jump.js";
import { canonicalRouterIp } from "./router-slot-leases.js";
import { TrafficControlDomainError } from "./traffic-service.js";

export const BLACKBOX_ROLES = ["XR30", "R1", "R2", "E1", "E2"] as const;
export type BlackBoxRole = (typeof BLACKBOX_ROLES)[number];

export const BLACKBOX_INSTALL_MANIFEST_NAME = ".nsp-blackbox-manifest.json";

export const BLACKBOX_ALLOWED_AUDIT_FIELDS = Object.freeze([
  "ts_utc",
  "role",
  "path_id",
  "version",
  "runtime_state",
  "rx_bytes",
  "tx_bytes",
  "queue_depth",
  "switch_count",
  "active_path",
] as const);

export const BLACKBOX_XR30_RETENTION_DAYS = 30;
export const BLACKBOX_XR30_MAX_BYTES = 300 * 1024 * 1024; // 300 MB
export const BLACKBOX_XR30_OFFLINE_REPORT_DELAY_SEC = 120; // 2 minutes
export const BLACKBOX_EXIT_RETENTION_DAYS = 30;
export const BLACKBOX_EXIT_MAX_BYTES = 200 * 1024 * 1024; // 200 MB
export const BLACKBOX_RELAY_RETENTION_DAYS = 30;
export const BLACKBOX_RELAY_MAX_BYTES = 200 * 1024 * 1024; // 200 MB

export const PROTECTED_SHARED_SERVICE_PATHS: ReadonlySet<string> = new Set([
  "/etc/systemd/system/x-ui.service",
  "/etc/systemd/system/3x-ui.service",
  "/etc/systemd/system/xray.service",
  "/etc/systemd/system/nsp-exit-xray.service",
  "/etc/systemd/system/wg-quick@nspwg0.service",
  "/etc/init.d/sing-box-live",
  "/etc/init.d/wg-roam",
  "/etc/wireguard/nspwg0.conf",
  "/usr/local/etc/nsp-exit-xray/config.json",
]);

const FORBIDDEN_BLACKBOX_PATTERNS: readonly { readonly name: string; readonly re: RegExp }[] = [
  { name: "packet_capture_tcpdump", re: /\btcpdump\b/i },
  { name: "packet_capture_tshark", re: /\btshark\b/i },
  { name: "packet_capture_libpcap", re: /\blibpcap\b/i },
  { name: "packet_capture_pcap", re: /\.pcap\b/i },
  { name: "raw_socket_capture", re: /\bAF_PACKET\b/ },
  { name: "private_key_material", re: /PrivateKey\s*=/i },
  { name: "pem_private_key", re: /BEGIN [A-Z ]*PRIVATE KEY/ },
  { name: "api_token_secret", re: /\bapiToken\b/ },
  { name: "external_http_upload", re: /https?:\/\//i },
  { name: "external_client_curl", re: /\bcurl\b/i },
  { name: "external_client_wget", re: /\bwget\b/i },
  { name: "remote_shell_transport", re: /\b(?:ssh|scp|rsync)\b/i },
  { name: "raw_blueprint_doc", re: /ROUTER_BLUEPRINT|router-blueprint-bodies/i },
  { name: "client_pii_or_visit", re: /\b(?:client_email|client_uuid|dst_ip|sni_host|visit_url)\b/i },
];

const SAFE_TOKEN_RE = /^[a-zA-Z0-9._-]{1,64}$/;
const SAFE_IFACE_RE = /^[a-zA-Z0-9._-]{1,24}$/;
const SAFE_PATH_ID_RE = /^[a-zA-Z0-9._:/-]{1,48}$/;
const SAFE_PATH_SEGMENT_RE = /^[a-zA-Z0-9._@+-]{1,128}$/;

export interface BlackBoxRenderedFile {
  readonly path: string;
  readonly mode: number;
  readonly content: string;
  readonly sha256: string;
}

export interface BlackBoxRolePolicySummary {
  readonly role: BlackBoxRole;
  readonly retentionDays: number;
  readonly maxBytes: number;
  readonly dailyCompression: true;
  readonly minFreeMb: number;
  readonly offlineReportDelaySec: number | null;
  readonly externalUploadDisabled: true;
  readonly packetCaptureDisabled: true;
  readonly allowedAuditFields: readonly string[];
  readonly reusesExistingCounters: boolean;
}

export type BlackBoxManagementDeliveryStatus =
  | "not_applicable"
  | "direct_taiwan_authoritative"
  | "approved_global_jump_verified"
  | "blocked_external_jump_required";

export interface BlackBoxRoleManagementPolicy {
  readonly authoritativeRegion: string | null;
  readonly mode: "not_applicable" | "direct_taiwan" | "authorized_management_http_proxy" | "external_jump_enforced";
  readonly managementDeliveryStatus: BlackBoxManagementDeliveryStatus;
  readonly blockedReasonCode: string | null;
  readonly requiresJump: boolean;
  readonly denyToConnect: boolean;
  readonly noDirectFallback: boolean;
  readonly noSshBackend: true;
  readonly pinnedGlobalJumpId: string | null;
  readonly selectedJumpRole?: SelectedManagementJumpRole | null;
  readonly whitelistSourceId: string | null;
  readonly whitelistEntryId: string | null;
  readonly externalConstraint: ResidentialExternalJumpConstraint | null;
}

export interface BlackBoxRolePackage {
  readonly role: BlackBoxRole;
  readonly nodeLabel: string;
  readonly packageVersion: string;
  readonly bundleVersion: string;
  readonly policy: BlackBoxRolePolicySummary;
  readonly managementPolicy: BlackBoxRoleManagementPolicy;
  readonly files: readonly BlackBoxRenderedFile[];
  readonly packageSha256: string;
}

export interface BlackBoxDeploymentBundle {
  readonly packageVersion: string;
  readonly bundleVersion: string;
  readonly generatedAt: string;
  readonly roles: Readonly<Record<BlackBoxRole, BlackBoxRolePackage>>;
  readonly bundleSha256: string;
}

export interface BlackBoxResidentialRoleInput {
  readonly nodeLabel: string;
  readonly hostId: number;
  readonly carrierExitId: number;
  /** Optional in inert package-preparation mode so no raw IP is required or emitted. */
  readonly egressIp?: string | null;
  readonly authoritativeRegion: string | null;
  readonly managementWhitelist?: HostManagementJumpWhitelistProof | null;
  readonly backupManagementWhitelist?: HostManagementJumpWhitelistProof | null;
  readonly candidateJump?: CandidateManagementJumpRoute | null;
  readonly wgInterface?: string;
  readonly minFreeMb?: number;
  readonly allowLocalLoopback?: boolean;
}

export interface BlackBoxRelayRoleInput {
  readonly nodeLabel: string;
  readonly xuiCounterSnapshotPath?: string;
  readonly netDevices?: readonly string[];
  readonly minFreeMb?: number;
}

export interface BlackBoxXr30RoleInput {
  readonly nodeLabel: string;
  readonly routePaths?: readonly string[];
  readonly wgInterfaces?: readonly string[];
  readonly minFreeMb?: number;
}

export interface BlackBoxDeploymentSpec {
  readonly packageVersion: string;
  readonly bundleVersion: string;
  readonly now?: Date;
  readonly maxJumpVerificationAgeMs?: number;
  /** Primary globally pinned operator-approved management jump for ALL non-TW and unknown exits. */
  readonly approvedManagementJump?: PinnedGlobalManagementJump | null;
  /** Optional backup globally pinned operator-approved management jump (no direct fallback). */
  readonly backupApprovedManagementJump?: PinnedGlobalManagementJump | null;
  /**
   * When true (inert local package preparation), missing/unverified non-TW management
   * info records a fixed external-only/blocked constraint with no direct fallback instead
   * of throwing or deleting non-connection package content. Default false (strict).
   */
  readonly allowBlockedManagementConstraint?: boolean;
  readonly xr30: BlackBoxXr30RoleInput;
  readonly r1: BlackBoxRelayRoleInput;
  readonly r2: BlackBoxRelayRoleInput;
  readonly e1: BlackBoxResidentialRoleInput;
  readonly e2: BlackBoxResidentialRoleInput;
}

export interface BlackBoxInstallSimulationResult {
  readonly role: BlackBoxRole;
  readonly installRoot: string;
  readonly manifestPath: string;
  readonly writtenFiles: readonly string[];
  readonly unchangedFiles: readonly string[];
  readonly verifiedFiles: number;
  readonly skippedSharedServices: readonly string[];
}

interface BlackBoxInstallManifest {
  readonly format: "nsp-blackbox-install-manifest-v1";
  readonly role: BlackBoxRole;
  readonly packageVersion: string;
  readonly bundleVersion: string;
  readonly files: Readonly<Record<string, { readonly sha256: string; readonly mode: number }>>;
}

function sha256Hex(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

function assertSafeToken(value: string, label: string): string {
  const trimmed = value.trim();
  if (!SAFE_TOKEN_RE.test(trimmed)) {
    throw new TrafficControlDomainError(400, `invalid_blackbox_${label}`);
  }
  return trimmed;
}

function sanitizeInterfaces(list: readonly string[] | undefined, fallback: readonly string[]): readonly string[] {
  const source = list && list.length > 0 ? list : fallback;
  const cleaned: string[] = [];
  for (const item of source) {
    const trimmed = item.trim();
    if (!SAFE_IFACE_RE.test(trimmed)) {
      throw new TrafficControlDomainError(400, "invalid_blackbox_interface");
    }
    if (!cleaned.includes(trimmed)) {
      cleaned.push(trimmed);
    }
  }
  return cleaned;
}

function sanitizePaths(list: readonly string[] | undefined, fallback: readonly string[]): readonly string[] {
  const source = list && list.length > 0 ? list : fallback;
  const cleaned: string[] = [];
  for (const item of source) {
    const trimmed = item.trim();
    if (!SAFE_PATH_ID_RE.test(trimmed)) {
      throw new TrafficControlDomainError(400, "invalid_blackbox_route_path");
    }
    if (!cleaned.includes(trimmed)) {
      cleaned.push(trimmed);
    }
  }
  return cleaned;
}

function clampMinFreeMb(raw: number | undefined, floor: number, fallback: number): number {
  if (raw === undefined) return fallback;
  if (!Number.isSafeInteger(raw) || raw < floor || raw > 102_400) {
    throw new TrafficControlDomainError(400, "invalid_blackbox_min_free_mb");
  }
  return raw;
}

function assertSafePackagePath(filePath: string): string {
  const normalized = posix.normalize(filePath);
  if (
    !normalized.startsWith("/") ||
    normalized.includes("..") ||
    normalized.endsWith("/") ||
    normalized.includes("\0") ||
    PROTECTED_SHARED_SERVICE_PATHS.has(normalized)
  ) {
    throw new TrafficControlDomainError(409, "blackbox_protected_or_invalid_path");
  }
  const segments = normalized.slice(1).split("/");
  if (
    segments.length === 0 ||
    segments.some(
      (seg) =>
        seg === "" ||
        seg === "." ||
        seg === ".." ||
        seg === BLACKBOX_INSTALL_MANIFEST_NAME ||
        !SAFE_PATH_SEGMENT_RE.test(seg),
    )
  ) {
    throw new TrafficControlDomainError(409, "blackbox_protected_or_invalid_path");
  }
  return normalized;
}

export function assertSanitizedBlackBoxContent(filePath: string, content: string): void {
  assertSafePackagePath(filePath);
  for (const rule of FORBIDDEN_BLACKBOX_PATTERNS) {
    if (rule.re.test(content)) {
      throw new TrafficControlDomainError(409, `blackbox_sanitization_violation:${rule.name}`);
    }
  }
}

function makeFile(path: string, mode: number, content: string): BlackBoxRenderedFile {
  const normalizedPath = assertSafePackagePath(path);
  assertSanitizedBlackBoxContent(normalizedPath, content);
  return Object.freeze({
    path: normalizedPath,
    mode,
    content,
    sha256: sha256Hex(content),
  });
}

function computePackageDigest(role: BlackBoxRole, files: readonly BlackBoxRenderedFile[]): string {
  return sha256Hex(
    JSON.stringify({
      role,
      files: files.map((file) => ({ path: file.path, mode: file.mode, sha256: file.sha256 })),
    }),
  );
}

function renderXr30Package(
  packageVersion: string,
  bundleVersion: string,
  input: BlackBoxXr30RoleInput,
): BlackBoxRolePackage {
  const nodeLabel = assertSafeToken(input.nodeLabel, "node_label");
  const routePaths = sanitizePaths(input.routePaths, ["R1E1", "R1E2", "R2E1", "R2E2"]);
  const wgInterfaces = sanitizeInterfaces(input.wgInterfaces, ["wg0", "wg1", "wg2"]);
  const minFreeMb = clampMinFreeMb(input.minFreeMb, 32, 64);

  const confContent = [
    "# NSP XR30 local black-box recorder configuration (sanitized counters only)",
    `ROLE="XR30"`,
    `NODE_LABEL="${nodeLabel}"`,
    `PACKAGE_VERSION="${packageVersion}"`,
    `BUNDLE_VERSION="${bundleVersion}"`,
    `LOG_DIR="/var/log/nsp-blackbox/xr30"`,
    `REPORT_DIR="/var/log/nsp-blackbox/xr30/reports"`,
    `STATE_FILE="/var/run/nsp-blackbox-xr30.state"`,
    `WG_INTERFACES="${wgInterfaces.join(" ")}"`,
    `ROUTE_PATHS="${routePaths.join(",")}"`,
    `RETENTION_DAYS=${BLACKBOX_XR30_RETENTION_DAYS}`,
    `MAX_TOTAL_BYTES=${BLACKBOX_XR30_MAX_BYTES}`,
    `OFFLINE_REPORT_DELAY_SEC=${BLACKBOX_XR30_OFFLINE_REPORT_DELAY_SEC}`,
    `MIN_FREE_MB=${minFreeMb}`,
    `ALLOW_EXTERNAL_UPLOAD=0`,
    "",
  ].join("\n");

  const recScript = `#!/bin/sh
# NSP XR30 sanitized live recorder (owned-role time, path/version, state, counters, queues, switching only)
set -eu

CONF_FILE="\${NSP_BLACKBOX_CONF:-/etc/nsp-blackbox/xr30.conf}"
[ -r "$CONF_FILE" ] && . "$CONF_FILE"

LOG_DIR="\${LOG_DIR:-/var/log/nsp-blackbox/xr30}"
REPORT_DIR="\${REPORT_DIR:-/var/log/nsp-blackbox/xr30/reports}"
STATE_FILE="\${STATE_FILE:-/var/run/nsp-blackbox-xr30.state}"
RETENTION_DAYS="\${RETENTION_DAYS:-${BLACKBOX_XR30_RETENTION_DAYS}}"
MAX_TOTAL_BYTES="\${MAX_TOTAL_BYTES:-${BLACKBOX_XR30_MAX_BYTES}}"
OFFLINE_REPORT_DELAY_SEC="\${OFFLINE_REPORT_DELAY_SEC:-${BLACKBOX_XR30_OFFLINE_REPORT_DELAY_SEC}}"
MIN_FREE_MB="\${MIN_FREE_MB:-${minFreeMb}}"
WG_INTERFACES="\${WG_INTERFACES:-${wgInterfaces.join(" ")}}"
REPORT_BIN="\${NSP_XR30_REPORT_BIN:-/usr/local/bin/nsp-xr30-live-report.sh}"

mkdir -p "$LOG_DIR" "$REPORT_DIR"

free_mb() {
  df -Pm "$LOG_DIR" 2>/dev/null | awk 'NR==2 {print $4+0}'
}

rotate_and_prune() {
  TODAY="$(date -u +%Y-%m-%d)"
  for f in "$LOG_DIR"/xr30-*.jsonl; do
    [ -f "$f" ] || continue
    case "$f" in
      *"$TODAY.jsonl") ;;
      *) gzip -f "$f" 2>/dev/null || true ;;
    esac
  done
  find "$LOG_DIR" -maxdepth 1 -type f \\( -name 'xr30-*.jsonl.gz' -o -name 'xr30-*.jsonl' \\) -mtime +"$RETENTION_DAYS" -delete 2>/dev/null || true
  while :; do
    TOTAL="$(du -sb "$LOG_DIR" 2>/dev/null | awk '{print $1+0}')"
    FREE="$(free_mb)"
    if [ "$TOTAL" -le "$MAX_TOTAL_BYTES" ] && [ "$FREE" -ge "$MIN_FREE_MB" ]; then
      break
    fi
    OLDEST="$(ls -1tr "$LOG_DIR"/xr30-*.jsonl.gz 2>/dev/null | head -n 1 || true)"
    [ -n "$OLDEST" ] || break
    rm -f "$OLDEST"
  done
}

collect_once() {
  NOW_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  NOW_EPOCH="$(date -u +%s)"
  DAY="$(date -u +%Y-%m-%d)"
  FREE="$(free_mb)"
  rotate_and_prune
  if [ "$FREE" -lt "$MIN_FREE_MB" ]; then
    return 0
  fi

  RX_SUM=0
  TX_SUM=0
  Q_SUM=0
  for iface in $WG_INTERFACES; do
    if [ -r "/sys/class/net/$iface/statistics/rx_bytes" ]; then
      RX_V="$(cat "/sys/class/net/$iface/statistics/rx_bytes" 2>/dev/null || echo 0)"
      TX_V="$(cat "/sys/class/net/$iface/statistics/tx_bytes" 2>/dev/null || echo 0)"
      QL_V="$(cat "/sys/class/net/$iface/tx_queue_len" 2>/dev/null || echo 0)"
      RX_SUM=$((RX_SUM + RX_V))
      TX_SUM=$((TX_SUM + TX_V))
      Q_SUM=$((Q_SUM + QL_V))
    fi
  done

  ACTIVE_PATH="none"
  if [ -r /var/run/nsp-active-path ]; then
    ACTIVE_PATH="$(head -n 1 /var/run/nsp-active-path | tr -cd 'A-Za-z0-9._:-')"
  fi

  RUNTIME_STATE="idle"
  if pgrep -f sing-box >/dev/null 2>&1; then
    RUNTIME_STATE="live_running"
  fi

  PREV_PATH=""
  SWITCH_COUNT=0
  OFFLINE_SINCE=0
  REPORT_EMITTED=0
  if [ -r "$STATE_FILE" ]; then
    . "$STATE_FILE"
  fi
  if [ -n "$PREV_PATH" ] && [ "$PREV_PATH" != "$ACTIVE_PATH" ]; then
    SWITCH_COUNT=$((SWITCH_COUNT + 1))
  fi

  if [ "$RUNTIME_STATE" = "live_running" ]; then
    OFFLINE_SINCE=0
    REPORT_EMITTED=0
  else
    if [ "$OFFLINE_SINCE" -eq 0 ]; then
      OFFLINE_SINCE="$NOW_EPOCH"
    fi
    if [ "$REPORT_EMITTED" -eq 0 ] && [ $((NOW_EPOCH - OFFLINE_SINCE)) -ge "$OFFLINE_REPORT_DELAY_SEC" ]; then
      if [ -x "$REPORT_BIN" ]; then
        "$REPORT_BIN" "$DAY" || true
      fi
      REPORT_EMITTED=1
    fi
  fi

  cat > "$STATE_FILE.tmp" <<EOF
PREV_PATH="$ACTIVE_PATH"
SWITCH_COUNT=$SWITCH_COUNT
OFFLINE_SINCE=$OFFLINE_SINCE
REPORT_EMITTED=$REPORT_EMITTED
EOF
  mv -f "$STATE_FILE.tmp" "$STATE_FILE"

  printf '{"ts_utc":"%s","role":"XR30","path_id":"%s","version":"%s","runtime_state":"%s","rx_bytes":%s,"tx_bytes":%s,"queue_depth":%s,"switch_count":%s,"active_path":"%s"}\\n' \\
    "$NOW_UTC" "$ACTIVE_PATH" "\${BUNDLE_VERSION:-${bundleVersion}}" "$RUNTIME_STATE" "$RX_SUM" "$TX_SUM" "$Q_SUM" "$SWITCH_COUNT" "$ACTIVE_PATH" \\
    >> "$LOG_DIR/xr30-$DAY.jsonl"
}

if [ "\${1:-}" = "--once" ]; then
  collect_once
  exit 0
fi

while :; do
  collect_once
  sleep 15
done
`;

  const reportScript = `#!/bin/sh
# NSP XR30 local post-offline report generator (triggered after 120s offline; strictly local, no upload)
set -eu

CONF_FILE="\${NSP_BLACKBOX_CONF:-/etc/nsp-blackbox/xr30.conf}"
[ -r "$CONF_FILE" ] && . "$CONF_FILE"

LOG_DIR="\${LOG_DIR:-/var/log/nsp-blackbox/xr30}"
REPORT_DIR="\${REPORT_DIR:-/var/log/nsp-blackbox/xr30/reports}"
TARGET_DAY="\${1:-\$(date -u +%Y-%m-%d)}"
SRC_FILE="$LOG_DIR/xr30-$TARGET_DAY.jsonl"
OUT_FILE="$REPORT_DIR/offline-report-$TARGET_DAY.json"

mkdir -p "$REPORT_DIR"
[ -r "$SRC_FILE" ] || exit 0

SAMPLES="$(wc -l < "$SRC_FILE" | tr -d ' ')"
LAST_LINE="$(tail -n 1 "$SRC_FILE")"
NOW_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

cat > "$OUT_FILE.tmp" <<EOF
{"generated_at":"$NOW_UTC","role":"XR30","version":"\${BUNDLE_VERSION:-${bundleVersion}}","day":"$TARGET_DAY","sample_count":$SAMPLES,"offline_delay_sec":\${OFFLINE_REPORT_DELAY_SEC:-${BLACKBOX_XR30_OFFLINE_REPORT_DELAY_SEC}},"local_only":true,"last_sample":$LAST_LINE}
EOF
mv -f "$OUT_FILE.tmp" "$OUT_FILE"
`;

  const procdInit = `#!/bin/sh /etc/rc.common
# Dedicated procd init for NSP XR30 black-box recorder (does not modify sing-box-live or wg-roam)
START=96
STOP=15
USE_PROCD=1

start_service() {
  procd_open_instance nsp-xr30-live-rec
  procd_set_param command /usr/local/bin/nsp-xr30-live-rec.sh
  procd_set_param respawn 3600 10 5
  procd_close_instance
}
`;

  const files = Object.freeze([
    makeFile("/etc/nsp-blackbox/xr30.conf", 0o644, confContent),
    makeFile("/usr/local/bin/nsp-xr30-live-rec.sh", 0o755, recScript),
    makeFile("/usr/local/bin/nsp-xr30-live-report.sh", 0o755, reportScript),
    makeFile("/etc/init.d/nsp-xr30-live-rec", 0o755, procdInit),
  ]);

  return Object.freeze({
    role: "XR30",
    nodeLabel,
    packageVersion,
    bundleVersion,
    policy: Object.freeze({
      role: "XR30",
      retentionDays: BLACKBOX_XR30_RETENTION_DAYS,
      maxBytes: BLACKBOX_XR30_MAX_BYTES,
      dailyCompression: true,
      minFreeMb,
      offlineReportDelaySec: BLACKBOX_XR30_OFFLINE_REPORT_DELAY_SEC,
      externalUploadDisabled: true,
      packetCaptureDisabled: true,
      allowedAuditFields: BLACKBOX_ALLOWED_AUDIT_FIELDS,
      reusesExistingCounters: true,
    }),
    managementPolicy: Object.freeze({
      authoritativeRegion: null,
      mode: "not_applicable",
      managementDeliveryStatus: "not_applicable",
      blockedReasonCode: null,
      requiresJump: false,
      denyToConnect: false,
      noDirectFallback: false,
      noSshBackend: true,
      pinnedGlobalJumpId: null,
      whitelistSourceId: null,
      whitelistEntryId: null,
      externalConstraint: null,
    }),
    files,
    packageSha256: computePackageDigest("XR30", files),
  });
}

function renderRelayPackage(
  role: "R1" | "R2",
  packageVersion: string,
  bundleVersion: string,
  input: BlackBoxRelayRoleInput,
): BlackBoxRolePackage {
  const nodeLabel = assertSafeToken(input.nodeLabel, "node_label");
  const netDevices = sanitizeInterfaces(input.netDevices, ["eth0"]);
  const minFreeMb = clampMinFreeMb(input.minFreeMb, 128, 256);
  const xuiCounterPath = input.xuiCounterSnapshotPath
    ? assertSafePackagePath(input.xuiCounterSnapshotPath)
    : "/var/lib/x-ui/nsp-relay-counters.summary";

  const confContent = [
    `# NSP ${role} relay black-box recorder (prefers existing 3X aggregate + system counters)`,
    `ROLE="${role}"`,
    `NODE_LABEL="${nodeLabel}"`,
    `PACKAGE_VERSION="${packageVersion}"`,
    `BUNDLE_VERSION="${bundleVersion}"`,
    `LOG_DIR="/var/log/nsp-blackbox/${role.toLowerCase()}"`,
    `XUI_COUNTER_SNAPSHOT="${xuiCounterPath}"`,
    `NET_DEVICES="${netDevices.join(" ")}"`,
    `RETENTION_DAYS=${BLACKBOX_RELAY_RETENTION_DAYS}`,
    `MAX_TOTAL_BYTES=${BLACKBOX_RELAY_MAX_BYTES}`,
    `MIN_FREE_MB=${minFreeMb}`,
    `ALLOW_EXTERNAL_UPLOAD=0`,
    "",
  ].join("\n");

  const recScript = `#!/usr/bin/env bash
# NSP ${role} relay black-box recorder (reuses 3X aggregate counters and kernel interface/queue stats)
set -euo pipefail

CONF_FILE="\${NSP_BLACKBOX_CONF:-/etc/nsp-blackbox/relay.conf}"
[ -r "$CONF_FILE" ] && source "$CONF_FILE"

ROLE="\${ROLE:-${role}}"
LOG_DIR="\${LOG_DIR:-/var/log/nsp-blackbox/${role.toLowerCase()}}"
XUI_COUNTER_SNAPSHOT="\${XUI_COUNTER_SNAPSHOT:-${xuiCounterPath}}"
NET_DEVICES="\${NET_DEVICES:-${netDevices.join(" ")}}"
RETENTION_DAYS="\${RETENTION_DAYS:-${BLACKBOX_RELAY_RETENTION_DAYS}}"
MAX_TOTAL_BYTES="\${MAX_TOTAL_BYTES:-${BLACKBOX_RELAY_MAX_BYTES}}"
MIN_FREE_MB="\${MIN_FREE_MB:-${minFreeMb}}"

mkdir -p "$LOG_DIR"

free_mb() {
  df -Pm "$LOG_DIR" 2>/dev/null | awk 'NR==2 {print $4+0}'
}

TODAY="$(date -u +%Y-%m-%d)"
for f in "$LOG_DIR"/relay-*.jsonl; do
  [ -f "$f" ] || continue
  case "$f" in
    *"$TODAY.jsonl") ;;
    *) gzip -f "$f" 2>/dev/null || true ;;
  esac
done
find "$LOG_DIR" -maxdepth 1 -type f \\( -name 'relay-*.jsonl.gz' -o -name 'relay-*.jsonl' \\) -mtime +"$RETENTION_DAYS" -delete 2>/dev/null || true

while :; do
  TOTAL="$(du -sb "$LOG_DIR" 2>/dev/null | awk '{print $1+0}')"
  FREE="$(free_mb)"
  if [ "$TOTAL" -le "$MAX_TOTAL_BYTES" ] && [ "$FREE" -ge "$MIN_FREE_MB" ]; then
    break
  fi
  OLDEST="$(ls -1tr "$LOG_DIR"/relay-*.jsonl.gz 2>/dev/null | head -n 1 || true)"
  [ -n "$OLDEST" ] || break
  rm -f "$OLDEST"
done

if [ "$(free_mb)" -lt "$MIN_FREE_MB" ]; then
  exit 0
fi

RX_SUM=0
TX_SUM=0
COUNTER_SOURCE="sys_net"
if [ -r "$XUI_COUNTER_SNAPSHOT" ]; then
  XUI_RX="$(awk -F= '$1=="aggregate_rx_bytes"{print $2+0}' "$XUI_COUNTER_SNAPSHOT" 2>/dev/null || echo 0)"
  XUI_TX="$(awk -F= '$1=="aggregate_tx_bytes"{print $2+0}' "$XUI_COUNTER_SNAPSHOT" 2>/dev/null || echo 0)"
  if [ "$XUI_RX" -gt 0 ] || [ "$XUI_TX" -gt 0 ]; then
    RX_SUM="$XUI_RX"
    TX_SUM="$XUI_TX"
    COUNTER_SOURCE="xui_aggregate"
  fi
fi

if [ "$COUNTER_SOURCE" = "sys_net" ]; then
  for dev in $NET_DEVICES; do
    if [ -r "/sys/class/net/$dev/statistics/rx_bytes" ]; then
      RX_V="$(cat "/sys/class/net/$dev/statistics/rx_bytes" 2>/dev/null || echo 0)"
      TX_V="$(cat "/sys/class/net/$dev/statistics/tx_bytes" 2>/dev/null || echo 0)"
      RX_SUM=$((RX_SUM + RX_V))
      TX_SUM=$((TX_SUM + TX_V))
    fi
  done
fi

QUEUE_DROPS="$(awk '{sum += strtonum("0x"$2)} END {print sum+0}' /proc/net/softnet_stat 2>/dev/null || echo 0)"
RUNTIME_STATE="degraded"
if systemctl is-active --quiet x-ui 2>/dev/null || systemctl is-active --quiet 3x-ui 2>/dev/null; then
  RUNTIME_STATE="running"
fi

NOW_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
printf '{"ts_utc":"%s","role":"%s","path_id":"%s","version":"%s","runtime_state":"%s","rx_bytes":%s,"tx_bytes":%s,"queue_depth":%s,"switch_count":0,"active_path":"%s"}\\n' \\
  "$NOW_UTC" "$ROLE" "$COUNTER_SOURCE" "\${BUNDLE_VERSION:-${bundleVersion}}" "$RUNTIME_STATE" "$RX_SUM" "$TX_SUM" "$QUEUE_DROPS" "$ROLE" \\
  >> "$LOG_DIR/relay-$TODAY.jsonl"
`;

  const serviceUnit = `[Unit]
Description=NSP ${role} Sanitized Relay Black-Box Recorder (Dedicated Unit)
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/nsp-relay-rec.sh
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/log/nsp-blackbox
PrivateTmp=true
`;

  const timerUnit = `[Unit]
Description=NSP ${role} Relay Black-Box Periodic Timer

[Timer]
OnBootSec=30s
OnUnitActiveSec=30s
AccuracySec=5s

[Install]
WantedBy=timers.target
`;

  const files = Object.freeze([
    makeFile("/etc/nsp-blackbox/relay.conf", 0o644, confContent),
    makeFile("/usr/local/bin/nsp-relay-rec.sh", 0o755, recScript),
    makeFile("/etc/systemd/system/nsp-relay-rec.service", 0o644, serviceUnit),
    makeFile("/etc/systemd/system/nsp-relay-rec.timer", 0o644, timerUnit),
  ]);

  return Object.freeze({
    role,
    nodeLabel,
    packageVersion,
    bundleVersion,
    policy: Object.freeze({
      role,
      retentionDays: BLACKBOX_RELAY_RETENTION_DAYS,
      maxBytes: BLACKBOX_RELAY_MAX_BYTES,
      dailyCompression: true,
      minFreeMb,
      offlineReportDelaySec: null,
      externalUploadDisabled: true,
      packetCaptureDisabled: true,
      allowedAuditFields: BLACKBOX_ALLOWED_AUDIT_FIELDS,
      reusesExistingCounters: true,
    }),
    managementPolicy: Object.freeze({
      authoritativeRegion: null,
      mode: "not_applicable",
      managementDeliveryStatus: "not_applicable",
      blockedReasonCode: null,
      requiresJump: false,
      denyToConnect: false,
      noDirectFallback: false,
      noSshBackend: true,
      pinnedGlobalJumpId: null,
      whitelistSourceId: null,
      whitelistEntryId: null,
      externalConstraint: null,
    }),
    files,
    packageSha256: computePackageDigest(role, files),
  });
}

function renderExitPackage(
  role: "E1" | "E2",
  packageVersion: string,
  bundleVersion: string,
  input: BlackBoxResidentialRoleInput,
  approvedManagementJump: PinnedGlobalManagementJump | null | undefined,
  backupApprovedManagementJump: PinnedGlobalManagementJump | null | undefined,
  allowBlockedManagementConstraint: boolean,
  now: Date,
  maxJumpVerificationAgeMs?: number,
): BlackBoxRolePackage {
  const nodeLabel = assertSafeToken(input.nodeLabel, "node_label");
  const wgIface = sanitizeInterfaces(input.wgInterface ? [input.wgInterface] : undefined, ["nspwg0"])[0]!;
  const minFreeMb = clampMinFreeMb(input.minFreeMb, 128, 256);

  let canonicalEgress = "198.51.100.1";
  if (input.egressIp !== undefined && input.egressIp !== null) {
    const parsed = canonicalRouterIp(input.egressIp);
    if (parsed === null) {
      throw new TrafficControlDomainError(400, "invalid_blackbox_exit_egress");
    }
    canonicalEgress = parsed;
  } else if (!allowBlockedManagementConstraint) {
    throw new TrafficControlDomainError(400, "invalid_blackbox_exit_egress");
  }

  let managementPolicy: BlackBoxRoleManagementPolicy;
  let managementPolicyDocObject: Record<string, unknown>;

  try {
    // Enforce single top-level operator-approved management jump + verified whitelist egress
    // strictly for install/package operations (never data-plane forwarding).
    const access = resolveResidentialManagementAccess(
      {
        hostId: input.hostId,
        carrierExitId: input.carrierExitId,
        egressIp: canonicalEgress,
        authoritativeRegion: input.authoritativeRegion,
        managementBaseUrl: input.allowLocalLoopback
          ? "http://127.0.0.1:2053"
          : "https://management.invalid",
        managementApiToken: "package-render-policy-token",
        ...(input.managementWhitelist ? { managementWhitelist: input.managementWhitelist } : {}),
        ...(input.backupManagementWhitelist ? { backupManagementWhitelist: input.backupManagementWhitelist } : {}),
        approvedSlots: [],
      },
      {
        forExecution: false,
        approvedManagementJump,
        backupApprovedManagementJump,
        candidateJump: input.candidateJump,
        allowLocalLoopback: input.allowLocalLoopback === true,
        now,
        ...(maxJumpVerificationAgeMs !== undefined ? { maxJumpVerificationAgeMs } : {}),
      },
    );

    const status: BlackBoxManagementDeliveryStatus =
      access.mode === "direct_taiwan" ? "direct_taiwan_authoritative" : "approved_global_jump_verified";

    managementPolicy = Object.freeze({
      authoritativeRegion: access.authoritativeRegion,
      mode: access.mode,
      managementDeliveryStatus: status,
      blockedReasonCode: null,
      requiresJump: access.requiresJump,
      denyToConnect: access.mode === "external_jump_enforced",
      noDirectFallback: access.requiresJump,
      noSshBackend: true,
      pinnedGlobalJumpId: access.pinnedJump?.jumpId ?? null,
      selectedJumpRole: access.selectedJumpRole,
      whitelistSourceId: access.whitelistProof?.whitelistSourceId ?? null,
      whitelistEntryId: access.whitelistProof?.whitelistEntryId ?? null,
      externalConstraint: access.externalConstraint,
    });

    // Redacted policy file inside rendered package: NEVER embeds raw IPs, URLs, or credentials.
    managementPolicyDocObject = {
      role,
      authoritativeRegion: access.authoritativeRegion,
      status,
      mode: access.mode,
      requiresJump: access.requiresJump,
      denyToConnect: access.mode === "external_jump_enforced",
      noDirectFallback: access.requiresJump,
      noShellBackend: true,
      appliesTo: "management_maintenance_install_only",
      dataPlaneUntouched: true,
      ...(access.pinnedJump && access.whitelistProof
        ? {
            pinnedGlobalJumpId: access.pinnedJump.jumpId,
            selectedJumpRole: access.selectedJumpRole,
            whitelistSourceId: access.whitelistProof.whitelistSourceId,
            whitelistEntryId: access.whitelistProof.whitelistEntryId,
            whitelistMatched: true,
            verifiedAt: access.pinnedJump.verifiedAt,
            whitelistVerifiedAt: access.whitelistProof.whitelistVerifiedAt,
          }
        : {}),
    };
  } catch (err) {
    if (
      allowBlockedManagementConstraint &&
      !isAuthoritativeTaiwanRegion(input.authoritativeRegion) &&
      err instanceof TrafficControlDomainError
    ) {
      // Inert local package preparation: keep non-connection package content intact,
      // never invent a jump or fall back to direct management, and record the fixed
      // external-only / blocked constraint explicitly.
      managementPolicy = Object.freeze({
        authoritativeRegion: input.authoritativeRegion,
        mode: "external_jump_enforced",
        managementDeliveryStatus: "blocked_external_jump_required",
        blockedReasonCode: err.code,
        requiresJump: true,
        denyToConnect: true,
        noDirectFallback: true,
        noSshBackend: true,
        pinnedGlobalJumpId: null,
        whitelistSourceId: null,
        whitelistEntryId: null,
        externalConstraint: null,
      });
      managementPolicyDocObject = {
        role,
        authoritativeRegion: input.authoritativeRegion,
        status: "blocked_external_jump_required",
        blockedReasonCode: err.code,
        mode: "external_jump_enforced",
        requiresJump: true,
        denyToConnect: true,
        noDirectFallback: true,
        noShellBackend: true,
        appliesTo: "management_maintenance_install_only",
        dataPlaneUntouched: true,
      };
    } else {
      throw err;
    }
  }

  const managementPolicyDoc = JSON.stringify(managementPolicyDocObject, null, 2);

  const confContent = [
    `# NSP ${role} residential exit black-box recorder (sanitized aggregate counters only)`,
    `ROLE="${role}"`,
    `NODE_LABEL="${nodeLabel}"`,
    `PACKAGE_VERSION="${packageVersion}"`,
    `BUNDLE_VERSION="${bundleVersion}"`,
    `LOG_DIR="/var/log/nsp-blackbox/${role.toLowerCase()}"`,
    `WG_INTERFACE="${wgIface}"`,
    `RETENTION_DAYS=${BLACKBOX_EXIT_RETENTION_DAYS}`,
    `MAX_TOTAL_BYTES=${BLACKBOX_EXIT_MAX_BYTES}`,
    `MIN_FREE_MB=${minFreeMb}`,
    `ALLOW_EXTERNAL_UPLOAD=0`,
    "",
  ].join("\n");

  const recScript = `#!/usr/bin/env bash
# NSP ${role} exit black-box recorder (daily gzip, 30 days, 200 MB cap, disk headroom guard)
set -euo pipefail

CONF_FILE="\${NSP_BLACKBOX_CONF:-/etc/nsp-blackbox/exit.conf}"
[ -r "$CONF_FILE" ] && source "$CONF_FILE"

ROLE="\${ROLE:-${role}}"
LOG_DIR="\${LOG_DIR:-/var/log/nsp-blackbox/${role.toLowerCase()}}"
WG_INTERFACE="\${WG_INTERFACE:-${wgIface}}"
RETENTION_DAYS="\${RETENTION_DAYS:-${BLACKBOX_EXIT_RETENTION_DAYS}}"
MAX_TOTAL_BYTES="\${MAX_TOTAL_BYTES:-${BLACKBOX_EXIT_MAX_BYTES}}"
MIN_FREE_MB="\${MIN_FREE_MB:-${minFreeMb}}"

mkdir -p "$LOG_DIR"

free_mb() {
  df -Pm "$LOG_DIR" 2>/dev/null | awk 'NR==2 {print $4+0}'
}

TODAY="$(date -u +%Y-%m-%d)"
for f in "$LOG_DIR"/exit-*.jsonl; do
  [ -f "$f" ] || continue
  case "$f" in
    *"$TODAY.jsonl") ;;
    *) gzip -f "$f" 2>/dev/null || true ;;
  esac
done
find "$LOG_DIR" -maxdepth 1 -type f \\( -name 'exit-*.jsonl.gz' -o -name 'exit-*.jsonl' \\) -mtime +"$RETENTION_DAYS" -delete 2>/dev/null || true

while :; do
  TOTAL="$(du -sb "$LOG_DIR" 2>/dev/null | awk '{print $1+0}')"
  FREE="$(free_mb)"
  if [ "$TOTAL" -le "$MAX_TOTAL_BYTES" ] && [ "$FREE" -ge "$MIN_FREE_MB" ]; then
    break
  fi
  OLDEST="$(ls -1tr "$LOG_DIR"/exit-*.jsonl.gz 2>/dev/null | head -n 1 || true)"
  [ -n "$OLDEST" ] || break
  rm -f "$OLDEST"
done

if [ "$(free_mb)" -lt "$MIN_FREE_MB" ]; then
  exit 0
fi

RX_BYTES=0
TX_BYTES=0
if [ -r "/sys/class/net/$WG_INTERFACE/statistics/rx_bytes" ]; then
  RX_BYTES="$(cat "/sys/class/net/$WG_INTERFACE/statistics/rx_bytes" 2>/dev/null || echo 0)"
  TX_BYTES="$(cat "/sys/class/net/$WG_INTERFACE/statistics/tx_bytes" 2>/dev/null || echo 0)"
fi

QUEUE_DROPS="$(awk '{sum += strtonum("0x"$2)} END {print sum+0}' /proc/net/softnet_stat 2>/dev/null || echo 0)"
RUNTIME_STATE="degraded"
if systemctl is-active --quiet nsp-exit-xray 2>/dev/null; then
  RUNTIME_STATE="running"
fi

NOW_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
printf '{"ts_utc":"%s","role":"%s","path_id":"%s","version":"%s","runtime_state":"%s","rx_bytes":%s,"tx_bytes":%s,"queue_depth":%s,"switch_count":0,"active_path":"%s"}\\n' \\
  "$NOW_UTC" "$ROLE" "$WG_INTERFACE" "\${BUNDLE_VERSION:-${bundleVersion}}" "$RUNTIME_STATE" "$RX_BYTES" "$TX_BYTES" "$QUEUE_DROPS" "$ROLE" \\
  >> "$LOG_DIR/exit-$TODAY.jsonl"
`;

  const serviceUnit = `[Unit]
Description=NSP ${role} Sanitized Exit Black-Box Recorder (Dedicated Unit)
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/nsp-exit-rec.sh
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/log/nsp-blackbox
PrivateTmp=true
`;

  const timerUnit = `[Unit]
Description=NSP ${role} Exit Black-Box Periodic Timer

[Timer]
OnBootSec=30s
OnUnitActiveSec=30s
AccuracySec=5s

[Install]
WantedBy=timers.target
`;

  const files = Object.freeze([
    makeFile("/etc/nsp-blackbox/exit.conf", 0o644, confContent),
    makeFile("/etc/nsp-blackbox/management-delivery-policy.json", 0o644, managementPolicyDoc),
    makeFile("/usr/local/bin/nsp-exit-rec.sh", 0o755, recScript),
    makeFile("/etc/systemd/system/nsp-exit-rec.service", 0o644, serviceUnit),
    makeFile("/etc/systemd/system/nsp-exit-rec.timer", 0o644, timerUnit),
  ]);

  return Object.freeze({
    role,
    nodeLabel,
    packageVersion,
    bundleVersion,
    policy: Object.freeze({
      role,
      retentionDays: BLACKBOX_EXIT_RETENTION_DAYS,
      maxBytes: BLACKBOX_EXIT_MAX_BYTES,
      dailyCompression: true,
      minFreeMb,
      offlineReportDelaySec: null,
      externalUploadDisabled: true,
      packetCaptureDisabled: true,
      allowedAuditFields: BLACKBOX_ALLOWED_AUDIT_FIELDS,
      reusesExistingCounters: true,
    }),
    managementPolicy,
    files,
    packageSha256: computePackageDigest(role, files),
  });
}

/**
 * Renders the complete five-role local black-box deployment package
 * (XR30, R1, R2, E1, E2) with strict sanitization and single global non-TW
 * management jump policy on residential exits E1/E2. Produces inert local
 * package content only.
 */
export function renderFiveRoleBlackBoxPackage(spec: BlackBoxDeploymentSpec): BlackBoxDeploymentBundle {
  const packageVersion = assertSafeToken(spec.packageVersion, "package_version");
  const bundleVersion = assertSafeToken(spec.bundleVersion, "bundle_version");
  const now = spec.now ?? new Date();
  const allowBlocked = spec.allowBlockedManagementConstraint === true;

  const roles: Record<BlackBoxRole, BlackBoxRolePackage> = {
    XR30: renderXr30Package(packageVersion, bundleVersion, spec.xr30),
    R1: renderRelayPackage("R1", packageVersion, bundleVersion, spec.r1),
    R2: renderRelayPackage("R2", packageVersion, bundleVersion, spec.r2),
    E1: renderExitPackage("E1", packageVersion, bundleVersion, spec.e1, spec.approvedManagementJump, spec.backupApprovedManagementJump, allowBlocked, now, spec.maxJumpVerificationAgeMs),
    E2: renderExitPackage("E2", packageVersion, bundleVersion, spec.e2, spec.approvedManagementJump, spec.backupApprovedManagementJump, allowBlocked, now, spec.maxJumpVerificationAgeMs),
  };

  const bundleSha256 = sha256Hex(
    JSON.stringify(
      BLACKBOX_ROLES.map((role) => ({
        role,
        packageSha256: roles[role].packageSha256,
      })),
    ),
  );

  return Object.freeze({
    packageVersion,
    bundleVersion,
    generatedAt: now.toISOString(),
    roles: Object.freeze(roles),
    bundleSha256,
  });
}

function isEnoent(error: unknown): boolean {
  return typeof error === "object" && error !== null && (error as NodeJS.ErrnoException).code === "ENOENT";
}

function assertOwnedRegularDirNoSymlink(dirPath: string, expectedCanonical: string, requiredMode?: number): void {
  const lst = lstatSync(dirPath);
  if (lst.isSymbolicLink() || !lst.isDirectory()) {
    throw new TrafficControlDomainError(409, "blackbox_install_symlink_parent");
  }
  if (process.getuid && lst.uid !== process.getuid()) {
    throw new TrafficControlDomainError(403, "blackbox_install_root_untrusted");
  }
  if (requiredMode !== undefined && (lst.mode & 0o777) !== requiredMode) {
    throw new TrafficControlDomainError(403, "blackbox_install_root_permissions_invalid");
  }
  if (realpathSync(dirPath) !== expectedCanonical) {
    throw new TrafficControlDomainError(409, "blackbox_install_symlink_parent");
  }
}

function assertPrivateTempRoot(targetRoot: string): string {
  if (!isAbsolute(targetRoot) || targetRoot.includes("\0")) {
    throw new TrafficControlDomainError(400, "blackbox_install_root_must_be_absolute");
  }
  let lst: ReturnType<typeof lstatSync>;
  try {
    lst = lstatSync(targetRoot);
  } catch {
    throw new TrafficControlDomainError(403, "blackbox_install_root_untrusted");
  }
  if (lst.isSymbolicLink() || !lst.isDirectory()) {
    throw new TrafficControlDomainError(403, "blackbox_install_root_untrusted");
  }
  const canonical = realpathSync(targetRoot);
  const allowedPrefixes = ["/tmp/", "/private/tmp/", "/var/folders/"];
  if (!allowedPrefixes.some((prefix) => canonical.startsWith(prefix))) {
    throw new TrafficControlDomainError(403, "blackbox_install_root_not_private_temp");
  }
  // Enforce private owned 0700 test root strictly.
  if (process.getuid && lst.uid !== process.getuid()) {
    throw new TrafficControlDomainError(403, "blackbox_install_root_untrusted");
  }
  if ((lst.mode & 0o777) !== 0o700) {
    throw new TrafficControlDomainError(403, "blackbox_install_root_permissions_invalid");
  }
  return canonical;
}

/**
 * Walks directory segments one level at a time using lstat + canonical
 * containment checks. Never follows a symlink at any parent and never uses
 * recursive mkdir.
 */
function walkOrCreateSafeDir(
  baseCanonical: string,
  segments: readonly string[],
  options: { readonly create: boolean; readonly mode: number },
): string | null {
  let current = baseCanonical;
  for (const seg of segments) {
    if (!SAFE_PATH_SEGMENT_RE.test(seg) || seg === "." || seg === "..") {
      throw new TrafficControlDomainError(403, "blackbox_install_path_escape");
    }
    const next = join(current, seg);
    let st: ReturnType<typeof lstatSync>;
    try {
      st = lstatSync(next);
    } catch (err) {
      if (!isEnoent(err)) {
        throw new TrafficControlDomainError(409, "blackbox_install_unsafe_target");
      }
      if (!options.create) {
        return null;
      }
      mkdirSync(next, { mode: options.mode });
      assertOwnedRegularDirNoSymlink(next, next);
      current = next;
      continue;
    }
    if (st.isSymbolicLink()) {
      throw new TrafficControlDomainError(409, "blackbox_install_symlink_parent");
    }
    if (!st.isDirectory()) {
      throw new TrafficControlDomainError(409, "blackbox_install_parent_collision");
    }
    if (process.getuid && st.uid !== process.getuid()) {
      throw new TrafficControlDomainError(403, "blackbox_install_root_untrusted");
    }
    if (realpathSync(next) !== next) {
      throw new TrafficControlDomainError(409, "blackbox_install_symlink_parent");
    }
    current = next;
  }
  return current;
}

function readRegularFileNoFollow(filePath: string, maxBytes: number): { readonly content: string; readonly mode: number } {
  const lst = lstatSync(filePath);
  if (lst.isSymbolicLink() || !lst.isFile()) {
    throw new TrafficControlDomainError(409, "blackbox_install_unsafe_target");
  }
  const fd = openSync(
    filePath,
    constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
  );
  try {
    const st = fstatSync(fd);
    if (
      !st.isFile() ||
      st.nlink !== 1 ||
      (process.getuid && st.uid !== process.getuid()) ||
      st.size > maxBytes
    ) {
      throw new TrafficControlDomainError(409, "blackbox_install_unsafe_target");
    }
    const content = readFileSync(fd, "utf8");
    return { content, mode: st.mode & 0o777 };
  } finally {
    closeSync(fd);
  }
}

function writeExclusiveFileNoFollow(filePath: string, content: string, mode: number): void {
  const buf = Buffer.from(content, "utf8");
  const fd = openSync(
    filePath,
    constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW | constants.O_NONBLOCK,
    mode,
  );
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.nlink !== 1 || (process.getuid && st.uid !== process.getuid())) {
      throw new TrafficControlDomainError(409, "blackbox_install_unsafe_target");
    }
    writeFileSync(fd, buf);
    fchmodSync(fd, mode);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

function readExistingInstallManifest(manifestPath: string, expectedRole: BlackBoxRole): BlackBoxInstallManifest | null {
  try {
    lstatSync(manifestPath);
  } catch (err) {
    if (isEnoent(err)) return null;
    throw new TrafficControlDomainError(409, "blackbox_install_manifest_untrusted");
  }
  const { content, mode } = readRegularFileNoFollow(manifestPath, 131_072);
  if (mode !== 0o600) {
    throw new TrafficControlDomainError(409, "blackbox_install_manifest_untrusted");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(content);
  } catch {
    throw new TrafficControlDomainError(409, "blackbox_install_manifest_untrusted");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new TrafficControlDomainError(409, "blackbox_install_manifest_untrusted");
  }
  const obj = parsed as Record<string, unknown>;
  if (
    obj.format !== "nsp-blackbox-install-manifest-v1" ||
    obj.role !== expectedRole ||
    typeof obj.packageVersion !== "string" ||
    typeof obj.bundleVersion !== "string" ||
    typeof obj.files !== "object" ||
    obj.files === null ||
    Array.isArray(obj.files)
  ) {
    throw new TrafficControlDomainError(409, "blackbox_install_manifest_untrusted");
  }
  const filesMap: Record<string, { readonly sha256: string; readonly mode: number }> = {};
  for (const [key, rawEntry] of Object.entries(obj.files as Record<string, unknown>)) {
    assertSafePackagePath(key);
    if (typeof rawEntry !== "object" || rawEntry === null || Array.isArray(rawEntry)) {
      throw new TrafficControlDomainError(409, "blackbox_install_manifest_untrusted");
    }
    const entry = rawEntry as Record<string, unknown>;
    if (
      typeof entry.sha256 !== "string" ||
      !/^[a-f0-9]{64}$/.test(entry.sha256) ||
      typeof entry.mode !== "number" ||
      !Number.isSafeInteger(entry.mode)
    ) {
      throw new TrafficControlDomainError(409, "blackbox_install_manifest_untrusted");
    }
    filesMap[key] = { sha256: entry.sha256, mode: entry.mode };
  }
  return {
    format: "nsp-blackbox-install-manifest-v1",
    role: expectedRole,
    packageVersion: obj.packageVersion,
    bundleVersion: obj.bundleVersion,
    files: filesMap,
  };
}

/**
 * Idempotently simulates installing a rendered role package strictly inside a
 * private owned 0700 temporary directory.
 *
 * Security guarantees:
 * - Never follows symlinks at ANY parent segment or leaf (lstat + canonical containment per component).
 * - Never overwrites any pre-existing foreign file (same-name leaf outside package manifest) or shared service.
 * - Avoids replace-style rename over pre-existing files; creates files with O_CREAT|O_EXCL|O_NOFOLLOW.
 * - Uses package-owned `.nsp-blackbox-manifest.json` to recognize exact idempotent reinstalls.
 */
export function simulateBlackBoxLocalInstall(
  rolePackage: BlackBoxRolePackage,
  targetRoot: string,
): BlackBoxInstallSimulationResult {
  const safeRoot = assertPrivateTempRoot(targetRoot);
  const roleSegment = rolePackage.role.toLowerCase();

  // Check if roleRoot already exists safely (must not be a symlink or untrusted dir).
  const existingRoleRoot = walkOrCreateSafeDir(safeRoot, [roleSegment], { create: false, mode: 0o700 });
  const roleRootPath = join(safeRoot, roleSegment);
  const manifestPath = join(roleRootPath, BLACKBOX_INSTALL_MANIFEST_NAME);
  const existingManifest =
    existingRoleRoot !== null ? readExistingInstallManifest(manifestPath, rolePackage.role) : null;

  // Phase 1: Preflight EVERY target file BEFORE writing anything to disk.
  // Rejects any parent symlink, unsafe leaf, or same-name foreign file collision cleanly.
  type PlannedOp = {
    readonly file: BlackBoxRenderedFile;
    readonly parentSegments: readonly string[];
    readonly leafName: string;
    readonly action: "create" | "unchanged" | "upgrade_owned";
  };
  const plan: PlannedOp[] = [];

  for (const file of rolePackage.files) {
    assertSanitizedBlackBoxContent(file.path, file.content);
    const segments = file.path.slice(1).split("/");
    const leafName = segments[segments.length - 1]!;
    const parentSegments = segments.slice(0, -1);

    const existingParent =
      existingRoleRoot !== null
        ? walkOrCreateSafeDir(existingRoleRoot, parentSegments, { create: false, mode: 0o755 })
        : null;

    if (existingParent === null) {
      // Parent doesn't exist yet -> verify none of the existing prefix segments is a symlink
      // (already checked inside walkOrCreateSafeDir up to the first missing segment).
      plan.push({ file, parentSegments, leafName, action: "create" });
      continue;
    }

    const leafPath = join(existingParent, leafName);
    let leafExists = true;
    try {
      const lst = lstatSync(leafPath);
      if (lst.isSymbolicLink() || !lst.isFile()) {
        throw new TrafficControlDomainError(409, "blackbox_install_unsafe_target");
      }
    } catch (err) {
      if (isEnoent(err)) {
        leafExists = false;
      } else {
        throw err;
      }
    }

    if (!leafExists) {
      plan.push({ file, parentSegments, leafName, action: "create" });
      continue;
    }

    // Leaf exists on disk: ONLY permitted if recorded in our own verified manifest AND
    // untouched by external parties! Foreign files (including shared services) MUST NOT be overwritten.
    const owned = existingManifest?.files[file.path];
    if (!owned) {
      throw new TrafficControlDomainError(409, "blackbox_install_foreign_collision");
    }
    const existing = readRegularFileNoFollow(leafPath, 1_048_576);
    const existingSha = sha256Hex(existing.content);
    if (existingSha !== owned.sha256 || existing.mode !== owned.mode) {
      throw new TrafficControlDomainError(409, "blackbox_install_foreign_collision");
    }
    if (existingSha === file.sha256 && existing.mode === file.mode) {
      plan.push({ file, parentSegments, leafName, action: "unchanged" });
    } else {
      plan.push({ file, parentSegments, leafName, action: "upgrade_owned" });
    }
  }

  // Record any pre-existing protected shared service files safely without following symlinks.
  const skippedSharedServices: string[] = [];
  if (existingRoleRoot !== null) {
    for (const protectedPath of PROTECTED_SHARED_SERVICE_PATHS) {
      const segs = protectedPath.slice(1).split("/");
      const parent = walkOrCreateSafeDir(existingRoleRoot, segs.slice(0, -1), { create: false, mode: 0o755 });
      if (parent !== null) {
        try {
          lstatSync(join(parent, segs[segs.length - 1]!));
          skippedSharedServices.push(protectedPath);
        } catch {
          // Not present.
        }
      }
    }
  }

  // Phase 2: Execute writes safely (component-by-component mkdir + O_CREAT|O_EXCL|O_NOFOLLOW).
  const ensuredRoleRoot = walkOrCreateSafeDir(safeRoot, [roleSegment], { create: true, mode: 0o700 })!;
  const writtenFiles: string[] = [];
  const unchangedFiles: string[] = [];
  const nextManifestFiles: Record<string, { readonly sha256: string; readonly mode: number }> = {
    ...(existingManifest?.files ?? {}),
  };

  for (const op of plan) {
    if (op.action === "unchanged") {
      unchangedFiles.push(op.file.path);
      continue;
    }
    const parentDir = walkOrCreateSafeDir(ensuredRoleRoot, op.parentSegments, { create: true, mode: 0o755 })!;
    const destination = join(parentDir, op.leafName);
    if (op.action === "upgrade_owned") {
      // Remove previously manifest-verified owned file before exclusive creation (no replace-rename).
      unlinkSync(destination);
    }
    writeExclusiveFileNoFollow(destination, op.file.content, op.file.mode);

    const verified = readRegularFileNoFollow(destination, 1_048_576);
    if (sha256Hex(verified.content) !== op.file.sha256 || verified.mode !== op.file.mode) {
      throw new TrafficControlDomainError(503, "blackbox_install_digest_mismatch");
    }
    nextManifestFiles[op.file.path] = { sha256: op.file.sha256, mode: op.file.mode };
    writtenFiles.push(op.file.path);
  }

  // Persist package-owned manifest only if creating for first time or state changed.
  const manifestNeedsWrite =
    existingManifest === null ||
    writtenFiles.length > 0 ||
    existingManifest.packageVersion !== rolePackage.packageVersion ||
    existingManifest.bundleVersion !== rolePackage.bundleVersion;

  if (manifestNeedsWrite) {
    const manifestBody = JSON.stringify(
      {
        format: "nsp-blackbox-install-manifest-v1",
        role: rolePackage.role,
        packageVersion: rolePackage.packageVersion,
        bundleVersion: rolePackage.bundleVersion,
        files: nextManifestFiles,
      } satisfies BlackBoxInstallManifest,
      null,
      2,
    );
    if (existingManifest !== null) {
      unlinkSync(manifestPath);
    }
    writeExclusiveFileNoFollow(manifestPath, manifestBody, 0o600);
  }

  return Object.freeze({
    role: rolePackage.role,
    installRoot: ensuredRoleRoot,
    manifestPath,
    writtenFiles: Object.freeze(writtenFiles),
    unchangedFiles: Object.freeze(unchangedFiles),
    verifiedFiles: writtenFiles.length + unchangedFiles.length,
    skippedSharedServices: Object.freeze(skippedSharedServices),
  });
}
