import {
  appliedRouterOperations, assertPeerSlot, awaitRouterRuntime, byRouterRequest, canonicalRouterIp, completeRouterLease, finishRouterRelease,
  freezeRouterLease, linkRouterAccount, liveRouterExitClaims, performRouterMutation, readRouterRetirement, requireRouterRetirement,
  reserveRouterSlots, routerBindingPlan, routerManagementTarget, unresolvedRouterOperations, RouterSlotError,
  fixedRouterRoutingDigest, pendingRouterFixedPreparation, readPreparedRouterFixedGroup, readRouterFixedBaseline,
  requireNativeFixedRouting, requireRouterFixedCatchAll, requireRouterFixedRouting, saveRouterFixedBaselines,
  type RouterExitCapacity, type RouterLeasedRelay, type RouterMutationFence,
  type RouterMutationTerminal, type RouterPeerLease, type RouterFixedRelayLocation, type RouterPeerRole, type RouterPeerSlot,
  type PreparedRouterFixedGroup, type RouterFixedSlotGroup,
} from "./router-slot-leases.js";
import { createRouterActivationPlan } from "./router-device-activation.js";
import {
  isAuthoritativeTaiwanRegion,
  resolveResidentialManagementAccess,
  type CandidateManagementJumpRoute,
  type HostManagementJumpWhitelistProof,
  type PinnedGlobalManagementJump,
  type ResidentialExternalJumpConstraint,
} from "./router-management-jump.js";
import { appendRouterDelivery } from "./router-onboarding-state.js";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { createSocket as createUdpSocket } from "node:dgram";
import { lookup as dnsLookup } from "node:dns/promises";
import { isIP } from "node:net";
import { connect as netConnect, type Socket } from "node:net";
import { connect as tlsConnect } from "node:tls";

import type { DatabaseConnection } from "../db.js";
import type { TokenHmacKeyring } from "../session/session-token.js";
import { isBlockedAddress } from "../subscription/userinfo.js";
import {
  decryptTrafficSecret,
  encryptTrafficSecret,
} from "./traffic-crypto.js";
import {
  addBindingToTrafficAccount,
  createManagedTrafficAccount,
  ensureOrRotateTrafficAccountSubToken,
  evaluateNodeStreamActivity,
  getNodeRoutingEvidence,
  recordNodePollEvidence,
  requireNodeRoutingEvidence,
  fetchTrafficBindingShareLinks,
  isBackupBindingLeg,
  isProtectedProbeIdentifier,
  listTrafficAccounts,
  recordTrafficEvent,
  setCachedNodeExitGroups,
  TrafficControlDomainError,
  type DeliverToBuyerInput,
  type TrafficAccountView,
  type TrafficBindingRole,
  type TrafficServiceRuntimeOptions,
  type TrafficTerminalProfile,
  __trafficInternal,
} from "./traffic-service.js";
import {
  applySurgicalPort443ClientRoute,
  hasPort443CatchAllBlackhole,
  hasVerifiedXuiCounters,
  parseXrayResidentialTopology,
  type TrafficWebhookSender,
  type XuiInboundSummary,
  type XuiClient,
  type XuiNodeAuth,
  type XuiRemoteClient,
  type XuiXrayTemplateSnapshot,
} from "./xui-client.js";
import {
  ROUTER_DAILY_PATHS,
  ROUTER_LIVE_PATHS,
  ROUTER_STARTUP_POLICY,
  routerBlueprintHandoff,
  type RouterHandoff,
  type RouterLivePath,
  type RouterTopologySelection,
} from "./router-topology.js";

const DAY_MS = 24 * 60 * 60 * 1_000;

export type ResidentialExitSourceType =
  | "managed_host"
  | "external_proxy"
  | "discovered_legacy";
export type ResidentialExitClass = "proxy" | "wg_carrier";
export type ResidentialExitProtocol =
  | "socks"
  | "shadowsocks"
  | "vless"
  | "freedom_redirect"
  | "wireguard";
export type ResidentialAllocationMode = "exclusive" | "shared";
export type ResidentialPurityStatus = "clean" | "polluted_disabled" | "standby";
export type ResidentialHealthStatus = "untested" | "ok" | "degraded" | "down";
export type ResidentialMountSyncStatus =
  | "synced"
  | "pending_idle_sync"
  | "drift_detected"
  | "error";
export type ResidentialIpUsageType =
  | "unknown"
  | "residential_isp"
  | "mobile_isp"
  | "business_isp"
  | "hosting_dc";

export interface IpIntelRecord {
  readonly ip: string;
  readonly asnNumber: string | null;
  readonly asnName: string | null;
  readonly asnOrg: string | null;
  readonly isp: string | null;
  readonly countryCode: string | null;
  readonly country: string | null;
  readonly region: string | null;
  readonly city: string | null;
  readonly ipUsageType: ResidentialIpUsageType;
  readonly isProxyFlagged: boolean;
}

export type IpIntelBatchLookup = (
  ips: readonly string[],
) => Promise<ReadonlyMap<string, IpIntelRecord>>;

export interface ResidentialExitAccountMountSummary {
  readonly accountId: number;
  readonly accountKey: string;
  readonly displayName: string;
  readonly status: string;
  readonly isCurrentlyStreaming: boolean;
  readonly nodeCodes: readonly string[];
  readonly ports: readonly number[];
}

export interface ResidentialExitNodeMountView {
  readonly id: number;
  readonly nodeId: number;
  readonly nodeCode: string;
  readonly nodeLabel: string;
  readonly nodeRegion: string | null;
  readonly outboundTag: string;
  readonly syncStatus: ResidentialMountSyncStatus;
  readonly desiredAction: "upsert" | "remove";
  readonly lastError: string | null;
  readonly lastSyncedAt: string | null;
}

export interface ResidentialExitPoolItemView {
  readonly id: number;
  readonly exitKey: string;
  readonly hostId: number | null;
  readonly hostLabel: string | null;
  readonly label: string;
  readonly region: string | null;
  readonly isp: string | null;
  readonly exitClass: ResidentialExitClass;
  readonly protocol: ResidentialExitProtocol;
  readonly connectHost: string;
  readonly connectPort: number;
  readonly egressIp: string | null;
  readonly egressEvidenceAt: string | null;
  readonly cipherOrFlow: string | null;
  readonly hasCredentials: boolean;
  readonly maskedEndpoint: string;
  readonly allocationMode: ResidentialAllocationMode;
  readonly maxAccounts: number;
  readonly purityStatus: ResidentialPurityStatus;
  readonly purityNote: string | null;
  readonly healthStatus: ResidentialHealthStatus;
  readonly consecutiveFailures: number;
  readonly lastLatencyMs: number | null;
  readonly lastProbeNodeCode: string | null;
  readonly lastProbeMode: string | null;
  readonly lastProbeError: string | null;
  readonly lastProbedAt: string | null;
  readonly asnNumber: string | null;
  readonly asnName: string | null;
  readonly asnOrg: string | null;
  readonly geoCountryCode: string | null;
  readonly geoCountry: string | null;
  readonly geoRegion: string | null;
  readonly geoCity: string | null;
  readonly ipUsageType: ResidentialIpUsageType;
  readonly isProxyFlagged: boolean;
  readonly ipIntelCheckedAt: string | null;
  readonly upstreamExpiresAt: string | null;
  readonly note: string | null;
  readonly activePrimaryAccounts: readonly ResidentialExitAccountMountSummary[];
  readonly activeBackupAccounts: readonly ResidentialExitAccountMountSummary[];
  readonly nodeMounts: readonly ResidentialExitNodeMountView[];
  readonly monthlyUsed2xBytes: number;
  readonly monthlyUsedRawBytes: number;
  readonly isAssignable: boolean;
  readonly unassignableReason: string | null;
  readonly updatedAt: string;
}

export interface ResidentialExitHostView {
  readonly id: number;
  readonly hostKey: string;
  readonly label: string;
  readonly region: string | null;
  readonly isp: string | null;
  readonly primaryIp: string | null;
  readonly sourceType: ResidentialExitSourceType;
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
  readonly exits: readonly ResidentialExitPoolItemView[];
  readonly updatedAt: string;
}

export interface ResidentialDriftWarning {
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

export interface ResidentialExitPoolOverview {
  readonly hosts: readonly ResidentialExitHostView[];
  readonly exits: readonly ResidentialExitPoolItemView[];
  readonly driftWarnings: readonly ResidentialDriftWarning[];
}

interface HostRow {
  readonly id: number;
  readonly host_key: string;
  readonly label: string;
  readonly region: string | null;
  readonly isp: string | null;
  readonly primary_ip: string | null;
  readonly source_type: ResidentialExitSourceType;
  readonly monthly_cap_bytes: number;
  readonly billing_reset_day: number;
  readonly vendor_name: string | null;
  readonly monthly_cost_note: string | null;
  readonly upstream_expires_at: string | null;
  readonly note: string | null;
  readonly created_at: string;
  readonly updated_at: string;
}

interface ExitRow {
  readonly id: number;
  readonly exit_key: string;
  readonly host_id: number | null;
  readonly label: string;
  readonly region: string | null;
  readonly isp: string | null;
  readonly exit_class: ResidentialExitClass;
  readonly protocol: ResidentialExitProtocol;
  readonly connect_host: string;
  readonly connect_port: number;
  readonly egress_ip: string | null;
  readonly cipher_or_flow: string | null;
  readonly cred_key_version: number | null;
  readonly cred_nonce: Buffer | null;
  readonly cred_ciphertext: Buffer | null;
  readonly cred_tag: Buffer | null;
  readonly allocation_mode: ResidentialAllocationMode;
  readonly max_accounts: number;
  readonly purity_status: ResidentialPurityStatus;
  readonly purity_note: string | null;
  readonly health_status: ResidentialHealthStatus;
  readonly consecutive_failures: number;
  readonly last_latency_ms: number | null;
  readonly last_probe_node_code: string | null;
  readonly last_probe_mode: string | null;
  readonly last_probe_error: string | null;
  readonly last_probed_at: string | null;
  readonly asn_number: string | null;
  readonly asn_name: string | null;
  readonly asn_org: string | null;
  readonly geo_country_code: string | null;
  readonly geo_country: string | null;
  readonly geo_region: string | null;
  readonly geo_city: string | null;
  readonly ip_usage_type: ResidentialIpUsageType;
  readonly is_proxy_flagged: 0 | 1;
  readonly ip_intel_checked_at: string | null;
  readonly upstream_expires_at: string | null;
  readonly note: string | null;
  readonly created_at: string;
  readonly updated_at: string;
}

interface MountRow {
  readonly id: number;
  readonly exit_id: number;
  readonly node_id: number;
  readonly outbound_tag: string;
  readonly sync_status: ResidentialMountSyncStatus;
  readonly desired_action: "upsert" | "remove";
  readonly last_error: string | null;
  readonly last_synced_at: string | null;
  readonly node_code: string;
  readonly node_label: string;
  readonly node_region: string | null;
}

interface StoredExitCredentials {
  readonly username?: string;
  readonly password?: string;
  readonly uuid?: string;
  readonly streamSettings?: Record<string, unknown>;
  readonly wgSecretKey?: string;
  readonly wgPublicKey?: string;
  readonly wgAddress?: readonly string[];
  readonly wgMtu?: number;
  readonly wgReserved?: readonly number[];
}

const REGION_KEYWORDS: ReadonlyArray<{
  readonly canonical: string;
  readonly tokens: readonly string[];
}> = [
  { canonical: "TW", tokens: ["台湾", "taiwan", "台北", "新北"] },
  { canonical: "MY", tokens: ["马来", "马来西亚", "malaysia", "吉隆坡", "雪兰莪"] },
  { canonical: "SG", tokens: ["新加坡", "singapore"] },
  { canonical: "VN", tokens: ["越南", "vietnam", "胡志明", "河内"] },
  { canonical: "JP", tokens: ["日本", "japan", "东京", "大阪"] },
  { canonical: "PH", tokens: ["菲律宾", "philippines", "马尼拉", "manila"] },
  { canonical: "TH", tokens: ["泰国", "thailand", "曼谷"] },
  { canonical: "ID", tokens: ["印尼", "印度尼西亚", "indonesia", "雅加达"] },
  { canonical: "KR", tokens: ["韩国", "korea", "首尔"] },
  { canonical: "TR", tokens: ["土耳其", "turkey", "伊斯坦布尔"] },
  { canonical: "GB", tokens: ["英国", "united kingdom", "伦敦"] },
  { canonical: "DE", tokens: ["德国", "germany", "法兰克福"] },
  { canonical: "HK", tokens: ["香港", "hong kong"] },
  { canonical: "US", tokens: ["美国", "美西", "洛杉矶", "加州", "尔湾", "拉斯维加斯", "united states", "att", "frontier"] },
];

const DATACENTER_HOSTING_PATTERNS: readonly RegExp[] = [
  /\bdigitalocean\b/i,
  /\bchoopa\b/i,
  /\bvultr\b/i,
  /\bthe constant company\b/i,
  /\bamazon\b|\baws\b/i,
  /\bgoogle cloud\b|\bgoogle llc\b/i,
  /\bmicrosoft\b|\bazure\b/i,
  /\boracle\b/i,
  /\bhetzner\b/i,
  /\bovh\b/i,
  /\bcontabo\b/i,
  /\blinode\b|\bakamai connected cloud\b/i,
  /\balibaba\b|\baliyuncs\b/i,
  /\btencent\b/i,
  /\bdatacamp\b|\bcdnext\b/i,
  /\bm247\b/i,
  /\btzulo\b/i,
  /\bzenlayer\b/i,
  /\bleaseweb\b/i,
  /\bcogent\b/i,
  /\bhurricane electric\b/i,
  /\bmultacom\b/i,
  /\bpsychz\b/i,
  /\bsharktech\b/i,
  /\bdmit\b/i,
  /\bevoxt\b/i,
  /\bmisaka\b/i,
  /\bxtom\b/i,
  /\bcloudflare\b/i,
  /\bkamatera\b/i,
  /\bhosthatch\b/i,
  /\bracknerd\b|\bcolocrossing\b/i,
];

const TRANSIT_BUSINESS_PATTERNS: readonly RegExp[] = [
  /\bcolt technology\b/i,
  /\bntt america\b|\bntt global\b|\bntt communications\b/i,
  /\btelia\b|\barelion\b/i,
  /\bgtt communications\b/i,
  /\bzayo\b/i,
  /\bpccw global\b/i,
  /\btata communications\b/i,
];

export function classifyIpUsageType(input: {
  readonly asnNumber?: string | null;
  readonly asnName?: string | null;
  readonly asnOrg?: string | null;
  readonly isp?: string | null;
  readonly hosting?: boolean;
  readonly mobile?: boolean;
}): ResidentialIpUsageType {
  const combined = [
    input.asnNumber ?? "",
    input.asnName ?? "",
    input.asnOrg ?? "",
    input.isp ?? "",
  ].join(" ");
  if (
    input.hosting === true ||
    DATACENTER_HOSTING_PATTERNS.some((re) => re.test(combined))
  ) {
    return "hosting_dc";
  }
  if (
    input.mobile === true ||
    /\b(mobile|wireless|cellular|cellco)\b/i.test(combined)
  ) {
    return "mobile_isp";
  }
  if (TRANSIT_BUSINESS_PATTERNS.some((re) => re.test(combined))) {
    return "business_isp";
  }
  if (combined.trim().length === 0) {
    return "unknown";
  }
  return "residential_isp";
}

function isRfc5737TestNetIp(ip: string): boolean {
  return (
    ip.startsWith("192.0.2.") ||
    ip.startsWith("198.51.100.") ||
    ip.startsWith("203.0.113.")
  );
}

function parseRawAsString(rawAs: string | null | undefined): {
  readonly asnNumber: string | null;
  readonly asnOrg: string | null;
} {
  const trimmed = (rawAs ?? "").trim();
  if (trimmed.length === 0) {
    return { asnNumber: null, asnOrg: null };
  }
  const m = /^(AS\d+)\s*(.*)$/i.exec(trimmed);
  if (!m) {
    return { asnNumber: null, asnOrg: trimmed };
  }
  return {
    asnNumber: m[1]!.toUpperCase(),
    asnOrg: m[2]!.trim() || null,
  };
}

export function createHttpIpIntelBatchLookup(options?: {
  readonly timeoutMs?: number;
}): IpIntelBatchLookup {
  const timeoutMs = options?.timeoutMs ?? 7_000;
  return async (ips: readonly string[]) => {
    const out = new Map<string, IpIntelRecord>();
    const uniquePublicIps = Array.from(
      new Set(
        ips
          .map((ip) => ip.trim())
          .filter(
            (ip) =>
              isIP(ip) !== 0 &&
              !isBlockedAddress(ip) &&
              !isRfc5737TestNetIp(ip),
          ),
      ),
    );
    if (uniquePublicIps.length === 0) {
      return out;
    }

    // Primary batch lookup via ip-api.com/batch (up to 80 IPs per batch)
    for (let offset = 0; offset < uniquePublicIps.length; offset += 80) {
      const chunk = uniquePublicIps.slice(offset, offset + 80);
      try {
        const res = await fetch(
          "http://ip-api.com/batch?lang=zh-CN&fields=status,query,country,countryCode,regionName,city,isp,org,as,asname,mobile,proxy,hosting",
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(chunk),
            signal: AbortSignal.timeout(timeoutMs),
          },
        );
        if (res.ok) {
          const arr = (await res.json()) as unknown;
          if (Array.isArray(arr)) {
            for (const item of arr) {
              if (typeof item !== "object" || item === null) continue;
              const rec = item as Record<string, unknown>;
              if (rec.status !== "success" || typeof rec.query !== "string") {
                continue;
              }
              const parsedAs = parseRawAsString(
                typeof rec.as === "string" ? rec.as : null,
              );
              const isp =
                typeof rec.isp === "string" && rec.isp.trim()
                  ? rec.isp.trim()
                  : null;
              const org =
                typeof rec.org === "string" && rec.org.trim()
                  ? rec.org.trim()
                  : null;
              const asnName =
                typeof rec.asname === "string" && rec.asname.trim()
                  ? rec.asname.trim()
                  : null;
              const asnOrg = parsedAs.asnOrg ?? isp ?? org;
              const ipUsageType = classifyIpUsageType({
                asnNumber: parsedAs.asnNumber,
                asnName,
                asnOrg,
                isp: isp ?? org,
                hosting: rec.hosting === true,
                mobile: rec.mobile === true,
              });
              out.set(rec.query, {
                ip: rec.query,
                asnNumber: parsedAs.asnNumber,
                asnName,
                asnOrg,
                isp: isp ?? org,
                countryCode:
                  typeof rec.countryCode === "string" && rec.countryCode.trim()
                    ? rec.countryCode.trim().toUpperCase()
                    : null,
                country:
                  typeof rec.country === "string" && rec.country.trim()
                    ? rec.country.trim()
                    : null,
                region:
                  typeof rec.regionName === "string" && rec.regionName.trim()
                    ? rec.regionName.trim()
                    : null,
                city:
                  typeof rec.city === "string" && rec.city.trim()
                    ? rec.city.trim()
                    : null,
                ipUsageType,
                isProxyFlagged: rec.proxy === true,
              });
            }
          }
        }
      } catch {
        // Fall through to HTTPS per-IP fallback below
      }
    }

    // Secondary HTTPS fallback (api.ipapi.is) for any IP missed by batch endpoint
    const remaining = uniquePublicIps.filter((ip) => !out.has(ip)).slice(0, 15);
    for (const ip of remaining) {
      try {
        const res = await fetch(
          `https://api.ipapi.is/?q=${encodeURIComponent(ip)}`,
          { signal: AbortSignal.timeout(5_000) },
        );
        if (!res.ok) continue;
        const rec = (await res.json()) as Record<string, unknown>;
        const rawAsn =
          typeof rec.asn === "string"
            ? parseRawAsString(rec.asn)
            : typeof rec.asn === "object" && rec.asn !== null
              ? {
                  asnNumber:
                    typeof (rec.asn as Record<string, unknown>).asn === "number"
                      ? `AS${(rec.asn as Record<string, unknown>).asn}`
                      : null,
                  asnOrg:
                    typeof (rec.asn as Record<string, unknown>).org === "string"
                      ? ((rec.asn as Record<string, unknown>).org as string)
                      : null,
                }
              : { asnNumber: null, asnOrg: null };
        const companyName =
          typeof rec.company === "string"
            ? rec.company.trim()
            : typeof rec.company === "object" &&
                rec.company !== null &&
                typeof (rec.company as Record<string, unknown>).name === "string"
              ? ((rec.company as Record<string, unknown>).name as string)
              : null;
        const companyType =
          typeof rec.company === "object" &&
          rec.company !== null &&
          typeof (rec.company as Record<string, unknown>).type === "string"
            ? ((rec.company as Record<string, unknown>).type as string)
            : "";
        const locObj =
          typeof rec.location === "object" && rec.location !== null
            ? (rec.location as Record<string, unknown>)
            : rec;
        const isHosting =
          rec.is_datacenter === true ||
          companyType.toLowerCase() === "hosting";
        const isMobile = rec.is_mobile === true;
        out.set(ip, {
          ip,
          asnNumber: rawAsn.asnNumber,
          asnName: null,
          asnOrg: rawAsn.asnOrg ?? companyName,
          isp: companyName ?? rawAsn.asnOrg,
          countryCode:
            typeof locObj.country_code === "string"
              ? locObj.country_code.toUpperCase()
              : null,
          country:
            typeof locObj.country === "string" ? locObj.country : null,
          region:
            typeof locObj.state === "string"
              ? locObj.state
              : typeof locObj.region === "string"
                ? locObj.region
                : null,
          city: typeof locObj.city === "string" ? locObj.city : null,
          ipUsageType: classifyIpUsageType({
            asnNumber: rawAsn.asnNumber,
            asnOrg: rawAsn.asnOrg,
            isp: companyName,
            hosting: isHosting,
            mobile: isMobile,
          }),
          isProxyFlagged: rec.is_proxy === true || rec.is_vpn === true,
        });
      } catch {
        // Non-fatal fallback
      }
    }

    return out;
  };
}

function formatGeoLocationSummary(
  country: string | null | undefined,
  region: string | null | undefined,
  city: string | null | undefined,
): string | null {
  const parts: string[] = [];
  for (const raw of [country, region, city]) {
    const trimmed = (raw ?? "").trim();
    if (!trimmed) continue;
    if (!parts.some((p) => p.toLowerCase() === trimmed.toLowerCase())) {
      parts.push(trimmed);
    }
  }
  return parts.length > 0 ? parts.join(" · ") : null;
}

function detectRegionTag(text: string | null | undefined): string | null {
  if (!text) return null;
  const lower = text.toLowerCase();
  for (const entry of REGION_KEYWORDS) {
    if (entry.tokens.some((tok) => lower.includes(tok))) {
      return entry.canonical;
    }
  }
  return null;
}

function isStrictValidHostOrIp(
  rawHost: string,
  allowLocalLoopback: boolean,
): boolean {
  const trimmed = rawHost.trim();
  // Explicitly opted-in local loopback allows exact ::1 (optionally bracketed)
  // without broadening IPv6 elsewhere or relaxing production validation.
  if (allowLocalLoopback && (trimmed === "::1" || trimmed === "[::1]")) {
    return true;
  }
  const host = trimmed.replace(/^\[|\]$/g, "");
  if (host.length === 0 || host.length > 253 || /[\s/\\?#@:]/.test(host)) {
    return false;
  }
  // Reject malformed IPv4-looking strings such as 24.120.185.299!
  if (/^\d+(?:\.\d+){1,3}$/.test(host)) {
    if (isIP(host) !== 4) {
      return false;
    }
  }
  const ipVer = isIP(host);
  if (ipVer !== 0) {
    if (allowLocalLoopback && (host === "127.0.0.1" || host === "::1")) {
      return true;
    }
    return !isBlockedAddress(host);
  }
  if (!allowLocalLoopback && (host === "localhost" || host.endsWith(".localhost"))) {
    return false;
  }
  return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i.test(
    host,
  );
}

function validateSs2022Key(method: string, rawKey: string): void {
  const m = method.trim().toLowerCase();
  let expectedBytes: number | null = null;
  if (m === "2022-blake3-aes-128-gcm") {
    expectedBytes = 16;
  } else if (
    m === "2022-blake3-aes-256-gcm" ||
    m === "2022-blake3-chacha20-poly1305"
  ) {
    expectedBytes = 32;
  }
  if (expectedBytes !== null) {
    const trimmed = rawKey.trim();
    if (!/^[A-Za-z0-9+/]+=*$/.test(trimmed)) {
      throw new TrafficControlDomainError(
        400,
        "invalid_ss2022_base64_key",
        `${method} requires a ${expectedBytes}-byte Base64 PSK`,
      );
    }
    const buf = Buffer.from(trimmed, "base64");
    if (buf.length !== expectedBytes) {
      throw new TrafficControlDomainError(
        400,
        "invalid_ss2022_base64_key",
        `${method} requires exactly ${expectedBytes} decoded bytes (got ${buf.length})`,
      );
    }
  }
}

function decryptExitCredentials(
  row: ExitRow,
  encKeyring: TokenHmacKeyring,
): StoredExitCredentials | null {
  if (
    row.cred_key_version === null ||
    row.cred_nonce === null ||
    row.cred_ciphertext === null ||
    row.cred_tag === null
  ) {
    return null;
  }
  const plain = decryptTrafficSecret(
    {
      keyVersion: row.cred_key_version,
      nonce: row.cred_nonce,
      ciphertext: row.cred_ciphertext,
      tag: row.cred_tag,
    },
    "res_exit_cred",
    row.exit_key.toLowerCase(),
    encKeyring,
  );
  const parsed = JSON.parse(plain) as unknown;
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return null;
  }
  return parsed as StoredExitCredentials;
}

function formatHostPort(host: string, port: number): string {
  const bare = host.trim().replace(/^\[|\]$/g, "");
  return bare === "::1" ? `[::1]:${port}` : `${bare}:${port}`;
}

function buildXrayOutboundObject(
  row: ExitRow,
  outboundTag: string,
  encKeyring: TokenHmacKeyring,
  allowLocalLoopback = false,
): Record<string, unknown> {
  const creds = decryptExitCredentials(row, encKeyring);
  if (row.protocol === "socks") {
    const serverEntry: Record<string, unknown> = {
      address: row.connect_host,
      port: row.connect_port,
    };
    if (creds?.username && creds.username.length > 0) {
      serverEntry.users = [
        {
          user: creds.username,
          pass: creds.password ?? "",
        },
      ];
    }
    return {
      tag: outboundTag,
      protocol: "socks",
      settings: {
        servers: [serverEntry],
      },
    };
  }
  if (row.protocol === "shadowsocks") {
    const method = row.cipher_or_flow || "2022-blake3-aes-128-gcm";
    const password = creds?.password ?? "";
    validateSs2022Key(method, password);
    return {
      tag: outboundTag,
      protocol: "shadowsocks",
      settings: {
        servers: [
          {
            address: row.connect_host,
            port: row.connect_port,
            method,
            password,
            uot: true,
          },
        ],
      },
    };
  }
  if (row.protocol === "vless") {
    if (!creds?.uuid || creds.uuid.trim().length === 0) {
      throw new TrafficControlDomainError(
        409,
        "missing_exit_credentials",
        `VLESS exit ${row.exit_key} has no outbound credentials for remote sync`,
      );
    }
    const userEntry: Record<string, unknown> = {
      id: creds.uuid,
      encryption: "none",
    };
    if (row.cipher_or_flow && row.cipher_or_flow.trim().length > 0) {
      userEntry.flow = row.cipher_or_flow.trim();
    }
    const ob: Record<string, unknown> = {
      tag: outboundTag,
      protocol: "vless",
      settings: {
        vnext: [
          {
            address: row.connect_host,
            port: row.connect_port,
            users: [userEntry],
          },
        ],
      },
    };
    if (creds?.streamSettings) {
      ob.streamSettings = creds.streamSettings;
    }
    return ob;
  }
  if (row.protocol === "freedom_redirect") {
    const bareHost = row.connect_host.trim().replace(/^\[|\]$/g, "");
    // Opt-in isolated local test carrier only: fixed UDP :51820 on exact 127.0.0.1 or ::1.
    // Production (allowLocalLoopback=false) and all other hosts/ports emit no finalRules.
    const localFixtureCarrier =
      allowLocalLoopback &&
      row.exit_class === "wg_carrier" &&
      row.connect_port === 51820 &&
      (bareHost === "127.0.0.1" || bareHost === "::1");
    return {
      tag: outboundTag,
      protocol: "freedom",
      ...(localFixtureCarrier && bareHost === "::1" ? { sendThrough: "::1" } : {}),
      settings: {
        redirect: formatHostPort(row.connect_host, row.connect_port),
        ...(localFixtureCarrier
          ? {
              finalRules: [
                {
                  action: "allow",
                  network: "udp",
                  ip: [bareHost === "::1" ? "::1/128" : "127.0.0.1/32"],
                  port: "51820",
                },
              ],
            }
          : {}),
      },
    };
  }
  if (row.protocol === "wireguard") {
    if (!creds?.wgSecretKey || !creds?.wgPublicKey) {
      throw new TrafficControlDomainError(
        409,
        "missing_wireguard_credentials",
        `WireGuard exit ${row.exit_key} is missing secretKey/publicKey credentials`,
      );
    }
    return {
      tag: outboundTag,
      protocol: "wireguard",
      settings: {
        noKernelTun: true,
        secretKey: creds.wgSecretKey,
        address:
          Array.isArray(creds.wgAddress) && creds.wgAddress.length > 0
            ? creds.wgAddress
            : ["10.77.0.2/32"],
        peers: [
          {
            endpoint: formatHostPort(row.connect_host, row.connect_port),
            publicKey: creds.wgPublicKey,
          },
        ],
        mtu:
          typeof creds.wgMtu === "number" &&
          creds.wgMtu >= 1200 &&
          creds.wgMtu <= 1500
            ? creds.wgMtu
            : 1256,
        ...(Array.isArray(creds.wgReserved) && creds.wgReserved.length === 3
          ? { reserved: creds.wgReserved }
          : {}),
      },
    };
  }
  throw new TrafficControlDomainError(
    409,
    "unsupported_exit_protocol_for_xray_sync",
    `Protocol ${row.protocol} cannot be auto-synthesized as a proxy outbound`,
  );
}

export function validateXrayConfigIntegrity(
  xraySettingJson: string,
  allowLocalLoopback = false,
): Record<string, unknown> {
  let root: unknown;
  try {
    root = JSON.parse(xraySettingJson);
  } catch {
    throw new TrafficControlDomainError(400, "invalid_xray_json");
  }
  if (typeof root !== "object" || root === null || Array.isArray(root)) {
    throw new TrafficControlDomainError(400, "invalid_xray_json_root");
  }
  const obj = root as Record<string, unknown>;
  if (!Array.isArray(obj.outbounds) || obj.outbounds.length === 0) {
    throw new TrafficControlDomainError(400, "xray_outbounds_empty");
  }
  const seenTags = new Set<string>(["api"]);
  for (const rawOb of obj.outbounds) {
    if (typeof rawOb !== "object" || rawOb === null || Array.isArray(rawOb)) {
      throw new TrafficControlDomainError(400, "invalid_xray_outbound_item");
    }
    const ob = rawOb as Record<string, unknown>;
    const tag = typeof ob.tag === "string" ? ob.tag.trim() : "";
    if (tag.length === 0) {
      throw new TrafficControlDomainError(400, "xray_outbound_missing_tag");
    }
    if (seenTags.has(tag)) {
      throw new TrafficControlDomainError(
        400,
        "xray_duplicate_outbound_tag",
        `Duplicate outbound tag: ${tag}`,
      );
    }
    seenTags.add(tag);
    // Validate newly written nsp-exit-* endpoints strictly
    if (tag.startsWith("nsp-exit-")) {
      const st =
        typeof ob.settings === "object" && ob.settings !== null
          ? (ob.settings as Record<string, unknown>)
          : {};
      const srvList = Array.isArray(st.servers)
        ? st.servers
        : Array.isArray(st.vnext)
          ? st.vnext
          : [];
      const first = srvList[0] as Record<string, unknown> | undefined;
      if (first && typeof first.address === "string") {
        if (!isStrictValidHostOrIp(first.address, allowLocalLoopback)) {
          throw new TrafficControlDomainError(
            400,
            "invalid_exit_host",
            `Invalid outbound address: ${first.address}`,
          );
        }
      }
    }
  }

  const routing =
    typeof obj.routing === "object" && obj.routing !== null && !Array.isArray(obj.routing)
      ? (obj.routing as Record<string, unknown>)
      : {};
  const balancerTags = new Set<string>();
  const topBalancers = Array.isArray(obj.balancers)
    ? obj.balancers
    : Array.isArray(routing.balancers)
      ? routing.balancers
      : [];
  for (const rawBal of topBalancers) {
    if (typeof rawBal === "object" && rawBal !== null) {
      const bTag = (rawBal as Record<string, unknown>).tag;
      if (typeof bTag === "string" && bTag.trim().length > 0) {
        balancerTags.add(bTag.trim());
      }
    }
  }
  const rules = Array.isArray(routing.rules) ? routing.rules : [];
  for (const rawRule of rules) {
    if (typeof rawRule !== "object" || rawRule === null || Array.isArray(rawRule)) {
      continue;
    }
    const rule = rawRule as Record<string, unknown>;
    if (typeof rule.outboundTag === "string" && rule.outboundTag.trim().length > 0) {
      const targetTag = rule.outboundTag.trim();
      if (!seenTags.has(targetTag) && !balancerTags.has(targetTag)) {
        throw new TrafficControlDomainError(
          409,
          "xray_dangling_routing_outbound_tag",
          `Routing rule references missing outboundTag: ${targetTag}`,
        );
      }
    }
  }
  return obj;
}

function syncExitNoteMirror(
  database: DatabaseConnection,
  input: {
    readonly exitKey: string;
    readonly label: string;
    readonly region: string | null;
    readonly egressIp: string | null;
    readonly connectHost: string;
    readonly nowIso: string;
  },
): void {
  const key = input.exitKey.trim().toLowerCase();
  const displayIp = input.egressIp ?? input.connectHost;
  const upsertNote = database.prepare(
    `INSERT INTO xui_exit_notes (exit_key, label, region, exit_domain, exit_ip, created_at, updated_at)
     VALUES (?, ?, ?, NULL, ?, ?, ?)
     ON CONFLICT(exit_key) DO UPDATE SET
       label = excluded.label,
       region = COALESCE(excluded.region, xui_exit_notes.region),
       exit_ip = COALESCE(excluded.exit_ip, xui_exit_notes.exit_ip),
       updated_at = excluded.updated_at`,
  );
  upsertNote.run(key, input.label, input.region, displayIp, input.nowIso, input.nowIso);

  // Also mirror host-only key when this host has only 1 proxy exit (matches classifyXrayOutbounds single-port exitKey)
  const hostOnly = input.connectHost.trim().toLowerCase();
  if (hostOnly !== key && !key.endsWith(":wg") && !key.endsWith(":wg-proxy")) {
    const siblingProxyCount = (
      database
        .prepare(
          "SELECT COUNT(*) AS cnt FROM residential_exits WHERE lower(connect_host) = ? AND exit_class = 'proxy' AND protocol <> 'wireguard'",
        )
        .all(hostOnly)[0] as { cnt: number }
    ).cnt;
    if (siblingProxyCount <= 1) {
      upsertNote.run(
        hostOnly,
        input.label,
        input.region,
        displayIp,
        input.nowIso,
        input.nowIso,
      );
    }
  }
}

function resolveEffectiveExitEgressIp(row: {
  readonly egress_ip: string | null;
  readonly connect_host: string;
}): string | null {
  const eg = (row.egress_ip ?? "").trim().toLowerCase();
  if (eg.length > 0 && isIP(eg) !== 0) return eg;
  const ch = row.connect_host.trim().toLowerCase();
  if (ch.length > 0 && isIP(ch) !== 0) return ch;
  return null;
}

function earliestUpstreamExpiry(exit: string | null, host: string | null): string | null {
  if (exit === null || host === null) return exit ?? host;
  if (!Number.isFinite(Date.parse(exit))) return exit;
  if (!Number.isFinite(Date.parse(host))) return host;
  return Date.parse(exit) <= Date.parse(host) ? exit : host;
}

function upstreamUnavailable(expiresAt: string | null, nowMs: number): boolean {
  return expiresAt !== null && !(Date.parse(expiresAt) > nowMs);
}

function assertUpstreamAvailable(database: DatabaseConnection, exit: ExitRow, nowMs: number): void {
  const host = exit.host_id === null ? undefined : database.prepare(
    "SELECT upstream_expires_at FROM residential_exit_hosts WHERE id = ?",
  ).all(exit.host_id)[0] as Pick<HostRow, "upstream_expires_at"> | undefined;
  if (upstreamUnavailable(earliestUpstreamExpiry(exit.upstream_expires_at, host?.upstream_expires_at ?? null), nowMs)) {
    throw new TrafficControlDomainError(409, "exit_upstream_expired", "家宽出口或所属主机上游已到期，禁止新分配");
  }
}

export function assertResidentialExitAssignable(
  database: DatabaseConnection,
  targetExitKeyRaw: string,
  forAccountId: number | null,
  options?: {
    readonly isBackupLeg?: boolean;
    readonly sourceIsWgCarrier?: boolean;
    readonly nowMs?: number;
    readonly checkExpiry?: boolean;
    readonly expiryOnly?: boolean;
  },
): void {
  const exitKey = targetExitKeyRaw.trim().toLowerCase();
  let exitRow = database
    .prepare("SELECT * FROM residential_exits WHERE exit_key = ?")
    .all(exitKey)[0] as ExitRow | undefined;
  if (exitRow === undefined && !exitKey.includes(":")) {
    const hostMatches = database
      .prepare(
        "SELECT * FROM residential_exits WHERE lower(connect_host) = ? AND exit_class = 'proxy' ORDER BY id ASC",
      )
      .all(exitKey) as ExitRow[];
    if (hostMatches.length === 1) {
      exitRow = hostMatches[0];
    }
  }
  const selectedExit = exitRow;
  if (options?.sourceIsWgCarrier === true && !exitKey.endsWith(":wg")) {
    const hostBase = exitKey.replace(/:(?:\d+|wg-proxy)$/, "");
    const wgVariant = database
      .prepare("SELECT * FROM residential_exits WHERE exit_key = ?")
      .all(`${hostBase}:wg`)[0] as ExitRow | undefined;
    if (wgVariant !== undefined) {
      exitRow = wgVariant;
    }
  }
  if (exitRow === undefined) {
    return; // Unregistered legacy exit note: allow backward-compatible operation
  }
  if (options?.checkExpiry !== false) {
    const nowMs = options?.nowMs ?? Date.now();
    if (selectedExit && selectedExit.id !== exitRow.id) {
      assertUpstreamAvailable(database, selectedExit, nowMs);
    }
    assertUpstreamAvailable(database, exitRow, nowMs);
  }
  if (options?.expiryOnly) return;
  if (options?.sourceIsWgCarrier === true && exitRow.exit_class !== "wg_carrier") {
    throw new TrafficControlDomainError(
      409,
      "wg_carrier_tunnel_immutable",
      "WireGuard 软路由直播隧道不能混切到普通代理型家宽出口",
    );
  }
  if (options?.sourceIsWgCarrier === false && exitRow.exit_class === "wg_carrier") {
    throw new TrafficControlDomainError(
      409,
      "wg_carrier_tunnel_immutable",
      "普通代理线路不能直接切到软路由 WireGuard 隧道载体出口",
    );
  }
  if (exitRow.purity_status === "polluted_disabled") {
    throw new TrafficControlDomainError(
      409,
      "exit_polluted_disabled",
      `该家宽已被标记为定位污染/禁用（${exitRow.purity_note ?? exitRow.label}），禁止新分配`,
    );
  }
  const effectiveEgressIp = resolveEffectiveExitEgressIp(exitRow);
  const claims = effectiveEgressIp === null ? [] : liveRouterExitClaims(database,
    canonicalRouterIp(effectiveEgressIp) ?? effectiveEgressIp)
    .filter((entry) => entry.accountId === null || entry.accountId !== forAccountId);
  if (options?.isBackupLeg === true && claims.length === 0) {
    return;
  }

  // Enforce 1户1真实IP across sibling ports sharing the exact same real egress IP when exclusive!
  const candidateExits =
    exitRow.allocation_mode === "exclusive" && effectiveEgressIp !== null
      ? (
          database
            .prepare(
              `SELECT id, exit_key, connect_host, egress_ip
               FROM residential_exits
               WHERE id = ?
                  OR lower(COALESCE(egress_ip, '')) = ?
                  OR (egress_ip IS NULL AND lower(connect_host) = ?)`,
            )
            .all(exitRow.id, effectiveEgressIp, effectiveEgressIp) as Array<{
            readonly id: number;
            readonly exit_key: string;
            readonly connect_host: string;
            readonly egress_ip: string | null;
          }>
        ).filter(
          (r) =>
            r.id === exitRow!.id ||
            resolveEffectiveExitEgressIp(r) === effectiveEgressIp,
        )
      : [
          {
            id: exitRow.id,
            exit_key: exitRow.exit_key,
            connect_host: exitRow.connect_host,
            egress_ip: exitRow.egress_ip,
          },
        ];

  const candidateIds = candidateExits.map((c) => c.id);
  const candidateKeysLower = new Set<string>();
  for (const c of candidateExits) {
    candidateKeysLower.add(c.exit_key.toLowerCase());
    if (candidateExits.length === 1) {
      candidateKeysLower.add(c.connect_host.toLowerCase());
    }
  }
  const idPlaceholders = candidateIds.map(() => "?").join(",");
  const keyArr = Array.from(candidateKeysLower);
  const keyPlaceholders = keyArr.map(() => "?").join(",");

  const boundRows = database
    .prepare(
      `SELECT b.account_id, b.role, b.client_email
       FROM traffic_account_bindings b
       LEFT JOIN residential_exit_node_mounts m
         ON m.node_id = b.node_id AND lower(m.outbound_tag) = lower(COALESCE(b.outbound_tag, ''))
       WHERE (m.exit_id IN (${idPlaceholders}))
          OR (m.exit_id IS NULL AND lower(COALESCE(b.desired_exit_group_key, b.exit_group_key, '')) IN (${keyPlaceholders}))`,
    )
    .all(...candidateIds, ...keyArr) as Array<{
    readonly account_id: number;
    readonly role: TrafficBindingRole;
    readonly client_email: string;
  }>;

  const otherPrimaryAccounts = new Set<number>();
  for (const b of boundRows) {
    if (isBackupBindingLeg(b.role, b.client_email)) continue;
    if (forAccountId !== null && b.account_id === forAccountId) continue;
    otherPrimaryAccounts.add(b.account_id);
  }

  if (claims.length > 0 && effectiveEgressIp !== null) {
    const capacity = readRouterCapacity(database, exitRow, options?.isBackupLeg ? "backup" : "primary",
      canonicalRouterIp(effectiveEgressIp) ?? effectiveEgressIp);
    if (claims.some((entry) => entry.exclusive === 1) ||
      capacity.existingAccounts.some((member) => member.exclusive && member.accountId !== forAccountId)) {
      throw new TrafficControlDomainError(409, "exit_exclusive_already_occupied");
    }
    const used = new Set([
      ...capacity.existingAccounts.filter((member) => member.accountId !== forAccountId)
        .map((member) => `account:${member.accountId}`),
      ...claims.map((claim) => claim.accountId === null ? `lease:${claim.generation}` : `account:${claim.accountId}`),
    ]);
    if (used.size >= capacity.limit) {
      throw new TrafficControlDomainError(409, exitRow.allocation_mode === "exclusive"
        ? "exit_exclusive_already_occupied" : "exit_shared_capacity_full");
    }
  }
  if (options?.isBackupLeg === true) return;

  if (exitRow.allocation_mode === "exclusive" && otherPrimaryAccounts.size >= 1) {
    throw new TrafficControlDomainError(
      409,
      "exit_exclusive_already_occupied",
      `独享家宽「${exitRow.label}」(${effectiveEgressIp ?? exitRow.connect_host}) 已被其他客户占用（跨端口 1户1真实IP 硬锁），请选择空闲家宽或先改为共享模式`,
    );
  }
  if (
    exitRow.allocation_mode === "shared" &&
    otherPrimaryAccounts.size >= exitRow.max_accounts
  ) {
    throw new TrafficControlDomainError(
      409,
      "exit_shared_capacity_full",
      `共享家宽「${exitRow.label}」已达人数上限（${exitRow.max_accounts} 户）`,
    );
  }
}

export function listResidentialExitPool(
  database: DatabaseConnection,
  now?: () => Date,
): ResidentialExitPoolOverview {
  const nowDate = now ? now() : new Date();
  const nowMs = nowDate.getTime();
  const accounts = listTrafficAccounts(database, now);
  const hosts = database
    .prepare("SELECT * FROM residential_exit_hosts ORDER BY region ASC, label ASC, id ASC")
    .all() as HostRow[];
  const exits = database
    .prepare("SELECT * FROM residential_exits ORDER BY region ASC, label ASC, id ASC")
    .all() as ExitRow[];
  const mounts = database
    .prepare(
      `SELECT m.*, n.code AS node_code, n.label AS node_label, n.region AS node_region
       FROM residential_exit_node_mounts m
       JOIN xui_nodes n ON n.id = m.node_id
       ORDER BY n.code ASC, m.outbound_tag ASC`,
    )
    .all() as MountRow[];

  const hostById = new Map<number, HostRow>();
  for (const h of hosts) hostById.set(h.id, h);

  const exitById = new Map<number, ExitRow>();
  const exitByKeyLower = new Map<string, ExitRow>();
  for (const ex of exits) {
    exitById.set(ex.id, ex);
    exitByKeyLower.set(ex.exit_key.toLowerCase(), ex);
  }

  const mountsByExitId = new Map<number, ResidentialExitNodeMountView[]>();
  const mountExitKeyByNodeTag = new Map<string, string>();
  const driftWarnings: ResidentialDriftWarning[] = [];

  for (const m of mounts) {
    const parentExit = exitById.get(m.exit_id);
    if (parentExit !== undefined) {
      mountExitKeyByNodeTag.set(
        `${m.node_id}:${m.outbound_tag.trim().toLowerCase()}`,
        parentExit.exit_key.toLowerCase(),
      );
    }
    const list = mountsByExitId.get(m.exit_id) ?? [];
    list.push({
      id: m.id,
      nodeId: m.node_id,
      nodeCode: m.node_code,
      nodeLabel: m.node_label,
      nodeRegion: m.node_region,
      outboundTag: m.outbound_tag,
      syncStatus: m.sync_status,
      desiredAction: m.desired_action,
      lastError: m.last_error,
      lastSyncedAt: m.last_synced_at,
    });
    mountsByExitId.set(m.exit_id, list);
    if (m.sync_status === "pending_idle_sync") {
      driftWarnings.push({
        kind: "pending_idle_sync",
        severity: "warn",
        nodeId: m.node_id,
        nodeCode: m.node_code,
        outboundTag: m.outbound_tag,
        message: `中转节点 ${m.node_code} 正在推流保护中，家宽出站 ${m.outbound_tag} 将在下播静默期自动同步生效`,
      });
    }
  }

  // Aggregate active account bindings & per-exit traffic
  interface ExitUsageAcc {
    readonly primary: Map<
      number,
      {
        accountId: number;
        accountKey: string;
        displayName: string;
        status: string;
        isCurrentlyStreaming: boolean;
        nodeCodes: Set<string>;
        ports: Set<number>;
      }
    >;
    readonly backup: Map<
      number,
      {
        accountId: number;
        accountKey: string;
        displayName: string;
        status: string;
        isCurrentlyStreaming: boolean;
        nodeCodes: Set<string>;
        ports: Set<number>;
      }
    >;
    used2xBytes: number;
    usedRawBytes: number;
  }
  const usageByExitKey = new Map<string, ExitUsageAcc>();

  for (const acct of accounts) {
    for (const b of acct.bindings) {
      const mountedKey =
        b.desiredExitGroupKey === null && b.outboundTag
          ? mountExitKeyByNodeTag.get(
              `${b.nodeId}:${b.outboundTag.trim().toLowerCase()}`,
            )
          : undefined;
      const effKey = (
        mountedKey ??
        b.desiredExitGroupKey ??
        b.exitGroupKey ??
        ""
      )
        .trim()
        .toLowerCase();
      if (effKey.length === 0) continue;
      let acc = usageByExitKey.get(effKey);
      if (acc === undefined) {
        acc = {
          primary: new Map(),
          backup: new Map(),
          used2xBytes: 0,
          usedRawBytes: 0,
        };
        usageByExitKey.set(effKey, acc);
      }
      const rawLeg = b.lastRawUp + b.lastRawDown;
      acc.usedRawBytes += rawLeg;
      acc.used2xBytes += b.legUsed2xBytes;

      const targetMap = isBackupBindingLeg(b.role, b.clientEmail)
        ? acc.backup
        : acc.primary;
      let m = targetMap.get(acct.id);
      if (m === undefined) {
        m = {
          accountId: acct.id,
          accountKey: acct.accountKey,
          displayName: acct.displayName,
          status: acct.status,
          isCurrentlyStreaming: acct.isCurrentlyStreaming,
          nodeCodes: new Set(),
          ports: new Set(),
        };
        targetMap.set(acct.id, m);
      }
      m.nodeCodes.add(b.nodeCode);
      m.ports.add(b.inboundPort);

      // Region mismatch check (e.g. xjp1:10008 remark "台湾" routed to "马来西亚" exit!)
      const matchedExit = exitByKeyLower.get(effKey);
      if (matchedExit !== undefined) {
        const expectedRegion =
          detectRegionTag(b.inboundRemark) ??
          detectRegionTag(b.clientComment) ??
          detectRegionTag(acct.displayName);
        const actualRegion =
          matchedExit.geo_country_code?.trim().toUpperCase() ??
          detectRegionTag(matchedExit.region) ??
          detectRegionTag(matchedExit.label);
        if (
          expectedRegion !== null &&
          actualRegion !== null &&
          expectedRegion !== actualRegion
        ) {
          const actualGeoLabel =
            formatGeoLocationSummary(
              matchedExit.geo_country,
              matchedExit.geo_region,
              matchedExit.geo_city,
            ) ??
            matchedExit.region ??
            actualRegion;
          driftWarnings.push({
            kind: "region_remark_mismatch",
            severity: "warn",
            nodeId: b.nodeId,
            nodeCode: b.nodeCode,
            bindingId: b.id,
            accountId: acct.id,
            accountDisplayName: acct.displayName,
            inboundPort: b.inboundPort,
            outboundTag: b.outboundTag ?? undefined,
            currentExitKey: matchedExit.exit_key,
            message: `地区错配预警：账户「${acct.displayName}」(${b.nodeCode}:${b.inboundPort}) 备注为 ${expectedRegion}，但当前 Xray 出站实际指向「${matchedExit.label}」(${actualGeoLabel})`,
          });
        }
      }
    }
  }

  const primaryAccountsByEgressIp = new Map<
    string,
    Map<number, string>
  >();
  for (const ex of exits) {
    const effIp = resolveEffectiveExitEgressIp(ex);
    if (!effIp) continue;
    const usage =
      usageByExitKey.get(ex.exit_key.toLowerCase()) ??
      usageByExitKey.get(ex.connect_host.toLowerCase());
    if (!usage || usage.primary.size === 0) continue;
    let map = primaryAccountsByEgressIp.get(effIp);
    if (!map) {
      map = new Map();
      primaryAccountsByEgressIp.set(effIp, map);
    }
    for (const [acctId, info] of usage.primary.entries()) {
      map.set(acctId, info.displayName);
    }
  }

  const exitViewsByHostId = new Map<number, ResidentialExitPoolItemView[]>();
  const verifiedEgressByExit = new Map<number, { ip: string; at: string }>();
  const egressEvents = database.prepare(
    `SELECT CAST(json_extract(details_json, '$.exitId') AS INTEGER) AS exit_id,
            json_extract(details_json, '$.detectedIp') AS ip, MAX(created_at) AS created_at
     FROM traffic_control_events WHERE event_type = 'residential_exit_ip_detected'
     GROUP BY exit_id, ip ORDER BY created_at ASC`,
  ).all() as { exit_id: number; ip: string | null; created_at: string }[];
  for (const observation of egressEvents) {
    const ip = canonicalRouterIp(observation.ip);
    if (ip !== null && Number.isSafeInteger(observation.exit_id)) {
      verifiedEgressByExit.set(observation.exit_id, { ip, at: observation.created_at });
    }
  }
  const allExitViews: ResidentialExitPoolItemView[] = [];

  for (const ex of exits) {
    const keyLower = ex.exit_key.toLowerCase();
    const usage =
      usageByExitKey.get(keyLower) ??
      (exits.filter(
        (other) =>
          other.exit_class === "proxy" &&
          other.connect_host.toLowerCase() === ex.connect_host.toLowerCase(),
      ).length === 1
        ? usageByExitKey.get(ex.connect_host.toLowerCase())
        : undefined);
    const parentHost = ex.host_id !== null ? hostById.get(ex.host_id) : undefined;
    const primaryList: ResidentialExitAccountMountSummary[] = usage
      ? Array.from(usage.primary.values()).map((p) => ({
          accountId: p.accountId,
          accountKey: p.accountKey,
          displayName: p.displayName,
          status: p.status,
          isCurrentlyStreaming: p.isCurrentlyStreaming,
          nodeCodes: Array.from(p.nodeCodes),
          ports: Array.from(p.ports),
        }))
      : [];
    const backupList: ResidentialExitAccountMountSummary[] = usage
      ? Array.from(usage.backup.values()).map((p) => ({
          accountId: p.accountId,
          accountKey: p.accountKey,
          displayName: p.displayName,
          status: p.status,
          isCurrentlyStreaming: p.isCurrentlyStreaming,
          nodeCodes: Array.from(p.nodeCodes),
          ports: Array.from(p.ports),
        }))
      : [];

    const effEgressIp = resolveEffectiveExitEgressIp(ex);
    const egressOccupiers = effEgressIp
      ? primaryAccountsByEgressIp.get(effEgressIp)
      : undefined;

    const upstreamExpiresAt = earliestUpstreamExpiry(ex.upstream_expires_at, parentHost?.upstream_expires_at ?? null);
    let isAssignable = true;
    let unassignableReason: string | null = null;
    if (upstreamUnavailable(upstreamExpiresAt, nowMs)) {
      isAssignable = false;
      unassignableReason = "上游到期，禁止新分配";
    } else if (ex.exit_class === "wg_carrier") {
      isAssignable = false;
      unassignableReason = "WG 软路由专网载体";
    } else if (ex.purity_status === "polluted_disabled") {
      isAssignable = false;
      unassignableReason = ex.purity_note || "定位污染已禁用";
    } else if (ex.allocation_mode === "exclusive" && primaryList.length >= 1) {
      isAssignable = false;
      unassignableReason = `独享已占 (${primaryList[0]!.displayName})`;
    } else if (
      ex.allocation_mode === "exclusive" &&
      egressOccupiers !== undefined &&
      egressOccupiers.size >= 1
    ) {
      const firstOccupier = Array.from(egressOccupiers.values())[0]!;
      isAssignable = false;
      unassignableReason = `同真实IP独享已占 (${firstOccupier})`;
    } else if (
      ex.allocation_mode === "shared" &&
      primaryList.length >= ex.max_accounts
    ) {
      isAssignable = false;
      unassignableReason = `共享已满 (${primaryList.length}/${ex.max_accounts})`;
    }

    const hasCreds = ex.cred_ciphertext !== null;
    const protoPrefix =
      ex.protocol === "shadowsocks"
        ? "ss2022"
        : ex.protocol === "freedom_redirect"
          ? "wg-udp"
          : ex.protocol;
    const maskedEndpoint = hasCreds
      ? `${protoPrefix}://***@${ex.connect_host}:${ex.connect_port}`
      : `${protoPrefix}://${ex.connect_host}:${ex.connect_port}`;

    const nodeMounts = mountsByExitId.get(ex.id) ?? [];
    const firstMount = nodeMounts[0];
    const geoCc = ex.geo_country_code?.trim().toUpperCase() || null;
    const configuredCc = detectRegionTag(ex.region) ?? detectRegionTag(ex.label);
    if (geoCc !== null && configuredCc !== null && geoCc !== configuredCc) {
      const suggestedRegion =
        formatGeoLocationSummary(ex.geo_country, ex.geo_region, ex.geo_city) ??
        geoCc;
      const asnSummary = [ex.asn_number, ex.asn_org ?? ex.isp]
        .filter(Boolean)
        .join(" · ");
      driftWarnings.push({
        kind: "geo_country_mismatch",
        severity: "warn",
        nodeId: firstMount?.nodeId ?? 0,
        nodeCode: firstMount?.nodeCode ?? "-",
        exitId: ex.id,
        suggestedRegion,
        currentExitKey: ex.exit_key,
        message: `BGP 归属国家偏差：出口「${ex.label}」(${ex.egress_ip ?? ex.connect_host}) 标注为 ${configuredCc}，但实测 IP 归属地为「${suggestedRegion}」${asnSummary ? ` (${asnSummary})` : ""}`,
      });
    }
    if (
      ex.exit_class === "proxy" &&
      ex.ip_usage_type === "hosting_dc" &&
      ex.purity_status !== "polluted_disabled"
    ) {
      const asnSummary = [ex.asn_number, ex.asn_org ?? ex.isp]
        .filter(Boolean)
        .join(" · ");
      driftWarnings.push({
        kind: "hosting_datacenter_ip",
        severity: "warn",
        nodeId: firstMount?.nodeId ?? 0,
        nodeCode: firstMount?.nodeCode ?? "-",
        exitId: ex.id,
        currentExitKey: ex.exit_key,
        message: `非原生家宽识别：出口「${ex.label}」(${ex.egress_ip ?? ex.connect_host}) 识别为机房/云商 Hosting IP${asnSummary ? ` (${asnSummary})` : ""}，TikTok/电商直播慎作主线`,
      });
    }

    const view: ResidentialExitPoolItemView = {
      id: ex.id,
      exitKey: ex.exit_key,
      hostId: ex.host_id,
      hostLabel: parentHost?.label ?? null,
      label: ex.label,
      region: ex.region ?? parentHost?.region ?? null,
      isp: ex.isp ?? parentHost?.isp ?? null,
      exitClass: ex.exit_class,
      protocol: ex.protocol,
      connectHost: ex.connect_host,
      connectPort: ex.connect_port,
      egressIp: ex.egress_ip,
      egressEvidenceAt: (() => {
        const evidence = verifiedEgressByExit.get(ex.id);
        return evidence && evidence.ip === canonicalRouterIp(ex.egress_ip) &&
          Date.parse(evidence.at) >= Date.parse(ex.updated_at) ? evidence.at : null;
      })(),
      cipherOrFlow: ex.cipher_or_flow,
      hasCredentials: hasCreds,
      maskedEndpoint,
      allocationMode: ex.allocation_mode,
      maxAccounts: ex.max_accounts,
      purityStatus: ex.purity_status,
      purityNote: ex.purity_note,
      healthStatus: ex.health_status,
      consecutiveFailures: ex.consecutive_failures,
      lastLatencyMs: ex.last_latency_ms,
      lastProbeNodeCode: ex.last_probe_node_code,
      lastProbeMode: ex.last_probe_mode,
      lastProbeError: ex.last_probe_error,
      lastProbedAt: ex.last_probed_at,
      asnNumber: ex.asn_number,
      asnName: ex.asn_name,
      asnOrg: ex.asn_org,
      geoCountryCode: ex.geo_country_code,
      geoCountry: ex.geo_country,
      geoRegion: ex.geo_region,
      geoCity: ex.geo_city,
      ipUsageType: ex.ip_usage_type ?? "unknown",
      isProxyFlagged: ex.is_proxy_flagged === 1,
      ipIntelCheckedAt: ex.ip_intel_checked_at,
      upstreamExpiresAt,
      note: ex.note,
      activePrimaryAccounts: primaryList,
      activeBackupAccounts: backupList,
      nodeMounts,
      monthlyUsed2xBytes: usage?.used2xBytes ?? 0,
      monthlyUsedRawBytes: usage?.usedRawBytes ?? 0,
      isAssignable,
      unassignableReason,
      updatedAt: ex.updated_at,
    };
    allExitViews.push(view);
    if (ex.host_id !== null) {
      const hList = exitViewsByHostId.get(ex.host_id) ?? [];
      hList.push(view);
      exitViewsByHostId.set(ex.host_id, hList);
    }
  }

  const hostViews: ResidentialExitHostView[] = hosts.map((h) => {
    const childExits = exitViewsByHostId.get(h.id) ?? [];
    const total2x = childExits.reduce((sum, c) => sum + c.monthlyUsed2xBytes, 0);
    const totalRaw = childExits.reduce((sum, c) => sum + c.monthlyUsedRawBytes, 0);
    const activeCustomersCount = childExits.reduce(
      (sum, c) => sum + c.activePrimaryAccounts.length,
      0,
    );
    let daysUntilExpiry: number | null = null;
    if (h.upstream_expires_at) {
      const expMs = Date.parse(h.upstream_expires_at);
      if (Number.isFinite(expMs)) {
        daysUntilExpiry = Math.ceil((expMs - nowMs) / DAY_MS);
      }
    }
    const createdAgeDays = (nowMs - Date.parse(h.created_at)) / DAY_MS;
    return {
      id: h.id,
      hostKey: h.host_key,
      label: h.label,
      region: h.region,
      isp: h.isp,
      primaryIp: h.primary_ip,
      sourceType: h.source_type,
      monthlyCapBytes: h.monthly_cap_bytes,
      monthlyUsed2xBytes: total2x,
      monthlyUsedRawBytes: totalRaw,
      billingResetDay: h.billing_reset_day,
      vendorName: h.vendor_name,
      monthlyCostNote: h.monthly_cost_note,
      upstreamExpiresAt: h.upstream_expires_at,
      daysUntilExpiry,
      isExpiringSoonWithActiveUsers:
        daysUntilExpiry !== null && daysUntilExpiry <= 7 && activeCustomersCount > 0,
      isIdleCandidate:
        childExits.length > 0 && activeCustomersCount === 0 && createdAgeDays >= 7,
      note: h.note,
      exits: childExits,
      updatedAt: h.updated_at,
    };
  });

  return {
    hosts: hostViews,
    exits: allExitViews,
    driftWarnings,
  };
}

export async function extractResidentialExitsFromNodes(
  options: {
    readonly database: DatabaseConnection;
    readonly encKeyring: TokenHmacKeyring;
    readonly xuiClient: XuiClient;
    readonly ipIntelLookup?: IpIntelBatchLookup;
    readonly allowLocalLoopback?: boolean;
    readonly now?: () => Date;
  },
  adminUserId: number,
): Promise<{
  readonly extractedExits: number;
  readonly extractedHosts: number;
  readonly updatedMounts: number;
  readonly invalidOutboundWarnings: readonly string[];
  readonly overview: ResidentialExitPoolOverview;
}> {
  if (options.xuiClient.getXrayTemplate === undefined) {
    throw new TrafficControlDomainError(409, "xray_template_not_supported");
  }
  const allowLoopback = options.allowLocalLoopback === true;
  const nowDate = options.now ? options.now() : new Date();
  const nowIso = nowDate.toISOString();

  const existingNotes = new Map<
    string,
    { label: string; region: string | null; exitIp: string | null }
  >();
  for (const r of options.database
    .prepare("SELECT exit_key, label, region, exit_ip FROM xui_exit_notes")
    .all() as Array<{
    readonly exit_key: string;
    readonly label: string;
    readonly region: string | null;
    readonly exit_ip: string | null;
  }>) {
    existingNotes.set(r.exit_key.trim().toLowerCase(), {
      label: r.label.trim(),
      region: r.region,
      exitIp: r.exit_ip,
    });
  }

  const nodes = options.database
    .prepare("SELECT * FROM xui_nodes WHERE is_enabled = 1 ORDER BY id ASC")
    .all() as Array<Record<string, unknown> & { id: number; code: string }>;

  interface DiscoveredOutboundItem {
    readonly nodeId: number;
    readonly nodeCode: string;
    readonly outboundTag: string;
    readonly exitKey: string;
    readonly exitClass: ResidentialExitClass;
    readonly protocol: ResidentialExitProtocol;
    readonly connectHost: string;
    readonly connectPort: number;
    readonly cipherOrFlow: string | null;
    readonly creds: StoredExitCredentials | null;
  }

  const rawDiscovered: Array<
    Omit<DiscoveredOutboundItem, "exitKey"> & {
      readonly forceWgKey: boolean;
      readonly forceWgProxyKey?: boolean;
    }
  > = [];
  const globalPortsByHost = new Map<string, Set<number>>();
  const invalidOutboundWarnings: string[] = [];

  for (const node of nodes) {
    const auth = __trafficInternal.decryptNodeAuth(
      node as never,
      options.encKeyring,
    );
    const snap = await options.xuiClient.getXrayTemplate(auth);
    if (snap === null) continue;
    const topo = parseXrayResidentialTopology(snap.xraySettingJson);
    setCachedNodeExitGroups(options.database, node.id, topo.exitGroups);

    let root: Record<string, unknown> = {};
    try {
      root = JSON.parse(snap.xraySettingJson) as Record<string, unknown>;
    } catch {
      continue;
    }
    const outbounds = Array.isArray(root.outbounds) ? root.outbounds : [];

    for (const entry of outbounds) {
      if (typeof entry !== "object" || entry === null || Array.isArray(entry)) continue;
      const ob = entry as Record<string, unknown>;
      const tag = typeof ob.tag === "string" ? ob.tag.trim() : "";
      const proto = typeof ob.protocol === "string" ? ob.protocol.trim().toLowerCase() : "";
      if (!tag || tag.toLowerCase() === "api" || proto === "blackhole" || tag.toLowerCase() === "blocked") {
        continue;
      }
      const st =
        typeof ob.settings === "object" && ob.settings !== null
          ? (ob.settings as Record<string, unknown>)
          : {};
      const redirect = typeof st.redirect === "string" ? st.redirect.trim() : "";
      if ((proto === "freedom" && redirect.length === 0) || tag.toLowerCase() === "direct") {
        continue;
      }

      if (proto === "freedom" && redirect.length > 0) {
        const lastColon = redirect.lastIndexOf(":");
        const host = (lastColon > 0 ? redirect.slice(0, lastColon).trim() : redirect).replace(/^\[|\]$/g, "");
        const port = lastColon > 0 ? Number.parseInt(redirect.slice(lastColon + 1), 10) : 51820;
        if (!isStrictValidHostOrIp(host, allowLoopback) || !(port >= 1 && port <= 65535)) {
          invalidOutboundWarnings.push(`${node.code} (${tag}): 非法重定向地址 ${redirect}`);
          continue;
        }
        rawDiscovered.push({
          nodeId: node.id,
          nodeCode: node.code,
          outboundTag: tag,
          forceWgKey: true,
          exitClass: "wg_carrier",
          protocol: "freedom_redirect",
          connectHost: host,
          connectPort: port,
          cipherOrFlow: null,
          creds: null,
        });
        continue;
      }

      if (proto === "wireguard") {
        const peers = Array.isArray(st.peers) ? st.peers : [];
        const p0 = peers[0] as Record<string, unknown> | undefined;
        const ep = typeof p0?.endpoint === "string" ? p0.endpoint.trim() : "";
        const lastColon = ep.lastIndexOf(":");
        const host = lastColon > 0 ? ep.slice(0, lastColon).trim() : ep;
        const port = lastColon > 0 ? Number.parseInt(ep.slice(lastColon + 1), 10) : 51820;
        if (!isStrictValidHostOrIp(host, allowLoopback)) continue;
        const wgSecretKey =
          typeof st.secretKey === "string" && st.secretKey.trim().length > 0
            ? st.secretKey.trim()
            : undefined;
        const wgPublicKey =
          typeof p0?.publicKey === "string" && p0.publicKey.trim().length > 0
            ? p0.publicKey.trim()
            : undefined;
        const wgAddress = Array.isArray(st.address)
          ? st.address.filter((a): a is string => typeof a === "string")
          : undefined;
        const wgMtu =
          typeof st.mtu === "number" && Number.isSafeInteger(st.mtu)
            ? st.mtu
            : undefined;
        const wgReserved =
          Array.isArray(st.reserved) &&
          st.reserved.length === 3 &&
          st.reserved.every((n) => typeof n === "number")
            ? (st.reserved as number[])
            : undefined;
        rawDiscovered.push({
          nodeId: node.id,
          nodeCode: node.code,
          outboundTag: tag,
          forceWgKey: false,
          forceWgProxyKey: true,
          exitClass: "proxy",
          protocol: "wireguard",
          connectHost: host,
          connectPort: port,
          cipherOrFlow: wgMtu !== undefined ? `mtu=${wgMtu}` : null,
          creds:
            wgSecretKey && wgPublicKey
              ? {
                  wgSecretKey,
                  wgPublicKey,
                  ...(wgAddress && wgAddress.length > 0 ? { wgAddress } : {}),
                  ...(wgMtu !== undefined ? { wgMtu } : {}),
                  ...(wgReserved !== undefined ? { wgReserved } : {}),
                }
              : null,
        });
        continue;
      }

      if (proto === "socks" || proto === "shadowsocks") {
        const servers = Array.isArray(st.servers) ? st.servers : [];
        const s0 = servers[0] as Record<string, unknown> | undefined;
        const host = typeof s0?.address === "string" ? s0.address.trim() : "";
        const port = typeof s0?.port === "number" ? s0.port : 0;
        if (!isStrictValidHostOrIp(host, allowLoopback) || !(port >= 1 && port <= 65535)) {
          invalidOutboundWarnings.push(
            `${node.code} (${tag}): 非法或不可用出口地址 ${host}:${port}（已跳过入库）`,
          );
          continue;
        }
        let portSet = globalPortsByHost.get(host.toLowerCase());
        if (!portSet) {
          portSet = new Set();
          globalPortsByHost.set(host.toLowerCase(), portSet);
        }
        portSet.add(port);
        let creds: StoredExitCredentials | null = null;
        let cipher: string | null = null;
        if (proto === "socks") {
          const users = Array.isArray(s0?.users) ? s0.users : [];
          const u0 = users[0] as Record<string, unknown> | undefined;
          if (u0 && typeof u0.user === "string") {
            creds = {
              username: u0.user,
              password: typeof u0.pass === "string" ? u0.pass : "",
            };
          }
        } else {
          cipher = typeof s0?.method === "string" ? s0.method : "2022-blake3-aes-128-gcm";
          if (typeof s0?.password === "string" && s0.password.length > 0) {
            creds = { password: s0.password };
          }
        }
        rawDiscovered.push({
          nodeId: node.id,
          nodeCode: node.code,
          outboundTag: tag,
          forceWgKey: false,
          exitClass: "proxy",
          protocol: proto,
          connectHost: host,
          connectPort: port,
          cipherOrFlow: cipher,
          creds,
        });
        continue;
      }

      if (proto === "vless") {
        const vnext = Array.isArray(st.vnext) ? st.vnext : [];
        const v0 = vnext[0] as Record<string, unknown> | undefined;
        const host = typeof v0?.address === "string" ? v0.address.trim() : "";
        const port = typeof v0?.port === "number" ? v0.port : 0;
        if (!isStrictValidHostOrIp(host, allowLoopback) || !(port >= 1 && port <= 65535)) {
          invalidOutboundWarnings.push(`${node.code} (${tag}): 非法 VLESS 出站 ${host}:${port}`);
          continue;
        }
        let portSet = globalPortsByHost.get(host.toLowerCase());
        if (!portSet) {
          portSet = new Set();
          globalPortsByHost.set(host.toLowerCase(), portSet);
        }
        portSet.add(port);
        const users = Array.isArray(v0?.users) ? v0.users : [];
        const u0 = users[0] as Record<string, unknown> | undefined;
        const flow = typeof u0?.flow === "string" ? u0.flow : null;
        const streamSettings =
          typeof ob.streamSettings === "object" && ob.streamSettings !== null
            ? (ob.streamSettings as Record<string, unknown>)
            : undefined;
        rawDiscovered.push({
          nodeId: node.id,
          nodeCode: node.code,
          outboundTag: tag,
          forceWgKey: false,
          exitClass: "proxy",
          protocol: "vless",
          connectHost: host,
          connectPort: port,
          cipherOrFlow: flow,
          creds:
            typeof u0?.id === "string"
              ? {
                  uuid: u0.id,
                  ...(streamSettings ? { streamSettings } : {}),
                }
              : null,
        });
      }
    }
  }

  const discovered: DiscoveredOutboundItem[] = rawDiscovered.map((r) => {
    const hostLower = r.connectHost.toLowerCase();
    const multiPort = (globalPortsByHost.get(hostLower)?.size ?? 0) >= 2;
    const exitKey = r.forceWgKey
      ? `${hostLower}:wg`
      : r.forceWgProxyKey
        ? `${hostLower}:wg-proxy`
        : multiPort
          ? `${hostLower}:${r.connectPort}`
          : hostLower;
    return {
      nodeId: r.nodeId,
      nodeCode: r.nodeCode,
      outboundTag: r.outboundTag,
      exitKey,
      exitClass: r.exitClass,
      protocol: r.protocol,
      connectHost: r.connectHost,
      connectPort: r.connectPort,
      cipherOrFlow: r.cipherOrFlow,
      creds: r.creds,
    };
  });

  let extractedHosts = 0;
  let extractedExits = 0;
  let updatedMounts = 0;

  const tx = options.database.transaction(() => {
    const hostIdByPrimaryIp = new Map<string, number>();
    for (const h of options.database
      .prepare("SELECT id, primary_ip FROM residential_exit_hosts WHERE primary_ip IS NOT NULL")
      .all() as Array<{ readonly id: number; readonly primary_ip: string }>) {
      hostIdByPrimaryIp.set(h.primary_ip.trim().toLowerCase(), h.id);
    }

    for (const item of discovered) {
      const hostIpLower = item.connectHost.toLowerCase();
      const note =
        existingNotes.get(item.exitKey) ?? existingNotes.get(hostIpLower);
      let hostId = hostIdByPrimaryIp.get(hostIpLower) ?? null;
      if (hostId === null) {
        const hostKey = `host-${hostIpLower.replace(/[^a-z0-9]+/g, "-")}`;
        const existingHost = options.database
          .prepare("SELECT id FROM residential_exit_hosts WHERE host_key = ?")
          .all(hostKey)[0] as { id: number } | undefined;
        if (existingHost) {
          hostId = existingHost.id;
        } else {
          const hostLabel = note?.region
            ? `${note.region} 家宽母机 (${item.connectHost})`
            : `家宽母机 ${item.connectHost}`;
          const info = options.database
            .prepare(
              `INSERT INTO residential_exit_hosts (
                 host_key, label, region, isp, primary_ip, source_type,
                 monthly_cap_bytes, billing_reset_day, created_at, updated_at
               ) VALUES (?, ?, ?, NULL, ?, 'discovered_legacy', 0, 1, ?, ?)`,
            )
            .run(hostKey, hostLabel, note?.region ?? null, item.connectHost, nowIso, nowIso);
          hostId = Number(info.lastInsertRowid);
          extractedHosts += 1;
        }
        hostIdByPrimaryIp.set(hostIpLower, hostId);
      }

      const existingExit = options.database
        .prepare("SELECT id FROM residential_exits WHERE exit_key = ?")
        .all(item.exitKey)[0] as { id: number } | undefined;

      const encCred =
        item.creds !== null
          ? encryptTrafficSecret(
              JSON.stringify(item.creds),
              "res_exit_cred",
              item.exitKey,
              options.encKeyring,
            )
          : null;

      let exitId: number;
      if (existingExit === undefined) {
        const defaultLabel =
          item.exitClass === "wg_carrier"
            ? note && note.label.length > 0
              ? `${note.label} [WG 软路由隧道]`
              : `WG 直播专网 (${item.connectHost}:${item.connectPort})`
            : note && note.label.length > 0
              ? item.exitKey.includes(":") && !note.label.includes(String(item.connectPort))
                ? `${note.label} (:${item.connectPort})`
                : note.label
              : `家宽出口 ${item.connectHost}:${item.connectPort}`;
        const egressIp =
          note?.exitIp && !note.exitIp.includes(":")
            ? note.exitIp
            : isIP(item.connectHost) !== 0
              ? item.connectHost
              : null;
        const info = options.database
          .prepare(
            `INSERT INTO residential_exits (
               exit_key, host_id, label, region, isp, exit_class, protocol,
               connect_host, connect_port, egress_ip, cipher_or_flow,
               cred_key_version, cred_nonce, cred_ciphertext, cred_tag,
               allocation_mode, max_accounts, purity_status, health_status,
               created_at, updated_at
             ) VALUES (?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'shared', 20, 'clean', 'untested', ?, ?)`,
          )
          .run(
            item.exitKey,
            hostId,
            defaultLabel,
            note?.region ?? null,
            item.exitClass,
            item.protocol,
            item.connectHost,
            item.connectPort,
            egressIp,
            item.cipherOrFlow,
            encCred?.keyVersion ?? null,
            encCred?.nonce ?? null,
            encCred?.ciphertext ?? null,
            encCred?.tag ?? null,
            nowIso,
            nowIso,
          );
        exitId = Number(info.lastInsertRowid);
        extractedExits += 1;
        if (item.exitClass !== "wg_carrier") {
          syncExitNoteMirror(options.database, {
            exitKey: item.exitKey,
            label: defaultLabel,
            region: note?.region ?? null,
            egressIp,
            connectHost: item.connectHost,
            nowIso,
          });
        }
      } else {
        exitId = existingExit.id;
        if (encCred !== null) {
          options.database
            .prepare(
              `UPDATE residential_exits
               SET cred_key_version = COALESCE(cred_key_version, ?),
                   cred_nonce = COALESCE(cred_nonce, ?),
                   cred_ciphertext = COALESCE(cred_ciphertext, ?),
                   cred_tag = COALESCE(cred_tag, ?),
                   host_id = COALESCE(host_id, ?)
               WHERE id = ?`,
            )
            .run(
              encCred.keyVersion,
              encCred.nonce,
              encCred.ciphertext,
              encCred.tag,
              hostId,
              exitId,
            );
        }
      }

      options.database
        .prepare(
          `INSERT INTO residential_exit_node_mounts (
             exit_id, node_id, outbound_tag, sync_status, desired_action, last_synced_at, created_at, updated_at
           ) VALUES (?, ?, ?, 'synced', 'upsert', ?, ?, ?)
           ON CONFLICT(exit_id, node_id, outbound_tag) DO UPDATE SET
             sync_status = 'synced',
             last_synced_at = excluded.last_synced_at,
             updated_at = excluded.updated_at`,
        )
        .run(exitId, item.nodeId, item.outboundTag, nowIso, nowIso, nowIso);
      updatedMounts += 1;
    }

    recordTrafficEvent(options.database, {
      eventType: "residential_exits_extracted",
      actorAdminId: adminUserId,
      summary: `Extracted ${extractedExits} residential exit(s) across ${extractedHosts} host(s) (${updatedMounts} relay mount(s))`,
      details: {
        extractedExits,
        extractedHosts,
        updatedMounts,
        invalidWarningsCount: invalidOutboundWarnings.length,
      },
      createdAt: nowIso,
    });
  });
  tx();

  const enriched = await inspectResidentialExitsIpIntel(
    options,
    { probeSocksEgress: false },
    null,
  );

  return {
    extractedExits,
    extractedHosts,
    updatedMounts,
    invalidOutboundWarnings,
    overview: enriched.overview,
  };
}

function validateWireguardBase64Key(rawKey: string, fieldLabel: string): string {
  const trimmed = rawKey.trim();
  if (!/^[A-Za-z0-9+/]{42,44}={0,2}$/.test(trimmed)) {
    throw new TrafficControlDomainError(
      400,
      "invalid_wireguard_key",
      `非法 WireGuard ${fieldLabel}（需为 32 字节 Base64 密钥）`,
    );
  }
  const buf = Buffer.from(trimmed, "base64");
  if (buf.length !== 32) {
    throw new TrafficControlDomainError(
      400,
      "invalid_wireguard_key",
      `WireGuard ${fieldLabel} 长度必须为 32 字节（当前 ${buf.length} 字节）`,
    );
  }
  return trimmed;
}

function buildVlessTlsStreamSettings(params: {
  readonly serverName: string;
  readonly certLines: readonly string[];
}): Record<string, unknown> {
  const cleanLines = params.certLines
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
  if (
    cleanLines.length < 2 ||
    !cleanLines[0]!.includes("BEGIN CERTIFICATE") ||
    !cleanLines[cleanLines.length - 1]!.includes("END CERTIFICATE")
  ) {
    throw new TrafficControlDomainError(
      400,
      "invalid_vless_tls_certificate",
      "VLESS+TLS 导入包缺少有效的自签证书链",
    );
  }
  return {
    network: "tcp",
    security: "tls",
    tlsSettings: {
      serverName: params.serverName.trim() || "cdn.cloudflare-static.net",
      fingerprint: "chrome",
      certificates: [
        {
          certificate: cleanLines,
          usage: "verify",
        },
      ],
    },
  };
}

export function collectEnabledRelayWhitelistIps(
  database: DatabaseConnection,
): string[] {
  const rows = database
    .prepare(
      "SELECT relay_ip, public_host FROM xui_nodes WHERE is_enabled = 1 ORDER BY id ASC",
    )
    .all() as Array<{
    readonly relay_ip: string | null;
    readonly public_host: string | null;
  }>;
  const ips: string[] = [];
  for (const r of rows) {
    for (const cand of [r.relay_ip, r.public_host]) {
      const ip = (cand ?? "").trim();
      if (isIP(ip) === 4 && !isBlockedAddress(ip) && !ips.includes(ip)) {
        ips.push(ip);
      }
    }
  }
  return ips;
}

export function generateResidentialInitScript(params: {
  readonly labelPrefix?: string | null;
  readonly region?: string | null;
  readonly isp?: string | null;
  readonly startPort?: number;
  readonly endPort?: number;
  readonly enableWireguardLive?: boolean;
  readonly wgPort?: number;
  readonly whitelistIps?: string | null;
  readonly authoritativeRegion?: string | null;
  readonly enforceManagementJump?: boolean;
  readonly approvedManagementJump?: PinnedGlobalManagementJump | null;
  readonly backupApprovedManagementJump?: PinnedGlobalManagementJump | null;
  readonly managementWhitelist?: HostManagementJumpWhitelistProof | null;
  readonly backupManagementWhitelist?: HostManagementJumpWhitelistProof | null;
  readonly candidateJump?: CandidateManagementJumpRoute | null;
  readonly hostId?: number;
  readonly allowLocalLoopback?: boolean;
}): {
  readonly script: string;
  readonly summary: string;
  readonly managementAccess?: {
    readonly mode: "direct_taiwan" | "authorized_management_http_proxy" | "external_jump_enforced";
    readonly selectedJumpRole?: "primary" | "backup" | null;
    readonly requiresJump: boolean;
    readonly externalConstraint: ResidentialExternalJumpConstraint | null;
  };
} {
  let enforcedAccess: ReturnType<typeof resolveResidentialManagementAccess> | undefined;
  if (params.enforceManagementJump === true) {
    enforcedAccess = resolveResidentialManagementAccess(
      {
        hostId: params.hostId ?? 1,
        carrierExitId: 1,
        egressIp: "198.51.100.1",
        authoritativeRegion: params.authoritativeRegion ?? null,
        managementBaseUrl: params.allowLocalLoopback
          ? "http://127.0.0.1:2053"
          : "https://management.invalid",
        managementApiToken: "policy-check-placeholder",
        ...(params.managementWhitelist ? { managementWhitelist: params.managementWhitelist } : {}),
        ...(params.backupManagementWhitelist ? { backupManagementWhitelist: params.backupManagementWhitelist } : {}),
        approvedSlots: [],
      },
      {
        forExecution: false,
        approvedManagementJump: params.approvedManagementJump,
        backupApprovedManagementJump: params.backupApprovedManagementJump,
        candidateJump: params.candidateJump,
        allowLocalLoopback: params.allowLocalLoopback === true,
      },
    );
  }
  const startPort =
    typeof params.startPort === "number" &&
    Number.isSafeInteger(params.startPort) &&
    params.startPort >= 1024 &&
    params.startPort <= 65000 &&
    params.startPort !== 20001
      ? params.startPort
      : 26001;
  const endPort =
    typeof params.endPort === "number" &&
    Number.isSafeInteger(params.endPort) &&
    params.endPort >= startPort &&
    params.endPort <= 65535
      ? params.endPort
      : Math.min(startPort + 49, 65535);
  const enableWg = params.enableWireguardLive === true;
  const wgPort =
    typeof params.wgPort === "number" &&
    Number.isSafeInteger(params.wgPort) &&
    params.wgPort >= 1024 &&
    params.wgPort <= 65535 &&
    params.wgPort !== 20001
      ? params.wgPort
      : 51820;
  const cleanWhitelistIps = Array.from(
    new Set(
      (params.whitelistIps ?? "")
        .split(/[\s,;]+/)
        .map((s) => s.trim())
        .filter((s) => isIP(s) === 4 && !isBlockedAddress(s)),
    ),
  );
  const safeRegion = (params.region ?? "").trim().replace(/["`$\\]/g, "").slice(0, 40);
  const safeIsp = (params.isp ?? "").trim().replace(/["`$\\]/g, "").slice(0, 40);
  const safePrefix = (params.labelPrefix ?? "家宽出口")
    .trim()
    .replace(/["`$\\]/g, "")
    .slice(0, 40);

  const mgmtJumpHeader =
    enforcedAccess && enforcedAccess.requiresJump && enforcedAccess.pinnedJump && enforcedAccess.whitelistProof
      ? `# MANAGEMENT_POLICY=non_tw_single_global_jump_required (deny_to_connect=${enforcedAccess.mode === "external_jump_enforced"}, no_direct_fallback=true, no_ssh_backend=true)\n# PINNED_GLOBAL_JUMP_ID="${enforcedAccess.pinnedJump.jumpId}"\n# MANAGEMENT_WHITELIST_SOURCE="${enforcedAccess.whitelistProof.whitelistSourceId}"\n# MANAGEMENT_WHITELIST_ENTRY="${enforcedAccess.whitelistProof.whitelistEntryId}"\n# MANAGEMENT_VERIFIED_EGRESS_IP="${enforcedAccess.pinnedJump.verifiedEgressIp}"\n`
      : enforcedAccess
        ? `# MANAGEMENT_POLICY=direct_taiwan_authoritative\n`
        : "";
  const script = `#!/usr/bin/env bash
# NSP 家宽母机 / NAT 家宽一次性零常驻初始化脚本 (VLESS+TLS 单口穿 TCP+UDP${enableWg ? " + WireGuard :51820 直播双接口" : ""} · 0 常驻 Agent · 不连官网 · 不动存量服务)
${mgmtJumpHeader}set -euo pipefail

START_PORT=${startPort}
END_PORT=${endPort}
ENABLE_WG_LIVE=${enableWg ? "1" : "0"}
WG_PORT=${wgPort}
WHITELIST_IPS="${cleanWhitelistIps.join(" ")}"
LABEL_PREFIX="${safePrefix}"
REGION_HINT="${safeRegion}"
ISP_HINT="${safeIsp}"
CONF_DIR="/usr/local/etc/nsp-exit-xray"
XRAY_BIN="/usr/local/bin/nsp-xray"
TLS_SNI="cdn.cloudflare-static.net"

if [ "$(id -u)" -ne 0 ]; then
  echo "请使用 root 运行此脚本" >&2
  exit 1
fi

for dep in curl openssl python3; do
  if ! command -v "$dep" >/dev/null 2>&1; then
    if command -v apt-get >/dev/null 2>&1; then
      apt-get update -qq && apt-get install -y -qq curl openssl python3 unzip ca-certificates iptables
      break
    elif command -v yum >/dev/null 2>&1; then
      yum install -y -q curl openssl python3 unzip ca-certificates iptables
      break
    fi
  fi
done

if [ "$ENABLE_WG_LIVE" = "1" ] && ! command -v wg >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq && apt-get install -y -qq wireguard-tools iptables || true
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q wireguard-tools iptables || true
  fi
fi

if [ ! -x "$XRAY_BIN" ]; then
  if [ -x "/usr/local/x-ui/bin/xray-linux-amd64" ]; then
    cp -f /usr/local/x-ui/bin/xray-linux-amd64 "$XRAY_BIN"
    chmod 755 "$XRAY_BIN"
  elif command -v xray >/dev/null 2>&1; then
    cp -f "$(command -v xray)" "$XRAY_BIN"
    chmod 755 "$XRAY_BIN"
  else
    ARCH=$(uname -m)
    case "$ARCH" in
      x86_64|amd64) XARCH="64" ;;
      aarch64|arm64) XARCH="arm64-v8a" ;;
      *) echo "不支持的 CPU 架构: $ARCH" >&2; exit 1 ;;
    esac
    TMPD=$(mktemp -d)
    curl -fsSL -m 60 "https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-\${XARCH}.zip" -o "$TMPD/xray.zip"
    python3 -c "import zipfile; zipfile.ZipFile('$TMPD/xray.zip').extract('xray', '$TMPD')"
    install -m 755 "$TMPD/xray" "$XRAY_BIN"
    rm -rf "$TMPD"
  fi
fi

mkdir -p "$CONF_DIR"

if [ ! -f "$CONF_DIR/tls_cert.pem" ] || [ ! -f "$CONF_DIR/tls_key.pem" ]; then
  cat > "$CONF_DIR/tls.cnf" <<EOF
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no
[dn]
CN = \${TLS_SNI}
[v3_ca]
basicConstraints = critical,CA:TRUE
subjectAltName = DNS:\${TLS_SNI}
EOF
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \\
    -keyout "$CONF_DIR/tls_key.pem" -out "$CONF_DIR/tls_cert.pem" \\
    -days 3650 -nodes -config "$CONF_DIR/tls.cnf" -extensions v3_ca >/dev/null 2>&1
  chmod 600 "$CONF_DIR/tls_key.pem" "$CONF_DIR/tls_cert.pem"
fi

WG_READY=0
WG_SRV_PUB=""
WG_RELAY_PRIV=""
if [ "$ENABLE_WG_LIVE" = "1" ] && command -v wg >/dev/null 2>&1 && command -v wg-quick >/dev/null 2>&1; then
  mkdir -p /etc/wireguard
  sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
  if [ -d /etc/sysctl.d ]; then
    echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/99-nsp-exit-forward.conf || true
  fi
  DEF_IF=$(ip route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
  if [ -n "$DEF_IF" ]; then
    WG_SRV_PRIV=$(wg genkey)
    WG_SRV_PUB=$(printf "%s" "$WG_SRV_PRIV" | wg pubkey)
    WG_RELAY_PRIV=$(wg genkey)
    WG_RELAY_PUB=$(printf "%s" "$WG_RELAY_PRIV" | wg pubkey)
    WG_ROUTER_PRIV=$(wg genkey)
    WG_ROUTER_PUB=$(printf "%s" "$WG_ROUTER_PRIV" | wg pubkey)

    cat > /etc/wireguard/nspwg0.conf <<WGEOF
[Interface]
Address = 10.77.0.1/24
ListenPort = \${WG_PORT}
PrivateKey = \${WG_SRV_PRIV}
MTU = 1256
PostUp = iptables -A FORWARD -i %i -j ACCEPT; iptables -A FORWARD -o %i -j ACCEPT; iptables -t nat -A POSTROUTING -s 10.77.0.0/24 -o \${DEF_IF} -j MASQUERADE; iptables -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
PostDown = iptables -D FORWARD -i %i -j ACCEPT; iptables -D FORWARD -o %i -j ACCEPT; iptables -t nat -D POSTROUTING -s 10.77.0.0/24 -o \${DEF_IF} -j MASQUERADE; iptables -t mangle -D FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu

# Peer 1: Relay Xray User-Space WireGuard (-wg 单线直播)
[Peer]
PublicKey = \${WG_RELAY_PUB}
AllowedIPs = 10.77.0.2/32

# Peer 2: OpenWrt Soft-Router WireGuard (-live 软路由专网直播)
[Peer]
PublicKey = \${WG_ROUTER_PUB}
AllowedIPs = 10.77.0.3/32
WGEOF
    chmod 600 /etc/wireguard/nspwg0.conf
    if systemctl enable --now wg-quick@nspwg0 >/dev/null 2>&1 || (wg-quick down nspwg0 >/dev/null 2>&1 || true; wg-quick up nspwg0 >/dev/null 2>&1); then
      WG_READY=1
      cat > "$CONF_DIR/router_wg_client.conf" <<RTEOF
[Interface]
PrivateKey = \${WG_ROUTER_PRIV}
Address = 10.77.0.3/32
DNS = 1.1.1.1
MTU = 1256

[Peer]
PublicKey = \${WG_SRV_PUB}
Endpoint = 127.0.0.1:\${WG_PORT}
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
RTEOF
      chmod 600 "$CONF_DIR/router_wg_client.conf"
    else
      echo "[提示] 当前内核不支持 WireGuard (如 OpenVZ/LXC 容器)，已自动降级为纯 VLESS+TLS 单口满血 TCP+UDP 模式" >&2
    fi
  fi
fi

python3 - "$START_PORT" "$END_PORT" "$LABEL_PREFIX" "$REGION_HINT" "$ISP_HINT" "$CONF_DIR" "$TLS_SNI" "$WG_READY" "$WG_PORT" "$WG_SRV_PUB" "$WG_RELAY_PRIV" <<'PY'
import base64, json, os, re, subprocess, sys, uuid

start_port, end_port = int(sys.argv[1]), int(sys.argv[2])
label_prefix, region_hint, isp_hint, conf_dir = sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6]
tls_sni = sys.argv[7]
wg_ready = sys.argv[8] == "1"
wg_port = int(sys.argv[9])
wg_srv_pub, wg_relay_priv = sys.argv[10], sys.argv[11]

def is_private_ipv4(ip):
    parts = [int(x) for x in ip.split(".")]
    return (
        parts[0] == 10 or
        parts[0] == 127 or
        (parts[0] == 172 and 16 <= parts[1] <= 31) or
        (parts[0] == 192 and parts[1] == 168) or
        (parts[0] == 100 and 64 <= parts[1] <= 127)
    )

raw_ips = subprocess.check_output(
    "ip -4 -o addr show scope global | awk '{print $4}' | cut -d/ -f1",
    shell=True, text=True
).splitlines()
seen = []
for ip in raw_ips:
    ip = ip.strip()
    if ip and ip not in seen:
        seen.append(ip)

public_nic_ips = [ip for ip in seen if not is_private_ipv4(ip)]

used_ports = {20001, wg_port}
ss_out = subprocess.check_output("ss -tulpnH 2>/dev/null || true", shell=True, text=True)
for m in re.finditer(r":(\\d+)\\s", ss_out):
    used_ports.add(int(m.group(1)))

def alloc_port(cur):
    while cur <= end_port:
        if cur not in used_ports:
            used_ports.add(cur)
            return cur
        cur += 1
    raise SystemExit(f"端口段 {start_port}-{end_port} 已无空闲端口")

def probe_trace(bind_ip=None):
    cmd = ["curl", "-4", "-fsS", "-m", "6", "https://1.1.1.1/cdn-cgi/trace"]
    if bind_ip:
        cmd[1:1] = ["--interface", bind_ip]
    try:
        out = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, text=True)
        kv = dict(l.split("=", 1) for l in out.splitlines() if "=" in l)
        return kv.get("ip", "").strip(), kv.get("loc", "").strip()
    except Exception:
        return "", ""

cert_path = os.path.join(conf_dir, "tls_cert.pem")
key_path = os.path.join(conf_dir, "tls_key.pem")
cert_lines = [l.strip() for l in open(cert_path, encoding="utf-8").read().splitlines() if l.strip()]

slots = []
next_port = start_port

if len(public_nic_ips) == 0:
    egress_ip, loc = probe_trace(None)
    if not egress_ip:
        raise SystemExit("NAT 出口探测 https://1.1.1.1/cdn-cgi/trace 失败，请检查机器出网连通性")
    port = alloc_port(next_port)
    slots.append({
        "connectHost": egress_ip,
        "connectPort": port,
        "sendThrough": None,
        "egressIp": egress_ip,
        "loc": loc,
        "uuid": str(uuid.uuid4()),
    })
else:
    for lip in public_nic_ips:
        egress_ip, loc = probe_trace(lip)
        if not egress_ip:
            print(f"[跳过] 网卡副 IP {lip} 出网拨测未通过，已自动跳过避免死端口", file=sys.stderr)
            continue
        port = alloc_port(next_port)
        slots.append({
            "connectHost": lip,
            "connectPort": port,
            "sendThrough": lip,
            "egressIp": egress_ip,
            "loc": loc,
            "uuid": str(uuid.uuid4()),
        })

if not slots:
    raise SystemExit("未检测到任何可正常出网的 IP")

inbounds = []
outbounds = []
rules = []
allocated_ports = []
for idx, s in enumerate(slots, 1):
    in_tag = f"in-vless-tls-{s['connectPort']}"
    out_tag = f"out-ip-{idx}"
    allocated_ports.append(str(s["connectPort"]))
    inbounds.append({
        "tag": in_tag,
        "listen": "0.0.0.0",
        "port": s["connectPort"],
        "protocol": "vless",
        "settings": {
            "clients": [{"id": s["uuid"]}],
            "decryption": "none",
        },
        "streamSettings": {
            "network": "tcp",
            "security": "tls",
            "tlsSettings": {
                "certificates": [{"certificateFile": cert_path, "keyFile": key_path}],
            },
        },
    })
    ob = {"tag": out_tag, "protocol": "freedom", "settings": {}}
    if s["sendThrough"]:
        ob["sendThrough"] = s["sendThrough"]
    outbounds.append(ob)
    rules.append({"type": "field", "inboundTag": [in_tag], "outboundTag": out_tag})

xray_cfg = {
    "log": {"loglevel": "warning"},
    "inbounds": inbounds,
    "outbounds": outbounds,
    "routing": {"domainStrategy": "AsIs", "rules": rules},
}
cfg_path = os.path.join(conf_dir, "config.json")
with open(cfg_path, "w", encoding="utf-8") as f:
    json.dump(xray_cfg, f, indent=2)
os.chmod(cfg_path, 0o600)

with open(os.path.join(conf_dir, "allocated_ports.txt"), "w", encoding="utf-8") as f:
    f.write(" ".join(allocated_ports) + "\\n")

exits_payload = [
    {
        "label": f"{label_prefix} #{i} ({s['egressIp']})" if len(slots) > 1 else f"{label_prefix} ({s['egressIp']})",
        "connectHost": s["connectHost"],
        "connectPort": s["connectPort"],
        "egressIp": s["egressIp"],
        "protocol": "vless",
        "uuid": s["uuid"],
        "tlsServerName": tls_sni,
        "tlsCertLines": cert_lines,
    }
    for i, s in enumerate(slots, 1)
]

if wg_ready and wg_srv_pub and wg_relay_priv:
    exits_payload.append({
        "label": f"{label_prefix} [手机 WG 单线直播] ({slots[0]['egressIp']})",
        "connectHost": slots[0]["connectHost"],
        "connectPort": wg_port,
        "egressIp": slots[0]["egressIp"],
        "protocol": "wireguard",
        "exitClass": "proxy",
        "wgSecretKey": wg_relay_priv,
        "wgPublicKey": wg_srv_pub,
        "wgAddress": ["10.77.0.2/32"],
        "wgMtu": 1256,
    })
    exits_payload.append({
        "label": f"{label_prefix} [WG 软路由隧道] ({slots[0]['egressIp']})",
        "connectHost": slots[0]["connectHost"],
        "connectPort": wg_port,
        "egressIp": slots[0]["egressIp"],
        "protocol": "freedom_redirect",
        "exitClass": "wg_carrier",
    })

bundle = {
    "v": 2,
    "hostLabel": f"{label_prefix} ({slots[0]['connectHost']})",
    "primaryIp": slots[0]["connectHost"],
    "region": region_hint or slots[0]["loc"] or None,
    "isp": isp_hint or None,
    "exits": exits_payload,
}
b64 = base64.urlsafe_b64encode(json.dumps(bundle, ensure_ascii=False).encode("utf-8")).decode("ascii").rstrip("=")
with open(os.path.join(conf_dir, "last_import_code.txt"), "w", encoding="utf-8") as f:
    f.write("NSP-EXIT://" + b64 + "\\n")
os.chmod(os.path.join(conf_dir, "last_import_code.txt"), 0o600)
PY

ALLOC_PORTS=$(cat "$CONF_DIR/allocated_ports.txt" 2>/dev/null || echo "$START_PORT")
if [ -n "$WHITELIST_IPS" ] && command -v iptables >/dev/null 2>&1; then
  iptables -N NSP_EXIT_GUARD 2>/dev/null || iptables -F NSP_EXIT_GUARD
  iptables -A NSP_EXIT_GUARD -s 127.0.0.0/8 -j ACCEPT
  for wip in $WHITELIST_IPS; do
    iptables -A NSP_EXIT_GUARD -s "$wip" -j ACCEPT
  done
  iptables -A NSP_EXIT_GUARD -j DROP
  for p in $ALLOC_PORTS; do
    iptables -D INPUT -p tcp --dport "$p" -j NSP_EXIT_GUARD 2>/dev/null || true
    iptables -I INPUT 1 -p tcp --dport "$p" -j NSP_EXIT_GUARD
  done
  if [ "$WG_READY" = "1" ]; then
    iptables -D INPUT -p udp --dport "$WG_PORT" -j NSP_EXIT_GUARD 2>/dev/null || true
    iptables -I INPUT 1 -p udp --dport "$WG_PORT" -j NSP_EXIT_GUARD
  fi
else
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    for p in $ALLOC_PORTS; do ufw allow "\${p}/tcp" >/dev/null 2>&1 || true; done
    if [ "$WG_READY" = "1" ]; then ufw allow "\${WG_PORT}/udp" >/dev/null 2>&1 || true; fi
  fi
fi

cat > /etc/systemd/system/nsp-exit-xray.service <<'UNIT'
[Unit]
Description=NSP Multi-IP Residential Exit Service (VLESS+TLS)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/nsp-xray run -c /usr/local/etc/nsp-exit-xray/config.json
Restart=always
RestartSec=3
LimitNOFILE=65535
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable --now nsp-exit-xray.service
sleep 1
systemctl is-active --quiet nsp-exit-xray.service

echo ""
echo "================================================================"
echo "✅ 家宽出口服务已启动（0 常驻 Agent · VLESS+TLS 单 TCP 口穿满血 TCP+UDP）"
if [ "$WG_READY" = "1" ]; then
  echo "✅ WireGuard 直播专网接口 (:\${WG_PORT}/udp · MTU 1256) 已同步就绪"
  echo "   软路由本地 WG 配置文件已存至: $CONF_DIR/router_wg_client.conf"
fi
if [ -n "$WHITELIST_IPS" ]; then
  echo "🛡️ 中转白名单防火墙已锁定，外网扫描器已拦截 ($WHITELIST_IPS)"
fi
echo "请复制下方整行 NSP-EXIT:// 导入码，粘贴至官网后台「家宽资源池」："
echo "================================================================"
cat "$CONF_DIR/last_import_code.txt"
echo "================================================================"
echo "（若本机为端口映射 NAT 小鸡，请确保起始端口填在 NAT 已映射的 TCP 端口段内）"
`;

  const wgSummary = enableWg ? ` + WG :${wgPort}` : "";
  const wlSummary =
    cleanWhitelistIps.length > 0
      ? ` · 已锁 ${cleanWhitelistIps.length} 个中转白名单 IP`
      : "";
  return {
    script,
    summary: `VLESS+TLS 端口段 ${startPort}-${endPort}${wgSummary}${wlSummary} · 单 TCP 口穿 TCP+UDP`,
    ...(enforcedAccess !== undefined
      ? {
          managementAccess: {
            mode: enforcedAccess.mode,
            selectedJumpRole: enforcedAccess.selectedJumpRole,
            requiresJump: enforcedAccess.requiresJump,
            externalConstraint: enforcedAccess.externalConstraint,
          },
        }
      : {}),
  };
}

interface ParsedBundleExitItem {
  readonly hostLabel: string;
  readonly primaryIp: string;
  readonly sourceType: ResidentialExitSourceType;
  readonly region: string | null;
  readonly isp: string | null;
  readonly label: string;
  readonly exitClass: ResidentialExitClass;
  readonly protocol: ResidentialExitProtocol;
  readonly exitKeySuffix: string | null;
  readonly connectHost: string;
  readonly connectPort: number;
  readonly egressIp: string | null;
  readonly cipherOrFlow: string | null;
  readonly creds: StoredExitCredentials | null;
}

function parseNspExitBundleLine(
  line: string,
  params: {
    readonly allowLoopback: boolean;
    readonly allowEvidenceOnlyNoCredProxy?: boolean;
    readonly defRegion: string | null;
    readonly defIsp: string | null;
  },
): ParsedBundleExitItem[] {
  const rawB64 = line.slice("NSP-EXIT://".length).trim();
  let bundle: Record<string, unknown>;
  try {
    bundle = JSON.parse(
      Buffer.from(rawB64, "base64url").toString("utf8"),
    ) as Record<string, unknown>;
  } catch {
    throw new TrafficControlDomainError(400, "invalid_nsp_exit_bundle");
  }
  const bundleExits = Array.isArray(bundle.exits) ? bundle.exits : [];
  if (bundleExits.length === 0) {
    throw new TrafficControlDomainError(400, "empty_nsp_exit_bundle");
  }
  const hostLabel =
    typeof bundle.hostLabel === "string" && bundle.hostLabel.trim().length > 0
      ? bundle.hostLabel.trim().slice(0, 80)
      : "家宽母机";
  const primaryIp =
    typeof bundle.primaryIp === "string" ? bundle.primaryIp.trim() : "";
  const bRegion =
    params.defRegion ??
    (typeof bundle.region === "string" && bundle.region.trim()
      ? bundle.region.trim()
      : null);
  const bIsp =
    params.defIsp ??
    (typeof bundle.isp === "string" && bundle.isp.trim()
      ? bundle.isp.trim()
      : null);

  const items: ParsedBundleExitItem[] = [];
  for (const rawEx of bundleExits) {
    if (typeof rawEx !== "object" || rawEx === null) continue;
    const ex = rawEx as Record<string, unknown>;
    const rawCHost = typeof ex.connectHost === "string" ? ex.connectHost.trim() : "";
    const cHost =
      params.allowLoopback && (rawCHost === "::1" || rawCHost === "[::1]")
        ? "::1"
        : rawCHost;
    const cPort = typeof ex.connectPort === "number" ? ex.connectPort : 0;
    if (
      !isStrictValidHostOrIp(cHost, params.allowLoopback) ||
      !(cPort >= 1 && cPort <= 65535) ||
      cPort === 20001
    ) {
      throw new TrafficControlDomainError(400, "invalid_exit_endpoint");
    }
    const egressIp =
      typeof ex.egressIp === "string" &&
      isStrictValidHostOrIp(ex.egressIp, params.allowLoopback)
        ? ex.egressIp.trim()
        : cHost;
    const rawProto =
      typeof ex.protocol === "string" && ex.protocol.trim().length > 0
        ? ex.protocol.trim().toLowerCase()
        : "shadowsocks";

    const isEvidenceOnlyNoCred =
      params.allowEvidenceOnlyNoCredProxy === true && ex.evidenceOnlyNoCred === true;

    if (rawProto === "vless") {
      if (isEvidenceOnlyNoCred) {
        items.push({
          hostLabel,
          primaryIp: primaryIp || cHost,
          sourceType: "managed_host",
          region: bRegion,
          isp: bIsp,
          label:
            typeof ex.label === "string" && ex.label.trim()
              ? ex.label.trim().slice(0, 80)
              : `家宽 ${egressIp}:${cPort}`,
          exitClass: "proxy",
          protocol: "vless",
          exitKeySuffix: null,
          connectHost: cHost,
          connectPort: cPort,
          egressIp,
          cipherOrFlow:
            typeof ex.cipherOrFlow === "string" && ex.cipherOrFlow.trim().length > 0
              ? ex.cipherOrFlow.trim().slice(0, 64)
              : null,
          creds: null,
        });
        continue;
      }
      const uuid = typeof ex.uuid === "string" ? ex.uuid.trim() : "";
      if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(uuid)) {
        throw new TrafficControlDomainError(
          400,
          "invalid_vless_uuid",
          "VLESS+TLS 导入包 UUID 格式无效",
        );
      }
      const streamSettings =
        typeof ex.streamSettings === "object" &&
        ex.streamSettings !== null &&
        !Array.isArray(ex.streamSettings)
          ? (ex.streamSettings as Record<string, unknown>)
          : buildVlessTlsStreamSettings({
              serverName:
                typeof ex.tlsServerName === "string"
                  ? ex.tlsServerName
                  : "cdn.cloudflare-static.net",
              certLines: Array.isArray(ex.tlsCertLines)
                ? ex.tlsCertLines.filter((c): c is string => typeof c === "string")
                : [],
            });
      items.push({
        hostLabel,
        primaryIp: primaryIp || cHost,
        sourceType: "managed_host",
        region: bRegion,
        isp: bIsp,
        label:
          typeof ex.label === "string" && ex.label.trim()
            ? ex.label.trim().slice(0, 80)
            : `家宽 ${egressIp}:${cPort}`,
        exitClass: "proxy",
        protocol: "vless",
        exitKeySuffix: null,
        connectHost: cHost,
        connectPort: cPort,
        egressIp,
        cipherOrFlow: null,
        creds: { uuid, streamSettings },
      });
    } else if (rawProto === "wireguard") {
      const wgSecretKey = validateWireguardBase64Key(
        typeof ex.wgSecretKey === "string" ? ex.wgSecretKey : "",
        "secretKey",
      );
      const wgPublicKey = validateWireguardBase64Key(
        typeof ex.wgPublicKey === "string" ? ex.wgPublicKey : "",
        "publicKey",
      );
      const wgAddress = Array.isArray(ex.wgAddress)
        ? ex.wgAddress.filter((a): a is string => typeof a === "string")
        : ["10.77.0.2/32"];
      const wgMtu =
        typeof ex.wgMtu === "number" &&
        ex.wgMtu >= 1200 &&
        ex.wgMtu <= 1500
          ? ex.wgMtu
          : 1256;
      items.push({
        hostLabel,
        primaryIp: primaryIp || cHost,
        sourceType: "managed_host",
        region: bRegion,
        isp: bIsp,
        label:
          typeof ex.label === "string" && ex.label.trim()
            ? ex.label.trim().slice(0, 80)
            : `家宽 ${egressIp} [WG 单线直播]`,
        exitClass: "proxy",
        protocol: "wireguard",
        exitKeySuffix: "wg-proxy",
        connectHost: cHost,
        connectPort: cPort,
        egressIp,
        cipherOrFlow: `mtu=${wgMtu}`,
        creds: { wgSecretKey, wgPublicKey, wgAddress, wgMtu },
      });
    } else if (rawProto === "freedom_redirect") {
      items.push({
        hostLabel,
        primaryIp: primaryIp || cHost,
        sourceType: "managed_host",
        region: bRegion,
        isp: bIsp,
        label:
          typeof ex.label === "string" && ex.label.trim()
            ? ex.label.trim().slice(0, 80)
            : `家宽 ${egressIp} [WG 软路由隧道]`,
        exitClass: "wg_carrier",
        protocol: "freedom_redirect",
        exitKeySuffix: "wg",
        connectHost: cHost,
        connectPort: cPort,
        egressIp,
        cipherOrFlow: null,
        creds: null,
      });
    } else if (rawProto === "shadowsocks") {
      const method =
        typeof ex.method === "string" && ex.method.trim()
          ? ex.method.trim()
          : "2022-blake3-aes-128-gcm";
      if (isEvidenceOnlyNoCred) {
        items.push({
          hostLabel,
          primaryIp: primaryIp || cHost,
          sourceType: "managed_host",
          region: bRegion,
          isp: bIsp,
          label:
            typeof ex.label === "string" && ex.label.trim()
              ? ex.label.trim().slice(0, 80)
              : `家宽 ${egressIp}:${cPort}`,
          exitClass: "proxy",
          protocol: "shadowsocks",
          exitKeySuffix: null,
          connectHost: cHost,
          connectPort: cPort,
          egressIp,
          cipherOrFlow: method,
          creds: null,
        });
        continue;
      }
      const password = typeof ex.password === "string" ? ex.password.trim() : "";
      validateSs2022Key(method, password);
      items.push({
        hostLabel,
        primaryIp: primaryIp || cHost,
        sourceType: "managed_host",
        region: bRegion,
        isp: bIsp,
        label:
          typeof ex.label === "string" && ex.label.trim()
            ? ex.label.trim().slice(0, 80)
            : `家宽 ${egressIp}:${cPort}`,
        exitClass: "proxy",
        protocol: "shadowsocks",
        exitKeySuffix: null,
        connectHost: cHost,
        connectPort: cPort,
        egressIp,
        cipherOrFlow: method,
        creds: { password },
      });
    } else if (rawProto === "socks" && isEvidenceOnlyNoCred) {
      items.push({
        hostLabel,
        primaryIp: primaryIp || cHost,
        sourceType: "managed_host",
        region: bRegion,
        isp: bIsp,
        label:
          typeof ex.label === "string" && ex.label.trim()
            ? ex.label.trim().slice(0, 80)
            : `家宽 ${egressIp}:${cPort}`,
        exitClass: "proxy",
        protocol: "socks",
        exitKeySuffix: null,
        connectHost: cHost,
        connectPort: cPort,
        egressIp,
        cipherOrFlow: null,
        creds: null,
      });
    } else {
      throw new TrafficControlDomainError(400, "unsupported_bundle_protocol");
    }
  }
  if (items.length === 0) {
    throw new TrafficControlDomainError(400, "empty_nsp_exit_bundle");
  }
  return items;
}

export function importResidentialExitsBatch(
  options: {
    readonly database: DatabaseConnection;
    readonly encKeyring: TokenHmacKeyring;
    readonly allowLocalLoopback?: boolean;
    readonly allowEvidenceOnlyNoCredProxy?: boolean;
    readonly nodeEnv?: "development" | "test" | "production";
    readonly now?: () => Date;
  },
  input: {
    readonly rawText: string;
    readonly defaultRegion?: string | null;
    readonly defaultIsp?: string | null;
    readonly allocationMode?: ResidentialAllocationMode;
    readonly maxAccounts?: number;
    readonly vendorName?: string | null;
    readonly monthlyCostNote?: string | null;
    readonly monthlyCapBytes?: number;
    readonly upstreamExpiresAt?: string | null;
    readonly rejectExisting?: boolean;
  },
  adminUserId: number,
): {
  readonly importedCount: number;
  readonly importedExitIds: readonly number[];
  readonly overview: ResidentialExitPoolOverview;
} {
  const allowLoopback = options.allowLocalLoopback === true;
  if (options.allowEvidenceOnlyNoCredProxy === true && options.nodeEnv === "production") {
    throw new TrafficControlDomainError(403, "exit_evidence_only_disabled");
  }
  const allowEvidenceOnlyNoCredProxy =
    options.allowEvidenceOnlyNoCredProxy === true && options.nodeEnv !== "production";
  const lines = input.rawText
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && !l.startsWith("#"));
  if (lines.length === 0 || lines.length > 200) {
    throw new TrafficControlDomainError(400, "invalid_exit_import_lines");
  }

  const allocMode: ResidentialAllocationMode =
    input.allocationMode === "shared" ? "shared" : "exclusive";
  const maxAccounts =
    allocMode === "exclusive"
      ? 1
      : typeof input.maxAccounts === "number" &&
          Number.isSafeInteger(input.maxAccounts) &&
          input.maxAccounts >= 1 &&
          input.maxAccounts <= 500
        ? input.maxAccounts
        : 5;
  const monthlyCapBytes =
    typeof input.monthlyCapBytes === "number" &&
    Number.isSafeInteger(input.monthlyCapBytes) &&
    input.monthlyCapBytes >= 0
      ? input.monthlyCapBytes
      : 0;
  let upstreamExpiresIso: string | null = null;
  if (input.upstreamExpiresAt && input.upstreamExpiresAt.trim().length > 0) {
    const ms = Date.parse(input.upstreamExpiresAt.trim());
    if (!Number.isFinite(ms)) {
      throw new TrafficControlDomainError(400, "invalid_upstream_expires_at");
    }
    upstreamExpiresIso = new Date(ms).toISOString();
  }

  const parsedItems: ParsedBundleExitItem[] = [];
  const defRegion = input.defaultRegion?.trim() || null;
  const defIsp = input.defaultIsp?.trim() || null;

  for (const line of lines) {
    if (line.startsWith("NSP-EXIT://")) {
      parsedItems.push(
        ...parseNspExitBundleLine(line, {
          allowLoopback,
          allowEvidenceOnlyNoCredProxy,
          defRegion,
          defIsp,
        }),
      );
      continue;
    }

    if (/^socks5?:\/\//i.test(line)) {
      let u: URL;
      try {
        u = new URL(line);
      } catch {
        throw new TrafficControlDomainError(400, "invalid_socks_uri");
      }
      const cHost = u.hostname.replace(/^\[|\]$/g, "");
      const cPort = Number.parseInt(u.port, 10);
      if (!isStrictValidHostOrIp(cHost, allowLoopback) || !(cPort >= 1 && cPort <= 65535) || cPort === 20001) {
        throw new TrafficControlDomainError(400, "invalid_exit_endpoint");
      }
      const remark = u.hash.startsWith("#")
        ? decodeURIComponent(u.hash.slice(1)).trim()
        : "";
      const user = decodeURIComponent(u.username);
      const pass = decodeURIComponent(u.password);
      parsedItems.push({
        hostLabel: defRegion ? `${defRegion} 外采家宽 (${cHost})` : `外采家宽 ${cHost}`,
        primaryIp: cHost,
        sourceType: "external_proxy",
        region: defRegion,
        isp: defIsp,
        label: remark || `${defRegion ?? "家宽"} (${cHost}:${cPort})`,
        exitClass: "proxy",
        protocol: "socks",
        exitKeySuffix: null,
        connectHost: cHost,
        connectPort: cPort,
        egressIp: isIP(cHost) !== 0 ? cHost : null,
        cipherOrFlow: null,
        creds: user.length > 0 ? { username: user, password: pass } : null,
      });
      continue;
    }

    // Format: ip:port:user:pass[:label] or ip:port
    const parts = line.split(":");
    if (parts.length >= 2) {
      const cHost = (parts[0] ?? "").trim();
      const cPort = Number.parseInt((parts[1] ?? "").trim(), 10);
      if (!isStrictValidHostOrIp(cHost, allowLoopback) || !(cPort >= 1 && cPort <= 65535) || cPort === 20001) {
        throw new TrafficControlDomainError(
          400,
          "invalid_exit_endpoint",
          `非法家宽地址或端口: ${line.slice(0, 32)}`,
        );
      }
      const user = (parts[2] ?? "").trim();
      const pass = (parts[3] ?? "").trim();
      const customLabel = parts.slice(4).join(":").trim();
      parsedItems.push({
        hostLabel: defRegion ? `${defRegion} 外采家宽 (${cHost})` : `外采家宽 ${cHost}`,
        primaryIp: cHost,
        sourceType: "external_proxy",
        region: defRegion,
        isp: defIsp,
        label: customLabel || `${defRegion ?? "家宽"} (${cHost}:${cPort})`,
        exitClass: "proxy",
        protocol: "socks",
        exitKeySuffix: null,
        connectHost: cHost,
        connectPort: cPort,
        egressIp: isIP(cHost) !== 0 ? cHost : null,
        cipherOrFlow: null,
        creds: user.length > 0 ? { username: user, password: pass } : null,
      });
      continue;
    }

    throw new TrafficControlDomainError(400, "unrecognized_exit_import_format");
  }

  const nowIso = (options.now ? options.now() : new Date()).toISOString();
  let importedCount = 0;
  const importedExitIds: number[] = [];

  const tx = options.database.transaction(() => {
    for (const item of parsedItems) {
      const hostKey = `host-${item.primaryIp.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`;
      let hostRow = options.database
        .prepare("SELECT id FROM residential_exit_hosts WHERE host_key = ?")
        .all(hostKey)[0] as { id: number } | undefined;
      let hostId: number;
      if (!hostRow) {
        const hInfo = options.database
          .prepare(
            `INSERT INTO residential_exit_hosts (
               host_key, label, region, isp, primary_ip, source_type,
               monthly_cap_bytes, billing_reset_day, vendor_name, monthly_cost_note,
               upstream_expires_at, created_at, updated_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?)`,
          )
          .run(
            hostKey,
            item.hostLabel,
            item.region,
            item.isp,
            item.primaryIp,
            item.sourceType,
            monthlyCapBytes,
            input.vendorName?.trim() || null,
            input.monthlyCostNote?.trim() || null,
            upstreamExpiresIso,
            nowIso,
            nowIso,
          );
        hostId = Number(hInfo.lastInsertRowid);
      } else {
        hostId = hostRow.id;
      }

      const exitKey = item.exitKeySuffix
        ? `${item.connectHost.toLowerCase()}:${item.exitKeySuffix}`
        : `${item.connectHost.toLowerCase()}:${item.connectPort}`;
      if (input.rejectExisting && options.database
        .prepare("SELECT id FROM residential_exits WHERE exit_key = ? COLLATE NOCASE")
        .all(exitKey).length > 0) {
        throw new TrafficControlDomainError(409, "exit_already_in_pool");
      }
      const encCred =
        item.creds !== null
          ? encryptTrafficSecret(
              JSON.stringify(item.creds),
              "res_exit_cred",
              exitKey,
              options.encKeyring,
            )
          : null;

      options.database
        .prepare(
          `INSERT INTO residential_exits (
             exit_key, host_id, label, region, isp, exit_class, protocol,
             connect_host, connect_port, egress_ip, cipher_or_flow,
             cred_key_version, cred_nonce, cred_ciphertext, cred_tag,
             allocation_mode, max_accounts, purity_status, health_status,
             upstream_expires_at, created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'clean', 'untested', ?, ?, ?)
           ON CONFLICT(exit_key) DO UPDATE SET
             host_id = excluded.host_id,
             label = excluded.label,
             region = COALESCE(excluded.region, residential_exits.region),
             isp = COALESCE(excluded.isp, residential_exits.isp),
             exit_class = excluded.exit_class,
             protocol = excluded.protocol,
             connect_host = excluded.connect_host,
             connect_port = excluded.connect_port,
             egress_ip = COALESCE(excluded.egress_ip, residential_exits.egress_ip),
             cipher_or_flow = excluded.cipher_or_flow,
             cred_key_version = excluded.cred_key_version,
             cred_nonce = excluded.cred_nonce,
             cred_ciphertext = excluded.cred_ciphertext,
             cred_tag = excluded.cred_tag,
             allocation_mode = excluded.allocation_mode,
             max_accounts = excluded.max_accounts,
             upstream_expires_at = COALESCE(excluded.upstream_expires_at, residential_exits.upstream_expires_at),
             updated_at = excluded.updated_at`,
        )
        .run(
          exitKey,
          hostId,
          item.label,
          item.region,
          item.isp,
          item.exitClass,
          item.protocol,
          item.connectHost,
          item.connectPort,
          item.egressIp,
          item.cipherOrFlow,
          encCred?.keyVersion ?? null,
          encCred?.nonce ?? null,
          encCred?.ciphertext ?? null,
          encCred?.tag ?? null,
          allocMode,
          maxAccounts,
          upstreamExpiresIso,
          nowIso,
          nowIso,
        );
      const savedRow = options.database
        .prepare("SELECT id FROM residential_exits WHERE exit_key = ?")
        .all(exitKey)[0] as { id: number } | undefined;
      if (savedRow) {
        importedExitIds.push(savedRow.id);
      }
      if (item.exitClass !== "wg_carrier") {
        syncExitNoteMirror(options.database, {
          exitKey,
          label: item.label,
          region: item.region,
          egressIp: item.egressIp,
          connectHost: item.connectHost,
          nowIso,
        });
      }
      importedCount += 1;
    }

    recordTrafficEvent(options.database, {
      eventType: "residential_exits_imported",
      actorAdminId: adminUserId,
      summary: `Imported ${importedCount} residential exit(s) (${allocMode})`,
      details: { importedCount, allocMode, importedExitIds },
      createdAt: nowIso,
    });
  });
  tx();

  return {
    importedCount,
    importedExitIds,
    overview: listResidentialExitPool(options.database, options.now),
  };
}

export function updateResidentialExitHost(
  database: DatabaseConnection,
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
  adminUserId: number,
  now?: () => Date,
): ResidentialExitPoolOverview {
  const existing = database
    .prepare("SELECT * FROM residential_exit_hosts WHERE id = ?")
    .all(hostId)[0] as HostRow | undefined;
  if (!existing) {
    throw new TrafficControlDomainError(404, "residential_host_not_found");
  }
  const nextLabel =
    patch.label !== undefined ? patch.label.trim() : existing.label;
  if (nextLabel.length === 0 || nextLabel.length > 80) {
    throw new TrafficControlDomainError(400, "invalid_host_label");
  }
  const nextCap =
    patch.monthlyCapBytes !== undefined
      ? patch.monthlyCapBytes
      : existing.monthly_cap_bytes;
  if (!Number.isSafeInteger(nextCap) || nextCap < 0) {
    throw new TrafficControlDomainError(400, "invalid_monthly_cap_bytes");
  }
  const nextResetDay =
    patch.billingResetDay !== undefined
      ? patch.billingResetDay
      : existing.billing_reset_day;
  if (!Number.isSafeInteger(nextResetDay) || nextResetDay < 1 || nextResetDay > 31) {
    throw new TrafficControlDomainError(400, "invalid_billing_reset_day");
  }
  let nextExpires = existing.upstream_expires_at;
  if (patch.upstreamExpiresAt !== undefined) {
    if (patch.upstreamExpiresAt === null || patch.upstreamExpiresAt.trim() === "") {
      nextExpires = null;
    } else {
      const ms = Date.parse(patch.upstreamExpiresAt);
      if (!Number.isFinite(ms)) {
        throw new TrafficControlDomainError(400, "invalid_upstream_expires_at");
      }
      nextExpires = new Date(ms).toISOString();
    }
  }
  const nowIso = (now ? now() : new Date()).toISOString();
  database
    .prepare(
      `UPDATE residential_exit_hosts
       SET label = ?, region = ?, isp = ?, monthly_cap_bytes = ?, billing_reset_day = ?,
           vendor_name = ?, monthly_cost_note = ?, upstream_expires_at = ?, note = ?, updated_at = ?
       WHERE id = ?`,
    )
    .run(
      nextLabel,
      patch.region !== undefined ? patch.region?.trim() || null : existing.region,
      patch.isp !== undefined ? patch.isp?.trim() || null : existing.isp,
      nextCap,
      nextResetDay,
      patch.vendorName !== undefined ? patch.vendorName?.trim() || null : existing.vendor_name,
      patch.monthlyCostNote !== undefined
        ? patch.monthlyCostNote?.trim() || null
        : existing.monthly_cost_note,
      nextExpires,
      patch.note !== undefined ? patch.note?.trim() || null : existing.note,
      nowIso,
      hostId,
    );
  recordTrafficEvent(database, {
    eventType: "residential_host_updated",
    actorAdminId: adminUserId,
    summary: `Updated residential host ${nextLabel}`,
    details: { hostId },
    createdAt: nowIso,
  });
  return listResidentialExitPool(database, now);
}

export function updateResidentialExitMeta(
  database: DatabaseConnection,
  exitId: number,
  patch: {
    readonly label?: string;
    readonly region?: string | null;
    readonly isp?: string | null;
    readonly egressIp?: string | null;
    readonly allocationMode?: ResidentialAllocationMode;
    readonly maxAccounts?: number;
    readonly purityStatus?: ResidentialPurityStatus;
    readonly purityNote?: string | null;
    readonly upstreamExpiresAt?: string | null;
    readonly note?: string | null;
  },
  adminUserId: number,
  now?: () => Date,
): ResidentialExitPoolOverview {
  const existing = database
    .prepare("SELECT * FROM residential_exits WHERE id = ?")
    .all(exitId)[0] as ExitRow | undefined;
  if (!existing) {
    throw new TrafficControlDomainError(404, "residential_exit_not_found");
  }
  const nextLabel = patch.label !== undefined ? patch.label.trim() : existing.label;
  if (nextLabel.length === 0 || nextLabel.length > 80) {
    throw new TrafficControlDomainError(400, "invalid_exit_label");
  }
  const nextRegion =
    patch.region !== undefined ? patch.region?.trim() || null : existing.region;
  const nextIsp =
    patch.isp !== undefined ? patch.isp?.trim() || null : existing.isp;
  const nextEgressIp =
    patch.egressIp !== undefined ? patch.egressIp?.trim() || null : existing.egress_ip;
  const nextAlloc = patch.allocationMode ?? existing.allocation_mode;
  if (!["exclusive", "shared"].includes(nextAlloc)) {
    throw new TrafficControlDomainError(400, "invalid_allocation_mode");
  }
  const nextMax =
    nextAlloc === "exclusive"
      ? 1
      : patch.maxAccounts !== undefined
        ? patch.maxAccounts
        : Math.max(existing.max_accounts, 2);
  if (!Number.isSafeInteger(nextMax) || nextMax < 1 || nextMax > 500) {
    throw new TrafficControlDomainError(400, "invalid_max_accounts");
  }
  const nextPurity = patch.purityStatus ?? existing.purity_status;
  if (!["clean", "polluted_disabled", "standby"].includes(nextPurity)) {
    throw new TrafficControlDomainError(400, "invalid_purity_status");
  }
  let nextExpires = existing.upstream_expires_at;
  if (patch.upstreamExpiresAt !== undefined) {
    if (patch.upstreamExpiresAt === null || patch.upstreamExpiresAt.trim() === "") {
      nextExpires = null;
    } else {
      const ms = Date.parse(patch.upstreamExpiresAt);
      if (!Number.isFinite(ms)) {
        throw new TrafficControlDomainError(400, "invalid_upstream_expires_at");
      }
      nextExpires = new Date(ms).toISOString();
    }
  }
  const nowIso = (now ? now() : new Date()).toISOString();
  database
    .prepare(
      `UPDATE residential_exits
       SET label = ?, region = ?, isp = ?, egress_ip = ?, allocation_mode = ?,
           max_accounts = ?, purity_status = ?, purity_note = ?, upstream_expires_at = ?,
           note = ?, updated_at = ?
       WHERE id = ?`,
    )
    .run(
      nextLabel,
      nextRegion,
      nextIsp,
      nextEgressIp,
      nextAlloc,
      nextMax,
      nextPurity,
      patch.purityNote !== undefined
        ? patch.purityNote?.trim() || null
        : existing.purity_note,
      nextExpires,
      patch.note !== undefined ? patch.note?.trim() || null : existing.note,
      nowIso,
      exitId,
    );
  syncExitNoteMirror(database, {
    exitKey: existing.exit_key,
    label: nextLabel,
    region: nextRegion,
    egressIp: nextEgressIp,
    connectHost: existing.connect_host,
    nowIso,
  });
  recordTrafficEvent(database, {
    eventType: "residential_exit_updated",
    actorAdminId: adminUserId,
    summary: `Updated residential exit ${nextLabel} (${nextAlloc}, ${nextPurity})`,
    details: { exitId, exitKey: existing.exit_key },
    createdAt: nowIso,
  });
  return listResidentialExitPool(database, now);
}

export function deleteResidentialExit(
  database: DatabaseConnection,
  exitId: number,
  adminUserId: number,
  now?: () => Date,
): ResidentialExitPoolOverview {
  const nowIso = (now ? now() : new Date()).toISOString();
  database.transaction(() => {
    const existing = database
      .prepare("SELECT * FROM residential_exits WHERE id = ?")
      .all(exitId)[0] as ExitRow | undefined;
    if (!existing) {
      throw new TrafficControlDomainError(404, "residential_exit_not_found");
    }
    const egress = canonicalRouterIp(resolveEffectiveExitEgressIp(existing));
    if (egress !== null && liveRouterExitClaims(database,egress).length > 0) {
      throw new TrafficControlDomainError(409,"exit_in_use_by_accounts");
    }
    const boundCount = (
      database
        .prepare(
          `SELECT COUNT(*) AS cnt
           FROM traffic_account_bindings b
           LEFT JOIN residential_exit_node_mounts m
             ON m.node_id = b.node_id AND lower(m.outbound_tag) = lower(COALESCE(b.outbound_tag, ''))
           WHERE (m.exit_id = ?)
              OR (m.exit_id IS NULL AND lower(COALESCE(b.desired_exit_group_key, b.exit_group_key, '')) = ?)`,
        )
        .all(exitId, existing.exit_key.toLowerCase())[0] as { cnt: number }
    ).cnt;
    if (boundCount > 0) {
      throw new TrafficControlDomainError(
        409,
        "exit_in_use_by_accounts",
        `该家宽当前仍挂载着 ${boundCount} 条客户线路，禁止直接删除`,
      );
    }
    database.prepare("DELETE FROM residential_exits WHERE id = ?").run(exitId);
    recordTrafficEvent(database, {
      eventType: "residential_exit_deleted",
      actorAdminId: adminUserId,
      summary: `Deleted idle residential exit ${existing.label} (${existing.exit_key})`,
      details: { exitId, exitKey: existing.exit_key },
      createdAt: nowIso,
    });
  }).immediate();
  return listResidentialExitPool(database, now);
}

async function applySingleNodeExitOutboundUpsert(params: {
  readonly database: DatabaseConnection;
  readonly encKeyring: TokenHmacKeyring;
  readonly xuiClient: XuiClient;
  readonly allowLocalLoopback: boolean;
  readonly exitRow: ExitRow;
  readonly nodeRow: Record<string, unknown> & { id: number; code: string };
  readonly outboundTag: string;
  readonly actorAdminId: number | null;
  readonly reason: string;
  readonly nowIso: string;
  readonly now?: () => Date;
}): Promise<void> {
  requireNodeRoutingEvidence(params.database, params.nodeRow.id, Date.parse(params.nowIso));
  if (
    params.xuiClient.getXrayTemplate === undefined ||
    params.xuiClient.updateXrayTemplate === undefined
  ) {
    throw new TrafficControlDomainError(409, "xray_template_not_supported");
  }
  const auth = __trafficInternal.decryptNodeAuth(
    params.nodeRow as never,
    params.encKeyring,
  );
  const snap = await params.xuiClient.getXrayTemplate(auth);
  if (snap === null) {
    throw new TrafficControlDomainError(409, "xray_routing_template_unavailable");
  }
  const root = validateXrayConfigIntegrity(
    snap.xraySettingJson,
    params.allowLocalLoopback,
  );
  const outbounds = [...(root.outbounds as Array<Record<string, unknown>>)];
  const synthesized = buildXrayOutboundObject(
    params.exitRow,
    params.outboundTag,
    params.encKeyring,
  );

  const existingIdx = outbounds.findIndex(
    (o) => typeof o.tag === "string" && o.tag.trim() === params.outboundTag,
  );
  if (existingIdx >= 0) {
    outbounds[existingIdx] = synthesized;
  } else {
    // Insert right before the trailing blackhole outbound if present so defaultOutboundTag (first element) NEVER shifts!
    const blackholeIdx = outbounds.findIndex(
      (o) =>
        o.protocol === "blackhole" ||
        (typeof o.tag === "string" && o.tag.toLowerCase() === "blocked"),
    );
    if (blackholeIdx > 0) {
      outbounds.splice(blackholeIdx, 0, synthesized);
    } else {
      outbounds.push(synthesized);
    }
  }

  const nextObj = { ...root, outbounds };
  const nextJson = JSON.stringify(nextObj, null, 2);
  validateXrayConfigIntegrity(nextJson, params.allowLocalLoopback);

  const cutoverNow = params.now?.().getTime() ?? Date.parse(params.nowIso);
  const currentExit = params.database.prepare("SELECT * FROM residential_exits WHERE id = ?")
    .all(params.exitRow.id)[0] as ExitRow | undefined;
  if (!currentExit) throw new TrafficControlDomainError(404, "residential_exit_not_found");
  assertUpstreamAvailable(params.database, currentExit, cutoverNow);
  requireNodeRoutingEvidence(params.database, params.nodeRow.id, cutoverNow);

  // Save snapshot BEFORE touching remote Xray template
  params.database
    .prepare(
      `INSERT INTO xui_routing_snapshots (node_id, actor_admin_id, reason, previous_xray_json, outbound_test_url, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
    )
    .run(
      params.nodeRow.id,
      params.actorAdminId,
      params.reason,
      snap.xraySettingJson,
      snap.outboundTestUrl ?? null,
      params.nowIso,
    );

  await params.xuiClient.updateXrayTemplate(auth, {
    xraySettingJson: nextJson,
    ...(snap.outboundTestUrl !== undefined
      ? { outboundTestUrl: snap.outboundTestUrl }
      : {}),
  });

  const parsedTopo = parseXrayResidentialTopology(nextJson);
  setCachedNodeExitGroups(params.database, params.nodeRow.id, parsedTopo.exitGroups);
}

export async function syncResidentialExitToNodes(
  options: {
    readonly database: DatabaseConnection;
    readonly encKeyring: TokenHmacKeyring;
    readonly xuiClient: XuiClient;
    readonly allowLocalLoopback?: boolean;
    readonly now?: () => Date;
  },
  exitId: number,
  nodeIds: readonly number[],
  adminUserId: number,
  syncParams?: {
    readonly allowWgCarrierSync?: boolean;
  },
): Promise<{
  readonly syncedNodes: readonly string[];
  readonly queuedIdleNodes: readonly string[];
  readonly overview: ResidentialExitPoolOverview;
}> {
  if (nodeIds.length === 0 || nodeIds.length > 50) {
    throw new TrafficControlDomainError(400, "invalid_target_nodes");
  }
  const exitRow = options.database
    .prepare("SELECT * FROM residential_exits WHERE id = ?")
    .all(exitId)[0] as ExitRow | undefined;
  if (!exitRow) {
    throw new TrafficControlDomainError(404, "residential_exit_not_found");
  }
  if (
    exitRow.exit_class === "wg_carrier" &&
    syncParams?.allowWgCarrierSync !== true
  ) {
    throw new TrafficControlDomainError(
      409,
      "wg_carrier_tunnel_immutable",
      "软路由 WireGuard 专网载体不支持作为普通代理出站批量下发",
    );
  }
  const nowDate = options.now ? options.now() : new Date();
  const nowMs = nowDate.getTime();
  assertUpstreamAvailable(options.database, exitRow, nowMs);
  const nowIso = nowDate.toISOString();
  const allowLoopback = options.allowLocalLoopback === true;

  for (const nodeId of new Set(nodeIds)) {
    requireNodeRoutingEvidence(options.database, nodeId, nowMs);
  }
  const syncedNodes: string[] = [];
  const queuedIdleNodes: string[] = [];

  for (const nodeId of Array.from(new Set(nodeIds))) {
    const nodeRow = options.database
      .prepare("SELECT * FROM xui_nodes WHERE id = ?")
      .all(nodeId)[0] as (Record<string, unknown> & { id: number; code: string }) | undefined;
    if (!nodeRow) {
      throw new TrafficControlDomainError(404, "node_not_found");
    }
    const existingMounts = options.database
      .prepare(
        "SELECT outbound_tag FROM residential_exit_node_mounts WHERE exit_id = ? AND node_id = ?",
      )
      .all(exitId, nodeId) as Array<{ readonly outbound_tag: string }>;
    const defaultOutboundTag =
      exitRow.exit_class === "wg_carrier"
        ? `nsp-exit-${exitRow.id}-live`
        : exitRow.protocol === "wireguard"
          ? `nsp-exit-${exitRow.id}-wg`
          : `nsp-exit-${exitRow.id}`;
    const tagsToSync =
      existingMounts.length > 0
        ? existingMounts.map((m) => m.outbound_tag)
        : [defaultOutboundTag];

    const streamActivity = evaluateNodeStreamActivity(
      options.database,
      nodeId,
      nowMs,
    );
    if (streamActivity.hasActiveStream) {
      for (const tag of tagsToSync) {
        options.database
          .prepare(
            `INSERT INTO residential_exit_node_mounts (
               exit_id, node_id, outbound_tag, sync_status, desired_action, last_error, created_at, updated_at
             ) VALUES (?, ?, ?, 'pending_idle_sync', 'upsert', NULL, ?, ?)
             ON CONFLICT(exit_id, node_id, outbound_tag) DO UPDATE SET
               sync_status = 'pending_idle_sync',
               desired_action = 'upsert',
               last_error = NULL,
               updated_at = excluded.updated_at`,
          )
          .run(exitId, nodeId, tag, nowIso, nowIso);
      }
      queuedIdleNodes.push(nodeRow.code);
      continue;
    }

    for (const tag of tagsToSync) {
      await applySingleNodeExitOutboundUpsert({
        database: options.database,
        encKeyring: options.encKeyring,
        xuiClient: options.xuiClient,
        allowLocalLoopback: allowLoopback,
        exitRow,
        nodeRow,
        outboundTag: tag,
        actorAdminId: adminUserId,
        reason: `Sync residential exit ${exitRow.label} (${tag})`,
        nowIso,
        now: options.now ?? (() => new Date()),
      });
      options.database
        .prepare(
          `INSERT INTO residential_exit_node_mounts (
             exit_id, node_id, outbound_tag, sync_status, desired_action, last_error, last_synced_at, created_at, updated_at
           ) VALUES (?, ?, ?, 'synced', 'upsert', NULL, ?, ?, ?)
           ON CONFLICT(exit_id, node_id, outbound_tag) DO UPDATE SET
             sync_status = 'synced',
             desired_action = 'upsert',
             last_error = NULL,
             last_synced_at = excluded.last_synced_at,
             updated_at = excluded.updated_at`,
        )
        .run(exitId, nodeId, tag, nowIso, nowIso, nowIso);
    }
    syncedNodes.push(nodeRow.code);
  }

  recordTrafficEvent(options.database, {
    eventType: "residential_exit_synced",
    actorAdminId: adminUserId,
    summary: `Synced residential exit ${exitRow.label}: immediate=[${syncedNodes.join(",")}], deferred=[${queuedIdleNodes.join(",")}]`,
    details: { exitId, syncedNodes, queuedIdleNodes },
    createdAt: nowIso,
  });

  return {
    syncedNodes,
    queuedIdleNodes,
    overview: listResidentialExitPool(options.database, options.now),
  };
}

export async function replaceResidentialExitEndpoint(
  options: {
    readonly database: DatabaseConnection;
    readonly encKeyring: TokenHmacKeyring;
    readonly xuiClient: XuiClient;
    readonly ipIntelLookup?: IpIntelBatchLookup;
    readonly allowLocalLoopback?: boolean;
    readonly now?: () => Date;
  },
  exitId: number,
  replacement: {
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
  adminUserId: number,
): Promise<{
  readonly syncedNodes: readonly string[];
  readonly queuedIdleNodes: readonly string[];
  readonly overview: ResidentialExitPoolOverview;
}> {
  const allowLoopback = options.allowLocalLoopback === true;
  const exitRow = options.database
    .prepare("SELECT * FROM residential_exits WHERE id = ?")
    .all(exitId)[0] as ExitRow | undefined;
  if (!exitRow) {
    throw new TrafficControlDomainError(404, "residential_exit_not_found");
  }
  if (exitRow.exit_class === "wg_carrier") {
    throw new TrafficControlDomainError(
      409,
      "wg_carrier_tunnel_immutable",
      "软路由 WireGuard 直播隧道绑定了落地公钥，禁止直接替换为普通代理出口",
    );
  }
  const cHost = replacement.connectHost.trim();
  const cPort = replacement.connectPort;
  if (
    !isStrictValidHostOrIp(cHost, allowLoopback) ||
    !Number.isSafeInteger(cPort) ||
    cPort < 1 ||
    cPort > 65535 ||
    cPort === 20001
  ) {
    throw new TrafficControlDomainError(400, "invalid_exit_endpoint");
  }
  let cipher: string | null = null;
  let creds: StoredExitCredentials | null = null;
  if (replacement.protocol === "shadowsocks") {
    cipher = replacement.cipherOrFlow?.trim() || "2022-blake3-aes-128-gcm";
    const pw = (replacement.password ?? "").trim();
    validateSs2022Key(cipher, pw);
    creds = { password: pw };
  } else {
    const u = (replacement.username ?? "").trim();
    const p = (replacement.password ?? "").trim();
    if (u.length > 0) {
      creds = { username: u, password: p };
    }
  }

  const nowIso = (options.now ? options.now() : new Date()).toISOString();
  const encCred =
    creds !== null
      ? encryptTrafficSecret(
          JSON.stringify(creds),
          "res_exit_cred",
          exitRow.exit_key.toLowerCase(),
          options.encKeyring,
        )
      : null;

  const nextLabel = replacement.label?.trim() || exitRow.label;
  const nextRegion =
    replacement.region !== undefined
      ? replacement.region?.trim() || null
      : exitRow.region;
  const nextEgress =
    replacement.egressIp !== undefined
      ? replacement.egressIp?.trim() || null
      : isIP(cHost) !== 0
        ? cHost
        : exitRow.egress_ip;

  options.database
    .prepare(
      `UPDATE residential_exits
       SET label = ?, region = ?, protocol = ?, connect_host = ?, connect_port = ?,
           egress_ip = ?, cipher_or_flow = ?,
           cred_key_version = ?, cred_nonce = ?, cred_ciphertext = ?, cred_tag = ?,
           purity_status = 'clean', purity_note = NULL,
           health_status = 'untested', consecutive_failures = 0, last_probe_error = NULL,
           updated_at = ?
       WHERE id = ?`,
    )
    .run(
      nextLabel,
      nextRegion,
      replacement.protocol,
      cHost,
      cPort,
      nextEgress,
      cipher,
      encCred?.keyVersion ?? null,
      encCred?.nonce ?? null,
      encCred?.ciphertext ?? null,
      encCred?.tag ?? null,
      nowIso,
      exitId,
    );

  syncExitNoteMirror(options.database, {
    exitKey: exitRow.exit_key,
    label: nextLabel,
    region: nextRegion,
    egressIp: nextEgress,
    connectHost: cHost,
    nowIso,
  });

  await inspectResidentialExitsIpIntel(
    options,
    { exitIds: [exitId], probeSocksEgress: false },
    null,
  );

  const mountedNodes = options.database
    .prepare(
      "SELECT DISTINCT node_id FROM residential_exit_node_mounts WHERE exit_id = ?",
    )
    .all(exitId) as Array<{ readonly node_id: number }>;

  if (mountedNodes.length === 0) {
    return {
      syncedNodes: [],
      queuedIdleNodes: [],
      overview: listResidentialExitPool(options.database, options.now),
    };
  }

  return syncResidentialExitToNodes(
    options,
    exitId,
    mountedNodes.map((m) => m.node_id),
    adminUserId,
  );
}

export async function switchNon443InboundPortResidentialExit(
  options: {
    readonly database: DatabaseConnection;
    readonly encKeyring: TokenHmacKeyring;
    readonly xuiClient: XuiClient;
    readonly allowLocalLoopback?: boolean;
    readonly now?: () => Date;
  },
  bindingId: number,
  targetExitId: number,
  adminUserId: number,
): Promise<{
  readonly appliedImmediately: boolean;
  readonly overview: ResidentialExitPoolOverview;
}> {
  const binding = options.database
    .prepare("SELECT * FROM traffic_account_bindings WHERE id = ?")
    .all(bindingId)[0] as
    | {
        readonly id: number;
        readonly account_id: number;
        readonly node_id: number;
        readonly inbound_port: number;
        readonly role: TrafficBindingRole;
        readonly client_email: string;
        readonly exit_group_key: string | null;
      }
    | undefined;
  if (!binding) {
    throw new TrafficControlDomainError(404, "binding_not_found");
  }
  if (binding.inbound_port === 443) {
    throw new TrafficControlDomainError(
      400,
      "use_port443_switcher",
      "443 共享入站请直接在客户线路卡片上点击「切出口」",
    );
  }
  // Ensure no other distinct account shares this exact non-443 port on the same node
  const sharingCount = (
    options.database
      .prepare(
        `SELECT COUNT(DISTINCT account_id) AS cnt FROM traffic_account_bindings
         WHERE node_id = ? AND inbound_port = ? AND account_id <> ?`,
      )
      .all(binding.node_id, binding.inbound_port, binding.account_id)[0] as {
      cnt: number;
    }
  ).cnt;
  if (sharingCount > 0) {
    throw new TrafficControlDomainError(
      409,
      "shared_port_cannot_rebind_inbound_rule",
      "该端口存在多个账户共用，禁止按整端口改路由",
    );
  }

  const targetExit = options.database
    .prepare("SELECT * FROM residential_exits WHERE id = ?")
    .all(targetExitId)[0] as ExitRow | undefined;
  if (!targetExit) {
    throw new TrafficControlDomainError(404, "residential_exit_not_found");
  }
  assertResidentialExitAssignable(
    options.database,
    targetExit.exit_key,
    binding.account_id,
    {
      isBackupLeg: isBackupBindingLeg(binding.role, binding.client_email),
      sourceIsWgCarrier: false,
      nowMs: (options.now?.() ?? new Date()).getTime(),
    },
  );

  // First ensure targetExit is mounted on binding.node_id
  const syncRes = await syncResidentialExitToNodes(
    options,
    targetExitId,
    [binding.node_id],
    adminUserId,
  );
  if (syncRes.queuedIdleNodes.length > 0) {
    return {
      appliedImmediately: false,
      overview: syncRes.overview,
    };
  }

  const mountRow = options.database
    .prepare(
      "SELECT outbound_tag FROM residential_exit_node_mounts WHERE exit_id = ? AND node_id = ? LIMIT 1",
    )
    .all(targetExitId, binding.node_id)[0] as { outbound_tag: string } | undefined;
  const targetOutboundTag = mountRow?.outbound_tag ?? `nsp-exit-${targetExit.id}`;

  const nodeRow = options.database
    .prepare("SELECT * FROM xui_nodes WHERE id = ?")
    .all(binding.node_id)[0] as Record<string, unknown> & { id: number; code: string };
  const evidenceAt = (options.now?.() ?? new Date()).getTime();
  requireNodeRoutingEvidence(options.database, binding.node_id, evidenceAt);
  if (evaluateNodeStreamActivity(options.database, binding.node_id, evidenceAt).hasActiveStream) {
    throw new TrafficControlDomainError(409, "node_stream_active_cannot_restart_xray");
  }
  const auth = __trafficInternal.decryptNodeAuth(nodeRow as never, options.encKeyring);
  const snap = await options.xuiClient.getXrayTemplate!(auth);
  if (!snap) {
    throw new TrafficControlDomainError(409, "xray_routing_template_unavailable");
  }
  const allowLoopback = options.allowLocalLoopback === true;
  const root = validateXrayConfigIntegrity(snap.xraySettingJson, allowLoopback);
  const routing = { ...((root.routing ?? {}) as Record<string, unknown>) };
  const rules = Array.isArray(routing.rules)
    ? [...(routing.rules as Array<Record<string, unknown>>)]
    : [];

  const portTags = new Set([
    `inbound-${binding.inbound_port}`,
    `in-${binding.inbound_port}-tcp`,
    `in-${binding.inbound_port}-udp`,
    `in-${binding.inbound_port}`,
  ]);
  let matchedRule = false;
  const nextRules = rules.map((r) => {
    if (
      typeof r === "object" &&
      r !== null &&
      Array.isArray(r.inboundTag) &&
      r.inboundTag.some(
        (t) => typeof t === "string" && portTags.has(t.trim().toLowerCase()),
      )
    ) {
      matchedRule = true;
      return { ...r, outboundTag: targetOutboundTag };
    }
    return r;
  });
  if (!matchedRule) {
    nextRules.unshift({
      type: "field",
      inboundTag: [
        `in-${binding.inbound_port}-tcp`,
        `inbound-${binding.inbound_port}`,
      ],
      outboundTag: targetOutboundTag,
    });
  }
  routing.rules = nextRules;
  const nextJson = JSON.stringify({ ...root, routing }, null, 2);
  validateXrayConfigIntegrity(nextJson, allowLoopback);

  const nowIso = (options.now ? options.now() : new Date()).toISOString();
  options.database
    .prepare(
      `INSERT INTO xui_routing_snapshots (node_id, actor_admin_id, reason, previous_xray_json, outbound_test_url, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
    )
    .run(
      binding.node_id,
      adminUserId,
      `Switch port :${binding.inbound_port} exit to ${targetExit.label}`,
      snap.xraySettingJson,
      snap.outboundTestUrl ?? null,
      nowIso,
    );

  await options.xuiClient.updateXrayTemplate!(auth, {
    xraySettingJson: nextJson,
    ...(snap.outboundTestUrl !== undefined
      ? { outboundTestUrl: snap.outboundTestUrl }
      : {}),
  });

  const parsedTopo = parseXrayResidentialTopology(nextJson);
  setCachedNodeExitGroups(options.database, binding.node_id, parsedTopo.exitGroups);

  options.database
    .prepare(
      `UPDATE traffic_account_bindings
       SET exit_group_key = ?, outbound_tag = ?, route_status = 'routed', desired_exit_group_key = NULL, updated_at = ?
       WHERE id = ?`,
    )
    .run(targetExit.exit_key, targetOutboundTag, nowIso, bindingId);

  recordTrafficEvent(options.database, {
    accountId: binding.account_id,
    nodeId: binding.node_id,
    eventType: "port_exit_switched",
    actorAdminId: adminUserId,
    summary: `Switched ${nodeRow.code}:${binding.inbound_port} exit to ${targetExit.label} (${targetOutboundTag})`,
    details: { bindingId, targetExitId, targetOutboundTag },
    createdAt: nowIso,
  });

  return {
    appliedImmediately: true,
    overview: listResidentialExitPool(options.database, options.now),
  };
}

export async function flushPendingResidentialExitSyncsForNode(params: {
  readonly database: DatabaseConnection;
  readonly encKeyring: TokenHmacKeyring;
  readonly xuiClient: XuiClient;
  readonly allowLocalLoopback?: boolean;
  readonly nodeRow: Record<string, unknown> & { id: number; code: string };
  readonly nowIso: string;
  readonly now?: () => Date;
}): Promise<number> {
  if (getNodeRoutingEvidence(params.database, params.nodeRow.id, Date.parse(params.nowIso)) !== "ready") return 0;
  const pending = params.database
    .prepare(
      `SELECT m.id, m.exit_id, m.outbound_tag
       FROM residential_exit_node_mounts m
       WHERE m.node_id = ? AND m.sync_status = 'pending_idle_sync'`,
    )
    .all(params.nodeRow.id) as Array<{
    readonly id: number;
    readonly exit_id: number;
    readonly outbound_tag: string;
  }>;
  if (pending.length === 0) return 0;

  let flushed = 0;
  for (const item of pending) {
    const exitRow = params.database
      .prepare("SELECT * FROM residential_exits WHERE id = ?")
      .all(item.exit_id)[0] as ExitRow | undefined;
    if (!exitRow || exitRow.exit_class === "wg_carrier") continue;
    try {
      assertUpstreamAvailable(params.database, exitRow, Date.parse(params.nowIso));
      await applySingleNodeExitOutboundUpsert({
        database: params.database,
        encKeyring: params.encKeyring,
        xuiClient: params.xuiClient,
        allowLocalLoopback: params.allowLocalLoopback === true,
        exitRow,
        nodeRow: params.nodeRow,
        outboundTag: item.outbound_tag,
        actorAdminId: null,
        reason: `Auto-apply deferred residential exit ${exitRow.label} (${item.outbound_tag})`,
        nowIso: params.nowIso,
        now: params.now,
      });
      params.database
        .prepare(
          `UPDATE residential_exit_node_mounts
           SET sync_status = 'synced', last_error = NULL, last_synced_at = ?, updated_at = ?
           WHERE id = ?`,
        )
        .run(params.nowIso, params.nowIso, item.id);
      flushed += 1;
    } catch (err) {
      params.database
        .prepare(
          `UPDATE residential_exit_node_mounts
           SET sync_status = 'error', last_error = ?, updated_at = ?
           WHERE id = ?`,
        )
        .run(
          err instanceof Error ? err.message.slice(0, 200) : "sync_failed",
          params.nowIso,
          item.id,
        );
    }
  }
  return flushed;
}

export async function probeResidentialExitsHealth(
  options: {
    readonly database: DatabaseConnection;
    readonly encKeyring: TokenHmacKeyring;
    readonly xuiClient: XuiClient;
    readonly webhookSender?: TrafficWebhookSender;
    readonly now?: () => Date;
  },
  filterExitIds?: readonly number[],
): Promise<{
  readonly probedCount: number;
  readonly okCount: number;
  readonly failedCount: number;
  readonly overview: ResidentialExitPoolOverview;
}> {
  if (options.xuiClient.testOutbounds === undefined) {
    throw new TrafficControlDomainError(409, "outbound_probe_not_supported");
  }
  const allExits = options.database
    .prepare("SELECT * FROM residential_exits WHERE exit_class = 'proxy' ORDER BY id ASC")
    .all() as ExitRow[];
  const targetExits =
    filterExitIds && filterExitIds.length > 0
      ? allExits.filter((e) => filterExitIds.includes(e.id))
      : allExits;

  const enabledNodes = options.database
    .prepare("SELECT * FROM xui_nodes WHERE is_enabled = 1 ORDER BY id ASC")
    .all() as Array<Record<string, unknown> & { id: number; code: string; region: string | null }>;
  if (enabledNodes.length === 0 || targetExits.length === 0) {
    return {
      probedCount: 0,
      okCount: 0,
      failedCount: 0,
      overview: listResidentialExitPool(options.database, options.now),
    };
  }

  const nodeById = new Map<number, (typeof enabledNodes)[number]>();
  for (const n of enabledNodes) nodeById.set(n.id, n);

  const mounts = options.database
    .prepare("SELECT exit_id, node_id, outbound_tag FROM residential_exit_node_mounts")
    .all() as Array<{ exit_id: number; node_id: number; outbound_tag: string }>;
  const mountsByExitId = new Map<number, Array<{ nodeId: number; tag: string }>>();
  for (const m of mounts) {
    if (!nodeById.has(m.node_id)) continue;
    const list = mountsByExitId.get(m.exit_id) ?? [];
    list.push({ nodeId: m.node_id, tag: m.outbound_tag });
    mountsByExitId.set(m.exit_id, list);
  }

  // Group exits by best probe relay node (mounted node first, else regional match, else first node)
  const batchesByNodeId = new Map<
    number,
    Array<{ exit: ExitRow; outbound: Record<string, unknown> }>
  >();

  for (const ex of targetExits) {
    if (ex.cred_ciphertext === null && ex.protocol !== "socks") {
      continue;
    }
    const exMounts = mountsByExitId.get(ex.id) ?? [];
    let chosenNodeId: number;
    let probeTag = `probe-exit-${ex.id}`;
    if (exMounts.length > 0) {
      chosenNodeId = exMounts[0]!.nodeId;
      probeTag = exMounts[0]!.tag;
    } else {
      const exRegion = detectRegionTag(ex.region) ?? detectRegionTag(ex.label);
      const usMatch = enabledNodes.find((n) => detectRegionTag(n.region) === "US");
      const asiaMatch = enabledNodes.find((n) =>
        ["SG", "HK", "MY"].includes(detectRegionTag(n.region) ?? ""),
      );
      chosenNodeId =
        exRegion === "US"
          ? (usMatch?.id ?? enabledNodes[0]!.id)
          : (asiaMatch?.id ?? enabledNodes[0]!.id);
    }

    let ob: Record<string, unknown>;
    try {
      ob = buildXrayOutboundObject(ex, probeTag, options.encKeyring);
    } catch {
      continue;
    }
    const list = batchesByNodeId.get(chosenNodeId) ?? [];
    list.push({ exit: ex, outbound: ob });
    batchesByNodeId.set(chosenNodeId, list);
  }

  const nowIso = (options.now ? options.now() : new Date()).toISOString();
  let probedCount = 0;
  let okCount = 0;
  let failedCount = 0;
  const newlyDownAlerts: string[] = [];

  for (const [nodeId, items] of batchesByNodeId.entries()) {
    const nodeRow = nodeById.get(nodeId)!;
    const auth = __trafficInternal.decryptNodeAuth(nodeRow as never, options.encKeyring);

    // Chunk into batches of 10 outbounds per temporary Xray probe call
    for (let offset = 0; offset < items.length; offset += 10) {
      const chunk = items.slice(offset, offset + 10);
      let results;
      try {
        results = await options.xuiClient.testOutbounds(auth, {
          outbounds: chunk.map((c) => c.outbound),
          mode: "http",
        });
      } catch (err) {
        // Relay panel itself failed or doesn't support testOutbounds; do not falsely mark residential exit down!
        continue;
      }

      for (let i = 0; i < chunk.length; i += 1) {
        const ex = chunk[i]!.exit;
        const res = results[i];
        if (!res) continue;
        probedCount += 1;
        if (res.success) {
          okCount += 1;
          options.database
            .prepare(
              `UPDATE residential_exits
               SET health_status = 'ok', consecutive_failures = 0, last_latency_ms = ?,
                   last_probe_node_code = ?, last_probe_mode = 'http', last_probe_error = NULL,
                   last_probed_at = ?
               WHERE id = ?`,
            )
            .run(res.delayMs, nodeRow.code, nowIso, ex.id);
        } else {
          failedCount += 1;
          const nextFailures = ex.consecutive_failures + 1;
          const nextStatus: ResidentialHealthStatus =
            nextFailures >= 3 ? "down" : "degraded";
          options.database
            .prepare(
              `UPDATE residential_exits
               SET health_status = ?, consecutive_failures = ?, last_latency_ms = NULL,
                   last_probe_node_code = ?, last_probe_mode = 'http', last_probe_error = ?,
                   last_probed_at = ?
               WHERE id = ?`,
            )
            .run(
              nextStatus,
              nextFailures,
              nodeRow.code,
              (res.error ?? "HTTP 204 probe failed").slice(0, 160),
              nowIso,
              ex.id,
            );
          if (nextStatus === "down" && ex.health_status !== "down") {
            newlyDownAlerts.push(
              `家宽离线告警：「${ex.label}」(${ex.connect_host}:${ex.connect_port}) 经中转 ${nodeRow.code} 连续 ${nextFailures} 次真出网拨测失败 (${res.error ?? "timeout"})`,
            );
          }
        }
      }
    }
  }

  if (newlyDownAlerts.length > 0 && options.webhookSender) {
    const settingsRow = __trafficInternal.readSettingsRow(options.database);
    const webhookUrl = __trafficInternal.decryptOptionalWebhook(
      settingsRow,
      options.encKeyring,
    );
    if (webhookUrl) {
      try {
        await options.webhookSender(webhookUrl, newlyDownAlerts.join("\n"));
      } catch {
        // Non-fatal webhook error
      }
    }
  }

  return {
    probedCount,
    okCount,
    failedCount,
    overview: listResidentialExitPool(options.database, options.now),
  };
}

export async function detectResidentialExitEgressIp(
  options: {
    readonly database: DatabaseConnection;
    readonly encKeyring: TokenHmacKeyring;
    readonly ipIntelLookup?: IpIntelBatchLookup;
    readonly allowLocalLoopback?: boolean;
    readonly now?: () => Date;
  },
  exitId: number,
  adminUserId: number,
): Promise<{
  readonly egressIp: string;
  readonly loc: string | null;
  readonly overview: ResidentialExitPoolOverview;
}> {
  const allowLoopback = options.allowLocalLoopback === true;
  const ex = options.database
    .prepare("SELECT * FROM residential_exits WHERE id = ?")
    .all(exitId)[0] as ExitRow | undefined;
  if (!ex) {
    throw new TrafficControlDomainError(404, "residential_exit_not_found");
  }
  if (ex.protocol !== "socks") {
    throw new TrafficControlDomainError(
      409,
      "direct_egress_detect_requires_socks",
      "加密 SS-2022 节点在初始化时已自动回填真实出口 IP；在线单次出口 IP 探测仅适用于 Socks5 节点",
    );
  }
  if (!isStrictValidHostOrIp(ex.connect_host, allowLoopback)) {
    throw new TrafficControlDomainError(400, "blocked_host");
  }
  const resolved = await dnsLookup(ex.connect_host, { all: true });
  if (
    resolved.length === 0 ||
    resolved.some(
      (a) =>
        !(allowLoopback && (a.address === "127.0.0.1" || a.address === "::1")) &&
        isBlockedAddress(a.address),
    )
  ) {
    throw new TrafficControlDomainError(400, "blocked_host");
  }

  const creds = decryptExitCredentials(ex, options.encKeyring);
  const traceText = await queryCloudflareTraceViaSocks5({
    host: resolved[0]!.address,
    port: ex.connect_port,
    username: creds?.username,
    password: creds?.password,
    timeoutMs: 8_000,
  });

  const kv = new Map<string, string>();
  for (const line of traceText.split(/\r?\n/)) {
    const eq = line.indexOf("=");
    if (eq > 0) {
      kv.set(line.slice(0, eq).trim(), line.slice(eq + 1).trim());
    }
  }
  const detectedIp = kv.get("ip") ?? "";
  const detectedLoc = kv.get("loc") ?? null;
  if (isIP(detectedIp) === 0) {
    throw new TrafficControlDomainError(502, "egress_ip_trace_parse_failed");
  }

  const nowIso = (options.now ? options.now() : new Date()).toISOString();
  let nextSocksUdpTag = ex.cipher_or_flow;
  if (!isRfc5737TestNetIp(resolved[0]!.address)) {
    const udpOk = await probeSocks5UdpCapability({
      host: resolved[0]!.address,
      port: ex.connect_port,
      username: creds?.username,
      password: creds?.password,
      timeoutMs: 1_800,
    });
    nextSocksUdpTag = udpOk ? "udp_verified" : "quic_blocked";
  }
  options.database
    .prepare(
      `UPDATE residential_exits
       SET egress_ip = ?, cipher_or_flow = ?, region = COALESCE(region, ?), health_status = 'ok',
           consecutive_failures = 0, last_probed_at = ?, updated_at = ?
       WHERE id = ?`,
    )
    .run(detectedIp, nextSocksUdpTag, detectedLoc, nowIso, nowIso, exitId);

  syncExitNoteMirror(options.database, {
    exitKey: ex.exit_key,
    label: ex.label,
    region: ex.region ?? detectedLoc,
    egressIp: detectedIp,
    connectHost: ex.connect_host,
    nowIso,
  });

  const enriched = await inspectResidentialExitsIpIntel(
    options,
    { exitIds: [exitId], probeSocksEgress: false },
    null,
  );

  recordTrafficEvent(options.database, {
    eventType: "residential_exit_ip_detected",
    actorAdminId: adminUserId,
    summary: `Verified real egress IP for ${ex.label}: ${detectedIp} (${detectedLoc ?? "-"})`,
    details: { exitId, detectedIp, detectedLoc },
    createdAt: nowIso,
  });

  return {
    egressIp: detectedIp,
    loc: detectedLoc,
    overview: enriched.overview,
  };
}

const LEGACY_AUTO_LABEL_PREFIX_RE =
  /^(台湾|马来|马来西亚|新加坡|越南|日本|菲律宾|泰国|印尼|印度尼西亚|韩国|土耳其|英国|德国|香港|美国|美西)住宅出口/;

export async function inspectResidentialExitsIpIntel(
  options: {
    readonly database: DatabaseConnection;
    readonly encKeyring: TokenHmacKeyring;
    readonly ipIntelLookup?: IpIntelBatchLookup;
    readonly allowLocalLoopback?: boolean;
    readonly now?: () => Date;
  },
  params?: {
    readonly exitIds?: readonly number[];
    readonly probeSocksEgress?: boolean;
    readonly calibrateRegionAndIsp?: boolean;
  },
  adminUserId?: number | null,
): Promise<{
  readonly inspectedCount: number;
  readonly socksEgressDetectedCount: number;
  readonly calibratedCount: number;
  readonly residentialCount: number;
  readonly hostingCount: number;
  readonly overview: ResidentialExitPoolOverview;
}> {
  const allowLoopback = options.allowLocalLoopback === true;
  const allExits = options.database
    .prepare("SELECT * FROM residential_exits ORDER BY id ASC")
    .all() as ExitRow[];
  const targetIdSet =
    params?.exitIds && params.exitIds.length > 0
      ? new Set(params.exitIds)
      : null;
  const targets =
    targetIdSet !== null
      ? allExits.filter((ex) => targetIdSet.has(ex.id))
      : allExits;

  const nowIso = (options.now ? options.now() : new Date()).toISOString();
  const effectiveEgressByExitId = new Map<number, string | null>();
  for (const ex of targets) {
    effectiveEgressByExitId.set(ex.id, ex.egress_ip);
  }

  let socksEgressDetectedCount = 0;
  if (params?.probeSocksEgress === true) {
    const socksTargets = targets.filter(
      (ex) => ex.protocol === "socks" && ex.exit_class === "proxy",
    );
    for (let offset = 0; offset < socksTargets.length; offset += 6) {
      const batch = socksTargets.slice(offset, offset + 6);
      await Promise.allSettled(
        batch.map(async (ex) => {
          if (!isStrictValidHostOrIp(ex.connect_host, allowLoopback)) return;
          const resolved = await dnsLookup(ex.connect_host, { all: true });
          if (
            resolved.length === 0 ||
            resolved.some(
              (a) =>
                !(
                  allowLoopback &&
                  (a.address === "127.0.0.1" || a.address === "::1")
                ) && isBlockedAddress(a.address),
            )
          ) {
            return;
          }
          const creds = decryptExitCredentials(ex, options.encKeyring);
          const traceText = await queryCloudflareTraceViaSocks5({
            host: resolved[0]!.address,
            port: ex.connect_port,
            username: creds?.username,
            password: creds?.password,
            timeoutMs: 8_000,
          });
          let detectedIp = "";
          for (const line of traceText.split(/\r?\n/)) {
            if (line.startsWith("ip=")) {
              detectedIp = line.slice(3).trim();
              break;
            }
          }
          if (isIP(detectedIp) !== 0) {
            effectiveEgressByExitId.set(ex.id, detectedIp);
            socksEgressDetectedCount += 1;
            let nextSocksUdpTag = ex.cipher_or_flow;
            if (!isRfc5737TestNetIp(resolved[0]!.address)) {
              const udpOk = await probeSocks5UdpCapability({
                host: resolved[0]!.address,
                port: ex.connect_port,
                username: creds?.username,
                password: creds?.password,
                timeoutMs: 1_800,
              });
              nextSocksUdpTag = udpOk ? "udp_verified" : "quic_blocked";
            }
            options.database
              .prepare(
                `UPDATE residential_exits
                 SET egress_ip = ?, cipher_or_flow = ?, updated_at = ?
                 WHERE id = ?`,
              )
              .run(detectedIp, nextSocksUdpTag, nowIso, ex.id);
          }
        }),
      );
    }
  }

  const resolvedIpByExitId = new Map<number, string>();
  for (const ex of targets) {
    const candidate = (
      effectiveEgressByExitId.get(ex.id) ?? ex.connect_host
    )
      .trim()
      .replace(/^\[|\]$/g, "");
    if (!candidate) continue;
    if (isIP(candidate) !== 0) {
      resolvedIpByExitId.set(ex.id, candidate);
    } else if (isStrictValidHostOrIp(candidate, allowLoopback)) {
      try {
        const res = await dnsLookup(candidate);
        if (isIP(res.address) !== 0) {
          resolvedIpByExitId.set(ex.id, res.address);
        }
      } catch {
        // Non-fatal DNS resolution failure
      }
    }
  }

  const lookup = options.ipIntelLookup ?? createHttpIpIntelBatchLookup();
  const intelMap = await lookup(Array.from(resolvedIpByExitId.values()));

  let inspectedCount = 0;
  let calibratedCount = 0;
  let residentialCount = 0;
  let hostingCount = 0;
  const forceCalibrate = params?.calibrateRegionAndIsp === true;

  const tx = options.database.transaction(() => {
    for (const ex of targets) {
      const targetIp = resolvedIpByExitId.get(ex.id);
      if (!targetIp) continue;
      const intel = intelMap.get(targetIp);
      if (!intel) continue;

      inspectedCount += 1;
      if (intel.ipUsageType === "hosting_dc") {
        hostingCount += 1;
      } else if (
        intel.ipUsageType === "residential_isp" ||
        intel.ipUsageType === "mobile_isp"
      ) {
        residentialCount += 1;
      }

      const geoSummary = formatGeoLocationSummary(
        intel.country,
        intel.region,
        intel.city,
      );
      const detectedIsp = intel.isp ?? intel.asnOrg ?? null;
      const curRegion = (ex.region ?? "").trim();
      const shouldSetRegion =
        geoSummary !== null &&
        (curRegion === "" ||
          /^[A-Za-z]{2}$/.test(curRegion) ||
          forceCalibrate);
      const nextRegion = shouldSetRegion ? geoSummary : ex.region;

      const curIsp = (ex.isp ?? "").trim();
      const shouldSetIsp =
        detectedIsp !== null && (curIsp === "" || forceCalibrate);
      const nextIsp = shouldSetIsp ? detectedIsp : ex.isp;

      let nextLabel = ex.label;
      if (
        forceCalibrate &&
        intel.country &&
        intel.countryCode &&
        LEGACY_AUTO_LABEL_PREFIX_RE.test(ex.label)
      ) {
        const labelCc = detectRegionTag(ex.label);
        if (labelCc && labelCc !== intel.countryCode.toUpperCase()) {
          nextLabel = ex.label.replace(
            LEGACY_AUTO_LABEL_PREFIX_RE,
            `${intel.country}住宅出口`,
          );
        }
      }

      if (
        forceCalibrate &&
        (nextRegion !== ex.region ||
          nextIsp !== ex.isp ||
          nextLabel !== ex.label)
      ) {
        calibratedCount += 1;
      }

      const latestEgress =
        effectiveEgressByExitId.get(ex.id) ??
        (isIP(ex.connect_host) !== 0 ? ex.connect_host : null);

      options.database
        .prepare(
          `UPDATE residential_exits
           SET label = ?, region = ?, isp = ?, egress_ip = COALESCE(?, egress_ip),
               asn_number = ?, asn_name = ?, asn_org = ?,
               geo_country_code = ?, geo_country = ?, geo_region = ?, geo_city = ?,
               ip_usage_type = ?, is_proxy_flagged = ?, ip_intel_checked_at = ?,
               updated_at = ?
           WHERE id = ?`,
        )
        .run(
          nextLabel,
          nextRegion,
          nextIsp,
          latestEgress,
          intel.asnNumber,
          intel.asnName,
          intel.asnOrg,
          intel.countryCode,
          intel.country,
          intel.region,
          intel.city,
          intel.ipUsageType,
          intel.isProxyFlagged ? 1 : 0,
          nowIso,
          nowIso,
          ex.id,
        );

      if (ex.host_id !== null) {
        if (forceCalibrate) {
          options.database
            .prepare(
              `UPDATE residential_exit_hosts
               SET region = COALESCE(?, region),
                   isp = COALESCE(?, isp),
                   updated_at = ?
               WHERE id = ?`,
            )
            .run(geoSummary, detectedIsp, nowIso, ex.host_id);
        } else {
          options.database
            .prepare(
              `UPDATE residential_exit_hosts
               SET region = CASE WHEN region IS NULL OR TRIM(region) = '' THEN ? ELSE region END,
                   isp = CASE WHEN isp IS NULL OR TRIM(isp) = '' THEN ? ELSE isp END,
                   updated_at = ?
               WHERE id = ?`,
            )
            .run(geoSummary, detectedIsp, nowIso, ex.host_id);
        }
      }

      syncExitNoteMirror(options.database, {
        exitKey: ex.exit_key,
        label: nextLabel,
        region: nextRegion,
        egressIp: latestEgress ?? ex.egress_ip,
        connectHost: ex.connect_host,
        nowIso,
      });
    }

    if (adminUserId !== undefined && adminUserId !== null) {
      recordTrafficEvent(options.database, {
        eventType: "residential_ip_intel_inspected",
        actorAdminId: adminUserId,
        summary: `Inspected IP ASN/Geo/Usage for ${inspectedCount} exit(s) (residential=${residentialCount}, hosting=${hostingCount}, socksEgress=${socksEgressDetectedCount}, calibrated=${calibratedCount})`,
        details: {
          inspectedCount,
          socksEgressDetectedCount,
          calibratedCount,
          residentialCount,
          hostingCount,
          forceCalibrate,
        },
        createdAt: nowIso,
      });
    }
  });
  tx();

  return {
    inspectedCount,
    socksEgressDetectedCount,
    calibratedCount,
    residentialCount,
    hostingCount,
    overview: listResidentialExitPool(options.database, options.now),
  };
}

function queryCloudflareTraceViaSocks5(params: {
  readonly host: string;
  readonly port: number;
  readonly username?: string;
  readonly password?: string;
  readonly timeoutMs: number;
}): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    const socket: Socket = netConnect({ host: params.host, port: params.port });
    let tlsSock: ReturnType<typeof tlsConnect> | null = null;
    let settled = false;
    const finishErr = (msg: string) => {
      if (settled) return;
      settled = true;
      tlsSock?.destroy();
      socket.destroy();
      reject(new TrafficControlDomainError(502, "socks5_egress_probe_failed", msg));
    };
    const timer = setTimeout(() => finishErr("Socks5 握手或出网超时"), params.timeoutMs);

    const hasUser = Boolean(params.username && params.username.length > 0);
    let stage: "greeting" | "auth" | "connect" | "tls_http" = "greeting";
    let buf = Buffer.alloc(0);

    socket.once("connect", () => {
      socket.write(
        hasUser ? Buffer.from([0x05, 0x02, 0x00, 0x02]) : Buffer.from([0x05, 0x01, 0x00]),
      );
    });
    socket.once("error", (err) => {
      clearTimeout(timer);
      finishErr(err.message);
    });

    const onSocksData = (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);
      if (stage === "greeting") {
        if (buf.length < 2) return;
        const ver = buf[0];
        const method = buf[1];
        buf = buf.subarray(2);
        if (ver !== 0x05 || method === 0xff) {
          clearTimeout(timer);
          finishErr("Socks5 认证方式被拒绝");
          return;
        }
        if (method === 0x02) {
          const uBuf = Buffer.from(params.username ?? "", "utf8");
          const pBuf = Buffer.from(params.password ?? "", "utf8");
          if (uBuf.length > 255 || pBuf.length > 255) {
            clearTimeout(timer);
            finishErr("Socks5 账密长度超限");
            return;
          }
          stage = "auth";
          socket.write(
            Buffer.concat([
              Buffer.from([0x01, uBuf.length]),
              uBuf,
              Buffer.from([pBuf.length]),
              pBuf,
            ]),
          );
          return;
        }
        stage = "connect";
        // Connect to 1.1.1.1:443 (port 443 = 0x01, 0xbb) for HTTPS /cdn-cgi/trace
        socket.write(Buffer.from([0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x01, 0xbb]));
        return;
      }

      if (stage === "auth") {
        if (buf.length < 2) return;
        const status = buf[1];
        buf = buf.subarray(2);
        if (status !== 0x00) {
          clearTimeout(timer);
          finishErr("Socks5 账号或密码错误");
          return;
        }
        stage = "connect";
        socket.write(Buffer.from([0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x01, 0xbb]));
        return;
      }

      if (stage === "connect") {
        if (buf.length < 4) return;
        if (buf[1] !== 0x00) {
          clearTimeout(timer);
          finishErr(`Socks5 连接目标失败 (code=${buf[1]})`);
          return;
        }
        const atyp = buf[3];
        const needLen =
          atyp === 0x01
            ? 10
            : atyp === 0x04
              ? 22
              : atyp === 0x03 && buf.length >= 5
                ? 7 + buf[4]!
                : 999;
        if (buf.length < needLen) return;
        const leftover = buf.subarray(needLen);
        buf = Buffer.alloc(0);
        stage = "tls_http";
        socket.removeListener("data", onSocksData);
        socket.removeAllListeners("end");
        if (leftover.length > 0) {
          socket.unshift(leftover);
        }

        const tlsChunks: Buffer[] = [];
        const finalizeTlsHttp = () => {
          clearTimeout(timer);
          if (settled) return;
          const rawHttp = Buffer.concat(tlsChunks).toString("utf8");
          if (rawHttp.length === 0) {
            finishErr("Socks5 TLS 响应为空");
            return;
          }
          settled = true;
          const bodySplit = rawHttp.indexOf("\r\n\r\n");
          resolve(bodySplit >= 0 ? rawHttp.slice(bodySplit + 4) : rawHttp);
        };

        tlsSock = tlsConnect({
          socket,
          servername: "one.one.one.one",
        });
        tlsSock.once("error", (err) => {
          clearTimeout(timer);
          finishErr(err.message);
        });
        tlsSock.once("secureConnect", () => {
          tlsSock?.write(
            "GET /cdn-cgi/trace HTTP/1.1\r\nHost: 1.1.1.1\r\nUser-Agent: curl/8.0\r\nConnection: close\r\n\r\n",
          );
        });
        tlsSock.on("data", (c: Buffer) => {
          tlsChunks.push(c);
        });
        tlsSock.once("end", finalizeTlsHttp);
        tlsSock.once("close", finalizeTlsHttp);
      }
    };

    socket.on("data", onSocksData);
    socket.once("end", () => {
      if (stage !== "tls_http") {
        clearTimeout(timer);
        finishErr("Socks5 响应提前断开");
      }
    });
  });
}

function isPrivateOrLoopbackIpv4(ip: string): boolean {
  const parts = ip.split(".").map((x) => Number.parseInt(x, 10));
  if (parts.length !== 4 || parts.some((n) => !Number.isFinite(n))) return false;
  return (
    parts[0] === 10 ||
    parts[0] === 127 ||
    parts[0] === 0 ||
    (parts[0] === 172 && parts[1]! >= 16 && parts[1]! <= 31) ||
    (parts[0] === 192 && parts[1] === 168) ||
    (parts[0] === 100 && parts[1]! >= 64 && parts[1]! <= 127)
  );
}

function probeSocks5UdpCapability(params: {
  readonly host: string;
  readonly port: number;
  readonly username?: string;
  readonly password?: string;
  readonly timeoutMs: number;
}): Promise<boolean> {
  return new Promise<boolean>((resolve) => {
    const tcpSock: Socket = netConnect({ host: params.host, port: params.port });
    let udpSock: ReturnType<typeof createUdpSocket> | null = null;
    let settled = false;
    const finish = (ok: boolean) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        udpSock?.close();
      } catch {
        // Ignore
      }
      tcpSock.destroy();
      resolve(ok);
    };
    const timer = setTimeout(() => finish(false), params.timeoutMs);

    const hasUser = Boolean(params.username && params.username.length > 0);
    let stage: "greeting" | "auth" | "udp_assoc" | "waiting_udp" = "greeting";
    let buf = Buffer.alloc(0);

    tcpSock.once("connect", () => {
      tcpSock.write(
        hasUser
          ? Buffer.from([0x05, 0x02, 0x00, 0x02])
          : Buffer.from([0x05, 0x01, 0x00]),
      );
    });
    tcpSock.once("error", () => finish(false));
    tcpSock.once("close", () => {
      if (stage !== "waiting_udp") finish(false);
    });

    tcpSock.on("data", (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);
      if (stage === "greeting") {
        if (buf.length < 2) return;
        const ver = buf[0];
        const method = buf[1];
        buf = buf.subarray(2);
        if (ver !== 0x05 || method === 0xff) {
          finish(false);
          return;
        }
        if (method === 0x02) {
          const uBuf = Buffer.from(params.username ?? "", "utf8");
          const pBuf = Buffer.from(params.password ?? "", "utf8");
          if (uBuf.length > 255 || pBuf.length > 255) {
            finish(false);
            return;
          }
          stage = "auth";
          tcpSock.write(
            Buffer.concat([
              Buffer.from([0x01, uBuf.length]),
              uBuf,
              Buffer.from([pBuf.length]),
              pBuf,
            ]),
          );
          return;
        }
        stage = "udp_assoc";
        tcpSock.write(Buffer.from([0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
        return;
      }

      if (stage === "auth") {
        if (buf.length < 2) return;
        const status = buf[1];
        buf = buf.subarray(2);
        if (status !== 0x00) {
          finish(false);
          return;
        }
        stage = "udp_assoc";
        tcpSock.write(Buffer.from([0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
        return;
      }

      if (stage === "udp_assoc") {
        if (buf.length < 10) return;
        if (buf[1] !== 0x00 || buf[3] !== 0x01) {
          finish(false);
          return;
        }
        const bndIp = `${buf[4]}.${buf[5]}.${buf[6]}.${buf[7]}`;
        const bndPort = buf.readUInt16BE(8);
        if (bndPort <= 0) {
          finish(false);
          return;
        }
        // If public SK5 server advertises an internal RFC1918 NAT IP (e.g. 10.30.10.140), UDP is unreachable from public internet!
        if (
          bndIp !== "0.0.0.0" &&
          !isPrivateOrLoopbackIpv4(params.host) &&
          isPrivateOrLoopbackIpv4(bndIp)
        ) {
          finish(false);
          return;
        }
        const targetUdpHost = bndIp === "0.0.0.0" ? params.host : bndIp;
        stage = "waiting_udp";
        udpSock = createUdpSocket("udp4");
        udpSock.once("error", () => finish(false));
        udpSock.once("message", (msg) => {
          finish(msg.length >= 16);
        });
        const dnsQuery = Buffer.from(
          "a1b201000001000000000000076578616d706c6503636f6d0000010001",
          "hex",
        );
        const socksUdpPkt = Buffer.concat([
          Buffer.from([0x00, 0x00, 0x00, 0x01, 1, 1, 1, 1, 0x00, 0x35]),
          dnsQuery,
        ]);
        udpSock.send(socksUdpPkt, bndPort, targetUdpHost, (err) => {
          if (err) finish(false);
        });
      }
    });
  });
}

export async function upgradeResidentialHostWithBundle(
  options: {
    readonly database: DatabaseConnection;
    readonly encKeyring: TokenHmacKeyring;
    readonly xuiClient: XuiClient;
    readonly ipIntelLookup?: IpIntelBatchLookup;
    readonly allowLocalLoopback?: boolean;
    readonly now?: () => Date;
  },
  hostId: number,
  input: {
    readonly rawBundle: string;
    readonly skipPreProbe?: boolean;
  },
  adminUserId: number,
): Promise<{
  readonly upgradedExitId: number;
  readonly consolidatedDuplicateCount: number;
  readonly addedLiveChannelCount: number;
  readonly syncedNodes: readonly string[];
  readonly queuedIdleNodes: readonly string[];
  readonly overview: ResidentialExitPoolOverview;
}> {
  const allowLoopback = options.allowLocalLoopback === true;
  const hostRow = options.database
    .prepare("SELECT * FROM residential_exit_hosts WHERE id = ?")
    .all(hostId)[0] as HostRow | undefined;
  if (!hostRow) {
    throw new TrafficControlDomainError(404, "residential_host_not_found");
  }
  const bundleLine = input.rawBundle
    .split(/\r?\n/)
    .map((l) => l.trim())
    .find((l) => l.startsWith("NSP-EXIT://"));
  if (!bundleLine) {
    throw new TrafficControlDomainError(
      400,
      "invalid_nsp_exit_bundle",
      "请粘贴新机脚本生成的整行 NSP-EXIT:// 导入码",
    );
  }
  const parsedItems = parseNspExitBundleLine(bundleLine, {
    allowLoopback,
    defRegion: hostRow.region,
    defIsp: hostRow.isp,
  });
  const newProxyItem = parsedItems.find(
    (it) => it.exitClass === "proxy" && it.protocol !== "wireguard",
  );
  if (!newProxyItem) {
    throw new TrafficControlDomainError(
      400,
      "bundle_missing_proxy_exit",
      "导入码中未找到可用的代理出口配置",
    );
  }
  if (hostRow.source_type !== "managed_host" ||
      !hostRow.primary_ip ||
      hostRow.primary_ip.toLowerCase() !== newProxyItem.primaryIp.toLowerCase()) {
    throw new TrafficControlDomainError(409, "residential_upgrade_host_mismatch");
  }

  const hostExits = options.database
    .prepare(
      "SELECT * FROM residential_exits WHERE host_id = ? ORDER BY id ASC",
    )
    .all(hostId) as ExitRow[];
  const existingProxyExits = hostExits.filter(
    (e) => e.exit_class === "proxy" && e.protocol !== "wireguard",
  );

  // Determine mounted relay nodes across all existing proxy exits of this host
  const proxyIds = existingProxyExits.map((e) => e.id);
  const existingMounts =
    proxyIds.length > 0
      ? (options.database
          .prepare(
            `SELECT * FROM residential_exit_node_mounts
             WHERE exit_id IN (${proxyIds.map(() => "?").join(",")})
             ORDER BY node_id ASC, id ASC`,
          )
          .all(...proxyIds) as Array<{
          readonly id: number;
          readonly exit_id: number;
          readonly node_id: number;
          readonly outbound_tag: string;
        }>)
      : [];
  const mountedNodeIds = Array.from(
    new Set(existingMounts.map((m) => m.node_id)),
  );
  const nowMs = (options.now ? options.now() : new Date()).getTime();
  for (const nodeId of mountedNodeIds) requireNodeRoutingEvidence(options.database, nodeId, nowMs);
  if (mountedNodeIds.some((nodeId) =>
    !evaluateNodeStreamActivity(options.database, nodeId, nowMs).isSafeToRestartXray)) {
    throw new TrafficControlDomainError(409, "node_stream_active_cannot_restart_xray");
  }

  // Safety Pre-Probe: verify the new VLESS+TLS port actually exits to the internet BEFORE touching existing :6001!
  if (input.skipPreProbe || !options.xuiClient.testOutbounds) {
    throw new TrafficControlDomainError(409, "exit_preprobe_required");
  }
  {
    const fallbackNodeId =
      (
        options.database
          .prepare(
            "SELECT id FROM xui_nodes WHERE is_enabled = 1 ORDER BY id ASC LIMIT 1",
          )
          .all()[0] as { id: number } | undefined
      )?.id;
    const probeNodeIds = mountedNodeIds.length > 0 ? mountedNodeIds
      : fallbackNodeId === undefined ? [] : [fallbackNodeId];
    if (!probeNodeIds.length) {
      throw new TrafficControlDomainError(409, "exit_preprobe_unavailable");
    }
    for (const probeNodeId of probeNodeIds) {
      const probeNode = options.database
        .prepare("SELECT * FROM xui_nodes WHERE id = ?")
        .all(probeNodeId)[0] as
        | (Record<string, unknown> & { id: number; code: string })
        | undefined;
      if (probeNode) {
        const auth = __trafficInternal.decryptNodeAuth(
          probeNode as never,
          options.encKeyring,
        );
        const tempCred =
          newProxyItem.creds !== null
            ? encryptTrafficSecret(
                JSON.stringify(newProxyItem.creds),
                "res_exit_cred",
                "__temp_upgrade_probe__",
                options.encKeyring,
              )
            : null;
        const tempRow: ExitRow = {
          ...(existingProxyExits[0] ?? ({} as ExitRow)),
          id: 0,
          exit_key: "__temp_upgrade_probe__",
          protocol: newProxyItem.protocol,
          connect_host: newProxyItem.connectHost,
          connect_port: newProxyItem.connectPort,
          cipher_or_flow: newProxyItem.cipherOrFlow,
          cred_key_version: tempCred?.keyVersion ?? null,
          cred_nonce: tempCred?.nonce ?? null,
          cred_ciphertext: tempCred?.ciphertext ?? null,
          cred_tag: tempCred?.tag ?? null,
        };
        const synthOb = buildXrayOutboundObject(
          tempRow,
          "__precheck_upgrade__",
          options.encKeyring,
        );
        let probeResults;
        try {
          probeResults = await options.xuiClient.testOutbounds(auth, {
            outbounds: [synthOb],
            mode: "http",
          });
        } catch {
          throw new TrafficControlDomainError(502, "exit_preprobe_unavailable");
        }
        const probeResult = probeResults[0];
        if (probeResults.length !== 1 || !probeResult || probeResult.tag !== synthOb.tag ||
            probeResult.mode !== "http") {
          throw new TrafficControlDomainError(502, "exit_preprobe_unavailable");
        }
        if (!probeResult.success ||
            (probeResult.httpStatus !== undefined && probeResult.httpStatus !== 204)) {
          throw new TrafficControlDomainError(
            502,
            "exit_preprobe_failed",
            `经中转 ${probeNode.code} 预检新端口未通过，原端口未变更`,
          );
        }
      } else {
        throw new TrafficControlDomainError(409, "exit_preprobe_unavailable");
      }
    }
  }

  const nowIso = (options.now ? options.now() : new Date()).toISOString();
  if (mountedNodeIds.some((nodeId) =>
    !evaluateNodeStreamActivity(options.database, nodeId, Date.parse(nowIso)).isSafeToRestartXray)) {
    throw new TrafficControlDomainError(409, "node_stream_active_cannot_restart_xray");
  }
  let upgradedExitId = 0;
  let consolidatedDuplicateCount = 0;
  let addedLiveChannelCount = 0;

  const tx = options.database.transaction(() => {
    options.database
      .prepare(
        `UPDATE residential_exit_hosts
         SET source_type = 'managed_host',
             primary_ip = COALESCE(primary_ip, ?),
             updated_at = ?
         WHERE id = ?`,
      )
      .run(newProxyItem.primaryIp, nowIso, hostId);

    if (existingProxyExits.length > 0) {
      // Pick the primary exit with the highest binding count (or first by ID)
      let primaryExit = existingProxyExits[0]!;
      let bestBindingCnt = -1;
      for (const cand of existingProxyExits) {
        const cnt = (
          options.database
            .prepare(
              `SELECT COUNT(*) AS cnt FROM traffic_account_bindings
               WHERE lower(COALESCE(desired_exit_group_key, exit_group_key, '')) = ?`,
            )
            .all(cand.exit_key.toLowerCase())[0] as { cnt: number }
        ).cnt;
        if (cnt > bestBindingCnt) {
          bestBindingCnt = cnt;
          primaryExit = cand;
        }
      }
      upgradedExitId = primaryExit.id;
      const encCred =
        newProxyItem.creds !== null
          ? encryptTrafficSecret(
              JSON.stringify(newProxyItem.creds),
              "res_exit_cred",
              primaryExit.exit_key.toLowerCase(),
              options.encKeyring,
            )
          : null;
      const cleanedLabel = primaryExit.label.replace(
        /\s*\(:600\d\)\s*|\s*:600\d\s*/g,
        "",
      ).trim() || newProxyItem.label;

      options.database
        .prepare(
          `UPDATE residential_exits
           SET host_id = ?, label = ?, protocol = ?, connect_host = ?, connect_port = ?,
               egress_ip = COALESCE(?, egress_ip), cipher_or_flow = ?,
               cred_key_version = ?, cred_nonce = ?, cred_ciphertext = ?, cred_tag = ?,
               health_status = 'ok', consecutive_failures = 0, last_probe_error = NULL,
               updated_at = ?
           WHERE id = ?`,
        )
        .run(
          hostId,
          cleanedLabel,
          newProxyItem.protocol,
          newProxyItem.connectHost,
          newProxyItem.connectPort,
          newProxyItem.egressIp,
          newProxyItem.cipherOrFlow,
          encCred?.keyVersion ?? null,
          encCred?.nonce ?? null,
          encCred?.ciphertext ?? null,
          encCred?.tag ?? null,
          nowIso,
          primaryExit.id,
        );

      syncExitNoteMirror(options.database, {
        exitKey: primaryExit.exit_key,
        label: cleanedLabel,
        region: primaryExit.region ?? hostRow.region,
        egressIp: newProxyItem.egressIp ?? primaryExit.egress_ip,
        connectHost: newProxyItem.connectHost,
        nowIso,
      });

      // Consolidate duplicate legacy ports (:6002..:6005) sharing the same egress IP onto primaryExit
      const targetEgressLower = (
        newProxyItem.egressIp ?? newProxyItem.connectHost
      ).toLowerCase();
      const consolidatedKeys = existingProxyExits
        .filter((exit) => exit.id === primaryExit.id ||
          (exit.egress_ip ?? exit.connect_host).toLowerCase() === targetEgressLower)
        .map((exit) => exit.exit_key.toLowerCase());
      if (consolidatedKeys.length > 1) {
        const slots = consolidatedKeys.map(() => "?").join(",");
        const consumers = options.database.prepare(
          `SELECT DISTINCT account_id FROM traffic_account_bindings
           WHERE role <> 'backup' AND (lower(exit_group_key) IN (${slots})
              OR lower(desired_exit_group_key) IN (${slots})) LIMIT 2`,
        ).all(...consolidatedKeys, ...consolidatedKeys);
        if (consumers.length > 1) {
          throw new TrafficControlDomainError(409, "residential_upgrade_account_conflict");
        }
      }
      for (const dup of existingProxyExits) {
        if (dup.id === primaryExit.id) continue;
        const dupEgress = (dup.egress_ip ?? dup.connect_host).toLowerCase();
        if (dupEgress !== targetEgressLower) continue;

        // Re-point any relay outbound tags mounted under dup onto primaryExit so they also upgrade to VLESS+TLS!
        const dupMounts = options.database
          .prepare(
            "SELECT node_id, outbound_tag FROM residential_exit_node_mounts WHERE exit_id = ?",
          )
          .all(dup.id) as Array<{
          readonly node_id: number;
          readonly outbound_tag: string;
        }>;
        for (const dm of dupMounts) {
          options.database
            .prepare(
              `INSERT OR IGNORE INTO residential_exit_node_mounts (
                 exit_id, node_id, outbound_tag, sync_status, desired_action, created_at, updated_at
               ) VALUES (?, ?, ?, 'pending_idle_sync', 'upsert', ?, ?)`,
            )
            .run(primaryExit.id, dm.node_id, dm.outbound_tag, nowIso, nowIso);
        }
        // Re-point any customer bindings referencing dup.exit_key to primaryExit.exit_key
        options.database
          .prepare(
            `UPDATE traffic_account_bindings
             SET exit_group_key = CASE WHEN lower(COALESCE(exit_group_key, '')) = ? THEN ? ELSE exit_group_key END,
                 desired_exit_group_key = CASE WHEN lower(COALESCE(desired_exit_group_key, '')) = ? THEN ? ELSE desired_exit_group_key END,
                 updated_at = ?
             WHERE lower(COALESCE(exit_group_key, '')) = ? OR lower(COALESCE(desired_exit_group_key, '')) = ?`,
          )
          .run(
            dup.exit_key.toLowerCase(),
            primaryExit.exit_key,
            dup.exit_key.toLowerCase(),
            primaryExit.exit_key,
            nowIso,
            dup.exit_key.toLowerCase(),
            dup.exit_key.toLowerCase(),
          );
        options.database
          .prepare("DELETE FROM residential_exits WHERE id = ?")
          .run(dup.id);
        consolidatedDuplicateCount += 1;
      }
    } else {
      const exitKey = `${newProxyItem.connectHost.toLowerCase()}:${newProxyItem.connectPort}`;
      const encCred =
        newProxyItem.creds !== null
          ? encryptTrafficSecret(
              JSON.stringify(newProxyItem.creds),
              "res_exit_cred",
              exitKey,
              options.encKeyring,
            )
          : null;
      const ins = options.database
        .prepare(
          `INSERT INTO residential_exits (
             exit_key, host_id, label, region, isp, exit_class, protocol,
             connect_host, connect_port, egress_ip, cipher_or_flow,
             cred_key_version, cred_nonce, cred_ciphertext, cred_tag,
             allocation_mode, max_accounts, purity_status, health_status,
             created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, 'proxy', ?, ?, ?, ?, ?, ?, ?, ?, ?, 'exclusive', 1, 'clean', 'ok', ?, ?)`,
        )
        .run(
          exitKey,
          hostId,
          newProxyItem.label,
          newProxyItem.region,
          newProxyItem.isp,
          newProxyItem.protocol,
          newProxyItem.connectHost,
          newProxyItem.connectPort,
          newProxyItem.egressIp,
          newProxyItem.cipherOrFlow,
          encCred?.keyVersion ?? null,
          encCred?.nonce ?? null,
          encCred?.ciphertext ?? null,
          encCred?.tag ?? null,
          nowIso,
          nowIso,
        );
      upgradedExitId = Number(ins.lastInsertRowid);
    }

    // Also register any accompanying WireGuard (-wg / -live) channels in the v2 bundle
    for (const extra of parsedItems) {
      if (extra === newProxyItem) continue;
      if (extra.protocol !== "wireguard" && extra.protocol !== "freedom_redirect") {
        continue;
      }
      const extraKey = extra.exitKeySuffix
        ? `${extra.connectHost.toLowerCase()}:${extra.exitKeySuffix}`
        : `${extra.connectHost.toLowerCase()}:${extra.connectPort}`;
      if (options.database.prepare(
        "SELECT id FROM residential_exits WHERE lower(exit_key) = ? AND (host_id IS NULL OR host_id <> ?)",
      ).all(extraKey, hostId).length > 0) {
        throw new TrafficControlDomainError(409, "exit_already_in_pool");
      }
      const encExtra =
        extra.creds !== null
          ? encryptTrafficSecret(
              JSON.stringify(extra.creds),
              "res_exit_cred",
              extraKey,
              options.encKeyring,
            )
          : null;
      options.database
        .prepare(
          `INSERT INTO residential_exits (
             exit_key, host_id, label, region, isp, exit_class, protocol,
             connect_host, connect_port, egress_ip, cipher_or_flow,
             cred_key_version, cred_nonce, cred_ciphertext, cred_tag,
             allocation_mode, max_accounts, purity_status, health_status,
             created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'exclusive', 1, 'clean', 'untested', ?, ?)
           ON CONFLICT(exit_key) DO UPDATE SET
             host_id = excluded.host_id,
             label = excluded.label,
             protocol = excluded.protocol,
             connect_port = excluded.connect_port,
             cred_key_version = COALESCE(excluded.cred_key_version, residential_exits.cred_key_version),
             cred_nonce = COALESCE(excluded.cred_nonce, residential_exits.cred_nonce),
             cred_ciphertext = COALESCE(excluded.cred_ciphertext, residential_exits.cred_ciphertext),
             cred_tag = COALESCE(excluded.cred_tag, residential_exits.cred_tag),
             updated_at = excluded.updated_at`,
        )
        .run(
          extraKey,
          hostId,
          extra.label,
          extra.region ?? hostRow.region,
          extra.isp ?? hostRow.isp,
          extra.exitClass,
          extra.protocol,
          extra.connectHost,
          extra.connectPort,
          extra.egressIp,
          extra.cipherOrFlow,
          encExtra?.keyVersion ?? null,
          encExtra?.nonce ?? null,
          encExtra?.ciphertext ?? null,
          encExtra?.tag ?? null,
          nowIso,
          nowIso,
        );
      addedLiveChannelCount += 1;
    }

    options.database.prepare(
      `UPDATE residential_exit_node_mounts SET sync_status = 'pending_idle_sync',
         desired_action = 'upsert', last_error = NULL, updated_at = ? WHERE exit_id = ?`,
    ).run(nowIso, upgradedExitId);
    recordTrafficEvent(options.database, {
      eventType: "residential_host_upgraded_bundle",
      actorAdminId: adminUserId,
      summary: `Upgraded host ${hostRow.label} to ${newProxyItem.protocol.toUpperCase()} :${newProxyItem.connectPort} (consolidated ${consolidatedDuplicateCount} legacy port(s), +${addedLiveChannelCount} WG channel(s))`,
      details: {
        hostId,
        upgradedExitId,
        protocol: newProxyItem.protocol,
        connectPort: newProxyItem.connectPort,
        consolidatedDuplicateCount,
        addedLiveChannelCount,
      },
      createdAt: nowIso,
    });
  });
  tx();

  if (mountedNodeIds.length === 0) {
    return {
      upgradedExitId,
      consolidatedDuplicateCount,
      addedLiveChannelCount,
      syncedNodes: [],
      queuedIdleNodes: [],
      overview: listResidentialExitPool(options.database, options.now),
    };
  }

  const syncRes = await syncResidentialExitToNodes(options, upgradedExitId, mountedNodeIds, adminUserId)
    .catch(() => { throw new TrafficControlDomainError(502, "residential_upgrade_sync_pending"); });
  return {
    upgradedExitId,
    consolidatedDuplicateCount,
    addedLiveChannelCount,
    syncedNodes: syncRes.syncedNodes,
    queuedIdleNodes: syncRes.queuedIdleNodes,
    overview: syncRes.overview,
  };
}

export type OneClickProvisionMode =
  | "new_account"
  | "attach_account"
  | "mount_only";
export type OneClickProvisionExitSource =
  | "pool"
  | "inline_import"
  | "direct_node";
export type OneClickProvisionPreset =
  | "daily_ai"
  | "mobile_live"
  | "router_wg_live"
  | "combo_live_and_ai"
  | "backup_line";

export interface OneClickProvisionInput {
  readonly mode: OneClickProvisionMode;
  readonly exitSource: OneClickProvisionExitSource;
  readonly exitId?: number | null;
  readonly routerTopology?: RouterTopologySelection;
  readonly inlineRawText?: string | null;
  readonly inlineRegion?: string | null;
  readonly inlineIsp?: string | null;
  readonly inlineAllocationMode?: ResidentialAllocationMode;
  readonly nodeIds: readonly number[];
  readonly preset: OneClickProvisionPreset;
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
  readonly deliverToBuyer?: DeliverToBuyerInput;
  readonly skipPreProbe?: boolean;
  readonly publicWebOrigin?: string;
}

export interface OneClickProvisionCreatedLegView {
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

export interface OneClickProvisionProbeItem {
  readonly nodeId: number;
  readonly nodeCode: string;
  readonly success: boolean;
  readonly delayMs: number | null;
  readonly error: string | null;
}

export interface OneClickProvisionResult {
  readonly mode: OneClickProvisionMode;
  readonly preset: OneClickProvisionPreset;
  readonly account: TrafficAccountView | null;
  readonly subPath: string | null;
  readonly subscriptionUrl: string | null;
  readonly clashSubscriptionUrl: string | null;
  readonly createdLegs: readonly OneClickProvisionCreatedLegView[];
  readonly probeResults: readonly OneClickProvisionProbeItem[];
  readonly preflightStatus: "verified" | "skipped" | "not_applicable";
  readonly deliveryStatus: "ready" | "pending" | "mount_only";
  readonly syncedNodes: readonly string[];
  readonly queuedIdleNodes: readonly string[];
  readonly residentialPool: ResidentialExitPoolOverview;
  readonly routerHandoff?: RouterHandoff & {
    readonly slotGeneration?: number;
    readonly peerSlots?: readonly RouterPeerLease[];
  };
}

function buildAsciiSlug(raw: string, fallbackPrefix: string): string {
  const cleaned = raw
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 24);
  if (cleaned.length >= 2) {
    return cleaned;
  }
  return `${fallbackPrefix}-${randomBytes(3).toString("hex")}`;
}

interface PreparedRouterLeg {
  readonly path: RouterLivePath;
  readonly purpose: "live" | "daily";
  readonly outboundTag: string;
  readonly exitGroupKey: string;
  readonly email: string;
  readonly uuid: string;
  readonly subId: string;
}

interface PreparedRouterRelay {
  readonly nodeId: number;
  readonly nodeCode: string;
  readonly physicalRelayIp: string;
  readonly auth: XuiNodeAuth;
  readonly inbound: XuiInboundSummary;
  readonly before: XuiXrayTemplateSnapshot;
  readonly legs: readonly PreparedRouterLeg[];
}

function fixedLegExitKey(root: Record<string, unknown>, snapshot: XuiXrayTemplateSnapshot,
  inboundTag: string, email: string, outboundTag: string, live: boolean, inboundPort = 443): string {
  const outbounds = root.outbounds as Record<string, unknown>[];
  const blackholes = new Set(outbounds.filter((item) => item.protocol === "blackhole").map((item) => item.tag));
  const rules = (root.routing as {rules: Record<string,unknown>[]}).rules;
  const owned = rules.filter((rule) => Array.isArray(rule.user) &&
    rule.user.some((value) => typeof value === "string" && value.trim().toLowerCase() === email));
  const plain = owned.every((rule) => rule.type === "field" && isDeepStrictEqual(rule.user,[email]) &&
    isDeepStrictEqual(rule.inboundTag,[inboundTag]) &&
    Object.keys(rule).every((key) => ["type","user","inboundTag","network","outboundTag","ruleTag"].includes(key)));
  const correct = live ? owned.length === 2 &&
    owned.some((rule) => rule.network === "udp" && rule.outboundTag === outboundTag) &&
    owned.some((rule) => rule.network === "tcp" && blackholes.has(rule.outboundTag))
    : owned.length === 1 && (owned[0]!.network === "tcp,udp" || owned[0]!.network === undefined) &&
      owned[0]!.outboundTag === outboundTag;
  const last = rules.lastIndexOf(owned.at(-1)!);
  const shadowed = rules.slice(0,last).some((rule) => {
    if (owned.includes(rule)) return false;
    if (Array.isArray(rule.inboundTag) && rule.inboundTag.length > 0 &&
        !rule.inboundTag.includes(inboundTag)) return false;
    return !Array.isArray(rule.user) || rule.user.length === 0;
  });
  const resolved = parseXrayResidentialTopology(snapshot.xraySettingJson).resolveClient({
    inboundPort,inboundTag,clientEmail:email,
  });
  if (!plain || !correct || shadowed || resolved.routeStatus !== "routed" || !resolved.exitGroupKey ||
      resolved.outboundTag !== outboundTag || resolved.isWgCarrierOnly !== live) {
    throw new TrafficControlDomainError(409,"router_fixed_role_unproven");
  }
  return resolved.exitGroupKey;
}

function readRouterResources(database: DatabaseConnection, selection: RouterTopologySelection, nowMs: number,
  owningAccountId: number | null = null) {
  const exitSelections = [
    [selection.primaryExitId, selection.confirmedIps.primaryExit, "primary"] as const,
    [selection.standbyExitId, selection.confirmedIps.standbyExit, "standby"] as const,
  ] as const;
  const exits = exitSelections.map(([id, confirmedIp, role]) => {
    const row = database.prepare("SELECT * FROM residential_exits WHERE id = ?").all(id)[0] as ExitRow | undefined;
    const ip = canonicalRouterIp(row?.egress_ip ?? null);
    if (!row || !ip || ip !== canonicalRouterIp(confirmedIp)) {
      throw new TrafficControlDomainError(409, "router_selection_changed");
    }
    const isPureWgStandby =
      role === "standby" &&
      row.host_id !== null &&
      row.exit_class === "wg_carrier" &&
      row.protocol === "freedom_redirect" &&
      row.connect_port === 51820;
    if (!isPureWgStandby && (row.host_id === null || row.exit_class !== "proxy" || row.protocol === "wireguard")) {
      throw new TrafficControlDomainError(409, "router_exit_identity_unproven");
    }
    const host = database.prepare("SELECT * FROM residential_exit_hosts WHERE id = ?").all(row.host_id)[0] as HostRow | undefined;
    if (host?.source_type !== "managed_host" || canonicalRouterIp(host.primary_ip) !== ip) {
      throw new TrafficControlDomainError(409, "router_exit_identity_unproven");
    }
    const carriers = database.prepare(
      "SELECT * FROM residential_exits WHERE host_id = ? AND exit_class = 'wg_carrier' AND protocol = 'freedom_redirect'",
    ).all(row.host_id) as ExitRow[];
    const carrier = carriers[0];
    if (carriers.length !== 1 || !carrier || canonicalRouterIp(carrier.egress_ip) !== ip ||
        carrier.connect_port !== 51820 || (isPureWgStandby && carrier.id !== row.id)) {
      throw new TrafficControlDomainError(409, "router_carrier_unproven");
    }
    return { row, ip, carrier };
  });
  const [primary, standby] = exits as [typeof exits[number], typeof exits[number]];
  if (primary.ip === standby.ip || primary.row.host_id === standby.row.host_id) {
    throw new TrafficControlDomainError(409, "router_exits_must_be_independent");
  }
  assertResidentialExitAssignable(database, primary.row.exit_key, owningAccountId, { sourceIsWgCarrier: false, nowMs });
  assertResidentialExitAssignable(database, primary.carrier.exit_key, owningAccountId, { sourceIsWgCarrier: true, nowMs });
  const exitAliases = database.prepare(
    "SELECT exit_key, egress_ip, connect_host FROM residential_exits WHERE id NOT IN (?, ?)",
  ).all(primary.row.id, primary.carrier.id) as Pick<ExitRow, "exit_key" | "egress_ip" | "connect_host">[];
  for (const alias of exitAliases) {
    if (canonicalRouterIp(alias.egress_ip ?? alias.connect_host) === primary.ip) {
      assertResidentialExitAssignable(database, alias.exit_key, owningAccountId, { checkExpiry: false });
    }
  }
  if (standby.row.id !== standby.carrier.id) {
    assertResidentialExitAssignable(database, standby.row.exit_key, owningAccountId, { isBackupLeg: true, sourceIsWgCarrier: false, nowMs });
  }
  assertResidentialExitAssignable(database, standby.carrier.exit_key, owningAccountId, { isBackupLeg: true, sourceIsWgCarrier: true, nowMs });
  const relaySelections = [
    [selection.primaryRelayId, selection.confirmedIps.primaryRelay],
    [selection.secondaryRelayId, selection.confirmedIps.secondaryRelay],
  ] as const;
  const relays = relaySelections.map(([id, confirmedIp]) => {
    const node = database.prepare("SELECT * FROM xui_nodes WHERE id = ?").all(id)[0] as
      (Record<string, unknown> & { id: number; code: string; is_enabled: number; relay_ip: string | null }) | undefined;
    const ip = canonicalRouterIp(node?.relay_ip ?? null);
    if (!node || !ip || ip !== canonicalRouterIp(confirmedIp)) {
      throw new TrafficControlDomainError(409, "router_selection_changed");
    }
    if (node.is_enabled !== 1) throw new TrafficControlDomainError(409, "router_relay_unavailable");
    return node;
  });
  const relayIps = relays.map((relay) => canonicalRouterIp(relay.relay_ip));
  if (relayIps[0] === relayIps[1]) {
    throw new TrafficControlDomainError(409, "router_relays_must_be_independent");
  }
  return { primary, standby, relays };
}

function readRouterCapacity(database: DatabaseConnection, exit: ExitRow,
  use: RouterExitCapacity["use"], egressIp: string): RouterExitCapacity {
  const siblings = (database.prepare(`SELECT id, exit_key, egress_ip, connect_host, allocation_mode
    FROM residential_exits`).all() as Pick<ExitRow, "id" | "exit_key" | "egress_ip" | "connect_host" | "allocation_mode">[])
    .filter((row) => canonicalRouterIp(row.egress_ip ?? row.connect_host) === egressIp);
  const ids = new Map(siblings.map((row) => [row.id, row]));
  const names = new Map(siblings.map((row) => [row.exit_key.toLowerCase(), row]));
  for (const row of siblings) {
    const name = row.connect_host.toLowerCase();
    if (!names.has(name) || row.allocation_mode === "exclusive") names.set(name,row);
  }
  const occupants = new Map<number, boolean>();
  if (siblings.length > 0) {
    const idSet = siblings.map(() => "?").join(",");
    const nameSet = [...names].map(() => "?").join(",");
    const bindings = database.prepare(`SELECT b.account_id, m.exit_id,
        lower(COALESCE(b.desired_exit_group_key,b.exit_group_key,'')) AS exit_key
      FROM traffic_account_bindings b LEFT JOIN residential_exit_node_mounts m
      ON m.node_id=b.node_id AND lower(m.outbound_tag)=lower(COALESCE(b.outbound_tag,''))
      WHERE m.exit_id IN (${idSet}) OR lower(COALESCE(b.desired_exit_group_key,b.exit_group_key,'')) IN (${nameSet})`)
      .all(...ids.keys(),...names.keys()) as { account_id: number; exit_id: number | null; exit_key: string }[];
    for (const binding of bindings) {
      const matched = (binding.exit_id === null ? undefined : ids.get(binding.exit_id)) ?? names.get(binding.exit_key);
      occupants.set(binding.account_id, occupants.get(binding.account_id) === true || matched?.allocation_mode === "exclusive");
    }
  }
  const exclusive = exit.allocation_mode === "exclusive";
  const limit = exclusive ? 1 : use === "primary" ? Math.min(2, exit.max_accounts) : Math.max(3, exit.max_accounts);
  return { egressIp, use, exclusive, limit,
    existingAccounts: [...occupants].map(([accountId, exclusive]) => ({ accountId, exclusive })) };
}

function oldRouterWorkUnresolved(database: DatabaseConnection, selection: RouterTopologySelection): boolean {
  return database.prepare(`SELECT 1 FROM traffic_control_events started
      WHERE started.event_type='router_plan_started'
      AND (json_extract(started.details_json,'$.selection.primaryRelayId') IN (?,?)
        OR json_extract(started.details_json,'$.selection.secondaryRelayId') IN (?,?)
        OR json_extract(started.details_json,'$.selection.primaryExitId') IN (?,?)
        OR json_extract(started.details_json,'$.selection.standbyExitId') IN (?,?))
      AND NOT EXISTS (SELECT 1 FROM traffic_control_events terminal
        WHERE terminal.summary=started.summary AND terminal.id>started.id
          AND terminal.event_type IN ('router_plan_ready','router_plan_rolled_back')) LIMIT 1`)
    .all(selection.primaryRelayId,selection.secondaryRelayId,selection.primaryRelayId,selection.secondaryRelayId,
      selection.primaryExitId,selection.standbyExitId,selection.primaryExitId,selection.standbyExitId).length > 0;
}

function normalizeRouterFixedKey(selection: RouterTopologySelection): string {
  const roles = [selection.primaryRelayId,selection.secondaryRelayId,selection.primaryExitId,selection.standbyExitId,
    ...[selection.confirmedIps.primaryRelay,selection.confirmedIps.secondaryRelay,
      selection.confirmedIps.primaryExit,selection.confirmedIps.standbyExit].map(canonicalRouterIp)];
  return `router-fixed:${createHash("sha256").update(JSON.stringify(roles)).digest("hex")}`;
}

function fixedPreparationUnresolved(database: DatabaseConnection, selection: RouterTopologySelection): boolean {
  return pendingRouterFixedPreparation(database,[selection.primaryRelayId,selection.secondaryRelayId],
    [selection.confirmedIps.primaryRelay,selection.confirmedIps.secondaryRelay].map(canonicalRouterIp));
}

async function getRouterFixedSites(
  options: TrafficServiceRuntimeOptions & { readonly allowLocalLoopback?: boolean },
  resources: ReturnType<typeof readRouterResources>,
  inboundIds?: OneClickProvisionInput["inboundIdByNodeId"],
  allowStandardCatchAllBootstrap = false,
) {
  const {database,xuiClient} = options;
  const allowLoopback = options.allowLocalLoopback === true;
  const getXrayTemplate = xuiClient.getXrayTemplate;
  if (!getXrayTemplate) throw new TrafficControlDomainError(409,"xray_template_not_supported");
  const clock = () => (options.now?.() ?? new Date()).getTime();
  const guarded = resources.relays.map((node) => ({
    node, auth: __trafficInternal.decryptNodeAuth(node as never, options.encKeyring),
  }));
  const url0 = new URL(guarded[0]!.auth.baseUrl);
  const url1 = new URL(guarded[1]!.auth.baseUrl);
  const host0 = url0.hostname.replace(/^\[|\]$/g, "");
  const host1 = url1.hostname.replace(/^\[|\]$/g, "");
  const sameRelayEndpoint =
    allowLoopback && host0 === "127.0.0.1" && host1 === "127.0.0.1"
      ? url0.origin === url1.origin
      : host0 === host1;
  if (process.env.ROUTER_STANDARD_XUI_RUNTIME === "true") {
    for (const { node, auth } of guarded) {
      if (
        getNodeRoutingEvidence(database, node.id, clock()) !== "ready" &&
        evaluateNodeStreamActivity(database, node.id, clock()).isSafeToRestartXray
      ) {
        try {
          const freshInbounds = await xuiClient.listInbounds(auth);
          const sampleNow = clock();
          recordNodePollEvidence(database, node.id, freshInbounds, sampleNow - 15_000);
          recordNodePollEvidence(database, node.id, freshInbounds, sampleNow);
        } catch {
          // Unreachable relay remains not-ready and fails closed below.
        }
      }
    }
  }
  if (guarded.some(({ node, auth }) => {
    const parsedUrl = new URL(auth.baseUrl);
    const host = parsedUrl.hostname.replace(/^\[|\]$/g, "");
    const effectivePort = Number(parsedUrl.port || (parsedUrl.protocol === "https:" ? "443" : "80"));
    const sameIpBlocked =
      process.env.ROUTER_STANDARD_XUI_RUNTIME === "true"
        ? canonicalRouterIp(node.relay_ip) === canonicalRouterIp(host) && effectivePort === 443
        : canonicalRouterIp(node.relay_ip) === canonicalRouterIp(host);
    return getNodeRoutingEvidence(database,node.id,clock()) !== "ready" || sameIpBlocked;
  }) || sameRelayEndpoint) {
    throw new TrafficControlDomainError(409, "router_relay_not_safe");
  }
  const canAutoBootstrapStandard =
    allowStandardCatchAllBootstrap && process.env.ROUTER_STANDARD_XUI_RUNTIME === "true";
  return Promise.all(guarded.map(async ({node,auth}) => {
    const before = await getXrayTemplate.call(xuiClient,auth);
    const panelHost = new URL(auth.baseUrl).hostname.replace(/^\[|\]$/g, "");
    const explicitInbound = inboundIds?.[String(node.id)];
    const allowLoopbackHighPort =
      allowLoopback && panelHost === "127.0.0.1" && explicitInbound !== undefined;
    if (!before) {
      throw new TrafficControlDomainError(409,"router_blackhole_required");
    }
    if (!canAutoBootstrapStandard && !allowLoopbackHighPort && !hasPort443CatchAllBlackhole(before.xraySettingJson)) {
      throw new TrafficControlDomainError(409,"router_blackhole_required");
    }
    const inbounds = await xuiClient.listInbounds(auth);
    const candidates = inbounds.filter((item) => item.enabled &&
      (item.port === 443 || (allowLoopbackHighPort && item.port >= 1024 && item.port <= 65535)) &&
      item.protocol.toLowerCase() === "vless" && item.security === "reality" &&
      (explicitInbound === undefined || item.id === explicitInbound) &&
      !isProtectedProbeIdentifier({inboundPort:item.port,inboundRemark:item.remark}));
    const inbound = candidates[0];
    if (candidates.length !== 1 || !inbound?.tag || inbound.defaultFlow !== "xtls-rprx-vision") {
      throw new TrafficControlDomainError(409,"router_reality_inbound_unproven");
    }
    let needsCatchAllBootstrap = false;
    const portHasBh = inbound.port !== 443 || hasPort443CatchAllBlackhole(before.xraySettingJson);
    let fixedCatchAllOk = false;
    if (portHasBh) {
      try {
        requireRouterFixedCatchAll(before,inbound.tag);
        fixedCatchAllOk = true;
      } catch {
        fixedCatchAllOk = false;
      }
    }
    if (!portHasBh || !fixedCatchAllOk) {
      if (!canAutoBootstrapStandard) {
        throw new TrafficControlDomainError(409, !portHasBh ? "router_blackhole_required" : "router_fixed_routes_changed");
      }
      // On a fresh or NSP-routed standard 3x-ui relay, only auto-bootstrap the inbound catch-all blackhole
      // when zero existing clients on that inbound would lose direct routing.
      let allExistingClientsExplicitlyRouted = true;
      if (inbound.clients.length > 0) {
        try {
          const parsedTpl = JSON.parse(before.xraySettingJson) as { routing?: { rules?: Array<{ user?: unknown }> } };
          const tplRules = Array.isArray(parsedTpl.routing?.rules) ? parsedTpl.routing!.rules : [];
          const routedEmails = new Set<string>();
          for (const r of tplRules) {
            if (Array.isArray(r?.user)) {
              for (const u of r.user) {
                if (typeof u === "string" && u.trim()) routedEmails.add(u.trim().toLowerCase());
              }
            }
          }
          allExistingClientsExplicitlyRouted = inbound.clients.every((c) =>
            routedEmails.has(c.clientEmail.trim().toLowerCase()),
          );
        } catch {
          allExistingClientsExplicitlyRouted = false;
        }
      }
      if (!allExistingClientsExplicitlyRouted) {
        throw new TrafficControlDomainError(409,"router_blackhole_required");
      }
      needsCatchAllBootstrap = true;
    }
    const location: RouterFixedRelayLocation = {
      nodeId:node.id,managementTarget:routerManagementTarget(auth),physicalRelayIp:canonicalRouterIp(node.relay_ip)!,
      inboundId:inbound.id,inboundTag:inbound.tag,
    };
    return {node,auth,before,inbound,inbounds,location,needsCatchAllBootstrap};
  }));
}

function routerTopologyMatches(left: XuiXrayTemplateSnapshot | null, right: XuiXrayTemplateSnapshot): boolean {
  if (!left) return false;
  const a = JSON.parse(left.xraySettingJson);
  const b = JSON.parse(right.xraySettingJson);
  return isDeepStrictEqual(a.outbounds,b.outbounds) && isDeepStrictEqual(a.routing,b.routing);
}

function readRouterFixedMount(database: DatabaseConnection, nodeId: number, exitId: number) {
  const mounts = database.prepare(`SELECT outbound_tag,sync_status,desired_action FROM residential_exit_node_mounts
    WHERE node_id=? AND exit_id=?`).all(nodeId,exitId) as Pick<MountRow,"outbound_tag"|"sync_status"|"desired_action">[];
  const mount = mounts[0];
  if (mounts.length > 1 || (mount && (mount.sync_status !== "synced" || mount.desired_action !== "upsert"))) {
    throw new TrafficControlDomainError(409,"router_mount_state_unproven");
  }
  return mount;
}

function verifyRouterFixedOutbound(outbounds: Record<string,unknown>[], expected: Record<string,unknown>, required: boolean): void {
  const matches = outbounds.filter((entry) => String(entry.tag).toLowerCase() === String(expected.tag).toLowerCase());
  if (required ? matches.length !== 1 || !isDeepStrictEqual(matches[0],expected) : matches.length !== 0) {
    throw new TrafficControlDomainError(409,"router_outbound_drift");
  }
}

/** Called by trusted maintenance code, never by one-click delivery. */
export async function prepareRouterFixedGroup(
  options: TrafficServiceRuntimeOptions & {readonly allowLocalLoopback?: boolean},
  selection: RouterTopologySelection,
  requestedPeers: Readonly<Record<RouterPeerRole,RouterPeerSlot>>,
  actorAdminId: number,
  inboundIds?: OneClickProvisionInput["inboundIdByNodeId"],
): Promise<PreparedRouterFixedGroup> {
  const {database,xuiClient} = options;
  const {getXrayTemplate,routerSlotRuntime:runtime} = xuiClient;
  if (!getXrayTemplate || !runtime?.prepareFixedTopology || !runtime.readFixedTopology) {
    throw new TrafficControlDomainError(409,"router_fixed_maintenance_unavailable");
  }
  const clock = () => (options.now?.() ?? new Date()).getTime();
  const at = () => new Date(clock()).toISOString();
  const key = normalizeRouterFixedKey(selection);
  const relayIds = [selection.primaryRelayId,selection.secondaryRelayId] as const;
  const assertNoPendingWork = () => {
    if (oldRouterWorkUnresolved(database,selection) || fixedPreparationUnresolved(database,selection) ||
      database.prepare(`SELECT 1 FROM router_slot_claims WHERE kind='relay_work' AND scope IN (?,?) LIMIT 1`)
        .all(...relayIds.map(String)).length > 0) {
      throw new TrafficControlDomainError(409,"router_plan_manual_recovery");
    }
  };
  assertNoPendingWork();
  const resources = readRouterResources(database,selection,clock());
  const recorded = readPreparedRouterFixedGroup(database,key);
  const sites = await getRouterFixedSites(
    options,
    resources,
    inboundIds,
    !recorded && process.env.ROUTER_STANDARD_XUI_RUNTIME === "true",
  );
  const primary = {hostId:resources.primary.row.host_id!,carrierExitId:resources.primary.carrier.id,egressIp:resources.primary.ip};
  const standby = {hostId:resources.standby.row.host_id!,carrierExitId:resources.standby.carrier.id,egressIp:resources.standby.ip};
  const [primaryInventory,standbyInventory] = await Promise.all([
    awaitRouterRuntime(runtime.readPeerSlots(primary)),awaitRouterRuntime(runtime.readPeerSlots(standby)),
  ]);
  const peers = (["e1_business","e1_probe","e2_business"] as const).map((role) => {
    const standbyRole = role === "e2_business";
    const slot = requestedPeers[role];
    const inventory = standbyRole ? standbyInventory : primaryInventory;
    if (!slot || !inventory.some((candidate) => isDeepStrictEqual(candidate,slot))) {
      throw new TrafficControlDomainError(409,"router_fixed_inventory_unproven");
    }
    return {role,...(standbyRole ? standby : primary),cidr:slot.cidr,serverAddress:slot.serverAddress,clientAddress:slot.clientAddress};
  });
  if (new Set(peers.map((peer) => peer.cidr)).size !== 3) {
    throw new TrafficControlDomainError(409,"router_fixed_inventory_unproven");
  }
  for (const peer of peers) assertPeerSlot(peer);

  const id = key.slice("router-fixed:".length);
  const group: RouterFixedSlotGroup = {id,peers,relays:sites.map(({location},index) => {
    const stem = `fixed-${id.slice(0,24)}-r${index+1}`;
    return {...location,emails:{liveE1:`${stem}-a`,liveE2:`${stem}-b`,dailyE1:`${stem}-daily`}};
  })};
  const digestFor = (snapshot: XuiXrayTemplateSnapshot, relay: RouterFixedSlotGroup["relays"][number]) =>
    fixedRouterRoutingDigest(snapshot,{fixedInboundTag:relay.inboundTag,
      clients:Object.values(relay.emails).map((clientEmail) => ({clientEmail}))});
    const verifyRunning = (auth: XuiNodeAuth, relay: RouterFixedSlotGroup["relays"][number], snapshot: XuiXrayTemplateSnapshot) =>
    requireNativeFixedRouting(xuiClient,auth,{fixedInboundTag:relay.inboundTag,
      clients:Object.values(relay.emails).map((clientEmail) => ({clientEmail}))},snapshot);
  if (recorded) {
    if (!isDeepStrictEqual(group,recorded.group)) throw new TrafficControlDomainError(409,"router_fixed_inventory_changed");
    for (const [index,{auth,before}] of sites.entries()) {
      const relay = group.relays[index]!;
      const actual = await awaitRouterRuntime(runtime.readFixedTopology(auth,relay,before));
      const digest = recorded.routingDigests.find((item) => item.nodeId === relay.nodeId)?.digest;
      if (!actual || digestFor(before,relay) !== digest || digestFor(actual,relay) !== digest) {
        throw new TrafficControlDomainError(409,"router_fixed_routes_changed");
      }
      await verifyRunning(auth,relay,before);
      const root = validateXrayConfigIntegrity(before.xraySettingJson,options.allowLocalLoopback === true);
      for (const exit of [resources.primary.carrier,resources.standby.carrier,resources.primary.row]) {
        const mount = readRouterFixedMount(database,relay.nodeId,exit.id);
        if (!mount) throw new TrafficControlDomainError(409,"router_mount_state_unproven");
        verifyRouterFixedOutbound(root.outbounds as Record<string,unknown>[],
          buildXrayOutboundObject(exit,mount.outbound_tag,options.encKeyring,options.allowLocalLoopback === true),true);
      }
    }
    return recorded;
  }
  const occupiedPeers = await Promise.all(peers.map((peer) => awaitRouterRuntime(runtime.readPeer(peer))));
  if (occupiedPeers.some((peer) => peer !== null)) {
    throw new TrafficControlDomainError(409,"router_fixed_group_occupied");
  }

  const changes = await Promise.all(sites.map(async ({node,auth,before,inbound,inbounds,needsCatchAllBootstrap},index) => {
    if (!evaluateNodeStreamActivity(database,node.id,clock()).isSafeToRestartXray) {
      throw new TrafficControlDomainError(409,"router_fixed_maintenance_unavailable");
    }
    const relay = group.relays[index]!;
    const running = await awaitRouterRuntime(runtime.readFixedTopology!(auth,relay,before));
    if (!routerTopologyMatches(running,before)) {
      throw new TrafficControlDomainError(409,"router_fixed_routes_changed");
    }
    if (!needsCatchAllBootstrap) {
      await requireNativeFixedRouting(xuiClient,auth,{fixedInboundTag:relay.inboundTag,clients:[]},before);
    }
    const root = validateXrayConfigIntegrity(before.xraySettingJson,options.allowLocalLoopback === true);
    const outbounds = [...root.outbounds as Record<string,unknown>[]];
    if (needsCatchAllBootstrap && !outbounds.some((ob) => String(ob.protocol ?? "").toLowerCase() === "blackhole")) {
      outbounds.push({ tag: "blocked", protocol: "blackhole", settings: {} });
    }
    const roles = [[relay.emails.liveE1,resources.primary.carrier,true],
      [relay.emails.liveE2,resources.standby.carrier,true],[relay.emails.dailyE1,resources.primary.row,false]] as const;
    const rawRules = (root.routing as {rules:Record<string,unknown>[]}).rules;
    const rules = needsCatchAllBootstrap
      ? [
          ...rawRules,
          {
            type: "field",
            network: "tcp,udp",
            inboundTag: [relay.inboundTag],
            outboundTag: String(
              outbounds.find((ob) => String(ob.protocol ?? "").toLowerCase() === "blackhole")?.tag ?? "blocked",
            ),
          },
        ]
      : rawRules;
    const localMounts: Array<{exitId:number;tag:string}> = [];
    const intended = roles.map(([email,exit,live]) => {
      if (rules.some((rule) => Array.isArray(rule.user) && rule.user.some((user) =>
          typeof user === "string" && user.trim().toLowerCase() === email)) ||
          inbounds.some((inbound) => inbound.clients.some((client) => client.clientEmail.trim().toLowerCase() === email))) {
        throw new TrafficControlDomainError(409,"router_fixed_group_occupied");
      }
      const mount = readRouterFixedMount(database,node.id,exit.id);
      const tag = mount?.outbound_tag ?? `nsp-exit-${exit.id}${live ? "-live" : ""}`;
      const outbound = buildXrayOutboundObject(exit,tag,options.encKeyring,options.allowLocalLoopback === true);
      verifyRouterFixedOutbound(outbounds,outbound,mount !== undefined);
      if (!mount) {
        outbounds.push(outbound);
        localMounts.push({exitId:exit.id,tag});
      }
      return {email,exit,live,tag};
    });
    let json = JSON.stringify({
      ...root,
      outbounds,
      routing: { ...(root.routing as Record<string, unknown>), rules },
    });
    for (const {email,exit,live,tag} of intended) {
      const candidate = applySurgicalPort443ClientRoute(json,{clientEmail:email,exitKey:exit.exit_key,
        explicitOutboundTag:tag,role:live ? "live" : "app",channelMode:live ? "wg_carrier" : "socks_app",
        inboundTag:relay.inboundTag,inboundPort:inbound.port});
      const next = JSON.parse(candidate.xraySettingJson);
      for (const rule of next.routing.rules) {
        if (rule.user?.length === 1 && rule.user[0] === email) rule.inboundTag = [relay.inboundTag];
      }
      json = JSON.stringify(next);
    }
    const next = {...before,xraySettingJson:json};
    requireRouterFixedCatchAll(next,relay.inboundTag);
    const candidateRoot = validateXrayConfigIntegrity(json,options.allowLocalLoopback === true);
    if ((inbound.port === 443 && !hasPort443CatchAllBlackhole(json)) ||
        !isDeepStrictEqual(JSON.parse(json).routing.rules.filter((rule: {user?: string[]}) =>
          !rule.user?.some((user) => Object.values(relay.emails).includes(user))),rules)) {
      throw new TrafficControlDomainError(409,"router_fixed_routes_changed");
    }
    for (const {email,live,tag} of intended) fixedLegExitKey(candidateRoot,next,relay.inboundTag,email,tag,live,inbound.port);
    return {relay,auth,before,next,localMounts,digest:digestFor(next,relay)};
  }));
  database.transaction(() => {
    assertNoPendingWork();
    if (readPreparedRouterFixedGroup(database,key) ||
        !isDeepStrictEqual(readRouterResources(database,selection,clock()),resources)) {
      throw new TrafficControlDomainError(409,"router_fixed_inventory_changed");
    }
    for (const peer of peers) {
      if (database.prepare("SELECT 1 FROM router_slot_claims WHERE kind='peer' AND scope=? AND slot=?")
        .all(String(peer.hostId),peer.cidr).length ||
        database.prepare(`SELECT 1 FROM traffic_control_events t JOIN json_each(t.details_json,'$.group.peers') p
          WHERE t.event_type='router_fixed_prepare_started' AND t.summary<>?
          AND (json_extract(p.value,'$.hostId')=? OR json_extract(p.value,'$.egressIp')=?)
          AND json_extract(p.value,'$.cidr')=? LIMIT 1`).all(key,peer.hostId,peer.egressIp,peer.cidr).length) {
        throw new TrafficControlDomainError(409,"router_fixed_group_occupied");
      }
    }
    recordTrafficEvent(database,{eventType:"router_fixed_prepare_started",actorAdminId,summary:key,details:{group},createdAt:at()});
  }).immediate();

  try {
    for (const {relay,auth,before,next} of changes) {
      const now = clock();
      if (getNodeRoutingEvidence(database,relay.nodeId,now) !== "ready" ||
          !evaluateNodeStreamActivity(database,relay.nodeId,now).isSafeToRestartXray) {
        throw new RouterSlotError("router_fixed_maintenance_unavailable");
      }
      const ack = await awaitRouterRuntime(runtime.prepareFixedTopology(auth,{groupId:id,relay,previous:before,next}));
      if (ack?.groupId !== id || ack.managementTarget !== relay.managementTarget || ack.isolatedMaintenance !== true) {
        throw new RouterSlotError("router_fixed_prepare_unknown");
      }
    }
    for (const {relay,auth,next} of changes) {
      const stored = await awaitRouterRuntime(getXrayTemplate.call(xuiClient,auth));
      const running = await awaitRouterRuntime(runtime.readFixedTopology(auth,relay,stored));
      if (!routerTopologyMatches(stored,next) || !routerTopologyMatches(running,next)) {
        throw new RouterSlotError("router_fixed_routes_changed");
      }
      await verifyRunning(auth,relay,next);
    }
    const prepared = {group,routingDigests:changes.map(({relay,digest}) => ({nodeId:relay.nodeId,digest}))};
    database.transaction(() => {
      const now = at();
      if (!isDeepStrictEqual(readRouterResources(database,selection,Date.parse(now)),resources)) {
        throw new RouterSlotError("router_resource_changed");
      }
      for (const {relay,localMounts,next} of changes) {
        for (const mount of localMounts) database.prepare(`INSERT INTO residential_exit_node_mounts
          (exit_id,node_id,outbound_tag,sync_status,desired_action,last_synced_at,created_at,updated_at)
          VALUES (?,?,?,'synced','upsert',?,?,?)`).run(mount.exitId,relay.nodeId,mount.tag,now,now,now);
        setCachedNodeExitGroups(database,relay.nodeId,parseXrayResidentialTopology(next.xraySettingJson).exitGroups);
      }
      recordTrafficEvent(database,{eventType:"router_fixed_prepared",actorAdminId,summary:key,details:prepared,createdAt:now});
    }).immediate();
    return prepared;
  } catch {
    throw new TrafficControlDomainError(502,"router_fixed_prepare_manual_recovery");
  }
}

async function provisionRouterTopology(
  options: TrafficServiceRuntimeOptions & { readonly allowLocalLoopback?: boolean; readonly autoPrepareFixedGroup?: boolean },
  input: OneClickProvisionInput,
  selection: RouterTopologySelection,
  adminUserId: number,
  adminEmail: string,
): Promise<OneClickProvisionResult> {
  const { database, xuiClient } = options;
  if (input.mode !== "new_account" || input.preset !== "router_wg_live" ||
      input.exitSource !== "pool" || input.exitId !== selection.primaryExitId ||
      input.nodeIds.length !== 2 || input.nodeIds[0] !== selection.primaryRelayId ||
      input.nodeIds[1] !== selection.secondaryRelayId || input.skipPreProbe ||
      input.deliverToBuyer !== undefined || input.serviceId != null || input.grantId != null ||
      input.accountId != null || input.accountKey != null) {
    throw new TrafficControlDomainError(400, "invalid_router_topology");
  }
  const { getXrayTemplate, verifyRouterDailyPath, verifyRouterWireGuardPath, routerSlotRuntime } = xuiClient;
  const at = () => (options.now?.() ?? new Date()).toISOString();
  const clock = () => (options.now?.() ?? new Date()).getTime();
  const accountKey = `router-${selection.requestId}`;
  const digest = createHash("sha256").update(JSON.stringify([
    selection.primaryRelayId, selection.secondaryRelayId, selection.primaryExitId, selection.standbyExitId,
    ...[selection.confirmedIps.primaryRelay, selection.confirmedIps.secondaryRelay,
      selection.confirmedIps.primaryExit, selection.confirmedIps.standbyExit].map(canonicalRouterIp),
    ...input.nodeIds.map((node) => input.inboundIdByNodeId?.[String(node)] ?? null),
    input.displayName?.trim() ?? "", input.monthlyQuotaBytes ?? 500 * 1024 * 1024 * 1024,
    input.cycleDays ?? 30, input.standaloneEndsAt ?? null, input.autoEnforce !== false, input.note?.trim() ?? null,
  ])).digest("hex");
  function handoff(accountId: number, result: Pick<OneClickProvisionResult, "routerHandoff" | "syncedNodes" | "probeResults">) {
    const account = listTrafficAccounts(database, options.now).find((item) => item.id === accountId) ?? null;
    if (account === null || !result.routerHandoff) throw new TrafficControlDomainError(409, "router_plan_manual_recovery");
    return {
      ...result, mode: input.mode, preset: input.preset, account,
      subPath: null, subscriptionUrl: null, clashSubscriptionUrl: null, createdLegs: [],
      preflightStatus: "verified", deliveryStatus: "pending", queuedIdleNodes: [],
      residentialPool: listResidentialExitPool(database, options.now),
    } as const;
  }
  const previous = byRouterRequest(database, selection.requestId);
  if (previous) {
    if (previous.request_digest !== digest) throw new TrafficControlDomainError(409, "router_request_changed");
    if (previous.state === "ready" && previous.account_id !== null) {
      const prior = __trafficInternal.queryFirst<{ details_json: string }>(database,
        `SELECT details_json FROM traffic_control_events WHERE account_id=? AND event_type='router_plan_ready'
         AND json_extract(details_json,'$.generation')=? ORDER BY id DESC LIMIT 1`,
        previous.account_id, previous.generation);
      if (prior) return handoff(previous.account_id, JSON.parse(prior.details_json).result);
    }
    throw new TrafficControlDomainError(409, previous.state === "frozen" ? "router_plan_manual_recovery" : "router_request_already_used");
  }
  if (!getXrayTemplate || !verifyRouterDailyPath || !verifyRouterWireGuardPath) {
    throw new TrafficControlDomainError(409, "router_path_evidence_unavailable");
  }
  if (!routerSlotRuntime?.readFixedTopology ||
      !routerSlotRuntime.readFixedBaseline || !routerSlotRuntime.readRetiredCounters) {
    throw new TrafficControlDomainError(409, "router_hot_runtime_unavailable");
  }
  if (oldRouterWorkUnresolved(database, selection) || fixedPreparationUnresolved(database,selection)) {
    throw new TrafficControlDomainError(409,"router_plan_manual_recovery");
  }

  const resources = readRouterResources(database, selection, clock());
  const prepared: PreparedRouterRelay[] = [];
  const probeResults: OneClickProvisionProbeItem[] = [];
  const catalogKey = normalizeRouterFixedKey(selection);
  let preparedGroup = readPreparedRouterFixedGroup(database,catalogKey);
  const autoPrepareEnabled =
    options.autoPrepareFixedGroup === true ||
    process.env.ROUTER_AUTO_PREPARE_ON_PROVISION === "true" ||
    process.env.ROUTER_STANDARD_XUI_RUNTIME === "true";
  if (!preparedGroup && autoPrepareEnabled && routerSlotRuntime.prepareFixedTopology) {
    const primaryTarget = {
      hostId: resources.primary.row.host_id!,
      carrierExitId: resources.primary.carrier.id,
      egressIp: resources.primary.ip,
    };
    const standbyTarget = {
      hostId: resources.standby.row.host_id!,
      carrierExitId: resources.standby.carrier.id,
      egressIp: resources.standby.ip,
    };
    const [pInventory, sInventory] = await Promise.all([
      awaitRouterRuntime(routerSlotRuntime.readPeerSlots(primaryTarget)),
      awaitRouterRuntime(routerSlotRuntime.readPeerSlots(standbyTarget)),
    ]).catch(() => {
      throw new TrafficControlDomainError(409, "router_peer_inventory_unproven");
    });
    const usedOnHost = (hostId: number, egressIp: string): Set<string> => {
      const claimed = (
        database
          .prepare("SELECT slot FROM router_slot_claims WHERE kind = 'peer' AND scope = ?")
          .all(String(hostId)) as Array<{ slot: string }>
      ).map((r) => r.slot);
      const preparedRows = (
        database
          .prepare(
            `SELECT json_extract(p.value, '$.cidr') AS cidr
             FROM traffic_control_events t
             JOIN json_each(t.details_json, '$.group.peers') p
             WHERE t.event_type = 'router_fixed_prepare_started'
               AND (json_extract(p.value, '$.hostId') = ? OR json_extract(p.value, '$.egressIp') = ?)`,
          )
          .all(hostId, egressIp) as Array<{ cidr: string | null }>
      )
        .map((r) => r.cidr)
        .filter((c): c is string => typeof c === "string" && c.length > 0);
      return new Set([...claimed, ...preparedRows]);
    };
    const usedPrimary = usedOnHost(primaryTarget.hostId, primaryTarget.egressIp);
    const usedStandby = usedOnHost(standbyTarget.hostId, standbyTarget.egressIp);
    const freePrimary = [...pInventory]
      .sort((a, b) => a.cidr.localeCompare(b.cidr))
      .filter((s) => !usedPrimary.has(s.cidr));
    if (freePrimary.length < 2) {
      throw new TrafficControlDomainError(409, "router_peer_slots_full");
    }
    const e1Business = freePrimary[0]!;
    const e1Probe = freePrimary[1]!;
    const freeStandby = [...sInventory]
      .sort((a, b) => a.cidr.localeCompare(b.cidr))
      .filter((s) => !usedStandby.has(s.cidr) && s.cidr !== e1Business.cidr && s.cidr !== e1Probe.cidr);
    if (freeStandby.length < 1) {
      throw new TrafficControlDomainError(409, "router_peer_slots_full");
    }
    const e2Business = freeStandby[0]!;
    preparedGroup = await prepareRouterFixedGroup(
      options,
      selection,
      {
        e1_business: e1Business,
        e1_probe: e1Probe,
        e2_business: e2Business,
      },
      adminUserId,
      input.inboundIdByNodeId,
    );
  }
  const sites = await getRouterFixedSites(options, resources, input.inboundIdByNodeId);
  const group = preparedGroup?.group;
  if (!group || !/^[a-zA-Z0-9._-]{1,96}$/.test(group.id) || !Array.isArray(group.relays) ||
      group.relays.length !== 2 || !Array.isArray(group.peers) || group.peers.length !== 3) {
    throw new TrafficControlDomainError(409,"router_fixed_inventory_unproven");
  }
  const usedEmails = new Set<string>();
  for (const [index,{node,auth,before,inbound,inbounds,location}] of sites.entries()) {
    const slot = group.relays.find((entry) => entry.nodeId === location.nodeId);
    if (!slot || slot.managementTarget !== location.managementTarget || slot.physicalRelayIp !== location.physicalRelayIp ||
        slot.inboundId !== inbound.id ||
        slot.inboundTag !== location.inboundTag || !slot.emails) {
      throw new TrafficControlDomainError(409,"router_fixed_inventory_unproven");
    }
    const root = validateXrayConfigIntegrity(before.xraySettingJson, options.allowLocalLoopback === true);
    const outbounds = root.outbounds as Array<Record<string, unknown>>;
    const paths = index === 0 ? ["R1E1","R1E2","R1E1"] as const : ["R2E1","R2E2","R2E1"] as const;
    const legExits = [resources.primary.carrier,resources.standby.carrier,resources.primary.row];
    const legs: PreparedRouterLeg[] = [];
    for (const [legIndex,exit] of legExits.entries()) {
      const daily = legIndex === 2;
      const email = [slot.emails.liveE1,slot.emails.liveE2,slot.emails.dailyE1][legIndex];
      if (typeof email !== "string" || !/^[a-z0-9][a-z0-9@._-]{0,95}$/.test(email) ||
        usedEmails.has(email) || isProtectedProbeIdentifier({clientEmail:email}) ||
        inbounds.some((item) => item.clients.some((client) => client.clientEmail.trim().toLowerCase() === email))) {
        throw new TrafficControlDomainError(409,"router_fixed_inventory_unproven");
      }
      usedEmails.add(email);
      const mount = readRouterFixedMount(database,node.id,exit.id);
      if (!mount) throw new TrafficControlDomainError(409,"router_mount_state_unproven");
      const tag = mount.outbound_tag;
      const outbound = buildXrayOutboundObject(exit,tag,options.encKeyring,options.allowLocalLoopback === true);
      verifyRouterFixedOutbound(outbounds,outbound,true);
      const exitGroupKey = fixedLegExitKey(root,before,location.inboundTag,email,tag,!daily,inbound.port);
      if (daily) {
        const probe = await verifyRouterDailyPath.call(xuiClient,auth,{outbound,expectedEgressIp:resources.primary.ip});
        if (probe.tag !== tag || probe.httpStatus !== 204 ||
            canonicalRouterIp(probe.observedEgressIp) !== resources.primary.ip) {
          throw new TrafficControlDomainError(502,"router_daily_path_unverified");
        }
        probeResults.push({nodeId:node.id,nodeCode:node.code,success:true,delayMs:probe.delayMs,error:null});
      } else {
        const expectedEgressIp = legIndex === 0 ? resources.primary.ip : resources.standby.ip;
        const evidence = await verifyRouterWireGuardPath.call(xuiClient,auth,{outbound,expectedEgressIp});
        if (evidence.tag !== tag || !evidence.handshake ||
            canonicalRouterIp(evidence.observedEgressIp) !== expectedEgressIp) {
          throw new TrafficControlDomainError(502,"router_wireguard_path_unverified");
        }
        probeResults.push({nodeId:node.id,nodeCode:node.code,success:true,delayMs:null,error:null});
      }
      legs.push({path:paths[legIndex]!,purpose:daily ? "daily" : "live",
        outboundTag:tag,exitGroupKey,email,uuid:randomUUID(),subId:randomBytes(8).toString("hex")});
    }
    prepared.push({nodeId:node.id,nodeCode:node.code,physicalRelayIp:location.physicalRelayIp,auth,inbound,before,legs});
  }
  const relayIdentity: RouterLeasedRelay[] = prepared.map((relay) => {
    const identity = {nodeId:relay.nodeId,managementTarget:routerManagementTarget(relay.auth),physicalRelayIp:relay.physicalRelayIp,
      fixedInboundTag:relay.inbound.tag,
      ...(relay.inbound.port !== 443 ? { fixtureInboundPort: relay.inbound.port } : {}),
      clients:relay.legs.map((leg) => ({inboundId:relay.inbound.id,clientUuid:leg.uuid,clientEmail:leg.email,
        subId:leg.subId,flow:leg.purpose === "daily" ? "" : relay.inbound.defaultFlow}))};
    const digest = fixedRouterRoutingDigest(relay.before,identity);
    if (preparedGroup?.routingDigests.find((entry) => entry.nodeId === relay.nodeId)?.digest !== digest) {
      throw new TrafficControlDomainError(409,"router_fixed_routes_changed");
    }
    return {...identity,fixedRoutingDigest:digest};
  });
  const primary = {hostId:resources.primary.row.host_id!,carrierExitId:resources.primary.carrier.id,egressIp:resources.primary.ip};
  const standby = {hostId:resources.standby.row.host_id!,carrierExitId:resources.standby.carrier.id,egressIp:resources.standby.ip};
  let reserved: ReturnType<typeof reserveRouterSlots>;
  try {
    const [primarySlots, standbySlots] = await Promise.all([
      awaitRouterRuntime(routerSlotRuntime.readPeerSlots(primary)), awaitRouterRuntime(routerSlotRuntime.readPeerSlots(standby)),
    ]).catch(() => { throw new RouterSlotError("router_peer_inventory_unproven"); });
    const peerCandidates = (["e1_business","e1_probe","e2_business"] as const).map((role) => {
      const peer = group.peers.find((entry) => entry.role === role);
      const selected = role === "e2_business" ? standby : primary;
      const inventory = role === "e2_business" ? standbySlots : primarySlots;
      const slot = peer && {cidr:peer.cidr,serverAddress:peer.serverAddress,clientAddress:peer.clientAddress};
      if (!peer || !slot || peer.hostId !== selected.hostId || peer.carrierExitId !== selected.carrierExitId ||
          peer.egressIp !== selected.egressIp || !inventory.some((entry) => isDeepStrictEqual(entry,slot))) {
        throw new RouterSlotError("router_fixed_inventory_unproven");
      }
      return {role,...selected,slots:[slot]};
    });
    reserved = reserveRouterSlots(database, {
      requestId:selection.requestId,digest,relays:relayIdentity,peers:peerCandidates,fixedGroupId:group.id,deferredDevicePeers:true,
      ...(routerSlotRuntime.readManagedMeter ? {managedMeter:true as const} : {}),
      readCapacity: () => {
        if (oldRouterWorkUnresolved(database,selection) || fixedPreparationUnresolved(database,selection) ||
          !isDeepStrictEqual(readPreparedRouterFixedGroup(database,catalogKey),preparedGroup)) {
          throw new RouterSlotError("router_plan_manual_recovery");
        }
        const current = readRouterResources(database, selection, clock());
        if (!isDeepStrictEqual(current, resources)) throw new RouterSlotError("router_resource_changed");
        return [readRouterCapacity(database, current.primary.row, "primary", current.primary.ip),
          readRouterCapacity(database, current.standby.row, "backup", current.standby.ip)];
      },
      now: at(),
    });
  } catch (err) {
    if (err instanceof RouterSlotError) throw new TrafficControlDomainError(409, err.code);
    throw err;
  }
  const generation = reserved.generation;
  let lease = routerBindingPlan(reserved);
  const mutate = (name: string, write: (fence: RouterMutationFence) => Promise<RouterMutationTerminal>) =>
    performRouterMutation(database, generation, "applying", name, at, write);
  const matchingRelay = async (relay: PreparedRouterRelay, identity: RouterLeasedRelay) => {
    const observed = await awaitRouterRuntime(routerSlotRuntime.readRelay(relay.auth, identity, generation));
    if (!observed || observed.generation !== generation || observed.clients.length !== identity.clients.length) {
      throw new RouterSlotError("router_identity_readback_unproven");
    }
    const matched = new Map<string, XuiRemoteClient>();
    for (const client of identity.clients) {
      const matches = observed.clients.filter((row) =>
        row.clientEmail.toLowerCase() === client.clientEmail || row.clientUuid === client.clientUuid);
      const actual = matches[0];
      if (matches.length !== 1 || !actual || actual.clientUuid !== client.clientUuid ||
          actual.clientEmail.toLowerCase() !== client.clientEmail || actual.inboundId !== client.inboundId ||
          actual.inboundPort !== relay.inbound.port || actual.flow !== client.flow || actual.subId !== client.subId ||
          actual.enabled || actual.rawCountersVerified !== true || !hasVerifiedXuiCounters(actual)) throw new RouterSlotError("router_identity_readback_unproven");
      matched.set(client.clientUuid, actual);
    }
    return matched;
  };
  let committed = false;
  const boundLocalScopes: Array<{ readonly auth: XuiNodeAuth; readonly identity: RouterLeasedRelay }> = [];
  try {
    if (routerSlotRuntime.bindLocalGenerationScope) {
      for (const [index, relay] of prepared.entries()) {
        const identity = lease.relays[index]!;
        await awaitRouterRuntime(routerSlotRuntime.bindLocalGenerationScope(relay.auth, generation, identity));
        boundLocalScopes.push({ auth: relay.auth, identity });
      }
    }
    const baselineRelays = [];
    for (const [index,relay] of prepared.entries()) {
      const identity = lease.relays[index]!;
      await requireRouterFixedRouting(routerSlotRuntime,relay.auth,identity,() => getXrayTemplate.call(xuiClient,relay.auth),xuiClient);
      if (getNodeRoutingEvidence(database,relay.nodeId,clock()) !== "ready") {
        throw new RouterSlotError("router_relay_changed");
      }
      baselineRelays.push(await readRouterFixedBaseline(routerSlotRuntime,relay.auth,
        {generation,operation:`stage_relay:${relay.nodeId}`},identity));
    }
    lease = {...lease,relays:baselineRelays};
    const occupiedPeers = await Promise.all(lease.peers.map((peer) => awaitRouterRuntime(routerSlotRuntime.readPeer(peer))));
    if (occupiedPeers.some((peer) => peer !== null)) throw new RouterSlotError("router_fixed_group_occupied");
    saveRouterFixedBaselines(database,generation,lease,at());
    const account = await createManagedTrafficAccount(options, {
      accountKey, displayName: input.displayName?.trim() ?? "",
      monthlyQuotaBytes: input.monthlyQuotaBytes ?? 500 * 1024 * 1024 * 1024,
      cycleDays: input.cycleDays ?? 30, standaloneEndsAt: input.standaloneEndsAt ?? null,
      isLiveProtected: true, autoEnforce: input.autoEnforce !== false, note: input.note ?? null,
    }, adminUserId, adminEmail, (id, createdAt) => linkRouterAccount(database, generation, id, createdAt));
    const baselines = new Map(lease.relays.flatMap((relay) => relay.initialCounters ?? [])
      .map((sample) => [sample.clientUuid,sample]));
    for (const [index,relay] of prepared.entries()) {
      const identity = lease.relays[index]!;
      await mutate(`stage_relay:${relay.nodeId}`, (fence) => routerSlotRuntime.writeRelay(relay.auth,fence,{
        action:"stage_fixed",relay:identity,
      }));
      await requireRouterFixedRouting(routerSlotRuntime,relay.auth,identity,() => getXrayTemplate.call(xuiClient,relay.auth),xuiClient);
      for (const [uuid,sample] of await matchingRelay(relay,identity)) {
        const baseline = baselines.get(uuid);
        if (!baseline || sample.rawUp !== baseline.rawUp || sample.rawDown !== baseline.rawDown) {
          throw new RouterSlotError("router_fixed_baseline_changed");
        }
      }
    }
    const createdAt = at();
    const result = database.transaction(() => {
      const current = readRouterResources(database,selection,Date.parse(createdAt),account.id);
      if (!isDeepStrictEqual(current,resources)) throw new RouterSlotError("router_resource_changed");
      const handoffPaths: Array<{ purpose: PreparedRouterLeg["purpose"]; path: RouterLivePath; relayId: number; exitId: number; bindingId: number }> = [];
      for (const relay of prepared) for (const leg of relay.legs) {
        const sample = baselines.get(leg.uuid)!;
        const inserted = database.prepare(`INSERT INTO traffic_account_bindings
          (account_id,node_id,inbound_id,inbound_port,inbound_remark,client_comment,client_uuid,client_email,sub_id,
           role,exit_group_key,outbound_tag,route_status,exclude_from_sub,remote_enabled,last_raw_up,last_raw_down,last_polled_at,created_at,updated_at)
          VALUES (?,?,?,?,?,?,?,?,?,?,?,?,'routed',1,0,?,?,?,?,?)`)
          .run(account.id,relay.nodeId,relay.inbound.id,relay.inbound.port,relay.inbound.remark,`Router ${leg.purpose} ${leg.path}`,
            leg.uuid,leg.email,leg.subId,leg.purpose === "daily" ? "app" : leg.path.endsWith("E2") ? "backup" : "live",
            leg.exitGroupKey,leg.outboundTag,sample.rawUp,sample.rawDown,createdAt,createdAt,createdAt);
        handoffPaths.push({ purpose: leg.purpose, path: leg.path, relayId: relay.nodeId,
          exitId: leg.path.endsWith("E2") ? selection.standbyExitId : selection.primaryExitId, bindingId: Number(inserted.lastInsertRowid) });
      }
      const readHostAuthoritativeRegion = (hostId: number): string | null => {
        const row = database
          .prepare("SELECT region FROM residential_exit_hosts WHERE id = ? LIMIT 1")
          .all(hostId)[0] as { readonly region: string | null } | undefined;
        return typeof row?.region === "string" && row.region.trim().length > 0 ? row.region.trim() : null;
      };
      const reconcileRegion = (dbRegion: string | null, invRegion: string | null | undefined): string | null => {
        if (invRegion === undefined) return dbRegion;
        if (isAuthoritativeTaiwanRegion(invRegion)) {
          // Fail closed if DB records a non-TW region while inventory claims TW.
          if (dbRegion !== null && !isAuthoritativeTaiwanRegion(dbRegion)) return dbRegion;
          return "TW";
        }
        // Trusted inventory non-TW or explicit null (unknown) never falls back to DB "TW".
        return invRegion;
      };
      const primaryPkgCtx = xuiClient.readResidentialManagementPackageContext?.(primary) ?? null;
      const standbyPkgCtx = xuiClient.readResidentialManagementPackageContext?.(standby) ?? null;
      const packageJumpMaxAgeMs =
        primaryPkgCtx?.maxJumpVerificationAgeMs ?? standbyPkgCtx?.maxJumpVerificationAgeMs;
      const activation = createRouterActivationPlan(database,account.id,handoffPaths,createdAt,true);
      const routerHandoff: NonNullable<OneClickProvisionResult["routerHandoff"]> = {
        slotGeneration: generation, peerSlots: lease.peers,
        blueprint: routerBlueprintHandoff(selection, {
          R1: { host: canonicalRouterIp(resources.relays[0]?.relay_ip ?? null), port: prepared[0]?.inbound.port ?? null },
          R2: { host: canonicalRouterIp(resources.relays[1]?.relay_ip ?? null), port: prepared[1]?.inbound.port ?? null },
          E1: { host: resources.primary.carrier.connect_host, port: resources.primary.carrier.connect_port },
          E2: { host: resources.standby.carrier.connect_host, port: resources.standby.carrier.connect_port },
        }, {
          bundleVersion: `xr30-gen-${generation}`,
          now: new Date(createdAt),
          ...(packageJumpMaxAgeMs !== undefined ? { maxJumpVerificationAgeMs: packageJumpMaxAgeMs } : {}),
          approvedManagementJump:
            primaryPkgCtx?.approvedManagementJump ?? standbyPkgCtx?.approvedManagementJump ?? null,
          backupApprovedManagementJump:
            primaryPkgCtx?.backupApprovedManagementJump ?? standbyPkgCtx?.backupApprovedManagementJump ?? null,
          e1: {
            nodeLabel: `e1-host-${primary.hostId}`,
            hostId: primary.hostId,
            carrierExitId: primary.carrierExitId,
            authoritativeRegion: reconcileRegion(
              readHostAuthoritativeRegion(primary.hostId),
              primaryPkgCtx?.authoritativeRegion,
            ),
            managementWhitelist: primaryPkgCtx?.managementWhitelist ?? null,
            backupManagementWhitelist: primaryPkgCtx?.backupManagementWhitelist ?? null,
            ...(options.allowLocalLoopback === true && primaryPkgCtx?.allowLocalLoopback === true
              ? { allowLocalLoopback: true }
              : {}),
          },
          e2: {
            nodeLabel: `e2-host-${standby.hostId}`,
            hostId: standby.hostId,
            carrierExitId: standby.carrierExitId,
            authoritativeRegion: reconcileRegion(
              readHostAuthoritativeRegion(standby.hostId),
              standbyPkgCtx?.authoritativeRegion,
            ),
            managementWhitelist: standbyPkgCtx?.managementWhitelist ?? null,
            backupManagementWhitelist: standbyPkgCtx?.backupManagementWhitelist ?? null,
            ...(options.allowLocalLoopback === true && standbyPkgCtx?.allowLocalLoopback === true
              ? { allowLocalLoopback: true }
              : {}),
          },
        }),
        activation: { deliveryId: activation.deliveryId, configurationVersion: activation.configurationVersion },
        live: ROUTER_LIVE_PATHS.map((path) => handoffPaths.find((item) => item.purpose === "live" && item.path === path)!),
        dailyOverseas: ROUTER_DAILY_PATHS.map((path) => ({
          ...handoffPaths.find((item) => item.purpose === "daily" && item.path === path)!, path,
        })),
        startupPolicy: ROUTER_STARTUP_POLICY,
      };
      const result = { routerHandoff, probeResults, syncedNodes: prepared.map((relay) => relay.nodeCode) };
      const discoveredTopologyCrypto = {
        r1Reality: prepared[0]?.inbound.reality ?? null,
        r2Reality: prepared[1]?.inbound.reality ?? null,
        e1ServerPublicKey: xuiClient.readDiscoveredCarrierPublicKey?.(primary) ?? null,
        e2ServerPublicKey: xuiClient.readDiscoveredCarrierPublicKey?.(standby) ?? null,
      };
      completeRouterLease(database,generation,account.id,createdAt);
      recordTrafficEvent(database,{ eventType:"router_plan_ready",accountId:account.id,actorAdminId:adminUserId,
        summary:accountKey,details:{ generation, routerActivation:activation,discoveredTopologyCrypto,result },createdAt });
      appendRouterDelivery(database,{accountId:account.id,generation,deliveryId:activation.deliveryId,
        configurationVersion:activation.configurationVersion,phase:"staged"},createdAt,adminUserId);
      return result;
    }).immediate();
    committed = true;
    return handoff(account.id,result);
  } catch (failure) {
    if (committed) throw new TrafficControlDomainError(502,"router_plan_result_unavailable");
    const applied = appliedRouterOperations(database,generation);
    try {
      if (unresolvedRouterOperations(database,generation)) throw new RouterSlotError("router_operation_completion_unknown");
      if (applied.size > 0 && !(failure instanceof RouterSlotError && failure.code === "router_operation_rejected")) {
        throw new RouterSlotError("router_stage_readback_unproven");
      }
      const owned = [...prepared.entries()].reverse().filter(([,relay]) => applied.has(`stage_relay:${relay.nodeId}`));
      const closeAdmission = xuiClient.closeFixedRouterAdmission;
      if (closeAdmission) {
        for (const [i,relay] of owned) {
          await mutate(`close_admission:${relay.nodeId}`,(fence) => closeAdmission(relay.auth,fence,lease.relays[i]!));
        }
      }
      const settlements = [];
      for (const [i,relay] of owned) {
        const identity = lease.relays[i]!;
        const operation = `rollback_relay:${relay.nodeId}`;
        const settlement = await readRouterRetirement(routerSlotRuntime,relay.auth,{generation,operation},identity);
        const settled = (sample: {clientUuid: string; rawUp: number; rawDown: number}) => {
          const baseline = identity.initialCounters?.find((entry) => entry.clientUuid === sample.clientUuid);
          return baseline !== undefined && sample.rawUp === baseline.rawUp && sample.rawDown === baseline.rawDown;
        };
        if (!settlement.counters.every(settled)) throw new RouterSlotError("router_retired_meter_unsettled");
        settlements.push({relay,identity,operation,settlement,settled});
      }
      for (const {relay,identity,operation,settlement,settled} of settlements) {
        await mutate(operation,(fence) => routerSlotRuntime.writeRelay(relay.auth,fence,
          {action:"remove_fixed",relay:identity,settlement}));
        await requireRouterFixedRouting(routerSlotRuntime,relay.auth,identity,() => getXrayTemplate.call(xuiClient,relay.auth),xuiClient);
        await requireRouterRetirement(routerSlotRuntime,relay.auth,{generation,operation},identity,settled,settlement);
      }
      finishRouterRelease(database,generation,"applying",at());
      if (routerSlotRuntime.releaseLocalGenerationScope) {
        for (const bound of [...boundLocalScopes].reverse()) {
          await awaitRouterRuntime(
            routerSlotRuntime.releaseLocalGenerationScope(bound.auth, generation, bound.identity),
          ).catch(() => undefined);
        }
      }
    } catch {
      freezeRouterLease(database,generation,at());
      throw new TrafficControlDomainError(502,"router_plan_manual_recovery");
    }
    if (applied.size === 0 && failure instanceof RouterSlotError &&
      ["router_fixed_baseline_unproven","router_slot_counters_unproven","router_fixed_routes_changed",
        "router_relay_changed","router_fixed_group_occupied"]
        .includes(failure.code)) {
      throw new TrafficControlDomainError(409,failure.code);
    }
    throw new TrafficControlDomainError(502,"router_plan_rolled_back");
  }
}

function exactLegacyExitSibling(
  chosen: ExitRow,
  siblings: readonly ExitRow[],
  matchesProtocol: (exit: ExitRow) => boolean,
): ExitRow | null {
  const expected = canonicalRouterIp(chosen.egress_ip);
  if (expected === null) return null;
  const candidates = siblings.filter((exit) => matchesProtocol(exit) &&
    canonicalRouterIp(exit.egress_ip) === expected);
  if (candidates.length > 1) {
    throw new TrafficControlDomainError(409, "residential_exit_sibling_ambiguous");
  }
  return candidates[0] ?? null;
}

async function verifyLegacyExitSibling(
  options: TrafficServiceRuntimeOptions,
  chosen: ExitRow,
  candidate: ExitRow,
  nodeRows: readonly (Record<string, unknown> & { id: number; code: string })[],
): Promise<boolean> {
  const xuiClient = options.xuiClient;
  const verifyHttp = xuiClient.verifyRouterDailyPath?.bind(xuiClient);
  const verifyWireGuard = xuiClient.verifyRouterWireGuardPath?.bind(xuiClient);
  const expectedEgressIp = canonicalRouterIp(chosen.egress_ip);
  const isCarrier = candidate.exit_class === "wg_carrier";
  if (expectedEgressIp === null || !verifyHttp || (isCarrier && !verifyWireGuard)) return false;
  const chosenTag = `__same_ip_selected_${chosen.id}__`;
  const siblingTag = `__same_ip_sibling_${candidate.id}__`;
  const selectedOutbound = buildXrayOutboundObject(chosen, chosenTag, options.encKeyring);
  const siblingOutbound = buildXrayOutboundObject(candidate, siblingTag, options.encKeyring);
  for (const node of nodeRows) {
    const auth = __trafficInternal.decryptNodeAuth(node as never, options.encKeyring);
    const selected = await verifyHttp(auth, { outbound: selectedOutbound, expectedEgressIp }).catch(() => null);
    if (!selected || selected.tag !== chosenTag || selected.httpStatus !== 204 || !selected.observedEgressIp) return false;
    if (canonicalRouterIp(selected.observedEgressIp) !== expectedEgressIp) {
      throw new TrafficControlDomainError(502, "residential_selected_egress_mismatch");
    }
    if (isCarrier && verifyWireGuard) {
      const observed = await verifyWireGuard(auth, { outbound: siblingOutbound, expectedEgressIp }).catch(() => null);
      if (!observed || observed.tag !== siblingTag || !observed.handshake ||
          canonicalRouterIp(observed.observedEgressIp) !== expectedEgressIp) return false;
    } else {
      const observed = await verifyHttp(auth, { outbound: siblingOutbound, expectedEgressIp }).catch(() => null);
      if (!observed || observed.tag !== siblingTag || observed.httpStatus !== 204 ||
          canonicalRouterIp(observed.observedEgressIp) !== expectedEgressIp) return false;
    }
  }
  return true;
}

export async function oneClickProvisionResidentialLine(
  options: TrafficServiceRuntimeOptions & {
    readonly ipIntelLookup?: IpIntelBatchLookup;
    readonly allowLocalLoopback?: boolean;
  },
  input: OneClickProvisionInput,
  adminUserId: number,
  adminEmail = "admin@local",
): Promise<OneClickProvisionResult> {
  if (input.routerTopology) {
    return provisionRouterTopology(options, input, input.routerTopology, adminUserId, adminEmail);
  }
  const allowLoopback = options.allowLocalLoopback === true;
  if (
    !["new_account", "attach_account", "mount_only"].includes(input.mode) ||
    !["pool", "inline_import", "direct_node"].includes(input.exitSource) ||
    ![
      "daily_ai",
      "mobile_live",
      "router_wg_live",
      "combo_live_and_ai",
      "backup_line",
    ].includes(input.preset)
  ) {
    throw new TrafficControlDomainError(400, "invalid_provision_parameters");
  }
  const uniqueNodeIds = Array.from(new Set(input.nodeIds));
  if (uniqueNodeIds.length === 0 || uniqueNodeIds.length > 20) {
    throw new TrafficControlDomainError(400, "invalid_target_nodes");
  }
  if (input.mode === "mount_only" && input.exitSource === "direct_node") {
    throw new TrafficControlDomainError(
      400,
      "mount_only_requires_residential_exit",
      "直连单跳机无需挂载家宽出站，请选择「新开客户」或「并入老客户」",
    );
  }
  if (input.skipPreProbe && input.exitSource !== "direct_node" && input.mode !== "mount_only") {
    throw new TrafficControlDomainError(409, "exit_preprobe_required");
  }
  if (
    input.exitSource === "direct_node" &&
    input.preset === "router_wg_live"
  ) {
    throw new TrafficControlDomainError(
      409,
      "router_wg_requires_wg_carrier",
      "纯直连单跳机无 :51820 WireGuard 家宽专网载体，请改选「手机单线直播」或「日常养号/AI」",
    );
  }

  const nodeRows = uniqueNodeIds.map((nid) => {
    const row = options.database
      .prepare("SELECT * FROM xui_nodes WHERE id = ?")
      .all(nid)[0] as
      | (Record<string, unknown> & {
          id: number;
          code: string;
          label: string;
          is_enabled: 0 | 1;
        })
      | undefined;
    if (!row) {
      throw new TrafficControlDomainError(404, "node_not_found");
    }
    if (row.is_enabled === 0) {
      throw new TrafficControlDomainError(
        409,
        "node_disabled",
        `中转节点 ${row.code} 当前已停用`,
      );
    }
    return row;
  });

  if (input.mode === "attach_account") {
    if (
      typeof input.accountId !== "number" ||
      !Number.isSafeInteger(input.accountId) ||
      input.accountId < 1
    ) {
      throw new TrafficControlDomainError(400, "invalid_account_id");
    }
    const existingAcct = options.database
      .prepare("SELECT id FROM traffic_accounts WHERE id = ?")
      .all(input.accountId)[0];
    if (!existingAcct) {
      throw new TrafficControlDomainError(404, "account_not_found");
    }
  } else if (input.mode === "new_account") {
    const dn = (input.displayName ?? "").trim();
    if (dn.length === 0 || dn.length > 120) {
      throw new TrafficControlDomainError(
        400,
        "invalid_display_name",
        "请填写客户名称或备注",
      );
    }
  }

  // Step 1: Resolve or inline-import target residential exit(s)
  let primaryExitRow: ExitRow | null = null;
  let siblingWgUserExit: ExitRow | null = null;
  let siblingWgCarrierExit: ExitRow | null = null;

  if (input.exitSource === "inline_import") {
    const rawText = (input.inlineRawText ?? "").trim();
    if (rawText.length === 0) {
      throw new TrafficControlDomainError(
        400,
        "invalid_exit_import_lines",
        "请粘贴新家宽导入码或 SK5 节点信息",
      );
    }
    const imp = importResidentialExitsBatch(
      {
        database: options.database,
        encKeyring: options.encKeyring,
        allowLocalLoopback: allowLoopback,
        now: options.now,
      },
      {
        rawText,
        defaultRegion: input.inlineRegion ?? null,
        defaultIsp: input.inlineIsp ?? null,
        allocationMode: input.inlineAllocationMode ?? "exclusive",
        rejectExisting: true,
      },
      adminUserId,
    );
    if (imp.importedExitIds.length > 0) {
      const importedRows = options.database
        .prepare(
          `SELECT * FROM residential_exits WHERE id IN (${imp.importedExitIds.map(() => "?").join(",")}) ORDER BY id ASC`,
        )
        .all(...imp.importedExitIds) as ExitRow[];
      primaryExitRow =
        importedRows.find(
          (r) => r.exit_class === "proxy" && r.protocol !== "wireguard",
        ) ??
        importedRows[0] ??
        null;
    }
  } else if (input.exitSource === "pool") {
    if (
      typeof input.exitId !== "number" ||
      !Number.isSafeInteger(input.exitId) ||
      input.exitId < 1
    ) {
      throw new TrafficControlDomainError(400, "residential_exit_not_found");
    }
    primaryExitRow =
      (options.database
        .prepare("SELECT * FROM residential_exits WHERE id = ?")
        .all(input.exitId)[0] as ExitRow | undefined) ?? null;
    if (!primaryExitRow) {
      throw new TrafficControlDomainError(404, "residential_exit_not_found");
    }
  }

  if (primaryExitRow !== null) {
    const siblings = options.database
      .prepare(
        `SELECT * FROM residential_exits
         WHERE (lower(connect_host) = ? AND host_id IS NULL AND ? IS NULL)
            OR host_id = ?
         ORDER BY id ASC`,
      )
      .all(
        primaryExitRow.connect_host.toLowerCase(),
        primaryExitRow.host_id,
        primaryExitRow.host_id,
      ) as ExitRow[];
    if (primaryExitRow.exit_class === "wg_carrier") {
      siblingWgCarrierExit = primaryExitRow;
      if (input.preset !== "router_wg_live") {
        const proxy = exactLegacyExitSibling(primaryExitRow, siblings,
          (exit) => exit.exit_class === "proxy" && exit.protocol !== "wireguard");
        if (!proxy || !await verifyLegacyExitSibling(options, proxy, primaryExitRow, nodeRows)) {
          throw new TrafficControlDomainError(409, "residential_exit_sibling_unverified");
        }
        primaryExitRow = proxy;
      }
    } else if (input.preset === "router_wg_live" || input.preset === "combo_live_and_ai") {
      const carrier = exactLegacyExitSibling(primaryExitRow, siblings, (exit) => exit.exit_class === "wg_carrier");
      if (carrier && (input.preset === "router_wg_live" ||
          (!input.skipPreProbe && await verifyLegacyExitSibling(options, primaryExitRow, carrier, nodeRows)))) {
        siblingWgCarrierExit = carrier;
      }
    }
    if (input.preset === "mobile_live" || (input.preset === "combo_live_and_ai" && siblingWgCarrierExit === null)) {
      const wg = primaryExitRow.protocol === "wireguard" ? primaryExitRow :
        exactLegacyExitSibling(primaryExitRow, siblings, (exit) => exit.protocol === "wireguard");
      if (wg && (wg.id === primaryExitRow.id ||
          (!input.skipPreProbe && await verifyLegacyExitSibling(options, primaryExitRow, wg, nodeRows)))) {
        siblingWgUserExit = wg;
      }
    }
  }

  if (
    input.preset === "router_wg_live" &&
    input.exitSource !== "direct_node" &&
    siblingWgCarrierExit === null
  ) {
    throw new TrafficControlDomainError(
      409,
      "router_wg_requires_wg_carrier",
      "该家宽未开启 :51820 WireGuard 软路由专网接口（外采 SK5 不支持软路由 WG 隧道），请改选「手机单线直播」或「日常养号 / AI」",
    );
  }

  const forAccountId =
    input.mode === "attach_account" ? (input.accountId ?? null) : null;
  const isBackupPreset = input.preset === "backup_line";

  // Pre-check 1户1真实IP assignability BEFORE touching any 3x-ui relay!
  const assignmentNow = (options.now?.() ?? new Date()).getTime();
  if (primaryExitRow !== null) assertUpstreamAvailable(options.database, primaryExitRow, assignmentNow);
  if (input.mode !== "mount_only" && primaryExitRow !== null) {
    const usesCarrier = siblingWgCarrierExit !== null &&
      (input.preset === "router_wg_live" || input.preset === "combo_live_and_ai");
    if (usesCarrier && siblingWgCarrierExit !== null) {
      assertResidentialExitAssignable(
        options.database,
        siblingWgCarrierExit.exit_key,
        forAccountId,
        { isBackupLeg: isBackupPreset, sourceIsWgCarrier: true, nowMs: assignmentNow },
      );
    }
    if (input.preset !== "router_wg_live") {
      const live = (input.preset === "mobile_live" ||
        (input.preset === "combo_live_and_ai" && !usesCarrier))
        ? siblingWgUserExit ?? primaryExitRow : primaryExitRow;
      assertResidentialExitAssignable(
        options.database,
        live.exit_key,
        forAccountId,
        { isBackupLeg: isBackupPreset, sourceIsWgCarrier: false, nowMs: assignmentNow },
      );
      if (input.preset === "combo_live_and_ai" && live.id !== primaryExitRow.id) {
        assertResidentialExitAssignable(options.database, primaryExitRow.exit_key, forAccountId,
          { isBackupLeg: false, sourceIsWgCarrier: false, nowMs: assignmentNow });
      }
    }
  }

  const exitsToMount: ExitRow[] = [];
  if (input.exitSource !== "direct_node") {
    if (input.preset === "router_wg_live" && siblingWgCarrierExit) {
      exitsToMount.push(siblingWgCarrierExit);
    } else if (input.preset === "mobile_live") {
      if (siblingWgUserExit ?? primaryExitRow) exitsToMount.push((siblingWgUserExit ?? primaryExitRow)!);
    } else if (input.preset === "combo_live_and_ai") {
      const live = siblingWgCarrierExit ?? siblingWgUserExit;
      if (live) exitsToMount.push(live);
      const appExit = primaryExitRow;
      if (appExit && !exitsToMount.some((e) => e.id === appExit.id)) {
        exitsToMount.push(appExit);
      }
    } else if (primaryExitRow) {
      exitsToMount.push(primaryExitRow);
    }
    if (exitsToMount.length === 0 ||
        (input.preset !== "router_wg_live" && primaryExitRow?.exit_class !== "proxy")) {
      throw new TrafficControlDomainError(409, "residential_exit_not_found");
    }
  }

  // A WireGuard carrier forwards tunnel packets and is not an HTTP proxy.
  const probeTargets = exitsToMount.filter((exit) => exit.exit_class !== "wg_carrier");
  const probeResults: OneClickProvisionProbeItem[] = [];
  const healthUpdates: Array<{ exitId: number; nodeCode: string; delay: number | null }> = [];
  if (probeTargets.length > 0 && input.skipPreProbe !== true) {
    const testOutbounds = options.xuiClient.testOutbounds?.bind(options.xuiClient);
    if (!testOutbounds) {
      throw new TrafficControlDomainError(409, "exit_preprobe_unavailable");
    }
    const nowIso = (options.now ? options.now() : new Date()).toISOString();
    for (const probeTargetExit of probeTargets) {
    const synthOb = buildXrayOutboundObject(
      probeTargetExit,
      `__precheck_${probeTargetExit.id}__`,
      options.encKeyring,
    );
    for (const nodeRow of nodeRows) {
      const auth = __trafficInternal.decryptNodeAuth(
        nodeRow as never,
        options.encKeyring,
      );
      let resList;
      try {
        resList = await testOutbounds(auth, {
          outbounds: [synthOb],
          mode: "http",
        });
      } catch {
        throw new TrafficControlDomainError(502, "exit_preprobe_unavailable");
      }
      const r0 = resList[0];
      if (resList.length !== 1 || !r0 || r0.tag !== synthOb.tag ||
          r0.mode !== "http") {
        throw new TrafficControlDomainError(502, "exit_preprobe_unavailable");
      }
      probeResults.push({
        nodeId: nodeRow.id,
        nodeCode: nodeRow.code,
        success: r0.success,
        delayMs: r0.delayMs,
        error: r0.error,
      });
      if (!r0.success || (r0.httpStatus !== undefined && r0.httpStatus !== 204)) {
        throw new TrafficControlDomainError(
          502,
          "exit_preprobe_failed",
          `中转机 ${nodeRow.code} 的出口预检未通过，未创建客户线路`,
        );
      }
      healthUpdates.push({ exitId: probeTargetExit.id, nodeCode: nodeRow.code, delay: r0.delayMs });
    }
    }
    options.database.transaction(() => {
      for (const update of healthUpdates) options.database
        .prepare(
          `UPDATE residential_exits
           SET health_status = 'ok', consecutive_failures = 0, last_latency_ms = ?,
               last_probe_node_code = ?, last_probe_mode = 'http', last_probe_error = NULL,
               last_probed_at = ?
           WHERE id = ?`,
        )
        .run(update.delay, update.nodeCode, nowIso, update.exitId);
    })();
  }
  const preflightStatus = input.skipPreProbe && probeTargets.length > 0
    ? "skipped" : probeResults.length > 0 ? "verified" : "not_applicable";

  // Step 3: Ensure required exit outbounds are mounted on all target relays
  const syncedNodesSet = new Set<string>();
  const queuedIdleNodesSet = new Set<string>();

  for (const exMount of exitsToMount) {
    const alreadySyncedRows = options.database
      .prepare(
        `SELECT DISTINCT node_id FROM residential_exit_node_mounts
         WHERE exit_id = ? AND sync_status = 'synced' AND desired_action = 'upsert'`,
      )
      .all(exMount.id) as Array<{ readonly node_id: number }>;
    const alreadySyncedSet = new Set(alreadySyncedRows.map((r) => r.node_id));
    const missingNodeIds =
      input.mode === "mount_only"
        ? uniqueNodeIds
        : uniqueNodeIds.filter((nid) => !alreadySyncedSet.has(nid));

    if (missingNodeIds.length > 0) {
      const syncRes = await syncResidentialExitToNodes(
        {
          database: options.database,
          encKeyring: options.encKeyring,
          xuiClient: options.xuiClient,
          allowLocalLoopback: allowLoopback,
          now: options.now,
        },
        exMount.id,
        missingNodeIds,
        adminUserId,
        { allowWgCarrierSync: true },
      );
      for (const c of syncRes.syncedNodes) syncedNodesSet.add(c);
      for (const c of syncRes.queuedIdleNodes) queuedIdleNodesSet.add(c);
    }
  }

  if (input.mode === "mount_only") {
    return {
      mode: input.mode,
      preset: input.preset,
      account: null,
      subPath: null,
      subscriptionUrl: null,
      clashSubscriptionUrl: null,
      createdLegs: [],
      probeResults,
      preflightStatus,
      deliveryStatus: "mount_only",
      syncedNodes: Array.from(syncedNodesSet),
      queuedIdleNodes: Array.from(queuedIdleNodesSet),
      residentialPool: listResidentialExitPool(options.database, options.now),
    };
  }

  if (queuedIdleNodesSet.size > 0) {
    throw new TrafficControlDomainError(
      409,
      "relay_streaming_cannot_mount_new_outbound",
      `中转机 ${Array.from(queuedIdleNodesSet).join(", ")} 当前有主播正在直播保护中，新家宽出站已排入下播待同步队列；请先改选该中转机上已挂载的家宽，或改选其他空闲中转机立即开号`,
    );
  }

  // Step 4: Smart encrypted inbound selection on each selected relay
  const exitCountryTag =
    primaryExitRow?.geo_country_code?.trim().toUpperCase() ??
    detectRegionTag(primaryExitRow?.region) ??
    detectRegionTag(primaryExitRow?.label);

  const chosenInboundByNodeId = new Map<
    number,
    { readonly id: number; readonly port: number }
  >();

  for (const nodeRow of nodeRows) {
    const auth = __trafficInternal.decryptNodeAuth(
      nodeRow as never,
      options.encKeyring,
    );
    const inbounds = await options.xuiClient.listInbounds(auth);
    const explicitId = input.inboundIdByNodeId?.[String(nodeRow.id)];
    if (typeof explicitId === "number" && Number.isSafeInteger(explicitId)) {
      const found = inbounds.find((i) => i.id === explicitId && i.enabled);
      if (!found) {
        throw new TrafficControlDomainError(
          404,
          "inbound_not_found_or_disabled",
          `节点 ${nodeRow.code} 上未找到指定入站 (ID=${explicitId})`,
        );
      }
      if ((found.security ?? "none") === "none") {
        throw new TrafficControlDomainError(
          409,
          "unencrypted_inbound_rejected",
          `安全拦截：节点 ${nodeRow.code}:${found.port} 未开启 Reality/TLS 加密，禁止用于客户过墙入站`,
        );
      }
      chosenInboundByNodeId.set(nodeRow.id, { id: found.id, port: found.port });
      continue;
    }

    const encryptedCandidates = inbounds.filter(
      (inb) =>
        inb.enabled &&
        !isProtectedProbeIdentifier({
          inboundPort: inb.port,
          inboundRemark: inb.remark,
        }) &&
        (inb.security === "reality" || inb.security === "tls"),
    );
    if (encryptedCandidates.length === 0) {
      throw new TrafficControlDomainError(
        409,
        "no_encrypted_inbound_available",
        `节点 ${nodeRow.code} 上没有可用的 VLESS+Reality / TLS 加密入站端口`,
      );
    }

    encryptedCandidates.sort((a, b) => {
      const rank = (inb: (typeof encryptedCandidates)[number]): number => {
        const isVless = inb.protocol.toLowerCase() === "vless";
        if (isVless && inb.port === 443) return 0;
        const remarkRegion = detectRegionTag(inb.remark);
        if (isVless && exitCountryTag && remarkRegion === exitCountryTag) {
          return 1;
        }
        if (isVless && remarkRegion === null) return 2;
        if (isVless && inb.clients.length === 0) return 3;
        if (isVless) return 4;
        return 5;
      };
      const ra = rank(a);
      const rb = rank(b);
      if (ra !== rb) return ra - rb;
      if (a.clients.length !== b.clients.length) {
        return a.clients.length - b.clients.length;
      }
      return a.port - b.port;
    });
    const best = encryptedCandidates[0]!;
    chosenInboundByNodeId.set(nodeRow.id, { id: best.id, port: best.port });
  }

  // Step 5: Create account (if new_account) & build leg specifications
  const needsLiveProtection =
    input.preset === "mobile_live" ||
    input.preset === "router_wg_live" ||
    input.preset === "combo_live_and_ai";

  let targetAccountId: number;
  let baseSlug: string;
  let customerDisplayName: string;

  if (input.mode === "new_account") {
    customerDisplayName = (input.displayName ?? "").trim();
    const rawKey = (input.accountKey ?? "").trim();
    if (rawKey.length > 0) {
      baseSlug = buildAsciiSlug(rawKey, "cust");
    } else {
      const regionHint = (exitCountryTag ?? "line").toLowerCase();
      let candidateKey = buildAsciiSlug(
        customerDisplayName,
        `cust-${regionHint}`,
      );
      const exists = options.database
        .prepare("SELECT id FROM traffic_accounts WHERE account_key = ?")
        .all(candidateKey)[0];
      if (exists) {
        candidateKey = `${candidateKey.slice(0, 20)}-${randomBytes(2).toString("hex")}`;
      }
      baseSlug = candidateKey;
    }

    const createdAcct = await createManagedTrafficAccount(
      options,
      {
        accountKey: rawKey.length > 0 ? rawKey : baseSlug,
        displayName: customerDisplayName,
        monthlyQuotaBytes:
          typeof input.monthlyQuotaBytes === "number" &&
          Number.isSafeInteger(input.monthlyQuotaBytes) &&
          input.monthlyQuotaBytes >= 0
            ? input.monthlyQuotaBytes
            : 500 * 1024 * 1024 * 1024,
        cycleDays: input.cycleDays ?? 30,
        standaloneEndsAt: input.standaloneEndsAt ?? null,
        serviceId: input.serviceId ?? null,
        grantId: input.grantId ?? null,
        isLiveProtected: needsLiveProtection,
        autoEnforce: input.autoEnforce !== false,
        note: input.note ?? null,
      },
      adminUserId,
      adminEmail,
    );
    targetAccountId = createdAcct.id;
  } else {
    targetAccountId = input.accountId!;
    const row = options.database
      .prepare(
        "SELECT account_key, display_name FROM traffic_accounts WHERE id = ?",
      )
      .all(targetAccountId)[0] as {
      readonly account_key: string;
      readonly display_name: string;
    };
    baseSlug = buildAsciiSlug(row.account_key, "cust");
    customerDisplayName = row.display_name;
  }

  interface PlannedLeg {
    readonly nodeId: number;
    readonly nodeCode: string;
    readonly inboundId: number;
    readonly role: TrafficBindingRole;
    readonly terminalProfile: TrafficTerminalProfile;
    readonly targetExitKey: string | null;
    readonly excludeFromSub: boolean;
    readonly emailPrefix: string;
    readonly commentSuffix: string;
  }

  const plannedLegs: PlannedLeg[] = [];
  for (const nodeRow of nodeRows) {
    const chosenInb = chosenInboundByNodeId.get(nodeRow.id)!;
    const isDirect = input.exitSource === "direct_node";

    if (input.preset === "daily_ai") {
      plannedLegs.push({
        nodeId: nodeRow.id,
        nodeCode: nodeRow.code,
        inboundId: chosenInb.id,
        role: "app",
        terminalProfile: "socks_app",
        targetExitKey: isDirect ? null : (primaryExitRow?.exit_key ?? null),
        excludeFromSub: false,
        emailPrefix: "app",
        commentSuffix: "日常养号/AI",
      });
    } else if (input.preset === "mobile_live") {
      const liveExit = siblingWgUserExit ?? primaryExitRow;
      plannedLegs.push({
        nodeId: nodeRow.id,
        nodeCode: nodeRow.code,
        inboundId: chosenInb.id,
        role: "live",
        terminalProfile: "wireguard_full",
        targetExitKey: isDirect ? null : (liveExit?.exit_key ?? null),
        excludeFromSub: false,
        emailPrefix: "live",
        commentSuffix: "手机单线直播",
      });
    } else if (input.preset === "router_wg_live") {
      plannedLegs.push({
        nodeId: nodeRow.id,
        nodeCode: nodeRow.code,
        inboundId: chosenInb.id,
        role: "live",
        terminalProfile: "wg_carrier",
        targetExitKey: siblingWgCarrierExit!.exit_key,
        excludeFromSub: true,
        emailPrefix: "live",
        commentSuffix: "软路由WG专网直播",
      });
    } else if (input.preset === "backup_line") {
      plannedLegs.push({
        nodeId: nodeRow.id,
        nodeCode: nodeRow.code,
        inboundId: chosenInb.id,
        role: "backup",
        terminalProfile: "socks_app",
        targetExitKey: isDirect ? null : (primaryExitRow?.exit_key ?? null),
        excludeFromSub: false,
        emailPrefix: "bak",
        commentSuffix: "应急备胎线",
      });
    } else if (input.preset === "combo_live_and_ai") {
      const useRouterWg = !isDirect && siblingWgCarrierExit !== null;
      const liveExit = useRouterWg
        ? siblingWgCarrierExit
        : (siblingWgUserExit ?? primaryExitRow);
      plannedLegs.push({
        nodeId: nodeRow.id,
        nodeCode: nodeRow.code,
        inboundId: chosenInb.id,
        role: "live",
        terminalProfile: useRouterWg ? "wg_carrier" : "wireguard_full",
        targetExitKey: isDirect ? null : (liveExit?.exit_key ?? null),
        excludeFromSub: useRouterWg,
        emailPrefix: "live",
        commentSuffix: useRouterWg ? "软路由WG直播" : "手机单线直播",
      });
      plannedLegs.push({
        nodeId: nodeRow.id,
        nodeCode: nodeRow.code,
        inboundId: chosenInb.id,
        role: "app",
        terminalProfile: "socks_app",
        targetExitKey: isDirect ? null : (primaryExitRow?.exit_key ?? null),
        excludeFromSub: false,
        emailPrefix: "app",
        commentSuffix: "日常养号/AI",
      });
    }
  }

  const beforeBindingIds = new Set<number>(
    (
      options.database
        .prepare("SELECT id FROM traffic_account_bindings WHERE account_id = ?")
        .all(targetAccountId) as Array<{ readonly id: number }>
    ).map((r) => r.id),
  );

  let latestAccountView: TrafficAccountView | null = null;
  try {
    for (const leg of plannedLegs) {
      let candidateEmail = `${leg.emailPrefix}-${baseSlug}-${leg.nodeCode.toLowerCase()}`
        .replace(/[^a-z0-9_-]+/g, "-")
        .slice(0, 52);
      const emailTaken = options.database
        .prepare(
          "SELECT id FROM traffic_account_bindings WHERE node_id = ? AND lower(client_email) = lower(?)",
        )
        .all(leg.nodeId, candidateEmail)[0];
      if (emailTaken) {
        candidateEmail = `${candidateEmail.slice(0, 46)}-${randomBytes(2).toString("hex")}`;
      }
      if (input.exitSource === "direct_node") {
        const node = nodeRows.find((row) => row.id === leg.nodeId)!;
        const template = await options.xuiClient.getXrayTemplate?.(
          __trafficInternal.decryptNodeAuth(node as never, options.encKeyring),
        );
        const inbound = chosenInboundByNodeId.get(leg.nodeId)!;
        if (!template || parseXrayResidentialTopology(template.xraySettingJson)
          .resolveClient({ inboundPort: inbound.port, clientEmail: candidateEmail })
          .routeStatus !== "direct_datacenter_leak") {
          throw new TrafficControlDomainError(409, "direct_route_unverified");
        }
      }
      const exitCommentPart =
        primaryExitRow !== null ? ` · ${primaryExitRow.label}` : "";
      const mountedExit = leg.targetExitKey === null ? null : options.database.prepare(
        `SELECT m.outbound_tag FROM residential_exit_node_mounts m
         JOIN residential_exits e ON e.id = m.exit_id
         WHERE m.node_id = ? AND lower(e.exit_key) = lower(?)
           AND m.sync_status = 'synced' AND m.desired_action = 'upsert'`,
      ).all(leg.nodeId, leg.targetExitKey) as ReadonlyArray<{ outbound_tag: string }> | null;
      if (mountedExit !== null && mountedExit.length !== 1) {
        throw new TrafficControlDomainError(409, "residential_outbound_binding_unverified");
      }
      latestAccountView = await addBindingToTrafficAccount(
        options,
        targetAccountId,
        {
          mode: "create_remote",
          nodeId: leg.nodeId,
          inboundId: leg.inboundId,
          clientEmail: candidateEmail,
          comment: `${customerDisplayName} (${leg.commentSuffix}${exitCommentPart})`.slice(
            0,
            120,
          ),
          role: leg.role,
          terminalProfile: leg.terminalProfile,
          excludeFromSub: leg.excludeFromSub,
          ...(leg.targetExitKey !== null
            ? { targetExitKey: leg.targetExitKey, holdUntilRouteApplied: true,
                verifiedOutboundTag: mountedExit![0]!.outbound_tag }
            : { confirmPort443Routing: true }),
        },
        adminUserId,
      );
    }

  } catch (err) {
    if (input.mode === "new_account") {
      const cnt = (
        options.database
          .prepare(
            "SELECT COUNT(*) AS cnt FROM traffic_account_bindings WHERE account_id = ?",
          )
          .all(targetAccountId)[0] as { cnt: number }
      ).cnt;
      if (cnt === 0) {
        options.database
          .prepare("DELETE FROM traffic_accounts WHERE id = ?")
          .run(targetAccountId);
      }
    }
    throw err;
  }

  let finalAccount =
    latestAccountView ??
    listTrafficAccounts(options.database, options.now).find(
      (a) => a.id === targetAccountId,
    ) ??
    null;

  const newBindings = finalAccount?.bindings.filter((b) => !beforeBindingIds.has(b.id)) ?? [];
  const routesReady = newBindings.length === plannedLegs.length && newBindings.every((b) =>
    b.routeStatus === (input.exitSource === "direct_node" ? "direct_datacenter_leak" : "routed"));
  const createdLegs: OneClickProvisionCreatedLegView[] = [];
  if (finalAccount !== null) {
    for (const b of finalAccount.bindings) {
      if (beforeBindingIds.has(b.id)) continue;
      let shareLinks: readonly string[] = [];
      if (routesReady && !b.excludeFromSub) {
        try {
          shareLinks = (await fetchTrafficBindingShareLinks(options, targetAccountId, b.id)).links;
        } catch {
          // A transient link lookup failure must not expose an unverified link.
        }
      }
      createdLegs.push({
        bindingId: b.id,
        nodeId: b.nodeId,
        nodeCode: b.nodeCode,
        nodeLabel: b.nodeLabel,
        inboundPort: b.inboundPort,
        clientEmail: b.clientEmail,
        role: b.role,
        routeStatus: b.routeStatus,
        exitLabel: b.exitLabel,
        excludeFromSub: b.excludeFromSub,
        shareLinks,
      });
    }
  }

  const subscriberLegs = createdLegs.filter((leg) => !leg.excludeFromSub);
  const deliveryReady = routesReady && subscriberLegs.every((leg) => leg.shareLinks.length > 0);
  const subscriptionReady = deliveryReady && subscriberLegs.length > 0;
  if (subscriptionReady && input.mode === "new_account" && input.deliverToBuyer?.enabled === true) {
    const { deliverTrafficAccountToBuyer } = await import("./traffic-service.js");
    finalAccount = await deliverTrafficAccountToBuyer(options, targetAccountId, input.deliverToBuyer, {
      adminUserId,
      adminEmail,
    });
  }
  const tokenInfo = subscriptionReady ? ensureOrRotateTrafficAccountSubToken(
    options.database, options.encKeyring, targetAccountId, false, adminUserId,
    options.now, input.publicWebOrigin ?? options.publicWebOrigin,
  ) : null;
  const origin = (input.publicWebOrigin ?? options.publicWebOrigin ?? "").trim().replace(/\/+$/, "");
  const subscriptionUrl = tokenInfo === null ? null : `${origin}${tokenInfo.subPath}`;
  const clashSubscriptionUrl = subscriptionUrl === null ? null : `${subscriptionUrl}?format=clash`;

  return {
    mode: input.mode,
    preset: input.preset,
    account: finalAccount,
    subPath: tokenInfo?.subPath ?? null,
    subscriptionUrl,
    clashSubscriptionUrl,
    createdLegs: deliveryReady ? createdLegs : createdLegs.map((leg) => ({ ...leg, shareLinks: [] })),
    probeResults,
    preflightStatus,
    deliveryStatus: deliveryReady ? "ready" : "pending",
    syncedNodes: Array.from(syncedNodesSet),
    queuedIdleNodes: Array.from(queuedIdleNodesSet),
    residentialPool: listResidentialExitPool(options.database, options.now),
  };
}
