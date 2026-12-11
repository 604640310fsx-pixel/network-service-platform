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
  evaluateNodeStreamActivity,
  isBackupBindingLeg,
  listTrafficAccounts,
  recordTrafficEvent,
  setCachedNodeExitGroups,
  TrafficControlDomainError,
  type TrafficBindingRole,
  __trafficInternal,
} from "./traffic-service.js";
import {
  parseXrayResidentialTopology,
  type TrafficWebhookSender,
  type XuiClient,
} from "./xui-client.js";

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
  const host = rawHost.trim().replace(/^\[|\]$/g, "");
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

function buildXrayOutboundObject(
  row: ExitRow,
  outboundTag: string,
  encKeyring: TokenHmacKeyring,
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
    const userEntry: Record<string, unknown> = {
      id: creds?.uuid ?? "",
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
    return {
      tag: outboundTag,
      protocol: "freedom",
      settings: {
        redirect: `${row.connect_host}:${row.connect_port}`,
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
  database
    .prepare(
      `INSERT INTO xui_exit_notes (exit_key, label, region, exit_domain, exit_ip, created_at, updated_at)
       VALUES (?, ?, ?, NULL, ?, ?, ?)
       ON CONFLICT(exit_key) DO UPDATE SET
         label = excluded.label,
         region = COALESCE(excluded.region, xui_exit_notes.region),
         exit_ip = COALESCE(excluded.exit_ip, xui_exit_notes.exit_ip),
         updated_at = excluded.updated_at`,
    )
    .run(key, input.label, input.region, displayIp, input.nowIso, input.nowIso);
}

export function assertResidentialExitAssignable(
  database: DatabaseConnection,
  targetExitKeyRaw: string,
  forAccountId: number | null,
  options?: {
    readonly isBackupLeg?: boolean;
    readonly sourceIsWgCarrier?: boolean;
  },
): void {
  const exitKey = targetExitKeyRaw.trim().toLowerCase();
  let exitRow = database
    .prepare("SELECT * FROM residential_exits WHERE exit_key = ?")
    .all(exitKey)[0] as ExitRow | undefined;
  if (options?.sourceIsWgCarrier === true && !exitKey.endsWith(":wg")) {
    const wgVariant = database
      .prepare("SELECT * FROM residential_exits WHERE exit_key = ?")
      .all(`${exitKey}:wg`)[0] as ExitRow | undefined;
    if (wgVariant !== undefined) {
      exitRow = wgVariant;
    }
  }
  if (exitRow === undefined) {
    return; // Unregistered legacy exit note: allow backward-compatible operation
  }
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
  if (options?.isBackupLeg === true) {
    return;
  }

  // Count distinct active primary/live/app accounts currently bound to this exit row (by mount tag or exitKey)
  const boundRows = database
    .prepare(
      `SELECT b.account_id, b.role, b.client_email
       FROM traffic_account_bindings b
       LEFT JOIN residential_exit_node_mounts m
         ON m.node_id = b.node_id AND lower(m.outbound_tag) = lower(COALESCE(b.outbound_tag, ''))
       WHERE (m.exit_id = ?)
          OR (m.exit_id IS NULL AND lower(COALESCE(b.desired_exit_group_key, b.exit_group_key, '')) = ?)`,
    )
    .all(exitRow.id, exitRow.exit_key.toLowerCase()) as Array<{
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

  if (exitRow.allocation_mode === "exclusive" && otherPrimaryAccounts.size >= 1) {
    throw new TrafficControlDomainError(
      409,
      "exit_exclusive_already_occupied",
      `独享家宽「${exitRow.label}」已被其他客户占用（1户1IP硬锁），请选择空闲家宽或先改为共享模式`,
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

  const exitViewsByHostId = new Map<number, ResidentialExitPoolItemView[]>();
  const allExitViews: ResidentialExitPoolItemView[] = [];

  for (const ex of exits) {
    const keyLower = ex.exit_key.toLowerCase();
    const usage = usageByExitKey.get(keyLower);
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

    let isAssignable = true;
    let unassignableReason: string | null = null;
    if (ex.exit_class === "wg_carrier") {
      isAssignable = false;
      unassignableReason = "WG 软路由专网载体";
    } else if (ex.purity_status === "polluted_disabled") {
      isAssignable = false;
      unassignableReason = ex.purity_note || "定位污染已禁用";
    } else if (ex.allocation_mode === "exclusive" && primaryList.length >= 1) {
      isAssignable = false;
      unassignableReason = `独享已占 (${primaryList[0]!.displayName})`;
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
      upstreamExpiresAt: ex.upstream_expires_at ?? parentHost?.upstream_expires_at ?? null,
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

  const rawDiscovered: Array<Omit<DiscoveredOutboundItem, "exitKey"> & { readonly forceWgKey: boolean }> = [];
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
        const host = lastColon > 0 ? redirect.slice(0, lastColon).trim() : redirect;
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
        rawDiscovered.push({
          nodeId: node.id,
          nodeCode: node.code,
          outboundTag: tag,
          forceWgKey: true,
          exitClass: "wg_carrier",
          protocol: "wireguard",
          connectHost: host,
          connectPort: port,
          cipherOrFlow: null,
          creds: null,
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

export function generateResidentialInitScript(params: {
  readonly labelPrefix?: string | null;
  readonly region?: string | null;
  readonly isp?: string | null;
  readonly startPort?: number;
  readonly endPort?: number;
}): { readonly script: string; readonly summary: string } {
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
  const safeRegion = (params.region ?? "").trim().replace(/["`$\\]/g, "").slice(0, 40);
  const safeIsp = (params.isp ?? "").trim().replace(/["`$\\]/g, "").slice(0, 40);
  const safePrefix = (params.labelPrefix ?? "家宽出口")
    .trim()
    .replace(/["`$\\]/g, "")
    .slice(0, 40);

  const script = `#!/usr/bin/env bash
# NSP 家宽母机 / NAT 家宽一次性零常驻初始化脚本 (跑完即焚 · 0 常驻 Agent · 不连官网 · 不动存量服务)
set -euo pipefail

START_PORT=${startPort}
END_PORT=${endPort}
LABEL_PREFIX="${safePrefix}"
REGION_HINT="${safeRegion}"
ISP_HINT="${safeIsp}"
CONF_DIR="/usr/local/etc/nsp-exit-xray"
XRAY_BIN="/usr/local/bin/nsp-xray"

if [ "$(id -u)" -ne 0 ]; then
  echo "请使用 root 运行此脚本" >&2
  exit 1
fi

for dep in curl openssl python3; do
  if ! command -v "$dep" >/dev/null 2>&1; then
    if command -v apt-get >/dev/null 2>&1; then
      apt-get update -qq && apt-get install -y -qq curl openssl python3 unzip ca-certificates
      break
    elif command -v yum >/dev/null 2>&1; then
      yum install -y -q curl openssl python3 unzip ca-certificates
      break
    fi
  fi
done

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

python3 - "$START_PORT" "$END_PORT" "$LABEL_PREFIX" "$REGION_HINT" "$ISP_HINT" "$CONF_DIR" <<'PY'
import base64, json, os, re, socket, subprocess, sys

start_port, end_port = int(sys.argv[1]), int(sys.argv[2])
label_prefix, region_hint, isp_hint, conf_dir = sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6]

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

used_ports = set()
ss_out = subprocess.check_output("ss -tulpnH 2>/dev/null || true", shell=True, text=True)
for m in re.finditer(r":(\\d+)\\s", ss_out):
    used_ports.add(int(m.group(1)))

def alloc_port(cur):
    while cur <= end_port:
        if cur != 20001 and cur not in used_ports:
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

slots = []
next_port = start_port

if len(public_nic_ips) == 0:
    # NAT VPS 模式：网卡仅有内网 IP，不设置 sendThrough，直接验证默认公网出口
    egress_ip, loc = probe_trace(None)
    if not egress_ip:
        raise SystemExit("NAT 出口探测 https://1.1.1.1/cdn-cgi/trace 失败，请检查机器出网连通性")
    port = alloc_port(next_port)
    psk = base64.b64encode(os.urandom(16)).decode("ascii")
    slots.append({
        "connectHost": egress_ip,
        "connectPort": port,
        "sendThrough": None,
        "egressIp": egress_ip,
        "loc": loc,
        "method": "2022-blake3-aes-128-gcm",
        "password": psk,
    })
else:
    for lip in public_nic_ips:
        egress_ip, loc = probe_trace(lip)
        if not egress_ip:
            print(f"[跳过] 网卡副 IP {lip} 出网拨测未通过，已自动跳过避免死端口", file=sys.stderr)
            continue
        port = alloc_port(next_port)
        psk = base64.b64encode(os.urandom(16)).decode("ascii")
        slots.append({
            "connectHost": lip,
            "connectPort": port,
            "sendThrough": lip,
            "egressIp": egress_ip,
            "loc": loc,
            "method": "2022-blake3-aes-128-gcm",
            "password": psk,
        })

if not slots:
    raise SystemExit("未检测到任何可正常出网的 IP")

inbounds = []
outbounds = []
rules = []
for idx, s in enumerate(slots, 1):
    in_tag = f"in-ss2022-{s['connectPort']}"
    out_tag = f"out-ip-{idx}"
    inbounds.append({
        "tag": in_tag,
        "listen": "0.0.0.0",
        "port": s["connectPort"],
        "protocol": "shadowsocks",
        "settings": {
            "method": s["method"],
            "password": s["password"],
            "network": "tcp,udp",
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

bundle = {
    "v": 1,
    "hostLabel": f"{label_prefix} ({slots[0]['connectHost']})",
    "primaryIp": slots[0]["connectHost"],
    "region": region_hint or slots[0]["loc"] or None,
    "isp": isp_hint or None,
    "exits": [
        {
            "label": f"{label_prefix} #{i} ({s['egressIp']})",
            "connectHost": s["connectHost"],
            "connectPort": s["connectPort"],
            "egressIp": s["egressIp"],
            "protocol": "shadowsocks",
            "method": s["method"],
            "password": s["password"],
        }
        for i, s in enumerate(slots, 1)
    ],
}
b64 = base64.urlsafe_b64encode(json.dumps(bundle, ensure_ascii=False).encode("utf-8")).decode("ascii").rstrip("=")
with open(os.path.join(conf_dir, "last_import_code.txt"), "w", encoding="utf-8") as f:
    f.write("NSP-EXIT://" + b64 + "\\n")
os.chmod(os.path.join(conf_dir, "last_import_code.txt"), 0o600)
PY

cat > /etc/systemd/system/nsp-exit-xray.service <<'UNIT'
[Unit]
Description=NSP Multi-IP Residential Exit Service (SS-2022)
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
echo "✅ 家宽出口服务已启动（0 常驻 Agent · SS-2022 强加密满血 TCP+UDP）"
echo "请复制下方整行 NSP-EXIT:// 导入码，粘贴至官网后台「家宽资源池」："
echo "================================================================"
cat "$CONF_DIR/last_import_code.txt"
echo "================================================================"
echo "（若本机为端口映射 NAT 小鸡，请将导入后卡片上的连接端口改为面板映射外网端口）"
`;

  return {
    script,
    summary: `端口段 ${startPort}-${endPort} · 自动识别 NAT / 多公网副 IP 并逐个实测出网`,
  };
}

export function importResidentialExitsBatch(
  options: {
    readonly database: DatabaseConnection;
    readonly encKeyring: TokenHmacKeyring;
    readonly allowLocalLoopback?: boolean;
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
  },
  adminUserId: number,
): {
  readonly importedCount: number;
  readonly overview: ResidentialExitPoolOverview;
} {
  const allowLoopback = options.allowLocalLoopback === true;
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

  interface ParsedImportItem {
    readonly hostLabel: string;
    readonly primaryIp: string;
    readonly sourceType: ResidentialExitSourceType;
    readonly region: string | null;
    readonly isp: string | null;
    readonly label: string;
    readonly protocol: "socks" | "shadowsocks";
    readonly connectHost: string;
    readonly connectPort: number;
    readonly egressIp: string | null;
    readonly cipherOrFlow: string | null;
    readonly creds: StoredExitCredentials | null;
  }

  const parsedItems: ParsedImportItem[] = [];
  const defRegion = input.defaultRegion?.trim() || null;
  const defIsp = input.defaultIsp?.trim() || null;

  for (const line of lines) {
    if (line.startsWith("NSP-EXIT://")) {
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
        defRegion ??
        (typeof bundle.region === "string" && bundle.region.trim() ? bundle.region.trim() : null);
      const bIsp =
        defIsp ??
        (typeof bundle.isp === "string" && bundle.isp.trim() ? bundle.isp.trim() : null);

      for (const rawEx of bundleExits) {
        if (typeof rawEx !== "object" || rawEx === null) continue;
        const ex = rawEx as Record<string, unknown>;
        const cHost = typeof ex.connectHost === "string" ? ex.connectHost.trim() : "";
        const cPort = typeof ex.connectPort === "number" ? ex.connectPort : 0;
        if (!isStrictValidHostOrIp(cHost, allowLoopback) || !(cPort >= 1 && cPort <= 65535) || cPort === 20001) {
          throw new TrafficControlDomainError(400, "invalid_exit_endpoint");
        }
        const method =
          typeof ex.method === "string" && ex.method.trim()
            ? ex.method.trim()
            : "2022-blake3-aes-128-gcm";
        const password = typeof ex.password === "string" ? ex.password.trim() : "";
        validateSs2022Key(method, password);
        const egressIp =
          typeof ex.egressIp === "string" && isStrictValidHostOrIp(ex.egressIp, allowLoopback)
            ? ex.egressIp.trim()
            : cHost;
        parsedItems.push({
          hostLabel,
          primaryIp: primaryIp || cHost,
          sourceType: "managed_host",
          region: bRegion,
          isp: bIsp,
          label:
            typeof ex.label === "string" && ex.label.trim()
              ? ex.label.trim().slice(0, 80)
              : `家宽 ${egressIp}:${cPort}`,
          protocol: "shadowsocks",
          connectHost: cHost,
          connectPort: cPort,
          egressIp,
          cipherOrFlow: method,
          creds: { password },
        });
      }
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
        protocol: "socks",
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
        protocol: "socks",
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

      const exitKey = `${item.connectHost.toLowerCase()}:${item.connectPort}`;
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
           ) VALUES (?, ?, ?, ?, ?, 'proxy', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'clean', 'untested', ?, ?, ?)
           ON CONFLICT(exit_key) DO UPDATE SET
             host_id = excluded.host_id,
             label = excluded.label,
             region = COALESCE(excluded.region, residential_exits.region),
             isp = COALESCE(excluded.isp, residential_exits.isp),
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
      syncExitNoteMirror(options.database, {
        exitKey,
        label: item.label,
        region: item.region,
        egressIp: item.egressIp,
        connectHost: item.connectHost,
        nowIso,
      });
      importedCount += 1;
    }

    recordTrafficEvent(options.database, {
      eventType: "residential_exits_imported",
      actorAdminId: adminUserId,
      summary: `Imported ${importedCount} residential exit(s) (${allocMode})`,
      details: { importedCount, allocMode },
      createdAt: nowIso,
    });
  });
  tx();

  return {
    importedCount,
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
  const existing = database
    .prepare("SELECT * FROM residential_exits WHERE id = ?")
    .all(exitId)[0] as ExitRow | undefined;
  if (!existing) {
    throw new TrafficControlDomainError(404, "residential_exit_not_found");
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
  const nowIso = (now ? now() : new Date()).toISOString();
  database.prepare("DELETE FROM residential_exits WHERE id = ?").run(exitId);
  recordTrafficEvent(database, {
    eventType: "residential_exit_deleted",
    actorAdminId: adminUserId,
    summary: `Deleted idle residential exit ${existing.label} (${existing.exit_key})`,
    details: { exitId, exitKey: existing.exit_key },
    createdAt: nowIso,
  });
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
}): Promise<void> {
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
  if (exitRow.exit_class === "wg_carrier") {
    throw new TrafficControlDomainError(
      409,
      "wg_carrier_tunnel_immutable",
      "软路由 WireGuard 专网载体不支持作为普通代理出站批量下发",
    );
  }
  const nowDate = options.now ? options.now() : new Date();
  const nowMs = nowDate.getTime();
  const nowIso = nowDate.toISOString();
  const allowLoopback = options.allowLocalLoopback === true;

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
    const tagsToSync =
      existingMounts.length > 0
        ? existingMounts.map((m) => m.outbound_tag)
        : [`nsp-exit-${exitRow.id}`];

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
}): Promise<number> {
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
  options.database
    .prepare(
      `UPDATE residential_exits
       SET egress_ip = ?, region = COALESCE(region, ?), health_status = 'ok',
           consecutive_failures = 0, last_probed_at = ?, updated_at = ?
       WHERE id = ?`,
    )
    .run(detectedIp, detectedLoc, nowIso, nowIso, exitId);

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
            options.database
              .prepare(
                `UPDATE residential_exits
                 SET egress_ip = ?, updated_at = ?
                 WHERE id = ?`,
              )
              .run(detectedIp, nowIso, ex.id);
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
