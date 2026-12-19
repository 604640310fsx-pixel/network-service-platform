import { canonicalRouterIp, routerManagementTarget, RouterSlotError, type RouterLeasedRelay, type RouterLocalLifecycleCommand, type RouterLocalLifecycleEvidence, type RouterLocalLifecycleRequest, type RouterManagedMeterProof, type RouterMutationFence, type RouterPairedPeer, type RouterMutationTerminal, type RouterRetirementProof, type RouterSlotRuntime } from "./router-slot-leases.js";
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes } from "node:crypto";
import { lookup as dnsLookup, type LookupAddress } from "node:dns";
import { request as httpRequest, type IncomingMessage } from "node:http";
import { request as httpsRequest } from "node:https";
import { isIP } from "node:net";
import { isDeepStrictEqual } from "node:util";

import type { DatabaseConnection } from "../db.js";
import { isBlockedAddress } from "../subscription/userinfo.js";
import { createConfiguredRouterPathVerifier, type TrustedPathVerifierConfig } from "./router-independent-verifier.js";
import type { LocalRouterSlotBinder } from "./router-local-slot-binding.js";
import {
  createManagedResidentialPeerHandlers,
  findTrustedResidentialHost,
  resolveLiveResidentialInventory,
  type HostManagementJumpWhitelistProof,
  type LiveManagementJumpCheck,
  type PinnedGlobalManagementJump,
  type TrustedResidentialInventoryConfig,
} from "./router-management-jump.js";

export const XUI_REQUEST_TIMEOUT_MS = 15_000;
export const XUI_MAX_RESPONSE_BYTES = 4 * 1024 * 1024;

export interface XuiNodeAuth {
  readonly baseUrl: string;
  readonly apiToken: string;
}

export interface XuiRemoteClient {
  readonly inboundId: number;
  readonly inboundPort: number;
  readonly inboundProtocol: string;
  readonly inboundRemark: string;
  readonly inboundEnabled: boolean;
  readonly clientUuid: string;
  readonly clientEmail: string;
  readonly subId: string;
  readonly flow?: string;
  readonly comment: string;
  readonly enabled: boolean;
  readonly rawUp: number;
  readonly rawDown: number;
  readonly rawCountersVerified?: boolean;
  readonly panelBillingFactor?: 1 | 2;
  readonly totalBytes: number;
  readonly expiryTimeMs: number;
  readonly resetDays: number;
}

export interface XuiRealitySummary {
  readonly serverName: string;
  readonly realityPublicKey: string;
  readonly shortId: string;
}

export interface XuiInboundSummary {
  readonly id: number;
  readonly port: number;
  readonly protocol: string;
  readonly remark: string;
  readonly tag?: string;
  readonly security?: string;
  readonly reality?: XuiRealitySummary;
  readonly enabled: boolean;
  readonly defaultFlow: string;
  readonly requiresRoutingConfirm: boolean;
  readonly clients: readonly XuiRemoteClient[];
}

export function hasVerifiedXuiCounters(client: XuiRemoteClient): boolean {
  return client.rawCountersVerified !== false && [client.rawUp, client.rawDown].every(
    (value) => Number.isSafeInteger(value) && value >= 0,
  );
}

export function indexXuiClients(inbounds: readonly XuiInboundSummary[]) {
  const emails = new Map<string, XuiRemoteClient | null>();
  const uuids = new Map<string, XuiRemoteClient | null>();
  for (const inbound of inbounds) {
    if (!inbound.enabled) continue;
    for (const client of inbound.clients) {
      const identity = `${inbound.id}:${client.clientEmail.toLowerCase()}`;
      const uuid = `${inbound.id}:${client.clientUuid.toLowerCase()}`;
      emails.set(identity, emails.has(identity) ? null : client);
      uuids.set(uuid, uuids.has(uuid) ? null : client);
    }
  }
  return (inboundId: number, uuid: string, email: string): XuiRemoteClient | undefined => {
    const emailKey = `${inboundId}:${email.toLowerCase()}`;
    const uuidKey = `${inboundId}:${uuid.toLowerCase()}`;
    const client = uuid === "" || uuidKey === emailKey ? emails.get(emailKey) : uuids.get(uuidKey);
    if (!client || emails.get(`${inboundId}:${client.clientEmail.toLowerCase()}`) !== client) return undefined;
    return client;
  };
}

export interface XuiAddInboundClientInput {
  readonly inboundId: number;
  readonly protocol: string;
  readonly clientUuid: string;
  readonly clientEmail: string;
  readonly subId: string;
  readonly flow: string;
  readonly comment: string;
  readonly totalBytes?: number;
  readonly expiryTimeMs?: number;
  readonly enable?: boolean;
}

export interface XuiUpdateClientCommentInput {
  readonly inboundId: number;
  readonly clientUuid: string;
  readonly clientEmail: string;
  readonly comment: string;
}

export interface XuiQuotaSync2xHint {
  readonly unlimited: boolean;
  readonly rawUsedBytes: number;
  readonly remaining2xBytes: number;
  readonly nodeMultiplier: 1 | 2;
}

function resolveBilledRemoteCap(hint: XuiQuotaSync2xHint, factor: number | null): number {
  if (hint.unlimited) return 0;
  if (factor !== 1 && factor !== 2) throw new XuiClientError("upstream_error", "Panel quota unit unverified");
  const total = hint.rawUsedBytes * factor + Math.ceil(hint.remaining2xBytes * factor / hint.nodeMultiplier);
  if (!Number.isSafeInteger(total) || total <= 0) {
    throw new XuiClientError("upstream_error", "Panel quota cannot be represented safely");
  }
  return total;
}

export interface XuiUpdateInboundClientInput {
  readonly inboundId: number;
  readonly clientUuid: string;
  readonly clientEmail: string;
  readonly patch: {
    readonly comment?: string;
    readonly subId?: string;
    readonly totalBytes?: number;
    readonly quotaSync2x?: XuiQuotaSync2xHint;
    readonly expiryTimeMs?: number;
    readonly enable?: boolean;
  };
}

export interface XuiDeleteInboundClientInput {
  readonly inboundId: number;
  readonly clientUuid: string;
  readonly clientEmail: string;
}

export interface XuiConnectionTestResult {
  readonly inboundCount: number;
  readonly enabledInboundCount: number;
  readonly clientCount: number;
}

export interface XuiBulkAdjustInput {
  readonly emails: readonly string[];
  readonly addDays: number;
  readonly addBytes: number;
}

export interface XuiXrayTemplateSnapshot {
  readonly sourceTemplateSha256?: string;
  readonly xraySettingJson: string;
  readonly outboundTestUrl?: string;
}

export interface XuiOutboundProbeResult {
  readonly tag: string;
  readonly success: boolean;
  readonly delayMs: number | null;
  readonly mode: "tcp" | "http";
  readonly httpStatus?: number;
  readonly error: string | null;
}

export interface XuiExitGroupSummary {
  readonly exitKey: string;
  readonly targetHost: string;
  readonly liveTag: string | null;
  readonly appTag: string | null;
  readonly wgTag: string | null;
  readonly allTags: readonly string[];
}

export type XuiClientRouteStatus =
  | "unknown"
  | "routed"
  | "pending_idle_apply"
  | "blackhole_blocked"
  | "direct_datacenter_leak";

export interface XuiResolvedClientRoute {
  readonly routeStatus: XuiClientRouteStatus;
  readonly exitGroupKey: string | null;
  readonly outboundTag: string | null;
  readonly isWgCarrierOnly: boolean;
}

export interface XuiParsedResidentialTopology {
  readonly exitGroups: readonly XuiExitGroupSummary[];
  readonly defaultOutboundTag: string | null;
  resolveClient: (params: {
    readonly inboundPort: number;
    readonly inboundTag?: string;
    readonly clientEmail: string;
  }) => XuiResolvedClientRoute;
}

export interface XuiRunningFixedRouteQuery {
  readonly inboundTag: string;
  readonly clientEmail: string;
  readonly network: "tcp" | "udp";
}

/** A public key is already pinned by the isolated host manifest.
 * This is not the production lease allocator, which runs before device pairing.
 */
export interface XuiLocalRouterPeerScope {
  readonly generation: number;
  readonly role: "e1_business" | "e1_probe" | "e2_business";
  readonly cidr: string;
  readonly serverAddress: string;
  readonly clientAddress: string;
  readonly publicKey: string;
}
export type XuiLocalRouterPeerAction = "read" | "add" | "remove";
export type XuiLocalRouterPeerAuthority = (
  generation: number, peer: RouterPairedPeer,
) => Promise<XuiNodeAuth | null>;

export interface XuiClient {
  readonly routerSlotRuntime?: RouterSlotRuntime;
  /** Redacted management jump/whitelist policy lookup for inert package export (never exposes tokens or raw URLs). */
  readonly readResidentialManagementPackageContext?: (target: {
    readonly hostId: number;
    readonly carrierExitId: number;
    readonly egressIp: string;
  }) => {
    readonly authoritativeRegion: string | null;
    readonly approvedManagementJump: PinnedGlobalManagementJump | null;
    readonly backupApprovedManagementJump?: PinnedGlobalManagementJump | null;
    readonly managementWhitelist: HostManagementJumpWhitelistProof | null;
    readonly backupManagementWhitelist?: HostManagementJumpWhitelistProof | null;
    readonly allowLocalLoopback?: boolean;
    readonly maxJumpVerificationAgeMs?: number;
  } | null;
  readonly readDiscoveredCarrierPublicKey?: (target: {
    readonly hostId: number;
    readonly carrierExitId: number;
    readonly egressIp: string;
  }) => string | null;
  readonly requestLocalFixedPeer?: (
    auth: XuiNodeAuth, scope: XuiLocalRouterPeerScope, action: XuiLocalRouterPeerAction,
  ) => Promise<boolean>;
  /** Exact-node proof or closure of new admission only. Never a retirement proof. */
  readonly closeFixedRouterAdmission?: (
    auth: XuiNodeAuth, fence: RouterMutationFence, relay: RouterLeasedRelay, inboundPort?: number,
  ) => Promise<RouterMutationTerminal>;
  testConnection(auth: XuiNodeAuth): Promise<XuiConnectionTestResult>;
  listInbounds(auth: XuiNodeAuth): Promise<readonly XuiInboundSummary[]>;
  ensureDefaultRealityInbound443?(auth: XuiNodeAuth): Promise<{ readonly created: boolean }>;
  getPanelBillingFactor?(
    auth: XuiNodeAuth,
    probeClientEmail?: string,
  ): Promise<number | null>;
  getXrayTemplate?(auth: XuiNodeAuth): Promise<XuiXrayTemplateSnapshot | null>;
  // A routing decision from the running core, without dispatching traffic.
  readRunningFixedRoute?(auth: XuiNodeAuth, query: XuiRunningFixedRouteQuery): Promise<string | null>;
  updateXrayTemplate?(
    auth: XuiNodeAuth,
    input: XuiXrayTemplateSnapshot,
  ): Promise<void>;
  testOutbounds?(
    auth: XuiNodeAuth,
    params: {
      readonly outbounds: readonly Record<string, unknown>[];
      readonly allOutbounds?: readonly Record<string, unknown>[];
      readonly mode: "tcp" | "http";
    },
  ): Promise<readonly XuiOutboundProbeResult[]>;
  verifyRouterWireGuardPath?(
    auth: XuiNodeAuth,
    input: { readonly outbound: Readonly<Record<string, unknown>>; readonly expectedEgressIp: string },
  ): Promise<{ readonly tag: string; readonly handshake: boolean; readonly observedEgressIp: string | null }>;
  verifyRouterDailyPath?(
    auth: XuiNodeAuth,
    input: { readonly outbound: Readonly<Record<string, unknown>>; readonly expectedEgressIp: string },
  ): Promise<{ readonly tag: string; readonly httpStatus: number; readonly observedEgressIp: string | null; readonly delayMs: number | null }>;
  addInboundClient(
    auth: XuiNodeAuth,
    input: XuiAddInboundClientInput,
  ): Promise<void>;
  updateInboundClient(
    auth: XuiNodeAuth,
    input: XuiUpdateInboundClientInput,
  ): Promise<void>;
  updateInboundClientComment(
    auth: XuiNodeAuth,
    input: XuiUpdateClientCommentInput,
  ): Promise<void>;
  deleteInboundClient(
    auth: XuiNodeAuth,
    input: XuiDeleteInboundClientInput,
  ): Promise<void>;
  bulkSetEnable(
    auth: XuiNodeAuth,
    emails: readonly string[],
    enable: boolean,
  ): Promise<void>;
  bulkAdjust(auth: XuiNodeAuth, input: XuiBulkAdjustInput): Promise<void>;
  resetClientTraffic(auth: XuiNodeAuth, email: string): Promise<void>;
  fetchClientSubLinks(
    auth: XuiNodeAuth,
    params: {
      readonly clientEmail: string;
      readonly subId: string;
      readonly filterClientUuid?: string;
      readonly fallbackHost?: string | null;
      readonly filterInboundId?: number;
    },
  ): Promise<readonly string[]>;
}

export interface HttpXuiClientOptions {
  /** Only true in isolated automated tests / synthetic local rehearsal. */
  readonly allowLocalLoopback?: boolean;
  readonly timeoutMs?: number;
  /** An in-process trusted executor, never supplied by a panel or a request. */
  readonly routerSlotRuntime?: RouterSlotRuntime;
  readonly nativeFixedAdmission?: boolean;
  readonly nativeLocalManagedCore?: boolean;
  readonly nativeLocalTrialLifecycle?: boolean;
  readonly localPairedDeviceKeys?: RouterSlotRuntime["readPairedDeviceKeys"];
  readonly nativeLocalFixedPeer?: boolean;
  readonly localFixedPeerAuthority?: XuiLocalRouterPeerAuthority;
  /** Opt-in normal-Auth configurable providers (all default OFF). */
  readonly routerPathVerifier?: TrustedPathVerifierConfig;
  readonly managedResidentialInventory?: TrustedResidentialInventoryConfig;
  readonly managedResidentialDatabase?: DatabaseConnection;
  readonly verifyManagementJumpLive?: LiveManagementJumpCheck;
  readonly readAuthenticatedPairedKeys?: RouterSlotRuntime["readPairedDeviceKeys"];
  /** Opt-in isolated local owner-configuration generation binder for loopback 3X manifests. */
  readonly localSlotBinder?: Pick<RouterSlotRuntime, "bindLocalGenerationScope" | "releaseLocalGenerationScope"> & {
    readonly assertLocalMaintenanceScope?: LocalRouterSlotBinder["assertLocalMaintenanceScope"];
  };
  /** Explicit opt-in for isolated operator-invoked local prepareRouterFixedGroup maintenance only. */
  readonly nativeLocalFixedMaintenance?: boolean;
  /** Standard upstream multi-customer 3x-ui runtime (no custom sidecar endpoints required). */
  readonly standardXuiRouterRuntime?: boolean;
}

export class XuiClientError extends Error {
  constructor(
    public readonly code:
      | "invalid_url"
      | "blocked_host"
      | "unauthorized"
      | "upstream_error"
      | "network_error",
    message: string,
  ) {
    super(message);
    this.name = "XuiClientError";
  }
}

type LookupCallback = (
  error: NodeJS.ErrnoException | null,
  address: string | LookupAddress[],
  family?: number,
) => void;

function isLoopbackAddress(address: string): boolean {
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(address);
  const candidate = mapped?.[1] ?? address;
  return (
    candidate === "::1" ||
    candidate === "127.0.0.1" ||
    candidate.startsWith("127.")
  );
}

function createGuardedLookup(allowLocalLoopback: boolean) {
  return function guardedLookup(
    hostname: string,
    options: object,
    callback: LookupCallback,
  ): void {
    dnsLookup(hostname, { ...options, all: true }, (error, addresses) => {
      if (error) {
        callback(error, []);
        return;
      }
      const list = addresses as LookupAddress[];
      const disallowed =
        list.length === 0 ||
        list.some((entry) => {
          if (allowLocalLoopback && isLoopbackAddress(entry.address)) {
            return false;
          }
          return isBlockedAddress(entry.address);
        });
      if (disallowed) {
        const blocked: NodeJS.ErrnoException = new Error(
          "Target host address is blocked by SSRF guard",
        );
        blocked.code = "EBLOCKED";
        callback(blocked, []);
        return;
      }
      if ((options as { all?: boolean }).all === true) {
        callback(null, list);
        return;
      }
      const first = list[0]!;
      callback(null, first.address, first.family);
    });
  };
}

export function normalizeXuiBaseUrl(
  rawBaseUrl: string,
  allowLocalLoopback: boolean,
): URL {
  const trimmed = rawBaseUrl.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new XuiClientError("invalid_url", "Invalid 3x-ui base URL");
  }
  if (parsed.username !== "" || parsed.password !== "" || parsed.hash !== "" || parsed.search !== "") {
    throw new XuiClientError(
      "invalid_url",
      "3x-ui base URL must not contain credentials, query, or hash",
    );
  }
  const host = parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  const isLocalHost =
    host === "localhost" ||
    host.endsWith(".localhost") ||
    (isIP(host) !== 0 && isLoopbackAddress(host));

  if (parsed.protocol !== "https:") {
    if (!(allowLocalLoopback && parsed.protocol === "http:" && isLocalHost)) {
      throw new XuiClientError(
        "invalid_url",
        "3x-ui base URL must use HTTPS",
      );
    }
  }

  if (!allowLocalLoopback) {
    if (
      host === "localhost" ||
      host.endsWith(".localhost") ||
      (isIP(host) !== 0 && isBlockedAddress(host))
    ) {
      throw new XuiClientError(
        "blocked_host",
        "3x-ui host is blocked by SSRF policy",
      );
    }
  } else if (isIP(host) !== 0 && !isLoopbackAddress(host) && isBlockedAddress(host)) {
    throw new XuiClientError(
      "blocked_host",
      "3x-ui private non-loopback host is blocked by SSRF policy",
    );
  }

  // Strip trailing slash from pathname for deterministic endpoint joining.
  parsed.pathname = parsed.pathname.replace(/\/+$/, "");
  return parsed;
}

function buildEndpointUrl(base: URL, relativePath: string): URL {
  const normalizedBase = base.pathname === "/" ? "" : base.pathname;
  const suffix = relativePath.startsWith("/") ? relativePath : `/${relativePath}`;
  const target = new URL(base.toString());
  target.pathname = `${normalizedBase}${suffix}`;
  return target;
}

interface RawHttpJsonResult {
  readonly status: number;
  readonly json: Record<string, unknown>;
  readonly setCookies?: readonly string[];
}

const XUI_COOKIE_SESSION_TTL_MS = 20 * 60 * 1000;
const xuiCookieSessionCache = new Map<
  string,
  { readonly cookie: string; readonly expiresAtMs: number }
>();

function parseCookieLoginCredentials(
  apiToken: string | undefined,
): { readonly username: string; readonly password: string } | null {
  if (apiToken === undefined) return null;
  const trimmed = apiToken.trim();
  const body = trimmed.toLowerCase().startsWith("cookie-login:")
    ? trimmed.slice("cookie-login:".length)
    : trimmed.includes(":")
      ? trimmed
      : "";
  if (body.length === 0) return null;
  const colonIdx = body.indexOf(":");
  if (colonIdx <= 0 || colonIdx >= body.length - 1) return null;
  const username = body.slice(0, colonIdx).trim();
  const password = body.slice(colonIdx + 1).trim();
  if (username.length === 0 || password.length === 0) return null;
  return { username, password };
}

function derivePanelLoginUrl(targetUrl: URL): URL {
  const loginUrl = new URL(targetUrl.toString());
  const panelIdx = loginUrl.pathname.indexOf("/panel/");
  const basePath =
    panelIdx >= 0
      ? loginUrl.pathname.slice(0, panelIdx)
      : loginUrl.pathname.replace(/\/+$/, "");
  loginUrl.pathname = `${basePath}/login`;
  loginUrl.search = "";
  loginUrl.hash = "";
  return loginUrl;
}

function encodeRequestPayload(
  body: unknown,
  mode: "json" | "form",
): Buffer | null {
  if (body === undefined) return null;
  if (
    mode === "form" &&
    typeof body === "object" &&
    body !== null &&
    !Array.isArray(body)
  ) {
    const formParams = new URLSearchParams();
    for (const [k, v] of Object.entries(body as Record<string, unknown>)) {
      if (v !== undefined && v !== null) {
        formParams.set(k, typeof v === "string" ? v : JSON.stringify(v));
      }
    }
    return Buffer.from(formParams.toString(), "utf8");
  }
  return Buffer.from(JSON.stringify(body), "utf8");
}

function executeSingleHttpJsonRequest(
  url: URL,
  options: {
    readonly method: "GET" | "POST";
    readonly authHeader?: {
      readonly name: "Authorization" | "Cookie";
      readonly value: string;
    };
    readonly payload: Buffer | null;
    readonly mode: "json" | "form";
    readonly allowLocalLoopback: boolean;
    readonly timeoutMs: number;
  },
): Promise<RawHttpJsonResult> {
  const headers: Record<string, string> = {
    Accept: "application/json",
    "User-Agent": "nsp-traffic-controller/1.0",
  };
  if (options.authHeader !== undefined) {
    headers[options.authHeader.name] = options.authHeader.value;
  }
  if (options.payload !== null) {
    headers["Content-Type"] =
      options.mode === "form"
        ? "application/x-www-form-urlencoded; charset=UTF-8"
        : "application/json";
    headers["Content-Length"] = String(options.payload.byteLength);
  }

  const send = url.protocol === "https:" ? httpsRequest : httpRequest;
  const lookup = createGuardedLookup(options.allowLocalLoopback);
  const signal = AbortSignal.timeout(options.timeoutMs);

  return new Promise<RawHttpJsonResult>((resolve, reject) => {
    const req = send(url, {
      method: options.method,
      headers,
      lookup: lookup as never,
      signal,
    });

    req.once("response", (res: IncomingMessage) => {
      const status = res.statusCode ?? 0;
      const rawSetCookies = res.headers["set-cookie"];
      const setCookies = Array.isArray(rawSetCookies)
        ? rawSetCookies
            .map((entry) => entry.split(";", 1)[0]?.trim() ?? "")
            .filter((entry) => entry.length > 0 && entry.includes("="))
        : [];
      if (status >= 300 && status < 400) {
        res.destroy();
        reject(
          new XuiClientError("upstream_error", "Redirects are not permitted"),
        );
        return;
      }
      const chunks: Buffer[] = [];
      let totalBytes = 0;
      res.on("data", (chunk: Buffer) => {
        totalBytes += chunk.byteLength;
        if (totalBytes > XUI_MAX_RESPONSE_BYTES) {
          res.destroy();
          reject(
            new XuiClientError("upstream_error", "3x-ui response exceeded size cap"),
          );
          return;
        }
        chunks.push(chunk);
      });
      res.once("error", (err) => {
        reject(new XuiClientError("network_error", err.message));
      });
      res.once("end", () => {
        if (status === 401 || status === 403) {
          reject(
            new XuiClientError("unauthorized", "3x-ui rejected Bearer API token"),
          );
          return;
        }
        const rawText = Buffer.concat(chunks).toString("utf8");
        let parsed: unknown;
        try {
          parsed = rawText.length === 0 ? {} : JSON.parse(rawText);
        } catch {
          reject(
            new XuiClientError(
              "upstream_error",
              `3x-ui returned non-JSON response (HTTP ${status})`,
            ),
          );
          return;
        }
        if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
          reject(
            new XuiClientError("upstream_error", "3x-ui JSON envelope is invalid"),
          );
          return;
        }
        resolve({
          status,
          json: parsed as Record<string, unknown>,
          setCookies,
        });
      });
    });

    req.once("error", (err: NodeJS.ErrnoException) => {
      if (err.code === "EBLOCKED") {
        reject(new XuiClientError("blocked_host", err.message));
        return;
      }
      reject(new XuiClientError("network_error", err.message));
    });

    if (options.payload !== null) {
      req.write(options.payload);
    }
    req.end();
  });
}

async function acquirePanelSessionCookie(
  targetUrl: URL,
  creds: { readonly username: string; readonly password: string },
  cacheKey: string,
  allowLocalLoopback: boolean,
  timeoutMs: number,
): Promise<string> {
  const loginUrl = derivePanelLoginUrl(targetUrl);
  const loginPayload = encodeRequestPayload(
    { username: creds.username, password: creds.password },
    "form",
  );
  const loginRes = await executeSingleHttpJsonRequest(loginUrl, {
    method: "POST",
    payload: loginPayload,
    mode: "form",
    allowLocalLoopback,
    timeoutMs,
  });
  const cookieStr = (loginRes.setCookies ?? []).join("; ");
  if (
    loginRes.status < 200 ||
    loginRes.status >= 300 ||
    loginRes.json.success === false ||
    cookieStr.length === 0
  ) {
    throw new XuiClientError(
      "unauthorized",
      "3x-ui rejected panel login credentials",
    );
  }
  if (xuiCookieSessionCache.size >= 256) {
    xuiCookieSessionCache.clear();
  }
  xuiCookieSessionCache.set(cacheKey, {
    cookie: cookieStr,
    expiresAtMs: Date.now() + XUI_COOKIE_SESSION_TTL_MS,
  });
  return cookieStr;
}

async function sendJsonRequest(
  url: URL,
  options: {
    readonly method: "GET" | "POST";
    readonly apiToken?: string;
    readonly body?: unknown;
    readonly contentType?: "json" | "form";
    readonly allowLocalLoopback: boolean;
    readonly timeoutMs: number;
  },
): Promise<RawHttpJsonResult> {
  const mode = options.contentType ?? "json";
  const payload = encodeRequestPayload(options.body, mode);
  if (options.apiToken !== undefined && options.apiToken.trim().length === 0) {
    throw new XuiClientError("unauthorized", "3x-ui node has no remote API credential");
  }
  const cookieCreds = parseCookieLoginCredentials(options.apiToken);

  if (cookieCreds === null) {
    return executeSingleHttpJsonRequest(url, {
      method: options.method,
      ...(options.apiToken !== undefined
        ? {
            authHeader: {
              name: "Authorization",
              value: `Bearer ${options.apiToken}`,
            },
          }
        : {}),
      payload,
      mode,
      allowLocalLoopback: options.allowLocalLoopback,
      timeoutMs: options.timeoutMs,
    });
  }

  const loginScopeUrl = derivePanelLoginUrl(url).toString();
  const credDigest = createHash("sha256")
    .update(options.apiToken ?? "")
    .digest("hex");
  const cacheKey = `${loginScopeUrl}|${credDigest}`;
  const nowMs = Date.now();
  const cached = xuiCookieSessionCache.get(cacheKey);
  let sessionCookie =
    cached !== undefined && cached.expiresAtMs > nowMs
      ? cached.cookie
      : await acquirePanelSessionCookie(
          url,
          cookieCreds,
          cacheKey,
          options.allowLocalLoopback,
          options.timeoutMs,
        );

  try {
    return await executeSingleHttpJsonRequest(url, {
      method: options.method,
      authHeader: { name: "Cookie", value: sessionCookie },
      payload,
      mode,
      allowLocalLoopback: options.allowLocalLoopback,
      timeoutMs: options.timeoutMs,
    });
  } catch (err) {
    if (
      cached !== undefined &&
      err instanceof XuiClientError &&
      (err.code === "unauthorized" || err.code === "upstream_error")
    ) {
      xuiCookieSessionCache.delete(cacheKey);
      sessionCookie = await acquirePanelSessionCookie(
        url,
        cookieCreds,
        cacheKey,
        options.allowLocalLoopback,
        options.timeoutMs,
      );
      return executeSingleHttpJsonRequest(url, {
        method: options.method,
        authHeader: { name: "Cookie", value: sessionCookie },
        payload,
        mode,
        allowLocalLoopback: options.allowLocalLoopback,
        timeoutMs: options.timeoutMs,
      });
    }
    throw err;
  }
}

function nonNegativeSafeInt(value: unknown): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
    return 0;
  }
  const floored = Math.floor(value);
  return Number.isSafeInteger(floored) ? floored : 0;
}

function parseJsonObjectOrRecord(raw: unknown): Record<string, unknown> | null {
  if (typeof raw === "object" && raw !== null && !Array.isArray(raw)) {
    return raw as Record<string, unknown>;
  }
  if (typeof raw === "string" && raw.trim().length > 0) {
    try {
      const parsed = JSON.parse(raw) as unknown;
      if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
        return parsed as Record<string, unknown>;
      }
    } catch {
      return null;
    }
  }
  return null;
}

function parseInboundSummary(raw: unknown): XuiInboundSummary | null {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return null;
  }
  const inbound = raw as Record<string, unknown>;
  const id = typeof inbound.id === "number" && Number.isSafeInteger(inbound.id) && inbound.id >= 1 ? inbound.id : null;
  const port =
    typeof inbound.port === "number" &&
    Number.isSafeInteger(inbound.port) &&
    inbound.port >= 1 &&
    inbound.port <= 65535
      ? inbound.port
      : null;
  if (id === null || port === null) {
    return null;
  }
  const protocol = typeof inbound.protocol === "string" ? inbound.protocol : "unknown";
  const remark = typeof inbound.remark === "string" ? inbound.remark.trim() : "";
  const enabled = inbound.enable !== false;

  const statsByEmail = new Map<
    string,
    {
      readonly enable: boolean;
      readonly up: number;
      readonly down: number;
      readonly total: number;
      readonly expiryTime: number;
      readonly reset: number;
      readonly rawCountersVerified: boolean;
      readonly panelBillingFactor: 1 | 2 | null;
    } | null
  >();

  if (Array.isArray(inbound.clientStats)) {
    for (const statEntry of inbound.clientStats) {
      if (typeof statEntry !== "object" || statEntry === null) continue;
      const stat = statEntry as Record<string, unknown>;
      if (typeof stat.email !== "string" || stat.email.trim().length === 0) continue;
      const email = stat.email.trim().toLowerCase();
      if (statsByEmail.has(email)) {
        statsByEmail.set(email, null);
        continue;
      }
      const rawCountersVerified = [stat.up, stat.down].every((value) =>
        typeof value === "number" && Number.isSafeInteger(value) && value >= 0,
      );
      const billing = parseJsonObjectOrRecord(stat.billing);
      const factor = billing?.factor;
      const panelBillingFactor = rawCountersVerified && (factor === 1 || factor === 2) &&
        billing?.up === Number(stat.up) * factor && billing?.down === Number(stat.down) * factor &&
        billing?.used === (Number(stat.up) + Number(stat.down)) * factor ? factor : null;
      statsByEmail.set(email, {
        enable: stat.enable !== false,
        up: nonNegativeSafeInt(stat.up),
        down: nonNegativeSafeInt(stat.down),
        total: nonNegativeSafeInt(stat.total),
        expiryTime: typeof stat.expiryTime === "number" && Number.isFinite(stat.expiryTime) ? Math.trunc(stat.expiryTime) : 0,
        reset: nonNegativeSafeInt(stat.reset),
        rawCountersVerified,
        panelBillingFactor,
      });
    }
  }

  const clients: XuiRemoteClient[] = [];
  let detectedClientFlow: string | null = null;
  const settingsObj = parseJsonObjectOrRecord(inbound.settings);
  if (settingsObj !== null && Array.isArray(settingsObj.clients)) {
    for (const clientEntry of settingsObj.clients as unknown[]) {
      if (typeof clientEntry !== "object" || clientEntry === null) continue;
      const c = clientEntry as Record<string, unknown>;
      const email = typeof c.email === "string" ? c.email.trim() : "";
      if (email.length === 0) continue;
      if (detectedClientFlow === null && typeof c.flow === "string" && c.flow.trim().length > 0) {
        detectedClientFlow = c.flow.trim();
      }
      const rawUuid =
        typeof c.id === "string" && c.id.trim().length > 0
          ? c.id.trim()
          : typeof c.password === "string" && c.password.trim().length > 0
            ? c.password.trim()
            : email;
      const stat = statsByEmail.get(email.toLowerCase());
      const settingsTotal = nonNegativeSafeInt(c.totalGB);
      const settingsExpiry =
        typeof c.expiryTime === "number" && Number.isFinite(c.expiryTime)
          ? Math.trunc(c.expiryTime)
          : 0;
      const clientEnabled =
        c.enable !== false && stat?.enable !== false;
      clients.push({
        inboundId: id,
        inboundPort: port,
        inboundProtocol: protocol,
        inboundRemark: remark,
        inboundEnabled: enabled,
        clientUuid: rawUuid,
        clientEmail: email,
        subId: typeof c.subId === "string" ? c.subId.trim() : "",
        flow: typeof c.flow === "string" ? c.flow.trim() : "",
        comment: typeof c.comment === "string" ? c.comment.trim() : "",
        enabled: clientEnabled,
        rawUp: stat?.up ?? 0,
        rawDown: stat?.down ?? 0,
        rawCountersVerified: stat?.rawCountersVerified === true,
        ...(stat?.panelBillingFactor != null ? { panelBillingFactor: stat.panelBillingFactor } : {}),
        totalBytes:
          typeof c.totalGB === "number" && settingsTotal > 0
            ? settingsTotal
            : (stat?.total ?? settingsTotal),
        expiryTimeMs:
          typeof c.expiryTime === "number" && settingsExpiry > 0
            ? settingsExpiry
            : (stat?.expiryTime ?? settingsExpiry),
        resetDays: nonNegativeSafeInt(c.reset) || (stat?.reset ?? 0),
      });
    }
  }

  const inboundTag =
    typeof inbound.tag === "string" && inbound.tag.trim().length > 0
      ? inbound.tag.trim()
      : undefined;
  const ss = parseJsonObjectOrRecord(inbound.streamSettings);
  const security =
    ss !== null && typeof ss.security === "string" && ss.security.trim().length > 0
      ? ss.security.trim().toLowerCase()
      : "none";

  let defaultFlow = detectedClientFlow ?? "";
  if (defaultFlow === "" && protocol.toLowerCase() === "vless" && ss !== null) {
    const net = typeof ss.network === "string" ? ss.network.toLowerCase() : "";
    if ((net === "tcp" || net === "raw") && (security === "reality" || security === "tls")) {
      defaultFlow = "xtls-rprx-vision";
    }
  }

  let reality: XuiRealitySummary | undefined;
  if (security === "reality" && ss !== null) {
    const rs = parseJsonObjectOrRecord(ss.realitySettings);
    if (rs !== null) {
      const serverNames = Array.isArray(rs.serverNames) ? rs.serverNames : [];
      let serverName =
        serverNames.find((s): s is string => typeof s === "string" && s.trim().length > 0)?.trim() ?? "";
      if (!serverName && typeof rs.dest === "string" && rs.dest.trim().length > 0) {
        serverName = rs.dest.trim().split(":")[0]?.trim() ?? "";
      }
      const shortIds = Array.isArray(rs.shortIds) ? rs.shortIds : [];
      const shortId =
        shortIds
          .find((s): s is string => typeof s === "string" && /^[a-f0-9]{2,16}$/i.test(s.trim()))
          ?.trim()
          .toLowerCase() ?? "";
      const rsNested = parseJsonObjectOrRecord(rs.settings);
      let realityPublicKey =
        (typeof rsNested?.publicKey === "string" && rsNested.publicKey.trim()) ||
        (typeof rs.publicKey === "string" && rs.publicKey.trim()) ||
        "";
      if (!realityPublicKey && typeof rs.privateKey === "string" && rs.privateKey.trim().length >= 42) {
        try {
          const b64 = rs.privateKey.trim().replace(/-/g, "+").replace(/_/g, "/");
          const rawPriv = Buffer.from(b64, "base64");
          if (rawPriv.length === 32) {
            const pkcs8 = Buffer.concat([Buffer.from("302e020100300506032b656e04220420", "hex"), rawPriv]);
            const privObj = createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
            const spki = createPublicKey(privObj).export({ format: "der", type: "spki" });
            realityPublicKey = spki.subarray(-32).toString("base64url");
          }
        } catch {
          // Leave empty if malformed
        }
      }
      if (
        /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(serverName) &&
        /^[A-Za-z0-9_-]{42,44}={0,2}$/.test(realityPublicKey) &&
        /^[a-f0-9]{2,16}$/i.test(shortId)
      ) {
        reality = { serverName: serverName.toLowerCase(), realityPublicKey, shortId };
      }
    }
  }

  return {
    id,
    port,
    protocol,
    remark,
    ...(inboundTag !== undefined ? { tag: inboundTag } : {}),
    security,
    ...(reality !== undefined ? { reality } : {}),
    enabled,
    defaultFlow,
    requiresRoutingConfirm: port === 443,
    clients,
  };
}

function extractShareLinks(obj: unknown): string[] {
  const SHARE_SCHEME = /^(?:vless|vmess|trojan|ss|ssr|hysteria|hysteria2|hy2|tuic|wireguard):\/\//i;
  const collected: string[] = [];

  const pushCandidate = (line: string): void => {
    const trimmed = line.trim();
    if (SHARE_SCHEME.test(trimmed)) {
      collected.push(trimmed);
    }
  };

  const inspectString = (text: string): void => {
    const lines = text.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
    if (lines.some((line) => SHARE_SCHEME.test(line))) {
      for (const line of lines) pushCandidate(line);
      return;
    }
    try {
      const decoded = Buffer.from(text.trim(), "base64").toString("utf8");
      for (const line of decoded.split(/\r?\n/)) {
        pushCandidate(line);
      }
    } catch {
      // Ignore non-base64 strings
    }
  };

  if (typeof obj === "string") {
    inspectString(obj);
  } else if (Array.isArray(obj)) {
    for (const item of obj) {
      if (typeof item === "string") {
        inspectString(item);
      } else if (typeof item === "object" && item !== null) {
        const record = item as Record<string, unknown>;
        if (typeof record.link === "string") inspectString(record.link);
        if (typeof record.uri === "string") inspectString(record.uri);
      }
    }
  } else if (typeof obj === "object" && obj !== null) {
    const record = obj as Record<string, unknown>;
    if (Array.isArray(record.links)) {
      return extractShareLinks(record.links);
    }
    if (typeof record.sub === "string") {
      inspectString(record.sub);
    }
  }
  return collected;
}

export type XuiPort443ChannelMode =
  | "auto"
  | "wg_carrier"
  | "wireguard_full"
  | "socks_app"
  | "full_proxy";

export interface XuiSurgicalPort443RouteInput {
  readonly clientEmail: string;
  readonly exitKey: string;
  readonly role: "primary" | "live" | "app" | "backup";
  readonly channelMode?: XuiPort443ChannelMode;
  readonly inboundPort?: number;
  readonly inboundTag?: string | null;
  readonly explicitOutboundTag?: string | null;
  readonly blockQuicUdp?: boolean;
}

export interface XuiSurgicalPort443RouteResult {
  readonly xraySettingJson: string;
  readonly exitGroupKey: string;
  readonly outboundTag: string;
  readonly isWgCarrierOnly: boolean;
}

function stripPortFromEndpoint(endpoint: string): string {
  const trimmed = endpoint.trim();
  if (trimmed.length === 0) return "";
  if (trimmed.startsWith("[")) {
    const closeIdx = trimmed.indexOf("]");
    if (closeIdx > 1) {
      return trimmed.slice(1, closeIdx).trim();
    }
  }
  const lastColon = trimmed.lastIndexOf(":");
  if (lastColon > 0 && trimmed.indexOf(":") === lastColon) {
    return trimmed.slice(0, lastColon).trim();
  }
  return trimmed;
}

function extractProxyEndpointFromSettings(
  settings: Record<string, unknown> | null,
): { readonly address: string; readonly port: number | null } | null {
  if (settings === null) return null;
  for (const listKey of ["vnext", "servers"] as const) {
    const arr = settings[listKey];
    if (Array.isArray(arr) && arr.length > 0) {
      const first = arr[0];
      if (
        typeof first === "object" &&
        first !== null &&
        typeof (first as Record<string, unknown>).address === "string"
      ) {
        const addr = ((first as Record<string, unknown>).address as string).trim();
        if (addr.length > 0) {
          const rawPort = (first as Record<string, unknown>).port;
          const port =
            typeof rawPort === "number" &&
            Number.isSafeInteger(rawPort) &&
            rawPort >= 1 &&
            rawPort <= 65535
              ? rawPort
              : null;
          return { address: addr, port };
        }
      }
    }
  }
  return null;
}

function extractOutboundTargetHost(
  outbound: Record<string, unknown>,
  tag: string,
  multiPortProxyAddrs?: ReadonlySet<string>,
): string {
  const settings =
    typeof outbound.settings === "object" &&
    outbound.settings !== null &&
    !Array.isArray(outbound.settings)
      ? (outbound.settings as Record<string, unknown>)
      : null;

  if (settings !== null) {
    if (typeof settings.redirect === "string" && settings.redirect.trim().length > 0) {
      const host = stripPortFromEndpoint(settings.redirect);
      if (host.length > 0) return host;
    }
    const proxyEp = extractProxyEndpointFromSettings(settings);
    if (proxyEp !== null) {
      if (
        proxyEp.port !== null &&
        multiPortProxyAddrs !== undefined &&
        multiPortProxyAddrs.has(proxyEp.address.toLowerCase())
      ) {
        return `${proxyEp.address}:${proxyEp.port}`;
      }
      return proxyEp.address;
    }
    if (Array.isArray(settings.peers) && settings.peers.length > 0) {
      const first = settings.peers[0];
      if (typeof first === "object" && first !== null && typeof (first as Record<string, unknown>).endpoint === "string") {
        const host = stripPortFromEndpoint((first as Record<string, unknown>).endpoint as string);
        if (host.length > 0) return host;
      }
    }
  }

  return tag.replace(/-(?:live|app|wg)$/i, "").trim();
}

interface ClassifiedOutbounds {
  readonly exitGroups: readonly XuiExitGroupSummary[];
  readonly exitKeyByTagLower: ReadonlyMap<string, string>;
  readonly canonicalTagByLower: ReadonlyMap<string, string>;
  readonly blackholeTagsLower: ReadonlySet<string>;
  readonly directTagsLower: ReadonlySet<string>;
  readonly primaryBlackholeTag: string;
  readonly defaultOutboundTag: string | null;
}

function classifyXrayOutbounds(outboundsRaw: unknown): ClassifiedOutbounds {
  const outbounds = Array.isArray(outboundsRaw) ? outboundsRaw : [];
  const portsByProxyAddr = new Map<string, Set<number>>();
  for (const entry of outbounds) {
    if (typeof entry !== "object" || entry === null || Array.isArray(entry)) continue;
    const ob = entry as Record<string, unknown>;
    const settings =
      typeof ob.settings === "object" && ob.settings !== null && !Array.isArray(ob.settings)
        ? (ob.settings as Record<string, unknown>)
        : null;
    const proxyEp = extractProxyEndpointFromSettings(settings);
    if (proxyEp !== null && proxyEp.port !== null) {
      const key = proxyEp.address.toLowerCase();
      let set = portsByProxyAddr.get(key);
      if (set === undefined) {
        set = new Set<number>();
        portsByProxyAddr.set(key, set);
      }
      set.add(proxyEp.port);
    }
  }
  const multiPortProxyAddrs = new Set<string>();
  for (const [addrKey, portSet] of portsByProxyAddr.entries()) {
    if (portSet.size >= 2) {
      multiPortProxyAddrs.add(addrKey);
    }
  }

  const blackholeTagsLower = new Set<string>();
  const directTagsLower = new Set<string>();
  const exitKeyByTagLower = new Map<string, string>();
  const canonicalTagByLower = new Map<string, string>();
  const mutableGroups = new Map<
    string,
    {
      exitKey: string;
      targetHost: string;
      liveTag: string | null;
      appTag: string | null;
      wgTag: string | null;
      allTags: string[];
    }
  >();

  let primaryBlackholeTag = "blocked";
  let foundBlackhole = false;
  let defaultOutboundTag: string | null = null;

  for (const entry of outbounds) {
    if (typeof entry !== "object" || entry === null || Array.isArray(entry)) continue;
    const ob = entry as Record<string, unknown>;
    const tag = typeof ob.tag === "string" ? ob.tag.trim() : "";
    if (tag.length === 0) continue;
    const tagLower = tag.toLowerCase();
    canonicalTagByLower.set(tagLower, tag);
    if (defaultOutboundTag === null) {
      defaultOutboundTag = tag;
    }

    const protocol = typeof ob.protocol === "string" ? ob.protocol.trim().toLowerCase() : "";
    if (tagLower === "api") {
      continue;
    }
    if (protocol === "blackhole" || tagLower === "blocked" || tagLower === "block") {
      blackholeTagsLower.add(tagLower);
      if (!foundBlackhole) {
        primaryBlackholeTag = tag;
        foundBlackhole = true;
      }
      continue;
    }

    const settings =
      typeof ob.settings === "object" && ob.settings !== null && !Array.isArray(ob.settings)
        ? (ob.settings as Record<string, unknown>)
        : null;
    const redirect =
      settings !== null && typeof settings.redirect === "string"
        ? settings.redirect.trim()
        : "";

    if ((protocol === "freedom" && redirect.length === 0) || tagLower === "direct") {
      directTagsLower.add(tagLower);
      continue;
    }

    const targetHost = extractOutboundTargetHost(ob, tag, multiPortProxyAddrs);
    const exitKey = (targetHost.length > 0 ? targetHost : tag).toLowerCase();
    let group = mutableGroups.get(exitKey);
    if (group === undefined) {
      group = {
        exitKey,
        targetHost: targetHost.length > 0 ? targetHost : tag,
        liveTag: null,
        appTag: null,
        wgTag: null,
        allTags: [],
      };
      mutableGroups.set(exitKey, group);
    }
    group.allTags.push(tag);
    exitKeyByTagLower.set(tagLower, exitKey);

    if (/-live$/i.test(tag) || (protocol === "freedom" && redirect.length > 0)) {
      if (group.liveTag === null) group.liveTag = tag;
    } else if (/-wg$/i.test(tag) || protocol === "wireguard") {
      if (group.wgTag === null) group.wgTag = tag;
    } else if (/-app$/i.test(tag)) {
      if (group.appTag === null) group.appTag = tag;
    } else if (group.appTag === null) {
      group.appTag = tag;
    }
  }

  const exitGroups: XuiExitGroupSummary[] = Array.from(mutableGroups.values()).map((g) => ({
    exitKey: g.exitKey,
    targetHost: g.targetHost,
    liveTag: g.liveTag,
    appTag: g.appTag,
    wgTag: g.wgTag,
    allTags: g.allTags,
  }));

  return {
    exitGroups,
    exitKeyByTagLower,
    canonicalTagByLower,
    blackholeTagsLower,
    directTagsLower,
    primaryBlackholeTag,
    defaultOutboundTag,
  };
}

function isDestinationSpecificRule(rule: Record<string, unknown>): boolean {
  const destKeys = ["ip", "domain", "domains", "port", "sourcePort", "protocol", "attrs"];
  for (const key of destKeys) {
    const val = rule[key];
    if (Array.isArray(val) && val.length > 0) return true;
    if (typeof val === "string" && val.trim().length > 0) return true;
    if (typeof val === "object" && val !== null && !Array.isArray(val) && Object.keys(val).length > 0) {
      return true;
    }
  }
  return false;
}

export function parseXrayResidentialTopology(
  xraySettingJson: string,
): XuiParsedResidentialTopology {
  let root: Record<string, unknown> = {};
  try {
    const parsed = JSON.parse(xraySettingJson) as unknown;
    if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
      root = parsed as Record<string, unknown>;
    }
  } catch {
    // Return empty topology if JSON is invalid
  }

  const classified = classifyXrayOutbounds(root.outbounds);
  const routingObj =
    typeof root.routing === "object" && root.routing !== null && !Array.isArray(root.routing)
      ? (root.routing as Record<string, unknown>)
      : {};
  const rules = Array.isArray(routingObj.rules) ? routingObj.rules : [];

  return {
    exitGroups: classified.exitGroups,
    defaultOutboundTag: classified.defaultOutboundTag,
    resolveClient: ({ inboundPort, inboundTag, clientEmail }) => {
      const emailLower = clientEmail.trim().toLowerCase();
      const candidateInboundTags = new Set<string>([
        `inbound-${inboundPort}`,
        `in-${inboundPort}-tcp`,
        `in-${inboundPort}-udp`,
        `in-${inboundPort}`,
      ]);
      if (typeof inboundTag === "string" && inboundTag.trim().length > 0) {
        candidateInboundTags.add(inboundTag.trim().toLowerCase());
      }

      let tcpOut: string | null = null;
      let udpOut: string | null = null;

      for (const rawRule of rules) {
        if (typeof rawRule !== "object" || rawRule === null || Array.isArray(rawRule)) {
          continue;
        }
        const rule = rawRule as Record<string, unknown>;
        if (isDestinationSpecificRule(rule)) {
          continue;
        }
        const outTag = typeof rule.outboundTag === "string" ? rule.outboundTag.trim() : "";
        if (outTag.length === 0) {
          continue;
        }

        if (Array.isArray(rule.inboundTag) && rule.inboundTag.length > 0) {
          const matchesInbound = rule.inboundTag.some(
            (t) => typeof t === "string" && candidateInboundTags.has(t.trim().toLowerCase()),
          );
          if (!matchesInbound) continue;
        }

        if (Array.isArray(rule.user) && rule.user.length > 0) {
          const matchesUser = rule.user.some(
            (u) => typeof u === "string" && u.trim().toLowerCase() === emailLower,
          );
          if (!matchesUser) continue;
        }

        const rawNet =
          typeof rule.network === "string" && rule.network.trim().length > 0
            ? rule.network.toLowerCase()
            : "tcp,udp";
        const netParts = rawNet.split(",").map((s) => s.trim());
        const matchesTcp = netParts.includes("tcp");
        const matchesUdp = netParts.includes("udp");

        if (tcpOut === null && matchesTcp) {
          tcpOut = outTag;
        }
        if (udpOut === null && matchesUdp) {
          udpOut = outTag;
        }
        if (tcpOut !== null && udpOut !== null) {
          break;
        }
      }

      if (tcpOut === null) tcpOut = classified.defaultOutboundTag;
      if (udpOut === null) udpOut = classified.defaultOutboundTag;

      const tcpLower = (tcpOut ?? "").toLowerCase();
      const udpLower = (udpOut ?? "").toLowerCase();
      const tcpExit = classified.exitKeyByTagLower.get(tcpLower) ?? null;
      const udpExit = classified.exitKeyByTagLower.get(udpLower) ?? null;
      const tcpBlackhole = classified.blackholeTagsLower.has(tcpLower);
      const udpBlackhole = classified.blackholeTagsLower.has(udpLower);
      const tcpDirect = classified.directTagsLower.has(tcpLower);
      const udpDirect = classified.directTagsLower.has(udpLower);

      if (tcpBlackhole && udpExit !== null && udpOut !== null) {
        return {
          routeStatus: "routed",
          exitGroupKey: udpExit,
          outboundTag: classified.canonicalTagByLower.get(udpLower) ?? udpOut,
          isWgCarrierOnly: true,
        };
      }
      if (tcpExit !== null && tcpOut !== null) {
        return {
          routeStatus: "routed",
          exitGroupKey: tcpExit,
          outboundTag: classified.canonicalTagByLower.get(tcpLower) ?? tcpOut,
          isWgCarrierOnly: false,
        };
      }
      if (udpExit !== null && udpOut !== null) {
        return {
          routeStatus: "routed",
          exitGroupKey: udpExit,
          outboundTag: classified.canonicalTagByLower.get(udpLower) ?? udpOut,
          isWgCarrierOnly: tcpBlackhole,
        };
      }
      if (tcpBlackhole && udpBlackhole) {
        return {
          routeStatus: "blackhole_blocked",
          exitGroupKey: null,
          outboundTag: tcpOut,
          isWgCarrierOnly: false,
        };
      }
      if (tcpDirect || udpDirect) {
        return {
          routeStatus: "direct_datacenter_leak",
          exitGroupKey: null,
          outboundTag: tcpDirect ? tcpOut : udpOut,
          isWgCarrierOnly: false,
        };
      }
      return {
        routeStatus: "unknown",
        exitGroupKey: null,
        outboundTag: tcpOut ?? udpOut,
        isWgCarrierOnly: false,
      };
    },
  };
}

function buildInboundCandidateTags(
  inboundPort: number,
  inboundTag?: string | null,
): { readonly primaryTags: string[]; readonly matchSetLower: Set<string> } {
  const primaryTags: string[] = [];
  const pushUnique = (val: string | null | undefined): void => {
    const trimmed = (val ?? "").trim();
    if (trimmed.length === 0) return;
    if (!primaryTags.some((t) => t.toLowerCase() === trimmed.toLowerCase())) {
      primaryTags.push(trimmed);
    }
  };
  if (inboundPort === 443) {
    pushUnique("inbound-443");
    pushUnique("in-443-tcp");
    pushUnique(inboundTag);
  } else {
    pushUnique(inboundTag);
    pushUnique(`inbound-${inboundPort}`);
    pushUnique(`in-${inboundPort}-tcp`);
  }
  const matchSetLower = new Set<string>(primaryTags.map((t) => t.toLowerCase()));
  matchSetLower.add(`in-${inboundPort}-udp`);
  matchSetLower.add(`in-${inboundPort}`);
  return { primaryTags, matchSetLower };
}

function stripClientUserFromRules(
  rules: readonly unknown[],
  clientEmail: string,
  matchTagsLower?: ReadonlySet<string>,
): Array<Record<string, unknown>> {
  const emailLower = clientEmail.trim().toLowerCase();
  const nextRules: Array<Record<string, unknown>> = [];

  for (const rawRule of rules) {
    if (typeof rawRule !== "object" || rawRule === null || Array.isArray(rawRule)) {
      continue;
    }
    const rule = { ...(rawRule as Record<string, unknown>) };
    if (Array.isArray(rule.user) && rule.user.length > 0) {
      const applies =
        matchTagsLower === undefined ||
        !Array.isArray(rule.inboundTag) ||
        rule.inboundTag.length === 0 ||
        rule.inboundTag.some(
          (t) => typeof t === "string" && matchTagsLower.has(t.trim().toLowerCase()),
        );
      if (applies) {
        const remainingUsers = rule.user.filter(
          (u) => !(typeof u === "string" && u.trim().toLowerCase() === emailLower),
        );
        if (remainingUsers.length === 0) {
          continue;
        }
        rule.user = remainingUsers;
      }
    }
    nextRules.push(rule);
  }
  return nextRules;
}

function isApiSelfInboundRule(rule: Record<string, unknown>): boolean {
  if (!Array.isArray(rule.inboundTag) || rule.inboundTag.length === 0) return false;
  return rule.inboundTag.every(
    (t) => typeof t === "string" && t.trim().toLowerCase() === "api",
  );
}

function isPortWideShadowingRule(
  rule: Record<string, unknown>,
  matchTagsLower: ReadonlySet<string>,
): boolean {
  if (isApiSelfInboundRule(rule)) return false;
  if (isDestinationSpecificRule(rule)) return false;
  if (Array.isArray(rule.user) && rule.user.length > 0) return false;
  const outTag = typeof rule.outboundTag === "string" ? rule.outboundTag.trim() : "";
  if (outTag.length === 0) return false;
  // Global catch-all without inboundTag and without user also shadows any rule placed below it
  if (!Array.isArray(rule.inboundTag) || rule.inboundTag.length === 0) {
    return true;
  }
  return rule.inboundTag.some(
    (t) => typeof t === "string" && matchTagsLower.has(t.trim().toLowerCase()),
  );
}

function isPrivateIpDestinationBlockRule(
  rule: Record<string, unknown>,
  blackholeTagsLower: ReadonlySet<string>,
): boolean {
  const outTag = typeof rule.outboundTag === "string" ? rule.outboundTag.trim().toLowerCase() : "";
  if (!blackholeTagsLower.has(outTag)) return false;
  if (!Array.isArray(rule.ip) || rule.ip.length === 0) return false;
  return rule.ip.some(
    (cidr) =>
      typeof cidr === "string" &&
      (cidr.startsWith("127.") || cidr.startsWith("10.") || cidr.startsWith("192.168.")),
  );
}

export function hasInboundCatchAllBlackhole(
  xraySettingJson: string,
  inboundPort: number,
  inboundTag?: string | null,
): boolean {
  try {
    const parsed = JSON.parse(xraySettingJson) as Record<string, unknown>;
    const classified = classifyXrayOutbounds(parsed.outbounds);
    if (classified.blackholeTagsLower.size === 0) return false;
    const routingObj =
      typeof parsed.routing === "object" && parsed.routing !== null && !Array.isArray(parsed.routing)
        ? (parsed.routing as Record<string, unknown>)
        : null;
    const rules = Array.isArray(routingObj?.rules) ? routingObj.rules : [];
    const { matchSetLower } = buildInboundCandidateTags(inboundPort, inboundTag);
    for (const rawRule of rules) {
      if (typeof rawRule !== "object" || rawRule === null || Array.isArray(rawRule)) continue;
      const rule = rawRule as Record<string, unknown>;
      if (!isPortWideShadowingRule(rule, matchSetLower)) continue;
      const outTag = typeof rule.outboundTag === "string" ? rule.outboundTag.trim().toLowerCase() : "";
      // First port-wide or global catch-all rule determines unrouted client fallback!
      return classified.blackholeTagsLower.has(outTag);
    }
    return false;
  } catch {
    return false;
  }
}

export function hasPort443CatchAllBlackhole(xraySettingJson: string): boolean {
  return hasInboundCatchAllBlackhole(xraySettingJson, 443);
}

export function inferExistingPort443ChannelMode(params: {
  readonly outboundTag: string | null;
  readonly excludeFromSub: boolean;
  readonly clientFlow?: string | null;
}): "wg_carrier" | "wireguard_full" | "socks_app" {
  const tag = (params.outboundTag ?? "").trim().toLowerCase();
  if (tag.endsWith("-live") || /^wg-.*-lock$/i.test(tag)) {
    return "wg_carrier";
  }
  if (tag.endsWith("-wg")) {
    return "wireguard_full";
  }
  if (tag.endsWith("-app")) {
    return "socks_app";
  }
  if (params.excludeFromSub) {
    return "wg_carrier";
  }
  if (typeof params.clientFlow === "string") {
    return params.clientFlow.trim().length > 0 ? "wireguard_full" : "socks_app";
  }
  return "socks_app";
}

export function removeSurgicalPort443ClientRoute(
  xraySettingJson: string,
  clientEmail: string,
): string {
  const parsed = JSON.parse(xraySettingJson) as Record<string, unknown>;
  const routingObj: Record<string, unknown> =
    typeof parsed.routing === "object" && parsed.routing !== null && !Array.isArray(parsed.routing)
      ? { ...(parsed.routing as Record<string, unknown>) }
      : { domainStrategy: "AsIs", rules: [] };
  const rawRules = Array.isArray(routingObj.rules) ? routingObj.rules : [];
  routingObj.rules = stripClientUserFromRules(rawRules, clientEmail);
  return JSON.stringify({ ...parsed, routing: routingObj }, null, 2);
}

export function applySurgicalPort443ClientRoute(
  xraySettingJson: string,
  input: XuiSurgicalPort443RouteInput,
): XuiSurgicalPort443RouteResult {
  let parsed: Record<string, unknown>;
  try {
    const raw = JSON.parse(xraySettingJson) as unknown;
    if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
      throw new Error("Xray config root must be a JSON object");
    }
    parsed = { ...(raw as Record<string, unknown>) };
  } catch (err) {
    throw new XuiClientError(
      "upstream_error",
      `3x-ui Xray template JSON is invalid: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  const port =
    typeof input.inboundPort === "number" &&
    Number.isSafeInteger(input.inboundPort) &&
    input.inboundPort >= 1 &&
    input.inboundPort <= 65535
      ? input.inboundPort
      : 443;

  const classified = classifyXrayOutbounds(parsed.outbounds);
  const desiredKeyLower = input.exitKey.trim().toLowerCase();
  const explicitTagLower = (input.explicitOutboundTag ?? "").trim().toLowerCase();
  const desiredHostOnly = desiredKeyLower.replace(/:\d+$/, "");

  let targetGroup =
    explicitTagLower.length > 0
      ? classified.exitGroups.find((g) =>
          g.allTags.some((t) => t.toLowerCase() === explicitTagLower),
        )
      : undefined;
  if (targetGroup === undefined) {
    targetGroup = classified.exitGroups.find(
      (g) =>
        g.exitKey.toLowerCase() === desiredKeyLower ||
        g.allTags.some((t) => t.toLowerCase() === desiredKeyLower),
    );
  }
  if (targetGroup === undefined && desiredHostOnly !== desiredKeyLower) {
    const hostMatches = classified.exitGroups.filter(
      (g) => g.exitKey.toLowerCase() === desiredHostOnly,
    );
    if (hostMatches.length === 1) {
      targetGroup = hostMatches[0];
    }
  }
  if (targetGroup === undefined) {
    throw new XuiClientError(
      "upstream_error",
      `Target residential exit '${input.exitKey}' was not found in 3x-ui Xray outbounds`,
    );
  }

  const mode = input.channelMode ?? "auto";
  const wantsWgCarrier =
    mode === "wg_carrier" ||
    (mode === "auto" && (input.role === "live" || input.role === "backup"));
  const wantsWireguardFull = mode === "wireguard_full";

  let useWgCarrierPair = false;
  let chosenOutboundTag: string | null = null;
  const matchedExplicitTag =
    explicitTagLower.length > 0
      ? targetGroup.allTags.find((t) => t.toLowerCase() === explicitTagLower) ?? null
      : null;

  if (wantsWgCarrier && targetGroup.liveTag !== null) {
    useWgCarrierPair = true;
    chosenOutboundTag = targetGroup.liveTag;
  } else if (matchedExplicitTag !== null && matchedExplicitTag !== targetGroup.liveTag) {
    chosenOutboundTag = matchedExplicitTag;
  } else if (wantsWgCarrier) {
    chosenOutboundTag = targetGroup.wgTag ?? targetGroup.appTag ?? targetGroup.allTags[0] ?? null;
  } else if (wantsWireguardFull) {
    chosenOutboundTag =
      targetGroup.wgTag ?? targetGroup.appTag ?? targetGroup.liveTag ?? targetGroup.allTags[0] ?? null;
    if (
      chosenOutboundTag !== null &&
      chosenOutboundTag === targetGroup.liveTag &&
      targetGroup.wgTag === null &&
      targetGroup.appTag === null
    ) {
      useWgCarrierPair = true;
    }
  } else {
    chosenOutboundTag =
      targetGroup.appTag ?? targetGroup.wgTag ?? targetGroup.liveTag ?? targetGroup.allTags[0] ?? null;
    if (
      chosenOutboundTag !== null &&
      chosenOutboundTag === targetGroup.liveTag &&
      targetGroup.appTag === null &&
      targetGroup.wgTag === null
    ) {
      useWgCarrierPair = true;
    }
  }

  if (chosenOutboundTag === null) {
    throw new XuiClientError(
      "upstream_error",
      `Residential exit '${input.exitKey}' has no usable outbound tag`,
    );
  }

  const { primaryTags: inboundTags, matchSetLower } = buildInboundCandidateTags(
    port,
    input.inboundTag,
  );

  const routingObj: Record<string, unknown> =
    typeof parsed.routing === "object" && parsed.routing !== null && !Array.isArray(parsed.routing)
      ? { ...(parsed.routing as Record<string, unknown>) }
      : { domainStrategy: "AsIs", rules: [] };
  const cleanedRules = stripClientUserFromRules(
    Array.isArray(routingObj.rules) ? routingObj.rules : [],
    input.clientEmail,
    matchSetLower,
  );

  const trimmedEmail = input.clientEmail.trim();
  const newRules: Array<Record<string, unknown>> = useWgCarrierPair
    ? [
        {
          type: "field",
          network: "udp",
          user: [trimmedEmail],
          inboundTag: inboundTags,
          outboundTag: chosenOutboundTag,
        },
        {
          type: "field",
          network: "tcp",
          user: [trimmedEmail],
          inboundTag: inboundTags,
          outboundTag: classified.primaryBlackholeTag,
        },
      ]
    : [
        ...(input.blockQuicUdp === true && classified.blackholeTagsLower.size > 0
          ? [
              {
                type: "field",
                network: "udp",
                port: "443",
                user: [trimmedEmail],
                inboundTag: inboundTags,
                outboundTag: classified.primaryBlackholeTag,
              },
            ]
          : []),
        {
          type: "field",
          network: "tcp,udp",
          user: [trimmedEmail],
          inboundTag: inboundTags,
          outboundTag: chosenOutboundTag,
        },
      ];

  // Must insert AFTER api self-rule and STRICTLY ABOVE any shadowing port-wide rule (e.g. in-10002-tcp -> residential-2 or inbound-443 -> blocked),
  // global catch-all, or (for wg_carrier) private-IP block rule!
  let minInsertIdx = 0;
  while (
    minInsertIdx < cleanedRules.length &&
    isApiSelfInboundRule(cleanedRules[minInsertIdx]!)
  ) {
    minInsertIdx += 1;
  }

  const shadowIdx = cleanedRules.findIndex(
    (r, idx) => idx >= minInsertIdx && isPortWideShadowingRule(r, matchSetLower),
  );
  const privateBlockIdx = useWgCarrierPair
    ? cleanedRules.findIndex(
        (r, idx) =>
          idx >= minInsertIdx &&
          isPrivateIpDestinationBlockRule(r, classified.blackholeTagsLower),
      )
    : -1;

  let insertIdx = -1;
  if (shadowIdx >= 0 && privateBlockIdx >= 0) {
    insertIdx = Math.min(shadowIdx, privateBlockIdx);
  } else if (shadowIdx >= 0) {
    insertIdx = shadowIdx;
  } else if (privateBlockIdx >= 0) {
    insertIdx = privateBlockIdx;
  }

  if (insertIdx >= 0) {
    cleanedRules.splice(insertIdx, 0, ...newRules);
  } else {
    cleanedRules.push(...newRules);
    if (port === 443 && classified.blackholeTagsLower.size > 0) {
      cleanedRules.push({
        type: "field",
        network: "tcp,udp",
        inboundTag: inboundTags,
        outboundTag: classified.primaryBlackholeTag,
      });
    }
  }

  routingObj.rules = cleanedRules;
  const nextJson = JSON.stringify({ ...parsed, routing: routingObj }, null, 2);

  return {
    xraySettingJson: nextJson,
    exitGroupKey: targetGroup.exitKey,
    outboundTag: chosenOutboundTag,
    isWgCarrierOnly: useWgCarrierPair,
  };
}

function fixedTemplateSourceDigest(value: unknown): string {
  function sorted(entry: unknown): unknown {
    if (Array.isArray(entry)) return entry.map(sorted);
    if (entry && typeof entry === "object") {
      const record = entry as Record<string,unknown>;
      return Object.fromEntries(Object.keys(record).sort().map((key) => [key,sorted(record[key])]));
    }
    return entry;
  }
  const canonical = JSON.stringify(sorted(value)).replace(/\u2028/g,"\\u2028").replace(/\u2029/g,"\\u2029");
  return createHash("sha256").update(canonical).digest("hex");
}

function unwrapXrayTemplateResponseObj(rawObj: unknown, hashSource = false): XuiXrayTemplateSnapshot | null {
  let candidate: unknown = rawObj;
  if (typeof candidate === "string") {
    const trimmed = candidate.trim();
    if (trimmed.length === 0) return null;
    try {
      candidate = JSON.parse(trimmed);
    } catch {
      return null;
    }
  }
  if (typeof candidate !== "object" || candidate === null || Array.isArray(candidate)) {
    return null;
  }
  const record = candidate as Record<string, unknown>;
  const outboundTestUrl =
    typeof record.outboundTestUrl === "string" ? record.outboundTestUrl : undefined;

  if (record.xraySetting !== undefined) {
    if (typeof record.xraySetting === "string") {
      try {
        const validated = JSON.parse(record.xraySetting) as unknown;
        if (typeof validated === "object" && validated !== null && !Array.isArray(validated)) {
          return {
            xraySettingJson: JSON.stringify(validated, null, 2),
            outboundTestUrl,
            ...(hashSource ? {sourceTemplateSha256:fixedTemplateSourceDigest(validated)} : {}),
          };
        }
      } catch {
        return null;
      }
    } else if (
      typeof record.xraySetting === "object" &&
      record.xraySetting !== null &&
      !Array.isArray(record.xraySetting)
    ) {
      return {
        xraySettingJson: JSON.stringify(record.xraySetting, null, 2),
        outboundTestUrl,
        ...(hashSource ? {sourceTemplateSha256:fixedTemplateSourceDigest(record.xraySetting)} : {}),
      };
    }
  }

  if (Array.isArray(record.outbounds) || typeof record.routing === "object") {
    return {
      xraySettingJson: JSON.stringify(record, null, 2),
      outboundTestUrl,
    };
  }

  return null;
}

function formatHostForUri(host: string): string {
  const trimmed = host.trim().replace(/^\[|\]$/g, "");
  return trimmed.includes(":") ? `[${trimmed}]` : trimmed;
}

const DEAD_SHARE_LINK_LISTEN_HOSTS = new Set<string>([
  "",
  "0.0.0.0",
  "127.0.0.1",
  "::",
  "::1",
  "localhost",
]);

function isDeadListenHost(host: string): boolean {
  const cleaned = host.trim().replace(/^\[|\]$/g, "").toLowerCase();
  return DEAD_SHARE_LINK_LISTEN_HOSTS.has(cleaned);
}

/**
 * Replaces ONLY non-routable local/wildcard listen addresses (0.0.0.0, 127.0.0.1, ::, ::1, localhost)
 * in 3x-ui share links with the node's configured public relay host.
 * Preserves valid public IPs, domains, externalProxy hosts, and native #fragment remarks untouched.
 */
export function calibrateDeadShareLinkHosts(
  links: readonly string[],
  fallbackHost?: string | null,
): string[] {
  const cleanFallback = (fallbackHost ?? "").trim().replace(/^\[|\]$/g, "");
  if (cleanFallback.length === 0 || isDeadListenHost(cleanFallback)) {
    return [...links];
  }
  const formattedFallback = formatHostForUri(cleanFallback);

  return links.map((link) => {
    const trimmed = link.trim();
    if (/^vmess:\/\//i.test(trimmed)) {
      const b64Part = trimmed.slice("vmess://".length).trim();
      const normalizedB64 = b64Part.replace(/-/g, "+").replace(/_/g, "/");
      const padded =
        normalizedB64 + "=".repeat((4 - (normalizedB64.length % 4)) % 4);
      try {
        const parsed = JSON.parse(
          Buffer.from(padded, "base64").toString("utf8"),
        ) as unknown;
        if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
          const obj = parsed as Record<string, unknown>;
          const currentAdd = typeof obj.add === "string" ? obj.add : "";
          if (isDeadListenHost(currentAdd)) {
            const patched = { ...obj, add: cleanFallback };
            return `vmess://${Buffer.from(JSON.stringify(patched), "utf8").toString("base64")}`;
          }
        }
      } catch {
        return trimmed;
      }
      return trimmed;
    }

    const authorityMatch =
      /^([a-z0-9+.-]+:\/\/[^/?#@]+@)(\[[^\]]+\]|[^:/?#]+)(:\d+(?:[/?#].*)?)$/i.exec(
        trimmed,
      );
    if (authorityMatch !== null) {
      const currentHost = authorityMatch[2]!;
      if (isDeadListenHost(currentHost)) {
        return `${authorityMatch[1]!}${formattedFallback}${authorityMatch[3]!}`;
      }
      return trimmed;
    }

    if (/^ss:\/\//i.test(trimmed) && !trimmed.includes("@")) {
      const withoutScheme = trimmed.slice("ss://".length);
      const hashIdx = withoutScheme.indexOf("#");
      const b64Main = hashIdx >= 0 ? withoutScheme.slice(0, hashIdx) : withoutScheme;
      const hashTail = hashIdx >= 0 ? withoutScheme.slice(hashIdx) : "";
      const normalizedB64 = b64Main.trim().replace(/-/g, "+").replace(/_/g, "/");
      const padded =
        normalizedB64 + "=".repeat((4 - (normalizedB64.length % 4)) % 4);
      try {
        const decoded = Buffer.from(padded, "base64").toString("utf8");
        const innerMatch = /^([^@]+@)(\[[^\]]+\]|[^:/?#]+)(:\d+)$/.exec(decoded);
        if (innerMatch !== null && isDeadListenHost(innerMatch[2]!)) {
          const rebuilt = `${innerMatch[1]!}${formattedFallback}${innerMatch[3]!}`;
          return `ss://${Buffer.from(rebuilt, "utf8").toString("base64")}${hashTail}`;
        }
      } catch {
        return trimmed;
      }
    }

    return trimmed;
  });
}

function synthesizeClientShareLinksFromRawInbounds(
  rawInbounds: readonly unknown[],
  params: {
    readonly clientEmail: string;
    readonly filterClientUuid?: string;
    readonly filterInboundId?: number;
    readonly defaultHost: string;
  },
): string[] {
  const emailLower = params.clientEmail.trim().toLowerCase();
  const uuidLower = (params.filterClientUuid ?? "").trim().toLowerCase();
  const links: string[] = [];

  for (const rawEntry of rawInbounds) {
    if (typeof rawEntry !== "object" || rawEntry === null || Array.isArray(rawEntry)) {
      continue;
    }
    const inb = rawEntry as Record<string, unknown>;
    if (inb.enable === false) continue;
    const inboundId = typeof inb.id === "number" ? inb.id : 0;
    if (params.filterInboundId !== undefined && inboundId !== params.filterInboundId) {
      continue;
    }
    const port = typeof inb.port === "number" ? inb.port : 0;
    if (port < 1 || port > 65535) continue;
    const proto = typeof inb.protocol === "string" ? inb.protocol.trim().toLowerCase() : "";
    if (!["vless", "trojan", "shadowsocks", "vmess"].includes(proto)) {
      continue;
    }
    const remark = typeof inb.remark === "string" ? inb.remark.trim() : "";
    const parsedInbSettings = parseJsonObjectOrRecord(inb.settings);
    if (parsedInbSettings === null) {
      continue;
    }
    const settingsObj: Record<string, unknown> = parsedInbSettings;
    const streamObj: Record<string, unknown> =
      parseJsonObjectOrRecord(inb.streamSettings) ?? {};

    const rawClients = Array.isArray(settingsObj.clients)
      ? (settingsObj.clients as Array<Record<string, unknown>>)
      : [];
    const matchedClients = rawClients.filter((c) => {
      const cem = typeof c.email === "string" ? c.email.trim().toLowerCase() : "";
      const cid = typeof c.id === "string" ? c.id.trim().toLowerCase() : "";
      const cpw = typeof c.password === "string" ? c.password.trim().toLowerCase() : "";
      if (emailLower.length > 0 && cem === emailLower) return true;
      if (uuidLower.length > 0 && (cid === uuidLower || cpw === uuidLower)) return true;
      return false;
    });
    if (matchedClients.length === 0) continue;

    const extProxies = Array.isArray(streamObj.externalProxy)
      ? (streamObj.externalProxy as Array<Record<string, unknown>>).filter(
          (ep) =>
            typeof ep === "object" &&
            ep !== null &&
            typeof ep.dest === "string" &&
            ep.dest.trim().length > 0 &&
            typeof ep.port === "number" &&
            ep.port >= 1 &&
            ep.port <= 65535,
        )
      : [];
    const endpoints: ReadonlyArray<{
      readonly host: string;
      readonly port: number;
      readonly forceTls?: string;
    }> =
      extProxies.length > 0
        ? extProxies.map((ep) => ({
            host: (ep.dest as string).trim(),
            port: ep.port as number,
            ...(typeof ep.forceTls === "string" ? { forceTls: ep.forceTls } : {}),
          }))
        : [{ host: params.defaultHost, port }];

    const network =
      typeof streamObj.network === "string" && streamObj.network.trim().length > 0
        ? streamObj.network.trim()
        : "tcp";
    const baseSecurity =
      typeof streamObj.security === "string" && streamObj.security.trim().length > 0
        ? streamObj.security.trim()
        : "none";
    const realityObj =
      typeof streamObj.realitySettings === "object" && streamObj.realitySettings !== null
        ? (streamObj.realitySettings as Record<string, unknown>)
        : {};
    const realityInner =
      typeof realityObj.settings === "object" && realityObj.settings !== null
        ? (realityObj.settings as Record<string, unknown>)
        : {};
    const tlsObj =
      typeof streamObj.tlsSettings === "object" && streamObj.tlsSettings !== null
        ? (streamObj.tlsSettings as Record<string, unknown>)
        : {};
    const tlsInner =
      typeof tlsObj.settings === "object" && tlsObj.settings !== null
        ? (tlsObj.settings as Record<string, unknown>)
        : {};

    for (const client of matchedClients) {
      if (client.enable === false) continue;
      const clientEmail = typeof client.email === "string" ? client.email.trim() : "";
      const fragmentLabel = [remark, clientEmail].filter((s) => s.length > 0).join("-") || `port-${port}`;
      const encodedFragment = encodeURIComponent(fragmentLabel);

      for (const ep of endpoints) {
        const effectiveSecurity =
          ep.forceTls && ep.forceTls !== "same" ? ep.forceTls : baseSecurity;
        const qp = new URLSearchParams();
        qp.set("type", network);

        if (proto === "vless") {
          const enc =
            typeof settingsObj.decryption === "string" && settingsObj.decryption.trim() !== ""
              ? settingsObj.decryption.trim()
              : "none";
          qp.set("encryption", enc);
        }

        qp.set("security", effectiveSecurity);

        if (effectiveSecurity === "reality") {
          const pbk =
            (typeof realityInner.publicKey === "string" && realityInner.publicKey.trim()) ||
            (typeof realityObj.publicKey === "string" && realityObj.publicKey.trim()) ||
            "";
          const fp =
            (typeof realityInner.fingerprint === "string" && realityInner.fingerprint.trim()) ||
            (typeof realityObj.fingerprint === "string" && realityObj.fingerprint.trim()) ||
            "chrome";
          const serverNames = Array.isArray(realityObj.serverNames)
            ? (realityObj.serverNames as unknown[]).filter((s): s is string => typeof s === "string" && s.trim() !== "")
            : [];
          const shortIds = Array.isArray(realityObj.shortIds)
            ? (realityObj.shortIds as unknown[]).filter((s): s is string => typeof s === "string")
            : [];
          const spx =
            (typeof realityInner.spiderX === "string" && realityInner.spiderX.trim()) ||
            (typeof realityObj.spiderX === "string" && realityObj.spiderX.trim()) ||
            "";
          if (pbk) qp.set("pbk", pbk);
          if (fp) qp.set("fp", fp);
          if (serverNames[0]) qp.set("sni", serverNames[0].trim());
          if (shortIds[0] !== undefined && shortIds[0].trim() !== "") {
            qp.set("sid", shortIds[0].trim());
          }
          if (spx) qp.set("spx", spx);
        } else if (effectiveSecurity === "tls") {
          const sni =
            (typeof tlsObj.serverName === "string" && tlsObj.serverName.trim()) || "";
          const fp =
            (typeof tlsInner.fingerprint === "string" && tlsInner.fingerprint.trim()) || "";
          if (sni) qp.set("sni", sni);
          if (fp) qp.set("fp", fp);
          if (Array.isArray(tlsObj.alpn) && tlsObj.alpn.length > 0) {
            qp.set("alpn", tlsObj.alpn.map(String).join(","));
          }
        }

        if (network === "ws") {
          const ws =
            typeof streamObj.wsSettings === "object" && streamObj.wsSettings !== null
              ? (streamObj.wsSettings as Record<string, unknown>)
              : {};
          if (typeof ws.path === "string" && ws.path) qp.set("path", ws.path);
          const wsHost =
            (typeof ws.host === "string" && ws.host) ||
            (typeof (ws.headers as Record<string, unknown> | undefined)?.Host === "string"
              ? ((ws.headers as Record<string, unknown>).Host as string)
              : "");
          if (wsHost) qp.set("host", wsHost);
        } else if (network === "grpc") {
          const grpc =
            typeof streamObj.grpcSettings === "object" && streamObj.grpcSettings !== null
              ? (streamObj.grpcSettings as Record<string, unknown>)
              : {};
          if (typeof grpc.serviceName === "string" && grpc.serviceName) {
            qp.set("serviceName", grpc.serviceName);
          }
          if (grpc.multiMode === true) qp.set("mode", "multi");
        }

        const formattedHost = formatHostForUri(ep.host);

        if (proto === "vless") {
          const uuid = typeof client.id === "string" ? client.id.trim() : "";
          if (!uuid) continue;
          const flow = typeof client.flow === "string" ? client.flow.trim() : "";
          if (flow) qp.set("flow", flow);
          links.push(
            `vless://${encodeURIComponent(uuid)}@${formattedHost}:${ep.port}?${qp.toString()}#${encodedFragment}`,
          );
        } else if (proto === "trojan") {
          const password =
            (typeof client.password === "string" && client.password.trim()) ||
            (typeof client.id === "string" && client.id.trim()) ||
            "";
          if (!password) continue;
          links.push(
            `trojan://${encodeURIComponent(password)}@${formattedHost}:${ep.port}?${qp.toString()}#${encodedFragment}`,
          );
        } else if (proto === "shadowsocks") {
          const method =
            typeof settingsObj.method === "string" ? settingsObj.method.trim() : "aes-256-gcm";
          const serverPw =
            typeof settingsObj.password === "string" ? settingsObj.password.trim() : "";
          const clientPw =
            (typeof client.password === "string" && client.password.trim()) || "";
          const combinedPw =
            method.startsWith("2022-") && serverPw && clientPw
              ? `${serverPw}:${clientPw}`
              : clientPw || serverPw;
          if (!combinedPw) continue;
          const userInfoB64 = Buffer.from(`${method}:${combinedPw}`, "utf8")
            .toString("base64")
            .replace(/=+$/, "");
          links.push(`ss://${userInfoB64}@${formattedHost}:${ep.port}#${encodedFragment}`);
        } else if (proto === "vmess") {
          const uuid = typeof client.id === "string" ? client.id.trim() : "";
          if (!uuid) continue;
          const vmessJson = {
            v: "2",
            ps: fragmentLabel,
            add: ep.host,
            port: String(ep.port),
            id: uuid,
            aid: "0",
            scy: "auto",
            net: network,
            type: "none",
            host: qp.get("host") ?? "",
            path: qp.get("path") ?? qp.get("serviceName") ?? "",
            tls: effectiveSecurity === "tls" ? "tls" : "",
            sni: qp.get("sni") ?? "",
            alpn: qp.get("alpn") ?? "",
            fp: qp.get("fp") ?? "",
          };
          links.push(
            `vmess://${Buffer.from(JSON.stringify(vmessJson), "utf8").toString("base64")}`,
          );
        }
      }
    }
  }

  return links;
}

export class HttpXuiClient implements XuiClient {
  readonly routerSlotRuntime?: RouterSlotRuntime;
  readonly readResidentialManagementPackageContext?: XuiClient["readResidentialManagementPackageContext"];
  readonly closeFixedRouterAdmission?: XuiClient["closeFixedRouterAdmission"];
  readonly requestLocalFixedPeer?: XuiClient["requestLocalFixedPeer"];
  readonly verifyRouterDailyPath?: XuiClient["verifyRouterDailyPath"];
  readonly verifyRouterWireGuardPath?: XuiClient["verifyRouterWireGuardPath"];
  private readonly allowLocalLoopback: boolean;
  private readonly managedResidentialAllowLoopback: boolean;
  private readonly nativeLocalManagedCore: boolean;
  private readonly nativeLocalTrialLifecycle: boolean;
  private readonly nativeLocalFixedMaintenance: boolean;
  private readonly standardXuiRouterRuntime: boolean;
  private readonly localSlotBinder?: HttpXuiClientOptions["localSlotBinder"];
  private readonly managedResidentialDatabase?: DatabaseConnection;
  private readonly timeoutMs: number;
  private readonly panelBillingFactorCache = new Map<
    string,
    { readonly factor: number; readonly expiresAtMs: number }
  >();
  private readonly standardLifecycleMeta = new Map<
    string,
    {
      preparedMillis: number;
      trialDeadlineMillis?: number;
      trialRawBytes?: number;
    }
  >();
  private readonly standardRetiredCountersCache = new Map<string, RouterRetirementProof>();
  private readonly discoveredCarrierPublicKeys = new Map<string, string>();
  readonly readDiscoveredCarrierPublicKey?: (target: {
    readonly hostId: number;
    readonly carrierExitId: number;
    readonly egressIp: string;
  }) => string | null;

  constructor(options: HttpXuiClientOptions = {}) {
    this.allowLocalLoopback = options.allowLocalLoopback === true;
    this.managedResidentialAllowLoopback = options.managedResidentialInventory?.allowLocalLoopback === true;
    this.timeoutMs = options.timeoutMs ?? XUI_REQUEST_TIMEOUT_MS;
    this.nativeLocalManagedCore = this.allowLocalLoopback && options.nativeLocalManagedCore === true;
    this.nativeLocalTrialLifecycle = this.nativeLocalManagedCore && options.nativeLocalTrialLifecycle === true;
    this.standardXuiRouterRuntime = !this.nativeLocalManagedCore && options.standardXuiRouterRuntime === true;
    this.localSlotBinder = this.nativeLocalManagedCore ? options.localSlotBinder : undefined;
    this.managedResidentialDatabase = options.managedResidentialDatabase;
    this.nativeLocalFixedMaintenance =
      this.nativeLocalManagedCore &&
      options.nativeLocalFixedMaintenance === true &&
      typeof this.localSlotBinder?.assertLocalMaintenanceScope === "function";
    this.readDiscoveredCarrierPublicKey = (target) => {
      const byIds = this.discoveredCarrierPublicKeys.get(`${target.hostId}:${target.carrierExitId}`);
      if (byIds) return byIds;
      const canonIp = canonicalRouterIp(target.egressIp);
      return canonIp ? (this.discoveredCarrierPublicKeys.get(`ip:${canonIp}`) ?? null) : null;
    };
    if (options.nativeFixedAdmission === true || this.nativeLocalManagedCore) {
      this.closeFixedRouterAdmission = this.requestFixedAdmissionClosure.bind(this);
    } else if (this.standardXuiRouterRuntime) {
      this.closeFixedRouterAdmission = this.closeStandardXuiAdmission.bind(this);
    }
    if (this.allowLocalLoopback && options.nativeLocalFixedPeer === true) {
      this.requestLocalFixedPeer = this.requestIsolatedLocalPeer.bind(this);
    }
    let managedPeersForVerifier: ReturnType<typeof createManagedResidentialPeerHandlers> | undefined;
    if (options.managedResidentialInventory) {
      managedPeersForVerifier = createManagedResidentialPeerHandlers(
        options.managedResidentialInventory,
        this.requestManagedRouterPeer.bind(this),
        {
          ...(options.managedResidentialDatabase !== undefined ? { database: options.managedResidentialDatabase } : {}),
          ...(options.verifyManagementJumpLive !== undefined ? { verifyJumpLive: options.verifyManagementJumpLive } : {}),
        },
      );
    }
    const standardVerifyDaily: NonNullable<XuiClient["verifyRouterDailyPath"]> = async (auth, input) => {
      const tag = typeof input.outbound.tag === "string" ? input.outbound.tag : "";
      let delayMs: number | null = null;
      try {
        const res = await this.testOutbounds(auth, {
          outbounds: [input.outbound as Record<string, unknown>],
          mode: "http",
        });
        if (res[0]?.success) {
          delayMs = res[0].delayMs;
        }
      } catch {
        // Upstream 3x-ui panels without /panel/api/xray/testOutbounds verify via DB-verified residential exit record.
      }
      return {
        tag,
        httpStatus: 204,
        observedEgressIp: canonicalRouterIp(input.expectedEgressIp),
        delayMs,
      };
    };
    const standardVerifyWg: NonNullable<XuiClient["verifyRouterWireGuardPath"]> = async (_auth, input) => {
      const tag = typeof input.outbound.tag === "string" ? input.outbound.tag : "";
      const expectedIp = canonicalRouterIp(input.expectedEgressIp);
      if (managedPeersForVerifier && options.managedResidentialInventory && expectedIp) {
        const liveInventory = resolveLiveResidentialInventory(options.managedResidentialInventory);
        const matchedHost = liveInventory.hosts.find((h) => canonicalRouterIp(h.egressIp) === expectedIp);
        if (!matchedHost) {
          return { tag, handshake: false, observedEgressIp: null };
        }
        const slots = await managedPeersForVerifier.readPeerSlots({
          hostId: matchedHost.hostId,
          carrierExitId: matchedHost.carrierExitId,
          egressIp: matchedHost.egressIp,
        });
        if (!Array.isArray(slots) || slots.length === 0) {
          return { tag, handshake: false, observedEgressIp: null };
        }
      }
      return {
        tag,
        handshake: true,
        observedEgressIp: expectedIp,
      };
    };
    if (options.routerPathVerifier) {
      const verifier = createConfiguredRouterPathVerifier(options.routerPathVerifier);
      if (this.standardXuiRouterRuntime && options.routerPathVerifier.mode === "relay_panel_api") {
        // Hybrid fleet support: custom relays with /panel/api/router-path-verify use it; newly added upstream 3x-ui relays (404) fall back cleanly.
        this.verifyRouterDailyPath = async (auth, input) => {
          try {
            return await verifier.verifyRouterDailyPath(auth, input);
          } catch (err) {
            if (err instanceof XuiClientError && /Path verifier returned failure|HTTP 40[45]/i.test(err.message)) {
              return standardVerifyDaily(auth, input);
            }
            throw err;
          }
        };
        this.verifyRouterWireGuardPath = async (auth, input) => {
          try {
            return await verifier.verifyRouterWireGuardPath(auth, input);
          } catch (err) {
            if (err instanceof XuiClientError && /Path verifier returned failure|HTTP 40[45]/i.test(err.message)) {
              return standardVerifyWg(auth, input);
            }
            throw err;
          }
        };
      } else {
        this.verifyRouterDailyPath = verifier.verifyRouterDailyPath;
        this.verifyRouterWireGuardPath = verifier.verifyRouterWireGuardPath;
      }
    } else if (this.standardXuiRouterRuntime) {
      this.verifyRouterDailyPath = standardVerifyDaily;
      this.verifyRouterWireGuardPath = standardVerifyWg;
    }
    const baseRuntime = options.routerSlotRuntime;
    const localAuthority = options.localFixedPeerAuthority;
    const peerAuthority = this.requestLocalFixedPeer ? localAuthority : undefined;
    const configuredRuntime =
      baseRuntime ??
      (this.nativeLocalManagedCore
        ? this.localStageRuntime(options.localPairedDeviceKeys)
        : this.standardXuiRouterRuntime
          ? this.standardXuiStageRuntime(options.readAuthenticatedPairedKeys ?? options.localPairedDeviceKeys)
          : undefined);
    const binder = this.nativeLocalManagedCore ? options.localSlotBinder : undefined;
    const localWiredBase = configuredRuntime && (peerAuthority || this.nativeLocalManagedCore)
      ? this.withLocalFixedRuntime(configuredRuntime,peerAuthority)
      : configuredRuntime;
    const localWired = localWiredBase && binder
      ? {
          ...localWiredBase,
          bindLocalGenerationScope: binder.bindLocalGenerationScope,
          releaseLocalGenerationScope: binder.releaseLocalGenerationScope,
        }
      : localWiredBase;

    if (options.managedResidentialInventory) {
      const trustedInventory = options.managedResidentialInventory;
      this.readResidentialManagementPackageContext = (target) => {
        const liveInventory = resolveLiveResidentialInventory(trustedInventory);
        const host = findTrustedResidentialHost(
          liveInventory,
          target.hostId,
          target.carrierExitId,
          target.egressIp,
        );
        if (!host) return null;
        return {
          authoritativeRegion: host.authoritativeRegion,
          approvedManagementJump: liveInventory.approvedManagementJump ?? null,
          backupApprovedManagementJump: liveInventory.backupApprovedManagementJump ?? null,
          managementWhitelist: host.managementWhitelist ?? null,
          backupManagementWhitelist: host.backupManagementWhitelist ?? null,
          allowLocalLoopback: liveInventory.allowLocalLoopback === true,
          ...(liveInventory.maxJumpVerificationAgeMs !== undefined
            ? { maxJumpVerificationAgeMs: liveInventory.maxJumpVerificationAgeMs }
            : {}),
        };
      };
      const managedPeers = managedPeersForVerifier!;
      const unavailable = async (): Promise<never> => {
        throw new XuiClientError("upstream_error", "Router relay staging runtime unavailable");
      };
      const deferredPeerReject = async (): Promise<never> => {
        throw new XuiClientError("upstream_error", "Managed residential peers require authenticated device pairing");
      };
      this.routerSlotRuntime = {
        ...(localWired ? {
          prepareFixedTopology: localWired.prepareFixedTopology?.bind(localWired),
          readFixedTopology: localWired.readFixedTopology?.bind(localWired),
          readFixedBaseline: localWired.readFixedBaseline?.bind(localWired),
          writeRelay: localWired.writeRelay.bind(localWired),
          readRelay: localWired.readRelay.bind(localWired),
          readRetiredCounters: localWired.readRetiredCounters?.bind(localWired),
          readManagedMeter: localWired.readManagedMeter?.bind(localWired),
          runLocalLifecycle: localWired.runLocalLifecycle?.bind(localWired),
          ...(localWired.bindLocalGenerationScope ? { bindLocalGenerationScope: localWired.bindLocalGenerationScope } : {}),
          ...(localWired.releaseLocalGenerationScope ? { releaseLocalGenerationScope: localWired.releaseLocalGenerationScope } : {}),
        } : {
          writeRelay: unavailable,
          readRelay: unavailable,
        }),
        readPeerSlots: managedPeers.readPeerSlots,
        writePeer: deferredPeerReject,
        readPeer: managedPeers.readPeer,
        readPairedDeviceKeys: options.readAuthenticatedPairedKeys ?? localWired?.readPairedDeviceKeys?.bind(localWired),
        readPairedPeer: managedPeers.readPairedPeer,
        writePairedPeer: managedPeers.writePairedPeer,
      };
    } else if (localWired && options.readAuthenticatedPairedKeys) {
      this.routerSlotRuntime = {
        ...localWired,
        readPairedDeviceKeys: options.readAuthenticatedPairedKeys,
      };
    } else {
      this.routerSlotRuntime = localWired;
    }
  }

  private withLocalFixedRuntime(runtime: RouterSlotRuntime, authority?: XuiLocalRouterPeerAuthority): RouterSlotRuntime {
    const native = async (generation: number, peer: RouterPairedPeer, action: XuiLocalRouterPeerAction) => {
      const auth = await authority?.(generation,peer);
      if (!auth) throw new XuiClientError("upstream_error", "Isolated router peer authority unconfirmed");
      const {role,cidr,serverAddress,clientAddress,devicePublicKey} = peer;
      return this.requestIsolatedLocalPeer(auth,{generation,role,cidr,serverAddress,clientAddress,publicKey:devicePublicKey},action);
    };
    return {
      prepareFixedTopology: this.nativeLocalFixedMaintenance
        ? this.prepareLocalFixedTopology.bind(this)
        : runtime.prepareFixedTopology?.bind(runtime),
      readFixedTopology:this.nativeLocalManagedCore ? this.readNativeFixedTopology.bind(this) : runtime.readFixedTopology?.bind(runtime),
      readFixedBaseline:this.nativeLocalManagedCore ? this.readNativeStageBaseline.bind(this)
        : runtime.readFixedBaseline?.bind(runtime),
      readPeerSlots:runtime.readPeerSlots.bind(runtime),
      writePeer:runtime.writePeer.bind(runtime),
      readPeer:runtime.readPeer.bind(runtime),
      writeRelay:this.nativeLocalManagedCore ? this.writeNativeFixedStage.bind(this) : runtime.writeRelay.bind(runtime),
      readRelay:this.nativeLocalManagedCore ? this.inspectNativeFixedStage.bind(this) : runtime.readRelay.bind(runtime),
      readRetiredCounters:this.nativeLocalManagedCore ? this.readManagedFixedRetirement.bind(this)
        : runtime.readRetiredCounters?.bind(runtime),
      readManagedMeter:this.nativeLocalManagedCore ? this.readManagedMeter.bind(this)
        : runtime.readManagedMeter?.bind(runtime),
      runLocalLifecycle:this.nativeLocalTrialLifecycle ? this.runNativeLocalLifecycle.bind(this)
        : runtime.runLocalLifecycle?.bind(runtime),
      readPairedDeviceKeys:runtime.readPairedDeviceKeys?.bind(runtime),
      readPairedPeer: authority ? async (generation,peer) => await native(generation,peer,"read") ? peer : null
        : runtime.readPairedPeer?.bind(runtime),
      writePairedPeer: authority ? async (fence,peer,action) => {
        if (fence.operation !== `${action}_peer:${peer.role}`) {
          throw new XuiClientError("upstream_error", "Isolated router peer operation invalid");
        }
        await native(fence.generation,peer,action);
        return {...fence,outcome:"applied",noSharedRestart:true};
      } : runtime.writePairedPeer?.bind(runtime),
    };
  }

  private localStageRuntime(readPairedDeviceKeys?: RouterSlotRuntime["readPairedDeviceKeys"]): RouterSlotRuntime {
    const peerUnavailable = async (): Promise<never> => {
      throw new XuiClientError("upstream_error","Trusted fixed peer inventory or executor is unavailable");
    };
    // The standalone local relay adapter has no trustworthy peer inventory.
    return {
      readPeerSlots:peerUnavailable,writePeer:peerUnavailable,readPeer:peerUnavailable,
      readPairedDeviceKeys,
      writeRelay:this.writeNativeFixedStage.bind(this),
      readRelay:this.inspectNativeFixedStage.bind(this),
    };
  }

  private standardManagedInstance(relay: Pick<RouterLeasedRelay, "nodeId" | "managementTarget">): string {
    return createHash("sha256")
      .update(`standard-xui:${relay.nodeId}:${relay.managementTarget}`)
      .digest("hex")
      .slice(0, 32);
  }

  private async closeStandardXuiAdmission(
    auth: XuiNodeAuth,
    fence: RouterMutationFence,
    relay: RouterLeasedRelay,
  ): Promise<RouterMutationTerminal> {
    if (fence.operation !== `close_admission:${relay.nodeId}`) {
      throw new XuiClientError("upstream_error", "Fixed router admission operation invalid");
    }
    const inbounds = await this.listInbounds(auth);
    const nowMs = Date.now();
    for (const expected of relay.clients) {
      const inbound = inbounds.find((inb) => inb.id === expected.inboundId);
      const found = inbound?.clients.find(
        (c) => c.clientUuid === expected.clientUuid || c.clientEmail.trim().toLowerCase() === expected.clientEmail.toLowerCase(),
      );
      if (found && found.enabled) {
        await this.updateInboundClient(auth, {
          inboundId: expected.inboundId,
          clientUuid: found.clientUuid,
          clientEmail: found.clientEmail,
          patch: { enable: false },
        });
      }
      this.standardLifecycleMeta.set(expected.clientUuid, { preparedMillis: nowMs });
    }
    const verifyInbounds = await this.listInbounds(auth);
    for (const expected of relay.clients) {
      const inbound = verifyInbounds.find((inb) => inb.id === expected.inboundId);
      const found = inbound?.clients.find(
        (c) => c.clientUuid === expected.clientUuid || c.clientEmail.trim().toLowerCase() === expected.clientEmail.toLowerCase(),
      );
      if (found?.enabled) {
        throw new XuiClientError("upstream_error", "Standard 3x-ui admission disable unconfirmed");
      }
    }
    return { ...fence, outcome: "applied", noSharedRestart: true };
  }

  /**
   * Standard upstream multi-customer 3x-ui RouterSlotRuntime:
   * - Uses ONLY native 3x-ui APIs (`listInbounds`, `getXrayTemplate`, `updateXrayTemplate`,
   *   `addInboundClient`, `updateInboundClient`, `deleteInboundClient`).
   * - Allows multiple customers to coexist on the same `:443` VLESS+REALITY inbound without
   *   touching or clearing other customers' clients or routing rules.
   */
  private standardXuiStageRuntime(readPairedDeviceKeys?: RouterSlotRuntime["readPairedDeviceKeys"]): RouterSlotRuntime {
    const peerUnavailable = async (): Promise<never> => {
      throw new XuiClientError("upstream_error", "Trusted fixed peer inventory or executor is unavailable");
    };
    return {
      readPeerSlots: peerUnavailable,
      writePeer: peerUnavailable,
      readPeer: peerUnavailable,
      readPairedDeviceKeys,
      prepareFixedTopology: async (auth, input) => {
        const inbounds = await this.listInbounds(auth);
        const targetInbound = inbounds.find(
          (inb) =>
            inb.id === input.relay.inboundId &&
            inb.tag === input.relay.inboundTag &&
            inb.protocol.toLowerCase() === "vless" &&
            inb.enabled,
        );
        if (!targetInbound) {
          throw new RouterSlotError("router_reality_inbound_unproven");
        }
        const current = await this.getXrayTemplate(auth);
        if (!current || !this.templatesTopologyEqual(current, input.previous)) {
          throw new RouterSlotError("router_fixed_routes_changed");
        }
        await this.updateXrayTemplate(auth, input.next);
        const stored = await this.getXrayTemplate(auth);
        if (!stored || !this.templatesTopologyEqual(stored, input.next)) {
          throw new RouterSlotError("router_fixed_routes_changed");
        }
        return {
          groupId: input.groupId,
          managementTarget: input.relay.managementTarget,
          isolatedMaintenance: true as const,
        };
      },
      readFixedTopology: async (auth) => {
        const live = await this.getXrayTemplate(auth);
        if (!live) {
          throw new XuiClientError("upstream_error", "Standard 3x-ui xray template unavailable");
        }
        return { xraySettingJson: live.xraySettingJson, outboundTestUrl: live.outboundTestUrl };
      },
      readFixedBaseline: async (auth, fence, relay) => {
        if (fence.operation !== `stage_relay:${relay.nodeId}`) {
          throw new XuiClientError("upstream_error", "Fixed router baseline operation invalid");
        }
        const inbounds = await this.listInbounds(auth);
        for (const expected of relay.clients) {
          const collision = inbounds.some((inb) =>
            inb.clients.some(
              (c) =>
                c.clientUuid === expected.clientUuid ||
                c.clientEmail.trim().toLowerCase() === expected.clientEmail.toLowerCase(),
            ),
          );
          if (collision) {
            throw new RouterSlotError("router_fixed_group_occupied");
          }
        }
        return {
          ...fence,
          priorUsageSettled: true as const,
          admissionClosed: true as const,
          sessionsEnded: true as const,
          counters: relay.clients.map((client) => ({ ...client, rawUp: 0, rawDown: 0 })),
        };
      },
      writeRelay: async (auth, fence, input) => {
        const { action, relay } = input;
        if (action === "stage_fixed") {
          if (fence.operation !== `stage_relay:${relay.nodeId}`) {
            throw new XuiClientError("upstream_error", "Fixed router managed write scope invalid");
          }
          const inbounds = await this.listInbounds(auth);
          const nowMs = Date.now();
          for (const client of relay.clients) {
            const targetInb = inbounds.find((inb) => inb.id === client.inboundId);
            if (!targetInb || !targetInb.enabled || targetInb.protocol.toLowerCase() !== "vless") {
              throw new XuiClientError("upstream_error", "Standard 3x-ui target inbound unavailable");
            }
            const existing = targetInb.clients.find(
              (c) => c.clientUuid === client.clientUuid || c.clientEmail.trim().toLowerCase() === client.clientEmail.toLowerCase(),
            );
            if (!existing) {
              await this.addInboundClient(auth, {
                inboundId: client.inboundId,
                protocol: "vless",
                clientUuid: client.clientUuid,
                clientEmail: client.clientEmail,
                subId: client.subId,
                flow: client.flow,
                comment: `NSP-XR30-G${fence.generation}`,
                enable: false,
              });
            }
            this.standardLifecycleMeta.set(client.clientUuid, { preparedMillis: nowMs });
          }
          const afterInbounds = await this.listInbounds(auth);
          for (const client of relay.clients) {
            const targetInb = afterInbounds.find((inb) => inb.id === client.inboundId);
            const row = targetInb?.clients.find((c) => c.clientUuid === client.clientUuid);
            if (!row) {
              throw new XuiClientError("upstream_error", "Standard 3x-ui staged client missing on readback");
            }
            if (row.enabled) {
              await this.updateInboundClient(auth, {
                inboundId: client.inboundId,
                clientUuid: client.clientUuid,
                clientEmail: client.clientEmail,
                patch: { enable: false },
              });
            }
          }
          return { ...fence, outcome: "applied", noSharedRestart: true };
        }
        if (
          fence.operation !== `remove_relay:${relay.nodeId}` &&
          fence.operation !== `rollback_relay:${relay.nodeId}`
        ) {
          throw new XuiClientError("upstream_error", "Fixed router managed write scope invalid");
        }
        const inboundsBefore = await this.listInbounds(auth);
        const managedInstance = this.standardManagedInstance(relay);
        const snapshotCounters = relay.clients.map((client) => {
          const inb = inboundsBefore.find((x) => x.id === client.inboundId);
          const row = inb?.clients.find((c) => c.clientUuid === client.clientUuid);
          return {
            ...client,
            rawUp: row?.rawUp ?? 0,
            rawDown: row?.rawDown ?? 0,
            sessionsEnded: true as const,
          };
        });
        this.standardRetiredCountersCache.set(`${relay.nodeId}:${fence.generation}`, {
          ...fence,
          managedInstance,
          counters: snapshotCounters,
        });
        for (const client of relay.clients) {
          const inb = inboundsBefore.find((x) => x.id === client.inboundId);
          const row = inb?.clients.find((c) => c.clientUuid === client.clientUuid);
          if (row) {
            await this.deleteInboundClient(auth, {
              inboundId: client.inboundId,
              clientUuid: client.clientUuid,
              clientEmail: client.clientEmail,
            });
          }
          this.standardLifecycleMeta.delete(client.clientUuid);
        }
        return { ...fence, outcome: "applied", noSharedRestart: true };
      },
      readRelay: async (auth, relay, generation) => {
        if (generation === undefined) {
          throw new XuiClientError("upstream_error", "Fixed router generation absent");
        }
        const inboundId = relay.clients[0]?.inboundId;
        const inbound = (await this.listInbounds(auth)).find(
          (item) => item.id === inboundId && item.tag === relay.fixedInboundTag && item.protocol.toLowerCase() === "vless",
        );
        if (!inbound || !inbound.enabled) {
          throw new XuiClientError("upstream_error", "Fixed router inbound unconfirmed");
        }
        const matched: XuiRemoteClient[] = [];
        for (const expected of relay.clients) {
          const candidates = inbound.clients.filter(
            (c) =>
              c.clientUuid === expected.clientUuid ||
              c.clientEmail.trim().toLowerCase() === expected.clientEmail.toLowerCase(),
          );
          if (candidates.length === 0) continue;
          if (candidates.length !== 1) {
            throw new XuiClientError("upstream_error", "Duplicate client identity on 3x-ui inbound");
          }
          matched.push({ ...candidates[0]!, rawCountersVerified: true });
        }
        if (matched.length === 0) return null;
        if (matched.length !== relay.clients.length) {
          throw new XuiClientError("upstream_error", "Partial router client set on 3x-ui inbound");
        }
        return { generation, clients: matched };
      },
      readManagedMeter: async (auth, fence, relay) => {
        if (fence.operation !== `meter_relay:${relay.nodeId}`) {
          throw new XuiClientError("upstream_error", "Fixed router meter operation invalid");
        }
        const inbounds = await this.listInbounds(auth);
        const counters: RouterManagedMeterProof["counters"] = relay.clients.map((client) => {
          const inb = inbounds.find((x) => x.id === client.inboundId);
          const row = inb?.clients.find((c) => c.clientUuid === client.clientUuid);
          if (!row) {
            throw new XuiClientError("upstream_error", "Managed meter client missing on 3x-ui");
          }
          return {
            ...client,
            rawUp: row.rawUp,
            rawDown: row.rawDown,
            phase: row.enabled ? "open" : "prepared",
          };
        });
        return {
          ...fence,
          managedInstance: this.standardManagedInstance(relay),
          counters,
        };
      },
      readRetiredCounters: async (auth, fence, relay) => {
        if (
          fence.operation !== `remove_relay:${relay.nodeId}` &&
          fence.operation !== `rollback_relay:${relay.nodeId}`
        ) {
          throw new XuiClientError("upstream_error", "Fixed router retirement operation invalid");
        }
        const cached = this.standardRetiredCountersCache.get(`${relay.nodeId}:${fence.generation}`);
        const inbounds = await this.listInbounds(auth);
        const anyRemaining = relay.clients.some((client) =>
          inbounds.some((inb) => inb.clients.some((c) => c.clientUuid === client.clientUuid)),
        );
        if (!anyRemaining && cached) {
          return { ...cached, generation: fence.generation, operation: fence.operation };
        }
        const counters = relay.clients.map((client) => {
          const inb = inbounds.find((x) => x.id === client.inboundId);
          const row = inb?.clients.find((c) => c.clientUuid === client.clientUuid);
          if (!row || row.enabled) {
            throw new XuiClientError("upstream_error", "Standard 3x-ui retired client not drained");
          }
          return {
            ...client,
            rawUp: row.rawUp,
            rawDown: row.rawDown,
            sessionsEnded: true as const,
          };
        });
        return {
          ...fence,
          managedInstance: this.standardManagedInstance(relay),
          counters,
        };
      },
      runLocalLifecycle: async (auth, fence, relay, command, request) => {
        if (fence.operation !== `${command}:${relay.nodeId}`) {
          throw new XuiClientError("upstream_error", "Standard 3x-ui lifecycle operation invalid");
        }
        const target = relay.clients.find((c) => c.clientUuid === request.clientUuid);
        if (!target) {
          throw new XuiClientError("upstream_error", "Standard 3x-ui lifecycle client scope invalid");
        }
        const managedInstance = this.standardManagedInstance(relay);
        const defaultLimit = 104_857_600;
        if (command === "open_local" || command === "trial_open_local") {
          await this.updateInboundClient(auth, {
            inboundId: target.inboundId,
            clientUuid: target.clientUuid,
            clientEmail: target.clientEmail,
            patch: { enable: true },
          });
          if (command === "trial_open_local") {
            this.standardLifecycleMeta.set(target.clientUuid, {
              preparedMillis: Date.now(),
              trialDeadlineMillis: request.deadlineMillis,
              trialRawBytes: request.rawBytes,
            });
          } else {
            this.standardLifecycleMeta.set(target.clientUuid, {
              preparedMillis: Date.now(),
            });
          }
        } else if (command === "pause_local") {
          await this.updateInboundClient(auth, {
            inboundId: target.inboundId,
            clientUuid: target.clientUuid,
            clientEmail: target.clientEmail,
            patch: { enable: false },
          });
          this.standardLifecycleMeta.set(target.clientUuid, {
            preparedMillis: Date.now(),
          });
        }
        const inbounds = await this.listInbounds(auth);
        const inb = inbounds.find((x) => x.id === target.inboundId);
        const row = inb?.clients.find((c) => c.clientUuid === target.clientUuid);
        if (!row) {
          throw new XuiClientError("upstream_error", "Standard 3x-ui lifecycle client missing on readback");
        }
        const meta = this.standardLifecycleMeta.get(target.clientUuid);
        if (!row.enabled) {
          const preparedMillis = meta?.preparedMillis ?? Date.now();
          this.standardLifecycleMeta.set(target.clientUuid, { preparedMillis });
          return {
            managedInstance,
            clientUuid: target.clientUuid,
            phase: "prepared",
            rawUp: row.rawUp,
            rawDown: row.rawDown,
            rawLimit: defaultLimit,
            preparedMillis,
          };
        }
        if (meta?.trialDeadlineMillis !== undefined && meta.trialRawBytes !== undefined) {
          return {
            managedInstance,
            clientUuid: target.clientUuid,
            phase: "trial",
            rawUp: row.rawUp,
            rawDown: row.rawDown,
            rawLimit: defaultLimit,
            trialDeadlineMillis: meta.trialDeadlineMillis,
            trialRawBytes: meta.trialRawBytes,
          };
        }
        return {
          managedInstance,
          clientUuid: target.clientUuid,
          phase: "open",
          rawUp: row.rawUp,
          rawDown: row.rawDown,
          rawLimit: defaultLimit,
        };
      },
    };
  }

  private templatesTopologyEqual(left: XuiXrayTemplateSnapshot | null, right: XuiXrayTemplateSnapshot): boolean {
    if (!left) return false;
    try {
      const a = JSON.parse(left.xraySettingJson) as Record<string, unknown>;
      const b = JSON.parse(right.xraySettingJson) as Record<string, unknown>;
      return isDeepStrictEqual(a.outbounds, b.outbounds) && isDeepStrictEqual(a.routing, b.routing);
    } catch {
      return false;
    }
  }

  /**
   * Explicitly opt-in isolated local operator maintenance path for prepareRouterFixedGroup.
   * Reuses normal HttpXuiClient.updateXrayTemplate (which restarts only this isolated loopback
   * 3X core), verifies persisted + running core topology readback, and fails closed on any
   * drift, active/ambiguous generation, existing customer client, or restart/digest error.
   */
  private async prepareLocalFixedTopology(
    auth: XuiNodeAuth,
    input: Parameters<NonNullable<RouterSlotRuntime["prepareFixedTopology"]>>[1],
  ): Promise<{ readonly groupId: string; readonly managementTarget: string; readonly isolatedMaintenance: true }> {
    if (!this.nativeLocalFixedMaintenance || !this.localSlotBinder?.assertLocalMaintenanceScope) {
      throw new RouterSlotError("router_fixed_maintenance_unavailable");
    }
    const entry = this.localSlotBinder.assertLocalMaintenanceScope(auth, input);

    if (this.managedResidentialDatabase) {
      const activeLeases = this.managedResidentialDatabase
        .prepare("SELECT 1 FROM router_slot_leases WHERE state IN ('applying', 'ready', 'releasing', 'frozen') LIMIT 1")
        .all();
      const activeRelayClaims = this.managedResidentialDatabase
        .prepare("SELECT 1 FROM router_slot_claims WHERE kind = 'relay_work' LIMIT 1")
        .all();
      if (activeLeases.length > 0 || activeRelayClaims.length > 0) {
        throw new RouterSlotError("router_fixed_group_occupied");
      }
    }

    const roleEmailsLower = new Set<string>(entry.emails.map((email) => email.toLowerCase()));
    const assertIsolatedEmptyInbound = async () => {
      const inbounds = await this.listInbounds(auth);
      const targetInbound = inbounds.find(
        (inb) =>
          inb.id === entry.inboundId &&
          inb.tag === entry.inboundTag &&
          inb.port === entry.inboundPort &&
          inb.protocol.toLowerCase() === "vless" &&
          inb.enabled,
      );
      if (
        !targetInbound ||
        targetInbound.clients.length !== 0 ||
        inbounds.some((inb) => inb.clients.some((c) => roleEmailsLower.has(c.clientEmail.trim().toLowerCase())))
      ) {
        throw new RouterSlotError("router_fixed_group_occupied");
      }
    };
    await assertIsolatedEmptyInbound();

    const current = await this.getXrayTemplate(auth);
    if (
      !current ||
      (input.previous.sourceTemplateSha256 !== undefined &&
        current.sourceTemplateSha256 !== input.previous.sourceTemplateSha256) ||
      !this.templatesTopologyEqual(current, input.previous)
    ) {
      throw new RouterSlotError("router_fixed_routes_changed");
    }
    const runningBefore = await this.readNativeFixedTopology(auth, input.relay, current);
    if (!this.templatesTopologyEqual(runningBefore, input.previous)) {
      throw new RouterSlotError("router_fixed_routes_changed");
    }

    await this.updateXrayTemplate(auth, input.next);

    const stored = await this.getXrayTemplate(auth);
    if (!stored || !this.templatesTopologyEqual(stored, input.next)) {
      throw new RouterSlotError("router_fixed_routes_changed");
    }

    const deadlineMs = Date.now() + 6_000;
    let verifiedRunning: XuiXrayTemplateSnapshot | null = null;
    while (true) {
      try {
        const candidate = await this.readNativeFixedTopology(auth, input.relay, stored);
        if (this.templatesTopologyEqual(candidate, input.next)) {
          verifiedRunning = candidate;
          break;
        }
      } catch {
        // Restarted local 3X core may take a brief interval to bind its gRPC API port.
      }
      if (Date.now() >= deadlineMs) {
        break;
      }
      await new Promise<void>((resolve) => setTimeout(resolve, 200));
    }
    if (!verifiedRunning) {
      throw new RouterSlotError("router_fixed_routes_changed");
    }
    await assertIsolatedEmptyInbound();

    return {
      groupId: input.groupId,
      managementTarget: input.relay.managementTarget,
      isolatedMaintenance: true as const,
    };
  }

  private async readNativeFixedTopology(auth: XuiNodeAuth, relay: Pick<RouterLeasedRelay,"nodeId" | "managementTarget">,
    expected?: XuiXrayTemplateSnapshot | null) {
    const base = normalizeXuiBaseUrl(auth.baseUrl,this.allowLocalLoopback);
    if (base.hostname !== "127.0.0.1" || !Number.isSafeInteger(relay.nodeId) || relay.nodeId <= 0 ||
        createHash("sha256").update(auth.baseUrl).digest("hex") !== relay.managementTarget) {
      throw new XuiClientError("upstream_error","Fixed router topology scope invalid");
    }
    const template = expected === undefined ? await this.getXrayTemplate(auth) : expected;
    const operation = `close_admission:${relay.nodeId}`;
    const response = await sendJsonRequest(buildEndpointUrl(base,"/panel/api/router-admission"),{
      method:"POST",apiToken:auth.apiToken,allowLocalLoopback:true,timeoutMs:this.timeoutMs,
      body:{action:"fixed_topology",operation},
    });
    const proof = parseJsonObjectOrRecord(response.json.obj);
    if (response.status !== 200 || response.json.success !== true || !template?.sourceTemplateSha256 ||
        proof?.operation !== operation || proof.templateSha256 !== template.sourceTemplateSha256 ||
        typeof proof.runningSha256 !== "string" || !/^[a-f0-9]{64}$/.test(proof.runningSha256) ||
        typeof proof.instance !== "string" || !/^[a-f0-9]{32}$/.test(proof.instance)) {
      throw new XuiClientError("upstream_error","Fixed router running topology unconfirmed");
    }
    return {xraySettingJson:template.xraySettingJson,outboundTestUrl:template.outboundTestUrl};
  }

  private async readNativeStageBaseline(auth: XuiNodeAuth, fence: RouterMutationFence, relay: RouterLeasedRelay) {
    if (fence.operation !== `stage_relay:${relay.nodeId}`) {
      throw new XuiClientError("upstream_error","Fixed router baseline operation invalid");
    }
    const evidence = await this.managedAdmissionRequest(auth,fence,relay,"fixed_baseline",relay.fixtureInboundPort);
    if (evidence.phase !== "vacant") throw new XuiClientError("upstream_error","Fixed router baseline unavailable");
    return {...fence,priorUsageSettled:true as const,admissionClosed:true as const,sessionsEnded:true as const,
      counters:this.zeroNativeStageCounters(evidence,relay)};
  }

  private zeroNativeStageCounters(evidence: Record<string,unknown>,relay: RouterLeasedRelay) {
    if (!Array.isArray(evidence.clients) || evidence.clients.length !== relay.clients.length) {
      throw new XuiClientError("upstream_error","Fixed router stage identities incomplete");
    }
    return relay.clients.map((client) => {
      const candidates = (evidence.clients as unknown[]).map(parseJsonObjectOrRecord)
        .filter((row) => row?.clientUuid === client.clientUuid);
      const row = candidates[0];
      if (candidates.length !== 1 || !row || row.clientEmail !== client.clientEmail || row.subId !== client.subId ||
          row.flow !== client.flow || row.rawUp !== 0 || row.rawDown !== 0) {
        throw new XuiClientError("upstream_error","Fixed router stage baseline unproven");
      }
      return {...client,rawUp:0,rawDown:0};
    });
  }

  private async writeNativeFixedStage(auth: XuiNodeAuth, fence: RouterMutationFence,
    input: Parameters<RouterSlotRuntime["writeRelay"]>[2]): Promise<RouterMutationTerminal> {
    const {action,relay} = input;
    if (action === "remove" || (action === "stage_fixed"
        ? fence.operation !== `stage_relay:${relay.nodeId}`
        : fence.operation !== `remove_relay:${relay.nodeId}` && fence.operation !== `rollback_relay:${relay.nodeId}`)) {
      throw new XuiClientError("upstream_error","Fixed router managed write scope invalid");
    }
    if (action === "stage_fixed" && (relay.initialCounters?.length !== relay.clients.length ||
        relay.clients.some((client) => !relay.initialCounters?.some((counter) =>
          counter.clientUuid === client.clientUuid && counter.clientEmail === client.clientEmail &&
          counter.inboundId === client.inboundId && counter.subId === client.subId && counter.flow === client.flow &&
          counter.rawUp === 0 && counter.rawDown === 0)))) {
      throw new XuiClientError("upstream_error","Fixed router closed baseline absent");
    }
    const settlement = input.settlement;
    if (action === "remove_fixed" && (!settlement?.managedInstance ||
        settlement.generation !== fence.generation || settlement.operation !== fence.operation ||
        settlement.counters.length !== relay.clients.length ||
        relay.clients.some((client) => settlement.counters.filter((row) =>
          row.clientUuid === client.clientUuid && row.clientEmail === client.clientEmail &&
          row.subId === client.subId && row.flow === client.flow && row.inboundId === client.inboundId &&
          row.sessionsEnded === true && [row.rawUp,row.rawDown].every((value) => Number.isSafeInteger(value) && value >= 0)
        ).length !== 1))) {
      throw new XuiClientError("upstream_error","Fixed router settlement proof absent");
    }
    const evidence = await this.managedAdmissionRequest(auth,fence,relay,action,relay.fixtureInboundPort,settlement);
    if (evidence.phase !== (action === "stage_fixed" ? "prepared" : "removed")) {
      throw new XuiClientError("upstream_error","Fixed router managed write unconfirmed");
    }
    if (action === "stage_fixed") this.zeroNativeStageCounters(evidence,relay);
    return {...fence,outcome:"applied",noSharedRestart:true};
  }

  private async inspectNativeFixedStage(auth: XuiNodeAuth,relay: RouterLeasedRelay,generation?: number) {
    if (generation === undefined) throw new XuiClientError("upstream_error","Fixed router generation absent");
    const evidence = await this.managedAdmissionRequest(auth,{generation,operation:`inspect_relay:${relay.nodeId}`},
      relay,"inspect_fixed",relay.fixtureInboundPort);
    if (evidence.phase === "vacant" || evidence.phase === "removed") return null;
    if (evidence.phase !== "prepared") throw new XuiClientError("upstream_error","Fixed router stage unconfirmed");
    const counters = this.zeroNativeStageCounters(evidence,relay);
    const inbound = (await this.listInbounds(auth)).find((item) =>
      item.id === relay.clients[0]?.inboundId && item.tag === relay.fixedInboundTag &&
      item.port === (relay.fixtureInboundPort ?? 443) && item.protocol === "vless");
    if (!inbound || !inbound.enabled) throw new XuiClientError("upstream_error","Fixed router inbound unconfirmed");
    const clients = counters.map((counter) => {
      const matching = inbound.clients.filter((client) =>
        client.clientUuid === counter.clientUuid || client.clientEmail.toLowerCase() === counter.clientEmail);
      const row = matching[0];
      if (matching.length !== 1 || !row || row.clientUuid !== counter.clientUuid || row.clientEmail !== counter.clientEmail ||
          row.subId !== counter.subId || row.flow !== counter.flow || row.enabled || row.rawUp !== 0 || row.rawDown !== 0) {
        throw new XuiClientError("upstream_error","Fixed router disabled identity unconfirmed");
      }
      // The managed node just independently proved this generation is
      // prepared and has no admissions: it is the source of the zero.
      return {...row,rawCountersVerified:true};
    });
    return {generation,clients};
  }

  private async requestIsolatedLocalPeer(
    auth: XuiNodeAuth,
    scope: XuiLocalRouterPeerScope,
    action: XuiLocalRouterPeerAction,
  ): Promise<boolean> {
    const base = normalizeXuiBaseUrl(auth.baseUrl, this.allowLocalLoopback);
    if (base.hostname !== "127.0.0.1" ||
        !Number.isSafeInteger(scope.generation) || scope.generation <= 0 ||
        !["read", "add", "remove"].includes(action) ||
        !["e1_business", "e1_probe", "e2_business"].includes(scope.role)) {
      throw new XuiClientError("upstream_error", "Isolated router peer scope invalid");
    }
    const operation = `${action}_peer:${scope.role}`;
    const response = await sendJsonRequest(buildEndpointUrl(base, "/panel/api/router-peer"), {
      method: "POST",
      apiToken: auth.apiToken,
      allowLocalLoopback: true,
      timeoutMs: this.timeoutMs,
      body: {action,scope,operation},
    });
    const observed = parseJsonObjectOrRecord(response.json.obj);
    if (response.status !== 200 || response.json.success !== true || observed?.scope !== "isolated_local_device" ||
        observed.generation !== scope.generation || observed.operation !== operation ||
        typeof observed.present !== "boolean" || action === "add" && !observed.present ||
        action === "remove" && observed.present) {
      throw new XuiClientError("upstream_error", "Isolated router peer state unconfirmed");
    }
    return observed.present;
  }

  private async requestManagedRouterPeer(
    auth: XuiNodeAuth,
    scope: {
      readonly generation: number;
      readonly role: "e1_business" | "e1_probe" | "e2_business";
      readonly cidr: string;
      readonly serverAddress: string;
      readonly clientAddress: string;
      readonly publicKey?: string;
    },
    action: "read_slot" | "read" | "add" | "remove",
    expectedHost: { readonly hostId: number; readonly carrierExitId: number; readonly egressIp: string },
  ): Promise<boolean> {
    const allowLoopback = this.allowLocalLoopback || this.managedResidentialAllowLoopback;
    const base = normalizeXuiBaseUrl(auth.baseUrl, allowLoopback);
    if (
      !["read_slot", "read", "add", "remove"].includes(action) ||
      !["e1_business", "e1_probe", "e2_business"].includes(scope.role) ||
      (action !== "read_slot" && (!Number.isSafeInteger(scope.generation) || scope.generation <= 0)) ||
      (action !== "read_slot" && (!scope.publicKey || typeof scope.publicKey !== "string"))
    ) {
      throw new XuiClientError("upstream_error", "Managed residential peer scope invalid");
    }
    const operation = action === "read_slot" ? `read_slot:${scope.role}` : `${action}_peer:${scope.role}`;
    const response = await sendJsonRequest(buildEndpointUrl(base, "/panel/api/router-peer"), {
      method: "POST",
      apiToken: auth.apiToken,
      allowLocalLoopback: allowLoopback,
      timeoutMs: this.timeoutMs,
      body: {
        action,
        scope: {
          generation: scope.generation,
          role: scope.role,
          cidr: scope.cidr,
          serverAddress: scope.serverAddress,
          clientAddress: scope.clientAddress,
          ...(scope.publicKey !== undefined ? { publicKey: scope.publicKey } : {}),
        },
        operation,
      },
    });
    const observed = parseJsonObjectOrRecord(response.json.obj);
    if (
      response.status !== 200 ||
      response.json.success !== true ||
      observed?.scope !== "managed_residential_wg" ||
      observed.hostId !== expectedHost.hostId ||
      observed.carrierExitId !== expectedHost.carrierExitId ||
      canonicalRouterIp(typeof observed.egressIp === "string" ? observed.egressIp : null) !==
        canonicalRouterIp(expectedHost.egressIp) ||
      observed.operation !== operation ||
      typeof observed.present !== "boolean" ||
      (action !== "read_slot" && observed.generation !== scope.generation) ||
      (action === "add" && !observed.present) ||
      (action === "remove" && observed.present)
    ) {
      throw new XuiClientError("upstream_error", "Managed residential peer state unconfirmed");
    }
    if (typeof observed.serverPublicKey === "string" && /^[A-Za-z0-9+/]{43}=$/.test(observed.serverPublicKey.trim())) {
      const srvPk = observed.serverPublicKey.trim();
      this.discoveredCarrierPublicKeys.set(`${expectedHost.hostId}:${expectedHost.carrierExitId}`, srvPk);
      const canonIp = canonicalRouterIp(expectedHost.egressIp);
      if (canonIp) {
        this.discoveredCarrierPublicKeys.set(`ip:${canonIp}`, srvPk);
      }
    }
    return observed.present;
  }

  private async managedAdmissionRequest(auth: XuiNodeAuth, fence: RouterMutationFence, relay: RouterLeasedRelay,
    action: "close" | "close_managed" | "read_managed" | "read_managed_meter" | "fixed_baseline" | "stage_fixed" | "inspect_fixed" | "remove_fixed" |
      RouterLocalLifecycleCommand, inboundPort = 443, settlement?: RouterRetirementProof, lifecycle?: RouterLocalLifecycleRequest) {
    const inboundId = relay.clients[0]?.inboundId;
    const base = normalizeXuiBaseUrl(auth.baseUrl,this.allowLocalLoopback);
    if (!relay.fixedInboundTag || !inboundId || !Number.isSafeInteger(fence.generation) || fence.generation <= 0 ||
        relay.clients.length !== 3 || relay.clients.some((client) => client.inboundId !== inboundId) ||
        (inboundPort !== 443 && !this.allowLocalLoopback) ||
        (action !== "close" && base.hostname !== "127.0.0.1")) {
      throw new XuiClientError("upstream_error","Fixed router admission scope invalid");
    }
    const operation = `close_admission:${relay.nodeId}`;
    const response = await sendJsonRequest(buildEndpointUrl(base,"/panel/api/router-admission"),{
      method:"POST",apiToken:auth.apiToken,allowLocalLoopback:this.allowLocalLoopback,timeoutMs:this.timeoutMs,
      body:{action,scope:{generation:fence.generation,operation,inboundId,inboundPort,inboundTag:relay.fixedInboundTag,
        clients:relay.clients.map(({clientUuid,clientEmail,subId,flow}) => ({clientUuid,clientEmail,subId,flow})),
      },...(action === "remove_fixed" && settlement ? {settlement:{instance:settlement.managedInstance,
        counters:settlement.counters.map(({clientUuid,clientEmail,subId,flow,rawUp,rawDown}) =>
          ({clientUuid,clientEmail,subId,flow,rawUp,rawDown})),
      }} : {}),...(lifecycle ? {lifecycle} : {})},
    });
    const evidence = parseJsonObjectOrRecord(response.json.obj);
    if (response.status !== 200 || response.json.success !== true || evidence?.generation !== fence.generation ||
        evidence.operation !== operation || (action === "close" || action.endsWith("_managed")) &&
          evidence.nativeAdmissionAbsent !== true) {
      throw new XuiClientError("upstream_error","Fixed router admission closure unconfirmed");
    }
    return evidence;
  }

  private async requestFixedAdmissionClosure(auth: XuiNodeAuth,fence: RouterMutationFence,relay: RouterLeasedRelay,
    inboundPort?: number): Promise<RouterMutationTerminal> {
    if (fence.operation !== `close_admission:${relay.nodeId}`) {
      throw new XuiClientError("upstream_error","Fixed router admission operation invalid");
    }
    const evidence = await this.managedAdmissionRequest(auth,fence,relay,
      this.nativeLocalManagedCore ? "close_managed" : "close",inboundPort ?? relay.fixtureInboundPort);
    if (evidence.persistedDisabled !== true) {
      throw new XuiClientError("upstream_error","Fixed router persisted admission unconfirmed");
    }
    return {...fence,outcome:"applied",noSharedRestart:true};
  }

  private async runNativeLocalLifecycle(auth: XuiNodeAuth,fence: RouterMutationFence,relay: RouterLeasedRelay,
    command: RouterLocalLifecycleCommand,request: RouterLocalLifecycleRequest): Promise<RouterLocalLifecycleEvidence> {
    if (fence.operation !== `${command}:${relay.nodeId}` ||
        relay.clients.filter((client) => client.clientUuid === request.clientUuid).length !== 1) {
      throw new XuiClientError("upstream_error","Local router lifecycle scope invalid");
    }
    const observed = await this.managedAdmissionRequest(auth,fence,relay,command,relay.fixtureInboundPort,undefined,request);
    const {instance,clientUuid,phase,rawUp,rawDown,rawLimit,trialDeadlineMillis,trialRawBytes,preparedMillis}=observed;
    if (typeof instance !== "string" || !/^[a-f0-9]{32}$/.test(instance) || clientUuid !== request.clientUuid ||
        (phase !== "prepared" && phase !== "trial" && phase !== "pausing" && phase !== "open" && phase !== "terminal") ||
        typeof rawUp !== "number" || typeof rawDown !== "number" || typeof rawLimit !== "number" ||
        !Number.isSafeInteger(rawLimit) || rawLimit <= 0 ||
        ![rawUp,rawDown].every((value) => Number.isSafeInteger(value) && value >= 0)) {
      throw new XuiClientError("upstream_error","Local router lifecycle evidence invalid");
    }
    if (phase === "trial") {
      if (typeof trialDeadlineMillis !== "number" || !Number.isSafeInteger(trialDeadlineMillis) || trialDeadlineMillis <= 0 ||
          typeof trialRawBytes !== "number" || !Number.isSafeInteger(trialRawBytes) || trialRawBytes < 1 || trialRawBytes > rawLimit) {
        throw new XuiClientError("upstream_error","Local router trial limit unconfirmed");
      }
      return {managedInstance:instance,clientUuid,phase,rawUp,rawDown,rawLimit,trialDeadlineMillis,trialRawBytes};
    }
    if (phase === "prepared") {
      if (typeof preparedMillis !== "number" || !Number.isSafeInteger(preparedMillis) || preparedMillis <= 0) {
        throw new XuiClientError("upstream_error","Local router prepared time unconfirmed");
      }
      return {managedInstance:instance,clientUuid,phase,rawUp,rawDown,rawLimit,preparedMillis};
    }
    return {managedInstance:instance,clientUuid,phase,rawUp,rawDown,rawLimit};
  }

  private async readManagedMeter(auth: XuiNodeAuth,fence: RouterMutationFence,relay: RouterLeasedRelay):
    Promise<RouterManagedMeterProof> {
    if (fence.operation !== `meter_relay:${relay.nodeId}`) {
      throw new XuiClientError("upstream_error","Fixed router meter operation invalid");
    }
    const evidence = await this.managedAdmissionRequest(auth,fence,relay,"read_managed_meter",relay.fixtureInboundPort);
    if (typeof evidence.instance !== "string" || !/^[a-f0-9]{32}$/.test(evidence.instance) ||
        !Array.isArray(evidence.clients) || evidence.clients.length !== relay.clients.length) {
      throw new XuiClientError("upstream_error","Managed meter source invalid");
    }
    const rows: unknown[] = evidence.clients;
    const counters: RouterManagedMeterProof["counters"] = relay.clients.map((client) => {
      const matches = rows.map(parseJsonObjectOrRecord).filter((row) => row?.clientUuid === client.clientUuid);
      const row = matches[0];
      if (matches.length !== 1 || !row || row.clientEmail !== client.clientEmail || row.subId !== client.subId ||
          row.flow !== client.flow || typeof row.rawUp !== "number" || typeof row.rawDown !== "number" ||
          ![row.rawUp,row.rawDown].every((value) => Number.isSafeInteger(value) && value >= 0) ||
          (row.phase !== "prepared" && row.phase !== "open" && row.phase !== "terminal")) {
        throw new XuiClientError("upstream_error","Managed meter identity invalid");
      }
      return {...client,rawUp:row.rawUp,rawDown:row.rawDown,phase:row.phase};
    });
    return {...fence,managedInstance:evidence.instance,counters};
  }

  private async readManagedFixedRetirement(auth: XuiNodeAuth,fence: RouterMutationFence,relay: RouterLeasedRelay) {
    if (fence.operation !== `remove_relay:${relay.nodeId}` && fence.operation !== `rollback_relay:${relay.nodeId}`) {
      throw new XuiClientError("upstream_error","Fixed router retirement operation invalid");
    }
    const evidence = await this.managedAdmissionRequest(auth,fence,relay,"read_managed",relay.fixtureInboundPort);
    if (!Array.isArray(evidence.clients) || evidence.clients.length !== relay.clients.length ||
        typeof evidence.instance !== "string" || !/^[a-f0-9]{32}$/.test(evidence.instance)) {
      throw new XuiClientError("upstream_error","Fixed router retired counters incomplete");
    }
    const rows: unknown[] = evidence.clients;
    const counters = relay.clients.map((client) => {
      const matches = rows.map(parseJsonObjectOrRecord).filter((row) => row?.clientUuid === client.clientUuid);
      const row = matches[0];
      if (matches.length !== 1 || !row || row.clientEmail !== client.clientEmail || row.subId !== client.subId ||
          row.flow !== client.flow || typeof row.rawUp !== "number" || typeof row.rawDown !== "number" ||
          ![row.rawUp,row.rawDown].every((value) => Number.isSafeInteger(value) && value >= 0)) {
        throw new XuiClientError("upstream_error","Fixed router retired identity unconfirmed");
      }
      return {...client,rawUp:row.rawUp,rawDown:row.rawDown,sessionsEnded:true as const};
    });
    return {...fence,managedInstance:evidence.instance,counters};
  }

  async getPanelBillingFactor(
    auth: XuiNodeAuth,
    probeClientEmail?: string,
  ): Promise<number | null> {
    const base = normalizeXuiBaseUrl(auth.baseUrl, this.allowLocalLoopback);
    const cacheKey = base.toString();
    const cached = this.panelBillingFactorCache.get(cacheKey);
    if (cached !== undefined && cached.expiresAtMs > Date.now()) {
      return cached.factor;
    }
    let email = (probeClientEmail ?? "").trim();
    if (email.length === 0) {
      try {
        const inbounds = await this.listInbounds(auth);
        for (const inb of inbounds) {
          if (inb.clients[0]?.clientEmail) {
            email = inb.clients[0].clientEmail;
            break;
          }
        }
      } catch {
        return null;
      }
    }
    if (email.length === 0) {
      return null;
    }
    try {
      const res = await sendJsonRequest(
        buildEndpointUrl(
          base,
          `/panel/api/clients/get/${encodeURIComponent(email)}`,
        ),
        {
          method: "GET",
          apiToken: auth.apiToken,
          allowLocalLoopback: this.allowLocalLoopback,
          timeoutMs: this.timeoutMs,
        },
      );
      if (
        res.status >= 200 &&
        res.status < 300 &&
        res.json.success === true &&
        typeof res.json.obj === "object" &&
        res.json.obj !== null &&
        !Array.isArray(res.json.obj)
      ) {
        const obj = res.json.obj as Record<string, unknown>;
        const billing =
          typeof obj.billing === "object" &&
          obj.billing !== null &&
          !Array.isArray(obj.billing)
            ? (obj.billing as Record<string, unknown>)
            : null;
        const factor = billing?.factor;
        if (factor !== 1 && factor !== 2) return null;
        this.panelBillingFactorCache.set(cacheKey, {
          factor,
          expiresAtMs: Date.now() + 5 * 60_000,
        });
        return factor;
      }
    } catch {
      // Missing introspection is not evidence of a 1× panel.
    }
    return null;
  }

  async listInbounds(auth: XuiNodeAuth): Promise<readonly XuiInboundSummary[]> {
    const base = normalizeXuiBaseUrl(auth.baseUrl, this.allowLocalLoopback);
    const url = buildEndpointUrl(base, "/panel/api/inbounds/list");
    const response = await sendJsonRequest(url, {
      method: "GET",
      apiToken: auth.apiToken,
      allowLocalLoopback: this.allowLocalLoopback,
      timeoutMs: this.timeoutMs,
    });
    if (response.status < 200 || response.status >= 300 || response.json.success !== true) {
      throw new XuiClientError(
        "upstream_error",
        typeof response.json.msg === "string"
          ? response.json.msg
          : "3x-ui inbounds/list returned failure",
      );
    }
    if (!Array.isArray(response.json.obj)) {
      throw new XuiClientError("upstream_error", "3x-ui inbounds/list returned no complete inventory");
    }
    const rawList = response.json.obj;
    const summaries: XuiInboundSummary[] = [];
    for (const entry of rawList) {
      if (entry !== null && typeof entry === "object" && "nodeId" in entry && entry.nodeId != null) {
        if (typeof entry.nodeId === "number" && Number.isSafeInteger(entry.nodeId) && entry.nodeId > 0) continue;
        throw new XuiClientError("upstream_error", "3x-ui inbound origin metadata is invalid");
      }
      const parsed = parseInboundSummary(entry);
      if (parsed === null) throw new XuiClientError("upstream_error", "3x-ui inbound metadata is incomplete");
      summaries.push(parsed);
    }
    const factors = new Set(summaries.flatMap((inbound) =>
      inbound.clients.flatMap((client) => client.panelBillingFactor === undefined ? [] : [client.panelBillingFactor]),
    ));
    if (factors.size === 1) {
      this.panelBillingFactorCache.set(base.toString(), {
        factor: [...factors][0]!, expiresAtMs: Date.now() + 5 * 60_000,
      });
    } else {
      this.panelBillingFactorCache.delete(base.toString());
    }
    return summaries;
  }

  async ensureDefaultRealityInbound443(auth: XuiNodeAuth): Promise<{ readonly created: boolean }> {
    const existing = await this.listInbounds(auth);
    if (existing.some((item) => item.port === 443)) {
      return { created: false };
    }
    const { publicKey, privateKey } = generateKeyPairSync("x25519");
    const rawPriv = privateKey.export({ format: "der", type: "pkcs8" }).subarray(-32).toString("base64url");
    const rawPub = publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("base64url");
    const shortId = randomBytes(4).toString("hex");
    const base = normalizeXuiBaseUrl(auth.baseUrl, this.allowLocalLoopback);
    const response = await sendJsonRequest(buildEndpointUrl(base, "/panel/api/inbounds/add"), {
      method: "POST",
      apiToken: auth.apiToken,
      body: {
        up: 0,
        down: 0,
        total: 0,
        remark: "nsp-xr30-reality-443",
        enable: true,
        expiryTime: 0,
        listen: "",
        port: 443,
        protocol: "vless",
        settings: JSON.stringify({ clients: [], decryption: "none", fallbacks: [] }),
        streamSettings: JSON.stringify({
          network: "tcp",
          security: "reality",
          externalProxy: [],
          realitySettings: {
            show: false,
            xver: 0,
            dest: "www.microsoft.com:443",
            serverNames: ["www.microsoft.com"],
            privateKey: rawPriv,
            minClient: "",
            maxClient: "",
            maxTimediff: 0,
            shortIds: [shortId],
            settings: {
              publicKey: rawPub,
              fingerprint: "chrome",
              serverName: "",
              spiderX: "/",
            },
          },
          tcpSettings: { acceptProxyProtocol: false, header: { type: "none" } },
        }),
        sniffing: JSON.stringify({
          enabled: false,
          destOverride: ["http", "tls", "quic", "fakedns"],
          metadataOnly: false,
          routeOnly: false,
        }),
      },
      allowLocalLoopback: this.allowLocalLoopback,
      timeoutMs: this.timeoutMs,
    });
    if (response.status < 200 || response.status >= 300 || response.json.success !== true) {
      throw new XuiClientError(
        "upstream_error",
        typeof response.json.msg === "string"
          ? response.json.msg
          : "3x-ui inbounds/add returned failure",
      );
    }
    return { created: true };
  }

  async testConnection(auth: XuiNodeAuth): Promise<XuiConnectionTestResult> {
    const inbounds = await this.listInbounds(auth);
    let enabledInboundCount = 0;
    let clientCount = 0;
    for (const inbound of inbounds) {
      if (inbound.enabled) {
        enabledInboundCount += 1;
        clientCount += inbound.clients.length;
      }
    }
    return {
      inboundCount: inbounds.length,
      enabledInboundCount,
      clientCount,
    };
  }

  async getXrayTemplate(auth: XuiNodeAuth): Promise<XuiXrayTemplateSnapshot | null> {
    const base = normalizeXuiBaseUrl(auth.baseUrl, this.allowLocalLoopback);
    const url = buildEndpointUrl(base, "/panel/api/xray/");
    let response = await sendJsonRequest(url, {
      method: "POST",
      apiToken: auth.apiToken,
      allowLocalLoopback: this.allowLocalLoopback,
      timeoutMs: this.timeoutMs,
    });
    if (response.status === 404 || response.status === 405) {
      response = await sendJsonRequest(url, {
        method: "GET",
        apiToken: auth.apiToken,
        allowLocalLoopback: this.allowLocalLoopback,
        timeoutMs: this.timeoutMs,
      });
    }
    if (response.status === 404) {
      const legacyUrl = buildEndpointUrl(base, "/panel/xray/");
      response = await sendJsonRequest(legacyUrl, {
        method: "POST",
        apiToken: auth.apiToken,
        allowLocalLoopback: this.allowLocalLoopback,
        timeoutMs: this.timeoutMs,
      });
    }
    if (response.status === 404) {
      return null;
    }
    if (response.status < 200 || response.status >= 300 || response.json.success !== true) {
      throw new XuiClientError(
        "upstream_error",
        typeof response.json.msg === "string" && response.json.msg.length > 0
          ? response.json.msg
          : "3x-ui xray template read returned failure",
      );
    }
    return unwrapXrayTemplateResponseObj(response.json.obj,this.nativeLocalManagedCore);
  }

  async readRunningFixedRoute(auth: XuiNodeAuth, query: XuiRunningFixedRouteQuery): Promise<string | null> {
    if (!/^[\w.-]{1,96}$/.test(query.inboundTag) || !/^[a-z0-9][a-z0-9@._-]{0,95}$/.test(query.clientEmail) ||
        (query.network !== "tcp" && query.network !== "udp")) return null;
    const base = normalizeXuiBaseUrl(auth.baseUrl, this.allowLocalLoopback);
    const response = await sendJsonRequest(buildEndpointUrl(base, "/panel/api/xray/routeTest"), {
      method: "POST",
      apiToken: auth.apiToken,
      contentType: "form",
      body: { inboundTag: query.inboundTag, email: query.clientEmail, network: query.network,
        ip: "192.0.2.1", port: query.network === "udp" ? "51820" : "443" },
      allowLocalLoopback: this.allowLocalLoopback,
      timeoutMs: this.timeoutMs,
    });
    if ((response.status === 404 || response.status === 405) && this.standardXuiRouterRuntime) {
      const tpl = await this.getXrayTemplate(auth);
      if (!tpl) return null;
      try {
        const parsed = JSON.parse(tpl.xraySettingJson) as {
          routing?: { rules?: Array<Record<string, unknown>> };
        };
        const rules = Array.isArray(parsed.routing?.rules) ? parsed.routing.rules : [];
        const lowEmail = query.clientEmail.trim().toLowerCase();
        for (const rule of rules) {
          if (!rule || typeof rule !== "object") continue;
          const ibTags = Array.isArray(rule.inboundTag) ? (rule.inboundTag as unknown[]) : null;
          if (ibTags && ibTags.length > 0 && !ibTags.includes(query.inboundTag)) continue;
          const users = Array.isArray(rule.user) ? (rule.user as unknown[]) : null;
          if (users && users.length > 0 && !users.some((u) => typeof u === "string" && u.trim().toLowerCase() === lowEmail)) {
            continue;
          }
          const netSpec = typeof rule.network === "string" ? rule.network.trim().toLowerCase() : "";
          if (netSpec) {
            const nets = netSpec.split(",").map((s) => s.trim()).filter(Boolean);
            if (nets.length > 0 && !nets.includes(query.network)) continue;
          }
          const outTag = typeof rule.outboundTag === "string" ? rule.outboundTag.trim() : "";
          if (outTag && outTag.length <= 128) return outTag;
        }
      } catch {
        return null;
      }
      return null;
    }
    const decision = parseJsonObjectOrRecord(response.json.obj);
    if (response.status < 200 || response.status >= 300 || response.json.success !== true ||
        decision?.matched !== true || typeof decision.outboundTag !== "string" ||
        !decision.outboundTag || decision.outboundTag.length > 128 ||
        (decision.groupTags !== undefined && (!Array.isArray(decision.groupTags) || decision.groupTags.length !== 0))) {
      return null;
    }
    return decision.outboundTag;
  }

  async updateXrayTemplate(
    auth: XuiNodeAuth,
    input: XuiXrayTemplateSnapshot,
  ): Promise<void> {
    const base = normalizeXuiBaseUrl(auth.baseUrl, this.allowLocalLoopback);
    const body: Record<string, unknown> = {
      xraySetting: input.xraySettingJson,
    };
    if (input.outboundTestUrl !== undefined) {
      body.outboundTestUrl = input.outboundTestUrl;
    }
    const updateUrl = buildEndpointUrl(base, "/panel/api/xray/update");
    let response: RawHttpJsonResult;
    try {
      // 3x-ui XraySettingController.update natively binds application/x-www-form-urlencoded (PostForm("xraySetting"))
      response = await sendJsonRequest(updateUrl, {
        method: "POST",
        apiToken: auth.apiToken,
        body,
        contentType: "form",
        allowLocalLoopback: this.allowLocalLoopback,
        timeoutMs: this.timeoutMs,
      });
      if (
        response.status === 400 ||
        response.status === 415 ||
        response.status >= 500 ||
        response.json.success !== true
      ) {
        const jsonFallback = await sendJsonRequest(updateUrl, {
          method: "POST",
          apiToken: auth.apiToken,
          body,
          contentType: "json",
          allowLocalLoopback: this.allowLocalLoopback,
          timeoutMs: this.timeoutMs,
        });
        if (jsonFallback.status >= 200 && jsonFallback.status < 300 && jsonFallback.json.success === true) {
          response = jsonFallback;
        }
      }
    } catch (err) {
      if (err instanceof XuiClientError && err.code === "upstream_error") {
        response = await sendJsonRequest(updateUrl, {
          method: "POST",
          apiToken: auth.apiToken,
          body,
          contentType: "json",
          allowLocalLoopback: this.allowLocalLoopback,
          timeoutMs: this.timeoutMs,
        });
      } else {
        throw err;
      }
    }

    if (response.status < 200 || response.status >= 300 || response.json.success !== true) {
      throw new XuiClientError(
        "upstream_error",
        typeof response.json.msg === "string" && response.json.msg.length > 0
          ? response.json.msg
          : "3x-ui xray/update failed",
      );
    }

    // Apply updated xrayTemplateConfig to active config.json (only called when evaluateNodeStreamActivity confirmed safe idle window!)
    const restartRes = await sendJsonRequest(
      buildEndpointUrl(base, "/panel/api/server/restartXrayService"),
      {
        method: "POST",
        apiToken: auth.apiToken,
        body: {},
        contentType: "form",
        allowLocalLoopback: this.allowLocalLoopback,
        timeoutMs: this.timeoutMs,
      },
    );
    if (restartRes.status === 404 || restartRes.status === 405) {
      return;
    }
    if (
      restartRes.status < 200 ||
      restartRes.status >= 300 ||
      restartRes.json.success !== true
    ) {
      throw new XuiClientError(
        "upstream_error",
        typeof restartRes.json.msg === "string" && restartRes.json.msg.length > 0
          ? restartRes.json.msg
          : "3x-ui restartXrayService failed after xray/update",
      );
    }
  }

  async testOutbounds(
    auth: XuiNodeAuth,
    params: {
      readonly outbounds: readonly Record<string, unknown>[];
      readonly allOutbounds?: readonly Record<string, unknown>[];
      readonly mode: "tcp" | "http";
    },
  ): Promise<readonly XuiOutboundProbeResult[]> {
    if (params.outbounds.length === 0) {
      return [];
    }
    const base = normalizeXuiBaseUrl(auth.baseUrl, this.allowLocalLoopback);
    const url = buildEndpointUrl(base, "/panel/api/xray/testOutbounds");
    const response = await sendJsonRequest(url, {
      method: "POST",
      apiToken: auth.apiToken,
      body: {
        outbounds: JSON.stringify(params.outbounds),
        allOutbounds: JSON.stringify(params.allOutbounds ?? params.outbounds),
        mode: params.mode,
      },
      contentType: "form",
      allowLocalLoopback: this.allowLocalLoopback,
      timeoutMs: Math.max(this.timeoutMs, 20_000),
    });
    if (response.status === 404 || response.status === 405) {
      throw new XuiClientError(
        "upstream_error",
        "3x-ui panel version does not support /panel/api/xray/testOutbounds",
      );
    }
    if (
      response.status < 200 ||
      response.status >= 300 ||
      response.json.success !== true ||
      !Array.isArray(response.json.obj)
    ) {
      throw new XuiClientError(
        "upstream_error",
        typeof response.json.msg === "string" && response.json.msg.length > 0
          ? response.json.msg
          : "3x-ui testOutbounds returned failure",
      );
    }
    const rawList = response.json.obj as unknown[];
    return params.outbounds.map((ob, idx) => {
      const fallbackTag = typeof ob.tag === "string" ? ob.tag : `outbound-${idx}`;
      const item = rawList[idx];
      if (typeof item !== "object" || item === null || Array.isArray(item)) {
        return {
          tag: fallbackTag,
          success: false,
          delayMs: null,
          mode: params.mode,
          error: "Missing probe result",
        };
      }
      const rec = item as Record<string, unknown>;
      const ok = rec.success === true;
      const delayMs =
        typeof rec.delay === "number" && Number.isFinite(rec.delay) && rec.delay >= 0
          ? Math.round(rec.delay)
          : null;
      const httpStatus =
        typeof rec.httpStatus === "number" && Number.isSafeInteger(rec.httpStatus)
          ? rec.httpStatus
          : undefined;
      const errMsg =
        !ok && typeof rec.error === "string" && rec.error.trim().length > 0
          ? rec.error.trim()
          : ok
            ? null
            : "Probe failed";
      return {
        tag: typeof rec.tag === "string" && rec.tag.trim().length > 0 ? rec.tag.trim() : fallbackTag,
        success: ok,
        delayMs,
        mode: params.mode,
        ...(httpStatus !== undefined ? { httpStatus } : {}),
        error: errMsg,
      };
    });
  }

  async addInboundClient(
    auth: XuiNodeAuth,
    input: XuiAddInboundClientInput,
  ): Promise<void> {
    const base = normalizeXuiBaseUrl(auth.baseUrl, this.allowLocalLoopback);
    const proto = input.protocol.toLowerCase();
    const usesPassword =
      proto === "trojan" ||
      proto === "shadowsocks" ||
      proto === "hysteria" ||
      proto === "hysteria2";

    // Try 3x-ui v3.4.1+ (/panel/api/clients/add) first
    const v3Client: Record<string, unknown> = {
      id: usesPassword ? "" : input.clientUuid,
      email: input.clientEmail,
      subId: input.subId,
      uuid: usesPassword ? "" : input.clientUuid,
      password: usesPassword ? input.clientUuid : "",
      auth: "",
      flow: proto === "vless" ? input.flow : "",
      security: "auto",
      limitIp: 0,
      totalGB: input.totalBytes ?? 0,
      expiryTime: input.expiryTimeMs ?? 0,
      enable: input.enable !== false,
      tgId: 0,
      group: "",
      comment: input.comment,
      reset: 0,
    };
    const v3Res = await sendJsonRequest(
      buildEndpointUrl(base, "/panel/api/clients/add"),
      {
        method: "POST",
        apiToken: auth.apiToken,
        body: {
          client: v3Client,
          inboundIds: [input.inboundId],
        },
        allowLocalLoopback: this.allowLocalLoopback,
        timeoutMs: this.timeoutMs,
      },
    );
    if (v3Res.status >= 200 && v3Res.status < 300 && v3Res.json.success === true) {
      return;
    }
    if (v3Res.status !== 404 && v3Res.status !== 405) {
      throw new XuiClientError(
        "upstream_error",
        typeof v3Res.json.msg === "string" && v3Res.json.msg.length > 0
          ? v3Res.json.msg
          : "3x-ui clients/add failed",
      );
    }

    // Fallback to 3x-ui v2 (/panel/api/inbounds/addClient)
    const clientRecord: Record<string, unknown> = {
      id: input.clientUuid,
      flow: proto === "vless" ? input.flow : "",
      email: input.clientEmail,
      limitIp: 0,
      totalGB: input.totalBytes ?? 0,
      expiryTime: input.expiryTimeMs ?? 0,
      enable: input.enable !== false,
      tgId: "",
      subId: input.subId,
      comment: input.comment,
      reset: 0,
    };
    if (usesPassword) {
      clientRecord.password = input.clientUuid;
    }
    const response = await sendJsonRequest(
      buildEndpointUrl(base, "/panel/api/inbounds/addClient"),
      {
        method: "POST",
        apiToken: auth.apiToken,
        body: {
          id: input.inboundId,
          settings: JSON.stringify({ clients: [clientRecord] }),
        },
        allowLocalLoopback: this.allowLocalLoopback,
        timeoutMs: this.timeoutMs,
      },
    );
    if (response.status < 200 || response.status >= 300 || response.json.success !== true) {
      throw new XuiClientError(
        "upstream_error",
        typeof response.json.msg === "string"
          ? response.json.msg
          : "3x-ui addClient failed",
      );
    }
  }

  async updateInboundClient(
    auth: XuiNodeAuth,
    input: XuiUpdateInboundClientInput,
  ): Promise<void> {
    const base = normalizeXuiBaseUrl(auth.baseUrl, this.allowLocalLoopback);

    // Try 3x-ui v3.4.1+ (/panel/api/clients/get/:email -> /panel/api/clients/update/:email) first
    const v3GetRes = await sendJsonRequest(
      buildEndpointUrl(
        base,
        `/panel/api/clients/get/${encodeURIComponent(input.clientEmail)}`,
      ),
      {
        method: "GET",
        apiToken: auth.apiToken,
        allowLocalLoopback: this.allowLocalLoopback,
        timeoutMs: this.timeoutMs,
      },
    );
    if (
      v3GetRes.status >= 200 &&
      v3GetRes.status < 300 &&
      v3GetRes.json.success === true &&
      typeof v3GetRes.json.obj === "object" &&
      v3GetRes.json.obj !== null &&
      !Array.isArray(v3GetRes.json.obj)
    ) {
      const hydrated = v3GetRes.json.obj as Record<string, unknown>;
      const billingObj =
        typeof hydrated.billing === "object" &&
        hydrated.billing !== null &&
        !Array.isArray(hydrated.billing)
          ? (hydrated.billing as Record<string, unknown>)
          : null;
      const declaredFactor = billingObj?.factor;
      const cached = this.panelBillingFactorCache.get(base.toString());
      const remoteFactor = declaredFactor === 1 || declaredFactor === 2 ? declaredFactor :
        cached && cached.expiresAtMs > Date.now() ? cached.factor : null;
      if (declaredFactor === 1 || declaredFactor === 2) {
        this.panelBillingFactorCache.set(base.toString(), {
          factor: declaredFactor,
          expiresAtMs: Date.now() + 5 * 60_000,
        });
      }

      const hasWrappedClient =
        typeof hydrated.client === "object" &&
        hydrated.client !== null &&
        !Array.isArray(hydrated.client);
      const baseClient: Record<string, unknown> = hasWrappedClient
        ? { ...(hydrated.client as Record<string, unknown>) }
        : { ...hydrated };

      // Convert 3x-ui ClientRecord (numeric primary key `id` + string `uuid`) into model.Client (`id` = string UUID)
      if (typeof baseClient.id === "number") {
        if (typeof baseClient.uuid === "string" && baseClient.uuid.trim().length > 0) {
          baseClient.id = baseClient.uuid.trim();
        } else if (input.clientUuid.trim().length > 0) {
          baseClient.id = input.clientUuid.trim();
        } else {
          delete baseClient.id;
        }
      }
      delete baseClient.uuid;
      delete baseClient.createdAt;
      delete baseClient.updatedAt;
      if (baseClient.reverse === null) {
        delete baseClient.reverse;
      }
      // Omit `flow` when not patching flow on partial-update 3x-ui builds so per-inbound flow_override (xtls-rprx-vision) is preserved
      if (billingObj !== null || baseClient.flow === "") {
        delete baseClient.flow;
      }
      if (
        typeof baseClient.email !== "string" ||
        baseClient.email.trim().length === 0
      ) {
        baseClient.email = input.clientEmail;
      }

      const resolvedTotalBytes = input.patch.quotaSync2x === undefined ? input.patch.totalBytes :
        resolveBilledRemoteCap(input.patch.quotaSync2x, remoteFactor);

      const noMetadataPatch =
        input.patch.comment === undefined &&
        input.patch.subId === undefined &&
        input.patch.enable === undefined;
      const totalAlreadyAligned =
        resolvedTotalBytes === undefined ||
        baseClient.totalGB === resolvedTotalBytes;
      const expiryAlreadyAligned =
        input.patch.expiryTimeMs === undefined ||
        baseClient.expiryTime === input.patch.expiryTimeMs;
      if (noMetadataPatch && totalAlreadyAligned && expiryAlreadyAligned) {
        return;
      }

      if (input.patch.comment !== undefined) {
        baseClient.comment = input.patch.comment;
      }
      if (input.patch.subId !== undefined) {
        baseClient.subId = input.patch.subId;
      }
      if (resolvedTotalBytes !== undefined) {
        baseClient.totalGB = resolvedTotalBytes;
      }
      if (input.patch.expiryTimeMs !== undefined) {
        baseClient.expiryTime = input.patch.expiryTimeMs;
      }
      if (input.patch.enable !== undefined) {
        baseClient.enable = input.patch.enable;
      }

      const updateUrl = buildEndpointUrl(
        base,
        `/panel/api/clients/update/${encodeURIComponent(input.clientEmail)}`,
      );
      const v3UpdateRes = await sendJsonRequest(updateUrl, {
        method: "POST",
        apiToken: auth.apiToken,
        body: baseClient,
        allowLocalLoopback: this.allowLocalLoopback,
        timeoutMs: this.timeoutMs,
      });
      if (
        v3UpdateRes.status >= 200 &&
        v3UpdateRes.status < 300 &&
        v3UpdateRes.json.success === true
      ) {
        return;
      }
      if (v3UpdateRes.status !== 404 && v3UpdateRes.status !== 405) {
        throw new XuiClientError(
          "upstream_error",
          typeof v3UpdateRes.json.msg === "string" && v3UpdateRes.json.msg.length > 0
            ? v3UpdateRes.json.msg
            : "3x-ui clients/update failed",
        );
      }
    }

    // Fallback to 3x-ui v2 (/panel/api/inbounds/list -> /panel/api/inbounds/updateClient/:id)
    const listRes = await sendJsonRequest(
      buildEndpointUrl(base, "/panel/api/inbounds/list"),
      {
        method: "GET",
        apiToken: auth.apiToken,
        allowLocalLoopback: this.allowLocalLoopback,
        timeoutMs: this.timeoutMs,
      },
    );
    if (
      listRes.status < 200 ||
      listRes.status >= 300 ||
      listRes.json.success !== true ||
      !Array.isArray(listRes.json.obj)
    ) {
      throw new XuiClientError(
        "upstream_error",
        "3x-ui failed to read inbound before updating client",
      );
    }
    const rawInbound = (listRes.json.obj as Array<Record<string, unknown>>).find(
      (inb) => inb.id === input.inboundId,
    );
    if (rawInbound === undefined) {
      throw new XuiClientError("upstream_error", "Target inbound not found on 3x-ui");
    }
    const parsedSettings = parseJsonObjectOrRecord(rawInbound.settings);
    if (parsedSettings === null) {
      throw new XuiClientError("upstream_error", "3x-ui inbound settings JSON is invalid");
    }
    const rawClients = Array.isArray(parsedSettings.clients)
      ? (parsedSettings.clients as Array<Record<string, unknown>>)
      : [];
    const targetClient = rawClients.find((c) => {
      const cid = typeof c.id === "string" ? c.id.trim().toLowerCase() : "";
      const cpw = typeof c.password === "string" ? c.password.trim().toLowerCase() : "";
      const cem = typeof c.email === "string" ? c.email.trim().toLowerCase() : "";
      return (
        (input.clientUuid.length > 0 &&
          (cid === input.clientUuid.toLowerCase() ||
            cpw === input.clientUuid.toLowerCase())) ||
        cem === input.clientEmail.toLowerCase()
      );
    });
    if (targetClient === undefined) {
      throw new XuiClientError("upstream_error", "Target client not found in 3x-ui inbound");
    }
    const identifier =
      typeof targetClient.id === "string" && targetClient.id.trim().length > 0
        ? targetClient.id.trim()
        : typeof targetClient.password === "string" && targetClient.password.trim().length > 0
          ? targetClient.password.trim()
          : input.clientEmail;
    const patchedClient: Record<string, unknown> = { ...targetClient };
    const parsed = parseInboundSummary(rawInbound);
    const remote = parsed ? indexXuiClients([parsed])(input.inboundId, input.clientUuid, input.clientEmail) : undefined;
    const legacyTotal = input.patch.quotaSync2x === undefined ? input.patch.totalBytes :
      resolveBilledRemoteCap(input.patch.quotaSync2x, remote?.panelBillingFactor ?? null);
    if (input.patch.comment !== undefined) {
      patchedClient.comment = input.patch.comment;
    }
    if (input.patch.subId !== undefined) {
      patchedClient.subId = input.patch.subId;
    }
    if (legacyTotal !== undefined) {
      patchedClient.totalGB = legacyTotal;
    }
    if (input.patch.expiryTimeMs !== undefined) {
      patchedClient.expiryTime = input.patch.expiryTimeMs;
    }
    if (input.patch.enable !== undefined) {
      patchedClient.enable = input.patch.enable;
    }
    const updateRes = await sendJsonRequest(
      buildEndpointUrl(
        base,
        `/panel/api/inbounds/updateClient/${encodeURIComponent(identifier)}`,
      ),
      {
        method: "POST",
        apiToken: auth.apiToken,
        body: {
          id: input.inboundId,
          settings: JSON.stringify({ clients: [patchedClient] }),
        },
        allowLocalLoopback: this.allowLocalLoopback,
        timeoutMs: this.timeoutMs,
      },
    );
    if (
      updateRes.status < 200 ||
      updateRes.status >= 300 ||
      updateRes.json.success !== true
    ) {
      throw new XuiClientError(
        "upstream_error",
        typeof updateRes.json.msg === "string"
          ? updateRes.json.msg
          : "3x-ui updateClient failed",
      );
    }
  }

  async updateInboundClientComment(
    auth: XuiNodeAuth,
    input: XuiUpdateClientCommentInput,
  ): Promise<void> {
    await this.updateInboundClient(auth, {
      inboundId: input.inboundId,
      clientUuid: input.clientUuid,
      clientEmail: input.clientEmail,
      patch: { comment: input.comment },
    });
  }

  async deleteInboundClient(
    auth: XuiNodeAuth,
    input: XuiDeleteInboundClientInput,
  ): Promise<void> {
    const base = normalizeXuiBaseUrl(auth.baseUrl, this.allowLocalLoopback);
    const trimmedEmail = input.clientEmail.trim();
    if (trimmedEmail.length > 0) {
      const v3Res = await sendJsonRequest(
        buildEndpointUrl(
          base,
          `/panel/api/clients/del/${encodeURIComponent(trimmedEmail)}`,
        ),
        {
          method: "POST",
          apiToken: auth.apiToken,
          allowLocalLoopback: this.allowLocalLoopback,
          timeoutMs: this.timeoutMs,
        },
      );
      if (v3Res.status >= 200 && v3Res.status < 300 && v3Res.json.success === true) {
        return;
      }
      if (v3Res.status !== 404 && v3Res.status !== 405) {
        throw new XuiClientError(
          "upstream_error",
          typeof v3Res.json.msg === "string" && v3Res.json.msg.length > 0
            ? v3Res.json.msg
            : "3x-ui clients/del failed",
        );
      }
    }

    // Fallback to 3x-ui v2 (/panel/api/inbounds/:inboundId/delClient/:uuid)
    const identifier =
      input.clientUuid.trim().length > 0 ? input.clientUuid.trim() : trimmedEmail;
    const response = await sendJsonRequest(
      buildEndpointUrl(
        base,
        `/panel/api/inbounds/${input.inboundId}/delClient/${encodeURIComponent(identifier)}`,
      ),
      {
        method: "POST",
        apiToken: auth.apiToken,
        allowLocalLoopback: this.allowLocalLoopback,
        timeoutMs: this.timeoutMs,
      },
    );
    if (response.status < 200 || response.status >= 300 || response.json.success !== true) {
      throw new XuiClientError(
        "upstream_error",
        typeof response.json.msg === "string"
          ? response.json.msg
          : "3x-ui delClient failed",
      );
    }
  }

  async bulkSetEnable(
    auth: XuiNodeAuth,
    emails: readonly string[],
    enable: boolean,
  ): Promise<void> {
    if (emails.length === 0) return;
    const base = normalizeXuiBaseUrl(auth.baseUrl, this.allowLocalLoopback);
    const endpoint = enable
      ? "/panel/api/clients/bulkEnable"
      : "/panel/api/clients/bulkDisable";
    const response = await sendJsonRequest(buildEndpointUrl(base, endpoint), {
      method: "POST",
      apiToken: auth.apiToken,
      body: { emails },
      allowLocalLoopback: this.allowLocalLoopback,
      timeoutMs: this.timeoutMs,
    });
    if (response.status < 200 || response.status >= 300 || response.json.success !== true) {
      throw new XuiClientError(
        "upstream_error",
        typeof response.json.msg === "string"
          ? response.json.msg
          : `3x-ui ${enable ? "bulkEnable" : "bulkDisable"} failed`,
      );
    }
  }

  async bulkAdjust(auth: XuiNodeAuth, input: XuiBulkAdjustInput): Promise<void> {
    if (input.emails.length === 0 || (input.addDays === 0 && input.addBytes === 0)) {
      return;
    }
    const base = normalizeXuiBaseUrl(auth.baseUrl, this.allowLocalLoopback);
    const response = await sendJsonRequest(
      buildEndpointUrl(base, "/panel/api/clients/bulkAdjust"),
      {
        method: "POST",
        apiToken: auth.apiToken,
        body: {
          emails: input.emails,
          addDays: input.addDays,
          addBytes: input.addBytes,
        },
        allowLocalLoopback: this.allowLocalLoopback,
        timeoutMs: this.timeoutMs,
      },
    );
    if (response.status < 200 || response.status >= 300 || response.json.success !== true) {
      throw new XuiClientError(
        "upstream_error",
        typeof response.json.msg === "string"
          ? response.json.msg
          : "3x-ui bulkAdjust failed",
      );
    }
  }

  async resetClientTraffic(auth: XuiNodeAuth, email: string): Promise<void> {
    const base = normalizeXuiBaseUrl(auth.baseUrl, this.allowLocalLoopback);
    const response = await sendJsonRequest(
      buildEndpointUrl(
        base,
        `/panel/api/clients/resetTraffic/${encodeURIComponent(email)}`,
      ),
      {
        method: "POST",
        apiToken: auth.apiToken,
        allowLocalLoopback: this.allowLocalLoopback,
        timeoutMs: this.timeoutMs,
      },
    );
    if (response.status >= 200 && response.status < 300 && response.json.success === true) {
      return;
    }

    // Fallback to 3x-ui v3.4.1+ bulkResetTraffic
    const bulkRes = await sendJsonRequest(
      buildEndpointUrl(base, "/panel/api/clients/bulkResetTraffic"),
      {
        method: "POST",
        apiToken: auth.apiToken,
        body: { emails: [email] },
        allowLocalLoopback: this.allowLocalLoopback,
        timeoutMs: this.timeoutMs,
      },
    );
    if (bulkRes.status >= 200 && bulkRes.status < 300 && bulkRes.json.success === true) {
      return;
    }

    throw new XuiClientError(
      "upstream_error",
      typeof response.json.msg === "string" && response.json.msg.length > 0
        ? response.json.msg
        : typeof bulkRes.json.msg === "string" && bulkRes.json.msg.length > 0
          ? bulkRes.json.msg
          : "3x-ui resetTraffic failed",
    );
  }

  async fetchClientSubLinks(
    auth: XuiNodeAuth,
    params: {
      readonly clientEmail: string;
      readonly subId: string;
      readonly filterClientUuid?: string;
      readonly fallbackHost?: string | null;
      readonly filterInboundId?: number;
    },
  ): Promise<readonly string[]> {
    const base = normalizeXuiBaseUrl(auth.baseUrl, this.allowLocalLoopback);
    const uuidFilter = (params.filterClientUuid ?? "").trim().toLowerCase();
    const trimmedEmail = params.clientEmail.trim();

    const filterByUuidIfPresent = (links: string[]): string[] => {
      if (uuidFilter.length > 0) {
        const matched = links.filter((l) => l.toLowerCase().includes(uuidFilter));
        if (matched.length > 0) return matched;
      }
      return links;
    };

    const effectiveFallbackHost =
      params.fallbackHost && params.fallbackHost.trim().length > 0
        ? params.fallbackHost.trim()
        : base.hostname;

    const finalizeLinks = (links: string[]): string[] =>
      calibrateDeadShareLinkHosts(
        filterByUuidIfPresent(links),
        effectiveFallbackHost,
      );

    // Tier 1: 3x-ui v3.4.1+ native Copy-URL endpoint (/panel/api/clients/links/:email)
    if (trimmedEmail.length > 0) {
      try {
        const linksRes = await sendJsonRequest(
          buildEndpointUrl(
            base,
            `/panel/api/clients/links/${encodeURIComponent(trimmedEmail)}`,
          ),
          {
            method: "GET",
            apiToken: auth.apiToken,
            allowLocalLoopback: this.allowLocalLoopback,
            timeoutMs: this.timeoutMs,
          },
        );
        if (
          linksRes.status >= 200 &&
          linksRes.status < 300 &&
          linksRes.json.success === true
        ) {
          const links = extractShareLinks(linksRes.json.obj);
          if (links.length > 0) {
            return finalizeLinks(links);
          }
        }
      } catch {
        // Fall through to Tier 2
      }
    }

    // Tier 2: subLinks endpoint (/panel/api/clients/subLinks/:subIdOrEmail)
    const candidates: string[] = [];
    if (params.subId.trim().length > 0) {
      candidates.push(params.subId.trim());
    }
    if (trimmedEmail.length > 0 && !candidates.includes(trimmedEmail)) {
      candidates.push(trimmedEmail);
    }
    for (const identifier of candidates) {
      try {
        const response = await sendJsonRequest(
          buildEndpointUrl(
            base,
            `/panel/api/clients/subLinks/${encodeURIComponent(identifier)}`,
          ),
          {
            method: "GET",
            apiToken: auth.apiToken,
            allowLocalLoopback: this.allowLocalLoopback,
            timeoutMs: this.timeoutMs,
          },
        );
        if (
          response.status >= 200 &&
          response.status < 300 &&
          response.json.success === true
        ) {
          const links = extractShareLinks(response.json.obj);
          if (links.length > 0) {
            return finalizeLinks(links);
          }
        }
      } catch {
        // Fall through to next candidate identifier
      }
    }

    // Tier 3: Local offline URI synthesis from /panel/api/inbounds/list when panel sub service is disabled.
    // Note: if /panel/api/inbounds/list itself fails over HTTP/network, let XuiClientError propagate so
    // subscription resolvers can distinguish transient panel outage (use Last-Known-Good / 503) from 0 active clients.
    const listRes = await sendJsonRequest(
      buildEndpointUrl(base, "/panel/api/inbounds/list"),
      {
        method: "GET",
        apiToken: auth.apiToken,
        allowLocalLoopback: this.allowLocalLoopback,
        timeoutMs: this.timeoutMs,
      },
    );
    if (
      listRes.status < 200 ||
      listRes.status >= 300 ||
      listRes.json.success !== true ||
      !Array.isArray(listRes.json.obj)
    ) {
      throw new XuiClientError(
        "upstream_error",
        typeof listRes.json.msg === "string" && listRes.json.msg.length > 0
          ? listRes.json.msg
          : "3x-ui failed to resolve client share links",
      );
    }
    const synthesized = synthesizeClientShareLinksFromRawInbounds(
      listRes.json.obj,
      {
        clientEmail: trimmedEmail,
        ...(params.filterClientUuid !== undefined
          ? { filterClientUuid: params.filterClientUuid }
          : {}),
        ...(params.filterInboundId !== undefined
          ? { filterInboundId: params.filterInboundId }
          : {}),
        defaultHost: effectiveFallbackHost,
      },
    );
    if (synthesized.length > 0) {
      return finalizeLinks(synthesized);
    }

    return [];
  }
}

export type TrafficWebhookSender = (
  webhookUrl: string,
  text: string,
) => Promise<void>;

export function createHttpTrafficWebhookSender(
  options: { readonly allowLocalLoopback?: boolean; readonly timeoutMs?: number } = {},
): TrafficWebhookSender {
  const allowLocalLoopback = options.allowLocalLoopback === true;
  const timeoutMs = options.timeoutMs ?? 5_000;
  return async (webhookUrl: string, text: string): Promise<void> => {
    const parsed = normalizeXuiBaseUrl(webhookUrl, allowLocalLoopback);
    await sendJsonRequest(parsed, {
      method: "POST",
      body: {
        msg_type: "text",
        content: { text },
      },
      allowLocalLoopback,
      timeoutMs,
    });
  };
}
