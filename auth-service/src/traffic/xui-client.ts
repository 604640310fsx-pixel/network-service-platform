import { createHash } from "node:crypto";
import { lookup as dnsLookup, type LookupAddress } from "node:dns";
import { request as httpRequest, type IncomingMessage } from "node:http";
import { request as httpsRequest } from "node:https";
import { isIP } from "node:net";

import { isBlockedAddress } from "../subscription/userinfo.js";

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
  readonly totalBytes: number;
  readonly expiryTimeMs: number;
  readonly resetDays: number;
}

export interface XuiInboundSummary {
  readonly id: number;
  readonly port: number;
  readonly protocol: string;
  readonly remark: string;
  readonly enabled: boolean;
  readonly defaultFlow: string;
  readonly requiresRoutingConfirm: boolean;
  readonly clients: readonly XuiRemoteClient[];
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

export interface XuiClient {
  testConnection(auth: XuiNodeAuth): Promise<XuiConnectionTestResult>;
  listInbounds(auth: XuiNodeAuth): Promise<readonly XuiInboundSummary[]>;
  getPanelBillingFactor?(
    auth: XuiNodeAuth,
    probeClientEmail?: string,
  ): Promise<number>;
  getXrayTemplate?(auth: XuiNodeAuth): Promise<XuiXrayTemplateSnapshot | null>;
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
    }
  >();

  if (Array.isArray(inbound.clientStats)) {
    for (const statEntry of inbound.clientStats) {
      if (typeof statEntry !== "object" || statEntry === null) continue;
      const stat = statEntry as Record<string, unknown>;
      if (typeof stat.email !== "string" || stat.email.trim().length === 0) continue;
      statsByEmail.set(stat.email.trim(), {
        enable: stat.enable !== false,
        up: nonNegativeSafeInt(stat.up),
        down: nonNegativeSafeInt(stat.down),
        total: nonNegativeSafeInt(stat.total),
        expiryTime: typeof stat.expiryTime === "number" && Number.isFinite(stat.expiryTime) ? Math.trunc(stat.expiryTime) : 0,
        reset: nonNegativeSafeInt(stat.reset),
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
      const stat = statsByEmail.get(email);
      const settingsTotal = nonNegativeSafeInt(c.totalGB);
      const settingsExpiry =
        typeof c.expiryTime === "number" && Number.isFinite(c.expiryTime)
          ? Math.trunc(c.expiryTime)
          : 0;
      const clientEnabled =
        c.enable !== false && (stat === undefined || stat.enable !== false);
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

  let defaultFlow = detectedClientFlow ?? "";
  if (defaultFlow === "" && protocol.toLowerCase() === "vless") {
    const ss = parseJsonObjectOrRecord(inbound.streamSettings);
    if (ss !== null) {
      const net = typeof ss.network === "string" ? ss.network.toLowerCase() : "";
      const sec = typeof ss.security === "string" ? ss.security.toLowerCase() : "";
      if ((net === "tcp" || net === "raw") && (sec === "reality" || sec === "tls")) {
        defaultFlow = "xtls-rprx-vision";
      }
    }
  }

  return {
    id,
    port,
    protocol,
    remark,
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

function stripPort443UserFromRules(
  rules: readonly unknown[],
  clientEmail: string,
): Array<Record<string, unknown>> {
  const emailLower = clientEmail.trim().toLowerCase();
  const port443Tags = new Set(["inbound-443", "in-443-tcp", "in-443-udp", "in-443"]);
  const nextRules: Array<Record<string, unknown>> = [];

  for (const rawRule of rules) {
    if (typeof rawRule !== "object" || rawRule === null || Array.isArray(rawRule)) {
      continue;
    }
    const rule = { ...(rawRule as Record<string, unknown>) };
    if (Array.isArray(rule.user) && rule.user.length > 0) {
      const appliesTo443 =
        !Array.isArray(rule.inboundTag) ||
        rule.inboundTag.length === 0 ||
        rule.inboundTag.some(
          (t) => typeof t === "string" && port443Tags.has(t.trim().toLowerCase()),
        );
      if (appliesTo443) {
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

function isPort443CatchAllBlackholeRule(
  rule: Record<string, unknown>,
  blackholeTagsLower: ReadonlySet<string>,
): boolean {
  if (isDestinationSpecificRule(rule)) return false;
  if (Array.isArray(rule.user) && rule.user.length > 0) return false;
  const outTag = typeof rule.outboundTag === "string" ? rule.outboundTag.trim().toLowerCase() : "";
  if (!blackholeTagsLower.has(outTag)) return false;
  if (!Array.isArray(rule.inboundTag) || rule.inboundTag.length === 0) return false;
  return rule.inboundTag.some((t) => {
    const norm = typeof t === "string" ? t.trim().toLowerCase() : "";
    return norm === "inbound-443" || norm === "in-443-tcp";
  });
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

export function hasPort443CatchAllBlackhole(xraySettingJson: string): boolean {
  try {
    const parsed = JSON.parse(xraySettingJson) as Record<string, unknown>;
    const classified = classifyXrayOutbounds(parsed.outbounds);
    if (classified.blackholeTagsLower.size === 0) return false;
    const routingObj =
      typeof parsed.routing === "object" && parsed.routing !== null && !Array.isArray(parsed.routing)
        ? (parsed.routing as Record<string, unknown>)
        : null;
    const rules = Array.isArray(routingObj?.rules) ? routingObj.rules : [];
    return rules.some(
      (r) =>
        typeof r === "object" &&
        r !== null &&
        !Array.isArray(r) &&
        isPort443CatchAllBlackholeRule(r as Record<string, unknown>, classified.blackholeTagsLower),
    );
  } catch {
    return false;
  }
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
  routingObj.rules = stripPort443UserFromRules(rawRules, clientEmail);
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

  const classified = classifyXrayOutbounds(parsed.outbounds);
  const desiredKeyLower = input.exitKey.trim().toLowerCase();
  const targetGroup = classified.exitGroups.find(
    (g) => g.exitKey.toLowerCase() === desiredKeyLower,
  );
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
  if (wantsWgCarrier && targetGroup.liveTag !== null) {
    useWgCarrierPair = true;
    chosenOutboundTag = targetGroup.liveTag;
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

  const routingObj: Record<string, unknown> =
    typeof parsed.routing === "object" && parsed.routing !== null && !Array.isArray(parsed.routing)
      ? { ...(parsed.routing as Record<string, unknown>) }
      : { domainStrategy: "AsIs", rules: [] };
  const cleanedRules = stripPort443UserFromRules(
    Array.isArray(routingObj.rules) ? routingObj.rules : [],
    input.clientEmail,
  );

  const inboundTags = ["inbound-443", "in-443-tcp"];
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
        {
          type: "field",
          network: "tcp,udp",
          user: [trimmedEmail],
          inboundTag: inboundTags,
          outboundTag: chosenOutboundTag,
        },
      ];

  const catchAllIdx = cleanedRules.findIndex((r) =>
    isPort443CatchAllBlackholeRule(r, classified.blackholeTagsLower),
  );

  if (useWgCarrierPair) {
    // Soft-router WG carrier uses freedom redirect for local 127.0.0.1:51820 encapsulated packets,
    // so place it above the 127.0.0.0/8 private-IP block rule (and always above :443 catch-all).
    const privateBlockIdx = cleanedRules.findIndex((r) =>
      isPrivateIpDestinationBlockRule(r, classified.blackholeTagsLower),
    );
    const insertIdx =
      privateBlockIdx >= 0 && (catchAllIdx < 0 || privateBlockIdx < catchAllIdx)
        ? privateBlockIdx
        : catchAllIdx >= 0
          ? catchAllIdx
          : cleanedRules.length;
    cleanedRules.splice(insertIdx, 0, ...newRules);
  } else if (catchAllIdx >= 0) {
    cleanedRules.splice(catchAllIdx, 0, ...newRules);
  } else {
    cleanedRules.push(...newRules);
    if (classified.blackholeTagsLower.size > 0) {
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

function unwrapXrayTemplateResponseObj(rawObj: unknown): XuiXrayTemplateSnapshot | null {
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
  private readonly allowLocalLoopback: boolean;
  private readonly timeoutMs: number;
  private readonly panelBillingFactorCache = new Map<
    string,
    { readonly factor: number; readonly expiresAtMs: number }
  >();

  constructor(options: HttpXuiClientOptions = {}) {
    this.allowLocalLoopback = options.allowLocalLoopback === true;
    this.timeoutMs = options.timeoutMs ?? XUI_REQUEST_TIMEOUT_MS;
  }

  async getPanelBillingFactor(
    auth: XuiNodeAuth,
    probeClientEmail?: string,
  ): Promise<number> {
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
        return 1;
      }
    }
    if (email.length === 0) {
      return 1;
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
        const factor =
          billing !== null &&
          typeof billing.factor === "number" &&
          Number.isFinite(billing.factor) &&
          billing.factor >= 1
            ? billing.factor
            : 1;
        this.panelBillingFactorCache.set(cacheKey, {
          factor,
          expiresAtMs: Date.now() + 5 * 60_000,
        });
        return factor;
      }
    } catch {
      // Older 3x-ui without /panel/api/clients/get/:email uses 1X raw client caps
    }
    return 1;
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
    const rawList = Array.isArray(response.json.obj) ? response.json.obj : [];
    const summaries: XuiInboundSummary[] = [];
    for (const entry of rawList) {
      const parsed = parseInboundSummary(entry);
      if (parsed !== null) {
        summaries.push(parsed);
      }
    }
    return summaries;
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
    return unwrapXrayTemplateResponseObj(response.json.obj);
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
      enable: true,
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
      enable: true,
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
      const remoteFactor =
        billingObj !== null &&
        typeof billingObj.factor === "number" &&
        Number.isFinite(billingObj.factor) &&
        billingObj.factor >= 1
          ? billingObj.factor
          : 1;
      if (billingObj !== null) {
        this.panelBillingFactorCache.set(base.toString(), {
          factor: remoteFactor,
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

      const resolvedTotalBytes =
        input.patch.quotaSync2x !== undefined
          ? input.patch.quotaSync2x.unlimited
            ? 0
            : Math.round(
                input.patch.quotaSync2x.rawUsedBytes * remoteFactor +
                  Math.ceil(
                    (input.patch.quotaSync2x.remaining2xBytes /
                      input.patch.quotaSync2x.nodeMultiplier) *
                      remoteFactor,
                  ),
              )
          : input.patch.totalBytes;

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
    if (input.patch.comment !== undefined) {
      patchedClient.comment = input.patch.comment;
    }
    if (input.patch.subId !== undefined) {
      patchedClient.subId = input.patch.subId;
    }
    if (input.patch.totalBytes !== undefined) {
      patchedClient.totalGB = input.patch.totalBytes;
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
