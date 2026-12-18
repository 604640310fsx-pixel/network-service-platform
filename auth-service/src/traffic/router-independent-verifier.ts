import { createHash, randomBytes } from "node:crypto";
import { lookup as dnsLookup, type LookupAddress } from "node:dns";
import { closeSync, constants, fstatSync, lstatSync, openSync, readFileSync, realpathSync } from "node:fs";
import { request as httpRequest, type IncomingMessage } from "node:http";
import { request as httpsRequest } from "node:https";
import { isAbsolute, join } from "node:path";
import type { DatabaseConnection } from "../db.js";
import { isBlockedAddress } from "../subscription/userinfo.js";
import type { LocalIndependentTrialChecks, ReadLocalIndependentTrialChecks } from "./router-local-trial-runtime.js";
import type { RouterOnboardingScope } from "./router-onboarding.js";
import { canonicalRouterIp } from "./router-slot-leases.js";
import {
  normalizeXuiBaseUrl,
  XUI_MAX_RESPONSE_BYTES,
  XUI_REQUEST_TIMEOUT_MS,
  XuiClientError,
  type XuiClient,
  type XuiNodeAuth,
} from "./xui-client.js";

const CRED_NAME_RE = /^[a-zA-Z0-9._-]{2,96}$/;
const HEX_32_RE = /^[a-f0-9]{32}$/;
const HEX_64_RE = /^[a-f0-9]{64}$/;
const PATH_RE = /^\/[a-zA-Z0-9/_-]{1,128}$/;

export interface TrustedPathVerifierConfig {
  readonly mode: "relay_panel_api" | "external_verifier_http";
  readonly scope: string;
  readonly endpointPath: string;
  readonly allowLocalLoopback: boolean;
  readonly timeoutMs: number;
  readonly maxObservationAgeMs: number;
  readonly verifierBaseUrl?: string;
  readonly apiToken?: string;
  readonly caPem?: string;
}

export interface TrustedIndependentReceiverConfig {
  readonly receiverBaseUrl: string;
  readonly queryPath: string;
  readonly apiToken: string;
  readonly allowLocalLoopback: boolean;
  readonly timeoutMs: number;
  readonly maxHealthAgeMs: number;
  readonly caPem?: string;
  readonly clientCertPem?: string;
  readonly clientKeyPem?: string;
}

function sha256Hex(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

function readSealedFile(directory: string, filename: string, maxBytes: number): string {
  if (!isAbsolute(directory) || realpathSync(directory) !== directory) {
    throw new Error("Trusted verifier credential directory must be canonical absolute path");
  }
  const owner = process.getuid?.();
  const parent = lstatSync(directory);
  if (!parent.isDirectory() || parent.uid !== owner || (parent.mode & 0o777) !== 0o700) {
    throw new Error("Trusted verifier credential directory permissions invalid");
  }
  if (!CRED_NAME_RE.test(filename)) {
    throw new Error("Trusted verifier credential filename invalid");
  }
  const fd = openSync(
    join(directory, filename),
    constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
  );
  try {
    const info = fstatSync(fd);
    if (
      !info.isFile() ||
      info.uid !== owner ||
      info.nlink !== 1 ||
      (info.mode & 0o777) !== 0o600 ||
      info.size < 1 ||
      info.size > maxBytes
    ) {
      throw new Error("Trusted verifier credential file permissions or size invalid");
    }
    return readFileSync(fd, "utf8");
  } finally {
    closeSync(fd);
  }
}

function resolveOptionalSealedRef(
  obj: Record<string, unknown>,
  refField: string,
  inlineField: string,
  directory: string | undefined,
  maxBytes: number,
): string | undefined {
  const ref = obj[refField];
  if (typeof ref === "string" && ref.length > 0) {
    if (!directory) {
      throw new Error(`Credential directory required for ${refField}`);
    }
    return readSealedFile(directory, ref, maxBytes);
  }
  const inline = obj[inlineField];
  if (typeof inline === "string" && inline.trim().length > 0) {
    return inline;
  }
  return undefined;
}

export function validateTrustedPathVerifierConfig(
  raw: unknown,
  credentialDirectory?: string,
): TrustedPathVerifierConfig {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new Error("Trusted path verifier config must be an object");
  }
  const obj = raw as Record<string, unknown>;
  const mode = obj.mode;
  if (mode !== "relay_panel_api" && mode !== "external_verifier_http") {
    throw new Error("Trusted path verifier mode must be relay_panel_api or external_verifier_http");
  }
  let scope = "router_path_verify_v1";
  if (obj.scope !== undefined) {
    if (typeof obj.scope !== "string" || !CRED_NAME_RE.test(obj.scope.trim())) {
      throw new Error("Trusted path verifier scope invalid");
    }
    scope = obj.scope.trim();
  }
  const allowLocalLoopback = obj.allowLocalLoopback === true;
  const defaultPath = mode === "relay_panel_api" ? "/panel/api/router-path-verify" : "/api/v1/router-path-verify";
  const endpointPath =
    typeof obj.endpointPath === "string" && obj.endpointPath.trim().length > 0
      ? obj.endpointPath.trim()
      : defaultPath;
  if (!PATH_RE.test(endpointPath)) {
    throw new Error("Trusted path verifier endpointPath invalid");
  }
  if (mode === "relay_panel_api" && !endpointPath.startsWith("/panel/api/")) {
    throw new Error("relay_panel_api endpointPath must start with /panel/api/");
  }
  const timeoutMs =
    typeof obj.timeoutMs === "number" &&
    Number.isSafeInteger(obj.timeoutMs) &&
    obj.timeoutMs >= 1_000 &&
    obj.timeoutMs <= 60_000
      ? obj.timeoutMs
      : XUI_REQUEST_TIMEOUT_MS;
  const maxObservationAgeMs =
    typeof obj.maxObservationAgeMs === "number" &&
    Number.isSafeInteger(obj.maxObservationAgeMs) &&
    obj.maxObservationAgeMs >= 1_000 &&
    obj.maxObservationAgeMs <= 120_000
      ? obj.maxObservationAgeMs
      : 30_000;

  let verifierBaseUrl: string | undefined;
  let apiToken: string | undefined;
  if (mode === "external_verifier_http") {
    if (typeof obj.verifierBaseUrl !== "string") {
      throw new Error("external_verifier_http requires verifierBaseUrl");
    }
    verifierBaseUrl = normalizeXuiBaseUrl(obj.verifierBaseUrl, allowLocalLoopback).toString();
    const resolvedToken = resolveOptionalSealedRef(obj, "apiTokenRef", "apiToken", credentialDirectory, 1024)?.trim();
    if (!resolvedToken || resolvedToken.length < 8 || resolvedToken.length > 512 || /\s/.test(resolvedToken)) {
      throw new Error("external_verifier_http requires valid apiToken");
    }
    apiToken = resolvedToken;
  }
  const caPem = resolveOptionalSealedRef(obj, "caPemRef", "caPem", credentialDirectory, 32_768);

  return Object.freeze({
    mode,
    scope,
    endpointPath,
    allowLocalLoopback,
    timeoutMs,
    maxObservationAgeMs,
    ...(verifierBaseUrl !== undefined ? { verifierBaseUrl } : {}),
    ...(apiToken !== undefined ? { apiToken } : {}),
    ...(caPem !== undefined ? { caPem } : {}),
  });
}

export function loadTrustedPathVerifierConfig(
  directory: string | undefined,
  filename = "router_path_verifier",
): TrustedPathVerifierConfig {
  if (!directory) {
    throw new Error("Private credential directory required for router path verifier");
  }
  const text = readSealedFile(directory, filename, 32_768);
  return validateTrustedPathVerifierConfig(JSON.parse(text), directory);
}

export function validateTrustedIndependentReceiverConfig(
  raw: unknown,
  credentialDirectory?: string,
): TrustedIndependentReceiverConfig {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new Error("Trusted independent receiver config must be an object");
  }
  const obj = raw as Record<string, unknown>;
  const allowLocalLoopback = obj.allowLocalLoopback === true;
  if (typeof obj.receiverBaseUrl !== "string") {
    throw new Error("Trusted independent receiver requires receiverBaseUrl");
  }
  const receiverBaseUrl = normalizeXuiBaseUrl(obj.receiverBaseUrl, allowLocalLoopback).toString();
  const queryPath =
    typeof obj.queryPath === "string" && obj.queryPath.trim().length > 0
      ? obj.queryPath.trim()
      : "/api/v1/trial-witnesses/query";
  if (!PATH_RE.test(queryPath)) {
    throw new Error("Trusted independent receiver queryPath invalid");
  }
  const apiToken = resolveOptionalSealedRef(obj, "apiTokenRef", "apiToken", credentialDirectory, 1024)?.trim();
  if (!apiToken || apiToken.length < 8 || apiToken.length > 512 || /\s/.test(apiToken)) {
    throw new Error("Trusted independent receiver requires valid apiToken");
  }
  const timeoutMs =
    typeof obj.timeoutMs === "number" &&
    Number.isSafeInteger(obj.timeoutMs) &&
    obj.timeoutMs >= 1_000 &&
    obj.timeoutMs <= 30_000
      ? obj.timeoutMs
      : 10_000;
  const maxHealthAgeMs =
    typeof obj.maxHealthAgeMs === "number" &&
    Number.isSafeInteger(obj.maxHealthAgeMs) &&
    obj.maxHealthAgeMs >= 1_000 &&
    obj.maxHealthAgeMs <= 120_000
      ? obj.maxHealthAgeMs
      : 30_000;
  const caPem = resolveOptionalSealedRef(obj, "caPemRef", "caPem", credentialDirectory, 32_768);
  const clientCertPem = resolveOptionalSealedRef(obj, "clientCertPemRef", "clientCertPem", credentialDirectory, 32_768);
  const clientKeyPem = resolveOptionalSealedRef(obj, "clientKeyPemRef", "clientKeyPem", credentialDirectory, 32_768);
  if ((clientCertPem === undefined) !== (clientKeyPem === undefined)) {
    throw new Error("Independent receiver clientCertPem and clientKeyPem must both be present");
  }
  return Object.freeze({
    receiverBaseUrl,
    queryPath,
    apiToken,
    allowLocalLoopback,
    timeoutMs,
    maxHealthAgeMs,
    ...(caPem !== undefined ? { caPem } : {}),
    ...(clientCertPem !== undefined ? { clientCertPem } : {}),
    ...(clientKeyPem !== undefined ? { clientKeyPem } : {}),
  });
}

export function loadTrustedIndependentReceiverConfig(
  directory: string | undefined,
  filename = "router_independent_receiver",
): TrustedIndependentReceiverConfig {
  if (!directory) {
    throw new Error("Private credential directory required for independent trial receiver");
  }
  const text = readSealedFile(directory, filename, 32_768);
  return validateTrustedIndependentReceiverConfig(JSON.parse(text), directory);
}

function joinEndpoint(base: URL, relativePath: string): URL {
  const normalizedBase = base.pathname === "/" ? "" : base.pathname.replace(/\/+$/, "");
  const suffix = relativePath.startsWith("/") ? relativePath : `/${relativePath}`;
  const target = new URL(base.toString());
  target.pathname = `${normalizedBase}${suffix}`;
  return target;
}

function isLoopbackIp(address: string): boolean {
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(address);
  const candidate = mapped?.[1] ?? address;
  return candidate === "::1" || candidate === "127.0.0.1" || candidate.startsWith("127.");
}

function createVerifierGuardedLookup(allowLocalLoopback: boolean) {
  return function guardedLookup(
    hostname: string,
    options: object,
    callback: (err: NodeJS.ErrnoException | null, address: string | LookupAddress[], family?: number) => void,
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
          if (allowLocalLoopback && isLoopbackIp(entry.address)) {
            return false;
          }
          return isBlockedAddress(entry.address);
        });
      if (disallowed) {
        const blocked: NodeJS.ErrnoException = new Error("Verifier target address blocked by SSRF guard");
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

async function postSealedJson(
  url: URL,
  options: {
    readonly apiToken: string;
    readonly body: unknown;
    readonly timeoutMs: number;
    readonly allowLocalLoopback: boolean;
    readonly caPem?: string;
    readonly clientCertPem?: string;
    readonly clientKeyPem?: string;
  },
): Promise<{ readonly status: number; readonly json: Record<string, unknown> }> {
  const payload = Buffer.from(JSON.stringify(options.body), "utf8");
  const headers: Record<string, string> = {
    Accept: "application/json",
    "Content-Type": "application/json",
    "Content-Length": String(payload.byteLength),
    Authorization: `Bearer ${options.apiToken}`,
    "User-Agent": "nsp-auth-verifier/1.0",
  };
  const lookup = createVerifierGuardedLookup(options.allowLocalLoopback);
  const signal = AbortSignal.timeout(options.timeoutMs);

  return new Promise((resolve, reject) => {
    const req =
      url.protocol === "https:"
        ? httpsRequest(url, {
            method: "POST",
            headers,
            lookup: lookup as never,
            signal,
            ...(options.caPem !== undefined ? { ca: options.caPem } : {}),
            ...(options.clientCertPem !== undefined ? { cert: options.clientCertPem } : {}),
            ...(options.clientKeyPem !== undefined ? { key: options.clientKeyPem } : {}),
          })
        : httpRequest(url, {
            method: "POST",
            headers,
            lookup: lookup as never,
            signal,
          });

    req.once("response", (res: IncomingMessage) => {
      const status = res.statusCode ?? 0;
      if (status >= 300 && status < 400) {
        res.destroy();
        reject(new XuiClientError("upstream_error", "Verifier redirects are not permitted"));
        return;
      }
      const chunks: Buffer[] = [];
      let total = 0;
      res.on("data", (chunk: Buffer) => {
        total += chunk.byteLength;
        if (total > XUI_MAX_RESPONSE_BYTES) {
          res.destroy();
          reject(new XuiClientError("upstream_error", "Verifier response exceeded size cap"));
          return;
        }
        chunks.push(chunk);
      });
      res.once("error", (err) => reject(new XuiClientError("network_error", err.message)));
      res.once("end", () => {
        if (status === 401 || status === 403) {
          reject(new XuiClientError("unauthorized", "Verifier rejected API token"));
          return;
        }
        try {
          const parsed: unknown = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
          if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
            reject(new XuiClientError("upstream_error", "Verifier JSON envelope invalid"));
            return;
          }
          resolve({ status, json: parsed as Record<string, unknown> });
        } catch {
          reject(new XuiClientError("upstream_error", `Verifier returned non-JSON (HTTP ${status})`));
        }
      });
    });

    req.once("error", (err) => reject(new XuiClientError("network_error", err.message)));
    req.write(payload);
    req.end();
  });
}

function parseVerifierWitnessObject(
  response: { readonly status: number; readonly json: Record<string, unknown> },
  expectedTag: string,
  expectedNonceSha256: string,
  startedAtMs: number,
  nowMs: number,
  maxObservationAgeMs: number,
): Record<string, unknown> {
  if (response.status !== 200 || response.json.success !== true) {
    throw new XuiClientError("upstream_error", "Path verifier returned failure");
  }
  const rawObj = response.json.obj;
  if (typeof rawObj !== "object" || rawObj === null || Array.isArray(rawObj)) {
    throw new XuiClientError("upstream_error", "Path verifier evidence missing");
  }
  const obj = rawObj as Record<string, unknown>;
  if (obj.witnessSource !== undefined && obj.witnessSource !== "independent_receiver") {
    throw new XuiClientError("upstream_error", "Path verifier witness source untrusted");
  }
  if (
    obj.tag !== expectedTag ||
    obj.nonceSha256 !== expectedNonceSha256 ||
    obj.receiverHealthy !== true ||
    typeof obj.instance !== "string" ||
    !HEX_32_RE.test(obj.instance) ||
    typeof obj.observedAt !== "string"
  ) {
    throw new XuiClientError("upstream_error", "Path verifier witness fields invalid");
  }
  const observedAtMs = Date.parse(obj.observedAt);
  if (
    !Number.isFinite(observedAtMs) ||
    observedAtMs < startedAtMs - 5_000 ||
    observedAtMs > nowMs + 5_000 ||
    nowMs - observedAtMs > maxObservationAgeMs
  ) {
    throw new XuiClientError("upstream_error", "Path verifier witness timestamp out of bounds");
  }
  return obj;
}

/**
 * Normal-Auth configurable path verifier provider for `verifyRouterDailyPath`
 * and `verifyRouterWireGuardPath`. Never fabricates evidence or relies on
 * `TRAFFIC_ALLOW_LOCAL_MOCK`.
 */
export function createConfiguredRouterPathVerifier(
  config: TrustedPathVerifierConfig,
  options?: { readonly now?: () => Date },
): Pick<Required<XuiClient>, "verifyRouterDailyPath" | "verifyRouterWireGuardPath"> {
  const clock = options?.now ?? (() => new Date());

  async function requestVerification(
    auth: XuiNodeAuth,
    kind: "daily" | "wireguard",
    input: { readonly outbound: Readonly<Record<string, unknown>>; readonly expectedEgressIp: string },
  ): Promise<Record<string, unknown>> {
    const tag = typeof input.outbound.tag === "string" ? input.outbound.tag.trim() : "";
    const expectedEgressIp = canonicalRouterIp(input.expectedEgressIp);
    if (!tag || expectedEgressIp === null) {
      throw new XuiClientError("upstream_error", "Path verification target tag or expectedEgressIp invalid");
    }
    const nonce = randomBytes(16).toString("hex");
    const expectedNonceSha256 = sha256Hex(nonce);
    const startedAtMs = clock().getTime();

    let targetUrl: URL;
    let apiToken: string;
    let body: Record<string, unknown>;
    if (config.mode === "relay_panel_api") {
      const relayBase = normalizeXuiBaseUrl(auth.baseUrl, config.allowLocalLoopback);
      targetUrl = joinEndpoint(relayBase, config.endpointPath);
      apiToken = auth.apiToken;
      body = {
        scope: config.scope,
        kind,
        nonce,
        expectedEgressIp,
        outbound: input.outbound,
      };
    } else {
      const verifierBase = normalizeXuiBaseUrl(config.verifierBaseUrl!, config.allowLocalLoopback);
      targetUrl = joinEndpoint(verifierBase, config.endpointPath);
      apiToken = config.apiToken!;
      body = {
        scope: config.scope,
        kind,
        nonce,
        expectedEgressIp,
        outbound: input.outbound,
        relayBaseUrlSha256: sha256Hex(auth.baseUrl),
      };
    }

    const res = await postSealedJson(targetUrl, {
      apiToken,
      body,
      timeoutMs: config.timeoutMs,
      allowLocalLoopback: config.allowLocalLoopback,
      ...(config.caPem !== undefined ? { caPem: config.caPem } : {}),
    });
    const nowMs = clock().getTime();
    return parseVerifierWitnessObject(
      res,
      tag,
      expectedNonceSha256,
      startedAtMs,
      nowMs,
      config.maxObservationAgeMs,
    );
  }

  return {
    async verifyRouterDailyPath(auth, input) {
      const tag = typeof input.outbound.tag === "string" ? input.outbound.tag.trim() : "";
      const obj = await requestVerification(auth, "daily", input);
      const httpStatus =
        typeof obj.httpStatus === "number" && Number.isSafeInteger(obj.httpStatus) && obj.httpStatus >= 0
          ? obj.httpStatus
          : 0;
      const observedEgressIp =
        typeof obj.observedEgressIp === "string" ? canonicalRouterIp(obj.observedEgressIp) : null;
      const delayMs =
        typeof obj.delayMs === "number" && Number.isFinite(obj.delayMs) && obj.delayMs >= 0
          ? Math.round(obj.delayMs)
          : null;
      return {
        tag,
        httpStatus,
        observedEgressIp,
        delayMs,
      };
    },

    async verifyRouterWireGuardPath(auth, input) {
      const tag = typeof input.outbound.tag === "string" ? input.outbound.tag.trim() : "";
      const obj = await requestVerification(auth, "wireguard", input);
      const handshakeUnixSec =
        typeof obj.handshakeUnixSec === "number" && Number.isSafeInteger(obj.handshakeUnixSec)
          ? obj.handshakeUnixSec
          : 0;
      const handshake = obj.handshake === true && handshakeUnixSec > 0;
      const observedEgressIp =
        typeof obj.observedEgressIp === "string" ? canonicalRouterIp(obj.observedEgressIp) : null;
      return {
        tag,
        handshake,
        observedEgressIp,
      };
    },
  };
}

/**
 * Normal-Auth independent trial receiver provider. Queries the trusted
 * independent receiver over authenticated HTTP(S) with a fresh queryNonce,
 * requires current prescribed egress IPs from SQLite, receiver health,
 * explicit independent witnessSource (rejecting device self-reports or native
 * closed flags), exact nonces/instances, and post-pause refusal receipts.
 * Returns null on any missing/invalid/unhealthy proof — never fabricates evidence.
 */
export function createConfiguredIndependentTrialReader(
  config: TrustedIndependentReceiverConfig,
  database: DatabaseConnection,
  options?: { readonly now?: () => Date },
): ReadLocalIndependentTrialChecks {
  const clock = options?.now ?? (() => new Date());
  const baseUrl = normalizeXuiBaseUrl(config.receiverBaseUrl, config.allowLocalLoopback);
  const queryUrl = joinEndpoint(baseUrl, config.queryPath);

  return async (scope: RouterOnboardingScope): Promise<LocalIndependentTrialChecks | null> => {
    const claimed = scope.claimedEvidence;
    if (!claimed) {
      return null;
    }

    const expectedEgressByBinding = new Map<number, string>();
    const expectedNonceByBinding = new Map<number, string>();
    const expectedLegs: Record<string, unknown>[] = [];

    for (const leg of scope.legs) {
      const exitRow = database
        .prepare("SELECT egress_ip FROM residential_exits WHERE id = ? LIMIT 1")
        .all(leg.exitId)[0] as { readonly egress_ip: string | null } | undefined;
      const rawEgressIp = exitRow?.egress_ip;
      const egressIp = typeof rawEgressIp === "string" ? canonicalRouterIp(rawEgressIp) : null;
      const nonceSha256 = claimed.laneChallengeDigests.find((item) => item.bindingId === leg.bindingId)?.sha256;
      if (egressIp === null || !nonceSha256 || !HEX_64_RE.test(nonceSha256)) {
        return null;
      }
      expectedEgressByBinding.set(leg.bindingId, egressIp);
      expectedNonceByBinding.set(leg.bindingId, nonceSha256);
      expectedLegs.push({
        bindingId: leg.bindingId,
        clientUuid: leg.clientUuid,
        relayId: leg.relayId,
        exitId: leg.exitId,
        purpose: leg.purpose,
        path: leg.path,
        expectedEgressIp: egressIp,
        nonceSha256,
      });
    }

    const queryNonce = randomBytes(16).toString("hex");
    let response: { readonly status: number; readonly json: Record<string, unknown> };
    try {
      response = await postSealedJson(queryUrl, {
        apiToken: config.apiToken,
        body: {
          queryNonce,
          generation: scope.generation,
          deliveryId: scope.deliveryId,
          configurationVersion: scope.configurationVersion,
          deviceId: scope.deviceId,
          bundleSha256: claimed.bundleSha256,
          challengeSha256: claimed.challengeSha256,
          expectedLegs,
        },
        timeoutMs: config.timeoutMs,
        allowLocalLoopback: config.allowLocalLoopback,
        ...(config.caPem !== undefined ? { caPem: config.caPem } : {}),
        ...(config.clientCertPem !== undefined ? { clientCertPem: config.clientCertPem } : {}),
        ...(config.clientKeyPem !== undefined ? { clientKeyPem: config.clientKeyPem } : {}),
      });
    } catch {
      return null;
    }

    if (response.status !== 200) {
      return null;
    }
    const envelope = response.json;
    const rawObj =
      envelope.success === true && typeof envelope.obj === "object" && envelope.obj !== null && !Array.isArray(envelope.obj)
        ? (envelope.obj as Record<string, unknown>)
        : envelope;

    const nowMs = clock().getTime();
    const health = rawObj.receiverHealth;
    if (
      typeof health !== "object" ||
      health === null ||
      Array.isArray(health) ||
      (health as Record<string, unknown>).healthy !== true ||
      typeof (health as Record<string, unknown>).checkedAt !== "string"
    ) {
      return null;
    }
    const healthCheckedMs = Date.parse((health as Record<string, unknown>).checkedAt as string);
    if (
      !Number.isFinite(healthCheckedMs) ||
      healthCheckedMs > nowMs + 5_000 ||
      nowMs - healthCheckedMs > config.maxHealthAgeMs
    ) {
      return null;
    }

    if (
      rawObj.queryNonce !== queryNonce ||
      rawObj.witnessSource !== "independent_receiver" ||
      rawObj.generation !== scope.generation ||
      rawObj.deliveryId !== scope.deliveryId ||
      rawObj.configurationVersion !== scope.configurationVersion ||
      rawObj.deviceId !== scope.deviceId ||
      rawObj.bundleSha256 !== claimed.bundleSha256 ||
      rawObj.challengeSha256 !== claimed.challengeSha256 ||
      !Array.isArray(rawObj.checks) ||
      rawObj.checks.length > 64
    ) {
      return null;
    }

    const validatedChecks: LocalIndependentTrialChecks["checks"][number][] = [];
    for (const rawCheck of rawObj.checks) {
      if (typeof rawCheck !== "object" || rawCheck === null || Array.isArray(rawCheck)) {
        return null;
      }
      const c = rawCheck as Record<string, unknown>;
      const kind = c.kind;
      if (kind !== "received" && kind !== "refused" && kind !== "formal_reached") {
        return null;
      }
      if (c.witnessSource !== undefined && c.witnessSource !== "independent_receiver") {
        return null;
      }
      if (c.receiverHealthy !== true) {
        return null;
      }
      if (
        typeof c.bindingId !== "number" ||
        !expectedEgressByBinding.has(c.bindingId) ||
        typeof c.clientUuid !== "string" ||
        typeof c.relayId !== "number" ||
        typeof c.exitId !== "number" ||
        (c.purpose !== "live" && c.purpose !== "daily") ||
        typeof c.path !== "string" ||
        typeof c.nonceSha256 !== "string" ||
        c.nonceSha256 !== expectedNonceByBinding.get(c.bindingId) ||
        typeof c.requestId !== "string" ||
        c.requestId.length === 0 ||
        typeof c.coreInstance !== "string" ||
        !HEX_32_RE.test(c.coreInstance) ||
        typeof c.attemptedAt !== "string" ||
        typeof c.observedAt !== "string" ||
        !Number.isFinite(Date.parse(c.attemptedAt)) ||
        !Number.isFinite(Date.parse(c.observedAt))
      ) {
        return null;
      }

      const expectedIp = expectedEgressByBinding.get(c.bindingId)!;
      const observedIp = typeof c.observedEgressIp === "string" ? canonicalRouterIp(c.observedEgressIp) : null;
      if (kind === "received" || kind === "formal_reached") {
        if (observedIp !== expectedIp) {
          return null;
        }
      } else if (c.observedEgressIp !== undefined && c.observedEgressIp !== null && observedIp !== expectedIp) {
        return null;
      }

      let refusal:
        | {
            readonly transportClosedAt: string;
            readonly receiverHealthyBeforeAt: string;
            readonly receiverHealthyAfterAt: string;
          }
        | undefined;
      if (kind === "refused") {
        if (typeof c.refusal !== "object" || c.refusal === null || Array.isArray(c.refusal)) {
          return null;
        }
        const r = c.refusal as Record<string, unknown>;
        if (
          typeof r.transportClosedAt !== "string" ||
          typeof r.receiverHealthyBeforeAt !== "string" ||
          typeof r.receiverHealthyAfterAt !== "string" ||
          !Number.isFinite(Date.parse(r.transportClosedAt)) ||
          !Number.isFinite(Date.parse(r.receiverHealthyBeforeAt)) ||
          !Number.isFinite(Date.parse(r.receiverHealthyAfterAt))
        ) {
          return null;
        }
        refusal = {
          transportClosedAt: r.transportClosedAt,
          receiverHealthyBeforeAt: r.receiverHealthyBeforeAt,
          receiverHealthyAfterAt: r.receiverHealthyAfterAt,
        };
      }

      validatedChecks.push({
        bindingId: c.bindingId,
        clientUuid: c.clientUuid,
        relayId: c.relayId,
        exitId: c.exitId,
        purpose: c.purpose,
        path: c.path,
        nonceSha256: c.nonceSha256,
        observedAt: c.observedAt,
        kind,
        requestId: c.requestId,
        coreInstance: c.coreInstance,
        attemptedAt: c.attemptedAt,
        observedEgressIp: observedIp,
        receiverHealthy: true,
        witnessSource: "independent_receiver",
        ...(refusal !== undefined ? { refusal } : {}),
      });
    }

    return {
      generation: scope.generation,
      deliveryId: scope.deliveryId,
      configurationVersion: scope.configurationVersion,
      deviceId: scope.deviceId,
      bundleSha256: claimed.bundleSha256,
      challengeSha256: claimed.challengeSha256,
      witnessSource: "independent_receiver",
      receiverHealthy: true,
      requireEgressProof: true,
      checks: validatedChecks,
    };
  };
}
