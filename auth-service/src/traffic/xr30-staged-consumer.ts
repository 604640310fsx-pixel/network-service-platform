import { createHash } from "node:crypto";
import {
  closeSync,
  constants,
  existsSync,
  fchmodSync,
  fstatSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import { dirname, isAbsolute, join, posix } from "node:path";
import { fileURLToPath } from "node:url";
import {
  XR30_ALLOWED_STAGED_RELATIVE_PATHS,
  XR30_STAGE_MANIFEST_PATH,
  XR30_STAGED_ORDER_KIND,
} from "./router-runtime-master.js";

export const XR30_STAGED_DELIVERY_BUNDLE_KIND = "xr30_staged_delivery_bundle_v1" as const;
const LOCK_FILENAME = ".nsp-consumer.lock";
const ACTIVE_MANIFEST_FILENAME = ".active-manifest.json";
const TXN_JOURNAL_FILENAME = ".txn-journal.json";
const TXN_STAGING_DIR = ".txn-staging";
const PREV_BACKUP_DIR = ".prev-backup";

const HEX_64_RE = /^[a-f0-9]{64}$/;
const UUID_RE = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
const FORBIDDEN_ROOTS = ["/etc", "/usr", "/lib", "/sbin", "/bin", "/rom", "/overlay", "/proc", "/sys", "/dev"] as const;
const FORBIDDEN_CONTENT_PATTERNS: readonly { readonly code: string; readonly re: RegExp }[] = [
  { code: "consumer_unexpanded_placeholder", re: /@@[A-Z0-9_]+@@/ },
  { code: "consumer_private_key_forbidden", re: /PrivateKey\s*=|"privateKey"|"devicePrivateKey"|BEGIN [A-Z ]*PRIVATE KEY/i },
];

export interface Xr30FetchedStagedBundle {
  readonly kind: typeof XR30_STAGED_DELIVERY_BUNDLE_KIND;
  readonly schemaVersion: 1;
  readonly deliveryId: string;
  readonly deviceId: string;
  readonly generation: number;
  readonly configurationVersion: string;
  readonly masterSha256: string;
  readonly overlaySha256: string;
  readonly stageBundleSha256: string;
  readonly deliveryNonce: string;
  readonly expiresAt: string;
  readonly devicePrivateKeysIncluded: false;
  readonly independentSixRequiredForActivation: true;
  readonly files: readonly {
    readonly relativePath: string;
    readonly mode: "0600" | "0700";
    readonly syntax: "json" | "sh";
    readonly content: string;
    readonly sha256: string;
  }[];
}

export interface Xr30ConsumerRunOptions {
  readonly authBaseUrl: string;
  readonly deliveryId: string;
  readonly expectedDeviceId: string;
  readonly expectedGeneration: number;
  readonly expectedConfigurationVersion: string;
  readonly tokenFilePath: string;
  readonly targetRoot: string;
  readonly caPemPath?: string;
  readonly servername?: string;
  /** Controlled local test fault injection ONLY (never accepts arbitrary commands/scripts). */
  readonly injectFault?: "after_stage" | "after_publish";
  readonly skipAckOnFailure?: boolean;
}

export interface Xr30ConsumerRunResult {
  readonly status: "applied_local_verified" | "idempotent_verified" | "failed_reverted" | "rejected";
  readonly applied: boolean;
  readonly idempotent: boolean;
  readonly rolledBack: boolean;
  readonly rollbackVerified: boolean;
  readonly ackSent: boolean;
  readonly ackStatus: number | null;
  readonly stageBundleSha256: string | null;
  readonly evidenceOrigin: "openwrt_host" | "local_isolated_consumer";
  readonly capabilityGap?: string;
  readonly failureCode?: string;
}

interface ActiveConsumerManifest {
  readonly deliveryId: string;
  readonly deviceId: string;
  readonly generation: number;
  readonly configurationVersion: string;
  readonly masterSha256: string;
  readonly overlaySha256: string;
  readonly stageBundleSha256: string;
  readonly fileDigests: Readonly<Record<string, string>>;
  readonly appliedAt: string;
}

function sha256Hex(value: string | Buffer): string {
  return createHash("sha256").update(value).digest("hex");
}

function fail(code: string): never {
  throw Object.assign(new Error(`xr30 consumer blocked: ${code}`), { code });
}

function assertPrivateTargetRoot(targetRoot: string): string {
  if (!isAbsolute(targetRoot) || targetRoot.includes("..")) fail("target_root_untrusted");
  const norm = posix.normalize(targetRoot);
  for (const forbidden of FORBIDDEN_ROOTS) {
    if (norm === forbidden || norm.startsWith(`${forbidden}/`)) fail("target_root_active_system_forbidden");
  }
  const st = lstatSync(targetRoot);
  if (
    !st.isDirectory() ||
    st.isSymbolicLink() ||
    (st.mode & 0o077) !== 0 ||
    (typeof process.getuid === "function" && st.uid !== process.getuid())
  ) {
    fail("target_root_untrusted");
  }
  const real = realpathSync(targetRoot);
  if (real !== targetRoot) fail("target_root_untrusted");
  return real;
}

function readStrictTokenFile(tokenFilePath: string): string {
  if (!isAbsolute(tokenFilePath) || tokenFilePath.includes("..")) fail("token_file_untrusted");
  const st = lstatSync(tokenFilePath);
  if (
    !st.isFile() ||
    st.isSymbolicLink() ||
    st.nlink !== 1 ||
    (st.mode & 0o777) !== 0o600 ||
    (typeof process.getuid === "function" && st.uid !== process.getuid())
  ) {
    fail("token_file_untrusted");
  }
  const fd = openSync(tokenFilePath, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const raw = readFileSync(fd, "utf8");
    if (!HEX_64_RE.test(raw)) fail("token_format_invalid");
    return raw;
  } finally {
    closeSync(fd);
  }
}

function ensureOwnedDir(root: string, relDir: string): string {
  if (!relDir || relDir === ".") return root;
  let cur = root;
  for (const part of relDir.split("/").filter(Boolean)) {
    if (part === "." || part === ".." || part.includes("\\")) fail("path_segment_invalid");
    cur = join(cur, part);
    let st: ReturnType<typeof lstatSync> | null = null;
    try {
      st = lstatSync(cur);
    } catch (error) {
      if ((error as NodeJS.ErrnoException)?.code !== "ENOENT") throw error;
    }
    if (st === null) {
      mkdirSync(cur, { mode: 0o700 });
      st = lstatSync(cur);
    }
    if (
      !st.isDirectory() ||
      st.isSymbolicLink() ||
      (st.mode & 0o077) !== 0 ||
      (typeof process.getuid === "function" && st.uid !== process.getuid())
    ) {
      fail("foreign_or_symlink_dir_collision");
    }
  }
  return cur;
}

function readRegularOwnedFile(fullPath: string): string | null {
  let st: ReturnType<typeof lstatSync>;
  try {
    st = lstatSync(fullPath);
  } catch (error) {
    if ((error as NodeJS.ErrnoException)?.code === "ENOENT") return null;
    throw error;
  }
  if (
    !st.isFile() ||
    st.isSymbolicLink() ||
    st.nlink !== 1 ||
    (typeof process.getuid === "function" && st.uid !== process.getuid())
  ) {
    fail("foreign_or_symlink_file_collision");
  }
  const fd = openSync(fullPath, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    return readFileSync(fd, "utf8");
  } finally {
    closeSync(fd);
  }
}

function writeFsyncedOwnedFile(targetPath: string, content: string, modeOctal: number): void {
  const dir = dirname(targetPath);
  const tmpPath = join(dir, `.tmp.${process.pid}.${Date.now()}.${Math.random().toString(16).slice(2, 10)}`);
  let created = false;
  try {
    const fd = openSync(tmpPath, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, modeOctal);
    created = true;
    try {
      const st = fstatSync(fd);
      if (!st.isFile()) fail("foreign_or_symlink_file_collision");
      fchmodSync(fd, modeOctal);
      const buf = Buffer.from(content, "utf8");
      let offset = 0;
      while (offset < buf.length) {
        offset += writeSync(fd, buf, offset, buf.length - offset);
      }
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    renameSync(tmpPath, targetPath);
    created = false;
  } finally {
    if (created) {
      try {
        unlinkSync(tmpPath);
      } catch {}
    }
  }
}

function postJson(
  urlStr: string,
  token: string,
  body: unknown,
  tlsOpts: { readonly ca?: Buffer; readonly servername?: string },
): Promise<{ readonly status: number; readonly json: Record<string, unknown> }> {
  const u = new URL(urlStr);
  const payload = Buffer.from(JSON.stringify(body), "utf8");
  const fn = u.protocol === "https:" ? httpsRequest : httpRequest;
  return new Promise((resolveRes, rejectRes) => {
    const req = fn(
      u,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: "application/json",
          "Content-Type": "application/json",
          "Content-Length": String(payload.byteLength),
        },
        ...(u.protocol === "https:" && tlsOpts.ca ? { ca: tlsOpts.ca } : {}),
        ...(u.protocol === "https:" && tlsOpts.servername ? { servername: tlsOpts.servername } : {}),
        timeout: 15_000,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer) => chunks.push(chunk));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let parsed: Record<string, unknown> = {};
          try {
            parsed = text ? (JSON.parse(text) as Record<string, unknown>) : {};
          } catch {
            parsed = {};
          }
          resolveRes({ status: res.statusCode ?? 0, json: parsed });
        });
      },
    );
    req.on("error", rejectRes);
    req.on("timeout", () => req.destroy(new Error("request_timeout")));
    req.write(payload);
    req.end();
  });
}

export function verifyFetchedStagedBundle(
  raw: unknown,
  expected: {
    readonly deliveryId: string;
    readonly deviceId: string;
    readonly generation: number;
    readonly configurationVersion: string;
  },
): Xr30FetchedStagedBundle {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) fail("bundle_invalid");
  const b = raw as Partial<Xr30FetchedStagedBundle>;
  if (
    b.kind !== XR30_STAGED_DELIVERY_BUNDLE_KIND ||
    b.schemaVersion !== 1 ||
    b.deliveryId !== expected.deliveryId ||
    b.deviceId !== expected.deviceId ||
    b.generation !== expected.generation ||
    b.configurationVersion !== expected.configurationVersion ||
    b.devicePrivateKeysIncluded !== false ||
    b.independentSixRequiredForActivation !== true ||
    !HEX_64_RE.test(b.masterSha256 ?? "") ||
    !HEX_64_RE.test(b.overlaySha256 ?? "") ||
    !HEX_64_RE.test(b.stageBundleSha256 ?? "") ||
    !HEX_64_RE.test(b.deliveryNonce ?? "") ||
    !Array.isArray(b.files) ||
    b.files.length !== XR30_ALLOWED_STAGED_RELATIVE_PATHS.length
  ) {
    fail("bundle_scope_or_contract_invalid");
  }

  const allowedSet = new Set(XR30_ALLOWED_STAGED_RELATIVE_PATHS);
  const seen = new Set<string>();
  const fileByPath = new Map<string, Xr30FetchedStagedBundle["files"][number]>();
  for (const f of b.files) {
    if (
      !f ||
      typeof f.relativePath !== "string" ||
      !allowedSet.has(f.relativePath) ||
      seen.has(f.relativePath) ||
      (f.mode !== "0600" && f.mode !== "0700") ||
      (f.syntax !== "json" && f.syntax !== "sh") ||
      typeof f.content !== "string" ||
      !HEX_64_RE.test(f.sha256 ?? "") ||
      sha256Hex(f.content) !== f.sha256
    ) {
      fail("bundle_file_integrity_failed");
    }
    for (const check of FORBIDDEN_CONTENT_PATTERNS) {
      if (check.re.test(f.content)) fail(check.code);
    }
    if (f.syntax === "json") {
      try {
        JSON.parse(f.content);
      } catch {
        fail("bundle_json_invalid");
      }
    }
    seen.add(f.relativePath);
    fileByPath.set(f.relativePath, f);
  }
  if (seen.size !== XR30_ALLOWED_STAGED_RELATIVE_PATHS.length) fail("bundle_files_incomplete");

  const manifestFile = fileByPath.get(XR30_STAGE_MANIFEST_PATH);
  if (!manifestFile) fail("bundle_manifest_missing");
  const manifest = JSON.parse(manifestFile.content) as {
    readonly kind?: unknown;
    readonly stagedOnly?: unknown;
    readonly activated?: unknown;
    readonly devicePrivateKeysIncluded?: unknown;
    readonly masterSha256?: unknown;
    readonly overlaySha256?: unknown;
    readonly stageBundleSha256?: unknown;
    readonly scope?: {
      readonly deliveryId?: unknown;
      readonly deviceId?: unknown;
      readonly generation?: unknown;
      readonly configurationVersion?: unknown;
    };
    readonly files?: readonly { readonly relativePath: string; readonly mode: string; readonly sha256: string }[];
  };
  if (
    manifest.kind !== XR30_STAGED_ORDER_KIND ||
    manifest.stagedOnly !== true ||
    manifest.activated !== false ||
    manifest.devicePrivateKeysIncluded !== false ||
    manifest.masterSha256 !== b.masterSha256 ||
    manifest.overlaySha256 !== b.overlaySha256 ||
    manifest.stageBundleSha256 !== b.stageBundleSha256 ||
    manifest.scope?.deliveryId !== expected.deliveryId ||
    manifest.scope?.deviceId !== expected.deviceId ||
    manifest.scope?.generation !== expected.generation ||
    manifest.scope?.configurationVersion !== expected.configurationVersion ||
    !Array.isArray(manifest.files) ||
    manifest.files.length !== 6
  ) {
    fail("bundle_manifest_mismatch");
  }

  const tuples: [string, string, string][] = [];
  for (const entry of manifest.files) {
    const f = fileByPath.get(entry.relativePath);
    if (!f || f.sha256 !== entry.sha256 || f.mode !== entry.mode) fail("bundle_manifest_file_mismatch");
    tuples.push([entry.relativePath, entry.mode, entry.sha256]);
  }
  const recomputed = sha256Hex(
    JSON.stringify({
      masterSha256: manifest.masterSha256,
      overlaySha256: manifest.overlaySha256,
      scope: manifest.scope,
      files: tuples,
    }),
  );
  if (recomputed !== b.stageBundleSha256) fail("bundle_aggregate_hash_mismatch");

  return b as Xr30FetchedStagedBundle;
}

function readDiskFileDigests(root: string): Record<string, string> {
  const digests: Record<string, string> = {};
  for (const relPath of XR30_ALLOWED_STAGED_RELATIVE_PATHS) {
    const content = readRegularOwnedFile(join(root, relPath));
    if (content !== null) {
      digests[relPath] = sha256Hex(content);
    }
  }
  return digests;
}

function restoreFromPrevBackup(root: string): boolean {
  const backupDir = join(root, PREV_BACKUP_DIR);
  const backupManifestRaw = readRegularOwnedFile(join(backupDir, ACTIVE_MANIFEST_FILENAME));
  if (backupManifestRaw !== null) {
    const prevManifest = JSON.parse(backupManifestRaw) as ActiveConsumerManifest;
    for (const relPath of XR30_ALLOWED_STAGED_RELATIVE_PATHS) {
      const prevContent = readRegularOwnedFile(join(backupDir, relPath));
      if (prevContent === null) return false;
      const mode = relPath.startsWith("init.d/") || relPath.startsWith("bin/") ? 0o700 : 0o600;
      ensureOwnedDir(root, dirname(relPath));
      writeFsyncedOwnedFile(join(root, relPath), prevContent, mode);
    }
    writeFsyncedOwnedFile(join(root, ACTIVE_MANIFEST_FILENAME), backupManifestRaw, 0o600);
    const liveDigests = readDiskFileDigests(root);
    return Object.entries(prevManifest.fileDigests).every(([k, v]) => liveDigests[k] === v);
  }
  // No prior generation existed: remove any newly written owned files cleanly.
  for (const relPath of XR30_ALLOWED_STAGED_RELATIVE_PATHS) {
    const fullPath = join(root, relPath);
    try {
      const st = lstatSync(fullPath);
      if (st.isFile() && !st.isSymbolicLink()) unlinkSync(fullPath);
    } catch {}
  }
  try {
    unlinkSync(join(root, ACTIVE_MANIFEST_FILENAME));
  } catch {}
  return Object.keys(readDiskFileDigests(root)).length === 0;
}

function recoverInterruptedTxnIfAny(root: string): void {
  const journalPath = join(root, TXN_JOURNAL_FILENAME);
  if (existsSync(journalPath)) {
    restoreFromPrevBackup(root);
    try {
      unlinkSync(journalPath);
    } catch {}
  }
  const stagingPath = join(root, TXN_STAGING_DIR);
  if (existsSync(stagingPath)) {
    rmSync(stagingPath, { recursive: true, force: true });
  }
}

function detectHostEvidenceOrigin(): {
  readonly evidenceOrigin: "openwrt_host" | "local_isolated_consumer";
  readonly capabilityGap?: string;
} {
  if (process.platform === "linux" && existsSync("/etc/openwrt_release")) {
    return { evidenceOrigin: "openwrt_host" };
  }
  return {
    evidenceOrigin: "local_isolated_consumer",
    capabilityGap: "openwrt_linux_service_lifecycle_unavailable_on_host",
  };
}

/**
 * Fixed single-purpose XR30 staged-config consumer:
 * Fetches ONLY its exact current staged 7-file bundle via existing Auth device route,
 * verifies hashes/paths/scope/nonce/no-private-keys, locks own namespace, applies
 * with crash recovery and previous-generation rollback on failure, verifies on-disk
 * readback, and acknowledges Auth ONLY after genuine readback.
 */
export async function runXr30StagedConsumer(options: Xr30ConsumerRunOptions): Promise<Xr30ConsumerRunResult> {
  const hostEnv = detectHostEvidenceOrigin();
  if (!UUID_RE.test(options.deliveryId) || !UUID_RE.test(options.expectedDeviceId) || !HEX_64_RE.test(options.expectedConfigurationVersion)) {
    return {
      status: "rejected",
      applied: false,
      idempotent: false,
      rolledBack: false,
      rollbackVerified: false,
      ackSent: false,
      ackStatus: null,
      stageBundleSha256: null,
      ...hostEnv,
      failureCode: "consumer_options_invalid",
    };
  }

  const root = assertPrivateTargetRoot(options.targetRoot);
  const rawToken = readStrictTokenFile(options.tokenFilePath);
  const tlsOpts: { readonly ca?: Buffer; readonly servername?: string } = {
    ...(options.caPemPath ? { ca: readFileSync(options.caPemPath) } : {}),
    ...(options.servername ? { servername: options.servername } : {}),
  };

  // Exclusive namespace lock (O_EXCL + O_NOFOLLOW) released in finally.
  const lockPath = join(root, LOCK_FILENAME);
  let lockFd: number;
  try {
    lockFd = openSync(lockPath, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  } catch {
    fail("namespace_lock_busy");
  }
  try {
    fchmodSync(lockFd, 0o600);
    writeSync(lockFd, `${process.pid}\n`);
    fsyncSync(lockFd);
    closeSync(lockFd);

    recoverInterruptedTxnIfAny(root);

    const baseUrl = options.authBaseUrl.replace(/\/+$/, "");
    const fetchUrl = `${baseUrl}/api/router-deliveries/${options.deliveryId}/staged-bundle`;
    const ackUrl = `${baseUrl}/api/router-deliveries/${options.deliveryId}/staged-ack`;

    const fetchRes = await postJson(fetchUrl, rawToken, {}, tlsOpts);
    if (fetchRes.status !== 200) {
      const code = (fetchRes.json?.error as { code?: string } | undefined)?.code ?? `fetch_http_${fetchRes.status}`;
      return {
        status: "rejected",
        applied: false,
        idempotent: false,
        rolledBack: false,
        rollbackVerified: false,
        ackSent: false,
        ackStatus: null,
        stageBundleSha256: null,
        ...hostEnv,
        failureCode: code,
      };
    }

    let bundle: Xr30FetchedStagedBundle;
    try {
      bundle = verifyFetchedStagedBundle(fetchRes.json, {
        deliveryId: options.deliveryId,
        deviceId: options.expectedDeviceId,
        generation: options.expectedGeneration,
        configurationVersion: options.expectedConfigurationVersion,
      });
    } catch (error) {
      const code = (error as { code?: string })?.code ?? "bundle_verification_failed";
      return {
        status: "rejected",
        applied: false,
        idempotent: false,
        rolledBack: false,
        rollbackVerified: false,
        ackSent: false,
        ackStatus: null,
        stageBundleSha256: null,
        ...hostEnv,
        failureCode: code,
      };
    }

    const expectedDigests: Record<string, string> = {};
    for (const f of bundle.files) expectedDigests[f.relativePath] = f.sha256;

    // Check same-scope idempotence: active manifest + live disk digests already match 100%.
    const activeManifestRaw = readRegularOwnedFile(join(root, ACTIVE_MANIFEST_FILENAME));
    let activeManifest: ActiveConsumerManifest | null = null;
    if (activeManifestRaw !== null) {
      activeManifest = JSON.parse(activeManifestRaw) as ActiveConsumerManifest;
    }
    if (
      activeManifest !== null &&
      activeManifest.deliveryId === bundle.deliveryId &&
      activeManifest.deviceId === bundle.deviceId &&
      activeManifest.generation === bundle.generation &&
      activeManifest.configurationVersion === bundle.configurationVersion &&
      activeManifest.stageBundleSha256 === bundle.stageBundleSha256
    ) {
      const liveDigests = readDiskFileDigests(root);
      const allIdentical = bundle.files.every((f) => liveDigests[f.relativePath] === f.sha256);
      if (allIdentical) {
        const ackRes = await postJson(
          ackUrl,
          rawToken,
          {
            deviceId: bundle.deviceId,
            generation: bundle.generation,
            configurationVersion: bundle.configurationVersion,
            stageBundleSha256: bundle.stageBundleSha256,
            deliveryNonce: bundle.deliveryNonce,
            outcome: "applied_local_verified",
            fileDigests: liveDigests,
            systemUntouched: true,
            rolledBack: false,
            evidenceOrigin: hostEnv.evidenceOrigin,
            ...(hostEnv.capabilityGap ? { capabilityGap: hostEnv.capabilityGap } : {}),
          },
          tlsOpts,
        );
        return {
          status: "idempotent_verified",
          applied: false,
          idempotent: true,
          rolledBack: false,
          rollbackVerified: false,
          ackSent: true,
          ackStatus: ackRes.status,
          stageBundleSha256: bundle.stageBundleSha256,
          ...hostEnv,
        };
      }
    }

    // Pre-check zero foreign/symlink collisions before mutating anything!
    if (activeManifest === null) {
      for (const f of bundle.files) {
        const fullPath = join(root, f.relativePath);
        let exists = false;
        try {
          lstatSync(fullPath);
          exists = true;
        } catch (error) {
          if ((error as NodeJS.ErrnoException)?.code !== "ENOENT") throw error;
        }
        if (exists) fail("foreign_or_symlink_file_collision");
      }
    }

    // Snapshot previous active generation into .prev-backup/ for deterministic rollback.
    const backupDir = join(root, PREV_BACKUP_DIR);
    rmSync(backupDir, { recursive: true, force: true });
    mkdirSync(backupDir, { mode: 0o700 });
    if (activeManifest !== null && activeManifestRaw !== null) {
      for (const relPath of XR30_ALLOWED_STAGED_RELATIVE_PATHS) {
        const existingContent = readRegularOwnedFile(join(root, relPath));
        if (existingContent === null) fail("active_generation_corrupt");
        ensureOwnedDir(backupDir, dirname(relPath));
        const mode = relPath.startsWith("init.d/") || relPath.startsWith("bin/") ? 0o700 : 0o600;
        writeFsyncedOwnedFile(join(backupDir, relPath), existingContent, mode);
      }
      writeFsyncedOwnedFile(join(backupDir, ACTIVE_MANIFEST_FILENAME), activeManifestRaw, 0o600);
    }

    // Begin crash-recoverable transaction.
    writeFsyncedOwnedFile(
      join(root, TXN_JOURNAL_FILENAME),
      JSON.stringify({ state: "applying", stageBundleSha256: bundle.stageBundleSha256 }),
      0o600,
    );

    const txnStageDir = join(root, TXN_STAGING_DIR);
    rmSync(txnStageDir, { recursive: true, force: true });
    mkdirSync(txnStageDir, { mode: 0o700 });

    const rollbackAndAck = async (failureCode: string): Promise<Xr30ConsumerRunResult> => {
      const rollbackVerified = restoreFromPrevBackup(root);
      rmSync(txnStageDir, { recursive: true, force: true });
      try {
        unlinkSync(join(root, TXN_JOURNAL_FILENAME));
      } catch {}
      let ackSent = false;
      let ackStatus: number | null = null;
      if (options.skipAckOnFailure !== true) {
        const ackRes = await postJson(
          ackUrl,
          rawToken,
          {
            deviceId: bundle.deviceId,
            generation: bundle.generation,
            configurationVersion: bundle.configurationVersion,
            stageBundleSha256: bundle.stageBundleSha256,
            deliveryNonce: bundle.deliveryNonce,
            outcome: rollbackVerified ? "failed_reverted" : "apply_failed",
            fileDigests: {},
            systemUntouched: rollbackVerified,
            rolledBack: rollbackVerified,
            evidenceOrigin: hostEnv.evidenceOrigin,
            ...(hostEnv.capabilityGap ? { capabilityGap: hostEnv.capabilityGap } : {}),
            failureCode,
          },
          tlsOpts,
        );
        ackSent = true;
        ackStatus = ackRes.status;
      }
      return {
        status: "failed_reverted",
        applied: false,
        idempotent: false,
        rolledBack: rollbackVerified,
        rollbackVerified,
        ackSent,
        ackStatus,
        stageBundleSha256: bundle.stageBundleSha256,
        ...hostEnv,
        failureCode,
      };
    };

    try {
      for (const f of bundle.files) {
        ensureOwnedDir(txnStageDir, dirname(f.relativePath));
        writeFsyncedOwnedFile(join(txnStageDir, f.relativePath), f.content, f.mode === "0700" ? 0o700 : 0o600);
      }
      if (options.injectFault === "after_stage") {
        return await rollbackAndAck("injected_apply_failure_after_stage");
      }

      for (const f of bundle.files) {
        ensureOwnedDir(root, dirname(f.relativePath));
        writeFsyncedOwnedFile(join(root, f.relativePath), f.content, f.mode === "0700" ? 0o700 : 0o600);
      }
      if (options.injectFault === "after_publish") {
        return await rollbackAndAck("injected_apply_failure_after_publish");
      }

      // Independent post-write disk readback verification before committing active manifest or acknowledging Auth!
      const liveDigests = readDiskFileDigests(root);
      for (const f of bundle.files) {
        if (liveDigests[f.relativePath] !== f.sha256) {
          return await rollbackAndAck(`readback_digest_mismatch:${f.relativePath}`);
        }
      }

      const nextActive: ActiveConsumerManifest = {
        deliveryId: bundle.deliveryId,
        deviceId: bundle.deviceId,
        generation: bundle.generation,
        configurationVersion: bundle.configurationVersion,
        masterSha256: bundle.masterSha256,
        overlaySha256: bundle.overlaySha256,
        stageBundleSha256: bundle.stageBundleSha256,
        fileDigests: expectedDigests,
        appliedAt: new Date().toISOString(),
      };
      writeFsyncedOwnedFile(join(root, ACTIVE_MANIFEST_FILENAME), JSON.stringify(nextActive, null, 2) + "\n", 0o600);
      rmSync(txnStageDir, { recursive: true, force: true });
      try {
        unlinkSync(join(root, TXN_JOURNAL_FILENAME));
      } catch {}

      const ackRes = await postJson(
        ackUrl,
        rawToken,
        {
          deviceId: bundle.deviceId,
          generation: bundle.generation,
          configurationVersion: bundle.configurationVersion,
          stageBundleSha256: bundle.stageBundleSha256,
          deliveryNonce: bundle.deliveryNonce,
          outcome: "applied_local_verified",
          fileDigests: liveDigests,
          systemUntouched: true,
          rolledBack: false,
          evidenceOrigin: hostEnv.evidenceOrigin,
          ...(hostEnv.capabilityGap ? { capabilityGap: hostEnv.capabilityGap } : {}),
        },
        tlsOpts,
      );
      if (ackRes.status !== 200) {
        const code = (ackRes.json?.error as { code?: string } | undefined)?.code ?? `ack_http_${ackRes.status}`;
        return {
          status: "rejected",
          applied: true,
          idempotent: false,
          rolledBack: false,
          rollbackVerified: false,
          ackSent: true,
          ackStatus: ackRes.status,
          stageBundleSha256: bundle.stageBundleSha256,
          ...hostEnv,
          failureCode: code,
        };
      }
      return {
        status: "applied_local_verified",
        applied: true,
        idempotent: false,
        rolledBack: false,
        rollbackVerified: false,
        ackSent: true,
        ackStatus: ackRes.status,
        stageBundleSha256: bundle.stageBundleSha256,
        ...hostEnv,
      };
    } catch (error) {
      const code = (error as { code?: string })?.code ?? "consumer_apply_error";
      return await rollbackAndAck(code);
    }
  } finally {
    try {
      unlinkSync(lockPath);
    } catch {}
  }
}

function parseCliArgs(argv: readonly string[]): Xr30ConsumerRunOptions {
  const map = new Map<string, string>();
  let skipAckOnFailure = false;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "--skip-ack-on-failure") {
      skipAckOnFailure = true;
      continue;
    }
    if (arg.startsWith("--") && i + 1 < argv.length) {
      map.set(arg.slice(2), argv[++i]!);
    }
  }
  const gen = Number(map.get("generation") ?? "0");
  const injectRaw = map.get("inject-fault");
  const injectFault =
    injectRaw === "after_stage" || injectRaw === "after_publish" ? injectRaw : undefined;
  return {
    authBaseUrl: map.get("auth-url") ?? "",
    deliveryId: map.get("delivery-id") ?? "",
    expectedDeviceId: map.get("device-id") ?? "",
    expectedGeneration: gen,
    expectedConfigurationVersion: map.get("config-version") ?? "",
    tokenFilePath: map.get("token-file") ?? "",
    targetRoot: map.get("target-root") ?? "",
    ...(map.get("ca-pem") ? { caPemPath: map.get("ca-pem")! } : {}),
    ...(map.get("servername") ? { servername: map.get("servername")! } : {}),
    ...(injectFault ? { injectFault } : {}),
    ...(skipAckOnFailure ? { skipAckOnFailure: true } : {}),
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
  runXr30StagedConsumer(parseCliArgs(process.argv.slice(2)))
    .then((result) => {
      console.log(JSON.stringify(result));
      if (result.status !== "applied_local_verified" && result.status !== "idempotent_verified") {
        process.exitCode = 2;
      }
    })
    .catch((error) => {
      console.log(JSON.stringify({ status: "rejected", failureCode: (error as { code?: string })?.code ?? "consumer_error" }));
      process.exitCode = 2;
    });
}
