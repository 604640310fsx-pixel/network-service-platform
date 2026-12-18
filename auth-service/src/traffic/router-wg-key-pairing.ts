import {
  createHash,
  createHmac,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  timingSafeEqual,
  type KeyObject,
} from "node:crypto";
import type { DatabaseConnection } from "../db.js";
import { readRouterDelivery, ROUTER_DELIVERY_EVENT } from "./router-onboarding-state.js";
import { byRouterAccount, type RouterPeerPairing, type RouterPeerPairingProof, type RouterPeerRole } from "./router-slot-leases.js";

export const ROUTER_WG_PAIRING_ROLES: readonly RouterPeerRole[] = [
  "e1_business",
  "e1_probe",
  "e2_business",
] as const;

export const ROUTER_WG_POP_ALGORITHM = "x25519-hkdf-sha256-hmac-sha256" as const;
export const ROUTER_WORKER_KEY_POP_DOMAIN = "nsp-xr30-worker-key-pop-v1" as const;

const X25519_SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");
const X25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b656e04220420", "hex");
const ZERO_32_BYTES = Buffer.alloc(32);
const BASE64_32_RE = /^[A-Za-z0-9+/]{43}=$/;
const HEX_64_RE = /^[a-f0-9]{64}$/;

export interface RouterDeviceWorkerKexChallengePublic {
  readonly algorithm: typeof ROUTER_WG_POP_ALGORITHM;
  readonly serverPublicKey: string;
  readonly serverPublicKeySha256: string;
}

export interface RouterDeviceKeyPairingChallengePublic {
  readonly algorithm: typeof ROUTER_WG_POP_ALGORITHM;
  readonly serverPublicKey: string;
  readonly serverPublicKeySha256: string;
  readonly roles: readonly RouterPeerRole[];
  readonly workerKexChallenge: RouterDeviceWorkerKexChallengePublic;
}

export interface RouterDeviceWorkerKexProofSubmission {
  readonly publicKey: string;
  readonly proof: string;
}

export interface RouterDeviceKeyPossessionSubmission {
  readonly keys: Readonly<Record<RouterPeerRole, string>>;
  readonly proofs: Readonly<Record<RouterPeerRole, string>>;
  readonly workerKex?: RouterDeviceWorkerKexProofSubmission;
}

export interface RouterDeviceKeyPairingScope {
  readonly deviceId: string;
  readonly deliveryId: string;
  readonly generation: number;
  readonly configurationVersion: string;
  readonly bundleSha256: string;
  readonly challengeSha256: string;
}

interface PendingServerChallenge {
  readonly accountId: number;
  readonly scope: RouterDeviceKeyPairingScope;
  readonly serverPrivateKey: KeyObject;
  readonly serverPublicKey: string;
  readonly serverPublicKeySha256: string;
  readonly workerKexServerPrivateKey: KeyObject;
  readonly workerKexServerPublicKey: string;
  readonly workerKexServerPublicKeySha256: string;
  readonly expiresAtMs: number;
}

const pendingChallengesByDb = new WeakMap<DatabaseConnection, Map<string, PendingServerChallenge>>();

function sha256Hex(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

function challengeStoreKey(scope: Pick<RouterDeviceKeyPairingScope, "deliveryId" | "deviceId" | "challengeSha256">): string {
  return `${scope.deliveryId}:${scope.deviceId}:${scope.challengeSha256}`;
}

function getChallengeStore(db: DatabaseConnection): Map<string, PendingServerChallenge> {
  let store = pendingChallengesByDb.get(db);
  if (!store) {
    store = new Map<string, PendingServerChallenge>();
    pendingChallengesByDb.set(db, store);
  }
  return store;
}

function pruneExpiredChallenges(store: Map<string, PendingServerChallenge>, nowMs: number): void {
  for (const [key, entry] of store.entries()) {
    if (!(nowMs < entry.expiresAtMs)) {
      store.delete(key);
    }
  }
}

export function isValidWireGuardPublicKey(value: unknown): value is string {
  if (typeof value !== "string" || !BASE64_32_RE.test(value)) {
    return false;
  }
  const raw = Buffer.from(value, "base64");
  if (raw.length !== 32 || raw.toString("base64") !== value || raw.equals(ZERO_32_BYTES)) {
    return false;
  }
  return true;
}

function rawToX25519PublicKey(base64Key: string): KeyObject {
  if (!isValidWireGuardPublicKey(base64Key)) {
    throw new Error("Invalid WireGuard public key");
  }
  const raw = Buffer.from(base64Key, "base64");
  return createPublicKey({
    key: Buffer.concat([X25519_SPKI_PREFIX, raw]),
    format: "der",
    type: "spki",
  });
}

function rawToX25519PrivateKey(base64Key: string): KeyObject {
  if (!isValidWireGuardPublicKey(base64Key)) {
    throw new Error("Invalid WireGuard private key");
  }
  const raw = Buffer.from(base64Key, "base64");
  return createPrivateKey({
    key: Buffer.concat([X25519_PKCS8_PREFIX, raw]),
    format: "der",
    type: "pkcs8",
  });
}

export function generateWireGuardKeyPair(): {
  readonly privateKey: string;
  readonly publicKey: string;
} {
  const pair = generateKeyPairSync("x25519");
  const privDer = pair.privateKey.export({ format: "der", type: "pkcs8" });
  const pubDer = pair.publicKey.export({ format: "der", type: "spki" });
  const rawPriv = privDer.subarray(privDer.length - 32);
  const rawPub = pubDer.subarray(pubDer.length - 32);
  if (rawPriv.length !== 32 || rawPub.length !== 32) {
    throw new Error("Failed to derive canonical 32-byte X25519 WireGuard keypair");
  }
  return {
    privateKey: rawPriv.toString("base64"),
    publicKey: rawPub.toString("base64"),
  };
}

function canonicalTripleHash(keys: Readonly<Record<RouterPeerRole, string>>): string {
  return sha256Hex(
    JSON.stringify({
      e1_business: keys.e1_business,
      e1_probe: keys.e1_probe,
      e2_business: keys.e2_business,
    }),
  );
}

function buildPossessionTranscript(
  scope: RouterDeviceKeyPairingScope,
  role: RouterPeerRole,
  serverPublicKey: string,
  devicePublicKey: string,
  tripleHash: string,
): string {
  return [
    "nsp-xr30-wg-pop-v1",
    scope.deviceId,
    scope.deliveryId,
    String(scope.generation),
    scope.configurationVersion,
    scope.bundleSha256,
    scope.challengeSha256,
    role,
    serverPublicKey,
    devicePublicKey,
    tripleHash,
  ].join("\n");
}

function computePossessionProofHex(
  sharedSecret: Buffer,
  scope: RouterDeviceKeyPairingScope,
  role: RouterPeerRole,
  serverPublicKey: string,
  devicePublicKey: string,
  tripleHash: string,
): string {
  if (sharedSecret.length !== 32 || sharedSecret.equals(ZERO_32_BYTES)) {
    throw new Error("Rejected low-order Curve25519 shared secret");
  }
  const salt = Buffer.from(scope.challengeSha256, "hex");
  const info = Buffer.from(`nsp-xr30-wg-pop-v1:${role}`, "utf8");
  const popKey = Buffer.from(hkdfSync("sha256", sharedSecret, salt, info, 32));
  const transcript = buildPossessionTranscript(
    scope,
    role,
    serverPublicKey,
    devicePublicKey,
    tripleHash,
  );
  return createHmac("sha256", popKey).update(transcript).digest("hex");
}

export function computePairedKeysBindingDigest(proof: RouterPeerPairingProof): string {
  return sha256Hex(
    JSON.stringify({
      generation: proof.generation,
      deviceId: proof.deviceId,
      deliveryId: proof.deliveryId,
      configurationVersion: proof.configurationVersion,
      bundleSha256: proof.bundleSha256,
      challengeSha256: proof.challengeSha256,
      keys: {
        e1_business: proof.keys.e1_business,
        e1_probe: proof.keys.e1_probe,
        e2_business: proof.keys.e2_business,
      },
    }),
  );
}

/**
 * Device-side helper implementing real X25519 ECDH + HKDF-SHA256 + HMAC-SHA256
 * possession proof for all three device-generated private WireGuard keys.
 * Private keys never leave the caller.
 */
export function computeWorkerKexPossessionProofHex(
  sharedSecret: Buffer,
  scope: RouterDeviceKeyPairingScope,
  workerKexServerPublicKey: string,
  workerKexPublicKey: string,
  tripleHash: string,
): string {
  if (sharedSecret.length !== 32 || sharedSecret.equals(ZERO_32_BYTES)) {
    throw new Error("Rejected low-order Curve25519 shared secret");
  }
  const salt = Buffer.from(scope.challengeSha256, "hex");
  const info = Buffer.from(ROUTER_WORKER_KEY_POP_DOMAIN, "utf8");
  const popKey = Buffer.from(hkdfSync("sha256", sharedSecret, salt, info, 32));
  const transcript = [
    ROUTER_WORKER_KEY_POP_DOMAIN,
    scope.deviceId,
    scope.deliveryId,
    String(scope.generation),
    scope.configurationVersion,
    scope.bundleSha256,
    scope.challengeSha256,
    workerKexServerPublicKey,
    workerKexPublicKey,
    tripleHash,
  ].join("\n");
  return createHmac("sha256", popKey).update(transcript).digest("hex");
}

export function createWireGuardKeyPossessionProof(input: {
  readonly scope: Omit<RouterDeviceKeyPairingScope, "challengeSha256"> & { readonly challenge: string };
  readonly serverPublicKey: string;
  readonly workerKexServerPublicKey?: string;
  readonly keyPairs: Readonly<Record<RouterPeerRole, { readonly privateKey: string; readonly publicKey: string }>>;
  readonly workerKexKeyPair?: { readonly privateKey: string; readonly publicKey: string };
}): RouterDeviceKeyPossessionSubmission {
  const challengeSha256 = sha256Hex(input.scope.challenge);
  const fullScope: RouterDeviceKeyPairingScope = {
    deviceId: input.scope.deviceId,
    deliveryId: input.scope.deliveryId,
    generation: input.scope.generation,
    configurationVersion: input.scope.configurationVersion,
    bundleSha256: input.scope.bundleSha256,
    challengeSha256,
  };
  const keys: Record<RouterPeerRole, string> = {
    e1_business: input.keyPairs.e1_business.publicKey,
    e1_probe: input.keyPairs.e1_probe.publicKey,
    e2_business: input.keyPairs.e2_business.publicKey,
  };
  const tripleHash = canonicalTripleHash(keys);
  const serverPubObj = rawToX25519PublicKey(input.serverPublicKey);
  const proofs = {} as Record<RouterPeerRole, string>;
  for (const role of ROUTER_WG_PAIRING_ROLES) {
    const privObj = rawToX25519PrivateKey(input.keyPairs[role].privateKey);
    const shared = diffieHellman({ privateKey: privObj, publicKey: serverPubObj });
    proofs[role] = computePossessionProofHex(
      shared,
      fullScope,
      role,
      input.serverPublicKey,
      keys[role],
      tripleHash,
    );
  }
  if (input.workerKexKeyPair) {
    if (!input.workerKexServerPublicKey) {
      throw new Error("Independent workerKexServerPublicKey is required for workerKex PoP");
    }
    const workerServerPubObj = rawToX25519PublicKey(input.workerKexServerPublicKey);
    const wPriv = rawToX25519PrivateKey(input.workerKexKeyPair.privateKey);
    const wShared = diffieHellman({ privateKey: wPriv, publicKey: workerServerPubObj });
    const wProof = computeWorkerKexPossessionProofHex(
      wShared,
      fullScope,
      input.workerKexServerPublicKey,
      input.workerKexKeyPair.publicKey,
      tripleHash,
    );
    return {
      keys,
      proofs,
      workerKex: { publicKey: input.workerKexKeyPair.publicKey, proof: wProof },
    };
  }
  return { keys, proofs };
}

/**
 * Auth-side ephemeral X25519 challenge creation during authenticated TLS claim.
 * Generates independent ephemeral X25519 challenges for 3-WG PoP and Worker KEX PoP.
 * Ephemeral server private keys are retained strictly in process memory and
 * destroyed on single-use verification, revocation, or expiry.
 */
export function createDeviceKeyPairingChallenge(
  db: DatabaseConnection,
  accountId: number,
  scope: RouterDeviceKeyPairingScope,
  expiresAtIso: string,
  nowMs: number,
): RouterDeviceKeyPairingChallengePublic {
  const store = getChallengeStore(db);
  pruneExpiredChallenges(store, nowMs);
  for (const [key, entry] of store.entries()) {
    if (entry.accountId === accountId) {
      store.delete(key);
    }
  }
  const pair = generateKeyPairSync("x25519");
  const pubDer = pair.publicKey.export({ format: "der", type: "spki" });
  const serverPublicKey = pubDer.subarray(pubDer.length - 32).toString("base64");
  const serverPublicKeySha256 = sha256Hex(serverPublicKey);

  const workerPair = generateKeyPairSync("x25519");
  const workerPubDer = workerPair.publicKey.export({ format: "der", type: "spki" });
  const workerKexServerPublicKey = workerPubDer.subarray(workerPubDer.length - 32).toString("base64");
  const workerKexServerPublicKeySha256 = sha256Hex(workerKexServerPublicKey);

  const expiresAtMs = Date.parse(expiresAtIso);
  store.set(challengeStoreKey(scope), {
    accountId,
    scope,
    serverPrivateKey: pair.privateKey,
    serverPublicKey,
    serverPublicKeySha256,
    workerKexServerPrivateKey: workerPair.privateKey,
    workerKexServerPublicKey,
    workerKexServerPublicKeySha256,
    expiresAtMs,
  });
  return {
    algorithm: ROUTER_WG_POP_ALGORITHM,
    serverPublicKey,
    serverPublicKeySha256,
    roles: [...ROUTER_WG_PAIRING_ROLES],
    workerKexChallenge: {
      algorithm: ROUTER_WG_POP_ALGORITHM,
      serverPublicKey: workerKexServerPublicKey,
      serverPublicKeySha256: workerKexServerPublicKeySha256,
    },
  };
}

export function revokeDeviceKeyPairingChallenge(db: DatabaseConnection, accountId: number): void {
  const store = pendingChallengesByDb.get(db);
  if (!store) return;
  for (const [key, entry] of store.entries()) {
    if (entry.accountId === accountId) {
      store.delete(key);
    }
  }
}

function parseExactThreeRoleRecord(raw: unknown): Readonly<Record<RouterPeerRole, string>> | null {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return null;
  }
  const rec = raw as Record<string, unknown>;
  const keys = Object.keys(rec);
  if (keys.length !== ROUTER_WG_PAIRING_ROLES.length) {
    return null;
  }
  for (const role of ROUTER_WG_PAIRING_ROLES) {
    if (!Object.prototype.hasOwnProperty.call(rec, role) || typeof rec[role] !== "string") {
      return null;
    }
  }
  return {
    e1_business: rec.e1_business as string,
    e1_probe: rec.e1_probe as string,
    e2_business: rec.e2_business as string,
  };
}

export function parseDeviceKeyPossessionSubmission(raw: unknown): RouterDeviceKeyPossessionSubmission | null {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return null;
  }
  const obj = raw as Record<string, unknown>;
  // Reject any device-supplied authority or extra fields (cidr, hostId, egressIp, etc.).
  const topKeys = Object.keys(obj);
  const allowedTop = new Set(["keys", "proofs", "workerKex"]);
  if (
    !topKeys.includes("keys") ||
    !topKeys.includes("proofs") ||
    topKeys.some((k) => !allowedTop.has(k))
  ) {
    return null;
  }
  const keys = parseExactThreeRoleRecord(obj.keys);
  const proofs = parseExactThreeRoleRecord(obj.proofs);
  if (!keys || !proofs) {
    return null;
  }
  for (const role of ROUTER_WG_PAIRING_ROLES) {
    if (!isValidWireGuardPublicKey(keys[role]) || !HEX_64_RE.test(proofs[role])) {
      return null;
    }
  }
  if (new Set(ROUTER_WG_PAIRING_ROLES.map((role) => keys[role])).size !== ROUTER_WG_PAIRING_ROLES.length) {
    return null;
  }
  let workerKex: RouterDeviceWorkerKexProofSubmission | undefined;
  if (obj.workerKex !== undefined) {
    if (typeof obj.workerKex !== "object" || obj.workerKex === null || Array.isArray(obj.workerKex)) {
      return null;
    }
    const wk = obj.workerKex as Record<string, unknown>;
    const wkKeys = Object.keys(wk);
    if (
      wkKeys.length !== 2 ||
      typeof wk.publicKey !== "string" ||
      typeof wk.proof !== "string" ||
      !isValidWireGuardPublicKey(wk.publicKey) ||
      !HEX_64_RE.test(wk.proof)
    ) {
      return null;
    }
    // Worker X25519 key MUST be strictly distinct from all 3 WireGuard keys (V2.1 rule).
    if (ROUTER_WG_PAIRING_ROLES.some((role) => keys[role] === wk.publicKey)) {
      return null;
    }
    workerKex = { publicKey: wk.publicKey, proof: wk.proof };
  }
  return workerKex ? { keys, proofs, workerKex } : { keys, proofs };
}

function hasAnyPublicKeyBeenUsedPreviously(
  db: DatabaseConnection,
  keys: Readonly<Record<RouterPeerRole, string>>,
): boolean {
  const candidates = ROUTER_WG_PAIRING_ROLES.map((role) => keys[role]);
  const eventHit = db
    .prepare(
      `SELECT 1 FROM traffic_control_events
       WHERE event_type = ?
         AND (
           json_extract(details_json, '$.device.pairedKeys.e1_business') IN (?,?,?)
           OR json_extract(details_json, '$.device.pairedKeys.e1_probe') IN (?,?,?)
           OR json_extract(details_json, '$.device.pairedKeys.e2_business') IN (?,?,?)
         )
       LIMIT 1`,
    )
    .all(
      ROUTER_DELIVERY_EVENT,
      ...candidates,
      ...candidates,
      ...candidates,
    );
  if (eventHit.length > 0) {
    return true;
  }
  const leaseHit = db
    .prepare(
      `SELECT 1 FROM router_slot_leases l,
         json_each(COALESCE(json_extract(l.binding_plan_json, '$.pairedPeers.peers'), '[]')) p
       WHERE json_extract(p.value, '$.devicePublicKey') IN (?,?,?)
       LIMIT 1`,
    )
    .all(...candidates);
  return leaseHit.length > 0;
}

function hasAnyPublicKeyBeenUsedByOtherAccount(
  db: DatabaseConnection,
  accountId: number,
  keys: Readonly<Record<RouterPeerRole, string>>,
): boolean {
  const candidates = ROUTER_WG_PAIRING_ROLES.map((role) => keys[role]);
  const eventHit = db
    .prepare(
      `SELECT 1 FROM traffic_control_events
       WHERE event_type = ?
         AND (account_id IS NULL OR account_id != ?)
         AND (
           json_extract(details_json, '$.device.pairedKeys.e1_business') IN (?,?,?)
           OR json_extract(details_json, '$.device.pairedKeys.e1_probe') IN (?,?,?)
           OR json_extract(details_json, '$.device.pairedKeys.e2_business') IN (?,?,?)
         )
       LIMIT 1`,
    )
    .all(
      ROUTER_DELIVERY_EVENT,
      accountId,
      ...candidates,
      ...candidates,
      ...candidates,
    );
  if (eventHit.length > 0) {
    return true;
  }
  const leaseHit = db
    .prepare(
      `SELECT 1 FROM router_slot_leases l,
         json_each(COALESCE(json_extract(l.binding_plan_json, '$.pairedPeers.peers'), '[]')) p
       WHERE (l.account_id IS NULL OR l.account_id != ?)
         AND json_extract(p.value, '$.devicePublicKey') IN (?,?,?)
       LIMIT 1`,
    )
    .all(accountId, ...candidates);
  return leaseHit.length > 0;
}

export type VerifyKeyPossessionResult =
  | {
      readonly ok: true;
      readonly proof: RouterPeerPairingProof;
      readonly bindingDigest: string;
      readonly verifiedWorkerKexPublicKey?: string;
    }
  | {
      readonly ok: false;
      readonly code:
        | "router_device_key_proof_missing"
        | "router_device_key_proof_invalid"
        | "router_device_key_proof_replayed"
        | "router_device_key_reused";
    };

/**
 * Verifies actual cryptographic possession of all three X25519 WireGuard private
 * keys against the single-use ephemeral challenge bound to the exact same
 * device, delivery, generation, configurationVersion, bundleSha256 and challenge.
 */
export function verifyAndConsumeDeviceKeyPossessionProof(
  db: DatabaseConnection,
  accountId: number,
  expectedScope: RouterDeviceKeyPairingScope,
  expectedServerPublicKeySha256: string | undefined,
  rawSubmission: unknown,
  nowMs: number,
  renewalExpectedKeys?: Readonly<Record<RouterPeerRole, string>>,
  options?: {
    readonly requiredWorkerKexPublicKey?: string | null;
    readonly expectedWorkerKexServerPublicKeySha256?: string | undefined;
  },
): VerifyKeyPossessionResult {
  if (rawSubmission === undefined) {
    return { ok: false, code: "router_device_key_proof_missing" };
  }
  const submission = parseDeviceKeyPossessionSubmission(rawSubmission);
  if (!submission) {
    return { ok: false, code: "router_device_key_proof_invalid" };
  }
  const store = pendingChallengesByDb.get(db);
  const key = challengeStoreKey(expectedScope);
  const pending = store?.get(key);
  if (!pending || !(nowMs < pending.expiresAtMs)) {
    store?.delete(key);
    return { ok: false, code: "router_device_key_proof_replayed" };
  }
  // Single-use consumption: destroy the ephemeral challenge immediately before
  // returning so any replay or oracle retry fails closed.
  store!.delete(key);

  if (
    pending.accountId !== accountId ||
    !expectedServerPublicKeySha256 ||
    pending.serverPublicKeySha256 !== expectedServerPublicKeySha256 ||
    (options?.expectedWorkerKexServerPublicKeySha256 !== undefined &&
      pending.workerKexServerPublicKeySha256 !== options.expectedWorkerKexServerPublicKeySha256) ||
    pending.scope.deviceId !== expectedScope.deviceId ||
    pending.scope.deliveryId !== expectedScope.deliveryId ||
    pending.scope.generation !== expectedScope.generation ||
    pending.scope.configurationVersion !== expectedScope.configurationVersion ||
    pending.scope.bundleSha256 !== expectedScope.bundleSha256 ||
    pending.scope.challengeSha256 !== expectedScope.challengeSha256
  ) {
    return { ok: false, code: "router_device_key_proof_invalid" };
  }

  const tripleHash = canonicalTripleHash(submission.keys);
  for (const role of ROUTER_WG_PAIRING_ROLES) {
    let expectedHex: string;
    try {
      const devicePubObj = rawToX25519PublicKey(submission.keys[role]);
      const shared = diffieHellman({
        privateKey: pending.serverPrivateKey,
        publicKey: devicePubObj,
      });
      expectedHex = computePossessionProofHex(
        shared,
        expectedScope,
        role,
        pending.serverPublicKey,
        submission.keys[role],
        tripleHash,
      );
    } catch {
      return { ok: false, code: "router_device_key_proof_invalid" };
    }
    const providedBuf = Buffer.from(submission.proofs[role], "hex");
    const expectedBuf = Buffer.from(expectedHex, "hex");
    if (providedBuf.length !== expectedBuf.length || !timingSafeEqual(providedBuf, expectedBuf)) {
      return { ok: false, code: "router_device_key_proof_invalid" };
    }
  }

  const requiredWorkerPub = options?.requiredWorkerKexPublicKey?.trim() || null;
  if (requiredWorkerPub !== null && submission.workerKex === undefined) {
    return { ok: false, code: "router_device_key_proof_missing" };
  }

  let verifiedWorkerKexPublicKey: string | undefined;
  if (submission.workerKex !== undefined) {
    if (
      submission.workerKex.publicKey === submission.keys.e1_business ||
      submission.workerKex.publicKey === submission.keys.e1_probe ||
      submission.workerKex.publicKey === submission.keys.e2_business
    ) {
      return { ok: false, code: "router_device_key_proof_invalid" };
    }
    if (requiredWorkerPub !== null && submission.workerKex.publicKey !== requiredWorkerPub) {
      return { ok: false, code: "router_device_key_proof_invalid" };
    }
    let expectedWorkerHex: string;
    try {
      const workerPubObj = rawToX25519PublicKey(submission.workerKex.publicKey);
      const sharedW = diffieHellman({
        privateKey: pending.workerKexServerPrivateKey,
        publicKey: workerPubObj,
      });
      expectedWorkerHex = computeWorkerKexPossessionProofHex(
        sharedW,
        expectedScope,
        pending.workerKexServerPublicKey,
        submission.workerKex.publicKey,
        tripleHash,
      );
    } catch {
      return { ok: false, code: "router_device_key_proof_invalid" };
    }
    const providedWBuf = Buffer.from(submission.workerKex.proof, "hex");
    const expectedWBuf = Buffer.from(expectedWorkerHex, "hex");
    if (providedWBuf.length !== expectedWBuf.length || !timingSafeEqual(providedWBuf, expectedWBuf)) {
      return { ok: false, code: "router_device_key_proof_invalid" };
    }
    verifiedWorkerKexPublicKey = submission.workerKex.publicKey;
  }

  if (renewalExpectedKeys !== undefined) {
    if (
      submission.keys.e1_business !== renewalExpectedKeys.e1_business ||
      submission.keys.e1_probe !== renewalExpectedKeys.e1_probe ||
      submission.keys.e2_business !== renewalExpectedKeys.e2_business
    ) {
      return { ok: false, code: "router_device_key_proof_invalid" };
    }
    if (hasAnyPublicKeyBeenUsedByOtherAccount(db, accountId, submission.keys)) {
      return { ok: false, code: "router_device_key_reused" };
    }
  } else if (hasAnyPublicKeyBeenUsedPreviously(db, submission.keys)) {
    return { ok: false, code: "router_device_key_reused" };
  }

  const proof: RouterPeerPairingProof = {
    generation: expectedScope.generation,
    deviceId: expectedScope.deviceId,
    deliveryId: expectedScope.deliveryId,
    configurationVersion: expectedScope.configurationVersion,
    bundleSha256: expectedScope.bundleSha256,
    challengeSha256: expectedScope.challengeSha256,
    keys: submission.keys,
  };
  return {
    ok: true,
    proof,
    bindingDigest: computePairedKeysBindingDigest(proof),
    ...(verifiedWorkerKexPublicKey !== undefined ? { verifiedWorkerKexPublicKey } : {}),
  };
}

/**
 * Normal-Auth authoritative paired-key reader. Reads ONLY cryptographically
 * verified device keys bound by Auth during the same authenticated TLS claim
 * and fresh challenge — never accepts device-supplied authority or copy-paste.
 */
export function readAuthenticatedPairedDeviceKeys(
  db: DatabaseConnection,
  pairing: RouterPeerPairing,
): RouterPeerPairingProof | null {
  const leaseRow = db
    .prepare("SELECT account_id, state FROM router_slot_leases WHERE generation = ? LIMIT 1")
    .all(pairing.generation)[0] as { readonly account_id: number | null; readonly state: string } | undefined;
  if (!leaseRow || leaseRow.account_id === null || leaseRow.state !== "ready") {
    return null;
  }
  const lease = byRouterAccount(db, leaseRow.account_id);
  if (!lease || lease.generation !== pairing.generation || lease.state !== "ready") {
    return null;
  }
  const entry = readRouterDelivery(db, leaseRow.account_id);
  const state = entry?.state;
  const device = state?.device;
  if (
    !state ||
    !device ||
    !device.pairedKeys ||
    !device.pairedKeysVerifiedAt ||
    !device.pairedKeyProofDigest ||
    state.generation !== pairing.generation ||
    state.deliveryId !== pairing.deliveryId ||
    state.configurationVersion !== pairing.configurationVersion ||
    device.id !== pairing.deviceId ||
    device.bundleSha256 !== pairing.bundleSha256 ||
    device.challengeSha256 !== pairing.challengeSha256
  ) {
    return null;
  }
  const keys = parseExactThreeRoleRecord(device.pairedKeys);
  if (!keys) {
    return null;
  }
  for (const role of ROUTER_WG_PAIRING_ROLES) {
    if (!isValidWireGuardPublicKey(keys[role])) {
      return null;
    }
  }
  if (new Set(ROUTER_WG_PAIRING_ROLES.map((role) => keys[role])).size !== ROUTER_WG_PAIRING_ROLES.length) {
    return null;
  }
  const proof: RouterPeerPairingProof = {
    generation: pairing.generation,
    deviceId: pairing.deviceId,
    deliveryId: pairing.deliveryId,
    configurationVersion: pairing.configurationVersion,
    bundleSha256: pairing.bundleSha256,
    challengeSha256: pairing.challengeSha256,
    keys,
  };
  if (computePairedKeysBindingDigest(proof) !== device.pairedKeyProofDigest) {
    return null;
  }
  return proof;
}
