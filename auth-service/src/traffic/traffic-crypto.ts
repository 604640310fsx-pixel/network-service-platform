import {
  createCipheriv,
  createDecipheriv,
  createHash,
  randomBytes,
} from "node:crypto";

import type { TokenHmacKeyring } from "../session/session-token.js";

export const TRAFFIC_SECRET_NONCE_BYTES = 12;
export const TRAFFIC_SECRET_TAG_BYTES = 16;

const BASE64_32_BYTE_KEY_PATTERN = /^[A-Za-z0-9+/]{43}=$/;

export type TrafficSecretDomain =
  | "xui_node_url"
  | "xui_node_token"
  | "traffic_webhook"
  | "traffic_sub_token"
  | "res_exit_cred";

export interface EncryptedTrafficSecret {
  readonly keyVersion: number;
  readonly nonce: Buffer;
  readonly ciphertext: Buffer;
  readonly tag: Buffer;
}

function decodeAes256Key(keyring: TokenHmacKeyring, version: number): Buffer {
  const encoded = keyring.keys[String(version)];
  if (
    !Number.isSafeInteger(version) ||
    version < 0 ||
    encoded === undefined ||
    !BASE64_32_BYTE_KEY_PATTERN.test(encoded)
  ) {
    throw new Error("Traffic control encryption keyring is invalid");
  }
  const decoded = Buffer.from(encoded, "base64");
  if (decoded.length !== 32 || decoded.toString("base64") !== encoded) {
    throw new Error("Traffic control encryption keyring is invalid");
  }
  return decoded;
}

function serializeTrafficAad(
  domain: TrafficSecretDomain,
  bindingKey: string,
  keyVersion: number,
): Buffer {
  return Buffer.from(
    JSON.stringify({
      schema_version: 1,
      domain,
      binding: bindingKey.toLowerCase(),
      key_version: keyVersion,
    }),
    "utf8",
  );
}

export function encryptTrafficSecret(
  plaintext: string,
  domain: TrafficSecretDomain,
  bindingKey: string,
  keyring: TokenHmacKeyring,
  nonceSource: (size: number) => Buffer = randomBytes,
): EncryptedTrafficSecret {
  if (typeof plaintext !== "string" || plaintext.length === 0) {
    throw new Error("Traffic secret plaintext must not be empty");
  }
  const keyVersion = keyring.version;
  const key = decodeAes256Key(keyring, keyVersion);
  const nonce = nonceSource(TRAFFIC_SECRET_NONCE_BYTES);
  if (!Buffer.isBuffer(nonce) || nonce.length !== TRAFFIC_SECRET_NONCE_BYTES) {
    throw new Error("Traffic secret nonce must be 12 bytes");
  }
  const cipher = createCipheriv("aes-256-gcm", key, nonce);
  cipher.setAAD(serializeTrafficAad(domain, bindingKey, keyVersion));
  const ciphertext = Buffer.concat([
    cipher.update(plaintext, "utf8"),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();
  return {
    keyVersion,
    nonce,
    ciphertext,
    tag,
  };
}

export function decryptTrafficSecret(
  encrypted: EncryptedTrafficSecret,
  domain: TrafficSecretDomain,
  bindingKey: string,
  keyring: TokenHmacKeyring,
): string {
  if (
    !Buffer.isBuffer(encrypted.nonce) ||
    encrypted.nonce.length !== TRAFFIC_SECRET_NONCE_BYTES ||
    !Buffer.isBuffer(encrypted.tag) ||
    encrypted.tag.length !== TRAFFIC_SECRET_TAG_BYTES ||
    !Buffer.isBuffer(encrypted.ciphertext)
  ) {
    throw new Error("Encrypted traffic secret envelope is invalid");
  }
  const key = decodeAes256Key(keyring, encrypted.keyVersion);
  const decipher = createDecipheriv("aes-256-gcm", key, encrypted.nonce);
  decipher.setAAD(
    serializeTrafficAad(domain, bindingKey, encrypted.keyVersion),
  );
  decipher.setAuthTag(encrypted.tag);
  const plaintext = Buffer.concat([
    decipher.update(encrypted.ciphertext),
    decipher.final(),
  ]).toString("utf8");
  if (plaintext.length === 0) {
    throw new Error("Decrypted traffic secret is empty");
  }
  return plaintext;
}

/**
 * Authenticates an explicit zero-byte ("no credential") envelope for evidence-only disabled
 * stock relays under the existing NOT NULL token_* schema without storing any secret or fake token.
 * `decryptTrafficSecret` still rejects this envelope, so normal management/poll paths fail closed.
 */
export function encryptNoCredentialEnvelope(
  domain: "xui_node_token",
  bindingKey: string,
  keyring: TokenHmacKeyring,
  nonceSource: (size: number) => Buffer = randomBytes,
): EncryptedTrafficSecret {
  const keyVersion = keyring.version;
  const key = decodeAes256Key(keyring, keyVersion);
  const nonce = nonceSource(TRAFFIC_SECRET_NONCE_BYTES);
  if (!Buffer.isBuffer(nonce) || nonce.length !== TRAFFIC_SECRET_NONCE_BYTES) {
    throw new Error("Traffic secret nonce must be 12 bytes");
  }
  const cipher = createCipheriv("aes-256-gcm", key, nonce);
  cipher.setAAD(serializeTrafficAad(domain, bindingKey, keyVersion));
  const ciphertext = Buffer.concat([cipher.update(Buffer.alloc(0)), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    keyVersion,
    nonce,
    ciphertext,
    tag,
  };
}

/**
 * Cryptographically verifies that an encrypted envelope is an explicitly authenticated
 * zero-byte no-credential marker for `domain` + `bindingKey`.
 */
export function isVerifiedNoCredentialEnvelope(
  encrypted: EncryptedTrafficSecret,
  domain: "xui_node_token",
  bindingKey: string,
  keyring: TokenHmacKeyring,
): boolean {
  if (
    !Buffer.isBuffer(encrypted.nonce) ||
    encrypted.nonce.length !== TRAFFIC_SECRET_NONCE_BYTES ||
    !Buffer.isBuffer(encrypted.tag) ||
    encrypted.tag.length !== TRAFFIC_SECRET_TAG_BYTES ||
    !Buffer.isBuffer(encrypted.ciphertext) ||
    encrypted.ciphertext.length !== 0
  ) {
    return false;
  }
  try {
    const key = decodeAes256Key(keyring, encrypted.keyVersion);
    const decipher = createDecipheriv("aes-256-gcm", key, encrypted.nonce);
    decipher.setAAD(serializeTrafficAad(domain, bindingKey, encrypted.keyVersion));
    decipher.setAuthTag(encrypted.tag);
    const plain = Buffer.concat([decipher.update(encrypted.ciphertext), decipher.final()]);
    return plain.length === 0;
  } catch {
    return false;
  }
}

export function generateSubscriptionToken(
  bytesSource: (size: number) => Buffer = randomBytes,
): string {
  return bytesSource(24).toString("base64url");
}

export function hashSubscriptionToken(rawToken: string): string {
  return createHash("sha256").update(rawToken, "utf8").digest("hex");
}

export function maskSecretUrl(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    const segments = parsed.pathname.split("/").filter(Boolean);
    const maskedPath =
      segments.length === 0 ? "/" : `/${segments[0]?.slice(0, 3) ?? ""}***`;
    return `${parsed.protocol}//${parsed.host}${maskedPath}`;
  } catch {
    return "***";
  }
}
