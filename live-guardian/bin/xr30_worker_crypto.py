#!/usr/bin/env python3
"""
XR30 V2.1 Worker Key Derivation, Bidirectional Auth & Partitioned Replay Cache
(`xr30_worker_crypto.py`)

Zero third-party Python dependencies required:
  - Uses `cryptography` X25519 if installed, otherwise uses approved system OpenSSL 3+ binary
    (`pkeyutl -derive` / `pkey -pubout` with RFC 8410 DER wrappers). NEVER hand-rolls Curve25519 math.
  - Enforces mandatory RFC 7748 §6.1 + RFC 5869 Appendix A.1 + V2.1 fixed-vector self-test at startup.
  - Implements exact V2.1 uint32-BE byte-length-prefixed context encoding, directional HKDF-SHA256
    (`k_req` for XR30->fnOS, `k_resp` for fnOS->XR30), non-transplantable gateway origin proof,
    and per-(client_id, device_id, generation, key_version) disk-persisted replay cache.
"""
import base64
import fcntl
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import stat
import struct
import subprocess
import tempfile
import threading
import time

PROTOCOL_LABEL_V21 = "nsp-xr30-worker-kdf-v2.1"
SALT_PREFIX_V21 = b"nsp-xr30-worker-salt-v2.1\x00"
AUTH_MODE_V21 = "x25519_hkdf_v2_1"
AUTH_MODE_LEGACY = "legacy_hmac_file_v1"

# RFC 8410 fixed DER prefixes for raw 32-byte X25519 keys
_X25519_PKCS8_PREFIX = bytes.fromhex("302e020100300506032b656e04220420")
_X25519_SPKI_PREFIX = bytes.fromhex("302a300506032b656e032100")

# RFC 7748 §6.1 official test vector
RFC7748_ALICE_PRIV_HEX = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
RFC7748_ALICE_PUB_HEX = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
RFC7748_BOB_PRIV_HEX = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"
RFC7748_BOB_PUB_HEX = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
RFC7748_SHARED_HEX = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
# Low-order Curve25519 points that MUST be rejected
LOW_ORDER_PUB_HEXES = (
    "00" * 32,
    "01" + "00" * 31,
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
)

CID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,31}$")
ENV_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,31}$")
RECEIVER_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._:-]{1,63}$")
UUID_LOWER_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
NONCE_HEX_RE = re.compile(r"^[0-9a-f]{16,64}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

_OPENSSL_BIN_CACHE = None
_CRYPTO_BACKEND_CACHE = None
_SELF_TEST_PASSED = False
_SELF_TEST_LOCK = threading.Lock()


class WorkerCryptoError(ValueError):
    pass


def _resolve_crypto_backend():
    """Returns ('cryptography', mod) or ('openssl', openssl_bin_path). Never hand-rolls X25519."""
    global _CRYPTO_BACKEND_CACHE, _OPENSSL_BIN_CACHE
    if _CRYPTO_BACKEND_CACHE is not None:
        return _CRYPTO_BACKEND_CACHE

    try:
        from cryptography.hazmat.primitives.asymmetric import x25519 as _x25519_mod  # type: ignore
        from cryptography.hazmat.primitives import serialization as _ser_mod  # type: ignore
        _CRYPTO_BACKEND_CACHE = ("cryptography", (_x25519_mod, _ser_mod))
        return _CRYPTO_BACKEND_CACHE
    except Exception:
        pass

    env_ossl = (os.environ.get("NSP_OPENSSL_BIN") or "").strip()
    candidates = []
    if env_ossl:
        candidates.append(env_ossl)
    candidates.extend([
        "/opt/homebrew/bin/openssl",
        "/opt/homebrew/opt/openssl@3/bin/openssl",
        "/usr/local/bin/openssl",
        "/usr/bin/openssl",
        shutil.which("openssl") or "",
    ])
    seen = set()
    for cand in candidates:
        if not cand or cand in seen:
            continue
        seen.add(cand)
        if not os.path.isabs(cand) or not os.path.isfile(cand) or not os.access(cand, os.X_OK):
            continue
        try:
            r = subprocess.run(
                [cand, "version"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=3.0,
                check=False,
            )
            ver_txt = (r.stdout or b"").decode("utf-8", errors="ignore")
            if r.returncode != 0 or "LibreSSL" in ver_txt:
                continue
            # Probe real X25519 support with RFC 7748 vector
            if _openssl_x25519_derive_raw(
                cand,
                bytes.fromhex(RFC7748_ALICE_PRIV_HEX),
                bytes.fromhex(RFC7748_BOB_PUB_HEX),
            ).hex() == RFC7748_SHARED_HEX:
                _OPENSSL_BIN_CACHE = cand
                _CRYPTO_BACKEND_CACHE = ("openssl", cand)
                return _CRYPTO_BACKEND_CACHE
        except Exception:
            continue

    raise WorkerCryptoError("no_approved_x25519_backend_available")


def _openssl_x25519_derive_raw(openssl_bin: str, priv_32: bytes, peer_pub_32: bytes) -> bytes:
    pkcs8_der = _X25519_PKCS8_PREFIX + priv_32
    spki_der = _X25519_SPKI_PREFIX + peer_pub_32
    td = tempfile.mkdtemp(prefix="nsp-x25519-")
    try:
        os.chmod(td, 0o700)
        p_priv = os.path.join(td, "priv.der")
        p_pub = os.path.join(td, "pub.der")
        for fp, raw in ((p_priv, pkcs8_der), (p_pub, spki_der)):
            fd = os.open(fp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                os.fchmod(fd, 0o600)
                os.write(fd, raw)
            finally:
                os.close(fd)
        res = subprocess.run(
            [
                openssl_bin,
                "pkeyutl",
                "-derive",
                "-inkey",
                p_priv,
                "-keyform",
                "DER",
                "-peerkey",
                p_pub,
                "-peerform",
                "DER",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=5.0,
            check=False,
        )
        if res.returncode != 0 or len(res.stdout) != 32:
            raise WorkerCryptoError("x25519_derive_failed")
        return res.stdout
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _openssl_x25519_pub_raw(openssl_bin: str, priv_32: bytes) -> bytes:
    pkcs8_der = _X25519_PKCS8_PREFIX + priv_32
    td = tempfile.mkdtemp(prefix="nsp-x25519-pub-")
    try:
        os.chmod(td, 0o700)
        p_priv = os.path.join(td, "priv.der")
        fd = os.open(p_priv, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, pkcs8_der)
        finally:
            os.close(fd)
        res = subprocess.run(
            [openssl_bin, "pkey", "-in", p_priv, "-inform", "DER", "-pubout", "-outform", "DER"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=5.0,
            check=False,
        )
        if res.returncode != 0 or len(res.stdout) != 44 or not res.stdout.startswith(_X25519_SPKI_PREFIX):
            raise WorkerCryptoError("x25519_pubout_failed")
        return res.stdout[12:]
    finally:
        shutil.rmtree(td, ignore_errors=True)


def decode_x25519_key_bytes(raw_val, label="key") -> bytes:
    """Decodes exact 32-byte raw X25519 key from canonical 44-char Base64, 64-char hex, or 32 raw bytes."""
    if isinstance(raw_val, (bytes, bytearray)):
        b = bytes(raw_val)
    elif isinstance(raw_val, str):
        s = raw_val.strip()
        if not s:
            raise WorkerCryptoError(f"{label}_empty")
        if HEX64_RE.fullmatch(s.lower()) and len(s) == 64:
            b = bytes.fromhex(s)
        else:
            if len(s) != 44 or not s.endswith("="):
                raise WorkerCryptoError(f"{label}_invalid_encoding")
            try:
                b = base64.b64decode(s.encode("ascii"), validate=True)
            except Exception:
                raise WorkerCryptoError(f"{label}_invalid_base64")
            if base64.b64encode(b).decode("ascii") != s:
                raise WorkerCryptoError(f"{label}_non_canonical_base64")
    else:
        raise WorkerCryptoError(f"{label}_invalid_type")

    if len(b) != 32:
        raise WorkerCryptoError(f"{label}_length_must_be_32")
    if b == (b"\x00" * 32):
        raise WorkerCryptoError(f"{label}_all_zero_forbidden")
    return b


def encode_x25519_b64(raw_32: bytes) -> str:
    if not isinstance(raw_32, (bytes, bytearray)) or len(raw_32) != 32:
        raise WorkerCryptoError("x25519_key_length_must_be_32")
    return base64.b64encode(bytes(raw_32)).decode("ascii")


def x25519_public_from_private(priv_raw) -> bytes:
    priv_32 = decode_x25519_key_bytes(priv_raw, "x25519_private_key")
    kind, impl = _resolve_crypto_backend()
    if kind == "cryptography":
        x25519_mod, ser_mod = impl
        pk = x25519_mod.X25519PrivateKey.from_private_bytes(priv_32)
        pub_32 = pk.public_key().public_bytes(
            encoding=ser_mod.Encoding.Raw,
            format=ser_mod.PublicFormat.Raw,
        )
    else:
        pub_32 = _openssl_x25519_pub_raw(impl, priv_32)
    if len(pub_32) != 32 or pub_32 == (b"\x00" * 32):
        raise WorkerCryptoError("x25519_derived_public_key_invalid")
    return pub_32


def x25519_generate_keypair():
    """Generates RFC 7748 clamped 32-byte private key and corresponding 32-byte public key."""
    raw = bytearray(secrets.token_bytes(32))
    raw[0] &= 248
    raw[31] = (raw[31] & 127) | 64
    priv_32 = bytes(raw)
    pub_32 = x25519_public_from_private(priv_32)
    return priv_32, pub_32


def x25519_shared_secret(priv_raw, peer_pub_raw) -> bytes:
    """Computes RFC 7748 X25519 shared secret; strictly rejects invalid lengths & all-zero outputs."""
    priv_32 = decode_x25519_key_bytes(priv_raw, "x25519_private_key")
    peer_32 = decode_x25519_key_bytes(peer_pub_raw, "x25519_peer_public_key")
    if peer_32.hex() in LOW_ORDER_PUB_HEXES:
        raise WorkerCryptoError("x25519_low_order_public_key_rejected")
    kind, impl = _resolve_crypto_backend()
    if kind == "cryptography":
        x25519_mod, _ = impl
        try:
            pk = x25519_mod.X25519PrivateKey.from_private_bytes(priv_32)
            peer_k = x25519_mod.X25519PublicKey.from_public_bytes(peer_32)
            shared = pk.exchange(peer_k)
        except Exception:
            raise WorkerCryptoError("x25519_exchange_rejected")
    else:
        shared = _openssl_x25519_derive_raw(impl, priv_32, peer_32)
    if len(shared) != 32 or shared == (b"\x00" * 32):
        raise WorkerCryptoError("x25519_all_zero_shared_secret_rejected")
    return shared


def hkdf_sha256_extract(salt: bytes, ikm: bytes) -> bytes:
    eff_salt = salt if salt else (b"\x00" * 32)
    return hmac.new(eff_salt, ikm, hashlib.sha256).digest()


def hkdf_sha256_expand(prk: bytes, info: bytes, length: int) -> bytes:
    if len(prk) < 32:
        raise WorkerCryptoError("hkdf_prk_too_short")
    if not (1 <= length <= 255 * 32):
        raise WorkerCryptoError("hkdf_length_invalid")
    out = bytearray()
    prev = b""
    counter = 1
    while len(out) < length:
        prev = hmac.new(prk, prev + info + bytes([counter]), hashlib.sha256).digest()
        out.extend(prev)
        counter += 1
    return bytes(out[:length])


def _lp_bytes(raw: bytes) -> bytes:
    return struct.pack(">I", len(raw)) + raw


def build_kdf_context_v21(
    *,
    env: str,
    receiver_id: str,
    account_id: int,
    delivery_id: str,
    generation: int,
    device_id: str,
    client_id: str,
    key_version: int,
    device_worker_pub_raw: bytes,
    fnos_worker_pub_raw: bytes,
) -> bytes:
    """
    Constructs exact V2.1 uint32-BE byte-length-prefixed context_bytes (11 ordered fields).
    All lengths are UTF-8 / raw byte lengths, never Unicode codepoint counts.
    """
    env_s = str(env or "").strip()
    recv_s = str(receiver_id or "").strip()
    did_s = str(delivery_id or "").strip().lower()
    dev_s = str(device_id or "").strip().lower()
    cid_s = str(client_id or "").strip()

    if not ENV_RE.fullmatch(env_s):
        raise WorkerCryptoError("kdf_env_invalid")
    if not RECEIVER_ID_RE.fullmatch(recv_s):
        raise WorkerCryptoError("kdf_receiver_id_invalid")
    if isinstance(account_id, bool) or not isinstance(account_id, int) or account_id < 1:
        raise WorkerCryptoError("kdf_account_id_invalid")
    if not UUID_LOWER_RE.fullmatch(did_s):
        raise WorkerCryptoError("kdf_delivery_id_invalid")
    if isinstance(generation, bool) or not isinstance(generation, int) or generation < 1:
        raise WorkerCryptoError("kdf_generation_invalid")
    if not UUID_LOWER_RE.fullmatch(dev_s):
        raise WorkerCryptoError("kdf_device_id_invalid")
    if not CID_RE.fullmatch(cid_s):
        raise WorkerCryptoError("kdf_client_id_invalid")
    if isinstance(key_version, bool) or not isinstance(key_version, int) or key_version < 1:
        raise WorkerCryptoError("kdf_key_version_invalid")

    dev_pub = decode_x25519_key_bytes(device_worker_pub_raw, "device_worker_pub")
    fnos_pub = decode_x25519_key_bytes(fnos_worker_pub_raw, "fnos_worker_pub")

    fields = (
        PROTOCOL_LABEL_V21.encode("utf-8"),
        env_s.encode("utf-8"),
        recv_s.encode("utf-8"),
        str(account_id).encode("ascii"),
        did_s.encode("ascii"),
        str(generation).encode("ascii"),
        dev_s.encode("ascii"),
        cid_s.encode("utf-8"),
        str(key_version).encode("ascii"),
        dev_pub,
        fnos_pub,
    )
    return b"".join(_lp_bytes(f) for f in fields)


def derive_worker_keys_v21(
    *,
    local_private_key,
    peer_public_key,
    local_role: str,
    env: str,
    receiver_id: str,
    account_id: int,
    delivery_id: str,
    generation: int,
    device_id: str,
    client_id: str,
    key_version: int,
    expected_local_public_key=None,
) -> dict:
    """
    Derives directional 32-byte HMAC-SHA256 keys (k_req, k_resp) per V2.1 frozen contract.
    `local_role` must be 'fnos' or 'device'.
    """
    ensure_crypto_self_test()
    if local_role not in ("fnos", "device"):
        raise WorkerCryptoError("invalid_local_role")

    priv_32 = decode_x25519_key_bytes(local_private_key, "local_private_key")
    local_pub_32 = x25519_public_from_private(priv_32)
    if expected_local_public_key is not None:
        exp_pub_32 = decode_x25519_key_bytes(expected_local_public_key, "expected_local_public_key")
        if not hmac.compare_digest(local_pub_32, exp_pub_32):
            raise WorkerCryptoError("local_public_key_mismatch")

    peer_pub_32 = decode_x25519_key_bytes(peer_public_key, "peer_public_key")
    if hmac.compare_digest(local_pub_32, peer_pub_32):
        raise WorkerCryptoError("peer_public_key_equals_local_public_key")

    if local_role == "device":
        dev_pub_32, fnos_pub_32 = local_pub_32, peer_pub_32
    else:
        dev_pub_32, fnos_pub_32 = peer_pub_32, local_pub_32

    shared = x25519_shared_secret(priv_32, peer_pub_32)
    ctx_bytes = build_kdf_context_v21(
        env=env,
        receiver_id=receiver_id,
        account_id=account_id,
        delivery_id=delivery_id,
        generation=generation,
        device_id=device_id,
        client_id=client_id,
        key_version=key_version,
        device_worker_pub_raw=dev_pub_32,
        fnos_worker_pub_raw=fnos_pub_32,
    )
    salt = hashlib.sha256(SALT_PREFIX_V21 + ctx_bytes).digest()
    prk = hkdf_sha256_extract(salt, shared)
    ctx_sha = hashlib.sha256(ctx_bytes).digest()
    k_req = hkdf_sha256_expand(prk, b"req\x00" + ctx_sha, 32)
    k_resp = hkdf_sha256_expand(prk, b"resp\x00" + ctx_sha, 32)
    return {
        "context_bytes": ctx_bytes,
        "context_sha256": ctx_sha.hex(),
        "k_req": k_req,
        "k_resp": k_resp,
        "device_worker_pub_b64": encode_x25519_b64(dev_pub_32),
        "fnos_worker_pub_b64": encode_x25519_b64(fnos_pub_32),
    }


def compute_request_sig(
    k_req: bytes,
    path: str,
    ts_str: str,
    nonce: str,
    client_id: str,
    device_id: str,
    body_bytes: bytes,
) -> str:
    body_sha = hashlib.sha256(body_bytes).hexdigest()
    canon = f"POST\n{path}\n{ts_str}\n{nonce}\n{client_id}\n{device_id}\n{body_sha}".encode("utf-8")
    return hmac.new(k_req, canon, hashlib.sha256).hexdigest()


def compute_response_sig(
    k_resp: bytes,
    path: str,
    req_nonce: str,
    http_status: int,
    resp_ts_str: str,
    client_id: str,
    device_id: str,
    generation: int,
    key_version: int,
    resp_body_bytes: bytes,
) -> str:
    body_sha = hashlib.sha256(resp_body_bytes).hexdigest()
    canon = (
        f"RESP\n{path}\n{req_nonce}\n{int(http_status)}\n{resp_ts_str}\n"
        f"{client_id}\n{device_id}\n{int(generation)}\n{int(key_version)}\n{body_sha}"
    ).encode("utf-8")
    return hmac.new(k_resp, canon, hashlib.sha256).hexdigest()


def compute_gateway_origin_proof(
    gateway_secret: bytes,
    peer_ip: str,
    path: str,
    req_ts: str,
    req_nonce: str,
    body_bytes: bytes,
) -> str:
    """
    Request-bound, non-transplantable gateway origin proof.
    Binds verified TCP peer_ip inseparably to POST path, req_ts, req_nonce, and raw body SHA-256.
    """
    body_sha = hashlib.sha256(body_bytes).hexdigest()
    canon = f"{peer_ip}\nPOST\n{path}\n{req_ts}\n{req_nonce}\n{body_sha}".encode("utf-8")
    return hmac.new(gateway_secret, canon, hashlib.sha256).hexdigest()


def read_strict_0600_key_file(raw_path: str, min_bytes=32, max_bytes=4096, label="secret") -> bytes:
    s = str(raw_path or "").strip()
    if not s or "\x00" in s or not os.path.isabs(s) or ".." in s.split("/"):
        raise WorkerCryptoError(f"{label}_path_invalid")
    norm = os.path.normpath(s)
    if "/vip-workspaces/" in (norm + "/"):
        raise WorkerCryptoError(f"{label}_inside_vip_workspaces_forbidden")
    parent = os.path.dirname(norm)
    st_p = os.lstat(parent)
    if stat.S_ISLNK(st_p.st_mode) or not stat.S_ISDIR(st_p.st_mode) or st_p.st_uid != os.getuid() or (st_p.st_mode & 0o077) != 0:
        raise WorkerCryptoError(f"{label}_parent_dir_must_be_0700_owned")
    if os.path.islink(norm):
        raise WorkerCryptoError(f"{label}_symlink_forbidden")
    fd = os.open(norm, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        fst = os.fstat(fd)
        if (
            not stat.S_ISREG(fst.st_mode)
            or fst.st_uid != os.getuid()
            or fst.st_nlink != 1
            or (fst.st_mode & 0o777) != 0o600
            or fst.st_size < min_bytes
            or fst.st_size > max_bytes
        ):
            raise WorkerCryptoError(f"{label}_file_untrusted")
        raw_bytes = os.read(fd, max_bytes + 1)
    finally:
        os.close(fd)
    if len(raw_bytes) < min_bytes or len(raw_bytes) > max_bytes:
        raise WorkerCryptoError(f"{label}_size_invalid")
    # Preserve exact 32-byte raw binary keys verbatim (even if first/last byte is 0x09/0x0a/0x0d/0x20);
    # strip ASCII whitespace only for text-encoded secrets/keys (len != 32).
    if len(raw_bytes) == 32:
        if not raw_bytes.strip():
            raise WorkerCryptoError(f"{label}_all_whitespace_forbidden")
        return raw_bytes
    raw = raw_bytes.strip()
    if len(raw) < min_bytes or len(raw) > max_bytes:
        raise WorkerCryptoError(f"{label}_size_invalid")
    return raw


def ensure_crypto_self_test() -> dict:
    """
    Mandatory startup self-test verifying:
      1. RFC 7748 §6.1 X25519 Alice/Bob shared secret & public key derivation.
      2. RFC 7748 low-order / all-zero public key rejection.
      3. RFC 5869 Appendix A.1 HKDF-SHA256 extract & expand.
      4. V2.1 fixed cross-language context & directional key vector.
    """
    global _SELF_TEST_PASSED
    with _SELF_TEST_LOCK:
        if _SELF_TEST_PASSED:
            return {"ok": True, "backend": _resolve_crypto_backend()[0]}

        backend_kind, _ = _resolve_crypto_backend()

        # 1. RFC 7748 §6.1
        alice_priv = bytes.fromhex(RFC7748_ALICE_PRIV_HEX)
        bob_priv = bytes.fromhex(RFC7748_BOB_PRIV_HEX)
        alice_pub = x25519_public_from_private(alice_priv)
        bob_pub = x25519_public_from_private(bob_priv)
        if alice_pub.hex() != RFC7748_ALICE_PUB_HEX or bob_pub.hex() != RFC7748_BOB_PUB_HEX:
            raise WorkerCryptoError("self_test_rfc7748_pubkey_mismatch")
        sh_ab = x25519_shared_secret(alice_priv, bob_pub)
        sh_ba = x25519_shared_secret(bob_priv, alice_pub)
        if sh_ab.hex() != RFC7748_SHARED_HEX or sh_ba != sh_ab:
            raise WorkerCryptoError("self_test_rfc7748_shared_mismatch")

        # 2. Low-order rejection
        for bad_hex in LOW_ORDER_PUB_HEXES:
            rejected = False
            try:
                x25519_shared_secret(alice_priv, bytes.fromhex(bad_hex))
            except WorkerCryptoError:
                rejected = True
            if not rejected:
                raise WorkerCryptoError(f"self_test_low_order_not_rejected:{bad_hex[:8]}")

        # 3. RFC 5869 Appendix A.1
        ikm = bytes.fromhex("0b" * 22)
        salt = bytes.fromhex("000102030405060708090a0b0c")
        info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
        prk = hkdf_sha256_extract(salt, ikm)
        okm = hkdf_sha256_expand(prk, info, 42)
        if prk.hex() != "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5":
            raise WorkerCryptoError("self_test_rfc5869_prk_mismatch")
        if okm.hex() != "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865":
            raise WorkerCryptoError("self_test_rfc5869_okm_mismatch")

        # 4. V2.1 fixed vector consistency (Alice=device, Bob=fnOS)
        ctx = build_kdf_context_v21(
            env="offline_test",
            receiver_id="fnos-test-01",
            account_id=5201,
            delivery_id="11111111-2222-4333-8444-555555555555",
            generation=1,
            device_id="aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
            client_id="xr30_acct_5201",
            key_version=1,
            device_worker_pub_raw=alice_pub,
            fnos_worker_pub_raw=bob_pub,
        )
        v_salt = hashlib.sha256(SALT_PREFIX_V21 + ctx).digest()
        v_prk = hkdf_sha256_extract(v_salt, sh_ab)
        v_ctx_sha = hashlib.sha256(ctx).digest()
        v_kreq = hkdf_sha256_expand(v_prk, b"req\x00" + v_ctx_sha, 32)
        v_kresp = hkdf_sha256_expand(v_prk, b"resp\x00" + v_ctx_sha, 32)
        if v_ctx_sha.hex() != "8a3d4475942af6bee6027d58f24796a966c5fac60f19cd29815df9b548d56d33":
            raise WorkerCryptoError("self_test_v21_context_sha_mismatch")
        if v_kreq.hex() != "7d47c7ea4b7d855f87e1292918b45fbc37df3d8a701af2644574982c9cc5cfa6":
            raise WorkerCryptoError("self_test_v21_k_req_mismatch")
        if v_kresp.hex() != "a0e5ad8052883ee3271d517aa63d4d8d0d3bb9978175a6a6499fa3a43d847810":
            raise WorkerCryptoError("self_test_v21_k_resp_mismatch")

        _SELF_TEST_PASSED = True
        return {
            "ok": True,
            "backend": backend_kind,
            "v21_context_sha256": v_ctx_sha.hex(),
            "v21_k_req_hex": v_kreq.hex(),
            "v21_k_resp_hex": v_kresp.hex(),
        }


class PartitionedNonceStore:
    """
    Per-(client_id, device_id, generation, key_version) disk-persisted replay cache.
    Guarantees:
      - Tenant A flooding its own partition NEVER evicts or exhausts Tenant B's replay cache.
      - Surviving short process restarts: nonces consumed within TTL remain rejected after restart.
      - Private 0700 directory + 0600 files + per-partition flock + atomic fsync/os.replace.
    """

    def __init__(self, state_dir: str, ttl_sec: float = 120.0, max_per_partition: int = 1024):
        self.state_dir = os.path.abspath(state_dir)
        self.ttl_sec = float(ttl_sec)
        self.max_per_partition = int(max_per_partition)
        self._mem_lock = threading.Lock()
        self._base_dir = os.path.join(self.state_dir, "worker-nonces")

    def _ensure_dirs(self):
        for d in (self.state_dir, self._base_dir):
            if os.path.islink(d):
                raise WorkerCryptoError("nonce_store_symlink_forbidden")
            os.makedirs(d, mode=0o700, exist_ok=True)
            os.chmod(d, 0o700)
            st = os.lstat(d)
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or (st.st_mode & 0o077) != 0:
                raise WorkerCryptoError("nonce_store_dir_untrusted")

    def _partition_paths(self, client_id: str, device_id: str, generation: int, key_version: int):
        pkey = f"{client_id}|{device_id.lower()}|{int(generation)}|{int(key_version)}"
        p_hash = hashlib.sha256(pkey.encode("utf-8")).hexdigest()[:32]
        return (
            pkey,
            os.path.join(self._base_dir, f"part_{p_hash}.json"),
            os.path.join(self._base_dir, f".part_{p_hash}.lock"),
        )

    def check_and_record(
        self,
        *,
        client_id: str,
        device_id: str,
        generation: int,
        key_version: int,
        nonce: str,
        now_ep: float = None,
    ) -> tuple:
        """
        Returns (accepted: bool, reason: str).
        Atomically checks replay and persists nonce under per-partition flock.
        """
        n_clean = str(nonce or "").strip().lower()
        if not NONCE_HEX_RE.fullmatch(n_clean):
            return False, "invalid_nonce_format"
        now_v = float(time.time() if now_ep is None else now_ep)
        with self._mem_lock:
            self._ensure_dirs()
            pkey, cache_path, lock_path = self._partition_paths(client_id, device_id, generation, key_version)
            if os.path.islink(cache_path) or os.path.islink(lock_path):
                return False, "nonce_store_symlink_forbidden"
            lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                os.fchmod(lock_fd, 0o600)
                fcntl.flock(lock_fd, fcntl.LOCK_EX)
                entries = {}
                if os.path.lexists(cache_path):
                    if os.path.islink(cache_path):
                        return False, "nonce_store_symlink_forbidden"
                    try:
                        fd_r = os.open(cache_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
                        try:
                            fst_r = os.fstat(fd_r)
                            if (
                                not stat.S_ISREG(fst_r.st_mode)
                                or fst_r.st_uid != os.getuid()
                                or fst_r.st_nlink != 1
                                or (fst_r.st_mode & 0o077) != 0
                                or fst_r.st_size <= 0
                                or fst_r.st_size > 512 * 1024
                            ):
                                return False, "nonce_store_corrupt"
                            raw = os.read(fd_r, 512 * 1024 + 1)
                        finally:
                            os.close(fd_r)
                        if not raw or len(raw) > 512 * 1024:
                            return False, "nonce_store_corrupt"
                        doc = json.loads(raw.decode("utf-8"))
                    except Exception:
                        return False, "nonce_store_corrupt"
                    if (
                        not isinstance(doc, dict)
                        or doc.get("schema_version") != 1
                        or doc.get("partition") != pkey
                        or not isinstance(doc.get("nonces"), dict)
                    ):
                        return False, "nonce_store_corrupt"
                    for k, ts_v in doc["nonces"].items():
                        if (
                            not isinstance(k, str)
                            or not NONCE_HEX_RE.fullmatch(k)
                            or isinstance(ts_v, bool)
                            or not isinstance(ts_v, (int, float))
                        ):
                            return False, "nonce_store_corrupt"
                        if (now_v - float(ts_v)) <= self.ttl_sec:
                            entries[k] = float(ts_v)

                if n_clean in entries:
                    return False, "nonce_replayed"
                if len(entries) >= self.max_per_partition:
                    return False, "nonce_partition_full"

                entries[n_clean] = now_v
                out_doc = {
                    "schema_version": 1,
                    "partition": pkey,
                    "updated_at": now_v,
                    "nonces": entries,
                }
                payload = json.dumps(out_doc, separators=(",", ":")).encode("utf-8")
                tmp_path = f"{cache_path}.tmp.{os.getpid()}.{secrets.token_hex(4)}"
                fd_w = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
                try:
                    os.fchmod(fd_w, 0o600)
                    os.write(fd_w, payload)
                    os.fsync(fd_w)
                finally:
                    os.close(fd_w)
                os.replace(tmp_path, cache_path)
                return True, "ok"
            finally:
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
                except Exception:
                    pass
                os.close(lock_fd)


# ── Stage 2: Ed25519 Signed Deploy Unit & Group Claim Receipt Helpers ───────────

_ED25519_PKCS8_PREFIX = bytes.fromhex("302e020100300506032b657004220420")
_ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")

# 31-character unambiguous claim code alphabet (excludes 0, O, 1, I, L); 20 chars => ~99.1 bits entropy (>80 bits).
CLAIM_CODE_ALPHABET = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"
CLAIM_CODE_LENGTH = 20
CLAIM_CODE_CLEAN_RE = re.compile(r"^[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{20}$")


def normalize_claim_code(raw: str) -> str:
    """Normalizes a user-typed 20-char claim code (case-insensitive, hyphen/space tolerant)."""
    s = re.sub(r"[\s\-_]+", "", str(raw or "").strip().upper())
    return s


def is_valid_claim_code_format(raw: str) -> bool:
    return bool(CLAIM_CODE_CLEAN_RE.fullmatch(normalize_claim_code(raw)))


def format_claim_code_grouped(clean_code: str) -> str:
    c = normalize_claim_code(clean_code)
    if not CLAIM_CODE_CLEAN_RE.fullmatch(c):
        raise WorkerCryptoError("claim_code_format_invalid")
    return "-".join(c[i : i + 5] for i in range(0, 20, 5))


def _decode_ed25519_key_material(raw_val, kind: str) -> tuple:
    """
    Returns ('pem', pem_bytes) or ('der', der_bytes) for an Ed25519 private ('priv') or public ('pub') key.
    Accepts PEM text/bytes, canonical 44-char base64 of 32 raw bytes, 64-char hex, or 32 raw bytes.
    """
    if isinstance(raw_val, str):
        s = raw_val.strip()
        if "-----BEGIN " in s:
            return ("pem", (s + "\n").encode("utf-8"))
        raw_32 = decode_x25519_key_bytes(s, f"ed25519_{kind}")
    elif isinstance(raw_val, (bytes, bytearray)):
        b = bytes(raw_val)
        if b.lstrip().startswith(b"-----BEGIN "):
            return ("pem", b)
        raw_32 = decode_x25519_key_bytes(b, f"ed25519_{kind}")
    else:
        raise WorkerCryptoError(f"ed25519_{kind}_invalid_type")
    prefix = _ED25519_PKCS8_PREFIX if kind == "priv" else _ED25519_SPKI_PREFIX
    return ("der", prefix + raw_32)


def ed25519_generate_keypair() -> tuple:
    """Generates a fresh Ed25519 keypair, returning (priv_pem_str, pub_pem_str)."""
    kind, impl = _resolve_crypto_backend()
    if kind == "cryptography":
        from cryptography.hazmat.primitives.asymmetric import ed25519 as _ed  # type: ignore
        _, ser_mod = impl
        pk = _ed.Ed25519PrivateKey.generate()
        priv_pem = pk.private_bytes(
            encoding=ser_mod.Encoding.PEM,
            format=ser_mod.PrivateFormat.PKCS8,
            encryption_algorithm=ser_mod.NoEncryption(),
        ).decode("utf-8")
        pub_pem = pk.public_key().public_bytes(
            encoding=ser_mod.Encoding.PEM,
            format=ser_mod.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")
        return priv_pem, pub_pem

    openssl_bin = impl
    td = tempfile.mkdtemp(prefix="nsp-ed25519-gen-")
    try:
        os.chmod(td, 0o700)
        p_priv = os.path.join(td, "priv.pem")
        r1 = subprocess.run(
            [openssl_bin, "genpkey", "-algorithm", "ED25519", "-out", p_priv],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=5.0,
            check=False,
        )
        if r1.returncode != 0:
            raise WorkerCryptoError("ed25519_genpkey_failed")
        os.chmod(p_priv, 0o600)
        r2 = subprocess.run(
            [openssl_bin, "pkey", "-in", p_priv, "-pubout"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=5.0,
            check=False,
        )
        if r2.returncode != 0:
            raise WorkerCryptoError("ed25519_pubout_failed")
        with open(p_priv, "r", encoding="utf-8") as f_priv:
            priv_pem = f_priv.read()
        pub_pem = r2.stdout.decode("utf-8")
        return priv_pem, pub_pem
    finally:
        shutil.rmtree(td, ignore_errors=True)


def ed25519_sign(priv_key, message: bytes) -> bytes:
    """Signs raw `message` bytes with Ed25519; returns 64-byte raw signature."""
    if not isinstance(message, (bytes, bytearray)):
        raise WorkerCryptoError("ed25519_message_must_be_bytes")
    msg_b = bytes(message)
    fmt, mat = _decode_ed25519_key_material(priv_key, "priv")
    kind, impl = _resolve_crypto_backend()
    if kind == "cryptography":
        _, ser_mod = impl
        pk = (
            ser_mod.load_pem_private_key(mat, password=None)
            if fmt == "pem"
            else ser_mod.load_der_private_key(mat, password=None)
        )
        sig = pk.sign(msg_b)
        if len(sig) != 64:
            raise WorkerCryptoError("ed25519_signature_length_invalid")
        return sig

    openssl_bin = impl
    td = tempfile.mkdtemp(prefix="nsp-ed25519-sign-")
    try:
        os.chmod(td, 0o700)
        p_key = os.path.join(td, f"priv.{fmt}")
        p_msg = os.path.join(td, "msg.bin")
        p_sig = os.path.join(td, "sig.bin")
        for fp, raw in ((p_key, mat), (p_msg, msg_b)):
            fd = os.open(fp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                os.fchmod(fd, 0o600)
                os.write(fd, raw)
            finally:
                os.close(fd)
        cmd = [
            openssl_bin,
            "pkeyutl",
            "-sign",
            "-inkey",
            p_key,
            "-keyform",
            fmt.upper(),
            "-rawin",
            "-in",
            p_msg,
            "-out",
            p_sig,
        ]
        res = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=5.0,
            check=False,
        )
        if res.returncode != 0 or not os.path.isfile(p_sig):
            raise WorkerCryptoError("ed25519_sign_failed")
        with open(p_sig, "rb") as f_sig:
            sig = f_sig.read()
        if len(sig) != 64:
            raise WorkerCryptoError("ed25519_signature_length_invalid")
        return sig
    finally:
        shutil.rmtree(td, ignore_errors=True)


def ed25519_verify(pub_key, message: bytes, signature: bytes) -> bool:
    """Verifies a 64-byte raw Ed25519 signature over `message`. Fail-closed (returns False on any error)."""
    try:
        if not isinstance(message, (bytes, bytearray)) or not isinstance(signature, (bytes, bytearray)):
            return False
        sig_b = bytes(signature)
        if len(sig_b) != 64:
            return False
        msg_b = bytes(message)
        fmt, mat = _decode_ed25519_key_material(pub_key, "pub")
        kind, impl = _resolve_crypto_backend()
        if kind == "cryptography":
            _, ser_mod = impl
            pub = (
                ser_mod.load_pem_public_key(mat)
                if fmt == "pem"
                else ser_mod.load_der_public_key(mat)
            )
            pub.verify(sig_b, msg_b)
            return True

        openssl_bin = impl
        td = tempfile.mkdtemp(prefix="nsp-ed25519-ver-")
        try:
            os.chmod(td, 0o700)
            p_key = os.path.join(td, f"pub.{fmt}")
            p_msg = os.path.join(td, "msg.bin")
            p_sig = os.path.join(td, "sig.bin")
            for fp, raw in ((p_key, mat), (p_msg, msg_b), (p_sig, sig_b)):
                fd = os.open(fp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
                try:
                    os.fchmod(fd, 0o600)
                    os.write(fd, raw)
                finally:
                    os.close(fd)
            res = subprocess.run(
                [
                    openssl_bin,
                    "pkeyutl",
                    "-verify",
                    "-pubin",
                    "-inkey",
                    p_key,
                    "-keyform",
                    fmt.upper(),
                    "-rawin",
                    "-in",
                    p_msg,
                    "-sigfile",
                    p_sig,
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=5.0,
                check=False,
            )
            return res.returncode == 0
        finally:
            shutil.rmtree(td, ignore_errors=True)
    except Exception:
        return False


def build_deploy_unit_signing_payload(fields: dict) -> bytes:
    """
    Canonical ASCII signing input for V2.1 Ed25519 detached deploy-unit signature (`NSP-FNOS-DEPLOY-UNIT-V1`).
    Explicitly binds BOTH `unit_file_sha256` (raw delivered bytes) AND `unit_content_sha256` (canonical core),
    and encodes unbound group as `chat_id_sha256=UNBOUND` and unassigned device as `UNASSIGNED`.
    """
    def _val(name: str) -> str:
        v = fields.get(name)
        s = str(v if v is not None else "").strip()
        if "\n" in s or "\r" in s or "\x00" in s:
            raise WorkerCryptoError(f"deploy_sig_field_control_char:{name}")
        return s

    lines = [
        "NSP-FNOS-DEPLOY-UNIT-V1",
        f"key_id={_val('key_id')}",
        f"env={_val('env')}",
        f"receiver_id={_val('receiver_id')}",
        f"action={_val('action')}",
        f"account_id={_val('account_id')}",
        f"delivery_id={_val('delivery_id').lower()}",
        f"generation={_val('generation')}",
        f"configuration_version={_val('configuration_version')}",
        f"revision={_val('revision')}",
        f"request_id={_val('request_id')}",
        f"client_id={_val('client_id').lower()}",
        f"device_id={_val('device_id') or 'UNASSIGNED'}",
        f"device_commitment={(_val('device_commitment') or 'UNASSIGNED')}",
        f"app_id_sha256={_val('app_id_sha256').lower()}",
        f"chat_id_sha256={(_val('chat_id_sha256') or 'UNBOUND')}",
        f"isolated_menu_port={_val('isolated_menu_port')}",
        f"unit_file_sha256={_val('unit_file_sha256').lower()}",
        f"unit_content_sha256={_val('unit_content_sha256').lower()}",
        f"issued_at={_val('issued_at')}",
        f"expires_at={_val('expires_at')}",
    ]
    return ("\n".join(lines) + "\n").encode("utf-8")


def build_group_claim_receipt_signing_payload(fields: dict) -> bytes:
    """
    Canonical ASCII signing input for `xr30_fnos_group_claim_receipt_v1` sent from fnOS bot back to Auth.
    """
    def _val(name: str) -> str:
        v = fields.get(name)
        s = str(v if v is not None else "").strip()
        if "\n" in s or "\r" in s or "\x00" in s:
            raise WorkerCryptoError(f"receipt_sig_field_control_char:{name}")
        return s

    raw_ids = fields.get("group_menu_item_ids") or []
    menu_ids = ",".join(sorted(str(x).strip() for x in raw_ids if str(x).strip()))
    lines = [
        "NSP-FNOS-GROUP-CLAIM-RECEIPT-V1",
        f"key_id={_val('key_id')}",
        f"env={_val('env')}",
        f"receiver_id={_val('receiver_id')}",
        f"account_id={_val('account_id')}",
        f"delivery_id={_val('delivery_id').lower()}",
        f"generation={_val('generation')}",
        f"revision={_val('revision')}",
        f"client_id={_val('client_id').lower()}",
        f"app_id_sha256={_val('app_id_sha256').lower()}",
        f"chat_id_sha256={_val('chat_id_sha256').lower()}",
        f"claimed_by_open_id_sha256={_val('claimed_by_open_id_sha256').lower()}",
        f"claimed_at_cst={_val('claimed_at_cst')}",
        f"group_menu_status={_val('group_menu_status')}",
        f"group_menu_item_ids={menu_ids}",
    ]
    return ("\n".join(lines) + "\n").encode("utf-8")


if __name__ == "__main__":
    print(json.dumps(ensure_crypto_self_test(), ensure_ascii=False, indent=2))
