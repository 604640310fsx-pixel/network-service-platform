#!/usr/bin/env python3
"""
Shared Tailscale-Only XR30 Worker Gateway (`xr30_worker_dispatcher.py`)

V2.1 Architecture:
  - Production default binds strictly to fnOS Tailscale IPv4 (`100.64.0.0/10`) port `28462`.
  - Loopback test listen (`127.0.0.1:<port>`) is FORBIDDEN by default and enabled ONLY via
    explicit `--allow-offline-loopback-test` CLI flag (never enabled by config alone).
  - Holds ZERO tenant X25519 private keys, ZERO tenant Feishu App Secrets, and ZERO master key.
  - Reads peer IP exclusively from TCP socket `peername` (rejects any inbound `X-NSP-Gateway-*`
    or duplicate `X-NSP-Worker-*` / `Content-Length` / `Transfer-Encoding` headers).
  - Enforces exact body limits BEFORE forwarding:
      * V2.1 mode (`x25519_hkdf_v2_1`): `rec-status` <= 96 KiB (98304B), control paths <= 16 KiB (16384B).
      * Legacy compatibility (`legacy_hmac_file_v1`, `xr30-fsx` only): `rec-status` <= 128 KiB (131072B), control <= 16 KiB.
  - Computes a request-bound, non-transplantable `X-NSP-Gateway-Proof` using that tenant's dedicated
    0600 gateway proof secret, and forwards exact unmodified path, worker headers, and body bytes to
    that tenant's isolated backend (`unix_socket` or leased `loopback_tcp` port).
  - Never falls back to a default tenant; never touches `:8443` / `:28460` Feishu menu paths.
"""
import argparse
import asyncio
import hashlib
import hmac
import json
import os
import re
import signal
import stat
import sys

SCRIPT_DIR = os.path.dirname(os.path.realpath(os.path.abspath(__file__)))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import xr30_worker_crypto as wc  # noqa: E402

ROUTES_KIND = "xr30_worker_gateway_routes_v1"
DEFAULT_LISTEN_PORT = 28462
FORBIDDEN_BACKEND_PORTS = frozenset({18799, 28460, 28461, 28462})
FORBIDDEN_ISOLATED_TAILSCALE_PORTS = frozenset({18799, 28460, 28461, 28462})
ALLOWED_PATHS = frozenset({
    "/v1/xr30-speedtest/poll",
    "/v1/xr30-speedtest/progress",
    "/v1/xr30-speedtest/result",
    "/v1/xr30-speedtest/rec-status",
})
V21_MAX_REC_BODY = 96 * 1024       # 98,304 bytes
LEGACY_MAX_REC_BODY = 128 * 1024   # 131,072 bytes
MAX_CONTROL_BODY = 16 * 1024       # 16,384 bytes
MAX_HEADER_COUNT = 64
MAX_HEADER_LINE_BYTES = 4096
MAX_BACKEND_RESP_BYTES = 64 * 1024

UNIQUE_CHECK_HEADERS = frozenset({
    "host",
    "content-length",
    "transfer-encoding",
    "x-nsp-worker-client",
    "x-nsp-worker-device",
    "x-nsp-worker-ts",
    "x-nsp-worker-nonce",
    "x-nsp-worker-sig",
    "x-nsp-worker-key-ver",
})
FORWARD_WORKER_HEADERS = (
    ("X-NSP-Worker-Client", "x-nsp-worker-client"),
    ("X-NSP-Worker-Device", "x-nsp-worker-device"),
    ("X-NSP-Worker-TS", "x-nsp-worker-ts"),
    ("X-NSP-Worker-Nonce", "x-nsp-worker-nonce"),
    ("X-NSP-Worker-Sig", "x-nsp-worker-sig"),
    ("X-NSP-Worker-Key-Ver", "x-nsp-worker-key-ver"),
)


def is_strict_tailnet_ipv4(raw_ip: str) -> bool:
    s = str(raw_ip or "").strip()
    parts = s.split(".")
    if len(parts) != 4:
        return False
    nums = []
    for p in parts:
        if not p.isdigit() or (len(p) > 1 and p.startswith("0")) or len(p) > 3:
            return False
        n = int(p)
        if not (0 <= n <= 255):
            return False
        nums.append(n)
    return nums[0] == 100 and 64 <= nums[1] <= 127


def _no_dup_pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate_json_key:{k}")
        out[k] = v
    return out


def _read_strict_0600_json(path: str, max_bytes: int = 131072) -> dict:
    s = str(path or "").strip()
    if not s or "\x00" in s or not os.path.isabs(s) or ".." in s.split("/"):
        raise ValueError("routes_path_invalid")
    norm = os.path.normpath(s)
    parent = os.path.dirname(norm)
    st_p = os.lstat(parent)
    if stat.S_ISLNK(st_p.st_mode) or not stat.S_ISDIR(st_p.st_mode) or st_p.st_uid != os.getuid() or (st_p.st_mode & 0o077) != 0:
        raise ValueError("routes_parent_dir_must_be_0700_owned")
    if os.path.islink(norm):
        raise ValueError("routes_file_symlink_forbidden")
    fd = os.open(norm, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        fst = os.fstat(fd)
        if (
            not stat.S_ISREG(fst.st_mode)
            or fst.st_uid != os.getuid()
            or fst.st_nlink != 1
            or (fst.st_mode & 0o777) != 0o600
            or fst.st_size <= 0
            or fst.st_size > max_bytes
        ):
            raise ValueError("routes_file_untrusted")
        raw = os.read(fd, max_bytes + 1)
    finally:
        os.close(fd)
    if not raw or len(raw) > max_bytes:
        raise ValueError("routes_file_size_invalid")
    doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dup_pairs)
    if not isinstance(doc, dict):
        raise ValueError("routes_json_not_object")
    return doc


def load_validated_routes(
    routes_path: str,
    allow_offline_loopback_test: bool = False,
    allow_isolated_nonprod_tailscale_port: int = 0,
) -> dict:
    doc = _read_strict_0600_json(routes_path)
    if doc.get("schema_version") != 1 or doc.get("kind") != ROUTES_KIND:
        raise ValueError("routes_schema_or_kind_invalid")

    env_s = str(doc.get("env") or "").strip()
    recv_s = str(doc.get("receiver_id") or "").strip()
    if not wc.ENV_RE.fullmatch(env_s) or not wc.RECEIVER_ID_RE.fullmatch(recv_s):
        raise ValueError("routes_env_or_receiver_invalid")

    listen_ip = str(doc.get("listen_ip") or "").strip()
    listen_port = doc.get("listen_port", DEFAULT_LISTEN_PORT)
    if isinstance(listen_port, bool) or not isinstance(listen_port, int):
        raise ValueError("routes_listen_port_invalid")
    if isinstance(allow_isolated_nonprod_tailscale_port, bool) or not isinstance(allow_isolated_nonprod_tailscale_port, int):
        raise ValueError("routes_isolated_tailscale_port_flag_invalid")

    if allow_offline_loopback_test and listen_ip == "127.0.0.1":
        if not (1024 <= listen_port <= 65535) and listen_port != 0:
            raise ValueError("routes_loopback_listen_port_invalid")
    else:
        if not is_strict_tailnet_ipv4(listen_ip):
            raise ValueError("routes_listen_ip_must_be_tailscale_ipv4")
        if allow_isolated_nonprod_tailscale_port > 0:
            if env_s.lower() in ("prod", "production"):
                raise ValueError("routes_isolated_tailscale_port_forbidden_in_prod")
            if (
                not (1024 <= allow_isolated_nonprod_tailscale_port <= 65535)
                or allow_isolated_nonprod_tailscale_port in FORBIDDEN_ISOLATED_TAILSCALE_PORTS
            ):
                raise ValueError("routes_isolated_tailscale_port_invalid")
            if listen_port != allow_isolated_nonprod_tailscale_port:
                raise ValueError("routes_listen_port_must_match_isolated_flag")
        elif listen_port != DEFAULT_LISTEN_PORT:
            raise ValueError("routes_listen_port_must_be_28462")

    raw_routes = doc.get("routes")
    if not isinstance(raw_routes, dict):
        raise ValueError("routes_map_invalid")

    validated = {}
    seen_devices = set()
    seen_backends = set()
    seen_gw_secret_digests = set()

    for cid_key, rspec in raw_routes.items():
        if not isinstance(rspec, dict):
            raise ValueError(f"route_not_object:{cid_key}")
        cid = str(rspec.get("client_id") or cid_key).strip()
        if cid != cid_key or not wc.CID_RE.fullmatch(cid):
            raise ValueError(f"route_client_id_invalid:{cid_key}")
        if rspec.get("enabled") is not True:
            continue

        dev_id = str(rspec.get("device_id") or "").strip().lower()
        if not wc.UUID_LOWER_RE.fullmatch(dev_id):
            raise ValueError(f"route_device_id_invalid:{cid}")
        if dev_id in seen_devices:
            raise ValueError(f"route_duplicate_device_id:{cid}")
        seen_devices.add(dev_id)

        os_obj = rspec.get("order_scope")
        if (
            not isinstance(os_obj, dict)
            or isinstance(os_obj.get("account_id"), bool)
            or not isinstance(os_obj.get("account_id"), int)
            or os_obj["account_id"] < 1
            or isinstance(os_obj.get("generation"), bool)
            or not isinstance(os_obj.get("generation"), int)
            or os_obj["generation"] < 1
            or not wc.UUID_LOWER_RE.fullmatch(str(os_obj.get("delivery_id") or "").strip().lower())
        ):
            raise ValueError(f"route_order_scope_invalid:{cid}")

        auth_mode = str(rspec.get("auth_mode") or wc.AUTH_MODE_V21).strip()
        if auth_mode not in (wc.AUTH_MODE_V21, wc.AUTH_MODE_LEGACY):
            raise ValueError(f"route_auth_mode_invalid:{cid}")
        if auth_mode == wc.AUTH_MODE_LEGACY and cid != "xr30-fsx":
            raise ValueError(f"route_legacy_mode_only_for_xr30_fsx:{cid}")

        key_version = rspec.get("key_version", 1 if auth_mode == wc.AUTH_MODE_V21 else 0)
        if isinstance(key_version, bool) or not isinstance(key_version, int):
            raise ValueError(f"route_key_version_invalid:{cid}")
        if auth_mode == wc.AUTH_MODE_V21 and key_version < 1:
            raise ValueError(f"route_v21_key_version_must_be_ge_1:{cid}")

        allowed_ip = str(rspec.get("allowed_xr30_ip") or "").strip()
        if allow_offline_loopback_test and allowed_ip == "127.0.0.1":
            pass
        elif not is_strict_tailnet_ipv4(allowed_ip) or allowed_ip == listen_ip:
            raise ValueError(f"route_allowed_xr30_ip_invalid:{cid}")

        gw_secret_path = str(rspec.get("gateway_proof_secret_file") or "").strip()
        gw_secret = wc.read_strict_0600_key_file(gw_secret_path, min_bytes=32, max_bytes=4096, label="gateway_proof_secret")
        gw_secret_digest = hashlib.sha256(gw_secret).hexdigest()
        if gw_secret_digest in seen_gw_secret_digests:
            raise ValueError(f"route_duplicate_gateway_proof_secret:{cid}")
        seen_gw_secret_digests.add(gw_secret_digest)

        btype = str(rspec.get("backend_type") or "").strip()
        if btype == "unix_socket":
            sock_path = str(rspec.get("backend_unix_socket") or "").strip()
            if not sock_path or "\x00" in sock_path or not os.path.isabs(sock_path) or ".." in sock_path.split("/"):
                raise ValueError(f"route_unix_socket_invalid:{cid}")
            sock_norm = os.path.normpath(sock_path)
            if "/vip-workspaces/" in (sock_norm + "/"):
                raise ValueError(f"route_unix_socket_inside_workspace_forbidden:{cid}")
            bkey = f"unix:{sock_norm}"
            backend = {"type": "unix_socket", "path": sock_norm}
        elif btype == "loopback_tcp":
            bhost = str(rspec.get("backend_host") or "127.0.0.1").strip()
            bport = rspec.get("backend_port")
            if (
                bhost != "127.0.0.1"
                or isinstance(bport, bool)
                or not isinstance(bport, int)
                or not (1024 <= bport <= 65535)
                or bport in FORBIDDEN_BACKEND_PORTS
            ):
                raise ValueError(f"route_loopback_tcp_invalid:{cid}")
            bkey = f"tcp:127.0.0.1:{bport}"
            backend = {"type": "loopback_tcp", "host": "127.0.0.1", "port": bport}
        else:
            raise ValueError(f"route_backend_type_invalid:{cid}")

        if bkey in seen_backends:
            raise ValueError(f"route_duplicate_backend:{cid}")
        seen_backends.add(bkey)

        validated[cid] = {
            "client_id": cid,
            "device_id": dev_id,
            "order_scope": {
                "account_id": int(os_obj["account_id"]),
                "delivery_id": str(os_obj["delivery_id"]).strip().lower(),
                "generation": int(os_obj["generation"]),
            },
            "auth_mode": auth_mode,
            "key_version": key_version,
            "allowed_xr30_ip": allowed_ip,
            "gateway_proof_secret": gw_secret,
            "backend": backend,
            "max_rec_body": V21_MAX_REC_BODY if auth_mode == wc.AUTH_MODE_V21 else LEGACY_MAX_REC_BODY,
            "max_control_body": MAX_CONTROL_BODY,
        }

    return {
        "env": env_s,
        "receiver_id": recv_s,
        "listen_ip": listen_ip,
        "listen_port": listen_port,
        "routes": validated,
    }


async def _send_json_response(writer, code_int: int, code_txt: str, obj: dict):
    body = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    hdr = (
        f"HTTP/1.1 {code_int} {code_txt}\r\n"
        "Content-Type: application/json; charset=utf-8\r\n"
        "Cache-Control: no-store\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii")
    writer.write(hdr + body)
    await writer.drain()


async def _forward_to_tenant_backend(route: dict, raw_path: str, hdrs: dict, body_bytes: bytes, peer_ip: str, gw_proof: str) -> bytes:
    backend = route["backend"]
    if backend["type"] == "unix_socket":
        sock_path = backend["path"]
        parent = os.path.dirname(sock_path)
        st_p = os.lstat(parent)
        if stat.S_ISLNK(st_p.st_mode) or not stat.S_ISDIR(st_p.st_mode) or st_p.st_uid != os.getuid() or (st_p.st_mode & 0o077) != 0:
            raise ValueError("backend_socket_parent_untrusted")
        st_s = os.lstat(sock_path)
        if stat.S_ISLNK(st_s.st_mode) or not stat.S_ISSOCK(st_s.st_mode) or st_s.st_uid != os.getuid() or (st_s.st_mode & 0o077) != 0:
            raise ValueError("backend_socket_untrusted")
        b_reader, b_writer = await asyncio.wait_for(asyncio.open_unix_connection(sock_path), timeout=4.0)
    else:
        b_reader, b_writer = await asyncio.wait_for(
            asyncio.open_connection(backend["host"], backend["port"]), timeout=4.0
        )

    try:
        lines = [
            f"POST {raw_path} HTTP/1.1",
            "Host: 127.0.0.1",
            "Content-Type: application/json",
            f"Content-Length: {len(body_bytes)}",
            "Connection: close",
        ]
        for out_name, low_key in FORWARD_WORKER_HEADERS:
            if low_key in hdrs:
                lines.append(f"{out_name}: {hdrs[low_key]}")
        lines.append(f"X-NSP-Gateway-Verified-Peer-IP: {peer_ip}")
        lines.append(f"X-NSP-Gateway-Proof: {gw_proof}")
        req_bytes = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body_bytes
        b_writer.write(req_bytes)
        await b_writer.drain()

        chunks = []
        total = 0
        while True:
            chunk = await asyncio.wait_for(b_reader.read(8192), timeout=8.0)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_BACKEND_RESP_BYTES:
                raise ValueError("backend_response_too_large")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        try:
            b_writer.close()
            await b_writer.wait_closed()
        except Exception:
            pass


class WorkerGatewayServer:
    def __init__(
        self,
        routes_path: str,
        allow_offline_loopback_test: bool = False,
        allow_isolated_nonprod_tailscale_port: int = 0,
    ):
        self.routes_path = os.path.abspath(routes_path)
        self.allow_offline_loopback_test = bool(allow_offline_loopback_test)
        self.allow_isolated_nonprod_tailscale_port = int(allow_isolated_nonprod_tailscale_port or 0)
        self.initial_cfg = load_validated_routes(
            self.routes_path,
            allow_offline_loopback_test=self.allow_offline_loopback_test,
            allow_isolated_nonprod_tailscale_port=self.allow_isolated_nonprod_tailscale_port,
        )
        self.server = None
        self.bound_port = self.initial_cfg["listen_port"]

    async def handle_client(self, reader, writer):
        try:
            peer = writer.get_extra_info("peername")
            peer_ip = str(peer[0]) if isinstance(peer, tuple) and peer else ""
            if not peer_ip:
                await _send_json_response(writer, 403, "Forbidden", {"ok": False, "error": "source_ip_missing"})
                return

            req_line = await asyncio.wait_for(reader.readline(), timeout=5.0)
            if not req_line or len(req_line) > 1024:
                await _send_json_response(writer, 400, "Bad Request", {"ok": False, "error": "bad_request_line"})
                return
            parts = req_line.decode("ascii", errors="ignore").strip().split()
            if len(parts) < 2:
                await _send_json_response(writer, 400, "Bad Request", {"ok": False, "error": "bad_request_line"})
                return
            method, raw_path = parts[0].upper(), parts[1]
            if method != "POST":
                await _send_json_response(writer, 405, "Method Not Allowed", {"ok": False, "error": "method_not_allowed"})
                return
            if raw_path not in ALLOWED_PATHS:
                await _send_json_response(writer, 404, "Not Found", {"ok": False, "error": "unknown_path"})
                return

            hdrs = {}
            header_count = 0
            while True:
                hline = await asyncio.wait_for(reader.readline(), timeout=5.0)
                if not hline or hline in (b"\r\n", b"\n"):
                    break
                header_count += 1
                if header_count > MAX_HEADER_COUNT or len(hline) > MAX_HEADER_LINE_BYTES:
                    await _send_json_response(writer, 400, "Bad Request", {"ok": False, "error": "headers_limit_exceeded"})
                    return
                if b":" not in hline:
                    await _send_json_response(writer, 400, "Bad Request", {"ok": False, "error": "malformed_header"})
                    return
                raw_k, raw_v = hline.decode("latin-1", errors="strict").split(":", 1)
                hk = raw_k.strip().lower()
                hv = raw_v.strip()
                if not hk or "\r" in hv or "\n" in hv:
                    await _send_json_response(writer, 400, "Bad Request", {"ok": False, "error": "malformed_header"})
                    return
                if hk.startswith("x-nsp-gateway-"):
                    await _send_json_response(writer, 400, "Bad Request", {"ok": False, "error": "forged_internal_header_forbidden"})
                    return
                if hk == "transfer-encoding":
                    await _send_json_response(writer, 400, "Bad Request", {"ok": False, "error": "transfer_encoding_forbidden"})
                    return
                if (hk in UNIQUE_CHECK_HEADERS or hk.startswith("x-nsp-worker-")) and hk in hdrs:
                    await _send_json_response(writer, 400, "Bad Request", {"ok": False, "error": "duplicate_header_forbidden"})
                    return
                hdrs[hk] = hv

            # Reload routes strictly on each request (supports atomic hot route additions without restart)
            try:
                cur_cfg = load_validated_routes(
                    self.routes_path,
                    allow_offline_loopback_test=self.allow_offline_loopback_test,
                    allow_isolated_nonprod_tailscale_port=self.allow_isolated_nonprod_tailscale_port,
                )
            except Exception:
                await _send_json_response(writer, 503, "Service Unavailable", {"ok": False, "error": "gateway_routes_untrusted"})
                return

            h_cid = hdrs.get("x-nsp-worker-client", "")
            h_dev = hdrs.get("x-nsp-worker-device", "").lower()
            h_ts = hdrs.get("x-nsp-worker-ts", "")
            h_nonce = hdrs.get("x-nsp-worker-nonce", "").lower()
            h_sig = hdrs.get("x-nsp-worker-sig", "").lower()
            h_kver = hdrs.get("x-nsp-worker-key-ver", "")

            if (
                not wc.CID_RE.fullmatch(h_cid)
                or not wc.UUID_LOWER_RE.fullmatch(h_dev)
                or not h_ts.isdigit()
                or not wc.NONCE_HEX_RE.fullmatch(h_nonce)
                or not wc.HEX64_RE.fullmatch(h_sig)
            ):
                await _send_json_response(writer, 401, "Unauthorized", {"ok": False, "error": "invalid_worker_headers"})
                return

            route = cur_cfg["routes"].get(h_cid)
            if not route:
                await _send_json_response(writer, 403, "Forbidden", {"ok": False, "error": "unknown_tenant_route"})
                return
            if not hmac.compare_digest(h_dev, route["device_id"]):
                await _send_json_response(writer, 403, "Forbidden", {"ok": False, "error": "device_id_mismatch"})
                return
            if not hmac.compare_digest(peer_ip, route["allowed_xr30_ip"]):
                await _send_json_response(writer, 403, "Forbidden", {"ok": False, "error": "source_ip_forbidden"})
                return
            if route["auth_mode"] == wc.AUTH_MODE_V21:
                if not h_kver.isdigit() or int(h_kver) != route["key_version"]:
                    await _send_json_response(writer, 401, "Unauthorized", {"ok": False, "error": "key_version_mismatch"})
                    return

            raw_cl = hdrs.get("content-length", "")
            if not raw_cl.isdigit():
                await _send_json_response(writer, 411, "Length Required", {"ok": False, "error": "content_length_required"})
                return
            clen = int(raw_cl)
            max_body = route["max_rec_body"] if raw_path == "/v1/xr30-speedtest/rec-status" else route["max_control_body"]
            if clen <= 0 or clen > max_body:
                await _send_json_response(writer, 413, "Payload Too Large", {"ok": False, "error": "body_size_invalid"})
                return

            body_bytes = await asyncio.wait_for(reader.readexactly(clen), timeout=5.0)
            try:
                req_obj = json.loads(body_bytes.decode("utf-8"), object_pairs_hook=_no_dup_pairs)
            except Exception:
                await _send_json_response(writer, 400, "Bad Request", {"ok": False, "error": "invalid_json"})
                return
            req_os = req_obj.get("order_scope") if isinstance(req_obj, dict) else None
            exp_os = route["order_scope"]
            if (
                not isinstance(req_obj, dict)
                or req_obj.get("client_id") != route["client_id"]
                or str(req_obj.get("device_id") or "").strip().lower() != route["device_id"]
                or not isinstance(req_os, dict)
                or set(req_os.keys()) != {"account_id", "delivery_id", "generation"}
                or isinstance(req_os.get("account_id"), bool)
                or req_os.get("account_id") != exp_os["account_id"]
                or isinstance(req_os.get("generation"), bool)
                or req_os.get("generation") != exp_os["generation"]
                or str(req_os.get("delivery_id") or "").strip().lower() != exp_os["delivery_id"]
            ):
                await _send_json_response(writer, 403, "Forbidden", {"ok": False, "error": "order_scope_mismatch"})
                return

            gw_proof = wc.compute_gateway_origin_proof(
                route["gateway_proof_secret"], peer_ip, raw_path, h_ts, h_nonce, body_bytes
            )

            try:
                raw_resp = await _forward_to_tenant_backend(route, raw_path, hdrs, body_bytes, peer_ip, gw_proof)
            except Exception:
                await _send_json_response(writer, 502, "Bad Gateway", {"ok": False, "error": "tenant_backend_unavailable"})
                return

            if not raw_resp.startswith(b"HTTP/1.1 "):
                await _send_json_response(writer, 502, "Bad Gateway", {"ok": False, "error": "tenant_backend_invalid_response"})
                return
            writer.write(raw_resp)
            await writer.drain()
        except asyncio.IncompleteReadError:
            try:
                await _send_json_response(writer, 400, "Bad Request", {"ok": False, "error": "incomplete_body"})
            except Exception:
                pass
        except Exception:
            try:
                await _send_json_response(writer, 500, "Internal Server Error", {"ok": False, "error": "gateway_internal_error"})
            except Exception:
                pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def start(self):
        self.server = await asyncio.start_server(
            self.handle_client,
            self.initial_cfg["listen_ip"],
            self.initial_cfg["listen_port"],
        )
        sock = self.server.sockets[0]
        self.bound_port = int(sock.getsockname()[1])
        return self.bound_port

    async def stop(self):
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()
            self.server = None


async def _serve_forever(
    routes_path: str,
    allow_offline_loopback_test: bool,
    allow_isolated_nonprod_tailscale_port: int = 0,
):
    gw = WorkerGatewayServer(
        routes_path,
        allow_offline_loopback_test=allow_offline_loopback_test,
        allow_isolated_nonprod_tailscale_port=allow_isolated_nonprod_tailscale_port,
    )
    port = await gw.start()
    stop_ev = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, stop_ev.set)
        except Exception:
            pass
    sys.stdout.write(json.dumps({
        "status": "listening",
        "listen_ip": gw.initial_cfg["listen_ip"],
        "listen_port": port,
        "offline_loopback_test": allow_offline_loopback_test,
        "isolated_nonprod_tailscale_port": allow_isolated_nonprod_tailscale_port,
        "route_count": len(gw.initial_cfg["routes"]),
    }, ensure_ascii=False) + "\n")
    sys.stdout.flush()
    await stop_ev.wait()
    await gw.stop()


def main():
    ap = argparse.ArgumentParser(description="Shared Tailscale-only XR30 :28462 worker gateway dispatcher")
    ap.add_argument("--routes-file", required=True, help="Path to 0600 xr30_worker_gateway_routes_v1 JSON inside 0700 dir")
    ap.add_argument(
        "--allow-offline-loopback-test",
        action="store_true",
        default=False,
        help="Explicit offline test flag ONLY: permit 127.0.0.1 listen/peer (default False; NEVER enable in production)",
    )
    ap.add_argument(
        "--allow-isolated-nonprod-tailscale-port",
        type=int,
        default=0,
        help="Explicit non-prod isolated Tailscale worker port (e.g. 28472; default 0 keeps strict :28462, forbidden in prod)",
    )
    ap.add_argument("--validate-only", action="store_true", default=False, help="Validate routes manifest and exit")
    args = ap.parse_args()

    try:
        cfg = load_validated_routes(
            args.routes_file,
            allow_offline_loopback_test=args.allow_offline_loopback_test,
            allow_isolated_nonprod_tailscale_port=args.allow_isolated_nonprod_tailscale_port,
        )
    except Exception as exc:
        sys.stderr.write(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False) + "\n")
        return 2

    if args.validate_only:
        print(json.dumps({
            "ok": True,
            "listen_ip": cfg["listen_ip"],
            "listen_port": cfg["listen_port"],
            "routes": sorted(cfg["routes"].keys()),
        }, ensure_ascii=False, indent=2))
        return 0

    asyncio.run(
        _serve_forever(
            args.routes_file,
            args.allow_offline_loopback_test,
            args.allow_isolated_nonprod_tailscale_port,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
