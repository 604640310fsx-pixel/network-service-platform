#!/usr/bin/env python3
"""
Single minimal stdlib loopback HTTP dispatcher (`127.0.0.1:28460`) for shared Tailscale Funnel HTTPS `:8443`
`/feishu-menu` routing across isolated single-tenant `feishu_ws_bot.py` instances.

Security & isolation invariants:
  - One-time Funnel mount ONLY: `tailscale funnel --bg --https=8443 --set-path=/feishu-menu http://127.0.0.1:28460/feishu-menu`
    (zero per-tenant sudo / Funnel edits; port 443 and legacy 18799 untouched).
  - Binds strictly `127.0.0.1` (default port 28460). NEVER sees, reads, or stores ANY tenant App Secret.
  - Reads ONLY a controlled 0700/0600 regular non-symlink same-UID (`nlink == 1`) local route manifest
    (`xr30_feishu_shared_menu_routes_v1`) mapping `safeCid -> 127.0.0.1:<port>`.
  - Fail-closed route validation on startup & hot-reload: rejects duplicate JSON keys/cid, duplicate loopback_port,
    self listen port (28460), legacy prod port (18799), non-127.0.0.1 target, or bad HTTPS base URL.
  - Strict request gate BEFORE forwarding:
      * Method MUST be `GET` (else 405).
      * `Host` MUST exactly match approved shared host (e.g. `<host>:8443`; else 421).
      * Raw target MUST start with `/feishu-menu/` (else 404), contain NO `?`/`#`/`%`/`..`/`//`, and match exact
        `^/feishu-menu/([a-z0-9][a-z0-9_-]{1,31})/(run_speedtest|last_session|ask_ai)/([0-9a-f]{24})$` (else 403).
      * Unknown `cid` -> 404.
  - Forwards ONLY unmodified `GET <raw_target>` + verified `Host` + `Connection: close` to `127.0.0.1:<tenant_port>`,
    stripping ALL external headers (`Authorization`, `Cookie`, `X-Forwarded-*`, etc.) so each tenant's own original
    `feishu_ws_bot.py` handler independently verifies HMAC signature, tenant scope, chat binding, and throttling.
"""
import argparse
import asyncio
import datetime
import errno
import fcntl
import hashlib
import hmac
import json
import os
import re
import shlex
import signal
import socket
import stat
import subprocess
import sys
import time
import urllib.parse

ROUTES_KIND = "xr30_feishu_shared_menu_routes_v1"
APPROVED_ORDERS_KIND = "xr30_fnos_approved_route_orders_v1"
REMOTE_REGISTER_KIND = "xr30_feishu_shared_menu_route_register_v1"
REMOTE_RECEIPT_KIND = "xr30_feishu_shared_menu_route_receipt_v1"
REMOTE_TELEMETRY_PUSH_KIND = "xr30_feishu_sanitized_telemetry_push_v1"
REMOTE_TELEMETRY_RECEIPT_KIND = "xr30_feishu_sanitized_telemetry_receipt_v1"
REMOTE_TELEMETRY_STATE_KIND = "xr30_fnos_sanitized_telemetry_state_v1"
DEFAULT_LISTEN_PORT = 28460
FORBIDDEN_LEGACY_PORT = 18799
MAX_ROUTES_BYTES = 128 * 1024
MAX_REMOTE_STDIN_BYTES = 4096
MAX_REMOTE_TELEMETRY_STDIN_BYTES = 192 * 1024
MAX_UPSTREAM_RESP_BYTES = 64 * 1024
CST = datetime.timezone(datetime.timedelta(hours=8))

SAFE_CID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,31}$")
HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
CST_DATETIME_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2}):(\d{2})$")
TELEMETRY_FORBIDDEN_KEYS = frozenset({
    "app_secret",
    "app_id",
    "vip_chat_id",
    "chat_id",
    "private_key",
    "password",
    "api_token",
    "webhook",
    "vip_feishu_webhook",
    "internal_ops_webhook",
    "ssh_key",
    "auth_token",
})
TELEMETRY_FORBIDDEN_TEXT_RE = re.compile(
    r"(?:oc_[A-Za-z0-9_-]{8,}|cli_[A-Za-z0-9]{10,}|tskey-[A-Za-z0-9_-]+|sk-[A-Za-z0-9_-]{16,}|Bearer\s+[A-Za-z0-9._-]{16,}|BEGIN [A-Z ]*PRIVATE KEY|\b(?:\d{1,3}\.){3}\d{1,3}\b)"
)
REMOTE_REGISTER_REQUIRED_KEYS = frozenset({
    "schema_version",
    "kind",
    "client_id",
    "binding_mode",
    "loopback_port",
    "public_menu_base_url",
    "account_id",
    "delivery_id",
    "generation",
    "chat_id_sha256",
    "app_id_sha256",
})
REMOTE_TELEMETRY_REQUIRED_KEYS = frozenset({
    "schema_version",
    "kind",
    "client_id",
    "account_id",
    "delivery_id",
    "generation",
    "app_id_sha256",
    "chat_id_sha256",
    "loopback_port",
    "snapshot_generated_epoch",
    "snapshot_generated_at_cst",
    "sanitized_status",
    "sanitized_sessions",
})
EXACT_MENU_TARGET_RE = re.compile(
    r"^/feishu-menu/([a-z0-9][a-z0-9_-]{1,31})/(run_speedtest|last_session|ask_ai)/([0-9a-f]{24})$"
)
PUBLIC_HTTPS_BASE_RE = re.compile(
    r"^https://([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)(?::(\d{2,5}))?$"
)
RAW_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
FORBIDDEN_PREFIXES = (
    "/etc",
    "/usr",
    "/bin",
    "/sbin",
    "/System",
    "/Library",
    "/opt/offline-path-1",
)


class RouteManifestError(RuntimeError):
    def __init__(self, category):
        super().__init__(category)
        self.category = category


def _validate_public_https_base_url(raw_url):
    u = str(raw_url or "").strip().rstrip("/").lower()
    m = PUBLIC_HTTPS_BASE_RE.fullmatch(u)
    if not m:
        raise RouteManifestError("invalid_public_menu_base_url")
    host_only, port_part = m.group(1), m.group(2)
    if (
        RAW_IPV4_RE.fullmatch(host_only)
        or host_only == "localhost"
        or host_only.endswith(".localhost")
        or host_only.endswith(".invalid")
    ):
        raise RouteManifestError("forbidden_public_menu_domain")
    allowed_hosts = set()
    if port_part:
        pnum = int(port_part)
        if not (1 <= pnum <= 65535):
            raise RouteManifestError("invalid_public_menu_port")
        allowed_hosts.add(f"{host_only}:{port_part}")
        if port_part == "443":
            allowed_hosts.add(host_only)
    else:
        allowed_hosts.add(host_only)
        allowed_hosts.add(f"{host_only}:443")
    return u, allowed_hosts


def _validate_route_file_location(raw_path, allow_missing=False):
    s = str(raw_path or "").strip()
    if not s or "\x00" in s or not os.path.isabs(s) or ".." in s.split("/"):
        raise RouteManifestError("route_file_path_invalid")
    norm = os.path.normpath(s)
    parent = os.path.dirname(norm)
    base = os.path.basename(norm)
    if not base or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,120}\.json", base):
        raise RouteManifestError("route_file_name_invalid")
    if os.path.islink(parent) or not os.path.isdir(parent):
        raise RouteManifestError("route_dir_missing_or_symlink")
    pst = os.lstat(parent)
    if not stat.S_ISDIR(pst.st_mode) or stat.S_ISLNK(pst.st_mode):
        raise RouteManifestError("route_dir_missing_or_symlink")
    if pst.st_uid != os.getuid():
        raise RouteManifestError("route_dir_owner_mismatch")
    if (pst.st_mode & 0o777) != 0o700:
        raise RouteManifestError("route_dir_mode_must_be_0700")
    real_parent = os.path.realpath(parent)
    real_file = os.path.join(real_parent, base)
    for pref in FORBIDDEN_PREFIXES:
        if real_file == pref or real_file.startswith(pref + "/"):
            raise RouteManifestError("route_file_forbidden_root")
    if "/vip-workspaces/" in real_file:
        raise RouteManifestError("route_file_inside_vip_workspaces")
    if not os.path.lexists(real_file):
        if allow_missing:
            return real_file
        raise RouteManifestError("route_file_missing")
    if os.path.islink(real_file):
        raise RouteManifestError("route_file_symlink_forbidden")
    return real_file


def _no_dup_object_pairs_hook(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise RouteManifestError("duplicate_json_key_forbidden")
        out[k] = v
    return out


def load_and_validate_routes(raw_path, expected_listen_port=None):
    real_file = _validate_route_file_location(raw_path, allow_missing=False)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(real_file, flags)
    except OSError:
        raise RouteManifestError("route_file_open_failed")
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise RouteManifestError("route_file_not_regular")
        if fst.st_uid != os.getuid():
            raise RouteManifestError("route_file_owner_mismatch")
        if fst.st_nlink != 1:
            raise RouteManifestError("route_file_hardlink_forbidden")
        if (fst.st_mode & 0o777) != 0o600:
            raise RouteManifestError("route_file_mode_must_be_0600")
        if fst.st_size <= 0 or fst.st_size > MAX_ROUTES_BYTES:
            raise RouteManifestError("route_file_size_invalid")
        raw = os.read(fd, MAX_ROUTES_BYTES + 1)
        if not raw or len(raw) > MAX_ROUTES_BYTES:
            raise RouteManifestError("route_file_size_invalid")
        stat_sig = (fst.st_ino, fst.st_mtime_ns, fst.st_size)
    finally:
        os.close(fd)

    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dup_object_pairs_hook)
    except RouteManifestError:
        raise
    except Exception:
        raise RouteManifestError("route_file_json_invalid")

    if not isinstance(doc, dict):
        raise RouteManifestError("route_file_schema_invalid")
    if doc.get("schema_version") != 1 or doc.get("kind") != ROUTES_KIND:
        raise RouteManifestError("route_file_kind_or_version_invalid")
    if doc.get("listen_host") != "127.0.0.1":
        raise RouteManifestError("listen_host_must_be_127_0_0_1")
    listen_port = doc.get("listen_port", DEFAULT_LISTEN_PORT)
    if isinstance(listen_port, bool) or not isinstance(listen_port, int) or not (1024 <= listen_port <= 65535) or listen_port == FORBIDDEN_LEGACY_PORT:
        raise RouteManifestError("invalid_listen_port")
    if expected_listen_port is not None and listen_port != expected_listen_port:
        raise RouteManifestError("listen_port_mismatch")

    pub_url, allowed_hosts = _validate_public_https_base_url(doc.get("public_menu_base_url"))
    raw_routes = doc.get("routes")
    if not isinstance(raw_routes, dict):
        raise RouteManifestError("routes_map_invalid")

    validated_routes = {}
    seen_ports = set()
    for key_cid, entry in raw_routes.items():
        if not SAFE_CID_RE.fullmatch(str(key_cid or "")) or not isinstance(entry, dict):
            raise RouteManifestError("route_entry_invalid")
        if entry.get("client_id") != key_cid:
            raise RouteManifestError("route_client_id_mismatch")
        if entry.get("loopback_host") != "127.0.0.1":
            raise RouteManifestError("route_loopback_host_must_be_127_0_0_1")
        port = entry.get("loopback_port")
        if isinstance(port, bool) or not isinstance(port, int) or not (1024 <= port <= 65535):
            raise RouteManifestError("route_loopback_port_invalid")
        if port in (DEFAULT_LISTEN_PORT, FORBIDDEN_LEGACY_PORT, listen_port):
            raise RouteManifestError("route_loopback_port_forbidden")
        if port in seen_ports:
            raise RouteManifestError("duplicate_loopback_port")
        seen_ports.add(port)
        mode = entry.get("binding_mode")
        if mode not in ("adopted_existing_readonly", "managed_local_new"):
            raise RouteManifestError("route_binding_mode_invalid")
        acct = entry.get("account_id")
        gen = entry.get("generation")
        deliv = str(entry.get("delivery_id") or "").strip().lower()
        if (
            isinstance(acct, bool) or not isinstance(acct, int) or acct < 1
            or isinstance(gen, bool) or not isinstance(gen, int) or gen < 1
            or not UUID_RE.fullmatch(deliv)
        ):
            raise RouteManifestError("route_order_scope_invalid")
        validated_routes[key_cid] = {
            "client_id": key_cid,
            "loopback_host": "127.0.0.1",
            "loopback_port": port,
            "binding_mode": mode,
            "account_id": acct,
            "delivery_id": deliv,
            "generation": gen,
            "menu_path_prefix": f"/feishu-menu/{key_cid}/",
        }

    return {
        "file_path": real_file,
        "stat_sig": stat_sig,
        "listen_host": "127.0.0.1",
        "listen_port": listen_port,
        "public_menu_base_url": pub_url,
        "allowed_hosts": allowed_hosts,
        "routes": validated_routes,
    }


def _fsync_dir(dir_path):
    try:
        dfd = os.open(dir_path, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass


def _write_json_atomic_0600(path, doc, validate_routes_port=None):
    tmp = f"{path}.tmp.{os.getpid()}.{int(time.time() * 1000)}.json"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        raw = (json.dumps(doc, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        written = 0
        while written < len(raw):
            n = os.write(fd, raw[written:])
            if n <= 0:
                raise OSError("short_write")
            written += n
        os.fsync(fd)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    finally:
        os.close(fd)
    if validate_routes_port is not None:
        try:
            load_and_validate_routes(tmp, expected_listen_port=validate_routes_port)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
    os.replace(tmp, path)
    _fsync_dir(os.path.dirname(os.path.abspath(path)))


class SharedMenuDispatcherServer:
    def __init__(self, routes_file, listen_port=None):
        self.routes_file = routes_file
        self.expected_listen_port = listen_port
        self.state = load_and_validate_routes(routes_file, expected_listen_port=listen_port)
        self.listen_port = self.state["listen_port"]

    def _current_state_fail_closed(self):
        try:
            st = os.lstat(self.state["file_path"])
            cur_sig = (st.st_ino, st.st_mtime_ns, st.st_size)
            if cur_sig != self.state["stat_sig"]:
                self.state = load_and_validate_routes(self.routes_file, expected_listen_port=self.listen_port)
            elif (st.st_mode & 0o777) != 0o600 or st.st_nlink != 1 or st.st_uid != os.getuid() or stat.S_ISLNK(st.st_mode):
                raise RouteManifestError("route_file_untrusted_on_reload")
            return self.state
        except Exception:
            return None

    async def _send_simple(self, writer, status_line, body_bytes, extra_headers=""):
        hdr = (
            f"HTTP/1.1 {status_line}\r\n"
            f"{extra_headers}"
            "Cache-Control: no-store\r\n"
            f"Content-Length: {len(body_bytes)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(hdr + body_bytes)
        await writer.drain()

    async def handle_client(self, reader, writer):
        try:
            req_line = await asyncio.wait_for(reader.readline(), timeout=5.0)
            if not req_line:
                return
            parts = req_line.decode("ascii", errors="ignore").strip().split()
            if len(parts) < 2:
                await self._send_simple(writer, "400 Bad Request", b"Bad Request")
                return
            method = parts[0].upper()
            raw_target = parts[1]
            req_headers = {}
            hdr_count = 0
            while True:
                hdr = await asyncio.wait_for(reader.readline(), timeout=5.0)
                if hdr in (b"\r\n", b"\n", b""):
                    break
                hdr_count += 1
                if hdr_count <= 64 and b":" in hdr:
                    hk, hv = hdr.decode("latin-1", errors="ignore").split(":", 1)
                    req_headers[hk.strip().lower()] = hv.strip()

            st = self._current_state_fail_closed()
            if st is None:
                await self._send_simple(writer, "503 Service Unavailable", b"route_manifest_untrusted")
                return

            req_host = (req_headers.get("host") or "").strip().lower()
            if not req_host or req_host not in st["allowed_hosts"]:
                await self._send_simple(writer, "421 Misdirected Request", b"host_header_mismatch")
                return

            if method != "GET":
                await self._send_simple(writer, "405 Method Not Allowed", b"Method Not Allowed", "Allow: GET\r\n")
                return

            if not raw_target.startswith("/feishu-menu/"):
                await self._send_simple(writer, "404 Not Found", b"Not Found")
                return

            if any(ch in raw_target for ch in ("?", "#", "%", "\\")) or ".." in raw_target or "//" in raw_target:
                await self._send_simple(writer, "403 Forbidden", b"Forbidden")
                return

            m = EXACT_MENU_TARGET_RE.fullmatch(raw_target)
            if not m:
                await self._send_simple(writer, "403 Forbidden", b"Forbidden")
                return

            cid = m.group(1)
            route = st["routes"].get(cid)
            if not route:
                await self._send_simple(writer, "404 Not Found", b"Unknown Tenant")
                return

            target_port = route["loopback_port"]
            try:
                up_r, up_w = await asyncio.wait_for(
                    asyncio.open_connection("127.0.0.1", target_port), timeout=4.0
                )
            except Exception:
                await self._send_simple(writer, "502 Bad Gateway", b"Upstream Unavailable")
                return

            try:
                # Forward ONLY exact verified path + verified Host; strip ALL external headers & cookies/auth!
                fwd = (
                    f"GET {raw_target} HTTP/1.1\r\n"
                    f"Host: {req_host}\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii")
                up_w.write(fwd)
                await up_w.drain()

                chunks = bytearray()
                while len(chunks) < MAX_UPSTREAM_RESP_BYTES:
                    chunk = await asyncio.wait_for(up_r.read(8192), timeout=5.0)
                    if not chunk:
                        break
                    chunks += chunk
                if not chunks:
                    await self._send_simple(writer, "502 Bad Gateway", b"Empty Upstream Response")
                    return
                writer.write(bytes(chunks[:MAX_UPSTREAM_RESP_BYTES]))
                await writer.drain()
            finally:
                try:
                    up_w.close()
                except Exception:
                    pass
        except Exception:
            try:
                await self._send_simple(writer, "500 Internal Server Error", b"Internal Error")
            except Exception:
                pass
        finally:
            try:
                writer.close()
            except Exception:
                pass


def _resolve_runtime_dir(raw_dir):
    s = str(raw_dir or "").strip()
    if not s or "\x00" in s or not os.path.isabs(s) or ".." in s.split("/"):
        raise RouteManifestError("runtime_dir_invalid")
    norm = os.path.normpath(s)
    if os.path.islink(norm):
        raise RouteManifestError("runtime_dir_symlink_forbidden")
    os.makedirs(norm, mode=0o700, exist_ok=True)
    real_d = os.path.realpath(norm)
    for pref in FORBIDDEN_PREFIXES:
        if real_d == pref or real_d.startswith(pref + "/"):
            raise RouteManifestError("runtime_dir_forbidden")
    return {
        "run_dir": real_d,
        "ctl_lock": os.path.join(real_d, "shared-menu-dispatcher.ctl.lock"),
        "live_lock": os.path.join(real_d, "shared-menu-dispatcher.live.lock"),
        "pid_file": os.path.join(real_d, "shared-menu-dispatcher.pid.json"),
        "daemon_log": os.path.join(real_d, "shared-menu-dispatcher.log"),
    }


def _probe_lock_held(lock_path):
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (BlockingIOError, OSError) as e:
            if isinstance(e, BlockingIOError) or e.errno in (errno.EACCES, errno.EAGAIN):
                return True
            raise
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    finally:
        os.close(fd)


def _proc_pid_alive(pid):
    if not isinstance(pid, int) or pid <= 1:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _read_proc_identity(pid):
    if not isinstance(pid, int) or pid <= 1:
        return None
    pdir = f"/proc/{pid}"
    if os.path.isdir(pdir):
        try:
            st = os.stat(pdir)
            with open(f"{pdir}/cmdline", "rb") as f:
                argv = [p.decode("utf-8", errors="replace") for p in f.read().split(b"\x00") if p]
            start_ticks = ""
            with open(f"{pdir}/stat", "r", encoding="utf-8", errors="replace") as f:
                s_txt = f.read()
            rp = s_txt.rfind(")")
            if rp != -1:
                fields = s_txt[rp + 2:].split()
                if len(fields) > 19:
                    start_ticks = fields[19]
            return {"uid": st.st_uid, "cmdline": " ".join(argv), "start_ticks": start_ticks, "source": "procfs"}
        except Exception:
            return None
    try:
        pr = subprocess.run(
            ["ps", "-ww", "-p", str(pid), "-o", "uid=,command="],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=3,
        )
        if pr.returncode != 0:
            return None
        line = (pr.stdout or "").strip()
        parts = line.split(None, 1)
        if len(parts) < 2:
            return None
        return {"uid": int(parts[0]), "cmdline": parts[1], "start_ticks": "", "source": "ps"}
    except Exception:
        return None


def _tcp_open(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.3):
            return True
    except OSError:
        return False


def cmd_validate(args):
    st = load_and_validate_routes(args.routes_file, expected_listen_port=args.listen_port)
    print(json.dumps({
        "status": "valid",
        "listen_host": st["listen_host"],
        "listen_port": st["listen_port"],
        "public_menu_base_url": st["public_menu_base_url"],
        "allowed_hosts": sorted(st["allowed_hosts"]),
        "route_count": len(st["routes"]),
        "routes": {k: {"loopback_port": v["loopback_port"], "binding_mode": v["binding_mode"]} for k, v in sorted(st["routes"].items())},
    }, ensure_ascii=False, indent=2))
    return 0


def cmd_seed_route(args):
    cid = str(args.client_id or "").strip().lower()
    if not SAFE_CID_RE.fullmatch(cid):
        raise RouteManifestError("invalid_client_id")
    deliv = str(args.delivery_id or "").strip().lower()
    if not UUID_RE.fullmatch(deliv):
        raise RouteManifestError("invalid_delivery_id")
    pub_url, _ = _validate_public_https_base_url(args.public_menu_base_url)
    listen_port = args.listen_port or DEFAULT_LISTEN_PORT
    if not (1024 <= listen_port <= 65535) or listen_port == FORBIDDEN_LEGACY_PORT:
        raise RouteManifestError("invalid_listen_port")
    t_port = int(args.loopback_port)
    if not (1024 <= t_port <= 65535) or t_port in (DEFAULT_LISTEN_PORT, FORBIDDEN_LEGACY_PORT, listen_port):
        raise RouteManifestError("route_loopback_port_forbidden")

    real_file = _validate_route_file_location(args.routes_file, allow_missing=True)
    routes = {}
    if os.path.exists(real_file):
        cur = load_and_validate_routes(real_file, expected_listen_port=listen_port)
        if cur["public_menu_base_url"] != pub_url:
            raise RouteManifestError("public_menu_base_url_conflict")
        routes = dict(cur["routes"])
    for other_cid, other_r in routes.items():
        if other_cid != cid and other_r["loopback_port"] == t_port:
            raise RouteManifestError("duplicate_loopback_port")
    routes[cid] = {
        "client_id": cid,
        "loopback_host": "127.0.0.1",
        "loopback_port": t_port,
        "binding_mode": args.binding_mode,
        "account_id": int(args.account_id),
        "delivery_id": deliv,
        "generation": int(args.generation),
        "menu_path_prefix": f"/feishu-menu/{cid}/",
    }
    doc = {
        "schema_version": 1,
        "kind": ROUTES_KIND,
        "listen_host": "127.0.0.1",
        "listen_port": listen_port,
        "public_menu_base_url": pub_url,
        "routes": {k: routes[k] for k in sorted(routes.keys())},
    }
    _write_json_atomic_0600(real_file, doc, validate_routes_port=listen_port)
    print(json.dumps({
        "status": "seeded",
        "routes_file": real_file,
        "client_id": cid,
        "loopback_port": t_port,
        "listen_port": listen_port,
        "public_menu_base_url": pub_url,
        "route_count": len(doc["routes"]),
    }, ensure_ascii=False, indent=2))
    return 0


def _validate_safe_existing_dir(raw_dir, err_code, allow_missing=False):
    s = str(raw_dir or "").strip()
    if not s or "\x00" in s or not os.path.isabs(s) or ".." in s.split("/"):
        raise RouteManifestError(err_code)
    norm = os.path.normpath(s)
    for pref in FORBIDDEN_PREFIXES:
        if norm == pref or norm.startswith(pref + "/"):
            raise RouteManifestError(err_code)
    if not os.path.lexists(norm):
        if allow_missing:
            return None
        raise RouteManifestError(err_code)
    st = os.lstat(norm)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
        raise RouteManifestError(err_code)
    real_d = os.path.realpath(norm)
    for pref in FORBIDDEN_PREFIXES:
        if real_d == pref or real_d.startswith(pref + "/"):
            raise RouteManifestError(err_code)
    return real_d


def _read_regular_json_same_uid(file_path, max_bytes=MAX_ROUTES_BYTES, require_0600=False):
    if not os.path.lexists(file_path):
        return None
    if os.path.islink(file_path):
        raise RouteManifestError("untrusted_symlink_file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(file_path, flags)
    except OSError:
        raise RouteManifestError("untrusted_file_open_failed")
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode) or fst.st_uid != os.getuid() or fst.st_nlink != 1:
            raise RouteManifestError("untrusted_file_ownership_or_link")
        if require_0600 and (fst.st_mode & 0o777) != 0o600:
            raise RouteManifestError("untrusted_file_mode_must_be_0600")
        if fst.st_size <= 0 or fst.st_size > max_bytes:
            raise RouteManifestError("untrusted_file_size_invalid")
        raw = os.read(fd, max_bytes + 1)
        if not raw or len(raw) > max_bytes:
            raise RouteManifestError("untrusted_file_size_invalid")
    finally:
        os.close(fd)
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dup_object_pairs_hook)
    except RouteManifestError:
        raise
    except Exception:
        raise RouteManifestError("untrusted_json_invalid")
    if not isinstance(doc, dict):
        raise RouteManifestError("untrusted_json_invalid")
    return doc


def _load_approved_orders(raw_path):
    real_file = _validate_route_file_location(raw_path, allow_missing=False)
    doc = _read_regular_json_same_uid(real_file, max_bytes=MAX_ROUTES_BYTES, require_0600=True)
    if not doc or doc.get("schema_version") != 1 or doc.get("kind") != APPROVED_ORDERS_KIND:
        raise RouteManifestError("approved_orders_schema_invalid")
    orders = doc.get("orders")
    if not isinstance(orders, dict):
        raise RouteManifestError("approved_orders_schema_invalid")
    out = {}
    seen_ports = set()
    seen_chats = set()
    for key_cid, entry in orders.items():
        if not SAFE_CID_RE.fullmatch(str(key_cid or "")) or not isinstance(entry, dict):
            raise RouteManifestError("approved_orders_entry_invalid")
        if entry.get("client_id") != key_cid:
            raise RouteManifestError("approved_orders_client_id_mismatch")
        mode = entry.get("binding_mode")
        if mode != "managed_local_new":
            raise RouteManifestError("approved_orders_mode_invalid")
        acct = entry.get("account_id")
        gen = entry.get("generation")
        deliv = str(entry.get("delivery_id") or "").strip().lower()
        chat_sha = str(entry.get("chat_id_sha256") or "").strip().lower()
        app_sha = str(entry.get("app_id_sha256") or "").strip().lower()
        port = entry.get("loopback_port")
        if (
            isinstance(acct, bool) or not isinstance(acct, int) or acct < 1
            or isinstance(gen, bool) or not isinstance(gen, int) or gen < 1
            or not UUID_RE.fullmatch(deliv)
            or not HEX_64_RE.fullmatch(chat_sha)
            or not HEX_64_RE.fullmatch(app_sha)
            or isinstance(port, bool) or not isinstance(port, int)
            or not (1024 <= port <= 65535) or port in (DEFAULT_LISTEN_PORT, FORBIDDEN_LEGACY_PORT)
        ):
            raise RouteManifestError("approved_orders_entry_invalid")
        if port in seen_ports or chat_sha in seen_chats:
            raise RouteManifestError("approved_orders_duplicate_port_or_chat")
        seen_ports.add(port)
        seen_chats.add(chat_sha)
        out[key_cid] = {
            "client_id": key_cid,
            "binding_mode": "managed_local_new",
            "account_id": acct,
            "delivery_id": deliv,
            "generation": gen,
            "chat_id_sha256": chat_sha,
            "app_id_sha256": app_sha,
            "loopback_port": port,
        }
    return real_file, out


def cmd_approve_order(args):
    cid = str(args.client_id or "").strip().lower()
    if not SAFE_CID_RE.fullmatch(cid):
        raise RouteManifestError("invalid_client_id")
    deliv = str(args.delivery_id or "").strip().lower()
    if not UUID_RE.fullmatch(deliv):
        raise RouteManifestError("invalid_delivery_id")
    chat_sha = str(args.chat_id_sha256 or "").strip().lower()
    app_sha = str(args.app_id_sha256 or "").strip().lower()
    if not HEX_64_RE.fullmatch(chat_sha) or not HEX_64_RE.fullmatch(app_sha):
        raise RouteManifestError("invalid_sha256")
    port = int(args.loopback_port)
    if not (1024 <= port <= 65535) or port in (DEFAULT_LISTEN_PORT, FORBIDDEN_LEGACY_PORT):
        raise RouteManifestError("route_loopback_port_forbidden")
    real_file = _validate_route_file_location(args.approved_orders_file, allow_missing=True)
    orders = {}
    if os.path.exists(real_file):
        _, orders = _load_approved_orders(real_file)
    for other_cid, other in orders.items():
        if other_cid == cid:
            continue
        if other["loopback_port"] == port:
            raise RouteManifestError("duplicate_loopback_port")
        if hmac.compare_digest(other["chat_id_sha256"], chat_sha):
            raise RouteManifestError("duplicate_chat_id_sha256")
    orders[cid] = {
        "client_id": cid,
        "binding_mode": "managed_local_new",
        "account_id": int(args.account_id),
        "delivery_id": deliv,
        "generation": int(args.generation),
        "chat_id_sha256": chat_sha,
        "app_id_sha256": app_sha,
        "loopback_port": port,
    }
    doc = {
        "schema_version": 1,
        "kind": APPROVED_ORDERS_KIND,
        "orders": {k: orders[k] for k in sorted(orders.keys())},
    }
    _write_json_atomic_0600(real_file, doc)
    print(json.dumps({
        "status": "approved",
        "approved_orders_file": real_file,
        "client_id": cid,
        "loopback_port": port,
        "order_count": len(orders),
    }, ensure_ascii=False, indent=2))
    return 0


def _collect_existing_workspace_chat_and_ports(tenants_root, legacy_root):
    records = []
    scan_homes = []
    if legacy_root:
        scan_homes.append(("legacy_root", legacy_root))
    if tenants_root and os.path.isdir(tenants_root):
        for name in sorted(os.listdir(tenants_root)):
            if not SAFE_CID_RE.fullmatch(name):
                continue
            cand = os.path.join(tenants_root, name)
            try:
                st = os.lstat(cand)
                if not stat.S_ISLNK(st.st_mode) and stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid():
                    scan_homes.append(("tenant_home", cand))
            except OSError:
                continue
    for src, home_dir in scan_homes:
        cfg_dir = os.path.join(home_dir, "config")
        cfg_file = os.path.join(cfg_dir, "guardian_config.json")
        if not os.path.lexists(cfg_file) or os.path.islink(cfg_dir) or os.path.islink(cfg_file):
            continue
        try:
            cfg = _read_regular_json_same_uid(cfg_file, max_bytes=MAX_ROUTES_BYTES, require_0600=False)
        except RouteManifestError:
            continue
        if not cfg:
            continue
        fapp = cfg.get("feishu_app") if isinstance(cfg.get("feishu_app"), dict) else {}
        raw_port = fapp.get("local_menu_port")
        cfg_port = raw_port if (isinstance(raw_port, int) and not isinstance(raw_port, bool)) else None
        vips = cfg.get("vip_customers") if isinstance(cfg.get("vip_customers"), dict) else {}
        for vcid, vobj in vips.items():
            if not isinstance(vobj, dict) or vobj.get("enabled") is False:
                continue
            csha = str(vobj.get("vip_chat_id_sha256") or "").strip().lower()
            if not HEX_64_RE.fullmatch(csha):
                raw_chat = str(vobj.get("vip_chat_id") or "").strip()
                csha = hashlib.sha256(raw_chat.encode("utf-8")).hexdigest() if raw_chat else ""
            records.append({
                "source": src,
                "client_id": str(vcid),
                "chat_id_sha256": csha,
                "loopback_port": cfg_port,
            })
    return records


def _emit_remote_receipt(ok, status, req_meta=None, extra=None):
    out = {
        "schema_version": 1,
        "kind": REMOTE_RECEIPT_KIND,
        "ok": bool(ok),
        "status": str(status),
        "feishu_group_bind_or_menu_active": False,
    }
    if isinstance(req_meta, dict):
        for k in ("client_id", "loopback_port", "menu_path_prefix", "account_id", "delivery_id", "generation"):
            if k in req_meta and req_meta[k] is not None:
                out[k] = req_meta[k]
    if isinstance(extra, dict):
        out.update(extra)
    print(json.dumps(out, ensure_ascii=False, separators=(",", ":")))
    return 0 if ok else 2


def _handle_remote_route_register(args, req):
    if set(req.keys()) != REMOTE_REGISTER_REQUIRED_KEYS:
        return _emit_remote_receipt(False, "conflict_invalid_payload", extra={"reason": "stdin_schema_keys_invalid"})
    if req.get("schema_version") != 1 or req.get("kind") != REMOTE_REGISTER_KIND:
        return _emit_remote_receipt(False, "conflict_invalid_payload", extra={"reason": "stdin_kind_or_version_invalid"})

    cid = str(req.get("client_id") or "").strip().lower()
    mode = req.get("binding_mode")
    port = req.get("loopback_port")
    acct = req.get("account_id")
    deliv = str(req.get("delivery_id") or "").strip().lower()
    gen = req.get("generation")
    chat_sha = str(req.get("chat_id_sha256") or "").strip().lower()
    app_sha = str(req.get("app_id_sha256") or "").strip().lower()
    if mode != "managed_local_new":
        return _emit_remote_receipt(False, "conflict_readonly_tenant_protected", extra={"reason": "remote_sync_only_allows_managed_local_new"})
    if (
        not SAFE_CID_RE.fullmatch(cid)
        or isinstance(port, bool) or not isinstance(port, int) or not (1024 <= port <= 65535)
        or isinstance(acct, bool) or not isinstance(acct, int) or acct < 1
        or isinstance(gen, bool) or not isinstance(gen, int) or gen < 1
        or not UUID_RE.fullmatch(deliv)
        or not HEX_64_RE.fullmatch(chat_sha)
        or not HEX_64_RE.fullmatch(app_sha)
    ):
        return _emit_remote_receipt(False, "conflict_invalid_payload", extra={"reason": "stdin_field_validation_failed"})
    try:
        pub_url, _ = _validate_public_https_base_url(req.get("public_menu_base_url"))
    except RouteManifestError as e:
        return _emit_remote_receipt(False, "conflict_invalid_payload", extra={"reason": e.category})

    req_meta = {
        "client_id": cid,
        "loopback_port": port,
        "menu_path_prefix": f"/feishu-menu/{cid}/",
        "account_id": acct,
        "delivery_id": deliv,
        "generation": gen,
    }
    expected_listen_port = args.listen_port or DEFAULT_LISTEN_PORT
    if port in (DEFAULT_LISTEN_PORT, FORBIDDEN_LEGACY_PORT, expected_listen_port):
        return _emit_remote_receipt(False, "conflict_forbidden_port", req_meta, {"reason": "route_loopback_port_forbidden"})

    # 1. Optional separate approved-orders manifest (when explicitly pinned on forced command).
    #    When omitted, independent manager-owned 0700/0600 sealed workspace config on fnOS serves as approval source!
    approved_file = str(getattr(args, "approved_orders_file", "") or "").strip()
    if approved_file:
        try:
            _, approved_map = _load_approved_orders(approved_file)
        except RouteManifestError as e:
            if e.category == "route_file_missing":
                return _emit_remote_receipt(False, "pending_fnos_approval_missing", req_meta, {"reason": "approved_orders_file_missing"})
            return _emit_remote_receipt(False, "conflict_approved_order_mismatch", req_meta, {"reason": e.category})
        appr = approved_map.get(cid)
        if appr is None:
            return _emit_remote_receipt(False, "pending_fnos_approval_missing", req_meta, {"reason": "tenant_not_in_fnos_approved_orders"})
        if (
            appr["account_id"] != acct
            or appr["delivery_id"] != deliv
            or appr["generation"] != gen
            or appr["loopback_port"] != port
            or not hmac.compare_digest(appr["chat_id_sha256"], chat_sha)
            or not hmac.compare_digest(appr["app_id_sha256"], app_sha)
        ):
            return _emit_remote_receipt(False, "conflict_approved_order_mismatch", req_meta, {"reason": "fnos_approved_order_fields_mismatch"})

    # 2. Verify fnOS's own fixed tenant workspace & sealed guardian_config.json
    try:
        tenants_root = _validate_safe_existing_dir(args.tenants_root, "fnos_tenants_root_untrusted", allow_missing=False)
        legacy_root = _validate_safe_existing_dir(args.legacy_root, "fnos_legacy_root_untrusted", allow_missing=True) if args.legacy_root else None
    except RouteManifestError as e:
        return _emit_remote_receipt(False, "pending_fnos_workspace_missing", req_meta, {"reason": e.category})

    if not approved_file:
        st_tr = os.lstat(tenants_root)
        if (st_tr.st_mode & 0o777) != 0o700:
            return _emit_remote_receipt(False, "conflict_workspace_untrusted", req_meta, {"reason": "tenants_root_mode_must_be_0700"})

    tenant_home = os.path.join(tenants_root, cid)
    if not os.path.lexists(tenant_home):
        return _emit_remote_receipt(False, "pending_fnos_workspace_missing", req_meta, {"reason": "tenant_home_missing_on_fnos"})
    try:
        st_th = os.lstat(tenant_home)
        if stat.S_ISLNK(st_th.st_mode) or not stat.S_ISDIR(st_th.st_mode) or st_th.st_uid != os.getuid():
            return _emit_remote_receipt(False, "conflict_workspace_untrusted", req_meta, {"reason": "tenant_home_symlink_or_owner_mismatch"})
        real_th = os.path.realpath(tenant_home)
        if real_th != os.path.join(tenants_root, cid):
            return _emit_remote_receipt(False, "conflict_workspace_untrusted", req_meta, {"reason": "tenant_home_realpath_mismatch"})
        cfg_dir = os.path.join(real_th, "config")
        ws_dir = os.path.join(real_th, "vip-workspaces", cid)
        cfg_file = os.path.join(cfg_dir, "guardian_config.json")
        if not os.path.lexists(cfg_file) or not os.path.lexists(ws_dir):
            return _emit_remote_receipt(False, "pending_fnos_workspace_missing", req_meta, {"reason": "tenant_config_or_workspace_missing"})
        for d_chk in (cfg_dir, os.path.join(real_th, "vip-workspaces"), ws_dir):
            sd = os.lstat(d_chk)
            if stat.S_ISLNK(sd.st_mode) or not stat.S_ISDIR(sd.st_mode) or sd.st_uid != os.getuid():
                return _emit_remote_receipt(False, "conflict_workspace_untrusted", req_meta, {"reason": "tenant_subdir_untrusted"})
        if not approved_file:
            if (os.lstat(cfg_dir).st_mode & 0o777) != 0o700:
                return _emit_remote_receipt(False, "conflict_workspace_untrusted", req_meta, {"reason": "tenant_config_dir_must_be_0700"})
        cfg_doc = _read_regular_json_same_uid(cfg_file, max_bytes=MAX_ROUTES_BYTES, require_0600=(not approved_file))
    except RouteManifestError as e:
        return _emit_remote_receipt(False, "conflict_workspace_untrusted", req_meta, {"reason": e.category})

    if not cfg_doc or cfg_doc.get("sample_guard_mode") is not True:
        return _emit_remote_receipt(False, "conflict_workspace_config_mismatch", req_meta, {"reason": "workspace_missing_sample_guard"})
    fapp = cfg_doc.get("feishu_app") if isinstance(cfg_doc.get("feishu_app"), dict) else {}
    vips = cfg_doc.get("vip_customers") if isinstance(cfg_doc.get("vip_customers"), dict) else {}
    enabled_vips = [(k, v) for k, v in vips.items() if isinstance(v, dict) and v.get("enabled", True)]
    if len(enabled_vips) != 1 or enabled_vips[0][0] != cid:
        return _emit_remote_receipt(False, "conflict_workspace_config_mismatch", req_meta, {"reason": "workspace_tenant_mismatch"})
    vcfg = enabled_vips[0][1]
    if (not approved_file) and (
        vcfg.get("allow_remote_writes") is not False
        or vcfg.get("allow_active_probes") is not False
        or vcfg.get("allow_remote_ssh") is not False
    ):
        return _emit_remote_receipt(False, "conflict_workspace_config_mismatch", req_meta, {"reason": "workspace_readonly_guards_required"})
    os_obj = vcfg.get("order_scope") if isinstance(vcfg.get("order_scope"), dict) else {}
    ws_app_sha = str(fapp.get("app_id_sha256") or "").strip().lower()
    ws_t_app_sha = str(vcfg.get("authorized_app_id_sha256") or "").strip().lower()
    ws_chat_sha = str(vcfg.get("vip_chat_id_sha256") or "").strip().lower()
    ws_host = str(fapp.get("local_menu_host") or "127.0.0.1").strip()
    ws_port = fapp.get("local_menu_port")
    ws_pub = str(fapp.get("public_menu_base_url") or "").strip().rstrip("/").lower()
    if (
        os_obj.get("account_id") != acct
        or str(os_obj.get("delivery_id") or "").strip().lower() != deliv
        or os_obj.get("generation") != gen
        or not (HEX_64_RE.fullmatch(ws_app_sha) and hmac.compare_digest(ws_app_sha, app_sha))
        or not (HEX_64_RE.fullmatch(ws_t_app_sha) and hmac.compare_digest(ws_t_app_sha, app_sha))
        or not (HEX_64_RE.fullmatch(ws_chat_sha) and hmac.compare_digest(ws_chat_sha, chat_sha))
        or ws_host != "127.0.0.1"
        or ws_port != port
        or ws_pub != pub_url
    ):
        return _emit_remote_receipt(False, "conflict_workspace_config_mismatch", req_meta, {"reason": "workspace_config_fields_mismatch"})

    # 3. Cross-tenant conflict checks across sibling workspaces + legacy root (e.g. xr30-fsx)
    for rec in _collect_existing_workspace_chat_and_ports(tenants_root, legacy_root):
        if rec["client_id"] == cid and rec["source"] != "legacy_root":
            continue
        if rec["client_id"] == cid and rec["source"] == "legacy_root":
            return _emit_remote_receipt(False, "conflict_readonly_tenant_protected", req_meta, {"reason": "cid_collides_with_legacy_root"})
        if rec["chat_id_sha256"] and hmac.compare_digest(rec["chat_id_sha256"], chat_sha):
            return _emit_remote_receipt(False, "conflict_duplicate_chat_sha", req_meta, {"reason": f"duplicate_chat_with:{rec['client_id']}"})
        if rec["loopback_port"] == port:
            return _emit_remote_receipt(False, "conflict_duplicate_port", req_meta, {"reason": f"duplicate_port_with:{rec['client_id']}"})

    # 4. Locked atomic idempotent upsert + real disk readback on shared_menu_routes.json
    try:
        real_routes_file = _validate_route_file_location(args.routes_file, allow_missing=True)
    except RouteManifestError as e:
        return _emit_remote_receipt(False, "conflict_manifest_untrusted", req_meta, {"reason": e.category})

    write_lock_path = os.path.join(os.path.dirname(real_routes_file), ".shared_menu_routes.write.lock")
    lock_fd = os.open(write_lock_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        routes = {}
        listen_port = expected_listen_port
        if os.path.exists(real_routes_file):
            try:
                cur = load_and_validate_routes(real_routes_file, expected_listen_port=args.listen_port)
            except RouteManifestError as e:
                return _emit_remote_receipt(False, "conflict_manifest_untrusted", req_meta, {"reason": e.category})
            listen_port = cur["listen_port"]
            if port == listen_port:
                return _emit_remote_receipt(False, "conflict_forbidden_port", req_meta, {"reason": "route_port_equals_listen_port"})
            if cur["public_menu_base_url"] != pub_url:
                return _emit_remote_receipt(False, "conflict_base_url_mismatch", req_meta, {"reason": "public_menu_base_url_conflict"})
            routes = dict(cur["routes"])

        existing_self = routes.get(cid)
        if existing_self is not None:
            if existing_self.get("binding_mode") == "adopted_existing_readonly":
                return _emit_remote_receipt(False, "conflict_readonly_tenant_protected", req_meta, {"reason": "cannot_overwrite_adopted_existing_readonly"})
            if (
                existing_self.get("account_id") != acct
                or existing_self.get("delivery_id") != deliv
                or existing_self.get("generation") != gen
            ):
                return _emit_remote_receipt(False, "conflict_client_id_order_mismatch", req_meta, {"reason": "existing_route_belongs_to_different_order"})
            if existing_self.get("loopback_port") != port:
                return _emit_remote_receipt(False, "conflict_duplicate_port", req_meta, {"reason": "existing_route_port_mismatch"})

        for other_cid, other_r in routes.items():
            if other_cid != cid and other_r.get("loopback_port") == port:
                return _emit_remote_receipt(False, "conflict_duplicate_port", req_meta, {"reason": f"port_occupied_by:{other_cid}"})

        routes[cid] = {
            "client_id": cid,
            "loopback_host": "127.0.0.1",
            "loopback_port": port,
            "binding_mode": "managed_local_new",
            "account_id": acct,
            "delivery_id": deliv,
            "generation": gen,
            "menu_path_prefix": f"/feishu-menu/{cid}/",
        }
        next_doc = {
            "schema_version": 1,
            "kind": ROUTES_KIND,
            "listen_host": "127.0.0.1",
            "listen_port": listen_port,
            "public_menu_base_url": pub_url,
            "routes": {k: routes[k] for k in sorted(routes.keys())},
        }
        next_raw = (json.dumps(next_doc, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        already_identical = False
        if os.path.exists(real_routes_file):
            with open(real_routes_file, "rb") as rf:
                if rf.read() == next_raw:
                    already_identical = True
        if not already_identical:
            _write_json_atomic_0600(real_routes_file, next_doc, validate_routes_port=listen_port)

        # Real disk readback verification
        verified = load_and_validate_routes(real_routes_file, expected_listen_port=listen_port)
        v_rec = verified["routes"].get(cid)
        if (
            not v_rec
            or v_rec["loopback_host"] != "127.0.0.1"
            or v_rec["loopback_port"] != port
            or v_rec["account_id"] != acct
            or v_rec["delivery_id"] != deliv
            or v_rec["generation"] != gen
        ):
            return _emit_remote_receipt(False, "conflict_disk_readback_mismatch", req_meta, {"reason": "post_write_readback_mismatch"})
        with open(real_routes_file, "rb") as rf:
            manifest_sha = hashlib.sha256(rf.read()).hexdigest()
        return _emit_remote_receipt(
            True,
            "idempotent_already_registered" if already_identical else "registered_verified_on_disk",
            req_meta,
            {
                "manifest_sha256": manifest_sha,
                "route_count": len(verified["routes"]),
                "approval_source": "approved_orders_file_and_workspace" if approved_file else "sealed_workspace_config_0600",
            },
        )
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        except Exception:
            pass
        os.close(lock_fd)


def _emit_telemetry_receipt(ok, status, req_meta=None, extra=None):
    out = {
        "schema_version": 1,
        "kind": REMOTE_TELEMETRY_RECEIPT_KIND,
        "ok": bool(ok),
        "status": str(status),
        "route_manifest_touched": False,
        "feishu_group_bind_or_menu_active": False,
    }
    if isinstance(req_meta, dict):
        for k in (
            "client_id",
            "account_id",
            "delivery_id",
            "generation",
            "loopback_port",
            "snapshot_generated_epoch",
            "snapshot_generated_at_cst",
        ):
            if k in req_meta and req_meta[k] is not None:
                out[k] = req_meta[k]
    if isinstance(extra, dict):
        out.update(extra)
    print(json.dumps(out, ensure_ascii=False, separators=(",", ":")))
    return 0 if ok else 2


def _contains_forbidden_telemetry_secret_or_raw(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k or "").strip().lower() in TELEMETRY_FORBIDDEN_KEYS:
                return f"forbidden_key:{k}"
            bad = _contains_forbidden_telemetry_secret_or_raw(v)
            if bad:
                return bad
    elif isinstance(obj, list):
        for it in obj:
            bad = _contains_forbidden_telemetry_secret_or_raw(it)
            if bad:
                return bad
    elif isinstance(obj, str):
        if TELEMETRY_FORBIDDEN_TEXT_RE.search(obj):
            return "forbidden_secret_or_raw_ip_pattern"
    return ""


def _parse_cst_datetime_epoch(raw_s):
    m = CST_DATETIME_RE.fullmatch(str(raw_s or "").strip())
    if not m:
        return None
    try:
        dt = datetime.datetime(
            int(m.group(1)), int(m.group(2)), int(m.group(3)),
            int(m.group(4)), int(m.group(5)), int(m.group(6)),
            tzinfo=CST,
        )
        return dt.timestamp()
    except Exception:
        return None


def _handle_remote_telemetry_push(args, req):
    """
    Bounded non-secret sanitized telemetry snapshot receiver on the SAME fixed forced-command SSH channel.
    ONLY writes `vip-workspaces/<cid>/sanitized_status.json` & `sanitized_sessions.json` for the verified
    bound tenant; NEVER touches shared_menu_routes.json, guardian_config.json, archive/, secrets, Funnel, or services.
    Strictly blocks stale rollback, secret/raw-IP leaks, and order/app/chat/port mismatches.
    """
    if set(req.keys()) != REMOTE_TELEMETRY_REQUIRED_KEYS:
        return _emit_telemetry_receipt(False, "conflict_invalid_payload", extra={"reason": "telemetry_schema_keys_invalid"})
    if req.get("schema_version") != 1 or req.get("kind") != REMOTE_TELEMETRY_PUSH_KIND:
        return _emit_telemetry_receipt(False, "conflict_invalid_payload", extra={"reason": "telemetry_kind_or_version_invalid"})

    cid = str(req.get("client_id") or "").strip().lower()
    acct = req.get("account_id")
    deliv = str(req.get("delivery_id") or "").strip().lower()
    gen = req.get("generation")
    app_sha = str(req.get("app_id_sha256") or "").strip().lower()
    chat_sha = str(req.get("chat_id_sha256") or "").strip().lower()
    port = req.get("loopback_port")
    snap_ep_raw = req.get("snapshot_generated_epoch")
    snap_cst = str(req.get("snapshot_generated_at_cst") or "").strip()
    st_obj = req.get("sanitized_status")
    sess_obj = req.get("sanitized_sessions")

    if (
        not SAFE_CID_RE.fullmatch(cid)
        or isinstance(acct, bool) or not isinstance(acct, int) or acct < 1
        or isinstance(gen, bool) or not isinstance(gen, int) or gen < 1
        or not UUID_RE.fullmatch(deliv)
        or not HEX_64_RE.fullmatch(app_sha)
        or not HEX_64_RE.fullmatch(chat_sha)
        or isinstance(port, bool) or not isinstance(port, int)
        or not (1024 <= port <= 65535) or port in (DEFAULT_LISTEN_PORT, FORBIDDEN_LEGACY_PORT)
        or isinstance(snap_ep_raw, bool) or not isinstance(snap_ep_raw, (int, float))
        or not CST_DATETIME_RE.fullmatch(snap_cst)
        or not isinstance(st_obj, dict)
        or not isinstance(sess_obj, dict)
    ):
        return _emit_telemetry_receipt(False, "conflict_invalid_payload", extra={"reason": "telemetry_field_validation_failed"})

    snap_ep = float(snap_ep_raw)
    now_ep = time.time()
    if snap_ep < 1700000000.0 or snap_ep > now_ep + 120.0:
        return _emit_telemetry_receipt(False, "conflict_snapshot_timestamp_invalid", extra={"reason": "snapshot_epoch_out_of_bounds"})

    req_meta = {
        "client_id": cid,
        "account_id": acct,
        "delivery_id": deliv,
        "generation": gen,
        "loopback_port": port,
        "snapshot_generated_epoch": snap_ep,
        "snapshot_generated_at_cst": snap_cst,
    }

    # Normalize missing `client_id` from original collector_and_guard.py (`{"recent_sessions": [...]}`),
    # while strictly failing closed on any explicit wrong `client_id`!
    raw_st_cid = str(st_obj.get("client_id") or "").strip().lower()
    raw_sess_cid = str(sess_obj.get("client_id") or "").strip().lower()
    if (
        (raw_st_cid and raw_st_cid != cid)
        or (raw_sess_cid and raw_sess_cid != cid)
        or st_obj.get("sample_guard_mode") is not True
        or not isinstance(sess_obj.get("recent_sessions"), list)
    ):
        return _emit_telemetry_receipt(False, "conflict_invalid_payload", req_meta, {"reason": "telemetry_tenant_or_guard_mismatch"})

    norm_st_obj = dict(st_obj)
    if not raw_st_cid:
        norm_st_obj["client_id"] = cid
    norm_sess_obj = dict(sess_obj)
    if not raw_sess_cid:
        norm_sess_obj["client_id"] = cid

    bad_st = _contains_forbidden_telemetry_secret_or_raw(norm_st_obj)
    if bad_st:
        return _emit_telemetry_receipt(False, "conflict_telemetry_unsanitized_content", req_meta, {"reason": f"status:{bad_st}"})
    bad_sess = _contains_forbidden_telemetry_secret_or_raw(norm_sess_obj)
    if bad_sess:
        return _emit_telemetry_receipt(False, "conflict_telemetry_unsanitized_content", req_meta, {"reason": f"sessions:{bad_sess}"})

    # Pin expected client_id strictly to configured single legacy tenant (e.g. xr30-fsx)
    exp_cid = str(getattr(args, "expected_client_id", "") or "").strip().lower()
    if exp_cid:
        if not SAFE_CID_RE.fullmatch(exp_cid) or cid != exp_cid:
            return _emit_telemetry_receipt(False, "conflict_workspace_config_mismatch", req_meta, {"reason": "expected_client_id_mismatch"})

    # Resolve target legacy home strictly from fixed --legacy-root (NEVER from wire, NEVER writes routes!)
    try:
        legacy_root = _validate_safe_existing_dir(args.legacy_root, "fnos_legacy_root_untrusted", allow_missing=False)
    except RouteManifestError as e:
        return _emit_telemetry_receipt(False, "pending_fnos_workspace_missing", req_meta, {"reason": e.category})
    target_home = legacy_root

    cfg_dir = os.path.join(target_home, "config")
    cfg_file = os.path.join(cfg_dir, "guardian_config.json")
    ws_root = os.path.join(target_home, "vip-workspaces")
    ws_dir = os.path.join(ws_root, cid)
    state_dir = os.path.join(target_home, "state")
    if not os.path.lexists(cfg_file) or not os.path.lexists(ws_dir):
        return _emit_telemetry_receipt(False, "pending_fnos_workspace_missing", req_meta, {"reason": "config_or_vip_workspace_missing"})
    for d_chk in (cfg_dir, ws_root, ws_dir):
        sd = os.lstat(d_chk)
        if stat.S_ISLNK(sd.st_mode) or not stat.S_ISDIR(sd.st_mode) or sd.st_uid != os.getuid():
            return _emit_telemetry_receipt(False, "conflict_workspace_untrusted", req_meta, {"reason": "workspace_dir_untrusted"})
    if os.path.lexists(state_dir):
        sd_st = os.lstat(state_dir)
        if stat.S_ISLNK(sd_st.st_mode) or not stat.S_ISDIR(sd_st.st_mode) or sd_st.st_uid != os.getuid():
            return _emit_telemetry_receipt(False, "conflict_workspace_untrusted", req_meta, {"reason": "state_dir_untrusted"})
    else:
        os.makedirs(state_dir, mode=0o700, exist_ok=True)

    try:
        cfg_doc = _read_regular_json_same_uid(cfg_file, max_bytes=MAX_ROUTES_BYTES, require_0600=True)
    except RouteManifestError as e:
        return _emit_telemetry_receipt(False, "conflict_workspace_untrusted", req_meta, {"reason": e.category})

    if not cfg_doc or cfg_doc.get("sample_guard_mode") is not True:
        return _emit_telemetry_receipt(False, "conflict_workspace_config_mismatch", req_meta, {"reason": "workspace_missing_sample_guard"})
    fapp = cfg_doc.get("feishu_app") if isinstance(cfg_doc.get("feishu_app"), dict) else {}
    vips = cfg_doc.get("vip_customers") if isinstance(cfg_doc.get("vip_customers"), dict) else {}
    enabled_vips = [(k, v) for k, v in vips.items() if isinstance(v, dict) and v.get("enabled", True)]
    if len(enabled_vips) != 1 or enabled_vips[0][0] != cid:
        return _emit_telemetry_receipt(False, "conflict_workspace_config_mismatch", req_meta, {"reason": "workspace_single_tenant_mismatch"})
    vcfg = enabled_vips[0][1]
    os_obj = vcfg.get("order_scope") if isinstance(vcfg.get("order_scope"), dict) else {}
    ws_app_sha = str(fapp.get("app_id_sha256") or "").strip().lower()
    ws_t_app_sha = str(vcfg.get("authorized_app_id_sha256") or "").strip().lower()
    ws_chat_sha = str(vcfg.get("vip_chat_id_sha256") or "").strip().lower()
    ws_host = str(fapp.get("local_menu_host") or "127.0.0.1").strip()
    ws_port = fapp.get("local_menu_port")
    if (
        os_obj.get("account_id") != acct
        or str(os_obj.get("delivery_id") or "").strip().lower() != deliv
        or os_obj.get("generation") != gen
        or not (HEX_64_RE.fullmatch(ws_app_sha) and hmac.compare_digest(ws_app_sha, app_sha))
        or not (HEX_64_RE.fullmatch(ws_t_app_sha) and hmac.compare_digest(ws_t_app_sha, app_sha))
        or not (HEX_64_RE.fullmatch(ws_chat_sha) and hmac.compare_digest(ws_chat_sha, chat_sha))
        or ws_host != "127.0.0.1"
        or ws_port != port
    ):
        return _emit_telemetry_receipt(False, "conflict_workspace_config_mismatch", req_meta, {"reason": "workspace_order_app_chat_port_mismatch"})

    # Read-only cross-check with shared_menu_routes.json if present (NEVER writes routes file!)
    if args.routes_file and os.path.exists(args.routes_file):
        try:
            rmap = load_and_validate_routes(args.routes_file, expected_listen_port=args.listen_port)
        except RouteManifestError as e:
            return _emit_telemetry_receipt(False, "conflict_manifest_untrusted", req_meta, {"reason": e.category})
        r_entry = rmap["routes"].get(cid)
        if r_entry is not None and r_entry.get("loopback_port") != port:
            return _emit_telemetry_receipt(False, "conflict_route_port_mismatch", req_meta, {"reason": "routes_manifest_port_mismatch"})

    status_path = os.path.join(ws_dir, "sanitized_status.json")
    sessions_path = os.path.join(ws_dir, "sanitized_sessions.json")
    push_state_path = os.path.join(state_dir, f"fnos_telemetry_push_state_{cid}.json")
    lock_path = os.path.join(state_dir, f".telemetry_push_{cid}.lock")
    for fp in (status_path, sessions_path, push_state_path, lock_path):
        if os.path.islink(fp):
            return _emit_telemetry_receipt(False, "conflict_workspace_untrusted", req_meta, {"reason": "target_file_symlink_forbidden"})

    lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        prior_ep = 0.0
        prior_state = _read_regular_json_same_uid(push_state_path, max_bytes=32 * 1024, require_0600=False) if os.path.exists(push_state_path) else None
        if isinstance(prior_state, dict):
            pe = prior_state.get("snapshot_generated_epoch")
            if isinstance(pe, (int, float)) and not isinstance(pe, bool):
                prior_ep = max(prior_ep, float(pe))
        prior_st = _read_regular_json_same_uid(status_path, max_bytes=MAX_REMOTE_TELEMETRY_STDIN_BYTES, require_0600=False) if os.path.exists(status_path) else None
        if isinstance(prior_st, dict):
            pe2 = prior_st.get("snapshot_generated_epoch")
            if isinstance(pe2, (int, float)) and not isinstance(pe2, bool):
                prior_ep = max(prior_ep, float(pe2))
            pe3 = _parse_cst_datetime_epoch(prior_st.get("updated_at_cst"))
            if pe3 is not None:
                prior_ep = max(prior_ep, pe3)

        if snap_ep < prior_ep:
            return _emit_telemetry_receipt(
                False,
                "conflict_stale_snapshot_rollback",
                req_meta,
                {"reason": "incoming_snapshot_older_than_existing", "existing_epoch": prior_ep},
            )

        out_status = dict(norm_st_obj)
        out_status["snapshot_generated_epoch"] = snap_ep
        out_status["snapshot_generated_at_cst"] = snap_cst
        st_bytes = (json.dumps(out_status, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        sess_bytes = (json.dumps(norm_sess_obj, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        st_sha_expect = hashlib.sha256(st_bytes).hexdigest()
        sess_sha_expect = hashlib.sha256(sess_bytes).hexdigest()

        already_same = False
        if os.path.exists(status_path) and os.path.exists(sessions_path):
            cur_st_raw = open(status_path, "rb").read()
            cur_sess_raw = open(sessions_path, "rb").read()
            if cur_st_raw == st_bytes and cur_sess_raw == sess_bytes:
                already_same = True
            elif snap_ep == prior_ep:
                return _emit_telemetry_receipt(
                    False,
                    "conflict_same_epoch_content_mismatch",
                    req_meta,
                    {"reason": "same_epoch_with_different_payload"},
                )

        if not already_same:
            _write_json_atomic_0600(status_path, out_status)
            _write_json_atomic_0600(sessions_path, norm_sess_obj)
            _write_json_atomic_0600(push_state_path, {
                "schema_version": 1,
                "kind": REMOTE_TELEMETRY_STATE_KIND,
                "client_id": cid,
                "account_id": acct,
                "delivery_id": deliv,
                "generation": gen,
                "loopback_port": port,
                "snapshot_generated_epoch": snap_ep,
                "snapshot_generated_at_cst": snap_cst,
                "status_sha256": st_sha_expect,
                "sessions_sha256": sess_sha_expect,
            })

        # Real fnOS disk readback verification
        rb_st = _read_regular_json_same_uid(status_path, max_bytes=MAX_REMOTE_TELEMETRY_STDIN_BYTES, require_0600=True)
        rb_sess = _read_regular_json_same_uid(sessions_path, max_bytes=MAX_REMOTE_TELEMETRY_STDIN_BYTES, require_0600=True)
        rb_st_sha = hashlib.sha256(open(status_path, "rb").read()).hexdigest()
        rb_sess_sha = hashlib.sha256(open(sessions_path, "rb").read()).hexdigest()
        if (
            not rb_st or not rb_sess
            or not hmac.compare_digest(rb_st_sha, st_sha_expect)
            or not hmac.compare_digest(rb_sess_sha, sess_sha_expect)
        ):
            return _emit_telemetry_receipt(False, "conflict_disk_readback_mismatch", req_meta, {"reason": "post_write_telemetry_readback_mismatch"})

        raw_sources = rb_st.get("sample_telemetry_sources") if isinstance(rb_st.get("sample_telemetry_sources"), list) else []
        sources_summary = []
        for src in raw_sources[:10]:
            if isinstance(src, dict):
                sources_summary.append({
                    "label": str(src.get("label") or "UNKNOWN")[:48],
                    "sampled_at": str(src.get("sampled_at") or "UNKNOWN")[:32],
                    "observed": bool(src.get("observed", False)),
                })

        return _emit_telemetry_receipt(
            True,
            "idempotent_already_applied" if already_same else "verified_on_fnos_disk",
            req_meta,
            {
                "status_sha256": rb_st_sha,
                "sessions_sha256": rb_sess_sha,
                "recent_sessions_count": len(rb_sess.get("recent_sessions") or []),
                "observed_sources": sources_summary,
                "packet_loss_pct": rb_st.get("packet_loss_pct", "UNKNOWN"),
                "network_health": rb_st.get("network_health", "UNKNOWN"),
            },
        )
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        except Exception:
            pass
        os.close(lock_fd)


def cmd_receive_route(args):
    """
    Route-only forced-command SSH receiver (NEVER accepts telemetry snapshots).
    Strictly ignores SSH_ORIGINAL_COMMAND; accepts ONLY `xr30_feishu_shared_menu_route_register_v1` (<= 4KB).
    """
    raw_in = sys.stdin.buffer.read(MAX_REMOTE_STDIN_BYTES + 1)
    if not raw_in or len(raw_in) > MAX_REMOTE_STDIN_BYTES:
        return _emit_remote_receipt(False, "conflict_invalid_payload", extra={"reason": "stdin_empty_or_oversized"})
    try:
        req = json.loads(raw_in.decode("utf-8"), object_pairs_hook=_no_dup_object_pairs_hook)
    except Exception:
        return _emit_remote_receipt(False, "conflict_invalid_payload", extra={"reason": "stdin_json_invalid"})
    if not isinstance(req, dict) or req.get("kind") != REMOTE_REGISTER_KIND:
        return _emit_remote_receipt(False, "conflict_invalid_payload", extra={"reason": "unsupported_message_kind"})
    return _handle_remote_route_register(args, req)


def cmd_receive_telemetry(args):
    """
    Dedicated telemetry-only receiver pinned to fixed `--legacy-root` & single `--expected-client-id` (e.g. xr30-fsx).
    Strictly rejects route registration payloads and NEVER writes or approves any route manifest.
    Safe for manager invocation over existing pinned `fnos-monitor` connection via stdin OR an optional
    separate dedicated telemetry-only SSH key (NEVER reusing the route-sync key!).
    """
    raw_in = sys.stdin.buffer.read(MAX_REMOTE_TELEMETRY_STDIN_BYTES + 1)
    if not raw_in or len(raw_in) > MAX_REMOTE_TELEMETRY_STDIN_BYTES:
        return _emit_telemetry_receipt(False, "conflict_invalid_payload", extra={"reason": "stdin_empty_or_oversized"})
    try:
        req = json.loads(raw_in.decode("utf-8"), object_pairs_hook=_no_dup_object_pairs_hook)
    except Exception:
        return _emit_telemetry_receipt(False, "conflict_invalid_payload", extra={"reason": "stdin_json_invalid"})
    if not isinstance(req, dict) or req.get("kind") != REMOTE_TELEMETRY_PUSH_KIND:
        return _emit_telemetry_receipt(False, "conflict_invalid_payload", extra={"reason": "unsupported_message_kind"})
    return _handle_remote_telemetry_push(args, req)


async def _serve_loop(routes_file, listen_port):
    disp = SharedMenuDispatcherServer(routes_file, listen_port=listen_port)
    srv = await asyncio.start_server(disp.handle_client, "127.0.0.1", disp.listen_port)
    stop_ev = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, stop_ev.set)
        except Exception:
            pass
    try:
        await stop_ev.wait()
    finally:
        srv.close()
        await srv.wait_closed()


def cmd_serve(args):
    asyncio.run(_serve_loop(args.routes_file, args.listen_port))
    return 0


def cmd_start(args):
    st = load_and_validate_routes(args.routes_file, expected_listen_port=args.listen_port)
    rdir = _resolve_runtime_dir(args.run_dir or os.path.dirname(st["file_path"]))
    ctl_fd = os.open(rdir["ctl_lock"], os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        fcntl.flock(ctl_fd, fcntl.LOCK_EX)
        live_fd = os.open(rdir["live_lock"], os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            try:
                fcntl.flock(live_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except (BlockingIOError, OSError) as e:
                if isinstance(e, BlockingIOError) or e.errno in (errno.EACCES, errno.EAGAIN):
                    print(json.dumps({"action": "start", "status": "already_running", "listen_port": st["listen_port"]}, ensure_ascii=False, indent=2))
                    return 0
                raise
            log_fd = os.open(rdir["daemon_log"], os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0), 0o600)
            os.fchmod(log_fd, 0o600)
            script_real = os.path.realpath(os.path.abspath(__file__))
            cmd = [
                sys.executable, "-I", "-B", script_real,
                "--routes-file", st["file_path"],
                "--listen-port", str(st["listen_port"]),
                "serve",
            ]
            try:
                proc = subprocess.Popen(
                    cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=log_fd,
                    stderr=log_fd,
                    start_new_session=True,
                    pass_fds=(live_fd,),
                )
            finally:
                os.close(log_fd)
            time.sleep(0.25)
            if proc.poll() is not None:
                sys.stderr.write(json.dumps({"action": "start", "status": "failed_early_exit", "returncode": proc.returncode}, ensure_ascii=False) + "\n")
                return 2
            ident = _read_proc_identity(proc.pid) or {}
            _write_json_atomic_0600(rdir["pid_file"], {
                "schema_version": 1,
                "pid": proc.pid,
                "uid": os.getuid(),
                "script": script_real,
                "routes_file": st["file_path"],
                "listen_port": st["listen_port"],
                "start_ticks": ident.get("start_ticks", ""),
            })
            print(json.dumps({
                "action": "start",
                "status": "started",
                "pid": proc.pid,
                "listen_host": "127.0.0.1",
                "listen_port": st["listen_port"],
                "routes_file": st["file_path"],
            }, ensure_ascii=False, indent=2))
            return 0
        finally:
            os.close(live_fd)
    finally:
        fcntl.flock(ctl_fd, fcntl.LOCK_UN)
        os.close(ctl_fd)


def cmd_status(args):
    st = load_and_validate_routes(args.routes_file, expected_listen_port=args.listen_port)
    rdir = _resolve_runtime_dir(args.run_dir or os.path.dirname(st["file_path"]))
    lock_held = _probe_lock_held(rdir["live_lock"])
    listening = _tcp_open(st["listen_port"])
    print(json.dumps({
        "action": "status",
        "running": bool(lock_held and listening),
        "lock_held": lock_held,
        "listening": listening,
        "listen_host": "127.0.0.1",
        "listen_port": st["listen_port"],
        "public_menu_base_url": st["public_menu_base_url"],
        "route_count": len(st["routes"]),
    }, ensure_ascii=False, indent=2))
    return 0


def cmd_stop(args):
    real_file = _validate_route_file_location(args.routes_file, allow_missing=True)
    rdir = _resolve_runtime_dir(args.run_dir or os.path.dirname(real_file))
    ctl_fd = os.open(rdir["ctl_lock"], os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        fcntl.flock(ctl_fd, fcntl.LOCK_EX)
        if not _probe_lock_held(rdir["live_lock"]):
            if os.path.isfile(rdir["pid_file"]) and not os.path.islink(rdir["pid_file"]):
                try:
                    os.unlink(rdir["pid_file"])
                except Exception:
                    pass
            print(json.dumps({"action": "stop", "status": "already_stopped", "signaled_pid": None}, ensure_ascii=False, indent=2))
            return 0
        if not os.path.isfile(rdir["pid_file"]) or os.path.islink(rdir["pid_file"]):
            sys.stderr.write(json.dumps({"action": "stop", "status": "refused_unverified_pid", "reason": "pid_file_missing"}, ensure_ascii=False) + "\n")
            return 2
        pid_doc = json.loads(open(rdir["pid_file"], "r", encoding="utf-8").read())
        pid = pid_doc.get("pid")
        script_real = os.path.realpath(os.path.abspath(__file__))
        ident = _read_proc_identity(pid)
        if (
            not isinstance(pid, int)
            or pid <= 1
            or not _proc_pid_alive(pid)
            or not ident
            or ident["uid"] != os.getuid()
            or script_real not in ident["cmdline"]
            or real_file not in ident["cmdline"]
            or (pid_doc.get("start_ticks") and ident.get("start_ticks") and pid_doc["start_ticks"] != ident["start_ticks"])
        ):
            sys.stderr.write(json.dumps({"action": "stop", "status": "refused_unverified_pid"}, ensure_ascii=False) + "\n")
            return 2
        os.kill(pid, signal.SIGTERM)
        deadline = time.monotonic() + 6.0
        while time.monotonic() < deadline:
            if not _probe_lock_held(rdir["live_lock"]) and not _proc_pid_alive(pid):
                break
            time.sleep(0.1)
        if _probe_lock_held(rdir["live_lock"]):
            sys.stderr.write(json.dumps({"action": "stop", "status": "stop_timeout", "pid": pid}, ensure_ascii=False) + "\n")
            return 2
        try:
            os.unlink(rdir["pid_file"])
        except Exception:
            pass
        print(json.dumps({"action": "stop", "status": "stopped", "signaled_pid": pid}, ensure_ascii=False, indent=2))
        return 0
    finally:
        fcntl.flock(ctl_fd, fcntl.LOCK_UN)
        os.close(ctl_fd)


def cmd_cron_line(args):
    st = load_and_validate_routes(args.routes_file, expected_listen_port=args.listen_port)
    rdir = _resolve_runtime_dir(args.run_dir or os.path.dirname(st["file_path"]))
    script_real = os.path.realpath(os.path.abspath(__file__))
    start_cmd = " ".join(
        shlex.quote(p)
        for p in (
            sys.executable, "-I", "-B", script_real,
            "--routes-file", st["file_path"],
            "--run-dir", rdir["run_dir"],
            "--listen-port", str(st["listen_port"]),
            "start",
        )
    )
    cron_log = os.path.join(rdir["run_dir"], "shared-menu-dispatcher.cron.log")
    entry = f"@reboot sleep 10 && {start_cmd} >> {shlex.quote(cron_log)} 2>&1 # nsp-xr30-shared-menu-dispatcher"
    print(json.dumps({
        "action": "cron-line",
        "crontab_modified": False,
        "cron_tag": "# nsp-xr30-shared-menu-dispatcher",
        "cron_entry": entry,
        "safe_append_command": (
            f'((crontab -l 2>/dev/null | grep -Fv "# nsp-xr30-shared-menu-dispatcher") || true; '
            f'printf "%s\\n" {shlex.quote(entry)}) | crontab -'
        ),
        "safe_remove_command": '((crontab -l 2>/dev/null | grep -Fv "# nsp-xr30-shared-menu-dispatcher") || true) | crontab -',
    }, ensure_ascii=False, indent=2))
    return 0


def main():
    ap = argparse.ArgumentParser(description="Single stdlib loopback dispatcher (127.0.0.1:28460) for shared /feishu-menu routing")
    ap.add_argument("--routes-file", default="", help="Path to 0600 shared_menu_routes.json inside 0700 dir outside vip-workspaces (optional read-only cross-check for receive-telemetry)")
    ap.add_argument("--run-dir", default="", help="Optional 0700 runtime directory for lock/pid/log files")
    ap.add_argument("--listen-port", type=int, default=None, help="Expected listen port (default 28460 from manifest)")
    ap.add_argument("--validate-only", action="store_true", default=False, help="Validate --routes-file manifest and exit without modifying state or starting server")
    sub = ap.add_subparsers(dest="action", required=False)
    sub.add_parser("validate")
    p_seed = sub.add_parser("seed-route")
    p_seed.add_argument("--client-id", required=True)
    p_seed.add_argument("--loopback-port", type=int, required=True)
    p_seed.add_argument("--public-menu-base-url", required=True)
    p_seed.add_argument("--binding-mode", choices=["adopted_existing_readonly", "managed_local_new"], required=True)
    p_seed.add_argument("--account-id", type=int, required=True)
    p_seed.add_argument("--delivery-id", required=True)
    p_seed.add_argument("--generation", type=int, required=True)
    p_appr = sub.add_parser("approve-order", help="Optional manager helper to record one approved managed_local_new order in fnOS 0600 approved-orders file")
    p_appr.add_argument("--approved-orders-file", required=True)
    p_appr.add_argument("--client-id", required=True)
    p_appr.add_argument("--loopback-port", type=int, required=True)
    p_appr.add_argument("--account-id", type=int, required=True)
    p_appr.add_argument("--delivery-id", required=True)
    p_appr.add_argument("--generation", type=int, required=True)
    p_appr.add_argument("--chat-id-sha256", required=True)
    p_appr.add_argument("--app-id-sha256", required=True)
    p_recv = sub.add_parser("receive-route", help="Route-only forced-command SSH receiver (rejects telemetry snapshots; ignores SSH_ORIGINAL_COMMAND)")
    p_recv.add_argument("--approved-orders-file", default="", help="Optional separate 0600 approved-orders file; when omitted, fnOS 0700/0600 sealed workspace config serves as independent approval source")
    p_recv.add_argument("--tenants-root", required=True)
    p_recv.add_argument("--legacy-root", default="")
    p_tel = sub.add_parser("receive-telemetry", help="Telemetry-only receiver pinned to fixed --legacy-root & --expected-client-id (rejects routes; never writes route manifest)")
    p_tel.add_argument("--legacy-root", required=True, help="Fixed existing legacy tenant root (e.g. $HOME/.local/xr30-fsx)")
    p_tel.add_argument("--expected-client-id", default="xr30-fsx", help="Pinned single legacy client_id (default: xr30-fsx)")
    sub.add_parser("serve")
    sub.add_parser("start")
    sub.add_parser("status")
    sub.add_parser("stop")
    sub.add_parser("cron-line")
    args = ap.parse_args()
    if args.validate_only:
        args.action = "validate"
    if not args.action:
        ap.error("an action subcommand (or --validate-only) is required")
    if args.action not in ("receive-telemetry", "approve-order") and not str(args.routes_file or "").strip():
        sys.stderr.write(json.dumps({"status": "error", "error_category": "routes_file_required"}, ensure_ascii=False) + "\n")
        sys.exit(2)
    try:
        rc = {
            "validate": cmd_validate,
            "seed-route": cmd_seed_route,
            "approve-order": cmd_approve_order,
            "receive-route": cmd_receive_route,
            "receive-telemetry": cmd_receive_telemetry,
            "serve": cmd_serve,
            "start": cmd_start,
            "status": cmd_status,
            "stop": cmd_stop,
            "cron-line": cmd_cron_line,
        }[args.action](args)
        sys.exit(rc)
    except RouteManifestError as e:
        sys.stderr.write(json.dumps({"status": "error", "error_category": e.category}, ensure_ascii=False) + "\n")
        sys.exit(2)


if __name__ == "__main__":
    main()
