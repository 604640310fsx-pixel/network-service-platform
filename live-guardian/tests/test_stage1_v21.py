#!/usr/bin/env python3
"""
XR30 V2.1 Stage 1 Offline Verification Suite (12 Hard Exit Gates)

Strictly offline, pure Python 3.11 stdlib (`unittest`), synthetic data only:
  - NEVER touches real servers, real customer creds/state/archive, live Feishu bots,
    live :28462 process, host crontab, or `baseline/`.
  - Spawns real isolated `xr30_worker_dispatcher.py` + per-tenant receiver subprocesses
    running `feishu_ws_bot._handle_delegated_speedtest_worker_http` + real outer
    read-only responder subprocesses (`nsp-outer-relay-ro-idle.py`, `nsp-outer-exit-ro-idle.py`)
    + real `collector_and_guard.py` + real `fsx_fnos_ctl.py` inside ephemeral `/tmp/nspv21_*` dirs.
"""
import ast
import concurrent.futures
import datetime
import hashlib
import hmac
import json
import os
import pathlib
import re
import secrets
import signal
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.parse

_TEST_PARENT = pathlib.Path(__file__).resolve().parents[1]
STAGE1_ROOT = pathlib.Path(__file__).resolve().parents[2]
BASELINE_DIR = STAGE1_ROOT / "baseline"
SRC_DIR = _TEST_PARENT if (_TEST_PARENT / "bin").is_dir() else (STAGE1_ROOT / "src")
SRC_BIN = SRC_DIR / "bin"
SRC_XR30 = SRC_DIR / "XR30"
SRC_OUTER = SRC_DIR / "固定只读返回端"

if str(SRC_BIN) not in sys.path:
    sys.path.insert(0, str(SRC_BIN))

import collector_and_guard as cg
import feishu_menu_dispatcher as fmd
import feishu_ws_bot as fwb
import fsx_fnos_ctl as ctl
import fsx_proto_speedtest_adapter as adapter
import xr30_worker_crypto as wc
import xr30_worker_dispatcher as wd

CST = datetime.timezone(datetime.timedelta(hours=8))

EXPECTED_BASELINE_SHA256 = {
    "XR30/go.mod": "fc2b8cc35011c4616c8ad7d6692cddbe6b95966879562b05cdc003a41d9702e6",
    "XR30/main.go": "d8bb4eae2a617fc295f9639b3c883733da766fafdab90b1a08e0ee6c581414ef",
    "XR30/xr30-idle-speedtest.sh": "2d6677181e261ec673df64eab05d437c84e9f451726192dfcae6412b41781939",
    "XR30/xr30-live-rec-readonly.sh": "b0bf1ed90779ea1c56c796a2a92f06f8e2c3178c39e3ea8b24078a386d61a156",
    "bin/collector_and_guard.py": "66a1c916348d2e91aeb7213716e32021e4c818cdd84f0192b61f95df3c78a51a",
    "bin/feishu_menu_dispatcher.py": "35e825bcba6146b448fa6d50e3a8cf99bf5f16596332890f04300b4bcb43748e",
    "bin/feishu_ws_bot.py": "717916bf0001a594deb8082a780f6b3cc28806334a5ce9f43938cb8bcf6daaed",
    "bin/fsx_fnos_ctl.py": "4fa266f362c4fb31a3544369733998459f0ceddcdf18ba5ad372ce50d37da3b5",
    "bin/fsx_proto_speedtest_adapter.py": "6640cf3127d18bc8cb6fe719a4caa63a3462ddf3435ccd2c43696b406ce2bf0b",
    "bin/vip_diag_runner.py": "3a54232981604bf9f65c51f03fa68852821e247b6df63d82223823b78b4ca000",
    "固定只读返回端/nsp-outer-exit-ro-idle.py": "7f45a5c62bf29ddefbe4dd7c6af703c51bf983ab21673a7015a6764a33c86185",
    "固定只读返回端/nsp-outer-relay-ro-idle.py": "0be1102c8b065b740e6131e4275b43b3c7295af48aa3c638f31e2a7a390049d4",
}

RECEIVER_RUNNER_CODE = r"""
import asyncio, json, os, signal, stat, sys
sys.path.insert(0, sys.argv[1])
import feishu_ws_bot as fwb

cfg_path = sys.argv[2]
state_dir = sys.argv[3]
vip_root = sys.argv[4]
archive_root = sys.argv[5]
ready_file = sys.argv[6]

fwb.CFG_PATH = cfg_path
fwb.STATE_DIR = state_dir
fwb.VIP_ROOT = vip_root
fwb.ARCHIVE_ROOT = archive_root

async def run():
    cfg_doc = fwb.load_json(cfg_path, {})
    ok, reason, wcfg = fwb._validate_delegated_speedtest_worker_listener_config(cfg_doc)
    if not ok or not wcfg:
        sys.stderr.write(f"listener_config_invalid:{reason}\n")
        sys.exit(2)
    sock_bound = ""
    if wcfg["transport"] == "gateway_unix_socket":
        sp = wcfg["unix_socket_path"]
        if os.path.exists(sp):
            os.unlink(sp)
        srv = await asyncio.start_unix_server(fwb._handle_delegated_speedtest_worker_http, path=sp)
        os.chmod(sp, 0o600)
        sock_bound = sp
        info = {"ok": True, "transport": "gateway_unix_socket", "socket": sp}
    else:
        srv = await asyncio.start_server(
            fwb._handle_delegated_speedtest_worker_http,
            wcfg["listen_ip"],
            wcfg["listen_port"],
        )
        bound_port = int(srv.sockets[0].getsockname()[1])
        info = {"ok": True, "transport": wcfg["transport"], "port": bound_port}

    with open(ready_file + ".tmp", "w", encoding="utf-8") as f:
        json.dump(info, f)
    os.replace(ready_file + ".tmp", ready_file)

    stop_ev = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, stop_ev.set)
        except Exception:
            pass
    await stop_ev.wait()
    srv.close()
    await srv.wait_closed()
    if sock_bound and os.path.exists(sock_bound):
        try:
            os.unlink(sock_bound)
        except Exception:
            pass

asyncio.run(run())
"""


def _write_private_file(path: pathlib.Path, content, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    data = content.encode("utf-8") if isinstance(content, str) else content
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.fchmod(fd, mode)
        os.write(fd, data)
    finally:
        os.close(fd)
    return str(path)


def _write_private_json(path: pathlib.Path, obj: dict, mode=0o600):
    return _write_private_file(path, json.dumps(obj, ensure_ascii=False, indent=2), mode=mode)


def _pick_free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _raw_http_exchange(host_or_sock, port_or_none, raw_req: bytes, timeout=5.0):
    if port_or_none is None:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect(host_or_sock)
    else:
        s = socket.create_connection((host_or_sock, port_or_none), timeout=timeout)
        s.settimeout(timeout)
    try:
        s.sendall(raw_req)
        chunks = []
        while True:
            b = s.recv(8192)
            if not b:
                break
            chunks.append(b)
        raw = b"".join(chunks)
    finally:
        s.close()
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status_code = int(lines[0].split()[1])
    hdrs = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            hdrs[k.strip().lower()] = v.strip()
    return status_code, hdrs, body


def _signed_worker_post(
    host_or_sock,
    port_or_none,
    path: str,
    body_bytes: bytes,
    *,
    client_id: str,
    device_id: str,
    k_req: bytes,
    key_version: int = 0,
    ts_str: str = None,
    nonce: str = None,
    extra_headers: list = None,
):
    ts = str(int(time.time())) if ts_str is None else str(ts_str)
    nc = secrets.token_hex(16) if nonce is None else str(nonce)
    sig = wc.compute_request_sig(k_req, path, ts, nc, client_id, device_id, body_bytes)
    lines = [
        f"POST {path} HTTP/1.1",
        "Host: 127.0.0.1",
        "Content-Type: application/json",
        f"Content-Length: {len(body_bytes)}",
        f"X-NSP-Worker-Client: {client_id}",
        f"X-NSP-Worker-Device: {device_id}",
        f"X-NSP-Worker-TS: {ts}",
        f"X-NSP-Worker-Nonce: {nc}",
        f"X-NSP-Worker-Sig: {sig}",
    ]
    if key_version > 0:
        lines.append(f"X-NSP-Worker-Key-Ver: {key_version}")
    if extra_headers:
        lines.extend(extra_headers)
    lines.append("Connection: close")
    raw = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body_bytes
    code, hdrs, resp_body = _raw_http_exchange(host_or_sock, port_or_none, raw)
    return code, hdrs, resp_body, ts, nc


def _build_synthetic_tenant(
    root: pathlib.Path,
    *,
    cid: str,
    account_id: int,
    delivery_id: str,
    generation: int,
    device_id: str,
    auth_mode: str,
    transport: str,
    key_version: int = 1,
    env_name: str = "offline_test",
    receiver_id: str = "fnos-test-01",
    wg_if: str = "nspxr30wg",
    passive_action: str = None,
    loopback_port: int = 0,
):
    tdir = root / cid
    creds = tdir / "creds"
    state = tdir / "state"
    run_d = tdir / "run"
    arch = tdir / "archive"
    vip_root = tdir / "vip-workspaces"
    ws_dir = vip_root / cid
    for d in (tdir, creds, state, run_d, arch, vip_root, ws_dir):
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, 0o700)

    app_sha = hashlib.sha256(f"cli_test_{cid}".encode()).hexdigest()
    chat_sha = hashlib.sha256(f"oc_test_{cid}".encode()).hexdigest()
    op_sha = hashlib.sha256(f"ou_test_{cid}".encode()).hexdigest()
    gw_secret_hex = secrets.token_hex(32)
    gw_secret_file = _write_private_file(creds / "gateway_proof.secret", gw_secret_hex + "\n")

    fapp = {
        "sample_guard_mode": True,
        "allow_active_probes": False,
        "allow_remote_ssh": False,
        "allow_remote_writes": False,
        "allow_external_ai": False,
        "app_id_sha256": app_sha,
        "expected_bot_name": f"XR30-{cid}",
        "delegated_speedtest_worker_api_enabled": True,
        "delegated_speedtest_worker_transport": transport,
        "delegated_speedtest_allow_offline_loopback_test": True,
        "delegated_speedtest_allowed_xr30_tailscale_ipv4": "127.0.0.1",
        "delegated_speedtest_gateway_proof_secret_file": gw_secret_file,
        "delegated_speedtest_auth_mode": auth_mode,
        "fnos_proto_direct_speedtest_enabled": True,
    }
    if transport == "gateway_unix_socket":
        sock_path = str(run_d / "worker.sock")
        fapp["delegated_speedtest_worker_unix_socket"] = sock_path
    elif transport == "gateway_loopback_tcp":
        sock_path = ""
        if loopback_port <= 0:
            loopback_port = _pick_free_loopback_port()
        fapp["delegated_speedtest_listen_port"] = loopback_port
    else:
        sock_path = ""

    meta = {
        "cid": cid,
        "account_id": account_id,
        "delivery_id": delivery_id,
        "generation": generation,
        "device_id": device_id,
        "auth_mode": auth_mode,
        "transport": transport,
        "key_version": key_version if auth_mode == wc.AUTH_MODE_V21 else 0,
        "sock_path": sock_path,
        "loopback_port": loopback_port,
        "gw_secret_file": gw_secret_file,
        "gw_secret_bytes": gw_secret_hex.encode("ascii"),
        "tdir": tdir,
        "creds": creds,
        "state": state,
        "arch": arch,
        "vip_root": vip_root,
        "ws_dir": ws_dir,
        "app_sha": app_sha,
        "chat_sha": chat_sha,
        "op_sha": op_sha,
        "wg_if": wg_if,
    }

    if auth_mode == wc.AUTH_MODE_LEGACY:
        hmac_hex = secrets.token_hex(32)
        hmac_file = _write_private_file(creds / "legacy_hmac.secret", hmac_hex + "\n")
        fapp["delegated_speedtest_hmac_secret_file"] = hmac_file
        meta["k_req"] = hmac_hex.encode("ascii")
        meta["k_resp"] = None
    else:
        dev_priv, dev_pub = wc.x25519_generate_keypair()
        fnos_priv, fnos_pub = wc.x25519_generate_keypair()
        fnos_priv_file = _write_private_file(
            creds / "fnos_worker_x25519.key", wc.encode_x25519_b64(fnos_priv) + "\n"
        )
        fapp.update({
            "delegated_speedtest_env": env_name,
            "delegated_speedtest_receiver_id": receiver_id,
            "delegated_speedtest_key_version": key_version,
            "delegated_speedtest_fnos_worker_private_key_file": fnos_priv_file,
            "delegated_speedtest_device_worker_public_key": wc.encode_x25519_b64(dev_pub),
            "delegated_speedtest_fnos_worker_public_key": wc.encode_x25519_b64(fnos_pub),
        })
        derived_dev = wc.derive_worker_keys_v21(
            local_private_key=dev_priv,
            peer_public_key=fnos_pub,
            local_role="device",
            env=env_name,
            receiver_id=receiver_id,
            account_id=account_id,
            delivery_id=delivery_id,
            generation=generation,
            device_id=device_id,
            client_id=cid,
            key_version=key_version,
            expected_local_public_key=dev_pub,
        )
        meta["dev_priv"] = dev_priv
        meta["dev_pub"] = dev_pub
        meta["fnos_priv"] = fnos_priv
        meta["fnos_pub"] = fnos_pub
        meta["k_req"] = derived_dev["k_req"]
        meta["k_resp"] = derived_dev["k_resp"]

    # Outer passive config (for collector_and_guard + outer responder E2E)
    outer_ssh_cfg = creds / "outer_ssh.conf"
    outer_kh = creds / "outer_known_hosts"
    r1_hk = hashlib.sha256(f"hk-r1-{cid}".encode()).hexdigest()
    r2_hk = hashlib.sha256(f"hk-r2-{cid}".encode()).hexdigest()
    j1_hk = hashlib.sha256(f"hk-j1-{cid}".encode()).hexdigest()
    e1_hk = hashlib.sha256(f"hk-e1-{cid}".encode()).hexdigest()
    e2_hk = hashlib.sha256(f"hk-e2-{cid}".encode()).hexdigest()
    import base64
    def _kh_line(host_tok, sha_hex):
        # Craft minimal known_hosts entry whose pubkey blob sha256 matches sha_hex is impossible to invert;
        # instead compute real sha256 from deterministic raw key blob bytes!
        blob = f"synthetic-ssh-ed25519-key-{host_tok}-{cid}".encode("utf-8")
        return f"{host_tok} ssh-ed25519 {base64.b64encode(blob).decode('ascii')}", hashlib.sha256(blob).hexdigest()

    kh_lines = []
    l_r1, r1_hk = _kh_line("198.51.100.11", "")
    l_r2, r2_hk = _kh_line("198.51.100.12", "")
    l_j1, j1_hk = _kh_line("198.51.100.20", "")
    l_e1, e1_hk = _kh_line("198.51.100.21", "")
    l_e2, e2_hk = _kh_line("198.51.100.22", "")
    kh_lines = [l_r1, l_r2, l_j1, l_e1, l_e2]
    _write_private_file(outer_kh, "\n".join(kh_lines) + "\n", mode=0o600)
    dummy_id_key = _write_private_file(creds / "outer_ro.id", "-----BEGIN OPENSSH PRIVATE KEY-----\nsynthetic-offline-only\n-----END OPENSSH PRIVATE KEY-----\n")
    _write_private_file(
        outer_ssh_cfg,
        (
            f"Host r1_{cid}\n  HostName 198.51.100.11\n  User nsp\n  Port 22\n  IdentityFile {dummy_id_key}\n  IdentitiesOnly yes\n\n"
            f"Host r2_{cid}\n  HostName 198.51.100.12\n  User nsp\n  Port 22\n  IdentityFile {dummy_id_key}\n  IdentitiesOnly yes\n\n"
            f"Host j1_{cid}\n  HostName 198.51.100.20\n  User nsp\n  Port 22\n  IdentityFile {dummy_id_key}\n  IdentitiesOnly yes\n\n"
            f"Host e1_{cid}\n  HostName 198.51.100.21\n  User nsp\n  Port 22\n  ProxyJump j1_{cid}\n  IdentityFile {dummy_id_key}\n  IdentitiesOnly yes\n\n"
            f"Host e2_{cid}\n  HostName 198.51.100.22\n  User nsp\n  Port 22\n  ProxyJump j1_{cid}\n  IdentityFile {dummy_id_key}\n  IdentitiesOnly yes\n"
        ),
        mode=0o600,
    )
    eff_passive_action = passive_action or adapter.resolve_passive_action_literal(cid)
    outer_cfg_path = _write_private_json(
        creds / "outer_probe.json",
        {
            "schema_version": 1,
            "kind": adapter.OUTER_PROBE_CFG_KIND,
            "enabled": True,
            "client_id": cid,
            "device_id": device_id,
            "order_scope": {"account_id": account_id, "delivery_id": delivery_id, "generation": generation},
            "passive_action_literal": eff_passive_action,
            "outer_ssh_config_path": str(outer_ssh_cfg),
            "outer_known_hosts_path": str(outer_kh),
            "jump_hosts": {f"j1_{cid}": {"expected_host_key_sha256": j1_hk}},
            "relays": {
                "R1": {"ssh_alias": f"r1_{cid}", "expected_host_key_sha256": r1_hk},
                "R2": {"ssh_alias": f"r2_{cid}", "expected_host_key_sha256": r2_hk},
            },
            "exits": {
                "E1": {"ssh_alias": f"e1_{cid}", "expected_host_key_sha256": e1_hk, "required_jump_alias": f"j1_{cid}", "expected_wg_if": wg_if},
                "E2": {"ssh_alias": f"e2_{cid}", "expected_host_key_sha256": e2_hk, "required_jump_alias": f"j1_{cid}", "expected_wg_if": wg_if},
            },
        },
    )
    fapp["fnos_outer_idle_probe_config_path"] = outer_cfg_path
    fapp["fnos_passive_outer_fixed_action_enabled"] = True
    fapp["passive_action_literal"] = eff_passive_action

    vcfg = {
        "client_id": cid,
        "enabled": True,
        "order_scope": {"account_id": account_id, "delivery_id": delivery_id, "generation": generation},
        "vip_chat_id_sha256": chat_sha,
        "authorized_app_id_sha256": app_sha,
        "authorized_speedtest_open_id_sha256s": [op_sha],
        "delegated_speedtest_device_id": device_id,
        "allow_delegated_sample_speedtest": True,
        "allow_sample_passive_collector": True,
        "allow_xr30_passive_rec_ingest": True,
        "allow_sample_passive_fixed_action_fetch": True,
        "allow_active_probes": False,
        "allow_remote_ssh": False,
        "allow_remote_writes": False,
        "allow_external_ai": False,
    }
    cfg_doc = {"sample_guard_mode": True, "feishu_app": fapp, "vip_customers": {cid: vcfg}}
    cfg_path = _write_private_json(tdir / "config.json", cfg_doc)
    meta["cfg_path"] = cfg_path
    meta["cfg_doc"] = cfg_doc
    meta["passive_action"] = eff_passive_action
    return meta


def _start_tenant_receiver(meta: dict) -> subprocess.Popen:
    ready_file = str(meta["tdir"] / f"ready_{secrets.token_hex(4)}.json")
    env = dict(os.environ)
    env["LIVE_GUARDIAN_ALLOW_OFFLINE_LOOPBACK_WORKER_TEST"] = "1"
    proc = subprocess.Popen(
        [
            sys.executable, "-I", "-B", "-c", RECEIVER_RUNNER_CODE,
            str(SRC_BIN), meta["cfg_path"], str(meta["state"]), str(meta["vip_root"]), str(meta["arch"]), ready_file,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    deadline = time.time() + 10.0
    while time.time() < deadline:
        if os.path.exists(ready_file):
            with open(ready_file, "r", encoding="utf-8") as f:
                info = json.load(f)
            if info.get("port"):
                meta["loopback_port"] = info["port"]
            return proc
        if proc.poll() is not None:
            out, err = proc.communicate(timeout=2)
            raise RuntimeError(f"receiver {meta['cid']} exited early rc={proc.returncode} err={err} out={out}")
        time.sleep(0.05)
    proc.terminate()
    raise RuntimeError(f"receiver {meta['cid']} startup timeout")


def _stop_proc(proc: subprocess.Popen):
    if proc is None:
        return
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2)
    for stream in (proc.stdout, proc.stderr):
        try:
            if stream:
                stream.close()
        except Exception:
            pass


def _make_gateway_routes(root: pathlib.Path, tenants: list, listen_port: int) -> str:
    routes = {}
    for t in tenants:
        entry = {
            "enabled": True,
            "client_id": t["cid"],
            "device_id": t["device_id"],
            "order_scope": {
                "account_id": t["account_id"],
                "delivery_id": t["delivery_id"],
                "generation": t["generation"],
            },
            "auth_mode": t["auth_mode"],
            "key_version": t["key_version"],
            "allowed_xr30_ip": "127.0.0.1",
            "gateway_proof_secret_file": t["gw_secret_file"],
        }
        if t["transport"] == "gateway_unix_socket":
            entry["backend_type"] = "unix_socket"
            entry["backend_unix_socket"] = t["sock_path"]
        else:
            entry["backend_type"] = "loopback_tcp"
            entry["backend_host"] = "127.0.0.1"
            entry["backend_port"] = t["loopback_port"]
        routes[t["cid"]] = entry
    return _write_private_json(
        root / "gw_routes" / "routes.json",
        {
            "schema_version": 1,
            "kind": wd.ROUTES_KIND,
            "env": "offline_test",
            "receiver_id": "fnos-test-01",
            "listen_ip": "127.0.0.1",
            "listen_port": listen_port,
            "routes": routes,
        },
    )


def _start_gateway(routes_path: str, listen_port: int) -> subprocess.Popen:
    proc = subprocess.Popen(
        [
            sys.executable, "-I", "-B", str(SRC_BIN / "xr30_worker_dispatcher.py"),
            "--routes", routes_path,
            "--allow-offline-loopback-test",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    deadline = time.time() + 10.0
    while time.time() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate(timeout=2)
            raise RuntimeError(f"gateway exited early rc={proc.returncode} err={err} out={out}")
        try:
            with socket.create_connection(("127.0.0.1", listen_port), timeout=0.2):
                return proc
        except OSError:
            time.sleep(0.05)
    _stop_proc(proc)
    raise RuntimeError("gateway startup timeout")


def _setup_outer_fixtures_for_tenant(root: pathlib.Path, t: dict, relay_up_base: int, relay_dn_base: int, wg_ip: str):
    odir = root / f"outer_{t['cid']}"
    odir.mkdir(parents=True, exist_ok=True)
    os.chmod(odir, 0o700)
    today_cst = datetime.datetime.now(CST)
    today_nodash = today_cst.strftime("%Y%m%d")
    now_cst_str = today_cst.strftime("%Y-%m-%d %H:%M:%S")
    hms_str = today_cst.strftime("%H:%M:%S")

    # Build R1 & R2 SQLite WAL DBs with 3 own lanes + 1 unrelated household inbound
    relay_cfgs = {}
    for idx, rk in enumerate(("R1", "R2"), start=1):
        db_path = odir / f"{rk.lower()}.db"
        conn = sqlite3.connect(str(db_path))
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("CREATE TABLE inbounds (id INTEGER PRIMARY KEY, port INTEGER, enable INTEGER);")
        conn.execute("CREATE TABLE client_traffics (inbound_id INTEGER, email TEXT, up INTEGER, down INTEGER, enable INTEGER);")
        inb_id = 100 + idx
        inb_port = 40000 + idx
        conn.execute("INSERT INTO inbounds VALUES (?, ?, 1)", (inb_id, inb_port))
        conn.execute("INSERT INTO inbounds VALUES (999, 49999, 1)")
        own_emails = [f"{t['cid']}-{rk.lower()}-live@example.invalid", f"{t['cid']}-{rk.lower()}-probe@example.invalid", f"{t['cid']}-{rk.lower()}-daily@example.invalid"]
        own_shas = [hashlib.sha256(em.encode()).hexdigest() for em in own_emails]
        for l_i, em in enumerate(own_emails, start=1):
            conn.execute(
                "INSERT INTO client_traffics VALUES (?, ?, ?, ?, 1)",
                (inb_id, em, relay_up_base * idx + l_i * 1000, relay_dn_base * idx + l_i * 2000),
            )
        # Unrelated household rows that MUST NEVER leak into passive output
        conn.execute("INSERT INTO client_traffics VALUES (999, 'other-household@example.invalid', 999999999, 888888888, 1)")
        conn.commit()
        conn.close()
        # Keep -wal and -shm non-empty if WAL mode requires sidecars (open & insert without full checkpoint)
        conn2 = sqlite3.connect(str(db_path))
        conn2.execute("PRAGMA wal_autocheckpoint=0;")
        conn2.execute("UPDATE client_traffics SET up = up + 1 WHERE email = ?", (own_emails[0],))
        conn2.commit()
        # Leave connection open briefly or check sidecar files; actually closing checkpoints WAL, so use rollback journal for offline file fixture OR keep WAL sidecar present.
        conn2.execute("PRAGMA journal_mode=DELETE;")
        conn2.commit()
        conn2.close()

        rcfg = _write_private_json(
            odir / f"relay_{rk.lower()}.json",
            {
                "schema_version": 1,
                "kind": "nsp_outer_relay_ro_idle_cfg_v1",
                "client_id": t["cid"],
                "role": rk,
                "order_scope": {
                    "account_id": t["account_id"],
                    "delivery_id": t["delivery_id"],
                    "generation": t["generation"],
                },
                "db_path": str(db_path),
                "inbound_id": inb_id,
                "inbound_port": inb_port,
                "own_lane_email_sha256s": own_shas,
                "own_lane_roles": ["live", "probe", "daily"],
            },
        )
        relay_cfgs[rk] = rcfg

    # Build E1 & E2 passive state dirs + 0600 status.json + 20-col sanitized log
    exit_cfgs = {}
    ip_sha = hashlib.sha256(wg_ip.encode("utf-8")).hexdigest()
    for ek in ("E1", "E2"):
        esdir = odir / f"exit_state_{ek.lower()}"
        esdir.mkdir(parents=True, exist_ok=True)
        os.chmod(esdir, 0o700)
        log_name = f"{ek.lower()}-passive-{today_nodash}.log"
        row1 = f"{hms_str} idle 120 240 12 24 0 0 18.5 - - - - 22.1 19.8 100 200 10 20 -"
        log_bytes = ("# sanitized passive 20col\n" + row1 + "\n").encode("utf-8")
        _write_private_file(esdir / log_name, log_bytes, mode=0o600)
        log_sha = hashlib.sha256(log_bytes).hexdigest()
        _write_private_json(
            esdir / "status.json",
            {
                "status": "ok",
                "state": "running",
                "mode": "passive_sample_continuous",
                "profile": "xr30-sample",
                "role": ek,
                "wg_if": t["wg_if"],
                "date_cst": today_nodash,
                "active_file": log_name,
                "active_file_bytes": len(log_bytes),
                "active_file_sha256": log_sha,
                "current_cadence_mode": "idle",
                "day_file_cap_reached": False,
                "client_ip_sha256": ip_sha,
                "started_at_cst": now_cst_str,
                "updated_at_cst": now_cst_str,
                "active_probes_disabled": True,
                "payload_captured": False,
                "host_metrics_unknown": True,
            },
        )
        ecfg = _write_private_json(
            odir / f"exit_{ek.lower()}.json",
            {
                "schema_version": 1,
                "kind": "nsp_outer_exit_ro_idle_cfg_v1",
                "client_id": t["cid"],
                "role": ek,
                "order_scope": {
                    "account_id": t["account_id"],
                    "delivery_id": t["delivery_id"],
                    "generation": t["generation"],
                },
                "passive_recorder_state_dir": str(esdir),
                "expected_client_ip_sha256": ip_sha,
                "expected_wg_if": t["wg_if"],
            },
        )
        exit_cfgs[ek] = ecfg

    return relay_cfgs, exit_cfgs


def _run_outer_responder(script_path: pathlib.Path, cfg_path: str, ssh_orig_cmd: str, stdin_bytes: bytes = b"") -> dict:
    env = dict(os.environ)
    env["SSH_ORIGINAL_COMMAND"] = ssh_orig_cmd
    r = subprocess.run(
        [sys.executable, "-I", "-B", str(script_path), "--config", cfg_path],
        input=stdin_bytes,
        capture_output=True,
        timeout=8,
        env=env,
    )
    if r.returncode != 0:
        raise RuntimeError(f"responder rc={r.returncode} stderr={r.stderr.decode('utf-8', 'ignore')}")
    return json.loads(r.stdout.decode("utf-8"))


class Stage1V21ExitGatesTest(unittest.TestCase):
    def test_gate_01_baseline_intact_and_zero_host_pollution(self):
        if not BASELINE_DIR.is_dir():
            self.skipTest("git repo layout without sibling Stage1 baseline/ snapshot")
        self.assertTrue(BASELINE_DIR.is_dir())
        for rel, exp_sha in EXPECTED_BASELINE_SHA256.items():
            p = BASELINE_DIR / rel
            self.assertTrue(p.is_file(), f"missing baseline file: {rel}")
            got_sha = hashlib.sha256(p.read_bytes()).hexdigest()
            self.assertEqual(got_sha, exp_sha, f"baseline file modified: {rel}")

    def test_gate_02_cross_language_kdf_vectors_and_pubkey_validation(self):
        st = wc.ensure_crypto_self_test()
        self.assertTrue(st["ok"])

        vec_doc = json.loads((SRC_XR30 / "v21_test_vectors.json").read_text(encoding="utf-8"))
        vp = vec_doc["v21_primary"]

        # Derive from BOTH device side and fnOS side and verify bit-for-bit equality
        d_dev = wc.derive_worker_keys_v21(
            local_private_key=vp["device_priv_b64"],
            peer_public_key=vp["fnos_pub_b64"],
            local_role="device",
            env=vp["env"],
            receiver_id=vp["receiver_id"],
            account_id=vp["account_id"],
            delivery_id=vp["delivery_id"],
            generation=vp["generation"],
            device_id=vp["device_id"],
            client_id=vp["client_id"],
            key_version=vp["key_version"],
            expected_local_public_key=vp["device_pub_b64"],
        )
        d_fnos = wc.derive_worker_keys_v21(
            local_private_key=vp["fnos_priv_b64"],
            peer_public_key=vp["device_pub_b64"],
            local_role="fnos",
            env=vp["env"],
            receiver_id=vp["receiver_id"],
            account_id=vp["account_id"],
            delivery_id=vp["delivery_id"],
            generation=vp["generation"],
            device_id=vp["device_id"],
            client_id=vp["client_id"],
            key_version=vp["key_version"],
            expected_local_public_key=vp["fnos_pub_b64"],
        )
        self.assertEqual(len(d_dev["context_bytes"]), vp["context_len_bytes"])
        self.assertEqual(d_dev["context_sha256"], vp["context_sha256_hex"])
        self.assertEqual(d_dev["k_req"].hex(), vp["k_req_hex"])
        self.assertEqual(d_dev["k_resp"].hex(), vp["k_resp_hex"])
        self.assertEqual(d_dev["k_req"], d_fnos["k_req"])
        self.assertEqual(d_dev["k_resp"], d_fnos["k_resp"])
        self.assertNotEqual(d_dev["k_req"], d_dev["k_resp"])

        sr = vp["sample_request"]
        self.assertEqual(
            wc.compute_request_sig(d_dev["k_req"], sr["path"], sr["ts"], sr["nonce"], vp["client_id"], vp["device_id"], sr["body_utf8"].encode("utf-8")),
            sr["expected_sig_hex"],
        )
        sp = vp["sample_response"]
        self.assertEqual(
            wc.compute_response_sig(d_fnos["k_resp"], sp["path"], sp["req_nonce"], sp["http_status"], sp["resp_ts"], vp["client_id"], vp["device_id"], vp["generation"], vp["key_version"], sp["body_utf8"].encode("utf-8")),
            sp["expected_resp_sig_hex"],
        )

        # Low-order, all-zero, and wrong-length public keys must be rejected
        for bad_hex in vec_doc["low_order_pub_hexes"]:
            with self.assertRaises(wc.WorkerCryptoError):
                wc.x25519_shared_secret(vp["device_priv_b64"], bytes.fromhex(bad_hex))
        for bad_len in (b"\x01" * 31, b"\x01" * 33, b"\x00" * 32):
            with self.assertRaises(wc.WorkerCryptoError):
                wc.x25519_shared_secret(vp["device_priv_b64"], bad_len)

        # Cross-check Go source pins the exact same constants and removes allowedClientID
        go_src = (SRC_XR30 / "main.go").read_text(encoding="utf-8")
        self.assertIn(vp["context_sha256_hex"], go_src)
        self.assertIn(vp["k_req_hex"], go_src)
        self.assertIn(vp["k_resp_hex"], go_src)
        self.assertNotIn('allowedClientID', go_src)
        self.assertIn("crypto/ecdh", go_src)

    def test_gate_03_bidirectional_auth_and_no_downgrade(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="nspv21_g3_") as td:
            root = pathlib.Path(td)
            t_a = _build_synthetic_tenant(
                root,
                cid="xr30_acct_5201",
                account_id=5201,
                delivery_id="11111111-2222-4333-8444-555555555555",
                generation=1,
                device_id="aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                auth_mode=wc.AUTH_MODE_V21,
                transport="gateway_unix_socket",
                key_version=1,
            )
            gw_port = _pick_free_loopback_port()
            routes_path = _make_gateway_routes(root, [t_a], gw_port)
            p_recv = _start_tenant_receiver(t_a)
            p_gw = _start_gateway(routes_path, gw_port)
            try:
                poll_body = json.dumps({
                    "client_id": t_a["cid"],
                    "device_id": t_a["device_id"],
                    "order_scope": {
                        "account_id": t_a["account_id"],
                        "delivery_id": t_a["delivery_id"],
                        "generation": t_a["generation"],
                    },
                }).encode("utf-8")
                code, hdrs, rbody, _, req_nonce = _signed_worker_post(
                    "127.0.0.1", gw_port, "/v1/xr30-speedtest/poll", poll_body,
                    client_id=t_a["cid"], device_id=t_a["device_id"], k_req=t_a["k_req"], key_version=1,
                )
                self.assertEqual(code, 200)
                resp_ts = hdrs.get("x-nsp-worker-resp-ts", "")
                resp_sig = hdrs.get("x-nsp-worker-resp-sig", "")
                self.assertTrue(resp_ts.isdigit())
                self.assertEqual(len(resp_sig), 64)
                exp_sig = wc.compute_response_sig(
                    t_a["k_resp"], "/v1/xr30-speedtest/poll", req_nonce, code, resp_ts,
                    t_a["cid"], t_a["device_id"], t_a["generation"], 1, rbody,
                )
                self.assertTrue(hmac.compare_digest(resp_sig, exp_sig))

                # Tampered body fails response verification
                tampered_sig = wc.compute_response_sig(
                    t_a["k_resp"], "/v1/xr30-speedtest/poll", req_nonce, code, resp_ts,
                    t_a["cid"], t_a["device_id"], t_a["generation"], 1, rbody + b" ",
                )
                self.assertFalse(hmac.compare_digest(resp_sig, tampered_sig))

                # Replayed response under different req_nonce fails verification
                diff_nonce_sig = wc.compute_response_sig(
                    t_a["k_resp"], "/v1/xr30-speedtest/poll", "0" * 32, code, resp_ts,
                    t_a["cid"], t_a["device_id"], t_a["generation"], 1, rbody,
                )
                self.assertFalse(hmac.compare_digest(resp_sig, diff_nonce_sig))

                # Wrong key_version rejected (401)
                code_kv, _, _, _, _ = _signed_worker_post(
                    "127.0.0.1", gw_port, "/v1/xr30-speedtest/poll", poll_body,
                    client_id=t_a["cid"], device_id=t_a["device_id"], k_req=t_a["k_req"], key_version=2,
                )
                self.assertEqual(code_kv, 401)

                # Missing X-NSP-Worker-Key-Ver (attempting downgrade on V2.1 tenant) rejected (401)
                code_dg, _, _, _, _ = _signed_worker_post(
                    "127.0.0.1", gw_port, "/v1/xr30-speedtest/poll", poll_body,
                    client_id=t_a["cid"], device_id=t_a["device_id"], k_req=t_a["k_req"], key_version=0,
                )
                self.assertEqual(code_dg, 401)

                # Non-xr30-fsx tenant MUST NOT be allowed to configure legacy_hmac_file_v1
                bad_cfg = json.loads(json.dumps(t_a["cfg_doc"]))
                bad_cfg["feishu_app"]["delegated_speedtest_auth_mode"] = wc.AUTH_MODE_LEGACY
                bad_cfg["feishu_app"]["delegated_speedtest_hmac_secret_file"] = t_a["gw_secret_file"]
                os.environ["LIVE_GUARDIAN_ALLOW_OFFLINE_LOOPBACK_WORKER_TEST"] = "1"
                try:
                    ok_bad, why_bad, _ = fwb._validate_delegated_speedtest_worker_listener_config(bad_cfg)
                finally:
                    os.environ.pop("LIVE_GUARDIAN_ALLOW_OFFLINE_LOOPBACK_WORKER_TEST", None)
                self.assertFalse(ok_bad)
                self.assertIn("legacy_auth_allowed_only_for_xr30_fsx", why_bad)
            finally:
                _stop_proc(p_gw)
                _stop_proc(p_recv)

    def test_gate_04_gateway_tailnet_default_and_header_hardening(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="nspv21_g4_") as td:
            root = pathlib.Path(td)
            t_a = _build_synthetic_tenant(
                root,
                cid="xr30_acct_5201",
                account_id=5201,
                delivery_id="11111111-2222-4333-8444-555555555555",
                generation=1,
                device_id="aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                auth_mode=wc.AUTH_MODE_V21,
                transport="gateway_unix_socket",
                key_version=1,
            )
            gw_port = _pick_free_loopback_port()
            routes_path = _make_gateway_routes(root, [t_a], gw_port)

            # Without --allow-offline-loopback-test, 127.0.0.1 MUST be refused
            with self.assertRaises(ValueError):
                wd.load_validated_routes(routes_path, allow_offline_loopback_test=False)

            # Without loopback opt-in, feishu_ws_bot listener refuses 127.0.0.1
            no_lb_cfg = json.loads(json.dumps(t_a["cfg_doc"]))
            no_lb_cfg["feishu_app"]["delegated_speedtest_allow_offline_loopback_test"] = False
            ok_nlb, why_nlb, _ = fwb._validate_delegated_speedtest_worker_listener_config(no_lb_cfg)
            self.assertFalse(ok_nlb)
            self.assertEqual(why_nlb, "worker_api_xr30_tailscale_ipv4_invalid")

            # feishu_menu_dispatcher rejects /v1/xr30-speedtest/*
            self.assertIsNone(fmd.EXACT_MENU_TARGET_RE.fullmatch("/v1/xr30-speedtest/poll"))

            p_recv = _start_tenant_receiver(t_a)
            p_gw = _start_gateway(routes_path, gw_port)
            try:
                body = b'{"ok":true}'
                # Duplicate X-NSP-Worker-Client header -> 400
                code_dup, _, r_dup, _, _ = _signed_worker_post(
                    "127.0.0.1", gw_port, "/v1/xr30-speedtest/poll", body,
                    client_id=t_a["cid"], device_id=t_a["device_id"], k_req=t_a["k_req"], key_version=1,
                    extra_headers=[f"X-NSP-Worker-Client: {t_a['cid']}"],
                )
                self.assertEqual(code_dup, 400)
                self.assertIn(b"duplicate_header_forbidden", r_dup)

                # Transfer-Encoding -> 400
                code_te, _, r_te, _, _ = _signed_worker_post(
                    "127.0.0.1", gw_port, "/v1/xr30-speedtest/poll", body,
                    client_id=t_a["cid"], device_id=t_a["device_id"], k_req=t_a["k_req"], key_version=1,
                    extra_headers=["Transfer-Encoding: chunked"],
                )
                self.assertEqual(code_te, 400)
                self.assertIn(b"transfer_encoding_forbidden", r_te)

                # Forged inbound X-NSP-Gateway-* header -> 400
                code_fg, _, r_fg, _, _ = _signed_worker_post(
                    "127.0.0.1", gw_port, "/v1/xr30-speedtest/poll", body,
                    client_id=t_a["cid"], device_id=t_a["device_id"], k_req=t_a["k_req"], key_version=1,
                    extra_headers=["X-NSP-Gateway-Proof: " + ("a" * 64)],
                )
                self.assertEqual(code_fg, 400)
                self.assertIn(b"forged_internal_header_forbidden", r_fg)

                # Unknown path -> 404
                code_404, _, _, _, _ = _signed_worker_post(
                    "127.0.0.1", gw_port, "/v1/xr30-speedtest/unknown", body,
                    client_id=t_a["cid"], device_id=t_a["device_id"], k_req=t_a["k_req"], key_version=1,
                )
                self.assertEqual(code_404, 404)

                # GET method -> 405
                code_405, _, _ = _raw_http_exchange(
                    "127.0.0.1", gw_port,
                    b"GET /v1/xr30-speedtest/poll HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
                )
                self.assertEqual(code_405, 405)
            finally:
                _stop_proc(p_gw)
                _stop_proc(p_recv)

    def test_gate_05_payload_size_exact_boundaries(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="nspv21_g5_") as td:
            root = pathlib.Path(td)
            t_v21 = _build_synthetic_tenant(
                root,
                cid="xr30_acct_5201",
                account_id=5201,
                delivery_id="11111111-2222-4333-8444-555555555555",
                generation=1,
                device_id="aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                auth_mode=wc.AUTH_MODE_V21,
                transport="gateway_unix_socket",
                key_version=1,
            )
            t_leg = _build_synthetic_tenant(
                root,
                cid="xr30-fsx",
                account_id=1001,
                delivery_id="99999999-2222-4333-8444-555555555555",
                generation=1,
                device_id="bbbbbbbb-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                auth_mode=wc.AUTH_MODE_LEGACY,
                transport="gateway_unix_socket",
            )
            gw_port = _pick_free_loopback_port()
            routes_path = _make_gateway_routes(root, [t_v21, t_leg], gw_port)
            p_v21 = _start_tenant_receiver(t_v21)
            p_leg = _start_tenant_receiver(t_leg)
            p_gw = _start_gateway(routes_path, gw_port)
            try:
                def _sized_json(target_len: int) -> bytes:
                    prefix = b'{"pad":"'
                    suffix = b'"}'
                    return prefix + (b"a" * (target_len - len(prefix) - len(suffix))) + suffix

                # V2.1 rec-status: 96 KiB (98304) passes size gate (NOT 413); 98305 -> 413
                b_96k = _sized_json(98304)
                self.assertEqual(len(b_96k), 98304)
                c_ok, _, _, _, _ = _signed_worker_post(
                    "127.0.0.1", gw_port, "/v1/xr30-speedtest/rec-status", b_96k,
                    client_id=t_v21["cid"], device_id=t_v21["device_id"], k_req=t_v21["k_req"], key_version=1,
                )
                self.assertNotEqual(c_ok, 413)
                c_over, _, _, _, _ = _signed_worker_post(
                    "127.0.0.1", gw_port, "/v1/xr30-speedtest/rec-status", _sized_json(98305),
                    client_id=t_v21["cid"], device_id=t_v21["device_id"], k_req=t_v21["k_req"], key_version=1,
                )
                self.assertEqual(c_over, 413)

                # V2.1 control paths: 16 KiB (16384) passes size gate (NOT 413); 16385 -> 413
                for cpath in ("/v1/xr30-speedtest/poll", "/v1/xr30-speedtest/progress", "/v1/xr30-speedtest/result"):
                    c_16k, _, _, _, _ = _signed_worker_post(
                        "127.0.0.1", gw_port, cpath, _sized_json(16384),
                        client_id=t_v21["cid"], device_id=t_v21["device_id"], k_req=t_v21["k_req"], key_version=1,
                    )
                    self.assertNotEqual(c_16k, 413, f"{cpath} 16384B got 413")
                    c_16k1, _, _, _, _ = _signed_worker_post(
                        "127.0.0.1", gw_port, cpath, _sized_json(16385),
                        client_id=t_v21["cid"], device_id=t_v21["device_id"], k_req=t_v21["k_req"], key_version=1,
                    )
                    self.assertEqual(c_16k1, 413, f"{cpath} 16385B must be 413")

                # Legacy xr30-fsx rec-status: 128 KiB (131072) passes size gate (NOT 413); 131073 -> 413
                c_leg_128k, _, _, _, _ = _signed_worker_post(
                    "127.0.0.1", gw_port, "/v1/xr30-speedtest/rec-status", _sized_json(131072),
                    client_id=t_leg["cid"], device_id=t_leg["device_id"], k_req=t_leg["k_req"], key_version=0,
                )
                self.assertNotEqual(c_leg_128k, 413)
                c_leg_over, _, _, _, _ = _signed_worker_post(
                    "127.0.0.1", gw_port, "/v1/xr30-speedtest/rec-status", _sized_json(131073),
                    client_id=t_leg["cid"], device_id=t_leg["device_id"], k_req=t_leg["k_req"], key_version=0,
                )
                self.assertEqual(c_leg_over, 413)
            finally:
                _stop_proc(p_gw)
                _stop_proc(p_v21)
                _stop_proc(p_leg)

    def test_gate_06_gateway_proof_non_transplantable_and_direct_uds_blocked(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="nspv21_g6_") as td:
            root = pathlib.Path(td)
            t_a = _build_synthetic_tenant(
                root,
                cid="xr30_acct_5201",
                account_id=5201,
                delivery_id="11111111-2222-4333-8444-555555555555",
                generation=1,
                device_id="aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                auth_mode=wc.AUTH_MODE_V21,
                transport="gateway_unix_socket",
                key_version=1,
            )
            t_b = _build_synthetic_tenant(
                root,
                cid="xr30_acct_5202",
                account_id=5202,
                delivery_id="22222222-2222-4333-8444-555555555555",
                generation=1,
                device_id="cccccccc-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                auth_mode=wc.AUTH_MODE_V21,
                transport="gateway_unix_socket",
                key_version=1,
            )
            p_a = _start_tenant_receiver(t_a)
            try:
                body1 = json.dumps({
                    "client_id": t_a["cid"], "device_id": t_a["device_id"],
                    "order_scope": {"account_id": 5201, "delivery_id": t_a["delivery_id"], "generation": 1},
                }).encode("utf-8")
                body2 = json.dumps({
                    "client_id": t_a["cid"], "device_id": t_a["device_id"],
                    "order_scope": {"account_id": 5201, "delivery_id": t_a["delivery_id"], "generation": 1},
                    "extra": "modified",
                }).encode("utf-8")

                # 1. Direct UDS bypass without gateway proof -> 403
                c1, _, r1, _, _ = _signed_worker_post(
                    t_a["sock_path"], None, "/v1/xr30-speedtest/poll", body1,
                    client_id=t_a["cid"], device_id=t_a["device_id"], k_req=t_a["k_req"], key_version=1,
                )
                self.assertEqual(c1, 403)
                self.assertIn(b"gateway_origin_proof_missing_or_ip_mismatch", r1)

                # 2. Transplant valid gateway proof from Request 1 onto Request 2 -> 403
                ts1 = str(int(time.time()))
                nc1 = secrets.token_hex(16)
                proof1 = wc.compute_gateway_origin_proof(
                    t_a["gw_secret_bytes"], "127.0.0.1", "/v1/xr30-speedtest/poll", ts1, nc1, body1
                )
                c2, _, r2, _, _ = _signed_worker_post(
                    t_a["sock_path"], None, "/v1/xr30-speedtest/poll", body2,
                    client_id=t_a["cid"], device_id=t_a["device_id"], k_req=t_a["k_req"], key_version=1,
                    ts_str=ts1, nonce=secrets.token_hex(16),
                    extra_headers=[
                        "X-NSP-Gateway-Verified-Peer-IP: 127.0.0.1",
                        f"X-NSP-Gateway-Proof: {proof1}",
                    ],
                )
                self.assertEqual(c2, 403)
                self.assertIn(b"gateway_origin_proof_invalid", r2)

                # 3. Sibling Tenant B's gateway secret cannot forge proof for Tenant A -> 403
                nc3 = secrets.token_hex(16)
                proof_b = wc.compute_gateway_origin_proof(
                    t_b["gw_secret_bytes"], "127.0.0.1", "/v1/xr30-speedtest/poll", ts1, nc3, body1
                )
                c3, _, r3, _, _ = _signed_worker_post(
                    t_a["sock_path"], None, "/v1/xr30-speedtest/poll", body1,
                    client_id=t_a["cid"], device_id=t_a["device_id"], k_req=t_a["k_req"], key_version=1,
                    ts_str=ts1, nonce=nc3,
                    extra_headers=[
                        "X-NSP-Gateway-Verified-Peer-IP: 127.0.0.1",
                        f"X-NSP-Gateway-Proof: {proof_b}",
                    ],
                )
                self.assertEqual(c3, 403)
                self.assertIn(b"gateway_origin_proof_invalid", r3)
            finally:
                _stop_proc(p_a)

    def test_gate_07_partitioned_nonce_cache_and_restart_persistence(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="nspv21_g7_") as td:
            root = pathlib.Path(td)
            # Part 1: Partition isolation (Tenant A flood cannot evict or block Tenant B)
            ns_dir = root / "nonce_state"
            ns_dir.mkdir(mode=0o700)
            store = wc.PartitionedNonceStore(str(ns_dir), ttl_sec=120.0, max_per_partition=8)
            now_t = time.time()
            for i in range(8):
                ok, why = store.check_and_record(
                    client_id="xr30_acct_5201", device_id="aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                    generation=1, key_version=1, nonce=f"{i:032x}", now_ep=now_t,
                )
                self.assertTrue(ok, why)
            ok_full, why_full = store.check_and_record(
                client_id="xr30_acct_5201", device_id="aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                generation=1, key_version=1, nonce="ff" * 16, now_ep=now_t,
            )
            self.assertFalse(ok_full)
            self.assertEqual(why_full, "nonce_partition_full")

            # Tenant B stays completely unaffected and still detects replay
            ok_b1, why_b1 = store.check_and_record(
                client_id="xr30_acct_5202", device_id="cccccccc-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                generation=1, key_version=1, nonce="11" * 16, now_ep=now_t,
            )
            self.assertTrue(ok_b1, why_b1)
            ok_b2, why_b2 = store.check_and_record(
                client_id="xr30_acct_5202", device_id="cccccccc-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                generation=1, key_version=1, nonce="11" * 16, now_ep=now_t,
            )
            self.assertFalse(ok_b2)
            self.assertEqual(why_b2, "nonce_replayed")

            # Part 2: Real process restart persistence through gateway
            t_a = _build_synthetic_tenant(
                root,
                cid="xr30_acct_5201",
                account_id=5201,
                delivery_id="11111111-2222-4333-8444-555555555555",
                generation=1,
                device_id="aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                auth_mode=wc.AUTH_MODE_V21,
                transport="gateway_unix_socket",
                key_version=1,
            )
            gw_port = _pick_free_loopback_port()
            routes_path = _make_gateway_routes(root, [t_a], gw_port)
            p_recv1 = _start_tenant_receiver(t_a)
            p_gw = _start_gateway(routes_path, gw_port)
            p_recv2 = None
            try:
                body = json.dumps({
                    "client_id": t_a["cid"], "device_id": t_a["device_id"],
                    "order_scope": {"account_id": 5201, "delivery_id": t_a["delivery_id"], "generation": 1},
                }).encode("utf-8")
                fixed_nonce = secrets.token_hex(16)
                c1, _, _, _, _ = _signed_worker_post(
                    "127.0.0.1", gw_port, "/v1/xr30-speedtest/poll", body,
                    client_id=t_a["cid"], device_id=t_a["device_id"], k_req=t_a["k_req"], key_version=1,
                    nonce=fixed_nonce,
                )
                self.assertEqual(c1, 200)

                # Restart tenant receiver process completely
                _stop_proc(p_recv1)
                p_recv1 = None
                p_recv2 = _start_tenant_receiver(t_a)

                # Replay exact same nonce within TTL -> MUST be rejected 401 nonce_replayed
                c2, _, r2, _, _ = _signed_worker_post(
                    "127.0.0.1", gw_port, "/v1/xr30-speedtest/poll", body,
                    client_id=t_a["cid"], device_id=t_a["device_id"], k_req=t_a["k_req"], key_version=1,
                    nonce=fixed_nonce,
                )
                self.assertEqual(c2, 401)
                self.assertIn(b"nonce_replayed", r2)
            finally:
                _stop_proc(p_gw)
                _stop_proc(p_recv1)
                _stop_proc(p_recv2)

    def test_gate_08_opencode_minimal_permission_preserved(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="nspv21_g8_") as td:
            root = pathlib.Path(td)
            t_a = _build_synthetic_tenant(
                root,
                cid="xr30_acct_5201",
                account_id=5201,
                delivery_id="11111111-2222-4333-8444-555555555555",
                generation=1,
                device_id="aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                auth_mode=wc.AUTH_MODE_V21,
                transport="gateway_unix_socket",
            )
            oc_home = root / "oc_home"
            oc_home.mkdir(mode=0o700)
            oc_bin = root / "fake_opencode"
            _write_private_file(oc_bin, "#!/bin/sh\necho 2.4.3\n", mode=0o700)

            ws_real = os.path.realpath(str(t_a["ws_dir"]))
            oc_home_real = os.path.realpath(str(oc_home))
            perms_exact_3 = [
                {"action": "*", "resource": "*", "effect": "deny"},
                {"action": "read", "resource": os.path.join(ws_real, "sanitized_status.json"), "effect": "allow"},
                {"action": "read", "resource": os.path.join(ws_real, "sanitized_sessions.json"), "effect": "allow"},
                {"action": "read", "resource": os.path.join(ws_real, "latest_blackbox_detail.txt"), "effect": "allow"},
            ]
            oc_cfg_path = t_a["ws_dir"] / "opencode.json"
            oc_doc = {"model": fwb.ALLOWED_SAMPLE_OPENCODE_MODEL, "permissions": perms_exact_3}
            _write_private_json(oc_cfg_path, oc_doc)
            oc_sha = hashlib.sha256(oc_cfg_path.read_bytes()).hexdigest()

            cfg_oc = json.loads(json.dumps(t_a["cfg_doc"]))
            cfg_oc["feishu_app"].update({
                "allow_local_opencode_subscription": True,
                "opencode_model": fwb.ALLOWED_SAMPLE_OPENCODE_MODEL,
                "opencode_bin": str(oc_bin),
                "opencode_home": str(oc_home),
                "opencode_private_server_mode": True,
                "opencode_v243_effective_proof": {
                    "verified": True,
                    "overage_off_confirmed": True,
                    "verification_source": sorted(fwb.SAMPLE_OPENCODE_VALID_PROOF_SOURCES)[0],
                    "opencode_version": fwb.ALLOWED_SAMPLE_OPENCODE_EXACT_VERSION,
                    "workspace_real_path": ws_real,
                    "workspace_opencode_sha256": oc_sha,
                    "opencode_home": oc_home_real,
                    "effective_permissions_tail": perms_exact_3,
                },
            })
            vcfg = cfg_oc["vip_customers"]["xr30_acct_5201"]
            vcfg["allow_local_opencode_subscription"] = True

            old_vip_root = fwb.VIP_ROOT
            fwb.VIP_ROOT = str(t_a["vip_root"])
            try:
                ok, missing, meta = fwb.verify_sample_local_opencode_subscription(
                    cfg_oc, vcfg, str(t_a["ws_dir"]), platform_name="linux"
                )
                self.assertTrue(ok, f"expected valid 1-deny+3-read for new tenant, got missing={missing}")
                self.assertTrue(meta["private_server_mode"])

                # Adding a 4th readable file MUST fail closed
                perms_4 = perms_exact_3 + [
                    {"action": "read", "resource": os.path.join(ws_real, "extra_secret.json"), "effect": "allow"},
                ]
                _write_private_json(oc_cfg_path, {"model": fwb.ALLOWED_SAMPLE_OPENCODE_MODEL, "permissions": perms_4})
                ok4, missing4, _ = fwb.verify_sample_local_opencode_subscription(
                    cfg_oc, vcfg, str(t_a["ws_dir"]), platform_name="linux"
                )
                self.assertFalse(ok4)
                self.assertTrue(any("permissions" in m or "exact_4_rules" in m for m in missing4), missing4)

                # Wildcard / parent directory read MUST fail closed
                perms_wc = [
                    {"action": "*", "resource": "*", "effect": "deny"},
                    {"action": "read", "resource": os.path.join(ws_real, "*"), "effect": "allow"},
                ]
                _write_private_json(oc_cfg_path, {"model": fwb.ALLOWED_SAMPLE_OPENCODE_MODEL, "permissions": perms_wc})
                ok_wc, missing_wc, _ = fwb.verify_sample_local_opencode_subscription(
                    cfg_oc, vcfg, str(t_a["ws_dir"]), platform_name="linux"
                )
                self.assertFalse(ok_wc)
                self.assertTrue(any("forbidden_read_resource" in m for m in missing_wc), missing_wc)

                # Wrong workspace basename (not matching client_id) MUST fail closed
                _write_private_json(oc_cfg_path, oc_doc)
                other_ws = t_a["vip_root"] / "other_dir"
                other_ws.mkdir(mode=0o700)
                other_real = os.path.realpath(str(other_ws))
                perms_other = [
                    {"action": "*", "resource": "*", "effect": "deny"},
                    {"action": "read", "resource": os.path.join(other_real, "sanitized_status.json"), "effect": "allow"},
                    {"action": "read", "resource": os.path.join(other_real, "sanitized_sessions.json"), "effect": "allow"},
                    {"action": "read", "resource": os.path.join(other_real, "latest_blackbox_detail.txt"), "effect": "allow"},
                ]
                _write_private_json(other_ws / "opencode.json", {"model": fwb.ALLOWED_SAMPLE_OPENCODE_MODEL, "permissions": perms_other})
                ok_ws, missing_ws, _ = fwb.verify_sample_local_opencode_subscription(
                    cfg_oc, vcfg, str(other_ws), platform_name="linux"
                )
                self.assertFalse(ok_ws)
                self.assertIn("opencode_private_server_mode_tenant_workspace_mismatch", missing_ws)
            finally:
                fwb.VIP_ROOT = old_vip_root

    def test_gate_09_outer_ro_responders_identity_bound_and_legacy_compat(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="nspv21_g9_") as td:
            root = pathlib.Path(td)
            t_leg = _build_synthetic_tenant(
                root, cid="xr30-fsx", account_id=1001,
                delivery_id="99999999-2222-4333-8444-555555555555", generation=1,
                device_id="bbbbbbbb-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                auth_mode=wc.AUTH_MODE_LEGACY, transport="gateway_unix_socket", wg_if="nspxr30wg",
            )
            t_a = _build_synthetic_tenant(
                root, cid="xr30_acct_5201", account_id=5201,
                delivery_id="11111111-2222-4333-8444-555555555555", generation=1,
                device_id="aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                auth_mode=wc.AUTH_MODE_V21, transport="gateway_unix_socket", wg_if="wg5201",
            )
            t_b = _build_synthetic_tenant(
                root, cid="xr30_acct_5202", account_id=5202,
                delivery_id="22222222-2222-4333-8444-555555555555", generation=1,
                device_id="cccccccc-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                auth_mode=wc.AUTH_MODE_V21, transport="gateway_unix_socket", wg_if="wg5202",
            )
            r_leg, e_leg = _setup_outer_fixtures_for_tenant(root, t_leg, 10000, 20000, "10.66.0.10")
            r_a, e_a = _setup_outer_fixtures_for_tenant(root, t_a, 30000, 40000, "10.66.0.21")
            r_b, e_b = _setup_outer_fixtures_for_tenant(root, t_b, 50000, 60000, "10.66.0.22")

            relay_script = SRC_OUTER / "nsp-outer-relay-ro-idle.py"
            exit_script = SRC_OUTER / "nsp-outer-exit-ro-idle.py"

            # Legacy xr30-fsx works with xr30-fsx-passive-v1
            out_r_leg = _run_outer_responder(relay_script, r_leg["R1"], "xr30-fsx-passive-v1")
            self.assertTrue(out_r_leg["ok"], out_r_leg)
            self.assertEqual(out_r_leg["client_id"], "xr30-fsx")
            self.assertEqual(out_r_leg["action"], "xr30-fsx-passive-v1")
            self.assertLess(out_r_leg["own_raw_total_bytes"], 500000)  # unrelated 999M row excluded!

            out_e_leg = _run_outer_responder(exit_script, e_leg["E1"], "xr30-fsx-passive-v1")
            self.assertTrue(out_e_leg["ok"], out_e_leg)
            self.assertEqual(out_e_leg["client_id"], "xr30-fsx")
            self.assertEqual(out_e_leg["recorder_status"]["wg_if"], "nspxr30wg")

            # New tenants work with nsp-xr30-passive-v2 and distinct wg_if
            out_r_a = _run_outer_responder(relay_script, r_a["R1"], "nsp-xr30-passive-v2", stdin_bytes=b"xr30_acct_5202\n")
            self.assertTrue(out_r_a["ok"], out_r_a)
            self.assertEqual(out_r_a["client_id"], "xr30_acct_5201")
            self.assertEqual(out_r_a["action"], "nsp-xr30-passive-v2")

            out_e_a = _run_outer_responder(exit_script, e_a["E1"], "nsp-xr30-passive-v2", stdin_bytes=b"xr30_acct_5202\n")
            self.assertTrue(out_e_a["ok"], out_e_a)
            self.assertEqual(out_e_a["client_id"], "xr30_acct_5201")
            self.assertEqual(out_e_a["recorder_status"]["wg_if"], "wg5201")

            out_e_b = _run_outer_responder(exit_script, e_b["E2"], "nsp-xr30-passive-v2")
            self.assertTrue(out_e_b["ok"], out_e_b)
            self.assertEqual(out_e_b["client_id"], "xr30_acct_5202")
            self.assertEqual(out_e_b["recorder_status"]["wg_if"], "wg5202")

            # Client-supplied <cid> in SSH_ORIGINAL_COMMAND MUST be rejected
            for sc, cfg_p in ((relay_script, r_a["R1"]), (exit_script, e_a["E1"])):
                rej_arg = _run_outer_responder(sc, cfg_p, "nsp-xr30-passive-v2 xr30_acct_5202")
                self.assertFalse(rej_arg["ok"])
                self.assertEqual(rej_arg["reason"], "ssh_original_command_not_allowed")

                # Legacy xr30-fsx-passive-v1 against non-xr30-fsx config MUST be rejected
                rej_leg = _run_outer_responder(sc, cfg_p, "xr30-fsx-passive-v1")
                self.assertFalse(rej_leg["ok"])
                self.assertEqual(rej_leg["reason"], "legacy_passive_action_client_mismatch")

    def test_gate_10_three_tenant_concurrent_offline_e2e(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="nspv21_g10_") as td:
            root = pathlib.Path(td)
            t_leg = _build_synthetic_tenant(
                root, cid="xr30-fsx", account_id=1001,
                delivery_id="99999999-2222-4333-8444-555555555555", generation=1,
                device_id="bbbbbbbb-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                auth_mode=wc.AUTH_MODE_LEGACY, transport="gateway_unix_socket", wg_if="nspxr30wg",
            )
            t_a = _build_synthetic_tenant(
                root, cid="xr30_acct_5201", account_id=5201,
                delivery_id="11111111-2222-4333-8444-555555555555", generation=1,
                device_id="aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                auth_mode=wc.AUTH_MODE_V21, transport="gateway_unix_socket", key_version=1, wg_if="wg5201",
            )
            t_b = _build_synthetic_tenant(
                root, cid="xr30_acct_5202", account_id=5202,
                delivery_id="22222222-2222-4333-8444-555555555555", generation=2,
                device_id="cccccccc-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                auth_mode=wc.AUTH_MODE_V21, transport="gateway_loopback_tcp", key_version=3, wg_if="wg5202",
            )
            tenants = [t_leg, t_a, t_b]
            outer_maps = {
                t_leg["cid"]: _setup_outer_fixtures_for_tenant(root, t_leg, 11000, 22000, "10.66.0.10"),
                t_a["cid"]: _setup_outer_fixtures_for_tenant(root, t_a, 33000, 44000, "10.66.0.21"),
                t_b["cid"]: _setup_outer_fixtures_for_tenant(root, t_b, 55000, 66000, "10.66.0.22"),
            }

            procs = []
            gw_proc = None
            try:
                for t in tenants:
                    procs.append(_start_tenant_receiver(t))
                gw_port = _pick_free_loopback_port()
                routes_path = _make_gateway_routes(root, tenants, gw_port)
                gw_proc = _start_gateway(routes_path, gw_port)

                now_dt = datetime.datetime.now(CST)
                today_nodash = now_dt.strftime("%Y%m%d")
                today_dash = now_dt.strftime("%Y-%m-%d")
                hms = now_dt.strftime("%H:%M:%S")
                now_cst_s = now_dt.strftime("%Y-%m-%d %H:%M:%S")
                now_ep = int(time.time())

                def _exercise_tenant(t: dict, up_mbps: float, dn_mbps: float):
                    cid = t["cid"]
                    os_obj = {"account_id": t["account_id"], "delivery_id": t["delivery_id"], "generation": t["generation"]}
                    req_id = secrets.token_hex(12)
                    req_nonce_job = secrets.token_hex(16)
                    # Enqueue pending delegated speedtest state in tenant's isolated state dir
                    _write_private_json(
                        t["state"] / f"delegated_speedtest_{cid}.json",
                        {
                            "schema_version": 1,
                            "kind": fwb.DELEGATED_SPEEDTEST_STATE_KIND,
                            "status": "pending_manager_window",
                            "request_id": req_id,
                            "client_id": cid,
                            "device_id": t["device_id"],
                            "order_scope": os_obj,
                            "app_id_sha256": t["app_sha"],
                            "chat_id_sha256": t["chat_sha"],
                            "operator_open_id_sha256": t["op_sha"],
                            "requested_at_epoch": float(now_ep - 15),
                            "expires_at_epoch": float(now_ep + 90),
                            "updated_at_epoch": float(now_ep),
                            "direct_worker_auth": {
                                "kind": fwb.DIRECT_SPEEDTEST_AUTH_KIND,
                                "scope": fwb.DIRECT_SPEEDTEST_AUTH_SCOPE,
                                "authorized": True,
                                "revoked": False,
                                "all_four_idle": False,
                                "outer_four_node_verified": False,
                                "lease_seq": 1,
                                "request_id": req_id,
                                "client_id": cid,
                                "device_id": t["device_id"],
                                "order_scope": os_obj,
                                "app_id_sha256": t["app_sha"],
                                "chat_id_sha256": t["chat_sha"],
                                "operator_open_id_sha256": t["op_sha"],
                                "expires_at_epoch": float(now_ep + 90),
                            },
                        },
                    )
                    # 1. /poll
                    b_poll = json.dumps({"client_id": cid, "device_id": t["device_id"], "order_scope": os_obj}).encode()
                    c_p, h_p, rb_p, _, nc_p = _signed_worker_post(
                        "127.0.0.1", gw_port, "/v1/xr30-speedtest/poll", b_poll,
                        client_id=cid, device_id=t["device_id"], k_req=t["k_req"], key_version=t["key_version"],
                    )
                    assert c_p == 200, (cid, c_p, rb_p)
                    if t["k_resp"]:
                        exp_s = wc.compute_response_sig(
                            t["k_resp"], "/v1/xr30-speedtest/poll", nc_p, c_p, h_p["x-nsp-worker-resp-ts"],
                            cid, t["device_id"], t["generation"], t["key_version"], rb_p,
                        )
                        assert hmac.compare_digest(h_p["x-nsp-worker-resp-sig"], exp_s)
                    pj = json.loads(rb_p.decode())
                    assert pj["action"] == "run_speedtest" and pj["request_id"] == req_id, (cid, pj)
                    w_nonce = pj["nonce"]

                    # 2. /progress
                    b_prog = json.dumps({
                        "request_id": req_id, "nonce": w_nonce,
                        "client_id": cid, "device_id": t["device_id"], "order_scope": os_obj,
                        "phase": "running", "lease_seq": 1,
                    }).encode()
                    c_pr, h_pr, rb_pr, _, nc_pr = _signed_worker_post(
                        "127.0.0.1", gw_port, "/v1/xr30-speedtest/progress", b_prog,
                        client_id=cid, device_id=t["device_id"], k_req=t["k_req"], key_version=t["key_version"],
                    )
                    assert c_pr == 200 and json.loads(rb_pr.decode()).get("continue") is True, (cid, c_pr, rb_pr)

                    # 3. /result
                    b_res = json.dumps({
                        "request_id": req_id, "nonce": w_nonce,
                        "client_id": cid, "device_id": t["device_id"], "order_scope": os_obj,
                        "phase": "completed", "reason": "ok",
                        "result": {
                            "up_mbps": up_mbps, "dn_mbps": dn_mbps,
                            "wg_rtt_ms": 145.2, "wg_ping_sent": 5, "wg_ping_received": 5,
                            "us_to_tiktok_rtt_ms": 18.0, "packet_loss_pct": "0.00%",
                            "wifi_signal_dbm": "-52", "active_exit_if": "wg0",
                            "active_exit_role": "E1", "active_relay_role": "R1",
                            "route_endpoint_verified": "passed", "idle_precheck": "passed",
                            "midtest_monitor": "passed", "self_upload_live_observed": False,
                            "hard_cap_down_kbps": 25000, "hard_cap_up_kbps": 15000,
                            "down_ok_streams": 4, "up_ok_streams": 2,
                            "down_bytes_xfer": 10000000, "up_bytes_xfer": 5000000,
                            "bytes_budget_ok": True,
                            "started_at_epoch": now_ep - 10, "started_at_cst": now_cst_s,
                            "ended_at_epoch": now_ep, "ended_at_cst": now_cst_s,
                            "measured_at_epoch": now_ep, "measured_at_cst": now_cst_s,
                        },
                    }).encode()
                    c_rs, h_rs, rb_rs, _, nc_rs = _signed_worker_post(
                        "127.0.0.1", gw_port, "/v1/xr30-speedtest/result", b_res,
                        client_id=cid, device_id=t["device_id"], k_req=t["k_req"], key_version=t["key_version"],
                    )
                    assert c_rs == 200, (cid, c_rs, rb_rs)

                    # 4. /rec-status (valid 16-col sanitized XR30 rec row)
                    rec_rows = [
                        f"{hms} IDLE - - 120 240 10 20 0 - 0 0 -52 866M 0 -"
                    ]
                    rows_sha = hashlib.sha256(("\n".join(rec_rows) + "\n").encode("utf-8")).hexdigest()
                    b_rec = json.dumps({
                        "schema_version": 1,
                        "kind": "xr30_passive_rec_status_v1",
                        "client_id": cid, "device_id": t["device_id"], "order_scope": os_obj,
                        "status": "ok", "date_nodash": today_nodash, "file_bytes": 128,
                        "remote_utc_epoch": now_ep, "remote_local_date": today_nodash,
                        "remote_local_hms": hms, "remote_tz_offset": "+0800", "time_source": "router_local_clock",
                        "total_rows": 1, "returned_rows": 1, "truncated_to_tail": False,
                        "first_row_hms": hms, "latest_row_hms": hms,
                        "rows_sha256": rows_sha, "rows": rec_rows,
                    }).encode()
                    c_rc, h_rc, rb_rc, _, nc_rc = _signed_worker_post(
                        "127.0.0.1", gw_port, "/v1/xr30-speedtest/rec-status", b_rec,
                        client_id=cid, device_id=t["device_id"], k_req=t["k_req"], key_version=t["key_version"],
                    )
                    assert c_rc == 200, (cid, c_rc, rb_rc)
                    return cid

                # Execute all 3 tenants concurrently through the single shared gateway!
                with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
                    futs = [
                        ex.submit(_exercise_tenant, t_leg, 11.1, 21.1),
                        ex.submit(_exercise_tenant, t_a, 12.2, 22.2),
                        ex.submit(_exercise_tenant, t_b, 13.3, 23.3),
                    ]
                    done_cids = [f.result() for f in futs]
                self.assertEqual(set(done_cids), {"xr30-fsx", "xr30_acct_5201", "xr30_acct_5202"})

                # Verify isolated speedtest results & run 5-source passive collector per tenant
                expected_ups = {"xr30-fsx": 11.1, "xr30_acct_5201": 12.2, "xr30_acct_5202": 13.3}
                relay_sc = SRC_OUTER / "nsp-outer-relay-ro-idle.py"
                exit_sc = SRC_OUTER / "nsp-outer-exit-ro-idle.py"
                for t in tenants:
                    cid = t["cid"]
                    st_doc = json.loads((t["state"] / f"delegated_speedtest_{cid}.json").read_text(encoding="utf-8"))
                    self.assertEqual(st_doc["client_id"], cid)
                    self.assertEqual(st_doc["status"], "completed")
                    self.assertAlmostEqual(st_doc["result"]["up_mbps"], expected_ups[cid], places=1)
                    self.assertTrue((t["state"] / f"xr30_passive_rec_{cid}.json").is_file())

                    r_cfgs, e_cfgs = outer_maps[cid]
                    def _probe_fn(outer_cfg, eph_dir, passive_action, _rc=r_cfgs, _ec=e_cfgs):
                        return {
                            "R1": _run_outer_responder(relay_sc, _rc["R1"], passive_action),
                            "R2": _run_outer_responder(relay_sc, _rc["R2"], passive_action),
                            "E1": _run_outer_responder(exit_sc, _ec["E1"], passive_action),
                            "E2": _run_outer_responder(exit_sc, _ec["E2"], passive_action),
                        }

                    tick = cg.run_sample_passive_collector_tick(
                        cfg_path=t["cfg_path"],
                        vip_root=str(t["vip_root"]),
                        archive_root=str(t["arch"]),
                        state_dir=str(t["state"]),
                        outer_probe_fn=_probe_fn,
                    )
                    self.assertEqual(tick.get("status"), "ok", (cid, tick))
                    self.assertEqual(tick.get("native_sync_status"), "ingested", (cid, tick))
                    self.assertEqual(
                        set((tick.get("native_receipt") or {}).get("ingested_roles") or []),
                        {"XR30", "R1", "R2", "E1", "E2"},
                        (cid, tick),
                    )
                    self.assertEqual((tick.get("native_receipt") or {}).get("missing_sources"), [], (cid, tick))
                    manifest_p = t["arch"] / cid / f"trusted_blackbox_{today_nodash}.json"
                    self.assertTrue(manifest_p.is_file(), f"missing manifest for {cid}")
                    m_doc = json.loads(manifest_p.read_text(encoding="utf-8"))
                    self.assertEqual(m_doc["client_id"], cid)
                    srcs = m_doc.get("sources") or {}
                    self.assertIn("router", srcs)
                    self.assertEqual(len(srcs.get("exits") or []), 2)
                    self.assertEqual(len(srcs.get("relays") or []), 2)
                    # Verify isolated directory layout: no sibling tenant directory under this tenant's archive/vip_root
                    self.assertEqual([p.name for p in t["arch"].iterdir()], [cid])
                    self.assertEqual([p.name for p in t["vip_root"].iterdir()], [cid])
                    # Verify workspace sanitized_status belongs strictly to this tenant and preserved its own speedtest result
                    ws_st = json.loads((t["ws_dir"] / "sanitized_status.json").read_text(encoding="utf-8"))
                    self.assertEqual(ws_st["client_id"], cid)
                    self.assertAlmostEqual(ws_st["measured_up_mbps"], expected_ups[cid], places=1)
            finally:
                _stop_proc(gw_proc)
                for p in procs:
                    _stop_proc(p)

    def test_gate_11_per_tenant_cron_tags_concurrent_and_prefix_safe(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="nspv21_g11_") as td:
            root = pathlib.Path(td)
            sim_cron = root / "sim_crontab"
            sim_lock = root / "sim_crontab.lock"
            _write_private_file(sim_cron, "# unrelated existing user job\n0 3 * * * /usr/local/bin/backup.sh\n", mode=0o600)

            cids = ["xr30-fsx", "xr30_acct_1", "xr30_acct_10", "xr30_acct_5201", "xr30_acct_5202"]

            def _prep_ctl_dirs(cid_val: str):
                h_dir = root / f"home_{cid_val}"
                c_dir = root / f"creds_{cid_val}"
                for d in (h_dir, c_dir):
                    d.mkdir(exist_ok=True)
                    os.chmod(d, 0o700)
                return str(h_dir), str(c_dir)

            # Check exact tag isolation via real CLI cron-line / collector-cron-line
            def _cron_line_cli(cid_val: str, action: str):
                h_dir, c_dir = _prep_ctl_dirs(cid_val)
                r = subprocess.run(
                    [
                        sys.executable, "-I", "-B", str(SRC_BIN / "fsx_fnos_ctl.py"),
                        "--home", h_dir, "--creds-dir", c_dir,
                        "--bot-script", str(SRC_BIN / "feishu_ws_bot.py"),
                        "--collector-script", str(SRC_BIN / "collector_and_guard.py"),
                        "--client-id", cid_val,
                        action,
                    ],
                    capture_output=True, text=True, timeout=10,
                )
                assert r.returncode == 0, (cid_val, action, r.stderr, r.stdout)
                return json.loads(r.stdout)

            cl_leg_ws = _cron_line_cli("xr30-fsx", "cron-line")
            cl_leg_col = _cron_line_cli("xr30-fsx", "collector-cron-line")
            self.assertEqual(cl_leg_ws["cron_tag"], "# nsp-xr30-fsx-ws")
            self.assertEqual(cl_leg_col["cron_tag"], "# nsp-xr30-fsx-collector")
            cl_new_ws = _cron_line_cli("xr30_acct_5201", "cron-line")
            cl_new_col = _cron_line_cli("xr30_acct_5201", "collector-cron-line")
            self.assertEqual(cl_new_ws["cron_tag"], "# nsp-lg-ws:xr30_acct_5201")
            self.assertEqual(cl_new_col["cron_tag"], "# nsp-lg-collector:xr30_acct_5201")

            # Concurrently install ws + collector lines for all 5 tenants into simulated crontab via subprocesses
            def _install_one(cid_val: str, svc_val: str):
                h_dir, c_dir = _prep_ctl_dirs(cid_val)
                r = subprocess.run(
                    [
                        sys.executable, "-I", "-B", str(SRC_BIN / "fsx_fnos_ctl.py"),
                        "--home", h_dir, "--creds-dir", c_dir,
                        "--bot-script", str(SRC_BIN / "feishu_ws_bot.py"),
                        "--collector-script", str(SRC_BIN / "collector_and_guard.py"),
                        "--client-id", cid_val,
                        "--simulated-crontab-file", str(sim_cron),
                        "--crontab-lock-file", str(sim_lock),
                        "--cron-service", svc_val,
                        "--cron-op", "install",
                        "cron-apply-simulated",
                    ],
                    capture_output=True, text=True, timeout=10,
                )
                assert r.returncode == 0, (cid_val, svc_val, r.stderr, r.stdout)
                return json.loads(r.stdout)

            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
                futs = [ex.submit(_install_one, c, s) for c in cids for s in ("ws", "collector")]
                for f in futs:
                    self.assertTrue(f.result()["ok"])

            lines_after = sim_cron.read_text(encoding="utf-8").splitlines()
            self.assertIn("0 3 * * * /usr/local/bin/backup.sh", lines_after)
            # 2 header/user lines + 5*(1 ws + 2 collector) = 17 lines total (zero lost updates under flock!)
            self.assertEqual(len(lines_after), 17, lines_after)

            # Remove xr30_acct_1 ws & collector -> MUST NOT touch xr30_acct_10 (prefix collision guard!)
            h_rm, c_rm = _prep_ctl_dirs("xr30_acct_1")
            for svc_rm in ("ws", "collector"):
                r_rm = subprocess.run(
                    [
                        sys.executable, "-I", "-B", str(SRC_BIN / "fsx_fnos_ctl.py"),
                        "--home", h_rm, "--creds-dir", c_rm,
                        "--bot-script", str(SRC_BIN / "feishu_ws_bot.py"),
                        "--collector-script", str(SRC_BIN / "collector_and_guard.py"),
                        "--client-id", "xr30_acct_1",
                        "--simulated-crontab-file", str(sim_cron),
                        "--crontab-lock-file", str(sim_lock),
                        "--cron-service", svc_rm,
                        "--cron-op", "remove",
                        "cron-apply-simulated",
                    ],
                    capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(r_rm.returncode, 0, r_rm.stderr)

            lines_post_rm = sim_cron.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines_post_rm), 14, lines_post_rm)
            self.assertFalse(any(ln.endswith("# nsp-lg-ws:xr30_acct_1") for ln in lines_post_rm))
            self.assertFalse(any(ln.endswith("# nsp-lg-collector:xr30_acct_1") for ln in lines_post_rm))
            self.assertTrue(any(ln.endswith("# nsp-lg-ws:xr30_acct_10") for ln in lines_post_rm))
            self.assertTrue(any(ln.endswith("# nsp-lg-collector:xr30_acct_10") for ln in lines_post_rm))
            self.assertTrue(any(ln.endswith("# nsp-xr30-fsx-ws") for ln in lines_post_rm))
            self.assertTrue(any(ln.endswith("# nsp-xr30-fsx-collector") for ln in lines_post_rm))
            self.assertIn("0 3 * * * /usr/local/bin/backup.sh", lines_post_rm)

    def test_gate_12_zero_third_party_deps_and_clean_rollback_scope(self):
        stdlib_names = set(sys.stdlib_module_names)
        local_mods = {p.stem for p in SRC_BIN.glob("*.py")}
        optional_guarded = {"cryptography"}  # strictly optional fallback inside try/except in xr30_worker_crypto.py
        allowed = stdlib_names | local_mods | optional_guarded

        py_targets = list(SRC_BIN.glob("*.py")) + list(SRC_OUTER.glob("*.py"))
        for pyf in py_targets:
            tree = ast.parse(pyf.read_text(encoding="utf-8"), filename=str(pyf))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertIn(top, allowed, f"unexpected third-party import {top} in {pyf.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertIn(top, allowed, f"unexpected third-party import {top} in {pyf.name}")

        go_mod = (SRC_XR30 / "go.mod").read_text(encoding="utf-8")
        self.assertNotIn("require", go_mod)


class Stage1V21ReviewFixesTest(unittest.TestCase):
    """Targeted incremental tests for Codex review fixes A1, A2, and B1-B4 (without re-running unaffected gates)."""

    def test_fix_a1_shared_crontab_lock_and_read_failure_safety(self):
        import shlex

        with tempfile.TemporaryDirectory(dir="/tmp", prefix="nspv21_a1_") as td:
            root = pathlib.Path(td)

            def _prep(cid_val: str):
                h_d = root / f"home_{cid_val}"
                c_d = root / f"creds_{cid_val}"
                for d in (h_d, c_d):
                    d.mkdir(exist_ok=True)
                    os.chmod(d, 0o700)
                return str(h_d), str(c_d)

            def _run_ctl(cid_val: str, extra_args: list, expect_ok: bool = True):
                h_d, c_d = _prep(cid_val)
                r = subprocess.run(
                    [
                        sys.executable, "-I", "-B", str(SRC_BIN / "fsx_fnos_ctl.py"),
                        "--home", h_d, "--creds-dir", c_d,
                        "--bot-script", str(SRC_BIN / "feishu_ws_bot.py"),
                        "--collector-script", str(SRC_BIN / "collector_and_guard.py"),
                        "--client-id", cid_val,
                    ] + extra_args,
                    capture_output=True, text=True, timeout=10,
                )
                if expect_ok:
                    self.assertEqual(r.returncode, 0, (cid_val, extra_args, r.stderr, r.stdout))
                    return json.loads(r.stdout)
                self.assertNotEqual(r.returncode, 0, (cid_val, extra_args, r.stdout))
                return r.stderr

            # 1. Extract lock paths directly from formal cron-line & collector-cron-line commands for Tenant A & B
            lock_paths = set()
            for cid_v in ("xr30_acct_5201", "xr30_acct_5202"):
                h_v = os.path.realpath(str(root / f"home_{cid_v}"))
                for act in ("cron-line", "collector-cron-line"):
                    doc = _run_ctl(cid_v, [act])
                    self.assertNotIn(h_v, doc["crontab_lock"])
                    for cmd_key in ("safe_append_command", "safe_remove_command"):
                        toks = shlex.split(doc[cmd_key])
                        self.assertEqual(toks[0], "flock")
                        self.assertEqual(toks[1], "-x")
                        lock_paths.add(toks[2])
                        self.assertEqual(toks[2], doc["crontab_lock"])
                        # Must distinguish "no crontab for" from real read failures (no blind `|| true` wipe)
                        self.assertIn("no crontab for", doc[cmd_key])
            # Same OS account -> exactly ONE shared lock across both tenants and both services!
            self.assertEqual(len(lock_paths), 1, lock_paths)

            # 2. Simulated crontab: auto-derived shared lock (NO --crontab-lock-file passed!), create when absent,
            #    interleaved add/remove preserving sibling tenant & unrelated job
            sim_ct = root / "sim_crontab_shared"
            res_new = _run_ctl("xr30_acct_5201", [
                "--simulated-crontab-file", str(sim_ct), "--cron-service", "ws", "--cron-op", "install",
                "cron-apply-simulated",
            ])
            self.assertTrue(res_new["ok"])
            # Prepend an unrelated user job to verify preservation
            sim_ct.write_text("15 4 * * * /usr/local/bin/other.sh\n" + sim_ct.read_text(encoding="utf-8"), encoding="utf-8")

            res_b_ws = _run_ctl("xr30_acct_5202", [
                "--simulated-crontab-file", str(sim_ct), "--cron-service", "ws", "--cron-op", "install",
                "cron-apply-simulated",
            ])
            res_a_col = _run_ctl("xr30_acct_5201", [
                "--simulated-crontab-file", str(sim_ct), "--cron-service", "collector", "--cron-op", "install",
                "cron-apply-simulated",
            ])
            res_b_col = _run_ctl("xr30_acct_5202", [
                "--simulated-crontab-file", str(sim_ct), "--cron-service", "collector", "--cron-op", "install",
                "cron-apply-simulated",
            ])
            # All automatically converged on the exact same shared lock file
            self.assertEqual(
                {res_new["crontab_lock_file"], res_b_ws["crontab_lock_file"], res_a_col["crontab_lock_file"], res_b_col["crontab_lock_file"]},
                {res_new["crontab_lock_file"]},
            )
            # Remove A ws + A collector -> B ws/collector & unrelated job remain untouched
            _run_ctl("xr30_acct_5201", [
                "--simulated-crontab-file", str(sim_ct), "--cron-service", "ws", "--cron-op", "remove",
                "cron-apply-simulated",
            ])
            _run_ctl("xr30_acct_5201", [
                "--simulated-crontab-file", str(sim_ct), "--cron-service", "collector", "--cron-op", "remove",
                "cron-apply-simulated",
            ])
            lns = sim_ct.read_text(encoding="utf-8").splitlines()
            self.assertIn("15 4 * * * /usr/local/bin/other.sh", lns)
            self.assertFalse(any(ln.endswith("# nsp-lg-ws:xr30_acct_5201") for ln in lns))
            self.assertFalse(any(ln.endswith("# nsp-lg-collector:xr30_acct_5201") for ln in lns))
            self.assertTrue(any(ln.endswith("# nsp-lg-ws:xr30_acct_5202") for ln in lns))
            self.assertTrue(any(ln.endswith("# nsp-lg-collector:xr30_acct_5202") for ln in lns))

            # 3. Read failure safety: invalid UTF-8 bytes OR unreadable mode 0o000 -> abort without modifying file!
            bad_bytes = b"0 2 * * * /keep-me\n\xff\xfe\xfd\n"
            sim_ct.write_bytes(bad_bytes)
            err_utf8 = _run_ctl("xr30_acct_5201", [
                "--simulated-crontab-file", str(sim_ct), "--cron-service", "ws", "--cron-op", "install",
                "cron-apply-simulated",
            ], expect_ok=False)
            self.assertIn("simulated_crontab_read_failed", err_utf8)
            self.assertEqual(sim_ct.read_bytes(), bad_bytes)

            good_bytes = b"0 2 * * * /keep-me-unreadable\n"
            sim_ct.write_bytes(good_bytes)
            os.chmod(sim_ct, 0o000)
            try:
                err_perm = _run_ctl("xr30_acct_5201", [
                    "--simulated-crontab-file", str(sim_ct), "--cron-service", "ws", "--cron-op", "install",
                    "cron-apply-simulated",
                ], expect_ok=False)
                self.assertIn("simulated_crontab_read_failed", err_perm)
            finally:
                os.chmod(sim_ct, 0o600)
            self.assertEqual(sim_ct.read_bytes(), good_bytes)

    def test_fix_a1_shell_command_filter_and_readback_guards(self):
        """Executes the exact inner `sh -c` script produced by `cron-line` / `collector-cron-line`
        against temp files + shell stub functions ONLY (NEVER invokes host crontab)."""
        import shlex

        with tempfile.TemporaryDirectory(dir="/tmp", prefix="nspv21_a1sh_") as td:
            root = pathlib.Path(td)
            h_d = root / "home_xr30_acct_5201"
            c_d = root / "creds_xr30_acct_5201"
            for d in (h_d, c_d):
                d.mkdir(mode=0o700)

            def _get_cmd_doc(action: str) -> dict:
                r = subprocess.run(
                    [
                        sys.executable, "-I", "-B", str(SRC_BIN / "fsx_fnos_ctl.py"),
                        "--home", str(h_d), "--creds-dir", str(c_d),
                        "--bot-script", str(SRC_BIN / "feishu_ws_bot.py"),
                        "--collector-script", str(SRC_BIN / "collector_and_guard.py"),
                        "--client-id", "xr30_acct_5201",
                        action,
                    ],
                    capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(r.returncode, 0, (action, r.stderr, r.stdout))
                return json.loads(r.stdout)

            ws_doc = _get_cmd_doc("cron-line")
            col_doc = _get_cmd_doc("collector-cron-line")

            def _extract_inner(shell_cmd: str) -> str:
                toks = shlex.split(shell_cmd)
                self.assertEqual(toks[:2], ["flock", "-x"])
                self.assertEqual(toks[3:5], ["sh", "-c"])
                return toks[5]

            def _run_inner_with_stubs(inner_script: str, ct_file: pathlib.Path, mode: str = "normal"):
                wrote_flag = root / f"wrote_{secrets.token_hex(4)}"
                read_cnt = root / f"rcnt_{secrets.token_hex(4)}"
                read_cnt.write_text("0", encoding="utf-8")
                q_ct = shlex.quote(str(ct_file))
                q_wf = shlex.quote(str(wrote_flag))
                q_rc = shlex.quote(str(read_cnt))

                crontab_stub = (
                    "crontab() {\n"
                    '  if [ "${1:-}" = "-l" ]; then\n'
                    f'    n=$(cat {q_rc}); n=$((n + 1)); printf "%s" "$n" > {q_rc}\n'
                )
                if mode == "readback_fail":
                    crontab_stub += (
                        '    if [ "$n" -ge 2 ]; then\n'
                        '      echo "crontab: spool I/O error" >&2\n'
                        '      return 1\n'
                        '    fi\n'
                    )
                elif mode == "readback_partial_one_line":
                    crontab_stub += (
                        '    if [ "$n" -ge 2 ]; then\n'
                        f'      head -n 1 {q_ct}\n'
                        '      return 0\n'
                        '    fi\n'
                    )
                crontab_stub += (
                    f'    if [ ! -e {q_ct} ]; then\n'
                    '      echo "no crontab for testuser" >&2\n'
                    '      return 1\n'
                    '    fi\n'
                    f'    cat {q_ct}\n'
                    '    return 0\n'
                    '  elif [ "${1:-}" = "-" ]; then\n'
                    f'    : > {q_wf}\n'
                    f'    cat > {q_ct}\n'
                    '    return 0\n'
                    '  fi\n'
                    '  return 2\n'
                    '}\n'
                )

                grep_stub = ""
                if mode == "filter_rc2":
                    grep_stub = (
                        "grep() {\n"
                        '  if [ "${1:-}" = "-Ev" ]; then\n'
                        '    echo "grep: simulated filter failure" >&2\n'
                        '    return 2\n'
                        '  fi\n'
                        '  command grep "$@"\n'
                        '}\n'
                    )

                full_sh = crontab_stub + grep_stub + inner_script + "\n"
                r = subprocess.run(["/bin/sh", "-c", full_sh], capture_output=True, text=True, timeout=10)
                return r.returncode, r.stdout, r.stderr, wrote_flag.exists()

            # 1. Normal control: filter result is empty (rc=1 from grep -Ev) -> collector 2-line install succeeds
            ct1 = root / "ct_empty_filter"
            ct1.write_text("0 1 * * * /old-job # nsp-lg-collector:xr30_acct_5201\n", encoding="utf-8")
            rc1, _, err1, w1 = _run_inner_with_stubs(_extract_inner(col_doc["safe_append_command"]), ct1, mode="normal")
            self.assertEqual(rc1, 0, err1)
            self.assertTrue(w1)
            lns1 = ct1.read_text(encoding="utf-8").splitlines()
            self.assertEqual(lns1, [col_doc["cron_entry_reboot"], col_doc["cron_entry_watchdog"]])

            # 2. Normal control: unrelated job (even without trailing newline) preserved across ws install & remove
            ct2 = root / "ct_normal_ws"
            ct2.write_text("0 3 * * * /usr/local/bin/unrelated.sh", encoding="utf-8")
            rc2a, _, err2a, _ = _run_inner_with_stubs(_extract_inner(ws_doc["safe_append_command"]), ct2, mode="normal")
            self.assertEqual(rc2a, 0, err2a)
            self.assertEqual(
                ct2.read_text(encoding="utf-8").splitlines(),
                ["0 3 * * * /usr/local/bin/unrelated.sh", ws_doc["cron_entry"]],
            )
            rc2r, _, err2r, _ = _run_inner_with_stubs(_extract_inner(ws_doc["safe_remove_command"]), ct2, mode="normal")
            self.assertEqual(rc2r, 0, err2r)
            self.assertEqual(ct2.read_text(encoding="utf-8").splitlines(), ["0 3 * * * /usr/local/bin/unrelated.sh"])

            # 3. Counterexample 1: filter `grep -Ev` returns rc=2 -> MUST abort without calling `crontab -`, file unchanged
            ct3 = root / "ct_filter_rc2"
            orig3 = b"0 3 * * * /usr/local/bin/keep-unrelated.sh\n"
            ct3.write_bytes(orig3)
            rc3, _, _, w3 = _run_inner_with_stubs(_extract_inner(ws_doc["safe_append_command"]), ct3, mode="filter_rc2")
            self.assertEqual(rc3, 2)
            self.assertFalse(w3, "crontab - must NOT be invoked when grep -Ev fails with rc=2")
            self.assertEqual(ct3.read_bytes(), orig3)

            # 4. Counterexample 2: remove succeeds writing, then readback `crontab -l` fails -> MUST return non-zero
            ct4 = root / "ct_readback_fail"
            ct4.write_text(f"0 3 * * * /keep.sh\n{ws_doc['cron_entry']}\n", encoding="utf-8")
            rc4, _, _, w4 = _run_inner_with_stubs(_extract_inner(ws_doc["safe_remove_command"]), ct4, mode="readback_fail")
            self.assertNotEqual(rc4, 0, "remove command must fail when readback crontab -l fails")
            self.assertTrue(w4)

            # 5. Counterexample 3: collector 2-line install, readback returns only 1 of 2 lines -> MUST return non-zero
            ct5 = root / "ct_partial_readback"
            ct5.write_text("0 3 * * * /keep.sh\n", encoding="utf-8")
            rc5, _, _, w5 = _run_inner_with_stubs(
                _extract_inner(col_doc["safe_append_command"]), ct5, mode="readback_partial_one_line"
            )
            self.assertNotEqual(rc5, 0, "collector install must fail when readback drops one of the two lines")
            self.assertTrue(w5)

    def test_fix_a2_generation_rollout_split_brain_rejected(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="nspv21_a2_") as td:
            root = pathlib.Path(td)
            t_a = _build_synthetic_tenant(
                root, cid="xr30_acct_5201", account_id=5201,
                delivery_id="11111111-2222-4333-8444-555555555555", generation=1,
                device_id="aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                auth_mode=wc.AUTH_MODE_V21, transport="gateway_unix_socket", key_version=1,
            )
            t_b = _build_synthetic_tenant(
                root, cid="xr30_acct_5202", account_id=5202,
                delivery_id="22222222-2222-4333-8444-555555555555", generation=1,
                device_id="cccccccc-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                auth_mode=wc.AUTH_MODE_V21, transport="gateway_unix_socket", key_version=1,
            )
            # Pre-derive gen 2 keys for Tenant A (same device & key_version=1, generation=2)
            gen2_keys = wc.derive_worker_keys_v21(
                local_private_key=t_a["dev_priv"], peer_public_key=t_a["fnos_pub"],
                local_role="device", env="offline_test", receiver_id="fnos-test-01",
                account_id=5201, delivery_id=t_a["delivery_id"], generation=2,
                device_id=t_a["device_id"], client_id=t_a["cid"], key_version=1,
                expected_local_public_key=t_a["dev_pub"],
            )
            gw_port = _pick_free_loopback_port()
            routes_path = _make_gateway_routes(root, [t_a, t_b], gw_port)

            p_a = _start_tenant_receiver(t_a)
            p_b = _start_tenant_receiver(t_b)
            p_gw = _start_gateway(routes_path, gw_port)
            try:
                def _poll(tenant_d, gen_v, k_req_v):
                    b = json.dumps({
                        "client_id": tenant_d["cid"],
                        "device_id": tenant_d["device_id"],
                        "order_scope": {
                            "account_id": tenant_d["account_id"],
                            "delivery_id": tenant_d["delivery_id"],
                            "generation": gen_v,
                        },
                    }).encode("utf-8")
                    return _signed_worker_post(
                        "127.0.0.1", gw_port, "/v1/xr30-speedtest/poll", b,
                        client_id=tenant_d["cid"], device_id=tenant_d["device_id"],
                        k_req=k_req_v, key_version=1,
                    )

                def _set_route_gen(gen_v):
                    t_a["generation"] = gen_v
                    _make_gateway_routes(root, [t_a, t_b], gw_port)

                def _set_receiver_a_gen(gen_v):
                    nonlocal p_a
                    _stop_proc(p_a)
                    p_a = None
                    cfg_d = json.loads(pathlib.Path(t_a["cfg_path"]).read_text(encoding="utf-8"))
                    cfg_d["vip_customers"][t_a["cid"]]["order_scope"]["generation"] = gen_v
                    _write_private_json(pathlib.Path(t_a["cfg_path"]), cfg_d)
                    p_a = _start_tenant_receiver(t_a)

                # Case 1: Gateway upgraded to gen 2 FIRST, Receiver A still on gen 1
                _set_route_gen(2)
                c_old1, _, r_old1, _, _ = _poll(t_a, 1, t_a["k_req"])
                self.assertEqual(c_old1, 403, r_old1)
                self.assertIn(b"order_scope_mismatch", r_old1)
                c_new1, _, _, _, _ = _poll(t_a, 2, gen2_keys["k_req"])
                self.assertEqual(c_new1, 401)  # receiver is still gen 1 -> hmac_mismatch
                c_sib1, _, _, _, _ = _poll(t_b, 1, t_b["k_req"])
                self.assertEqual(c_sib1, 200)  # sibling Tenant B unaffected

                # Case 2: Receiver A upgraded to gen 2 FIRST, Gateway still on gen 1
                _set_route_gen(1)
                _set_receiver_a_gen(2)
                c_old2, _, _, _, _ = _poll(t_a, 1, t_a["k_req"])
                self.assertEqual(c_old2, 401)  # receiver is gen 2 -> rejects gen 1
                c_new2, _, r_new2, _, _ = _poll(t_a, 2, gen2_keys["k_req"])
                self.assertEqual(c_new2, 403, r_new2)
                self.assertIn(b"order_scope_mismatch", r_new2)
                c_sib2, _, _, _, _ = _poll(t_b, 1, t_b["k_req"])
                self.assertEqual(c_sib2, 200)

                # Case 3: Both Gateway and Receiver A on gen 2 -> gen 2 works, gen 1 rejected, sibling unaffected
                _set_route_gen(2)
                c_ok, h_ok, rb_ok, _, nc_ok = _poll(t_a, 2, gen2_keys["k_req"])
                self.assertEqual(c_ok, 200, rb_ok)
                exp_sig = wc.compute_response_sig(
                    gen2_keys["k_resp"], "/v1/xr30-speedtest/poll", nc_ok, c_ok,
                    h_ok["x-nsp-worker-resp-ts"], t_a["cid"], t_a["device_id"], 2, 1, rb_ok,
                )
                self.assertTrue(hmac.compare_digest(h_ok["x-nsp-worker-resp-sig"], exp_sig))
                c_old3, _, _, _, _ = _poll(t_a, 1, t_a["k_req"])
                self.assertEqual(c_old3, 403)
                c_sib3, _, _, _, _ = _poll(t_b, 1, t_b["k_req"])
                self.assertEqual(c_sib3, 200)
            finally:
                _stop_proc(p_gw)
                _stop_proc(p_a)
                _stop_proc(p_b)

    def test_fix_b1_opencode_single_tenant_negative_cases(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="nspv21_b1_") as td:
            root = pathlib.Path(td)
            t_a = _build_synthetic_tenant(
                root, cid="xr30_acct_5201", account_id=5201,
                delivery_id="11111111-2222-4333-8444-555555555555", generation=1,
                device_id="aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                auth_mode=wc.AUTH_MODE_V21, transport="gateway_unix_socket",
            )
            oc_home = root / "oc_home"
            oc_home.mkdir(mode=0o700)
            oc_bin = root / "fake_opencode"
            _write_private_file(oc_bin, "#!/bin/sh\necho 2.4.3\n", mode=0o700)
            ws_real = os.path.realpath(str(t_a["ws_dir"]))
            oc_home_real = os.path.realpath(str(oc_home))
            perms_exact_3 = [
                {"action": "*", "resource": "*", "effect": "deny"},
                {"action": "read", "resource": os.path.join(ws_real, "sanitized_status.json"), "effect": "allow"},
                {"action": "read", "resource": os.path.join(ws_real, "sanitized_sessions.json"), "effect": "allow"},
                {"action": "read", "resource": os.path.join(ws_real, "latest_blackbox_detail.txt"), "effect": "allow"},
            ]
            oc_cfg_path = t_a["ws_dir"] / "opencode.json"
            _write_private_json(oc_cfg_path, {"model": fwb.ALLOWED_SAMPLE_OPENCODE_MODEL, "permissions": perms_exact_3})
            oc_sha = hashlib.sha256(oc_cfg_path.read_bytes()).hexdigest()

            base_cfg = json.loads(json.dumps(t_a["cfg_doc"]))
            base_cfg["feishu_app"].update({
                "allow_local_opencode_subscription": True,
                "opencode_model": fwb.ALLOWED_SAMPLE_OPENCODE_MODEL,
                "opencode_bin": str(oc_bin),
                "opencode_home": str(oc_home),
                "opencode_private_server_mode": True,
                "opencode_v243_effective_proof": {
                    "verified": True,
                    "overage_off_confirmed": True,
                    "verification_source": sorted(fwb.SAMPLE_OPENCODE_VALID_PROOF_SOURCES)[0],
                    "opencode_version": fwb.ALLOWED_SAMPLE_OPENCODE_EXACT_VERSION,
                    "workspace_real_path": ws_real,
                    "workspace_opencode_sha256": oc_sha,
                    "opencode_home": oc_home_real,
                    "effective_permissions_tail": perms_exact_3,
                },
            })
            base_cfg["vip_customers"]["xr30_acct_5201"]["allow_local_opencode_subscription"] = True

            old_vip_root = fwb.VIP_ROOT
            fwb.VIP_ROOT = str(t_a["vip_root"])
            try:
                # Negative 1: Zero enabled tenants
                cfg_zero = json.loads(json.dumps(base_cfg))
                cfg_zero["vip_customers"]["xr30_acct_5201"]["enabled"] = False
                ok0, miss0, _ = fwb.verify_sample_local_opencode_subscription(
                    cfg_zero, cfg_zero["vip_customers"]["xr30_acct_5201"], str(t_a["ws_dir"]), platform_name="linux"
                )
                self.assertFalse(ok0)
                self.assertIn("opencode_private_server_mode_tenant_workspace_mismatch", miss0)

                # Negative 2: Two enabled tenants simultaneously
                cfg_two = json.loads(json.dumps(base_cfg))
                cfg_two["vip_customers"]["xr30_acct_5202"] = json.loads(
                    json.dumps(cfg_two["vip_customers"]["xr30_acct_5201"])
                )
                cfg_two["vip_customers"]["xr30_acct_5202"]["client_id"] = "xr30_acct_5202"
                ok2, miss2, _ = fwb.verify_sample_local_opencode_subscription(
                    cfg_two, cfg_two["vip_customers"]["xr30_acct_5201"], str(t_a["ws_dir"]), platform_name="linux"
                )
                self.assertFalse(ok2)
                self.assertIn("opencode_private_server_mode_tenant_workspace_mismatch", miss2)

                # Negative 3: Dict key != client_id
                cfg_mis = json.loads(json.dumps(base_cfg))
                cfg_mis["vip_customers"]["xr30_acct_5201"]["client_id"] = "xr30_acct_9999"
                ok_m, miss_m, _ = fwb.verify_sample_local_opencode_subscription(
                    cfg_mis, cfg_mis["vip_customers"]["xr30_acct_5201"], str(t_a["ws_dir"]), platform_name="linux"
                )
                self.assertFalse(ok_m)
                self.assertIn("opencode_private_server_mode_tenant_workspace_mismatch", miss_m)

                # Positive control: exact single valid tenant still passes
                ok_p, miss_p, _ = fwb.verify_sample_local_opencode_subscription(
                    base_cfg, base_cfg["vip_customers"]["xr30_acct_5201"], str(t_a["ws_dir"]), platform_name="linux"
                )
                self.assertTrue(ok_p, miss_p)
            finally:
                fwb.VIP_ROOT = old_vip_root

    def test_fix_b2_corrupt_nonce_cache_fail_closed_preserves_file(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="nspv21_b2_") as td:
            ns_dir = pathlib.Path(td) / "nonce_state"
            ns_dir.mkdir(mode=0o700)
            store = wc.PartitionedNonceStore(str(ns_dir), ttl_sec=120.0, max_per_partition=64)
            now_t = time.time()
            dev_a = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
            dev_b = "cccccccc-bbbb-4ccc-8ddd-eeeeeeeeeeee"
            n1 = "aa" * 16

            ok1, why1 = store.check_and_record(
                client_id="xr30_acct_5201", device_id=dev_a, generation=1, key_version=1, nonce=n1, now_ep=now_t
            )
            self.assertTrue(ok1, why1)

            _, part_a_path, _ = store._partition_paths("xr30_acct_5201", dev_a, 1, 1)
            for corrupt_payload in (b"{}", b"{bad-json", b""):
                _write_private_file(pathlib.Path(part_a_path), corrupt_payload, mode=0o600)
                ok_rep, why_rep = store.check_and_record(
                    client_id="xr30_acct_5201", device_id=dev_a, generation=1, key_version=1, nonce=n1, now_ep=now_t
                )
                self.assertFalse(ok_rep)
                self.assertEqual(why_rep, "nonce_store_corrupt")
                # Corrupt file MUST remain untouched (not silently overwritten)
                self.assertEqual(pathlib.Path(part_a_path).read_bytes(), corrupt_payload)

            # Sibling Tenant B partition remains completely unaffected
            ok_b1, why_b1 = store.check_and_record(
                client_id="xr30_acct_5202", device_id=dev_b, generation=1, key_version=1, nonce="bb" * 16, now_ep=now_t
            )
            self.assertTrue(ok_b1, why_b1)
            ok_b2, why_b2 = store.check_and_record(
                client_id="xr30_acct_5202", device_id=dev_b, generation=1, key_version=1, nonce="bb" * 16, now_ep=now_t
            )
            self.assertFalse(ok_b2)
            self.assertEqual(why_b2, "nonce_replayed")

    def test_fix_b3_raw_32byte_keys_with_whitespace_boundaries(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="nspv21_b3_") as td:
            root = pathlib.Path(td)
            kdir = root / "keys"
            kdir.mkdir(mode=0o700)

            # Synthetic 32-byte raw keys starting/ending with tab/newline/CR/space (never printed)
            raw_keys = [
                b"\x09" + bytes(range(1, 31)) + b"\x20",
                b"\x0a" + bytes(range(2, 32)) + b"\x0d",
                b"\x20" + bytes(range(3, 33)) + b"\x09",
            ]
            for idx, rk in enumerate(raw_keys):
                self.assertEqual(len(rk), 32)
                p_bin = pathlib.Path(_write_private_file(kdir / f"raw_{idx}.key", rk, mode=0o600))
                got_wc = wc.read_strict_0600_key_file(str(p_bin), min_bytes=32, max_bytes=256, label="test_raw")
                self.assertEqual(len(got_wc), 32)
                self.assertTrue(hmac.compare_digest(got_wc, rk))
                got_bot = fwb._read_worker_hmac_secret_strict(str(p_bin))
                self.assertEqual(len(got_bot), 32)
                self.assertTrue(hmac.compare_digest(got_bot, rk))

            # Text formats (Base64 + newline, 64-hex + newline) still work seamlessly
            dev_priv, dev_pub = wc.x25519_generate_keypair()
            fnos_raw = raw_keys[0]
            fnos_pub = wc.x25519_public_from_private(fnos_raw)
            p_b64 = _write_private_file(kdir / "fnos_b64.key", wc.encode_x25519_b64(fnos_raw) + "\n", mode=0o600)
            p_hex = _write_private_file(kdir / "fnos_hex.key", fnos_raw.hex() + "\n", mode=0o600)
            p_raw = _write_private_file(kdir / "fnos_raw.key", fnos_raw, mode=0o600)

            derived_results = []
            for kp in (p_raw, p_b64, p_hex):
                loaded = wc.read_strict_0600_key_file(kp, min_bytes=32, max_bytes=256, label="fnos_priv")
                inp = loaded if len(loaded) == 32 else loaded.decode("ascii")
                d = wc.derive_worker_keys_v21(
                    local_private_key=inp, peer_public_key=dev_pub, local_role="fnos",
                    env="offline_test", receiver_id="fnos-test-01",
                    account_id=5201, delivery_id="11111111-2222-4333-8444-555555555555",
                    generation=1, device_id="aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                    client_id="xr30_acct_5201", key_version=1, expected_local_public_key=fnos_pub,
                )
                derived_results.append((d["k_req"], d["k_resp"]))
            self.assertEqual(derived_results[0], derived_results[1])
            self.assertEqual(derived_results[0], derived_results[2])

            # Listener config accepts raw 32-byte fnos_worker_priv AND raw 32-byte gateway_proof_secret
            t_a = _build_synthetic_tenant(
                root, cid="xr30_acct_5201", account_id=5201,
                delivery_id="11111111-2222-4333-8444-555555555555", generation=1,
                device_id="aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                auth_mode=wc.AUTH_MODE_V21, transport="gateway_unix_socket", key_version=1,
            )
            p_gw_raw = _write_private_file(t_a["creds"] / "gw_raw.secret", raw_keys[2], mode=0o600)
            cfg_b3 = json.loads(json.dumps(t_a["cfg_doc"]))
            cfg_b3["feishu_app"]["delegated_speedtest_fnos_worker_private_key_file"] = p_raw
            cfg_b3["feishu_app"]["delegated_speedtest_fnos_worker_public_key"] = wc.encode_x25519_b64(fnos_pub)
            cfg_b3["feishu_app"]["delegated_speedtest_device_worker_public_key"] = wc.encode_x25519_b64(dev_pub)
            cfg_b3["feishu_app"]["delegated_speedtest_gateway_proof_secret_file"] = p_gw_raw
            os.environ["LIVE_GUARDIAN_ALLOW_OFFLINE_LOOPBACK_WORKER_TEST"] = "1"
            try:
                ok_l, why_l, wcfg_l = fwb._validate_delegated_speedtest_worker_listener_config(cfg_b3)
            finally:
                os.environ.pop("LIVE_GUARDIAN_ALLOW_OFFLINE_LOOPBACK_WORKER_TEST", None)
            self.assertTrue(ok_l, why_l)
            self.assertEqual((wcfg_l["k_req"], wcfg_l["k_resp"]), derived_results[0])

    def test_fix_b4_duplicate_gateway_secret_and_worker_ext_headers(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="nspv21_b4_") as td:
            root = pathlib.Path(td)
            t_a = _build_synthetic_tenant(
                root, cid="xr30_acct_5201", account_id=5201,
                delivery_id="11111111-2222-4333-8444-555555555555", generation=1,
                device_id="aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                auth_mode=wc.AUTH_MODE_V21, transport="gateway_unix_socket", key_version=1,
            )
            t_b = _build_synthetic_tenant(
                root, cid="xr30_acct_5202", account_id=5202,
                delivery_id="22222222-2222-4333-8444-555555555555", generation=1,
                device_id="cccccccc-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                auth_mode=wc.AUTH_MODE_V21, transport="gateway_unix_socket", key_version=1,
            )
            # 1. Two DIFFERENT files with the SAME gateway secret value MUST be rejected
            dup_secret_b = _write_private_file(
                t_b["creds"] / "dup_gateway_proof.secret",
                t_a["gw_secret_bytes"].decode("ascii") + "\n",
                mode=0o600,
            )
            t_b_dup = dict(t_b, gw_secret_file=dup_secret_b)
            gw_port = _pick_free_loopback_port()
            bad_routes_path = _make_gateway_routes(root, [t_a, t_b_dup], gw_port)
            with self.assertRaises(ValueError) as ctx_dup:
                wd.load_validated_routes(bad_routes_path, allow_offline_loopback_test=True)
            self.assertIn("route_duplicate_gateway_proof_secret", str(ctx_dup.exception))

            # 2. Duplicate unenumerated X-NSP-Worker-* extension header (case-insensitive) rejected by gateway & receiver
            t_leg = _build_synthetic_tenant(
                root, cid="xr30-fsx", account_id=1001,
                delivery_id="99999999-2222-4333-8444-555555555555", generation=1,
                device_id="bbbbbbbb-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                auth_mode=wc.AUTH_MODE_LEGACY, transport="gateway_unix_socket",
            )
            good_routes_path = _make_gateway_routes(root, [t_a, t_leg], gw_port)
            p_a = _start_tenant_receiver(t_a)
            p_leg = _start_tenant_receiver(t_leg)
            p_gw = _start_gateway(good_routes_path, gw_port)
            try:
                body_a = json.dumps({
                    "client_id": t_a["cid"], "device_id": t_a["device_id"],
                    "order_scope": {"account_id": 5201, "delivery_id": t_a["delivery_id"], "generation": 1},
                }).encode("utf-8")
                c_gw, _, r_gw, _, _ = _signed_worker_post(
                    "127.0.0.1", gw_port, "/v1/xr30-speedtest/poll", body_a,
                    client_id=t_a["cid"], device_id=t_a["device_id"], k_req=t_a["k_req"], key_version=1,
                    extra_headers=["X-NSP-Worker-Ext: one", "x-nsp-worker-ext: two"],
                )
                self.assertEqual(c_gw, 400)
                self.assertIn(b"duplicate_header_forbidden", r_gw)

                # Receiver UDS directly also rejects duplicate unenumerated X-NSP-Worker-* header
                c_uds, _, r_uds, _, _ = _signed_worker_post(
                    t_a["sock_path"], None, "/v1/xr30-speedtest/poll", body_a,
                    client_id=t_a["cid"], device_id=t_a["device_id"], k_req=t_a["k_req"], key_version=1,
                    extra_headers=["X-NSP-Worker-Custom: a", "X-Nsp-Worker-Custom: b"],
                )
                self.assertEqual(c_uds, 400)
                self.assertIn(b"duplicate_header_forbidden", r_uds)

                # Legacy xr30-fsx normal request remains compatible
                body_leg = json.dumps({
                    "client_id": t_leg["cid"], "device_id": t_leg["device_id"],
                    "order_scope": {"account_id": 1001, "delivery_id": t_leg["delivery_id"], "generation": 1},
                }).encode("utf-8")
                c_leg, _, _, _, _ = _signed_worker_post(
                    "127.0.0.1", gw_port, "/v1/xr30-speedtest/poll", body_leg,
                    client_id=t_leg["cid"], device_id=t_leg["device_id"], k_req=t_leg["k_req"], key_version=0,
                )
                self.assertEqual(c_leg, 200)
            finally:
                _stop_proc(p_gw)
                _stop_proc(p_a)
                _stop_proc(p_leg)


if __name__ == "__main__":
    unittest.main(verbosity=2)
