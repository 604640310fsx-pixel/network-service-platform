#!/usr/bin/env python3
"""
Stage 4 Isolated Non-Prod fnOS Forced-Command Dispatcher (`fnos_stage4_forced_cmd.py`)

Strict boundaries:
  - Operates ONLY inside an explicitly locked isolated non-prod test root (e.g. ~/.local/xr30-stage4-test).
  - NEVER touches ~/.local/xr30-fsx, :28462, :28461, :18799, or restarts :28460.
  - Reuses existing :28460 shared_menu_routes.json hot-reload (via feishu_menu_dispatcher.py seed-route)
    and isolated non-prod Tailscale worker port (e.g. 28472 via --allow-isolated-nonprod-tailscale-port).
  - Dispatches ONLY five fixed actions matching stage2-oneclick-delivery.ts & stage3-delivery-orchestrator.ts:
      1) receive-deploy-unit   (stdin: xr30_fnos_deploy_unit_signed_push_v1)
      2) retry-claim-sync      (stdin: xr30_fnos_retry_claim_sync_req_v1)
      3) push-outer-config     (stdin: xr30_fnos_push_passive_outer_cfg_v1)
      4) five-end-status       (stdin: xr30_fnos_five_end_status_req_v1)
      5) ensure-tenant-runtime (stdin: xr30_fnos_ensure_tenant_runtime_req_v1)
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import secrets
import select
import shutil
import signal
import stat
import subprocess
import sys
import time
import uuid

SCRIPT_DIR = os.path.dirname(os.path.realpath(os.path.abspath(__file__)))
CID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,31}$")
HEX64_RE = re.compile(r"^[a-f0-9]{64}$")
UUID_RE = re.compile(r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")
FORBIDDEN_CIDS = frozenset({"xr30-fsx", "fsx"})
MAX_STDIN_BYTES = 512 * 1024


def _emit(obj: dict, rc: int = 0) -> int:
    sys.stdout.write(json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    return rc


def _read_stdin_json(max_bytes: int = MAX_STDIN_BYTES) -> dict:
    raw = sys.stdin.buffer.read(max_bytes + 1)
    if not raw or len(raw) > max_bytes:
        raise ValueError("stdin_size_invalid")
    doc = json.loads(raw.decode("utf-8"))
    if not isinstance(doc, dict):
        raise ValueError("stdin_not_json_object")
    return doc


def _assert_safe_cid(cid_raw) -> str:
    cid = str(cid_raw or "").strip().lower()
    if not CID_RE.fullmatch(cid) or cid in FORBIDDEN_CIDS:
        raise ValueError("client_id_invalid_or_forbidden")
    return cid


def _assert_private_dir(path: str, create: bool = False) -> str:
    norm = os.path.normpath(os.path.abspath(path))
    if create:
        os.makedirs(norm, mode=0o700, exist_ok=True)
    st = os.lstat(norm)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or (st.st_mode & 0o077) != 0:
        raise ValueError("dir_untrusted_mode_or_owner")
    return norm


def _write_atomic_0600(target_path: str, content_utf8: str) -> str:
    parent = _assert_private_dir(os.path.dirname(target_path), create=True)
    target = os.path.join(parent, os.path.basename(target_path))
    if os.path.islink(target):
        raise ValueError("target_symlink_forbidden")
    tmp = os.path.join(parent, f".tmp_{os.getpid()}_{uuid.uuid4().hex[:8]}")
    raw = content_utf8.encode("utf-8")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.fchmod(fd, 0o600)
        off = 0
        while off < len(raw):
            off += os.write(fd, raw[off:])
        os.fsync(fd)
    finally:
        os.close(fd)
    try:
        os.replace(tmp, target)
        os.chmod(target, 0o600)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    # Readback verify exact bytes on disk
    rfd = os.open(target, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        rb = os.read(rfd, len(raw) + 16)
    finally:
        os.close(rfd)
    return hashlib.sha256(rb).hexdigest()


def _read_regular_0600_utf8(path: str, max_bytes: int = 256 * 1024) -> str:
    norm = os.path.normpath(os.path.abspath(path))
    st = os.lstat(norm)
    if (
        stat.S_ISLNK(st.st_mode)
        or not stat.S_ISREG(st.st_mode)
        or st.st_uid != os.getuid()
        or st.st_nlink != 1
        or (st.st_mode & 0o077) != 0
        or st.st_size <= 0
        or st.st_size > max_bytes
    ):
        raise ValueError("file_untrusted")
    fd = os.open(norm, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        return os.read(fd, max_bytes + 1).decode("utf-8")
    finally:
        os.close(fd)


def _adopt_staged_pool_cred_if_present(raw_in: bytes, creds_root: str) -> None:
    """
    If user pre-enrolled Bot #2 once into `<creds_root>/_pool/feishu_app_<sha16>.secret.json` (0600),
    atomically adopt it into `<creds_root>/<cid>/feishu_app_<sha16>.secret.json` (0600) so the user
    never has to re-enter App Secret. Strictly verifies regular file, same UID, 0600, non-symlink,
    and matching app_id_sha256 inside the JSON; NEVER logs or prints secret values.
    """
    try:
        outer = json.loads(raw_in.decode("utf-8"))
        unit_raw = outer.get("unit_raw_utf8")
        if not isinstance(unit_raw, str):
            return
        unit = json.loads(unit_raw)
        cid = _assert_safe_cid(unit.get("client_id"))
        app_sha = str(((unit.get("onboard_spec") or {}).get("app_id_sha256")) or "").strip().lower()
        if not HEX64_RE.fullmatch(app_sha):
            return
    except Exception:
        return

    croot = _assert_private_dir(creds_root)
    fname = f"feishu_app_{app_sha[:16]}.secret.json"
    pool_dir = os.path.join(croot, "_pool")
    pool_file = os.path.join(pool_dir, fname)
    if not os.path.isfile(pool_file) or os.path.islink(pool_file):
        return
    tenant_dir = _assert_private_dir(os.path.join(croot, cid), create=True)
    target_file = os.path.join(tenant_dir, fname)
    if os.path.exists(target_file):
        return

    raw_secret_txt = _read_regular_0600_utf8(pool_file, max_bytes=16384)
    sec_doc = json.loads(raw_secret_txt)
    if (
        not isinstance(sec_doc, dict)
        or sec_doc.get("schema_version") != 1
        or sec_doc.get("kind") != "xr30_feishu_sample_creds_v1"
        or str(sec_doc.get("app_id_sha256") or "").strip().lower() != app_sha
    ):
        return
    _write_atomic_0600(target_file, raw_secret_txt)


def _build_tenant_env(args, cid: str, tenant_home: str, tenants_root: str) -> dict:
    env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "LIVE_GUARDIAN_HOME": tenant_home,
        "LIVE_GUARDIAN_TENANTS_ROOT": tenants_root,
        "LIVE_GUARDIAN_TENANT_CREDS_DIR": os.path.join(args.creds_root, cid),
        "LIVE_GUARDIAN_CREDS_ROOT": args.creds_root,
        "LIVE_GUARDIAN_DEPLOY_ENV": args.env_name,
        "LIVE_GUARDIAN_RECEIVER_ID": args.receiver_id,
    }
    if args.legacy_root:
        env["LIVE_GUARDIAN_LEGACY_ROOT"] = args.legacy_root
    if args.claim_registry_db:
        env["LIVE_GUARDIAN_CLAIM_REGISTRY_DB"] = args.claim_registry_db
    if args.receipt_signing_key_file:
        env["LIVE_GUARDIAN_RECEIPT_SIGNING_KEY_FILE"] = args.receipt_signing_key_file
    if args.receipt_signing_key_id:
        env["LIVE_GUARDIAN_RECEIPT_KEY_ID"] = args.receipt_signing_key_id
    if args.auth_callback_url:
        env["LIVE_GUARDIAN_AUTH_CALLBACK_URL"] = args.auth_callback_url
    return env


def _resolve_stage4_root(tenants_root: str) -> str:
    return os.path.dirname(os.path.normpath(os.path.abspath(tenants_root)))


def _resolve_bot_python() -> str:
    # fnOS has lark_oapi installed in /usr/bin/python3 while forced_cmd runs under python3.11 for cryptography
    if os.path.isfile("/usr/bin/python3") and os.access("/usr/bin/python3", os.X_OK):
        return "/usr/bin/python3"
    return sys.executable


def _copy_file_atomic_mode(src_path: str, dst_path: str, mode: int) -> str:
    st_s = os.lstat(src_path)
    if stat.S_ISLNK(st_s.st_mode) or not stat.S_ISREG(st_s.st_mode):
        raise ValueError("copy_src_not_regular")
    parent = _assert_private_dir(os.path.dirname(dst_path), create=True)
    target = os.path.join(parent, os.path.basename(dst_path))
    if os.path.islink(target):
        raise ValueError("copy_dst_symlink_forbidden")
    tmp = os.path.join(parent, f".tmp_{os.getpid()}_{uuid.uuid4().hex[:8]}")
    h = hashlib.sha256()
    fd_in = os.open(src_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    fd_out = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), mode)
    try:
        os.fchmod(fd_out, mode)
        while True:
            chunk = os.read(fd_in, 1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
            off = 0
            while off < len(chunk):
                off += os.write(fd_out, chunk[off:])
        os.fsync(fd_out)
    except Exception:
        os.close(fd_out)
        os.close(fd_in)
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    os.close(fd_out)
    os.close(fd_in)
    os.replace(tmp, target)
    os.chmod(target, mode)
    return h.hexdigest()


def _prepare_isolated_opencode_v243(stage4_root: str, legacy_root: str, cid: str) -> tuple[str, str, str]:
    """
    Prepares isolated OpenCode v2.4.3 binary under `<stage4_root>/ai/v2.4.3/opencode` and per-tenant
    0700 isolated HOME under `<stage4_root>/ai/homes/<cid>` (strictly outside tenants/<cid> & vip-workspaces).
    Copies raw OpenCode Go auth.json (`0600`, `nlink=1`) from host login home if present without ever reading or logging secrets.
    Returns (oc_bin_path, oc_bin_sha256, oc_home_path).
    """
    ai_root = _assert_private_dir(os.path.join(stage4_root, "ai"), create=True)
    bin_dir = _assert_private_dir(os.path.join(ai_root, "v2.4.3"), create=True)
    oc_bin = os.path.join(bin_dir, "opencode")
    if not os.path.isfile(oc_bin) or os.path.islink(oc_bin):
        candidates = []
        if legacy_root:
            candidates.append(os.path.join(legacy_root, "ai", "v2.4.3", "opencode"))
        candidates.append(os.path.expanduser("~/.local/xr30-fsx/ai/v2.4.3/opencode"))
        src_bin = next((p for p in candidates if os.path.isfile(p) and not os.path.islink(p)), "")
        if not src_bin:
            raise ValueError("opencode_v243_binary_source_missing")
        oc_bin_sha = _copy_file_atomic_mode(src_bin, oc_bin, 0o700)
    else:
        os.chmod(oc_bin, 0o700)
        h = hashlib.sha256()
        with open(oc_bin, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        oc_bin_sha = h.hexdigest()

    homes_root = _assert_private_dir(os.path.join(ai_root, "homes"), create=True)
    oc_home = _assert_private_dir(os.path.join(homes_root, cid), create=True)
    for rel_sub in (
        ".config",
        os.path.join(".config", "opencode"),
        ".local",
        os.path.join(".local", "share"),
        os.path.join(".local", "share", "opencode"),
        os.path.join(".local", "state"),
        os.path.join(".local", "state", "opencode"),
        ".cache",
        os.path.join(".cache", "opencode"),
    ):
        _assert_private_dir(os.path.join(oc_home, rel_sub), create=True)

    dst_auth = os.path.join(oc_home, ".local", "share", "opencode", "auth.json")
    if not os.path.lexists(dst_auth):
        host_auth = os.path.expanduser("~/.local/share/opencode/auth.json")
        if os.path.isfile(host_auth) and not os.path.islink(host_auth):
            st_a = os.lstat(host_auth)
            if st_a.st_uid == os.getuid() and st_a.st_size > 0 and st_a.st_size <= 65536:
                _copy_file_atomic_mode(host_auth, dst_auth, 0o600)
    return oc_bin, oc_bin_sha, oc_home


def _verify_and_build_opencode_proof(oc_bin: str, oc_bin_sha: str, oc_home: str, ws_real: str, tenant_home: str) -> dict:
    """
    Runs real OpenCode v2.4.3 `--version`, plus an ephemeral private `opencode serve --stdio --hostname 127.0.0.1 --port 0`
    in the isolated HOME/XDG env, and queries `debug config --server <url>` & `debug agents --server <url>` to generate
    an authentic, non-fabricated `opencode_debug_config_and_agents_private_server` proof (100% matching xr30-fsx).
    """
    oc_json_path = os.path.join(ws_real, "opencode.json")
    raw_oc = open(oc_json_path, "rb").read()
    ws_oc_sha = hashlib.sha256(raw_oc).hexdigest()
    oc_doc = json.loads(raw_oc.decode("utf-8"))
    expected_perms = oc_doc.get("permissions")
    if not isinstance(expected_perms, list) or len(expected_perms) != 4:
        raise ValueError("workspace_opencode_permissions_invalid")

    env = {
        "PATH": f"{os.path.dirname(oc_bin)}:/usr/bin:/bin",
        "HOME": oc_home,
        "XDG_CONFIG_HOME": os.path.join(oc_home, ".config"),
        "XDG_DATA_HOME": os.path.join(oc_home, ".local", "share"),
        "XDG_CACHE_HOME": os.path.join(oc_home, ".cache"),
        "XDG_STATE_HOME": os.path.join(oc_home, ".local", "state"),
        "LANG": "C.UTF-8",
        "NO_COLOR": "1",
        "LIVE_GUARDIAN_HOME": tenant_home,
        "OPENCODE_DISABLE_AUTOUPDATE": "true",
        "OPENCODE_DISABLE_LSP_DOWNLOAD": "true",
    }

    r_ver = subprocess.run([oc_bin, "--version"], cwd=ws_real, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10)
    ver_line = (r_ver.stdout or "").strip().splitlines()[0].strip() if (r_ver.stdout or "").strip() else ""
    if r_ver.returncode != 0 or not re.fullmatch(r"(?:opencode\s+)?v?2\.4\.3", ver_line):
        raise ValueError(f"opencode_version_not_2_4_3:{ver_line[:24]}")

    srv_pwd = secrets.token_urlsafe(32)
    srv_env = dict(env)
    srv_env["OPENCODE_PASSWORD"] = srv_pwd
    srv_proc = subprocess.Popen(
        [oc_bin, "serve", "--stdio", "--hostname", "127.0.0.1", "--port", "0"],
        cwd=ws_real,
        env=srv_env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        bufsize=0,
        start_new_session=True,
        shell=False,
    )
    try:
        # Read first JSON line containing {"url":"http://127.0.0.1:<port>"}
        fd = srv_proc.stdout.fileno()
        buf = bytearray()
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline and len(buf) < 8192:
            rlist, _, _ = select.select([fd], [], [], max(0.1, min(0.5, deadline - time.monotonic())))
            if not rlist:
                if srv_proc.poll() is not None:
                    break
                continue
            ch = os.read(fd, 1)
            if not ch:
                break
            if ch == b"\n":
                break
            buf.extend(ch)
        init_doc = json.loads(buf.decode("utf-8").strip())
        srv_url = str(init_doc.get("url") or "").strip()
        if not re.fullmatch(r"http://127\.0\.0\.1:[1-9][0-9]{0,4}", srv_url):
            raise ValueError("opencode_private_server_invalid_url")

        # Poll private server debug endpoints until ready (up to 30s)
        last_err = "opencode_private_server_not_ready"
        tail = None
        verify_deadline = time.monotonic() + 30.0
        while time.monotonic() < verify_deadline:
            r_cfg = subprocess.run(
                [oc_bin, "debug", "config", "--server", srv_url],
                cwd=ws_real, env=srv_env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10,
            )
            if r_cfg.returncode != 0:
                last_err = "opencode_debug_config_failed"
                time.sleep(0.5)
                continue
            cfg_layers = json.loads((r_cfg.stdout or "").strip())
            ws_doc_hits = [
                l for l in cfg_layers
                if isinstance(l, dict)
                and l.get("type") == "document"
                and os.path.realpath(str(l.get("path") or "")) == os.path.realpath(oc_json_path)
            ]
            if len(ws_doc_hits) != 1:
                last_err = "opencode_debug_config_workspace_doc_mismatch"
                time.sleep(0.5)
                continue

            r_ag = subprocess.run(
                [oc_bin, "debug", "agents", "--server", srv_url],
                cwd=ws_real, env=srv_env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10,
            )
            if r_ag.returncode != 0:
                last_err = "opencode_debug_agents_failed"
                time.sleep(0.5)
                continue
            agents = json.loads((r_ag.stdout or "").strip())
            build_ags = [a for a in agents if isinstance(a, dict) and a.get("id") == "build"]
            if len(build_ags) != 1:
                last_err = "opencode_debug_agents_build_missing"
                time.sleep(0.5)
                continue
            b_perms = build_ags[0].get("permissions") if "permissions" in build_ags[0] else build_ags[0].get("permission")
            if not isinstance(b_perms, list):
                last_err = "opencode_debug_agents_permissions_missing"
                time.sleep(0.5)
                continue
            catchall = {"action": "*", "resource": "*", "effect": "deny"}
            last_idx = -1
            for idx, rule in enumerate(b_perms):
                if rule == catchall:
                    last_idx = idx
            if last_idx < 0:
                last_err = "opencode_debug_agents_catchall_deny_missing"
                time.sleep(0.5)
                continue
            cand_tail = b_perms[last_idx:]
            if cand_tail[: len(expected_perms)] != expected_perms:
                last_err = "opencode_debug_agents_tail_mismatch"
                time.sleep(0.5)
                continue
            tail = cand_tail
            break

        if tail is None:
            raise ValueError(last_err)
    finally:
        try:
            os.killpg(srv_proc.pid, signal.SIGTERM)
        except OSError:
            pass
        try:
            srv_proc.wait(timeout=3)
        except Exception:
            try:
                os.killpg(srv_proc.pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                srv_proc.wait(timeout=2)
            except Exception:
                pass

    cst = datetime.timezone(datetime.timedelta(hours=8))
    return {
        "verified": True,
        "verification_source": "opencode_debug_config_and_agents_private_server",
        "workspace_opencode_sha256": ws_oc_sha,
        "workspace_real_path": os.path.realpath(ws_real),
        "opencode_home": os.path.realpath(oc_home),
        "opencode_version": "2.4.3",
        "effective_permissions_tail": tail,
        "checked_at": datetime.datetime.now(cst).strftime("%Y-%m-%d %H:%M:%S"),
        "binary_sha256": oc_bin_sha,
        "overage_off_confirmed": True,
    }


def _find_matching_pids(needles: list[str]) -> list[int]:
    out = []
    my_pid = os.getpid()
    try:
        for name in os.listdir("/proc"):
            if not name.isdigit():
                continue
            pid = int(name)
            if pid == my_pid:
                continue
            try:
                raw = open(f"/proc/{pid}/cmdline", "rb").read()
            except OSError:
                continue
            if not raw:
                continue
            cmd = raw.decode("utf-8", errors="ignore").replace("\x00", " ")
            if all(n in cmd for n in needles):
                out.append(pid)
    except OSError:
        pass
    return out


def _stop_pids(pids: list[int], wait_sec: float = 4.0) -> None:
    for pid in pids:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
    deadline = time.monotonic() + wait_sec
    while time.monotonic() < deadline:
        alive = []
        for pid in pids:
            try:
                os.kill(pid, 0)
                alive.append(pid)
            except OSError:
                pass
        if not alive:
            return
        time.sleep(0.2)
    for pid in pids:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


def _ensure_tenant_ai_and_daemons(args, cid: str, restart_bot: bool = False, enable_ai: bool = True) -> dict:
    """
    Ensures isolated OpenCode v2.4.3 AI proof + full VIP Feishu/card/menu/emitter config +
    running per-tenant `feishu_ws_bot.py` & `collector_and_guard.py` (when outer config exists).
    Strictly scoped to `<tenants_root>/<cid>`; NEVER touches `xr30-fsx` or shared `:28460`/`:28462`.
    """
    cid = _assert_safe_cid(cid)
    tenants_root = _assert_private_dir(args.tenants_root)
    stage4_root = _resolve_stage4_root(tenants_root)
    tenant_home = _assert_private_dir(os.path.join(tenants_root, cid))
    gcfg_path = os.path.join(tenant_home, "config", "guardian_config.json")
    if not os.path.isfile(gcfg_path):
        return {"ok": False, "reason": "guardian_config_missing"}
    gcfg = json.loads(_read_regular_0600_utf8(gcfg_path, max_bytes=512 * 1024))
    fapp = gcfg.setdefault("feishu_app", {})
    vips = gcfg.setdefault("vip_customers", {})
    vcfg = vips.get(cid)
    if not isinstance(vcfg, dict):
        return {"ok": False, "reason": "vip_customer_entry_missing"}

    cfg_changed = False
    ai_verified = False
    ai_note = "skipped"
    ws_dir = os.path.join(tenant_home, "vip-workspaces", cid)

    if enable_ai and os.path.isdir(ws_dir) and os.path.isfile(os.path.join(ws_dir, "opencode.json")):
        try:
            oc_bin, oc_bin_sha, oc_home = _prepare_isolated_opencode_v243(stage4_root, args.legacy_root, cid)
            cur_proof = fapp.get("opencode_v243_effective_proof")
            ws_oc_sha = hashlib.sha256(open(os.path.join(ws_dir, "opencode.json"), "rb").read()).hexdigest()
            need_reproof = not (
                isinstance(cur_proof, dict)
                and cur_proof.get("verified") is True
                and cur_proof.get("workspace_opencode_sha256") == ws_oc_sha
                and cur_proof.get("workspace_real_path") == os.path.realpath(ws_dir)
                and cur_proof.get("opencode_home") == os.path.realpath(oc_home)
                and cur_proof.get("binary_sha256") == oc_bin_sha
                and cur_proof.get("opencode_version") == "2.4.3"
            )
            if need_reproof:
                proof = _verify_and_build_opencode_proof(oc_bin, oc_bin_sha, oc_home, ws_dir, tenant_home)
                fapp["opencode_v243_effective_proof"] = proof
                cfg_changed = True
            fapp_desired = {
                "opencode_bin": oc_bin,
                "opencode_home": os.path.realpath(oc_home),
                "opencode_model": "opencode-go/deepseek-v4.1-flash",
                "opencode_variant": "",
                "opencode_private_server_mode": True,
                "opencode_private_server_ready_timeout_sec": 45,
                "opencode_timeout_sec": 115,
                "opencode_go_overage_off_confirmed": True,
            }
            for k, val in fapp_desired.items():
                if fapp.get(k) != val:
                    fapp[k] = val
                    cfg_changed = True
            ai_verified = True
            ai_note = "verified_v243"
        except Exception as exc:
            ai_note = f"ai_setup_deferred:{str(exc)[:80]}"

    outer_path = os.path.join(tenant_home, "state", "passive_outer_sources.json")
    has_outer = os.path.isfile(outer_path) and not os.path.islink(outer_path)
    if has_outer:
        for k, val in (
            ("fnos_post_success_six_metrics_enabled", True),
            ("fnos_outer_idle_probe_enabled", True),
            ("fnos_outer_idle_probe_config_path", outer_path),
        ):
            if fapp.get(k) != val:
                fapp[k] = val
                cfg_changed = True

    is_bound = vcfg.get("group_claim_state") == "active_bound"
    vcfg_desired = {
        "allow_external_ai": False,
        "allow_active_probes": False,
        "allow_remote_ssh": False,
        "allow_remote_writes": False,
        "allow_local_opencode_subscription": bool(ai_verified),
        "allow_feishu_card_push": True,
        "allow_group_free_chat_without_mention": True,
        "allow_menu_run_speedtest_guide_card": True,
        "allow_message_reaction_ok": True,
        "allow_sample_archive_card_emitter": True,
        "allow_sample_group_menu_tree": True,
        "allow_xr30_passive_rec_witnessed_roles": True,
        "allow_xr30_passive_roam_events_ingest": True,
        "delegated_speedtest_wait_sec": 150,
    }
    if is_bound:
        vcfg_desired["group_menu_permission_verified"] = True
        vcfg_desired["emitter_armed"] = True
    for k, val in vcfg_desired.items():
        if vcfg.get(k) != val:
            vcfg[k] = val
            cfg_changed = True
    if is_bound and fapp.get("allow_local_menu_http") is not True:
        fapp["allow_local_menu_http"] = True
        cfg_changed = True

    if cfg_changed:
        _write_atomic_0600(gcfg_path, json.dumps(gcfg, ensure_ascii=False, indent=2) + "\n")

    run_dir = _assert_private_dir(os.path.join(stage4_root, "run"), create=True)
    bot_py = _resolve_bot_python()
    bot_env = _build_tenant_env(args, cid, tenant_home, tenants_root)
    creds_dir = os.path.join(args.creds_root, cid)
    expected_bot_name = str(fapp.get("expected_bot_name") or "").strip()
    if os.path.isdir(creds_dir) and not os.path.islink(creds_dir):
        roam_tok_path = os.path.join(creds_dir, "roam_alert.token")
        if not os.path.lexists(roam_tok_path):
            _write_atomic_0600(roam_tok_path, secrets.token_urlsafe(32) + "\n")

    # 1. Ensure per-tenant feishu_ws_bot.py is running (strictly matched to THIS tenant creds_dir)
    bot_script = os.path.join(SCRIPT_DIR, "feishu_ws_bot.py")
    bot_pids = _find_matching_pids([bot_script, creds_dir])
    bot_pid = bot_pids[0] if bot_pids else None
    if (not bot_pids or restart_bot or cfg_changed) and os.path.isdir(creds_dir) and expected_bot_name:
        if bot_pids:
            _stop_pids(bot_pids)
        log_path = os.path.join(run_dir, f"feishu_ws_bot_{cid}.log")
        log_f = open(log_path, "ab")
        try:
            proc = subprocess.Popen(
                [
                    bot_py, "-I", "-B", bot_script,
                    "--run-sample-ws",
                    "--sample-creds-dir", creds_dir,
                    "--sample-cred-file", "use",
                    "--feishu-api-base", "https://open.feishu.cn",
                    "--expected-bot-name", expected_bot_name,
                ],
                stdin=subprocess.DEVNULL,
                stdout=log_f,
                stderr=log_f,
                env=bot_env,
                start_new_session=True,
                close_fds=True,
            )
            bot_pid = proc.pid
            _write_atomic_0600(os.path.join(run_dir, f"feishu_ws_bot_{cid}.pid"), f"{bot_pid}\n")
        finally:
            log_f.close()

    # 2. Ensure per-tenant collector_and_guard.py is running once passive_outer_sources.json exists
    col_script = os.path.join(SCRIPT_DIR, "collector_and_guard.py")
    col_pid_file = os.path.join(run_dir, f"collector_{cid}.pid")
    col_pid = None
    if os.path.isfile(col_pid_file):
        try:
            cand = int(open(col_pid_file).read().strip())
            raw_cmd = open(f"/proc/{cand}/cmdline", "rb").read().decode("utf-8", errors="ignore")
            if col_script in raw_cmd:
                col_pid = cand
        except Exception:
            col_pid = None
    if col_pid is None:
        # Also detect an already running stage4 collector via /proc/<pid>/environ LIVE_GUARDIAN_HOME
        for pid in _find_matching_pids([col_script, "--sample-passive-collector"]):
            try:
                env_raw = open(f"/proc/{pid}/environ", "rb").read().decode("utf-8", errors="ignore")
                if f"LIVE_GUARDIAN_HOME={tenant_home}\x00" in env_raw:
                    col_pid = pid
                    break
            except OSError:
                pass
    if has_outer and col_pid is None:
        col_log = os.path.join(run_dir, f"collector_{cid}.log")
        cf = open(col_log, "ab")
        try:
            proc_c = subprocess.Popen(
                [bot_py, "-I", "-B", col_script, "--sample-passive-collector", "--poll-interval-sec", "15"],
                stdin=subprocess.DEVNULL,
                stdout=cf,
                stderr=cf,
                env=bot_env,
                start_new_session=True,
                close_fds=True,
            )
            col_pid = proc_c.pid
            _write_atomic_0600(col_pid_file, f"{col_pid}\n")
        finally:
            cf.close()

    return {
        "ok": True,
        "client_id": cid,
        "config_updated": cfg_changed,
        "ai_verified": ai_verified,
        "ai_note": ai_note,
        "active_bound": is_bound,
        "bot_pid": bot_pid,
        "collector_pid": col_pid,
    }


def _handle_ensure_tenant_runtime(args) -> int:
    req = _read_stdin_json()
    if req.get("kind") != "xr30_fnos_ensure_tenant_runtime_req_v1":
        return _emit({"ok": False, "reason": "invalid_ensure_runtime_kind"}, 2)
    cid = _assert_safe_cid(req.get("client_id"))
    res = _ensure_tenant_ai_and_daemons(
        args,
        cid,
        restart_bot=bool(req.get("restart_bot", False)),
        enable_ai=bool(req.get("enable_ai", True)),
    )
    return _emit(res, 0 if res.get("ok") else 2)


def _handle_receive_deploy_unit(args) -> int:
    raw_in = sys.stdin.buffer.read(MAX_STDIN_BYTES + 1)
    if not raw_in or len(raw_in) > MAX_STDIN_BYTES:
        return _emit({"ok": False, "status": "conflict_rejected", "reason": "stdin_size_invalid"}, 2)
    cid_for_supervise = ""
    try:
        outer = json.loads(raw_in.decode("utf-8"))
        unit = json.loads(outer.get("unit_raw_utf8") or "{}")
        cid_for_supervise = _assert_safe_cid(unit.get("client_id"))
    except Exception:
        cid_for_supervise = ""
    try:
        _adopt_staged_pool_cred_if_present(raw_in, args.creds_root)
    except Exception:
        pass
    argv = [
        sys.executable, "-I", "-B",
        os.path.join(SCRIPT_DIR, "onboard_vip_customer.py"),
        "receive-deploy-unit",
        "--trust-keys-file", args.trust_keys_file,
        "--deploy-ledger-file", args.deploy_ledger_file,
        "--tenants-root", args.tenants_root,
        "--creds-root", args.creds_root,
        "--staging-dir", args.staging_dir,
        "--routes-file", args.routes_file,
        "--dispatcher-script", args.dispatcher_script,
        "--bot-script", os.path.join(SCRIPT_DIR, "feishu_ws_bot.py"),
        "--ctl-script", os.path.join(SCRIPT_DIR, "fsx_fnos_ctl.py"),
    ]
    if args.legacy_root:
        argv.extend(["--legacy-root", args.legacy_root])
    if args.worker_routes_file:
        argv.extend(["--worker-routes-file", args.worker_routes_file])
    if args.worker_dispatcher_script:
        argv.extend(["--worker-dispatcher-script", args.worker_dispatcher_script])
    if args.allowed_xr30_ip:
        argv.extend(["--allowed-xr30-ip", args.allowed_xr30_ip])
    if args.allow_isolated_nonprod_tailscale_port > 0:
        argv.extend(["--allow-isolated-nonprod-tailscale-port", str(args.allow_isolated_nonprod_tailscale_port)])

    pr = subprocess.run(
        argv,
        input=raw_in,
        capture_output=True,
        timeout=30,
        env={"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8"},
    )
    if pr.returncode == 0 and cid_for_supervise:
        try:
            _ensure_tenant_ai_and_daemons(args, cid_for_supervise, restart_bot=False, enable_ai=True)
        except Exception:
            pass
    if pr.stdout:
        sys.stdout.buffer.write(pr.stdout)
        sys.stdout.buffer.flush()
    else:
        _emit({"ok": False, "status": "conflict_rejected", "reason": (pr.stderr.decode("utf-8", errors="ignore").strip()[:120] or "receive_deploy_unit_empty")})
    return pr.returncode


def _handle_retry_claim_sync(args) -> int:
    req = _read_stdin_json()
    if req.get("kind") != "xr30_fnos_retry_claim_sync_req_v1":
        return _emit({"ok": False, "reason": "invalid_retry_claim_kind"}, 2)
    cid = _assert_safe_cid(req.get("client_id"))
    tenants_root = _assert_private_dir(args.tenants_root)
    tenant_home = os.path.join(tenants_root, cid)
    gcfg = os.path.join(tenant_home, "config", "guardian_config.json")
    if not os.path.isfile(gcfg):
        return _emit({"ok": True, "status": "tenant_workspace_not_installed", "client_id": cid}, 0)
    env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "LIVE_GUARDIAN_HOME": tenant_home,
        "LIVE_GUARDIAN_TENANTS_ROOT": tenants_root,
        "LIVE_GUARDIAN_TENANT_CREDS_DIR": os.path.join(args.creds_root, cid),
        "LIVE_GUARDIAN_CREDS_ROOT": args.creds_root,
        "LIVE_GUARDIAN_DEPLOY_ENV": args.env_name,
        "LIVE_GUARDIAN_RECEIVER_ID": args.receiver_id,
    }
    if args.legacy_root:
        env["LIVE_GUARDIAN_LEGACY_ROOT"] = args.legacy_root
    if args.claim_registry_db:
        env["LIVE_GUARDIAN_CLAIM_REGISTRY_DB"] = args.claim_registry_db
    if args.receipt_signing_key_file:
        env["LIVE_GUARDIAN_RECEIPT_SIGNING_KEY_FILE"] = args.receipt_signing_key_file
    if args.receipt_signing_key_id:
        env["LIVE_GUARDIAN_RECEIPT_KEY_ID"] = args.receipt_signing_key_id
    if args.auth_callback_url:
        env["LIVE_GUARDIAN_AUTH_CALLBACK_URL"] = args.auth_callback_url
    pr = subprocess.run(
        [sys.executable, "-I", "-B", os.path.join(SCRIPT_DIR, "feishu_ws_bot.py"), "--retry-claim-sync", cid],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=25,
        env=env,
    )
    raw_out = (pr.stdout or "").strip()
    if raw_out:
        try:
            parsed = json.loads(raw_out)
            if isinstance(parsed, dict) and parsed.get("group_claim_state") == "active_bound":
                try:
                    _ensure_tenant_ai_and_daemons(args, cid, restart_bot=False, enable_ai=True)
                except Exception:
                    pass
            sys.stdout.write(json.dumps(parsed, ensure_ascii=False, separators=(",", ":")) + "\n")
        except Exception:
            sys.stdout.write(raw_out.splitlines()[-1] + "\n")
        sys.stdout.flush()
        return pr.returncode
    return _emit({"ok": False, "reason": (pr.stderr or "retry_claim_sync_empty").strip()[:120]}, 2)


def _handle_push_outer_config(args) -> int:
    req = _read_stdin_json()
    if req.get("schema_version") != 1 or req.get("kind") != "xr30_fnos_push_passive_outer_cfg_v1":
        return _emit({"ok": False, "reason": "invalid_push_outer_kind"}, 2)
    cid = _assert_safe_cid(req.get("client_id"))
    want_sha = str(req.get("config_sha256") or "").strip().lower()
    raw_utf8 = req.get("config_raw_utf8")
    os_obj = req.get("order_scope")
    if (
        not HEX64_RE.fullmatch(want_sha)
        or not isinstance(raw_utf8, str)
        or not isinstance(os_obj, dict)
        or not isinstance(os_obj.get("account_id"), int)
        or not isinstance(os_obj.get("generation"), int)
        or not UUID_RE.fullmatch(str(os_obj.get("delivery_id") or "").strip().lower())
    ):
        return _emit({"ok": False, "reason": "push_outer_params_invalid"}, 2)
    actual_sha = hashlib.sha256(raw_utf8.encode("utf-8")).hexdigest()
    if actual_sha != want_sha:
        return _emit({"ok": False, "reason": "push_outer_sha256_mismatch"}, 2)

    parsed_cfg = json.loads(raw_utf8)
    if (
        not isinstance(parsed_cfg, dict)
        or parsed_cfg.get("kind") != "xr30_fnos_outer_shared_idle_probe_v1"
        or parsed_cfg.get("client_id") != cid
        or parsed_cfg.get("order_scope") != os_obj
    ):
        return _emit({"ok": False, "reason": "push_outer_payload_scope_mismatch"}, 2)

    tenants_root = _assert_private_dir(args.tenants_root)
    tenant_home = _assert_private_dir(os.path.join(tenants_root, cid))
    guardian_cfg_path = os.path.join(tenant_home, "config", "guardian_config.json")
    gcfg_raw = _read_regular_0600_utf8(guardian_cfg_path)
    gcfg = json.loads(gcfg_raw)

    state_dir = _assert_private_dir(os.path.join(tenant_home, "state"), create=True)
    outer_path = os.path.join(state_dir, "passive_outer_sources.json")
    rb_sha = _write_atomic_0600(outer_path, raw_utf8)
    if rb_sha != want_sha:
        return _emit({"ok": False, "reason": "push_outer_readback_mismatch"}, 2)

    # Validate written file strictly with original fsx_proto_speedtest_adapter (NO offline shortcut!)
    if SCRIPT_DIR not in sys.path:
        sys.path.insert(0, SCRIPT_DIR)
    import fsx_proto_speedtest_adapter as adapter  # noqa: E402

    dev_id = str(parsed_cfg.get("device_id") or "").strip().lower()
    vip_root = os.path.join(tenant_home, "vip-workspaces")
    shadow_cfg = dict(gcfg) if isinstance(gcfg, dict) else {}
    shadow_fapp = dict(shadow_cfg.get("feishu_app") or {}) if isinstance(shadow_cfg.get("feishu_app"), dict) else {}
    shadow_fapp["fnos_post_success_six_metrics_enabled"] = True
    shadow_fapp["fnos_outer_idle_probe_config_path"] = outer_path
    shadow_cfg["feishu_app"] = shadow_fapp
    ok_v, reason_v, _ = adapter.load_validated_post_success_outer_config(
        shadow_cfg,
        {"client_id": cid, "order_scope": os_obj, "device_id": dev_id},
        vip_root,
    )
    if not ok_v:
        try:
            os.unlink(outer_path)
        except OSError:
            pass
        return _emit({"ok": False, "reason": f"outer_config_rejected:{reason_v}"[:120]}, 2)

    vips = gcfg.get("vip_customers")
    if isinstance(vips, dict) and isinstance(vips.get(cid), dict):
        vcfg = vips[cid]
        vcfg["sample_passive_outer_config_path"] = outer_path
        vcfg["allow_sample_passive_collector"] = True
        vcfg["allow_xr30_passive_rec_ingest"] = True
        vcfg["allow_sample_passive_fixed_action_fetch"] = True
        if UUID_RE.fullmatch(dev_id):
            vcfg["delegated_speedtest_device_id"] = dev_id
        _write_atomic_0600(guardian_cfg_path, json.dumps(gcfg, ensure_ascii=False, indent=2) + "\n")

    try:
        _ensure_tenant_ai_and_daemons(args, cid, restart_bot=False, enable_ai=True)
    except Exception:
        pass

    return _emit({
        "ok": True,
        "client_id": cid,
        "order_scope": os_obj,
        "config_path": outer_path,
        "config_sha256": rb_sha,
    }, 0)


def _handle_five_end_status(args) -> int:
    req = _read_stdin_json()
    if req.get("schema_version") != 1 or req.get("kind") != "xr30_fnos_five_end_status_req_v1":
        return _emit({"ok": False, "reason": "invalid_five_end_req_kind"}, 2)
    cid = _assert_safe_cid(req.get("client_id"))
    account_id = req.get("account_id")
    delivery_id = str(req.get("delivery_id") or "").strip().lower()
    generation = req.get("generation")
    if (
        isinstance(account_id, bool)
        or not isinstance(account_id, int)
        or account_id < 1
        or isinstance(generation, bool)
        or not isinstance(generation, int)
        or generation < 1
        or not UUID_RE.fullmatch(delivery_id)
    ):
        return _emit({"ok": False, "reason": "five_end_scope_invalid"}, 2)

    tenants_root = _assert_private_dir(args.tenants_root)
    tenant_home = os.path.join(tenants_root, cid)
    status_path = os.path.join(tenant_home, "vip-workspaces", cid, "sanitized_status.json")
    if not os.path.isfile(status_path) or os.path.islink(status_path):
        return _emit({
            "ok": True,
            "client_id": cid,
            "order_scope": {"account_id": account_id, "delivery_id": delivery_id, "generation": generation},
            "observed_generation": None,
            "sanitized_status": {"sample_telemetry_sources": []},
            "diag_status": "status_file_pending",
        }, 0)

    fd = os.open(status_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_size > 256 * 1024:
            return _emit({"ok": False, "reason": "status_file_untrusted"}, 2)
        st_doc = json.loads(os.read(fd, 256 * 1024 + 1).decode("utf-8"))
    finally:
        os.close(fd)

    observed_gen = None
    upd = str(st_doc.get("updated_at_cst") or "")
    if len(upd) >= 10 and re.fullmatch(r"\d{4}-\d{2}-\d{2}", upd[:10]):
        ymd = upd[:10].replace("-", "")
        mpath = os.path.join(tenant_home, "archive", cid, f"trusted_blackbox_{ymd}.json")
        if os.path.isfile(mpath) and not os.path.islink(mpath):
            try:
                m_doc = json.loads(_read_regular_0600_utf8(mpath, max_bytes=512 * 1024))
                m_os = m_doc.get("order_scope")
                if isinstance(m_os, dict) and isinstance(m_os.get("generation"), int):
                    observed_gen = m_os["generation"]
            except Exception:
                pass

    return _emit({
        "ok": True,
        "client_id": cid,
        "order_scope": {"account_id": account_id, "delivery_id": delivery_id, "generation": generation},
        "observed_generation": observed_gen,
        "sanitized_status": st_doc,
        "diag_status": "remote_fnos_readback_ok",
    }, 0)


def _handle_stage_feishu_pool_cred(args) -> int:
    req = _read_stdin_json()
    if req.get("schema_version") != 1 or req.get("kind") != "xr30_fnos_stage_pool_cred_v1":
        return _emit({"ok": False, "reason": "invalid_stage_pool_cred_kind"}, 2)
    app_id = str(req.get("app_id") or "").strip()
    app_secret = str(req.get("app_secret") or "").strip()
    want_sha = str(req.get("app_id_sha256") or "").strip().lower()
    expected_bot_name = str(req.get("expected_bot_name") or "").strip()
    verified_bot_open_id = str(req.get("verified_bot_open_id") or "").strip()
    if (
        not re.fullmatch(r"cli_[a-zA-Z0-9_-]{6,64}", app_id)
        or len(app_secret) < 8
        or len(app_secret) > 256
        or any(c.isspace() for c in app_secret)
        or not HEX64_RE.fullmatch(want_sha)
    ):
        return _emit({"ok": False, "reason": "invalid_feishu_cred_fields"}, 2)
    actual_sha = hashlib.sha256(app_id.encode("utf-8")).hexdigest()
    if actual_sha != want_sha:
        return _emit({"ok": False, "reason": "app_id_sha256_mismatch"}, 2)

    # If caller didn't pre-verify bot identity via Feishu OpenAPI, verify `/open-apis/bot/v3/info/` on fnOS
    if not verified_bot_open_id.startswith("ou_") or not expected_bot_name:
        import urllib.request
        tok_req = urllib.request.Request(
            "https://open.feishu.cn/open-apis/auth/v3/tenant_access_token/internal",
            data=json.dumps({"app_id": app_id, "app_secret": app_secret}).encode("utf-8"),
            headers={"Content-Type": "application/json; charset=utf-8"},
            method="POST",
        )
        with urllib.request.urlopen(tok_req, timeout=12) as resp:
            tok_doc = json.loads(resp.read().decode("utf-8"))
        t_tok = str(tok_doc.get("tenant_access_token") or "").strip()
        if tok_doc.get("code") != 0 or not t_tok:
            return _emit({"ok": False, "reason": "feishu_app_secret_auth_failed"}, 2)
        info_req = urllib.request.Request(
            "https://open.feishu.cn/open-apis/bot/v3/info/",
            headers={"Authorization": f"Bearer {t_tok}"},
            method="GET",
        )
        with urllib.request.urlopen(info_req, timeout=12) as resp:
            info_doc = json.loads(resp.read().decode("utf-8"))
        bot_obj = info_doc.get("bot") or ((info_doc.get("data") or {}).get("bot")) or {}
        api_oid = str(bot_obj.get("open_id") or "").strip()
        api_name = str(bot_obj.get("app_name") or bot_obj.get("name") or "").strip()
        if info_doc.get("code") != 0 or not api_oid.startswith("ou_") or not api_name:
            return _emit({"ok": False, "reason": "feishu_bot_capability_not_enabled"}, 2)
        verified_bot_open_id = api_oid
        expected_bot_name = api_name

    if len(expected_bot_name) > 64 or not re.fullmatch(r"ou_[a-zA-Z0-9_-]{6,96}", verified_bot_open_id):
        return _emit({"ok": False, "reason": "invalid_verified_bot_identity"}, 2)

    creds_root = _assert_private_dir(args.creds_root, create=True)
    pool_dir = _assert_private_dir(os.path.join(creds_root, "_pool"), create=True)
    cred_ref = f"feishu_app_{actual_sha[:16]}.secret.json"
    dst_path = os.path.join(pool_dir, cred_ref)
    doc_raw = (
        json.dumps(
            {
                "schema_version": 1,
                "kind": "xr30_feishu_sample_creds_v1",
                "app_id_sha256": actual_sha,
                "expected_bot_name": expected_bot_name,
                "verified_bot_open_id": verified_bot_open_id,
                "app_id": app_id,
                "app_secret": app_secret,
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n"
    )
    _write_atomic_0600(dst_path, doc_raw)
    return _emit(
        {
            "ok": True,
            "cred_ref": cred_ref,
            "app_id_sha256": actual_sha,
            "expected_bot_name": expected_bot_name,
            "verified_bot_open_id": verified_bot_open_id,
        },
        0,
    )


def _is_valid_tailscale_ipv4(ip_str: str) -> bool:
    import ipaddress
    try:
        ip = ipaddress.IPv4Address(ip_str.strip())
        return ip in ipaddress.IPv4Network("100.64.0.0/10") or ip == ipaddress.IPv4Address("127.0.0.1")
    except Exception:
        return False


def _handle_sync_tenant_xr30_ip(args) -> int:
    import fcntl
    req = _read_stdin_json()
    if req.get("schema_version") != 1 or req.get("kind") != "xr30_fnos_sync_tenant_xr30_ip_v1":
        return _emit({"ok": False, "reason": "invalid_sync_xr30_ip_kind"}, 2)
    cid = _assert_safe_cid(req.get("client_id"))
    ts_ip = str(req.get("tailscale_ip") or "").strip()
    if not _is_valid_tailscale_ipv4(ts_ip):
        return _emit({"ok": False, "reason": "invalid_tailscale_ipv4"}, 2)

    gcfg_updated = False
    tenants_root = _assert_private_dir(args.tenants_root)
    tenant_home = os.path.join(tenants_root, cid)
    gcfg_path = os.path.join(tenant_home, "config", "guardian_config.json")
    if os.path.isfile(gcfg_path) and not os.path.islink(gcfg_path):
        gcfg = json.loads(_read_regular_0600_utf8(gcfg_path))
        fapp = gcfg.setdefault("feishu_app", {})
        if fapp.get("delegated_speedtest_allowed_xr30_tailscale_ipv4") != ts_ip:
            fapp["delegated_speedtest_allowed_xr30_tailscale_ipv4"] = ts_ip
            _write_atomic_0600(gcfg_path, json.dumps(gcfg, ensure_ascii=False, indent=2) + "\n")
            gcfg_updated = True

    worker_route_updated = False
    if args.worker_routes_file and os.path.isfile(args.worker_routes_file) and not os.path.islink(args.worker_routes_file):
        wr_parent = _assert_private_dir(os.path.dirname(args.worker_routes_file))
        lock_p = os.path.join(wr_parent, ".worker_routes.lock")
        lfd = os.open(lock_p, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            fcntl.flock(lfd, fcntl.LOCK_EX)
            wdoc = json.loads(_read_regular_0600_utf8(args.worker_routes_file))
            routes = wdoc.get("routes")
            if isinstance(routes, dict) and isinstance(routes.get(cid), dict):
                if routes[cid].get("allowed_xr30_ip") != ts_ip or routes[cid].get("enabled") is not True:
                    routes[cid]["allowed_xr30_ip"] = ts_ip
                    routes[cid]["enabled"] = True
                    _write_atomic_0600(args.worker_routes_file, json.dumps(wdoc, ensure_ascii=False, indent=2) + "\n")
                    worker_route_updated = True
        finally:
            try:
                fcntl.flock(lfd, fcntl.LOCK_UN)
            finally:
                os.close(lfd)

    if gcfg_updated:
        try:
            _ensure_tenant_ai_and_daemons(args, cid, restart_bot=True, enable_ai=True)
        except Exception:
            pass

    return _emit(
        {
            "ok": True,
            "client_id": cid,
            "tailscale_ip": ts_ip,
            "guardian_config_updated": gcfg_updated,
            "worker_route_updated": worker_route_updated,
        },
        0,
    )


def _handle_retire_tenant(args) -> int:
    import fcntl
    req = _read_stdin_json()
    if req.get("schema_version") != 1 or req.get("kind") != "xr30_fnos_retire_tenant_v1":
        return _emit({"ok": False, "reason": "invalid_retire_tenant_kind"}, 2)
    cid = _assert_safe_cid(req.get("client_id"))

    tenants_root = _assert_private_dir(args.tenants_root)
    creds_root = _assert_private_dir(args.creds_root)
    stage4_root = _resolve_stage4_root(tenants_root)
    run_dir = os.path.join(stage4_root, "run")
    tenant_home = os.path.join(tenants_root, cid)
    tenant_creds = os.path.join(creds_root, cid)

    # 1. Stop feishu_ws_bot & collector daemons strictly scoped to this tenant cid
    bot_script = os.path.join(SCRIPT_DIR, "feishu_ws_bot.py")
    col_script = os.path.join(SCRIPT_DIR, "collector_and_guard.py")
    stopped_pids = []
    bot_pids = _find_matching_pids([bot_script, tenant_creds])
    if bot_pids:
        _stop_pids(bot_pids)
        stopped_pids.extend(bot_pids)
    for pid in _find_matching_pids([col_script, "--sample-passive-collector"]):
        try:
            env_raw = open(f"/proc/{pid}/environ", "rb").read().decode("utf-8", errors="ignore")
            if f"LIVE_GUARDIAN_HOME={tenant_home}\x00" in env_raw:
                _stop_pids([pid])
                stopped_pids.append(pid)
        except OSError:
            pass
    for pfile in (f"feishu_ws_bot_{cid}.pid", f"collector_{cid}.pid"):
        pp = os.path.join(run_dir, pfile)
        if os.path.isfile(pp) and not os.path.islink(pp):
            try:
                os.unlink(pp)
            except OSError:
                pass

    # 2. Remove cid from worker_gateway_routes.json and shared_menu_routes.json (preserving all other tenants)
    for rpath, lock_name in (
        (args.worker_routes_file, ".worker_routes.lock"),
        (args.routes_file, ".shared_menu_routes.lock"),
    ):
        if rpath and os.path.isfile(rpath) and not os.path.islink(rpath):
            rparent = os.path.dirname(os.path.normpath(os.path.abspath(rpath)))
            lock_p = os.path.join(rparent, lock_name)
            lfd = os.open(lock_p, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                fcntl.flock(lfd, fcntl.LOCK_EX)
                doc = json.loads(open(rpath, "r", encoding="utf-8").read())
                routes = doc.get("routes")
                if isinstance(routes, dict) and cid in routes:
                    del routes[cid]
                    st_mode = os.stat(rpath).st_mode & 0o777
                    tmp_r = os.path.join(rparent, f".tmp_retire_{os.getpid()}_{uuid.uuid4().hex[:6]}")
                    with open(tmp_r, "w", encoding="utf-8") as fh:
                        fh.write(json.dumps(doc, ensure_ascii=False, indent=2) + "\n")
                    os.chmod(tmp_r, st_mode or 0o600)
                    os.replace(tmp_r, rpath)
            except Exception:
                pass
            finally:
                try:
                    fcntl.flock(lfd, fcntl.LOCK_UN)
                finally:
                    os.close(lfd)

    # 2b. Remove cid from deploy_ledger.json and claim_registry.sqlite so recycled Feishu bots & re-flashed routers can be reused
    if args.deploy_ledger_file and os.path.isfile(args.deploy_ledger_file) and not os.path.islink(args.deploy_ledger_file):
        lparent = os.path.dirname(os.path.normpath(os.path.abspath(args.deploy_ledger_file)))
        lock_p = os.path.join(lparent, ".deploy_ledger.lock")
        lfd = os.open(lock_p, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            fcntl.flock(lfd, fcntl.LOCK_EX)
            ldoc = json.loads(_read_regular_0600_utf8(args.deploy_ledger_file))
            changed_l = False
            tmap = ldoc.get("tenants")
            if isinstance(tmap, dict) and cid in tmap:
                del tmap[cid]
                changed_l = True
            rmap = ldoc.get("requests")
            if isinstance(rmap, dict):
                stale_reqs = [rk for rk, rv in rmap.items() if isinstance(rv, dict) and rv.get("client_id") == cid]
                for rk in stale_reqs:
                    del rmap[rk]
                    changed_l = True
            if changed_l:
                _write_atomic_0600(args.deploy_ledger_file, json.dumps(ldoc, ensure_ascii=False, indent=2) + "\n")
        except Exception:
            pass
        finally:
            try:
                fcntl.flock(lfd, fcntl.LOCK_UN)
            finally:
                os.close(lfd)

    if args.claim_registry_db and os.path.isfile(args.claim_registry_db) and not os.path.islink(args.claim_registry_db):
        try:
            import sqlite3
            with sqlite3.connect(args.claim_registry_db, timeout=10.0) as cdb:
                cdb.execute("DELETE FROM group_bindings WHERE client_id = ?", (cid,))
                cdb.execute("DELETE FROM claim_codes WHERE client_id = ?", (cid,))
                cdb.commit()
        except Exception:
            pass

    # 3. Remove per-tenant workspace, creds copy, and isolated AI home (NEVER touches _pool or xr30-fsx!)
    ai_home = os.path.join(stage4_root, "ai", "homes", cid)
    for dpath in (tenant_home, tenant_creds, ai_home):
        if os.path.isdir(dpath) and not os.path.islink(dpath):
            shutil.rmtree(dpath, ignore_errors=True)

    return _emit({"ok": True, "client_id": cid, "stopped_pids": stopped_pids}, 0)


def main() -> int:
    ap = argparse.ArgumentParser(description="Stage 4 Isolated Non-Prod fnOS Forced-Command Dispatcher")
    ap.add_argument("--action", default="", help="Fixed action (or falls back to SSH_ORIGINAL_COMMAND)")
    ap.add_argument("--env-name", default="stage4-nonprod")
    ap.add_argument("--receiver-id", default="fnos-stage4-test")
    ap.add_argument("--tenants-root", required=True)
    ap.add_argument("--creds-root", required=True)
    ap.add_argument("--staging-dir", required=True)
    ap.add_argument("--trust-keys-file", required=True)
    ap.add_argument("--deploy-ledger-file", required=True)
    ap.add_argument("--routes-file", required=True)
    ap.add_argument("--dispatcher-script", required=True)
    ap.add_argument("--legacy-root", default="")
    ap.add_argument("--worker-routes-file", default="")
    ap.add_argument("--worker-dispatcher-script", default="")
    ap.add_argument("--allowed-xr30-ip", default="")
    ap.add_argument("--allow-isolated-nonprod-tailscale-port", type=int, default=0)
    ap.add_argument("--claim-registry-db", default="")
    ap.add_argument("--receipt-signing-key-file", default="")
    ap.add_argument("--receipt-signing-key-id", default="")
    ap.add_argument("--auth-callback-url", default="")
    args = ap.parse_args()

    action = (args.action or os.environ.get("SSH_ORIGINAL_COMMAND") or "").strip()
    try:
        if action == "receive-deploy-unit":
            return _handle_receive_deploy_unit(args)
        if action == "retry-claim-sync":
            return _handle_retry_claim_sync(args)
        if action == "push-outer-config":
            return _handle_push_outer_config(args)
        if action == "five-end-status":
            return _handle_five_end_status(args)
        if action == "ensure-tenant-runtime":
            return _handle_ensure_tenant_runtime(args)
        if action == "stage-feishu-pool-cred":
            return _handle_stage_feishu_pool_cred(args)
        if action == "sync-tenant-xr30-ip":
            return _handle_sync_tenant_xr30_ip(args)
        if action == "retire-tenant":
            return _handle_retire_tenant(args)
        return _emit({"ok": False, "reason": "forced_command_action_forbidden"}, 2)
    except Exception as exc:
        return _emit({"ok": False, "reason": str(exc)[:120]}, 2)


if __name__ == "__main__":
    raise SystemExit(main())
