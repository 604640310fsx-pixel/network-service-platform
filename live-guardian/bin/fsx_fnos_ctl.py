#!/usr/bin/env python3
"""
Minimal isolated fnOS Linux operator controller for single-tenant `xr30-fsx` Feishu WS bot
and separately opt-in passive collector (`collector_and_guard.py --sample-passive-collector`).

Reuses the existing original `feishu_ws_bot.py` and `collector_and_guard.py` strictly in sample_guard_mode:
  - ZERO legacy remote writes / active probes / port 443 / default production paths (`18799`, prod dirs).
  - ZERO external dependencies (Python 3.11 stdlib only), ZERO daemon platform, ZERO crontab auto-writes.
  - Bot-only mode remains the default (`allow_sample_passive_collector` defaults OFF / fail-closed).
  - Exclusive kernel `flock` locks inherited by real child processes (`pass_fds`), completely separate between
    bot (`xr30-fsx-ws.live.lock`) and opt-in passive collector (`xr30-fsx-collector.live.lock`):
      * duplicate `start` / `collector-start` is fail-safe (`already_running`, exits 0 without spawning a second process);
      * `stop` / `collector-stop` verifies BOTH live lock held AND exact process identity
        (UID + cmdline + scope + Linux start ticks) before sending SIGTERM, refusing stale or unrelated PIDs.
  - Bot actions: `preflight`, `enroll`, `start`, `status`, `stop`, `cron-line`.
  - Opt-in collector actions: `collector-preflight`, `collector-run`, `collector-start`,
    `collector-status`, `collector-stop`, `collector-cron-line`.
"""
import argparse
import errno
import fcntl
import json
import os
import pwd
import re
import shlex
import signal
import socket
import stat
import subprocess
import sys
import time

FORBIDDEN_HOME_PREFIXES = (
    "/opt/offline-path-1",
    "/etc",
    "/usr",
    "/bin",
    "/sbin",
    "/System",
    "/Library",
)


def _norm_abs_no_dotdot(raw, label):
    s = str(raw or "").strip()
    if not s or "\x00" in s or not os.path.isabs(s) or ".." in s.split("/"):
        raise ValueError(f"invalid_{label}_path")
    return os.path.normpath(s)


def _check_not_forbidden(path_real, label):
    for pref in FORBIDDEN_HOME_PREFIXES:
        if path_real == pref or path_real.startswith(pref + "/"):
            raise ValueError(f"forbidden_{label}_prefix")


COLLECTOR_ACTIONS = frozenset({
    "collector-preflight",
    "collector-run",
    "collector-start",
    "collector-status",
    "collector-stop",
    "collector-cron-line",
})


def resolve_paths(args):
    is_collector_action = getattr(args, "action", "") in COLLECTOR_ACTIONS
    raw_home = (args.home or os.environ.get("LIVE_GUARDIAN_HOME") or "").strip()
    raw_creds = (args.creds_dir or os.environ.get("FSX_CREDS_DIR") or "").strip()
    if not raw_home:
        raise ValueError("missing_explicit_home_dir")
    if (not is_collector_action) and not raw_creds:
        raise ValueError("missing_explicit_creds_dir")

    home_norm = _norm_abs_no_dotdot(raw_home, "home")
    if os.path.islink(home_norm) or not os.path.isdir(home_norm):
        raise ValueError("home_dir_missing_or_symlink")
    home_real = os.path.realpath(home_norm)
    _check_not_forbidden(home_real, "home")

    vip_root = os.path.join(home_real, "vip-workspaces")
    vip_real = os.path.realpath(vip_root) if os.path.exists(vip_root) else os.path.abspath(vip_root)

    creds_real = ""
    if raw_creds:
        creds_norm = _norm_abs_no_dotdot(raw_creds, "creds_dir")
        if os.path.islink(creds_norm) or not os.path.isdir(creds_norm):
            raise ValueError("creds_dir_missing_or_symlink")
        st_c = os.lstat(creds_norm)
        if not stat.S_ISDIR(st_c.st_mode) or stat.S_ISLNK(st_c.st_mode):
            raise ValueError("creds_dir_missing_or_symlink")
        if st_c.st_uid != os.getuid():
            raise ValueError("creds_dir_owner_mismatch")
        if (st_c.st_mode & 0o777) != 0o700:
            raise ValueError("creds_dir_mode_must_be_0700")
        creds_real = os.path.realpath(creds_norm)
        _check_not_forbidden(creds_real, "creds_dir")
        if creds_real == vip_real or creds_real.startswith(vip_real + os.sep) or "/vip-workspaces/" in (creds_real + "/"):
            raise ValueError("creds_dir_inside_vip_workspaces")

    raw_bot = (args.bot_script or os.path.join(home_real, "bin", "feishu_ws_bot.py")).strip()
    bot_real = ""
    if not is_collector_action:
        bot_norm = _norm_abs_no_dotdot(raw_bot, "bot_script")
        if os.path.islink(bot_norm) or not os.path.isfile(bot_norm):
            raise ValueError("bot_script_missing_or_symlink")
        bot_real = os.path.realpath(bot_norm)
    elif os.path.isfile(raw_bot) and not os.path.islink(raw_bot):
        bot_real = os.path.realpath(raw_bot)

    raw_collector = (getattr(args, "collector_script", "") or os.path.join(home_real, "bin", "collector_and_guard.py")).strip()
    collector_real = ""
    if is_collector_action:
        poll_sec = getattr(args, "collector_poll_interval", 60)
        if isinstance(poll_sec, bool) or not isinstance(poll_sec, int) or not (15 <= poll_sec <= 3600):
            raise ValueError("invalid_collector_poll_interval")
        col_norm = _norm_abs_no_dotdot(raw_collector, "collector_script")
        if os.path.islink(col_norm) or not os.path.isfile(col_norm):
            raise ValueError("collector_script_missing_or_symlink")
        collector_real = os.path.realpath(col_norm)
    elif os.path.isfile(raw_collector) and not os.path.islink(raw_collector):
        collector_real = os.path.realpath(raw_collector)

    py_bin = (args.python_bin or sys.executable).strip()
    if not py_bin or not os.path.isabs(py_bin) or not os.access(py_bin, os.X_OK):
        raise ValueError("python_bin_invalid")

    run_dir = os.path.join(home_real, "run")
    log_dir = os.path.join(home_real, "logs")
    if os.path.islink(run_dir) or os.path.islink(log_dir):
        raise ValueError("run_or_log_dir_symlink_forbidden")
    os.makedirs(run_dir, mode=0o700, exist_ok=True)
    os.makedirs(log_dir, mode=0o700, exist_ok=True)

    cfg_path = os.path.join(home_real, "config", "guardian_config.json")
    cid_re = re.compile(r"^[a-z0-9][a-z0-9_-]{1,31}$")
    cfg_cid = ""
    cfg_doc_init = _read_json_safe(cfg_path)
    if isinstance(cfg_doc_init, dict):
        vips_init = cfg_doc_init.get("vip_customers") or {}
        evips_init = [(k, v) for k, v in vips_init.items() if isinstance(v, dict) and v.get("enabled", True)]
        if len(evips_init) == 1:
            ck, cv = evips_init[0]
            cs = str(cv.get("client_id") or ck).strip()
            if cs == ck and cid_re.fullmatch(cs):
                cfg_cid = cs
    arg_cid = str(getattr(args, "client_id", "") or "").strip()
    if arg_cid and not cid_re.fullmatch(arg_cid):
        raise ValueError("client_id_invalid")
    if arg_cid and cfg_cid and arg_cid != cfg_cid:
        raise ValueError("client_id_config_mismatch")
    eff_cid = arg_cid or cfg_cid
    if not eff_cid:
        bname = os.path.basename(os.path.normpath(home_real))
        if cid_re.fullmatch(bname):
            eff_cid = bname
    if not eff_cid:
        raise ValueError("client_id_unresolvable")

    if eff_cid == "xr30-fsx":
        ws_prefix = "xr30-fsx-ws"
        col_prefix = "xr30-fsx-collector"
        ws_cron_tag = "# nsp-xr30-fsx-ws"
        col_cron_tag = "# nsp-xr30-fsx-collector"
    else:
        ws_prefix = f"{eff_cid}-ws"
        col_prefix = f"{eff_cid}-collector"
        ws_cron_tag = f"# nsp-lg-ws:{eff_cid}"
        col_cron_tag = f"# nsp-lg-collector:{eff_cid}"

    # Shared crontab lock path bound to actual crontab owner (same OS UID -> single shared lock across tenants)
    explicit_ct_lock = str(getattr(args, "crontab_lock_file", "") or "").strip()
    if explicit_ct_lock:
        cron_lock = _norm_abs_no_dotdot(explicit_ct_lock, "crontab_lock_file")
        if os.path.islink(cron_lock):
            raise ValueError("crontab_lock_file_symlink_forbidden")
        _check_not_forbidden(os.path.realpath(os.path.dirname(cron_lock)), "crontab_lock_dir")
    else:
        euid = os.geteuid()
        try:
            acct_home = os.path.realpath(pwd.getpwuid(euid).pw_dir)
        except Exception:
            acct_home = os.path.realpath(os.path.expanduser("~"))
        if not acct_home or not os.path.isabs(acct_home):
            raise ValueError("crontab_owner_home_unresolvable")
        cron_lock = os.path.join(acct_home, f".nsp-crontab-uid-{euid}.lock")

    return {
        "client_id": eff_cid,
        "home": home_real,
        "creds_dir": creds_real,
        "bot_script": bot_real,
        "collector_script": collector_real,
        "python_bin": py_bin,
        "cfg_path": cfg_path,
        "run_dir": run_dir,
        "log_dir": log_dir,
        "ctl_lock": os.path.join(run_dir, f"{ws_prefix}.ctl.lock"),
        "live_lock": os.path.join(run_dir, f"{ws_prefix}.live.lock"),
        "pid_file": os.path.join(run_dir, f"{ws_prefix}.pid.json"),
        "daemon_log": os.path.join(log_dir, f"{ws_prefix}.daemon.log"),
        "ws_cron_log": os.path.join(log_dir, f"{ws_prefix}.cron.log"),
        "ws_cron_tag": ws_cron_tag,
        "crontab_lock": cron_lock,
        "collector_ctl_lock": os.path.join(run_dir, f"{col_prefix}.ctl.lock"),
        "collector_live_lock": os.path.join(run_dir, f"{col_prefix}.live.lock"),
        "collector_pid_file": os.path.join(run_dir, f"{col_prefix}.pid.json"),
        "collector_daemon_log": os.path.join(log_dir, f"{col_prefix}.daemon.log"),
        "collector_cron_log": os.path.join(log_dir, f"{col_prefix}.cron.log"),
        "collector_cron_tag": col_cron_tag,
    }


def _read_json_safe(path):
    try:
        if not os.path.isfile(path) or os.path.islink(path):
            return None
        with open(path, "r", encoding="utf-8") as f:
            obj = json.load(f)
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def _write_json_atomic_0600(path, doc):
    tmp = f"{path}.tmp.{os.getpid()}"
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
    finally:
        os.close(fd)
    os.replace(tmp, path)


def _clean_env(paths, synthetic_loopback_api=""):
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", paths["home"]),
        "LANG": os.environ.get("LANG", "C.UTF-8"),
        "LIVE_GUARDIAN_HOME": paths["home"],
    }
    if synthetic_loopback_api:
        env["LIVE_GUARDIAN_ALLOW_LOOPBACK_SYNTHETIC_FEISHU"] = "1"
    return env


def _build_bot_args(paths, args, mode):
    cmd = [
        paths["python_bin"], "-I", "-B", paths["bot_script"],
    ]
    if mode == "preflight":
        cmd.append("--preflight-sample")
        cmd.extend(["--sample-creds-dir", paths["creds_dir"]])
        cmd.extend(["--sample-cred-file", args.cred_mode])
        cmd.extend(["--sample-chat-file", args.cred_mode])
    elif mode == "enroll":
        eff_app_mode = args.cred_mode or "enroll"
        cmd.append("--run-sample-ws")
        cmd.extend(["--sample-creds-dir", paths["creds_dir"]])
        # Default `enroll` prompts hidden TTY for first-time App + chat enroll; explicit `--cred-mode use enroll`
        # reuses existing 0600 App cred file without overwrite and enrolls ONLY the chat_id recovery file.
        cmd.extend(["--sample-cred-file", eff_app_mode])
        cmd.extend(["--sample-chat-file", "enroll"])
    else:
        cmd.append("--run-sample-ws")
        cmd.extend(["--sample-creds-dir", paths["creds_dir"]])
        cmd.extend(["--sample-cred-file", mode])
        cmd.extend(["--sample-chat-file", mode])
    if args.synthetic_loopback_api:
        cmd.extend(["--synthetic-loopback-api", args.synthetic_loopback_api])
    else:
        cmd.extend(["--feishu-api-base", args.feishu_api_base])
    if args.expected_bot_name:
        cmd.extend(["--expected-bot-name", args.expected_bot_name])
    return cmd


def _probe_live_lock_held(live_lock_path):
    """Returns True iff another live process currently holds the kernel flock on live_lock_path."""
    fd = os.open(live_lock_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        except OSError as e:
            if e.errno in (errno.EACCES, errno.EAGAIN):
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
    """Reads live process UID, command line, and Linux start ticks without shelling out."""
    if not isinstance(pid, int) or pid <= 1:
        return None
    # Preferred on Linux fnOS: direct /proc inspection
    proc_dir = f"/proc/{pid}"
    if os.path.isdir(proc_dir):
        try:
            st = os.stat(proc_dir)
            with open(f"{proc_dir}/cmdline", "rb") as f:
                argv = [p.decode("utf-8", errors="replace") for p in f.read().split(b"\x00") if p]
            start_ticks = ""
            with open(f"{proc_dir}/stat", "r", encoding="utf-8", errors="replace") as f:
                stat_txt = f.read()
            rp = stat_txt.rfind(")")
            if rp != -1:
                fields = stat_txt[rp + 2:].split()
                if len(fields) > 19:
                    start_ticks = fields[19]
            return {"uid": st.st_uid, "cmdline": " ".join(argv), "argv": argv, "start_ticks": start_ticks, "source": "procfs"}
        except Exception:
            return None

    # POSIX/Darwin fallback for offline tests: `ps -ww -p <pid> -o uid=,command=` (prevent 80-col truncation)
    try:
        pr = subprocess.run(
            ["ps", "-ww", "-p", str(pid), "-o", "uid=,command="],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=3,
        )
        if pr.returncode != 0:
            return None
        line = (pr.stdout or "").strip()
        if not line:
            return None
        parts = line.split(None, 1)
        if len(parts) < 2:
            return None
        return {"uid": int(parts[0]), "cmdline": parts[1], "argv": parts[1].split(), "start_ticks": "", "source": "ps"}
    except Exception:
        return None


def _verify_pid_matches_bot(pid_doc, paths):
    if not isinstance(pid_doc, dict):
        return False, "pid_file_missing_or_invalid"
    pid = pid_doc.get("pid")
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1:
        return False, "invalid_pid"
    if not _proc_pid_alive(pid):
        return False, "pid_not_alive"
    if pid_doc.get("home") != paths["home"] or pid_doc.get("creds_dir") != paths["creds_dir"]:
        return False, "pid_file_scope_mismatch"
    if pid_doc.get("bot_script") != paths["bot_script"]:
        return False, "pid_file_bot_script_mismatch"
    ident = _read_proc_identity(pid)
    if not ident:
        return False, "proc_identity_unreadable"
    if ident["uid"] != os.getuid():
        return False, "proc_uid_mismatch"
    cmd_s = ident["cmdline"]
    if (
        paths["bot_script"] not in cmd_s
        or "--run-sample-ws" not in cmd_s
        or paths["creds_dir"] not in cmd_s
    ):
        return False, "proc_cmdline_mismatch"
    rec_ticks = str(pid_doc.get("start_ticks") or "")
    if rec_ticks and ident.get("start_ticks") and rec_ticks != ident["start_ticks"]:
        return False, "proc_start_ticks_mismatch"
    return True, "verified"


def _verify_pid_matches_collector(pid_doc, paths):
    if not isinstance(pid_doc, dict):
        return False, "pid_file_missing_or_invalid"
    pid = pid_doc.get("pid")
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1:
        return False, "invalid_pid"
    if not _proc_pid_alive(pid):
        return False, "pid_not_alive"
    if pid_doc.get("home") != paths["home"]:
        return False, "pid_file_scope_mismatch"
    if not paths.get("collector_script") or pid_doc.get("collector_script") != paths["collector_script"]:
        return False, "pid_file_collector_script_mismatch"
    ident = _read_proc_identity(pid)
    if not ident:
        return False, "proc_identity_unreadable"
    if ident["uid"] != os.getuid():
        return False, "proc_uid_mismatch"
    cmd_s = ident["cmdline"]
    if (
        paths["collector_script"] not in cmd_s
        or "--sample-passive-collector" not in cmd_s
    ):
        return False, "proc_cmdline_mismatch"
    rec_ticks = str(pid_doc.get("start_ticks") or "")
    if rec_ticks and ident.get("start_ticks") and rec_ticks != ident["start_ticks"]:
        return False, "proc_start_ticks_mismatch"
    return True, "verified"


def _tcp_port_open(port):
    if not isinstance(port, int) or not (1024 <= port <= 65535):
        return False
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.3):
            return True
    except OSError:
        return False


def _read_cfg_summary(paths):
    cfg = _read_json_safe(paths["cfg_path"]) or {}
    fapp = cfg.get("feishu_app") or {}
    vips = cfg.get("vip_customers") or {}
    evips = [v for v in vips.values() if isinstance(v, dict) and v.get("enabled", True)]
    v0 = evips[0] if len(evips) == 1 else {}
    raw_port = fapp.get("local_menu_port")
    try:
        port = int(raw_port) if raw_port is not None else 0
    except Exception:
        port = 0
    return {
        "sample_guard_mode": bool(cfg.get("sample_guard_mode")),
        "local_menu_host": str(fapp.get("local_menu_host") or "127.0.0.1"),
        "local_menu_port": port,
        "allow_local_menu_http": bool(fapp.get("allow_local_menu_http", False)),
        "public_menu_base_url": str(fapp.get("public_menu_base_url") or ""),
        "collector_enabled": bool(v0.get("allow_sample_passive_collector") is True),
        "collector_ssh_fetch_enabled": bool(v0.get("allow_sample_passive_ssh_fetch") is True),
        "archive_card_emitter_enabled": bool(v0.get("allow_sample_archive_card_emitter") is True),
    }


def _run_preflight(paths, args, cred_mode="use", inherit_stdin_for_enroll=False):
    ns = argparse.Namespace(**vars(args))
    ns.cred_mode = cred_mode
    cmd = _build_bot_args(paths, ns, "preflight")
    # ONLY interactive `--cred-mode enroll` preflight inherits real stdin so sys.stdin.isatty() checks the real TTY (e.g. ssh -tt);
    # `use` and daemon `start` ALWAYS stay strictly stdin=DEVNULL.
    use_stdin = None if (inherit_stdin_for_enroll and cred_mode == "enroll") else subprocess.DEVNULL
    pr = subprocess.run(
        cmd,
        stdin=use_stdin,
        capture_output=True,
        text=True,
        env=_clean_env(paths, args.synthetic_loopback_api),
        timeout=15,
    )
    if pr.returncode != 0:
        return False, {"returncode": pr.returncode, "stderr": (pr.stderr or "").strip()[:400]}
    try:
        doc = json.loads(pr.stdout)
    except Exception:
        return False, {"error": "preflight_output_unparseable"}
    return bool(doc.get("ready_for_live_ws")), doc


def cmd_preflight(paths, args):
    eff_mode = args.cred_mode or "use"
    ok, doc = _run_preflight(
        paths,
        args,
        cred_mode=eff_mode,
        inherit_stdin_for_enroll=(eff_mode == "enroll"),
    )
    cfg_sum = _read_cfg_summary(paths)
    out = {
        "action": "preflight",
        "ready": ok,
        "home": paths["home"],
        "creds_dir": paths["creds_dir"],
        "bot_script": paths["bot_script"],
        "collector_enabled": cfg_sum["collector_enabled"],
        "preflight": doc,
    }
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0 if ok else 2


def cmd_status(paths, args):
    lock_held = _probe_live_lock_held(paths["live_lock"])
    pid_doc = _read_json_safe(paths["pid_file"])
    pid = pid_doc.get("pid") if isinstance(pid_doc, dict) else None
    id_ok, id_reason = _verify_pid_matches_bot(pid_doc, paths) if pid_doc else (False, "no_pid_file")
    cfg_sum = _read_cfg_summary(paths)
    menu_open = _tcp_port_open(cfg_sum["local_menu_port"]) if cfg_sum["allow_local_menu_http"] else False
    running = bool(lock_held and id_ok)
    col_lock_held = _probe_live_lock_held(paths["collector_live_lock"]) if os.path.exists(paths["collector_live_lock"]) else False
    col_pid_doc = _read_json_safe(paths["collector_pid_file"])
    col_pid = col_pid_doc.get("pid") if isinstance(col_pid_doc, dict) else None
    col_id_ok, col_id_reason = _verify_pid_matches_collector(col_pid_doc, paths) if col_pid_doc else (False, "no_pid_file")
    col_running = bool(col_lock_held and col_id_ok)
    out = {
        "action": "status",
        "running": running,
        "lock_held": lock_held,
        "pid": pid if running else None,
        "pid_file_pid": pid,
        "pid_identity_verified": id_ok,
        "pid_identity_reason": id_reason,
        "home": paths["home"],
        "creds_dir": paths["creds_dir"],
        "bot_script": paths["bot_script"],
        "local_menu_host": cfg_sum["local_menu_host"],
        "local_menu_port": cfg_sum["local_menu_port"],
        "menu_port_listening": menu_open,
        "public_menu_base_url": cfg_sum["public_menu_base_url"],
        "collector_enabled": cfg_sum["collector_enabled"],
        "collector_running": col_running,
        "collector_pid": col_pid if col_running else None,
        "collector_pid_identity_verified": col_id_ok,
        "collector_pid_identity_reason": col_id_reason,
        "archive_card_emitter_enabled": cfg_sum["archive_card_emitter_enabled"],
        "daemon_log": paths["daemon_log"],
        "collector_daemon_log": paths["collector_daemon_log"],
    }
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def cmd_enroll(paths, args):
    eff_app_mode = args.cred_mode or "enroll"
    if eff_app_mode == "enroll" and not sys.stdin.isatty():
        sys.stderr.write(json.dumps({"status": "error", "error_category": "enroll_requires_interactive_tty"}, ensure_ascii=False) + "\n")
        return 2
    live_fd = -1
    ctl_fd = os.open(paths["ctl_lock"], os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        fcntl.flock(ctl_fd, fcntl.LOCK_EX)
        cand_fd = os.open(paths["live_lock"], os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            fcntl.flock(cand_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (BlockingIOError, OSError) as e:
            os.close(cand_fd)
            if isinstance(e, BlockingIOError) or e.errno in (errno.EACCES, errno.EAGAIN):
                sys.stderr.write(json.dumps({"status": "error", "error_category": "stop_running_daemon_before_enroll"}, ensure_ascii=False) + "\n")
                return 2
            raise
        live_fd = cand_fd
    finally:
        try:
            fcntl.flock(ctl_fd, fcntl.LOCK_UN)
        except Exception:
            pass
        os.close(ctl_fd)

    child = None
    prev_term = signal.getsignal(signal.SIGTERM)
    try:
        cmd = _build_bot_args(paths, args, "enroll")
        child = subprocess.Popen(cmd, env=_clean_env(paths, args.synthetic_loopback_api))

        def _forward_term(_sig, _frame):
            if child is not None and child.poll() is None:
                try:
                    child.terminate()
                except Exception:
                    pass

        signal.signal(signal.SIGTERM, _forward_term)
        return child.wait()
    except KeyboardInterrupt:
        if child is not None and child.poll() is None:
            try:
                child.terminate()
                child.wait(timeout=3)
            except Exception:
                pass
        return 130
    finally:
        signal.signal(signal.SIGTERM, prev_term)
        if child is not None and child.poll() is None:
            try:
                child.terminate()
                child.wait(timeout=3)
            except Exception:
                try:
                    child.kill()
                    child.wait(timeout=2)
                except Exception:
                    pass
        try:
            fcntl.flock(live_fd, fcntl.LOCK_UN)
        except Exception:
            pass
        os.close(live_fd)


def cmd_start(paths, args):
    ctl_fd = os.open(paths["ctl_lock"], os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        fcntl.flock(ctl_fd, fcntl.LOCK_EX)
        # Try acquiring live_lock non-blocking; if held, this tenant's bot is already running!
        live_fd = os.open(paths["live_lock"], os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            try:
                fcntl.flock(live_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except (BlockingIOError, OSError) as e:
                if isinstance(e, BlockingIOError) or e.errno in (errno.EACCES, errno.EAGAIN):
                    pid_doc = _read_json_safe(paths["pid_file"]) or {}
                    id_ok, id_reason = _verify_pid_matches_bot(pid_doc, paths)
                    out = {
                        "action": "start",
                        "status": "already_running" if id_ok else "lock_held_by_enroll_or_unverified_session",
                        "pid": pid_doc.get("pid") if id_ok else None,
                        "pid_identity_verified": id_ok,
                        "pid_identity_reason": id_reason,
                        "home": paths["home"],
                        "creds_dir": paths["creds_dir"],
                        "collector_enabled": False,
                    }
                    print(json.dumps(out, ensure_ascii=False, indent=2))
                    return 0 if id_ok else 2
                raise

            # Preflight read-only before launching background daemon
            pre_ok, pre_doc = _run_preflight(paths, args, cred_mode="use")
            if not pre_ok:
                out = {
                    "action": "start",
                    "status": "blocked_preflight_failed",
                    "home": paths["home"],
                    "creds_dir": paths["creds_dir"],
                    "preflight": pre_doc,
                }
                sys.stderr.write(json.dumps(out, ensure_ascii=False, indent=2) + "\n")
                return 2

            # Open append-only 0600 daemon log
            log_fd = os.open(paths["daemon_log"], os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0), 0o600)
            os.fchmod(log_fd, 0o600)
            cmd = _build_bot_args(paths, args, "use")
            try:
                proc = subprocess.Popen(
                    cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=log_fd,
                    stderr=log_fd,
                    env=_clean_env(paths, args.synthetic_loopback_api),
                    start_new_session=True,
                    pass_fds=(live_fd,),
                )
            finally:
                os.close(log_fd)

            # Briefly verify child did not exit immediately on boot error
            time.sleep(0.35)
            rc_early = proc.poll()
            if rc_early is not None:
                try:
                    if os.path.isfile(paths["pid_file"]):
                        os.unlink(paths["pid_file"])
                except Exception:
                    pass
                out = {
                    "action": "start",
                    "status": "failed_early_exit",
                    "returncode": rc_early,
                    "daemon_log": paths["daemon_log"],
                }
                sys.stderr.write(json.dumps(out, ensure_ascii=False, indent=2) + "\n")
                return 2

            ident = _read_proc_identity(proc.pid) or {}
            pid_doc = {
                "schema_version": 1,
                "pid": proc.pid,
                "uid": os.getuid(),
                "home": paths["home"],
                "creds_dir": paths["creds_dir"],
                "bot_script": paths["bot_script"],
                "start_ticks": ident.get("start_ticks", ""),
                "started_at_epoch": int(time.time()),
                "collector_enabled": False,
            }
            _write_json_atomic_0600(paths["pid_file"], pid_doc)
            out = {
                "action": "start",
                "status": "started",
                "pid": proc.pid,
                "home": paths["home"],
                "creds_dir": paths["creds_dir"],
                "daemon_log": paths["daemon_log"],
                "collector_enabled": False,
            }
            print(json.dumps(out, ensure_ascii=False, indent=2))
            return 0
        finally:
            # Close parent's copy of live_fd; running child retains the kernel flock until exit!
            os.close(live_fd)
    finally:
        fcntl.flock(ctl_fd, fcntl.LOCK_UN)
        os.close(ctl_fd)


def cmd_stop(paths, args):
    ctl_fd = os.open(paths["ctl_lock"], os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        fcntl.flock(ctl_fd, fcntl.LOCK_EX)
        lock_held = _probe_live_lock_held(paths["live_lock"])
        pid_doc = _read_json_safe(paths["pid_file"])
        if not lock_held:
            # Lock is NOT held -> tracked bot is NOT running! NEVER signal any PID from a stale pid file.
            cleaned = False
            if os.path.isfile(paths["pid_file"]) and not os.path.islink(paths["pid_file"]):
                try:
                    os.unlink(paths["pid_file"])
                    cleaned = True
                except Exception:
                    pass
            out = {
                "action": "stop",
                "status": "already_stopped",
                "stale_pid_file_cleaned": cleaned,
                "signaled_pid": None,
            }
            print(json.dumps(out, ensure_ascii=False, indent=2))
            return 0

        id_ok, id_reason = _verify_pid_matches_bot(pid_doc, paths)
        if not id_ok:
            out = {
                "action": "stop",
                "status": "refused_unverified_pid",
                "reason": id_reason,
                "signaled_pid": None,
            }
            sys.stderr.write(json.dumps(out, ensure_ascii=False, indent=2) + "\n")
            return 2

        target_pid = pid_doc["pid"]
        os.kill(target_pid, signal.SIGTERM)
        deadline = time.monotonic() + float(args.stop_timeout)
        stopped = False
        while time.monotonic() < deadline:
            if not _probe_live_lock_held(paths["live_lock"]) and not _proc_pid_alive(target_pid):
                stopped = True
                break
            time.sleep(0.1)

        if not stopped:
            out = {
                "action": "stop",
                "status": "stop_timeout_still_running",
                "pid": target_pid,
            }
            sys.stderr.write(json.dumps(out, ensure_ascii=False, indent=2) + "\n")
            return 2

        try:
            if os.path.isfile(paths["pid_file"]) and not os.path.islink(paths["pid_file"]):
                os.unlink(paths["pid_file"])
        except Exception:
            pass
        out = {
            "action": "stop",
            "status": "stopped",
            "signaled_pid": target_pid,
        }
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0
    finally:
        fcntl.flock(ctl_fd, fcntl.LOCK_UN)
        os.close(ctl_fd)


def _build_ws_cron_spec(paths, args):
    ctl_script = os.path.realpath(os.path.abspath(__file__))
    start_cmd = " ".join(
        shlex.quote(p)
        for p in (
            paths["python_bin"],
            "-I",
            "-B",
            ctl_script,
            "--home",
            paths["home"],
            "--client-id",
            paths["client_id"],
            "--creds-dir",
            paths["creds_dir"],
            "--bot-script",
            paths["bot_script"],
            "--feishu-api-base",
            args.feishu_api_base,
            "--expected-bot-name",
            args.expected_bot_name,
            "start",
        )
    )
    cron_log = paths["ws_cron_log"]
    tag = paths["ws_cron_tag"]
    cron_entry = f"@reboot sleep 15 && {start_cmd} >> {shlex.quote(cron_log)} 2>&1 {tag}"
    anchor_re = f" {re.escape(tag)}$"
    return tag, anchor_re, [cron_entry]


def _build_locked_crontab_shell_cmd(cron_lock: str, anchor_re: str, entries: list, remove_only: bool = False) -> str:
    """
    Builds a single flock-serialized shell command covering read -> filter -> write -> exact readback:
      - Treats ONLY `no crontab for` as an empty/new crontab; aborts without writing on any other `crontab -l` error.
      - Accepts `grep -Ev` rc=0 (lines kept) or rc=1 (empty kept set); aborts without writing on any rc>=2 filter error.
      - Verifies readback `crontab -l` succeeds and matches the expected merged crontab (normalizing trailing newline only).
    """
    q_re = shlex.quote(anchor_re)
    append_part = ""
    if not remove_only:
        fmt = "\\n".join(["%s"] * len(entries)) + "\\n"
        q_entries = " ".join(shlex.quote(e) for e in entries)
        append_part = f'printf "{fmt}" {q_entries} >> "$next"; '
    inner = (
        'set -eu; '
        'err=$(mktemp) || exit 1; '
        'cur=$(mktemp) || { rm -f "$err"; exit 1; }; '
        'next=$(mktemp) || { rm -f "$err" "$cur"; exit 1; }; '
        'got=$(mktemp) || { rm -f "$err" "$cur" "$next"; exit 1; }; '
        'trap \'rm -f "$err" "$cur" "$next" "$got"\' EXIT; '
        'if crontab -l >"$cur" 2>"$err"; then :; '
        'elif grep -qi "no crontab for" < "$err"; then : >"$cur"; '
        'else cat "$err" >&2; exit 1; fi; '
        ': >"$next"; '
        'if [ -s "$cur" ]; then '
        f'rc=0; grep -Ev {q_re} < "$cur" >"$next" || rc=$?; '
        'if [ "$rc" -ne 0 ] && [ "$rc" -ne 1 ]; then exit "$rc"; fi; '
        'fi; '
        'if [ -s "$next" ] && [ -n "$(tail -c 1 "$next")" ]; then printf "\\n" >> "$next"; fi; '
        f'{append_part}'
        'crontab - < "$next"; '
        'if crontab -l >"$got" 2>"$err"; then :; '
        'elif [ ! -s "$next" ] && grep -qi "no crontab for" < "$err"; then : >"$got"; '
        'else cat "$err" >&2; exit 1; fi; '
        'if [ -s "$got" ] && [ -n "$(tail -c 1 "$got")" ]; then printf "\\n" >> "$got"; fi; '
        'cmp -s "$next" "$got"'
    )
    return f'flock -x {shlex.quote(cron_lock)} sh -c {shlex.quote(inner)}'


def cmd_cron_line(paths, args):
    tag, anchor_re, entries = _build_ws_cron_spec(paths, args)
    cron_entry = entries[0]
    cron_lock = paths["crontab_lock"]
    out = {
        "action": "cron-line",
        "client_id": paths["client_id"],
        "crontab_modified": False,
        "cron_tag": tag,
        "crontab_lock": cron_lock,
        "cron_entry": cron_entry,
        "safe_append_command": _build_locked_crontab_shell_cmd(cron_lock, anchor_re, entries, remove_only=False),
        "safe_remove_command": _build_locked_crontab_shell_cmd(cron_lock, anchor_re, entries, remove_only=True),
    }
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def _build_collector_args(paths, args, mode):
    cmd = [paths["python_bin"], "-I", "-B", paths["collector_script"]]
    if mode == "preflight":
        cmd.append("--preflight-sample-passive-collector")
    else:
        poll_sec = int(getattr(args, "collector_poll_interval", 60) or 60)
        if not (15 <= poll_sec <= 3600):
            raise ValueError("invalid_collector_poll_interval")
        cmd.extend(["--sample-passive-collector", "--poll-interval-sec", str(poll_sec)])
        if mode == "run" and getattr(args, "collector_once", False):
            cmd.append("--once")
    return cmd


def _run_collector_preflight(paths, args):
    cmd = _build_collector_args(paths, args, "preflight")
    pr = subprocess.run(
        cmd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        env=_clean_env(paths, ""),
        timeout=15,
    )
    if pr.returncode != 0:
        err_txt = (pr.stderr or pr.stdout or "").strip()
        try:
            doc = json.loads(err_txt)
            return False, doc
        except Exception:
            return False, {"returncode": pr.returncode, "stderr": err_txt[:400]}
    try:
        doc = json.loads(pr.stdout)
    except Exception:
        return False, {"error": "collector_preflight_output_unparseable"}
    return bool(doc.get("ready")), doc


def cmd_collector_preflight(paths, args):
    ok, doc = _run_collector_preflight(paths, args)
    out = {
        "action": "collector-preflight",
        "ready": ok,
        "home": paths["home"],
        "collector_script": paths["collector_script"],
        "preflight": doc,
    }
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0 if ok else 2


def cmd_collector_status(paths, args):
    lock_held = _probe_live_lock_held(paths["collector_live_lock"])
    pid_doc = _read_json_safe(paths["collector_pid_file"])
    pid = pid_doc.get("pid") if isinstance(pid_doc, dict) else None
    id_ok, id_reason = _verify_pid_matches_collector(pid_doc, paths) if pid_doc else (False, "no_pid_file")
    cfg_sum = _read_cfg_summary(paths)
    running = bool(lock_held and id_ok)
    out = {
        "action": "collector-status",
        "running": running,
        "lock_held": lock_held,
        "pid": pid if running else None,
        "pid_file_pid": pid,
        "pid_identity_verified": id_ok,
        "pid_identity_reason": id_reason,
        "home": paths["home"],
        "collector_script": paths["collector_script"],
        "collector_enabled": cfg_sum["collector_enabled"],
        "collector_ssh_fetch_enabled": cfg_sum["collector_ssh_fetch_enabled"],
        "archive_card_emitter_enabled": cfg_sum["archive_card_emitter_enabled"],
        "collector_daemon_log": paths["collector_daemon_log"],
    }
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def cmd_collector_run(paths, args):
    pre_ok, pre_doc = _run_collector_preflight(paths, args)
    if not pre_ok:
        sys.stderr.write(json.dumps({
            "action": "collector-run",
            "status": "blocked_preflight_failed",
            "home": paths["home"],
            "preflight": pre_doc,
        }, ensure_ascii=False, indent=2) + "\n")
        return 2

    live_fd = -1
    ctl_fd = os.open(paths["collector_ctl_lock"], os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        fcntl.flock(ctl_fd, fcntl.LOCK_EX)
        cand_fd = os.open(paths["collector_live_lock"], os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            fcntl.flock(cand_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (BlockingIOError, OSError) as e:
            os.close(cand_fd)
            if isinstance(e, BlockingIOError) or e.errno in (errno.EACCES, errno.EAGAIN):
                sys.stderr.write(json.dumps({"action": "collector-run", "status": "already_running"}, ensure_ascii=False) + "\n")
                return 2
            raise
        live_fd = cand_fd
    finally:
        try:
            fcntl.flock(ctl_fd, fcntl.LOCK_UN)
        except Exception:
            pass
        os.close(ctl_fd)

    child = None
    prev_term = signal.getsignal(signal.SIGTERM)
    try:
        cmd = _build_collector_args(paths, args, "run")
        child = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, env=_clean_env(paths, ""))

        def _forward_term(_sig, _frame):
            if child is not None and child.poll() is None:
                try:
                    child.terminate()
                except Exception:
                    pass

        signal.signal(signal.SIGTERM, _forward_term)
        return child.wait()
    except KeyboardInterrupt:
        if child is not None and child.poll() is None:
            try:
                child.terminate()
                child.wait(timeout=3)
            except Exception:
                pass
        return 130
    finally:
        signal.signal(signal.SIGTERM, prev_term)
        if child is not None and child.poll() is None:
            try:
                child.terminate()
                child.wait(timeout=3)
            except Exception:
                try:
                    child.kill()
                    child.wait(timeout=2)
                except Exception:
                    pass
        try:
            fcntl.flock(live_fd, fcntl.LOCK_UN)
        except Exception:
            pass
        os.close(live_fd)


def cmd_collector_start(paths, args):
    ctl_fd = os.open(paths["collector_ctl_lock"], os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        fcntl.flock(ctl_fd, fcntl.LOCK_EX)
        live_fd = os.open(paths["collector_live_lock"], os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            try:
                fcntl.flock(live_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except (BlockingIOError, OSError) as e:
                if isinstance(e, BlockingIOError) or e.errno in (errno.EACCES, errno.EAGAIN):
                    pid_doc = _read_json_safe(paths["collector_pid_file"]) or {}
                    id_ok, id_reason = _verify_pid_matches_collector(pid_doc, paths)
                    out = {
                        "action": "collector-start",
                        "status": "already_running" if id_ok else "lock_held_by_foreground_or_unverified_session",
                        "pid": pid_doc.get("pid") if id_ok else None,
                        "pid_identity_verified": id_ok,
                        "pid_identity_reason": id_reason,
                        "home": paths["home"],
                        "collector_script": paths["collector_script"],
                    }
                    print(json.dumps(out, ensure_ascii=False, indent=2))
                    return 0 if id_ok else 2
                raise

            pre_ok, pre_doc = _run_collector_preflight(paths, args)
            if not pre_ok:
                out = {
                    "action": "collector-start",
                    "status": "blocked_preflight_failed",
                    "home": paths["home"],
                    "preflight": pre_doc,
                }
                sys.stderr.write(json.dumps(out, ensure_ascii=False, indent=2) + "\n")
                return 2

            log_fd = os.open(
                paths["collector_daemon_log"],
                os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            os.fchmod(log_fd, 0o600)
            cmd = _build_collector_args(paths, args, "start")
            try:
                proc = subprocess.Popen(
                    cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=log_fd,
                    stderr=log_fd,
                    env=_clean_env(paths, ""),
                    start_new_session=True,
                    pass_fds=(live_fd,),
                )
            finally:
                os.close(log_fd)

            time.sleep(0.35)
            rc_early = proc.poll()
            if rc_early is not None:
                try:
                    if os.path.isfile(paths["collector_pid_file"]):
                        os.unlink(paths["collector_pid_file"])
                except Exception:
                    pass
                out = {
                    "action": "collector-start",
                    "status": "failed_early_exit",
                    "returncode": rc_early,
                    "collector_daemon_log": paths["collector_daemon_log"],
                }
                sys.stderr.write(json.dumps(out, ensure_ascii=False, indent=2) + "\n")
                return 2

            ident = _read_proc_identity(proc.pid) or {}
            pid_doc = {
                "schema_version": 1,
                "pid": proc.pid,
                "uid": os.getuid(),
                "home": paths["home"],
                "collector_script": paths["collector_script"],
                "start_ticks": ident.get("start_ticks", ""),
                "started_at_epoch": int(time.time()),
                "poll_interval_sec": int(getattr(args, "collector_poll_interval", 60) or 60),
            }
            _write_json_atomic_0600(paths["collector_pid_file"], pid_doc)
            out = {
                "action": "collector-start",
                "status": "started",
                "pid": proc.pid,
                "home": paths["home"],
                "collector_script": paths["collector_script"],
                "collector_daemon_log": paths["collector_daemon_log"],
                "passive_ssh_fetch_enabled": bool(pre_doc.get("passive_ssh_fetch_enabled")),
            }
            print(json.dumps(out, ensure_ascii=False, indent=2))
            return 0
        finally:
            os.close(live_fd)
    finally:
        fcntl.flock(ctl_fd, fcntl.LOCK_UN)
        os.close(ctl_fd)


def cmd_collector_stop(paths, args):
    ctl_fd = os.open(paths["collector_ctl_lock"], os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        fcntl.flock(ctl_fd, fcntl.LOCK_EX)
        lock_held = _probe_live_lock_held(paths["collector_live_lock"])
        pid_doc = _read_json_safe(paths["collector_pid_file"])
        if not lock_held:
            cleaned = False
            if os.path.isfile(paths["collector_pid_file"]) and not os.path.islink(paths["collector_pid_file"]):
                try:
                    os.unlink(paths["collector_pid_file"])
                    cleaned = True
                except Exception:
                    pass
            out = {
                "action": "collector-stop",
                "status": "already_stopped",
                "stale_pid_file_cleaned": cleaned,
                "signaled_pid": None,
            }
            print(json.dumps(out, ensure_ascii=False, indent=2))
            return 0

        id_ok, id_reason = _verify_pid_matches_collector(pid_doc, paths)
        if not id_ok:
            out = {
                "action": "collector-stop",
                "status": "refused_unverified_pid",
                "reason": id_reason,
                "signaled_pid": None,
            }
            sys.stderr.write(json.dumps(out, ensure_ascii=False, indent=2) + "\n")
            return 2

        target_pid = pid_doc["pid"]
        os.kill(target_pid, signal.SIGTERM)
        deadline = time.monotonic() + float(args.stop_timeout)
        stopped = False
        while time.monotonic() < deadline:
            if not _probe_live_lock_held(paths["collector_live_lock"]) and not _proc_pid_alive(target_pid):
                stopped = True
                break
            time.sleep(0.1)

        if not stopped:
            out = {
                "action": "collector-stop",
                "status": "stop_timeout_still_running",
                "pid": target_pid,
            }
            sys.stderr.write(json.dumps(out, ensure_ascii=False, indent=2) + "\n")
            return 2

        try:
            if os.path.isfile(paths["collector_pid_file"]) and not os.path.islink(paths["collector_pid_file"]):
                os.unlink(paths["collector_pid_file"])
        except Exception:
            pass
        out = {
            "action": "collector-stop",
            "status": "stopped",
            "signaled_pid": target_pid,
        }
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0
    finally:
        fcntl.flock(ctl_fd, fcntl.LOCK_UN)
        os.close(ctl_fd)


def _build_collector_cron_spec(paths, args):
    ctl_script = os.path.realpath(os.path.abspath(__file__))
    poll_sec = int(getattr(args, "collector_poll_interval", 60) or 60)
    if not (15 <= poll_sec <= 3600):
        raise ValueError("invalid_collector_poll_interval")
    start_cmd = " ".join(
        shlex.quote(p)
        for p in (
            paths["python_bin"],
            "-I",
            "-B",
            ctl_script,
            "--home",
            paths["home"],
            "--client-id",
            paths["client_id"],
            "--collector-script",
            paths["collector_script"],
            "--collector-poll-interval",
            str(poll_sec),
            "collector-start",
        )
    )
    cron_log = paths["collector_cron_log"]
    tag = paths["collector_cron_tag"]
    cron_entry_reboot = f"@reboot sleep 20 && {start_cmd} >> {shlex.quote(cron_log)} 2>&1 {tag}"
    cron_entry_watchdog = f"* * * * * {start_cmd} >> {shlex.quote(cron_log)} 2>&1 {tag}"
    anchor_re = f" {re.escape(tag)}$"
    return tag, anchor_re, [cron_entry_reboot, cron_entry_watchdog]


def cmd_collector_cron_line(paths, args):
    try:
        tag, anchor_re, entries = _build_collector_cron_spec(paths, args)
    except ValueError as exc:
        sys.stderr.write(json.dumps({"status": "error", "error_category": str(exc)}, ensure_ascii=False) + "\n")
        return 2
    cron_entry_reboot, cron_entry_watchdog = entries
    cron_lock = paths["crontab_lock"]
    out = {
        "action": "collector-cron-line",
        "client_id": paths["client_id"],
        "crontab_modified": False,
        "cron_tag": tag,
        "crontab_lock": cron_lock,
        "cron_entry_reboot": cron_entry_reboot,
        "cron_entry_watchdog": cron_entry_watchdog,
        "safe_append_command": _build_locked_crontab_shell_cmd(cron_lock, anchor_re, entries, remove_only=False),
        "safe_remove_command": _build_locked_crontab_shell_cmd(cron_lock, anchor_re, entries, remove_only=True),
    }
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def apply_crontab_file_locked(crontab_file: str, lock_file: str, tag: str, entries: list, remove_only: bool = False) -> dict:
    """
    Flock-synchronized, exact end-of-line tag matcher for updating a simulated crontab file.
    Covers read -> merge -> atomic write -> readback under a single shared lock.
    Creates a new file ONLY when absent; aborts without writing on any read/stat/decode error.
    NEVER invokes the host `crontab` binary.
    """
    ct_path = os.path.abspath(str(crontab_file or "").strip())
    if not ct_path or os.path.islink(ct_path):
        raise ValueError("simulated_crontab_path_invalid")
    lk_raw = str(lock_file or "").strip()
    lk_path = (
        os.path.abspath(lk_raw)
        if lk_raw
        else os.path.join(os.path.dirname(ct_path), f".{os.path.basename(ct_path)}.lock")
    )
    if not lk_path or os.path.islink(lk_path):
        raise ValueError("simulated_crontab_lock_path_invalid")
    os.makedirs(os.path.dirname(ct_path), mode=0o700, exist_ok=True)
    os.makedirs(os.path.dirname(lk_path), mode=0o700, exist_ok=True)
    lk_fd = os.open(lk_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.fchmod(lk_fd, 0o600)
        fcntl.flock(lk_fd, fcntl.LOCK_EX)
        existing_lines = []
        if os.path.lexists(ct_path):
            if os.path.islink(ct_path):
                raise ValueError("simulated_crontab_symlink_forbidden")
            try:
                fd_r = os.open(ct_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
                try:
                    fst_r = os.fstat(fd_r)
                    if not stat.S_ISREG(fst_r.st_mode):
                        raise ValueError("simulated_crontab_not_regular_file")
                    chunks = []
                    while True:
                        buf = os.read(fd_r, 65536)
                        if not buf:
                            break
                        chunks.append(buf)
                finally:
                    os.close(fd_r)
                raw_txt = b"".join(chunks).decode("utf-8", errors="strict")
            except UnicodeDecodeError as exc:
                raise ValueError("simulated_crontab_read_failed:UnicodeDecodeError") from exc
            except ValueError:
                raise
            except Exception as exc:
                raise ValueError(f"simulated_crontab_read_failed:{type(exc).__name__}") from exc
            existing_lines = [ln.rstrip("\r\n") for ln in raw_txt.splitlines()]
        suffix = " " + tag
        kept = [ln for ln in existing_lines if not ln.endswith(suffix)]
        removed_count = len(existing_lines) - len(kept)
        final_lines = list(kept) if remove_only else (list(kept) + list(entries))
        payload = ("\n".join(final_lines) + ("\n" if final_lines else "")).encode("utf-8")
        tmp_p = f"{ct_path}.tmp.{os.getpid()}.{int(time.time() * 1000000)}"
        fd_w = os.open(tmp_p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            os.fchmod(fd_w, 0o600)
            os.write(fd_w, payload)
            os.fsync(fd_w)
        finally:
            os.close(fd_w)
        os.replace(tmp_p, ct_path)

        # Readback verification under the same lock
        with open(ct_path, "r", encoding="utf-8") as f_chk:
            readback_lines = [ln.rstrip("\r\n") for ln in f_chk.readlines()]
        if remove_only:
            if any(ln.endswith(suffix) for ln in readback_lines):
                raise ValueError("simulated_crontab_readback_remove_failed")
        else:
            for e in entries:
                if e not in readback_lines:
                    raise ValueError("simulated_crontab_readback_install_failed")

        return {
            "ok": True,
            "simulated_crontab_file": ct_path,
            "crontab_lock_file": lk_path,
            "cron_tag": tag,
            "removed_count": removed_count,
            "added_count": 0 if remove_only else len(entries),
            "total_lines": len(readback_lines),
        }
    finally:
        try:
            fcntl.flock(lk_fd, fcntl.LOCK_UN)
        except Exception:
            pass
        os.close(lk_fd)


def cmd_cron_apply_simulated(paths, args):
    ct_file = str(getattr(args, "simulated_crontab_file", "") or "").strip()
    lk_file = str(getattr(args, "crontab_lock_file", "") or "").strip()
    svc = str(getattr(args, "cron_service", "") or "").strip()
    op = str(getattr(args, "cron_op", "") or "").strip()
    if not ct_file or svc not in ("ws", "collector") or op not in ("install", "remove"):
        sys.stderr.write(json.dumps({"status": "error", "error_category": "invalid_cron_apply_simulated_args"}, ensure_ascii=False) + "\n")
        return 2
    if svc == "ws":
        tag, _re, entries = _build_ws_cron_spec(paths, args)
    else:
        tag, _re, entries = _build_collector_cron_spec(paths, args)
    try:
        res = apply_crontab_file_locked(ct_file, lk_file, tag, entries, remove_only=(op == "remove"))
    except ValueError as exc:
        sys.stderr.write(json.dumps({"status": "error", "error_category": str(exc)}, ensure_ascii=False) + "\n")
        return 2
    res["action"] = "cron-apply-simulated"
    res["client_id"] = paths["client_id"]
    res["service"] = svc
    res["cron_op"] = op
    res["host_crontab_touched"] = False
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def main():
    ap = argparse.ArgumentParser(description="Isolated fnOS Linux controller for per-tenant Feishu WS bot and opt-in passive collector")
    ap.add_argument("--home", default="", help="Explicit isolated LIVE_GUARDIAN_HOME (e.g. /vol1/1000/tenants/<cid>)")
    ap.add_argument("--client-id", default="", help="Explicit tenant client_id (must match guardian_config.json if present)")
    ap.add_argument("--creds-dir", default="", help="Explicit 0700 private creds directory outside vip-workspaces (required for bot actions)")
    ap.add_argument("--bot-script", default="", help="Path to original feishu_ws_bot.py (default: <home>/bin/feishu_ws_bot.py)")
    ap.add_argument("--collector-script", default="", help="Path to collector_and_guard.py (default: <home>/bin/collector_and_guard.py)")
    ap.add_argument("--collector-poll-interval", type=int, default=60, help="Passive collector poll interval in seconds (15..3600; default 60)")
    ap.add_argument("--collector-once", action="store_true", help="Run a single foreground tick for collector-run and exit")
    ap.add_argument("--python-bin", default="", help="Explicit Python 3.11 binary path (default: current sys.executable)")
    ap.add_argument("--feishu-api-base", default="https://open.feishu.cn", help="Feishu API base (default: https://open.feishu.cn)")
    ap.add_argument("--expected-bot-name", default="XR30 测试管家", help="Expected Feishu bot name")
    ap.add_argument("--synthetic-loopback-api", default="", help="Offline loopback synthetic Feishu API URL for tests ONLY")
    ap.add_argument("--cred-mode", choices=["", "use", "enroll"], default="", help="App credential mode (defaults to 'use' for preflight, 'enroll' for enroll; pass '--cred-mode use enroll' to reuse existing 0600 App file without overwrite)")
    ap.add_argument("--stop-timeout", type=float, default=8.0, help="Graceful SIGTERM wait timeout in seconds")
    ap.add_argument("--simulated-crontab-file", default="", help="Explicit simulated crontab file path for offline cron-apply-simulated ONLY (never touches host crontab)")
    ap.add_argument("--crontab-lock-file", default="", help="Explicit flock file path for offline cron-apply-simulated ONLY")
    ap.add_argument("--cron-service", choices=["", "ws", "collector"], default="", help="Service target for cron-apply-simulated")
    ap.add_argument("--cron-op", choices=["", "install", "remove"], default="", help="Operation for cron-apply-simulated")
    ap.add_argument(
        "action",
        choices=[
            "preflight",
            "enroll",
            "start",
            "status",
            "stop",
            "cron-line",
            "collector-preflight",
            "collector-run",
            "collector-start",
            "collector-status",
            "collector-stop",
            "collector-cron-line",
            "cron-apply-simulated",
        ],
    )
    args = ap.parse_args()

    try:
        paths = resolve_paths(args)
    except ValueError as e:
        sys.stderr.write(json.dumps({"status": "error", "error_category": str(e)}, ensure_ascii=False) + "\n")
        sys.exit(2)

    handlers = {
        "preflight": cmd_preflight,
        "enroll": cmd_enroll,
        "start": cmd_start,
        "status": cmd_status,
        "stop": cmd_stop,
        "cron-line": cmd_cron_line,
        "collector-preflight": cmd_collector_preflight,
        "collector-run": cmd_collector_run,
        "collector-start": cmd_collector_start,
        "collector-status": cmd_collector_status,
        "collector-stop": cmd_collector_stop,
        "collector-cron-line": cmd_collector_cron_line,
        "cron-apply-simulated": cmd_cron_apply_simulated,
    }
    sys.exit(handlers[args.action](paths, args))


if __name__ == "__main__":
    main()
