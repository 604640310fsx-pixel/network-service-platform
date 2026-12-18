#!/usr/bin/env python3
"""
Fixed Read-Only Forced-Command Responder for E1/E2 (`nsp-outer-exit-ro-idle.py`)

Direct equivalent extraction of the verified `OUTER_EXIT_RO_CHECK_PY` ss logic from
`run_fsx_shared_idle_lease_guard.py`, replacing client-stdin spec with a server-side fixed
0600 JSON config and strict forced-command dispatch:
  - Closes/detaches client stdin immediately (zero client stdin/command/args).
  - Allows ONLY verbatim `SSH_ORIGINAL_COMMAND` in (`":"`, `"xr30-fsx-passive-v1"`), fail-closed otherwise.
  - Reads ONLY local root/same-UID non-symlink non-hardlink 0600 config enforcing role & order_scope.
  - Action `":"` (legacy): preserves exact verified `ss -Hnt`/`ss -Hnu` + optional 2-packet TK RTT probe
    + diagnostic readback, emitting `kind: "nsp_outer_exit_ro_idle_v1"` unchanged.
  - Action `"xr30-fsx-passive-v1"` (passive): ZERO `ss`, ZERO `ping`, ZERO `curl`, ZERO created files;
    reads ONLY configured 0700 same-UID passive recorder `status.json` (`mode="passive_sample_continuous"`,
    `profile="xr30-sample"`, exact role, today CST, `client_ip_sha256` matching bound config) and today's
    bounded sanitized `<role>-passive-YYYYMMDD.log` 20-column rows, verifying `active_file_sha256` when
    present or single-fd inode/size snapshot consistency. Emits `kind: "nsp_outer_exit_ro_passive_v1"`.

Authorized keys example (manager installs only if explicitly approved; do not overwrite existing lines):
  restrict,no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding,command="/usr/bin/python3 -I -B /etc/nsp-ro-idle/nsp-outer-exit-ro-idle.py --config /etc/nsp-ro-idle/exit-idle.json" <fnos_ro_pubkey>
"""
import argparse
import collections
import datetime
import hashlib
import hmac
import ipaddress
import json
import os
import re
import stat
import subprocess
import sys
import time

CST = datetime.timezone(datetime.timedelta(hours=8))
OUTPUT_KIND = "nsp_outer_exit_ro_idle_v1"
PASSIVE_OUTPUT_KIND = "nsp_outer_exit_ro_passive_v1"
PASSIVE_ACTION_LITERAL = "xr30-fsx-passive-v1"
PASSIVE_ACTION_V2_LITERAL = "nsp-xr30-passive-v2"
ALLOWED_PASSIVE_ACTIONS = frozenset({PASSIVE_ACTION_LITERAL, PASSIVE_ACTION_V2_LITERAL})
CFG_KIND = "nsp_outer_exit_ro_idle_cfg_v1"
ALLOWED_CID = "xr30-fsx"  # Legacy default identifier for xr30-fsx-passive-v1 only.
ALLOWED_ROLES = ("E1", "E2")
DEFAULT_EXIT_REC_DIR = "/var/log/exit-rec"
PASSIVE_EXPECTED_WG_IF = "nspxr30wg"
PASSIVE_MAX_STATUS_BYTES = 16384
PASSIVE_MAX_LOG_FILE_BYTES = 64 * 1024 * 1024
PASSIVE_DEFAULT_MAX_ROWS = 600
PASSIVE_MIN_MAX_ROWS = 60
PASSIVE_MAX_MAX_ROWS = 1200
PASSIVE_FORBIDDEN_STATE_DIRS = frozenset({
    "/", "/etc", "/opt", "/usr", "/var", "/var/log", "/var/log/exit-rec",
})

CID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,31}$")
SAFE_WG_IF_RE = re.compile(r"^[a-z][a-z0-9._-]{0,15}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
IPV4_ANY_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
UINT_RE = re.compile(r"^[0-9]+$")
FLOAT_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)?$")
HMS_RE = re.compile(r"^([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]$")
CST_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")
PING_TIME_RE = re.compile(r"time=([0-9]+(?:\.[0-9]+)?)")
PING_TX_RE = re.compile(r"(\d+)\s+packets transmitted")


def _emit(obj, kind=OUTPUT_KIND):
    out = {"kind": kind, **obj} if isinstance(obj, dict) and "kind" not in obj else obj
    sys.stdout.write(json.dumps(out, ensure_ascii=False, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def _no_dup_pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate_json_key:{k}")
        out[k] = v
    return out


def _norm_ip(tok):
    t = str(tok or "").strip()
    if t.startswith("[") and "]:" in t:
        t = t[1:t.index("]:")]
    elif ":" in t:
        t = t.rsplit(":", 1)[0]
    if t.startswith("::ffff:"):
        t = t[7:]
    return t


def _resolve_ss_bin():
    for cand in ("/usr/sbin/ss", "/sbin/ss", "/usr/bin/ss", "/bin/ss"):
        if os.path.isfile(cand) and not os.path.islink(cand) and os.access(cand, os.X_OK):
            return cand
    return "ss"


def _resolve_ping_bin():
    for cand in ("/usr/bin/ping", "/bin/ping", "/usr/sbin/ping", "/sbin/ping"):
        if os.path.isfile(cand) and not os.path.islink(cand) and os.access(cand, os.X_OK):
            return cand
    return "ping"


def _validate_public_ipv4_strict(raw_val):
    """Validates a strict canonical public IPv4 literal from local 0600 config; never returns or echoes raw input on error."""
    if not isinstance(raw_val, str):
        return ""
    s = raw_val.strip()
    if not s or not IPV4_RE.fullmatch(s):
        return ""
    try:
        ip_obj = ipaddress.IPv4Address(s)
    except ValueError:
        return ""
    if str(ip_obj) != s:
        return ""
    if (
        (not ip_obj.is_global)
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return ""
    return s


def _run_fixed_tk_rtt_probe(target_ipv4):
    """Runs bounded 2-packet ping to validated local-config public IPv4 target (zero remote params, zero address echo)."""
    safe_target = _validate_public_ipv4_strict(target_ipv4)
    if not safe_target:
        return {"enabled": True, "sent": 0, "received": 0, "rtt_ms": None, "status": "target_invalid_unknown"}
    ping_bin = _resolve_ping_bin()
    try:
        r = subprocess.run(
            [ping_bin, "-c", "2", "-i", "0.2", "-W", "1", safe_target],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=4,
            shell=False,
        )
    except subprocess.TimeoutExpired:
        return {"enabled": True, "sent": 0, "received": 0, "rtt_ms": None, "status": "timeout"}
    except Exception:
        return {"enabled": True, "sent": 0, "received": 0, "rtt_ms": None, "status": "ping_unavailable"}
    out_txt = r.stdout or ""
    vals = []
    for raw_t in PING_TIME_RE.findall(out_txt):
        try:
            fv = float(raw_t)
            if 0.1 <= fv <= 5000.0:
                vals.append(fv)
        except Exception:
            pass
    tx_cnt = 0
    m_tx = PING_TX_RE.search(out_txt)
    if m_tx:
        try:
            parsed_tx = int(m_tx.group(1))
            if 0 <= parsed_tx <= 2:
                tx_cnt = parsed_tx
        except Exception:
            tx_cnt = 0
    if not vals:
        return {
            "enabled": True,
            "sent": tx_cnt,
            "received": 0,
            "rtt_ms": None,
            "status": "no_reply" if tx_cnt > 0 else "probe_failed_unknown",
        }
    eff_sent = tx_cnt if (tx_cnt >= len(vals)) else len(vals)
    return {
        "enabled": True,
        "sent": eff_sent,
        "received": len(vals),
        "rtt_ms": round(sum(vals) / len(vals), 1),
        "status": "ok",
    }


def _read_exit_rec_diagnostic(exit_rec_dir, wg_ip, obs_dt_cst):
    """
    Optional read-only diagnostic of order-bound per-client 20-column exit-rec log.
    Strictly preserves `host_metrics_unknown=True` whenever cols 11/13 (0-based 10/12) are non-numeric
    or missing — NEVER invents a numeric 0.00% loss from non-numeric passive host rows.
    """
    base_diag = {
        "diagnostic_only": True,
        "available": False,
        "host_metrics_unknown": True,
        "rows_checked": 0,
        "numeric_loss_rows": 0,
        "nonnumeric_loss_rows": 0,
        "packet_loss_pct": "UNKNOWN",
        "observed_at_cst": obs_dt_cst.strftime("%Y-%m-%d %H:%M:%S"),
    }
    if not wg_ip:
        base_diag["status"] = "unconfigured"
        return base_diag
    if os.path.islink(exit_rec_dir) or not os.path.isdir(exit_rec_dir):
        base_diag["status"] = "dir_missing_or_symlink"
        return base_diag
    day_str = obs_dt_cst.strftime("%Y%m%d")
    log_path = os.path.join(exit_rec_dir, f"client-{wg_ip}-{day_str}.log")
    if os.path.islink(log_path) or not os.path.isfile(log_path):
        base_diag["status"] = "today_log_missing"
        return base_diag
    try:
        fd = os.open(log_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                base_diag["status"] = "log_not_regular"
                return base_diag
            if fst.st_size > 65536:
                os.lseek(fd, fst.st_size - 65536, os.SEEK_SET)
            raw = os.read(fd, 65536).decode("utf-8", errors="ignore")
        finally:
            os.close(fd)
    except Exception:
        base_diag["status"] = "log_unreadable"
        return base_diag

    valid_lines = [ln for ln in raw.splitlines() if ln.strip() and not ln.lstrip().startswith("#")][-20:]
    rows_20 = []
    numeric_rows = 0
    nonnumeric_rows = 0
    for ln in valid_lines:
        p = ln.split()
        if len(p) >= 20:
            rows_20.append(p)
            if UINT_RE.fullmatch(p[10]) and UINT_RE.fullmatch(p[12]):
                numeric_rows += 1
            else:
                nonnumeric_rows += 1

    base_diag["available"] = len(rows_20) > 0
    base_diag["rows_checked"] = len(rows_20)
    base_diag["numeric_loss_rows"] = numeric_rows
    base_diag["nonnumeric_loss_rows"] = nonnumeric_rows
    # Ground truth: passive exit-rec host_metrics_unknown MUST stay True whenever cols 11/13 are non-numeric or empty
    if not rows_20 or nonnumeric_rows > 0:
        base_diag["host_metrics_unknown"] = True
        base_diag["packet_loss_pct"] = "UNKNOWN"
        base_diag["status"] = "host_metrics_unknown" if rows_20 else "no_valid_20col_rows"
    else:
        base_diag["host_metrics_unknown"] = False
        base_diag["packet_loss_pct"] = "UNKNOWN"
        base_diag["status"] = "diagnostic_numeric_present_not_used_as_wg_loss"
    return base_diag


def _validate_order_scope(raw_scope):
    if not isinstance(raw_scope, dict) or set(raw_scope.keys()) != {"account_id", "delivery_id", "generation"}:
        raise ValueError("cfg_order_scope_invalid")
    acct = raw_scope.get("account_id")
    gen = raw_scope.get("generation")
    did = str(raw_scope.get("delivery_id") or "").strip().lower()
    if (
        isinstance(acct, bool) or not isinstance(acct, int) or acct < 1
        or isinstance(gen, bool) or not isinstance(gen, int) or gen < 1
        or not UUID_RE.fullmatch(did)
    ):
        raise ValueError("cfg_order_scope_invalid")
    return {"account_id": acct, "delivery_id": did, "generation": gen}


def _read_strict_0600_config(path_str, expected_role=""):
    if not path_str or "\x00" in path_str or not os.path.isabs(path_str) or ".." in path_str.split("/") or os.path.islink(path_str):
        raise ValueError("cfg_path_invalid")
    norm_p = os.path.normpath(path_str)
    p_dir = os.path.dirname(norm_p)
    st_d = os.lstat(p_dir)
    if stat.S_ISLNK(st_d.st_mode) or not stat.S_ISDIR(st_d.st_mode) or st_d.st_uid != os.geteuid() or (st_d.st_mode & 0o077) != 0:
        raise ValueError("cfg_parent_untrusted")
    fd = os.open(norm_p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        fst = os.fstat(fd)
        if (
            not stat.S_ISREG(fst.st_mode)
            or fst.st_uid != os.geteuid()
            or fst.st_nlink != 1
            or (fst.st_mode & 0o777) != 0o600
        ):
            raise ValueError("cfg_perms_or_link_untrusted")
        if fst.st_size <= 0 or fst.st_size > 16384:
            raise ValueError("cfg_size_invalid")
        raw = os.read(fd, 16385)
        if not raw or len(raw) > 16384:
            raise ValueError("cfg_size_invalid")
    finally:
        os.close(fd)
    doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dup_pairs)
    cfg_cid = doc.get("client_id") if isinstance(doc, dict) else None
    if (
        not isinstance(doc, dict)
        or doc.get("schema_version") != 1
        or doc.get("kind") != CFG_KIND
        or not isinstance(cfg_cid, str)
        or not CID_RE.fullmatch(cfg_cid)
    ):
        raise ValueError("cfg_schema_or_client_invalid")
    role = str(doc.get("role") or "").strip().upper()
    if role not in ALLOWED_ROLES or (expected_role and role != expected_role):
        raise ValueError("cfg_role_invalid")
    _validate_order_scope(doc.get("order_scope"))
    return doc, role, cfg_cid


def _validate_passive_state_dir_0700(raw_dir):
    s = str(raw_dir or "").strip()
    if not s or "\x00" in s or not os.path.isabs(s) or ".." in s.split("/") or os.path.islink(s):
        raise ValueError("passive_state_dir_invalid")
    norm_d = os.path.normpath(s)
    st = os.lstat(norm_d)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ValueError("passive_state_dir_not_dir")
    if st.st_uid != os.geteuid() or (st.st_mode & 0o777) != 0o700:
        raise ValueError("passive_state_dir_owner_or_mode_untrusted")
    real_d = os.path.realpath(norm_d)
    if (
        real_d in PASSIVE_FORBIDDEN_STATE_DIRS
        or real_d.startswith("/etc/")
        or real_d.startswith("/var/log/exit-rec/")
    ):
        raise ValueError("passive_state_dir_forbidden")
    return real_d


def _validate_sanitized_passive_20col_row(raw_ln):
    """Validates ONE sanitized 20-col passive row matching exit-rec.py format_passive_sample_20col_row."""
    s = str(raw_ln or "").strip()
    if not s or len(s) > 256 or IPV4_ANY_RE.search(s):
        return None
    p = s.split()
    if len(p) != 20:
        return None
    if not HMS_RE.fullmatch(p[0]):
        return None
    mode_l = p[1].lower()
    if mode_l not in ("idle", "live"):
        return None
    for idx in (2, 3, 4, 5, 6, 7, 15, 16, 17, 18):
        if not UINT_RE.fullmatch(p[idx]) or len(p[idx]) > 10:
            return None
    if p[8] != "-" and (not FLOAT_RE.fullmatch(p[8]) or len(p[8]) > 10):
        return None
    # Redacted & host-metric-unknown invariants: udp_sport(9), wan_qdrop(10), cf_rtt(11), cf_loss(12), top_flow(19) MUST stay '-'
    if p[9] != "-" or p[10] != "-" or p[11] != "-" or p[12] != "-" or p[19] != "-":
        return None
    for idx in (13, 14):
        if p[idx] != "-":
            if not FLOAT_RE.fullmatch(p[idx]) or len(p[idx]) > 10:
                return None
            fv = float(p[idx])
            if not (0.0 <= fv <= 5000.0):
                return None
    p[1] = mode_l
    return " ".join(p), p[0]


def _read_exit_passive_snapshot(spec, role, order_scope, cfg_cid, passive_action):
    """
    Pure read-only passive recorder snapshot for `xr30-fsx-passive-v1` / `nsp-xr30-passive-v2`:
      - ZERO `ss`, ZERO `ping`, ZERO `curl`, ZERO created files, ZERO client-supplied names.
      - Reads ONLY configured 0700 same-UID `passive_recorder_state_dir` -> 0600 `status.json` + today's
        0600 `<role>-passive-YYYYMMDD.log` via single-fd `O_RDONLY|O_NOFOLLOW` with inode & SHA-256 verification.
    """
    raw_state_dir = spec.get("passive_recorder_state_dir")
    if raw_state_dir is None:
        raw_state_dir = spec.get("passive_state_dir")
    state_dir = _validate_passive_state_dir_0700(raw_state_dir)

    raw_wg_if = spec.get("expected_wg_if")
    expected_wg_if = PASSIVE_EXPECTED_WG_IF if raw_wg_if is None else str(raw_wg_if).strip()
    if not SAFE_WG_IF_RE.fullmatch(expected_wg_if):
        raise ValueError("passive_expected_wg_if_invalid")

    exp_ip_sha = str(spec.get("expected_client_ip_sha256") or "").strip().lower()
    if exp_ip_sha and not HEX64_RE.fullmatch(exp_ip_sha):
        raise ValueError("passive_expected_client_ip_sha256_invalid")
    raw_wg_ip = str(spec.get("exit_rec_client_wg_ip") or "").strip()
    if raw_wg_ip:
        if not IPV4_RE.fullmatch(raw_wg_ip):
            raise ValueError("exit_rec_client_wg_ip_invalid")
        calc_sha = hashlib.sha256(raw_wg_ip.encode("utf-8")).hexdigest()
        if exp_ip_sha and not hmac.compare_digest(exp_ip_sha, calc_sha):
            raise ValueError("passive_client_ip_sha256_config_mismatch")
        exp_ip_sha = calc_sha
    if not exp_ip_sha:
        raise ValueError("passive_client_ip_binding_missing")

    raw_max_rows = spec.get("passive_max_rows", PASSIVE_DEFAULT_MAX_ROWS)
    if isinstance(raw_max_rows, bool) or not isinstance(raw_max_rows, int):
        raise ValueError("passive_max_rows_invalid")
    max_rows = max(PASSIVE_MIN_MAX_ROWS, min(PASSIVE_MAX_MAX_ROWS, raw_max_rows))

    obs_ep = int(time.time())
    obs_dt_cst = datetime.datetime.fromtimestamp(obs_ep, CST)
    today_nodash = obs_dt_cst.strftime("%Y%m%d")
    today_dash = obs_dt_cst.strftime("%Y-%m-%d")
    role_lower = role.lower()
    expected_active_file = f"{role_lower}-passive-{today_nodash}.log"

    # 1. Read & verify 0600 same-UID non-symlink non-hardlink status.json
    status_path = os.path.join(state_dir, "status.json")
    if os.path.islink(status_path):
        raise ValueError("passive_status_symlink")
    try:
        fd_s = os.open(status_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        raise ValueError("passive_status_missing")
    try:
        st_s = os.fstat(fd_s)
        if (
            not stat.S_ISREG(st_s.st_mode)
            or st_s.st_uid != os.geteuid()
            or st_s.st_nlink != 1
            or (st_s.st_mode & 0o777) != 0o600
        ):
            raise ValueError("passive_status_perms_or_link_untrusted")
        if st_s.st_size <= 0 or st_s.st_size > PASSIVE_MAX_STATUS_BYTES:
            raise ValueError("passive_status_size_invalid")
        raw_s = os.read(fd_s, PASSIVE_MAX_STATUS_BYTES + 1)
    finally:
        os.close(fd_s)
    if not raw_s or len(raw_s) > PASSIVE_MAX_STATUS_BYTES:
        raise ValueError("passive_status_size_invalid")
    status_sha256 = hashlib.sha256(raw_s).hexdigest()
    st_doc = json.loads(raw_s.decode("utf-8"), object_pairs_hook=_no_dup_pairs)
    if not isinstance(st_doc, dict):
        raise ValueError("passive_status_invalid_json")

    st_state = str(st_doc.get("state") or "").strip()
    st_role = str(st_doc.get("role") or "").strip().upper()
    st_date = str(st_doc.get("date_cst") or "").strip()
    st_active_file = str(st_doc.get("active_file") or "").strip()
    st_client_sha = str(st_doc.get("client_ip_sha256") or "").strip().lower()
    st_updated_cst = str(st_doc.get("updated_at_cst") or "").strip()
    st_started_cst = str(st_doc.get("started_at_cst") or "").strip()
    st_cadence = str(st_doc.get("current_cadence_mode") or "").strip().lower()

    if (
        st_doc.get("status") != "ok"
        or st_state not in ("running", "stopped")
        or st_doc.get("mode") != "passive_sample_continuous"
        or st_doc.get("profile") != "xr30-sample"
        or st_role != role
        or st_doc.get("wg_if") != expected_wg_if
        or st_doc.get("active_probes_disabled") is not True
        or st_doc.get("payload_captured") is not False
        or st_doc.get("host_metrics_unknown") is not True
    ):
        raise ValueError("passive_status_contract_mismatch")
    if not HEX64_RE.fullmatch(st_client_sha) or not hmac.compare_digest(st_client_sha, exp_ip_sha):
        raise ValueError("passive_status_client_ip_sha256_mismatch")
    if st_date != today_nodash:
        raise ValueError("passive_status_date_not_today")
    if st_active_file != expected_active_file or "/" in st_active_file or ".." in st_active_file:
        raise ValueError("passive_status_active_file_mismatch")
    if not CST_TS_RE.fullmatch(st_updated_cst):
        raise ValueError("passive_status_updated_at_invalid")
    try:
        upd_dt = datetime.datetime.strptime(st_updated_cst, "%Y-%m-%d %H:%M:%S").replace(tzinfo=CST)
    except ValueError:
        raise ValueError("passive_status_updated_at_invalid")
    if upd_dt.strftime("%Y%m%d") != today_nodash:
        raise ValueError("passive_status_updated_date_not_today")
    if (upd_dt.timestamp() - float(obs_ep)) > 30.0:
        raise ValueError("passive_status_updated_at_future_skew")

    st_active_bytes = st_doc.get("active_file_bytes")
    if isinstance(st_active_bytes, bool) or not isinstance(st_active_bytes, int) or st_active_bytes < 0:
        raise ValueError("passive_status_active_bytes_invalid")

    st_active_sha = st_doc.get("active_file_sha256")
    has_status_sha = False
    if st_active_sha is not None:
        st_active_sha = str(st_active_sha).strip().lower()
        if not HEX64_RE.fullmatch(st_active_sha):
            raise ValueError("passive_status_active_sha256_invalid")
        has_status_sha = True

    # 2. Read today's exact <role>-passive-YYYYMMDD.log via single fd, checking inode & SHA-256 / append-only consistency
    log_path = os.path.join(state_dir, expected_active_file)
    if os.path.islink(log_path):
        raise ValueError("passive_log_symlink")
    try:
        fd_l = os.open(log_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        raise ValueError("passive_today_log_missing")

    tail_rows = collections.deque(maxlen=max_rows)
    total_data_rows = 0
    first_hms = ""
    latest_hms = ""
    bytes_read = 0
    hasher = hashlib.sha256()
    try:
        pre_st = os.fstat(fd_l)
        if (
            not stat.S_ISREG(pre_st.st_mode)
            or pre_st.st_uid != os.geteuid()
            or pre_st.st_nlink != 1
            or (pre_st.st_mode & 0o777) != 0o600
        ):
            raise ValueError("passive_log_perms_or_link_untrusted")
        if pre_st.st_size < 0 or pre_st.st_size > PASSIVE_MAX_LOG_FILE_BYTES:
            raise ValueError("passive_log_size_invalid")

        pending = b""
        while True:
            chunk = os.read(fd_l, 65536)
            if not chunk:
                break
            bytes_read += len(chunk)
            if bytes_read > PASSIVE_MAX_LOG_FILE_BYTES:
                raise ValueError("passive_log_size_exceeded")
            hasher.update(chunk)
            pending += chunk
            while b"\n" in pending:
                raw_line, pending = pending.split(b"\n", 1)
                ln_txt = raw_line.decode("utf-8", errors="strict").strip()
                if not ln_txt or ln_txt.startswith("#"):
                    continue
                parsed = _validate_sanitized_passive_20col_row(ln_txt)
                if parsed is None:
                    raise ValueError("passive_log_row_malformed_or_unsanitized")
                canon_row, hms = parsed
                total_data_rows += 1
                if not first_hms:
                    first_hms = hms
                latest_hms = hms
                tail_rows.append(canon_row)
        if pending.strip():
            # Do not parse a partial uncommitted trailing line; wait for next tick if live writer is mid-line,
            # EXCEPT if status.json carries an exact active_file_sha256 (stopped file must end cleanly).
            if has_status_sha:
                raise ValueError("passive_log_incomplete_trailing_line")

        post_fd_st = os.fstat(fd_l)
        post_path_st = os.lstat(log_path)
    finally:
        os.close(fd_l)

    if (
        stat.S_ISLNK(post_path_st.st_mode)
        or not stat.S_ISREG(post_path_st.st_mode)
        or post_path_st.st_dev != pre_st.st_dev
        or post_path_st.st_ino != pre_st.st_ino
        or post_fd_st.st_dev != pre_st.st_dev
        or post_fd_st.st_ino != pre_st.st_ino
        or post_fd_st.st_size < bytes_read
    ):
        raise ValueError("passive_log_rotated_or_truncated_during_read")

    file_sha256 = hasher.hexdigest()
    active_sha_verified = False
    if has_status_sha:
        if post_fd_st.st_size != bytes_read or not hmac.compare_digest(file_sha256, st_active_sha):
            raise ValueError("passive_active_file_sha256_mismatch")
        active_sha_verified = True
    else:
        if bytes_read < st_active_bytes:
            raise ValueError("passive_log_shorter_than_status_bytes")

    rows_list = list(tail_rows)
    return {
        "schema_version": 1,
        "action": passive_action,
        "ok": True,
        "status": "ok",
        "reason": "ok",
        "client_id": cfg_cid,
        "role": role,
        "order_scope": order_scope,
        "observed_utc_epoch": obs_ep,
        "observed_date_cst": today_dash,
        "observed_hms_cst": obs_dt_cst.strftime("%H:%M:%S"),
        "observed_at_cst": obs_dt_cst.strftime("%Y-%m-%d %H:%M:%S"),
        "date_nodash": today_nodash,
        "recorder_status": {
            "state": st_state,
            "mode": "passive_sample_continuous",
            "profile": "xr30-sample",
            "role": role,
            "wg_if": expected_wg_if,
            "date_cst": today_nodash,
            "active_file": expected_active_file,
            "active_file_bytes": st_active_bytes,
            "active_file_sha256_verified": active_sha_verified,
            "current_cadence_mode": st_cadence if st_cadence in ("idle", "live") else "unknown",
            "day_file_cap_reached": bool(st_doc.get("day_file_cap_reached", False)),
            "client_ip_sha256": st_client_sha,
            "started_at_cst": st_started_cst if CST_TS_RE.fullmatch(st_started_cst) else "",
            "updated_at_cst": st_updated_cst,
            "status_age_sec": max(0, int(obs_ep - int(upd_dt.timestamp()))),
            "active_probes_disabled": True,
            "payload_captured": False,
            "host_metrics_unknown": True,
            "status_sha256": status_sha256,
        },
        "snapshot": {
            "active_file": expected_active_file,
            "bytes_read": bytes_read,
            "sha256": file_sha256,
            "consistent": True,
            "total_data_rows": total_data_rows,
            "returned_rows": len(rows_list),
            "truncated_to_tail": total_data_rows > len(rows_list),
            "first_row_hms_cst": first_hms,
            "latest_row_hms_cst": latest_hms,
        },
        "rows": rows_list,
        "active_probes_executed": False,
        "host_metrics_unknown": True,
    }


def main():
    # Hard forced-command boundary: close client stdin immediately & allow ONLY exact parameterless
    # ":", "xr30-fsx-passive-v1", or "nsp-xr30-passive-v2" (client NEVER passes <cid> or extra args).
    try:
        devnull_fd = os.open(os.devnull, os.O_RDONLY)
        os.dup2(devnull_fd, 0)
        os.close(devnull_fd)
    except Exception:
        _emit({"ok": False, "reason": "stdin_detach_failed"})
        return 0

    orig_cmd = os.environ.get("SSH_ORIGINAL_COMMAND")
    os.environ.pop("SSH_ORIGINAL_COMMAND", None)
    if orig_cmd == ":":
        is_passive = False
        emit_kind = OUTPUT_KIND
    elif orig_cmd in ALLOWED_PASSIVE_ACTIONS:
        is_passive = True
        emit_kind = PASSIVE_OUTPUT_KIND
    else:
        _emit({"ok": False, "reason": "ssh_original_command_not_allowed"})
        return 0

    def _emit_cur(obj):
        _emit(obj, kind=emit_kind)

    ap = argparse.ArgumentParser(description="Fixed read-only forced-command outer exit responder (E1/E2)")
    ap.add_argument("--config", required=True)
    ap.add_argument("--expected-role", choices=ALLOWED_ROLES, default="")
    args = ap.parse_args()

    try:
        spec, role, cfg_cid = _read_strict_0600_config(args.config, expected_role=args.expected_role)
        order_scope = _validate_order_scope(spec.get("order_scope"))

        if is_passive:
            if orig_cmd == PASSIVE_ACTION_LITERAL and cfg_cid != ALLOWED_CID:
                _emit_cur({"ok": False, "role": role, "reason": "legacy_passive_action_client_mismatch"})
                return 0
            try:
                passive_doc = _read_exit_passive_snapshot(spec, role, order_scope, cfg_cid, orig_cmd)
            except ValueError as ve:
                _emit_cur({"ok": False, "role": role, "reason": str(ve)})
                return 0
            _emit_cur(passive_doc)
            return 0

        raw_ports = spec.get("check_ports")
        raw_ips = spec.get("allowed_bound_relay_ips")
        if not isinstance(raw_ports, list) or not raw_ports or not isinstance(raw_ips, list) or not raw_ips:
            _emit_cur({"ok": False, "reason": "exit_spec_incomplete"})
            return 0
        raw_allow_tk = spec.get("allow_fixed_tk_rtt_probe", False)
        if not isinstance(raw_allow_tk, bool):
            _emit_cur({"ok": False, "reason": "exit_allow_fixed_tk_rtt_probe_must_be_bool"})
            return 0
        raw_tk_target = spec.get("fixed_tk_rtt_target_ipv4")
        tk_target_ipv4 = ""
        tk_target_status = ""
        if raw_allow_tk is True:
            if raw_tk_target is None or (isinstance(raw_tk_target, str) and not raw_tk_target.strip()):
                tk_target_status = "target_missing_unknown"
            else:
                tk_target_ipv4 = _validate_public_ipv4_strict(raw_tk_target)
                if not tk_target_ipv4:
                    tk_target_status = "target_invalid_unknown"
        raw_wg_ip = spec.get("exit_rec_client_wg_ip")
        client_wg_ip = ""
        if raw_wg_ip is not None:
            client_wg_ip = str(raw_wg_ip or "").strip()
            if client_wg_ip and not IPV4_RE.fullmatch(client_wg_ip):
                _emit_cur({"ok": False, "reason": "exit_rec_client_wg_ip_invalid"})
                return 0
        raw_rec_dir = spec.get("exit_rec_dir", DEFAULT_EXIT_REC_DIR)
        exit_rec_dir = str(raw_rec_dir or "").strip()
        if not exit_rec_dir or "\x00" in exit_rec_dir or not os.path.isabs(exit_rec_dir) or ".." in exit_rec_dir.split("/"):
            _emit_cur({"ok": False, "reason": "exit_rec_dir_invalid"})
            return 0

        ports = []
        for p in raw_ports:
            if isinstance(p, bool) or not isinstance(p, int) or not (1 <= p <= 65535):
                _emit_cur({"ok": False, "reason": "exit_port_invalid"})
                return 0
            if p not in ports:
                ports.append(p)
        allowed_ips = set()
        for x in raw_ips:
            sx = str(x or "").strip()
            if not IPV4_RE.fullmatch(sx):
                _emit_cur({"ok": False, "reason": "exit_allowed_ip_invalid"})
                return 0
            allowed_ips.add(sx)

        # Exact verified ss semantics extracted from OUTER_EXIT_RO_CHECK_PY
        ss_bin = _resolve_ss_bin()
        only_bound_relays_ok = True
        ss_reason = "ok"
        for proto_flag in ("-Hnt", "-Hnu"):
            for port in ports:
                r = subprocess.run(
                    [ss_bin, proto_flag, f"( sport = :{port} )"],
                    stdin=subprocess.DEVNULL,
                    capture_output=True, text=True, timeout=4, shell=False,
                )
                if r.returncode != 0:
                    _emit_cur({"ok": False, "reason": "exit_ss_unavailable"})
                    return 0
                for ln in (r.stdout or "").splitlines():
                    parts = ln.split()
                    if len(parts) < 5:
                        continue
                    if parts[0].upper() in ("LISTEN", "UNCONN"):
                        continue
                    peer_ip = _norm_ip(parts[4])
                    if not peer_ip or peer_ip in ("*", "0.0.0.0", "::", "127.0.0.1", "::1"):
                        continue
                    if peer_ip not in allowed_ips:
                        only_bound_relays_ok = False
                        ss_reason = "exit_unrecognized_inbound_peer"

        if raw_allow_tk is not True:
            tk_probe = {"enabled": False, "sent": 0, "received": 0, "rtt_ms": None, "status": "disabled_by_config"}
        elif tk_target_status:
            tk_probe = {"enabled": True, "sent": 0, "received": 0, "rtt_ms": None, "status": tk_target_status}
        else:
            tk_probe = _run_fixed_tk_rtt_probe(tk_target_ipv4)
        obs_ep = int(time.time())
        obs_dt_cst = datetime.datetime.fromtimestamp(obs_ep, CST)
        exit_rec_diag = _read_exit_rec_diagnostic(exit_rec_dir, client_wg_ip, obs_dt_cst)

        _emit_cur({
            "role": role,
            "ok": True,
            "only_bound_relays_ok": only_bound_relays_ok,
            "reason": ss_reason,
            "us_to_tiktok_rtt_ms": tk_probe["rtt_ms"],
            "tk_rtt_probe": tk_probe,
            "exit_rec_diag": exit_rec_diag,
            "observed_utc_epoch": obs_ep,
            "observed_at_cst": obs_dt_cst.strftime("%Y-%m-%d %H:%M:%S"),
        })
        return 0
    except Exception as exc:
        _emit_cur({"ok": False, "reason": f"exit_probe_err:{type(exc).__name__}"})
        return 0


if __name__ == "__main__":
    sys.exit(main())
