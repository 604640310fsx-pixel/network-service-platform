#!/usr/bin/env python3
"""
Fixed Read-Only Forced-Command Responder for R1/R2 (`nsp-outer-relay-ro-idle.py`)

Direct equivalent extraction of the verified `OUTER_RELAY_RO_CHECK_PY` query/ss logic from
`run_fsx_shared_idle_lease_guard.py`, replacing client-stdin spec with a server-side fixed
0600 JSON config and strict forced-command dispatch:
  - Closes/detaches client stdin immediately (zero client stdin/command/args).
  - Allows ONLY verbatim `SSH_ORIGINAL_COMMAND` in (`":"`, `"xr30-fsx-passive-v1"`), fail-closed otherwise.
  - Reads ONLY local root/same-UID non-symlink non-hardlink 0600 config enforcing role & order_scope.
  - Action `":"` (legacy): preserves exact verified `mode=ro` (WAL `readonly_shm=1`) + `PRAGMA query_only=ON`
    SQL and `ss` semantics, emitting `kind: "nsp_outer_relay_ro_idle_v1"` unchanged.
  - Action `"xr30-fsx-passive-v1"` (passive): runs ONLY the verified same-order 3-account read-only SQLite
    transaction and returns BEFORE any `ss` socket inspection; emits `kind: "nsp_outer_relay_ro_passive_v1"`
    with exact per-lane sanitized counters + aggregate + `order_scope` + actual CST/UTC timestamp
    (zero email/UUID/IP, zero other-inbound or other-household data, genuine cumulative counter baseline only).

Authorized keys example (manager installs only if explicitly approved; do not overwrite existing lines):
  restrict,no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding,command="/usr/bin/python3 -I -B /etc/nsp-ro-idle/nsp-outer-relay-ro-idle.py --config /etc/nsp-ro-idle/relay-idle.json" <fnos_ro_pubkey>
"""
import argparse
import datetime
import hashlib
import hmac
import ipaddress
import json
import os
import re
import sqlite3
import stat
import subprocess
import sys
import time
import urllib.parse

CST = datetime.timezone(datetime.timedelta(hours=8))

OUTPUT_KIND = "nsp_outer_relay_ro_idle_v1"
PASSIVE_OUTPUT_KIND = "nsp_outer_relay_ro_passive_v1"
PASSIVE_ACTION_LITERAL = "xr30-fsx-passive-v1"
PASSIVE_ACTION_V2_LITERAL = "nsp-xr30-passive-v2"
ALLOWED_PASSIVE_ACTIONS = frozenset({PASSIVE_ACTION_LITERAL, PASSIVE_ACTION_V2_LITERAL})
CFG_KIND = "nsp_outer_relay_ro_idle_cfg_v1"
ALLOWED_CID = "xr30-fsx"  # Legacy default identifier for xr30-fsx-passive-v1 only.
ALLOWED_ROLES = ("R1", "R2")
OTHER_INB_FP_VERSION = 1
OTHER_INB_STALE_MIN_AGE_MS = 300000

CID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,31}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
UINT_RE = re.compile(r"^[0-9]+$")
FLOAT_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)?$")
RTT_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)?/[0-9]+(?:\.[0-9]+)?$")
RETRANS_RE = re.compile(r"^([0-9]+)/([0-9]+)$")
SCOPE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,32}$")
SAFE_LANE_ROLE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,31}$")


def _emit(obj, kind=OUTPUT_KIND):
    out = {"kind": kind, **obj} if isinstance(obj, dict) and "kind" not in obj else obj
    sys.stdout.write(json.dumps(out, ensure_ascii=False, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def _resolve_sanitized_lane_roles(spec, own_sha_list):
    """Returns 3 unique safe sanitized lane role labels matching own_lane_email_sha256s order (zero email/UUID/IP)."""
    raw_roles = spec.get("own_lane_roles")
    if raw_roles is None:
        return [f"lane_{idx + 1}" for idx in range(len(own_sha_list))]
    if not isinstance(raw_roles, list) or len(raw_roles) != len(own_sha_list):
        raise ValueError("relay_own_lane_roles_invalid")
    roles_out = []
    seen = set()
    for item in raw_roles:
        s = str(item or "").strip().lower()
        if (
            not SAFE_LANE_ROLE_RE.fullmatch(s)
            or "@" in s
            or UUID_RE.search(s)
            or IPV4_RE.search(s)
            or s in seen
        ):
            raise ValueError("relay_own_lane_roles_invalid")
        seen.add(s)
        roles_out.append(s)
    return roles_out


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


def _parse_ss_endpoint(tok):
    s = str(tok or "").strip()
    if not s:
        return None
    if s.startswith("["):
        if "]:" not in s:
            return None
        host_part, port_part = s[1:].rsplit("]:", 1)
    else:
        if ":" not in s:
            return None
        host_part, port_part = s.rsplit(":", 1)
    if not UINT_RE.fullmatch(port_part):
        return None
    port_n = int(port_part)
    if not (1 <= port_n <= 65535):
        return None
    if "%" in host_part:
        host_part, scope_part = host_part.split("%", 1)
        if not SCOPE_RE.fullmatch(scope_part):
            return None
    try:
        ip_obj = ipaddress.ip_address(host_part)
    except ValueError:
        return None
    if ip_obj.is_unspecified:
        return None
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        canon_ip = str(ip_obj.ipv4_mapped)
    else:
        canon_ip = ip_obj.compressed
    return canon_ip, port_n


def _parse_ss_socket_line(raw_ln, expected_local_port):
    parts = raw_ln.split()
    if not parts:
        return {"valid": False, "reason": "empty_socket_line"}
    if parts[0] == "ESTAB":
        if len(parts) < 5:
            return {"valid": False, "reason": "short_estab_line"}
        rq_s, sq_s, loc_s, peer_s = parts[1], parts[2], parts[3], parts[4]
        extra = parts[5:]
    elif UINT_RE.fullmatch(parts[0]):
        if len(parts) < 4:
            return {"valid": False, "reason": "short_socket_line"}
        rq_s, sq_s, loc_s, peer_s = parts[0], parts[1], parts[2], parts[3]
        extra = parts[4:]
    else:
        return {"valid": False, "reason": "unexpected_socket_state"}
    if not (UINT_RE.fullmatch(rq_s) and UINT_RE.fullmatch(sq_s)):
        return {"valid": False, "reason": "invalid_queue_values"}
    loc_ep = _parse_ss_endpoint(loc_s)
    peer_ep = _parse_ss_endpoint(peer_s)
    if loc_ep is None or peer_ep is None:
        return {"valid": False, "reason": "invalid_endpoint"}
    if loc_ep[1] != expected_local_port:
        return {"valid": False, "reason": "local_port_mismatch"}
    timer_kind = ""
    for tok in extra:
        if tok.startswith("timer:(") and tok.endswith(")"):
            if timer_kind:
                return {"valid": False, "reason": "duplicate_timer"}
            tparts = tok[7:-1].split(",")
            if not tparts or not tparts[0].strip():
                return {"valid": False, "reason": "malformed_timer"}
            timer_kind = tparts[0].strip()
        else:
            return {"valid": False, "reason": "unexpected_socket_extra_tok"}
    return {
        "valid": True,
        "recv_q": int(rq_s),
        "send_q": int(sq_s),
        "local_ip": loc_ep[0],
        "local_port": loc_ep[1],
        "peer_ip": peer_ep[0],
        "peer_port": peer_ep[1],
        "timer_kind": timer_kind,
    }


def _parse_ss_tcp_info_line(raw_ln):
    toks = str(raw_ln or "").strip().split()
    if not toks:
        return {"valid": False, "reason": "empty_tcp_info"}
    uint_fields = {}
    tracked_uint_keys = (
        "bytes_acked", "bytes_sent", "bytes_received", "bytes_retrans",
        "lastsnd", "lastrcv", "unacked", "lost", "sacked",
    )
    retrans_cur = None
    has_cwnd = False
    has_rto = False
    has_mss = False
    has_rtt = False
    for tok in toks:
        if ":" not in tok:
            continue
        k, v = tok.split(":", 1)
        if k in tracked_uint_keys:
            if k in uint_fields or not UINT_RE.fullmatch(v):
                return {"valid": False, "reason": f"invalid_or_dup_{k}"}
            uint_fields[k] = int(v)
        elif k == "retrans":
            m_rt = RETRANS_RE.fullmatch(v)
            if retrans_cur is not None or not m_rt:
                return {"valid": False, "reason": "invalid_or_dup_retrans"}
            retrans_cur = int(m_rt.group(1))
        elif k == "cwnd":
            if UINT_RE.fullmatch(v):
                has_cwnd = True
        elif k == "rto":
            if FLOAT_RE.fullmatch(v):
                has_rto = True
        elif k == "mss":
            if UINT_RE.fullmatch(v):
                has_mss = True
        elif k == "rtt":
            if RTT_RE.fullmatch(v):
                has_rtt = True
    # Verified Linux tcp_info semantics are required before trusting absent `unacked` as zero.
    if not (has_cwnd and (has_rto or has_mss or has_rtt)):
        return {"valid": False, "reason": "unverified_linux_tcp_info"}
    if ("bytes_acked" not in uint_fields and "bytes_sent" not in uint_fields):
        return {"valid": False, "reason": "missing_outbound_bytes"}
    if "bytes_received" not in uint_fields:
        return {"valid": False, "reason": "missing_bytes_received"}
    if "lastsnd" not in uint_fields or "lastrcv" not in uint_fields:
        return {"valid": False, "reason": "missing_lastsnd_or_lastrcv"}
    return {
        "valid": True,
        "bytes_acked": uint_fields.get("bytes_acked"),
        "bytes_sent": uint_fields.get("bytes_sent"),
        "bytes_received": uint_fields["bytes_received"],
        "bytes_retrans": uint_fields.get("bytes_retrans", 0),
        "lastsnd_ms": uint_fields["lastsnd"],
        "lastrcv_ms": uint_fields["lastrcv"],
        "unacked": uint_fields.get("unacked", 0),
        "retrans_cur": 0 if retrans_cur is None else retrans_cur,
        "lost": uint_fields.get("lost", 0),
        "sacked": uint_fields.get("sacked", 0),
    }


def _parse_ss_hntio_port_output(stdout_text, expected_local_port):
    """Deterministically parses `ss -Hntio state established ( sport = :<port> )` (1 socket line + 1 info continuation line)."""
    pending_sock = None
    entries = []
    for raw_ln in (stdout_text or "").splitlines():
        if not raw_ln.strip():
            continue
        if raw_ln[0] in (" ", "\t"):
            if pending_sock is None:
                return False, "orphan_tcp_info_line", []
            info = _parse_ss_tcp_info_line(raw_ln)
            if not info.get("valid"):
                return False, str(info.get("reason") or "invalid_tcp_info"), []
            entries.append((pending_sock, info))
            pending_sock = None
        else:
            if pending_sock is not None:
                return False, "missing_tcp_info_line", []
            sock = _parse_ss_socket_line(raw_ln, expected_local_port)
            if not sock.get("valid"):
                return False, str(sock.get("reason") or "invalid_socket_line"), []
            pending_sock = sock
    if pending_sock is not None:
        return False, "missing_tcp_info_line", []
    return True, "ok", entries


def _compute_other_inbound_fingerprint(role, order_scope, inb_id, inb_port, own_sha_list, parsed_entries):
    """Computes an opaque keyed HMAC-SHA256 fingerprint over sorted exact sockets + exact per-direction counters (no raw peer PII emitted)."""
    fp_key = hashlib.sha256(
        (
            f"nsp_other_inb_fp_v{OTHER_INB_FP_VERSION}|{role}|{order_scope['account_id']}|"
            f"{order_scope['delivery_id']}|{order_scope['generation']}|{inb_id}|{inb_port}|"
            + ",".join(sorted(own_sha_list))
        ).encode("utf-8")
    ).digest()
    canon_rows = []
    for op, sock, info in parsed_entries:
        ba = "-" if info["bytes_acked"] is None else str(info["bytes_acked"])
        bs = "-" if info["bytes_sent"] is None else str(info["bytes_sent"])
        canon_rows.append(
            f"{op}|{sock['local_ip']}|{sock['local_port']}|{sock['peer_ip']}|{sock['peer_port']}|"
            f"ba={ba}|bs={bs}|br={info['bytes_received']}|bret={info['bytes_retrans']}"
        )
    canon_rows.sort()
    payload = ("\n".join(canon_rows)).encode("utf-8")
    return hmac.new(fp_key, payload, hashlib.sha256).hexdigest()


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
        if fst.st_size <= 0 or fst.st_size > 32768:
            raise ValueError("cfg_size_invalid")
        raw = os.read(fd, 32769)
        if not raw or len(raw) > 32768:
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

    ap = argparse.ArgumentParser(description="Fixed read-only forced-command outer relay responder (R1/R2)")
    ap.add_argument("--config", required=True)
    ap.add_argument("--expected-role", choices=ALLOWED_ROLES, default="")
    args = ap.parse_args()

    try:
        spec, role, cfg_cid = _read_strict_0600_config(args.config, expected_role=args.expected_role)
        order_scope = _validate_order_scope(spec.get("order_scope"))
        if is_passive and orig_cmd == PASSIVE_ACTION_LITERAL and cfg_cid != ALLOWED_CID:
            _emit_cur({"ok": False, "reason": "legacy_passive_action_client_mismatch"})
            return 0

        if "db_path" in spec and "xui_db_path" in spec:
            _emit_cur({"ok": False, "reason": "relay_ambiguous_db_path"})
            return 0
        raw_db = spec.get("db_path") if "db_path" in spec else spec.get("xui_db_path", "/etc/x-ui/x-ui.db")
        db_path = str(raw_db or "").strip()
        raw_inb_id = spec.get("inbound_id")
        raw_inb_port = spec.get("inbound_port")
        raw_max_own = spec.get("max_expected_own_established", 5)
        raw_shas = spec.get("own_lane_email_sha256s")
        raw_peers = spec.get("allowed_own_peer_ips")

        if (
            isinstance(raw_inb_id, bool) or not isinstance(raw_inb_id, int) or raw_inb_id < 1
            or isinstance(raw_inb_port, bool) or not isinstance(raw_inb_port, int) or not (1 <= raw_inb_port <= 65535)
            or isinstance(raw_max_own, bool) or not isinstance(raw_max_own, int) or not (1 <= raw_max_own <= 8)
            or not isinstance(raw_shas, list)
            or not db_path or "\x00" in db_path or not os.path.isabs(db_path) or ".." in db_path.split("/")
        ):
            _emit_cur({"ok": False, "reason": "relay_spec_or_db_invalid"})
            return 0

        inb_id = raw_inb_id
        inb_port = raw_inb_port
        max_own = raw_max_own
        own_sha_list = [str(x or "").strip().lower() for x in raw_shas]
        own_shas = set(own_sha_list)

        allowed_peers = set()
        if (not is_passive) and raw_peers is not None:
            if not isinstance(raw_peers, list):
                _emit_cur({"ok": False, "reason": "relay_allowed_peers_invalid"})
                return 0
            for x in raw_peers:
                sx = str(x or "").strip()
                if not IPV4_RE.fullmatch(sx):
                    _emit_cur({"ok": False, "reason": "relay_allowed_peer_ip_invalid"})
                    return 0
                allowed_peers.add(sx)

        if (
            len(own_sha_list) != 3 or len(own_shas) != 3 or not all(HEX64_RE.fullmatch(x) for x in own_sha_list)
            or os.path.islink(db_path) or not os.path.isfile(db_path)
        ):
            _emit_cur({"ok": False, "reason": "relay_spec_or_db_invalid"})
            return 0

        lane_roles = _resolve_sanitized_lane_roles(spec, own_sha_list) if is_passive else []
        sha_to_lane_role = dict(zip(own_sha_list, lane_roles)) if is_passive else {}

        # Exact verified query semantics extracted from OUTER_RELAY_RO_CHECK_PY
        with open(db_path, "rb") as f_hdr:
            hdr = f_hdr.read(20)
        if len(hdr) < 20 or not hdr.startswith(b"SQLite format 3\x00"):
            _emit_cur({"ok": False, "reason": "relay_db_header_invalid"})
            return 0
        is_wal = (hdr[18] == 2 and hdr[19] == 2)
        uri_q = "mode=ro&readonly_shm=1" if is_wal else "mode=ro"
        if is_wal:
            for suf in ("-wal", "-shm"):
                sp = db_path + suf
                if os.path.islink(sp) or not os.path.isfile(sp) or os.lstat(sp).st_size <= 0:
                    _emit_cur({"ok": False, "reason": "relay_wal_sidecar_untrusted"})
                    return 0
        uri = f"file:{urllib.parse.quote(db_path, safe='/')}?{uri_q}"

        if is_passive:
            # Passive branch: single read-only SQLite transaction restricted ONLY to bound inbound & 3 own lanes.
            # Returns BEFORE any `ss` socket inspection; never inspects/emits emails, IPs, or other inbounds/households.
            conn = sqlite3.connect(uri, uri=True, timeout=3.0, isolation_level=None)
            try:
                conn.execute("PRAGMA query_only = ON;")
                conn.execute("BEGIN")
                try:
                    cur = conn.cursor()
                    cur.execute("SELECT id, port FROM inbounds WHERE id = ?", (inb_id,))
                    bound_rows = cur.fetchall()
                    if len(bound_rows) != 1:
                        _emit_cur({"ok": False, "reason": "relay_bound_inbound_missing"})
                        return 0
                    if int(bound_rows[0][1]) != inb_port:
                        _emit_cur({"ok": False, "reason": "relay_bound_port_mismatch"})
                        return 0

                    cur.execute("PRAGMA table_info(client_traffics)")
                    ct_cols = {str(r[1]).strip().lower() for r in cur.fetchall() if len(r) >= 2}
                    has_enable_col = "enable" in ct_cols
                    if has_enable_col:
                        cur.execute(
                            "SELECT email, up, down, enable FROM client_traffics WHERE inbound_id = ?",
                            (inb_id,),
                        )
                    else:
                        cur.execute(
                            "SELECT email, up, down FROM client_traffics WHERE inbound_id = ?",
                            (inb_id,),
                        )
                    own_by_sha = {}
                    for row in cur.fetchall():
                        em = row[0]
                        up_i = int(row[1] or 0)
                        dn_i = int(row[2] or 0)
                        if up_i < 0 or dn_i < 0:
                            _emit_cur({"ok": False, "reason": "relay_negative_traffic_counter"})
                            return 0
                        h = hashlib.sha256(str(em or "").encode("utf-8")).hexdigest()
                        if h not in own_shas:
                            continue
                        if h in own_by_sha:
                            _emit_cur({"ok": False, "reason": "relay_own_lane_duplicate"})
                            return 0
                        en_val = bool(int(row[3] or 0)) if has_enable_col else "UNKNOWN"
                        own_by_sha[h] = {
                            "lane_role": sha_to_lane_role[h],
                            "up_bytes": up_i,
                            "down_bytes": dn_i,
                            "raw_total_bytes": up_i + dn_i,
                            "enabled": en_val,
                        }
                    if len(own_by_sha) != 3:
                        _emit_cur({"ok": False, "reason": "relay_own_lanes_incomplete"})
                        return 0
                finally:
                    try:
                        conn.execute("ROLLBACK")
                    except Exception:
                        pass
            finally:
                conn.close()

            lanes_ordered = [own_by_sha[h] for h in own_sha_list]
            own_up_bytes = sum(x["up_bytes"] for x in lanes_ordered)
            own_down_bytes = sum(x["down_bytes"] for x in lanes_ordered)
            obs_ep = int(time.time())
            obs_dt_cst = datetime.datetime.fromtimestamp(obs_ep, CST)
            _emit_cur({
                "schema_version": 1,
                "action": orig_cmd,
                "client_id": cfg_cid,
                "role": role,
                "order_scope": order_scope,
                "ok": True,
                "reason": "ok",
                "observed_utc_epoch": obs_ep,
                "observed_date_cst": obs_dt_cst.strftime("%Y-%m-%d"),
                "observed_hms_cst": obs_dt_cst.strftime("%H:%M:%S"),
                "observed_at_cst": obs_dt_cst.strftime("%Y-%m-%d %H:%M:%S"),
                "own_lane_count": 3,
                "own_up_bytes": own_up_bytes,
                "own_down_bytes": own_down_bytes,
                "own_raw_total_bytes": own_up_bytes + own_down_bytes,
                "lanes": lanes_ordered,
                "counter_mode": "single_point_cumulative_only",
                "billing_basis": False,
                "delta_available": False,
                "own_traffic_scope": "relay_own_3_lanes_raw_counter_non_settlement",
            })
            return 0

        conn = sqlite3.connect(uri, uri=True, timeout=3.0)
        try:
            conn.execute("PRAGMA query_only = ON;")
            cur = conn.cursor()
            cur.execute("SELECT id, port, enable FROM inbounds")
            inb_rows = cur.fetchall()
            found_bound = False
            other_enabled_ports = set()
            for iid, iport, ien in inb_rows:
                if int(iid) == inb_id:
                    if int(iport) != inb_port:
                        _emit_cur({"ok": False, "reason": "relay_bound_port_mismatch"})
                        return 0
                    found_bound = True
                elif int(ien or 0) == 1 and int(iport or 0) > 0:
                    other_enabled_ports.add(int(iport))
            if not found_bound:
                _emit_cur({"ok": False, "reason": "relay_bound_inbound_missing"})
                return 0
            cur.execute("SELECT inbound_id, email, up, down FROM client_traffics")
            own_hits = 0
            own_seen = set()
            own_up_bytes = 0
            own_down_bytes = 0
            other_same_inb_bytes = 0
            other_other_inb_bytes = 0
            for row_iid, em, up, dn in cur.fetchall():
                up_i = int(up or 0)
                dn_i = int(dn or 0)
                if up_i < 0 or dn_i < 0:
                    _emit_cur({"ok": False, "reason": "relay_negative_traffic_counter"})
                    return 0
                tot = up_i + dn_i
                if int(row_iid or 0) == inb_id:
                    h = hashlib.sha256(str(em or "").encode("utf-8")).hexdigest()
                    if h in own_shas:
                        if h in own_seen:
                            _emit_cur({"ok": False, "reason": "relay_own_lane_duplicate"})
                            return 0
                        own_seen.add(h)
                        own_hits += 1
                        own_up_bytes += up_i
                        own_down_bytes += dn_i
                    else:
                        other_same_inb_bytes += tot
                else:
                    other_other_inb_bytes += tot
            if own_hits != 3 or len(own_seen) != 3:
                _emit_cur({"ok": False, "reason": "relay_own_lanes_incomplete"})
                return 0
        finally:
            conn.close()

        ss_bin = _resolve_ss_bin()
        # Inspect OTHER enabled x-ui inbound ports via fixed `ss -Hntio state established ( sport = :<op> )`.
        # Always continue to read own inbound + global counters so every response has complete evidence;
        # NEVER mark `other_inbound_conn_zero` True if any socket exists or parsing is uncertain.
        other_parsed_entries = []
        other_unknown_reason = ""
        for op in sorted(other_enabled_ports):
            if op == inb_port:
                continue
            r_o = subprocess.run(
                [ss_bin, "-Hntio", "state", "established", f"( sport = :{op} )"],
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=4, shell=False,
            )
            if r_o.returncode != 0:
                _emit_cur({"ok": False, "reason": "relay_ss_unavailable"})
                return 0
            ok_p, p_why, port_entries = _parse_ss_hntio_port_output(r_o.stdout or "", op)
            if not ok_p:
                other_unknown_reason = p_why
                break
            for sock_d, info_d in port_entries:
                other_parsed_entries.append((op, sock_d, info_d))

        if other_unknown_reason:
            other_conn_zero = False
            other_inb_state = "unknown"
            other_inb_evidence_valid = False
            other_inb_stale_ok = False
            other_inb_fp = ""
            out_reason = f"relay_other_inbound_evidence_unknown:{other_unknown_reason}"
        elif not other_parsed_entries:
            other_conn_zero = True
            other_inb_state = "idle_zero"
            other_inb_evidence_valid = True
            other_inb_stale_ok = False
            other_inb_fp = ""
            out_reason = "ok"
        else:
            other_conn_zero = False
            other_inb_evidence_valid = True
            all_stale_idle = all(
                sock_d["recv_q"] == 0
                and sock_d["send_q"] == 0
                and info_d["unacked"] == 0
                and info_d["retrans_cur"] == 0
                and info_d["lost"] == 0
                and info_d["sacked"] == 0
                and sock_d["timer_kind"] != "on"
                and info_d["lastsnd_ms"] >= OTHER_INB_STALE_MIN_AGE_MS
                and info_d["lastrcv_ms"] >= OTHER_INB_STALE_MIN_AGE_MS
                for _, sock_d, info_d in other_parsed_entries
            )
            other_inb_fp = _compute_other_inbound_fingerprint(
                role, order_scope, inb_id, inb_port, own_sha_list, other_parsed_entries
            )
            if all_stale_idle:
                other_inb_state = "stale_idle"
                other_inb_stale_ok = True
                out_reason = "relay_other_inbound_stale_idle_candidate"
            else:
                other_inb_state = "active_busy"
                other_inb_stale_ok = False
                out_reason = "relay_other_inbound_conn_active"

        # Always check bound inbound port -> <= max_own (default 5) + peer IP allowlist + hashed peer-set fingerprint
        r_ss = subprocess.run(
            [ss_bin, "-Hnt", "state", "established", f"( sport = :{inb_port} )"],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=4, shell=False,
        )
        if r_ss.returncode != 0:
            _emit_cur({"ok": False, "reason": "relay_ss_unavailable"})
            return 0
        peer_tokens = []
        unrecognized_peer = False
        for ln in (r_ss.stdout or "").splitlines():
            parts = ln.split()
            if len(parts) < 4:
                continue
            peer_tok = parts[3] if len(parts) == 4 else parts[4]
            pip = _norm_ip(peer_tok)
            if not pip or pip in ("127.0.0.1", "::1"):
                continue
            if allowed_peers and pip not in allowed_peers:
                unrecognized_peer = True
            peer_tokens.append(hashlib.sha256(peer_tok.encode("utf-8")).hexdigest()[:16])
        peer_tokens.sort()
        peer_set_sha = hashlib.sha256(",".join(peer_tokens).encode("utf-8")).hexdigest()
        obs_ep = int(time.time())
        obs_cst = datetime.datetime.fromtimestamp(obs_ep, CST).strftime("%Y-%m-%d %H:%M:%S")
        _emit_cur({
            "role": role,
            "ok": True,
            "reason": out_reason,
            "other_inbound_conn_zero": other_conn_zero,
            "other_inbound_state": other_inb_state,
            "other_inbound_evidence_valid": other_inb_evidence_valid,
            "other_inbound_stale_idle_ok": other_inb_stale_ok,
            "other_inbound_fp_version": OTHER_INB_FP_VERSION,
            "other_inbound_fingerprint": other_inb_fp,
            "other_all_inbounds_bytes": other_same_inb_bytes + other_other_inb_bytes,
            "own_lane_count": own_hits,
            "own_up_bytes": own_up_bytes,
            "own_down_bytes": own_down_bytes,
            "own_raw_total_bytes": own_up_bytes + own_down_bytes,
            "own_traffic_scope": "relay_own_3_lanes_raw_counter_non_settlement",
            "est_count": len(peer_tokens),
            "conn_within_bound": (len(peer_tokens) <= max_own) and (not unrecognized_peer),
            "unrecognized_peer": unrecognized_peer,
            "allowed_own_peer_ips_enforced": bool(allowed_peers),
            "peer_tokens": peer_tokens,
            "peer_set_sha256": peer_set_sha,
            "observed_utc_epoch": obs_ep,
            "observed_at_cst": obs_cst,
        })
        return 0
    except Exception as exc:
        _emit_cur({"ok": False, "reason": f"relay_probe_err:{type(exc).__name__}"})
        return 0


if __name__ == "__main__":
    sys.exit(main())
