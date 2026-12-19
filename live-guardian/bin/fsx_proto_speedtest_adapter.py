#!/usr/bin/env python3
"""
Isolated `xr30-fsx` Direct-Click Speedtest Adapter (`fsx_proto_speedtest_adapter.py`)

Minimal local-only per-request authorization coordinator for the already-installed
XR30 outbound -> fnOS :28462 signed speedtest worker:
  - Zero SSH, zero subprocesses, zero 4-node (R1/R2/E1/E2) polling, zero 150s shared-busy wait,
    and zero access to any external relay/exit server.
  - Issues, renews (every 5s, 12s short TTL), and revokes an explicit internal per-request
    authorization (`kind="xr30_direct_click_speedtest_auth_v1"`, `scope="xr30_local_live_guarded_direct"`,
    `outer_four_node_verified=False`) under cross-process `flock`, bound to the exact single
    authorized `xr30-fsx` request/order/device/app/chat/operator tuple.
  - Never fabricates `all_four_idle=True` or 4-node `roles`.
"""
import base64
import concurrent.futures
import datetime
import fcntl
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import shlex
import signal
import stat
import subprocess
import sys
import time

CST = datetime.timezone(datetime.timedelta(hours=8))
DIRECT_AUTH_KIND = "xr30_direct_click_speedtest_auth_v1"
DIRECT_AUTH_SCOPE = "xr30_local_live_guarded_direct"
OUTER_PROBE_CFG_KIND = "xr30_fnos_outer_shared_idle_probe_v1"
SIX_METRICS_SUPPLEMENT_KIND = "xr30_speedtest_six_metrics_supplement_v1"
RELAY_REPLY_KIND = "nsp_outer_relay_ro_idle_v1"
EXIT_REPLY_KIND = "nsp_outer_exit_ro_idle_v1"
PASSIVE_ACTION_LITERAL = "xr30-fsx-passive-v1"
PASSIVE_ACTION_V2_LITERAL = "nsp-xr30-passive-v2"
ALLOWED_PASSIVE_ACTIONS = frozenset({PASSIVE_ACTION_LITERAL, PASSIVE_ACTION_V2_LITERAL})
RELAY_PASSIVE_REPLY_KIND = "nsp_outer_relay_ro_passive_v1"
EXIT_PASSIVE_REPLY_KIND = "nsp_outer_exit_ro_passive_v1"
ALLOWED_RELAY_ROLES = ("R1", "R2")
ALLOWED_EXIT_ROLES = ("E1", "E2")
TRUSTED_SSH_BIN = "/usr/bin/ssh"
ALLOWED_CID = "xr30-fsx"  # Legacy default only; all CID_RE tenants are supported.
CID_STRICT_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,31}$")
SAFE_WG_IF_RE = re.compile(r"^[a-z][a-z0-9._-]{0,15}$")


def resolve_passive_action_literal(cid: str, configured_action: str = "") -> str:
    act = str(configured_action or "").strip()
    if act:
        if act not in ALLOWED_PASSIVE_ACTIONS:
            raise ValueError("invalid_passive_action_literal")
        if act == PASSIVE_ACTION_LITERAL and cid != ALLOWED_CID:
            raise ValueError("legacy_passive_action_only_for_xr30_fsx")
        return act
    return PASSIVE_ACTION_LITERAL if cid == ALLOWED_CID else PASSIVE_ACTION_V2_LITERAL
AUTH_TTL_SEC = 12.0
AUTH_RENEW_INTERVAL_SEC = 5.0
POST_DISPATCH_RUN_CAP_SEC = 75.0
MAX_PRE_DISPATCH_WAIT_CAP_SEC = 180.0
ROUND_PROBE_TIMEOUT_SEC = 10.0
PASSIVE_PROBE_TIMEOUT_SEC = 14.0
COLON_MAX_STDOUT_BYTES = 8192
PASSIVE_MAX_STDOUT_BYTES = 128 * 1024
PASSIVE_MAX_RETURN_ROWS = 1200
SAFE_REASON_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,96}$")
SAFE_LANE_ROLE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,31}$")
PASSIVE_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
PASSIVE_HMS_RE = re.compile(r"^([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]$")
PASSIVE_UINT_RE = re.compile(r"^[0-9]{1,10}$")
PASSIVE_FLOAT_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)?$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
FORBIDDEN_PRIVATE_PREFIXES = (
    "/opt/offline-path-1", "/opt/offline-path-2", "/etc", "/usr", "/bin", "/sbin", "/System", "/Library",
)
SAFE_SSH_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
SAFE_SSH_USER_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}$")
SAFE_ALIAS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SAFE_SSH_PATH_RE = re.compile(r"^/[A-Za-z0-9._/@:+-]+(?:/[A-Za-z0-9._/@:+-]+)*$")
ALLOWED_SSH_HOSTKEY_TYPES = frozenset({
    "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa",
})
FORBIDDEN_SSH_DIRECTIVES = frozenset({
    "match", "proxycommand", "localcommand", "remotecommand", "permitlocalcommand",
    "forwardagent", "forwardx11", "forwardx11trusted", "localforward", "remoteforward",
    "dynamicforward", "controlmaster", "controlpath", "controlpersist", "include",
    "knownhostscommand", "securitykeyprovider", "pkcs11provider", "tunnel", "permitopen",
    "sessiontype", "forkafterauthentication", "requesttty", "identityagent", "certificatefile",
})
ALLOWED_SSH_DIRECTIVES = frozenset({
    "host", "hostname", "user", "port", "identityfile", "identitiesonly",
    "proxyjump", "userknownhostsfile", "stricthostkeychecking", "hostkeyalias",
    "connecttimeout", "serveraliveinterval", "serveralivecountmax",
    "addressfamily", "pubkeyauthentication", "passwordauthentication",
    "kbdinteractiveauthentication", "batchmode",
})


def _now_cst_str(ep=None) -> str:
    dt = datetime.datetime.now(CST) if ep is None else datetime.datetime.fromtimestamp(float(ep), CST)
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def _sanitize_reason(why: str, fallback: str) -> str:
    s = str(why or "").strip()
    return s if SAFE_REASON_RE.fullmatch(s) else fallback


def _mutate_delegated_state_locked(bot_mod, cid: str, req_id: str, mutator_fn):
    state_path, lock_path = bot_mod._delegated_speedtest_paths(cid)
    if os.path.islink(lock_path):
        return {"request_id": req_id, "status": "failed", "reason": "lock_symlink_forbidden"}
    lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        doc = bot_mod._read_delegated_speedtest_state_strict(state_path)
        if not isinstance(doc, dict) or doc.get("request_id") != req_id:
            return {"request_id": req_id, "status": "failed", "reason": "request_missing_or_mismatch"}
        changed = bool(mutator_fn(doc))
        if changed:
            bot_mod._write_delegated_speedtest_state_0600(state_path, doc)
        return doc
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        except Exception:
            pass
        os.close(lock_fd)


def run_proto_manual_speedtest_via_28462(
    bot_mod,
    cfg: dict,
    auth_meta: dict,
    req_id: str,
    exp_ep: float,
    on_running_cb=None,
    cancel_event=None,
) -> dict:
    """
    Immediate direct-click per-request authorization loop for XR30 outbound `:28462` worker:
      1. Verifies `:28462` listener readiness and exact `xr30-fsx` request/order/device/app/chat/operator binding.
      2. Immediately grants short-TTL (12s) `direct_worker_auth` (`outer_four_node_verified=False`) under `flock`.
      3. Renews every 5s while waiting for worker poll (bounded by `exp_ep` and monotonic pre-dispatch deadline)
         and while worker executes (bounded by monotonic `POST_DISPATCH_RUN_CAP_SEC=75s`).
      4. Revokes immediately on stop signal, timeout, or state conflict so XR30 terminates cleanly on next progress check.
    """
    if not isinstance(auth_meta, dict) or not CID_STRICT_RE.fullmatch(str(auth_meta.get("client_id") or "").strip()):
        return {"request_id": str(req_id or ""), "status": "rejected", "reason": "direct_worker_auth_invalid_client_id"}
    cid = str(auth_meta.get("client_id")).strip()

    def _reject_pending(safe_r: str):
        def _mut(d):
            if d.get("status") != "pending_manager_window":
                return False
            no_disp = (
                not d.get("worker_nonce")
                and not d.get("dispatched_at_epoch")
                and d.get("result") is None
            )
            d["status"] = "rejected"
            d["reason"] = safe_r
            d["shared_idle_lease"] = None
            d["refused_zero_traffic_no_run"] = bool(no_disp)
            d["updated_at_epoch"] = time.time()
            return True

        return _mutate_delegated_state_locked(bot_mod, cid, req_id, _mut)

    ok_w, w_reason, w_cfg = bot_mod._validate_delegated_speedtest_worker_listener_config(cfg)
    if not ok_w or not isinstance(w_cfg, dict) or not isinstance(w_cfg.get("auth_meta"), dict):
        return _reject_pending(_sanitize_reason(w_reason, "worker_api_28462_not_ready"))

    w_meta = w_cfg["auth_meta"]
    exp_dev = str(w_meta.get("device_id") or "").strip().lower()
    exp_os = w_meta.get("order_scope")
    exp_app_sha = str(w_meta.get("app_id_sha256") or "").strip().lower()
    exp_chat_sha = str(w_meta.get("chat_id_sha256") or "").strip().lower()
    exp_op_sha = str(auth_meta.get("operator_open_id_sha256") or "").strip().lower()
    meta_dev = str(auth_meta.get("device_id") or "").strip().lower()

    if (
        not exp_dev
        or (meta_dev and meta_dev != exp_dev)
        or not isinstance(exp_os, dict)
        or auth_meta.get("order_scope") != exp_os
        or not HEX64_RE.fullmatch(exp_app_sha)
        or not HEX64_RE.fullmatch(exp_chat_sha)
        or not HEX64_RE.fullmatch(exp_op_sha)
        or not hmac.compare_digest(str(auth_meta.get("app_id_sha256") or "").strip().lower(), exp_app_sha)
        or not hmac.compare_digest(str(auth_meta.get("chat_id_sha256") or "").strip().lower(), exp_chat_sha)
    ):
        return _reject_pending("direct_worker_auth_scope_mismatch")

    def _doc_scope_matches(d) -> bool:
        if not isinstance(d, dict):
            return False
        doc_dev = str(d.get("device_id") or "").strip().lower()
        return (
            d.get("request_id") == req_id
            and d.get("client_id") == cid
            and (not doc_dev or doc_dev == exp_dev)
            and d.get("order_scope") == exp_os
            and hmac.compare_digest(str(d.get("app_id_sha256") or "").strip().lower(), exp_app_sha)
            and hmac.compare_digest(str(d.get("chat_id_sha256") or "").strip().lower(), exp_chat_sha)
            and hmac.compare_digest(str(d.get("operator_open_id_sha256") or "").strip().lower(), exp_op_sha)
            and abs(float(d.get("expires_at_epoch") or 0.0) - float(exp_ep)) < 0.001
        )

    def _doc_is_strictly_pre_auth_pending(d, now_e: float, require_not_expired: bool = True) -> bool:
        if not _doc_scope_matches(d):
            return False
        if (
            d.get("status") != "pending_manager_window"
            or d.get("direct_worker_auth") is not None
            or d.get("shared_idle_lease") is not None
            or bool(d.get("worker_nonce"))
            or bool(d.get("dispatched_at_epoch"))
            or bool(d.get("first_auth_issued_at_epoch"))
            or d.get("result") is not None
        ):
            return False
        if require_not_expired and now_e >= float(exp_ep):
            return False
        return True

    def _revoke_and_finalize(why: str, wait_worker_abort: bool = True, expired_poll_status: bool = False):
        safe_w = _sanitize_reason(why, "direct_worker_auth_revoked")

        def _mut_rev(d):
            st_cur = str(d.get("status") or "")
            if st_cur not in ("pending_manager_window", "running_worker"):
                return False
            now_e = time.time()
            d["shared_idle_lease"] = None
            if d.get("direct_worker_auth") is not None or st_cur == "running_worker":
                cur_a = dict(d.get("direct_worker_auth") or {})
                cur_a.update({
                    "schema_version": 1,
                    "kind": DIRECT_AUTH_KIND,
                    "scope": DIRECT_AUTH_SCOPE,
                    "request_id": req_id,
                    "authorized": False,
                    "outer_four_node_verified": False,
                    "revoked": True,
                    "revoke_reason": safe_w,
                    "revoked_at_epoch": now_e,
                })
                d["direct_worker_auth"] = cur_a
            if st_cur == "pending_manager_window":
                no_disp = (
                    not d.get("worker_nonce")
                    and not d.get("dispatched_at_epoch")
                    and d.get("result") is None
                )
                d["status"] = "expired_no_manager_window" if expired_poll_status else "rejected"
                d["reason"] = safe_w
                d["refused_zero_traffic_no_run"] = bool(no_disp)
            else:
                d["refused_zero_traffic_no_run"] = False
            d["updated_at_epoch"] = now_e
            return True

        cur_d = _mutate_delegated_state_locked(bot_mod, cid, req_id, _mut_rev)
        if cur_d.get("status") == "running_worker":
            if wait_worker_abort:
                wait_end = time.monotonic() + 6.0
                while time.monotonic() < wait_end:
                    cur_d = _mutate_delegated_state_locked(bot_mod, cid, req_id, lambda _: False)
                    if cur_d.get("status") not in ("pending_manager_window", "running_worker"):
                        return cur_d
                    time.sleep(0.5)

            def _mut_abort(d):
                if d.get("status") != "running_worker":
                    return False
                d["status"] = "aborted"
                d["reason"] = safe_w
                d["worker_nonce"] = ""
                d["refused_zero_traffic_no_run"] = False
                d["updated_at_epoch"] = time.time()
                return True

            return _mutate_delegated_state_locked(bot_mod, cid, req_id, _mut_abort)
        return cur_d

    win_id = f"fnos-direct-{secrets.token_hex(6)}"
    lease_seq = 0
    saw_running = False
    start_mono = time.monotonic()
    rem_req = min(MAX_PRE_DISPATCH_WAIT_CAP_SEC, max(0.0, float(exp_ep) - time.time()))
    pre_auth_deadline_mono = start_mono + rem_req
    run_hard_deadline_mono_box = [None]
    overall_hard_deadline_mono = pre_auth_deadline_mono + POST_DISPATCH_RUN_CAP_SEC
    stop_fn = lambda: bool(getattr(bot_mod, "STOP_FLAG", False)) or (cancel_event is not None and cancel_event.is_set())

    try:
        while True:
            now_mono = time.monotonic()
            if now_mono >= overall_hard_deadline_mono:
                break
            if run_hard_deadline_mono_box[0] is not None and now_mono >= run_hard_deadline_mono_box[0]:
                break

            if stop_fn():
                cur_chk = _mutate_delegated_state_locked(bot_mod, cid, req_id, lambda _: False)
                if cur_chk.get("status") not in ("pending_manager_window", "running_worker"):
                    return cur_chk
                return _revoke_and_finalize("fnos_bot_stopping", wait_worker_abort=False)

            next_seq = lease_seq + 1
            granted_ok = [False]
            granted_mono = [0.0]
            grant_reject_why = [""]

            def _grant(d):
                now_ep = time.time()
                now_m = time.monotonic()
                if stop_fn():
                    grant_reject_why[0] = "fnos_bot_stopping"
                    return False
                if next_seq == 1:
                    if now_m >= pre_auth_deadline_mono or now_ep >= float(exp_ep):
                        grant_reject_why[0] = "xr30_worker_poll_timeout"
                        return False
                    if not _doc_is_strictly_pre_auth_pending(d, now_ep, require_not_expired=True):
                        grant_reject_why[0] = "conflicting_state_at_first_auth"
                        return False
                    d["device_id"] = exp_dev
                    d["first_auth_issued_at_epoch"] = now_ep
                else:
                    if not _doc_scope_matches(d):
                        grant_reject_why[0] = "direct_worker_auth_scope_mismatch"
                        return False
                    st_d = str(d.get("status") or "")
                    if st_d not in ("pending_manager_window", "running_worker"):
                        return False
                    if st_d == "pending_manager_window" and (now_m >= pre_auth_deadline_mono or now_ep >= float(exp_ep)):
                        grant_reject_why[0] = "xr30_worker_poll_timeout"
                        return False
                    if st_d == "running_worker":
                        if run_hard_deadline_mono_box[0] is None:
                            run_hard_deadline_mono_box[0] = now_m + POST_DISPATCH_RUN_CAP_SEC
                        if now_m >= run_hard_deadline_mono_box[0]:
                            grant_reject_why[0] = "delegated_speedtest_execution_timeout"
                            return False
                    cur_a = d.get("direct_worker_auth")
                    if (
                        not isinstance(cur_a, dict)
                        or cur_a.get("kind") != DIRECT_AUTH_KIND
                        or cur_a.get("scope") != DIRECT_AUTH_SCOPE
                        or cur_a.get("authorized") is not True
                        or cur_a.get("outer_four_node_verified") is not False
                        or cur_a.get("revoked") is True
                        or cur_a.get("request_id") != req_id
                        or int(cur_a.get("lease_seq") or 0) != lease_seq
                    ):
                        grant_reject_why[0] = "direct_worker_auth_conflict"
                        return False

                d["shared_idle_lease"] = None
                d["direct_worker_auth"] = {
                    "schema_version": 1,
                    "kind": DIRECT_AUTH_KIND,
                    "scope": DIRECT_AUTH_SCOPE,
                    "request_id": req_id,
                    "window_id": win_id,
                    "client_id": cid,
                    "device_id": exp_dev,
                    "order_scope": dict(exp_os),
                    "app_id_sha256": exp_app_sha,
                    "chat_id_sha256": exp_chat_sha,
                    "operator_open_id_sha256": exp_op_sha,
                    "lease_seq": next_seq,
                    "issued_at_epoch": now_ep,
                    "issued_at_cst": _now_cst_str(now_ep),
                    "expires_at_epoch": now_ep + AUTH_TTL_SEC,
                    "authorized": True,
                    "outer_four_node_verified": False,
                    "revoked": False,
                }
                d["updated_at_epoch"] = now_ep
                granted_ok[0] = True
                granted_mono[0] = now_m
                return True

            cur_doc = _mutate_delegated_state_locked(bot_mod, cid, req_id, _grant)
            if not granted_ok[0]:
                st_now = str(cur_doc.get("status") or "")
                if st_now not in ("pending_manager_window", "running_worker"):
                    return cur_doc
                why_g = grant_reject_why[0]
                if why_g == "fnos_bot_stopping":
                    return _revoke_and_finalize("fnos_bot_stopping", wait_worker_abort=False)
                if why_g == "xr30_worker_poll_timeout":
                    return _revoke_and_finalize(
                        "xr30_worker_poll_timeout", wait_worker_abort=False, expired_poll_status=True
                    )
                if why_g == "delegated_speedtest_execution_timeout":
                    return _revoke_and_finalize("delegated_speedtest_execution_timeout", wait_worker_abort=True)
                return _revoke_and_finalize(why_g or "direct_worker_auth_conflict", wait_worker_abort=False)

            lease_seq = next_seq
            st_now = str(cur_doc.get("status") or "")
            if st_now not in ("pending_manager_window", "running_worker"):
                return cur_doc
            if st_now == "running_worker":
                if run_hard_deadline_mono_box[0] is None:
                    run_hard_deadline_mono_box[0] = time.monotonic() + POST_DISPATCH_RUN_CAP_SEC
                if not saw_running:
                    saw_running = True
                    if callable(on_running_cb):
                        try:
                            on_running_cb()
                        except Exception:
                            pass

            next_renew = min(overall_hard_deadline_mono, granted_mono[0] + AUTH_RENEW_INTERVAL_SEC)
            if run_hard_deadline_mono_box[0] is not None:
                next_renew = min(next_renew, run_hard_deadline_mono_box[0])
            elif st_now == "pending_manager_window":
                next_renew = min(next_renew, pre_auth_deadline_mono)

            while time.monotonic() < next_renew:
                if stop_fn():
                    cur_chk = _mutate_delegated_state_locked(bot_mod, cid, req_id, lambda _: False)
                    if cur_chk.get("status") not in ("pending_manager_window", "running_worker"):
                        return cur_chk
                    return _revoke_and_finalize("fnos_bot_stopping", wait_worker_abort=False)
                cur_doc = _mutate_delegated_state_locked(bot_mod, cid, req_id, lambda _: False)
                st_now = str(cur_doc.get("status") or "")
                if st_now not in ("pending_manager_window", "running_worker"):
                    return cur_doc
                if st_now == "pending_manager_window" and (
                    time.time() >= float(exp_ep) or time.monotonic() >= pre_auth_deadline_mono
                ):
                    return _revoke_and_finalize(
                        "xr30_worker_poll_timeout", wait_worker_abort=False, expired_poll_status=True
                    )
                if st_now == "running_worker":
                    if run_hard_deadline_mono_box[0] is None:
                        run_hard_deadline_mono_box[0] = time.monotonic() + POST_DISPATCH_RUN_CAP_SEC
                        next_renew = min(next_renew, run_hard_deadline_mono_box[0])
                    if not saw_running:
                        saw_running = True
                        if callable(on_running_cb):
                            try:
                                on_running_cb()
                            except Exception:
                                pass
                    if time.monotonic() >= run_hard_deadline_mono_box[0]:
                        break
                time.sleep(0.5)

        cur_end = _mutate_delegated_state_locked(bot_mod, cid, req_id, lambda _: False)
        st_end = str(cur_end.get("status") or "")
        if st_end not in ("pending_manager_window", "running_worker"):
            return cur_end
        if st_end == "pending_manager_window":
            return _revoke_and_finalize(
                "xr30_worker_poll_timeout", wait_worker_abort=False, expired_poll_status=True
            )
        return _revoke_and_finalize("delegated_speedtest_execution_timeout", wait_worker_abort=True)
    except Exception as exc:
        return _revoke_and_finalize(f"direct_auth_loop_err:{type(exc).__name__}", wait_worker_abort=False)


# ---------------------------------------------------------------------------
# Post-Success-Only Bounded Supplementary Outer Metrics Reader (R1/R2 + E1/E2)
# Minimum transport copied verbatim from `outer-transport.reference.py`:
#   - NEVER invoked during lease/authorization or before XR30 measurement.
#   - Strictly opt-in (`feishu_app.fnos_post_success_six_metrics_enabled is True`)
#     reusing existing protected `feishu_app.fnos_outer_idle_probe_config_path`,
#     existing host-key pins, existing jump ProxyCommand, and forced `:` only.
# ---------------------------------------------------------------------------
def _no_dup_pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate_json_key:{k}")
        out[k] = v
    return out


def _assert_outside_vip_workspaces(path_str: str, vip_root: str, label: str):
    vip_real = os.path.realpath(vip_root) if (vip_root and os.path.exists(vip_root)) else os.path.abspath(vip_root or "/vip-workspaces")
    p_norm = os.path.normpath(path_str)
    if p_norm == vip_real or p_norm.startswith(vip_real + os.sep) or "/vip-workspaces/" in (p_norm + "/"):
        raise ValueError(f"{label}_inside_vip_workspaces_forbidden")


def _assert_safe_ssh_token_free_path(path_str: str, label: str) -> str:
    s = str(path_str or "")
    if (
        not s
        or not SAFE_SSH_PATH_RE.fullmatch(s)
        or ".." in s.split("/")
        or "%" in s
        or "\n" in s
        or "\r" in s
        or "\x00" in s
    ):
        raise ValueError(f"{label}_unsafe_ssh_path")
    return s


def _validate_private_file(raw_path: str, vip_root: str, label: str, require_0600: bool = True) -> str:
    s = str(raw_path or "").strip()
    if not s or "\x00" in s or not os.path.isabs(s) or ".." in s.split("/"):
        raise ValueError(f"{label}_path_invalid")
    p = os.path.normpath(s)
    _assert_outside_vip_workspaces(p, vip_root, label)
    parent = os.path.dirname(p)
    st_p = os.lstat(parent)
    p_mask = 0o077 if require_0600 else 0o022
    if stat.S_ISLNK(st_p.st_mode) or not stat.S_ISDIR(st_p.st_mode) or st_p.st_uid != os.geteuid() or (st_p.st_mode & p_mask) != 0:
        raise ValueError(f"{label}_parent_dir_untrusted")
    st_f = os.lstat(p)
    f_mask = 0o077 if require_0600 else 0o022
    if stat.S_ISLNK(st_f.st_mode) or not stat.S_ISREG(st_f.st_mode) or st_f.st_uid != os.geteuid() or st_f.st_nlink != 1 or (st_f.st_mode & f_mask) != 0:
        raise ValueError(f"{label}_file_untrusted")
    real_p = os.path.realpath(p)
    _assert_outside_vip_workspaces(real_p, vip_root, label)
    for pref in FORBIDDEN_PRIVATE_PREFIXES:
        if real_p == pref or real_p.startswith(pref + "/"):
            raise ValueError(f"{label}_forbidden_prefix")
    return real_p


def _verify_known_hosts_pin_strict(kh_path: str, ssh_host: str, ssh_port: int, expected_sha256: str, host_key_alias: str = "") -> str:
    fd = os.open(kh_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode) or fst.st_uid != os.geteuid() or fst.st_nlink != 1 or fst.st_size <= 0 or fst.st_size > 262144:
            raise ValueError("outer_known_hosts_untrusted")
        raw_txt = os.read(fd, 262145).decode("utf-8")
    finally:
        os.close(fd)
    target_key = host_key_alias if host_key_alias else (ssh_host if ssh_port == 22 else f"[{ssh_host}]:{ssh_port}")
    matched = 0
    matched_line = ""
    for raw_ln in raw_txt.splitlines():
        ln = raw_ln.strip()
        if not ln or ln.startswith("#"):
            continue
        parts = ln.split()
        if parts[0].startswith("@") or len(parts) < 3 or any(c in parts[0] for c in ("*", "?", "!")):
            raise ValueError("outer_known_hosts_wildcard_or_marker_forbidden")
        if target_key not in parts[0].split(","):
            continue
        ktype, kb64 = parts[1], parts[2]
        if ktype not in ALLOWED_SSH_HOSTKEY_TYPES:
            raise ValueError("outer_known_hosts_keytype_disallowed")
        blob = base64.b64decode(kb64, validate=True)
        if not hmac.compare_digest(hashlib.sha256(blob).hexdigest(), expected_sha256):
            raise ValueError("outer_known_hosts_pin_mismatch")
        matched += 1
        if matched > 1:
            raise ValueError("outer_known_hosts_multiple_keys_forbidden")
        matched_line = f"{target_key} {ktype} {kb64}\n"
    if matched != 1:
        raise ValueError("outer_known_hosts_pin_missing")
    return matched_line


def _parse_dedicated_ssh_config_strict(raw_cfg_path: str, vip_root: str) -> dict:
    p = _validate_private_file(raw_cfg_path, vip_root, "outer_ssh_cfg", require_0600=True)
    fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        fst = os.fstat(fd)
        if fst.st_size <= 0 or fst.st_size > 128 * 1024:
            raise ValueError("outer_ssh_cfg_size_invalid")
        raw_txt = os.read(fd, 128 * 1024 + 1).decode("utf-8")
    finally:
        os.close(fd)

    raw_hosts = {}
    cur_hosts = []
    for raw_ln in raw_txt.splitlines():
        ln = raw_ln.strip()
        if not ln or ln.startswith("#"):
            continue
        m = re.match(r"^([A-Za-z][A-Za-z0-9]*)(?:\s*=\s*|\s+)(.+)$", ln)
        if not m:
            raise ValueError("outer_ssh_cfg_syntax_invalid")
        k, v = m.group(1).lower(), m.group(2).strip()
        if k in FORBIDDEN_SSH_DIRECTIVES:
            raise ValueError(f"outer_ssh_cfg_forbidden_directive:{k}")
        if k not in ALLOWED_SSH_DIRECTIVES:
            raise ValueError(f"outer_ssh_cfg_unrecognized_directive:{k}")
        if k == "host":
            als = v.split()
            if not als:
                raise ValueError("outer_ssh_cfg_host_invalid")
            for al in als:
                if any(c in al for c in ("*", "?", "!")) or not SAFE_ALIAS_RE.fullmatch(al):
                    raise ValueError(f"outer_ssh_cfg_wildcard_or_invalid_host:{al}")
                raw_hosts.setdefault(al, {})
            cur_hosts = als
            continue
        if not cur_hosts:
            raise ValueError("outer_ssh_cfg_directive_outside_host")
        if k == "stricthostkeychecking" and v.lower() in ("no", "off", "accept-new"):
            raise ValueError("outer_ssh_cfg_insecure_host_key_policy")
        for al in cur_hosts:
            raw_hosts[al].setdefault(k, []).append(v)

    parsed = {}
    for al, d in raw_hosts.items():
        hostname = (d.get("hostname") or [""])[0].strip().strip('"').strip("'")
        user = (d.get("user") or [""])[0].strip().strip('"').strip("'")
        port_raw = (d.get("port") or ["22"])[0].strip().strip('"').strip("'")
        hk_al = (d.get("hostkeyalias") or [""])[0].strip().strip('"').strip("'")
        pj_raw = [x.strip().strip('"').strip("'") for x in (d.get("proxyjump") or [])]
        pj_list = [x for x in pj_raw if x.lower() != "none"]
        ids = []
        for id_raw in (d.get("identityfile") or []):
            id_s = id_raw.strip().strip('"').strip("'")
            if id_s.lower() == "none":
                continue
            if not os.path.isabs(id_s) or id_s.startswith("-") or ".." in id_s.split("/") or "%" in id_s or "\x00" in id_s:
                raise ValueError(f"outer_ssh_cfg_identity_invalid:{al}")
            id_real = _validate_private_file(id_s, vip_root, "outer_ssh_identity", require_0600=True)
            _assert_safe_ssh_token_free_path(id_real, "outer_ssh_identity")
            if id_real not in ids:
                ids.append(id_real)
        if not SAFE_SSH_HOST_RE.fullmatch(hostname) or hostname.startswith("-"):
            raise ValueError(f"outer_ssh_cfg_hostname_invalid:{al}")
        if not SAFE_SSH_USER_RE.fullmatch(user):
            raise ValueError(f"outer_ssh_cfg_user_invalid:{al}")
        if not port_raw.isdigit() or not (1 <= int(port_raw) <= 65535):
            raise ValueError(f"outer_ssh_cfg_port_invalid:{al}")
        if hk_al and (not SAFE_SSH_HOST_RE.fullmatch(hk_al) or hk_al.startswith("-")):
            raise ValueError(f"outer_ssh_cfg_hostkeyalias_invalid:{al}")
        if not ids or len(ids) > 2:
            raise ValueError(f"outer_ssh_cfg_identity_required:{al}")
        parsed[al] = {
            "alias": al, "hostname": hostname, "user": user, "port": int(port_raw),
            "hostkeyalias": hk_al, "identity_files": ids, "proxyjump": pj_list, "proxyjump_raw": pj_raw,
        }
    return parsed


def load_validated_post_success_outer_config(cfg_doc: dict, auth_meta: dict, vip_root: str):
    """
    Validates opt-in post-success-only read of existing protected `fnos_outer_idle_probe_config_path`
    (default OFF unless `feishu_app.fnos_post_success_six_metrics_enabled is True`).
    NEVER called before or during worker authorization/measurement.
    """
    fapp = (cfg_doc or {}).get("feishu_app") if isinstance(cfg_doc, dict) else {}
    if not isinstance(fapp, dict):
        return False, "feishu_app_missing", None
    raw_en = fapp.get("fnos_post_success_six_metrics_enabled")
    if raw_en is None or raw_en is False:
        return False, "post_success_six_metrics_disabled", None
    if raw_en is not True:
        return False, "post_success_six_metrics_flag_must_be_bool", None

    cfg_path = str(fapp.get("fnos_outer_idle_probe_config_path") or "").strip()
    try:
        p_real = _validate_private_file(cfg_path, vip_root, "fnos_outer_probe_cfg", require_0600=True)
        fd_cfg = os.open(p_real, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            fst_cfg = os.fstat(fd_cfg)
            if not stat.S_ISREG(fst_cfg.st_mode) or fst_cfg.st_uid != os.geteuid() or fst_cfg.st_nlink != 1 or (fst_cfg.st_mode & 0o077) != 0:
                return False, "fnos_outer_probe_cfg_untrusted", None
            raw = os.read(fd_cfg, 65537)
        finally:
            os.close(fd_cfg)
        if not raw or len(raw) > 65536:
            return False, "fnos_outer_probe_cfg_size_invalid", None
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dup_pairs)
    except Exception as exc:
        return False, f"fnos_outer_probe_cfg_read:{exc}", None

    exp_cid = str(auth_meta.get("client_id") or "").strip()
    if (
        not isinstance(doc, dict)
        or doc.get("schema_version") != 1
        or doc.get("kind") != OUTER_PROBE_CFG_KIND
        or doc.get("enabled") is not True
        or not CID_STRICT_RE.fullmatch(str(doc.get("client_id") or "").strip())
        or (exp_cid and str(doc.get("client_id") or "").strip() != exp_cid)
        or doc.get("order_scope") != auth_meta["order_scope"]
        or str(doc.get("device_id") or "").strip().lower() != str(auth_meta.get("device_id") or "").strip().lower()
    ):
        return False, "fnos_outer_probe_cfg_scope_or_schema_invalid", None
    resolved_cid = str(doc.get("client_id")).strip()

    try:
        ssh_hosts = _parse_dedicated_ssh_config_strict(doc.get("outer_ssh_config_path"), vip_root)
        outer_kh = _validate_private_file(doc.get("outer_known_hosts_path"), vip_root, "outer_kh", require_0600=False)

        jumps_raw = doc.get("jump_hosts")
        if not isinstance(jumps_raw, dict) or not jumps_raw:
            return False, "outer_probe_jump_hosts_required", None
        norm_jumps = {}
        for j_al, j_spec in jumps_raw.items():
            if not SAFE_ALIAS_RE.fullmatch(str(j_al or "")) or j_al not in ssh_hosts or not isinstance(j_spec, dict):
                return False, f"outer_probe_jump_invalid:{j_al}", None
            j_st = ssh_hosts[j_al]
            if j_st["proxyjump"]:
                return False, f"outer_probe_chained_jump_forbidden:{j_al}", None
            j_hk = str(j_spec.get("expected_host_key_sha256") or "").strip().lower()
            if not HEX64_RE.fullmatch(j_hk):
                return False, f"outer_probe_jump_pin_invalid:{j_al}", None
            _verify_known_hosts_pin_strict(outer_kh, j_st["hostname"], j_st["port"], j_hk, j_st["hostkeyalias"])
            norm_jumps[j_al] = {"stanza": j_st, "expected_host_key_sha256": j_hk}

        relays_raw = doc.get("relays")
        exits_raw = doc.get("exits")
        if not isinstance(relays_raw, dict) or set(relays_raw.keys()) != {"R1", "R2"}:
            return False, "outer_probe_relays_R1_R2_required", None
        if not isinstance(exits_raw, dict) or set(exits_raw.keys()) != {"E1", "E2"}:
            return False, "outer_probe_exits_E1_E2_required", None

        norm_relays = {}
        relay_aliases = set()
        for rk in ALLOWED_RELAY_ROLES:
            r = relays_raw[rk]
            if not isinstance(r, dict):
                return False, f"outer_probe_relay_{rk}_invalid", None
            al = str(r.get("ssh_alias") or "").strip()
            hk = str(r.get("expected_host_key_sha256") or "").strip().lower()
            if not SAFE_ALIAS_RE.fullmatch(al) or al not in ssh_hosts or al in norm_jumps or al in relay_aliases or not HEX64_RE.fullmatch(hk):
                return False, f"outer_probe_relay_{rk}_alias_or_pin_invalid", None
            r_st = ssh_hosts[al]
            if r_st["proxyjump"]:
                return False, f"outer_probe_relay_{rk}_proxyjump_forbidden", None
            _verify_known_hosts_pin_strict(outer_kh, r_st["hostname"], r_st["port"], hk, r_st["hostkeyalias"])
            relay_aliases.add(al)
            norm_relays[rk] = {"stanza": r_st, "expected_host_key_sha256": hk}

        norm_exits = {}
        exit_aliases = set()
        for ek in ALLOWED_EXIT_ROLES:
            e = exits_raw[ek]
            if not isinstance(e, dict):
                return False, f"outer_probe_exit_{ek}_invalid", None
            al = str(e.get("ssh_alias") or "").strip()
            hk = str(e.get("expected_host_key_sha256") or "").strip().lower()
            jmp = str(e.get("required_jump_alias") or "").strip()
            exp_wg_if = str(e.get("expected_wg_if") or "nspxr30wg").strip()
            if (
                not SAFE_ALIAS_RE.fullmatch(al)
                or al not in ssh_hosts
                or al in norm_jumps
                or al in relay_aliases
                or al in exit_aliases
                or not HEX64_RE.fullmatch(hk)
                or jmp not in norm_jumps
                or jmp == al
                or not SAFE_WG_IF_RE.fullmatch(exp_wg_if)
            ):
                return False, f"outer_probe_exit_{ek}_alias_pin_or_jump_invalid", None
            e_st = ssh_hosts[al]
            if e_st["proxyjump_raw"] and (len(e_st["proxyjump"]) != 1 or e_st["proxyjump"][0] != jmp):
                return False, f"outer_probe_exit_{ek}_direct_or_mismatched_jump_forbidden", None
            _verify_known_hosts_pin_strict(outer_kh, e_st["hostname"], e_st["port"], hk, e_st["hostkeyalias"])
            exit_aliases.add(al)
            norm_exits[ek] = {
                "stanza": e_st,
                "expected_host_key_sha256": hk,
                "jump_stanza": norm_jumps[jmp]["stanza"],
                "expected_jump_host_key_sha256": norm_jumps[jmp]["expected_host_key_sha256"],
                "expected_wg_if": exp_wg_if,
            }
        eff_action = resolve_passive_action_literal(
            resolved_cid,
            str(doc.get("passive_action_literal") or fapp.get("passive_action_literal") or "").strip(),
        )
    except Exception as exc:
        return False, str(exc), None

    return True, "ok", {
        "client_id": resolved_cid,
        "passive_action_literal": eff_action,
        "outer_known_hosts_path": outer_kh,
        "relays": norm_relays,
        "exits": norm_exits,
    }


def _build_exit_jump_proxy_command(
    ssh_bin: str,
    eph_cfg: str,
    jump_alias: str,
    exit_role: str,
    exit_target_alias: str = "",
) -> str:
    if ssh_bin != TRUSTED_SSH_BIN:
        raise ValueError("proxy_cmd_untrusted_ssh_bin")
    safe_cfg = _assert_safe_ssh_token_free_path(eph_cfg, "proxy_cmd_eph_cfg")
    if not SAFE_ALIAS_RE.fullmatch(str(jump_alias or "")):
        raise ValueError("proxy_cmd_unsafe_jump_alias")
    if exit_role not in ALLOWED_EXIT_ROLES:
        raise ValueError("proxy_cmd_invalid_exit_role")
    target_token = exit_role
    if exit_target_alias:
        if not SAFE_ALIAS_RE.fullmatch(exit_target_alias):
            raise ValueError("proxy_cmd_unsafe_exit_alias")
        target_token = exit_target_alias
    cmd = shlex.join([ssh_bin, "-F", safe_cfg, "-T", "--", jump_alias, target_token])
    if "%" in cmd or "\n" in cmd or "\r" in cmd or "\x00" in cmd:
        raise ValueError("proxy_cmd_forbidden_chars")
    return cmd


def _render_stanza(stanza: dict, kh_file: str, proxy_command: str = "") -> str:
    safe_kh = _assert_safe_ssh_token_free_path(kh_file, "eph_known_hosts")
    lines = [
        f"Host {stanza['alias']}",
        f"  HostName {stanza['hostname']}",
        f"  User {stanza['user']}",
        f"  Port {stanza['port']}",
        "  BatchMode yes",
        "  PubkeyAuthentication yes",
        "  PreferredAuthentications publickey",
        "  PasswordAuthentication no",
        "  KbdInteractiveAuthentication no",
        "  HostbasedAuthentication no",
        "  GSSAPIAuthentication no",
        "  StrictHostKeyChecking yes",
        "  UpdateHostKeys no",
        "  CheckHostIP no",
        "  VerifyHostKeyDNS no",
        "  VisualHostKey no",
        "  CanonicalizeHostname no",
        "  EnableSSHKeysign no",
        "  GlobalKnownHostsFile /dev/null",
        f"  UserKnownHostsFile {safe_kh}",
        "  IdentitiesOnly yes",
        "  IdentityAgent none",
        "  ControlMaster no",
        "  ControlPath none",
        "  ControlPersist no",
        "  ForwardAgent no",
        "  ForwardX11 no",
        "  Tunnel no",
        "  ClearAllForwardings yes",
        "  ExitOnForwardFailure yes",
        "  PermitLocalCommand no",
        "  RemoteCommand none",
        "  RequestTTY no",
        "  EscapeChar none",
        "  LogLevel ERROR",
        "  ConnectTimeout 6",
        "  ServerAliveInterval 4",
        "  ServerAliveCountMax 2",
    ]
    if stanza["hostkeyalias"]:
        lines.append(f"  HostKeyAlias {stanza['hostkeyalias']}")
    for id_ref in stanza["identity_files"]:
        safe_id = _assert_safe_ssh_token_free_path(id_ref, "identity_file")
        lines.append(f"  IdentityFile {safe_id}")
    if proxy_command:
        if "%" in proxy_command or "\n" in proxy_command or "\r" in proxy_command or "\x00" in proxy_command:
            raise ValueError("proxy_cmd_forbidden_chars")
        lines.append(f"  ProxyCommand {proxy_command}")
        lines.append("  ProxyJump none")
    else:
        lines.append("  ProxyCommand none")
        lines.append("  ProxyJump none")
    return "\n".join(lines) + "\n"


def _resolve_trusted_ssh_bin() -> str:
    if os.path.isfile(TRUSTED_SSH_BIN) and not os.path.islink(TRUSTED_SSH_BIN) and os.access(TRUSTED_SSH_BIN, os.X_OK):
        return TRUSTED_SSH_BIN
    raise ValueError("trusted_ssh_binary_missing")


def _ensure_private_eph_dir(state_dir: str) -> str:
    eph_dir = os.path.join(state_dir, ".outer_probe_eph")
    if os.path.lexists(eph_dir):
        st = os.lstat(eph_dir)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
            raise ValueError("outer_probe_eph_dir_untrusted")
        os.chmod(eph_dir, 0o700)
    else:
        os.makedirs(eph_dir, mode=0o700, exist_ok=True)
        os.chmod(eph_dir, 0o700)
    return _assert_safe_ssh_token_free_path(os.path.realpath(eph_dir), "outer_probe_eph_dir")


def _is_valid_forced_remote_action(act: str) -> bool:
    if act == ":" or act in ALLOWED_PASSIVE_ACTIONS:
        return True
    parts = act.split(" ")
    return (
        len(parts) == 2
        and parts[0] == PASSIVE_ACTION_V2_LITERAL
        and bool(CID_STRICT_RE.fullmatch(parts[1]))
        and parts[1] not in (ALLOWED_CID, "fsx")
    )


def _ssh_forced_action_probe(
    role: str,
    stanza: dict,
    kh_path: str,
    expected_hk_sha: str,
    eph_dir: str,
    jump_stanza=None,
    expected_jump_hk_sha: str = "",
    remote_action: str = ":",
    max_stdout_bytes: int = COLON_MAX_STDOUT_BYTES,
    timeout_sec: float = ROUND_PROBE_TIMEOUT_SEC,
) -> dict:
    if not _is_valid_forced_remote_action(remote_action):
        raise ValueError("invalid_forced_remote_action")
    if role in ALLOWED_RELAY_ROLES:
        if jump_stanza is not None:
            raise ValueError("relay_jump_forbidden")
    elif role in ALLOWED_EXIT_ROLES:
        if jump_stanza is None or not HEX64_RE.fullmatch(str(expected_jump_hk_sha or "").strip().lower()):
            raise ValueError("exit_requires_pinned_jump")
    else:
        raise ValueError("invalid_probe_role")

    ssh_bin = _resolve_trusted_ssh_bin()
    kh_lines = [_verify_known_hosts_pin_strict(kh_path, stanza["hostname"], stanza["port"], expected_hk_sha, stanza["hostkeyalias"])]
    if jump_stanza is not None:
        kh_lines.append(_verify_known_hosts_pin_strict(kh_path, jump_stanza["hostname"], jump_stanza["port"], expected_jump_hk_sha, jump_stanza["hostkeyalias"]))

    tag = f"{role.lower()}.{stanza['alias']}.{os.getpid()}.{secrets.token_hex(5)}"
    eph_kh = _assert_safe_ssh_token_free_path(os.path.join(eph_dir, f".kh_{tag}"), "eph_known_hosts")
    eph_cfg = _assert_safe_ssh_token_free_path(os.path.join(eph_dir, f".cfg_{tag}"), "eph_ssh_cfg")
    proc = None
    try:
        fd_k = os.open(eph_kh, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            os.fchmod(fd_k, 0o600)
            os.write(fd_k, "".join(kh_lines).encode("utf-8"))
            os.fsync(fd_k)
        finally:
            os.close(fd_k)

        if jump_stanza is not None:
            use_alias = stanza["alias"] if remote_action.startswith(PASSIVE_ACTION_V2_LITERAL) else ""
            proxy_cmd = _build_exit_jump_proxy_command(ssh_bin, eph_cfg, jump_stanza["alias"], role, use_alias)
            blocks = [
                _render_stanza(jump_stanza, eph_kh, proxy_command=""),
                _render_stanza(stanza, eph_kh, proxy_command=proxy_cmd),
            ]
        else:
            blocks = [_render_stanza(stanza, eph_kh, proxy_command="")]
        fd_c = os.open(eph_cfg, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            os.fchmod(fd_c, 0o600)
            os.write(fd_c, "\n".join(blocks).encode("utf-8"))
            os.fsync(fd_c)
        finally:
            os.close(fd_c)

        argv = [ssh_bin, "-F", eph_cfg, "-T", "-n", "--", stanza["alias"], remote_action]
        ssh_env = {"PATH": "/usr/bin:/bin", "HOME": eph_dir, "LANG": "C.UTF-8"}
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            shell=False,
            env=ssh_env,
            start_new_session=True,
        )
        try:
            out_raw, _err_raw = proc.communicate(timeout=timeout_sec)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except Exception:
                proc.kill()
            try:
                proc.communicate(timeout=2)
            except Exception:
                pass
            return {"ok": False, "reason": "ssh_timeout"}
        rc = proc.returncode
    finally:
        if proc is not None and proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        for tp in (eph_cfg, eph_kh):
            try:
                if os.path.exists(tp) and not os.path.islink(tp):
                    os.unlink(tp)
            except Exception:
                pass

    if rc != 0:
        return {"ok": False, "reason": f"ssh_rc_{rc}"}
    out_s = (out_raw or "").strip()
    if not out_s or len(out_s.encode("utf-8")) > int(max_stdout_bytes):
        return {"ok": False, "reason": "ssh_empty_or_oversized_stdout"}
    lines = [ln.strip() for ln in out_s.splitlines() if ln.strip()]
    if len(lines) != 1:
        return {"ok": False, "reason": "ssh_unexpected_multiline_stdout"}
    try:
        doc = json.loads(lines[0], object_pairs_hook=_no_dup_pairs)
    except Exception:
        return {"ok": False, "reason": "invalid_json_probe_reply"}
    return doc if isinstance(doc, dict) else {"ok": False, "reason": "non_json_probe_reply"}


def _ssh_forced_colon_probe(role: str, stanza: dict, kh_path: str, expected_hk_sha: str, eph_dir: str, jump_stanza=None, expected_jump_hk_sha: str = "") -> dict:
    return _ssh_forced_action_probe(
        role=role,
        stanza=stanza,
        kh_path=kh_path,
        expected_hk_sha=expected_hk_sha,
        eph_dir=eph_dir,
        jump_stanza=jump_stanza,
        expected_jump_hk_sha=expected_jump_hk_sha,
        remote_action=":",
        max_stdout_bytes=COLON_MAX_STDOUT_BYTES,
        timeout_sec=ROUND_PROBE_TIMEOUT_SEC,
    )


def _probe_four_parallel(outer_cfg: dict, eph_dir: str, remote_action: str = ":") -> dict:
    if not _is_valid_forced_remote_action(remote_action):
        raise ValueError("invalid_forced_remote_action")
    is_passive = remote_action != ":"
    max_out = PASSIVE_MAX_STDOUT_BYTES if is_passive else COLON_MAX_STDOUT_BYTES
    t_out = PASSIVE_PROBE_TIMEOUT_SEC if is_passive else ROUND_PROBE_TIMEOUT_SEC
    kh = outer_cfg["outer_known_hosts_path"]
    out = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        futs = {
            ex.submit(
                _ssh_forced_action_probe,
                "R1", outer_cfg["relays"]["R1"]["stanza"], kh, outer_cfg["relays"]["R1"]["expected_host_key_sha256"], eph_dir,
                None, "", remote_action, max_out, t_out,
            ): "R1",
            ex.submit(
                _ssh_forced_action_probe,
                "R2", outer_cfg["relays"]["R2"]["stanza"], kh, outer_cfg["relays"]["R2"]["expected_host_key_sha256"], eph_dir,
                None, "", remote_action, max_out, t_out,
            ): "R2",
            ex.submit(
                _ssh_forced_action_probe,
                "E1", outer_cfg["exits"]["E1"]["stanza"], kh, outer_cfg["exits"]["E1"]["expected_host_key_sha256"], eph_dir,
                outer_cfg["exits"]["E1"]["jump_stanza"], outer_cfg["exits"]["E1"]["expected_jump_host_key_sha256"], remote_action, max_out, t_out,
            ): "E1",
            ex.submit(
                _ssh_forced_action_probe,
                "E2", outer_cfg["exits"]["E2"]["stanza"], kh, outer_cfg["exits"]["E2"]["expected_host_key_sha256"], eph_dir,
                outer_cfg["exits"]["E2"]["jump_stanza"], outer_cfg["exits"]["E2"]["expected_jump_host_key_sha256"], remote_action, max_out, t_out,
            ): "E2",
        }
        for fut, role in futs.items():
            try:
                out[role] = fut.result(timeout=t_out + 2.0)
            except Exception as exc:
                out[role] = {"ok": False, "reason": f"{role.lower()}_err:{type(exc).__name__}"}
    return out


def _parse_fresh_obs_cst(raw_ep, raw_cst, start_wall: float, end_wall: float) -> str:
    if isinstance(raw_ep, bool) or not isinstance(raw_ep, (int, float)):
        return ""
    ep = float(raw_ep)
    if (not math.isfinite(ep)) or ep < (start_wall - 15.0) or ep > (end_wall + 30.0):
        return ""
    s_cst = str(raw_cst or "").strip()
    if re.fullmatch(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}", s_cst):
        return s_cst
    return _now_cst_str(ep)


def _nonneg_int_or_none(v):
    if isinstance(v, bool) or not isinstance(v, int) or v < 0:
        return None
    return v


def _extract_passive_exit_tk_rtt_ms(rows_raw) -> tuple:
    """
    Extracts passive US-exit RTT (`p[13]` = `tk_rtt`) from validated 20-column exit-rec rows,
    matching `collector_and_guard.py` (`win_60` average, fallback to latest valid sample today).
    Returns `(rtt_ms: float | None, sample_count: int)`. Never invents a default value.
    """
    if not isinstance(rows_raw, list) or not rows_raw:
        return None, 0
    parsed = []
    for raw_ln in rows_raw:
        clean_ln = _validate_passive_20col_row_strict(raw_ln)
        if not clean_ln:
            continue
        p = clean_ln.split()
        if len(p) != 20 or p[13] == "-":
            continue
        try:
            hms_p = [int(x) for x in p[0].split(":")]
            sec_v = hms_p[0] * 3600 + hms_p[1] * 60 + hms_p[2]
            fv = float(p[13])
        except Exception:
            continue
        if math.isfinite(fv) and 0.1 <= fv <= 5000.0:
            parsed.append((sec_v, fv))
    if not parsed:
        return None, 0
    latest_sec = parsed[-1][0]
    win_vals = [fv for sec_v, fv in parsed if 0 <= (latest_sec - sec_v) <= 120]
    if win_vals:
        return round(sum(win_vals) / len(win_vals), 1), len(win_vals)
    return round(parsed[-1][1], 1), 1


def collect_post_success_six_metrics_supplement(
    cfg: dict,
    auth_meta: dict,
    completed_doc: dict,
    state_dir: str,
    vip_root: str,
):
    """
    Bounded ONE-SHOT post-success reader for R1/R2 own 3+3 traffic & E1/E2 exact TK RTT.
      - Runs ONLY AFTER `completed_doc["status"] == "completed"` and verified worker result exists.
      - NEVER invoked during lease/authorization or before measurement.
      - Uses existing protected `fnos_outer_idle_probe_config_path`, existing pins, and forced action
        (`nsp-xr30-passive-v2` for V2.1 passive-only tenants, `:` for legacy `xr30-fsx`).
      - Returns sanitized `xr30_speedtest_six_metrics_supplement_v1` dict bound to `request_id`, or `None`.
    """
    if (
        not isinstance(completed_doc, dict)
        or completed_doc.get("status") != "completed"
        or not CID_STRICT_RE.fullmatch(str(completed_doc.get("client_id") or "").strip())
        or not isinstance(completed_doc.get("result"), dict)
    ):
        return None
    comp_cid = str(completed_doc.get("client_id")).strip()
    req_id = str(completed_doc.get("request_id") or "").strip().lower()
    dev_id = str(completed_doc.get("device_id") or "").strip().lower()
    ord_scope = completed_doc.get("order_scope")
    if not req_id or not dev_id or not isinstance(ord_scope, dict):
        return None

    ok_o, _, outer_cfg = load_validated_post_success_outer_config(cfg, auth_meta, vip_root)
    if not ok_o or not outer_cfg:
        return None
    try:
        eph_dir = _ensure_private_eph_dir(state_dir)
    except Exception:
        return None

    probe_action = (
        f"{PASSIVE_ACTION_V2_LITERAL} {comp_cid}"
        if outer_cfg.get("passive_action_literal") == PASSIVE_ACTION_V2_LITERAL
        and CID_STRICT_RE.fullmatch(comp_cid)
        and comp_cid not in (ALLOWED_CID, "fsx")
        else PASSIVE_ACTION_V2_LITERAL
        if outer_cfg.get("passive_action_literal") == PASSIVE_ACTION_V2_LITERAL
        else ":"
    )
    t0_wall = time.time()
    raw_map = _probe_four_parallel(outer_cfg, eph_dir, remote_action=probe_action)
    t1_wall = time.time()

    relays_out = {}
    for rk in ALLOWED_RELAY_ROLES:
        rr = raw_map.get(rk)
        if (
            not isinstance(rr, dict)
            or rr.get("ok") is not True
            or rr.get("kind") not in (RELAY_REPLY_KIND, RELAY_PASSIVE_REPLY_KIND)
            or rr.get("role") != rk
        ):
            continue
        obs_cst = _parse_fresh_obs_cst(rr.get("observed_utc_epoch"), rr.get("observed_at_cst"), t0_wall, t1_wall)
        up_b = _nonneg_int_or_none(rr.get("own_up_bytes"))
        dn_b = _nonneg_int_or_none(rr.get("own_down_bytes"))
        raw_b = _nonneg_int_or_none(rr.get("own_raw_total_bytes"))
        lane_c = _nonneg_int_or_none(rr.get("own_lane_count"))
        if obs_cst and lane_c == 3 and up_b is not None and dn_b is not None and raw_b == (up_b + dn_b):
            relays_out[rk] = {
                "role": rk,
                "own_lane_count": 3,
                "own_up_bytes": up_b,
                "own_down_bytes": dn_b,
                "own_raw_total_bytes": raw_b,
                "observed_at_cst": obs_cst,
            }

    exits_out = {}
    for ek in ALLOWED_EXIT_ROLES:
        er = raw_map.get(ek)
        if (
            not isinstance(er, dict)
            or er.get("ok") is not True
            or er.get("kind") not in (EXIT_REPLY_KIND, EXIT_PASSIVE_REPLY_KIND)
            or er.get("role") != ek
        ):
            continue
        obs_cst = _parse_fresh_obs_cst(er.get("observed_utc_epoch"), er.get("observed_at_cst"), t0_wall, t1_wall)
        if not obs_cst:
            continue
        if er.get("kind") == EXIT_PASSIVE_REPLY_KIND:
            rtt_val, sample_cnt = _extract_passive_exit_tk_rtt_ms(er.get("rows"))
            exits_out[ek] = {
                "role": ek,
                "us_to_tiktok_rtt_ms": rtt_val,
                "observed_at_cst": obs_cst,
                "tk_rtt_probe": {
                    "enabled": True,
                    "sent": sample_cnt,
                    "received": sample_cnt if rtt_val is not None else 0,
                    "rtt_ms": rtt_val,
                    "status": "ok_passive_observed" if rtt_val is not None else "passive_no_rtt_sample",
                },
                "exit_rec_diag": {
                    "diagnostic_only": True,
                    "host_metrics_unknown": bool(er.get("host_metrics_unknown", True)),
                    "packet_loss_pct": "UNKNOWN",
                    "status": "host_metrics_unknown",
                },
            }
            continue
        tk_p = er.get("tk_rtt_probe") if isinstance(er.get("tk_rtt_probe"), dict) else {}
        rtt_raw = er.get("us_to_tiktok_rtt_ms")
        rtt_val = (
            round(float(rtt_raw), 1)
            if (not isinstance(rtt_raw, bool) and isinstance(rtt_raw, (int, float)) and math.isfinite(float(rtt_raw)) and 0.1 <= float(rtt_raw) <= 5000.0)
            else None
        )
        ex_diag = er.get("exit_rec_diag") if isinstance(er.get("exit_rec_diag"), dict) else {}
        exits_out[ek] = {
            "role": ek,
            "us_to_tiktok_rtt_ms": rtt_val,
            "observed_at_cst": obs_cst,
            "tk_rtt_probe": {
                "enabled": bool(tk_p.get("enabled") is True),
                "sent": _nonneg_int_or_none(tk_p.get("sent")) or 0,
                "received": _nonneg_int_or_none(tk_p.get("received")) or 0,
                "rtt_ms": rtt_val,
                "status": _sanitize_reason(str(tk_p.get("status") or "unknown"), "unknown"),
            },
            "exit_rec_diag": {
                "diagnostic_only": True,
                "host_metrics_unknown": bool(ex_diag.get("host_metrics_unknown", True)),
                "packet_loss_pct": "UNKNOWN",
                "status": _sanitize_reason(str(ex_diag.get("status") or "host_metrics_unknown"), "host_metrics_unknown"),
            },
        }

    if not relays_out and not exits_out:
        return None
    return {
        "schema_version": 1,
        "kind": SIX_METRICS_SUPPLEMENT_KIND,
        "client_id": comp_cid,
        "request_id": req_id,
        "device_id": dev_id,
        "order_scope": dict(ord_scope),
        "exits": exits_out,
        "relays": relays_out,
    }


# ---------------------------------------------------------------------------
# Sustained Passive R1/R2 + E1/E2 Fixed-Action Collector Transport
# (`xr30-fsx-passive-v1` ONLY — NEVER `:`, NEVER arbitrary remote Python!)
# ---------------------------------------------------------------------------
def _validate_passive_20col_row_strict(raw_ln: str):
    s = str(raw_ln or "").strip()
    if not s or len(s) > 256 or PASSIVE_IPV4_RE.search(s):
        return None
    p = s.split()
    if len(p) != 20 or not PASSIVE_HMS_RE.fullmatch(p[0]):
        return None
    mode_l = p[1].lower()
    if mode_l not in ("idle", "live"):
        return None
    for idx in (2, 3, 4, 5, 6, 7, 15, 16, 17, 18):
        if not PASSIVE_UINT_RE.fullmatch(p[idx]):
            return None
    if p[8] != "-" and (not PASSIVE_FLOAT_RE.fullmatch(p[8]) or len(p[8]) > 10):
        return None
    if p[9] != "-" or p[10] != "-" or p[11] != "-" or p[12] != "-" or p[19] != "-":
        return None
    for idx in (13, 14):
        if p[idx] != "-":
            if not PASSIVE_FLOAT_RE.fullmatch(p[idx]) or len(p[idx]) > 10:
                return None
            fv = float(p[idx])
            if not (0.0 <= fv <= 5000.0):
                return None
    p[1] = mode_l
    return " ".join(p)


def _probe_four_local_fixed_responders(outer_cfg: dict, passive_action: str) -> dict:
    """
    Explicit offline test transport ONLY (`--allow-offline-local-outer-responder`):
    directly invokes real `nsp-outer-relay-ro-idle.py` (R1/R2) & `nsp-outer-exit-ro-idle.py` (E1/E2)
    with `SSH_ORIGINAL_COMMAND=<passive_action>` and `--config <tenants.d/cid.json>`.
    """
    out = {}
    env_base = {
        "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "SSH_ORIGINAL_COMMAND": passive_action,
    }
    for group_key, roles in (("relays", ALLOWED_RELAY_ROLES), ("exits", ALLOWED_EXIT_ROLES)):
        grp = outer_cfg.get(group_key) or {}
        for rk in roles:
            spec = grp.get(rk)
            if not isinstance(spec, dict):
                out[rk] = {"ok": False, "reason": "missing_role_spec"}
                continue
            script_p = str(spec.get("script_path") or "").strip()
            cfg_p = str(spec.get("config_path") or "").strip()
            if not script_p or not cfg_p or not os.path.isfile(script_p) or not os.path.isfile(cfg_p):
                out[rk] = {"ok": False, "reason": "local_responder_or_config_missing"}
                continue
            try:
                pr = subprocess.run(
                    [sys.executable, "-I", "-B", script_p, "--config", cfg_p],
                    env=env_base,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                txt = (pr.stdout or "").strip()
                if not txt:
                    out[rk] = {"ok": False, "reason": f"responder_empty_rc_{pr.returncode}"}
                    continue
                doc = json.loads(txt, object_pairs_hook=_no_dup_pairs)
                out[rk] = doc if isinstance(doc, dict) else {"ok": False, "reason": "responder_non_object"}
            except Exception as exc:
                out[rk] = {"ok": False, "reason": f"responder_exec_err:{type(exc).__name__}"}
    return out


def load_validated_passive_outer_config(
    cfg_doc: dict,
    vcfg: dict,
    vip_root: str,
    allow_offline_local_responder: bool = False,
):
    """
    Validates pinned R1/R2 + E1/E2 SSH/jump transport config for the sustained passive collector
    (`allow_sample_passive_fixed_action_fetch is True`, default OFF).
    Always dispatches ONLY hardcoded literal `xr30-fsx-passive-v1` / `nsp-xr30-passive-v2` (NEVER `:`, NEVER remote Python).
    """
    if not isinstance(cfg_doc, dict) or not isinstance(vcfg, dict):
        return False, "passive_outer_cfg_missing_input", None
    raw_en = vcfg.get("allow_sample_passive_fixed_action_fetch")
    if raw_en is None or raw_en is False:
        return False, "passive_fixed_action_fetch_disabled", None
    if raw_en is not True:
        return False, "passive_fixed_action_fetch_flag_must_be_bool", None
    eff_cid = str(vcfg.get("client_id") or "").strip()
    if not CID_STRICT_RE.fullmatch(eff_cid):
        return False, "passive_fixed_action_invalid_client_id", None
    exp_os = vcfg.get("order_scope")
    if not isinstance(exp_os, dict):
        return False, "passive_fixed_action_missing_order_scope", None
    exp_dev = str(vcfg.get("delegated_speedtest_device_id") or "").strip().lower()

    fapp = cfg_doc.get("feishu_app") if isinstance(cfg_doc.get("feishu_app"), dict) else {}
    cfg_path = str(
        vcfg.get("sample_passive_outer_config_path")
        or fapp.get("fnos_outer_idle_probe_config_path")
        or ""
    ).strip()
    if not cfg_path:
        return False, "passive_outer_cfg_path_missing", None

    # Explicit offline local fixed-responder mode (ONLY when explicitly enabled by CLI flag)
    if allow_offline_local_responder:
        try:
            p_real = _validate_private_file(cfg_path, vip_root, "passive_outer_cfg", require_0600=True)
            fd_c = os.open(p_real, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            try:
                raw_c = os.read(fd_c, 65537)
            finally:
                os.close(fd_c)
            c_doc = json.loads(raw_c.decode("utf-8"), object_pairs_hook=_no_dup_pairs)
        except Exception as exc:
            return False, f"passive_outer_cfg_read:{exc}", None
        if isinstance(c_doc, dict) and c_doc.get("transport") == "local_fixed_responder_offline_test":
            if (
                c_doc.get("schema_version") != 1
                or c_doc.get("kind") != "nsp_fnos_outer_idle_probe_cfg_v1"
                or str(c_doc.get("client_id") or "").strip() != eff_cid
                or c_doc.get("order_scope") != exp_os
            ):
                return False, "passive_local_outer_cfg_scope_mismatch", None
            relays_in = c_doc.get("relays") if isinstance(c_doc.get("relays"), dict) else {}
            exits_in = c_doc.get("exits") if isinstance(c_doc.get("exits"), dict) else {}
            relays_norm = {}
            exits_norm = {}
            for rk in ALLOWED_RELAY_ROLES:
                rs = relays_in.get(rk)
                if not isinstance(rs, dict):
                    return False, f"passive_local_missing_{rk}", None
                cp = str(rs.get("config_path") or "").strip()
                sp = str(rs.get("script_path") or "").strip()
                if not cp or not sp or not os.path.isabs(cp) or not os.path.isabs(sp):
                    return False, f"passive_local_invalid_{rk}", None
                relays_norm[rk] = {
                    "config_path": os.path.realpath(cp),
                    "script_path": os.path.realpath(sp),
                    "stanza": {"alias": f"local-{rk.lower()}"},
                    "expected_host_key_sha256": hashlib.sha256(os.path.realpath(cp).encode("utf-8")).hexdigest(),
                }
            for ek in ALLOWED_EXIT_ROLES:
                es = exits_in.get(ek)
                if not isinstance(es, dict):
                    return False, f"passive_local_missing_{ek}", None
                cp = str(es.get("config_path") or "").strip()
                sp = str(es.get("script_path") or "").strip()
                if not cp or not sp or not os.path.isabs(cp) or not os.path.isabs(sp):
                    return False, f"passive_local_invalid_{ek}", None
                exits_norm[ek] = {
                    "config_path": os.path.realpath(cp),
                    "script_path": os.path.realpath(sp),
                    "expected_wg_if": "wg0" if ek == "E1" else "wg1",
                }
            return True, "ok", {
                "transport": "local_fixed_responder_offline_test",
                "config_path_real": p_real,
                "client_id": eff_cid,
                "device_id": exp_dev or str(c_doc.get("device_id") or "").strip().lower(),
                "order_scope": dict(exp_os),
                "passive_action_literal": str(c_doc.get("passive_action_literal") or resolve_passive_action_literal(eff_cid)),
                "relays": relays_norm,
                "exits": exits_norm,
            }

    # Reuse exact validated parser by invoking load_validated_post_success_outer_config on a scoped shadow copy
    # ONLY for validating the pinned SSH/known_hosts/jump/relay/exit config (never triggers any `:` call).
    shadow_cfg = dict(cfg_doc)
    shadow_fapp = dict(fapp)
    shadow_fapp["fnos_post_success_six_metrics_enabled"] = True
    shadow_fapp["fnos_outer_idle_probe_config_path"] = cfg_path
    shadow_cfg["feishu_app"] = shadow_fapp

    # Read device_id from the validated config file if vcfg omitted delegated_speedtest_device_id
    eff_dev = exp_dev
    if not eff_dev:
        try:
            p_real = _validate_private_file(cfg_path, vip_root, "passive_outer_cfg", require_0600=True)
            fd_c = os.open(p_real, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            try:
                raw_c = os.read(fd_c, 65537)
            finally:
                os.close(fd_c)
            c_doc = json.loads(raw_c.decode("utf-8"), object_pairs_hook=_no_dup_pairs)
            eff_dev = str((c_doc or {}).get("device_id") or "").strip().lower()
        except Exception as exc:
            return False, f"passive_outer_cfg_read:{exc}", None
    if not eff_dev:
        return False, "passive_outer_cfg_missing_device_id", None

    ok_o, why_o, outer_cfg = load_validated_post_success_outer_config(
        shadow_cfg,
        {"client_id": eff_cid, "order_scope": exp_os, "device_id": eff_dev},
        vip_root,
    )
    if not ok_o or not outer_cfg:
        return False, why_o, None
    outer_cfg = dict(outer_cfg)
    outer_cfg["config_path_real"] = os.path.realpath(cfg_path)
    outer_cfg["order_scope"] = dict(exp_os)
    outer_cfg["device_id"] = eff_dev
    return True, "ok", outer_cfg


def collect_passive_outer_sources_via_fixed_action(
    cfg_doc: dict,
    vcfg: dict,
    state_dir: str,
    vip_root: str,
    probe_fn=None,
    allow_offline_local_responder: bool = False,
) -> dict:
    """
    Bounded parallel pull of R1/R2 + E1/E2 using ONLY fixed action literal `xr30-fsx-passive-v1` / `nsp-xr30-passive-v2`
    over existing pinned SSH + Jump transport (NEVER `:`, NEVER arbitrary remote Python).
    Validates exact passive reply kinds (`nsp_outer_relay_ro_passive_v1` / `nsp_outer_exit_ro_passive_v1`),
    `client_id`, `role`, `order_scope`, freshness, and sanitized payload shapes.
    """
    ok_o, why_o, outer_cfg = load_validated_passive_outer_config(
        cfg_doc, vcfg, vip_root, allow_offline_local_responder=allow_offline_local_responder
    )
    if not ok_o or not outer_cfg:
        return {"ok": False, "reason": why_o, "relays": {}, "exits": {}, "role_errors": {}}

    eph_dir = _ensure_private_eph_dir(state_dir)
    exp_os = outer_cfg["order_scope"]
    exp_cid = str(outer_cfg.get("client_id") or vcfg.get("client_id") or "").strip()
    passive_action = str(outer_cfg.get("passive_action_literal") or resolve_passive_action_literal(exp_cid))
    t0_wall = time.time()
    if probe_fn is not None:
        raw_map = probe_fn(outer_cfg, eph_dir, passive_action)
    elif allow_offline_local_responder and outer_cfg.get("transport") == "local_fixed_responder_offline_test":
        raw_map = _probe_four_local_fixed_responders(outer_cfg, passive_action)
    else:
        ssh_remote_action = (
            f"{PASSIVE_ACTION_V2_LITERAL} {exp_cid}"
            if passive_action == PASSIVE_ACTION_V2_LITERAL
            and CID_STRICT_RE.fullmatch(exp_cid)
            and exp_cid not in (ALLOWED_CID, "fsx")
            else passive_action
        )
        raw_map = _probe_four_parallel(outer_cfg, eph_dir, remote_action=ssh_remote_action)
    t1_wall = time.time()

    relays_out = {}
    exits_out = {}
    role_errors = {}

    for rk in ALLOWED_RELAY_ROLES:
        rr = (raw_map or {}).get(rk)
        if not isinstance(rr, dict):
            role_errors[rk] = "missing_reply"
            continue
        if rr.get("ok") is not True:
            role_errors[rk] = _sanitize_reason(str(rr.get("reason") or "relay_not_ok"), "relay_not_ok")
            continue
        if (
            rr.get("schema_version") != 1
            or rr.get("kind") != RELAY_PASSIVE_REPLY_KIND
            or rr.get("action") != passive_action
            or rr.get("client_id") != exp_cid
            or rr.get("role") != rk
            or rr.get("order_scope") != exp_os
            or rr.get("billing_basis") is not False
            or rr.get("counter_mode") != "single_point_cumulative_only"
        ):
            role_errors[rk] = "relay_passive_contract_mismatch"
            continue
        obs_cst = _parse_fresh_obs_cst(rr.get("observed_utc_epoch"), rr.get("observed_at_cst"), t0_wall, t1_wall)
        obs_ep = _nonneg_int_or_none(rr.get("observed_utc_epoch"))
        up_b = _nonneg_int_or_none(rr.get("own_up_bytes"))
        dn_b = _nonneg_int_or_none(rr.get("own_down_bytes"))
        raw_b = _nonneg_int_or_none(rr.get("own_raw_total_bytes"))
        lane_c = _nonneg_int_or_none(rr.get("own_lane_count"))
        lanes_raw = rr.get("lanes")
        if (
            not obs_cst
            or obs_ep is None
            or lane_c != 3
            or up_b is None
            or dn_b is None
            or raw_b != (up_b + dn_b)
            or not isinstance(lanes_raw, list)
            or len(lanes_raw) != 3
        ):
            role_errors[rk] = "relay_passive_counters_invalid"
            continue
        clean_lanes = []
        seen_roles = set()
        sum_up = 0
        sum_dn = 0
        lanes_ok = True
        for ln in lanes_raw:
            if not isinstance(ln, dict):
                lanes_ok = False
                break
            lr = str(ln.get("lane_role") or "").strip().lower()
            lu = _nonneg_int_or_none(ln.get("up_bytes"))
            ld = _nonneg_int_or_none(ln.get("down_bytes"))
            en_v = ln.get("enabled")
            if (
                not SAFE_LANE_ROLE_RE.fullmatch(lr)
                or lr in seen_roles
                or lu is None
                or ld is None
                or not (isinstance(en_v, bool) or en_v == "UNKNOWN")
            ):
                lanes_ok = False
                break
            seen_roles.add(lr)
            sum_up += lu
            sum_dn += ld
            clean_lanes.append({
                "lane_role": lr,
                "up_bytes": lu,
                "down_bytes": ld,
                "enabled": en_v,
            })
        if (not lanes_ok) or sum_up != up_b or sum_dn != dn_b:
            role_errors[rk] = "relay_passive_lanes_mismatch"
            continue
        relays_out[rk] = {
            "relay_role": rk,
            "sampled_utc_epoch": obs_ep,
            "observed_date_cst": obs_cst[:10],
            "observed_hms_cst": obs_cst[11:],
            "observed_at_cst": obs_cst,
            "roles": clean_lanes,
            "own_up_bytes": up_b,
            "own_down_bytes": dn_b,
            "own_raw_total_bytes": raw_b,
            "order_scope": dict(exp_os),
            "relay_binding_sha256": hashlib.sha256(
                f"{rk}|{outer_cfg['relays'][rk]['stanza']['alias']}|{outer_cfg['relays'][rk]['expected_host_key_sha256']}".encode("utf-8")
            ).hexdigest(),
        }

    for ek in ALLOWED_EXIT_ROLES:
        er = (raw_map or {}).get(ek)
        if not isinstance(er, dict):
            role_errors[ek] = "missing_reply"
            continue
        if er.get("ok") is not True:
            role_errors[ek] = _sanitize_reason(str(er.get("reason") or "exit_not_ok"), "exit_not_ok")
            continue
        if (
            er.get("schema_version") != 1
            or er.get("kind") != EXIT_PASSIVE_REPLY_KIND
            or er.get("action") != passive_action
            or er.get("client_id") != exp_cid
            or er.get("role") != ek
            or er.get("order_scope") != exp_os
            or er.get("active_probes_executed") is not False
            or er.get("host_metrics_unknown") is not True
        ):
            role_errors[ek] = "exit_passive_contract_mismatch"
            continue
        obs_cst = _parse_fresh_obs_cst(er.get("observed_utc_epoch"), er.get("observed_at_cst"), t0_wall, t1_wall)
        if not obs_cst:
            role_errors[ek] = "exit_passive_timestamp_stale_or_invalid"
            continue
        obs_date_dash = obs_cst[:10]
        obs_date_nodash = obs_date_dash.replace("-", "")
        if str(er.get("date_nodash") or "").strip() != obs_date_nodash:
            role_errors[ek] = "exit_passive_date_mismatch"
            continue
        rs = er.get("recorder_status")
        snap = er.get("snapshot")
        rows_raw = er.get("rows")
        exp_fname = f"{ek.lower()}-passive-{obs_date_nodash}.log"
        exp_wg_if = str((outer_cfg.get("exits") or {}).get(ek, {}).get("expected_wg_if") or "nspxr30wg").strip()
        if (
            not isinstance(rs, dict)
            or not isinstance(snap, dict)
            or not isinstance(rows_raw, list)
            or len(rows_raw) > PASSIVE_MAX_RETURN_ROWS
            or rs.get("mode") != "passive_sample_continuous"
            or rs.get("profile") != "xr30-sample"
            or rs.get("role") != ek
            or rs.get("wg_if") != exp_wg_if
            or rs.get("date_cst") != obs_date_nodash
            or rs.get("active_file") != exp_fname
            or rs.get("active_probes_disabled") is not True
            or rs.get("payload_captured") is not False
            or rs.get("host_metrics_unknown") is not True
            or not HEX64_RE.fullmatch(str(rs.get("client_ip_sha256") or "").strip().lower())
            or not HEX64_RE.fullmatch(str(rs.get("status_sha256") or "").strip().lower())
            or snap.get("consistent") is not True
            or snap.get("active_file") != exp_fname
            or not HEX64_RE.fullmatch(str(snap.get("sha256") or "").strip().lower())
            or snap.get("returned_rows") != len(rows_raw)
        ):
            role_errors[ek] = "exit_passive_status_or_snapshot_invalid"
            continue
        clean_rows = []
        rows_ok = True
        for raw_ln in rows_raw:
            v_ln = _validate_passive_20col_row_strict(raw_ln)
            if v_ln is None:
                rows_ok = False
                break
            clean_rows.append(v_ln)
        if not rows_ok:
            role_errors[ek] = "exit_passive_row_invalid"
            continue
        exits_out[ek] = {
            "role": ek,
            "date_cst": obs_date_dash,
            "date_nodash": obs_date_nodash,
            "observed_at_cst": obs_cst,
            "active_file": exp_fname,
            "snapshot_sha256": str(snap["sha256"]).lower(),
            "recorder_status": dict(rs),
            "rows": clean_rows,
            "host_metrics_unknown": True,
        }

    return {
        "ok": bool(relays_out or exits_out),
        "action": passive_action,
        "client_id": exp_cid,
        "observed_at_cst": _now_cst_str(t1_wall),
        "observed_date_cst": _now_cst_str(t1_wall)[:10],
        "order_scope": dict(exp_os),
        "relays": relays_out,
        "exits": exits_out,
        "role_errors": role_errors,
    }
