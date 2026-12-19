#!/usr/bin/env python3
"""
fnOS Isolated Multi-Tenant Feishu Alert Relay (`stage4_bot2_alert_relay.py`)

Strict security & isolation guarantees:
  - Binds EXCLUSIVELY to `127.0.0.1:<port>` or fnOS Tailscale IPv4 (`100.64.0.0/10`) (NEVER 0.0.0.0/LAN/public).
  - Supports multi-tenant routing via:
      1) Per-tenant path `POST /stage4-alert/<cid>/<token>` (or `POST /alert/<cid>/<token>`), authenticating
         against `<creds_root>/<cid>/roam_alert.token` (or shared `--token-file`) and verifying caller source IP
         against `worker_gateway_routes.json` (`routes[cid]["allowed_xr30_ip"]`) when configured.
      2) Source-IP-mapped path `POST /stage4-alert/<token>`, resolving `<cid>` deterministically from caller
         Tailscale IPv4 in `--worker-routes-file` (`worker_gateway_routes.json`) when multiple tenants exist,
         falling back to single-tenant resolution only when `--worker-routes-file` has no match.
  - NEVER allows caller to specify chat_id / receive_id / target / webhook_url (400 fail-closed).
  - NEVER touches `~/.local/xr30-fsx` or legacy groups (`xr30-fsx` / `fsx` explicitly blocklisted).
  - Requires target tenant `guardian_config.json` to have `group_claim_state == "active_bound"` and verified
    `sha256(vip_chat_id) == vip_chat_id_sha256`; while unclaimed returns HTTP 409 and sends ZERO messages.
  - Sends ONLY via that tenant's own verified OpenAPI credentials (`<creds_root>/<cid>/feishu_app_<sha16>.secret.json`)
    to official `https://open.feishu.cn/open-apis/im/v1/messages?receive_id_type=chat_id`.
  - Never logs tokens, App Secret, or raw chat IDs.
"""
import argparse
import hashlib
import hmac
import http.server
import json
import os
import re
import signal
import stat
import sys
import urllib.request

CID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,31}$")
HEX64_RE = re.compile(r"^[a-f0-9]{64}$")
FORBIDDEN_CIDS = frozenset({"xr30-fsx", "fsx"})
FORBIDDEN_OVERRIDE_KEYS = frozenset({
    "chat_id", "receive_id", "receive_id_type", "webhook_url", "target", "target_chat_id", "open_id", "user_id",
})
MAX_BODY_BYTES = 16 * 1024
FEISHU_API_BASE = "https://open.feishu.cn"


def _read_regular_0600_utf8(path: str, max_bytes: int = 128 * 1024) -> str:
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


def _is_strict_tailnet_ipv4(raw_ip: str) -> bool:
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


def _load_worker_route_ip_maps(routes_file: str, allow_loopback_peer: bool = False) -> tuple[dict[str, str], dict[str, list[str]]]:
    cid_to_ip: dict[str, str] = {}
    ip_to_cids: dict[str, list[str]] = {}
    rf = str(routes_file or "").strip()
    if not rf or not os.path.isfile(rf) or os.path.islink(rf):
        return cid_to_ip, ip_to_cids
    try:
        doc = json.loads(_read_regular_0600_utf8(rf, max_bytes=131072))
    except Exception:
        return cid_to_ip, ip_to_cids
    routes = doc.get("routes") if isinstance(doc, dict) else None
    if not isinstance(routes, dict):
        return cid_to_ip, ip_to_cids
    for cid_key, rspec in sorted(routes.items()):
        if not isinstance(rspec, dict) or rspec.get("enabled") is not True:
            continue
        cid = str(rspec.get("client_id") or cid_key).strip()
        if cid != cid_key or not CID_RE.fullmatch(cid) or cid in FORBIDDEN_CIDS:
            continue
        xr_ip = str(rspec.get("allowed_xr30_ip") or "").strip()
        if not (_is_strict_tailnet_ipv4(xr_ip) or (allow_loopback_peer and xr_ip == "127.0.0.1")):
            continue
        cid_to_ip[cid] = xr_ip
        ip_to_cids.setdefault(xr_ip, []).append(cid)
    return cid_to_ip, ip_to_cids


def _list_installed_stage4_tenants(tenants_root: str) -> tuple[bool, str, list[tuple[str, str]]]:
    troot = os.path.normpath(os.path.abspath(tenants_root))
    try:
        st_t = os.lstat(troot)
    except OSError:
        return False, "tenants_root_untrusted", []
    if stat.S_ISLNK(st_t.st_mode) or not stat.S_ISDIR(st_t.st_mode) or st_t.st_uid != os.getuid():
        return False, "tenants_root_untrusted", []

    candidates: list[tuple[str, str]] = []
    for entry in sorted(os.listdir(troot)):
        if not CID_RE.fullmatch(entry) or entry in FORBIDDEN_CIDS:
            continue
        cpath = os.path.join(troot, entry)
        if os.path.islink(cpath) or not os.path.isdir(cpath):
            continue
        gcfg = os.path.join(cpath, "config", "guardian_config.json")
        if os.path.isfile(gcfg) and not os.path.islink(gcfg):
            candidates.append((entry, gcfg))
    return True, "ok", candidates


def _validate_claimed_tenant_entry(cid: str, gcfg_path: str, creds_root: str) -> tuple[bool, str, dict | None]:
    if not CID_RE.fullmatch(cid) or cid in FORBIDDEN_CIDS:
        return False, "invalid_client_id", None
    try:
        cfg = json.loads(_read_regular_0600_utf8(gcfg_path))
    except Exception:
        return False, "guardian_config_unreadable", None

    vips = cfg.get("vip_customers") if isinstance(cfg, dict) else None
    vcfg = vips.get(cid) if isinstance(vips, dict) else None
    if not isinstance(vcfg, dict) or vcfg.get("enabled", True) is not True:
        return False, "tenant_config_missing_or_disabled", None

    if str(vcfg.get("group_claim_state") or "").strip() != "active_bound":
        return False, "tenant_not_claimed_yet", None

    chat_id = str(vcfg.get("vip_chat_id") or "").strip()
    chat_sha = str(vcfg.get("vip_chat_id_sha256") or "").strip().lower()
    if not chat_id.startswith("oc_") or not HEX64_RE.fullmatch(chat_sha):
        return False, "tenant_not_claimed_yet", None
    if not hmac.compare_digest(hashlib.sha256(chat_id.encode("utf-8")).hexdigest(), chat_sha):
        return False, "claimed_chat_sha_mismatch", None

    fapp = cfg.get("feishu_app") if isinstance(cfg.get("feishu_app"), dict) else {}
    app_sha = str(fapp.get("app_id_sha256") or vcfg.get("authorized_app_id_sha256") or "").strip().lower()
    if not HEX64_RE.fullmatch(app_sha):
        return False, "tenant_app_sha_missing", None

    cred_path = os.path.join(os.path.normpath(os.path.abspath(creds_root)), cid, f"feishu_app_{app_sha[:16]}.secret.json")
    try:
        cred_doc = json.loads(_read_regular_0600_utf8(cred_path, max_bytes=16384))
    except Exception:
        return False, "bot2_tenant_creds_unreadable", None

    app_id = str(cred_doc.get("app_id") or "").strip()
    app_secret = str(cred_doc.get("app_secret") or "").strip()
    if (
        cred_doc.get("kind") != "xr30_feishu_sample_creds_v1"
        or not app_id
        or not app_secret
        or not hmac.compare_digest(hashlib.sha256(app_id.encode("utf-8")).hexdigest(), app_sha)
    ):
        return False, "bot2_tenant_creds_invalid", None

    return True, "ok", {
        "client_id": cid,
        "chat_id": chat_id,
        "app_id": app_id,
        "app_secret": app_secret,
    }


def _resolve_claimed_stage4_target(
    tenants_root: str,
    creds_root: str,
    requested_cid: str = "",
    peer_ip: str = "",
    ip_to_cids: dict[str, list[str]] | None = None,
) -> tuple[bool, str, dict | None]:
    ok_l, why_l, candidates = _list_installed_stage4_tenants(tenants_root)
    if not ok_l:
        return False, why_l, None
    if len(candidates) == 0:
        return False, "tenant_not_claimed_yet", None

    cand_map = dict(candidates)
    req_cid = str(requested_cid or "").strip()
    if req_cid:
        if not CID_RE.fullmatch(req_cid) or req_cid in FORBIDDEN_CIDS:
            return False, "invalid_client_id", None
        gcfg_path = cand_map.get(req_cid)
        if not gcfg_path:
            return False, "tenant_not_found", None
        return _validate_claimed_tenant_entry(req_cid, gcfg_path, creds_root)

    if ip_to_cids and peer_ip in ip_to_cids:
        mapped = [c for c in ip_to_cids[peer_ip] if c in cand_map]
        if len(mapped) == 1:
            mcid = mapped[0]
            return _validate_claimed_tenant_entry(mcid, cand_map[mcid], creds_root)
        if len(mapped) > 1:
            return False, "ambiguous_peer_ip_multiple_tenants", None

    if len(candidates) != 1:
        return False, "ambiguous_multiple_stage4_tenants", None

    cid0, gcfg_path0 = candidates[0]
    return _validate_claimed_tenant_entry(cid0, gcfg_path0, creds_root)


def _read_tenant_alert_token(creds_root: str, cid: str) -> str:
    if not cid or not CID_RE.fullmatch(cid) or cid in FORBIDDEN_CIDS:
        return ""
    p = os.path.join(os.path.normpath(os.path.abspath(creds_root)), cid, "roam_alert.token")
    if not os.path.isfile(p) or os.path.islink(p):
        return ""
    try:
        tok = _read_regular_0600_utf8(p, max_bytes=512).strip()
        return tok if len(tok) >= 24 else ""
    except Exception:
        return ""


def _parse_alert_post_path(raw_path: str) -> tuple[bool, str, str]:
    """
    Parses:
      - `/alert` or `/stage4-alert` -> (True, "", "") (authenticated strictly via Tailnet worker_gateway_routes.json peer IP)
      - `/stage4-alert/<token>` or `/alert/<token>` -> (True, "", token)
      - `/stage4-alert/<cid>/<token>` -> (True, cid, token)
      - `/alert/<cid>/<token>` -> (True, cid, token)
    """
    if not raw_path or "?" in raw_path:
        return False, "", ""
    if raw_path in ("/alert", "/stage4-alert"):
        return True, "", ""
    for prefix in ("/stage4-alert/", "/alert/"):
        if raw_path.startswith(prefix):
            rest = raw_path[len(prefix):]
            if not rest or rest.startswith("/") or rest.endswith("/"):
                return False, "", ""
            parts = rest.split("/")
            if len(parts) == 1:
                return True, "", parts[0]
            if len(parts) == 2 and CID_RE.fullmatch(parts[0]) and parts[0] not in FORBIDDEN_CIDS:
                return True, parts[0], parts[1]
            return False, "", ""
    return False, "", ""


def _send_via_bot2_openapi(target: dict, payload: dict) -> tuple[bool, str]:
    tok_req = urllib.request.Request(
        f"{FEISHU_API_BASE}/open-apis/auth/v3/tenant_access_token/internal",
        data=json.dumps({"app_id": target["app_id"], "app_secret": target["app_secret"]}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(tok_req, timeout=10) as r:
        tok_doc = json.loads(r.read().decode("utf-8"))
    if tok_doc.get("code") != 0 or not tok_doc.get("tenant_access_token"):
        return False, f"feishu_token_err:{tok_doc.get('code')}"
    token = str(tok_doc["tenant_access_token"])

    raw_type = str(payload.get("msg_type") or "text").strip().lower()
    if raw_type == "interactive" and isinstance(payload.get("card"), dict):
        msg_type = "interactive"
        content_str = json.dumps(payload["card"], ensure_ascii=False)
    elif raw_type == "post" and isinstance(payload.get("content"), dict):
        msg_type = "post"
        post_body = payload["content"].get("post") if isinstance(payload["content"].get("post"), dict) else payload["content"]
        content_str = json.dumps(post_body, ensure_ascii=False)
    else:
        msg_type = "text"
        c_obj = payload.get("content")
        txt = ""
        if isinstance(c_obj, dict) and isinstance(c_obj.get("text"), str):
            txt = c_obj["text"]
        elif isinstance(payload.get("text"), str):
            txt = payload["text"]
        else:
            txt = json.dumps(payload, ensure_ascii=False)[:1500]
        content_str = json.dumps({"text": txt[:2000]}, ensure_ascii=False)

    send_req = urllib.request.Request(
        f"{FEISHU_API_BASE}/open-apis/im/v1/messages?receive_id_type=chat_id",
        data=json.dumps({
            "receive_id": target["chat_id"],
            "msg_type": msg_type,
            "content": content_str,
        }, ensure_ascii=False).encode("utf-8"),
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "Authorization": f"Bearer {token}",
        },
        method="POST",
    )
    with urllib.request.urlopen(send_req, timeout=10) as r:
        res_doc = json.loads(r.read().decode("utf-8"))
    if res_doc.get("code") != 0:
        return False, f"feishu_send_err:{res_doc.get('code')}"
    return True, "ok"


def main() -> int:
    ap = argparse.ArgumentParser(description="fnOS isolated multi-tenant Feishu alert relay (loopback or Tailnet-only)")
    ap.add_argument("--bind-host", default="127.0.0.1", help="Strict bind IP: 127.0.0.1 or fnOS Tailscale IPv4 (100.64.0.0/10)")
    ap.add_argument("--allowed-source-ip", default="", help="Optional exact XR30 Tailscale IPv4 (supplementing --worker-routes-file)")
    ap.add_argument("--worker-routes-file", default="", help="Path to 0600 worker_gateway_routes.json for multi-tenant XR30 IP routing")
    ap.add_argument("--port", type=int, default=28473)
    ap.add_argument("--token-file", required=True)
    ap.add_argument("--tenants-root", required=True)
    ap.add_argument("--creds-root", required=True)
    args = ap.parse_args()

    bind_host = str(args.bind_host or "127.0.0.1").strip()
    allowed_src = str(args.allowed_source_ip or "").strip()
    worker_routes_file = str(args.worker_routes_file or "").strip()
    if bind_host != "127.0.0.1":
        if not _is_strict_tailnet_ipv4(bind_host):
            raise SystemExit("bind_host_must_be_loopback_or_tailscale_ipv4")
        if allowed_src:
            if not _is_strict_tailnet_ipv4(allowed_src) or allowed_src == bind_host:
                raise SystemExit("allowed_source_ip_must_be_exact_xr30_tailscale_ipv4")
        elif not worker_routes_file:
            raise SystemExit("non_loopback_bind_requires_worker_routes_file_or_allowed_source_ip")
    elif allowed_src and allowed_src != "127.0.0.1":
        raise SystemExit("loopback_bind_allows_only_loopback_source")

    if not (1024 <= args.port <= 65535) or args.port in (18799, 28460, 28461, 28462, 28472):
        raise SystemExit("invalid_isolated_alert_port")

    expected_token = _read_regular_0600_utf8(args.token_file, max_bytes=512).strip()
    if len(expected_token) < 24:
        raise SystemExit("invalid_alert_relay_token")

    class RelayHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *a):
            # Suppress raw request paths/tokens from logs
            return

        def _load_routes(self) -> tuple[dict[str, str], dict[str, list[str]]]:
            return _load_worker_route_ip_maps(worker_routes_file, allow_loopback_peer=(bind_host == "127.0.0.1"))

        def _peer_allowed(self, ip_to_cids: dict[str, list[str]]) -> tuple[bool, str]:
            peer_ip = str(self.client_address[0] or "").strip()
            if bind_host == "127.0.0.1":
                return peer_ip == "127.0.0.1", peer_ip
            if peer_ip == bind_host or (allowed_src and peer_ip == allowed_src) or (peer_ip in ip_to_cids):
                return True, peer_ip
            return False, peer_ip

        def _reply(self, code: int, obj: dict):
            raw = (json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            _, ip_to_cids = self._load_routes()
            ok_peer, _ = self._peer_allowed(ip_to_cids)
            if not ok_peer:
                self._reply(403, {"ok": False, "reason": "peer_ip_forbidden"})
                return
            if self.path == "/healthz":
                ok_l, why_l, candidates = _list_installed_stage4_tenants(args.tenants_root)
                if not ok_l:
                    self._reply(200, {"ok": True, "claimed": False, "state": why_l, "tenant_count": 0})
                    return
                claimed_cids = []
                last_why = "tenant_not_claimed_yet"
                for cid_i, gcfg_i in candidates:
                    ok_i, why_i, _ = _validate_claimed_tenant_entry(cid_i, gcfg_i, args.creds_root)
                    if ok_i:
                        claimed_cids.append(cid_i)
                    else:
                        last_why = why_i
                any_claimed = len(claimed_cids) > 0
                self._reply(200, {
                    "ok": True,
                    "claimed": any_claimed,
                    "state": "ok" if any_claimed else last_why,
                    "tenant_count": len(candidates),
                    "claimed_count": len(claimed_cids),
                })
                return
            self._reply(404, {"ok": False, "reason": "not_found"})

        def do_POST(self):
            cid_to_ip, ip_to_cids = self._load_routes()
            ok_peer, peer_ip = self._peer_allowed(ip_to_cids)
            if not ok_peer:
                self._reply(403, {"ok": False, "reason": "peer_ip_forbidden"})
                return
            ok_path, req_cid, supplied_tok = _parse_alert_post_path(self.path)
            if not ok_path:
                self._reply(404, {"ok": False, "reason": "not_found"})
                return

            # Enforce per-tenant source IP binding when worker_gateway_routes.json maps req_cid
            if req_cid and req_cid in cid_to_ip and bind_host != "127.0.0.1" and peer_ip != bind_host:
                if peer_ip != cid_to_ip[req_cid]:
                    self._reply(403, {"ok": False, "reason": "tenant_peer_ip_mismatch"})
                    return

            if not supplied_tok:
                # Tokenless `/alert` from warehouse-flashed XR30: ONLY allowed over Tailnet when
                # peer_ip uniquely maps to a single tenant in worker_gateway_routes.json!
                if (
                    bind_host != "127.0.0.1"
                    and peer_ip != bind_host
                    and peer_ip in ip_to_cids
                    and len(ip_to_cids[peer_ip]) == 1
                ):
                    req_cid = ip_to_cids[peer_ip][0]
                else:
                    self._reply(403, {"ok": False, "reason": "forbidden"})
                    return
            else:
                valid_tokens = [expected_token]
                eff_tok_cid = req_cid
                if not eff_tok_cid and peer_ip in ip_to_cids and len(ip_to_cids[peer_ip]) == 1:
                    eff_tok_cid = ip_to_cids[peer_ip][0]
                if eff_tok_cid:
                    t_tok = _read_tenant_alert_token(args.creds_root, eff_tok_cid)
                    if t_tok:
                        valid_tokens.append(t_tok)
                if not any(hmac.compare_digest(supplied_tok, vt) for vt in valid_tokens):
                    self._reply(403, {"ok": False, "reason": "forbidden"})
                    return

            try:
                clen = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                self._reply(400, {"ok": False, "reason": "invalid_content_length"})
                return
            if clen <= 0 or clen > MAX_BODY_BYTES:
                self._reply(413, {"ok": False, "reason": "body_size_invalid"})
                return
            try:
                body = json.loads(self.rfile.read(clen).decode("utf-8"))
            except Exception:
                self._reply(400, {"ok": False, "reason": "invalid_json"})
                return
            if not isinstance(body, dict):
                self._reply(400, {"ok": False, "reason": "json_object_required"})
                return
            if any(k in body for k in FORBIDDEN_OVERRIDE_KEYS):
                self._reply(400, {"ok": False, "reason": "target_override_forbidden"})
                return

            ok_t, why_t, target = _resolve_claimed_stage4_target(
                args.tenants_root,
                args.creds_root,
                requested_cid=req_cid,
                peer_ip=peer_ip,
                ip_to_cids=ip_to_cids,
            )
            if not ok_t or not target:
                self._reply(409, {"ok": False, "reason": why_t})
                return
            try:
                ok_s, why_s = _send_via_bot2_openapi(target, body)
            except Exception as exc:
                self._reply(502, {"ok": False, "reason": f"relay_send_failed:{type(exc).__name__}"})
                return
            if not ok_s:
                self._reply(502, {"ok": False, "reason": why_s})
                return
            self._reply(200, {"ok": True, "code": 0, "client_id": target["client_id"]})

    srv = http.server.ThreadingHTTPServer((bind_host, args.port), RelayHandler)
    srv.daemon_threads = True

    def _stop(_sig, _frm):
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    try:
        srv.serve_forever(poll_interval=0.5)
    except SystemExit:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
