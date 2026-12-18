#!/usr/bin/env python3
"""
Stage 4 Isolated Single-Order Bot #2 Alert Relay (`stage4_bot2_alert_relay.py`)

Strict security & isolation guarantees:
  - Binds EXCLUSIVELY to `127.0.0.1:<port>` on fnOS (NEVER 0.0.0.0, NEVER LAN/Tailscale/public).
  - Authenticates requests strictly via constant-time comparison against the 0600 local token file
    `~/.local/xr30-stage4-test/creds/stage4_alert_relay.token` on fixed path `POST /stage4-alert/<token>`.
  - NEVER allows caller to specify chat_id / receive_id / target / webhook_url (400 fail-closed).
  - NEVER touches `~/.local/xr30-fsx` or legacy groups (`xr30-fsx` / `fsx` explicitly blocklisted).
  - Requires EXACTLY ONE deployed Stage 4 tenant workspace in `--tenants-root` whose
    `guardian_config.json` has `group_claim_state == "active_bound"` and verified
    `sha256(vip_chat_id) == vip_chat_id_sha256`; while unclaimed returns HTTP 409 and sends ZERO messages.
  - Sends ONLY via Bot #2's own verified OpenAPI credentials (`<creds_root>/<cid>/feishu_app_<sha16>.secret.json`)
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
import time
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


def _resolve_claimed_stage4_target(tenants_root: str, creds_root: str) -> tuple[bool, str, dict | None]:
    troot = os.path.normpath(os.path.abspath(tenants_root))
    st_t = os.lstat(troot)
    if stat.S_ISLNK(st_t.st_mode) or not stat.S_ISDIR(st_t.st_mode) or st_t.st_uid != os.getuid():
        return False, "tenants_root_untrusted", None

    candidates = []
    for entry in sorted(os.listdir(troot)):
        if not CID_RE.fullmatch(entry) or entry in FORBIDDEN_CIDS:
            continue
        cpath = os.path.join(troot, entry)
        if os.path.islink(cpath) or not os.path.isdir(cpath):
            continue
        gcfg = os.path.join(cpath, "config", "guardian_config.json")
        if os.path.isfile(gcfg) and not os.path.islink(gcfg):
            candidates.append((entry, gcfg))

    if len(candidates) == 0:
        return False, "tenant_not_claimed_yet", None
    if len(candidates) != 1:
        return False, "ambiguous_multiple_stage4_tenants", None

    cid, gcfg_path = candidates[0]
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


def main() -> int:
    ap = argparse.ArgumentParser(description="Stage 4 fnOS isolated Bot #2 single-order alert relay (loopback or Tailnet-only)")
    ap.add_argument("--bind-host", default="127.0.0.1", help="Strict bind IP: 127.0.0.1 or fnOS Tailscale IPv4 (100.64.0.0/10)")
    ap.add_argument("--allowed-source-ip", default="", help="Required exact XR30 Tailscale IPv4 when binding non-loopback")
    ap.add_argument("--port", type=int, default=28473)
    ap.add_argument("--token-file", required=True)
    ap.add_argument("--tenants-root", required=True)
    ap.add_argument("--creds-root", required=True)
    args = ap.parse_args()

    bind_host = str(args.bind_host or "127.0.0.1").strip()
    allowed_src = str(args.allowed_source_ip or "").strip()
    if bind_host != "127.0.0.1":
        if not _is_strict_tailnet_ipv4(bind_host):
            raise SystemExit("bind_host_must_be_loopback_or_tailscale_ipv4")
        if not _is_strict_tailnet_ipv4(allowed_src) or allowed_src == bind_host:
            raise SystemExit("allowed_source_ip_must_be_exact_xr30_tailscale_ipv4")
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

        def _peer_allowed(self) -> bool:
            peer_ip = str(self.client_address[0] or "").strip()
            if bind_host == "127.0.0.1":
                return peer_ip == "127.0.0.1"
            return peer_ip == allowed_src or peer_ip == bind_host

        def _reply(self, code: int, obj: dict):
            raw = (json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            if not self._peer_allowed():
                self._reply(403, {"ok": False, "reason": "peer_ip_forbidden"})
                return
            if self.path == "/healthz":
                ok_t, why_t, _ = _resolve_claimed_stage4_target(args.tenants_root, args.creds_root)
                self._reply(200, {"ok": True, "claimed": ok_t, "state": why_t})
                return
            self._reply(404, {"ok": False, "reason": "not_found"})

        def do_POST(self):
            if not self._peer_allowed():
                self._reply(403, {"ok": False, "reason": "peer_ip_forbidden"})
                return
            prefix = "/stage4-alert/"
            if not self.path.startswith(prefix) or "?" in self.path:
                self._reply(404, {"ok": False, "reason": "not_found"})
                return
            supplied_tok = self.path[len(prefix):]
            if not hmac.compare_digest(supplied_tok, expected_token):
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

            ok_t, why_t, target = _resolve_claimed_stage4_target(args.tenants_root, args.creds_root)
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
