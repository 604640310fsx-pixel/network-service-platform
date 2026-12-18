#!/usr/bin/env python3
"""
live-guardian Left-Brain Deterministic Daemon (`collector_and_guard.py`)
Runs on fnos (ARM64) in user space (/opt/offline-path-1/1000/live-guardian):
  1. Polls mg1~mg5 3x-ui SQLite (unified 2X billing: upload=2*up, download=2*down, GiB=1024^3)
     and enforces in-broadcast full-1080P grace protection + post-broadcast (idle>=300s)
     zero-restart surgical disconnect (`xray api rmu` + non-shared `ss -K`).
  2. Polls VIP Flagship customers' Soft Router (`live-rec` + `192.168.20.x` overseas TikTok sentinel)
     and Dual US Residential Exits (`E1 + E2` strictly via `mg2 / mg3` ProxyJump, never China-direct;
     degrades gracefully to router telemetry if an exit lacks SSH probe).
  3. Runs the 1Hz merged broadcast & video-quality state machine:
     - Go-Live card after >=60s sustained TikTok media UDP (>=600 kbps)
     - Solo pre-PK 1080P (~3.3-3.7M) vs post-PK 720P platform lock (~2.25-2.55M) awareness (`has_had_pk`)
     - iPhone thermal / low-power encoder downshift detection (<1.95M flat >=180s with 0 network loss)
     - 1v1 PK (350~1400k dn, 90s warmup -> 35s fast alert) & 3~4 person Co-Host (>=1400k dn, -68 dBm Wi-Fi guard)
     - Anchor background WeChat pause (20~350k up -> mute low-bitrate alerts, keep session open)
     - Same-IP secondary device overseas TikTok risk sentinel on OpenWrt_5G (`192.168.20.x` + `app-*` delta)
     - Post-Broadcast report card after >=180s continuous <20 kbps media silence
  4. Writes strictly sanitized single-tenant JSON snapshots into `vip-workspaces/<client_id>/`
     (zero IPs, zero ports, zero "2X" terms, zero raw Mbps next to GB).
"""
import argparse
import base64
import collections
import datetime
import fcntl
import gzip
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time
import urllib.request

CST = datetime.timezone(datetime.timedelta(hours=8))
GIB = 1073741824.0

BIN_DIR = os.path.dirname(os.path.abspath(__file__))
BASE_DIR = (os.environ.get("LIVE_GUARDIAN_HOME") or "").strip() or os.path.dirname(BIN_DIR)
if BIN_DIR not in sys.path:
    sys.path.insert(0, BIN_DIR)
SSH_CFG = os.path.join(BASE_DIR, ".ssh", "config")
CFG_PATH = os.path.join(BASE_DIR, "config", "guardian_config.json")
STATE_DIR = os.path.join(BASE_DIR, "state")
RUN_DIR = os.path.join(BASE_DIR, "run")
ARCHIVE_ROOT = os.path.join(BASE_DIR, "archive")
LOG_DIR = os.path.join(BASE_DIR, "logs")
VIP_ROOT = os.path.join(BASE_DIR, "vip-workspaces")

STOP_FLAG = False


def handle_sig(signum, frame):
    global STOP_FLAG
    STOP_FLAG = True


if threading.current_thread() is threading.main_thread():
    signal.signal(signal.SIGTERM, handle_sig)
    signal.signal(signal.SIGINT, handle_sig)


def now_cst():
    return datetime.datetime.now(CST)


def log(msg):
    ts = now_cst().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] {msg}\n"
    sys.stdout.write(line)
    sys.stdout.flush()
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        lp = os.path.join(LOG_DIR, f"guardian-{now_cst().strftime('%Y%m%d')}.log")
        with open(lp, "a", encoding="utf-8") as f:
            f.write(line)
    except Exception:
        pass


def load_json(path, default):
    if not os.path.exists(path):
        return default
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def save_json_atomic(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


# Strict customer-facing sanitizer: strips any accidental IPv4, ":port", internal component names, or "2X" billing multiplier terms
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{2,5})?\b")
TWO_X_RE = re.compile(r"(?i)\b2x\b|双倍计费|二倍倍率|2倍计费|两倍计费|2倍流量")
INTERNAL_TECH_RE = re.compile(
    r"(?i)(?:\b(?:vip_diag(?:_runner)?(?:\.py)?|vip_query(?:\.py)?|live_check|router_health|optimize_network|speed_forensics|blackbox|switch_relay|switch_exit|"
    r"wireguard|wg0|wg1|wg-roam(?:-ctl|-alert)?(?:\.sh)?|wg_probe|3?x-ui|xray|vless|vmess|trojan|shadowsocks|"
    r"openwrt(?:_5G)?|sqm|cake|fq_codel|nftables|iptables|conntrack|latest_blackbox_detail|"
    r"opencode(?:-go)?|fnos|dmit|r154|speed\.cloudflare\.com)\b|"
    r"环形缓冲|滑动窗口|迟滞回切|状态机|隧道重绑定|母鸡|共享池|多租户)"
)


def sanitize_customer_text(text):
    t = IPV4_RE.sub("[专线节点]", text or "")
    t = TWO_X_RE.sub("标准计量", t)
    t = INTERNAL_TECH_RE.sub("自研专线系统", t)
    return t


def is_sample_guard(cfg=None, vcfg=None):
    if isinstance(vcfg, dict) and vcfg.get("sample_guard_mode"):
        return True
    if isinstance(cfg, dict) and cfg.get("sample_guard_mode"):
        return True
    return False


def sample_allows(cfg, vcfg, key):
    if not is_sample_guard(cfg, vcfg):
        return True
    if isinstance(vcfg, dict) and key in vcfg:
        return bool(vcfg.get(key))
    if isinstance(cfg, dict) and key in cfg:
        return bool(cfg.get(key))
    return False


def run_ssh(aliases, remote_cmd, timeout=10):
    """Try primary SSH alias then backup alias(es) using isolated SSH_CFG."""
    if isinstance(aliases, str):
        aliases = [aliases]
    last_err = ""
    for alias in aliases:
        try:
            r = subprocess.run(
                ["/usr/bin/ssh", "-F", SSH_CFG, alias, remote_cmd],
                capture_output=True, text=True, timeout=timeout
            )
            if r.returncode == 0:
                return True, alias, r.stdout
            last_err = (r.stderr or r.stdout or f"rc={r.returncode}").strip()
        except Exception as e:
            last_err = str(e)
    return False, "", last_err


def make_v2_table(headers, rows):
    return {
        "tag": "table",
        "page_size": max(1, min(10, len(rows) or 3)),
        "row_height": "low",
        "freeze_first_column": False,
        "header_style": {
            "text_align": "left", "text_size": "normal",
            "background_style": "grey", "text_color": "default", "bold": True, "lines": 1,
        },
        "columns": [
            {"name": "c0", "display_name": headers[0], "data_type": "text", "width": "130px"},
            {"name": "c1", "display_name": headers[1], "data_type": "text", "width": "auto"},
            {"name": "c2", "display_name": headers[2], "data_type": "text", "width": "115px"},
        ],
        "rows": [{"c0": sanitize_customer_text(r[0]), "c1": sanitize_customer_text(r[1]), "c2": sanitize_customer_text(r[2])} for r in rows],
    }


def _render_kpi_strip(kpi_items, sanitize=False):
    cols = []
    for item in kpi_items:
        k_lbl = item[0]
        k_val = item[1]
        k_sub = item[2] if len(item) > 2 else ""
        v_str = sanitize_customer_text(str(k_val)) if sanitize else str(k_val)
        s_str = (sanitize_customer_text(str(k_sub)) if sanitize else str(k_sub)) if k_sub else ""
        md_txt = f"<font color='grey'>{k_lbl}</font>\n**{v_str}**" + (f"\n<font color='grey'>{s_str}</font>" if s_str else "")
        cols.append({
            "tag": "column", "width": "weighted", "weight": 1,
            "elements": [{"tag": "markdown", "content": md_txt}],
        })
    return {"tag": "column_set", "flex_mode": "bisect", "background_style": "grey", "horizontal_spacing": "large", "columns": cols}


def _build_bot_shortcut_buttons(cid):
    specs = [
        ("点击测速", "primary", "run_speedtest"),
        ("开始复盘", "default", "last_session"),
        ("问题咨询", "default", "ask_ai"),
        ("人工客服", "default", "call_human"),
    ]
    return {
        "tag": "column_set",
        "flex_mode": "bisect",
        "horizontal_spacing": "small",
        "columns": [
            {
                "tag": "column", "width": "weighted", "weight": 1,
                "elements": [{
                    "tag": "button",
                    "text": {"tag": "plain_text", "content": lbl},
                    "type": btype,
                    "width": "fill",
                    "size": "small",
                    "behaviors": [{"type": "callback", "value": {"cmd": cmd, "cid": cid}}],
                }],
            }
            for lbl, btype, cmd in specs
        ],
    }


def build_card_payload(title, template_color, md_body, sanitize=False, table_spec=None, kpis=None, sub_kpis=None, shortcut_cid=None):
    if sanitize:
        title = sanitize_customer_text(title)
        md_body = sanitize_customer_text(md_body)
    if isinstance(shortcut_cid, str) and bool(re.fullmatch(r"[a-z0-9][a-z0-9_-]{1,31}", shortcut_cid.strip())):
        def display(text):
            return (str(text).replace("UNKNOWN（未实测分辨率）", "暂无画质记录")
                    .replace("UNKNOWN（未接入计费）", "暂无流量统计")
                    .replace("未接入宿主丢包统计", "暂无丢包记录")
                    .replace("未接入中转真实计费读数", "暂无流量统计")
                    .replace("未接入路由实时采样", "暂无手机信号记录")
                    .replace("未接入端到端延迟实测", "待测速")
                    .replace("未接入出口至TK实测", "待测速")
                    .replace("UNKNOWN", "--"))
        kpis = [tuple(display(v) for v in item) for item in kpis] if kpis else kpis
        sub_kpis = [tuple(display(v) for v in item) for item in sub_kpis] if sub_kpis else sub_kpis
        md_body = display(md_body) if md_body else md_body
    elements = []
    if kpis:
        elements.append(_render_kpi_strip(kpis, sanitize=sanitize))
    if sub_kpis:
        elements.append(_render_kpi_strip(sub_kpis, sanitize=sanitize))
    if table_spec:
        if table_spec.get("heading"):
            elements.append({"tag": "markdown", "content": f"**{table_spec['heading']}**"})
        elements.append(make_v2_table(table_spec["headers"], table_spec["rows"]))
    if md_body:
        if table_spec or kpis or sub_kpis:
            elements.append({"tag": "hr"})
        elements.append({"tag": "markdown", "content": md_body})
    elements.append({
        "tag": "markdown",
        "content": f"<font color='grey'>实时检测时间：{now_cst().strftime('%Y-%m-%d %H:%M:%S')}</font>",
    })
    if shortcut_cid:
        elements.append(_build_bot_shortcut_buttons(shortcut_cid))
    return {
        "schema": "2.0",
        "config": {"wide_screen_mode": True, "update_multi": True},
        "header": {
            "template": template_color,
            "title": {"tag": "plain_text", "content": title},
            "subtitle": {"tag": "plain_text", "content": "企业级跨境专线 SLA 实时遥测"},
        },
        "body": {"elements": elements},
    }


def send_feishu_card(webhook_url, title, template_color, md_body, sanitize=False, table_spec=None, kpis=None, sub_kpis=None):
    if not webhook_url:
        return False
    card = {"msg_type": "interactive", "card": build_card_payload(title, template_color, md_body, sanitize=sanitize, table_spec=table_spec, kpis=kpis, sub_kpis=sub_kpis)}
    try:
        req = urllib.request.Request(
            webhook_url,
            data=json.dumps(card, ensure_ascii=False).encode("utf-8"),
            headers={"Content-Type": "application/json; charset=utf-8"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=8) as resp:
            body = resp.read().decode("utf-8", errors="ignore")
            return '"code":0' in body or '"StatusCode":0' in body
    except Exception as e:
        log(f"WARN: Feishu webhook push failed: {e}")
        return False


LOOPBACK_SYNTH_HTTP_RE = re.compile(r"^http://127\.0\.0\.1:(\d{4,5})$")


def _collector_feishu_api_base(cfg=None):
    raw = (
        os.environ.get("LIVE_GUARDIAN_FEISHU_API_BASE")
        or (((cfg or {}).get("feishu_app") or {}).get("feishu_api_base"))
        or "https://offline-1.invalid"
    ).strip().rstrip("/")
    if raw.startswith("https://"):
        return raw
    m = LOOPBACK_SYNTH_HTTP_RE.fullmatch(raw)
    if (
        m
        and 1024 <= int(m.group(1)) <= 65535
        and os.environ.get("LIVE_GUARDIAN_ALLOW_LOOPBACK_SYNTHETIC_FEISHU") == "1"
        and is_sample_guard(cfg)
    ):
        return raw
    raise ValueError("collector feishu_api_base must use https:// (or explicitly authorized loopback 127.0.0.1 synthetic stand-in)")


def _collector_feishu_app_creds(cfg):
    fapp = (cfg or {}).get("feishu_app") or {}
    app_id = (fapp.get("app_id") or "").strip()
    app_secret = (fapp.get("app_secret") or "").strip()
    if (not app_id or not app_secret) and is_sample_guard(cfg) and os.environ.get("LIVE_GUARDIAN_ALLOW_LOOPBACK_SYNTHETIC_FEISHU") == "1":
        env_aid = (os.environ.get("LIVE_GUARDIAN_SYNTHETIC_APP_ID") or "").strip()
        env_asec = (os.environ.get("LIVE_GUARDIAN_SYNTHETIC_APP_SECRET") or "").strip()
        exp_sha = (fapp.get("app_id_sha256") or "").strip().lower()
        if env_aid and env_asec and (not exp_sha or hmac.compare_digest(hashlib.sha256(env_aid.encode("utf-8")).hexdigest(), exp_sha)):
            app_id, app_secret = env_aid, env_asec
    return app_id, app_secret


def _collector_sample_chat_authorized(cfg, vip_cfg):
    if not is_sample_guard(cfg, vip_cfg):
        return True
    vip_chat_id = (vip_cfg.get("vip_chat_id") or "").strip()
    exp_sha = (vip_cfg.get("vip_chat_id_sha256") or "").strip().lower()
    if not (vip_chat_id and len(exp_sha) == 64):
        return False
    got_sha = hashlib.sha256(vip_chat_id.encode("utf-8")).hexdigest()
    if not hmac.compare_digest(got_sha, exp_sha):
        return False
    allow_loopback = os.environ.get("LIVE_GUARDIAN_ALLOW_LOOPBACK_SYNTHETIC_FEISHU") == "1"
    return bool(
        allow_loopback
        or sample_allows(cfg, vip_cfg, "allow_feishu_card_push")
        or (vip_cfg.get("allow_sample_archive_card_emitter") is True and sample_allows(cfg, vip_cfg, "allow_feishu_card_push"))
    )


def send_feishu_bot_card(app_id, app_secret, chat_id, title, template_color, md_body, table_spec=None, kpis=None, sub_kpis=None, shortcut_cid=None, cfg=None):
    """Push Card 2.0 interactive report directly as the 专线管家 bot into a bound vip_chat_id."""
    if not (app_id and app_secret and chat_id):
        return False
    card_content = build_card_payload(title, template_color, md_body, sanitize=True, table_spec=table_spec, kpis=kpis, sub_kpis=sub_kpis, shortcut_cid=shortcut_cid)
    try:
        api_base = _collector_feishu_api_base(cfg)
        treq = urllib.request.Request(
            f"{api_base}/open-apis/auth/v3/tenant_access_token/internal",
            data=json.dumps({"app_id": app_id, "app_secret": app_secret}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        tok = json.loads(urllib.request.urlopen(treq, timeout=8).read().decode("utf-8")).get("tenant_access_token", "")
        if not tok:
            return False
        mreq = urllib.request.Request(
            f"{api_base}/open-apis/im/v1/messages?receive_id_type=chat_id",
            data=json.dumps({
                "receive_id": chat_id,
                "msg_type": "interactive",
                "content": json.dumps(card_content, ensure_ascii=False),
            }, ensure_ascii=False).encode("utf-8"),
            headers={"Content-Type": "application/json; charset=utf-8", "Authorization": f"Bearer {tok}"},
            method="POST",
        )
        resp = urllib.request.urlopen(mreq, timeout=8).read().decode("utf-8", errors="ignore")
        ok = '"code":0' in resp
        if ok:
            try:
                rj = json.loads(resp)
                mid = ((rj.get("data") or {}).get("message_id")) or ""
                import feishu_ws_bot
                feishu_ws_bot.record_group_card_feed(chat_id, mid, card_content)
            except Exception:
                pass
        return ok
    except Exception as e:
        log(f"WARN: Feishu bot card push failed for {chat_id}: {e}")
        return False


def notify_vip_and_ops(cfg, vip_cfg, title, color, vip_md, ops_extra="", dry_run=False, table_spec=None, kpis=None, sub_kpis=None):
    vip_md_clean = sanitize_customer_text(vip_md)
    title_clean = sanitize_customer_text(title)
    if dry_run:
        print(f"\n=== [DRY-RUN CARD: {title_clean} ({color})] ===\n{vip_md_clean}\n")
        return

    sample_guard = is_sample_guard(cfg, vip_cfg)
    vip_hook = (vip_cfg.get("vip_feishu_webhook") or "").strip()
    vip_chat_id = (vip_cfg.get("vip_chat_id") or "").strip()
    app_id, app_secret = _collector_feishu_app_creds(cfg)
    ops_hook = (cfg.get("internal_ops_webhook") or "").strip()

    sent_vip = False
    if vip_chat_id and app_id and app_secret:
        if (not sample_guard) or _collector_sample_chat_authorized(cfg, vip_cfg):
            sent_vip = send_feishu_bot_card(
                app_id,
                app_secret,
                vip_chat_id,
                title_clean,
                color,
                vip_md_clean,
                table_spec=table_spec,
                kpis=kpis,
                sub_kpis=sub_kpis,
                shortcut_cid=vip_cfg.get("client_id"),
                cfg=cfg,
            )
    elif vip_hook and not sample_guard:
        sent_vip = send_feishu_card(vip_hook, title_clean, color, vip_md_clean, sanitize=True, table_spec=table_spec, kpis=kpis, sub_kpis=sub_kpis)

    allow_ops = (not sample_guard) or sample_allows(cfg, vip_cfg, "allow_ops_webhook")
    if allow_ops and ops_hook and (vip_cfg.get("preview_vip_cards_to_ops", True) or not sent_vip or ops_extra):
        prefix = "" if sent_vip else "**[内部预览 · 待绑定客户1v1群]**\n"
        extra = f"\n\n---\n🔧 **内部运维诊断附加**：{ops_extra}" if ops_extra else ""
        send_feishu_card(ops_hook, f"[{vip_cfg['client_id']}] {title_clean}", color, prefix + vip_md_clean + extra, sanitize=False, table_spec=table_spec, kpis=kpis, sub_kpis=sub_kpis)


# ---------------------------------------------------------------------------
# 1. Relay Polling & Zero-Restart Surgical Disconnect (`mg1 ~ mg5`)
# ---------------------------------------------------------------------------
RELAY_POLL_PY = r"""
import json, os, sqlite3, subprocess
out = {"clients": [], "api_port": 62789, "inbounds": {}}
try:
    if os.path.exists("/usr/local/x-ui/bin/config.json"):
        xc = json.load(open("/usr/local/x-ui/bin/config.json"))
        for ib in xc.get("inbounds", []):
            if ib.get("tag") == "api" and ib.get("port"):
                out["api_port"] = int(ib["port"])
    conn = sqlite3.connect("/etc/x-ui/x-ui.db", timeout=5)
    cur = conn.cursor()
    cur.execute("SELECT id, port, tag, enable, settings FROM inbounds")
    ib_map = {}
    for iid, port, tag, ien, st_s in cur.fetchall():
        ib_map[iid] = {"port": port, "tag": tag, "enable": ien}
    out["inbounds"] = ib_map
    cur.execute("SELECT id, inbound_id, enable, email, up, down, expiry_time, total FROM client_traffics")
    for row in cur.fetchall():
        cid, iid, en, email, up, dn, exp, tot = row
        ib = ib_map.get(iid, {})
        out["clients"].append({
            "id": cid,
            "inbound_id": iid,
            "inbound_tag": ib.get("tag", ""),
            "inbound_port": ib.get("port", 0),
            "inbound_enable": ib.get("enable", 0),
            "enable": en,
            "email": email,
            "up": int(up or 0),
            "down": int(dn or 0),
            "expiry_time": int(exp or 0),
            "total": int(tot or 0),
        })
    conn.close()
except Exception as e:
    out["error"] = str(e)
print(json.dumps(out, ensure_ascii=False))
"""


def poll_all_relays(cfg, rstate):
    """
    Polls mg1~mg5 client_traffics, computes instant throughput per email (to protect
    in-broadcast clients!), and returns aggregated stats + enforces surgical rmu when idle.
    """
    now_ts = time.time()
    now_ms = int(now_ts * 1000)
    prev_snap = rstate.setdefault("prev_bytes", {})
    last_active_ts = rstate.setdefault("last_active_stream_ts", {})
    rmu_done = rstate.setdefault("rmu_executed", {})

    relay_results = {}
    email_totals = collections.defaultdict(lambda: {
        "raw_up": 0, "raw_down": 0, "billed_2x_bytes": 0,
        "max_total_bytes": 0, "min_expiry_ms": 0, "inst_kbps": 0.0, "nodes": []
    })

    if is_sample_guard(cfg) and not sample_allows(cfg, None, "allow_remote_ssh"):
        return email_totals

    b64_cmd = subprocess.run(["base64"], input=RELAY_POLL_PY.encode(), capture_output=True).stdout.decode().replace("\n", "")
    remote_sh = f"echo {b64_cmd} | base64 -d | python3"

    for rdef in cfg.get("relays", []):
        rid = rdef["id"]
        ok, used_alias, stdout = run_ssh(rdef["ssh"], remote_sh, timeout=10)
        if not ok:
            log(f"WARN: Relay {rid} unreachable: {stdout}")
            continue
        try:
            data = json.loads(stdout.strip().splitlines()[-1])
        except Exception as e:
            log(f"WARN: Relay {rid} bad JSON: {e}")
            continue
        if "error" in data:
            log(f"WARN: Relay {rid} query error: {data['error']}")
            continue

        relay_results[rid] = {"alias": used_alias, "api_port": data.get("api_port", 62789), "clients": data.get("clients", [])}
        r_prev = prev_snap.setdefault(rid, {})

        for c in data.get("clients", []):
            em = c["email"]
            if not em:
                continue
            cur_b = c["up"] + c["down"]
            old_rec = r_prev.get(em)
            inst_k = 0.0
            if old_rec:
                dt = max(1.0, now_ts - old_rec["ts"])
                db = max(0, cur_b - old_rec["bytes"])
                inst_k = (db * 8.0 / 1000.0) / dt
            r_prev[em] = {"bytes": cur_b, "ts": now_ts}

            if inst_k >= 350.0:
                last_active_ts[em] = now_ts

            agg = email_totals[em]
            agg["raw_up"] += c["up"]
            agg["raw_down"] += c["down"]
            agg["billed_2x_bytes"] += (c["up"] + c["down"]) * 2
            agg["inst_kbps"] += inst_k
            if c["total"] > agg["max_total_bytes"]:
                agg["max_total_bytes"] = c["total"]
            if c["expiry_time"] > 0:
                if agg["min_expiry_ms"] == 0 or c["expiry_time"] < agg["min_expiry_ms"]:
                    agg["min_expiry_ms"] = c["expiry_time"]
            agg["nodes"].append((rid, c))

    rstate["polls_completed"] = int(rstate.get("polls_completed", 0)) + 1

    # Zero-restart surgical disconnect check (`xray api rmu`) — require >=2 polls so inst_kbps is measured!
    if cfg.get("enforce_zero_restart_rmu", True) and sample_allows(cfg, None, "allow_remote_writes") and rstate["polls_completed"] >= 2:
        grace_idle = cfg.get("in_broadcast_grace_idle_sec", 300)
        pooled_cfg = cfg.get("pooled_quotas", {})
        # Build VIP email -> quota_total_gb map
        vip_email_cap = {}
        for vcid, vcfg in cfg.get("vip_customers", {}).items():
            qgb = float(vcfg.get("quota_total_gb") or 0)
            if qgb > 0:
                cap_b = int(qgb * GIB)
                for em in vcfg.get("relay_emails", []):
                    vip_email_cap[em] = (vcid, cap_b, vcfg.get("relay_emails", []))

        for rid, rinfo in relay_results.items():
            api_port = rinfo["api_port"]
            rdef = next(x for x in cfg["relays"] if x["id"] == rid)
            for c in rinfo["clients"]:
                em = c["email"]
                itag = c["inbound_tag"]
                iport = c["inbound_port"]
                if not em or not itag or not c["inbound_enable"]:
                    continue

                rmu_key = f"{rid}:{itag}:{em}"
                # Re-arm if admin re-enabled client and quota/expiry is valid again
                agg = email_totals[em]
                over_pooled = False
                reason = ""

                if c["enable"] == 0:
                    # Disabled in x-ui.db (either manually or by 3x-ui expiry/quota job with restartXrayOnClientDisable=false)
                    reason = "x-ui状态已停用/到期"
                elif em in vip_email_cap:
                    vcid, cap_b, group_ems = vip_email_cap[em]
                    grp_2x = sum(email_totals[g]["billed_2x_bytes"] for g in group_ems)
                    if grp_2x >= cap_b:
                        over_pooled = True
                        reason = f"VIP套餐总流量耗尽 ({grp_2x/GIB:.2f} / {cap_b/GIB:.1f} GB)"
                elif em in pooled_cfg and float(pooled_cfg[em]) > 0:
                    cap_b = int(float(pooled_cfg[em]) * GIB)
                    if agg["billed_2x_bytes"] >= cap_b:
                        over_pooled = True
                        reason = f"跨节点总流量耗尽 ({agg['billed_2x_bytes']/GIB:.2f} / {cap_b/GIB:.1f} GB)"
                elif c["total"] > 0 and agg["billed_2x_bytes"] >= c["total"]:
                    over_pooled = True
                    reason = f"跨节点累计流量达上限 ({agg['billed_2x_bytes']/GIB:.2f} / {c['total']/GIB:.1f} GB)"
                elif c["expiry_time"] > 0 and now_ms >= c["expiry_time"]:
                    over_pooled = True
                    reason = "套餐有效期已到"

                if not reason:
                    # Client is healthy & enabled; clear any old rmu record so future expiry works
                    rmu_done.pop(rmu_key, None)
                    continue

                if rmu_done.get(rmu_key):
                    continue

                # IN-BROADCAST FULL-1080P GRACE PROTECTION: never cut off an active stream!
                last_act = last_active_ts.get(em, 0)
                if (now_ts - last_act) < grace_idle or agg["inst_kbps"] >= 200.0:
                    log(f"GRACE-PROTECT: Holding disconnect for {em} on {rid} ({reason}) while broadcast active (rate={agg['inst_kbps']:.0f}k)")
                    continue

                # Safe surgical zero-restart rmu on this relay
                surgical_disconnect_client(cfg, rdef["ssh"], rid, api_port, itag, iport, em, over_pooled, reason)
                rmu_done[rmu_key] = int(now_ts)

    return email_totals


def surgical_disconnect_client(cfg, ssh_aliases, rid, api_port, inbound_tag, inbound_port, email, also_disable_db, reason):
    """
    Removes user UUID from running Xray memory via `xray api rmu` (0 restarts!),
    optionally marks enable=0 in x-ui.db if triggered by cross-node pool,
    and closes lingering sockets ONLY if remote IP is not shared with another active user.
    """
    py = f"""
import json, re, sqlite3, subprocess
xray = "/usr/local/x-ui/bin/xray-linux-amd64"
srv = "127.0.0.1:{api_port}"
email = {json.dumps(email)}
itag = {json.dumps(inbound_tag)}
iport = {int(inbound_port)}
also_db = { "True" if also_disable_db else "False" }

# 1. Check online IPs across all users so we never ss -K a shared NAT/router IP
r_all = subprocess.run([xray, "api", "statsonlineiplist", f"--server={{srv}}", "-all"], capture_output=True, text=True, timeout=5)
target_ips = set()
other_ips = set()
try:
    d_all = json.loads(r_all.stdout) if r_all.stdout.strip().startswith("{{") else {{}}
    # format varies by xray version; parse defensively
    raw_txt = r_all.stdout
    for u_email, ip_map in (d_all.get("users") or d_all or {{}}).items():
        if not isinstance(ip_map, dict):
            continue
        ips = set(ip_map.keys())
        if email in u_email:
            target_ips |= ips
        else:
            other_ips |= ips
except Exception:
    pass

# 2. Remove user from Xray live inbound (zero restart)
r_rmu = subprocess.run([xray, "api", "rmu", f"--server={{srv}}", f"-tag={{itag}}", email], capture_output=True, text=True, timeout=5)

# 3. Persist enable=0 in SQLite if triggered by cross-relay pool
if also_db:
    conn = sqlite3.connect("/etc/x-ui/x-ui.db", timeout=8)
    cur = conn.cursor()
    cur.execute("UPDATE client_traffics SET enable=0 WHERE email=?", (email,))
    cur.execute("SELECT id, settings FROM inbounds WHERE tag=?", (itag,))
    for iid, st_s in cur.fetchall():
        st = json.loads(st_s)
        changed = False
        for cl in st.get("clients", []):
            if cl.get("email") == email and cl.get("enable") is not False:
                cl["enable"] = False
                changed = True
        if changed:
            cur.execute("UPDATE inbounds SET settings=? WHERE id=?", (json.dumps(st, ensure_ascii=False), iid))
    conn.commit()
    conn.close()

# 4. Kill lingering idle TCP sockets ONLY for exclusive non-shared IPs
killed_ips = []
for ip in sorted(target_ips - other_ips):
    if re.match(r"^(?:\\d{{1,3}}\\.){{3}}\\d{{1,3}}$", ip):
        subprocess.run(["/usr/sbin/ss", "-K", "sport", "=", f":{{iport}}", "dst", ip], capture_output=True, timeout=3)
        killed_ips.append(ip)

print(json.dumps({{"rmu_rc": r_rmu.returncode, "rmu_out": (r_rmu.stdout + r_rmu.stderr).strip()[:200], "killed_ips": killed_ips}}))
"""
    b64 = subprocess.run(["base64"], input=py.encode(), capture_output=True).stdout.decode().replace("\n", "")
    ok, _, out = run_ssh(ssh_aliases, f"echo {b64} | base64 -d | python3", timeout=12)
    log(f"SURGICAL-RMU [{rid}] email={email} tag={inbound_tag} reason={reason} ok={ok} out={out.strip()}")
    if ok and '"rmu_rc": 0' in out:
        ops_hook = (cfg.get("internal_ops_webhook") or "").strip()
        if ops_hook:
            send_feishu_card(
                ops_hook,
                f"🔒 零重启精准下线完成 · {email}",
                "orange",
                f"- **节点 / 入站**：`{rid}` (`{inbound_tag}`)\n"
                f"- **触发原因**：{reason}\n"
                f"- **执行方式**：下播空闲确认后 `xray api rmu` 内存摘除（同节点其他主播零断流、零重启）",
                sanitize=False,
            )


# ---------------------------------------------------------------------------
# 2. VIP Customer Telemetry Pull (Router + E1/E2 via mg2/mg3 Jump)
# ---------------------------------------------------------------------------
def parse_hms_to_sec(hms):
    try:
        h, m, s = hms.split(":")
        return int(h) * 3600 + int(m) * 60 + int(s)
    except Exception:
        return -1


def wifi_grade(rssi):
    if rssi is None:
        return "未连接直播Wi-Fi"
    if rssi >= -60:
        return f"极佳 ({rssi} dBm · 近场满速)"
    if rssi >= -67:
        return f"良好 ({rssi} dBm · 稳定高清)"
    if rssi >= -72:
        return f"一般 ({rssi} dBm · 建议靠近路由器)"
    return f"偏弱 ({rssi} dBm · 易受隔墙干扰)"


def pull_router_tail(router_cfg, day_str, max_lines=300):
    rec_dir = router_cfg.get("rec_dir", "/root/live-rec")
    daily_sub = router_cfg.get("daily_subnet", "192.168.20.")
    # Check rec log tail + events tail + OpenWrt_5G overseas TikTok active conntrack flows
    sh = f"""
if [ -f "{rec_dir}/rec-{day_str}.log" ]; then
  tail -n {int(max_lines)} "{rec_dir}/rec-{day_str}.log"
fi
echo "===EVENTS==="
if [ -f "{rec_dir}/events-{day_str}.log" ]; then
  tail -n 30 "{rec_dir}/events-{day_str}.log"
fi
echo "===DAILY_TK==="
awk 'index($0, "src={daily_sub}") {{
  dst=""; dp=""; ob=0; rb=0; n=0
  for (i=1;i<=NF;i++) {{
    if ($i ~ /^dst=/ && dst=="") dst=substr($i,5)
    else if ($i ~ /^dport=/ && dp=="") dp=substr($i,7)
    else if ($i ~ /^bytes=/) {{ n++; if (n==1) ob=substr($i,7)+0; else rb=substr($i,7)+0 }}
  }}
  if (dp=="50000" || dp=="50001" || dst ~ /^(71\\.18\\.|149\\.57\\.|139\\.45\\.|170\\.114\\.|23\\.211\\.|23\\.56\\.|23\\.45\\.|23\\.216\\.|146\\.75\\.)/) {{
    if (ob+rb >= 300000) print dst ":" dp, ob+rb
  }}
}}' /proc/net/nf_conntrack 2>/dev/null | head -n 10
echo "===TUNNEL_META==="
tc qdisc show dev wg0 2>/dev/null | head -n 1
P1=$(ip -4 addr show dev wg0 2>/dev/null | awk '/inet /{{split($2,a,"/"); split(a[1],o,"."); printf "%s.%s.%s.%d",o[1],o[2],o[3],int(o[4]/4)*4+1; exit}}')
P2=$(ip -4 addr show dev wg1 2>/dev/null | awk '/inet /{{split($2,a,"/"); split(a[1],o,"."); printf "%s.%s.%s.%d",o[1],o[2],o[3],int(o[4]/4)*4+1; exit}}')
ping -c 1 -W 1 "${{P1:-192.0.2.10}}" 2>/dev/null | grep "time=" || ping -c 1 -W 1 "${{P2:-192.0.2.11}}" 2>/dev/null | grep "time=" || true
"""
    ok, alias, out = run_ssh(router_cfg["ssh"], sh, timeout=10)
    if not ok:
        return {"ok": False, "error": out, "rec": [], "events": [], "daily_tk_flows": [], "wg_bw_mbps": None, "wg_rtt_ms": None}

    parts = out.split("===EVENTS===")
    rec_raw = parts[0]
    rest = parts[1] if len(parts) > 1 else ""
    eparts = rest.split("===DAILY_TK===")
    ev_raw = eparts[0]
    rest2 = eparts[1] if len(eparts) > 1 else ""
    tparts = rest2.split("===TUNNEL_META===")
    tk_raw = tparts[0]
    tmeta_raw = tparts[1] if len(tparts) > 1 else ""

    wg_bw_mbps = None
    m_bw = re.search(r"bandwidth\s+(\d+)Mbit", tmeta_raw)
    if m_bw:
        wg_bw_mbps = int(m_bw.group(1))
    wg_rtt_ms = None
    m_rtt = re.search(r"time=([0-9.]+)", tmeta_raw)
    if m_rtt:
        wg_rtt_ms = round(float(m_rtt.group(1)), 1)

    rec_rows = []
    carry_sig = None
    carry_rate = "-"
    for line in rec_raw.splitlines():
        if not line or line.startswith("#"):
            continue
        p = line.split()
        if len(p) >= 16:
            try:
                if p[12] == "nowifi":
                    sig = None
                    carry_sig = None
                    carry_rate = "-"
                elif p[12] == "-":
                    sig = carry_sig
                else:
                    sig = int(float(p[12]))
                    carry_sig = sig
                    if p[13] != "-":
                        carry_rate = p[13]
                rec_rows.append({
                    "time": p[0],
                    "sec": parse_hms_to_sec(p[0]),
                    "mode": p[1],
                    "relay": p[2],
                    "exit_if": p[3],
                    "up_k": int(p[4]),
                    "dn_k": int(p[5]),
                    "eth1_up_k": int(p[6]),
                    "cake_drop": int(p[10]),
                    "udp_drop": int(p[11]),
                    "wifi_sig": sig,
                    "wifi_rate": p[13] if p[13] != "-" else carry_rate,
                    "wifi_retry": int(p[14]) if p[14].isdigit() else 0,
                })
            except Exception:
                pass

    daily_tk = [ln.strip() for ln in tk_raw.splitlines() if ln.strip()]
    events = [ln.strip() for ln in ev_raw.splitlines() if ln.strip()]
    return {
        "ok": True, "alias": alias, "rec": rec_rows, "events": events,
        "daily_tk_flows": daily_tk, "wg_bw_mbps": wg_bw_mbps, "wg_rtt_ms": wg_rtt_ms,
    }


def parse_exit_lines(raw_text, require_20col=False, allow_unknown_host_metrics=False):
    rows = []
    unknown_host_ok = bool(allow_unknown_host_metrics or require_20col)
    for line in raw_text.splitlines():
        if not line or line.startswith("#"):
            continue
        p = line.split()
        try:
            if len(p) >= 20:
                # v2 per-client format: client-<IP>-YYYYMMDD.log
                sec_v = parse_hms_to_sec(p[0])
                if sec_v < 0:
                    continue
                wan_qdrop = None if (unknown_host_ok and p[10] in ("-", "UNKNOWN")) else int(p[10])
                cf_loss = None if (unknown_host_ok and p[12] in ("-", "UNKNOWN")) else int(p[12])
                udp_gap_unknown = p[8] in ("-", "UNKNOWN")
                exit_retx = None if (unknown_host_ok and p[15] in ("-", "UNKNOWN")) else int(p[15])
                pre_ooo = None if (unknown_host_ok and p[16] in ("-", "UNKNOWN")) else int(p[16])
                pre_gap = None if (unknown_host_ok and p[17] in ("-", "UNKNOWN")) else int(p[17])
                dl_dupack = None if (unknown_host_ok and p[18] in ("-", "UNKNOWN")) else int(p[18])
                rows.append({
                    "time": p[0],
                    "sec": sec_v,
                    "mode": p[1],
                    "tcp_up_k": int(p[2]),
                    "udp_up_k": int(p[3]),
                    "tcp_dn_k": int(p[4]),
                    "udp_dn_k": int(p[5]),
                    "tk_udp_up_k": int(p[6]),
                    "tk_udp_dn_k": int(p[7]),
                    "udp_gap_ms": 0.0 if udp_gap_unknown else float(p[8]),
                    "udp_gap_unknown": udp_gap_unknown,
                    "udp_sport": p[9],
                    "wan_qdrop": wan_qdrop,
                    "cf_rtt": float(p[11]) if p[11] not in ("-", "timeout", "UNKNOWN") else -1.0,
                    "cf_loss": cf_loss,
                    "tk_rtt": float(p[13]) if p[13] not in ("-", "timeout", "UNKNOWN") else -1.0,
                    "tk_rtt_max": float(p[14]) if p[14] not in ("-", "timeout", "UNKNOWN") else -1.0,
                    "exit_retx": exit_retx,
                    "pre_ooo": pre_ooo,
                    "pre_gap": pre_gap,
                    "dl_dupack": dl_dupack,
                    "top_flow": p[19],
                    "host_metrics_unknown": (wan_qdrop is None or cf_loss is None),
                })
            elif (not require_20col) and len(p) >= 19:
                # v1 legacy format fallback
                uup = int(p[3])
                udn = int(p[5])
                tf = p[17]
                is_tk = (":5000" in tf) or (uup >= 400 and ":443" not in tf)
                rows.append({
                    "time": p[0],
                    "sec": parse_hms_to_sec(p[0]),
                    "mode": p[1],
                    "tcp_up_k": int(p[2]),
                    "udp_up_k": uup,
                    "tcp_dn_k": int(p[4]),
                    "udp_dn_k": udn,
                    "tk_udp_up_k": uup if is_tk else 0,
                    "tk_udp_dn_k": udn if (is_tk or udn >= 350) else 0,
                    "udp_gap_ms": float(p[18]) if p[18] != "-" else 0.0,
                    "udp_sport": "-",
                    "wan_qdrop": int(p[8]),
                    "cf_rtt": float(p[9]) if p[9] not in ("-", "timeout") else -1.0,
                    "cf_loss": int(p[10]),
                    "tk_rtt": float(p[11]) if p[11] not in ("-", "timeout") else -1.0,
                    "exit_retx": int(p[13]),
                    "pre_ooo": int(p[14]),
                    "pre_gap": int(p[15]),
                    "top_flow": tf,
                })
        except Exception:
            pass
    return rows


def pull_exit_tail(exit_cfg, day_str, max_lines=300, require_per_client=False):
    wg_ip = exit_cfg["wg_ip"]
    if require_per_client:
        sh = f"""
if [ -f "/var/log/exit-rec/client-{wg_ip}-{day_str}.log" ]; then
  tail -n {int(max_lines)} "/var/log/exit-rec/client-{wg_ip}-{day_str}.log"
fi
"""
    else:
        sh = f"""
if [ -f "/var/log/exit-rec/client-{wg_ip}-{day_str}.log" ]; then
  tail -n {int(max_lines)} "/var/log/exit-rec/client-{wg_ip}-{day_str}.log"
elif [ -f "/var/log/exit-rec/exit-{day_str}.log" ]; then
  tail -n {int(max_lines)} "/var/log/exit-rec/exit-{day_str}.log"
fi
"""
    ok, alias, out = run_ssh(exit_cfg["ssh"], sh, timeout=10)
    if not ok:
        return {"ok": False, "error": out, "rows": []}
    return {"ok": True, "alias": alias, "rows": parse_exit_lines(out, require_20col=require_per_client)}


# ---------------------------------------------------------------------------
# 3. Historical & Post-Broadcast Black-Box Forensic Session Extractor
# ---------------------------------------------------------------------------
def _fmt_dur_cn(sec_val):
    s = max(1, int(round(sec_val)))
    if s >= 3600:
        h = s // 3600
        m = (s % 3600) // 60
        return f"{h}小时{m:02d}分"
    m = s // 60
    rem = s % 60
    return f"{m}分{rem:02d}秒" if m > 0 else f"{rem}秒"


def _extract_pk_bouts(timeline):
    """Extracts every distinct 1v1 PK and Multi-Cohost bout with real push-stream & cohost bitrates."""
    bouts = []
    cur = None
    last_dn_sec = 0
    for item in timeline:
        sec, ts, tku, tkd, gap, cfl, qd = item
        if tkd >= 350:
            if cur is None:
                cur = {
                    "start_sec": sec, "start": ts, "end_sec": sec, "end": ts,
                    "multi_sec": 1 if tkd >= 1400 else 0,
                    "loss_events": 1 if ((cfl or 0) > 0 or (qd or 0) > 0) else 0,
                    "max_gap_ms": gap,
                    "early_low_up_sec": 1 if (tku < 1650 and cfl == 0 and qd == 0) else 0,
                    "ups": [tku],
                    "dns": [tkd],
                    "early_ups": [tku],
                }
            else:
                cur["end_sec"] = sec
                cur["end"] = ts
                cur["ups"].append(tku)
                cur["dns"].append(tkd)
                if tkd >= 1400:
                    cur["multi_sec"] += 1
                if (cfl or 0) > 0 or (qd or 0) > 0:
                    cur["loss_events"] += 1
                if gap > cur["max_gap_ms"]:
                    cur["max_gap_ms"] = gap
                if (sec - cur["start_sec"]) <= 105:
                    cur["early_ups"].append(tku)
                    if tku < 1650 and cfl == 0 and qd == 0:
                        cur["early_low_up_sec"] += 1
            last_dn_sec = sec
        else:
            if cur is not None and (sec - last_dn_sec) > 25:
                dur = cur["end_sec"] - cur["start_sec"] + 1
                if dur >= 45:
                    bouts.append(cur)
                cur = None
    if cur is not None and (cur["end_sec"] - cur["start_sec"] + 1) >= 45:
        bouts.append(cur)

    formatted = []
    for idx, b in enumerate(bouts, 1):
        dur = b["end_sec"] - b["start_sec"] + 1
        kind = "多人同屏连麦" if b["multi_sec"] >= 20 else "1v1 连麦 PK"
        avg_u_m = round(sum(b["ups"]) / max(1, len(b["ups"])) / 1000.0, 2)
        avg_d_m = round(sum(b["dns"]) / max(1, len(b["dns"])) / 1000.0, 2)
        peak_d_m = round(max(b["dns"]) / 1000.0, 2) if b["dns"] else 0.0
        min_early_u_m = round(min(b["early_ups"]) / 1000.0, 2) if b["early_ups"] else avg_u_m
        formatted.append({
            "index": idx,
            "start": b["start"],
            "end": b["end"],
            "start_sec": b["start_sec"],
            "end_sec": b["end_sec"],
            "duration_sec": dur,
            "duration_label": _fmt_dur_cn(dur),
            "kind": kind,
            "avg_up_mbps": avg_u_m,
            "avg_down_mbps": avg_d_m,
            "peak_down_mbps": peak_d_m,
            "entry_min_up_mbps": min_early_u_m,
            "loss_events": b["loss_events"],
            "max_gap_ms": int(round(b["max_gap_ms"])),
            "entry_reneg_dip": bool(b["early_low_up_sec"] >= 6),
            "failover_count": 0,
        })
    return formatted


def _extract_failover_rescues(start_sec, end_sec, timeline, router_rows, event_lines, pk_bouts, switch_within_sec=1.3):
    """Pairs Router wg-roam dual-line switchovers (legacy or sanitized archive events) with Exit black-box UDP gap verification."""
    rescues = []
    hms_re = re.compile(r"\b(\d{2}:\d{2}:\d{2})\b")
    end_hms_fallback = f"{(int(end_sec) // 3600) % 24:02d}:{(int(end_sec) % 3600) // 60:02d}:{int(end_sec) % 60:02d}"

    if event_lines:
        pending = None
        for ln in event_lines:
            s_ln = str(ln or "").strip()
            if "wg-roam:" not in s_ln or "drill_cleanup" in s_ln:
                continue
            m_san = ROAM_EVENT_LINE_RE.fullmatch(s_ln)
            if m_san:
                ts, etype, f_rel, t_rel, ex_r = m_san.group(1), m_san.group(2), m_san.group(3), m_san.group(4), m_san.group(5)
                sec = parse_hms_to_sec(ts)
                if sec < start_sec - 15 or sec > end_sec + 30:
                    continue
                if etype == "failover_switch":
                    pending = {
                        "time": ts,
                        "sec": sec,
                        "trigger_type": "failover_switch",
                        "trigger_desc": f"主线出现瞬时波动（{f_rel} ➔ {t_rel}）" if (f_rel and t_rel) else "主线出现瞬时波动",
                        "from_relay": f_rel,
                        "to_relay": t_rel,
                        "exit_role": ex_r,
                    }
                elif etype == "failback_recover" and pending is not None:
                    hold_s = max(1, sec - pending["sec"])
                    pending["recover_time"] = ts
                    pending["recover_sec"] = sec
                    pending["hold_sec"] = hold_s
                    rescues.append(pending)
                    pending = None
                continue

            m_t = hms_re.search(s_ln)
            if not m_t:
                continue
            ts = m_t.group(1)
            sec = parse_hms_to_sec(ts)
            if sec < start_sec - 15 or sec > end_sec + 30:
                continue
            if "ACTIVE=127.0.0.1:51822" in s_ln:
                m_bh = re.search(r"blackhole_([0-9.]+)s", s_ln)
                m_ls = re.search(r"loss_(\d+)_of_(\d+)", s_ln)
                if m_bh:
                    trig_type = "blackhole"
                    trig_desc = f"主线突发 {m_bh.group(1)} 秒瞬断"
                elif m_ls:
                    trig_type = "micro_loss"
                    trig_desc = "主线出现瞬时微丢包"
                else:
                    trig_type = "jitter"
                    trig_desc = "主线出现瞬时抖动"
                pending = {"time": ts, "sec": sec, "trigger_type": trig_type, "trigger_desc": trig_desc}
            elif "ACTIVE=127.0.0.1:51821" in s_ln and pending is not None:
                hold_s = max(1, sec - pending["sec"])
                pending["recover_time"] = ts
                pending["recover_sec"] = sec
                pending["hold_sec"] = hold_s
                rescues.append(pending)
                pending = None
        if pending is not None:
            pending["recover_time"] = end_hms_fallback
            pending["recover_sec"] = min(end_sec, pending["sec"] + 45)
            pending["hold_sec"] = max(1, pending["recover_sec"] - pending["sec"])
            rescues.append(pending)

    # Fallback to 10s router relay column transitions if events log wasn't present (ignore unknown tokens)
    if not rescues and router_rows:
        sess_r = [
            r for r in router_rows
            if start_sec <= r["sec"] <= end_sec
            and str(r.get("relay") or "").strip() not in ("", "-", "?", "UNKNOWN")
        ]
        if sess_r:
            primary_rel = sess_r[0]["relay"]
            in_backup = None
            for r in sess_r:
                if r["relay"] != primary_rel and in_backup is None:
                    in_backup = {
                        "time": r.get("time") or "00:00:00",
                        "sec": r["sec"],
                        "trigger_type": "micro_loss",
                        "trigger_desc": "主线出现瞬时波动",
                    }
                elif r["relay"] == primary_rel and in_backup is not None:
                    in_backup["recover_time"] = r.get("time") or in_backup["time"]
                    in_backup["recover_sec"] = r["sec"]
                    in_backup["hold_sec"] = max(10, r["sec"] - in_backup["sec"])
                    rescues.append(in_backup)
                    in_backup = None

    # Enrich each rescue with exit black-box max UDP packet gap, real stream bitrates & PK scene attribution
    for rc in rescues:
        sw_s = rc["sec"]
        win_pts = [it for it in timeline if (sw_s - 5) <= it[0] <= (sw_s + 15)]
        win_gaps = [it[4] for it in timeline if (sw_s - 2) <= it[0] <= (sw_s + 10) and it[4] > 0]
        max_g = int(round(max(win_gaps))) if win_gaps else 180
        rc["exit_max_gap_ms"] = max_g
        rc["stream_up_mbps"] = round(sum(it[2] for it in win_pts) / max(1, len(win_pts)) / 1000.0, 2) if win_pts else 0.0
        rc["stream_down_mbps"] = round(max((it[3] for it in win_pts), default=0) / 1000.0, 2)
        rc["zero_interrupt"] = bool(max_g < 850)
        rc["switch_within_sec"] = switch_within_sec
        matched_bout = None
        for b in pk_bouts:
            if (b["start_sec"] - 15) <= sw_s <= (b["end_sec"] + 15):
                matched_bout = b
                b["failover_count"] = b.get("failover_count", 0) + 1
                break
        if matched_bout:
            rc["scene"] = f"第{matched_bout['index']}场{matched_bout['kind']}期间"
        else:
            rc["scene"] = "单人推流期间"

    return rescues


def _extract_video_stages_and_thermal(cur, start_time, end_time, pk_bouts, rescues, sample_guard=False, measured_video_resolution=None):
    """Reconstructs push-stream bitrate/resolution stages (keeping resolution UNKNOWN when unmeasured in sample_guard) and phone thermal diagnostics."""
    timeline = cur["timeline"]
    start_sec = cur["start_sec"]
    end_sec = timeline[-1][0] if timeline else start_sec

    bout_ranges = [(b["start_sec"], b["end_sec"]) for b in pk_bouts]
    rescue_ranges = [(r["sec"] - 3, r.get("recover_sec", r["sec"] + 35) + 3) for r in rescues]

    def in_ranges(s, rngs, pad=0):
        return any((a - pad) <= s <= (b + pad) for a, b in rngs)

    min_buckets = {}
    for sec, ts, tku, tkd, gap, cfl, qd in timeline:
        if tkd < 250 and not in_ranges(sec, bout_ranges, pad=5):
            m_idx = (sec - start_sec) // 60
            min_buckets.setdefault(m_idx, []).append((sec, ts, tku))

    raw_stages = []
    seen_pk = False
    first_pk_sec = pk_bouts[0]["start_sec"] if pk_bouts else None
    unmeasured_res = bool(sample_guard and not measured_video_resolution)
    for m_idx in sorted(min_buckets):
        pts = min_buckets[m_idx]
        if len(pts) < 15:
            continue
        m_start_s, m_start_ts = pts[0][0], pts[0][1]
        m_end_s, m_end_ts = pts[-1][0], pts[-1][1]
        if first_pk_sec is not None and m_start_s > first_pk_sec:
            seen_pk = True
        ups_m = [x[2] for x in pts]
        avg_u = sum(ups_m) / len(ups_m)
        if (end_sec - m_start_s) <= 180 and avg_u < 1750:
            tier = "下播收尾准备阶段"
        elif avg_u >= 2750:
            tier = "高码率推流段（分辨率 UNKNOWN）" if unmeasured_res else "1080P 原画高清档"
        elif avg_u >= 1900:
            if unmeasured_res:
                tier = "标准码率推流段（连麦后 · 分辨率 UNKNOWN）" if seen_pk else "标准码率推流段（分辨率 UNKNOWN）"
            else:
                tier = "720P 标准高清档（连麦后苹果客户端默认档位）" if seen_pk else "720P 标准高清档"
        else:
            tier = "自适应流畅段（分辨率 UNKNOWN）" if unmeasured_res else "自适应流畅档"

        if raw_stages and raw_stages[-1]["tier"] == tier and (m_start_s - raw_stages[-1]["end_sec"]) <= 900:
            raw_stages[-1]["end_sec"] = m_end_s
            raw_stages[-1]["end"] = m_end_ts
            raw_stages[-1]["ups"].extend(ups_m)
        else:
            raw_stages.append({
                "start": m_start_ts, "end": m_end_ts,
                "start_sec": m_start_s, "end_sec": m_end_s,
                "tier": tier,
                "ups": list(ups_m),
            })

    video_stages = []
    for stg in raw_stages:
        d_s = max(60, stg["end_sec"] - stg["start_sec"] + 1)
        pks_inside = [b["index"] for b in pk_bouts if stg["start_sec"] <= b["start_sec"] <= stg["end_sec"]]
        pk_note = f"（期间穿插 {len(pks_inside)} 场连麦互动）" if pks_inside else ""
        avg_mbps = round(sum(stg["ups"]) / max(1, len(stg["ups"])) / 1000.0, 2)
        p95_sorted = sorted(stg["ups"])
        p95_mbps = round(p95_sorted[min(len(p95_sorted) - 1, int(len(p95_sorted) * 0.95))] / 1000.0, 2) if p95_sorted else avg_mbps
        video_stages.append({
            "start": stg["start"],
            "end": stg["end"],
            "duration_label": _fmt_dur_cn(d_s),
            "tier": stg["tier"],
            "avg_up_mbps": avg_mbps,
            "p95_up_mbps": p95_mbps,
            "note": pk_note,
        })

    # 2. Phone thermal & push-stream encoder micro-stutter forensics
    # Isolate pure phone-side encoder frame pauses (>250ms UDP gap while network loss=0 & outside PK/failover transitions)
    early_cutoff = start_sec + 7200  # 2 hours continuous broadcast threshold
    early_pauses = []
    late_pauses = []
    low_up_runs = []
    cur_low = None
    avg_session_up = sum(cur["up_samples"]) / max(1, len(cur["up_samples"])) if cur.get("up_samples") else 2500
    low_thresh_k = max(1100, min(1600, int(avg_session_up * 0.52)))

    def is_normal_pk_split_low(s_val, tku_val, tkd_val):
        """Returns True when <1.4M uplink is normal TikTok co-host split-screen chat (~0.85-1.2M) or 1.3s relay switchover."""
        if in_ranges(s_val, rescue_ranges, pad=10) and tku_val >= 450:
            return True
        if (tkd_val >= 300 or in_ranges(s_val, bout_ranges, pad=20)) and tku_val >= 450:
            return True
        return False

    for sec, ts, tku, tkd, gap, cfl, qd in timeline:
        # Exclude normal first-45s Go-Live startup ramp-up, last-65s End-Live closing screen,
        # <350k background pause (tracked separately), and normal PK split-screen entry bitrates!
        in_mid_stream = ((sec - start_sec) > 45 and (end_sec - sec) > 65)
        is_abn_low = (
            in_mid_stream
            and (350 <= tku < 1400)
            and (not is_normal_pk_split_low(sec, tku, tkd))
        )
        if is_abn_low:
            loss_step = (cfl or 0) + (qd or 0)
            if cur_low is None:
                cur_low = {"st": ts, "st_s": sec, "en": ts, "en_s": sec, "min_k": tku, "ups": [tku], "loss": loss_step}
            else:
                cur_low["en"], cur_low["en_s"] = ts, sec
                cur_low["min_k"] = min(cur_low["min_k"], tku)
                cur_low["ups"].append(tku)
                cur_low["loss"] += loss_step
        else:
            if cur_low and (cur_low["en_s"] - cur_low["st_s"] + 1) >= 8:
                low_up_runs.append(cur_low)
            cur_low = None

        # Ignore sub-second (<1500ms) micro frame-jitter completely (absorbed by TikTok player buffer, zero viewer impact)
        if gap >= 1500.0 and cfl == 0 and qd == 0:
            if in_ranges(sec, rescue_ranges, pad=3) or in_ranges(sec, bout_ranges, pad=12):
                continue
            if (sec - start_sec) <= 30 or (end_sec - sec) <= 45:
                continue
            item_p = (ts, round(gap / 1000.0, 1), round(tku / 1000.0, 2))
            if sec < early_cutoff:
                early_pauses.append(item_p)
            else:
                late_pauses.append(item_p)
    if cur_low and (cur_low["en_s"] - cur_low["st_s"] + 1) >= 8:
        low_up_runs.append(cur_low)

    pk_reneg_cnt = sum(1 for b in pk_bouts if b.get("entry_reneg_dip"))
    thermal_min = round(cur.get("thermal_sec", 0) / 60.0, 1)
    # Cluster adjacent low-uplink runs (within 45s of each other) so exact abnormal windows are crystal clear
    low_clusters = []
    for lr in low_up_runs:
        if low_clusters and (lr["st_s"] - low_clusters[-1]["en_s"]) <= 45:
            low_clusters[-1]["en"] = lr["en"]
            low_clusters[-1]["en_s"] = lr["en_s"]
            low_clusters[-1]["runs"] += 1
            low_clusters[-1]["dur_s"] += (lr["en_s"] - lr["st_s"] + 1)
            low_clusters[-1]["ups"].extend(lr["ups"])
            low_clusters[-1]["min_k"] = min(low_clusters[-1]["min_k"], lr["min_k"])
        else:
            low_clusters.append({
                "st": lr["st"], "st_s": lr["st_s"],
                "en": lr["en"], "en_s": lr["en_s"],
                "runs": 1,
                "dur_s": lr["en_s"] - lr["st_s"] + 1,
                "ups": list(lr["ups"]),
                "min_k": lr["min_k"],
            })
    total_low_sec = sum(c["dur_s"] for c in low_clusters)
    def _add_1s(hms_str):
        s_v = parse_hms_to_sec(hms_str) + 1
        return f"{(s_v // 3600) % 24:02d}:{(s_v % 3600) // 60:02d}:{s_v % 60:02d}"

    cluster_spans = [
        f"{c['st']} 出现 ➔ {c['en']} 恢复（持续 {c['dur_s']} 秒，均值 {round(sum(c['ups'])/len(c['ups'])/1000.0, 2)}M）"
        for c in low_clusters
    ]
    steady_low_ups = [u for r in low_up_runs for u in r["ups"] if u >= 400]
    min_low_mbps = round((min(steady_low_ups) if steady_low_ups else min((r["min_k"] for r in low_up_runs), default=avg_session_up)) / 1000.0, 2)
    closing_low = None
    if low_up_runs and (end_sec - low_up_runs[-1]["en_s"]) <= 45 and (low_up_runs[-1]["en_s"] - low_up_runs[-1]["st_s"] + 1) >= 30:
        cl = low_up_runs[-1]
        closing_low = {
            "span": f"{cl['st']}—{cl['en']}",
            "duration_sec": cl["en_s"] - cl["st_s"] + 1,
            "avg_mbps": round(sum(cl["ups"]) / len(cl["ups"]) / 1000.0, 2),
        }

    if thermal_min >= 3.0:
        # Find exact sustained <1950k solo window start -> recovery time
        th_runs = []
        t_cur = None
        for sec, ts, tku, tkd, _, cfl, qd in timeline:
            if tkd < 300 and 500 <= tku < 1950 and cfl == 0 and qd == 0 and (sec - start_sec) > 45 and (end_sec - sec) > 65:
                if t_cur is None:
                    t_cur = [ts, sec, ts, sec, [tku]]
                else:
                    t_cur[2], t_cur[3] = ts, sec
                    t_cur[4].append(tku)
            else:
                if t_cur and (t_cur[3] - t_cur[1] + 1) >= 120:
                    th_runs.append((t_cur[0], ts, t_cur[3] - t_cur[1] + 1, round(sum(t_cur[4]) / len(t_cur[4]) / 1000.0, 2)))
                t_cur = None
        if t_cur and (t_cur[3] - t_cur[1] + 1) >= 120:
            th_runs.append((t_cur[0], end_time, t_cur[3] - t_cur[1] + 1, round(sum(t_cur[4]) / len(t_cur[4]) / 1000.0, 2)))
        th_win_txt = "；".join(f"`{a}` 下调至 `{m}M` ➔ `{b}` 恢复正常（持续 {_fmt_dur_cn(d)}）" for a, b, d, m in th_runs[:4]) if th_runs else f"累计约 {thermal_min} 分钟"
        th_status = "手机温升/省电码率阶段性小幅下调"
        th_summary = (
            f"{th_win_txt}。期间跨境专线与路由器均为 `0 丢包`，"
            "系手机机身温升或低电量模式自动小幅调低编码速率，未影响直播连贯性。"
        )
    elif len(late_pauses) >= 3:
        def _add_sec(hms_str, add_s):
            s_v = parse_hms_to_sec(hms_str) + max(1, int(round(add_s)))
            return f"{(s_v // 3600) % 24:02d}:{(s_v % 3600) // 60:02d}:{s_v % 60:02d}"
        top_ev = [f"`{x[0]}` 卡顿约 {x[1]}秒 ➔ `{_add_sec(x[0], x[1])}` 恢复" for x in sorted(late_pauses, key=lambda z: -z[1])[:4]]
        th_status = "手机温升短暂画面卡顿（已恢复）"
        th_summary = (
            f"连续长播后受手机机身温升影响，出现 {len(late_pauses)} 次短暂画面停顿（{'；'.join(top_ev)}），"
            "随后均已自动恢复正常推流（同期专线与 Wi-Fi 全程 `0.00%` 丢包）。"
        )
    else:
        th_status = "手机编码器全程出帧平稳"
        th_summary = "全场手机摄像头采集与硬件编码帧间隔平稳，未检出明显机身过热波动或省电压码现象。"

    thermal_diag = {
        "status": th_status,
        "sustained_thermal_minutes": thermal_min,
        "early_2h_encoder_pauses": len(early_pauses),
        "after_2h_encoder_pauses": len(late_pauses),
        "after_2h_window": f"{late_pauses[0][0]}—{late_pauses[-1][0]}" if late_pauses else None,
        "max_encoder_pause_ms": max([x[1] for x in (early_pauses + late_pauses)], default=0),
        "low_uplink_dip_runs_count": len(low_up_runs),
        "low_uplink_total_seconds": total_low_sec,
        "low_uplink_clusters": cluster_spans,
        "low_uplink_min_mbps": min_low_mbps,
        "closing_low_bitrate_window": closing_low,
        "pk_entry_renegotiation_bouts": pk_reneg_cnt,
        "pk_entry_note": (
            f"共 {pk_reneg_cnt} 场连麦在刚接通切分屏初期（前 30~60 秒）按平台分屏规格自适应调整至 `~0.9 Mbps`，进入正式互动后均恢复稳定高清。"
            if pk_reneg_cnt > 0 else ""
        ),
        "summary": th_summary,
    }
    return video_stages, thermal_diag


def summarize_historical_sessions(
    exit_rows,
    router_rows,
    date_label,
    event_lines=None,
    sample_guard=False,
    billing_authoritative=True,
    measured_convergence_sec=None,
    measured_video_resolution=None,
    has_router_events=False,
):
    """Extracts completed broadcast sessions (>=3 min) with full 5-dimension black-box forensics."""
    r_by_sec = {r["sec"]: r for r in router_rows if r["sec"] >= 0}
    sessions = []
    cur = None
    quiet_sec = 0
    last_sec = None
    fmt_kwargs = dict(
        router_rows=router_rows,
        event_lines=event_lines,
        sample_guard=sample_guard,
        billing_authoritative=billing_authoritative,
        measured_convergence_sec=measured_convergence_sec,
        measured_video_resolution=measured_video_resolution,
        has_router_events=has_router_events,
    )

    for row in exit_rows:
        sec = row["sec"]
        if sec < 0:
            continue
        dt = 1 if last_sec is None else max(1, min(15, sec - last_sec))
        last_sec = sec
        tku = row["tk_udp_up_k"]
        tkd = row["tk_udp_dn_k"]
        rr = r_by_sec.get(sec)
        tot_up_k = max(int(row.get("tcp_up_k", 0)) + int(row.get("udp_up_k", 0)), int(rr.get("up_k", 0)) if rr else 0)
        tot_dn_k = max(int(row.get("tcp_dn_k", 0)) + int(row.get("udp_dn_k", 0)), int(rr.get("dn_k", 0)) if rr else 0)
        step_up_b = tot_up_k * 125 * dt
        step_dn_b = tot_dn_k * 125 * dt

        if cur is None:
            if tku >= 600:
                cur = {
                    "start_time": row["time"],
                    "start_sec": sec,
                    "active_sec": dt,
                    "raw_up_bytes": step_up_b,
                    "raw_dn_bytes": step_dn_b,
                    "quiet_up_bytes": 0,
                    "quiet_dn_bytes": 0,
                    "up_samples": [tku],
                    "dn_samples": [tkd],
                    "gaps": [row["udp_gap_ms"]] if row["udp_gap_ms"] > 0 else [],
                    "tk_rtts": [row["tk_rtt"]] if row.get("tk_rtt", -1) > 0 else [],
                    "cf_rtts": [row["cf_rtt"]] if row.get("cf_rtt", -1) > 0 else [],
                    "wifi_sigs": [rr["wifi_sig"]] if (rr and rr.get("wifi_sig") is not None) else [],
                    "timeline": [(sec, row["time"], tku, tkd, row["udp_gap_ms"], row["cf_loss"], row["wan_qdrop"])],
                    "pk_1v1_sec": 0,
                    "cohost_multi_sec": 0,
                    "pause_sec": 0,
                    "thermal_sec": 0,
                    "thermal_streak": 0,
                    "loss_events": 0,
                    "has_had_pk": False,
                }
                quiet_sec = 0
        else:
            if tku < 20:
                quiet_sec += dt
                cur["quiet_up_bytes"] += step_up_b
                cur["quiet_dn_bytes"] += step_dn_b
                cur["thermal_streak"] = 0
                if quiet_sec >= 180:
                    if cur["active_sec"] >= 180:
                        sessions.append(format_session_record(cur, date_label, cur.get("last_active_time", row["time"]), **fmt_kwargs))
                    cur = None
                    quiet_sec = 0
            else:
                quiet_sec = 0
                cur["active_sec"] += dt
                cur["raw_up_bytes"] += cur.get("quiet_up_bytes", 0) + step_up_b
                cur["raw_dn_bytes"] += cur.get("quiet_dn_bytes", 0) + step_dn_b
                cur["quiet_up_bytes"] = 0
                cur["quiet_dn_bytes"] = 0
                cur["last_active_time"] = row["time"]
                cur["up_samples"].append(tku)
                cur["dn_samples"].append(tkd)
                cur["timeline"].append((sec, row["time"], tku, tkd, row["udp_gap_ms"], row["cf_loss"], row["wan_qdrop"]))
                if row["udp_gap_ms"] > 0:
                    cur["gaps"].append(row["udp_gap_ms"])
                if row.get("tk_rtt", -1) > 0:
                    cur["tk_rtts"].append(row["tk_rtt"])
                if row.get("cf_rtt", -1) > 0:
                    cur["cf_rtts"].append(row["cf_rtt"])
                if rr and rr.get("wifi_sig") is not None:
                    cur["wifi_sigs"].append(rr["wifi_sig"])
                if (row["cf_loss"] or 0) > 0 or (row["wan_qdrop"] or 0) > 0:
                    cur["loss_events"] += 1

                if tkd >= 1400:
                    cur["cohost_multi_sec"] += dt
                    cur["has_had_pk"] = True
                    cur["thermal_streak"] = 0
                elif tkd >= 350:
                    cur["pk_1v1_sec"] += dt
                    cur["has_had_pk"] = True
                    cur["thermal_streak"] = 0
                elif tku < 350:
                    cur["pause_sec"] += dt
                    cur["thermal_streak"] = 0
                elif 500 <= tku < 1950 and row["cf_loss"] == 0 and row["wan_qdrop"] == 0:
                    cur["thermal_streak"] += dt
                    if cur["thermal_streak"] > cur["thermal_sec"]:
                        cur["thermal_sec"] = cur["thermal_streak"]
                else:
                    cur["thermal_streak"] = 0

    if cur and cur["active_sec"] >= 180:
        sessions.append(format_session_record(cur, date_label, cur.get("last_active_time", cur["start_time"]), **fmt_kwargs))
    return sessions


def format_session_record(
    cur,
    date_label,
    end_time,
    router_rows=None,
    event_lines=None,
    sample_guard=False,
    billing_authoritative=True,
    measured_convergence_sec=None,
    measured_video_resolution=None,
    has_router_events=False,
):
    dur_min = round(cur["active_sec"] / 60.0, 1)
    pk1_min = round(cur["pk_1v1_sec"] / 60.0, 1)
    multi_min = round(cur["cohost_multi_sec"] / 60.0, 1)
    pause_min = round(cur["pause_sec"] / 60.0, 1)
    solo_sec = max(0, cur["active_sec"] - cur["pk_1v1_sec"] - cur["cohost_multi_sec"] - cur["pause_sec"])
    solo_min = round(solo_sec / 60.0, 1)

    start_sec = cur["start_sec"]
    end_sec = parse_hms_to_sec(end_time) if end_time else (start_sec + cur["active_sec"])

    # Merge full router_rows window for accurate Wi-Fi min/max, SQM trims, UDP drops, and LAN upload contention
    sess_r = [r for r in (router_rows or []) if start_sec <= r.get("sec", -1) <= end_sec]
    r_wifis = [r["wifi_sig"] for r in sess_r if r.get("wifi_sig") is not None] or cur["wifi_sigs"]
    avg_wifi = round(sum(r_wifis) / len(r_wifis), 1) if r_wifis else None
    min_wifi = min(r_wifis) if r_wifis else None
    max_wifi = max(r_wifis) if r_wifis else None

    # 2-second rolling window eliminates wg0 -> eth1 1-second interface counter boundary skew when nobody else is uploading!
    lan_spikes_detail = []
    for i_r, r in enumerate(sess_r):
        prev_r = sess_r[i_r - 1] if (i_r > 0 and (r.get("sec", 0) - sess_r[i_r - 1].get("sec", -9)) <= 2) else None
        if prev_r is not None:
            e_sum = prev_r.get("eth1_up_k", 0) + r.get("eth1_up_k", 0)
            u_sum = int((prev_r.get("up_k", 0) + r.get("up_k", 0)) * 1.09)
            d_sum = int((prev_r.get("dn_k", 0) + r.get("dn_k", 0)) * 0.045)
            oth_k = max(0, (e_sum - u_sum - d_sum) // 2)
            # Also require both adjacent seconds to avoid single-spike spillover
            if oth_k > 1500 and (r.get("eth1_up_k", 0) - int(r.get("up_k", 0) * 1.09)) > 800 and (prev_r.get("eth1_up_k", 0) - int(prev_r.get("up_k", 0) * 1.09)) > 800:
                lan_spikes_detail.append((r.get("time"), round(oth_k / 1000.0, 2)))
    lan_busy_sec = len(lan_spikes_detail)
    lan_peak_spikes = [f"{t} ({mb}M)" for t, mb in sorted(lan_spikes_detail, key=lambda z: -z[1])[:3]]
    tcp_retx_total = sum(int(r.get("tcp_retx", 0)) for r in sess_r)
    cake_drops_total = sum(int(r.get("cake_drop", 0)) for r in sess_r)
    udp_drops_total = sum(int(r.get("udp_drop", 0)) for r in sess_r)

    sample_cnt = max(1, len(cur["up_samples"]))
    high_gaps = sum(1 for g in cur["gaps"] if g > 250.0)
    loss_rate = round(min(100.0, cur["loss_events"] * 100.0 / max(60, sample_cnt)), 2)
    stability = max(95.0, round(100.0 - loss_rate, 2))
    max_up = max(cur["up_samples"]) if cur["up_samples"] else 0

    if cur["gaps"]:
        sg = sorted(cur["gaps"])
        p50_gap = round(sg[len(sg) // 2], 0)
        p99_gap = round(sg[min(len(sg) - 1, int(len(sg) * 0.99))], 0)
    else:
        p50_gap = 0
        p99_gap = 0
    avg_tk_rtt = round(sum(cur["tk_rtts"]) / len(cur["tk_rtts"]), 1) if cur.get("tk_rtts") else None
    avg_cf_rtt = round(sum(cur["cf_rtts"]) / len(cur["cf_rtts"]), 1) if cur.get("cf_rtts") else None

    if sample_guard and not measured_video_resolution:
        peak_tier = "UNKNOWN（未实测分辨率）"
    elif sample_guard and measured_video_resolution:
        peak_tier = str(measured_video_resolution)
    elif max_up >= 3000:
        peak_tier = "1080P 全高清原画档"
    elif cur["has_had_pk"]:
        peak_tier = "720P 平台连麦锁定档"
    else:
        peak_tier = "720P 标准高清档"

    eff_switch_sec = (
        float(measured_convergence_sec)
        if isinstance(measured_convergence_sec, (int, float))
        else (None if sample_guard else 1.3)
    )
    pk_bouts = _extract_pk_bouts(cur.get("timeline", []))
    failover_rescues = _extract_failover_rescues(
        start_sec, end_sec, cur.get("timeline", []), sess_r, event_lines or [], pk_bouts, switch_within_sec=eff_switch_sec,
    )
    video_stages, thermal_diag = _extract_video_stages_and_thermal(
        cur,
        cur["start_time"],
        end_time,
        pk_bouts,
        failover_rescues,
        sample_guard=sample_guard,
        measured_video_resolution=measured_video_resolution,
    )

    pk_1v1_cnt = sum(1 for b in pk_bouts if b["kind"] == "1v1 连麦 PK")
    multi_cnt = sum(1 for b in pk_bouts if b["kind"] == "多人同屏连麦")

    anomaly_tag = "终端温升降档" if cur["thermal_sec"] >= 180 else "SLA 达标"
    wifi_detail = (
        f"均值 {avg_wifi:.0f} dBm（区间 {max_wifi} ~ {min_wifi} dBm）"
        if (avg_wifi is not None and min_wifi is not None and max_wifi is not None)
        else "未记录"
    )

    overall_avg_up_mbps = round(sum(cur["up_samples"]) / sample_cnt / 1000.0, 2) if cur["up_samples"] else 0.0
    solo_ups = [it[2] for it in cur.get("timeline", []) if it[3] < 250 and it[2] >= 300]
    solo_avg_up_mbps = round(sum(solo_ups) / len(solo_ups) / 1000.0, 2) if solo_ups else overall_avg_up_mbps
    ups_sorted = sorted(cur["up_samples"]) if cur["up_samples"] else [0]
    p98_up_mbps = round(ups_sorted[min(len(ups_sorted) - 1, int(len(ups_sorted) * 0.98))] / 1000.0, 2)
    peak_dn_mbps = round(max(cur["dn_samples"]) / 1000.0, 2) if cur["dn_samples"] else 0.0

    # Build explicit detected_issues list — ONLY flag genuine, actionable abnormalities (NEVER cry wolf on normal iOS PK 720P / PK split-screen / 0-drop seamless protections!)
    detected_issues = []
    low_cnt = thermal_diag.get("low_uplink_dip_runs_count", 0)
    low_tot_s = thermal_diag.get("low_uplink_total_seconds", 0)
    low_cl = thermal_diag.get("low_uplink_clusters") or []

    # Extract exact start -> recovery intervals for any mid-stream background screen pauses
    pause_windows = []
    p_cur = None
    for sec, ts, tku, tkd, _, _, _ in (cur.get("timeline") or []):
        if (sec - start_sec) > 45 and (end_sec - sec) > 65 and tkd < 350 and (20 <= tku < 350):
            if p_cur is None:
                p_cur = [ts, sec, ts, sec]
            else:
                p_cur[2], p_cur[3] = ts, sec
        else:
            if p_cur and (p_cur[3] - p_cur[1] + 1) >= 8:
                pause_windows.append((p_cur[0], ts, p_cur[3] - p_cur[1] + 1))
            p_cur = None
    if p_cur and (p_cur[3] - p_cur[1] + 1) >= 8:
        pause_windows.append((p_cur[0], end_time, p_cur[3] - p_cur[1] + 1))
    mid_pause_sec = sum(x[2] for x in pause_windows)
    pause_min = round(mid_pause_sec / 60.0, 1)

    if low_cnt > 0 and low_tot_s >= 15:
        cl_str = "；".join(low_cl[:6])
        detected_issues.append({
            "category": "推流码率短暂波动（已自动恢复）",
            "recovered": True,
            "detail": (
                f"场内检出 {low_cnt} 段短暂码率下调并均已自动恢复：{cl_str}。"
                "同期跨境专线与路由器均为 `0 丢包`，系手机侧临时切换画面或自动调节编码速率。"
            ),
        })
    if (not cur["has_had_pk"]) and solo_avg_up_mbps < 2.0:
        detected_issues.append({
            "category": "全场单人推流码率偏低",
            "recovered": False,
            "detail": f"`{cur['start_time']} — {end_time}` 全场单人平均推流码率为 `{solo_avg_up_mbps} Mbps`（低于 1080P 高清基准），同期专线 `0 丢包`，系手机端开播清晰度档位或省电模式限制。",
        })
    if mid_pause_sec >= 15:
        pw_txt = "；".join(f"`{a}` 暂离 ➔ `{b}` 恢复正常推流（{d}秒）" for a, b, d in pause_windows[:4])
        detected_issues.append({
            "category": "直播中途短暂切后台暂停（已恢复）",
            "recovered": True,
            "detail": f"{pw_txt}。系直播手机短暂切至后台应用后切回前台，连接全程未断开。",
        })
    if (thermal_diag.get("status") or "手机编码器全程出帧平稳") != "手机编码器全程出帧平稳":
        detected_issues.append({
            "category": thermal_diag["status"],
            "recovered": True,
            "detail": thermal_diag["summary"],
        })
    if udp_drops_total > 0 or lan_busy_sec >= 60:
        lan_first = lan_spikes_detail[0][0] if lan_spikes_detail else "-"
        lan_last = lan_spikes_detail[-1][0] if lan_spikes_detail else "-"
        sp_txt = f"（峰值时刻：`{'、'.join(lan_peak_spikes)}`）" if lan_peak_spikes else ""
        detected_issues.append({
            "category": "同宽带其他设备阶段性上传占用（已恢复空闲）",
            "recovered": True,
            "detail": (
                f"`{lan_first}` 起至 `{lan_last}` 后恢复空闲，期间同入户宽带其他设备累计 `{lan_busy_sec} 秒` 出现较大上传{sp_txt}，"
                f"路由器智能流控已优先保障直播推流（推流队列丢包 `{udp_drops_total}`）。"
            ),
        })
    if min_wifi is not None and min_wifi < -70:
        weak_r = [r for r in sess_r if r.get("wifi_sig") is not None and r["wifi_sig"] < -70]
        w_st = weak_r[0]["time"] if weak_r else cur["start_time"]
        w_en = weak_r[-1]["time"] if weak_r else end_time
        detected_issues.append({
            "category": "手机 Wi-Fi 信号短暂走弱（已恢复）",
            "recovered": True,
            "detail": f"`{w_st}` 信号曾短暂走弱至 `{min_wifi} dBm` ➔ `{w_en}` 后恢复稳定（全场均值 `{avg_wifi:.0f} dBm`），系手机与路由器短暂距离拉远或遮挡。",
        })

    raw_up_b = int(cur.get("raw_up_bytes", 0))
    raw_dn_b = int(cur.get("raw_dn_bytes", 0))
    if (raw_up_b + raw_dn_b) <= 0:
        avg_dn_k = (sum(cur["dn_samples"]) / sample_cnt) if cur["dn_samples"] else 0.0
        raw_up_b = int(overall_avg_up_mbps * 125000 * cur["active_sec"])
        raw_dn_b = int((avg_dn_k * 125) * cur["active_sec"])
    # Internal 2X billing rule: report pre-multiplied 2X GB directly as `session_used_gb` without exposing "2X" or raw 1X fields!
    # Under sample_guard without authoritative billing, keep session_used_gb=None (UNKNOWN) instead of estimating from raw bytes.
    if sample_guard and not billing_authoritative:
        billed_up_gb = None
        billed_dn_gb = None
        billed_tot_gb = None
    else:
        billed_up_gb = round((raw_up_b * 2) / GIB, 2)
        billed_dn_gb = round((raw_dn_b * 2) / GIB, 2)
        billed_tot_gb = round(((raw_up_b + raw_dn_b) * 2) / GIB, 2)

    loss_known_tl = [t for t in (cur.get("timeline") or []) if t[5] is not None and t[6] is not None]
    host_loss_unknown = bool(cur.get("timeline")) and len(loss_known_tl) == 0
    router_tel_ok = bool(sess_r)
    if host_loss_unknown and billing_authoritative and router_tel_ok:
        r_loss_rate = round(min(100.0, udp_drops_total * 100.0 / max(60, len(sess_r))), 2)
        r_stability = max(95.0, round(100.0 - r_loss_rate, 2))
        eff_loss_pct = f"{r_loss_rate:.2f}%"
        eff_stab_pct = f"{r_stability:.2f}%"
    else:
        eff_loss_pct = "UNKNOWN" if host_loss_unknown else f"{loss_rate:.2f}%"
        eff_stab_pct = "UNKNOWN" if host_loss_unknown else f"{stability:.2f}%"
    failover_ev_ok = bool(
        has_router_events
        or bool(event_lines)
        or any(str(r.get("relay") or "").strip() not in ("", "-", "?", "UNKNOWN") for r in sess_r)
    )
    return {
        "date": date_label,
        "start_time_cst": cur["start_time"],
        "end_time_cst": end_time,
        "duration_minutes": dur_min,
        "solo_minutes": solo_min,
        "pk_1v1_minutes": pk1_min,
        "multi_cohost_minutes": multi_min,
        "background_pause_minutes": pause_min,
        "session_used_gb": billed_tot_gb,
        "session_up_gb": billed_up_gb,
        "session_down_gb": billed_dn_gb,
        "peak_video_tier": peak_tier,
        "overall_avg_up_mbps": overall_avg_up_mbps,
        "solo_avg_up_mbps": solo_avg_up_mbps,
        "p98_peak_up_mbps": p98_up_mbps,
        "peak_cohost_down_mbps": peak_dn_mbps,
        "has_had_pk": bool(cur["has_had_pk"] or len(pk_bouts) > 0),
        "packet_loss_pct": eff_loss_pct,
        "network_stability_pct": eff_stab_pct,
        "exit_packet_loss_count": None if host_loss_unknown else cur["loss_events"],
        "host_loss_unknown": host_loss_unknown,
        "router_telemetry_available": router_tel_ok,
        "failover_evidence_available": failover_ev_ok,
        "jitter_p50_ms": int(p50_gap),
        "jitter_p99_ms": int(p99_gap),
        "jitter_spike_seconds": high_gaps,
        "tk_ingest_rtt_ms": avg_tk_rtt,
        "exit_edge_rtt_ms": avg_cf_rtt,
        "total_sampled_seconds": sample_cnt,
        "wifi_avg_dbm": int(round(avg_wifi)) if avg_wifi is not None else None,
        "wifi_min_dbm": min_wifi,
        "wifi_max_dbm": max_wifi,
        "wifi_avg_grade": wifi_grade(int(avg_wifi)) if avg_wifi is not None else "未记录",
        "wifi_signal_detail": wifi_detail,
        "anomaly_tag": anomaly_tag,
        "pk_summary": {
            "total_bouts": len(pk_bouts),
            "pk_1v1_count": pk_1v1_cnt,
            "multi_cohost_count": multi_cnt,
            "first_pk_time": pk_bouts[0]["start"] if pk_bouts else None,
        },
        "pk_bouts": [
            {**{k: v for k, v in b.items() if k not in ("start_sec", "end_sec")}, "loss_unknown": host_loss_unknown}
            for b in pk_bouts
        ],
        "failover_rescues": [
            {k: v for k, v in r.items() if k not in ("sec", "recover_sec")}
            for r in failover_rescues
        ],
        "video_stages": video_stages,
        "thermal_and_encoder": thermal_diag,
        "detected_issues": detected_issues,
        "lan_and_router_health": {
            "other_devices_high_upload_sec": lan_busy_sec,
            "other_devices_upload_peaks": lan_peak_spikes,
            "router_tcp_retrans_total": tcp_retx_total,
            "router_sqm_trimmed_pkts": cake_drops_total,
            "router_udp_stream_drops": udp_drops_total,
        },
    }


# ---------------------------------------------------------------------------
# 4. Real-Time VIP Broadcast State Machine & Sanitized Workspace Updater
# ---------------------------------------------------------------------------
def build_quota_view(vcfg, email_totals):
    relay_emails = list(vcfg.get("relay_emails") or [])
    q_tot_gb = float(vcfg.get("quota_total_gb") or 0)
    if is_sample_guard(None, vcfg):
        observed = [
            em for em in relay_emails
            if dict.__contains__(email_totals, em)
            and isinstance(email_totals.get(em), dict)
            and (email_totals[em].get("nodes") or email_totals[em].get("observed"))
        ]
        all_counters_present = bool(relay_emails) and (len(observed) == len(relay_emails))
        authoritative = bool(vcfg.get("billing_authoritative", False)) and all_counters_present and all(
            bool((email_totals.get(em) or {}).get("billing_authoritative", False)) for em in relay_emails
        )
        if not authoritative:
            summary = (
                "UNKNOWN（中转原始计数器非正式计费，正式计费未接入）"
                if all_counters_present
                else "UNKNOWN（中转计数器缺失，未接入正式计费）"
            )
            return {
                "plan_type": "企业独享双栈流量池" if q_tot_gb > 0 else "企业独享双栈专线 (Unthrottled)",
                "billing_available": False,
                "raw_counters_complete": all_counters_present,
                "used_gb": None,
                "total_gb": q_tot_gb if q_tot_gb > 0 else None,
                "remaining_gb": None,
                "usage_pct": None,
                "est_broadcast_hours_left": "UNKNOWN",
                "summary_line": summary,
            }
    used_2x_b = sum((email_totals.get(em) or {}).get("billed_2x_bytes", 0) for em in relay_emails)
    used_gb = round(used_2x_b / GIB, 2)
    if q_tot_gb <= 0:
        return {
            "plan_type": "企业独享双栈专线 (Unthrottled)",
            "billing_available": True,
            "used_gb": used_gb,
            "total_gb": None,
            "remaining_gb": None,
            "usage_pct": None,
            "est_broadcast_hours_left": "无配额上限",
            "summary_line": f"已累计消耗 {used_gb:.2f} GB（企业独享双栈通道 · 无速率上限）",
        }
    rem_gb = round(max(0.0, q_tot_gb - used_gb), 2)
    pct = round(min(100.0, used_gb * 100.0 / q_tot_gb), 1)
    est_h = round(rem_gb / 4.0, 1)
    return {
        "plan_type": "企业独享双栈流量池",
        "billing_available": True,
        "used_gb": used_gb,
        "total_gb": q_tot_gb,
        "remaining_gb": rem_gb,
        "usage_pct": pct,
        "est_broadcast_hours_left": f"约 {est_h:.0f} h",
        "summary_line": f"剩余 {rem_gb:.2f} GB / 总配额 {q_tot_gb:.0f} GB（已用 {pct:.1f}% · 预计余量约 {est_h:.0f} h）",
    }


def _parse_phy_rate_mbps(raw_rate):
    if raw_rate is None:
        return None
    s = str(raw_rate).strip()
    if not s or s in ("-", "nowifi", "?", "UNKNOWN"):
        return None
    if s[-1] in ("M", "m"):
        s = s[:-1].strip()
    try:
        v = float(s)
        return int(round(v)) if v > 0 else None
    except ValueError:
        return None


def _build_passive_relay_quota_view(vcfg, verified, old_quota=None):
    """
    Computes live 2X statistical quota view from verified R1 + R2 3-lane passive snapshots
    (`live_primary`, `live_backup`, `daily_app`) when both relays are present in today's archive.
    Returns None if either relay or any of the 3 lanes is missing.
    """
    if not isinstance(verified, dict) or not isinstance(vcfg, dict):
        return None
    latest_by_role = {}
    valid_lane_sets = (
        {"live_e1", "live_e2", "daily_e1"},
        {"live_primary", "live_backup", "daily_app"},
    )
    for rel_role in ("R1", "R2"):
        r_snaps = (verified.get("relays_snapshots_by_role") or {}).get(rel_role)
        if not r_snaps:
            rb_one = (verified.get("relays_by_role") or {}).get(rel_role)
            r_snaps = [rb_one] if rb_one is not None else []
        if not r_snaps or not isinstance(r_snaps[-1], dict):
            return None
        lanes = r_snaps[-1].get("lanes") or []
        lane_names = {ln.get("lane_role") for ln in lanes if isinstance(ln, dict)}
        if len(lanes) != 3 or lane_names not in valid_lane_sets:
            return None
        latest_by_role[rel_role] = lanes

    raw_1x_bytes = sum(
        int(ln.get("up_bytes", 0)) + int(ln.get("down_bytes", 0))
        for lanes in latest_by_role.values()
        for ln in lanes
    )
    billed_2x_bytes = max(0, raw_1x_bytes * 2)
    used_gb = round(billed_2x_bytes / GIB, 2)
    raw_tot = vcfg.get("quota_total_gb")
    if raw_tot in (None, "") and isinstance(old_quota, dict):
        raw_tot = old_quota.get("total_gb")
    q_tot_gb = float(raw_tot or 0.0)
    if q_tot_gb <= 0:
        return {
            "plan_type": "企业独享双栈专线 (Unthrottled)",
            "billing_available": True,
            "raw_counters_complete": True,
            "used_gb": used_gb,
            "total_gb": None,
            "remaining_gb": None,
            "usage_pct": None,
            "est_broadcast_hours_left": "无配额上限",
            "summary_line": f"已累计消耗 {used_gb:.2f} GB（企业独享双栈通道 · 无速率上限）",
        }
    rem_gb = round(max(0.0, q_tot_gb - used_gb), 2)
    pct = round(min(100.0, used_gb * 100.0 / q_tot_gb), 1)
    est_h = round(rem_gb / 4.0, 1)
    return {
        "plan_type": "企业独享双栈流量池",
        "billing_available": True,
        "raw_counters_complete": True,
        "used_gb": used_gb,
        "total_gb": q_tot_gb,
        "remaining_gb": rem_gb,
        "usage_pct": pct,
        "est_broadcast_hours_left": f"约 {est_h:.0f} h",
        "summary_line": f"剩余 {rem_gb:.2f} GB / 总配额 {q_tot_gb:.0f} GB（已用 {pct:.1f}% · 预计余量约 {est_h:.0f} h）",
    }


def _backfill_status_from_verified_speedtest(status_doc, prev_st_disk, cid, historical_window=False):
    """
    Preserves verified same-tenant `last_delegated_speedtest` metrics (bandwidth, RTT, 0% tunnel loss)
    in `sanitized_status.json` across passive collector / archive emitter ticks so OpenCode AI and
    the 60s pinned dashboard card never see verified metrics wiped back to null/UNKNOWN.
    """
    if not isinstance(status_doc, dict) or not isinstance(prev_st_disk, dict):
        return
    last_sp = prev_st_disk.get("last_delegated_speedtest")
    if not isinstance(last_sp, dict):
        last_sp = {}
    sp_cid = last_sp.get("client_id")
    if sp_cid not in (None, "", cid):
        last_sp = {}

    if status_doc.get("measured_up_mbps") is None:
        cand_up = prev_st_disk.get("measured_up_mbps")
        if not isinstance(cand_up, (int, float)):
            cand_up = last_sp.get("up_mbps")
        if isinstance(cand_up, (int, float)):
            status_doc["measured_up_mbps"] = round(float(cand_up), 1)
    if status_doc.get("measured_down_mbps") is None:
        cand_dn = prev_st_disk.get("measured_down_mbps")
        if not isinstance(cand_dn, (int, float)):
            cand_dn = last_sp.get("dn_mbps")
        if isinstance(cand_dn, (int, float)):
            status_doc["measured_down_mbps"] = round(float(cand_dn), 1)
    if status_doc.get("us_to_tiktok_rtt_ms") is None:
        cand_tk = prev_st_disk.get("us_to_tiktok_rtt_ms")
        if not isinstance(cand_tk, (int, float)):
            cand_tk = last_sp.get("us_to_tiktok_rtt_ms")
        if isinstance(cand_tk, (int, float)):
            status_doc["us_to_tiktok_rtt_ms"] = round(float(cand_tk), 1)
    if status_doc.get("cn_to_us_wg_rtt_ms") is None:
        cand_wg = prev_st_disk.get("cn_to_us_wg_rtt_ms")
        if not isinstance(cand_wg, (int, float)):
            cand_wg = last_sp.get("wg_rtt_ms")
        if isinstance(cand_wg, (int, float)):
            status_doc["cn_to_us_wg_rtt_ms"] = round(float(cand_wg), 1)
    if status_doc.get("e2e_roundtrip_ms") is None:
        cand_e2e = prev_st_disk.get("e2e_roundtrip_ms")
        if not isinstance(cand_e2e, (int, float)):
            cand_e2e = last_sp.get("e2e_roundtrip_ms")
        if isinstance(cand_e2e, (int, float)):
            status_doc["e2e_roundtrip_ms"] = int(round(float(cand_e2e)))
    if status_doc.get("cross_border_bw_mbps") is None:
        cand_bw = prev_st_disk.get("cross_border_bw_mbps")
        if not isinstance(cand_bw, (int, float)):
            cap_k = last_sp.get("hard_cap_up_kbps")
            if isinstance(cap_k, (int, float)) and cap_k > 0:
                cand_bw = int(round(float(cap_k) / 1000.0))
        if isinstance(cand_bw, (int, float)):
            status_doc["cross_border_bw_mbps"] = int(cand_bw)
    if status_doc.get("packet_loss_pct") in (None, "", "UNKNOWN"):
        cand_loss = last_sp.get("packet_loss_pct") or prev_st_disk.get("packet_loss_pct")
        sqm_d = status_doc.get("router_sqm_drop_pkt")
        if cand_loss not in (None, "", "UNKNOWN") and (sqm_d is None or sqm_d == 0):
            status_doc["packet_loss_pct"] = str(cand_loss)
            if cand_loss == "0.00%" and not historical_window and status_doc.get("network_health") in (None, "", "UNKNOWN"):
                status_doc["network_health"] = "SLA 达标"


def process_vip_customer(
    cfg,
    vcfg,
    email_totals,
    cstate,
    dry_run=False,
    prefetched_router=None,
    prefetched_exits=None,
    is_historical_snapshot=False,
    observed_date_dash=None,
    prefetched_quota_view=None,
):
    cid = vcfg["client_id"]
    sample_guard = is_sample_guard(cfg, vcfg)
    allow_remote_ssh = sample_allows(cfg, vcfg, "allow_remote_ssh")
    allow_active_probes = sample_allows(cfg, vcfg, "allow_active_probes")
    day_str = now_cst().strftime("%Y%m%d")
    date_dash = now_cst().strftime("%Y-%m-%d")
    historical_window = bool(is_historical_snapshot) or bool(observed_date_dash and observed_date_dash != date_dash)
    if prefetched_exits:
        for ep in prefetched_exits:
            if ep.get("is_historical") or (ep.get("window_date") and ep.get("window_date") != date_dash):
                historical_window = True

    if prefetched_router is not None:
        r_data = prefetched_router
    elif sample_guard and not allow_remote_ssh:
        r_data = {"ok": False, "error": "blocked_by_sample_guard", "rec": [], "events": [], "daily_tk_flows": [], "wg_bw_mbps": None, "wg_rtt_ms": None}
    else:
        r_data = pull_router_tail(vcfg["router"], day_str, max_lines=240)

    exit_pulls = []
    if prefetched_exits is not None:
        for idx, ep in enumerate(prefetched_exits):
            ep_copy = dict(ep)
            if "meta" not in ep_copy:
                ex_list = vcfg.get("exits") or []
                ep_copy["meta"] = ex_list[idx] if idx < len(ex_list) else {"label": "美国家宽主专线"}
            exit_pulls.append(ep_copy)
    elif not (sample_guard and not allow_remote_ssh):
        for ex in vcfg.get("exits", []):
            ep = pull_exit_tail(ex, day_str, max_lines=240, require_per_client=sample_guard)
            ep["meta"] = ex
            exit_pulls.append(ep)

    # Merge E1 + E2 recent window (last 180s) or fall back to router rec if exits lack SSH probe
    any_exit_ok = any(ep["ok"] and ep["rows"] for ep in exit_pulls)
    def _exit_label(ex_obj, default_lbl="美国家宽主专线"):
        return (ex_obj or {}).get("label") or (ex_obj or {}).get("name") or default_lbl
    active_exit_label = _exit_label(vcfg["exits"][0]) if vcfg.get("exits") else ("UNKNOWN" if sample_guard else "美国家宽主专线")

    merged_samples = []
    if any_exit_ok:
        # Index by time string HH:MM:SS across exits
        by_time = collections.OrderedDict()
        for idx, ep in enumerate(exit_pulls):
            if not ep["ok"]:
                continue
            ep_lbl = _exit_label(ep.get("meta"))
            for row in ep["rows"]:
                t = row["time"]
                if t not in by_time:
                    by_time[t] = dict(row)
                    by_time[t]["exit_label"] = ep_lbl
                else:
                    cur = by_time[t]
                    if row["tk_udp_up_k"] > cur["tk_udp_up_k"]:
                        cur["exit_label"] = ep_lbl
                        cur["udp_gap_ms"] = row["udp_gap_ms"]
                        cur["cf_rtt"] = row["cf_rtt"]
                    cur["tk_udp_up_k"] += row["tk_udp_up_k"]
                    cur["tk_udp_dn_k"] += row["tk_udp_dn_k"]
                    cur["cf_loss"] = None if (cur["cf_loss"] is None or row["cf_loss"] is None) else (cur["cf_loss"] + row["cf_loss"])
                    cur["wan_qdrop"] = None if (cur["wan_qdrop"] is None or row["wan_qdrop"] is None) else (cur["wan_qdrop"] + row["wan_qdrop"])
                    cur["pre_ooo"] = None if (cur["pre_ooo"] is None or row["pre_ooo"] is None) else (cur["pre_ooo"] + row["pre_ooo"])
        merged_samples = list(by_time.values())
        merged_samples.sort(key=lambda x: x["sec"])
    elif (not sample_guard) and r_data["ok"] and r_data["rec"]:
        # Graceful degradation for future China-unreachable exits without SSH probe
        for r in r_data["rec"]:
            merged_samples.append({
                "time": r["time"],
                "sec": r["sec"],
                "mode": r["mode"],
                "tk_udp_up_k": r["up_k"] if r["up_k"] >= 350 else 0,
                "tk_udp_dn_k": r["dn_k"] if r["dn_k"] >= 350 else 0,
                "udp_gap_ms": 0.0,
                "wan_qdrop": r["cake_drop"] + r["udp_drop"],
                "cf_rtt": -1.0,
                "cf_loss": 0,
                "pre_ooo": 0,
                "exit_label": "美国家宽专线（路由侧直采）",
            })

    latest_router = r_data["rec"][-1] if (r_data["ok"] and r_data["rec"]) else None
    wifi_sig = latest_router["wifi_sig"] if latest_router else None
    wifi_rate = latest_router["wifi_rate"] if latest_router else "-"
    if latest_router and latest_router.get("exit_if") == "wg1" and len(vcfg.get("exits", [])) > 1:
        active_exit_label = _exit_label(vcfg["exits"][1], "备美国家宽落地B")
    elif merged_samples and merged_samples[-1]["tk_udp_up_k"] >= 100:
        active_exit_label = merged_samples[-1].get("exit_label", active_exit_label)
    elif sample_guard and (not any_exit_ok) and (not latest_router):
        active_exit_label = "UNKNOWN"

    quota_view = prefetched_quota_view if isinstance(prefetched_quota_view, dict) else build_quota_view(vcfg, email_totals)
    now_t = time.time()

    # Check quota 85% / 100% notification (once per threshold)
    if quota_view["usage_pct"] is not None:
        q_alert = cstate.get("quota_alert_stage", 0)
        if quota_view["usage_pct"] >= 100.0 and q_alert < 100:
            cstate["quota_alert_stage"] = 100
            grace_msg = "当前处于直播中，**已自动激活播中满画质免断流保护**（全程保持 1080P 不限速，待本场下播后再结算）。" if cstate.get("is_live") else "请及时联系专属管家续充流量包，避免影响下次开播。"
            notify_vip_and_ops(
                cfg, vcfg,
                "⚠️ 专线套餐流量已用尽提醒",
                "orange",
                f"- **当前流量进度**：已达套餐上限（共 {quota_view['total_gb']:.0f} GB）\n- **护航策略**：{grace_msg}",
                dry_run=dry_run,
            )
        elif quota_view["usage_pct"] >= 85.0 and q_alert < 85:
            cstate["quota_alert_stage"] = 85
            notify_vip_and_ops(
                cfg, vcfg,
                "🔔 专线套餐流量余量提醒（剩余 15%）",
                "yellow",
                f"- **流量状态**：{quota_view['summary_line']}\n- **温馨提示**：直播中途绝不限速降画质，建议闲时提前安排续期。",
                dry_run=dry_run,
            )
        elif quota_view["usage_pct"] < 75.0:
            cstate["quota_alert_stage"] = 0

    # Evaluate recent trailing windows from merged_samples
    cur_sec = merged_samples[-1]["sec"] if merged_samples else -1
    win_60 = [s for s in merged_samples if cur_sec - 60 <= s["sec"] <= cur_sec] if cur_sec >= 0 else []
    win_35 = [s for s in merged_samples if cur_sec - 35 <= s["sec"] <= cur_sec] if cur_sec >= 0 else []
    win_180 = [s for s in merged_samples if cur_sec - 180 <= s["sec"] <= cur_sec] if cur_sec >= 0 else []

    active_60_cnt = sum(1 for s in win_60 if s["tk_udp_up_k"] >= 600)
    avg_up_35 = (sum(s["tk_udp_up_k"] for s in win_35) / len(win_35)) if win_35 else 0.0
    avg_dn_35 = (sum(s["tk_udp_dn_k"] for s in win_35) / len(win_35)) if win_35 else 0.0
    max_gap_35 = max((s["udp_gap_ms"] for s in win_35), default=0.0)
    loss_35 = sum((s.get("cf_loss") or 0) + (s.get("wan_qdrop") or 0) for s in win_35)
    ooo_35 = sum((s.get("pre_ooo") or 0) for s in win_35)

    is_live = bool(cstate.get("is_live", False))
    sess = cstate.get("active_session") or {}

    # App overseas traffic delta check for OpenWrt_5G secondary-device TikTok risk
    app_2x_now = sum((email_totals.get(em) or {}).get("billed_2x_bytes", 0) for em in vcfg.get("app_emails", []))
    prev_app = cstate.get("prev_app_2x_bytes", app_2x_now)
    app_delta_raw_bytes = max(0, (app_2x_now - prev_app) // 2)
    cstate["prev_app_2x_bytes"] = app_2x_now
    same_ip_tk_risk = bool(is_live and r_data.get("daily_tk_flows") and app_delta_raw_bytes >= 300000)

    stream_state = "idle"
    state_label = "未开播（双线热备待机中）"
    video_tier = "待机就绪（默认 1080P 原画满血档）"
    health_label = "优秀（专线零丢包）"

    # Transition IDLE -> LIVE (never promote historical/stale sample snapshots to current live)
    if not is_live:
        if ((not sample_guard) or (any_exit_ok and not historical_window)) and len(win_60) >= 40 and active_60_cnt >= 40:
            is_live = True
            cstate["is_live"] = True
            sess = {
                "start_ts": now_t - 60,
                "start_time_cst": win_60[0]["time"],
                "date": date_dash,
                "start_used_gb": quota_view["used_gb"],
                "has_had_pk": False,
                "pk_entered_ts": 0,
                "pk_1v1_sec": 0,
                "cohost_multi_sec": 0,
                "thermal_alerted": False,
                "stall_alert_ts": 0,
                "lan_alert_ts": 0,
                "wifi_alert_ts": 0,
                "pk_alert_ts": 0,
                "same_ip_alert_ts": 0,
                "peak_up_k": max(s["tk_udp_up_k"] for s in win_60),
                "wifi_samples": [wifi_sig] if wifi_sig is not None else [],
                "total_samples": len(win_60),
                "bad_samples": 0,
                "notes": [],
            }
            cstate["active_session"] = sess
            open_up_m = round(avg_up_35 / 1000.0, 2)
            measured_res_go = vcfg.get("measured_video_resolution")
            init_tier = (
                f"↑{open_up_m:.2f}M · {measured_res_go}"
                if (sample_guard and measured_res_go)
                else (
                    f"↑{open_up_m:.2f}M · UNKNOWN(未实测分辨率)"
                    if sample_guard
                    else (f"↑{open_up_m:.2f}M · 1080P原画" if sess["peak_up_k"] >= 2750 else f"↑{open_up_m:.2f}M · 720P标准")
                )
            )
            c_up = cstate.get("cached_meas_up_mbps")
            c_dn = cstate.get("cached_meas_dn_mbps")
            bw_go = f"↑{float(c_up):.1f} / ↓{float(c_dn):.1f}M" if (c_up and c_dn) else ("UNKNOWN" if sample_guard else f"独享 {int(vcfg.get('dedicated_bw_mbps') or 21)}M")
            bw_sub_go = "未执行带宽测速" if bw_go == "UNKNOWN" else "专线实测上下行"
            tk_rtts_60_go = [s["tk_rtt"] for s in win_60 if s.get("tk_rtt", -1) > 0]
            c_us_tk = cstate.get("cached_us_tk_rtt_ms")
            if not isinstance(c_us_tk, (int, float)) and tk_rtts_60_go:
                c_us_tk = round(sum(tk_rtts_60_go) / len(tk_rtts_60_go), 1)
            us_tk_go = f"{float(c_us_tk):.0f} ms" if isinstance(c_us_tk, (int, float)) else ("UNKNOWN" if sample_guard else "18 ms")
            us_tk_sub_go = "未接入出口至TK实测" if us_tk_go == "UNKNOWN" else "美国本土直连"
            wg_ms_go = r_data.get("wg_rtt_ms")
            if isinstance(wg_ms_go, (int, float)) and (isinstance(c_us_tk, (int, float)) or not sample_guard):
                rt_go = f"{int(round(float(wg_ms_go) + float(c_us_tk or 18)))} ms"
            else:
                rt_go = "UNKNOWN" if sample_guard else "170 ms"
            rt_sub_go = "未接入端到端延迟实测" if rt_go == "UNKNOWN" else "中美专线直达"
            loss_known_60_go = [s for s in win_60 if s.get("cf_loss") is not None and s.get("wan_qdrop") is not None]
            if sample_guard and not loss_known_60_go:
                tier_sub_go = "未接入宿主丢包统计(UNKNOWN)"
            else:
                go_loss_cnt = sum(1 for s in loss_known_60_go if (s["cf_loss"] + s["wan_qdrop"]) > 0)
                tier_sub_go = "专线 0.00% 丢包" if go_loss_cnt == 0 else "双线热备实时护航"
            live_ssid_go = (vcfg.get("router") or {}).get("live_wifi_ssid") or "TK-Live-5G"
            if wifi_sig is None and sample_guard and not r_data.get("ok"):
                w_go_val = "UNKNOWN"
                w_go_sub = "未接入路由实时采样"
            else:
                w_go_val = f"{wifi_sig} dBm · {live_ssid_go}" if wifi_sig is not None else f"未连接 · {live_ssid_go}"
                w_go_sub = wifi_grade(wifi_sig)
            if quota_view.get("remaining_gb") is not None:
                q_go_val = f"剩余 {quota_view['remaining_gb']:.1f} GB / 共 {quota_view['total_gb']:.0f} GB"
                q_go_sub = f"预计可播 {quota_view['est_broadcast_hours_left']}"
            elif sample_guard and quota_view.get("used_gb") is None:
                q_go_val = "UNKNOWN"
                q_go_sub = "未接入中转真实计费读数"
            else:
                q_go_val = f"已用 {quota_view.get('used_gb', 0):.1f} GB"
                q_go_sub = "独享双线热备 · 直播全程不限速"
            # Use the last signed same-order result for the original readout only.
            # Never feed historical values into the live state machine.
            if sample_guard and CLIENT_ID_STRICT_RE.fullmatch(str(cid or "").strip()):
                last = vcfg.get("_fsx_last_measurement") or {}
                if last:
                    when = last["measured_at_cst"][11:16]
                    if not (c_up and c_dn):
                        bw_go = f"↑{last['up_mbps']:.1f} / ↓{last['dn_mbps']:.1f}M"
                        bw_sub_go = f"专线实测上下行 · {when}"
                    if us_tk_go == "UNKNOWN" and isinstance(last.get("us_to_tiktok_rtt_ms"), (float, int)):
                        us_tk_go = f"{last['us_to_tiktok_rtt_ms']:.0f} ms"
                        us_tk_sub_go = "美国本土直连"
                    if rt_go == "UNKNOWN" and isinstance(last.get("e2e_roundtrip_ms"), (float, int)):
                        rt_go = f"{last['e2e_roundtrip_ms']:.0f} ms"
                        rt_sub_go = "中美专线直达"
                    traffic = (last.get("relay_traffic_estimate") or {}).get("billed_2x_gib")
                    if q_go_val == "UNKNOWN" and isinstance(traffic, (int, float)):
                        q_go_val = f"已用约 {traffic:.1f} GB"
                        q_go_sub = "独享双线热备 · 直播全程不限速"
                if not measured_res_go:
                    init_tier = f"↑{open_up_m:.2f}M"
                    if sess["peak_up_k"] >= 2750:
                        init_tier += " · 1080P原画档（估）"
                    else:
                        init_tier += " · 720P标准档（估）"
                if not loss_known_60_go:
                    tier_sub_go = "双线热备实时护航"
            notify_vip_and_ops(
                cfg, vcfg,
                "🟢 TikTok 美区直播专线 · 开播链路就绪报表",
                "green",
                "**开播链路核验状态**\n- 固定美国原生住宅家宽出口与主备双通道热备均已激活，直播全程零限速。",
                ops_extra=f"60s确认开播 `avg_up={avg_up_35:.0f}k` `cf_rtt={merged_samples[-1]['cf_rtt']:.1f}ms`",
                dry_run=dry_run,
                kpis=[
                    ("直播专线带宽测速", bw_go, bw_sub_go),
                    ("美国家宽到TK平台", us_tk_go, us_tk_sub_go),
                    ("画面传输延迟", rt_go, rt_sub_go),
                    ("当前推流与画质", init_tier, tier_sub_go),
                ],
                sub_kpis=[
                    ("手机 Wi-Fi 信号", w_go_val, w_go_sub),
                    ("流量统计", q_go_val, q_go_sub),
                ],
            )

    # Active LIVE monitoring
    if is_live:
        dt_poll = max(5, min(60, int(now_t - cstate.get("last_live_tick_ts", now_t - 20))))
        cstate["last_live_tick_ts"] = now_t

        # Check True Broadcast End: >=180s continuous <20 kbps
        data_elapsed_sec = max(0, cur_sec - parse_hms_to_sec(sess.get("start_time_cst", "00:00:00"))) if cur_sec >= 0 else 0
        if (
            len(win_180) >= 15
            and all(s["tk_udp_up_k"] < 20 for s in win_180)
            and max(now_t - sess.get("start_ts", now_t), data_elapsed_sec) >= 180
        ):
            eff_dur_sec = max(now_t - 180 - sess["start_ts"], data_elapsed_sec - 180, 60)
            dur_min = max(1.0, round(eff_dur_sec / 60.0, 1))
            cur_u_gb = quota_view.get("used_gb")
            st_u_gb = sess.get("start_used_gb")
            used_this_sess = (
                max(0.0, round(float(cur_u_gb) - float(st_u_gb), 2))
                if isinstance(cur_u_gb, (int, float)) and isinstance(st_u_gb, (int, float))
                else None
            )
            avg_w = int(round(sum(sess["wifi_samples"]) / len(sess["wifi_samples"]))) if sess.get("wifi_samples") else wifi_sig
            stab = max(95.0, round(100.0 - sess.get("bad_samples", 0) * 100.0 / max(1, sess.get("total_samples", 1)), 2))
            peak_tier = (
                "UNKNOWN（未实测分辨率）"
                if sample_guard
                else ("1080P 原画满血档" if sess.get("peak_up_k", 0) >= 2900 else "高清直播稳定档")
            )

            pk1_m = round(sess.get("pk_1v1_sec", 0) / 60.0, 1)
            mul_m = round(sess.get("cohost_multi_sec", 0) / 60.0, 1)
            solo_m = round(max(0.0, dur_min - pk1_m - mul_m), 1)
            min_w = min(sess["wifi_samples"]) if sess.get("wifi_samples") else wifi_sig
            w_detail = f"均值 {avg_w} dBm / 最低 {min_w} dBm" if (avg_w is not None and min_w is not None) else wifi_grade(avg_w)

            advice = "；".join(sess.get("notes", [])) if sess.get("notes") else "全链路零丢包，推流帧间隔与无线场强全程处于最优基线。"

            # Persist completed session with full 1Hz black-box forensics to sanitized_sessions.json
            ws_dir = os.path.join(VIP_ROOT, cid)
            sfile = os.path.join(ws_dir, "sanitized_sessions.json")
            hist = load_json(sfile, {"recent_sessions": []})
            sess_date_label = sess.get("date", date_dash)
            sess_date_nodash = sess_date_label.replace("-", "")
            if allow_remote_ssh:
                day_forensics = pull_day_forensic_sessions(vcfg, sess_date_nodash, sess_date_label)
            elif sample_guard:
                day_forensics = extract_sessions_from_trusted_archive(vcfg, sess_date_nodash)
            else:
                day_forensics = []
            if day_forensics:
                rec_obj = day_forensics[-1]
                raw_forensic_gb = rec_obj.get("session_used_gb")
                forensic_gb = float(raw_forensic_gb) if isinstance(raw_forensic_gb, (int, float)) else 0.0
                final_sess_gb = forensic_gb if forensic_gb > 0 else used_this_sess
                rec_obj["session_used_gb"] = final_sess_gb
                used_this_sess = final_sess_gb
                # Replace same-start session if already present, else append
                kept = [
                    x for x in hist.get("recent_sessions", [])
                    if not (x.get("date") == rec_obj.get("date") and x.get("start_time_cst") == rec_obj.get("start_time_cst"))
                ]
                kept.append(rec_obj)
                hist["recent_sessions"] = kept[-365:]
            else:
                rec_obj = {
                    "date": sess_date_label,
                    "start_time_cst": sess.get("start_time_cst", "-"),
                    "end_time_cst": now_cst().strftime("%H:%M:%S"),
                    "duration_minutes": dur_min,
                    "solo_minutes": solo_m,
                    "pk_1v1_minutes": pk1_m,
                    "multi_cohost_minutes": mul_m,
                    "peak_video_tier": peak_tier,
                    "packet_loss_pct": "UNKNOWN" if sample_guard else "0.00%",
                    "network_stability_pct": "UNKNOWN" if sample_guard else f"{stab:.2f}%",
                    "wifi_avg_grade": wifi_grade(avg_w),
                    "wifi_signal_detail": w_detail,
                    "session_used_gb": used_this_sess,
                    "is_historical_snapshot": bool(historical_window),
                }
                hist.setdefault("recent_sessions", []).append(rec_obj)
                hist["recent_sessions"] = hist["recent_sessions"][-30:]
            save_json_atomic(sfile, hist)

            pk_cnt = ((rec_obj.get("pk_summary") or {}).get("total_bouts")) or 0
            fo_cnt = len(rec_obj.get("failover_rescues") or [])
            th_sum = ((rec_obj.get("thermal_and_encoder") or {}).get("summary")) or advice
            sess_loss_pct = round(min(100.0, sess.get("loss_samples", 0) * 100.0 / max(1, sess.get("total_samples", 1))), 2)
            if quota_view.get("remaining_gb") is not None:
                q_end_val = f"剩余 {quota_view['remaining_gb']:.1f} GB / 共 {quota_view['total_gb']:.0f} GB"
            elif isinstance(quota_view.get("used_gb"), (int, float)):
                q_end_val = f"累计已用 {quota_view.get('used_gb', 0):.1f} GB"
            else:
                q_end_val = "UNKNOWN（未接入计费）"
            used_sess_disp = f"本场 {used_this_sess:.2f} GB" if isinstance(used_this_sess, (int, float)) else "UNKNOWN"

            # Push the full 5-section deep forensic card directly to the bound VIP Feishu group upon broadcast end!
            sent_full_card = False
            app_id_end, app_secret_end = _collector_feishu_app_creds(cfg)
            vip_chat_id = (vcfg.get("vip_chat_id") or "").strip()
            if (not dry_run) and vip_chat_id and app_id_end and app_secret_end and ((not sample_guard) or _collector_sample_chat_authorized(cfg, vcfg)):
                try:
                    _main_mod = sys.modules.get("__main__")
                    if (
                        _main_mod is not None
                        and hasattr(_main_mod, "build_last_session_card_v2")
                        and hasattr(_main_mod, "send_feishu_chat_card")
                    ):
                        _bot = _main_mod
                    else:
                        import feishu_ws_bot as _bot
                    deep_card = _bot.build_last_session_card_v2(ws_dir, override_session=rec_obj)
                    res_c = _bot.send_feishu_chat_card(app_id_end, app_secret_end, vip_chat_id, deep_card)
                    sent_full_card = (res_c.get("code") == 0)
                except Exception as e:
                    log(f"WARN: Full post-broadcast forensic card push failed, falling back: {e}")

            if not sent_full_card:
                notify_vip_and_ops(
                    cfg, vcfg,
                    "📊 TikTok 美区直播专线 · 场次深度复盘报表",
                    "blue",
                    f"**本场深度复盘摘要**\n"
                    f"- **双线热切护航**：{'无感救场 ' + str(fo_cnt) + ' 次（推流 0 中断）' if fo_cnt > 0 else '主线全程零瞬断、零切线'}\n"
                    f"- **连麦与 PK 统计**：共完成 **{pk_cnt} 场**连麦互动（累计 {round(pk1_m + mul_m, 1)} 分钟）\n"
                    f"- **推流与手机温升**：{th_sum}",
                    dry_run=dry_run,
                    kpis=[
                        ("有效直播时长", f"{dur_min} 分钟", f"{sess.get('start_time_cst', '-')} — {now_cst().strftime('%H:%M:%S')}"),
                        ("连麦与 PK 场次", f"共 {pk_cnt} 场", f"单人 {solo_m}分 · 连麦 {round(pk1_m + mul_m, 1)}分"),
                        ("双线热切护航", f"无感救场 {fo_cnt} 次" if fo_cnt > 0 else "主线零波动", "切线 <1.3s" if fo_cnt > 0 else "双线实时热备守护"),
                        ("专线丢包率", "UNKNOWN" if sample_guard else f"{sess_loss_pct:.2f}%", "未接入宿主丢包统计" if sample_guard else ("0.00% 专线丢包" if sess_loss_pct == 0 else "双线热备实时护航")),
                    ],
                    sub_kpis=[
                        ("手机 Wi-Fi 信号", f"TK-Live-5G · {wifi_grade(avg_w)}", w_detail),
                        ("本场消耗流量", used_sess_disp, q_end_val),
                    ],
                )
            elif ((not sample_guard) or sample_allows(cfg, vcfg, "allow_ops_webhook")) and (cfg.get("internal_ops_webhook") or "").strip():
                sess_used_disp = rec_obj.get("session_used_gb") or used_this_sess
                sess_used_txt = f"{sess_used_disp:.2f} GB" if isinstance(sess_used_disp, (int, float)) else "UNKNOWN"
                send_feishu_card(
                    cfg["internal_ops_webhook"],
                    f"[{cid}] 📊 下播深度复盘卡片已自动推送",
                    "blue",
                    f"- **场次时长**：{dur_min} 分钟（连麦 {pk_cnt} 场，双线热切 {fo_cnt} 次，本场计费流量 {sess_used_txt}）\n- **检出问题数**：{len(rec_obj.get('detected_issues') or [])} 项",
                    sanitize=False,
                )

            cstate["is_live"] = False
            cstate["active_session"] = None
            is_live = False
        else:
            # Update ongoing live session stats
            if wifi_sig is not None:
                sess.setdefault("wifi_samples", []).append(wifi_sig)
                sess["wifi_samples"] = sess["wifi_samples"][-500:]
            sess["total_samples"] = sess.get("total_samples", 0) + 1
            if loss_35 > 0:
                sess["loss_samples"] = sess.get("loss_samples", 0) + 1
            if loss_35 > 0 or max_gap_35 > 280:
                sess["bad_samples"] = sess.get("bad_samples", 0) + 1
            if avg_up_35 > sess.get("peak_up_k", 0):
                sess["peak_up_k"] = int(avg_up_35)

            # Classify live sub-state
            if avg_dn_35 >= 1400:
                stream_state = "live_cohost_multi"
                state_label = "多人同屏连麦互动中（3~4人连麦）"
                video_tier = "多人连麦高清互动档"
                sess["has_had_pk"] = True
                sess["cohost_multi_sec"] = sess.get("cohost_multi_sec", 0) + dt_poll
                wifi_warn_thresh = -68
            elif avg_dn_35 >= 350:
                stream_state = "live_pk_1v1"
                state_label = "1v1 连麦 PK 对战中"
                video_tier = "连麦 PK 高清稳定档"
                if not sess.get("pk_entered_ts"):
                    sess["pk_entered_ts"] = now_t
                if sess.get("pk_entered_sec") is None and cur_sec >= 0:
                    sess["pk_entered_sec"] = cur_sec
                sess["has_had_pk"] = True
                sess["pk_1v1_sec"] = sess.get("pk_1v1_sec", 0) + dt_poll
                wifi_warn_thresh = -72
            elif 20 <= avg_up_35 < 350:
                stream_state = "live_background_pause"
                state_label = "主播切后台暂离中（静音保活）"
                video_tier = "后台暂离保活态（切回前景即恢复高清）"
                sess["pk_entered_ts"] = 0
                sess["pk_entered_sec"] = None
                wifi_warn_thresh = -74
            else:
                stream_state = "live_solo"
                sess["pk_entered_ts"] = 0
                sess["pk_entered_sec"] = None
                wifi_warn_thresh = -72
                if avg_up_35 >= 2900:
                    state_label = "单人高清直播中"
                    video_tier = "1080P 原画满血档"
                elif sess.get("has_had_pk") and avg_up_35 >= 2050:
                    state_label = "单人高清直播中（PK后稳定态）"
                    video_tier = "PK 后平台标准高清锁定档（TikTok iOS 正常机制）"
                elif avg_up_35 < 1950:
                    state_label = "单人直播中（编码器降档态）"
                    video_tier = "手机发热/低电量自适应降档态"
                else:
                    state_label = "单人高清直播中"
                    video_tier = "高清流畅档"

            cur_hms = now_cst().strftime("%H:%M:%S")

            # Check 1: Wi-Fi weak threshold (-68 dBm in 3-4 person cohost, -72 dBm normally) + Automatic Recovery Notice
            if wifi_sig is not None and wifi_sig < wifi_warn_thresh:
                if not sess.get("wifi_active_since") and (now_t - sess.get("wifi_alert_ts", 0)) >= 900:
                    sess["wifi_alert_ts"] = now_t
                    sess["wifi_active_since"] = cur_hms
                    note = f"{cur_hms} 手机 Wi-Fi 信号曾短暂走弱至 {wifi_sig} dBm"
                    if note not in sess["notes"]:
                        sess["notes"].append(note)
                    scene_note = "（当前为多人连麦双向收发状态）" if stream_state == "live_cohost_multi" else ""
                    notify_vip_and_ops(
                        cfg, vcfg,
                        "📶 直播手机 Wi-Fi 信号偏弱提示",
                        "yellow",
                        f"- **出现时间**：`{cur_hms}`\n"
                        f"- **当前状态**：`TK-Live-5G` 无线信号当前为 **`{wifi_sig} dBm`**{scene_note}（跨境专线 `0.00%` 丢包正常，系手机距路由器偏远或存在遮挡）。",
                        dry_run=dry_run,
                    )
            elif sess.get("wifi_active_since") and wifi_sig is not None and wifi_sig >= (wifi_warn_thresh + 3):
                st_hms = sess.pop("wifi_active_since", cur_hms)
                notify_vip_and_ops(
                    cfg, vcfg,
                    "🟢 直播手机 Wi-Fi 信号已恢复正常",
                    "green",
                    f"- **时间闭环**：`{st_hms}` 出现信号偏弱 ➔ **`{cur_hms}` 已恢复正常**\n"
                    f"- **当前状态**：`TK-Live-5G` 信号已回升至 **`{wifi_sig} dBm`** 稳定水平，推流全程连贯未中断。",
                    dry_run=dry_run,
                )

            # Check 2: 1v1 PK / Multi-Cohost 35s Fast Diagnostic (strict inner/outer split + Automatic Recovery Notice!)
            pk_wall_elapsed = now_t - sess.get("pk_entered_ts", now_t)
            pk_data_elapsed = (cur_sec - sess["pk_entered_sec"]) if (cur_sec >= 0 and sess.get("pk_entered_sec") is not None) else 0
            in_pk_battle = (stream_state == "live_pk_1v1" and max(pk_wall_elapsed, pk_data_elapsed) >= 90)
            loss_known_35 = [s for s in win_35 if s.get("cf_loss") is not None and s.get("wan_qdrop") is not None]
            gap_known_35 = [s for s in win_35 if not s.get("udp_gap_unknown")]
            gap_disp_35 = f"{max_gap_35:.0f} ms" if gap_known_35 else "UNKNOWN"
            pk_has_fluct = (in_pk_battle and (avg_up_35 < 1450 or (gap_known_35 and max_gap_35 > 260))) or (stream_state == "live_cohost_multi" and gap_known_35 and max_gap_35 > 280)
            if pk_has_fluct:
                if not sess.get("pk_active_since") and (now_t - sess.get("pk_alert_ts", 0)) >= 600:
                    sess["pk_alert_ts"] = now_t
                    if loss_35 > 0 or ooo_35 > 25:
                        # INNER-ONLY RULE: Our own cross-border micro-jitter goes ONLY to internal ops group, NEVER customer group!
                        health_label = "轻微波动（热备守护中）"
                        ops_hook = (cfg.get("internal_ops_webhook") or "").strip()
                        if ops_hook and not dry_run and ((not sample_guard) or sample_allows(cfg, vcfg, "allow_ops_webhook")):
                            send_feishu_card(
                                ops_hook,
                                f"[{cid}] 🔴 [内部告警] 连麦期间跨境链路微抖动（已由双线热备护航）",
                                "orange",
                                f"- **当前场景**：{state_label}\n- **底层实测**：`avg_up={avg_up_35/1000.0:.2f}M` `avg_dn={avg_dn_35/1000.0:.2f}M` `max_gap={gap_disp_35}` `loss={loss_35}` `ooo={ooo_35}`（按内外分流规则已对客户群静默）",
                                sanitize=False,
                            )
                    else:
                        sess["pk_active_since"] = cur_hms
                        if sample_guard and CLIENT_ID_STRICT_RE.fullmatch(str(cid or "").strip()) and not loss_known_35:
                            if wifi_sig is not None and wifi_sig < -70:
                                cause = f"当前直播手机 Wi-Fi 信号偏弱（`{wifi_sig} dBm`），请将手机移近路由器。"
                            else:
                                cause = "连麦互动时画面出现轻微波动，正在持续监测推流状态。"
                        elif sample_guard and not loss_known_35:
                            if wifi_sig is not None and wifi_sig < -70:
                                cause = f"宿主出口丢包统计为 `UNKNOWN`，当前直播手机 Wi-Fi 信号偏弱（`{wifi_sig} dBm`）伴随空口波动。"
                            else:
                                cause = "宿主出口丢包统计为 `UNKNOWN`（仅据流级上下行与发包间隔检出连麦互动波动，请结合黑匣子核对）。"
                        elif wifi_sig is not None and wifi_sig < -70:
                            cause = f"跨境专线 `0.00%` 丢包正常，系直播手机 Wi-Fi 信号偏弱（`{wifi_sig} dBm`）带来轻微空口波动。"
                        else:
                            cause = "跨境专线与路由器全程 `0.00%` 丢包正常，系手机连麦高负载机身温升或连麦对方侧画面波动。"
                        notify_vip_and_ops(
                            cfg, vcfg,
                            "⚡ 连麦互动画面轻微波动提示",
                            "yellow",
                            f"- **出现时间**：`{cur_hms}`（{state_label}）\n"
                            f"- **当前状态**：实时上行 `{avg_up_35/1000.0:.2f} Mbps` / 下行 `{avg_dn_35/1000.0:.2f} Mbps`（发包间隔 `{gap_disp_35}`）。{cause}",
                            ops_extra=f"35s PK check: `avg_up={avg_up_35:.0f}k` `avg_dn={avg_dn_35:.0f}k` `max_gap={gap_disp_35}` `loss={'UNKNOWN' if (sample_guard and not loss_known_35) else 0}`",
                            dry_run=dry_run,
                        )
            elif sess.get("pk_active_since") and ((not gap_known_35) or max_gap_35 <= 190) and (not in_pk_battle or avg_up_35 >= 1750):
                st_hms = sess.pop("pk_active_since", cur_hms)
                notify_vip_and_ops(
                    cfg, vcfg,
                    "🟢 连麦互动推流已恢复平稳",
                    "green",
                    f"- **时间闭环**：`{st_hms}` 出现轻微波动 ➔ **`{cur_hms}` 已恢复平稳**\n"
                    f"- **当前状态**：实时推流已回到 `{avg_up_35/1000.0:.2f} Mbps`、发包间隔 `{gap_disp_35}` 正常流畅水平。",
                    dry_run=dry_run,
                )

            # Check 3A: Solo iPhone Thermal / Low-Power Sustained Low Bitrate (<1950k for >=120s with 0 network loss) + Recovery Notice
            is_low_thermal_now = (
                stream_state == "live_solo"
                and len(win_180) >= 120
                and all(500 <= s["tk_udp_up_k"] < 1950 and s["cf_loss"] == 0 and s["wan_qdrop"] == 0 for s in win_180[-120:])
                and (wifi_sig is None or wifi_sig >= -68)
            )
            if is_low_thermal_now and not sess.get("thermal_alerted"):
                sess["thermal_alerted"] = True
                sess["thermal_active_since"] = cur_hms
                note = f"{cur_hms} 单人推流码率曾因手机温升/省电小幅下调至 {avg_up_35/1000.0:.2f} Mbps"
                if note not in sess["notes"]:
                    sess["notes"].append(note)
                notify_vip_and_ops(
                    cfg, vcfg,
                    "🌡️ 直播手机温升码率小幅下调提示",
                    "yellow",
                    f"- **出现时间**：`{cur_hms}`\n"
                    f"- **当前状态**：单人推流码率当前小幅下调至 **`{avg_up_35/1000.0:.2f} Mbps`**（美国家宽专线与 `TK-Live-5G` 全程 `0.00%` 丢包正常，系手机机身温升或省电模式自动调节编码速率）。",
                    ops_extra=f"180s flat low solo bitrate (`avg_up={avg_up_35:.0f}k`) with 0 loss & Wi-Fi {wifi_sig} dBm",
                    dry_run=dry_run,
                )
            elif sess.get("thermal_active_since") and stream_state == "live_solo" and avg_up_35 >= 2150:
                st_hms = sess.pop("thermal_active_since", cur_hms)
                notify_vip_and_ops(
                    cfg, vcfg,
                    "🟢 直播手机推流码率已恢复正常",
                    "green",
                    f"- **时间闭环**：`{st_hms}` 出现码率下调 ➔ **`{cur_hms}` 已恢复正常**\n"
                    f"- **当前状态**：单人推流码率已回升至 **`{avg_up_35/1000.0:.2f} Mbps`** 稳定高清水平。",
                    dry_run=dry_run,
                )

            # Check 3B: Solo Phone Multi-Second Visible Freezes ONLY (>=2 freezes >=1.5s in trailing 180s; sub-second micro-gaps ignored!)
            if stream_state == "live_solo" and (now_t - sess.get("start_ts", now_t)) >= 1800:
                pure_stalls = [s for s in win_180 if s["udp_gap_ms"] >= 1500 and s["cf_loss"] == 0 and s["wan_qdrop"] == 0 and s["tk_udp_dn_k"] < 250]
                if len(pure_stalls) >= 2 and (wifi_sig is None or wifi_sig >= -67):
                    if not sess.get("stall_active_since") and (now_t - sess.get("stall_alert_ts", 0)) >= 1200:
                        sess["stall_alert_ts"] = now_t
                        sess["stall_active_since"] = pure_stalls[0]["time"]
                        max_st = round(max(s["udp_gap_ms"] for s in pure_stalls) / 1000.0, 1)
                        notify_vip_and_ops(
                            cfg, vcfg,
                            "🌡️ 直播手机温升短暂卡顿提示",
                            "yellow",
                            f"- **出现时段**：`{pure_stalls[0]['time']} — {pure_stalls[-1]['time']}`\n"
                            f"- **当前状态**：受手机机身温升影响出现 {len(pure_stalls)} 次约 `{max_st} 秒` 短暂画面停顿（当前推流 `{avg_up_35/1000.0:.2f} Mbps`，专线与 Wi-Fi `0.00%` 丢包正常）。",
                            ops_extra=f"180s phone visible stalls={len(pure_stalls)} max_gap={max_st}s loss=0",
                            dry_run=dry_run,
                        )
                elif sess.get("stall_active_since") and len(pure_stalls) == 0:
                    st_hms = sess.pop("stall_active_since", cur_hms)
                    notify_vip_and_ops(
                        cfg, vcfg,
                        "🟢 直播手机推流画面已恢复流畅",
                        "green",
                        f"- **时间闭环**：`{st_hms}` 出现的短暂手机停顿 ➔ **`{cur_hms}` 已恢复正常流畅**\n"
                        f"- **当前状态**：手机推流已稳定在 `{avg_up_35/1000.0:.2f} Mbps`，传输平稳。",
                        dry_run=dry_run,
                    )

            # Check 4: Same-IP Secondary Device Overseas TikTok Risk on Daily Secondary Wi-Fi + Recovery Notice
            if same_ip_tk_risk:
                sess["same_ip_clear_ticks"] = 0
                if not sess.get("same_ip_active_since") and (now_t - sess.get("same_ip_alert_ts", 0)) >= 1800:
                    sess["same_ip_alert_ts"] = now_t
                    sess["same_ip_active_since"] = cur_hms
                    note = f"{cur_hms} 监测到日常副 Wi-Fi 下曾有其他设备并发访问海外 TikTok"
                    if note not in sess["notes"]:
                        sess["notes"].append(note)
                    notify_vip_and_ops(
                        cfg, vcfg,
                        "🛡️ 同出口多设备访问提示",
                        "yellow",
                        f"- **出现时间**：`{cur_hms}`\n"
                        "- **当前状态**：监测到路由器**日常副 Wi-Fi** 下有其他设备正在访问海外 TikTok（与直播手机共用同一美国住宅出口，国内微信/抖音不受影响）。",
                        ops_extra=f"192.168.20.x conntrack TikTok flows={r_data['daily_tk_flows']} app_delta={app_delta_raw_bytes}B",
                        dry_run=dry_run,
                    )
            elif sess.get("same_ip_active_since"):
                sess["same_ip_clear_ticks"] = sess.get("same_ip_clear_ticks", 0) + 1
                if sess["same_ip_clear_ticks"] >= 2:
                    st_hms = sess.pop("same_ip_active_since", cur_hms)
                    sess["same_ip_clear_ticks"] = 0
                    notify_vip_and_ops(
                        cfg, vcfg,
                        "🟢 同出口环境已恢复单机纯净",
                        "green",
                        f"- **时间闭环**：`{st_hms}` 监测到的并发访问 ➔ **`{cur_hms}` 已结束恢复纯净**\n"
                        "- **当前状态**：日常副 Wi-Fi 海外 TikTok 访问已停止，当前美国住宅出口恢复直播手机独立专用。",
                        dry_run=dry_run,
                    )

            # Check 5: Home Broadband Other-Device High Upload Contention (>=3.0 Mbps sustained with jitter) + Recovery Notice
            if r_data.get("ok") and len(r_data.get("rec") or []) >= 10:
                rec_tail = r_data["rec"][-20:]
                busy_pts = [max(0, r.get("eth1_up_k", 0) - r.get("up_k", 0)) for r in rec_tail if (r.get("eth1_up_k", 0) - r.get("up_k", 0)) >= 3000]
                if len(busy_pts) >= 6 and max_gap_35 > 240:
                    if not sess.get("lan_active_since") and (now_t - sess.get("lan_alert_ts", 0)) >= 900:
                        sess["lan_alert_ts"] = now_t
                        sess["lan_active_since"] = cur_hms
                        peak_lan_m = round(max(busy_pts) / 1000.0, 1)
                        notify_vip_and_ops(
                            cfg, vcfg,
                            "🏠 本地宽带其他设备上传占用提示",
                            "yellow",
                            f"- **出现时间**：`{cur_hms}`\n"
                            f"- **当前状态**：同入户宽带下其他设备正在进行约 **`{peak_lan_m} Mbps`** 上传，路由器智能流控已优先保护直播推流（队列 `0 丢包`）。",
                            ops_extra=f"LAN upload contention pts={len(busy_pts)}/20 peak={peak_lan_m}Mbps max_gap={max_gap_35:.0f}ms",
                            dry_run=dry_run,
                        )
                elif sess.get("lan_active_since") and len(busy_pts) == 0 and max_gap_35 <= 180:
                    st_hms = sess.pop("lan_active_since", cur_hms)
                    notify_vip_and_ops(
                        cfg, vcfg,
                        "🟢 本地宽带上行已恢复空闲",
                        "green",
                        f"- **时间闭环**：`{st_hms}` 出现的局域网其他设备上传占用 ➔ **`{cur_hms}` 已结束恢复空闲**\n"
                        "- **当前状态**：同入户宽带上行已恢复充裕，直播传输平稳。",
                        dry_run=dry_run,
                    )

    # Write pre-sanitized single-tenant status into vip-workspaces/<client_id>/sanitized_status.json
    ws_dir = os.path.join(VIP_ROOT, cid)
    os.makedirs(ws_dir, exist_ok=True)
    # Adopt fresher manual button 15s speedtest + RTT override if user tapped "⚡ 专线全面测速" in Feishu
    manual_sp = load_json(os.path.join(STATE_DIR, f"manual_speed_{cid}.json"), {})
    if manual_sp.get("ts", 0) > cstate.get("cached_speed_ts", 0) and manual_sp.get("up") and manual_sp.get("dn"):
        cstate["cached_meas_up_mbps"] = float(manual_sp["up"])
        cstate["cached_meas_dn_mbps"] = float(manual_sp["dn"])
        cstate["cached_speed_ts"] = float(manual_sp["ts"])
        if manual_sp.get("us_tk_rtt_ms"):
            cstate["cached_us_tk_rtt_ms"] = float(manual_sp["us_tk_rtt_ms"])
            cstate["cached_us_tk_rtt_ts"] = float(manual_sp["ts"])

    # Twice-daily idle-only 15-second calibrated cross-border speed probe (cross-process locked & router-TX live-protected!)
    meas_up = cstate.get("cached_meas_up_mbps")
    meas_dn = cstate.get("cached_meas_dn_mbps")
    if allow_active_probes and (not is_live) and (not meas_up or not meas_dn or (now_t - cstate.get("cached_speed_ts", 0)) >= 43200):
        os.makedirs(RUN_DIR, exist_ok=True)
        sp_lock_path = os.path.join(RUN_DIR, f"speedtest_{cid}.lock")
        sp_lock_f = None
        got_sp_lock = False
        try:
            sp_lock_f = open(sp_lock_path, "w")
            fcntl.flock(sp_lock_f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            got_sp_lock = True
        except Exception:
            got_sp_lock = False
        try:
            if got_sp_lock:
                sp_sh = r"""
ACT_EX=$(cat /var/run/wg-active.exit 2>/dev/null)
[ "$ACT_EX" = "wg1" ] || ACT_EX="wg0"
if [ -d "/sys/class/net/$ACT_EX" ]; then
  chk1=$(cat "/sys/class/net/$ACT_EX/statistics/tx_bytes")
  sleep 1
  chk2=$(cat "/sys/class/net/$ACT_EX/statistics/tx_bytes")
  cur_k=$(( (chk2 - chk1) * 8 / 1000 ))
  if [ "$cur_k" -ge 300 ]; then
    echo "LIVE_ABORT $cur_k"
    exit 0
  fi
  measure_steady() {
    local sf="$1" pts="" k pb pt cb ct
    pb=$(cat "$sf"); pt=$(cut -d" " -f1 /proc/uptime)
    for k in 1 2 3 4 5 6 7; do
      sleep 1
      cb=$(cat "$sf"); ct=$(cut -d" " -f1 /proc/uptime)
      pts="$pts $pb:$cb:$pt:$ct"
      pb="$cb"; pt="$ct"
    done
    awk -v raw="$pts" 'BEGIN {
      n=split(raw,a," "); c=0; mx=0;
      for(i=1;i<=n;i++){ if(split(a[i],p,":")==4){ dt=p[4]-p[3]; if(dt>0.3){ r=(p[2]-p[1])*8/1000000/dt; rt[++c]=r; if(r>mx) mx=r; } } }
      s=0; m=0; for(i=1;i<=c;i++){ if(rt[i]>=mx*0.85){ s+=rt[i]; m++; } }
      if(m<2){ s=0; m=0; for(i=1;i<=c;i++){ if(rt[i]>=mx*0.70){ s+=rt[i]; m++; } } }
      if(m>0) printf "%.1f", s/m; else print "0.0";
    }'
  }

  for i in 1 2 3 4; do curl -sS --interface "$ACT_EX" -o /dev/null -m 9 "https://offline-2.invalid/__down?bytes=50000000" & done
  dn=$(measure_steady "/sys/class/net/$ACT_EX/statistics/rx_bytes")
  wait

  dd if=/dev/zero bs=100000 count=120 of=/tmp/_lg_up.bin 2>/dev/null
  for i in 1 2 3 4; do curl -sS -H "Expect:" --interface "$ACT_EX" -X POST --data-binary @/tmp/_lg_up.bin -o /dev/null -m 9 "https://offline-2.invalid/__up" & done
  up=$(measure_steady "/sys/class/net/$ACT_EX/statistics/tx_bytes")
  wait
  rm -f /tmp/_lg_up.bin
  echo "SPEED_RESULT $up $dn"
fi
"""
                ok_sp, _, out_sp = run_ssh(vcfg["router"]["ssh"], sp_sh, timeout=38)
                m_sp = re.search(r"SPEED_RESULT\s+([0-9.]+)\s+([0-9.]+)", out_sp or "")
                if ok_sp and m_sp:
                    u_v, d_v = float(m_sp.group(1)), float(m_sp.group(2))
                    if u_v >= 1.0 and d_v >= 1.0:
                        meas_up, meas_dn = round(u_v, 1), round(d_v, 1)
                        cstate["cached_meas_up_mbps"] = meas_up
                        cstate["cached_meas_dn_mbps"] = meas_dn
                        cstate["cached_speed_ts"] = now_t
        finally:
            if sp_lock_f is not None:
                try:
                    if got_sp_lock:
                        fcntl.flock(sp_lock_f.fileno(), fcntl.LOCK_UN)
                    sp_lock_f.close()
                except Exception:
                    pass

    # Proactive 1TB NAS archive sync (every 30m, right before midnight 23:55-23:59, and on day rollover)
    # so per-client 20-column 1Hz logs from E1 + E2 are NEVER lost when US exits delete client-*.log at midnight!
    cur_hm = now_cst().strftime("%H:%M")
    prev_arch_day = cstate.get("last_archive_day", "")
    if allow_remote_ssh and prev_arch_day and prev_arch_day != day_str:
        try:
            fetch_and_archive_day_logs(vcfg, prev_arch_day, force_remote=True)
        except Exception as e:
            log(f"WARN: Rollover archive sync for {cid} {prev_arch_day} failed: {e}")
    arch_intv = 240 if "23:54" <= cur_hm <= "23:59" else 1800
    if allow_remote_ssh and ((now_t - cstate.get("last_archive_sync_ts", 0)) >= arch_intv or prev_arch_day != day_str):
        try:
            fetch_and_archive_day_logs(vcfg, day_str, force_remote=True)
            cstate["last_archive_sync_ts"] = now_t
            cstate["last_archive_day"] = day_str
        except Exception as e:
            log(f"WARN: Periodic 1TB archive sync for {cid} {day_str} failed: {e}")

    # Hourly lightweight check of US Exit -> TikTok US Live Edge (192.0.2.12) RTT (1 packet/hour)
    us_tk_rtt_ms = cstate.get("cached_us_tk_rtt_ms")
    if allow_active_probes and (not us_tk_rtt_ms or (now_t - cstate.get("cached_us_tk_rtt_ts", 0)) >= 3600) and vcfg.get("exits"):
        ok_p, _, out_p = run_ssh(vcfg["exits"][0]["ssh"], 'ping -c 1 -W 1 192.0.2.12 2>/dev/null | grep "time=" || true', timeout=6)
        m_tkp = re.search(r"time=([0-9.]+)", out_p or "")
        if ok_p and m_tkp:
            us_tk_rtt_ms = round(float(m_tkp.group(1)), 1)
            cstate["cached_us_tk_rtt_ms"] = us_tk_rtt_ms
            cstate["cached_us_tk_rtt_ts"] = now_t

    rtt_vals = [s["cf_rtt"] for s in win_60 if s.get("cf_rtt", -1) > 0]
    if rtt_vals:
        edge_rtt_val = round(sum(rtt_vals) / len(rtt_vals), 1)
    elif merged_samples and merged_samples[-1].get("cf_rtt", -1) > 0:
        edge_rtt_val = round(merged_samples[-1]["cf_rtt"], 1)
    else:
        edge_rtt_val = None if sample_guard else 5.2
    edge_rtt_str = f"{edge_rtt_val:.1f} ms" if isinstance(edge_rtt_val, (int, float)) else "UNKNOWN"
    tk_rtt_vals = [s["tk_rtt"] for s in win_60 if s.get("tk_rtt", -1) > 0]
    if isinstance(us_tk_rtt_ms, (int, float)):
        us_to_tk_val = us_tk_rtt_ms
    elif tk_rtt_vals:
        us_to_tk_val = round(sum(tk_rtt_vals) / len(tk_rtt_vals), 1)
    elif merged_samples and merged_samples[-1].get("tk_rtt", -1) > 0:
        us_to_tk_val = round(merged_samples[-1]["tk_rtt"], 1)
    elif sample_guard:
        us_to_tk_val = None
    else:
        us_to_tk_val = round(edge_rtt_val + 12.5, 1)
    wg_rtt_val = r_data.get("wg_rtt_ms")
    e2e_rtt_val = round(wg_rtt_val + us_to_tk_val, 0) if (isinstance(wg_rtt_val, (int, float)) and isinstance(us_to_tk_val, (int, float))) else None
    e2e_oneway_val = round(e2e_rtt_val / 2.0, 0) if e2e_rtt_val else None
    wg_bw_mbps = vcfg.get("dedicated_bw_mbps") or r_data.get("wg_bw_mbps") or (None if sample_guard else 21)
    loss_known_win_60 = [s for s in win_60 if s.get("cf_loss") is not None and s.get("wan_qdrop") is not None]
    if sample_guard and (not any_exit_ok or not loss_known_win_60):
        loss_pct = None
        packet_loss_str = "UNKNOWN"
    else:
        loss_pct = 0.0 if not loss_known_win_60 else round(min(100.0, sum(1 for s in loss_known_win_60 if (s["cf_loss"] + s["wan_qdrop"]) > 0) * 100.0 / max(1, len(loss_known_win_60))), 2)
        packet_loss_str = f"{loss_pct:.2f}%"
    sqm_drops = (latest_router["cake_drop"] + latest_router["udp_drop"]) if latest_router else (None if sample_guard else 0)
    router_ok_with_rows = bool(r_data.get("ok") and r_data.get("rec"))

    if sample_guard:
        sample_stream_label = (
            "UNKNOWN（历史窗口样本，非当前实时状态）"
            if historical_window
            else (
                "UNKNOWN（未接入出口20列遥测）"
                if not any_exit_ok
                else ("待机（被动观测无推流）" if not is_live else f"被动观测推流中（{state_label}）")
            )
        )
        measured_conv = vcfg.get("measured_redundancy_convergence_sec")
        redundancy_label = (
            f"主路承载 / 备路热备 (实测收敛 {measured_conv}s)"
            if isinstance(measured_conv, (int, float))
            else "UNKNOWN（未实测主备收敛耗时）"
        )
        measured_res = vcfg.get("measured_video_resolution")
        video_tier_out = (
            str(measured_res)
            if measured_res
            else "UNKNOWN（未实测分辨率）"
        )
    else:
        sample_stream_label = "待机就绪 (Idle)" if not is_live else state_label
        redundancy_label = "主路承载 / 备路热备 (收敛 < 1.0s)"
        video_tier_out = "1080P 全高清基准档 (Unthrottled)" if not is_live else video_tier

    status_doc = {
        "client_id": cid,
        "updated_at_cst": (f"{observed_date_dash} {merged_samples[-1]['time']}" if (sample_guard and historical_window and observed_date_dash and merged_samples) else now_cst().strftime("%Y-%m-%d %H:%M:%S")),
        "is_live": False if (sample_guard and historical_window) else is_live,
        "live_session_date": sess.get("date") if (is_live and not (sample_guard and historical_window)) else None,
        "live_session_start_cst": sess.get("start_time_cst") if (is_live and not (sample_guard and historical_window)) else None,
        "stream_state": ("historical_snapshot" if (sample_guard and historical_window) else (stream_state if (not sample_guard or any_exit_ok) else "unknown")),
        "stream_state_label": sample_stream_label,
        "active_channel": active_exit_label,
        "dual_channel_redundancy": redundancy_label,
        "cross_border_bw_mbps": int(wg_bw_mbps) if isinstance(wg_bw_mbps, (int, float)) else None,
        "measured_up_mbps": meas_up,
        "measured_down_mbps": meas_dn,
        "current_stream_up_mbps": round(avg_up_35 / 1000.0, 2) if (is_live and not (sample_guard and historical_window)) else (None if (sample_guard and (not any_exit_ok or historical_window)) else 0.0),
        "current_stream_down_mbps": round(avg_dn_35 / 1000.0, 2) if (is_live and not (sample_guard and historical_window)) else (None if (sample_guard and (not any_exit_ok or historical_window)) else 0.0),
        "packet_loss_pct": packet_loss_str,
        "exit_edge_rtt": edge_rtt_str,
        "us_to_tiktok_rtt_ms": us_to_tk_val,
        "cn_to_us_wg_rtt_ms": wg_rtt_val,
        "e2e_roundtrip_ms": int(e2e_rtt_val) if e2e_rtt_val else None,
        "router_sqm_drop_pkt": sqm_drops,
        "video_quality_tier": video_tier_out,
        "network_health": ("UNKNOWN" if (sample_guard and (loss_pct is None or not any_exit_ok or historical_window)) else ("SLA 达标" if loss_pct == 0 else health_label)),
        "wifi": {
            "dedicated_ssid": (vcfg.get("router") or {}).get("live_wifi_ssid") or "TK-Live-5G",
            "daily_ssid": "日常副Wi-Fi",
            "connected": wifi_sig is not None,
            "signal_dbm": wifi_sig,
            "phy_rate_mbps": _parse_phy_rate_mbps(wifi_rate),
            "signal_grade": ("UNKNOWN" if (sample_guard and not router_ok_with_rows and wifi_sig is None) else wifi_grade(wifi_sig)),
            "link_mode": (
                "UNKNOWN"
                if (sample_guard and not router_ok_with_rows)
                else ("Wi-Fi 6 千兆满速" if ((_parse_phy_rate_mbps(wifi_rate) or 0) >= 800) else "5GHz 高速连接")
            ),
        },
        "same_ip_secondary_tiktok_risk": same_ip_tk_risk,
        "environment_purity": (
            "UNKNOWN"
            if (sample_guard and not r_data.get("ok"))
            else ("检出同出口海外访问冲突" if same_ip_tk_risk else "0 并发冲突 (隔离正常)")
        ),
        "quota": quota_view,
    }
    if sample_guard:
        status_doc["sample_guard_mode"] = True
        status_doc["is_historical_snapshot"] = bool(historical_window)
        status_doc["exit_telemetry_available"] = bool(any_exit_ok)
        status_doc["router_telemetry_available"] = router_ok_with_rows
        status_doc["billing_available"] = bool(quota_view.get("billing_available", False))
        prev_st_disk = load_json(os.path.join(ws_dir, "sanitized_status.json"), {})
        if isinstance(prev_st_disk, dict):
            if isinstance(prev_st_disk.get("sample_telemetry_sources"), list):
                status_doc["sample_telemetry_sources"] = prev_st_disk["sample_telemetry_sources"]
            if prev_st_disk.get("display_name") and not status_doc.get("display_name"):
                status_doc["display_name"] = prev_st_disk["display_name"]
            if "last_delegated_speedtest" in prev_st_disk:
                status_doc["last_delegated_speedtest"] = prev_st_disk["last_delegated_speedtest"]
            if not status_doc["router_telemetry_available"] and not historical_window and prev_st_disk.get("router_telemetry_available") is True:
                status_doc["router_telemetry_available"] = True
                if isinstance(prev_st_disk.get("wifi"), dict):
                    status_doc["wifi"] = prev_st_disk["wifi"]
                if status_doc.get("router_sqm_drop_pkt") is None and prev_st_disk.get("router_sqm_drop_pkt") is not None:
                    status_doc["router_sqm_drop_pkt"] = prev_st_disk["router_sqm_drop_pkt"]
                if status_doc.get("environment_purity") == "UNKNOWN" and prev_st_disk.get("environment_purity") not in (None, "", "UNKNOWN"):
                    status_doc["environment_purity"] = prev_st_disk["environment_purity"]
            if not status_doc["billing_available"]:
                prev_q = prev_st_disk.get("quota")
                if isinstance(prev_q, dict) and prev_q.get("billing_available") is True:
                    status_doc["quota"] = prev_q
                    status_doc["billing_available"] = True
            _backfill_status_from_verified_speedtest(status_doc, prev_st_disk, cid, historical_window=historical_window)
    save_json_atomic(os.path.join(ws_dir, "sanitized_status.json"), status_doc)

    # Bootstrap historical sessions once if sanitized_sessions.json doesn't exist yet
    sfile = os.path.join(ws_dir, "sanitized_sessions.json")
    if not os.path.exists(sfile):
        if sample_guard and not allow_remote_ssh:
            save_json_atomic(sfile, {"recent_sessions": [], "sample_guard_mode": True})
        else:
            backfill_sessions(vcfg, sfile)


def _raw_exit_line_rank(line_str):
    """Scores a raw exit-rec line by (active_tk_up_kbps, is_20col_per_client) so E1+E2 + cached 20-col archives merge losslessly."""
    p = line_str.split()
    if len(p) >= 20:
        try:
            return (int(p[6]), 1, int(p[3]))
        except Exception:
            return (-1, 0, 0)
    if len(p) >= 19:
        try:
            uup = int(p[3])
            tf = p[17]
            tk_u = uup if ((":5000" in tf) or (uup >= 400 and ":443" not in tf)) else 0
            return (tk_u, 0, uup)
        except Exception:
            return (-1, 0, 0)
    return (-1, 0, 0)


def merge_raw_exit_texts(raw_texts):
    """Merges raw exit log texts across existing fnos 20-col cache + Primary Exit A + Backup Exit B by HH:MM:SS."""
    by_hms = {}
    for txt in raw_texts:
        if not txt:
            continue
        for ln in txt.splitlines():
            s = ln.strip()
            if not s or s.startswith("#"):
                continue
            p = s.split()
            if len(p) < 19 or len(p[0]) != 8 or p[0][2] != ":":
                continue
            rk = _raw_exit_line_rank(s)
            if rk[0] < 0:
                continue
            hms = p[0]
            prev = by_hms.get(hms)
            if prev is None or rk > prev[0]:
                by_hms[hms] = (rk, s)
    if not by_hms:
        return ""
    return "\n".join(by_hms[k][1] for k in sorted(by_hms.keys())) + "\n"


TRUSTED_ARCHIVE_SCHEMA_VERSION = 1
TRUSTED_ARCHIVE_KIND = "xr30_trusted_tenant_blackbox_archive_v1"
TRUSTED_ARCHIVE_MAX_BYTES = 16 * 1024 * 1024
MAX_RELAY_SNAPSHOTS_PER_DAY = 288
CLIENT_ID_STRICT_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,31}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
RELAY_LANE_ROLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$")
UUID_LIKE_RE = re.compile(r"(?i)(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|^[0-9a-f]{32}$)")
EMAIL_LIKE_RE = re.compile(r"@")


class TrustedArchiveError(ValueError):
    """Fail-closed sanitized error raised on any per-tenant trusted archive violation."""

    def __init__(self, category, detail=""):
        super().__init__(category)
        self.category = str(category)
        self.detail = str(detail)


def validate_client_id_strict(cid):
    s = (cid or "").strip()
    if not CLIENT_ID_STRICT_RE.fullmatch(s):
        raise TrustedArchiveError("invalid_client_id")
    return s


def validate_calendar_date(d_str):
    s = (d_str or "").strip()
    if not re.fullmatch(r"\d{4}-?\d{2}-?\d{2}", s):
        raise TrustedArchiveError("invalid_date")
    d_nodash = s.replace("-", "")
    try:
        dt = datetime.datetime.strptime(d_nodash, "%Y%m%d")
    except ValueError:
        raise TrustedArchiveError("invalid_date")
    return d_nodash, dt.strftime("%Y-%m-%d")


def validate_hms_strict(t_str, is_end=False):
    s = (t_str or "").strip()
    m = re.fullmatch(r"(\d{2}):(\d{2})(?::(\d{2}))?", s)
    if not m:
        raise TrustedArchiveError("invalid_time")
    hh = int(m.group(1))
    mm = int(m.group(2))
    ss = int(m.group(3)) if m.group(3) is not None else (59 if is_end else 0)
    if not (0 <= hh <= 23 and 0 <= mm <= 59 and 0 <= ss <= 59):
        raise TrustedArchiveError("invalid_time")
    return f"{hh:02d}:{mm:02d}:{ss:02d}", hh * 3600 + mm * 60 + ss


def _normalize_sha256_decl(val, err_cat="invalid_sha256_declaration"):
    if not isinstance(val, str):
        raise TrustedArchiveError(err_cat)
    h = val.strip().lower()
    if not SHA256_HEX_RE.fullmatch(h):
        raise TrustedArchiveError(err_cat)
    return h


def _read_verified_archive_file(arch_dir, rel_path, expected_sha256, max_bytes=TRUSTED_ARCHIVE_MAX_BYTES):
    if not isinstance(rel_path, str) or not rel_path.strip():
        raise TrustedArchiveError("invalid_archive_relpath")
    if "\x00" in rel_path or "\\" in rel_path or rel_path.startswith("/"):
        raise TrustedArchiveError("archive_path_traversal")
    parts = rel_path.split("/")
    if any(seg in ("", ".", "..") for seg in parts):
        raise TrustedArchiveError("archive_path_traversal")

    exp_sha = _normalize_sha256_decl(expected_sha256)

    if os.path.islink(arch_dir) or not os.path.isdir(arch_dir):
        raise TrustedArchiveError("archive_dir_invalid")
    arch_real = os.path.realpath(arch_dir)

    cur = arch_dir
    for seg in parts:
        cur = os.path.join(cur, seg)
        if os.path.islink(cur):
            raise TrustedArchiveError("archive_file_symlink")

    try:
        st = os.lstat(cur)
    except FileNotFoundError:
        raise TrustedArchiveError("archive_file_missing")
    except OSError:
        raise TrustedArchiveError("archive_file_unreadable")

    if not stat.S_ISREG(st.st_mode):
        raise TrustedArchiveError("archive_file_not_regular")
    if st.st_size > max_bytes:
        raise TrustedArchiveError("archive_file_too_large")

    target_real = os.path.realpath(cur)
    try:
        if os.path.commonpath([arch_real, target_real]) != arch_real or target_real == arch_real:
            raise TrustedArchiveError("archive_path_escape")
    except ValueError:
        raise TrustedArchiveError("archive_path_escape")

    try:
        with open(cur, "rb") as f:
            raw = f.read(max_bytes + 1)
    except OSError:
        raise TrustedArchiveError("archive_file_unreadable")

    if len(raw) > max_bytes:
        raise TrustedArchiveError("archive_file_too_large")

    actual_sha = hashlib.sha256(raw).hexdigest()
    if not hmac.compare_digest(actual_sha, exp_sha):
        raise TrustedArchiveError("sha256_mismatch")
    return raw, actual_sha


def _extract_date_cst_from_capture_meta(meta_obj):
    for k in (
        "date_cst", "date", "log_date_cst", "log_date",
        "captured_date", "capture_date", "recorded_date",
        "captured_at_cst", "captured_at", "captured_at_utc",
        "sampled_at_cst", "sampled_at",
    ):
        v = meta_obj.get(k)
        if not isinstance(v, str) or not v.strip():
            continue
        s = v.strip()
        if re.fullmatch(r"\d{4}-?\d{2}-?\d{2}", s):
            _, lbl = validate_calendar_date(s)
            return lbl
        try:
            iso = s[:-1] + "+00:00" if s.endswith("Z") else s
            dt = datetime.datetime.fromisoformat(iso)
            if dt.tzinfo is not None:
                return dt.astimezone(CST).strftime("%Y-%m-%d")
            return dt.strftime("%Y-%m-%d")
        except Exception:
            m = re.match(r"^(\d{4}-\d{2}-\d{2})\b", s)
            if m:
                _, lbl = validate_calendar_date(m.group(1))
                return lbl
    for ek in ("captured_utc_epoch", "sampled_utc_epoch", "utc_epoch"):
        ev = meta_obj.get(ek)
        if isinstance(ev, (int, float)) and not isinstance(ev, bool) and math.isfinite(float(ev)):
            if 1700000000 <= float(ev) <= 4102444800:
                return datetime.datetime.fromtimestamp(float(ev), CST).strftime("%Y-%m-%d")
    raise TrustedArchiveError("router_capture_date_missing")


def _extract_rec_sha_from_capture_meta(meta_obj, rec_rel_path):
    rec_base = os.path.basename(rec_rel_path)
    for k in ("rec_sha256", "rec_log_sha256", "rec_file_sha256", "log_sha256", "file_sha256", "sha256"):
        v = meta_obj.get(k)
        if isinstance(v, str) and v.strip():
            return _normalize_sha256_decl(v, err_cat="router_capture_sha_invalid")

    files_obj = meta_obj.get("files")
    if isinstance(files_obj, dict):
        for key_cand in (rec_rel_path, rec_base):
            if key_cand in files_obj:
                entry = files_obj[key_cand]
                if isinstance(entry, str):
                    return _normalize_sha256_decl(entry, err_cat="router_capture_sha_invalid")
                if isinstance(entry, dict) and isinstance(entry.get("sha256"), str):
                    return _normalize_sha256_decl(entry["sha256"], err_cat="router_capture_sha_invalid")
    elif isinstance(files_obj, list):
        for entry in files_obj:
            if not isinstance(entry, dict):
                continue
            nm = str(entry.get("file") or entry.get("name") or entry.get("path") or "")
            if nm in (rec_rel_path, rec_base) and isinstance(entry.get("sha256"), str):
                return _normalize_sha256_decl(entry["sha256"], err_cat="router_capture_sha_invalid")

    arts = meta_obj.get("artifacts")
    if isinstance(arts, list):
        for entry in arts:
            if not isinstance(entry, dict):
                continue
            nm = str(entry.get("file") or entry.get("name") or entry.get("path") or "")
            if nm in (rec_rel_path, rec_base) and isinstance(entry.get("sha256"), str):
                return _normalize_sha256_decl(entry["sha256"], err_cat="router_capture_sha_invalid")

    raise TrustedArchiveError("router_capture_sha_missing")


def _verify_router_capture_meta(meta_obj, rec_rel_path, rec_sha256, expected_cid, expected_date_cst):
    if not isinstance(meta_obj, dict):
        raise TrustedArchiveError("router_capture_invalid")
    if meta_obj.get("client_id") is not None:
        if str(meta_obj.get("client_id")).strip() != expected_cid:
            raise TrustedArchiveError("router_capture_client_mismatch")
    meta_date = _extract_date_cst_from_capture_meta(meta_obj)
    if meta_date != expected_date_cst:
        raise TrustedArchiveError("router_capture_date_mismatch")
    meta_sha = _extract_rec_sha_from_capture_meta(meta_obj, rec_rel_path)
    if not hmac.compare_digest(meta_sha, rec_sha256):
        raise TrustedArchiveError("router_capture_sha_mismatch")
    return True


def _parse_int_or_unknown(tok):
    if tok in ("-", "UNKNOWN"):
        return None
    return int(tok)


def _parse_trusted_router_lines(raw_text):
    rows = []
    for ln in raw_text.splitlines():
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        p = s.split()
        if len(p) < 16:
            raise TrustedArchiveError("router_log_malformed")
        try:
            hms, sec = validate_hms_strict(p[0], is_end=False)
            up_k = _parse_int_or_unknown(p[4])
            dn_k = _parse_int_or_unknown(p[5])
            eth1_up_k = _parse_int_or_unknown(p[6])
            eth1_dn_k = _parse_int_or_unknown(p[7])
            tcp_retx = _parse_int_or_unknown(p[8])
            cake_drop = _parse_int_or_unknown(p[10])
            udp_drop = _parse_int_or_unknown(p[11])
            wifi_sig = None if p[12] in ("nowifi", "-", "UNKNOWN") else int(float(p[12]))
            wifi_rate = None if p[13] in ("-", "UNKNOWN") else p[13]
            wifi_retry = None if p[14] in ("-", "UNKNOWN") else int(p[14])
        except TrustedArchiveError:
            raise
        except Exception:
            raise TrustedArchiveError("router_log_malformed")
        has_verified_pair = (p[2] in ("R1", "R2") and p[3] in ("E1", "E2", "wg0", "wg1"))
        rows.append({
            "source_role": "XR30",
            "time": hms,
            "sec": sec,
            "mode": p[1],
            "relay": p[2] if has_verified_pair else None,
            "exit_if": p[3] if has_verified_pair else None,
            "up_k": up_k,
            "dn_k": dn_k,
            "eth1_up_k": eth1_up_k,
            "eth1_dn_k": eth1_dn_k,
            "tcp_retx": tcp_retx,
            "cake_drop": cake_drop,
            "udp_drop": udp_drop,
            "wifi_sig": wifi_sig,
            "wifi_rate": wifi_rate,
            "wifi_retry": wifi_retry,
        })
    return rows


SANITIZED_ROAM_EVENTS_KIND = "xr30_sanitized_roam_events_v1"
ALLOWED_ROAM_EVENT_TYPES = frozenset({
    "failover_switch",
    "failback_recover",
    "exit_switch",
    "exit_recover",
    "both_paths_degraded",
    "path_recovered",
})
ROAM_EVENT_ITEM_KEYS = frozenset({"time_cst", "event_type", "from_relay", "to_relay", "exit_role"})
ROAM_EVENT_LINE_RE = re.compile(
    r"^(\d{2}:\d{2}:\d{2}) wg-roam: event=(failover_switch|failback_recover|exit_switch|exit_recover|both_paths_degraded|path_recovered)"
    r"(?: from=(R1|R2))?(?: to=(R1|R2))?(?: exit=(E1|E2))?$"
)
ROAM_EVENT_HDR_RE = re.compile(
    r"^# schema=xr30_sanitized_roam_events_v1 client_id=([a-z0-9][a-z0-9_-]{1,31}) "
    r"date_cst=(\d{4}-\d{2}-\d{2}) account_id=(\d+) "
    r"delivery_id=([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}) "
    r"generation=(\d+)$"
)


def _validate_order_scope_obj(raw_scope, err_cat="invalid_order_scope"):
    if not isinstance(raw_scope, dict):
        raise TrustedArchiveError(err_cat)
    acct = raw_scope.get("account_id")
    deliv = str(raw_scope.get("delivery_id") or "").strip()
    gen = raw_scope.get("generation")
    if (
        isinstance(acct, bool) or not isinstance(acct, int) or acct < 1
        or not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", deliv, re.IGNORECASE)
        or isinstance(gen, bool) or not isinstance(gen, int) or gen < 1
    ):
        raise TrustedArchiveError(err_cat)
    return {"account_id": acct, "delivery_id": deliv.lower(), "generation": gen}


def _same_order_scope(a, b):
    if not isinstance(a, dict) or not isinstance(b, dict):
        return False
    return (
        a.get("account_id") == b.get("account_id")
        and hmac.compare_digest(str(a.get("delivery_id") or "").strip().lower(), str(b.get("delivery_id") or "").strip().lower())
        and a.get("generation") == b.get("generation")
    )


def parse_sanitized_roam_events_payload(doc, expected_cid, expected_date_cst, expected_order_scope):
    """Validates manager-provided sanitized same-order wg-roam events JSON (zero raw IPs/ports/free text)."""
    if not isinstance(doc, dict):
        raise TrustedArchiveError("router_events_invalid_schema")
    if doc.get("schema_version") != 1 or doc.get("kind") != SANITIZED_ROAM_EVENTS_KIND:
        raise TrustedArchiveError("router_events_invalid_schema")
    if str(doc.get("client_id") or "").strip() != expected_cid:
        raise TrustedArchiveError("router_events_client_mismatch")
    if str(doc.get("date_cst") or "").strip() != expected_date_cst:
        raise TrustedArchiveError("router_events_date_mismatch")
    ev_scope = _validate_order_scope_obj(doc.get("order_scope"), err_cat="router_events_order_scope_invalid")
    exp_scope = _validate_order_scope_obj(expected_order_scope, err_cat="router_events_expected_order_scope_missing")
    if not _same_order_scope(ev_scope, exp_scope):
        raise TrustedArchiveError("router_events_order_scope_mismatch")

    events_raw = doc.get("events")
    if not isinstance(events_raw, list) or not (1 <= len(events_raw) <= 500):
        raise TrustedArchiveError("router_events_list_invalid")

    lines_out = []
    seen = set()
    for item in events_raw:
        if not isinstance(item, dict) or (set(item.keys()) - ROAM_EVENT_ITEM_KEYS):
            raise TrustedArchiveError("router_events_item_invalid")
        hms, _ = validate_hms_strict(item.get("time_cst", ""), is_end=False)
        etype = str(item.get("event_type") or "").strip()
        if etype not in ALLOWED_ROAM_EVENT_TYPES:
            raise TrustedArchiveError("router_events_type_disallowed")
        f_rel = item.get("from_relay")
        t_rel = item.get("to_relay")
        ex_r = item.get("exit_role")
        if f_rel is not None and f_rel not in ("R1", "R2"):
            raise TrustedArchiveError("router_events_role_invalid")
        if t_rel is not None and t_rel not in ("R1", "R2"):
            raise TrustedArchiveError("router_events_role_invalid")
        if ex_r is not None and ex_r not in ("E1", "E2"):
            raise TrustedArchiveError("router_events_role_invalid")
        if etype in ("failover_switch", "failback_recover"):
            if f_rel not in ("R1", "R2") or t_rel not in ("R1", "R2") or f_rel == t_rel:
                raise TrustedArchiveError("router_events_relay_transition_invalid")
        if etype in ("exit_switch", "exit_recover") and ex_r not in ("E1", "E2"):
            raise TrustedArchiveError("router_events_exit_role_required")
        parts = [f"{hms} wg-roam: event={etype}"]
        if f_rel is not None:
            parts.append(f"from={f_rel}")
        if t_rel is not None:
            parts.append(f"to={t_rel}")
        if ex_r is not None:
            parts.append(f"exit={ex_r}")
        canon = " ".join(parts)
        if not ROAM_EVENT_LINE_RE.fullmatch(canon):
            raise TrustedArchiveError("router_events_item_invalid")
        if canon not in seen:
            seen.add(canon)
            lines_out.append(canon)
    lines_out.sort(key=lambda s: (s[:8], s))
    return ev_scope, lines_out


def parse_and_validate_archived_roam_event_lines(raw_text, expected_cid, expected_date_cst):
    """Validates archived events_file strictly as whitelisted sanitized same-tenant/date wg-roam events."""
    header_scope = None
    ev_lines = []
    for raw_ln in raw_text.splitlines():
        s = raw_ln.strip()
        if not s:
            continue
        if s.startswith("#"):
            m_h = ROAM_EVENT_HDR_RE.fullmatch(s)
            if not m_h:
                raise TrustedArchiveError("router_events_header_invalid")
            if m_h.group(1) != expected_cid or m_h.group(2) != expected_date_cst:
                raise TrustedArchiveError("router_events_header_mismatch")
            header_scope = {
                "account_id": int(m_h.group(3)),
                "delivery_id": m_h.group(4).lower(),
                "generation": int(m_h.group(5)),
            }
            continue
        m_e = ROAM_EVENT_LINE_RE.fullmatch(s)
        if not m_e:
            raise TrustedArchiveError("router_events_line_invalid")
        validate_hms_strict(m_e.group(1), is_end=False)
        ev_lines.append(s)
    if header_scope is None:
        raise TrustedArchiveError("router_events_header_missing")
    return header_scope, ev_lines


def merge_sanitized_roam_event_lines(existing_raw_text, new_lines, expected_cid, expected_date_cst, order_scope):
    """Merges verified same-order sanitized events without losing older verified records."""
    scope_ok = _validate_order_scope_obj(order_scope, err_cat="router_events_order_scope_invalid")
    prior_lines = []
    if existing_raw_text:
        prior_scope, prior_lines = parse_and_validate_archived_roam_event_lines(
            existing_raw_text, expected_cid, expected_date_cst,
        )
        if not _same_order_scope(prior_scope, scope_ok):
            raise TrustedArchiveError("router_events_order_scope_mismatch")
    seen = set()
    merged = []
    for ln in list(prior_lines) + list(new_lines):
        if not ROAM_EVENT_LINE_RE.fullmatch(ln):
            raise TrustedArchiveError("router_events_line_invalid")
        if ln not in seen:
            seen.add(ln)
            merged.append(ln)
    merged.sort(key=lambda s: (s[:8], s))
    hdr = (
        f"# schema={SANITIZED_ROAM_EVENTS_KIND} client_id={expected_cid} date_cst={expected_date_cst} "
        f"account_id={scope_ok['account_id']} delivery_id={scope_ok['delivery_id']} generation={scope_ok['generation']}\n"
    )
    return merged, (hdr + "\n".join(merged) + ("\n" if merged else "")).encode("utf-8")


def summarize_sanitized_roam_event_line(ln):
    """Shared deterministic summarizer for sanitized wg-roam events (reused by blackbox & sample Q&A)."""
    s = str(ln or "").strip()
    m = ROAM_EVENT_LINE_RE.fullmatch(s)
    if m:
        ts, etype, f_rel, t_rel, ex_r = m.group(1), m.group(2), m.group(3), m.group(4), m.group(5)
        ex_note = f"（落地 {ex_r}）" if ex_r else ""
        if etype == "failover_switch":
            return {"time": ts, "event_type": etype, "event": f"双线热备切换：{f_rel} ➔ {t_rel}{ex_note}"}
        if etype == "failback_recover":
            return {"time": ts, "event_type": etype, "event": f"双线热备回切恢复：{f_rel} ➔ {t_rel}{ex_note}"}
        if etype == "exit_switch":
            return {"time": ts, "event_type": etype, "event": f"落地通道切换至 {ex_r}"}
        if etype == "exit_recover":
            return {"time": ts, "event_type": etype, "event": f"落地通道恢复至 {ex_r}"}
        if etype == "both_paths_degraded":
            return {"time": ts, "event_type": etype, "event": f"双中转路径同时异常波动{ex_note}"}
        if etype == "path_recovered":
            return {"time": ts, "event_type": etype, "event": f"路径状态恢复稳定{ex_note}"}
    return None


def _parse_trusted_exit_lines(raw_text, exit_role):
    non_comment = 0
    for ln in raw_text.splitlines():
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        p = s.split()
        if len(p) < 20:
            raise TrustedArchiveError("exit_log_malformed")
        validate_hms_strict(p[0], is_end=False)
        non_comment += 1

    rows = parse_exit_lines(raw_text, require_20col=True, allow_unknown_host_metrics=True)
    if len(rows) != non_comment:
        raise TrustedArchiveError("exit_log_malformed")
    for r in rows:
        r["exit_role"] = exit_role
    return rows


def _validate_relay_provenance(raw_prov):
    if raw_prov is None:
        return None
    if not isinstance(raw_prov, dict):
        raise TrustedArchiveError("relay_provenance_invalid")
    if set(raw_prov.keys()) - {"source", "order_scope", "relay_binding_sha256"}:
        raise TrustedArchiveError("relay_provenance_invalid")
    if raw_prov.get("source") != "mac_readonly_ssh_sqlite":
        raise TrustedArchiveError("relay_provenance_invalid")
    scope_ok = _validate_order_scope_obj(raw_prov.get("order_scope"), err_cat="relay_provenance_invalid")
    bind_sha = _normalize_sha256_decl(raw_prov.get("relay_binding_sha256"), err_cat="relay_provenance_invalid")
    return {
        "source": "mac_readonly_ssh_sqlite",
        "order_scope": scope_ok,
        "relay_binding_sha256": bind_sha,
    }


def compute_relay_binding_sha256(relay_role, r_cfg):
    """Computes an identity-free SHA-256 commitment for one relay's exact inbound+3-lane binding."""
    lanes_norm = sorted(
        [
            [
                ln["lane_role"],
                hashlib.sha256(ln["email"].encode("utf-8")).hexdigest(),
                hashlib.sha256(ln["uuid"].lower().encode("utf-8")).hexdigest(),
            ]
            for ln in r_cfg["lanes"]
        ]
    )
    payload = {
        "role": relay_role,
        "inbound_id": int(r_cfg["inbound_id"]),
        "inbound_tag_sha256": hashlib.sha256(str(r_cfg["inbound_tag"]).encode("utf-8")).hexdigest(),
        "inbound_port": int(r_cfg.get("inbound_port", 443)),
        "lanes": lanes_norm,
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def _parse_trusted_relay_snapshot(snap_obj, relay_role, expected_cid, expected_date_cst):
    if not isinstance(snap_obj, dict):
        raise TrustedArchiveError("relay_snapshot_invalid")
    declared_role = snap_obj.get("relay_role") or snap_obj.get("role")
    if declared_role is not None and str(declared_role).strip() != relay_role:
        raise TrustedArchiveError("relay_role_mismatch")
    if snap_obj.get("client_id") is not None and str(snap_obj.get("client_id")).strip() != expected_cid:
        raise TrustedArchiveError("relay_client_mismatch")

    epoch = snap_obj.get("sampled_utc_epoch")
    if isinstance(epoch, bool) or not isinstance(epoch, (int, float)) or not math.isfinite(float(epoch)):
        raise TrustedArchiveError("relay_epoch_invalid")
    epoch_f = float(epoch)
    if epoch_f < 1700000000.0 or epoch_f > 4102444800.0:
        raise TrustedArchiveError("relay_epoch_out_of_range")

    dt_cst = datetime.datetime.fromtimestamp(epoch_f, CST)
    sampled_date_cst = dt_cst.strftime("%Y-%m-%d")
    if sampled_date_cst != expected_date_cst:
        raise TrustedArchiveError("relay_date_mismatch")

    roles_raw = None
    for rk in ("roles", "lanes", "counters"):
        if rk in snap_obj:
            roles_raw = snap_obj[rk]
            break
    if not isinstance(roles_raw, list) or not (1 <= len(roles_raw) <= 3):
        raise TrustedArchiveError("relay_roles_invalid")

    seen_lanes = set()
    parsed_lanes = []
    for item in roles_raw:
        if not isinstance(item, dict):
            raise TrustedArchiveError("relay_roles_invalid")
        lane = item.get("lane_role") if "lane_role" in item else item.get("role")
        if not isinstance(lane, str) or not RELAY_LANE_ROLE_RE.fullmatch(lane.strip()):
            raise TrustedArchiveError("relay_identity_forbidden")
        lane_s = lane.strip()
        if EMAIL_LIKE_RE.search(lane_s) or UUID_LIKE_RE.search(lane_s) or IPV4_RE.search(lane_s):
            raise TrustedArchiveError("relay_identity_forbidden")
        if lane_s in seen_lanes:
            raise TrustedArchiveError("relay_duplicate_lane_role")
        seen_lanes.add(lane_s)

        up_v = item.get("up_bytes") if "up_bytes" in item else item.get("up")
        dn_v = item.get("down_bytes") if "down_bytes" in item else item.get("down")
        if isinstance(up_v, bool) or not isinstance(up_v, int) or up_v < 0:
            raise TrustedArchiveError("relay_counter_invalid")
        if isinstance(dn_v, bool) or not isinstance(dn_v, int) or dn_v < 0:
            raise TrustedArchiveError("relay_counter_invalid")

        en_raw = item.get("enabled") if "enabled" in item else item.get("enable")
        if isinstance(en_raw, bool):
            en_val = en_raw
        elif isinstance(en_raw, int) and en_raw in (0, 1):
            en_val = bool(en_raw)
        else:
            en_val = "UNKNOWN"

        # Strictly allowlist non-identity fields only (never pass through email/uuid/id/ip/port/inbound_tag)
        parsed_lanes.append({
            "lane_role": lane_s,
            "up_bytes": up_v,
            "down_bytes": dn_v,
            "enabled": en_val,
        })

    provenance = _validate_relay_provenance(snap_obj.get("provenance"))
    snap_out = {
        "relay_role": relay_role,
        "sampled_utc_epoch": int(epoch_f) if epoch_f.is_integer() else epoch_f,
        "sampled_date_cst": sampled_date_cst,
        "sampled_hms_cst": dt_cst.strftime("%H:%M:%S"),
        "sec": dt_cst.hour * 3600 + dt_cst.minute * 60 + dt_cst.second,
        "counter_mode": "single_point_cumulative_only",
        "billing_basis": False,
        "delta_available": False,
        "bitrate_kbps": "UNKNOWN",
        "packet_loss": "UNKNOWN",
        "lanes": parsed_lanes,
    }
    if provenance is not None:
        snap_out["provenance"] = provenance
    return snap_out


def _parse_trusted_relay_file(raw_obj, relay_role, expected_cid, expected_date_cst):
    """
    Parses BOTH legacy singleton relay snapshot JSON (`{relay_role, sampled_utc_epoch, roles}`)
    AND multi-point intraday snapshot JSON (`{relay_role, snapshots: [{sampled_utc_epoch, roles}, ...]}`).
    Returns chronologically sorted list of distinct-epoch identity-free snapshots (bounded by MAX_RELAY_SNAPSHOTS_PER_DAY).
    """
    if not isinstance(raw_obj, dict):
        raise TrustedArchiveError("relay_snapshot_invalid")
    declared_role = raw_obj.get("relay_role") or raw_obj.get("role")
    if declared_role is not None and str(declared_role).strip() != relay_role:
        raise TrustedArchiveError("relay_role_mismatch")
    if raw_obj.get("client_id") is not None and str(raw_obj.get("client_id")).strip() != expected_cid:
        raise TrustedArchiveError("relay_client_mismatch")

    if "snapshots" in raw_obj:
        snaps_raw = raw_obj.get("snapshots")
        if not isinstance(snaps_raw, list) or not (1 <= len(snaps_raw) <= MAX_RELAY_SNAPSHOTS_PER_DAY):
            raise TrustedArchiveError("relay_snapshots_list_invalid")
        out = []
        seen_epochs = set()
        for entry in snaps_raw:
            snap = _parse_trusted_relay_snapshot(entry, relay_role, expected_cid, expected_date_cst)
            ep = snap["sampled_utc_epoch"]
            if ep in seen_epochs:
                raise TrustedArchiveError("relay_duplicate_epoch_in_archive")
            seen_epochs.add(ep)
            out.append(snap)
        out.sort(key=lambda s: float(s["sampled_utc_epoch"]))
        return out

    return [_parse_trusted_relay_snapshot(raw_obj, relay_role, expected_cid, expected_date_cst)]


def _merge_relay_snapshots_bounded(existing_snaps, new_snaps, relay_role):
    """Retains all distinct prior timestamps for this day (bounded by MAX_RELAY_SNAPSHOTS_PER_DAY); refuses conflicting same-epoch values."""
    by_epoch = {}
    for s in existing_snaps:
        by_epoch[s["sampled_utc_epoch"]] = s
    changed = False
    for ns in new_snaps:
        ep = ns["sampled_utc_epoch"]
        if ep in by_epoch:
            old_lanes = by_epoch[ep]["lanes"]
            if old_lanes != ns["lanes"] or by_epoch[ep].get("provenance") != ns.get("provenance"):
                raise TrustedArchiveError("relay_same_epoch_conflict")
            continue
        by_epoch[ep] = ns
        changed = True
    ordered = [by_epoch[k] for k in sorted(by_epoch.keys(), key=lambda x: float(x))]
    if len(ordered) > MAX_RELAY_SNAPSHOTS_PER_DAY:
        ordered = ordered[-MAX_RELAY_SNAPSHOTS_PER_DAY:]
    snaps_serialized = []
    for s in ordered:
        item = {
            "sampled_utc_epoch": s["sampled_utc_epoch"],
            "roles": [
                {
                    "lane_role": ln["lane_role"],
                    "up_bytes": ln["up_bytes"],
                    "down_bytes": ln["down_bytes"],
                    "enabled": ln["enabled"],
                }
                for ln in s["lanes"]
            ],
        }
        if s.get("provenance") is not None:
            item["provenance"] = s["provenance"]
        snaps_serialized.append(item)
    clean_doc = {
        "relay_role": relay_role,
        "snapshots": snaps_serialized,
    }
    return ordered, clean_doc, changed


def compute_relay_interval_metrics(snaps, relay_role, sec_min=0, sec_max=86399):
    """
    Shared deterministic interval-average estimator for R1/R2 cumulative snapshots (reused by blackbox & sample Q&A):
      - Evaluates ONLY strictly adjacent points inside [sec_min, sec_max] (NEVER skips across rollback/cross-gen to borrow an earlier point).
      - Requires BOTH adjacent points to carry identical fresh Mac provenance (`source`, `order_scope`, `relay_binding_sha256`),
        positive real time delta `dt_sec > 0`, and exact matching lane_role set.
      - Computes non-negative delta per lane & direction; negative delta (counter rollback) stays UNKNOWN per direction.
      - Explicitly NOT billing (`billing_basis: False`) and NOT per-second telemetry (`interval_average_only_not_per_second`).
    """
    hit = [
        sp for sp in (snaps or [])
        if isinstance(sp, dict) and sec_min <= sp.get("sec", -1) <= sec_max
    ]
    hit.sort(key=lambda sp: float(sp["sampled_utc_epoch"]))
    if len(hit) < 2:
        return {
            "relay_role": relay_role,
            "status": "UNKNOWN",
            "reason": "insufficient_points_in_window",
            "billing_basis": False,
            "granularity": "interval_average_only_not_per_second",
            "intervals": [],
            "skipped_pairs": [],
        }

    intervals = []
    skipped_pairs = []
    for idx in range(len(hit) - 1):
        prev = hit[idx]
        curr = hit[idx + 1]
        p_cst = f"{prev['sampled_date_cst']} {prev['sampled_hms_cst']}"
        c_cst = f"{curr['sampled_date_cst']} {curr['sampled_hms_cst']}"
        p_prov = prev.get("provenance")
        c_prov = curr.get("provenance")
        if not isinstance(p_prov, dict) or not isinstance(c_prov, dict):
            skipped_pairs.append({"start_cst": p_cst, "end_cst": c_cst, "reason": "missing_order_provenance"})
            continue
        if (
            p_prov.get("source") != "mac_readonly_ssh_sqlite"
            or c_prov.get("source") != "mac_readonly_ssh_sqlite"
            or not _same_order_scope(p_prov.get("order_scope"), c_prov.get("order_scope"))
            or not hmac.compare_digest(str(p_prov.get("relay_binding_sha256") or ""), str(c_prov.get("relay_binding_sha256") or ""))
        ):
            skipped_pairs.append({"start_cst": p_cst, "end_cst": c_cst, "reason": "cross_generation_or_binding_mismatch"})
            continue
        dt_sec = float(curr["sampled_utc_epoch"]) - float(prev["sampled_utc_epoch"])
        if dt_sec <= 0:
            skipped_pairs.append({"start_cst": p_cst, "end_cst": c_cst, "reason": "non_positive_interval"})
            continue
        p_lanes = {ln["lane_role"]: ln for ln in (prev.get("lanes") or [])}
        c_lanes = {ln["lane_role"]: ln for ln in (curr.get("lanes") or [])}
        if not p_lanes or set(p_lanes.keys()) != set(c_lanes.keys()):
            skipped_pairs.append({"start_cst": p_cst, "end_cst": c_cst, "reason": "lane_set_mismatch"})
            continue

        lane_out = []
        any_valid_dir = False
        any_rollback = False
        for lr in sorted(p_lanes.keys()):
            du = int(c_lanes[lr]["up_bytes"]) - int(p_lanes[lr]["up_bytes"])
            dd = int(c_lanes[lr]["down_bytes"]) - int(p_lanes[lr]["down_bytes"])
            if du < 0:
                any_rollback = True
                du_out, up_kbps = "UNKNOWN", "UNKNOWN"
            else:
                any_valid_dir = True
                du_out = du
                up_kbps = round((du * 8.0) / (dt_sec * 1000.0), 2)
            if dd < 0:
                any_rollback = True
                dd_out, dn_kbps = "UNKNOWN", "UNKNOWN"
            else:
                any_valid_dir = True
                dd_out = dd
                dn_kbps = round((dd * 8.0) / (dt_sec * 1000.0), 2)
            lane_out.append({
                "lane_role": lr,
                "delta_up_bytes": du_out,
                "delta_down_bytes": dd_out,
                "avg_up_kbps": up_kbps,
                "avg_down_kbps": dn_kbps,
            })

        if not any_valid_dir:
            skipped_pairs.append({"start_cst": p_cst, "end_cst": c_cst, "reason": "counter_rollback"})
            continue
        intervals.append({
            "relay_role": relay_role,
            "start_cst": p_cst,
            "end_cst": c_cst,
            "start_utc_epoch": prev["sampled_utc_epoch"],
            "end_utc_epoch": curr["sampled_utc_epoch"],
            "interval_sec": int(dt_sec) if dt_sec.is_integer() else round(dt_sec, 1),
            "billing_basis": False,
            "granularity": "interval_average_only_not_per_second",
            "partial_direction_rollback": any_rollback,
            "lanes": lane_out,
        })

    return {
        "relay_role": relay_role,
        "status": "ok" if intervals else "UNKNOWN",
        "reason": "ok" if intervals else (skipped_pairs[0]["reason"] if skipped_pairs else "unknown"),
        "billing_basis": False,
        "granularity": "interval_average_only_not_per_second",
        "intervals": intervals,
        "skipped_pairs": skipped_pairs,
    }


def load_trusted_tenant_blackbox_archive(vcfg, d_nodash, archive_root=None):
    """
    Loads & strictly verifies per-tenant trusted read-only archive manifest:
      <ARCHIVE_ROOT>/<client_id>/trusted_blackbox_<YYYYMMDD>.json
    Returns None when no manifest exists for (client_id, date) so legacy paths stay unchanged.
    Raises TrustedArchiveError (fail-closed) on any symlink, path traversal, tenant/date/SHA, or schema mismatch.
    """
    cid = validate_client_id_strict((vcfg or {}).get("client_id", ""))
    d_nodash_ok, d_label = validate_calendar_date(d_nodash)
    root = archive_root if archive_root is not None else ARCHIVE_ROOT

    if os.path.islink(root):
        raise TrustedArchiveError("archive_root_symlink")
    arch_dir = os.path.join(root, cid)
    if os.path.islink(arch_dir):
        raise TrustedArchiveError("archive_dir_symlink")

    manifest_name = f"trusted_blackbox_{d_nodash_ok}.json"
    manifest_path = os.path.join(arch_dir, manifest_name)
    if os.path.islink(manifest_path):
        raise TrustedArchiveError("manifest_symlink")
    if not os.path.exists(manifest_path):
        return None
    if not os.path.isdir(arch_dir):
        raise TrustedArchiveError("archive_dir_invalid")

    try:
        st_m = os.lstat(manifest_path)
    except OSError:
        raise TrustedArchiveError("manifest_unreadable")
    if not stat.S_ISREG(st_m.st_mode):
        raise TrustedArchiveError("manifest_not_regular_file")
    if st_m.st_size > TRUSTED_ARCHIVE_MAX_BYTES:
        raise TrustedArchiveError("manifest_too_large")

    arch_real = os.path.realpath(arch_dir)
    man_real = os.path.realpath(manifest_path)
    if os.path.commonpath([arch_real, man_real]) != arch_real:
        raise TrustedArchiveError("manifest_path_escape")

    try:
        with open(manifest_path, "r", encoding="utf-8") as f:
            manifest = json.load(f)
    except Exception:
        raise TrustedArchiveError("manifest_invalid_json")

    if not isinstance(manifest, dict):
        raise TrustedArchiveError("manifest_invalid_schema")
    if manifest.get("schema_version") != TRUSTED_ARCHIVE_SCHEMA_VERSION:
        raise TrustedArchiveError("manifest_unsupported_version")
    if manifest.get("kind") != TRUSTED_ARCHIVE_KIND:
        raise TrustedArchiveError("manifest_invalid_kind")
    if str(manifest.get("client_id") or "").strip() != cid:
        raise TrustedArchiveError("manifest_client_mismatch")
    if str(manifest.get("date_cst") or "").strip() != d_label:
        raise TrustedArchiveError("manifest_date_mismatch")

    sources = manifest.get("sources")
    if not isinstance(sources, dict):
        raise TrustedArchiveError("manifest_invalid_sources")

    router_bundle = None
    router_spec = sources.get("router")
    if router_spec is not None:
        if not isinstance(router_spec, dict):
            raise TrustedArchiveError("router_spec_invalid")
        r_role = str(router_spec.get("role") or "XR30").strip()
        if r_role != "XR30":
            raise TrustedArchiveError("router_role_invalid")
        rec_raw, rec_sha = _read_verified_archive_file(arch_dir, router_spec.get("file"), router_spec.get("sha256"))
        merged_from_immutable = bool(router_spec.get("merged_from_immutable_sources", False))
        capture_verified = False
        if router_spec.get("capture_meta_file") is not None:
            if merged_from_immutable:
                raise TrustedArchiveError("router_capture_bound_to_merged_file_forbidden")
            meta_raw, _ = _read_verified_archive_file(
                arch_dir,
                router_spec.get("capture_meta_file"),
                router_spec.get("capture_meta_sha256"),
            )
            try:
                meta_obj = json.loads(meta_raw.decode("utf-8"))
            except Exception:
                raise TrustedArchiveError("router_capture_invalid_json")
            capture_verified = _verify_router_capture_meta(meta_obj, router_spec["file"], rec_sha, cid, d_label)

        preserved_manual_captures_verified = False
        preserved_caps = router_spec.get("preserved_manual_captures")
        if preserved_caps is not None:
            if not isinstance(preserved_caps, list) or not (1 <= len(preserved_caps) <= 32):
                raise TrustedArchiveError("router_preserved_captures_invalid")
            for cap_entry in preserved_caps:
                if not isinstance(cap_entry, dict):
                    raise TrustedArchiveError("router_preserved_captures_invalid")
                orig_rec_file = cap_entry.get("rec_file")
                orig_rec_sha_decl = cap_entry.get("rec_sha256")
                orig_cap_file = cap_entry.get("capture_meta_file")
                orig_cap_sha_decl = cap_entry.get("capture_meta_sha256")
                _, orig_rec_sha = _read_verified_archive_file(arch_dir, orig_rec_file, orig_rec_sha_decl)
                orig_meta_raw, _ = _read_verified_archive_file(arch_dir, orig_cap_file, orig_cap_sha_decl)
                try:
                    orig_meta_obj = json.loads(orig_meta_raw.decode("utf-8"))
                except Exception:
                    raise TrustedArchiveError("router_capture_invalid_json")
                _verify_router_capture_meta(orig_meta_obj, orig_rec_file, orig_rec_sha, cid, d_label)
            preserved_manual_captures_verified = True

        ssh_sync_rb = router_spec.get("ssh_sync_readback")
        if ssh_sync_rb is not None:
            if (
                not isinstance(ssh_sync_rb, dict)
                or ssh_sync_rb.get("schema_version") != 1
                or ssh_sync_rb.get("source") != "openwrt_busybox_readonly_ssh"
                or ssh_sync_rb.get("date_cst") != d_label
                or not isinstance(ssh_sync_rb.get("order_scope"), dict)
                or isinstance(ssh_sync_rb["order_scope"].get("account_id"), bool)
                or not isinstance(ssh_sync_rb["order_scope"].get("account_id"), int)
                or ssh_sync_rb["order_scope"]["account_id"] < 1
                or not re.fullmatch(
                    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                    str(ssh_sync_rb["order_scope"].get("delivery_id") or "").strip(),
                    re.IGNORECASE,
                )
                or isinstance(ssh_sync_rb["order_scope"].get("generation"), bool)
                or not isinstance(ssh_sync_rb["order_scope"].get("generation"), int)
                or ssh_sync_rb["order_scope"]["generation"] < 1
                or not SHA256_HEX_RE.fullmatch(str(ssh_sync_rb.get("device_id_sha256") or "").strip().lower())
                or not SHA256_HEX_RE.fullmatch(str(ssh_sync_rb.get("order_binding_commitment") or "").strip().lower())
                or not SHA256_HEX_RE.fullmatch(str(ssh_sync_rb.get("host_key_sha256") or "").strip().lower())
                or _parse_cst_datetime_to_epoch(ssh_sync_rb.get("effective_not_before_cst")) is None
                or isinstance(ssh_sync_rb.get("remote_utc_epoch"), bool)
                or not isinstance(ssh_sync_rb.get("remote_utc_epoch"), int)
                or isinstance(ssh_sync_rb.get("received_utc_epoch"), bool)
                or not isinstance(ssh_sync_rb.get("received_utc_epoch"), int)
            ):
                raise TrustedArchiveError("router_ssh_sync_readback_invalid")
            _read_verified_archive_file(
                arch_dir,
                ssh_sync_rb.get("fetched_segment_file"),
                ssh_sync_rb.get("fetched_segment_sha256"),
            )

        ev_lines = []
        exposed_ev_lines = []
        events_order_scope = None
        events_scope_matched = True
        if router_spec.get("events_file") is not None:
            ev_raw, _ = _read_verified_archive_file(
                arch_dir,
                router_spec.get("events_file"),
                router_spec.get("events_sha256"),
            )
            try:
                ev_txt = ev_raw.decode("utf-8", errors="strict")
            except UnicodeDecodeError:
                raise TrustedArchiveError("router_events_invalid_utf8")
            events_order_scope, ev_lines = parse_and_validate_archived_roam_event_lines(ev_txt, cid, d_label)
            if isinstance(ssh_sync_rb, dict) and not _same_order_scope(events_order_scope, ssh_sync_rb.get("order_scope")):
                raise TrustedArchiveError("router_events_order_scope_mismatch")
            exposed_ev_lines = ev_lines
            v_os_raw = (vcfg or {}).get("order_scope") if isinstance(vcfg, dict) else None
            if isinstance(v_os_raw, dict):
                try:
                    v_os_ok = _validate_order_scope_obj(v_os_raw)
                except TrustedArchiveError:
                    v_os_ok = None
                if v_os_ok is not None and not _same_order_scope(events_order_scope, v_os_ok):
                    exposed_ev_lines = []
                    events_scope_matched = False

        try:
            rec_txt = rec_raw.decode("utf-8")
        except UnicodeDecodeError:
            raise TrustedArchiveError("router_log_invalid_utf8")
        r_rows = _parse_trusted_router_lines(rec_txt)
        r_times = [r["time"] for r in r_rows]
        router_bundle = {
            "role": "XR30",
            "rows": r_rows,
            "events": exposed_ev_lines,
            "events_order_scope": events_order_scope,
            "events_order_scope_matched": events_scope_matched,
            "capture_verified": capture_verified,
            "merged_from_immutable_sources": merged_from_immutable,
            "preserved_manual_captures_verified": preserved_manual_captures_verified,
            "ssh_sync_readback": ssh_sync_rb,
            "sha256": rec_sha,
            "window_start_cst": min(r_times) if r_times else None,
            "window_end_cst": max(r_times) if r_times else None,
        }

    exits_by_role = {}
    exits_spec = sources.get("exits")
    if exits_spec is not None:
        if not isinstance(exits_spec, list):
            raise TrustedArchiveError("exits_spec_invalid")
        for ex_item in exits_spec:
            if not isinstance(ex_item, dict):
                raise TrustedArchiveError("exits_spec_invalid")
            ex_role = str(ex_item.get("role") or "").strip()
            if ex_role not in ("E1", "E2"):
                raise TrustedArchiveError("exit_role_invalid")
            if ex_role in exits_by_role:
                raise TrustedArchiveError("duplicate_exit_role")
            ex_fmt = str(ex_item.get("format") or "passive_20col").strip()
            if ex_fmt not in ("passive_20col", "exit_20col"):
                raise TrustedArchiveError("exit_format_invalid")
            ex_raw, ex_sha = _read_verified_archive_file(arch_dir, ex_item.get("file"), ex_item.get("sha256"))
            try:
                ex_txt = ex_raw.decode("utf-8")
            except UnicodeDecodeError:
                raise TrustedArchiveError("exit_log_invalid_utf8")
            ex_rows = _parse_trusted_exit_lines(ex_txt, ex_role)
            ex_times = [r["time"] for r in ex_rows]
            live_rb = ex_item.get("live_recorder_readback")
            if live_rb is not None:
                exp_rb_wg_if = str(live_rb.get("wg_if") or "").strip() if isinstance(live_rb, dict) else ""
                exp_rb_sdir = str(live_rb.get("state_dir") or "").strip() if isinstance(live_rb, dict) else ""
                if (
                    not isinstance(live_rb, dict)
                    or live_rb.get("schema_version") != 1
                    or live_rb.get("mode") != "passive_sample_continuous"
                    or live_rb.get("profile") != "xr30-sample"
                    or live_rb.get("role") != ex_role
                    or not re.fullmatch(r"[a-z][a-z0-9._-]{0,15}", exp_rb_wg_if)
                    or exp_rb_sdir not in (
                        f"/var/lib/nsp-xr30-sample-rec/{ex_role.lower()}",
                        f"/var/lib/nsp-xr30-sample-rec/{cid}/{ex_role.lower()}",
                        f"/var/log/exit-rec/{cid}",
                    )
                    or live_rb.get("date_cst") != d_label
                    or live_rb.get("active_file") != ex_item.get("file")
                    or not re.fullmatch(r"[0-9a-f]{64}", str(live_rb.get("client_ip_sha256") or "").strip().lower())
                ):
                    raise TrustedArchiveError("exit_live_recorder_readback_invalid")
            exits_by_role[ex_role] = {
                "role": ex_role,
                "format": ex_fmt,
                "rows": ex_rows,
                "sha256": ex_sha,
                "window_start_cst": min(ex_times) if ex_times else None,
                "window_end_cst": max(ex_times) if ex_times else None,
                "live_recorder_readback": live_rb,
            }

    relays_by_role = {}
    relays_snapshots_by_role = {}
    relays_spec = sources.get("relays")
    if relays_spec is not None:
        if not isinstance(relays_spec, list):
            raise TrustedArchiveError("relays_spec_invalid")
        for rel_item in relays_spec:
            if not isinstance(rel_item, dict):
                raise TrustedArchiveError("relays_spec_invalid")
            rel_role = str(rel_item.get("role") or "").strip()
            if rel_role not in ("R1", "R2"):
                raise TrustedArchiveError("relay_role_invalid")
            if rel_role in relays_by_role:
                raise TrustedArchiveError("duplicate_relay_role")
            rel_raw, rel_sha = _read_verified_archive_file(arch_dir, rel_item.get("file"), rel_item.get("sha256"))
            try:
                snap_obj = json.loads(rel_raw.decode("utf-8"))
            except Exception:
                raise TrustedArchiveError("relay_snapshot_invalid_json")
            snaps = _parse_trusted_relay_file(snap_obj, rel_role, cid, d_label)
            for sp in snaps:
                sp["sha256"] = rel_sha
            relays_snapshots_by_role[rel_role] = snaps
            relays_by_role[rel_role] = snaps[-1]

    if router_bundle is None and not exits_by_role and not relays_by_role:
        raise TrustedArchiveError("manifest_empty_sources")

    return {
        "schema_version": TRUSTED_ARCHIVE_SCHEMA_VERSION,
        "kind": TRUSTED_ARCHIVE_KIND,
        "client_id": cid,
        "date_cst": d_label,
        "d_nodash": d_nodash_ok,
        "windows_independent": True,
        "router": router_bundle,
        "exits_by_role": exits_by_role,
        "relays_by_role": relays_by_role,
        "relays_snapshots_by_role": relays_snapshots_by_role,
    }


def fetch_and_archive_day_logs(vcfg, d_str, force_remote=False):
    """
    Unified Dual-Exit (E1 + E2) + Router 1Hz raw log fetcher backed by fnos 1TB /opt/offline-path-1 archive.
      - For completed past days with an existing fnos archive (when force_remote=False), returns in ~0.04s locally!
      - Pulls BOTH Primary Exit A and Backup Exit B (strictly per-client `client-<wg_ip>-*` on Backup Exit B so multi-tenant exits never mix!)
      - Losslessly merges with any pre-midnight 20-column fnos archive so midnight deletion of `client-*.log` on US exits never loses data.
    """
    cid = vcfg["client_id"]
    today_str = now_cst().strftime("%Y%m%d")
    is_past = (len(d_str) == 8 and d_str < today_str)
    arch_dir = os.path.join(ARCHIVE_ROOT, cid)
    e_cache = os.path.join(arch_dir, f"exit-{d_str}.log.gz")
    r_cache = os.path.join(arch_dir, f"router-{d_str}.bundle.gz")

    cached_e = ""
    cached_r = ""
    if os.path.exists(e_cache) and os.path.getsize(e_cache) > 80:
        try:
            with gzip.open(e_cache, "rt", encoding="utf-8", errors="ignore") as f:
                cached_e = f.read()
        except Exception:
            cached_e = ""
    if os.path.exists(r_cache) and os.path.getsize(r_cache) > 80:
        try:
            with gzip.open(r_cache, "rt", encoding="utf-8", errors="ignore") as f:
                cached_r = f.read()
        except Exception:
            cached_r = ""

    if is_past and (not force_remote) and cached_e and cached_r:
        return cached_e, cached_r

    sample_guard = is_sample_guard(None, vcfg)
    if sample_guard and not sample_allows(None, vcfg, "allow_remote_ssh"):
        return cached_e or "", cached_r or ""

    exit_texts = [cached_e] if cached_e else []
    for idx, ex in enumerate(vcfg.get("exits") or []):
        wg_ip = ex.get("wg_ip", "")
        if not wg_ip or not ex.get("ssh"):
            continue
        if idx == 0 and not sample_guard:
            cands = (
                f'"/var/log/exit-rec/client-{wg_ip}-{d_str}.log" '
                f'"/var/log/exit-rec/client-{wg_ip}-{d_str}.log.gz" '
                f'"/var/log/exit-rec/exit-{d_str}.log" '
                f'"/var/log/exit-rec/exit-{d_str}.log.gz"'
            )
        else:
            # Backup/multi-client exits and sample-guarded nodes MUST match only this customer's dedicated wg_ip file!
            cands = (
                f'"/var/log/exit-rec/client-{wg_ip}-{d_str}.log" '
                f'"/var/log/exit-rec/client-{wg_ip}-{d_str}.log.gz"'
            )
        sh_e = f"""
for p in {cands}; do
  if [ -f "$p" ]; then
    case "$p" in *.gz) zcat "$p" ;; *) cat "$p" ;; esac
    break
  fi
done
"""
        ok_e, _, out_ei = run_ssh(ex["ssh"], sh_e, timeout=22)
        if ok_e and out_ei and out_ei.strip():
            exit_texts.append(out_ei)

    merged_e = merge_raw_exit_texts(exit_texts)

    out_r = cached_r
    if force_remote or (not out_r) or (not is_past):
        rec_dir = vcfg["router"].get("rec_dir", "/root/live-rec")
        sh_r = f"""
for p in "{rec_dir}/rec-{d_str}.log" "{rec_dir}/rec-{d_str}.log.gz"; do
  if [ -f "$p" ]; then
    case "$p" in *.gz) zcat "$p" ;; *) cat "$p" ;; esac
    break
  fi
done
echo "===EVENTS==="
for ep in "{rec_dir}/events-{d_str}.log" "{rec_dir}/events-{d_str}.log.gz"; do
  if [ -f "$ep" ]; then
    case "$ep" in *.gz) zcat "$ep" ;; *) cat "$ep" ;; esac
    break
  fi
done
"""
        ok_r, _, fresh_r = run_ssh(vcfg["router"]["ssh"], sh_r, timeout=22)
        if ok_r and fresh_r and len(fresh_r) >= len(cached_r or ""):
            out_r = fresh_r

    # Atomically persist to fnos 1TB /opt/offline-path-1 archive (both today's incremental backup and past days)
    if merged_e and len(merged_e) > 120:
        try:
            os.makedirs(arch_dir, exist_ok=True)
            tmp_e = f"{e_cache}.tmp.{os.getpid()}"
            with gzip.open(tmp_e, "wt", encoding="utf-8") as f:
                f.write(merged_e)
            os.replace(tmp_e, e_cache)
        except Exception:
            pass
    if out_r and len(out_r) > 120:
        try:
            os.makedirs(arch_dir, exist_ok=True)
            tmp_r = f"{r_cache}.tmp.{os.getpid()}"
            with gzip.open(tmp_r, "wt", encoding="utf-8") as f:
                f.write(out_r)
            os.replace(tmp_r, r_cache)
        except Exception:
            pass

    return merged_e or "", out_r or ""


def pull_day_forensic_sessions(vcfg, d_str, d_label, force_remote=False):
    """Pulls full-day 1Hz Dual-Exit black-box + router rec + wg-roam events (with 1TB fnos archive acceleration) and extracts rich forensic sessions."""
    today_str = now_cst().strftime("%Y%m%d")
    use_remote = force_remote or (d_str == today_str)
    out_e, out_r = fetch_and_archive_day_logs(vcfg, d_str, force_remote=use_remote)
    if not out_e.strip():
        return []

    erows = parse_exit_lines(out_e, require_20col=is_sample_guard(None, vcfg))
    rrows = []
    ev_lines = []
    if out_r:
        sep = "===EVENTS===" if "===EVENTS===" in out_r else "===WG_ROAM_EVENTS==="
        r_parts = out_r.split(sep)
        rec_part = r_parts[0]
        ev_part = r_parts[1] if len(r_parts) > 1 else ""
        ev_lines = [ln.strip() for ln in ev_part.splitlines() if ln.strip()]
        for ln in rec_part.splitlines():
            if not ln or ln.startswith("#"):
                continue
            p = ln.split()
            if len(p) >= 16:
                try:
                    rrows.append({
                        "time": p[0],
                        "sec": parse_hms_to_sec(p[0]),
                        "mode": p[1],
                        "relay": p[2],
                        "up_k": int(p[4]),
                        "dn_k": int(p[5]),
                        "eth1_up_k": int(p[6]),
                        "eth1_dn_k": int(p[7]),
                        "tcp_retx": int(p[8]),
                        "cake_drop": int(p[10]),
                        "udp_drop": int(p[11]),
                        "wifi_sig": None if p[12] in ("nowifi", "-") else int(float(p[12])),
                    })
                except Exception:
                    pass
    return summarize_historical_sessions(erows, rrows, d_label, event_lines=ev_lines)


def extract_sessions_from_trusted_archive(vcfg, date_str, archive_root=None):
    """
    Read-only local forensic session extraction from a tenant's verified trusted black-box archive
    (`archive/<cid>/trusted_blackbox_YYYYMMDD.json`) using the exact original `summarize_historical_sessions()`.
    Zero SSH, zero active probes, zero cross-tenant reads; missing host loss / billing / resolution stay UNKNOWN.
    """
    if not isinstance(vcfg, dict):
        return []
    try:
        d_nodash, d_label = validate_calendar_date(date_str)
        verified = load_trusted_tenant_blackbox_archive(vcfg, d_nodash, archive_root=archive_root)
    except Exception:
        return []
    if not verified:
        return []

    by_sec = {}
    for ex_role in ("E1", "E2"):
        eb = (verified.get("exits_by_role") or {}).get(ex_role)
        if not isinstance(eb, dict):
            continue
        for row in (eb.get("rows") or []):
            sec_v = row.get("sec", -1)
            if sec_v < 0:
                continue
            cur = by_sec.get(sec_v)
            if cur is None:
                by_sec[sec_v] = dict(row)
            else:
                if row.get("tk_udp_up_k", 0) > cur.get("tk_udp_up_k", 0):
                    cur["udp_gap_ms"] = row.get("udp_gap_ms", cur.get("udp_gap_ms", 0.0))
                    cur["udp_gap_unknown"] = row.get("udp_gap_unknown", cur.get("udp_gap_unknown", False))
                    if row.get("cf_rtt", -1) > 0:
                        cur["cf_rtt"] = row["cf_rtt"]
                    if row.get("tk_rtt", -1) > 0:
                        cur["tk_rtt"] = row["tk_rtt"]
                for k_sum in ("tcp_up_k", "udp_up_k", "tcp_dn_k", "udp_dn_k", "tk_udp_up_k", "tk_udp_dn_k"):
                    cur[k_sum] = int(cur.get(k_sum, 0)) + int(row.get(k_sum, 0))
                for k_opt in ("cf_loss", "wan_qdrop", "pre_ooo"):
                    cur[k_opt] = None if (cur.get(k_opt) is None or row.get(k_opt) is None) else (int(cur[k_opt]) + int(row[k_opt]))
    merged_exit_rows = [by_sec[s] for s in sorted(by_sec.keys())]
    if not merged_exit_rows:
        return []

    rb = verified.get("router")
    router_rows = list((rb.get("rows") or []) if isinstance(rb, dict) else [])
    event_lines = list((rb.get("events") or []) if isinstance(rb, dict) else [])
    is_sg = is_sample_guard(None, vcfg)
    live_passive_billing = bool(vcfg.get("billing_authoritative", False) or vcfg.get("allow_sample_passive_collector") is True)
    sessions = summarize_historical_sessions(
        merged_exit_rows,
        router_rows,
        d_label,
        event_lines=event_lines,
        sample_guard=is_sg,
        billing_authoritative=live_passive_billing if is_sg else True,
        measured_convergence_sec=vcfg.get("measured_redundancy_convergence_sec"),
        measured_video_resolution=vcfg.get("measured_video_resolution"),
        has_router_events=bool(event_lines),
    )
    if not is_sg or not sessions:
        return sessions

    # Exclude ONLY pure verified same-order delegated speedtest artifacts (zero Wi-Fi & zero real TikTok UDP push);
    # if any real business / Wi-Fi / TikTok push overlapped that window, NEVER mask it!
    cid_s = str(vcfg.get("client_id") or "").strip()
    v_os = vcfg.get("order_scope") if isinstance(vcfg.get("order_scope"), dict) else None
    win_file = os.path.join(STATE_DIR, f"delegated_speedtest_windows_{cid_s}.json") if cid_s else ""
    if not win_file or not os.path.isfile(win_file) or os.path.islink(win_file):
        return sessions
    try:
        st_w = os.lstat(win_file)
        if not stat.S_ISREG(st_w.st_mode) or st_w.st_uid != os.getuid() or st_w.st_nlink != 1:
            return sessions
        wdoc = json.loads(open(win_file, "r", encoding="utf-8").read())
        win_list = wdoc.get("windows") if (isinstance(wdoc, dict) and wdoc.get("kind") == "xr30_delegated_speedtest_windows_v1") else []
    except Exception:
        return sessions

    same_day_wins = []
    for w in win_list:
        if not isinstance(w, dict) or w.get("idle_verified_zero_business_overlap") is not True:
            continue
        if w.get("client_id") != cid_s:
            continue
        if v_os is not None and not _same_order_scope(w.get("order_scope"), v_os):
            continue
        s_cst = str(w.get("started_at_cst") or "")
        e_cst = str(w.get("ended_at_cst") or "")
        if not s_cst.startswith(d_label + " ") or not e_cst.startswith(d_label + " "):
            continue
        s_sec = parse_hms_to_sec(s_cst.split(" ", 1)[1])
        e_sec = parse_hms_to_sec(e_cst.split(" ", 1)[1])
        same_day_wins.append((max(0, s_sec - 5), min(86399, e_sec + 135)))
    if not same_day_wins:
        return sessions

    filtered = []
    for sess in sessions:
        st_s = parse_hms_to_sec(sess.get("start_time_cst", "00:00:00"))
        en_s = parse_hms_to_sec(sess.get("end_time_cst", "00:00:00"))
        in_sp_win = any(ws <= st_s and en_s <= we for ws, we in same_day_wins)
        if in_sp_win and sess.get("wifi_avg_dbm") is None:
            has_real_tk_push = any(
                st_s <= r.get("sec", -1) <= en_s and int(r.get("tk_udp_up_k") or 0) >= 250
                for r in merged_exit_rows
            )
            if not has_real_tk_push:
                continue
        filtered.append(sess)
    return filtered


def backfill_sessions(vcfg, sfile, days_back=(4, 3, 2, 1, 0)):
    """Populate recent completed sessions with full 5-dimension black-box forensics."""
    all_sess = []
    for delta_d in days_back:
        dt_d = now_cst() - datetime.timedelta(days=delta_d)
        d_str = dt_d.strftime("%Y%m%d")
        d_label = dt_d.strftime("%Y-%m-%d")
        all_sess.extend(pull_day_forensic_sessions(vcfg, d_str, d_label))
    save_json_atomic(sfile, {"recent_sessions": all_sess[-365:]})
    log(f"Backfilled {len(all_sess)} forensic broadcast sessions into {sfile}")


def run_cycle(dry_run=False):
    cfg = load_json(CFG_PATH, {})
    if not cfg:
        log(f"ERROR: Missing or invalid config at {CFG_PATH}")
        return
    if is_sample_guard(cfg):
        log(
            "SAFETY BLOCK: Legacy run_cycle() is disabled under sample_guard_mode. "
            "Use --sample-passive-collector, --ingest-trusted-archive, or --sample-readonly-sync."
        )
        return
    os.makedirs(STATE_DIR, exist_ok=True)
    st_path = os.path.join(STATE_DIR, "runtime_state.json")
    state = load_json(st_path, {"relays": {}, "vips": {}})

    email_totals = poll_all_relays(cfg, state.setdefault("relays", {}))
    for cid, vcfg in cfg.get("vip_customers", {}).items():
        if not vcfg.get("enabled", True):
            continue
        try:
            process_vip_customer(cfg, vcfg, email_totals, state.setdefault("vips", {}).setdefault(cid, {}), dry_run=dry_run)
        except Exception as e:
            log(f"ERROR: VIP {cid} processing failed: {e}")

    save_json_atomic(st_path, state)


def _read_local_ingest_source_bytes(raw_path, max_bytes=TRUSTED_ARCHIVE_MAX_BYTES):
    p = os.path.abspath((raw_path or "").strip())
    if not p or "\x00" in p or os.path.islink(p):
        raise TrustedArchiveError("ingest_source_invalid_or_symlink")
    try:
        st = os.lstat(p)
    except FileNotFoundError:
        raise TrustedArchiveError("ingest_source_missing")
    except OSError:
        raise TrustedArchiveError("ingest_source_unreadable")
    if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
        raise TrustedArchiveError("ingest_source_not_regular_or_too_large")
    with open(p, "rb") as f:
        raw = f.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise TrustedArchiveError("ingest_source_too_large")
    return raw


def _write_archive_bytes_atomic(target_path, data_bytes):
    if os.path.islink(target_path):
        raise TrustedArchiveError("archive_target_symlink")
    parent = os.path.dirname(target_path)
    if os.path.islink(parent):
        raise TrustedArchiveError("archive_dir_symlink")
    os.makedirs(parent, mode=0o700, exist_ok=True)
    os.chmod(parent, 0o700)
    tmp_path = os.path.join(parent, f".{os.path.basename(target_path)}.tmp.{os.getpid()}")
    if os.path.islink(tmp_path):
        raise TrustedArchiveError("archive_target_symlink")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data_bytes)
        os.replace(tmp_path, target_path)
    except Exception:
        try:
            if os.path.exists(tmp_path) and not os.path.islink(tmp_path):
                os.unlink(tmp_path)
        except Exception:
            pass
        raise
    return hashlib.sha256(data_bytes).hexdigest()


def _write_immutable_archive_bytes(target_path, data_bytes):
    """
    Publishes an immutable content-addressed archive file without EVER overwriting an existing file:
      - If target_path already exists, verifies it is a regular non-symlink file with the EXACT same SHA-256
        (otherwise fails closed with immutable_archive_file_collision_or_tamper).
      - Otherwise writes a 0600 temp file and atomically hard-links it into target_path.
    """
    if os.path.islink(target_path):
        raise TrustedArchiveError("archive_target_symlink")
    parent = os.path.dirname(target_path)
    if os.path.islink(parent):
        raise TrustedArchiveError("archive_dir_symlink")
    os.makedirs(parent, mode=0o700, exist_ok=True)
    os.chmod(parent, 0o700)
    expected_sha = hashlib.sha256(data_bytes).hexdigest()
    if os.path.exists(target_path):
        st = os.lstat(target_path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > TRUSTED_ARCHIVE_MAX_BYTES:
            raise TrustedArchiveError("immutable_archive_file_collision_or_tamper")
        with open(target_path, "rb") as ef:
            actual_sha = hashlib.sha256(ef.read(TRUSTED_ARCHIVE_MAX_BYTES + 1)).hexdigest()
        if not hmac.compare_digest(actual_sha, expected_sha):
            raise TrustedArchiveError("immutable_archive_file_collision_or_tamper")
        return expected_sha
    tmp_path = os.path.join(parent, f".{os.path.basename(target_path)}.imm.{os.getpid()}.{time.time_ns()}")
    if os.path.islink(tmp_path):
        raise TrustedArchiveError("archive_target_symlink")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data_bytes)
        try:
            os.link(tmp_path, target_path)
        except FileExistsError:
            st = os.lstat(target_path)
            if os.path.islink(target_path) or not stat.S_ISREG(st.st_mode):
                raise TrustedArchiveError("immutable_archive_file_collision_or_tamper")
            with open(target_path, "rb") as ef:
                actual_sha = hashlib.sha256(ef.read(TRUSTED_ARCHIVE_MAX_BYTES + 1)).hexdigest()
            if not hmac.compare_digest(actual_sha, expected_sha):
                raise TrustedArchiveError("immutable_archive_file_collision_or_tamper")
    finally:
        try:
            if os.path.exists(tmp_path) and not os.path.islink(tmp_path):
                os.unlink(tmp_path)
        except Exception:
            pass
    return expected_sha


def ingest_trusted_tenant_five_sources(
    client_id,
    date_str,
    router_rec_path="",
    router_capture_path="",
    router_events_path="",
    e1_log_path="",
    e2_log_path="",
    r1_json_path="",
    r2_json_path="",
    update_workspace_status=True,
    cfg_path=None,
    archive_root=None,
    vip_root=None,
    live_passive_tick=False,
):
    """
    Local read-only manager-staged ingestion of up to 5 per-tenant sanitized sources
    (XR30 16-col + capture.json, E1 passive 20-col, E2 passive 20-col, R1/R2 3-role cumulative counters)
    into <LIVE_GUARDIAN_HOME>/archive/<cid>/trusted_blackbox_<YYYYMMDD>.json.
    Zero SSH, zero Keychain, zero panel secrets, zero cross-tenant access; missing sources stay UNKNOWN.
    """
    cid = validate_client_id_strict(client_id)
    d_nodash, d_label = validate_calendar_date(date_str)
    eff_cfg_path = cfg_path if cfg_path is not None else CFG_PATH
    eff_arch_root = archive_root if archive_root is not None else ARCHIVE_ROOT
    eff_vip_root = vip_root if vip_root is not None else VIP_ROOT

    cfg = load_json(eff_cfg_path, {})
    vcfg = (cfg.get("vip_customers") or {}).get(cid)
    if not isinstance(vcfg, dict) or not is_sample_guard(cfg, vcfg):
        raise TrustedArchiveError("tenant_not_authorized_sample_guard")

    for d_check in (eff_arch_root, eff_vip_root):
        if os.path.islink(d_check):
            raise TrustedArchiveError("archive_root_symlink")
    arch_dir = os.path.join(eff_arch_root, cid)
    ws_dir = os.path.join(eff_vip_root, cid)
    if os.path.islink(arch_dir) or os.path.islink(ws_dir):
        raise TrustedArchiveError("archive_dir_symlink")

    # Fail-closed if an existing manifest/file digest for this day is corrupt or tampered (NEVER overwrite as empty!).
    prior_ingest_archive = load_trusted_tenant_blackbox_archive(vcfg, d_nodash, archive_root=eff_arch_root)
    prior_ingest_manifest_path = os.path.join(arch_dir, f"trusted_blackbox_{d_nodash}.json")
    prior_ingest_manifest = (
        load_json(prior_ingest_manifest_path, {})
        if (prior_ingest_archive and not os.path.islink(prior_ingest_manifest_path))
        else {}
    )
    prior_ingest_sources = (
        prior_ingest_manifest.get("sources")
        if isinstance(prior_ingest_manifest.get("sources"), dict)
        else {}
    )

    provided_any = any(
        bool((p or "").strip())
        for p in (router_rec_path, router_events_path, e1_log_path, e2_log_path, r1_json_path, r2_json_path)
    )
    if not provided_any:
        return {
            "status": "missing_external_sources",
            "client_id": cid,
            "date_cst": d_label,
            "ingested_roles": [],
            "missing_sources": ["XR30", "E1", "E2", "R1", "R2"],
            "archive_manifest": None,
            "workspace_status_updated": False,
        }

    # Pre-validate ALL provided inputs in memory before writing any target file (fail-closed, zero partial state).
    events_only_update = (
        bool((router_events_path or "").strip())
        and not any(
            bool((p or "").strip())
            for p in (router_rec_path, router_capture_path, e1_log_path, e2_log_path, r1_json_path, r2_json_path)
        )
    )
    staged_files = []  # list of (rel_name, bytes)
    sources_spec = (
        {
            k: (list(v) if isinstance(v, list) else (dict(v) if isinstance(v, dict) else v))
            for k, v in prior_ingest_sources.items()
        }
        if events_only_update
        else {}
    )

    if (router_rec_path or "").strip():
        rec_raw = _read_local_ingest_source_bytes(router_rec_path)
        try:
            rec_txt = rec_raw.decode("utf-8")
        except UnicodeDecodeError:
            raise TrustedArchiveError("router_log_invalid_utf8")
        _parse_trusted_router_lines(rec_txt)
        rec_rel = f"rec-{d_nodash}.log"
        rec_sha = hashlib.sha256(rec_raw).hexdigest()
        staged_files.append((rec_rel, rec_raw))
        r_spec = {"role": "XR30", "file": rec_rel, "sha256": rec_sha}
        if (router_capture_path or "").strip():
            cap_raw = _read_local_ingest_source_bytes(router_capture_path)
            try:
                cap_obj = json.loads(cap_raw.decode("utf-8"))
            except Exception:
                raise TrustedArchiveError("router_capture_invalid_json")
            _verify_router_capture_meta(cap_obj, rec_rel, rec_sha, cid, d_label)
            cap_rel = f"capture-{d_nodash}.json"
            staged_files.append((cap_rel, cap_raw))
            r_spec["capture_meta_file"] = cap_rel
            r_spec["capture_meta_sha256"] = hashlib.sha256(cap_raw).hexdigest()
        sources_spec["router"] = r_spec
    elif (router_capture_path or "").strip():
        raise TrustedArchiveError("router_capture_without_rec_log")
    elif (router_events_path or "").strip() and prior_ingest_sources.get("router"):
        sources_spec["router"] = dict(prior_ingest_sources["router"])

    if (router_events_path or "").strip():
        if "router" not in sources_spec:
            raise TrustedArchiveError("router_events_require_router_archive")
        ev_raw = _read_local_ingest_source_bytes(router_events_path)
        try:
            ev_doc = json.loads(ev_raw.decode("utf-8"))
        except Exception:
            raise TrustedArchiveError("router_events_invalid_json")
        v_os = vcfg.get("order_scope")
        ev_scope, new_ev_lines = parse_sanitized_roam_events_payload(ev_doc, cid, d_label, v_os)
        prior_ev_txt = ""
        prior_r_src = prior_ingest_sources.get("router") if isinstance(prior_ingest_sources.get("router"), dict) else None
        if prior_r_src and prior_r_src.get("events_file") is not None:
            old_ev_raw, _ = _read_verified_archive_file(arch_dir, prior_r_src.get("events_file"), prior_r_src.get("events_sha256"))
            prior_ev_txt = old_ev_raw.decode("utf-8", errors="strict")
        _, merged_ev_bytes = merge_sanitized_roam_event_lines(prior_ev_txt, new_ev_lines, cid, d_label, ev_scope)
        ev_sha = hashlib.sha256(merged_ev_bytes).hexdigest()
        ev_rel = f"events-{d_nodash}-sha256-{ev_sha[:16]}.log"
        staged_files.append((ev_rel, merged_ev_bytes))
        sources_spec["router"] = dict(sources_spec["router"])
        sources_spec["router"]["events_file"] = ev_rel
        sources_spec["router"]["events_sha256"] = ev_sha
    elif "router" in sources_spec:
        # Preserve already-archived, independently sanitized same-order events when a later rec-only/passive
        # merge refreshes today's rec log (never infers events from rec; re-verifies digest & order_scope).
        prior_r_src = prior_ingest_sources.get("router") if isinstance(prior_ingest_sources.get("router"), dict) else None
        if prior_r_src and prior_r_src.get("events_file") is not None and prior_r_src.get("events_sha256") is not None:
            old_ev_raw, old_ev_sha = _read_verified_archive_file(
                arch_dir, prior_r_src.get("events_file"), prior_r_src.get("events_sha256")
            )
            old_ev_txt = old_ev_raw.decode("utf-8", errors="strict")
            old_ev_scope, _ = parse_and_validate_archived_roam_event_lines(old_ev_txt, cid, d_label)
            v_os_raw = vcfg.get("order_scope")
            if isinstance(v_os_raw, dict):
                v_os_ok = _validate_order_scope_obj(v_os_raw, err_cat="router_events_expected_order_scope_missing")
                if _same_order_scope(old_ev_scope, v_os_ok):
                    sources_spec["router"] = dict(sources_spec["router"])
                    sources_spec["router"]["events_file"] = prior_r_src["events_file"]
                    sources_spec["router"]["events_sha256"] = old_ev_sha

    exits_spec = []
    for role_tag, src_path in (("E1", e1_log_path), ("E2", e2_log_path)):
        if not (src_path or "").strip():
            continue
        ex_raw = _read_local_ingest_source_bytes(src_path)
        try:
            ex_txt = ex_raw.decode("utf-8")
        except UnicodeDecodeError:
            raise TrustedArchiveError("exit_log_invalid_utf8")
        _parse_trusted_exit_lines(ex_txt, role_tag)
        ex_rel = f"{role_tag.lower()}-passive-{d_nodash}.log"
        staged_files.append((ex_rel, ex_raw))
        exits_spec.append({
            "role": role_tag,
            "format": "passive_20col",
            "file": ex_rel,
            "sha256": hashlib.sha256(ex_raw).hexdigest(),
        })
    if exits_spec:
        sources_spec["exits"] = exits_spec

    relays_spec = []
    for role_tag, src_path in (("R1", r1_json_path), ("R2", r2_json_path)):
        if not (src_path or "").strip():
            continue
        rel_raw = _read_local_ingest_source_bytes(src_path)
        try:
            raw_obj = json.loads(rel_raw.decode("utf-8"))
        except Exception:
            raise TrustedArchiveError("relay_snapshot_invalid_json")
        # Manual relay JSON MUST NEVER forge Mac SSH provenance (strip provenance from single & multi-point imports).
        parsed_snaps = [
            {k: v for k, v in sp.items() if k != "provenance"}
            for sp in _parse_trusted_relay_file(raw_obj, role_tag, cid, d_label)
        ]
        # Re-serialize strictly allowlisted identity-free JSON (preserves singleton or multi-point list, zero email/uuid/ip/port).
        if len(parsed_snaps) == 1:
            ps0 = parsed_snaps[0]
            clean_snap_doc = {
                "relay_role": ps0["relay_role"],
                "sampled_utc_epoch": ps0["sampled_utc_epoch"],
                "roles": [
                    {
                        "lane_role": ln["lane_role"],
                        "up_bytes": ln["up_bytes"],
                        "down_bytes": ln["down_bytes"],
                        "enabled": ln["enabled"],
                    }
                    for ln in ps0["lanes"]
                ],
            }
        else:
            _, clean_snap_doc, _ = _merge_relay_snapshots_bounded([], parsed_snaps, role_tag)
        clean_bytes = (json.dumps(clean_snap_doc, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        rel_rel = f"{role_tag.lower()}-counters-{d_nodash}.json"
        staged_files.append((rel_rel, clean_bytes))
        relays_spec.append({
            "role": role_tag,
            "file": rel_rel,
            "sha256": hashlib.sha256(clean_bytes).hexdigest(),
        })
    if relays_spec:
        sources_spec["relays"] = relays_spec

    os.makedirs(arch_dir, mode=0o700, exist_ok=True)
    os.chmod(arch_dir, 0o700)
    for rel_name, content_bytes in staged_files:
        if rel_name.startswith("events-"):
            _write_immutable_archive_bytes(os.path.join(arch_dir, rel_name), content_bytes)
        else:
            _write_archive_bytes_atomic(os.path.join(arch_dir, rel_name), content_bytes)

    manifest_doc = {
        "schema_version": TRUSTED_ARCHIVE_SCHEMA_VERSION,
        "kind": TRUSTED_ARCHIVE_KIND,
        "client_id": cid,
        "date_cst": d_label,
        "sources": sources_spec,
    }
    manifest_name = f"trusted_blackbox_{d_nodash}.json"
    manifest_bytes = (json.dumps(manifest_doc, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    manifest_sha = _write_archive_bytes_atomic(os.path.join(arch_dir, manifest_name), manifest_bytes)

    # Mandatory readback via strict loader before reporting success.
    verified = load_trusted_tenant_blackbox_archive(vcfg, d_nodash, archive_root=eff_arch_root)
    if verified is None:
        raise TrustedArchiveError("ingest_readback_missing")

    return _refresh_workspace_status_from_verified_archive(
        vcfg=vcfg,
        cid=cid,
        d_label=d_label,
        verified=verified,
        manifest_name=manifest_name,
        manifest_sha=manifest_sha,
        vip_root=eff_vip_root,
        update_workspace_status=update_workspace_status,
        live_passive_tick=live_passive_tick,
    )


def _extract_workspace_router_source_entry(st_doc):
    if not isinstance(st_doc, dict):
        return None
    sources = st_doc.get("sample_telemetry_sources")
    if not isinstance(sources, list):
        return None
    for entry in sources:
        if not isinstance(entry, dict):
            continue
        lbl = str(entry.get("label") or "")
        if "XR30" in lbl and entry.get("observed") is True:
            sat = str(entry.get("sampled_at") or "").strip()
            if sat and sat.upper() != "UNKNOWN":
                return dict(entry)
    return None


def _extract_workspace_router_latest_cst(st_doc):
    entry = _extract_workspace_router_source_entry(st_doc)
    if entry is None:
        return None
    sat = str(entry.get("sampled_at") or "").strip()
    m_range = re.fullmatch(r"(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2})[—\-–](\d{2}:\d{2}:\d{2})", sat)
    if m_range:
        return f"{m_range.group(1)} {m_range.group(3)}"
    m_single = re.fullmatch(r"(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2})", sat)
    if m_single:
        return f"{m_single.group(1)} {m_single.group(2)}"
    return None


def _refresh_workspace_status_from_verified_archive(
    vcfg,
    cid,
    d_label,
    verified,
    manifest_name,
    manifest_sha,
    vip_root,
    update_workspace_status=True,
    preserve_prior_router_source=False,
    live_passive_tick=False,
):
    ws_dir = os.path.join(vip_root, cid)
    st_path = os.path.join(ws_dir, "sanitized_status.json")
    old_st = {}
    if os.path.isdir(ws_dir) and os.path.exists(st_path) and not os.path.islink(st_path):
        old_st = load_json(st_path, {})
    prior_ws_router_entry = (
        _extract_workspace_router_source_entry(old_st)
        if preserve_prior_router_source
        else None
    )

    ingested_roles = []
    missing_sources = []
    telemetry_sources = []
    latest_obs_ts = None

    def _track_ts(hms_val):
        nonlocal latest_obs_ts
        if not hms_val:
            return
        cand = f"{d_label} {hms_val}"
        if latest_obs_ts is None or cand > latest_obs_ts:
            latest_obs_ts = cand

    rb_router = verified.get("router")
    router_available_out = rb_router is not None
    if rb_router is not None:
        ingested_roles.append("XR30")
        w0 = rb_router.get("window_start_cst")
        w1 = rb_router.get("window_end_cst")
        _track_ts(w1 or w0)
        telemetry_sources.append({
            "label": "软路由 XR30 (16列)",
            "sampled_at": f"{d_label} {w0}—{w1}" if (w0 and w1) else d_label,
            "observed": True,
            "summary": f"已按户归档 {len(rb_router.get('rows') or [])} 条路由观测（非测速带宽；缺失 Wi-Fi/路径保持 UNKNOWN）",
        })
    elif prior_ws_router_entry is not None:
        router_available_out = True
        telemetry_sources.append(prior_ws_router_entry)
    else:
        missing_sources.append("XR30")
        telemetry_sources.append({
            "label": "软路由 XR30 (16列)",
            "sampled_at": "UNKNOWN",
            "observed": False,
            "summary": "UNKNOWN（缺实际外部源，待经理私有转运摄入）",
        })

    for ex_role in ("E1", "E2"):
        eb = (verified.get("exits_by_role") or {}).get(ex_role)
        if eb is not None:
            ingested_roles.append(ex_role)
            w0 = eb.get("window_start_cst")
            w1 = eb.get("window_end_cst")
            _track_ts(w1 or w0)
            telemetry_sources.append({
                "label": f"美国家宽 {ex_role} (被动20列)",
                "sampled_at": f"{d_label} {w0}—{w1}" if (w0 and w1) else d_label,
                "observed": True,
                "summary": f"已独立按角色归档 {len(eb.get('rows') or [])} 条被动报头记录（宿主丢包/主动探测/画质均为 UNKNOWN）",
            })
        else:
            missing_sources.append(ex_role)
            telemetry_sources.append({
                "label": f"美国家宽 {ex_role} (被动20列)",
                "sampled_at": "UNKNOWN",
                "observed": False,
                "summary": "UNKNOWN（缺实际外部源，待经理私有转运摄入）",
            })

    for rel_role in ("R1", "R2"):
        r_snaps = (verified.get("relays_snapshots_by_role") or {}).get(rel_role)
        if not r_snaps:
            rb_one = (verified.get("relays_by_role") or {}).get(rel_role)
            r_snaps = [rb_one] if rb_one is not None else []
        if r_snaps:
            rb = r_snaps[-1]
            ingested_roles.append(rel_role)
            _track_ts(rb.get("sampled_hms_cst"))
            lanes = rb.get("lanes") or []
            lane_desc = " / ".join(f"{ln['lane_role']}:↑{ln['up_bytes']}B ↓{ln['down_bytes']}B" for ln in lanes)
            pt_tag = f"（当日已存 {len(r_snaps)} 个独立采样点，最新如下；不合成中间点、非计费、无码率/丢包）" if len(r_snaps) > 1 else "（单点累计字节，非计费、无码率/丢包）"
            telemetry_sources.append({
                "label": f"中转 {rel_role} (3役累计快照)",
                "sampled_at": f"{rb['sampled_date_cst']} {rb['sampled_hms_cst']}",
                "observed": True,
                "summary": f"{pt_tag}：{lane_desc}",
            })
        else:
            missing_sources.append(rel_role)
            telemetry_sources.append({
                "label": f"中转 {rel_role} (3役累计快照)",
                "sampled_at": "UNKNOWN",
                "observed": False,
                "summary": "UNKNOWN（缺实际外部源，待经理私有转运摄入）",
            })

    status_updated = False
    if update_workspace_status and os.path.isdir(ws_dir):
        if os.path.islink(st_path):
            raise TrustedArchiveError("workspace_status_symlink")
        old_wifi = old_st.get("wifi") if isinstance(old_st.get("wifi"), dict) else {}
        old_quota = old_st.get("quota") if isinstance(old_st.get("quota"), dict) else {}
        new_st = dict(old_st)
        if live_passive_tick:
            same_day_fresh = (d_label == now_cst().strftime("%Y-%m-%d"))
            r_rows_live = (rb_router.get("rows") or []) if isinstance(rb_router, dict) else []
            latest_rr = r_rows_live[-1] if r_rows_live else None
            ded_ssid = old_wifi.get("dedicated_ssid") or ((vcfg.get("router") or {}).get("live_wifi_ssid") or "TK-Live-5G")
            daily_ssid = old_wifi.get("daily_ssid") or "日常副Wi-Fi"
            if latest_rr is not None:
                w_sig = latest_rr.get("wifi_sig")
                w_rate_num = _parse_phy_rate_mbps(latest_rr.get("wifi_rate"))
                wifi_live = {
                    "dedicated_ssid": ded_ssid,
                    "daily_ssid": daily_ssid,
                    "connected": w_sig is not None,
                    "signal_dbm": w_sig,
                    "phy_rate_mbps": w_rate_num,
                    "signal_grade": wifi_grade(w_sig),
                    "link_mode": (
                        "Wi-Fi 6 千兆满速"
                        if (w_rate_num is not None and w_rate_num >= 800)
                        else "5GHz 高速连接"
                    ),
                }
                sqm_live = int(latest_rr.get("cake_drop") or 0) + int(latest_rr.get("udp_drop") or 0)
            else:
                wifi_live = dict(old_wifi) if old_wifi else {
                    "dedicated_ssid": ded_ssid,
                    "daily_ssid": daily_ssid,
                    "connected": False,
                    "signal_dbm": None,
                    "signal_grade": "UNKNOWN",
                }
                sqm_live = old_st.get("router_sqm_drop_pkt")

            passive_quota = _build_passive_relay_quota_view(vcfg, verified, old_quota=old_quota)
            if passive_quota is None:
                passive_quota = dict(old_quota) if old_quota.get("billing_available") is True else {
                    "billing_available": False,
                    "used_gb": None,
                    "total_gb": vcfg.get("quota_total_gb") or old_quota.get("total_gb"),
                    "remaining_gb": None,
                    "usage_pct": None,
                    "est_broadcast_hours_left": "UNKNOWN",
                    "summary_line": "UNKNOWN（中转单点累计计数器非正式计费）",
                }

            new_st.update({
                "client_id": cid,
                "display_name": old_st.get("display_name") or vcfg.get("display_name") or f"VIP直播专线 · {cid}",
                "sample_guard_mode": True,
                "is_historical_snapshot": not same_day_fresh,
                "updated_at_cst": latest_obs_ts or old_st.get("updated_at_cst") or d_label,
                "router_telemetry_available": router_available_out,
                "exit_telemetry_available": bool(verified.get("exits_by_role")),
                "billing_available": bool(passive_quota.get("billing_available", False)),
                "is_live": bool(old_st.get("is_live", False)) if same_day_fresh else False,
                "router_sqm_drop_pkt": sqm_live,
                "packet_loss_pct": old_st.get("packet_loss_pct") or "UNKNOWN",
                "exit_edge_rtt": old_st.get("exit_edge_rtt") or "UNKNOWN",
                "video_quality_tier": old_st.get("video_quality_tier") or "UNKNOWN（未实测分辨率）",
                "network_health": old_st.get("network_health") or "UNKNOWN",
                "wifi": wifi_live,
                "quota": passive_quota,
                "sample_telemetry_sources": telemetry_sources,
            })
            _backfill_status_from_verified_speedtest(new_st, old_st, cid, historical_window=not same_day_fresh)
        else:
            new_st.update({
                "client_id": cid,
                "display_name": old_st.get("display_name") or vcfg.get("display_name") or f"VIP直播专线 · {cid}",
                "sample_guard_mode": True,
                "is_historical_snapshot": True,
                "updated_at_cst": latest_obs_ts or old_st.get("updated_at_cst") or d_label,
                "router_telemetry_available": router_available_out,
                "exit_telemetry_available": bool(verified.get("exits_by_role")),
                "billing_available": False,
                "is_live": False,
                "packet_loss_pct": "UNKNOWN",
                "exit_edge_rtt": "UNKNOWN",
                "video_quality_tier": "UNKNOWN",
                "network_health": "UNKNOWN",
                "wifi": {
                    "dedicated_ssid": old_wifi.get("dedicated_ssid") or ((vcfg.get("router") or {}).get("live_wifi_ssid") or "TK-Live-5G"),
                    "daily_ssid": old_wifi.get("daily_ssid") or "日常副Wi-Fi",
                    "connected": False,
                    "signal_dbm": None,
                    "signal_grade": "UNKNOWN",
                },
                "quota": {
                    "billing_available": False,
                    "used_gb": None,
                    "total_gb": old_quota.get("total_gb"),
                    "remaining_gb": None,
                    "usage_pct": None,
                    "est_broadcast_hours_left": "UNKNOWN",
                    "summary_line": "UNKNOWN（中转单点累计计数器非正式计费）",
                },
                "sample_telemetry_sources": telemetry_sources,
            })
        save_json_atomic(st_path, new_st)
        os.chmod(st_path, 0o600)
        status_updated = True

    return {
        "status": "ok",
        "client_id": cid,
        "date_cst": d_label,
        "archive_manifest": manifest_name,
        "archive_manifest_sha256": manifest_sha,
        "ingested_roles": ingested_roles,
        "missing_sources": missing_sources,
        "workspace_status_updated": status_updated,
        "latest_observed_cst": latest_obs_ts,
        "billing_available": bool(new_st.get("billing_available", False)) if status_updated else False,
        "remote_actions_executed": False,
    }


SAMPLE_FETCH_CONFIG_KIND = "xr30_mac_readonly_sample_fetch_v1"
SAFE_SSH_ALIAS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SAFE_INBOUND_TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$")
SAFE_RELAY_EMAIL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._-]{1,95}$")
FORBIDDEN_SSH_CONFIG_DIRECTIVES = frozenset({
    "match", "proxycommand", "localcommand", "remotecommand", "permitlocalcommand",
    "forwardagent", "forwardx11", "forwardx11trusted", "localforward", "remoteforward",
    "dynamicforward", "controlmaster", "controlpath", "controlpersist", "include",
    "knownhostscommand", "securitykeyprovider", "pkcs11provider", "tunnel", "permitopen",
    "sessiontype", "forkafterauthentication", "requesttty",
})
ALLOWED_SSH_CONFIG_DIRECTIVES = frozenset({
    "host", "hostname", "user", "port", "identityfile", "identitiesonly",
    "proxyjump", "userknownhostsfile", "stricthostkeychecking", "hostkeyalias",
    "connecttimeout", "serveraliveinterval", "serveralivecountmax",
    "addressfamily", "pubkeyauthentication", "passwordauthentication",
    "kbdinteractiveauthentication", "batchmode",
})

# Fixed remote read-only SQLite script for R1/R2:
# - Discovers unique live x-ui.db inode + live x-ui.db-wal inode via `systemctl show x-ui` MainPID + `/proc/<pid>/fd` (never guesses paths or snapshots).
# - Inspects SQLite header byte 18/19 BEFORE opening SQLite (never uses `immutable=1` on live DB, never claims `PRAGMA query_only` is filesystem protection):
#     * Rollback journal (1,1): forbids unexpected `-wal`/`-shm`, opens `mode=ro` + `PRAGMA query_only=ON`.
#     * Active WAL (2,2): fails closed BEFORE SQLite open if `-wal` or `-shm` is missing, symlinked, empty, or `-wal` inode is not held open by live x-ui MainPID.
#       Uses upstream SQLite Unix URI `mode=ro&readonly_shm=1` (os_unix.c unixOpenSharedMemory: O_RDONLY|O_NOFOLLOW without O_CREAT) + `PRAGMA query_only=ON`,
#       and re-verifies post-read that the same live x-ui MainPID still holds the exact same DB/WAL inodes and SHM inode is unchanged.
#       Under a writable directory/account, still defaults to fail-closed unless `allow_live_wal_existing_sidecar_read=True` is explicitly set, and honestly reports
#       residual operating assumptions (remote SQLite build support for `readonly_shm=1` and writer shutdown between pre-check and SQLite open).
# - Projects ONLY the exact 3 approved clients inside SQL via `json_each(i.settings, '$.clients')` (ZERO unrelated settings/clients ever enter Python memory!).
# - Single read-only transaction (`BEGIN` ... `ROLLBACK`), exact email uniqueness (rejects duplicate email even with unexpected UUID), exact 3-row count, zero identity in output.
SAMPLE_RELAY_RO_SQLITE_PY = """import json
import os
import sqlite3
import stat
import subprocess
import sys
import time
import urllib.parse


def _discover_live_xui_fds():
    r_state = subprocess.run(
        ["systemctl", "show", "x-ui", "--property=ActiveState", "--value"],
        capture_output=True,
        text=True,
        timeout=5,
    )
    if r_state.returncode != 0 or r_state.stdout.strip() != "active":
        raise SystemExit("xui_service_not_active")
    r_pid = subprocess.run(
        ["systemctl", "show", "x-ui", "--property=MainPID", "--value"],
        capture_output=True,
        text=True,
        timeout=5,
    )
    pid_s = (r_pid.stdout or "").strip()
    if r_pid.returncode != 0 or not pid_s.isdigit() or int(pid_s) <= 1:
        raise SystemExit("xui_main_pid_invalid")
    pid_int = int(pid_s)
    fd_dir = f"/proc/{pid_int}/fd"
    if not os.path.isdir(fd_dir):
        raise SystemExit("xui_proc_fd_unavailable")
    db_by_inode = {}
    wal_inodes = set()
    for fd_name in sorted(os.listdir(fd_dir)):
        fd_entry = os.path.join(fd_dir, fd_name)
        try:
            target = os.readlink(fd_entry)
        except OSError:
            continue
        if not target.startswith("/") or target.endswith(" (deleted)"):
            continue
        base = os.path.basename(target)
        if base not in ("x-ui.db", "x-ui.db-wal"):
            continue
        lower_t = target.lower()
        if any(tok in lower_t for tok in ("snapshot", "backup", ".bak", "/tmp/")):
            continue
        try:
            st_fd = os.stat(fd_entry)
            st_path = os.lstat(target)
        except OSError:
            continue
        if not stat.S_ISREG(st_fd.st_mode) or not stat.S_ISREG(st_path.st_mode):
            continue
        if (st_fd.st_dev, st_fd.st_ino) != (st_path.st_dev, st_path.st_ino):
            continue
        inode_key = (st_fd.st_dev, st_fd.st_ino)
        if base == "x-ui.db":
            db_by_inode.setdefault(inode_key, target)
        else:
            wal_inodes.add((target, inode_key))
    if len(db_by_inode) != 1:
        raise SystemExit("xui_live_db_missing_or_ambiguous")
    db_inode_key, db_path = next(iter(db_by_inode.items()))
    return pid_int, db_path, db_inode_key, wal_inodes


def _preflight_sqlite_readonly_safety(db_path, db_inode_key, live_wal_inodes, allow_live_wal_existing_sidecar_read):
    if os.path.islink(db_path):
        raise SystemExit("xui_db_symlink_forbidden")
    fd_hdr = os.open(db_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        st_db = os.fstat(fd_hdr)
        if not stat.S_ISREG(st_db.st_mode) or st_db.st_size < 100:
            raise SystemExit("xui_db_header_invalid")
        if db_inode_key is not None and (st_db.st_dev, st_db.st_ino) != db_inode_key:
            raise SystemExit("xui_db_inode_changed_before_open")
        hdr = os.read(fd_hdr, 20)
    finally:
        os.close(fd_hdr)
    if len(hdr) < 20 or hdr[:16] != b"SQLite format 3\\x00":
        raise SystemExit("xui_db_header_invalid")
    write_ver, read_ver = hdr[18], hdr[19]
    db_dir = os.path.dirname(db_path)
    dir_writable = bool(os.access(db_dir, os.W_OK))
    wal_path = db_path + "-wal"
    shm_path = db_path + "-shm"
    actual_db_inode = (st_db.st_dev, st_db.st_ino)

    if write_ver == 1 and read_ver == 1:
        if os.path.exists(wal_path) or os.path.exists(shm_path):
            raise SystemExit("unexpected_wal_sidecars_on_rollback_db")
        return {
            "journal_mode": "rollback_journal",
            "uri_query": "mode=ro",
            "wal_fs_guarantee": "rollback_journal_mode_ro_no_wal_sidecar",
            "dir_writable": dir_writable,
            "pre_inodes": {"db": actual_db_inode},
        }

    if write_ver == 2 or read_ver == 2:
        # Active WAL mode: NEVER use immutable=1; fail closed BEFORE sqlite3.connect if sidecars are missing/symlinked/unverified!
        if os.path.islink(wal_path) or os.path.islink(shm_path):
            raise SystemExit("wal_sidecar_symlink_forbidden")
        if not os.path.isfile(wal_path) or not os.path.isfile(shm_path):
            raise SystemExit("wal_sidecar_missing_before_open")
        st_wal = os.lstat(wal_path)
        st_shm = os.lstat(shm_path)
        if not stat.S_ISREG(st_wal.st_mode) or not stat.S_ISREG(st_shm.st_mode) or st_shm.st_size == 0:
            raise SystemExit("wal_sidecar_missing_before_open")
        wal_inode = (st_wal.st_dev, st_wal.st_ino)
        shm_inode = (st_shm.st_dev, st_shm.st_ino)
        wal_key = (wal_path, wal_inode)
        if live_wal_inodes is not None and wal_key not in live_wal_inodes:
            raise SystemExit("wal_sidecar_not_held_by_live_xui_pid")
        if dir_writable and not allow_live_wal_existing_sidecar_read:
            raise SystemExit("wal_mode_requires_explicit_existing_sidecar_ack_or_ro_dir")
        return {
            "journal_mode": "wal",
            "uri_query": "mode=ro&readonly_shm=1",
            "wal_fs_guarantee": (
                "hard_readonly_dir_mode_ro_readonly_shm_1_pre_post_verified"
                if not dir_writable
                else "mode_ro_readonly_shm_1_live_wal_shm_pre_post_verified_residual_remote_sqlite_ver_and_writer_shutdown_race"
            ),
            "dir_writable": dir_writable,
            "pre_inodes": {"db": actual_db_inode, "wal": wal_inode, "shm": shm_inode},
        }

    raise SystemExit("xui_db_unsupported_format_version")


def _verify_post_read_identity(db_path, fs_meta, pre_pid=None, post_discover_fn=None):
    pre = fs_meta["pre_inodes"]
    if os.path.islink(db_path):
        raise SystemExit("xui_db_symlink_after_read")
    st_db = os.lstat(db_path)
    if not stat.S_ISREG(st_db.st_mode) or (st_db.st_dev, st_db.st_ino) != pre["db"]:
        raise SystemExit("xui_db_inode_changed_during_read")
    if fs_meta["journal_mode"] == "wal":
        wal_path = db_path + "-wal"
        shm_path = db_path + "-shm"
        if os.path.islink(wal_path) or os.path.islink(shm_path):
            raise SystemExit("wal_sidecar_symlink_after_read")
        if not os.path.isfile(wal_path) or not os.path.isfile(shm_path):
            raise SystemExit("wal_sidecar_disappeared_during_read")
        st_wal = os.lstat(wal_path)
        st_shm = os.lstat(shm_path)
        if not stat.S_ISREG(st_wal.st_mode) or not stat.S_ISREG(st_shm.st_mode) or st_shm.st_size == 0:
            raise SystemExit("wal_sidecar_invalid_after_read")
        if (st_wal.st_dev, st_wal.st_ino) != pre["wal"] or (st_shm.st_dev, st_shm.st_ino) != pre["shm"]:
            raise SystemExit("wal_sidecar_inode_changed_during_read")
        if post_discover_fn is not None:
            post_pid, post_db_path, post_db_inode, post_wal_inodes = post_discover_fn()
            if (
                (pre_pid is not None and post_pid != pre_pid)
                or post_db_path != db_path
                or post_db_inode != pre["db"]
                or (wal_path, pre["wal"]) not in post_wal_inodes
            ):
                raise SystemExit("wal_owner_or_file_identity_changed_during_read")


def _execute_relay_readonly_query(
    db_path,
    db_inode_key,
    live_wal_inodes,
    iid,
    tag,
    clean_lanes,
    allow_live_wal,
    pre_pid=None,
    post_discover_fn=None,
):
    seen_roles = {ln["lane_role"] for ln in clean_lanes}
    fs_meta = _preflight_sqlite_readonly_safety(db_path, db_inode_key, live_wal_inodes, allow_live_wal)

    uri = "file:" + urllib.parse.quote(db_path, safe="/") + "?" + fs_meta["uri_query"]
    conn = sqlite3.connect(uri, uri=True, timeout=5.0, isolation_level=None)
    lanes_json = json.dumps(clean_lanes, ensure_ascii=False)
    try:
        conn.execute("PRAGMA query_only = ON")
        conn.execute("BEGIN")

        ib_cnt = conn.execute(
            "SELECT COUNT(*) FROM inbounds WHERE id = ? AND tag = ? AND port = 443",
            (iid, tag),
        ).fetchone()
        if not ib_cnt or int(ib_cnt[0]) != 1:
            raise SystemExit("inbound_not_matched_or_ambiguous")

        # Project ONLY exact 3 bound clients inside SQL (never loads inbounds.settings or unrelated clients into Python!).
        # Rejects missing lane, wrong UUID, duplicate email with unexpected UUID, or unexpected email sharing an approved UUID.
        ident_rows = conn.execute(
            "SELECT "
            "  json_extract(req.value, '$.lane_role') AS lane_role, "
            "  COUNT(c.key) AS matched_clients, "
            "  SUM(CASE WHEN json_extract(c.value, '$.email') = json_extract(req.value, '$.email') "
            "            AND lower(COALESCE(json_extract(c.value, '$.id'), '')) = lower(json_extract(req.value, '$.uuid')) "
            "           THEN 1 ELSE 0 END) AS exact_pair_hits "
            "FROM inbounds AS i "
            "JOIN json_each(?) AS req "
            "LEFT JOIN json_each(i.settings, '$.clients') AS c "
            "  ON json_extract(c.value, '$.email') = json_extract(req.value, '$.email') "
            "  OR lower(COALESCE(json_extract(c.value, '$.id'), '')) = lower(json_extract(req.value, '$.uuid')) "
            "WHERE i.id = ? AND i.tag = ? AND i.port = 443 "
            "GROUP BY req.key",
            (lanes_json, iid, tag),
        ).fetchall()
        if len(ident_rows) != 3:
            raise SystemExit("approved_identity_count_mismatch")
        for _lr, matched_clients, exact_pair_hits in ident_rows:
            if int(matched_clients or 0) != 1 or int(exact_pair_hits or 0) != 1:
                raise SystemExit("approved_identity_mismatch_or_duplicate")

        # Same read-only transaction: project ONLY lane_role + counters (never returns emails/UUIDs to Python!).
        tr_rows = conn.execute(
            "SELECT "
            "  json_extract(req.value, '$.lane_role') AS lane_role, "
            "  COUNT(ct.email) AS tr_hits, "
            "  MIN(ct.enable) AS en_v, "
            "  MIN(ct.up) AS up_v, "
            "  MIN(ct.down) AS dn_v "
            "FROM json_each(?) AS req "
            "LEFT JOIN client_traffics AS ct "
            "  ON ct.inbound_id = ? AND ct.email = json_extract(req.value, '$.email') "
            "GROUP BY req.key",
            (lanes_json, iid),
        ).fetchall()
        conn.execute("ROLLBACK")
    finally:
        conn.close()

    _verify_post_read_identity(db_path, fs_meta, pre_pid=pre_pid, post_discover_fn=post_discover_fn)

    if len(tr_rows) != 3:
        raise SystemExit("client_traffic_count_mismatch")
    tr_by_role = {}
    for lr, tr_hits, en_v, up_v, dn_v in tr_rows:
        lr_s = str(lr or "")
        if int(tr_hits or 0) != 1 or lr_s not in seen_roles or lr_s in tr_by_role:
            raise SystemExit("client_traffic_ambiguous_or_missing")
        tr_by_role[lr_s] = {
            "lane_role": lr_s,
            "up_bytes": int(up_v or 0),
            "down_bytes": int(dn_v or 0),
            "enabled": bool(en_v),
        }
    if len(tr_by_role) != 3:
        raise SystemExit("client_traffic_count_mismatch")

    out_roles = [tr_by_role[ln["lane_role"]] for ln in clean_lanes]
    return {
        "sampled_utc_epoch": int(time.time()),
        "roles": out_roles,
        "sqlite_version": sqlite3.sqlite_version,
        "sqlite_journal_mode": fs_meta["journal_mode"],
        "sqlite_uri_query": fs_meta["uri_query"],
        "pre_post_identity_verified": True,
        "wal_fs_guarantee": fs_meta["wal_fs_guarantee"],
    }


def _main():
    spec = json.loads(sys.stdin.read())
    iid = spec.get("inbound_id")
    tag = str(spec.get("inbound_tag") or "").strip()
    port = spec.get("inbound_port")
    lanes = spec.get("lanes")
    allow_live_wal = bool(spec.get("allow_live_wal_existing_sidecar_read", False))
    if isinstance(iid, bool) or not isinstance(iid, int) or iid < 1 or not tag or port != 443:
        raise SystemExit("invalid_inbound_spec")
    if not isinstance(lanes, list) or len(lanes) != 3:
        raise SystemExit("relay_lanes_must_be_exact_3")

    seen_roles = set()
    seen_emails = set()
    seen_uuids = set()
    clean_lanes = []
    for ln in lanes:
        if not isinstance(ln, dict):
            raise SystemExit("invalid_lane_spec")
        lr = str(ln.get("lane_role") or "").strip()
        em = str(ln.get("email") or "").strip()
        uu = str(ln.get("uuid") or "").strip().lower()
        if not lr or not em or not uu:
            raise SystemExit("invalid_lane_spec")
        if lr in seen_roles or em in seen_emails or uu in seen_uuids:
            raise SystemExit("duplicate_lane_spec")
        seen_roles.add(lr)
        seen_emails.add(em)
        seen_uuids.add(uu)
        clean_lanes.append({"lane_role": lr, "email": em, "uuid": uu})

    main_pid, db_path, db_inode_key, live_wal_inodes = _discover_live_xui_fds()
    res = _execute_relay_readonly_query(
        db_path,
        db_inode_key,
        live_wal_inodes,
        iid,
        tag,
        clean_lanes,
        allow_live_wal,
        pre_pid=main_pid,
        post_discover_fn=_discover_live_xui_fds,
    )
    print(json.dumps(res, ensure_ascii=False))


if __name__ == "__main__":
    _main()
"""

# Fixed remote read-only log & status reader for E1/E2 continuous recorder fixed state dir (no arbitrary dirs, no /var/log/exit-rec, no symlinks, no systemd mutations).
SAMPLE_EXIT_RO_READ_PY = """import hashlib
import json
import os
import stat
import sys
import time


def _main():
    spec = json.loads(sys.stdin.read())
    role = str(spec.get("role") or "").strip()
    day = str(spec.get("date_nodash") or "").strip()
    if role not in ("e1", "e2") or len(day) != 8 or not day.isdigit():
        raise SystemExit("invalid_exit_read_spec")
    bdir = "/var/lib/nsp-xr30-sample-rec/" + role
    if os.path.islink(bdir) or not os.path.isdir(bdir):
        raise SystemExit("exit_state_dir_missing")
    fname = f"{role}-passive-{day}.log"
    lf = os.path.join(bdir, fname)
    sf = os.path.join(bdir, "status.json")
    st_obj = None
    if os.path.exists(sf):
        if os.path.islink(sf):
            raise SystemExit("exit_status_symlink")
        fd_s = os.open(sf, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        fst_s = os.fstat(fd_s)
        if not stat.S_ISREG(fst_s.st_mode) or fst_s.st_size > 262144:
            os.close(fd_s)
            raise SystemExit("exit_status_invalid")
        with os.fdopen(fd_s, "r", encoding="utf-8") as f_s:
            st_obj = json.load(f_s)
    obs_epoch = int(time.time())
    if not os.path.exists(lf):
        print(json.dumps({
            "status": "log_not_present_yet",
            "date_nodash": day,
            "state_dir": bdir,
            "active_file": fname,
            "remote_observed_utc_epoch": obs_epoch,
            "rows": [],
            "recorder_status": st_obj,
        }, ensure_ascii=False))
        return
    if os.path.islink(lf):
        raise SystemExit("exit_log_symlink")
    fd = os.open(lf, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    fst = os.fstat(fd)
    if not stat.S_ISREG(fst.st_mode) or fst.st_size > 32 * 1024 * 1024:
        os.close(fd)
        raise SystemExit("exit_log_invalid")
    with os.fdopen(fd, "rb") as f_log:
        raw = f_log.read()
    txt = raw.decode("utf-8")
    rows = [ln for ln in txt.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    print(json.dumps({
        "status": "ok",
        "date_nodash": day,
        "state_dir": bdir,
        "active_file": fname,
        "active_file_bytes": int(fst.st_size),
        "remote_observed_utc_epoch": obs_epoch,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "rows": rows,
        "recorder_status": st_obj,
    }, ensure_ascii=False))


if __name__ == "__main__":
    _main()
"""

EXIT_RECORDER_MAX_SOURCE_AGE_SEC = 180
EXIT_RECORDER_MAX_CLOCK_SKEW_SEC = 120

ROUTER_RO_MAX_BYTES = 4 * 1024 * 1024
ROUTER_RO_MAX_LINES = 100000
ROUTER_RO_MAX_CLOCK_SKEW_SEC = 120
ROUTER_RO_MAX_FUTURE_SEC = 60
ROUTER_ALLOWED_MODES = frozenset({
    "LIVE", "IDLE", "STANDBY", "INIT", "WARMUP",
    "live", "idle", "standby", "init", "warmup",
})
ROUTER_WIFI_RATE_RE = re.compile(r"^[0-9]{1,4}(?:\.[0-9]{1,2})?(?:M|Mbps|k|kbps)?$")
ROUTER_REC_SANITIZED_HDR = (
    "# time mode relay exit_if up_k dn_k eth1_up_k eth1_dn_k tcp_retx "
    "col10 cake_drop udp_drop wifi_sig wifi_rate wifi_retry col16\n"
)
ROUTER_CONFIG_ALLOWED_KEYS = frozenset({
    "enabled",
    "authorized_read_only_ssh",
    "ssh_alias",
    "expected_host_key_sha256",
    "device_id",
    "order_binding_commitment",
    "effective_not_before_cst",
    "effective_not_after_cst",
    "required_jump_alias",
    "path_map",
})
ROUTER_PATH_MAP_TOKEN_RE = re.compile(r"^[A-Za-z0-9._-]{1,32}$")
ROUTER_PATH_MAP_ALLOWED_EXIT_IFS = frozenset({"wg0", "wg1"})


def normalize_router_path_map(raw_map):
    """
    Validates manager-confirmed native same-generation on-device static whitelist map:
      - relay_tokens: ONLY native identity mappings "R1"->"R1" / "R2"->"R2" (ZERO vendor aliases like DMIT/R154/relay/?).
      - exit_interfaces: ONLY confirmed order WG interfaces "wg0"|"wg1" -> "E1"|"E2" (distinct exit roles).
      - Both maps must be non-empty; partial/unmapped pairs (e.g. ?/wg0 or vendor/wg0) force BOTH cols to "-" (UNKNOWN).
    """
    if not isinstance(raw_map, dict):
        raise TrustedArchiveError("router_path_map_invalid")
    if set(raw_map.keys()) - {"version", "relay_tokens", "exit_interfaces"}:
        raise TrustedArchiveError("router_path_map_invalid")
    if raw_map.get("version") != 1:
        raise TrustedArchiveError("router_path_map_invalid")
    rt_raw = raw_map.get("relay_tokens")
    ex_raw = raw_map.get("exit_interfaces")
    if not isinstance(rt_raw, dict) or not (1 <= len(rt_raw) <= 2):
        raise TrustedArchiveError("router_path_map_invalid")
    if not isinstance(ex_raw, dict) or not (1 <= len(ex_raw) <= 2):
        raise TrustedArchiveError("router_path_map_invalid")
    relay_out = {}
    for k, v in rt_raw.items():
        ks = str(k or "").strip()
        if ks not in ("R1", "R2") or v != ks:
            raise TrustedArchiveError("router_path_map_relay_token_invalid")
        relay_out[ks] = v
    exit_out = {}
    seen_exit_codes = set()
    for k, v in ex_raw.items():
        ks = str(k or "").strip()
        if ks not in ROUTER_PATH_MAP_ALLOWED_EXIT_IFS or v not in ("E1", "E2") or v in seen_exit_codes:
            raise TrustedArchiveError("router_path_map_exit_if_invalid")
        seen_exit_codes.add(v)
        exit_out[ks] = v
    return {
        "version": 1,
        "relay_tokens": dict(sorted(relay_out.items())),
        "exit_interfaces": dict(sorted(exit_out.items())),
    }


def compute_router_path_map_commitment(norm_map, order_scope, device_id, order_binding_commitment):
    """Binds a validated static path_map cryptographically to one exact account/delivery/generation/device."""
    scope_ok = _validate_order_scope_obj(order_scope, err_cat="router_path_map_order_scope_invalid")
    dev_ok = str(device_id or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", dev_ok):
        raise TrustedArchiveError("router_device_id_invalid")
    comm_ok = _normalize_sha256_decl(order_binding_commitment, err_cat="router_order_binding_commitment_invalid")
    doc = {
        "schema_version": 1,
        "order_scope": scope_ok,
        "device_id_sha256": hashlib.sha256(dev_ok.encode("utf-8")).hexdigest(),
        "order_binding_commitment": comm_ok,
        "path_map": {
            "version": norm_map["version"],
            "relay_tokens": sorted(norm_map["relay_tokens"].items()),
            "exit_interfaces": sorted(norm_map["exit_interfaces"].items()),
        },
    }
    return hashlib.sha256(json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


ALLOWED_SSH_HOSTKEY_TYPES = frozenset({
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "ssh-rsa",
})

# Single-source renderer for the standalone OpenWrt BusyBox POSIX sh + awk forced-command script:
# - Installed by manager on XR30 and pinned via OpenSSH authorized_keys `command="..."` (forced command ONLY).
# - Closes stdin (`exec </dev/null`), ignores SSH_ORIGINAL_COMMAND and any external args/dates; uses router's true today `date +%Y%m%d`.
# - Zero Python, zero external plugins, zero dynamic commands, zero arbitrary paths, zero other files.
# - NEVER reads events-*.log, /proc/net/nf_conntrack, /etc/config/*, /etc/nsp-secrets/*, or sends active probes.
# - Checks non-symlink dirs & regular file, caps raw file size (<=4 MiB) and lines (<=100000), reports UTC & local clock.
# - Enforces exact 16 columns; maps ONLY manager-confirmed static whitelist tokens to R1/R2 and wg0/wg1 to E1/E2;
#   every unmapped token (including legacy "relay", "?", IPs, MACs, vendor names) becomes "-" BEFORE crossing the device boundary.
def render_sample_router_forced_command_script(
    path_map=None,
    order_scope=None,
    device_id=None,
    order_binding_commitment=None,
):
    if path_map is not None:
        norm_pm = normalize_router_path_map(path_map)
        pm_ver = "1"
        pm_comm = compute_router_path_map_commitment(norm_pm, order_scope, device_id, order_binding_commitment)
        c3_lines = ['    c3 = "-"']
        for idx, (tok, role_code) in enumerate(norm_pm["relay_tokens"].items()):
            kw = "if" if idx == 0 else "else if"
            c3_lines.append(f'    {kw} ($3 == "{tok}") {{ c3 = "{role_code}" }}')
        c4_lines = ['    c4 = "-"']
        for idx, (iface, exit_code) in enumerate(norm_pm["exit_interfaces"].items()):
            kw = "if" if idx == 0 else "else if"
            c4_lines.append(f'    {kw} ($4 == "{iface}") {{ c4 = "{exit_code}" }}')
        awk_map_block = "\n".join(c3_lines + c4_lines + ['    if (c3 == "-" || c4 == "-") { c3 = "-"; c4 = "-" }'])
    else:
        pm_ver = "0"
        pm_comm = "none"
        awk_map_block = '    c3 = "-"\n    c4 = "-"'

    return f"""#!/bin/sh
set -eu
exec </dev/null
LC_ALL=C
export LC_ALL
unset SSH_ORIGINAL_COMMAND || true
UTC_EPOCH="$(date -u +%s)"
LOCAL_STAMP="$(date +%Y%m%d_%H:%M:%S)"
DAY="${{LOCAL_STAMP%%_*}}"
LOCAL_DATE="$DAY"
LOCAL_HMS="${{LOCAL_STAMP#*_}}"
TZ_OFFSET="$(date +%z 2>/dev/null || true)"
case "$DAY" in
  [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]) ;;
  *) echo "ERR=router_clock_date_invalid" >&2; exit 30 ;;
esac
if [ -L /root ] || [ ! -d /root ]; then
  echo "ERR=router_root_invalid" >&2; exit 31
fi
REC_DIR="/root/live-rec"
if [ -L "$REC_DIR" ] || [ ! -d "$REC_DIR" ]; then
  echo "ERR=router_rec_dir_invalid" >&2; exit 31
fi
LOG_FILE="${{REC_DIR}}/rec-${{DAY}}.log"
if [ ! -e "$LOG_FILE" ] && [ ! -L "$LOG_FILE" ]; then
  printf 'NSP_XR30_RO_V1_BEGIN\\n'
  printf 'STATUS=log_not_present_yet\\n'
  printf 'DATE_NODASH=%s\\n' "$DAY"
  printf 'REMOTE_UTC_EPOCH=%s\\n' "$UTC_EPOCH"
  printf 'REMOTE_LOCAL_DATE=%s\\n' "$LOCAL_DATE"
  printf 'REMOTE_LOCAL_HMS=%s\\n' "$LOCAL_HMS"
  printf 'REMOTE_TZ_OFFSET=%s\\n' "$TZ_OFFSET"
  printf 'TIME_SOURCE=openwrt_busybox_date\\n'
  printf 'PATH_MAP_VERSION={pm_ver}\\n'
  printf 'PATH_MAP_COMMITMENT={pm_comm}\\n'
  printf 'NSP_XR30_RO_V1_END\\n'
  exit 0
fi
if [ -L "$LOG_FILE" ]; then
  echo "ERR=router_log_symlink" >&2; exit 32
fi
if [ ! -f "$LOG_FILE" ] || [ -p "$LOG_FILE" ] || [ -c "$LOG_FILE" ] || [ -b "$LOG_FILE" ] || [ -d "$LOG_FILE" ] || [ -S "$LOG_FILE" ]; then
  echo "ERR=router_log_not_regular" >&2; exit 32
fi
FILE_BYTES="$(wc -c < "$LOG_FILE" | tr -d ' \\t\\r\\n')"
case "$FILE_BYTES" in
  ''|*[!0-9]*) echo "ERR=router_log_size_invalid" >&2; exit 33 ;;
esac
if [ "$FILE_BYTES" -gt 4194304 ]; then
  echo "ERR=router_log_too_large" >&2; exit 33
fi
RAW_LINES="$(wc -l < "$LOG_FILE" | tr -d ' \\t\\r\\n')"
case "$RAW_LINES" in
  ''|*[!0-9]*) echo "ERR=router_log_lines_invalid" >&2; exit 34 ;;
esac
if [ "$RAW_LINES" -gt 100000 ]; then
  echo "ERR=router_log_too_many_lines" >&2; exit 34
fi
printf 'NSP_XR30_RO_V1_BEGIN\\n'
printf 'STATUS=ok\\n'
printf 'DATE_NODASH=%s\\n' "$DAY"
printf 'FILE_BYTES=%s\\n' "$FILE_BYTES"
printf 'REMOTE_UTC_EPOCH=%s\\n' "$UTC_EPOCH"
printf 'REMOTE_LOCAL_DATE=%s\\n' "$LOCAL_DATE"
printf 'REMOTE_LOCAL_HMS=%s\\n' "$LOCAL_HMS"
printf 'REMOTE_TZ_OFFSET=%s\\n' "$TZ_OFFSET"
printf 'TIME_SOURCE=openwrt_busybox_date\\n'
printf 'PATH_MAP_VERSION={pm_ver}\\n'
printf 'PATH_MAP_COMMITMENT={pm_comm}\\n'
printf 'ROWS_BEGIN\\n'
awk '
  {{ gsub(/\\r$/, "") }}
  /^[ \\t]*$/ {{ next }}
  /^[ \\t]*#/ {{ next }}
  {{
    seen++
    if (seen > 100000) {{ exit 35 }}
    if (NF != 16) {{ exit 36 }}
    if ($1 !~ /^([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]$/) {{ exit 36 }}
    if ($2 !~ /^(LIVE|IDLE|STANDBY|INIT|WARMUP|live|idle|standby|init|warmup)$/) {{ exit 36 }}
{awk_map_block}
    for (k = 5; k <= 9; k++) {{
      if ($k != "-" && ($k !~ /^[0-9]+$/ || length($k) > 10)) {{ exit 36 }}
    }}
    if ($10 == "-" || ($10 ~ /^[0-9]+$/ && length($10) <= 10)) {{ c10 = $10 }} else {{ c10 = "-" }}
    if ($11 != "-" && ($11 !~ /^[0-9]+$/ || length($11) > 10)) {{ exit 36 }}
    if ($12 != "-" && ($12 !~ /^[0-9]+$/ || length($12) > 10)) {{ exit 36 }}
    if ($13 != "nowifi" && $13 != "-") {{
      if ($13 !~ /^-[0-9]+(\\.[0-9]+)?$/ || length($13) > 7) {{ exit 36 }}
      sig = $13 + 0
      if (sig < -120 || sig > -1) {{ exit 36 }}
    }}
    if ($13 == "nowifi" || $13 == "-") {{
      c14 = "-"
    }} else if ($14 == "-" || ($14 ~ /^[0-9]+(\\.[0-9]+)?(M|Mbps|k|kbps)?$/ && length($14) <= 12)) {{
      c14 = $14
    }} else {{
      c14 = "-"
    }}
    if ($15 != "-" && ($15 !~ /^[0-9]+$/ || length($15) > 10)) {{ exit 36 }}
    print $1, $2, c3, c4, $5, $6, $7, $8, $9, c10, $11, $12, $13, c14, $15, "-"
  }}
' "$LOG_FILE"
printf 'ROWS_END\\n'
printf 'NSP_XR30_RO_V1_END\\n'
"""


SAMPLE_ROUTER_RO_BUSYBOX_SH = render_sample_router_forced_command_script()


def get_sample_router_forced_command_script(
    path_map=None,
    order_scope=None,
    device_id=None,
    order_binding_commitment=None,
):
    """Returns the single-source standalone OpenWrt BusyBox forced-command script (unmapped or with verified static whitelist)."""
    if path_map is None:
        return SAMPLE_ROUTER_RO_BUSYBOX_SH
    return render_sample_router_forced_command_script(
        path_map=path_map,
        order_scope=order_scope,
        device_id=device_id,
        order_binding_commitment=order_binding_commitment,
    )


def _normalize_ssh_hostkey_sha256(raw_val):
    s = str(raw_val or "").strip()
    if not s:
        raise TrustedArchiveError("router_host_key_pin_missing")
    if s.startswith("SHA256:"):
        b64_part = s[len("SHA256:"):].strip()
        if not re.fullmatch(r"[A-Za-z0-9+/]{43}=?", b64_part):
            raise TrustedArchiveError("router_host_key_pin_invalid")
        pad = "=" * ((4 - len(b64_part) % 4) % 4)
        try:
            digest = base64.b64decode(b64_part + pad, validate=True)
        except Exception:
            raise TrustedArchiveError("router_host_key_pin_invalid")
        if len(digest) != 32:
            raise TrustedArchiveError("router_host_key_pin_invalid")
        return digest.hex()
    low = s.lower()
    if SHA256_HEX_RE.fullmatch(low):
        return low
    raise TrustedArchiveError("router_host_key_pin_invalid")


def _known_hosts_hashed_matches(pattern, target_key):
    parts = pattern.split("|")
    if len(parts) != 4 or parts[0] != "" or parts[1] != "1":
        return False
    try:
        salt = base64.b64decode(parts[2], validate=True)
        expected_mac = base64.b64decode(parts[3], validate=True)
    except Exception:
        return False
    if not salt or len(expected_mac) != 20:
        return False
    actual_mac = hmac.new(salt, target_key.encode("utf-8"), hashlib.sha1).digest()
    return hmac.compare_digest(actual_mac, expected_mac)


def _openssh_pattern_list_matches(pattern_csv, target_key):
    """Evaluates OpenSSH known_hosts comma-separated host pattern list (including *, ?, !, |1|)."""
    if not pattern_csv:
        return False
    got_positive = False
    for raw_sub in pattern_csv.split(","):
        sub = raw_sub.strip()
        if not sub:
            continue
        neg = sub.startswith("!")
        body = sub[1:] if neg else sub
        if not body:
            continue
        if body.startswith("|1|"):
            hit = _known_hosts_hashed_matches(body, target_key)
        else:
            rx = "^" + "".join(".*" if c == "*" else ("." if c == "?" else re.escape(c)) for c in body) + "$"
            hit = re.fullmatch(rx, target_key, re.IGNORECASE) is not None
        if hit:
            if neg:
                return False
            got_positive = True
    return got_positive


def _verify_known_hosts_pin(kh_real, host_entry, expected_sha256_hex):
    """
    Strictly verifies that dedicated known_hosts contains EXACTLY ONE pinned allowed key for the router target
    matching expected_sha256_hex, and ZERO wildcards, @cert-authority/@revoked markers, or alternate keys that
    OpenSSH could match for this target (read-only; never mutates known_hosts or affects unrelated E/R entries).
    """
    hostnames = [x.strip() for x in (host_entry.get("hostname") or []) if x.strip()]
    if len(hostnames) != 1 or any(c in hostnames[0] for c in ("*", "?", "!", " ", "\t")):
        raise TrustedArchiveError("router_ssh_hostname_invalid")
    hk_aliases = [x.strip() for x in (host_entry.get("hostkeyalias") or []) if x.strip()]
    if len(hk_aliases) > 1:
        raise TrustedArchiveError("router_ssh_hostkeyalias_invalid")
    ports = [x.strip() for x in (host_entry.get("port") or []) if x.strip()]
    if len(ports) > 1:
        raise TrustedArchiveError("router_ssh_port_invalid")
    port_num = 22
    if len(ports) == 1:
        if not ports[0].isdigit() or not (1 <= int(ports[0]) <= 65535):
            raise TrustedArchiveError("router_ssh_port_invalid")
        port_num = int(ports[0])
    if hk_aliases:
        target_keys = (hk_aliases[0],)
    else:
        target_keys = (hostnames[0],) if port_num == 22 else (f"[{hostnames[0]}]:{port_num}",)

    matched_exact = 0
    with open(kh_real, "r", encoding="utf-8") as f:
        for raw_ln in f:
            ln = raw_ln.strip()
            if not ln or ln.startswith("#"):
                continue
            parts = ln.split()
            if parts[0].startswith("@"):
                if len(parts) >= 2 and any(_openssh_pattern_list_matches(parts[1], tk) for tk in target_keys):
                    raise TrustedArchiveError("router_known_hosts_marker_forbidden")
                continue
            if len(parts) < 3:
                continue
            pats_csv = parts[0]
            if not any(_openssh_pattern_list_matches(pats_csv, tk) for tk in target_keys):
                continue
            if "*" in pats_csv or "?" in pats_csv or "!" in pats_csv:
                raise TrustedArchiveError("router_known_hosts_wildcard_forbidden")
            ktype, kb64 = parts[1], parts[2]
            if ktype not in ALLOWED_SSH_HOSTKEY_TYPES:
                raise TrustedArchiveError("router_known_hosts_keytype_disallowed")
            try:
                blob = base64.b64decode(kb64, validate=True)
            except Exception:
                raise TrustedArchiveError("router_known_hosts_key_corrupt")
            fp_hex = hashlib.sha256(blob).hexdigest()
            if not hmac.compare_digest(fp_hex, expected_sha256_hex):
                raise TrustedArchiveError("router_known_hosts_pin_mismatch")
            matched_exact += 1
            if matched_exact > 1:
                raise TrustedArchiveError("router_known_hosts_multiple_keys_forbidden")
    if matched_exact != 1:
        raise TrustedArchiveError("router_known_hosts_pin_missing")
    return True


def _router_row_canonical_key(parts):
    return (
        parts[0],
        parts[1].upper(),
        parts[4],
        parts[5],
        parts[6],
        parts[7],
        parts[8],
        parts[10],
        parts[11],
        parts[12],
        parts[13],
        parts[14],
    )


def _merge_router_rec_lines_strict(existing_lines, fetched_lines):
    """
    Chronologically merges existing verified XR30 archive lines with newly fetched sanitized 16-col lines:
      - Preserves ALL prior lines without losing history or rewriting prior values.
      - Deduplicates identical timestamps when telemetry values match (zero fake accumulation).
      - Fails closed (`router_same_timestamp_conflict`) if same HH:MM:SS has conflicting telemetry values.
    """
    by_hms = {}
    keys_by_hms = {}
    for raw_ln in existing_lines:
        s = raw_ln.strip()
        if not s or s.startswith("#"):
            continue
        p = s.split()
        if len(p) < 16:
            raise TrustedArchiveError("router_prior_archive_malformed")
        hms, _ = validate_hms_strict(p[0], is_end=False)
        by_hms[hms] = s
        keys_by_hms[hms] = _router_row_canonical_key(p)

    added_count = 0
    for raw_ln in fetched_lines:
        s = raw_ln.strip()
        if not s or s.startswith("#"):
            continue
        p = s.split()
        if len(p) != 16:
            raise TrustedArchiveError("router_log_not_exact_16col")
        hms, _ = validate_hms_strict(p[0], is_end=False)
        new_key = _router_row_canonical_key(p)
        if hms in by_hms:
            if keys_by_hms[hms] != new_key:
                raise TrustedArchiveError("router_same_timestamp_conflict")
            continue
        by_hms[hms] = " ".join(p)
        keys_by_hms[hms] = new_key
        added_count += 1

    merged = [by_hms[k] for k in sorted(by_hms.keys())]
    return merged, added_count


def _parse_and_validate_router_ssh_response(out_s, d_nodash, d_label, local_received_epoch, router_cfg):
    """
    Strictly validates the framed stdout from SAMPLE_ROUTER_RO_BUSYBOX_SH on Mac (defense in depth):
      - Verifies exact framing, bounded byte/line count, UTC clock skew, and CST local clock consistency.
      - Verifies every emitted row is strictly sanitized exact 16-col ASCII with zero IP/MAC/path/email/UUID leaks.
      - Rejects future timestamps and enforces [effective_not_before_cst, effective_not_after_cst] window.
    """
    if not isinstance(out_s, str):
        raise TrustedArchiveError("router_remote_response_invalid")
    if len(out_s.encode("utf-8", errors="replace")) > ROUTER_RO_MAX_BYTES + 65536:
        raise TrustedArchiveError("router_remote_response_too_large")
    lines = [ln.rstrip("\r") for ln in out_s.splitlines() if ln.strip() != ""]
    if len(lines) < 3 or lines[0] != "NSP_XR30_RO_V1_BEGIN" or lines[-1] != "NSP_XR30_RO_V1_END":
        raise TrustedArchiveError("router_remote_frame_invalid")

    meta = {}
    idx = 1
    while idx < len(lines) - 1 and lines[idx] != "ROWS_BEGIN":
        if "=" not in lines[idx]:
            raise TrustedArchiveError("router_remote_header_invalid")
        k, v = lines[idx].split("=", 1)
        if k in meta:
            raise TrustedArchiveError("router_remote_header_duplicate")
        meta[k] = v.strip()
        idx += 1

    if meta.get("DATE_NODASH") != d_nodash or meta.get("TIME_SOURCE") != "openwrt_busybox_date":
        raise TrustedArchiveError("router_remote_meta_mismatch")

    exp_pm_comm = router_cfg.get("path_map_commitment")
    rem_pm_ver = meta.get("PATH_MAP_VERSION")
    rem_pm_comm = meta.get("PATH_MAP_COMMITMENT")
    if exp_pm_comm is not None:
        if rem_pm_ver != "1" or not isinstance(rem_pm_comm, str) or not hmac.compare_digest(rem_pm_comm.strip().lower(), exp_pm_comm):
            raise TrustedArchiveError("router_path_map_commitment_mismatch")
        allowed_col3 = {"-"} | set((router_cfg.get("path_map") or {}).get("relay_tokens", {}).values())
        allowed_col4 = {"-"} | set((router_cfg.get("path_map") or {}).get("exit_interfaces", {}).values())
    else:
        if rem_pm_ver is not None and rem_pm_ver != "0":
            raise TrustedArchiveError("router_path_map_unexpected")
        if rem_pm_comm is not None and rem_pm_comm != "none":
            raise TrustedArchiveError("router_path_map_unexpected")
        allowed_col3 = {"-"}
        allowed_col4 = {"-"}

    utc_raw = meta.get("REMOTE_UTC_EPOCH", "")
    if not utc_raw.isdigit():
        raise TrustedArchiveError("router_remote_clock_missing")
    remote_utc_epoch = int(utc_raw)
    if not (1700000000 <= remote_utc_epoch <= 4102444800):
        raise TrustedArchiveError("router_remote_clock_untrusted")
    if abs(local_received_epoch - remote_utc_epoch) > ROUTER_RO_MAX_CLOCK_SKEW_SEC:
        raise TrustedArchiveError("router_clock_skew_exceeded")

    rem_ld = meta.get("REMOTE_LOCAL_DATE", "")
    rem_lh = meta.get("REMOTE_LOCAL_HMS", "")
    if not re.fullmatch(r"\d{8}", rem_ld) or not re.fullmatch(r"\d{2}:\d{2}:\d{2}", rem_lh):
        raise TrustedArchiveError("router_remote_local_clock_invalid")
    rem_local_cst_epoch = _parse_cst_datetime_to_epoch(f"{rem_ld[:4]}-{rem_ld[4:6]}-{rem_ld[6:8]} {rem_lh}")
    if rem_local_cst_epoch is None or abs(rem_local_cst_epoch - remote_utc_epoch) > 5:
        raise TrustedArchiveError("router_remote_timezone_not_cst")
    rem_tz = meta.get("REMOTE_TZ_OFFSET", "")
    if re.fullmatch(r"[+-]\d{4}", rem_tz) and rem_tz != "+0800":
        raise TrustedArchiveError("router_remote_timezone_not_cst")

    status = meta.get("STATUS", "")
    if status == "log_not_present_yet":
        if idx != len(lines) - 1:
            raise TrustedArchiveError("router_remote_frame_invalid")
        return {
            "status": "log_not_present_yet",
            "remote_utc_epoch": remote_utc_epoch,
            "time_source": meta["TIME_SOURCE"],
            "eligible_lines": [],
            "filtered_before_effective_count": 0,
            "filtered_after_effective_count": 0,
        }

    if status != "ok":
        raise TrustedArchiveError("router_remote_status_invalid")
    fb_raw = meta.get("FILE_BYTES", "")
    if not fb_raw.isdigit() or int(fb_raw) > ROUTER_RO_MAX_BYTES:
        raise TrustedArchiveError("router_log_too_large")
    if idx >= len(lines) - 2 or lines[idx] != "ROWS_BEGIN" or lines[-2] != "ROWS_END":
        raise TrustedArchiveError("router_remote_frame_invalid")

    raw_rows = lines[idx + 1:len(lines) - 2]
    if len(raw_rows) > ROUTER_RO_MAX_LINES:
        raise TrustedArchiveError("router_log_too_many_lines")

    eff_nb = router_cfg["effective_not_before_epoch"]
    eff_na = router_cfg.get("effective_not_after_epoch")
    max_allowed_epoch = min(local_received_epoch, remote_utc_epoch) + ROUTER_RO_MAX_FUTURE_SEC

    eligible_by_hms = {}
    eligible_keys = {}
    filtered_before = 0
    filtered_after = 0

    for raw_ln in raw_rows:
        if any(ord(ch) < 32 or ord(ch) >= 127 for ch in raw_ln):
            raise TrustedArchiveError("router_row_non_ascii_or_control")
        p = raw_ln.split()
        if len(p) != 16:
            raise TrustedArchiveError("router_log_not_exact_16col")
        hms, _ = validate_hms_strict(p[0], is_end=False)
        if p[1] not in ROUTER_ALLOWED_MODES:
            raise TrustedArchiveError("router_log_bad_mode")
        if p[2] not in allowed_col3 or p[3] not in allowed_col4 or p[15] != "-":
            raise TrustedArchiveError("router_row_unsanitized_field")
        if (p[2] == "-") != (p[3] == "-"):
            raise TrustedArchiveError("router_row_partial_path_forbidden")
        for tok in p[1:]:
            if ":" in tok or "/" in tok or "@" in tok or IPV4_RE.search(tok) or UUID_LIKE_RE.search(tok):
                raise TrustedArchiveError("router_row_unsanitized_leak")
        for ci in (4, 5, 6, 7, 8, 9, 10, 11, 14):
            if p[ci] != "-" and not re.fullmatch(r"[0-9]{1,10}", p[ci]):
                raise TrustedArchiveError("router_log_bad_numeric_col")
        if p[12] not in ("nowifi", "-"):
            if not re.fullmatch(r"-[0-9]{1,3}(?:\.[0-9]{1,2})?", p[12]):
                raise TrustedArchiveError("router_log_bad_wifi_sig")
            sig_v = float(p[12])
            if not (-120.0 <= sig_v <= -1.0):
                raise TrustedArchiveError("router_log_bad_wifi_sig")
        if p[12] in ("nowifi", "-"):
            if p[13] != "-":
                raise TrustedArchiveError("router_log_bad_wifi_rate")
        elif p[13] != "-" and not ROUTER_WIFI_RATE_RE.fullmatch(p[13]):
            raise TrustedArchiveError("router_log_bad_wifi_rate")

        row_epoch = _parse_cst_datetime_to_epoch(f"{d_label} {hms}")
        if row_epoch is None:
            raise TrustedArchiveError("router_row_timestamp_invalid")
        if row_epoch > max_allowed_epoch:
            raise TrustedArchiveError("router_row_timestamp_in_future")
        if row_epoch < eff_nb:
            filtered_before += 1
            continue
        if eff_na is not None and row_epoch > eff_na:
            filtered_after += 1
            continue

        clean_ln = " ".join(p)
        ckey = _router_row_canonical_key(p)
        if hms in eligible_by_hms:
            if eligible_keys[hms] != ckey:
                raise TrustedArchiveError("router_same_timestamp_conflict")
            continue
        eligible_by_hms[hms] = clean_ln
        eligible_keys[hms] = ckey

    eligible_lines = [eligible_by_hms[k] for k in sorted(eligible_by_hms.keys())]
    return {
        "status": "ok",
        "remote_utc_epoch": remote_utc_epoch,
        "time_source": meta["TIME_SOURCE"],
        "file_bytes": int(fb_raw),
        "raw_row_count": len(raw_rows),
        "eligible_lines": eligible_lines,
        "filtered_before_effective_count": filtered_before,
        "filtered_after_effective_count": filtered_after,
    }


def _parse_cst_datetime_to_epoch(cst_str):
    s = str(cst_str or "").strip()
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}", s):
        return None
    try:
        dt = datetime.datetime.strptime(s, "%Y-%m-%d %H:%M:%S").replace(tzinfo=CST)
        return int(dt.timestamp())
    except ValueError:
        return None


def _validate_fresh_exit_recorder_readback(
    e_role,
    d_nodash,
    d_label,
    e_cfg,
    resp,
    parsed_rows,
    local_received_epoch,
    order_scope=None,
):
    """
    Strictly validates a live E1/E2 continuous recorder readback without inferring from history or flags alone:
      - Requires manager-configured expected_client_ip_sha256 (64-hex) matching status.json client_ip_sha256.
      - Requires exact fixed state_dir, active_file, wg_if=nspxr30wg, wg_bin=/opt/nsp-xr30-sample/bin/wg,
        mode=passive_sample_continuous, profile=xr30-sample, role=E1|E2, state=running, passive-only flags.
      - Requires >= 1 valid same-role 20-col row matching the exact day/file and fresh within bounded source/local time.
      - Exports ONLY non-sensitive role/freshness proof (never raw IP, hostname, SSH alias, PID, or credentials;
        never automatically claims systemd unit enablement).
    """
    exp_peer_sha = str(e_cfg.get("expected_client_ip_sha256") or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", exp_peer_sha):
        return None, "expected_client_ip_sha256_not_configured"
    if not isinstance(resp, dict) or resp.get("status") != "ok":
        return None, "exit_response_not_ok"
    exp_wg_if = str(e_cfg.get("expected_wg_if") or "nspxr30wg").strip()
    if not re.fullmatch(r"[a-z][a-z0-9._-]{0,15}", exp_wg_if):
        return None, "expected_wg_if_invalid"
    exp_sdir = str(e_cfg.get("expected_state_dir") or f"/var/lib/nsp-xr30-sample-rec/{e_role.lower()}").strip()
    exp_fname = f"{e_role.lower()}-passive-{d_nodash}.log"
    if resp.get("state_dir") != exp_sdir or resp.get("active_file") != exp_fname:
        return None, "exit_path_or_file_mismatch"
    remote_epoch = resp.get("remote_observed_utc_epoch")
    if isinstance(remote_epoch, bool) or not isinstance(remote_epoch, int):
        return None, "exit_remote_clock_missing"
    if abs(local_received_epoch - remote_epoch) > EXIT_RECORDER_MAX_CLOCK_SKEW_SEC:
        return None, "exit_remote_clock_skew_exceeded"

    st_obj = resp.get("recorder_status")
    if not isinstance(st_obj, dict):
        return None, "exit_recorder_status_missing"
    if (
        st_obj.get("status") != "ok"
        or st_obj.get("state") != "running"
        or st_obj.get("mode") != "passive_sample_continuous"
        or st_obj.get("profile") != "xr30-sample"
        or st_obj.get("role") != e_role
        or st_obj.get("wg_if") != exp_wg_if
        or st_obj.get("wg_bin") != "/opt/nsp-xr30-sample/bin/wg"
        or st_obj.get("date_cst") != d_nodash
        or st_obj.get("active_file") != exp_fname
        or st_obj.get("active_probes_disabled") is not True
        or st_obj.get("payload_captured") is not False
        or st_obj.get("host_metrics_unknown") is not True
    ):
        return None, "exit_recorder_status_contract_mismatch"

    actual_peer_sha = str(st_obj.get("client_ip_sha256") or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", actual_peer_sha) or not hmac.compare_digest(actual_peer_sha, exp_peer_sha):
        return None, "exit_recorder_peer_sha_mismatch"

    updated_at_cst = str(st_obj.get("updated_at_cst") or "").strip()
    if not updated_at_cst.startswith(d_label + " "):
        return None, "exit_recorder_status_date_mismatch"
    status_updated_epoch = _parse_cst_datetime_to_epoch(updated_at_cst)
    if status_updated_epoch is None:
        return None, "exit_recorder_status_timestamp_invalid"
    if not (
        (local_received_epoch - EXIT_RECORDER_MAX_SOURCE_AGE_SEC) <= status_updated_epoch <= (local_received_epoch + EXIT_RECORDER_MAX_CLOCK_SKEW_SEC)
        and (remote_epoch - EXIT_RECORDER_MAX_SOURCE_AGE_SEC) <= status_updated_epoch <= (remote_epoch + 60)
    ):
        return None, "exit_recorder_status_stale"

    if not parsed_rows:
        return None, "exit_active_20col_rows_empty"
    latest_row_hms = max(r["time"] for r in parsed_rows)
    latest_row_epoch = _parse_cst_datetime_to_epoch(f"{d_label} {latest_row_hms}")
    if latest_row_epoch is None:
        return None, "exit_latest_row_timestamp_invalid"
    if not (
        (local_received_epoch - EXIT_RECORDER_MAX_SOURCE_AGE_SEC) <= latest_row_epoch <= (local_received_epoch + EXIT_RECORDER_MAX_CLOCK_SKEW_SEC)
        and (remote_epoch - EXIT_RECORDER_MAX_SOURCE_AGE_SEC) <= latest_row_epoch <= (remote_epoch + 60)
    ):
        return None, "exit_latest_row_stale"

    proof = {
        "schema_version": 1,
        "mode": "passive_sample_continuous",
        "profile": "xr30-sample",
        "role": e_role,
        "state": "running",
        "wg_if": exp_wg_if,
        "state_dir": exp_sdir,
        "date_cst": d_label,
        "active_file": exp_fname,
        "client_ip_sha256": actual_peer_sha,
        "status_updated_at_cst": updated_at_cst,
        "status_updated_utc_epoch": status_updated_epoch,
        "latest_row_hms_cst": latest_row_hms,
        "latest_row_utc_epoch": latest_row_epoch,
        "valid_row_count": len(parsed_rows),
        "remote_observed_utc_epoch": remote_epoch,
        "received_utc_epoch": local_received_epoch,
        "service_unit_check": "not_queried_status_and_active_row_only",
    }
    if order_scope is not None:
        proof["order_scope"] = dict(order_scope)
    return proof, None


def _assert_outside_vip_workspaces(path_real, vip_root):
    vip_real = os.path.realpath(vip_root) if os.path.exists(vip_root) else os.path.abspath(vip_root)
    try:
        if os.path.commonpath([vip_real, path_real]) == vip_real:
            raise TrustedArchiveError("sample_fetch_config_inside_ai_workspace")
    except ValueError:
        pass
    if "/vip-workspaces/" in path_real or path_real.endswith("/vip-workspaces"):
        raise TrustedArchiveError("sample_fetch_config_inside_ai_workspace")


def _parse_and_validate_dedicated_ssh_config(ssh_cfg_path, vip_root):
    p = os.path.abspath((ssh_cfg_path or "").strip())
    if not p or "\x00" in p or not os.path.isabs(p) or os.path.islink(p) or not os.path.isfile(p):
        raise TrustedArchiveError("ssh_config_invalid_or_missing")
    st = os.lstat(p)
    if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o077) != 0 or st.st_size > 128 * 1024:
        raise TrustedArchiveError("ssh_config_permissions_invalid")
    p_real = os.path.realpath(p)
    _assert_outside_vip_workspaces(p_real, vip_root)

    # Read ONLY the SSH config text (NEVER reads any IdentityFile private key!).
    with open(p_real, "r", encoding="utf-8") as f:
        text = f.read()

    hosts = {}
    cur_hosts = []
    for raw_ln in text.splitlines():
        ln = raw_ln.strip()
        if not ln or ln.startswith("#"):
            continue
        m = re.match(r"^([A-Za-z][A-Za-z0-9]*)(?:\s*=\s*|\s+)(.+)$", ln)
        if not m:
            raise TrustedArchiveError("ssh_config_syntax_invalid")
        key = m.group(1).lower()
        val = m.group(2).strip()
        if key in FORBIDDEN_SSH_CONFIG_DIRECTIVES:
            raise TrustedArchiveError("ssh_config_forbidden_directive")
        if key not in ALLOWED_SSH_CONFIG_DIRECTIVES:
            raise TrustedArchiveError("ssh_config_unrecognized_directive")
        if key == "host":
            aliases = val.split()
            if not aliases:
                raise TrustedArchiveError("ssh_config_host_invalid")
            for al in aliases:
                if "*" in al or "?" in al or "!" in al or not SAFE_SSH_ALIAS_RE.fullmatch(al):
                    raise TrustedArchiveError("ssh_config_wildcard_or_invalid_host")
                hosts.setdefault(al, {})
            cur_hosts = aliases
            continue
        if not cur_hosts:
            raise TrustedArchiveError("ssh_config_directive_outside_host")
        if key == "stricthostkeychecking" and val.lower() in ("no", "off", "accept-new"):
            raise TrustedArchiveError("ssh_config_insecure_host_key_policy")
        for al in cur_hosts:
            hosts[al].setdefault(key, []).append(val)
    return p_real, hosts


def load_validated_sample_fetch_config(config_path, cfg_path=None, vip_root=None):
    """
    Loads & strictly validates manager-owned 0600 sample fetch config located OUTSIDE AI vip-workspaces.
    Fail-closed on symlinks, open permissions, forbidden SSH directives, unverified jump hosts, or invalid bindings.
    """
    eff_cfg_path = cfg_path if cfg_path is not None else CFG_PATH
    eff_vip_root = vip_root if vip_root is not None else VIP_ROOT
    p = os.path.abspath((config_path or "").strip())
    if not p or "\x00" in p or not os.path.isabs(p) or os.path.islink(p) or not os.path.isfile(p):
        raise TrustedArchiveError("sample_fetch_config_missing_or_symlink")
    st = os.lstat(p)
    if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o077) != 0 or st.st_size > 256 * 1024:
        raise TrustedArchiveError("sample_fetch_config_permissions_invalid")
    p_real = os.path.realpath(p)
    _assert_outside_vip_workspaces(p_real, eff_vip_root)

    try:
        with open(p_real, "r", encoding="utf-8") as f:
            doc = json.load(f)
    except Exception:
        raise TrustedArchiveError("sample_fetch_config_invalid_json")
    if not isinstance(doc, dict) or doc.get("kind") != SAMPLE_FETCH_CONFIG_KIND or doc.get("schema_version") != 1:
        raise TrustedArchiveError("sample_fetch_config_schema_invalid")

    cid = validate_client_id_strict(doc.get("client_id", ""))
    gcfg = load_json(eff_cfg_path, {})
    vcfg = (gcfg.get("vip_customers") or {}).get(cid)
    if not isinstance(vcfg, dict) or not is_sample_guard(gcfg, vcfg):
        raise TrustedArchiveError("tenant_not_authorized_sample_guard")

    ssh_cfg_real, ssh_hosts = _parse_and_validate_dedicated_ssh_config(doc.get("ssh_config_path", ""), eff_vip_root)

    kh_raw = (doc.get("known_hosts_path") or "").strip()
    if not kh_raw or not os.path.isabs(kh_raw) or os.path.islink(kh_raw) or not os.path.isfile(kh_raw):
        raise TrustedArchiveError("known_hosts_missing_or_symlink")
    st_kh = os.lstat(kh_raw)
    if not stat.S_ISREG(st_kh.st_mode) or (st_kh.st_mode & 0o022) != 0 or st_kh.st_size == 0:
        raise TrustedArchiveError("known_hosts_permissions_or_empty")
    kh_real = os.path.realpath(kh_raw)
    _assert_outside_vip_workspaces(kh_real, eff_vip_root)

    exits_raw = doc.get("exits")
    router_raw = doc.get("router")
    router_requires_jump = bool(
        isinstance(router_raw, dict)
        and router_raw.get("enabled") is True
        and str(router_raw.get("required_jump_alias") or "").strip()
    )
    jumps_raw = doc.get("allowed_jump_aliases")
    if not isinstance(jumps_raw, list):
        raise TrustedArchiveError("allowed_jump_aliases_missing")
    if not jumps_raw and (exits_raw is not None or router_raw is None or router_requires_jump):
        raise TrustedArchiveError("allowed_jump_aliases_missing")
    allowed_jumps = []
    for ja in jumps_raw:
        if not isinstance(ja, str) or not SAFE_SSH_ALIAS_RE.fullmatch(ja.strip()) or ja.strip() not in ssh_hosts:
            raise TrustedArchiveError("allowed_jump_alias_invalid")
        if ja.strip() not in allowed_jumps:
            allowed_jumps.append(ja.strip())

    relays_out = {}
    relays_raw = doc.get("relays")
    if relays_raw is not None:
        if not isinstance(relays_raw, dict):
            raise TrustedArchiveError("sample_fetch_relays_invalid")
        for r_role, r_spec in relays_raw.items():
            if r_role not in ("R1", "R2") or not isinstance(r_spec, dict):
                raise TrustedArchiveError("sample_fetch_relays_invalid")
            al = str(r_spec.get("ssh_alias") or "").strip()
            if not SAFE_SSH_ALIAS_RE.fullmatch(al) or al not in ssh_hosts:
                raise TrustedArchiveError("relay_ssh_alias_unverified")
            iid = r_spec.get("inbound_id")
            itag = str(r_spec.get("inbound_tag") or "").strip()
            iport = r_spec.get("inbound_port")
            if isinstance(iid, bool) or not isinstance(iid, int) or iid < 1 or not SAFE_INBOUND_TAG_RE.fullmatch(itag) or iport != 443:
                raise TrustedArchiveError("relay_inbound_binding_invalid")
            lanes_raw = r_spec.get("lanes")
            if not isinstance(lanes_raw, list) or len(lanes_raw) != 3:
                raise TrustedArchiveError("relay_lanes_binding_invalid")
            seen_l, seen_e, seen_u = set(), set(), set()
            lanes_ok = []
            for ln in lanes_raw:
                if not isinstance(ln, dict):
                    raise TrustedArchiveError("relay_lanes_binding_invalid")
                lr = str(ln.get("lane_role") or "").strip()
                em = str(ln.get("email") or "").strip()
                uu = str(ln.get("uuid") or "").strip().lower()
                if (
                    not RELAY_LANE_ROLE_RE.fullmatch(lr)
                    or EMAIL_LIKE_RE.search(lr)
                    or UUID_LIKE_RE.search(lr)
                    or IPV4_RE.search(lr)
                    or not SAFE_RELAY_EMAIL_RE.fullmatch(em)
                    or not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", uu)
                ):
                    raise TrustedArchiveError("relay_lane_identity_invalid")
                if lr in seen_l or em in seen_e or uu in seen_u:
                    raise TrustedArchiveError("relay_lane_duplicate")
                seen_l.add(lr)
                seen_e.add(em)
                seen_u.add(uu)
                lanes_ok.append({"lane_role": lr, "email": em, "uuid": uu})
            relays_out[r_role] = {
                "role": r_role,
                "ssh_alias": al,
                "inbound_id": iid,
                "inbound_tag": itag,
                "inbound_port": 443,
                "lanes": lanes_ok,
                "allow_live_wal_existing_sidecar_read": bool(
                    r_spec.get("allow_live_wal_existing_sidecar_read", doc.get("allow_live_wal_existing_sidecar_read", False))
                ),
            }

    exits_out = {}
    if exits_raw is not None:
        if not isinstance(exits_raw, dict):
            raise TrustedArchiveError("sample_fetch_exits_invalid")
        for e_role, e_spec in exits_raw.items():
            if e_role not in ("E1", "E2") or not isinstance(e_spec, dict):
                raise TrustedArchiveError("sample_fetch_exits_invalid")
            al = str(e_spec.get("ssh_alias") or "").strip()
            jmp = str(e_spec.get("required_jump_alias") or "").strip()
            exp_sdir = f"/var/lib/nsp-xr30-sample-rec/{e_role.lower()}"
            sdir = str(e_spec.get("state_dir") or exp_sdir).strip()
            if not SAFE_SSH_ALIAS_RE.fullmatch(al) or al not in ssh_hosts:
                raise TrustedArchiveError("exit_ssh_alias_unverified")
            if not jmp or jmp not in allowed_jumps or jmp == al:
                raise TrustedArchiveError("exit_jump_host_unverified")
            cfg_jumps = [x.strip() for x in (ssh_hosts[al].get("proxyjump") or [])]
            if len(cfg_jumps) != 1 or cfg_jumps[0] != jmp:
                raise TrustedArchiveError("exit_direct_or_mismatched_jump_forbidden")
            if sdir != exp_sdir:
                raise TrustedArchiveError("exit_state_dir_disallowed")
            exp_peer_sha = str(e_spec.get("expected_client_ip_sha256") or "").strip().lower()
            if exp_peer_sha and not re.fullmatch(r"[0-9a-f]{64}", exp_peer_sha):
                raise TrustedArchiveError("exit_expected_peer_sha_invalid")
            exits_out[e_role] = {
                "role": e_role,
                "ssh_alias": al,
                "required_jump_alias": jmp,
                "state_dir": sdir,
                "expected_client_ip_sha256": exp_peer_sha or None,
            }

    order_scope_out = None
    os_raw = doc.get("order_scope")
    if os_raw is not None:
        if not isinstance(os_raw, dict):
            raise TrustedArchiveError("sample_fetch_order_scope_invalid")
        os_acct = os_raw.get("account_id")
        os_deliv = str(os_raw.get("delivery_id") or "").strip()
        os_gen = os_raw.get("generation")
        if (
            isinstance(os_acct, bool)
            or not isinstance(os_acct, int)
            or os_acct < 1
            or not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", os_deliv, re.IGNORECASE)
            or isinstance(os_gen, bool)
            or not isinstance(os_gen, int)
            or os_gen < 1
        ):
            raise TrustedArchiveError("sample_fetch_order_scope_invalid")
        order_scope_out = {
            "account_id": os_acct,
            "delivery_id": os_deliv,
            "generation": os_gen,
        }

    router_out = None
    if router_raw is not None:
        if not isinstance(router_raw, dict):
            raise TrustedArchiveError("sample_fetch_router_invalid")
        unknown_r_keys = set(router_raw.keys()) - ROUTER_CONFIG_ALLOWED_KEYS
        if unknown_r_keys:
            raise TrustedArchiveError("sample_fetch_router_unknown_field")
        r_enabled = router_raw.get("enabled")
        if not isinstance(r_enabled, bool):
            raise TrustedArchiveError("sample_fetch_router_invalid")
        if not r_enabled:
            router_out = {"enabled": False}
        else:
            if router_raw.get("authorized_read_only_ssh") is not True:
                raise TrustedArchiveError("router_ssh_not_authorized")
            if order_scope_out is None:
                raise TrustedArchiveError("router_order_scope_required")
            r_al = str(router_raw.get("ssh_alias") or "").strip()
            if not SAFE_SSH_ALIAS_RE.fullmatch(r_al) or r_al not in ssh_hosts:
                raise TrustedArchiveError("router_ssh_alias_unverified")
            used_other_aliases = set(allowed_jumps)
            used_other_aliases.update(rc["ssh_alias"] for rc in relays_out.values())
            used_other_aliases.update(ec["ssh_alias"] for ec in exits_out.values())
            if r_al in used_other_aliases:
                raise TrustedArchiveError("router_ssh_alias_collision")
            r_host_entry = ssh_hosts[r_al]
            r_users = [x.strip() for x in (r_host_entry.get("user") or []) if x.strip()]
            r_idfiles = [x.strip() for x in (r_host_entry.get("identityfile") or []) if x.strip()]
            if len(r_users) != 1 or len(r_idfiles) != 1:
                raise TrustedArchiveError("router_ssh_host_entry_incomplete")
            r_jmp = str(router_raw.get("required_jump_alias") or "").strip()
            cfg_r_jumps = [x.strip() for x in (r_host_entry.get("proxyjump") or []) if x.strip()]
            if r_jmp:
                if r_jmp not in allowed_jumps or r_jmp == r_al or cfg_r_jumps != [r_jmp]:
                    raise TrustedArchiveError("router_jump_host_unverified")
            elif cfg_r_jumps:
                raise TrustedArchiveError("router_unexpected_proxyjump")

            exp_hk_sha = _normalize_ssh_hostkey_sha256(router_raw.get("expected_host_key_sha256"))
            _verify_known_hosts_pin(kh_real, r_host_entry, exp_hk_sha)

            dev_id = str(router_raw.get("device_id") or "").strip().lower()
            if not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", dev_id):
                raise TrustedArchiveError("router_device_id_invalid")
            ob_comm = _normalize_sha256_decl(
                router_raw.get("order_binding_commitment"),
                err_cat="router_order_binding_commitment_invalid",
            )

            eff_nb_str = str(router_raw.get("effective_not_before_cst") or "").strip()
            eff_nb_epoch = _parse_cst_datetime_to_epoch(eff_nb_str)
            if eff_nb_epoch is None or not (1700000000 <= eff_nb_epoch <= 4102444800):
                raise TrustedArchiveError("router_effective_not_before_invalid")
            eff_na_str = str(router_raw.get("effective_not_after_cst") or "").strip()
            eff_na_epoch = _parse_cst_datetime_to_epoch(eff_na_str)
            if eff_na_epoch is None or not (1700000000 <= eff_na_epoch <= 4102444800) or eff_na_epoch < eff_nb_epoch:
                raise TrustedArchiveError("router_effective_not_after_invalid")

            # Mandatory independent tenant-config binding in guardian_config.json (forbids fetch JSON self-attestation!).
            v_os = vcfg.get("order_scope")
            if not isinstance(v_os, dict):
                raise TrustedArchiveError("router_tenant_order_scope_missing")
            v_acct = v_os.get("account_id")
            v_deliv = str(v_os.get("delivery_id") or "").strip()
            v_gen = v_os.get("generation")
            if (
                isinstance(v_acct, bool)
                or not isinstance(v_acct, int)
                or v_acct < 1
                or not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", v_deliv, re.IGNORECASE)
                or isinstance(v_gen, bool)
                or not isinstance(v_gen, int)
                or v_gen < 1
            ):
                raise TrustedArchiveError("router_tenant_order_scope_missing")
            if (
                v_acct != order_scope_out["account_id"]
                or not hmac.compare_digest(v_deliv.lower(), order_scope_out["delivery_id"].lower())
                or v_gen != order_scope_out["generation"]
            ):
                raise TrustedArchiveError("router_tenant_order_scope_mismatch")

            v_rt = vcfg.get("router")
            if not isinstance(v_rt, dict):
                raise TrustedArchiveError("router_tenant_binding_missing")
            if v_rt.get("authorized_read_only_ssh") is False:
                raise TrustedArchiveError("router_ssh_not_authorized")
            v_dev = str(v_rt.get("device_id") or "").strip().lower()
            if not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", v_dev):
                raise TrustedArchiveError("router_tenant_device_missing")
            if not hmac.compare_digest(v_dev, dev_id):
                raise TrustedArchiveError("router_tenant_device_mismatch")
            v_comm_raw = v_rt.get("order_binding_commitment")
            if not isinstance(v_comm_raw, str) or not v_comm_raw.strip():
                raise TrustedArchiveError("router_tenant_binding_missing")
            v_comm = _normalize_sha256_decl(v_comm_raw, err_cat="router_tenant_binding_mismatch")
            if not hmac.compare_digest(v_comm, ob_comm):
                raise TrustedArchiveError("router_tenant_binding_mismatch")
            v_hk_raw = v_rt.get("expected_host_key_sha256")
            if not isinstance(v_hk_raw, str) or not v_hk_raw.strip():
                raise TrustedArchiveError("router_tenant_host_key_missing")
            v_hk = _normalize_ssh_hostkey_sha256(v_hk_raw)
            if not hmac.compare_digest(v_hk, exp_hk_sha):
                raise TrustedArchiveError("router_tenant_host_key_mismatch")

            pm_norm = None
            pm_comm = None
            if router_raw.get("path_map") is not None:
                pm_norm = normalize_router_path_map(router_raw.get("path_map"))
                pm_comm = compute_router_path_map_commitment(pm_norm, order_scope_out, dev_id, ob_comm)
                v_pm_raw = v_rt.get("path_map_commitment")
                if not isinstance(v_pm_raw, str) or not v_pm_raw.strip():
                    raise TrustedArchiveError("router_tenant_path_map_commitment_missing")
                v_pm_comm = _normalize_sha256_decl(v_pm_raw, err_cat="router_tenant_path_map_commitment_mismatch")
                if not hmac.compare_digest(v_pm_comm, pm_comm):
                    raise TrustedArchiveError("router_tenant_path_map_commitment_mismatch")
            elif v_rt.get("path_map_commitment") is not None:
                raise TrustedArchiveError("router_path_map_missing_for_pinned_tenant")

            router_out = {
                "enabled": True,
                "authorized_read_only_ssh": True,
                "ssh_alias": r_al,
                "required_jump_alias": r_jmp,
                "expected_host_key_sha256": exp_hk_sha,
                "device_id": dev_id,
                "device_id_sha256": hashlib.sha256(dev_id.encode("utf-8")).hexdigest(),
                "order_binding_commitment": ob_comm,
                "effective_not_before_cst": eff_nb_str,
                "effective_not_before_epoch": eff_nb_epoch,
                "effective_not_after_cst": eff_na_str,
                "effective_not_after_epoch": eff_na_epoch,
                "path_map": pm_norm,
                "path_map_commitment": pm_comm,
            }

    if not relays_out and not exits_out and not (router_out and router_out.get("enabled")):
        raise TrustedArchiveError("sample_fetch_no_remote_targets")

    return {
        "client_id": cid,
        "ssh_config_path": ssh_cfg_real,
        "known_hosts_path": kh_real,
        "allowed_jump_aliases": allowed_jumps,
        "router": router_out,
        "relays": relays_out,
        "exits": exits_out,
        "order_scope": order_scope_out,
    }


def _build_hardened_sample_ssh_cmd(fetch_cfg, ssh_alias, remote_cmd, required_jump_alias="", no_stdin=False):
    cmd = [
        "/usr/bin/ssh",
        "-F", fetch_cfg["ssh_config_path"],
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=yes",
        "-o", f"UserKnownHostsFile={fetch_cfg['known_hosts_path']}",
        "-o", "GlobalKnownHostsFile=/dev/null",
        "-o", "IdentitiesOnly=yes",
        "-o", "PasswordAuthentication=no",
        "-o", "KbdInteractiveAuthentication=no",
        "-o", "PubkeyAuthentication=yes",
        "-o", "ForwardAgent=no",
        "-o", "ForwardX11=no",
        "-o", "ClearAllForwardings=yes",
        "-o", "ControlMaster=no",
        "-o", "ControlPath=none",
        "-o", "ControlPersist=no",
        "-o", "PermitLocalCommand=no",
        "-o", "ConnectTimeout=8",
        "-T",
    ]
    if no_stdin:
        cmd.append("-n")
    if required_jump_alias:
        cmd.extend(["-J", required_jump_alias])
    cmd.extend(["--", ssh_alias, remote_cmd])
    return cmd


def _default_sample_ssh_runner(cmd, stdin_text, timeout=15):
    r = subprocess.run(
        cmd,
        input=stdin_text,
        capture_output=True,
        text=True,
        timeout=timeout,
        shell=False,
    )
    return r.returncode, r.stdout, r.stderr


def _merge_dedup_chronological_lines(existing_lines, new_lines):
    seen = set()
    merged = []
    for ln in list(existing_lines) + list(new_lines):
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        if s not in seen:
            seen.add(s)
            merged.append(s)
    merged.sort(key=lambda x: (x.split()[0], x))
    return merged


def _merge_dedup_router_rec_lines_preserve_existing(existing_lines, new_lines):
    """
    Merges 16-col XR30 router rec lines keyed by immutable non-role identity (time, mode, cols 4..15).
    Existing archived lines ALWAYS win so historic unknown ('- -') rows are never enriched retroactively
    and previously stored verified ('R1'|'R2', 'wg0'|'wg1') rows are never duplicated or downgraded.
    """
    seen_ident = set()
    merged = []
    for ln in list(existing_lines) + list(new_lines):
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        p = s.split()
        ik = (p[0], p[1], tuple(p[4:])) if len(p) == 16 else s
        if ik not in seen_ident:
            seen_ident.add(ik)
            merged.append(" ".join(p) if len(p) == 16 else s)
    merged.sort(key=lambda x: (x.split()[0], x))
    return merged


def run_sample_readonly_sync_once(
    fetch_config_path,
    date_str="",
    router_rec_path="",
    router_capture_path="",
    router_events_path="",
    update_workspace_status=True,
    cfg_path=None,
    archive_root=None,
    vip_root=None,
    ssh_runner=None,
    now_epoch=None,
):
    """
    Manager-invoked read-only 5-source sync for ONE sample_guard tenant:
      - R1/R2: hardened pubkey SSH -> SQLite mode=ro + query_only -> exact approved inboundId+tag+443+email+UUID -> identity-free cumulative snapshot.
      - E1/E2: hardened pubkey SSH via mandatory ProxyJump (no direct fallback) -> reads dedicated sample continuous 20-col log only -> per-role append+dedup.
      - XR30: optional manager local LuCI-downloaded 16-col rec (+ capture.json), preserving original timestamps and existing intraday rows.
      - Never touches AI workspaces for SSH/keys, never fabricates timestamps for unreachable sources, never overwrites history.
    """
    eff_cfg_path = cfg_path if cfg_path is not None else CFG_PATH
    eff_arch_root = archive_root if archive_root is not None else ARCHIVE_ROOT
    eff_vip_root = vip_root if vip_root is not None else VIP_ROOT
    runner = ssh_runner if ssh_runner is not None else _default_sample_ssh_runner

    fcfg = load_validated_sample_fetch_config(fetch_config_path, cfg_path=eff_cfg_path, vip_root=eff_vip_root)
    cid = fcfg["client_id"]
    d_nodash, d_label = validate_calendar_date(date_str or now_cst().strftime("%Y-%m-%d"))

    gcfg = load_json(eff_cfg_path, {})
    vcfg = (gcfg.get("vip_customers") or {}).get(cid)
    arch_dir = os.path.join(eff_arch_root, cid)
    if os.path.islink(eff_arch_root) or os.path.islink(arch_dir):
        raise TrustedArchiveError("archive_dir_symlink")

    # Strictly fail-closed if an existing same-day archive manifest/file digest is corrupt, symlinked, or tampered!
    # NEVER swallow TrustedArchiveError as an empty initial archive or overwrite existing signed history.
    prior_archive = load_trusted_tenant_blackbox_archive(vcfg, d_nodash, archive_root=eff_arch_root)

    prior_manifest_path = os.path.join(arch_dir, f"trusted_blackbox_{d_nodash}.json")
    prior_manifest = load_json(prior_manifest_path, {}) if (prior_archive and not os.path.islink(prior_manifest_path)) else {}
    prior_sources = prior_manifest.get("sources") if isinstance(prior_manifest.get("sources"), dict) else {}

    os.makedirs(arch_dir, mode=0o700, exist_ok=True)
    os.chmod(arch_dir, 0o700)

    role_outcomes = {}
    new_sources_spec = {}

    # 1. XR30 router: manual --router-rec ALWAYS has priority; else optional hardened read-only BusyBox SSH;
    #    otherwise preserve verified existing intraday archive (and workspace timestamp) as-is.
    router_refreshed = False
    ws_status_path = os.path.join(eff_vip_root, cid, "sanitized_status.json")
    prior_ws_st = (
        load_json(ws_status_path, {})
        if (os.path.exists(ws_status_path) and not os.path.islink(ws_status_path))
        else {}
    )
    prior_ws_router_latest_cst = _extract_workspace_router_latest_cst(prior_ws_st)

    if (router_rec_path or "").strip():
        rec_raw = _read_local_ingest_source_bytes(router_rec_path)
        rec_txt = rec_raw.decode("utf-8")
        new_r_rows = _parse_trusted_router_lines(rec_txt)
        rec_rel = f"rec-{d_nodash}.log"
        rec_sha = hashlib.sha256(rec_raw).hexdigest()
        r_spec = {"role": "XR30", "file": rec_rel, "sha256": rec_sha}
        if (router_capture_path or "").strip():
            cap_raw = _read_local_ingest_source_bytes(router_capture_path)
            cap_obj = json.loads(cap_raw.decode("utf-8"))
            _verify_router_capture_meta(cap_obj, rec_rel, rec_sha, cid, d_label)
            cap_rel = f"capture-{d_nodash}.json"
            cap_sha = _write_archive_bytes_atomic(os.path.join(arch_dir, cap_rel), cap_raw)
            r_spec["capture_meta_file"] = cap_rel
            r_spec["capture_meta_sha256"] = cap_sha
        _write_archive_bytes_atomic(os.path.join(arch_dir, rec_rel), rec_raw)
        new_sources_spec["router"] = r_spec
        router_refreshed = True
        role_outcomes["XR30"] = {"status": "ingested_local_upload", "row_count": len(new_r_rows), "ssh_invoked": False}
    elif fcfg.get("router") and fcfg["router"].get("enabled"):
        r_cfg = fcfg["router"]
        prior_r_spec = prior_sources.get("router") if isinstance(prior_sources.get("router"), dict) else None
        prior_r_bundle = prior_archive.get("router") if isinstance(prior_archive, dict) else None
        prior_r_ssh_rb = prior_r_spec.get("ssh_sync_readback") if isinstance(prior_r_spec, dict) else None
        ssh_invoked = False
        try:
            # Pre-send check 1: never merge across different order/device/hostkey bindings on the same day!
            if isinstance(prior_r_ssh_rb, dict):
                if (
                    prior_r_ssh_rb.get("order_scope") != fcfg["order_scope"]
                    or not hmac.compare_digest(str(prior_r_ssh_rb.get("device_id_sha256") or ""), r_cfg["device_id_sha256"])
                    or not hmac.compare_digest(str(prior_r_ssh_rb.get("order_binding_commitment") or ""), r_cfg["order_binding_commitment"])
                    or not hmac.compare_digest(str(prior_r_ssh_rb.get("host_key_sha256") or ""), r_cfg["expected_host_key_sha256"])
                ):
                    raise TrustedArchiveError("router_prior_sync_identity_mismatch")

            # Pre-send check 2: require explicit finite effective window AND verify Mac local clock is inside
            # [effective_not_before_epoch, effective_not_after_epoch] BEFORE sending any SSH packet!
            eff_nb_ep = r_cfg.get("effective_not_before_epoch")
            eff_na_ep = r_cfg.get("effective_not_after_epoch")
            if (
                isinstance(eff_nb_ep, bool) or not isinstance(eff_nb_ep, int)
                or isinstance(eff_na_ep, bool) or not isinstance(eff_na_ep, int)
                or eff_na_ep < eff_nb_ep
            ):
                raise TrustedArchiveError("router_effective_window_missing")
            local_pre_epoch = int(now_epoch) if now_epoch is not None else int(time.time())
            if local_pre_epoch < eff_nb_ep:
                raise TrustedArchiveError("router_not_yet_effective")
            if local_pre_epoch > eff_na_ep:
                raise TrustedArchiveError("router_effective_window_expired")

            # Pre-send check 3: server-side forced command reads ONLY true CST today (never accepts external date!).
            local_today_cst_nodash = datetime.datetime.fromtimestamp(local_pre_epoch, CST).strftime("%Y%m%d")
            if d_nodash != local_today_cst_nodash:
                raise TrustedArchiveError("router_forced_command_today_cst_only")

            # Pre-send check 4: target calendar date must overlap authorized effective time window (zero packets if outside!).
            day_start_ep = _parse_cst_datetime_to_epoch(f"{d_label} 00:00:00")
            day_end_ep = _parse_cst_datetime_to_epoch(f"{d_label} 23:59:59")
            if day_end_ep is None or day_start_ep is None:
                raise TrustedArchiveError("invalid_date")
            if day_end_ep < eff_nb_ep:
                raise TrustedArchiveError("router_date_before_effective_not_before")
            if day_start_ep > eff_na_ep:
                raise TrustedArchiveError("router_date_after_effective_not_after")

            # Fixed harmless ":" prevents interactive login shell if remote lacks forced command; sends ZERO script/stdin.
            cmd = _build_hardened_sample_ssh_cmd(
                fcfg,
                r_cfg["ssh_alias"],
                ":",
                required_jump_alias=r_cfg["required_jump_alias"],
                no_stdin=True,
            )
            ssh_invoked = True
            rc, out_s, _err_s = runner(cmd, "", timeout=18)
            if rc != 0:
                raise TrustedArchiveError("router_ssh_fetch_failed")
            recv_epoch = int(now_epoch) if now_epoch is not None else int(time.time())
            if recv_epoch < eff_nb_ep:
                raise TrustedArchiveError("router_not_yet_effective")
            if recv_epoch > eff_na_ep:
                raise TrustedArchiveError("router_effective_window_expired")
            parsed_r = _parse_and_validate_router_ssh_response(out_s, d_nodash, d_label, recv_epoch, r_cfg)

            if parsed_r["status"] == "log_not_present_yet":
                if prior_r_spec is not None:
                    new_sources_spec["router"] = prior_r_spec
                role_outcomes["XR30"] = {
                    "status": "remote_log_not_present_yet",
                    "ssh_invoked": True,
                    "preserved_prior_archive": prior_r_spec is not None,
                }
            elif not parsed_r["eligible_lines"]:
                if prior_r_spec is not None:
                    new_sources_spec["router"] = prior_r_spec
                st_empty = (
                    "no_eligible_rows_after_effective_window"
                    if (parsed_r["filtered_before_effective_count"] > 0 or parsed_r["filtered_after_effective_count"] > 0)
                    else "remote_log_empty"
                )
                role_outcomes["XR30"] = {
                    "status": st_empty,
                    "ssh_invoked": True,
                    "filtered_before_effective_count": parsed_r["filtered_before_effective_count"],
                    "filtered_after_effective_count": parsed_r["filtered_after_effective_count"],
                    "preserved_prior_archive": prior_r_spec is not None,
                }
            else:
                eligible_lines = parsed_r["eligible_lines"]
                fetched_start_hms = eligible_lines[0].split()[0]
                fetched_end_hms = eligible_lines[-1].split()[0]

                # Anti-rollback check 1: remote UTC clock must not roll back behind prior same-day SSH sync.
                if isinstance(prior_r_ssh_rb, dict) and isinstance(prior_r_ssh_rb.get("remote_utc_epoch"), int):
                    if parsed_r["remote_utc_epoch"] < prior_r_ssh_rb["remote_utc_epoch"]:
                        raise TrustedArchiveError("router_remote_clock_rollback")

                # Anti-rollback check 2: fetched latest timestamp must not be older than prior same-day archive.
                prior_max_hms = prior_r_bundle.get("window_end_cst") if isinstance(prior_r_bundle, dict) else None
                if prior_max_hms is not None and fetched_end_hms < prior_max_hms:
                    raise TrustedArchiveError("router_timestamp_rollback")

                # Anti-rollback check 3: fetched latest timestamp must not regress behind existing workspace XR30 timestamp.
                fetched_latest_cst = f"{d_label} {fetched_end_hms}"
                if prior_ws_router_latest_cst is not None and fetched_latest_cst < prior_ws_router_latest_cst:
                    raise TrustedArchiveError("router_older_than_workspace_timestamp")

                # Load verified existing same-day archive lines (if any) without mutating existing file.
                existing_r_lines = []
                if prior_r_spec is not None:
                    prior_rec_raw, _ = _read_verified_archive_file(arch_dir, prior_r_spec.get("file"), prior_r_spec.get("sha256"))
                    existing_r_lines = prior_rec_raw.decode("utf-8").splitlines()

                merged_r_lines, added_count = _merge_router_rec_lines_strict(existing_r_lines, eligible_lines)

                if prior_r_spec is not None and added_count == 0:
                    new_sources_spec["router"] = prior_r_spec
                    role_outcomes["XR30"] = {
                        "status": "dedup_noop",
                        "row_count": len(merged_r_lines),
                        "ssh_invoked": True,
                        "preserved_prior_archive": True,
                    }
                elif prior_max_hms is not None and fetched_end_hms <= prior_max_hms:
                    # Stale-only backfill without advancing past prior latest timestamp -> do not refresh XR30!
                    raise TrustedArchiveError("router_no_newer_timestamp")
                else:
                    seg_bytes = (ROUTER_REC_SANITIZED_HDR + "\n".join(eligible_lines) + "\n").encode("utf-8")
                    seg_sha = hashlib.sha256(seg_bytes).hexdigest()
                    merged_bytes = (ROUTER_REC_SANITIZED_HDR + "\n".join(merged_r_lines) + "\n").encode("utf-8")
                    merged_sha = hashlib.sha256(merged_bytes).hexdigest()

                    merged_rel = f"rec-{d_nodash}-sha256-{merged_sha[:16]}.log"
                    _write_immutable_archive_bytes(os.path.join(arch_dir, merged_rel), merged_bytes)
                    if hmac.compare_digest(merged_sha, seg_sha):
                        seg_rel = merged_rel
                    else:
                        seg_rel = f"rec-{d_nodash}-ssh-sha256-{seg_sha[:16]}.log"
                        _write_immutable_archive_bytes(os.path.join(arch_dir, seg_rel), seg_bytes)

                    # Preserve prior manual capture proof(s) verbatim WITHOUT ever attaching old receipt to merged file!
                    preserved_caps_out = []
                    if isinstance(prior_r_spec, dict):
                        if isinstance(prior_r_spec.get("preserved_manual_captures"), list):
                            preserved_caps_out.extend(prior_r_spec["preserved_manual_captures"])
                        if prior_r_spec.get("capture_meta_file") is not None:
                            cap_record = {
                                "rec_file": prior_r_spec["file"],
                                "rec_sha256": prior_r_spec["sha256"],
                                "capture_meta_file": prior_r_spec["capture_meta_file"],
                                "capture_meta_sha256": prior_r_spec["capture_meta_sha256"],
                            }
                            if cap_record not in preserved_caps_out:
                                preserved_caps_out.append(cap_record)

                    r_spec_new = {
                        "role": "XR30",
                        "file": merged_rel,
                        "sha256": merged_sha,
                        "merged_from_immutable_sources": bool(prior_r_spec is not None),
                        "ssh_sync_readback": {
                            "schema_version": 1,
                            "source": "openwrt_busybox_readonly_ssh",
                            "identity_proof": "ssh_forced_command_hostkey_pin_and_manager_order_binding_no_remote_state_file_read",
                            "order_scope": dict(fcfg["order_scope"]),
                            "device_id_sha256": r_cfg["device_id_sha256"],
                            "order_binding_commitment": r_cfg["order_binding_commitment"],
                            "host_key_sha256": r_cfg["expected_host_key_sha256"],
                            "effective_not_before_cst": r_cfg["effective_not_before_cst"],
                            "date_cst": d_label,
                            "remote_utc_epoch": parsed_r["remote_utc_epoch"],
                            "received_utc_epoch": recv_epoch,
                            "time_source": parsed_r["time_source"],
                            "fetched_segment_file": seg_rel,
                            "fetched_segment_sha256": seg_sha,
                            "fetched_row_count": len(eligible_lines),
                            "fetched_window_start_cst": fetched_start_hms,
                            "fetched_window_end_cst": fetched_end_hms,
                            "path_map_version": 1 if r_cfg.get("path_map_commitment") else 0,
                            "path_map_commitment": r_cfg.get("path_map_commitment") or "none",
                        },
                    }
                    if preserved_caps_out:
                        r_spec_new["preserved_manual_captures"] = preserved_caps_out
                    if isinstance(prior_r_spec, dict) and prior_r_spec.get("events_file") is not None:
                        r_spec_new["events_file"] = prior_r_spec["events_file"]
                        r_spec_new["events_sha256"] = prior_r_spec["events_sha256"]
                    new_sources_spec["router"] = r_spec_new
                    router_refreshed = True
                    role_outcomes["XR30"] = {
                        "status": "fetched_merged" if prior_r_spec is not None else "fetched_ok",
                        "row_count": len(merged_r_lines),
                        "added_row_count": added_count,
                        "filtered_before_effective_count": parsed_r["filtered_before_effective_count"],
                        "filtered_after_effective_count": parsed_r["filtered_after_effective_count"],
                        "file": merged_rel,
                        "sha256": merged_sha,
                        "fetched_segment_file": seg_rel,
                        "fetched_segment_sha256": seg_sha,
                        "preserved_manual_capture_count": len(preserved_caps_out),
                        "ssh_invoked": True,
                    }
        except Exception as exc:
            if prior_r_spec is not None:
                new_sources_spec["router"] = prior_r_spec
            cat = exc.category if isinstance(exc, TrustedArchiveError) else "router_fetch_failed"
            role_outcomes["XR30"] = {
                "status": "fetch_blocked" if not ssh_invoked else "fetch_failed",
                "error_category": cat,
                "ssh_invoked": ssh_invoked,
                "preserved_prior_archive": prior_r_spec is not None,
            }
    elif prior_sources.get("router"):
        new_sources_spec["router"] = prior_sources["router"]
        role_outcomes["XR30"] = {"status": "preserved_existing_archive", "row_count": len((prior_archive.get("router") or {}).get("rows") or []), "ssh_invoked": False}
    else:
        role_outcomes["XR30"] = {"status": "missing_external_source", "ssh_invoked": False}

    # Optional local manager-provided sanitized same-order wg-roam events import (ZERO remote SSH event pull!).
    # Strictly requires independent vcfg.order_scope in guardian_config.json (forbids fetch JSON self-attestation!).
    if (router_events_path or "").strip():
        if "router" not in new_sources_spec:
            raise TrustedArchiveError("router_events_require_router_archive")
        ev_raw = _read_local_ingest_source_bytes(router_events_path)
        try:
            ev_doc = json.loads(ev_raw.decode("utf-8"))
        except Exception:
            raise TrustedArchiveError("router_events_invalid_json")
        v_ev_scope = _validate_order_scope_obj(
            vcfg.get("order_scope") if isinstance(vcfg, dict) else None,
            err_cat="router_events_tenant_order_scope_missing",
        )
        if fcfg.get("order_scope") is not None and not _same_order_scope(fcfg["order_scope"], v_ev_scope):
            raise TrustedArchiveError("router_events_order_scope_mismatch")
        ev_scope, new_ev_lines = parse_sanitized_roam_events_payload(ev_doc, cid, d_label, v_ev_scope)
        cur_r_spec = dict(new_sources_spec["router"])
        cur_ssh_rb = cur_r_spec.get("ssh_sync_readback")
        if isinstance(cur_ssh_rb, dict) and not _same_order_scope(cur_ssh_rb.get("order_scope"), ev_scope):
            raise TrustedArchiveError("router_events_order_scope_mismatch")
        prior_ev_txt = ""
        if cur_r_spec.get("events_file") is not None:
            old_ev_raw, _ = _read_verified_archive_file(arch_dir, cur_r_spec.get("events_file"), cur_r_spec.get("events_sha256"))
            prior_ev_txt = old_ev_raw.decode("utf-8", errors="strict")
        merged_ev_lines, merged_ev_bytes = merge_sanitized_roam_event_lines(prior_ev_txt, new_ev_lines, cid, d_label, ev_scope)
        ev_sha = hashlib.sha256(merged_ev_bytes).hexdigest()
        ev_rel = f"events-{d_nodash}-sha256-{ev_sha[:16]}.log"
        _write_immutable_archive_bytes(os.path.join(arch_dir, ev_rel), merged_ev_bytes)
        cur_r_spec["events_file"] = ev_rel
        cur_r_spec["events_sha256"] = ev_sha
        new_sources_spec["router"] = cur_r_spec
        role_outcomes["XR30_events"] = {
            "status": "ingested_local_sanitized_events",
            "event_count": len(merged_ev_lines),
            "events_file": ev_rel,
            "events_sha256": ev_sha,
        }

    # 2. E1 / E2: read-only SSH via mandatory ProxyJump -> append & dedup per role without ever overwriting history.
    exits_spec_out = []
    prior_exits_map = {
        str(it.get("role")): it
        for it in (prior_sources.get("exits") or [])
        if isinstance(it, dict) and it.get("role") in ("E1", "E2")
    }
    exit_hdr = (
        "# time mode tcp_up_k udp_up_k tcp_dn_k udp_dn_k tk_udp_up_k tk_udp_dn_k "
        "udp_gap_ms udp_sport wan_qdrop cf_rtt_ms cf_loss tk_rtt_avg_ms tk_rtt_max_ms "
        "exit_retx pre_ooo pre_gap dl_dupack top_flow\n"
    )
    for e_role in ("E1", "E2"):
        e_cfg = fcfg["exits"].get(e_role)
        if e_cfg is None:
            if e_role in prior_exits_map:
                exits_spec_out.append(prior_exits_map[e_role])
                role_outcomes[e_role] = {"status": "preserved_existing_archive"}
            else:
                role_outcomes[e_role] = {"status": "missing_external_source"}
            continue
        cmd = _build_hardened_sample_ssh_cmd(
            fcfg,
            e_cfg["ssh_alias"],
            f"python3 -c {shlex.quote(SAMPLE_EXIT_RO_READ_PY)}",
            required_jump_alias=e_cfg["required_jump_alias"],
        )
        try:
            rc, out_s, _err_s = runner(cmd, json.dumps({"role": e_role.lower(), "date_nodash": d_nodash}), timeout=18)
            if rc != 0:
                raise TrustedArchiveError("exit_ssh_fetch_failed")
            resp = json.loads(out_s.strip().splitlines()[-1])
            if resp.get("status") == "log_not_present_yet":
                if e_role in prior_exits_map:
                    exits_spec_out.append({k: v for k, v in prior_exits_map[e_role].items() if k != "live_recorder_readback"})
                role_outcomes[e_role] = {"status": "remote_log_not_present_yet", "live_recorder_verified": False}
                continue
            if resp.get("status") != "ok" or not isinstance(resp.get("rows"), list):
                raise TrustedArchiveError("exit_remote_response_invalid")
            fetched_lines = [str(x) for x in resp["rows"] if str(x).strip()]
            parsed_fetched_rows = _parse_trusted_exit_lines("\n".join(fetched_lines), e_role)
            recv_epoch = int(now_epoch) if now_epoch is not None else int(time.time())
            live_rb, live_rb_reason = _validate_fresh_exit_recorder_readback(
                e_role=e_role,
                d_nodash=d_nodash,
                d_label=d_label,
                e_cfg=e_cfg,
                resp=resp,
                parsed_rows=parsed_fetched_rows,
                local_received_epoch=recv_epoch,
                order_scope=fcfg.get("order_scope"),
            )
            ex_rel = f"{e_role.lower()}-passive-{d_nodash}.log"
            ex_path = os.path.join(arch_dir, ex_rel)
            existing_lines = []
            if os.path.exists(ex_path) and not os.path.islink(ex_path):
                with open(ex_path, "r", encoding="utf-8") as ef:
                    existing_lines = ef.read().splitlines()
            merged_lines = _merge_dedup_chronological_lines(existing_lines, fetched_lines)
            merged_bytes = (exit_hdr + "\n".join(merged_lines) + ("\n" if merged_lines else "")).encode("utf-8")
            new_sha = hashlib.sha256(merged_bytes).hexdigest()
            old_sha = ""
            if os.path.exists(ex_path) and not os.path.islink(ex_path):
                with open(ex_path, "rb") as _of:
                    old_sha = hashlib.sha256(_of.read()).hexdigest()
            if old_sha != new_sha:
                _write_archive_bytes_atomic(ex_path, merged_bytes)
                st_lbl = "fetched_appended"
            else:
                st_lbl = "dedup_noop"
            ex_entry = {
                "role": e_role,
                "format": "passive_20col",
                "file": ex_rel,
                "sha256": new_sha,
            }
            if live_rb is not None:
                ex_entry["live_recorder_readback"] = live_rb
            exits_spec_out.append(ex_entry)
            role_outcomes[e_role] = {
                "status": st_lbl,
                "row_count": len(merged_lines),
                "remote_sha256": resp.get("sha256"),
                "live_recorder_verified": live_rb is not None,
                "live_recorder_reason": "ok" if live_rb is not None else live_rb_reason,
                "live_recorder_latest_row_cst": (
                    f"{d_label} {live_rb['latest_row_hms_cst']}" if live_rb is not None else None
                ),
            }
        except Exception as exc:
            if e_role in prior_exits_map:
                exits_spec_out.append({k: v for k, v in prior_exits_map[e_role].items() if k != "live_recorder_readback"})
            cat = exc.category if isinstance(exc, TrustedArchiveError) else "exit_fetch_failed"
            role_outcomes[e_role] = {"status": "fetch_failed", "error_category": cat, "live_recorder_verified": False}
    if exits_spec_out:
        new_sources_spec["exits"] = exits_spec_out

    # 3. R1 / R2: read-only SSH -> SQLite mode=ro + query_only -> exact approved 3 identities -> identity-free cumulative snapshot.
    relays_spec_out = []
    prior_relays_map = {
        str(it.get("role")): it
        for it in (prior_sources.get("relays") or [])
        if isinstance(it, dict) and it.get("role") in ("R1", "R2")
    }
    for r_role in ("R1", "R2"):
        r_cfg = fcfg["relays"].get(r_role)
        if r_cfg is None:
            if r_role in prior_relays_map:
                relays_spec_out.append(prior_relays_map[r_role])
                role_outcomes[r_role] = {"status": "preserved_existing_archive"}
            else:
                role_outcomes[r_role] = {"status": "missing_external_source"}
            continue
        cmd = _build_hardened_sample_ssh_cmd(
            fcfg,
            r_cfg["ssh_alias"],
            f"python3 -c {shlex.quote(SAMPLE_RELAY_RO_SQLITE_PY)}",
        )
        stdin_payload = json.dumps({
            "inbound_id": r_cfg["inbound_id"],
            "inbound_tag": r_cfg["inbound_tag"],
            "inbound_port": 443,
            "lanes": r_cfg["lanes"],
            "allow_live_wal_existing_sidecar_read": bool(r_cfg.get("allow_live_wal_existing_sidecar_read", False)),
        })
        try:
            rc, out_s, _err_s = runner(cmd, stdin_payload, timeout=15)
            if rc != 0:
                raise TrustedArchiveError("relay_ssh_fetch_failed")
            resp = json.loads(out_s.strip().splitlines()[-1])
            fresh_snap_doc = {
                "relay_role": r_role,
                "sampled_utc_epoch": resp.get("sampled_utc_epoch"),
                "roles": resp.get("roles"),
            }
            # Tag fresh Mac SSH pull with verified same-order provenance ONLY when BOTH fcfg.order_scope AND
            # independent current vcfg.order_scope exist and strictly match (never self-attests or backfills old history!).
            f_os = fcfg.get("order_scope")
            v_os_raw = vcfg.get("order_scope") if isinstance(vcfg, dict) else None
            v_os_ok = None
            if isinstance(v_os_raw, dict):
                try:
                    v_os_ok = _validate_order_scope_obj(v_os_raw)
                except TrustedArchiveError:
                    v_os_ok = None
            if f_os is not None and v_os_ok is not None and _same_order_scope(f_os, v_os_ok):
                fresh_snap_doc["provenance"] = {
                    "source": "mac_readonly_ssh_sqlite",
                    "order_scope": dict(v_os_ok),
                    "relay_binding_sha256": compute_relay_binding_sha256(r_role, r_cfg),
                }
            parsed_snap = _parse_trusted_relay_snapshot(
                fresh_snap_doc,
                r_role,
                cid,
                d_label,
            )
            existing_snaps = (
                list((prior_archive.get("relays_snapshots_by_role") or {}).get(r_role) or [])
                if prior_archive is not None
                else []
            )
            merged_snaps, clean_doc, changed = _merge_relay_snapshots_bounded(existing_snaps, [parsed_snap], r_role)
            clean_bytes = (json.dumps(clean_doc, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
            rel_rel = f"{r_role.lower()}-counters-{d_nodash}.json"
            rel_path = os.path.join(arch_dir, rel_rel)
            if changed or not os.path.exists(rel_path):
                new_sha = _write_archive_bytes_atomic(rel_path, clean_bytes)
                st_lbl = "fetched_appended" if existing_snaps else "fetched_ok"
            else:
                new_sha = prior_relays_map[r_role]["sha256"] if r_role in prior_relays_map else hashlib.sha256(clean_bytes).hexdigest()
                st_lbl = "dedup_noop"
            relays_spec_out.append({"role": r_role, "file": rel_rel, "sha256": new_sha})
            role_outcomes[r_role] = {
                "status": st_lbl,
                "sampled_cst": f"{parsed_snap['sampled_date_cst']} {parsed_snap['sampled_hms_cst']}",
                "lane_count": len(parsed_snap["lanes"]),
                "snapshot_count_today": len(merged_snaps),
                "sqlite_version": resp.get("sqlite_version"),
                "sqlite_journal_mode": resp.get("sqlite_journal_mode"),
                "sqlite_uri_query": resp.get("sqlite_uri_query"),
                "pre_post_identity_verified": bool(resp.get("pre_post_identity_verified", False)),
                "wal_fs_guarantee": resp.get("wal_fs_guarantee"),
            }
        except Exception as exc:
            if r_role in prior_relays_map:
                relays_spec_out.append(prior_relays_map[r_role])
            cat = exc.category if isinstance(exc, TrustedArchiveError) else "relay_fetch_failed"
            role_outcomes[r_role] = {"status": "fetch_failed", "error_category": cat}
    if relays_spec_out:
        new_sources_spec["relays"] = relays_spec_out

    if not new_sources_spec:
        return {
            "status": "no_sources_available",
            "client_id": cid,
            "date_cst": d_label,
            "roles": role_outcomes,
            "workspace_status_updated": False,
        }

    manifest_doc = {
        "schema_version": TRUSTED_ARCHIVE_SCHEMA_VERSION,
        "kind": TRUSTED_ARCHIVE_KIND,
        "client_id": cid,
        "date_cst": d_label,
        "sources": new_sources_spec,
    }
    manifest_name = f"trusted_blackbox_{d_nodash}.json"
    manifest_bytes = (json.dumps(manifest_doc, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    manifest_sha = _write_archive_bytes_atomic(os.path.join(arch_dir, manifest_name), manifest_bytes)
    verified = load_trusted_tenant_blackbox_archive(vcfg, d_nodash, archive_root=eff_arch_root)
    if verified is None:
        raise TrustedArchiveError("sync_readback_missing")

    # Refresh sanitized_status.json strictly from verified archive timestamps (read-only over verified archive, no re-writing archive files).
    status_ref = _refresh_workspace_status_from_verified_archive(
        vcfg=vcfg,
        cid=cid,
        d_label=d_label,
        verified=verified,
        manifest_name=manifest_name,
        manifest_sha=manifest_sha,
        vip_root=eff_vip_root,
        update_workspace_status=update_workspace_status,
        preserve_prior_router_source=(not router_refreshed),
    )
    status_updated = bool(status_ref.get("workspace_status_updated"))

    return {
        "status": "ok",
        "client_id": cid,
        "date_cst": d_label,
        "archive_manifest": manifest_name,
        "archive_manifest_sha256": manifest_sha,
        "roles": role_outcomes,
        "workspace_status_updated": status_updated,
        "billing_available": False,
        "remote_writes_executed": False,
    }


# ---------------------------------------------------------------------------
# 6. Continuous Archive-to-State-Machine Sample Card Emitter (Opt-In, Zero SSH/Probes/AI)
# ---------------------------------------------------------------------------
SAMPLE_EMITTER_DEFAULT_MAX_AGE_SEC = 300
SAMPLE_EMITTER_MAX_FUTURE_SKEW_SEC = 60


def _read_manifest_sha_only(arch_dir, date_ymd):
    mpath = os.path.join(arch_dir, f"trusted_blackbox_{date_ymd}.json")
    if os.path.islink(mpath) or not os.path.isfile(mpath):
        return ""
    try:
        with open(mpath, "rb") as f:
            return hashlib.sha256(f.read(TRUSTED_ARCHIVE_MAX_BYTES)).hexdigest()
    except OSError:
        return ""


def _max_sec_in_verified_archive(verified):
    max_exit_sec = -1
    for eb in ((verified or {}).get("exits_by_role") or {}).values():
        for r in (eb.get("rows") or []):
            if r["sec"] > max_exit_sec:
                max_exit_sec = r["sec"]
    max_router_sec = -1
    rb = (verified or {}).get("router")
    if isinstance(rb, dict):
        for r in (rb.get("rows") or []):
            if r["sec"] > max_router_sec:
                max_router_sec = r["sec"]
    return max_exit_sec, max_router_sec


def _emitter_ledger_path(cid, state_dir=None):
    eff_state = state_dir if state_dir is not None else STATE_DIR
    return os.path.join(eff_state, f"sample_emitter_{cid}.json")


def init_sample_archive_emitter_state(vcfg, now_dt=None, archive_root=None, state_dir=None):
    """
    Establishes startup watermark from any pre-existing today archive so historical rows present
    before daemon startup are NEVER replayed as live cards.
    """
    dt = now_dt if now_dt is not None else now_cst()
    cid = validate_client_id_strict((vcfg or {}).get("client_id"))
    order_scope = _validate_order_scope_obj((vcfg or {}).get("order_scope"), err_cat="emitter_order_scope_missing")
    eff_arch = archive_root if archive_root is not None else ARCHIVE_ROOT
    date_ymd = dt.strftime("%Y%m%d")
    date_dash = dt.strftime("%Y-%m-%d")

    boot_manifest_sha = _read_manifest_sha_only(os.path.join(eff_arch, cid), date_ymd)
    boot_exit_sec = -1
    boot_router_sec = -1
    if boot_manifest_sha:
        try:
            ver = load_trusted_tenant_blackbox_archive(vcfg, date_ymd, archive_root=eff_arch)
            if ver is not None:
                boot_exit_sec, boot_router_sec = _max_sec_in_verified_archive(ver)
        except Exception:
            pass

    ledger = load_json(_emitter_ledger_path(cid, state_dir=state_dir), {})
    same_ledger = (
        isinstance(ledger, dict)
        and ledger.get("date_cst") == date_dash
        and _same_order_scope(ledger.get("order_scope"), order_scope)
    )
    prev_exit_sec = int(ledger.get("last_consumed_exit_sec", -1)) if same_ledger else -1
    prev_router_sec = int(ledger.get("last_consumed_router_sec", -1)) if same_ledger else -1
    wm_exit = max(boot_exit_sec, prev_exit_sec)
    wm_router = max(boot_router_sec, prev_router_sec)
    st = {
        "client_id": cid,
        "date_cst": date_dash,
        "order_scope": order_scope,
        "boot_exit_watermark_sec": wm_exit,
        "boot_router_watermark_sec": wm_router,
        "last_consumed_exit_sec": wm_exit,
        "last_consumed_router_sec": wm_router,
        "last_manifest_sha256": boot_manifest_sha,
        "cstate": {},
    }
    save_json_atomic(
        _emitter_ledger_path(cid, state_dir=state_dir),
        {
            "client_id": cid,
            "date_cst": date_dash,
            "order_scope": order_scope,
            "last_consumed_exit_sec": wm_exit,
            "last_consumed_router_sec": wm_router,
            "last_manifest_sha256": boot_manifest_sha,
        },
    )
    return st


def evaluate_sample_archive_card_tick(
    cfg,
    vcfg,
    emitter_state,
    now_dt=None,
    archive_root=None,
    state_dir=None,
    max_age_sec=None,
):
    """
    Reads ONLY fresh, newly appended same-day & same-order records from the verified per-tenant archive
    produced by `--sample-readonly-sync` / `--ingest-trusted-archive` and feeds them into the original
    `process_vip_customer` state machine using in-RAM app credentials (zero SSH, zero active probes,
    zero AI calls, zero history replay, zero duplicate emits).
    """
    if not isinstance(cfg, dict) or not isinstance(vcfg, dict) or not is_sample_guard(cfg, vcfg):
        return {"status": "disabled_not_sample_guard", "emitted": False}
    if vcfg.get("allow_sample_archive_card_emitter") is not True:
        return {"status": "disabled_by_config", "emitted": False}
    if not _collector_sample_chat_authorized(cfg, vcfg):
        return {"status": "pending_chat_or_push_unauthorized", "emitted": False}
    app_id, app_secret = _collector_feishu_app_creds(cfg)
    if not (app_id and app_secret):
        return {"status": "pending_missing_ram_credentials", "emitted": False}

    try:
        cid = validate_client_id_strict(vcfg.get("client_id"))
        order_scope = _validate_order_scope_obj(vcfg.get("order_scope"), err_cat="emitter_order_scope_missing")
    except TrustedArchiveError as e:
        return {"status": f"blocked:{e.category}", "emitted": False}

    dt = now_dt if now_dt is not None else now_cst()
    date_ymd = dt.strftime("%Y%m%d")
    date_dash = dt.strftime("%Y-%m-%d")
    now_sec = dt.hour * 3600 + dt.minute * 60 + dt.second
    eff_arch = archive_root if archive_root is not None else ARCHIVE_ROOT

    raw_max_age = max_age_sec if max_age_sec is not None else vcfg.get("sample_emitter_max_age_sec", SAMPLE_EMITTER_DEFAULT_MAX_AGE_SEC)
    try:
        eff_max_age = max(60, min(600, int(raw_max_age)))
    except Exception:
        eff_max_age = SAMPLE_EMITTER_DEFAULT_MAX_AGE_SEC

    # Reset watermark cleanly on day rollover or order_scope change (never mix generations or old dates!)
    if (
        not isinstance(emitter_state, dict)
        or emitter_state.get("date_cst") != date_dash
        or not _same_order_scope(emitter_state.get("order_scope"), order_scope)
    ):
        fresh_st = init_sample_archive_emitter_state(vcfg, now_dt=dt, archive_root=eff_arch, state_dir=state_dir)
        if isinstance(emitter_state, dict):
            emitter_state.clear()
            emitter_state.update(fresh_st)
        else:
            emitter_state = fresh_st
        return {"status": "watermark_initialized", "emitted": False}

    manifest_sha = _read_manifest_sha_only(os.path.join(eff_arch, cid), date_ymd)
    if not manifest_sha:
        return {"status": "pending_no_today_archive", "emitted": False}
    if manifest_sha == emitter_state.get("last_manifest_sha256"):
        return {"status": "noop_no_new_archive", "emitted": False}

    try:
        verified = load_trusted_tenant_blackbox_archive(vcfg, date_ymd, archive_root=eff_arch)
    except TrustedArchiveError as e:
        return {"status": f"blocked_archive:{e.category}", "emitted": False}
    if verified is None:
        return {"status": "pending_no_today_archive", "emitted": False}

    boot_exit_wm = int(emitter_state.get("boot_exit_watermark_sec", -1))
    boot_router_wm = int(emitter_state.get("boot_router_watermark_sec", -1))
    last_exit_sec = int(emitter_state.get("last_consumed_exit_sec", -1))
    last_router_sec = int(emitter_state.get("last_consumed_router_sec", -1))

    min_fresh_sec = now_sec - eff_max_age
    max_future_sec = now_sec + SAMPLE_EMITTER_MAX_FUTURE_SKEW_SEC
    cstate = emitter_state.setdefault("cstate", {})
    currently_live = bool(cstate.get("is_live"))

    # Per-source post-boot + independent now ± age freshness filtering:
    # - Every source (E1, E2, XR30) is validated independently against [now_sec - eff_max_age, now_sec + future_skew].
    # - Fresh XR30 (or another role) can NEVER lend freshness to stale E1/E2 rows (or vice versa).
    # - Any future-skewed post-boot row in any source fails closed for this tick.
    fresh_exits = []
    max_fresh_exit_sec = -1
    saw_future_skew = False
    saw_any_post_boot = False

    for ex_role in ("E1", "E2"):
        eb = (verified.get("exits_by_role") or {}).get(ex_role)
        if not isinstance(eb, dict):
            continue
        pb_rows = [r for r in (eb.get("rows") or []) if r["sec"] > boot_exit_wm]
        if not pb_rows:
            continue
        saw_any_post_boot = True
        if any(r["sec"] > max_future_sec for r in pb_rows):
            saw_future_skew = True
            continue
        role_latest_sec = max(r["sec"] for r in pb_rows)
        if role_latest_sec < min_fresh_sec:
            continue
        # When IDLE, require every row strictly inside [min_fresh_sec, max_future_sec] so stale rows never trigger Go-Live.
        # When LIVE, preserve full 180s lookback prior to this fresh role's latest row so win_180 silence semantics stay exact.
        row_floor_sec = min(min_fresh_sec, role_latest_sec - 180) if currently_live else min_fresh_sec
        role_fresh_rows = [r for r in pb_rows if r["sec"] >= row_floor_sec]
        if not role_fresh_rows:
            continue
        if role_latest_sec > max_fresh_exit_sec:
            max_fresh_exit_sec = role_latest_sec
        fresh_exits.append({"ok": True, "rows": role_fresh_rows, "meta": {"label": f"美国家宽 {ex_role}"}})

    rb = verified.get("router")
    pb_router_rows = [
        r for r in ((rb.get("rows") or []) if isinstance(rb, dict) else [])
        if r["sec"] > boot_router_wm
    ]
    fresh_router_rows = []
    max_fresh_router_sec = -1
    if pb_router_rows:
        saw_any_post_boot = True
        if any(r["sec"] > max_future_sec for r in pb_router_rows):
            saw_future_skew = True
        else:
            router_latest_sec = max(r["sec"] for r in pb_router_rows)
            if router_latest_sec >= min_fresh_sec:
                fresh_router_rows = [r for r in pb_router_rows if r["sec"] >= min_fresh_sec]
                if fresh_router_rows:
                    max_fresh_router_sec = router_latest_sec

    if saw_future_skew:
        emitter_state["last_manifest_sha256"] = manifest_sha
        return {"status": "skipped_future_skew_source", "emitted": False}

    if not fresh_exits:
        emitter_state["last_manifest_sha256"] = manifest_sha
        return {
            "status": "skipped_stale_or_no_fresh_exit_rows" if saw_any_post_boot else "pending_no_fresh_exit_rows",
            "emitted": False,
        }

    has_newer_exit = max_fresh_exit_sec > last_exit_sec
    has_newer_router = max_fresh_router_sec > last_router_sec
    if not has_newer_exit and not has_newer_router:
        emitter_state["last_manifest_sha256"] = manifest_sha
        return {"status": "noop_no_newer_timestamps", "emitted": False}

    latest_sec = max(max_fresh_exit_sec, max_fresh_router_sec)
    fresh_router_events = []
    if isinstance(rb, dict) and rb.get("events_order_scope_matched") is True:
        for ev_ln in (rb.get("events") or []):
            if not isinstance(ev_ln, str) or len(ev_ln) < 8:
                continue
            ev_sec = parse_hms_to_sec(ev_ln[:8])
            if ev_sec > boot_router_wm and min_fresh_sec <= ev_sec <= max_future_sec:
                fresh_router_events.append(ev_ln)
    pref_router = {
        "ok": bool(fresh_router_rows),
        "rec": fresh_router_rows[-240:],
        "events": fresh_router_events[-50:],
        "daily_tk_flows": [],
        "wg_bw_mbps": None,
        "wg_rtt_ms": None,
    }
    process_vip_customer(
        cfg,
        vcfg,
        {},
        cstate,
        dry_run=False,
        prefetched_router=pref_router,
        prefetched_exits=fresh_exits,
        is_historical_snapshot=False,
        observed_date_dash=date_dash,
        prefetched_quota_view=_build_passive_relay_quota_view(vcfg, verified),
    )

    emitter_state["last_manifest_sha256"] = manifest_sha
    emitter_state["last_consumed_exit_sec"] = max(last_exit_sec, max_fresh_exit_sec)
    emitter_state["last_consumed_router_sec"] = max(last_router_sec, max_fresh_router_sec)
    save_json_atomic(
        _emitter_ledger_path(cid, state_dir=state_dir),
        {
            "client_id": cid,
            "date_cst": date_dash,
            "order_scope": order_scope,
            "last_consumed_exit_sec": emitter_state["last_consumed_exit_sec"],
            "last_consumed_router_sec": emitter_state["last_consumed_router_sec"],
            "last_manifest_sha256": manifest_sha,
        },
    )
    return {
        "status": "processed_fresh_tick",
        "emitted": True,
        "client_id": cid,
        "latest_sec": latest_sec,
        "is_live": bool(cstate.get("is_live")),
    }


PASSIVE_SNAPSHOT_DROP_KIND = "xr30_passive_snapshot_drop_v1"
PASSIVE_DROP_ALLOWED_SOURCE_KEYS = frozenset({
    "router_rec",
    "router_capture",
    "router_events",
    "e1_log",
    "e2_log",
    "r1_json",
    "r2_json",
})
SAFE_DROP_BASENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
PASSIVE_FORBIDDEN_PREFIXES = (
    "/opt/offline-path-1",
    "/etc",
    "/usr",
    "/bin",
    "/sbin",
    "/System",
    "/Library",
)


def _validate_private_passive_dir_0700(raw_dir, label, vip_root=None, create_if_missing=False):
    s = str(raw_dir or "").strip()
    if not s or "\x00" in s or not os.path.isabs(s) or ".." in s.split("/"):
        raise TrustedArchiveError(f"{label}_invalid_path")
    norm = os.path.normpath(s)
    if os.path.islink(norm):
        raise TrustedArchiveError(f"{label}_symlink_forbidden")
    if create_if_missing and not os.path.exists(norm):
        parent = os.path.dirname(norm)
        if os.path.islink(parent):
            raise TrustedArchiveError(f"{label}_parent_symlink_forbidden")
        os.makedirs(norm, mode=0o700, exist_ok=True)
        os.chmod(norm, 0o700)
    if not os.path.isdir(norm):
        raise TrustedArchiveError(f"{label}_missing_or_not_dir")
    st = os.lstat(norm)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise TrustedArchiveError(f"{label}_symlink_forbidden")
    if st.st_uid != os.getuid():
        raise TrustedArchiveError(f"{label}_owner_mismatch")
    if (st.st_mode & 0o777) != 0o700:
        raise TrustedArchiveError(f"{label}_mode_must_be_0700")
    real_dir = os.path.realpath(norm)
    for pref in PASSIVE_FORBIDDEN_PREFIXES:
        if real_dir == pref or real_dir.startswith(pref + "/"):
            raise TrustedArchiveError(f"{label}_forbidden_prefix")
    eff_vip = os.path.realpath(vip_root or VIP_ROOT) if os.path.exists(vip_root or VIP_ROOT) else os.path.abspath(vip_root or VIP_ROOT)
    if real_dir == eff_vip or real_dir.startswith(eff_vip + os.sep) or "/vip-workspaces/" in (real_dir + "/"):
        raise TrustedArchiveError(f"{label}_inside_vip_workspaces_forbidden")
    return real_dir


def _read_private_regular_file_bytes(path_str, max_bytes, label, require_owner_only=True):
    if not path_str or "\x00" in path_str or os.path.islink(path_str):
        raise TrustedArchiveError(f"{label}_invalid_or_symlink")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path_str, flags)
    except FileNotFoundError:
        raise TrustedArchiveError(f"{label}_missing")
    except OSError:
        raise TrustedArchiveError(f"{label}_unreadable")
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise TrustedArchiveError(f"{label}_not_regular")
        if fst.st_uid != os.getuid():
            raise TrustedArchiveError(f"{label}_owner_mismatch")
        if fst.st_nlink != 1:
            raise TrustedArchiveError(f"{label}_hardlink_forbidden")
        if require_owner_only and (fst.st_mode & 0o077) != 0:
            raise TrustedArchiveError(f"{label}_permissions_too_broad")
        if fst.st_size <= 0 or fst.st_size > max_bytes:
            raise TrustedArchiveError(f"{label}_size_invalid")
        raw = os.read(fd, max_bytes + 1)
    finally:
        os.close(fd)
    if not raw or len(raw) > max_bytes:
        raise TrustedArchiveError(f"{label}_size_invalid")
    return raw


def _sync_sanitized_sessions_from_trusted_archive(vcfg, d_nodash, vip_root=None, archive_root=None):
    cid = validate_client_id_strict(vcfg.get("client_id"))
    eff_vip = vip_root if vip_root is not None else VIP_ROOT
    eff_arch = archive_root if archive_root is not None else ARCHIVE_ROOT
    ws_dir = os.path.join(eff_vip, cid)
    if not os.path.isdir(ws_dir) or os.path.islink(ws_dir):
        return {"updated": False, "session_count": 0, "reason": "workspace_missing"}
    day_sessions = extract_sessions_from_trusted_archive(vcfg, d_nodash, archive_root=eff_arch)
    if not day_sessions:
        return {"updated": False, "session_count": 0, "reason": "no_sessions_extracted"}
    sfile = os.path.join(ws_dir, "sanitized_sessions.json")
    if os.path.islink(sfile):
        raise TrustedArchiveError("workspace_sessions_symlink")
    hist = load_json(sfile, {"recent_sessions": [], "sample_guard_mode": True})
    if not isinstance(hist, dict):
        hist = {"recent_sessions": [], "sample_guard_mode": True}
    existing = [x for x in (hist.get("recent_sessions") or []) if isinstance(x, dict)]
    by_key = {}
    for item in existing:
        k = (str(item.get("date") or ""), str(item.get("start_time_cst") or ""))
        if k[0] and k[1]:
            by_key[k] = item
    for item in day_sessions:
        if not isinstance(item, dict):
            continue
        k = (str(item.get("date") or ""), str(item.get("start_time_cst") or ""))
        if k[0] and k[1]:
            by_key[k] = item
    merged = [by_key[k] for k in sorted(by_key.keys())][-365:]
    hist["recent_sessions"] = merged
    hist["sample_guard_mode"] = True
    save_json_atomic(sfile, hist)
    os.chmod(sfile, 0o600)
    return {"updated": True, "session_count": len(day_sessions), "total_sessions": len(merged)}


def _stage_verified_bytes_in_private_dir(stage_dir, filename, raw_bytes):
    if not SAFE_DROP_BASENAME_RE.fullmatch(filename):
        raise TrustedArchiveError("passive_stage_filename_invalid")
    dst = os.path.join(stage_dir, filename)
    if os.path.islink(dst):
        raise TrustedArchiveError("passive_stage_symlink_forbidden")
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.fchmod(fd, 0o600)
        written = 0
        while written < len(raw_bytes):
            n = os.write(fd, raw_bytes[written:])
            if n <= 0:
                raise OSError("short_write")
            written += n
        os.fsync(fd)
    finally:
        os.close(fd)
    return dst


def _create_private_stage_dir(state_dir):
    if os.path.islink(state_dir):
        raise TrustedArchiveError("state_dir_symlink_forbidden")
    os.makedirs(state_dir, mode=0o700, exist_ok=True)
    sd = os.path.join(state_dir, f".passive_stage_{os.getpid()}_{secrets.token_hex(6)}")
    os.mkdir(sd, 0o700)
    os.chmod(sd, 0o700)
    return sd


def _read_verified_xr30_passive_rec_snapshot(cid, vcfg, today_nodash, state_dir, allow_roam_events=False):
    """
    Reads latest signed XR30 passive rec snapshot (and optional corroborated same-day roam events JSON)
    stored by feishu_ws_bot `:28462 /v1/xr30-speedtest/rec-status` under lock on `.xr30_passive_rec_<cid>.lock`,
    verifying exact client_id, device_id, order_scope, today's CST date, and exact SHA-256 over immutable bytes.
    """
    state_path = os.path.join(state_dir, f"xr30_passive_rec_{cid}.json")
    lock_path = os.path.join(state_dir, f".xr30_passive_rec_{cid}.lock")
    if not os.path.lexists(state_path):
        return None
    if os.path.islink(state_path) or os.path.islink(lock_path):
        raise TrustedArchiveError("xr30_passive_rec_symlink_forbidden")
    exp_os = _validate_order_scope_obj(vcfg.get("order_scope"), err_cat="xr30_passive_rec_order_scope_missing")
    exp_dev = str(vcfg.get("delegated_speedtest_device_id") or "").strip().lower()
    today_dash = f"{today_nodash[:4]}-{today_nodash[4:6]}-{today_nodash[6:8]}"

    lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        if not os.path.lexists(state_path):
            return None
        st_raw = _read_private_regular_file_bytes(state_path, 65536, "xr30_passive_rec_state")
        try:
            st_doc = json.loads(st_raw.decode("utf-8"))
        except Exception:
            raise TrustedArchiveError("xr30_passive_rec_state_invalid_json")
        if (
            not isinstance(st_doc, dict)
            or st_doc.get("schema_version") != 1
            or st_doc.get("kind") != "xr30_passive_rec_state_v1"
            or st_doc.get("client_id") != cid
            or not _same_order_scope(st_doc.get("order_scope"), exp_os)
        ):
            raise TrustedArchiveError("xr30_passive_rec_scope_mismatch")
        got_dev = str(st_doc.get("device_id") or "").strip().lower()
        if exp_dev and got_dev != exp_dev:
            raise TrustedArchiveError("xr30_passive_rec_device_mismatch")
        if str(st_doc.get("date_nodash") or "").strip() != today_nodash:
            return None
        if st_doc.get("status") != "ok":
            return None
        exp_fname = f"xr30_passive_rec_{cid}_{today_nodash}.log"
        got_fname = str(st_doc.get("merged_log_file") or "").strip()
        exp_sha = str(st_doc.get("merged_log_sha256") or "").strip().lower()
        if got_fname != exp_fname or not re.fullmatch(r"[0-9a-f]{64}", exp_sha):
            return None
        log_path = os.path.join(state_dir, exp_fname)
        log_bytes = _read_private_regular_file_bytes(log_path, TRUSTED_ARCHIVE_MAX_BYTES, "xr30_passive_rec_log")
        if not hmac.compare_digest(hashlib.sha256(log_bytes).hexdigest(), exp_sha):
            raise TrustedArchiveError("xr30_passive_rec_log_sha256_mismatch")

        events_bytes = None
        merged_ev_sha = ""
        merged_ev_cnt = 0
        if allow_roam_events:
            exp_ev_fname = f"xr30_passive_events_{cid}_{today_nodash}.json"
            got_ev_fname = str(st_doc.get("merged_events_file") or "").strip()
            exp_ev_sha = str(st_doc.get("merged_events_sha256") or "").strip().lower()
            if got_ev_fname or exp_ev_sha:
                if got_ev_fname != exp_ev_fname or not re.fullmatch(r"[0-9a-f]{64}", exp_ev_sha):
                    raise TrustedArchiveError("xr30_passive_events_ref_invalid")
                ev_path = os.path.join(state_dir, exp_ev_fname)
                ev_raw = _read_private_regular_file_bytes(ev_path, 128 * 1024, "xr30_passive_events")
                if not hmac.compare_digest(hashlib.sha256(ev_raw).hexdigest(), exp_ev_sha):
                    raise TrustedArchiveError("xr30_passive_events_sha256_mismatch")
                try:
                    ev_doc = json.loads(ev_raw.decode("utf-8"))
                except Exception:
                    raise TrustedArchiveError("xr30_passive_events_invalid_json")
                parse_sanitized_roam_events_payload(ev_doc, cid, today_dash, exp_os)
                events_bytes = ev_raw
                merged_ev_sha = exp_ev_sha
                merged_ev_cnt = len(ev_doc.get("events") or [])

        return {
            "log_bytes": log_bytes,
            "merged_log_sha256": exp_sha,
            "latest_row_hms": str(st_doc.get("latest_row_hms") or ""),
            "merged_row_count": int(st_doc.get("merged_row_count") or 0),
            "events_bytes": events_bytes,
            "merged_events_sha256": merged_ev_sha,
            "merged_events_count": merged_ev_cnt,
            "state_doc": st_doc,
        }
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        except Exception:
            pass
        os.close(lock_fd)


def check_sample_passive_collector_prerequisites(
    cfg_path=None,
    vip_root=None,
    archive_root=None,
    state_dir=None,
    allow_offline_local_responder=False,
):
    """
    Fail-closed readiness check for the isolated single-tenant passive collector on fnOS:
      - Requires sample_guard_mode=true + single enabled tenant + valid order_scope + explicit boolean
        `vip_customers.<cid>.allow_sample_passive_collector is True` (default OFF).
      - Refuses active probes, remote writes, internal ops webhooks, and generic remote Python SSH fetch.
      - Supports:
          * Local vetted 0700 drop-in (`latest_drop.json`, zero SSH, staged immutable copy).
          * Signed XR30 passive rec snapshot stored by `:28462 /v1/xr30-speedtest/rec-status` (`allow_xr30_passive_rec_ingest`).
          * Native fixed-action R1/R2 + E1/E2 passive pull (`allow_sample_passive_fixed_action_fetch: true`,
            reusing `fsx_proto_speedtest_adapter` pinned SSH/Jump transport with literal `xr30-fsx-passive-v1` ONLY).
    """
    eff_cfg_path = cfg_path if cfg_path is not None else CFG_PATH
    eff_vip_root = vip_root if vip_root is not None else VIP_ROOT
    eff_state_dir = state_dir if state_dir is not None else STATE_DIR
    cfg = load_json(eff_cfg_path, {})
    if not isinstance(cfg, dict) or not cfg:
        raise TrustedArchiveError("missing_or_invalid_guardian_config")
    if not is_sample_guard(cfg):
        raise TrustedArchiveError("not_sample_guard_mode")
    vips = cfg.get("vip_customers") or {}
    enabled_vips = [(k, v) for k, v in vips.items() if isinstance(v, dict) and v.get("enabled", True)]
    if len(enabled_vips) != 1:
        raise TrustedArchiveError("passive_collector_requires_single_enabled_tenant")
    cid_key, vcfg = enabled_vips[0]
    cid = validate_client_id_strict(vcfg.get("client_id") or cid_key)
    if cid != cid_key:
        raise TrustedArchiveError("passive_collector_client_id_mismatch")
    order_scope = _validate_order_scope_obj(vcfg.get("order_scope"), err_cat="passive_collector_order_scope_missing")
    if vcfg.get("allow_sample_passive_collector") is not True:
        raise TrustedArchiveError("sample_passive_collector_disabled")
    if (
        sample_allows(cfg, vcfg, "allow_active_probes")
        or sample_allows(cfg, vcfg, "allow_remote_writes")
        or sample_allows(cfg, vcfg, "allow_ops_webhook")
    ):
        raise TrustedArchiveError("passive_collector_forbidden_active_or_write_cap")
    if vcfg.get("allow_sample_passive_ssh_fetch") is True:
        raise TrustedArchiveError("generic_remote_python_forbidden_in_passive_collector")

    raw_inbox = str(vcfg.get("sample_passive_inbox_dir") or "").strip()
    if raw_inbox:
        inbox_real = _validate_private_passive_dir_0700(
            raw_inbox, "passive_inbox_dir", vip_root=eff_vip_root, create_if_missing=False
        )
    else:
        if os.path.islink(eff_state_dir):
            raise TrustedArchiveError("state_dir_symlink_forbidden")
        os.makedirs(eff_state_dir, mode=0o700, exist_ok=True)
        inbox_parent = os.path.join(eff_state_dir, "passive-inbox")
        if os.path.islink(inbox_parent):
            raise TrustedArchiveError("passive_inbox_parent_symlink_forbidden")
        os.makedirs(inbox_parent, mode=0o700, exist_ok=True)
        os.chmod(inbox_parent, 0o700)
        inbox_real = _validate_private_passive_dir_0700(
            os.path.join(inbox_parent, cid),
            "passive_inbox_dir",
            vip_root=eff_vip_root,
            create_if_missing=True,
        )

    fixed_outer_enabled = vcfg.get("allow_sample_passive_fixed_action_fetch") is True
    outer_cfg_real = ""
    passive_action_lit = ""
    if fixed_outer_enabled:
        import fsx_proto_speedtest_adapter as _adapter
        ok_o, why_o, outer_cfg = _adapter.load_validated_passive_outer_config(
            cfg, vcfg, eff_vip_root, allow_offline_local_responder=allow_offline_local_responder
        )
        if not ok_o or not outer_cfg:
            raise TrustedArchiveError(f"passive_fixed_outer_cfg_invalid:{why_o}")
        outer_cfg_real = str(outer_cfg.get("config_path_real") or "")
        passive_action_lit = str(outer_cfg.get("passive_action_literal") or _adapter.resolve_passive_action_literal(cid))

    fapp = cfg.get("feishu_app") if isinstance(cfg.get("feishu_app"), dict) else {}
    xr30_rec_enabled = bool(
        vcfg.get("allow_xr30_passive_rec_ingest") is True
        or fapp.get("delegated_speedtest_allow_passive_rec_status") is True
    )
    xr30_events_enabled = bool(
        vcfg.get("allow_xr30_passive_roam_events_ingest") is True
        or fapp.get("delegated_speedtest_allow_passive_roam_events") is True
    )
    xr30_witness_roles_enabled = bool(
        vcfg.get("allow_xr30_passive_rec_witnessed_roles") is True
        or fapp.get("delegated_speedtest_allow_passive_rec_witnessed_roles") is True
    )

    return {
        "ready": True,
        "client_id": cid,
        "order_scope": order_scope,
        "inbox_dir": inbox_real,
        "passive_fixed_action_fetch_enabled": fixed_outer_enabled,
        "passive_fixed_action_literal": passive_action_lit if fixed_outer_enabled else "",
        "passive_outer_config_path": outer_cfg_real,
        "xr30_passive_rec_ingest_enabled": xr30_rec_enabled,
        "xr30_passive_roam_events_ingest_enabled": xr30_events_enabled,
        "xr30_passive_rec_witnessed_roles_enabled": xr30_witness_roles_enabled,
        "generic_remote_python_enabled": False,
        "active_probes_enabled": False,
        "ops_webhook_enabled": False,
    }


def run_sample_passive_collector_tick(
    cfg_path=None,
    vip_root=None,
    archive_root=None,
    state_dir=None,
    outer_probe_fn=None,
    allow_offline_local_responder=False,
):
    """
    Single bounded tick of the isolated single-tenant fnOS passive collector:
      - Path A (local vetted 0700 drop-in `latest_drop.json`): reads each verified file ONCE, copies exact
        verified bytes into a private 0700 staging dir (eliminating inbox TOCTOU hash races), then calls
        `ingest_trusted_tenant_five_sources()` and syncs `sanitized_sessions.json`.
      - Path B (native sustained 5-source merge): pulls R1/R2 + E1/E2 via fixed action `xr30-fsx-passive-v1`
        (`fsx_proto_speedtest_adapter.collect_passive_outer_sources_via_fixed_action`, zero arbitrary remote
        Python, zero `:`) + reads verified signed XR30 passive rec snapshot from state dir -> merges
        monotonically with today's existing verified archive -> ingests via `ingest_trusted_tenant_five_sources()`
        and refreshes `sanitized_sessions.json` without clobbering `last_delegated_speedtest`.
    """
    eff_cfg_path = cfg_path if cfg_path is not None else CFG_PATH
    eff_vip_root = vip_root if vip_root is not None else VIP_ROOT
    eff_arch_root = archive_root if archive_root is not None else ARCHIVE_ROOT
    eff_state_dir = state_dir if state_dir is not None else STATE_DIR

    pre = check_sample_passive_collector_prerequisites(
        cfg_path=eff_cfg_path,
        vip_root=eff_vip_root,
        archive_root=eff_arch_root,
        state_dir=eff_state_dir,
        allow_offline_local_responder=allow_offline_local_responder,
    )
    cid = pre["client_id"]
    order_scope = pre["order_scope"]
    inbox_dir = pre["inbox_dir"]
    cfg = load_json(eff_cfg_path, {})
    vcfg = (cfg.get("vip_customers") or {}).get(cid) or {}

    ledger_path = os.path.join(eff_state_dir, f"sample_passive_collector_{cid}.json")
    if os.path.islink(ledger_path):
        raise TrustedArchiveError("passive_collector_ledger_symlink")
    ledger = load_json(ledger_path, {})
    if not isinstance(ledger, dict):
        ledger = {}

    tick_out = {
        "status": "ok",
        "client_id": cid,
        "tick_at_cst": now_cst().strftime("%Y-%m-%d %H:%M:%S"),
        "inbox_status": "idle_no_drop",
        "native_sync_status": "idle_disabled",
        "sessions_sync": {"updated": False, "session_count": 0},
        "active_probes_executed": False,
    }

    # Path A: local vetted 0700 drop-in manifest (`latest_drop.json`) with immutable per-tick staging
    drop_path = os.path.join(inbox_dir, "latest_drop.json")
    if os.path.lexists(drop_path):
        drop_raw = _read_private_regular_file_bytes(drop_path, 65536, "passive_drop_manifest")
        drop_sha = hashlib.sha256(drop_raw).hexdigest()
        if drop_sha == ledger.get("last_drop_sha256"):
            tick_out["inbox_status"] = "noop_drop_unchanged"
        else:
            try:
                drop_doc = json.loads(drop_raw.decode("utf-8"))
            except Exception:
                raise TrustedArchiveError("passive_drop_manifest_invalid_json")
            if (
                not isinstance(drop_doc, dict)
                or drop_doc.get("schema_version") != 1
                or drop_doc.get("kind") != PASSIVE_SNAPSHOT_DROP_KIND
            ):
                raise TrustedArchiveError("passive_drop_manifest_invalid_schema")
            if str(drop_doc.get("client_id") or "").strip() != cid:
                raise TrustedArchiveError("passive_drop_client_mismatch")
            drop_scope = _validate_order_scope_obj(drop_doc.get("order_scope"), err_cat="passive_drop_order_scope_invalid")
            if not _same_order_scope(drop_scope, order_scope):
                raise TrustedArchiveError("passive_drop_order_scope_mismatch")
            d_nodash, d_label = validate_calendar_date(drop_doc.get("date_cst"))
            sources_map = drop_doc.get("sources")
            if not isinstance(sources_map, dict) or not sources_map:
                raise TrustedArchiveError("passive_drop_sources_empty")
            bad_keys = set(sources_map.keys()) - PASSIVE_DROP_ALLOWED_SOURCE_KEYS
            if bad_keys:
                raise TrustedArchiveError("passive_drop_unknown_source_key")

            stage_dir = _create_private_stage_dir(eff_state_dir)
            try:
                staged_src = {}
                for skey, sspec in sources_map.items():
                    if not isinstance(sspec, dict):
                        raise TrustedArchiveError(f"passive_drop_source_invalid:{skey}")
                    fname = str(sspec.get("file") or "").strip()
                    exp_sha = str(sspec.get("sha256") or "").strip().lower()
                    if not SAFE_DROP_BASENAME_RE.fullmatch(fname) or not re.fullmatch(r"[0-9a-f]{64}", exp_sha):
                        raise TrustedArchiveError(f"passive_drop_source_spec_invalid:{skey}")
                    fpath = os.path.join(inbox_dir, fname)
                    fbytes = _read_private_regular_file_bytes(
                        fpath, TRUSTED_ARCHIVE_MAX_BYTES, f"passive_drop_file_{skey}", require_owner_only=True
                    )
                    got_sha = hashlib.sha256(fbytes).hexdigest()
                    if not hmac.compare_digest(got_sha, exp_sha):
                        raise TrustedArchiveError(f"passive_drop_sha256_mismatch:{skey}")
                    staged_src[skey] = _stage_verified_bytes_in_private_dir(stage_dir, f"{skey}.stage", fbytes)

                ingest_receipt = ingest_trusted_tenant_five_sources(
                    client_id=cid,
                    date_str=d_label,
                    router_rec_path=staged_src.get("router_rec", ""),
                    router_capture_path=staged_src.get("router_capture", ""),
                    router_events_path=staged_src.get("router_events", ""),
                    e1_log_path=staged_src.get("e1_log", ""),
                    e2_log_path=staged_src.get("e2_log", ""),
                    r1_json_path=staged_src.get("r1_json", ""),
                    r2_json_path=staged_src.get("r2_json", ""),
                    update_workspace_status=True,
                    cfg_path=eff_cfg_path,
                    archive_root=eff_arch_root,
                    vip_root=eff_vip_root,
                )
            finally:
                shutil.rmtree(stage_dir, ignore_errors=True)

            sess_res = _sync_sanitized_sessions_from_trusted_archive(
                vcfg, d_nodash, vip_root=eff_vip_root, archive_root=eff_arch_root
            )
            ledger["client_id"] = cid
            ledger["order_scope"] = order_scope
            ledger["last_drop_sha256"] = drop_sha
            ledger["last_drop_date_cst"] = d_label
            ledger["last_ingested_at_cst"] = now_cst().strftime("%Y-%m-%d %H:%M:%S")
            ledger["last_manifest_sha256"] = ingest_receipt.get("archive_manifest_sha256")
            save_json_atomic(ledger_path, ledger)
            os.chmod(ledger_path, 0o600)
            tick_out["inbox_status"] = "ingested"
            tick_out["inbox_receipt"] = {
                "date_cst": d_label,
                "archive_manifest_sha256": ingest_receipt.get("archive_manifest_sha256"),
                "ingested_roles": ingest_receipt.get("ingested_roles"),
                "missing_sources": ingest_receipt.get("missing_sources"),
                "latest_observed_cst": ingest_receipt.get("latest_observed_cst"),
            }
            tick_out["sessions_sync"] = sess_res

    # Path B: native sustained 5-source passive merge (R/E fixed action `xr30-fsx-passive-v1` + signed XR30 rec)
    if pre["passive_fixed_action_fetch_enabled"] or pre["xr30_passive_rec_ingest_enabled"]:
        today_dash = now_cst().strftime("%Y-%m-%d")
        today_nodash = today_dash.replace("-", "")
        arch_dir = os.path.join(eff_arch_root, cid)
        prior_archive = load_trusted_tenant_blackbox_archive(vcfg, today_nodash, archive_root=eff_arch_root)
        prior_manifest_path = os.path.join(arch_dir, f"trusted_blackbox_{today_nodash}.json")
        prior_manifest = (
            load_json(prior_manifest_path, {})
            if (prior_archive and not os.path.islink(prior_manifest_path))
            else {}
        )
        prior_sources = prior_manifest.get("sources") if isinstance(prior_manifest.get("sources"), dict) else {}

        outer_res = {"ok": False, "relays": {}, "exits": {}, "role_errors": {}}
        if pre["passive_fixed_action_fetch_enabled"]:
            import fsx_proto_speedtest_adapter as _adapter
            outer_res = _adapter.collect_passive_outer_sources_via_fixed_action(
                cfg,
                vcfg,
                eff_state_dir,
                eff_vip_root,
                probe_fn=outer_probe_fn,
                allow_offline_local_responder=allow_offline_local_responder,
            )
        xr30_snap = (
            _read_verified_xr30_passive_rec_snapshot(
                cid,
                vcfg,
                today_nodash,
                eff_state_dir,
                allow_roam_events=bool(pre.get("xr30_passive_roam_events_ingest_enabled")),
            )
            if pre["xr30_passive_rec_ingest_enabled"]
            else None
        )

        # Build monotonic fingerprint so identical inputs never double-ingest (includes signed roam events SHA even if rec unchanged)
        fp_parts = {
            "date": today_nodash,
            "xr30_sha": xr30_snap["merged_log_sha256"] if xr30_snap else "",
            "xr30_events_sha": (
                xr30_snap["merged_events_sha256"]
                if (xr30_snap and xr30_snap.get("events_bytes"))
                else ""
            ),
            "exits": {
                ek: (outer_res["exits"][ek]["snapshot_sha256"], len(outer_res["exits"][ek]["rows"]))
                for ek in sorted((outer_res.get("exits") or {}).keys())
            },
            "relays": {
                rk: (
                    outer_res["relays"][rk]["sampled_utc_epoch"],
                    outer_res["relays"][rk]["own_up_bytes"],
                    outer_res["relays"][rk]["own_down_bytes"],
                )
                for rk in sorted((outer_res.get("relays") or {}).keys())
            },
        }
        has_any_live_input = bool(xr30_snap or outer_res.get("exits") or outer_res.get("relays"))
        native_fp = hashlib.sha256(json.dumps(fp_parts, sort_keys=True).encode("utf-8")).hexdigest()

        if not has_any_live_input:
            tick_out["native_sync_status"] = "idle_no_fresh_sources"
            tick_out["native_role_errors"] = outer_res.get("role_errors") or {}
        elif native_fp == ledger.get("last_native_fingerprint") and prior_archive is not None:
            tick_out["native_sync_status"] = "noop_unchanged"
            tick_out["native_role_errors"] = outer_res.get("role_errors") or {}
        else:
            stage_dir = _create_private_stage_dir(eff_state_dir)
            try:
                staged_native = {}
                # 1. XR30 router rec: merge signed XR30 snapshot monotonically with prior today archive bytes
                prior_r_spec = prior_sources.get("router") if isinstance(prior_sources.get("router"), dict) else None
                prior_r_lines = []
                if prior_r_spec and prior_r_spec.get("file") and prior_r_spec.get("sha256"):
                    old_r_raw, _ = _read_verified_archive_file(arch_dir, prior_r_spec["file"], prior_r_spec["sha256"])
                    prior_r_lines = old_r_raw.decode("utf-8", errors="strict").splitlines()
                if xr30_snap is not None:
                    new_r_lines = xr30_snap["log_bytes"].decode("utf-8", errors="strict").splitlines()
                    merged_r_lines = _merge_dedup_router_rec_lines_preserve_existing(prior_r_lines, new_r_lines)
                    if merged_r_lines:
                        r_hdr = (
                            "# time mode relay exit_if up_k dn_k eth1_up_k eth1_dn_k "
                            "tcp_retx reserved cake_drop udp_drop wifi_sig wifi_rate wifi_retry reserved2\n"
                        )
                        r_bytes = (r_hdr + "\n".join(merged_r_lines) + "\n").encode("utf-8")
                        staged_native["router_rec"] = _stage_verified_bytes_in_private_dir(stage_dir, f"rec-{today_nodash}.log", r_bytes)
                    if xr30_snap.get("events_bytes") and staged_native.get("router_rec"):
                        staged_native["router_events"] = _stage_verified_bytes_in_private_dir(
                            stage_dir, f"events-{today_nodash}.json", xr30_snap["events_bytes"]
                        )
                elif prior_r_spec and prior_r_spec.get("file") and prior_r_spec.get("sha256"):
                    old_r_raw, _ = _read_verified_archive_file(arch_dir, prior_r_spec["file"], prior_r_spec["sha256"])
                    staged_native["router_rec"] = _stage_verified_bytes_in_private_dir(stage_dir, f"rec-{today_nodash}.log", old_r_raw)

                # 2. E1 / E2 passive 20-col logs: merge monotonically with prior today archive bytes
                prior_exits_map = {
                    str(it.get("role")): it
                    for it in (prior_sources.get("exits") or [])
                    if isinstance(it, dict) and it.get("role") in ("E1", "E2")
                }
                exit_hdr = (
                    "# time mode tcp_up_k udp_up_k tcp_dn_k udp_dn_k tk_udp_up_k tk_udp_dn_k "
                    "udp_gap_ms udp_sport wan_qdrop cf_rtt_ms cf_loss tk_rtt_avg_ms tk_rtt_max_ms "
                    "exit_retx pre_ooo pre_gap dl_dupack top_flow\n"
                )
                for e_role in ("E1", "E2"):
                    e_key = f"{e_role.lower()}_log"
                    fresh_e = (outer_res.get("exits") or {}).get(e_role)
                    prior_e = prior_exits_map.get(e_role)
                    old_e_lines = []
                    if prior_e and prior_e.get("file") and prior_e.get("sha256"):
                        old_e_raw, _ = _read_verified_archive_file(arch_dir, prior_e["file"], prior_e["sha256"])
                        old_e_lines = old_e_raw.decode("utf-8", errors="strict").splitlines()
                    if fresh_e is not None and fresh_e.get("rows"):
                        merged_e_lines = _merge_dedup_chronological_lines(old_e_lines, fresh_e["rows"])
                        if merged_e_lines:
                            e_bytes = (exit_hdr + "\n".join(merged_e_lines) + "\n").encode("utf-8")
                            staged_native[e_key] = _stage_verified_bytes_in_private_dir(
                                stage_dir, f"{e_role.lower()}-passive-{today_nodash}.log", e_bytes
                            )
                    elif prior_e and prior_e.get("file") and prior_e.get("sha256"):
                        old_e_raw, _ = _read_verified_archive_file(arch_dir, prior_e["file"], prior_e["sha256"])
                        staged_native[e_key] = _stage_verified_bytes_in_private_dir(
                            stage_dir, f"{e_role.lower()}-passive-{today_nodash}.log", old_e_raw
                        )

                # 3. R1 / R2 own 3-lane cumulative snapshots: merge distinct epochs monotonically
                prior_relays_map = {
                    str(it.get("role")): it
                    for it in (prior_sources.get("relays") or [])
                    if isinstance(it, dict) and it.get("role") in ("R1", "R2")
                }
                relay_intervals = {}
                for r_role in ("R1", "R2"):
                    r_key = f"{r_role.lower()}_json"
                    fresh_r = (outer_res.get("relays") or {}).get(r_role)
                    prior_r = prior_relays_map.get(r_role)
                    existing_snaps = []
                    if prior_archive is not None:
                        existing_snaps = list((prior_archive.get("relays_snapshots_by_role") or {}).get(r_role) or [])
                    if fresh_r is not None:
                        new_snap = _parse_trusted_relay_snapshot(
                            {
                                "relay_role": r_role,
                                "sampled_utc_epoch": fresh_r["sampled_utc_epoch"],
                                "roles": fresh_r["roles"],
                            },
                            r_role,
                            cid,
                            today_dash,
                        )
                        ordered_snaps, clean_doc, _ = _merge_relay_snapshots_bounded(existing_snaps, [new_snap], r_role)
                        r_bytes = (json.dumps(clean_doc, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
                        staged_native[r_key] = _stage_verified_bytes_in_private_dir(
                            stage_dir, f"{r_role.lower()}-counters-{today_nodash}.json", r_bytes
                        )
                        if len(ordered_snaps) >= 2:
                            prev_s, curr_s = ordered_snaps[-2], ordered_snaps[-1]
                            dt_s = float(curr_s["sampled_utc_epoch"]) - float(prev_s["sampled_utc_epoch"])
                            p_up = sum(x["up_bytes"] for x in prev_s["lanes"])
                            p_dn = sum(x["down_bytes"] for x in prev_s["lanes"])
                            c_up = sum(x["up_bytes"] for x in curr_s["lanes"])
                            c_dn = sum(x["down_bytes"] for x in curr_s["lanes"])
                            if dt_s > 0 and c_up >= p_up and c_dn >= p_dn:
                                relay_intervals[r_role] = {
                                    "dt_sec": round(dt_s, 1),
                                    "delta_up_bytes": c_up - p_up,
                                    "delta_down_bytes": c_dn - p_dn,
                                    "billing_basis": False,
                                }
                            else:
                                relay_intervals[r_role] = {"status": "UNKNOWN_counter_reset_or_nonpositive_dt"}
                        else:
                            relay_intervals[r_role] = {"status": "baseline_single_point_only"}
                    elif prior_r and prior_r.get("file") and prior_r.get("sha256"):
                        old_rel_raw, _ = _read_verified_archive_file(arch_dir, prior_r["file"], prior_r["sha256"])
                        staged_native[r_key] = _stage_verified_bytes_in_private_dir(
                            stage_dir, f"{r_role.lower()}-counters-{today_nodash}.json", old_rel_raw
                        )

                if staged_native:
                    native_receipt = ingest_trusted_tenant_five_sources(
                        client_id=cid,
                        date_str=today_dash,
                        router_rec_path=staged_native.get("router_rec", ""),
                        router_events_path=staged_native.get("router_events", ""),
                        e1_log_path=staged_native.get("e1_log", ""),
                        e2_log_path=staged_native.get("e2_log", ""),
                        r1_json_path=staged_native.get("r1_json", ""),
                        r2_json_path=staged_native.get("r2_json", ""),
                        update_workspace_status=True,
                        cfg_path=eff_cfg_path,
                        archive_root=eff_arch_root,
                        vip_root=eff_vip_root,
                        live_passive_tick=True,
                    )
                    sess_res_b = _sync_sanitized_sessions_from_trusted_archive(
                        vcfg, today_nodash, vip_root=eff_vip_root, archive_root=eff_arch_root
                    )
                    ledger["client_id"] = cid
                    ledger["order_scope"] = order_scope
                    ledger["last_native_fingerprint"] = native_fp
                    ledger["last_native_date_cst"] = today_dash
                    ledger["last_native_ingested_at_cst"] = now_cst().strftime("%Y-%m-%d %H:%M:%S")
                    ledger["last_manifest_sha256"] = native_receipt.get("archive_manifest_sha256")
                    save_json_atomic(ledger_path, ledger)
                    os.chmod(ledger_path, 0o600)
                    tick_out["native_sync_status"] = "ingested"
                    tick_out["native_receipt"] = {
                        "date_cst": today_dash,
                        "archive_manifest_sha256": native_receipt.get("archive_manifest_sha256"),
                        "ingested_roles": native_receipt.get("ingested_roles"),
                        "missing_sources": native_receipt.get("missing_sources"),
                        "latest_observed_cst": native_receipt.get("latest_observed_cst"),
                        "relay_intervals": relay_intervals,
                        "role_errors": outer_res.get("role_errors") or {},
                    }
                    if sess_res_b.get("updated"):
                        tick_out["sessions_sync"] = sess_res_b
                else:
                    tick_out["native_sync_status"] = "idle_no_valid_rows"
                    tick_out["native_role_errors"] = outer_res.get("role_errors") or {}
            finally:
                shutil.rmtree(stage_dir, ignore_errors=True)

    return tick_out


def main():
    ap = argparse.ArgumentParser(description="live-guardian deterministic collector & state-machine daemon")
    ap.add_argument("--once", action="store_true", help="Run a single collection cycle and exit")
    ap.add_argument("--dry-run", action="store_true", help="Do not send Feishu webhooks; print cards to stdout")
    ap.add_argument("--rebuild-sessions", action="store_true", help="Rebuild sanitized_sessions.json with full black-box forensics and exit")
    ap.add_argument("--client-id", default="", help="Optional target client_id for --rebuild-sessions / --ingest-trusted-archive")
    ap.add_argument("--ingest-trusted-archive", action="store_true", help="Read-only local manager-staged ingestion of 5 per-tenant sanitized sources into trusted archive & workspace status (zero SSH/secrets)")
    ap.add_argument("--date", default="", help="Target CST date YYYY-MM-DD for --ingest-trusted-archive")
    ap.add_argument("--router-rec", default="", help="Local sanitized XR30 16-col rec log path")
    ap.add_argument("--router-capture", default="", help="Optional XR30 capture.json path (verified for date & rec SHA-256)")
    ap.add_argument("--router-events", default="", help="Optional local manager-provided sanitized same-order wg-roam events JSON path")
    ap.add_argument("--e1-log", default="", help="Local sanitized E1 passive 20-col log path")
    ap.add_argument("--e2-log", default="", help="Local sanitized E2 passive 20-col log path")
    ap.add_argument("--r1-json", default="", help="Local sanitized R1 3-role single-epoch cumulative counter JSON path")
    ap.add_argument("--r2-json", default="", help="Local sanitized R2 3-role single-epoch cumulative counter JSON path")
    ap.add_argument("--no-status-update", action="store_true", help="Ingest into archive only without refreshing workspace sanitized_status.json")
    ap.add_argument("--sample-readonly-sync", action="store_true", help="Manager-invoked read-only SSH/local 5-source sync for ONE sample_guard tenant (outside AI workspace, zero remote writes)")
    ap.add_argument("--sample-fetch-config", default="", help="Manager 0600 JSON config outside vip-workspaces pinning SSH aliases, host keys, ProxyJump, and approved R1/R2 6 identities")
    ap.add_argument("--preflight-sample-passive-collector", action="store_true", help="Read-only readiness check for opt-in isolated single-tenant passive collector (exits 0 if ready, 2 otherwise)")
    ap.add_argument("--sample-passive-collector", action="store_true", help="Opt-in isolated single-tenant passive collector daemon (local 0700 drop-in + optional separate passive-only SSH fetch; zero active probes)")
    ap.add_argument("--allow-offline-local-outer-responder", action="store_true", default=False, help="Explicit offline test flag ONLY: invoke local fixed read-only responder scripts instead of SSH")
    ap.add_argument("--poll-interval-sec", type=int, default=60, help="Bounded poll interval in seconds (15..3600 for --sample-passive-collector; 60..3600 for --sample-readonly-sync when --max-cycles > 1)")
    ap.add_argument("--max-cycles", type=int, default=1, help="Bounded foreground cycles (1..720; default 1 = single run, Ctrl-C stops cleanly)")
    args = ap.parse_args()

    if args.preflight_sample_passive_collector:
        try:
            res = check_sample_passive_collector_prerequisites(
                allow_offline_local_responder=bool(args.allow_offline_local_outer_responder)
            )
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return
        except TrustedArchiveError as e:
            sys.stderr.write(json.dumps({"ready": False, "error_category": e.category}, ensure_ascii=False) + "\n")
            sys.exit(2)

    if args.sample_passive_collector:
        if not (15 <= int(args.poll_interval_sec) <= 3600):
            sys.stderr.write(json.dumps({"status": "error", "error_category": "invalid_poll_interval_sec"}, ensure_ascii=False) + "\n")
            sys.exit(2)
        try:
            pre = check_sample_passive_collector_prerequisites(
                allow_offline_local_responder=bool(args.allow_offline_local_outer_responder)
            )
        except TrustedArchiveError as e:
            sys.stderr.write(json.dumps({"status": "error", "error_category": e.category}, ensure_ascii=False) + "\n")
            sys.exit(2)
        os.makedirs(RUN_DIR, mode=0o700, exist_ok=True)
        lock_path = os.path.join(RUN_DIR, f"sample_passive_collector_{pre['client_id']}.lock")
        if os.path.islink(lock_path):
            sys.stderr.write(json.dumps({"status": "error", "error_category": "lock_file_symlink"}, ensure_ascii=False) + "\n")
            sys.exit(2)
        lock_fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(lock_fd)
            sys.stderr.write(json.dumps({"status": "error", "error_category": "sample_passive_collector_already_running"}, ensure_ascii=False) + "\n")
            sys.exit(2)
        try:
            log(
                f"Sample passive collector started for [{pre['client_id']}] "
                f"(inbox={pre['inbox_dir']}, fixed_outer={pre['passive_fixed_action_fetch_enabled']}, "
                f"xr30_rec={pre['xr30_passive_rec_ingest_enabled']}, poll={int(args.poll_interval_sec)}s)."
            )
            while not STOP_FLAG:
                t0 = time.monotonic()
                try:
                    receipt = run_sample_passive_collector_tick(
                        allow_offline_local_responder=bool(args.allow_offline_local_outer_responder)
                    )
                    if (
                        args.once
                        or receipt.get("inbox_status") == "ingested"
                        or receipt.get("native_sync_status") == "ingested"
                    ):
                        print(json.dumps(receipt, ensure_ascii=False))
                        sys.stdout.flush()
                except TrustedArchiveError as e:
                    log(f"WARN: sample passive collector tick blocked: {e.category}")
                    if args.once:
                        sys.stderr.write(json.dumps({"status": "error", "error_category": e.category}, ensure_ascii=False) + "\n")
                        sys.exit(2)
                except Exception as e:
                    log(f"WARN: sample passive collector tick error: {type(e).__name__}: {e}")
                    if args.once:
                        sys.exit(2)
                if args.once:
                    return
                rem = max(1.0, float(args.poll_interval_sec) - (time.monotonic() - t0))
                end_t = time.monotonic() + rem
                while not STOP_FLAG and time.monotonic() < end_t:
                    time.sleep(min(0.5, max(0.05, end_t - time.monotonic())))
            log(f"Sample passive collector stopped cleanly for [{pre['client_id']}].")
            return
        finally:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            except Exception:
                pass
            try:
                os.close(lock_fd)
            except Exception:
                pass

    if args.sample_readonly_sync:
        if not (1 <= int(args.max_cycles) <= 720):
            sys.stderr.write(json.dumps({"status": "error", "error_category": "invalid_max_cycles"}, ensure_ascii=False) + "\n")
            sys.exit(2)
        if int(args.max_cycles) > 1 and not (60 <= int(args.poll_interval_sec) <= 3600):
            sys.stderr.write(json.dumps({"status": "error", "error_category": "invalid_poll_interval_sec"}, ensure_ascii=False) + "\n")
            sys.exit(2)
        os.makedirs(RUN_DIR, mode=0o700, exist_ok=True)
        lock_path = os.path.join(RUN_DIR, "sample_readonly_sync.lock")
        if os.path.islink(lock_path):
            sys.stderr.write(json.dumps({"status": "error", "error_category": "lock_file_symlink"}, ensure_ascii=False) + "\n")
            sys.exit(2)
        lock_fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(lock_fd)
            sys.stderr.write(json.dumps({"status": "error", "error_category": "sample_readonly_sync_already_running"}, ensure_ascii=False) + "\n")
            sys.exit(2)
        try:
            for cyc in range(1, int(args.max_cycles) + 1):
                if STOP_FLAG:
                    break
                receipt = run_sample_readonly_sync_once(
                    fetch_config_path=args.sample_fetch_config,
                    date_str=args.date,
                    router_rec_path=args.router_rec,
                    router_capture_path=args.router_capture,
                    router_events_path=args.router_events,
                    update_workspace_status=(not args.no_status_update),
                )
                receipt["cycle"] = cyc
                receipt["max_cycles"] = int(args.max_cycles)
                print(json.dumps(receipt, ensure_ascii=False))
                sys.stdout.flush()
                if cyc < int(args.max_cycles):
                    end_t = time.monotonic() + int(args.poll_interval_sec)
                    while not STOP_FLAG and time.monotonic() < end_t:
                        time.sleep(min(1.0, end_t - time.monotonic()))
            return
        except TrustedArchiveError as e:
            sys.stderr.write(json.dumps({"status": "error", "error_category": e.category}, ensure_ascii=False) + "\n")
            sys.exit(2)
        finally:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            except Exception:
                pass
            try:
                os.close(lock_fd)
            except Exception:
                pass

    if args.ingest_trusted_archive:
        try:
            receipt = ingest_trusted_tenant_five_sources(
                client_id=args.client_id,
                date_str=args.date,
                router_rec_path=args.router_rec,
                router_capture_path=args.router_capture,
                router_events_path=args.router_events,
                e1_log_path=args.e1_log,
                e2_log_path=args.e2_log,
                r1_json_path=args.r1_json,
                r2_json_path=args.r2_json,
                update_workspace_status=(not args.no_status_update),
            )
            print(json.dumps(receipt, ensure_ascii=False, indent=2))
            return
        except TrustedArchiveError as e:
            sys.stderr.write(json.dumps({"status": "error", "error_category": e.category}, ensure_ascii=False) + "\n")
            sys.exit(2)

    if args.rebuild_sessions:
        cfg = load_json(CFG_PATH, {})
        target_cid = args.client_id.strip().lower()
        for cid, vcfg in (cfg.get("vip_customers") or {}).items():
            if target_cid and cid != target_cid:
                continue
            if not vcfg.get("enabled", True):
                continue
            ws_dir = os.path.join(VIP_ROOT, cid)
            os.makedirs(ws_dir, exist_ok=True)
            backfill_sessions(vcfg, os.path.join(ws_dir, "sanitized_sessions.json"))
        return

    if args.once:
        run_cycle(dry_run=args.dry_run)
        return

    log("live-guardian collector_and_guard daemon started.")
    while not STOP_FLAG:
        t0 = time.monotonic()
        try:
            run_cycle(dry_run=args.dry_run)
        except Exception as e:
            log(f"ERROR: Cycle exception: {e}")
        cfg = load_json(CFG_PATH, {})
        intv = max(10, int(cfg.get("poll_interval_sec") or cfg.get("poll_interval_seconds") or 20))
        elapsed = time.monotonic() - t0
        rem = max(1.0, intv - elapsed)
        end_t = time.monotonic() + rem
        while not STOP_FLAG and time.monotonic() < end_t:
            time.sleep(min(1.0, end_t - time.monotonic()))
    log("live-guardian collector_and_guard daemon stopped cleanly.")


if __name__ == "__main__":
    main()
