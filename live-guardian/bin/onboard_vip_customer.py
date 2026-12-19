#!/usr/bin/env python3
"""
live-guardian Full-Stack VIP Replication & Rapid Deployment Orchestrator
(`onboard_vip_customer.py`)

Zero third-party dependencies (Python 3.11 stdlib).
End-to-End Subcommands for 100% Identical Multi-Customer Replication:
  1. `gen-keys`         — Generate per-customer WireGuard keypairs (wg0, wg_probe, wg1) + Xray UUIDs into config/customers/<cid>.secrets.json
  2. `deploy-exit`      — One-command remote bootstrap of a brand-new US Residential Exit box (BBR + wg0 + Unbound 192.0.2.14 + nftables + xray-exit + exit-rec)
  3. `add-exit-peer`    — Zero-downtime live hot-plug of a new VIP customer (/30 + probe + nftables) onto an existing shared US Exit (e.g. e2)
  4. `deploy-router`    — One-command remote provisioning of a customer OpenWrt router with 100% identical 12-feature appliance stack
  5. `onboard`          — Provision fnos single-tenant VIP workspace + 1TB archive + guardian_config.json hot-reload entry + optional backfill
  6. `sync`             — Batch-sync latest templates (`AGENTS.md`, `SKILL.md`, `opencode.json`, `vip_diag.py`) across one or `--all` VIP workspaces
  7. `check`            — Audit workspace 4-layer sandbox isolation, template drift, archive, Feishu binding & 3-node SSH health
  8. `print-node-setup` — Print ready-to-paste `.ssh/config` stanzas and non-overlapping WireGuard `/30` allocation table
"""
import argparse
import base64
import datetime
import fcntl
import hashlib
import hmac
import importlib.util
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid

_WORKER_CRYPTO_MOD = None


def _load_worker_crypto_mod():
    global _WORKER_CRYPTO_MOD
    if _WORKER_CRYPTO_MOD is not None:
        return _WORKER_CRYPTO_MOD
    mod_path = os.path.join(os.path.dirname(os.path.realpath(__file__)), "xr30_worker_crypto.py")
    spec = importlib.util.spec_from_file_location("xr30_worker_crypto", mod_path)
    if spec is None or spec.loader is None:
        raise RuntimeError("xr30_worker_crypto_load_failed")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    _WORKER_CRYPTO_MOD = mod
    return mod

CST = datetime.timezone(datetime.timedelta(hours=8))
SCRIPT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE_DIR = (os.environ.get("LIVE_GUARDIAN_HOME") or "").strip() or SCRIPT_ROOT
TPL_ROOT = os.path.join(BASE_DIR, "templates") if os.path.isdir(os.path.join(BASE_DIR, "templates")) else os.path.join(SCRIPT_ROOT, "templates")
TPL_DIR = os.path.join(TPL_ROOT, "vip-workspace")
EXIT_TPL_DIR = os.path.join(TPL_ROOT, "exit-node")
ROUTER_TPL_DIR = os.path.join(TPL_ROOT, "router-openwrt")
VIP_ROOT = os.path.join(BASE_DIR, "vip-workspaces")
ARCHIVE_ROOT = os.path.join(BASE_DIR, "archive")
CFG_PATH = os.path.join(BASE_DIR, "config", "guardian_config.json")
CUST_SEC_DIR = os.path.join(BASE_DIR, "config", "customers")
SSH_CFG = os.path.join(BASE_DIR, ".ssh", "config")

CID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,31}$")
OPEN_ID_RE = re.compile(r"^ou_[A-Za-z0-9_-]{4,64}$")
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def _parse_admin_open_ids_csv(raw_csv):
    out = []
    seen = set()
    for tok in str(raw_csv or "").split(","):
        s = tok.strip()
        if not s:
            continue
        if not OPEN_ID_RE.fullmatch(s):
            sys.exit(f"ERROR: Invalid --admin-open-ids entry '{s}'")
        if s not in seen:
            seen.add(s)
            out.append(s)
    if len(out) > 16:
        sys.exit("ERROR: Too many --admin-open-ids entries (max 16)")
    return out


def _parse_optional_order_scope(account_id, delivery_id, generation):
    has_any = (account_id is not None) or bool((delivery_id or "").strip()) or (generation is not None)
    if not has_any:
        return None
    did = str(delivery_id or "").strip().lower()
    if (
        not isinstance(account_id, int) or isinstance(account_id, bool) or account_id < 1
        or not isinstance(generation, int) or isinstance(generation, bool) or generation < 1
        or not UUID_RE.fullmatch(did)
    ):
        sys.exit("ERROR: --account-id, --delivery-id, and --generation must all be valid together")
    return {"account_id": account_id, "delivery_id": did, "generation": generation}


def _assert_unique_tenant_chat_sha(vips, target_cid, chat_sha):
    if not chat_sha:
        return
    for other_cid, other_vcfg in (vips or {}).items():
        if other_cid == target_cid or not isinstance(other_vcfg, dict):
            continue
        other_sha = (other_vcfg.get("vip_chat_id_sha256") or "").strip().lower()
        other_chat = (other_vcfg.get("vip_chat_id") or "").strip()
        if other_sha and hmac.compare_digest(other_sha, chat_sha):
            sys.exit(f"SAFETY ABORT: Feishu chat group SHA already bound to tenant '{other_cid}'")
        if other_chat:
            calc_sha = hashlib.sha256(other_chat.encode("utf-8")).hexdigest()
            if hmac.compare_digest(calc_sha, chat_sha):
                sys.exit(f"SAFETY ABORT: Feishu chat group already bound to tenant '{other_cid}'")


def now_cst_str():
    return datetime.datetime.now(CST).strftime("%Y-%m-%d %H:%M:%S")


def load_json(path, default):
    if not os.path.exists(path):
        return default
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def save_json_atomic(path, data, mode=0o600):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
        f.write("\n")
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def write_text_atomic(path, content, mode=0o600):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(content)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def derive_wg_30_pair(wg_ip):
    """Given client wg_ip (e.g. 192.0.2.13 or 192.0.2.15), compute /30 exit gateway & paired probe subnet."""
    parts = wg_ip.strip().split(".")
    if len(parts) != 4 or not all(p.isdigit() for p in parts):
        raise ValueError(f"Invalid IPv4 wg_ip: {wg_ip}")
    o0, o1, o2, o3 = parts[0], parts[1], parts[2], int(parts[3])
    base = (o3 // 4) * 4
    return {
        "client_wg_ip": f"{o0}.{o1}.{o2}.{base + 2}",
        "exit_peer_gw": f"{o0}.{o1}.{o2}.{base + 1}",
        "client_probe_ip": f"{o0}.{o1}.{o2}.{base + 6}",
        "exit_probe_gw": f"{o0}.{o1}.{o2}.{base + 5}",
    }


def _gen_x25519_keypair():
    """Generate WireGuard Curve25519 private/public keypair via `wg` CLI or pure Python cryptography/openssl fallback."""
    if shutil.which("wg"):
        priv = subprocess.check_output(["wg", "genkey"], text=True).strip()
        pub = subprocess.check_output(["wg", "pubkey"], input=priv + "\n", text=True).strip()
        return priv, pub
    if shutil.which("openssl"):
        pem_b = subprocess.check_output(["openssl", "genpkey", "-algorithm", "X25519"])
        der_priv = bytearray(subprocess.check_output(["openssl", "pkey", "-outform", "DER"], input=pem_b)[-32:])
        # RFC 7748 X25519 scalar clamping (matches `wg genkey` bit-for-bit)
        der_priv[0] &= 248
        der_priv[31] = (der_priv[31] & 127) | 64
        der_pub = subprocess.check_output(["openssl", "pkey", "-pubout", "-outform", "DER"], input=pem_b)[-32:]
        return base64.b64encode(bytes(der_priv)).decode("ascii"), base64.b64encode(der_pub).decode("ascii")
    raise RuntimeError("Neither `wg` nor `openssl` found to generate WireGuard X25519 keypairs")


def ensure_customer_secrets(cid, force=False):
    sec_path = os.path.join(CUST_SEC_DIR, f"{cid}.secrets.json")
    if os.path.exists(sec_path) and not force:
        return sec_path, load_json(sec_path, {})
    wg0_priv, wg0_pub = _gen_x25519_keypair()
    prb_priv, prb_pub = _gen_x25519_keypair()
    wg1_priv, wg1_pub = _gen_x25519_keypair()
    doc = {
        "client_id": cid,
        "created_at_cst": now_cst_str(),
        "wg0_private_key": wg0_priv,
        "wg0_public_key": wg0_pub,
        "wg_probe_private_key": prb_priv,
        "wg_probe_public_key": prb_pub,
        "wg1_private_key": wg1_priv,
        "wg1_public_key": wg1_pub,
        "e1_server_public_key": "",
        "e2_server_public_key": "",
        "vless_uuid_e1": str(uuid.uuid4()),
        "vless_uuid_e2": str(uuid.uuid4()),
        "vless_uuid_app_client": str(uuid.uuid4()),
        "vless_uuid_app_bridge": str(uuid.uuid4()),
        "relays_meta": {},
    }
    save_json_atomic(sec_path, doc, mode=0o600)
    return sec_path, doc


def push_tar_and_exec(ssh_alias, files_map, remote_cmd, timeout=180):
    """Streams an in-memory tar.gz bundle over SSH (works without SFTP/scp on both Debian Exits & BusyBox OpenWrt!)."""
    with tempfile.NamedTemporaryFile(suffix=".tar.gz", delete=False) as tf:
        tar_path = tf.name
    try:
        with tarfile.open(tar_path, "w:gz") as tar:
            for arcname, (src_path, content_bytes, mode) in files_map.items():
                if src_path:
                    ti = tar.gettarinfo(src_path, arcname=arcname)
                    ti.mode = mode
                    ti.uid = ti.gid = 0
                    ti.uname = ti.gname = "root"
                    with open(src_path, "rb") as f:
                        tar.addfile(ti, f)
                else:
                    ti = tarfile.TarInfo(name=arcname)
                    ti.size = len(content_bytes)
                    ti.mode = mode
                    ti.uid = ti.gid = 0
                    ti.uname = ti.gname = "root"
                    import io
                    tar.addfile(ti, io.BytesIO(content_bytes))

        full_remote = (
            "set -e; RD=/tmp/lg-deploy-$$; mkdir -p \"$RD\"; chmod 700 \"$RD\"; "
            "tar xzf - -C \"$RD\"; "
            f"( cd \"$RD\" && {remote_cmd} ); RC=$?; rm -rf \"$RD\"; exit $RC"
        )
        with open(tar_path, "rb") as f_in:
            r = subprocess.run(
                ["ssh", "-F", SSH_CFG, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", ssh_alias, full_remote],
                stdin=f_in,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        return r.returncode == 0, (r.stdout + "\n" + r.stderr).strip()
    finally:
        if os.path.exists(tar_path):
            os.remove(tar_path)


def cmd_gen_keys(args):
    cid = args.client_id.strip().lower()
    if not CID_RE.match(cid):
        sys.exit(f"ERROR: Invalid --client-id '{cid}'")
    sec_path, doc = ensure_customer_secrets(cid, force=args.force)
    print(f"✅ Saved WireGuard & VLESS credentials for '{cid}' -> {sec_path} (chmod 600)")
    print(f"   wg0      public key: {doc['wg0_public_key']}")
    print(f"   wg_probe public key: {doc['wg_probe_public_key']}")
    print(f"   wg1      public key: {doc['wg1_public_key']}")
    print(f"   VLESS UUID (E1 / E2 / App): {doc['vless_uuid_e1']} / {doc['vless_uuid_e2']} / {doc['vless_uuid_app_bridge']}")


def _run_exit_action(mode, ssh_alias, cid, wg_ip, role, relay_ips="", with_probe=True):
    sec_path, sec = ensure_customer_secrets(cid, force=False)
    wg_pub = sec["wg0_public_key"] if role == "primary" else sec["wg1_public_key"]
    prb_pub = sec["wg_probe_public_key"] if with_probe else ""
    files_map = {
        "exit-rec.py": (os.path.join(EXIT_TPL_DIR, "exit-rec.py"), None, 0o755),
        "install_exit.sh": (os.path.join(EXIT_TPL_DIR, "install_exit.sh"), None, 0o755),
    }
    SUDO = "sudo" if mode != "root" else ""
    cmd_parts = [
        "if [ \"$(id -u)\" -eq 0 ]; then S=''; else S='sudo'; fi;",
        f"$S bash ./install_exit.sh {mode}",
        f"--wg-ip '{wg_ip}'",
        f"--client-wg-pub '{wg_pub}'",
        f"--bridge-uuid '{sec['vless_uuid_app_bridge']}'",
    ]
    if prb_pub:
        cmd_parts.append(f"--client-probe-pub '{prb_pub}'")
    if relay_ips:
        cmd_parts.append(f"--relay-ips '{relay_ips}'")
    ok, out = push_tar_and_exec(ssh_alias, files_map, " ".join(cmd_parts), timeout=240)
    print(out)
    if not ok:
        sys.exit(f"ERROR: Remote exit {mode} failed on {ssh_alias}")
    m_pub = re.search(r"EXIT_PUBKEY=([A-Za-z0-9+/=]{40,46})", out)
    if m_pub:
        key_field = "e1_server_public_key" if role == "primary" else "e2_server_public_key"
        sec[key_field] = m_pub.group(1)
        save_json_atomic(sec_path, sec, mode=0o600)
        print(f"✅ Recorded {key_field}={m_pub.group(1)} into {sec_path}")


def _assert_no_sample_remote_write(cfg, vcfg=None, action=""):
    guarded = bool((cfg or {}).get("sample_guard_mode") or (vcfg or {}).get("sample_guard_mode"))
    allowed = bool((vcfg or {}).get("allow_remote_writes", (cfg or {}).get("allow_remote_writes", False)))
    if guarded and not allowed:
        sys.exit(f"SAFETY ABORT: '{action}' is blocked under sample_guard_mode (remote deploy/write disabled).")


def cmd_deploy_exit(args):
    cid = args.client_id.strip().lower()
    cfg = load_json(CFG_PATH, {})
    _assert_no_sample_remote_write(cfg, (cfg.get("vip_customers") or {}).get(cid), "deploy-exit")
    _run_exit_action("bootstrap", args.ssh, cid, args.wg_ip, args.role, relay_ips=args.relay_ips, with_probe=(args.role == "primary"))


def cmd_add_exit_peer(args):
    cid = args.client_id.strip().lower()
    cfg = load_json(CFG_PATH, {})
    _assert_no_sample_remote_write(cfg, (cfg.get("vip_customers") or {}).get(cid), "add-exit-peer")
    _run_exit_action("add-peer", args.ssh, cid, args.wg_ip, args.role, with_probe=(args.role == "primary" or args.with_probe))


def cmd_deploy_relay(args):
    """Idempotently provision 3x-ui port-443 Reality clients + chained US-Exit outbounds + anti-TCP-abuse routing rules on relay nodes."""
    cid = args.client_id.strip().lower()
    if not CID_RE.match(cid):
        sys.exit(f"ERROR: Invalid --client-id '{cid}'")
    cfg = load_json(CFG_PATH, {})
    _assert_no_sample_remote_write(cfg, (cfg.get("vip_customers") or {}).get(cid), "deploy-relay")
    if not args.dry_run:
        for v_cid in (cfg.get("vip_customers") or {}).keys():
            st_p = os.path.join(VIP_ROOT, v_cid, "sanitized_status.json")
            if load_json(st_p, {}).get("is_live"):
                sys.exit(f"SAFETY ABORT: Customer '{v_cid}' is currently LIVE streaming! Refusing to restart relay Xray (use --dry-run to preview, or run when idle).")

    sec_path, sec = ensure_customer_secrets(cid, force=False)
    if not sec.get("vless_uuid_app_client"):
        sec["vless_uuid_app_client"] = str(uuid.uuid4())
        save_json_atomic(sec_path, sec, mode=0o600)

    relay_aliases = [x.strip() for x in args.ssh.split(",") if x.strip()]
    payload = json.dumps({
        "cid": cid,
        "e1_ip": args.e1_ip.strip(),
        "e2_ip": args.e2_ip.strip(),
        "port": int(args.inbound_port),
        "uuid_e1": sec["vless_uuid_e1"],
        "uuid_e2": sec["vless_uuid_e2"],
        "uuid_app_client": sec["vless_uuid_app_client"],
        "uuid_app_bridge": sec["vless_uuid_app_bridge"],
        "dry_run": bool(args.dry_run),
    })

    remote_py = r'''
import json, os, secrets, shutil, sqlite3, subprocess, sys, time
p = json.loads(sys.argv[1])
cid = p["cid"]
db_path = "/etc/x-ui/x-ui.db"
conn = sqlite3.connect(db_path, timeout=10)
row = conn.execute("SELECT id, tag, settings, stream_settings FROM inbounds WHERE port=? AND protocol='vless' LIMIT 1", (p["port"],)).fetchone()
if not row:
    sys.exit(f"ERROR: No VLESS inbound found on port {p['port']} in {db_path}")
iid, itag, st_raw, ss_raw = row
st = json.loads(st_raw)
ss = json.loads(ss_raw or "{}")
rset = ss.get("realitySettings") or {}
r_sni = ((rset.get("serverNames") or [""])[0])
r_pub = ((rset.get("settings") or {}).get("publicKey")) or rset.get("publicKey") or ""
r_sid = ((rset.get("shortIds") or [""])[0])

pub_ip = ""
try:
    pub_ip = subprocess.check_output(["sh", "-c", "ip -4 addr show scope global | awk '/inet /{split($2,a,\"/\"); if(a[1]!~\"^(10\\\\.|100\\\\.|172\\\\.|192\\\\.168\\\\.)\"){print a[1]; exit}}'"], text=True).strip()
except Exception:
    pass

now_ms = int(time.time() * 1000)
want_clients = [
    (f"live-{cid}-01", p["uuid_e1"], "xtls-rprx-vision"),
    (f"live-{cid}-e2", p["uuid_e2"], "xtls-rprx-vision"),
    (f"app-{cid}-01",  p["uuid_app_client"], ""),
]
clients = st.setdefault("clients", [])
by_email = {c.get("email"): c for c in clients}
added_users = []
for em, uid, flw in want_clients:
    if em not in by_email:
        clients.append({
            "auth": secrets.token_hex(8), "comment": "", "created_at": now_ms,
            "email": em, "enable": True, "expiryTime": 0, "flow": flw, "id": uid,
            "limitIp": 0, "password": secrets.token_hex(8), "reset": 0,
            "security": "auto", "subId": secrets.token_hex(8), "tgId": 0,
            "totalGB": 0, "updated_at": now_ms,
        })
        added_users.append(em)

tpl_row = conn.execute("SELECT value FROM settings WHERE key='xrayTemplateConfig'").fetchone()
if not tpl_row:
    sys.exit("ERROR: xrayTemplateConfig missing in x-ui settings")
tpl = json.loads(tpl_row[0])
outs = tpl.setdefault("outbounds", [])
out_tags = {o.get("tag") for o in outs}
if "blocked" not in out_tags:
    outs.append({"tag": "blocked", "protocol": "blackhole"})
    out_tags.add("blocked")
e1_ip, e2_ip = p["e1_ip"], p["e2_ip"]
want_outs = [
    {"tag": f"{e1_ip}-live", "protocol": "freedom", "settings": {"domainStrategy": "AsIs", "redirect": f"{e1_ip}:51820"}},
    {"tag": f"{e2_ip}-live", "protocol": "freedom", "settings": {"domainStrategy": "AsIs", "redirect": f"{e2_ip}:51820"}},
    {"tag": f"{e1_ip}-app", "protocol": "vless", "settings": {"vnext": [{"address": e1_ip, "port": 51828, "users": [{"id": p["uuid_app_bridge"], "encryption": "none"}]}]}, "streamSettings": {"network": "tcp", "security": "none", "sockopt": {"tcpNoDelay": True}}},
]
added_outs = []
for wo in want_outs:
    if wo["tag"] not in out_tags:
        # Insert before final 'blocked' blackhole outbound if present
        blk_idx = next((i for i, o in enumerate(outs) if o.get("tag") == "blocked"), len(outs))
        outs.insert(blk_idx, wo)
        added_outs.append(wo["tag"])
    elif wo["tag"] == f"{e1_ip}-app":
        # Ensure bridge UUID is present on shared exit app outbound
        for o in outs:
            if o.get("tag") == wo["tag"]:
                usrs = (((o.get("settings") or {}).get("vnext") or [{}])[0]).setdefault("users", [])
                if not any(u.get("id") == p["uuid_app_bridge"] for u in usrs):
                    usrs.append({"id": p["uuid_app_bridge"], "encryption": "none"})
                    added_outs.append(wo["tag"] + "+uuid")

rules = tpl.setdefault("routing", {}).setdefault("rules", [])
in_tags = list(dict.fromkeys(["inbound-443", itag]))
want_rules = [
    {"type": "field", "network": "udp", "user": [f"live-{cid}-01"], "inboundTag": in_tags, "outboundTag": f"{e1_ip}-live"},
    {"type": "field", "network": "tcp", "user": [f"live-{cid}-01"], "inboundTag": in_tags, "outboundTag": "blocked"},
    {"type": "field", "network": "udp", "user": [f"live-{cid}-e2"], "inboundTag": in_tags, "outboundTag": f"{e2_ip}-live"},
    {"type": "field", "network": "tcp", "user": [f"live-{cid}-e2"], "inboundTag": in_tags, "outboundTag": "blocked"},
    {"type": "field", "network": "tcp,udp", "user": [f"app-{cid}-01"], "inboundTag": in_tags, "outboundTag": f"{e1_ip}-app"},
]
existing_rule_users = {tuple(r.get("user") or []) + (r.get("network", ""),) for r in rules if "user" in r}
added_rules = 0
for wr in want_rules:
    rk = tuple(wr["user"]) + (wr["network"],)
    if rk not in existing_rule_users:
        rules.insert(0, wr)
        added_rules += 1

if not p["dry_run"] and (added_users or added_outs or added_rules):
    bak = f"{db_path}.bak.{int(time.time())}"
    shutil.copy2(db_path, bak)
    conn.execute("UPDATE inbounds SET settings=? WHERE id=?", (json.dumps(st, ensure_ascii=False), iid))
    for em, _, _ in want_clients:
        ex_tr = conn.execute("SELECT id FROM client_traffics WHERE email=?", (em,)).fetchone()
        if not ex_tr:
            conn.execute("INSERT INTO client_traffics (inbound_id, enable, email, up, down, expiry_time, total, reset) VALUES (?, 1, ?, 0, 0, 0, 0, 0)", (iid, em))
    conn.execute("UPDATE settings SET value=? WHERE key='xrayTemplateConfig'", (json.dumps(tpl, ensure_ascii=False, indent=2),))
    conn.commit()
    subprocess.run(["systemctl", "restart", "x-ui"], check=True, timeout=15)

conn.close()
print("RELAY_META=" + json.dumps({
    "ip": pub_ip, "port": p["port"], "sni": r_sni, "reality_pub": r_pub, "short_id": r_sid,
    "inbound_tag": itag, "added_users": added_users, "added_outbounds": added_outs, "added_rules": added_rules, "dry_run": p["dry_run"],
}))
'''
    relays_meta = sec.setdefault("relays_meta", {})
    for idx, r_alias in enumerate(relay_aliases):
        b64_py = base64.b64encode(remote_py.encode("utf-8")).decode("ascii")
        b64_arg = base64.b64encode(payload.encode("utf-8")).decode("ascii")
        rcmd = f"if [ $(id -u) -eq 0 ]; then S=''; else S='sudo'; fi; $S python3 -c \"import base64,sys; exec(base64.b64decode('{b64_py}').decode())\" \"$(echo '{b64_arg}' | base64 -d)\""
        r = subprocess.run(["ssh", "-F", SSH_CFG, "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", r_alias, rcmd], capture_output=True, text=True, timeout=30)
        out = (r.stdout + "\n" + r.stderr).strip()
        if r.returncode != 0:
            sys.exit(f"ERROR: deploy-relay on '{r_alias}' failed:\n{out}")
        m = re.search(r"RELAY_META=(\{.+\})", out)
        if m:
            meta = json.loads(m.group(1))
            slot = "r1" if idx == 0 else (f"r{idx+1}")
            relays_meta[slot] = {k: meta[k] for k in ("ip", "port", "sni", "reality_pub", "short_id")}
            mode_lbl = "[DRY-RUN]" if args.dry_run else "[APPLIED]"
            print(f"{mode_lbl} Relay '{r_alias}' ({meta['ip']}:{meta['port']} SNI={meta['sni']}): users+{meta['added_users']} outbounds+{meta['added_outbounds']} rules+{meta['added_rules']}")
    save_json_atomic(sec_path, sec, mode=0o600)
    print(f"✅ Cached Relay Reality publicKeys & shortIds in {sec_path} for zero-copy `deploy-router`!")


def cmd_deploy_router(args):
    cid = args.client_id.strip().lower()
    cfg = load_json(CFG_PATH, {})
    _assert_no_sample_remote_write(cfg, (cfg.get("vip_customers") or {}).get(cid), "deploy-router")
    sec_path, sec = ensure_customer_secrets(cid, force=False)
    e1_pub = args.e1_pub or sec.get("e1_server_public_key", "")
    e2_pub = args.e2_pub or sec.get("e2_server_public_key", "")
    if not e1_pub or not e2_pub:
        sys.exit("ERROR: Missing E1/E2 WireGuard server public keys (run deploy-exit / add-exit-peer first or pass --e1-pub / --e2-pub)")

    rmeta = sec.get("relays_meta") or {}
    r1m = rmeta.get("r1") or {}
    r2m = rmeta.get("r2") or {}
    r1_ip = args.r1_ip or r1m.get("ip", "")
    r1_port = int(args.r1_port or r1m.get("port") or 443)
    r1_sni = args.r1_sni or r1m.get("sni") or "www.amazon.com"
    r1_pub = args.r1_reality_pub or r1m.get("reality_pub", "")
    r1_sid = args.r1_short_id or r1m.get("short_id", "")

    r2_ip = args.r2_ip or r2m.get("ip", "")
    r2_port = int(args.r2_port or r2m.get("port") or 443)
    r2_sni = args.r2_sni or r2m.get("sni") or "learn.microsoft.com"
    r2_pub = args.r2_reality_pub or r2m.get("reality_pub", "")
    r2_sid = args.r2_short_id or r2m.get("short_id", "")

    if not (r1_ip and r1_pub and r2_ip and r2_pub):
        sys.exit("ERROR: Missing R1/R2 Relay IPs or Reality keys (run `deploy-relay` first to auto-populate, or pass --r1-ip/--r1-reality-pub/--r2-ip/--r2-reality-pub)")

    e1_p = derive_wg_30_pair(args.e1_wg_ip)
    e2_p = derive_wg_30_pair(args.e2_wg_ip)
    ops_hook = args.ops_webhook or cfg.get("internal_ops_webhook", "")
    uuid_app = args.uuid_app or sec.get("vless_uuid_app_client") or ""

    env_lines = [
        f'CLIENT_TAG="{cid}-1"',
        f'WAN_IF="{args.wan_if}"',
        f'CAKE_BW_MBIT="{args.cake_bw_mbit}"',
        f'R1_IP="{r1_ip}"',
        f'R1_PORT="{r1_port}"',
        f'R1_SNI="{r1_sni}"',
        f'R1_REALITY_PUB="{r1_pub}"',
        f'R1_SHORT_ID="{r1_sid}"',
        f'R2_IP="{r2_ip}"',
        f'R2_PORT="{r2_port}"',
        f'R2_SNI="{r2_sni}"',
        f'R2_REALITY_PUB="{r2_pub}"',
        f'R2_SHORT_ID="{r2_sid}"',
        f'UUID_APP="{uuid_app}"',
        f'E1_IP="{args.e1_ip}"',
        f'E2_IP="{args.e2_ip}"',
        f'E1_PUB="{e1_pub}"',
        f'E2_PUB="{e2_pub}"',
        f'WG0_PRIV="{sec["wg0_private_key"]}"',
        f'WG_PROBE_PRIV="{sec["wg_probe_private_key"]}"',
        f'WG1_PRIV="{sec["wg1_private_key"]}"',
        f'E1_WG_CLIENT="{e1_p["client_wg_ip"]}"',
        f'E1_WG_GW="{e1_p["exit_peer_gw"]}"',
        f'E1_PROBE_CLIENT="{e1_p["client_probe_ip"]}"',
        f'E1_PROBE_GW="{e1_p["exit_probe_gw"]}"',
        f'E2_WG_CLIENT="{e2_p["client_wg_ip"]}"',
        f'E2_WG_GW="{e2_p["exit_peer_gw"]}"',
        'LIVE_SUBNET="192.168.50."',
        'LIVE_CIDR="192.0.2.16/24"',
        f'LIVE_WIFI_SSID="{args.live_ssid}"',
        f'LIVE_WIFI_KEY="{args.live_wifi_key}"',
        f'OPS_WEBHOOK_URL="{ops_hook}"',
    ]
    router_env_bytes = ("\n".join(env_lines) + "\n").encode("utf-8")

    uuid_e1 = args.uuid_e1 or sec["vless_uuid_e1"]
    uuid_e2 = args.uuid_e2 or sec["vless_uuid_e2"]
    tunnel_doc = {
        "log": {"loglevel": "warning"},
        "policy": {"levels": {"0": {"connIdle": 65}}},
        "inbounds": [
            {"tag": "in-wg-a", "listen": "127.0.0.1", "port": 51821, "protocol": "dokodemo-door", "settings": {"address": args.e1_ip, "port": 51820, "network": "udp"}},
            {"tag": "in-wg-b", "listen": "127.0.0.1", "port": 51822, "protocol": "dokodemo-door", "settings": {"address": args.e1_ip, "port": 51820, "network": "udp"}},
            {"tag": "in-e2-a", "listen": "127.0.0.1", "port": 51831, "protocol": "dokodemo-door", "settings": {"address": args.e2_ip, "port": 51820, "network": "udp"}},
            {"tag": "in-e2-b", "listen": "127.0.0.1", "port": 51832, "protocol": "dokodemo-door", "settings": {"address": args.e2_ip, "port": 51820, "network": "udp"}},
        ],
        "outbounds": [
            {
                "tag": "out-relay-a", "protocol": "vless",
                "settings": {"vnext": [{"address": r1_ip, "port": r1_port, "users": [{"id": uuid_e1, "encryption": "none", "flow": "xtls-rprx-vision"}]}]},
                "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"serverName": r1_sni, "fingerprint": "chrome", "publicKey": r1_pub, "shortId": r1_sid}, "sockopt": {"interface": args.wan_if, "tcpNoDelay": True}},
            },
            {
                "tag": "out-relay-b", "protocol": "vless",
                "settings": {"vnext": [{"address": r2_ip, "port": r2_port, "users": [{"id": uuid_e1, "encryption": "none", "flow": "xtls-rprx-vision"}]}]},
                "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"serverName": r2_sni, "fingerprint": "chrome", "publicKey": r2_pub, "shortId": r2_sid}, "sockopt": {"interface": args.wan_if, "tcpNoDelay": True}},
            },
            {
                "tag": "out-e2-a", "protocol": "vless",
                "settings": {"vnext": [{"address": r1_ip, "port": r1_port, "users": [{"id": uuid_e2, "encryption": "none", "flow": "xtls-rprx-vision"}]}]},
                "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"serverName": r1_sni, "fingerprint": "chrome", "publicKey": r1_pub, "shortId": r1_sid}, "sockopt": {"interface": args.wan_if, "tcpNoDelay": True}},
            },
            {
                "tag": "out-e2-b", "protocol": "vless",
                "settings": {"vnext": [{"address": r2_ip, "port": r2_port, "users": [{"id": uuid_e2, "encryption": "none", "flow": "xtls-rprx-vision"}]}]},
                "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"serverName": r2_sni, "fingerprint": "chrome", "publicKey": r2_pub, "shortId": r2_sid}, "sockopt": {"interface": args.wan_if, "tcpNoDelay": True}},
            },
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {"type": "field", "inboundTag": ["in-wg-a"], "outboundTag": "out-relay-a"},
                {"type": "field", "inboundTag": ["in-wg-b"], "outboundTag": "out-relay-b"},
                {"type": "field", "inboundTag": ["in-e2-a"], "outboundTag": "out-e2-a"},
                {"type": "field", "inboundTag": ["in-e2-b"], "outboundTag": "out-e2-b"},
            ],
        },
    }
    tunnel_bytes = (json.dumps(tunnel_doc, indent=2) + "\n").encode("utf-8")

    files_map = {
        "router.env": (None, router_env_bytes, 0o600),
        "live-tunnel.json": (None, tunnel_bytes, 0o600),
    }
    for fname in ("wg-roam.sh", "wg-roam-ctl.sh", "wg-roam-alert.sh", "live-rec.sh", "live-rec-report", "live-oom-protect.sh", "95-wg-roam.hotplug", "install_router.sh"):
        files_map[fname] = (os.path.join(ROUTER_TPL_DIR, fname), None, 0o755)

    ok, out = push_tar_and_exec(args.ssh, files_map, "sh ./install_router.sh", timeout=120)
    print(out)
    if not ok:
        sys.exit(f"ERROR: Router provisioning failed on {args.ssh}")


SAMPLE_OPENCODE_V2_ALLOWED_FILES = (
    "sanitized_status.json",
    "sanitized_sessions.json",
    "latest_blackbox_detail.txt",
)
SAMPLE_OPENCODE_V2_RULE_KEYS = frozenset({"action", "resource", "effect"})
SAMPLE_OPENCODE_V2_CATCHALL_DENY = {"action": "*", "resource": "*", "effect": "deny"}
SAMPLE_OPENCODE_FORBIDDEN_EXT_KEYS = (
    "mcp",
    "mcpServers",
    "plugins",
    "agents",
    "commands",
    "customTools",
    "providers",
    "tools",
)


def _canonical_workspace_dir(ws_dir):
    if os.path.exists(ws_dir):
        return os.path.realpath(ws_dir)
    parent = os.path.dirname(os.path.abspath(ws_dir))
    base = os.path.basename(os.path.abspath(ws_dir))
    if os.path.exists(parent):
        return os.path.join(os.path.realpath(parent), base)
    return os.path.abspath(ws_dir)


def build_sample_opencode_v2_json(ws_dir, opencode_model):
    """
    Renders strict official OpenCode V2-only `opencode.json` for isolated sample workspaces
    (https://opencode.ai/docs/permissions/):
      - NO V1 `permission` key (V1+V2 coexistence drops deny-all in OpenCode v2.4.3).
      - Ordered `permissions` array: catch-all deny first, then ONLY exact absolute paths for
        this tenant's 3 sanitized textual files.
    """
    ws_real = _canonical_workspace_dir(ws_dir)
    doc = {
        "model": opencode_model,
        "permissions": [
            {"action": "*", "resource": "*", "effect": "deny"},
            {"action": "read", "resource": os.path.join(ws_real, "sanitized_status.json"), "effect": "allow"},
            {"action": "read", "resource": os.path.join(ws_real, "sanitized_sessions.json"), "effect": "allow"},
            {"action": "read", "resource": os.path.join(ws_real, "latest_blackbox_detail.txt"), "effect": "allow"},
        ],
    }
    return json.dumps(doc, ensure_ascii=False, indent=2) + "\n"


def verify_workspace_opencode_isolation(oc_doc, oc_raw, cid, ws_dir, other_cids=(), allow_legacy_v1=True):
    """
    Verifies workspace `opencode.json` isolation for both official V2-only sample workspaces and legacy V1 workspaces:
      - Rejects mixed V1 `permission` + V2 `permissions` unconditionally (drops deny-all in OpenCode v2.4.3).
      - Rejects cross-tenant `/vip-workspaces/<other>/` references.
      - V2-only: requires exact official `[{action, resource, effect}, ...]` starting with catch-all deny
        followed ONLY by exact canonical absolute-path `read` allows for at most the 3 sanitized textual files.
      - Legacy V1-only: accepted only when `allow_legacy_v1=True` with L1-L4 deny checks intact.
    """
    if not isinstance(oc_doc, dict):
        return False, "invalid_json"
    leaked = [other for other in other_cids if f"/vip-workspaces/{other}/" in (oc_raw or "")]
    if leaked:
        return False, f"cross_tenant_leak:{','.join(leaked)}"
    has_v1 = "permission" in oc_doc
    has_v2 = "permissions" in oc_doc
    if has_v1 and has_v2:
        return False, "mixed_v1_and_v2_forbidden"
    if has_v2:
        for ext_k in SAMPLE_OPENCODE_FORBIDDEN_EXT_KEYS:
            if oc_doc.get(ext_k):
                return False, f"v2_extra_extension_forbidden:{ext_k}"
        perms = oc_doc.get("permissions")
        if not isinstance(perms, list) or len(perms) < 1 or len(perms) > (1 + len(SAMPLE_OPENCODE_V2_ALLOWED_FILES)):
            return False, "v2_permissions_invalid"
        if not isinstance(perms[0], dict) or set(perms[0].keys()) != SAMPLE_OPENCODE_V2_RULE_KEYS or perms[0] != SAMPLE_OPENCODE_V2_CATCHALL_DENY:
            return False, "v2_missing_catchall_deny"
        ws_real = _canonical_workspace_dir(ws_dir)
        allowed_abs = {os.path.join(ws_real, fn) for fn in SAMPLE_OPENCODE_V2_ALLOWED_FILES}
        seen_res = set()
        for rule in perms[1:]:
            if not isinstance(rule, dict) or set(rule.keys()) != SAMPLE_OPENCODE_V2_RULE_KEYS:
                return False, "v2_rule_schema_invalid"
            act = rule.get("action")
            res = rule.get("resource")
            eff = rule.get("effect")
            if act != "read" or eff != "allow" or not isinstance(res, str):
                return False, "v2_forbidden_action_or_effect"
            if any(ch in res for ch in ("*", "?", "[", "]", "\x00")) or ".." in res.split(os.sep):
                return False, "v2_wildcard_or_traversal_forbidden"
            if res not in allowed_abs or res in seen_res:
                return False, "v2_forbidden_or_duplicate_resource"
            seen_res.add(res)
        return True, "v2_only_verified"
    if has_v1:
        if not allow_legacy_v1:
            return False, "v1_not_allowed_for_sample_v2"
        perm = oc_doc.get("permission")
        if (
            isinstance(perm, dict)
            and perm.get("glob") == "deny"
            and perm.get("grep") == "deny"
            and perm.get("list") == "deny"
            and perm.get("external_directory") == "deny"
        ):
            return True, "legacy_v1_verified"
        return False, "legacy_v1_sandbox_violation"
    return False, "missing_permissions"


def render_workspace_templates(cid, opencode_model, dry_run=False, sample_guard=False, quota_gb=None, live_ssid="TK-Live-5G"):
    if not CID_RE.match(cid):
        raise ValueError(f"Invalid client_id '{cid}': must match {CID_RE.pattern}")
    required_tpls = ["AGENTS.md.tpl", "SKILL.md.tpl", "opencode.json.tpl", "vip_diag.py.tpl"]
    for t in required_tpls:
        tp = os.path.join(TPL_DIR, t)
        if not os.path.exists(tp):
            raise FileNotFoundError(f"Missing template file: {tp}")

    replacements = {
        "__CLIENT_ID__": cid,
        "__CLIENT_ID_UPPER__": cid.upper(),
        "__OPENCODE_MODEL__": opencode_model,
        "__BASE_DIR__": BASE_DIR,
        "__RUNNER_BASE_DIR__": SCRIPT_ROOT,
    }

    ws_dir = os.path.join(VIP_ROOT, cid)
    skill_dir = os.path.join(ws_dir, ".opencode", "skills", "tiktok-live-expert")
    inbox_dir = os.path.join(ws_dir, "inbox_images")
    arch_dir = os.path.join(ARCHIVE_ROOT, cid)

    if sample_guard and not dry_run:
        # Ensure ws_dir exists before resolving canonical realpath for V2 exact absolute-path read rules.
        for d in (ws_dir, skill_dir, inbox_dir, arch_dir):
            os.makedirs(d, mode=0o700, exist_ok=True)
            os.chmod(d, 0o700)

    targets = [
        (os.path.join(TPL_DIR, "AGENTS.md.tpl"), os.path.join(ws_dir, "AGENTS.md"), 0o600),
        (os.path.join(TPL_DIR, "SKILL.md.tpl"), os.path.join(skill_dir, "SKILL.md"), 0o600),
        (os.path.join(TPL_DIR, "opencode.json.tpl"), os.path.join(ws_dir, "opencode.json"), 0o600),
        (os.path.join(TPL_DIR, "vip_diag.py.tpl"), os.path.join(ws_dir, "vip_diag.py"), 0o700),
    ]

    changed = []
    for tpl_path, dst_path, fmode in targets:
        is_oc_json = os.path.basename(dst_path) == "opencode.json"
        if sample_guard and is_oc_json:
            # Sample workspaces use official V2-only opencode.json; NEVER overwrite an existing sample opencode.json!
            rendered = build_sample_opencode_v2_json(ws_dir, opencode_model)
            json.loads(rendered)
            if os.path.exists(dst_path):
                with open(dst_path, "r", encoding="utf-8") as f:
                    old = f.read()
                if old != rendered:
                    changed.append(os.path.relpath(dst_path, BASE_DIR))
                continue
            changed.append(os.path.relpath(dst_path, BASE_DIR))
            if not dry_run:
                for d in (ws_dir, skill_dir, inbox_dir, arch_dir):
                    os.makedirs(d, mode=0o700, exist_ok=True)
                write_text_atomic(dst_path, rendered, mode=fmode)
            continue

        with open(tpl_path, "r", encoding="utf-8") as f:
            rendered = f.read()
        for k, v in replacements.items():
            rendered = rendered.replace(k, v)
        if dst_path.endswith(".json"):
            json.loads(rendered)
        old = None
        if os.path.exists(dst_path):
            with open(dst_path, "r", encoding="utf-8") as f:
                old = f.read()
        if old != rendered:
            changed.append(os.path.relpath(dst_path, BASE_DIR))
            if not dry_run:
                for d in (ws_dir, skill_dir, inbox_dir, arch_dir):
                    os.makedirs(d, mode=0o700, exist_ok=True)
                write_text_atomic(dst_path, rendered, mode=fmode)
        elif not dry_run:
            os.chmod(dst_path, fmode)

    if not dry_run:
        for d in (ws_dir, skill_dir, inbox_dir, arch_dir):
            os.makedirs(d, mode=0o700, exist_ok=True)
            os.chmod(d, 0o700)
        # Zero-disk-cost hardlink pre-warm of `.opencode/node_modules` (271MB @opencode-ai/plugin)
        # Prevents slow domestic npm/bun downloads on a new VIP customer's very first Feishu chat turn!
        dst_oc_dir = os.path.join(ws_dir, ".opencode")
        dst_nm = os.path.join(dst_oc_dir, "node_modules")
        if (not sample_guard) and not os.path.exists(dst_nm) and os.path.isdir(VIP_ROOT):
            for cand in sorted(os.listdir(VIP_ROOT)):
                if cand == cid:
                    continue
                src_oc = os.path.join(VIP_ROOT, cand, ".opencode")
                if os.path.isdir(os.path.join(src_oc, "node_modules")) and os.path.isfile(os.path.join(src_oc, "package.json")):
                    try:
                        for fn in ("package.json", "package-lock.json", ".gitignore"):
                            sp = os.path.join(src_oc, fn)
                            dp = os.path.join(dst_oc_dir, fn)
                            if os.path.isfile(sp) and not os.path.exists(dp):
                                shutil.copy2(sp, dp)
                        subprocess.run(["cp", "-al", os.path.join(src_oc, "node_modules"), dst_nm], check=True, timeout=15)
                        break
                    except Exception:
                        pass
        st_path = os.path.join(ws_dir, "sanitized_status.json")
        if not os.path.exists(st_path):
            if sample_guard:
                save_json_atomic(st_path, {
                    "client_id": cid,
                    "display_name": f"VIP直播专线 · {cid}",
                    "updated_at_cst": None,
                    "sample_guard_mode": True,
                    "exit_telemetry_available": False,
                    "router_telemetry_available": False,
                    "billing_available": False,
                    "is_live": False,
                    "stream_state": "unknown",
                    "stream_state_label": "UNKNOWN（样机工作区已初始化，尚未接入遥测）",
                    "active_channel": "UNKNOWN",
                    "cross_border_bw_mbps": None,
                    "measured_up_mbps": None,
                    "measured_down_mbps": None,
                    "packet_loss_pct": "UNKNOWN",
                    "exit_edge_rtt": "UNKNOWN",
                    "us_to_tiktok_rtt_ms": None,
                    "e2e_roundtrip_ms": None,
                    "video_quality_tier": "UNKNOWN",
                    "network_health": "UNKNOWN",
                    "wifi": {
                        "dedicated_ssid": live_ssid,
                        "daily_ssid": "日常副Wi-Fi",
                        "connected": False,
                        "signal_dbm": None,
                        "signal_grade": "UNKNOWN",
                    },
                    "same_ip_secondary_tiktok_risk": False,
                    "environment_purity": "UNKNOWN",
                    "quota": {
                        "billing_available": False,
                        "used_gb": None,
                        "total_gb": float(quota_gb) if (quota_gb is not None and float(quota_gb) > 0) else None,
                        "remaining_gb": None,
                        "usage_pct": None,
                        "est_broadcast_hours_left": "UNKNOWN",
                        "summary_line": "UNKNOWN（未接入中转真实计费读数）",
                    },
                })
            else:
                save_json_atomic(st_path, {
                    "client_id": cid,
                    "display_name": f"VIP直播专线 · {cid}",
                    "updated_at_cst": now_cst_str(),
                    "is_live": False,
                    "overall_health": "healthy",
                    "stream_state_label": "待机就绪（新开户待首次巡检）",
                    "active_path_label": "主中转线路A -> 主美国家宽A",
                    "wifi": {"ssid": "TK-Live-5G", "connected": False, "signal_dbm": None, "grade": "待检测"},
                    "quota": {"used_gb": 0.0, "total_gb": 300.0, "remaining_gb": 300.0, "est_broadcast_hours_left": "约 75 h"},
                })
        sess_path = os.path.join(ws_dir, "sanitized_sessions.json")
        if not os.path.exists(sess_path):
            save_json_atomic(sess_path, {"client_id": cid, "updated_at_cst": now_cst_str(), "recent_sessions": []})

    return changed


def verify_node_ssh(aliases, remote_cmd, label):
    if isinstance(aliases, str):
        aliases = [aliases]
    for al in aliases:
        cmd = ["ssh", "-F", SSH_CFG, "-o", "BatchMode=yes", "-o", "ConnectTimeout=6", al, remote_cmd]
        try:
            r = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=12)
            if r.returncode == 0:
                print(f"  [OK] {label} via SSH alias '{al}': {r.stdout.strip()[:120]}")
                return True
            err = (r.stderr or r.stdout or "").strip()
            print(f"  [WARN] {label} alias '{al}' failed (rc={r.returncode}): {err[:120]}")
        except Exception as e:
            print(f"  [WARN] {label} alias '{al}' exception: {e}")
    return False


def cmd_onboard(args):
    cid = args.client_id.strip().lower()
    if not CID_RE.match(cid):
        sys.exit(f"ERROR: Invalid --client-id '{cid}'")

    cfg = load_json(CFG_PATH, {})
    if not cfg:
        sys.exit(f"ERROR: Master config not found or empty: {CFG_PATH}")

    vips = cfg.setdefault("vip_customers", {})
    existing = vips.get(cid, {})
    if existing and not args.update_existing:
        sys.exit(f"ERROR: VIP customer '{cid}' already exists in {CFG_PATH}. Pass --update-existing to update.")

    router_ssh = [x.strip() for x in args.router_ssh.split(",") if x.strip()]
    e1_ssh = [x.strip() for x in args.e1_ssh.split(",") if x.strip()]
    e2_ssh = [x.strip() for x in args.e2_ssh.split(",") if x.strip()] if args.e2_ssh else []

    sample_guard = bool(getattr(args, "sample_guard", False) or cfg.get("sample_guard_mode"))
    relay_emails = (
        [x.strip() for x in args.relay_emails.split(",") if x.strip()]
        if args.relay_emails
        else ([] if sample_guard else [f"live-{cid}-01", f"live-{cid}-e2", f"app-{cid}-01", f"app-{cid}-e2"])
    )
    app_emails = (
        [x.strip() for x in args.app_emails.split(",") if x.strip()]
        if args.app_emails
        else [e for e in relay_emails if e.startswith("app-")]
    )

    if sample_guard and (args.verify_ssh or args.backfill):
        sys.exit("SAFETY ABORT: --verify-ssh and --backfill are blocked in --sample-guard / offline mode.")
    chat_sha = (getattr(args, "chat_id_sha256", "") or "").strip().lower()
    if chat_sha and not re.fullmatch(r"[0-9a-f]{64}", chat_sha):
        sys.exit("ERROR: --chat-id-sha256 must be a 64-character hex SHA-256 digest")
    app_sha = (getattr(args, "app_id_sha256", "") or "").strip().lower()
    if app_sha and not re.fullmatch(r"[0-9a-f]{64}", app_sha):
        sys.exit("ERROR: --app-id-sha256 must be a 64-character hex SHA-256 digest")
    expected_bot_name = (getattr(args, "expected_bot_name", "") or "").strip()
    if expected_bot_name and (len(expected_bot_name) > 64 or any(ord(ch) < 32 for ch in expected_bot_name)):
        sys.exit("ERROR: Invalid --expected-bot-name")
    admin_open_ids = _parse_admin_open_ids_csv(getattr(args, "admin_open_ids", ""))
    order_scope = _parse_optional_order_scope(
        getattr(args, "account_id", None),
        getattr(args, "delivery_id", ""),
        getattr(args, "generation", None),
    )

    if order_scope is not None and isinstance(existing.get("order_scope"), dict):
        ex_os = existing["order_scope"]
        ex_gen = ex_os.get("generation")
        allow_gen_up = bool(getattr(args, "allow_generation_upgrade", False))
        gen_ok = (
            (isinstance(ex_gen, int) and not isinstance(ex_gen, bool) and order_scope["generation"] >= ex_gen)
            if allow_gen_up
            else (ex_gen == order_scope["generation"])
        )
        if (
            ex_os.get("account_id") != order_scope["account_id"]
            or str(ex_os.get("delivery_id") or "").strip().lower() != order_scope["delivery_id"]
            or not gen_ok
        ):
            sys.exit(f"SAFETY ABORT: Existing tenant '{cid}' belongs to a different order_scope")

    eff_chat_sha = chat_sha or (existing.get("vip_chat_id_sha256") or "").strip().lower()
    if eff_chat_sha:
        _assert_unique_tenant_chat_sha(vips, cid, eff_chat_sha)
    existing_chat_id = (existing.get("vip_chat_id") or "").strip()
    if existing_chat_id and eff_chat_sha:
        if not hmac.compare_digest(hashlib.sha256(existing_chat_id.encode("utf-8")).hexdigest(), eff_chat_sha):
            sys.exit(f"SAFETY ABORT: Existing vip_chat_id for '{cid}' conflicts with --chat-id-sha256")

    exits = [{"id": f"e1-{cid}", "name": args.e1_name, "label": args.e1_name, "role": "primary", "ssh": e1_ssh, "wg_ip": args.e1_wg_ip}]
    if e2_ssh:
        exits.append({"id": f"e2-{cid}", "name": args.e2_name, "label": args.e2_name, "role": "backup", "ssh": e2_ssh, "wg_ip": args.e2_wg_ip})

    vcfg = {
        "client_id": cid,
        "display_name": args.display_name or existing.get("display_name") or f"VIP直播专线 · {cid}",
        "enabled": not args.disabled,
        "vip_feishu_webhook": existing.get("vip_feishu_webhook", ""),
        "vip_chat_id": args.chat_id or existing_chat_id,
        "preview_vip_cards_to_ops": False if sample_guard else bool(existing.get("preview_vip_cards_to_ops", True)),
        "router": {
            "ssh": router_ssh,
            "wan_if": args.wan_if,
            "live_wifi_ssid": args.live_ssid,
            "daily_wifi_ssid": args.daily_ssid,
            "live_subnet": args.live_subnet,
            "daily_subnet": args.daily_subnet,
            "rec_dir": "/root/live-rec",
            "contracted_bw_mbps": args.bw_mbps,
        },
        "exits": exits,
        "relay_emails": relay_emails,
        "app_emails": app_emails,
        "quota_total_gb": float(args.quota_gb),
        "pinned_card_msg_id": existing.get("pinned_card_msg_id", ""),
    }
    if eff_chat_sha:
        vcfg["vip_chat_id_sha256"] = eff_chat_sha
    elif vcfg["vip_chat_id"]:
        vcfg["vip_chat_id_sha256"] = hashlib.sha256(vcfg["vip_chat_id"].encode("utf-8")).hexdigest()
    if order_scope is not None:
        vcfg["order_scope"] = order_scope
    elif isinstance(existing.get("order_scope"), dict):
        vcfg["order_scope"] = existing["order_scope"]
    for preserve_key in (
        "operator_note",
        "note",
        "group_menu_configured",
        "group_menu_configured_at_cst",
        "group_menu_item_ids",
        "group_menu_status",
        "bound_by_admin_open_id",
        "bound_by_admin_open_id_sha256",
        "bound_at_cst",
        "claimed_by_open_id_sha256",
        "claimed_at_cst",
        "claim_receipt_synced_at_cst",
        "sample_bind_mode",
        "sample_bind_target",
        "auto_claim_server_proof",
        "allow_feishu_card_push",
        "group_claim_state",
        "enterprise_tenant_key",
        "emitter_armed",
        "sample_passive_outer_config_path",
        "allow_sample_passive_collector",
        "allow_xr30_passive_rec_ingest",
        "allow_sample_passive_fixed_action_fetch",
        "allow_delegated_sample_speedtest",
        "authorized_speedtest_open_id_sha256s",
        "delegated_speedtest_device_id",
        "worker_key_version",
    ):
        if preserve_key in existing and existing[preserve_key] not in (None, ""):
            vcfg[preserve_key] = existing[preserve_key]

    ent_tenant_key = (getattr(args, "enterprise_tenant_key", "") or "").strip()
    if ent_tenant_key:
        vcfg["enterprise_tenant_key"] = ent_tenant_key
    claim_code_sha = (getattr(args, "claim_code_sha256", "") or "").strip().lower()
    if claim_code_sha and not re.fullmatch(r"[0-9a-f]{64}", claim_code_sha):
        sys.exit("ERROR: --claim-code-sha256 must be a 64-character hex SHA-256 digest")
    claim_exp_epoch = getattr(args, "claim_expires_at_epoch", None)
    claim_max_attempts = getattr(args, "claim_max_attempts", 5)
    deploy_revision = getattr(args, "deploy_revision", None)
    request_id_val = (getattr(args, "request_id", "") or "").strip()
    dev_kex_pub = (getattr(args, "device_worker_kex_public_key", "") or "").strip()
    fnos_kex_pub = (getattr(args, "fnos_worker_kex_public_key", "") or "").strip()
    worker_sock = (getattr(args, "worker_socket_path", "") or "").strip()

    if isinstance(deploy_revision, int) and not isinstance(deploy_revision, bool) and deploy_revision >= 1:
        vcfg["deploy_revision"] = deploy_revision
    elif "deploy_revision" in existing:
        vcfg["deploy_revision"] = existing["deploy_revision"]
    if request_id_val:
        vcfg["request_id"] = request_id_val
    elif "request_id" in existing:
        vcfg["request_id"] = existing["request_id"]
    if dev_kex_pub:
        vcfg["device_worker_kex_public_key"] = dev_kex_pub
    elif "device_worker_kex_public_key" in existing:
        vcfg["device_worker_kex_public_key"] = existing["device_worker_kex_public_key"]
    if fnos_kex_pub:
        vcfg["fnos_worker_kex_public_key"] = fnos_kex_pub
    elif "fnos_worker_kex_public_key" in existing:
        vcfg["fnos_worker_kex_public_key"] = existing["fnos_worker_kex_public_key"]
    if worker_sock:
        vcfg["worker_socket_path"] = worker_sock
    elif "worker_socket_path" in existing:
        vcfg["worker_socket_path"] = existing["worker_socket_path"]

    unit_dev_id = (getattr(args, "device_id", "") or "").strip().lower()
    if unit_dev_id and UUID_RE.fullmatch(unit_dev_id):
        vcfg["delegated_speedtest_device_id"] = unit_dev_id
    worker_kver = getattr(args, "worker_key_version", None)
    if isinstance(worker_kver, int) and not isinstance(worker_kver, bool) and worker_kver >= 1:
        vcfg["worker_key_version"] = worker_kver
    enable_passive = bool(getattr(args, "enable_passive_collector", False))
    if enable_passive:
        vcfg["allow_sample_passive_collector"] = True
        vcfg["allow_xr30_passive_rec_ingest"] = True
        vcfg["allow_sample_passive_fixed_action_fetch"] = True

    already_active_bound = bool(
        existing.get("group_claim_state") == "active_bound"
        or (existing_chat_id and (existing.get("vip_chat_id_sha256") or "").strip())
    )
    if already_active_bound:
        vcfg["group_claim_state"] = "active_bound"
    elif eff_chat_sha:
        vcfg.setdefault("group_claim_state", "bound_preconfigured")
    elif claim_code_sha:
        vcfg["group_claim_state"] = "awaiting_group_claim"
        vcfg["emitter_armed"] = False
        vcfg["group_claim"] = {
            "claim_code_sha256": claim_code_sha,
            "expires_at_epoch": int(claim_exp_epoch) if isinstance(claim_exp_epoch, int) and not isinstance(claim_exp_epoch, bool) else 0,
            "max_attempts": int(claim_max_attempts) if isinstance(claim_max_attempts, int) and not isinstance(claim_max_attempts, bool) and claim_max_attempts >= 1 else 5,
            "enterprise_tenant_key": vcfg.get("enterprise_tenant_key") or "",
            "revision": int(vcfg.get("deploy_revision") or 1),
            "request_id": vcfg.get("request_id") or "",
        }
    elif isinstance(existing.get("group_claim"), dict):
        vcfg["group_claim"] = existing["group_claim"]

    fapp_cfg = cfg.setdefault("feishu_app", {})
    if sample_guard:
        # Strict single-app-per-instance guard: a second tenant MUST NOT overwrite an existing instance app_id_sha256 or bot name!
        existing_inst_app_sha = (fapp_cfg.get("app_id_sha256") or "").strip().lower()
        existing_tenant_app_sha = (existing.get("authorized_app_id_sha256") or "").strip().lower()
        if app_sha:
            if existing_inst_app_sha and not hmac.compare_digest(existing_inst_app_sha, app_sha):
                sys.exit("SAFETY ABORT: Instance feishu_app.app_id_sha256 already pinned to a different app (use a dedicated LIVE_GUARDIAN_HOME per Feishu app)")
            if existing_tenant_app_sha and not hmac.compare_digest(existing_tenant_app_sha, app_sha):
                sys.exit(f"SAFETY ABORT: Tenant '{cid}' authorized_app_id_sha256 already pinned to a different app")
            fapp_cfg["app_id_sha256"] = app_sha
            vcfg["authorized_app_id_sha256"] = app_sha
        elif existing_tenant_app_sha:
            vcfg["authorized_app_id_sha256"] = existing_tenant_app_sha

        existing_bot_name = (fapp_cfg.get("expected_bot_name") or "").strip()
        if expected_bot_name:
            if existing_bot_name and existing_bot_name != expected_bot_name:
                sys.exit("SAFETY ABORT: Instance feishu_app.expected_bot_name already pinned to a different bot name")
            fapp_cfg["expected_bot_name"] = expected_bot_name

        # Strict per-tenant admin isolation: NEVER pollute shared global feishu_app.admin_open_ids and NEVER inherit another tenant's admin!
        if admin_open_ids:
            vcfg["authorized_admin_open_ids"] = list(admin_open_ids)
        elif isinstance(existing.get("authorized_admin_open_ids"), list) and existing["authorized_admin_open_ids"]:
            vcfg["authorized_admin_open_ids"] = list(existing["authorized_admin_open_ids"])

        vcfg["sample_guard_mode"] = True
        vcfg["allow_remote_ssh"] = False
        vcfg["allow_active_probes"] = False
        vcfg["allow_remote_writes"] = False
        vcfg["allow_external_ai"] = False
        has_tenant_admins = bool(vcfg.get("authorized_admin_open_ids"))
        has_tenant_app = bool(vcfg.get("authorized_app_id_sha256") or fapp_cfg.get("app_id_sha256"))
        vcfg["allow_scoped_group_bind"] = bool(vcfg.get("vip_chat_id_sha256") and has_tenant_admins and has_tenant_app)
        vcfg["allow_scoped_group_auto_claim"] = bool(
            getattr(args, "allow_scoped_group_auto_claim", False)
            and vcfg["allow_scoped_group_bind"]
            and order_scope is not None
        )
        # Stage 3 V2.1 worker & passive collector settings (per-tenant isolated UDS + X25519+HKDF)
        if enable_passive:
            fapp_cfg["delegated_speedtest_allow_passive_rec_status"] = True
            vcfg["allow_delegated_sample_speedtest"] = True
            if vcfg.get("authorized_admin_open_ids"):
                vcfg["authorized_speedtest_open_id_sha256s"] = [
                    hashlib.sha256(str(aid).strip().encode("utf-8")).hexdigest()
                    for aid in vcfg["authorized_admin_open_ids"]
                    if str(aid).strip()
                ][:8]
        worker_env = (getattr(args, "worker_env", "") or "").strip()
        worker_recv = (getattr(args, "worker_receiver_id", "") or "").strip()
        fnos_priv_file = (getattr(args, "fnos_worker_private_key_file", "") or "").strip()
        gw_secret_file = (getattr(args, "gateway_proof_secret_file", "") or "").strip()
        allowed_xr30_ip = (getattr(args, "allowed_xr30_ip", "") or "").strip()
        if worker_sock:
            fapp_cfg["delegated_speedtest_worker_transport"] = "gateway_unix_socket"
            fapp_cfg["delegated_speedtest_worker_unix_socket"] = worker_sock
        if allowed_xr30_ip:
            fapp_cfg["delegated_speedtest_allowed_xr30_tailscale_ipv4"] = allowed_xr30_ip
        if bool(getattr(args, "allow_offline_loopback_test", False)):
            fapp_cfg["delegated_speedtest_allow_offline_loopback_test"] = True
        if gw_secret_file:
            fapp_cfg["delegated_speedtest_gateway_proof_secret_file"] = gw_secret_file
        if fnos_priv_file and vcfg.get("fnos_worker_kex_public_key"):
            fapp_cfg["delegated_speedtest_auth_mode"] = "x25519_hkdf_v2_1"
            fapp_cfg["delegated_speedtest_fnos_worker_private_key_file"] = fnos_priv_file
            fapp_cfg["delegated_speedtest_fnos_worker_public_key"] = vcfg["fnos_worker_kex_public_key"]
        if vcfg.get("device_worker_kex_public_key"):
            fapp_cfg["delegated_speedtest_device_worker_public_key"] = vcfg["device_worker_kex_public_key"]
        if worker_sock and fnos_priv_file and vcfg.get("fnos_worker_kex_public_key") and vcfg.get("device_worker_kex_public_key"):
            fapp_cfg["delegated_speedtest_worker_api_enabled"] = True
        if worker_env:
            fapp_cfg["delegated_speedtest_env"] = worker_env
        if worker_recv:
            fapp_cfg["delegated_speedtest_receiver_id"] = worker_recv
        if isinstance(vcfg.get("worker_key_version"), int) and vcfg["worker_key_version"] >= 1:
            fapp_cfg["delegated_speedtest_key_version"] = int(vcfg["worker_key_version"])
        if vcfg.get("delegated_speedtest_device_id"):
            fapp_cfg["delegated_speedtest_device_id"] = vcfg["delegated_speedtest_device_id"]
    else:
        if admin_open_ids:
            merged_admins = []
            for aid in list(fapp_cfg.get("admin_open_ids") or []) + admin_open_ids:
                s = str(aid or "").strip()
                if s and OPEN_ID_RE.fullmatch(s) and s not in merged_admins:
                    merged_admins.append(s)
            fapp_cfg["admin_open_ids"] = merged_admins
            vcfg["authorized_admin_open_ids"] = list(admin_open_ids)
        elif isinstance(existing.get("authorized_admin_open_ids"), list) and existing["authorized_admin_open_ids"]:
            vcfg["authorized_admin_open_ids"] = list(existing["authorized_admin_open_ids"])
        if app_sha:
            fapp_cfg["app_id_sha256"] = app_sha
        if expected_bot_name:
            fapp_cfg["expected_bot_name"] = expected_bot_name

    opencode_model = ((cfg.get("feishu_app") or {}).get("opencode_model")) or "opencode-go/deepseek-v4.1-flash"
    changed_files = render_workspace_templates(
        cid,
        opencode_model,
        dry_run=False,
        sample_guard=sample_guard,
        quota_gb=args.quota_gb,
        live_ssid=args.live_ssid,
    )

    shutil.copy2(CFG_PATH, f"{CFG_PATH}.bak")
    os.chmod(f"{CFG_PATH}.bak", 0o600)
    vips[cid] = vcfg
    save_json_atomic(CFG_PATH, cfg, mode=0o600)

    print(f"✅ [1/3] Provisioned VIP workspace & archive for '{cid}' (updated files: {changed_files or 'already up-to-date'})")
    print(f"✅ [2/3] Registered '{cid}' in {CFG_PATH} (hot-reloaded automatically by running daemons)")

    if args.verify_ssh:
        print(f"🔎 [3/3] Running 3-node SSH & recorder preflight for '{cid}'...")
        verify_node_ssh(router_ssh, "ls -ld /root/live-rec && cat /var/run/wg-roam.state 2>/dev/null || true", "OpenWrt Router")
        verify_node_ssh(e1_ssh, f"ls -la /var/log/exit-rec/client-{args.e1_wg_ip}-*.log 2>/dev/null | tail -n 1 || systemctl is-active exit-rec", "Primary US Exit A")
        if e2_ssh:
            verify_node_ssh(e2_ssh, f"ls -la /var/log/exit-rec/client-{args.e2_wg_ip}-*.log 2>/dev/null | tail -n 1 || systemctl is-active exit-rec", "Backup US Exit B")
    if args.backfill:
        subprocess.run([sys.executable, os.path.join(BASE_DIR, "bin", "collector_and_guard.py"), "--rebuild-sessions", "--client-id", cid], check=False)

    if sample_guard:
        print("\n🔒 Sample-guard offline workspace provisioned (remote SSH/probes/writes/AI disabled; uncollected metrics initialized as UNKNOWN).")
    else:
        print("\n🚀 Next 2 steps in Feishu to go live:")
        print(f"   1. Create customer external Feishu group, add bot '专线管家', and send in group:  /bind {cid}")
        print(f"   2. Optional: pin live auto-updating master dashboard card:  python3 {BASE_DIR}/bin/feishu_ws_bot.py --pin-master {cid}")


def cmd_sync(args):
    cfg = load_json(CFG_PATH, {})
    opencode_model = args.model or ((cfg.get("feishu_app") or {}).get("opencode_model")) or "opencode-go/deepseek-v4.1-flash"
    vips = cfg.get("vip_customers") or {}
    if args.all:
        targets = list(vips.keys())
    elif args.client_id:
        targets = [args.client_id.strip().lower()]
    else:
        sys.exit("ERROR: Specify --client-id <cid> or --all")

    for cid in targets:
        vcfg = vips.get(cid) or {}
        is_sg = bool(vcfg.get("sample_guard_mode") or cfg.get("sample_guard_mode"))
        changed = render_workspace_templates(cid, opencode_model, dry_run=args.dry_run, sample_guard=is_sg)
        prefix = "[DRY-RUN]" if args.dry_run else "[SYNCED]"
        print(f"{prefix} {cid}: {'updated ' + ', '.join(changed) if changed else 'no drift (100% in sync)'}")


def cmd_check(args):
    cfg = load_json(CFG_PATH, {})
    vips = cfg.get("vip_customers") or {}
    opencode_model = ((cfg.get("feishu_app") or {}).get("opencode_model")) or "opencode-go/deepseek-v4.1-flash"
    targets = [args.client_id.strip().lower()] if args.client_id else list(vips.keys())
    if not targets:
        sys.exit("ERROR: No VIP customers configured.")

    all_ok = True
    for cid in targets:
        print(f"=== Health & Isolation Audit: [{cid}] ===")
        vcfg = vips.get(cid)
        if not vcfg:
            print(f"  [FAIL] '{cid}' missing from guardian_config.json")
            all_ok = False
            continue
        ws_dir = os.path.join(VIP_ROOT, cid)
        arch_dir = os.path.join(ARCHIVE_ROOT, cid)
        oc_path = os.path.join(ws_dir, "opencode.json")
        if not os.path.isdir(ws_dir) or not os.path.exists(oc_path):
            print(f"  [FAIL] Workspace or opencode.json missing: {ws_dir}")
            all_ok = False
            continue

        oc_raw = open(oc_path, "r", encoding="utf-8").read()
        oc_doc = json.loads(oc_raw)
        is_sg = bool(vcfg.get("sample_guard_mode") or cfg.get("sample_guard_mode"))
        other_cids = [other for other in vips.keys() if other != cid]
        iso_ok, iso_mode = verify_workspace_opencode_isolation(
            oc_doc, oc_raw, cid, ws_dir, other_cids=other_cids, allow_legacy_v1=True
        )
        if not iso_ok:
            print(f"  [FAIL] Sandbox isolation violation in {oc_path} ({iso_mode})")
            all_ok = False
        elif iso_mode == "v2_only_verified":
            print("  [OK] Official V2-only OpenCode permissions sandbox & single-tenant exact-path read isolation verified")
        else:
            print("  [OK] 4-layer OpenCode sandbox & single-tenant read/bash isolation verified (legacy V1)")
            if is_sg:
                print("  [WARN] Sample workspace uses legacy V1 permission; V2-only opencode.json is required for OpenCode v2.4.3 Go AI")

        drift = render_workspace_templates(cid, opencode_model, dry_run=True, sample_guard=is_sg)
        if drift:
            print(f"  [WARN] Template drift detected on: {', '.join(drift)} (run `sync --client-id {cid}` to align)")
        else:
            print("  [OK] Workspace files 100% aligned with master templates")

        for kit_name, kit_dir, reqs in [
            ("Exit-Node Kit", EXIT_TPL_DIR, ["exit-rec.py", "install_exit.sh"]),
            ("OpenWrt-Router Kit", ROUTER_TPL_DIR, ["install_router.sh", "wg-roam.sh", "wg-roam-ctl.sh", "wg-roam-alert.sh", "live-rec.sh"]),
        ]:
            missing_k = [f for f in reqs if not os.path.exists(os.path.join(kit_dir, f))]
            if missing_k:
                print(f"  [FAIL] {kit_name} missing files: {missing_k}")
                all_ok = False
            else:
                print(f"  [OK] {kit_name} packaged & ready for 1-click deployment")

        sess_doc = load_json(os.path.join(ws_dir, "sanitized_sessions.json"), {})
        sess_list = sess_doc.get("recent_sessions") or []
        su_cnt = sum(1 for s in sess_list if s.get("session_used_gb") is not None)
        leaked_2x = any(("session_traffic_2x_gb" in s or "session_raw_gb" in s) for s in sess_list)
        if leaked_2x:
            print("  [FAIL] Customer-visible session JSON contains raw/2X multiplier fields — rebuild sessions!")
            all_ok = False
        else:
            print(f"  [OK] Historical sessions: {len(sess_list)} total ({su_cnt} with session_used_gb, 0 raw/2X fields exposed)")

        arch_files = sorted(os.listdir(arch_dir)) if os.path.isdir(arch_dir) else []
        print(f"  [OK] 1TB NAS archive dir '{arch_dir}' ({len(arch_files)} archive files)")
        print(f"  [OK] Feishu group binding: vip_chat_id='{vcfg.get('vip_chat_id') or '(unbound - run /bind ' + cid + ')'}'")

        e1_wg_raw = (vcfg["exits"][0].get("wg_ip") or "").strip() if vcfg.get("exits") else ""
        if e1_wg_raw:
            e1_pair = derive_wg_30_pair(e1_wg_raw)
            e2_info = ""
            if len(vcfg.get("exits", [])) > 1:
                e2_wg_raw = (vcfg["exits"][1].get("wg_ip") or "").strip()
                if e2_wg_raw:
                    e2_pair = derive_wg_30_pair(e2_wg_raw)
                    e2_info = f" | E2 wg1={e2_pair['client_wg_ip']}->gw {e2_pair['exit_peer_gw']}"
                else:
                    e2_info = " | E2 wg1=UNKNOWN"
            print(f"  [OK] WireGuard /30 topology: E1 wg0={e1_pair['client_wg_ip']}->gw {e1_pair['exit_peer_gw']} (probe {e1_pair['client_probe_ip']}->{e1_pair['exit_probe_gw']}){e2_info}")
        else:
            print("  [WARN] WireGuard /30 topology: UNKNOWN (missing exit wg_ip fact)")

        if args.verify_ssh:
            _assert_no_sample_remote_write(cfg, vcfg, "check --verify-ssh")
            ok1 = verify_node_ssh(vcfg["router"]["ssh"], "echo router_alive && ls -d /root/live-rec", "Router")
            ok2 = verify_node_ssh(vcfg["exits"][0]["ssh"], "systemctl is-active exit-rec", "Exit A")
            ok3 = True
            if len(vcfg.get("exits", [])) > 1:
                ok3 = verify_node_ssh(vcfg["exits"][1]["ssh"], "systemctl is-active exit-rec", "Exit B")
            all_ok = all_ok and ok1 and ok2 and ok3

    sys.exit(0 if all_ok else 1)


def cmd_print_node_setup(args):
    cid = args.client_id.strip().lower()
    e1 = derive_wg_30_pair(args.e1_wg_ip)
    e2 = derive_wg_30_pair(args.e2_wg_ip)
    print(f"# === 1. /opt/offline-path-1/1000/live-guardian/.ssh/config Stanza for [{cid}] ===")
    if args.e1_public_ip:
        print(f"""Host {args.e1_ssh}
    HostName {args.e1_public_ip}
    User root
    Port 22
    ProxyJump mg2
    IdentityFile {BASE_DIR}/.ssh/id_ed25519
""")
    print(f"""Host router-{cid}
    HostName {args.router_tailscale_ip}
    User root
    Port 22
    IdentityFile {BASE_DIR}/.ssh/id_ed25519

Host router-{cid}-via-e1
    HostName {e1['client_wg_ip']}
    User root
    Port 22
    ProxyJump {args.e1_ssh}
    IdentityFile {BASE_DIR}/.ssh/id_ed25519
""")
    print(f"# === 2. WireGuard /30 Point-to-Point Allocation for [{cid}] ===")
    print(f"  Primary Exit ({args.e1_ssh}):")
    print(f"    - Main tunnel  (Router wg0 <-> Exit wg0):      Router {e1['client_wg_ip']}/30  <->  Exit {e1['exit_peer_gw']}/30")
    print(f"    - Probe tunnel (Router wg_probe <-> Exit wg0): Router {e1['client_probe_ip']}/30  <->  Exit {e1['exit_probe_gw']}/30")
    print(f"    - Exit forensics log auto-created by exit-rec: /var/log/exit-rec/client-{e1['client_wg_ip']}-YYYYMMDD.log")
    print(f"  Backup Exit ({args.e2_ssh}):")
    print(f"    - Main tunnel  (Router wg1 <-> Exit wg0):      Router {e2['client_wg_ip']}/30  <->  Exit {e2['exit_peer_gw']}/30")
    print(f"    - Exit forensics log auto-created by exit-rec: /var/log/exit-rec/client-{e2['client_wg_ip']}-YYYYMMDD.log")


def _set_relay_emails_state(cfg, emails, enable_flag, reset_traffic=False):
    """Enable/disable (and optionally zero traffic counters for) a customer's relay_emails across all configured relays."""
    payload = json.dumps({"emails": list(emails), "enable": bool(enable_flag), "reset": bool(reset_traffic)})
    remote_py = r'''
import json, sqlite3, subprocess, sys
p = json.loads(sys.argv[1])
ems = set(p["emails"])
en_int = 1 if p["enable"] else 0
en_bool = bool(p["enable"])
conn = sqlite3.connect("/etc/x-ui/x-ui.db", timeout=10)
changed = 0
for em in ems:
    if p["reset"]:
        c = conn.execute("UPDATE client_traffics SET enable=?, up=0, down=0 WHERE email=?", (en_int, em))
    else:
        c = conn.execute("UPDATE client_traffics SET enable=? WHERE email=?", (en_int, em))
    changed += c.rowcount
for iid, st_s in conn.execute("SELECT id, settings FROM inbounds WHERE protocol='vless'").fetchall():
    st = json.loads(st_s)
    mod = False
    for cl in st.get("clients", []):
        if cl.get("email") in ems and cl.get("enable") is not en_bool:
            cl["enable"] = en_bool
            mod = True
    if mod:
        conn.execute("UPDATE inbounds SET settings=? WHERE id=?", (json.dumps(st, ensure_ascii=False), iid))
        changed += 1
conn.commit()
conn.close()
print(f"updated_rows={changed}")
'''
    b64_py = base64.b64encode(remote_py.encode("utf-8")).decode("ascii")
    b64_arg = base64.b64encode(payload.encode("utf-8")).decode("ascii")
    rcmd = f"if [ $(id -u) -eq 0 ]; then S=''; else S='sudo'; fi; $S python3 -c \"import base64,sys; exec(base64.b64decode('{b64_py}').decode())\" \"$(echo '{b64_arg}' | base64 -d)\""
    for rdef in (cfg.get("relays") or []):
        al = rdef.get("ssh")
        if not al:
            continue
        al_target = al[0] if isinstance(al, list) else al
        r = subprocess.run(["ssh", "-F", SSH_CFG, "-o", "BatchMode=yes", "-o", "ConnectTimeout=6", al_target, rcmd], capture_output=True, text=True, timeout=20)
        status = "OK" if r.returncode == 0 else "WARN"
        print(f"  [{status}] Relay {rdef.get('id')} ({al_target}): {(r.stdout or r.stderr).strip()[:100]}")


def cmd_quota(args):
    """One-command monthly quota top-up or billing-cycle reset + automatic cross-relay re-enable."""
    cid = args.client_id.strip().lower()
    cfg = load_json(CFG_PATH, {})
    vcfg = (cfg.get("vip_customers") or {}).get(cid)
    if not vcfg:
        sys.exit(f"ERROR: VIP customer '{cid}' not found in {CFG_PATH}")
    _assert_no_sample_remote_write(cfg, vcfg, "quota")

    old_q = float(vcfg.get("quota_total_gb") or 0.0)
    if args.add_gb:
        vcfg["quota_total_gb"] = round(old_q + float(args.add_gb), 2)
    elif args.set_gb is not None:
        vcfg["quota_total_gb"] = round(float(args.set_gb), 2)
    vcfg["enabled"] = True
    save_json_atomic(CFG_PATH, cfg, mode=0o600)

    # Re-enable relay emails (and zero 3x-ui up/down counters if --reset-cycle)
    _set_relay_emails_state(cfg, vcfg.get("relay_emails") or [], enable_flag=True, reset_traffic=args.reset_cycle)

    # Clear quota alert stage & surgical-rmu markers in runtime_state.json
    rt_path = os.path.join(BASE_DIR, "state", "runtime_state.json")
    rt = load_json(rt_path, {})
    if rt:
        vst = (rt.get("vips") or {}).get(cid) or {}
        vst["quota_alert_stage"] = 0
        rmu_map = ((rt.get("relays") or {}).get("rmu_done")) or {}
        for k in list(rmu_map.keys()):
            if any(k.endswith(f":{em}") for em in (vcfg.get("relay_emails") or [])):
                rmu_map.pop(k, None)
        save_json_atomic(rt_path, rt, mode=0o600)

    print(f"✅ Updated '{cid}' quota_total_gb: {old_q} -> {vcfg['quota_total_gb']} GB (reset_cycle={args.reset_cycle})")
    subprocess.run([sys.executable, os.path.join(BASE_DIR, "bin", "collector_and_guard.py"), "--once"], check=False)


def cmd_lifecycle(args):
    """Suspend (stop polling unplugged router & disable relay emails when idle) or resume a VIP customer."""
    cid = args.client_id.strip().lower()
    enable_now = (args.subcmd == "resume")
    cfg = load_json(CFG_PATH, {})
    vcfg = (cfg.get("vip_customers") or {}).get(cid)
    if not vcfg:
        sys.exit(f"ERROR: VIP customer '{cid}' not found in {CFG_PATH}")
    _assert_no_sample_remote_write(cfg, vcfg, args.subcmd)
    if not enable_now and not args.force:
        st_p = os.path.join(VIP_ROOT, cid, "sanitized_status.json")
        if load_json(st_p, {}).get("is_live"):
            sys.exit(f"SAFETY ABORT: '{cid}' is currently LIVE streaming! Pass --force to suspend anyway.")
    vcfg["enabled"] = enable_now
    save_json_atomic(CFG_PATH, cfg, mode=0o600)
    _set_relay_emails_state(cfg, vcfg.get("relay_emails") or [], enable_flag=enable_now, reset_traffic=False)
    print(f"✅ VIP customer '{cid}' is now {'RESUMED (enabled=true)' if enable_now else 'SUSPENDED (enabled=false)'}")


PUBLIC_HTTPS_MENU_BASE_RE = re.compile(
    r"^https://([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)(?::(\d{2,5}))?$"
)
RAW_IPV4_HOST_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
SHARED_MENU_DISPATCHER_PORT = 28460


def _validate_optional_public_menu_base_url(raw_url):
    u = str(raw_url or "").strip().rstrip("/")
    if not u:
        return ""
    m = PUBLIC_HTTPS_MENU_BASE_RE.fullmatch(u.lower())
    if not m:
        sys.exit("ERROR: --public-menu-base-url must be a strict https://<domain>[:port] URL without path/query")
    host_only, port_part = m.group(1), m.group(2)
    if (
        RAW_IPV4_HOST_RE.fullmatch(host_only)
        or host_only == "localhost"
        or host_only.endswith(".localhost")
        or host_only.endswith(".invalid")
    ):
        sys.exit("ERROR: --public-menu-base-url domain is forbidden")
    if port_part:
        pnum = int(port_part)
        if not (1 <= pnum <= 65535):
            sys.exit("ERROR: --public-menu-base-url port out of range")
    return u.lower()


def _resolve_isolated_menu_port(raw_port=None):
    env_p = (os.environ.get("LIVE_GUARDIAN_MENU_PORT") or "").strip()
    cand = raw_port if raw_port is not None else (env_p or "18899")
    try:
        p = int(str(cand).strip())
        if 1024 <= p <= 65535 and p not in (18799, SHARED_MENU_DISPATCHER_PORT):
            return p
    except Exception:
        pass
    if raw_port is not None:
        sys.exit("ERROR: --isolated-menu-port must be 1024..65535 and not 18799 or 28460")
    return 18899


def cmd_provision_all(args):
    """
    Composite 1->5 pipeline directly inside sole entrypoint `onboard_vip_customer.py`:
      1. gen-keys       (skipped_existing when real fact confirms device-local keys)
      2. deploy-exit    (skipped_existing for WG tunnels when confirmed; explicit pending when E1/E2 20-col exit-rec is not enabled)
      3. deploy-relay   (skipped_existing when R1/R2 6 identities verified; blocked when missing facts or remote writes disabled)
      4. deploy-router  (skipped_existing when XR30 staged/applied verified; pending/blocked when remote writes disabled)
      5. onboard        (executes locally: renders VIP workspace + isolated guardian_config.json with UNKNOWN initial telemetry)
    Never fabricates success for blocked/pending steps and never touches remote hosts/real groups under --sample-guard.
    """
    cid = args.client_id.strip().lower()
    if not CID_RE.match(cid):
        sys.exit(f"ERROR: Invalid --client-id '{cid}'")

    sample_guard = bool(args.sample_guard)
    if sample_guard and (args.verify_ssh or args.backfill):
        sys.exit("SAFETY ABORT: --verify-ssh and --backfill are blocked under --sample-guard.")

    chat_sha = (args.chat_id_sha256 or "").strip().lower()
    if chat_sha and not re.fullmatch(r"[0-9a-f]{64}", chat_sha):
        sys.exit("ERROR: --chat-id-sha256 must be a 64-character hex SHA-256 digest")

    isolated_menu_port = _resolve_isolated_menu_port(args.isolated_menu_port)
    public_menu_base_url = _validate_optional_public_menu_base_url(getattr(args, "public_menu_base_url", ""))
    cfg = load_json(CFG_PATH, {})
    if not cfg:
        if not sample_guard:
            sys.exit(f"ERROR: Master config not found or empty: {CFG_PATH}")
        fapp_init = {
            "admin_open_ids": [],
            "local_menu_host": "127.0.0.1",
            "local_menu_port": isolated_menu_port,
            "allow_local_menu_http": False,
            "opencode_model": "opencode-go/deepseek-v4.1-flash",
        }
        if public_menu_base_url:
            fapp_init["public_menu_base_url"] = public_menu_base_url
        cfg = {
            "sample_guard_mode": True,
            "enforce_zero_restart_rmu": False,
            "feishu_app": fapp_init,
            "vip_customers": {},
        }
        save_json_atomic(CFG_PATH, cfg, mode=0o600)
    elif sample_guard:
        cfg["sample_guard_mode"] = True
        cfg["enforce_zero_restart_rmu"] = False
        fapp = cfg.setdefault("feishu_app", {})
        fapp["local_menu_host"] = "127.0.0.1"
        fapp["local_menu_port"] = isolated_menu_port
        fapp["allow_local_menu_http"] = bool(fapp.get("allow_local_menu_http", False))
        if public_menu_base_url:
            fapp["public_menu_base_url"] = public_menu_base_url
        save_json_atomic(CFG_PATH, cfg, mode=0o600)

    relay_emails = [x.strip() for x in (args.relay_emails or "").split(",") if x.strip()]
    app_emails = [x.strip() for x in (args.app_emails or "").split(",") if x.strip()] or [e for e in relay_emails if e.startswith("app-")]

    steps = []

    # Step 1: gen-keys
    if args.existing_keys_on_device:
        steps.append({
            "step": 1,
            "id": "gen_keys",
            "status": "skipped_existing",
            "reason": "device_local_keys_already_provisioned",
            "remoteExecuted": False,
        })
    elif sample_guard:
        steps.append({
            "step": 1,
            "id": "gen_keys",
            "status": "pending",
            "reason": "awaiting_device_local_key_provisioning",
            "remoteExecuted": False,
        })
    else:
        ensure_customer_secrets(cid, force=False)
        steps.append({
            "step": 1,
            "id": "gen_keys",
            "status": "completed_local",
            "reason": "generated_local_secrets",
            "remoteExecuted": False,
        })

    # Step 2: deploy-exit (E1/E2 WG + 20-col exit-rec)
    e1_wg_valid = bool(args.e1_wg_ip and re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", args.e1_wg_ip.strip()))
    e2_wg_valid = (not args.e2_ssh) or bool(args.e2_wg_ip and re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", args.e2_wg_ip.strip()))
    if not e1_wg_valid or not e2_wg_valid:
        steps.append({
            "step": 2,
            "id": "deploy_exit",
            "status": "blocked",
            "reason": "missing_fact_exit_wg_ip",
            "wgTunnelsStatus": "blocked",
            "exit20ColStatus": "unknown_not_enabled",
            "remoteExecuted": False,
        })
    elif args.existing_exit_wg:
        if args.exit_20col_enabled:
            steps.append({
                "step": 2,
                "id": "deploy_exit",
                "status": "skipped_existing",
                "reason": "verified_existing_exit_wg_and_20col",
                "wgTunnelsStatus": "skipped_existing",
                "exit20ColStatus": "enabled",
                "remoteExecuted": False,
            })
        else:
            steps.append({
                "step": 2,
                "id": "deploy_exit",
                "status": "pending",
                "reason": "wg_skipped_existing_exit_20col_not_enabled",
                "wgTunnelsStatus": "skipped_existing",
                "exit20ColStatus": "unknown_not_enabled",
                "remoteExecuted": False,
            })
    else:
        steps.append({
            "step": 2,
            "id": "deploy_exit",
            "status": "blocked",
            "reason": "remote_exit_deploy_disabled_under_sample_guard" if sample_guard else "requires_explicit_deploy_exit_step",
            "wgTunnelsStatus": "blocked",
            "exit20ColStatus": "unknown_not_enabled",
            "remoteExecuted": False,
        })

    # Step 3: deploy-relay (R1/R2 6 sample identities)
    if not relay_emails:
        steps.append({
            "step": 3,
            "id": "deploy_relay",
            "status": "blocked",
            "reason": "missing_fact_relay_emails",
            "remoteExecuted": False,
        })
    elif args.existing_relay_identities:
        steps.append({
            "step": 3,
            "id": "deploy_relay",
            "status": "skipped_existing",
            "reason": "verified_existing_relay_identities",
            "remoteExecuted": False,
        })
    else:
        steps.append({
            "step": 3,
            "id": "deploy_relay",
            "status": "blocked",
            "reason": "remote_relay_deploy_disabled_under_sample_guard" if sample_guard else "requires_explicit_deploy_relay_step",
            "remoteExecuted": False,
        })

    # Step 4: deploy-router (XR30 standard sample)
    if args.existing_router_applied:
        steps.append({
            "step": 4,
            "id": "deploy_router",
            "status": "skipped_existing",
            "reason": "verified_existing_router_deployment",
            "remoteExecuted": False,
        })
    else:
        steps.append({
            "step": 4,
            "id": "deploy_router",
            "status": "pending" if sample_guard else "blocked",
            "reason": "awaiting_device_staged_apply_remote_disabled" if sample_guard else "requires_explicit_deploy_router_step",
            "remoteExecuted": False,
        })

    # Step 5: onboard (local VIP workspace + isolated guardian_config.json)
    step5_args = argparse.Namespace(
        client_id=cid,
        display_name=args.display_name,
        account_id=args.account_id,
        delivery_id=args.delivery_id,
        generation=args.generation,
        admin_open_ids=args.admin_open_ids,
        app_id_sha256=args.app_id_sha256,
        expected_bot_name=args.expected_bot_name,
        router_ssh=args.router_ssh,
        e1_ssh=args.e1_ssh,
        e1_wg_ip=(args.e1_wg_ip or "").strip(),
        e1_name=args.e1_name,
        e2_ssh=args.e2_ssh,
        e2_wg_ip=(args.e2_wg_ip or "").strip(),
        e2_name=args.e2_name,
        relay_emails=",".join(relay_emails),
        app_emails=",".join(app_emails),
        quota_gb=args.quota_gb,
        bw_mbps=args.bw_mbps,
        wan_if=args.wan_if,
        live_ssid=args.live_ssid,
        daily_ssid=args.daily_ssid,
        live_subnet=args.live_subnet,
        daily_subnet=args.daily_subnet,
        chat_id="",
        chat_id_sha256=chat_sha,
        enterprise_tenant_key=getattr(args, "enterprise_tenant_key", ""),
        claim_code_sha256=getattr(args, "claim_code_sha256", ""),
        claim_expires_at_epoch=getattr(args, "claim_expires_at_epoch", None),
        claim_max_attempts=getattr(args, "claim_max_attempts", 5),
        deploy_revision=getattr(args, "deploy_revision", None),
        request_id=getattr(args, "request_id", ""),
        device_worker_kex_public_key=getattr(args, "device_worker_kex_public_key", ""),
        fnos_worker_kex_public_key=getattr(args, "fnos_worker_kex_public_key", ""),
        worker_socket_path=getattr(args, "worker_socket_path", ""),
        device_id=getattr(args, "device_id", ""),
        worker_key_version=getattr(args, "worker_key_version", None),
        worker_env=getattr(args, "worker_env", ""),
        worker_receiver_id=getattr(args, "worker_receiver_id", ""),
        fnos_worker_private_key_file=getattr(args, "fnos_worker_private_key_file", ""),
        gateway_proof_secret_file=getattr(args, "gateway_proof_secret_file", ""),
        allowed_xr30_ip=getattr(args, "allowed_xr30_ip", ""),
        allow_offline_loopback_test=bool(getattr(args, "allow_offline_loopback_test", False)),
        enable_passive_collector=bool(getattr(args, "enable_passive_collector", False)),
        allow_generation_upgrade=bool(getattr(args, "allow_generation_upgrade", False)),
        allow_scoped_group_auto_claim=bool(getattr(args, "allow_scoped_group_auto_claim", False)),
        sample_guard=sample_guard,
        disabled=args.disabled,
        update_existing=True,
        verify_ssh=False,
        backfill=False,
    )
    if args.json:
        import io
        from contextlib import redirect_stdout
        with redirect_stdout(io.StringIO()):
            cmd_onboard(step5_args)
    else:
        cmd_onboard(step5_args)

    ws_dir = os.path.join(VIP_ROOT, cid)
    expected_rel_files = [
        "AGENTS.md",
        ".opencode/skills/tiktok-live-expert/SKILL.md",
        "opencode.json",
        "vip_diag.py",
        "sanitized_status.json",
        "sanitized_sessions.json",
    ]
    present_files = [rel for rel in expected_rel_files if os.path.isfile(os.path.join(ws_dir, rel))]
    oc_path = os.path.join(ws_dir, "opencode.json")
    oc_raw = open(oc_path, "r", encoding="utf-8").read() if os.path.isfile(oc_path) else ""
    oc_doc = load_json(oc_path, {})
    sandbox_l1_l4_verified, _iso_mode = verify_workspace_opencode_isolation(
        oc_doc, oc_raw, cid, ws_dir, allow_legacy_v1=(not sample_guard)
    )
    st_doc = load_json(os.path.join(ws_dir, "sanitized_status.json"), {})
    steps.append({
        "step": 5,
        "id": "onboard_workspace",
        "status": "completed_local",
        "reason": "workspace_and_isolated_config_ready",
        "remoteExecuted": False,
        "workspaceFiles": present_files,
        "sandboxL1L4Verified": sandbox_l1_l4_verified,
        "archiveDir": os.path.join("archive", cid),
        "archiveDirReady": os.path.isdir(os.path.join(ARCHIVE_ROOT, cid)),
    })

    has_blocked = any(s["status"] == "blocked" for s in steps)
    has_pending = any(s["status"] == "pending" for s in steps)
    overall_status = "local_onboard_completed_with_blocked_steps" if has_blocked else (
        "local_onboard_completed_with_pending_steps" if has_pending else "all_steps_ready"
    )
    cfg_after = load_json(CFG_PATH, {})
    vcfg_after = (cfg_after.get("vip_customers") or {}).get(cid) or {}
    bound_chat_after = (vcfg_after.get("vip_chat_id") or "").strip()
    bound_sha_after = (vcfg_after.get("vip_chat_id_sha256") or "").strip().lower()
    feishu_bind_state = (
        "bound_local_verified"
        if (
            bound_chat_after
            and bound_sha_after
            and hmac.compare_digest(hashlib.sha256(bound_chat_after.encode("utf-8")).hexdigest(), bound_sha_after)
            and vcfg_after.get("group_menu_configured") is True
        )
        else "pending_not_executed"
    )
    receipt = {
        "schemaVersion": 1,
        "entrypoint": "bin/onboard_vip_customer.py",
        "command": "provision-all",
        "clientId": cid,
        "sampleGuardMode": sample_guard,
        "overallStatus": overall_status,
        "executedAtCst": now_cst_str(),
        "steps": steps,
        "workspaceFiles": present_files,
        "sandboxL1L4Verified": sandbox_l1_l4_verified,
        "archiveDir": os.path.join("archive", cid),
        "archiveDirReady": os.path.isdir(os.path.join(ARCHIVE_ROOT, cid)),
        "telemetryStatus": {
            "exit20ColStatus": "enabled" if args.exit_20col_enabled else "unknown_not_enabled",
            "packetLossPct": st_doc.get("packet_loss_pct", "UNKNOWN"),
            "networkHealth": st_doc.get("network_health", "UNKNOWN"),
            "billingAvailable": bool((st_doc.get("quota") or {}).get("billing_available", False)),
        },
        "downstreamGuards": {
            "feishuGroupBindAndMenu": feishu_bind_state,
            "localMenuPort": isolated_menu_port,
            "publicMenuBaseUrl": public_menu_base_url or None,
            "menuPathPrefix": f"/feishu-menu/{cid}/",
            "localMenuServiceStarted": False,
            "remoteActionsExecuted": False,
            "externalAiExecuted": False,
        },
    }
    save_json_atomic(os.path.join(BASE_DIR, "state", f"provision_all_{cid}.json"), receipt, mode=0o600)
    if args.json:
        print(json.dumps(receipt, ensure_ascii=False))
    else:
        print(f"✅ Composite 1->5 completed locally for '{cid}' (overall={overall_status}, remote_executed=False)")


FNOS_DEPLOY_UNIT_KIND = "xr30_fnos_tenant_deploy_unit_v1"
FNOS_APPROVED_ORDERS_KIND = "xr30_fnos_approved_route_orders_v1"
FNOS_APPROVED_DEPLOY_UNITS_KIND = "xr30_fnos_approved_deploy_units_v1"
FNOS_REMOTE_DEPLOY_PUSH_KIND = "xr30_fnos_deploy_unit_remote_push_v1"
FNOS_SIGNED_DEPLOY_PUSH_KIND = "xr30_fnos_deploy_unit_signed_push_v1"
FNOS_DEPLOY_TRUST_KEYS_KIND = "xr30_fnos_deploy_trust_keys_v1"
FNOS_DEPLOY_LEDGER_KIND = "xr30_fnos_deploy_ledger_v1"
FNOS_SIGNED_DEPLOY_ACTION = "install_or_update_tenant_unit"
FNOS_REMOTE_DEPLOY_RECEIPT_KIND = "xr30_fnos_deploy_unit_remote_receipt_v1"
FNOS_INSTALLED_RECEIPT_KIND = "xr30_fnos_installed_tenant_unit_v1"
FNOS_MAX_UNIT_BYTES = 64 * 1024
FNOS_MAX_REMOTE_DEPLOY_STDIN_BYTES = 96 * 1024
FNOS_FORBIDDEN_PORTS = (18799, 28460)
FNOS_SAFE_DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{1,95}$")
FNOS_SAFE_KEY_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$")
FNOS_SAFE_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{3,95}$")
FNOS_SAFE_TENANT_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$")
FNOS_SIG_CLOCK_SKEW_SEC = 60
FNOS_SIGNED_PUSH_REQUIRED_KEYS = frozenset({
    "schema_version",
    "kind",
    "signature_envelope",
    "unit_raw_utf8",
})
FNOS_SIG_ENVELOPE_REQUIRED_KEYS = frozenset({
    "key_id",
    "env",
    "receiver_id",
    "action",
    "account_id",
    "delivery_id",
    "generation",
    "configuration_version",
    "revision",
    "request_id",
    "client_id",
    "device_id",
    "device_commitment",
    "app_id_sha256",
    "chat_id_sha256",
    "isolated_menu_port",
    "unit_file_sha256",
    "unit_content_sha256",
    "issued_at",
    "expires_at",
    "signature_b64",
})
FNOS_REMOTE_DEPLOY_REQUIRED_KEYS = frozenset({
    "schema_version",
    "kind",
    "client_id",
    "account_id",
    "delivery_id",
    "generation",
    "device_id",
    "device_binding_commitment",
    "loopback_port",
    "public_menu_base_url",
    "chat_id_sha256",
    "app_id_sha256",
    "unit_raw_utf8",
})
FNOS_FORBIDDEN_ROOT_PREFIXES = (
    "/opt/offline-path-1",
    "/etc",
    "/usr",
    "/bin",
    "/sbin",
    "/System",
    "/Library",
)
FNOS_FORBIDDEN_UNIT_KEYS = frozenset({
    "app_id",
    "app_secret",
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
FNOS_FORBIDDEN_UNIT_TEXT_RE = re.compile(
    r"(?:oc_[A-Za-z0-9_-]{8,}|cli_[A-Za-z0-9]{10,}|tskey-[A-Za-z0-9_-]+|sk-[A-Za-z0-9_-]{16,}|Bearer\s+[A-Za-z0-9._-]{16,}|BEGIN [A-Z ]*PRIVATE KEY)"
)
FNOS_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
FNOS_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


class _FnosUnitError(RuntimeError):
    def __init__(self, status, reason):
        super().__init__(f"{status}:{reason}")
        self.status = status
        self.reason = reason


def _fnos_no_dup_pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise _FnosUnitError("conflict_invalid_unit", "duplicate_json_key")
        out[k] = v
    return out


def _fnos_scan_forbidden_secrets(obj, path="root"):
    if isinstance(obj, str):
        if FNOS_FORBIDDEN_UNIT_TEXT_RE.search(obj):
            return f"secret_pattern_at:{path}"
        return None
    if isinstance(obj, list):
        for idx, item in enumerate(obj):
            hit = _fnos_scan_forbidden_secrets(item, f"{path}[{idx}]")
            if hit:
                return hit
        return None
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).strip().lower()
            if kl in FNOS_FORBIDDEN_UNIT_KEYS:
                return f"forbidden_key:{kl}"
            hit = _fnos_scan_forbidden_secrets(v, f"{path}.{k}")
            if hit:
                return hit
    return None


def _fnos_check_not_forbidden_path(path_real, label):
    for pref in FNOS_FORBIDDEN_ROOT_PREFIXES:
        if path_real == pref or path_real.startswith(pref + "/"):
            raise _FnosUnitError("conflict_untrusted_path", f"{label}_forbidden_prefix")
    if "/vip-workspaces/" in (path_real + "/"):
        raise _FnosUnitError("conflict_untrusted_path", f"{label}_inside_vip_workspaces")


def _fnos_validate_dir(raw_path, label, require_0700=True, allow_missing=False):
    s = str(raw_path or "").strip()
    if not s or "\x00" in s or not os.path.isabs(s) or ".." in s.split("/"):
        raise _FnosUnitError("conflict_untrusted_path", f"{label}_path_invalid")
    norm = os.path.normpath(s)
    if not os.path.lexists(norm):
        if allow_missing:
            _fnos_check_not_forbidden_path(norm, label)
            return None
        raise _FnosUnitError("conflict_untrusted_path", f"{label}_missing")
    st = os.lstat(norm)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise _FnosUnitError("conflict_untrusted_path", f"{label}_symlink_or_not_dir")
    if st.st_uid != os.getuid():
        raise _FnosUnitError("conflict_untrusted_path", f"{label}_owner_mismatch")
    if require_0700 and (st.st_mode & 0o777) != 0o700:
        raise _FnosUnitError("conflict_untrusted_path", f"{label}_mode_must_be_0700")
    real_p = os.path.realpath(norm)
    _fnos_check_not_forbidden_path(real_p, label)
    return real_p


def _fnos_read_strict_0600_json(raw_path, label, missing_status="conflict_untrusted_path", max_bytes=FNOS_MAX_UNIT_BYTES):
    s = str(raw_path or "").strip()
    if not s or "\x00" in s or not os.path.isabs(s) or ".." in s.split("/"):
        raise _FnosUnitError("conflict_untrusted_path", f"{label}_path_invalid")
    norm = os.path.normpath(s)
    parent = os.path.dirname(norm)
    _fnos_validate_dir(parent, f"{label}_parent", require_0700=True, allow_missing=False)
    if not os.path.lexists(norm):
        raise _FnosUnitError(missing_status, f"{label}_missing")
    st = os.lstat(norm)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise _FnosUnitError("conflict_untrusted_path", f"{label}_symlink_or_not_file")
    real_p = os.path.realpath(norm)
    _fnos_check_not_forbidden_path(real_p, label)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(real_p, flags)
    try:
        fst = os.fstat(fd)
        if (
            not stat.S_ISREG(fst.st_mode)
            or fst.st_uid != os.getuid()
            or fst.st_nlink != 1
            or (fst.st_mode & 0o777) != 0o600
            or fst.st_size <= 0
            or fst.st_size > max_bytes
        ):
            raise _FnosUnitError("conflict_untrusted_path", f"{label}_mode_owner_or_size_untrusted")
        raw = os.read(fd, max_bytes + 1)
        if not raw or len(raw) > max_bytes:
            raise _FnosUnitError("conflict_untrusted_path", f"{label}_oversized")
    finally:
        os.close(fd)
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_fnos_no_dup_pairs)
    except _FnosUnitError:
        raise
    except Exception:
        raise _FnosUnitError("conflict_invalid_unit", f"{label}_json_invalid")
    if not isinstance(doc, dict):
        raise _FnosUnitError("conflict_invalid_unit", f"{label}_must_be_object")
    return doc, raw, hashlib.sha256(raw).hexdigest(), real_p


def _fnos_read_regular_json_same_uid(path, max_bytes=FNOS_MAX_UNIT_BYTES):
    if not os.path.lexists(path):
        return None
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_size > max_bytes:
        raise _FnosUnitError("conflict_existing_workspace_untrusted", f"untrusted_file:{os.path.basename(path)}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        raw = os.read(fd, max_bytes + 1)
    finally:
        os.close(fd)
    if len(raw) > max_bytes:
        raise _FnosUnitError("conflict_existing_workspace_untrusted", "file_oversized")
    obj = json.loads(raw.decode("utf-8"))
    return obj if isinstance(obj, dict) else None


def _fnos_check_protected_cred_file_present(path):
    """Existence & permission check ONLY — NEVER opens or reads credential file contents!"""
    if not os.path.lexists(path):
        return False
    try:
        st = os.lstat(path)
        return (
            not stat.S_ISLNK(st.st_mode)
            and stat.S_ISREG(st.st_mode)
            and st.st_uid == os.getuid()
            and st.st_nlink == 1
            and (st.st_mode & 0o777) == 0o600
            and st.st_size > 0
        )
    except OSError:
        return False


def _fnos_verify_installed_workspace(
    tenant_home,
    cid,
    account_id,
    delivery_id,
    generation,
    port,
    pub_url,
    chat_sha,
    app_sha,
    admin_ids,
    claim_code_sha="",
):
    cfg_path = os.path.join(tenant_home, "config", "guardian_config.json")
    ws_dir = os.path.join(tenant_home, "vip-workspaces", cid)
    expected_rel_files = (
        "AGENTS.md",
        ".opencode/skills/tiktok-live-expert/SKILL.md",
        "opencode.json",
        "vip_diag.py",
        "sanitized_status.json",
        "sanitized_sessions.json",
    )
    if not os.path.isfile(cfg_path) or os.path.islink(cfg_path) or not os.path.isdir(ws_dir) or os.path.islink(ws_dir):
        return False, "workspace_or_config_missing", {}
    cfg_doc = _fnos_read_regular_json_same_uid(cfg_path, max_bytes=128 * 1024)
    if not cfg_doc or cfg_doc.get("sample_guard_mode") is not True:
        return False, "config_missing_sample_guard", {}
    fapp = cfg_doc.get("feishu_app") if isinstance(cfg_doc.get("feishu_app"), dict) else {}
    if fapp.get("app_id") or fapp.get("app_secret"):
        return False, "config_contains_plaintext_creds", {}
    vips = cfg_doc.get("vip_customers") if isinstance(cfg_doc.get("vip_customers"), dict) else {}
    enabled_vips = [(k, v) for k, v in vips.items() if isinstance(v, dict) and v.get("enabled", True)]
    if len(enabled_vips) != 1 or enabled_vips[0][0] != cid:
        return False, "config_single_tenant_mismatch", {}
    vcfg = enabled_vips[0][1]
    os_obj = vcfg.get("order_scope") if isinstance(vcfg.get("order_scope"), dict) else {}
    disk_app_sha = str(fapp.get("app_id_sha256") or "").strip().lower()
    disk_t_app_sha = str(vcfg.get("authorized_app_id_sha256") or "").strip().lower()
    disk_chat_sha = str(vcfg.get("vip_chat_id_sha256") or "").strip().lower()
    disk_pub = str(fapp.get("public_menu_base_url") or "").strip().rstrip("/").lower()
    disk_admins = [str(x).strip() for x in (vcfg.get("authorized_admin_open_ids") or []) if str(x).strip()]
    disk_claim = vcfg.get("group_claim") if isinstance(vcfg.get("group_claim"), dict) else {}
    disk_claim_sha = str(disk_claim.get("claim_code_sha256") or "").strip().lower()
    disk_claim_state = str(vcfg.get("group_claim_state") or "").strip()

    chat_or_claim_ok = False
    if chat_sha:
        chat_or_claim_ok = bool(FNOS_HEX64_RE.fullmatch(disk_chat_sha) and hmac.compare_digest(disk_chat_sha, chat_sha))
    elif claim_code_sha:
        if disk_claim_state == "active_bound" and FNOS_HEX64_RE.fullmatch(disk_chat_sha):
            chat_or_claim_ok = True
        else:
            chat_or_claim_ok = bool(
                disk_claim_state == "awaiting_group_claim"
                and vcfg.get("emitter_armed") is False
                and not str(vcfg.get("vip_chat_id") or "").strip()
                and FNOS_HEX64_RE.fullmatch(disk_claim_sha)
                and hmac.compare_digest(disk_claim_sha, claim_code_sha)
            )
    if (
        os_obj.get("account_id") != account_id
        or str(os_obj.get("delivery_id") or "").strip().lower() != delivery_id
        or os_obj.get("generation") != generation
        or not (FNOS_HEX64_RE.fullmatch(disk_app_sha) and hmac.compare_digest(disk_app_sha, app_sha))
        or not (FNOS_HEX64_RE.fullmatch(disk_t_app_sha) and hmac.compare_digest(disk_t_app_sha, app_sha))
        or not chat_or_claim_ok
        or set(disk_admins) != set(admin_ids)
        or str(fapp.get("local_menu_host") or "127.0.0.1").strip() != "127.0.0.1"
        or fapp.get("local_menu_port") != port
        or (pub_url and disk_pub != pub_url)
        or vcfg.get("allow_remote_ssh") is not False
        or vcfg.get("allow_remote_writes") is not False
        or vcfg.get("allow_active_probes") is not False
        or vcfg.get("allow_external_ai") is not False
    ):
        return False, "config_scope_or_guards_mismatch", {}
    for rel in expected_rel_files:
        fp = os.path.join(ws_dir, rel)
        if os.path.islink(fp) or not os.path.isfile(fp):
            return False, f"workspace_file_missing:{rel}", {}
    oc_path = os.path.join(ws_dir, "opencode.json")
    oc_raw = open(oc_path, "r", encoding="utf-8").read()
    oc_doc = json.loads(oc_raw)
    iso_ok, _iso_mode = verify_workspace_opencode_isolation(oc_doc, oc_raw, cid, ws_dir, allow_legacy_v1=False)
    if not iso_ok:
        return False, "opencode_v2_sandbox_isolation_unverified", {}
    disk_chat_id = str(vcfg.get("vip_chat_id") or "").strip()
    bound_by = str(vcfg.get("bound_by_admin_open_id") or "").strip()
    eff_expected_chat_sha = chat_sha or disk_chat_sha
    group_bound = bool(
        disk_chat_id
        and eff_expected_chat_sha
        and FNOS_HEX64_RE.fullmatch(eff_expected_chat_sha)
        and bound_by
        and bound_by in set(admin_ids)
        and hmac.compare_digest(hashlib.sha256(disk_chat_id.encode("utf-8")).hexdigest(), eff_expected_chat_sha)
    )
    return True, "ok", {
        "group_bound": group_bound,
        "group_claim_state": "active_bound" if group_bound else (disk_claim_state or "awaiting_group_claim"),
        "group_menu_configured": bool(vcfg.get("group_menu_configured") is True),
        "workspace_file_count": len(expected_rel_files),
    }


def _emit_fnos_install_receipt(ok, status, extra=None, as_json=True):
    out = {
        "schema_version": 1,
        "kind": FNOS_INSTALLED_RECEIPT_KIND,
        "ok": bool(ok),
        "status": str(status),
        "ws_service_started": False,
        "feishu_auth_or_service_ready": False,
        "legacy_fsx_touched": False,
    }
    if isinstance(extra, dict):
        out.update(extra)
    if as_json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        print(f"[install-fnos-unit] status={out['status']} client_id={out.get('client_id') or '-'} ok={out['ok']}")
    sys.exit(0 if ok else 2)


def _fsync_parent_dir(file_path):
    try:
        dfd = os.open(os.path.dirname(os.path.abspath(file_path)), os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass


def _parse_iso_epoch(raw_iso):
    s = str(raw_iso or "").strip()
    if not s:
        return None
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.datetime.fromisoformat(s)
        if dt.tzinfo is None:
            return None
        return dt.timestamp()
    except Exception:
        return None


def _fnos_write_0600_text_atomic(target_path, text_val):
    parent = os.path.dirname(os.path.normpath(target_path))
    tmp_p = os.path.join(parent, f".tmp_{os.path.basename(target_path)}_{os.getpid()}_{uuid.uuid4().hex[:8]}")
    fd = os.open(tmp_p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.fchmod(fd, 0o600)
        raw = text_val.encode("utf-8")
        written = 0
        while written < len(raw):
            n = os.write(fd, raw[written:])
            if n <= 0:
                raise OSError("short_write")
            written += n
        os.fsync(fd)
    except Exception:
        try:
            os.close(fd)
        except Exception:
            pass
        try:
            os.unlink(tmp_p)
        except Exception:
            pass
        raise
    os.close(fd)
    os.replace(tmp_p, target_path)
    os.chmod(target_path, 0o600)
    _fsync_parent_dir(target_path)


def _ensure_tenant_fnos_worker_secrets(tenant_creds_dir, cid):
    """
    Ensures per-tenant 0600 fnOS X25519 worker private key (`fnos_worker_x25519.key`) and
    per-tenant 0600 `gateway_proof.secret` exist in `tenant_creds_dir` (never inside vip-workspaces).
    Never overwrites an existing valid private key. Returns (priv_path, fnos_pub_b64, gw_secret_path).
    """
    crypto_mod = _load_worker_crypto_mod()
    priv_path = os.path.join(tenant_creds_dir, "fnos_worker_x25519.key")
    gw_secret_path = os.path.join(tenant_creds_dir, "gateway_proof.secret")
    if os.path.islink(priv_path) or os.path.islink(gw_secret_path):
        raise _FnosUnitError("conflict_untrusted_path", "tenant_worker_secret_symlink_forbidden")
    if os.path.exists(priv_path):
        raw_priv = crypto_mod.read_strict_0600_key_file(priv_path, min_bytes=32, max_bytes=256, label="fnos_worker_priv")
        priv_in = raw_priv if len(raw_priv) == 32 else raw_priv.decode("ascii")
        pub_32 = crypto_mod.x25519_public_from_private(priv_in)
        fnos_pub_b64 = crypto_mod.encode_x25519_b64(pub_32)
    else:
        priv_32, pub_32 = crypto_mod.x25519_generate_keypair()
        fnos_pub_b64 = crypto_mod.encode_x25519_b64(pub_32)
        _fnos_write_0600_text_atomic(priv_path, crypto_mod.encode_x25519_b64(priv_32) + "\n")
    if os.path.exists(gw_secret_path):
        crypto_mod.read_strict_0600_key_file(gw_secret_path, min_bytes=32, max_bytes=4096, label="gateway_proof_secret")
    else:
        _fnos_write_0600_text_atomic(gw_secret_path, os.urandom(32).hex() + "\n")
    return priv_path, fnos_pub_b64, gw_secret_path


def _upsert_worker_gateway_route(
    worker_routes_file,
    worker_dispatcher_script,
    env_name,
    receiver_id,
    cid,
    device_id,
    account_id,
    delivery_id,
    generation,
    key_version,
    allowed_xr30_ip,
    gw_secret_path,
    worker_socket_path,
    allow_offline_loopback_test=False,
    allow_isolated_nonprod_tailscale_port=0,
):
    """
    Validates candidate xr30_worker_gateway_routes_v1 via `xr30_worker_dispatcher.py --validate-only`
    BEFORE atomic os.replace; preserves all existing tenants (incl. legacy xr30-fsx) untouched.
    """
    if "\x00" in worker_routes_file or not os.path.isabs(worker_routes_file) or ".." in worker_routes_file.split("/"):
        raise _FnosUnitError("conflict_untrusted_path", "worker_routes_file_path_invalid")
    if not worker_dispatcher_script or not os.path.isabs(worker_dispatcher_script) or os.path.islink(worker_dispatcher_script) or not os.path.isfile(worker_dispatcher_script):
        raise _FnosUnitError("conflict_worker_route_register_missing_inputs", "worker_dispatcher_script_missing")
    iso_port = int(allow_isolated_nonprod_tailscale_port or 0)
    if iso_port > 0:
        if str(env_name or "").strip().lower() in ("prod", "production"):
            raise _FnosUnitError("conflict_worker_route_invalid", "isolated_tailscale_port_forbidden_in_prod")
        if not (1024 <= iso_port <= 65535) or iso_port in (18799, 28460, 28461, 28462):
            raise _FnosUnitError("conflict_worker_route_invalid", "isolated_tailscale_port_invalid")
    norm_wr = os.path.normpath(worker_routes_file)
    wr_parent = _fnos_validate_dir(os.path.dirname(norm_wr), "worker_routes_parent", require_0700=True, allow_missing=False)
    wr_real = os.path.join(wr_parent, os.path.basename(norm_wr))
    _fnos_check_not_forbidden_path(wr_real, "worker_routes_file")
    if os.path.islink(wr_real):
        raise _FnosUnitError("conflict_untrusted_path", "worker_routes_symlink_forbidden")

    lock_p = os.path.join(wr_parent, ".worker_routes.lock")
    if os.path.islink(lock_p):
        raise _FnosUnitError("conflict_untrusted_path", "worker_routes_lock_symlink")
    lfd = os.open(lock_p, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    cand_p = ""
    try:
        fcntl.flock(lfd, fcntl.LOCK_EX)
        if os.path.exists(wr_real):
            cur_doc, _, _, _ = _fnos_read_strict_0600_json(wr_real, "worker_routes_file", max_bytes=128 * 1024)
            routes_map = dict(cur_doc.get("routes") or {})
            listen_ip = str(cur_doc.get("listen_ip") or ("127.0.0.1" if allow_offline_loopback_test else ""))
            listen_port = cur_doc.get("listen_port", 0 if allow_offline_loopback_test else (iso_port or 28462))
            eff_env = str(cur_doc.get("env") or env_name or "local").strip()
            eff_recv = str(cur_doc.get("receiver_id") or receiver_id or "fnos-local").strip()
            if iso_port > 0 and (eff_env.lower() in ("prod", "production") or listen_port != iso_port):
                raise _FnosUnitError("conflict_worker_route_invalid", "isolated_tailscale_port_mismatch")
        else:
            if not allow_offline_loopback_test:
                raise _FnosUnitError("conflict_worker_route_register_missing_inputs", "worker_routes_file_missing_in_prod")
            routes_map = {}
            listen_ip = "127.0.0.1"
            listen_port = 0
            eff_env = str(env_name or "local").strip()
            eff_recv = str(receiver_id or "fnos-local").strip()

        eff_allowed_ip = str(allowed_xr30_ip or ("127.0.0.1" if allow_offline_loopback_test else "")).strip()
        routes_map[cid] = {
            "client_id": cid,
            "enabled": bool(eff_allowed_ip),
            "device_id": str(device_id).strip().lower(),
            "order_scope": {
                "account_id": int(account_id),
                "delivery_id": str(delivery_id).strip().lower(),
                "generation": int(generation),
            },
            "auth_mode": "x25519_hkdf_v2_1",
            "key_version": int(key_version),
            "allowed_xr30_ip": eff_allowed_ip,
            "gateway_proof_secret_file": gw_secret_path,
            "backend_type": "unix_socket",
            "backend_unix_socket": worker_socket_path,
        }
        next_doc = {
            "schema_version": 1,
            "kind": "xr30_worker_gateway_routes_v1",
            "env": eff_env,
            "receiver_id": eff_recv,
            "listen_ip": listen_ip,
            "listen_port": listen_port,
            "routes": {k: routes_map[k] for k in sorted(routes_map.keys())},
        }
        cand_p = os.path.join(wr_parent, f".cand_worker_routes_{os.getpid()}_{uuid.uuid4().hex[:8]}.json")
        _fnos_write_0600_text_atomic(cand_p, json.dumps(next_doc, ensure_ascii=False, indent=2) + "\n")
        val_argv = [
            sys.executable, "-I", "-B", os.path.realpath(worker_dispatcher_script),
            "--routes-file", cand_p,
            "--validate-only",
        ]
        if allow_offline_loopback_test:
            val_argv.append("--allow-offline-loopback-test")
        elif iso_port > 0:
            val_argv.extend(["--allow-isolated-nonprod-tailscale-port", str(iso_port)])
        pr_v = subprocess.run(
            val_argv,
            env={"PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8"},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=15,
        )
        if pr_v.returncode != 0:
            raise _FnosUnitError("conflict_worker_route_validation_failed", (pr_v.stderr or pr_v.stdout or f"rc={pr_v.returncode}").strip()[:160])
        os.replace(cand_p, wr_real)
        cand_p = ""
        os.chmod(wr_real, 0o600)
        _fsync_parent_dir(wr_real)
        return True
    finally:
        if cand_p and os.path.lexists(cand_p) and not os.path.islink(cand_p):
            try:
                os.unlink(cand_p)
            except Exception:
                pass
        try:
            fcntl.flock(lfd, fcntl.LOCK_UN)
        except Exception:
            pass
        os.close(lfd)


def _run_install_fnos_unit(args, verified_signed_auth=None, emit_and_exit=True):
    """
    Core installer for one secret-free per-tenant deploy unit (`xr30_fnos_tenant_deploy_unit_v1`).
    - When `verified_signed_auth` is None (direct CLI `install-fnos-unit`), requires `--approved-orders-file`.
    - When `verified_signed_auth` is supplied in-process by `cmd_receive_deploy_unit` after Ed25519
      signature + dual-digest + persistent ledger verification, skips manual per-order approval while
      enforcing all legacy/sibling isolation, unbound/bound state protection, workspace readback, and
      validated atomic route registration.
    """
    as_json = bool(getattr(args, "json", False))

    def _finish(ok, status, extra=None):
        if emit_and_exit:
            return _emit_fnos_install_receipt(ok, status, extra, as_json=as_json)
        out = {
            "schema_version": 1,
            "kind": FNOS_INSTALLED_RECEIPT_KIND,
            "ok": bool(ok),
            "status": str(status),
            "ws_service_started": False,
            "feishu_auth_or_service_ready": False,
            "legacy_fsx_touched": False,
        }
        if isinstance(extra, dict):
            out.update(extra)
        return ok, status, out

    try:
        tenants_root = _fnos_validate_dir(args.tenants_root, "tenants_root", require_0700=True, allow_missing=False)
        creds_root = _fnos_validate_dir(args.creds_root, "creds_root", require_0700=True, allow_missing=False)
        if (
            creds_root == tenants_root
            or creds_root.startswith(tenants_root + os.sep)
            or tenants_root.startswith(creds_root + os.sep)
        ):
            raise _FnosUnitError("conflict_untrusted_path", "creds_root_must_be_separate_from_tenants_root")
        legacy_root = (
            _fnos_validate_dir(args.legacy_root, "legacy_root", require_0700=False, allow_missing=True)
            if str(args.legacy_root or "").strip()
            else None
        )
        if legacy_root and (
            legacy_root == tenants_root
            or legacy_root == creds_root
            or legacy_root.startswith(tenants_root + os.sep)
            or tenants_root.startswith(legacy_root + os.sep)
            or legacy_root.startswith(creds_root + os.sep)
            or creds_root.startswith(legacy_root + os.sep)
        ):
            raise _FnosUnitError("conflict_readonly_legacy_tenant_protected", "legacy_root_overlaps_managed_roots")

        unit_doc, _unit_raw, unit_file_sha, _unit_real = _fnos_read_strict_0600_json(
            args.deploy_unit_file, "deploy_unit_file"
        )
        exp_unit_sha = str(getattr(args, "expected_unit_sha256", "") or "").strip().lower()
        if not exp_unit_sha or not FNOS_HEX64_RE.fullmatch(exp_unit_sha):
            raise _FnosUnitError("conflict_expected_unit_sha256_required", "expected_unit_sha256_required_from_auth_readback")
        if not hmac.compare_digest(unit_file_sha, exp_unit_sha):
            raise _FnosUnitError("conflict_unit_sha256_mismatch", "deploy_unit_file_sha256_mismatch")

        secret_hit = _fnos_scan_forbidden_secrets(unit_doc)
        if secret_hit:
            raise _FnosUnitError("conflict_unit_contains_secret", secret_hit)

        guards = unit_doc.get("guards") if isinstance(unit_doc.get("guards"), dict) else {}
        if (
            unit_doc.get("schema_version") != 1
            or unit_doc.get("kind") != FNOS_DEPLOY_UNIT_KIND
            or unit_doc.get("binding_mode") != "managed_local_new"
            or guards.get("sample_guard_mode") is not True
            or guards.get("contains_secrets") is not False
            or guards.get("self_authorizing_forbidden") is not True
            or guards.get("route_key_cannot_install") is not True
            or guards.get("feishu_group_bind_or_menu_active") is not False
            or guards.get("ws_service_started") is not False
        ):
            raise _FnosUnitError("conflict_invalid_unit", "unit_schema_or_guards_invalid")

        unit_content_sha = str(unit_doc.get("unit_content_sha256") or "").strip().lower()
        if not FNOS_HEX64_RE.fullmatch(unit_content_sha):
            raise _FnosUnitError("conflict_invalid_unit", "unit_content_sha256_missing")
        core_copy = {k: v for k, v in unit_doc.items() if k not in ("unit_content_sha256", "generated_at_cst")}
        recomputed_content_sha = hashlib.sha256(
            json.dumps(core_copy, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        if not hmac.compare_digest(unit_content_sha, recomputed_content_sha):
            raise _FnosUnitError("conflict_invalid_unit", "unit_content_sha256_mismatch")

        cid = str(unit_doc.get("client_id") or "").strip().lower()
        if not CID_RE.fullmatch(cid):
            raise _FnosUnitError("conflict_invalid_unit", "client_id_invalid")
        if cid == "xr30-fsx":
            raise _FnosUnitError("conflict_readonly_legacy_tenant_protected", "cannot_install_over_legacy_xr30_fsx")

        os_obj = unit_doc.get("order_scope") if isinstance(unit_doc.get("order_scope"), dict) else {}
        spec = unit_doc.get("onboard_spec") if isinstance(unit_doc.get("onboard_spec"), dict) else {}
        account_id = os_obj.get("account_id")
        delivery_id = str(os_obj.get("delivery_id") or "").strip().lower()
        generation = os_obj.get("generation")
        revision = os_obj.get("revision", 1)
        if isinstance(revision, bool) or not isinstance(revision, int) or revision < 1:
            raise _FnosUnitError("conflict_invalid_unit", "revision_invalid")
        request_id_val = str(os_obj.get("request_id") or "").strip()
        raw_unit_dev_id = str(os_obj.get("device_id") or "").strip()
        unit_device_id = raw_unit_dev_id if FNOS_SAFE_DEVICE_ID_RE.fullmatch(raw_unit_dev_id) else ""
        raw_unit_dev_commit = str(os_obj.get("device_binding_commitment") or "").strip().lower()
        unit_device_commitment = raw_unit_dev_commit if FNOS_HEX64_RE.fullmatch(raw_unit_dev_commit) else ""
        facts_digest = str(unit_doc.get("facts_digest") or "").strip().lower()
        port = spec.get("isolated_menu_port")
        if (
            isinstance(account_id, bool) or not isinstance(account_id, int) or account_id < 1
            or isinstance(generation, bool) or not isinstance(generation, int) or generation < 1
            or not UUID_RE.fullmatch(delivery_id)
            or not FNOS_HEX64_RE.fullmatch(facts_digest)
            or isinstance(port, bool) or not isinstance(port, int) or not (1024 <= port <= 65535)
            or port in FNOS_FORBIDDEN_PORTS
        ):
            raise _FnosUnitError("conflict_invalid_unit", "order_scope_or_port_invalid")

        e1_wg_ip = str(spec.get("e1_wg_ip") or "").strip()
        e2_wg_ip = str(spec.get("e2_wg_ip") or "").strip()
        if not FNOS_IPV4_RE.fullmatch(e1_wg_ip) or not FNOS_IPV4_RE.fullmatch(e2_wg_ip):
            raise _FnosUnitError("conflict_invalid_unit", "exit_wg_ips_invalid")
        relay_emails = [str(x).strip() for x in (spec.get("relay_emails") or []) if str(x).strip()]
        app_emails = [str(x).strip() for x in (spec.get("app_emails") or []) if str(x).strip()]
        quota_gb = spec.get("quota_gb")
        if isinstance(quota_gb, bool) or not isinstance(quota_gb, (int, float)) or quota_gb < 0 or quota_gb > 100000:
            raise _FnosUnitError("conflict_invalid_unit", "quota_gb_invalid")
        raw_pub = str(spec.get("public_menu_base_url") or "").strip()
        if raw_pub:
            try:
                pub_url = _validate_optional_public_menu_base_url(raw_pub)
            except SystemExit:
                raise _FnosUnitError("conflict_invalid_unit", "public_menu_base_url_invalid")
        else:
            pub_url = ""

        raw_chat_sha = spec.get("chat_id_sha256")
        if raw_chat_sha is None or raw_chat_sha == "":
            chat_sha = ""
        else:
            chat_sha = str(raw_chat_sha).strip().lower()
            if not FNOS_HEX64_RE.fullmatch(chat_sha):
                raise _FnosUnitError("conflict_invalid_unit", "chat_id_sha256_invalid")

        app_sha = str(spec.get("app_id_sha256") or "").strip().lower()
        admin_ids = [str(x).strip() for x in (spec.get("admin_open_ids") or []) if str(x).strip()]
        if any(not OPEN_ID_RE.fullmatch(aid) for aid in admin_ids):
            raise _FnosUnitError("conflict_invalid_unit", "admin_open_ids_invalid")
        expected_bot_name = str(spec.get("expected_bot_name") or "").strip()
        display_name = str(unit_doc.get("display_name") or "").strip() or f"XR30 Sample {account_id}"
        enterprise_tenant_key = str(spec.get("enterprise_tenant_key") or "").strip()
        claim_code_sha = str(spec.get("claim_code_sha256") or "").strip().lower()
        claim_exp_epoch = spec.get("claim_expires_at_epoch")
        claim_max_attempts = spec.get("claim_max_attempts", 5)
        dev_worker_kex_pub = str(spec.get("device_worker_kex_public_key") or "").strip()
        fnos_worker_kex_pub = str(spec.get("fnos_worker_kex_public_key") or "").strip()
        worker_socket_path = str(spec.get("worker_socket_path") or "").strip()
        unit_device_ts_ip = str(spec.get("device_tailscale_ip") or "").strip()
        if unit_device_ts_ip and not FNOS_IPV4_RE.fullmatch(unit_device_ts_ip):
            raise _FnosUnitError("conflict_invalid_unit", "device_tailscale_ip_invalid")

        is_unbound_claim_mode = bool(not chat_sha and FNOS_HEX64_RE.fullmatch(claim_code_sha))
        if claim_code_sha and not FNOS_HEX64_RE.fullmatch(claim_code_sha):
            raise _FnosUnitError("conflict_invalid_unit", "claim_code_sha256_invalid")
        if is_unbound_claim_mode:
            if not FNOS_SAFE_TENANT_KEY_RE.fullmatch(enterprise_tenant_key):
                raise _FnosUnitError("conflict_invalid_unit", "enterprise_tenant_key_required_for_group_claim")
            if isinstance(claim_exp_epoch, bool) or not isinstance(claim_exp_epoch, int) or claim_exp_epoch < 1:
                raise _FnosUnitError("conflict_invalid_unit", "claim_expires_at_epoch_invalid")
            if isinstance(claim_max_attempts, bool) or not isinstance(claim_max_attempts, int) or not (1 <= claim_max_attempts <= 20):
                raise _FnosUnitError("conflict_invalid_unit", "claim_max_attempts_invalid")

        base_meta = {
            "client_id": cid,
            "account_id": account_id,
            "delivery_id": delivery_id,
            "generation": generation,
            "revision": revision,
            "device_id": unit_device_id or None,
            "device_binding_commitment": unit_device_commitment or None,
            "isolated_menu_port": port,
            "unit_file_sha256": unit_file_sha,
            "unit_content_sha256": unit_content_sha,
            "facts_digest": facts_digest,
        }

        missing_binding = []
        if not chat_sha and not is_unbound_claim_mode:
            missing_binding.append("missing_authorized_chat_id_sha256_or_claim_code")
        if not FNOS_HEX64_RE.fullmatch(app_sha):
            missing_binding.append("missing_authorized_app_id_sha256")
        if not admin_ids:
            missing_binding.append("missing_authorized_admin_open_ids")
        if missing_binding:
            return _finish(
                False,
                "pending_missing_tenant_feishu_binding",
                {**base_meta, "pending_items": missing_binding},
            )

        appr_sha = None
        if verified_signed_auth is None:
            # Independent fnOS manual approval check (legacy / emergency path: unit NEVER self-authorizes!)
            appr_doc, _appr_raw, appr_sha, _appr_real = _fnos_read_strict_0600_json(
                args.approved_orders_file,
                "approved_orders_file",
                missing_status="pending_fnos_approval_missing",
            )
            appr_kind = appr_doc.get("kind")
            if (
                appr_doc.get("schema_version") != 1
                or appr_kind not in (FNOS_APPROVED_ORDERS_KIND, FNOS_APPROVED_DEPLOY_UNITS_KIND)
                or not isinstance(appr_doc.get("orders"), dict)
            ):
                raise _FnosUnitError("conflict_fnos_approval_mismatch", "approved_orders_schema_invalid")
            appr = appr_doc["orders"].get(cid)
            if not isinstance(appr, dict):
                return _finish(
                    False,
                    "pending_fnos_approval_missing",
                    {**base_meta, "reason": "tenant_not_in_fnos_approved_orders"},
                )
            if (
                appr.get("account_id") != account_id
                or str(appr.get("delivery_id") or "").strip().lower() != delivery_id
                or appr.get("generation") != generation
                or appr.get("loopback_port") != port
                or not (chat_sha and FNOS_HEX64_RE.fullmatch(str(appr.get("chat_id_sha256") or "").strip().lower()) and hmac.compare_digest(str(appr.get("chat_id_sha256") or "").strip().lower(), chat_sha))
                or not (FNOS_HEX64_RE.fullmatch(str(appr.get("app_id_sha256") or "").strip().lower()) and hmac.compare_digest(str(appr.get("app_id_sha256") or "").strip().lower(), app_sha))
            ):
                raise _FnosUnitError("conflict_fnos_approval_mismatch", "fnos_approved_order_fields_mismatch")
            if appr_kind == FNOS_APPROVED_DEPLOY_UNITS_KIND:
                if not unit_device_id or not unit_device_commitment:
                    return _finish(
                        False,
                        "pending_missing_device_binding",
                        {**base_meta, "reason": "unit_missing_trusted_device_binding"},
                    )
                appr_dev_id = str(appr.get("device_id") or "").strip()
                appr_dev_commit = str(appr.get("device_binding_commitment") or "").strip().lower()
                appr_unit_sha = str(appr.get("expected_unit_sha256") or "").strip().lower()
                if (
                    not FNOS_SAFE_DEVICE_ID_RE.fullmatch(appr_dev_id)
                    or appr_dev_id != unit_device_id
                    or not (FNOS_HEX64_RE.fullmatch(appr_dev_commit) and hmac.compare_digest(appr_dev_commit, unit_device_commitment))
                ):
                    raise _FnosUnitError("conflict_fnos_approval_mismatch", "fnos_approved_device_binding_mismatch")
                if not (
                    FNOS_HEX64_RE.fullmatch(appr_unit_sha)
                    and hmac.compare_digest(appr_unit_sha, exp_unit_sha)
                    and hmac.compare_digest(appr_unit_sha, unit_file_sha)
                ):
                    raise _FnosUnitError("conflict_unit_sha256_mismatch", "fnos_approved_unit_sha256_mismatch")

        # Lock tenants_root for atomic cross-tenant conflict checks & install
        lock_path = os.path.join(tenants_root, ".install_tenant_unit.lock")
        if os.path.islink(lock_path):
            raise _FnosUnitError("conflict_untrusted_path", "install_lock_symlink_forbidden")
        lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)

            # 1) Legacy root read-only collision check (NEVER writes to legacy root!)
            if legacy_root:
                leg_cfg = _fnos_read_regular_json_same_uid(os.path.join(legacy_root, "config", "guardian_config.json"), max_bytes=128 * 1024)
                if isinstance(leg_cfg, dict):
                    leg_fapp = leg_cfg.get("feishu_app") if isinstance(leg_cfg.get("feishu_app"), dict) else {}
                    leg_port = leg_fapp.get("local_menu_port")
                    if leg_port == port:
                        raise _FnosUnitError("conflict_duplicate_port", "port_collides_with_legacy_root")
                    leg_app_sha = str(leg_fapp.get("app_id_sha256") or "").strip().lower()
                    if not leg_app_sha and leg_fapp.get("app_id"):
                        leg_app_sha = hashlib.sha256(str(leg_fapp.get("app_id")).strip().encode("utf-8")).hexdigest()
                    if FNOS_HEX64_RE.fullmatch(leg_app_sha) and hmac.compare_digest(leg_app_sha, app_sha):
                        raise _FnosUnitError("conflict_duplicate_app_sha", "app_collides_with_legacy_root")
                    leg_vips = leg_cfg.get("vip_customers") if isinstance(leg_cfg.get("vip_customers"), dict) else {}
                    for lcid, lv in leg_vips.items():
                        if not isinstance(lv, dict) or not lv.get("enabled", True):
                            continue
                        if str(lcid).strip().lower() == cid:
                            raise _FnosUnitError("conflict_readonly_legacy_tenant_protected", "cid_collides_with_legacy_root")
                        if chat_sha:
                            lcsha = str(lv.get("vip_chat_id_sha256") or "").strip().lower()
                            if not lcsha and lv.get("vip_chat_id"):
                                lcsha = hashlib.sha256(str(lv.get("vip_chat_id")).strip().encode("utf-8")).hexdigest()
                            if FNOS_HEX64_RE.fullmatch(lcsha) and hmac.compare_digest(lcsha, chat_sha):
                                raise _FnosUnitError("conflict_duplicate_chat_sha", f"chat_collides_with_legacy:{lcid}")

            # 2) Sibling tenants & existing same-cid collision/scope guard
            for entry in sorted(os.listdir(tenants_root)):
                if entry.startswith("."):
                    continue
                ep = os.path.join(tenants_root, entry)
                if os.path.islink(ep):
                    if entry == cid:
                        raise _FnosUnitError("conflict_existing_workspace_untrusted", "tenant_home_is_symlink")
                    continue
                if not os.path.isdir(ep):
                    continue
                sib_cfg = _fnos_read_regular_json_same_uid(os.path.join(ep, "config", "guardian_config.json"), max_bytes=128 * 1024)
                if not isinstance(sib_cfg, dict):
                    continue
                sib_fapp = sib_cfg.get("feishu_app") if isinstance(sib_cfg.get("feishu_app"), dict) else {}
                sib_vips = sib_cfg.get("vip_customers") if isinstance(sib_cfg.get("vip_customers"), dict) else {}
                sib_enabled = [(k, v) for k, v in sib_vips.items() if isinstance(v, dict) and v.get("enabled", True)]
                if entry == cid:
                    if len(sib_enabled) > 1 or (len(sib_enabled) == 1 and sib_enabled[0][0] != cid):
                        raise _FnosUnitError("conflict_existing_tenant_different_order", "existing_home_has_other_tenant")
                    if len(sib_enabled) == 1:
                        ex_v = sib_enabled[0][1]
                        ex_os = ex_v.get("order_scope") if isinstance(ex_v.get("order_scope"), dict) else {}
                        ex_gen = ex_os.get("generation")
                        gen_ok = (
                            (isinstance(ex_gen, int) and not isinstance(ex_gen, bool) and generation >= ex_gen)
                            if verified_signed_auth is not None
                            else (ex_gen == generation)
                        )
                        if (
                            ex_os.get("account_id") != account_id
                            or str(ex_os.get("delivery_id") or "").strip().lower() != delivery_id
                            or not gen_ok
                        ):
                            raise _FnosUnitError("conflict_existing_tenant_different_order", "existing_tenant_belongs_to_different_order")
                        ex_app = str(sib_fapp.get("app_id_sha256") or "").strip().lower()
                        if ex_app and (not FNOS_HEX64_RE.fullmatch(ex_app) or not hmac.compare_digest(ex_app, app_sha)):
                            raise _FnosUnitError("conflict_existing_tenant_binding_mismatch", "existing_app_sha_mismatch")
                        ex_chat = str(ex_v.get("vip_chat_id_sha256") or "").strip().lower()
                        ex_bound = bool(ex_v.get("group_claim_state") == "active_bound" or (str(ex_v.get("vip_chat_id") or "").strip() and ex_chat))
                        if ex_bound and is_unbound_claim_mode:
                            raise _FnosUnitError("conflict_cannot_downgrade_active_bound_to_unbound", "existing_tenant_already_active_bound")
                        if chat_sha and ex_chat and (not FNOS_HEX64_RE.fullmatch(ex_chat) or not hmac.compare_digest(ex_chat, chat_sha)):
                            raise _FnosUnitError("conflict_existing_tenant_binding_mismatch", "existing_chat_sha_mismatch")
                else:
                    if sib_fapp.get("local_menu_port") == port:
                        raise _FnosUnitError("conflict_duplicate_port", f"duplicate_port_with:{entry}")
                    sib_app = str(sib_fapp.get("app_id_sha256") or "").strip().lower()
                    if FNOS_HEX64_RE.fullmatch(sib_app) and hmac.compare_digest(sib_app, app_sha):
                        raise _FnosUnitError("conflict_duplicate_app_sha", f"duplicate_app_with:{entry}")
                    if chat_sha:
                        for _sk, sv in sib_enabled:
                            scsha = str(sv.get("vip_chat_id_sha256") or "").strip().lower()
                            if not scsha and sv.get("vip_chat_id"):
                                scsha = hashlib.sha256(str(sv.get("vip_chat_id")).strip().encode("utf-8")).hexdigest()
                            if FNOS_HEX64_RE.fullmatch(scsha) and hmac.compare_digest(scsha, chat_sha):
                                raise _FnosUnitError("conflict_duplicate_chat_sha", f"duplicate_chat_with:{entry}")

            # 3) Optional routes manifest collision check
            routes_file_raw = str(getattr(args, "routes_file", "") or "").strip()
            routes_doc = None
            routes_real = ""
            if routes_file_raw:
                if "\x00" in routes_file_raw or not os.path.isabs(routes_file_raw) or ".." in routes_file_raw.split("/"):
                    raise _FnosUnitError("conflict_untrusted_path", "routes_file_path_invalid")
                if os.path.lexists(routes_file_raw):
                    routes_doc, _, _, routes_real = _fnos_read_strict_0600_json(routes_file_raw, "routes_file", max_bytes=128 * 1024)
                    if routes_doc.get("listen_port") == port:
                        raise _FnosUnitError("conflict_duplicate_port", "route_port_equals_dispatcher_listen_port")
                    r_pub = str(routes_doc.get("public_menu_base_url") or "").strip().rstrip("/").lower()
                    if pub_url and r_pub and r_pub != pub_url:
                        raise _FnosUnitError("conflict_public_menu_base_url_mismatch", "routes_manifest_base_url_mismatch")
                    rmap = routes_doc.get("routes") if isinstance(routes_doc.get("routes"), dict) else {}
                    for rcid, rentry in rmap.items():
                        if not isinstance(rentry, dict):
                            continue
                        if rcid == cid:
                            if rentry.get("binding_mode") == "adopted_existing_readonly":
                                raise _FnosUnitError("conflict_readonly_legacy_tenant_protected", "cannot_overwrite_adopted_route")
                            r_gen = rentry.get("generation")
                            r_gen_ok = (
                                (isinstance(r_gen, int) and not isinstance(r_gen, bool) and generation >= r_gen)
                                if verified_signed_auth is not None
                                else (r_gen == generation)
                            )
                            if (
                                rentry.get("account_id") != account_id
                                or str(rentry.get("delivery_id") or "").strip().lower() != delivery_id
                                or not r_gen_ok
                                or rentry.get("loopback_port") != port
                            ):
                                raise _FnosUnitError("conflict_existing_tenant_different_order", "existing_route_order_or_port_mismatch")
                        elif rentry.get("loopback_port") == port:
                            raise _FnosUnitError("conflict_duplicate_port", f"route_port_occupied_by:{rcid}")
                else:
                    norm_rf = os.path.normpath(routes_file_raw)
                    rf_parent_real = _fnos_validate_dir(os.path.dirname(norm_rf), "routes_file_parent", require_0700=True, allow_missing=False)
                    routes_real = os.path.join(rf_parent_real, os.path.basename(norm_rf))

            # 4) Ensure isolated 0700 tenant_home & separate 0700 tenant_creds_dir + nested-symlink guard
            tenant_home = os.path.join(tenants_root, cid)
            tenant_creds_dir = os.path.join(creds_root, cid)
            for d_mk, d_lbl in ((tenant_home, "tenant_home"), (tenant_creds_dir, "tenant_creds_dir")):
                if not os.path.lexists(d_mk):
                    os.makedirs(d_mk, mode=0o700, exist_ok=True)
                    os.chmod(d_mk, 0o700)
                _fnos_validate_dir(d_mk, d_lbl, require_0700=True, allow_missing=False)
            for sub_rel in ("config", "state", "archive", "vip-workspaces", os.path.join("vip-workspaces", cid)):
                sub_p = os.path.join(tenant_home, sub_rel)
                if os.path.lexists(sub_p):
                    st_sub = os.lstat(sub_p)
                    if stat.S_ISLNK(st_sub.st_mode) or not stat.S_ISDIR(st_sub.st_mode) or st_sub.st_uid != os.getuid():
                        raise _FnosUnitError("conflict_existing_workspace_untrusted", f"nested_subdir_untrusted:{sub_rel}")
                    if os.path.realpath(sub_p) != os.path.join(os.path.realpath(tenant_home), sub_rel):
                        raise _FnosUnitError("conflict_existing_workspace_untrusted", f"nested_subdir_realpath_mismatch:{sub_rel}")

            # 4b) Ensure per-tenant 0600 fnOS X25519 worker private key & gateway proof secret in tenant_creds_dir
            fnos_worker_priv_path, derived_fnos_worker_pub, tenant_gw_secret_path = _ensure_tenant_fnos_worker_secrets(
                tenant_creds_dir, cid
            )
            eff_fnos_worker_kex_pub = fnos_worker_kex_pub or derived_fnos_worker_pub
            raw_wkver = spec.get("worker_key_version", 1)
            eff_worker_kver = int(raw_wkver) if (isinstance(raw_wkver, int) and not isinstance(raw_wkver, bool) and raw_wkver >= 1) else 1
            eff_worker_env = str((verified_signed_auth or {}).get("env") or "local").strip()
            eff_worker_recv = str((verified_signed_auth or {}).get("receiver_id") or "fnos-local").strip()

            # 5) Check idempotent continuation vs native original `provision-all` install
            installed_receipt_path = os.path.join(tenant_home, "state", f"fnos_installed_unit_{cid}.json")
            already_installed = False
            rb_info = {}
            if os.path.lexists(installed_receipt_path):
                prev_rec = _fnos_read_regular_json_same_uid(installed_receipt_path)
                if (
                    isinstance(prev_rec, dict)
                    and prev_rec.get("kind") == FNOS_INSTALLED_RECEIPT_KIND
                    and prev_rec.get("client_id") == cid
                    and prev_rec.get("unit_content_sha256") == unit_content_sha
                    and prev_rec.get("facts_digest") == facts_digest
                ):
                    ok_v, _v_reason, v_info = _fnos_verify_installed_workspace(
                        tenant_home, cid, account_id, delivery_id, generation, port, pub_url, chat_sha, app_sha, admin_ids,
                        claim_code_sha=claim_code_sha,
                    )
                    if ok_v:
                        already_installed = True
                        rb_info = v_info

            if not already_installed:
                this_script = os.path.realpath(os.path.abspath(__file__))
                prov_argv = [
                    sys.executable, "-I", "-B", this_script,
                    "provision-all",
                    "--client-id", cid,
                    "--display-name", display_name,
                    "--account-id", str(account_id),
                    "--delivery-id", delivery_id,
                    "--generation", str(generation),
                    "--deploy-revision", str(revision),
                    "--router-ssh", "xr30-sample-local-placeholder",
                    "--e1-ssh", "e1-sample-local-placeholder",
                    "--e2-ssh", "e2-sample-local-placeholder",
                    "--e1-wg-ip", e1_wg_ip,
                    "--e2-wg-ip", e2_wg_ip,
                    "--relay-emails", ",".join(relay_emails),
                    "--app-emails", ",".join(app_emails),
                    "--quota-gb", str(quota_gb),
                    "--isolated-menu-port", str(port),
                    "--app-id-sha256", app_sha,
                    "--admin-open-ids", ",".join(admin_ids),
                    "--sample-guard",
                    "--enable-passive-collector",
                    "--worker-key-version", str(eff_worker_kver),
                    "--worker-env", eff_worker_env,
                    "--worker-receiver-id", eff_worker_recv,
                    "--fnos-worker-private-key-file", fnos_worker_priv_path,
                    "--gateway-proof-secret-file", tenant_gw_secret_path,
                    "--json",
                ]
                if unit_device_id:
                    prov_argv.extend(["--device-id", unit_device_id])
                eff_allowed_xr30_ip = str(
                    unit_device_ts_ip
                    or getattr(args, "allowed_xr30_ip", "")
                    or ("127.0.0.1" if getattr(args, "allow_offline_loopback_test", False) else "")
                ).strip()
                if eff_allowed_xr30_ip:
                    prov_argv.extend(["--allowed-xr30-ip", eff_allowed_xr30_ip])
                if getattr(args, "allow_offline_loopback_test", False):
                    prov_argv.append("--allow-offline-loopback-test")
                if chat_sha:
                    prov_argv.extend(["--chat-id-sha256", chat_sha])
                if enterprise_tenant_key:
                    prov_argv.extend(["--enterprise-tenant-key", enterprise_tenant_key])
                if is_unbound_claim_mode:
                    prov_argv.extend([
                        "--claim-code-sha256", claim_code_sha,
                        "--claim-expires-at-epoch", str(claim_exp_epoch),
                        "--claim-max-attempts", str(claim_max_attempts),
                    ])
                if request_id_val:
                    prov_argv.extend(["--request-id", request_id_val])
                if dev_worker_kex_pub:
                    prov_argv.extend(["--device-worker-kex-public-key", dev_worker_kex_pub])
                if eff_fnos_worker_kex_pub:
                    prov_argv.extend(["--fnos-worker-kex-public-key", eff_fnos_worker_kex_pub])
                if worker_socket_path:
                    prov_argv.extend(["--worker-socket-path", worker_socket_path])
                if pub_url:
                    prov_argv.extend(["--public-menu-base-url", pub_url])
                if expected_bot_name:
                    prov_argv.extend(["--expected-bot-name", expected_bot_name])
                if spec.get("allow_scoped_group_auto_claim") is True:
                    prov_argv.append("--allow-scoped-group-auto-claim")
                if spec.get("existing_keys_on_device") is True:
                    prov_argv.append("--existing-keys-on-device")
                if spec.get("existing_exit_wg") is True:
                    prov_argv.append("--existing-exit-wg")
                if spec.get("existing_relay_identities") is True:
                    prov_argv.append("--existing-relay-identities")
                if spec.get("existing_router_applied") is True:
                    prov_argv.append("--existing-router-applied")
                if verified_signed_auth is not None:
                    prov_argv.append("--allow-generation-upgrade")

                pr = subprocess.run(
                    prov_argv,
                    env={
                        "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
                        "LANG": "C.UTF-8",
                        "LIVE_GUARDIAN_HOME": tenant_home,
                        "LIVE_GUARDIAN_MENU_PORT": str(port),
                    },
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                if pr.returncode != 0:
                    raise _FnosUnitError("conflict_provision_all_failed", (pr.stderr or pr.stdout or f"rc={pr.returncode}").strip()[:160])

                for sub_d in ("config", "state", "archive", "vip-workspaces"):
                    sp = os.path.join(tenant_home, sub_d)
                    if os.path.isdir(sp) and not os.path.islink(sp):
                        os.chmod(sp, 0o700)
                os.chmod(os.path.join(tenant_home, "config", "guardian_config.json"), 0o600)

                ok_v, v_reason, rb_info = _fnos_verify_installed_workspace(
                    tenant_home, cid, account_id, delivery_id, generation, port, pub_url, chat_sha, app_sha, admin_ids,
                    claim_code_sha=claim_code_sha,
                )
                if not ok_v:
                    raise _FnosUnitError("conflict_post_install_readback_failed", v_reason)

                save_json_atomic(
                    installed_receipt_path,
                    {
                        "schema_version": 1,
                        "kind": FNOS_INSTALLED_RECEIPT_KIND,
                        "client_id": cid,
                        "account_id": account_id,
                        "delivery_id": delivery_id,
                        "generation": generation,
                        "revision": revision,
                        "request_id": request_id_val or None,
                        "device_id": unit_device_id or None,
                        "device_binding_commitment": unit_device_commitment or None,
                        "isolated_menu_port": port,
                        "public_menu_base_url": pub_url or None,
                        "group_claim_state": rb_info.get("group_claim_state"),
                        "unit_file_sha256": unit_file_sha,
                        "unit_content_sha256": unit_content_sha,
                        "facts_digest": facts_digest,
                        "auth_mode": "ed25519_signed" if verified_signed_auth is not None else "manual_preapproved",
                        "signed_key_id": (verified_signed_auth or {}).get("key_id"),
                        "approved_orders_sha256": appr_sha,
                        "installed_at_cst": now_cst_str(),
                    },
                    mode=0o600,
                )

            # 6) Optional shared 8443 route registration (candidate validated via --validate-only before atomic replace!)
            route_registered = False
            existing_route_entry = (routes_doc.get("routes") or {}).get(cid) if (routes_doc and isinstance(routes_doc.get("routes"), dict)) else None
            if isinstance(existing_route_entry, dict) and existing_route_entry.get("generation") == generation:
                route_registered = True
            if getattr(args, "register_shared_route", False) and not route_registered and pub_url:
                if not routes_real:
                    raise _FnosUnitError("conflict_route_register_missing_inputs", "requires_routes_file_and_public_menu_base_url")
                disp_raw = str(getattr(args, "dispatcher_script", "") or "").strip()
                if not disp_raw or not os.path.isabs(disp_raw) or os.path.islink(disp_raw) or not os.path.isfile(disp_raw):
                    raise _FnosUnitError("conflict_route_register_missing_inputs", "dispatcher_script_missing_or_invalid")
                disp_real = os.path.realpath(disp_raw)
                pr_r = subprocess.run(
                    [
                        sys.executable, "-I", "-B", disp_real,
                        "--routes-file", routes_real,
                        "seed-route",
                        "--client-id", cid,
                        "--loopback-port", str(port),
                        "--public-menu-base-url", pub_url,
                        "--binding-mode", "managed_local_new",
                        "--account-id", str(account_id),
                        "--delivery-id", delivery_id,
                        "--generation", str(generation),
                    ],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                if pr_r.returncode != 0:
                    raise _FnosUnitError("conflict_route_register_failed", (pr_r.stderr or pr_r.stdout or f"rc={pr_r.returncode}").strip()[:160])
                route_registered = True

            # 6b) Optional shared :28462 worker gateway route registration (candidate validated via --validate-only before atomic swap!)
            worker_route_registered = False
            w_routes_file = str(getattr(args, "worker_routes_file", "") or "").strip()
            w_disp_script = str(getattr(args, "worker_dispatcher_script", "") or "").strip()
            if w_routes_file and w_disp_script and unit_device_id and worker_socket_path:
                worker_route_registered = _upsert_worker_gateway_route(
                    worker_routes_file=w_routes_file,
                    worker_dispatcher_script=w_disp_script,
                    env_name=eff_worker_env,
                    receiver_id=eff_worker_recv,
                    cid=cid,
                    device_id=unit_device_id,
                    account_id=account_id,
                    delivery_id=delivery_id,
                    generation=generation,
                    key_version=eff_worker_kver,
                    allowed_xr30_ip=str(unit_device_ts_ip or getattr(args, "allowed_xr30_ip", "") or "").strip(),
                    gw_secret_path=tenant_gw_secret_path,
                    worker_socket_path=worker_socket_path,
                    allow_offline_loopback_test=bool(getattr(args, "allow_offline_loopback_test", False)),
                    allow_isolated_nonprod_tailscale_port=int(getattr(args, "allow_isolated_nonprod_tailscale_port", 0) or 0),
                )

            # 7) Existence-only check on protected 0600 credential files (NEVER reads secrets!)
            app_cred_present = _fnos_check_protected_cred_file_present(
                os.path.join(tenant_creds_dir, f"feishu_app_{app_sha[:16]}.secret.json")
            )
            chat_cred_present = (
                _fnos_check_protected_cred_file_present(
                    os.path.join(tenant_creds_dir, f"feishu_chat_{cid}_{chat_sha[:16]}.secret.json")
                )
                if chat_sha
                else False
            )

            pending_steps = []
            if pub_url and not route_registered:
                pending_steps.append("register_shared_8443_route")
            elif not pub_url:
                pending_steps.append("missing_shared_public_menu_base_url")
            if not app_cred_present:
                pending_steps.append("enroll_feishu_app_credentials_via_tty")
            if is_unbound_claim_mode and not rb_info.get("group_bound"):
                pending_steps.append("awaiting_admin_group_claim_code_in_feishu_group")
            elif not chat_cred_present and not rb_info.get("group_bound"):
                pending_steps.append("enroll_feishu_chat_or_first_verified_at_in_group")
            pending_steps.append("start_isolated_ws_service_when_authorized")

            default_ctl = os.path.join(SCRIPT_ROOT, "bin", "fsx_fnos_ctl.py")
            ctl_hint = str(getattr(args, "ctl_script", "") or "").strip() or default_ctl
            bot_hint = str(getattr(args, "bot_script", "") or "").strip() or os.path.join(SCRIPT_ROOT, "bin", "feishu_ws_bot.py")
            bot_name_arg = f" --expected-bot-name {shlex.quote(expected_bot_name)}" if expected_bot_name else ""
            ctl_base = (
                f"python3.11 -I -B {shlex.quote(ctl_hint)} "
                f"--home {shlex.quote(tenant_home)} "
                f"--creds-dir {shlex.quote(tenant_creds_dir)} "
                f"--bot-script {shlex.quote(bot_hint)}{bot_name_arg}"
            )
            return _finish(
                True,
                "idempotent_already_installed" if already_installed else "installed_verified_on_fnos_disk",
                {
                    **base_meta,
                    "tenant_home": tenant_home,
                    "tenant_creds_dir": tenant_creds_dir,
                    "public_menu_base_url": pub_url or None,
                    "menu_path_prefix": f"/feishu-menu/{cid}/",
                    "workspace_file_count": rb_info.get("workspace_file_count", 6),
                    "opencode_v2_sandbox_verified": True,
                    "shared_menu_route_registered": route_registered,
                    "worker_route_registered": worker_route_registered,
                    "fnos_worker_kex_public_key": eff_fnos_worker_kex_pub,
                    "worker_key_version": eff_worker_kver,
                    "fnos_worker_private_key_file": fnos_worker_priv_path,
                    "gateway_proof_secret_file": tenant_gw_secret_path,
                    "app_credentials_enrolled": app_cred_present,
                    "chat_recovery_enrolled": chat_cred_present,
                    "feishu_group_bound": bool(rb_info.get("group_bound")),
                    "group_claim_state": rb_info.get("group_claim_state", "awaiting_group_claim" if is_unbound_claim_mode else "bound_preconfigured"),
                    "group_menu_configured": bool(rb_info.get("group_menu_configured")),
                    "pending_manager_steps": pending_steps,
                    "manager_next_commands": {
                        "enroll_tty": f"{ctl_base} enroll",
                        "preflight": f"{ctl_base} preflight",
                        "start": f"{ctl_base} start",
                        "status": f"{ctl_base} status",
                        "cron_line": f"{ctl_base} cron-line",
                    },
                },
            )
        finally:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            except Exception:
                pass
            os.close(lock_fd)
    except _FnosUnitError as exc:
        return _finish(False, exc.status, {"reason": exc.reason})


def cmd_install_fnos_unit(args):
    """CLI entry for manual/emergency pre-approved fnOS deploy unit install (requires --approved-orders-file)."""
    return _run_install_fnos_unit(args, verified_signed_auth=None, emit_and_exit=True)


def _emit_remote_deploy_receipt(ok, status, meta=None, extra=None):
    out = {
        "schema_version": 1,
        "kind": FNOS_REMOTE_DEPLOY_RECEIPT_KIND,
        "ok": bool(ok),
        "status": str(status),
        "ws_service_started": False,
        "feishu_group_bind_or_menu_active": False,
        "device_online_verified": False,
        "remote_activated": False,
        "legacy_fsx_touched": False,
    }
    if isinstance(meta, dict):
        for k in (
            "client_id",
            "account_id",
            "delivery_id",
            "generation",
            "device_id",
            "device_binding_commitment",
            "loopback_port",
            "menu_path_prefix",
            "unit_file_sha256",
            "unit_content_sha256",
        ):
            if k in meta and meta[k] is not None:
                out[k] = meta[k]
    if isinstance(extra, dict):
        out.update(extra)
    print(json.dumps(out, ensure_ascii=False, separators=(",", ":")))
    sys.exit(0 if ok else 2)


def cmd_approve_deploy_unit(args):
    """
    Manager-only local helper on fnOS to record ONE independent pre-approved remote deploy unit
    (`xr30_fnos_approved_deploy_units_v1`, 0600 inside 0700 dir).
    Pins account/delivery/generation, stable device_id + device_binding_commitment, loopback_port,
    chat_id_sha256, app_id_sha256, AND complete expected_unit_sha256 read from the authorized Auth card.
    Leaves existing route-only `approved_route_orders.json` and already-approved customers untouched.
    """
    try:
        raw_path = str(args.approved_deploy_units_file or "").strip()
        if not raw_path or "\x00" in raw_path or not os.path.isabs(raw_path) or ".." in raw_path.split("/"):
            raise _FnosUnitError("conflict_untrusted_path", "approved_deploy_units_file_path_invalid")
        norm = os.path.normpath(raw_path)
        parent_real = _fnos_validate_dir(os.path.dirname(norm), "approved_deploy_units_parent", require_0700=True, allow_missing=False)
        target_path = os.path.join(parent_real, os.path.basename(norm))
        _fnos_check_not_forbidden_path(target_path, "approved_deploy_units_file")
        if os.path.islink(target_path):
            raise _FnosUnitError("conflict_untrusted_path", "approved_deploy_units_file_symlink")

        cid = str(args.client_id or "").strip().lower()
        if not CID_RE.fullmatch(cid):
            raise _FnosUnitError("conflict_invalid_unit", "client_id_invalid")
        if cid == "xr30-fsx":
            raise _FnosUnitError("conflict_readonly_legacy_tenant_protected", "cannot_preapprove_legacy_xr30_fsx")
        account_id = args.account_id
        generation = args.generation
        delivery_id = str(args.delivery_id or "").strip().lower()
        device_id = str(args.device_id or "").strip()
        dev_commit = str(args.device_binding_commitment or "").strip().lower()
        port = args.loopback_port
        chat_sha = str(args.chat_id_sha256 or "").strip().lower()
        app_sha = str(args.app_id_sha256 or "").strip().lower()
        exp_unit_sha = str(args.expected_unit_sha256 or "").strip().lower()
        if (
            isinstance(account_id, bool) or not isinstance(account_id, int) or account_id < 1
            or isinstance(generation, bool) or not isinstance(generation, int) or generation < 1
            or not UUID_RE.fullmatch(delivery_id)
            or not FNOS_SAFE_DEVICE_ID_RE.fullmatch(device_id)
            or not FNOS_HEX64_RE.fullmatch(dev_commit)
            or isinstance(port, bool) or not isinstance(port, int) or not (1024 <= port <= 65535) or port in FNOS_FORBIDDEN_PORTS
            or not FNOS_HEX64_RE.fullmatch(chat_sha)
            or not FNOS_HEX64_RE.fullmatch(app_sha)
            or not FNOS_HEX64_RE.fullmatch(exp_unit_sha)
        ):
            raise _FnosUnitError("conflict_invalid_unit", "approve_deploy_unit_args_invalid")

        lock_p = os.path.join(parent_real, ".approved_deploy_units.lock")
        if os.path.islink(lock_p):
            raise _FnosUnitError("conflict_untrusted_path", "approval_lock_symlink")
        lfd = os.open(lock_p, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            fcntl.flock(lfd, fcntl.LOCK_EX)
            orders = {}
            if os.path.lexists(target_path):
                cur_doc, _, _, _ = _fnos_read_strict_0600_json(target_path, "approved_deploy_units_file", max_bytes=128 * 1024)
                if cur_doc.get("schema_version") != 1 or cur_doc.get("kind") != FNOS_APPROVED_DEPLOY_UNITS_KIND or not isinstance(cur_doc.get("orders"), dict):
                    raise _FnosUnitError("conflict_fnos_approval_mismatch", "existing_approved_deploy_units_schema_invalid")
                orders = dict(cur_doc["orders"])
            for other_cid, orec in orders.items():
                if other_cid == cid or not isinstance(orec, dict):
                    continue
                if orec.get("loopback_port") == port:
                    raise _FnosUnitError("conflict_duplicate_port", f"port_approved_for:{other_cid}")
                ochat = str(orec.get("chat_id_sha256") or "").strip().lower()
                if FNOS_HEX64_RE.fullmatch(ochat) and hmac.compare_digest(ochat, chat_sha):
                    raise _FnosUnitError("conflict_duplicate_chat_sha", f"chat_approved_for:{other_cid}")
                odev = str(orec.get("device_binding_commitment") or "").strip().lower()
                if FNOS_HEX64_RE.fullmatch(odev) and hmac.compare_digest(odev, dev_commit):
                    raise _FnosUnitError("conflict_duplicate_device_commitment", f"device_approved_for:{other_cid}")
            orders[cid] = {
                "client_id": cid,
                "account_id": account_id,
                "delivery_id": delivery_id,
                "generation": generation,
                "device_id": device_id,
                "device_binding_commitment": dev_commit,
                "loopback_port": port,
                "chat_id_sha256": chat_sha,
                "app_id_sha256": app_sha,
                "expected_unit_sha256": exp_unit_sha,
                "approved_at_cst": now_cst_str(),
            }
            next_doc = {
                "schema_version": 1,
                "kind": FNOS_APPROVED_DEPLOY_UNITS_KIND,
                "orders": {k: orders[k] for k in sorted(orders.keys())},
            }
            save_json_atomic(target_path, next_doc, mode=0o600)
            _, raw_after, file_sha_after, _ = _fnos_read_strict_0600_json(target_path, "approved_deploy_units_file", max_bytes=128 * 1024)
            print(json.dumps({
                "ok": True,
                "kind": FNOS_APPROVED_DEPLOY_UNITS_KIND,
                "client_id": cid,
                "account_id": account_id,
                "delivery_id": delivery_id,
                "generation": generation,
                "device_id": device_id,
                "device_binding_commitment": dev_commit,
                "loopback_port": port,
                "expected_unit_sha256": exp_unit_sha,
                "approved_file_sha256": file_sha_after,
                "approved_order_count": len(orders),
            }, ensure_ascii=False, indent=2))
            sys.exit(0)
        finally:
            try:
                fcntl.flock(lfd, fcntl.LOCK_UN)
            except Exception:
                pass
            os.close(lfd)
    except _FnosUnitError as exc:
        print(json.dumps({"ok": False, "status": exc.status, "reason": exc.reason}, ensure_ascii=False, indent=2))
        sys.exit(2)


def _handle_signed_deploy_unit_receive(args, req, tenants_root, creds_root, staging_dir, legacy_root, disp_real, routes_real):
    """
    Stage 2 V2.1 Ed25519 Dual-Digest Signed Auto-Receive (`xr30_fnos_deploy_unit_signed_push_v1`).
    Cancels per-order manual SSH pre-approval while strictly verifying:
      - Trusted active (non-revoked) Ed25519 public key by `key_id`, `env`, `receiver_id`
      - Validity window (`issued_at` .. `expires_at`)
      - BOTH `unit_file_sha256` (exact delivered raw bytes) AND `unit_content_sha256` (canonical core JSON)
      - Exact field equality between detached signature envelope and unit JSON (`chat_id_sha256=UNBOUND` iff unit has `null`)
      - Forbidden secret scan
      - Persistent 0600 `deploy_ledger.json` idempotency, anti-downgrade, `request_id` payload mismatch,
        cross-tenant port/app/chat/device conflict protection, and protection against downgrading `active_bound` to `awaiting_group_claim`!
    """
    req_meta = {}
    tmp_unit_path = ""
    try:
        trust_keys_path = str(getattr(args, "trust_keys_file", "") or "").strip()
        ledger_path_raw = str(getattr(args, "deploy_ledger_file", "") or "").strip()
        if not trust_keys_path or not ledger_path_raw:
            raise _FnosUnitError("conflict_trust_config_missing", "trust_keys_file_and_deploy_ledger_file_required")

        if set(req.keys()) != FNOS_SIGNED_PUSH_REQUIRED_KEYS or req.get("schema_version") != 1:
            raise _FnosUnitError("conflict_invalid_payload", "signed_push_schema_or_keys_invalid")

        secret_wire = _fnos_scan_forbidden_secrets(req)
        if secret_wire:
            raise _FnosUnitError("conflict_unit_contains_secret", f"wire:{secret_wire}")

        env_doc = req.get("signature_envelope")
        unit_raw_utf8 = req.get("unit_raw_utf8")
        if (
            not isinstance(env_doc, dict)
            or set(env_doc.keys()) != FNOS_SIG_ENVELOPE_REQUIRED_KEYS
            or not isinstance(unit_raw_utf8, str)
            or not unit_raw_utf8
        ):
            raise _FnosUnitError("conflict_invalid_payload", "signature_envelope_or_unit_raw_invalid")

        # 1) Read trusted Ed25519 public key ring (0600 inside 0700 dir)
        trust_doc, _, _, _ = _fnos_read_strict_0600_json(trust_keys_path, "trust_keys_file", max_bytes=64 * 1024)
        if (
            trust_doc.get("schema_version") != 1
            or trust_doc.get("kind") != FNOS_DEPLOY_TRUST_KEYS_KIND
            or not isinstance(trust_doc.get("keys"), dict)
        ):
            raise _FnosUnitError("conflict_trust_config_invalid", "trust_keys_schema_invalid")
        expected_env = str(trust_doc.get("env") or "").strip()
        expected_receiver_id = str(trust_doc.get("receiver_id") or "").strip()
        if not expected_env or not expected_receiver_id:
            raise _FnosUnitError("conflict_trust_config_invalid", "trust_keys_env_or_receiver_missing")

        key_id = str(env_doc.get("key_id") or "").strip()
        env_name = str(env_doc.get("env") or "").strip()
        receiver_id = str(env_doc.get("receiver_id") or "").strip()
        action = str(env_doc.get("action") or "").strip()
        if not FNOS_SAFE_KEY_ID_RE.fullmatch(key_id):
            raise _FnosUnitError("conflict_signature_invalid", "key_id_invalid")
        key_rec = trust_doc["keys"].get(key_id)
        if not isinstance(key_rec, dict):
            raise _FnosUnitError("conflict_untrusted_key_id", f"unknown_key_id:{key_id}")
        if str(key_rec.get("status") or "").strip().lower() != "active":
            raise _FnosUnitError("conflict_revoked_key_id", f"key_id_not_active:{key_id}")
        pub_key_mat = str(key_rec.get("public_key_pem") or key_rec.get("public_key_b64") or "").strip()
        if not pub_key_mat:
            raise _FnosUnitError("conflict_trust_config_invalid", "trusted_public_key_empty")

        if env_name != expected_env or receiver_id != expected_receiver_id:
            raise _FnosUnitError("conflict_env_or_receiver_mismatch", "envelope_env_or_receiver_mismatch")
        if action != FNOS_SIGNED_DEPLOY_ACTION:
            raise _FnosUnitError("conflict_invalid_payload", "envelope_action_invalid")

        # 2) Validate envelope timestamps
        issued_ep = _parse_iso_epoch(env_doc.get("issued_at"))
        expires_ep = _parse_iso_epoch(env_doc.get("expires_at"))
        now_ep = time.time()
        if issued_ep is None or expires_ep is None or expires_ep <= issued_ep:
            raise _FnosUnitError("conflict_signature_invalid", "envelope_timestamps_invalid")
        if issued_ep > now_ep + FNOS_SIG_CLOCK_SKEW_SEC:
            raise _FnosUnitError("conflict_signature_not_yet_valid", "envelope_issued_in_future")
        if expires_ep < now_ep - FNOS_SIG_CLOCK_SKEW_SEC:
            raise _FnosUnitError("conflict_signature_expired", "envelope_expired")

        # 3) Dual-digest check: raw bytes SHA-256 + parsed canonical core SHA-256
        unit_raw_bytes = unit_raw_utf8.encode("utf-8")
        if len(unit_raw_bytes) <= 0 or len(unit_raw_bytes) > FNOS_MAX_UNIT_BYTES:
            raise _FnosUnitError("conflict_invalid_payload", "unit_raw_size_invalid")
        actual_file_sha = hashlib.sha256(unit_raw_bytes).hexdigest()
        env_file_sha = str(env_doc.get("unit_file_sha256") or "").strip().lower()
        env_content_sha = str(env_doc.get("unit_content_sha256") or "").strip().lower()
        if not FNOS_HEX64_RE.fullmatch(env_file_sha) or not FNOS_HEX64_RE.fullmatch(env_content_sha):
            raise _FnosUnitError("conflict_signature_invalid", "envelope_digest_format_invalid")

        # Verify Ed25519 signature over canonical envelope payload BEFORE trusting any parsed unit fields
        sig_b64 = str(env_doc.get("signature_b64") or "").strip()
        try:
            sig_raw = base64.b64decode(sig_b64.encode("ascii"), validate=True)
        except Exception:
            raise _FnosUnitError("conflict_signature_invalid", "signature_b64_invalid")
        crypto_mod = _load_worker_crypto_mod()
        signing_payload = crypto_mod.build_deploy_unit_signing_payload(env_doc)
        if not crypto_mod.ed25519_verify(pub_key_mat, signing_payload, sig_raw):
            raise _FnosUnitError("conflict_signature_invalid", "ed25519_signature_verification_failed")

        # Now enforce dual digest against delivered unit bytes & canonical core!
        if not hmac.compare_digest(actual_file_sha, env_file_sha):
            raise _FnosUnitError("conflict_unit_file_sha256_mismatch", "raw_unit_bytes_file_sha_mismatch")

        try:
            unit_doc = json.loads(unit_raw_utf8, object_pairs_hook=_fnos_no_dup_pairs)
        except _FnosUnitError:
            raise
        except Exception:
            raise _FnosUnitError("conflict_invalid_unit", "unit_raw_json_invalid")
        if not isinstance(unit_doc, dict):
            raise _FnosUnitError("conflict_invalid_unit", "unit_raw_must_be_object")
        secret_unit = _fnos_scan_forbidden_secrets(unit_doc)
        if secret_unit:
            raise _FnosUnitError("conflict_unit_contains_secret", f"unit:{secret_unit}")

        unit_content_sha = str(unit_doc.get("unit_content_sha256") or "").strip().lower()
        if not FNOS_HEX64_RE.fullmatch(unit_content_sha):
            raise _FnosUnitError("conflict_invalid_unit", "unit_content_sha256_missing")
        core_copy = {k: v for k, v in unit_doc.items() if k not in ("unit_content_sha256", "generated_at_cst")}
        recomputed_content_sha = hashlib.sha256(
            json.dumps(core_copy, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        if not hmac.compare_digest(unit_content_sha, recomputed_content_sha):
            raise _FnosUnitError("conflict_unit_content_sha256_mismatch", "unit_internal_content_sha_mismatch")
        if not hmac.compare_digest(env_content_sha, recomputed_content_sha):
            raise _FnosUnitError("conflict_unit_content_sha256_mismatch", "envelope_content_sha_mismatch")

        # 4) Validate field-for-field consistency between signed envelope and unit_doc
        cid = str(env_doc.get("client_id") or "").strip().lower()
        account_id = env_doc.get("account_id")
        delivery_id = str(env_doc.get("delivery_id") or "").strip().lower()
        generation = env_doc.get("generation")
        config_version = str(env_doc.get("configuration_version") or "").strip()
        revision = env_doc.get("revision")
        request_id = str(env_doc.get("request_id") or "").strip()
        env_dev_id = str(env_doc.get("device_id") or "").strip()
        env_dev_commit = str(env_doc.get("device_commitment") or "").strip()
        app_sha = str(env_doc.get("app_id_sha256") or "").strip().lower()
        env_chat_sha = str(env_doc.get("chat_id_sha256") or "").strip()
        port = env_doc.get("isolated_menu_port")

        if cid == "xr30-fsx":
            raise _FnosUnitError("conflict_readonly_legacy_tenant_protected", "cannot_deploy_legacy_xr30_fsx")
        if (
            not CID_RE.fullmatch(cid)
            or isinstance(account_id, bool) or not isinstance(account_id, int) or account_id < 1
            or isinstance(generation, bool) or not isinstance(generation, int) or generation < 1
            or isinstance(revision, bool) or not isinstance(revision, int) or revision < 1
            or not UUID_RE.fullmatch(delivery_id)
            or not config_version
            or not FNOS_SAFE_REQUEST_ID_RE.fullmatch(request_id)
            or not FNOS_HEX64_RE.fullmatch(app_sha)
            or isinstance(port, bool) or not isinstance(port, int) or not (1024 <= port <= 65535) or port in FNOS_FORBIDDEN_PORTS
        ):
            raise _FnosUnitError("conflict_invalid_payload", "envelope_fields_invalid")

        is_unbound_env = env_chat_sha == "UNBOUND"
        if not is_unbound_env:
            env_chat_sha = env_chat_sha.lower()
            if not FNOS_HEX64_RE.fullmatch(env_chat_sha):
                raise _FnosUnitError("conflict_invalid_payload", "envelope_chat_id_sha256_invalid")

        is_unassigned_dev = env_dev_id == "UNASSIGNED" and env_dev_commit == "UNASSIGNED"
        if not is_unassigned_dev:
            env_dev_commit = env_dev_commit.lower()
            if not FNOS_SAFE_DEVICE_ID_RE.fullmatch(env_dev_id) or not FNOS_HEX64_RE.fullmatch(env_dev_commit):
                raise _FnosUnitError("conflict_invalid_payload", "envelope_device_fields_invalid")

        u_os = unit_doc.get("order_scope") if isinstance(unit_doc.get("order_scope"), dict) else {}
        u_spec = unit_doc.get("onboard_spec") if isinstance(unit_doc.get("onboard_spec"), dict) else {}
        u_chat_raw = u_spec.get("chat_id_sha256")
        u_dev_id = str(u_os.get("device_id") or "").strip()
        u_dev_commit = str(u_os.get("device_binding_commitment") or "").strip().lower()
        u_app_sha = str(u_spec.get("app_id_sha256") or "").strip().lower()
        u_pub = str(u_spec.get("public_menu_base_url") or "").strip().rstrip("/").lower()

        chat_match = (
            (is_unbound_env and u_chat_raw is None)
            or (not is_unbound_env and isinstance(u_chat_raw, str) and FNOS_HEX64_RE.fullmatch(u_chat_raw.strip().lower()) and hmac.compare_digest(u_chat_raw.strip().lower(), env_chat_sha))
        )
        dev_match = (
            (is_unassigned_dev and not u_dev_id and not u_dev_commit)
            or (not is_unassigned_dev and u_dev_id == env_dev_id and FNOS_HEX64_RE.fullmatch(u_dev_commit) and hmac.compare_digest(u_dev_commit, env_dev_commit))
        )
        req_meta = {
            "client_id": cid,
            "account_id": account_id,
            "delivery_id": delivery_id,
            "generation": generation,
            "revision": revision,
            "request_id": request_id,
            "device_id": None if is_unassigned_dev else env_dev_id,
            "device_binding_commitment": None if is_unassigned_dev else env_dev_commit,
            "loopback_port": port,
            "menu_path_prefix": f"/feishu-menu/{cid}/",
            "unit_file_sha256": actual_file_sha,
            "unit_content_sha256": recomputed_content_sha,
            "key_id": key_id,
        }
        if (
            unit_doc.get("schema_version") != 1
            or unit_doc.get("kind") != FNOS_DEPLOY_UNIT_KIND
            or unit_doc.get("binding_mode") != "managed_local_new"
            or str(unit_doc.get("client_id") or "").strip().lower() != cid
            or u_os.get("account_id") != account_id
            or str(u_os.get("delivery_id") or "").strip().lower() != delivery_id
            or u_os.get("generation") != generation
            or u_os.get("revision", 1) != revision
            or str(u_os.get("configuration_version") or "").strip() != config_version
            or str(u_os.get("request_id") or "").strip() != request_id
            or u_spec.get("isolated_menu_port") != port
            or not (FNOS_HEX64_RE.fullmatch(u_app_sha) and hmac.compare_digest(u_app_sha, app_sha))
            or not chat_match
            or not dev_match
        ):
            raise _FnosUnitError("conflict_invalid_unit", "envelope_and_unit_fields_mismatch")

        # 5) Persistent 0600 ledger check under exclusive flock
        if "\x00" in ledger_path_raw or not os.path.isabs(ledger_path_raw) or ".." in ledger_path_raw.split("/"):
            raise _FnosUnitError("conflict_untrusted_path", "deploy_ledger_path_invalid")
        ledger_norm = os.path.normpath(ledger_path_raw)
        ledger_parent = _fnos_validate_dir(os.path.dirname(ledger_norm), "deploy_ledger_parent", require_0700=True, allow_missing=False)
        ledger_real = os.path.join(ledger_parent, os.path.basename(ledger_norm))
        _fnos_check_not_forbidden_path(ledger_real, "deploy_ledger_file")
        if os.path.islink(ledger_real):
            raise _FnosUnitError("conflict_untrusted_path", "deploy_ledger_symlink_forbidden")

        ledger_lock_path = os.path.join(ledger_parent, ".deploy_ledger.lock")
        if os.path.islink(ledger_lock_path):
            raise _FnosUnitError("conflict_untrusted_path", "deploy_ledger_lock_symlink_forbidden")
        lfd = os.open(ledger_lock_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            fcntl.flock(lfd, fcntl.LOCK_EX)
            if os.path.lexists(ledger_real):
                ledger_doc, _, _, _ = _fnos_read_strict_0600_json(ledger_real, "deploy_ledger_file", max_bytes=256 * 1024)
                if (
                    ledger_doc.get("schema_version") != 1
                    or ledger_doc.get("kind") != FNOS_DEPLOY_LEDGER_KIND
                    or not isinstance(ledger_doc.get("tenants"), dict)
                    or not isinstance(ledger_doc.get("requests"), dict)
                ):
                    raise _FnosUnitError("conflict_ledger_corrupt", "deploy_ledger_schema_invalid")
            else:
                ledger_doc = {
                    "schema_version": 1,
                    "kind": FNOS_DEPLOY_LEDGER_KIND,
                    "env": expected_env,
                    "receiver_id": expected_receiver_id,
                    "tenants": {},
                    "requests": {},
                }

            tenants_map = dict(ledger_doc["tenants"])
            requests_map = dict(ledger_doc["requests"])

            # 5a) request_id idempotency & payload mismatch guard
            prev_req = requests_map.get(request_id)
            if isinstance(prev_req, dict):
                same_req_payload = (
                    prev_req.get("client_id") == cid
                    and prev_req.get("account_id") == account_id
                    and prev_req.get("delivery_id") == delivery_id
                    and prev_req.get("generation") == generation
                    and prev_req.get("revision") == revision
                    and prev_req.get("unit_content_sha256") == recomputed_content_sha
                )
                if not same_req_payload:
                    raise _FnosUnitError("conflict_request_id_payload_mismatch", "request_id_reused_with_different_payload")

            # 5b) Cross-tenant conflicts across ledger
            for other_cid, orec in tenants_map.items():
                if other_cid == cid or not isinstance(orec, dict):
                    continue
                if orec.get("account_id") == account_id or orec.get("delivery_id") == delivery_id:
                    raise _FnosUnitError("conflict_order_already_bound_to_other_cid", f"order_owned_by:{other_cid}")
                if orec.get("loopback_port") == port:
                    raise _FnosUnitError("conflict_duplicate_port", f"port_in_ledger_for:{other_cid}")
                o_app = str(orec.get("app_id_sha256") or "").strip().lower()
                if FNOS_HEX64_RE.fullmatch(o_app) and hmac.compare_digest(o_app, app_sha):
                    raise _FnosUnitError("conflict_duplicate_app_sha", f"app_in_ledger_for:{other_cid}")
                if not is_unbound_env:
                    o_chat = str(orec.get("chat_id_sha256") or "").strip().lower()
                    if FNOS_HEX64_RE.fullmatch(o_chat) and hmac.compare_digest(o_chat, env_chat_sha):
                        raise _FnosUnitError("conflict_duplicate_chat_sha", f"chat_in_ledger_for:{other_cid}")
                if not is_unassigned_dev:
                    o_dev_c = str(orec.get("device_binding_commitment") or "").strip().lower()
                    o_dev_id = str(orec.get("device_id") or "").strip()
                    if (o_dev_id and o_dev_id == env_dev_id) or (FNOS_HEX64_RE.fullmatch(o_dev_c) and hmac.compare_digest(o_dev_c, env_dev_commit)):
                        raise _FnosUnitError("conflict_duplicate_device_binding", f"device_in_ledger_for:{other_cid}")

            # 5c) Same-tenant monotonic version & idempotency checks
            cur_rec = tenants_map.get(cid)
            is_idempotent_retry = False
            if isinstance(cur_rec, dict):
                if cur_rec.get("account_id") != account_id or str(cur_rec.get("delivery_id") or "").lower() != delivery_id:
                    raise _FnosUnitError("conflict_existing_tenant_different_order", "ledger_tenant_belongs_to_different_order")
                cur_gen = int(cur_rec.get("generation") or 0)
                cur_rev = int(cur_rec.get("revision") or 0)
                cur_csha = str(cur_rec.get("unit_content_sha256") or "").strip().lower()
                if generation < cur_gen or (generation == cur_gen and revision < cur_rev):
                    raise _FnosUnitError("conflict_version_downgrade", f"incoming_gen{generation}_rev{revision}_lt_cur_gen{cur_gen}_rev{cur_rev}")
                if generation == cur_gen and revision == cur_rev:
                    if not hmac.compare_digest(cur_csha, recomputed_content_sha):
                        raise _FnosUnitError("conflict_same_revision_content_mismatch", "same_generation_revision_different_content")
                    is_idempotent_retry = True

            # 5d) Never downgrade an already active_bound tenant on disk back to awaiting_group_claim
            existing_cfg_path = os.path.join(tenants_root, cid, "config", "guardian_config.json")
            if os.path.lexists(existing_cfg_path):
                ex_cfg_doc = _fnos_read_regular_json_same_uid(existing_cfg_path, max_bytes=128 * 1024)
                if isinstance(ex_cfg_doc, dict):
                    ex_v = (ex_cfg_doc.get("vip_customers") or {}).get(cid)
                    if isinstance(ex_v, dict):
                        ex_is_bound = bool(
                            ex_v.get("group_claim_state") == "active_bound"
                            or (str(ex_v.get("vip_chat_id") or "").strip() and FNOS_HEX64_RE.fullmatch(str(ex_v.get("vip_chat_id_sha256") or "").strip().lower()))
                        )
                        if ex_is_bound and is_unbound_env and not is_idempotent_retry:
                            raise _FnosUnitError("conflict_cannot_downgrade_active_bound_to_unbound", "active_bound_tenant_protected")

            # 6) Write raw unit bytes to exclusive 0600 temp file & run in-process installer
            tmp_unit_path = os.path.join(staging_dir, f".recv_signed_unit_{cid}_{os.getpid()}_{uuid.uuid4().hex[:12]}.json")
            tfd = os.open(tmp_unit_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                os.fchmod(tfd, 0o600)
                written = 0
                while written < len(unit_raw_bytes):
                    n = os.write(tfd, unit_raw_bytes[written:])
                    if n <= 0:
                        raise OSError("short_write")
                    written += n
                os.fsync(tfd)
            finally:
                os.close(tfd)

            inst_ns = argparse.Namespace(
                deploy_unit_file=tmp_unit_path,
                expected_unit_sha256=actual_file_sha,
                approved_orders_file="",
                tenants_root=tenants_root,
                creds_root=creds_root,
                legacy_root=legacy_root or "",
                routes_file=routes_real,
                dispatcher_script=disp_real,
                register_shared_route=bool(u_pub),
                worker_routes_file=str(getattr(args, "worker_routes_file", "") or "").strip(),
                worker_dispatcher_script=str(getattr(args, "worker_dispatcher_script", "") or "").strip(),
                allowed_xr30_ip=str(getattr(args, "allowed_xr30_ip", "") or "").strip(),
                allow_offline_loopback_test=bool(getattr(args, "allow_offline_loopback_test", False)),
                allow_isolated_nonprod_tailscale_port=int(getattr(args, "allow_isolated_nonprod_tailscale_port", 0) or 0),
                ctl_script=str(getattr(args, "ctl_script", "") or "").strip(),
                bot_script=str(getattr(args, "bot_script", "") or "").strip(),
                json=True,
            )
            ok_inst, inst_status, inst_doc = _run_install_fnos_unit(
                inst_ns,
                verified_signed_auth={"key_id": key_id, "env": expected_env, "receiver_id": expected_receiver_id},
                emit_and_exit=False,
            )
            if not ok_inst or inst_status not in ("installed_verified_on_fnos_disk", "idempotent_already_installed"):
                return _emit_remote_deploy_receipt(
                    False,
                    inst_status or "conflict_install_failed",
                    req_meta,
                    {"reason": str(inst_doc.get("reason") or inst_status or "install_rejected")[:120]},
                )

            routes_sha = None
            route_registered = bool(inst_doc.get("shared_menu_route_registered"))
            if route_registered and routes_real and os.path.exists(routes_real):
                rb_routes, _, routes_sha, _ = _fnos_read_strict_0600_json(routes_real, "routes_file_readback", max_bytes=128 * 1024)
                rb_entry = (rb_routes.get("routes") or {}).get(cid) if isinstance(rb_routes.get("routes"), dict) else None
                if (
                    not isinstance(rb_entry, dict)
                    or rb_entry.get("loopback_host") != "127.0.0.1"
                    or rb_entry.get("loopback_port") != port
                    or rb_entry.get("account_id") != account_id
                    or str(rb_entry.get("delivery_id") or "").strip().lower() != delivery_id
                    or rb_entry.get("generation") != generation
                ):
                    raise _FnosUnitError("conflict_post_install_route_readback_mismatch", "shared_menu_routes_readback_mismatch")

            # 7) Atomically persist updated deploy ledger (0600 + fsync + os.replace + dir fsync)
            tenants_map[cid] = {
                "client_id": cid,
                "account_id": account_id,
                "delivery_id": delivery_id,
                "generation": generation,
                "revision": revision,
                "configuration_version": config_version,
                "request_id": request_id,
                "device_id": None if is_unassigned_dev else env_dev_id,
                "device_binding_commitment": None if is_unassigned_dev else env_dev_commit,
                "loopback_port": port,
                "app_id_sha256": app_sha,
                "chat_id_sha256": None if is_unbound_env else env_chat_sha,
                "unit_file_sha256": actual_file_sha,
                "unit_content_sha256": recomputed_content_sha,
                "key_id": key_id,
                "updated_at_cst": now_cst_str(),
            }
            requests_map[request_id] = {
                "client_id": cid,
                "account_id": account_id,
                "delivery_id": delivery_id,
                "generation": generation,
                "revision": revision,
                "unit_content_sha256": recomputed_content_sha,
                "recorded_at_cst": now_cst_str(),
            }
            next_ledger = {
                "schema_version": 1,
                "kind": FNOS_DEPLOY_LEDGER_KIND,
                "env": expected_env,
                "receiver_id": expected_receiver_id,
                "tenants": {k: tenants_map[k] for k in sorted(tenants_map.keys())},
                "requests": requests_map,
            }
            save_json_atomic(ledger_real, next_ledger, mode=0o600)
            _fsync_parent_dir(ledger_real)

            return _emit_remote_deploy_receipt(
                True,
                "idempotent_already_installed" if is_idempotent_retry else inst_status,
                req_meta,
                {
                    "auth_mode": "ed25519_signed",
                    "key_id": key_id,
                    "revision": revision,
                    "group_claim_state": inst_doc.get("group_claim_state"),
                    "workspace_file_count": int(inst_doc.get("workspace_file_count") or 0),
                    "opencode_v2_sandbox_verified": bool(inst_doc.get("opencode_v2_sandbox_verified") is True),
                    "shared_menu_route_registered": route_registered,
                    "worker_route_registered": bool(inst_doc.get("worker_route_registered") is True),
                    "fnos_worker_kex_public_key": inst_doc.get("fnos_worker_kex_public_key"),
                    "worker_key_version": inst_doc.get("worker_key_version"),
                    "routes_manifest_sha256": routes_sha,
                    "tenant_home": inst_doc.get("tenant_home"),
                },
            )
        finally:
            try:
                fcntl.flock(lfd, fcntl.LOCK_UN)
            except Exception:
                pass
            os.close(lfd)
    except _FnosUnitError as exc:
        return _emit_remote_deploy_receipt(False, exc.status, req_meta, {"reason": exc.reason})
    finally:
        if tmp_unit_path and os.path.lexists(tmp_unit_path) and not os.path.islink(tmp_unit_path):
            try:
                os.unlink(tmp_unit_path)
            except Exception:
                pass


def cmd_receive_deploy_unit(args):
    """
    Dedicated forced-command receiver for ONE-CLICK `managed_local_new` fnOS deploy units.
    Supports TWO modes:
      1) Stage 2 Default — Ed25519 Signed Dual-Digest Auto-Receive (`xr30_fnos_deploy_unit_signed_push_v1`)
         via `--trust-keys-file` + `--deploy-ledger-file` (ZERO per-order manual SSH pre-approval).
      2) Emergency Fallback — Legacy manual pre-approval (`xr30_fnos_deploy_unit_remote_push_v1`)
         via `--approved-deploy-units-file` (preserved intact).
    """
    req_meta = {}
    tmp_unit_path = ""
    try:
        # 1) Validate all fixed fnOS management paths before reading wire payload
        tenants_root = _fnos_validate_dir(args.tenants_root, "tenants_root", require_0700=True, allow_missing=False)
        creds_root = _fnos_validate_dir(args.creds_root, "creds_root", require_0700=True, allow_missing=False)
        staging_dir = _fnos_validate_dir(args.staging_dir, "staging_dir", require_0700=True, allow_missing=False)
        if (
            creds_root == tenants_root
            or creds_root.startswith(tenants_root + os.sep)
            or tenants_root.startswith(creds_root + os.sep)
            or staging_dir in (tenants_root, creds_root)
            or staging_dir.startswith(tenants_root + os.sep)
            or staging_dir.startswith(creds_root + os.sep)
            or tenants_root.startswith(staging_dir + os.sep)
            or creds_root.startswith(staging_dir + os.sep)
        ):
            raise _FnosUnitError("conflict_untrusted_path", "managed_roots_overlap_forbidden")
        legacy_root = (
            _fnos_validate_dir(args.legacy_root, "legacy_root", require_0700=False, allow_missing=True)
            if str(args.legacy_root or "").strip()
            else None
        )
        if legacy_root and (
            legacy_root in (tenants_root, creds_root, staging_dir)
            or legacy_root.startswith(tenants_root + os.sep)
            or tenants_root.startswith(legacy_root + os.sep)
            or legacy_root.startswith(staging_dir + os.sep)
            or staging_dir.startswith(legacy_root + os.sep)
        ):
            raise _FnosUnitError("conflict_readonly_legacy_tenant_protected", "legacy_root_overlaps_managed_roots")
        disp_raw = str(args.dispatcher_script or "").strip()
        if not disp_raw or "\x00" in disp_raw or not os.path.isabs(disp_raw) or ".." in disp_raw.split("/") or os.path.islink(disp_raw) or not os.path.isfile(disp_raw):
            raise _FnosUnitError("conflict_untrusted_path", "dispatcher_script_invalid")
        disp_real = os.path.realpath(disp_raw)
        routes_raw = str(args.routes_file or "").strip()
        if not routes_raw or "\x00" in routes_raw or not os.path.isabs(routes_raw) or ".." in routes_raw.split("/"):
            raise _FnosUnitError("conflict_untrusted_path", "routes_file_path_invalid")
        routes_parent = _fnos_validate_dir(os.path.dirname(os.path.normpath(routes_raw)), "routes_parent", require_0700=True, allow_missing=False)
        routes_real = os.path.join(routes_parent, os.path.basename(os.path.normpath(routes_raw)))

        # 2) Bounded stdin read & JSON dispatch
        raw_in = sys.stdin.buffer.read(FNOS_MAX_REMOTE_DEPLOY_STDIN_BYTES + 1)
        if not raw_in or len(raw_in) > FNOS_MAX_REMOTE_DEPLOY_STDIN_BYTES:
            raise _FnosUnitError("conflict_invalid_payload", "stdin_empty_or_oversized")
        try:
            req = json.loads(raw_in.decode("utf-8"), object_pairs_hook=_fnos_no_dup_pairs)
        except _FnosUnitError:
            raise
        except Exception:
            raise _FnosUnitError("conflict_invalid_payload", "stdin_json_invalid")
        if not isinstance(req, dict):
            raise _FnosUnitError("conflict_invalid_payload", "stdin_must_be_object")

        if req.get("kind") == FNOS_SIGNED_DEPLOY_PUSH_KIND:
            return _handle_signed_deploy_unit_receive(
                args, req, tenants_root, creds_root, staging_dir, legacy_root, disp_real, routes_real
            )

        if (
            set(req.keys()) != FNOS_REMOTE_DEPLOY_REQUIRED_KEYS
            or req.get("schema_version") != 1
            or req.get("kind") != FNOS_REMOTE_DEPLOY_PUSH_KIND
        ):
            raise _FnosUnitError("conflict_invalid_payload", "stdin_schema_or_keys_invalid")
        if not str(getattr(args, "approved_deploy_units_file", "") or "").strip():
            raise _FnosUnitError("pending_fnos_approval_missing", "approved_deploy_units_file_required_for_unsigned_push")

        secret_wire = _fnos_scan_forbidden_secrets(req)
        if secret_wire:
            raise _FnosUnitError("conflict_unit_contains_secret", f"wire:{secret_wire}")

        cid = str(req.get("client_id") or "").strip().lower()
        account_id = req.get("account_id")
        delivery_id = str(req.get("delivery_id") or "").strip().lower()
        generation = req.get("generation")
        device_id = str(req.get("device_id") or "").strip()
        dev_commit = str(req.get("device_binding_commitment") or "").strip().lower()
        port = req.get("loopback_port")
        chat_sha = str(req.get("chat_id_sha256") or "").strip().lower()
        app_sha = str(req.get("app_id_sha256") or "").strip().lower()
        unit_raw_utf8 = req.get("unit_raw_utf8")
        if cid == "xr30-fsx":
            raise _FnosUnitError("conflict_readonly_legacy_tenant_protected", "cannot_deploy_legacy_xr30_fsx")
        if (
            not CID_RE.fullmatch(cid)
            or isinstance(account_id, bool) or not isinstance(account_id, int) or account_id < 1
            or isinstance(generation, bool) or not isinstance(generation, int) or generation < 1
            or not UUID_RE.fullmatch(delivery_id)
            or not FNOS_SAFE_DEVICE_ID_RE.fullmatch(device_id)
            or not FNOS_HEX64_RE.fullmatch(dev_commit)
            or isinstance(port, bool) or not isinstance(port, int) or not (1024 <= port <= 65535) or port in FNOS_FORBIDDEN_PORTS
            or not FNOS_HEX64_RE.fullmatch(chat_sha)
            or not FNOS_HEX64_RE.fullmatch(app_sha)
            or not isinstance(unit_raw_utf8, str) or not unit_raw_utf8
        ):
            raise _FnosUnitError("conflict_invalid_payload", "wire_fields_invalid")
        try:
            pub_url = _validate_optional_public_menu_base_url(str(req.get("public_menu_base_url") or ""))
        except SystemExit:
            raise _FnosUnitError("conflict_invalid_payload", "public_menu_base_url_invalid")
        if not pub_url:
            raise _FnosUnitError("conflict_invalid_payload", "public_menu_base_url_required")

        unit_raw_bytes = unit_raw_utf8.encode("utf-8")
        if len(unit_raw_bytes) <= 0 or len(unit_raw_bytes) > FNOS_MAX_UNIT_BYTES:
            raise _FnosUnitError("conflict_invalid_payload", "unit_raw_size_invalid")
        incoming_file_sha = hashlib.sha256(unit_raw_bytes).hexdigest()

        try:
            unit_doc = json.loads(unit_raw_utf8, object_pairs_hook=_fnos_no_dup_pairs)
        except _FnosUnitError:
            raise
        except Exception:
            raise _FnosUnitError("conflict_invalid_unit", "unit_raw_json_invalid")
        if not isinstance(unit_doc, dict):
            raise _FnosUnitError("conflict_invalid_unit", "unit_raw_must_be_object")
        secret_unit = _fnos_scan_forbidden_secrets(unit_doc)
        if secret_unit:
            raise _FnosUnitError("conflict_unit_contains_secret", f"unit:{secret_unit}")

        u_os = unit_doc.get("order_scope") if isinstance(unit_doc.get("order_scope"), dict) else {}
        u_spec = unit_doc.get("onboard_spec") if isinstance(unit_doc.get("onboard_spec"), dict) else {}
        u_pub = str(u_spec.get("public_menu_base_url") or "").strip().rstrip("/").lower()
        u_content_sha = str(unit_doc.get("unit_content_sha256") or "").strip().lower()
        req_meta = {
            "client_id": cid,
            "account_id": account_id,
            "delivery_id": delivery_id,
            "generation": generation,
            "device_id": device_id,
            "device_binding_commitment": dev_commit,
            "loopback_port": port,
            "menu_path_prefix": f"/feishu-menu/{cid}/",
            "unit_file_sha256": incoming_file_sha,
            "unit_content_sha256": u_content_sha if FNOS_HEX64_RE.fullmatch(u_content_sha) else None,
        }
        if (
            unit_doc.get("schema_version") != 1
            or unit_doc.get("kind") != FNOS_DEPLOY_UNIT_KIND
            or unit_doc.get("binding_mode") != "managed_local_new"
            or str(unit_doc.get("client_id") or "").strip().lower() != cid
            or u_os.get("account_id") != account_id
            or str(u_os.get("delivery_id") or "").strip().lower() != delivery_id
            or u_os.get("generation") != generation
            or str(u_os.get("device_id") or "").strip() != device_id
            or not (FNOS_HEX64_RE.fullmatch(str(u_os.get("device_binding_commitment") or "").strip().lower()) and hmac.compare_digest(str(u_os.get("device_binding_commitment") or "").strip().lower(), dev_commit))
            or u_spec.get("isolated_menu_port") != port
            or u_pub != pub_url
            or not (FNOS_HEX64_RE.fullmatch(str(u_spec.get("chat_id_sha256") or "").strip().lower()) and hmac.compare_digest(str(u_spec.get("chat_id_sha256") or "").strip().lower(), chat_sha))
            or not (FNOS_HEX64_RE.fullmatch(str(u_spec.get("app_id_sha256") or "").strip().lower()) and hmac.compare_digest(str(u_spec.get("app_id_sha256") or "").strip().lower(), app_sha))
        ):
            raise _FnosUnitError("conflict_invalid_unit", "wire_and_unit_fields_mismatch")

        # 3) Independent fnOS pre-approval check (STRICTLY `xr30_fnos_approved_deploy_units_v1` — NEVER self-authorized!)
        appr_doc, _appr_raw, _appr_sha, appr_real = _fnos_read_strict_0600_json(
            args.approved_deploy_units_file,
            "approved_deploy_units_file",
            missing_status="pending_fnos_approval_missing",
            max_bytes=128 * 1024,
        )
        if (
            appr_doc.get("schema_version") != 1
            or appr_doc.get("kind") != FNOS_APPROVED_DEPLOY_UNITS_KIND
            or not isinstance(appr_doc.get("orders"), dict)
        ):
            raise _FnosUnitError("conflict_fnos_approval_mismatch", "approved_deploy_units_schema_invalid")
        appr = appr_doc["orders"].get(cid)
        if not isinstance(appr, dict):
            return _emit_remote_deploy_receipt(
                False,
                "pending_fnos_approval_missing",
                req_meta,
                {"reason": "tenant_not_in_fnos_approved_deploy_units"},
            )
        appr_dev_commit = str(appr.get("device_binding_commitment") or "").strip().lower()
        appr_chat_sha = str(appr.get("chat_id_sha256") or "").strip().lower()
        appr_app_sha = str(appr.get("app_id_sha256") or "").strip().lower()
        appr_unit_sha = str(appr.get("expected_unit_sha256") or "").strip().lower()
        if (
            appr.get("account_id") != account_id
            or str(appr.get("delivery_id") or "").strip().lower() != delivery_id
            or appr.get("generation") != generation
            or str(appr.get("device_id") or "").strip() != device_id
            or not (FNOS_HEX64_RE.fullmatch(appr_dev_commit) and hmac.compare_digest(appr_dev_commit, dev_commit))
            or appr.get("loopback_port") != port
            or not (FNOS_HEX64_RE.fullmatch(appr_chat_sha) and hmac.compare_digest(appr_chat_sha, chat_sha))
            or not (FNOS_HEX64_RE.fullmatch(appr_app_sha) and hmac.compare_digest(appr_app_sha, app_sha))
        ):
            raise _FnosUnitError("conflict_fnos_approval_mismatch", "fnos_preapproval_order_or_device_mismatch")
        if not (FNOS_HEX64_RE.fullmatch(appr_unit_sha) and hmac.compare_digest(appr_unit_sha, incoming_file_sha)):
            raise _FnosUnitError("conflict_unit_sha256_mismatch", "incoming_unit_sha_does_not_match_fnos_preapproval")

        # 4) Write exact incoming raw unit bytes to exclusive private 0600 temp file inside 0700 staging_dir,
        #    invoke existing `install-fnos-unit --register-shared-route` with fnOS's pinned SHA, ALWAYS cleanup!
        tmp_unit_path = os.path.join(staging_dir, f".recv_unit_{cid}_{os.getpid()}_{uuid.uuid4().hex[:12]}.json")
        tfd = os.open(tmp_unit_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            os.fchmod(tfd, 0o600)
            written = 0
            while written < len(unit_raw_bytes):
                n = os.write(tfd, unit_raw_bytes[written:])
                if n <= 0:
                    raise OSError("short_write")
                written += n
            os.fsync(tfd)
        finally:
            os.close(tfd)

        this_script = os.path.realpath(os.path.abspath(__file__))
        inst_argv = [
            sys.executable, "-I", "-B", this_script,
            "install-fnos-unit",
            "--deploy-unit-file", tmp_unit_path,
            "--expected-unit-sha256", appr_unit_sha,
            "--approved-orders-file", appr_real,
            "--tenants-root", tenants_root,
            "--creds-root", creds_root,
            "--routes-file", routes_real,
            "--dispatcher-script", disp_real,
            "--register-shared-route",
            "--json",
        ]
        if legacy_root:
            inst_argv.extend(["--legacy-root", legacy_root])
        if str(getattr(args, "ctl_script", "") or "").strip():
            inst_argv.extend(["--ctl-script", str(args.ctl_script).strip()])
        if str(getattr(args, "bot_script", "") or "").strip():
            inst_argv.extend(["--bot-script", str(args.bot_script).strip()])

        pr = subprocess.run(
            inst_argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=25,
        )
        inst_doc = None
        try:
            raw_out = (pr.stdout or "").strip()
            if raw_out:
                cand = json.loads(raw_out)
                if isinstance(cand, dict):
                    inst_doc = cand
        except Exception:
            inst_doc = None

        if not inst_doc or inst_doc.get("kind") != FNOS_INSTALLED_RECEIPT_KIND:
            raise _FnosUnitError("conflict_install_failed", f"install_unparseable_rc:{pr.returncode}")
        inst_status = str(inst_doc.get("status") or "").strip()
        if pr.returncode != 0 or inst_doc.get("ok") is not True or inst_status not in ("installed_verified_on_fnos_disk", "idempotent_already_installed"):
            return _emit_remote_deploy_receipt(
                False,
                inst_status or "conflict_install_failed",
                req_meta,
                {"reason": str(inst_doc.get("reason") or inst_status or "install_rejected")[:120]},
            )

        # 5) Real disk readback of shared_menu_routes.json after install + route registration
        rb_routes, _, routes_sha, _ = _fnos_read_strict_0600_json(routes_real, "routes_file_readback", max_bytes=128 * 1024)
        rb_entry = (rb_routes.get("routes") or {}).get(cid) if isinstance(rb_routes.get("routes"), dict) else None
        if (
            not isinstance(rb_entry, dict)
            or rb_entry.get("loopback_host") != "127.0.0.1"
            or rb_entry.get("loopback_port") != port
            or rb_entry.get("account_id") != account_id
            or str(rb_entry.get("delivery_id") or "").strip().lower() != delivery_id
            or rb_entry.get("generation") != generation
        ):
            raise _FnosUnitError("conflict_post_install_route_readback_mismatch", "shared_menu_routes_readback_mismatch")

        return _emit_remote_deploy_receipt(
            True,
            inst_status,
            req_meta,
            {
                "workspace_file_count": int(inst_doc.get("workspace_file_count") or 0),
                "opencode_v2_sandbox_verified": bool(inst_doc.get("opencode_v2_sandbox_verified") is True),
                "shared_menu_route_registered": True,
                "routes_manifest_sha256": routes_sha,
            },
        )
    except _FnosUnitError as exc:
        return _emit_remote_deploy_receipt(False, exc.status, req_meta, {"reason": exc.reason})
    finally:
        if tmp_unit_path and os.path.lexists(tmp_unit_path) and not os.path.islink(tmp_unit_path):
            try:
                os.unlink(tmp_unit_path)
            except Exception:
                pass


def main():
    ap = argparse.ArgumentParser(description="live-guardian Full-Stack VIP Replication & Rapid Deployment CLI")
    sub = ap.add_subparsers(dest="subcmd", required=True)

    p_gk = sub.add_parser("gen-keys", help="Generate WireGuard keypairs + VLESS UUIDs for a new VIP customer")
    p_gk.add_argument("--client-id", required=True)
    p_gk.add_argument("--force", action="store_true")
    p_gk.set_defaults(func=cmd_gen_keys)

    p_de = sub.add_parser("deploy-exit", help="One-command remote bootstrap of a brand-new US Residential Exit box")
    p_de.add_argument("--client-id", required=True)
    p_de.add_argument("--ssh", required=True, help="SSH alias in .ssh/config (via ProxyJump mg2), e.g. e3")
    p_de.add_argument("--wg-ip", default="192.0.2.13")
    p_de.add_argument("--role", choices=["primary", "backup"], default="primary")
    p_de.add_argument("--relay-ips", required=True, help="Comma-separated authorized relay public IPs")
    p_de.set_defaults(func=cmd_deploy_exit)

    p_ap = sub.add_parser("add-exit-peer", help="Zero-downtime live hot-plug of a new VIP peer onto an existing shared US Exit")
    p_ap.add_argument("--client-id", required=True)
    p_ap.add_argument("--ssh", required=True, help="Existing Exit SSH alias, e.g. e2")
    p_ap.add_argument("--wg-ip", required=True, help="Unique /30 client IP (8n+2: 192.0.2.15, 192.0.2.18, ...)")
    p_ap.add_argument("--role", choices=["primary", "backup"], default="backup")
    p_ap.add_argument("--with-probe", action="store_true")
    p_ap.set_defaults(func=cmd_add_exit_peer)

    p_rl = sub.add_parser("deploy-relay", help="Idempotently provision 3x-ui Reality users + US-Exit chained outbounds + anti-abuse rules on relays")
    p_rl.add_argument("--client-id", required=True)
    p_rl.add_argument("--ssh", required=True, help="Comma-separated Relay SSH aliases (primary first, backup second), e.g. mg2,mg3")
    p_rl.add_argument("--e1-ip", required=True, help="Primary US Exit public IP")
    p_rl.add_argument("--e2-ip", required=True, help="Backup US Exit public IP")
    p_rl.add_argument("--inbound-port", type=int, default=443)
    p_rl.add_argument("--dry-run", action="store_true", help="Preview changes & extract Reality keys without modifying x-ui.db")
    p_rl.set_defaults(func=cmd_deploy_relay)

    p_dr = sub.add_parser("deploy-router", help="One-command remote provisioning of a customer OpenWrt router (13 identical features incl. PassWall2)")
    p_dr.add_argument("--client-id", required=True)
    p_dr.add_argument("--ssh", required=True, help="OpenWrt router SSH alias, e.g. router-vip002")
    p_dr.add_argument("--wan-if", default="eth1")
    p_dr.add_argument("--cake-bw-mbit", type=int, default=21)
    p_dr.add_argument("--r1-ip", default="", help="Auto-filled if deploy-relay ran")
    p_dr.add_argument("--r1-port", type=int, default=443)
    p_dr.add_argument("--r1-sni", default="")
    p_dr.add_argument("--r1-reality-pub", default="")
    p_dr.add_argument("--r1-short-id", default="")
    p_dr.add_argument("--r2-ip", default="", help="Auto-filled if deploy-relay ran")
    p_dr.add_argument("--r2-port", type=int, default=443)
    p_dr.add_argument("--r2-sni", default="")
    p_dr.add_argument("--r2-reality-pub", default="")
    p_dr.add_argument("--r2-short-id", default="")
    p_dr.add_argument("--e1-ip", required=True, help="Primary US Exit public IP")
    p_dr.add_argument("--e1-wg-ip", default="192.0.2.13")
    p_dr.add_argument("--e1-pub", default="", help="Auto-filled from <cid>.secrets.json if deploy-exit ran")
    p_dr.add_argument("--e2-ip", required=True, help="Backup US Exit public IP")
    p_dr.add_argument("--e2-wg-ip", default="192.0.2.15")
    p_dr.add_argument("--e2-pub", default="", help="Auto-filled from <cid>.secrets.json if add-exit-peer ran")
    p_dr.add_argument("--uuid-e1", default="")
    p_dr.add_argument("--uuid-e2", default="")
    p_dr.add_argument("--uuid-app", default="")
    p_dr.add_argument("--live-ssid", default="TK-Live-5G")
    p_dr.add_argument("--live-wifi-key", default="")
    p_dr.add_argument("--ops-webhook", default="")
    p_dr.set_defaults(func=cmd_deploy_router)

    p_on = sub.add_parser("onboard", help="Provision fnos VIP workspace, archive & register in guardian_config.json")
    p_on.add_argument("--client-id", required=True)
    p_on.add_argument("--display-name", default="")
    p_on.add_argument("--router-ssh", required=True)
    p_on.add_argument("--e1-ssh", required=True)
    p_on.add_argument("--e1-wg-ip", default="192.0.2.13")
    p_on.add_argument("--e1-name", default="主美国家宽A")
    p_on.add_argument("--e2-ssh", default="e2")
    p_on.add_argument("--e2-wg-ip", default="192.0.2.15")
    p_on.add_argument("--e2-name", default="备美国家宽B")
    p_on.add_argument("--relay-emails", default="")
    p_on.add_argument("--app-emails", default="")
    p_on.add_argument("--quota-gb", type=float, default=300.0)
    p_on.add_argument("--bw-mbps", type=int, default=25)
    p_on.add_argument("--wan-if", default="eth1")
    p_on.add_argument("--live-ssid", default="TK-Live-5G")
    p_on.add_argument("--daily-ssid", default="OpenWrt_5G")
    p_on.add_argument("--live-subnet", default="192.168.50.")
    p_on.add_argument("--daily-subnet", default="192.168.20.")
    p_on.add_argument("--chat-id", default="")
    p_on.add_argument("--chat-id-sha256", default="", help="Optional SHA-256 hex digest of bound Feishu chat_id (avoids plaintext chat_id in config)")
    p_on.add_argument("--account-id", type=int, default=None, help="Optional bound Auth order account_id")
    p_on.add_argument("--delivery-id", default="", help="Optional bound Auth order delivery_id UUID")
    p_on.add_argument("--generation", type=int, default=None, help="Optional bound Auth order generation")
    p_on.add_argument("--admin-open-ids", default="", help="Optional comma-separated authorized Feishu admin open_ids (ou_...)")
    p_on.add_argument("--app-id-sha256", default="", help="Optional independent Feishu App ID UTF-8 SHA-256")
    p_on.add_argument("--expected-bot-name", default="", help="Optional verified Feishu bot app_name")
    p_on.add_argument("--enterprise-tenant-key", default="", help="Optional Feishu enterprise tenant_key for scoped group claim")
    p_on.add_argument("--claim-code-sha256", default="", help="Optional SHA-256 hex of 20-char one-time group claim code")
    p_on.add_argument("--claim-expires-at-epoch", type=int, default=None, help="Optional epoch expiry for one-time group claim code")
    p_on.add_argument("--claim-max-attempts", type=int, default=5, help="Max failed claim attempts before invalidating code (default 5)")
    p_on.add_argument("--deploy-revision", type=int, default=None, help="Monotonic deploy revision within order generation")
    p_on.add_argument("--request-id", default="", help="Idempotent one-click request_id")
    p_on.add_argument("--device-worker-kex-public-key", default="", help="Optional V2.1 XR30 device worker X25519 public key")
    p_on.add_argument("--fnos-worker-kex-public-key", default="", help="Optional V2.1 fnOS worker X25519 public key")
    p_on.add_argument("--worker-socket-path", default="", help="Optional per-tenant private worker UDS path")
    p_on.add_argument("--allow-scoped-group-auto-claim", action="store_true", help="Explicit opt-in: allow feishu_ws_bot to auto-claim the exact pre-authorized group after official Feishu server membership readback (default OFF)")
    p_on.add_argument("--sample-guard", action="store_true", help="Provision isolated test-sample workspace (UNKNOWN initial metrics; remote probes/writes/AI disabled)")
    p_on.add_argument("--disabled", action="store_true")
    p_on.add_argument("--update-existing", action="store_true")
    p_on.add_argument("--verify-ssh", action="store_true")
    p_on.add_argument("--backfill", action="store_true")
    p_on.set_defaults(func=cmd_onboard)

    p_sy = sub.add_parser("sync", help="Sync master templates into one or all VIP workspaces")
    p_sy.add_argument("--client-id", default="")
    p_sy.add_argument("--all", action="store_true")
    p_sy.add_argument("--model", default="")
    p_sy.add_argument("--dry-run", action="store_true")
    p_sy.set_defaults(func=cmd_sync)

    p_ck = sub.add_parser("check", help="Audit workspace isolation, template kits, 2X session traffic & SSH health")
    p_ck.add_argument("--client-id", default="")
    p_ck.add_argument("--verify-ssh", action="store_true")
    p_ck.set_defaults(func=cmd_check)

    p_pr = sub.add_parser("print-node-setup", help="Print .ssh/config stanzas and WireGuard /30 allocation table")
    p_pr.add_argument("--client-id", required=True)
    p_pr.add_argument("--router-tailscale-ip", default="100.x.y.z")
    p_pr.add_argument("--e1-ssh", default="e3")
    p_pr.add_argument("--e1-public-ip", default="")
    p_pr.add_argument("--e1-wg-ip", default="192.0.2.13")
    p_pr.add_argument("--e2-ssh", default="e2")
    p_pr.add_argument("--e2-wg-ip", default="192.0.2.15")
    p_pr.set_defaults(func=cmd_print_node_setup)

    p_qt = sub.add_parser("quota", help="Monthly quota renewal/top-up or cycle reset + cross-relay auto-re-enable")
    p_qt.add_argument("--client-id", required=True)
    p_qt.add_argument("--add-gb", type=float, default=0.0, help="Add +N GB to current quota_total_gb")
    p_qt.add_argument("--set-gb", type=float, default=None, help="Set quota_total_gb to N GB")
    p_qt.add_argument("--reset-cycle", action="store_true", help="Zero 3x-ui up/down counters for a fresh monthly cycle")
    p_qt.set_defaults(func=cmd_quota)

    p_su = sub.add_parser("suspend", help="Pause an expired/churned VIP customer (stops router polling & disables relay access)")
    p_su.add_argument("--client-id", required=True)
    p_su.add_argument("--force", action="store_true")
    p_su.set_defaults(func=cmd_lifecycle)

    p_re = sub.add_parser("resume", help="Resume a suspended VIP customer across fnos & relays")
    p_re.add_argument("--client-id", required=True)
    p_re.set_defaults(func=cmd_lifecycle)

    p_all = sub.add_parser("provision-all", help="Composite 1->5 pipeline reusing original onboard_vip_customer steps (skips verified existing resources; honest pending/blocked)")
    p_all.add_argument("--client-id", required=True)
    p_all.add_argument("--display-name", default="")
    p_all.add_argument("--router-ssh", default="router-sample-local")
    p_all.add_argument("--e1-ssh", default="e1-sample-local")
    p_all.add_argument("--e1-wg-ip", default="")
    p_all.add_argument("--e1-name", default="主美国家宽A")
    p_all.add_argument("--e2-ssh", default="e2-sample-local")
    p_all.add_argument("--e2-wg-ip", default="")
    p_all.add_argument("--e2-name", default="备美国家宽B")
    p_all.add_argument("--relay-emails", default="")
    p_all.add_argument("--app-emails", default="")
    p_all.add_argument("--quota-gb", type=float, default=0.0)
    p_all.add_argument("--bw-mbps", type=int, default=21)
    p_all.add_argument("--wan-if", default="eth1")
    p_all.add_argument("--live-ssid", default="TK-Live-5G")
    p_all.add_argument("--daily-ssid", default="OpenWrt_5G")
    p_all.add_argument("--live-subnet", default="192.168.50.")
    p_all.add_argument("--daily-subnet", default="192.168.20.")
    p_all.add_argument("--chat-id-sha256", default="")
    p_all.add_argument("--account-id", type=int, default=None)
    p_all.add_argument("--delivery-id", default="")
    p_all.add_argument("--generation", type=int, default=None)
    p_all.add_argument("--admin-open-ids", default="")
    p_all.add_argument("--app-id-sha256", default="")
    p_all.add_argument("--expected-bot-name", default="")
    p_all.add_argument("--enterprise-tenant-key", default="")
    p_all.add_argument("--claim-code-sha256", default="")
    p_all.add_argument("--claim-expires-at-epoch", type=int, default=None)
    p_all.add_argument("--claim-max-attempts", type=int, default=5)
    p_all.add_argument("--deploy-revision", type=int, default=None)
    p_all.add_argument("--request-id", default="")
    p_all.add_argument("--device-worker-kex-public-key", default="")
    p_all.add_argument("--fnos-worker-kex-public-key", default="")
    p_all.add_argument("--worker-socket-path", default="")
    p_all.add_argument("--device-id", default="")
    p_all.add_argument("--worker-key-version", type=int, default=None)
    p_all.add_argument("--worker-env", default="")
    p_all.add_argument("--worker-receiver-id", default="")
    p_all.add_argument("--fnos-worker-private-key-file", default="")
    p_all.add_argument("--gateway-proof-secret-file", default="")
    p_all.add_argument("--allowed-xr30-ip", default="")
    p_all.add_argument("--allow-offline-loopback-test", action="store_true")
    p_all.add_argument("--enable-passive-collector", action="store_true")
    p_all.add_argument("--allow-generation-upgrade", action="store_true")
    p_all.add_argument("--allow-scoped-group-auto-claim", action="store_true")
    p_all.add_argument("--isolated-menu-port", type=int, default=None)
    p_all.add_argument("--public-menu-base-url", default="", help="Optional server-approved shared HTTPS base URL (e.g. https://<host>:8443); never from web UI")
    p_all.add_argument("--sample-guard", action="store_true")
    p_all.add_argument("--existing-keys-on-device", action="store_true")
    p_all.add_argument("--existing-exit-wg", action="store_true")
    p_all.add_argument("--exit-20col-enabled", action="store_true")
    p_all.add_argument("--existing-relay-identities", action="store_true")
    p_all.add_argument("--existing-router-applied", action="store_true")
    p_all.add_argument("--disabled", action="store_true")
    p_all.add_argument("--verify-ssh", action="store_true")
    p_all.add_argument("--backfill", action="store_true")
    p_all.add_argument("--json", action="store_true")
    p_all.set_defaults(func=cmd_provision_all)

    p_fu = sub.add_parser(
        "install-fnos-unit",
        help="Manager-only fnOS single-entry install / idempotent continuation from a secret-free Auth deploy unit (requires independent fnOS approval)",
    )
    p_fu.add_argument("--deploy-unit-file", required=True, help="0600 secret-free fnos_deploy_unit_<cid>.json generated by Auth")
    p_fu.add_argument("--approved-orders-file", required=True, help="Independent fnOS 0600 xr30_fnos_approved_route_orders_v1 approval file (unit never self-authorizes)")
    p_fu.add_argument("--tenants-root", required=True, help="0700 isolated fnOS tenants root (e.g. /vol1/1000/xr30-tenants)")
    p_fu.add_argument("--creds-root", required=True, help="0700 private creds root separate from tenants-root & vip-workspaces")
    p_fu.add_argument(
        "--expected-unit-sha256",
        required=True,
        help="REQUIRED 64-hex file SHA-256 read from the authorized Auth order card (never computed locally from the incoming file)",
    )
    p_fu.add_argument("--legacy-root", default="", help="Optional existing legacy root (e.g. $HOME/.local/xr30-fsx) for read-only collision protection")
    p_fu.add_argument("--routes-file", default="", help="Optional 0600 shared_menu_routes.json for port/base-url collision check (and optional route registration)")
    p_fu.add_argument("--register-shared-route", action="store_true", help="Explicit manager opt-in: register route via feishu_menu_dispatcher.py seed-route AFTER workspace readback passes")
    p_fu.add_argument("--dispatcher-script", default="", help="Path to feishu_menu_dispatcher.py (required only with --register-shared-route)")
    p_fu.add_argument("--ctl-script", default="", help="Optional fsx_fnos_ctl.py path for rendering next-step commands")
    p_fu.add_argument("--bot-script", default="", help="Optional feishu_ws_bot.py path for rendering next-step commands")
    p_fu.add_argument("--json", action="store_true")
    p_fu.set_defaults(func=cmd_install_fnos_unit)

    p_ad = sub.add_parser(
        "approve-deploy-unit",
        help="Manager-only local helper on fnOS to record one independent pre-approved remote deploy unit (pins device commitment + complete unit SHA)",
    )
    p_ad.add_argument("--approved-deploy-units-file", required=True, help="0600 xr30_fnos_approved_deploy_units_v1 file inside a 0700 directory")
    p_ad.add_argument("--client-id", required=True)
    p_ad.add_argument("--account-id", type=int, required=True)
    p_ad.add_argument("--delivery-id", required=True)
    p_ad.add_argument("--generation", type=int, required=True)
    p_ad.add_argument("--device-id", required=True, help="Authoritative order device ID")
    p_ad.add_argument("--device-binding-commitment", required=True, help="Authoritative 64-hex device pairing commitment SHA-256")
    p_ad.add_argument("--loopback-port", type=int, required=True)
    p_ad.add_argument("--chat-id-sha256", required=True)
    p_ad.add_argument("--app-id-sha256", required=True)
    p_ad.add_argument("--expected-unit-sha256", required=True, help="REQUIRED 64-hex file SHA-256 read from the authorized Auth order card")
    p_ad.set_defaults(func=cmd_approve_deploy_unit)

    p_rd = sub.add_parser(
        "receive-deploy-unit",
        help="Dedicated deploy-only receiver supporting Stage 2 Ed25519 signed auto-receive and legacy manual pre-approval fallback",
    )
    p_rd.add_argument("--approved-deploy-units-file", default="", help="Optional legacy/emergency 0600 xr30_fnos_approved_deploy_units_v1 file (required only for unsigned pushes)")
    p_rd.add_argument("--trust-keys-file", default="", help="0600 xr30_fnos_deploy_trust_keys_v1 Ed25519 trusted Auth public key ring for automatic signed deploy verification")
    p_rd.add_argument("--deploy-ledger-file", default="", help="0600 xr30_fnos_deploy_ledger_v1 persistent anti-replay/anti-downgrade/idempotency ledger")
    p_rd.add_argument("--tenants-root", required=True, help="Fixed 0700 fnOS tenants root")
    p_rd.add_argument("--creds-root", required=True, help="Fixed 0700 fnOS private creds root outside vip-workspaces")
    p_rd.add_argument("--staging-dir", required=True, help="Fixed 0700 private staging dir for temporary unit bytes (cleaned in finally)")
    p_rd.add_argument("--routes-file", required=True, help="Fixed 0600 shared_menu_routes.json path")
    p_rd.add_argument("--dispatcher-script", required=True, help="Fixed feishu_menu_dispatcher.py path")
    p_rd.add_argument("--legacy-root", default="", help="Optional existing legacy root (e.g. $HOME/.local/xr30-fsx) for read-only collision protection")
    p_rd.add_argument("--worker-routes-file", default="", help="Optional 0600 xr30_worker_gateway_routes_v1 manifest for shared worker gateway upsert")
    p_rd.add_argument("--worker-dispatcher-script", default="", help="Optional xr30_worker_dispatcher.py path for candidate validation before swap")
    p_rd.add_argument("--allowed-xr30-ip", default="", help="Allowed XR30 Tailscale IP (or 127.0.0.1 with --allow-offline-loopback-test)")
    p_rd.add_argument("--allow-offline-loopback-test", action="store_true", help="Explicit offline test flag ONLY for 127.0.0.1 worker gateway validation")
    p_rd.add_argument("--allow-isolated-nonprod-tailscale-port", type=int, default=0, help="Explicit non-prod isolated Tailscale worker port (e.g. 28472; default 0 keeps strict :28462)")
    p_rd.add_argument("--ctl-script", default="", help="Optional fsx_fnos_ctl.py path")
    p_rd.add_argument("--bot-script", default="", help="Optional feishu_ws_bot.py path")
    p_rd.set_defaults(func=cmd_receive_deploy_unit)

    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
