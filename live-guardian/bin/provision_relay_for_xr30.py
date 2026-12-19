#!/usr/bin/env python3
"""
One-Command 3x-ui Relay Node Onboarding for Multi-Customer XR30 V2.1 (`provision_relay_for_xr30.py`)

Zero third-party dependencies (Python 3.11 stdlib).
Prepares an existing or newly installed standard 3x-ui Relay VPS for XR30 One-Click provisioning
WITHOUT modifying `/etc/x-ui/x-ui.db` or restarting `x-ui.service`:
  1. Installs read-only multi-tenant passive responder (`/usr/local/bin/nsp-xr30-passive-v2` +
     `/opt/nsp-stage4-outer/nsp-outer-relay-ro-idle.py`)
  2. Installs 4-end tenant registrar (`/opt/nsp-stage4-outer/nsp-four-end-tenant-register.py`)
  3. Auto-discovers & authorizes restricted `authorized_keys` (`fnOS` passive probe & `auth-service` registrar)
  4. Detects real WAN IPv4 on the relay and backfills `xui_nodes.relay_ip` in SQLite if empty / `127.0.0.1`
  5. Auto-wires `stage2_oneclick_delivery` (`fourEndRemoteTransport.relaysByNodeId[str(nodeId)]`)
     and `fnOS` `outer_ssh_config` + `outer_known_hosts` (hot-reloaded by `auth-service`, zero restart)
  6. Automatically syncs the relay's public IPv4 into `@relay_ips` (`table inet nsp_fw` live +
     `/etc/nftables.conf` persistent) across all registered US residential exits via `R11` jump,
     preventing firewall packet drops when pairing a newly added relay with existing residential servers!

Never prints raw public IPs or secrets to stdout.
"""
import argparse
import base64
import hashlib
import ipaddress
import json
import os
import re
import shlex
import sqlite3
import subprocess
import sys


def inject_relay_ip_into_nft_conf(conf_text: str, new_ip: str) -> tuple[str, bool]:
    """
    Idempotently adds `new_ip` to `set relay_ips { ... }` inside `/etc/nftables.conf`.
    Supports both populated (`elements = { ... }`) and empty (`type ipv4_addr` without `elements`) sets.
    Returns `(updated_text, changed)`.
    """
    canon_ip = str(ipaddress.IPv4Address(new_ip.strip()))
    m = re.search(r"set\s+relay_ips\s*\{", conf_text)
    if not m:
        return conf_text, False
    open_brace_idx = conf_text.find("{", m.start())
    depth = 0
    close_brace_idx = -1
    for idx in range(open_brace_idx, len(conf_text)):
        ch = conf_text[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                close_brace_idx = idx
                break
    if close_brace_idx < 0:
        return conf_text, False
    body = conf_text[open_brace_idx + 1 : close_brace_idx]
    existing_ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", body)
    if canon_ip in existing_ips:
        return conf_text, False
    em = re.search(r"(elements\s*=\s*\{)([^}]*)(\})", body, re.DOTALL)
    if em:
        inner = em.group(2).strip().rstrip(",").strip()
        new_inner = f" {inner}, {canon_ip} " if inner else f" {canon_ip} "
        new_body = body[: em.start()] + em.group(1) + new_inner + em.group(3) + body[em.end() :]
    else:
        indent = "\t\t" if "\t" in body else "    "
        new_body = body.rstrip() + f"\n{indent}elements = {{ {canon_ip} }}\n  "
    updated = conf_text[: open_brace_idx + 1] + new_body + conf_text[close_brace_idx:]
    return updated, True


REMOTE_RELAY_BOOTSTRAP_PY = r'''
import base64, hashlib, json, os, subprocess, sys

cfg = json.loads(sys.stdin.read())
db_path = cfg["remoteDbPath"]
outer_ro_src = cfg["outerRoScriptSource"]
outer_disp_src = cfg["outerDispatchSource"]
outer_reg_src = cfg["outerRegisterSource"]
fnos_pub = (cfg.get("fnosOuterPubkey") or "").strip()
auth_reg_pub = (cfg.get("authRegisterPubkey") or "").strip()
admin_ssh_pub = (cfg.get("adminSshPubkey") or "").strip()

def write_file(path: str, content: str, mode: int = 0o700):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.fchmod(fd, mode)
        os.write(fd, content.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    os.chmod(path, mode)

if not os.path.isfile(db_path):
    raise RuntimeError(f"3x-ui database not found at {db_path}")

os.makedirs("/etc/nsp-outer-ro/tenants.d", mode=0o700, exist_ok=True)
os.chmod("/etc/nsp-outer-ro/tenants.d", 0o700)
os.makedirs("/opt/nsp-stage4-outer", mode=0o700, exist_ok=True)
os.chmod("/opt/nsp-stage4-outer", 0o700)

write_file("/opt/nsp-stage4-outer/nsp-outer-relay-ro-idle.py", outer_ro_src, 0o700)
write_file("/opt/nsp-stage4-outer/nsp-passive-v2-dispatch.py", outer_disp_src, 0o700)
write_file(
    "/usr/local/bin/nsp-xr30-passive-v2",
    "#!/bin/sh\nexec /usr/bin/python3 -I -B /opt/nsp-stage4-outer/nsp-passive-v2-dispatch.py --node-kind relay --script /opt/nsp-stage4-outer/nsp-outer-relay-ro-idle.py\n",
    0o700,
)
write_file("/opt/nsp-stage4-outer/nsp-four-end-tenant-register.py", outer_reg_src, 0o700)
write_file(
    "/usr/local/bin/nsp-xr30-4end-register",
    "#!/bin/sh\nexec /usr/bin/python3 -I -B /opt/nsp-stage4-outer/nsp-four-end-tenant-register.py --role RELAY --tenants-dir /etc/nsp-outer-ro/tenants.d\n",
    0o700,
)

if fnos_pub or auth_reg_pub or admin_ssh_pub:
    os.makedirs("/root/.ssh", mode=0o700, exist_ok=True)
    ak_path = "/root/.ssh/authorized_keys"
    existing_ak = open(ak_path, "r", encoding="utf-8").read() if os.path.isfile(ak_path) else ""
    ak_lines = existing_ak.splitlines()
    changed = False
    admin_key_body = " ".join(admin_ssh_pub.split()[:2]) if admin_ssh_pub else ""
    fnos_key_body = " ".join(fnos_pub.split()[:2]) if fnos_pub else ""
    auth_key_body = " ".join(auth_reg_pub.split()[:2]) if auth_reg_pub else ""
    if admin_key_body and admin_key_body not in existing_ak:
        ak_lines.append(admin_ssh_pub)
        changed = True
    if fnos_key_body and fnos_key_body != admin_key_body and fnos_key_body not in existing_ak:
        ak_lines.append(
            f'restrict,no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-user-rc,command="/usr/local/bin/nsp-xr30-passive-v2" {fnos_pub}'
        )
        changed = True
    if auth_key_body and auth_key_body != admin_key_body and auth_key_body not in existing_ak:
        ak_lines.append(
            f'restrict,no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-user-rc,command="/usr/local/bin/nsp-xr30-4end-register" {auth_reg_pub}'
        )
        changed = True
    if changed:
        write_file(ak_path, "\n".join(ak_lines) + "\n", 0o600)

wan_if = subprocess.check_output(
    ["sh", "-c", "ip -4 route show default | awk '{for(i=1;i<=NF;i++) if($i==\"dev\"){print $(i+1); exit}}'"],
    text=True,
).strip() or "eth0"
wan_ip = subprocess.check_output(
    ["sh", "-c", f"ip -4 addr show dev {wan_if} scope global | awk '/inet /{{split($2,a,\"/\"); print a[1]; exit}}'"],
    text=True,
).strip()

hk_parts = open("/etc/ssh/ssh_host_ed25519_key.pub", "r", encoding="utf-8").read().split()
hk_type, hk_b64 = hk_parts[0], hk_parts[1]
hk_sha256 = hashlib.sha256(base64.b64decode(hk_b64)).hexdigest()

print("RELAY_BOOTSTRAP_RESULT=" + json.dumps({
    "ok": True,
    "remoteDbPath": db_path,
    "wanIp": wan_ip,
    "hostKeyType": hk_type,
    "hostKeyBase64": hk_b64,
    "hostKeySha256": hk_sha256,
}))
'''


REMOTE_EXIT_WHITELIST_SYNC_PY = r'''
import ipaddress, json, os, re, subprocess, sys

req = json.loads(sys.stdin.read())
canon_ip = str(ipaddress.IPv4Address(req["relayIp"].strip()))

live_added = False
has_nsp_fw = subprocess.run(["nft", "list", "table", "inet", "nsp_fw"], capture_output=True).returncode == 0
if has_nsp_fw:
    subprocess.run(["nft", "add", "element", "inet", "nsp_fw", "relay_ips", "{", canon_ip, "}"], check=True, capture_output=True)
    live_added = True

persisted = False
conf_p = "/etc/nftables.conf"
if os.path.isfile(conf_p):
    txt = open(conf_p, "r", encoding="utf-8").read()
    m = re.search(r"set\s+relay_ips\s*\{", txt)
    if m:
        ob = txt.find("{", m.start())
        depth = 0
        cb = -1
        for idx in range(ob, len(txt)):
            if txt[idx] == "{":
                depth += 1
            elif txt[idx] == "}":
                depth -= 1
                if depth == 0:
                    cb = idx
                    break
        if cb > ob:
            body = txt[ob + 1 : cb]
            existing_ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", body)
            if canon_ip not in existing_ips:
                em = re.search(r"(elements\s*=\s*\{)([^}]*)(\})", body, re.DOTALL)
                if em:
                    inner = em.group(2).strip().rstrip(",").strip()
                    new_inner = f" {inner}, {canon_ip} " if inner else f" {canon_ip} "
                    new_body = body[:em.start()] + em.group(1) + new_inner + em.group(3) + body[em.end():]
                else:
                    indent = "\t\t" if "\t" in body else "    "
                    new_body = body.rstrip() + f"\n{indent}elements = {{ {canon_ip} }}\n  "
                updated = txt[:ob + 1] + new_body + txt[cb:]
                st_mode = os.stat(conf_p).st_mode & 0o777
                tmp_p = f"{conf_p}.tmp.{os.getpid()}"
                with open(tmp_p, "w", encoding="utf-8") as tf:
                    tf.write(updated)
                os.chmod(tmp_p, st_mode)
                subprocess.run(["nft", "-c", "-f", tmp_p], check=True, capture_output=True)
                os.replace(tmp_p, conf_p)
                persisted = True
            else:
                persisted = True

print(json.dumps({"ok": True, "liveWhitelisted": live_added, "persisted": persisted}))
'''


def _atomic_write_0600(path: str, content: str) -> None:
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, content.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    os.chmod(path, 0o600)


def _build_fnos_ssh_cmd(s2_doc: dict | None, fnos_ssh_arg: str) -> list[str] | None:
    if fnos_ssh_arg.strip():
        return ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", fnos_ssh_arg.strip()]
    rf = (s2_doc or {}).get("remoteFnosSsh") if isinstance(s2_doc, dict) else None
    if isinstance(rf, dict) and rf.get("sshHost"):
        return [
            rf.get("sshBin", "ssh"),
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=15",
            "-o", f"UserKnownHostsFile={rf['knownHostsFilePath']}",
            "-i", rf["identityFilePath"],
            "-p", str(rf.get("sshPort", 22)),
            f"{rf.get('sshUser', 'root')}@{rf['sshHost']}",
        ]
    try:
        pr = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "fnos-monitor", "true"],
            capture_output=True, timeout=8,
        )
        if pr.returncode == 0:
            return ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "fnos-monitor"]
    except Exception:
        pass
    return None


def _resolve_local_ssh_pubkey(key_or_pub_path: str) -> str:
    if not key_or_pub_path:
        return ""
    p = os.path.expanduser(key_or_pub_path.strip())
    if p.endswith(".pub") and os.path.isfile(p):
        return open(p, "r", encoding="utf-8").read().strip()
    if os.path.isfile(p + ".pub"):
        return open(p + ".pub", "r", encoding="utf-8").read().strip()
    if os.path.isfile(p):
        try:
            pr = subprocess.run(["ssh-keygen", "-y", "-f", p], capture_output=True, text=True, timeout=5)
            if pr.returncode == 0 and pr.stdout.strip().startswith("ssh-"):
                return pr.stdout.strip()
        except Exception:
            pass
    return ""


def _auto_discover_fnos_outer_pubkey(fnos_cmd: list[str] | None, fnos_outer_cfg_path: str) -> str:
    if not fnos_cmd or not fnos_outer_cfg_path:
        return ""
    probe_py = (
        "import os, re, subprocess, sys\n"
        "cfg_p = sys.stdin.read().strip()\n"
        "if not os.path.isfile(cfg_p): sys.exit(0)\n"
        "txt = open(cfg_p, 'r', encoding='utf-8').read()\n"
        "m = re.search(r'(?mi)^\\s*IdentityFile\\s+(\\S+)', txt)\n"
        "if not m: sys.exit(0)\n"
        "priv_p = os.path.expanduser(m.group(1).strip().strip('\"').strip(\"'\"))\n"
        "pub_p = priv_p + '.pub'\n"
        "if os.path.isfile(pub_p):\n"
        "    sys.stdout.write(open(pub_p, 'r', encoding='utf-8').read().strip())\n"
        "elif os.path.isfile(priv_p):\n"
        "    pr = subprocess.run(['ssh-keygen', '-y', '-f', priv_p], capture_output=True, text=True)\n"
        "    if pr.returncode == 0: sys.stdout.write(pr.stdout.strip())\n"
    )
    try:
        pr = subprocess.run(
            [*fnos_cmd, f"python3 -c {shlex.quote(probe_py)}"],
            input=fnos_outer_cfg_path, text=True, capture_output=True, timeout=12,
        )
        if pr.returncode == 0 and pr.stdout.strip().startswith("ssh-"):
            return pr.stdout.strip()
    except Exception:
        pass
    return ""


def _sync_relay_ip_to_existing_exits(ft: dict, relay_ip: str, admin_ssh_identity: str = "") -> int:
    jumps = ft.get("jumpHosts") or {}
    ssh_bin = str(ft.get("sshBin") or "/usr/bin/ssh")
    use_admin_key = bool(admin_ssh_identity and os.path.isfile(os.path.expanduser(admin_ssh_identity)))
    eff_admin_key = os.path.expanduser(admin_ssh_identity) if use_admin_key else ""
    seen_targets = set()
    candidates = []
    for role in ("E1", "E2"):
        n = (ft.get("nodes") or {}).get(role)
        if isinstance(n, dict):
            candidates.append(n)
    for n in (ft.get("exitsByHostId") or {}).values():
        if isinstance(n, dict):
            candidates.append(n)

    synced = 0
    for spec in candidates:
        h = str(spec.get("sshHost") or "").strip()
        p = int(spec.get("sshPort") or 22)
        if not h or (h, p) in seen_targets:
            continue
        seen_targets.add((h, p))
        j_alias = str(spec.get("requiredJumpAlias") or "").strip()
        jump = jumps.get(j_alias) if j_alias else None
        if use_admin_key:
            argv = [
                ssh_bin,
                "-o", "BatchMode=yes",
                "-o", "StrictHostKeyChecking=accept-new",
                "-o", "ConnectTimeout=12",
                "-i", eff_admin_key,
                "-p", str(p),
            ]
            if isinstance(jump, dict) and jump.get("sshHost"):
                argv.extend(["-J", f"{jump.get('sshUser') or 'root'}@{jump['sshHost']}:{int(jump.get('sshPort') or 22)}"])
        else:
            argv = [
                ssh_bin, "-F", "/dev/null",
                "-o", "BatchMode=yes",
                "-o", "StrictHostKeyChecking=yes",
                "-o", f"UserKnownHostsFile={spec['knownHostsFilePath']}",
                "-o", "IdentitiesOnly=yes",
                "-o", "ConnectTimeout=12",
                "-i", spec["identityFilePath"],
                "-p", str(p),
            ]
            if isinstance(jump, dict) and jump.get("sshHost"):
                jcmd = (
                    f"{ssh_bin} -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes "
                    f"-o UserKnownHostsFile={jump['knownHostsFilePath']} -o IdentitiesOnly=yes "
                    f"-o ConnectTimeout=10 -i {jump['identityFilePath']} -p {int(jump.get('sshPort') or 22)} "
                    f"-W %h:%p -- {jump.get('sshUser') or 'root'}@{jump['sshHost']}"
                )
                argv.extend(["-o", f"ProxyCommand={jcmd}", "-o", "ProxyJump=none"])
        argv.extend([
            "--",
            f"{spec.get('sshUser') or 'root'}@{h}",
            f"python3 -c {shlex.quote(REMOTE_EXIT_WHITELIST_SYNC_PY)}",
        ])
        pr = subprocess.run(argv, input=json.dumps({"relayIp": relay_ip}), text=True, capture_output=True, timeout=25)
        if pr.returncode == 0:
            synced += 1
    return synced


def main() -> int:
    ap = argparse.ArgumentParser(description="One-command 3x-ui Relay onboarding for XR30 One-Click")
    ap.add_argument("--ssh-target", required=True, help="root@<relay_ip>")
    ap.add_argument("--ssh-port", type=int, default=22)
    ap.add_argument("--ssh-identity", default=os.path.expanduser("~/.ssh/id_ed25519"))
    ap.add_argument("--fnos-ssh", default="", help="Optional fnOS SSH target/alias (auto-detected from remoteFnosSsh or fnos-monitor)")
    ap.add_argument("--node-id", type=int, default=0, help="xui_nodes.id in NSP SQLite (or pass --node-code)")
    ap.add_argument("--node-code", default="", help="xui_nodes.code in NSP SQLite (alternative to --node-id)")
    ap.add_argument("--remote-db-path", default="/etc/x-ui/x-ui.db", help="3x-ui SQLite DB path on relay (default /etc/x-ui/x-ui.db)")
    ap.add_argument("--fnos-outer-ro-pubkey-file", default="", help="Optional fnOS outer read-only SSH .pub file (auto-discovered if omitted)")
    ap.add_argument("--auth-register-pubkey-file", default="", help="Optional Auth 4-end registrar SSH .pub file (defaults to <ssh-identity>.pub)")
    ap.add_argument("--register-sqlite", default="", help="Optional NSP SQLite DB path (resolves --node-code & backfills relay_ip)")
    ap.add_argument("--register-creds-dir", default="", help="Optional NSP 0700 credentials dir (auto-updates stage2_oneclick_delivery, fnOS SSH & exit firewalls)")
    ap.add_argument("--skip-exit-firewall-sync", action="store_true", help="Skip pushing this relay's IP into @relay_ips on existing residential exits")
    args = ap.parse_args()

    node_id = args.node_id
    ssh_user = args.ssh_target.strip().split("@")[0] if "@" in args.ssh_target else "root"
    ssh_host = args.ssh_target.strip().split("@")[-1]
    cdir = os.path.abspath(args.register_creds_dir) if args.register_creds_dir else ""

    if args.register_sqlite:
        with sqlite3.connect(args.register_sqlite) as db:
            if node_id <= 0 and args.node_code.strip():
                row = db.execute("SELECT id, relay_ip FROM xui_nodes WHERE lower(code) = lower(?) LIMIT 1", (args.node_code.strip(),)).fetchone()
                if not row:
                    sys.stderr.write(f"ERROR: xui_nodes code={args.node_code} not found in SQLite\n")
                    return 2
                node_id = int(row[0])
            elif node_id <= 0 and ssh_host:
                rows = db.execute(
                    "SELECT id FROM xui_nodes WHERE trim(COALESCE(relay_ip, '')) = ? OR lower(trim(COALESCE(public_host, ''))) = lower(?)",
                    (ssh_host.strip(), ssh_host.strip()),
                ).fetchall()
                if len(rows) == 1:
                    node_id = int(rows[0][0])
            elif node_id > 0:
                row = db.execute("SELECT id FROM xui_nodes WHERE id = ? LIMIT 1", (node_id,)).fetchone()
                if not row:
                    sys.stderr.write(f"ERROR: xui_nodes id={node_id} not found in SQLite\n")
                    return 2

    if node_id <= 0 and cdir:
        sys.stderr.write("ERROR: specify --node-id (or --node-code / matching relay_ip in --register-sqlite) when using --register-creds-dir\n")
        return 2

    s2_doc = None
    s2_path = os.path.join(cdir, "stage2_oneclick_delivery") if cdir else ""
    if s2_path and os.path.isfile(s2_path):
        s2_doc = json.loads(open(s2_path, "r", encoding="utf-8").read())

    fnos_cmd = _build_fnos_ssh_cmd(s2_doc, args.fnos_ssh)
    fnos_outer_cfg_p = ((s2_doc or {}).get("fourEndRemoteTransport") or {}).get("fnosOuterSshConfigPath", "") if isinstance(s2_doc, dict) else ""

    here = os.path.dirname(os.path.abspath(__file__))
    outer_dir = os.path.join(os.path.dirname(here), "固定只读返回端")
    outer_ro_src = open(os.path.join(outer_dir, "nsp-outer-relay-ro-idle.py"), "r", encoding="utf-8").read()
    outer_disp_src = open(os.path.join(outer_dir, "nsp-passive-v2-dispatch.py"), "r", encoding="utf-8").read()
    outer_reg_src = open(os.path.join(outer_dir, "nsp-four-end-tenant-register.py"), "r", encoding="utf-8").read()

    if args.fnos_outer_ro_pubkey_file:
        fnos_pub = open(args.fnos_outer_ro_pubkey_file, "r", encoding="utf-8").read().strip()
    else:
        fnos_pub = _auto_discover_fnos_outer_pubkey(fnos_cmd, fnos_outer_cfg_p)

    tmpl_reg_id = (
        (((s2_doc or {}).get("fourEndRemoteTransport") or {}).get("nodes") or {}).get("R1", {}).get("identityFilePath", "")
        if isinstance(s2_doc, dict)
        else ""
    )
    eff_ssh_identity = os.path.expanduser(args.ssh_identity)
    if not os.path.isfile(eff_ssh_identity) and tmpl_reg_id and os.path.isfile(os.path.expanduser(tmpl_reg_id)):
        eff_ssh_identity = os.path.expanduser(tmpl_reg_id)
    admin_ssh_pub = _resolve_local_ssh_pubkey(eff_ssh_identity)
    if args.auth_register_pubkey_file:
        auth_reg_pub = _resolve_local_ssh_pubkey(args.auth_register_pubkey_file)
    elif tmpl_reg_id:
        auth_reg_pub = _resolve_local_ssh_pubkey(tmpl_reg_id)
    else:
        auth_reg_pub = ""
    if auth_reg_pub and admin_ssh_pub and " ".join(auth_reg_pub.split()[:2]) == " ".join(admin_ssh_pub.split()[:2]):
        auth_reg_pub = ""

    payload = json.dumps({
        "remoteDbPath": args.remote_db_path.strip(),
        "outerRoScriptSource": outer_ro_src,
        "outerDispatchSource": outer_disp_src,
        "outerRegisterSource": outer_reg_src,
        "fnosOuterPubkey": fnos_pub,
        "authRegisterPubkey": auth_reg_pub,
        "adminSshPubkey": admin_ssh_pub,
    })

    init_ssh_pass = os.environ.get("NSP_BOOTSTRAP_SSH_PASSWORD", "").strip("\r\n")
    if init_ssh_pass:
        if here not in sys.path:
            sys.path.insert(0, here)
        from nsp_ssh_bootstrap import ensure_ssh_pubkey_installed
        ensure_ssh_pubkey_installed(
            ssh_target=args.ssh_target.strip(),
            ssh_port=int(args.ssh_port),
            ssh_identity=eff_ssh_identity,
            ssh_password=init_ssh_pass,
        )

    res = subprocess.run(
        [
            "ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=15",
            "-i", eff_ssh_identity, "-p", str(args.ssh_port),
            args.ssh_target.strip(),
            f"python3 -c {shlex.quote(REMOTE_RELAY_BOOTSTRAP_PY)}",
        ],
        input=payload,
        capture_output=True,
        text=True,
        timeout=120,
    )
    if res.returncode != 0:
        sys.stderr.write(f"ERROR: remote relay bootstrap failed (rc={res.returncode})\n")
        return 1

    marker = "RELAY_BOOTSTRAP_RESULT="
    line = next((ln for ln in reversed(res.stdout.splitlines()) if ln.startswith(marker)), "")
    if not line:
        sys.stderr.write("ERROR: bootstrap marker missing from remote output\n")
        return 1
    parsed = json.loads(line[len(marker):])

    detected_relay_ip = ""
    for ip_cand in (parsed.get("wanIp") or "", ssh_host):
        try:
            ip_obj = ipaddress.IPv4Address(str(ip_cand).strip())
            if not ip_obj.is_loopback and not ip_obj.is_private:
                detected_relay_ip = str(ip_obj)
                break
        except Exception:
            pass

    relay_ip_backfilled = False
    if args.register_sqlite and node_id > 0 and detected_relay_ip:
        with sqlite3.connect(args.register_sqlite) as db:
            cur_row = db.execute("SELECT relay_ip, public_host FROM xui_nodes WHERE id = ? LIMIT 1", (node_id,)).fetchone()
            if cur_row:
                cur_rip = str(cur_row[0] or "").strip()
                cur_pub = str(cur_row[1] or "").strip()
                if not cur_rip or cur_rip == "127.0.0.1":
                    new_pub = detected_relay_ip if (not cur_pub or cur_pub == "127.0.0.1") else cur_pub
                    db.execute("UPDATE xui_nodes SET relay_ip = ?, public_host = ? WHERE id = ?", (detected_relay_ip, new_pub, node_id))
                    db.commit()
                    relay_ip_backfilled = True

    relay_alias = f"relay-node-{node_id}" if node_id > 0 else "relay-custom"
    registered_creds = False
    registered_fnos = False
    exits_whitelisted = 0

    if isinstance(s2_doc, dict) and isinstance(s2_doc.get("fourEndRemoteTransport"), dict) and node_id > 0:
        ft = s2_doc["fourEndRemoteTransport"]
        tmpl_r1 = (ft.get("nodes") or {}).get("R1") or {}
        kh_path = tmpl_r1.get("knownHostsFilePath", "")
        eff_ssh_host = detected_relay_ip or ssh_host
        hk_host_label = eff_ssh_host if int(args.ssh_port) == 22 else f"[{eff_ssh_host}]:{int(args.ssh_port)}"
        hk_line = f"{hk_host_label} {parsed['hostKeyType']} {parsed['hostKeyBase64']}"
        if kh_path and os.path.isfile(kh_path):
            cur_kh = open(kh_path, "r", encoding="utf-8").read()
            if hk_line not in cur_kh:
                with open(kh_path, "a", encoding="utf-8") as khf:
                    khf.write(("" if cur_kh.endswith("\n") else "\n") + hk_line + "\n")
        new_spec = {
            "sshAlias": relay_alias,
            "sshUser": ssh_user,
            "sshHost": eff_ssh_host,
            "sshPort": int(args.ssh_port),
            "expectedHostKeySha256": parsed["hostKeySha256"],
            "identityFilePath": tmpl_r1.get("identityFilePath", args.ssh_identity),
            "knownHostsFilePath": kh_path or args.ssh_identity,
            "registerTenantCommand": "/usr/local/bin/nsp-xr30-4end-register",
            "remoteConfigDir": "/etc/nsp-outer-ro/tenants.d",
            "remoteDbPath": args.remote_db_path.strip(),
        }
        relays_by_nid = dict(ft.get("relaysByNodeId") or {})
        relays_by_nid[str(node_id)] = new_spec
        ft["relaysByNodeId"] = relays_by_nid
        _atomic_write_0600(s2_path, json.dumps(s2_doc, indent=2) + "\n")
        registered_creds = True

        fnos_cfg_p = ft.get("fnosOuterSshConfigPath", "")
        fnos_kh_p = ft.get("fnosOuterKnownHostsPath", "")
        if fnos_cmd and fnos_cfg_p and fnos_kh_p:
            fnos_py = (
                "import json, os, re, sys\n"
                "req = json.loads(sys.stdin.read())\n"
                "cfg_p, kh_p, alias = req['cfg'], req['kh'], req['alias']\n"
                "cur = open(cfg_p, 'r', encoding='utf-8').read() if os.path.isfile(cfg_p) else ''\n"
                "if not re.search(r'(?m)^Host\\s+' + re.escape(alias) + r'\\s*$', cur):\n"
                "    m = re.search(r'(?mi)^\\s*IdentityFile\\s+(\\S+)', cur)\n"
                "    id_f = m.group(1) if m else '~/.ssh/id_ed25519'\n"
                "    stanza = (\n"
                "        f'\\nHost {alias}\\n'\n"
                "        f'  HostName {req[\"ip\"]}\\n'\n"
                "        f'  User {req[\"user\"]}\\n'\n"
                "        f'  Port {req[\"port\"]}\\n'\n"
                "        f'  IdentityFile {id_f}\\n'\n"
                "        f'  IdentitiesOnly yes\\n'\n"
                "        f'  ProxyJump none\\n'\n"
                "    )\n"
                "    open(cfg_p, 'a', encoding='utf-8').write(stanza)\n"
                "    os.chmod(cfg_p, 0o600)\n"
                "cur_kh = open(kh_p, 'r', encoding='utf-8').read() if os.path.isfile(kh_p) else ''\n"
                "ln = f'{req[\"hk_label\"]} {req[\"hk_type\"]} {req[\"hk_b64\"]}'\n"
                "if ln not in cur_kh:\n"
                "    cur_kh += ('' if (not cur_kh or cur_kh.endswith('\\n')) else '\\n') + ln + '\\n'\n"
                "    open(kh_p, 'w', encoding='utf-8').write(cur_kh)\n"
                "    os.chmod(kh_p, 0o600)\n"
            )
            subprocess.run(
                [*fnos_cmd, f"python3 -c {shlex.quote(fnos_py)}"],
                input=json.dumps({
                    "cfg": fnos_cfg_p,
                    "kh": fnos_kh_p,
                    "alias": relay_alias,
                    "ip": eff_ssh_host,
                    "user": ssh_user,
                    "port": int(args.ssh_port),
                    "hk_label": hk_host_label,
                    "hk_type": parsed["hostKeyType"],
                    "hk_b64": parsed["hostKeyBase64"],
                }),
                text=True,
                check=True,
                timeout=25,
            )
            registered_fnos = True

        if detected_relay_ip and not args.skip_exit_firewall_sync:
            exits_whitelisted = _sync_relay_ip_to_existing_exits(ft, detected_relay_ip, admin_ssh_identity=eff_ssh_identity)

    print(
        json.dumps(
            {
                "ok": True,
                "nodeId": node_id or None,
                "sshAlias": relay_alias,
                "remoteDbPath": parsed["remoteDbPath"],
                "hostKeySha256": parsed["hostKeySha256"],
                "relayIpBackfilled": relay_ip_backfilled,
                "registeredInCreds": registered_creds,
                "registeredOnFnos": registered_fnos,
                "exitsFirewallWhitelistedCount": exits_whitelisted,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
