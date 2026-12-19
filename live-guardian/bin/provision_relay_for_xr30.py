#!/usr/bin/env python3
"""
One-Command 3x-ui Relay Node Onboarding for Multi-Customer XR30 V2.1 (`provision_relay_for_xr30.py`)

Zero third-party dependencies (Python 3.11 stdlib).
Prepares an existing or newly installed standard 3x-ui Relay VPS for XR30 One-Click provisioning
WITHOUT modifying `/etc/x-ui/x-ui.db` or restarting `x-ui.service`:
  1. Installs read-only multi-tenant passive responder (`/usr/local/bin/nsp-xr30-passive-v2` +
     `/opt/nsp-stage4-outer/nsp-outer-relay-ro-idle.py`)
  2. Installs 4-end tenant registrar (`/opt/nsp-stage4-outer/nsp-four-end-tenant-register.py`)
  3. Authorizes optional restricted `authorized_keys` (`fnOS` passive probe & `auth-service` registrar)
  4. Auto-wires `stage2_oneclick_delivery` (`fourEndRemoteTransport.relaysByNodeId[str(nodeId)]`)
     and `fnOS` `outer_ssh_config` + `outer_known_hosts` (hot-reloaded by `auth-service`, zero restart).

Note: Reality parameters (`serverName`, `realityPublicKey`, `shortId`) and `:443` catch-all rules
are auto-discovered and prepared directly from the 3x-ui API during One-Click — no manual JSON needed!
"""
import argparse
import base64
import hashlib
import json
import os
import shlex
import sqlite3
import subprocess
import sys


REMOTE_RELAY_BOOTSTRAP_PY = r'''
import base64, hashlib, json, os, sys

cfg = json.loads(sys.stdin.read())
db_path = cfg["remoteDbPath"]
outer_ro_src = cfg["outerRoScriptSource"]
outer_disp_src = cfg["outerDispatchSource"]
outer_reg_src = cfg["outerRegisterSource"]
fnos_pub = (cfg.get("fnosOuterPubkey") or "").strip()
auth_reg_pub = (cfg.get("authRegisterPubkey") or "").strip()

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

if fnos_pub or auth_reg_pub:
    os.makedirs("/root/.ssh", mode=0o700, exist_ok=True)
    ak_path = "/root/.ssh/authorized_keys"
    existing_ak = open(ak_path, "r", encoding="utf-8").read() if os.path.isfile(ak_path) else ""
    ak_lines = existing_ak.splitlines()
    changed = False
    if fnos_pub and fnos_pub not in existing_ak:
        ak_lines.append(
            f'restrict,no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-user-rc,command="/usr/local/bin/nsp-xr30-passive-v2" {fnos_pub}'
        )
        changed = True
    if auth_reg_pub and auth_reg_pub not in existing_ak:
        ak_lines.append(
            f'restrict,no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-user-rc,command="/usr/bin/python3 -I -B /opt/nsp-stage4-outer/nsp-four-end-tenant-register.py --role RELAY --tenants-dir /etc/nsp-outer-ro/tenants.d" {auth_reg_pub}'
        )
        changed = True
    if changed:
        write_file(ak_path, "\n".join(ak_lines) + "\n", 0o600)

hk_parts = open("/etc/ssh/ssh_host_ed25519_key.pub", "r", encoding="utf-8").read().split()
hk_type, hk_b64 = hk_parts[0], hk_parts[1]
hk_sha256 = hashlib.sha256(base64.b64decode(hk_b64)).hexdigest()

print("RELAY_BOOTSTRAP_RESULT=" + json.dumps({
    "ok": True,
    "remoteDbPath": db_path,
    "hostKeyType": hk_type,
    "hostKeyBase64": hk_b64,
    "hostKeySha256": hk_sha256,
}))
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


def main() -> int:
    ap = argparse.ArgumentParser(description="One-command 3x-ui Relay onboarding for XR30 One-Click")
    ap.add_argument("--ssh-target", required=True, help="root@<relay_ip>")
    ap.add_argument("--ssh-port", type=int, default=22)
    ap.add_argument("--ssh-identity", default=os.path.expanduser("~/.ssh/id_ed25519"))
    ap.add_argument("--node-id", type=int, default=0, help="xui_nodes.id in NSP SQLite (or pass --node-code)")
    ap.add_argument("--node-code", default="", help="xui_nodes.code in NSP SQLite (alternative to --node-id)")
    ap.add_argument("--remote-db-path", default="/etc/x-ui/x-ui.db", help="3x-ui SQLite DB path on relay (default /etc/x-ui/x-ui.db)")
    ap.add_argument("--fnos-outer-ro-pubkey-file", default="", help="fnOS outer read-only SSH .pub file")
    ap.add_argument("--auth-register-pubkey-file", default="", help="Auth 4-end registrar SSH .pub file")
    ap.add_argument("--register-sqlite", default="", help="Optional NSP SQLite DB path (to resolve --node-code / relay_ip)")
    ap.add_argument("--register-creds-dir", default="", help="Optional NSP 0700 credentials dir (auto-updates stage2_oneclick_delivery & fnOS SSH)")
    args = ap.parse_args()

    node_id = args.node_id
    ssh_user = args.ssh_target.strip().split("@")[0] if "@" in args.ssh_target else "root"
    ssh_host = args.ssh_target.strip().split("@")[-1]

    if args.register_sqlite:
        with sqlite3.connect(args.register_sqlite) as db:
            if node_id <= 0 and args.node_code.strip():
                row = db.execute("SELECT id, relay_ip FROM xui_nodes WHERE lower(code) = lower(?) LIMIT 1", (args.node_code.strip(),)).fetchone()
                if not row:
                    sys.stderr.write(f"ERROR: xui_nodes code={args.node_code} not found in SQLite\n")
                    return 2
                node_id = int(row[0])
            elif node_id > 0:
                row = db.execute("SELECT id FROM xui_nodes WHERE id = ? LIMIT 1", (node_id,)).fetchone()
                if not row:
                    sys.stderr.write(f"ERROR: xui_nodes id={node_id} not found in SQLite\n")
                    return 2

    if node_id <= 0 and args.register_creds_dir:
        sys.stderr.write("ERROR: specify --node-id (or --node-code with --register-sqlite) when using --register-creds-dir\n")
        return 2

    here = os.path.dirname(os.path.abspath(__file__))
    outer_dir = os.path.join(os.path.dirname(here), "固定只读返回端")
    outer_ro_src = open(os.path.join(outer_dir, "nsp-outer-relay-ro-idle.py"), "r", encoding="utf-8").read()
    outer_disp_src = open(os.path.join(outer_dir, "nsp-passive-v2-dispatch.py"), "r", encoding="utf-8").read()
    outer_reg_src = open(os.path.join(outer_dir, "nsp-four-end-tenant-register.py"), "r", encoding="utf-8").read()
    fnos_pub = open(args.fnos_outer_ro_pubkey_file, "r", encoding="utf-8").read().strip() if args.fnos_outer_ro_pubkey_file else ""
    auth_reg_pub = open(args.auth_register_pubkey_file, "r", encoding="utf-8").read().strip() if args.auth_register_pubkey_file else ""

    payload = json.dumps({
        "remoteDbPath": args.remote_db_path.strip(),
        "outerRoScriptSource": outer_ro_src,
        "outerDispatchSource": outer_disp_src,
        "outerRegisterSource": outer_reg_src,
        "fnosOuterPubkey": fnos_pub,
        "authRegisterPubkey": auth_reg_pub,
    })

    res = subprocess.run(
        [
            "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15",
            "-i", args.ssh_identity, "-p", str(args.ssh_port),
            args.ssh_target.strip(),
            f"python3 -c {shlex.quote(REMOTE_RELAY_BOOTSTRAP_PY)}",
        ],
        input=payload,
        capture_output=True,
        text=True,
        timeout=120,
    )
    if res.returncode != 0:
        sys.stderr.write(f"ERROR: remote relay bootstrap failed (rc={res.returncode}):\n{res.stderr[-800:]}\n")
        return 1

    marker = "RELAY_BOOTSTRAP_RESULT="
    line = next((ln for ln in reversed(res.stdout.splitlines()) if ln.startswith(marker)), "")
    if not line:
        sys.stderr.write("ERROR: bootstrap marker missing from remote output\n")
        return 1
    parsed = json.loads(line[len(marker):])

    relay_alias = f"relay-node-{node_id}" if node_id > 0 else "relay-custom"
    registered_creds = False
    registered_fnos = False

    if args.register_creds_dir and node_id > 0:
        cdir = os.path.abspath(args.register_creds_dir)
        s2_path = os.path.join(cdir, "stage2_oneclick_delivery")
        if os.path.isfile(s2_path):
            s2_doc = json.loads(open(s2_path, "r", encoding="utf-8").read())
            ft = s2_doc.get("fourEndRemoteTransport")
            if isinstance(ft, dict):
                tmpl_r1 = (ft.get("nodes") or {}).get("R1") or {}
                kh_path = tmpl_r1.get("knownHostsFilePath", "")
                hk_host_label = ssh_host if int(args.ssh_port) == 22 else f"[{ssh_host}]:{int(args.ssh_port)}"
                hk_line = f"{hk_host_label} {parsed['hostKeyType']} {parsed['hostKeyBase64']}"
                if kh_path and os.path.isfile(kh_path):
                    cur_kh = open(kh_path, "r", encoding="utf-8").read()
                    if hk_line not in cur_kh:
                        with open(kh_path, "a", encoding="utf-8") as khf:
                            khf.write(("" if cur_kh.endswith("\n") else "\n") + hk_line + "\n")
                new_spec = {
                    "sshAlias": relay_alias,
                    "sshUser": ssh_user,
                    "sshHost": ssh_host,
                    "sshPort": int(args.ssh_port),
                    "expectedHostKeySha256": parsed["hostKeySha256"],
                    "identityFilePath": tmpl_r1.get("identityFilePath", args.ssh_identity),
                    "knownHostsFilePath": kh_path or args.ssh_identity,
                    "registerTenantCommand": "/usr/bin/python3 -I -B /opt/nsp-stage4-outer/nsp-four-end-tenant-register.py --role RELAY --tenants-dir /etc/nsp-outer-ro/tenants.d",
                    "remoteConfigDir": "/etc/nsp-outer-ro/tenants.d",
                    "remoteDbPath": args.remote_db_path.strip(),
                }
                relays_by_nid = dict(ft.get("relaysByNodeId") or {})
                relays_by_nid[str(node_id)] = new_spec
                ft["relaysByNodeId"] = relays_by_nid
                _atomic_write_0600(s2_path, json.dumps(s2_doc, indent=2) + "\n")
                registered_creds = True

                rf = s2_doc.get("remoteFnosSsh")
                fnos_cfg_p = ft.get("fnosOuterSshConfigPath", "")
                fnos_kh_p = ft.get("fnosOuterKnownHostsPath", "")
                if isinstance(rf, dict) and rf.get("sshHost") and fnos_cfg_p and fnos_kh_p:
                    fnos_py = (
                        "import json, os, re, sys\n"
                        "req = json.loads(sys.stdin.read())\n"
                        "cfg_p, kh_p, alias = req['cfg'], req['kh'], req['alias']\n"
                        "cur = open(cfg_p, 'r', encoding='utf-8').read() if os.path.isfile(cfg_p) else ''\n"
                        "if not re.search(r'(?m)^Host\\s+' + re.escape(alias) + r'\\s*$', cur):\n"
                        "    m = re.search(r'(?m)^\\s*IdentityFile\\s+(\\S+)', cur)\n"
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
                        "for host_tok in (alias, req['hk_label']):\n"
                        "    ln = f'{host_tok} {req[\"hk_type\"]} {req[\"hk_b64\"]}'\n"
                        "    if ln not in cur_kh:\n"
                        "        cur_kh += ('' if (not cur_kh or cur_kh.endswith('\\n')) else '\\n') + ln + '\\n'\n"
                        "open(kh_p, 'w', encoding='utf-8').write(cur_kh)\n"
                        "os.chmod(kh_p, 0o600)\n"
                    )
                    subprocess.run(
                        [
                            rf.get("sshBin", "ssh"),
                            "-o", "BatchMode=yes",
                            "-o", "ConnectTimeout=15",
                            "-o", f"UserKnownHostsFile={rf['knownHostsFilePath']}",
                            "-i", rf["identityFilePath"],
                            "-p", str(rf.get("sshPort", 22)),
                            f"{rf.get('sshUser', 'root')}@{rf['sshHost']}",
                            f"python3 -c {shlex.quote(fnos_py)}",
                        ],
                        input=json.dumps({
                            "cfg": fnos_cfg_p,
                            "kh": fnos_kh_p,
                            "alias": relay_alias,
                            "ip": ssh_host,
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

    print(
        json.dumps(
            {
                "ok": True,
                "nodeId": node_id or None,
                "sshAlias": relay_alias,
                "remoteDbPath": parsed["remoteDbPath"],
                "hostKeySha256": parsed["hostKeySha256"],
                "registeredInCreds": registered_creds,
                "registeredOnFnos": registered_fnos,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
