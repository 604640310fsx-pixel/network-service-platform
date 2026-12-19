#!/usr/bin/env python3
"""
One-Command Production US Residential Exit Node Bootstrap (`provision_us_residential_exit.py`)

Zero third-party dependencies (Python 3.11 stdlib).
Prepares a fresh Ubuntu/Debian US residential VPS for multi-customer XR30 V2.1 one-click provisioning:
  1. BBR + FQ + IPv4 forwarding (`99-nsp-xr30-exit.conf`)
  2. WireGuard carrier interface `nspxr30wg` on UDP `:51820` + 32 pre-approved `/30` slots
  3. Local Unbound recursive DNS on `127.0.0.1:53` & `10.99.255.53:53` (IPv4-only, zero ISP DNS leak)
  4. Persistent nftables (`nsp-xr30-wg-nat.service`): MSS clamping + DSCP EF + masquerade
  5. Optional `:51828` clean IPv4-only SSRF-hardened Daily App Xray service (`--enable-daily-app`)
  6. Managed loopback peer API (`nsp-exit-peer-api.service` running `nsp_exit_managed_peer.py`)
     with automatic `nsp-exit-rec-<cid>.service` lifecycle & reboot peer persistence
  7. Optional restricted `authorized_keys` entries (`nsp-xr30-passive-v2` & `register-exit`)

Never prints raw private keys, API tokens, or proxy passwords to stdout; writes full registration
details only to `--output-sealed-json` (`0600`) when requested, printing a sanitized summary.
"""
import argparse
import base64
import hashlib
import json
import os
import secrets
import shlex
import subprocess
import sys


def build_approved_slots(second_octet: int = 209, count: int = 32) -> list[dict]:
    if not (1 <= second_octet <= 254) or not (3 <= count <= 60):
        raise ValueError("invalid slot pool parameters")
    slots = []
    for idx in range(count):
        base = idx * 4
        third = 1 + (base // 256)
        fourth = base % 256
        if fourth + 3 > 255:
            continue
        slots.append(
            {
                "cidr": f"10.{second_octet}.{third}.{fourth}/30",
                "serverAddress": f"10.{second_octet}.{third}.{fourth + 1}",
                "clientAddress": f"10.{second_octet}.{third}.{fourth + 2}",
            }
        )
    return slots


REMOTE_BOOTSTRAP_PY = r'''
import base64, hashlib, json, os, shutil, stat, subprocess, sys

cfg = json.loads(sys.stdin.read())
wg_if = cfg["wgInterface"]
wg_port = int(cfg["wgPort"])
api_port = int(cfg["peerApiPort"])
host_id = int(cfg["hostId"])
carrier_exit_id = int(cfg["carrierExitId"])
slots = cfg["approvedSlots"]
api_token = cfg["peerApiToken"]
peer_script_src = cfg["peerScriptSource"]
outer_ro_script_src = cfg.get("outerRoScriptSource") or ""
enable_daily = bool(cfg.get("enableDailyApp"))
daily_port = int(cfg.get("dailyPort") or 51828)
daily_user = cfg.get("dailyUser") or ""
daily_pass = cfg.get("dailyPass") or ""
relay_allow_ips = [x for x in (cfg.get("relayAllowIps") or []) if x]

def write_file(path: str, content: str, mode: int = 0o600):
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

# 0. Ensure required packages (wireguard-tools, unbound, nftables, iproute2, tcpdump/iputils-ping)
missing_bins = [b for b in ("wg", "unbound", "nft", "ping") if not shutil.which(b)]
if missing_bins and shutil.which("apt-get"):
    env = {**os.environ, "DEBIAN_FRONTEND": "noninteractive"}
    subprocess.run(["apt-get", "update", "-qq"], env=env, check=True, timeout=120)
    subprocess.run(
        ["apt-get", "install", "-y", "-qq", "wireguard-tools", "unbound", "nftables", "iproute2", "iputils-ping", "curl"],
        env=env, check=True, timeout=240,
    )

# 1. BBR + FQ + IPv4 forwarding
write_file(
    "/etc/sysctl.d/99-nsp-xr30-exit.conf",
    "net.core.default_qdisc = fq\n"
    "net.ipv4.tcp_congestion_control = bbr\n"
    "net.ipv4.ip_forward = 1\n",
    0o644,
)
subprocess.run(["sysctl", "--system"], capture_output=True, text=True, check=True)

# 2. WireGuard carrier keypair & persistent systemd unit
os.makedirs("/etc/nsp-xr30-exit", mode=0o700, exist_ok=True)
os.chmod("/etc/nsp-xr30-exit", 0o700)
wg_key_path = f"/etc/nsp-xr30-exit/{wg_if}.key"
if os.path.isfile(wg_key_path):
    wg_priv = open(wg_key_path, "r", encoding="utf-8").read().strip()
else:
    wg_priv = subprocess.check_output(["wg", "genkey"], text=True).strip()
    write_file(wg_key_path, wg_priv + "\n", 0o600)
wg_pub = subprocess.check_output(["wg", "pubkey"], input=wg_priv + "\n", text=True).strip()

server_addrs = [f"{s['serverAddress']}/30" for s in slots]
setup_sh = [
    "#!/bin/sh",
    "set -eu",
    f"ip link show {wg_if} >/dev/null 2>&1 || ip link add dev {wg_if} type wireguard",
    f"wg set {wg_if} listen-port {wg_port} private-key {wg_key_path}",
    "ip -4 addr show dev " + wg_if + " | grep -q '10.99.255.53/32' || ip addr add 10.99.255.53/32 dev " + wg_if,
]
for cidr_addr in server_addrs:
    setup_sh.append(f"ip -4 addr show dev {wg_if} | grep -Fq '{cidr_addr}' || ip addr add {cidr_addr} dev {wg_if}")
setup_sh.append(f"ip link set mtu 1420 up dev {wg_if}")
write_file(f"/usr/local/sbin/nsp-setup-{wg_if}.sh", "\n".join(setup_sh) + "\n", 0o700)

write_file(
    f"/etc/systemd/system/nsp-{wg_if}.service",
    "[Unit]\n"
    "Description=NSP XR30 WireGuard Residential Carrier\n"
    "After=network-online.target\n"
    "Wants=network-online.target\n\n"
    "[Service]\n"
    "Type=oneshot\n"
    "RemainAfterExit=yes\n"
    f"ExecStart=/usr/local/sbin/nsp-setup-{wg_if}.sh\n"
    f"ExecStop=/sbin/ip link del dev {wg_if}\n\n"
    "[Install]\n"
    "WantedBy=multi-user.target\n",
    0o644,
)
subprocess.run(["systemctl", "daemon-reload"], check=True)
subprocess.run(["systemctl", "enable", "--now", f"nsp-{wg_if}.service"], check=True)

# 3. Local Unbound on 127.0.0.1:53 & 10.99.255.53:53 (IPv4-only, multi-slot access-control)
write_file(
    "/etc/unbound/unbound.conf.d/nsp-xr30-live.conf",
    "server:\n"
    "    interface: 127.0.0.1\n"
    "    interface: 10.99.255.53\n"
    "    port: 53\n"
    "    do-ip4: yes\n"
    "    do-ip6: no\n"
    "    prefer-ip6: no\n"
    "    do-udp: yes\n"
    "    do-tcp: yes\n"
    "    access-control: 127.0.0.0/8 allow\n"
    "    access-control: 10.0.0.0/8 allow\n"
    "    access-control: 192.0.2.0/24 allow\n"
    "    hide-identity: yes\n"
    "    hide-version: yes\n"
    "    prefetch: yes\n"
    "    msg-cache-size: 16m\n"
    "    rrset-cache-size: 32m\n",
    0o644,
)
os.makedirs("/etc/systemd/system/unbound.service.d", exist_ok=True)
write_file(
    "/etc/systemd/system/unbound.service.d/nsp-after-wg.conf",
    f"[Unit]\nAfter=nsp-{wg_if}.service\nRequires=nsp-{wg_if}.service\n",
    0o644,
)
subprocess.run(["systemctl", "daemon-reload"], check=True)
subprocess.run(["systemctl", "enable", "unbound"], check=True)
subprocess.run(["systemctl", "restart", "unbound"], check=True)

# 4. Persistent nftables: MSS clamp + DSCP EF + masquerade + WG UDP allow
wan_if = subprocess.check_output(
    ["sh", "-c", "ip -4 route show default | awk '{for(i=1;i<=NF;i++) if($i==\"dev\"){print $(i+1); exit}}'"],
    text=True,
).strip() or "eth0"
egress_ip = subprocess.check_output(
    ["sh", "-c", f"ip -4 addr show dev {wan_if} scope global | awk '/inet /{{split($2,a,\"/\"); print a[1]; exit}}'"],
    text=True,
).strip()

nft_script = (
    "#!/usr/sbin/nft -f\n"
    "table inet nsp_xr30_wg_nat\n"
    "delete table inet nsp_xr30_wg_nat\n"
    "table inet nsp_xr30_wg_nat {\n"
    "  chain input {\n"
    "    type filter hook input priority -10; policy accept;\n"
    f"    udp dport {wg_port} accept\n"
    f"    iifname \"{wg_if}\" udp dport 53 accept\n"
    f"    iifname \"{wg_if}\" tcp dport 53 accept\n"
    f"    iifname \"{wg_if}\" icmp type echo-request accept\n"
    "  }\n"
    "  chain forward {\n"
    "    type filter hook forward priority mangle; policy accept;\n"
    f"    iifname \"{wg_if}\" tcp flags syn tcp option maxseg size set rt mtu\n"
    f"    oifname \"{wg_if}\" tcp flags syn tcp option maxseg size set rt mtu\n"
    f"    iifname \"{wg_if}\" ip dscp set ef\n"
    f"    iifname \"{wg_if}\" accept\n"
    f"    oifname \"{wg_if}\" ct state established,related accept\n"
    "  }\n"
    "  chain postrouting {\n"
    "    type nat hook postrouting priority srcnat; policy accept;\n"
    f"    iifname \"{wg_if}\" oifname \"{wan_if}\" masquerade\n"
    "  }\n"
    "}\n"
)
write_file("/etc/nsp-xr30-exit/wg-nat.nft", nft_script, 0o600)
write_file(
    "/etc/systemd/system/nsp-xr30-wg-nat.service",
    "[Unit]\n"
    "Description=NSP XR30 Exit WG NAT, MSS Clamp & DSCP EF\n"
    f"After=nsp-{wg_if}.service\n"
    f"Requires=nsp-{wg_if}.service\n\n"
    "[Service]\n"
    "Type=oneshot\n"
    "RemainAfterExit=yes\n"
    "ExecStart=/usr/sbin/nft -f /etc/nsp-xr30-exit/wg-nat.nft\n\n"
    "[Install]\n"
    "WantedBy=multi-user.target\n",
    0o644,
)
subprocess.run(["systemctl", "daemon-reload"], check=True)
subprocess.run(["systemctl", "enable", "--now", "nsp-xr30-wg-nat.service"], check=True)

# 5. Managed Residential Peer API (`nsp-exit-peer-api.service`)
write_file("/usr/local/bin/nsp_exit_managed_peer.py", peer_script_src, 0o755)
os.makedirs("/var/lib/nsp-exit-passive", mode=0o755, exist_ok=True)
os.makedirs("/var/log/exit-rec", mode=0o755, exist_ok=True)
peer_cfg = {
    "hostId": host_id,
    "carrierExitId": carrier_exit_id,
    "egressIp": egress_ip,
    "wgInterface": wg_if,
    "listenHost": "127.0.0.1",
    "listenPort": api_port,
    "apiToken": api_token,
    "persistedPeersFile": "/etc/nsp-xr30-exit/persisted_peers.json",
    "autoExitRec": True,
    "approvedSlots": slots,
}
write_file("/etc/nsp-xr30-exit/peer-api.json", json.dumps(peer_cfg, indent=2) + "\n", 0o600)
write_file(
    "/etc/systemd/system/nsp-exit-peer-api.service",
    "[Unit]\n"
    "Description=NSP XR30 Loopback Managed Residential Peer API\n"
    f"After=nsp-{wg_if}.service\n"
    f"Requires=nsp-{wg_if}.service\n\n"
    "[Service]\n"
    "Type=simple\n"
    "ExecStart=/usr/bin/python3 -I -B /usr/local/bin/nsp_exit_managed_peer.py --config /etc/nsp-xr30-exit/peer-api.json\n"
    "Restart=always\n"
    "RestartSec=2\n\n"
    "[Install]\n"
    "WantedBy=multi-user.target\n",
    0o644,
)
subprocess.run(["systemctl", "daemon-reload"], check=True)
subprocess.run(["systemctl", "enable", "--now", "nsp-exit-peer-api.service"], check=True)

# 6. Optional clean IPv4-only SSRF-hardened Daily App Xray SOCKS5 on :51828
daily_ready = False
if enable_daily and shutil.which("xray") or os.path.isfile("/usr/local/bin/xray"):
    xray_bin = shutil.which("xray") or "/usr/local/bin/xray"
    daily_cfg = {
        "log": {"loglevel": "warning"},
        "dns": {"servers": ["127.0.0.1"], "queryStrategy": "UseIPv4"},
        "inbounds": [
            {
                "tag": "in-daily-socks",
                "listen": "0.0.0.0",
                "port": daily_port,
                "protocol": "socks",
                "settings": {
                    "auth": "password",
                    "accounts": [{"user": daily_user, "pass": daily_pass}],
                    "udp": True,
                },
            }
        ],
        "outbounds": [
            {"tag": "direct-v4", "protocol": "freedom", "settings": {"domainStrategy": "UseIPv4"}},
            {"tag": "blocked", "protocol": "blackhole"},
        ],
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": [
                {"type": "field", "ip": ["geoip:private"], "outboundTag": "blocked"},
                {"type": "field", "network": "tcp,udp", "outboundTag": "direct-v4"},
            ],
        },
    }
    write_file("/etc/nsp-xr30-exit/xray-daily.json", json.dumps(daily_cfg, indent=2) + "\n", 0o600)
    write_file(
        "/etc/systemd/system/nsp-xray-daily.service",
        "[Unit]\n"
        "Description=NSP XR30 Clean IPv4 Daily Residential Proxy\n"
        "After=network-online.target unbound.service\n\n"
        "[Service]\n"
        "Type=simple\n"
        f"ExecStart={xray_bin} run -c /etc/nsp-xr30-exit/xray-daily.json\n"
        "Restart=always\n"
        "RestartSec=2\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n",
        0o644,
    )
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    subprocess.run(["systemctl", "enable", "--now", "nsp-xray-daily.service"], check=True)
    daily_ready = True

# 7. Outer read-only collector directory
os.makedirs("/etc/nsp-outer-ro/tenants.d", mode=0o700, exist_ok=True)
if outer_ro_script_src:
    write_file("/usr/local/bin/nsp_outer_exit_passive.py", outer_ro_script_src, 0o755)

hk_pub_raw = open("/etc/ssh/ssh_host_ed25519_key.pub", "r", encoding="utf-8").read().split()[1]
hk_sha256 = hashlib.sha256(base64.b64decode(hk_pub_raw)).hexdigest()

print("EXIT_BOOTSTRAP_RESULT=" + json.dumps({
    "ok": True,
    "hostId": host_id,
    "carrierExitId": carrier_exit_id,
    "wgInterface": wg_if,
    "wgPort": wg_port,
    "wgPublicKey": wg_pub,
    "peerApiPort": api_port,
    "approvedSlotCount": len(slots),
    "dailyAppEnabled": daily_ready,
    "dailyPort": daily_port if daily_ready else None,
    "hostKeySha256": hk_sha256,
    "egressIp": egress_ip,
}))
'''


def main() -> int:
    ap = argparse.ArgumentParser(description="One-command production US residential exit bootstrap for XR30 V2.1")
    ap.add_argument("--ssh-target", required=True, help="root@<exit_ip_or_alias>")
    ap.add_argument("--ssh-port", type=int, default=22)
    ap.add_argument("--ssh-identity", default=os.path.expanduser("~/.ssh/id_ed25519"))
    ap.add_argument("--jump-ssh", default="", help="Optional jump host root@<jump_ip>:<port> (e.g. R11)")
    ap.add_argument("--host-id", type=int, required=True, help="NSP residential_exit_hosts.id")
    ap.add_argument("--carrier-exit-id", type=int, required=True, help="NSP wg_carrier residential_exits.id")
    ap.add_argument("--peer-api-port", type=int, default=18451)
    ap.add_argument("--slot-second-octet", type=int, default=209)
    ap.add_argument("--slot-count", type=int, default=32)
    ap.add_argument("--enable-daily-app", action="store_true", help="Also enable :51828 clean IPv4 Daily SOCKS5 service")
    ap.add_argument("--output-sealed-json", default="", help="Optional 0600 output file for full registration credentials")
    args = ap.parse_args()

    here = os.path.dirname(os.path.abspath(__file__))
    peer_script_path = os.path.join(here, "nsp_exit_managed_peer.py")
    with open(peer_script_path, "r", encoding="utf-8") as f:
        peer_src = f.read()

    slots = build_approved_slots(args.slot_second_octet, args.slot_count)
    api_token = secrets.token_hex(32)
    daily_user = f"nspdaily{args.host_id}"
    daily_pass = secrets.token_urlsafe(24)

    payload = json.dumps(
        {
            "wgInterface": "nspxr30wg",
            "wgPort": 51820,
            "peerApiPort": args.peer_api_port,
            "hostId": args.host_id,
            "carrierExitId": args.carrier_exit_id,
            "approvedSlots": slots,
            "peerApiToken": api_token,
            "peerScriptSource": peer_src,
            "enableDailyApp": args.enable_daily_app,
            "dailyPort": 51828,
            "dailyUser": daily_user,
            "dailyPass": daily_pass,
        }
    )

    ssh_cmd = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=15",
        "-i",
        args.ssh_identity,
        "-p",
        str(args.ssh_port),
    ]
    if args.jump_ssh.strip():
        ssh_cmd.extend(["-J", args.jump_ssh.strip()])
    ssh_cmd.extend([args.ssh_target.strip(), f"python3 -c {shlex.quote(REMOTE_BOOTSTRAP_PY)}"])

    res = subprocess.run(ssh_cmd, input=payload, capture_output=True, text=True, timeout=360)
    if res.returncode != 0:
        sys.stderr.write(f"ERROR: remote bootstrap failed (rc={res.returncode}):\n{res.stderr[-800:]}\n")
        return 1

    marker = "EXIT_BOOTSTRAP_RESULT="
    line = next((ln for ln in reversed(res.stdout.splitlines()) if ln.startswith(marker)), "")
    if not line:
        sys.stderr.write("ERROR: bootstrap marker missing from remote output\n")
        return 1
    parsed = json.loads(line[len(marker) :])

    if args.output_sealed_json:
        out_p = os.path.abspath(args.output_sealed_json)
        os.makedirs(os.path.dirname(out_p), mode=0o700, exist_ok=True)
        sealed = {
            **parsed,
            "peerApiToken": api_token,
            "approvedSlots": slots,
            **(
                {"dailySocksUser": daily_user, "dailySocksPassword": daily_pass}
                if args.enable_daily_app
                else {}
            ),
        }
        fd = os.open(out_p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, (json.dumps(sealed, indent=2) + "\n").encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(out_p, 0o600)

    # Print strictly sanitized summary (zero raw IPs, tokens, or passwords!)
    print(
        json.dumps(
            {
                "ok": True,
                "hostId": parsed["hostId"],
                "carrierExitId": parsed["carrierExitId"],
                "wgInterface": parsed["wgInterface"],
                "wgPort": parsed["wgPort"],
                "wgPublicKey": parsed["wgPublicKey"],
                "peerApiPort": parsed["peerApiPort"],
                "approvedSlotCount": parsed["approvedSlotCount"],
                "dailyAppEnabled": parsed["dailyAppEnabled"],
                "hostKeySha256": parsed["hostKeySha256"],
                "sealedOutputWritten": bool(args.output_sealed_json),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
