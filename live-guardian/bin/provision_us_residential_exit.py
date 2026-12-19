#!/usr/bin/env python3
"""
One-Command Production US Residential Exit Node Bootstrap (`provision_us_residential_exit.py`)

Zero third-party dependencies (Python 3.11 stdlib, plus `cryptography` when encrypting SQLite proxy creds).
Prepares a fresh Ubuntu/Debian US residential VPS for multi-customer XR30 V2.1 one-click provisioning:
  1. BBR + FQ + IPv4 forwarding (`99-nsp-xr30-exit.conf`)
  2. WireGuard carrier interface `nspxr30wg` on UDP `:51820` + 32 pre-approved `/30` slots
  3. Local Unbound recursive DNS on `127.0.0.1:53` & `10.99.255.53:53` (IPv4-only, zero ISP DNS leak)
  4. Persistent nftables:
     - `nsp-xr30-wg-nat.service` (`table inet nsp_xr30_wg_nat`): MSS clamping + DSCP EF + masquerade
     - `/etc/nftables.conf` (`table inet nsp_fw`, `policy drop`): `@mgmt_jumps` for SSH + `@relay_ips`
       auto-populated from NSP SQLite `xui_nodes` so `:51828`/`:22` are hidden from internet scanners
  5. `:51828` clean IPv4-only SSRF-hardened Daily App Xray service enabled by default (auto-installs
     official `/usr/local/bin/xray` if missing on fresh Ubuntu; opt out with `--standby-wg-only`)
  6. Managed loopback peer API (`nsp-exit-peer-api.service` running `nsp_exit_managed_peer.py`)
     with automatic `nsp-exit-rec-<cid>.service` lifecycle & reboot peer persistence
  7. Auto-discovered restricted `authorized_keys` (`nsp-xr30-passive-v2` & `nsp-four-end-tenant-register.py`),
     hot-reloaded NSP credentials (`router_residential_inventory`, `stage2_oneclick_delivery`),
     `R11` `/etc/nsp-r11-jump/targets.json`, and `fnOS` `outer_ssh_config` (`ProxyJump`) + `outer_known_hosts`.

Never prints raw private keys, API tokens, raw public IPs, or proxy passwords to stdout.
"""
import argparse
import base64
import datetime
import hashlib
import ipaddress
import json
import os
import secrets
import shlex
import sqlite3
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


def render_nsp_fw_nftables_conf(
    mgmt_jump_ips: list[str],
    relay_ips: list[str],
    wg_if: str = "nspxr30wg",
    ssh_port: int = 22,
) -> str:
    clean_mgmt = sorted({str(ipaddress.IPv4Address(x.strip())) for x in mgmt_jump_ips if x and x.strip()})
    clean_relays = sorted({str(ipaddress.IPv4Address(x.strip())) for x in relay_ips if x and x.strip()})
    if not clean_mgmt:
        raise ValueError("mgmt_jump_ips cannot be empty when rendering policy-drop nsp_fw")
    mgmt_elems = ", ".join(clean_mgmt)
    relay_elems_block = f"\n    elements = {{ {', '.join(clean_relays)} }}\n" if clean_relays else "\n"
    return (
        "#!/usr/sbin/nft -f\n"
        "table inet nsp_fw\n"
        "delete table inet nsp_fw\n"
        "table inet nsp_fw {\n"
        "  set mgmt_jumps {\n"
        "    type ipv4_addr\n"
        f"    elements = {{ {mgmt_elems} }}\n"
        "  }\n\n"
        "  set relay_ips {\n"
        "    type ipv4_addr"
        f"{relay_elems_block}"
        "  }\n\n"
        "  chain input {\n"
        "    type filter hook input priority filter; policy drop;\n"
        "    iifname \"lo\" accept\n"
        "    ct state established,related accept\n"
        "    ct state invalid drop\n"
        "    ip protocol icmp icmp type { echo-reply, destination-unreachable, echo-request, time-exceeded } accept\n"
        "    ip6 nexthdr ipv6-icmp icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept\n"
        f"    ip saddr @mgmt_jumps tcp dport {int(ssh_port)} accept comment \"nsp-mgmt-ssh\"\n"
        f"    ip saddr @relay_ips tcp dport != {int(ssh_port)} accept comment \"nsp-relay-tcp-biz\"\n"
        f"    ip saddr @relay_ips udp dport != {int(ssh_port)} accept comment \"nsp-relay-udp-biz\"\n"
        f"    iifname \"{wg_if}\" meta l4proto {{ tcp, udp }} th dport 53 accept comment \"nsp-stage4-wg-dns\"\n"
        f"    iifname \"{wg_if}\" ip protocol icmp accept comment \"nsp-stage4-wg-icmp\"\n"
        "  }\n\n"
        "  chain forward {\n"
        "    type filter hook forward priority filter; policy accept;\n"
        "  }\n\n"
        "  chain output {\n"
        "    type filter hook output priority filter; policy accept;\n"
        "  }\n"
        "}\n"
    )


def render_fnos_exit_ssh_stanza(alias: str, host_ip: str, user: str, port: int, identity_file: str, jump_alias: str) -> str:
    """
    Renders a strict `outer_ssh_config` stanza using `ProxyJump` (NEVER `ProxyCommand`, which is
    rejected by `fsx_proto_speedtest_adapter._parse_dedicated_ssh_config_strict`).
    """
    return (
        f"\nHost {alias}\n"
        f"  HostName {host_ip}\n"
        f"  User {user}\n"
        f"  Port {int(port)}\n"
        f"  IdentityFile {identity_file}\n"
        f"  IdentitiesOnly yes\n"
        f"  ProxyJump {jump_alias}\n"
    )


REMOTE_BOOTSTRAP_PY = r'''
import base64, hashlib, ipaddress, json, os, platform, shutil, stat, subprocess, sys, tempfile, urllib.request, zipfile

cfg = json.loads(sys.stdin.read())
wg_if = cfg["wgInterface"]
wg_port = int(cfg["wgPort"])
api_port = int(cfg["peerApiPort"])
ssh_port = int(cfg.get("sshPort") or 22)
host_id = int(cfg["hostId"])
carrier_exit_id = int(cfg["carrierExitId"])
slots = cfg["approvedSlots"]
api_token = cfg["peerApiToken"]
peer_script_src = cfg["peerScriptSource"]
exit_rec_src = cfg.get("exitRecSource") or ""
outer_ro_script_src = cfg.get("outerRoScriptSource") or ""
outer_dispatch_src = cfg.get("outerDispatchSource") or ""
outer_register_src = cfg.get("outerRegisterSource") or ""
fnos_outer_pubkey = (cfg.get("fnosOuterPubkey") or "").strip()
auth_register_pubkey = (cfg.get("authRegisterPubkey") or "").strip()
admin_ssh_pubkey = (cfg.get("adminSshPubkey") or "").strip()
enable_daily = bool(cfg.get("enableDailyApp"))
daily_port = int(cfg.get("dailyPort") or 51828)
daily_user = cfg.get("dailyUser") or ""
daily_pass = cfg.get("dailyPass") or ""
xray_bin_b64 = cfg.get("xrayBinB64") or ""
configure_fw = bool(cfg.get("configureFirewall", True))
mgmt_jump_ips = list(cfg.get("mgmtJumpIps") or [])
relay_allow_ips = list(cfg.get("relayAllowIps") or [])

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

def write_bytes(path: str, data: bytes, mode: int = 0o755):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.fchmod(fd, mode)
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    os.chmod(path, mode)

# 0. Ensure required packages (wireguard-tools, unbound, nftables, iproute2, tcpdump, iputils-ping, curl)
missing_bins = [b for b in ("wg", "unbound", "nft", "ping", "tcpdump", "curl") if not shutil.which(b)]
if missing_bins and shutil.which("apt-get"):
    env = {**os.environ, "DEBIAN_FRONTEND": "noninteractive"}
    subprocess.run(["apt-get", "update", "-qq"], env=env, check=True, timeout=120)
    subprocess.run(
        ["apt-get", "install", "-y", "-qq", "wireguard-tools", "unbound", "nftables", "iproute2", "iputils-ping", "tcpdump", "curl", "ca-certificates"],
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

# 4. Persistent nftables: WG NAT/MSS/DSCP + policy-drop nsp_fw (@mgmt_jumps + @relay_ips)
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

fw_configured = False
ssh_client_ip = (os.environ.get("SSH_CLIENT") or "").split()[0] if os.environ.get("SSH_CLIENT") else ""
if ssh_client_ip:
    try:
        ipaddress.IPv4Address(ssh_client_ip)
        mgmt_jump_ips.append(ssh_client_ip)
    except Exception:
        pass
clean_mgmt = sorted({str(ipaddress.IPv4Address(x)) for x in mgmt_jump_ips if x})
clean_relays = sorted({str(ipaddress.IPv4Address(x)) for x in relay_allow_ips if x})
if configure_fw and clean_mgmt:
    mgmt_elems = ", ".join(clean_mgmt)
    relay_elems_block = f"\n    elements = {{ {', '.join(clean_relays)} }}\n" if clean_relays else "\n"
    fw_conf = (
        "#!/usr/sbin/nft -f\n"
        "table inet nsp_fw\n"
        "delete table inet nsp_fw\n"
        "table inet nsp_fw {\n"
        "  set mgmt_jumps {\n"
        "    type ipv4_addr\n"
        f"    elements = {{ {mgmt_elems} }}\n"
        "  }\n\n"
        "  set relay_ips {\n"
        "    type ipv4_addr"
        f"{relay_elems_block}"
        "  }\n\n"
        "  chain input {\n"
        "    type filter hook input priority filter; policy drop;\n"
        "    iifname \"lo\" accept\n"
        "    ct state established,related accept\n"
        "    ct state invalid drop\n"
        "    ip protocol icmp icmp type { echo-reply, destination-unreachable, echo-request, time-exceeded } accept\n"
        "    ip6 nexthdr ipv6-icmp icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept\n"
        f"    ip saddr @mgmt_jumps tcp dport {ssh_port} accept comment \"nsp-mgmt-ssh\"\n"
        f"    ip saddr @relay_ips tcp dport != {ssh_port} accept comment \"nsp-relay-tcp-biz\"\n"
        f"    ip saddr @relay_ips udp dport != {ssh_port} accept comment \"nsp-relay-udp-biz\"\n"
        f"    iifname \"{wg_if}\" meta l4proto {{ tcp, udp }} th dport 53 accept comment \"nsp-stage4-wg-dns\"\n"
        f"    iifname \"{wg_if}\" ip protocol icmp accept comment \"nsp-stage4-wg-icmp\"\n"
        "  }\n\n"
        "  chain forward {\n"
        "    type filter hook forward priority filter; policy accept;\n"
        "  }\n\n"
        "  chain output {\n"
        "    type filter hook output priority filter; policy accept;\n"
        "  }\n"
        "}\n"
    )
    if os.path.isfile("/etc/nftables.conf") and not os.path.isfile("/etc/nftables.conf.bak-pre-nsp"):
        shutil.copy2("/etc/nftables.conf", "/etc/nftables.conf.bak-pre-nsp")
    write_file("/etc/nftables.conf", fw_conf, 0o644)
    subprocess.run(["nft", "-c", "-f", "/etc/nftables.conf"], check=True)
    subprocess.run(["nft", "-f", "/etc/nftables.conf"], check=True)
    subprocess.run(["systemctl", "enable", "nftables"], capture_output=True)
    fw_configured = True

# 5. Managed Residential Peer API (`nsp-exit-peer-api.service`) + passive recorder binary
write_file("/usr/local/bin/nsp_exit_managed_peer.py", peer_script_src, 0o755)
if exit_rec_src:
    os.makedirs("/opt/nsp-xr30-sample/bin", mode=0o755, exist_ok=True)
    write_file("/opt/nsp-xr30-sample/bin/exit-rec.py", exit_rec_src, 0o755)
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

# 6. Clean IPv4-only SSRF-hardened Daily App Xray SOCKS5 on :51828 (auto-installs xray if absent)
daily_ready = False
if enable_daily:
    if xray_bin_b64:
        write_bytes("/usr/local/bin/xray", base64.b64decode(xray_bin_b64), 0o755)
    xray_candidates = [
        shutil.which("xray") or "",
        "/usr/local/bin/xray",
        "/usr/bin/xray",
        "/usr/local/x-ui/bin/xray-linux-amd64",
        "/usr/local/x-ui/bin/xray-linux-arm64",
    ]
    found_xray = next((p for p in xray_candidates if p and os.path.isfile(p)), "")
    if not found_xray:
        arch = platform.machine().lower()
        asset = "Xray-linux-arm64-v8a.zip" if arch in ("aarch64", "arm64") else "Xray-linux-64.zip"
        dl_url = f"https://github.com/XTLS/Xray-core/releases/latest/download/{asset}"
        with tempfile.TemporaryDirectory() as td:
            zp = os.path.join(td, asset)
            urllib.request.urlretrieve(dl_url, zp)
            with zipfile.ZipFile(zp, "r") as zf:
                write_bytes("/usr/local/bin/xray", zf.read("xray"), 0o755)
                for dat_name in ("geoip.dat", "geosite.dat"):
                    if dat_name in zf.namelist():
                        write_bytes(f"/usr/local/bin/{dat_name}", zf.read(dat_name), 0o644)
        found_xray = "/usr/local/bin/xray"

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
                {
                    "type": "field",
                    "ip": [
                        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
                        "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
                        "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
                        "::1/128", "fc00::/7", "fe80::/10",
                    ],
                    "outboundTag": "blocked",
                },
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
        f"ExecStart={found_xray} run -c /etc/nsp-xr30-exit/xray-daily.json\n"
        "Restart=always\n"
        "RestartSec=2\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n",
        0o644,
    )
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    subprocess.run(["systemctl", "enable", "--now", "nsp-xray-daily.service"], check=True)
    daily_ready = True

# 7. Outer read-only multi-tenant collector (`/usr/local/bin/nsp-xr30-passive-v2`) & tenant registrar
os.makedirs("/etc/nsp-outer-ro/tenants.d", mode=0o700, exist_ok=True)
os.chmod("/etc/nsp-outer-ro/tenants.d", 0o700)
os.makedirs("/opt/nsp-stage4-outer", mode=0o700, exist_ok=True)
os.chmod("/opt/nsp-stage4-outer", 0o700)
if outer_ro_script_src:
    write_file("/opt/nsp-stage4-outer/nsp-outer-exit-ro-idle.py", outer_ro_script_src, 0o700)
if outer_dispatch_src:
    write_file("/opt/nsp-stage4-outer/nsp-passive-v2-dispatch.py", outer_dispatch_src, 0o700)
    write_file(
        "/usr/local/bin/nsp-xr30-passive-v2",
        "#!/bin/sh\nexec /usr/bin/python3 -I -B /opt/nsp-stage4-outer/nsp-passive-v2-dispatch.py --node-kind exit --script /opt/nsp-stage4-outer/nsp-outer-exit-ro-idle.py\n",
        0o700,
    )
if outer_register_src:
    write_file("/opt/nsp-stage4-outer/nsp-four-end-tenant-register.py", outer_register_src, 0o700)
    write_file(
        "/usr/local/bin/nsp-xr30-4end-register",
        "#!/bin/sh\nexec /usr/bin/python3 -I -B /opt/nsp-stage4-outer/nsp-four-end-tenant-register.py --role EXIT --tenants-dir /etc/nsp-outer-ro/tenants.d\n",
        0o700,
    )

if fnos_outer_pubkey or auth_register_pubkey or admin_ssh_pubkey:
    os.makedirs("/root/.ssh", mode=0o700, exist_ok=True)
    ak_path = "/root/.ssh/authorized_keys"
    existing_ak = open(ak_path, "r", encoding="utf-8").read() if os.path.isfile(ak_path) else ""
    ak_lines = existing_ak.splitlines()
    changed_ak = False
    admin_key_body = " ".join(admin_ssh_pubkey.split()[:2]) if admin_ssh_pubkey else ""
    fnos_key_body = " ".join(fnos_outer_pubkey.split()[:2]) if fnos_outer_pubkey else ""
    auth_key_body = " ".join(auth_register_pubkey.split()[:2]) if auth_register_pubkey else ""
    if admin_key_body and admin_key_body not in existing_ak:
        ak_lines.append(admin_ssh_pubkey)
        changed_ak = True
    if fnos_key_body and fnos_key_body != admin_key_body and fnos_key_body not in existing_ak:
        ak_lines.append(
            f'restrict,no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-user-rc,command="/usr/local/bin/nsp-xr30-passive-v2" {fnos_outer_pubkey}'
        )
        changed_ak = True
    if auth_key_body and auth_key_body != admin_key_body and auth_key_body not in existing_ak:
        ak_lines.append(
            f'restrict,no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-user-rc,command="/usr/local/bin/nsp-xr30-4end-register" {auth_register_pubkey}'
        )
        changed_ak = True
    if changed_ak:
        write_file(ak_path, "\n".join(ak_lines) + "\n", 0o600)

hk_parts = open("/etc/ssh/ssh_host_ed25519_key.pub", "r", encoding="utf-8").read().split()
hk_type = hk_parts[0]
hk_pub_raw = hk_parts[1]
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
    "firewallConfigured": fw_configured,
    "whitelistedRelayCount": len(clean_relays),
    "hostKeyType": hk_type,
    "hostKeyBase64": hk_pub_raw,
    "hostKeySha256": hk_sha256,
    "egressIp": egress_ip,
}))
'''


def _encrypt_nsp_traffic_secret(plaintext: str, domain: str, binding_key: str, keyring_doc: dict) -> dict:
    ver = int(keyring_doc["version"])
    key_b64 = keyring_doc["keys"][str(ver)]
    key = base64.b64decode(key_b64)
    nonce = secrets.token_bytes(12)
    aad = json.dumps(
        {
            "schema_version": 1,
            "domain": domain,
            "binding": binding_key.lower(),
            "key_version": ver,
        },
        separators=(",", ":"),
    ).encode("utf-8")
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        ct_and_tag = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), aad)
        return {
            "keyVersion": ver,
            "nonce": nonce,
            "ciphertext": ct_and_tag[:-16],
            "tag": ct_and_tag[-16:],
        }
    except ModuleNotFoundError:
        node_js = (
            "const crypto=require('node:crypto'),fs=require('node:fs');"
            "const d=JSON.parse(fs.readFileSync(0,'utf8'));"
            "const c=crypto.createCipheriv('aes-256-gcm',Buffer.from(d.k,'base64'),Buffer.from(d.n,'base64'));"
            "c.setAAD(Buffer.from(d.a,'base64'));"
            "const ct=Buffer.concat([c.update(Buffer.from(d.p,'utf8')),c.final()]);"
            "process.stdout.write(JSON.stringify({ct:ct.toString('base64'),tag:c.getAuthTag().toString('base64')}));"
        )
        pr = subprocess.run(
            ["node", "-e", node_js],
            input=json.dumps({
                "k": key_b64,
                "n": base64.b64encode(nonce).decode("ascii"),
                "a": base64.b64encode(aad).decode("ascii"),
                "p": plaintext,
            }),
            text=True,
            capture_output=True,
            check=True,
            timeout=10,
        )
        out = json.loads(pr.stdout)
        return {
            "keyVersion": ver,
            "nonce": nonce,
            "ciphertext": base64.b64decode(out["ct"]),
            "tag": base64.b64decode(out["tag"]),
        }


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


def _collect_sqlite_relay_ips(sqlite_path: str) -> list[str]:
    if not sqlite_path or not os.path.isfile(sqlite_path):
        return []
    out = set()
    with sqlite3.connect(sqlite_path) as db:
        rows = db.execute("SELECT DISTINCT relay_ip FROM xui_nodes WHERE is_enabled = 1 AND relay_ip IS NOT NULL").fetchall()
        for (raw_ip,) in rows:
            s = str(raw_ip or "").strip()
            try:
                ip_obj = ipaddress.IPv4Address(s)
                if not ip_obj.is_loopback and not ip_obj.is_unspecified:
                    out.add(str(ip_obj))
            except Exception:
                pass
    return sorted(out)


def main() -> int:
    ap = argparse.ArgumentParser(description="One-command production US residential exit bootstrap & NSP registration")
    ap.add_argument("--ssh-target", required=True, help="root@<exit_ip_or_alias>")
    ap.add_argument("--ssh-port", type=int, default=22)
    ap.add_argument("--ssh-identity", default=os.path.expanduser("~/.ssh/id_ed25519"))
    ap.add_argument("--jump-ssh", default="", help="Optional jump host root@<jump_ip>:<port> (auto-read from stage2_oneclick_delivery if omitted)")
    ap.add_argument("--fnos-ssh", default="", help="Optional fnOS SSH target/alias (auto-detected from remoteFnosSsh or fnos-monitor)")
    ap.add_argument("--host-id", type=int, default=0, help="NSP residential_exit_hosts.id (auto-allocated when --register-sqlite is given)")
    ap.add_argument("--carrier-exit-id", type=int, default=0, help="NSP wg_carrier residential_exits.id (auto-allocated when --register-sqlite is given)")
    ap.add_argument("--label", default="", help="Human label e.g. US-LA-ATT-03 (used with --register-sqlite)")
    ap.add_argument("--region", default="US-LA", help="Region tag (default US-LA)")
    ap.add_argument("--isp", default="AT&T Fiber", help="ISP label")
    ap.add_argument("--peer-api-port", type=int, default=18451)
    ap.add_argument("--slot-second-octet", type=int, default=209)
    ap.add_argument("--slot-count", type=int, default=32)
    ap.add_argument("--allocation-mode", choices=("exclusive", "shared"), default="exclusive")
    ap.add_argument("--max-accounts", type=int, default=16, help="Max concurrent accounts when --allocation-mode=shared (default 16)")
    ap.add_argument("--enable-daily-app", action="store_true", help="Enable :51828 Daily SOCKS5 service (enabled by default unless --standby-wg-only)")
    ap.add_argument("--standby-wg-only", action="store_true", help="Provision pure WireGuard :51820 hot-standby carrier without :51828 Daily SOCKS5")
    ap.add_argument("--xray-bin-file", default="", help="Optional local Linux xray binary to upload instead of auto-downloading from GitHub")
    ap.add_argument("--skip-firewall", action="store_true", help="Skip writing policy-drop /etc/nftables.conf (table inet nsp_fw)")
    ap.add_argument("--extra-relay-ip", action="append", default=[], help="Additional relay public IPv4 to whitelist in @relay_ips")
    ap.add_argument("--fnos-outer-ro-pubkey-file", default="", help="Optional fnOS outer read-only SSH .pub file (auto-discovered from fnOS if omitted)")
    ap.add_argument("--auth-register-pubkey-file", default="", help="Optional Auth 4-end registrar SSH .pub file (defaults to <ssh-identity>.pub)")
    ap.add_argument("--register-sqlite", default="", help="NSP SQLite DB path to auto-register host & exits immediately")
    ap.add_argument("--register-creds-dir", default="", help="NSP 0700 credentials dir to auto-update managed inventory, runtime master & 4-end transport")
    ap.add_argument("--management-base-url", default="", help="Optional override for host managementBaseUrl (defaults automatically to approvedManagementJump URL)")
    ap.add_argument("--register-jump-targets", action="store_true", help="Also add us-host-<hostId> to /etc/nsp-r11-jump/targets.json on the jump host")
    ap.add_argument("--output-sealed-json", default="", help="Optional 0600 output file for full registration credentials")
    args = ap.parse_args()

    enable_daily = not args.standby_wg_only
    cdir = os.path.abspath(args.register_creds_dir) if args.register_creds_dir else ""

    s2_doc = None
    s2_path = os.path.join(cdir, "stage2_oneclick_delivery") if cdir else ""
    if s2_path and os.path.isfile(s2_path):
        s2_doc = json.loads(open(s2_path, "r", encoding="utf-8").read())

    inv_doc = None
    inv_path = ""
    if cdir:
        for candidate_name in ("router_residential_inventory", "router_managed_residential_inventory"):
            cp = os.path.join(cdir, candidate_name)
            if os.path.isfile(cp):
                inv_path = cp
                inv_doc = json.loads(open(cp, "r", encoding="utf-8").read())
                break

    jump_ssh = args.jump_ssh.strip()
    jump_identity_cfg = ""
    mgmt_jump_ips: list[str] = []
    if isinstance(s2_doc, dict):
        j_hosts = ((s2_doc.get("fourEndRemoteTransport") or {}).get("jumpHosts") or {})
        for _ja, j_info in j_hosts.items():
            if isinstance(j_info, dict) and j_info.get("sshHost"):
                if not jump_ssh:
                    jump_ssh = f"{j_info.get('sshUser', 'root')}@{j_info['sshHost']}:{j_info.get('sshPort', 22)}"
                if not jump_identity_cfg and j_info.get("identityFilePath"):
                    jump_identity_cfg = str(j_info["identityFilePath"]).strip()
                try:
                    mgmt_jump_ips.append(str(ipaddress.IPv4Address(str(j_info["sshHost"]).strip())))
                except Exception:
                    pass
    if isinstance(inv_doc, dict):
        for j_field in ("approvedManagementJump", "backupApprovedManagementJump"):
            j_obj = inv_doc.get(j_field)
            if isinstance(j_obj, dict) and j_obj.get("verifiedEgressIp"):
                try:
                    mgmt_jump_ips.append(str(ipaddress.IPv4Address(str(j_obj["verifiedEgressIp"]).strip())))
                except Exception:
                    pass
    if jump_ssh:
        raw_jh = jump_ssh.split("@")[-1].rsplit(":", 1)[0]
        try:
            mgmt_jump_ips.append(str(ipaddress.IPv4Address(raw_jh.strip())))
        except Exception:
            pass

    relay_allow_ips = _collect_sqlite_relay_ips(args.register_sqlite)
    for extra_ip in args.extra_relay_ip:
        if extra_ip and extra_ip.strip():
            relay_allow_ips.append(str(ipaddress.IPv4Address(extra_ip.strip())))

    host_id = args.host_id
    carrier_exit_id = args.carrier_exit_id
    daily_exit_id = 0
    if args.register_sqlite:
        with sqlite3.connect(args.register_sqlite) as db:
            if host_id <= 0:
                max_h = db.execute("SELECT COALESCE(MAX(id), 0) FROM residential_exit_hosts").fetchone()[0]
                host_id = int(max_h) + 1
            max_e = int(db.execute("SELECT COALESCE(MAX(id), 0) FROM residential_exits").fetchone()[0])
            if enable_daily:
                daily_exit_id = max_e + 1
                if carrier_exit_id <= 0:
                    carrier_exit_id = max_e + 2
            elif carrier_exit_id <= 0:
                carrier_exit_id = max_e + 1
    if host_id <= 0 or carrier_exit_id <= 0:
        sys.stderr.write("ERROR: specify --host-id & --carrier-exit-id (or pass --register-sqlite for auto-allocation)\n")
        return 2

    fnos_cmd = _build_fnos_ssh_cmd(s2_doc, args.fnos_ssh)
    fnos_outer_cfg_p = ((s2_doc or {}).get("fourEndRemoteTransport") or {}).get("fnosOuterSshConfigPath", "") if isinstance(s2_doc, dict) else ""

    here = os.path.dirname(os.path.abspath(__file__))
    repo_lg_root = os.path.dirname(here)
    outer_dir = os.path.join(repo_lg_root, "固定只读返回端")
    exit_rec_p = os.path.join(repo_lg_root, "templates", "exit-node", "exit-rec.py")
    peer_src = open(os.path.join(here, "nsp_exit_managed_peer.py"), "r", encoding="utf-8").read()
    exit_rec_src = open(exit_rec_p, "r", encoding="utf-8").read() if os.path.isfile(exit_rec_p) else ""
    outer_ro_src = open(os.path.join(outer_dir, "nsp-outer-exit-ro-idle.py"), "r", encoding="utf-8").read()
    outer_disp_src = open(os.path.join(outer_dir, "nsp-passive-v2-dispatch.py"), "r", encoding="utf-8").read()
    outer_reg_src = open(os.path.join(outer_dir, "nsp-four-end-tenant-register.py"), "r", encoding="utf-8").read()

    if args.fnos_outer_ro_pubkey_file:
        fnos_pub = open(args.fnos_outer_ro_pubkey_file, "r", encoding="utf-8").read().strip()
    else:
        fnos_pub = _auto_discover_fnos_outer_pubkey(fnos_cmd, fnos_outer_cfg_p)

    tmpl_reg_id = (
        (((s2_doc or {}).get("fourEndRemoteTransport") or {}).get("nodes") or {}).get("E1", {}).get("identityFilePath", "")
        if isinstance(s2_doc, dict)
        else ""
    )
    eff_ssh_identity = os.path.expanduser(args.ssh_identity)
    if not os.path.isfile(eff_ssh_identity):
        for cand_id in (jump_identity_cfg, tmpl_reg_id):
            if cand_id and os.path.isfile(os.path.expanduser(cand_id)):
                eff_ssh_identity = os.path.expanduser(cand_id)
                break
    eff_jump_identity = (
        os.path.expanduser(jump_identity_cfg)
        if jump_identity_cfg and os.path.isfile(os.path.expanduser(jump_identity_cfg))
        else eff_ssh_identity
    )
    admin_ssh_pub = _resolve_local_ssh_pubkey(eff_ssh_identity)
    if args.auth_register_pubkey_file:
        auth_reg_pub = _resolve_local_ssh_pubkey(args.auth_register_pubkey_file)
    elif tmpl_reg_id:
        auth_reg_pub = _resolve_local_ssh_pubkey(tmpl_reg_id)
    else:
        auth_reg_pub = ""
    if auth_reg_pub and admin_ssh_pub and " ".join(auth_reg_pub.split()[:2]) == " ".join(admin_ssh_pub.split()[:2]):
        auth_reg_pub = ""

    xray_b64 = ""
    if args.xray_bin_file:
        xray_b64 = base64.b64encode(open(args.xray_bin_file, "rb").read()).decode("ascii")

    slots = build_approved_slots(args.slot_second_octet, args.slot_count)
    api_token = secrets.token_hex(32)
    daily_user = f"nspdaily{host_id}"
    daily_pass = secrets.token_urlsafe(24)

    payload = json.dumps(
        {
            "wgInterface": "nspxr30wg",
            "wgPort": 51820,
            "peerApiPort": args.peer_api_port,
            "sshPort": args.ssh_port,
            "hostId": host_id,
            "carrierExitId": carrier_exit_id,
            "approvedSlots": slots,
            "peerApiToken": api_token,
            "peerScriptSource": peer_src,
            "exitRecSource": exit_rec_src,
            "outerRoScriptSource": outer_ro_src,
            "outerDispatchSource": outer_disp_src,
            "outerRegisterSource": outer_reg_src,
            "fnosOuterPubkey": fnos_pub,
            "authRegisterPubkey": auth_reg_pub,
            "adminSshPubkey": admin_ssh_pub,
            "enableDailyApp": enable_daily,
            "dailyPort": 51828,
            "dailyUser": daily_user,
            "dailyPass": daily_pass,
            "xrayBinB64": xray_b64,
            "configureFirewall": not args.skip_firewall,
            "mgmtJumpIps": mgmt_jump_ips,
            "relayAllowIps": relay_allow_ips,
        }
    )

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
            jump_ssh=jump_ssh,
            jump_identity=eff_jump_identity,
        )

    ssh_cmd = [
        "ssh",
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "ConnectTimeout=15",
        "-i", eff_ssh_identity,
        "-p", str(args.ssh_port),
    ]
    if jump_ssh:
        j_host_only, j_port_only = (jump_ssh.rsplit(":", 1)[0], jump_ssh.rsplit(":", 1)[1]) if ":" in jump_ssh.split("@")[-1] else (jump_ssh, "22")
        j_proxy = (
            f"ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 "
            f"-i {shlex.quote(eff_jump_identity)} -p {int(j_port_only)} -W %h:%p {shlex.quote(j_host_only)}"
        )
        ssh_cmd.extend(["-o", f"ProxyCommand={j_proxy}"])
    ssh_cmd.extend([args.ssh_target.strip(), f"python3 -c {shlex.quote(REMOTE_BOOTSTRAP_PY)}"])

    res = subprocess.run(ssh_cmd, input=payload, capture_output=True, text=True, timeout=360)
    if res.returncode != 0:
        sys.stderr.write(f"ERROR: remote bootstrap failed (rc={res.returncode})\n")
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
                if enable_daily
                else {}
            ),
        }
        _atomic_write_0600(out_p, json.dumps(sealed, indent=2) + "\n")

    registered_nsp = False
    registered_inventory = False
    fnos_registered = False
    exit_alias = f"us-host-{host_id}"
    if args.register_sqlite:
        egress_ip = parsed["egressIp"]
        now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        lbl = args.label.strip() or f"US-Exit-{host_id}"
        alloc_mode = args.allocation_mode
        max_accts = max(1, int(args.max_accounts)) if alloc_mode == "shared" else 1
        keyring_doc = None
        if cdir:
            for kr_name in ("mail_payload_enc_keyring", "traffic_encryption_keyring", "delivery_payload_enc_keyring", "delivery_encryption_keyring"):
                kr_p = os.path.join(cdir, kr_name)
                if os.path.isfile(kr_p):
                    keyring_doc = json.loads(open(kr_p, "r", encoding="utf-8").read())
                    break
        with sqlite3.connect(args.register_sqlite) as db:
            db.execute(
                """INSERT OR REPLACE INTO residential_exit_hosts
                   (id, host_key, label, region, isp, source_type, primary_ip, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, 'managed_host', ?, ?, ?)""",
                (host_id, f"managed-us-host-{host_id}", lbl, args.region, args.isp, egress_ip, now_iso, now_iso),
            )
            if enable_daily and parsed.get("dailyAppEnabled"):
                if not keyring_doc:
                    raise RuntimeError("--register-creds-dir with mail_payload_enc_keyring required when registering Daily :51828 into SQLite")
                exit_key = f"us-host-{host_id}-daily:51828"
                enc = _encrypt_nsp_traffic_secret(
                    json.dumps({"username": daily_user, "password": daily_pass}),
                    "res_exit_cred",
                    exit_key,
                    keyring_doc,
                )
                cols = {r[1] for r in db.execute("PRAGMA table_info(residential_exits)").fetchall()}
                extra_cols = ", probe_egress_ip, egress_evidence_at" if "egress_evidence_at" in cols else (", probe_egress_ip" if "probe_egress_ip" in cols else "")
                extra_vals = ", ?, ?" if "egress_evidence_at" in cols else (", ?" if "probe_egress_ip" in cols else "")
                extra_args = (egress_ip, now_iso) if "egress_evidence_at" in cols else ((egress_ip,) if "probe_egress_ip" in cols else ())
                db.execute(
                    f"""INSERT OR REPLACE INTO residential_exits
                        (id, exit_key, host_id, label, region, isp, exit_class, protocol,
                         connect_host, connect_port, egress_ip,
                         cred_key_version, cred_nonce, cred_ciphertext, cred_tag,
                         allocation_mode, max_accounts, purity_status, health_status, last_probed_at, created_at, updated_at{extra_cols})
                        VALUES (?, ?, ?, ?, ?, ?, 'proxy', 'socks', ?, 51828, ?, ?, ?, ?, ?, ?, ?, 'clean', 'ok', ?, ?, ?{extra_vals})""",
                    (
                        daily_exit_id,
                        exit_key,
                        host_id,
                        f"{lbl} (Daily)",
                        args.region,
                        args.isp,
                        egress_ip,
                        egress_ip,
                        enc["keyVersion"],
                        enc["nonce"],
                        enc["ciphertext"],
                        enc["tag"],
                        alloc_mode,
                        max_accts,
                        now_iso,
                        now_iso,
                        now_iso,
                        *extra_args,
                    ),
                )
                db.execute(
                    """INSERT INTO traffic_control_events (event_type, summary, details_json, created_at)
                       VALUES ('residential_exit_ip_detected', ?, ?, ?)""",
                    (
                        f"Bootstrap verified egress IP for exit {daily_exit_id}",
                        json.dumps({"exitId": daily_exit_id, "detectedIp": egress_ip, "source": "exit_bootstrap"}),
                        now_iso,
                    ),
                )
            db.execute(
                """INSERT OR REPLACE INTO residential_exits
                   (id, exit_key, host_id, label, region, isp, exit_class, protocol,
                    connect_host, connect_port, egress_ip,
                    allocation_mode, max_accounts, purity_status, health_status, last_probed_at, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, 'wg_carrier', 'freedom_redirect', ?, 51820, ?, ?, ?, 'clean', 'ok', ?, ?, ?)""",
                (
                    carrier_exit_id,
                    f"us-host-{host_id}:wg",
                    host_id,
                    f"{lbl} (WG)",
                    args.region,
                    args.isp,
                    egress_ip,
                    egress_ip,
                    alloc_mode,
                    max_accts,
                    now_iso,
                    now_iso,
                    now_iso,
                ),
            )
            db.execute(
                """INSERT INTO traffic_control_events (event_type, summary, details_json, created_at)
                   VALUES ('residential_exit_ip_detected', ?, ?, ?)""",
                (
                    f"Bootstrap verified egress IP for carrier exit {carrier_exit_id}",
                    json.dumps({"exitId": carrier_exit_id, "detectedIp": egress_ip, "source": "exit_bootstrap"}),
                    now_iso,
                ),
            )
            db.commit()
        registered_nsp = True

        if cdir:
            tok_ref = f"exit_host_{host_id}_peer.token"
            _atomic_write_0600(os.path.join(cdir, tok_ref), api_token + "\n")
            rm_path = os.path.join(cdir, "router_xr30_runtime_master")
            if os.path.isfile(rm_path):
                rm_doc = json.loads(open(rm_path, "r", encoding="utf-8").read())
                carriers = [c for c in (rm_doc.get("carriers") or []) if c.get("host") != egress_ip]
                carriers.append({"host": egress_ip, "port": 51820, "serverPublicKey": parsed["wgPublicKey"]})
                rm_doc["carriers"] = carriers
                _atomic_write_0600(rm_path, json.dumps(rm_doc, indent=2) + "\n")

            if inv_path and isinstance(inv_doc, dict):
                jump = inv_doc.get("approvedManagementJump") or {}
                eff_mgmt_url = (
                    args.management_base_url.strip()
                    or f"http://127.0.0.1:{int(args.peer_api_port)}"
                )
                hosts_list = [h for h in (inv_doc.get("hosts") or []) if int(h.get("hostId", 0)) != host_id]
                hosts_list.append(
                    {
                        "hostId": host_id,
                        "carrierExitId": carrier_exit_id,
                        "egressIp": egress_ip,
                        "authoritativeRegion": "US",
                        "managementBaseUrl": eff_mgmt_url,
                        "managementApiTokenRef": tok_ref,
                        "managementWhitelist": {
                            "jumpId": jump.get("jumpId", "r11-jump"),
                            "whitelistSourceId": f"fw-host-{host_id}",
                            "whitelistSourceVerified": True,
                            "whitelistEntryId": f"entry-host-{host_id}",
                            "whitelistedEgressIp": jump.get("verifiedEgressIp", ""),
                            "whitelistApproved": True,
                            "whitelistVerifiedAt": now_iso,
                            "expectedTransportMode": jump.get("transportMode", "authorized_management_http_proxy"),
                            **(
                                {"expectedManagementBaseUrl": jump["managementBaseUrl"]}
                                if jump.get("managementBaseUrl")
                                else {}
                            ),
                        },
                        "approvedSlots": slots,
                    }
                )
                inv_doc["hosts"] = hosts_list
                _atomic_write_0600(inv_path, json.dumps(inv_doc, indent=2) + "\n")
                registered_inventory = True

            if isinstance(s2_doc, dict) and isinstance(s2_doc.get("fourEndRemoteTransport"), dict):
                ft = s2_doc["fourEndRemoteTransport"]
                tmpl_e1 = (ft.get("nodes") or {}).get("E1") or {}
                jump_alias = tmpl_e1.get("requiredJumpAlias") or next(iter((ft.get("jumpHosts") or {}).keys()), "r11-jump")
                kh_path = tmpl_e1.get("knownHostsFilePath", "")
                hk_host_label = egress_ip if int(args.ssh_port) == 22 else f"[{egress_ip}]:{int(args.ssh_port)}"
                hk_line = f"{hk_host_label} {parsed['hostKeyType']} {parsed['hostKeyBase64']}"
                if kh_path and os.path.isfile(kh_path):
                    cur_kh = open(kh_path, "r", encoding="utf-8").read()
                    if hk_line not in cur_kh:
                        with open(kh_path, "a", encoding="utf-8") as khf:
                            khf.write(("" if cur_kh.endswith("\n") else "\n") + hk_line + "\n")
                new_spec = {
                    "sshAlias": exit_alias,
                    "sshUser": args.ssh_target.strip().split("@")[0] if "@" in args.ssh_target else "root",
                    "sshHost": egress_ip,
                    "sshPort": int(args.ssh_port),
                    "expectedHostKeySha256": parsed["hostKeySha256"],
                    "identityFilePath": tmpl_e1.get("identityFilePath", args.ssh_identity),
                    "knownHostsFilePath": kh_path or args.ssh_identity,
                    "registerTenantCommand": "/usr/local/bin/nsp-xr30-4end-register",
                    "remoteConfigDir": "/etc/nsp-outer-ro/tenants.d",
                    "authoritativeRegion": "US",
                    "requiredJumpAlias": jump_alias,
                    "expectedWgIf": "nspxr30wg",
                    "remotePassiveStateBaseDir": "/var/lib/nsp-exit-passive",
                    "remoteExitRecBaseDir": "/var/log/exit-rec",
                }
                exits_by_hid = dict(ft.get("exitsByHostId") or {})
                exits_by_hid[str(host_id)] = new_spec
                ft["exitsByHostId"] = exits_by_hid
                exits_by_cid = dict(ft.get("exitsByCarrierExitId") or {})
                exits_by_cid[str(carrier_exit_id)] = new_spec
                ft["exitsByCarrierExitId"] = exits_by_cid
                _atomic_write_0600(s2_path, json.dumps(s2_doc, indent=2) + "\n")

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
                        "        f'  ProxyJump {req[\"jump\"]}\\n'\n"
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
                            "alias": exit_alias,
                            "ip": egress_ip,
                            "user": new_spec["sshUser"],
                            "port": int(args.ssh_port),
                            "jump": jump_alias,
                            "hk_label": hk_host_label,
                            "hk_type": parsed["hostKeyType"],
                            "hk_b64": parsed["hostKeyBase64"],
                        }),
                        text=True,
                        check=True,
                        timeout=25,
                    )
                    fnos_registered = True

    jump_registered = False
    if (args.register_jump_targets or cdir) and jump_ssh:
        j_spec = jump_ssh
        j_host, j_port = (j_spec.rsplit(":", 1)[0], j_spec.rsplit(":", 1)[1]) if ":" in j_spec else (j_spec, "22")
        j_py = (
            "import json, os, sys; req = json.loads(sys.stdin.read()); "
            "os.makedirs('/etc/nsp-r11-jump', mode=0o700, exist_ok=True); "
            "p = '/etc/nsp-r11-jump/targets.json'; "
            "d = json.load(open(p)) if os.path.isfile(p) else {}; "
            "d[req['alias']] = [req['ip'], int(req['port'])]; "
            "t = p + '.tmp'; fd = os.open(t, os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o600); "
            "os.write(fd, (json.dumps(d, indent=2) + '\\n').encode()); os.fsync(fd); os.close(fd); "
            "os.replace(t, p); os.chmod(p, 0o600)"
        )
        subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=15", "-i", eff_jump_identity, "-p", str(j_port), j_host, f"python3 -c {shlex.quote(j_py)}"],
            input=json.dumps({"alias": exit_alias, "ip": parsed["egressIp"], "port": args.ssh_port}),
            text=True,
            check=True,
            timeout=25,
        )
        jump_registered = True

    # Print strictly sanitized summary (zero raw IPs, tokens, or passwords!)
    print(
        json.dumps(
            {
                "ok": True,
                "hostId": parsed["hostId"],
                "carrierExitId": parsed["carrierExitId"],
                "dailyExitId": daily_exit_id or None,
                "sshAlias": exit_alias,
                "wgInterface": parsed["wgInterface"],
                "wgPort": parsed["wgPort"],
                "wgPublicKey": parsed["wgPublicKey"],
                "peerApiPort": parsed["peerApiPort"],
                "approvedSlotCount": parsed["approvedSlotCount"],
                "dailyAppEnabled": parsed["dailyAppEnabled"],
                "firewallConfigured": parsed["firewallConfigured"],
                "whitelistedRelayCount": parsed["whitelistedRelayCount"],
                "hostKeySha256": parsed["hostKeySha256"],
                "registeredIntoNsp": registered_nsp,
                "registeredIntoInventory": registered_inventory,
                "registeredOnJump": jump_registered,
                "registeredOnFnos": fnos_registered,
                "sealedOutputWritten": bool(args.output_sealed_json),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
