#!/usr/bin/env bash
# live-guardian US Residential Exit One-Click Provisioning & Multi-Customer Peer Hot-Plugger
# Usage:
#   1. Brand-new US Exit box:
#      sudo bash install_exit.sh bootstrap --relay-ips "192.0.2.4,192.0.2.5,192.0.2.6,192.0.2.7" \
#        --wg-ip "10.99.0.2" --client-wg-pub "<WG0_PUB>" --client-probe-pub "<PROBE_PUB>" [--bridge-uuid "<UUID>"]
#   2. Add a new VIP customer onto an EXISTING shared Exit (zero tunnel restart, 0ms packet drop):
#      sudo bash install_exit.sh add-peer --wg-ip "10.99.2.10" --client-wg-pub "<WG1_PUB>" [--client-probe-pub "<PROBE_PUB>"] [--bridge-uuid "<UUID>"]
set -euo pipefail

MODE="${1:-}"
shift || true

RELAY_IPS=""
CLIENT_WG_IP="10.99.0.2"
CLIENT_WG_PUB=""
CLIENT_PROBE_PUB=""
BRIDGE_UUID=""

while [ $# -gt 0 ]; do
  case "$1" in
    --relay-ips) RELAY_IPS="$2"; shift 2 ;;
    --wg-ip) CLIENT_WG_IP="$2"; shift 2 ;;
    --client-wg-pub) CLIENT_WG_PUB="$2"; shift 2 ;;
    --client-probe-pub) CLIENT_PROBE_PUB="$2"; shift 2 ;;
    --bridge-uuid) BRIDGE_UUID="$2"; shift 2 ;;
    *) echo "Unknown arg: $1" >&2; exit 1 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

# Compute /30 main & probe gateway/client quartet from CLIENT_WG_IP (e.g. 10.99.2.10 -> gw .9, client .10, probe_gw .13, probe_client .14)
read -r MAIN_GW MAIN_CLI PROBE_GW PROBE_CLI < <(python3 - "$CLIENT_WG_IP" <<'PY'
import sys
p = sys.argv[1].strip().split(".")
assert len(p) == 4 and all(x.isdigit() for x in p), f"Bad IP: {sys.argv[1]}"
b = (int(p[3]) // 4) * 4
pre = f"{p[0]}.{p[1]}.{p[2]}"
print(f"{pre}.{b+1} {pre}.{b+2} {pre}.{b+5} {pre}.{b+6}")
PY
)

detect_wan_if() {
  local d
  d=$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
  echo "${d:-eth0}"
}

install_exit_rec() {
  install -m 0755 "$SCRIPT_DIR/exit-rec.py" /usr/local/bin/exit-rec.py
  cat > /etc/systemd/system/exit-rec.service <<'EOF'
[Unit]
Description=Passive Exit-Side Stream Forensics Recorder (Read-Only)
After=network-online.target wg-quick@wg0.service

[Service]
Type=simple
Nice=10
OOMScoreAdjust=500
ExecStart=/usr/bin/python3 /usr/local/bin/exit-rec.py
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now exit-rec.service
}

add_peer_online() {
  [ -n "$CLIENT_WG_PUB" ] || { echo "ERROR: --client-wg-pub required" >&2; exit 1; }

  # 1. Assign /30 gateway IP(s) on wg0 online if missing
  ip -4 addr show dev wg0 | grep -q " ${MAIN_GW}/30" || ip addr add "${MAIN_GW}/30" dev wg0
  if [ -n "$CLIENT_PROBE_PUB" ]; then
    ip -4 addr show dev wg0 | grep -q " ${PROBE_GW}/30" || ip addr add "${PROBE_GW}/30" dev wg0
  fi

  # 2. Hot-plug WireGuard peer(s) into live kernel wg0 WITHOUT restarting wg0!
  wg set wg0 peer "$CLIENT_WG_PUB" allowed-ips "${MAIN_CLI}/32"
  if [ -n "$CLIENT_PROBE_PUB" ]; then
    wg set wg0 peer "$CLIENT_PROBE_PUB" allowed-ips "${PROBE_CLI}/32"
  fi

  # 3. Persist into /etc/wireguard/wg0.conf idempotently
  if [ -f /etc/wireguard/wg0.conf ]; then
    python3 - /etc/wireguard/wg0.conf "$MAIN_GW" "$MAIN_CLI" "$CLIENT_WG_PUB" "$PROBE_GW" "$PROBE_CLI" "$CLIENT_PROBE_PUB" <<'PY'
import pathlib, re, sys
cfg_p = pathlib.Path(sys.argv[1])
mgw, mcli, mpub, pgw, pcli, ppub = sys.argv[2:8]
txt = cfg_p.read_text()

for gw in ([mgw, pgw] if ppub else [mgw]):
    cidr = f"{gw}/30"
    if cidr not in txt:
        txt = re.sub(r"(?m)^(\s*Address\s*=\s*.+)$", rf"\1, {cidr}", txt, count=1)

if mpub not in txt:
    txt = txt.rstrip() + f"\n\n[Peer]\nPublicKey = {mpub}\nAllowedIPs = {mcli}/32\n"
if ppub and ppub not in txt:
    txt = txt.rstrip() + f"\n\n[Peer]\nPublicKey = {ppub}\nAllowedIPs = {pcli}/32\n"
cfg_p.write_text(txt)
PY
    chmod 600 /etc/wireguard/wg0.conf
  fi

  # 4. Update nftables live_fw online & persistently (supports both @live_clients set and WG_CLIENTS define)
  if nft list set inet live_fw live_clients >/dev/null 2>&1; then
    nft add element inet live_fw live_clients "{ ${MAIN_CLI} }"
  fi
  if [ -f /etc/nftables-live.conf ]; then
    python3 - /etc/nftables-live.conf "$MAIN_GW" "$MAIN_CLI" "$PROBE_GW" <<'PY'
import pathlib, re, sys
p = pathlib.Path(sys.argv[1])
mgw, mcli, pgw = sys.argv[2:5]
txt = p.read_text()
if mcli not in txt:
    txt = re.sub(r"(elements\s*=\s*\{\s*)([^}]+)(\})", lambda m: f"{m.group(1)}{m.group(2).strip()}, {mcli} {m.group(3)}", txt, count=1)
    txt = re.sub(r"(define\s+WG_CLIENTS\s*=\s*\{\s*)([^}]+)(\})", lambda m: f"{m.group(1)}{m.group(2).strip()}, {mcli} {m.group(3)}", txt, count=1)
for gw in (mgw, pgw):
    if gw not in txt and "icmp type echo-request accept" in txt:
        txt = re.sub(r"(ip daddr \{\s*)([^}]+)(\}\s*icmp type echo-request accept)", lambda m: f"{m.group(1)}{m.group(2).strip()}, {gw} {m.group(3)}", txt, count=1)
p.write_text(txt)
PY
    nft -c -f /etc/nftables-live.conf && nft -f /etc/nftables-live.conf
  fi

  # 5. Optional: Add secondary-Wi-Fi VLESS bridge UUID to /etc/xray-exit/config.json
  if [ -n "$BRIDGE_UUID" ] && [ -f /etc/xray-exit/config.json ]; then
    python3 - /etc/xray-exit/config.json "$BRIDGE_UUID" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
uid = sys.argv[2].strip()
doc = json.loads(p.read_text())
changed = False
for ib in doc.get("inbounds", []):
    if ib.get("protocol") == "vless":
        clis = ib.setdefault("settings", {}).setdefault("clients", [])
        if not any(c.get("id") == uid for c in clis):
            clis.append({"id": uid})
            changed = True
if changed:
    p.write_text(json.dumps(doc, indent=2) + "\n")
    sys.exit(10)
PY
    rc=$?
    [ "$rc" -eq 10 ] && systemctl restart xray-exit.service || true
  fi

  echo "EXIT_PUBKEY=$(cat /etc/wireguard/server.pub 2>/dev/null || wg show wg0 public-key)"
  echo "OK: Peer ${MAIN_CLI}/32 (gw ${MAIN_GW}/30, probe ${PROBE_CLI}/32 -> ${PROBE_GW}/30) active on $(hostname)"
}

bootstrap_new_exit() {
  [ -n "$RELAY_IPS" ] || { echo "ERROR: --relay-ips required for bootstrap" >&2; exit 1; }
  [ -n "$CLIENT_WG_PUB" ] || { echo "ERROR: --client-wg-pub required for bootstrap" >&2; exit 1; }
  WAN_IF="$(detect_wan_if)"

  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq wireguard-tools unbound nftables python3 curl ca-certificates unzip

  # 1. Kernel BBR + FQ + IPv4 forwarding
  cat > /etc/sysctl.d/99-live-exit.conf <<'EOF'
net.ipv4.ip_forward = 1
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
EOF
  sysctl --system >/dev/null

  # 2. WireGuard wg0 setup
  mkdir -p /etc/wireguard
  chmod 700 /etc/wireguard
  if [ ! -f /etc/wireguard/server.key ]; then
    umask 077
    wg genkey | tee /etc/wireguard/server.key | wg pubkey > /etc/wireguard/server.pub
  fi
  SRV_PRIV="$(cat /etc/wireguard/server.key)"
  ADDR_LIST="${MAIN_GW}/30, 10.99.255.53/32"
  [ -n "$CLIENT_PROBE_PUB" ] && ADDR_LIST="${MAIN_GW}/30, ${PROBE_GW}/30, 10.99.255.53/32"

  cat > /etc/wireguard/wg0.conf <<EOF
[Interface]
Address = ${ADDR_LIST}
ListenPort = 51820
PrivateKey = ${SRV_PRIV}
MTU = 1256

[Peer]
PublicKey = ${CLIENT_WG_PUB}
AllowedIPs = ${MAIN_CLI}/32
EOF
  if [ -n "$CLIENT_PROBE_PUB" ]; then
    cat >> /etc/wireguard/wg0.conf <<EOF

[Peer]
PublicKey = ${CLIENT_PROBE_PUB}
AllowedIPs = ${PROBE_CLI}/32
EOF
  fi
  chmod 600 /etc/wireguard/wg0.conf
  systemctl enable --now wg-quick@wg0.service

  # 3. Unbound clean US residential DNS on 10.99.255.53 (blocks iCloud Private Relay & AAAA IPv6 leaks)
  systemctl disable --now systemd-resolved 2>/dev/null || true
  for f in /etc/unbound/unbound.conf.d/root-auto-trust-anchor-file.conf /etc/unbound/unbound.conf.d/resolvconf_resolvers.conf; do
    [ -f "$f" ] && mv -f "$f" "${f}.disabled" || true
  done
  cat > /etc/unbound/unbound.conf.d/live-clean-dns.conf <<EOF
server:
    local-zone: "mask.icloud.com." always_nxdomain
    local-zone: "mask-h2.icloud.com." always_nxdomain
    local-zone: "mask-api.icloud.com." always_nxdomain
    local-zone: "mask.apple-dns.net." always_nxdomain
    local-zone: "mask-h2.apple-dns.net." always_nxdomain
    module-config: "iterator"
    interface: 127.0.0.1
    interface: ${MAIN_GW}
    interface: 10.99.255.53
    port: 53
    ip-freebind: yes
    access-control: 127.0.0.0/8 allow
    access-control: 10.0.0.0/8 allow
    do-ip4: yes
    do-ip6: no
    do-udp: yes
    do-tcp: yes
    prefer-ip6: no
    private-address: ::/0
    hide-identity: yes
    hide-version: yes
    qname-minimisation: yes
    prefetch: yes
    serve-expired: yes
    cache-min-ttl: 60

forward-zone:
    name: "."
    forward-addr: 1.1.1.1
    forward-addr: 1.0.0.1
    forward-addr: 8.8.8.8
EOF
  systemctl enable --now unbound.service
  systemctl restart unbound.service

  # 4. Dedicated live-fw.service (nftables: strict relay-only stealth + DSCP ef + MSS clamping + @live_clients NAT)
  SSHD_PORT="$(ss -tlpn 2>/dev/null | awk '/sshd/{split($4,a,":"); p=a[length(a)]; if(p~/^[0-9]+$/){print p; exit}}')"
  [ -n "$SSHD_PORT" ] || SSHD_PORT="22"
  CUR_SSH_IP="$(echo "${SSH_CONNECTION:-}" | awk '{print $1}')"
  RAW_RELAYS="$RELAY_IPS"
  if [ -n "$CUR_SSH_IP" ] && echo "$CUR_SSH_IP" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'; then
    RAW_RELAYS="${RAW_RELAYS},${CUR_SSH_IP}"
  fi
  RELAY_NFT_SET="$(echo "$RAW_RELAYS" | tr ',' '\n' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' | grep -v '^$' | awk '!seen[$0]++' | paste -sd ', ' -)"
  cat > /etc/nftables-live.conf <<EOF
#!/usr/sbin/nft -f

table inet live_fw
delete table inet live_fw

define WAN_IF = "${WAN_IF}"
define WG_IF = "wg0"
define RELAY_IPS = { ${RELAY_NFT_SET} }

table inet live_fw {
    set live_clients {
        type ipv4_addr
        elements = { ${MAIN_CLI} }
    }

    chain input {
        type filter hook input priority filter; policy drop;
        iifname "lo" accept
        ct state established,related accept
        ct state invalid drop
        iifname "tailscale0" accept
        ip saddr \$RELAY_IPS tcp dport ${SSHD_PORT} accept
        ip saddr \$RELAY_IPS udp dport 51820 accept
        ip saddr \$RELAY_IPS tcp dport 51828 accept
        iifname \$WG_IF udp dport 53 accept
        iifname \$WG_IF tcp dport 53 accept
        iifname \$WG_IF ip saddr 10.99.0.0/16 icmp type echo-request accept
        ip6 nexthdr icmpv6 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept
    }

    chain mangle_forward {
        type filter hook forward priority mangle; policy accept;
        iifname \$WG_IF tcp flags syn / syn,rst tcp option maxseg size set rt mtu
        oifname \$WG_IF tcp flags syn / syn,rst tcp option maxseg size set rt mtu
        iifname \$WG_IF oifname \$WAN_IF ip dscp set ef
    }

    chain mangle_output {
        type route hook output priority mangle; policy accept;
        udp sport 51820 ip dscp set ef
    }

    chain forward {
        type filter hook forward priority filter; policy drop;
        ct state established,related accept
        ct state invalid drop
        iifname \$WG_IF oifname \$WAN_IF ip saddr @live_clients accept
    }

    chain srcnat {
        type nat hook postrouting priority srcnat; policy accept;
        iifname \$WG_IF oifname \$WAN_IF ip saddr @live_clients masquerade
    }
}
EOF
  cat > /etc/systemd/system/live-fw.service <<'EOF'
[Unit]
Description=Dedicated Live Exit Firewall (table inet live_fw)
DefaultDependencies=no
After=local-fs.target
Wants=network-pre.target
Before=network-pre.target shutdown.target
Conflicts=shutdown.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStartPre=/usr/sbin/nft -c -f /etc/nftables-live.conf
ExecStart=/usr/sbin/nft -f /etc/nftables-live.conf
ExecReload=/usr/sbin/nft -c -f /etc/nftables-live.conf
ExecReload=/usr/sbin/nft -f /etc/nftables-live.conf
ExecStop=/usr/sbin/nft delete table inet live_fw

[Install]
WantedBy=sysinit.target
EOF
  systemctl daemon-reload
  systemctl enable --now live-fw.service

  # 5. Xray secondary-Wi-Fi bridge receiver (:51828) if --bridge-uuid given
  if [ -n "$BRIDGE_UUID" ]; then
    if [ ! -x /usr/local/bin/xray ]; then
      ARCH=$(uname -m)
      XARCH="64"
      [ "$ARCH" = "aarch64" ] && XARCH="arm64-v8a"
      TMPZ=$(mktemp -d)
      curl -fsSL -o "$TMPZ/xray.zip" "https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-${XARCH}.zip"
      unzip -qo "$TMPZ/xray.zip" -d "$TMPZ"
      install -m 0755 "$TMPZ/xray" /usr/local/bin/xray
      mkdir -p /usr/local/share/xray
      cp -f "$TMPZ"/*.dat /usr/local/share/xray/ 2>/dev/null || true
      rm -rf "$TMPZ"
    fi
    mkdir -p /etc/xray-exit
    cat > /etc/xray-exit/config.json <<EOF
{
  "log": { "loglevel": "warning" },
  "dns": { "servers": ["127.0.0.1"], "queryStrategy": "UseIPv4" },
  "inbounds": [
    {
      "tag": "in-relay-bridge",
      "listen": "0.0.0.0",
      "port": 51828,
      "protocol": "vless",
      "settings": { "clients": [{ "id": "${BRIDGE_UUID}" }], "decryption": "none" },
      "streamSettings": { "network": "tcp", "security": "none", "sockopt": { "tcpNoDelay": true } },
      "sniffing": { "enabled": false }
    }
  ],
  "outbounds": [
    { "tag": "direct-v4", "protocol": "freedom", "settings": { "domainStrategy": "UseIPv4" } },
    { "tag": "blocked", "protocol": "blackhole" }
  ],
  "routing": {
    "domainStrategy": "AsIs",
    "rules": [
      {
        "type": "field",
        "inboundTag": ["in-relay-bridge"],
        "ip": ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16"],
        "outboundTag": "blocked"
      },
      { "type": "field", "network": "tcp,udp", "outboundTag": "direct-v4" }
    ]
  }
}
EOF
    chmod 600 /etc/xray-exit/config.json
    cat > /etc/systemd/system/xray-exit.service <<'EOF'
[Unit]
Description=Xray Chained Residential Exit Receiver (TCP 51828)
After=network.target unbound.service

[Service]
Type=simple
Environment="XRAY_LOCATION_ASSET=/usr/local/share/xray"
ExecStart=/usr/local/bin/xray run -c /etc/xray-exit/config.json
Restart=on-failure
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable --now xray-exit.service
  fi

  # 6. Multi-tenant passive 1Hz forensics recorder (exit-rec)
  install_exit_rec

  echo "EXIT_PUBKEY=$(cat /etc/wireguard/server.pub)"
  echo "OK: US Residential Exit bootstrapped cleanly on $(hostname) (WAN=${WAN_IF}, client=${MAIN_CLI}/32)"
}

case "$MODE" in
  bootstrap) bootstrap_new_exit ;;
  add-peer)  install_exit_rec; add_peer_online ;;
  upgrade-recorder) install_exit_rec ;;
  *) echo "Usage: $0 {bootstrap|add-peer|upgrade-recorder} [options]" >&2; exit 1 ;;
esac
