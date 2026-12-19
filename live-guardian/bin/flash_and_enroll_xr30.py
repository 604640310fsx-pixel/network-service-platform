#!/usr/bin/env python3
"""
One-Command Factory Warehouse XR30 Flash & Inventory Enrollment (`flash_and_enroll_xr30.py`)

Zero third-party dependencies (Python 3.11 stdlib).
Supports two clean modes:
  1) `--gen-10yr-device-tls <creds_dir>`:
     Mints/rotates a 10-year (3650-day) Device Direct TLS 1.3 CA + Leaf cert + SPKI pin (`0600`).
  2) `--router-host <192.168.1.1|192.168.6.1> --label <name> --auth-url <https://...>`:
     Factory-flashes a fresh Kwrt CMCC XR30 plugged into Ethernet and registers it into
     `xr30_device_inventory` (`status='available'`) BEFORE any customer order exists:
       - Sets LAN gateway to `192.168.6.1/24` (avoids ISP optical modem `192.168.1.1` conflict)
       - Installs `xr30-standard-agent`, `nsp-speedtest-worker`, `xr30-idle-speedtest.sh`,
         `xr30-live-rec-readonly.sh`, and `S96nsp-xr30-auto-enroll`
       - Generates unique CSPRNG `0600` device secrets (`device_pairing.token`, 3 WG X25519 keys,
         Worker X25519 key, strong Wi-Fi PSKs, `wg-roam-alert.webhook`, order-agnostic `auto-enroll.env`)
       - Reads back `deviceId`, `deviceCommitment` (SHA-256 only; raw pairing token stays on router!),
         `deviceWorkerKexPublicKey`, and `tailscaleIp`
       - Enrolls directly into NSP via `--register-sqlite <db_path>` or `--register-api-url`!
"""
import argparse
import atexit
import base64
import datetime
import hashlib
import json
import os
import secrets
import shlex
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import urllib.request
import uuid


def gen_10yr_device_tls(creds_dir: str, server_name: str, extra_sans: list[str]) -> dict:
    real_dir = os.path.realpath(os.path.abspath(creds_dir))
    os.makedirs(real_dir, mode=0o700, exist_ok=True)
    os.chmod(real_dir, 0o700)

    ca_key = os.path.join(real_dir, "router_device_tls_ca.key")
    ca_crt = os.path.join(real_dir, "router_device_tls_ca.crt")
    leaf_key = os.path.join(real_dir, "router_device_tls_key")
    leaf_crt = os.path.join(real_dir, "router_device_tls_cert")

    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-keyout", ca_key, "-out", ca_crt, "-days", "3650",
            "-subj", "/CN=NSP-XR30-Production-Device-CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        ],
        check=True,
        capture_output=True,
    )
    os.chmod(ca_key, 0o600)
    os.chmod(ca_crt, 0o600)

    csr_p = os.path.join(real_dir, ".tmp_leaf.csr")
    ext_p = os.path.join(real_dir, ".tmp_leaf.ext")
    san_items = [f"DNS:{server_name}", "IP:127.0.0.1"] + [s.strip() for s in extra_sans if s.strip()]
    with open(ext_p, "w", encoding="utf-8") as f:
        f.write(
            "basicConstraints=CA:FALSE\n"
            "keyUsage=critical,digitalSignature\n"
            "extendedKeyUsage=serverAuth\n"
            f"subjectAltName={','.join(dict.fromkeys(san_items))}\n"
        )
    subprocess.run(
        [
            "openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-keyout", leaf_key, "-out", csr_p, "-subj", f"/CN={server_name}",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl", "x509", "-req", "-in", csr_p, "-CA", ca_crt, "-CAkey", ca_key,
            "-CAcreateserial", "-out", leaf_crt, "-days", "3650", "-extfile", ext_p,
        ],
        check=True,
        capture_output=True,
    )
    for tmpf in (csr_p, ext_p, ca_crt.replace(".crt", ".srl")):
        if os.path.exists(tmpf):
            os.unlink(tmpf)
    os.chmod(leaf_key, 0o600)
    os.chmod(leaf_crt, 0o600)

    # Also mirror to local preflight names if used in local/staging harness
    for src_p, alias_name in ((ca_crt, "router_preflight_tls_ca.crt"), (leaf_key, "router_preflight_tls_key"), (leaf_crt, "router_preflight_tls_cert")):
        dst_p = os.path.join(real_dir, alias_name)
        with open(src_p, "rb") as sf:
            data = sf.read()
        fd = os.open(dst_p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)

    pub_pem = subprocess.check_output(["openssl", "x509", "-in", leaf_crt, "-pubkey", "-noout"])
    spki_der = subprocess.check_output(["openssl", "pkey", "-pubin", "-outform", "DER"], input=pub_pem)
    leaf_pin = "sha256//" + base64.b64encode(hashlib.sha256(spki_der).digest()).decode("ascii")
    ca_sha256 = hashlib.sha256(open(ca_crt, "rb").read()).hexdigest()
    dates_out = subprocess.check_output(["openssl", "x509", "-in", leaf_crt, "-noout", "-dates"], text=True).strip()
    return {
        "ok": True,
        "mode": "gen_10yr_device_tls",
        "serverName": server_name,
        "validityDays": 3650,
        "caCertPath": ca_crt,
        "caCertSha256": ca_sha256,
        "leafSpkiPin": leaf_pin,
        "dates": dates_out.splitlines(),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="One-command XR30 factory warehouse flash & inventory enroll")
    ap.add_argument("--gen-10yr-device-tls", default="", help="Generate 10-year Device Direct TLS CA+Leaf in target 0700 creds dir")
    ap.add_argument("--tls-server-name", default="device-auth.nsp.internal")
    ap.add_argument("--tls-extra-san", action="append", default=[], help="Extra SAN entry e.g. DNS:api.example.com or IP:100.x.y.z")

    ap.add_argument("--router-host", default="192.168.6.1", help="Fresh Kwrt XR30 LAN IP (192.168.1.1 or 192.168.6.1)")
    ap.add_argument("--ssh-identity", default=os.path.expanduser("~/.ssh/id_ed25519"))
    ap.add_argument("--known-hosts-file", default="")
    ap.add_argument("--label", default="", help="Human inventory label e.g. XR30-Batch1-02")
    ap.add_argument("--device-id", default="", help="Optional UUID (auto-generated if omitted)")
    ap.add_argument("--auth-url", default="", help="Cloud NSP HTTPS URL e.g. https://nsp.example.com")
    ap.add_argument("--allow-public-webpki", action="store_true", help="Use public WebPKI TLS 1.3 (Let's Encrypt / Cloudflare)")
    ap.add_argument("--ca-cert-file", default="", help="Optional pinned 10-year CA PEM file when not using public WebPKI")
    ap.add_argument("--ca-cert-pem-b64", default="", help="Optional base64-encoded pinned CA PEM (for Cloud-minted one-liner commands)")
    ap.add_argument("--leaf-pin", default="", help="Optional sha256//... leaf SPKI pin")
    ap.add_argument("--connect-ip", default="", help="Optional direct connect IPv4")
    ap.add_argument("--fnos-alert-url", default="http://100.99.104.108:28473/alert", help="Permanent Tailscale fnOS alert endpoint")
    ap.add_argument("--agent-arm64-bin", default="", help="Compiled xr30-standard-agent linux/arm64 binary path")
    ap.add_argument("--worker-arm64-bin", default="", help="Optional compiled nsp-speedtest-worker linux/arm64 binary path")
    ap.add_argument("--isolated-nonprod-worker-port", type=int, default=0, help="Optional non-prod fnOS worker port e.g. 28472 (default 0 uses production :28462)")
    ap.add_argument("--tailscale-authkey-file", default="", help="Optional 0600 file containing Tailscale auth key to join fresh Kwrt router to tailnet")
    ap.add_argument("--live-psk", default="", help="Optional Wi-Fi password (>=8 chars) for TK-Live-5G; auto-generated if omitted")
    ap.add_argument("--daily-psk", default="", help="Optional Wi-Fi password (>=8 chars) for OpenWrt_5G; auto-generated if omitted")
    ap.add_argument("--output-customer-card-file", default="", help="Optional 0600 local JSON file saving customer Wi-Fi passwords & device card (never printed to stdout)")
    ap.add_argument("--print-customer-card-stderr", action="store_true", help="Print one-time customer Wi-Fi card to interactive terminal stderr")
    ap.add_argument("--register-sqlite", default="", help="Optional local Auth SQLite path to enroll directly into xr30_device_inventory")
    ap.add_argument("--register-api-url", default="", help="Optional POST /api/admin/traffic/xr30-inventory or /api/router-deliveries/enroll-inventory URL")
    ap.add_argument("--enroll-token", default="", help="Optional 24h signed warehouse enrollment token for Cloud Auth HTTPS enrollment")
    ap.add_argument("--admin-cookie", default="", help="Optional admin session cookie when using --register-api-url")
    ap.add_argument("--admin-csrf", default="", help="Optional CSRF token when using --register-api-url")
    args = ap.parse_args()

    if args.gen_10yr_device_tls:
        res = gen_10yr_device_tls(args.gen_10yr_device_tls, args.tls_server_name, args.tls_extra_san)
        print(json.dumps(res, indent=2))
        return 0

    if not args.label.strip() or not args.auth_url.strip():
        sys.stderr.write("ERROR: --label and --auth-url are required for router flashing\n")
        return 2

    here = os.path.dirname(os.path.abspath(__file__))
    repo_root = os.path.dirname(os.path.dirname(here))
    xr30_dir = os.path.join(os.path.dirname(here), "XR30")
    init_path = os.path.join(xr30_dir, "nsp-xr30-auto-enroll.init")
    agent_go_dir = os.path.join(repo_root, "auth-service", "src", "traffic", "native", "xr30-standard-agent")
    boot_owner_init_path = os.path.join(agent_go_dir, "init.d-nsp-xr30-standard")
    idle_sh_path = os.path.join(xr30_dir, "xr30-idle-speedtest.sh")
    rec_ro_path = os.path.join(xr30_dir, "xr30-live-rec-readonly.sh")

    agent_bin_path = args.agent_arm64_bin.strip()
    worker_bin_path = args.worker_arm64_bin.strip()
    go_bin = next(
        (
            cand
            for cand in (
                shutil.which("go"),
                os.path.expanduser("~/.local/opt/go1.27.5/bin/go"),
                "/usr/local/go/bin/go",
                "/opt/homebrew/bin/go",
            )
            if cand and os.path.isfile(cand) and os.access(cand, os.X_OK)
        ),
        "",
    )
    if (not agent_bin_path or not os.path.isfile(agent_bin_path)) or (not worker_bin_path and os.path.isfile(os.path.join(xr30_dir, "main.go"))):
        build_td = tempfile.mkdtemp(prefix="xr30-arm64-build-")
        atexit.register(shutil.rmtree, build_td, True)
        go_env = {**os.environ, "GOOS": "linux", "GOARCH": "arm64", "CGO_ENABLED": "0"}
        if not agent_bin_path or not os.path.isfile(agent_bin_path):
            if not os.path.isfile(go_bin) or not os.path.isdir(agent_go_dir):
                sys.stderr.write("ERROR: --agent-arm64-bin missing and local Go source/compiler unavailable\n")
                return 2
            agent_bin_path = os.path.join(build_td, "xr30-standard-agent")
            subprocess.run([go_bin, "build", "-trimpath", "-ldflags=-s -w", "-o", agent_bin_path, "xr30_standard_agent.go"], cwd=agent_go_dir, env=go_env, check=True, timeout=60)
        if not worker_bin_path and os.path.isfile(go_bin) and os.path.isfile(os.path.join(xr30_dir, "main.go")):
            worker_bin_path = os.path.join(build_td, "nsp-speedtest-worker")
            worker_cmd = [go_bin, "build", "-trimpath", "-ldflags=-s -w", "-o", worker_bin_path, "." if os.path.isfile(os.path.join(xr30_dir, "go.mod")) else "main.go"]
            subprocess.run(worker_cmd, cwd=xr30_dir, env=go_env, check=True, timeout=60)

    alpha_num = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
    device_id = (args.device_id.strip().lower() or str(uuid.uuid4()))
    pairing_token = secrets.token_hex(32)
    device_commitment = hashlib.sha256(pairing_token.encode("ascii")).hexdigest()
    live_psk = args.live_psk.strip() or "".join(secrets.choice(alpha_num) for _ in range(12))
    daily_psk = args.daily_psk.strip() or "".join(secrets.choice(alpha_num) for _ in range(12))
    if len(live_psk) < 8 or len(daily_psk) < 8:
        sys.stderr.write("ERROR: --live-psk and --daily-psk must be at least 8 characters\n")
        return 2

    ssh_base = [
        "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
        "-i", args.ssh_identity,
    ]
    eff_kh_file = args.known_hosts_file
    eff_strict_hk = "yes"
    if args.known_hosts_file:
        ssh_base.extend(["-o", f"UserKnownHostsFile={args.known_hosts_file}", "-o", "StrictHostKeyChecking=yes"])
    else:
        # Warehouse batch flashing connects to multiple distinct routers at 192.168.6.1/192.168.1.1;
        # isolate per-run known_hosts so Router #2..#N never fails due to Router #1's cached host key!
        eph_kh_dir = tempfile.mkdtemp(prefix="xr30-flash-kh-")
        atexit.register(shutil.rmtree, eph_kh_dir, True)
        eph_kh = os.path.join(eph_kh_dir, "known_hosts")
        eff_kh_file = eph_kh
        eff_strict_hk = "accept-new"
        ssh_base.extend(["-o", f"UserKnownHostsFile={eph_kh}", "-o", "StrictHostKeyChecking=accept-new"])
    target = f"root@{args.router_host.strip()}"

    init_router_pass = os.environ.get("NSP_BOOTSTRAP_SSH_PASSWORD", "").strip("\r\n")
    if not init_router_pass and sys.stdin.isatty():
        probe_ssh = subprocess.run(
            ssh_base + [target, "true"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=8,
        )
        if probe_ssh.returncode != 0:
            import getpass
            init_router_pass = getpass.getpass("Kwrt XR30 初始 root 密码（直接回车跳过）: ").strip("\r\n")
    if init_router_pass:
        if here not in sys.path:
            sys.path.insert(0, here)
        from nsp_ssh_bootstrap import ensure_ssh_pubkey_installed
        ensure_ssh_pubkey_installed(
            ssh_target=target,
            ssh_port=22,
            ssh_identity=args.ssh_identity,
            ssh_password=init_router_pass,
            known_hosts_file=eff_kh_file,
            strict_host_key_checking=eff_strict_hk,
        )

    def upload_bytes(remote_path: str, data: bytes, mode_octal: str):
        cmd = f"umask 077 && cat > {shlex.quote(remote_path)}.tmp && chmod {mode_octal} {shlex.quote(remote_path)}.tmp && mv -f {shlex.quote(remote_path)}.tmp {shlex.quote(remote_path)}"
        subprocess.run(ssh_base + [target, cmd], input=data, check=True, timeout=60)

    worker_extra_arg = (
        f" -isolated-nonprod-tailscale-port {int(args.isolated_nonprod_worker_port)}"
        if int(args.isolated_nonprod_worker_port) > 0
        else ""
    )
    speedtest_init_body = (
        "#!/bin/sh /etc/rc.common\n"
        "START=99\n"
        "STOP=10\n"
        "USE_PROCD=1\n\n"
        "start_service() {\n"
        "\t[ -x /usr/local/bin/nsp-speedtest-worker ] || return 0\n"
        "\t[ -f /etc/nsp-speedtest/worker.json ] || return 0\n"
        "\tprocd_open_instance\n"
        f"\tprocd_set_param command /usr/local/bin/nsp-speedtest-worker -config /etc/nsp-speedtest/worker.json{worker_extra_arg}\n"
        "\tprocd_set_param respawn 3600 5 0\n"
        "\tprocd_set_param stdout 1\n"
        "\tprocd_set_param stderr 1\n"
        "\tprocd_close_instance\n"
        "}\n"
    ).encode("utf-8")

    # 1. Create directories & upload agent + boot owner + speedtest worker init + helper scripts + auto-enroll init
    subprocess.run(
        ssh_base + [target, "mkdir -p /usr/local/bin /etc/nsp-speedtest /etc/nsp-secrets && chmod 0700 /etc/nsp-speedtest /etc/nsp-secrets"],
        check=True, timeout=20,
    )
    upload_bytes("/usr/local/bin/xr30-standard-agent", open(agent_bin_path, "rb").read(), "0755")
    if worker_bin_path and os.path.isfile(worker_bin_path):
        upload_bytes("/usr/local/bin/nsp-speedtest-worker", open(worker_bin_path, "rb").read(), "0755")
    if os.path.isfile(boot_owner_init_path):
        upload_bytes("/etc/init.d/nsp-xr30-standard", open(boot_owner_init_path, "rb").read(), "0755")
    upload_bytes("/etc/init.d/nsp-speedtest", speedtest_init_body, "0755")
    upload_bytes("/etc/nsp-speedtest/xr30-idle-speedtest.sh", open(idle_sh_path, "rb").read(), "0700")
    upload_bytes("/etc/nsp-speedtest/xr30-live-rec-readonly.sh", open(rec_ro_path, "rb").read(), "0700")
    upload_bytes("/etc/init.d/nsp-xr30-auto-enroll", open(init_path, "rb").read(), "0755")
    ca_cert_bytes = b""
    if args.ca_cert_file and os.path.isfile(args.ca_cert_file):
        ca_cert_bytes = open(args.ca_cert_file, "rb").read()
    elif args.ca_cert_pem_b64.strip():
        ca_cert_bytes = base64.b64decode(args.ca_cert_pem_b64.strip())
    if ca_cert_bytes:
        upload_bytes("/etc/nsp-speedtest/device-tls-ca.crt", ca_cert_bytes, "0644")

    # Optional Tailscale auto-join from 0600 authkey file:
    # - If router currently has WAN internet, joins immediately and deletes `.ts_join.key`.
    # - If router is flashed offline at warehouse desk (no WAN), leaves `0600` `.ts_join.key` staged
    #   so `nsp-xr30-auto-enroll.init` automatically joins Tailscale on first WAN boot at customer's home!
    ts_authkey = ""
    default_mac_ts_key = os.path.expanduser("~/.config/nsp/tailscale_preauth.key")
    if args.tailscale_authkey_file and os.path.isfile(args.tailscale_authkey_file):
        ts_authkey = open(args.tailscale_authkey_file, "r", encoding="utf-8").read().strip()
    elif os.environ.get("NSP_TAILSCALE_AUTHKEY", "").strip():
        ts_authkey = os.environ["NSP_TAILSCALE_AUTHKEY"].strip()
    elif os.path.isfile(default_mac_ts_key):
        ts_authkey = open(default_mac_ts_key, "r", encoding="utf-8").read().strip()
    if ts_authkey:
        safe_hn = "".join(c if (c.isalnum() or c == "-") else "-" for c in args.label.strip().lower()).strip("-") or "xr30-vip"
        upload_bytes("/etc/nsp-secrets/.ts_join.key", (ts_authkey + "\n").encode("utf-8"), "0600")
        upload_bytes("/etc/nsp-secrets/.ts_hostname", (safe_hn + "\n").encode("utf-8"), "0600")
        subprocess.run(
            ssh_base + [
                target,
                f"/etc/init.d/tailscale enable >/dev/null 2>&1 || true; /etc/init.d/tailscale start >/dev/null 2>&1 || true; sleep 1; "
                f"if tailscale up --auth-key=\"$(cat /etc/nsp-secrets/.ts_join.key)\" --hostname={shlex.quote(safe_hn)} --accept-routes=false --accept-dns=false >/dev/null 2>&1; then "
                f"  rm -f /etc/nsp-secrets/.ts_join.key /etc/nsp-secrets/.ts_hostname; "
                f"fi",
            ],
            check=False,
            timeout=15,
        )

    # 2. Generate fresh on-device X25519 keys, reset any prior order state, write 0600 secrets + order-agnostic auto-enroll.env
    enroll_lines = [
        f"NSP_AUTH_URL={shlex.quote(args.auth_url.strip())}",
        f"NSP_DEVICE_ID={shlex.quote(device_id)}",
        f"NSP_ALLOW_PUBLIC_WEBPKI={'1' if args.allow_public_webpki else '0'}",
    ]
    if ca_cert_bytes:
        enroll_lines.append("NSP_CA_CERT='/etc/nsp-speedtest/device-tls-ca.crt'")
    if args.leaf_pin.strip():
        enroll_lines.append(f"NSP_LEAF_PIN={shlex.quote(args.leaf_pin.strip())}")
    if args.connect_ip.strip():
        enroll_lines.append(f"NSP_CONNECT_IP={shlex.quote(args.connect_ip.strip())}")

    upload_bytes("/etc/nsp-secrets/device_pairing.token", (pairing_token + "\n").encode("ascii"), "0600")
    upload_bytes("/etc/nsp-secrets/live-wlan-psk.env", f"LIVE_PSK={live_psk}\nDAILY_PSK={daily_psk}\n".encode("ascii"), "0600")
    upload_bytes("/etc/nsp-secrets/wg-roam-alert.webhook", (args.fnos_alert_url.strip() + "\n").encode("ascii"), "0600")
    upload_bytes("/etc/nsp-secrets/auto-enroll.env", ("\n".join(enroll_lines) + "\n").encode("utf-8"), "0600")

    remote_setup = r'''
set -eu
umask 077
rm -rf /.nsp-standard-state /etc/rc.d/S94nsp-xr30-standard /etc/rc.d/K12nsp-xr30-standard
for k in wg0.key wg_probe.key wg1.key worker_x25519.key; do
  wg genkey > "/etc/nsp-secrets/$k"
  chmod 0600 "/etc/nsp-secrets/$k"
done
WORKER_PUB="$(wg pubkey < /etc/nsp-secrets/worker_x25519.key)"
TS_IP="$(tailscale ip -4 2>/dev/null | head -n1 || true)"
/etc/init.d/nsp-speedtest enable
/etc/init.d/nsp-xr30-auto-enroll enable
if [ "$(uci -q get network.lan.ipaddr 2>/dev/null || true)" != "192.168.6.1" ]; then
  uci set network.lan.ipaddr='192.168.6.1'
  uci commit network
fi
if uci -q get wireless.radio1 >/dev/null 2>&1; then
  uci set wireless.radio1.disabled='0'
  for def_if in default_radio0 default_radio1 wifinet0 wifinet1; do
    if uci -q get "wireless.${def_if}" >/dev/null 2>&1; then
      uci set "wireless.${def_if}.disabled=1"
    fi
  done
  idx=0
  while uci -q get "wireless.@wifi-iface[${idx}]" >/dev/null 2>&1; do
    if [ "$(uci -q get "wireless.@wifi-iface[${idx}].nsp_managed" 2>/dev/null || echo 0)" != "1" ]; then
      uci set "wireless.@wifi-iface[${idx}].disabled=1"
    fi
    idx=$((idx + 1))
  done
  uci commit wireless
fi
printf 'WORKER_PUB=%s\nTS_IP=%s\n' "$WORKER_PUB" "$TS_IP"
'''
    r_out = subprocess.check_output(ssh_base + [target, remote_setup], text=True, timeout=30)
    kv = dict(ln.split("=", 1) for ln in r_out.strip().splitlines() if "=" in ln)
    worker_pub = kv.get("WORKER_PUB", "").strip()
    ts_ip = kv.get("TS_IP", "").strip() or None

    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    enroll_token = (args.enroll_token.strip() or os.environ.get("NSP_ENROLL_TOKEN", "").strip())
    eff_api_url = args.register_api_url.strip()
    if not eff_api_url and enroll_token and not args.register_sqlite:
        eff_api_url = args.auth_url.strip().rstrip("/") + "/api/router-deliveries/enroll-inventory"

    enrolled_where = "none"
    if args.register_sqlite:
        with sqlite3.connect(args.register_sqlite) as db:
            cols = {r[1] for r in db.execute("PRAGMA table_info(xr30_device_inventory)").fetchall()}
            if "tailscale_ip" in cols:
                db.execute(
                    """INSERT INTO xr30_device_inventory
                       (device_id, label, device_commitment, device_worker_kex_public_key, tailscale_ip, status, assigned_account_id, worker_kex_pop_verified, created_at, updated_at)
                       VALUES (?, ?, ?, ?, ?, 'available', NULL, 0, ?, ?)""",
                    (device_id, args.label.strip(), device_commitment, worker_pub, ts_ip, now_iso, now_iso),
                )
            else:
                db.execute(
                    """INSERT INTO xr30_device_inventory
                       (device_id, label, device_commitment, device_worker_kex_public_key, status, assigned_account_id, worker_kex_pop_verified, created_at, updated_at)
                       VALUES (?, ?, ?, ?, 'available', NULL, 0, ?, ?)""",
                    (device_id, args.label.strip(), device_commitment, worker_pub, now_iso, now_iso),
                )
            db.commit()
        enrolled_where = "sqlite"
    elif eff_api_url:
        req_body = json.dumps(
            {
                "deviceId": device_id,
                "label": args.label.strip(),
                "deviceCommitment": device_commitment,
                "deviceWorkerKexPublicKey": worker_pub,
                "tailscaleIp": ts_ip,
            }
        ).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if enroll_token:
            headers["Authorization"] = f"Bearer {enroll_token}"
        if args.admin_cookie:
            headers["Cookie"] = args.admin_cookie
        if args.admin_csrf:
            headers["X-CSRF-Token"] = args.admin_csrf
        req = urllib.request.Request(eff_api_url, data=req_body, headers=headers, method="POST")
        ssl_ctx = None
        if ca_cert_bytes and eff_api_url.lower().startswith("https://"):
            import ssl
            ssl_ctx = ssl.create_default_context(cadata=ca_cert_bytes.decode("utf-8"))
        with urllib.request.urlopen(req, timeout=15, context=ssl_ctx) as resp:
            if resp.status >= 300:
                raise RuntimeError(f"inventory_api_http_{resp.status}")
        enrolled_where = "api"

    customer_card_written = False
    eff_card_path = args.output_customer_card_file.strip()
    if not eff_card_path and enroll_token:
        safe_lbl = "".join(c if (c.isalnum() or c in "-_") else "_" for c in args.label.strip()) or device_id[:8]
        eff_card_path = os.path.expanduser(f"~/.nsp-xr30-cards/{safe_lbl}_{device_id[:8]}.json")
    if eff_card_path:
        card_p = os.path.abspath(eff_card_path)
        os.makedirs(os.path.dirname(card_p), mode=0o700, exist_ok=True)
        card_doc = {
            "deviceId": device_id,
            "label": args.label.strip(),
            "lanAdminIp": "192.168.6.1",
            "liveWifi": {"ssid": "TK-Live-5G", "password": live_psk, "gateway": "192.168.50.1"},
            "dailyWifi": {"ssid": "OpenWrt_5G", "password": daily_psk, "gateway": "192.168.6.1"},
            "tailscaleIp": ts_ip,
            "flashedAt": now_iso,
        }
        fd = os.open(card_p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, (json.dumps(card_doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(card_p, 0o600)
        customer_card_written = True
    if args.print_customer_card_stderr:
        sys.stderr.write(
            f"\n=== 客户路由器 Wi-Fi 贴纸 ({args.label.strip()}) ===\n"
            f"  直播专用 5G : TK-Live-5G   | 密码: {live_psk} (网关 192.168.50.1)\n"
            f"  日常分流 5G : OpenWrt_5G   | 密码: {daily_psk} (网关 192.168.6.1)\n"
            f"  本地保存路径: {eff_card_path or '(未落盘)'}\n"
            f"===============================================\n"
        )

    # Never print pairing_token or Wi-Fi PSKs!
    print(
        json.dumps(
            {
                "ok": True,
                "deviceId": device_id,
                "label": args.label.strip(),
                "deviceCommitment": device_commitment,
                "deviceWorkerKexPublicKey": worker_pub,
                "tailscaleIpPresent": bool(ts_ip),
                "lanGatewayFixed": "192.168.6.1",
                "bootOwnerInstalled": os.path.isfile(boot_owner_init_path),
                "speedtestInitEnabled": True,
                "autoEnrollEnabled": True,
                "customerCardWritten": customer_card_written,
                "enrolledIntoInventory": enrolled_where,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
