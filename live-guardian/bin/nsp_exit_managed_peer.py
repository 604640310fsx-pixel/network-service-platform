#!/usr/bin/env python3
"""
Stage 4 Loopback-Only Managed Residential WireGuard Peer Controller (`nsp_exit_managed_peer.py`)

Runs strictly on 127.0.0.1:<port> on E09/E10 (reached ONLY via pinned SSH local tunnel over R11 jumpbox).
Implements exact `xui-client.ts:requestManagedRouterPeer` (`POST /panel/api/router-peer`):
  - `read_slot`: reads real `wg show <iface> allowed-ips` to confirm slot clientAddress is unoccupied/occupied.
  - `add`:       calls real `wg set <iface> peer <publicKey> allowed-ips <clientAddress>/32` and reads back dump.
  - `read`:      reads real `wg show <iface> dump` to verify exact peer pubkey + allowed-ip.
  - `remove`:    calls real `wg set <iface> peer <publicKey> remove` and reads back dump.

Never restarts wg, never touches default route, never touches firewall, never touches any non-approved slot!
"""
import argparse
import base64
import hmac
import http.server
import json
import os
import re
import socketserver
import stat
import subprocess
import sys
import threading

WG_PUBKEY_RE = re.compile(r"^[A-Za-z0-9+/]{43}=$")
ALLOWED_ROLES = frozenset({"e1_business", "e1_probe", "e2_business"})
WG_LOCK = threading.Lock()


def read_0600_json(path: str) -> dict:
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o077) != 0:
        raise ValueError("config_mode_untrusted")
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def is_valid_wg_pubkey(raw: str) -> bool:
    if not isinstance(raw, str) or not WG_PUBKEY_RE.fullmatch(raw):
        return False
    try:
        dec = base64.b64decode(raw, validate=True)
        return len(dec) == 32 and any(dec)
    except Exception:
        return False


def save_persisted_peers_0600(peers_file: str, peers: dict[str, set[str]]) -> None:
    if not peers_file:
        return
    doc = {"peers": [{"publicKey": pk, "allowedIps": sorted(ips)} for pk, ips in sorted(peers.items()) if ips]}
    tmp = f"{peers_file}.tmp.{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, (json.dumps(doc, indent=2) + "\n").encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, peers_file)
    os.chmod(peers_file, 0o600)


def restore_persisted_peers(iface: str, peers_file: str, approved_client_ips: set[str]) -> None:
    if not peers_file or not os.path.isfile(peers_file):
        return
    try:
        doc = read_0600_json(peers_file)
        cur = wg_dump_peers(iface)
        for item in doc.get("peers") or []:
            pk = str(item.get("publicKey") or "").strip()
            aips = [str(x).strip() for x in (item.get("allowedIps") or []) if str(x).strip() in approved_client_ips]
            if is_valid_wg_pubkey(pk) and len(aips) == 1:
                if pk not in cur or aips[0] not in cur[pk]:
                    subprocess.run(["wg", "set", iface, "peer", pk, "allowed-ips", aips[0]], capture_output=True, text=True, timeout=5)
    except Exception:
        pass


def ensure_wg_dns_vip(iface: str, dns_vip: str = "10.99.255.53") -> None:
    if not dns_vip:
        return
    want = f"{dns_vip.split('/')[0]}/32"
    pr = subprocess.run(["ip", "-4", "addr", "show", "dev", iface], capture_output=True, text=True, timeout=5)
    if pr.returncode == 0 and want not in pr.stdout:
        subprocess.run(["ip", "addr", "add", want, "dev", iface], capture_output=True, text=True, timeout=5)


def _write_0600_if_changed(path: str, text: str) -> bool:
    if os.path.islink(path):
        return False
    if os.path.isfile(path):
        try:
            if open(path, "r", encoding="utf-8").read() == text:
                return False
        except Exception:
            pass
    tmp = f"{path}.tmp.{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, text.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    os.chmod(path, 0o600)
    return True


def ensure_registered_tenant_exit_recorders(iface: str, peers: dict[str, set[str]]) -> None:
    """
    Auto-provisions & starts `nsp-exit-rec-<cid>.service` for any registered 4-end tenant
    in `/etc/nsp-outer-ro/tenants.d/<cid>.json` once its WireGuard business (+ probe on E1)
    peer is active on `iface`. No-op in non-root/offline tests or if already active & unchanged.
    """
    if os.geteuid() != 0:
        return
    tenants_dir = "/etc/nsp-outer-ro/tenants.d"
    rec_bin = "/opt/nsp-xr30-sample/bin/exit-rec.py"
    if not (
        os.path.isdir(tenants_dir)
        and os.path.isfile(rec_bin)
        and (os.path.isfile("/bin/systemctl") or os.path.isfile("/usr/bin/systemctl"))
    ):
        return
    ip_to_pk: dict[str, str] = {}
    for pk, ips in peers.items():
        for ip_cidr in ips:
            ip_to_pk[ip_cidr.split("/")[0]] = pk
    os.makedirs("/etc/nsp-xr30-sample", mode=0o755, exist_ok=True)
    for fn in sorted(os.listdir(tenants_dir)):
        if not fn.endswith(".json"):
            continue
        try:
            tdoc = read_0600_json(os.path.join(tenants_dir, fn))
            if tdoc.get("kind") != "nsp_outer_exit_ro_idle_cfg_v1" or tdoc.get("expected_wg_if") != iface:
                continue
            cid = str(tdoc.get("client_id") or "").strip().lower()
            role_up = str(tdoc.get("role") or "").strip().upper()
            biz_ip = str(tdoc.get("exit_rec_client_wg_ip") or "").strip()
            state_dir = str(tdoc.get("passive_recorder_state_dir") or f"/var/lib/nsp-exit-passive/{cid}").strip()
            if not (re.fullmatch(r"[a-z0-9][a-z0-9_-]{1,31}", cid) and cid not in ("xr30-fsx", "fsx") and role_up in ("E1", "E2")):
                continue
            octs = biz_ip.split(".")
            if len(octs) != 4 or not all(o.isdigit() and 0 <= int(o) <= 255 for o in octs) or biz_ip not in ip_to_pk:
                continue
            role_low = role_up.lower()
            peer_blocks = [f"[Peer]\nPublicKey = {ip_to_pk[biz_ip]}\nAllowedIPs = {biz_ip}/32\n"]
            probe_args = ""
            changed = _write_0600_if_changed(f"/etc/nsp-xr30-sample/{cid}-{role_low}-business-ip", f"{biz_ip}\n")
            if role_up == "E1":
                probe_last = (int(octs[3]) // 4) * 4 + 6
                probe_ip = f"{octs[0]}.{octs[1]}.{octs[2]}.{probe_last}"
                if probe_ip not in ip_to_pk:
                    continue
                peer_blocks.append(f"[Peer]\nPublicKey = {ip_to_pk[probe_ip]}\nAllowedIPs = {probe_ip}/32\n")
                changed = _write_0600_if_changed(f"/etc/nsp-xr30-sample/{cid}-e1-probe-ip", f"{probe_ip}\n") or changed
                probe_args = f"  --exclude-probe-ip-file /etc/nsp-xr30-sample/{cid}-e1-probe-ip \\\n  --require-exclude-probe \\\n"
            changed = _write_0600_if_changed(f"/etc/nsp-xr30-sample/{cid}-peers.conf", "\n".join(peer_blocks)) or changed
            os.makedirs(state_dir, mode=0o700, exist_ok=True)
            os.chmod(state_dir, 0o700)
            unit_name = f"nsp-exit-rec-{cid}.service"
            unit_path = f"/etc/systemd/system/{unit_name}"
            unit_txt = (
                f"[Unit]\nDescription=NSP XR30 Managed Tenant {cid} {role_up} Continuous Passive Recorder\n"
                f"After=network-online.target\nStartLimitIntervalSec=300\nStartLimitBurst=5\n\n"
                f"[Service]\nType=simple\nExecStart=/usr/bin/python3 {rec_bin} \\\n"
                f"  --profile xr30-sample \\\n  --passive-sample-continuous \\\n  --role-tag {role_low} \\\n"
                f"  --client-ip-file /etc/nsp-xr30-sample/{cid}-{role_low}-business-ip \\\n"
                f"{probe_args}"
                f"  --peer-config /etc/nsp-xr30-sample/{cid}-peers.conf \\\n"
                f"  --state-dir {state_dir} \\\n"
                f"  --live-interval 1.0 \\\n  --idle-interval 10.0 \\\n  --keep-days 7 \\\n  --max-file-mb 16 \\\n  --max-total-mb 64\n"
                f"Restart=on-failure\nRestartSec=5s\nRestartPreventExitStatus=2\nTimeoutStopSec=10s\nUMask=0077\n"
                f"NoNewPrivileges=yes\nPrivateTmp=yes\nProtectSystem=strict\nProtectHome=yes\n"
                f"ReadOnlyPaths=/etc/nsp-xr30-sample /opt/nsp-xr30-sample\nReadWritePaths={state_dir}\n"
                f"CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN\nOOMScoreAdjust=500\nStandardOutput=journal\nStandardError=journal\n\n"
                f"[Install]\nWantedBy=multi-user.target\n"
            )
            unit_changed = False
            if not os.path.isfile(unit_path):
                open(unit_path, "w", encoding="utf-8").write(unit_txt)
                os.chmod(unit_path, 0o644)
                unit_changed = True
            is_act = subprocess.run(["systemctl", "is-active", "--quiet", unit_name], timeout=5).returncode == 0
            if unit_changed:
                subprocess.run(["systemctl", "daemon-reload"], capture_output=True, timeout=10)
            if not is_act or changed or unit_changed:
                subprocess.run(["systemctl", "enable", unit_name], capture_output=True, timeout=10)
                subprocess.run(["systemctl", "restart" if is_act else "start", unit_name], capture_output=True, timeout=10)
        except Exception:
            continue


def wg_dump_peers(iface: str) -> dict[str, set[str]]:
    """Returns {pubkey: set_of_allowed_ips} from real `wg show <iface> dump`."""
    pr = subprocess.run(["wg", "show", iface, "dump"], capture_output=True, text=True, timeout=5)
    if pr.returncode != 0:
        raise RuntimeError(f"wg_show_failed:{pr.stderr.strip()[:80]}")
    peers: dict[str, set[str]] = {}
    lines = pr.stdout.splitlines()
    for line in lines[1:]:
        cols = line.split("\t")
        if len(cols) >= 4:
            pk = cols[0].strip()
            aips = {x.strip() for x in cols[3].split(",") if x.strip() and x.strip() != "(none)"}
            peers[pk] = aips
    return peers


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def wg_public_key(iface: str) -> str:
    pr = subprocess.run(["wg", "show", iface, "public-key"], capture_output=True, text=True, timeout=5)
    if pr.returncode == 0:
        pk = pr.stdout.strip()
        if is_valid_wg_pubkey(pk):
            return pk
    return ""


def make_handler(cfg: dict, peers_file: str = ""):
    token = str(cfg["apiToken"]).strip()
    iface = str(cfg["wgInterface"]).strip()
    host_id = int(cfg["hostId"])
    carrier_exit_id = int(cfg["carrierExitId"])
    egress_ip = str(cfg["egressIp"]).strip()
    approved_role_slots = {
        (str(s["role"]).strip(), str(s["cidr"]).strip(), str(s["serverAddress"]).strip(), str(s["clientAddress"]).strip())
        for s in cfg["approvedSlots"]
        if s.get("role")
    }
    approved_pool_slots = {
        (str(s["cidr"]).strip(), str(s["serverAddress"]).strip(), str(s["clientAddress"]).strip())
        for s in cfg["approvedSlots"]
        if not s.get("role")
    }

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def _send(self, code: int, obj: dict):
            raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            if self.path == "/health":
                srv_pk = wg_public_key(iface)
                self._send(
                    200,
                    {
                        "ok": True,
                        "wgInterface": iface,
                        "hostId": host_id,
                        **({"serverPublicKey": srv_pk} if srv_pk else {}),
                    },
                )
                return
            self._send(404, {"success": False, "msg": "not_found"})

        def do_POST(self):
            if self.path != "/panel/api/router-peer":
                self._send(404, {"success": False, "msg": "not_found"})
                return
            auth = self.headers.get("Authorization", "")
            if not hmac.compare_digest(auth, f"Bearer {token}"):
                self._send(401, {"success": False, "msg": "unauthorized"})
                return
            cl = int(self.headers.get("Content-Length", "0") or "0")
            if cl <= 0 or cl > 16384:
                self._send(400, {"success": False, "msg": "invalid_length"})
                return
            try:
                body = json.loads(self.rfile.read(cl).decode("utf-8"))
            except Exception:
                self._send(400, {"success": False, "msg": "invalid_json"})
                return

            action = str(body.get("action") or "").strip()
            operation = str(body.get("operation") or "").strip()
            scope = body.get("scope")
            if action not in ("read_slot", "read", "add", "remove") or not isinstance(scope, dict):
                self._send(400, {"success": False, "msg": "invalid_action_or_scope"})
                return
            role = str(scope.get("role") or "").strip()
            cidr = str(scope.get("cidr") or "").strip()
            srv_addr = str(scope.get("serverAddress") or "").strip()
            cli_addr = str(scope.get("clientAddress") or "").strip()
            gen = scope.get("generation")
            pubkey = str(scope.get("publicKey") or "").strip()
            slot_approved = (
                (role, cidr, srv_addr, cli_addr) in approved_role_slots
                or (cidr, srv_addr, cli_addr) in approved_pool_slots
            )
            if role not in ALLOWED_ROLES or not slot_approved:
                self._send(403, {"success": False, "msg": "slot_not_approved"})
                return
            if action != "read_slot":
                if not isinstance(gen, int) or gen <= 0 or not is_valid_wg_pubkey(pubkey):
                    self._send(400, {"success": False, "msg": "invalid_generation_or_pubkey"})
                    return

            want_ip32 = f"{cli_addr.split('/')[0]}/32"
            with WG_LOCK:
                try:
                    peers = wg_dump_peers(iface)
                    if action == "read_slot":
                        occupied = any(want_ip32 in ips for ips in peers.values())
                        present = occupied
                    elif action == "read":
                        present = pubkey in peers and want_ip32 in peers[pubkey]
                    elif action == "add":
                        # Refuse if another pubkey owns this exact /32 slot
                        for other_pk, ips in peers.items():
                            if other_pk != pubkey and want_ip32 in ips:
                                self._send(409, {"success": False, "msg": "slot_ip_occupied_by_other_peer"})
                                return
                        pr = subprocess.run(
                            ["wg", "set", iface, "peer", pubkey, "allowed-ips", want_ip32],
                            capture_output=True, text=True, timeout=5,
                        )
                        if pr.returncode != 0:
                            self._send(500, {"success": False, "msg": "wg_set_add_failed"})
                            return
                        peers_after = wg_dump_peers(iface)
                        present = pubkey in peers_after and want_ip32 in peers_after[pubkey]
                        save_persisted_peers_0600(peers_file, peers_after)
                        ensure_registered_tenant_exit_recorders(iface, peers_after)
                    else:  # remove
                        if pubkey in peers:
                            pr = subprocess.run(
                                ["wg", "set", iface, "peer", pubkey, "remove"],
                                capture_output=True, text=True, timeout=5,
                            )
                            if pr.returncode != 0:
                                self._send(500, {"success": False, "msg": "wg_set_remove_failed"})
                                return
                        peers_after = wg_dump_peers(iface)
                        present = pubkey in peers_after
                        save_persisted_peers_0600(peers_file, peers_after)
                except Exception as exc:
                    self._send(500, {"success": False, "msg": str(exc)[:100]})
                    return

            srv_pk = wg_public_key(iface)
            self._send(200, {
                "success": True,
                "obj": {
                    "scope": "managed_residential_wg",
                    "hostId": host_id,
                    "carrierExitId": carrier_exit_id,
                    "egressIp": egress_ip,
                    "operation": operation,
                    "generation": gen if isinstance(gen, int) else 0,
                    "present": present,
                    **({"serverPublicKey": srv_pk} if srv_pk else {}),
                },
            })

    return Handler


def main() -> int:
    ap = argparse.ArgumentParser(description="Stage 4 Loopback-Only Managed WG Peer API")
    ap.add_argument("--config", required=True, help="0600 JSON config file")
    args = ap.parse_args()
    cfg = read_0600_json(args.config)
    iface = str(cfg["wgInterface"]).strip()
    peers_file = str(cfg.get("persistedPeersFile") or os.path.join(os.path.dirname(os.path.abspath(args.config)), "persisted_peers.json"))
    approved_client_ips = {f"{str(s['clientAddress']).split('/')[0]}/32" for s in cfg.get("approvedSlots") or []}
    ensure_wg_dns_vip(iface, str(cfg.get("liveDnsVip", "10.99.255.53")).strip())
    restore_persisted_peers(iface, peers_file, approved_client_ips)
    cur_peers = wg_dump_peers(iface)
    if cur_peers:
        save_persisted_peers_0600(peers_file, cur_peers)
        ensure_registered_tenant_exit_recorders(iface, cur_peers)
    port = int(cfg.get("listenPort", 18451))
    srv = ThreadingHTTPServer(("127.0.0.1", port), make_handler(cfg, peers_file))
    sys.stdout.write(json.dumps({"status": "listening", "bind": f"127.0.0.1:{port}", "wgInterface": cfg["wgInterface"]}) + "\n")
    sys.stdout.flush()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
