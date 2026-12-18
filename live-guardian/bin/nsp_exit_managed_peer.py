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


def make_handler(cfg: dict, peers_file: str = ""):
    token = str(cfg["apiToken"]).strip()
    iface = str(cfg["wgInterface"]).strip()
    host_id = int(cfg["hostId"])
    carrier_exit_id = int(cfg["carrierExitId"])
    egress_ip = str(cfg["egressIp"]).strip()
    approved_slots = {
        (s["role"], s["cidr"], s["serverAddress"], s["clientAddress"])
        for s in cfg["approvedSlots"]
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
                self._send(200, {"ok": True, "wgInterface": iface, "hostId": host_id})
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
            if role not in ALLOWED_ROLES or (role, cidr, srv_addr, cli_addr) not in approved_slots:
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
