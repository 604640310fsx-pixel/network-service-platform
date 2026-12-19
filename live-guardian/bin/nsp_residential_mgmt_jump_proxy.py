#!/usr/bin/env python3
"""
Dynamic Authorized Management Jump HTTP Proxy (`nsp_residential_mgmt_jump_proxy.py`)

Zero third-party dependencies (Python 3.11 stdlib).
Binds strictly to loopback (`127.0.0.1:<listen_port>`, default `18459`) and serves
`auth-service`'s `approvedManagementJump` (`transportMode = "authorized_management_http_proxy"`):
  - Dynamically hot-reads `router_residential_inventory` & `stage2_oneclick_delivery`
    from `--creds-dir` on each request (ZERO restart, ZERO manual `ssh -L` tunnel per exit!).
  - Matches `Authorization: Bearer <token>` in constant time against each registered host's
    `managementApiTokenRef` / `managementApiToken`.
  - Forwards `/panel/api/router-peer` to `http://127.0.0.1:<peer_api_port>` on the matched
    residential host over pinned SSH via `R11` jump (passing auth + body over stdin so secrets
    never appear in process `argv`), with optional fast path for pre-opened local tunnel ports.
"""
import argparse
import hmac
import http.server
import ipaddress
import json
import os
import shlex
import signal
import socketserver
import subprocess
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request

REMOTE_HTTP_FORWARD_PY = (
    "import json, sys, urllib.error, urllib.request\n"
    "req_doc = json.loads(sys.stdin.buffer.read().decode('utf-8'))\n"
    "url = f\"http://127.0.0.1:{int(req_doc['port'])}{req_doc['path']}\"\n"
    "data = req_doc['body'].encode('utf-8') if req_doc.get('body') is not None else None\n"
    "r = urllib.request.Request(url, data=data, headers={'Authorization': req_doc['auth'], 'Content-Type': 'application/json'}, method=req_doc['method'])\n"
    "try:\n"
    "    with urllib.request.urlopen(r, timeout=10) as resp:\n"
    "        sys.stdout.write(json.dumps({'status': resp.status, 'body': resp.read().decode('utf-8', 'replace')}))\n"
    "except urllib.error.HTTPError as e:\n"
    "    sys.stdout.write(json.dumps({'status': e.code, 'body': e.read().decode('utf-8', 'replace')}))\n"
)


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _read_host_token(creds_dir: str, host_doc: dict) -> str:
    inline = str(host_doc.get("managementApiToken") or "").strip()
    if inline:
        return inline
    ref = str(host_doc.get("managementApiTokenRef") or "").strip()
    if not ref or "/" in ref or ".." in ref:
        return ""
    p = os.path.join(creds_dir, ref)
    if not os.path.isfile(p):
        return ""
    return open(p, "r", encoding="utf-8").read().strip()


def _extract_peer_api_port(host_doc: dict, default_port: int = 18451) -> int:
    raw_url = str(host_doc.get("managementBaseUrl") or "").strip()
    if raw_url:
        try:
            u = urllib.parse.urlparse(raw_url)
            if u.port and u.port != 18459:
                return int(u.port)
        except Exception:
            pass
    return default_port


def resolve_matched_host_from_creds(creds_dir: str, auth_header: str) -> dict | None:
    if not auth_header.startswith("Bearer "):
        return None
    inv_path = os.path.join(creds_dir, "router_residential_inventory")
    if not os.path.isfile(inv_path):
        inv_path = os.path.join(creds_dir, "router_managed_residential_inventory")
    if not os.path.isfile(inv_path):
        return None
    inv_doc = json.loads(open(inv_path, "r", encoding="utf-8").read())
    matched = None
    for h in inv_doc.get("hosts") or []:
        if not isinstance(h, dict):
            continue
        tok = _read_host_token(creds_dir, h)
        if tok and hmac.compare_digest(auth_header, f"Bearer {tok}"):
            matched = h
            break
    if matched is None:
        return None

    host_id = int(matched.get("hostId") or 0)
    carrier_id = int(matched.get("carrierExitId") or 0)
    egress_ip = str(matched.get("egressIp") or "").strip()
    ipaddress.IPv4Address(egress_ip)

    ssh_spec = {
        "sshBin": "/usr/bin/ssh",
        "sshUser": "root",
        "sshHost": egress_ip,
        "sshPort": 22,
        "identityFilePath": os.path.expanduser("~/.ssh/id_ed25519"),
        "knownHostsFilePath": os.path.expanduser("~/.ssh/known_hosts"),
        "jump": None,
        "peerApiPort": _extract_peer_api_port(matched, 18451),
    }
    s2_path = os.path.join(creds_dir, "stage2_oneclick_delivery")
    if os.path.isfile(s2_path):
        s2_doc = json.loads(open(s2_path, "r", encoding="utf-8").read())
        ft = s2_doc.get("fourEndRemoteTransport") or {}
        if isinstance(ft, dict):
            ssh_spec["sshBin"] = str(ft.get("sshBin") or "/usr/bin/ssh")
            jumps = ft.get("jumpHosts") or {}
            node_hit = (
                (ft.get("exitsByHostId") or {}).get(str(host_id))
                or (ft.get("exitsByCarrierExitId") or {}).get(str(carrier_id))
            )
            if not isinstance(node_hit, dict):
                for role in ("E1", "E2"):
                    cand = (ft.get("nodes") or {}).get(role)
                    if isinstance(cand, dict) and str(cand.get("sshHost") or "").strip() == egress_ip:
                        node_hit = cand
                        break
            if isinstance(node_hit, dict):
                ssh_spec["sshUser"] = str(node_hit.get("sshUser") or "root")
                ssh_spec["sshHost"] = str(node_hit.get("sshHost") or egress_ip)
                ssh_spec["sshPort"] = int(node_hit.get("sshPort") or 22)
                ssh_spec["identityFilePath"] = str(node_hit.get("identityFilePath") or ssh_spec["identityFilePath"])
                ssh_spec["knownHostsFilePath"] = str(node_hit.get("knownHostsFilePath") or ssh_spec["knownHostsFilePath"])
                j_alias = str(node_hit.get("requiredJumpAlias") or "").strip()
                if j_alias and isinstance(jumps.get(j_alias), dict):
                    ssh_spec["jump"] = jumps[j_alias]
            if ssh_spec["jump"] is None and jumps:
                first_j = next(iter(jumps.values()))
                if isinstance(first_j, dict):
                    ssh_spec["jump"] = first_j

    return {
        "host": matched,
        "ssh": ssh_spec,
    }


def forward_via_pinned_ssh(ssh_spec: dict, method: str, path: str, auth_header: str, body_text: str | None) -> tuple[int, bytes]:
    if not path.startswith("/panel/api/router-peer") and path != "/health":
        return 404, b'{"success":false,"msg":"jump_mux_path_disallowed"}'
    argv = [
        ssh_spec["sshBin"],
        "-F", "/dev/null",
        "-o", "BatchMode=yes",
        "-o", "PubkeyAuthentication=yes",
        "-o", "PreferredAuthentications=publickey",
        "-o", "PasswordAuthentication=no",
        "-o", "KbdInteractiveAuthentication=no",
        "-o", "StrictHostKeyChecking=yes",
        "-o", "UpdateHostKeys=no",
        "-o", "CheckHostIP=no",
        "-o", "GlobalKnownHostsFile=/dev/null",
        "-o", f"UserKnownHostsFile={ssh_spec['knownHostsFilePath']}",
        "-o", "IdentitiesOnly=yes",
        "-o", "ControlMaster=no",
        "-o", "ForwardAgent=no",
        "-o", "ForwardX11=no",
        "-o", "ClearAllForwardings=yes",
        "-o", "PermitLocalCommand=no",
        "-o", "RequestTTY=no",
        "-o", "ConnectTimeout=10",
        "-i", ssh_spec["identityFilePath"],
        "-p", str(ssh_spec["sshPort"]),
    ]
    jump = ssh_spec.get("jump")
    if isinstance(jump, dict) and jump.get("sshHost"):
        jcmd = (
            f"{ssh_spec['sshBin']} -F /dev/null -o BatchMode=yes -o PubkeyAuthentication=yes "
            f"-o PasswordAuthentication=no -o StrictHostKeyChecking=yes -o GlobalKnownHostsFile=/dev/null "
            f"-o UserKnownHostsFile={jump['knownHostsFilePath']} -o IdentitiesOnly=yes -o ControlMaster=no "
            f"-o ForwardAgent=no -o ForwardX11=no -o ClearAllForwardings=yes -o PermitLocalCommand=no "
            f"-o ProxyCommand=none -o ProxyJump=none -o RequestTTY=no -o ConnectTimeout=10 "
            f"-i {jump['identityFilePath']} -p {int(jump.get('sshPort') or 22)} -W %h:%p -- "
            f"{jump.get('sshUser') or 'root'}@{jump['sshHost']}"
        )
        argv.extend(["-o", f"ProxyCommand={jcmd}", "-o", "ProxyJump=none"])
    else:
        argv.extend(["-o", "ProxyCommand=none", "-o", "ProxyJump=none"])

    argv.extend([
        "--",
        f"{ssh_spec['sshUser']}@{ssh_spec['sshHost']}",
        f"python3 -I -B -c {shlex.quote(REMOTE_HTTP_FORWARD_PY)}",
    ])
    stdin_payload = json.dumps({
        "port": int(ssh_spec.get("peerApiPort") or 18451),
        "method": method,
        "path": path,
        "auth": auth_header,
        "body": body_text,
    }).encode("utf-8")
    pr = subprocess.run(argv, input=stdin_payload, capture_output=True, timeout=14)
    if pr.returncode != 0:
        return 502, b'{"success":false,"msg":"jump_mux_ssh_upstream_unreachable"}'
    parsed = json.loads(pr.stdout.decode("utf-8"))
    return int(parsed["status"]), parsed["body"].encode("utf-8")


def make_dynamic_jump_mux_handler(
    creds_dir: str,
    fast_token_to_port: dict[str, int] | None = None,
    ssh_forwarder=forward_via_pinned_ssh,
):
    static_map = dict(fast_token_to_port or {})

    class DynamicMuxHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def _handle(self, method: str):
            auth = self.headers.get("Authorization", "")
            cl = int(self.headers.get("Content-Length", "0") or "0")
            raw = self.rfile.read(cl) if cl > 0 else b""

            # 1. Optional fast-path local loopback tunnel if already open
            fast_port = None
            for tok, port in static_map.items():
                if tok and hmac.compare_digest(auth, f"Bearer {tok}"):
                    fast_port = port
                    break
            if fast_port is not None:
                req = urllib.request.Request(
                    f"http://127.0.0.1:{fast_port}{self.path}",
                    data=raw if method == "POST" else None,
                    headers={"Authorization": auth, "Content-Type": "application/json"},
                    method=method,
                )
                try:
                    with urllib.request.urlopen(req, timeout=8) as resp:
                        rbody = resp.read()
                        self.send_response(resp.status)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(rbody)))
                        self.end_headers()
                        self.wfile.write(rbody)
                        return
                except urllib.error.HTTPError as err:
                    eb = err.read()
                    self.send_response(err.code)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(eb)))
                    self.end_headers()
                    self.wfile.write(eb)
                    return
                except Exception:
                    # Fall through to on-demand pinned SSH via R11 jump!
                    pass

            # 2. Dynamic hot-reloaded inventory lookup + on-demand pinned SSH via R11
            resolved = resolve_matched_host_from_creds(creds_dir, auth)
            if resolved is None:
                body = b'{"success":false,"msg":"unauthorized_jump_mux"}'
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            try:
                status, rbody = ssh_forwarder(
                    resolved["ssh"],
                    method,
                    self.path,
                    auth,
                    raw.decode("utf-8") if method == "POST" else None,
                )
            except Exception:
                status, rbody = 502, b'{"success":false,"msg":"jump_mux_upstream_unreachable"}'

            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(rbody)))
            self.end_headers()
            self.wfile.write(rbody)

        def do_POST(self):
            self._handle("POST")

        def do_GET(self):
            self._handle("GET")

    return DynamicMuxHandler


def main() -> int:
    ap = argparse.ArgumentParser(description="Dynamic loopback Jump Management HTTP Proxy for US Residential Peer API")
    ap.add_argument("--creds-dir", required=True, help="NSP 0700 CREDENTIALS_DIRECTORY containing router_residential_inventory")
    ap.add_argument("--listen-host", default="127.0.0.1")
    ap.add_argument("--listen-port", type=int, default=18459)
    args = ap.parse_args()

    if args.listen_host != "127.0.0.1":
        sys.stderr.write("ERROR: jump management proxy must bind strictly to 127.0.0.1\n")
        return 2

    cdir = os.path.abspath(args.creds_dir)
    srv = ThreadingHTTPServer((args.listen_host, args.listen_port), make_dynamic_jump_mux_handler(cdir))
    stop = threading.Event()

    def _sig(*_):
        stop.set()

    signal.signal(signal.SIGTERM, _sig)
    signal.signal(signal.SIGINT, _sig)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    sys.stdout.write(json.dumps({"ok": True, "listen": f"127.0.0.1:{args.listen_port}"}) + "\n")
    sys.stdout.flush()
    try:
        while not stop.is_set():
            stop.wait(0.5)
    finally:
        srv.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
