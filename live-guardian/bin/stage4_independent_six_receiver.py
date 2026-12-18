#!/usr/bin/env python3
"""
Stage 4 Temporary Independent 6-Lane HTTPS Witness Receiver (`stage4_independent_six_receiver.py`)

Deployed ONLY on an independent idle host (E08, separate from R3/R10/E09/E10/R11/R7):
  - Data plane (HTTPS on 0.0.0.0:<data-port>, firewall-restricted ONLY to E09 & E10 source IPs):
      * GET  /health                   -> independent health witness (for refusal before/after)
      * POST /witness                  -> records genuine lane witness; observedEgressIp is read
                                          EXCLUSIVELY from TCP socket peername[0] (never from headers/body)
  - Control plane (HTTP strictly on 127.0.0.1:<query-port>, Bearer token auth, via SSH local tunnel):
      * POST /api/v1/trial-witnesses/query          -> exact router-independent-verifier.ts contract
      * POST /api/v1/trial-witnesses/record-refusal -> records independently measured post-pause refusal
      * GET  /health                                -> loopback health check
"""
import argparse
import datetime
import hashlib
import hmac
import http.server
import json
import os
import re
import socketserver
import ssl
import stat
import sys
import threading
import time

HEX32_RE = re.compile(r"^[a-f0-9]{32}$")
HEX64_RE = re.compile(r"^[a-f0-9]{64}$")
UUID_RE = re.compile(r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")


def utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def read_0600_secret(path: str) -> str:
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o077) != 0:
        raise ValueError("secret_file_mode_untrusted")
    with open(path, "r", encoding="utf-8") as f:
        val = f.read().strip()
    if len(val) < 16:
        raise ValueError("secret_too_short")
    return val


class WitnessStore:
    def __init__(self, allowed_egress_ips: set[str]):
        self.allowed_egress_ips = allowed_egress_ips
        self._lock = threading.Lock()
        self._checks: list[dict] = []

    def add_received(self, peer_ip: str, body: dict) -> tuple[bool, str]:
        if self.allowed_egress_ips and peer_ip not in self.allowed_egress_ips:
            return False, "source_egress_ip_not_allowed"
        nonce = str(body.get("nonce") or "").strip()
        nonce_sha = str(body.get("nonceSha256") or "").strip().lower()
        if nonce and not nonce_sha:
            nonce_sha = hashlib.sha256(nonce.encode("utf-8")).hexdigest()
        if not HEX64_RE.fullmatch(nonce_sha):
            return False, "invalid_nonce"
        binding_id = body.get("bindingId")
        relay_id = body.get("relayId")
        exit_id = body.get("exitId")
        client_uuid = str(body.get("clientUuid") or "").strip().lower()
        purpose = str(body.get("purpose") or "").strip()
        path = str(body.get("path") or "").strip()
        request_id = str(body.get("requestId") or "").strip()
        core_instance = str(body.get("coreInstance") or "").strip().lower()
        generation = body.get("generation")
        delivery_id = str(body.get("deliveryId") or "").strip().lower()
        if (
            not isinstance(binding_id, int)
            or not isinstance(relay_id, int)
            or not isinstance(exit_id, int)
            or not isinstance(generation, int)
            or not UUID_RE.fullmatch(client_uuid)
            or not UUID_RE.fullmatch(delivery_id)
            or purpose not in ("live", "daily")
            or path not in ("R1E1", "R2E1", "R1E2", "R2E2")
            or not request_id
            or not HEX32_RE.fullmatch(core_instance)
        ):
            return False, "invalid_witness_fields"
        now_iso = utc_now_iso()
        attempted_at = str(body.get("attemptedAt") or now_iso).strip()
        kind = str(body.get("kind") or "received").strip()
        if kind not in ("received", "formal_reached"):
            return False, "invalid_witness_kind"
        record = {
            "kind": kind,
            "witnessSource": "independent_receiver",
            "receiverHealthy": True,
            "generation": generation,
            "deliveryId": delivery_id,
            "bindingId": binding_id,
            "clientUuid": client_uuid,
            "relayId": relay_id,
            "exitId": exit_id,
            "purpose": purpose,
            "path": path,
            "nonceSha256": nonce_sha,
            "requestId": request_id,
            "coreInstance": core_instance,
            "attemptedAt": attempted_at,
            "observedAt": now_iso,
            "observedEgressIp": peer_ip,
        }
        with self._lock:
            # Deduplicate exact (generation, deliveryId, bindingId, kind, requestId)
            self._checks = [
                c for c in self._checks
                if not (
                    c["generation"] == generation
                    and c["deliveryId"] == delivery_id
                    and c["bindingId"] == binding_id
                    and c["kind"] == kind
                    and c["requestId"] == request_id
                )
            ]
            self._checks.append(record)
            if len(self._checks) > 256:
                self._checks = self._checks[-256:]
        return True, "recorded"

    def add_refusal(self, body: dict) -> tuple[bool, str]:
        ref = body.get("refusal")
        if not isinstance(ref, dict):
            return False, "missing_refusal_timings"
        for k in ("transportClosedAt", "receiverHealthyBeforeAt", "receiverHealthyAfterAt"):
            if not isinstance(ref.get(k), str) or not ref[k]:
                return False, f"missing_{k}"
        nonce_sha = str(body.get("nonceSha256") or "").strip().lower()
        core_instance = str(body.get("coreInstance") or "").strip().lower()
        if not HEX64_RE.fullmatch(nonce_sha) or not HEX32_RE.fullmatch(core_instance):
            return False, "invalid_refusal_digests"
        record = {
            "kind": "refused",
            "witnessSource": "independent_receiver",
            "receiverHealthy": True,
            "generation": int(body["generation"]),
            "deliveryId": str(body["deliveryId"]).strip().lower(),
            "bindingId": int(body["bindingId"]),
            "clientUuid": str(body["clientUuid"]).strip().lower(),
            "relayId": int(body["relayId"]),
            "exitId": int(body["exitId"]),
            "purpose": str(body["purpose"]).strip(),
            "path": str(body["path"]).strip(),
            "nonceSha256": nonce_sha,
            "requestId": str(body["requestId"]).strip(),
            "coreInstance": core_instance,
            "attemptedAt": str(body["attemptedAt"]).strip(),
            "observedAt": str(body.get("observedAt") or utc_now_iso()).strip(),
            "refusal": {
                "transportClosedAt": ref["transportClosedAt"],
                "receiverHealthyBeforeAt": ref["receiverHealthyBeforeAt"],
                "receiverHealthyAfterAt": ref["receiverHealthyAfterAt"],
            },
        }
        with self._lock:
            self._checks = [
                c for c in self._checks
                if not (
                    c["generation"] == record["generation"]
                    and c["deliveryId"] == record["deliveryId"]
                    and c["bindingId"] == record["bindingId"]
                    and c["kind"] == "refused"
                    and c["requestId"] == record["requestId"]
                )
            ]
            self._checks.append(record)
        return True, "refusal_recorded"

    def query(self, req: dict) -> dict:
        gen = req.get("generation")
        did = str(req.get("deliveryId") or "").strip().lower()
        with self._lock:
            matched = [
                {k: v for k, v in c.items() if k not in ("generation", "deliveryId")}
                for c in self._checks
                if c["generation"] == gen and c["deliveryId"] == did
            ]
        return {
            "success": True,
            "obj": {
                "queryNonce": req.get("queryNonce"),
                "witnessSource": "independent_receiver",
                "receiverHealth": {"healthy": True, "checkedAt": utc_now_iso()},
                "generation": gen,
                "deliveryId": did,
                "configurationVersion": req.get("configurationVersion"),
                "deviceId": req.get("deviceId"),
                "bundleSha256": req.get("bundleSha256"),
                "challengeSha256": req.get("challengeSha256"),
                "checks": matched[:64],
            },
        }


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_data_handler(store: WitnessStore, ingest_token: str):
    class DataHandler(http.server.BaseHTTPRequestHandler):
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
                self._send(200, {"ok": True, "healthy": True, "checkedAt": utc_now_iso(), "witnessSource": "independent_receiver"})
                return
            self._send(404, {"ok": False, "error": "not_found"})

        def do_POST(self):
            if self.path not in ("/witness", "/api/v1/trial-witnesses/ingest"):
                self._send(404, {"ok": False, "error": "not_found"})
                return
            auth = self.headers.get("Authorization", "")
            if not hmac.compare_digest(auth, f"Bearer {ingest_token}"):
                self._send(401, {"ok": False, "error": "unauthorized"})
                return
            cl = int(self.headers.get("Content-Length", "0") or "0")
            if cl <= 0 or cl > 32768:
                self._send(400, {"ok": False, "error": "invalid_length"})
                return
            try:
                body = json.loads(self.rfile.read(cl).decode("utf-8"))
            except Exception:
                self._send(400, {"ok": False, "error": "invalid_json"})
                return
            peer_ip = str(self.client_address[0] or "")
            ok, msg = store.add_received(peer_ip, body if isinstance(body, dict) else {})
            self._send(200 if ok else 400, {"ok": ok, "status": msg, "observedAt": utc_now_iso()})

    return DataHandler


def make_control_handler(store: WitnessStore, query_token: str):
    class ControlHandler(http.server.BaseHTTPRequestHandler):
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
                self._send(200, {"ok": True, "healthy": True, "checkedAt": utc_now_iso()})
                return
            self._send(404, {"ok": False, "error": "not_found"})

        def do_POST(self):
            auth = self.headers.get("Authorization", "")
            if not hmac.compare_digest(auth, f"Bearer {query_token}"):
                self._send(401, {"ok": False, "error": "unauthorized"})
                return
            cl = int(self.headers.get("Content-Length", "0") or "0")
            if cl <= 0 or cl > 65536:
                self._send(400, {"ok": False, "error": "invalid_length"})
                return
            try:
                body = json.loads(self.rfile.read(cl).decode("utf-8"))
            except Exception:
                self._send(400, {"ok": False, "error": "invalid_json"})
                return
            if not isinstance(body, dict):
                self._send(400, {"ok": False, "error": "invalid_json"})
                return
            if self.path == "/api/v1/trial-witnesses/query":
                self._send(200, store.query(body))
                return
            if self.path == "/api/v1/trial-witnesses/record-refusal":
                ok, msg = store.add_refusal(body)
                self._send(200 if ok else 400, {"ok": ok, "status": msg})
                return
            self._send(404, {"ok": False, "error": "not_found"})

    return ControlHandler


def main() -> int:
    ap = argparse.ArgumentParser(description="Stage 4 Temporary Independent 6-Lane HTTPS Receiver")
    ap.add_argument("--data-bind", default="0.0.0.0")
    ap.add_argument("--data-port", type=int, default=18443)
    ap.add_argument("--control-port", type=int, default=18444)
    ap.add_argument("--cert", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--query-token-file", required=True)
    ap.add_argument("--ingest-token-file", required=True)
    ap.add_argument("--allowed-egress-ips", required=True, help="Comma-separated exact E1,E2 IPv4 addresses")
    args = ap.parse_args()

    allowed = {x.strip() for x in args.allowed_egress_ips.split(",") if x.strip()}
    if len(allowed) < 2:
        sys.stderr.write("allowed_egress_ips_requires_e1_and_e2\n")
        return 2
    query_token = read_0600_secret(args.query_token_file)
    ingest_token = read_0600_secret(args.ingest_token_file)
    store = WitnessStore(allowed)

    data_srv = ThreadingHTTPServer((args.data_bind, args.data_port), make_data_handler(store, ingest_token))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=args.cert, keyfile=args.key)
    data_srv.socket = ctx.wrap_socket(data_srv.socket, server_side=True)

    ctrl_srv = ThreadingHTTPServer(("127.0.0.1", args.control_port), make_control_handler(store, query_token))

    t1 = threading.Thread(target=data_srv.serve_forever, daemon=True)
    t2 = threading.Thread(target=ctrl_srv.serve_forever, daemon=True)
    t1.start()
    t2.start()
    sys.stdout.write(json.dumps({
        "status": "listening",
        "data_port": args.data_port,
        "control_bind": f"127.0.0.1:{args.control_port}",
        "allowed_egress_count": len(allowed),
    }) + "\n")
    sys.stdout.flush()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        data_srv.shutdown()
        ctrl_srv.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
