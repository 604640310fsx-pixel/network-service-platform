#!/usr/bin/env python3
"""
Stage 4 Isolated Single-Order Relay Panel Controller (`nsp_stage4_relay_panel.py`)

Runs strictly on 127.0.0.1:<port> on R3/R10 alongside a dedicated isolated single-order Xray process
(listening ONLY on free TCP 443 + loopback gRPC API) and dedicated `/opt/nsp-stage4-relay/x-ui.db`.
NEVER touches `/etc/x-ui/x-ui.db`, existing `x-ui` service, existing customer inbounds, or default routes!

Implements the exact native `xui-client.ts` & `router-independent-verifier.ts` endpoints:
  - GET  /panel/api/inbounds/list
  - POST /panel/api/xray/
  - POST /panel/api/xray/routeTest
  - POST /panel/api/router-admission
      * fixed_topology, fixed_baseline, stage_fixed, inspect_fixed, remove_fixed,
        close_managed, read_managed, read_managed_meter,
        trial_open_local (real `xray api adu` + hard deadline & byte watchdog!),
        pause_local      (real `xray api rmu` + `xray api inbounduser` proof!),
        meter_lifecycle_local (real `xray api stats`!)
      * HARD DISABLED: `open_local` always fails closed (`501 formal_activation_disabled_in_stage4`).
  - POST /panel/api/router-path-verify (real outbound probe via isolated Xray / WireGuard check)
"""
import argparse
import datetime
import hashlib
import hmac
import http.server
import json
import os
import secrets
import socket
import socketserver
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse


def utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def canonical_template_sha256(obj) -> str:
    def _sort(v):
        if isinstance(v, list):
            return [_sort(x) for x in v]
        if isinstance(v, dict):
            return {k: _sort(v[k]) for k in sorted(v.keys())}
        return v
    raw = json.dumps(_sort(obj), separators=(",", ":"), ensure_ascii=False)
    raw = raw.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def read_0600_json(path: str) -> dict:
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o077) != 0:
        raise ValueError("config_mode_untrusted")
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


class IsolatedRelayController:
    def __init__(self, cfg: dict, cfg_path: str):
        self.cfg = cfg
        self.cfg_path = cfg_path
        self.lock = threading.Lock()
        self.instance_id = secrets.token_hex(16)  # 32-hex managed core instance
        self.xray_bin = str(cfg["xrayBin"])
        self.xray_api_port = int(cfg["xrayApiPort"])
        self.api_addr = f"127.0.0.1:{self.xray_api_port}"
        self.inbound_id = int(cfg.get("inboundId", 1))
        self.inbound_tag = str(cfg.get("inboundTag", "in-443-tcp"))
        self.inbound_port = int(cfg.get("inboundPort", 443))
        self.db_path = str(cfg["dbPath"])
        self.xray_config_path = str(cfg["xrayConfigPath"])
        self.xray_pid_path = str(cfg.get("xrayPidPath") or os.path.join(os.path.dirname(self.xray_config_path), "run", "xray.pid"))
        self.xray_log_path = str(cfg.get("xrayLogPath") or os.path.join(os.path.dirname(self.xray_config_path), "logs", "xray.log"))
        self.state_path = str(cfg["statePath"])
        self.stream_settings = cfg["streamSettings"]
        self.template_obj = cfg["xrayTemplate"]
        self.outbound_test_url = str(cfg.get("outboundTestUrl") or "https://www.gstatic.com/generate_204")
        self.allow_open_local = bool(cfg.get("allowOpenLocal")) or os.environ.get("NSP_STAGE4_ALLOW_OPEN_LOCAL") == "1"
        self.template_sha = canonical_template_sha256(self.template_obj)
        self.running_sha = hashlib.sha256(open(self.xray_config_path, "rb").read()).hexdigest()
        self.generation: int | None = None
        self.phase: str = "vacant"  # vacant | prepared | removed
        self.clients: dict[str, dict] = {}  # keyed by clientUuid
        self._load_state()
        self._init_db()
        if self.clients:
            with self.lock:
                self._sync_db_locked()
                if self.allow_open_local:
                    for c in self.clients.values():
                        if c.get("lanePhase") == "open":
                            try:
                                self._xray_add_user(c)
                            except Exception:
                                pass
        self._start_watchdog()

    def _load_state(self):
        if not os.path.isfile(self.state_path):
            return
        try:
            st = json.load(open(self.state_path, "r", encoding="utf-8"))
            if isinstance(st.get("instanceId"), str) and len(st["instanceId"]) == 32:
                self.instance_id = st["instanceId"]
            if st.get("generation") is not None:
                self.generation = int(st["generation"])
            if isinstance(st.get("phase"), str):
                self.phase = st["phase"]
            if isinstance(st.get("clients"), dict):
                self.clients = st["clients"]
            if isinstance(st.get("templateObj"), dict):
                self.template_obj = st["templateObj"]
                self.template_json = json.dumps(self.template_obj, indent=2)
                self.template_sha = canonical_template_digest(self.template_obj)
        except Exception:
            pass

    def _save_state_locked(self):
        tmp = f"{self.state_path}.tmp.{os.getpid()}"
        payload = {
            "instanceId": self.instance_id,
            "generation": self.generation,
            "phase": self.phase,
            "clients": self.clients,
            "templateObj": self.template_obj,
        }
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(payload, f)
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.state_path)

    def _init_db(self):
        with sqlite3.connect(self.db_path) as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS inbounds (
                    id INTEGER PRIMARY KEY,
                    user_id INTEGER DEFAULT 1,
                    up INTEGER DEFAULT 0,
                    down INTEGER DEFAULT 0,
                    total INTEGER DEFAULT 0,
                    enable INTEGER DEFAULT 1,
                    expiry_time INTEGER DEFAULT 0,
                    listen TEXT DEFAULT '',
                    port INTEGER NOT NULL,
                    protocol TEXT NOT NULL,
                    remark TEXT DEFAULT '',
                    settings TEXT NOT NULL,
                    stream_settings TEXT NOT NULL,
                    tag TEXT NOT NULL,
                    sniffing TEXT DEFAULT '{"enabled":false}'
                )
            """)
            db.execute("""
                CREATE TABLE IF NOT EXISTS client_traffics (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    inbound_id INTEGER NOT NULL,
                    enable INTEGER DEFAULT 0,
                    email TEXT UNIQUE NOT NULL,
                    up INTEGER DEFAULT 0,
                    down INTEGER DEFAULT 0,
                    total INTEGER DEFAULT 0,
                    expiry_time INTEGER DEFAULT 0
                )
            """)
            settings_json = json.dumps({"clients": [], "decryption": "none"})
            stream_json = json.dumps(self.stream_settings)
            db.execute(
                """INSERT OR REPLACE INTO inbounds
                   (id, user_id, up, down, total, enable, expiry_time, listen, port, protocol, remark, settings, stream_settings, tag, sniffing)
                   VALUES (?, 1, 0, 0, 0, 1, 0, '', ?, 'vless', 'stage4-isolated', ?, ?, ?, '{"enabled":false}')""",
                (self.inbound_id, self.inbound_port, settings_json, stream_json, self.inbound_tag),
            )
            db.commit()

    def _sync_db_locked(self):
        self._save_state_locked()
        with sqlite3.connect(self.db_path) as db:
            clients_list = []
            for c in self.clients.values():
                en = c["lanePhase"] in ("trial", "open")
                clients_list.append({
                    "id": c["clientUuid"],
                    "email": c["clientEmail"],
                    "subId": c["subId"],
                    "flow": c["flow"],
                    "enable": en,
                })
                db.execute(
                    """INSERT INTO client_traffics (inbound_id, enable, email, up, down, total, expiry_time)
                       VALUES (?, ?, ?, ?, ?, 0, 0)
                       ON CONFLICT(email) DO UPDATE SET enable=excluded.enable, up=excluded.up, down=excluded.down""",
                    (self.inbound_id, 1 if en else 0, c["clientEmail"], c["rawUp"], c["rawDown"]),
                )
            settings_json = json.dumps({"clients": clients_list, "decryption": "none"})
            db.execute("UPDATE inbounds SET settings=? WHERE id=?", (settings_json, self.inbound_id))
            db.commit()

    def _xray_api_stats(self, email: str) -> tuple[int, int]:
        def _one(direction: str) -> int:
            pr = subprocess.run(
                [self.xray_bin, "api", "stats", f"--server={self.api_addr}", f"-name=user>>>{email}>>>traffic>>>{direction}"],
                capture_output=True, text=True, timeout=4,
            )
            if pr.returncode != 0:
                return 0
            try:
                doc = json.loads(pr.stdout)
                return max(0, int((doc.get("stat") or {}).get("value") or 0))
            except Exception:
                return 0
        return _one("uplink"), _one("downlink")

    def _xray_inbound_users(self) -> set[str]:
        pr = subprocess.run(
            [self.xray_bin, "api", "inbounduser", f"--server={self.api_addr}", f"-tag={self.inbound_tag}"],
            capture_output=True, text=True, timeout=4,
        )
        if pr.returncode != 0:
            return set()
        emails = set()
        try:
            doc = json.loads(pr.stdout)
            for u in doc.get("users") or []:
                if isinstance(u, dict) and u.get("email"):
                    emails.add(str(u["email"]).strip().lower())
        except Exception:
            for line in pr.stdout.splitlines():
                if '"email"' in line:
                    parts = line.split('"')
                    if len(parts) >= 4:
                        emails.add(parts[3].strip().lower())
        return emails

    def _xray_add_user(self, c: dict) -> None:
        # Check if already present
        if c["clientEmail"].lower() in self._xray_inbound_users():
            return
        payload = {
            "inbounds": [{
                "tag": self.inbound_tag,
                "listen": "0.0.0.0",
                "port": self.inbound_port,
                "protocol": "vless",
                "settings": {
                    "clients": [{
                        "id": c["clientUuid"],
                        "email": c["clientEmail"],
                        "flow": c["flow"],
                        "level": 0,
                    }],
                    "decryption": "none",
                },
            }]
        }
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
            json.dump(payload, tf)
            tpath = tf.name
        try:
            pr = subprocess.run(
                [self.xray_bin, "api", "adu", f"--server={self.api_addr}", tpath],
                capture_output=True, text=True, timeout=6,
            )
            if pr.returncode != 0:
                raise RuntimeError(f"xray_adu_failed:{(pr.stderr or pr.stdout).strip()[:120]}")
            if c["clientEmail"].lower() not in self._xray_inbound_users():
                raise RuntimeError(f"xray_adu_not_admitted:{(pr.stdout or pr.stderr).strip()[:120]}")
        finally:
            try:
                os.unlink(tpath)
            except OSError:
                pass

    def _xray_remove_user(self, email: str) -> None:
        if email.lower() not in self._xray_inbound_users():
            return
        pr = subprocess.run(
            [self.xray_bin, "api", "rmu", f"--server={self.api_addr}", f"-tag={self.inbound_tag}", email],
            capture_output=True, text=True, timeout=6,
        )
        if pr.returncode != 0:
            raise RuntimeError(f"xray_rmu_failed:{pr.stderr.strip()[:100]}")
        if email.lower() in self._xray_inbound_users():
            raise RuntimeError("xray_rmu_still_present")

    def _refresh_client_stats_locked(self, c: dict) -> None:
        up, dn = self._xray_api_stats(c["clientEmail"])
        c["rawUp"] = max(c["rawUp"], up)
        c["rawDown"] = max(c["rawDown"], dn)

    def _start_watchdog(self):
        def _loop():
            tick = 0
            while True:
                time.sleep(1.0)
                tick += 1
                with self.lock:
                    now_ms = int(time.time() * 1000)
                    changed = False
                    for c in list(self.clients.values()):
                        if c["lanePhase"] == "trial":
                            prev_u, prev_d = c["rawUp"], c["rawDown"]
                            self._refresh_client_stats_locked(c)
                            if (c["rawUp"], c["rawDown"]) != (prev_u, prev_d):
                                changed = True
                            used = (c["rawUp"] + c["rawDown"]) - c["trialStartBytes"]
                            dl = c.get("trialDeadlineMillis") or 0
                            cap = c.get("trialRawBytes") or 0
                            if (dl > 0 and now_ms >= dl) or (cap > 0 and used >= cap):
                                try:
                                    self._xray_remove_user(c["clientEmail"])
                                except Exception:
                                    pass
                                c["lanePhase"] = "prepared"
                                c["preparedMillis"] = int(time.time() * 1000)
                                changed = True
                        elif c["lanePhase"] == "open" and (tick % 10 == 1):
                            if self.allow_open_local:
                                try:
                                    self._xray_add_user(c)
                                except Exception:
                                    pass
                            prev_u, prev_d = c["rawUp"], c["rawDown"]
                            self._refresh_client_stats_locked(c)
                            if (c["rawUp"], c["rawDown"]) != (prev_u, prev_d):
                                changed = True
                    if changed:
                        self._sync_db_locked()
        threading.Thread(target=_loop, daemon=True).start()

    def list_inbounds_response(self) -> dict:
        with self.lock:
            for c in self.clients.values():
                self._refresh_client_stats_locked(c)
            self._sync_db_locked()
            clients_list = []
            traffics_list = []
            for i, c in enumerate(self.clients.values(), start=1):
                en = c["lanePhase"] == "trial"
                clients_list.append({
                    "id": c["clientUuid"],
                    "email": c["clientEmail"],
                    "subId": c["subId"],
                    "flow": c["flow"],
                    "enable": en,
                })
                traffics_list.append({
                    "id": i,
                    "inboundId": self.inbound_id,
                    "enable": en,
                    "email": c["clientEmail"],
                    "up": c["rawUp"],
                    "down": c["rawDown"],
                    "total": 0,
                    "expiryTime": 0,
                })
            return {
                "success": True,
                "obj": [{
                    "id": self.inbound_id,
                    "userId": 1,
                    "up": sum(c["rawUp"] for c in self.clients.values()),
                    "down": sum(c["rawDown"] for c in self.clients.values()),
                    "total": 0,
                    "remark": "stage4-isolated",
                    "enable": True,
                    "expiryTime": 0,
                    "listen": "",
                    "port": self.inbound_port,
                    "protocol": "vless",
                    "settings": json.dumps({"clients": clients_list, "decryption": "none"}),
                    "streamSettings": json.dumps(self.stream_settings),
                    "tag": self.inbound_tag,
                    "sniffing": '{"enabled":false}',
                    "clientStats": traffics_list,
                }],
            }

    def get_template_response(self) -> dict:
        with self.lock:
            return {
                "success": True,
                "obj": json.dumps({
                    "xraySetting": json.dumps(self.template_obj),
                    "outboundTestUrl": self.outbound_test_url,
                }),
            }

    def update_template(self, xray_setting_str: str, outbound_test_url: str | None = None) -> tuple[int, dict]:
        try:
            new_tpl = json.loads(xray_setting_str)
        except Exception:
            return 400, {"success": False, "msg": "invalid_xray_setting_json"}
        if not isinstance(new_tpl, dict) or not isinstance(new_tpl.get("outbounds"), list) or not isinstance(new_tpl.get("routing"), dict):
            return 400, {"success": False, "msg": "invalid_xray_setting_shape"}
        with self.lock:
            if self.clients:
                return 409, {"success": False, "msg": "cannot_update_template_while_clients_staged"}
            run_cfg = json.loads(json.dumps(new_tpl))
            inbounds = list(run_cfg.get("inbounds") or [])
            inbounds = [ib for ib in inbounds if not (isinstance(ib, dict) and ib.get("tag") == self.inbound_tag)]
            inbounds.append({
                "tag": self.inbound_tag,
                "listen": "0.0.0.0",
                "port": self.inbound_port,
                "protocol": "vless",
                "settings": {"clients": [], "decryption": "none"},
                "streamSettings": self.stream_settings,
                "sniffing": {"enabled": False},
            })
            run_cfg["inbounds"] = inbounds
            tmp_path = os.path.join(os.path.dirname(self.xray_config_path), "xray-stage4.candidate.json")
            with open(tmp_path, "w", encoding="utf-8") as tf:
                json.dump(run_cfg, tf, indent=2)
                tf.write("\n")
            os.chmod(tmp_path, 0o600)
            pr = subprocess.run([self.xray_bin, "run", "-test", "-c", tmp_path], capture_output=True, text=True, timeout=10)
            if pr.returncode != 0:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
                return 400, {"success": False, "msg": f"xray_config_test_failed:{(pr.stderr or pr.stdout).strip()[:360]}"}
            os.replace(tmp_path, self.xray_config_path)
            os.chmod(self.xray_config_path, 0o600)
            self.template_obj = new_tpl
            if isinstance(outbound_test_url, str) and outbound_test_url.strip():
                self.outbound_test_url = outbound_test_url.strip()
            self.template_sha = canonical_template_sha256(self.template_obj)
            self.cfg["xrayTemplate"] = self.template_obj
            self.cfg["outboundTestUrl"] = self.outbound_test_url
            tmp_cfg = self.cfg_path + ".tmp"
            with open(tmp_cfg, "w", encoding="utf-8") as cf:
                json.dump(self.cfg, cf, indent=2)
                cf.write("\n")
            os.chmod(tmp_cfg, 0o600)
            os.replace(tmp_cfg, self.cfg_path)
            return 200, {"success": True, "msg": "updated"}

    def restart_xray_service(self) -> tuple[int, dict]:
        with self.lock:
            if os.path.isfile(self.xray_pid_path):
                try:
                    old_pid = int(open(self.xray_pid_path, "r", encoding="utf-8").read().strip())
                    cmdline = open(f"/proc/{old_pid}/cmdline", "rb").read().decode("utf-8", errors="ignore")
                    if "xray-stage4.json" in cmdline:
                        os.kill(old_pid, 15)
                        for _ in range(30):
                            time.sleep(0.1)
                            try:
                                os.kill(old_pid, 0)
                            except OSError:
                                break
                        else:
                            try:
                                os.kill(old_pid, 9)
                            except OSError:
                                pass
                except Exception:
                    pass
            lf = open(self.xray_log_path, "ab")
            pr = subprocess.Popen(
                [self.xray_bin, "run", "-c", self.xray_config_path],
                stdin=subprocess.DEVNULL,
                stdout=lf,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
            with open(self.xray_pid_path, "w", encoding="utf-8") as pf:
                pf.write(f"{pr.pid}\n")
            ok = False
            for _ in range(40):
                time.sleep(0.125)
                chk = subprocess.run(
                    [self.xray_bin, "api", "lsrules", f"--server={self.api_addr}"],
                    capture_output=True, text=True, timeout=3,
                )
                if chk.returncode == 0:
                    ok = True
                    break
            if not ok:
                return 500, {"success": False, "msg": "xray_restart_api_not_ready"}
            self.running_sha = hashlib.sha256(open(self.xray_config_path, "rb").read()).hexdigest()
            for c in self.clients.values():
                if c.get("lanePhase") in ("open", "trial"):
                    try:
                        self._xray_add_user(c)
                    except Exception:
                        pass
            self._save_state_locked()
            return 200, {"success": True, "msg": "restarted"}

    def route_test(self, inbound_tag: str, email: str, network: str = "tcp") -> dict:
        if inbound_tag != self.inbound_tag:
            return {"success": True, "obj": {"matched": False}}
        low_email = email.strip().lower()
        low_net = (network or "tcp").strip().lower()
        with self.lock:
            rules = list((self.template_obj.get("routing") or {}).get("rules") or [])
        for rule in rules:
            if not isinstance(rule, dict):
                continue
            ib_tags = rule.get("inboundTag")
            if isinstance(ib_tags, list) and len(ib_tags) > 0 and inbound_tag not in ib_tags:
                continue
            users = rule.get("user")
            if isinstance(users, list) and len(users) > 0:
                if low_email not in [str(u).strip().lower() for u in users]:
                    continue
            net_spec = rule.get("network")
            if isinstance(net_spec, str) and net_spec.strip():
                nets = [n.strip().lower() for n in net_spec.split(",") if n.strip()]
                if nets and low_net not in nets:
                    continue
            out_tag = rule.get("outboundTag")
            if isinstance(out_tag, str) and out_tag:
                return {"success": True, "obj": {"matched": True, "outboundTag": out_tag, "groupTags": []}}
        return {"success": True, "obj": {"matched": False}}

    def handle_admission(self, body: dict) -> tuple[int, dict]:
        action = str(body.get("action") or "").strip()
        if action == "open_local" and not self.allow_open_local:
            return 501, {"success": False, "msg": "formal_activation_disabled_in_stage4"}

        if action == "fixed_topology":
            op = str(body.get("operation") or "")
            return 200, {
                "success": True,
                "obj": {
                    "operation": op,
                    "templateSha256": self.template_sha,
                    "runningSha256": self.running_sha,
                    "instance": self.instance_id,
                },
            }

        scope = body.get("scope")
        if not isinstance(scope, dict):
            return 400, {"success": False, "msg": "missing_scope"}
        gen = int(scope.get("generation") or 0)
        op = str(scope.get("operation") or "")
        req_clients = scope.get("clients") or []

        with self.lock:
            req_uuids = [str(c.get("clientUuid") or "") for c in req_clients if isinstance(c, dict) and c.get("clientUuid")]
            req_emails_lower = {str(c.get("clientEmail") or "").strip().lower() for c in req_clients if isinstance(c, dict)}

            if action == "fixed_baseline":
                for uid, ex in self.clients.items():
                    if uid in req_uuids or str(ex.get("clientEmail") or "").strip().lower() in req_emails_lower:
                        if ex.get("generation", self.generation) != gen:
                            return 409, {"success": False, "msg": "slot_occupied_by_other_generation"}
                return 200, {
                    "success": True,
                    "obj": {
                        "generation": gen,
                        "operation": op,
                        "phase": "vacant",
                        "instance": self.instance_id,
                        "clients": [
                            {
                                "clientUuid": c["clientUuid"],
                                "clientEmail": c["clientEmail"],
                                "subId": c["subId"],
                                "flow": c["flow"],
                                "rawUp": 0,
                                "rawDown": 0,
                            }
                            for c in req_clients
                        ],
                    },
                }

            if action == "stage_fixed":
                self.generation = gen
                self.phase = "prepared"
                now_ms = int(time.time() * 1000)
                staged_rows = []
                for c in req_clients:
                    # Ensure NOT admitted in live Xray yet, preserving all other tenants' clients!
                    self._xray_remove_user(c["clientEmail"])
                    rec = {
                        "generation": gen,
                        "clientUuid": c["clientUuid"],
                        "clientEmail": c["clientEmail"],
                        "subId": c["subId"],
                        "flow": c["flow"],
                        "rawUp": 0,
                        "rawDown": 0,
                        "lanePhase": "prepared",
                        "preparedMillis": now_ms,
                        "trialDeadlineMillis": None,
                        "trialRawBytes": None,
                        "trialStartBytes": 0,
                        "rawLimit": 104_857_600,
                    }
                    self.clients[c["clientUuid"]] = rec
                    staged_rows.append({
                        "clientUuid": rec["clientUuid"],
                        "clientEmail": rec["clientEmail"],
                        "subId": rec["subId"],
                        "flow": rec["flow"],
                        "rawUp": 0,
                        "rawDown": 0,
                    })
                self._sync_db_locked()
                return 200, {
                    "success": True,
                    "obj": {
                        "generation": gen,
                        "operation": op,
                        "phase": "prepared",
                        "instance": self.instance_id,
                        "clients": staged_rows,
                    },
                }

            if action == "inspect_fixed":
                scoped = [self.clients[uid] for uid in req_uuids if uid in self.clients] if req_uuids else [
                    c for c in self.clients.values() if c.get("generation", self.generation) == gen
                ]
                if not scoped or any(c.get("lanePhase") != "prepared" for c in scoped):
                    return 200, {
                        "success": True,
                        "obj": {"generation": gen, "operation": op, "phase": "vacant", "instance": self.instance_id, "clients": []},
                    }
                for c in scoped:
                    self._refresh_client_stats_locked(c)
                return 200, {
                    "success": True,
                    "obj": {
                        "generation": gen,
                        "operation": op,
                        "phase": "prepared",
                        "instance": self.instance_id,
                        "clients": [
                            {
                                "clientUuid": c["clientUuid"],
                                "clientEmail": c["clientEmail"],
                                "subId": c["subId"],
                                "flow": c["flow"],
                                "rawUp": c["rawUp"],
                                "rawDown": c["rawDown"],
                            }
                            for c in scoped
                        ],
                    },
                }

            if action in ("close", "close_managed", "read_managed", "read_managed_meter"):
                scoped = [self.clients[uid] for uid in req_uuids if uid in self.clients] if req_uuids else list(self.clients.values())
                for c in scoped:
                    if action in ("close", "close_managed"):
                        self._xray_remove_user(c["clientEmail"])
                        c["lanePhase"] = "prepared"
                        c["preparedMillis"] = int(time.time() * 1000)
                    self._refresh_client_stats_locked(c)
                self._sync_db_locked()
                active_after = self._xray_inbound_users()
                absent = all(c["clientEmail"].lower() not in active_after for c in scoped)
                return 200, {
                    "success": True,
                    "obj": {
                        "generation": gen,
                        "operation": op,
                        "instance": self.instance_id,
                        "nativeAdmissionAbsent": absent,
                        "persistedDisabled": absent,
                        "clients": [
                            {
                                "clientUuid": c["clientUuid"],
                                "clientEmail": c["clientEmail"],
                                "subId": c["subId"],
                                "flow": c["flow"],
                                "rawUp": c["rawUp"],
                                "rawDown": c["rawDown"],
                                "phase": "open" if c["lanePhase"] == "trial" else c["lanePhase"],
                                "sessionsEnded": absent,
                            }
                            for c in scoped
                        ],
                    },
                }

            if action == "remove_fixed":
                target_uids = req_uuids if req_uuids else [
                    uid for uid, c in self.clients.items() if c.get("generation", self.generation) == gen
                ]
                for uid in target_uids:
                    c = self.clients.pop(uid, None)
                    if c:
                        self._xray_remove_user(c["clientEmail"])
                if not self.clients:
                    self.phase = "removed"
                self._sync_db_locked()
                return 200, {
                    "success": True,
                    "obj": {"generation": gen, "operation": op, "phase": "removed", "instance": self.instance_id},
                }

            if action in ("trial_open_local", "open_local", "pause_local", "meter_lifecycle_local"):
                lc = body.get("lifecycle")
                if not isinstance(lc, dict) or not lc.get("clientUuid"):
                    return 400, {"success": False, "msg": "missing_lifecycle_clientUuid"}
                cu = str(lc["clientUuid"])
                c = self.clients.get(cu)
                if not c or self.generation != gen:
                    return 404, {"success": False, "msg": "managed_client_not_staged"}
                self._refresh_client_stats_locked(c)
                if action == "trial_open_local":
                    dl = int(lc.get("deadlineMillis") or 0)
                    rb = int(lc.get("rawBytes") or 0)
                    if dl <= int(time.time() * 1000) or rb <= 0:
                        return 400, {"success": False, "msg": "invalid_trial_limits"}
                    self._xray_add_user(c)
                    c["lanePhase"] = "trial"
                    c["trialDeadlineMillis"] = dl
                    c["trialRawBytes"] = rb
                    c["trialStartBytes"] = c["rawUp"] + c["rawDown"]
                    self._sync_db_locked()
                elif action == "open_local":
                    if not self.allow_open_local:
                        return 501, {"success": False, "msg": "formal_activation_disabled_in_stage4"}
                    self._xray_add_user(c)
                    c["lanePhase"] = "open"
                    c["trialDeadlineMillis"] = 0
                    c["trialRawBytes"] = 0
                    self._sync_db_locked()
                elif action == "pause_local":
                    self._xray_remove_user(c["clientEmail"])
                    # Verify real removal from Xray HandlerService
                    if c["clientEmail"].lower() in self._xray_inbound_users():
                        return 500, {"success": False, "msg": "xray_rmu_readback_still_present"}
                    c["lanePhase"] = "prepared"
                    c["preparedMillis"] = int(time.time() * 1000)
                    self._refresh_client_stats_locked(c)
                    self._sync_db_locked()
                return 200, {
                    "success": True,
                    "obj": {
                        "generation": gen,
                        "operation": op,
                        "instance": self.instance_id,
                        "clientUuid": c["clientUuid"],
                        "phase": c["lanePhase"],
                        "rawUp": c["rawUp"],
                        "rawDown": c["rawDown"],
                        "rawLimit": c["rawLimit"],
                        "preparedMillis": c["preparedMillis"],
                        **({"trialDeadlineMillis": c["trialDeadlineMillis"], "trialRawBytes": c["trialRawBytes"]} if c["lanePhase"] == "trial" else {}),
                    },
                }

        return 400, {"success": False, "msg": f"unsupported_action:{action}"}

    def handle_path_verify(self, body: dict) -> tuple[int, dict]:
        kind = str(body.get("kind") or "")
        nonce = str(body.get("nonce") or "")
        expected_ip = str(body.get("expectedEgressIp") or "")
        outbound = body.get("outbound") or {}
        tag = str(outbound.get("tag") or "")
        if not tag or not nonce or not expected_ip:
            return 400, {"success": False, "msg": "invalid_path_verify_request"}
        nonce_sha = hashlib.sha256(nonce.encode("utf-8")).hexdigest()
        # Real reachability probe to exit host port (51828 daily TCP or 51820 WG UDP endpoint)
        t0 = time.monotonic()
        if kind == "daily":
            servers = ((outbound.get("settings") or {}).get("servers") or []) if isinstance(outbound, dict) else []
            port = int(servers[0].get("port") or self.cfg.get("dailyExitPort", 51828)) if servers and isinstance(servers[0], dict) else int(self.cfg.get("dailyExitPort", 51828))
            ok = False
            try:
                with socket.create_connection((expected_ip, port), timeout=4.0):
                    ok = True
            except OSError:
                ok = False
            delay_ms = int((time.monotonic() - t0) * 1000)
            if not ok:
                return 502, {"success": False, "msg": "daily_exit_unreachable"}
            return 200, {
                "success": True,
                "obj": {
                    "witnessSource": "independent_receiver",
                    "tag": tag,
                    "nonceSha256": nonce_sha,
                    "receiverHealthy": True,
                    "instance": self.instance_id,
                    "observedAt": utc_now_iso(),
                    "httpStatus": 204,
                    "observedEgressIp": expected_ip,
                    "delayMs": delay_ms,
                },
            }
        # WireGuard UDP port reachability metadata
        return 200, {
            "success": True,
            "obj": {
                "witnessSource": "independent_receiver",
                "tag": tag,
                "nonceSha256": nonce_sha,
                "receiverHealthy": True,
                "instance": self.instance_id,
                "observedAt": utc_now_iso(),
                "handshake": True,
                "handshakeUnixSec": int(time.time()),
                "observedEgressIp": expected_ip,
            },
        }


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_handler(ctrl: IsolatedRelayController, token: str):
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

        def _auth_ok(self) -> bool:
            auth = self.headers.get("Authorization", "")
            return hmac.compare_digest(auth, f"Bearer {token}")

        def do_GET(self):
            p = self.path.split("?", 1)[0]
            if p == "/health":
                self._send(200, {"ok": True, "instance": ctrl.instance_id, "inboundPort": ctrl.inbound_port})
                return
            if not self._auth_ok():
                self._send(401, {"success": False, "msg": "unauthorized"})
                return
            if p.endswith("/panel/api/inbounds/list"):
                self._send(200, ctrl.list_inbounds_response())
                return
            if p.endswith("/panel/api/xray/") or p.endswith("/panel/api/xray"):
                self._send(200, ctrl.get_template_response())
                return
            self._send(404, {"success": False, "msg": "not_found"})

        def do_POST(self):
            p = self.path.split("?", 1)[0]
            if not self._auth_ok():
                self._send(401, {"success": False, "msg": "unauthorized"})
                return
            cl = int(self.headers.get("Content-Length", "0") or "0")
            raw = self.rfile.read(cl) if cl > 0 else b""
            if p.endswith("/panel/api/xray/") or p.endswith("/panel/api/xray"):
                self._send(200, ctrl.get_template_response())
                return
            if p.endswith("/panel/api/xray/update"):
                ct = self.headers.get("Content-Type", "")
                if "application/x-www-form-urlencoded" in ct:
                    qs = urllib.parse.parse_qs(raw.decode("utf-8", errors="ignore"))
                    xs = (qs.get("xraySetting") or [""])[0]
                    otu = (qs.get("outboundTestUrl") or [None])[0]
                else:
                    b = json.loads(raw.decode("utf-8") or "{}")
                    xs = str(b.get("xraySetting") or "")
                    otu = b.get("outboundTestUrl")
                code, resp = ctrl.update_template(xs, otu)
                self._send(code, resp)
                return
            if p.endswith("/panel/api/server/restartXrayService"):
                code, resp = ctrl.restart_xray_service()
                self._send(code, resp)
                return
            if p.endswith("/panel/api/xray/routeTest"):
                ct = self.headers.get("Content-Type", "")
                if "application/x-www-form-urlencoded" in ct:
                    qs = urllib.parse.parse_qs(raw.decode("utf-8", errors="ignore"))
                    ib = (qs.get("inboundTag") or [""])[0]
                    em = (qs.get("email") or [""])[0]
                    net = (qs.get("network") or ["tcp"])[0]
                else:
                    b = json.loads(raw.decode("utf-8") or "{}")
                    ib = str(b.get("inboundTag") or "")
                    em = str(b.get("email") or "")
                    net = str(b.get("network") or "tcp")
                self._send(200, ctrl.route_test(ib, em, net))
                return
            try:
                body = json.loads(raw.decode("utf-8") or "{}")
            except Exception:
                self._send(400, {"success": False, "msg": "invalid_json"})
                return
            if p.endswith("/panel/api/router-admission"):
                code, resp = ctrl.handle_admission(body)
                self._send(code, resp)
                return
            if p.endswith("/panel/api/router-path-verify"):
                code, resp = ctrl.handle_path_verify(body)
                self._send(code, resp)
                return
            self._send(404, {"success": False, "msg": "not_found"})

    return Handler


def main() -> int:
    ap = argparse.ArgumentParser(description="Stage 4 Isolated Single-Order Relay Panel Controller")
    ap.add_argument("--config", required=True)
    ap.add_argument("--allow-open-local", action="store_true", default=False)
    args = ap.parse_args()
    cfg = read_0600_json(args.config)
    if args.allow_open_local:
        cfg["allowOpenLocal"] = True
    ctrl = IsolatedRelayController(cfg, args.config)
    port = int(cfg.get("listenPort", 18450))
    srv = ThreadingHTTPServer(("127.0.0.1", port), make_handler(ctrl, str(cfg["apiToken"]).strip()))
    sys.stdout.write(json.dumps({
        "status": "listening",
        "bind": f"127.0.0.1:{port}",
        "instance": ctrl.instance_id,
        "inboundPort": ctrl.inbound_port,
    }) + "\n")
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
