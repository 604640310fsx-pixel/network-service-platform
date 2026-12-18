#!/usr/bin/env python3
"""
Stage 2 Offline Verification Suite (Python side):
  - Ed25519 dual-digest signed deploy-unit auto-receive (zero manual approval)
  - Dual-digest tampering, revoked key, expired envelope, downgrade, request_id mismatch,
    cross-tenant & legacy xr30-fsx isolation, route --validate-only preservation
  - Feishu one-sentence transactional group claim, unbound silence guards, attempt limits,
    reissue invalidation, concurrent claim race, legacy group theft protection,
    post-commit menu/receipt failure resilience + idempotent retry, restart persistence
"""
import asyncio
import base64
import concurrent.futures
import datetime
import hashlib
import http.server
import importlib.util
import json
import os
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid

BIN_DIR = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin"))
ONBOARD_SCRIPT = os.path.join(BIN_DIR, "onboard_vip_customer.py")
BOT_SCRIPT = os.path.join(BIN_DIR, "feishu_ws_bot.py")
DISP_SCRIPT = os.path.join(BIN_DIR, "feishu_menu_dispatcher.py")
CRYPTO_SCRIPT = os.path.join(BIN_DIR, "xr30_worker_crypto.py")


def _load_mod(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


CRYPTO = _load_mod("xr30_worker_crypto_test", CRYPTO_SCRIPT)


def _write_0600_json(path, doc):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=False, indent=2)
    os.chmod(path, 0o600)


def _canonical_compact(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _build_signed_push(
    *,
    priv_pem,
    key_id="auth-key-1",
    env_name="stage2_test",
    receiver_id="fnos-test-1",
    cid="xr30-c101",
    account_id=101,
    delivery_id=None,
    generation=1,
    configuration_version="cfg-v1",
    revision=1,
    request_id=None,
    device_id="xr30-dev-a",
    device_commit=None,
    port=28501,
    app_id="cli_stage2_alpha_0001",
    chat_id_sha256=None,
    enterprise_tenant_key="tenant-ent-001",
    admin_open_ids=("ou_admin_alpha_001",),
    claim_code="ABCDEFGHJKMNPQRSTUVW",
    claim_expires_at_epoch=None,
    claim_max_attempts=5,
    pub_url="https://menu.example.test:8443",
    bot_name="Bot-Alpha",
    issued_offset_sec=0,
    expires_offset_sec=600,
):
    deliv = delivery_id or str(uuid.uuid4())
    req_id = request_id or f"req-{uuid.uuid4().hex[:12]}"
    app_sha = hashlib.sha256(app_id.encode("utf-8")).hexdigest()
    claim_sha = hashlib.sha256(claim_code.encode("utf-8")).hexdigest() if (chat_id_sha256 is None and claim_code) else None
    dev_commit = device_commit or hashlib.sha256(f"commit-{cid}".encode("utf-8")).hexdigest()
    exp_ep = claim_expires_at_epoch if claim_expires_at_epoch is not None else int(time.time()) + 1800

    facts_core = {
        "account_id": account_id,
        "delivery_id": deliv,
        "generation": generation,
        "revision": revision,
        "client_id": cid,
        "app_id_sha256": app_sha,
        "chat_id_sha256": chat_id_sha256,
        "claim_code_sha256": claim_sha,
        "isolated_menu_port": port,
    }
    core_unit = {
        "schema_version": 1,
        "kind": "xr30_fnos_tenant_deploy_unit_v1",
        "binding_mode": "managed_local_new",
        "client_id": cid,
        "display_name": f"Customer {cid}",
        "facts_digest": hashlib.sha256(_canonical_compact(facts_core).encode("utf-8")).hexdigest(),
        "order_scope": {
            "account_id": account_id,
            "delivery_id": deliv,
            "generation": generation,
            "configuration_version": configuration_version,
            "revision": revision,
            "request_id": req_id,
            "device_id": device_id,
            "device_binding_commitment": dev_commit if device_id else None,
        },
        "onboard_spec": {
            "e1_wg_ip": "192.0.2.13",
            "e2_wg_ip": "192.0.2.15",
            "relay_emails": [f"live-{cid}-r1", f"live-{cid}-r2"],
            "app_emails": [f"app-{cid}-r1"],
            "quota_gb": 500.0,
            "isolated_menu_port": port,
            "public_menu_base_url": pub_url,
            "app_id_sha256": app_sha,
            "chat_id_sha256": chat_id_sha256,
            "admin_open_ids": list(admin_open_ids),
            "expected_bot_name": bot_name,
            "enterprise_tenant_key": enterprise_tenant_key,
            **({
                "claim_code_sha256": claim_sha,
                "claim_expires_at_epoch": exp_ep,
                "claim_max_attempts": claim_max_attempts,
            } if claim_sha else {}),
            "allow_scoped_group_auto_claim": False,
        },
        "guards": {
            "sample_guard_mode": True,
            "contains_secrets": False,
            "self_authorizing_forbidden": True,
            "route_key_cannot_install": True,
            "feishu_group_bind_or_menu_active": False,
            "ws_service_started": False,
        },
    }
    content_sha = hashlib.sha256(_canonical_compact(core_unit).encode("utf-8")).hexdigest()
    full_unit = dict(core_unit)
    full_unit["unit_content_sha256"] = content_sha
    full_unit["generated_at_cst"] = "2026-12-18 06:30:00"
    unit_raw_utf8 = json.dumps(full_unit, ensure_ascii=False, indent=2) + "\n"
    file_sha = hashlib.sha256(unit_raw_utf8.encode("utf-8")).hexdigest()

    now_utc = datetime.datetime.now(datetime.timezone.utc)
    issued_at = (now_utc + datetime.timedelta(seconds=issued_offset_sec)).isoformat().replace("+00:00", "Z")
    expires_at = (now_utc + datetime.timedelta(seconds=expires_offset_sec)).isoformat().replace("+00:00", "Z")
    env_fields = {
        "key_id": key_id,
        "env": env_name,
        "receiver_id": receiver_id,
        "action": "install_or_update_tenant_unit",
        "account_id": account_id,
        "delivery_id": deliv,
        "generation": generation,
        "configuration_version": configuration_version,
        "revision": revision,
        "request_id": req_id,
        "client_id": cid,
        "device_id": device_id or "UNASSIGNED",
        "device_commitment": dev_commit if device_id else "UNASSIGNED",
        "app_id_sha256": app_sha,
        "chat_id_sha256": chat_id_sha256 or "UNBOUND",
        "isolated_menu_port": port,
        "unit_file_sha256": file_sha,
        "unit_content_sha256": content_sha,
        "issued_at": issued_at,
        "expires_at": expires_at,
    }
    sig_bytes = CRYPTO.ed25519_sign(priv_pem, CRYPTO.build_deploy_unit_signing_payload(env_fields))
    env_fields["signature_b64"] = base64.b64encode(sig_bytes).decode("ascii")
    return {
        "schema_version": 1,
        "kind": "xr30_fnos_deploy_unit_signed_push_v1",
        "signature_envelope": env_fields,
        "unit_raw_utf8": unit_raw_utf8,
    }, deliv


class _FakeFeishuAndAuthServer:
    def __init__(self):
        self.menu_fail = False
        self.callback_fail = False
        self.menu_posts = []
        self.replies = []
        self.callbacks = []
        self._menus_by_chat = {}
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _send(self, code, obj):
                raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                if self.path.endswith("/menu_tree"):
                    if parent.menu_fail:
                        return self._send(500, {"code": 99999, "msg": "injected_menu_failure"})
                    chat = self.path.split("/chats/")[1].split("/")[0]
                    return self._send(200, {"code": 0, "data": {"menu_tree": {"chat_menu_top_levels": parent._menus_by_chat.get(chat, [])}}})
                return self._send(404, {"code": 404})

            def do_DELETE(self):
                return self._send(200, {"code": 0, "msg": "ok"})

            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(n).decode("utf-8")) if n > 0 else {}
                if self.path == "/open-apis/auth/v3/tenant_access_token/internal":
                    return self._send(200, {"code": 0, "tenant_access_token": "t-fake-token", "expire": 7200})
                if self.path.endswith("/menu_tree"):
                    if parent.menu_fail:
                        return self._send(500, {"code": 99999, "msg": "injected_menu_post_failure"})
                    chat = self.path.split("/chats/")[1].split("/")[0]
                    lvls = ((body.get("menu_tree") or {}).get("chat_menu_top_levels")) or []
                    out_lvls = []
                    for i, it in enumerate(lvls, 1):
                        out_lvls.append({"chat_menu_top_level_id": f"menu_{chat}_{i}", "chat_menu_item": it["chat_menu_item"]})
                    parent._menus_by_chat[chat] = out_lvls
                    parent.menu_posts.append({"chat_id": chat, "names": [x["chat_menu_item"]["name"] for x in out_lvls]})
                    return self._send(200, {"code": 0, "msg": "ok", "data": {"menu_tree": {"chat_menu_top_levels": out_lvls}}})
                if "/messages/" in self.path and self.path.endswith("/reply"):
                    parent.replies.append(body)
                    return self._send(200, {"code": 0, "data": {"message_id": "om_reply_1"}})
                if self.path == "/api/admin/traffic/live-guardian/claim-receipt":
                    if parent.callback_fail:
                        return self._send(503, {"error": {"code": "injected_callback_failure"}})
                    parent.callbacks.append(body)
                    return self._send(200, {"ok": True})
                return self._send(404, {"code": 404})

        class ReuseTCPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
            allow_reuse_address = True
            daemon_threads = True

        self.srv = ReuseTCPServer(("127.0.0.1", 0), Handler)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    @property
    def base_url(self):
        return f"http://127.0.0.1:{self.port}"

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class Stage2SignedDeployAndClaimTest(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp(prefix="xr30-stage2-py-")
        os.chmod(self.td, 0o700)
        self.tenants_root = os.path.join(self.td, "tenants")
        self.creds_root = os.path.join(self.td, "creds")
        self.staging_dir = os.path.join(self.td, "staging")
        self.meta_dir = os.path.join(self.td, "meta")
        self.legacy_root = os.path.join(self.td, "legacy-fsx")
        for d in (self.tenants_root, self.creds_root, self.staging_dir, self.meta_dir, os.path.join(self.legacy_root, "config")):
            os.makedirs(d, mode=0o700, exist_ok=True)
            os.chmod(d, 0o700)

        # Seed immutable legacy xr30-fsx root
        self.legacy_chat_id = "oc_legacy_fsx_group_0001"
        self.legacy_chat_sha = hashlib.sha256(self.legacy_chat_id.encode("utf-8")).hexdigest()
        self.legacy_app_sha = hashlib.sha256(b"cli_legacy_fsx_app_0001").hexdigest()
        self.legacy_cfg_path = os.path.join(self.legacy_root, "config", "guardian_config.json")
        _write_0600_json(self.legacy_cfg_path, {
            "sample_guard_mode": True,
            "feishu_app": {"local_menu_port": 28499, "app_id_sha256": self.legacy_app_sha},
            "vip_customers": {
                "xr30-fsx": {
                    "enabled": True,
                    "binding_mode": "adopted_existing_readonly",
                    "vip_chat_id_sha256": self.legacy_chat_sha,
                }
            },
        })
        self.legacy_cfg_sha_before = hashlib.sha256(open(self.legacy_cfg_path, "rb").read()).hexdigest()

        self.auth_priv, self.auth_pub = CRYPTO.ed25519_generate_keypair()
        self.revoked_priv, self.revoked_pub = CRYPTO.ed25519_generate_keypair()
        self.fnos_priv, self.fnos_pub = CRYPTO.ed25519_generate_keypair()
        self.fnos_priv_file = os.path.join(self.meta_dir, "fnos_receipt.priv.pem")
        with open(self.fnos_priv_file, "w", encoding="utf-8") as f:
            f.write(self.fnos_priv)
        os.chmod(self.fnos_priv_file, 0o600)

        self.trust_keys_file = os.path.join(self.meta_dir, "trust_keys.json")
        _write_0600_json(self.trust_keys_file, {
            "schema_version": 1,
            "kind": "xr30_fnos_deploy_trust_keys_v1",
            "env": "stage2_test",
            "receiver_id": "fnos-test-1",
            "keys": {
                "auth-key-1": {"status": "active", "public_key_pem": self.auth_pub},
                "auth-key-revoked": {"status": "revoked", "public_key_pem": self.revoked_pub},
            },
        })
        self.deploy_ledger_file = os.path.join(self.meta_dir, "deploy_ledger.json")
        self.routes_file = os.path.join(self.meta_dir, "shared_menu_routes.json")
        self.claim_db = os.path.join(self.meta_dir, "claim_registry.sqlite3")
        self.fake_srv = _FakeFeishuAndAuthServer()

    def tearDown(self):
        self.fake_srv.close()
        shutil.rmtree(self.td, ignore_errors=True)

    def _receive_push(self, wire_doc):
        pr = subprocess.run(
            [
                sys.executable, "-I", "-B", ONBOARD_SCRIPT,
                "receive-deploy-unit",
                "--trust-keys-file", self.trust_keys_file,
                "--deploy-ledger-file", self.deploy_ledger_file,
                "--tenants-root", self.tenants_root,
                "--creds-root", self.creds_root,
                "--staging-dir", self.staging_dir,
                "--routes-file", self.routes_file,
                "--dispatcher-script", DISP_SCRIPT,
                "--legacy-root", self.legacy_root,
                "--bot-script", BOT_SCRIPT,
            ],
            input=json.dumps(wire_doc, ensure_ascii=False),
            capture_output=True,
            text=True,
            timeout=25,
            env={"PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8"},
        )
        return pr.returncode, json.loads(pr.stdout.strip())

    def test_01_signed_dual_digest_deploy_and_counterexamples(self):
        # 1) Happy path: unbound signed deploy (ZERO manual approve-deploy-unit!)
        wire_a, deliv_a = _build_signed_push(priv_pem=self.auth_priv, cid="xr30-c101", account_id=101, port=28501)
        rc, rec = self._receive_push(wire_a)
        self.assertEqual(rc, 0, rec)
        self.assertTrue(rec["ok"])
        self.assertEqual(rec["status"], "installed_verified_on_fnos_disk")
        self.assertEqual(rec["group_claim_state"], "awaiting_group_claim")
        self.assertTrue(rec["shared_menu_route_registered"])
        self.assertFalse(rec["ws_service_started"])

        # 2) Idempotent replay of exact same push
        rc2, rec2 = self._receive_push(wire_a)
        self.assertEqual(rc2, 0, rec2)
        self.assertEqual(rec2["status"], "idempotent_already_installed")

        # 3) Dual-digest tampering: add trailing space (changes unit_file_sha256 ONLY, content_sha identical!)
        tampered_file = dict(wire_a)
        tampered_file["unit_raw_utf8"] = wire_a["unit_raw_utf8"] + " "
        rc_tf, rec_tf = self._receive_push(tampered_file)
        self.assertNotEqual(rc_tf, 0)
        self.assertEqual(rec_tf["status"], "conflict_unit_file_sha256_mismatch")

        # 4) Invalid signature (flip one char in signature_b64)
        bad_sig = json.loads(json.dumps(wire_a))
        s = bad_sig["signature_envelope"]["signature_b64"]
        bad_sig["signature_envelope"]["signature_b64"] = ("A" if s[0] != "A" else "B") + s[1:]
        rc_bs, rec_bs = self._receive_push(bad_sig)
        self.assertNotEqual(rc_bs, 0)
        self.assertEqual(rec_bs["status"], "conflict_signature_invalid")

        # 5) Revoked key_id
        wire_rev, _ = _build_signed_push(priv_pem=self.revoked_priv, key_id="auth-key-revoked", cid="xr30-c102", account_id=102, port=28502, app_id="cli_stage2_beta_0002")
        rc_rv, rec_rv = self._receive_push(wire_rev)
        self.assertNotEqual(rc_rv, 0)
        self.assertEqual(rec_rv["status"], "conflict_revoked_key_id")

        # 6) Expired envelope
        wire_exp, _ = _build_signed_push(priv_pem=self.auth_priv, cid="xr30-c102", account_id=102, port=28502, app_id="cli_stage2_beta_0002", issued_offset_sec=-900, expires_offset_sec=-300)
        rc_ex, rec_ex = self._receive_push(wire_exp)
        self.assertNotEqual(rc_ex, 0)
        self.assertEqual(rec_ex["status"], "conflict_signature_expired")

        # 7) Reused request_id with different payload
        wire_req_mis, _ = _build_signed_push(
            priv_pem=self.auth_priv,
            cid="xr30-c101",
            account_id=101,
            delivery_id=deliv_a,
            revision=2,
            request_id=wire_a["signature_envelope"]["request_id"],
            claim_code="ZZZZZ222223333344444",
            port=28501,
        )
        rc_rm, rec_rm = self._receive_push(wire_req_mis)
        self.assertNotEqual(rc_rm, 0)
        self.assertEqual(rec_rm["status"], "conflict_request_id_payload_mismatch")

        # 8) Same revision (rev=1) with different content -> conflict_same_revision_content_mismatch
        wire_same_rev, _ = _build_signed_push(
            priv_pem=self.auth_priv,
            cid="xr30-c101",
            account_id=101,
            delivery_id=deliv_a,
            revision=1,
            claim_code="YYYYY222223333344444",
            port=28501,
        )
        rc_sr, rec_sr = self._receive_push(wire_same_rev)
        self.assertNotEqual(rc_sr, 0)
        self.assertEqual(rec_sr["status"], "conflict_same_revision_content_mismatch")

        # 9) Upgrade rev=2 succeeds, then downgrade rev=1 fails!
        wire_rev2, _ = _build_signed_push(
            priv_pem=self.auth_priv,
            cid="xr30-c101",
            account_id=101,
            delivery_id=deliv_a,
            revision=2,
            claim_code="XXXXX222223333344444",
            port=28501,
        )
        rc_r2, rec_r2 = self._receive_push(wire_rev2)
        self.assertEqual(rc_r2, 0, rec_r2)
        wire_down, _ = _build_signed_push(
            priv_pem=self.auth_priv,
            cid="xr30-c101",
            account_id=101,
            delivery_id=deliv_a,
            revision=1,
            claim_code="WWWWW222223333344444",
            port=28501,
        )
        rc_dn, rec_dn = self._receive_push(wire_down)
        self.assertNotEqual(rc_dn, 0)
        self.assertEqual(rec_dn["status"], "conflict_version_downgrade")

        # 10) Cross-tenant collisions: duplicate port, duplicate app_id, legacy xr30-fsx protection
        wire_dup_port, _ = _build_signed_push(priv_pem=self.auth_priv, cid="xr30-c102", account_id=102, port=28501, app_id="cli_stage2_beta_0002")
        rc_dp, rec_dp = self._receive_push(wire_dup_port)
        self.assertNotEqual(rc_dp, 0)
        self.assertEqual(rec_dp["status"], "conflict_duplicate_port")

        wire_dup_app, _ = _build_signed_push(priv_pem=self.auth_priv, cid="xr30-c102", account_id=102, port=28502, app_id="cli_stage2_alpha_0001")
        rc_da, rec_da = self._receive_push(wire_dup_app)
        self.assertNotEqual(rc_da, 0)
        self.assertEqual(rec_da["status"], "conflict_duplicate_app_sha")

        wire_leg, _ = _build_signed_push(priv_pem=self.auth_priv, cid="xr30-fsx", account_id=103, port=28503, app_id="cli_stage2_gamma_0003")
        rc_lg, rec_lg = self._receive_push(wire_leg)
        self.assertNotEqual(rc_lg, 0)
        self.assertEqual(rec_lg["status"], "conflict_readonly_legacy_tenant_protected")

        # 11) Route manifest --validate-only rejects bad candidate while keeping active routes_file intact!
        active_routes_before = open(self.routes_file, "rb").read()
        bad_cand = os.path.join(self.meta_dir, "bad_routes_cand.json")
        _write_0600_json(bad_cand, {"schema_version": 1, "kind": "xr30_feishu_shared_menu_routes_v1", "listen_host": "0.0.0.0", "routes": {}})
        pr_val = subprocess.run([sys.executable, "-I", "-B", DISP_SCRIPT, "--routes-file", bad_cand, "--validate-only"], capture_output=True, text=True)
        self.assertNotEqual(pr_val.returncode, 0)
        self.assertEqual(open(self.routes_file, "rb").read(), active_routes_before)

        # Verify legacy xr30-fsx file 100% untouched
        self.assertEqual(hashlib.sha256(open(self.legacy_cfg_path, "rb").read()).hexdigest(), self.legacy_cfg_sha_before)

    def test_02_transactional_group_claim_silence_race_retry_and_restart(self):
        # Deploy Tenant A (xr30-c201) and Tenant B (xr30-c202)
        code_a_old = "AAAAA222223333344444"
        code_a_new = "BBBBB555556666677777"
        code_b = "CCCCC8888899999DDDDD"
        app_a = "cli_stage2_bot_a_201"
        app_b = "cli_stage2_bot_b_202"
        admin_a = "ou_admin_bot_a_001"
        admin_b = "ou_admin_bot_b_002"

        wire_a1, deliv_a = _build_signed_push(
            priv_pem=self.auth_priv, cid="xr30-c201", account_id=201, port=28511,
            app_id=app_a, admin_open_ids=(admin_a,), claim_code=code_a_old, revision=1,
            enterprise_tenant_key="ent-alpha", bot_name="Bot-Alpha",
        )
        rc, rec = self._receive_push(wire_a1)
        self.assertEqual(rc, 0, rec)

        # Configure env & load feishu_ws_bot bound to Tenant A home
        home_a = os.path.join(self.tenants_root, "xr30-c201")
        os.environ["LIVE_GUARDIAN_HOME"] = home_a
        os.environ["LIVE_GUARDIAN_TENANTS_ROOT"] = self.tenants_root
        os.environ["LIVE_GUARDIAN_LEGACY_ROOT"] = self.legacy_root
        os.environ["LIVE_GUARDIAN_CLAIM_REGISTRY_DB"] = self.claim_db
        os.environ["LIVE_GUARDIAN_RECEIPT_SIGNING_KEY_FILE"] = self.fnos_priv_file
        os.environ["LIVE_GUARDIAN_RECEIPT_KEY_ID"] = "fnos-receipt-key-1"
        os.environ["LIVE_GUARDIAN_DEPLOY_ENV"] = "stage2_test"
        os.environ["LIVE_GUARDIAN_RECEIVER_ID"] = "fnos-test-1"
        os.environ["LIVE_GUARDIAN_AUTH_CALLBACK_URL"] = f"{self.fake_srv.base_url}/api/admin/traffic/live-guardian/claim-receipt"
        os.environ["LIVE_GUARDIAN_FEISHU_API_BASE"] = self.fake_srv.base_url

        bot_a = _load_mod("feishu_ws_bot_a", BOT_SCRIPT)
        bot_a.RUNTIME_RAM_CREDS["app_id"] = app_a
        bot_a.RUNTIME_RAM_CREDS["app_secret"] = "sec_alpha_dummy"
        bot_a.RUNTIME_RAM_CREDS["verified_bot_open_id"] = "ou_bot_self_a"
        bot_a.RUNTIME_RAM_CREDS["allow_loopback_synthetic_feishu"] = True
        bot_a.RUNTIME_RAM_CREDS["feishu_api_base"] = self.fake_srv.base_url
        cfg_a = bot_a._merge_ram_creds(bot_a.load_json(bot_a.CFG_PATH, {}))

        def _make_ev(chat_id, open_id, text, *, chat_type="group", app_id_val=app_a, tenant_key="ent-alpha", mention_bot=True):
            return {
                "header": {
                    "event_id": f"ev_{uuid.uuid4().hex[:12]}",
                    "event_type": "im.message.receive_v1",
                    "app_id": app_id_val,
                    "tenant_key": tenant_key,
                },
                "event": {
                    "sender": {"sender_type": "user", "sender_id": {"open_id": open_id}},
                    "message": {
                        "message_id": f"om_{uuid.uuid4().hex[:12]}",
                        "chat_id": chat_id,
                        "chat_type": chat_type,
                        "message_type": "text",
                        "content": json.dumps({"text": f"@_user_1 {text}" if mention_bot else text}),
                        "mentions": [{"key": "@_user_1", "id": {"open_id": "ou_bot_self_a"}}] if mention_bot else [],
                    },
                },
            }

        # 1) Unbound silence counterexamples: P2P, normal chat, non-admin, wrong app, wrong tenant_key -> ALL ignored!
        for bad_ev in [
            _make_ev("oc_p2p_1", admin_a, f"绑定订单 {code_a_old}", chat_type="p2p"),
            _make_ev("oc_grp_a", admin_a, "你好，现在能帮我测速吗？"),
            _make_ev("oc_grp_a", "ou_stranger_999", f"绑定订单 {code_a_old}"),
            _make_ev("oc_grp_a", admin_b, f"绑定订单 {code_a_old}"),  # Bot B's admin CANNOT claim Bot A!
            _make_ev("oc_grp_a", admin_a, f"绑定订单 {code_a_old}", app_id_val=app_b),
            _make_ev("oc_grp_a", admin_a, f"绑定订单 {code_a_old}", tenant_key="ent-wrong"),
            _make_ev("oc_grp_a", admin_a, f"绑定订单 {code_a_old}", mention_bot=False),
        ]:
            asyncio.run(bot_a.handle_im_event(cfg_a, bad_ev))
        self.assertEqual(len(self.fake_srv.menu_posts), 0)
        self.assertEqual(len(self.fake_srv.callbacks), 0)
        self.assertEqual(len(self.fake_srv.replies), 0)

        # 2) 5 wrong attempts from authorized admin exhausts code_a_old!
        for i in range(5):
            r_bad = bot_a.attempt_transactional_group_claim("xr30-c201", "oc_grp_a", admin_a, f"WRONG{i}WRONG222223333")
            self.assertFalse(r_bad["ok"])
            if i < 4:
                self.assertEqual(r_bad["status"], "invalid_claim_code")
            else:
                self.assertEqual(r_bad["status"], "claim_attempts_exhausted")
        # Even the previously valid code_a_old is now rejected because attempts exhausted!
        r_after_exh = bot_a.attempt_transactional_group_claim("xr30-c201", "oc_grp_a", admin_a, code_a_old)
        self.assertFalse(r_after_exh["ok"])
        self.assertEqual(r_after_exh["status"], "claim_code_exhausted")

        # 3) Reissue rev=2 with code_a_new -> immediately invalidates old code & resets attempts!
        wire_a2, _ = _build_signed_push(
            priv_pem=self.auth_priv, cid="xr30-c201", account_id=201, delivery_id=deliv_a, port=28511,
            app_id=app_a, admin_open_ids=(admin_a,), claim_code=code_a_new, revision=2,
            enterprise_tenant_key="ent-alpha", bot_name="Bot-Alpha",
        )
        rc_a2, rec_a2 = self._receive_push(wire_a2)
        self.assertEqual(rc_a2, 0, rec_a2)
        # Old code fails, expired timestamp fails, stealing legacy xr30-fsx group fails!
        self.assertFalse(bot_a.attempt_transactional_group_claim("xr30-c201", "oc_grp_a", admin_a, code_a_old)["ok"])
        r_exp = bot_a.attempt_transactional_group_claim("xr30-c201", "oc_grp_a", admin_a, code_a_new, now_epoch=int(time.time()) + 99999)
        self.assertEqual(r_exp["status"], "claim_code_expired")
        r_leg = bot_a.attempt_transactional_group_claim("xr30-c201", self.legacy_chat_id, admin_a, code_a_new)
        self.assertFalse(r_leg["ok"])
        self.assertEqual(r_leg["status"], "group_already_bound_to_other_tenant")

        # 4) Concurrent claim race (4 threads racing to claim xr30-c201): AT MOST ONE succeeds!
        grouped_a = CRYPTO.format_claim_code_grouped(code_a_new)
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
            futs = [
                ex.submit(bot_a.attempt_transactional_group_claim, "xr30-c201", f"oc_grp_race_{i}", admin_a, grouped_a)
                for i in range(4)
            ]
            race_results = [f.result() for f in futs]
        winners = [r for r in race_results if r.get("ok") is True]
        self.assertEqual(len(winners), 1, f"Expected exactly 1 race winner, got {race_results}")
        won_cfg = bot_a.load_json(bot_a.CFG_PATH, {})
        won_chat_a = won_cfg["vip_customers"]["xr30-c201"]["vip_chat_id"]
        self.assertEqual(won_cfg["vip_customers"]["xr30-c201"]["group_claim_state"], "active_bound")

        # Run post-claim sync -> 3 menus synced + signed receipt posted to Auth!
        sync_a = bot_a.run_post_claim_sync("xr30-c201", cfg_a)
        self.assertTrue(sync_a["ok"])
        self.assertEqual(sync_a["group_menu_status"], "synced")
        self.assertEqual(sync_a["claim_receipt_status"], "synced")
        self.assertEqual(self.fake_srv.menu_posts[-1]["names"], ["点击测速", "开始复盘", "问题咨询"])
        self.assertEqual(len(self.fake_srv.callbacks), 1)
        cb_a = self.fake_srv.callbacks[0]
        self.assertTrue(CRYPTO.ed25519_verify(
            self.fnos_pub,
            CRYPTO.build_group_claim_receipt_signing_payload(cb_a),
            base64.b64decode(cb_a["signature_b64"]),
        ))
        self.assertFalse(cb_a["activated"])

        # 5) Attempting to push an awaiting_group_claim unit over already active_bound Tenant A MUST BE REJECTED!
        wire_a3, _ = _build_signed_push(
            priv_pem=self.auth_priv, cid="xr30-c201", account_id=201, delivery_id=deliv_a, port=28511,
            app_id=app_a, admin_open_ids=(admin_a,), claim_code="DDDDD222223333344444", revision=3,
            enterprise_tenant_key="ent-alpha", bot_name="Bot-Alpha",
        )
        rc_a3, rec_a3 = self._receive_push(wire_a3)
        self.assertNotEqual(rc_a3, 0)
        self.assertEqual(rec_a3["status"], "conflict_cannot_downgrade_active_bound_to_unbound")

        # 6) Tenant B: menu + callback failure during claim MUST KEEP active_bound, then --retry-claim-sync succeeds without re-binding!
        wire_b, _ = _build_signed_push(
            priv_pem=self.auth_priv, cid="xr30-c202", account_id=202, port=28512,
            device_id="xr30-dev-b",
            app_id=app_b, admin_open_ids=(admin_b,), claim_code=code_b, revision=1,
            enterprise_tenant_key="ent-beta", bot_name="Bot-Beta",
        )
        rc_b, rec_b = self._receive_push(wire_b)
        self.assertEqual(rc_b, 0, rec_b)

        home_b = os.path.join(self.tenants_root, "xr30-c202")
        creds_b = os.path.join(self.creds_root, "xr30-c202")
        app_b_sha = hashlib.sha256(app_b.encode("utf-8")).hexdigest()
        _write_0600_json(os.path.join(creds_b, f"feishu_app_{app_b_sha[:16]}.secret.json"), {
            "app_id": app_b,
            "app_secret": "sec_beta_dummy",
        })
        os.environ["LIVE_GUARDIAN_HOME"] = home_b
        bot_b = _load_mod("feishu_ws_bot_b", BOT_SCRIPT)
        bot_b.RUNTIME_RAM_CREDS["app_id"] = app_b
        bot_b.RUNTIME_RAM_CREDS["app_secret"] = "sec_beta_dummy"
        bot_b.RUNTIME_RAM_CREDS["verified_bot_open_id"] = "ou_bot_self_b"
        bot_b.RUNTIME_RAM_CREDS["allow_loopback_synthetic_feishu"] = True
        bot_b.RUNTIME_RAM_CREDS["feishu_api_base"] = self.fake_srv.base_url
        cfg_b = bot_b._merge_ram_creds(bot_b.load_json(bot_b.CFG_PATH, {}))

        # Tenant B cannot steal Tenant A's already-bound group!
        r_steal = bot_b.attempt_transactional_group_claim("xr30-c202", won_chat_a, admin_b, code_b)
        self.assertFalse(r_steal["ok"])
        self.assertEqual(r_steal["status"], "group_already_bound_to_other_tenant")

        # Inject menu + callback failure, then claim Tenant B via handle_im_event!
        self.fake_srv.menu_fail = True
        self.fake_srv.callback_fail = True
        ev_b = {
            "header": {"event_id": "ev_b_1", "event_type": "im.message.receive_v1", "app_id": app_b, "tenant_key": "ent-beta"},
            "event": {
                "sender": {"sender_type": "user", "sender_id": {"open_id": admin_b}},
                "message": {
                    "message_id": "om_b_1",
                    "chat_id": "oc_grp_beta_001",
                    "chat_type": "group",
                    "message_type": "text",
                    "content": json.dumps({"text": f"@_user_1 绑定订单 {CRYPTO.format_claim_code_grouped(code_b)}"}),
                    "mentions": [{"key": "@_user_1", "id": {"open_id": "ou_bot_self_b"}}],
                },
            },
        }
        asyncio.run(bot_b.handle_im_event(cfg_b, ev_b))
        disk_b_after_fail = bot_b.load_json(bot_b.CFG_PATH, {})["vip_customers"]["xr30-c202"]
        self.assertEqual(disk_b_after_fail["group_claim_state"], "active_bound")
        self.assertEqual(disk_b_after_fail["vip_chat_id"], "oc_grp_beta_001")
        self.assertEqual(disk_b_after_fail["group_menu_status"], "pending_retry")
        self.assertEqual(disk_b_after_fail["claim_receipt_status"], "pending_retry")

        # Recover Feishu & Auth, then run CLI `--retry-claim-sync xr30-c202` (fresh process = proves restart persistence too!)
        self.fake_srv.menu_fail = False
        self.fake_srv.callback_fail = False
        pr_retry = subprocess.run(
            [
                sys.executable, "-I", "-B", BOT_SCRIPT,
                "--retry-claim-sync", "xr30-c202",
                "--synthetic-loopback-api", self.fake_srv.base_url,
            ],
            capture_output=True,
            text=True,
            timeout=20,
            env={
                "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
                "LANG": "C.UTF-8",
                "LIVE_GUARDIAN_HOME": home_b,
                "LIVE_GUARDIAN_TENANTS_ROOT": self.tenants_root,
                "LIVE_GUARDIAN_TENANT_CREDS_DIR": creds_b,
                "LIVE_GUARDIAN_LEGACY_ROOT": self.legacy_root,
                "LIVE_GUARDIAN_CLAIM_REGISTRY_DB": self.claim_db,
                "LIVE_GUARDIAN_RECEIPT_SIGNING_KEY_FILE": self.fnos_priv_file,
                "LIVE_GUARDIAN_RECEIPT_KEY_ID": "fnos-receipt-key-1",
                "LIVE_GUARDIAN_DEPLOY_ENV": "stage2_test",
                "LIVE_GUARDIAN_RECEIVER_ID": "fnos-test-1",
                "LIVE_GUARDIAN_AUTH_CALLBACK_URL": f"{self.fake_srv.base_url}/api/admin/traffic/live-guardian/claim-receipt",
                "LIVE_GUARDIAN_FEISHU_API_BASE": self.fake_srv.base_url,
            },
        )
        self.assertEqual(pr_retry.returncode, 0, pr_retry.stdout + pr_retry.stderr)
        retry_doc = json.loads(pr_retry.stdout.strip())
        self.assertEqual(retry_doc["group_claim_state"], "active_bound")
        self.assertEqual(retry_doc["group_menu_status"], "synced")
        self.assertEqual(retry_doc["claim_receipt_status"], "synced")
        self.assertEqual(len(self.fake_srv.callbacks), 2)

        # Restart persistence: resolve_vip_by_chat from fresh disk load resolves BOTH A and B!
        cid_b_res, _ = bot_b.resolve_vip_by_chat(bot_b.load_json(bot_b.CFG_PATH, {}), "oc_grp_beta_001")
        self.assertEqual(cid_b_res, "xr30-c202")

    def test_03_two_tenants_normal_startup_concurrent_same_group_only_one_wins(self):
        """
        Regression counterexample (Required #1):
        Two tenants under the same tenants_root start normally WITHOUT manually setting
        LIVE_GUARDIAN_CLAIM_REGISTRY_DB or LIVE_GUARDIAN_TENANTS_ROOT. Both complete
        directory scan before either writes, then concurrently attempt to claim the exact
        same Feishu group. Only ONE tenant may succeed and only ONE binding may exist.
        """
        app_1, admin_1, code_1 = "cli_race_001", "ou_admin_race_1", "ABCD2EFGH3JKLM4NPQR5"
        app_2, admin_2, code_2 = "cli_race_002", "ou_admin_race_2", "WXYZ6ABCD7EFGH8JKLM9"
        for cid, acct_id, port, app_id, admin_id, code, ent_key, bot_name in (
            ("xr30-c301", 301, 28531, app_1, admin_1, code_1, "ent-race-1", "Bot-Race1"),
            ("xr30-c302", 302, 28532, app_2, admin_2, code_2, "ent-race-2", "Bot-Race2"),
        ):
            wire, _ = _build_signed_push(
                priv_pem=self.auth_priv, cid=cid, account_id=acct_id, port=port,
                device_id=f"xr30-dev-{acct_id}",
                device_commit=hashlib.sha256(f"xr30-dev-{acct_id}".encode("utf-8")).hexdigest(),
                app_id=app_id, admin_open_ids=(admin_id,), claim_code=code, revision=1,
                enterprise_tenant_key=ent_key, bot_name=bot_name,
            )
            rc, rec = self._receive_push(wire)
            self.assertEqual(rc, 0, rec)

        # Strip manual shared-DB and tenants-root overrides to simulate normal per-tenant startup!
        for k in ("LIVE_GUARDIAN_CLAIM_REGISTRY_DB", "LIVE_GUARDIAN_TENANTS_ROOT"):
            os.environ.pop(k, None)
        os.environ["LIVE_GUARDIAN_LEGACY_ROOT"] = self.legacy_root

        home_1 = os.path.join(self.tenants_root, "xr30-c301")
        home_2 = os.path.join(self.tenants_root, "xr30-c302")
        os.environ["LIVE_GUARDIAN_HOME"] = home_1
        bot_1 = _load_mod("feishu_ws_bot_race_1", BOT_SCRIPT)
        os.environ["LIVE_GUARDIAN_HOME"] = home_2
        bot_2 = _load_mod("feishu_ws_bot_race_2", BOT_SCRIPT)
        os.environ.pop("LIVE_GUARDIAN_HOME", None)

        # Both tenants MUST automatically resolve the exact same shared SQLite registry under tenants_root
        expected_shared_db = os.path.join(os.path.realpath(self.tenants_root), ".claim_registry", "group_claim_registry.sqlite3")
        self.assertEqual(bot_1._resolve_claim_registry_db_path(), expected_shared_db)
        self.assertEqual(bot_2._resolve_claim_registry_db_path(), expected_shared_db)

        # Force both tenants to finish _collect_external_bound_chat_shas() before either enters BEGIN IMMEDIATE
        scan_barrier = threading.Barrier(2)
        orig_scan_1 = bot_1._collect_external_bound_chat_shas
        orig_scan_2 = bot_2._collect_external_bound_chat_shas

        def _sync_scan_1(*a, **kw):
            res = orig_scan_1(*a, **kw)
            scan_barrier.wait(timeout=5)
            return res

        def _sync_scan_2(*a, **kw):
            res = orig_scan_2(*a, **kw)
            scan_barrier.wait(timeout=5)
            return res

        bot_1._collect_external_bound_chat_shas = _sync_scan_1
        bot_2._collect_external_bound_chat_shas = _sync_scan_2

        shared_chat_id = "oc_grp_concurrent_shared_001"
        results = {}

        def _worker(tag, mod, cid, admin_id, code):
            results[tag] = mod.attempt_transactional_group_claim(
                cid, shared_chat_id, admin_id, code,
            )

        t1 = threading.Thread(target=_worker, args=("c301", bot_1, "xr30-c301", admin_1, code_1))
        t2 = threading.Thread(target=_worker, args=("c302", bot_2, "xr30-c302", admin_2, code_2))
        t1.start()
        t2.start()
        t1.join(timeout=10)
        t2.join(timeout=10)

        winners = [k for k, v in results.items() if v.get("ok") is True]
        losers = [k for k, v in results.items() if v.get("ok") is not True]
        self.assertEqual(len(winners), 1, results)
        self.assertEqual(len(losers), 1, results)
        self.assertIn(
            results[losers[0]].get("status"),
            {"group_already_bound_to_other_tenant", "group_or_tenant_conflict"},
            results,
        )

        # Verify shared SQLite registry holds exactly ONE binding for shared_chat_id
        import sqlite3
        chat_sha = hashlib.sha256(shared_chat_id.encode("utf-8")).hexdigest()
        conn = sqlite3.connect(expected_shared_db)
        try:
            rows = conn.execute(
                "SELECT client_id FROM group_bindings WHERE chat_id_sha256 = ?",
                (chat_sha,),
            ).fetchall()
            self.assertEqual(len(rows), 1, rows)
            self.assertEqual(rows[0][0], f"xr30-{winners[0]}")
        finally:
            conn.close()

        # Verify on-disk configs: exactly one active_bound, one still awaiting_group_claim
        cfg_1 = bot_1.load_json(bot_1.CFG_PATH, {})["vip_customers"]["xr30-c301"]
        cfg_2 = bot_2.load_json(bot_2.CFG_PATH, {})["vip_customers"]["xr30-c302"]
        states = {"c301": cfg_1["group_claim_state"], "c302": cfg_2["group_claim_state"]}
        self.assertEqual(states[winners[0]], "active_bound")
        self.assertEqual(states[losers[0]], "awaiting_group_claim")
        loser_cfg = cfg_1 if losers[0] == "c301" else cfg_2
        self.assertEqual(loser_cfg.get("vip_chat_id") or "", "")


if __name__ == "__main__":
    unittest.main(verbosity=2)
