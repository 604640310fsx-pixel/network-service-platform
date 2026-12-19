import asyncio
import hashlib
import importlib.util
import json
import os
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BOT_PATH = os.path.join(ROOT, "bin", "feishu_ws_bot.py")


def _load_bot():
    spec = importlib.util.spec_from_file_location("feishu_ws_bot_ext_test", BOT_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestExternalFeishuCustomerGroup(unittest.TestCase):
    def setUp(self):
        self.bot = _load_bot()
        self.app_id = "cli_extgroup12345678"
        self.app_sha = hashlib.sha256(self.app_id.encode("utf-8")).hexdigest()
        self.admin_oid = "ou_internal_engineer_admin01"
        self.admin_sha = hashlib.sha256(self.admin_oid.encode("utf-8")).hexdigest()
        self.customer_oid = "ou_external_vip_customer99"
        self.bot_oid = "ou_dedicated_vip_bot_01"
        self.chat_id = "oc_external_vip_group_001"
        self.chat_sha = hashlib.sha256(self.chat_id.encode("utf-8")).hexdigest()
        self.bot.RUNTIME_RAM_CREDS.update({
            "app_id": self.app_id,
            "app_secret": "sec_test_only",
            "verified_bot_open_id": self.bot_oid,
            "identity_verified": True,
            "require_identity_verified": True,
        })

    def _bound_cfg(self):
        vcfg = {
            "client_id": "xr30-c1",
            "enabled": True,
            "sample_guard_mode": True,
            "group_claim_state": "active_bound",
            "vip_chat_id": self.chat_id,
            "vip_chat_id_sha256": self.chat_sha,
            "authorized_app_id_sha256": self.app_sha,
            "authorized_admin_open_ids": [self.admin_oid],
            "authorized_speedtest_open_id_sha256s": [self.admin_sha],
            "allow_delegated_sample_speedtest": True,
            "allow_local_opencode_subscription": True,
            "allow_group_free_chat_without_mention": True,
            "allow_feishu_card_push": True,
            "allow_active_probes": False,
            "allow_remote_ssh": False,
            "allow_remote_writes": False,
            "allow_external_ai": False,
            "delegated_speedtest_device_id": "0331a94f-aec3-48ba-9a9c-c571797647fe",
            "order_scope": {
                "account_id": 1,
                "delivery_id": "152b76e2-0c60-41d1-a252-3e91084dd2f2",
                "generation": 1,
            },
        }
        cfg = {
            "sample_guard_mode": True,
            "feishu_app": {
                "app_id": self.app_id,
                "app_id_sha256": self.app_sha,
                "delegated_speedtest_worker_api_enabled": True,
            },
            "vip_customers": {"xr30-c1": vcfg},
        }
        return cfg, vcfg

    def test_external_customer_speedtest_allowed_in_bound_group_blocked_outside(self):
        cfg, vcfg = self._bound_cfg()
        # External customer in the bound external group is authorized
        ok_grp, reason_grp, meta_grp = self.bot._sample_delegated_speedtest_authorized(
            cfg,
            vcfg,
            "xr30-c1",
            operator_open_id=self.customer_oid,
            require_operator=True,
            bound_group_member_allowed=True,
        )
        self.assertTrue(ok_grp, reason_grp)
        self.assertIsNotNone(meta_grp)

        # Same external user outside bound group context (e.g. P2P floating menu) remains blocked
        ok_p2p, reason_p2p, _ = self.bot._sample_delegated_speedtest_authorized(
            cfg,
            vcfg,
            "xr30-c1",
            operator_open_id=self.customer_oid,
            require_operator=True,
            bound_group_member_allowed=False,
        )
        self.assertFalse(ok_p2p)
        self.assertEqual(reason_p2p, "delegated_speedtest_operator_not_authorized")

    def test_external_customer_human_escalation_mentions_internal_engineer(self):
        cfg, vcfg = self._bound_cfg()
        ok, why, targets = self.bot._resolve_bound_group_human_escalation_targets(
            cfg, vcfg, "xr30-c1", self.chat_id, self.customer_oid
        )
        self.assertTrue(ok, why)
        self.assertEqual(targets, [self.admin_oid])

    def test_external_customer_menu_free_chat_reply_accepted(self):
        cfg, vcfg = self._bound_cfg()
        now_ms = int(time.time() * 1000)
        self.bot._FSX_GREETING_SENT[self.chat_id] = now_ms - 1000
        accepted = self.bot._accept_fsx_menu_reply(
            cfg,
            "xr30-c1",
            vcfg,
            self.chat_id,
            self.customer_oid,
            {"create_time": str(now_ms)},
        )
        self.assertTrue(accepted)
        self.assertEqual(self.bot.AI_SESSION_OWNER.get(self.chat_id), self.customer_oid)

    def test_admin_claim_succeeds_in_customer_created_external_group(self):
        with tempfile.TemporaryDirectory() as td:
            tenants_root = os.path.join(td, "tenants")
            t_home = os.path.join(tenants_root, "xr30-c2")
            os.makedirs(os.path.join(t_home, "config"), mode=0o700)
            os.makedirs(os.path.join(t_home, "state"), mode=0o700)
            os.makedirs(os.path.join(t_home, "vip-workspaces", "xr30-c2"), mode=0o700)
            raw_code = "23456789ABCDEFGHJKMN"
            code_sha = hashlib.sha256(raw_code.encode("utf-8")).hexdigest()
            cfg_path = os.path.join(t_home, "config", "guardian_config.json")
            cfg_doc = {
                "sample_guard_mode": True,
                "feishu_app": {
                    "app_id_sha256": self.app_sha,
                },
                "vip_customers": {
                    "xr30-c2": {
                        "client_id": "xr30-c2",
                        "enabled": True,
                        "sample_guard_mode": True,
                        "enterprise_tenant_key": "tk_our_internal_org",
                        "authorized_app_id_sha256": self.app_sha,
                        "authorized_admin_open_ids": [self.admin_oid],
                        "group_claim_state": "awaiting_group_claim",
                        "emitter_armed": False,
                        "vip_chat_id": "",
                        "group_claim": {
                            "claim_code_sha256": code_sha,
                            "expires_at_epoch": int(time.time()) + 1800,
                            "max_attempts": 5,
                            "revision": 1,
                        },
                        "order_scope": {
                            "account_id": 2,
                            "delivery_id": "252b76e2-0c60-41d1-a252-3e91084dd2f2",
                            "generation": 1,
                        },
                    }
                },
            }
            with open(cfg_path, "w", encoding="utf-8") as f:
                json.dump(cfg_doc, f)
            os.chmod(cfg_path, 0o600)

            old_cfg_path = self.bot.CFG_PATH
            old_base_dir = self.bot.BASE_DIR
            old_state_dir = self.bot.STATE_DIR
            old_env_tr = os.environ.get("LIVE_GUARDIAN_TENANTS_ROOT")
            try:
                self.bot.CFG_PATH = cfg_path
                self.bot.BASE_DIR = t_home
                self.bot.STATE_DIR = os.path.join(t_home, "state")
                os.environ["LIVE_GUARDIAN_TENANTS_ROOT"] = tenants_root

                # 1) External customer trying to claim in external group -> ignored
                ext_ev = {
                    "header": {
                        "event_id": "ev_ext_1",
                        "event_type": "im.message.receive_v1",
                        "app_id": self.app_id,
                        "tenant_key": "tk_external_customer_org",
                    },
                    "event": {
                        "sender": {
                            "sender_type": "user",
                            "tenant_key": "tk_external_customer_org",
                            "sender_id": {"open_id": self.customer_oid},
                        },
                        "message": {
                            "message_id": "om_ext_1",
                            "chat_id": self.chat_id,
                            "chat_type": "group",
                            "message_type": "text",
                            "mentions": [{"key": "@_user_1", "id": {"open_id": self.bot_oid}}],
                            "content": json.dumps({"text": f"@_user_1 绑定订单 {raw_code}"}),
                        },
                    },
                }
                asyncio.run(self.bot.handle_im_event(cfg_doc, ext_ev))
                after_ext = json.load(open(cfg_path, encoding="utf-8"))
                self.assertEqual(
                    after_ext["vip_customers"]["xr30-c2"]["group_claim_state"],
                    "awaiting_group_claim",
                )

                # 2) Our authorized admin claiming inside customer-created external group
                #    (header.tenant_key = external host org, sender.tenant_key = our org) -> succeeds!
                adm_ev = {
                    "header": {
                        "event_id": "ev_adm_1",
                        "event_type": "im.message.receive_v1",
                        "app_id": self.app_id,
                        "tenant_key": "tk_external_customer_org",
                    },
                    "event": {
                        "sender": {
                            "sender_type": "user",
                            "tenant_key": "tk_our_internal_org",
                            "sender_id": {"open_id": self.admin_oid},
                        },
                        "message": {
                            "message_id": "om_adm_1",
                            "chat_id": self.chat_id,
                            "chat_type": "group",
                            "message_type": "text",
                            "mentions": [{"key": "@_user_1", "id": {"open_id": self.bot_oid}}],
                            "content": json.dumps({"text": f"@_user_1 绑定订单 {raw_code}"}),
                        },
                    },
                }
                asyncio.run(self.bot.handle_im_event(cfg_doc, adm_ev))
                after_adm = json.load(open(cfg_path, encoding="utf-8"))
                v2 = after_adm["vip_customers"]["xr30-c2"]
                self.assertEqual(v2["group_claim_state"], "active_bound")
                self.assertTrue(v2["emitter_armed"])
                self.assertEqual(v2["vip_chat_id_sha256"], self.chat_sha)
            finally:
                self.bot.CFG_PATH = old_cfg_path
                self.bot.BASE_DIR = old_base_dir
                self.bot.STATE_DIR = old_state_dir
                if old_env_tr is None:
                    os.environ.pop("LIVE_GUARDIAN_TENANTS_ROOT", None)
                else:
                    os.environ["LIVE_GUARDIAN_TENANTS_ROOT"] = old_env_tr

    def test_live_passive_collector_and_emitter_preserve_metrics_and_quota(self):
        cg_spec = importlib.util.spec_from_file_location(
            "cg_live_passive_test", os.path.join(ROOT, "bin", "collector_and_guard.py")
        )
        cg = importlib.util.module_from_spec(cg_spec)
        cg_spec.loader.exec_module(cg)

        with tempfile.TemporaryDirectory() as td:
            arch_root = os.path.join(td, "archive")
            vip_root = os.path.join(td, "vip-workspaces")
            ws_dir = os.path.join(vip_root, "xr30-c1")
            os.makedirs(arch_root, mode=0o700)
            os.makedirs(ws_dir, mode=0o700)
            cfg_path = os.path.join(td, "guardian_config.json")
            today_dt = cg.now_cst()
            today_dash = today_dt.strftime("%Y-%m-%d")
            today_ymd = today_dt.strftime("%Y%m%d")

            vcfg = {
                "client_id": "xr30-c1",
                "enabled": True,
                "sample_guard_mode": True,
                "allow_sample_passive_collector": True,
                "allow_sample_archive_card_emitter": True,
                "allow_feishu_card_push": True,
                "group_claim_state": "active_bound",
                "vip_chat_id": self.chat_id,
                "vip_chat_id_sha256": self.chat_sha,
                "quota_total_gb": 500.0,
                "router": {"live_wifi_ssid": "TK-Live-5G"},
                "exits": [{"label": "主美国家宽A"}, {"label": "备美国家宽B"}],
                "order_scope": {
                    "account_id": 1,
                    "delivery_id": "152b76e2-0c60-41d1-a252-3e91084dd2f2",
                    "generation": 1,
                },
            }
            cfg_doc = {
                "sample_guard_mode": True,
                "feishu_app": {"app_id": self.app_id, "app_secret": "sec_test", "app_id_sha256": self.app_sha},
                "vip_customers": {"xr30-c1": vcfg},
            }
            with open(cfg_path, "w", encoding="utf-8") as f:
                json.dump(cfg_doc, f)
            os.chmod(cfg_path, 0o600)

            # Seed prior verified delegated speedtest on disk
            st_path = os.path.join(ws_dir, "sanitized_status.json")
            with open(st_path, "w", encoding="utf-8") as f:
                json.dump({
                    "client_id": "xr30-c1",
                    "sample_guard_mode": True,
                    "measured_up_mbps": 20.1,
                    "measured_down_mbps": 42.6,
                    "last_delegated_speedtest": {
                        "client_id": "xr30-c1",
                        "up_mbps": 20.1,
                        "dn_mbps": 42.6,
                        "wg_rtt_ms": 179.0,
                        "us_to_tiktok_rtt_ms": 5.5,
                        "e2e_roundtrip_ms": 185,
                        "packet_loss_pct": "0.00%",
                        "hard_cap_up_kbps": 21000,
                    },
                }, f)
            os.chmod(st_path, 0o600)

            # Build 4-minute synthetic 5-source passive logs (240s active TikTok push -> real session!)
            r_lines, e1_lines = [], []
            for idx in range(25):
                sec = 3600 + idx * 10
                hms = f"{sec // 3600:02d}:{(sec % 3600) // 60:02d}:{sec % 60:02d}"
                r_lines.append(f"{hms} live R1 wg0 3200 120 3450 180 0 90 0 0 -42 866M 0 0")
                e1_lines.append(f"{hms} live 20 3200 15 110 3150 100 - - - - - - - 140 12 0 0 -")
            p_r = os.path.join(td, "router.log")
            p_e1 = os.path.join(td, "e1.log")
            p_r1 = os.path.join(td, "r1.json")
            p_r2 = os.path.join(td, "r2.json")
            open(p_r, "w", encoding="utf-8").write("\n".join(r_lines) + "\n")
            open(p_e1, "w", encoding="utf-8").write("\n".join(e1_lines) + "\n")
            GIB = 1073741824
            for rp, role, raw_b in ((p_r1, "R1", int(0.4 * GIB)), (p_r2, "R2", int(0.6 * GIB))):
                open(rp, "w", encoding="utf-8").write(json.dumps({
                    "relay_role": role,
                    "sampled_utc_epoch": int(time.time()),
                    "roles": [
                        {"lane_role": "live_primary", "up_bytes": raw_b, "down_bytes": 0, "enabled": True},
                        {"lane_role": "live_backup", "up_bytes": 0, "down_bytes": 0, "enabled": True},
                        {"lane_role": "daily_app", "up_bytes": 0, "down_bytes": 0, "enabled": True},
                    ],
                }))

            rec = cg.ingest_trusted_tenant_five_sources(
                client_id="xr30-c1",
                date_str=today_dash,
                router_rec_path=p_r,
                e1_log_path=p_e1,
                r1_json_path=p_r1,
                r2_json_path=p_r2,
                update_workspace_status=True,
                cfg_path=cfg_path,
                archive_root=arch_root,
                vip_root=vip_root,
                live_passive_tick=True,
            )
            self.assertEqual(rec["status"], "ok")
            st1 = json.load(open(st_path, encoding="utf-8"))
            self.assertFalse(st1["is_historical_snapshot"])
            self.assertEqual(st1["wifi"]["signal_dbm"], -42)
            self.assertEqual(st1["measured_up_mbps"], 20.1)
            self.assertEqual(st1["us_to_tiktok_rtt_ms"], 5.5)
            self.assertEqual(st1["e2e_roundtrip_ms"], 185)
            self.assertEqual(st1["packet_loss_pct"], "0.00%")
            self.assertEqual(st1["network_health"], "SLA 达标")
            self.assertTrue(st1["quota"]["billing_available"])
            self.assertAlmostEqual(st1["quota"]["used_gb"], 2.0, places=2)
            self.assertAlmostEqual(st1["quota"]["remaining_gb"], 498.0, places=2)

            # Also verify process_vip_customer (emitter tick) preserves speedtest metrics & quota
            old_vip = cg.VIP_ROOT
            old_arch = cg.ARCHIVE_ROOT
            try:
                cg.VIP_ROOT = vip_root
                cg.ARCHIVE_ROOT = arch_root
                verified = cg.load_trusted_tenant_blackbox_archive(vcfg, today_ymd, archive_root=arch_root)
                cg.process_vip_customer(
                    cfg_doc,
                    vcfg,
                    {},
                    {},
                    dry_run=True,
                    prefetched_router={"ok": True, "rec": verified["router"]["rows"], "events": [], "daily_tk_flows": []},
                    prefetched_exits=[{"ok": True, "rows": verified["exits_by_role"]["E1"]["rows"], "meta": {"label": "主美国家宽A"}}],
                    is_historical_snapshot=False,
                    observed_date_dash=today_dash,
                    prefetched_quota_view=cg._build_passive_relay_quota_view(vcfg, verified),
                )
                st2 = json.load(open(st_path, encoding="utf-8"))
                self.assertEqual(st2["measured_up_mbps"], 20.1)
                self.assertEqual(st2["e2e_roundtrip_ms"], 185)
                self.assertEqual(st2["packet_loss_pct"], "0.00%")
                self.assertAlmostEqual(st2["quota"]["used_gb"], 2.0, places=2)

                sessions = cg.extract_sessions_from_trusted_archive(vcfg, today_ymd, archive_root=arch_root)
                self.assertEqual(len(sessions), 1)
                self.assertIsNotNone(sessions[0]["session_used_gb"])
                self.assertGreater(sessions[0]["session_used_gb"], 0.0)
                self.assertEqual(sessions[0]["packet_loss_pct"], "0.00%")
            finally:
                cg.VIP_ROOT = old_vip
                cg.ARCHIVE_ROOT = old_arch

    def test_multitenant_alert_relay_routes_by_path_and_peer_ip(self):
        ar_spec = importlib.util.spec_from_file_location(
            "alert_relay_mt_test", os.path.join(ROOT, "bin", "stage4_bot2_alert_relay.py")
        )
        ar = importlib.util.module_from_spec(ar_spec)
        ar_spec.loader.exec_module(ar)

        with tempfile.TemporaryDirectory() as td:
            tenants_root = os.path.join(td, "tenants")
            creds_root = os.path.join(td, "creds")
            os.makedirs(tenants_root, mode=0o700)
            os.makedirs(creds_root, mode=0o700)

            for cid, chat_id, app_id in (
                ("xr30-c1", "oc_group_c1_ext", "cli_app_c1"),
                ("xr30-c2", "oc_group_c2_ext", "cli_app_c2"),
            ):
                c_sha = hashlib.sha256(chat_id.encode("utf-8")).hexdigest()
                a_sha = hashlib.sha256(app_id.encode("utf-8")).hexdigest()
                t_cfg_dir = os.path.join(tenants_root, cid, "config")
                os.makedirs(t_cfg_dir, mode=0o700)
                gcfg_p = os.path.join(t_cfg_dir, "guardian_config.json")
                with open(gcfg_p, "w", encoding="utf-8") as f:
                    json.dump({
                        "feishu_app": {"app_id_sha256": a_sha},
                        "vip_customers": {
                            cid: {
                                "client_id": cid,
                                "enabled": True,
                                "group_claim_state": "active_bound",
                                "vip_chat_id": chat_id,
                                "vip_chat_id_sha256": c_sha,
                                "authorized_app_id_sha256": a_sha,
                            }
                        },
                    }, f)
                os.chmod(gcfg_p, 0o600)
                c_dir = os.path.join(creds_root, cid)
                os.makedirs(c_dir, mode=0o700)
                sec_p = os.path.join(c_dir, f"feishu_app_{a_sha[:16]}.secret.json")
                with open(sec_p, "w", encoding="utf-8") as f:
                    json.dump({"kind": "xr30_feishu_sample_creds_v1", "app_id": app_id, "app_secret": f"sec_{cid}"}, f)
                os.chmod(sec_p, 0o600)

            routes_p = os.path.join(td, "worker_gateway_routes.json")
            with open(routes_p, "w", encoding="utf-8") as f:
                json.dump({
                    "routes": {
                        "xr30-c1": {"client_id": "xr30-c1", "enabled": True, "allowed_xr30_ip": "100.115.89.17"},
                        "xr30-c2": {"client_id": "xr30-c2", "enabled": True, "allowed_xr30_ip": "100.115.89.22"},
                    }
                }, f)
            os.chmod(routes_p, 0o600)

            cid_to_ip, ip_to_cids = ar._load_worker_route_ip_maps(routes_p)
            self.assertEqual(cid_to_ip["xr30-c1"], "100.115.89.17")
            self.assertEqual(cid_to_ip["xr30-c2"], "100.115.89.22")

            # Legacy path (no cid in URL) resolves cleanly via caller Tailscale IP even with 2 tenants installed!
            ok1, why1, t1 = ar._resolve_claimed_stage4_target(
                tenants_root, creds_root, requested_cid="", peer_ip="100.115.89.17", ip_to_cids=ip_to_cids
            )
            self.assertTrue(ok1, why1)
            self.assertEqual(t1["client_id"], "xr30-c1")
            self.assertEqual(t1["chat_id"], "oc_group_c1_ext")

            ok2, why2, t2 = ar._resolve_claimed_stage4_target(
                tenants_root, creds_root, requested_cid="", peer_ip="100.115.89.22", ip_to_cids=ip_to_cids
            )
            self.assertTrue(ok2, why2)
            self.assertEqual(t2["client_id"], "xr30-c2")
            self.assertEqual(t2["chat_id"], "oc_group_c2_ext")

            # Per-tenant path `/alert/xr30-c2/<tok>` also resolves directly
            ok_p, req_cid, tok = ar._parse_alert_post_path("/alert/xr30-c2/tok_abcdefghijklmnopqrstuvwxyz123456")
            self.assertTrue(ok_p)
            self.assertEqual(req_cid, "xr30-c2")
            ok3, why3, t3 = ar._resolve_claimed_stage4_target(
                tenants_root, creds_root, requested_cid=req_cid, peer_ip="100.115.89.22", ip_to_cids=ip_to_cids
            )
            self.assertTrue(ok3, why3)
            self.assertEqual(t3["client_id"], "xr30-c2")

            # Verify internal_ops_webhook.url discovery & unclaimed-tenant ops resolution (Original parity: ops-only, never spams customer group)
            unclaimed_dir = os.path.join(tenants_root, "xr30-c3", "config")
            os.makedirs(unclaimed_dir, mode=0o700)
            unclaimed_cfg = os.path.join(unclaimed_dir, "guardian_config.json")
            with open(unclaimed_cfg, "w", encoding="utf-8") as f:
                json.dump({"vip_customers": {"xr30-c3": {"client_id": "xr30-c3", "enabled": True, "group_claim_state": "awaiting_group_claim"}}}, f)
            os.chmod(unclaimed_cfg, 0o600)
            ip_to_cids["100.115.89.33"] = ["xr30-c3"]
            ok_ops, why_ops, ops_cid = ar._resolve_ops_alert_tenant_id(
                tenants_root, requested_cid="", peer_ip="100.115.89.33", ip_to_cids=ip_to_cids
            )
            self.assertTrue(ok_ops, why_ops)
            self.assertEqual(ops_cid, "xr30-c3")

            ops_hook_p = os.path.join(creds_root, "internal_ops_webhook.url")
            with open(ops_hook_p, "w", encoding="utf-8") as f:
                f.write("https://open.feishu.cn/open-apis/bot/v2/hook/00000000-1111-2222-3333-444444444444\n")
            os.chmod(ops_hook_p, 0o600)
            self.assertTrue(ar._read_ops_webhook_url("", creds_root).startswith("https://open.feishu.cn/open-apis/bot/v2/hook/"))


if __name__ == "__main__":
    unittest.main()
