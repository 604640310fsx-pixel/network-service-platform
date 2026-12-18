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


if __name__ == "__main__":
    unittest.main()
