import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
LG_BIN = os.path.join(os.path.dirname(HERE), "bin")
if LG_BIN not in sys.path:
    sys.path.insert(0, LG_BIN)

import fsx_proto_speedtest_adapter as adapter  # noqa: E402
import nsp_residential_mgmt_jump_proxy as jump_proxy  # noqa: E402
import provision_relay_for_xr30 as prov_relay  # noqa: E402
import provision_us_residential_exit as prov_exit  # noqa: E402


class TestFleetExpansionOnboarding(unittest.TestCase):
    def test_nsp_fw_nftables_conf_populated_and_empty_relays(self):
        with self.assertRaises(ValueError):
            prov_exit.render_nsp_fw_nftables_conf([], ["198.51.100.10"])

        empty_relays = prov_exit.render_nsp_fw_nftables_conf(["203.0.113.1"], [])
        self.assertIn("policy drop;", empty_relays)
        self.assertIn("elements = { 203.0.113.1 }", empty_relays)
        # Empty set must NOT emit invalid `elements = { }`
        self.assertEqual(empty_relays.count("elements ="), 1)

        with_relays = prov_exit.render_nsp_fw_nftables_conf(
            ["203.0.113.1"], ["198.51.100.20", "198.51.100.10", "198.51.100.20"], ssh_port=2222
        )
        self.assertIn("elements = { 198.51.100.10, 198.51.100.20 }", with_relays)
        self.assertIn("ip saddr @mgmt_jumps tcp dport 2222 accept", with_relays)
        self.assertIn("ip saddr @relay_ips udp dport != 2222 accept", with_relays)

    def test_relay_ip_injection_into_nft_conf_is_idempotent(self):
        base = prov_exit.render_nsp_fw_nftables_conf(["203.0.113.1"], [])
        upd1, chg1 = prov_relay.inject_relay_ip_into_nft_conf(base, "198.51.100.55")
        self.assertTrue(chg1)
        self.assertIn("elements = { 198.51.100.55 }", upd1)

        upd2, chg2 = prov_relay.inject_relay_ip_into_nft_conf(upd1, "198.51.100.55")
        self.assertFalse(chg2)
        self.assertEqual(upd1, upd2)

        upd3, chg3 = prov_relay.inject_relay_ip_into_nft_conf(upd2, "198.51.100.66")
        self.assertTrue(chg3)
        self.assertIn("198.51.100.55, 198.51.100.66", upd3)

    def test_fnos_exit_stanza_passes_strict_ssh_config_validator(self):
        with tempfile.TemporaryDirectory() as raw_td:
            td = os.path.realpath(raw_td)
            os.chmod(td, 0o700)
            vip_root = os.path.join(td, "vip-workspaces")
            os.makedirs(vip_root, mode=0o700)
            id_file = os.path.join(td, "outer_ro_ed25519")
            with open(id_file, "w", encoding="utf-8") as f:
                f.write("PRIVATE-KEY-PLACEHOLDER\n")
            os.chmod(id_file, 0o600)

            cfg_file = os.path.join(td, "outer_ssh_config")
            jump_stanza = (
                "Host r11-hk-netlab\n"
                "  HostName 203.0.113.1\n"
                "  User root\n"
                "  Port 22\n"
                f"  IdentityFile {id_file}\n"
                "  IdentitiesOnly yes\n"
            )
            exit_stanza = prov_exit.render_fnos_exit_ssh_stanza(
                "us-host-3", "198.51.100.33", "root", 22, id_file, "r11-hk-netlab"
            )
            self.assertNotIn("ProxyCommand", exit_stanza)
            self.assertIn("ProxyJump r11-hk-netlab", exit_stanza)
            with open(cfg_file, "w", encoding="utf-8") as f:
                f.write(jump_stanza + exit_stanza)
            os.chmod(cfg_file, 0o600)

            parsed = adapter._parse_dedicated_ssh_config_strict(cfg_file, vip_root)
            self.assertIn("us-host-3", parsed)
            self.assertEqual(parsed["us-host-3"]["hostname"], "198.51.100.33")
            self.assertEqual(parsed["us-host-3"]["proxyjump"], ["r11-hk-netlab"])

    def test_dynamic_jump_proxy_hot_reloads_new_exit_without_restart(self):
        with tempfile.TemporaryDirectory() as raw_td:
            cdir = os.path.realpath(raw_td)
            os.chmod(cdir, 0o700)
            tok1 = "a" * 64
            with open(os.path.join(cdir, "exit_host_1_peer.token"), "w", encoding="utf-8") as f:
                f.write(tok1 + "\n")
            os.chmod(os.path.join(cdir, "exit_host_1_peer.token"), 0o600)

            inv = {
                "allowLocalLoopback": True,
                "approvedManagementJump": {
                    "jumpId": "r11-jump",
                    "label": "HK Jump",
                    "transportMode": "authorized_management_http_proxy",
                    "managementBaseUrl": "http://127.0.0.1:18459",
                    "verifiedEgressIp": "203.0.113.1",
                    "verifiedAt": "2026-12-19T00:00:00.000Z",
                    "jumpReachable": True,
                },
                "hosts": [
                    {
                        "hostId": 1,
                        "carrierExitId": 102,
                        "egressIp": "198.51.100.11",
                        "authoritativeRegion": "US",
                        "managementBaseUrl": "http://127.0.0.1:18459",
                        "managementApiTokenRef": "exit_host_1_peer.token",
                        "approvedSlots": prov_exit.build_approved_slots(201, 4),
                    }
                ],
            }
            s2 = {
                "fourEndRemoteTransport": {
                    "sshBin": "/usr/bin/ssh",
                    "jumpHosts": {
                        "r11-hk-netlab": {
                            "sshUser": "root",
                            "sshHost": "203.0.113.1",
                            "sshPort": 22,
                            "identityFilePath": "/tmp/id",
                            "knownHostsFilePath": "/tmp/kh",
                        }
                    },
                    "nodes": {},
                    "exitsByHostId": {},
                }
            }
            with open(os.path.join(cdir, "router_residential_inventory"), "w", encoding="utf-8") as f:
                json.dump(inv, f)
            with open(os.path.join(cdir, "stage2_oneclick_delivery"), "w", encoding="utf-8") as f:
                json.dump(s2, f)

            calls = []

            def fake_ssh_forward(ssh_spec, method, path, auth_header, body_text):
                calls.append((ssh_spec["sshHost"], ssh_spec["sshPort"], ssh_spec["jump"]["sshHost"], path, body_text))
                return 200, json.dumps({"success": True, "routedHost": ssh_spec["sshHost"]}).encode("utf-8")

            srv = jump_proxy.ThreadingHTTPServer(
                ("127.0.0.1", 0),
                jump_proxy.make_dynamic_jump_mux_handler(cdir, ssh_forwarder=fake_ssh_forward),
            )
            port = srv.server_address[1]
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                # Unknown token -> 401
                bad_req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/panel/api/router-peer",
                    data=b'{"action":"list_slots"}',
                    headers={"Authorization": "Bearer unknown", "Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(bad_req, timeout=5)
                self.assertEqual(ctx.exception.code, 401)

                # Hot-add brand-new US residential host 3 on disk WITHOUT restarting srv!
                tok3 = "c" * 64
                with open(os.path.join(cdir, "exit_host_3_peer.token"), "w", encoding="utf-8") as f:
                    f.write(tok3 + "\n")
                os.chmod(os.path.join(cdir, "exit_host_3_peer.token"), 0o600)
                inv["hosts"].append(
                    {
                        "hostId": 3,
                        "carrierExitId": 302,
                        "egressIp": "198.51.100.33",
                        "authoritativeRegion": "US",
                        "managementBaseUrl": "http://127.0.0.1:18459",
                        "managementApiTokenRef": "exit_host_3_peer.token",
                        "approvedSlots": prov_exit.build_approved_slots(203, 4),
                    }
                )
                s2["fourEndRemoteTransport"]["exitsByHostId"]["3"] = {
                    "sshAlias": "us-host-3",
                    "sshUser": "root",
                    "sshHost": "198.51.100.33",
                    "sshPort": 2202,
                    "identityFilePath": "/tmp/id",
                    "knownHostsFilePath": "/tmp/kh",
                    "requiredJumpAlias": "r11-hk-netlab",
                }
                with open(os.path.join(cdir, "router_residential_inventory"), "w", encoding="utf-8") as f:
                    json.dump(inv, f)
                with open(os.path.join(cdir, "stage2_oneclick_delivery"), "w", encoding="utf-8") as f:
                    json.dump(s2, f)

                good_req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/panel/api/router-peer",
                    data=b'{"action":"list_slots"}',
                    headers={"Authorization": f"Bearer {tok3}", "Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(good_req, timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                    doc = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(doc["routedHost"], "198.51.100.33")
                self.assertEqual(len(calls), 1)
                self.assertEqual(calls[0][:3], ("198.51.100.33", 2202, "203.0.113.1"))
            finally:
                srv.shutdown()
                srv.server_close()

    def test_resolve_local_ssh_pubkey_from_private_key_and_pub_file(self):
        import subprocess as sp

        with tempfile.TemporaryDirectory() as raw_td:
            td = os.path.realpath(raw_td)
            os.chmod(td, 0o700)
            priv = os.path.join(td, "test_ed25519")
            sp.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", priv, "-q"], check=True)
            pub_from_file = prov_exit._resolve_local_ssh_pubkey(priv)
            self.assertTrue(pub_from_file.startswith("ssh-ed25519 "))
            os.unlink(priv + ".pub")
            # Even when .pub is absent, ssh-keygen -y derives the exact same public key body!
            pub_from_priv = prov_relay._resolve_local_ssh_pubkey(priv)
            self.assertEqual(pub_from_priv.split()[:2], pub_from_file.split()[:2])

    def test_alert_relay_tailnet_tokenless_path_and_fnos_pool_cred_staging(self):
        import hashlib
        import subprocess as sp
        import stage4_bot2_alert_relay as alert_relay

        self.assertEqual(alert_relay._parse_alert_post_path("/alert"), (True, "", ""))
        self.assertEqual(alert_relay._parse_alert_post_path("/stage4-alert"), (True, "", ""))
        self.assertEqual(alert_relay._parse_alert_post_path("/alert/tok123"), (True, "", "tok123"))
        self.assertEqual(alert_relay._parse_alert_post_path("/alert/xr30-c2/tok123"), (True, "xr30-c2", "tok123"))

        with tempfile.TemporaryDirectory() as raw_td:
            td = os.path.realpath(raw_td)
            os.chmod(td, 0o700)
            for sub in ("tenants", "creds", "staging", "config", "routes"):
                p = os.path.join(td, sub)
                os.makedirs(p, mode=0o700)
                os.chmod(p, 0o700)
            for f in ("config/trust.json", "config/ledger.json", "routes/menu.json", "routes/disp.py"):
                fp = os.path.join(td, f)
                with open(fp, "w", encoding="utf-8") as fh:
                    fh.write("{}\n")
                os.chmod(fp, 0o600)

            app_id = "cli_test_web_bot_3"
            app_sha = hashlib.sha256(app_id.encode("utf-8")).hexdigest()
            base_args = [
                sys.executable,
                os.path.join(LG_BIN, "fnos_stage4_forced_cmd.py"),
                "--tenants-root", os.path.join(td, "tenants"),
                "--creds-root", os.path.join(td, "creds"),
                "--staging-dir", os.path.join(td, "staging"),
                "--trust-keys-file", os.path.join(td, "config/trust.json"),
                "--deploy-ledger-file", os.path.join(td, "config/ledger.json"),
                "--routes-file", os.path.join(td, "routes/menu.json"),
                "--dispatcher-script", os.path.join(td, "routes/disp.py"),
                "--worker-routes-file", os.path.join(td, "routes/worker.json"),
            ]
            w_routes_p = os.path.join(td, "routes/worker.json")
            with open(w_routes_p, "w", encoding="utf-8") as fh:
                json.dump({"routes": {"xr30-c9": {"allowed_xr30_ip": ""}, "xr30-fsx": {"allowed_xr30_ip": "100.64.0.1"}}}, fh)
            os.chmod(w_routes_p, 0o600)

            pr = sp.run(
                [*base_args, "--action", "stage-feishu-pool-cred"],
                input=json.dumps({
                    "schema_version": 1,
                    "kind": "xr30_fnos_stage_pool_cred_v1",
                    "app_id": app_id,
                    "app_secret": "sec_super_secret_999",
                    "app_id_sha256": app_sha,
                    "expected_bot_name": "VIP专线管家三号",
                    "verified_bot_open_id": "ou_verified_bot_three_001",
                }),
                text=True,
                capture_output=True,
                check=True,
            )
            out = json.loads(pr.stdout.strip())
            self.assertTrue(out["ok"])
            self.assertNotIn("sec_super_secret_999", pr.stdout)
            staged_p = os.path.join(td, "creds", "_pool", f"feishu_app_{app_sha[:16]}.secret.json")
            self.assertTrue(os.path.isfile(staged_p))
            self.assertEqual(os.stat(staged_p).st_mode & 0o777, 0o600)

            # Verify staged 7-key payload passes feishu_ws_bot.parse_and_validate_sample_keychain_payload!
            import feishu_ws_bot as ws_bot
            parsed_kc = ws_bot.parse_and_validate_sample_keychain_payload(
                open(staged_p, "rb").read(),
                app_sha,
                "VIP专线管家三号",
            )
            self.assertEqual(parsed_kc["verified_bot_open_id"], "ou_verified_bot_three_001")

            # Test dynamic offline->online tailscale_ip sync & tenant retirement preserving _pool and xr30-fsx
            c9_cfg_dir = os.path.join(td, "tenants", "xr30-c9", "config")
            os.makedirs(c9_cfg_dir, mode=0o700)
            os.chmod(os.path.join(td, "tenants", "xr30-c9"), 0o700)
            os.chmod(c9_cfg_dir, 0o700)
            c9_gcfg = os.path.join(c9_cfg_dir, "guardian_config.json")
            with open(c9_gcfg, "w", encoding="utf-8") as fh:
                json.dump({"feishu_app": {}, "vip_customers": {"xr30-c9": {"group_claim_state": "active_bound"}}}, fh)
            os.chmod(c9_gcfg, 0o600)

            pr_sync = sp.run(
                [*base_args, "--action", "sync-tenant-xr30-ip"],
                input=json.dumps({
                    "schema_version": 1,
                    "kind": "xr30_fnos_sync_tenant_xr30_ip_v1",
                    "client_id": "xr30-c9",
                    "tailscale_ip": "100.115.89.99",
                }),
                text=True,
                capture_output=True,
                check=True,
            )
            self.assertTrue(json.loads(pr_sync.stdout)["worker_route_updated"])
            self.assertEqual(json.load(open(w_routes_p))["routes"]["xr30-c9"]["allowed_xr30_ip"], "100.115.89.99")
            self.assertEqual(
                json.load(open(c9_gcfg))["feishu_app"]["delegated_speedtest_allowed_xr30_tailscale_ipv4"],
                "100.115.89.99",
            )

            pr_ret = sp.run(
                [*base_args, "--action", "retire-tenant"],
                input=json.dumps({
                    "schema_version": 1,
                    "kind": "xr30_fnos_retire_tenant_v1",
                    "client_id": "xr30-c9",
                }),
                text=True,
                capture_output=True,
                check=True,
            )
            self.assertTrue(json.loads(pr_ret.stdout)["ok"])
            self.assertNotIn("xr30-c9", json.load(open(w_routes_p))["routes"])
            self.assertIn("xr30-fsx", json.load(open(w_routes_p))["routes"])
            self.assertFalse(os.path.exists(os.path.join(td, "tenants", "xr30-c9")))
            self.assertTrue(os.path.isfile(staged_p))

            import nsp_ssh_bootstrap as ssh_boot
            self.assertEqual(ssh_boot.parse_jump_ssh_spec("root@203.0.113.10:22022"), ("root@203.0.113.10", 22022))
            self.assertEqual(ssh_boot.parse_jump_ssh_spec("root@203.0.113.10"), ("root@203.0.113.10", 22))


if __name__ == "__main__":
    unittest.main()
