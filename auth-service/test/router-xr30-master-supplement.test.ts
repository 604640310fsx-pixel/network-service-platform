import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  computeCloneDeltaDigest,
  ROUTER_CLONE_DELTA_KIND,
  ROUTER_CLONE_DELTA_SCHEMA_VERSION,
  type RouterCloneDeltaOverlay,
} from "../src/traffic/router-device-install.js";
import {
  composeXr30RuntimeConfigMaster,
  materializeXr30StagedOrderConfigs,
  XR30_ALLOWED_STAGED_RELATIVE_PATHS,
  XR30_OPKG_MANIFEST_KIND,
  XR30_STAGE_MANIFEST_PATH,
  type Xr30ComposedRuntimeMaster,
  type Xr30OpkgSoftwareBaseManifest,
  type Xr30PerOrderTemplateBindings,
} from "../src/traffic/router-runtime-master.js";
import { generateWireGuardKeyPair } from "../src/traffic/router-wg-key-pairing.js";
import { XR30_ORIGINAL_SUPPLEMENT_REFERENCE_BODIES } from "../src/traffic/router-xr30-master-supplement-bodies.js";
import {
  composeXr30MasterSupplement,
  evaluateXr30MasterSupplementPlan,
  parsePasswall2CrLfList,
  readXr30MasterSupplementReadback,
  rollbackXr30MasterSupplementStage,
  stageXr30MasterSupplement,
  XR30_MASTER_SUPPLEMENT_MANIFEST_PATH,
  XR30_PASSWALL2_PRIVATE_DIRECT_CIDRS,
  XR30_VERIFIED_IDLE_TARGET_SNAPSHOT,
  type Xr30TypedDailyLineFromPeersPublic,
  type Xr30TypedWgRoleFromPeersPublic,
} from "../src/traffic/router-xr30-master-supplement.js";
import { TrafficControlDomainError } from "../src/traffic/traffic-service.js";

const sha256 = (value: string) => createHash("sha256").update(value).digest("hex");

function makeSyntheticBaseMaster(): Xr30ComposedRuntimeMaster {
  const manifest: Xr30OpkgSoftwareBaseManifest = {
    kind: XR30_OPKG_MANIFEST_KIND,
    manifestId: "xr30-opkg-base-20261216",
    board: "cmcc,xr30-emmc",
    target: "mediatek/filogic",
    arch: "aarch64",
    kernelVersion: "6.12.108",
    distro: "Kwrt 09.23.2026",
    sourceHasPreconfiguredCustomerServices: false,
    provenance: {
      reviewedBy: "manager-synthetic-unit",
      reviewRef: "opkg-review/xr30-20261216",
      reviewedAt: "2026-12-16T00:10:00.000Z",
      opkgOriginVerified: true,
      transportShaOnly: false,
    },
    artifacts: [
      { name: "xray", opkgPackage: "xray-core", installedPath: "/usr/bin/xray", sha256: sha256("syn-xray"), sizeBytes: 18_500_000 },
      { name: "wg", opkgPackage: "wireguard-tools", installedPath: "/usr/bin/wg", sha256: sha256("syn-wg"), sizeBytes: 120_000 },
      { name: "tc", opkgPackage: "tc-full", opkgVersion: "6.18.0-r2", installedPath: "/usr/libexec/tc-full", sha256: sha256("syn-tc"), sizeBytes: 420_000 },
      { name: "sch_cake.ko", opkgPackage: "kmod-sched-cake", installedPath: "/lib/modules/6.12.108/sch_cake.ko", sha256: sha256("syn-cake"), sizeBytes: 88_000 },
      { name: "wireguard.ko", opkgPackage: "kmod-wireguard", installedPath: "/lib/modules/6.12.108/wireguard.ko", sha256: sha256("syn-wg-ko"), sizeBytes: 240_000 },
    ],
    syntheticTestOnly: true,
  };
  return composeXr30RuntimeConfigMaster(manifest);
}

function makeSyntheticOrderOverlay(master: Xr30ComposedRuntimeMaster, nowIso: string): RouterCloneDeltaOverlay {
  const e1Pub = generateWireGuardKeyPair().publicKey;
  const e2Pub = generateWireGuardKeyPair().publicKey;
  const dev1 = generateWireGuardKeyPair().publicKey;
  const dev2 = generateWireGuardKeyPair().publicKey;
  const dev3 = generateWireGuardKeyPair().publicKey;
  const body: Omit<RouterCloneDeltaOverlay, "overlaySha256"> = {
    kind: ROUTER_CLONE_DELTA_KIND,
    schemaVersion: ROUTER_CLONE_DELTA_SCHEMA_VERSION,
    model: "XR30",
    master: {
      kind: master.cloneMasterRef.kind,
      masterId: master.cloneMasterRef.masterId,
      sha256: master.masterSha256,
      openwrtVersion: master.cloneMasterRef.openwrtVersion,
      provenanceRef: master.cloneMasterRef.provenanceRef,
    },
    scope: {
      accountId: 99,
      deliveryId: randomUUID(),
      deviceId: randomUUID(),
      generation: 3,
      configurationVersion: sha256("cfg-supp-test"),
      fixedGroupId: "grp-syn-supp",
      hardwareCredentialSha256: sha256("hw-cred-supp"),
      pairedKeyProofDigest: sha256("pop-digest-supp"),
    },
    devicePrivateKeysIncluded: false,
    freshDeviceIdentityOnDevice: true,
    rawCustomerPayloadCopied: false,
    independentSixRequiredForPromotion: true,
    lines: [
      { purpose: "live", path: "R1E1", bindingId: 1, relayId: 1, exitId: 11, clientUuid: randomUUID(), relayHost: "192.0.2.121", relayPort: 443, carrierHost: "198.51.100.11", carrierPort: 51820 },
      { purpose: "live", path: "R2E1", bindingId: 2, relayId: 2, exitId: 11, clientUuid: randomUUID(), relayHost: "192.0.2.122", relayPort: 443, carrierHost: "198.51.100.11", carrierPort: 51820 },
      { purpose: "live", path: "R1E2", bindingId: 3, relayId: 1, exitId: 12, clientUuid: randomUUID(), relayHost: "192.0.2.121", relayPort: 443, carrierHost: "203.0.113.22", carrierPort: 51820 },
      { purpose: "live", path: "R2E2", bindingId: 4, relayId: 2, exitId: 12, clientUuid: randomUUID(), relayHost: "192.0.2.122", relayPort: 443, carrierHost: "203.0.113.22", carrierPort: 51820 },
      { purpose: "daily", path: "R1E1", bindingId: 5, relayId: 1, exitId: 10, clientUuid: randomUUID(), relayHost: "192.0.2.121", relayPort: 443 },
      { purpose: "daily", path: "R2E1", bindingId: 6, relayId: 2, exitId: 10, clientUuid: randomUUID(), relayHost: "192.0.2.122", relayPort: 443 },
    ],
    wireguardRoles: [
      { role: "e1_business", cidr: "10.199.11.0/30", serverAddress: "10.199.11.1", clientAddress: "10.199.11.2", devicePublicKey: dev1, exitServerPublicKey: e1Pub },
      { role: "e1_probe", cidr: "10.199.11.4/30", serverAddress: "10.199.11.5", clientAddress: "10.199.11.6", devicePublicKey: dev2, exitServerPublicKey: e1Pub },
      { role: "e2_business", cidr: "10.199.22.0/30", serverAddress: "10.199.22.1", clientAddress: "10.199.22.2", devicePublicKey: dev3, exitServerPublicKey: e2Pub },
    ],
    preparedAt: nowIso,
  };
  return Object.freeze({ ...body, overlaySha256: computeCloneDeltaDigest(body) });
}

const VALID_ORDER_BINDINGS: Xr30PerOrderTemplateBindings = {
  r1Reality: { serverName: "r1-cover.demo.invalid", realityPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", shortId: "0123456789abcdef" },
  r2Reality: { serverName: "r2-cover.demo.invalid", realityPublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", shortId: "fedcba9876543210" },
  wanInterface: "eth1",
  liveClientCidr: "192.168.50.0/24",
  e1HealthProbeHost: "10.199.11.1",
  e1BackupProbeHost: "10.199.11.5",
  e2HealthProbeHost: "10.199.22.1",
};

test("All 8 sanitized original §5.6/5.7/5.9/5.10 reference bodies (including local-only live-rec-report) match their reviewed SHA256 hashes verbatim and target baseline reflects 1.106.4-r2 without ROM bytes", () => {
  assert.equal(XR30_ORIGINAL_SUPPLEMENT_REFERENCE_BODIES.length, 8);
  for (const ref of XR30_ORIGINAL_SUPPLEMENT_REFERENCE_BODIES) {
    assert.equal(
      sha256(ref.body),
      ref.referenceSha256,
      `Exact sanitized body SHA mismatch for ${ref.referenceFilename}`,
    );
  }
  assert.equal(XR30_VERIFIED_IDLE_TARGET_SNAPSHOT.board, "cmcc,xr30-emmc");
  assert.equal(XR30_VERIFIED_IDLE_TARGET_SNAPSHOT.installedVerified.wireless5GhzRadio, "radio1");
  assert.equal(XR30_VERIFIED_IDLE_TARGET_SNAPSHOT.installedVerified.kernelTuning.bbrAlreadyEnabled, true);
  assert.equal(XR30_VERIFIED_IDLE_TARGET_SNAPSHOT.installedVerified.kernelTuning.logSizeAlready128, true);
  assert.equal(XR30_VERIFIED_IDLE_TARGET_SNAPSHOT.remotePackageAcquisitionFacts.tailscaleApprovedTargetVersion, "1.106.4-r2");
  assert.equal(XR30_VERIFIED_IDLE_TARGET_SNAPSHOT.remotePackageAcquisitionFacts.oldRomBytesUnused, true);
  assert.equal(XR30_VERIFIED_IDLE_TARGET_SNAPSHOT.remotePackageAcquisitionFacts.existingLuciNginxPermitted, true);
});

test("Section 5.1 WG peers/priorities/blackhole, 5.2 dual SSID separate networks & anti-leak firewall, and 5.8 PassWall2 daily path priority (no schedule) compose cleanly from verified 7-file peers-public.json without altering 7-file order bundle", () => {
  const now = new Date("2026-12-16T01:22:00.000Z");
  const master = makeSyntheticBaseMaster();
  const orderOverlay = makeSyntheticOrderOverlay(master, now.toISOString());
  const orderMat = materializeXr30StagedOrderConfigs(master, orderOverlay, VALID_ORDER_BINDINGS, now);
  assert.equal(orderMat.files.length, 7);
  assert.deepEqual(
    orderMat.files.map((f) => f.relativePath).sort(),
    [...XR30_ALLOWED_STAGED_RELATIVE_PATHS].sort(),
  );

  // Feed the exact verified 7-file wireguard/peers-public.json roles & dailyLines directly into 5.1 and 5.8!
  const peersPublic = JSON.parse(
    orderMat.files.find((f) => f.relativePath === "wireguard/peers-public.json")!.content,
  ) as {
    readonly roles: readonly Xr30TypedWgRoleFromPeersPublic[];
    readonly dailyLines: readonly Xr30TypedDailyLineFromPeersPublic[];
  };
  assert.equal(peersPublic.roles.length, 3);
  assert.equal(peersPublic.dailyLines.length, 2);

  // Missing daily Reality params keeps 5.8 pending without emitting fake PassWall2 config!
  const pending58Plan = evaluateXr30MasterSupplementPlan(master, {
    section58Passwall2Daily: {
      enabled: true,
      dailyLines: peersPublic.dailyLines,
      liveSubnetCidr: "192.168.50.0/24",
    },
  });
  const pending58Sec = pending58Plan.sections.find((s) => s.section === "5.8")!;
  assert.equal(pending58Sec.status, "pending_inputs");
  assert.deepEqual(pending58Sec.stagedRelativePaths, []);
  assert.ok(pending58Sec.missingInputs.includes("r2_daily_reality_params"));
  assert.ok(pending58Sec.missingInputs.includes("r1_daily_reality_params"));

  // Compose complete opt-in 5.1 + 5.2 + 5.6 + 5.7 + 5.8 + 5.9 + 5.10 supplement (synthetic test inputs only; zero real user values).
  const full = composeXr30MasterSupplement(
    master,
    {
      section51Wireguard: {
        enabled: true,
        roles: peersPublic.roles,
        liveSubnetCidr: "192.168.50.0/24",
        liveDnsVip: "10.199.11.53",
      },
      section52LiveWlan: {
        enabled: true,
        freshNewDeviceScope: true,
        radioDevice: "radio1",
        uplinkPinnedByManager: true,
        liveSubnetCidr: "192.168.50.0/24",
        liveGatewayIp: "192.168.50.1",
        liveDnsVip: "10.199.11.53",
        liveSsidRef: "NSP-LIVE-5G",
        dailySsidRef: "NSP-DAILY-5G",
      },
      section56Cake: { wanUpMbit: "21mbit", ntpPrimaryHost: "ntp.ntsc.ac.cn" },
      section57Alert: {
        enabled: true,
        clientTag: "demo-xr30",
        wanInterface: "eth1",
        r1Ip: "192.0.2.121",
        r2Ip: "192.0.2.122",
        fallbackGatewayIp: "192.0.2.1",
        cnProbeIp: "223.5.5.5",
        e1ProbeIp: "10.199.11.1",
        e2ProbeIp: "10.199.22.1",
      },
      section58Passwall2Daily: {
        enabled: true,
        dailyLines: peersPublic.dailyLines,
        r1Reality: VALID_ORDER_BINDINGS.r1Reality,
        r2Reality: VALID_ORDER_BINDINGS.r2Reality,
        liveSubnetCidr: "192.168.50.0/24",
        approvedProbeUrl: "https://www.gstatic.com/generate_204",
        usesUserPrivateValues: false,
      },
      section510Observability: {
        enabled: true,
        wanInterface: "eth1",
        r1Ip: "192.0.2.121",
        r2Ip: "192.0.2.122",
        e1Ip: "198.51.100.11",
        e2Ip: "203.0.113.22",
        liveSubnetPrefix: "192.168.50.",
        fallbackGatewayIp: "192.0.2.1",
        cnProbeIp: "223.5.5.5",
        e1ProbeIp: "10.199.11.1",
        e1BackupProbeIp: "10.199.11.5",
        e2ProbeIp: "10.199.22.1",
      },
    },
    now,
  );

  // 1) Verify §5.1 exact WG interfaces, MTU 1256, listen/peer ports, keepalives, /32-only wg_probe, priorities 90/91/95/100, blackhole 9999 & per-render nsp_owner_scope preflight!
  const wgScript = full.files.find((f) => f.relativePath === "master-supplement/5.1-wireguard/reconcile-wg-interfaces.sh")!;
  assert.ok(wgScript.content.includes("assert_owned_or_absent"));
  assert.ok(wgScript.content.includes("preflight_all_owned_or_absent"));
  assert.ok(wgScript.content.includes("refusing_nonowned_or_scope_mismatch_uci_section"));
  assert.ok(wgScript.content.includes("network.wg0.nsp_owner_scope='nsp51-"));
  const rollbackPreflightIdx51 = wgScript.content.indexOf("preflight_all_owned_or_absent $OWNED_SECTIONS", wgScript.content.indexOf("stop|rollback)"));
  const rollbackDeleteIdx51 = wgScript.content.indexOf('delete_owned_only "$sec"', wgScript.content.indexOf("stop|rollback)"));
  assert.ok(rollbackPreflightIdx51 > 0 && rollbackPreflightIdx51 < rollbackDeleteIdx51);
  // wg0: MTU 1256, ip4table 101, listen 51820, peer 127.0.0.1:51821, keepalive 15, default in table 101
  assert.ok(wgScript.content.includes("network.wg0.mtu='1256'"));
  assert.ok(wgScript.content.includes("network.wg0.ip4table='101'"));
  assert.ok(wgScript.content.includes("network.wg0.listen_port='51820'"));
  assert.ok(wgScript.content.includes("network.wg0.addresses='10.199.11.2/30'"));
  assert.ok(wgScript.content.includes("network.nsp_peer_wg0.endpoint_host='127.0.0.1'"));
  assert.ok(wgScript.content.includes("network.nsp_peer_wg0.endpoint_port='51821'"));
  assert.ok(wgScript.content.includes("network.nsp_peer_wg0.persistent_keepalive='15'"));
  assert.ok(wgScript.content.includes("network.nsp_peer_wg0.allowed_ips='0.0.0.0/0'"));
  // wg_probe: MTU 1256, NO ip4table/NO default, listen 51829, peer 127.0.0.1:51822, keepalive 20, /32 only
  assert.ok(wgScript.content.includes("network.wg_probe.mtu='1256'"));
  assert.equal(wgScript.content.includes("network.wg_probe.ip4table"), false);
  assert.ok(wgScript.content.includes("network.wg_probe.listen_port='51829'"));
  assert.ok(wgScript.content.includes("network.wg_probe.addresses='10.199.11.6/30'"));
  assert.ok(wgScript.content.includes("network.nsp_peer_wg_probe.endpoint_port='51822'"));
  assert.ok(wgScript.content.includes("network.nsp_peer_wg_probe.persistent_keepalive='20'"));
  assert.ok(wgScript.content.includes("network.nsp_peer_wg_probe.allowed_ips='10.199.11.5/32'"));
  assert.equal(wgScript.content.includes("network.nsp_peer_wg_probe.allowed_ips='0.0.0.0/0'"), false);
  // wg1: MTU 1256, ip4table 102, listen 51830, peer 127.0.0.1:51831, keepalive 25, default in table 102
  assert.ok(wgScript.content.includes("network.wg1.mtu='1256'"));
  assert.ok(wgScript.content.includes("network.wg1.ip4table='102'"));
  assert.ok(wgScript.content.includes("network.wg1.listen_port='51830'"));
  assert.ok(wgScript.content.includes("network.wg1.addresses='10.199.22.2/30'"));
  assert.ok(wgScript.content.includes("network.nsp_peer_wg1.endpoint_port='51831'"));
  assert.ok(wgScript.content.includes("network.nsp_peer_wg1.persistent_keepalive='25'"));
  assert.ok(wgScript.content.includes("network.nsp_peer_wg1.allowed_ips='0.0.0.0/0'"));
  // Policy rules 90/91/95/100 + table 100 blackhole metric 9999
  assert.ok(wgScript.content.includes("network.nsp_rule_e1_t101.priority='90'"));
  assert.ok(wgScript.content.includes("network.nsp_rule_e1_t101.lookup='101'"));
  assert.ok(wgScript.content.includes("network.nsp_rule_e2_t102.priority='91'"));
  assert.ok(wgScript.content.includes("network.nsp_rule_e2_t102.lookup='102'"));
  assert.ok(wgScript.content.includes("network.nsp_rule_live_dns_t100.priority='95'"));
  assert.ok(wgScript.content.includes("network.nsp_rule_live_dns_t100.dest='10.199.11.53/32'"));
  assert.ok(wgScript.content.includes("network.nsp_rule_live_dns_t100.lookup='100'"));
  assert.ok(wgScript.content.includes("network.nsp_rule_live_src_t100.priority='100'"));
  assert.ok(wgScript.content.includes("network.nsp_rule_live_src_t100.src='192.168.50.0/24'"));
  assert.ok(wgScript.content.includes("network.nsp_rule_live_src_t100.in='lan_live'"));
  assert.ok(wgScript.content.includes("network.nsp_live_blackhole_t100.type='blackhole'"));
  assert.ok(wgScript.content.includes("network.nsp_live_blackhole_t100.table='100'"));
  assert.ok(wgScript.content.includes("network.nsp_live_blackhole_t100.metric='9999'"));

  // 2) Verify §5.2 separate radio1 SSID networks (lan_live vs existing lan), disabled when PSK absent (never open), live_wg zone + anti-leak rules + IPv6 disabled on dhcp.lan_live only!
  const wlanScript = full.files.find((f) => f.relativePath === "master-supplement/5.2-live-wlan/reconcile-br-live.sh")!;
  assert.ok(wlanScript.content.includes("network.nsp_br_live.name='br-live'"));
  assert.ok(wlanScript.content.includes("network.nsp_br_live.bridge_empty='1'"));
  assert.ok(wlanScript.content.includes("network.nsp_br_live.ipv6='0'"));
  assert.ok(wlanScript.content.includes("network.lan_live.device='br-live'"));
  assert.ok(wlanScript.content.includes("network.lan_live.ipv6='0'"));
  assert.ok(wlanScript.content.includes("network.lan_live.delegate='0'"));
  assert.ok(wlanScript.content.includes("wireless.nsp_live_5g.device='radio1'"));
  assert.ok(wlanScript.content.includes("wireless.nsp_live_5g.network='lan_live'"));
  assert.ok(wlanScript.content.includes("wireless.nsp_daily_5g.device='radio1'"));
  assert.ok(wlanScript.content.includes("wireless.nsp_daily_5g.network='lan'"));
  assert.ok(wlanScript.content.includes("wireless.nsp_live_5g.encryption='psk2+ccmp'"));
  assert.ok(wlanScript.content.includes("wireless.nsp_daily_5g.encryption='psk2+ccmp'"));
  assert.equal(wlanScript.content.includes("encryption='none'"), false);
  assert.ok(wlanScript.content.includes("dhcp.lan_live.start='100'"));
  assert.ok(wlanScript.content.includes("dhcp.lan_live.limit='50'"));
  assert.ok(wlanScript.content.includes("dhcp.lan_live.leasetime='12h'"));
  assert.ok(wlanScript.content.includes("dhcp.lan_live.ra='disabled'"));
  assert.ok(wlanScript.content.includes("dhcp.lan_live.dhcpv6='disabled'"));
  assert.ok(wlanScript.content.includes("dhcp.lan_live.ndp='disabled'"));
  assert.ok(wlanScript.content.includes("reconcile_uci delete dhcp.lan_live.dhcp_option 2>/dev/null || true"));
  assert.ok(wlanScript.content.includes("reconcile_uci add_list dhcp.lan_live.dhcp_option='6,10.199.11.53'"));
  assert.ok(wlanScript.content.includes("dhcp.lan_live.ignore='1'"));
  assert.equal(wlanScript.content.includes("dnsmasq"), false);
  assert.equal(wlanScript.content.includes("filter_aaaa"), false);
  assert.ok(wlanScript.content.includes("firewall.nsp_zone_lan_live.input='REJECT'"));
  assert.ok(wlanScript.content.includes("firewall.nsp_zone_lan_live.output='ACCEPT'"));
  assert.ok(wlanScript.content.includes("firewall.nsp_zone_lan_live.forward='REJECT'"));
  assert.ok(wlanScript.content.includes("firewall.nsp_zone_live_wg.network='wg0'"));
  assert.ok(wlanScript.content.includes("firewall.nsp_zone_live_wg.network='wg1'"));
  assert.ok(wlanScript.content.includes("firewall.nsp_zone_live_wg.network='wg_probe'"));
  assert.ok(wlanScript.content.includes("firewall.nsp_zone_live_wg.masq='1'"));
  assert.ok(wlanScript.content.includes("firewall.nsp_zone_live_wg.mtu_fix='1'"));
  assert.ok(wlanScript.content.includes("firewall.nsp_fwd_live_to_wg.src='lan_live'"));
  assert.ok(wlanScript.content.includes("firewall.nsp_fwd_live_to_wg.dest='live_wg'"));
  assert.ok(wlanScript.content.includes("firewall.nsp_rule_live_dhcp67.dest_port='67'"));
  assert.ok(wlanScript.content.includes("firewall.nsp_redirect_live_dns53.dest_ip='10.199.11.53'"));
  assert.ok(wlanScript.content.includes("firewall.nsp_redirect_live_dns53.reflection='0'"));
  assert.ok(wlanScript.content.includes("firewall.nsp_redirect_live_dns53.target='DNAT'"));

  const rmemFile = full.files.find((f) => f.relativePath === "master-supplement/5.9-sysctl-oom/99-nsp-live-rmem.conf")!;
  assert.ok(rmemFile.content.includes("net.core.rmem_max=4194304"));
  assert.ok(rmemFile.content.includes("net.ipv4.tcp_slow_start_after_idle=0"));
  const oomFile = full.files.find((f) => f.relativePath === "master-supplement/5.9-sysctl-oom/live-oom-protect.sh")!;
  assert.ok(oomFile.content.includes('/usr/sbin/tailscaled'));
  assert.ok(oomFile.content.includes('/usr/sbin/hostapd'));
  assert.ok(oomFile.content.includes('/tmp/etc/passwall2/bin/xray'));
  assert.ok(oomFile.content.includes('1048576'));
  assert.ok(wlanScript.content.includes("firewall.nsp_rule_live_reject_dot853.dest_port='853'"));
  assert.ok(wlanScript.content.includes("firewall.nsp_rule_live_reject_ipv6.family='ipv6'"));
  assert.equal(wlanScript.content.includes("set network.lan="), false);
  assert.equal(wlanScript.content.includes("set network.wan="), false);

  // 3) Verify §5.8 actual PassWall2 daily path priority (NO nsp_schedule, NO fake nsp_selector_proposal, NO global/subscription mutation!),
  //    original add_mode/encryption/tcp_guise/reality_spiderX/node_add_mode/useCustomProbeUrl/domainStrategy, and real staged nsp_pw_shunt ref!
  const pwScript = full.files.find((f) => f.relativePath === "master-supplement/5.8-passwall2/reconcile-passwall2-daily.sh")!;
  assert.equal(pwScript.content.includes("nsp_schedule"), false);
  assert.equal(pwScript.content.includes("start_hhmm"), false);
  assert.equal(pwScript.content.includes("nsp_selector_proposal"), false);
  assert.equal(pwScript.content.includes("=nsp_selector"), false);
  assert.equal(/uci\s+(?:set|add|delete|del_list|add_list)\s+passwall2\.@?global/i.test(pwScript.content), false);
  assert.ok(pwScript.content.includes("STAGED_SHUNT_NODE_REF=\"passwall2.nsp_pw_shunt\""));
  assert.ok(pwScript.content.includes("selection_status=pending_approved_scoped_selection"));
  assert.ok(pwScript.content.includes("passwall2.nsp_app_e1_r2.nsp_owner_scope='nsp58-"));
  assert.ok(pwScript.content.includes("passwall2.nsp_app_e1_r2.add_mode='1'"));
  assert.ok(pwScript.content.includes("passwall2.nsp_app_e1_r2.remarks='app_e1_r2'"));
  assert.ok(pwScript.content.includes("passwall2.nsp_app_e1_r2.address='192.0.2.122'"));
  assert.ok(pwScript.content.includes("passwall2.nsp_app_e1_r2.protocol='vless'"));
  assert.ok(pwScript.content.includes("passwall2.nsp_app_e1_r2.encryption='none'"));
  assert.ok(pwScript.content.includes("passwall2.nsp_app_e1_r2.transport='raw'"));
  assert.ok(pwScript.content.includes("passwall2.nsp_app_e1_r2.tcp_guise='none'"));
  assert.ok(pwScript.content.includes("passwall2.nsp_app_e1_r2.reality='1'"));
  assert.ok(pwScript.content.includes("passwall2.nsp_app_e1_r2.reality_spiderX='/'"));
  assert.ok(pwScript.content.includes("passwall2.nsp_app_e1_r2.fingerprint='chrome'"));
  assert.ok(pwScript.content.includes("passwall2.nsp_app_e1_r1.add_mode='1'"));
  assert.ok(pwScript.content.includes("passwall2.nsp_app_e1_r1.encryption='none'"));
  assert.ok(pwScript.content.includes("passwall2.nsp_app_e1_r1.tcp_guise='none'"));
  assert.ok(pwScript.content.includes("passwall2.nsp_app_e1_r1.reality_spiderX='/'"));
  assert.ok(pwScript.content.includes("passwall2.nsp_app_e1_r1.remarks='app_e1_r1'"));
  assert.ok(pwScript.content.includes("passwall2.nsp_app_e1_r1.address='192.0.2.121'"));
  assert.ok(pwScript.content.includes("passwall2.nsp_pw_ha.protocol='_balancing'"));
  assert.ok(pwScript.content.includes("passwall2.nsp_pw_ha.node_add_mode='manual'"));
  assert.ok(pwScript.content.includes("passwall2.nsp_pw_ha.balancingStrategy='leastPing'"));
  assert.ok(pwScript.content.includes("passwall2.nsp_pw_ha.balancing_node='nsp_app_e1_r2'"));
  assert.ok(pwScript.content.includes("passwall2.nsp_pw_ha.fallback_node='nsp_app_e1_r1'"));
  assert.ok(pwScript.content.includes("passwall2.nsp_pw_ha.probeInterval='20s'"));
  assert.ok(pwScript.content.includes("passwall2.nsp_pw_ha.useCustomProbeUrl='1'"));
  assert.ok(pwScript.content.includes("passwall2.nsp_pw_ha.probeUrl='https://www.gstatic.com/generate_204'"));
  assert.ok(pwScript.content.includes("passwall2.nsp_shunt_live_relay_direct.remarks='Live_Relay_Direct'"));
  assert.ok(pwScript.content.includes("passwall2.nsp_shunt_live_relay_direct.network='tcp,udp'"));
  assert.ok(pwScript.content.includes('LIVE_RELAY_DIRECT_IPS="192.0.2.121/32${NL}192.0.2.122/32"'));
  assert.ok(pwScript.content.includes('reconcile_uci set "passwall2.nsp_shunt_live_relay_direct.ip_list=${LIVE_RELAY_DIRECT_IPS}"'));
  assert.equal(pwScript.content.includes("192.0.2.121/32 192.0.2.122/32"), false);
  assert.equal(pwScript.content.includes("192.0.2.121/32\\n192.0.2.122/32"), false);
  assert.equal(pwScript.content.includes("enable_geoview_ip='1'"), false);
  assert.equal(
    full.files.some((f) => f.relativePath === "master-supplement/5.8-passwall2/enable-passwall2-shared-lan.sh"),
    false,
  );
  assert.ok(pwScript.content.includes("passwall2.nsp_shunt_china_direct.domain_list='geosite:cn'"));
  assert.ok(pwScript.content.includes("passwall2.nsp_shunt_china_direct.ip_list='geoip:cn'"));
  assert.ok(pwScript.content.includes("passwall2.nsp_pw_shunt.domainStrategy='IPOnDemand'"));
  assert.ok(pwScript.content.includes("passwall2.nsp_pw_shunt.nsp_shunt_live_relay_direct='_direct'"));
  assert.ok(pwScript.content.includes("passwall2.nsp_pw_shunt.nsp_shunt_china_direct='_direct'"));
  assert.ok(pwScript.content.includes("passwall2.nsp_pw_shunt.default_node='nsp_pw_ha'"));
  assert.equal(pwScript.content.includes("passwall2.nsp_shunt_no_apple_relay"), false);
  assert.ok(pwScript.content.includes("passwall2.nsp_acl_live_bypass.interface='lan_live'"));
  assert.ok(pwScript.content.includes("passwall2.nsp_acl_live_bypass.sources='192.168.50.0/24'"));
  assert.ok(pwScript.content.includes("passwall2.nsp_acl_live_bypass.mode='0'"));
  assert.ok(pwScript.content.includes("passwall2.nsp_acl_live_bypass.tcp_no_redir_ports='1:65535'"));
  assert.ok(pwScript.content.includes("passwall2.nsp_acl_live_bypass.udp_no_redir_ports='1:65535'"));
  assert.ok(full.plan.sections.find((s) => s.section === "5.8")!.missingInputs.includes("no_apple_relay_local_fact_not_granted"));

  // Without approvedProbeUrl, neither useCustomProbeUrl nor probeUrl is emitted, and different non-secret inputs yield a distinct nsp_owner_scope!
  const altScope = composeXr30MasterSupplement(
    master,
    {
      section51Wireguard: {
        enabled: true,
        roles: peersPublic.roles,
        liveSubnetCidr: "192.168.51.0/24",
        liveDnsVip: "10.199.11.53",
      },
      section52LiveWlan: {
        enabled: true,
        freshNewDeviceScope: true,
        radioDevice: "radio1",
        uplinkPinnedByManager: true,
        liveSubnetCidr: "192.168.51.0/24",
        liveGatewayIp: "192.168.51.1",
        liveDnsVip: "10.199.11.53",
        liveSsidRef: "NSP-LIVE-5G-ALT",
        dailySsidRef: "NSP-DAILY-5G",
      },
      section58Passwall2Daily: {
        enabled: true,
        dailyLines: peersPublic.dailyLines,
        r1Reality: VALID_ORDER_BINDINGS.r1Reality,
        r2Reality: VALID_ORDER_BINDINGS.r2Reality,
        liveSubnetCidr: "192.168.51.0/24",
      },
    },
    now,
  );
  const altPw = altScope.files.find((f) => f.relativePath === "master-supplement/5.8-passwall2/reconcile-passwall2-daily.sh")!;
  assert.equal(altPw.content.includes("useCustomProbeUrl"), false);
  assert.equal(altPw.content.includes("probeUrl"), false);
  const extractScope = (text: string) => /^OWNER_SCOPE="([^"]+)"$/m.exec(text)?.[1] ?? "";
  assert.notEqual(extractScope(altPw.content), extractScope(pwScript.content));
  assert.notEqual(
    extractScope(altScope.files.find((f) => f.relativePath === "master-supplement/5.1-wireguard/reconcile-wg-interfaces.sh")!.content),
    extractScope(wgScript.content),
  );
  assert.notEqual(
    extractScope(altScope.files.find((f) => f.relativePath === "master-supplement/5.2-live-wlan/reconcile-br-live.sh")!.content),
    extractScope(wlanScript.content),
  );
  // Same inputs produce identical deterministic OWNER_SCOPE (idempotent!).
  const repeat58 = composeXr30MasterSupplement(
    master,
    {
      section58Passwall2Daily: {
        enabled: true,
        dailyLines: peersPublic.dailyLines,
        r1Reality: VALID_ORDER_BINDINGS.r1Reality,
        r2Reality: VALID_ORDER_BINDINGS.r2Reality,
        liveSubnetCidr: "192.168.50.0/24",
        approvedProbeUrl: "https://www.gstatic.com/generate_204",
      },
    },
    now,
  );
  assert.equal(
    extractScope(repeat58.files.find((f) => f.relativePath === "master-supplement/5.8-passwall2/reconcile-passwall2-daily.sh")!.content),
    extractScope(pwScript.content),
  );
  const blackhole58 = composeXr30MasterSupplement(
    master,
    {
      section58Passwall2Daily: {
        enabled: true,
        dailyLines: peersPublic.dailyLines,
        r1Reality: VALID_ORDER_BINDINGS.r1Reality,
        r2Reality: VALID_ORDER_BINDINGS.r2Reality,
        liveSubnetCidr: "192.168.50.0/24",
        approvedProbeUrl: "https://www.gstatic.com/generate_204",
        noAppleRelay: {
          enabled: true,
          targetNode: "_blackhole",
          approvedDomains: [
            "domain:mask.icloud.com",
            "domain:mask-h2.icloud.com",
            "domain:mask-api.icloud.com",
            "domain:doh.dns.apple.com",
          ],
        },
      },
    },
    now,
  );
  const bhPw = blackhole58.files.find((f) => f.relativePath === "master-supplement/5.8-passwall2/reconcile-passwall2-daily.sh")!;
  assert.ok(bhPw.content.includes("passwall2.nsp_pw_shunt.nsp_shunt_no_apple_relay='_blackhole'"));
  assert.ok(bhPw.content.includes("domain:mask.icloud.com"));

  // 4) Verify standalone local-only §5.10 live-rec-report artifact is materialized with exact provenance and flow suppression!
  const reportFile = full.files.find((f) => f.relativePath === "master-supplement/5.10-observability/live-rec-report")!;
  assert.equal(reportFile.intendedTargetPath, "/usr/bin/live-rec-report");
  assert.equal(reportFile.referenceFilename, "live-rec-report.reference.sh");
  assert.ok(reportFile.content.includes(': > "$FLW" # Flow/endpoint details disabled in the reusable master'));
  assert.equal(full.plan.sections.find((s) => s.section === "5.10")!.status, "staged_ready");

  // Disallowed arbitrary probe URL in 5.8 must fail closed!
  assert.throws(
    () =>
      composeXr30MasterSupplement(
        master,
        {
          section58Passwall2Daily: {
            enabled: true,
            dailyLines: peersPublic.dailyLines,
            r1Reality: VALID_ORDER_BINDINGS.r1Reality,
            r2Reality: VALID_ORDER_BINDINGS.r2Reality,
            liveSubnetCidr: "192.168.50.0/24",
            approvedProbeUrl: "https://evil.example.invalid/hook",
          },
        },
        now,
      ),
    (err) => err instanceof TrafficControlDomainError && err.code === "router_supplement_58_probe_url_disallowed",
  );

  // Stage into isolated 0700 master prep dir, verify readback & owned-only rollback preserving foreign files, and refuse /etc + order-* + symlinks!
  const prepRoot = realpathSync(mkdtempSync(join(tmpdir(), "nsp-master-supp-")));
  const fakeOrderDir = realpathSync(mkdtempSync(join(tmpdir(), "order-99-gen-3-")));
  chmodSync(prepRoot, 0o700);
  chmodSync(fakeOrderDir, 0o700);
  try {
    const foreignFile = join(prepRoot, "foreign-operator-note.txt");
    writeFileSync(foreignFile, "do-not-delete-me\n", { mode: 0o600 });

    assert.throws(
      () => stageXr30MasterSupplement(full, { masterPrepRoot: "/etc" }),
      (err) => err instanceof TrafficControlDomainError && err.code === "router_stage_active_system_path_forbidden",
    );
    writeFileSync(join(fakeOrderDir, XR30_STAGE_MANIFEST_PATH), "{}\n", { mode: 0o600 });
    assert.throws(
      () => stageXr30MasterSupplement(full, { masterPrepRoot: fakeOrderDir }),
      (err) => err instanceof TrafficControlDomainError && err.code === "router_supplement_customer_order_dir_forbidden",
    );

    const staged = stageXr30MasterSupplement(full, { masterPrepRoot: prepRoot });
    assert.equal(staged.status, "staged");
    assert.equal(staged.activated, false);
    assert.equal(staged.frozenSevenFileOrderEnvelopeUntouched, true);
    assert.equal(stageXr30MasterSupplement(full, { masterPrepRoot: prepRoot }).status, "idempotent_noop");

    const rb = readXr30MasterSupplementReadback(prepRoot, master.masterSha256);
    assert.ok(rb && rb.status === "staged_readback_verified" && rb.fileCount === full.files.length);

    const rolled = rollbackXr30MasterSupplementStage(prepRoot, master.masterSha256);
    assert.equal(rolled.status, "rolled_back_owned_only");
    assert.equal(rolled.removedFileCount, full.files.length);
    assert.equal(existsSync(join(prepRoot, XR30_MASTER_SUPPLEMENT_MANIFEST_PATH)), false);
    assert.equal(readFileSync(foreignFile, "utf8"), "do-not-delete-me\n");

    const outside = realpathSync(mkdtempSync(join(tmpdir(), "nsp-supp-outside-")));
    chmodSync(outside, 0o700);
    try {
      mkdirSync(join(prepRoot, "master-supplement"), { mode: 0o700 });
      symlinkSync(outside, join(prepRoot, "master-supplement/5.6-cake"));
      assert.throws(
        () => stageXr30MasterSupplement(full, { masterPrepRoot: prepRoot }),
        (err) => err instanceof TrafficControlDomainError && err.code === "router_stage_foreign_or_symlink_collision",
      );
      assert.equal(existsSync(join(outside, "95-wg-roam")), false);
    } finally {
      rmSync(outside, { recursive: true, force: true });
    }
  } finally {
    rmSync(prepRoot, { recursive: true, force: true });
    rmSync(fakeOrderDir, { recursive: true, force: true });
  }
});

test("Section 5.2 dhcp.lan_live option 6 binds validated liveDnsVip idempotently without duplicates, rolls back owned-only, and leaves shared dnsmasq/LAN untouched", () => {
  const now = new Date("2026-12-16T06:10:00.000Z");
  const master = makeSyntheticBaseMaster();
  const customLiveDnsVip = "10.199.44.53";
  const composed = composeXr30MasterSupplement(
    master,
    {
      section52LiveWlan: {
        enabled: true,
        freshNewDeviceScope: true,
        radioDevice: "radio1",
        uplinkPinnedByManager: true,
        liveSubnetCidr: "192.168.50.0/24",
        liveGatewayIp: "192.168.50.1",
        liveDnsVip: customLiveDnsVip,
        liveSsidRef: "NSP-LIVE-5G",
        dailySsidRef: "NSP-DAILY-5G",
      },
    },
    now,
  );
  const wlanFile = composed.files.find((f) => f.relativePath === "master-supplement/5.2-live-wlan/reconcile-br-live.sh")!;
  assert.ok(wlanFile.content.includes(`reconcile_uci add_list dhcp.lan_live.dhcp_option='6,${customLiveDnsVip}'`));
  assert.equal(wlanFile.content.includes("10.199.11.53"), false);
  assert.equal(wlanFile.content.includes("filter_aaaa"), false);
  assert.equal(wlanFile.content.includes("dnsmasq"), false);

  const workDir = realpathSync(mkdtempSync(join(tmpdir(), "nsp-52-opt6-uci-")));
  chmodSync(workDir, 0o700);
  try {
    const binDir = join(workDir, "bin");
    mkdirSync(binDir, { mode: 0o700 });
    const scriptPath = join(workDir, "reconcile-br-live.sh");
    const statePath = join(workDir, "uci-state.json");
    const pendingPath = join(workDir, "uci-pending.json");
    writeFileSync(scriptPath, wlanFile.content, { mode: 0o700 });
    chmodSync(scriptPath, 0o700);

    // Preexisting shared dnsmasq (@dnsmasq[0] filter_aaaa=0) + original dhcp.lan + network.lan MUST survive untouched.
    const initialState = {
      dhcp: {
        "@dnsmasq[0]": { _type: "dnsmasq", opts: { filter_aaaa: "0", localservice: "1" }, lists: {} },
        lan: { _type: "dhcp", opts: { interface: "lan", start: "100", limit: "150" }, lists: {} },
      },
      network: {
        lan: { _type: "interface", opts: { device: "br-lan", proto: "static" }, lists: {} },
      },
      wireless: {
        radio1: { _type: "wifi-device", opts: { band: "5g" }, lists: {} },
      },
      firewall: {},
    };
    writeFileSync(statePath, JSON.stringify(initialState, null, 2) + "\n", { mode: 0o600 });

    const stubUci = [
      `#!${process.execPath}`,
      `const { readFileSync, writeFileSync, existsSync } = require("node:fs");`,
      `const stateFile = process.env.STUB_UCI_STATE;`,
      `const pendFile = process.env.STUB_UCI_PENDING;`,
      `const load = (p, def) => existsSync(p) ? JSON.parse(readFileSync(p, "utf8")) : def;`,
      `const save = (p, v) => writeFileSync(p, JSON.stringify(v, null, 2) + "\\n", { mode: 0o600 });`,
      `const args = process.argv.slice(2);`,
      `while (args[0] === "-q") args.shift();`,
      `const [cmd, arg] = args;`,
      `const applyOp = (db, op) => {`,
      `  const [pkg, sec, opt] = op.parts;`,
      `  db[pkg] ||= {};`,
      `  if (op.cmd === "set" && !opt) { db[pkg][sec] ||= { _type: op.val, opts: {}, lists: {} }; db[pkg][sec]._type = op.val; }`,
      `  else if (op.cmd === "set" && opt) { if (db[pkg][sec]) { db[pkg][sec].opts[opt] = op.val; delete db[pkg][sec].lists[opt]; } }`,
      `  else if (op.cmd === "add_list" && opt) { if (db[pkg][sec]) { delete db[pkg][sec].opts[opt]; db[pkg][sec].lists[opt] ||= []; db[pkg][sec].lists[opt].push(op.val); } }`,
      `  else if (op.cmd === "delete" && !opt) { delete db[pkg][sec]; }`,
      `  else if (op.cmd === "delete" && opt) { if (db[pkg][sec]) { delete db[pkg][sec].opts[opt]; delete db[pkg][sec].lists[opt]; } }`,
      `};`,
      `if (cmd === "get") {`,
      `  const db = load(stateFile, {});`,
      `  const pend = load(pendFile, {});`,
      `  const [pkg, sec, opt] = arg.split(".");`,
      `  for (const op of (pend[pkg] || [])) applyOp(db, op);`,
      `  const s = db[pkg]?.[sec];`,
      `  if (!s) process.exit(1);`,
      `  if (!opt) { console.log(s._type); process.exit(0); }`,
      `  if (opt in s.opts) { console.log(s.opts[opt]); process.exit(0); }`,
      `  if (opt in s.lists) { console.log(s.lists[opt].join(" ")); process.exit(0); }`,
      `  process.exit(1);`,
      `} else if (cmd === "set" || cmd === "add_list") {`,
      `  const eq = arg.indexOf("=");`,
      `  const lhs = arg.slice(0, eq), val = arg.slice(eq + 1);`,
      `  const parts = lhs.split(".");`,
      `  const pend = load(pendFile, {});`,
      `  pend[parts[0]] ||= [];`,
      `  pend[parts[0]].push({ cmd, parts, val });`,
      `  save(pendFile, pend);`,
      `} else if (cmd === "delete") {`,
      `  const parts = arg.split(".");`,
      `  const pend = load(pendFile, {});`,
      `  pend[parts[0]] ||= [];`,
      `  pend[parts[0]].push({ cmd, parts });`,
      `  save(pendFile, pend);`,
      `} else if (cmd === "commit") {`,
      `  const db = load(stateFile, {});`,
      `  const pend = load(pendFile, {});`,
      `  for (const op of (pend[arg] || [])) applyOp(db, op);`,
      `  delete pend[arg];`,
      `  save(stateFile, db);`,
      `  save(pendFile, pend);`,
      `} else { process.exit(2); }`,
    ].join("\n") + "\n";
    const uciBin = join(binDir, "uci");
    writeFileSync(uciBin, stubUci, { mode: 0o700 });
    chmodSync(uciBin, 0o700);

    const run52 = (action: "apply" | "rollback") =>
      spawnSync("/bin/sh", [scriptPath, action], {
        env: {
          ...process.env,
          PATH: `${binDir}:/usr/bin:/bin`,
          NSP_MASTER_FRESH_DEVICE_APPLY: "1",
          STUB_UCI_STATE: statePath,
          STUB_UCI_PENDING: pendingPath,
        },
        encoding: "utf8",
      });

    // 1) First apply -> sets exact single dhcp_option=['6,<liveDnsVip>'], keeps ignore='1' & disabled='1' & shared dnsmasq/lan intact.
    const r1 = run52("apply");
    assert.equal(r1.status, 0, r1.stderr);
    const st1 = JSON.parse(readFileSync(statePath, "utf8"));
    assert.deepEqual(st1.dhcp.lan_live.lists.dhcp_option, [`6,${customLiveDnsVip}`]);
    assert.equal(st1.dhcp.lan_live.opts.ignore, "1");
    assert.equal(st1.wireless.nsp_live_5g.opts.disabled, "1");
    assert.equal(st1.wireless.nsp_daily_5g.opts.disabled, "1");
    assert.deepEqual(st1.dhcp["@dnsmasq[0]"], initialState.dhcp["@dnsmasq[0]"]);
    assert.deepEqual(st1.dhcp.lan, initialState.dhcp.lan);

    // 2) Second idempotent apply -> STILL exact single dhcp_option entry (ZERO duplicates!).
    const r2 = run52("apply");
    assert.equal(r2.status, 0, r2.stderr);
    const st2 = JSON.parse(readFileSync(statePath, "utf8"));
    assert.deepEqual(st2.dhcp.lan_live.lists.dhcp_option, [`6,${customLiveDnsVip}`]);

    // 3) Foreign/wrong-scope dhcp.lan_live -> rollback MUST fail closed without deleting foreign section!
    const foreignScope = "nsp52-deadbeefdeadbeefdeadbeefdeadbeef";
    const savedOwnedScope = st2.dhcp.lan_live.opts.nsp_owner_scope;
    st2.dhcp.lan_live.opts.nsp_owner_scope = foreignScope;
    writeFileSync(statePath, JSON.stringify(st2, null, 2) + "\n", { mode: 0o600 });
    const rForeignRb = run52("rollback");
    assert.notEqual(rForeignRb.status, 0);
    const stAfterForeignRb = JSON.parse(readFileSync(statePath, "utf8"));
    assert.equal(stAfterForeignRb.dhcp.lan_live.opts.nsp_owner_scope, foreignScope);
    assert.deepEqual(stAfterForeignRb.dhcp.lan_live.lists.dhcp_option, [`6,${customLiveDnsVip}`]);

    // 4) Matching owner scope rollback -> deletes owned dhcp.lan_live cleanly while preserving shared dnsmasq & dhcp.lan!
    stAfterForeignRb.dhcp.lan_live.opts.nsp_owner_scope = savedOwnedScope;
    writeFileSync(statePath, JSON.stringify(stAfterForeignRb, null, 2) + "\n", { mode: 0o600 });
    const rRb = run52("rollback");
    assert.equal(rRb.status, 0, rRb.stderr);
    const stFinal = JSON.parse(readFileSync(statePath, "utf8"));
    assert.equal(stFinal.dhcp.lan_live, undefined);
    assert.deepEqual(stFinal.dhcp["@dnsmasq[0]"], initialState.dhcp["@dnsmasq[0]"]);
    assert.deepEqual(stFinal.dhcp.lan, initialState.dhcp.lan);
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("Section 5.8 opt-in XR30 original shared LAN profile renders real-LF relay & private shunt lists, split interface+list-CIDR bypass ACLs, geoview=0, and executes safe apply/corrupt-snapshot refusal/rollback", () => {
  // 1) Direct CR/LF parser assertions matching target util_xray.lua:1486
  assert.deepEqual(parsePasswall2CrLfList("192.0.2.121/32\n192.0.2.122/32"), ["192.0.2.121/32", "192.0.2.122/32"]);
  assert.throws(
    () => parsePasswall2CrLfList("192.0.2.121/32 192.0.2.122/32"),
    (err) => err instanceof TrafficControlDomainError && err.code === "router_supplement_58_crlf_list_invalid",
  );
  assert.throws(
    () => parsePasswall2CrLfList("192.0.2.121/32\\n192.0.2.122/32"),
    (err) => err instanceof TrafficControlDomainError && err.code === "router_supplement_58_crlf_list_invalid",
  );

  const now = new Date("2026-12-16T06:25:00.000Z");
  const master = makeSyntheticBaseMaster();
  const orderOverlay = makeSyntheticOrderOverlay(master, now.toISOString());
  const orderMat = materializeXr30StagedOrderConfigs(master, orderOverlay, VALID_ORDER_BINDINGS, now);
  const peersPublic = JSON.parse(
    orderMat.files.find((f) => f.relativePath === "wireguard/peers-public.json")!.content,
  ) as {
    readonly dailyLines: readonly Xr30TypedDailyLineFromPeersPublic[];
  };

  // 2) Unapproved/incompatible opt-in flags must fail closed
  assert.throws(
    () =>
      composeXr30MasterSupplement(
        master,
        {
          section58Passwall2Daily: {
            enabled: true,
            dailyLines: peersPublic.dailyLines,
            r1Reality: VALID_ORDER_BINDINGS.r1Reality,
            r2Reality: VALID_ORDER_BINDINGS.r2Reality,
            liveSubnetCidr: "192.168.50.0/24",
            originalSharedLanProfile: {
              enabled: true,
              board: "rax3000me" as unknown as "cmcc,xr30-emmc",
              passwall2Version: "26.9.16-r131",
              ownerApprovedSharedLanProxy: true,
              localhostProxyDisabled: true,
              geoviewDisabled: true,
              keepManagementAndTailscaleDirect: true,
            },
          },
        },
        now,
      ),
    (err) => err instanceof TrafficControlDomainError && err.code === "router_master_hardware_incompatible",
  );
  assert.throws(
    () =>
      composeXr30MasterSupplement(
        master,
        {
          section58Passwall2Daily: {
            enabled: true,
            dailyLines: peersPublic.dailyLines,
            r1Reality: VALID_ORDER_BINDINGS.r1Reality,
            r2Reality: VALID_ORDER_BINDINGS.r2Reality,
            liveSubnetCidr: "192.168.50.0/24",
            originalSharedLanProfile: {
              enabled: true,
              board: "cmcc,xr30-emmc",
              passwall2Version: "26.9.16-r131",
              ownerApprovedSharedLanProxy: true,
              localhostProxyDisabled: true,
              geoviewDisabled: false as unknown as true,
              keepManagementAndTailscaleDirect: true,
            },
          },
        },
        now,
      ),
    (err) => err instanceof TrafficControlDomainError && err.code === "router_supplement_58_shared_lan_profile_not_approved",
  );

  // 3) Valid opt-in compose
  const composed = composeXr30MasterSupplement(
    master,
    {
      section58Passwall2Daily: {
        enabled: true,
        dailyLines: peersPublic.dailyLines,
        r1Reality: VALID_ORDER_BINDINGS.r1Reality,
        r2Reality: VALID_ORDER_BINDINGS.r2Reality,
        liveSubnetCidr: "192.168.50.0/24",
        originalSharedLanProfile: {
          enabled: true,
          board: "cmcc,xr30-emmc",
          passwall2Version: "26.9.16-r131",
          ownerApprovedSharedLanProxy: true,
          localhostProxyDisabled: true,
          geoviewDisabled: true,
          keepManagementAndTailscaleDirect: true,
        },
      },
    },
    now,
  );
  const reconcileFile = composed.files.find(
    (f) => f.relativePath === "master-supplement/5.8-passwall2/reconcile-passwall2-daily.sh",
  )!;
  const enableFile = composed.files.find(
    (f) => f.relativePath === "master-supplement/5.8-passwall2/enable-passwall2-shared-lan.sh",
  )!;
  assert.ok(reconcileFile && enableFile);
  assert.equal(/uci\s+(?:set|add|delete|del_list|add_list)\s+passwall2\.@?global/i.test(reconcileFile.content), false);
  assert.equal(reconcileFile.content.includes("enable_geoview_ip='1'"), false);
  assert.ok(reconcileFile.content.includes("passwall2.nsp_pw_shunt.enable_geoview_ip='0'"));
  assert.equal(reconcileFile.content.includes("passwall2.nsp_shunt_no_apple_relay"), false);
  assert.equal(reconcileFile.content.includes("passwall2.nsp_pw_shunt.No_Apple_Relay"), false);
  assert.equal(reconcileFile.content.includes("passwall2.nsp_pw_shunt.nsp_shunt_no_apple_relay"), false);
  assert.ok(reconcileFile.content.includes("passwall2.nsp_shunt_private_direct=shunt_rules"));
  assert.ok(reconcileFile.content.includes("reconcile_uci add_list passwall2.nsp_acl_live_src.sources='192.168.50.0/24'"));
  assert.ok(reconcileFile.content.includes("reconcile_uci delete passwall2.nsp_acl_live_bypass.sources"));

  // 4) Execute both rendered scripts against a real-UCI-file-backed stub `uci` + stub init
  const workDir = realpathSync(mkdtempSync(join(tmpdir(), "nsp-58-shared-lan-")));
  chmodSync(workDir, 0o700);
  try {
    const binDir = join(workDir, "bin");
    const cfgDir = join(workDir, "etc-config");
    const snapParent = join(workDir, "snaps");
    mkdirSync(binDir, { mode: 0o700 });
    mkdirSync(cfgDir, { mode: 0o700 });
    mkdirSync(snapParent, { mode: 0o700 });

    const reconcilePath = join(workDir, "reconcile-passwall2-daily.sh");
    const enablePath = join(workDir, "enable-passwall2-shared-lan.sh");
    const initPath = join(workDir, "init-passwall2.sh");
    const initLogPath = join(workDir, "init.log");
    const pw2CfgPath = join(cfgDir, "passwall2");
    const pendDir = join(workDir, "pend");
    mkdirSync(pendDir, { mode: 0o700 });

    writeFileSync(reconcilePath, reconcileFile.content, { mode: 0o700 });
    writeFileSync(enablePath, enableFile.content, { mode: 0o700 });
    writeFileSync(
      initPath,
      `#!/bin/sh\nprintf '%s\\n' "$1" >> "${initLogPath}"\nexit 0\n`,
      { mode: 0o700 },
    );
    chmodSync(reconcilePath, 0o700);
    chmodSync(enablePath, 0o700);
    chmodSync(initPath, 0o700);

    // Preexisting @global[0] disabled + preexisting foreign node + legacy scalar sources on nsp_acl_live_bypass
    writeFileSync(
      pw2CfgPath,
      [
        "config global",
        "\toption enabled '0'",
        "\toption acl_enable '0'",
        "\toption client_proxy '1'",
        "\toption localhost_proxy '0'",
        "",
        "config nodes 'preexisting_user_node'",
        "\toption remarks 'KeepUntouched'",
        "",
      ].join("\n"),
      { mode: 0o600 },
    );

    const stubUci = [
      `#!${process.execPath}`,
      `const fs = require("node:fs");`,
      `const path = require("node:path");`,
      `const cfgDir = process.env.STUB_UCI_CFG_DIR;`,
      `const pendDir = process.env.STUB_UCI_PEND_DIR;`,
      `const args = process.argv.slice(2);`,
      `while (args[0] === "-q") args.shift();`,
      `const [cmd, arg] = args;`,
      `function parseUci(text) {`,
      `  const secs = []; let i = 0; let cur = null;`,
      `  const skipWs = () => { while (i < text.length && (text[i] === " " || text[i] === "\\t" || text[i] === "\\r")) i++; };`,
      `  const readTok = () => {`,
      `    skipWs(); if (i >= text.length || text[i] === "\\n") return null;`,
      `    if (text[i] === "'" || text[i] === '"') { const q = text[i++]; let out = ""; while (i < text.length && text[i] !== q) out += text[i++]; if (i < text.length) i++; return out; }`,
      `    let out = ""; while (i < text.length && !/[ \\t\\r\\n]/.test(text[i])) out += text[i++]; return out;`,
      `  };`,
      `  while (i < text.length) {`,
      `    skipWs(); if (i >= text.length) break; if (text[i] === "\\n") { i++; continue; }`,
      `    if (text[i] === "#") { while (i < text.length && text[i] !== "\\n") i++; continue; }`,
      `    const kw = readTok();`,
      `    if (kw === "config") { const t = readTok(); const n = readTok(); cur = { type: t, name: n || null, opts: {}, lists: {} }; secs.push(cur); }`,
      `    else if (kw === "option" && cur) { const k = readTok(); const v = readTok() ?? ""; cur.opts[k] = v; delete cur.lists[k]; }`,
      `    else if (kw === "list" && cur) { const k = readTok(); const v = readTok() ?? ""; delete cur.opts[k]; cur.lists[k] ||= []; cur.lists[k].push(v); }`,
      `    while (i < text.length && text[i] !== "\\n") i++; if (i < text.length) i++;`,
      `  }`,
      `  return secs;`,
      `}`,
      `function serializeUci(secs) {`,
      `  const esc = (v) => "'" + String(v).replace(/'/g, "'\\\\''") + "'";`,
      `  const out = [];`,
      `  for (const s of secs) {`,
      `    out.push(s.name ? "config " + s.type + " " + esc(s.name) : "config " + s.type);`,
      `    for (const [k, v] of Object.entries(s.opts)) out.push("\\toption " + k + " " + esc(v));`,
      `    for (const [k, vals] of Object.entries(s.lists)) for (const v of vals) out.push("\\tlist " + k + " " + esc(v));`,
      `    out.push("");`,
      `  }`,
      `  return out.join("\\n");`,
      `}`,
      `const loadPkg = (pkg) => { const p = path.join(cfgDir, pkg); return fs.existsSync(p) ? parseUci(fs.readFileSync(p, "utf8")) : []; };`,
      `const pFile = (pkg) => path.join(pendDir, pkg + ".json");`,
      `const loadPend = (pkg) => fs.existsSync(pFile(pkg)) ? JSON.parse(fs.readFileSync(pFile(pkg), "utf8")) : [];`,
      `const savePend = (pkg, ops) => { const p = pFile(pkg); if (ops.length === 0) { if (fs.existsSync(p)) fs.unlinkSync(p); return; } fs.writeFileSync(p, JSON.stringify(ops) + "\\n", { mode: 0o600 }); };`,
      `const findSec = (secs, ref) => { const m = /^@([a-zA-Z0-9_-]+)\\[(\\d+)\\]$/.exec(ref); if (m) return secs.filter((s) => s.type === m[1])[Number(m[2])] || null; return secs.find((s) => s.name === ref) || null; };`,
      `const applyOp = (secs, op) => {`,
      `  const [, secRef, opt] = op.parts; let sec = findSec(secs, secRef);`,
      `  if (op.cmd === "set" && !opt) { if (!sec) { sec = { type: op.val, name: secRef, opts: {}, lists: {} }; secs.push(sec); } else sec.type = op.val; }`,
      `  else if (op.cmd === "set" && opt) { if (sec) { sec.opts[opt] = op.val; delete sec.lists[opt]; } }`,
      `  else if (op.cmd === "add_list" && opt) { if (sec) { delete sec.opts[opt]; sec.lists[opt] ||= []; sec.lists[opt].push(op.val); } }`,
      `  else if (op.cmd === "delete" && !opt) { const idx = secs.indexOf(sec); if (idx >= 0) secs.splice(idx, 1); }`,
      `  else if (op.cmd === "delete" && opt) { if (sec) { delete sec.opts[opt]; delete sec.lists[opt]; } }`,
      `};`,
      `const eff = (pkg) => { const secs = loadPkg(pkg); for (const op of loadPend(pkg)) applyOp(secs, op); return secs; };`,
      `if (cmd === "changes") { for (const op of loadPend(arg)) console.log(op.cmd + " " + op.parts.join(".")); process.exit(0); }`,
      `if (cmd === "revert") { savePend(arg, []); process.exit(0); }`,
      `if (cmd === "get") {`,
      `  const parts = arg.split("."); const sec = findSec(eff(parts[0]), parts[1]); if (!sec) process.exit(1);`,
      `  if (!parts[2]) { console.log(sec.type); process.exit(0); }`,
      `  if (parts[2] in sec.opts) { console.log(sec.opts[parts[2]]); process.exit(0); }`,
      `  if (parts[2] in sec.lists) { console.log(sec.lists[parts[2]].join(" ")); process.exit(0); }`,
      `  process.exit(1);`,
      `}`,
      `if (cmd === "show") {`,
      `  const secs = eff(arg); const ac = {};`,
      `  for (const s of secs) {`,
      `    const ref = s.name || ("@" + s.type + "[" + ((ac[s.type] = (ac[s.type] || 0) + 1) - 1) + "]");`,
      `    console.log(arg + "." + ref + "=" + s.type);`,
      `    for (const [k, v] of Object.entries(s.opts)) console.log(arg + "." + ref + "." + k + "='" + v + "'");`,
      `    for (const [k, vals] of Object.entries(s.lists)) console.log(arg + "." + ref + "." + k + "=" + vals.map((v) => "'" + v + "'").join(" "));`,
      `  }`,
      `  process.exit(0);`,
      `}`,
      `if (cmd === "set" || cmd === "add_list") { const eq = arg.indexOf("="); const parts = arg.slice(0, eq).split("."); const ops = loadPend(parts[0]); ops.push({ cmd, parts, val: arg.slice(eq + 1) }); savePend(parts[0], ops); process.exit(0); }`,
      `if (cmd === "delete") { const parts = arg.split("."); const sec = findSec(eff(parts[0]), parts[1]); if (!sec || (parts[2] && !(parts[2] in sec.opts) && !(parts[2] in sec.lists))) process.exit(1); const ops = loadPend(parts[0]); ops.push({ cmd, parts }); savePend(parts[0], ops); process.exit(0); }`,
      `if (cmd === "commit") { fs.writeFileSync(path.join(cfgDir, arg), serializeUci(eff(arg)), { mode: 0o600 }); savePend(arg, []); process.exit(0); }`,
      `process.exit(2);`,
    ].join("\n") + "\n";
    const uciBin = join(binDir, "uci");
    writeFileSync(uciBin, stubUci, { mode: 0o700 });
    chmodSync(uciBin, 0o700);

    const baseEnv = {
      ...process.env,
      PATH: `${binDir}:/usr/bin:/bin`,
      STUB_UCI_CFG_DIR: cfgDir,
      STUB_UCI_PEND_DIR: pendDir,
      NSP_PW2_CONFIG_PATH: pw2CfgPath,
      NSP_PW2_SNAP_PARENT: snapParent,
      NSP_PW2_INIT_SCRIPT: initPath,
    };

    // 4a) Reconcile apply creates real-LF ip_lists + split ACLs without touching @global[0]
    const rRec = spawnSync("/bin/sh", [reconcilePath, "apply"], {
      env: { ...baseEnv, NSP_PASSWALL2_DAILY_APPLY: "1" },
      encoding: "utf8",
    });
    assert.equal(rRec.status, 0, rRec.stderr);

    const uciGet = (key: string) =>
      spawnSync(uciBin, ["-q", "get", key], { env: baseEnv, encoding: "utf8" });

    const relayRaw = uciGet("passwall2.nsp_shunt_live_relay_direct.ip_list").stdout.replace(/\n$/, "");
    assert.deepEqual(parsePasswall2CrLfList(relayRaw), ["192.0.2.121/32", "192.0.2.122/32"]);
    const privRaw = uciGet("passwall2.nsp_shunt_private_direct.ip_list").stdout.replace(/\n$/, "");
    assert.deepEqual(parsePasswall2CrLfList(privRaw), [...XR30_PASSWALL2_PRIVATE_DIRECT_CIDRS]);
    assert.equal(uciGet("passwall2.nsp_pw_shunt.enable_geoview_ip").stdout.trim(), "0");
    assert.equal(uciGet("passwall2.nsp_pw_shunt.nsp_shunt_private_direct").stdout.trim(), "_direct");
    assert.equal(uciGet("passwall2.nsp_acl_live_bypass.sources").status, 1);
    assert.equal(uciGet("passwall2.nsp_acl_live_src.interface").status, 1);
    assert.equal(uciGet("passwall2.nsp_acl_live_src.sources").stdout.trim(), "192.168.50.0/24");
    assert.equal(uciGet("passwall2.@global[0].enabled").stdout.trim(), "0");
    const afterRecCfg = readFileSync(pw2CfgPath, "utf8");
    assert.ok(afterRecCfg.includes("\tlist sources '192.168.50.0/24'"));
    assert.equal(afterRecCfg.includes("option sources"), false);
    const preEnableSha = sha256(afterRecCfg);

    // 4b) Enable helper refuses without explicit env opt-in
    const rNoEnv = spawnSync("/bin/sh", [enablePath, "apply"], { env: baseEnv, encoding: "utf8" });
    assert.notEqual(rNoEnv.status, 0);
    assert.equal(sha256(readFileSync(pw2CfgPath, "utf8")), preEnableSha);

    // 4c) Enable helper refuses foreign enabled acl_rule without mutating config
    writeFileSync(pw2CfgPath, afterRecCfg + "\nconfig acl_rule 'foreign_enabled'\n\toption enabled '1'\n", { mode: 0o600 });
    const rForeignAcl = spawnSync("/bin/sh", [enablePath, "apply"], {
      env: { ...baseEnv, NSP_PASSWALL2_SHARED_LAN_ENABLE: "1" },
      encoding: "utf8",
    });
    assert.notEqual(rForeignAcl.status, 0);
    assert.ok(rForeignAcl.stderr.includes("refusing_foreign_enabled_acl_rule"));
    writeFileSync(pw2CfgPath, afterRecCfg, { mode: 0o600 });

    // 4d) Enable helper applies exact 5 @global[0] switches (localhost_proxy=0) & keeps preexisting node
    const rEn = spawnSync("/bin/sh", [enablePath, "apply"], {
      env: { ...baseEnv, NSP_PASSWALL2_SHARED_LAN_ENABLE: "1" },
      encoding: "utf8",
    });
    assert.equal(rEn.status, 0, rEn.stderr);
    const snapMatch = /snapshot_dir=([^\s]+)/.exec(rEn.stdout);
    const snapDir = snapMatch?.[1];
    assert.ok(snapDir);
    assert.equal(uciGet("passwall2.@global[0].enabled").stdout.trim(), "1");
    assert.equal(uciGet("passwall2.@global[0].acl_enable").stdout.trim(), "1");
    assert.equal(uciGet("passwall2.@global[0].client_proxy").stdout.trim(), "1");
    assert.equal(uciGet("passwall2.@global[0].localhost_proxy").stdout.trim(), "0");
    assert.equal(uciGet("passwall2.@global[0].node").stdout.trim(), "nsp_pw_shunt");
    assert.equal(uciGet("passwall2.preexisting_user_node.remarks").stdout.trim(), "KeepUntouched");
    const appliedSha = sha256(readFileSync(pw2CfgPath, "utf8"));

    // 4e) Corrupt/empty snapshot refuses rollback WITHOUT writing defaults or touching passwall2
    const badSnap = join(snapParent, "bad-snap");
    mkdirSync(badSnap, { mode: 0o700 });
    writeFileSync(join(badSnap, "meta.env"), readFileSync(join(snapDir, "meta.env")));
    writeFileSync(join(badSnap, "meta.sha256"), readFileSync(join(snapDir, "meta.sha256")));
    writeFileSync(join(badSnap, "passwall2.orig"), "", { mode: 0o600 });
    writeFileSync(join(badSnap, "passwall2.orig.sha256"), readFileSync(join(snapDir, "passwall2.orig.sha256")));
    const rBadRb = spawnSync("/bin/sh", [enablePath, "rollback", badSnap], {
      env: { ...baseEnv, NSP_PASSWALL2_SHARED_LAN_ENABLE: "1" },
      encoding: "utf8",
    });
    assert.notEqual(rBadRb.status, 0);
    assert.equal(sha256(readFileSync(pw2CfgPath, "utf8")), appliedSha);

    // 4f) Valid rollback restores exact pre-enable /etc/config/passwall2 bytes & stops service
    const rRb = spawnSync("/bin/sh", [enablePath, "rollback", snapDir], {
      env: { ...baseEnv, NSP_PASSWALL2_SHARED_LAN_ENABLE: "1" },
      encoding: "utf8",
    });
    assert.equal(rRb.status, 0, rRb.stderr);
    assert.equal(sha256(readFileSync(pw2CfgPath, "utf8")), preEnableSha);
    assert.equal(uciGet("passwall2.@global[0].enabled").stdout.trim(), "0");
    assert.equal(uciGet("passwall2.preexisting_user_node.remarks").stdout.trim(), "KeepUntouched");
    assert.deepEqual(readFileSync(initLogPath, "utf8").trim().split("\n"), ["start", "stop"]);
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("Section 5.10 live-rec.sh reads managed master.layout.runtimeDir & strict E1/E2 loopback states without defaulting missing exit to wg0", () => {
  const now = new Date("2026-12-16T04:15:00.000Z");
  const baseMaster = makeSyntheticBaseMaster();
  const master = {
    ...baseMaster,
    layout: {
      ...baseMaster.layout,
      wgPrimaryInterface: "wg0",
      wgStandbyInterface: "wg1",
      runtimeDir: "/var/run/nsp-wg-roam",
    },
  };
  const composed = composeXr30MasterSupplement(
    master,
    {
      section510Observability: {
        enabled: true,
        wanInterface: "eth1",
        r1Ip: "192.0.2.121",
        r2Ip: "192.0.2.122",
        e1Ip: "198.51.100.11",
        e2Ip: "198.51.100.12",
        liveSubnetPrefix: "192.168.50.",
        fallbackGatewayIp: "192.0.2.1",
        cnProbeIp: "192.0.2.21",
        e1ProbeIp: "198.51.100.11",
        e1BackupProbeIp: "198.51.100.11",
        e2ProbeIp: "198.51.100.12",
      },
    },
    now,
  );
  const recFile = composed.files.find(
    (f) => f.relativePath === "master-supplement/5.10-observability/live-rec.sh",
  )!;
  assert.ok(recFile);
  assert.equal(recFile.referenceFilename, "live-rec.reference.sh");
  assert.ok(recFile.referenceSha256 && /^[a-f0-9]{64}$/.test(recFile.referenceSha256));
  assert.ok(recFile.content.includes('NSP_ROAM_RUNTIME_DIR="/var/run/nsp-wg-roam"'));
  assert.ok(recFile.content.includes('NSP_WG_PRIMARY_IF="wg0"'));
  assert.ok(recFile.content.includes('NSP_WG_STANDBY_IF="wg1"'));
  assert.equal(recFile.content.includes("< /var/run/wg-active.exit"), false);
  assert.equal(recFile.content.includes("< /var/run/wg-roam.state"), false);
  assert.ok(recFile.content.includes("127.0.0.1:51821) echo R1 ;;"));
  assert.ok(recFile.content.includes("127.0.0.1:51822) echo R2 ;;"));
  assert.ok(recFile.content.includes("127.0.0.1:51831) echo R1 ;;"));
  assert.ok(recFile.content.includes("127.0.0.1:51832) echo R2 ;;"));
  assert.ok(recFile.content.includes('echo "$t $mode $rel_col $ex_col $upk $dnk'));

  const workDir = realpathSync(mkdtempSync(join(tmpdir(), "nsp-510-liverec-")));
  chmodSync(workDir, 0o700);
  try {
    const recPath = join(workDir, "live-rec.sh");
    writeFileSync(recPath, recFile.content, { mode: 0o700 });
    const syntax = spawnSync("/bin/sh", ["-n", recPath], { encoding: "utf8" });
    assert.equal(syntax.status, 0, syntax.stderr);

    // Execute the exact rendered helper + state resolution block against a synthetic runtimeDir
    const helperStart = recFile.content.indexOf('NSP_ROAM_RUNTIME_DIR=');
    const helperEnd = recFile.content.indexOf("\nhousekeep() {");
    const stateStart = recFile.content.indexOf('        raw_ex=""');
    const stateEnd = recFile.content.indexOf("\n        { read tx <");
    assert.ok(helperStart >= 0 && helperEnd > helperStart && stateStart >= 0 && stateEnd > stateStart);
    const rtDir = join(workDir, "rt");
    mkdirSync(rtDir, { mode: 0o700 });
    const helperBlock = recFile.content
      .slice(helperStart, helperEnd)
      .replace('NSP_ROAM_RUNTIME_DIR="/var/run/nsp-wg-roam"', `NSP_ROAM_RUNTIME_DIR="${rtDir}"`);
    const stateBlock = recFile.content.slice(stateStart, stateEnd);
    const probeSh = `${helperBlock}\n${stateBlock}\nprintf '%s|%s|%s\\n' "$rel_col" "$ex_col" "$ex"\n`;
    const evalState = () => {
      const r = spawnSync("/bin/sh", ["-eu", "-c", probeSh], { encoding: "utf8" });
      assert.equal(r.status, 0, r.stderr);
      return r.stdout.trim();
    };

    // Missing wg-active.exit -> published cols ? / -, internal stats fallback wg0
    assert.equal(evalState(), "?|-|wg0");

    // E1 (wg0) -> reads wg-roam.state strictly
    writeFileSync(join(rtDir, "wg-active.exit"), "wg0\n", { mode: 0o600 });
    writeFileSync(join(rtDir, "wg-roam.state"), "127.0.0.1:51821\n", { mode: 0o600 });
    writeFileSync(join(rtDir, "wg-e2.state"), "127.0.0.1:51832\n", { mode: 0o600 });
    assert.equal(evalState(), "R1|wg0|wg0");
    writeFileSync(join(rtDir, "wg-roam.state"), "127.0.0.1:51822\n", { mode: 0o600 });
    assert.equal(evalState(), "R2|wg0|wg0");
    // Cross-port mismatch (51831 on E1) -> ?
    writeFileSync(join(rtDir, "wg-roam.state"), "127.0.0.1:51831\n", { mode: 0o600 });
    assert.equal(evalState(), "?|wg0|wg0");

    // E2 (wg1) -> reads wg-e2.state strictly (never borrows wg-roam.state)
    writeFileSync(join(rtDir, "wg-active.exit"), "wg1\n", { mode: 0o600 });
    writeFileSync(join(rtDir, "wg-roam.state"), "127.0.0.1:51822\n", { mode: 0o600 });
    writeFileSync(join(rtDir, "wg-e2.state"), "127.0.0.1:51831\n", { mode: 0o600 });
    assert.equal(evalState(), "R1|wg1|wg1");
    writeFileSync(join(rtDir, "wg-e2.state"), "127.0.0.1:51832\n", { mode: 0o600 });
    assert.equal(evalState(), "R2|wg1|wg1");

    // Unknown exit interface -> ? / -
    writeFileSync(join(rtDir, "wg-active.exit"), "eth1\n", { mode: 0o600 });
    assert.equal(evalState(), "?|-|wg0");
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("Sections 5.6, 5.7, and 5.10 align 95-wg-roam hotplug, wg-roam-alert, live-check, and worker passive roam events with managed runtimeDir/routeControllerPath", () => {
  const now = new Date("2026-12-20T01:15:00.000Z");
  const master = makeSyntheticBaseMaster();
  const devPub = generateWireGuardKeyPair().publicKey;
  const fnosPub = generateWireGuardKeyPair().publicKey;
  const composed = composeXr30MasterSupplement(
    master,
    {
      section56Cake: { wanUpMbit: "21mbit", ntpPrimaryHost: "ntp.ntsc.ac.cn" },
      section57Alert: {
        enabled: true,
        clientTag: "demo-xr30",
        wanInterface: "eth1",
        r1Ip: "192.0.2.121",
        r2Ip: "192.0.2.122",
        fallbackGatewayIp: "192.0.2.1",
        cnProbeIp: "223.5.5.5",
        e1ProbeIp: "10.199.11.1",
        e2ProbeIp: "10.199.22.1",
      },
      section510Observability: {
        enabled: true,
        wanInterface: "eth1",
        r1Ip: "192.0.2.121",
        r2Ip: "192.0.2.122",
        e1Ip: "198.51.100.11",
        e2Ip: "203.0.113.22",
        liveSubnetPrefix: "192.168.50.",
        fallbackGatewayIp: "192.0.2.1",
        cnProbeIp: "223.5.5.5",
        e1ProbeIp: "10.199.11.1",
        e1BackupProbeIp: "10.199.11.5",
        e2ProbeIp: "10.199.22.1",
        workerConfig: {
          enabled: true,
          clientId: "demo-xr30",
          deviceId: randomUUID(),
          orderScope: { accountId: 1, deliveryId: randomUUID(), generation: 1 },
          fnosEndpoint: "http://100.64.0.10:28462",
          env: "prod",
          receiverId: "fnos-prod-01",
          keyVersion: 1,
          deviceWorkerPublicKey: devPub,
          fnosWorkerPublicKey: fnosPub,
        },
      },
    },
    now,
  );

  const hotplug = composed.files.find((f) => f.relativePath === "master-supplement/5.6-cake/95-wg-roam")!;
  const alertSh = composed.files.find((f) => f.relativePath === "master-supplement/5.7-alert/wg-roam-alert.sh")!;
  const checkSh = composed.files.find((f) => f.relativePath === "master-supplement/5.10-observability/live-check.sh")!;
  const workerCfg = composed.files.find((f) => f.relativePath === "master-supplement/5.10-observability/worker-config.json")!;

  assert.ok(hotplug.content.includes("/usr/local/bin/wg-roam-ctl.sh init"));
  assert.ok(hotplug.content.includes("/usr/local/bin/wg-roam-ctl.sh restore"));
  assert.ok(hotplug.content.includes("/var/run/nsp-wg-roam/wg-roam-ping.pid"));
  assert.ok(hotplug.content.includes("/var/run/nsp-wg-roam/wg-probe-ping.pid"));
  assert.ok(hotplug.content.includes("/.nsp-standard-state/active-generation.json"));
  assert.equal(hotplug.content.includes("/usr/bin/wg-roam-ctl.sh"), false);
  assert.equal(hotplug.content.includes("/var/run/wg-roam-ping.pid"), false);

  assert.ok(alertSh.content.includes("/var/run/nsp-wg-roam/wg-active.exit"));
  assert.ok(alertSh.content.includes("/var/run/nsp-wg-roam/wg-roam.state"));
  assert.equal(alertSh.content.includes("cat /var/run/wg-active.exit"), false);
  assert.equal(alertSh.content.includes("cat /var/run/wg-roam.state"), false);

  assert.ok(checkSh.content.includes("/var/run/nsp-wg-roam/wg-active.exit"));
  assert.ok(checkSh.content.includes("/var/run/nsp-wg-roam/wg-roam.state"));
  assert.ok(checkSh.content.includes("/var/run/nsp-wg-roam/wg-e2.state"));
  assert.equal(checkSh.content.includes("cat /var/run/wg-active.exit"), false);

  const parsedWorker = JSON.parse(workerCfg.content) as Record<string, unknown>;
  assert.equal(parsedWorker.passive_roam_events_enabled, true);
  assert.equal(parsedWorker.passive_rec_role_witness_enabled, true);
  assert.deepEqual(parsedWorker.relay_endpoint_roles, {
    "127.0.0.1:51821": "R1",
    "127.0.0.1:51822": "R2",
    "127.0.0.1:51831": "R1",
    "127.0.0.1:51832": "R2",
  });

  const workDir = realpathSync(mkdtempSync(join(tmpdir(), "nsp-roam-align-sh-")));
  chmodSync(workDir, 0o700);
  try {
    for (const [name, body] of [
      ["95-wg-roam", hotplug.content],
      ["wg-roam-alert.sh", alertSh.content],
      ["live-check.sh", checkSh.content],
    ] as const) {
      const p = join(workDir, name);
      writeFileSync(p, body, { mode: 0o700 });
      const syn = spawnSync("/bin/sh", ["-n", p], { encoding: "utf8" });
      assert.equal(syn.status, 0, `${name} syntax check failed: ${syn.stderr}`);
    }
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});
