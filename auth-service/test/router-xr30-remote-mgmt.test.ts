import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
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
  composeXr30RemoteManagementMasterOverlay,
  composeXr30RuntimeConfigMaster,
  evaluateXr30RemoteManagementAcceptance,
  evaluateXr30RuntimeMasterReadiness,
  loadTrustedXr30RuntimeMasterProvider,
  materializeXr30StagedOrderConfigs,
  readXr30StagedBundleFilesForDelivery,
  readXr30StagedOrderReadback,
  resolveOrderStageSubdirName,
  stageXr30MaterializedConfigs,
  stageXr30RemoteManagementMasterOverlay,
  validateXr30OpkgSoftwareBaseManifest,
  XR30_ALLOWED_STAGED_RELATIVE_PATHS,
  XR30_OPKG_MANIFEST_KIND,
  XR30_REMOTE_MGMT_STAGED_RELATIVE_PATHS,
  type Xr30ComposedRuntimeMaster,
  type Xr30OpkgSoftwareBaseManifest,
  type Xr30PerOrderTemplateBindings,
} from "../src/traffic/router-runtime-master.js";
import { generateWireGuardKeyPair } from "../src/traffic/router-wg-key-pairing.js";
import {
  XR30_NATIVE_LUCI_OPENWRT_COMPARATOR_PATHS,
  XR30_REMOTE_MGMT_MANAGER_READONLY_FACTS,
  XR30_REMOTE_MGMT_MANIFEST_KIND,
  XR30_REMOTE_MGMT_REQUIRED_COMPONENTS,
  type Xr30RemoteManagementManifest,
  type Xr30RemoteMgmtArtifactEntry,
} from "../src/traffic/router-xr30-remote-mgmt.js";
import { TrafficControlDomainError } from "../src/traffic/traffic-service.js";

const sha256 = (value: string) => createHash("sha256").update(value).digest("hex");

function makeSyntheticBaseManifest(
  remoteManagement?: Xr30RemoteManagementManifest,
): Xr30OpkgSoftwareBaseManifest {
  return {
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
    ...(remoteManagement !== undefined ? { remoteManagement } : {}),
    syntheticTestOnly: true,
  };
}

function makeSyntheticRemoteManifest(options: {
  readonly includeZhCn?: boolean;
  readonly omitComponent?: Xr30RemoteMgmtArtifactEntry["name"];
  readonly omitTun?: boolean;
  readonly tunMode?: "kmod_tun" | "kernel_builtin";
  readonly overrides?: Record<string, unknown>;
} = {}): Xr30RemoteManagementManifest {
  const baseComponents: Xr30RemoteMgmtArtifactEntry[] = [
    { name: "tailscaled", opkgPackage: "tailscale", opkgVersion: "1.80.0-r1", installedPath: "/usr/sbin/tailscaled", sha256: sha256("syn-tailscaled"), sizeBytes: 19_000_000 },
    { name: "tailscale", opkgPackage: "tailscale", opkgVersion: "1.80.0-r1", installedPath: "/usr/sbin/tailscale", sha256: sha256("syn-tailscale"), sizeBytes: 11_000_000 },
    { name: "luci_base", opkgPackage: "luci-base", opkgVersion: "25.12-r1", installedPath: "/www/luci-static/resources/luci.js", sha256: sha256("syn-luci-base"), sizeBytes: 90_000 },
    { name: "uhttpd", opkgPackage: "uhttpd", opkgVersion: "2025.07-r1", installedPath: "/usr/sbin/uhttpd", sha256: sha256("syn-uhttpd"), sizeBytes: 64_000 },
    { name: "luci_app_tailscale", opkgPackage: "luci-app-tailscale", opkgVersion: "1.3.0-r7", installedPath: "/usr/share/luci/menu.d/luci-app-tailscale.json", sha256: sha256("syn-luci-ts"), sizeBytes: 2_400 },
    { name: "luci_proto_wireguard", opkgPackage: "luci-proto-wireguard", opkgVersion: "25.12-r1", installedPath: "/usr/share/luci/menu.d/luci-proto-wireguard.json", sha256: sha256("syn-luci-wg"), sizeBytes: 1_800 },
    { name: "ca_bundle", opkgPackage: "ca-bundle", opkgVersion: "20250419-r1", installedPath: "/etc/ssl/certs/ca-certificates.crt", sha256: sha256("syn-ca-bundle"), sizeBytes: 220_000 },
  ];
  const zhComponents: Xr30RemoteMgmtArtifactEntry[] = options.includeZhCn
    ? [
        { name: "luci_i18n_tailscale_zh_cn", opkgPackage: "luci-i18n-tailscale-zh-cn", installedPath: "/usr/lib/lua/luci/i18n/tailscale.zh-cn.lmo", sha256: sha256("syn-ts-zh"), sizeBytes: 4_200 },
        { name: "luci_i18n_wireguard_zh_cn", opkgPackage: "luci-i18n-wireguard-zh-cn", installedPath: "/usr/lib/lua/luci/i18n/wireguard.zh-cn.lmo", sha256: sha256("syn-wg-zh"), sizeBytes: 3_100 },
      ]
    : [];
  const components = [...baseComponents, ...zhComponents].filter((c) => c.name !== options.omitComponent);
  const tunSupport = options.omitTun
    ? undefined
    : options.tunMode === "kernel_builtin"
      ? ({ mode: "kernel_builtin", kernelVersion: "6.12.108", deviceNodePath: "/dev/net/tun" } as const)
      : ({
          mode: "kmod_tun",
          artifact: {
            name: "tun.ko",
            opkgPackage: "kmod-tun",
            opkgVersion: "6.12.108-r1",
            installedPath: "/lib/modules/6.12.108/tun.ko",
            sha256: sha256("syn-tun-ko"),
            sizeBytes: 56_000,
          },
        } as const);

  return {
    kind: XR30_REMOTE_MGMT_MANIFEST_KIND,
    board: "cmcc,xr30-emmc",
    target: "mediatek/filogic",
    arch: "aarch64",
    kernelVersion: "6.12.108",
    luciAbiRef: "kwrt-25.12-luci2-aarch64",
    provenance: {
      reviewedBy: "manager-synthetic-unit",
      reviewRef: "opkg-review/xr30-remote-20261216",
      reviewedAt: "2026-12-16T00:15:00.000Z",
      opkgOriginVerified: true,
      transportShaOnly: false,
    },
    securityBoundaries: {
      rawStateOrCredentialsExcluded: true,
      directLuciOverOwnerTailnetOnly: true,
      noPublicPortExpansion: true,
      noGenericCommandOrSshProxy: true,
    },
    ...(tunSupport !== undefined ? { tunSupport } : {}),
    components,
    ...(options.overrides ?? {}),
  } as Xr30RemoteManagementManifest;
}

function makeSyntheticOverlay(master: Xr30ComposedRuntimeMaster, nowIso: string): RouterCloneDeltaOverlay {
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
      accountId: 42,
      deliveryId: randomUUID(),
      deviceId: randomUUID(),
      generation: 7,
      configurationVersion: sha256("cfg-v1"),
      fixedGroupId: "grp-syn-rm",
      hardwareCredentialSha256: sha256("hw-cred-syn"),
      pairedKeyProofDigest: sha256("pop-digest-syn"),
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

const VALID_BINDINGS: Xr30PerOrderTemplateBindings = {
  r1Reality: { serverName: "r1-cover.demo.invalid", realityPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", shortId: "0123456789abcdef" },
  r2Reality: { serverName: "r2-cover.demo.invalid", realityPublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", shortId: "fedcba9876543210" },
  wanInterface: "eth1",
  liveClientCidr: "192.168.50.0/24",
  e1HealthProbeHost: "10.199.11.1",
  e1BackupProbeHost: "10.199.11.5",
  e2HealthProbeHost: "10.199.22.1",
};

test("Missing or partial native Tailscale/LuCI packages hold remoteReady=false, reject rax3000me/bad provenance, and keep base master feasible", () => {
  // 1. Base manifest without remoteManagement holds remoteReady=false and lists all 8 required components.
  const baseOnly = makeSyntheticBaseManifest();
  const readiness = evaluateXr30RuntimeMasterReadiness(baseOnly);
  assert.equal(readiness.status, "ready_to_compose");
  assert.equal(readiness.remoteManagement.remoteReady, false);
  assert.equal(readiness.remoteManagement.componentMatrixProven, false);
  assert.equal(readiness.remoteManagement.masterOverlayEligible, false);
  assert.equal(readiness.remoteManagement.bundledInCustomerOrderDelivery, false);
  assert.deepEqual(readiness.remoteManagement.missingRequiredComponents, XR30_REMOTE_MGMT_REQUIRED_COMPONENTS);
  assert.equal(readiness.remoteManagement.nativeLuciViews.tailscale.installed, false);
  assert.equal(readiness.remoteManagement.nativeLuciViews.wireguard.installed, false);
  assert.equal(readiness.remoteManagement.chineseTranslations.tailscaleZhCnInstalled, false);
  assert.equal(readiness.remoteManagement.chineseTranslations.wireguardZhCnInstalled, false);

  const baseMaster = composeXr30RuntimeConfigMaster(baseOnly);
  assert.throws(
    () => composeXr30RemoteManagementMasterOverlay(baseMaster),
    (err) => err instanceof TrafficControlDomainError && err.code === "router_remote_mgmt_components_incomplete",
  );

  // 2. Partial manifest (missing luci_app_tailscale OR tun_support) still holds remoteReady=false & refuses remote overlay.
  const missingTailscaleUi = composeXr30RuntimeConfigMaster(
    makeSyntheticBaseManifest(makeSyntheticRemoteManifest({ omitComponent: "luci_app_tailscale" })),
  );
  assert.equal(missingTailscaleUi.remoteManagement.remoteReady, false);
  assert.equal(missingTailscaleUi.remoteManagement.componentMatrixProven, false);
  assert.equal(missingTailscaleUi.remoteManagement.masterOverlayEligible, false);
  assert.deepEqual(missingTailscaleUi.remoteManagement.missingRequiredComponents, ["luci_app_tailscale"]);
  assert.equal(missingTailscaleUi.remoteManagement.nativeLuciViews.tailscale.installed, false);
  assert.equal(missingTailscaleUi.remoteManagement.nativeLuciViews.wireguard.installed, true);
  assert.throws(
    () => composeXr30RemoteManagementMasterOverlay(missingTailscaleUi),
    (err) => err instanceof TrafficControlDomainError && err.code === "router_remote_mgmt_components_incomplete",
  );

  const missingTun = composeXr30RuntimeConfigMaster(
    makeSyntheticBaseManifest(makeSyntheticRemoteManifest({ omitTun: true })),
  );
  assert.equal(missingTun.remoteManagement.componentMatrixProven, false);
  assert.deepEqual(missingTun.remoteManagement.missingRequiredComponents, ["tun_support"]);

  // 3. Reference screenshot board rax3000me MUST ALWAYS fail closed everywhere!
  assert.throws(
    () => validateXr30OpkgSoftwareBaseManifest(makeSyntheticBaseManifest(makeSyntheticRemoteManifest({ overrides: { board: "cmcc,rax3000me" } }))),
    (err) => err instanceof TrafficControlDomainError && err.code === "router_master_hardware_incompatible",
  );
  assert.throws(
    () => validateXr30OpkgSoftwareBaseManifest(makeSyntheticBaseManifest(makeSyntheticRemoteManifest({ overrides: { luciAbiRef: "kwrt-rax3000me-luci" } }))),
    (err) => err instanceof TrafficControlDomainError && err.code === "router_master_hardware_incompatible",
  );
  // 4. Transport-SHA-only provenance, disallowed /etc/config path, or public port expansion fail closed.
  assert.throws(
    () =>
      validateXr30OpkgSoftwareBaseManifest(
        makeSyntheticBaseManifest(
          makeSyntheticRemoteManifest({
            overrides: {
              provenance: {
                reviewedBy: "manager",
                reviewRef: "ref-1",
                reviewedAt: "2026-12-16T00:00:00.000Z",
                opkgOriginVerified: true,
                transportShaOnly: true,
              },
            },
          }),
        ),
      ),
    (err) => err instanceof TrafficControlDomainError && err.code === "router_master_provenance_unverified",
  );
  assert.throws(
    () =>
      validateXr30OpkgSoftwareBaseManifest(
        makeSyntheticBaseManifest(
          makeSyntheticRemoteManifest({
            overrides: {
              securityBoundaries: {
                rawStateOrCredentialsExcluded: true,
                directLuciOverOwnerTailnetOnly: true,
                noPublicPortExpansion: false,
                noGenericCommandOrSshProxy: true,
              },
            },
          }),
        ),
      ),
    (err) => err instanceof TrafficControlDomainError && err.code === "router_remote_mgmt_security_boundary_violated",
  );

  // Manager read-only fact contract stays strictly non-mutating.
  assert.ok(XR30_REMOTE_MGMT_MANAGER_READONLY_FACTS.length >= 5);
  assert.ok(XR30_REMOTE_MGMT_MANAGER_READONLY_FACTS.every((f) => f.mutatesDevice === false));
});

test("Separate 3-file master-owned remote overlay preserves guarded L2529-2548 procd, enabled='0' UCI, fact-based zh-cn, and keeps 7-file order bundle bit-for-bit identical", () => {
  const now = new Date("2026-12-16T00:20:00.000Z");
  const baseMaster = composeXr30RuntimeConfigMaster(makeSyntheticBaseManifest());
  const remoteMasterNoZh = composeXr30RuntimeConfigMaster(
    makeSyntheticBaseManifest(makeSyntheticRemoteManifest({ includeZhCn: false, tunMode: "kmod_tun" })),
  );
  const remoteMasterWithZh = composeXr30RuntimeConfigMaster(
    makeSyntheticBaseManifest(makeSyntheticRemoteManifest({ includeZhCn: true, tunMode: "kernel_builtin" })),
  );

  // INVARIANT: core masterSha256 and 7-file per-order bundle stay BIT-FOR-BIT IDENTICAL whether remote manifest is configured or absent!
  assert.equal(remoteMasterNoZh.masterSha256, baseMaster.masterSha256);
  assert.equal(remoteMasterWithZh.masterSha256, baseMaster.masterSha256);

  const overlay = makeSyntheticOverlay(baseMaster, now.toISOString());
  const baseOrderMat = materializeXr30StagedOrderConfigs(baseMaster, overlay, VALID_BINDINGS, now);
  const remoteOrderMat = materializeXr30StagedOrderConfigs(remoteMasterWithZh, overlay, VALID_BINDINGS, now);
  assert.equal(baseOrderMat.files.length, 7);
  assert.equal(remoteOrderMat.files.length, 7);
  assert.equal(remoteOrderMat.stageBundleSha256, baseOrderMat.stageBundleSha256);
  assert.deepEqual(
    remoteOrderMat.files.map((f) => [f.relativePath, f.mode, f.sha256]),
    baseOrderMat.files.map((f) => [f.relativePath, f.mode, f.sha256]),
  );
  assert.deepEqual(
    remoteOrderMat.files.map((f) => f.relativePath).sort(),
    [...XR30_ALLOWED_STAGED_RELATIVE_PATHS].sort(),
  );

  // Chinese translations strictly fact-based (never claimed without verified i18n opkg entries).
  assert.equal(remoteMasterNoZh.remoteManagement.chineseTranslations.tailscaleZhCnInstalled, false);
  assert.equal(remoteMasterNoZh.remoteManagement.chineseTranslations.wireguardZhCnInstalled, false);
  assert.equal(remoteMasterWithZh.remoteManagement.chineseTranslations.tailscaleZhCnInstalled, true);
  assert.equal(remoteMasterWithZh.remoteManagement.chineseTranslations.wireguardZhCnInstalled, true);
  assert.equal(remoteMasterWithZh.remoteManagement.remoteReady, false);

  // Separate master-owned 3-file overlay (no customer/account/device scope).
  const remoteOverlay = composeXr30RemoteManagementMasterOverlay(remoteMasterNoZh, now);
  assert.equal(remoteOverlay.masterOwnedOnly, true);
  assert.equal(remoteOverlay.customerScopeIncluded, false);
  assert.equal(remoteOverlay.bundledInCustomerOrderDelivery, false);
  assert.equal(remoteOverlay.stagedOnly, true);
  assert.equal(remoteOverlay.activated, false);
  assert.equal(remoteOverlay.remoteReady, false);
  assert.equal(remoteOverlay.files.length, 3);
  assert.deepEqual(
    remoteOverlay.files.map((f) => f.relativePath),
    [...XR30_REMOTE_MGMT_STAGED_RELATIVE_PATHS],
  );

  const uci = remoteOverlay.files.find((f) => f.relativePath === "remote-mgmt/config/tailscale")!;
  const procd = remoteOverlay.files.find((f) => f.relativePath === "remote-mgmt/init.d/tailscale")!;
  const cap = remoteOverlay.files.find((f) => f.relativePath === "remote-mgmt/native-capability.json")!;

  // UCI matches original 1.3.0-r7 form.NamedSection('settings','config') with enabled='0', port 41641, config_path /etc/tailscale.
  assert.ok(uci.content.includes("config config 'settings'"));
  assert.equal(uci.content.includes("config settings 'settings'"), false);
  assert.ok(uci.content.includes("option enabled '0'"));
  assert.ok(uci.content.includes("option port '41641'"));
  assert.ok(uci.content.includes("option config_path '/etc/tailscale'"));
  assert.equal(/authkey|tskey-|nodekey|tailscaled\.state/i.test(uci.content), false);

  // Procd preserves L2529-2548 minimal shape AND guards dry/prepared mode + running daemon BEFORE --cleanup/start.
  assert.ok(procd.content.startsWith("#!/bin/sh /etc/rc.common\n"));
  assert.ok(procd.content.includes("START=90"));
  assert.ok(procd.content.includes("USE_PROCD=1"));
  assert.ok(procd.content.includes("mkdir -p /etc/tailscale"));
  assert.ok(procd.content.includes("/usr/sbin/tailscaled --cleanup >/dev/null 2>&1"));
  assert.ok(procd.content.includes("procd_open_instance instance1"));
  assert.equal(procd.content.includes("procd_open_instance tailscaled"), false);
  assert.ok(procd.content.includes("procd_set_param command /usr/sbin/tailscaled --port 41641 --state /etc/tailscale/tailscaled.state"));
  assert.ok(procd.content.includes("procd_set_param respawn 3600 5 0"));
  assert.ok(procd.content.includes("procd_set_param stdout 0"));
  assert.ok(procd.content.includes("procd_set_param stderr 0"));
  assert.ok(procd.content.includes("procd_close_instance"));
  const dryGuardIdx = procd.content.indexOf("NSP_TAILSCALE_DRY_PREPARE");
  const pidGuardIdx = procd.content.indexOf("pidof tailscaled");
  const cleanupIdx = procd.content.indexOf("/usr/sbin/tailscaled --cleanup");
  assert.ok(dryGuardIdx > 0 && pidGuardIdx > 0 && dryGuardIdx < cleanupIdx && pidGuardIdx < cleanupIdx);
  assert.equal(/tailscale up|--authkey|tskey-/i.test(procd.content), false);

  // Capability JSON binds master provenance ONLY, wg0/wg1/wg_probe read-only, zero customer fields, zero rax3000me.
  const capJson = JSON.parse(cap.content) as Record<string, unknown>;
  assert.equal(capJson.masterOwnedOnly, true);
  assert.equal(capJson.customerScopeIncluded, false);
  assert.equal("scope" in capJson, false);
  assert.equal("accountId" in capJson, false);
  assert.equal("deviceId" in capJson, false);
  assert.equal(cap.content.toLowerCase().includes("rax3000me"), false);
  const wgStatus = capJson.wireguardLuciStatus as { nativeLuci: { interfaces: string[]; readOnly: boolean; exposesPrivateKeys: boolean; substitutePageAllowed: boolean } };
  assert.deepEqual(wgStatus.nativeLuci.interfaces, ["wg0", "wg1", "wg_probe"]);
  assert.equal(wgStatus.nativeLuci.readOnly, true);
  assert.equal(wgStatus.nativeLuci.exposesPrivateKeys, false);
  assert.equal(wgStatus.nativeLuci.substitutePageAllowed, false);

  // Stage ONLY into separate private 0700 master prep area; refuse /etc and customer order-* dir; keep 7-file readback intact!
  const credDir = realpathSync(mkdtempSync(join(tmpdir(), "nsp-rm-cred-")));
  const orderStageRoot = realpathSync(mkdtempSync(join(tmpdir(), "nsp-rm-order-root-")));
  const masterPrepRoot = realpathSync(mkdtempSync(join(tmpdir(), "nsp-rm-master-prep-")));
  for (const d of [credDir, orderStageRoot, masterPrepRoot]) chmodSync(d, 0o700);
  try {
    // Stage 7-file order under provider with verified remote manifest -> readback & delivery MUST remain exact 7 files!
    const manifestPath = join(credDir, "manifest.json");
    const manifestText = JSON.stringify(makeSyntheticBaseManifest(makeSyntheticRemoteManifest({ includeZhCn: false })), null, 2) + "\n";
    writeFileSync(manifestPath, manifestText, { mode: 0o600 });
    chmodSync(manifestPath, 0o600);
    writeFileSync(
      join(credDir, "router_xr30_runtime_master"),
      JSON.stringify({ manifestPath, manifestSha256: sha256(manifestText), stagingRoot: orderStageRoot }),
      { mode: 0o600 },
    );
    chmodSync(join(credDir, "router_xr30_runtime_master"), 0o600);
    const provider = loadTrustedXr30RuntimeMasterProvider(credDir);

    const orderParent = join(orderStageRoot, resolveOrderStageSubdirName(overlay.scope));
    mkdirSync(orderParent, { mode: 0o700 });
    chmodSync(orderParent, 0o700);
    const orderStageRes = stageXr30MaterializedConfigs(remoteOrderMat, { stageRoot: orderParent });
    assert.equal(orderStageRes.fileCount, 7);
    const orderRb = readXr30StagedOrderReadback(provider, overlay.scope);
    assert.ok(orderRb && orderRb.status === "staged_readback_verified" && orderRb.fileCount === 7);
    const deliveryFiles = readXr30StagedBundleFilesForDelivery(provider, {
      ...overlay.scope,
      expectedStageBundleSha256: remoteOrderMat.stageBundleSha256,
    });
    assert.equal(deliveryFiles.files.length, 7);

    // Master remote overlay refuses active /etc and refuses customer order dir!
    assert.throws(
      () => stageXr30RemoteManagementMasterOverlay(remoteMasterNoZh, { masterPrepRoot: "/etc", now }),
      (err) => err instanceof TrafficControlDomainError && err.code === "router_stage_active_system_path_forbidden",
    );
    assert.throws(
      () => stageXr30RemoteManagementMasterOverlay(remoteMasterNoZh, { masterPrepRoot: orderParent, now }),
      (err) => err instanceof TrafficControlDomainError && err.code === "router_remote_mgmt_customer_order_dir_forbidden",
    );

    // Master remote overlay stages exact 3 inert files into masterPrepRoot and is idempotent on repeat!
    const masterStage = stageXr30RemoteManagementMasterOverlay(remoteMasterNoZh, { masterPrepRoot, now });
    assert.equal(masterStage.status, "staged");
    assert.equal(masterStage.fileCount, 3);
    assert.equal(masterStage.remoteReady, false);
    assert.equal(masterStage.bundledInCustomerOrderDelivery, false);
    assert.equal(existsSync(join(masterPrepRoot, "remote-mgmt/config/tailscale")), true);
    assert.equal(existsSync(join(masterPrepRoot, "remote-mgmt/init.d/tailscale")), true);
    assert.equal(existsSync(join(masterPrepRoot, "remote-mgmt/native-capability.json")), true);
    assert.equal(existsSync(join(masterPrepRoot, "stage-manifest.json")), false);

    const repeat = stageXr30RemoteManagementMasterOverlay(remoteMasterNoZh, {
      masterPrepRoot,
      now: new Date("2026-12-16T00:25:00.000Z"),
    });
    assert.equal(repeat.status, "idempotent_noop");

    // Changing remote-mgmt content (e.g., adding zh-cn i18n) conflicts without overwriting existing bytes!
    const origProcd = readFileSync(join(masterPrepRoot, "remote-mgmt/init.d/tailscale"), "utf8");
    assert.throws(
      () => stageXr30RemoteManagementMasterOverlay(remoteMasterWithZh, { masterPrepRoot, now }),
      (err) => err instanceof TrafficControlDomainError && err.code === "router_stage_existing_conflict",
    );
    assert.equal(readFileSync(join(masterPrepRoot, "remote-mgmt/init.d/tailscale"), "utf8"), origProcd);
  } finally {
    rmSync(credDir, { recursive: true, force: true });
    rmSync(orderStageRoot, { recursive: true, force: true });
    rmSync(masterPrepRoot, { recursive: true, force: true });
  }
});

test("Remote management acceptance strictly separates component matrix, local daemon/LuCI runtime, and owner interactive tailnet reachability", () => {
  const verifiedMaster = composeXr30RuntimeConfigMaster(makeSyntheticBaseManifest(makeSyntheticRemoteManifest()));
  const missingMaster = composeXr30RuntimeConfigMaster(makeSyntheticBaseManifest());

  const validLocalRuntime = {
    masterSha256: verifiedMaster.masterSha256,
    board: "cmcc,xr30-emmc" as const,
    tailscaledRunning: true,
    tailscaledUdpPort: 41641,
    uhttpdLuciListening: true,
    nativeTailscaleLuciMenuPresent: true,
    nativeWireguardStatusViewPresent: true,
    wireguardInterfacesObserved: ["wg0", "wg1", "wg_probe"],
    wireguardPrivateKeysExposed: false,
    dryPrepareLeftLiveStateUntouched: true,
    observedAt: "2026-12-16T00:30:00.000Z",
  };
  const validOwnerSession = {
    masterSha256: verifiedMaster.masterSha256,
    board: "cmcc,xr30-emmc" as const,
    explicitPerDeviceEnableConfirmed: true,
    uniquePerDeviceNodeName: "xr30-unit-01",
    ownerInteractiveAuthCompleted: true,
    automatedLoginUsed: false,
    ownerTailnetAclVerified: true,
    remoteLuciSessionReachableOverTailnet: true,
    publicPortExpansionObserved: false,
    verifiedBy: "manager-field-review",
    verifiedAt: "2026-12-16T00:35:00.000Z",
  };

  // Local daemon Running + LuCI listening alone MUST NOT mark remoteReady=true!
  const localOnly = evaluateXr30RemoteManagementAcceptance({
    masterSha256: verifiedMaster.masterSha256,
    remoteManagement: verifiedMaster.remoteManagement,
    localRuntime: validLocalRuntime,
  });
  assert.equal(localOnly.remoteReady, false);
  assert.equal(localOnly.localDaemonAndLuciRuntimeProven, true);
  assert.equal(localOnly.ownerAuthAndTailnetReachabilityProven, false);
  assert.equal(localOnly.status, "blocked_owner_auth_or_tailnet_reachability_unproven");

  // Missing package holds remoteReady=false even if local + owner proofs are provided!
  const missingPkg = evaluateXr30RemoteManagementAcceptance({
    masterSha256: missingMaster.masterSha256,
    remoteManagement: missingMaster.remoteManagement,
    localRuntime: validLocalRuntime,
    ownerTailnetSession: validOwnerSession,
  });
  assert.equal(missingPkg.remoteReady, false);
  assert.equal(missingPkg.status, "blocked_missing_native_components");

  // Automated login or public port expansion fails closed!
  const autoLogin = evaluateXr30RemoteManagementAcceptance({
    masterSha256: verifiedMaster.masterSha256,
    remoteManagement: verifiedMaster.remoteManagement,
    localRuntime: validLocalRuntime,
    ownerTailnetSession: { ...validOwnerSession, automatedLoginUsed: true },
  });
  assert.equal(autoLogin.remoteReady, false);

  const publicExpanded = evaluateXr30RemoteManagementAcceptance({
    masterSha256: verifiedMaster.masterSha256,
    remoteManagement: verifiedMaster.remoteManagement,
    localRuntime: validLocalRuntime,
    ownerTailnetSession: { ...validOwnerSession, publicPortExpansionObserved: true },
  });
  assert.equal(publicExpanded.remoteReady, false);

  // Only all three independent layers verified for exact cmcc,xr30-emmc + masterSha256 yields remoteReady=true.
  const full = evaluateXr30RemoteManagementAcceptance({
    masterSha256: verifiedMaster.masterSha256,
    remoteManagement: verifiedMaster.remoteManagement,
    localRuntime: validLocalRuntime,
    ownerTailnetSession: validOwnerSession,
  });
  assert.equal(full.remoteReady, true);
  assert.equal(full.status, "remote_luci_over_tailnet_verified");
});

test("Supports exact tailscale relative symlink CLI, same-package luci-app-tailscale zh-cn .lmo, non-uhttpd native nginx LuCI, and native WireGuard/Tailscale ACL comparator validation while preserving 7-file order envelope", () => {
  // Comparator metadata stays explicitly reference-only, never confirmed target installed files.
  assert.equal(XR30_NATIVE_LUCI_OPENWRT_COMPARATOR_PATHS.comparatorReferenceOnly, true);
  assert.equal(XR30_NATIVE_LUCI_OPENWRT_COMPARATOR_PATHS.confirmedTargetInstalledFiles, false);

  const daemonSha = sha256("syn-tailscaled-1.104.1-r1");
  const daemonSize = 19_123_456;
  const tsMenuSha = sha256("syn-ts-menu");
  const wgMenuSha = sha256("syn-wg-menu");

  const buildCompatManifest = (
    patch: Partial<{
      cliEntry: Xr30RemoteMgmtArtifactEntry;
      zhEntry: Xr30RemoteMgmtArtifactEntry;
      httpEntry: Xr30RemoteMgmtArtifactEntry;
      nativeEvidence: Xr30RemoteManagementManifest["nativeEvidence"];
    }> = {},
  ): Xr30RemoteManagementManifest => ({
    kind: XR30_REMOTE_MGMT_MANIFEST_KIND,
    board: "cmcc,xr30-emmc",
    target: "mediatek/filogic",
    arch: "aarch64",
    kernelVersion: "6.12.108",
    luciAbiRef: "kwrt-25.12-luci2-aarch64",
    provenance: {
      reviewedBy: "manager-synthetic-compat",
      reviewRef: "opkg-review/xr30-compat-20261216",
      reviewedAt: "2026-12-16T00:50:00.000Z",
      opkgOriginVerified: true,
      transportShaOnly: false,
    },
    securityBoundaries: {
      rawStateOrCredentialsExcluded: true,
      directLuciOverOwnerTailnetOnly: true,
      noPublicPortExpansion: true,
      noGenericCommandOrSshProxy: true,
    },
    tunSupport: { mode: "kernel_builtin", kernelVersion: "6.12.108", deviceNodePath: "/dev/net/tun" },
    components: [
      { name: "tailscaled", opkgPackage: "tailscale", opkgVersion: "1.104.1-r1", installedPath: "/usr/sbin/tailscaled", sha256: daemonSha, sizeBytes: daemonSize },
      patch.cliEntry ?? {
        name: "tailscale",
        opkgPackage: "tailscale",
        opkgVersion: "1.104.1-r1",
        installedPath: "/usr/sbin/tailscale",
        entryKind: "relative_symlink",
        symlinkTarget: "tailscaled",
        resolvedPayloadRelation: "same_as_tailscaled_payload",
        sha256: daemonSha,
        sizeBytes: daemonSize,
      },
      { name: "luci_base", opkgPackage: "luci-base", opkgVersion: "25.12-r1", installedPath: "/www/luci-static/resources/luci.js", sha256: sha256("syn-luci-base"), sizeBytes: 90_000 },
      patch.httpEntry ?? {
        name: "luci_http_server",
        opkgPackage: "nginx-ssl",
        opkgVersion: "1.26.1-r2",
        installedPath: "/usr/sbin/nginx",
        sha256: sha256("syn-nginx-ssl"),
        sizeBytes: 1_120_000,
      },
      { name: "luci_app_tailscale", opkgPackage: "luci-app-tailscale", opkgVersion: "1.3.0-r7", installedPath: "/usr/share/luci/menu.d/luci-app-tailscale.json", sha256: tsMenuSha, sizeBytes: 2_400 },
      patch.zhEntry ?? {
        name: "luci_i18n_tailscale_zh_cn",
        opkgPackage: "luci-app-tailscale",
        opkgVersion: "1.3.0-r7",
        installedPath: "/usr/lib/lua/luci/i18n/tailscale.zh-cn.lmo",
        sha256: sha256("syn-ts-zh-lmo"),
        sizeBytes: 4_300,
      },
      { name: "luci_proto_wireguard", opkgPackage: "luci-proto-wireguard", opkgVersion: "25.12-r1", installedPath: "/usr/share/luci/menu.d/luci-proto-wireguard.json", sha256: wgMenuSha, sizeBytes: 1_800 },
      { name: "ca_bundle", opkgPackage: "ca-bundle", opkgVersion: "20250419-r1", installedPath: "/etc/ssl/certs/ca-certificates.crt", sha256: sha256("syn-ca-bundle"), sizeBytes: 220_000 },
    ],
    nativeEvidence: patch.nativeEvidence ?? {
      tailscale: {
        menu: { installedPath: "/usr/share/luci/menu.d/luci-app-tailscale.json", sha256: tsMenuSha, sizeBytes: 2_400 },
        views: [
          { installedPath: "/www/luci-static/resources/view/tailscale/setting.js", sha256: sha256("v-set"), sizeBytes: 4_100 },
          { installedPath: "/www/luci-static/resources/view/tailscale/interface.js", sha256: sha256("v-if"), sizeBytes: 3_900 },
          { installedPath: "/www/luci-static/resources/view/tailscale/log.js", sha256: sha256("v-log"), sizeBytes: 2_800 },
        ],
        rpcdAcl: { installedPath: "/usr/share/rpcd/acl.d/luci-app-tailscale.json", sha256: sha256("ts-acl"), sizeBytes: 900 },
        helper: { installedPath: "/usr/sbin/tailscale_helper", sha256: sha256("ts-helper"), sizeBytes: 3_200 },
        menuNode: "admin/vpn/tailscale",
        aclName: "luci-app-tailscale",
        uciConfig: "tailscale",
      },
      wireguard: {
        menu: { installedPath: "/usr/share/luci/menu.d/luci-proto-wireguard.json", sha256: wgMenuSha, sizeBytes: 1_800 },
        statusView: { installedPath: "/www/luci-static/resources/view/wireguard/status.js", sha256: sha256("wg-status"), sizeBytes: 5_200 },
        protocolScript: { installedPath: "/www/luci-static/resources/protocol/wireguard.js", sha256: sha256("wg-proto"), sizeBytes: 6_100 },
        rpcdUcode: { installedPath: "/usr/share/rpcd/ucode/luci.wireguard", sha256: sha256("wg-ucode"), sizeBytes: 4_800 },
        rpcdAcl: { installedPath: "/usr/share/rpcd/acl.d/luci-wireguard.json", sha256: sha256("wg-acl"), sizeBytes: 850 },
        menuNode: "admin/status/wireguard",
        viewRef: "wireguard/status",
        aclName: "luci-proto-wireguard",
        uciConfig: "network",
        rpcdStatusMethod: "getWgInstances",
      },
    },
  });

  // 1. Valid relative symlink CLI + same-package zh-cn .lmo + native nginx LuCI + native WG/TS ACL evidence passes;
  //    remoteReady remains false, and 7-file order envelope remains bit-for-bit identical!
  const baseMaster = composeXr30RuntimeConfigMaster(makeSyntheticBaseManifest());
  const compatMaster = composeXr30RuntimeConfigMaster(makeSyntheticBaseManifest(buildCompatManifest()));
  assert.equal(compatMaster.masterSha256, baseMaster.masterSha256);
  assert.equal(compatMaster.remoteManagement.componentMatrixProven, true);
  assert.equal(compatMaster.remoteManagement.masterOverlayEligible, true);
  assert.equal(compatMaster.remoteManagement.remoteReady, false);
  assert.equal(compatMaster.remoteManagement.luciHttpServer, "nginx");
  assert.equal(compatMaster.remoteManagement.tailscaleCliEntryKind, "relative_symlink");
  assert.equal(compatMaster.remoteManagement.chineseTranslations.tailscaleZhCnInstalled, true);
  assert.equal(compatMaster.remoteManagement.chineseTranslations.wireguardZhCnInstalled, false);
  assert.equal(compatMaster.remoteManagement.nativeLuciViews.tailscale.fullMenuAclRpcEvidenceVerified, true);
  assert.equal(compatMaster.remoteManagement.nativeLuciViews.wireguard.fullMenuAclRpcEvidenceVerified, true);

  const now = new Date("2026-12-16T00:52:00.000Z");
  const overlay = makeSyntheticOverlay(compatMaster, now.toISOString());
  const orderMat = materializeXr30StagedOrderConfigs(compatMaster, overlay, VALID_BINDINGS, now);
  assert.equal(orderMat.files.length, 7);

  // 2. Non-uhttpd nginx LuCI acceptance works without uhttpd, still enforces separate owner tailnet proof & server match.
  const nginxLocal = {
    masterSha256: compatMaster.masterSha256,
    board: "cmcc,xr30-emmc" as const,
    tailscaledRunning: true,
    tailscaledUdpPort: 41641,
    luciHttpListening: true,
    luciHttpServer: "nginx" as const,
    nativeTailscaleLuciMenuPresent: true,
    nativeWireguardStatusViewPresent: true,
    wireguardInterfacesObserved: ["wg0", "wg1", "wg_probe"],
    wireguardPrivateKeysExposed: false,
    dryPrepareLeftLiveStateUntouched: true,
    observedAt: "2026-12-16T00:53:00.000Z",
  };
  const ownerProof = {
    masterSha256: compatMaster.masterSha256,
    board: "cmcc,xr30-emmc" as const,
    explicitPerDeviceEnableConfirmed: true,
    uniquePerDeviceNodeName: "xr30-nginx-01",
    ownerInteractiveAuthCompleted: true,
    automatedLoginUsed: false,
    ownerTailnetAclVerified: true,
    remoteLuciSessionReachableOverTailnet: true,
    publicPortExpansionObserved: false,
    verifiedBy: "manager-field-review",
    verifiedAt: "2026-12-16T00:54:00.000Z",
  };
  assert.equal(
    evaluateXr30RemoteManagementAcceptance({
      masterSha256: compatMaster.masterSha256,
      remoteManagement: compatMaster.remoteManagement,
      localRuntime: nginxLocal,
    }).remoteReady,
    false,
  );
  assert.equal(
    evaluateXr30RemoteManagementAcceptance({
      masterSha256: compatMaster.masterSha256,
      remoteManagement: compatMaster.remoteManagement,
      localRuntime: { ...nginxLocal, luciHttpServer: "uhttpd" },
      ownerTailnetSession: ownerProof,
    }).remoteReady,
    false,
  );
  assert.equal(
    evaluateXr30RemoteManagementAcceptance({
      masterSha256: compatMaster.masterSha256,
      remoteManagement: compatMaster.remoteManagement,
      localRuntime: nginxLocal,
      ownerTailnetSession: ownerProof,
    }).remoteReady,
    true,
  );

  // 3. Relative symlink negative cases: absolute target, traversal, different target, or false separate ELF SHA rejected!
  for (const badTarget of ["/usr/sbin/tailscaled", "../sbin/tailscaled", "busybox"]) {
    assert.throws(
      () =>
        validateXr30OpkgSoftwareBaseManifest(
          makeSyntheticBaseManifest(
            buildCompatManifest({
              cliEntry: {
                name: "tailscale",
                opkgPackage: "tailscale",
                opkgVersion: "1.104.1-r1",
                installedPath: "/usr/sbin/tailscale",
                entryKind: "relative_symlink",
                symlinkTarget: badTarget,
                resolvedPayloadRelation: "same_as_tailscaled_payload",
                sha256: daemonSha,
                sizeBytes: daemonSize,
              },
            }),
          ),
        ),
      (err) => err instanceof TrafficControlDomainError && err.code === "router_remote_mgmt_symlink_target_invalid",
    );
  }
  assert.throws(
    () =>
      validateXr30OpkgSoftwareBaseManifest(
        makeSyntheticBaseManifest(
          buildCompatManifest({
            cliEntry: {
              name: "tailscale",
              opkgPackage: "tailscale",
              opkgVersion: "1.104.1-r1",
              installedPath: "/usr/sbin/tailscale",
              entryKind: "relative_symlink",
              symlinkTarget: "tailscaled",
              resolvedPayloadRelation: "same_as_tailscaled_payload",
              sha256: sha256("false-separate-elf"),
              sizeBytes: 11_000_000,
            },
          }),
        ),
      ),
    (err) => err instanceof TrafficControlDomainError && err.code === "router_remote_mgmt_symlink_payload_mismatch",
  );

  // 4. Same-package Chinese .lmo negative cases: unrelated .lmo path or mismatched parent package version rejected!
  assert.throws(
    () =>
      validateXr30OpkgSoftwareBaseManifest(
        makeSyntheticBaseManifest(
          buildCompatManifest({
            zhEntry: {
              name: "luci_i18n_tailscale_zh_cn",
              opkgPackage: "luci-app-tailscale",
              opkgVersion: "1.3.0-r7",
              installedPath: "/usr/lib/lua/luci/i18n/unrelated.zh-cn.lmo",
              sha256: sha256("bad-lmo"),
              sizeBytes: 1_000,
            },
          }),
        ),
      ),
    (err) => err instanceof TrafficControlDomainError && err.code === "router_remote_mgmt_artifact_path_disallowed",
  );
  assert.throws(
    () =>
      validateXr30OpkgSoftwareBaseManifest(
        makeSyntheticBaseManifest(
          buildCompatManifest({
            zhEntry: {
              name: "luci_i18n_tailscale_zh_cn",
              opkgPackage: "luci-app-tailscale",
              opkgVersion: "1.3.0-r6",
              installedPath: "/usr/lib/lua/luci/i18n/tailscale.zh-cn.lmo",
              sha256: sha256("ver-mismatch"),
              sizeBytes: 4_300,
            },
          }),
        ),
      ),
    (err) => err instanceof TrafficControlDomainError && err.code === "router_remote_mgmt_i18n_parent_mismatch",
  );

  // 5. Native WireGuard ACL negative case: wrong RPCD ACL path rejected!
  assert.throws(
    () =>
      validateXr30OpkgSoftwareBaseManifest(
        makeSyntheticBaseManifest(
          buildCompatManifest({
            nativeEvidence: {
              wireguard: {
                menu: { installedPath: "/usr/share/luci/menu.d/luci-proto-wireguard.json", sha256: wgMenuSha, sizeBytes: 1_800 },
                statusView: { installedPath: "/www/luci-static/resources/view/wireguard/status.js", sha256: sha256("wg-status"), sizeBytes: 5_200 },
                protocolScript: { installedPath: "/www/luci-static/resources/protocol/wireguard.js", sha256: sha256("wg-proto"), sizeBytes: 6_100 },
                rpcdUcode: { installedPath: "/usr/share/rpcd/ucode/luci.wireguard", sha256: sha256("wg-ucode"), sizeBytes: 4_800 },
                rpcdAcl: { installedPath: "/usr/share/rpcd/acl.d/luci-proto-wireguard.json", sha256: sha256("wrong-acl-path"), sizeBytes: 850 },
                menuNode: "admin/status/wireguard",
                viewRef: "wireguard/status",
                aclName: "luci-proto-wireguard",
                uciConfig: "network",
                rpcdStatusMethod: "getWgInstances",
              },
            },
          }),
        ),
      ),
    (err) => err instanceof TrafficControlDomainError && err.code === "router_remote_mgmt_native_evidence_invalid",
  );

  // 6. Real OpenWrt snapshot tilde versions (e.g. 27.263.71925~9c6642b, 26.326.69129~cb87fe6) validate cleanly,
  //    while target index luci-app-tailscale 2.0.4-r9 (differs from original 1.3.0-r7) stays parity-unverified!
  const snapshotBase = buildCompatManifest();
  const mismatchManifest: Xr30RemoteManagementManifest = {
    ...snapshotBase,
    components: snapshotBase.components
      .filter((c) => c.name !== "luci_i18n_tailscale_zh_cn")
      .map((c) => {
        if (c.name === "luci_base") return { ...c, opkgVersion: "27.263.71925~9c6642b" };
        if (c.name === "luci_proto_wireguard") return { ...c, opkgVersion: "26.326.69129~cb87fe6" };
        if (c.name === "luci_app_tailscale") return { ...c, opkgVersion: "2.0.4-r9" };
        if (c.name === "luci_http_server") return { ...c, opkgVersion: "1.26.3-r4" };
        return c;
      }),
  };
  const mismatchMaster = composeXr30RuntimeConfigMaster(makeSyntheticBaseManifest(mismatchManifest));
  assert.equal(mismatchMaster.remoteManagement.luciAppTailscaleParityStatus, "version_mismatch_unverified");
  assert.equal(mismatchMaster.remoteManagement.componentMatrixProven, false);
  assert.equal(mismatchMaster.remoteManagement.masterOverlayEligible, false);
  assert.equal(mismatchMaster.remoteManagement.remoteReady, false);
  assert.ok(mismatchMaster.remoteManagement.missingRequiredComponents.includes("luci_app_tailscale_version_parity_unverified"));
  assert.throws(
    () => composeXr30RemoteManagementMasterOverlay(mismatchMaster),
    (err) => err instanceof TrafficControlDomainError && err.code === "router_remote_mgmt_components_incomplete",
  );
});
