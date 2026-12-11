import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import {
  applyAdminNodePendingRoutesNow,
  bytesToGiBString,
  deleteAdminResidentialExit,
  deliverAdminTrafficAccountToBuyer,
  detectAdminResidentialExitEgressIp,
  extractAdminResidentialExits,
  formatBytesGiB,
  generateAdminResidentialInitScript,
  generateAdminTrafficSubToken,
  GIB_BYTES,
  gibToBytes,
  groupSelectedCandidatesForImport,
  importAdminResidentialExits,
  inspectAdminResidentialExitsIpIntel,
  patchAdminResidentialExitHost,
  patchAdminResidentialExitMeta,
  patchAdminTrafficBinding,
  PENDING_SERVICE_PREFILL_STORAGE_KEY,
  probeAdminResidentialExits,
  putAdminResidentialExitNote,
  replaceAdminResidentialExitEndpoint,
  rollbackAdminNodeRoutingSnapshot,
  searchAdminTrafficClientsAcrossNodes,
  suggestClientEmail,
  switchAdminNon443BindingPortExit,
  syncAdminResidentialExitToNodes,
  topupAdminTrafficAccount,
  type AdminScanCandidate,
  type CandidateDraftEdit,
} from "../app/lib/admin-traffic-api.ts";
import { createTsxLoader } from "./support/tsxModules.ts";
import { en } from "../app/i18n/en.ts";
import { zh } from "../app/i18n/zh.ts";

const CJK = /[㐀-鿿！-｠]/;

function sampleCandidate(
  overrides: Partial<AdminScanCandidate> & {
    readonly candidateId: string;
    readonly nodeId: number;
    readonly clientEmail: string;
    readonly suggestedAccountKey: string;
  },
): AdminScanCandidate {
  return {
    nodeCode: `relay-0${overrides.nodeId}`,
    nodeLabel: "演示节点 · 非报价",
    billingMultiplier: 2,
    inboundId: 1,
    inboundPort: 443,
    inboundProtocol: "vless",
    inboundRemark: "演示入站",
    clientUuid: "00000000-0000-4000-8000-000000000001",
    subId: "demosub",
    remoteEnabled: true,
    rawUp: 10 * GIB_BYTES,
    rawDown: 20 * GIB_BYTES,
    currentUsed2xBytes: 60 * GIB_BYTES,
    suggestedQuota2xBytes: 1000 * GIB_BYTES,
    suggestedEndsAt: "2027-01-10T00:00:00.000Z",
    suggestedDisplayName: overrides.suggestedAccountKey,
    suggestedRole: "live",
    suggestedIsLiveProtected: true,
    warnings: [],
    ...overrides,
  };
}

test("GiB formatting and conversion helpers preserve 2X byte precision", () => {
  assert.equal(gibToBytes(1000), 1000 * GIB_BYTES);
  assert.equal(bytesToGiBString(1000 * GIB_BYTES), "1000");
  assert.equal(formatBytesGiB(1000 * GIB_BYTES), "1000 GiB");
  assert.equal(formatBytesGiB(12.5 * GIB_BYTES), "12.5 GiB");
  assert.equal(formatBytesGiB(0), "0.0 GiB");
});

test("groupSelectedCandidatesForImport pools matching accountKey legs and excludes unchecked stale legs", () => {
  const candidates: AdminScanCandidate[] = [
    sampleCandidate({
      candidateId: "1:live-alpha-01",
      nodeId: 1,
      clientEmail: "live-alpha-01",
      suggestedAccountKey: "alpha",
      suggestedRole: "live",
    }),
    sampleCandidate({
      candidateId: "1:app-alpha-01",
      nodeId: 1,
      clientEmail: "app-alpha-01",
      suggestedAccountKey: "alpha",
      suggestedRole: "app",
      suggestedQuota2xBytes: 0,
    }),
    sampleCandidate({
      candidateId: "2:live-alpha-01",
      nodeId: 2,
      clientEmail: "live-alpha-01",
      suggestedAccountKey: "alpha",
      warnings: ["multi_node_same_key"],
    }),
  ];

  const edits: Record<string, CandidateDraftEdit> = {
    "1:live-alpha-01": {
      selected: true,
      accountKey: "alpha",
      displayName: "演示客户 Alpha · 非报价",
      quotaGiB: "1000",
      role: "live",
      isLiveProtected: true,
    },
    "1:app-alpha-01": {
      selected: true,
      accountKey: "alpha",
      displayName: "演示客户 Alpha · 非报价",
      quotaGiB: "0",
      role: "app",
      isLiveProtected: false,
    },
    // Unchecked historical stale leg on node 2 must NOT be imported!
    "2:live-alpha-01": {
      selected: false,
      accountKey: "alpha",
      displayName: "alpha",
      quotaGiB: "1000",
      role: "live",
      isLiveProtected: true,
    },
  };

  const groups = groupSelectedCandidatesForImport(candidates, edits, true);
  assert.equal(groups.length, 1);
  assert.equal(groups[0]?.accountKey, "alpha");
  assert.equal(groups[0]?.monthlyQuotaBytes, 1000 * GIB_BYTES);
  assert.equal(groups[0]?.isLiveProtected, true);
  assert.deepEqual(groups[0]?.bindings, [
    { nodeId: 1, clientEmail: "live-alpha-01", role: "live" },
    { nodeId: 1, clientEmail: "app-alpha-01", role: "app" },
  ]);
});

test("topupAdminTrafficAccount sends same-origin credentials and X-CSRF-Token header", async () => {
  const originalFetch = globalThis.fetch;
  let seenUrl: unknown;
  let seenInit: RequestInit | undefined;
  globalThis.fetch = (async (url, init) => {
    seenUrl = url;
    seenInit = init;
    return new Response(
      JSON.stringify({
        account: {
          id: 42,
          accountKey: "demo-01",
          displayName: "Demo 01",
        },
      }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    );
  }) as typeof fetch;

  try {
    await topupAdminTrafficAccount("csrf-demo-123", 42, 100 * GIB_BYTES);
    assert.equal(seenUrl, "/api/admin/traffic/accounts/42/topup");
    assert.equal(seenInit?.method, "POST");
    assert.equal(seenInit?.credentials, "same-origin");
    assert.deepEqual(seenInit?.headers, {
      "Content-Type": "application/json",
      "X-CSRF-Token": "csrf-demo-123",
    });
    assert.equal(seenInit?.body, JSON.stringify({ addBytes2x: 100 * GIB_BYTES }));
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("AdminTrafficPanel renders cleanly in both zh and en with zero Chinese leak in English mode and wires into /admin#traffic", () => {
  const adminPageSource = readFileSync(
    new URL("../app/components/dashboard/AdminManagementPage.tsx", import.meta.url),
    "utf8",
  );
  assert.match(adminPageSource, /id:\s*"traffic",\s*label:\s*"流量总控"/);
  assert.match(adminPageSource, /activeTab === "traffic" && <AdminTrafficPanel csrfToken=\{csrfToken\} \/>/);

  const loader = createTsxLoader({
    "app/lib/auth.tsx": {
      useAuth: () => ({
        status: "authenticated",
        principal: { email: "admin@example.invalid", role: "admin" },
        csrfToken: "csrf-test",
        logout: async () => undefined,
        refresh: async () => undefined,
      }),
    },
  });
  const react = loader.requirePackage("react") as typeof import("react");
  const { renderToStaticMarkup } = loader.requirePackage(
    "react-dom/server",
  ) as typeof import("react-dom/server");
  const { I18nProvider } = loader.load("app/lib/i18n.tsx") as {
    I18nProvider: (props: { initial: "zh" | "en"; children: unknown }) => unknown;
  };
  const { AdminTrafficPanel } = loader.load(
    "app/components/dashboard/AdminTrafficPanel.tsx",
  ) as {
    AdminTrafficPanel: (props: { csrfToken: string | null }) => unknown;
  };

  const zhHtml = renderToStaticMarkup(
    react.createElement(
      I18nProvider as never,
      { initial: "zh" } as never,
      react.createElement(AdminTrafficPanel as never, { csrfToken: "csrf-test" } as never),
    ),
  );
  assert.ok(zhHtml.includes("中转流量与配额总控"));
  assert.ok(zhHtml.includes("安全扫描导入"));

  const enHtml = renderToStaticMarkup(
    react.createElement(
      I18nProvider as never,
      { initial: "en" } as never,
      react.createElement(AdminTrafficPanel as never, { csrfToken: "csrf-test" } as never),
    ),
  );
  assert.ok(enHtml.includes("Relay Traffic &amp; Quota Control"));
  assert.ok(enHtml.includes("Safe Scan &amp; Import"));
  const enText = enHtml.replace(/<[^>]+>/g, " ");
  assert.doesNotMatch(enText, CJK);

  const pendingSource = readFileSync(
    new URL("../app/components/dashboard/AdminPendingServices.tsx", import.meta.url),
    "utf8",
  );
  assert.match(pendingSource, /PENDING_SERVICE_PREFILL_STORAGE_KEY/);
  assert.match(pendingSource, /navigate\("\/admin#traffic"\)/);
});

test("suggestClientEmail, persistent sub-token rotate flag, per-leg patch, and 1-click buyer delivery API helpers preserve exact contracts", async () => {
  assert.equal(suggestClientEmail("live", "Demo_Streamer-01", 1), "live-demo_streamer-01-01");
  assert.equal(suggestClientEmail("app", "Demo_Streamer-01", 2), "app-demo_streamer-01-02");
  assert.equal(suggestClientEmail("backup", "vip", 1), "bak-vip-01");
  assert.equal(PENDING_SERVICE_PREFILL_STORAGE_KEY, "nsp.adminTraffic.prefillServiceId");

  const originalFetch = globalThis.fetch;
  const requests: Array<{ url: string; method: string; body: string | null }> = [];
  globalThis.fetch = (async (url, init) => {
    requests.push({
      url: String(url),
      method: String(init?.method ?? "GET"),
      body: typeof init?.body === "string" ? init.body : null,
    });
    return new Response(
      JSON.stringify({
        rawToken: "tok-demo-persistent",
        subPath: "/api/sub/traffic/tok-demo-persistent",
        rotated: requests.length > 1,
        account: { id: 7, accountKey: "demo-07", displayName: "Demo 07" },
      }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    );
  }) as typeof fetch;

  try {
    await generateAdminTrafficSubToken("csrf-1", 7, false);
    await generateAdminTrafficSubToken("csrf-1", 7, true);
    await patchAdminTrafficBinding("csrf-1", 7, 19, {
      role: "app",
      enabled: false,
      clearEmailAlert: true,
    });
    await deliverAdminTrafficAccountToBuyer("csrf-1", 7, {
      enabled: true,
      monitorTargetKey: "vps-demo-01",
    });

    assert.deepEqual(requests, [
      {
        url: "/api/admin/traffic/accounts/7/sub-token",
        method: "POST",
        body: JSON.stringify({ rotate: false }),
      },
      {
        url: "/api/admin/traffic/accounts/7/sub-token",
        method: "POST",
        body: JSON.stringify({ rotate: true }),
      },
      {
        url: "/api/admin/traffic/accounts/7/bindings/19",
        method: "PATCH",
        body: JSON.stringify({
          role: "app",
          enabled: false,
          clearEmailAlert: true,
        }),
      },
      {
        url: "/api/admin/traffic/accounts/7/deliver",
        method: "POST",
        body: JSON.stringify({
          enabled: true,
          monitorTargetKey: "vps-demo-01",
        }),
      },
    ]);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("multi-residential-exit topology, cross-node client search, pending route apply, and snapshot rollback API helpers send exact requests", async () => {
  const originalFetch = globalThis.fetch;
  const requests: Array<{ url: string; method: string; body: string | null }> = [];
  globalThis.fetch = (async (url, init) => {
    requests.push({
      url: String(url),
      method: String(init?.method ?? "GET"),
      body: typeof init?.body === "string" ? init.body : null,
    });
    return new Response(
      JSON.stringify({
        items: [],
        nodeErrors: [],
        exitKey: "198.51.100.10",
        note: "加州家宽 E1",
        appliedCount: 1,
        rolledBackSnapshotId: 2,
        account: { id: 7, accountKey: "demo-07", displayName: "Demo 07" },
      }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    );
  }) as typeof fetch;

  try {
    await searchAdminTrafficClientsAcrossNodes("alpha");
    await putAdminResidentialExitNote("csrf-2", "198.51.100.10", "加州家宽 E1");
    await patchAdminTrafficBinding("csrf-2", 7, 19, {
      excludeFromSub: true,
      targetExitKey: "198.51.100.20",
    });
    await applyAdminNodePendingRoutesNow("csrf-2", 3, false);
    await rollbackAdminNodeRoutingSnapshot("csrf-2", 3, false);

      assert.deepEqual(requests, [
      {
        url: "/api/admin/traffic/clients/search?q=alpha",
        method: "GET",
        body: null,
      },
      {
        url: "/api/admin/traffic/exits/198.51.100.10/note",
        method: "PUT",
        body: JSON.stringify({ label: "加州家宽 E1" }),
      },
      {
        url: "/api/admin/traffic/accounts/7/bindings/19",
        method: "PATCH",
        body: JSON.stringify({
          excludeFromSub: true,
          targetExitKey: "198.51.100.20",
        }),
      },
      {
        url: "/api/admin/traffic/nodes/3/apply-pending-routes",
        method: "POST",
        body: JSON.stringify({ force: false }),
      },
      {
        url: "/api/admin/traffic/nodes/3/rollback-routing",
        method: "POST",
        body: JSON.stringify({ force: false }),
      },
    ]);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("progressive-disclosure layout defaults to collapsed exit overview and account rows, guards non-443 direct ports, and en.adminTraffic has zero CJK leaks", () => {
  const panelSource = readFileSync(
    new URL("../app/components/dashboard/AdminTrafficPanel.tsx", import.meta.url),
    "utf8",
  );
  assert.match(panelSource, /useState\(true\);\s*\n\s*const \[topoRelayTab/);
  assert.match(panelSource, /expandedAcctIds,\s*setExpandedAcctIds\]\s*=\s*useState<Record<number,\s*boolean>>\(\{\}\)/);
  assert.match(panelSource, /function isUnexpectedDirectLeak\(/);
  assert.match(panelSource, /dash-traffic-kpi-btn/);
  assert.match(panelSource, /dash-traffic-quick-rename/);
  assert.match(panelSource, /dash-traffic-subid-chip/);
  assert.match(panelSource, /extendAlsoResetCycle/);
  assert.match(panelSource, /editNodeRotateAuth/);
  assert.doesNotMatch(panelSource, /type="password"/);

  function assertNoCjkInTree(enNode: unknown, zhNode: unknown, path: string): void {
    assert.equal(typeof enNode, typeof zhNode, `type mismatch at ${path}`);
    if (typeof enNode === "string") {
      assert.doesNotMatch(enNode, CJK, `CJK leak at ${path}: ${enNode}`);
      return;
    }
    if (typeof enNode === "function") {
      const sample = (enNode as (...args: unknown[]) => string)(2, "2026/12/13", "Demo", 4);
      assert.doesNotMatch(String(sample), CJK, `CJK leak in fn ${path}: ${sample}`);
      return;
    }
    if (enNode !== null && typeof enNode === "object") {
      const enObj = enNode as Record<string, unknown>;
      const zhObj = zhNode as Record<string, unknown>;
      assert.deepEqual(Object.keys(enObj).sort(), Object.keys(zhObj).sort(), `key mismatch at ${path}`);
      for (const k of Object.keys(enObj)) {
        assertNoCjkInTree(enObj[k], zhObj[k], `${path}.${k}`);
      }
    }
  }

  assertNoCjkInTree(en.adminTraffic, zh.adminTraffic, "adminTraffic");
});

test("centralized residential exit pool API helpers send exact CSRF-protected payloads", async () => {
  const originalFetch = globalThis.fetch;
  const requests: Array<{ url: string; method: string; body: string | null }> = [];
  globalThis.fetch = (async (url, init) => {
    requests.push({
      url: String(url),
      method: String(init?.method ?? "GET"),
      body: typeof init?.body === "string" ? init.body : null,
    });
    return new Response(
      JSON.stringify({
        extractedExits: 4,
        extractedHosts: 2,
        updatedMounts: 5,
        invalidOutboundWarnings: [],
        script: "#!/usr/bin/env bash",
        summary: "demo",
        importedCount: 1,
        probedCount: 3,
        okCount: 3,
        failedCount: 0,
        syncedNodes: ["relay-01"],
        queuedIdleNodes: [],
        egressIp: "203.0.113.88",
        loc: "TW",
        appliedImmediately: true,
        deleted: true,
      }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    );
  }) as typeof fetch;

  try {
    await extractAdminResidentialExits("csrf-res");
    await generateAdminResidentialInitScript("csrf-res", {
      labelPrefix: "Demo Home",
      region: "TW",
      startPort: 26001,
      endPort: 26010,
    });
    await importAdminResidentialExits("csrf-res", {
      rawText: "203.0.113.88:1080:u:p:Demo",
      allocationMode: "exclusive",
    });
    await probeAdminResidentialExits("csrf-res", [11]);
    await inspectAdminResidentialExitsIpIntel("csrf-res", {
      exitIds: [11],
      probeSocksEgress: true,
      calibrateRegionAndIsp: true,
    });
    await patchAdminResidentialExitHost("csrf-res", 3, {
      monthlyCapBytes: 2000 * GIB_BYTES,
    });
    await patchAdminResidentialExitMeta("csrf-res", 11, {
      allocationMode: "exclusive",
      purityStatus: "clean",
    });
    await syncAdminResidentialExitToNodes("csrf-res", 11, [1, 2]);
    await replaceAdminResidentialExitEndpoint("csrf-res", 11, {
      protocol: "shadowsocks",
      connectHost: "203.0.113.88",
      connectPort: 26001,
      password: "AAAAAAAAAAAAAAAAAAAAAA==",
    });
    await detectAdminResidentialExitEgressIp("csrf-res", 11);
    await switchAdminNon443BindingPortExit("csrf-res", 19, 11);
    await deleteAdminResidentialExit("csrf-res", 11);

    assert.deepEqual(
      requests.map((r) => `${r.method} ${r.url}`),
      [
        "POST /api/admin/traffic/residential-pool/extract",
        "POST /api/admin/traffic/residential-pool/init-script",
        "POST /api/admin/traffic/residential-pool/import",
        "POST /api/admin/traffic/residential-pool/probe",
        "POST /api/admin/traffic/residential-pool/inspect-ip",
        "PATCH /api/admin/traffic/residential-pool/hosts/3",
        "PATCH /api/admin/traffic/residential-pool/exits/11",
        "POST /api/admin/traffic/residential-pool/exits/11/sync-nodes",
        "POST /api/admin/traffic/residential-pool/exits/11/replace",
        "POST /api/admin/traffic/residential-pool/exits/11/detect-egress-ip",
        "POST /api/admin/traffic/bindings/19/switch-port-exit",
        "DELETE /api/admin/traffic/residential-pool/exits/11",
      ],
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});
