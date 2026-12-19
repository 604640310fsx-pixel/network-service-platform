import { useState } from "react";
import {
  bootstrapUsResidentialExitHost,
  bootstrapXr30RelayNode,
  flashLocalXr30IntoInventory,
  mintWarehouseXr30EnrollCommand,
  registerFeishuBotOneClick,
  type AdminFeishuAppPoolItem,
  type AdminTrafficOverview,
  type AdminXr30DeviceInventoryItem,
  type FlashedXr30CustomerWifiCard,
} from "../../lib/admin-traffic-api";

export type Xr30QuickExpandTab = "us_exit" | "relay" | "xr30_flash" | "feishu_bot" | null;

export function Xr30QuickExpandDrawer({
  csrfToken,
  chinese,
  nodes,
  hasExistingFeishuBot,
  onOverviewUpdated,
  onPoolsUpdated,
  onSelectDevice,
  onSelectFeishuBot,
}: {
  readonly csrfToken: string | null;
  readonly chinese: boolean;
  readonly nodes: AdminTrafficOverview["nodes"];
  readonly hasExistingFeishuBot: boolean;
  readonly onOverviewUpdated: (next: AdminTrafficOverview) => void;
  readonly onPoolsUpdated: (next: {
    readonly xr30DeviceInventory?: readonly AdminXr30DeviceInventoryItem[];
    readonly feishuAppPool?: readonly AdminFeishuAppPoolItem[];
  }) => void;
  readonly onSelectDevice: (deviceId: string) => void;
  readonly onSelectFeishuBot: (appIdSha256: string) => void;
}) {
  const [activeTab, setActiveTab] = useState<Xr30QuickExpandTab>(null);
  const [busy, setBusy] = useState(false);
  const [errMsg, setErrMsg] = useState<string | null>(null);
  const [okMsg, setOkMsg] = useState<string | null>(null);
  const [wifiCard, setWifiCard] = useState<FlashedXr30CustomerWifiCard | null>(null);
  const [deskFlashCmd, setDeskFlashCmd] = useState<string | null>(null);

  // 1) US Residential Exit form
  const [exitIp, setExitIp] = useState("");
  const [exitPort, setExitPort] = useState("22");
  const [exitSshPassword, setExitSshPassword] = useState("");
  const [exitLabel, setExitLabel] = useState("");
  const [exitRegion] = useState("US-LA");
  const [exitIsp, setExitIsp] = useState("AT&T Fiber");
  const [exitAllocMode, setExitAllocMode] = useState<"exclusive" | "shared">("exclusive");

  // 2) Relay XR30 linkage form
  const [relayNodeId, setRelayNodeId] = useState<number>(nodes[0]?.id ?? 0);
  const [relaySshPort, setRelaySshPort] = useState("22");
  const [relaySshHost, setRelaySshHost] = useState("");
  const [relaySshPassword, setRelaySshPassword] = useState("");

  // 3) Ethernet XR30 flash form (supports both local direct flash and Cloud->Mac signed one-liner)
  const [routerLabel, setRouterLabel] = useState("");
  const [routerHost, setRouterHost] = useState("192.168.6.1");
  const [routerSshPassword, setRouterSshPassword] = useState("");
  const [livePsk, setLivePsk] = useState("");
  const [dailyPsk, setDailyPsk] = useState("");

  // 4) Feishu Bot form
  const [botName, setBotName] = useState("");
  const [botAppId, setBotAppId] = useState("");
  const [botAppSecret, setBotAppSecret] = useState("");
  const [botAdminOpenId, setBotAdminOpenId] = useState("");

  const isLocalHostConsole =
    typeof window !== "undefined" &&
    (window.location.hostname === "127.0.0.1" || window.location.hostname === "localhost");

  const toggleTab = (tab: Exclude<Xr30QuickExpandTab, null>) => {
    setErrMsg(null);
    setOkMsg(null);
    if (tab === "relay" && relayNodeId === 0 && nodes[0]) {
      setRelayNodeId(nodes[0].id);
    }
    setActiveTab((prev) => (prev === tab ? null : tab));
  };

  const handleBootstrapUsExit = async () => {
    if (!csrfToken || !exitIp.trim()) return;
    setBusy(true);
    setErrMsg(null);
    setOkMsg(null);
    try {
      const res = await bootstrapUsResidentialExitHost(csrfToken, {
        sshHost: exitIp.trim(),
        sshPort: Number.parseInt(exitPort, 10) || 22,
        ...(exitSshPassword.trim() ? { sshPassword: exitSshPassword.trim() } : {}),
        ...(exitLabel.trim() ? { label: exitLabel.trim() } : {}),
        region: exitRegion.trim() || "US-LA",
        isp: exitIsp.trim() || "AT&T Fiber",
        allocationMode: exitAllocMode,
        maxAccounts: exitAllocMode === "shared" ? 16 : 1,
      });
      onOverviewUpdated(res);
      setOkMsg(chinese ? "美国家宽服务器已一键初始化并入库，可直接在上方下拉框选用。" : "US residential server initialized and added to pool.");
      setExitIp("");
      setExitSshPassword("");
      setExitLabel("");
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : "us_exit_bootstrap_failed");
    } finally {
      setBusy(false);
    }
  };

  const handleBootstrapRelay = async () => {
    const targetId = relayNodeId || nodes[0]?.id || 0;
    if (!csrfToken || !targetId) return;
    setBusy(true);
    setErrMsg(null);
    setOkMsg(null);
    try {
      const res = await bootstrapXr30RelayNode(csrfToken, targetId, {
        sshPort: Number.parseInt(relaySshPort, 10) || 22,
        ...(relaySshHost.trim() ? { sshHost: relaySshHost.trim() } : {}),
        ...(relaySshPassword.trim() ? { sshPassword: relaySshPassword.trim() } : {}),
      });
      onOverviewUpdated(res);
      setRelaySshPassword("");
      setOkMsg(chinese ? "中转节点已完成四端探针安装、fnOS 注册及存量美国家宽防火墙白名单同步。" : "Relay initialized and whitelisted across US exits.");
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : "relay_xr30_bootstrap_failed");
    } finally {
      setBusy(false);
    }
  };

  const handleFlashRouterLocal = async () => {
    if (!csrfToken || !routerLabel.trim()) return;
    setBusy(true);
    setErrMsg(null);
    setOkMsg(null);
    setWifiCard(null);
    try {
      const res = await flashLocalXr30IntoInventory(csrfToken, {
        label: routerLabel.trim(),
        routerHost: routerHost.trim() || "192.168.6.1",
        ...(routerSshPassword.trim() ? { sshPassword: routerSshPassword.trim() } : {}),
        ...(livePsk.trim() ? { livePsk: livePsk.trim() } : {}),
        ...(dailyPsk.trim() ? { dailyPsk: dailyPsk.trim() } : {}),
      });
      onPoolsUpdated({ xr30DeviceInventory: res.xr30DeviceInventory });
      onSelectDevice(res.flashed.deviceId);
      setWifiCard(res.customerCard);
      setOkMsg(chinese ? `路由器 ${res.flashed.label} 已刷机入库并自动选中（请保存下方双 5G Wi-Fi 贴纸密码）。` : `Router ${res.flashed.label} flashed & selected.`);
      setRouterLabel("");
      setRouterSshPassword("");
      setLivePsk("");
      setDailyPsk("");
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : "xr30_local_flash_failed");
    } finally {
      setBusy(false);
    }
  };

  const handleMintDeskFlashCommand = async () => {
    if (!csrfToken || !routerLabel.trim()) return;
    setBusy(true);
    setErrMsg(null);
    setOkMsg(null);
    try {
      const res = await mintWarehouseXr30EnrollCommand(csrfToken, {
        label: routerLabel.trim(),
        routerHost: routerHost.trim() || "192.168.6.1",
        ...(livePsk.trim() ? { livePsk: livePsk.trim() } : {}),
        ...(dailyPsk.trim() ? { dailyPsk: dailyPsk.trim() } : {}),
      });
      setDeskFlashCmd(res.flashCommand);
      if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(res.flashCommand).catch(() => undefined);
      }
      setOkMsg(
        chinese
          ? "已生成并复制 Mac 本机网线一键刷机入库命令（含 24h 入库令牌，刷完自动回传云端库存并输出 Wi-Fi 贴纸）。"
          : "Copied Mac Ethernet flash & cloud-enroll command to clipboard.",
      );
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : "xr30_enroll_token_failed");
    } finally {
      setBusy(false);
    }
  };

  const handleAddFeishuBot = async () => {
    if (!csrfToken || !botAppId.trim() || !botAppSecret.trim()) return;
    setBusy(true);
    setErrMsg(null);
    setOkMsg(null);
    try {
      const res = await registerFeishuBotOneClick(csrfToken, {
        ...(botName.trim() ? { botName: botName.trim() } : {}),
        appId: botAppId.trim(),
        appSecret: botAppSecret.trim(),
        ...(botAdminOpenId.trim()
          ? { adminOpenIds: botAdminOpenId.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean) }
          : {}),
      });
      onPoolsUpdated({ feishuAppPool: res.feishuAppPool });
      onSelectFeishuBot(res.feishuApp.appIdSha256);
      setOkMsg(chinese ? `飞书机器人「${res.feishuApp.botName}」已通过 OpenAPI 校验、同步至 fnOS 凭据池并自动选中。` : `Feishu bot ${res.feishuApp.botName} verified & selected.`);
      setBotName("");
      setBotAppId("");
      setBotAppSecret("");
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : "feishu_bot_register_failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="dash-traffic-form-section" style={{ marginTop: 10 }} data-testid="xr30-quick-expand-bar">
      <div className="dash-traffic-inline-row" style={{ flexWrap: "wrap", gap: 8, alignItems: "center" }}>
        <span className="dash-usvc-meta" style={{ fontWeight: 600 }}>
          {chinese ? "资源扩容快捷入口：" : "1-Click Resource Onboarding:"}
        </span>
        <button type="button" className="dash-secondary-link" data-testid="quick-expand-us-exit-btn" onClick={() => toggleTab("us_exit")}>
          {chinese ? "+ 接入新美国家宽" : "+ Add US Residential Server"}
        </button>
        <button type="button" className="dash-secondary-link" data-testid="quick-expand-relay-btn" onClick={() => toggleTab("relay")}>
          {chinese ? "+ 初始化新中转联动" : "+ Init Relay XR30 Sync"}
        </button>
        <button type="button" className="dash-secondary-link" data-testid="quick-expand-xr30-btn" onClick={() => toggleTab("xr30_flash")}>
          {chinese ? "+ 刷入网线连接 XR30" : "+ Flash Ethernet XR30"}
        </button>
        <button type="button" className="dash-secondary-link" data-testid="quick-expand-feishu-btn" onClick={() => toggleTab("feishu_bot")}>
          {chinese ? "+ 添加飞书机器人" : "+ Add Feishu Bot"}
        </button>
      </div>

      {errMsg && (
        <p className="dash-usvc-meta" style={{ color: "#d9534f", marginTop: 8 }} role="alert">
          {errMsg}
        </p>
      )}
      {okMsg && (
        <p className="dash-usvc-meta" style={{ color: "#2e8b57", marginTop: 8 }} role="status">
          {okMsg}
        </p>
      )}

      {wifiCard && (
        <div className="dash-traffic-wizard-selection" style={{ marginTop: 8, padding: 10 }}>
          <strong>{chinese ? `客户路由器 Wi-Fi 贴纸（仅本次显示 · ${wifiCard.label}）` : `One-Time Router Wi-Fi Card (${wifiCard.label})`}</strong>
          <p className="dash-usvc-meta" style={{ marginTop: 4 }}>
            {`直播专用 5G: ${wifiCard.liveWifi.ssid}  |  密码: ${wifiCard.liveWifi.password}  (${wifiCard.liveWifi.gateway})`}
          </p>
          <p className="dash-usvc-meta">
            {`日常分流 5G: ${wifiCard.dailyWifi.ssid}  |  密码: ${wifiCard.dailyWifi.password}  (${wifiCard.dailyWifi.gateway})`}
          </p>
        </div>
      )}

      {deskFlashCmd && (
        <div className="dash-traffic-wizard-selection" style={{ marginTop: 8, padding: 10 }}>
          <strong>{chinese ? "Mac 本机网线一键刷机入库命令（已复制到剪贴板）：" : "Mac Ethernet Flash & Cloud-Enroll Command:"}</strong>
          <pre className="dash-usvc-meta" style={{ marginTop: 6, whiteSpace: "pre-wrap", wordBreak: "break-all" }}>
            {deskFlashCmd}
          </pre>
        </div>
      )}

      {activeTab === "us_exit" && (
        <div className="dash-traffic-grid-12" style={{ marginTop: 10 }}>
          <label className="dash-traffic-field dash-traffic-span-2">
            <span className="dash-traffic-field-label">{chinese ? "美国家宽 IP" : "US Server IPv4"}</span>
            <input type="text" value={exitIp} placeholder="x.x.x.x" onChange={(e) => setExitIp(e.target.value)} />
          </label>
          <label className="dash-traffic-field dash-traffic-span-2">
            <span className="dash-traffic-field-label">{chinese ? "SSH 端口" : "SSH Port"}</span>
            <input type="number" min={1} max={65535} value={exitPort} onChange={(e) => setExitPort(e.target.value)} />
          </label>
          <label className="dash-traffic-field dash-traffic-span-2">
            <span className="dash-traffic-field-label">{chinese ? "初始 root 密码（选填）" : "Initial Password (opt)"}</span>
            <input type="password" value={exitSshPassword} placeholder={chinese ? "新购机器首次自动装公钥" : "Auto-install SSH key"} onChange={(e) => setExitSshPassword(e.target.value)} />
          </label>
          <label className="dash-traffic-field dash-traffic-span-2">
            <span className="dash-traffic-field-label">{chinese ? "备注名称" : "Label"}</span>
            <input type="text" value={exitLabel} placeholder="US-LA-ATT-03" onChange={(e) => setExitLabel(e.target.value)} />
          </label>
          <label className="dash-traffic-field dash-traffic-span-2">
            <span className="dash-traffic-field-label">{chinese ? "运营商" : "ISP"}</span>
            <input type="text" value={exitIsp} placeholder="AT&T Fiber" onChange={(e) => setExitIsp(e.target.value)} />
          </label>
          <label className="dash-traffic-field dash-traffic-span-2">
            <span className="dash-traffic-field-label">{chinese ? "分配模式" : "Mode"}</span>
            <select value={exitAllocMode} onChange={(e) => setExitAllocMode(e.target.value === "shared" ? "shared" : "exclusive")}>
              <option value="exclusive">{chinese ? "独享 (主用/热备)" : "Exclusive"}</option>
              <option value="shared">{chinese ? "多户共享热备 (16户)" : "Shared Standby (16)"}</option>
            </select>
          </label>
          <div className="dash-traffic-span-12">
            <button type="button" className="dash-primary-link" disabled={busy || !exitIp.trim()} onClick={() => void handleBootstrapUsExit()}>
              {busy ? (chinese ? "正在经跳板初始化公钥/WG/DNS/防火墙/fnOS..." : "Bootstrapping...") : (chinese ? "一键初始化并入库" : "Bootstrap & Enroll")}
            </button>
          </div>
        </div>
      )}

      {activeTab === "relay" && (
        <div className="dash-traffic-grid-12" style={{ marginTop: 10 }}>
          <label className="dash-traffic-field dash-traffic-span-4">
            <span className="dash-traffic-field-label">{chinese ? "选择已添加的 3x-ui 节点" : "Select 3x-ui Node"}</span>
            <select value={relayNodeId} onChange={(e) => setRelayNodeId(Number(e.target.value))}>
              {nodes.map((n) => (
                <option key={n.id} value={n.id}>
                  {`${n.code} · ${n.label} (${n.relayIp ?? n.publicHost ?? "IP待填"})`}
                </option>
              ))}
            </select>
          </label>
          <label className="dash-traffic-field dash-traffic-span-3">
            <span className="dash-traffic-field-label">{chinese ? "SSH 地址（留空用节点 IP）" : "SSH Host (optional)"}</span>
            <input type="text" value={relaySshHost} placeholder={chinese ? "默认读取节点中转 IP" : "Auto from node IP"} onChange={(e) => setRelaySshHost(e.target.value)} />
          </label>
          <label className="dash-traffic-field dash-traffic-span-2">
            <span className="dash-traffic-field-label">{chinese ? "SSH 端口" : "SSH Port"}</span>
            <input type="number" min={1} max={65535} value={relaySshPort} onChange={(e) => setRelaySshPort(e.target.value)} />
          </label>
          <label className="dash-traffic-field dash-traffic-span-3">
            <span className="dash-traffic-field-label">{chinese ? "初始 root 密码（选填）" : "Initial Password (opt)"}</span>
            <input type="password" value={relaySshPassword} placeholder={chinese ? "新中转首次自动装公钥" : "Auto-install SSH key"} onChange={(e) => setRelaySshPassword(e.target.value)} />
          </label>
          <div className="dash-traffic-span-12">
            <button type="button" className="dash-primary-link" disabled={busy || nodes.length === 0} onClick={() => void handleBootstrapRelay()}>
              {busy ? (chinese ? "正在安装探针并同步全量美国家宽防火墙..." : "Syncing...") : (chinese ? "一键初始化并放行全部美国家宽防火墙" : "Init Relay & Sync Exit Firewalls")}
            </button>
          </div>
        </div>
      )}

      {activeTab === "xr30_flash" && (
        <div className="dash-traffic-grid-12" style={{ marginTop: 10 }}>
          <label className="dash-traffic-field dash-traffic-span-3">
            <span className="dash-traffic-field-label">{chinese ? "路由器库存编号" : "Router Label"}</span>
            <input type="text" value={routerLabel} placeholder="XR30-VIP-03" onChange={(e) => setRouterLabel(e.target.value)} />
          </label>
          <label className="dash-traffic-field dash-traffic-span-2">
            <span className="dash-traffic-field-label">{chinese ? "网线连接 IP" : "Router LAN IP"}</span>
            <input type="text" value={routerHost} placeholder="192.168.6.1 或 192.168.1.1" onChange={(e) => setRouterHost(e.target.value)} />
          </label>
          <label className="dash-traffic-field dash-traffic-span-2">
            <span className="dash-traffic-field-label">{chinese ? "固件初始密码（选填）" : "Router Password (opt)"}</span>
            <input type="password" value={routerSshPassword} placeholder={chinese ? "未装公钥时填写" : "Optional"} onChange={(e) => setRouterSshPassword(e.target.value)} />
          </label>
          <label className="dash-traffic-field dash-traffic-span-2">
            <span className="dash-traffic-field-label">{chinese ? "直播 Wi-Fi 密码（选填）" : "Live PSK (opt)"}</span>
            <input type="text" value={livePsk} placeholder={chinese ? "留空生成12位" : "Auto"} onChange={(e) => setLivePsk(e.target.value)} />
          </label>
          <label className="dash-traffic-field dash-traffic-span-3">
            <span className="dash-traffic-field-label">{chinese ? "日常 Wi-Fi 密码（选填）" : "Daily PSK (opt)"}</span>
            <input type="text" value={dailyPsk} placeholder={chinese ? "留空生成12位" : "Auto"} onChange={(e) => setDailyPsk(e.target.value)} />
          </label>
          <div className="dash-traffic-span-12 dash-traffic-inline-row" style={{ gap: 10, flexWrap: "wrap" }}>
            <button
              type="button"
              className="dash-primary-link"
              data-testid="mint-desk-flash-cmd-btn"
              disabled={busy || !routerLabel.trim()}
              onClick={() => void handleMintDeskFlashCommand()}
            >
              {busy
                ? (chinese ? "正在签发入库令牌..." : "Minting...")
                : (chinese ? "一键生成并复制 Mac 网线刷机命令（云端后台通用）" : "Copy Mac Desk Flash & Cloud-Enroll Cmd")}
            </button>
            {isLocalHostConsole && (
              <button
                type="button"
                className="dash-secondary-link"
                data-testid="local-direct-flash-btn"
                disabled={busy || !routerLabel.trim()}
                onClick={() => void handleFlashRouterLocal()}
              >
                {busy ? (chinese ? "正在本机直刷..." : "Flashing...") : (chinese ? "本机后台直刷入库" : "Direct Local Flash")}
              </button>
            )}
          </div>
        </div>
      )}

      {activeTab === "feishu_bot" && (
        <div className="dash-traffic-grid-12" style={{ marginTop: 10 }}>
          <label className="dash-traffic-field dash-traffic-span-3">
            <span className="dash-traffic-field-label">{chinese ? "App ID" : "App ID"}</span>
            <input type="text" value={botAppId} placeholder="cli_a9xxxxxx" onChange={(e) => setBotAppId(e.target.value)} />
          </label>
          <label className="dash-traffic-field dash-traffic-span-3">
            <span className="dash-traffic-field-label">{chinese ? "App Secret" : "App Secret"}</span>
            <input type="password" value={botAppSecret} placeholder="••••••••••••" onChange={(e) => setBotAppSecret(e.target.value)} />
          </label>
          <label className="dash-traffic-field dash-traffic-span-3">
            <span className="dash-traffic-field-label">{chinese ? "机器人名称（留空自动读取飞书）" : "Bot Name (auto from Feishu)"}</span>
            <input type="text" value={botName} placeholder={chinese ? "自动从飞书 OpenAPI 校对读取" : "Auto-detected"} onChange={(e) => setBotName(e.target.value)} />
          </label>
          <label className="dash-traffic-field dash-traffic-span-3">
            <span className="dash-traffic-field-label">
              {hasExistingFeishuBot ? (chinese ? "管理员 Open ID（留空自动继承）" : "Admin Open ID (optional)") : "Admin Open ID (ou_...)"}
            </span>
            <input type="text" value={botAdminOpenId} placeholder={hasExistingFeishuBot ? (chinese ? "默认沿用现有管理员" : "Inherited") : "ou_xxxxxx"} onChange={(e) => setBotAdminOpenId(e.target.value)} />
          </label>
          <div className="dash-traffic-span-12">
            <button
              type="button"
              className="dash-primary-link"
              disabled={busy || !botAppId.trim() || !botAppSecret.trim() || (!hasExistingFeishuBot && !botAdminOpenId.trim())}
              onClick={() => void handleAddFeishuBot()}
            >
              {busy ? (chinese ? "正在校验飞书机器人并同步 fnOS..." : "Verifying & Syncing...") : (chinese ? "一键校验同步 fnOS 并入库选中" : "Verify, Sync fnOS & Enroll Bot")}
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
