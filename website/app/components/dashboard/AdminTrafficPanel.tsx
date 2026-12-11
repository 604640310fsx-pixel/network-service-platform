import { QRCodeSVG } from "qrcode.react";
import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import {
  addAdminTrafficAccountBinding,
  applyAdminNodePendingRoutesNow,
  bytesToGiBString,
  createAdminTrafficAccount,
  createAdminXuiNode,
  defaultTerminalProfileForRole,
  deleteAdminResidentialExit,
  deleteAdminTrafficAccount,
  deleteAdminXuiNode,
  deliverAdminTrafficAccountToBuyer,
  detectAdminResidentialExitEgressIp,
  extendAdminTrafficAccountExpiry,
  extractAdminResidentialExits,
  formatBytesGiB,
  generateAdminResidentialInitScript,
  generateAdminTrafficSubToken,
  getAdminTrafficBindingLinks,
  getAdminTrafficLinkableTargets,
  getAdminTrafficOverview,
  getAdminXuiNodePanelUrl,
  getAdminXuiNodeProvisioningOptions,
  gibToBytes,
  groupSelectedCandidatesForImport,
  importAdminResidentialExits,
  importAdminTrafficGroups,
  inspectAdminResidentialExitsIpIntel,
  patchAdminResidentialExitHost,
  patchAdminResidentialExitMeta,
  patchAdminTrafficAccount,
  patchAdminTrafficBinding,
  patchAdminTrafficSettings,
  patchAdminXuiNode,
  PENDING_SERVICE_PREFILL_STORAGE_KEY,
  pollAdminTrafficNow,
  probeAdminResidentialExits,
  putAdminResidentialExitNote,
  removeAdminTrafficAccountBinding,
  replaceAdminResidentialExitEndpoint,
  resetAdminTrafficAccountCycle,
  resetAdminTrafficCircuitBreaker,
  rollbackAdminNodeRoutingSnapshot,
  scanAdminTrafficImport,
  searchAdminTrafficClientsAcrossNodes,
  setAdminTrafficAccountEnable,
  suggestClientEmail,
  switchAdminNon443BindingPortExit,
  syncAdminResidentialExitToNodes,
  testAdminXuiNode,
  topupAdminTrafficAccount,
  TrafficAdminApiError,
  type AdminAddLegPayload,
  type AdminCrossNodeClientSearchItem,
  type AdminDeliverToBuyerPayload,
  type AdminLinkableGrantTarget,
  type AdminLinkableServiceTarget,
  type AdminResidentialAllocationMode,
  type AdminResidentialExitTopology,
  type AdminResidentialPoolExit,
  type AdminResidentialPoolHost,
  type AdminResidentialPurityStatus,
  type AdminLinkableTargets,
  type AdminNodeInboundOption,
  type AdminNodeUnboundClientOption,
  type AdminScanNodesResult,
  type AdminTrafficAccount,
  type AdminTrafficEvent,
  type AdminTrafficOverview,
  type AdminXuiNode,
  type AdminXuiNodeExitSummary,
  type CandidateDraftEdit,
  type TrafficBindingRole,
  type TrafficEnforceMode,
  type TrafficTerminalProfile,
} from "../../lib/admin-traffic-api";
import {
  getAdminPlans,
  type AdminPlanItem,
} from "../../lib/admin-commerce-api";
import {
  createAdminGrant,
  getAdminUsersPage,
  type AdminUserSummary,
} from "../../lib/admin-services-api";
import { useCatalogText, useI18n } from "../../lib/i18n";
import {
  getAdminMonitorTargets,
  type AdminMonitorTarget,
} from "../../lib/payment-api";
import { resolveSelection } from "../../lib/resolveSelection";

type TrafficSubview =
  | "accounts"
  | "residentialPool"
  | "nodes"
  | "import"
  | "audit";
type ProvisionLegMode = "create_remote" | "bind_existing" | "empty";
type AccountSortMode = "risk" | "expiry" | "updated";
type AccountActionDrawer =
  | "topup"
  | "extend"
  | "confirm_reset"
  | "confirm_disable"
  | "confirm_rotate_sub"
  | "deliver"
  | null;

const QUOTA_PRESET_GIB = [200, 300, 500, 1000, 0] as const;
const THREE_DAYS_MS = 3 * 24 * 60 * 60 * 1_000;

function formatDateTime(value: string | null, locale: string): string {
  if (value === null) return "—";
  const date = new Date(value);
  if (!Number.isFinite(date.getTime())) return value;
  return new Intl.DateTimeFormat(locale, {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  }).format(date);
}

function formatShortDate(value: string | null, locale: string): string {
  if (value === null) return "—";
  const date = new Date(value);
  if (!Number.isFinite(date.getTime())) return value;
  return new Intl.DateTimeFormat(locale, {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
  }).format(date);
}

function isUnexpectedDirectLeak(leg: {
  readonly inboundPort: number;
  readonly routeStatus?: string | undefined;
  readonly desiredExitGroupKey?: string | null | undefined;
}): boolean {
  return (
    leg.routeStatus === "direct_datacenter_leak" &&
    (leg.inboundPort === 443 ||
      (leg.desiredExitGroupKey !== undefined &&
        leg.desiredExitGroupKey !== null &&
        leg.desiredExitGroupKey.trim() !== ""))
  );
}

function toDatetimeLocalInput(iso: string | null): string {
  if (iso === null) return "";
  const d = new Date(iso);
  if (!Number.isFinite(d.getTime())) return "";
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function sanitizeAccountKeySeed(raw: string): string {
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 36);
  return cleaned.length >= 2 ? cleaned : `acct-${cleaned || "01"}`;
}

function formatRelayDisplay(input: {
  readonly nodeCode: string;
  readonly nodeLabel?: string | null;
  readonly region?: string | null;
  readonly domain?: string | null;
  readonly ip?: string | null;
  readonly relayHost?: string | null;
  readonly port?: number | null;
}): string {
  const cleanLabel =
    input.nodeLabel !== undefined &&
    input.nodeLabel !== null &&
    input.nodeLabel.trim() !== "" &&
    input.nodeLabel.trim().toLowerCase() !== input.nodeCode.trim().toLowerCase()
      ? input.nodeLabel.trim()
      : "";
  const reg = input.region?.trim() ?? "";
  const dom = input.domain?.trim() ?? "";
  const rawIp = (input.ip?.trim() || input.relayHost?.trim() || "");
  const ipPart =
    rawIp !== "" && rawIp !== dom
      ? input.port !== undefined && input.port !== null
        ? `${rawIp}:${input.port}`
        : rawIp
      : rawIp === "" && input.port !== undefined && input.port !== null
        ? `:${input.port}`
        : "";
  const domPart =
    dom !== ""
      ? rawIp === dom && input.port !== undefined && input.port !== null
        ? `${dom}:${input.port}`
        : dom
      : "";

  const metaParts: string[] = [];
  if (reg !== "") metaParts.push(reg);
  if (domPart !== "") metaParts.push(domPart);
  if (ipPart !== "") metaParts.push(ipPart);

  const titlePart =
    cleanLabel !== "" ? `${cleanLabel} [${input.nodeCode}]` : input.nodeCode;
  return metaParts.length > 0
    ? `${titlePart} · ${metaParts.join(" · ")}`
    : titlePart;
}

const ZH_AUDIT_EVENT_BADGES: Readonly<
  Record<string, { readonly label: string; readonly tone?: "is-warn" | "is-handled" }>
> = {
  quota_alert_85: { label: "流量提醒 85%", tone: "is-warn" },
  quota_alert_95: { label: "流量预警 95%", tone: "is-warn" },
  quota_alert_100: { label: "流量耗尽 100%", tone: "is-warn" },
  expiry_alert_3d: { label: "即将到期提醒", tone: "is-warn" },
  offair_protection_holding: { label: "直播下播保护待机", tone: "is-warn" },
  dry_run_would_disable: { label: "观察模式模拟停机" },
  auto_disabled: { label: "自动热停机", tone: "is-warn" },
  auto_reenabled_after_renewal: { label: "续费自动恢复", tone: "is-handled" },
  cycle_auto_reset: { label: "周期自动清零", tone: "is-handled" },
  cycle_reset_manual: { label: "手动重置周期" },
  circuit_breaker_tripped: { label: "批量熔断拦截", tone: "is-warn" },
  circuit_breaker_reset: { label: "解除批量熔断", tone: "is-handled" },
  anomaly_delta_capped: { label: "异常跳变过滤", tone: "is-warn" },
  port_443_email_changed_warning: { label: ":443 标识变更告警", tone: "is-warn" },
  account_imported: { label: "扫描导入账户", tone: "is-handled" },
  account_created: { label: "新建流量账户", tone: "is-handled" },
  account_updated: { label: "更新账户配置" },
  account_deleted: { label: "移除纳管账户" },
  account_and_remote_deleted: { label: "删除账户及远端号", tone: "is-warn" },
  manual_enable: { label: "手动恢复启用", tone: "is-handled" },
  manual_disable: { label: "手动热停机", tone: "is-warn" },
  quota_topup: { label: "增加流量加油包", tone: "is-handled" },
  expiry_extended: { label: "延长有效期限", tone: "is-handled" },
  buyer_subscription_delivered: { label: "交付买家中心", tone: "is-handled" },
  sub_token_created: { label: "生成聚合订阅" },
  sub_token_rotated: { label: "重置聚合订阅", tone: "is-warn" },
  remote_client_created: { label: "3x-ui 远程建号", tone: "is-handled" },
  remote_client_deleted: { label: "删除远端线路", tone: "is-warn" },
  binding_added: { label: "绑定存量线路", tone: "is-handled" },
  binding_unbound: { label: "解绑单条线路" },
  binding_updated: { label: "更新线路配置" },
  binding_enabled: { label: "启用单条线路", tone: "is-handled" },
  binding_disabled: { label: "停用单条线路", tone: "is-warn" },
  binding_comment_synced: { label: "同步 3x-ui 备注" },
  binding_exit_switched: { label: "切换住宅出口", tone: "is-handled" },
  route_deferred_live_stream: { label: "在播排队待切出口", tone: "is-warn" },
  pending_routes_applied: { label: "空窗期路由已生效", tone: "is-handled" },
  routing_snapshot_rolled_back: { label: "回退路由快照", tone: "is-warn" },
  exit_note_updated: { label: "更新住宅出口信息" },
  node_created: { label: "新增中转节点", tone: "is-handled" },
  node_updated: { label: "更新中转节点" },
  node_deleted: { label: "删除中转节点", tone: "is-warn" },
  settings_updated: { label: "更新全局门禁配置" },
  residential_exits_extracted: { label: "提取现网家宽池", tone: "is-handled" },
  residential_exits_imported: { label: "批量导入家宽", tone: "is-handled" },
  residential_host_updated: { label: "更新家宽母机台账" },
  residential_exit_updated: { label: "更新家宽属性" },
  residential_exit_deleted: { label: "移除空闲家宽", tone: "is-warn" },
  residential_exit_synced: { label: "下发家宽到中转", tone: "is-handled" },
  port_exit_switched: { label: "切换端口家宽出口", tone: "is-handled" },
  residential_exit_ip_detected: { label: "核验真实出口IP", tone: "is-handled" },
};

function translateAuditSummaryZh(raw: string): string {
  let m: RegExpExecArray | null;
  if (
    (m = /^(.+) reached (\d+%) quota \((.+)\)$/.exec(raw)) !== null
  ) {
    return `${m[1]!} 已达流量配额 ${m[2]!}（${m[3]!}）`;
  }
  if (
    (m = /^(.+) expires in (\d+) day\(s\) \(([^)]+)\)$/.exec(raw)) !== null
  ) {
    return `${m[1]!} 将于 ${m[3]!} 到期（剩余约 ${m[2]!} 天）`;
  }
  if (
    (m =
      /^Live stream active on ([^;(]+)(?: \(([^)]+)\))?; deferring (quota|expired) disable until 10m off-air silence$/.exec(
        raw,
      )) !== null
  ) {
    const speedInfo = m[2] ? `（推流速率 ${m[2]}）` : "";
    const reasonZh = m[3] === "expired" ? "服务到期" : "流量超额";
    return `检测到 ${m[1]!.trim()} 正在直播推流${speedInfo}，已挂起${reasonZh}停机并等待下播静默满 10 分钟`;
  }
  if (
    (m =
      /^\[Dry-Run\] Would disable ([^\s]+) \((quota|expired)\), skipped because (.+)$/.exec(
        raw,
      )) !== null
  ) {
    const reasonZh = m[2] === "expired" ? "服务到期" : "流量超额";
    return `【观察模式演练】${m[1]!} 已触发${reasonZh}条件，因当前处于观察模式或未开单户自动停机而跳过实际断流`;
  }
  if (
    (m = /^Auto-disabled ([^\s]+) \((quota|expired), 0 Xray restart\)$/.exec(
      raw,
    )) !== null
  ) {
    const reasonZh = m[2] === "expired" ? "服务到期" : "流量耗尽";
    return `已自动热停机 ${m[1]!}（原因：${reasonZh} · 零 Xray 重启）`;
  }
  if (
    (m =
      /^Batch disable circuit breaker tripped: (\d+) accounts \(([^)]+)\) attempted to auto-disable in one tick$/.exec(
        raw,
      )) !== null
  ) {
    return `批量防误停熔断触发：单轮同时命中 ${m[1]!} 个账户停机（${m[2]!}），已自动拦截全部停机操作`;
  }
  if (raw === "Batch disable circuit breaker manually reset by admin") {
    return "管理员已手动解除批量防误停熔断锁";
  }
  if (
    (m =
      /^Read-only imported account ([^\s]+) with (\d+) leg\(s\) \(auto_enforce=0\)$/.exec(
        raw,
      )) !== null
  ) {
    return `安全扫描导入账户 ${m[1]!}（合并纳管 ${m[2]!} 条线路，默认关闭自动停机）`;
  }
  if (
    (m = /^Created traffic account ([^\s]+) \((.+)\)$/.exec(raw)) !== null
  ) {
    return `新建流量账户 ${m[1]!}（${m[2]!}）`;
  }
  if (
    (m =
      /^Updated account ([^\s]+) \(quota=(\d+), autoEnforce=(true|false)\)$/.exec(
        raw,
      )) !== null
  ) {
    const bytes = Number(m[2]!);
    const quotaText =
      bytes > 0 ? formatBytesGiB(bytes) : "不限流量";
    return `更新账户 ${m[1]!} 配置（基础配额：${quotaText}，自动停机：${m[3] === "true" ? "开启" : "关闭"}）`;
  }
  if (
    (m =
      /^(Deleted traffic account & remote 3x-ui client\(s\)|Removed traffic account from controller): ([^\s]+) \((\d+) leg\(s\)\)$/.exec(
        raw,
      )) !== null
  ) {
    return m[1]!.startsWith("Deleted")
      ? `已删除流量账户 ${m[2]!} 并同步移除远端 ${m[3]!} 条 3x-ui 客户端`
      : `已从总控移除账户 ${m[2]!}（保留远端 ${m[3]!} 条 3x-ui 客户端）`;
  }
  if (
    (m = /^(Hot-enabled|Hot-disabled) ([^\s]+) \(0 Xray restart\)$/.exec(
      raw,
    )) !== null
  ) {
    return `${m[1] === "Hot-enabled" ? "手动恢复启用" : "手动热停机"}账户 ${m[2]!}（零 Xray 重启）`;
  }
  if (
    (m = /^Added \+([0-9.]+) GiB \(2X\) top-up to ([^\s]+)$/.exec(raw)) !== null
  ) {
    return `为账户 ${m[2]!} 增加 +${m[1]!} GiB（2X 口径）流量加油包`;
  }
  if (
    (m =
      /^Extended ([^\s]+) expiry by \+(\d+) days to ([0-9-]+) \(([^)]+)\)$/.exec(
        raw,
      )) !== null
  ) {
    return `为账户 ${m[1]!} 延长有效期 +${m[2]!} 天至 ${m[3]!}`;
  }
  if (
    (m = /^Reset current billing cycle usage for ([^\s]+)$/.exec(raw)) !== null
  ) {
    return `手动清零重置账户 ${m[1]!} 当前计费周期已用流量`;
  }
  if (
    (m = /^Auto-reset (\d+)-day quota cycle for ([^\s]+)$/.exec(raw)) !== null
  ) {
    return `账户 ${m[2]!} 满 ${m[1]!} 天自动进入新计费周期并清零已用流量`;
  }
  if (
    (m =
      /^Restored ([^\s]+) after service\/grant renewal or plan upgrade$/.exec(
        raw,
      )) !== null
  ) {
    return `检测到官网续费或套餐升级，已自动恢复启用账户 ${m[1]!}`;
  }
  if (
    (m = /^Delivered unified subscription to buyer portal \((.+)\)$/.exec(
      raw,
    )) !== null
  ) {
    return `已加密交付统一聚合订阅至买家个人中心（${m[1]!}）`;
  }
  if (
    (m =
      /^(Rotated \(revoked old\)|Issued persistent) unified subscription token for ([^\s]+)$/.exec(
        raw,
      )) !== null
  ) {
    return m[1]!.startsWith("Rotated")
      ? `已重置账户 ${m[2]!} 的聚合订阅令牌（旧订阅链接立即作废）`
      : `已为账户 ${m[2]!} 生成固定聚合订阅链接`;
  }
  if (
    (m =
      /^Provisioned 3x-ui client ([^\s]+) \(([^)]+)\) into ([^\s]+)$/.exec(
        raw,
      )) !== null
  ) {
    return `已在 3x-ui 远程新建客户端 ${m[1]!} 并绑定至账户 ${m[3]!}`;
  }
  if (
    (m =
      /^Bound existing 3x-ui client ([^\s]+) to ([^\s]+)$/.exec(raw)) !== null
  ) {
    return `已将存量 3x-ui 客户端 ${m[1]!} 绑定至账户 ${m[2]!}`;
  }
  if (
    (m =
      /^(Deleted remote 3x-ui client & unbound|Unbound) ([^\s]+) from ([^\s]+)$/.exec(
        raw,
      )) !== null
  ) {
    return m[1]!.startsWith("Deleted")
      ? `已从远端 3x-ui 删除客户端 ${m[2]!} 并解除与 ${m[3]!} 的绑定`
      : `已解除线路 ${m[2]!} 与账户 ${m[3]!} 的绑定（保留远端节点）`;
  }
  if (
    (m =
      /^Deferred (?:Xray :443 route write for |exit switch )([^\s]+) -> ([^\s]+) until node is stream-idle \((.+)\)$/.exec(
        raw,
      )) !== null
  ) {
    return `在播保护生效：${m[1]!} 切换至住宅出口 ${m[2]!} 已转入排队，待整机下播空窗期自动生效`;
  }
  if (
    (m =
      /^Applied (\d+) deferred :443 residential route\(s\) on ([^\s]+) during stream-idle window$/.exec(
        raw,
      )) !== null
  ) {
    return `节点 ${m[2]!} 检测到下播空窗期，已自动应用 ${m[1]!} 条待生效 :443 住宅出口路由`;
  }
  if (
    (m =
      /^Rolled back ([^\s]+) Xray routing to snapshot #(\d+) \(prior to (.+)\)$/.exec(
        raw,
      )) !== null
  ) {
    return `已将节点 ${m[1]!} 的 Xray 路由配置回退至历史快照 #${m[2]!}`;
  }
  if (
    (m = /^Updated leg ([^\s]+) \(([^)]+)\)$/.exec(raw)) !== null
  ) {
    return `已更新线路 ${m[1]!} 配置（${m[2]!}）`;
  }
  if (
    (m = /^Updated residential exit metadata ([^\s]+) -> (.+)$/.exec(raw)) !==
    null
  ) {
    return `已更新住宅出口 ${m[1]!} 元数据：${m[2]!}`;
  }
  if (
    (m = /^Cleared residential exit metadata ([^\s]+)$/.exec(raw)) !== null
  ) {
    return `已清空住宅出口 ${m[1]!} 备注元数据`;
  }
  if (
    (m = /^Registered relay node ([^\s]+) \((.+)\)$/.exec(raw)) !== null
  ) {
    return `已接入中转节点 ${m[1]!}（${m[2]!}）`;
  }
  if ((m = /^Updated relay node ([^\s]+)$/.exec(raw)) !== null) {
    return `已更新中转节点 ${m[1]!} 配置`;
  }
  if ((m = /^Deleted relay node ([^\s]+)$/.exec(raw)) !== null) {
    return `已删除中转节点 ${m[1]!}`;
  }
  if (
    (m =
      /^Traffic settings updated \(mode=(observe_only|auto_enforce), interval=(\d+)s\)$/.exec(
        raw,
      )) !== null
  ) {
    return `已更新全局控流门禁（模式：${m[1] === "auto_enforce" ? "自动执行" : "只读观察"}，轮询间隔：${m[2]!} 秒）`;
  }
  if (
    (m = /^Ignored anomalous single-tick jump on (.+)$/.exec(raw)) !== null
  ) {
    return `已自动过滤 ${m[1]!} 的单轮异常流量跳变`;
  }
  if (
    (m =
      /^WARNING: :443 client email changed in 3x-ui \(([^)]+)\); verify Xray user routing rule!$/.exec(
        raw,
      )) !== null
  ) {
    return `告警：3x-ui 内 :443 客户端标识发生变更（${m[1]!}），请核对 Xray 分流规则`;
  }
  return raw;
}

function localizeAuditEvent(
  ev: AdminTrafficEvent,
  lang: string,
): {
  readonly badge: string;
  readonly badgeTone: string;
  readonly summary: string;
} {
  if (lang !== "zh") {
    return {
      badge: ev.eventType,
      badgeTone: "",
      summary: ev.summary,
    };
  }
  const mapped = ZH_AUDIT_EVENT_BADGES[ev.eventType];
  return {
    badge: mapped?.label ?? ev.eventType,
    badgeTone: mapped?.tone ?? "",
    summary: translateAuditSummaryZh(ev.summary),
  };
}

export function AdminTrafficPanel({
  csrfToken,
}: {
  readonly csrfToken: string | null;
}) {
  const { t, lang } = useI18n();
  const catalogText = useCatalogText();
  const copy = t.adminTraffic;
  const dateLocale = lang === "zh" ? "zh-CN" : "en-US";
  const listSep = lang === "zh" ? "、" : ", ";

  const [subview, setSubview] = useState<TrafficSubview>("accounts");
  const [overview, setOverview] = useState<AdminTrafficOverview | null>(null);
  const [linkTargets, setLinkTargets] = useState<AdminLinkableTargets | null>(null);
  const [buyerUsers, setBuyerUsers] = useState<readonly AdminUserSummary[]>([]);
  const [buyerSearchText, setBuyerSearchText] = useState("");
  const [catalogPlans, setCatalogPlans] = useState<readonly AdminPlanItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [polling, setPolling] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // 3002 Monitor VPS target list for 1-click buyer delivery
  const [monitorTargets, setMonitorTargets] = useState<readonly AdminMonitorTarget[]>([]);
  const [monitorLoading, setMonitorLoading] = useState(false);
  const [monitorUnavailable, setMonitorUnavailable] = useState(false);

  // Local offline QR code drawer/modal state
  const [qrView, setQrView] = useState<{
    readonly title: string;
    readonly label: string;
    readonly value: string;
  } | null>(null);

  // Cached node live provisioning options (inbounds + unbound clients + residential exits)
  const [nodeOptionsCache, setNodeOptionsCache] = useState<
    Record<
      number,
      {
        readonly loading: boolean;
        readonly inbounds: readonly AdminNodeInboundOption[];
        readonly unboundClients: readonly AdminNodeUnboundClientOption[];
        readonly exitGroups: readonly AdminXuiNodeExitSummary[];
        readonly hasActiveStream: boolean;
        readonly activeStreamSummary: string | null;
      }
    >
  >({});

  // Multi-residential-exit & cross-node topology filters/locator state
  const [nodeFilter, setNodeFilter] = useState<string>("all");
  const [exitFilter, setExitFilter] = useState<string>("all");
  const [showCrossLocator, setShowCrossLocator] = useState(false);
  const [crossSearchQuery, setCrossSearchQuery] = useState("");
  const [crossSearchLoading, setCrossSearchLoading] = useState(false);
  const [crossSearchItems, setCrossSearchItems] = useState<
    readonly AdminCrossNodeClientSearchItem[]
  >([]);
  const [crossSearchRan, setCrossSearchRan] = useState(false);
  const [editingExitNoteKey, setEditingExitNoteKey] = useState<string | null>(null);
  const [exitNoteDraft, setExitNoteDraft] = useState("");
  const [exitRegionDraft, setExitRegionDraft] = useState("");
  const [exitDomainDraft, setExitDomainDraft] = useState("");
  const [exitIpDraft, setExitIpDraft] = useState("");
  const [collapseExitOverview, setCollapseExitOverview] = useState(true);
  const [topoRelayTab, setTopoRelayTab] = useState<string>("");
  const [expandedAcctIds, setExpandedAcctIds] = useState<Record<number, boolean>>({});
  const [moreAcctActionsIds, setMoreAcctActionsIds] = useState<Record<number, boolean>>({});
  const [expandedLegOptsIds, setExpandedLegOptsIds] = useState<Record<number, boolean>>({});
  const [showCreateNodeForm, setShowCreateNodeForm] = useState(false);
  const [expandedNodeExitIds, setExpandedNodeExitIds] = useState<Record<number, boolean>>({});
  const [newLegTargetExitKey, setNewLegTargetExitKey] = useState<string>("");
  const [addLegTargetExitKey, setAddLegTargetExitKey] = useState<string>("");
  const [switchingExitBindingId, setSwitchingExitBindingId] = useState<number | null>(null);
  const [switchExitTargetKey, setSwitchExitTargetKey] = useState<string>("");
  const [switchingPortExitBindingId, setSwitchingPortExitBindingId] = useState<number | null>(null);
  const [switchPortTargetExitId, setSwitchPortTargetExitId] = useState<number>(0);
  const [busyNodeRouteId, setBusyNodeRouteId] = useState<number | null>(null);
  const [confirmRollbackNodeId, setConfirmRollbackNodeId] = useState<number | null>(null);

  // Centralized Residential Exit Pool UI state
  const [resPoolSearch, setResPoolSearch] = useState("");
  const [resPoolRegionFilter, setResPoolRegionFilter] = useState("all");
  const [resPoolStateFilter, setResPoolStateFilter] = useState("all");
  const [resPoolBusy, setResPoolBusy] = useState(false);
  const [resPoolExtracting, setResPoolExtracting] = useState(false);
  const [resPoolProbing, setResPoolProbing] = useState(false);
  const [resPoolInspectingIp, setResPoolInspectingIp] = useState(false);
  const [showResImportDrawer, setShowResImportDrawer] = useState(false);
  const [showResInitDrawer, setShowResInitDrawer] = useState(false);
  const [initPrefix, setInitPrefix] = useState("");
  const [initRegion, setInitRegion] = useState("");
  const [initIsp, setInitIsp] = useState("");
  const [initStartPort, setInitStartPort] = useState("26001");
  const [initEndPort, setInitEndPort] = useState("26030");
  const [generatedInitScript, setGeneratedInitScript] = useState<string | null>(null);
  const [generatingInitScript, setGeneratingInitScript] = useState(false);
  const [copiedInitScript, setCopiedInitScript] = useState(false);
  const [importRawText, setImportRawText] = useState("");
  const [importRegion, setImportRegion] = useState("");
  const [importIsp, setImportIsp] = useState("");
  const [importAllocMode, setImportAllocMode] =
    useState<AdminResidentialAllocationMode>("exclusive");
  const [importMaxAccts, setImportMaxAccts] = useState("5");
  const [importVendor, setImportVendor] = useState("");
  const [importCostNote, setImportCostNote] = useState("");
  const [importCapGiB, setImportCapGiB] = useState("0");
  const [importExpiresAt, setImportExpiresAt] = useState("");

  const [editingHostId, setEditingHostId] = useState<number | null>(null);
  const [hostLabelDraft, setHostLabelDraft] = useState("");
  const [hostRegionDraft, setHostRegionDraft] = useState("");
  const [hostVendorDraft, setHostVendorDraft] = useState("");
  const [hostCostDraft, setHostCostDraft] = useState("");
  const [hostCapGiBDraft, setHostCapGiBDraft] = useState("0");
  const [hostExpiresDraft, setHostExpiresDraft] = useState("");

  const [activeExitDrawer, setActiveExitDrawer] = useState<{
    readonly exitId: number;
    readonly kind: "sync" | "replace" | "edit" | "delete";
  } | null>(null);
  const [syncSelectedNodeIds, setSyncSelectedNodeIds] = useState<number[]>([]);
  const [replaceProto, setReplaceProto] = useState<"socks" | "shadowsocks">("shadowsocks");
  const [replaceHost, setReplaceHost] = useState("");
  const [replacePort, setReplacePort] = useState("");
  const [replaceUsername, setReplaceUsername] = useState("");
  const [replaceSecret, setReplaceSecret] = useState("");
  const [editExitLabel, setEditExitLabel] = useState("");
  const [editExitRegion, setEditExitRegion] = useState("");
  const [editExitEgressIp, setEditExitEgressIp] = useState("");
  const [editExitAlloc, setEditExitAlloc] =
    useState<AdminResidentialAllocationMode>("exclusive");
  const [editExitMaxAccts, setEditExitMaxAccts] = useState("5");
  const [editExitPurity, setEditExitPurity] =
    useState<AdminResidentialPurityStatus>("clean");
  const [editExitPurityNote, setEditExitPurityNote] = useState("");

  // "+ New Traffic Account" form state
  const [showCreateAccount, setShowCreateAccount] = useState(false);
  const [newAcctKey, setNewAcctKey] = useState("");
  const [newAcctName, setNewAcctName] = useState("");
  const [newAcctQuotaGiB, setNewAcctQuotaGiB] = useState("1000");
  const [newAcctCycleDays, setNewAcctCycleDays] = useState("30");
  const [newAcctLinkKey, setNewAcctLinkKey] = useState("none");
  const [newAcctStandaloneEnds, setNewAcctStandaloneEnds] = useState("");
  const [newAcctLiveProt, setNewAcctLiveProt] = useState(true);
  const [newAcctAutoEnforce, setNewAcctAutoEnforce] = useState(false);
  const [newAcctNote, setNewAcctNote] = useState("");
  const [newLegMode, setNewLegMode] = useState<ProvisionLegMode>("create_remote");
  const [newLegNodeId, setNewLegNodeId] = useState<number>(0);
  const [newLegInboundId, setNewLegInboundId] = useState<number>(0);
  const [newLegEmail, setNewLegEmail] = useState("");
  const [newLegEmailManual, setNewLegEmailManual] = useState(false);
  const [newLegComment, setNewLegComment] = useState("");
  const [newLegCommentManual, setNewLegCommentManual] = useState(false);
  const [newLegConfirm443, setNewLegConfirm443] = useState(false);
  const [newLegExistingEmail, setNewLegExistingEmail] = useState("");
  const [newLegRole, setNewLegRole] = useState<TrafficBindingRole>("live");
  const [newLegTerminalProfile, setNewLegTerminalProfile] =
    useState<TrafficTerminalProfile>("wg_carrier");
  const [newLegCarryUsage, setNewLegCarryUsage] = useState(true);
  const [newDeliverOnCreate, setNewDeliverOnCreate] = useState(false);
  const [newDeliverMonitorKey, setNewDeliverMonitorKey] = useState("");
  const [newDeliverLineLabel, setNewDeliverLineLabel] = useState("");
  const [newDeliverAllowUnbound, setNewDeliverAllowUnbound] = useState(false);
  const [newDirectPlanId, setNewDirectPlanId] = useState("");
  const [newDirectMonths, setNewDirectMonths] = useState("1");
  const [creatingAccount, setCreatingAccount] = useState(false);

  // Account filter, sort & inline action drawers
  const [searchQuery, setSearchQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState<string>("all");
  const [sortMode, setSortMode] = useState<AccountSortMode>("risk");
  const [busyAccountId, setBusyAccountId] = useState<number | null>(null);
  const [activeActionByAcct, setActiveActionByAcct] = useState<
    Record<number, AccountActionDrawer>
  >({});
  const [customTopupGiB, setCustomTopupGiB] = useState("100");
  const [customExtendDays, setCustomExtendDays] = useState("30");
  const [extendAlsoResetCycle, setExtendAlsoResetCycle] = useState(false);
  const [cardDeliverTargetKey, setCardDeliverTargetKey] = useState("none");
  const [cardDirectPlanId, setCardDirectPlanId] = useState("");
  const [cardDirectMonths, setCardDirectMonths] = useState("1");
  const [cardDeliverMonitorKey, setCardDeliverMonitorKey] = useState("");
  const [cardDeliverLineLabel, setCardDeliverLineLabel] = useState("");
  const [cardDeliverAllowUnbound, setCardDeliverAllowUnbound] = useState(false);

  // Account editor state
  const [editingAccountId, setEditingAccountId] = useState<number | null>(null);
  const [editDisplayName, setEditDisplayName] = useState("");
  const [editQuotaGiB, setEditQuotaGiB] = useState("0");
  const [editCycleDays, setEditCycleDays] = useState("30");
  const [editStandaloneEnds, setEditStandaloneEnds] = useState("");
  const [editLinkKey, setEditLinkKey] = useState("none");
  const [editLiveProtected, setEditLiveProtected] = useState(false);
  const [editAutoEnforce, setEditAutoEnforce] = useState(false);
  const [editNote, setEditNote] = useState("");
  const [generatedSubByAcct, setGeneratedSubByAcct] = useState<Record<number, string>>({});
  const [copiedAcctId, setCopiedAcctId] = useState<number | null>(null);
  const [copiedClashAcctId, setCopiedClashAcctId] = useState<number | null>(null);
  const [quickRenameAcctId, setQuickRenameAcctId] = useState<number | null>(null);
  const [quickRenameDraft, setQuickRenameDraft] = useState("");
  const [quickNoteDraft, setQuickNoteDraft] = useState("");

  // Account deletion confirmation state
  const [confirmDeleteAcctId, setConfirmDeleteAcctId] = useState<number | null>(null);
  const [deleteAcctAlsoRemote, setDeleteAcctAlsoRemote] = useState(false);

  // Per-account "+ Add Relay Leg" drawer state
  const [addingLegAcctId, setAddingLegAcctId] = useState<number | null>(null);
  const [addLegMode, setAddLegMode] = useState<"create_remote" | "bind_existing">("create_remote");
  const [addLegNodeId, setAddLegNodeId] = useState<number>(0);
  const [addLegInboundId, setAddLegInboundId] = useState<number>(0);
  const [addLegEmail, setAddLegEmail] = useState("");
  const [addLegEmailManual, setAddLegEmailManual] = useState(false);
  const [addLegComment, setAddLegComment] = useState("");
  const [addLegConfirm443, setAddLegConfirm443] = useState(false);
  const [addLegExistingEmail, setAddLegExistingEmail] = useState("");
  const [addLegRole, setAddLegRole] = useState<TrafficBindingRole>("app");
  const [addLegTerminalProfile, setAddLegTerminalProfile] =
    useState<TrafficTerminalProfile>("socks_app");
  const [addLegCarryUsage, setAddLegCarryUsage] = useState(true);

  // Per-leg actions: share link view, 3x-ui remark editor, and leg removal confirmation
  const [legLinksByBinding, setLegLinksByBinding] = useState<Record<number, readonly string[]>>({});
  const [copiedBindingId, setCopiedBindingId] = useState<number | null>(null);
  const [copiedSubIdBindingId, setCopiedSubIdBindingId] = useState<number | null>(null);
  const [editingCommentBindingId, setEditingCommentBindingId] = useState<number | null>(null);
  const [legCommentDraft, setLegCommentDraft] = useState("");
  const [confirmRemoveBindingId, setConfirmRemoveBindingId] = useState<number | null>(null);
  const [removeLegAlsoRemote, setRemoveLegAlsoRemote] = useState(false);

  // Node registration, editing, deletion & testing state
  const [nodeCode, setNodeCode] = useState("");
  const [nodeLabel, setNodeLabel] = useState("");
  const [nodeRegion, setNodeRegion] = useState("");
  const [nodeRelayDomain, setNodeRelayDomain] = useState("");
  const [nodeRelayIp, setNodeRelayIp] = useState("");
  const [nodePublicHost, setNodePublicHost] = useState("");
  const [nodeBaseUrl, setNodeBaseUrl] = useState("");
  const [nodeApiToken, setNodeApiToken] = useState("");
  const [nodeMultiplier, setNodeMultiplier] = useState<1 | 2>(2);
  const [creatingNode, setCreatingNode] = useState(false);
  const [testingNodeId, setTestingNodeId] = useState<number | null>(null);
  const [nodeTestMsg, setNodeTestMsg] = useState<Record<number, string>>({});
  const [editingNodeId, setEditingNodeId] = useState<number | null>(null);
  const [editNodeLabel, setEditNodeLabel] = useState("");
  const [editNodeRegion, setEditNodeRegion] = useState("");
  const [editNodeRelayDomain, setEditNodeRelayDomain] = useState("");
  const [editNodeRelayIp, setEditNodeRelayIp] = useState("");
  const [editNodePublicHost, setEditNodePublicHost] = useState("");
  const [editNodeUrl, setEditNodeUrl] = useState("");
  const [editNodeToken, setEditNodeToken] = useState("");
  const [editNodeRotateAuth, setEditNodeRotateAuth] = useState(false);
  const [editNodeMult, setEditNodeMult] = useState<1 | 2>(2);
  const [confirmDeleteNodeId, setConfirmDeleteNodeId] = useState<number | null>(null);

  // Safe scan & selective import state
  const [scanning, setScanning] = useState(false);
  const [scanResult, setScanResult] = useState<AdminScanNodesResult | null>(null);
  const [candidateEdits, setCandidateEdits] = useState<Record<string, CandidateDraftEdit>>({});
  const [importCurrentUsage, setImportCurrentUsage] = useState(true);
  const [importing, setImporting] = useState(false);

  // Global settings form state
  const [settingsMode, setSettingsMode] = useState<TrafficEnforceMode>("observe_only");
  const [settingsInterval, setSettingsInterval] = useState("60");
  const [settingsWebhookInput, setSettingsWebhookInput] = useState("");
  const [savingSettings, setSavingSettings] = useState(false);

  const translateError = useCallback(
    (err: unknown): string => {
      if (!(err instanceof TrafficAdminApiError)) {
        return copy.errors.generic;
      }
      switch (err.code) {
        case "unauthorized":
          return copy.errors.unauthorized;
        case "forbidden":
          return copy.errors.forbidden;
        case "csrf_invalid":
          return copy.errors.csrfNotReady;
        case "protected_probe_account":
          return copy.errors.protectedProbe;
        case "node_has_bindings":
          return copy.errors.nodeHasBindings;
        case "port_443_routing_confirm_required":
          return copy.errors.port443ConfirmRequired;
        case "port_443_stream_active_missing_catchall":
          return copy.errors.port443StreamMissingCatchall;
        case "node_stream_active_cannot_restart_xray":
          return copy.errors.nodeStreamActiveGuard;
        case "reset_blocked_while_streaming":
          return copy.errors.resetBlockedStreaming;
        case "routing_snapshot_not_found":
          return copy.errors.routingSnapshotNotFound;
        case "invalid_exit_group":
        case "xray_routing_template_unavailable":
          return copy.errors.invalidExitGroup;
        case "invalid_monitor_target":
          return copy.errors.invalidMonitorTarget;
        case "monitor_unavailable":
          return copy.errors.monitorUnavailable;
        case "service_or_grant_required_for_delivery":
          return copy.errors.deliveryRequiresLink;
        case "public_web_origin_not_configured":
          return copy.errors.publicWebOriginMissing;
        case "delivery_encryption_not_configured":
          return copy.errors.deliveryEncryptionMissing;
        case "exit_switch_requires_port_443":
          return copy.errors.exitSwitchPort443Only;
        case "exit_exclusive_already_occupied":
          return copy.errors.exitExclusiveOccupied;
        case "exit_shared_capacity_full":
          return copy.errors.exitSharedFull;
        case "exit_polluted_disabled":
          return copy.errors.exitPollutedDisabled;
        case "wg_carrier_tunnel_immutable":
          return copy.errors.wgCarrierImmutable;
        case "exit_in_use_by_accounts":
          return copy.errors.exitInUse;
        case "invalid_ss2022_base64_key":
          return copy.errors.invalidSs2022Key;
        case "invalid_nsp_exit_bundle":
        case "empty_nsp_exit_bundle":
          return copy.errors.invalidNspExitBundle;
        case "invalid_exit_endpoint":
        case "invalid_exit_host":
        case "unrecognized_exit_import_format":
          return copy.errors.invalidExitEndpoint;
        case "shared_port_cannot_rebind_inbound_rule":
          return copy.errors.sharedPortCannotRebind;
        case "socks5_egress_probe_failed":
        case "egress_ip_trace_parse_failed":
          return copy.errors.socksEgressProbeFailed;
        case "direct_egress_detect_requires_socks":
          return copy.errors.directDetectRequiresSocks;
        case "inbound_not_found_or_disabled":
          return copy.errors.inboundMissingOrDisabled;
        case "remote_client_not_found_on_enabled_inbound":
          return copy.errors.remoteClientMissing;
        case "grant_revoked":
          return copy.errors.grantRevoked;
        case "service_closed":
          return copy.errors.serviceClosed;
        case "node_code_conflict":
        case "account_key_conflict":
        case "duplicate_account_key":
        case "binding_already_exists":
        case "remote_client_email_exists":
        case "service_already_linked":
        case "grant_already_linked":
          return copy.errors.duplicateKey;
        case "remote_sync_failed":
        case "upstream_error":
        case "network_error":
          return copy.errors.remoteSyncFailed;
        case "invalid_url":
        case "blocked_host":
        case "invalid_request":
        case "invalid_node_code":
        case "invalid_api_token":
        case "invalid_account_key":
        case "invalid_display_name":
        case "invalid_client_email":
        case "invalid_monthly_quota":
        case "invalid_cycle_days":
        case "invalid_ends_at":
        case "invalid_poll_interval":
          return copy.errors.invalidInput;
        default:
          return copy.errors.generic;
      }
    },
    [copy.errors],
  );

  const ensureMonitorTargetsLoaded = useCallback(async () => {
    setMonitorLoading(true);
    try {
      const targets = await getAdminMonitorTargets();
      setMonitorTargets(targets);
      setMonitorUnavailable(false);
      const firstActive = targets.find((item) => item.state === "active");
      if (firstActive !== undefined) {
        setNewDeliverMonitorKey((prev) => prev || firstActive.key);
        setCardDeliverMonitorKey((prev) => prev || firstActive.key);
      }
    } catch {
      setMonitorTargets([]);
      setMonitorUnavailable(true);
    } finally {
      setMonitorLoading(false);
    }
  }, []);

  const pickDefaultCatalogPlanId = useCallback(
    (plans: readonly AdminPlanItem[], quotaGiB = 1000): string => {
      const preferredSpec =
        quotaGiB >= 1000 ? "live-1t" : quotaGiB >= 500 ? "live-500g" : "live-200g";
      const found =
        plans.find(
          (p) =>
            p.regionId === "us" &&
            p.specId === preferredSpec &&
            p.durationId === "month-1",
        ) ??
        plans.find((p) => p.durationId === "month-1") ??
        plans[0];
      return found !== undefined ? String(found.id) : "";
    },
    [],
  );

  const formatCatalogPlanOption = useCallback(
    (plan: AdminPlanItem): string => {
      const { summary } = resolveSelection(plan);
      const title = [
        summary.type,
        summary.region,
        summary.isp,
        summary.spec,
        summary.duration,
      ]
        .filter((part) => part && part !== "—")
        .map((part) => catalogText(part))
        .join(" · ");
      return `${title} (¥${(plan.priceFen / 100).toFixed(2)})`;
    },
    [catalogText],
  );

  const ensureBuyerDirectoryLoaded = useCallback(
    async (query = "") => {
      try {
        const page = await getAdminUsersPage(query.trim(), null);
        const activeBuyers = page.items.filter(
          (u) => u.status === "active" && u.role === "user",
        );
        setBuyerUsers(
          activeBuyers.length > 0
            ? activeBuyers
            : page.items.filter((u) => u.status === "active"),
        );
      } catch {
        // Non-fatal if commerce user directory is disabled
      }
      if (catalogPlans.length === 0) {
        try {
          const plans = await getAdminPlans();
          setCatalogPlans(plans);
          const defId = pickDefaultCatalogPlanId(plans, 1000);
          if (defId !== "") {
            setNewDirectPlanId((prev) => prev || defId);
            setCardDirectPlanId((prev) => prev || defId);
          }
        } catch {
          // Non-fatal
        }
      }
    },
    [catalogPlans.length, pickDefaultCatalogPlanId],
  );

  const poolExitIndex = useMemo(() => {
    const byKey = new Map<string, AdminResidentialPoolExit>();
    const byMount = new Map<string, AdminResidentialPoolExit>();
    const byIp = new Map<string, AdminResidentialPoolExit>();
    const egressStats = new Map<
      string,
      { portCount: number; primaryAccountIds: Set<number> }
    >();

    for (const ex of overview?.residentialPool?.exits ?? []) {
      byKey.set(ex.exitKey.toLowerCase(), ex);
      for (const m of ex.nodeMounts) {
        byMount.set(`${m.nodeId}:${m.outboundTag.toLowerCase()}`, ex);
      }
      const ipKey = (ex.egressIp ?? ex.connectHost).trim().toLowerCase();
      if (ipKey && !byIp.has(ipKey)) {
        byIp.set(ipKey, ex);
      }
      if (ex.exitClass === "proxy" && ipKey) {
        let st = egressStats.get(ipKey);
        if (!st) {
          st = { portCount: 0, primaryAccountIds: new Set<number>() };
          egressStats.set(ipKey, st);
        }
        st.portCount += 1;
        for (const a of ex.activePrimaryAccounts) {
          st.primaryAccountIds.add(a.accountId);
        }
      }
    }

    const resolveExit = (query: {
      readonly nodeId?: number;
      readonly outboundTag?: string | null;
      readonly exitKey?: string | null;
      readonly ip?: string | null;
    }): AdminResidentialPoolExit | undefined => {
      if (query.nodeId && query.outboundTag && query.outboundTag.trim()) {
        const tagLower = query.outboundTag.trim().toLowerCase();
        const exactMount = byMount.get(`${query.nodeId}:${tagLower}`);
        if (exactMount) return exactMount;
        const strippedTag = tagLower.replace(/-(live|app|wg)$/, "");
        const strippedMount = byMount.get(`${query.nodeId}:${strippedTag}`);
        if (strippedMount) return strippedMount;
      }
      if (query.exitKey && query.exitKey.trim()) {
        const k = query.exitKey.trim().toLowerCase();
        const foundKey = byKey.get(k);
        if (foundKey) return foundKey;
      }
      if (query.ip && query.ip.trim()) {
        const ipLower = query.ip.trim().toLowerCase();
        const foundIp = byIp.get(ipLower);
        if (foundIp) return foundIp;
      }
      return undefined;
    };

    const formatGeo = (ex: AdminResidentialPoolExit | undefined): string | null => {
      if (!ex) return null;
      const parts: string[] = [];
      for (const raw of [ex.geoCountry, ex.geoRegion, ex.geoCity]) {
        const g = (raw ?? "").trim();
        if (g && !parts.some((p) => p.toLowerCase() === g.toLowerCase())) {
          parts.push(g);
        }
      }
      return parts.length > 0 ? parts.join(" · ") : ex.region ?? null;
    };

    const formatUsageBadge = (
      ex: AdminResidentialPoolExit | undefined,
    ): { readonly label: string; readonly tone: string } | null => {
      if (!ex || !ex.ipUsageType || ex.ipUsageType === "unknown") return null;
      if (ex.ipUsageType === "residential_isp") {
        return {
          label: copy.residentialPool.usageResidentialIsp,
          tone: "is-ok",
        };
      }
      if (ex.ipUsageType === "mobile_isp") {
        return {
          label: copy.residentialPool.usageMobileIsp,
          tone: "is-ok",
        };
      }
      if (ex.ipUsageType === "business_isp") {
        return {
          label: copy.residentialPool.usageBusinessIsp,
          tone: "is-blue",
        };
      }
      return {
        label: copy.residentialPool.usageHostingDc,
        tone: "is-danger",
      };
    };

    return { egressStats, resolveExit, formatGeo, formatUsageBadge };
  }, [overview?.residentialPool?.exits, copy.residentialPool]);

  function syncSettingsDraft(data: AdminTrafficOverview) {
    setSettingsMode(data.settings.enforceMode);
    setSettingsInterval(String(data.settings.pollIntervalSec));
  }

  function pickDefaultExitKey(
    exitGroups: readonly AdminXuiNodeExitSummary[],
    preferredKey?: string | null,
    avoidKey?: string | null,
  ): string {
    if (exitGroups.length === 0) return "__manual__";
    if (preferredKey !== undefined && preferredKey !== null && preferredKey !== "") {
      const matched = exitGroups.find(
        (g) => g.exitKey.toLowerCase() === preferredKey.toLowerCase(),
      );
      if (matched !== undefined) return matched.exitKey;
    }
    const candidates =
      avoidKey !== undefined && avoidKey !== null && avoidKey !== ""
        ? exitGroups.filter((g) => g.exitKey.toLowerCase() !== avoidKey.toLowerCase())
        : exitGroups;
    const pool = candidates.length > 0 ? candidates : exitGroups;
    const idle = pool.find((g) => g.primaryAccountCount === 0);
    return (idle ?? pool[0])!.exitKey;
  }

  function resolveNodeIdentityById(
    nodeId: number,
    fallback?: {
      readonly region?: string | null;
      readonly domain?: string | null;
      readonly ip?: string | null;
      readonly relayHost?: string | null;
    },
  ): {
    readonly region: string | null;
    readonly domain: string | null;
    readonly ip: string | null;
    readonly relayHost: string | null;
  } {
    const found = (overview?.nodes ?? []).find((n) => n.id === nodeId);
    const region =
      (fallback?.region && fallback.region.trim()) ||
      (found?.region && found.region.trim()) ||
      null;
    const domain =
      (fallback?.domain && fallback.domain.trim()) ||
      (found?.relayDomain && found.relayDomain.trim()) ||
      null;
    const ip =
      (fallback?.ip && fallback.ip.trim()) ||
      (found?.relayIp && found.relayIp.trim()) ||
      null;
    const relayHost =
      ip ??
      domain ??
      (fallback?.relayHost && fallback.relayHost.trim()) ??
      found?.relayHost ??
      found?.publicHost ??
      null;
    return { region, domain, ip, relayHost };
  }

  function resolveNodeRelayHostById(
    nodeId: number,
    fallback?: string | null,
  ): string | null {
    return resolveNodeIdentityById(nodeId, { relayHost: fallback }).relayHost;
  }

  function formatExitPickerLabel(ex: {
    readonly exitKey: string;
    readonly targetHost?: string;
    readonly note?: string | null;
    readonly region?: string | null;
    readonly exitDomain?: string | null;
    readonly exitIp?: string | null;
    readonly displayLabel: string;
  }): string {
    const matched = residentialExits.find(
      (item) => item.exitKey.toLowerCase() === ex.exitKey.toLowerCase(),
    );
    const ip =
      ex.exitIp ?? matched?.exitIp ?? ex.targetHost ?? ex.exitKey;
    const poolEx = poolExitIndex.resolveExit({
      exitKey: ex.exitKey,
      ip,
    });
    const reg =
      poolExitIndex.formatGeo(poolEx) ?? ex.region ?? matched?.region ?? null;
    const dom = ex.exitDomain ?? matched?.exitDomain ?? null;
    const title = ex.note ?? matched?.note ?? ex.displayLabel;
    const prefix = reg ? `[${reg}] ` : "";
    const usageBadge = poolExitIndex.formatUsageBadge(poolEx);
    const addrParts = [
      ip ? `IP: ${ip}` : "",
      poolEx?.asnNumber
        ? `${poolEx.asnNumber}${poolEx.asnOrg ?? poolEx.isp ? ` ${poolEx.asnOrg ?? poolEx.isp}` : ""}`
        : "",
      usageBadge ? usageBadge.label : "",
      dom && dom !== ip ? `${copy.accountCard.kvDomainLabel}: ${dom}` : "",
    ].filter(Boolean);
    return `${prefix}${title}${addrParts.length > 0 ? ` · ${addrParts.join(" · ")}` : ""}`;
  }

  function formatCompactNodeFilterLabel(n: AdminXuiNode): string {
    const ipOrHost = n.relayIp ?? n.relayHost ?? n.relayDomain ?? n.publicHost ?? "";
    const shortLabel = n.label.replace(/\s*·\s*(?:演示数据\s*·\s*)?非报价/g, "").trim();
    const title =
      shortLabel !== "" && shortLabel.toLowerCase() !== n.code.toLowerCase()
        ? `${n.code} · ${shortLabel}`
        : n.code;
    return ipOrHost !== "" ? `${title} (${ipOrHost})` : title;
  }

  function formatCompactExitFilterLabel(ex: AdminResidentialExitTopology): string {
    const ip = ex.exitIp ?? ex.targetHost ?? ex.exitKey;
    const poolEx = poolExitIndex.resolveExit({ exitKey: ex.exitKey, ip });
    const rawTitle = (ex.note ?? ex.displayLabel).replace(
      /\s*·\s*(?:演示数据\s*·\s*)?非报价/g,
      "",
    ).trim();
    const shortTitle =
      rawTitle !== "" && rawTitle !== ip ? rawTitle : ip;
    const geo = poolExitIndex.formatGeo(poolEx) ?? ex.region;
    const prefix = geo ? `${geo} · ` : "";
    const ipSuffix = ip && shortTitle !== ip ? ` (${ip})` : "";
    const asnSuffix = poolEx?.asnNumber ? ` · ${poolEx.asnNumber}` : "";
    return `${prefix}${shortTitle}${ipSuffix}${asnSuffix} · ${copy.accountCard.exitPrimarySummary(ex.primaryAccounts.length)}`;
  }

  function formatStructuredRelaySummary(input: {
    readonly nodeCode: string;
    readonly nodeLabel?: string | null;
    readonly region?: string | null;
    readonly domain?: string | null;
    readonly ip?: string | null;
  }): string {
    const cleanLabel =
      input.nodeLabel && input.nodeLabel.trim() !== ""
        ? `${input.nodeLabel.trim()} (${input.nodeCode})`
        : input.nodeCode;
    const meta = [input.region, input.domain, input.ip].filter(
      (x): x is string => Boolean(x && x.trim() !== ""),
    );
    return meta.length > 0 ? `${cleanLabel} · ${meta.join(" · ")}` : cleanLabel;
  }

  function formatStructuredExitSummary(input: {
    readonly name: string;
    readonly region?: string | null;
    readonly domain?: string | null;
    readonly ip?: string | null;
  }): string {
    const meta = [input.region, input.ip].filter(
      (x): x is string => Boolean(x && x.trim() !== ""),
    );
    return meta.length > 0 ? `${input.name} (${meta.join(" · ")})` : input.name;
  }

  function summarizeAccountTopology(acct: AdminTrafficAccount) {
    const relaySet = new Set<string>();
    const relayLabelSet = new Set<string>();
    const primaryExitSet = new Set<string>();
    const backupExitSet = new Set<string>();
    const pendingExitSet = new Set<string>();
    let firstPrimaryExitKey: string | null = null;
    let includedSubCount = 0;
    let excludedSubCount = 0;
    let hasBlackhole = false;
    let hasDirectLeak = false;

    for (const b of acct.bindings) {
      relaySet.add(b.nodeCode);
      const nid = resolveNodeIdentityById(b.nodeId, {
        region: b.nodeRegion,
        domain: b.nodeDomain,
        ip: b.nodeIp,
        relayHost: b.nodeRelayHost,
      });
      relayLabelSet.add(
        formatStructuredRelaySummary({
          nodeCode: b.nodeCode,
          nodeLabel: b.nodeLabel,
          region: nid.region,
          domain: nid.domain,
          ip: nid.ip,
        }),
      );
      if (b.excludeFromSub) {
        excludedSubCount += 1;
      } else {
        includedSubCount += 1;
      }
      if (b.routeStatus === "blackhole_blocked") hasBlackhole = true;
      if (isUnexpectedDirectLeak(b)) hasDirectLeak = true;
      if (b.routeStatus === "pending_idle_apply") {
        pendingExitSet.add(b.desiredExitLabel ?? b.desiredExitGroupKey ?? "—");
      }
      const exitKey = b.exitGroupKey ?? b.desiredExitGroupKey ?? null;
      if (exitKey !== null) {
        const matchedExit = residentialExits.find(
          (ex) => ex.exitKey.toLowerCase() === exitKey.toLowerCase(),
        );
        const exitName =
          b.exitNote ??
          matchedExit?.note ??
          b.exitLabel ??
          b.desiredExitLabel ??
          exitKey;
        const exitSummary = formatStructuredExitSummary({
          name: exitName,
          region: b.exitRegion ?? matchedExit?.region ?? null,
          domain: b.exitDomain ?? matchedExit?.exitDomain ?? null,
          ip: b.exitIp ?? matchedExit?.exitIp ?? exitKey,
        });
        if (b.isBackupExit || b.role === "backup") {
          backupExitSet.add(exitSummary);
        } else {
          primaryExitSet.add(exitSummary);
          if (firstPrimaryExitKey === null) {
            firstPrimaryExitKey = exitKey;
          }
        }
      }
    }

    return {
      relayCodes: Array.from(relaySet),
      relayLabels: Array.from(relayLabelSet),
      primaryExits: Array.from(primaryExitSet),
      backupExits: Array.from(backupExitSet),
      pendingExits: Array.from(pendingExitSet),
      firstPrimaryExitKey,
      includedSubCount,
      excludedSubCount,
      hasBlackhole,
      hasDirectLeak,
      hasRouteIssue: hasBlackhole || hasDirectLeak || pendingExitSet.size > 0,
    };
  }

  function summarizeCompactRouteLine(acct: AdminTrafficAccount): {
    readonly relayText: string;
    readonly exitText: string | null;
    readonly fullTitle: string;
  } {
    if (acct.bindings.length === 0) {
      return {
        relayText: copy.accountCard.compactNoLegs,
        exitText: null,
        fullTitle: copy.accountCard.compactNoLegs,
      };
    }

    const relayCodes = Array.from(new Set(acct.bindings.map((b) => b.nodeCode)));
    const relayText =
      acct.bindings.length === 1
        ? `${acct.bindings[0]!.nodeCode}:${acct.bindings[0]!.inboundPort}`
        : relayCodes.length <= 3
          ? relayCodes.join(" / ")
          : `${relayCodes.slice(0, 3).join(" / ")} +${relayCodes.length - 3}`;

    const exitLabels: string[] = [];
    const seenExitKeys = new Set<string>();
    for (const b of acct.bindings) {
      const ek = b.exitGroupKey ?? b.desiredExitGroupKey ?? null;
      if (ek === null) continue;
      const norm = ek.toLowerCase();
      if (seenExitKeys.has(norm)) continue;
      seenExitKeys.add(norm);
      const matched = residentialExits.find(
        (ex) => ex.exitKey.toLowerCase() === norm,
      );
      const rawName = (
        b.exitNote ??
        matched?.note ??
        b.exitLabel ??
        b.desiredExitLabel ??
        ek
      )
        .replace(/\s*·\s*(?:演示数据\s*·\s*)?非报价/g, "")
        .trim();
      const ip = (b.exitIp ?? matched?.exitIp ?? ek).trim();
      const shortExit =
        ip !== "" && !rawName.includes(ip) ? `${rawName} (${ip})` : rawName;
      exitLabels.push(shortExit);
    }

    let exitText: string | null = null;
    if (exitLabels.length === 1) {
      exitText = exitLabels[0]!;
    } else if (exitLabels.length > 1) {
      exitText = copy.accountCard.compactExtraExits(
        exitLabels[0]!,
        exitLabels.length - 1,
      );
    } else if (acct.bindings[0]!.inboundPort !== 443) {
      exitText = copy.accountCard.legDirectNon443Tag(acct.bindings[0]!.inboundPort);
    }

    const fullTitle =
      exitLabels.length > 0
        ? `${relayCodes.join(" / ")} ➔ ${exitLabels.join(listSep)}`
        : relayText;

    return { relayText, exitText, fullTitle };
  }

  async function ensureNodeProvisioningOptions(
    nodeId: number,
    onLoaded?: (data: {
      readonly inbounds: readonly AdminNodeInboundOption[];
      readonly unboundClients: readonly AdminNodeUnboundClientOption[];
      readonly exitGroups: readonly AdminXuiNodeExitSummary[];
      readonly hasActiveStream: boolean;
      readonly activeStreamSummary: string | null;
    }) => void,
  ) {
    if (nodeId <= 0) return;
    setNodeOptionsCache((prev) => ({
      ...prev,
      [nodeId]: {
        loading: true,
        inbounds: prev[nodeId]?.inbounds ?? [],
        unboundClients: prev[nodeId]?.unboundClients ?? [],
        exitGroups: prev[nodeId]?.exitGroups ?? [],
        hasActiveStream: prev[nodeId]?.hasActiveStream ?? false,
        activeStreamSummary: prev[nodeId]?.activeStreamSummary ?? null,
      },
    }));
    try {
      const res = await getAdminXuiNodeProvisioningOptions(nodeId);
      const normalized = {
        inbounds: res.inbounds,
        unboundClients: res.unboundClients,
        exitGroups: res.exitGroups ?? [],
        hasActiveStream: res.hasActiveStream === true,
        activeStreamSummary: res.activeStreamSummary ?? null,
      };
      setNodeOptionsCache((prev) => ({
        ...prev,
        [nodeId]: {
          loading: false,
          ...normalized,
        },
      }));
      onLoaded?.(normalized);
    } catch (err) {
      setNodeOptionsCache((prev) => ({
        ...prev,
        [nodeId]: {
          loading: false,
          inbounds: [],
          unboundClients: [],
          exitGroups: [],
          hasActiveStream: false,
          activeStreamSummary: null,
        },
      }));
      setError(translateError(err));
    }
  }

  function initCreateNodeSelection(ov: AdminTrafficOverview | null) {
    const firstNode = ov?.nodes.find((n) => n.isEnabled) ?? ov?.nodes[0];
    if (firstNode !== undefined) {
      const targetNodeId = newLegNodeId > 0 ? newLegNodeId : firstNode.id;
      if (newLegNodeId === 0) setNewLegNodeId(targetNodeId);
      void ensureNodeProvisioningOptions(targetNodeId, (loaded) => {
        if (loaded.inbounds[0] !== undefined) setNewLegInboundId(loaded.inbounds[0].id);
        if (loaded.unboundClients[0] !== undefined) {
          setNewLegExistingEmail(loaded.unboundClients[0].clientEmail);
        }
        setNewLegTargetExitKey((prev) =>
          prev !== "" ? prev : pickDefaultExitKey(loaded.exitGroups),
        );
      });
    }
  }

  function prefillCreateFromService(
    svc: AdminLinkableServiceTarget,
    ov: AdminTrafficOverview | null = overview,
  ) {
    const seedKey = sanitizeAccountKeySeed(`ord-${svc.orderRef}`);
    const seedName = svc.ownerEmail
      ? `${svc.ownerEmail} (${svc.orderRef})`
      : svc.orderRef;
    const isLivePlan =
      (svc.specId ?? "").toLowerCase().includes("live") ||
      svc.suggestedQuota2xBytes >= gibToBytes(1000);
    const defaultRole: TrafficBindingRole = isLivePlan ? "live" : "primary";

    setSubview("accounts");
    setShowCreateAccount(true);
    setNewAcctKey(seedKey);
    setNewAcctName(seedName);
    setNewAcctQuotaGiB(bytesToGiBString(svc.suggestedQuota2xBytes));
    setNewAcctCycleDays("30");
    setNewAcctLinkKey(`service:${svc.serviceId}`);
    setNewAcctStandaloneEnds("");
    setNewAcctLiveProt(isLivePlan);
    setNewLegRole(defaultRole);
    setNewLegTerminalProfile(defaultTerminalProfileForRole(defaultRole));
    setNewLegEmail(suggestClientEmail(defaultRole, seedKey, 1));
    setNewLegEmailManual(false);
    setNewLegComment(seedName);
    setNewLegCommentManual(false);
    setNewLegConfirm443(false);
    setNewDeliverOnCreate(svc.serviceStatus === "pending_open");
    setNewDeliverLineLabel(seedName);
    initCreateNodeSelection(ov);
    void ensureMonitorTargetsLoaded();
  }

  function prefillCreateFromGrant(
    gr: AdminLinkableGrantTarget,
    ov: AdminTrafficOverview | null = overview,
  ) {
    const seedKey = sanitizeAccountKeySeed(`grant-${gr.grantId}`);
    const seedName = `${gr.label} (${gr.ownerEmail})`;
    setSubview("accounts");
    setShowCreateAccount(true);
    setNewAcctKey(seedKey);
    setNewAcctName(seedName);
    setNewAcctQuotaGiB(bytesToGiBString(gr.suggestedQuota2xBytes));
    setNewAcctCycleDays("30");
    setNewAcctLinkKey(`grant:${gr.grantId}`);
    setNewAcctStandaloneEnds("");
    setNewAcctLiveProt(true);
    setNewLegRole("live");
    setNewLegTerminalProfile("wg_carrier");
    setNewLegEmail(suggestClientEmail("live", seedKey, 1));
    setNewLegEmailManual(false);
    setNewLegComment(seedName);
    setNewLegCommentManual(false);
    setNewLegConfirm443(false);
    setNewDeliverOnCreate(gr.deliveryStatus === "pending_open");
    setNewDeliverLineLabel(gr.label);
    initCreateNodeSelection(ov);
    void ensureMonitorTargetsLoaded();
  }

  async function reloadAll(signal?: AbortSignal) {
    setLoading(true);
    setError(null);
    try {
      const [ov, targets] = await Promise.all([
        getAdminTrafficOverview(signal),
        getAdminTrafficLinkableTargets(signal).catch(() => null),
      ]);
      void ensureBuyerDirectoryLoaded(buyerSearchText);
      setOverview(ov);
      syncSettingsDraft(ov);
      if (targets !== null) {
        setLinkTargets(targets);
        if (typeof window !== "undefined") {
          try {
            const rawPrefill = window.sessionStorage?.getItem(
              PENDING_SERVICE_PREFILL_STORAGE_KEY,
            );
            if (rawPrefill !== null && rawPrefill !== undefined && rawPrefill !== "") {
              window.sessionStorage?.removeItem(PENDING_SERVICE_PREFILL_STORAGE_KEY);
              const targetServiceId = Number.parseInt(rawPrefill, 10);
              const matched = targets.services.find(
                (s) => s.serviceId === targetServiceId && s.boundAccountId === null,
              );
              if (matched !== undefined) {
                prefillCreateFromService(matched, ov);
              }
            }
          } catch {
            // Ignore storage errors in sandboxed/private contexts
          }
        }
      }
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      setError(translateError(err));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    const controller = new AbortController();
    void reloadAll(controller.signal);
    return () => controller.abort();
  }, []);

  function updateSingleAccountInState(updated: AdminTrafficAccount) {
    setOverview((prev) =>
      prev === null
        ? prev
        : {
            ...prev,
            accounts: prev.accounts.map((a) => (a.id === updated.id ? updated : a)),
          },
    );
  }

  function setAccountActionDrawer(accountId: number, next: AccountActionDrawer) {
    if (next === "extend") {
      setExtendAlsoResetCycle(false);
    }
    setActiveActionByAcct((prev) => ({
      ...prev,
      [accountId]: prev[accountId] === next ? null : next,
    }));
  }

  async function handlePollNow() {
    if (csrfToken === null) {
      setError(copy.errors.csrfNotReady);
      return;
    }
    setPolling(true);
    setError(null);
    setNotice(null);
    try {
      const next = await pollAdminTrafficNow(csrfToken);
      setOverview(next);
      syncSettingsDraft(next);
    } catch (err) {
      setError(translateError(err));
    } finally {
      setPolling(false);
    }
  }

  async function handleResetCircuitBreaker() {
    if (csrfToken === null) {
      setError(copy.errors.csrfNotReady);
      return;
    }
    setError(null);
    try {
      const res = await resetAdminTrafficCircuitBreaker(csrfToken);
      setOverview((prev) => (prev === null ? prev : { ...prev, settings: res.settings }));
    } catch (err) {
      setError(translateError(err));
    }
  }

  function parseLinkDropdown(linkKey: string): {
    readonly serviceId: number | null;
    readonly grantId: number | null;
    readonly directUserId: number | null;
  } {
    if (linkKey.startsWith("service:")) {
      return {
        serviceId: Number.parseInt(linkKey.slice("service:".length), 10),
        grantId: null,
        directUserId: null,
      };
    }
    if (linkKey.startsWith("grant:")) {
      return {
        serviceId: null,
        grantId: Number.parseInt(linkKey.slice("grant:".length), 10),
        directUserId: null,
      };
    }
    if (linkKey.startsWith("user:")) {
      return {
        serviceId: null,
        grantId: null,
        directUserId: Number.parseInt(linkKey.slice("user:".length), 10),
      };
    }
    return { serviceId: null, grantId: null, directUserId: null };
  }

  async function resolveOrCreateBuyerLink(
    linkKey: string,
    opts: {
      readonly planId: string;
      readonly monthsStr: string;
      readonly displayName: string;
      readonly standaloneEndsIso: string | null;
    },
  ): Promise<{ readonly serviceId: number | null; readonly grantId: number | null }> {
    const parsed = parseLinkDropdown(linkKey);
    if (parsed.directUserId === null) {
      return { serviceId: parsed.serviceId, grantId: parsed.grantId };
    }
    let plans = catalogPlans;
    if (plans.length === 0) {
      plans = await getAdminPlans();
      setCatalogPlans(plans);
    }
    const chosenPlan =
      plans.find((p) => String(p.id) === opts.planId) ??
      plans.find((p) => p.durationId === "month-1") ??
      plans[0];
    if (chosenPlan === undefined || csrfToken === null) {
      throw new TrafficAdminApiError("invalid_request", 400);
    }
    const months = Number.parseInt(opts.monthsStr, 10);
    if (!Number.isSafeInteger(months) || months < 1 || months > 120) {
      throw new TrafficAdminApiError("invalid_request", 400);
    }
    const explicitEndsAt =
      opts.standaloneEndsIso !== null &&
      Number.isFinite(Date.parse(opts.standaloneEndsIso)) &&
      Date.parse(opts.standaloneEndsIso) > Date.now() + 60_000
        ? new Date(opts.standaloneEndsIso).toISOString()
        : null;
    const cleanLabel = opts.displayName.trim().slice(0, 80) || null;
    const createdGrant = await createAdminGrant(
      {
        userId: parsed.directUserId,
        typeId: chosenPlan.typeId,
        regionId: chosenPlan.regionId,
        ispId: chosenPlan.ispId,
        specId: chosenPlan.specId,
        durationId: chosenPlan.durationId,
        months,
        valueFen: chosenPlan.priceFen,
        label: cleanLabel,
        endsAt: explicitEndsAt,
        reason: "Traffic console direct buyer delivery",
      },
      csrfToken,
    );
    return { serviceId: null, grantId: createdGrant.id };
  }

  function handleSelectNewLinkKey(nextKey: string) {
    setNewAcctLinkKey(nextKey);
    if (nextKey.startsWith("service:")) {
      const id = Number.parseInt(nextKey.slice("service:".length), 10);
      const svc = linkTargets?.services.find((s) => s.serviceId === id);
      if (svc !== undefined) {
        setNewAcctQuotaGiB(bytesToGiBString(svc.suggestedQuota2xBytes));
        if (svc.serviceStatus === "pending_open") {
          setNewDeliverOnCreate(true);
          void ensureMonitorTargetsLoaded();
        } else {
          setNewDeliverOnCreate(false);
        }
      }
    } else if (nextKey.startsWith("grant:")) {
      const id = Number.parseInt(nextKey.slice("grant:".length), 10);
      const gr = linkTargets?.grants.find((g) => g.grantId === id);
      if (gr !== undefined) {
        setNewAcctQuotaGiB(bytesToGiBString(gr.suggestedQuota2xBytes));
        if (gr.deliveryStatus === "pending_open") {
          setNewDeliverOnCreate(true);
          void ensureMonitorTargetsLoaded();
        } else {
          setNewDeliverOnCreate(false);
        }
      }
    } else if (nextKey.startsWith("user:")) {
      setNewDeliverOnCreate(true);
      void ensureMonitorTargetsLoaded();
      void ensureBuyerDirectoryLoaded(buyerSearchText);
      const userId = Number.parseInt(nextKey.slice("user:".length), 10);
      const u = buyerUsers.find((item) => item.id === userId);
      if (u !== undefined && newAcctName.trim() === "") {
        setNewAcctName(u.email);
        if (!newLegCommentManual) {
          setNewLegComment(u.email);
        }
      }
    } else {
      setNewDeliverOnCreate(false);
    }
  }

  function openNewAccountDrawer() {
    setShowCreateAccount(true);
    setNewLegConfirm443(false);
    initCreateNodeSelection(overview);
    void ensureBuyerDirectoryLoaded(buyerSearchText);
  }

  const newAccountNodeOpts = nodeOptionsCache[newLegNodeId];
  const selectedNewInbound = useMemo(
    () =>
      (newAccountNodeOpts?.inbounds ?? []).find((inb) => inb.id === newLegInboundId),
    [newAccountNodeOpts, newLegInboundId],
  );

  const addLegNodeOpts = nodeOptionsCache[addLegNodeId];
  const selectedAddInbound = useMemo(
    () =>
      (addLegNodeOpts?.inbounds ?? []).find((inb) => inb.id === addLegInboundId),
    [addLegNodeOpts, addLegInboundId],
  );

  const activeMonitorTargets = useMemo(
    () => monitorTargets.filter((item) => item.state === "active"),
    [monitorTargets],
  );

  async function handleCreateManagedAccount(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (csrfToken === null) {
      setError(copy.errors.csrfNotReady);
      return;
    }
    const parsedGiB = Number.parseFloat(newAcctQuotaGiB);
    const parsedCycle = Number.parseInt(newAcctCycleDays, 10);
    if (
      newAcctKey.trim() === "" ||
      newAcctName.trim() === "" ||
      !Number.isFinite(parsedGiB) ||
      parsedGiB < 0 ||
      !Number.isSafeInteger(parsedCycle) ||
      parsedCycle < 0 ||
      parsedCycle > 366
    ) {
      setError(copy.errors.invalidInput);
      return;
    }
    const prelimLink = parseLinkDropdown(newAcctLinkKey);
    let standaloneEndsAt: string | null = null;
    if (newAcctStandaloneEnds.trim() !== "") {
      const d = new Date(newAcctStandaloneEnds);
      if (!Number.isFinite(d.getTime())) {
        setError(copy.errors.invalidInput);
        return;
      }
      standaloneEndsAt = d.toISOString();
    }

    let initialLeg: AdminAddLegPayload | null = null;
    if (newLegMode === "create_remote") {
      if (newLegNodeId <= 0 || newLegInboundId <= 0 || newLegEmail.trim() === "") {
        setError(copy.errors.invalidInput);
        return;
      }
      const chosenExitKey =
        selectedNewInbound?.requiresRoutingConfirm &&
        newLegTargetExitKey !== "" &&
        newLegTargetExitKey !== "__manual__"
          ? newLegTargetExitKey
          : null;
      if (
        selectedNewInbound?.requiresRoutingConfirm &&
        chosenExitKey === null &&
        !newLegConfirm443
      ) {
        setError(copy.errors.port443ConfirmRequired);
        return;
      }
      initialLeg = {
        mode: "create_remote",
        nodeId: newLegNodeId,
        inboundId: newLegInboundId,
        clientEmail: newLegEmail.trim(),
        comment: newLegComment.trim(),
        role: newLegRole,
        terminalProfile: newLegTerminalProfile,
        ...(chosenExitKey !== null
          ? { targetExitKey: chosenExitKey }
          : { confirmPort443Routing: newLegConfirm443 }),
      };
    } else if (newLegMode === "bind_existing") {
      if (newLegNodeId <= 0 || newLegExistingEmail.trim() === "") {
        setError(copy.errors.invalidInput);
        return;
      }
      initialLeg = {
        mode: "bind_existing",
        nodeId: newLegNodeId,
        clientEmail: newLegExistingEmail.trim(),
        role: newLegRole,
        importCurrentUsage: newLegCarryUsage,
      };
    }

    const willHaveLink =
      prelimLink.serviceId !== null ||
      prelimLink.grantId !== null ||
      prelimLink.directUserId !== null;
    let deliverToBuyer: AdminDeliverToBuyerPayload | undefined;
    if (newDeliverOnCreate && willHaveLink) {
      deliverToBuyer = monitorUnavailable
        ? {
            enabled: true,
            monitorTargetKey: null,
            lineLabel: newDeliverLineLabel.trim() || newAcctName.trim(),
            allowUnbound: newDeliverAllowUnbound,
          }
        : {
            enabled: true,
            monitorTargetKey: newDeliverMonitorKey || null,
            lineLabel: newDeliverLineLabel.trim() || newAcctName.trim(),
          };
    }

    setCreatingAccount(true);
    setError(null);
    setNotice(null);
    try {
      const { serviceId, grantId } = await resolveOrCreateBuyerLink(
        newAcctLinkKey,
        {
          planId: newDirectPlanId,
          monthsStr: newDirectMonths,
          displayName: newAcctName.trim(),
          standaloneEndsIso: standaloneEndsAt,
        },
      );
      await createAdminTrafficAccount(csrfToken, {
        accountKey: newAcctKey.trim(),
        displayName: newAcctName.trim(),
        monthlyQuotaBytes: gibToBytes(parsedGiB),
        cycleDays: parsedCycle,
        standaloneEndsAt,
        serviceId,
        grantId,
        isLiveProtected: newAcctLiveProt,
        autoEnforce: newAcctAutoEnforce,
        note: newAcctNote.trim() || null,
        initialLeg,
        ...(deliverToBuyer !== undefined ? { deliverToBuyer } : {}),
      });
      setShowCreateAccount(false);
      setNewAcctKey("");
      setNewAcctName("");
      setNewAcctLinkKey("none");
      setNewLegEmail("");
      setNewLegEmailManual(false);
      setNewLegComment("");
      setNewLegCommentManual(false);
      setNewLegConfirm443(false);
      setNewDeliverOnCreate(false);
      setNodeOptionsCache({});
      await reloadAll();
    } catch (err) {
      setError(translateError(err));
    } finally {
      setCreatingAccount(false);
    }
  }

  async function handleDeliverExistingAccount(acct: AdminTrafficAccount) {
    if (csrfToken === null) {
      setError(copy.errors.csrfNotReady);
      return;
    }
    if (cardDeliverTargetKey === "none") {
      setError(copy.errors.deliveryRequiresLink);
      return;
    }
    const payload: AdminDeliverToBuyerPayload = monitorUnavailable
      ? {
          enabled: true,
          monitorTargetKey: null,
          lineLabel: cardDeliverLineLabel.trim() || acct.displayName,
          allowUnbound: cardDeliverAllowUnbound,
        }
      : {
          enabled: true,
          monitorTargetKey: cardDeliverMonitorKey || null,
          lineLabel: cardDeliverLineLabel.trim() || acct.displayName,
        };
    setBusyAccountId(acct.id);
    setError(null);
    try {
      const resolved = await resolveOrCreateBuyerLink(cardDeliverTargetKey, {
        planId: cardDirectPlanId,
        monthsStr: cardDirectMonths,
        displayName: acct.displayName,
        standaloneEndsIso: acct.standaloneEndsAt,
      });
      if (
        resolved.serviceId !== acct.serviceId ||
        resolved.grantId !== acct.grantId
      ) {
        await patchAdminTrafficAccount(csrfToken, acct.id, {
          serviceId: resolved.serviceId,
          grantId: resolved.grantId,
        });
      }
      const res = await deliverAdminTrafficAccountToBuyer(
        csrfToken,
        acct.id,
        payload,
      );
      updateSingleAccountInState(res.account);
      setActiveActionByAcct((prev) => ({ ...prev, [acct.id]: null }));
      await reloadAll();
    } catch (err) {
      setError(translateError(err));
    } finally {
      setBusyAccountId(null);
    }
  }

  async function handleConfirmDeleteAccount(accountId: number) {
    if (csrfToken === null) {
      setError(copy.errors.csrfNotReady);
      return;
    }
    setBusyAccountId(accountId);
    setError(null);
    try {
      await deleteAdminTrafficAccount(csrfToken, accountId, deleteAcctAlsoRemote);
      setConfirmDeleteAcctId(null);
      setDeleteAcctAlsoRemote(false);
      setNodeOptionsCache({});
      await reloadAll();
    } catch (err) {
      setError(translateError(err));
    } finally {
      setBusyAccountId(null);
    }
  }

  function openAddLegDrawer(acct: AdminTrafficAccount) {
    const firstNode = overview?.nodes.find((n) => n.isEnabled) ?? overview?.nodes[0];
    const nextRole: TrafficBindingRole = acct.bindings.some((b) => b.role === "live")
      ? "app"
      : "live";
    const acctTopo = summarizeAccountTopology(acct);
    setAddingLegAcctId(acct.id);
    setAddLegRole(nextRole);
    setAddLegTerminalProfile(defaultTerminalProfileForRole(nextRole));
    setAddLegEmail(
      suggestClientEmail(nextRole, acct.accountKey, acct.bindings.length + 1),
    );
    setAddLegEmailManual(false);
    setAddLegComment(acct.displayName);
    setAddLegConfirm443(false);
    if (firstNode !== undefined) {
      setAddLegNodeId(firstNode.id);
      void ensureNodeProvisioningOptions(firstNode.id, (loaded) => {
        if (loaded.inbounds[0] !== undefined) setAddLegInboundId(loaded.inbounds[0].id);
        if (loaded.unboundClients[0] !== undefined) {
          setAddLegExistingEmail(loaded.unboundClients[0].clientEmail);
        } else {
          setAddLegExistingEmail("");
        }
        setAddLegTargetExitKey(
          pickDefaultExitKey(loaded.exitGroups, acctTopo.firstPrimaryExitKey),
        );
      });
    }
  }

  async function handleAddLegSubmit(event: FormEvent<HTMLFormElement>, accountId: number) {
    event.preventDefault();
    if (csrfToken === null) {
      setError(copy.errors.csrfNotReady);
      return;
    }
    let payload: AdminAddLegPayload;
    if (addLegMode === "create_remote") {
      if (addLegNodeId <= 0 || addLegInboundId <= 0 || addLegEmail.trim() === "") {
        setError(copy.errors.invalidInput);
        return;
      }
      const chosenExitKey =
        selectedAddInbound?.requiresRoutingConfirm &&
        addLegTargetExitKey !== "" &&
        addLegTargetExitKey !== "__manual__"
          ? addLegTargetExitKey
          : null;
      if (
        selectedAddInbound?.requiresRoutingConfirm &&
        chosenExitKey === null &&
        !addLegConfirm443
      ) {
        setError(copy.errors.port443ConfirmRequired);
        return;
      }
      payload = {
        mode: "create_remote",
        nodeId: addLegNodeId,
        inboundId: addLegInboundId,
        clientEmail: addLegEmail.trim(),
        comment: addLegComment.trim(),
        role: addLegRole,
        terminalProfile: addLegTerminalProfile,
        ...(chosenExitKey !== null
          ? { targetExitKey: chosenExitKey }
          : { confirmPort443Routing: addLegConfirm443 }),
      };
    } else {
      if (addLegNodeId <= 0 || addLegExistingEmail.trim() === "") {
        setError(copy.errors.invalidInput);
        return;
      }
      payload = {
        mode: "bind_existing",
        nodeId: addLegNodeId,
        clientEmail: addLegExistingEmail.trim(),
        role: addLegRole,
        importCurrentUsage: addLegCarryUsage,
      };
    }

    setBusyAccountId(accountId);
    setError(null);
    try {
      const res = await addAdminTrafficAccountBinding(csrfToken, accountId, payload);
      updateSingleAccountInState(res.account);
      setAddingLegAcctId(null);
      setAddLegConfirm443(false);
      setNodeOptionsCache({});
      await reloadAll();
    } catch (err) {
      setError(translateError(err));
    } finally {
      setBusyAccountId(null);
    }
  }

  async function handleConfirmRemoveLeg(accountId: number, bindingId: number) {
    if (csrfToken === null) {
      setError(copy.errors.csrfNotReady);
      return;
    }
    setBusyAccountId(accountId);
    setError(null);
    try {
      const res = await removeAdminTrafficAccountBinding(
        csrfToken,
        accountId,
        bindingId,
        removeLegAlsoRemote,
      );
      updateSingleAccountInState(res.account);
      setConfirmRemoveBindingId(null);
      setRemoveLegAlsoRemote(false);
      setNodeOptionsCache({});
      await reloadAll();
    } catch (err) {
      setError(translateError(err));
    } finally {
      setBusyAccountId(null);
    }
  }

  async function handlePatchLeg(
    accountId: number,
    bindingId: number,
    patch: {
      readonly comment?: string;
      readonly role?: TrafficBindingRole;
      readonly enabled?: boolean;
      readonly clearEmailAlert?: boolean;
      readonly excludeFromSub?: boolean;
      readonly targetExitKey?: string;
    },
    closeCommentEditor = false,
  ) {
    if (csrfToken === null) {
      setError(copy.errors.csrfNotReady);
      return;
    }
    setBusyAccountId(accountId);
    setError(null);
    try {
      const res = await patchAdminTrafficBinding(csrfToken, accountId, bindingId, patch);
      updateSingleAccountInState(res.account);
      if (closeCommentEditor) setEditingCommentBindingId(null);
      if (patch.targetExitKey !== undefined) {
        setSwitchingExitBindingId(null);
        setNodeOptionsCache({});
        await reloadAll();
      }
    } catch (err) {
      setError(translateError(err));
    } finally {
      setBusyAccountId(null);
    }
  }

  async function handleRunCrossNodeSearch(overrideQuery?: string) {
    const q = overrideQuery !== undefined ? overrideQuery : crossSearchQuery;
    setCrossSearchLoading(true);
    setError(null);
    try {
      const res = await searchAdminTrafficClientsAcrossNodes(q);
      setCrossSearchItems(res.items);
      setCrossSearchRan(true);
    } catch (err) {
      setError(translateError(err));
    } finally {
      setCrossSearchLoading(false);
    }
  }

  function handleUseCrossClientForNewAccount(item: AdminCrossNodeClientSearchItem) {
    const seedKey = sanitizeAccountKeySeed(
      item.clientEmail.replace(/^(?:live|app|bak|backup)-/i, ""),
    );
    const seedName =
      item.comment.trim() !== ""
        ? item.comment.trim()
        : `${item.clientEmail} (${item.nodeCode})`;
    const inferredRole: TrafficBindingRole = /^app-/i.test(item.clientEmail)
      ? "app"
      : /-(?:e[2-9]|bak|backup)$/i.test(item.clientEmail)
        ? "backup"
        : /^live-/i.test(item.clientEmail) || item.isWgCarrierOnly
          ? "live"
          : "primary";

    setSubview("accounts");
    setShowCreateAccount(true);
    setNewAcctKey(seedKey);
    setNewAcctName(seedName);
    setNewLegMode("bind_existing");
    setNewLegNodeId(item.nodeId);
    setNewLegRole(inferredRole);
    setNewLegExistingEmail(item.clientEmail);
    void ensureNodeProvisioningOptions(item.nodeId, () => {
      setNewLegExistingEmail(item.clientEmail);
    });
    void ensureBuyerDirectoryLoaded(buyerSearchText);
  }

  async function handleSaveExitNote(exitKey: string) {
    if (csrfToken === null) {
      setError(copy.errors.csrfNotReady);
      return;
    }
    setError(null);
    try {
      await putAdminResidentialExitNote(csrfToken, exitKey, {
        label: exitNoteDraft,
        region: exitRegionDraft,
        exitDomain: exitDomainDraft,
        exitIp: exitIpDraft,
      });
      setEditingExitNoteKey(null);
      setNodeOptionsCache({});
      await reloadAll();
    } catch (err) {
      setError(translateError(err));
    }
  }

  async function handleApplyPendingNodeRoutes(nodeId: number) {
    if (csrfToken === null) {
      setError(copy.errors.csrfNotReady);
      return;
    }
    setBusyNodeRouteId(nodeId);
    setError(null);
    setNotice(null);
    try {
      const res = await applyAdminNodePendingRoutesNow(csrfToken, nodeId, false);
      setOverview(res);
      setNodeOptionsCache({});
      setNotice(copy.nodes.pendingRoutesAppliedNotice(res.appliedCount));
    } catch (err) {
      setError(translateError(err));
    } finally {
      setBusyNodeRouteId(null);
    }
  }

  async function handleRollbackNodeRouting(nodeId: number) {
    if (csrfToken === null) {
      setError(copy.errors.csrfNotReady);
      return;
    }
    setBusyNodeRouteId(nodeId);
    setError(null);
    setNotice(null);
    try {
      const res = await rollbackAdminNodeRoutingSnapshot(csrfToken, nodeId, false);
      setOverview(res);
      setConfirmRollbackNodeId(null);
      setNodeOptionsCache({});
      setNotice(copy.nodes.rollbackDoneNotice);
    } catch (err) {
      setError(translateError(err));
    } finally {
      setBusyNodeRouteId(null);
    }
  }

  async function handleFetchLegLinks(accountId: number, bindingId: number) {
    setBusyAccountId(accountId);
    setError(null);
    try {
      const res = await getAdminTrafficBindingLinks(accountId, bindingId);
      setLegLinksByBinding((prev) => ({ ...prev, [bindingId]: res.links }));
      if (res.links[0] !== undefined) {
        void navigator.clipboard
          ?.writeText(res.links.join("\n"))
          .then(() => setCopiedBindingId(bindingId))
          .catch(() => undefined);
      }
    } catch (err) {
      setError(translateError(err));
    } finally {
      setBusyAccountId(null);
    }
  }

  function openAccountEditor(acct: AdminTrafficAccount) {
    setEditingAccountId(acct.id);
    setEditDisplayName(acct.displayName);
    setEditQuotaGiB(bytesToGiBString(acct.monthlyQuotaBytes));
    setEditCycleDays(String(acct.cycleDays));
    setEditStandaloneEnds(toDatetimeLocalInput(acct.standaloneEndsAt));
    if (acct.serviceId !== null) {
      setEditLinkKey(`service:${acct.serviceId}`);
    } else if (acct.grantId !== null) {
      setEditLinkKey(`grant:${acct.grantId}`);
    } else {
      setEditLinkKey("none");
    }
    setEditLiveProtected(acct.isLiveProtected);
    setEditAutoEnforce(acct.autoEnforce);
    setEditNote(acct.note ?? "");
    void ensureBuyerDirectoryLoaded(buyerSearchText);
  }

  async function handleSaveQuickRename(
    event: FormEvent<HTMLFormElement>,
    accountId: number,
  ) {
    event.preventDefault();
    if (csrfToken === null) {
      setError(copy.errors.csrfNotReady);
      return;
    }
    const trimmedName = quickRenameDraft.trim();
    if (trimmedName === "") {
      setError(copy.errors.invalidInput);
      return;
    }
    setBusyAccountId(accountId);
    setError(null);
    try {
      const res = await patchAdminTrafficAccount(csrfToken, accountId, {
        displayName: trimmedName,
        note: quickNoteDraft.trim() || null,
      });
      updateSingleAccountInState(res.account);
      setQuickRenameAcctId(null);
    } catch (err) {
      setError(translateError(err));
    } finally {
      setBusyAccountId(null);
    }
  }

  async function handleSaveAccountEdit(event: FormEvent<HTMLFormElement>, accountId: number) {
    event.preventDefault();
    if (csrfToken === null) {
      setError(copy.errors.csrfNotReady);
      return;
    }
    const parsedGiB = Number.parseFloat(editQuotaGiB);
    const parsedCycle = Number.parseInt(editCycleDays, 10);
    if (
      !Number.isFinite(parsedGiB) ||
      parsedGiB < 0 ||
      !Number.isSafeInteger(parsedCycle) ||
      parsedCycle < 0 ||
      parsedCycle > 366
    ) {
      setError(copy.errors.invalidInput);
      return;
    }
    let standaloneEndsAt: string | null = null;
    if (editStandaloneEnds.trim() !== "") {
      const d = new Date(editStandaloneEnds);
      if (!Number.isFinite(d.getTime())) {
        setError(copy.errors.invalidInput);
        return;
      }
      standaloneEndsAt = d.toISOString();
    }

    setBusyAccountId(accountId);
    setError(null);
    try {
      const { serviceId, grantId } = await resolveOrCreateBuyerLink(
        editLinkKey,
        {
          planId: cardDirectPlanId,
          monthsStr: cardDirectMonths,
          displayName: editDisplayName.trim(),
          standaloneEndsIso: standaloneEndsAt,
        },
      );
      const res = await patchAdminTrafficAccount(csrfToken, accountId, {
        displayName: editDisplayName.trim(),
        monthlyQuotaBytes: gibToBytes(parsedGiB),
        cycleDays: parsedCycle,
        standaloneEndsAt,
        serviceId,
        grantId,
        isLiveProtected: editLiveProtected,
        autoEnforce: editAutoEnforce,
        note: editNote.trim() || null,
      });
      updateSingleAccountInState(res.account);
      setEditingAccountId(null);
      await reloadAll();
    } catch (err) {
      setError(translateError(err));
    } finally {
      setBusyAccountId(null);
    }
  }

  async function handleAccountQuickAction(
    accountId: number,
    op: () => Promise<{ readonly account: AdminTrafficAccount }>,
    buildSuccessNotice?: (updated: AdminTrafficAccount) => string,
  ) {
    if (csrfToken === null) {
      setError(copy.errors.csrfNotReady);
      return;
    }
    setBusyAccountId(accountId);
    setError(null);
    setNotice(null);
    try {
      const res = await op();
      updateSingleAccountInState(res.account);
      setActiveActionByAcct((prev) => ({ ...prev, [accountId]: null }));
      if (buildSuccessNotice !== undefined) {
        setNotice(buildSuccessNotice(res.account));
      }
    } catch (err) {
      setError(translateError(err));
    } finally {
      setBusyAccountId(null);
    }
  }

  async function handleCopyOrRotateSubToken(accountId: number, rotate: boolean) {
    if (csrfToken === null) {
      setError(copy.errors.csrfNotReady);
      return;
    }
    setBusyAccountId(accountId);
    setError(null);
    try {
      const res = await generateAdminTrafficSubToken(csrfToken, accountId, rotate);
      const fullUrl =
        typeof window !== "undefined"
          ? `${window.location.origin}${res.subPath}`
          : res.subPath;
      setGeneratedSubByAcct((prev) => ({ ...prev, [accountId]: fullUrl }));
      setActiveActionByAcct((prev) => ({ ...prev, [accountId]: null }));
      void navigator.clipboard
        ?.writeText(fullUrl)
        .then(() => setCopiedAcctId(accountId))
        .catch(() => undefined);
    } catch (err) {
      setError(translateError(err));
    } finally {
      setBusyAccountId(null);
    }
  }

  async function handleCreateNode(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (csrfToken === null) {
      setError(copy.errors.csrfNotReady);
      return;
    }
    setCreatingNode(true);
    setError(null);
    setNotice(null);
    try {
      const res = await createAdminXuiNode(csrfToken, {
        code: nodeCode.trim(),
        label: nodeLabel.trim(),
        ...(nodeRegion.trim() !== "" ? { region: nodeRegion.trim() } : {}),
        ...(nodeRelayDomain.trim() !== ""
          ? { relayDomain: nodeRelayDomain.trim() }
          : {}),
        ...(nodeRelayIp.trim() !== "" ? { relayIp: nodeRelayIp.trim() } : {}),
        ...(nodePublicHost.trim() !== ""
          ? { publicHost: nodePublicHost.trim() }
          : {}),
        baseUrl: nodeBaseUrl.trim(),
        apiToken: nodeApiToken.trim(),
        billingMultiplier: nodeMultiplier,
      });
      setOverview((prev) =>
        prev === null ? prev : { ...prev, nodes: [...prev.nodes, res.node] },
      );
      setNodeCode("");
      setNodeLabel("");
      setNodeRegion("");
      setNodeRelayDomain("");
      setNodeRelayIp("");
      setNodePublicHost("");
      setNodeBaseUrl("");
      setNodeApiToken("");
      setShowCreateNodeForm(false);
    } catch (err) {
      setError(translateError(err));
    } finally {
      setCreatingNode(false);
    }
  }

  async function handleOpenNodePanel(nodeId: number) {
    setError(null);
    try {
      const res = await getAdminXuiNodePanelUrl(nodeId);
      if (typeof window !== "undefined") {
        window.open(res.panelUrl, "_blank", "noopener,noreferrer");
      }
    } catch (err) {
      setError(translateError(err));
    }
  }

  function openNodeEditor(node: AdminXuiNode) {
    setEditingNodeId(node.id);
    setEditNodeLabel(node.label);
    setEditNodeRegion(node.region ?? "");
    setEditNodeRelayDomain(node.relayDomain ?? "");
    setEditNodeRelayIp(node.relayIp ?? "");
    setEditNodePublicHost(node.publicHost ?? node.relayHost ?? "");
    setEditNodeUrl("");
    setEditNodeToken("");
    setEditNodeRotateAuth(false);
    setEditNodeMult(node.billingMultiplier);
  }

  async function handleSaveNodeEdit(event: FormEvent<HTMLFormElement>, nodeId: number) {
    event.preventDefault();
    if (csrfToken === null) {
      setError(copy.errors.csrfNotReady);
      return;
    }
    setError(null);
    try {
      const res = await patchAdminXuiNode(csrfToken, nodeId, {
        label: editNodeLabel.trim(),
        region: editNodeRegion.trim() !== "" ? editNodeRegion.trim() : null,
        relayDomain:
          editNodeRelayDomain.trim() !== "" ? editNodeRelayDomain.trim() : null,
        relayIp: editNodeRelayIp.trim() !== "" ? editNodeRelayIp.trim() : null,
        billingMultiplier: editNodeMult,
        ...(editNodeRotateAuth && editNodeUrl.trim() !== ""
          ? { baseUrl: editNodeUrl.trim() }
          : {}),
        ...(editNodeRotateAuth && editNodeToken.trim() !== ""
          ? { apiToken: editNodeToken.trim() }
          : {}),
      });
      setOverview((prev) =>
        prev === null
          ? prev
          : {
              ...prev,
              nodes: prev.nodes.map((n) => (n.id === nodeId ? res.node : n)),
            },
      );
      setEditingNodeId(null);
      setEditNodeRotateAuth(false);
      await reloadAll();
    } catch (err) {
      setError(translateError(err));
    }
  }

  async function handleTestNode(nodeId: number) {
    if (csrfToken === null) {
      setError(copy.errors.csrfNotReady);
      return;
    }
    setTestingNodeId(nodeId);
    setError(null);
    try {
      const res = await testAdminXuiNode(csrfToken, nodeId);
      setNodeTestMsg((prev) => ({
        ...prev,
        [nodeId]: res.ok
          ? copy.nodes.testSuccess(res.enabledInboundCount, res.clientCount)
          : (res.error ?? copy.errors.remoteSyncFailed),
      }));
      await reloadAll();
    } catch (err) {
      setError(translateError(err));
    } finally {
      setTestingNodeId(null);
    }
  }

  async function handleToggleNodeEnable(nodeId: number, nextEnabled: boolean) {
    if (csrfToken === null) {
      setError(copy.errors.csrfNotReady);
      return;
    }
    setError(null);
    try {
      const res = await patchAdminXuiNode(csrfToken, nodeId, { isEnabled: nextEnabled });
      setOverview((prev) =>
        prev === null
          ? prev
          : {
              ...prev,
              nodes: prev.nodes.map((n) => (n.id === nodeId ? res.node : n)),
            },
      );
    } catch (err) {
      setError(translateError(err));
    }
  }

  async function handleDeleteNode(nodeId: number) {
    if (csrfToken === null) {
      setError(copy.errors.csrfNotReady);
      return;
    }
    setError(null);
    try {
      await deleteAdminXuiNode(csrfToken, nodeId);
      setConfirmDeleteNodeId(null);
      setOverview((prev) =>
        prev === null
          ? prev
          : { ...prev, nodes: prev.nodes.filter((n) => n.id !== nodeId) },
      );
    } catch (err) {
      setError(translateError(err));
    }
  }

  async function handleRunScan() {
    if (csrfToken === null) {
      setError(copy.errors.csrfNotReady);
      return;
    }
    setScanning(true);
    setError(null);
    setNotice(null);
    try {
      const res = await scanAdminTrafficImport(csrfToken);
      setScanResult(res);
      const initialEdits: Record<string, CandidateDraftEdit> = {};
      for (const cand of res.candidates) {
        const hasConflictWarning =
          cand.warnings.includes("multi_node_same_key") ||
          cand.warnings.includes("possible_legacy_leg");
        initialEdits[cand.candidateId] = {
          selected: !hasConflictWarning,
          accountKey: cand.suggestedAccountKey,
          displayName: cand.suggestedDisplayName,
          quotaGiB: bytesToGiBString(cand.suggestedQuota2xBytes),
          role: cand.suggestedRole,
          isLiveProtected: cand.suggestedIsLiveProtected,
        };
      }
      setCandidateEdits(initialEdits);
    } catch (err) {
      setError(translateError(err));
    } finally {
      setScanning(false);
    }
  }

  const groupedImportPreview = useMemo(() => {
    if (scanResult === null) return [];
    return groupSelectedCandidatesForImport(
      scanResult.candidates,
      candidateEdits,
      importCurrentUsage,
    );
  }, [scanResult, candidateEdits, importCurrentUsage]);

  const selectedLegCount = useMemo(
    () => Object.values(candidateEdits).filter((item) => item.selected).length,
    [candidateEdits],
  );

  async function handleConfirmImport() {
    if (csrfToken === null) {
      setError(copy.errors.csrfNotReady);
      return;
    }
    if (groupedImportPreview.length === 0) return;
    setImporting(true);
    setError(null);
    setNotice(null);
    try {
      const res = await importAdminTrafficGroups(csrfToken, groupedImportPreview);
      setNotice(copy.scan.importDone(res.importedCount));
      setScanResult(null);
      setCandidateEdits({});
      setNodeOptionsCache({});
      await reloadAll();
      setSubview("accounts");
    } catch (err) {
      setError(translateError(err));
    } finally {
      setImporting(false);
    }
  }

  async function handleSaveSettings(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (csrfToken === null) {
      setError(copy.errors.csrfNotReady);
      return;
    }
    const intervalNum = Number.parseInt(settingsInterval, 10);
    if (!Number.isSafeInteger(intervalNum) || intervalNum < 15 || intervalNum > 3600) {
      setError(copy.errors.invalidInput);
      return;
    }
    setSavingSettings(true);
    setError(null);
    setNotice(null);
    try {
      const trimmedHook = settingsWebhookInput.trim();
      const webhookPatch =
        trimmedHook === ""
          ? {}
          : trimmedHook.toLowerCase() === "clear"
            ? { webhookUrl: null }
            : { webhookUrl: trimmedHook };
      const res = await patchAdminTrafficSettings(csrfToken, {
        enforceMode: settingsMode,
        pollIntervalSec: intervalNum,
        ...webhookPatch,
      });
      setOverview((prev) => (prev === null ? prev : { ...prev, settings: res.settings }));
      setSettingsWebhookInput("");
      setNotice(copy.audit.settingsSaved);
    } catch (err) {
      setError(translateError(err));
    } finally {
      setSavingSettings(false);
    }
  }

  const unboundPendingServices = useMemo(
    () =>
      (linkTargets?.services ?? []).filter(
        (s) => s.serviceStatus === "pending_open" && s.boundAccountId === null,
      ),
    [linkTargets],
  );

  const unboundPendingGrants = useMemo(
    () =>
      (linkTargets?.grants ?? []).filter(
        (g) => g.deliveryStatus === "pending_open" && g.boundAccountId === null,
      ),
    [linkTargets],
  );

  const residentialExits = overview?.residentialExits ?? [];
  const accounts = overview?.accounts ?? [];
  const filteredAccounts = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const nowMs = Date.now();
    const list = accounts.filter((a) => {
      if (statusFilter === "streaming_now") {
        if (!a.isCurrentlyStreaming) return false;
      } else if (statusFilter === "nearing_limit") {
        const highQuota = a.usageRatio !== null && a.usageRatio >= 0.85;
        const nearExpiry =
          a.effectiveEndsAt !== null &&
          Date.parse(a.effectiveEndsAt) - nowMs <= THREE_DAYS_MS;
        if (!highQuota && !nearExpiry && a.status !== "pending_offair_disable") {
          return false;
        }
      } else if (statusFilter === "disabled_all") {
        if (
          a.status !== "disabled_quota" &&
          a.status !== "disabled_expired" &&
          a.status !== "disabled_manual"
        ) {
          return false;
        }
      } else if (statusFilter !== "all" && a.status !== statusFilter) {
        return false;
      }
      if (nodeFilter !== "all") {
        const targetNodeId = Number.parseInt(nodeFilter, 10);
        if (!a.bindings.some((b) => b.nodeId === targetNodeId)) return false;
      }
      if (exitFilter === "__route_issue__") {
        const hasIssue = a.bindings.some(
          (b) =>
            b.routeStatus === "blackhole_blocked" ||
            isUnexpectedDirectLeak(b) ||
            b.routeStatus === "pending_idle_apply",
        );
        if (!hasIssue) return false;
      } else if (exitFilter !== "all") {
        const targetExit = exitFilter.toLowerCase();
        const matchesExit = a.bindings.some(
          (b) =>
            (b.exitGroupKey ?? "").toLowerCase() === targetExit ||
            (b.desiredExitGroupKey ?? "").toLowerCase() === targetExit,
        );
        if (!matchesExit) return false;
      }
      if (q === "") return true;
      const haystack = [
        a.accountKey,
        a.displayName,
        a.note ?? "",
        a.linkedOwnerEmail ?? "",
        a.linkedReferenceLabel ?? "",
        ...a.bindings.map((b) => {
          const pEx = poolExitIndex.resolveExit({
            nodeId: b.nodeId,
            outboundTag: b.outboundTag,
            exitKey: b.exitGroupKey,
            ip: b.exitIp,
          });
          const intelHay = pEx
            ? `${pEx.asnNumber ?? ""} ${pEx.asnName ?? ""} ${pEx.asnOrg ?? ""} ${pEx.isp ?? ""} ${pEx.geoCountryCode ?? ""} ${pEx.geoCountry ?? ""} ${pEx.geoRegion ?? ""} ${pEx.geoCity ?? ""} ${pEx.ipUsageType ?? ""}`
            : "";
          return `${b.nodeCode} ${b.nodeLabel} ${b.nodeRegion ?? ""} ${b.nodeDomain ?? ""} ${b.nodeIp ?? ""} ${b.clientEmail} ${b.subId} ${b.clientUuid} ${b.inboundRemark} ${b.clientComment} ${b.exitGroupKey ?? ""} ${b.exitLabel ?? ""} ${b.exitRegion ?? ""} ${b.exitDomain ?? ""} ${b.exitIp ?? ""} ${b.outboundTag ?? ""} ${intelHay}`;
        }),
      ]
        .join(" ")
        .toLowerCase();
      return (
        haystack.includes(q) ||
        a.bindings.some((b) => {
          const sid = b.subId.trim().toLowerCase();
          const uid = b.clientUuid.trim().toLowerCase();
          return (
            (sid.length >= 4 && q.includes(sid)) ||
            (uid.length >= 8 && q.includes(uid))
          );
        })
      );
    });

    const sorted = [...list];
    sorted.sort((x, y) => {
      if (sortMode === "expiry") {
        const xm =
          x.effectiveEndsAt !== null ? Date.parse(x.effectiveEndsAt) : Number.MAX_SAFE_INTEGER;
        const ym =
          y.effectiveEndsAt !== null ? Date.parse(y.effectiveEndsAt) : Number.MAX_SAFE_INTEGER;
        return xm - ym;
      }
      if (sortMode === "updated") {
        return Date.parse(y.updatedAt) - Date.parse(x.updatedAt);
      }
      // Risk & High Usage First
      const riskScore = (a: AdminTrafficAccount): number => {
        const isDisabled =
          a.status === "disabled_quota" ||
          a.status === "disabled_expired" ||
          a.status === "disabled_manual";
        let s = isDisabled ? -1000 : 0;
        if (
          a.bindings.some(
            (b) =>
              b.routeStatus === "blackhole_blocked" ||
              isUnexpectedDirectLeak(b),
          )
        ) {
          s += 6000;
        }
        if (a.bindings.some((b) => b.emailMismatchAlert !== null)) s += 5000;
        if (a.status === "pending_offair_disable") s += 3500;
        if (!isDisabled && a.effectiveEndsAt !== null) {
          const endsDiff = Date.parse(a.effectiveEndsAt) - nowMs;
          if (Number.isFinite(endsDiff)) {
            if (endsDiff <= 0) {
              s += 2800;
            } else if (endsDiff <= THREE_DAYS_MS) {
              s += 2400;
            }
          }
        }
        if (!isDisabled && a.usageRatio !== null && a.usageRatio >= 0.85) {
          s += 2000;
        }
        if (a.bindings.some((b) => b.routeStatus === "pending_idle_apply")) s += 1800;
        if (a.linkedDeliveryStatus === "pending_open") s += 1500;
        if (a.usageRatio !== null) s += Math.min(1000, Math.round(a.usageRatio * 500));
        if (a.isCurrentlyStreaming) s += 200;
        return s;
      };
      const diff = riskScore(y) - riskScore(x);
      if (diff !== 0) return diff;
      return x.accountKey.localeCompare(y.accountKey);
    });
    return sorted;
  }, [accounts, searchQuery, statusFilter, nodeFilter, exitFilter, sortMode]);

  const stats = useMemo(() => {
    let autoCount = 0;
    let streamingCount = 0;
    let pendingOffairCount = 0;
    let disabledCount = 0;
    for (const a of accounts) {
      if (a.autoEnforce) autoCount += 1;
      if (a.isCurrentlyStreaming) streamingCount += 1;
      if (a.status === "pending_offair_disable") pendingOffairCount += 1;
      if (
        a.status === "disabled_quota" ||
        a.status === "disabled_expired" ||
        a.status === "disabled_manual"
      ) {
        disabledCount += 1;
      }
    }
    return { autoCount, streamingCount, pendingOffairCount, disabledCount };
  }, [accounts]);

  const residentialPool = overview?.residentialPool ?? {
    hosts: [],
    exits: [],
    driftWarnings: [],
  };

  const poolProxyExits = useMemo(
    () => residentialPool.exits.filter((e) => e.exitClass === "proxy"),
    [residentialPool.exits],
  );

  const resPoolStats = useMemo(() => {
    const totalExits = residentialPool.exits.length;
    const totalHosts = residentialPool.hosts.length;
    let healthyCount = 0;
    let untestedCount = 0;
    let assignableIdleCount = 0;
    let exclusiveCount = 0;
    let downOrPollutedCount = 0;
    for (const ex of residentialPool.exits) {
      if (ex.healthStatus === "ok") healthyCount += 1;
      if (ex.healthStatus === "untested") untestedCount += 1;
      if (ex.isAssignable && ex.activePrimaryAccounts.length === 0) {
        assignableIdleCount += 1;
      }
      if (ex.allocationMode === "exclusive") exclusiveCount += 1;
      if (
        ex.healthStatus === "down" ||
        ex.healthStatus === "degraded" ||
        ex.purityStatus === "polluted_disabled"
      ) {
        downOrPollutedCount += 1;
      }
    }
    const expiringHostsCount = residentialPool.hosts.filter(
      (h) => h.isExpiringSoonWithActiveUsers,
    ).length;
    const alertTotal =
      residentialPool.driftWarnings.length +
      downOrPollutedCount +
      expiringHostsCount;
    return {
      totalExits,
      totalHosts,
      healthyCount,
      untestedCount,
      assignableIdleCount,
      exclusiveCount,
      alertTotal,
    };
  }, [residentialPool]);

  const resPoolRegions = useMemo(() => {
    const set = new Set<string>();
    for (const h of residentialPool.hosts) {
      if (h.region && h.region.trim() !== "") set.add(h.region.trim());
    }
    for (const ex of residentialPool.exits) {
      if (ex.region && ex.region.trim() !== "") set.add(ex.region.trim());
    }
    return Array.from(set).sort((a, b) => a.localeCompare(b));
  }, [residentialPool]);

  const filteredPoolHosts = useMemo(() => {
    const q = resPoolSearch.trim().toLowerCase();
    const driftExitIdSet = new Set<number>(
      residentialPool.driftWarnings
        .map((w) => w.exitId)
        .filter((id): id is number => typeof id === "number"),
    );
    const matchesExit = (
      ex: AdminResidentialPoolExit,
      host: AdminResidentialPoolHost | null,
    ): boolean => {
      const reg = ex.region ?? host?.region ?? "";
      if (resPoolRegionFilter !== "all" && reg !== resPoolRegionFilter) {
        return false;
      }
      if (resPoolStateFilter === "idle") {
        if (!ex.isAssignable || ex.activePrimaryAccounts.length > 0) return false;
      } else if (resPoolStateFilter === "exclusive") {
        if (ex.allocationMode !== "exclusive") return false;
      } else if (resPoolStateFilter === "native_isp") {
        if (
          ex.ipUsageType !== "residential_isp" &&
          ex.ipUsageType !== "mobile_isp"
        ) {
          return false;
        }
      } else if (resPoolStateFilter === "hosting_geo") {
        if (
          ex.ipUsageType !== "hosting_dc" &&
          !ex.isProxyFlagged &&
          !driftExitIdSet.has(ex.id)
        ) {
          return false;
        }
      } else if (resPoolStateFilter === "alert") {
        const hasPendingMount = ex.nodeMounts.some(
          (m) => m.syncStatus !== "synced",
        );
        if (
          ex.healthStatus !== "down" &&
          ex.healthStatus !== "degraded" &&
          ex.purityStatus !== "polluted_disabled" &&
          ex.ipUsageType !== "hosting_dc" &&
          !driftExitIdSet.has(ex.id) &&
          !hasPendingMount &&
          !host?.isExpiringSoonWithActiveUsers
        ) {
          return false;
        }
      }
      if (q !== "") {
        const hay = [
          ex.label,
          ex.exitKey,
          ex.connectHost,
          String(ex.connectPort),
          ex.egressIp ?? "",
          reg,
          ex.isp ?? "",
          ex.asnNumber ?? "",
          ex.asnName ?? "",
          ex.asnOrg ?? "",
          ex.geoCountryCode ?? "",
          ex.geoCountry ?? "",
          ex.geoRegion ?? "",
          ex.geoCity ?? "",
          ex.ipUsageType ?? "",
          host?.label ?? "",
          host?.vendorName ?? "",
          ...ex.activePrimaryAccounts.map((a) => `${a.displayName} ${a.accountKey}`),
          ...ex.nodeMounts.map((m) => `${m.nodeCode} ${m.outboundTag}`),
        ]
          .join(" ")
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    };

    const result: Array<{
      readonly host: AdminResidentialPoolHost;
      readonly exits: readonly AdminResidentialPoolExit[];
    }> = [];
    for (const h of residentialPool.hosts) {
      const matched = h.exits.filter((ex) => matchesExit(ex, h));
      if (matched.length > 0) {
        result.push({ host: h, exits: matched });
      }
    }
    return result;
  }, [residentialPool, resPoolSearch, resPoolRegionFilter, resPoolStateFilter]);

  async function handleExtractResidentialPool() {
    if (csrfToken === null) {
      setError(copy.errors.csrfNotReady);
      return;
    }
    setResPoolExtracting(true);
    setError(null);
    setNotice(null);
    try {
      const res = await extractAdminResidentialExits(csrfToken);
      setOverview(res);
      setNotice(
        copy.residentialPool.extractDoneNotice(
          res.extractedExits,
          res.extractedHosts,
          res.updatedMounts,
          res.invalidOutboundWarnings.length,
        ),
      );
    } catch (err) {
      setError(translateError(err));
    } finally {
      setResPoolExtracting(false);
    }
  }

  async function handleProbeResidentialPool(exitIds?: readonly number[]) {
    if (csrfToken === null) {
      setError(copy.errors.csrfNotReady);
      return;
    }
    setResPoolProbing(true);
    setError(null);
    setNotice(null);
    try {
      const res = await probeAdminResidentialExits(csrfToken, exitIds);
      setOverview(res);
      setNotice(
        copy.residentialPool.probeDoneNotice(
          res.probedCount,
          res.okCount,
          res.failedCount,
        ),
      );
    } catch (err) {
      setError(translateError(err));
    } finally {
      setResPoolProbing(false);
    }
  }

  async function handleInspectResidentialIpIntel(opts?: {
    readonly exitIds?: readonly number[];
    readonly probeSocksEgress?: boolean;
    readonly calibrateRegionAndIsp?: boolean;
  }) {
    if (csrfToken === null) {
      setError(copy.errors.csrfNotReady);
      return;
    }
    setResPoolInspectingIp(true);
    setError(null);
    setNotice(null);
    try {
      const res = await inspectAdminResidentialExitsIpIntel(csrfToken, opts);
      setOverview(res);
      if (opts?.calibrateRegionAndIsp) {
        setNotice(copy.residentialPool.calibrateGeoDoneNotice);
      } else {
        setNotice(
          copy.residentialPool.inspectIpDoneNotice(
            res.inspectedCount,
            res.residentialCount,
            res.hostingCount,
            res.socksEgressDetectedCount,
          ),
        );
      }
    } catch (err) {
      setError(translateError(err));
    } finally {
      setResPoolInspectingIp(false);
    }
  }

  async function handleGenerateInitScript(e: FormEvent) {
    e.preventDefault();
    if (csrfToken === null) {
      setError(copy.errors.csrfNotReady);
      return;
    }
    setGeneratingInitScript(true);
    setError(null);
    try {
      const sPort = Number.parseInt(initStartPort, 10);
      const ePort = Number.parseInt(initEndPort, 10);
      const res = await generateAdminResidentialInitScript(csrfToken, {
        labelPrefix: initPrefix.trim() || null,
        region: initRegion.trim() || null,
        isp: initIsp.trim() || null,
        ...(Number.isSafeInteger(sPort) ? { startPort: sPort } : {}),
        ...(Number.isSafeInteger(ePort) ? { endPort: ePort } : {}),
      });
      setGeneratedInitScript(res.script);
      setCopiedInitScript(false);
    } catch (err) {
      setError(translateError(err));
    } finally {
      setGeneratingInitScript(false);
    }
  }

  async function handleImportResidentialPool(e: FormEvent) {
    e.preventDefault();
    if (csrfToken === null) {
      setError(copy.errors.csrfNotReady);
      return;
    }
    if (importRawText.trim() === "") {
      setError(copy.errors.invalidInput);
      return;
    }
    setResPoolBusy(true);
    setError(null);
    setNotice(null);
    try {
      const capGiB = Number.parseFloat(importCapGiB);
      const maxAccts = Number.parseInt(importMaxAccts, 10);
      const res = await importAdminResidentialExits(csrfToken, {
        rawText: importRawText,
        defaultRegion: importRegion.trim() || null,
        defaultIsp: importIsp.trim() || null,
        allocationMode: importAllocMode,
        ...(importAllocMode === "shared" && Number.isSafeInteger(maxAccts)
          ? { maxAccounts: maxAccts }
          : {}),
        vendorName: importVendor.trim() || null,
        monthlyCostNote: importCostNote.trim() || null,
        monthlyCapBytes:
          Number.isFinite(capGiB) && capGiB > 0 ? gibToBytes(capGiB) : 0,
        upstreamExpiresAt: importExpiresAt.trim() || null,
      });
      setOverview(res);
      setImportRawText("");
      setShowResImportDrawer(false);
      setNotice(copy.residentialPool.importSuccessNotice(res.importedCount));
    } catch (err) {
      setError(translateError(err));
    } finally {
      setResPoolBusy(false);
    }
  }

  function openHostEditor(host: AdminResidentialPoolHost) {
    setEditingHostId(host.id);
    setHostLabelDraft(host.label);
    setHostRegionDraft(host.region ?? "");
    setHostVendorDraft(host.vendorName ?? "");
    setHostCostDraft(host.monthlyCostNote ?? "");
    setHostCapGiBDraft(bytesToGiBString(host.monthlyCapBytes));
    setHostExpiresDraft(
      host.upstreamExpiresAt ? host.upstreamExpiresAt.slice(0, 10) : "",
    );
  }

  async function handleSaveResidentialHost(e: FormEvent, hostId: number) {
    e.preventDefault();
    if (csrfToken === null) {
      setError(copy.errors.csrfNotReady);
      return;
    }
    setResPoolBusy(true);
    setError(null);
    try {
      const capNum = Number.parseFloat(hostCapGiBDraft);
      const res = await patchAdminResidentialExitHost(csrfToken, hostId, {
        label: hostLabelDraft.trim(),
        region: hostRegionDraft.trim() || null,
        vendorName: hostVendorDraft.trim() || null,
        monthlyCostNote: hostCostDraft.trim() || null,
        monthlyCapBytes:
          Number.isFinite(capNum) && capNum > 0 ? gibToBytes(capNum) : 0,
        upstreamExpiresAt: hostExpiresDraft.trim() || null,
      });
      setOverview(res);
      setEditingHostId(null);
      setNotice(copy.residentialPool.hostSavedNotice);
    } catch (err) {
      setError(translateError(err));
    } finally {
      setResPoolBusy(false);
    }
  }

  function openExitDrawer(
    ex: AdminResidentialPoolExit,
    kind: "sync" | "replace" | "edit" | "delete",
  ) {
    if (
      activeExitDrawer?.exitId === ex.id &&
      activeExitDrawer.kind === kind
    ) {
      setActiveExitDrawer(null);
      return;
    }
    setActiveExitDrawer({ exitId: ex.id, kind });
    if (kind === "sync") {
      const mountedIds = ex.nodeMounts.map((m) => m.nodeId);
      setSyncSelectedNodeIds(
        mountedIds.length > 0
          ? mountedIds
          : (overview?.nodes ?? []).slice(0, 1).map((n) => n.id),
      );
    } else if (kind === "replace") {
      setReplaceProto(ex.protocol === "socks" ? "socks" : "shadowsocks");
      setReplaceHost(ex.connectHost);
      setReplacePort(String(ex.connectPort));
      setReplaceUsername("");
      setReplaceSecret("");
    } else if (kind === "edit") {
      setEditExitLabel(ex.label);
      setEditExitRegion(ex.region ?? "");
      setEditExitEgressIp(ex.egressIp ?? "");
      setEditExitAlloc(ex.allocationMode);
      setEditExitMaxAccts(String(Math.max(ex.maxAccounts, 2)));
      setEditExitPurity(ex.purityStatus);
      setEditExitPurityNote(ex.purityNote ?? "");
    }
  }

  async function handleSaveExitMeta(e: FormEvent, exitId: number) {
    e.preventDefault();
    if (csrfToken === null) {
      setError(copy.errors.csrfNotReady);
      return;
    }
    setResPoolBusy(true);
    setError(null);
    try {
      const maxN = Number.parseInt(editExitMaxAccts, 10);
      const res = await patchAdminResidentialExitMeta(csrfToken, exitId, {
        label: editExitLabel.trim(),
        region: editExitRegion.trim() || null,
        egressIp: editExitEgressIp.trim() || null,
        allocationMode: editExitAlloc,
        ...(editExitAlloc === "shared" && Number.isSafeInteger(maxN)
          ? { maxAccounts: maxN }
          : {}),
        purityStatus: editExitPurity,
        purityNote: editExitPurityNote.trim() || null,
      });
      setOverview(res);
      setActiveExitDrawer(null);
      setNotice(copy.residentialPool.exitMetaSavedNotice);
    } catch (err) {
      setError(translateError(err));
    } finally {
      setResPoolBusy(false);
    }
  }

  async function handleSyncExitNodes(exitId: number) {
    if (csrfToken === null || syncSelectedNodeIds.length === 0) return;
    setResPoolBusy(true);
    setError(null);
    try {
      const res = await syncAdminResidentialExitToNodes(
        csrfToken,
        exitId,
        syncSelectedNodeIds,
      );
      setOverview(res);
      setActiveExitDrawer(null);
      setNotice(
        copy.residentialPool.syncNodesDoneNotice(
          res.syncedNodes.length,
          res.queuedIdleNodes.length,
        ),
      );
    } catch (err) {
      setError(translateError(err));
    } finally {
      setResPoolBusy(false);
    }
  }

  async function handleReplaceExitEndpoint(e: FormEvent, exitId: number) {
    e.preventDefault();
    if (csrfToken === null) return;
    const pNum = Number.parseInt(replacePort, 10);
    if (replaceHost.trim() === "" || !Number.isSafeInteger(pNum)) {
      setError(copy.errors.invalidInput);
      return;
    }
    setResPoolBusy(true);
    setError(null);
    try {
      const res = await replaceAdminResidentialExitEndpoint(csrfToken, exitId, {
        protocol: replaceProto,
        connectHost: replaceHost.trim(),
        connectPort: pNum,
        ...(replaceProto === "socks"
          ? { username: replaceUsername.trim() || null }
          : {}),
        password: replaceSecret.trim() || null,
      });
      setOverview(res);
      setActiveExitDrawer(null);
      setNotice(
        copy.residentialPool.replaceDoneNotice(
          res.syncedNodes.length,
          res.queuedIdleNodes.length,
        ),
      );
    } catch (err) {
      setError(translateError(err));
    } finally {
      setResPoolBusy(false);
    }
  }

  async function handleDetectExitEgressIp(exitId: number) {
    if (csrfToken === null) return;
    setResPoolBusy(true);
    setError(null);
    try {
      const res = await detectAdminResidentialExitEgressIp(csrfToken, exitId);
      setOverview(res);
      setNotice(
        copy.residentialPool.detectIpDoneNotice(res.egressIp, res.loc),
      );
    } catch (err) {
      setError(translateError(err));
    } finally {
      setResPoolBusy(false);
    }
  }

  async function handleDeleteExit(exitId: number) {
    if (csrfToken === null) return;
    setResPoolBusy(true);
    setError(null);
    try {
      const res = await deleteAdminResidentialExit(csrfToken, exitId);
      setOverview(res);
      setActiveExitDrawer(null);
      setNotice(copy.residentialPool.exitDeletedNotice);
    } catch (err) {
      setError(translateError(err));
    } finally {
      setResPoolBusy(false);
    }
  }

  async function handleSwitchNon443PortExit(
    accountId: number,
    bindingId: number,
    targetExitId: number,
  ) {
    if (csrfToken === null || targetExitId <= 0) return;
    setBusyAccountId(accountId);
    setError(null);
    setNotice(null);
    try {
      const res = await switchAdminNon443BindingPortExit(
        csrfToken,
        bindingId,
        targetExitId,
      );
      setOverview(res);
      setSwitchingPortExitBindingId(null);
      setNotice(
        copy.accountCard.switchPortExitDoneNotice(res.appliedImmediately),
      );
    } catch (err) {
      setError(translateError(err));
    } finally {
      setBusyAccountId(null);
    }
  }

  return (
    <section className="dash-panel dash-traffic-panel" aria-labelledby="dash-admin-traffic-title">
      <h2 id="dash-admin-traffic-title">
        <em>{copy.eyebrow}</em>
        {copy.title}
        {overview !== null && (
          <button
            type="button"
            className={`dash-traffic-mode-pill ${
              overview.settings.enforceMode === "observe_only"
                ? "is-observe"
                : "is-enforce"
            }`}
            title={
              overview.settings.enforceMode === "observe_only"
                ? `${copy.observeBannerTitle} — ${copy.observeBannerBody}`
                : `${copy.enforceBannerTitle} — ${copy.enforceBannerBody}`
            }
            onClick={() => setSubview("audit")}
          >
            {overview.settings.enforceMode === "observe_only"
              ? copy.modePillObserve
              : copy.modePillEnforce}
          </button>
        )}
        <span className="dash-traffic-head-actions">
          <button
            type="button"
            className="dash-usvc-ghost"
            disabled={loading || polling}
            onClick={() => void reloadAll()}
          >
            {copy.reload}
          </button>
          <button
            type="button"
            className="dash-usvc-ghost"
            disabled={loading || polling || csrfToken === null}
            onClick={() => void handlePollNow()}
          >
            {polling ? copy.polling : copy.pollNow}
          </button>
        </span>
      </h2>

      {qrView !== null && (
        <div className="dash-traffic-qr-box" role="dialog" aria-label={qrView.title}>
          <div className="dash-traffic-qr-svg">
            <QRCodeSVG value={qrView.value} size={172} level="M" includeMargin />
          </div>
          <div className="dash-traffic-qr-meta">
            <strong>{qrView.title}</strong>
            <small>{qrView.label}</small>
            <code>{qrView.value}</code>
            <div className="dash-traffic-inline-row">
              <button
                type="button"
                className="dash-traffic-mini-btn"
                onClick={() => {
                  void navigator.clipboard?.writeText(qrView.value);
                }}
              >
                {copy.accountCard.copy}
              </button>
              <button
                type="button"
                className="dash-traffic-mini-btn"
                onClick={() => setQrView(null)}
              >
                {copy.accountCard.collapseDrawerBtn}
              </button>
            </div>
          </div>
        </div>
      )}

      <div
        className="dash-plan-subviews dash-traffic-nav-bar"
        role="tablist"
        aria-label={copy.title}
      >
        {(
          ["accounts", "residentialPool", "nodes", "import", "audit"] as const
        ).map((key) => {
          const count =
            overview === null
              ? null
              : key === "accounts"
                ? accounts.length
                : key === "residentialPool"
                  ? residentialPool.exits.length
                  : key === "nodes"
                    ? overview.nodes.length
                    : null;
          return (
            <button
              key={key}
              type="button"
              role="tab"
              aria-selected={subview === key}
              className={subview === key ? "is-active" : undefined}
              onClick={() => setSubview(key)}
            >
              {copy.subviews[key]}
              {count !== null && (
                <span className="dash-traffic-tab-count">{count}</span>
              )}
              {key === "residentialPool" && resPoolStats.alertTotal > 0 && (
                <span
                  className="dash-traffic-tab-alert-dot"
                  aria-hidden="true"
                />
              )}
            </button>
          );
        })}
      </div>

      {overview !== null && overview.settings.circuitBreakerTrippedAt !== null && (
        <div className="dash-traffic-banner is-danger" role="alert">
          <div>
            <strong>{copy.circuitBreakerTitle}</strong>
            <p>{overview.settings.circuitBreakerReason}</p>
          </div>
          <button
            type="button"
            className="dash-primary-link"
            onClick={() => void handleResetCircuitBreaker()}
          >
            {copy.circuitBreakerReset}
          </button>
        </div>
      )}

      {error !== null && (
        <p className="dash-inline-error" role="alert">
          {error}
        </p>
      )}
      {notice !== null && (
        <p className="dash-order-notice" role="status">
          {notice}
        </p>
      )}

      {loading && overview === null ? (
        <p className="dash-plan-empty">{copy.loading}</p>
      ) : (
        <>
          {subview === "accounts" && (
            <div>
              {(unboundPendingServices.length > 0 || unboundPendingGrants.length > 0) && (
                <div className="dash-traffic-pending-strip" role="region">
                  <div className="dash-traffic-pending-info">
                    <strong>
                      {copy.pendingBanner.title(
                        unboundPendingServices.length,
                        unboundPendingGrants.length,
                      )}
                    </strong>
                    <small>{copy.pendingBanner.body}</small>
                  </div>
                  <div className="dash-traffic-pending-pills">
                    {unboundPendingServices.map((svc) => (
                      <button
                        key={`pending-svc-${svc.serviceId}`}
                        type="button"
                        className="dash-traffic-mini-btn"
                        onClick={() => prefillCreateFromService(svc)}
                      >
                        {copy.pendingBanner.fulfillOrderBtn(
                          svc.orderRef,
                          formatBytesGiB(svc.suggestedQuota2xBytes),
                        )}
                      </button>
                    ))}
                    {unboundPendingGrants.map((gr) => (
                      <button
                        key={`pending-gr-${gr.grantId}`}
                        type="button"
                        className="dash-traffic-mini-btn"
                        onClick={() => prefillCreateFromGrant(gr)}
                      >
                        {copy.pendingBanner.fulfillGrantBtn(
                          gr.label,
                          formatBytesGiB(gr.suggestedQuota2xBytes),
                        )}
                      </button>
                    ))}
                  </div>
                </div>
              )}

              <div className="dash-stat-grid dash-traffic-kpis">
                <button
                  type="button"
                  className={`dash-stat dash-traffic-kpi-btn ${
                    statusFilter === "all" ? "is-active" : ""
                  }`}
                  aria-pressed={statusFilter === "all"}
                  onClick={() => {
                    setStatusFilter("all");
                    if (statusFilter === "all") {
                      setNodeFilter("all");
                      setExitFilter("all");
                      setSearchQuery("");
                    }
                  }}
                >
                  <span>{copy.stats.accounts}</span>
                  <strong>{accounts.length}</strong>
                  <small>
                    <i />
                    {copy.stats.accountsHint(stats.autoCount)}
                  </small>
                </button>
                <button
                  type="button"
                  className={`dash-stat dash-traffic-kpi-btn ${
                    statusFilter === "streaming_now" ? "is-active" : ""
                  }`}
                  aria-pressed={statusFilter === "streaming_now"}
                  onClick={() =>
                    setStatusFilter((prev) =>
                      prev === "streaming_now" ? "all" : "streaming_now",
                    )
                  }
                >
                  <span>{copy.stats.streaming}</span>
                  <strong>{stats.streamingCount}</strong>
                  <small>
                    <i />
                    {copy.stats.streamingHint}
                  </small>
                </button>
                <button
                  type="button"
                  className={`dash-stat dash-traffic-kpi-btn ${
                    statusFilter === "pending_offair_disable" ? "is-active" : ""
                  }`}
                  aria-pressed={statusFilter === "pending_offair_disable"}
                  onClick={() =>
                    setStatusFilter((prev) =>
                      prev === "pending_offair_disable"
                        ? "all"
                        : "pending_offair_disable",
                    )
                  }
                >
                  <span>{copy.stats.pendingOffair}</span>
                  <strong>{stats.pendingOffairCount}</strong>
                  <small>
                    <i />
                    {copy.stats.pendingOffairHint}
                  </small>
                </button>
                <button
                  type="button"
                  className={`dash-stat dash-traffic-kpi-btn ${
                    statusFilter === "disabled_all" ||
                    statusFilter.startsWith("disabled_")
                      ? "is-active"
                      : ""
                  }`}
                  aria-pressed={
                    statusFilter === "disabled_all" ||
                    statusFilter.startsWith("disabled_")
                  }
                  onClick={() =>
                    setStatusFilter((prev) =>
                      prev === "disabled_all" || prev.startsWith("disabled_")
                        ? "all"
                        : "disabled_all",
                    )
                  }
                >
                  <span>{copy.stats.disabled}</span>
                  <strong>{stats.disabledCount}</strong>
                  <small>
                    <i />
                    {copy.stats.disabledHint}
                  </small>
                </button>
              </div>

              <div className="dash-traffic-toolbar">
                <div className="dash-traffic-toolbar-top">
                  <input
                    type="text"
                    value={searchQuery}
                    placeholder={copy.filters.searchPlaceholder}
                    aria-label={copy.filters.searchPlaceholder}
                    onChange={(e) => setSearchQuery(e.target.value)}
                  />
                  <div className="dash-traffic-toolbar-btns">
                    {filteredAccounts.length > 0 && (() => {
                      const allExpanded = filteredAccounts.every((a) =>
                        Boolean(expandedAcctIds[a.id]),
                      );
                      return (
                        <button
                          type="button"
                          className="dash-traffic-btn-secondary"
                          onClick={() => {
                            if (allExpanded) {
                              setExpandedAcctIds({});
                              setActiveActionByAcct({});
                              setEditingAccountId(null);
                              setAddingLegAcctId(null);
                              setConfirmDeleteAcctId(null);
                            } else {
                              setExpandedAcctIds(
                                Object.fromEntries(
                                  filteredAccounts.map((a) => [a.id, true]),
                                ),
                              );
                            }
                          }}
                        >
                          {allExpanded
                            ? copy.filters.collapseAllAccountsBtn
                            : copy.filters.expandAllAccountsBtn}
                        </button>
                      );
                    })()}
                    <button
                      type="button"
                      className="dash-traffic-btn-secondary"
                      onClick={() => {
                        const next = !showCrossLocator;
                        setShowCrossLocator(next);
                        if (next && !crossSearchRan) {
                          void handleRunCrossNodeSearch("");
                        }
                      }}
                    >
                      {showCrossLocator
                        ? copy.filters.closeCrossSearchBtn
                        : copy.filters.crossSearchBtn}
                    </button>
                    <button
                      type="button"
                      className="dash-primary-link"
                      onClick={() =>
                        showCreateAccount
                          ? setShowCreateAccount(false)
                          : openNewAccountDrawer()
                      }
                    >
                      {showCreateAccount
                        ? copy.accountCard.closeNewAccountBtn
                        : copy.accountCard.newAccountBtn}
                    </button>
                  </div>
                </div>

                <div className="dash-traffic-toolbar-filters">
                  <select
                    value={nodeFilter}
                    aria-label={copy.filters.allNodes}
                    onChange={(e) => setNodeFilter(e.target.value)}
                  >
                    <option value="all">{copy.filters.allNodes}</option>
                    {(overview?.nodes ?? []).map((n) => (
                      <option key={n.id} value={String(n.id)}>
                        {formatCompactNodeFilterLabel(n)}
                      </option>
                    ))}
                  </select>
                  <select
                    value={exitFilter}
                    aria-label={copy.filters.allExits}
                    onChange={(e) => setExitFilter(e.target.value)}
                  >
                    <option value="all">{copy.filters.allExits}</option>
                    <option value="__route_issue__">
                      {copy.filters.exitRouteIssueOption}
                    </option>
                    {residentialExits.map((ex) => (
                      <option key={ex.exitKey} value={ex.exitKey}>
                        {formatCompactExitFilterLabel(ex)}
                      </option>
                    ))}
                  </select>
                  <select
                    value={statusFilter}
                    aria-label={copy.filters.allStatuses}
                    onChange={(e) => setStatusFilter(e.target.value)}
                  >
                    <option value="all">{copy.filters.allStatuses}</option>
                    <option value="streaming_now">{copy.filters.quickStreaming}</option>
                    <option value="nearing_limit">{copy.filters.quickNearing}</option>
                    <option value="disabled_all">{copy.filters.quickDisabled}</option>
                    {Object.entries(copy.statuses).map(([code, label]) => (
                      <option key={code} value={code}>
                        {label}
                      </option>
                    ))}
                  </select>
                  <select
                    value={sortMode}
                    aria-label={copy.filters.sortLabel}
                    onChange={(e) => setSortMode(e.target.value as AccountSortMode)}
                  >
                    <option value="risk">{copy.filters.sortRisk}</option>
                    <option value="expiry">{copy.filters.sortExpiry}</option>
                    <option value="updated">{copy.filters.sortUpdated}</option>
                  </select>
                </div>
              </div>

              {showCrossLocator && (
                <div className="dash-traffic-exit-panel" role="region">
                  <div className="dash-traffic-exit-panel-head has-body">
                    <strong>{copy.filters.crossSearchTitle}</strong>
                  </div>
                  <div className="dash-traffic-inline-row">
                    <input
                      type="text"
                      value={crossSearchQuery}
                      placeholder={copy.filters.crossSearchInputPlaceholder}
                      onChange={(e) => setCrossSearchQuery(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") {
                          e.preventDefault();
                          void handleRunCrossNodeSearch();
                        }
                      }}
                    />
                    <button
                      type="button"
                      className="dash-primary-link"
                      disabled={crossSearchLoading}
                      onClick={() => void handleRunCrossNodeSearch()}
                    >
                      {crossSearchLoading
                        ? copy.filters.crossSearchSearching
                        : copy.filters.crossSearchRunBtn}
                    </button>
                  </div>
                  {crossSearchRan && crossSearchItems.length === 0 ? (
                    <p className="dash-usvc-meta" style={{ marginTop: 10 }}>
                      {copy.filters.crossSearchEmpty}
                    </p>
                  ) : (
                    crossSearchItems.length > 0 && (
                      <ul className="dash-traffic-locator-list">
                        {crossSearchItems.map((item) => {
                          const itemNodeMeta = resolveNodeIdentityById(item.nodeId, {
                            region: item.nodeRegion,
                            domain: item.nodeDomain,
                            ip: item.nodeIp,
                            relayHost: item.nodeRelayHost,
                          });
                          const itemIpWithPort = itemNodeMeta.ip
                            ? `${itemNodeMeta.ip}:${item.inboundPort}`
                            : `:${item.inboundPort}`;
                          const hasSecondHop =
                            item.exitLabel !== null ||
                            item.routeStatus === "blackhole_blocked";
                          return (
                            <li key={`${item.nodeId}:${item.inboundId}:${item.clientEmail}`}>
                              <div className="dash-traffic-leg-topbar">
                                <div className="dash-traffic-leg-ident">
                                  <code className="dash-traffic-leg-email">
                                    {item.clientEmail}
                                  </code>
                                  {item.comment !== "" && (
                                    <span
                                      className="dash-traffic-leg-remark"
                                      title={item.comment}
                                    >
                                      {copy.accountCard.clientCommentTag(item.comment)}
                                    </span>
                                  )}
                                </div>
                                <div className="dash-traffic-leg-actions">
                                  {item.boundAccountId !== null ? (
                                    <>
                                      <span className="dash-tag is-handled">
                                        {copy.filters.crossSearchBoundTag(
                                          item.boundDisplayName ??
                                            item.boundAccountKey ??
                                            "",
                                        )}
                                      </span>
                                      <button
                                        type="button"
                                        className="dash-traffic-mini-btn"
                                        onClick={() => {
                                          setSearchQuery(
                                            item.boundAccountKey ?? item.clientEmail,
                                          );
                                          if (item.boundAccountId !== null) {
                                            setExpandedAcctIds((prev) => ({
                                              ...prev,
                                              [item.boundAccountId!]: true,
                                            }));
                                          }
                                          setShowCrossLocator(false);
                                        }}
                                      >
                                        {copy.filters.crossSearchJumpAcctBtn}
                                      </button>
                                    </>
                                  ) : (
                                    <>
                                      <span className="dash-tag is-warn">
                                        {copy.filters.crossSearchUnboundTag}
                                      </span>
                                      <button
                                        type="button"
                                        className="dash-traffic-mini-btn"
                                        onClick={() => {
                                          handleUseCrossClientForNewAccount(item);
                                          setShowCrossLocator(false);
                                        }}
                                      >
                                        {copy.filters.crossSearchUseForNewBtn}
                                      </button>
                                    </>
                                  )}
                                </div>
                              </div>
                              <div
                                className={`dash-traffic-hop-grid ${
                                  hasSecondHop ? "" : "is-single"
                                }`}
                              >
                                <div className="dash-traffic-hop-box is-relay">
                                  <div className="dash-traffic-hop-head">
                                    <div className="dash-traffic-hop-title">
                                      <span className="dash-traffic-hop-eyebrow is-relay">
                                        {copy.accountCard.hopRelayEyebrow}
                                      </span>
                                      <strong
                                        title={`${item.nodeLabel} (${item.nodeCode})`}
                                      >
                                        {`${item.nodeLabel} (${item.nodeCode})`}
                                      </strong>
                                    </div>
                                  </div>
                                  <dl className="dash-traffic-kv-rows">
                                    <dt>{copy.accountCard.kvRegionLabel}</dt>
                                    <dd>
                                      {itemNodeMeta.region ??
                                        copy.accountCard.kvRegionUnset}
                                    </dd>
                                    <dt>{copy.accountCard.kvDomainLabel}</dt>
                                    <dd>
                                      <code>
                                        {itemNodeMeta.domain ??
                                          copy.accountCard.kvDomainDirectIp}
                                      </code>
                                    </dd>
                                    <dt>{copy.accountCard.kvIpLabel}</dt>
                                    <dd>
                                      <code>{itemIpWithPort}</code>
                                    </dd>
                                  </dl>
                                </div>
                                {hasSecondHop && (
                                  <span
                                    className="dash-traffic-hop-arrow"
                                    aria-hidden="true"
                                  >
                                    ➔
                                  </span>
                                )}
                                {item.exitLabel !== null && (
                                  <div className="dash-traffic-hop-box is-exit">
                                    <div className="dash-traffic-hop-head">
                                      <div className="dash-traffic-hop-title">
                                        <span className="dash-traffic-hop-eyebrow is-exit">
                                          {copy.accountCard.hopExitEyebrow}
                                        </span>
                                        <strong title={item.exitLabel}>
                                          {item.exitLabel}
                                        </strong>
                                      </div>
                                      {item.outboundTag !== null && (
                                        <code className="dash-traffic-out-tag">
                                          {item.outboundTag}
                                        </code>
                                      )}
                                    </div>
                                    <dl className="dash-traffic-kv-rows">
                                      <dt>{copy.accountCard.kvRegionLabel}</dt>
                                      <dd>
                                        {item.exitRegion ??
                                          copy.accountCard.kvRegionUnset}
                                      </dd>
                                      <dt>{copy.accountCard.kvDomainLabel}</dt>
                                      <dd>
                                        <code>
                                          {item.exitDomain ??
                                            copy.accountCard.kvDomainDirectIp}
                                        </code>
                                      </dd>
                                      <dt>{copy.accountCard.kvIpLabel}</dt>
                                      <dd>
                                        <code>
                                          {item.exitIp ?? item.exitGroupKey ?? "—"}
                                        </code>
                                      </dd>
                                    </dl>
                                  </div>
                                )}
                                {item.routeStatus === "blackhole_blocked" && (
                                  <div className="dash-traffic-hop-box is-danger">
                                    <div className="dash-traffic-hop-head">
                                      <strong>
                                        {copy.accountCard.routeBlackholeBadge}
                                      </strong>
                                    </div>
                                  </div>
                                )}
                              </div>
                            </li>
                          );
                        })}
                      </ul>
                    )
                  )}
                </div>
              )}

              {residentialExits.length > 0 && (() => {
                const nodesList = overview?.nodes ?? [];
                const relayGroupMap = new Map<
                  string,
                  {
                    readonly groupKey: string;
                    readonly nodeId: number;
                    readonly nodeCode: string;
                    readonly nodeLabel: string;
                    readonly region: string | null;
                    readonly domain: string | null;
                    readonly ip: string | null;
                    readonly hasActiveStream: boolean;
                    readonly activeStreamSummary: string | null;
                    readonly exits: AdminResidentialExitTopology[];
                  }
                >();

                for (const ex of residentialExits) {
                  const parentRelays =
                    ex.relays !== undefined && ex.relays.length > 0
                      ? ex.relays
                      : ex.nodeCodes.map((nc) => {
                          const m = nodesList.find(
                            (n) => n.code.toLowerCase() === nc.toLowerCase(),
                          );
                          return {
                            nodeId: m?.id ?? 0,
                            nodeCode: m?.code ?? nc,
                            nodeLabel: m?.label ?? nc,
                            nodeRegion: m?.region ?? null,
                            nodeDomain: m?.relayDomain ?? null,
                            nodeIp: m?.relayIp ?? null,
                            relayHost: m?.relayHost ?? m?.publicHost ?? null,
                          };
                        });
                  for (const r of parentRelays) {
                    const mNode = nodesList.find((n) => n.id === r.nodeId);
                    const rMeta = resolveNodeIdentityById(r.nodeId, {
                      region: r.nodeRegion,
                      domain: r.nodeDomain,
                      ip: r.nodeIp,
                      relayHost: r.relayHost,
                    });
                    const gKey = `${r.nodeId}:${r.nodeCode}`;
                    let grp = relayGroupMap.get(gKey);
                    if (grp === undefined) {
                      grp = {
                        groupKey: gKey,
                        nodeId: r.nodeId,
                        nodeCode: r.nodeCode,
                        nodeLabel: r.nodeLabel,
                        region: rMeta.region,
                        domain: rMeta.domain,
                        ip: rMeta.ip ?? rMeta.relayHost,
                        hasActiveStream: mNode?.hasActiveStream === true,
                        activeStreamSummary: mNode?.activeStreamSummary ?? null,
                        exits: [],
                      };
                      relayGroupMap.set(gKey, grp);
                    }
                    grp.exits.push(ex);
                  }
                }
                const relayGroups = Array.from(relayGroupMap.values());

                return (
                  <div className="dash-traffic-exit-panel" role="region">
                    <div
                      className={`dash-traffic-exit-panel-head ${
                        collapseExitOverview ? "" : "has-body"
                      }`}
                    >
                      <strong>{copy.accountCard.exitStripHeading}</strong>
                      <div className="dash-traffic-inline-row">
                        {nodeFilter !== "all" && (
                          <button
                            type="button"
                            className="dash-traffic-mini-btn"
                            onClick={() => setNodeFilter("all")}
                          >
                            {copy.accountCard.exitStripClearNodeFilter}
                          </button>
                        )}
                        {exitFilter !== "all" && (
                          <button
                            type="button"
                            className="dash-traffic-mini-btn"
                            onClick={() => setExitFilter("all")}
                          >
                            {copy.accountCard.exitStripClearFilter}
                          </button>
                        )}
                        <button
                          type="button"
                          className="dash-traffic-mini-btn"
                          onClick={() => setSubview("residentialPool")}
                        >
                          {copy.accountCard.openResidentialPoolBtn}
                        </button>
                        <button
                          type="button"
                          className="dash-traffic-mini-btn"
                          onClick={() => setCollapseExitOverview((v) => !v)}
                        >
                          {collapseExitOverview
                            ? copy.accountCard.exitStripExpandBtn(
                                relayGroups.length,
                                residentialExits.length,
                              )
                            : copy.accountCard.exitStripCollapseBtn}
                        </button>
                      </div>
                    </div>

                    {!collapseExitOverview && (() => {
                      const matchedFilteredRelay =
                        nodeFilter !== "all"
                          ? relayGroups.find((g) => String(g.nodeId) === nodeFilter)
                          : undefined;
                      const effectiveTab =
                        matchedFilteredRelay?.groupKey ??
                        (topoRelayTab === "__all__" ||
                        relayGroups.some((g) => g.groupKey === topoRelayTab)
                          ? topoRelayTab
                          : (relayGroups[0]?.groupKey ?? "__all__"));
                      const visibleRelayGroups =
                        effectiveTab === "__all__"
                          ? relayGroups
                          : relayGroups.filter((g) => g.groupKey === effectiveTab);

                      return (
                        <>
                          {relayGroups.length > 1 && (
                            <div className="dash-traffic-topo-tabs" role="tablist">
                              {relayGroups.map((grp) => {
                                const isTabActive = effectiveTab === grp.groupKey;
                                return (
                                  <button
                                    key={grp.groupKey}
                                    type="button"
                                    role="tab"
                                    aria-selected={isTabActive}
                                    className={`dash-traffic-topo-tab${isTabActive ? " is-active" : ""}`}
                                    onClick={() => {
                                      setTopoRelayTab(grp.groupKey);
                                      if (
                                        nodeFilter !== "all" &&
                                        String(grp.nodeId) !== nodeFilter
                                      ) {
                                        setNodeFilter("all");
                                      }
                                    }}
                                  >
                                    {copy.accountCard.exitTopoRelayTabCount(
                                      grp.nodeCode,
                                      grp.exits.length,
                                    )}
                                  </button>
                                );
                              })}
                              <button
                                type="button"
                                role="tab"
                                aria-selected={effectiveTab === "__all__"}
                                className={`dash-traffic-topo-tab${effectiveTab === "__all__" ? " is-active" : ""}`}
                                onClick={() => setTopoRelayTab("__all__")}
                              >
                                {copy.accountCard.exitTopoAllRelaysTab(
                                  relayGroups.length,
                                )}
                              </button>
                            </div>
                          )}
                          <div className="dash-traffic-relay-groups">
                            {visibleRelayGroups.map((grp) => {
                              const isRelayFiltered =
                                grp.nodeId > 0 && nodeFilter === String(grp.nodeId);
                              return (
                            <div
                              key={grp.groupKey}
                              className="dash-traffic-relay-group"
                            >
                              <div className="dash-traffic-relay-group-head">
                                <div className="dash-traffic-relay-group-info">
                                  <div className="dash-traffic-relay-group-title">
                                    <span className="dash-traffic-hop-eyebrow is-relay">
                                      {copy.accountCard.hopRelayEyebrow}
                                    </span>
                                    <strong>{grp.nodeLabel}</strong>
                                    <code className="dash-traffic-code-pill">
                                      {grp.nodeCode}
                                    </code>
                                  </div>
                                  <div className="dash-traffic-inline-kv">
                                    <span>
                                      <b>{copy.accountCard.kvRegionLabel}</b>
                                      {grp.region ?? copy.accountCard.kvRegionUnset}
                                    </span>
                                    <span>
                                      <b>{copy.accountCard.kvDomainLabel}</b>
                                      <code>
                                        {grp.domain ??
                                          copy.accountCard.kvDomainDirectIp}
                                      </code>
                                    </span>
                                    <span>
                                      <b>{copy.accountCard.kvIpLabel}</b>
                                      <code>
                                        {grp.ip ?? copy.accountCard.kvIpUnset}
                                      </code>
                                    </span>
                                  </div>
                                </div>
                                <div className="dash-traffic-relay-group-actions">
                                  <span
                                    className={`dash-tag ${
                                      grp.hasActiveStream
                                        ? "is-warn"
                                        : "is-handled"
                                    }`}
                                    title={
                                      grp.hasActiveStream
                                        ? copy.nodes.streamBusyBadge(
                                            grp.activeStreamSummary ?? "Live",
                                          )
                                        : copy.nodes.streamIdleBadge
                                    }
                                  >
                                    {grp.hasActiveStream
                                      ? copy.nodes.streamBusyCompact
                                      : copy.nodes.streamIdleBadge}
                                  </span>
                                  {grp.nodeId > 0 && (
                                    <>
                                      <button
                                        type="button"
                                        className="dash-traffic-mini-btn"
                                        onClick={() =>
                                          setNodeFilter(
                                            isRelayFiltered
                                              ? "all"
                                              : String(grp.nodeId),
                                          )
                                        }
                                      >
                                        {isRelayFiltered
                                          ? copy.accountCard
                                              .exitFilterByRelayActiveBtn
                                          : copy.accountCard.exitFilterByRelayBtn}
                                      </button>
                                      <button
                                        type="button"
                                        className="dash-traffic-hop-link"
                                        onClick={() =>
                                          void handleOpenNodePanel(grp.nodeId)
                                        }
                                      >
                                        {copy.accountCard.open3xuiShortBtn}
                                      </button>
                                    </>
                                  )}
                                </div>
                              </div>

                              <div className="dash-traffic-exit-grid">
                                {grp.exits.map((ex) => {
                                  const isSelected =
                                    exitFilter.toLowerCase() ===
                                    ex.exitKey.toLowerCase();
                                  const isEditingExitNote =
                                    editingExitNoteKey === ex.exitKey;
                                  const isIdle = ex.primaryAccounts.length === 0;
                                  const isSharedPrimary =
                                    ex.primaryAccounts.length >= 2;
                                  return (
                                    <div
                                      key={`${grp.groupKey}:${ex.exitKey}`}
                                      className={`dash-traffic-exit-card is-clickable ${
                                        isSelected ? "is-active" : ""
                                      }`}
                                      onClick={() =>
                                        setExitFilter(
                                          isSelected ? "all" : ex.exitKey,
                                        )
                                      }
                                    >
                                      <div className="dash-traffic-exit-card-head">
                                        <strong>
                                          {ex.note ?? ex.displayLabel}
                                        </strong>
                                        <span
                                          className={`dash-tag ${
                                            isIdle
                                              ? "is-handled"
                                              : isSharedPrimary
                                                ? "is-warn"
                                                : "is-accent"
                                          }`}
                                        >
                                          {isIdle
                                            ? copy.accountCard.exitIdleBadge
                                            : isSharedPrimary
                                              ? copy.accountCard
                                                  .exitPrimarySharedWarn
                                              : copy.accountCard.exitPrimarySummary(
                                                  ex.primaryAccounts.length,
                                                )}
                                        </span>
                                      </div>
                                      <dl className="dash-traffic-kv-rows">
                                        <dt>{copy.accountCard.kvRegionLabel}</dt>
                                        <dd
                                          title={
                                            ex.region ??
                                            copy.accountCard.kvRegionUnset
                                          }
                                        >
                                          {ex.region ??
                                            copy.accountCard.kvRegionUnset}
                                        </dd>
                                        <dt>{copy.accountCard.kvDomainLabel}</dt>
                                        <dd
                                          title={
                                            ex.exitDomain ??
                                            copy.accountCard.kvDomainDirectIp
                                          }
                                        >
                                          <code>
                                            {ex.exitDomain ??
                                              copy.accountCard.kvDomainDirectIp}
                                          </code>
                                        </dd>
                                        <dt>{copy.accountCard.kvIpLabel}</dt>
                                        <dd title={ex.exitIp ?? ex.targetHost}>
                                          <code>
                                            {ex.exitIp ?? ex.targetHost}
                                          </code>
                                        </dd>
                                      </dl>
                                      <div className="dash-traffic-exit-mounts">
                                        {ex.primaryAccounts.length === 0 &&
                                        ex.backupAccounts.length === 0 ? (
                                          <span className="dash-traffic-exit-mount-idle">
                                            {copy.accountCard.exitIdleMountHint}
                                          </span>
                                        ) : (
                                          <>
                                            {ex.primaryAccounts.length > 0 && (
                                              <div
                                                className="dash-traffic-exit-mount-line"
                                                title={ex.primaryAccounts
                                                  .map((m) => m.displayName)
                                                  .join(listSep)}
                                              >
                                                <strong>
                                                  {`${copy.accountCard.exitPrimaryShort}: `}
                                                </strong>
                                                {ex.primaryAccounts
                                                  .map((m) => m.displayName)
                                                  .join(listSep)}
                                              </div>
                                            )}
                                            {ex.backupAccounts.length > 0 && (
                                              <div
                                                className="dash-traffic-exit-mount-line"
                                                title={ex.backupAccounts
                                                  .map((m) => m.displayName)
                                                  .join(listSep)}
                                              >
                                                <strong>
                                                  {`${copy.accountCard.exitBackupShort}: `}
                                                </strong>
                                                {ex.backupAccounts
                                                  .map((m) => m.displayName)
                                                  .join(listSep)}
                                              </div>
                                            )}
                                          </>
                                        )}
                                      </div>
                                      <div className="dash-traffic-exit-card-meta">
                                        <span>
                                          {copy.accountCard.exitCountCompact(
                                            ex.primaryAccounts.length,
                                            ex.backupAccounts.length,
                                          )}
                                        </span>
                                        <button
                                          type="button"
                                          className="dash-traffic-mini-btn"
                                          onClick={(e) => {
                                            e.stopPropagation();
                                            if (isEditingExitNote) {
                                              setEditingExitNoteKey(null);
                                            } else {
                                              setEditingExitNoteKey(ex.exitKey);
                                              setExitNoteDraft(ex.note ?? "");
                                              setExitRegionDraft(
                                                ex.region ?? "",
                                              );
                                              setExitDomainDraft(
                                                ex.exitDomain ?? "",
                                              );
                                              setExitIpDraft(ex.exitIp ?? "");
                                            }
                                          }}
                                        >
                                          {copy.accountCard.exitEditNoteBtn}
                                        </button>
                                      </div>
                                      {isEditingExitNote && (
                                        <div
                                          onClick={(e) => e.stopPropagation()}
                                        >
                                          <div className="dash-traffic-exit-edit-grid">
                                            <input
                                              type="text"
                                              value={exitNoteDraft}
                                              maxLength={80}
                                              placeholder={
                                                copy.accountCard
                                                  .exitNotePlaceholder
                                              }
                                              onChange={(e) =>
                                                setExitNoteDraft(e.target.value)
                                              }
                                            />
                                            <input
                                              type="text"
                                              value={exitRegionDraft}
                                              maxLength={80}
                                              placeholder={
                                                copy.accountCard
                                                  .exitRegionPlaceholder
                                              }
                                              onChange={(e) =>
                                                setExitRegionDraft(
                                                  e.target.value,
                                                )
                                              }
                                            />
                                            <input
                                              type="text"
                                              value={exitDomainDraft}
                                              maxLength={120}
                                              placeholder={
                                                copy.accountCard
                                                  .exitDomainPlaceholder
                                              }
                                              onChange={(e) =>
                                                setExitDomainDraft(
                                                  e.target.value,
                                                )
                                              }
                                            />
                                            <input
                                              type="text"
                                              value={exitIpDraft}
                                              maxLength={64}
                                              placeholder={
                                                copy.accountCard
                                                  .exitIpPlaceholder
                                              }
                                              onChange={(e) =>
                                                setExitIpDraft(e.target.value)
                                              }
                                            />
                                          </div>
                                          <div
                                            className="dash-traffic-inline-row"
                                            style={{ marginTop: 6 }}
                                          >
                                            <button
                                              type="button"
                                              className="dash-traffic-mini-btn"
                                              onClick={() =>
                                                void handleSaveExitNote(
                                                  ex.exitKey,
                                                )
                                              }
                                            >
                                              {copy.accountCard.exitSaveNoteBtn}
                                            </button>
                                            <button
                                              type="button"
                                              className="dash-traffic-mini-btn"
                                              onClick={() =>
                                                setEditingExitNoteKey(null)
                                              }
                                            >
                                              {copy.accountCard.cancelAction}
                                            </button>
                                          </div>
                                        </div>
                                      )}
                                    </div>
                                  );
                                })}
                              </div>
                            </div>
                          );
                        })}
                          </div>
                        </>
                      );
                    })()}
                  </div>
                );
              })()}

              {showCreateAccount && (
                <form
                  className="dash-traffic-form-card"
                  onSubmit={(e) => void handleCreateManagedAccount(e)}
                >
                  <div className="dash-traffic-form-head">
                    <div>
                      <h3>{copy.provision.headingCreateAccount}</h3>
                      <p>{copy.provision.subheadingCreateAccount}</p>
                    </div>
                  </div>

                  <div className="dash-traffic-form-section">
                    <strong className="dash-traffic-section-title">
                      {copy.provision.sectionAccountQuota}
                    </strong>
                    <div className="dash-traffic-grid-12">
                      <label className="dash-traffic-field dash-traffic-span-6">
                        <span className="dash-traffic-field-label">
                          {copy.provision.accountKeyLabel}
                        </span>
                        <input
                          type="text"
                          value={newAcctKey}
                          maxLength={64}
                          placeholder={copy.provision.accountKeyPlaceholder}
                          required
                          onChange={(e) => {
                            const nextVal = e.target.value;
                            setNewAcctKey(nextVal);
                            if (!newLegEmailManual) {
                              setNewLegEmail(
                                suggestClientEmail(newLegRole, nextVal, 1),
                              );
                            }
                          }}
                        />
                      </label>
                      <label className="dash-traffic-field dash-traffic-span-6">
                        <span className="dash-traffic-field-label">
                          {copy.editForm.displayName}
                        </span>
                        <input
                          type="text"
                          value={newAcctName}
                          maxLength={120}
                          placeholder={copy.provision.displayNamePlaceholder}
                          required
                          onChange={(e) => {
                            const nextName = e.target.value;
                            setNewAcctName(nextName);
                            if (!newLegCommentManual) {
                              setNewLegComment(nextName);
                            }
                          }}
                        />
                      </label>
                      <label className="dash-traffic-field dash-traffic-span-6">
                        <span className="dash-traffic-field-label">
                          {copy.editForm.monthlyQuotaGiB}
                        </span>
                        <input
                          type="number"
                          min={0}
                          step="any"
                          value={newAcctQuotaGiB}
                          onChange={(e) => setNewAcctQuotaGiB(e.target.value)}
                        />
                        <span className="dash-traffic-presets">
                          <small>{copy.editForm.presetsLabel}</small>
                          {QUOTA_PRESET_GIB.map((preset) => (
                            <button
                              key={preset}
                              type="button"
                              onClick={() => setNewAcctQuotaGiB(String(preset))}
                            >
                              {preset === 0
                                ? copy.accountCard.unlimitedQuota
                                : `${preset}G`}
                            </button>
                          ))}
                        </span>
                      </label>
                      <label className="dash-traffic-field dash-traffic-span-2">
                        <span className="dash-traffic-field-label">
                          {copy.editForm.cycleDays}
                        </span>
                        <input
                          type="number"
                          min={0}
                          max={366}
                          value={newAcctCycleDays}
                          onChange={(e) => setNewAcctCycleDays(e.target.value)}
                        />
                      </label>
                      <label className="dash-traffic-field dash-traffic-span-4">
                        <span className="dash-traffic-field-label">
                          {copy.editForm.standaloneEndsAt}
                        </span>
                        <input
                          type="datetime-local"
                          value={newAcctStandaloneEnds}
                          disabled={newAcctLinkKey !== "none"}
                          onChange={(e) => setNewAcctStandaloneEnds(e.target.value)}
                        />
                        {newAcctLinkKey !== "none" && (
                          <small className="dash-traffic-field-hint">
                            {copy.provision.standaloneEndsHintLinked}
                          </small>
                        )}
                      </label>

                      <label className="dash-traffic-field dash-traffic-span-5">
                        <span className="dash-traffic-field-label">
                          {copy.editForm.linkTarget}
                        </span>
                        <select
                          value={newAcctLinkKey}
                          onChange={(e) => handleSelectNewLinkKey(e.target.value)}
                        >
                          <option value="none">{copy.editForm.unlinkOption}</option>
                          {(linkTargets?.services ?? []).length > 0 && (
                            <optgroup label={copy.provision.buyerGroupOrders}>
                              {(linkTargets?.services ?? []).map((svc) => (
                                <option
                                  key={`service:${svc.serviceId}`}
                                  value={`service:${svc.serviceId}`}
                                  disabled={svc.boundAccountId !== null}
                                >
                                  {`${svc.ownerEmail ?? "—"} · [${
                                    svc.serviceStatus === "pending_open"
                                      ? copy.provision.linkStatusPendingTag
                                      : copy.provision.linkStatusOpenTag
                                  }] ${svc.orderRef} · ${formatBytesGiB(svc.suggestedQuota2xBytes)} · ${formatDateTime(svc.endsAt, dateLocale)}`}
                                </option>
                              ))}
                            </optgroup>
                          )}
                          {(linkTargets?.grants ?? []).length > 0 && (
                            <optgroup label={copy.provision.buyerGroupGrants}>
                              {(linkTargets?.grants ?? []).map((gr) => (
                                <option
                                  key={`grant:${gr.grantId}`}
                                  value={`grant:${gr.grantId}`}
                                  disabled={gr.boundAccountId !== null}
                                >
                                  {`${gr.ownerEmail} · [${
                                    gr.deliveryStatus === "pending_open"
                                      ? copy.provision.linkStatusPendingTag
                                      : copy.provision.linkStatusOpenTag
                                  }] ${gr.label} · ${formatDateTime(gr.endsAt, dateLocale)}`}
                                </option>
                              ))}
                            </optgroup>
                          )}
                          {buyerUsers.length > 0 && (
                            <optgroup label={copy.provision.buyerGroupUsers}>
                              {buyerUsers.map((u) => (
                                <option key={`user:${u.id}`} value={`user:${u.id}`}>
                                  {copy.provision.directUserOption(u.email)}
                                </option>
                              ))}
                            </optgroup>
                          )}
                        </select>
                      </label>
                      <label className="dash-traffic-field dash-traffic-span-3">
                        <span className="dash-traffic-field-label">
                          {copy.provision.buyerSearchLabel}
                        </span>
                        <input
                          type="search"
                          value={buyerSearchText}
                          placeholder={copy.provision.buyerSearchPlaceholder}
                          onChange={(e) => {
                            const val = e.target.value;
                            setBuyerSearchText(val);
                            void ensureBuyerDirectoryLoaded(val);
                          }}
                        />
                      </label>
                      <label className="dash-traffic-field dash-traffic-span-4">
                        <span className="dash-traffic-field-label">
                          {copy.editForm.note}
                        </span>
                        <input
                          type="text"
                          value={newAcctNote}
                          maxLength={300}
                          placeholder={copy.provision.notePlaceholder}
                          onChange={(e) => setNewAcctNote(e.target.value)}
                        />
                      </label>

                      {newAcctLinkKey.startsWith("user:") && (
                        <>
                          <label className="dash-traffic-field dash-traffic-span-8">
                            <span className="dash-traffic-field-label">
                              {copy.provision.directGrantPlanLabel}
                            </span>
                            <select
                              value={newDirectPlanId}
                              disabled={catalogPlans.length === 0}
                              onChange={(e) => setNewDirectPlanId(e.target.value)}
                            >
                              {catalogPlans.length === 0 && (
                                <option value="">
                                  {copy.provision.directGrantPlanLoading}
                                </option>
                              )}
                              {catalogPlans.map((p) => (
                                <option key={p.id} value={String(p.id)}>
                                  {formatCatalogPlanOption(p)}
                                </option>
                              ))}
                            </select>
                          </label>
                          <label className="dash-traffic-field dash-traffic-span-4">
                            <span className="dash-traffic-field-label">
                              {copy.provision.directGrantMonthsLabel}
                            </span>
                            <input
                              type="number"
                              min={1}
                              max={120}
                              value={newDirectMonths}
                              onChange={(e) => setNewDirectMonths(e.target.value)}
                            />
                          </label>
                        </>
                      )}
                    </div>
                  </div>

                  <div className="dash-traffic-form-section">
                    <strong className="dash-traffic-section-title">
                      {copy.provision.sectionRelayLeg}
                    </strong>
                    <div className="dash-traffic-grid-12">
                      <label
                        className={`dash-traffic-field ${
                          newLegMode === "empty"
                            ? "dash-traffic-span-12"
                            : "dash-traffic-span-4 dash-traffic-md-full"
                        }`}
                      >
                        <span className="dash-traffic-field-label">
                          {copy.provision.legModeLabel}
                        </span>
                        <select
                          value={newLegMode}
                          onChange={(e) =>
                            setNewLegMode(e.target.value as ProvisionLegMode)
                          }
                        >
                          <option value="create_remote">
                            {copy.provision.modeCreateRemote}
                          </option>
                          <option value="bind_existing">
                            {copy.provision.modeBindExisting}
                          </option>
                          <option value="empty">
                            {copy.provision.modeEmptyPool}
                          </option>
                        </select>
                      </label>

                      {newLegMode !== "empty" && (
                        <>
                          <label className="dash-traffic-field dash-traffic-span-5">
                            <span className="dash-traffic-field-label">
                              {copy.provision.selectNode}
                            </span>
                            <select
                              value={newLegNodeId}
                              onChange={(e) => {
                                const id =
                                  Number.parseInt(e.target.value, 10) || 0;
                                setNewLegNodeId(id);
                                setNewLegConfirm443(false);
                                void ensureNodeProvisioningOptions(
                                  id,
                                  (loaded) => {
                                    setNewLegInboundId(
                                      loaded.inbounds[0]?.id ?? 0,
                                    );
                                    setNewLegExistingEmail(
                                      loaded.unboundClients[0]?.clientEmail ??
                                        "",
                                    );
                                    setNewLegTargetExitKey(
                                      pickDefaultExitKey(loaded.exitGroups),
                                    );
                                  },
                                );
                              }}
                            >
                              <option value={0}>
                                {copy.provision.selectNodePlaceholder}
                              </option>
                              {(overview?.nodes ?? []).map((n) => (
                                <option key={n.id} value={n.id}>
                                  {formatRelayDisplay({
                                    nodeCode: n.code,
                                    nodeLabel: n.label,
                                    region: n.region ?? null,
                                    domain: n.relayDomain ?? null,
                                    ip: n.relayIp ?? null,
                                    relayHost: n.relayHost ?? n.publicHost ?? null,
                                  })}
                                </option>
                              ))}
                            </select>
                          </label>
                          <label className="dash-traffic-field dash-traffic-span-3">
                            <span className="dash-traffic-field-label">
                              {copy.provision.roleLabel}
                            </span>
                            <select
                              value={newLegRole}
                              onChange={(e) => {
                                const nextRole =
                                  e.target.value as TrafficBindingRole;
                                setNewLegRole(nextRole);
                                setNewLegTerminalProfile(
                                  defaultTerminalProfileForRole(nextRole),
                                );
                                if (!newLegEmailManual) {
                                  setNewLegEmail(
                                    suggestClientEmail(nextRole, newAcctKey, 1),
                                  );
                                }
                              }}
                            >
                              {Object.entries(copy.roles).map(
                                ([rCode, rLabel]) => (
                                  <option key={rCode} value={rCode}>
                                    {rLabel}
                                  </option>
                                ),
                              )}
                            </select>
                          </label>

                          {newAccountNodeOpts?.loading ? (
                            <p className="dash-usvc-meta dash-traffic-span-12">
                              {copy.provision.loadingNodeOptions}
                            </p>
                          ) : newLegMode === "create_remote" ? (
                            <>
                              <label className="dash-traffic-field dash-traffic-span-6">
                                <span className="dash-traffic-field-label">
                                  {copy.provision.selectInbound}
                                </span>
                                <select
                                  value={newLegInboundId}
                                  onChange={(e) => {
                                    setNewLegInboundId(
                                      Number.parseInt(e.target.value, 10) || 0,
                                    );
                                    setNewLegConfirm443(false);
                                  }}
                                >
                                  {(newAccountNodeOpts?.inbounds ?? [])
                                    .length === 0 && (
                                    <option value={0}>
                                      {copy.provision.noInbounds}
                                    </option>
                                  )}
                                  {(newAccountNodeOpts?.inbounds ?? []).map(
                                    (inb) => (
                                      <option key={inb.id} value={inb.id}>
                                        {`:${inb.port} · ${inb.protocol}${inb.defaultFlow ? ` (${inb.defaultFlow})` : ""}${inb.remark ? ` · ${inb.remark}` : ""}`}
                                      </option>
                                    ),
                                  )}
                                </select>
                              </label>
                              <label className="dash-traffic-field dash-traffic-span-6">
                                <span className="dash-traffic-field-label">
                                  {copy.provision.terminalProfileLabel}
                                </span>
                                <select
                                  value={newLegTerminalProfile}
                                  onChange={(e) =>
                                    setNewLegTerminalProfile(
                                      e.target.value as TrafficTerminalProfile,
                                    )
                                  }
                                >
                                  {(
                                    [
                                      "wg_carrier",
                                      "wireguard_full",
                                      "socks_app",
                                    ] as const
                                  ).map((pKey) => (
                                    <option key={pKey} value={pKey}>
                                      {copy.provision.terminalProfiles[pKey] ?? pKey}
                                    </option>
                                  ))}
                                </select>
                              </label>
                              <label className="dash-traffic-field dash-traffic-span-6">
                                <span className="dash-traffic-field-label">
                                  {copy.provision.newClientEmail}
                                </span>
                                <input
                                  type="text"
                                  value={newLegEmail}
                                  maxLength={80}
                                  placeholder={
                                    copy.provision.newClientEmailPlaceholder
                                  }
                                  required
                                  onChange={(e) => {
                                    setNewLegEmail(e.target.value);
                                    setNewLegEmailManual(true);
                                  }}
                                />
                              </label>
                              <label className="dash-traffic-field dash-traffic-span-6">
                                <span className="dash-traffic-field-label">
                                  {copy.provision.newClientComment}
                                </span>
                                <input
                                  type="text"
                                  value={newLegComment}
                                  maxLength={120}
                                  placeholder={
                                    copy.provision.newClientCommentPlaceholder
                                  }
                                  onChange={(e) => {
                                    setNewLegComment(e.target.value);
                                    setNewLegCommentManual(true);
                                  }}
                                />
                              </label>
                              {selectedNewInbound?.requiresRoutingConfirm && (
                                <label className="dash-traffic-field dash-traffic-span-12">
                                  <span className="dash-traffic-field-label">
                                    {copy.provision.selectTargetExit}
                                  </span>
                                  <select
                                    value={
                                      newLegTargetExitKey ||
                                      pickDefaultExitKey(
                                        newAccountNodeOpts?.exitGroups ?? [],
                                      )
                                    }
                                    onChange={(e) => {
                                      setNewLegTargetExitKey(e.target.value);
                                      setNewLegConfirm443(false);
                                    }}
                                  >
                                    {(newAccountNodeOpts?.exitGroups ?? []).map(
                                      (ex) => (
                                        <option
                                          key={ex.exitKey}
                                          value={ex.exitKey}
                                        >
                                          {ex.primaryAccountCount === 0
                                            ? copy.provision.targetExitIdleOption(
                                                formatExitPickerLabel(ex),
                                              )
                                            : copy.provision.targetExitUsedOption(
                                                formatExitPickerLabel(ex),
                                                ex.primaryAccountCount,
                                                ex.primaryAccountNames.join(listSep),
                                                ex.backupAccountCount,
                                              )}
                                        </option>
                                      ),
                                    )}
                                    <option value="__manual__">
                                      {copy.provision.targetExitManualOption}
                                    </option>
                                  </select>
                                </label>
                              )}
                            </>
                          ) : (
                            <label className="dash-traffic-field dash-traffic-span-12">
                              <span className="dash-traffic-field-label">
                                {copy.provision.selectExistingClient}
                              </span>
                              <select
                                value={newLegExistingEmail}
                                onChange={(e) =>
                                  setNewLegExistingEmail(e.target.value)
                                }
                              >
                                {(newAccountNodeOpts?.unboundClients ?? [])
                                  .length === 0 && (
                                  <option value="">
                                    {copy.provision.noUnboundClients}
                                  </option>
                                )}
                                {(
                                  newAccountNodeOpts?.unboundClients ?? []
                                ).map((c) => (
                                  <option
                                    key={`${c.inboundId}:${c.clientEmail}`}
                                    value={c.clientEmail}
                                  >
                                    {`:${c.inboundPort} · ${c.clientEmail}${c.comment ? ` (${c.comment})` : c.inboundRemark ? ` [${c.inboundRemark}]` : ""}${c.exitLabel ? ` ➔ ${c.exitLabel}` : ""} · 2X ${formatBytesGiB(c.currentUsed2xBytes)}`}
                                  </option>
                                ))}
                              </select>
                            </label>
                          )}
                        </>
                      )}
                    </div>

                    {newLegMode === "create_remote" &&
                      !newAccountNodeOpts?.loading && (
                        <p
                          className="dash-order-notice dash-traffic-form-notice"
                          role="status"
                        >
                          {newLegTerminalProfile === "socks_app"
                            ? copy.provision.appRoleEmptyFlowHint
                            : newLegTerminalProfile === "wireguard_full"
                              ? copy.provision.terminalHintWireguardFull
                              : copy.provision.terminalHintWgCarrier}
                        </p>
                      )}

                    {newLegMode === "create_remote" &&
                      !newAccountNodeOpts?.loading &&
                      selectedNewInbound?.requiresRoutingConfirm &&
                      (() => {
                        const effectiveExitKey =
                          newLegTargetExitKey ||
                          pickDefaultExitKey(
                            newAccountNodeOpts?.exitGroups ?? [],
                          );
                        const selectedExitObj = (
                          newAccountNodeOpts?.exitGroups ?? []
                        ).find(
                          (g) =>
                            g.exitKey.toLowerCase() ===
                            effectiveExitKey.toLowerCase(),
                        );
                        if (
                          effectiveExitKey !== "__manual__" &&
                          selectedExitObj !== undefined
                        ) {
                          return newAccountNodeOpts?.hasActiveStream ? (
                            <div className="dash-traffic-guard-box" role="status">
                              {copy.provision.port443AutoStreamingDeferNotice(
                                selectedExitObj.displayLabel,
                                newAccountNodeOpts.activeStreamSummary ?? "Live",
                              )}
                            </div>
                          ) : (
                            <div className="dash-traffic-safe-box" role="status">
                              {copy.provision.port443AutoIdleNotice(
                                selectedExitObj.displayLabel,
                                copy.roles[newLegRole] ?? newLegRole,
                              )}
                            </div>
                          );
                        }
                        return (
                          <div className="dash-traffic-danger-box" role="alert">
                            <strong>{copy.provision.port443WarningTitle}</strong>
                            <p>
                              {copy.provision.port443WarningBody(
                                newLegEmail.trim(),
                              )}
                            </p>
                            <label className="dash-traffic-check-row">
                              <input
                                type="checkbox"
                                checked={newLegConfirm443}
                                onChange={(e) =>
                                  setNewLegConfirm443(e.target.checked)
                                }
                              />
                              <span>{copy.provision.port443ConfirmCheck}</span>
                            </label>
                          </div>
                        );
                      })()}
                  </div>

                  <div className="dash-traffic-form-section">
                    <strong className="dash-traffic-section-title">
                      {copy.provision.sectionPolicyDelivery}
                    </strong>
                    <div className="dash-traffic-check-list">
                      <label className="dash-traffic-check-row">
                        <input
                          type="checkbox"
                          checked={newAcctLiveProt}
                          onChange={(e) => setNewAcctLiveProt(e.target.checked)}
                        />
                        <span>{copy.editForm.liveProtected}</span>
                      </label>
                      <label className="dash-traffic-check-row">
                        <input
                          type="checkbox"
                          checked={newAcctAutoEnforce}
                          onChange={(e) =>
                            setNewAcctAutoEnforce(e.target.checked)
                          }
                        />
                        <span>{copy.provision.autoEnforceOnCreate}</span>
                      </label>
                      {newLegMode === "bind_existing" && (
                        <label className="dash-traffic-check-row">
                          <input
                            type="checkbox"
                            checked={newLegCarryUsage}
                            onChange={(e) =>
                              setNewLegCarryUsage(e.target.checked)
                            }
                          />
                          <span>{copy.provision.carryUsageLabel}</span>
                        </label>
                      )}
                      {newAcctLinkKey !== "none" && (
                        <label className="dash-traffic-check-row">
                          <input
                            type="checkbox"
                            checked={newDeliverOnCreate}
                            onChange={(e) => {
                              const checked = e.target.checked;
                              setNewDeliverOnCreate(checked);
                              if (checked) void ensureMonitorTargetsLoaded();
                            }}
                          />
                          <span>{copy.provision.deliverOnCreateCheck}</span>
                        </label>
                      )}
                    </div>

                    {newDeliverOnCreate && newAcctLinkKey !== "none" && (
                      <div className="dash-traffic-deliver-box">
                        <div className="dash-traffic-grid-12">
                          <label className="dash-traffic-field dash-traffic-span-6">
                            <span className="dash-traffic-field-label">
                              {copy.provision.monitorTargetLabel}
                            </span>
                            <select
                              value={newDeliverMonitorKey}
                              disabled={
                                monitorLoading ||
                                monitorUnavailable ||
                                activeMonitorTargets.length === 0
                              }
                              onChange={(e) =>
                                setNewDeliverMonitorKey(e.target.value)
                              }
                            >
                              <option value="">
                                {monitorLoading
                                  ? copy.provision.monitorTargetLoading
                                  : monitorUnavailable
                                    ? copy.provision.monitorTargetUnavailable
                                    : activeMonitorTargets.length === 0
                                      ? copy.provision.monitorTargetEmpty
                                      : copy.provision.monitorTargetPlaceholder}
                              </option>
                              {activeMonitorTargets.map((target) => (
                                <option key={target.key} value={target.key}>
                                  {target.label}
                                </option>
                              ))}
                            </select>
                          </label>
                          <label className="dash-traffic-field dash-traffic-span-6">
                            <span className="dash-traffic-field-label">
                              {copy.provision.customLineLabel}
                            </span>
                            <input
                              type="text"
                              maxLength={200}
                              value={newDeliverLineLabel}
                              onChange={(e) =>
                                setNewDeliverLineLabel(e.target.value)
                              }
                            />
                          </label>
                        </div>
                        {monitorUnavailable && (
                          <div className="dash-traffic-check-list is-spaced">
                            <label className="dash-traffic-check-row">
                              <input
                                type="checkbox"
                                checked={newDeliverAllowUnbound}
                                onChange={(e) =>
                                  setNewDeliverAllowUnbound(e.target.checked)
                                }
                              />
                              <span>{copy.provision.allowUnboundCheck}</span>
                            </label>
                          </div>
                        )}
                      </div>
                    )}
                  </div>

                  <div className="dash-traffic-form-foot">
                    <button
                      type="submit"
                      className="dash-primary-link"
                      disabled={
                        creatingAccount ||
                        (newLegMode === "create_remote" &&
                          Boolean(selectedNewInbound?.requiresRoutingConfirm) &&
                          (newLegTargetExitKey ||
                            pickDefaultExitKey(
                              newAccountNodeOpts?.exitGroups ?? [],
                            )) === "__manual__" &&
                          !newLegConfirm443) ||
                        (newDeliverOnCreate &&
                          newAcctLinkKey !== "none" &&
                          (monitorLoading ||
                            (monitorUnavailable
                              ? !newDeliverAllowUnbound
                              : newDeliverMonitorKey === "")))
                      }
                    >
                      {creatingAccount
                        ? copy.provision.submittingAccount
                        : copy.provision.submitCreateAccount}
                    </button>
                    <button
                      type="button"
                      className="dash-usvc-ghost"
                      onClick={() => setShowCreateAccount(false)}
                    >
                      {copy.accountCard.cancelAction}
                    </button>
                  </div>
                </form>
              )}

              {filteredAccounts.length === 0 ? (
                <p className="dash-plan-empty">{copy.accountCard.empty}</p>
              ) : (
                <div className="dash-admin-list">
                  {filteredAccounts.map((acct) => {
                    const pctNumber =
                      acct.usageRatio === null
                        ? 0
                        : Math.min(999, Math.round(acct.usageRatio * 100));
                    const barWidth =
                      acct.usageRatio === null
                        ? 0
                        : Math.min(100, Math.max(2, Math.round(acct.usageRatio * 100)));
                    const barTone =
                      acct.usageRatio !== null && acct.usageRatio >= 1
                        ? "is-danger"
                        : acct.usageRatio !== null && acct.usageRatio >= 0.85
                          ? "is-warn"
                          : "is-ok";
                    const isBusy = busyAccountId === acct.id;
                    const isEditing = editingAccountId === acct.id;
                    const isAddingLeg = addingLegAcctId === acct.id;
                    const isConfirmingAcctDelete = confirmDeleteAcctId === acct.id;
                    const activeDrawer = activeActionByAcct[acct.id] ?? null;
                    const isDisabledStatus =
                      acct.status === "disabled_quota" ||
                      acct.status === "disabled_expired" ||
                      acct.status === "disabled_manual";
                    const createdSubUrl = generatedSubByAcct[acct.id];
                    const acctTopo = summarizeAccountTopology(acct);
                    const compactRoute = summarizeCompactRouteLine(acct);
                    const hasOpenAcctPanel =
                      isEditing ||
                      isAddingLeg ||
                      isConfirmingAcctDelete ||
                      activeDrawer !== null;
                    const isAcctExpanded =
                      Boolean(expandedAcctIds[acct.id]) || hasOpenAcctPanel;
                    const showMoreAcctActions = Boolean(moreAcctActionsIds[acct.id]);
                    const toggleAcctExpand = () => {
                      if (isAcctExpanded && hasOpenAcctPanel) {
                        setEditingAccountId(null);
                        setAddingLegAcctId(null);
                        setConfirmDeleteAcctId(null);
                        setActiveActionByAcct((prev) => ({
                          ...prev,
                          [acct.id]: null,
                        }));
                        setExpandedAcctIds((prev) => ({
                          ...prev,
                          [acct.id]: false,
                        }));
                      } else {
                        setExpandedAcctIds((prev) => ({
                          ...prev,
                          [acct.id]: !isAcctExpanded,
                        }));
                      }
                    };
                    const legRemarks = Array.from(
                      new Set(
                        acct.bindings
                          .map((b) => b.clientComment.trim())
                          .filter(
                            (c) =>
                              c !== "" &&
                              c.toLowerCase() !==
                                acct.displayName.trim().toLowerCase(),
                          ),
                      ),
                    );
                    const remarkPreview =
                      acct.note !== null && acct.note.trim() !== ""
                        ? acct.note.trim()
                        : legRemarks.length === 1
                          ? legRemarks[0]!
                          : legRemarks.length > 1
                            ? `${legRemarks[0]!} (+${legRemarks.length - 1})`
                            : null;
                    const uniqueSubIds = Array.from(
                      new Set(
                        acct.bindings
                          .map((b) => b.subId.trim())
                          .filter((s) => s !== ""),
                      ),
                    );
                    const singleSubIdPreview =
                      uniqueSubIds.length === 1
                        ? copy.accountCard.subIdTag(uniqueSubIds[0]!)
                        : null;
                    const sublineParts = [
                      acct.linkedOwnerEmail,
                      acct.linkedReferenceLabel,
                      remarkPreview,
                      singleSubIdPreview,
                    ].filter((x): x is string => Boolean(x));

                    const isQuickRenaming = quickRenameAcctId === acct.id;
                    const expiryMeta = (() => {
                      if (acct.effectiveEndsAt === null) {
                        return {
                          text: copy.accountCard.compactNoExpiryShort,
                          tone: "",
                        };
                      }
                      const shortDate = formatShortDate(
                        acct.effectiveEndsAt,
                        dateLocale,
                      );
                      const diffMs =
                        Date.parse(acct.effectiveEndsAt) - Date.now();
                      if (!Number.isFinite(diffMs)) {
                        return {
                          text: copy.accountCard.compactExpiryShort(shortDate),
                          tone: "",
                        };
                      }
                      if (diffMs <= 0) {
                        return {
                          text: copy.accountCard.compactExpiredShort(shortDate),
                          tone: isDisabledStatus ? "" : "is-danger",
                        };
                      }
                      if (diffMs <= THREE_DAYS_MS) {
                        if (diffMs < 24 * 60 * 60 * 1_000) {
                          const hours = Math.max(
                            1,
                            Math.ceil(diffMs / (60 * 60 * 1_000)),
                          );
                          return {
                            text: copy.accountCard.compactExpiringHours(
                              hours,
                              shortDate,
                            ),
                            tone: isDisabledStatus ? "" : "is-warn",
                          };
                        }
                        const days = Math.ceil(
                          diffMs / (24 * 60 * 60 * 1_000),
                        );
                        return {
                          text: copy.accountCard.compactExpiringDays(
                            days,
                            shortDate,
                          ),
                          tone: isDisabledStatus ? "" : "is-warn",
                        };
                      }
                      return {
                        text: copy.accountCard.compactExpiryShort(shortDate),
                        tone: "",
                      };
                    })();

                    return (
                      <article
                        key={acct.id}
                        className={`dash-service dash-traffic-card ${
                          isAcctExpanded ? "is-expanded" : "is-collapsed"
                        }`}
                      >
                        <div
                          className="dash-traffic-acct-summary"
                          onClick={toggleAcctExpand}
                        >
                          <div className="dash-traffic-col-ident">
                            <div className="dash-traffic-ident-main">
                              <span
                                className="dash-traffic-chevron"
                                aria-hidden="true"
                              >
                                {isAcctExpanded ? "▾" : "▸"}
                              </span>
                              <strong title={acct.displayName}>
                                {acct.displayName}
                              </strong>
                              <button
                                type="button"
                                className={`dash-traffic-rename-trigger ${
                                  isQuickRenaming ? "is-active" : ""
                                }`}
                                onClick={(e) => {
                                  e.stopPropagation();
                                  if (isQuickRenaming) {
                                    setQuickRenameAcctId(null);
                                  } else {
                                    setQuickRenameAcctId(acct.id);
                                    setQuickRenameDraft(acct.displayName);
                                    setQuickNoteDraft(acct.note ?? "");
                                  }
                                }}
                              >
                                {copy.accountCard.quickRenameBtn}
                              </button>
                            </div>
                            {sublineParts.length > 0 && (
                              <small title={sublineParts.join(" · ")}>
                                {sublineParts.join(" · ")}
                              </small>
                            )}
                          </div>

                          <div
                            className="dash-traffic-col-route"
                            title={compactRoute.fullTitle}
                          >
                            <div className="dash-traffic-route-line">
                              <span className="dash-traffic-route-relay">
                                {compactRoute.relayText}
                              </span>
                              {acct.bindings.length > 1 && (
                                <span className="dash-traffic-route-count">
                                  {copy.accountCard.compactLegsBadge(
                                    acct.bindings.length,
                                  )}
                                </span>
                              )}
                              {compactRoute.exitText !== null && (
                                <>
                                  <span
                                    className="dash-traffic-route-arrow"
                                    aria-hidden="true"
                                  >
                                    ➔
                                  </span>
                                  <span className="dash-traffic-route-exit">
                                    {compactRoute.exitText}
                                  </span>
                                </>
                              )}
                            </div>
                            {(acctTopo.hasBlackhole ||
                              acctTopo.hasDirectLeak ||
                              acctTopo.pendingExits.length > 0) && (
                              <div className="dash-traffic-topo-alerts is-compact">
                                {acctTopo.hasBlackhole && (
                                  <span className="dash-traffic-topo-pill is-danger">
                                    {copy.accountCard.routeBlackholeBadge}
                                  </span>
                                )}
                                {acctTopo.hasDirectLeak && (
                                  <span className="dash-traffic-topo-pill is-danger">
                                    {copy.accountCard.routeDirectLeakBadge}
                                  </span>
                                )}
                                {acctTopo.pendingExits.length > 0 && (
                                  <span className="dash-traffic-topo-pill is-warn">
                                    {copy.accountCard.routePendingIdleBadge(
                                      acctTopo.pendingExits.join(listSep),
                                    )}
                                  </span>
                                )}
                              </div>
                            )}
                          </div>

                          <div className="dash-traffic-col-quota">
                            <div className="dash-traffic-col-quota-top">
                              <strong>
                                {acct.totalQuotaBytes > 0
                                  ? `${formatBytesGiB(acct.cycleUsed2xBytes)} / ${formatBytesGiB(acct.totalQuotaBytes)}`
                                  : copy.accountCard.compactUnlimitedShort(
                                      formatBytesGiB(acct.cycleUsed2xBytes),
                                    )}
                              </strong>
                              {acct.totalQuotaBytes > 0 && (
                                <span className={`dash-traffic-pct ${barTone}`}>
                                  {`${pctNumber}%`}
                                </span>
                              )}
                            </div>
                            <div
                              className="dash-traffic-mini-bar"
                              role="progressbar"
                              aria-valuemin={0}
                              aria-valuemax={100}
                              aria-valuenow={
                                acct.totalQuotaBytes > 0
                                  ? Math.min(100, pctNumber)
                                  : 0
                              }
                            >
                              {acct.totalQuotaBytes > 0 && (
                                <div
                                  className={`dash-traffic-progress-fill ${barTone}`}
                                  style={{ width: `${barWidth}%` }}
                                />
                              )}
                            </div>
                            <small
                              className={`dash-traffic-col-expiry ${expiryMeta.tone}`}
                            >
                              {expiryMeta.text}
                              {acct.extraQuotaBytes > 0
                                ? ` · +${formatBytesGiB(acct.extraQuotaBytes)}`
                                : ""}
                            </small>
                          </div>

                          <div
                            className="dash-traffic-col-actions"
                            onClick={(e) => e.stopPropagation()}
                          >
                            {acct.isCurrentlyStreaming ? (
                              <span className="dash-tag is-live-pulse">
                                {copy.accountCard.liveStreamingBadge}
                              </span>
                            ) : acct.status !== "active" ? (
                              <span
                                className={`dash-tag ${
                                  acct.status === "pending_offair_disable"
                                    ? "is-warn"
                                    : ""
                                }`}
                              >
                                {copy.statuses[acct.status] ?? acct.status}
                              </span>
                            ) : acct.linkedDeliveryStatus === "pending_open" ? (
                              <span className="dash-tag is-warn">
                                {copy.accountCard.deliveryPendingBadge}
                              </span>
                            ) : (
                              <span className="dash-tag is-handled">
                                {copy.statuses.active}
                              </span>
                            )}
                            {acct.autoEnforce && (
                              <span className="dash-tag is-accent">
                                {copy.accountCard.autoEnforceOnBadge}
                              </span>
                            )}
                            <button
                              type="button"
                              className="dash-traffic-row-btn"
                              disabled={isBusy}
                              onClick={() =>
                                void handleCopyOrRotateSubToken(acct.id, false)
                              }
                            >
                              {copiedAcctId === acct.id
                                ? copy.accountCard.copied
                                : copy.accountCard.copySubShortBtn}
                            </button>
                            <button
                              type="button"
                              className={`dash-traffic-row-btn ${
                                isAcctExpanded ? "is-active" : ""
                              }`}
                              onClick={toggleAcctExpand}
                            >
                              {isAcctExpanded
                                ? copy.accountCard.collapseManageBtn
                                : copy.accountCard.expandManageBtn}
                            </button>
                          </div>
                        </div>

                        {isQuickRenaming && (
                          <form
                            className="dash-traffic-quick-rename"
                            onClick={(e) => e.stopPropagation()}
                            onKeyDown={(e) => {
                              if (e.key === "Escape") {
                                e.stopPropagation();
                                setQuickRenameAcctId(null);
                              }
                            }}
                            onSubmit={(e) =>
                              void handleSaveQuickRename(e, acct.id)
                            }
                          >
                            <input
                              type="text"
                              value={quickRenameDraft}
                              maxLength={120}
                              required
                              autoFocus
                              placeholder={
                                copy.accountCard.quickRenameNamePlaceholder
                              }
                              aria-label={copy.editForm.displayName}
                              onChange={(e) =>
                                setQuickRenameDraft(e.target.value)
                              }
                            />
                            <input
                              type="text"
                              value={quickNoteDraft}
                              maxLength={300}
                              placeholder={
                                copy.accountCard.quickRenameNotePlaceholder
                              }
                              aria-label={copy.editForm.note}
                              onChange={(e) =>
                                setQuickNoteDraft(e.target.value)
                              }
                            />
                            <button
                              type="submit"
                              className="dash-primary-link"
                              disabled={
                                isBusy || quickRenameDraft.trim() === ""
                              }
                            >
                              {isBusy
                                ? copy.accountCard.quickRenameSavingBtn
                                : copy.accountCard.quickRenameSaveBtn}
                            </button>
                            <button
                              type="button"
                              className="dash-traffic-mini-btn"
                              onClick={() => setQuickRenameAcctId(null)}
                            >
                              {copy.accountCard.cancelAction}
                            </button>
                          </form>
                        )}

                        {createdSubUrl !== undefined && (
                          <div className="dash-invite-created" role="status">
                            <strong>{copy.accountCard.subUrlCreated}</strong>
                            <code>{createdSubUrl}</code>
                            <small
                              style={{
                                display: "block",
                                margin: "4px 0 8px",
                                color: "var(--cc-text-3)",
                                fontSize: 12,
                                lineHeight: 1.5,
                              }}
                            >
                              {copy.accountCard.subUrlClientHint}
                            </small>
                            <div>
                              <button
                                type="button"
                                onClick={() => {
                                  setCopiedClashAcctId(null);
                                  void navigator.clipboard
                                    ?.writeText(createdSubUrl)
                                    .then(() => setCopiedAcctId(acct.id));
                                }}
                              >
                                {copiedAcctId === acct.id
                                  ? copy.accountCard.copied
                                  : copy.accountCard.copy}
                              </button>
                              <button
                                type="button"
                                onClick={() => {
                                  const clashUrl = `${createdSubUrl}${createdSubUrl.includes("?") ? "&" : "?"}format=clash`;
                                  setCopiedAcctId(null);
                                  void navigator.clipboard
                                    ?.writeText(clashUrl)
                                    .then(() => setCopiedClashAcctId(acct.id));
                                }}
                              >
                                {copiedClashAcctId === acct.id
                                  ? copy.accountCard.copiedClashSubBtn
                                  : copy.accountCard.copyClashSubBtn}
                              </button>
                              <button
                                type="button"
                                onClick={() =>
                                  setQrView({
                                    title: copy.accountCard.qrModalTitleSub,
                                    label: `${acct.displayName} (${acct.accountKey})`,
                                    value: createdSubUrl,
                                  })
                                }
                              >
                                {copy.accountCard.qrCodeBtn}
                              </button>
                              <button
                                type="button"
                                onClick={() =>
                                  setGeneratedSubByAcct((prev) => {
                                    const next = { ...prev };
                                    delete next[acct.id];
                                    return next;
                                  })
                                }
                              >
                                {copy.accountCard.collapseDrawerBtn}
                              </button>
                            </div>
                          </div>
                        )}

                        {isAcctExpanded && (
                          <div className="dash-traffic-acct-body">
                            <div className="dash-traffic-expanded-meta">
                              <div className="dash-traffic-expanded-meta-text">
                                <span>
                                  <code className="dash-traffic-key-code">
                                    {copy.accountCard.accountKeyPrefix(
                                      acct.accountKey,
                                    )}
                                  </code>
                                </span>
                                <span>
                                  {acct.cycleResetAt !== null && acct.cycleDays > 0
                                    ? copy.accountCard.cycleReset(
                                        formatDateTime(
                                          acct.cycleResetAt,
                                          dateLocale,
                                        ),
                                        acct.cycleDays,
                                      )
                                    : copy.accountCard.noCycleReset}
                                </span>
                                <span>
                                  {acct.effectiveEndsAt !== null
                                    ? `${copy.accountCard.effectiveExpiry(formatDateTime(acct.effectiveEndsAt, dateLocale))} (${copy.expirySources[acct.expirySource] ?? acct.expirySource})`
                                    : copy.accountCard.noExpiry}
                                </span>
                              </div>
                              <div className="dash-traffic-card-badges">
                                {acct.linkedDeliveryStatus === "open" && (
                                  <span className="dash-tag is-handled">
                                    {copy.accountCard.deliveryOpenBadge}
                                  </span>
                                )}
                                {acct.pendingRemoteQuotaSync && (
                                  <span className="dash-tag is-warn">
                                    {copy.accountCard.pendingSyncBadge}
                                  </span>
                                )}
                                {acct.isLiveProtected && (
                                  <span className="dash-tag">
                                    {copy.accountCard.liveProtectedBadge}
                                  </span>
                                )}
                                <span
                                  className={`dash-tag ${
                                    acct.autoEnforce ? "is-accent" : ""
                                  }`}
                                >
                                  {acct.autoEnforce
                                    ? copy.accountCard.autoEnforceOnBadge
                                    : copy.accountCard.autoEnforceOffBadge}
                                </span>
                              </div>
                            </div>

                            {acct.note !== null && acct.note.trim() !== "" && (
                              <p className="dash-traffic-card-note">
                                <strong>{copy.accountCard.notePrefix}</strong>
                                {acct.note}
                              </p>
                            )}

                            {acct.status === "pending_offair_disable" && (
                              <p className="dash-traffic-offair-note" role="status">
                                {acct.pendingDisableReason === "expired"
                                  ? copy.accountCard.pendingReasonExpired
                                  : copy.accountCard.pendingReasonQuota}
                              </p>
                            )}

                            <div className="dash-traffic-legs is-compact">
                              <div className="dash-traffic-legs-head">
                                <small>
                                  {copy.accountCard.legsHeading(
                                    acct.bindings.length,
                                  )}
                                </small>
                                <button
                                  type="button"
                                  className="dash-traffic-mini-btn"
                                  disabled={isBusy}
                                  onClick={() =>
                                    isAddingLeg
                                      ? setAddingLegAcctId(null)
                                      : openAddLegDrawer(acct)
                                  }
                                >
                                  {isAddingLeg
                                    ? copy.accountCard.closeAddLeg
                                    : copy.accountCard.addLegToggle}
                                </button>
                              </div>

                              {acct.bindings.length === 0 ? (
                                <p className="dash-usvc-meta">
                                  {copy.accountCard.noLegsYet}
                                </p>
                              ) : (
                                <ul>
                                  {acct.bindings.map((leg) => {
                                    const fetchedLinks = legLinksByBinding[leg.id];
                                    const isEditingLegComment =
                                      editingCommentBindingId === leg.id;
                                    const isConfirmingLegRemove =
                                      confirmRemoveBindingId === leg.id;
                                    const isSwitchingExit =
                                      switchingExitBindingId === leg.id;
                                    const isLegOptsOpen = Boolean(
                                      expandedLegOptsIds[leg.id],
                                    );
                                    const legNodeExits =
                                      (overview?.nodes ?? []).find(
                                        (n) => n.id === leg.nodeId,
                                      )?.exitGroups ??
                                      nodeOptionsCache[leg.nodeId]?.exitGroups ??
                                      [];

                                    const legNodeMeta = resolveNodeIdentityById(
                                      leg.nodeId,
                                      {
                                        region: leg.nodeRegion,
                                        domain: leg.nodeDomain,
                                        ip: leg.nodeIp,
                                        relayHost: leg.nodeRelayHost,
                                      },
                                    );
                                    const legIpWithPort = legNodeMeta.ip
                                      ? `${legNodeMeta.ip}:${leg.inboundPort}`
                                      : legNodeMeta.relayHost
                                        ? `${legNodeMeta.relayHost}:${leg.inboundPort}`
                                        : `:${leg.inboundPort}`;
                                    const matchedExitObj = leg.exitGroupKey
                                      ? residentialExits.find(
                                          (ex) =>
                                            ex.exitKey.toLowerCase() ===
                                            leg.exitGroupKey!.toLowerCase(),
                                        )
                                      : undefined;
                                    const legExitRegion =
                                      leg.exitRegion ??
                                      matchedExitObj?.region ??
                                      null;
                                    const legExitDomain =
                                      leg.exitDomain ??
                                      matchedExitObj?.exitDomain ??
                                      null;
                                    const legExitIp =
                                      leg.exitIp ??
                                      matchedExitObj?.exitIp ??
                                      leg.exitGroupKey ??
                                      null;
                                    const hasExitHopBadge =
                                      (leg.routeStatus === "routed" &&
                                        Boolean(
                                          leg.exitLabel ?? leg.exitGroupKey,
                                        )) ||
                                      leg.routeStatus === "pending_idle_apply" ||
                                      leg.routeStatus === "blackhole_blocked" ||
                                      leg.routeStatus ===
                                        "direct_datacenter_leak" ||
                                      leg.inboundPort !== 443;
                                    const hasActiveSpeed =
                                      leg.currentUpKbps > 0 ||
                                      leg.currentDownKbps > 0;

                                    return (
                                      <li
                                        key={leg.id}
                                        className={
                                          leg.remoteEnabled
                                            ? "is-leg-on"
                                            : "is-leg-off"
                                        }
                                      >
                                        <div className="dash-traffic-leg-row1">
                                          <div className="dash-traffic-leg-ident">
                                            <span
                                              className={`dash-traffic-dot ${
                                                leg.remoteEnabled
                                                  ? "is-on"
                                                  : "is-off"
                                              }`}
                                              title={
                                                leg.remoteEnabled
                                                  ? copy.accountCard.remoteOn
                                                  : copy.accountCard.remoteOff
                                              }
                                            />
                                            <strong
                                              className="dash-traffic-leg-node"
                                              title={
                                                leg.inboundRemark
                                                  ? `${leg.nodeLabel} · ${copy.accountCard.inboundRemarkTag(leg.inboundRemark)}`
                                                  : leg.nodeLabel
                                              }
                                            >
                                              {`${leg.nodeCode}:${leg.inboundPort}`}
                                            </strong>
                                            <code className="dash-traffic-leg-email">
                                              {leg.clientEmail}
                                            </code>
                                            <span className="dash-traffic-leg-chip">
                                              {copy.roles[leg.role] ?? leg.role}
                                            </span>
                                            <span
                                              className={`dash-traffic-leg-chip ${
                                                leg.excludeFromSub
                                                  ? "is-muted"
                                                  : "is-sub"
                                              }`}
                                            >
                                              {leg.excludeFromSub
                                                ? copy.accountCard
                                                    .subExcludedWgTag
                                                : copy.accountCard.subIncludedTag}
                                            </span>
                                            {leg.subId.trim() !== "" && (
                                              <button
                                                type="button"
                                                className={`dash-traffic-subid-chip ${
                                                  copiedSubIdBindingId ===
                                                  leg.id
                                                    ? "is-copied"
                                                    : ""
                                                }`}
                                                title={copy.accountCard.subIdCopyHint(
                                                  leg.subId.trim(),
                                                )}
                                                onClick={() => {
                                                  void navigator.clipboard
                                                    ?.writeText(
                                                      leg.subId.trim(),
                                                    )
                                                    .then(() =>
                                                      setCopiedSubIdBindingId(
                                                        leg.id,
                                                      ),
                                                    )
                                                    .catch(() => undefined);
                                                }}
                                              >
                                                {copiedSubIdBindingId === leg.id
                                                  ? copy.accountCard.subIdCopiedTag(
                                                      leg.subId.trim(),
                                                    )
                                                  : copy.accountCard.subIdTag(
                                                      leg.subId.trim(),
                                                    )}
                                              </button>
                                            )}
                                            {leg.clientComment !== "" &&
                                              leg.clientComment.trim() !==
                                                acct.displayName.trim() && (
                                                <span
                                                  className="dash-traffic-leg-remark"
                                                  title={copy.accountCard.clientCommentTag(
                                                    leg.clientComment,
                                                  )}
                                                >
                                                  {copy.accountCard.clientCommentTag(
                                                    leg.clientComment,
                                                  )}
                                                </span>
                                              )}
                                          </div>

                                          <div className="dash-traffic-leg-right">
                                            <span
                                              className={`dash-traffic-speed ${
                                                hasActiveSpeed ? "is-live" : ""
                                              }`}
                                              title={`${copy.accountCard.legUsageSummary(
                                                formatBytesGiB(
                                                  leg.legUsed2xBytes,
                                                ),
                                                formatBytesGiB(leg.lastRawUp),
                                                formatBytesGiB(leg.lastRawDown),
                                              )} · ↑ ${leg.currentUpKbps} / ↓ ${leg.currentDownKbps} kbps`}
                                            >
                                              {`2X ${formatBytesGiB(leg.legUsed2xBytes)}`}
                                              {hasActiveSpeed
                                                ? ` · ↑${leg.currentUpKbps} / ↓${leg.currentDownKbps} kbps`
                                                : ""}
                                            </span>
                                            <span className="dash-traffic-leg-actions">
                                              {leg.inboundPort === 443 &&
                                                legNodeExits.length > 0 && (
                                                  <button
                                                    type="button"
                                                    className="dash-traffic-mini-btn"
                                                    disabled={isBusy}
                                                    onClick={() => {
                                                      if (isSwitchingExit) {
                                                        setSwitchingExitBindingId(
                                                          null,
                                                        );
                                                      } else {
                                                        setSwitchingExitBindingId(
                                                          leg.id,
                                                        );
                                                        setSwitchExitTargetKey(
                                                          leg.exitGroupKey ??
                                                            leg.desiredExitGroupKey ??
                                                            legNodeExits[0]!
                                                              .exitKey,
                                                        );
                                                      }
                                                    }}
                                                  >
                                                    {copy.accountCard.switchExitBtn}
                                                  </button>
                                                )}
                                              {leg.inboundPort !== 443 &&
                                                poolProxyExits.length > 0 && (
                                                  <button
                                                    type="button"
                                                    className="dash-traffic-mini-btn"
                                                    disabled={isBusy}
                                                    onClick={() => {
                                                      if (
                                                        switchingPortExitBindingId ===
                                                        leg.id
                                                      ) {
                                                        setSwitchingPortExitBindingId(
                                                          null,
                                                        );
                                                      } else {
                                                        const eligible =
                                                          poolProxyExits.filter(
                                                            (ex) =>
                                                              ex.isAssignable ||
                                                              ex.activePrimaryAccounts.some(
                                                                (a) =>
                                                                  a.accountId ===
                                                                  acct.id,
                                                              ),
                                                          );
                                                        const curMatch =
                                                          eligible.find(
                                                            (ex) =>
                                                              ex.exitKey.toLowerCase() ===
                                                              (
                                                                leg.exitGroupKey ??
                                                                ""
                                                              ).toLowerCase(),
                                                          );
                                                        setSwitchingPortExitBindingId(
                                                          leg.id,
                                                        );
                                                        setSwitchPortTargetExitId(
                                                          curMatch?.id ??
                                                            eligible[0]?.id ??
                                                            poolProxyExits[0]!
                                                              .id,
                                                        );
                                                      }
                                                    }}
                                                  >
                                                    {
                                                      copy.accountCard
                                                        .switchPortExitBtn
                                                    }
                                                  </button>
                                                )}
                                              <button
                                                type="button"
                                                className="dash-traffic-mini-btn"
                                                disabled={isBusy}
                                                onClick={() =>
                                                  void handleFetchLegLinks(
                                                    acct.id,
                                                    leg.id,
                                                  )
                                                }
                                              >
                                                {copiedBindingId === leg.id
                                                  ? copy.accountCard.copied
                                                  : copy.accountCard.copyLegLink}
                                              </button>
                                              <button
                                                type="button"
                                                className={`dash-traffic-mini-btn ${
                                                  isLegOptsOpen ? "is-active" : ""
                                                }`}
                                                onClick={() =>
                                                  setExpandedLegOptsIds((prev) => ({
                                                    ...prev,
                                                    [leg.id]: !isLegOptsOpen,
                                                  }))
                                                }
                                              >
                                                {isLegOptsOpen
                                                  ? copy.accountCard.legHideMoreBtn
                                                  : copy.accountCard.legMoreBtn}
                                              </button>
                                            </span>
                                          </div>
                                        </div>

                                        <div
                                          className={`dash-traffic-leg-topo ${
                                            hasExitHopBadge ? "" : "is-single"
                                          }`}
                                        >
                                          <div className="dash-traffic-hop-inline is-relay">
                                            <span className="dash-traffic-hop-eyebrow is-relay">
                                              {copy.accountCard.hopRelayEyebrow}
                                            </span>
                                            <span>
                                              <b>
                                                {`${copy.accountCard.kvRegionLabel}:`}
                                              </b>{" "}
                                              {legNodeMeta.region ??
                                                copy.accountCard.kvRegionUnset}
                                            </span>
                                            <span>
                                              <b>
                                                {`${copy.accountCard.kvDomainLabel}:`}
                                              </b>{" "}
                                              <code>
                                                {legNodeMeta.domain ??
                                                  copy.accountCard
                                                    .kvDomainDirectIp}
                                              </code>
                                            </span>
                                            <span>
                                              <b>
                                                {`${copy.accountCard.kvIpLabel}:`}
                                              </b>{" "}
                                              <code>{legIpWithPort}</code>
                                            </span>
                                          </div>

                                          {hasExitHopBadge && (
                                            <span
                                              className="dash-traffic-hop-arrow-inline"
                                              aria-hidden="true"
                                            >
                                              ➔
                                            </span>
                                          )}

                                          {(leg.routeStatus === "routed" ||
                                            leg.routeStatus ===
                                              "pending_idle_apply") &&
                                            (leg.exitLabel ??
                                              leg.exitGroupKey) && (() => {
                                              const legPoolEx =
                                                poolExitIndex.resolveExit({
                                                  nodeId: leg.nodeId,
                                                  outboundTag: leg.outboundTag,
                                                  exitKey: leg.exitGroupKey,
                                                  ip: legExitIp,
                                                });
                                              const legUsageBadge =
                                                poolExitIndex.formatUsageBadge(
                                                  legPoolEx,
                                                );
                                              const legRichRegion =
                                                poolExitIndex.formatGeo(
                                                  legPoolEx,
                                                ) ?? legExitRegion;
                                              const legAsnCarrier =
                                                legPoolEx?.asnOrg ??
                                                legPoolEx?.isp ??
                                                null;
                                              return (
                                                <div className="dash-traffic-hop-inline is-exit">
                                                  <span className="dash-traffic-hop-eyebrow is-exit">
                                                    {
                                                      copy.accountCard
                                                        .hopExitEyebrow
                                                    }
                                                  </span>
                                                  {legUsageBadge && (
                                                    <span
                                                      className={`dash-respool-pill ${legUsageBadge.tone}`}
                                                    >
                                                      {legUsageBadge.label}
                                                    </span>
                                                  )}
                                                  <strong>
                                                    {leg.exitNote ??
                                                      leg.exitLabel ??
                                                      leg.exitGroupKey ??
                                                      ""}
                                                  </strong>
                                                  <span>
                                                    <b>
                                                      {`${copy.accountCard.kvRegionLabel}:`}
                                                    </b>{" "}
                                                    {legRichRegion ??
                                                      copy.accountCard
                                                        .kvRegionUnset}
                                                  </span>
                                                  <span>
                                                    <b>
                                                      {`${copy.accountCard.kvDomainLabel}:`}
                                                    </b>{" "}
                                                    <code>
                                                      {legExitDomain ??
                                                        copy.accountCard
                                                          .kvDomainDirectIp}
                                                    </code>
                                                  </span>
                                                  <span>
                                                    <b>
                                                      {`${copy.accountCard.kvIpLabel}:`}
                                                    </b>{" "}
                                                    <code>
                                                      {legPoolEx?.egressIp ??
                                                        legExitIp ??
                                                        "—"}
                                                    </code>
                                                  </span>
                                                  {(legPoolEx?.asnNumber ||
                                                    legAsnCarrier) && (
                                                    <span>
                                                      <b>
                                                        {`${copy.accountCard.kvAsnLabel}:`}
                                                      </b>{" "}
                                                      {legPoolEx?.asnNumber && (
                                                        <code
                                                          style={{
                                                            marginRight: 4,
                                                          }}
                                                        >
                                                          {legPoolEx.asnNumber}
                                                        </code>
                                                      )}
                                                      {legAsnCarrier ?? ""}
                                                    </span>
                                                  )}
                                                  {leg.routeStatus ===
                                                    "pending_idle_apply" && (
                                                    <span className="dash-traffic-pending-inline">
                                                      {copy.accountCard.routePendingSwitchBanner(
                                                        [
                                                          leg.desiredExitRegion,
                                                          leg.desiredExitLabel ??
                                                            leg.desiredExitGroupKey,
                                                          leg.desiredExitDomain,
                                                        ]
                                                          .filter(
                                                            (
                                                              x,
                                                            ): x is string =>
                                                              Boolean(
                                                                x &&
                                                                  x.trim() !==
                                                                    "",
                                                              ),
                                                          )
                                                          .join(" · ") || "—",
                                                      )}
                                                    </span>
                                                  )}
                                                </div>
                                              );
                                            })()}

                                          {leg.routeStatus ===
                                            "pending_idle_apply" &&
                                            !(
                                              leg.exitLabel ?? leg.exitGroupKey
                                            ) && (
                                              <div className="dash-traffic-hop-inline is-pending">
                                                <strong>
                                                  {copy.accountCard.routePendingIdleBadge(
                                                    [
                                                      leg.desiredExitRegion,
                                                      leg.desiredExitLabel ??
                                                        leg.desiredExitGroupKey,
                                                      leg.desiredExitDomain,
                                                    ]
                                                      .filter(
                                                        (x): x is string =>
                                                          Boolean(
                                                            x &&
                                                              x.trim() !== "",
                                                          ),
                                                      )
                                                      .join(" · ") || "—",
                                                  )}
                                                </strong>
                                              </div>
                                            )}

                                          {leg.routeStatus ===
                                            "blackhole_blocked" && (
                                            <div className="dash-traffic-hop-inline is-danger">
                                              <strong>
                                                {
                                                  copy.accountCard
                                                    .routeBlackholeBadge
                                                }
                                              </strong>
                                            </div>
                                          )}

                                          {isUnexpectedDirectLeak(leg) && (
                                            <div className="dash-traffic-hop-inline is-danger">
                                              <strong>
                                                {
                                                  copy.accountCard
                                                    .routeDirectLeakBadge
                                                }
                                              </strong>
                                            </div>
                                          )}

                                          {leg.inboundPort !== 443 &&
                                            leg.routeStatus !== "routed" &&
                                            leg.routeStatus !==
                                              "pending_idle_apply" &&
                                            leg.routeStatus !==
                                              "blackhole_blocked" &&
                                            !isUnexpectedDirectLeak(leg) && (
                                              <div className="dash-traffic-hop-inline is-neutral">
                                                <span>
                                                  {copy.accountCard.legDirectNon443Tag(
                                                    leg.inboundPort,
                                                  )}
                                                </span>
                                              </div>
                                            )}
                                        </div>

                                        {isLegOptsOpen && (
                                          <div className="dash-traffic-leg-optbar">
                                            <select
                                              className="dash-traffic-role-select"
                                              value={leg.role}
                                              disabled={isBusy}
                                              aria-label={
                                                copy.provision.roleLabel
                                              }
                                              onChange={(e) =>
                                                void handlePatchLeg(
                                                  acct.id,
                                                  leg.id,
                                                  {
                                                    role: e.target
                                                      .value as TrafficBindingRole,
                                                  },
                                                )
                                              }
                                            >
                                              {Object.entries(copy.roles).map(
                                                ([rCode, rLabel]) => (
                                                  <option
                                                    key={rCode}
                                                    value={rCode}
                                                  >
                                                    {rLabel}
                                                  </option>
                                                ),
                                              )}
                                            </select>
                                            <button
                                              type="button"
                                              className={`dash-traffic-sub-toggle ${
                                                leg.excludeFromSub
                                                  ? "is-excluded"
                                                  : "is-included"
                                              }`}
                                              disabled={isBusy}
                                              onClick={() =>
                                                void handlePatchLeg(
                                                  acct.id,
                                                  leg.id,
                                                  {
                                                    excludeFromSub:
                                                      !leg.excludeFromSub,
                                                  },
                                                )
                                              }
                                            >
                                              {leg.excludeFromSub
                                                ? copy.accountCard
                                                    .subExcludedWgTag
                                                : copy.accountCard
                                                    .subIncludedTag}
                                            </button>
                                            <button
                                              type="button"
                                              className="dash-traffic-mini-btn"
                                              onClick={() =>
                                                void handleOpenNodePanel(
                                                  leg.nodeId,
                                                )
                                              }
                                            >
                                              {copy.accountCard.open3xuiShortBtn}
                                            </button>
                                            <button
                                              type="button"
                                              className="dash-traffic-mini-btn"
                                              disabled={isBusy}
                                              onClick={() => {
                                                if (isEditingLegComment) {
                                                  setEditingCommentBindingId(
                                                    null,
                                                  );
                                                } else {
                                                  setEditingCommentBindingId(
                                                    leg.id,
                                                  );
                                                  setLegCommentDraft(
                                                    leg.clientComment,
                                                  );
                                                }
                                              }}
                                            >
                                              {copy.accountCard.editLegComment}
                                            </button>
                                            <button
                                              type="button"
                                              className="dash-traffic-mini-btn"
                                              disabled={isBusy}
                                              onClick={() =>
                                                void handlePatchLeg(
                                                  acct.id,
                                                  leg.id,
                                                  {
                                                    enabled: !leg.remoteEnabled,
                                                  },
                                                )
                                              }
                                            >
                                              {leg.remoteEnabled
                                                ? copy.accountCard.disableLegBtn
                                                : copy.accountCard.enableLegBtn}
                                            </button>
                                            <button
                                              type="button"
                                              className="dash-traffic-mini-btn is-danger"
                                              disabled={isBusy}
                                              onClick={() => {
                                                if (isConfirmingLegRemove) {
                                                  setConfirmRemoveBindingId(
                                                    null,
                                                  );
                                                } else {
                                                  setConfirmRemoveBindingId(
                                                    leg.id,
                                                  );
                                                  setRemoveLegAlsoRemote(false);
                                                }
                                              }}
                                            >
                                              {copy.accountCard.removeLegBtn}
                                            </button>
                                          </div>
                                        )}

                                    {leg.emailMismatchAlert !== null && (
                                      <div
                                        className="dash-traffic-danger-box dash-traffic-leg-alert"
                                        role="alert"
                                      >
                                        <p>
                                          {copy.accountCard.emailMismatchWarning(
                                            leg.emailMismatchAlert,
                                          )}
                                        </p>
                                        <button
                                          type="button"
                                          className="dash-traffic-mini-btn"
                                          disabled={isBusy}
                                          onClick={() =>
                                            void handlePatchLeg(acct.id, leg.id, {
                                              clearEmailAlert: true,
                                            })
                                          }
                                        >
                                          {copy.accountCard.clearEmailAlertBtn}
                                        </button>
                                      </div>
                                    )}

                                    {fetchedLinks !== undefined && (
                                      <div className="dash-traffic-leg-drawer">
                                        <div className="dash-traffic-legs-head">
                                          <p>{copy.accountCard.legLinkTitle}</p>
                                          <div className="dash-traffic-leg-actions">
                                            {fetchedLinks[0] !== undefined && (
                                              <button
                                                type="button"
                                                className="dash-traffic-mini-btn"
                                                onClick={() =>
                                                  setQrView({
                                                    title:
                                                      copy.accountCard.qrModalTitleLeg,
                                                    label: `${leg.nodeCode}:${leg.inboundPort} · ${leg.clientEmail}`,
                                                    value: fetchedLinks[0]!,
                                                  })
                                                }
                                              >
                                                {copy.accountCard.qrCodeBtn}
                                              </button>
                                            )}
                                            <button
                                              type="button"
                                              className="dash-traffic-mini-btn"
                                              onClick={() =>
                                                setLegLinksByBinding((prev) => {
                                                  const next = { ...prev };
                                                  delete next[leg.id];
                                                  return next;
                                                })
                                              }
                                            >
                                              {copy.accountCard.collapseDrawerBtn}
                                            </button>
                                          </div>
                                        </div>
                                        {fetchedLinks.length === 0 ? (
                                          <p>{copy.accountCard.legLinkEmpty}</p>
                                        ) : (
                                          fetchedLinks.map((lnk) => (
                                            <code key={lnk}>{lnk}</code>
                                          ))
                                        )}
                                      </div>
                                    )}

                                    {isSwitchingExit && legNodeExits.length > 0 && (
                                      <div className="dash-traffic-leg-drawer">
                                        <div className="dash-traffic-inline-row">
                                          <select
                                            className="dash-traffic-exit-select"
                                            value={switchExitTargetKey}
                                            onChange={(e) =>
                                              setSwitchExitTargetKey(e.target.value)
                                            }
                                          >
                                            {legNodeExits.map((ex) => (
                                              <option
                                                key={ex.exitKey}
                                                value={ex.exitKey}
                                              >
                                                {ex.primaryAccountCount === 0
                                                  ? copy.provision.targetExitIdleOption(
                                                      formatExitPickerLabel(ex),
                                                    )
                                                  : copy.provision.targetExitUsedOption(
                                                      formatExitPickerLabel(ex),
                                                      ex.primaryAccountCount,
                                                      ex.primaryAccountNames.join(
                                                        listSep,
                                                      ),
                                                      ex.backupAccountCount,
                                                    )}
                                              </option>
                                            ))}
                                          </select>
                                          <button
                                            type="button"
                                            className="dash-traffic-mini-btn"
                                            disabled={isBusy || switchExitTargetKey === ""}
                                            onClick={() =>
                                              void handlePatchLeg(acct.id, leg.id, {
                                                targetExitKey: switchExitTargetKey,
                                              })
                                            }
                                          >
                                            {copy.accountCard.switchExitApplyBtn}
                                          </button>
                                          <button
                                            type="button"
                                            className="dash-traffic-mini-btn"
                                            onClick={() =>
                                              setSwitchingExitBindingId(null)
                                            }
                                          >
                                            {copy.accountCard.cancelAction}
                                          </button>
                                        </div>
                                      </div>
                                    )}

                                    {switchingPortExitBindingId === leg.id &&
                                      poolProxyExits.length > 0 && (
                                        <div className="dash-traffic-leg-drawer">
                                          <div className="dash-traffic-inline-row">
                                            <select
                                              className="dash-traffic-exit-select"
                                              value={switchPortTargetExitId}
                                              onChange={(e) =>
                                                setSwitchPortTargetExitId(
                                                  Number(e.target.value),
                                                )
                                              }
                                            >
                                              {poolProxyExits.map((ex) => {
                                                const allowed =
                                                  ex.isAssignable ||
                                                  ex.activePrimaryAccounts.some(
                                                    (a) =>
                                                      a.accountId === acct.id,
                                                  );
                                                const usageHint =
                                                  ex.ipUsageType === "residential_isp"
                                                    ? ` · ${copy.residentialPool.usageResidentialIsp}`
                                                    : ex.ipUsageType === "mobile_isp"
                                                      ? ` · ${copy.residentialPool.usageMobileIsp}`
                                                      : ex.ipUsageType === "hosting_dc"
                                                        ? ` · ${copy.residentialPool.usageHostingDc}`
                                                        : "";
                                                const asnHint = ex.asnNumber
                                                  ? ` · ${ex.asnNumber}`
                                                  : "";
                                                return (
                                                  <option
                                                    key={ex.id}
                                                    value={ex.id}
                                                    disabled={!allowed}
                                                  >
                                                    {`${ex.region ? `[${ex.region}] ` : ""}${ex.label} (${ex.egressIp ?? ex.connectHost}:${ex.connectPort})${asnHint}${usageHint}${
                                                      !allowed &&
                                                      ex.unassignableReason
                                                        ? ` — ${ex.unassignableReason}`
                                                        : ""
                                                    }`}
                                                  </option>
                                                );
                                              })}
                                            </select>
                                            <button
                                              type="button"
                                              className="dash-traffic-mini-btn"
                                              disabled={
                                                isBusy ||
                                                switchPortTargetExitId <= 0
                                              }
                                              onClick={() =>
                                                void handleSwitchNon443PortExit(
                                                  acct.id,
                                                  leg.id,
                                                  switchPortTargetExitId,
                                                )
                                              }
                                            >
                                              {
                                                copy.accountCard
                                                  .switchExitApplyBtn
                                              }
                                            </button>
                                            <button
                                              type="button"
                                              className="dash-traffic-mini-btn"
                                              onClick={() =>
                                                setSwitchingPortExitBindingId(
                                                  null,
                                                )
                                              }
                                            >
                                              {copy.accountCard.cancelAction}
                                            </button>
                                          </div>
                                        </div>
                                      )}

                                    {isEditingLegComment && (
                                      <div className="dash-traffic-leg-drawer">
                                        <div className="dash-traffic-inline-row">
                                          <input
                                            type="text"
                                            value={legCommentDraft}
                                            maxLength={120}
                                            placeholder={
                                              copy.accountCard.legCommentPlaceholder
                                            }
                                            onChange={(e) =>
                                              setLegCommentDraft(e.target.value)
                                            }
                                          />
                                          <button
                                            type="button"
                                            className="dash-traffic-mini-btn"
                                            disabled={isBusy}
                                            onClick={() =>
                                              void handlePatchLeg(
                                                acct.id,
                                                leg.id,
                                                { comment: legCommentDraft },
                                                true,
                                              )
                                            }
                                          >
                                            {copy.accountCard.saveLegComment}
                                          </button>
                                          <button
                                            type="button"
                                            className="dash-traffic-mini-btn"
                                            onClick={() =>
                                              setEditingCommentBindingId(null)
                                            }
                                          >
                                            {copy.accountCard.cancelAction}
                                          </button>
                                        </div>
                                      </div>
                                    )}

                                    {isConfirmingLegRemove && (
                                      <div className="dash-traffic-leg-drawer">
                                        <p>{copy.accountCard.removeLegPrompt}</p>
                                        <div className="dash-traffic-check-list">
                                          <label className="dash-traffic-check-row">
                                            <input
                                              type="checkbox"
                                              checked={removeLegAlsoRemote}
                                              onChange={(e) =>
                                                setRemoveLegAlsoRemote(
                                                  e.target.checked,
                                                )
                                              }
                                            />
                                            <span>
                                              {copy.accountCard.removeLegAlsoRemote}
                                            </span>
                                          </label>
                                        </div>
                                        <div className="dash-usvc-foot">
                                          <button
                                            type="button"
                                            className="dash-traffic-danger-btn"
                                            disabled={isBusy}
                                            onClick={() =>
                                              void handleConfirmRemoveLeg(
                                                acct.id,
                                                leg.id,
                                              )
                                            }
                                          >
                                            {copy.accountCard.confirmRemoveLeg}
                                          </button>
                                          <button
                                            type="button"
                                            className="dash-traffic-mini-btn"
                                            onClick={() =>
                                              setConfirmRemoveBindingId(null)
                                            }
                                          >
                                            {copy.accountCard.cancelAction}
                                          </button>
                                        </div>
                                      </div>
                                    )}
                                  </li>
                                );
                              })}
                            </ul>
                          )}

                          {isAddingLeg && (
                            <form
                              className="dash-usvc-open"
                              onSubmit={(e) => void handleAddLegSubmit(e, acct.id)}
                            >
                              <div className="dash-traffic-grid-12">
                                <label className="dash-traffic-field dash-traffic-span-5">
                                  <span className="dash-traffic-field-label">
                                    {copy.provision.legModeLabel}
                                  </span>
                                  <select
                                    value={addLegMode}
                                    onChange={(e) =>
                                      setAddLegMode(
                                        e.target.value as
                                          | "create_remote"
                                          | "bind_existing",
                                      )
                                    }
                                  >
                                    <option value="create_remote">
                                      {copy.provision.modeCreateRemote}
                                    </option>
                                    <option value="bind_existing">
                                      {copy.provision.modeBindExisting}
                                    </option>
                                  </select>
                                </label>
                                <label className="dash-traffic-field dash-traffic-span-5">
                                  <span className="dash-traffic-field-label">
                                    {copy.provision.selectNode}
                                  </span>
                                  <select
                                    value={addLegNodeId}
                                    onChange={(e) => {
                                      const id =
                                        Number.parseInt(e.target.value, 10) || 0;
                                      setAddLegNodeId(id);
                                      setAddLegConfirm443(false);
                                      void ensureNodeProvisioningOptions(
                                        id,
                                        (loaded) => {
                                          setAddLegInboundId(
                                            loaded.inbounds[0]?.id ?? 0,
                                          );
                                          setAddLegExistingEmail(
                                            loaded.unboundClients[0]
                                              ?.clientEmail ?? "",
                                          );
                                          setAddLegTargetExitKey(
                                            pickDefaultExitKey(
                                              loaded.exitGroups,
                                              addLegRole === "backup"
                                                ? null
                                                : acctTopo.firstPrimaryExitKey,
                                              addLegRole === "backup"
                                                ? acctTopo.firstPrimaryExitKey
                                                : null,
                                            ),
                                          );
                                        },
                                      );
                                    }}
                                  >
                                    {(overview?.nodes ?? []).map((n) => (
                                      <option key={n.id} value={n.id}>
                                        {formatRelayDisplay({
                                          nodeCode: n.code,
                                          nodeLabel: n.label,
                                          region: n.region ?? null,
                                          domain: n.relayDomain ?? null,
                                          ip: n.relayIp ?? null,
                                          relayHost:
                                            n.relayHost ?? n.publicHost ?? null,
                                        })}
                                      </option>
                                    ))}
                                  </select>
                                </label>
                                <label className="dash-traffic-field dash-traffic-span-2">
                                  <span className="dash-traffic-field-label">
                                    {copy.provision.roleLabel}
                                  </span>
                                  <select
                                    value={addLegRole}
                                    onChange={(e) => {
                                      const nextRole =
                                        e.target.value as TrafficBindingRole;
                                      setAddLegRole(nextRole);
                                      setAddLegTerminalProfile(
                                        defaultTerminalProfileForRole(nextRole),
                                      );
                                      if (!addLegEmailManual) {
                                        setAddLegEmail(
                                          suggestClientEmail(
                                            nextRole,
                                            acct.accountKey,
                                            acct.bindings.length + 1,
                                          ),
                                        );
                                      }
                                    }}
                                  >
                                    {Object.entries(copy.roles).map(
                                      ([rCode, rLabel]) => (
                                        <option key={rCode} value={rCode}>
                                          {rLabel}
                                        </option>
                                      ),
                                    )}
                                  </select>
                                </label>

                                {addLegNodeOpts?.loading ? (
                                  <p className="dash-usvc-meta dash-traffic-span-12">
                                    {copy.provision.loadingNodeOptions}
                                  </p>
                                ) : addLegMode === "create_remote" ? (
                                  <>
                                    <label className="dash-traffic-field dash-traffic-span-6">
                                      <span className="dash-traffic-field-label">
                                        {copy.provision.selectInbound}
                                      </span>
                                      <select
                                        value={addLegInboundId}
                                        onChange={(e) => {
                                          setAddLegInboundId(
                                            Number.parseInt(e.target.value, 10) ||
                                              0,
                                          );
                                          setAddLegConfirm443(false);
                                        }}
                                      >
                                        {(addLegNodeOpts?.inbounds ?? [])
                                          .length === 0 && (
                                          <option value={0}>
                                            {copy.provision.noInbounds}
                                          </option>
                                        )}
                                        {(addLegNodeOpts?.inbounds ?? []).map(
                                          (inb) => (
                                            <option key={inb.id} value={inb.id}>
                                              {`:${inb.port} · ${inb.protocol}${inb.defaultFlow ? ` (${inb.defaultFlow})` : ""}${inb.remark ? ` · ${inb.remark}` : ""}`}
                                            </option>
                                          ),
                                        )}
                                      </select>
                                    </label>
                                    <label className="dash-traffic-field dash-traffic-span-6">
                                      <span className="dash-traffic-field-label">
                                        {copy.provision.terminalProfileLabel}
                                      </span>
                                      <select
                                        value={addLegTerminalProfile}
                                        onChange={(e) =>
                                          setAddLegTerminalProfile(
                                            e.target.value as TrafficTerminalProfile,
                                          )
                                        }
                                      >
                                        {(
                                          [
                                            "wg_carrier",
                                            "wireguard_full",
                                            "socks_app",
                                          ] as const
                                        ).map((pKey) => (
                                          <option key={pKey} value={pKey}>
                                            {copy.provision.terminalProfiles[
                                              pKey
                                            ] ?? pKey}
                                          </option>
                                        ))}
                                      </select>
                                    </label>
                                    <label className="dash-traffic-field dash-traffic-span-6">
                                      <span className="dash-traffic-field-label">
                                        {copy.provision.newClientEmail}
                                      </span>
                                      <input
                                        type="text"
                                        value={addLegEmail}
                                        maxLength={80}
                                        placeholder={
                                          copy.provision.newClientEmailPlaceholder
                                        }
                                        required
                                        onChange={(e) => {
                                          setAddLegEmail(e.target.value);
                                          setAddLegEmailManual(true);
                                        }}
                                      />
                                    </label>
                                    <label className="dash-traffic-field dash-traffic-span-6">
                                      <span className="dash-traffic-field-label">
                                        {copy.provision.newClientComment}
                                      </span>
                                      <input
                                        type="text"
                                        value={addLegComment}
                                        maxLength={120}
                                        placeholder={
                                          copy.provision.newClientCommentPlaceholder
                                        }
                                        onChange={(e) =>
                                          setAddLegComment(e.target.value)
                                        }
                                      />
                                    </label>
                                    {selectedAddInbound?.requiresRoutingConfirm && (
                                      <label className="dash-traffic-field dash-traffic-span-12">
                                        <span className="dash-traffic-field-label">
                                          {copy.provision.selectTargetExit}
                                        </span>
                                        <select
                                          value={
                                            addLegTargetExitKey ||
                                            pickDefaultExitKey(
                                              addLegNodeOpts?.exitGroups ?? [],
                                              acctTopo.firstPrimaryExitKey,
                                            )
                                          }
                                          onChange={(e) => {
                                            setAddLegTargetExitKey(
                                              e.target.value,
                                            );
                                            setAddLegConfirm443(false);
                                          }}
                                        >
                                          {(
                                            addLegNodeOpts?.exitGroups ?? []
                                          ).map((ex) => (
                                            <option
                                              key={ex.exitKey}
                                              value={ex.exitKey}
                                            >
                                              {ex.primaryAccountCount === 0
                                                ? copy.provision.targetExitIdleOption(
                                                    formatExitPickerLabel(ex),
                                                  )
                                                : copy.provision.targetExitUsedOption(
                                                    formatExitPickerLabel(ex),
                                                    ex.primaryAccountCount,
                                                    ex.primaryAccountNames.join(
                                                      listSep,
                                                    ),
                                                    ex.backupAccountCount,
                                                  )}
                                            </option>
                                          ))}
                                          <option value="__manual__">
                                            {copy.provision.targetExitManualOption}
                                          </option>
                                        </select>
                                      </label>
                                    )}
                                  </>
                                ) : (
                                  <label className="dash-traffic-field dash-traffic-span-12">
                                    <span className="dash-traffic-field-label">
                                      {copy.provision.selectExistingClient}
                                    </span>
                                    <select
                                      value={addLegExistingEmail}
                                      onChange={(e) =>
                                        setAddLegExistingEmail(e.target.value)
                                      }
                                    >
                                      {(
                                        addLegNodeOpts?.unboundClients ?? []
                                      ).length === 0 && (
                                        <option value="">
                                          {copy.provision.noUnboundClients}
                                        </option>
                                      )}
                                      {(
                                        addLegNodeOpts?.unboundClients ?? []
                                      ).map((c) => (
                                        <option
                                          key={`${c.inboundId}:${c.clientEmail}`}
                                          value={c.clientEmail}
                                        >
                                          {`:${c.inboundPort} · ${c.clientEmail}${c.comment ? ` (${c.comment})` : c.inboundRemark ? ` [${c.inboundRemark}]` : ""}${c.exitLabel ? ` ➔ ${c.exitLabel}` : ""} · 2X ${formatBytesGiB(c.currentUsed2xBytes)}`}
                                        </option>
                                      ))}
                                    </select>
                                  </label>
                                )}
                              </div>

                              {addLegMode === "create_remote" &&
                                !addLegNodeOpts?.loading && (
                                  <p
                                    className="dash-order-notice dash-traffic-form-notice"
                                    role="status"
                                  >
                                    {addLegTerminalProfile === "socks_app"
                                      ? copy.provision.appRoleEmptyFlowHint
                                      : addLegTerminalProfile === "wireguard_full"
                                        ? copy.provision.terminalHintWireguardFull
                                        : copy.provision.terminalHintWgCarrier}
                                  </p>
                                )}

                              {addLegMode === "create_remote" &&
                                !addLegNodeOpts?.loading &&
                                selectedAddInbound?.requiresRoutingConfirm &&
                                (() => {
                                  const effectiveExitKey =
                                    addLegTargetExitKey ||
                                    pickDefaultExitKey(
                                      addLegNodeOpts?.exitGroups ?? [],
                                      acctTopo.firstPrimaryExitKey,
                                    );
                                  const selectedExitObj = (
                                    addLegNodeOpts?.exitGroups ?? []
                                  ).find(
                                    (g) =>
                                      g.exitKey.toLowerCase() ===
                                      effectiveExitKey.toLowerCase(),
                                  );
                                  if (
                                    effectiveExitKey !== "__manual__" &&
                                    selectedExitObj !== undefined
                                  ) {
                                    return addLegNodeOpts?.hasActiveStream ? (
                                      <div
                                        className="dash-traffic-guard-box"
                                        role="status"
                                      >
                                        {copy.provision.port443AutoStreamingDeferNotice(
                                          selectedExitObj.displayLabel,
                                          addLegNodeOpts.activeStreamSummary ??
                                            "Live",
                                        )}
                                      </div>
                                    ) : (
                                      <div
                                        className="dash-traffic-safe-box"
                                        role="status"
                                      >
                                        {copy.provision.port443AutoIdleNotice(
                                          selectedExitObj.displayLabel,
                                          copy.roles[addLegRole] ?? addLegRole,
                                        )}
                                      </div>
                                    );
                                  }
                                  return (
                                    <div
                                      className="dash-traffic-danger-box"
                                      role="alert"
                                    >
                                      <strong>
                                        {copy.provision.port443WarningTitle}
                                      </strong>
                                      <p>
                                        {copy.provision.port443WarningBody(
                                          addLegEmail.trim(),
                                        )}
                                      </p>
                                      <label className="dash-traffic-check-row">
                                        <input
                                          type="checkbox"
                                          checked={addLegConfirm443}
                                          onChange={(e) =>
                                            setAddLegConfirm443(e.target.checked)
                                          }
                                        />
                                        <span>
                                          {copy.provision.port443ConfirmCheck}
                                        </span>
                                      </label>
                                    </div>
                                  );
                                })()}

                              {addLegMode === "bind_existing" && (
                                <div className="dash-traffic-check-list is-spaced">
                                  <label className="dash-traffic-check-row">
                                    <input
                                      type="checkbox"
                                      checked={addLegCarryUsage}
                                      onChange={(e) =>
                                        setAddLegCarryUsage(e.target.checked)
                                      }
                                    />
                                    <span>{copy.provision.carryUsageLabel}</span>
                                  </label>
                                </div>
                              )}

                              <div className="dash-usvc-foot">
                                <button
                                  type="submit"
                                  className="dash-primary-link"
                                  disabled={
                                    isBusy ||
                                    (addLegMode === "create_remote" &&
                                      Boolean(
                                        selectedAddInbound?.requiresRoutingConfirm,
                                      ) &&
                                      (addLegTargetExitKey ||
                                        pickDefaultExitKey(
                                          addLegNodeOpts?.exitGroups ?? [],
                                          acctTopo.firstPrimaryExitKey,
                                        )) === "__manual__" &&
                                      !addLegConfirm443)
                                  }
                                >
                                  {isBusy
                                    ? copy.provision.submittingLeg
                                    : copy.provision.submitAddLeg}
                                </button>
                                <button
                                  type="button"
                                  className="dash-usvc-ghost"
                                  onClick={() => setAddingLegAcctId(null)}
                                >
                                  {copy.accountCard.cancelAction}
                                </button>
                              </div>
                            </form>
                            )}
                          </div>

                          <div className="dash-traffic-actions-bar is-clean">
                            <div className="dash-traffic-actions-group">
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() =>
                                  setAccountActionDrawer(acct.id, "topup")
                                }
                              >
                                {copy.accountCard.topupToggleBtn}
                              </button>
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() =>
                                  setAccountActionDrawer(acct.id, "extend")
                                }
                              >
                                {copy.accountCard.extendToggleBtn}
                              </button>
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => {
                                  setCardDeliverLineLabel(acct.displayName);
                                  setCardDeliverTargetKey(
                                    acct.serviceId !== null
                                      ? `service:${acct.serviceId}`
                                      : acct.grantId !== null
                                        ? `grant:${acct.grantId}`
                                        : "none",
                                  );
                                  const matchedMon = activeMonitorTargets.find((t) =>
                                    acctTopo.relayCodes.some(
                                      (rc) =>
                                        t.key.toLowerCase().includes(rc.toLowerCase()) ||
                                        t.label.toLowerCase().includes(rc.toLowerCase()),
                                    ),
                                  );
                                  if (matchedMon !== undefined) {
                                    setCardDeliverMonitorKey(matchedMon.key);
                                  }
                                  void ensureBuyerDirectoryLoaded(buyerSearchText);
                                  void ensureMonitorTargetsLoaded();
                                  setAccountActionDrawer(acct.id, "deliver");
                                }}
                              >
                                {copy.accountCard.deliverToBuyerBtn}
                              </button>
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() =>
                                  isEditing
                                    ? setEditingAccountId(null)
                                    : openAccountEditor(acct)
                                }
                              >
                                {isEditing
                                  ? copy.accountCard.closeEdit
                                  : copy.accountCard.editToggle}
                              </button>
                              {isDisabledStatus && (
                                <button
                                  type="button"
                                  disabled={isBusy}
                                  onClick={() =>
                                    void handleAccountQuickAction(acct.id, () =>
                                      setAdminTrafficAccountEnable(
                                        csrfToken!,
                                        acct.id,
                                        true,
                                      ),
                                    )
                                  }
                                >
                                  {copy.accountCard.hotEnable}
                                </button>
                              )}
                            </div>

                            <div className="dash-traffic-actions-group">
                              {showMoreAcctActions && (
                                <>
                                  {acct.hasAggregatedSubToken && (
                                    <button
                                      type="button"
                                      disabled={isBusy}
                                      onClick={() =>
                                        setAccountActionDrawer(
                                          acct.id,
                                          "confirm_rotate_sub",
                                        )
                                      }
                                    >
                                      {copy.accountCard.rotateSubUrlBtn}
                                    </button>
                                  )}
                                  <button
                                    type="button"
                                    disabled={isBusy}
                                    onClick={() =>
                                      setAccountActionDrawer(
                                        acct.id,
                                        "confirm_reset",
                                      )
                                    }
                                  >
                                    {copy.accountCard.resetCycle}
                                  </button>
                                  {!isDisabledStatus && (
                                    <button
                                      type="button"
                                      className="is-danger-outline"
                                      disabled={isBusy}
                                      onClick={() =>
                                        setAccountActionDrawer(
                                          acct.id,
                                          "confirm_disable",
                                        )
                                      }
                                    >
                                      {copy.accountCard.hotDisable}
                                    </button>
                                  )}
                                  <button
                                    type="button"
                                    className="is-danger-outline"
                                    disabled={isBusy}
                                    onClick={() => {
                                      if (isConfirmingAcctDelete) {
                                        setConfirmDeleteAcctId(null);
                                      } else {
                                        setConfirmDeleteAcctId(acct.id);
                                        setDeleteAcctAlsoRemote(false);
                                      }
                                    }}
                                  >
                                    {copy.accountCard.deleteAccountBtn}
                                  </button>
                                </>
                              )}
                              <button
                                type="button"
                                onClick={() =>
                                  setMoreAcctActionsIds((prev) => ({
                                    ...prev,
                                    [acct.id]: !showMoreAcctActions,
                                  }))
                                }
                              >
                                {showMoreAcctActions
                                  ? copy.accountCard.hideMoreActionsBtn
                                  : copy.accountCard.moreActionsBtn}
                              </button>
                            </div>
                          </div>

                        {activeDrawer === "topup" && (
                          <div className="dash-traffic-leg-drawer">
                            <div className="dash-traffic-inline-row">
                              {[100, 200, 500].map((gib) => (
                                <button
                                  key={gib}
                                  type="button"
                                  className="dash-traffic-mini-btn"
                                  disabled={isBusy}
                                  onClick={() =>
                                    void handleAccountQuickAction(
                                      acct.id,
                                      () =>
                                        topupAdminTrafficAccount(
                                          csrfToken!,
                                          acct.id,
                                          gibToBytes(gib),
                                        ),
                                      (updated) =>
                                        copy.accountCard.topupDoneNotice(
                                          String(gib),
                                          updated.pendingRemoteQuotaSync,
                                        ),
                                    )
                                  }
                                >
                                  {gib === 100
                                    ? copy.accountCard.topup100
                                    : gib === 200
                                      ? copy.accountCard.topup200
                                      : copy.accountCard.topup500}
                                </button>
                              ))}
                              <input
                                type="number"
                                min={1}
                                step="any"
                                value={customTopupGiB}
                                placeholder={copy.accountCard.topupCustomPlaceholder}
                                onChange={(e) => setCustomTopupGiB(e.target.value)}
                              />
                              <button
                                type="button"
                                className="dash-traffic-mini-btn"
                                disabled={isBusy}
                                onClick={() => {
                                  const n = Number.parseFloat(customTopupGiB);
                                  if (!Number.isFinite(n) || n <= 0) {
                                    setError(copy.errors.invalidInput);
                                    return;
                                  }
                                  void handleAccountQuickAction(
                                    acct.id,
                                    () =>
                                      topupAdminTrafficAccount(
                                        csrfToken!,
                                        acct.id,
                                        gibToBytes(n),
                                      ),
                                    (updated) =>
                                      copy.accountCard.topupDoneNotice(
                                        String(n),
                                        updated.pendingRemoteQuotaSync,
                                      ),
                                  );
                                }}
                              >
                                {copy.accountCard.applyTopupBtn}
                              </button>
                              <button
                                type="button"
                                className="dash-traffic-mini-btn"
                                onClick={() => setAccountActionDrawer(acct.id, null)}
                              >
                                {copy.accountCard.cancelAction}
                              </button>
                            </div>
                          </div>
                        )}

                        {activeDrawer === "extend" && (
                          <div className="dash-traffic-leg-drawer">
                            <label
                              className="dash-traffic-check-row"
                              style={{ marginBottom: 8 }}
                            >
                              <input
                                type="checkbox"
                                checked={extendAlsoResetCycle}
                                onChange={(e) =>
                                  setExtendAlsoResetCycle(e.target.checked)
                                }
                              />
                              <span>
                                {copy.accountCard.extendResetCycleToggle}
                              </span>
                            </label>
                            <div className="dash-traffic-inline-row">
                              {[30, 90, 365].map((days) => (
                                <button
                                  key={days}
                                  type="button"
                                  className="dash-traffic-mini-btn"
                                  disabled={isBusy}
                                  onClick={() => {
                                    const alsoReset = extendAlsoResetCycle;
                                    void handleAccountQuickAction(
                                      acct.id,
                                      () =>
                                        extendAdminTrafficAccountExpiry(
                                          csrfToken!,
                                          acct.id,
                                          days,
                                          { resetCycle: alsoReset },
                                        ),
                                      (updated) =>
                                        copy.accountCard.extendDoneNotice(
                                          days,
                                          updated.effectiveEndsAt
                                            ? formatShortDate(
                                                updated.effectiveEndsAt,
                                                dateLocale,
                                              )
                                            : "—",
                                          updated.pendingRemoteQuotaSync,
                                          alsoReset,
                                        ),
                                    );
                                  }}
                                >
                                  {days === 30
                                    ? copy.accountCard.extend30d
                                    : days === 90
                                      ? copy.accountCard.extend90d
                                      : copy.accountCard.extend365d}
                                </button>
                              ))}
                              <input
                                type="number"
                                min={1}
                                max={1095}
                                value={customExtendDays}
                                placeholder={copy.accountCard.extendCustomPlaceholder}
                                onChange={(e) => setCustomExtendDays(e.target.value)}
                              />
                              <button
                                type="button"
                                className="dash-traffic-mini-btn"
                                disabled={isBusy}
                                onClick={() => {
                                  const d = Number.parseInt(customExtendDays, 10);
                                  if (!Number.isSafeInteger(d) || d < 1 || d > 1095) {
                                    setError(copy.errors.invalidInput);
                                    return;
                                  }
                                  const alsoReset = extendAlsoResetCycle;
                                  void handleAccountQuickAction(
                                    acct.id,
                                    () =>
                                      extendAdminTrafficAccountExpiry(
                                        csrfToken!,
                                        acct.id,
                                        d,
                                        { resetCycle: alsoReset },
                                      ),
                                    (updated) =>
                                      copy.accountCard.extendDoneNotice(
                                        d,
                                        updated.effectiveEndsAt
                                          ? formatShortDate(
                                              updated.effectiveEndsAt,
                                              dateLocale,
                                            )
                                          : "—",
                                        updated.pendingRemoteQuotaSync,
                                        alsoReset,
                                      ),
                                  );
                                }}
                              >
                                {copy.accountCard.applyExtendBtn}
                              </button>
                              <button
                                type="button"
                                className="dash-traffic-mini-btn"
                                onClick={() => setAccountActionDrawer(acct.id, null)}
                              >
                                {copy.accountCard.cancelAction}
                              </button>
                            </div>
                          </div>
                        )}

                        {activeDrawer === "confirm_reset" && (
                          <div className="dash-traffic-danger-box" role="alert">
                            <p>{copy.accountCard.resetCycleConfirmPrompt}</p>
                            {acct.isCurrentlyStreaming && (
                              <p>
                                <strong>
                                  {copy.accountCard.resetCycleStreamingWarn}
                                </strong>
                              </p>
                            )}
                            <div className="dash-traffic-inline-row">
                              <button
                                type="button"
                                className="dash-traffic-danger-btn"
                                disabled={isBusy}
                                onClick={() =>
                                  void handleAccountQuickAction(acct.id, () =>
                                    resetAdminTrafficAccountCycle(
                                      csrfToken!,
                                      acct.id,
                                    ),
                                  )
                                }
                              >
                                {copy.accountCard.confirmResetCycleBtn}
                              </button>
                              <button
                                type="button"
                                className="dash-usvc-ghost"
                                onClick={() => setAccountActionDrawer(acct.id, null)}
                              >
                                {copy.accountCard.cancelAction}
                              </button>
                            </div>
                          </div>
                        )}

                        {activeDrawer === "confirm_disable" && (
                          <div className="dash-traffic-danger-box" role="alert">
                            <p>{copy.accountCard.hotDisableConfirmPrompt}</p>
                            {acct.isCurrentlyStreaming && (
                              <p>
                                <strong>
                                  {copy.accountCard.hotDisableStreamingWarn}
                                </strong>
                              </p>
                            )}
                            <div className="dash-traffic-inline-row">
                              <button
                                type="button"
                                className="dash-traffic-danger-btn"
                                disabled={isBusy}
                                onClick={() =>
                                  void handleAccountQuickAction(acct.id, () =>
                                    setAdminTrafficAccountEnable(
                                      csrfToken!,
                                      acct.id,
                                      false,
                                    ),
                                  )
                                }
                              >
                                {copy.accountCard.confirmHotDisableBtn}
                              </button>
                              <button
                                type="button"
                                className="dash-usvc-ghost"
                                onClick={() => setAccountActionDrawer(acct.id, null)}
                              >
                                {copy.accountCard.cancelAction}
                              </button>
                            </div>
                          </div>
                        )}

                        {activeDrawer === "confirm_rotate_sub" && (
                          <div className="dash-traffic-danger-box" role="alert">
                            <p>{copy.accountCard.rotateSubConfirmPrompt}</p>
                            <div className="dash-traffic-inline-row">
                              <button
                                type="button"
                                className="dash-traffic-danger-btn"
                                disabled={isBusy}
                                onClick={() =>
                                  void handleCopyOrRotateSubToken(acct.id, true)
                                }
                              >
                                {copy.accountCard.confirmRotateSubBtn}
                              </button>
                              <button
                                type="button"
                                className="dash-usvc-ghost"
                                onClick={() => setAccountActionDrawer(acct.id, null)}
                              >
                                {copy.accountCard.cancelAction}
                              </button>
                            </div>
                          </div>
                        )}

                        {activeDrawer === "deliver" && (
                          <div className="dash-traffic-deliver-box">
                            <strong>{copy.accountCard.deliverDrawerTitle}</strong>
                            <p
                              className="dash-usvc-meta"
                              style={{ margin: "0 0 11px" }}
                            >
                              {copy.accountCard.deliverLocationSummary(
                                acctTopo.relayLabels.join(" / "),
                                acctTopo.primaryExits.join(" · "),
                                acctTopo.includedSubCount,
                                acctTopo.excludedSubCount,
                              )}
                            </p>
                            <div className="dash-traffic-grid-12">
                              <label className="dash-traffic-field dash-traffic-span-8">
                                <span className="dash-traffic-field-label">
                                  {copy.provision.buyerSelectLabel}
                                </span>
                                <select
                                  value={cardDeliverTargetKey}
                                  onChange={(e) =>
                                    setCardDeliverTargetKey(e.target.value)
                                  }
                                >
                                  <option value="none">
                                    {copy.provision.buyerSelectPlaceholder}
                                  </option>
                                  {(linkTargets?.services ?? []).length > 0 && (
                                    <optgroup label={copy.provision.buyerGroupOrders}>
                                      {(linkTargets?.services ?? []).map((svc) => (
                                        <option
                                          key={`service:${svc.serviceId}`}
                                          value={`service:${svc.serviceId}`}
                                          disabled={
                                            svc.boundAccountId !== null &&
                                            svc.boundAccountId !== acct.id
                                          }
                                        >
                                          {`${svc.ownerEmail ?? "—"} · [${
                                            svc.serviceStatus === "pending_open"
                                              ? copy.provision.linkStatusPendingTag
                                              : copy.provision.linkStatusOpenTag
                                          }] ${svc.orderRef} · ${formatBytesGiB(svc.suggestedQuota2xBytes)} · ${formatDateTime(svc.endsAt, dateLocale)}`}
                                        </option>
                                      ))}
                                    </optgroup>
                                  )}
                                  {(linkTargets?.grants ?? []).length > 0 && (
                                    <optgroup label={copy.provision.buyerGroupGrants}>
                                      {(linkTargets?.grants ?? []).map((gr) => (
                                        <option
                                          key={`grant:${gr.grantId}`}
                                          value={`grant:${gr.grantId}`}
                                          disabled={
                                            gr.boundAccountId !== null &&
                                            gr.boundAccountId !== acct.id
                                          }
                                        >
                                          {`${gr.ownerEmail} · [${
                                            gr.deliveryStatus === "pending_open"
                                              ? copy.provision.linkStatusPendingTag
                                              : copy.provision.linkStatusOpenTag
                                          }] ${gr.label} · ${formatDateTime(gr.endsAt, dateLocale)}`}
                                        </option>
                                      ))}
                                    </optgroup>
                                  )}
                                  {buyerUsers.length > 0 && (
                                    <optgroup label={copy.provision.buyerGroupUsers}>
                                      {buyerUsers.map((u) => (
                                        <option
                                          key={`user:${u.id}`}
                                          value={`user:${u.id}`}
                                        >
                                          {copy.provision.directUserOption(u.email)}
                                        </option>
                                      ))}
                                    </optgroup>
                                  )}
                                </select>
                              </label>
                              <label className="dash-traffic-field dash-traffic-span-4">
                                <span className="dash-traffic-field-label">
                                  {copy.provision.buyerSearchLabel}
                                </span>
                                <input
                                  type="search"
                                  value={buyerSearchText}
                                  placeholder={
                                    copy.provision.buyerSearchPlaceholder
                                  }
                                  onChange={(e) => {
                                    const val = e.target.value;
                                    setBuyerSearchText(val);
                                    void ensureBuyerDirectoryLoaded(val);
                                  }}
                                />
                              </label>

                              {cardDeliverTargetKey.startsWith("user:") && (
                                <>
                                  <label className="dash-traffic-field dash-traffic-span-8">
                                    <span className="dash-traffic-field-label">
                                      {copy.provision.directGrantPlanLabel}
                                    </span>
                                    <select
                                      value={cardDirectPlanId}
                                      disabled={catalogPlans.length === 0}
                                      onChange={(e) =>
                                        setCardDirectPlanId(e.target.value)
                                      }
                                    >
                                      {catalogPlans.length === 0 && (
                                        <option value="">
                                          {copy.provision.directGrantPlanLoading}
                                        </option>
                                      )}
                                      {catalogPlans.map((p) => (
                                        <option key={p.id} value={String(p.id)}>
                                          {formatCatalogPlanOption(p)}
                                        </option>
                                      ))}
                                    </select>
                                  </label>
                                  <label className="dash-traffic-field dash-traffic-span-4">
                                    <span className="dash-traffic-field-label">
                                      {copy.provision.directGrantMonthsLabel}
                                    </span>
                                    <input
                                      type="number"
                                      min={1}
                                      max={120}
                                      value={cardDirectMonths}
                                      onChange={(e) =>
                                        setCardDirectMonths(e.target.value)
                                      }
                                    />
                                  </label>
                                </>
                              )}

                              <label className="dash-traffic-field dash-traffic-span-6">
                                <span className="dash-traffic-field-label">
                                  {copy.provision.monitorTargetLabel}
                                </span>
                                <select
                                  value={cardDeliverMonitorKey}
                                  disabled={
                                    monitorLoading ||
                                    monitorUnavailable ||
                                    activeMonitorTargets.length === 0
                                  }
                                  onChange={(e) =>
                                    setCardDeliverMonitorKey(e.target.value)
                                  }
                                >
                                  <option value="">
                                    {monitorLoading
                                      ? copy.provision.monitorTargetLoading
                                      : monitorUnavailable
                                        ? copy.provision.monitorTargetUnavailable
                                        : activeMonitorTargets.length === 0
                                          ? copy.provision.monitorTargetEmpty
                                          : copy.provision.monitorTargetPlaceholder}
                                  </option>
                                  {activeMonitorTargets.map((target) => (
                                    <option key={target.key} value={target.key}>
                                      {target.label}
                                    </option>
                                  ))}
                                </select>
                              </label>
                              <label className="dash-traffic-field dash-traffic-span-6">
                                <span className="dash-traffic-field-label">
                                  {copy.provision.customLineLabel}
                                </span>
                                <input
                                  type="text"
                                  maxLength={200}
                                  value={cardDeliverLineLabel}
                                  onChange={(e) =>
                                    setCardDeliverLineLabel(e.target.value)
                                  }
                                />
                              </label>
                            </div>
                            {monitorUnavailable && (
                              <div className="dash-traffic-check-list is-spaced">
                                <label className="dash-traffic-check-row">
                                  <input
                                    type="checkbox"
                                    checked={cardDeliverAllowUnbound}
                                    onChange={(e) =>
                                      setCardDeliverAllowUnbound(e.target.checked)
                                    }
                                  />
                                  <span>{copy.provision.allowUnboundCheck}</span>
                                </label>
                              </div>
                            )}
                            <div className="dash-usvc-foot">
                              <button
                                type="button"
                                className="dash-primary-link"
                                disabled={
                                  isBusy ||
                                  cardDeliverTargetKey === "none" ||
                                  (cardDeliverTargetKey.startsWith("user:") &&
                                    catalogPlans.length === 0) ||
                                  monitorLoading ||
                                  (monitorUnavailable
                                    ? !cardDeliverAllowUnbound
                                    : cardDeliverMonitorKey === "")
                                }
                                onClick={() =>
                                  void handleDeliverExistingAccount(acct)
                                }
                              >
                                {copy.accountCard.confirmDeliverBtn}
                              </button>
                              <button
                                type="button"
                                className="dash-usvc-ghost"
                                onClick={() => setAccountActionDrawer(acct.id, null)}
                              >
                                {copy.accountCard.cancelAction}
                              </button>
                            </div>
                          </div>
                        )}

                        {isConfirmingAcctDelete && (
                          <div className="dash-traffic-danger-box" role="alert">
                            <p>
                              {copy.accountCard.deleteAccountPrompt(
                                acct.bindings.length,
                              )}
                            </p>
                            {acct.bindings.length > 0 && (
                              <div className="dash-traffic-check-list">
                                <label className="dash-traffic-check-row">
                                  <input
                                    type="checkbox"
                                    checked={deleteAcctAlsoRemote}
                                    onChange={(e) =>
                                      setDeleteAcctAlsoRemote(e.target.checked)
                                    }
                                  />
                                  <span>
                                    {copy.accountCard.deleteAccountAlsoRemote(
                                      acct.bindings.length,
                                    )}
                                  </span>
                                </label>
                              </div>
                            )}
                            <div className="dash-usvc-foot">
                              <button
                                type="button"
                                className="dash-traffic-danger-btn"
                                disabled={isBusy}
                                onClick={() =>
                                  void handleConfirmDeleteAccount(acct.id)
                                }
                              >
                                {copy.accountCard.confirmDeleteAccount}
                              </button>
                              <button
                                type="button"
                                className="dash-usvc-ghost"
                                onClick={() => setConfirmDeleteAcctId(null)}
                              >
                                {copy.accountCard.cancelAction}
                              </button>
                            </div>
                          </div>
                        )}

                        {isEditing && (
                          <form
                            className="dash-usvc-open dash-traffic-edit-form"
                            onSubmit={(e) => void handleSaveAccountEdit(e, acct.id)}
                          >
                            <div className="dash-traffic-grid-12">
                              <label className="dash-traffic-field dash-traffic-span-4">
                                <span className="dash-traffic-field-label">
                                  {copy.editForm.displayName}
                                </span>
                                <input
                                  type="text"
                                  value={editDisplayName}
                                  maxLength={120}
                                  onChange={(e) => setEditDisplayName(e.target.value)}
                                />
                              </label>
                              <label className="dash-traffic-field dash-traffic-span-6">
                                <span className="dash-traffic-field-label">
                                  {copy.editForm.monthlyQuotaGiB}
                                </span>
                                <input
                                  type="number"
                                  min={0}
                                  step="any"
                                  value={editQuotaGiB}
                                  onChange={(e) => setEditQuotaGiB(e.target.value)}
                                />
                                <span className="dash-traffic-presets">
                                  <small>{copy.editForm.presetsLabel}</small>
                                  {QUOTA_PRESET_GIB.map((preset) => (
                                    <button
                                      key={preset}
                                      type="button"
                                      onClick={() => setEditQuotaGiB(String(preset))}
                                    >
                                      {preset === 0 ? copy.accountCard.unlimitedQuota : `${preset}G`}
                                    </button>
                                  ))}
                                </span>
                              </label>
                              <label className="dash-traffic-field dash-traffic-span-2">
                                <span className="dash-traffic-field-label">
                                  {copy.editForm.cycleDays}
                                </span>
                                <input
                                  type="number"
                                  min={0}
                                  max={366}
                                  value={editCycleDays}
                                  onChange={(e) => setEditCycleDays(e.target.value)}
                                />
                              </label>

                              <label className="dash-traffic-field dash-traffic-span-5">
                                <span className="dash-traffic-field-label">
                                  {copy.editForm.linkTarget}
                                </span>
                                <select
                                  value={editLinkKey}
                                  onChange={(e) => setEditLinkKey(e.target.value)}
                                >
                                  <option value="none">{copy.editForm.unlinkOption}</option>
                                  {(linkTargets?.services ?? []).length > 0 && (
                                    <optgroup label={copy.provision.buyerGroupOrders}>
                                      {(linkTargets?.services ?? []).map((svc) => (
                                        <option
                                          key={`service:${svc.serviceId}`}
                                          value={`service:${svc.serviceId}`}
                                          disabled={
                                            svc.boundAccountId !== null &&
                                            svc.boundAccountId !== acct.id
                                          }
                                        >
                                          {`${svc.ownerEmail ?? "—"} · [${
                                            svc.serviceStatus === "pending_open"
                                              ? copy.provision.linkStatusPendingTag
                                              : copy.provision.linkStatusOpenTag
                                          }] ${svc.orderRef} · ${formatDateTime(svc.endsAt, dateLocale)}`}
                                        </option>
                                      ))}
                                    </optgroup>
                                  )}
                                  {(linkTargets?.grants ?? []).length > 0 && (
                                    <optgroup label={copy.provision.buyerGroupGrants}>
                                      {(linkTargets?.grants ?? []).map((gr) => (
                                        <option
                                          key={`grant:${gr.grantId}`}
                                          value={`grant:${gr.grantId}`}
                                          disabled={
                                            gr.boundAccountId !== null &&
                                            gr.boundAccountId !== acct.id
                                          }
                                        >
                                          {`${gr.ownerEmail} · [${
                                            gr.deliveryStatus === "pending_open"
                                              ? copy.provision.linkStatusPendingTag
                                              : copy.provision.linkStatusOpenTag
                                          }] ${gr.label} · ${formatDateTime(gr.endsAt, dateLocale)}`}
                                        </option>
                                      ))}
                                    </optgroup>
                                  )}
                                  {buyerUsers.length > 0 && (
                                    <optgroup label={copy.provision.buyerGroupUsers}>
                                      {buyerUsers.map((u) => (
                                        <option key={`user:${u.id}`} value={`user:${u.id}`}>
                                          {copy.provision.directUserOption(u.email)}
                                        </option>
                                      ))}
                                    </optgroup>
                                  )}
                                </select>
                              </label>
                              <label className="dash-traffic-field dash-traffic-span-3">
                                <span className="dash-traffic-field-label">
                                  {copy.provision.buyerSearchLabel}
                                </span>
                                <input
                                  type="search"
                                  value={buyerSearchText}
                                  placeholder={copy.provision.buyerSearchPlaceholder}
                                  onChange={(e) => {
                                    const val = e.target.value;
                                    setBuyerSearchText(val);
                                    void ensureBuyerDirectoryLoaded(val);
                                  }}
                                />
                              </label>
                              <label className="dash-traffic-field dash-traffic-span-4">
                                <span className="dash-traffic-field-label">
                                  {copy.editForm.standaloneEndsAt}
                                </span>
                                <input
                                  type="datetime-local"
                                  value={editStandaloneEnds}
                                  disabled={editLinkKey !== "none"}
                                  onChange={(e) => setEditStandaloneEnds(e.target.value)}
                                />
                                {editLinkKey !== "none" && (
                                  <small className="dash-traffic-field-hint">
                                    {copy.provision.standaloneEndsHintLinked}
                                  </small>
                                )}
                              </label>

                              {editLinkKey.startsWith("user:") && (
                                <>
                                  <label className="dash-traffic-field dash-traffic-span-8">
                                    <span className="dash-traffic-field-label">
                                      {copy.provision.directGrantPlanLabel}
                                    </span>
                                    <select
                                      value={cardDirectPlanId}
                                      disabled={catalogPlans.length === 0}
                                      onChange={(e) => setCardDirectPlanId(e.target.value)}
                                    >
                                      {catalogPlans.length === 0 && (
                                        <option value="">
                                          {copy.provision.directGrantPlanLoading}
                                        </option>
                                      )}
                                      {catalogPlans.map((p) => (
                                        <option key={p.id} value={String(p.id)}>
                                          {formatCatalogPlanOption(p)}
                                        </option>
                                      ))}
                                    </select>
                                  </label>
                                  <label className="dash-traffic-field dash-traffic-span-4">
                                    <span className="dash-traffic-field-label">
                                      {copy.provision.directGrantMonthsLabel}
                                    </span>
                                    <input
                                      type="number"
                                      min={1}
                                      max={120}
                                      value={cardDirectMonths}
                                      onChange={(e) => setCardDirectMonths(e.target.value)}
                                    />
                                  </label>
                                </>
                              )}

                              <label className="dash-traffic-field dash-traffic-span-12">
                                <span className="dash-traffic-field-label">
                                  {copy.editForm.note}
                                </span>
                                <input
                                  type="text"
                                  value={editNote}
                                  maxLength={300}
                                  placeholder={copy.provision.notePlaceholder}
                                  onChange={(e) => setEditNote(e.target.value)}
                                />
                              </label>
                            </div>
                            <div className="dash-traffic-check-list is-spaced">
                              <label className="dash-traffic-check-row">
                                <input
                                  type="checkbox"
                                  checked={editLiveProtected}
                                  onChange={(e) => setEditLiveProtected(e.target.checked)}
                                />
                                <span>{copy.editForm.liveProtected}</span>
                              </label>
                              <label className="dash-traffic-check-row">
                                <input
                                  type="checkbox"
                                  checked={editAutoEnforce}
                                  onChange={(e) => setEditAutoEnforce(e.target.checked)}
                                />
                                <span>{copy.editForm.autoEnforce}</span>
                              </label>
                            </div>
                            <div className="dash-usvc-foot">
                              <button
                                type="submit"
                                className="dash-primary-link"
                                disabled={isBusy}
                              >
                                {isBusy ? copy.editForm.saving : copy.editForm.save}
                              </button>
                              <button
                                type="button"
                                className="dash-usvc-ghost"
                                onClick={() => setEditingAccountId(null)}
                              >
                                {copy.accountCard.cancelAction}
                              </button>
                            </div>
                          </form>
                        )}
                          </div>
                        )}
                      </article>
                    );
                  })}
                </div>
              )}
            </div>
          )}

          {subview === "residentialPool" && (
            <div>
              <div className="dash-traffic-nodes-topbar">
                <p className="dash-usvc-lead">{copy.residentialPool.lead}</p>
                <div className="dash-traffic-inline-row">
                  <button
                    type="button"
                    className="dash-traffic-btn-secondary"
                    disabled={resPoolExtracting || csrfToken === null}
                    onClick={() => void handleExtractResidentialPool()}
                  >
                    {resPoolExtracting
                      ? copy.residentialPool.extracting
                      : copy.residentialPool.extractBtn}
                  </button>
                  <button
                    type="button"
                    className="dash-traffic-btn-secondary"
                    disabled={
                      resPoolProbing ||
                      csrfToken === null ||
                      poolProxyExits.length === 0
                    }
                    onClick={() => void handleProbeResidentialPool()}
                  >
                    {resPoolProbing
                      ? copy.residentialPool.probingAll
                      : copy.residentialPool.probeAllBtn}
                  </button>
                  <button
                    type="button"
                    className="dash-traffic-btn-secondary"
                    disabled={
                      resPoolInspectingIp ||
                      csrfToken === null ||
                      residentialPool.exits.length === 0
                    }
                    onClick={() =>
                      void handleInspectResidentialIpIntel({
                        probeSocksEgress: true,
                      })
                    }
                  >
                    {resPoolInspectingIp
                      ? copy.residentialPool.inspectingIp
                      : copy.residentialPool.inspectIpBtn}
                  </button>
                  <button
                    type="button"
                    className="dash-traffic-btn-secondary"
                    onClick={() => {
                      setShowResInitDrawer((v) => !v);
                      setShowResImportDrawer(false);
                    }}
                  >
                    {showResInitDrawer
                      ? copy.residentialPool.closeInitScriptBtn
                      : copy.residentialPool.openInitScriptBtn}
                  </button>
                  <button
                    type="button"
                    className={
                      showResImportDrawer
                        ? "dash-traffic-btn-secondary"
                        : "dash-primary-link"
                    }
                    onClick={() => {
                      setShowResImportDrawer((v) => !v);
                      setShowResInitDrawer(false);
                    }}
                  >
                    {showResImportDrawer
                      ? copy.residentialPool.closeImportDrawerBtn
                      : copy.residentialPool.openImportDrawerBtn}
                  </button>
                </div>
              </div>

              <div className="dash-stat-grid dash-traffic-kpis">
                <button
                  type="button"
                  className={`dash-stat dash-traffic-kpi-btn ${
                    resPoolStateFilter === "all" ? "is-active" : ""
                  }`}
                  onClick={() => {
                    setResPoolStateFilter("all");
                    setResPoolRegionFilter("all");
                    setResPoolSearch("");
                  }}
                >
                  <span>{copy.residentialPool.kpiTotalExits}</span>
                  <strong>{resPoolStats.totalExits}</strong>
                  <small>
                    <i />
                    {copy.residentialPool.kpiTotalHostsHint(
                      resPoolStats.totalHosts,
                    )}
                  </small>
                </button>
                <button
                  type="button"
                  className="dash-stat dash-traffic-kpi-btn"
                  onClick={() => setResPoolStateFilter("all")}
                >
                  <span>{copy.residentialPool.kpiHealthyExits}</span>
                  <strong>{resPoolStats.healthyCount}</strong>
                  <small>
                    <i />
                    {copy.residentialPool.kpiHealthyHint(
                      resPoolStats.untestedCount,
                    )}
                  </small>
                </button>
                <button
                  type="button"
                  className={`dash-stat dash-traffic-kpi-btn ${
                    resPoolStateFilter === "idle" ? "is-active" : ""
                  }`}
                  onClick={() =>
                    setResPoolStateFilter((prev) =>
                      prev === "idle" ? "all" : "idle",
                    )
                  }
                >
                  <span>{copy.residentialPool.kpiAssignableIdle}</span>
                  <strong>{resPoolStats.assignableIdleCount}</strong>
                  <small>
                    <i />
                    {copy.residentialPool.kpiAssignableHint(
                      resPoolStats.exclusiveCount,
                    )}
                  </small>
                </button>
                <button
                  type="button"
                  className={`dash-stat dash-traffic-kpi-btn ${
                    resPoolStateFilter === "alert" ? "is-active" : ""
                  }`}
                  onClick={() =>
                    setResPoolStateFilter((prev) =>
                      prev === "alert" ? "all" : "alert",
                    )
                  }
                >
                  <span>{copy.residentialPool.kpiAlertsCount}</span>
                  <strong>{resPoolStats.alertTotal}</strong>
                  <small>
                    <i />
                    {copy.residentialPool.kpiAlertsHint}
                  </small>
                </button>
              </div>

              {residentialPool.driftWarnings.length > 0 && (
                <div className="dash-respool-alerts" role="alert">
                  <strong>
                    {copy.residentialPool.driftHeading(
                      residentialPool.driftWarnings.length,
                    )}
                  </strong>
                  <ul>
                    {residentialPool.driftWarnings.map((w, idx) => (
                      <li key={`${w.kind}:${w.nodeId}:${w.exitId ?? w.bindingId ?? idx}`}>
                        <span>{w.message}</span>
                        {w.kind === "geo_country_mismatch" &&
                          w.exitId !== undefined && (
                            <button
                              type="button"
                              className="dash-traffic-mini-btn"
                              disabled={resPoolInspectingIp || csrfToken === null}
                              onClick={() =>
                                void handleInspectResidentialIpIntel({
                                  exitIds: [w.exitId!],
                                  calibrateRegionAndIsp: true,
                                })
                              }
                            >
                              {copy.residentialPool.calibrateGeoBtn}
                            </button>
                          )}
                        {w.bindingId !== undefined &&
                          w.accountId !== undefined && (
                            <button
                              type="button"
                              className="dash-traffic-mini-btn"
                              onClick={() => {
                                setSubview("accounts");
                                setExpandedAcctIds((prev) => ({
                                  ...prev,
                                  [w.accountId!]: true,
                                }));
                                const firstTw = poolProxyExits.find(
                                  (ex) => ex.isAssignable,
                                );
                                setSwitchingPortExitBindingId(w.bindingId!);
                                if (firstTw) {
                                  setSwitchPortTargetExitId(firstTw.id);
                                }
                              }}
                            >
                              {copy.residentialPool.driftFixPortBtn}
                            </button>
                          )}
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {showResInitDrawer && (
                <form
                  className="dash-traffic-form-card"
                  onSubmit={(e) => void handleGenerateInitScript(e)}
                >
                  <div className="dash-traffic-form-head">
                    <h3>{copy.residentialPool.initScriptTitle}</h3>
                  </div>
                  <p className="dash-usvc-meta" style={{ marginBottom: 12 }}>
                    {copy.residentialPool.initScriptHint}
                  </p>
                  <div className="dash-traffic-grid-12">
                    <label className="dash-traffic-field dash-traffic-span-4">
                      <span className="dash-traffic-field-label">
                        {copy.residentialPool.initPrefixLabel}
                      </span>
                      <input
                        type="text"
                        value={initPrefix}
                        placeholder={copy.residentialPool.initPrefixPlaceholder}
                        onChange={(e) => setInitPrefix(e.target.value)}
                      />
                    </label>
                    <label className="dash-traffic-field dash-traffic-span-3">
                      <span className="dash-traffic-field-label">
                        {copy.residentialPool.initRegionLabel}
                      </span>
                      <input
                        type="text"
                        value={initRegion}
                        placeholder={copy.residentialPool.initRegionPlaceholder}
                        onChange={(e) => setInitRegion(e.target.value)}
                      />
                    </label>
                    <label className="dash-traffic-field dash-traffic-span-3">
                      <span className="dash-traffic-field-label">
                        {copy.residentialPool.initIspLabel}
                      </span>
                      <input
                        type="text"
                        value={initIsp}
                        placeholder={copy.residentialPool.initIspPlaceholder}
                        onChange={(e) => setInitIsp(e.target.value)}
                      />
                    </label>
                    <label className="dash-traffic-field dash-traffic-span-1">
                      <span className="dash-traffic-field-label">
                        {copy.residentialPool.initStartPortLabel}
                      </span>
                      <input
                        type="number"
                        min={1024}
                        max={65000}
                        value={initStartPort}
                        onChange={(e) => setInitStartPort(e.target.value)}
                      />
                    </label>
                    <label className="dash-traffic-field dash-traffic-span-1">
                      <span className="dash-traffic-field-label">
                        {copy.residentialPool.initEndPortLabel}
                      </span>
                      <input
                        type="number"
                        min={1024}
                        max={65535}
                        value={initEndPort}
                        onChange={(e) => setInitEndPort(e.target.value)}
                      />
                    </label>
                  </div>
                  <div className="dash-usvc-foot">
                    <button
                      type="submit"
                      className="dash-primary-link"
                      disabled={generatingInitScript}
                    >
                      {generatingInitScript
                        ? copy.residentialPool.generatingScript
                        : copy.residentialPool.generateScriptBtn}
                    </button>
                    {generatedInitScript !== null && (
                      <button
                        type="button"
                        className="dash-traffic-btn-secondary"
                        onClick={() => {
                          void navigator.clipboard?.writeText(
                            generatedInitScript,
                          );
                          setCopiedInitScript(true);
                        }}
                      >
                        {copiedInitScript
                          ? copy.accountCard.copied
                          : copy.residentialPool.copyScriptBtn}
                      </button>
                    )}
                  </div>
                  {generatedInitScript !== null && (
                    <pre className="dash-respool-script-pre">
                      {generatedInitScript}
                    </pre>
                  )}
                </form>
              )}

              {showResImportDrawer && (
                <form
                  className="dash-traffic-form-card"
                  onSubmit={(e) => void handleImportResidentialPool(e)}
                >
                  <div className="dash-traffic-form-head">
                    <h3>{copy.residentialPool.importTitle}</h3>
                  </div>
                  <div className="dash-traffic-grid-12">
                    <label className="dash-traffic-field dash-traffic-span-12">
                      <span className="dash-traffic-field-label">
                        {copy.residentialPool.importRawLabel}
                      </span>
                      <textarea
                        className="dash-respool-textarea"
                        value={importRawText}
                        placeholder={copy.residentialPool.importRawPlaceholder}
                        onChange={(e) => setImportRawText(e.target.value)}
                      />
                    </label>
                    <label className="dash-traffic-field dash-traffic-span-3">
                      <span className="dash-traffic-field-label">
                        {copy.residentialPool.importRegionLabel}
                      </span>
                      <input
                        type="text"
                        value={importRegion}
                        placeholder={copy.residentialPool.initRegionPlaceholder}
                        onChange={(e) => setImportRegion(e.target.value)}
                      />
                    </label>
                    <label className="dash-traffic-field dash-traffic-span-3">
                      <span className="dash-traffic-field-label">
                        {copy.residentialPool.importIspLabel}
                      </span>
                      <input
                        type="text"
                        value={importIsp}
                        placeholder={copy.residentialPool.initIspPlaceholder}
                        onChange={(e) => setImportIsp(e.target.value)}
                      />
                    </label>
                    <label className="dash-traffic-field dash-traffic-span-4">
                      <span className="dash-traffic-field-label">
                        {copy.residentialPool.importAllocLabel}
                      </span>
                      <select
                        value={importAllocMode}
                        onChange={(e) =>
                          setImportAllocMode(
                            e.target.value as AdminResidentialAllocationMode,
                          )
                        }
                      >
                        <option value="exclusive">
                          {copy.residentialPool.allocExclusive}
                        </option>
                        <option value="shared">
                          {copy.residentialPool.allocShared}
                        </option>
                      </select>
                    </label>
                    {importAllocMode === "shared" && (
                      <label className="dash-traffic-field dash-traffic-span-2">
                        <span className="dash-traffic-field-label">
                          {copy.residentialPool.importMaxAcctsLabel}
                        </span>
                        <input
                          type="number"
                          min={2}
                          max={500}
                          value={importMaxAccts}
                          onChange={(e) => setImportMaxAccts(e.target.value)}
                        />
                      </label>
                    )}
                    <label className="dash-traffic-field dash-traffic-span-3">
                      <span className="dash-traffic-field-label">
                        {copy.residentialPool.importVendorLabel}
                      </span>
                      <input
                        type="text"
                        value={importVendor}
                        placeholder={
                          copy.residentialPool.importVendorPlaceholder
                        }
                        onChange={(e) => setImportVendor(e.target.value)}
                      />
                    </label>
                    <label className="dash-traffic-field dash-traffic-span-3">
                      <span className="dash-traffic-field-label">
                        {copy.residentialPool.importCostLabel}
                      </span>
                      <input
                        type="text"
                        value={importCostNote}
                        placeholder={copy.residentialPool.importCostPlaceholder}
                        onChange={(e) => setImportCostNote(e.target.value)}
                      />
                    </label>
                    <label className="dash-traffic-field dash-traffic-span-3">
                      <span className="dash-traffic-field-label">
                        {copy.residentialPool.importCapGiBLabel}
                      </span>
                      <input
                        type="number"
                        min={0}
                        step="any"
                        value={importCapGiB}
                        onChange={(e) => setImportCapGiB(e.target.value)}
                      />
                    </label>
                    <label className="dash-traffic-field dash-traffic-span-3">
                      <span className="dash-traffic-field-label">
                        {copy.residentialPool.importExpiresLabel}
                      </span>
                      <input
                        type="date"
                        value={importExpiresAt}
                        onChange={(e) => setImportExpiresAt(e.target.value)}
                      />
                    </label>
                  </div>
                  <div className="dash-usvc-foot">
                    <button
                      type="submit"
                      className="dash-primary-link"
                      disabled={resPoolBusy || importRawText.trim() === ""}
                    >
                      {resPoolBusy
                        ? copy.residentialPool.submittingImport
                        : copy.residentialPool.submitImportBtn}
                    </button>
                    <button
                      type="button"
                      className="dash-usvc-ghost"
                      onClick={() => setShowResImportDrawer(false)}
                    >
                      {copy.accountCard.cancelAction}
                    </button>
                  </div>
                </form>
              )}

              <div className="dash-traffic-toolbar">
                <div className="dash-traffic-toolbar-top">
                  <input
                    type="text"
                    value={resPoolSearch}
                    placeholder={copy.residentialPool.searchPlaceholder}
                    aria-label={copy.residentialPool.searchPlaceholder}
                    onChange={(e) => setResPoolSearch(e.target.value)}
                  />
                </div>
                <div className="dash-traffic-toolbar-filters">
                  <select
                    value={resPoolRegionFilter}
                    aria-label={copy.residentialPool.filterAllRegions}
                    onChange={(e) => setResPoolRegionFilter(e.target.value)}
                  >
                    <option value="all">
                      {copy.residentialPool.filterAllRegions}
                    </option>
                    {resPoolRegions.map((reg) => (
                      <option key={reg} value={reg}>
                        {reg}
                      </option>
                    ))}
                  </select>
                  <select
                    value={resPoolStateFilter}
                    aria-label={copy.residentialPool.filterAllStates}
                    onChange={(e) => setResPoolStateFilter(e.target.value)}
                  >
                    <option value="all">
                      {copy.residentialPool.filterAllStates}
                    </option>
                    <option value="idle">
                      {copy.residentialPool.filterIdleOnly}
                    </option>
                    <option value="exclusive">
                      {copy.residentialPool.filterExclusiveOnly}
                    </option>
                    <option value="native_isp">
                      {copy.residentialPool.filterNativeIspOnly}
                    </option>
                    <option value="hosting_geo">
                      {copy.residentialPool.filterHostingOrGeoOnly}
                    </option>
                    <option value="alert">
                      {copy.residentialPool.filterAlertOnly}
                    </option>
                  </select>
                </div>
              </div>

              {filteredPoolHosts.length === 0 ? (
                <p className="dash-plan-empty">
                  {copy.residentialPool.emptyPool}
                </p>
              ) : (
                <div className="dash-respool-host-list">
                  {filteredPoolHosts.map(({ host, exits: hostExits }) => {
                    const isEditingHost = editingHostId === host.id;
                    const capRatio =
                      host.monthlyCapBytes > 0
                        ? Math.min(
                            1,
                            host.monthlyUsed2xBytes / host.monthlyCapBytes,
                          )
                        : null;
                    const sourceBadge =
                      host.sourceType === "managed_host"
                        ? copy.residentialPool.hostSourceManaged
                        : host.sourceType === "external_proxy"
                          ? copy.residentialPool.hostSourceExternal
                          : copy.residentialPool.hostSourceLegacy;
                    return (
                      <article
                        key={host.id}
                        className={`dash-respool-host-card ${
                          host.isExpiringSoonWithActiveUsers
                            ? "is-expiring"
                            : ""
                        }`}
                      >
                        <div className="dash-respool-host-head">
                          <div>
                            <div className="dash-respool-host-title">
                              <strong>{host.label}</strong>
                              {host.region && (
                                <span className="dash-respool-pill is-blue">
                                  {host.region}
                                </span>
                              )}
                              <span className="dash-respool-pill">
                                {sourceBadge}
                              </span>
                              {host.vendorName && (
                                <span className="dash-respool-pill">
                                  {host.vendorName}
                                  {host.monthlyCostNote
                                    ? ` · ${host.monthlyCostNote}`
                                    : ""}
                                </span>
                              )}
                              {host.isExpiringSoonWithActiveUsers &&
                              host.daysUntilExpiry !== null ? (
                                <span className="dash-respool-pill is-danger">
                                  {copy.residentialPool.hostExpiryUrgentBadge(
                                    host.daysUntilExpiry,
                                  )}
                                </span>
                              ) : (
                                host.upstreamExpiresAt && (
                                  <span className="dash-respool-pill">
                                    {copy.residentialPool.hostExpiryNormalBadge(
                                      formatShortDate(
                                        host.upstreamExpiresAt,
                                        dateLocale,
                                      ),
                                    )}
                                  </span>
                                )
                              )}
                              {host.isIdleCandidate && (
                                <span className="dash-respool-pill is-warn">
                                  {copy.residentialPool.hostIdleRetireBadge}
                                </span>
                              )}
                            </div>
                            <div className="dash-respool-host-meta">
                              <span>
                                {copy.residentialPool.hostMonthlyTraffic(
                                  formatBytesGiB(host.monthlyUsed2xBytes),
                                  formatBytesGiB(host.monthlyUsedRawBytes),
                                  formatBytesGiB(host.monthlyCapBytes),
                                )}
                              </span>
                              {capRatio !== null && (
                                <div
                                  className={`dash-respool-host-cap-bar ${
                                    capRatio >= 0.95
                                      ? "is-danger"
                                      : capRatio >= 0.8
                                        ? "is-warn"
                                        : ""
                                  }`}
                                >
                                  <span
                                    style={{
                                      width: `${Math.round(capRatio * 100)}%`,
                                    }}
                                  />
                                </div>
                              )}
                            </div>
                          </div>

                          <button
                            type="button"
                            className="dash-traffic-mini-btn"
                            onClick={() =>
                              isEditingHost
                                ? setEditingHostId(null)
                                : openHostEditor(host)
                            }
                          >
                            {isEditingHost
                              ? copy.residentialPool.closeEditHostBtn
                              : copy.residentialPool.editHostBtn}
                          </button>
                        </div>

                        {isEditingHost && (
                          <form
                            className="dash-traffic-leg-drawer"
                            onSubmit={(e) =>
                              void handleSaveResidentialHost(e, host.id)
                            }
                          >
                            <div className="dash-traffic-grid-12">
                              <label className="dash-traffic-field dash-traffic-span-4">
                                <span className="dash-traffic-field-label">
                                  {copy.nodes.label}
                                </span>
                                <input
                                  type="text"
                                  value={hostLabelDraft}
                                  onChange={(e) =>
                                    setHostLabelDraft(e.target.value)
                                  }
                                />
                              </label>
                              <label className="dash-traffic-field dash-traffic-span-2">
                                <span className="dash-traffic-field-label">
                                  {copy.residentialPool.importRegionLabel}
                                </span>
                                <input
                                  type="text"
                                  value={hostRegionDraft}
                                  onChange={(e) =>
                                    setHostRegionDraft(e.target.value)
                                  }
                                />
                              </label>
                              <label className="dash-traffic-field dash-traffic-span-2">
                                <span className="dash-traffic-field-label">
                                  {copy.residentialPool.importVendorLabel}
                                </span>
                                <input
                                  type="text"
                                  value={hostVendorDraft}
                                  onChange={(e) =>
                                    setHostVendorDraft(e.target.value)
                                  }
                                />
                              </label>
                              <label className="dash-traffic-field dash-traffic-span-2">
                                <span className="dash-traffic-field-label">
                                  {copy.residentialPool.importCostLabel}
                                </span>
                                <input
                                  type="text"
                                  value={hostCostDraft}
                                  onChange={(e) =>
                                    setHostCostDraft(e.target.value)
                                  }
                                />
                              </label>
                              <label className="dash-traffic-field dash-traffic-span-2">
                                <span className="dash-traffic-field-label">
                                  {copy.residentialPool.importCapGiBLabel}
                                </span>
                                <input
                                  type="number"
                                  min={0}
                                  step="any"
                                  value={hostCapGiBDraft}
                                  onChange={(e) =>
                                    setHostCapGiBDraft(e.target.value)
                                  }
                                />
                              </label>
                              <label className="dash-traffic-field dash-traffic-span-3">
                                <span className="dash-traffic-field-label">
                                  {copy.residentialPool.importExpiresLabel}
                                </span>
                                <input
                                  type="date"
                                  value={hostExpiresDraft}
                                  onChange={(e) =>
                                    setHostExpiresDraft(e.target.value)
                                  }
                                />
                              </label>
                            </div>
                            <div
                              className="dash-traffic-inline-row"
                              style={{ marginTop: 10 }}
                            >
                              <button
                                type="submit"
                                className="dash-traffic-mini-btn"
                                disabled={resPoolBusy}
                              >
                                {copy.residentialPool.saveHostBtn}
                              </button>
                              <button
                                type="button"
                                className="dash-traffic-mini-btn"
                                onClick={() => setEditingHostId(null)}
                              >
                                {copy.accountCard.cancelAction}
                              </button>
                            </div>
                          </form>
                        )}

                        <div className="dash-respool-exit-grid">
                          {hostExits.map((ex) => {
                            const protoLabel =
                              ex.exitClass === "wg_carrier"
                                ? copy.residentialPool.protoWgCarrier
                                : ex.protocol === "shadowsocks"
                                  ? copy.residentialPool.protoSs2022
                                  : ex.protocol === "vless"
                                    ? copy.residentialPool.protoVless
                                    : copy.residentialPool.protoSocks;
                            const healthTone =
                              ex.healthStatus === "ok"
                                ? "is-ok"
                                : ex.healthStatus === "degraded"
                                  ? "is-warn"
                                  : ex.healthStatus === "down"
                                    ? "is-danger"
                                    : "";
                            const healthText =
                              ex.healthStatus === "ok"
                                ? copy.residentialPool.healthOk(
                                    ex.lastLatencyMs,
                                    ex.lastProbeNodeCode,
                                  )
                                : ex.healthStatus === "degraded"
                                  ? copy.residentialPool.healthDegraded(
                                      ex.consecutiveFailures,
                                    )
                                  : ex.healthStatus === "down"
                                    ? copy.residentialPool.healthDown
                                    : copy.residentialPool.healthUntested;
                            const drawerKind =
                              activeExitDrawer?.exitId === ex.id
                                ? activeExitDrawer.kind
                                : null;

                                    const usageType = ex.ipUsageType ?? "unknown";
                                    const usageLabel =
                                      usageType === "residential_isp"
                                        ? copy.residentialPool.usageResidentialIsp
                                        : usageType === "mobile_isp"
                                          ? copy.residentialPool.usageMobileIsp
                                          : usageType === "business_isp"
                                            ? copy.residentialPool.usageBusinessIsp
                                            : usageType === "hosting_dc"
                                              ? copy.residentialPool.usageHostingDc
                                              : copy.residentialPool.usageUnknown;
                                    const usageTone =
                                      usageType === "residential_isp" ||
                                      usageType === "mobile_isp"
                                        ? "is-ok"
                                        : usageType === "business_isp"
                                          ? "is-blue"
                                          : usageType === "hosting_dc"
                                            ? "is-danger"
                                            : "";
                                    const geoParts: string[] = [];
                                    for (const rawG of [
                                      ex.geoCountry,
                                      ex.geoRegion,
                                      ex.geoCity,
                                    ]) {
                                      const g = (rawG ?? "").trim();
                                      if (
                                        g &&
                                        !geoParts.some(
                                          (p) =>
                                            p.toLowerCase() === g.toLowerCase(),
                                        )
                                      ) {
                                        geoParts.push(g);
                                      }
                                    }
                                    const geoDisplay =
                                      geoParts.length > 0
                                        ? `${geoParts.join(" · ")}${
                                            ex.geoCountryCode
                                              ? ` (${ex.geoCountryCode})`
                                              : ""
                                          }`
                                        : ex.region ??
                                          copy.residentialPool.ipIntelUnchecked;
                                    const asnCarrierName =
                                      ex.asnOrg ?? ex.isp ?? null;
                                    const asnHandleSuffix =
                                      ex.asnName &&
                                      (!asnCarrierName ||
                                        !asnCarrierName
                                          .toLowerCase()
                                          .includes(ex.asnName.toLowerCase()))
                                        ? ` (${ex.asnName})`
                                        : "";

                                    return (
                                      <div
                                        key={ex.id}
                                        className={`dash-respool-exit-card ${
                                          ex.healthStatus === "down"
                                            ? "is-down"
                                            : ""
                                        } ${
                                          ex.purityStatus ===
                                          "polluted_disabled"
                                            ? "is-polluted"
                                            : ""
                                        } ${
                                          ex.isAssignable &&
                                          ex.activePrimaryAccounts.length === 0
                                            ? "is-idle"
                                            : ""
                                        }`}
                                      >
                                        <div>
                                          <div className="dash-respool-exit-top">
                                            <strong>{ex.label}</strong>
                                            <span className="dash-traffic-speed">
                                              {`2X ${formatBytesGiB(ex.monthlyUsed2xBytes)}`}
                                            </span>
                                          </div>

                                          <div
                                            className="dash-respool-badges"
                                            style={{ marginTop: 6 }}
                                          >
                                            <span
                                              className={`dash-respool-pill ${usageTone}`}
                                            >
                                              {usageLabel}
                                            </span>
                                            {ex.isProxyFlagged && (
                                              <span className="dash-respool-pill is-warn">
                                                {
                                                  copy.residentialPool
                                                    .proxyFlaggedBadge
                                                }
                                              </span>
                                            )}
                                            {(() => {
                                              const ipKey = (
                                                ex.egressIp ?? ex.connectHost
                                              )
                                                .trim()
                                                .toLowerCase();
                                              const share =
                                                ex.exitClass === "proxy" && ipKey
                                                  ? poolExitIndex.egressStats.get(
                                                      ipKey,
                                                    )
                                                  : undefined;
                                              if (!share || share.portCount <= 1) {
                                                return null;
                                              }
                                              const totalOnIp =
                                                share.primaryAccountIds.size;
                                              return (
                                                <span
                                                  className={`dash-respool-pill ${
                                                    totalOnIp > 0 ? "is-warn" : ""
                                                  }`}
                                                >
                                                  {copy.residentialPool.sameEgressPortsBadge(
                                                    share.portCount,
                                                    totalOnIp,
                                                  )}
                                                </span>
                                              );
                                            })()}
                                            <span className="dash-respool-pill is-blue">
                                              {protoLabel}
                                            </span>
                                    {ex.exitClass === "proxy" && (
                                      <span
                                        className={`dash-respool-pill ${healthTone}`}
                                        title={ex.lastProbeError ?? undefined}
                                      >
                                        {healthText}
                                      </span>
                                    )}
                                    <span
                                      className={`dash-respool-pill ${
                                        ex.allocationMode === "exclusive"
                                          ? "is-warn"
                                          : ""
                                      }`}
                                    >
                                      {ex.allocationMode === "exclusive"
                                        ? copy.residentialPool.badgeExclusive
                                        : copy.residentialPool.badgeShared(
                                            ex.activePrimaryAccounts.length,
                                            ex.maxAccounts,
                                          )}
                                    </span>
                                    {ex.purityStatus === "polluted_disabled" ? (
                                      <span className="dash-respool-pill is-danger">
                                        {copy.residentialPool.purityPolluted}
                                      </span>
                                    ) : ex.purityStatus === "standby" ? (
                                      <span className="dash-respool-pill">
                                        {copy.residentialPool.purityStandby}
                                      </span>
                                    ) : (
                                      <span className="dash-respool-pill is-ok">
                                        {copy.residentialPool.purityClean}
                                      </span>
                                    )}
                                  </div>

                                  <dl
                                    className="dash-respool-kv"
                                    style={{ marginTop: 9 }}
                                  >
                                    <dt>
                                      {copy.residentialPool.connectAddrLabel}
                                    </dt>
                                    <dd>
                                      <code>{`${ex.connectHost}:${ex.connectPort}`}</code>
                                    </dd>
                                      <dt>
                                        {copy.residentialPool.egressIpLabel}
                                      </dt>
                                      <dd>
                                        <code>
                                          {ex.egressIp
                                            ? ex.egressIp === ex.connectHost
                                              ? `${ex.egressIp} (${copy.residentialPool.egressSameAsConnect})`
                                              : ex.egressIp
                                            : copy.residentialPool
                                                .egressUnverified}
                                        </code>
                                      </dd>
                                      <dt>
                                        {copy.residentialPool.geoCityLabel}
                                      </dt>
                                      <dd>
                                        <span>{geoDisplay}</span>
                                      </dd>
                                      <dt>
                                        {copy.residentialPool.asnIspLabel}
                                      </dt>
                                      <dd>
                                        {ex.asnNumber || asnCarrierName ? (
                                          <span>
                                            {ex.asnNumber && (
                                              <code style={{ marginRight: 6 }}>
                                                {ex.asnNumber}
                                              </code>
                                            )}
                                            {asnCarrierName ?? ""}
                                            {asnHandleSuffix}
                                          </span>
                                        ) : (
                                          <span>
                                            {
                                              copy.residentialPool
                                                .ipIntelUnchecked
                                            }
                                          </span>
                                        )}
                                      </dd>
                                    <dt>
                                      {copy.residentialPool.mountedRelaysLabel}
                                    </dt>
                                    <dd>
                                      {ex.nodeMounts.length === 0 ? (
                                        <span>
                                          {copy.residentialPool.noMountedRelays}
                                        </span>
                                      ) : (
                                        <span className="dash-respool-chip-list">
                                          {ex.nodeMounts.map((m) => (
                                            <span
                                              key={m.id}
                                              className={`dash-respool-pill ${
                                                m.syncStatus ===
                                                "pending_idle_sync"
                                                  ? "is-warn"
                                                  : ""
                                              }`}
                                              title={m.outboundTag}
                                            >
                                              {`${m.nodeCode} (${m.outboundTag})`}
                                              {m.syncStatus ===
                                                "pending_idle_sync" &&
                                                ` · ${copy.residentialPool.mountPendingIdleTag}`}
                                            </span>
                                          ))}
                                        </span>
                                      )}
                                    </dd>
                                    <dt>
                                      {
                                        copy.residentialPool
                                          .mountedCustomersLabel
                                      }
                                    </dt>
                                    <dd>
                                      {ex.activePrimaryAccounts.length === 0 &&
                                      ex.activeBackupAccounts.length === 0 ? (
                                        <span style={{ color: "#10b981" }}>
                                          {
                                            copy.residentialPool
                                              .noMountedCustomers
                                          }
                                        </span>
                                      ) : (
                                        <span className="dash-respool-chip-list">
                                          {ex.activePrimaryAccounts.map((a) => (
                                            <button
                                              key={`p-${a.accountId}`}
                                              type="button"
                                              className={`dash-respool-cust-btn ${
                                                a.isCurrentlyStreaming
                                                  ? "is-live"
                                                  : ""
                                              }`}
                                              onClick={() => {
                                                setSubview("accounts");
                                                setSearchQuery(a.accountKey);
                                                setExpandedAcctIds((prev) => ({
                                                  ...prev,
                                                  [a.accountId]: true,
                                                }));
                                              }}
                                            >
                                              {a.displayName}
                                            </button>
                                          ))}
                                          {ex.activeBackupAccounts.map((a) => (
                                            <button
                                              key={`b-${a.accountId}`}
                                              type="button"
                                              className="dash-respool-cust-btn"
                                              onClick={() => {
                                                setSubview("accounts");
                                                setSearchQuery(a.accountKey);
                                                setExpandedAcctIds((prev) => ({
                                                  ...prev,
                                                  [a.accountId]: true,
                                                }));
                                              }}
                                            >
                                              {`${copy.residentialPool.backupCustomersPrefix}${a.displayName}`}
                                            </button>
                                          ))}
                                        </span>
                                      )}
                                    </dd>
                                  </dl>
                                  {ex.purityNote && (
                                    <p
                                      className="dash-usvc-meta"
                                      style={{ marginTop: 6 }}
                                    >
                                      {ex.purityNote}
                                    </p>
                                  )}
                                </div>

                                <div>
                                  <div className="dash-traffic-leg-actions">
                                    {ex.exitClass === "proxy" && (
                                      <>
                                        <button
                                          type="button"
                                          className="dash-traffic-mini-btn"
                                          disabled={resPoolProbing || resPoolBusy}
                                          onClick={() =>
                                            void handleProbeResidentialPool([
                                              ex.id,
                                            ])
                                          }
                                        >
                                          {copy.residentialPool.probeOneBtn}
                                        </button>
                                        {ex.protocol === "socks" && (
                                          <button
                                            type="button"
                                            className="dash-traffic-mini-btn"
                                            disabled={resPoolBusy}
                                            onClick={() =>
                                              void handleDetectExitEgressIp(
                                                ex.id,
                                              )
                                            }
                                          >
                                            {copy.residentialPool.detectIpBtn}
                                          </button>
                                        )}
                                        <button
                                          type="button"
                                          className={`dash-traffic-mini-btn ${
                                            drawerKind === "sync"
                                              ? "is-active"
                                              : ""
                                          }`}
                                          disabled={resPoolBusy}
                                          onClick={() =>
                                            openExitDrawer(ex, "sync")
                                          }
                                        >
                                          {copy.residentialPool.syncNodesBtn}
                                        </button>
                                        <button
                                          type="button"
                                          className={`dash-traffic-mini-btn ${
                                            drawerKind === "replace"
                                              ? "is-active"
                                              : ""
                                          }`}
                                          disabled={resPoolBusy}
                                          onClick={() =>
                                            openExitDrawer(ex, "replace")
                                          }
                                        >
                                          {copy.residentialPool.replaceExitBtn}
                                        </button>
                                      </>
                                    )}
                                    <button
                                      type="button"
                                      className="dash-traffic-mini-btn"
                                      disabled={
                                        resPoolInspectingIp || resPoolBusy
                                      }
                                      onClick={() =>
                                        void handleInspectResidentialIpIntel({
                                          exitIds: [ex.id],
                                          probeSocksEgress:
                                            ex.exitClass === "proxy" &&
                                            ex.protocol === "socks",
                                        })
                                      }
                                    >
                                      {copy.residentialPool.inspectOneBtn}
                                    </button>
                                    <button
                                      type="button"
                                      className={`dash-traffic-mini-btn ${
                                        drawerKind === "edit" ? "is-active" : ""
                                      }`}
                                      disabled={resPoolBusy}
                                      onClick={() => openExitDrawer(ex, "edit")}
                                    >
                                      {copy.residentialPool.editExitBtn}
                                    </button>
                                    {ex.activePrimaryAccounts.length === 0 &&
                                      ex.activeBackupAccounts.length === 0 && (
                                        <button
                                          type="button"
                                          className="dash-traffic-mini-btn is-danger"
                                          disabled={resPoolBusy}
                                          onClick={() =>
                                            openExitDrawer(ex, "delete")
                                          }
                                        >
                                          {copy.residentialPool.deleteExitBtn}
                                        </button>
                                      )}
                                  </div>

                                  {drawerKind === "sync" && (
                                    <div className="dash-traffic-leg-drawer">
                                      <p>
                                        {copy.residentialPool.syncNodesTitle}
                                      </p>
                                      <div className="dash-respool-node-check-grid">
                                        {(overview?.nodes ?? []).map((n) => {
                                          const checked =
                                            syncSelectedNodeIds.includes(n.id);
                                          return (
                                            <label
                                              key={n.id}
                                              className="dash-traffic-check-row"
                                            >
                                              <input
                                                type="checkbox"
                                                checked={checked}
                                                onChange={(e) =>
                                                  setSyncSelectedNodeIds(
                                                    (prev) =>
                                                      e.target.checked
                                                        ? [...prev, n.id]
                                                        : prev.filter(
                                                            (id) => id !== n.id,
                                                          ),
                                                  )
                                                }
                                              />
                                              <span>
                                                {`${n.code} (${n.region ?? n.label})`}
                                              </span>
                                            </label>
                                          );
                                        })}
                                      </div>
                                      <div className="dash-traffic-inline-row">
                                        <button
                                          type="button"
                                          className="dash-traffic-mini-btn"
                                          disabled={
                                            resPoolBusy ||
                                            syncSelectedNodeIds.length === 0
                                          }
                                          onClick={() =>
                                            void handleSyncExitNodes(ex.id)
                                          }
                                        >
                                          {
                                            copy.residentialPool
                                              .confirmSyncNodesBtn
                                          }
                                        </button>
                                        <button
                                          type="button"
                                          className="dash-traffic-mini-btn"
                                          onClick={() =>
                                            setActiveExitDrawer(null)
                                          }
                                        >
                                          {copy.accountCard.cancelAction}
                                        </button>
                                      </div>
                                    </div>
                                  )}

                                  {drawerKind === "replace" && (
                                    <form
                                      className="dash-traffic-leg-drawer"
                                      onSubmit={(e) =>
                                        void handleReplaceExitEndpoint(
                                          e,
                                          ex.id,
                                        )
                                      }
                                    >
                                      <p>{copy.residentialPool.replaceTitle}</p>
                                      <div className="dash-traffic-grid-12">
                                        <label className="dash-traffic-field dash-traffic-span-4">
                                          <span className="dash-traffic-field-label">
                                            {
                                              copy.residentialPool
                                                .replaceProtoLabel
                                            }
                                          </span>
                                          <select
                                            value={replaceProto}
                                            onChange={(e) =>
                                              setReplaceProto(
                                                e.target.value as
                                                  | "socks"
                                                  | "shadowsocks",
                                              )
                                            }
                                          >
                                            <option value="shadowsocks">
                                              {copy.residentialPool.protoSs2022}
                                            </option>
                                            <option value="socks">
                                              {copy.residentialPool.protoSocks}
                                            </option>
                                          </select>
                                        </label>
                                        <label className="dash-traffic-field dash-traffic-span-5">
                                          <span className="dash-traffic-field-label">
                                            {
                                              copy.residentialPool
                                                .replaceHostLabel
                                            }
                                          </span>
                                          <input
                                            type="text"
                                            value={replaceHost}
                                            onChange={(e) =>
                                              setReplaceHost(e.target.value)
                                            }
                                          />
                                        </label>
                                        <label className="dash-traffic-field dash-traffic-span-3">
                                          <span className="dash-traffic-field-label">
                                            {
                                              copy.residentialPool
                                                .replacePortLabel
                                            }
                                          </span>
                                          <input
                                            type="number"
                                            min={1}
                                            max={65535}
                                            value={replacePort}
                                            onChange={(e) =>
                                              setReplacePort(e.target.value)
                                            }
                                          />
                                        </label>
                                        {replaceProto === "socks" && (
                                          <label className="dash-traffic-field dash-traffic-span-5">
                                            <span className="dash-traffic-field-label">
                                              {
                                                copy.residentialPool
                                                  .replaceUserLabel
                                              }
                                            </span>
                                            <input
                                              type="text"
                                              autoComplete="off"
                                              value={replaceUsername}
                                              onChange={(e) =>
                                                setReplaceUsername(
                                                  e.target.value,
                                                )
                                              }
                                            />
                                          </label>
                                        )}
                                        <label className="dash-traffic-field dash-traffic-span-7">
                                          <span className="dash-traffic-field-label">
                                            {
                                              copy.residentialPool
                                                .replacePassLabel
                                            }
                                          </span>
                                          <input
                                            type="text"
                                            autoComplete="off"
                                            className="dash-traffic-masked-secret"
                                            value={replaceSecret}
                                            onChange={(e) =>
                                              setReplaceSecret(e.target.value)
                                            }
                                          />
                                        </label>
                                      </div>
                                      <div
                                        className="dash-traffic-inline-row"
                                        style={{ marginTop: 10 }}
                                      >
                                        <button
                                          type="submit"
                                          className="dash-traffic-mini-btn"
                                          disabled={resPoolBusy}
                                        >
                                          {
                                            copy.residentialPool
                                              .confirmReplaceBtn
                                          }
                                        </button>
                                        <button
                                          type="button"
                                          className="dash-traffic-mini-btn"
                                          onClick={() =>
                                            setActiveExitDrawer(null)
                                          }
                                        >
                                          {copy.accountCard.cancelAction}
                                        </button>
                                      </div>
                                    </form>
                                  )}

                                  {drawerKind === "edit" && (
                                    <form
                                      className="dash-traffic-leg-drawer"
                                      onSubmit={(e) =>
                                        void handleSaveExitMeta(e, ex.id)
                                      }
                                    >
                                      <div className="dash-traffic-grid-12">
                                        <label className="dash-traffic-field dash-traffic-span-5">
                                          <span className="dash-traffic-field-label">
                                            {copy.nodes.label}
                                          </span>
                                          <input
                                            type="text"
                                            value={editExitLabel}
                                            onChange={(e) =>
                                              setEditExitLabel(e.target.value)
                                            }
                                          />
                                        </label>
                                        <label className="dash-traffic-field dash-traffic-span-3">
                                          <span className="dash-traffic-field-label">
                                            {
                                              copy.residentialPool
                                                .importRegionLabel
                                            }
                                          </span>
                                          <input
                                            type="text"
                                            value={editExitRegion}
                                            onChange={(e) =>
                                              setEditExitRegion(e.target.value)
                                            }
                                          />
                                        </label>
                                        <label className="dash-traffic-field dash-traffic-span-4">
                                          <span className="dash-traffic-field-label">
                                            {copy.residentialPool.egressIpLabel}
                                          </span>
                                          <input
                                            type="text"
                                            value={editExitEgressIp}
                                            onChange={(e) =>
                                              setEditExitEgressIp(
                                                e.target.value,
                                              )
                                            }
                                          />
                                        </label>
                                        <label className="dash-traffic-field dash-traffic-span-5">
                                          <span className="dash-traffic-field-label">
                                            {
                                              copy.residentialPool
                                                .importAllocLabel
                                            }
                                          </span>
                                          <select
                                            value={editExitAlloc}
                                            onChange={(e) =>
                                              setEditExitAlloc(
                                                e.target
                                                  .value as AdminResidentialAllocationMode,
                                              )
                                            }
                                          >
                                            <option value="exclusive">
                                              {
                                                copy.residentialPool
                                                  .allocExclusive
                                              }
                                            </option>
                                            <option value="shared">
                                              {copy.residentialPool.allocShared}
                                            </option>
                                          </select>
                                        </label>
                                        {editExitAlloc === "shared" && (
                                          <label className="dash-traffic-field dash-traffic-span-2">
                                            <span className="dash-traffic-field-label">
                                              {
                                                copy.residentialPool
                                                  .importMaxAcctsLabel
                                              }
                                            </span>
                                            <input
                                              type="number"
                                              min={2}
                                              max={500}
                                              value={editExitMaxAccts}
                                              onChange={(e) =>
                                                setEditExitMaxAccts(
                                                  e.target.value,
                                                )
                                              }
                                            />
                                          </label>
                                        )}
                                        <label className="dash-traffic-field dash-traffic-span-5">
                                          <span className="dash-traffic-field-label">
                                            {copy.residentialPool.purityClean}
                                          </span>
                                          <select
                                            value={editExitPurity}
                                            onChange={(e) =>
                                              setEditExitPurity(
                                                e.target
                                                  .value as AdminResidentialPurityStatus,
                                              )
                                            }
                                          >
                                            <option value="clean">
                                              {copy.residentialPool.purityClean}
                                            </option>
                                            <option value="polluted_disabled">
                                              {
                                                copy.residentialPool
                                                  .purityPolluted
                                              }
                                            </option>
                                            <option value="standby">
                                              {
                                                copy.residentialPool
                                                  .purityStandby
                                              }
                                            </option>
                                          </select>
                                        </label>
                                        <label className="dash-traffic-field dash-traffic-span-12">
                                          <span className="dash-traffic-field-label">
                                            {
                                              copy.residentialPool
                                                .purityNoteLabel
                                            }
                                          </span>
                                          <input
                                            type="text"
                                            value={editExitPurityNote}
                                            placeholder={
                                              copy.residentialPool
                                                .purityNotePlaceholder
                                            }
                                            onChange={(e) =>
                                              setEditExitPurityNote(
                                                e.target.value,
                                              )
                                            }
                                          />
                                        </label>
                                      </div>
                                      <div
                                        className="dash-traffic-inline-row"
                                        style={{ marginTop: 10 }}
                                      >
                                        <button
                                          type="submit"
                                          className="dash-traffic-mini-btn"
                                          disabled={resPoolBusy}
                                        >
                                          {
                                            copy.residentialPool
                                              .saveExitMetaBtn
                                          }
                                        </button>
                                        <button
                                          type="button"
                                          className="dash-traffic-mini-btn"
                                          onClick={() =>
                                            setActiveExitDrawer(null)
                                          }
                                        >
                                          {copy.accountCard.cancelAction}
                                        </button>
                                      </div>
                                    </form>
                                  )}

                                  {drawerKind === "delete" && (
                                    <div className="dash-traffic-leg-drawer">
                                      <p>
                                        {
                                          copy.residentialPool
                                            .confirmDeleteExitPrompt
                                        }
                                      </p>
                                      <div className="dash-traffic-inline-row">
                                        <button
                                          type="button"
                                          className="dash-traffic-mini-btn is-danger"
                                          disabled={resPoolBusy}
                                          onClick={() =>
                                            void handleDeleteExit(ex.id)
                                          }
                                        >
                                          {
                                            copy.residentialPool
                                              .confirmDeleteExitBtn
                                          }
                                        </button>
                                        <button
                                          type="button"
                                          className="dash-traffic-mini-btn"
                                          onClick={() =>
                                            setActiveExitDrawer(null)
                                          }
                                        >
                                          {copy.accountCard.cancelAction}
                                        </button>
                                      </div>
                                    </div>
                                  )}
                                </div>
                              </div>
                            );
                          })}
                        </div>
                      </article>
                    );
                  })}
                </div>
              )}
            </div>
          )}

          {subview === "nodes" && (
            <div>
              <div className="dash-traffic-nodes-topbar">
                <p className="dash-usvc-lead">{copy.nodes.lead}</p>
                {(overview?.nodes ?? []).length > 0 && (
                  <button
                    type="button"
                    className={
                      showCreateNodeForm
                        ? "dash-traffic-btn-secondary"
                        : "dash-primary-link"
                    }
                    onClick={() => setShowCreateNodeForm((v) => !v)}
                  >
                    {showCreateNodeForm
                      ? copy.nodes.hideAddNodeBtn
                      : copy.nodes.showAddNodeBtn}
                  </button>
                )}
              </div>
              {(showCreateNodeForm || (overview?.nodes ?? []).length === 0) && (
                <form
                  className="dash-traffic-form-card"
                  onSubmit={(e) => void handleCreateNode(e)}
                >
                <div className="dash-traffic-grid-12">
                  <label className="dash-traffic-field dash-traffic-span-4">
                    <span className="dash-traffic-field-label">
                      {copy.nodes.code}
                    </span>
                    <input
                      type="text"
                      value={nodeCode}
                      maxLength={32}
                      required
                      disabled={creatingNode}
                      onChange={(e) => setNodeCode(e.target.value)}
                    />
                  </label>
                  <label className="dash-traffic-field dash-traffic-span-4">
                    <span className="dash-traffic-field-label">
                      {copy.nodes.label}
                    </span>
                    <input
                      type="text"
                      value={nodeLabel}
                      maxLength={80}
                      required
                      disabled={creatingNode}
                      onChange={(e) => setNodeLabel(e.target.value)}
                    />
                  </label>
                  <label className="dash-traffic-field dash-traffic-span-4">
                    <span className="dash-traffic-field-label">
                      {copy.nodes.region}
                    </span>
                    <input
                      type="text"
                      value={nodeRegion}
                      maxLength={80}
                      placeholder={copy.nodes.regionPlaceholder}
                      disabled={creatingNode}
                      onChange={(e) => setNodeRegion(e.target.value)}
                    />
                  </label>
                  <label className="dash-traffic-field dash-traffic-span-4">
                    <span className="dash-traffic-field-label">
                      {copy.nodes.relayDomain}
                    </span>
                    <input
                      type="text"
                      value={nodeRelayDomain}
                      maxLength={120}
                      placeholder={copy.nodes.relayDomainPlaceholder}
                      disabled={creatingNode}
                      onChange={(e) => setNodeRelayDomain(e.target.value)}
                    />
                  </label>
                  <label className="dash-traffic-field dash-traffic-span-4">
                    <span className="dash-traffic-field-label">
                      {copy.nodes.relayIp}
                    </span>
                    <input
                      type="text"
                      value={nodeRelayIp}
                      maxLength={64}
                      placeholder={copy.nodes.relayIpPlaceholder}
                      disabled={creatingNode}
                      onChange={(e) => setNodeRelayIp(e.target.value)}
                    />
                  </label>
                  <label className="dash-traffic-field dash-traffic-span-4">
                    <span className="dash-traffic-field-label">
                      {copy.nodes.multiplier}
                    </span>
                    <select
                      value={nodeMultiplier}
                      disabled={creatingNode}
                      onChange={(e) =>
                        setNodeMultiplier(e.target.value === "1" ? 1 : 2)
                      }
                    >
                      <option value={2}>{copy.nodes.mult2x}</option>
                      <option value={1}>{copy.nodes.mult1x}</option>
                    </select>
                  </label>
                  <label className="dash-traffic-field dash-traffic-span-7">
                    <span className="dash-traffic-field-label">
                      {copy.nodes.baseUrl}
                    </span>
                    <input
                      type="url"
                      autoComplete="off"
                      spellCheck={false}
                      data-1p-ignore="true"
                      data-lpignore="true"
                      value={nodeBaseUrl}
                      required
                      disabled={creatingNode}
                      onChange={(e) => setNodeBaseUrl(e.target.value)}
                    />
                  </label>
                  <label className="dash-traffic-field dash-traffic-span-5">
                    <span className="dash-traffic-field-label">
                      {copy.nodes.apiToken}
                    </span>
                    <input
                      type="text"
                      className="dash-traffic-masked-secret"
                      autoComplete="off"
                      spellCheck={false}
                      data-1p-ignore="true"
                      data-lpignore="true"
                      value={nodeApiToken}
                      required
                      disabled={creatingNode}
                      onChange={(e) => setNodeApiToken(e.target.value)}
                    />
                  </label>
                </div>
                <div className="dash-traffic-form-foot">
                  <button
                    type="submit"
                    className="dash-primary-link"
                    disabled={creatingNode}
                  >
                    {creatingNode ? copy.nodes.adding : copy.nodes.addNode}
                  </button>
                  {(overview?.nodes ?? []).length > 0 && (
                    <button
                      type="button"
                      className="dash-usvc-ghost"
                      onClick={() => setShowCreateNodeForm(false)}
                    >
                      {copy.accountCard.cancelAction}
                    </button>
                  )}
                </div>
              </form>
              )}

              {(overview?.nodes ?? []).length === 0 ? (
                <p className="dash-plan-empty">{copy.nodes.empty}</p>
              ) : (
                <div className="dash-plan-cards dash-traffic-nodes-cards">
                  {(overview?.nodes ?? []).map((node) => {
                    const isEditingNode = editingNodeId === node.id;
                    const isConfirmingNodeDel = confirmDeleteNodeId === node.id;
                    const isConfirmingRollback = confirmRollbackNodeId === node.id;
                    const isNodeRouteBusy = busyNodeRouteId === node.id;
                    const nodeExits = node.exitGroups ?? [];
                    const pendingCount = node.pendingRouteCount ?? 0;
                    return (
                      <div key={node.id} className="dash-plan-card">
                        <div className="dash-plan-card-head">
                          <strong>
                            {node.label} (<code>{node.code}</code>)
                          </strong>
                          <div className="dash-traffic-card-badges">
                            <span
                              className={`dash-tag ${
                                node.hasActiveStream ? "is-warn" : "is-handled"
                              }`}
                              title={
                                node.hasActiveStream
                                  ? copy.nodes.streamBusyBadge(
                                      node.activeStreamSummary ?? "Live",
                                    )
                                  : copy.nodes.streamIdleBadge
                              }
                            >
                              {node.hasActiveStream
                                ? copy.nodes.streamBusyCompact
                                : copy.nodes.streamIdleBadge}
                            </span>
                            {pendingCount > 0 && (
                              <span className="dash-tag is-warn">
                                {copy.nodes.pendingRoutesBadge(pendingCount)}
                              </span>
                            )}
                            <span
                              className={`dash-tag ${
                                node.lastSyncStatus === "ok"
                                  ? "is-handled"
                                  : node.lastSyncStatus === "error"
                                    ? "is-warn"
                                    : ""
                              }`}
                            >
                              {node.lastSyncStatus === "ok"
                                ? copy.nodes.syncOk
                                : node.lastSyncStatus === "error"
                                  ? copy.nodes.syncError
                                  : copy.nodes.syncNever}
                            </span>
                          </div>
                        </div>
                        <dl
                          className="dash-traffic-kv-rows"
                          style={{ margin: "8px 0 6px" }}
                        >
                          <dt>{copy.accountCard.kvRegionLabel}</dt>
                          <dd>{node.region ?? copy.accountCard.kvRegionUnset}</dd>
                          <dt>{copy.accountCard.kvDomainLabel}</dt>
                          <dd>
                            <code>
                              {node.relayDomain ?? copy.accountCard.kvDomainDirectIp}
                            </code>
                          </dd>
                          <dt>{copy.accountCard.kvIpLabel}</dt>
                          <dd>
                            <code>
                              {node.relayIp ??
                                node.relayHost ??
                                copy.accountCard.kvIpUnset}
                            </code>
                          </dd>
                        </dl>
                        <p className="dash-plan-card-path">
                          {node.maskedBaseUrl} · {node.billingMultiplier}X ·{" "}
                          {copy.nodes.bindingsCount(node.bindingCount)}
                          {node.lastSyncedAt !== null &&
                            ` · ${formatDateTime(node.lastSyncedAt, dateLocale)}`}
                        </p>
                        {node.lastSyncError !== null && (
                          <p className="dash-inline-error">{node.lastSyncError}</p>
                        )}
                        {nodeTestMsg[node.id] !== undefined && (
                          <p className="dash-usvc-meta" role="status">
                            {nodeTestMsg[node.id]}
                          </p>
                        )}

                        <div className="dash-traffic-node-exits">
                          <div className="dash-traffic-legs-head">
                            <strong>
                              {copy.nodes.nodeExitsHeading(nodeExits.length)}
                            </strong>
                            {nodeExits.length > 3 && (
                              <button
                                type="button"
                                className="dash-traffic-mini-btn"
                                onClick={() =>
                                  setExpandedNodeExitIds((prev) => ({
                                    ...prev,
                                    [node.id]: !prev[node.id],
                                  }))
                                }
                              >
                                {expandedNodeExitIds[node.id]
                                  ? copy.nodes.collapseNodeExitsBtn
                                  : copy.nodes.showAllNodeExitsBtn(
                                      nodeExits.length,
                                    )}
                              </button>
                            )}
                          </div>
                          {nodeExits.length === 0 ? (
                            <p className="dash-usvc-meta">
                              {copy.nodes.nodeExitsEmpty}
                            </p>
                          ) : (
                            <ul>
                              {(expandedNodeExitIds[node.id]
                                ? nodeExits
                                : nodeExits.slice(0, 3)
                              ).map((ex) => {
                                const rawTags = [
                                  ex.liveTag,
                                  ex.appTag,
                                  ex.wgTag,
                                ].filter((x): x is string => Boolean(x));
                                const nodePoolEx = poolExitIndex.resolveExit({
                                  nodeId: node.id,
                                  outboundTag: rawTags[0] ?? null,
                                  exitKey: ex.exitKey,
                                  ip: ex.exitIp ?? ex.targetHost,
                                });
                                const nodeUsageBadge =
                                  poolExitIndex.formatUsageBadge(nodePoolEx);
                                const nodeGeo =
                                  poolExitIndex.formatGeo(nodePoolEx);
                                return (
                                  <li key={ex.exitKey} className="is-compact-row">
                                    <span>
                                      <strong>{ex.displayLabel}</strong>
                                      {nodeUsageBadge && (
                                        <span
                                          className={`dash-respool-pill ${nodeUsageBadge.tone}`}
                                          style={{ marginLeft: 6 }}
                                        >
                                          {nodeUsageBadge.label}
                                        </span>
                                      )}
                                      {(nodePoolEx?.asnNumber || nodeGeo) && (
                                        <span
                                          className="dash-traffic-meta-chip"
                                          style={{ marginLeft: 6 }}
                                        >
                                          {[nodePoolEx?.asnNumber, nodeGeo]
                                            .filter(Boolean)
                                            .join(" · ")}
                                        </span>
                                      )}
                                      {rawTags.length > 0 && (
                                        <span
                                          className="dash-traffic-meta-chip"
                                          title={rawTags.join(" · ")}
                                        >
                                          {copy.nodes.exitChannelsBadge(
                                            rawTags.length,
                                          )}
                                        </span>
                                      )}
                                    </span>
                                    <span>
                                      {ex.primaryAccountCount === 0 ? (
                                        <span className="dash-tag is-handled">
                                          {copy.accountCard.exitIdleBadge}
                                        </span>
                                      ) : (
                                        <span
                                          className={`dash-tag ${
                                            ex.primaryAccountCount >= 2
                                              ? "is-warn"
                                              : "is-accent"
                                          }`}
                                          title={`${copy.accountCard.exitPrimarySummary(ex.primaryAccountCount)}${
                                            ex.primaryAccountNames.length > 0
                                              ? `: ${ex.primaryAccountNames.join(listSep)}`
                                              : ""
                                          }`}
                                        >
                                          {`${copy.accountCard.exitPrimarySummary(ex.primaryAccountCount)}${
                                            ex.primaryAccountNames.length > 0
                                              ? `: ${ex.primaryAccountNames.join(listSep)}`
                                              : ""
                                          }`}
                                        </span>
                                      )}{" "}
                                      {ex.backupAccountCount > 0 && (
                                        <span
                                          className="dash-tag"
                                          title={`${copy.accountCard.exitBackupSummary(ex.backupAccountCount)}: ${ex.backupAccountNames.join(listSep)}`}
                                        >
                                          {`${copy.accountCard.exitBackupSummary(ex.backupAccountCount)}: ${ex.backupAccountNames.join(listSep)}`}
                                        </span>
                                      )}
                                    </span>
                                  </li>
                                );
                              })}
                            </ul>
                          )}
                        </div>

                        <div className="dash-traffic-actions-bar">
                          <div className="dash-traffic-actions-group">
                            <button
                              type="button"
                              onClick={() => void handleOpenNodePanel(node.id)}
                            >
                              {copy.nodes.openPanel}
                            </button>
                            <button
                              type="button"
                              disabled={testingNodeId === node.id}
                              onClick={() => void handleTestNode(node.id)}
                            >
                              {testingNodeId === node.id
                                ? copy.nodes.testing
                                : copy.nodes.testConn}
                            </button>
                            <button
                              type="button"
                              onClick={() =>
                                isEditingNode
                                  ? setEditingNodeId(null)
                                  : openNodeEditor(node)
                              }
                            >
                              {isEditingNode
                                ? copy.nodes.closeEditNode
                                : copy.nodes.editNode}
                            </button>
                            {pendingCount > 0 && (
                              <button
                                type="button"
                                disabled={isNodeRouteBusy || Boolean(node.hasActiveStream)}
                                onClick={() =>
                                  void handleApplyPendingNodeRoutes(node.id)
                                }
                              >
                                {isNodeRouteBusy
                                  ? copy.nodes.applyingPendingRoutes
                                  : copy.nodes.applyPendingRoutesBtn(pendingCount)}
                              </button>
                            )}
                            {node.latestSnapshotAt !== null &&
                              node.latestSnapshotAt !== undefined && (
                                <button
                                  type="button"
                                  disabled={isNodeRouteBusy || Boolean(node.hasActiveStream)}
                                  onClick={() =>
                                    setConfirmRollbackNodeId(
                                      isConfirmingRollback ? null : node.id,
                                    )
                                  }
                                >
                                  {copy.nodes.rollbackRoutingBtn}
                                </button>
                              )}
                          </div>
                          <div className="dash-traffic-actions-group">
                            <button
                              type="button"
                              onClick={() =>
                                void handleToggleNodeEnable(
                                  node.id,
                                  !node.isEnabled,
                                )
                              }
                            >
                              {node.isEnabled
                                ? copy.nodes.disableNode
                                : copy.nodes.enableNode}
                            </button>
                            <button
                              type="button"
                              className="is-danger-outline"
                              disabled={node.bindingCount > 0}
                              title={
                                node.bindingCount > 0
                                  ? copy.nodes.deleteNodeBlockedHint(
                                      node.bindingCount,
                                    )
                                  : undefined
                              }
                              onClick={() =>
                                setConfirmDeleteNodeId(
                                  isConfirmingNodeDel ? null : node.id,
                                )
                              }
                            >
                              {copy.nodes.deleteNode}
                            </button>
                          </div>
                        </div>

                        <small className="dash-traffic-node-foot-note">
                          {node.bindingCount > 0
                            ? copy.nodes.deleteNodeBlockedHint(node.bindingCount)
                            : copy.nodes.noBindingsSafeEditHint}
                        </small>

                        {isConfirmingRollback &&
                          node.latestSnapshotAt !== null &&
                          node.latestSnapshotAt !== undefined && (
                            <div className="dash-traffic-danger-box">
                              <p>
                                {copy.nodes.confirmRollbackPrompt(
                                  formatDateTime(node.latestSnapshotAt, dateLocale),
                                )}
                              </p>
                              <div className="dash-traffic-inline-row">
                                <button
                                  type="button"
                                  className="dash-traffic-danger-btn"
                                  disabled={isNodeRouteBusy}
                                  onClick={() =>
                                    void handleRollbackNodeRouting(node.id)
                                  }
                                >
                                  {copy.nodes.confirmRollbackBtn}
                                </button>
                                <button
                                  type="button"
                                  className="dash-usvc-ghost"
                                  onClick={() => setConfirmRollbackNodeId(null)}
                                >
                                  {copy.accountCard.cancelAction}
                                </button>
                              </div>
                            </div>
                          )}

                        {isConfirmingNodeDel && node.bindingCount === 0 && (
                          <div className="dash-traffic-danger-box">
                            <div className="dash-traffic-inline-row">
                              <button
                                type="button"
                                className="dash-traffic-danger-btn"
                                onClick={() => void handleDeleteNode(node.id)}
                              >
                                {copy.nodes.confirmDeleteNode}
                              </button>
                              <button
                                type="button"
                                className="dash-usvc-ghost"
                                onClick={() => setConfirmDeleteNodeId(null)}
                              >
                                {copy.accountCard.cancelAction}
                              </button>
                            </div>
                          </div>
                        )}

                        {isEditingNode && (
                          <form
                            className="dash-usvc-open"
                            autoComplete="off"
                            onSubmit={(e) => void handleSaveNodeEdit(e, node.id)}
                          >
                            <div className="dash-traffic-grid-12">
                              <label className="dash-traffic-field dash-traffic-span-12">
                                <span className="dash-traffic-field-label">
                                  {copy.nodes.label}
                                </span>
                                <input
                                  type="text"
                                  autoComplete="off"
                                  value={editNodeLabel}
                                  required
                                  onChange={(e) => setEditNodeLabel(e.target.value)}
                                />
                              </label>
                              <label className="dash-traffic-field dash-traffic-span-7">
                                <span className="dash-traffic-field-label">
                                  {copy.nodes.region}
                                </span>
                                <input
                                  type="text"
                                  autoComplete="off"
                                  value={editNodeRegion}
                                  maxLength={80}
                                  placeholder={copy.nodes.regionPlaceholder}
                                  onChange={(e) =>
                                    setEditNodeRegion(e.target.value)
                                  }
                                />
                              </label>
                              <label className="dash-traffic-field dash-traffic-span-5">
                                <span className="dash-traffic-field-label">
                                  {copy.nodes.multiplier}
                                </span>
                                <select
                                  value={editNodeMult}
                                  onChange={(e) =>
                                    setEditNodeMult(
                                      e.target.value === "1" ? 1 : 2,
                                    )
                                  }
                                >
                                  <option value={2}>{copy.nodes.mult2x}</option>
                                  <option value={1}>{copy.nodes.mult1x}</option>
                                </select>
                              </label>
                              <label className="dash-traffic-field dash-traffic-span-7">
                                <span className="dash-traffic-field-label">
                                  {copy.nodes.relayDomain}
                                </span>
                                <input
                                  type="text"
                                  autoComplete="off"
                                  value={editNodeRelayDomain}
                                  maxLength={120}
                                  placeholder={copy.nodes.relayDomainPlaceholder}
                                  onChange={(e) =>
                                    setEditNodeRelayDomain(e.target.value)
                                  }
                                />
                              </label>
                              <label className="dash-traffic-field dash-traffic-span-5">
                                <span className="dash-traffic-field-label">
                                  {copy.nodes.relayIp}
                                </span>
                                <input
                                  type="text"
                                  autoComplete="off"
                                  value={editNodeRelayIp}
                                  maxLength={64}
                                  placeholder={copy.nodes.relayIpPlaceholder}
                                  onChange={(e) =>
                                    setEditNodeRelayIp(e.target.value)
                                  }
                                />
                              </label>
                              <div className="dash-traffic-span-12 dash-traffic-cred-strip">
                                <span>{copy.nodes.savedCredsHint}</span>
                                <button
                                  type="button"
                                  className="dash-traffic-mini-btn"
                                  onClick={() => {
                                    setEditNodeRotateAuth((v) => !v);
                                    setEditNodeUrl("");
                                    setEditNodeToken("");
                                  }}
                                >
                                  {editNodeRotateAuth
                                    ? copy.nodes.cancelRotateCredsBtn
                                    : copy.nodes.rotateCredsBtn}
                                </button>
                              </div>
                              {editNodeRotateAuth && (
                                <>
                                  <label className="dash-traffic-field dash-traffic-span-12">
                                    <span className="dash-traffic-field-label">
                                      {copy.nodes.baseUrl}
                                    </span>
                                    <input
                                      type="url"
                                      autoComplete="off"
                                      spellCheck={false}
                                      data-1p-ignore="true"
                                      data-lpignore="true"
                                      value={editNodeUrl}
                                      placeholder={
                                        copy.nodes.baseUrlEditPlaceholder
                                      }
                                      onChange={(e) =>
                                        setEditNodeUrl(e.target.value)
                                      }
                                    />
                                  </label>
                                  <label className="dash-traffic-field dash-traffic-span-12">
                                    <span className="dash-traffic-field-label">
                                      {copy.nodes.apiToken}
                                    </span>
                                    <input
                                      type="text"
                                      className="dash-traffic-masked-secret"
                                      autoComplete="off"
                                      spellCheck={false}
                                      data-1p-ignore="true"
                                      data-lpignore="true"
                                      value={editNodeToken}
                                      placeholder={
                                        copy.nodes.apiTokenEditPlaceholder
                                      }
                                      onChange={(e) =>
                                        setEditNodeToken(e.target.value)
                                      }
                                    />
                                  </label>
                                </>
                              )}
                            </div>
                            <div className="dash-usvc-foot">
                              <button type="submit" className="dash-primary-link">
                                {copy.nodes.saveNodeEdit}
                              </button>
                              <button
                                type="button"
                                className="dash-usvc-ghost"
                                onClick={() => setEditingNodeId(null)}
                              >
                                {copy.accountCard.cancelAction}
                              </button>
                            </div>
                          </form>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}

          {subview === "import" && (
            <div>
              <p className="dash-usvc-lead">{copy.scan.lead}</p>
              <div className="dash-traffic-scan-toolbar">
                <button
                  type="button"
                  className="dash-primary-link"
                  disabled={scanning || (overview?.nodes.length ?? 0) === 0}
                  onClick={() => void handleRunScan()}
                >
                  {scanning ? copy.scan.scanning : copy.scan.startScan}
                </button>
                {scanResult !== null && scanResult.candidates.length > 0 && (
                  <>
                    <button
                      type="button"
                      className="dash-traffic-btn-secondary"
                      onClick={() =>
                        setCandidateEdits((prev) =>
                          Object.fromEntries(
                            Object.entries(prev).map(([id, item]) => {
                              const cand = scanResult.candidates.find(
                                (c) => c.candidateId === id,
                              );
                              const flagged =
                                cand !== undefined &&
                                (cand.warnings.includes("multi_node_same_key") ||
                                  cand.warnings.includes("possible_legacy_leg"));
                              return [id, { ...item, selected: !flagged }];
                            }),
                          ),
                        )
                      }
                    >
                      {copy.scan.selectAllSafe}
                    </button>
                    <button
                      type="button"
                      className="dash-traffic-btn-secondary"
                      onClick={() =>
                        setCandidateEdits((prev) =>
                          Object.fromEntries(
                            Object.entries(prev).map(([id, item]) => [
                              id,
                              { ...item, selected: false },
                            ]),
                          ),
                        )
                      }
                    >
                      {copy.scan.clearSelection}
                    </button>
                  </>
                )}
              </div>

              {scanResult !== null && (
                <div>
                  <p className="dash-order-notice" role="status">
                    {copy.scan.summary(
                      scanResult.scannedNodes,
                      scanResult.filteredDisabledInboundClients,
                      scanResult.filteredProbeClients,
                      scanResult.skippedAlreadyBoundClients,
                    )}
                  </p>
                  {scanResult.nodeErrors.map((ne) => (
                    <p key={ne.nodeId} className="dash-inline-error">
                      {ne.nodeCode}: {ne.error}
                    </p>
                  ))}

                  {scanResult.candidates.length === 0 ? (
                    <p className="dash-plan-empty">{copy.scan.emptyScan}</p>
                  ) : (
                    <>
                      <div
                        className="dash-traffic-check-list"
                        style={{ marginBottom: 14 }}
                      >
                        <label className="dash-traffic-check-row">
                          <input
                            type="checkbox"
                            checked={importCurrentUsage}
                            onChange={(e) => setImportCurrentUsage(e.target.checked)}
                          />
                          <span>{copy.scan.importUsageToggle}</span>
                        </label>
                      </div>

                      <div className="dash-admin-list">
                        {scanResult.candidates.map((cand) => {
                          const edit = candidateEdits[cand.candidateId];
                          if (edit === undefined) return null;
                          return (
                            <div
                              key={cand.candidateId}
                              className={`dash-usvc-item dash-traffic-scan-row ${edit.selected ? "is-selected" : ""}`}
                            >
                              <div className="dash-usvc-head">
                                <label className="dash-traffic-scan-check">
                                  <input
                                    type="checkbox"
                                    checked={edit.selected}
                                    onChange={(e) =>
                                      setCandidateEdits((prev) => ({
                                        ...prev,
                                        [cand.candidateId]: {
                                          ...edit,
                                          selected: e.target.checked,
                                        },
                                      }))
                                    }
                                  />
                                  <strong>
                                    {copy.accountCard.legRelayTag(
                                      formatRelayDisplay({
                                        nodeCode: cand.nodeCode,
                                        nodeLabel: cand.nodeLabel,
                                        relayHost: resolveNodeRelayHostById(
                                          cand.nodeId,
                                          cand.nodeRelayHost,
                                        ),
                                        port: cand.inboundPort,
                                      }),
                                    )}{" "}
                                    · <code>{cand.clientEmail}</code>
                                  </strong>
                                </label>
                                <div className="dash-traffic-card-badges">
                                  {cand.routeStatus === "routed" &&
                                    (cand.exitLabel ?? cand.exitGroupKey) && (
                                      <span className="dash-tag is-handled">
                                        {copy.accountCard.routeResolvedTag(
                                          [
                                            cand.exitRegion,
                                            cand.exitLabel ?? cand.exitGroupKey,
                                            cand.exitDomain,
                                            cand.exitIp,
                                          ]
                                            .filter(Boolean)
                                            .join(" · "),
                                          cand.outboundTag ?? null,
                                        )}
                                      </span>
                                    )}
                                  {cand.routeStatus === "blackhole_blocked" && (
                                    <span className="dash-tag is-warn">
                                      {copy.accountCard.routeBlackholeBadge}
                                    </span>
                                  )}
                                  {isUnexpectedDirectLeak(cand) ? (
                                    <span className="dash-tag is-warn">
                                      {copy.accountCard.routeDirectLeakBadge}
                                    </span>
                                  ) : cand.inboundPort !== 443 &&
                                    cand.routeStatus ===
                                      "direct_datacenter_leak" ? (
                                    <span className="dash-tag">
                                      {copy.accountCard.legDirectNon443Tag(
                                        cand.inboundPort,
                                      )}
                                    </span>
                                  ) : null}
                                  {cand.inboundRemark !== "" && (
                                    <span className="dash-tag">
                                      {copy.accountCard.inboundRemarkTag(
                                        cand.inboundRemark,
                                      )}
                                    </span>
                                  )}
                                  {cand.clientComment !== undefined &&
                                    cand.clientComment !== "" && (
                                      <span className="dash-tag is-accent">
                                        {copy.accountCard.clientCommentTag(
                                          cand.clientComment,
                                        )}
                                      </span>
                                    )}
                                  {cand.subId.trim() !== "" && (
                                    <span className="dash-tag">
                                      {copy.accountCard.subIdTag(
                                        cand.subId.trim(),
                                      )}
                                    </span>
                                  )}
                                  <span className="dash-tag">
                                    2X: {formatBytesGiB(cand.currentUsed2xBytes)}
                                  </span>
                                  {cand.warnings.map((w) => (
                                    <span key={w} className="dash-tag is-warn">
                                      {copy.scan.warnings[w] ?? w}
                                    </span>
                                  ))}
                                </div>
                              </div>
                              <div
                                className="dash-traffic-grid-12"
                                style={{ marginTop: 12 }}
                              >
                                <label className="dash-traffic-field dash-traffic-span-4">
                                  <span className="dash-traffic-field-label">
                                    {copy.scan.accountKeyCol}
                                  </span>
                                  <input
                                    type="text"
                                    value={edit.accountKey}
                                    onChange={(e) =>
                                      setCandidateEdits((prev) => ({
                                        ...prev,
                                        [cand.candidateId]: {
                                          ...edit,
                                          accountKey: e.target.value,
                                        },
                                      }))
                                    }
                                  />
                                </label>
                                <label className="dash-traffic-field dash-traffic-span-4">
                                  <span className="dash-traffic-field-label">
                                    {copy.scan.displayNameCol}
                                  </span>
                                  <input
                                    type="text"
                                    value={edit.displayName}
                                    onChange={(e) =>
                                      setCandidateEdits((prev) => ({
                                        ...prev,
                                        [cand.candidateId]: {
                                          ...edit,
                                          displayName: e.target.value,
                                        },
                                      }))
                                    }
                                  />
                                </label>
                                <label className="dash-traffic-field dash-traffic-span-2">
                                  <span className="dash-traffic-field-label">
                                    {copy.scan.quotaGiBCol}
                                  </span>
                                  <input
                                    type="number"
                                    min={0}
                                    step="any"
                                    value={edit.quotaGiB}
                                    onChange={(e) =>
                                      setCandidateEdits((prev) => ({
                                        ...prev,
                                        [cand.candidateId]: {
                                          ...edit,
                                          quotaGiB: e.target.value,
                                        },
                                      }))
                                    }
                                  />
                                </label>
                                <label className="dash-traffic-field dash-traffic-span-2">
                                  <span className="dash-traffic-field-label">
                                    {copy.scan.roleCol}
                                  </span>
                                  <select
                                    value={edit.role}
                                    onChange={(e) =>
                                      setCandidateEdits((prev) => ({
                                        ...prev,
                                        [cand.candidateId]: {
                                          ...edit,
                                          role: e.target.value as TrafficBindingRole,
                                        },
                                      }))
                                    }
                                  >
                                    {Object.entries(copy.roles).map(([rCode, rLabel]) => (
                                      <option key={rCode} value={rCode}>
                                        {rLabel}
                                      </option>
                                    ))}
                                  </select>
                                </label>
                              </div>
                              <div className="dash-traffic-check-list is-spaced">
                                <label className="dash-traffic-check-row">
                                  <input
                                    type="checkbox"
                                    checked={edit.isLiveProtected}
                                    onChange={(e) =>
                                      setCandidateEdits((prev) => ({
                                        ...prev,
                                        [cand.candidateId]: {
                                          ...edit,
                                          isLiveProtected: e.target.checked,
                                        },
                                      }))
                                    }
                                  />
                                  <span>{copy.scan.liveProtCol}</span>
                                </label>
                              </div>
                            </div>
                          );
                        })}
                      </div>

                      <div className="dash-usvc-foot">
                        <button
                          type="button"
                          className="dash-primary-link"
                          disabled={importing || groupedImportPreview.length === 0}
                          onClick={() => void handleConfirmImport()}
                        >
                          {importing
                            ? copy.scan.importing
                            : copy.scan.importBtn(
                                selectedLegCount,
                                groupedImportPreview.length,
                              )}
                        </button>
                      </div>
                    </>
                  )}
                </div>
              )}
            </div>
          )}

          {subview === "audit" && overview !== null && (
            <div>
              <form
                className="dash-traffic-form-card"
                onSubmit={(e) => void handleSaveSettings(e)}
              >
                <div className="dash-traffic-form-head">
                  <h3>{copy.audit.settingsHeading}</h3>
                </div>
                <div className="dash-traffic-grid-12">
                  <label className="dash-traffic-field dash-traffic-span-8">
                    <span className="dash-traffic-field-label">
                      {copy.audit.enforceModeLabel}
                    </span>
                    <select
                      value={settingsMode}
                      disabled={savingSettings}
                      onChange={(e) =>
                        setSettingsMode(e.target.value as TrafficEnforceMode)
                      }
                    >
                      <option value="observe_only">{copy.audit.modeObserve}</option>
                      <option value="auto_enforce">{copy.audit.modeEnforce}</option>
                    </select>
                  </label>
                  <label className="dash-traffic-field dash-traffic-span-4">
                    <span className="dash-traffic-field-label">
                      {copy.audit.pollIntervalLabel}
                    </span>
                    <input
                      type="number"
                      min={15}
                      max={3600}
                      value={settingsInterval}
                      disabled={savingSettings}
                      onChange={(e) => setSettingsInterval(e.target.value)}
                    />
                  </label>
                  <label className="dash-traffic-field dash-traffic-span-12">
                    <span className="dash-traffic-field-label">
                      {copy.audit.webhookLabel}
                    </span>
                    <input
                      type="text"
                      value={settingsWebhookInput}
                      disabled={savingSettings}
                      onChange={(e) => setSettingsWebhookInput(e.target.value)}
                    />
                  </label>
                </div>
                <div className="dash-traffic-form-foot">
                  <button
                    type="submit"
                    className="dash-primary-link"
                    disabled={savingSettings}
                  >
                    {savingSettings
                      ? copy.audit.savingSettings
                      : copy.audit.saveSettings}
                  </button>
                  <small>
                    {overview.settings.hasWebhook &&
                    overview.settings.maskedWebhookUrl !== null
                      ? copy.audit.webhookConfigured(
                          overview.settings.maskedWebhookUrl,
                        )
                      : copy.audit.webhookNone}
                  </small>
                </div>
              </form>

              <div className="dash-more">
                <div className="dash-more-head">
                  <strong>{copy.audit.eventsHeading}</strong>
                </div>
                {overview.recentEvents.length === 0 ? (
                  <p className="dash-plan-empty">{copy.audit.eventsEmpty}</p>
                ) : (
                  <ul className="dash-more-list">
                    {overview.recentEvents.map((ev) => {
                      const localized = localizeAuditEvent(ev, lang);
                      return (
                        <li key={ev.id}>
                          <div>
                            <strong>{localized.summary}</strong>
                            <small>
                              {formatDateTime(ev.createdAt, dateLocale)}
                              {ev.accountKey !== null && ` · ${ev.accountKey}`}
                              {ev.nodeCode !== null && ` · ${ev.nodeCode}`}
                            </small>
                          </div>
                          <span
                            className={`dash-tag${localized.badgeTone ? ` ${localized.badgeTone}` : ""}`}
                          >
                            {localized.badge}
                          </span>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </div>
            </div>
          )}
        </>
      )}
    </section>
  );
}
