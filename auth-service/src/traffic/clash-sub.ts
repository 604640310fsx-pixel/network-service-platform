import { isIP } from "node:net";

export type SubscriptionClientFormat = "base64" | "clash";

const CLASH_UA_PATTERN =
  /\b(?:clash|mihomo|flclash|stash)\b|clash[-_ ]?(?:verge|meta|x|for|party)|openclash/i;
const NON_CLASH_UA_OVERRIDE_PATTERN =
  /\b(?:shadowrocket|v2rayn|v2rayng|passwall|passwall2|loon|quantumult)\b/i;

export function detectSubscriptionFormat(params: {
  readonly queryFormat?: string | null;
  readonly userAgent?: string | null;
}): SubscriptionClientFormat {
  const explicit = (params.queryFormat ?? "").trim().toLowerCase();
  if (explicit === "clash" || explicit === "mihomo" || explicit === "yaml" || explicit === "stash") {
    return "clash";
  }
  if (
    explicit === "base64" ||
    explicit === "v2ray" ||
    explicit === "raw" ||
    explicit === "uri" ||
    explicit === "shadowrocket"
  ) {
    return "base64";
  }
  const ua = (params.userAgent ?? "").trim();
  if (
    ua.length > 0 &&
    CLASH_UA_PATTERN.test(ua) &&
    !NON_CLASH_UA_OVERRIDE_PATTERN.test(ua)
  ) {
    return "clash";
  }
  return "base64";
}

function safeDecodeURIComponent(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

function decodeBase64Flexible(raw: string): string | null {
  const cleaned = raw.trim().replace(/-/g, "+").replace(/_/g, "/");
  if (cleaned.length === 0) return null;
  const padLen = (4 - (cleaned.length % 4)) % 4;
  const padded = cleaned + "=".repeat(padLen);
  try {
    return Buffer.from(padded, "base64").toString("utf8");
  } catch {
    return null;
  }
}

function stripIpv6Brackets(host: string): string {
  return host.trim().replace(/^\[|\]$/g, "");
}

/**
 * JSON double-quoted string is a strict subset of YAML 1.2 double-quoted scalar,
 * neutralizing colons, hashes, quotes, brackets, and control/newline characters.
 */
function yamlStr(value: string): string {
  return JSON.stringify(value);
}

export interface ClashProxyEntry {
  readonly name: string;
  readonly lines: readonly string[];
}

function allocateUniqueProxyName(
  rawName: string,
  fallback: string,
  used: Set<string>,
): string {
  const cleaned = rawName.replace(/[\u0000-\u001f\u007f]+/g, " ").trim() || fallback;
  if (!used.has(cleaned)) {
    used.add(cleaned);
    return cleaned;
  }
  let suffix = 2;
  while (used.has(`${cleaned} (${suffix})`)) {
    suffix += 1;
  }
  const candidate = `${cleaned} (${suffix})`;
  used.add(candidate);
  return candidate;
}

function parseVlessUriToClash(
  uri: string,
  usedNames: Set<string>,
): ClashProxyEntry | null {
  let parsed: URL;
  try {
    parsed = new URL(uri);
  } catch {
    return null;
  }
  const uuid = safeDecodeURIComponent(parsed.username).trim();
  const server = stripIpv6Brackets(parsed.hostname);
  const port = Number.parseInt(parsed.port, 10);
  if (!uuid || !server || !Number.isSafeInteger(port) || port < 1 || port > 65535) {
    return null;
  }

  const qp = parsed.searchParams;
  const rawNet = (qp.get("type") ?? "tcp").trim().toLowerCase();
  const isHttpUpgrade = rawNet === "httpupgrade";
  const network =
    rawNet === "raw" || rawNet === ""
      ? "tcp"
      : isHttpUpgrade
        ? "ws"
        : rawNet;
  if (!["tcp", "ws", "grpc", "http", "h2"].includes(network)) {
    return null;
  }

  const security = (qp.get("security") ?? "none").trim().toLowerCase();
  const isReality = security === "reality";
  const isTls = isReality || security === "tls";
  const pbk = (qp.get("pbk") ?? "").trim();
  if (isReality && pbk.length === 0) {
    return null;
  }

  const rawFragment = parsed.hash.startsWith("#")
    ? safeDecodeURIComponent(parsed.hash.slice(1))
    : "";
  const name = allocateUniqueProxyName(rawFragment, `VLESS-${server}:${port}`, usedNames);

  const lines: string[] = [
    `  - name: ${yamlStr(name)}`,
    `    type: vless`,
    `    server: ${yamlStr(server)}`,
    `    port: ${port}`,
    `    uuid: ${yamlStr(uuid)}`,
    `    network: ${yamlStr(network)}`,
    `    tls: ${isTls ? "true" : "false"}`,
    `    udp: true`,
  ];

  const flow = (qp.get("flow") ?? "").trim();
  if (flow.length > 0 && network === "tcp") {
    lines.push(`    flow: ${yamlStr(flow)}`);
  }

  const sni = (qp.get("sni") ?? qp.get("peer") ?? "").trim();
  if (isTls && sni.length > 0) {
    lines.push(`    servername: ${yamlStr(sni)}`);
  }

  const fp = (qp.get("fp") ?? (isReality ? "chrome" : "")).trim();
  if (isTls && fp.length > 0) {
    lines.push(`    client-fingerprint: ${yamlStr(fp)}`);
  }

  const alpnRaw = (qp.get("alpn") ?? "").trim();
  if (isTls && alpnRaw.length > 0) {
    const alpnItems = alpnRaw
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    if (alpnItems.length > 0) {
      lines.push(`    alpn: [${alpnItems.map(yamlStr).join(", ")}]`);
    }
  }

  const insecure = (qp.get("allowInsecure") ?? qp.get("insecure") ?? "").trim().toLowerCase();
  if (insecure === "1" || insecure === "true") {
    lines.push(`    skip-cert-verify: true`);
  }

  if (isReality) {
    const sid = (qp.get("sid") ?? "").trim();
    lines.push(`    reality-opts:`);
    lines.push(`      public-key: ${yamlStr(pbk)}`);
    if (sid.length > 0) {
      lines.push(`      short-id: ${yamlStr(sid)}`);
    }
  }

  if (network === "ws") {
    const wsPath = qp.get("path") ?? "/";
    const wsHost = (qp.get("host") ?? sni).trim();
    lines.push(`    ws-opts:`);
    lines.push(`      path: ${yamlStr(wsPath)}`);
    if (wsHost.length > 0) {
      lines.push(`      headers:`);
      lines.push(`        Host: ${yamlStr(wsHost)}`);
    }
    if (isHttpUpgrade) {
      lines.push(`      v2ray-http-upgrade: true`);
    }
  } else if (network === "grpc") {
    const svcName = (qp.get("serviceName") ?? "").trim();
    lines.push(`    grpc-opts:`);
    lines.push(`      grpc-service-name: ${yamlStr(svcName)}`);
  }

  return { name, lines };
}

function parseTrojanUriToClash(
  uri: string,
  usedNames: Set<string>,
): ClashProxyEntry | null {
  let parsed: URL;
  try {
    parsed = new URL(uri);
  } catch {
    return null;
  }
  const password = safeDecodeURIComponent(parsed.username).trim();
  const server = stripIpv6Brackets(parsed.hostname);
  const port = Number.parseInt(parsed.port, 10);
  if (!password || !server || !Number.isSafeInteger(port) || port < 1 || port > 65535) {
    return null;
  }

  const qp = parsed.searchParams;
  const rawNet = (qp.get("type") ?? "tcp").trim().toLowerCase();
  const network = rawNet === "raw" || rawNet === "" ? "tcp" : rawNet;
  if (!["tcp", "ws", "grpc"].includes(network)) {
    return null;
  }

  const security = (qp.get("security") ?? "tls").trim().toLowerCase();
  const isReality = security === "reality";
  const pbk = (qp.get("pbk") ?? "").trim();
  const sni = (qp.get("sni") ?? qp.get("peer") ?? "").trim();
  const fp = (qp.get("fp") ?? (isReality ? "chrome" : "")).trim();
  const insecure = (qp.get("allowInsecure") ?? qp.get("insecure") ?? "").trim().toLowerCase();

  const rawFragment = parsed.hash.startsWith("#")
    ? safeDecodeURIComponent(parsed.hash.slice(1))
    : "";
  const name = allocateUniqueProxyName(rawFragment, `Trojan-${server}:${port}`, usedNames);

  const lines: string[] = [
    `  - name: ${yamlStr(name)}`,
    `    type: trojan`,
    `    server: ${yamlStr(server)}`,
    `    port: ${port}`,
    `    password: ${yamlStr(password)}`,
    `    udp: true`,
  ];
  if (network !== "tcp") {
    lines.push(`    network: ${yamlStr(network)}`);
  }
  if (sni.length > 0) {
    lines.push(`    sni: ${yamlStr(sni)}`);
  }
  if (fp.length > 0) {
    lines.push(`    client-fingerprint: ${yamlStr(fp)}`);
  }
  if (insecure === "1" || insecure === "true") {
    lines.push(`    skip-cert-verify: true`);
  }
  if (isReality && pbk.length > 0) {
    const sid = (qp.get("sid") ?? "").trim();
    lines.push(`    reality-opts:`);
    lines.push(`      public-key: ${yamlStr(pbk)}`);
    if (sid.length > 0) {
      lines.push(`      short-id: ${yamlStr(sid)}`);
    }
  }
  if (network === "ws") {
    const wsPath = qp.get("path") ?? "/";
    const wsHost = (qp.get("host") ?? sni).trim();
    lines.push(`    ws-opts:`);
    lines.push(`      path: ${yamlStr(wsPath)}`);
    if (wsHost.length > 0) {
      lines.push(`      headers:`);
      lines.push(`        Host: ${yamlStr(wsHost)}`);
    }
  } else if (network === "grpc") {
    const svcName = (qp.get("serviceName") ?? "").trim();
    lines.push(`    grpc-opts:`);
    lines.push(`      grpc-service-name: ${yamlStr(svcName)}`);
  }

  return { name, lines };
}

function parseShadowsocksUriToClash(
  uri: string,
  usedNames: Set<string>,
): ClashProxyEntry | null {
  const withoutScheme = uri.slice("ss://".length);
  const hashIdx = withoutScheme.indexOf("#");
  const mainPart = (hashIdx >= 0 ? withoutScheme.slice(0, hashIdx) : withoutScheme).split("?")[0]!;
  const rawFragment =
    hashIdx >= 0 ? safeDecodeURIComponent(withoutScheme.slice(hashIdx + 1)) : "";

  let userInfoStr = "";
  let hostPortStr = "";

  const atIdx = mainPart.lastIndexOf("@");
  if (atIdx > 0) {
    const rawUser = mainPart.slice(0, atIdx);
    hostPortStr = mainPart.slice(atIdx + 1);
    if (rawUser.includes(":")) {
      const cIdx = rawUser.indexOf(":");
      userInfoStr = `${safeDecodeURIComponent(rawUser.slice(0, cIdx))}:${safeDecodeURIComponent(rawUser.slice(cIdx + 1))}`;
    } else {
      const decoded = decodeBase64Flexible(rawUser);
      if (decoded === null || !decoded.includes(":")) return null;
      userInfoStr = decoded;
    }
  } else {
    const decodedAll = decodeBase64Flexible(mainPart);
    if (decodedAll === null) return null;
    const innerAt = decodedAll.lastIndexOf("@");
    if (innerAt <= 0) return null;
    userInfoStr = decodedAll.slice(0, innerAt);
    hostPortStr = decodedAll.slice(innerAt + 1);
  }

  const colonIdx = userInfoStr.indexOf(":");
  if (colonIdx <= 0) return null;
  const cipher = userInfoStr.slice(0, colonIdx).trim();
  const password = userInfoStr.slice(colonIdx + 1);

  let parsedHostUrl: URL;
  try {
    parsedHostUrl = new URL(`http://${hostPortStr}`);
  } catch {
    return null;
  }
  const server = stripIpv6Brackets(parsedHostUrl.hostname);
  const port = Number.parseInt(parsedHostUrl.port, 10);
  if (!cipher || !password || !server || !Number.isSafeInteger(port) || port < 1 || port > 65535) {
    return null;
  }

  const name = allocateUniqueProxyName(rawFragment, `SS-${server}:${port}`, usedNames);
  return {
    name,
    lines: [
      `  - name: ${yamlStr(name)}`,
      `    type: ss`,
      `    server: ${yamlStr(server)}`,
      `    port: ${port}`,
      `    cipher: ${yamlStr(cipher)}`,
      `    password: ${yamlStr(password)}`,
      `    udp: true`,
    ],
  };
}

function parseVmessUriToClash(
  uri: string,
  usedNames: Set<string>,
): ClashProxyEntry | null {
  const b64Part = uri.slice("vmess://".length).trim();
  const decoded = decodeBase64Flexible(b64Part);
  if (decoded === null) return null;
  let obj: Record<string, unknown>;
  try {
    const parsed = JSON.parse(decoded) as unknown;
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return null;
    }
    obj = parsed as Record<string, unknown>;
  } catch {
    return null;
  }

  const server = stripIpv6Brackets(String(obj.add ?? ""));
  const port = Number.parseInt(String(obj.port ?? ""), 10);
  const uuid = String(obj.id ?? "").trim();
  if (!server || !uuid || !Number.isSafeInteger(port) || port < 1 || port > 65535) {
    return null;
  }
  const alterId = Math.max(0, Number.parseInt(String(obj.aid ?? "0"), 10) || 0);
  const cipher = String(obj.scy ?? "auto").trim() || "auto";
  const rawNet = String(obj.net ?? "tcp").trim().toLowerCase();
  const network = rawNet === "raw" || rawNet === "" ? "tcp" : rawNet;
  if (!["tcp", "ws", "grpc", "http", "h2"].includes(network)) {
    return null;
  }
  const isTls = String(obj.tls ?? "").trim().toLowerCase() === "tls";
  const sni = String(obj.sni ?? obj.host ?? "").trim();
  const fp = String(obj.fp ?? "").trim();
  const rawRemark = String(obj.ps ?? "").trim();
  const name = allocateUniqueProxyName(rawRemark, `VMess-${server}:${port}`, usedNames);

  const lines: string[] = [
    `  - name: ${yamlStr(name)}`,
    `    type: vmess`,
    `    server: ${yamlStr(server)}`,
    `    port: ${port}`,
    `    uuid: ${yamlStr(uuid)}`,
    `    alterId: ${alterId}`,
    `    cipher: ${yamlStr(cipher)}`,
    `    network: ${yamlStr(network)}`,
    `    tls: ${isTls ? "true" : "false"}`,
    `    udp: true`,
  ];
  if (isTls && sni.length > 0) {
    lines.push(`    servername: ${yamlStr(sni)}`);
  }
  if (isTls && fp.length > 0) {
    lines.push(`    client-fingerprint: ${yamlStr(fp)}`);
  }
  if (network === "ws") {
    const wsPath = String(obj.path ?? "/") || "/";
    const wsHost = String(obj.host ?? sni).trim();
    lines.push(`    ws-opts:`);
    lines.push(`      path: ${yamlStr(wsPath)}`);
    if (wsHost.length > 0) {
      lines.push(`      headers:`);
      lines.push(`        Host: ${yamlStr(wsHost)}`);
    }
  } else if (network === "grpc") {
    const svcName = String(obj.path ?? "").trim();
    lines.push(`    grpc-opts:`);
    lines.push(`      grpc-service-name: ${yamlStr(svcName)}`);
  }

  return { name, lines };
}

function parseHysteria2UriToClash(
  uri: string,
  usedNames: Set<string>,
): ClashProxyEntry | null {
  const normalized = uri.replace(/^hy2:\/\//i, "hysteria2://");
  let parsed: URL;
  try {
    parsed = new URL(normalized);
  } catch {
    return null;
  }
  const password = safeDecodeURIComponent(parsed.username).trim();
  const server = stripIpv6Brackets(parsed.hostname);
  const port = Number.parseInt(parsed.port, 10);
  if (!password || !server || !Number.isSafeInteger(port) || port < 1 || port > 65535) {
    return null;
  }
  const qp = parsed.searchParams;
  const sni = (qp.get("sni") ?? "").trim();
  const insecure = (qp.get("insecure") ?? qp.get("allowInsecure") ?? "").trim().toLowerCase();
  const rawFragment = parsed.hash.startsWith("#")
    ? safeDecodeURIComponent(parsed.hash.slice(1))
    : "";
  const name = allocateUniqueProxyName(rawFragment, `HY2-${server}:${port}`, usedNames);

  const lines: string[] = [
    `  - name: ${yamlStr(name)}`,
    `    type: hysteria2`,
    `    server: ${yamlStr(server)}`,
    `    port: ${port}`,
    `    password: ${yamlStr(password)}`,
    `    udp: true`,
  ];
  if (sni.length > 0) {
    lines.push(`    sni: ${yamlStr(sni)}`);
  }
  if (insecure === "1" || insecure === "true") {
    lines.push(`    skip-cert-verify: true`);
  }
  return { name, lines };
}

export interface BuildClashMetaYamlOptions {
  readonly publicWebOrigin?: string | null;
}

const VALID_PUBLIC_DOMAIN_PATTERN =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

function isPrivateOrLoopbackIpv4(ip: string): boolean {
  return (
    ip.startsWith("127.") ||
    ip.startsWith("10.") ||
    ip.startsWith("192.168.") ||
    ip.startsWith("0.") ||
    /^172\.(?:1[6-9]|2\d|3[01])\./.test(ip) ||
    /^100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(ip)
  );
}

/**
 * Emits trusted DIRECT rules for the official Buyer Portal / subscription origin
 * so that even when an account is quota-depleted (fail-closed to REJECT for TikTok),
 * the customer can still open the Buyer Portal to renew and click "Update Subscription"
 * inside Clash without self-locking. Never reads untrusted client Host headers.
 */
function extractTrustedPortalDirectRules(
  publicWebOrigin?: string | null,
): readonly string[] {
  if (!publicWebOrigin || publicWebOrigin.trim().length === 0) {
    return [];
  }
  let parsed: URL;
  try {
    parsed = new URL(publicWebOrigin.trim());
  } catch {
    return [];
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return [];
  }
  const host = stripIpv6Brackets(parsed.hostname).toLowerCase();
  if (
    host.length === 0 ||
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".invalid")
  ) {
    return [];
  }
  const ipKind = isIP(host);
  if (ipKind === 4) {
    if (isPrivateOrLoopbackIpv4(host)) return [];
    return [`  - ${yamlStr(`IP-CIDR,${host}/32,DIRECT,no-resolve`)}`];
  }
  if (ipKind === 6) {
    if (host === "::1" || host === "::") return [];
    return [`  - ${yamlStr(`IP-CIDR6,${host}/128,DIRECT,no-resolve`)}`];
  }
  if (!VALID_PUBLIC_DOMAIN_PATTERN.test(host)) {
    return [];
  }
  const bare = host.replace(/^www\./, "");
  if (host === bare || host === `www.${bare}`) {
    return [
      `  - ${yamlStr(`DOMAIN,${bare},DIRECT`)}`,
      `  - ${yamlStr(`DOMAIN,www.${bare},DIRECT`)}`,
    ];
  }
  return [`  - ${yamlStr(`DOMAIN,${host},DIRECT`)}`];
}

export function buildClashMetaSubscriptionYaml(
  shareLinks: readonly string[],
  options: BuildClashMetaYamlOptions = {},
): string {
  const usedNames = new Set<string>(["DIRECT", "REJECT", "🚀 节点选择"]);
  const entries: ClashProxyEntry[] = [];

  for (const rawLink of shareLinks) {
    const trimmed = rawLink.trim();
    if (trimmed.length === 0) continue;
    const lower = trimmed.toLowerCase();
    let entry: ClashProxyEntry | null = null;
    if (lower.startsWith("vless://")) {
      entry = parseVlessUriToClash(trimmed, usedNames);
    } else if (lower.startsWith("trojan://")) {
      entry = parseTrojanUriToClash(trimmed, usedNames);
    } else if (lower.startsWith("ss://")) {
      entry = parseShadowsocksUriToClash(trimmed, usedNames);
    } else if (lower.startsWith("vmess://")) {
      entry = parseVmessUriToClash(trimmed, usedNames);
    } else if (lower.startsWith("hysteria2://") || lower.startsWith("hy2://")) {
      entry = parseHysteria2UriToClash(trimmed, usedNames);
    }
    if (entry !== null) {
      entries.push(entry);
    }
  }

  const proxiesBlock =
    entries.length === 0
      ? "proxies: []"
      : ["proxies:", ...entries.flatMap((e) => e.lines)].join("\n");

  // Sticky residential exit policy: ONLY manual `select` (never `url-test` auto-jumping IPs!),
  // and fail-closed to `REJECT` when 0 active nodes exist (e.g. quota exhausted / suspended) so TikTok never leaks domestic IP!
  const groupMemberList =
    entries.length > 0
      ? entries.map((e) => `      - ${yamlStr(e.name)}`).join("\n")
      : `      - REJECT`;

  const portalDirectRules = extractTrustedPortalDirectRules(options.publicWebOrigin);
  const fakeIpFilters = [
    "*.lan",
    "*.local",
    "*.localhost",
    "localhost.ptlogin2.qq.com",
    "+.msftconnecttest.com",
    "+.msftncsi.com",
    "time.*.com",
    "ntp.*.com",
  ].map((pattern) => `    - ${yamlStr(pattern)}`);

  return [
    "mixed-port: 7890",
    "allow-lan: true",
    "mode: rule",
    "log-level: info",
    "unified-delay: true",
    "tcp-concurrent: true",
    "ipv6: false",
    "dns:",
    "  enable: true",
    "  ipv6: false",
    "  enhanced-mode: fake-ip",
    "  fake-ip-range: 198.18.0.1/16",
    "  fake-ip-filter:",
    ...fakeIpFilters,
    "  default-nameserver:",
    "    - 223.5.5.5",
    "    - 119.29.29.29",
    "  proxy-server-nameserver:",
    "    - https://dns.alidns.com/dns-query",
    "    - https://doh.pub/dns-query",
    "  direct-nameserver:",
    "    - https://dns.alidns.com/dns-query",
    "    - https://doh.pub/dns-query",
    "  nameserver:",
    "    - https://dns.alidns.com/dns-query",
    "    - https://doh.pub/dns-query",
    proxiesBlock,
    "proxy-groups:",
    `  - name: ${yamlStr("🚀 节点选择")}`,
    "    type: select",
    "    proxies:",
    groupMemberList,
    "rules:",
    "  - DOMAIN-SUFFIX,local,DIRECT",
    "  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
    "  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
    "  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
    "  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
    "  - IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
    "  - IP-CIDR,224.0.0.0/4,DIRECT,no-resolve",
    ...portalDirectRules,
    "  - DOMAIN-SUFFIX,alidns.com,DIRECT",
    "  - DOMAIN-SUFFIX,doh.pub,DIRECT",
    "  - DOMAIN-SUFFIX,cn,DIRECT",
    "  - DOMAIN-SUFFIX,baidu.com,DIRECT",
    "  - DOMAIN-SUFFIX,qq.com,DIRECT",
    "  - DOMAIN-SUFFIX,wechat.com,DIRECT",
    "  - DOMAIN-SUFFIX,tenpay.com,DIRECT",
    "  - DOMAIN-SUFFIX,taobao.com,DIRECT",
    "  - DOMAIN-SUFFIX,tmall.com,DIRECT",
    "  - DOMAIN-SUFFIX,alicdn.com,DIRECT",
    "  - DOMAIN-SUFFIX,aliyun.com,DIRECT",
    "  - DOMAIN-SUFFIX,alipay.com,DIRECT",
    "  - DOMAIN-SUFFIX,alipayobjects.com,DIRECT",
    "  - DOMAIN-SUFFIX,jd.com,DIRECT",
    "  - DOMAIN-SUFFIX,163.com,DIRECT",
    "  - DOMAIN-SUFFIX,126.com,DIRECT",
    "  - DOMAIN-SUFFIX,bilibili.com,DIRECT",
    "  - DOMAIN-SUFFIX,hdslb.com,DIRECT",
    "  - DOMAIN-SUFFIX,douyin.com,DIRECT",
    "  - DOMAIN-SUFFIX,amemv.com,DIRECT",
    "  - DOMAIN-SUFFIX,snssdk.com,DIRECT",
    "  - DOMAIN-SUFFIX,pinduoduo.com,DIRECT",
    "  - DOMAIN-SUFFIX,meituan.com,DIRECT",
    "  - DOMAIN-SUFFIX,xiaohongshu.com,DIRECT",
    "  - DOMAIN-SUFFIX,weibo.com,DIRECT",
    `  - ${yamlStr("MATCH,🚀 节点选择")}`,
    "",
  ].join("\n");
}
