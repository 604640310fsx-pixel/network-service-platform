import type {
  FastifyInstance,
  FastifyReply,
  FastifyRequest,
} from "fastify";

import type { DatabaseConnection } from "../db.js";
import type { MonitorTargetCatalog } from "../monitor/target-catalog.js";
import { readPaymentSession } from "../payment/http-auth.js";
import type { TokenHmacKeyring } from "../session/session-token.js";
import { runTrafficPollTick } from "../traffic/traffic-poller.js";
import {
  addBindingToTrafficAccount,
  addTrafficAccountTopup,
  applyPendingNodeRoutesNow,
  createManagedTrafficAccount,
  createXuiNode,
  deleteTrafficAccount,
  deleteXuiNode,
  deliverTrafficAccountToBuyer,
  ensureOrRotateTrafficAccountSubToken,
  extendTrafficAccountExpiry,
  fetchTrafficBindingShareLinks,
  getTrafficControlSettings,
  getXuiNodePanelUrl,
  hydrateNodeTopologiesIfUncached,
  importSelectedTrafficAccounts,
  listLinkableServicesAndGrants,
  listResidentialExitTopologies,
  listTrafficAccounts,
  listTrafficControlEvents,
  listXuiNodeProvisioningOptions,
  listXuiNodes,
  removeBindingFromTrafficAccount,
  resetTrafficAccountCycle,
  resetTrafficCircuitBreaker,
  resolveAggregatedTrafficSubscription,
  rollbackLatestNodeRoutingSnapshot,
  scanNodesForImport,
  searchClientsAcrossNodes,
  setTrafficAccountManualEnable,
  testXuiNodeConnection,
  TrafficControlDomainError,
  updateTrafficAccount,
  updateTrafficBinding,
  updateTrafficBindingComment,
  updateTrafficControlSettings,
  updateXuiNode,
  upsertResidentialExitNote,
  type AddTrafficLegInput,
  type DeliverToBuyerInput,
  type EnforceMode,
  type ImportTrafficAccountGroupInput,
  type TrafficBindingRole,
} from "../traffic/traffic-service.js";
import {
  buildClashMetaSubscriptionYaml,
  detectSubscriptionFormat,
} from "../traffic/clash-sub.js";
import {
  deleteResidentialExit,
  detectResidentialExitEgressIp,
  extractResidentialExitsFromNodes,
  generateResidentialInitScript,
  importResidentialExitsBatch,
  inspectResidentialExitsIpIntel,
  listResidentialExitPool,
  probeResidentialExitsHealth,
  replaceResidentialExitEndpoint,
  switchNon443InboundPortResidentialExit,
  syncResidentialExitToNodes,
  updateResidentialExitHost,
  updateResidentialExitMeta,
  type IpIntelBatchLookup,
  type ResidentialAllocationMode,
  type ResidentialPurityStatus,
} from "../traffic/residential-exit-service.js";
import {
  createHttpTrafficWebhookSender,
  HttpXuiClient,
  type TrafficWebhookSender,
  type XuiClient,
} from "../traffic/xui-client.js";
import { verifyCsrfToken } from "./csrf.js";

export interface TrafficAdminHttpDependencies {
  readonly database: DatabaseConnection;
  readonly tokenHmacKeyring: TokenHmacKeyring;
  readonly encKeyring: TokenHmacKeyring;
  readonly deliveryEncKeyring?: TokenHmacKeyring | null;
  readonly csrfSigningKey: Buffer;
  readonly xuiClient?: XuiClient;
  readonly webhookSender?: TrafficWebhookSender;
  readonly ipIntelLookup?: IpIntelBatchLookup;
  readonly monitorTargetCatalog?: MonitorTargetCatalog | null;
  readonly publicWebOrigin?: string;
  readonly allowLocalLoopback?: boolean;
  readonly now?: () => Date;
}

interface AdminIdentity {
  readonly userId: number;
  readonly email: string;
  readonly sessionTokenHash: string;
}

type AdminAuthOutcome =
  | { readonly ok: true; readonly admin: AdminIdentity }
  | {
      readonly ok: false;
      readonly statusCode: 401 | 403 | 503;
      readonly code: string;
    };

function errorBody(code: string): { readonly error: { readonly code: string } } {
  return { error: { code } };
}

function setNoStore(reply: FastifyReply): void {
  void reply.header("Cache-Control", "no-store");
}

function plainObject(body: unknown): Record<string, unknown> | null {
  return typeof body === "object" && body !== null && !Array.isArray(body)
    ? (body as Record<string, unknown>)
    : null;
}

function positiveId(value: string): number | null {
  if (!/^[1-9][0-9]*$/.test(value)) return null;
  const parsed = Number(value);
  return Number.isSafeInteger(parsed) ? parsed : null;
}

function authorizeAdmin(
  request: FastifyRequest,
  dependencies: TrafficAdminHttpDependencies,
): AdminAuthOutcome {
  let session;
  try {
    session = readPaymentSession(request, dependencies);
  } catch {
    return {
      ok: false,
      statusCode: 503,
      code: "traffic_control_unavailable",
    };
  }
  if (session === null) {
    return { ok: false, statusCode: 401, code: "unauthorized" };
  }
  if (session.principal.role !== "admin") {
    return { ok: false, statusCode: 403, code: "forbidden" };
  }
  return {
    ok: true,
    admin: {
      userId: session.principal.userId,
      email: session.principal.email,
      sessionTokenHash: session.sessionTokenHash,
    },
  };
}

function verifyAdminCsrf(
  request: FastifyRequest,
  dependencies: TrafficAdminHttpDependencies,
  sessionTokenHash: string,
): boolean {
  return verifyCsrfToken(
    dependencies.csrfSigningKey,
    sessionTokenHash,
    request.headers["x-csrf-token"],
  );
}

function domainErrorReply(
  error: unknown,
  reply: FastifyReply,
): FastifyReply {
  if (error instanceof TrafficControlDomainError) {
    return reply.code(error.statusCode).send(errorBody(error.code));
  }
  return reply.code(503).send(errorBody("traffic_control_unavailable"));
}

export function registerTrafficAdminHttpRoutes(
  app: FastifyInstance,
  dependencies: TrafficAdminHttpDependencies,
): void {
  const allowLocalLoopback = dependencies.allowLocalLoopback === true;
  const xuiClient =
    dependencies.xuiClient ?? new HttpXuiClient({ allowLocalLoopback });
  const webhookSender =
    dependencies.webhookSender ??
    createHttpTrafficWebhookSender({ allowLocalLoopback });

  const serviceOptions = {
    database: dependencies.database,
    encKeyring: dependencies.encKeyring,
    ...(dependencies.deliveryEncKeyring !== undefined
      ? { deliveryEncKeyring: dependencies.deliveryEncKeyring }
      : {}),
    xuiClient,
    webhookSender,
    ...(dependencies.ipIntelLookup !== undefined
      ? { ipIntelLookup: dependencies.ipIntelLookup }
      : {}),
    monitorTargetCatalog: dependencies.monitorTargetCatalog ?? null,
    ...(dependencies.publicWebOrigin !== undefined
      ? { publicWebOrigin: dependencies.publicWebOrigin }
      : {}),
    allowLocalLoopback,
    ...(dependencies.now !== undefined ? { now: dependencies.now } : {}),
  };

  function parseDeliverToBuyerBody(raw: unknown): DeliverToBuyerInput | null {
    const obj = plainObject(raw);
    if (obj === null || typeof obj.enabled !== "boolean") return null;
    if (
      obj.monitorTargetKey !== undefined &&
      obj.monitorTargetKey !== null &&
      typeof obj.monitorTargetKey !== "string"
    ) {
      return null;
    }
    if (obj.lineLabel !== undefined && typeof obj.lineLabel !== "string") {
      return null;
    }
    if (obj.allowUnbound !== undefined && typeof obj.allowUnbound !== "boolean") {
      return null;
    }
    return {
      enabled: obj.enabled,
      ...(obj.monitorTargetKey !== undefined
        ? { monitorTargetKey: obj.monitorTargetKey }
        : {}),
      ...(obj.lineLabel !== undefined ? { lineLabel: obj.lineLabel } : {}),
      ...(obj.allowUnbound !== undefined
        ? { allowUnbound: obj.allowUnbound }
        : {}),
    };
  }

  function buildOverviewPayload() {
    return {
      settings: getTrafficControlSettings(
        dependencies.database,
        dependencies.encKeyring,
      ),
      nodes: listXuiNodes(
        dependencies.database,
        dependencies.encKeyring,
        dependencies.now,
      ),
      accounts: listTrafficAccounts(dependencies.database, dependencies.now),
      residentialExits: listResidentialExitTopologies(
        dependencies.database,
        dependencies.now,
      ),
      residentialPool: listResidentialExitPool(
        dependencies.database,
        dependencies.now,
      ),
      recentEvents: listTrafficControlEvents(dependencies.database, {
        limit: 40,
      }),
    };
  }

  app.get("/api/admin/traffic/overview", async (request, reply) => {
    setNoStore(reply);
    const auth = authorizeAdmin(request, dependencies);
    if (!auth.ok) {
      return reply.code(auth.statusCode).send(errorBody(auth.code));
    }
    try {
      await hydrateNodeTopologiesIfUncached(serviceOptions);
      return reply.code(200).send(buildOverviewPayload());
    } catch (error) {
      return domainErrorReply(error, reply);
    }
  });

  app.get("/api/admin/traffic/linkable-targets", async (request, reply) => {
    setNoStore(reply);
    const auth = authorizeAdmin(request, dependencies);
    if (!auth.ok) {
      return reply.code(auth.statusCode).send(errorBody(auth.code));
    }
    try {
      return reply
        .code(200)
        .send(listLinkableServicesAndGrants(dependencies.database));
    } catch (error) {
      return domainErrorReply(error, reply);
    }
  });

  app.get<{ Querystring: { accountId?: string; limit?: string } }>(
    "/api/admin/traffic/events",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      let accountId: number | undefined;
      if (request.query.accountId !== undefined) {
        const parsed = positiveId(request.query.accountId);
        if (parsed === null) {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        accountId = parsed;
      }
      let limit: number | undefined;
      if (request.query.limit !== undefined) {
        const parsed = positiveId(request.query.limit);
        if (parsed === null) {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        limit = parsed;
      }
      try {
        return reply.code(200).send({
          events: listTrafficControlEvents(dependencies.database, {
            ...(accountId !== undefined ? { accountId } : {}),
            ...(limit !== undefined ? { limit } : {}),
          }),
        });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.patch<{ Body: unknown }>(
    "/api/admin/traffic/settings",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const body = plainObject(request.body);
      if (body === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      const allowed = new Set(["enforceMode", "pollIntervalSec", "webhookUrl"]);
      if (
        Object.keys(body).length === 0 ||
        Object.keys(body).some((k) => !allowed.has(k))
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      let enforceMode: EnforceMode | undefined;
      if ("enforceMode" in body) {
        if (
          body.enforceMode !== "observe_only" &&
          body.enforceMode !== "auto_enforce"
        ) {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        enforceMode = body.enforceMode;
      }
      let pollIntervalSec: number | undefined;
      if ("pollIntervalSec" in body) {
        if (
          typeof body.pollIntervalSec !== "number" ||
          !Number.isSafeInteger(body.pollIntervalSec)
        ) {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        pollIntervalSec = body.pollIntervalSec;
      }
      let webhookUrl: string | null | undefined;
      if ("webhookUrl" in body) {
        if (body.webhookUrl !== null && typeof body.webhookUrl !== "string") {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        webhookUrl = body.webhookUrl;
      }
      try {
        const settings = updateTrafficControlSettings(
          serviceOptions,
          {
            ...(enforceMode !== undefined ? { enforceMode } : {}),
            ...(pollIntervalSec !== undefined ? { pollIntervalSec } : {}),
            ...(webhookUrl !== undefined ? { webhookUrl } : {}),
          },
          auth.admin.userId,
        );
        return reply.code(200).send({ settings });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post(
    "/api/admin/traffic/settings/reset-circuit-breaker",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      try {
        const settings = resetTrafficCircuitBreaker(
          dependencies.database,
          dependencies.encKeyring,
          auth.admin.userId,
          dependencies.now,
        );
        return reply.code(200).send({ settings });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post("/api/admin/traffic/poll-now", async (request, reply) => {
    setNoStore(reply);
    const auth = authorizeAdmin(request, dependencies);
    if (!auth.ok) {
      return reply.code(auth.statusCode).send(errorBody(auth.code));
    }
    if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
      return reply.code(403).send(errorBody("csrf_invalid"));
    }
    try {
      const tick = await runTrafficPollTick(serviceOptions);
      return reply.code(200).send({
        tick,
        ...buildOverviewPayload(),
      });
    } catch (error) {
      return domainErrorReply(error, reply);
    }
  });

  app.get("/api/admin/traffic/nodes", async (request, reply) => {
    setNoStore(reply);
    const auth = authorizeAdmin(request, dependencies);
    if (!auth.ok) {
      return reply.code(auth.statusCode).send(errorBody(auth.code));
    }
    try {
      return reply.code(200).send({
        nodes: listXuiNodes(dependencies.database, dependencies.encKeyring),
      });
    } catch (error) {
      return domainErrorReply(error, reply);
    }
  });

  app.post<{ Body: unknown }>(
    "/api/admin/traffic/nodes",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const body = plainObject(request.body);
      if (body === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      const allowed = new Set([
        "code",
        "label",
        "region",
        "relayDomain",
        "relayIp",
        "publicHost",
        "baseUrl",
        "apiToken",
        "billingMultiplier",
        "isEnabled",
      ]);
      const optStr = (v: unknown) =>
        v === undefined || v === null || typeof v === "string";
      if (
        Object.keys(body).some((k) => !allowed.has(k)) ||
        typeof body.code !== "string" ||
        typeof body.label !== "string" ||
        typeof body.baseUrl !== "string" ||
        typeof body.apiToken !== "string" ||
        !optStr(body.region) ||
        !optStr(body.relayDomain) ||
        !optStr(body.relayIp) ||
        !optStr(body.publicHost)
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (
        body.billingMultiplier !== undefined &&
        body.billingMultiplier !== 1 &&
        body.billingMultiplier !== 2
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (
        body.isEnabled !== undefined &&
        typeof body.isEnabled !== "boolean"
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        const node = createXuiNode(
          serviceOptions,
          {
            code: body.code,
            label: body.label,
            ...(body.region !== undefined
              ? { region: body.region as string | null }
              : {}),
            ...(body.relayDomain !== undefined
              ? { relayDomain: body.relayDomain as string | null }
              : {}),
            ...(body.relayIp !== undefined
              ? { relayIp: body.relayIp as string | null }
              : {}),
            ...(body.publicHost !== undefined
              ? { publicHost: body.publicHost as string | null }
              : {}),
            baseUrl: body.baseUrl,
            apiToken: body.apiToken,
            ...(body.billingMultiplier !== undefined
              ? { billingMultiplier: body.billingMultiplier }
              : {}),
            ...(body.isEnabled !== undefined
              ? { isEnabled: body.isEnabled }
              : {}),
          },
          auth.admin.userId,
        );
        return reply.code(201).send({ node });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.patch<{ Params: { id: string }; Body: unknown }>(
    "/api/admin/traffic/nodes/:id",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const nodeId = positiveId(request.params.id);
      const body = plainObject(request.body);
      if (nodeId === null || body === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      const allowed = new Set([
        "label",
        "region",
        "relayDomain",
        "relayIp",
        "publicHost",
        "baseUrl",
        "apiToken",
        "billingMultiplier",
        "isEnabled",
      ]);
      const optStr = (v: unknown) =>
        v === undefined || v === null || typeof v === "string";
      if (
        Object.keys(body).length === 0 ||
        Object.keys(body).some((k) => !allowed.has(k))
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (body.label !== undefined && typeof body.label !== "string") {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (
        !optStr(body.region) ||
        !optStr(body.relayDomain) ||
        !optStr(body.relayIp) ||
        !optStr(body.publicHost)
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (body.baseUrl !== undefined && typeof body.baseUrl !== "string") {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (body.apiToken !== undefined && typeof body.apiToken !== "string") {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (
        body.billingMultiplier !== undefined &&
        body.billingMultiplier !== 1 &&
        body.billingMultiplier !== 2
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (body.isEnabled !== undefined && typeof body.isEnabled !== "boolean") {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        const node = updateXuiNode(
          serviceOptions,
          nodeId,
          {
            ...(body.label !== undefined ? { label: body.label } : {}),
            ...(body.region !== undefined
              ? { region: body.region as string | null }
              : {}),
            ...(body.relayDomain !== undefined
              ? { relayDomain: body.relayDomain as string | null }
              : {}),
            ...(body.relayIp !== undefined
              ? { relayIp: body.relayIp as string | null }
              : {}),
            ...(body.publicHost !== undefined
              ? { publicHost: body.publicHost as string | null }
              : {}),
            ...(body.baseUrl !== undefined ? { baseUrl: body.baseUrl } : {}),
            ...(body.apiToken !== undefined ? { apiToken: body.apiToken } : {}),
            ...(body.billingMultiplier !== undefined
              ? { billingMultiplier: body.billingMultiplier }
              : {}),
            ...(body.isEnabled !== undefined
              ? { isEnabled: body.isEnabled }
              : {}),
          },
          auth.admin.userId,
        );
        return reply.code(200).send({ node });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.delete<{ Params: { id: string } }>(
    "/api/admin/traffic/nodes/:id",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const nodeId = positiveId(request.params.id);
      if (nodeId === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        deleteXuiNode(
          dependencies.database,
          nodeId,
          auth.admin.userId,
          dependencies.now,
        );
        return reply.code(200).send({ deleted: true });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Params: { id: string } }>(
    "/api/admin/traffic/nodes/:id/test",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const nodeId = positiveId(request.params.id);
      if (nodeId === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        const result = await testXuiNodeConnection(serviceOptions, nodeId);
        return reply.code(200).send(result);
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Body: unknown }>(
    "/api/admin/traffic/scan-import",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      let nodeIds: number[] | undefined;
      if (request.body !== undefined && request.body !== null) {
        const body = plainObject(request.body);
        if (
          body === null ||
          Object.keys(body).some((k) => k !== "nodeIds")
        ) {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        if (body.nodeIds !== undefined) {
          if (
            !Array.isArray(body.nodeIds) ||
            body.nodeIds.some(
              (id) => typeof id !== "number" || !Number.isSafeInteger(id) || id < 1,
            )
          ) {
            return reply.code(400).send(errorBody("invalid_request"));
          }
          nodeIds = body.nodeIds as number[];
        }
      }
      try {
        const scan = await scanNodesForImport(serviceOptions, nodeIds);
        return reply.code(200).send(scan);
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Body: unknown }>(
    "/api/admin/traffic/import",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const body = plainObject(request.body);
      if (
        body === null ||
        Object.keys(body).some((k) => k !== "groups") ||
        !Array.isArray(body.groups)
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }

      const groups: ImportTrafficAccountGroupInput[] = [];
      for (const rawGroup of body.groups) {
        const g = plainObject(rawGroup);
        if (
          g === null ||
          typeof g.accountKey !== "string" ||
          typeof g.displayName !== "string" ||
          typeof g.monthlyQuotaBytes !== "number" ||
          !Array.isArray(g.bindings)
        ) {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        const bindings: Array<{
          readonly nodeId: number;
          readonly clientEmail: string;
          readonly role?: TrafficBindingRole;
        }> = [];
        for (const rawB of g.bindings) {
          const b = plainObject(rawB);
          if (
            b === null ||
            typeof b.nodeId !== "number" ||
            !Number.isSafeInteger(b.nodeId) ||
            typeof b.clientEmail !== "string"
          ) {
            return reply.code(400).send(errorBody("invalid_request"));
          }
          if (
            b.role !== undefined &&
            b.role !== "primary" &&
            b.role !== "live" &&
            b.role !== "app" &&
            b.role !== "backup"
          ) {
            return reply.code(400).send(errorBody("invalid_request"));
          }
          bindings.push({
            nodeId: b.nodeId,
            clientEmail: b.clientEmail,
            ...(b.role !== undefined ? { role: b.role } : {}),
          });
        }
        groups.push({
          accountKey: g.accountKey,
          displayName: g.displayName,
          monthlyQuotaBytes: g.monthlyQuotaBytes,
          ...(typeof g.cycleDays === "number" ? { cycleDays: g.cycleDays } : {}),
          ...(g.standaloneEndsAt === null || typeof g.standaloneEndsAt === "string"
            ? { standaloneEndsAt: g.standaloneEndsAt }
            : {}),
          ...(g.serviceId === null || typeof g.serviceId === "number"
            ? { serviceId: g.serviceId }
            : {}),
          ...(g.grantId === null || typeof g.grantId === "number"
            ? { grantId: g.grantId }
            : {}),
          ...(typeof g.isLiveProtected === "boolean"
            ? { isLiveProtected: g.isLiveProtected }
            : {}),
          ...(typeof g.importCurrentUsage === "boolean"
            ? { importCurrentUsage: g.importCurrentUsage }
            : {}),
          ...(g.note === null || typeof g.note === "string"
            ? { note: g.note }
            : {}),
          bindings,
        });
      }

      try {
        const result = await importSelectedTrafficAccounts(
          serviceOptions,
          groups,
          auth.admin.userId,
        );
        return reply.code(201).send(result);
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.patch<{ Params: { id: string }; Body: unknown }>(
    "/api/admin/traffic/accounts/:id",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const accountId = positiveId(request.params.id);
      const body = plainObject(request.body);
      if (accountId === null || body === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      const allowed = new Set([
        "displayName",
        "monthlyQuotaBytes",
        "cycleDays",
        "standaloneEndsAt",
        "serviceId",
        "grantId",
        "isLiveProtected",
        "autoEnforce",
        "note",
        "deliverToBuyer",
      ]);
      if (
        Object.keys(body).length === 0 ||
        Object.keys(body).some((k) => !allowed.has(k))
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (body.displayName !== undefined && typeof body.displayName !== "string") {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (
        body.monthlyQuotaBytes !== undefined &&
        (typeof body.monthlyQuotaBytes !== "number" ||
          !Number.isSafeInteger(body.monthlyQuotaBytes))
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (
        body.cycleDays !== undefined &&
        (typeof body.cycleDays !== "number" ||
          !Number.isSafeInteger(body.cycleDays))
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (
        body.standaloneEndsAt !== undefined &&
        body.standaloneEndsAt !== null &&
        typeof body.standaloneEndsAt !== "string"
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (
        body.serviceId !== undefined &&
        body.serviceId !== null &&
        (typeof body.serviceId !== "number" ||
          !Number.isSafeInteger(body.serviceId) ||
          body.serviceId < 1)
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (
        body.grantId !== undefined &&
        body.grantId !== null &&
        (typeof body.grantId !== "number" ||
          !Number.isSafeInteger(body.grantId) ||
          body.grantId < 1)
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (
        body.isLiveProtected !== undefined &&
        typeof body.isLiveProtected !== "boolean"
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (
        body.autoEnforce !== undefined &&
        typeof body.autoEnforce !== "boolean"
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (
        body.note !== undefined &&
        body.note !== null &&
        typeof body.note !== "string"
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      let deliverToBuyer: DeliverToBuyerInput | undefined;
      if (body.deliverToBuyer !== undefined && body.deliverToBuyer !== null) {
        const parsedDeliver = parseDeliverToBuyerBody(body.deliverToBuyer);
        if (parsedDeliver === null) {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        deliverToBuyer = parsedDeliver;
      }

      try {
        const account = await updateTrafficAccount(
          serviceOptions,
          accountId,
          {
            ...(body.displayName !== undefined
              ? { displayName: body.displayName }
              : {}),
            ...(body.monthlyQuotaBytes !== undefined
              ? { monthlyQuotaBytes: body.monthlyQuotaBytes }
              : {}),
            ...(body.cycleDays !== undefined
              ? { cycleDays: body.cycleDays }
              : {}),
            ...(body.standaloneEndsAt !== undefined
              ? { standaloneEndsAt: body.standaloneEndsAt }
              : {}),
            ...(body.serviceId !== undefined
              ? { serviceId: body.serviceId }
              : {}),
            ...(body.grantId !== undefined ? { grantId: body.grantId } : {}),
            ...(body.isLiveProtected !== undefined
              ? { isLiveProtected: body.isLiveProtected }
              : {}),
            ...(body.autoEnforce !== undefined
              ? { autoEnforce: body.autoEnforce }
              : {}),
            ...(body.note !== undefined ? { note: body.note } : {}),
            ...(deliverToBuyer !== undefined ? { deliverToBuyer } : {}),
          },
          auth.admin.userId,
          auth.admin.email,
        );
        return reply.code(200).send({ account });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Params: { id: string }; Body: unknown }>(
    "/api/admin/traffic/accounts/:id/topup",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const accountId = positiveId(request.params.id);
      const body = plainObject(request.body);
      if (
        accountId === null ||
        body === null ||
        Object.keys(body).some((k) => k !== "addBytes2x") ||
        typeof body.addBytes2x !== "number"
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        const account = await addTrafficAccountTopup(
          serviceOptions,
          accountId,
          body.addBytes2x,
          auth.admin.userId,
        );
        return reply.code(200).send({ account });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Params: { id: string }; Body: unknown }>(
    "/api/admin/traffic/accounts/:id/extend-expiry",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const accountId = positiveId(request.params.id);
      const body = plainObject(request.body);
      if (
        accountId === null ||
        body === null ||
        Object.keys(body).some((k) => k !== "addDays" && k !== "resetCycle") ||
        typeof body.addDays !== "number" ||
        (body.resetCycle !== undefined && typeof body.resetCycle !== "boolean")
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        const account = await extendTrafficAccountExpiry(
          serviceOptions,
          accountId,
          body.addDays,
          auth.admin.userId,
          { resetCycle: body.resetCycle === true },
        );
        return reply.code(200).send({ account });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Params: { id: string } }>(
    "/api/admin/traffic/accounts/:id/reset-cycle",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const accountId = positiveId(request.params.id);
      if (accountId === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        const account = await resetTrafficAccountCycle(
          serviceOptions,
          accountId,
          auth.admin.userId,
        );
        return reply.code(200).send({ account });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Params: { id: string } }>(
    "/api/admin/traffic/accounts/:id/enable",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const accountId = positiveId(request.params.id);
      if (accountId === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        const account = await setTrafficAccountManualEnable(
          serviceOptions,
          accountId,
          true,
          auth.admin.userId,
        );
        return reply.code(200).send({ account });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Params: { id: string } }>(
    "/api/admin/traffic/accounts/:id/disable",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const accountId = positiveId(request.params.id);
      if (accountId === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        const account = await setTrafficAccountManualEnable(
          serviceOptions,
          accountId,
          false,
          auth.admin.userId,
        );
        return reply.code(200).send({ account });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  function parseAddLegBody(raw: unknown): AddTrafficLegInput | null {
    const obj = plainObject(raw);
    if (obj === null) return null;
    const role = obj.role;
    if (
      role !== undefined &&
      role !== "primary" &&
      role !== "live" &&
      role !== "app" &&
      role !== "backup"
    ) {
      return null;
    }
    if (obj.mode === "bind_existing") {
      if (
        typeof obj.nodeId !== "number" ||
        !Number.isSafeInteger(obj.nodeId) ||
        obj.nodeId < 1 ||
        typeof obj.clientEmail !== "string"
      ) {
        return null;
      }
      if (
        obj.importCurrentUsage !== undefined &&
        typeof obj.importCurrentUsage !== "boolean"
      ) {
        return null;
      }
      if (
        obj.excludeFromSub !== undefined &&
        typeof obj.excludeFromSub !== "boolean"
      ) {
        return null;
      }
      return {
        mode: "bind_existing",
        nodeId: obj.nodeId,
        clientEmail: obj.clientEmail,
        ...(role !== undefined ? { role } : {}),
        ...(obj.importCurrentUsage !== undefined
          ? { importCurrentUsage: obj.importCurrentUsage }
          : {}),
        ...(obj.excludeFromSub !== undefined
          ? { excludeFromSub: obj.excludeFromSub }
          : {}),
      };
    }
    if (obj.mode === "create_remote") {
      if (
        typeof obj.nodeId !== "number" ||
        !Number.isSafeInteger(obj.nodeId) ||
        obj.nodeId < 1 ||
        typeof obj.inboundId !== "number" ||
        !Number.isSafeInteger(obj.inboundId) ||
        obj.inboundId < 1 ||
        typeof obj.clientEmail !== "string"
      ) {
        return null;
      }
      if (obj.comment !== undefined && typeof obj.comment !== "string") {
        return null;
      }
      if (
        obj.targetExitKey !== undefined &&
        obj.targetExitKey !== null &&
        typeof obj.targetExitKey !== "string"
      ) {
        return null;
      }
      if (
        obj.confirmPort443Routing !== undefined &&
        typeof obj.confirmPort443Routing !== "boolean"
      ) {
        return null;
      }
      if (
        obj.excludeFromSub !== undefined &&
        typeof obj.excludeFromSub !== "boolean"
      ) {
        return null;
      }
      if (
        obj.terminalProfile !== undefined &&
        obj.terminalProfile !== "wg_carrier" &&
        obj.terminalProfile !== "wireguard_full" &&
        obj.terminalProfile !== "socks_app"
      ) {
        return null;
      }
      return {
        mode: "create_remote",
        nodeId: obj.nodeId,
        inboundId: obj.inboundId,
        clientEmail: obj.clientEmail,
        ...(obj.comment !== undefined ? { comment: obj.comment } : {}),
        ...(role !== undefined ? { role } : {}),
        ...(obj.terminalProfile !== undefined
          ? { terminalProfile: obj.terminalProfile }
          : {}),
        ...(obj.targetExitKey !== undefined
          ? { targetExitKey: obj.targetExitKey }
          : {}),
        ...(obj.confirmPort443Routing !== undefined
          ? { confirmPort443Routing: obj.confirmPort443Routing }
          : {}),
        ...(obj.excludeFromSub !== undefined
          ? { excludeFromSub: obj.excludeFromSub }
          : {}),
      };
    }
    return null;
  }

  app.get<{ Params: { id: string } }>(
    "/api/admin/traffic/nodes/:id/panel-url",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      const nodeId = positiveId(request.params.id);
      if (nodeId === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        return reply.code(200).send(
          getXuiNodePanelUrl(
            dependencies.database,
            dependencies.encKeyring,
            nodeId,
          ),
        );
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.get<{ Params: { id: string } }>(
    "/api/admin/traffic/nodes/:id/inbounds",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      const nodeId = positiveId(request.params.id);
      if (nodeId === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        const result = await listXuiNodeProvisioningOptions(
          serviceOptions,
          nodeId,
        );
        return reply.code(200).send(result);
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Body: unknown }>(
    "/api/admin/traffic/accounts",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const body = plainObject(request.body);
      if (
        body === null ||
        typeof body.accountKey !== "string" ||
        typeof body.displayName !== "string" ||
        typeof body.monthlyQuotaBytes !== "number" ||
        !Number.isSafeInteger(body.monthlyQuotaBytes)
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      let initialLeg: AddTrafficLegInput | null | undefined;
      if (body.initialLeg !== undefined && body.initialLeg !== null) {
        const parsedLeg = parseAddLegBody(body.initialLeg);
        if (parsedLeg === null) {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        initialLeg = parsedLeg;
      }
      let deliverToBuyer: DeliverToBuyerInput | undefined;
      if (body.deliverToBuyer !== undefined && body.deliverToBuyer !== null) {
        const parsedDeliver = parseDeliverToBuyerBody(body.deliverToBuyer);
        if (parsedDeliver === null) {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        deliverToBuyer = parsedDeliver;
      }
      try {
        const account = await createManagedTrafficAccount(
          serviceOptions,
          {
            accountKey: body.accountKey,
            displayName: body.displayName,
            monthlyQuotaBytes: body.monthlyQuotaBytes,
            ...(typeof body.cycleDays === "number"
              ? { cycleDays: body.cycleDays }
              : {}),
            ...(body.standaloneEndsAt === null ||
            typeof body.standaloneEndsAt === "string"
              ? { standaloneEndsAt: body.standaloneEndsAt }
              : {}),
            ...(body.serviceId === null || typeof body.serviceId === "number"
              ? { serviceId: body.serviceId }
              : {}),
            ...(body.grantId === null || typeof body.grantId === "number"
              ? { grantId: body.grantId }
              : {}),
            ...(typeof body.isLiveProtected === "boolean"
              ? { isLiveProtected: body.isLiveProtected }
              : {}),
            ...(typeof body.autoEnforce === "boolean"
              ? { autoEnforce: body.autoEnforce }
              : {}),
            ...(body.note === null || typeof body.note === "string"
              ? { note: body.note }
              : {}),
            ...(initialLeg !== undefined ? { initialLeg } : {}),
            ...(deliverToBuyer !== undefined ? { deliverToBuyer } : {}),
          },
          auth.admin.userId,
          auth.admin.email,
        );
        return reply.code(201).send({ account });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Params: { id: string }; Body: unknown }>(
    "/api/admin/traffic/accounts/:id/deliver",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const accountId = positiveId(request.params.id);
      const deliverPayload = parseDeliverToBuyerBody(request.body);
      if (accountId === null || deliverPayload === null || !deliverPayload.enabled) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        const account = await deliverTrafficAccountToBuyer(
          serviceOptions,
          accountId,
          deliverPayload,
          { adminUserId: auth.admin.userId, adminEmail: auth.admin.email },
        );
        return reply.code(200).send({ account });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.delete<{ Params: { id: string }; Body: unknown }>(
    "/api/admin/traffic/accounts/:id",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const accountId = positiveId(request.params.id);
      if (accountId === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      let deleteRemoteClients = false;
      if (request.body !== undefined && request.body !== null) {
        const body = plainObject(request.body);
        if (
          body === null ||
          (body.deleteRemoteClients !== undefined &&
            typeof body.deleteRemoteClients !== "boolean")
        ) {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        deleteRemoteClients = body.deleteRemoteClients === true;
      }
      try {
        await deleteTrafficAccount(
          serviceOptions,
          accountId,
          deleteRemoteClients,
          auth.admin.userId,
        );
        return reply.code(200).send({ deleted: true });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Params: { id: string }; Body: unknown }>(
    "/api/admin/traffic/accounts/:id/bindings",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const accountId = positiveId(request.params.id);
      const legInput = parseAddLegBody(request.body);
      if (accountId === null || legInput === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        const account = await addBindingToTrafficAccount(
          serviceOptions,
          accountId,
          legInput,
          auth.admin.userId,
        );
        return reply.code(201).send({ account });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.delete<{ Params: { id: string; bindingId: string }; Body: unknown }>(
    "/api/admin/traffic/accounts/:id/bindings/:bindingId",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const accountId = positiveId(request.params.id);
      const bindingId = positiveId(request.params.bindingId);
      if (accountId === null || bindingId === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      let deleteRemoteClient = false;
      if (request.body !== undefined && request.body !== null) {
        const body = plainObject(request.body);
        if (
          body === null ||
          (body.deleteRemoteClient !== undefined &&
            typeof body.deleteRemoteClient !== "boolean")
        ) {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        deleteRemoteClient = body.deleteRemoteClient === true;
      }
      try {
        const account = await removeBindingFromTrafficAccount(
          serviceOptions,
          accountId,
          bindingId,
          deleteRemoteClient,
          auth.admin.userId,
        );
        return reply.code(200).send({ account });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.patch<{ Params: { id: string; bindingId: string }; Body: unknown }>(
    "/api/admin/traffic/accounts/:id/bindings/:bindingId",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const accountId = positiveId(request.params.id);
      const bindingId = positiveId(request.params.bindingId);
      const body = plainObject(request.body);
      const allowed = new Set([
        "comment",
        "role",
        "enabled",
        "clearEmailAlert",
        "excludeFromSub",
        "targetExitKey",
      ]);
      if (
        accountId === null ||
        bindingId === null ||
        body === null ||
        Object.keys(body).length === 0 ||
        Object.keys(body).some((k) => !allowed.has(k))
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (body.comment !== undefined && typeof body.comment !== "string") {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (
        body.role !== undefined &&
        body.role !== "primary" &&
        body.role !== "live" &&
        body.role !== "app" &&
        body.role !== "backup"
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (body.enabled !== undefined && typeof body.enabled !== "boolean") {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (
        body.clearEmailAlert !== undefined &&
        typeof body.clearEmailAlert !== "boolean"
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (
        body.excludeFromSub !== undefined &&
        typeof body.excludeFromSub !== "boolean"
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      if (
        body.targetExitKey !== undefined &&
        typeof body.targetExitKey !== "string"
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        const account = await updateTrafficBinding(
          serviceOptions,
          accountId,
          bindingId,
          {
            ...(body.comment !== undefined ? { comment: body.comment } : {}),
            ...(body.role !== undefined ? { role: body.role } : {}),
            ...(body.enabled !== undefined ? { enabled: body.enabled } : {}),
            ...(body.clearEmailAlert !== undefined
              ? { clearEmailAlert: body.clearEmailAlert }
              : {}),
            ...(body.excludeFromSub !== undefined
              ? { excludeFromSub: body.excludeFromSub }
              : {}),
            ...(body.targetExitKey !== undefined
              ? { targetExitKey: body.targetExitKey }
              : {}),
          },
          auth.admin.userId,
        );
        return reply.code(200).send({ account });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.patch<{ Params: { id: string; bindingId: string }; Body: unknown }>(
    "/api/admin/traffic/accounts/:id/bindings/:bindingId/comment",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const accountId = positiveId(request.params.id);
      const bindingId = positiveId(request.params.bindingId);
      const body = plainObject(request.body);
      if (
        accountId === null ||
        bindingId === null ||
        body === null ||
        Object.keys(body).some((k) => k !== "comment") ||
        typeof body.comment !== "string"
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        const account = await updateTrafficBindingComment(
          serviceOptions,
          accountId,
          bindingId,
          body.comment,
          auth.admin.userId,
        );
        return reply.code(200).send({ account });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.get<{ Params: { id: string; bindingId: string } }>(
    "/api/admin/traffic/accounts/:id/bindings/:bindingId/links",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      const accountId = positiveId(request.params.id);
      const bindingId = positiveId(request.params.bindingId);
      if (accountId === null || bindingId === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        const result = await fetchTrafficBindingShareLinks(
          serviceOptions,
          accountId,
          bindingId,
        );
        return reply.code(200).send(result);
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Params: { id: string }; Body: unknown }>(
    "/api/admin/traffic/accounts/:id/sub-token",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const accountId = positiveId(request.params.id);
      if (accountId === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      let rotate = false;
      if (request.body !== undefined && request.body !== null) {
        const body = plainObject(request.body);
        if (
          body === null ||
          Object.keys(body).some((k) => k !== "rotate") ||
          (body.rotate !== undefined && typeof body.rotate !== "boolean")
        ) {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        rotate = body.rotate === true;
      }
      try {
        const tokenInfo = ensureOrRotateTrafficAccountSubToken(
          dependencies.database,
          dependencies.encKeyring,
          accountId,
          rotate,
          auth.admin.userId,
          dependencies.now,
          dependencies.publicWebOrigin,
        );
        return reply.code(200).send(tokenInfo);
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.get<{ Querystring: { q?: string } }>(
    "/api/admin/traffic/clients/search",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (
        request.query.q !== undefined &&
        typeof request.query.q !== "string"
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        const result = await searchClientsAcrossNodes(
          serviceOptions,
          request.query.q,
        );
        return reply.code(200).send(result);
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.put<{ Params: { exitKey: string }; Body: unknown }>(
    "/api/admin/traffic/exits/:exitKey/note",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const body = plainObject(request.body);
      const allowedExitKeys = new Set(["label", "region", "exitDomain", "exitIp"]);
      const optStr = (v: unknown) =>
        v === undefined || v === null || typeof v === "string";
      if (
        body === null ||
        Object.keys(body).length === 0 ||
        Object.keys(body).some((k) => !allowedExitKeys.has(k)) ||
        !optStr(body.label) ||
        !optStr(body.region) ||
        !optStr(body.exitDomain) ||
        !optStr(body.exitIp)
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        const result = upsertResidentialExitNote(
          dependencies.database,
          request.params.exitKey,
          {
            ...(body.label !== undefined
              ? { label: body.label as string | null }
              : {}),
            ...(body.region !== undefined
              ? { region: body.region as string | null }
              : {}),
            ...(body.exitDomain !== undefined
              ? { exitDomain: body.exitDomain as string | null }
              : {}),
            ...(body.exitIp !== undefined
              ? { exitIp: body.exitIp as string | null }
              : {}),
          },
          auth.admin.userId,
          dependencies.now,
        );
        return reply.code(200).send(result);
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Params: { id: string }; Body: unknown }>(
    "/api/admin/traffic/nodes/:id/apply-pending-routes",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const nodeId = positiveId(request.params.id);
      if (nodeId === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      let force = false;
      if (request.body !== undefined && request.body !== null) {
        const body = plainObject(request.body);
        if (
          body === null ||
          Object.keys(body).some((k) => k !== "force") ||
          (body.force !== undefined && typeof body.force !== "boolean")
        ) {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        force = body.force === true;
      }
      try {
        const result = await applyPendingNodeRoutesNow(
          serviceOptions,
          nodeId,
          { force },
          auth.admin.userId,
        );
        return reply.code(200).send({
          ...result,
          ...buildOverviewPayload(),
        });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Params: { id: string }; Body: unknown }>(
    "/api/admin/traffic/nodes/:id/rollback-routing",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const nodeId = positiveId(request.params.id);
      if (nodeId === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      let force = false;
      if (request.body !== undefined && request.body !== null) {
        const body = plainObject(request.body);
        if (
          body === null ||
          Object.keys(body).some((k) => k !== "force") ||
          (body.force !== undefined && typeof body.force !== "boolean")
        ) {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        force = body.force === true;
      }
      try {
        const result = await rollbackLatestNodeRoutingSnapshot(
          serviceOptions,
          nodeId,
          { force },
          auth.admin.userId,
        );
        return reply.code(200).send({
          ...result,
          ...buildOverviewPayload(),
        });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  // =========================================================================
  // Centralized Residential Exit Pool Management Routes
  // =========================================================================
  app.get("/api/admin/traffic/residential-pool", async (request, reply) => {
    setNoStore(reply);
    const auth = authorizeAdmin(request, dependencies);
    if (!auth.ok) {
      return reply.code(auth.statusCode).send(errorBody(auth.code));
    }
    try {
      return reply.code(200).send({
        residentialPool: listResidentialExitPool(
          dependencies.database,
          dependencies.now,
        ),
      });
    } catch (error) {
      return domainErrorReply(error, reply);
    }
  });

  app.post(
    "/api/admin/traffic/residential-pool/extract",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      try {
        const result = await extractResidentialExitsFromNodes(
          serviceOptions,
          auth.admin.userId,
        );
        return reply.code(200).send({
          ...result,
          ...buildOverviewPayload(),
        });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Body: unknown }>(
    "/api/admin/traffic/residential-pool/init-script",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const body =
        request.body === undefined || request.body === null
          ? {}
          : plainObject(request.body);
      if (body === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      const optStr = (v: unknown) =>
        v === undefined || v === null || typeof v === "string";
      const optNum = (v: unknown) =>
        v === undefined || (typeof v === "number" && Number.isSafeInteger(v));
      if (
        !optStr(body.labelPrefix) ||
        !optStr(body.region) ||
        !optStr(body.isp) ||
        !optNum(body.startPort) ||
        !optNum(body.endPort)
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        const generated = generateResidentialInitScript({
          labelPrefix: (body.labelPrefix as string | null | undefined) ?? null,
          region: (body.region as string | null | undefined) ?? null,
          isp: (body.isp as string | null | undefined) ?? null,
          ...(typeof body.startPort === "number"
            ? { startPort: body.startPort }
            : {}),
          ...(typeof body.endPort === "number"
            ? { endPort: body.endPort }
            : {}),
        });
        return reply.code(200).send(generated);
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Body: unknown }>(
    "/api/admin/traffic/residential-pool/import",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const body = plainObject(request.body);
      if (body === null || typeof body.rawText !== "string") {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      const optStr = (v: unknown) =>
        v === undefined || v === null || typeof v === "string";
      if (
        !optStr(body.defaultRegion) ||
        !optStr(body.defaultIsp) ||
        !optStr(body.vendorName) ||
        !optStr(body.monthlyCostNote) ||
        !optStr(body.upstreamExpiresAt) ||
        (body.allocationMode !== undefined &&
          body.allocationMode !== "exclusive" &&
          body.allocationMode !== "shared") ||
        (body.maxAccounts !== undefined &&
          (typeof body.maxAccounts !== "number" ||
            !Number.isSafeInteger(body.maxAccounts))) ||
        (body.monthlyCapBytes !== undefined &&
          (typeof body.monthlyCapBytes !== "number" ||
            !Number.isSafeInteger(body.monthlyCapBytes)))
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        const result = importResidentialExitsBatch(
          serviceOptions,
          {
            rawText: body.rawText,
            defaultRegion:
              (body.defaultRegion as string | null | undefined) ?? null,
            defaultIsp: (body.defaultIsp as string | null | undefined) ?? null,
            ...(body.allocationMode !== undefined
              ? {
                  allocationMode:
                    body.allocationMode as ResidentialAllocationMode,
                }
              : {}),
            ...(typeof body.maxAccounts === "number"
              ? { maxAccounts: body.maxAccounts }
              : {}),
            vendorName: (body.vendorName as string | null | undefined) ?? null,
            monthlyCostNote:
              (body.monthlyCostNote as string | null | undefined) ?? null,
            ...(typeof body.monthlyCapBytes === "number"
              ? { monthlyCapBytes: body.monthlyCapBytes }
              : {}),
            upstreamExpiresAt:
              (body.upstreamExpiresAt as string | null | undefined) ?? null,
          },
          auth.admin.userId,
        );
        await inspectResidentialExitsIpIntel(
          serviceOptions,
          { probeSocksEgress: false },
          null,
        );
        return reply.code(200).send({
          importedCount: result.importedCount,
          ...buildOverviewPayload(),
        });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Body: unknown }>(
    "/api/admin/traffic/residential-pool/inspect-ip",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      let exitIds: number[] | undefined;
      let probeSocksEgress: boolean | undefined;
      let calibrateRegionAndIsp: boolean | undefined;
      if (request.body !== undefined && request.body !== null) {
        const body = plainObject(request.body);
        if (body === null) {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        if (body.exitIds !== undefined) {
          if (
            !Array.isArray(body.exitIds) ||
            body.exitIds.some(
              (id) =>
                typeof id !== "number" || !Number.isSafeInteger(id) || id < 1,
            )
          ) {
            return reply.code(400).send(errorBody("invalid_request"));
          }
          exitIds = body.exitIds as number[];
        }
        if (body.probeSocksEgress !== undefined) {
          if (typeof body.probeSocksEgress !== "boolean") {
            return reply.code(400).send(errorBody("invalid_request"));
          }
          probeSocksEgress = body.probeSocksEgress;
        }
        if (body.calibrateRegionAndIsp !== undefined) {
          if (typeof body.calibrateRegionAndIsp !== "boolean") {
            return reply.code(400).send(errorBody("invalid_request"));
          }
          calibrateRegionAndIsp = body.calibrateRegionAndIsp;
        }
      }
      try {
        const result = await inspectResidentialExitsIpIntel(
          serviceOptions,
          {
            ...(exitIds !== undefined ? { exitIds } : {}),
            ...(probeSocksEgress !== undefined ? { probeSocksEgress } : {}),
            ...(calibrateRegionAndIsp !== undefined
              ? { calibrateRegionAndIsp }
              : {}),
          },
          auth.admin.userId,
        );
        return reply.code(200).send({
          ...result,
          ...buildOverviewPayload(),
        });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Body: unknown }>(
    "/api/admin/traffic/residential-pool/probe",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      let exitIds: number[] | undefined;
      if (request.body !== undefined && request.body !== null) {
        const body = plainObject(request.body);
        if (body === null) {
          return reply.code(400).send(errorBody("invalid_request"));
        }
        if (body.exitIds !== undefined) {
          if (
            !Array.isArray(body.exitIds) ||
            body.exitIds.some(
              (id) =>
                typeof id !== "number" || !Number.isSafeInteger(id) || id < 1,
            )
          ) {
            return reply.code(400).send(errorBody("invalid_request"));
          }
          exitIds = body.exitIds as number[];
        }
      }
      try {
        const result = await probeResidentialExitsHealth(
          serviceOptions,
          exitIds,
        );
        return reply.code(200).send({
          ...result,
          ...buildOverviewPayload(),
        });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.patch<{ Params: { hostId: string }; Body: unknown }>(
    "/api/admin/traffic/residential-pool/hosts/:hostId",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const hostId = positiveId(request.params.hostId);
      const body = plainObject(request.body);
      if (hostId === null || body === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      const optStr = (v: unknown) =>
        v === undefined || v === null || typeof v === "string";
      if (
        (body.label !== undefined && typeof body.label !== "string") ||
        !optStr(body.region) ||
        !optStr(body.isp) ||
        !optStr(body.vendorName) ||
        !optStr(body.monthlyCostNote) ||
        !optStr(body.upstreamExpiresAt) ||
        !optStr(body.note) ||
        (body.monthlyCapBytes !== undefined &&
          (typeof body.monthlyCapBytes !== "number" ||
            !Number.isSafeInteger(body.monthlyCapBytes))) ||
        (body.billingResetDay !== undefined &&
          (typeof body.billingResetDay !== "number" ||
            !Number.isSafeInteger(body.billingResetDay)))
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        updateResidentialExitHost(
          dependencies.database,
          hostId,
          {
            ...(typeof body.label === "string" ? { label: body.label } : {}),
            ...(body.region !== undefined
              ? { region: body.region as string | null }
              : {}),
            ...(body.isp !== undefined
              ? { isp: body.isp as string | null }
              : {}),
            ...(typeof body.monthlyCapBytes === "number"
              ? { monthlyCapBytes: body.monthlyCapBytes }
              : {}),
            ...(typeof body.billingResetDay === "number"
              ? { billingResetDay: body.billingResetDay }
              : {}),
            ...(body.vendorName !== undefined
              ? { vendorName: body.vendorName as string | null }
              : {}),
            ...(body.monthlyCostNote !== undefined
              ? { monthlyCostNote: body.monthlyCostNote as string | null }
              : {}),
            ...(body.upstreamExpiresAt !== undefined
              ? { upstreamExpiresAt: body.upstreamExpiresAt as string | null }
              : {}),
            ...(body.note !== undefined
              ? { note: body.note as string | null }
              : {}),
          },
          auth.admin.userId,
          dependencies.now,
        );
        return reply.code(200).send(buildOverviewPayload());
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.patch<{ Params: { exitId: string }; Body: unknown }>(
    "/api/admin/traffic/residential-pool/exits/:exitId",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const exitId = positiveId(request.params.exitId);
      const body = plainObject(request.body);
      if (exitId === null || body === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      const optStr = (v: unknown) =>
        v === undefined || v === null || typeof v === "string";
      if (
        (body.label !== undefined && typeof body.label !== "string") ||
        !optStr(body.region) ||
        !optStr(body.isp) ||
        !optStr(body.egressIp) ||
        !optStr(body.purityNote) ||
        !optStr(body.upstreamExpiresAt) ||
        !optStr(body.note) ||
        (body.allocationMode !== undefined &&
          body.allocationMode !== "exclusive" &&
          body.allocationMode !== "shared") ||
        (body.maxAccounts !== undefined &&
          (typeof body.maxAccounts !== "number" ||
            !Number.isSafeInteger(body.maxAccounts))) ||
        (body.purityStatus !== undefined &&
          body.purityStatus !== "clean" &&
          body.purityStatus !== "polluted_disabled" &&
          body.purityStatus !== "standby")
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        updateResidentialExitMeta(
          dependencies.database,
          exitId,
          {
            ...(typeof body.label === "string" ? { label: body.label } : {}),
            ...(body.region !== undefined
              ? { region: body.region as string | null }
              : {}),
            ...(body.isp !== undefined
              ? { isp: body.isp as string | null }
              : {}),
            ...(body.egressIp !== undefined
              ? { egressIp: body.egressIp as string | null }
              : {}),
            ...(body.allocationMode !== undefined
              ? {
                  allocationMode:
                    body.allocationMode as ResidentialAllocationMode,
                }
              : {}),
            ...(typeof body.maxAccounts === "number"
              ? { maxAccounts: body.maxAccounts }
              : {}),
            ...(body.purityStatus !== undefined
              ? { purityStatus: body.purityStatus as ResidentialPurityStatus }
              : {}),
            ...(body.purityNote !== undefined
              ? { purityNote: body.purityNote as string | null }
              : {}),
            ...(body.upstreamExpiresAt !== undefined
              ? { upstreamExpiresAt: body.upstreamExpiresAt as string | null }
              : {}),
            ...(body.note !== undefined
              ? { note: body.note as string | null }
              : {}),
          },
          auth.admin.userId,
          dependencies.now,
        );
        return reply.code(200).send(buildOverviewPayload());
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.delete<{ Params: { exitId: string } }>(
    "/api/admin/traffic/residential-pool/exits/:exitId",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const exitId = positiveId(request.params.exitId);
      if (exitId === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        deleteResidentialExit(
          dependencies.database,
          exitId,
          auth.admin.userId,
          dependencies.now,
        );
        return reply.code(200).send({
          deleted: true,
          ...buildOverviewPayload(),
        });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Params: { exitId: string }; Body: unknown }>(
    "/api/admin/traffic/residential-pool/exits/:exitId/sync-nodes",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const exitId = positiveId(request.params.exitId);
      const body = plainObject(request.body);
      if (
        exitId === null ||
        body === null ||
        !Array.isArray(body.nodeIds) ||
        body.nodeIds.some(
          (id) => typeof id !== "number" || !Number.isSafeInteger(id) || id < 1,
        )
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        const result = await syncResidentialExitToNodes(
          serviceOptions,
          exitId,
          body.nodeIds as number[],
          auth.admin.userId,
        );
        return reply.code(200).send({
          ...result,
          ...buildOverviewPayload(),
        });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Params: { exitId: string }; Body: unknown }>(
    "/api/admin/traffic/residential-pool/exits/:exitId/replace",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const exitId = positiveId(request.params.exitId);
      const body = plainObject(request.body);
      if (
        exitId === null ||
        body === null ||
        (body.protocol !== "socks" && body.protocol !== "shadowsocks") ||
        typeof body.connectHost !== "string" ||
        typeof body.connectPort !== "number" ||
        !Number.isSafeInteger(body.connectPort)
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      const optStr = (v: unknown) =>
        v === undefined || v === null || typeof v === "string";
      if (
        !optStr(body.egressIp) ||
        !optStr(body.cipherOrFlow) ||
        !optStr(body.username) ||
        !optStr(body.password) ||
        !optStr(body.label) ||
        !optStr(body.region)
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        const result = await replaceResidentialExitEndpoint(
          serviceOptions,
          exitId,
          {
            protocol: body.protocol,
            connectHost: body.connectHost,
            connectPort: body.connectPort,
            ...(body.egressIp !== undefined
              ? { egressIp: body.egressIp as string | null }
              : {}),
            ...(body.cipherOrFlow !== undefined
              ? { cipherOrFlow: body.cipherOrFlow as string | null }
              : {}),
            ...(body.username !== undefined
              ? { username: body.username as string | null }
              : {}),
            ...(body.password !== undefined
              ? { password: body.password as string | null }
              : {}),
            ...(typeof body.label === "string" ? { label: body.label } : {}),
            ...(body.region !== undefined
              ? { region: body.region as string | null }
              : {}),
          },
          auth.admin.userId,
        );
        return reply.code(200).send({
          ...result,
          ...buildOverviewPayload(),
        });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Params: { exitId: string } }>(
    "/api/admin/traffic/residential-pool/exits/:exitId/detect-egress-ip",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const exitId = positiveId(request.params.exitId);
      if (exitId === null) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        const result = await detectResidentialExitEgressIp(
          serviceOptions,
          exitId,
          auth.admin.userId,
        );
        return reply.code(200).send({
          ...result,
          ...buildOverviewPayload(),
        });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  app.post<{ Params: { bindingId: string }; Body: unknown }>(
    "/api/admin/traffic/bindings/:bindingId/switch-port-exit",
    async (request, reply) => {
      setNoStore(reply);
      const auth = authorizeAdmin(request, dependencies);
      if (!auth.ok) {
        return reply.code(auth.statusCode).send(errorBody(auth.code));
      }
      if (!verifyAdminCsrf(request, dependencies, auth.admin.sessionTokenHash)) {
        return reply.code(403).send(errorBody("csrf_invalid"));
      }
      const bindingId = positiveId(request.params.bindingId);
      const body = plainObject(request.body);
      if (
        bindingId === null ||
        body === null ||
        typeof body.targetExitId !== "number" ||
        !Number.isSafeInteger(body.targetExitId) ||
        body.targetExitId < 1
      ) {
        return reply.code(400).send(errorBody("invalid_request"));
      }
      try {
        const result = await switchNon443InboundPortResidentialExit(
          serviceOptions,
          bindingId,
          body.targetExitId,
          auth.admin.userId,
        );
        return reply.code(200).send({
          ...result,
          ...buildOverviewPayload(),
        });
      } catch (error) {
        return domainErrorReply(error, reply);
      }
    },
  );

  // Public token-authenticated aggregated subscription endpoint (pooled 2X Subscription-Userinfo + multi-node Base64 or Clash.Meta YAML)
  app.get<{
    Params: { token: string };
    Querystring: { format?: string; target?: string; client?: string };
  }>(
    "/api/sub/traffic/:token",
    async (request, reply) => {
      setNoStore(reply);
      try {
        const resolved = await resolveAggregatedTrafficSubscription(
          serviceOptions,
          request.params.token,
        );
        if (resolved === null) {
          return reply.code(404).send(errorBody("subscription_not_found"));
        }
        const format = detectSubscriptionFormat({
          queryFormat:
            request.query.format ??
            request.query.target ??
            request.query.client ??
            null,
          userAgent:
            typeof request.headers["user-agent"] === "string"
              ? request.headers["user-agent"]
              : null,
        });
        void reply.header("Subscription-Userinfo", resolved.userinfoHeader);
        void reply.header("Profile-Update-Interval", "6");
        if (format === "clash") {
          const safeAscii =
            resolved.accountKey.replace(/[^A-Za-z0-9_-]/g, "") || "traffic-sub";
          const utf8Title = encodeURIComponent(
            (resolved.displayName || resolved.accountKey).trim().slice(0, 60) ||
              safeAscii,
          );
          void reply.header(
            "Content-Disposition",
            `attachment; filename="${safeAscii}.yaml"; filename*=UTF-8''${utf8Title}.yaml`,
          );
          void reply.header("Content-Type", "text/yaml; charset=utf-8");
          return reply
            .code(200)
            .send(
              buildClashMetaSubscriptionYaml(resolved.links, {
                publicWebOrigin: dependencies.publicWebOrigin ?? null,
              }),
            );
        }
        void reply.header("Content-Type", "text/plain; charset=utf-8");
        return reply.code(200).send(resolved.bodyBase64);
      } catch {
        return reply.code(503).send(errorBody("subscription_unavailable"));
      }
    },
  );
}
