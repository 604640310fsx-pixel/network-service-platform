import type { ServerOptions as HttpsOptions } from "node:https";
import Fastify, { type FastifyInstance } from "fastify";

import { registerPaymentAdminHttpRoutes } from "./http/admin-routes.js";
import { registerAdminServiceHttpRoutes } from "./http/admin-service-routes.js";
import {
  registerSubscriptionInfoHttpRoutes,
  type SubscriptionInfoHttpDependencies,
} from "./http/subscription-info-routes.js";
import {
  registerAuthHttpRoutes,
  type AuthHttpDependencies,
} from "./http/auth-routes.js";
import {
  registerRegistrationHttpRoutes,
  type RegistrationHttpDependencies,
} from "./http/registration-routes.js";
import {
  registerInviteAdminHttpRoutes,
  type InviteAdminHttpDependencies,
} from "./http/invite-admin-routes.js";
import {
  registerDiagnosisHttpRoutes,
  type DiagnosisHttpDependencies,
} from "./http/diagnosis-routes.js";
import {
  registerAccountHttpRoutes,
  type AccountHttpDependencies,
} from "./http/account-routes.js";
import {
  registerPasswordResetHttpRoutes,
  type PasswordResetHttpDependencies,
} from "./http/password-reset-routes.js";
import {
  registerInviteHttpRoutes,
  type InviteHttpDependencies,
} from "./http/invite-routes.js";
import {
  registerTicketHttpRoutes,
  type TicketHttpDependencies,
} from "./http/ticket-routes.js";
import {
  registerPaymentHttpRoutes,
  type PaymentHttpDependencies,
} from "./http/payment-routes.js";
import {
  registerMonitorHttpRoutes,
  type MonitorHttpDependencies,
} from "./http/monitor-routes.js";
import {
  registerReferralHttpRoutes,
  type ReferralHttpDependencies,
} from "./http/referral-routes.js";
import {
  registerWalletHttpRoutes,
  type WalletHttpDependencies,
} from "./http/wallet-routes.js";
import {
  registerTrafficAdminHttpRoutes,
  type InstalledReadonlyOrderLock,
  type TrafficAdminHttpDependencies,
} from "./http/traffic-admin-routes.js";

interface HealthResponse {
  readonly status: "ok";
}

interface ReadinessResponse {
  readonly status: "ready" | "not_ready";
}

const HEALTH_RESPONSE_SCHEMA = {
  type: "object",
  additionalProperties: false,
  required: ["status"],
  properties: {
    status: { type: "string", const: "ok" },
  },
} as const;

const READY_RESPONSE_SCHEMA = {
  type: "object",
  additionalProperties: false,
  required: ["status"],
  properties: {
    status: { type: "string", const: "ready" },
  },
} as const;

const NOT_READY_RESPONSE_SCHEMA = {
  type: "object",
  additionalProperties: false,
  required: ["status"],
  properties: {
    status: { type: "string", const: "not_ready" },
  },
} as const;

export interface ReadinessDependencies {
  isReady(): boolean;
}

export interface BuildAppOptions {
  readonly loopbackHttps?: Pick<HttpsOptions, "key" | "cert" | "minVersion" | "maxVersion">;
  readonly auth?: AuthHttpDependencies;
  readonly registration?: RegistrationHttpDependencies;
  readonly inviteAdmin?: InviteAdminHttpDependencies;
  readonly diagnosis?: DiagnosisHttpDependencies;
  readonly tickets?: TicketHttpDependencies;
  readonly invites?: InviteHttpDependencies;
  readonly account?: AccountHttpDependencies;
  readonly passwordReset?: PasswordResetHttpDependencies;
  readonly payment?: PaymentHttpDependencies;
  readonly monitor?: MonitorHttpDependencies;
  readonly subscriptionInfo?: SubscriptionInfoHttpDependencies;
  readonly referral?: ReferralHttpDependencies;
  readonly wallet?: WalletHttpDependencies;
  readonly trafficAdmin?: TrafficAdminHttpDependencies;
  readonly installedReadonlyLock?: InstalledReadonlyOrderLock;
  readonly readiness?: ReadinessDependencies;
}

export function buildApp(options: BuildAppOptions = {}): FastifyInstance {
  const shared = {
    logger: false as const,
    trustProxy: (address: string) => address === "127.0.0.1" || address === "::1",
    ajv: { customOptions: { removeAdditional: false } },
  };
  const app = options.loopbackHttps
    ? Fastify({...shared,https:options.loopbackHttps}) as unknown as FastifyInstance
    : Fastify(shared);

  if (options.installedReadonlyLock !== undefined) {
    const lock = options.installedReadonlyLock;
    if (
      !Number.isSafeInteger(lock.accountId) ||
      lock.accountId < 1 ||
      !/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(lock.deliveryId) ||
      !Number.isSafeInteger(lock.generation) ||
      lock.generation < 1 ||
      typeof lock.deviceId !== "string" ||
      lock.deviceId.trim().length === 0 ||
      lock.deviceId.length > 128 ||
      !/^[a-z0-9][a-z0-9_-]{1,31}$/.test(lock.clientId)
    ) {
      throw new Error("installed_readonly_lock_invalid");
    }
    const allowedGetPaths = new Set<string>([
      "/health",
      "/ready",
      "/api/auth/me",
      "/api/admin/traffic/overview",
      "/api/admin/traffic/fleet-inventory/overview",
      "/api/admin/traffic/accounts",
      "/api/admin/traffic/nodes",
      "/api/admin/traffic/exits",
    ]);
    const allowedPostPaths = new Set<string>([
      "/api/auth/login",
      "/api/auth/logout",
      `/api/admin/traffic/accounts/${lock.accountId}/router-delivery/stage_master_config`,
    ]);
    app.addHook("onRequest", async (request, reply) => {
      const rawUrl = request.url || "/";
      const pathname = rawUrl.split("?")[0] || "/";
      const method = request.method.toUpperCase();
      const lowerPath = pathname.toLowerCase();
      const hasTraversal =
        pathname.includes("..") ||
        lowerPath.includes("%2e") ||
        lowerPath.includes("%2f") ||
        pathname.includes("//");
      const allowed =
        !hasTraversal &&
        ((method === "GET" && allowedGetPaths.has(pathname)) ||
          (method === "POST" && allowedPostPaths.has(pathname)));
      if (!allowed) {
        reply.header("Cache-Control", "no-store");
        return reply
          .code(403)
          .send({ error: { code: "installed_readonly_mode_action_forbidden" } });
      }
    });
  }

  app.get<{ Reply: HealthResponse }>(
    "/health",
    {
      schema: {
        response: {
          200: HEALTH_RESPONSE_SCHEMA,
        },
      },
    },
    async () => ({ status: "ok" }),
  );

  app.get<{ Reply: ReadinessResponse }>(
    "/ready",
    {
      schema: {
        response: {
          200: READY_RESPONSE_SCHEMA,
          503: NOT_READY_RESPONSE_SCHEMA,
        },
      },
    },
    (_request, reply) => {
      let ready = false;
      try {
        ready = options.readiness?.isReady() === true;
      } catch {
        ready = false;
      }
      reply.header("Cache-Control", "no-store");
      reply
        .code(ready ? 200 : 503)
        .send({ status: ready ? "ready" : "not_ready" });
    },
  );

  if (options.auth !== undefined) {
    registerAuthHttpRoutes(app, options.auth);
  }
  if (options.registration !== undefined) {
    registerRegistrationHttpRoutes(app, options.registration);
  }
  if (options.inviteAdmin !== undefined) {
    registerInviteAdminHttpRoutes(app, options.inviteAdmin);
  }
  if (options.diagnosis !== undefined) {
    registerDiagnosisHttpRoutes(app, options.diagnosis);
  }
  if (options.referral !== undefined) {
    registerReferralHttpRoutes(app, options.referral);
  }
  if (options.tickets !== undefined) {
    registerTicketHttpRoutes(app, options.tickets);
  }
  if (options.invites !== undefined) {
    registerInviteHttpRoutes(app, options.invites);
  }
  if (options.account !== undefined) {
    registerAccountHttpRoutes(app, options.account);
  }
  if (options.passwordReset !== undefined) {
    registerPasswordResetHttpRoutes(app, options.passwordReset);
  }
  registerMonitorHttpRoutes(app, options.monitor ?? null);
  registerSubscriptionInfoHttpRoutes(app, options.subscriptionInfo ?? null);
  const payment = options.payment ?? { enabled: false };
  registerPaymentHttpRoutes(app, payment);
  registerPaymentAdminHttpRoutes(app, payment);
  registerAdminServiceHttpRoutes(app, payment);
  if (options.wallet !== undefined) {
    registerWalletHttpRoutes(app, options.wallet);
  }
  if (options.trafficAdmin !== undefined) {
    registerTrafficAdminHttpRoutes(app, options.trafficAdmin);
  }

  return app;
}
