import { createHash, randomUUID } from "node:crypto";
import type { DatabaseConnection } from "../db.js";
import { byRouterAccount, routerBindingPlan } from "./router-slot-leases.js";
import { readRouterDelivery } from "./router-onboarding-state.js";
import { ROUTER_BLUEPRINT_REVISION, ROUTER_DAILY_PATHS, ROUTER_LIVE_PATHS, type RouterLivePath } from "./router-topology.js";
import { readTrafficAccountEffectiveState, type TrafficAccountView } from "./traffic-service.js";

export type RouterLeg = {
  readonly purpose: "live" | "daily";
  readonly path: RouterLivePath;
  readonly relayId: number;
  readonly exitId: number;
  readonly bindingId: number;
};

export interface RouterActivationIdentity {
  readonly deliveryId: string;
  readonly configurationVersion: string;
}

export interface RouterActivationPlan extends RouterActivationIdentity {
  readonly blueprintRevision?: string;
  readonly legs: readonly RouterLeg[];
}

interface DevicePlanBinding extends RouterActivationIdentity {
  readonly blueprintRevision?: string;
  readonly accountId: number;
  readonly deviceId: string;
}

/** Installed only by a consumer that authenticates both the assignment and the device observation. */
export type ReadRouterDeviceObservation = (
  plan: RouterActivationPlan & { readonly accountId: number },
  signal: AbortSignal,
) => Promise<{
  readonly assignment: DevicePlanBinding & { readonly assignedAt: string; readonly expiresAt: string };
  readonly receipt: DevicePlanBinding & {
    readonly appliedAt: string;
    readonly verifiedAt: string;
    readonly expiresAt: string;
    readonly legs: readonly (RouterLeg & { readonly reachable: boolean })[];
  };
} | null>;

interface RouterActivationView {
  readonly status: "pending" | "confirmed";
  readonly identity: RouterActivationIdentity | null;
}

interface PlanEventRow {
  readonly id: number;
  readonly account_id: number;
  readonly details_json: string;
  readonly created_at: string;
}

const validId = (value: unknown): value is number =>
  typeof value === "number" && Number.isSafeInteger(value) && value > 0;
const time = (value: unknown) => typeof value === "string" ? Date.parse(value) : NaN;
const legKey = (leg: RouterLeg) => `${leg.purpose}:${leg.path}`;
const expectedKeys = [...ROUTER_LIVE_PATHS.map((path) => `live:${path}`), ...ROUTER_DAILY_PATHS.map((path) => `daily:${path}`)];

function isLeg(value: unknown): value is RouterLeg {
  if (value === null || typeof value !== "object") return false;
  const leg = value as Partial<RouterLeg>;
  return (leg.purpose === "live" || leg.purpose === "daily") &&
    ROUTER_LIVE_PATHS.some((path) => path === leg.path) &&
    validId(leg.relayId) && validId(leg.exitId) && validId(leg.bindingId);
}

function isStockSampleEvidenceOrderDetails(detailsJson: string): boolean {
  try {
    const parsed = JSON.parse(detailsJson) as {
      readonly admissionMode?: unknown;
      readonly stockSampleDevicePin?: {
        readonly approvedDeviceCommitment?: unknown;
        readonly evidenceSha256?: unknown;
      };
    };
    return (
      parsed.admissionMode === "stock_3x_sample_evidence_v1" &&
      typeof parsed.stockSampleDevicePin?.approvedDeviceCommitment === "string" &&
      typeof parsed.stockSampleDevicePin?.evidenceSha256 === "string"
    );
  } catch {
    return false;
  }
}

function configurationVersion(
  database: DatabaseConnection, accountId: number, legs: readonly RouterLeg[], now: number, blueprintRevision?: string,
  allowStaged = false, allowApplying = false, allowDisabledEvidenceRelays = false,
) {
  if (legs.length !== expectedKeys.length || new Set(legs.map(legKey)).size !== legs.length ||
      new Set(legs.map((leg) => leg.bindingId)).size !== legs.length) return null;
  const account = database.prepare(
    "SELECT account_key, service_id, grant_id FROM traffic_accounts WHERE id = ?",
  ).all(accountId)[0];
  const count = database.prepare("SELECT COUNT(*) AS n FROM traffic_account_bindings WHERE account_id = ?")
    .all(accountId)[0] as { readonly n: number };
  if (!account || count.n !== legs.length) return null;
  const lease = byRouterAccount(database,accountId);
  if (lease && lease.state !== "ready" && !(allowApplying && lease.state === "applying")) return null;
  const allowEvidenceDisabledFlag = allowStaged && allowDisabledEvidenceRelays ? 1 : 0;
  const current = database.prepare(
    `SELECT b.node_id, b.inbound_id, b.inbound_port, b.client_uuid, b.client_email, b.role, b.exit_group_key,
           b.outbound_tag, b.desired_exit_group_key, n.relay_ip, n.relay_domain, n.public_host,
           e.connect_host, e.connect_port, e.protocol, e.cipher_or_flow, e.host_id, e.egress_ip, e.cred_tag, h.primary_ip,
           e.upstream_expires_at AS exit_expires, h.upstream_expires_at AS host_expires
    FROM traffic_account_bindings b
    JOIN xui_nodes n ON n.id = b.node_id AND (n.is_enabled = 1 OR (? = 1 AND n.is_enabled = 0 AND length(n.token_ciphertext) = 0))
    JOIN residential_exits e ON e.id = ? AND e.purity_status != 'polluted_disabled'
    LEFT JOIN residential_exit_hosts h ON h.id = e.host_id
    WHERE b.id = ? AND b.account_id = ? AND b.node_id = ?
      AND (b.remote_enabled = 1 OR ? = 1) AND b.route_status = 'routed' AND b.exclude_from_sub = 1 AND b.role = ?`,
  );
  const inputs = [];
  for (const key of expectedKeys) {
    const leg = legs.find((candidate) => legKey(candidate) === key);
    if (!leg) return null;
    const row = current.all(allowEvidenceDisabledFlag, leg.exitId, leg.bindingId, accountId, leg.relayId, allowStaged ? 1 : 0,
      leg.purpose === "daily" ? "app" : leg.path.endsWith("E2") ? "backup" : "live")[0] as
      { readonly exit_expires: string | null; readonly host_expires: string | null } | undefined;
    if (!row || [row.exit_expires, row.host_expires].some((expiry) => expiry !== null && !(time(expiry) > now))) return null;
    inputs.push([legKey(leg), leg.bindingId, leg.relayId, leg.exitId, row]);
  }
  // Preserve pre-blueprint plan digests and bind only new deliveries to this revision.
  const versionedInputs = blueprintRevision === undefined ? [account, inputs] : [account, inputs, blueprintRevision];
  if (lease) versionedInputs.push([lease.generation,routerBindingPlan(lease).peers]);
  return createHash("sha256").update(JSON.stringify(versionedInputs)).digest("hex");
}

export function createRouterActivationPlan(
  database: DatabaseConnection, accountId: number, legs: readonly RouterLeg[], createdAt: string,
  staged = false, allowDisabledEvidenceRelays = false,
): RouterActivationPlan {
  const blueprintRevision = ROUTER_BLUEPRINT_REVISION;
  const version = configurationVersion(
    database, accountId, legs, time(createdAt), blueprintRevision, staged, staged, staged && allowDisabledEvidenceRelays,
  );
  if (version === null) throw new Error("Router activation plan does not match committed bindings");
  return { deliveryId: randomUUID(), configurationVersion: version, blueprintRevision, legs };
}

export function readBoundRouterPlan(database: DatabaseConnection, accountId: number, now: number) {
  const row = database.prepare(`SELECT details_json,created_at FROM traffic_control_events
    WHERE account_id=? AND event_type='router_plan_ready' ORDER BY id DESC LIMIT 1`)
    .all(accountId)[0] as Pick<PlanEventRow,"details_json" | "created_at"> | undefined;
  const plan = row && readPlan(row.details_json);
  const lease = byRouterAccount(database,accountId);
  const allowDisabledEvidenceRelays = row ? isStockSampleEvidenceOrderDetails(row.details_json) : false;
  if (!row || !plan || plan.blueprintRevision !== ROUTER_BLUEPRINT_REVISION || !lease || lease.state !== "ready" ||
    configurationVersion(database,accountId,plan.legs,now,plan.blueprintRevision,true,false,allowDisabledEvidenceRelays) !== plan.configurationVersion) return null;
  return {plan,lease,createdAt:row.created_at};
}

function readPlan(details: string): RouterActivationPlan | null {
  try {
    const data = JSON.parse(details)?.routerActivation;
    if (!data || typeof data.deliveryId !== "string" ||
        !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(data.deliveryId) ||
        typeof data.configurationVersion !== "string" || !/^[0-9a-f]{64}$/.test(data.configurationVersion) ||
        !Array.isArray(data.legs) || data.legs.length !== expectedKeys.length || !data.legs.every(isLeg)) return null;
    if (data.blueprintRevision !== undefined && data.blueprintRevision !== ROUTER_BLUEPRINT_REVISION) return null;
    return { deliveryId: data.deliveryId, configurationVersion: data.configurationVersion, legs: data.legs,
      ...(data.blueprintRevision === undefined ? {} : { blueprintRevision: data.blueprintRevision }) };
  } catch {
    return null;
  }
}

function samePlan(binding: DevicePlanBinding, plan: RouterActivationPlan, accountId: number): boolean {
  return Boolean(binding && binding.accountId === accountId && binding.deliveryId === plan.deliveryId &&
    binding.configurationVersion === plan.configurationVersion &&
    (plan.blueprintRevision === undefined || binding.blueprintRevision === plan.blueprintRevision) &&
    typeof binding.deviceId === "string" &&
    binding.deviceId.trim().length > 0 && binding.deviceId.length <= 128);
}

function confirmedObservation(
  observed: Awaited<ReturnType<ReadRouterDeviceObservation>>,
  row: PlanEventRow, plan: RouterActivationPlan, now: number,
): boolean {
  if (!observed) return false;
  const { assignment, receipt } = observed;
  if (!samePlan(assignment, plan, row.account_id) || !samePlan(receipt, plan, row.account_id) ||
      receipt.deviceId !== assignment.deviceId) return false;
  const applied = time(receipt.appliedAt);
  const verified = time(receipt.verifiedAt);
  if (!(applied >= time(row.created_at) && applied >= time(assignment.assignedAt) && verified >= applied &&
      verified <= now && now < time(receipt.expiresAt) && now < time(assignment.expiresAt)) ||
      !Array.isArray(receipt.legs) || receipt.legs.length !== plan.legs.length || !receipt.legs.every(isLeg) ||
      new Set(receipt.legs.map(legKey)).size !== plan.legs.length) return false;
  return plan.legs.every((leg) => {
    const measured = receipt.legs.find((candidate) => legKey(candidate) === legKey(leg));
    return measured?.reachable === true && measured.bindingId === leg.bindingId &&
      measured.relayId === leg.relayId && measured.exitId === leg.exitId;
  });
}

async function observeWithDeadline(
  observer: ReadRouterDeviceObservation, plan: Parameters<ReadRouterDeviceObservation>[0],
) {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      observer(plan, controller.signal),
      new Promise<null>((resolve) => {
        timer = setTimeout(() => { controller.abort(); resolve(null); }, 1_500);
        timer.unref();
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

export async function readRouterActivations(
  database: DatabaseConnection, accounts: readonly TrafficAccountView[],
  observer?: ReadRouterDeviceObservation, now: () => Date = () => new Date(),
): Promise<readonly (TrafficAccountView & { readonly routerActivation?: RouterActivationView })[]> {
  const latest = database.prepare(
    `SELECT id, account_id, details_json, created_at FROM traffic_control_events
     WHERE account_id = ? AND event_type = 'router_plan_ready' ORDER BY id DESC LIMIT 1`,
  );
  const readings = await Promise.all(accounts.map(async (account) => {
    const row = latest.all(account.id)[0] as PlanEventRow | undefined;
    const plan = row ? readPlan(row.details_json) : null;
    let observation: Awaited<ReturnType<ReadRouterDeviceObservation>> = null;
    const startedAt = now().getTime();
    const delivery = readRouterDelivery(database,account.id)?.state;
    if (observer && plan && account.status === "active" && (!delivery || delivery.phase === "active") &&
        (account.effectiveEndsAt === null || time(account.effectiveEndsAt) > startedAt) &&
        configurationVersion(database, account.id, plan.legs, startedAt, plan.blueprintRevision) === plan.configurationVersion) {
      try {
        observation = await observeWithDeadline(
          observer, { ...plan, accountId: account.id, legs: plan.legs.map((leg) => ({ ...leg })) },
        );
      } catch {
        // An unavailable observation cannot promote a pending device.
      }
    }
    return { account, row, plan, observation };
  }));
  // Check together at response time, including results that arrived before
  // another account's slower observation finished.
  const checkedAt = now().getTime();
  return readings.map(({ account, row, plan, observation }) => {
    if (!row) return account;
    const identity = plan ? { deliveryId: plan.deliveryId, configurationVersion: plan.configurationVersion } : null;
    const delivery = readRouterDelivery(database,account.id)?.state;
    if (plan && observation && (!delivery || delivery.phase === "active" && observation.assignment.deviceId === delivery.device?.id) &&
      confirmedObservation(observation, row, plan, checkedAt)) {
      const current = readTrafficAccountEffectiveState(database, account.id);
      if (current?.status === "active" && (current.effectiveEndsAt === null || time(current.effectiveEndsAt) > checkedAt) &&
          (latest.all(account.id)[0] as PlanEventRow | undefined)?.id === row.id &&
          configurationVersion(database, account.id, plan.legs, checkedAt, plan.blueprintRevision) === plan.configurationVersion) {
        return { ...account, routerActivation: { status: "confirmed" as const, identity } };
      }
    }
    return { ...account, routerActivation: { status: "pending" as const, identity } };
  });
}
