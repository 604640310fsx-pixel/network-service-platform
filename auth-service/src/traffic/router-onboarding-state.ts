import type { ManagedMeterObservation } from "./router-managed-meter.js";
import type { RouterPeerRole } from "./router-slot-leases.js";
import type { DatabaseConnection } from "../db.js";

export type RouterDeliveryPhase =
  | "staged" | "assigned" | "claimed" | "trial_starting" | "testing" | "trial_closing"
  | "awaiting_signoff" | "activating" | "active" | "stopping" | "stopped" | "resuming" | "frozen";
export type RouterDeliveryCommand = "trial_start" | "trial_close" | "activate" | "stop" | "resume";

export interface RouterDeliveryCounter {
  readonly bindingId: number;
  readonly rawUp: number;
  readonly rawDown: number;
}

export interface RouterDeliveryOperation {
  readonly requestId: string;
  readonly command: RouterDeliveryCommand;
  readonly initiatedAt: string;
  readonly deadlineAt: string;
  readonly baselines: readonly RouterDeliveryCounter[];
  readonly managedBaseline?: ManagedMeterObservation;
}

export interface RouterDeliveryAutoStageContinuation {
  readonly status: "pending_pairing" | "completed" | "failed" | "rejected_mismatch";
  readonly source: "one_click_stock_sample" | "assign_device" | "stage3_oneclick_order";
  readonly accountId: number;
  readonly deliveryId: string;
  readonly generation: number;
  readonly configurationVersion: string;
  readonly deviceId: string;
  readonly deviceCommitment: string;
  readonly masterSha256: string;
  readonly liveGuardianScopeDigest: string;
  readonly authorizedByAdminId: number;
  readonly authorizedAt: string;
  readonly completedAt?: string;
  readonly stageStatus?: "staged" | "idempotent_noop" | "applied_readonly_preserved";
  readonly liveGuardianStatus?: string;
  readonly failureCode?: string;
}

export interface RouterDeliveryState {
  readonly accountId: number;
  readonly generation: number;
  readonly deliveryId: string;
  readonly configurationVersion: string;
  readonly phase: RouterDeliveryPhase;
  readonly autoStageContinuation?: RouterDeliveryAutoStageContinuation;
  readonly device?: {
    readonly id: string;
    readonly credentialSha256: string;
    readonly expiresAt: string;
    readonly claimedAt?: string;
    readonly challengeSha256?: string;
    readonly bundleSha256?: string;
    readonly laneChallengeDigests?: readonly { readonly bindingId: number; readonly sha256: string }[];
    readonly trialChallenge?: {
      readonly challengeSha256: string;
      readonly laneChallengeDigests: readonly { readonly bindingId: number; readonly sha256: string }[];
      readonly issuedAt: string;
    };
    readonly preflightReportedAt?: string;
    readonly keyPairingChallenge?: {
      readonly algorithm: "x25519-hkdf-sha256-hmac-sha256";
      readonly serverPublicKey: string;
      readonly serverPublicKeySha256: string;
      readonly workerKexChallenge?: {
        readonly algorithm: "x25519-hkdf-sha256-hmac-sha256";
        readonly serverPublicKey: string;
        readonly serverPublicKeySha256: string;
      };
    };
    readonly pairedKeys?: Readonly<Record<RouterPeerRole, string>>;
    readonly pairedKeysVerifiedAt?: string;
    readonly pairedKeyProofDigest?: string;
    readonly credentialRenewal?: {
      readonly status: "awaiting_claim" | "awaiting_pop";
      readonly rotatedAt: string;
      readonly previousCredentialSha256: string;
      readonly challengeSha256?: string;
      readonly bundleSha256?: string;
      readonly keyPairingChallenge?: {
        readonly algorithm: "x25519-hkdf-sha256-hmac-sha256";
        readonly serverPublicKey: string;
        readonly serverPublicKeySha256: string;
      };
    };
    readonly isolatedVerifiedAt?: string;
    readonly reportedLegs?: number;
    readonly verifiedAt?: string;
    readonly stagedDelivery?: {
      readonly status: "queued" | "fetched" | "applied_local_verified" | "failed_reverted" | "apply_failed";
      readonly stageBundleSha256: string;
      readonly masterSha256: string;
      readonly overlaySha256: string;
      readonly deliveryNonceSha256?: string;
      readonly queuedAt: string;
      readonly fetchedAt?: string;
      readonly acknowledgedAt?: string;
      readonly previousStageBundleSha256?: string;
      readonly appliedFileCount?: number;
      readonly evidenceOrigin?: "openwrt_host" | "local_isolated_consumer";
      readonly capabilityGap?: string;
      readonly rolledBack?: boolean;
      readonly failureCode?: string;
      readonly xrayRuntimeProof?: {
        readonly status: "verified_linux_proc" | "local_non_linux_config_test_only";
        readonly binaryPath: string;
        readonly binarySha256?: string;
        readonly configSha256: string;
        readonly verifiedUdpListeners: readonly string[];
        readonly procInodesVerified: boolean;
        readonly loopbackOnlyValidated: true;
        readonly cleanedUp: true;
        readonly observedAt: string;
      };
      readonly sixLaneReadback?: {
        readonly status: "verified_6_of_6" | "incomplete";
        readonly verifiedCount: number;
        readonly requiredCount: 6;
        readonly verifiedPaths: readonly string[];
        readonly missingPaths: readonly string[];
        readonly requestId: string;
        readonly stageBundleSha256: string;
        readonly witnessSource: "independent_receiver";
        readonly verifiedAt: string;
        readonly failureCode?: string;
      };
      readonly standardSupplement?: {
        readonly status:
          | "queued"
          | "fetched"
          | "applied_pending_local_secrets"
          | "applied_durable_ready_pending_independent_six"
          | "failed_reverted"
          | "apply_failed";
        readonly supplementBundleSha256: string;
        readonly orderBindingCommitment: string;
        readonly fileCount: number;
        readonly supplementNonceSha256?: string;
        readonly queuedAt: string;
        readonly fetchedAt?: string;
        readonly acknowledgedAt?: string;
        readonly appliedFileCount?: number;
        readonly bootAutonomousWithoutMac?: boolean;
        readonly protectedPathsUntouched?: boolean;
        readonly tailscaleAndNftUntouched?: boolean;
        readonly localSecretsPresence?: {
          readonly wgKeysPresent: boolean;
          readonly wlanPskPresent: boolean;
          readonly alertWebhookPresent: boolean;
        };
        readonly pendingLocalSecretFunctions?: readonly string[];
        readonly enabledOwnedServices?: readonly string[];
        readonly rolledBack?: boolean;
        readonly evidenceOrigin?: "openwrt_host" | "local_isolated_consumer";
        readonly failureCode?: string;
      };
    };
  };
  readonly operation?: RouterDeliveryOperation;
  readonly trial?: {
    readonly requestId: string;
    readonly startedAt: string;
    readonly deadlineAt: string;
    readonly baselines: readonly RouterDeliveryCounter[];
    readonly closedAt?: string;
    readonly finalCounters?: readonly RouterDeliveryCounter[];
    readonly rawBytes?: number;
  };
  readonly activatedAt?: string;
}

export const ROUTER_DELIVERY_EVENT = "router_delivery_internal";

export function readRouterDelivery(db: DatabaseConnection, accountId: number):
  { readonly revision: number; readonly state: RouterDeliveryState } | null {
  const row = db.prepare(`SELECT id,details_json FROM traffic_control_events
    WHERE account_id=? AND event_type=? ORDER BY id DESC LIMIT 1`)
    .all(accountId,ROUTER_DELIVERY_EVENT)[0] as {id:number;details_json:string} | undefined;
  return row ? {revision:row.id,state:JSON.parse(row.details_json) as RouterDeliveryState} : null;
}

// Every caller holds the same account's short write transaction.
export function appendRouterDelivery(db: DatabaseConnection, state: RouterDeliveryState, now: string, actor?: number): void {
  db.prepare(`INSERT INTO traffic_control_events(account_id,event_type,actor_admin_id,summary,details_json,created_at)
    VALUES (?,?,?,?,?,?)`).run(state.accountId,ROUTER_DELIVERY_EVENT,actor ?? null,state.deliveryId,JSON.stringify(state),now);
}

export function routerDeliveryAllowsBilling(db: DatabaseConnection, accountId: number): boolean {
  const current = readRouterDelivery(db,accountId)?.state;
  // Previously delivered accounts have no onboarding record and keep the
  // old path. A stopped formal account can still have terminal billable data.
  if (current && current.activatedAt === undefined) return false;
  const retirement = db.prepare(`SELECT 1 FROM router_slot_leases
    WHERE account_id = ? AND state IN ('releasing', 'frozen') LIMIT 1`).all(accountId)[0];
  return retirement === undefined;
}
