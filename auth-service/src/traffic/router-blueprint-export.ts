import { createHash } from "node:crypto";
import { isIP } from "node:net";
import {
  renderFiveRoleBlackBoxPackage,
  type BlackBoxRole,
  type BlackBoxRolePackage,
} from "./router-blackbox-package.js";
import { ROUTER_BLUEPRINT_BODIES } from "./router-blueprint-bodies.js";
import { evaluateXr30RuntimeMasterReadiness } from "./router-runtime-master.js";
import type {
  HostManagementJumpWhitelistProof,
  PinnedGlobalManagementJump,
} from "./router-management-jump.js";

export type RouterBlueprintConnections = Readonly<Record<"R1" | "R2" | "E1" | "E2", {
  readonly host: string | null;
  readonly port: number | null;
}>>;

export interface RouterBlackBoxExitContext {
  readonly nodeLabel?: string;
  readonly hostId?: number;
  readonly carrierExitId?: number;
  readonly authoritativeRegion?: string | null;
  readonly managementWhitelist?: HostManagementJumpWhitelistProof | null;
  readonly backupManagementWhitelist?: HostManagementJumpWhitelistProof | null;
  readonly allowLocalLoopback?: boolean;
}

export interface RouterBlackBoxExportContext {
  readonly bundleVersion?: string;
  readonly now?: Date;
  readonly maxJumpVerificationAgeMs?: number;
  readonly approvedManagementJump?: PinnedGlobalManagementJump | null;
  readonly backupApprovedManagementJump?: PinnedGlobalManagementJump | null;
  readonly xr30Label?: string;
  readonly r1Label?: string;
  readonly r2Label?: string;
  readonly e1?: RouterBlackBoxExitContext;
  readonly e2?: RouterBlackBoxExitContext;
  readonly softwareBaseManifest?: unknown;
}

function transportHost(value: string | null): string | undefined {
  if (!value || value.length > 253) return;
  if (isIP(value)) return value;
  if (!/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(value)) return;
  return value;
}

function transportPort(value: number | null): number | undefined {
  return value !== null && Number.isInteger(value) && value >= 1 && value <= 65_535 ? value : undefined;
}

function sanitizeRolePackageForPublicExport(pkg: BlackBoxRolePackage): BlackBoxRolePackage {
  // Strip externalConstraint (which carries verified/whitelisted IP fields) from
  // the public inert manifest while preserving all non-IP management policy flags.
  return Object.freeze({
    ...pkg,
    managementPolicy: Object.freeze({
      ...pkg.managementPolicy,
      externalConstraint: null,
    }),
  });
}

export function routerBlueprintTemplateExport(
  connections: RouterBlueprintConnections,
  blackBoxContext?: RouterBlackBoxExportContext,
) {
  // Only these public transport fields can be inserted. The shell bodies are
  // never substituted here, and neither XUI auth nor client identity enters this function.
  const values: Readonly<Record<string, string | number | undefined>> = {
    R1_TRANSPORT_HOST: transportHost(connections.R1.host),
    R1_TRANSPORT_PORT: transportPort(connections.R1.port),
    R2_TRANSPORT_HOST: transportHost(connections.R2.host),
    R2_TRANSPORT_PORT: transportPort(connections.R2.port),
    E1_CARRIER_HOST: transportHost(connections.E1.host),
    E1_CARRIER_PORT: transportPort(connections.E1.port),
    E2_CARRIER_HOST: transportHost(connections.E2.host),
    E2_CARRIER_PORT: transportPort(connections.E2.port),
  };
  const files = ROUTER_BLUEPRINT_BODIES.map(({ body, ...file }) => {
    const rendered = file.syntax === "json"
      ? body.replace(/"@@([A-Z][A-Z0-9_]+)@@"/g, (slot, key: string) => {
          const value = values[key];
          return value === undefined ? slot : JSON.stringify(value);
        })
      : body;
    const missingBindings = [...new Set(
      [...rendered.matchAll(/@@([A-Z][A-Z0-9_]+)@@/g)].map(([, binding]) => binding!),
    )].sort();
    return {
      ...file, body: rendered, missingBindings,
      templateSha256: createHash("sha256").update(rendered).digest("hex"),
    };
  });

  // Render the inert five-role (XR30, R1, R2, E1, E2) local black-box package.
  // No raw addresses, credentials, private admin data, or customer records enter this package.
  const renderedBlackBox = renderFiveRoleBlackBoxPackage({
    packageVersion: "nsp-blackbox-v1",
    bundleVersion: blackBoxContext?.bundleVersion ?? "xr30-blackbox-template",
    ...(blackBoxContext?.now !== undefined ? { now: blackBoxContext.now } : {}),
    ...(blackBoxContext?.maxJumpVerificationAgeMs !== undefined
      ? { maxJumpVerificationAgeMs: blackBoxContext.maxJumpVerificationAgeMs }
      : {}),
    approvedManagementJump: blackBoxContext?.approvedManagementJump ?? null,
    backupApprovedManagementJump: blackBoxContext?.backupApprovedManagementJump ?? null,
    allowBlockedManagementConstraint: true,
    xr30: { nodeLabel: blackBoxContext?.xr30Label ?? "xr30" },
    r1: { nodeLabel: blackBoxContext?.r1Label ?? "r1" },
    r2: { nodeLabel: blackBoxContext?.r2Label ?? "r2" },
    e1: {
      nodeLabel: blackBoxContext?.e1?.nodeLabel ?? "e1",
      hostId: blackBoxContext?.e1?.hostId ?? 1,
      carrierExitId: blackBoxContext?.e1?.carrierExitId ?? 1,
      authoritativeRegion: blackBoxContext?.e1?.authoritativeRegion ?? null,
      managementWhitelist: blackBoxContext?.e1?.managementWhitelist ?? null,
      backupManagementWhitelist: blackBoxContext?.e1?.backupManagementWhitelist ?? null,
      ...(blackBoxContext?.e1?.allowLocalLoopback === true ? { allowLocalLoopback: true } : {}),
    },
    e2: {
      nodeLabel: blackBoxContext?.e2?.nodeLabel ?? "e2",
      hostId: blackBoxContext?.e2?.hostId ?? 2,
      carrierExitId: blackBoxContext?.e2?.carrierExitId ?? 2,
      authoritativeRegion: blackBoxContext?.e2?.authoritativeRegion ?? null,
      managementWhitelist: blackBoxContext?.e2?.managementWhitelist ?? null,
      backupManagementWhitelist: blackBoxContext?.e2?.backupManagementWhitelist ?? null,
      ...(blackBoxContext?.e2?.allowLocalLoopback === true ? { allowLocalLoopback: true } : {}),
    },
  });

  const publicRoles: Readonly<Record<BlackBoxRole, BlackBoxRolePackage>> = Object.freeze({
    XR30: sanitizeRolePackageForPublicExport(renderedBlackBox.roles.XR30),
    R1: sanitizeRolePackageForPublicExport(renderedBlackBox.roles.R1),
    R2: sanitizeRolePackageForPublicExport(renderedBlackBox.roles.R2),
    E1: sanitizeRolePackageForPublicExport(renderedBlackBox.roles.E1),
    E2: sanitizeRolePackageForPublicExport(renderedBlackBox.roles.E2),
  });

  const hasBlockedExitManagement =
    publicRoles.E1.managementPolicy.managementDeliveryStatus === "blocked_external_jump_required" ||
    publicRoles.E2.managementPolicy.managementDeliveryStatus === "blocked_external_jump_required";

  const runtimeMasterReadiness = evaluateXr30RuntimeMasterReadiness(
    blackBoxContext?.softwareBaseManifest,
  );

  return {
    status: "trusted_binding_required",
    executable: false,
    verifiedConnections: Object.fromEntries(Object.entries(values)
      .filter((entry): entry is [string, string | number] => entry[1] !== undefined)),
    missingBindings: [...new Set(files.flatMap((file) => file.missingBindings))].sort(),
    files,
    runtimeMasterReadiness,
    blackBoxPackage: {
      status: hasBlockedExitManagement
        ? ("external_management_jump_required" as const)
        : ("inert_local_package_ready" as const),
      executable: false as const,
      packagePreparationOnly: true as const,
      packageVersion: renderedBlackBox.packageVersion,
      bundleVersion: renderedBlackBox.bundleVersion,
      bundleSha256: renderedBlackBox.bundleSha256,
      roles: publicRoles,
    },
  } as const;
}
