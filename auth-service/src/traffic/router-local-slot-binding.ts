import {
  closeSync,
  constants,
  fstatSync,
  fsyncSync,
  lstatSync,
  openSync,
  readdirSync,
  readFileSync,
  realpathSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { isAbsolute, join } from "node:path";
import { isDeepStrictEqual } from "node:util";
import {
  routerManagementTarget,
  RouterSlotError,
  type RouterFixedRelayLocation,
  type RouterLeasedRelay,
  type RouterSlotRuntime,
} from "./router-slot-leases.js";
import {
  normalizeXuiBaseUrl,
  type XuiNodeAuth,
  type XuiXrayTemplateSnapshot,
} from "./xui-client.js";

const HEX_64_RE = /^[a-f0-9]{64}$/;
const OPERATION_RE = /^close_admission:[1-9][0-9]{0,9}$/;
const TAG_RE = /^[\w.-]{1,96}$/;
const EMAIL_RE = /^[a-z0-9][a-z0-9@._-]{0,95}$/;
const UUID_RE = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;

export interface LocalRouterSlotBindingEntry {
  readonly managementTarget: string;
  readonly manifestDir: string;
  readonly operation: string;
  readonly inboundId: number;
  readonly inboundTag: string;
  readonly inboundPort: number;
  readonly emails: readonly [string, string, string];
}

export interface LocalRouterSlotBindingsConfig {
  readonly relays: readonly [LocalRouterSlotBindingEntry, LocalRouterSlotBindingEntry];
}

export interface LocalRouterSlotBinder
  extends Required<Pick<RouterSlotRuntime, "bindLocalGenerationScope" | "releaseLocalGenerationScope">> {
  assertLocalMaintenanceScope(
    auth: XuiNodeAuth,
    input: {
      readonly groupId: string;
      readonly relay: RouterFixedRelayLocation;
      readonly previous: XuiXrayTemplateSnapshot;
      readonly next: XuiXrayTemplateSnapshot;
    },
  ): LocalRouterSlotBindingEntry;
}

function assertPrivateDir(dirPath: string): string {
  if (!isAbsolute(dirPath)) {
    throw new Error("Local router slot directory must be absolute");
  }
  const canonical = realpathSync(dirPath);
  if (canonical !== dirPath) {
    throw new Error("Local router slot directory must be canonical without symlinks");
  }
  const owner = process.getuid?.();
  const st = lstatSync(dirPath);
  if (!st.isDirectory() || st.uid !== owner || (st.mode & 0o777) !== 0o700) {
    throw new Error("Local router slot directory must be 0700 owned by current user");
  }
  return canonical;
}

function readPrivateJsonFile(dir: string, filename: string, maxBytes: number): unknown {
  const canonicalDir = assertPrivateDir(dir);
  const fullPath = join(canonicalDir, filename);
  const fd = openSync(fullPath, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const info = fstatSync(fd);
    const owner = process.getuid?.();
    if (
      !info.isFile() ||
      info.uid !== owner ||
      info.nlink !== 1 ||
      (info.mode & 0o777) !== 0o600 ||
      info.size < 1 ||
      info.size > maxBytes
    ) {
      throw new Error(`Private local router slot file ${filename} invalid`);
    }
    return JSON.parse(readFileSync(fd, "utf8")) as unknown;
  } finally {
    closeSync(fd);
  }
}

function validateEntry(raw: unknown): LocalRouterSlotBindingEntry {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new Error("Local router slot binding entry must be an object");
  }
  const r = raw as Record<string, unknown>;
  const allowed = new Set([
    "managementTarget",
    "manifestDir",
    "operation",
    "inboundId",
    "inboundTag",
    "inboundPort",
    "emails",
  ]);
  if (Object.keys(r).some((k) => !allowed.has(k))) {
    throw new Error("Local router slot binding entry has unexpected field");
  }
  if (
    typeof r.managementTarget !== "string" ||
    !HEX_64_RE.test(r.managementTarget) ||
    typeof r.manifestDir !== "string" ||
    typeof r.operation !== "string" ||
    !OPERATION_RE.test(r.operation) ||
    typeof r.inboundId !== "number" ||
    !Number.isSafeInteger(r.inboundId) ||
    r.inboundId <= 0 ||
    typeof r.inboundTag !== "string" ||
    !TAG_RE.test(r.inboundTag) ||
    typeof r.inboundPort !== "number" ||
    !Number.isSafeInteger(r.inboundPort) ||
    (r.inboundPort !== 443 && (r.inboundPort < 1024 || r.inboundPort > 65535)) ||
    !Array.isArray(r.emails) ||
    r.emails.length !== 3 ||
    r.emails.some((e) => typeof e !== "string" || !EMAIL_RE.test(e))
  ) {
    throw new Error("Local router slot binding entry invalid");
  }
  const emails = r.emails as [string, string, string];
  if (new Set(emails).size !== 3) {
    throw new Error("Local router slot binding emails must be distinct");
  }
  const manifestDir = assertPrivateDir(r.manifestDir);
  // Verify operator-sealed manifest.json is already present and matches exact fixed role slots.
  const manifestRaw = readPrivateJsonFile(manifestDir, "manifest.json", 16_384);
  if (typeof manifestRaw !== "object" || manifestRaw === null || Array.isArray(manifestRaw)) {
    throw new Error("Local router slot manifest.json invalid");
  }
  const m = manifestRaw as Record<string, unknown>;
  if (
    m.operation !== r.operation ||
    m.inboundId !== r.inboundId ||
    m.inboundTag !== r.inboundTag ||
    m.inboundPort !== r.inboundPort ||
    !Array.isArray(m.roles) ||
    m.roles.length !== 3
  ) {
    throw new Error("Local router slot binding does not match operator manifest.json");
  }
  const manifestEmails = new Set(
    m.roles.map((role) =>
      typeof role === "object" && role !== null && typeof (role as Record<string, unknown>).email === "string"
        ? ((role as Record<string, unknown>).email as string)
        : "",
    ),
  );
  if (emails.some((email) => !manifestEmails.has(email))) {
    throw new Error("Local router slot binding emails do not match operator manifest.json");
  }
  return Object.freeze({
    managementTarget: r.managementTarget,
    manifestDir,
    operation: r.operation,
    inboundId: r.inboundId,
    inboundTag: r.inboundTag,
    inboundPort: r.inboundPort,
    emails: [emails[0], emails[1], emails[2]] as const,
  });
}

export function validateLocalRouterSlotBindings(raw: unknown): LocalRouterSlotBindingsConfig {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new Error("Local router slot bindings must be an object");
  }
  const obj = raw as Record<string, unknown>;
  if (Object.keys(obj).some((k) => k !== "relays") || !Array.isArray(obj.relays) || obj.relays.length !== 2) {
    throw new Error("Local router slot bindings must specify exactly two owned loopback relays");
  }
  const first = validateEntry(obj.relays[0]);
  const second = validateEntry(obj.relays[1]);
  if (
    first.managementTarget === second.managementTarget ||
    first.manifestDir === second.manifestDir ||
    first.operation === second.operation
  ) {
    throw new Error("Local router slot bindings must reference two distinct owned relays");
  }
  return Object.freeze({ relays: [first, second] as const });
}

export function createLocalRouterSlotBinder(
  config: LocalRouterSlotBindingsConfig,
): LocalRouterSlotBinder {
  const byTarget = new Map<string, LocalRouterSlotBindingEntry>(
    config.relays.map((entry) => [entry.managementTarget, entry]),
  );

  function verifySealedManifestMatches(entry: LocalRouterSlotBindingEntry): void {
    const manifestDir = assertPrivateDir(entry.manifestDir);
    const manifestRaw = readPrivateJsonFile(manifestDir, "manifest.json", 16_384);
    if (typeof manifestRaw !== "object" || manifestRaw === null || Array.isArray(manifestRaw)) {
      throw new RouterSlotError("router_fixed_inventory_unproven");
    }
    const m = manifestRaw as Record<string, unknown>;
    if (
      m.operation !== entry.operation ||
      m.inboundId !== entry.inboundId ||
      m.inboundTag !== entry.inboundTag ||
      m.inboundPort !== entry.inboundPort ||
      !Array.isArray(m.roles) ||
      m.roles.length !== 3
    ) {
      throw new RouterSlotError("router_fixed_inventory_unproven");
    }
    const manifestEmails = new Set(
      m.roles.map((role) =>
        typeof role === "object" && role !== null && typeof (role as Record<string, unknown>).email === "string"
          ? ((role as Record<string, unknown>).email as string)
          : "",
      ),
    );
    if (entry.emails.some((email) => !manifestEmails.has(email))) {
      throw new RouterSlotError("router_fixed_inventory_unproven");
    }
  }

  function assertNoActiveOrAmbiguousGenerationOnDisk(manifestDir: string): void {
    for (const forbidden of ["active-generation.json", "manifest.json.managed-instance"]) {
      let exists = true;
      try {
        lstatSync(join(manifestDir, forbidden));
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
          exists = false;
        } else {
          throw new RouterSlotError("router_fixed_group_occupied");
        }
      }
      if (exists) {
        throw new RouterSlotError("router_fixed_group_occupied");
      }
    }
    let names: string[];
    try {
      names = readdirSync(manifestDir);
    } catch {
      throw new RouterSlotError("router_fixed_group_occupied");
    }
    for (const name of names) {
      let prefix: string | null = null;
      if (name.startsWith("gen-") && name.endsWith(".scope.stage-intent")) {
        prefix = name.slice(0, -".stage-intent".length);
      } else if (name.startsWith("gen-") && name.endsWith(".scope.managed-instance")) {
        prefix = name.slice(0, -".managed-instance".length);
      }
      if (prefix === null) continue;
      try {
        lstatSync(join(manifestDir, `${prefix}.retirement-settlement`));
      } catch {
        // Any staged or instance-bound generation without retirement settlement blocks maintenance.
        throw new RouterSlotError("router_fixed_group_occupied");
      }
    }
  }

  function assertScopedTemplateDelta(
    entry: LocalRouterSlotBindingEntry,
    previous: XuiXrayTemplateSnapshot,
    next: XuiXrayTemplateSnapshot,
  ): void {
    let prevObj: Record<string, unknown>;
    let nextObj: Record<string, unknown>;
    try {
      prevObj = JSON.parse(previous.xraySettingJson) as Record<string, unknown>;
      nextObj = JSON.parse(next.xraySettingJson) as Record<string, unknown>;
    } catch {
      throw new RouterSlotError("router_fixed_routes_changed");
    }
    const prevOutbounds = Array.isArray(prevObj.outbounds) ? prevObj.outbounds : null;
    const nextOutbounds = Array.isArray(nextObj.outbounds) ? nextObj.outbounds : null;
    const prevRules =
      typeof prevObj.routing === "object" && prevObj.routing !== null && Array.isArray((prevObj.routing as Record<string, unknown>).rules)
        ? ((prevObj.routing as Record<string, unknown>).rules as Array<Record<string, unknown>>)
        : null;
    const nextRules =
      typeof nextObj.routing === "object" && nextObj.routing !== null && Array.isArray((nextObj.routing as Record<string, unknown>).rules)
        ? ((nextObj.routing as Record<string, unknown>).rules as Array<Record<string, unknown>>)
        : null;
    if (
      !prevOutbounds ||
      !nextOutbounds ||
      !prevRules ||
      !nextRules ||
      nextOutbounds.length < prevOutbounds.length ||
      nextOutbounds.length > prevOutbounds.length + 3 ||
      !isDeepStrictEqual(nextOutbounds.slice(0, prevOutbounds.length), prevOutbounds)
    ) {
      throw new RouterSlotError("router_fixed_routes_changed");
    }
    const roleSet = new Set<string>(entry.emails);
    const hasRoleUser = (rule: Record<string, unknown>) =>
      Array.isArray(rule.user) &&
      rule.user.some((u) => typeof u === "string" && roleSet.has(u.trim().toLowerCase()));
    if (prevRules.some(hasRoleUser)) {
      throw new RouterSlotError("router_fixed_group_occupied");
    }
    const addedRoleRules = nextRules.filter(hasRoleUser);
    const remainingRules = nextRules.filter((rule) => !hasRoleUser(rule));
    if (!isDeepStrictEqual(remainingRules, prevRules)) {
      throw new RouterSlotError("router_fixed_routes_changed");
    }
    const coveredEmails = new Set<string>();
    for (const rule of addedRoleRules) {
      if (
        !Array.isArray(rule.user) ||
        rule.user.length !== 1 ||
        typeof rule.user[0] !== "string" ||
        !roleSet.has(rule.user[0]) ||
        !Array.isArray(rule.inboundTag) ||
        rule.inboundTag.length !== 1 ||
        rule.inboundTag[0] !== entry.inboundTag
      ) {
        throw new RouterSlotError("router_fixed_routes_changed");
      }
      coveredEmails.add(rule.user[0]);
    }
    if (coveredEmails.size !== 3) {
      throw new RouterSlotError("router_fixed_routes_changed");
    }
  }

  function matchOwnedRelay(auth: XuiNodeAuth, generation: number, relay: RouterLeasedRelay): LocalRouterSlotBindingEntry {
    const base = normalizeXuiBaseUrl(auth.baseUrl, true);
    if (base.hostname !== "127.0.0.1") {
      throw new RouterSlotError("router_fixed_inventory_unproven");
    }
    const target = routerManagementTarget(auth);
    if (target !== relay.managementTarget) {
      throw new RouterSlotError("router_relay_changed");
    }
    const entry = byTarget.get(target);
    const operation = `close_admission:${relay.nodeId}`;
    const inboundId = relay.clients[0]?.inboundId;
    const inboundPort = relay.fixtureInboundPort ?? 443;
    if (
      !entry ||
      !Number.isSafeInteger(generation) ||
      generation <= 0 ||
      entry.operation !== operation ||
      entry.inboundId !== inboundId ||
      entry.inboundTag !== relay.fixedInboundTag ||
      entry.inboundPort !== inboundPort ||
      relay.clients.length !== 3 ||
      relay.clients.some((c) => c.inboundId !== inboundId || !UUID_RE.test(c.clientUuid))
    ) {
      throw new RouterSlotError("router_fixed_inventory_unproven");
    }
    const relayEmails = new Set(relay.clients.map((c) => c.clientEmail));
    if (relayEmails.size !== 3 || entry.emails.some((email) => !relayEmails.has(email))) {
      throw new RouterSlotError("router_fixed_inventory_unproven");
    }
    assertPrivateDir(entry.manifestDir);
    return entry;
  }

  return {
    async bindLocalGenerationScope(auth, generation, relay) {
      const entry = matchOwnedRelay(auth, generation, relay);
      const activePath = join(entry.manifestDir, "active-generation.json");
      const payload = JSON.stringify({
        generation,
        operation: entry.operation,
        inboundId: entry.inboundId,
        inboundTag: entry.inboundTag,
        inboundPort: entry.inboundPort,
        clients: relay.clients.map(({ clientUuid, clientEmail, subId, flow }) => ({
          clientUuid,
          clientEmail,
          subId,
          flow,
        })),
      });
      let fd: number;
      try {
        // Exclusive creation (O_CREAT | O_EXCL | O_NOFOLLOW) fails closed if any active scope exists.
        fd = openSync(
          activePath,
          constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW,
          0o600,
        );
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code === "EEXIST") {
          throw new RouterSlotError("router_fixed_group_occupied");
        }
        throw new RouterSlotError("router_fixed_inventory_unproven");
      }
      try {
        writeFileSync(fd, payload, "utf8");
        fsyncSync(fd);
      } catch {
        try {
          unlinkSync(activePath);
        } catch {
          // Best-effort cleanup of failed partial exclusive create
        }
        throw new RouterSlotError("router_fixed_inventory_unproven");
      } finally {
        closeSync(fd);
      }
    },

    async releaseLocalGenerationScope(auth, generation, relay) {
      const entry = matchOwnedRelay(auth, generation, relay);
      const activePath = join(entry.manifestDir, "active-generation.json");
      let existing: unknown;
      try {
        existing = readPrivateJsonFile(entry.manifestDir, "active-generation.json", 16_384);
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code === "ENOENT") return;
        throw new RouterSlotError("router_release_readback_unproven");
      }
      const rec =
        typeof existing === "object" && existing !== null && !Array.isArray(existing)
          ? (existing as Record<string, unknown>)
          : null;
      if (!rec || rec.generation !== generation || rec.operation !== entry.operation) {
        throw new RouterSlotError("router_release_readback_unproven");
      }
      unlinkSync(activePath);
    },

    assertLocalMaintenanceScope(auth, input) {
      const base = normalizeXuiBaseUrl(auth.baseUrl, true);
      if (base.hostname !== "127.0.0.1") {
        throw new RouterSlotError("router_fixed_maintenance_unavailable");
      }
      const target = routerManagementTarget(auth);
      if (target !== input.relay.managementTarget) {
        throw new RouterSlotError("router_relay_changed");
      }
      if (!HEX_64_RE.test(input.groupId)) {
        throw new RouterSlotError("router_fixed_inventory_unproven");
      }
      const entry = byTarget.get(target);
      const operation = `close_admission:${input.relay.nodeId}`;
      if (
        !entry ||
        entry.operation !== operation ||
        entry.inboundId !== input.relay.inboundId ||
        entry.inboundTag !== input.relay.inboundTag
      ) {
        throw new RouterSlotError("router_fixed_inventory_unproven");
      }
      const prefix = input.groupId.slice(0, 24);
      const expectedR1 = [`fixed-${prefix}-r1-a`, `fixed-${prefix}-r1-b`, `fixed-${prefix}-r1-daily`];
      const expectedR2 = [`fixed-${prefix}-r2-a`, `fixed-${prefix}-r2-b`, `fixed-${prefix}-r2-daily`];
      const entrySet = new Set<string>(entry.emails);
      const matchesGroupRole =
        expectedR1.every((e) => entrySet.has(e)) || expectedR2.every((e) => entrySet.has(e));
      if (!matchesGroupRole) {
        throw new RouterSlotError("router_fixed_inventory_unproven");
      }
      verifySealedManifestMatches(entry);
      assertNoActiveOrAmbiguousGenerationOnDisk(entry.manifestDir);
      assertScopedTemplateDelta(entry, input.previous, input.next);
      return entry;
    },
  };
}

export function loadLocalRouterSlotBindings(
  directory: string | undefined,
  filename = "router_local_slot_bindings",
): LocalRouterSlotBinder {
  if (!directory) {
    throw new Error("Private credential directory required for local router slot bindings");
  }
  const raw = readPrivateJsonFile(directory, filename, 16_384);
  return createLocalRouterSlotBinder(validateLocalRouterSlotBindings(raw));
}
