import { readSealedLocalPairing } from "./traffic/router-local-pairing.js";
import {
  loadTrustedXr30RuntimeMasterProvider,
  type TrustedXr30RuntimeMasterProvider,
} from "./traffic/router-runtime-master.js";
import {
  loadTrustedStockSampleAdmissionEvidence,
  type TrustedStockSampleAdmissionEvidence,
} from "./traffic/router-stock-sample-admission.js";
import {
  loadTrustedLiveGuardianSampleBridge,
  type TrustedLiveGuardianSampleBridge,
} from "./traffic/live-guardian-sample-bridge.js";
import {
  loadTrustedStage2DeliveryConfig,
  type Stage2LocalDeployRuntimeConfig,
} from "./traffic/stage2-oneclick-delivery.js";
import { loadLocalRouterSlotBindings } from "./traffic/router-local-slot-binding.js";
import { readRouterMeterAuth } from "./traffic/traffic-service.js";
import { createLocalTrialRuntime, type ReadLocalIndependentTrialChecks } from "./traffic/router-local-trial-runtime.js";
import {
  createConfiguredIndependentTrialReader,
  loadTrustedIndependentReceiverConfig,
  loadTrustedPathVerifierConfig,
  type TrustedIndependentReceiverConfig,
  type TrustedPathVerifierConfig,
} from "./traffic/router-independent-verifier.js";
import {
  loadTrustedResidentialInventory,
  type LiveManagementJumpCheck,
  type TrustedResidentialInventoryConfig,
} from "./traffic/router-management-jump.js";
import { readAuthenticatedPairedDeviceKeys } from "./traffic/router-wg-key-pairing.js";
import type { RouterSlotRuntime } from "./traffic/router-slot-leases.js";
import type { XuiLocalRouterPeerAuthority } from "./traffic/xui-client.js";
import { pathToFileURL } from "node:url";
import { lstatSync, readFileSync, realpathSync } from "node:fs";
import { isIP } from "node:net";
import { isAbsolute, join } from "node:path";

import { AlipaySdk } from "alipay-sdk";

import { buildApp, type ReadinessDependencies } from "./app.js";
import {
  loadAlipayConfig,
  loadAuthCredentialConfig,
  loadConfig,
  loadDeliveryCredentialConfig,
  loadMailRuntimeConfig,
  loadMonitorCredentialConfig,
  loadMonitorRuntimeConfig,
  loadResendCredentialConfig,
  tryLoadOptionalDeliveryCredentialConfig,
} from "./config.js";
import {
  initializeDatabase,
  prepareDatabaseReadinessProbe,
  type DatabaseReadinessProbe,
} from "./db.js";
import { createMonitorPrivateClient } from "./monitor/private-client.js";
import {
  authorizeRouterDeviceAuthenticatedTransport,
  authorizeRouterDeviceDirectTls,
  type TrafficAdminHttpDependencies,
} from "./http/traffic-admin-routes.js";
import { startOrderExpirySweep } from "./payment/order-expiry.js";
import { startRegistrationMailRuntime } from "./registration/mail-runtime.js";
import { ResendMailTransport } from "./registration/resend-mail-transport.js";
import { startTrafficPoller } from "./traffic/traffic-poller.js";
import { prepareRouterDevicePreflightBundle } from "./traffic/router-onboarding.js";
import {
  createHttpTrafficWebhookSender,
  HttpXuiClient,
} from "./traffic/xui-client.js";

interface RuntimeLifecycleApp {
  addHook(name: "onClose", hook: () => Promise<void>): unknown;
  listen(options: {
    readonly host: string;
    readonly port: number;
  }): Promise<unknown>;
  close(): Promise<void>;
}

interface RuntimeSignalTarget {
  exitCode: number | undefined;
  on(signal: "SIGTERM" | "SIGINT", listener: () => void): unknown;
}

interface RuntimeLifecycleOptions {
  readonly database: Pick<
    ReturnType<typeof initializeDatabase>,
    "close" | "prepare"
  >;
  readonly paymentEnabled: boolean;
  readonly mailEnabled: boolean;
  readonly createRuntime: (readiness: ReadinessDependencies) => {
    readonly app: RuntimeLifecycleApp;
    readonly startExpirySweep: () =>
      | ReturnType<typeof startOrderExpirySweep>
      | null;
    readonly startMailDispatcher: () =>
      | ReturnType<typeof startRegistrationMailRuntime>
      | null;
    readonly startTrafficPoller?: () =>
      | ReturnType<typeof startTrafficPoller>
      | null;
  };
  readonly listen: { readonly host: string; readonly port: number };
  readonly signalTarget?: RuntimeSignalTarget;
  readonly reportShutdownFailure?: () => void;
}

interface RuntimeLifecycleController {
  readonly shutdown: () => Promise<void>;
}

function appendFailure(failures: unknown[], error: unknown): void {
  if (!failures.some((failure) => Object.is(failure, error))) {
    failures.push(error);
  }
}

function combinedFailure(message: string, failures: readonly unknown[]): unknown {
  if (failures.length === 1) {
    return failures[0];
  }
  return new AggregateError(failures, message);
}

async function runRuntimeLifecycle(
  options: RuntimeLifecycleOptions,
): Promise<RuntimeLifecycleController> {
  const signalTarget = options.signalTarget ?? process;
  const reportShutdownFailure =
    options.reportShutdownFailure ??
    (() => {
      console.error("auth-service failed to shut down");
    });
  let app: RuntimeLifecycleApp | null = null;
  let expirySweep: ReturnType<typeof startOrderExpirySweep> | null = null;
  let mailDispatcher: ReturnType<typeof startRegistrationMailRuntime> | null =
    null;
  let trafficPoller: ReturnType<typeof startTrafficPoller> | null = null;
  let databaseProbe: DatabaseReadinessProbe | null = null;
  let phase: "non_serving" | "serving" = "non_serving";
  let expiryHandleReady = false;
  let mailHandleReady = false;
  let cleanupPromise: Promise<void> | null = null;
  let shutdownPromise: Promise<void> | null = null;
  let shutdownFailureReported = false;

  const markNonServing = (): void => {
    phase = "non_serving";
    expiryHandleReady = false;
    mailHandleReady = false;
  };

  const readiness = Object.freeze({
    isReady: (): boolean => {
      if (phase !== "serving" || databaseProbe === null) {
        return false;
      }
      return (
        databaseProbe.isReady() &&
        (!options.paymentEnabled || expiryHandleReady) &&
        (!options.mailEnabled || mailHandleReady)
      );
    },
  });

  const cleanupRuntime = (): Promise<void> => {
    markNonServing();
    if (cleanupPromise === null) {
      cleanupPromise = (async () => {
        const failures: unknown[] = [];
        try {
          await expirySweep?.stop();
        } catch (error) {
          appendFailure(failures, error);
        }
        try {
          await mailDispatcher?.stop();
        } catch (error) {
          appendFailure(failures, error);
        }
        try {
          await trafficPoller?.stop();
        } catch (error) {
          appendFailure(failures, error);
        }
        try {
          options.database.close();
        } catch (error) {
          appendFailure(failures, error);
        }
        if (failures.length > 0) {
          throw combinedFailure("auth-service runtime cleanup failed", failures);
        }
      })();
    }
    return cleanupPromise;
  };

  const shutdown = (): Promise<void> => {
    markNonServing();
    if (shutdownPromise === null) {
      shutdownPromise = (async () => {
        const failures: unknown[] = [];
        if (app !== null) {
          try {
            await app.close();
          } catch (error) {
            appendFailure(failures, error);
          }
        }
        try {
          await cleanupRuntime();
        } catch (error) {
          appendFailure(failures, error);
        }
        if (failures.length > 0) {
          throw combinedFailure("auth-service shutdown failed", failures);
        }
      })();
    }
    return shutdownPromise;
  };

  const requestSignalShutdown = (): void => {
    void shutdown().catch(() => {
      signalTarget.exitCode = 1;
      if (!shutdownFailureReported) {
        shutdownFailureReported = true;
        reportShutdownFailure();
      }
    });
  };

  try {
    const runtime = options.createRuntime(readiness);
    app = runtime.app;
    app.addHook("onClose", cleanupRuntime);
    databaseProbe = prepareDatabaseReadinessProbe(options.database);
    expirySweep = runtime.startExpirySweep();
    expiryHandleReady = expirySweep !== null;
    mailDispatcher = runtime.startMailDispatcher();
    mailHandleReady = mailDispatcher !== null;
    trafficPoller = runtime.startTrafficPoller?.() ?? null;
    if (options.signalTarget === undefined) {
      process.on("SIGTERM", requestSignalShutdown);
      process.on("SIGINT", requestSignalShutdown);
    } else {
      signalTarget.on("SIGTERM", requestSignalShutdown);
      signalTarget.on("SIGINT", requestSignalShutdown);
    }
    phase = "serving";
    await app.listen(options.listen);
  } catch (startupError) {
    const failures: unknown[] = [startupError];
    try {
      await shutdown();
    } catch (shutdownError) {
      appendFailure(failures, shutdownError);
    }
    throw combinedFailure("auth-service startup failed", failures);
  }

  return Object.freeze({ shutdown });
}

export const __serverLifecycleTest = Object.freeze({
  run: runRuntimeLifecycle,
});

type TrustedTrafficIntegrations = Pick<TrafficAdminHttpDependencies,
  "xuiClient" | "routerOnboarding" | "readRouterDeviceObservation"> & {
  readonly routerSlotRuntime?: RouterSlotRuntime;
  readonly localFixedPeerAuthority?: XuiLocalRouterPeerAuthority;
  readonly readLocalIndependentTrialChecks?: ReadLocalIndependentTrialChecks;
  readonly routerPathVerifier?: TrustedPathVerifierConfig;
  readonly managedResidentialInventory?: TrustedResidentialInventoryConfig;
  readonly verifyManagementJumpLive?: LiveManagementJumpCheck;
  readonly independentReceiverConfig?: TrustedIndependentReceiverConfig;
  readonly deviceKeyPairingEnabled?: boolean;
  readonly localSlotBinder?: import("./traffic/xui-client.js").HttpXuiClientOptions["localSlotBinder"];
  readonly nativeLocalFixedMaintenance?: boolean;
  readonly xr30RuntimeMasterProvider?: TrustedXr30RuntimeMasterProvider | null;
  readonly stockSampleAdmissionEvidence?: TrustedStockSampleAdmissionEvidence | null;
  readonly liveGuardianSampleBridge?: TrustedLiveGuardianSampleBridge | null;
  readonly stage2Delivery?: import("./traffic/stage2-oneclick-delivery.js").Stage2LocalDeployRuntimeConfig | null;
  readonly installedReadonlyLock?: import("./http/traffic-admin-routes.js").InstalledReadonlyOrderLock;
};

function trafficLoopbackEnabled(config: Pick<ReturnType<typeof loadConfig>,"nodeEnv">): boolean {
  return config.nodeEnv !== "production" && process.env.TRAFFIC_ALLOW_LOCAL_MOCK === "true";
}

// The normal service and the isolated integration harness use the same
// factory. An absent maintenance authority is not synthesized here.
export function createAuthTrafficXuiClient(config: Pick<ReturnType<typeof loadConfig>,"nodeEnv" | "host">,
  integrations: TrustedTrafficIntegrations = {}, localNodes?: (nodeId: number) => ReturnType<typeof readRouterMeterAuth>,
  database?: ReturnType<typeof initializeDatabase>) {
  const local = config.nodeEnv === "test" && config.host === "127.0.0.1";
  const sealed = local && !integrations.xuiClient && !integrations.routerSlotRuntime && !integrations.localFixedPeerAuthority &&
    process.env.ROUTER_LOCAL_PAIRED_KEYS === "true" && localNodes
    ? readSealedLocalPairing(process.env.CREDENTIALS_DIRECTORY,localNodes) : undefined;
  const routerPathVerifier =
    integrations.routerPathVerifier ??
    (process.env.ROUTER_PATH_VERIFIER_ENABLED === "true"
      ? loadTrustedPathVerifierConfig(process.env.CREDENTIALS_DIRECTORY)
      : undefined);
  const managedResidentialInventory =
    integrations.managedResidentialInventory ??
    (process.env.ROUTER_MANAGED_WG_ENABLED === "true"
      ? loadTrustedResidentialInventory(process.env.CREDENTIALS_DIRECTORY)
      : undefined);
  const deviceKeyPairingEnabled =
    integrations.deviceKeyPairingEnabled === true ||
    process.env.ROUTER_DEVICE_KEY_PAIRING_ENABLED === "true";
  const readAuthenticatedPairedKeys =
    deviceKeyPairingEnabled && database
      ? async (pairing: Parameters<typeof readAuthenticatedPairedDeviceKeys>[1]) =>
          readAuthenticatedPairedDeviceKeys(database, pairing)
      : undefined;
  const localSlotBinder =
    integrations.localSlotBinder ??
    (local &&
    process.env.ROUTER_LOCAL_MANAGED_CORE === "true" &&
    process.env.ROUTER_LOCAL_SLOT_BINDINGS === "true"
      ? loadLocalRouterSlotBindings(process.env.CREDENTIALS_DIRECTORY)
      : undefined);
  const nativeLocalFixedMaintenance =
    local &&
    process.env.ROUTER_LOCAL_MANAGED_CORE === "true" &&
    localSlotBinder !== undefined &&
    (integrations.nativeLocalFixedMaintenance === true ||
      (process.env.ROUTER_LOCAL_SLOT_BINDINGS === "true" &&
        process.env.ROUTER_LOCAL_FIXED_MAINTENANCE === "true"));
  return integrations.xuiClient ?? new HttpXuiClient({
    allowLocalLoopback:trafficLoopbackEnabled(config),
    routerSlotRuntime:integrations.routerSlotRuntime,
    localFixedPeerAuthority:integrations.localFixedPeerAuthority ?? sealed?.localFixedPeerAuthority,
    localPairedDeviceKeys:sealed?.readPairedDeviceKeys,
    nativeFixedAdmission:process.env.ROUTER_NATIVE_FIXED_ADMISSION === "true",
    nativeLocalFixedPeer:local && process.env.ROUTER_LOCAL_FIXED_PEER === "true",
    nativeLocalManagedCore:local && process.env.ROUTER_LOCAL_MANAGED_CORE === "true",
    nativeLocalTrialLifecycle:local && process.env.ROUTER_LOCAL_TRIAL_LIFECYCLE === "true",
    nativeLocalFixedMaintenance,
    standardXuiRouterRuntime:process.env.ROUTER_STANDARD_XUI_RUNTIME === "true",
    routerPathVerifier,
    managedResidentialInventory,
    managedResidentialDatabase:database,
    verifyManagementJumpLive:integrations.verifyManagementJumpLive,
    readAuthenticatedPairedKeys,
    ...(localSlotBinder !== undefined ? { localSlotBinder } : {}),
  });
}

function readNormalRouterDeviceTls() {
  const enabled = process.env.ROUTER_DEVICE_TLS_ENABLED;
  if (enabled === undefined || enabled === "false") return undefined;
  const directory = process.env.CREDENTIALS_DIRECTORY;
  const localIp = (process.env.ROUTER_DEVICE_TLS_LOCAL_IP ?? "").trim();
  const peerIp = (process.env.ROUTER_DEVICE_TLS_PEER_IP ?? "").trim();
  if (enabled !== "true" || !directory || !isAbsolute(directory) || realpathSync(directory) !== directory ||
      (lstatSync(directory).mode & 0o777) !== 0o700 || lstatSync(directory).uid !== process.getuid?.() ||
      isIP(localIp) !== 4 || isIP(peerIp) !== 4 || localIp === "0.0.0.0" || peerIp === "0.0.0.0") {
    throw new Error("Normal router device TLS requires private credentials and explicit IPv4 local/peer addresses");
  }
  function credential(name: string): Buffer {
    const file = join(directory!,name);
    const stats = lstatSync(file);
    if (!stats.isFile() || stats.uid !== process.getuid?.() || stats.nlink !== 1 ||
        (stats.mode & 0o777) !== 0o600 || stats.size < 1 || stats.size > 32_768) {
      throw new Error("Normal router device TLS credential is invalid");
    }
    return readFileSync(file);
  }
  return {
    loopbackHttps:{key:credential("router_device_tls_key"),cert:credential("router_device_tls_cert"),
      minVersion:"TLSv1.3" as const,maxVersion:"TLSv1.3" as const},
    routerOnboarding:{
      prepareDeviceBundle:prepareRouterDevicePreflightBundle,
      authorizeDeviceTransport:authorizeRouterDeviceDirectTls(localIp,peerIp),
      deviceKeyPairingEnabled:process.env.ROUTER_DEVICE_KEY_PAIRING_ENABLED === "true",
    },
  };
}

function readLocalRouterPreflight(config: ReturnType<typeof loadConfig>) {
  const enabled = process.env.ROUTER_LOCAL_PREFLIGHT_TLS;
  if (enabled === undefined || enabled === "false") return undefined;
  const directory = process.env.CREDENTIALS_DIRECTORY;
  if (enabled !== "true" || config.nodeEnv !== "test" || config.host !== "127.0.0.1" ||
      !directory || !isAbsolute(directory) || realpathSync(directory) !== directory ||
      (lstatSync(directory).mode & 0o777) !== 0o700 || lstatSync(directory).uid !== process.getuid?.()) {
    throw new Error("Local router preflight requires an isolated test service and private test credentials");
  }
  function credential(name: string): Buffer {
    const file = join(directory!,name);
    const stats = lstatSync(file);
    if (!stats.isFile() || stats.uid !== process.getuid?.() || stats.nlink !== 1 ||
        (stats.mode & 0o777) !== 0o600 || stats.size < 1 || stats.size > 32_768) {
      throw new Error("Local router preflight TLS credential is invalid");
    }
    return readFileSync(file);
  }
  return {
    loopbackHttps:{key:credential("router_preflight_tls_key"),cert:credential("router_preflight_tls_cert"),
      minVersion:"TLSv1.3" as const,maxVersion:"TLSv1.3" as const},
    routerOnboarding:{prepareDeviceBundle:prepareRouterDevicePreflightBundle,
      authorizeDeviceTransport:authorizeRouterDeviceDirectTls("127.0.0.1","127.0.0.1"),
      deviceKeyPairingEnabled:process.env.ROUTER_DEVICE_KEY_PAIRING_ENABLED === "true"},
  };
}

function readPublicOrMultiDeviceRouterTls() {
  const enabled = process.env.ROUTER_DEVICE_PUBLIC_HTTPS;
  if (enabled === undefined || enabled === "false") return undefined;
  if (enabled !== "true") {
    throw new Error("ROUTER_DEVICE_PUBLIC_HTTPS must be 'true' or 'false'");
  }
  const directory = process.env.CREDENTIALS_DIRECTORY;
  let loopbackHttps:
    | { readonly key: Buffer; readonly cert: Buffer; readonly minVersion: "TLSv1.3"; readonly maxVersion: "TLSv1.3" }
    | undefined;
  if (directory && isAbsolute(directory) && realpathSync(directory) === directory) {
    const keyPath = join(directory, "router_device_tls_key");
    const certPath = join(directory, "router_device_tls_cert");
    try {
      const ks = lstatSync(keyPath);
      const cs = lstatSync(certPath);
      if (
        ks.isFile() &&
        cs.isFile() &&
        (ks.mode & 0o777) === 0o600 &&
        (cs.mode & 0o777) === 0o600
      ) {
        loopbackHttps = {
          key: readFileSync(keyPath),
          cert: readFileSync(certPath),
          minVersion: "TLSv1.3" as const,
          maxVersion: "TLSv1.3" as const,
        };
      }
    } catch {
      // Behind Nginx/Caddy HTTPS reverse proxy on loopback, direct TLS key/cert files are optional.
    }
  }
  return {
    ...(loopbackHttps ? { loopbackHttps } : {}),
    routerOnboarding: {
      prepareDeviceBundle: prepareRouterDevicePreflightBundle,
      authorizeDeviceTransport: authorizeRouterDeviceAuthenticatedTransport({
        allowReverseProxyLoopback: true,
      }),
      deviceKeyPairingEnabled: process.env.ROUTER_DEVICE_KEY_PAIRING_ENABLED === "true",
    },
  };
}

/** Auth startup accepts only explicitly installed, in-process integrations. */
export async function startAuthService(integrations: TrustedTrafficIntegrations = {}) {
  const config = loadConfig();
  const localRouter = readLocalRouterPreflight(config);
  const normalRouterTls = readNormalRouterDeviceTls();
  const publicRouterTls = readPublicOrMultiDeviceRouterTls();
  if ([localRouter, normalRouterTls, publicRouterTls].filter(Boolean).length > 1) {
    throw new Error("Only one router device TLS mode may be enabled at a time");
  }
  const activeDeviceTls = localRouter ?? normalRouterTls ?? publicRouterTls;
  if (activeDeviceTls && integrations.routerOnboarding) {
    throw new Error("Configured router device TLS cannot be combined with another device integration");
  }
  const independentReceiverConfig =
    integrations.independentReceiverConfig ??
    (process.env.ROUTER_INDEPENDENT_RECEIVER_ENABLED === "true"
      ? loadTrustedIndependentReceiverConfig(process.env.CREDENTIALS_DIRECTORY)
      : undefined);
  const credentials = loadAuthCredentialConfig();
  const mailConfig = loadMailRuntimeConfig();
  const resendCredentials = mailConfig.enabled
    ? loadResendCredentialConfig()
    : null;
  const mailTransport =
    mailConfig.enabled && resendCredentials !== null
      ? new ResendMailTransport({
          apiKey: resendCredentials.apiKey,
          fromEmail: mailConfig.resend.fromEmail,
          requestTimeoutMs: mailConfig.resend.requestTimeoutMs,
          dispatcherLeaseMs: mailConfig.dispatcher.leaseMs,
        })
      : null;
  const alipay = config.paymentEnabled ? loadAlipayConfig() : null;
  const delivery = config.paymentEnabled
    ? loadDeliveryCredentialConfig()
    : tryLoadOptionalDeliveryCredentialConfig();
  const monitor = loadMonitorRuntimeConfig();
  const monitorCredentials = monitor.enabled
    ? loadMonitorCredentialConfig()
    : null;
  const monitorPrivateClient =
    monitor.enabled && monitorCredentials !== null
      ? createMonitorPrivateClient(monitor.privateOrigin, monitorCredentials)
      : null;
  const alipaySdk =
    alipay === null
      ? null
      : new AlipaySdk({
          appId: alipay.appId,
          gateway: alipay.gateway,
          privateKey: alipay.privateKey,
          alipayPublicKey: alipay.alipayPublicKey,
          keyType: alipay.privateKeyType,
        });
  const database = initializeDatabase(config.dbPath);
  return runRuntimeLifecycle({
    database,
    paymentEnabled: config.paymentEnabled,
    mailEnabled: mailConfig.enabled,
    createRuntime: (readiness) => {
      const payment =
        alipay === null || alipaySdk === null || delivery === null
          ? ({ enabled: false } as const)
          : ({
              enabled: true,
              database,
              tokenHmacKeyring: credentials.tokenHmacKeyring,
              deliveryEncKeyring: delivery.deliveryEncKeyring,
              csrfSigningKey: credentials.csrfSigningKey,
              monitorTargetCatalog: monitorPrivateClient,
              appId: alipay.appId,
              sellerId: alipay.sellerId,
              notifyUrl: alipay.notifyUrl,
              returnUrl: alipay.returnUrl,
              sdk: alipaySdk,
            } as const);
      const trafficEncKeyring = credentials.mailPayloadEncKeyring;
      const buyerDeliveryEncKeyring = delivery?.deliveryEncKeyring ?? null;
      const allowLocalLoopback = trafficLoopbackEnabled(config);
      const noRemoteWrites = process.env.TRAFFIC_NO_REMOTE_WRITES === "true";
      const resolvedManagedResidentialInventory =
        integrations.managedResidentialInventory ??
        (process.env.ROUTER_MANAGED_WG_ENABLED === "true"
          ? loadTrustedResidentialInventory(process.env.CREDENTIALS_DIRECTORY)
          : undefined);
      const safeUrlOrigin = (raw?: string): string | undefined => {
        if (raw === undefined || raw.trim() === "") return undefined;
        try {
          return new URL(raw).origin;
        } catch {
          return undefined;
        }
      };
      const trafficXuiClient = createAuthTrafficXuiClient(
        config,
        {
          ...integrations,
          ...(resolvedManagedResidentialInventory !== undefined
            ? { managedResidentialInventory: resolvedManagedResidentialInventory }
            : {}),
        },
        (nodeId) => readRouterMeterAuth(database, trafficEncKeyring, nodeId),
        database,
      );
      const independentTrialReader =
        integrations.readLocalIndependentTrialChecks ??
        (independentReceiverConfig
          ? createConfiguredIndependentTrialReader(independentReceiverConfig, database)
          : undefined);
      const deviceKeyPairingEnabled =
        integrations.deviceKeyPairingEnabled === true ||
        process.env.ROUTER_DEVICE_KEY_PAIRING_ENABLED === "true";
      const xr30RuntimeMasterProvider =
        integrations.xr30RuntimeMasterProvider !== undefined
          ? integrations.xr30RuntimeMasterProvider
          : process.env.ROUTER_XR30_STAGE_MASTER_ENABLED === "true"
            ? loadTrustedXr30RuntimeMasterProvider(process.env.CREDENTIALS_DIRECTORY)
            : undefined;
      const installedReadonlyLock = integrations.installedReadonlyLock;
      if (installedReadonlyLock !== undefined && (config.nodeEnv === "production" || !noRemoteWrites)) {
        throw new Error("installed_readonly_lock_disallowed");
      }
      // Stock 3X-UI v3.4.1 manual-sample admission: hard-disabled in production, installed_readonly mode, and requires TRAFFIC_NO_REMOTE_WRITES=true!
      const stockSampleAdmissionEvidence =
        installedReadonlyLock === undefined && config.nodeEnv !== "production" && noRemoteWrites
          ? integrations.stockSampleAdmissionEvidence !== undefined
            ? integrations.stockSampleAdmissionEvidence
            : process.env.ROUTER_STOCK_SAMPLE_ADMISSION_ENABLED === "true"
              ? loadTrustedStockSampleAdmissionEvidence(process.env.CREDENTIALS_DIRECTORY)
              : undefined
          : undefined;
      const liveGuardianSampleBridge =
        config.nodeEnv !== "production" && noRemoteWrites
          ? integrations.liveGuardianSampleBridge !== undefined
            ? integrations.liveGuardianSampleBridge
            : loadTrustedLiveGuardianSampleBridge({
                nodeEnv: config.nodeEnv,
                noRemoteWrites,
                ...(process.env.CREDENTIALS_DIRECTORY
                  ? { credentialsDirectory: process.env.CREDENTIALS_DIRECTORY }
                  : {}),
              })
          : undefined;
      const stage2Delivery: Stage2LocalDeployRuntimeConfig | null | undefined =
        integrations.stage2Delivery !== undefined
          ? integrations.stage2Delivery
          : process.env.STAGE2_ONECLICK_DELIVERY_ENABLED === "true"
            ? loadTrustedStage2DeliveryConfig(process.env.CREDENTIALS_DIRECTORY)
            : undefined;
      const baseOnboarding = activeDeviceTls?.routerOnboarding ?? integrations.routerOnboarding;
      const onboardingWithPairing = baseOnboarding
        ? {
            ...baseOnboarding,
            ...(deviceKeyPairingEnabled ? { deviceKeyPairingEnabled: true } : {}),
            ...(xr30RuntimeMasterProvider !== undefined ? { xr30RuntimeMasterProvider } : {}),
            ...(independentTrialReader !== undefined ? { readLocalIndependentTrialChecks: independentTrialReader } : {}),
          }
        : undefined;
      const directActivationWithoutReceiver = process.env.ROUTER_DIRECT_ACTIVATE_WITHOUT_RECEIVER === "true";
      const routerAuthority = (activeDeviceTls || onboardingWithPairing) && trafficXuiClient.routerSlotRuntime?.runLocalLifecycle
        ? {
            ...onboardingWithPairing!,
            runtime: createLocalTrialRuntime(
              database,
              trafficXuiClient,
              (nodeId) => readRouterMeterAuth(database, trafficEncKeyring, nodeId),
              () => new Date(),
              independentTrialReader,
              { directActivationWithoutReceiver },
            ),
          }
        : onboardingWithPairing;
      const trafficWebhookSender = createHttpTrafficWebhookSender({
        allowLocalLoopback,
      });
      const app = buildApp({
        loopbackHttps: activeDeviceTls?.loopbackHttps,
        ...(installedReadonlyLock !== undefined ? { installedReadonlyLock } : {}),
        auth: {
          database,
          nodeEnv: config.nodeEnv,
          tokenHmacKeyring: credentials.tokenHmacKeyring,
          rateLimitKeyring: credentials.rateLimitKeyring,
          csrfSigningKey: credentials.csrfSigningKey,
        },
        registration: config.registrationEnabled
          ? {
              database,
              nodeEnv: config.nodeEnv,
              tokenHmacKeyring: credentials.tokenHmacKeyring,
              inviteHmacKeyring: credentials.inviteHmacKeyring,
              mailPayloadEncKeyring: credentials.mailPayloadEncKeyring,
              rateLimitKeyring: credentials.rateLimitKeyring,
            }
          : undefined,
        inviteAdmin: {
          database,
          tokenHmacKeyring: credentials.tokenHmacKeyring,
          inviteHmacKeyring: credentials.inviteHmacKeyring,
          mailPayloadEncKeyring: credentials.mailPayloadEncKeyring,
          csrfSigningKey: credentials.csrfSigningKey,
        },
        diagnosis: {
          database,
          nodeEnv: config.nodeEnv,
          tokenHmacKeyring: credentials.tokenHmacKeyring,
          rateLimitKeyring: credentials.rateLimitKeyring,
          csrfSigningKey: credentials.csrfSigningKey,
        },
        tickets: {
          database,
          tokenHmacKeyring: credentials.tokenHmacKeyring,
          rateLimitKeyring: credentials.rateLimitKeyring,
          csrfSigningKey: credentials.csrfSigningKey,
        },
        wallet: {
          database,
          tokenHmacKeyring: credentials.tokenHmacKeyring,
          csrfSigningKey: credentials.csrfSigningKey,
          payment: payment.enabled
            ? { appId: payment.appId, sellerId: payment.sellerId, sdk: payment.sdk }
            : undefined,
        },
        invites: {
          database,
          nodeEnv: config.nodeEnv,
          tokenHmacKeyring: credentials.tokenHmacKeyring,
          csrfSigningKey: credentials.csrfSigningKey,
        },
        account: {
          database,
          nodeEnv: config.nodeEnv,
          tokenHmacKeyring: credentials.tokenHmacKeyring,
          mailPayloadEncKeyring: credentials.mailPayloadEncKeyring,
          rateLimitKeyring: credentials.rateLimitKeyring,
          csrfSigningKey: credentials.csrfSigningKey,
        },
        passwordReset: {
          database,
          nodeEnv: config.nodeEnv,
          tokenHmacKeyring: credentials.tokenHmacKeyring,
          mailPayloadEncKeyring: credentials.mailPayloadEncKeyring,
          rateLimitKeyring: credentials.rateLimitKeyring,
        },
        referral: {
          database,
          nodeEnv: config.nodeEnv,
          tokenHmacKeyring: credentials.tokenHmacKeyring,
          rateLimitKeyring: credentials.rateLimitKeyring,
          csrfSigningKey: credentials.csrfSigningKey,
          publicLink: config.referralPublicLink,
        },
        monitor: {
          database,
          tokenHmacKeyring: credentials.tokenHmacKeyring,
          rateLimitKeyring: credentials.rateLimitKeyring,
          privateClient: monitorPrivateClient,
        },
        subscriptionInfo:
          delivery === null
            ? undefined
            : {
                database,
                tokenHmacKeyring: credentials.tokenHmacKeyring,
                rateLimitKeyring: credentials.rateLimitKeyring,
                deliveryEncKeyring: delivery.deliveryEncKeyring,
              },
        payment,
        trafficAdmin: {
          database,
          tokenHmacKeyring: credentials.tokenHmacKeyring,
          encKeyring: trafficEncKeyring,
          deliveryEncKeyring: buyerDeliveryEncKeyring,
          csrfSigningKey: credentials.csrfSigningKey,
          xuiClient: trafficXuiClient,
          routerOnboarding: routerAuthority,
          readRouterDeviceObservation: integrations.readRouterDeviceObservation,
          webhookSender: trafficWebhookSender,
          monitorTargetCatalog: monitorPrivateClient,
          publicWebOrigin:
            process.env.PUBLIC_WEB_ORIGIN ??
            safeUrlOrigin(alipay?.returnUrl) ??
            process.env.REFERRAL_PUBLIC_ORIGIN,
          allowLocalLoopback,
          noRemoteWrites,
          nodeEnv: config.nodeEnv,
          ...(stockSampleAdmissionEvidence !== undefined
            ? { stockSampleAdmissionEvidence }
            : {}),
          ...(liveGuardianSampleBridge !== undefined && liveGuardianSampleBridge !== null
            ? { liveGuardianSampleBridge }
            : {}),
          ...(stage2Delivery !== undefined && stage2Delivery !== null
            ? { stage2Delivery }
            : {}),
          ...(resolvedManagedResidentialInventory !== undefined
            ? { managedResidentialInventory: resolvedManagedResidentialInventory }
            : {}),
          ...(installedReadonlyLock !== undefined
            ? { installedReadonlyLock }
            : {}),
        },
        readiness,
      });
      const isProductionQuiescent =
        config.nodeEnv === "production" &&
        !payment.enabled &&
        !mailConfig.enabled &&
        !config.registrationEnabled;
      const trafficPollerEnabled = noRemoteWrites
        ? false
        : process.env.TRAFFIC_POLLER_ENABLED === "true"
          ? true
          : process.env.TRAFFIC_POLLER_ENABLED === "false"
            ? false
            : !isProductionQuiescent;
      return {
        app,
        startExpirySweep: () =>
          payment.enabled ? startOrderExpirySweep(payment) : null,
        startMailDispatcher: () =>
          mailConfig.enabled && mailTransport !== null
            ? startRegistrationMailRuntime(
                {
                  database,
                  mailPayloadEncKeyring: credentials.mailPayloadEncKeyring,
                  transport: mailTransport,
                },
                mailConfig.dispatcher,
              )
            : null,
        startTrafficPoller: () =>
          trafficPollerEnabled
            ? startTrafficPoller({
                database,
                encKeyring: trafficEncKeyring,
                deliveryEncKeyring: buyerDeliveryEncKeyring,
                xuiClient: trafficXuiClient,
                webhookSender: trafficWebhookSender,
                allowLocalLoopback,
                enablePeriodicExitProbe: true,
              })
            : null,
      };
    },
    listen: { host: config.host, port: config.port },
  });
}

const serverEntryPoint = process.argv[1];
if (
  serverEntryPoint !== undefined &&
  import.meta.url === pathToFileURL(serverEntryPoint).href
) {
  void startAuthService().catch(() => {
    console.error("auth-service failed to start");
    process.exitCode = 1;
  });
}
