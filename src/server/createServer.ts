import { AdbDeviceAnalysisService } from "../application/adb/AdbDeviceAnalysisService.js";
import { createApktoolResourceAnalysisService } from "../application/ProviderOperationServices.js";
import { isR2reaTool } from "../contracts/r2reaScope.js";
import {
  createCapabilityServices,
  type CapabilityServiceOptions,
} from "../composition/capabilityServices.js";
import { HOST_PLATFORM, type HostPlatform } from "../platform/HostPlatform.js";
import {
  isToolFamilyAdvertised,
  registerToolFamilies,
} from "../contracts/toolFamilyIds.js";
import { toolFamilyId } from "../contracts/toolFamilies.js";
import { SCOPED_NO_TARGET_RECOVERY } from "./recoveryInstructions.js";
import { AnalysisSettings } from "../application/AnalysisSettings.js";
import { parseMcpInputBudget } from "../config/mcpInputBudget.js";
import { parseMcpToolsListPageBudget } from "../config/mcpToolsListPageBudget.js";
import { serverInstructions } from "./serverInstructions.js";
import {
  registerServiceTools,
  type ToolServices,
} from "./serviceToolBindings.js";
import {
  artifactAnalysisForAdmission,
  artifactExecutionParameters,
} from "./providerOperationFamilies.js";
import { OFFICIAL_TOOL_CONTRACTS } from "../contracts/officialToolContracts.js";
import { NATIVE_TOOL_CONTRACTS } from "../contracts/native/nativeToolContracts.js";
import { ARTIFACT_TOOL_CONTRACTS } from "../contracts/artifactToolContracts.js";
import { promptsForToolFamilies } from "../contracts/promptToolFamilyScope.js";
import { retainedDebuggerDiagnostics } from "../process/ownedDebuggerCleanupError.js";
import { snapshotEnvironment } from "../process/snapshotEnvironment.js";
import { createByteEntropyService } from "../composition/binaryDiagnostics/byteEntropy.js";
import { EvidenceMcpServer } from "./EvidenceMcpServer.js";
import { catalogIdentityForToolFamilies } from "../contracts/catalog/catalogIdentity.js";
import { parseMcpToolFamilies } from "../config/mcpToolFamilies.js";
import { parseMcpToolCatalogProfile } from "../config/mcpToolCatalogProfile.js";
import { createToolResultDelivery } from "./toolResult.js";
import type { ToolResultDelivery } from "./ToolResultDelivery.js";
import { parseMcpResponseBudget } from "../config/mcpResponseBudget.js";
import { parseMcpOutputSchemaProfile } from "../config/mcpOutputSchemaProfile.js";
import { parseMcpInputSchemaProfile } from "../config/mcpInputSchemaProfile.js";
import type { CompactInputSchemaPresentation } from "../contracts/compactInputSchema.js";
import type {
  BinarySessionPort,
  ManagedBinarySessionPort,
} from "../application/binary/BinarySessionPort.js";
import { PRODUCT_IDENTITY } from "../identity.js";
import { silentLogger } from "../logger.js";
import type { Logger } from "pino";
import { registerGuidedPrompts } from "./registerPrompts.js";
import { registerSessionTools } from "./registerSessionTools.js";
import type { AvailabilityPolicy } from "../application/CapabilityInventory.js";
import { sessionAvailabilityPolicy } from "./sessionAvailabilityPolicy.js";
import {
  withAdmittedAnalysis,
  toolAdmission,
  type ServerAnalysisSource,
} from "./analysisAdmission.js";
import {
  resolveMcpOutputSchemaProfile,
  type McpOutputSchemaProfile,
  COMPACT_INPUT_SCHEMA_PRESENTATION,
} from "../contracts/mcpSchemaPresentation.js";
import { errorMessage } from "../kernel/errorMessage.js";

export interface CreateServerOptions extends CapabilityServiceOptions {
  readonly analysisSettings?: AnalysisSettings;
  /** Preserve the connection's creation time when materializing its runtime. */
  readonly startedAt?: string;
  /** Existing SDK server whose deferred registrations are being materialized. */
  readonly mcpServer?: EvidenceMcpServer;
  readonly environment?: Readonly<NodeJS.ProcessEnv>;
  readonly delivery?: ToolResultDelivery;
  readonly providerEnvironment?: Readonly<NodeJS.ProcessEnv>;
  readonly logger?: Logger;
  readonly availabilityPolicy?: () => AvailabilityPolicy;
  readonly createManagedBinarySession?: () =>
    | ManagedBinarySessionPort
    | Promise<ManagedBinarySessionPort>;
  /**
   * The host the server's integrations run on: it decides environment-name
   * rules, host-restricted availability and execution checks. Defaults to the
   * running host; tests select another host here.
   */
  readonly host?: HostPlatform;
}

const createMcpServer = (
  session: BinarySessionPort | undefined,
  delivery: ToolResultDelivery,
  compactPresentation: CompactInputSchemaPresentation,
  outputSchemaProfile: McpOutputSchemaProfile,
  advertisedToolFamilies: ReadonlySet<string> | undefined,
  inputElementBudget: string | undefined,
  toolsListPageBudget: string | undefined,
): EvidenceMcpServer => {
  const configured = parseMcpInputBudget(inputElementBudget);
  if (!configured.ok) throw configured.error;
  const pageBudget = parseMcpToolsListPageBudget(toolsListPageBudget);
  if (!pageBudget.ok) throw pageBudget.error;
  return new EvidenceMcpServer(
    {
      name: PRODUCT_IDENTITY.mcpServerKey,
      version: PRODUCT_IDENTITY.packageVersion,
    },
    {
      capabilities: {},
      maxToolInputElements: configured.value,
      instructions: serverInstructions(
        session !== undefined,
        (tool) =>
          isR2reaTool(tool) &&
          isToolFamilyAdvertised(advertisedToolFamilies, toolFamilyId(tool)),
      ),
    },
    session === undefined
      ? undefined
      : (evidence) => session.recordEvidence(evidence),
    delivery,
    compactPresentation,
    outputSchemaProfile,
    catalogIdentityForToolFamilies(
      compactPresentation,
      outputSchemaProfile,
      advertisedToolFamilies,
    ),
    advertisedToolFamilies,
    pageBudget.value,
  );
};

/** A scoped connection without session tools cannot open a target itself. */
const scopedNoTargetRecovery = (
  hasSession: boolean,
  advertisedToolFamilies: ReadonlySet<string> | undefined,
): string | undefined =>
  hasSession &&
  advertisedToolFamilies !== undefined &&
  !advertisedToolFamilies.has("session")
    ? SCOPED_NO_TARGET_RECOVERY
    : undefined;

/**
 * Construct one MCP server without acquiring subprocess resources.
 * Supplying a session adds target lifecycle tools; omitting it retains the
 * fixed-target seam used by focused tests and embedders.
 */
export const createServer = (
  source: ServerAnalysisSource,
  options: CreateServerOptions = {},
): EvidenceMcpServer => {
  const session = source.kind === "session" ? source.session : undefined;
  const analysis = source.kind === "session" ? source.session : source.analysis;
  const host = options.host ?? HOST_PLATFORM;
  const environment = snapshotEnvironment(
    options.environment ?? process.env,
    host.platform,
  );
  const analysisSettings =
    options.analysisSettings ?? new AnalysisSettings(environment);
  const compactInputPresentation =
    selectCompactInputSchemaPresentation(environment);
  const selectedOutputSchemaProfile = outputSchemaProfile(environment);
  const catalogProfile = parseMcpToolCatalogProfile(
    environment.REA_MCP_TOOL_CATALOG_PROFILE,
  );
  if (!catalogProfile.ok) throw catalogProfile.error;
  const advertisedToolFamilies = selectAdvertisedToolFamilies(environment);
  const providerEnvironment = snapshotEnvironment(
    options.providerEnvironment ?? environment,
    host.platform,
  );
  const baseDelivery = selectToolResultDelivery(environment, options.delivery);
  const noTargetRecovery = scopedNoTargetRecovery(
    session !== undefined,
    advertisedToolFamilies,
  );
  const delivery =
    noTargetRecovery === undefined
      ? baseDelivery
      : baseDelivery.withNoTargetRecovery(noTargetRecovery);
  const capabilities = createCapabilityServices({
    environment,
    providerEnvironment,
    settings: analysisSettings.read,
    options,
    platform: host.platform,
    arch: host.architecture,
  });
  const {
    apktool,
    adbDevice,
    il2cppMetadata,
    peResources,
    nativeExports,
    elfNotes,
    elfDebugLink,
    elfUnwindRanges,
    elfDependencies,
    peOverlay,
    machoFunctionStarts,
    peImports,
    artifactResources,
    reverseEngineering,
    radare2Sessions,
  } = capabilities.services;
  const startedAt = options.startedAt ?? new Date().toISOString();
  const logger = options.logger ?? silentLogger;
  const server =
    options.mcpServer ??
    createMcpServer(
      session,
      delivery,
      compactInputPresentation,
      selectedOutputSchemaProfile,
      advertisedToolFamilies,
      environment.REA_MCP_MAX_INPUT_ELEMENTS,
      environment.REA_MCP_TOOLS_LIST_PAGE_BYTES,
    );
  server.analysisSettings = analysisSettings;
  if (options.mcpServer !== undefined) {
    server.attachRuntime(
      session === undefined
        ? undefined
        : (evidence) => session.recordEvidence(evidence),
      delivery,
      catalogIdentityForToolFamilies(
        compactInputPresentation,
        selectedOutputSchemaProfile,
        advertisedToolFamilies,
      ),
    );
  }
  const closeProviders = capabilities.close;
  const availability =
    session === undefined
      ? undefined
      : (() => {
          const basePolicy = sessionAvailabilityPolicy(
            options.availabilityPolicy,
            {
              ...capabilities.availability,
              optionalProviderLoadFailures:
                options.optionalProviderLoadFailures,
            },
            host.platform,
          );
          return {
            policy: (): AvailabilityPolicy => {
              const value = basePolicy();
              const failures = capabilities.observeProviderLoadFailures();
              const commandFailures =
                capabilities.observeCommandProviderFailures();
              const hasFailures = Object.keys(failures).length > 0;
              const hasCommandFailures =
                Object.keys(commandFailures).length > 0;
              if (!hasFailures && !hasCommandFailures) return value;
              return {
                ...value,
                ...(hasFailures
                  ? {
                      optionalProviderLoadFailures: {
                        ...value.optionalProviderLoadFailures,
                        ...failures,
                      },
                    }
                  : {}),
                ...(hasCommandFailures
                  ? {
                      commandProviderFailures: {
                        ...value.commandProviderFailures,
                        ...commandFailures,
                      },
                    }
                  : {}),
              };
            },
          };
        })();
  const toolLogger = logger.child({ layer: "server" });
  const {
    evidenceById,
    activeTarget,
    recordEvidence,
    recordEvidenceWithUnknown,
  } = createSessionRecorders(server, session);
  // Over-budget summaries link the complete record they replaced.
  if (evidenceById !== undefined) server.serveRetainedEvidence(evidenceById);
  const analysisAdmission = withAdmittedAnalysis(source);
  server.withAdmittedAnalysis = analysisAdmission;
  server.toolAdmission = toolAdmission(source, noTargetRecovery);
  server.registerTransportCloseHook(() => {
    void closeProviders().catch((cause: unknown) => {
      logger.error(
        {
          error: errorMessage(cause),
          ...retainedDebuggerDiagnostics(cause),
        },
        "Provider cleanup failed during server shutdown",
      );
    });
  });
  server.registerCloseHook(closeProviders, {
    failureMessage: "REA server cleanup failed",
  });
  const contractTools = {
    logger: toolLogger,
    recordEvidence,
    recordEvidenceWithUnknown,
    withAdmittedAnalysis: analysisAdmission,
    evidenceById,
  };
  const registerServices = (services: Partial<ToolServices>): void =>
    registerServiceTools(server, services, contractTools);
  registerToolFamilies({
    direct: () =>
      registerServices({
        providerOperations: {
          contracts: OFFICIAL_TOOL_CONTRACTS,
          activeTarget,
          ...(session === undefined
            ? {}
            : {
                admitRecovery: session.admitRecoveryObservation.bind(session),
              }),
        },
      }),
    enhanced: () => registerServices({ enhancedWorkflows: { session } }),
    native: () => {
      registerServices({
        providerOperations: {
          contracts: NATIVE_TOOL_CONTRACTS,
          activeTarget,
        },
      });
      registerServices({
        reverseEngineering: { service: reverseEngineering, session },
      });
      registerServiceTools(
        server,
        {
          radare2: { manager: radare2Sessions, session },
        },
        { logger: toolLogger, recordEvidence, evidenceById },
      );
      registerServices({
        byteEntropy: createByteEntropyService(artifactResources),
        peResources,
        nativeExports,
        elfNotes,
        elfDebugLink,
        elfUnwindRanges,
        elfDependencies,
        peOverlay,
        machoFunctionStarts,
        peImports,
      });
    },
    artifact: () => {
      registerServices({
        providerOperations: {
          contracts: ARTIFACT_TOOL_CONTRACTS,
          activeTarget,
          parametersForExecution: artifactExecutionParameters,
          analysisForAdmission: artifactAnalysisForAdmission(
            capabilities.createArtifactPathInspection,
          ),
        },
      });
      registerServices({ il2cppMetadata });
    },
    apktool: () =>
      registerServices({
        apktoolAnalysis: createApktoolResourceAnalysisService(apktool),
      }),
    adb: () =>
      registerServices({
        adbDeviceAnalysis: new AdbDeviceAnalysisService(adbDevice),
      }),
    application: () => {
      registerServices({
        analysisSettings: {
          settings: analysisSettings,
          delivery: server.delivery,
        },
        analysisView: {
          resources: artifactResources,
          agentBudgetSeed: server.delivery.agentBudgetSeed,
        },
        guidance: artifactResources,
        applicationWorkflows: {
          resources: artifactResources,
          environment,
          settings: analysisSettings.read,
        },
        guidedWorkflows: promptsForToolFamilies(server.advertisedToolFamilies),
      });
    },
    session: () => {
      if (session === undefined) return;
      registerSessionTools(server, session, toolLogger, {
        environment,
        platform: host.platform,
        artifactResources,
        createArtifactPathInspection: capabilities.createArtifactPathInspection,
        ...(availability === undefined
          ? {}
          : { availabilityPolicy: availability.policy }),
        ...capabilities.probes,
        startedAt,
      });
    },
  });
  registerGuidedPrompts(server, analysis, session);
  if (catalogProfile.value === "hot-cold") server.enableProgressiveCatalog();
  return server;
};

const selectToolResultDelivery = (
  environment: Readonly<NodeJS.ProcessEnv>,
  selected: ToolResultDelivery | undefined,
): ToolResultDelivery => {
  if (selected !== undefined) return selected;
  const configured = parseMcpResponseBudget(
    environment.REA_MCP_MAX_RESPONSE_BYTES,
  );
  if (!configured.ok) throw configured.error;
  return createToolResultDelivery(configured.value, environment);
};

const outputSchemaProfile = (
  environment: Readonly<NodeJS.ProcessEnv>,
): McpOutputSchemaProfile => {
  const configured = parseMcpOutputSchemaProfile(
    environment.REA_MCP_OUTPUT_SCHEMA_PROFILE,
  );
  if (!configured.ok) throw configured.error;
  return resolveMcpOutputSchemaProfile(configured.value);
};

/** Only `compact` remains; the setting is still parsed so a removed value fails closed. */
const selectCompactInputSchemaPresentation = (
  environment: Readonly<NodeJS.ProcessEnv>,
): CompactInputSchemaPresentation => {
  const configured = parseMcpInputSchemaProfile(
    environment.REA_MCP_INPUT_SCHEMA_PROFILE,
  );
  if (!configured.ok) throw configured.error;
  return COMPACT_INPUT_SCHEMA_PRESENTATION;
};

const createSessionRecorders = (
  server: EvidenceMcpServer,
  session: BinarySessionPort | undefined,
) => ({
  evidenceById:
    session === undefined
      ? undefined
      : session.evidenceForAnalysis.bind(session),
  activeTarget:
    session === undefined ? undefined : () => session.activeTarget(),
  recordEvidence:
    session === undefined
      ? undefined
      : (evidence: Parameters<typeof session.recordEvidence>[0]) =>
          session.recordEvidence(evidence),
  recordEvidenceWithUnknown:
    session === undefined
      ? undefined
      : (
          evidence: Parameters<typeof session.recordEvidenceWithUnknown>[0],
          input: Parameters<typeof session.recordEvidenceWithUnknown>[1],
        ) => session.recordEvidenceWithUnknown(evidence, input),
});

const selectAdvertisedToolFamilies = (
  environment: Readonly<NodeJS.ProcessEnv>,
): ReadonlySet<string> | undefined => {
  const configured = parseMcpToolFamilies(environment.REA_MCP_TOOL_FAMILIES);
  if (!configured.ok) throw configured.error;
  return configured.value === undefined ? undefined : new Set(configured.value);
};
