import {
  cliRegistrar,
  cliRegistrarWithEnvironment,
  plain,
  withAnalysis,
} from "./cliCommandRegistration.js";

/** Every CLI command registrar; see `cliLoader.ts` for one-shot loading. */
export const CLI_COMMAND_REGISTRATIONS = {
  setup: plain(
    () => import("./setupCommands.js"),
    (module, context) =>
      module.registerSetupCommands(
        context.cli,
        context.logger,
        context.environment,
        context.savedDefaults,
      ),
  ),
  userConfig: cliRegistrarWithEnvironment(
    () => import("./userConfigCommands.js"),
    "registerUserConfigCommands",
  ),
  guidance: cliRegistrar(
    () => import("./guidanceCommands.js"),
    "registerGuidanceCommands",
  ),
  coreAnalysis: withAnalysis(
    () => import("./coreAnalysisCommands.js"),
    (module, context) =>
      module.registerCoreAnalysisCommands(
        context.cli,
        context.logger,
        context.analysis.runDirectAnalysis,
        context.environment,
        context.javascriptAnalysis,
      ),
  ),
  reverseEngineering: cliRegistrarWithEnvironment(
    () => import("./reverseEngineeringCommands.js"),
    "registerReverseEngineeringCommands",
  ),
  utility: withAnalysis(
    () => import("./utilityCommands.js"),
    (module, context) =>
      module.registerUtilityCommands(
        context.cli,
        context.logger,
        context.analysis,
      ),
  ),
  binaryDiagnostics: cliRegistrar(
    () => import("./binaryDiagnosticsCommands.js"),
    "registerBinaryDiagnosticsCommands",
  ),
  il2cpp: cliRegistrar(
    () => import("./il2cppCommands.js"),
    "registerIl2cppCommands",
  ),
  adb: cliRegistrarWithEnvironment(
    () => import("./adbCommands.js"),
    "registerAdbCommands",
  ),
  apktool: cliRegistrarWithEnvironment(
    () => import("./apktoolCommands.js"),
    "registerApktoolCommands",
  ),
  artifact: withAnalysis(
    () => import("./artifactCommands.js"),
    (module, context) =>
      module.registerInventoryCommands(
        context.cli,
        context.logger,
        context.analysis.runProviderAnalysis,
      ),
  ),
  artifactComparison: cliRegistrarWithEnvironment(
    () => import("./artifactComparisonCommand.js"),
    "registerArtifactComparisonCommand",
  ),
  analysisView: cliRegistrar(
    () => import("./analysisViewCommands.js"),
    "registerAnalysisViewCommands",
  ),
  evidence: cliRegistrar(
    () => import("./evidenceCommands.js"),
    "registerEvidenceCommands",
  ),
  nativeFunctionMatching: cliRegistrarWithEnvironment(
    () => import("./nativeFunctionMatchingCommands.js"),
    "registerNativeFunctionMatchingCommands",
  ),
} as const;

export type CliCommandRegistrationId = keyof typeof CLI_COMMAND_REGISTRATIONS;

export const CLI_REGISTRATION_ORDER = Object.keys(
  CLI_COMMAND_REGISTRATIONS,
) as CliCommandRegistrationId[];

export const loadCliRegistrations = (
  ids: readonly CliCommandRegistrationId[],
) =>
  Promise.all(
    ids.map(async (id) => {
      const registration = CLI_COMMAND_REGISTRATIONS[id];
      return { registration, module: await registration.load() };
    }),
  );
