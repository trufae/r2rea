import {
  ConfigurationError,
  type ConfigurationSettingIssue,
} from "../domain/configurationErrors.js";
import { ok, type Result } from "../domain/result.js";
import {
  inspectAnalysisSettingSeeds,
  launchAnalysisSetting,
} from "./analysisSettings.js";
import type { AnalysisSettingId } from "../domain/analysisSettings.js";
import { parseEnvironment } from "./environment.js";
import { DEFAULT_REGEX_MATCHING_DEADLINE } from "./regexMatchingDeadline.js";
import { DEFAULT_REGEX_WORKER_HEAP_REQUEST } from "./regexWorkerHeapRequest.js";
import { DEFAULT_MCP_TOOLS_LIST_PAGE_BUDGET } from "./mcpToolsListPageBudget.js";
import type { AppConfig } from "./types.js";
/**
 * Environment native analysis admits. JEB validates its own settings during
 * optional provider composition; that setting must not block unrelated
 * CLI/MCP startup. Registration validation still checks it directly.
 */
const nativeAnalysisEnvironment = (
  environment: Readonly<Record<string, string | undefined>>,
): Readonly<Record<string, string | undefined>> => {
  const {
    REA_JEB_MCP_TIMEOUT_MS: _jebTimeout,
    REA_JEB_MCP_URL: _jebUrl,
    ...appEnvironment
  } = environment;
  return appEnvironment;
};

/** Launch settings rejected by native configuration. */
export interface NativeAnalysisConfigurationInspection {
  readonly issues: readonly ConfigurationSettingIssue[];
}

/** Inspect native admission without probing launchers or losing mixed-invalid diagnostics. */
export const inspectNativeAnalysisConfiguration = (
  environment: Readonly<Record<string, string | undefined>>,
): NativeAnalysisConfigurationInspection => {
  const native = nativeAnalysisEnvironment(environment);
  const parsed = parseEnvironment(native);
  const issues = [
    ...(parsed.ok ? [] : parsed.error.settings),
    ...inspectAnalysisSettingSeeds(native),
  ];
  return { issues };
};

/** Parse provider configuration and runtime prerequisites at the composition root. */
export const parseConfig = (
  environment: Readonly<Record<string, string | undefined>>,
): Result<AppConfig, ConfigurationError> => {
  const parsed = parseEnvironment(nativeAnalysisEnvironment(environment));
  if (!parsed.ok) return parsed;
  const env = parsed.value;
  const invalidRuntimeSeeds: Partial<
    Record<AnalysisSettingId, ConfigurationError>
  > = {};
  const admitted = (id: AnalysisSettingId): number | null | undefined => {
    const result = launchAnalysisSetting(id, environment);
    if (result.ok) return result.value.value;
    invalidRuntimeSeeds[id] = result.error;
    return undefined;
  };
  const regexDeadline = admitted("regex.matching_deadline_ms");
  const regexHeap = admitted("regex.worker_heap_request_mib");
  return ok({
    ...(env.REA_MCP_TOOL_FAMILIES === undefined
      ? {}
      : { mcpToolFamilies: env.REA_MCP_TOOL_FAMILIES }),
    ...(env.REA_MCP_MAX_RESPONSE_BYTES === undefined
      ? {}
      : { mcpMaxResponseBytes: env.REA_MCP_MAX_RESPONSE_BYTES }),
    ...(env.REA_MCP_MAX_INPUT_ELEMENTS === undefined
      ? {}
      : { mcpMaxInputElements: env.REA_MCP_MAX_INPUT_ELEMENTS }),
    ...(env.REA_MCP_TOOLS_LIST_PAGE_BYTES === undefined
      ? {}
      : {
          mcpToolsListPageBudget: {
            ...DEFAULT_MCP_TOOLS_LIST_PAGE_BUDGET,
            bytes: env.REA_MCP_TOOLS_LIST_PAGE_BYTES,
            source: "setting",
          },
        }),
    ...(env.REA_MCP_OUTPUT_SCHEMA_PROFILE === undefined
      ? {}
      : { mcpOutputSchemaProfile: env.REA_MCP_OUTPUT_SCHEMA_PROFILE }),
    ...(env.REA_MCP_TOOL_CATALOG_PROFILE === undefined
      ? {}
      : { mcpToolCatalogProfile: env.REA_MCP_TOOL_CATALOG_PROFILE }),
    analysisProvider: env.REA_ANALYSIS_PROVIDER,
    targetPath: env.REA_TARGET_PATH,
    logLevel: env.REA_LOG_LEVEL,
    referenceSourcePolicy: {
      secretPatterns: env.referenceSecretPatterns,
    },
    regexMatchingDeadline:
      regexDeadline === undefined ||
      regexDeadline === null ||
      environment.REA_REGEX_MATCHING_DEADLINE_MS === undefined
        ? DEFAULT_REGEX_MATCHING_DEADLINE
        : {
            deadlineMs: regexDeadline,
            source: "setting",
          },
    regexWorkerHeapRequest:
      regexHeap === undefined ||
      regexHeap === null ||
      environment.REA_REGEX_WORKER_HEAP_REQUEST_MIB === undefined
        ? DEFAULT_REGEX_WORKER_HEAP_REQUEST
        : {
            heapMiB: regexHeap,
            source: "setting",
          },
    invalidRuntimeSeeds,
  });
};
