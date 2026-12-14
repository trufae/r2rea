import {
  runtimeDebuggerSetting,
  type DebuggerAdmissionLimit,
} from "../config/debuggerSessionLimits.js";
import { analysisSettingLimit } from "../domain/analysisSettingDefinitions.js";
import { type AnalysisTimeoutRecovery } from "../domain/analysisErrorCore.js";

/** Structured limit for a debugger budget that update_analysis_settings can change. */
export const debuggerAnalysisLimit = (admission: DebuggerAdmissionLimit) => {
  const setting = runtimeDebuggerSetting(admission);
  if (setting === undefined) return undefined;
  const limit = analysisSettingLimit(
    setting,
    admission.value,
    admission.source,
  );
  return admission.source === "request" && admission.parameter !== undefined
    ? {
        ...limit,
        update_mode: "parameter" as const,
        parameter: admission.parameter,
      }
    : limit;
};

/** Structured facts a limit error exposes. The sentence is display text. */
export const debuggerAdmissionDiagnostics = (
  admission: DebuggerAdmissionLimit,
) => {
  const analysisSetting = runtimeDebuggerSetting(admission);
  const update_mode =
    admission.source === "request"
      ? "parameter"
      : analysisSetting === undefined
        ? "restart"
        : "runtime";
  return {
    setting: admission.setting,
    effective_value: admission.value,
    source: admission.source,
    default_value: admission.defaultValue,
    minimum: admission.minimum,
    maximum: admission.maximum,
    unit: admission.unit,
    update_mode,
    pending_restart: false as const,
    ...(analysisSetting === undefined
      ? {}
      : { analysis_setting: analysisSetting }),
    ...(admission.source === "request" && admission.parameter !== undefined
      ? { parameter: admission.parameter }
      : {}),
  };
};

/** Name the setting, the effective value, its source, and the range. */
export const debuggerAdmissionRecovery = (
  admission: DebuggerAdmissionLimit,
): string => {
  const facts = debuggerAdmissionDiagnostics(admission);
  const identity =
    facts.analysis_setting === undefined
      ? admission.setting
      : `${facts.analysis_setting} (launch seed ${admission.setting})`;
  const change =
    facts.update_mode === "parameter"
      ? `Set ${admission.parameter ?? "the per-call argument"} on this call; it applies without restarting REA.`
      : facts.update_mode === "runtime"
        ? `It can be changed at runtime with update_analysis_settings.`
        : `Set ${admission.setting} in the environment that starts REA to a positive decimal integer from ${String(admission.minimum)} to ${String(admission.maximum)}, then restart REA.`;
  return `The effective ${identity} value is ${String(admission.value)} ${admission.unit} (source ${admission.source}; default ${String(admission.defaultValue)} ${admission.unit}, floor ${String(admission.minimum)} ${admission.unit}, maximum ${String(admission.maximum)} ${admission.unit}). ${change}`;
};

/** Shared command deadline. The setting, not a per-provider constant, owns the cap. */
export const configurableDeadlineGuidance = (
  what: string,
  admission: DebuggerAdmissionLimit,
): AnalysisTimeoutRecovery => {
  const recovery = debuggerAdmissionRecovery(admission);
  const limit = debuggerAnalysisLimit(admission);
  return {
    userMessage: `${what} reached its ${String(admission.value)} ms deadline (deadlineExpired). ${recovery}`,
    remediationAction: recovery,
    diagnostics: debuggerAdmissionDiagnostics(admission),
    ...(limit === undefined ? {} : { limit }),
  };
};
