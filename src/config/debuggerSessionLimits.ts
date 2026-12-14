import { currentAnalysisOperationSnapshot } from "../domain/analysisOperationSnapshot.js";
import type { AnalysisSettingValues } from "../domain/analysisSettings.js";
import {
  DEFAULT_DEBUGGER_COMMAND_DEADLINE_MS,
  MINIMUM_DEBUGGER_COMMAND_DEADLINE_MS,
  MAX_NODE_TIMER_DELAY_MS,
} from "../domain/analysisResourceLimits.js";
import { ConfigurationError } from "../domain/configurationErrors.js";
import { err, ok, type Result } from "../domain/result.js";
import { positiveDecimalIntegerSchema } from "../domain/positiveDecimalInteger.js";

export const DEBUGGER_COMMAND_DEADLINE_SETTING =
  "REA_DEBUGGER_COMMAND_DEADLINE_MS";
/** Effective debugger admission and where its value came from. */
export interface DebuggerAdmissionLimit {
  readonly setting: string;
  readonly value: number;
  readonly source: "default" | "setting" | "runtime" | "request";
  readonly defaultValue: number;
  readonly minimum: number;
  readonly maximum: number;
  readonly unit: "ms" | "bytes" | "sessions" | "commands";
  /** Contract field that carried a request-sourced value. */
  readonly parameter?: string;
}

const limit = (
  setting: string,
  value: number,
  minimum: number,
  maximum: number,
  unit: DebuggerAdmissionLimit["unit"],
): DebuggerAdmissionLimit => ({
  setting,
  value,
  source: "default",
  defaultValue: value,
  minimum,
  maximum,
  unit,
});

export const DEFAULT_DEBUGGER_COMMAND_DEADLINE: DebuggerAdmissionLimit = limit(
  DEBUGGER_COMMAND_DEADLINE_SETTING,
  DEFAULT_DEBUGGER_COMMAND_DEADLINE_MS,
  MINIMUM_DEBUGGER_COMMAND_DEADLINE_MS,
  MAX_NODE_TIMER_DELAY_MS,
  "ms",
);
const constraintFor = (admission: DebuggerAdmissionLimit): string =>
  `${admission.setting} must be a positive decimal integer from ${String(admission.minimum)} to ${String(admission.maximum)} ${admission.unit}; the default is ${String(admission.defaultValue)} ${admission.unit}.${
    admission.unit === "ms"
      ? " Node schedules a delay above that maximum as 1 ms, so a larger value is refused."
      : ""
  }`;

const debuggerCommandDeadlineConstraint = constraintFor(
  DEFAULT_DEBUGGER_COMMAND_DEADLINE,
);
export const debuggerCommandDeadlineMsSchema = positiveDecimalIntegerSchema(
  MINIMUM_DEBUGGER_COMMAND_DEADLINE_MS,
  MAX_NODE_TIMER_DELAY_MS,
  debuggerCommandDeadlineConstraint,
);
const RUNTIME_DEBUGGER_OVERRIDES = {
  [DEBUGGER_COMMAND_DEADLINE_SETTING]: "debugger.command_deadline_ms",
} as const satisfies Partial<Record<string, keyof AnalysisSettingValues>>;

/** Runtime setting ID for a debugger limit that can change without restart. */
export const runtimeDebuggerSetting = ({
  setting,
}: Pick<DebuggerAdmissionLimit, "setting">):
  | keyof AnalysisSettingValues
  | undefined =>
  RUNTIME_DEBUGGER_OVERRIDES[
    setting as keyof typeof RUNTIME_DEBUGGER_OVERRIDES
  ];

const parseOne = (
  admission: DebuggerAdmissionLimit,
  schema: ReturnType<typeof positiveDecimalIntegerSchema>,
  constraint: string,
  value: string | undefined,
): Result<DebuggerAdmissionLimit, ConfigurationError> => {
  if (value === undefined) return ok(admission);
  const parsed = schema.safeParse(value);
  if (parsed.success)
    return ok({ ...admission, value: parsed.data, source: "setting" });
  const override = runtimeDebuggerSetting(admission);
  if (
    override !== undefined &&
    currentAnalysisOperationSnapshot()?.overrides[override] !== undefined
  )
    return ok(admission);
  return err(
    new ConfigurationError(constraint, {
      settings: [{ setting: admission.setting, constraint }],
    }),
  );
};

/** Parse the selected runtime cap without coupling it to another setting. */
export const parseDebuggerCommandDeadline = (
  environment: Readonly<Record<string, string | undefined>>,
) =>
  parseOne(
    DEFAULT_DEBUGGER_COMMAND_DEADLINE,
    debuggerCommandDeadlineMsSchema,
    debuggerCommandDeadlineConstraint,
    environment[DEBUGGER_COMMAND_DEADLINE_SETTING],
  );
