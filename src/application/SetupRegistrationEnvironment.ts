import type { DoctorProviderInspection } from "../ports/DoctorProviderInspection.js";
import { compareUnicodeCodePoints } from "../domain/unicodeCodePointOrder.js";
/** Explicit registration seeds setup may copy from the launch environment. */
export const SELECTED_REGISTRATION_SETTINGS = [
  "REA_ADB_PATH",
  "REA_APKTOOL_COMMAND",
  "REA_R2_COMMAND",
  "REA_RADIFF2_COMMAND",
  "REA_PRODUCER_OUTPUT_BYTES",
  "REA_DARWIN_SWIFTC_PATH",
  "REA_DARWIN_MODULE_CACHE_PATH",
  "SDKROOT",
  "REA_SWIFTC_COMPILE_TIMEOUT_MS",
  "REA_LOG_LEVEL",
  "REA_REFERENCE_SECRET_PATTERNS_JSON",
  "REA_ASAR_MAX_HEADER_BYTES",
  "REA_ASAR_MAX_LISTING_BYTES",
  "REA_MCP_INPUT_SCHEMA_PROFILE",
  "REA_MCP_TOOL_FAMILIES",
  "REA_MCP_OUTPUT_SCHEMA_PROFILE",
  "REA_MCP_TOOL_CATALOG_PROFILE",
  "REA_MCP_MAX_RESPONSE_BYTES",
  "REA_MCP_MAX_INPUT_ELEMENTS",
  "REA_NATIVE_MATCHING_REPRESENTATION_BYTES",
  "REA_REGEX_MATCHING_DEADLINE_MS",
  "REA_REGEX_WORKER_HEAP_REQUEST_MIB",
  "REA_WINDOWS_CHANGE_TIME_DRIFT_MS",
  "REA_WINDOWS_CHANGE_TIME_SETTLE_MAX_POLLS",
  "REA_WINDOWS_CHANGE_TIME_SETTLE_POLL_MS",
  "REA_MCP_INITIALIZE_BUDGET_MS",
  "REA_MCP_TOOLS_LIST_BUDGET_MS",
  "REA_MCP_TOOLS_LIST_PAGE_BYTES",
  "REA_MCP_FIRST_CATALOG_BUDGET_MS",
  "REA_MCP_DOCTOR_DEADLINE_MS",
] as const;

/** Explicit selections override discovered defaults even when a provider is unavailable.
 * This is a registration policy, not a prefix match against the ambient environment.
 */
export const explicitSetupRegistrationEnvironment = (
  environment: Readonly<Record<string, string | undefined>>,
): Readonly<Record<string, string>> =>
  Object.fromEntries(
    SELECTED_REGISTRATION_SETTINGS.flatMap((key) => {
      const value = environment[key];
      return value === undefined ? [] : [[key, value]];
    }),
  );

/** Saved values stay in the settings file and must never be copied to a client. */
export const copyableProviderRegistrationSettings = ({
  registrationEnvironment,
  providerSettings,
}: DoctorProviderInspection): readonly [string, string][] =>
  Object.entries(registrationEnvironment).filter(
    ([key]) => providerSettings?.[key]?.source !== "config",
  );

/** Discovered provider defaults; explicit selections are applied separately. */
export const providerRegistrationEnvironment = (
  inspections: readonly DoctorProviderInspection[],
): Readonly<Record<string, string>> =>
  Object.fromEntries(
    inspections
      .flatMap(copyableProviderRegistrationSettings)
      .sort(([left], [right]) => compareUnicodeCodePoints(left, right)),
  );

/** Spell selected settings as setup records them: an explicit selection wins. */
export const registrationSpelledSettings = (
  settings: Readonly<Record<string, string>>,
  environment: Readonly<Record<string, string | undefined>>,
): Readonly<Record<string, string>> => {
  const explicit = explicitSetupRegistrationEnvironment(environment);
  return Object.fromEntries(
    Object.entries(settings).map(([key, value]) => [
      key,
      explicit[key] ?? value,
    ]),
  );
};
