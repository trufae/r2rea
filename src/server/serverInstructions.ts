import { UNTRUSTED_CONTENT_INSTRUCTIONS } from "./toolResultEncoding.js";
import { recoveryInstructions } from "./recoveryInstructions.js";

const TARGET_FREE_INSTRUCTIONS =
  "R2REA analyzes local files with radare2. Start with the narrowest operation that answers the question.";

// Only advertise the lifecycle when `session` is in scope: otherwise
// `open_binary` and `close_binary` are disabled and the guidance would direct
// initialization to a call that always fails.
const SESSION_LIFECYCLE_INSTRUCTIONS =
  "An opened target persists across turns. When finished, export needed Evidence and call close_binary.";

const ACTIVE_TARGET_INSTRUCTIONS =
  "R2REA analyzes the active target with radare2. Use the analysis tool that answers the question directly. Search or list symbols when discovery is needed.";

// Only name the enhanced-family dossier tool when that family is in scope:
// otherwise `analyze_function` is disabled and the recommendation always fails.
const FUNCTION_DOSSIER_INSTRUCTIONS =
  "analyze_function provides a function dossier, and focused procedure tools return individual facets.";

const EVIDENCE_INTERPRETATION_INSTRUCTIONS =
  "Preserve caller-selected paths and returned IDs; do not rebase REA host paths onto the client workspace. An unresolved lookup or exhausted page with partial source coverage does not establish target absence.";

export const serverInstructions = (
  hasSession: boolean,
  advertisesTool: (tool: string) => boolean,
): string => {
  const guidance = (tool: string, text: string): string =>
    advertisesTool(tool) ? ` ${text}` : "";
  const recovery = recoveryInstructions(
    advertisesTool("update_analysis_settings"),
  );
  if (!hasSession)
    return `${ACTIVE_TARGET_INSTRUCTIONS}${guidance("analyze_function", FUNCTION_DOSSIER_INSTRUCTIONS)} ${EVIDENCE_INTERPRETATION_INSTRUCTIONS} ${recovery} ${UNTRUSTED_CONTENT_INSTRUCTIONS}`;
  return `${TARGET_FREE_INSTRUCTIONS}${guidance("execute_radare2_command", "Use execute_radare2_command for file formats supported by installed plugins.")}${guidance("close_binary", SESSION_LIFECYCLE_INSTRUCTIONS)} ${EVIDENCE_INTERPRETATION_INSTRUCTIONS} ${recovery} ${UNTRUSTED_CONTENT_INSTRUCTIONS}`;
};
