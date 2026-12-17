import type { FridaInstrumentationPort } from "./ports/frida/FridaInstrumentationPort.js";
import {
  CURRENT_ENTRYPOINT_PATH,
  isDirectEntrypoint,
} from "./process/CurrentEntrypointPath.js";
import {
  loadCliRegistrations,
  CLI_REGISTRATION_ORDER,
} from "./cli/cliCommandRegistrations.js";
import type { CliResultOutput } from "./cli/cliResultOutput.js";
import type { CliJavaScriptAnalysisHost } from "./cli/javascriptApplicationAnalysis.js";
import { createCliShell } from "./cli/cliShell.js";
import type { CliInstance } from "./cli/types.js";
import { createDirectAnalysis } from "./composition/directAnalysis.js";

export { closeCliResources } from "./cli/cliResources.js";

const registrations = await loadCliRegistrations(CLI_REGISTRATION_ORDER);

/**
 * Build the complete one-shot CLI.
 * Analysis commands acquire and close their own sessions; bare `mcp` and
 * `--mcp` are intercepted by the executable dispatcher before this module loads.
 * One-shot commands load only their own registrars; see `cliLoader.ts`.
 */
export const createCli = (
  selectedEnvironment: Readonly<
    Record<string, string | undefined>
  > = process.env,
  resultOutput?: CliResultOutput,
  _fridaInstrumentation?: FridaInstrumentationPort,
  savedDefaults?: ReadonlySet<string>,
  javascriptAnalysis?: CliJavaScriptAnalysisHost,
): CliInstance =>
  createCliShell({
    selectedEnvironment,
    resultOutput,
    savedDefaults,
    javascriptAnalysis,
    createAnalysis: createDirectAnalysis,
    registrations,
  });

// Direct execution needs a visible failure pointing to the dispatcher. Imports
// only expose the registry. A normal exit lets piped stderr drain completely.
if (isDirectEntrypoint(CURRENT_ENTRYPOINT_PATH, import.meta.url)) {
  process.stderr.write(
    "dist/cli.js is the command registry, not the CLI entry point. Run `r2rea` (scripts/rea.mjs) instead.\n",
  );
  process.exitCode = 1;
}
