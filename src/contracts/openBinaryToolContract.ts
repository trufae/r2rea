import { z } from "zod";
import { liveBinaryTargetSummaryVariants } from "../domain/liveBinaryTargetSummary.js";
import { openBinaryInputSchema } from "./sessionLifecycleInputs.js";
import { examplesFor } from "./toolContractHelpers.js";
import type { ToolContract } from "./toolContractTypes.js";
import { toolContractMetadata, toolEffects } from "./toolEffects.js";
import { lifecycleResultOf } from "./toolOutputSchemaPrimitives.js";

/** Exact structured-content schema for `open_binary`. */
export const openBinaryOutputSchema = lifecycleResultOf(
  z.discriminatedUnion("format", [...liveBinaryTargetSummaryVariants]),
);

/**
 * The contract an MCP client opens a target with. CLI commands that open their
 * target take its fields as options; startup reads it here rather than through
 * the complete catalog.
 */
export const OPEN_BINARY_TOOL_CONTRACT = {
  name: "open_binary",
  ...toolContractMetadata(
    "open_binary",
    toolEffects({
      mutatesSession: true,
      writesFilesystem: true,
      launchesProcess: true,
      accessesNetwork: true,
      mayDiscardData: true,
    }),
  ),
  description:
    "Open a local ELF, PE or thin Mach-O file for native analysis with radare2. Use auto or radare2 as the provider. Switching files closes the prior session. Use execute_radare2_command for other file formats, raw images or plugin-specific commands.",
  kind: "session",
  inputSchema: openBinaryInputSchema,
  outputSchema: openBinaryOutputSchema,
  examples: examplesFor("open_binary", openBinaryInputSchema),
} as const satisfies ToolContract<"open_binary", typeof openBinaryInputSchema>;
