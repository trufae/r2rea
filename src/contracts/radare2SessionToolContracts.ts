import { localPathStringSchema } from "../domain/localPath.js";
import { radare2PluginGuidance } from "./radare2PluginGuidance.js";
import { z } from "zod";

import type { ToolContract } from "./toolContractTypes.js";
import {
  MAX_NODE_TIMER_DELAY_MS,
  timerDurationMsSchema,
} from "../domain/analysisResourceLimits.js";
import { completeOrUnknownCoverageSchema } from "../domain/coverage.js";
import { evidenceResultOf } from "./toolOutputSchemaPrimitives.js";
import { toolContractMetadata, toolEffects } from "./toolEffects.js";

const projectPath = localPathStringSchema.pipe(
  z.string().regex(/^[^\r\n]+$/u, "Project path must fit on one command line"),
);
const sessionId = z.string().uuid();
const commandTimeoutMs = timerDurationMsSchema
  .exactOptional()
  .describe(
    `Per-call wall-clock deadline for one session command in milliseconds (range 1..${String(MAX_NODE_TIMER_DELAY_MS)}). Omitted uses debugger.command_deadline_ms, then its launch seed, then 120000. Applies on the next call and does not change the MCP client deadline.`,
  );

const commandResult = z.strictObject({
  completion_status: completeOrUnknownCoverageSchema,
  output_truncated: z.boolean(),
  command_error: z.boolean(),
});

/** Persistent Radare2 analysis session contracts. */
export const RADARE2_SESSION_TOOL_CONTRACTS = [
  {
    name: "start_radare2_session",
    ...toolContractMetadata(
      "start_radare2_session",
      toolEffects({
        mutatesTarget: true,
        mutatesSession: true,
        writesFilesystem: true,
        launchesProcess: true,
        accessesNetwork: true,
        mayDiscardData: true,
        executesForeignCode: true,
        idempotent: false,
      }),
    ),
    kind: "native-provider",
    description:
      "Start a persistent Radare2 analysis session with `-N -q0` on one local artifact. If project_path is set, restore the selected binary project onto the input artifact before running analysis commands. Optional caller-selected `initial_commands` (at most 16, single-line, unrestricted like any session command) run once inside the same admission before the session is reported ready; if one fails, the session is closed and the start fails. REA runs no analysis automatically — running `aaa` is the caller's choice via `initial_commands` or a later command; analysis coverage is whatever commands ran. Commands and loaded plugins can execute foreign code, mutate files, access the network, and read files outside the selected artifact; identities and contents of those external inputs are not bound to Evidence. In a shared MCP server, starting this session retires any active binary-analysis session; after session effects have settled, call open_binary before further analysis. The session lives in this REA MCP process and is not tied to an inferior or TTY.",
    inputSchema: z.strictObject({
      path: z.string().min(1),
      project_path: projectPath
        .optional()
        .describe(
          "Load this local binary .rprj file onto the selected original artifact before initial_commands run. The project is loaded with radare2 project sandboxing.",
        ),
      command_timeout_ms: commandTimeoutMs,
      initial_commands: z
        .array(
          z
            .string()
            .min(1)
            .regex(/^[^\r\n\u0000]+$/u, "A single command line is required"),
        )
        .max(16)
        .optional(),
    }),
    outputSchema: z.strictObject({ session_id: sessionId }),
    examples: [
      {
        title: "Start Radare2 analysis session",
        input: { path: "/tmp/program" },
      },
    ],
  },
  {
    name: "radare2_command",
    ...toolContractMetadata(
      "radare2_command",
      toolEffects({
        mutatesTarget: true,
        mutatesSession: true,
        writesFilesystem: true,
        launchesProcess: true,
        accessesNetwork: true,
        mayDiscardData: true,
        executesForeignCode: true,
        idempotent: false,
      }),
    ),
    kind: "native-provider",
    description:
      "Execute one caller-selected command in a persistent Radare2 session. Returns raw NUL-frame output inline with Evidence; `parsed` carries a best-effort JSON projection when the output parses, and the raw output remains authoritative when it does not. For `aflj` and `izzj` listings, `summary` additionally carries a field-reduced projection (name/addr/size for `aflj`; string/vaddr/paddr/length for `izzj`) that saves tokens; the complete fields stay in `parsed` and the raw output. If the command exceeds the output or frame limit, `output_truncated` is true and `completion_status` is `unknown`; retained partial output is returned and the owned session is stopped. Commands can access local files, shell, network, plugins, and target state; effects depend on the command and loaded plugins. In a shared MCP server, this admitted command closes any active binary-analysis session; after its effects have settled, call open_binary before further analysis. " +
      radare2PluginGuidance,
    inputSchema: z.strictObject({
      session_id: sessionId,
      command: z
        .string()
        .min(1)
        .regex(/^[^\r\n\u0000]+$/u, "A single command line is required"),
      command_timeout_ms: commandTimeoutMs,
    }),
    outputSchema: evidenceResultOf(commandResult),
    examples: [
      {
        title: "Analyze and list functions as JSON",
        input: {
          session_id: "00000000-4000-4000-8000-000000000001",
          command: "aaa",
        },
      },
    ],
  },
  {
    name: "save_radare2_project",
    ...toolContractMetadata(
      "save_radare2_project",
      toolEffects({ writesFilesystem: true, idempotent: false }),
    ),
    kind: "native-provider",
    description:
      "Save the current analysis from a ready radare2 session to a native binary .rprj project. The destination must be new. Start another session on the same artifact with project_path to restore the saved state.",
    inputSchema: z.strictObject({
      session_id: sessionId,
      path: projectPath,
      command_timeout_ms: commandTimeoutMs,
    }),
    outputSchema: z.strictObject({
      path: z.string(),
      resolved_path: z.string(),
      format: z.literal("rprj"),
    }),
    examples: [
      {
        title: "Save a radare2 analysis project",
        input: {
          session_id: "00000000-4000-4000-8000-000000000001",
          path: "/tmp/analysis.rprj",
        },
      },
    ],
  },
  {
    name: "radare2_session_status",
    ...toolContractMetadata(
      "radare2_session_status",
      toolEffects({ mutatesSession: true }),
    ),
    kind: "native-provider",
    description:
      "Return observed lifecycle state, launch provenance, and bounded recent NUL-framed output for one Radare2 session; output_invalid_utf8 reports whether invalid UTF-8 has been observed in session frame bytes; recent output may contain replacement characters. recent_stderr is the bounded tail of stderr, including diagnostics emitted after startup, and starts with an ellipsis when earlier stderr was dropped.",
    inputSchema: z.strictObject({ session_id: sessionId }),
    outputSchema: z.strictObject({
      session_id: sessionId,
      state: z.enum(["ready", "closed"]),
      caller_selected_path: z.string(),
      resolved_path: z.string(),
      loaded_project_path: z.string().optional(),
      recent_output: z.array(z.string()),
      recent_stderr: z.string(),
      output_invalid_utf8: z.boolean(),
      protocol_error: z.string().nullable(),
    }),
    examples: [
      {
        title: "Check Radare2 session",
        input: { session_id: "00000000-4000-4000-8000-000000000001" },
      },
    ],
  },
  {
    name: "close_radare2_session",
    ...toolContractMetadata(
      "close_radare2_session",
      toolEffects({
        mutatesSession: true,
        launchesProcess: true,
        executesForeignCode: true,
      }),
    ),
    kind: "native-provider",
    description:
      "Close one Radare2 session by asking it to quit and stopping the owned process; if the stop cannot be verified the session is retained for retry. In a shared MCP server, this admitted close retires any active binary-analysis session; after session effects have settled, call open_binary before further analysis.",
    inputSchema: z.strictObject({ session_id: sessionId }),
    outputSchema: z.strictObject({ closed: z.literal(true) }),
    examples: [
      {
        title: "Close Radare2 session",
        input: { session_id: "00000000-4000-4000-8000-000000000001" },
      },
    ],
  },
] as const satisfies readonly ToolContract[];
