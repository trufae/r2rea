import { timerDurationMsSchema } from "./analysisResourceLimits.js";
import type { AnalysisControlLimit } from "./analysisSettings.js";
import { z } from "zod";
import { constants as bufferConstants } from "node:buffer";
import { commandEvidenceDetailSchema } from "./commandObservation.js";
import type { EvidenceProvider } from "./evidence.js";
import { localPathStringSchema } from "./localPath.js";
import { RAW_BINARY_ENTRY_POINT } from "./rawBinary.js";

/** Omitted one-shot radare2 wall clock. Preflight shares it; the command gets it again. */
export const DEFAULT_REVERSE_COMMAND_TIMEOUT_MS = 120_000;

/** Combined stdout/stderr admission, before UTF-8 decoding and Evidence expansion. */
export const DEFAULT_REVERSE_COMMAND_OUTPUT_BYTES = 16 * 1024 * 1024;
/** Both raw and normalized output are JSON-escaped in one Evidence string. */
export const MAX_REVERSE_COMMAND_OUTPUT_BYTES = Math.floor(
  (bufferConstants.MAX_STRING_LENGTH - 1024 * 1024) / (2 * 6),
);
/**
 * The per-call control that bounded a one-shot command's captured output,
 * named by its contract field; each adapter names the option that sets it.
 */
export const reverseCommandOutputLimit = (
  bytes: number,
): AnalysisControlLimit => ({
  control_kind: "parameter",
  parameter: "max_output_bytes",
  effective_value: bytes,
  unit: "bytes",
  minimum: 1,
  maximum: MAX_REVERSE_COMMAND_OUTPUT_BYTES,
  default_value: DEFAULT_REVERSE_COMMAND_OUTPUT_BYTES,
  applies_at: "next_call",
});
const reverseCommandOutputBytesSchema = z
  .number()
  .int()
  .min(1)
  .max(MAX_REVERSE_COMMAND_OUTPUT_BYTES)
  .exactOptional()
  .describe(
    `Combined stdout/stderr byte budget before decoding (default ${String(DEFAULT_REVERSE_COMMAND_OUTPUT_BYTES)}, range 1..${String(MAX_REVERSE_COMMAND_OUTPUT_BYTES)}). Applies on the next call without restarting R2REA. The maximum reserves JSON-escaping space for both Evidence mirrors under Node's single-string ceiling. Reaching it stops collection and requests provider termination; completion remains unknown. Confirm effects and cleanup before repeating a command. Does not raise the MCP client's receive buffer.`,
  );

/** Per-call deadline for one-shot radare2 commands. */
const reverseCommandTimeoutSchema = timerDurationMsSchema
  .exactOptional()
  .describe(
    "Wall-clock budget in milliseconds. Target preflight shares one budget across stat and digest, and the one-shot command receives that budget again (default 120000 each). Omitted means 120000. Applies on the next call. Use max_output_bytes to control the output budget separately.",
  );

const commandExecutionFields = {
  command_timeout_ms: reverseCommandTimeoutSchema,
  max_output_bytes: reverseCommandOutputBytesSchema,
};

export const RADARE2_ARTIFACT_OPERATIONS = [
  "file_headers",
  "file_regions",
  "yara_rules",
  "yara_matches",
  "classes",
  "csharp_method",
  "dex_info",
  "dex_method",
  "dex_class",
  "dex_classes",
  "imports",
  "exports",
  "libraries",
  "entry_points",
  "strings",
  "section_headers",
  "header_fields",
  "segments",
  "maps",
  "symbols",
  "relocations",
  "dwarf",
  "dwarf_lines",
  "dwarf_units",
  "source_line",
  "dwarf_files",
  "types",
  "structures",
  "signatures",
  "enums",
  "unions",
  "typedefs",
  "disassemble",
  "disassemble_all",
] as const;

const addressOperations = [
  "dex_method",
  "dex_class",
  "source_line",
  "csharp_method",
] as const;
export const RADARE2_ADDRESS_DESCRIPTION =
  "Hex address for source_line or method address from classes for csharp_method, dex_method or dex_class.";

const radare2InspectionArtifactInputSchema = z
  .object({
    path: localPathStringSchema,
    operation: z
      .enum(RADARE2_ARTIFACT_OPERATIONS)
      .exclude(["disassemble", ...addressOperations]),
    ...commandExecutionFields,
  })
  .strict();

const radare2InspectionDisassemblyInputSchema =
  radare2InspectionArtifactInputSchema.extend({
    operation: z.literal("disassemble"),
    symbol: z
      .string()
      .regex(/^(?:0x[0-9a-fA-F]{1,16}|[A-Za-z_][A-Za-z0-9_.]*)$/u)
      .describe(
        "Function address in hex or a simple radare2 flag name. Defaults to the initial seek.",
      )
      .optional(),
  });

const radare2AddressInputSchema = radare2InspectionArtifactInputSchema.extend({
  operation: z.enum(addressOperations),
  address: z
    .string()
    .regex(/^0x[0-9a-fA-F]{1,16}$/u)
    .describe(RADARE2_ADDRESS_DESCRIPTION),
});

const radare2InspectionArchitecturesInputSchema = z.strictObject({
  operation: z.literal("architectures"),
  ...commandExecutionFields,
});

/** Caller-selected native selection and independent Evidence delivery. */
export const radare2InspectionInputSchema = z.discriminatedUnion("operation", [
  radare2InspectionArtifactInputSchema.extend({
    detail: commandEvidenceDetailSchema,
  }),
  radare2InspectionDisassemblyInputSchema.extend({
    detail: commandEvidenceDetailSchema,
  }),
  radare2AddressInputSchema.extend({
    detail: commandEvidenceDetailSchema,
  }),
  radare2InspectionArchitecturesInputSchema.extend({
    detail: commandEvidenceDetailSchema,
  }),
]);

const decoderNameSchema = z
  .string()
  .regex(
    /^[A-Za-z0-9][A-Za-z0-9_.+\-]*$/u,
    "must be a decoder name: letters, digits, '_', '.', '+' or '-', starting with a letter or digit",
  );

/** Caller-selected Radare2 command against one local artifact. */
export const radare2InputSchema = z
  .object({
    path: localPathStringSchema,
    asm_arch: decoderNameSchema
      .exactOptional()
      .describe("Select a radare2 architecture plugin with -a."),
    asm_cpu: decoderNameSchema
      .exactOptional()
      .describe("Select a processor model with -e asm.cpu=."),
    asm_bits: z
      .literal([4, 8, 16, 32, 64])
      .exactOptional()
      .describe("Select a decoder width with -b."),
    base_address: z
      .string()
      .regex(RAW_BINARY_ENTRY_POINT)
      .exactOptional()
      .describe(
        "Map file offset zero at this hexadecimal address as raw bytes. Skips format loaders with -n -m.",
      ),
    command: z
      .string()
      .min(1)
      .regex(/^[^\r\n\u0000]+$/u, "A single command line is required"),
    ...commandExecutionFields,
  })
  .strict();

/** Caller-selected radiff2 comparison of two local artifacts. */
export const radiff2InputSchema = z
  .object({
    path_a: z.string().min(1),
    path_b: z.string().min(1),
    operation: z.enum(["functions", "bytes"]),
    ...commandExecutionFields,
  })
  .strict();

export type Radare2InspectionSelection =
  | z.input<typeof radare2InspectionArtifactInputSchema>
  | z.input<typeof radare2InspectionDisassemblyInputSchema>
  | z.input<typeof radare2AddressInputSchema>
  | z.input<typeof radare2InspectionArchitecturesInputSchema>;
export type Radare2Input = z.output<typeof radare2InputSchema>;
export type Radiff2Input = z.output<typeof radiff2InputSchema>;

/** A provider's reading of the version banner its selected executable printed. */
export interface ProviderToolIdentification {
  readonly identity: EvidenceProvider;
  readonly limitations: readonly string[];
}

/** Arguments that print a version banner, and the provider's reading of it. */
export interface ProviderVersionProbe {
  readonly arguments: readonly string[];
  /**
   * Reads the banner: the first stdout line, trimmed and bounded by the
   * service. Undefined means the banner identifies no tool.
   */
  readonly identify: (banner: string) => ProviderToolIdentification | undefined;
  /** The limitation recorded when no banner identified the tool, whose identity is then assumed. */
  readonly assumedIdentity: string;
}
