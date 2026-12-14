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

const regionOperations = [
  "filesystem_list",
  "filesystem_read",
  "filesystem_deleted",
  "filesystem_info",
  "filesystem_extents",
  "filesystem_ranges",
  "filesystem_map",
  "filesystem_owners",
  "filesystem_carve",
  "filesystem_recover",
  "filesystem_versions",
  "filesystem_version_read",
  "filesystem_journal",
  "compressed_stream",
] as const;

export const RADARE2_ARTIFACT_OPERATIONS = [
  "file_headers",
  "code_signature",
  "plist",
  "android_manifest",
  "apk_manifest",
  "macho_uuid",
  "raw_strings",
  "file_regions",
  "resources",
  "resource_read",
  "slices",
  "evm_interface",
  ...regionOperations,
  "yara_rules",
  "yara_matches",
  "classes",
  "java_class",
  "csharp_method",
  "dex_info",
  "java_method",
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
  "java_method",
  "dex_method",
  "dex_class",
  "source_line",
  "csharp_method",
] as const;
export const RADARE2_ADDRESS_DESCRIPTION =
  "Hex address for source_line or method address from classes for csharp_method, java_method, dex_method or dex_class.";

const radare2InspectionArtifactInputSchema = z
  .object({
    path: localPathStringSchema,
    operation: z
      .enum(RADARE2_ARTIFACT_OPERATIONS)
      .exclude([
        "disassemble",
        "resource_read",
        ...addressOperations,
        ...regionOperations,
      ]),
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

const fileOffset = z
  .int()
  .nonnegative()
  .default(0)
  .describe(
    "Raw byte offset from file_regions. Defaults to the start of the input.",
  );
const extFormats = ["ext2", "ext3", "ext4"] as const;
const deletedFormats = [
  "fat",
  ...extFormats,
  "ntfs",
  "hfs",
  "hfsplus",
] as const;
// A directory plugin without deleted-entry support can silently return an empty list.
const canListDeleted = (input: { filesystem: string }) =>
  deletedFormats.some((format) => format === input.filesystem);
const deletedError = "Deleted entries require FAT, ext, NTFS, HFS or HFS+.";
const imageInput = radare2InspectionArtifactInputSchema.extend({
  file_offset: fileOffset,
  filesystem: z
    .enum(["ubifs", "tar", "zip", "iso9660", ...deletedFormats, "btrfs"])
    .describe(
      "Format at file_offset. Use fat for FAT12/16/32, hfsplus for HFS+/HFSX and iso9660 for ISO images and zip for ZIP or JAR archives.",
    ),
  detail: commandEvidenceDetailSchema,
});
const isImagePath = (value: string) =>
  value.startsWith("/") &&
  value.trimEnd() === value &&
  !value.split("/").some((part) => part === "." || part === "..");
const memberPath = localPathStringSchema.refine(
  isImagePath,
  "Use an absolute path inside the image without dot segments or trailing whitespace.",
);
const directory = memberPath
  .default("/")
  .describe("Absolute directory inside the image.");
const memberOffset = z
  .int()
  .nonnegative()
  .default(0)
  .describe("Byte offset within the member. Use next_offset to continue.");
// Catalog and fork IDs can exceed the exact JSON number range. All ones is the absent ID.
const isEntryId = (id: string) =>
  /^(?:0x[0-9a-fA-F]{1,16}|0|[1-9][0-9]{0,19})$/u.test(id) &&
  BigInt(id) < 0xffff_ffff_ffff_ffffn;
const entry = localPathStringSchema
  .refine(
    (value) => isImagePath(value) || isEntryId(value),
    "Use an absolute image path or the exact decimal or 0x entry ID as a string.",
  )
  .describe(
    "Absolute path in the image or exact entry ID as a decimal or 0x string. Use an ID for recovery.",
  );
const recoveryMode = z
  .enum(["chain", "contiguous"])
  .exactOptional()
  .describe(
    "Default chain follows retained mappings. Contiguous is an explicit heuristic for deleted FAT or ext entries.",
  );
const validMode = (input: {
  entry: string;
  filesystem: string;
  recovery_mode?: string;
}) =>
  input.recovery_mode === undefined ||
  (isEntryId(input.entry) &&
    (input.recovery_mode === "chain" ||
      ["fat", ...extFormats].includes(input.filesystem)));
const modeError =
  "Use recovery_mode only with an entry ID. Contiguous requires FAT or ext.";
const rangeFields = {
  from_offset: z
    .int()
    .nonnegative()
    .exactOptional()
    .describe(
      "First physical byte in the image to examine, including any prefix.",
    ),
  to_offset: z
    .int()
    .positive()
    .exactOptional()
    .describe("Exclusive physical end offset in the image."),
};
const validRange = (input: { from_offset?: number; to_offset?: number }) =>
  input.to_offset === undefined ||
  input.from_offset === undefined ||
  input.to_offset > input.from_offset;
const rangeError = "to_offset must exceed from_offset.";
const allocationStates = [
  "free",
  "allocated",
  "orphan",
  "bad",
  "unknown",
  "unwritten",
  "slack",
] as const;
const fileSystemInputs = [
  imageInput.extend({ operation: z.literal("filesystem_list"), directory }),
  imageInput.extend({
    operation: z.literal("filesystem_read"),
    member: memberPath
      .refine((path) => !path.endsWith("/"), "Select a file inside the image.")
      .describe("Absolute file path inside the image."),
    member_offset: memberOffset,
  }),
  imageInput
    .extend({
      operation: z.literal("filesystem_deleted"),
      directory,
      directory_id: z
        .string()
        .refine(isEntryId, "Use the directory ID as a decimal or 0x string.")
        .exactOptional()
        .describe(
          "Deleted directory or stream parent ID. On ext use 0 to scan free inodes.",
        ),
      depth: z
        .int()
        .min(1)
        .max(64)
        .exactOptional()
        .describe(
          "Recursively list deleted entries to this depth. Omit for a single directory.",
        ),
    })
    .refine(canListDeleted, deletedError)
    .refine(
      (input) =>
        input.directory_id === undefined ||
        (input.directory === "/" && input.depth === undefined),
      "Use directory_id by itself or select a directory and optional depth.",
    ),
  imageInput.extend({
    operation: z.enum(["filesystem_info", "filesystem_versions"]),
    entry,
  }),
  imageInput
    .extend({
      operation: z.literal("filesystem_extents"),
      entry,
      recovery_mode: recoveryMode,
    })
    .refine(validMode, modeError),
  imageInput
    .extend({
      operation: z.literal("filesystem_recover"),
      entry,
      recovery_mode: recoveryMode,
      member_offset: memberOffset,
    })
    .refine(
      (input) => isEntryId(input.entry),
      "Recovery requires the entry ID from filesystem_deleted.",
    )
    .refine(validMode, modeError),
  imageInput.extend({
    operation: z.literal("filesystem_version_read"),
    entry,
    member_offset: memberOffset,
    version_index: z
      .int()
      .nonnegative()
      .describe(
        "Zero-based row in filesystem_versions for this entry and image.",
      ),
  }),
  imageInput.extend({
    operation: z.literal("filesystem_ranges"),
    range_state: z
      .enum([...allocationStates, "all"])
      .describe(
        "Allocation state. Select slack or unwritten separately from all.",
      ),
  }),
  imageInput
    .extend({
      operation: z.literal("filesystem_carve"),
      area: z
        .enum([...allocationStates, "deleted"])
        .describe("Search allocation ranges or recoverable deleted extents."),
      pattern_hex: z
        .string()
        .regex(/^(?:[0-9a-fA-F]{2})+$/u)
        .exactOptional()
        .describe("Exact bytes in hex. Omit for file magic signatures."),
      ...rangeFields,
    })
    .refine(
      (input) => input.area !== "deleted" || canListDeleted(input),
      deletedError,
    )
    .refine(validRange, rangeError),
  imageInput
    .extend({
      operation: z.literal("filesystem_map"),
      cells: z
        .int()
        .min(1)
        .max(65536)
        .default(64)
        .describe("Maximum number of allocation and file ownership cells."),
      ...rangeFields,
    })
    .refine(validRange, rangeError),
  imageInput.extend({
    operation: z.literal("filesystem_owners"),
    disk_offset: z
      .int()
      .nonnegative()
      .describe("Physical byte offset for live paths and deleted claims."),
  }),
  imageInput
    .extend({
      operation: z.literal("filesystem_journal"),
      journal_view: z
        .enum(["blocks", "inodes", "names"])
        .default("blocks")
        .describe(
          "ext journal records. Select a sequence for names or to filter inodes.",
        ),
      sequence: z
        .int()
        .nonnegative()
        .max(0xffffffff)
        .exactOptional()
        .describe("Journal sequence number from the blocks view."),
    })
    .refine(
      (input) =>
        extFormats.some((format) => format === input.filesystem) &&
        (input.journal_view === "inodes" ||
          (input.journal_view === "blocks"
            ? input.sequence === undefined
            : input.sequence !== undefined)),
      "Use ext2, ext3 or ext4. Supply sequence for names or optionally for inodes. Omit for blocks.",
    ),
] as const;

const streamInput = radare2InspectionArtifactInputSchema.extend({
  operation: z.literal("compressed_stream"),
  file_offset: fileOffset,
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
  radare2InspectionArtifactInputSchema.extend({
    operation: z.literal("resource_read"),
    resource_index: z
      .int()
      .min(0)
      .max(0xffffffff)
      .describe(
        "Resource index from resources. Distinct from the resource ID or name.",
      ),
    member_offset: memberOffset,
    detail: commandEvidenceDetailSchema,
  }),
  ...fileSystemInputs,
  streamInput.extend({ detail: commandEvidenceDetailSchema }),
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

export type Radare2InspectionSelection = z.output<
  typeof radare2InspectionInputSchema
>;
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
