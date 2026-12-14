import { radare2PluginGuidance } from "./radare2PluginGuidance.js";
import { commandObservationSchema } from "../domain/commandObservation.js";
import { radare2InspectionSummaryViewResultSchema } from "../domain/analysisView/summarySchemas/radare2InspectionSummarySchema.js";

import {
  radare2InspectionInputSchema,
  radare2InputSchema,
  radiff2InputSchema,
} from "../domain/reverseEngineering.js";
import type { ToolContract } from "./toolContractTypes.js";
import { evidenceResultOf } from "./toolOutputSchemaPrimitives.js";
import { analysisDetailOutputSchemaOf } from "./analysisDetail.js";
import { toolContractMetadata, toolEffects } from "./toolEffects.js";

/** Typed file inspection, radare2 commands and radiff2 comparisons. */
export const REVERSE_ENGINEERING_TOOL_CONTRACTS = [
  {
    name: "inspect_with_radare2",
    cli: true,
    ...toolContractMetadata(
      "inspect_with_radare2",
      toolEffects({
        mutatesSession: true,
        launchesProcess: true,
      }),
    ),
    kind: "native-provider",
    description:
      "Inspect one file with radare2 and return its command output and evidence. Use file_regions for candidate archive, compressed stream and filesystem headers at raw file offsets. Hits can overlap. Pass a hit offset as file_offset (default 0). Supply filesystem for image operations. Use filesystem_list with absolute directory (default /), filesystem_read with absolute member, or filesystem_deleted with optional depth or directory_id. Omit dot segments and trailing whitespace. Pass entry as an absolute path or exact ID string for filesystem_info, filesystem_extents or filesystem_versions. Use an ID for filesystem_recover (checked prefix, optional heuristic recovery_mode contiguous on FAT or ext). For filesystem_version_read select version_index. Continue with next_offset as member_offset. Use filesystem_ranges with range_state, filesystem_map for allocation, filesystem_owners at disk_offset, or filesystem_carve with area (e.g. slack, free, orphan, deleted) and optional pattern_hex. Map and carve take physical from_offset and exclusive to_offset. Use filesystem_journal for ext blocks, inodes or names by sequence. Use compressed_stream for one LZ4 frame or LZMA-Alone stream, its consumed length and decoded preview. Use code_signature for Mach-O or PE signing metadata, macho_uuid for the selected slice, plist for XML or binary property lists, apk_manifest for an APK, android_manifest for loose Android binary XML, strings for data sections and raw_strings for the full file. Use symbols and libraries for names and dependencies. Use file_headers for identification, header_fields for format details, segments for load ranges, maps for mapped regions, section_headers for sections including saved core note ranges, classes for DEX, Java and .NET methods, or imports and exports for WebAssembly. With r2yara, use yara_rules to list loaded rules or yara_matches to list them and show matches on the raw file. For .NET use csharp_method with pdq and a method address in hex. Compare it with the MSIL from disassemble. With r2garlic, use dex_info, dex_method or dex_class at a method address in hex, or dex_classes for the whole DEX. Disassemble selects a function by hex address or flag. Disassemble_all decodes the flat file including data. Use dwarf for imported signatures, parameters, variables and locations, dwarf_units for compilation unit paths, dwarf_files and dwarf_lines for source mappings, and source_line for one hex address. Local source text can differ from the build. Signatures, structures, enums, unions, typedefs and basic types come from the merged type database. Architectures needs no file. An empty inventory does not establish absence. Check stderr and output_truncated. Use detail summary to retain the complete observation.",
    inputSchema: radare2InspectionInputSchema,
    outputSchema: analysisDetailOutputSchemaOf(
      commandObservationSchema,
      radare2InspectionSummaryViewResultSchema,
    ),
    examples: [
      {
        title: "Disassemble the entry function",
        input: { path: "/tmp/program", operation: "disassemble" },
      },
      {
        title: "List radare2 architecture plugins",
        input: { operation: "architectures" },
      },
    ],
  },
  {
    name: "execute_radare2_command",
    cli: true,
    ...toolContractMetadata(
      "execute_radare2_command",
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
      "Execute one caller-selected Radare2 command against a local artifact using the Radare2 CLI profile that suppresses user rcfiles while retaining plugins. Preserves decoded stdout and stderr inline with SHA-256 Evidence, up to a shared combined limit of 16 MiB by default; max_output_bytes selects another bound for the next call. Invalid UTF-8 bytes are represented by replacement characters and flagged in Evidence limitations. output_truncated reports output beyond that limit and completion_status is unknown if buffer enforcement terminated the process. Radare2 commands and retained plugins can execute foreign code, mutate files, access the network, and read files outside the selected artifact; identities and contents of those external inputs are not bound to Evidence. Command effects depend on the Radare2 command and loaded plugins; JSON is command-specific and raw output remains authoritative. In a shared MCP server, this admitted command closes any active binary-analysis session; after its effects have settled, call open_binary before further analysis. Optional command_timeout_ms is the per-phase wall clock in milliseconds (default 120000); omitted means 120000 and the value applies on the next call. It does not raise max_output_bytes. " +
      radare2PluginGuidance,
    inputSchema: radare2InputSchema,
    outputSchema: evidenceResultOf(commandObservationSchema),
    examples: [
      {
        title: "Inspect binary information as JSON",
        input: { path: "/tmp/program", command: "ij" },
      },
    ],
  },
  {
    name: "compare_with_radiff2",
    cli: true,
    ...toolContractMetadata(
      "compare_with_radiff2",
      toolEffects({
        mutatesSession: true,
        launchesProcess: true,
        idempotent: false,
      }),
    ),
    kind: "native-provider",
    description:
      "Compare two local artifacts with the caller-supplied radiff2 tool. `operation: functions` maps to `-Cj -A` and returns radiff2's function-level diff as JSON in stdout; `operation: bytes` maps to `-A` and returns the byte-level diff text. The comparison is read-only and offers no arbitrary-command surface. Evidence digests cover `path_a` only; `path_b` is preserved as the caller-selected path and its identity is not digest-bound. Preserves decoded stdout and stderr inline, up to a shared combined limit of 16 MiB by default; max_output_bytes selects another bound for the next call. output_truncated reports output beyond that limit and completion_status is unknown if buffer enforcement terminated the process. JSON is radiff2-version-specific and raw output remains authoritative. The comparison neither reads nor alters the active analysis session, so an open target stays usable after it returns. Optional command_timeout_ms is the per-phase wall clock in milliseconds (default 120000); omitted means 120000 and the value applies on the next call. It does not raise max_output_bytes.",
    inputSchema: radiff2InputSchema,
    outputSchema: evidenceResultOf(commandObservationSchema),
    examples: [
      {
        title: "Compare function-level differences",
        input: {
          path_a: "/tmp/program-a",
          path_b: "/tmp/program-b",
          operation: "functions",
        },
      },
    ],
  },
] as const satisfies readonly ToolContract[];
