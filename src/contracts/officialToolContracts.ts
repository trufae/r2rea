import { requireOutputSchema } from "./toolOutputSchemaPrimitives.js";
import { analysisDetailSchema } from "./analysisDetail.js";
import { z } from "zod";
import { jsonRecordSchema } from "../domain/jsonRecord.js";
import { nativeFunctionAnnotationsInputSchema } from "../domain/native/nativeFunctionAnnotations.js";

import { officialOutputSchemas } from "./toolOutputSchemaGroups.js";
import {
  address,
  document,
  examplesFor,
  optionalAddress,
  procedure,
} from "./toolContractHelpers.js";
import type { ToolContract } from "./toolContractTypes.js";
import type { EffectAudit } from "./toolEffects.js";
import {
  toolContractMetadata,
  evidenceEffects,
  providerNetworkEvidenceEffects,
  providerUiNetworkEvidenceEffects,
  toolEffects,
} from "./toolEffects.js";
import {
  nativeDataTypeDefinitionsInputSchema,
  nativeDataTypeInputSchema,
  NATIVE_DATA_TYPE_SELECTOR_RULE,
} from "../domain/native/nativeDataType.js";
import { nativeInstructionInputSchema } from "../domain/native/nativeInstruction.js";
import { functionInstructionInputSchema } from "./functionInstructionContract.js";
import { HOPPER_MEMORY_TOOL_DEFINITIONS } from "./hopperMemoryContracts.js";
import { nativeSearchInput } from "../domain/native/nativeSearch.js";
import {
  MAX_INSTRUCTION_SEARCH_MATCHES,
  instructionQueryFields,
  validateInstructionSearch,
} from "../domain/native/nativeInstructionSearch.js";
import { decompileAnalysisSchema } from "../domain/analysisView/procedurePseudocodeSchemas.js";

export const decompileAnalysisSelection = decompileAnalysisSchema
  .optional()
  .describe(
    "Select standalone analysis. independent_fresh requires independent_decompile. call_destination requires call_destination_decompile and an exact address.",
  );

/** The contracts below that the CLI exposes as commands. */
const OFFICIAL_CLI_CONTRACTS: ReadonlySet<string> = new Set([
  "annotate_native_function",
  "define_native_data_types",
  "inspect_native_load_image",
  "inspect_native_data_type",
  "inspect_native_instruction",
  "resolve_native_call_targets",
  "list_procedures",
  "procedure_references",
  "xrefs",
  "search_bytes",
  "search_instructions",
  "read_bytes",
  "address_to_file_offset",
]);

const official = <
  Name extends keyof typeof officialOutputSchemas,
  Schema extends z.ZodObject,
>(
  name: Name,
  audit: EffectAudit,
  description: string,
  inputSchema: Schema,
  retainedSummary?: ToolContract["retainedSummary"],
) => {
  const strictInputSchema = inputSchema.strict();
  return {
    name,
    ...toolContractMetadata(name, audit),
    description,
    kind: "official-proxy",
    ...(OFFICIAL_CLI_CONTRACTS.has(name) ? { cli: true as const } : {}),
    availability: "active-target",
    ...(retainedSummary === undefined ? {} : { retainedSummary }),
    inputSchema: strictInputSchema,
    outputSchema: requireOutputSchema(officialOutputSchemas, name),
    examples: examplesFor(name, strictInputSchema),
  } satisfies ToolContract<Name, typeof strictInputSchema>;
};

/** Bridge operations exposed without additional application composition. */
export const OFFICIAL_TOOL_CONTRACTS = [
  official(
    "annotate_native_function",
    toolEffects({
      mutatesTarget: true,
      mutatesSession: true,
      launchesProcess: true,
      writesFilesystem: true,
      mayDiscardData: true,
    }),
    "Edit function annotations and return refreshed analysis where supported.",
    nativeFunctionAnnotationsInputSchema,
  ),
  official(
    "define_native_data_types",
    // Additive: an existing type is never replaced, so no data is discarded.
    toolEffects({
      mutatesTarget: true,
      mutatesSession: true,
      launchesProcess: true,
      writesFilesystem: true,
    }),
    "Add caller-authored C struct, union, enum and typedef definitions to the analysis database, e.g. declarations `struct session { int id; struct session *next; };`, so annotate_native_function signatures can use them. All are stored or none; a name the database already holds is refused, never replaced. Returns each type's id for inspect_native_data_type, which reports source caller-defined. Changes analysis metadata, never executable bytes; persistence follows annotate_native_function. Windows P0 and providers without this capability are unsupported.",
    nativeDataTypeDefinitionsInputSchema,
  ),
  official(
    "inspect_native_load_image",
    evidenceEffects,
    "Inspect provider source digests, loaded mappings, relocations, entries and register context without executing or changing the target. Independent snapshot checks support DOS MZ, selected COM, raw binaries and GameCube DOL; other formats retain observations with unsupported verification. Relocation symbols do not prove runtime binding. detail summary retains complete Evidence for inspect_analysis_view kind native-load-image, collection source_files/mappings/relocations/entry_points/entry_context/checks/sections. Null collections are unrecorded/inapplicable; payload bytes require explicit fields. Overlay and uninitialized coverage remain explicit.",
    z.strictObject({ detail: analysisDetailSchema }),
    { evidenceParameters: "omit-detail" },
  ),
  official(
    "inspect_native_data_type",
    evidenceEffects,
    `Inspect one recovered or caller-defined type by exact database category path or defined typed data address. ${NATIVE_DATA_TYPE_SELECTOR_RULE} Returns observed size, alignment, packing, fields, bitfields, enum values, and child type identities; source-level authority and flexible-tail semantics remain unknown unless substantiated.`,
    nativeDataTypeInputSchema,
  ),
  official(
    "inspect_native_instruction",
    evidenceEffects,
    "Decode one instruction at the requested virtual address. Reports raw bytes, mnemonic, instruction length, static flow and direct destinations where available. No instruction boundary or runtime execution is assumed.",
    nativeInstructionInputSchema,
  ),
  official(
    "resolve_native_call_targets",
    evidenceEffects,
    "Resolve one explicit static call site using typed provider call references. Preserves ambiguous targets as candidates and unresolved computed calls as unknown; does not execute code or traverse a call graph.",
    nativeInstructionInputSchema,
  ),
  official(
    "search_instructions",
    evidenceEffects,
    "Search analyzed instructions by mnemonic, operand or immediate value where supported.",
    z
      .strictObject({
        ...instructionQueryFields,
        procedure: procedure
          .optional()
          .describe(
            "Search only this procedure's body, by name or address; excludes start and end.",
          ),
        start: address.optional().describe("Inclusive start address."),
        end: address.optional().describe("Inclusive end address."),
        limit: z
          .int()
          .min(1)
          .max(MAX_INSTRUCTION_SEARCH_MATCHES)
          .default(100)
          .describe("Maximum matches on this page."),
        cursor: z
          .string()
          .min(1)
          .optional()
          .describe("next_cursor from the same query and scope."),
        document,
      })
      .superRefine(validateInstructionSearch),
  ),
  official(
    "address_name",
    evidenceEffects,
    "Resolve the primary analyzed name at a code or data address. Headless providers require an explicit address; GUI providers may default to their current cursor. Null means the provider has no primary name at that address.",
    z.object({ document, address: optionalAddress }),
  ),
  official(
    "comment",
    evidenceEffects,
    "Read the regular analysis comment at an explicit address, or the current cursor where supported. Returns null when absent; use set_comment to write one.",
    z.object({ document, address: optionalAddress }),
  ),
  official(
    "current_address",
    evidenceEffects,
    "Return Hopper's current cursor address for the selected document. Use only for interactive navigation state; prefer explicit addresses in reproducible investigations.",
    z.object({ document }),
  ),
  official(
    "current_procedure",
    evidenceEffects,
    "Return the analyzed procedure containing Hopper's current cursor. This uses GUI cursor state and is not a procedure-name lookup.",
    z.object({ document }),
  ),
  official(
    "current_document",
    evidenceEffects,
    "Return the document currently selected by REA's Hopper bridge.",
    z.object({}),
  ),
  official(
    "goto_address",
    toolEffects({ mutatesSession: true, changesUiState: true }),
    "Move Hopper's GUI cursor to a mapped address and return the observed cursor address. Interior coordinates snap to the containing analyzed object's start. Unmapped destinations fail without moving the cursor. This changes navigation state but not analysis data; use explicit-address tools for headless workflows.",
    z.object({ address, document }),
  ),
  official(
    "inline_comment",
    evidenceEffects,
    "Read the inline instruction comment at an explicit address, or the current cursor where supported. Returns null when absent; use set_inline_comment to write one.",
    z.object({ document, address: optionalAddress }),
  ),
  official(
    "list_bookmarks",
    evidenceEffects,
    "List every bookmark in the selected Hopper document as address and name pairs; unnamed bookmarks retain a null name. Use bookmarks as analyst-authored navigation aids; this does not discover code references.",
    z.object({ document }),
  ),
  official(
    "list_documents",
    providerNetworkEvidenceEffects,
    "List document identities in the active analysis session.",
    z.object({}),
  ),
  official(
    "list_names",
    evidenceEffects,
    "List loader symbols as address and name pairs.",
    z.object({
      document,
      address: optionalAddress,
      detail: analysisDetailSchema,
    }),
    { evidenceParameters: "omit-detail" },
  ),
  official(
    "list_procedures",
    providerNetworkEvidenceEffects,
    "List analyzed procedures as address and name pairs. The analysis can miss functions.",
    z.object({ document, detail: analysisDetailSchema }),
    { evidenceParameters: "omit-detail" },
  ),
  official(
    "list_segments",
    evidenceEffects,
    "List segments with exclusive end addresses and available permission information.",
    z.object({ document }),
  ),
  official(
    "list_strings",
    providerNetworkEvidenceEffects,
    "List every provider-reported string object or candidate, or filter to one address, as address/value pairs with encoding, terminator status, and byte length when available. Hopper reads complete typed objects and retains its original display text as provider_value; long literals may span adjacent unterminated objects. Select detail summary for counts and retained native-inventory pages; omitted detail is complete within the agent result budget, else the retained summary.",
    z.object({
      document,
      address: optionalAddress,
      detail: analysisDetailSchema,
    }),
    { evidenceParameters: "omit-detail" },
  ),
  official(
    "next_address",
    evidenceEffects,
    "Return the next analyzed object address after an explicit address or current cursor. This is a navigation primitive, not instruction-flow or CFG analysis.",
    z.object({ document, address: optionalAddress }),
  ),
  official(
    "prev_address",
    evidenceEffects,
    "Return the previous analyzed object start before an explicit address or current cursor. This is a navigation primitive and may fail at document boundaries; data objects and instructions remain distinct from control flow.",
    z.object({ document, address: optionalAddress }),
  ),
  official(
    "procedure_address",
    providerNetworkEvidenceEffects,
    "Resolve an unambiguous procedure symbol name or provider-normalized address to its canonical entry address. External address spaces remain explicit. Select detail summary for selected facts and a context digest; native-observation and native-context views retain complete source access.",
    z.object({ procedure, document, detail: analysisDetailSchema }),
    { evidenceParameters: "omit-detail" },
  ),
  official(
    "procedure_assembly",
    providerUiNetworkEvidenceEffects,
    "Read assembly for a procedure selected by symbol or entry address.",
    z.object({ procedure, document }),
  ),
  official(
    "procedure_callees",
    providerNetworkEvidenceEffects,
    "List direct callees for the selected procedure. Indirect calls may be missing.",
    z.object({ procedure, document, detail: analysisDetailSchema }),
    { evidenceParameters: "omit-detail" },
  ),
  official(
    "procedure_callers",
    providerNetworkEvidenceEffects,
    "List direct callers of the selected procedure. Indirect calls may be missing.",
    z.object({ procedure, document, detail: analysisDetailSchema }),
    { evidenceParameters: "omit-detail" },
  ),
  official(
    "procedure_info",
    evidenceEffects,
    "Read available metadata for a procedure selected by name or address.",
    z.object({ procedure, document }),
  ),
  official(
    "read_function_instructions",
    providerUiNetworkEvidenceEffects,
    "Read instructions in a function as reported by the active decoder.",
    functionInstructionInputSchema,
  ),
  ...HOPPER_MEMORY_TOOL_DEFINITIONS.map(
    ({ name, effects, description, inputSchema }) =>
      official(name, effects, description, inputSchema),
  ),
  official(
    "procedure_references",
    evidenceEffects,
    "Read incoming or outgoing reference edges for a procedure. Static analysis may miss indirect references.",
    z.object({
      procedure,
      direction: z.enum(["incoming", "outgoing"]).default("outgoing"),
      document,
      detail: analysisDetailSchema,
    }),
    { evidenceParameters: "omit-detail" },
  ),
  official(
    "procedure_pseudo_code",
    providerUiNetworkEvidenceEffects,
    "Decompile a procedure by symbol or address. The pseudocode is an interpretation of compiled instructions.",
    z.object({
      procedure,
      document,
      analysis: decompileAnalysisSelection,
      detail: analysisDetailSchema,
    }),
    { evidenceParameters: "omit-detail" },
  ),
  official(
    "resolve_containing_procedure",
    providerNetworkEvidenceEffects,
    "Resolve an arbitrary address, including an interior instruction or exact external entry, to its provider-analyzed containing procedure. A negative result distinguishes outside segments from not in a procedure and is never guessed from nearby symbols. Select detail summary for selected facts and a context digest; native-observation and native-context views retain complete source access.",
    z.object({ address, document, detail: analysisDetailSchema }),
    { evidenceParameters: "omit-detail" },
  ),
  official(
    "search_procedures",
    providerNetworkEvidenceEffects,
    "Search analyzed procedure names by literal text or regular expression.",
    z.object({ ...nativeSearchInput, detail: analysisDetailSchema }),
    { evidenceParameters: "omit-detail" },
  ),
  official(
    "search_strings",
    providerNetworkEvidenceEffects,
    "Search strings reported by the binary loader by literal text or regular expression.",
    z.object({ ...nativeSearchInput, detail: analysisDetailSchema }),
    { evidenceParameters: "omit-detail" },
  ),
  official(
    "set_address_name",
    toolEffects({
      mutatesTarget: true,
      mutatesSession: true,
      mayDiscardData: true,
    }),
    "Assign an analyst name to one mapped hexadecimal address and report whether the native edit succeeded and exact readback matched. Hopper rejects symbol names exceeding 1024 UTF-16 code units before mutation, and rejects names owned by another address; use set_addresses_names to explicitly move or swap labels among selected addresses. This mutates analysis metadata.",
    z.object({ address, name: z.string(), document }),
  ),
  official(
    "set_addresses_names",
    toolEffects({
      mutatesTarget: true,
      mutatesSession: true,
      mayDiscardData: true,
    }),
    "Assign names to multiple addresses where supported.",
    z.object({ names: jsonRecordSchema(z.string()), document }),
  ),
  official(
    "set_bookmark",
    toolEffects({
      mutatesTarget: true,
      mutatesSession: true,
      mayDiscardData: true,
    }),
    "Create or update a bookmark at a mapped hexadecimal address and report readback success. Omit name to preserve an existing name or create an unnamed bookmark; an empty string clears the bookmark name. This mutates navigation metadata; bookmarks are analyst-authored navigation aids, not binary evidence.",
    z.object({ address, name: z.string().optional(), document }),
  ),
  official(
    "set_comment",
    toolEffects({
      mutatesTarget: true,
      mutatesSession: true,
      mayDiscardData: true,
    }),
    "Write a regular analysis comment at a hexadecimal address and return whether readback matched. An empty comment clears it. This mutates the Hopper document; use comments to record evidence IDs or reasoning.",
    z.object({ address, comment: z.string(), document }),
  ),
  official(
    "set_inline_comment",
    toolEffects({
      mutatesTarget: true,
      mutatesSession: true,
      mayDiscardData: true,
    }),
    "Write an inline instruction comment at a hexadecimal address and return whether readback matched. An empty comment clears it; Hopper may flatten newlines, producing false on exact readback. This mutates analysis metadata.",
    z.object({ address, comment: z.string(), document }),
  ),
  official(
    "unset_bookmark",
    toolEffects({
      mutatesTarget: true,
      mutatesSession: true,
      mayDiscardData: true,
    }),
    "Remove the bookmark at a mapped hexadecimal address and return whether it is absent. Hopper also permits removing an existing legacy bookmark outside mapped memory. This mutates navigation metadata and does not alter binary bytes.",
    z.object({ address, document }),
  ),
  official(
    "xrefs",
    providerNetworkEvidenceEffects,
    "Return analyzed references to a code or data address. Hopper may default to its current cursor. A name the provider does not accept as an address resolves as in find_xrefs_to_name. Use to connect strings, globals, selectors, and functions; bare addresses are untyped and indirect references may be incomplete. Omitted detail returns every address within the agent result budget and otherwise the retained summary; page it with inspect_analysis_view and native-observation, and use native-context for source caveats. Use inspect_native_instruction at the target address for typed incoming references where supported.",
    z.object({
      document,
      address: optionalAddress,
      detail: analysisDetailSchema,
    }),
    { evidenceParameters: "omit-detail" },
  ),
] as const satisfies readonly ToolContract[];

/** Closed provider operation names exposed by direct analysis adapters. */
export type OfficialToolName = (typeof OFFICIAL_TOOL_CONTRACTS)[number]["name"];
