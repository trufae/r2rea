import type { Radare2InspectionSelection } from "../domain/reverseEngineering.js";
import { radare2Command } from "./Radare2Command.js";

// These tables can include system libraries and radare2's built-in types.
const typeTables = {
  types: "tj",
  structures: "tsj",
  signatures: "tfj",
  enums: "tej",
  unions: "tuj",
  typedefs: "ttj",
} as const;

/** Keep imported debug records separate from the merged type database. */
const inventory = {
  file_headers: "iIj",
  // Scan file offsets even for formats with sparse virtual mappings.
  file_regions: { command: "/mj", base_address: "0x0" },
  yara_rules: { command: "yrv;yrl", base_address: "0x0" },
  yara_matches: {
    command: "yrv;?e Loaded rules;yrl;?e Matching rules;yrsq",
    base_address: "0x0",
  },
  section_headers: "iSj",
  header_fields: "iHj",
  segments: "iSSj",
  maps: "omj",
  classes: "icj",
  dex_info: "pd:Gi",
  dex_classes: "pd:Ga",
  imports: "iij",
  exports: "iEj",
  symbols: "isj",
  libraries: "ilj",
  relocations: "irj",
  entry_points: "iej",
  strings: "izj",
  dwarf: "k anal/dwarf/*",
  dwarf_lines: "idj",
  dwarf_units: "CLuj",
  dwarf_files: "idxj",
  ...typeTables,
  disassemble_all: "pDj $s @ 0 @e:io.va=false",
} as const;

const addressViews = {
  source_line: "CLj.",
  csharp_method: "aaa;pdqe.lang=csharp;pdq",
  dex_method: "pd:G",
  dex_class: "pd:Gc",
} as const;

export const radare2InspectionCommand = (
  input: Radare2InspectionSelection,
): readonly string[] => {
  if (input.operation === "architectures")
    return ["-N", "-q", "-e", "scr.color=0", "-c", "Laj", "-"];
  if ("file_offset" in input) {
    const offset = "0x" + input.file_offset.toString(16);
    let command: string;
    if (input.operation === "compressed_stream") {
      command = "prgj @ " + offset;
    } else {
      // Encode the whole virtual path. Member names can contain r2 syntax.
      const member =
        input.operation === "filesystem_list" ? input.directory : input.member;
      const path =
        "base64:" + Buffer.from("/image" + member).toString("base64");
      const view =
        input.operation === "filesystem_list"
          ? "mdj " + path
          : "mcj " + path + " " + String(input.member_offset);
      command = "m /image " + input.filesystem + " " + offset + ";" + view;
    }
    return radare2Command({ path: input.path, command, base_address: "0x0" });
  }
  if ("address" in input) {
    const view = addressViews[input.operation];
    return radare2Command({
      path: input.path,
      command: view + " @ " + input.address,
    });
  }
  const view =
    input.operation === "disassemble"
      ? "aaa;pdfj" + (input.symbol === undefined ? "" : " @ " + input.symbol)
      : inventory[input.operation];
  return radare2Command({
    path: input.path,
    ...(typeof view === "string" ? { command: view } : view),
  });
};

export const radare2InspectionLimitations = (
  input: Radare2InspectionSelection,
): readonly string[] => [
  "Output depends on the selected radare2 version and its loaded plugins. Check stderr and completion before interpreting missing results.",
  ...(input.operation === "file_regions"
    ? [
        "Each /mj hit is a candidate at a raw file offset. Matches can overlap, include archive members or be false positives. A header may declare a size, but the next hit does not establish an end offset. No content is extracted.",
        "Use a candidate offset as file_offset for filesystem_list or compressed_stream. Coverage depends on radare2's magic database. Older builds can miss headers beyond the display block. Check stderr, completion and output_truncated before interpreting an empty or partial list.",
      ]
    : []),
  ...("filesystem" in input
    ? [
        "The selected filesystem is mounted inside this radare2 process only. If the lookup fails, check file_offset, filesystem, the path inside the image and the plugins in mLj. Older builds can report zero sizes for nonempty tar and ISO files.",
      ]
    : []),
  ...(input.operation === "filesystem_read"
    ? [
        "Use a build with mcj (check mc?). It returns one block as hex. The offset and next_offset are relative to the member. Pass next_offset as member_offset with the same image, file_offset and member to continue. Check the image digest between calls.",
      ]
    : []),
  ...(input.operation === "compressed_stream"
    ? [
        "prgj needs radare2 built with liblz4 for LZ4 frames or liblzma for LZMA-Alone. Check prg? if the output is help text. Only the first stream is decoded. consumed counts input bytes, size counts decoded bytes and preview_hex holds at most one block. A failed decode establishes no length.",
      ]
    : []),
  ...(input.operation.startsWith("yara_")
    ? [
        "Requires r2yara. Check r2rea doctor --provider radare2 and yrv. Rule files are local plugin inputs outside the target digest. An empty rule list provides no coverage.",
      ]
    : []),
  ...(input.operation === "yara_matches"
    ? [
        "Only names under Matching rules are hits. The plugin can scan the raw file in chunks. Rules spanning chunks or depending on whole-file offsets or sizes can give incomplete or repeated results.",
      ]
    : []),
  ...(input.operation === "maps" ||
  input.operation === "segments" ||
  input.operation === "section_headers"
    ? [
        "Addresses and permissions describe the selected file and radare2 loader. Core dumps can omit memory. Recorded names and thread IDs are historical.",
      ]
    : []),
  ...(input.operation === "csharp_method"
    ? [
        "Requires a CIL method and the pdq plugin with C# support. If radare2 rejects pdq, check the plugin with r2rea doctor --provider radare2. Reconstructed C# is an interpretation. Compare it with the MSIL from disassemble at the same address.",
      ]
    : []),
  ...(input.operation.startsWith("dex_")
    ? [
        "Requires a DEX file and the loaded r2garlic plugin. Reconstructed Java is an interpretation of the bytecode.",
      ]
    : []),
  ...(input.operation === "source_line"
    ? [
        "Check each returned address. Older radare2 releases may return unrelated rows or repeat the path as text. Source text comes from the current local file when available.",
      ]
    : []),
  ...(input.operation === "disassemble_all"
    ? ["Flat file decoding includes data. Addresses are file offsets."]
    : []),
  ...(input.operation === "dwarf" ||
  input.operation.startsWith("dwarf_") ||
  input.operation === "source_line" ||
  Object.hasOwn(typeTables, input.operation)
    ? [
        "Debug information may be partial. External debug and source files are outside the input digest.",
      ]
    : []),
  ...(Object.hasOwn(typeTables, input.operation)
    ? [
        "The type database can include built-ins and inferred details. Use dwarf for records attributed to imported debug information.",
      ]
    : []),
];
