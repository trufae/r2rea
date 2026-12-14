import type { Radare2InspectionSelection } from "../domain/reverseEngineering.js";
import { radare2Command } from "./Radare2Command.js";
import {
  radare2FilesystemCommand,
  radare2FilesystemLimitations,
} from "./Radare2Filesystem.js";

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
  code_signature: "iCj",
  macho_uuid: "ik info/uuid.0",
  raw_strings: "izzj",
  plist: { command: "pFBj $s", base_address: "0x0" },
  android_manifest: { command: "pFAj $s", base_address: "0x0" },
  resources: "iuj",
  slices: "iaj",
  evm_interface: {
    command: "aeEj",
    base_address: "0x0",
    asm_arch: "evm",
    asm_bits: 32,
  },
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
  java_class: "java prototypes j",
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
  java_method: "aa;pdqe.lang=java;pdq",
  dex_method: "pd:G",
  dex_class: "pd:Gc",
} as const;

export const radare2InspectionCommand = (
  input: Radare2InspectionSelection,
): readonly string[] => {
  if (input.operation === "architectures")
    return ["-N", "-q", "-e", "scr.color=0", "-c", "Laj", "-"];
  if (input.operation === "apk_manifest")
    return radare2Command(
      { path: input.path, ...inventory.android_manifest },
      "AndroidManifest.xml",
    );
  if (input.operation === "resource_read")
    return radare2Command({
      path: input.path,
      command: `b 4096;iurj ${input.resource_index} ${input.member_offset}`,
    });
  if ("file_offset" in input) {
    const command =
      input.operation === "compressed_stream"
        ? "prgj @ 0x" + input.file_offset.toString(16)
        : radare2FilesystemCommand(input);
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
  ...(input.operation === "code_signature"
    ? [
        "Mach-O signing metadata and entitlements describe the selected slice. For PE use file_headers for the signed flag and code_signature for embedded Authenticode. These observations do not verify integrity or certificate trust. An empty object can mean an older loader or missing entitlements.",
      ]
    : []),
  ...(input.operation === "macho_uuid"
    ? [
        "The first LC_UUID belongs to the loaded Mach-O slice. For a universal binary use slices and extract the intended slice before comparing UUIDs.",
      ]
    : []),
  ...(input.operation === "plist"
    ? [
        "Use binary or UTF-8 XML property lists. XML requires a recent radare2 build. JSON loses distinctions between plist data and arrays, dates and strings, and UIDs and integers. Check pFB? and stderr.",
      ]
    : []),
  ...(input.operation === "apk_manifest" ||
  input.operation === "android_manifest"
    ? [
        "pFAj reads Android binary XML. Resource references may remain numeric. Use decode_android_resources for resource tables and resolved strings.",
        ...(input.operation === "apk_manifest"
          ? [
              "The input digest covers the APK. The radare2 ZIP plugin selects AndroidManifest.xml by name. For duplicate names extract a specific occurrence first and use android_manifest.",
            ]
          : []),
      ]
    : []),
  ...(input.operation === "raw_strings"
    ? [
        "izzj scans raw bytes. Strings may be incidental. Output depends on radare2 string filters and the output budget.",
      ]
    : []),
  ...(input.operation === "resources" || input.operation === "resource_read"
    ? [
        "Resource coverage depends on the loaded binary plugin. Use the index from resources with resource_read on the same input. iurj follows bin.resraw and reports offsets in the returned resource, which can differ from on-disk bytes. Pass next_offset as member_offset for the next page. For file export use rabin2 -xu -o with a fresh destination.",
      ]
    : []),
  ...(input.operation === "slices"
    ? [
        "iaj reports the loader's architecture records. Offsets and sizes refer to slices within the input. Use rabin2 -Aj for an independent command-line view.",
      ]
    : []),
  ...(input.operation === "evm_interface"
    ? [
        "Use deployed EVM runtime bytes. aeEj infers selector entry offsets, calldata types and state mutability from reachable paths. Check aeE? in radare2 for support. A partial result, an empty function list or an omitted argument cannot establish absence.",
        "These are ABI candidates. A word can have several Solidity types, address can also be uint160 and dynamic does not distinguish strings, bytes or arrays. A payable path can coexist with storage writes.",
      ]
    : []),
  ...(input.operation === "file_regions"
    ? [
        "Each /mj hit is a candidate at a raw file offset. Matches can overlap, include archive members or be false positives. A header may declare a size, but the next hit does not establish an end offset. No content is extracted.",
        "Use a candidate offset as file_offset for filesystem_list or compressed_stream. Coverage depends on radare2's magic database. Older builds can miss headers beyond the display block. Check stderr, completion and output_truncated before interpreting an empty or partial list.",
      ]
    : []),
  ...("filesystem" in input ? radare2FilesystemLimitations(input) : []),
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
  ...(input.operation === "java_method" || input.operation === "java_class"
    ? [
        "Use a JVM .class file. For a JAR, select a class with inspect_artifact and extract_artifact first. java_class returns method descriptors and code offsets from java prototypes j. Use a method's addr in hex for java_method.",
        ...(input.operation === "java_method"
          ? [
              "Requires r2dq with JVM operand stack support. Java is inferred. Check the disassembly for unlifted instructions, values crossing basic blocks and exception paths.",
            ]
          : []),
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
