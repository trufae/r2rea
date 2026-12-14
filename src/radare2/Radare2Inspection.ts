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
  section_headers: "iSj",
  classes: "icj",
  imports: "iij",
  exports: "iEj",
  symbols: "isj",
  libraries: "ilj",
  relocations: "irj",
  entry_points: "iej",
  strings: "izj",
  dwarf: "k anal/dwarf/*",
  dwarf_lines: "idj",
  dwarf_files: "idxj",
  ...typeTables,
  disassemble_all: "pDj $s @ 0 @e:io.va=false",
} as const;

export const radare2InspectionCommand = (
  input: Radare2InspectionSelection,
): readonly string[] => {
  if (input.operation === "architectures")
    return ["-N", "-q", "-e", "scr.color=0", "-c", "Laj", "-"];
  const command =
    input.operation === "disassemble"
      ? "aaa;pdfj" + (input.symbol === undefined ? "" : " @ " + input.symbol)
      : inventory[input.operation];
  return radare2Command({ path: input.path, command });
};

export const radare2InspectionLimitations = (
  input: Radare2InspectionSelection,
): readonly string[] => [
  "Output depends on the selected radare2 version and its loaded plugins. Check stderr and completion before interpreting missing results.",
  ...(input.operation === "disassemble_all"
    ? ["Flat file decoding includes data. Addresses are file offsets."]
    : []),
  ...(input.operation === "dwarf" ||
  input.operation === "dwarf_files" ||
  input.operation === "dwarf_lines" ||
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
