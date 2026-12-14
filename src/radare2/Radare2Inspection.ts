import type { Radare2InspectionSelection } from "../domain/reverseEngineering.js";
import { radare2Command } from "./Radare2Command.js";

/** Only data from the selected file. Optional loaders add support without
 * requiring a second tool catalog or guessing a format from its extension. */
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
  dwarf: "idj",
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
  ...(input.operation === "dwarf"
    ? [
        "DWARF results cover source lines only. External debug files are outside the input digest.",
      ]
    : []),
];
