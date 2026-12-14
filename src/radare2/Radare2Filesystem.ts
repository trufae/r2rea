import type { Radare2InspectionSelection } from "../domain/reverseEngineering.js";

type ImageSelection = Extract<
  Radare2InspectionSelection,
  { filesystem: string }
>;

// Encode the entire virtual path. Names can contain spaces and r2 syntax.
const pathArgument = (path: string) =>
  "base64:" + Buffer.from("/image" + path).toString("base64");

const entryArgument = (entry: string) =>
  entry.startsWith("/") ? pathArgument(entry) : "/image " + entry;

const bounds = (
  key: "search" | "zoom",
  input: { from_offset?: number; to_offset?: number },
) =>
  (input.from_offset === undefined
    ? ""
    : `e ${key}.from=${input.from_offset};`) +
  (input.to_offset === undefined ? "" : `e ${key}.to=${input.to_offset};`);

const entryView = (
  input: Extract<ImageSelection, { entry: string }>,
): string => {
  switch (input.operation) {
    case "filesystem_info":
      return "mij " + entryArgument(input.entry);
    case "filesystem_extents":
      return (
        "miej " +
        entryArgument(input.entry) +
        (input.recovery_mode === undefined ? "" : " " + input.recovery_mode)
      );
    case "filesystem_recover":
      return `b 4096;mgxj /image ${input.entry} ${input.recovery_mode ?? "chain"} ${input.member_offset}`;
    case "filesystem_versions":
      return "mivj " + entryArgument(input.entry);
    case "filesystem_version_read": {
      // The reference is valid only on the mount that enumerated it.
      const byPath = input.entry.startsWith("/");
      return `b 4096;mcvj ${byPath ? pathArgument(input.entry) : "/image"} ${input.version_index} ${input.member_offset}${byPath ? "" : " " + input.entry}`;
    }
  }
};

const view = (input: ImageSelection): string => {
  if ("entry" in input) return entryView(input);
  switch (input.operation) {
    case "filesystem_list":
      return "mdj " + pathArgument(input.directory);
    case "filesystem_read":
      return `mcj ${pathArgument(input.member)} ${input.member_offset}`;
    case "filesystem_deleted": {
      if (input.directory_id !== undefined)
        return "mdxj /image " + input.directory_id;
      const dir =
        input.directory === "/" ? "/image" : pathArgument(input.directory);
      return input.depth === undefined
        ? "mdxj " + dir
        : `mdxrj ${dir} ${input.depth}`;
    }
    case "filesystem_ranges":
      return "mfuj /image " + input.range_state;
    case "filesystem_owners":
      return "mfoj /image " + input.disk_offset;
    case "filesystem_map":
      return "e fs.cwd=/image;" + bounds("zoom", input) + "pzgj " + input.cells;
    case "filesystem_carve": {
      const area = input.area === "orphan" ? "lost" : input.area;
      const search =
        input.pattern_hex === undefined ? "/mj" : "/xj " + input.pattern_hex;
      return (
        `e fs.cwd=/image;e search.verbose=false;e search.in=fs.${area};` +
        bounds("search", input) +
        search
      );
    }
    case "filesystem_journal": {
      const action =
        input.journal_view === "blocks"
          ? "journal"
          : "journal-" + input.journal_view;
      return (
        `m:ext2 ${action}j /image` +
        (input.sequence === undefined ? "" : " " + input.sequence)
      );
    }
  }
};

export const radare2FilesystemCommand = (input: ImageSelection): string => {
  const plugin =
    input.filesystem === "ext3" || input.filesystem === "ext4"
      ? "ext2"
      : input.filesystem;
  return (
    `m /image ${plugin} 0x${input.file_offset.toString(16)};` + view(input)
  );
};

const page =
  "Pass next_offset as member_offset with the same image digest and selection to continue reading hex bytes.";
const version =
  "Version references expire with the mount. Select version_index from filesystem_versions on the same image and entry. Check the returned version metadata on every page.";
const coverage =
  "Check status, flags, stderr and output_truncated. Unsupported or incomplete walks leave coverage unknown. Physical offsets include file_offset.";

export const radare2FilesystemLimitations = (
  input: ImageSelection,
): readonly string[] => {
  const mount =
    "The filesystem is mounted only inside radare2. Check file_offset, filesystem, the path inside the image and the plugins in mLj if lookup fails.";
  switch (input.operation) {
    case "filesystem_list":
      return [
        mount,
        "Older builds can report zero sizes for nonempty tar and ISO files.",
      ];
    case "filesystem_read":
      return [
        mount,
        "Use a build with mcj (check mc?). It returns one block as hex. Keep the same member path. " +
          page,
      ];
    case "filesystem_deleted":
    case "filesystem_info":
      return [
        mount,
        coverage,
        "Deleted names and IDs depend on retained metadata. Preserve large IDs as exact strings. A listed entry may have no recoverable data.",
      ];
    case "filesystem_extents":
    case "filesystem_recover":
      return [
        mount,
        coverage,
        "Use an ID for checked recovery. Flags 2, 4 and 8 indicate heuristic, partial and conflicting data respectively. Contiguous recovery assumes adjacent blocks.",
        ...(input.operation === "filesystem_recover"
          ? [
              "mgxj reports available bytes before the first gap or conflict. Compare available with size. The complete field describes the whole mapping. " +
                page,
            ]
          : []),
      ];
    case "filesystem_versions":
    case "filesystem_version_read":
      return [
        mount,
        coverage,
        version,
        ...(input.operation === "filesystem_version_read" ? [page] : []),
      ];
    case "filesystem_ranges":
    case "filesystem_map":
    case "filesystem_owners":
      return [
        mount,
        coverage,
        "Slack overlaps allocated storage. Deleted claims can overlap live owners. Use filesystem_extents to check the individual file.",
      ];
    case "filesystem_carve":
      return [
        mount,
        coverage,
        "Hits are candidates. A deleted-area scan can find retained fragments beyond a conflict where filesystem_recover stops. Scans depend on filesystem support and retained directory entries.",
      ];
    case "filesystem_journal":
      return [
        mount,
        "Only retained committed transactions in a supported internal ext journal are visible. Historical names and paths can be ambiguous or incomplete.",
      ];
  }
};
