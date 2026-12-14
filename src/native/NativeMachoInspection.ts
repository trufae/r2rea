import { parseFailureFromCause } from "../domain/parseFailure.js";
import { LC } from "../domain/apple/machoLoadCommandCodes.js";
import { machoSliceEncryptionLimitations } from "../domain/apple/machoEncryptionLimitations.js";
import type { BundleExecutableProvenance } from "../domain/apple/bundleExecutableProvenance.js";
import type { BinaryTarget } from "../domain/binaryTargetTypes.js";
import type { EvidenceLocation } from "../domain/evidence.js";
import type { AnalysisError } from "../domain/analysisErrorBase.js";
import {
  AnalysisOutputError,
  unsupportedTarget,
} from "../domain/analysisErrorCore.js";
import {
  inspectMachoSchema,
  type NativeCommandInvocation,
} from "../domain/native/nativeInspection.js";
import { ownedJsonValueSchema, type JsonValue } from "../domain/jsonValue.js";
import { machoRuntimeSymbolName } from "../domain/native/machoSymbolName.js";
import { keyedBy, uniqueKeyed } from "../domain/keyedCollection.js";
import { err, ok, type Result } from "../domain/result.js";
import type { MachoSliceSelectionRefusal } from "../domain/apple/machoSliceSelection.js";
import type { NativeCommandCapture } from "../providers/NativeCommandRunner.js";
import { chainedImportNames } from "../domain/apple/appleMachoFixups.js";
import {
  selectRabin2Architecture,
  type SelectedRabin2Architecture,
} from "../domain/apple/machoArchitectureSelection.js";
import { parseDyldExports, parseDyldImports } from "./parsers/dyldInfo.js";

import {
  parseRabin2Capture,
  parseRabin2Macho,
  type Rabin2MachoInventory,
} from "./parsers/rabin2.js";
import { withoutEchoedPathHeader } from "./parsers/echoedPath.js";
import {
  projectMachoBinary,
  type BinaryMachoProjection,
} from "./MachoBinaryProjection.js";
import type { MachoCommandNames } from "../domain/apple/machoCommandNames.js";
import type { ResolvedMachoSlice } from "./NativeMachoSelectedSlice.js";
import { reconcileMachoUuid } from "./parsers/machoUuid.js";
import { compareUnicodeCodePoints } from "../domain/unicodeCodePointOrder.js";
import type {
  MachoEncryptionFacts,
  MachoSliceEncryption,
} from "../domain/apple/machoEncryption.js";
import {
  conflictingUuidCommandEvidence,
  isMissingUuidDyldFailure,
  isUnbackedTextDyldFailure,
  nativeMachoCapturedOutput,
  dyldRefusalLimitation,
  dyldSliceRefusal,
  parseDyldFileTypeRefusal,
  unusableNativeCommandOutput,
} from "./NativeMachoCommandDiagnostics.js";
import { NATIVE_COMMAND_OUTPUT_BUDGET_BYTES } from "../domain/native/nativeCommandOutput.js";
import {
  rabin2DescribesCpu,
  type Rabin2Architecture,
} from "../domain/apple/rabin2.js";

type ParsedDyldExport = ReturnType<typeof parseDyldExports>[number];

interface NativeMachoObservation {
  readonly result: JsonValue;
  readonly limitations: readonly string[];
  readonly locations: readonly EvidenceLocation[];
}

/** Structural encryption facts, or why the target bytes were not read. */
export type MachoEncryptionRead =
  | MachoEncryptionFacts
  | { readonly status: "unread"; readonly reason: string };

interface NativeMachoInspectionContext {
  readonly target: BinaryTarget;
  readonly bundleProvenance?: BundleExecutableProvenance;
  readonly signal?: AbortSignal;
  /** Read load-command encryption facts from the bytes the tools inspect. */
  readonly readEncryption: (
    signal?: AbortSignal,
  ) => Promise<MachoEncryptionRead>;
  readonly run: (
    tool: string,
    arguments_: readonly string[],
    signal?: AbortSignal,
    acceptNonZeroIf?: (capture: NativeCommandCapture) => boolean,
  ) => Promise<Result<NativeCommandCapture, AnalysisError>>;
  readonly invocation: (
    capture: NativeCommandCapture,
  ) => NativeCommandInvocation;
  readonly resolveSlice: (
    selected: Rabin2Architecture,
  ) => Promise<ResolvedMachoSlice>;
  /** Read an exact selected-slice range from the same bytes as the tools. */
  readonly readSliceRange?: (
    offset: number,
    size: number | null,
    at: number,
    length: number,
  ) => Promise<Uint8Array>;
  /** Borrow binary framing from the same identity-bound target as the tools. */
  readonly readCommandNames: (
    offset: number,
    size: number | null,
    selected: ResolvedMachoSlice | undefined,
  ) => Promise<MachoCommandNames>;
}

/**
 * Exact names from the selected slice's chained-fixup import table by import
 * ordinal, or why that table cannot stand in for the symbol-table inventory.
 * Undefined when the context has no slice reader.
 */
const readChainedImportNames = async (
  context: NativeMachoInspectionContext,
  binary: MachoCommandNames,
  offset: number,
  size: number | null,
): Promise<Result<readonly (string | null)[], string> | undefined> => {
  if (context.readSliceRange === undefined) return undefined;
  const chainedFixups = uniqueKeyed(
    keyedBy(binary.commands, ({ command }) => command),
    LC.DYLD_CHAINED_FIXUPS,
  );
  if (!chainedFixups.ok)
    return err(
      `the slice declares ${String(chainedFixups.error.ordinals.length)} LC_DYLD_CHAINED_FIXUPS commands`,
    );
  const fields = chainedFixups.value?.fixedFields;
  const at = fields?.dataoff;
  const length = fields?.datasize;
  if (at === undefined || length === undefined)
    return err("its load command fields are not decoded");
  if (length > NATIVE_COMMAND_OUTPUT_BUDGET_BYTES)
    return err(
      `its ${length}-byte payload exceeds the ${NATIVE_COMMAND_OUTPUT_BUDGET_BYTES}-byte native read budget`,
    );
  const bytes = await context.readSliceRange(offset, size, at, length);
  try {
    return ok(
      chainedImportNames(
        Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength),
      ),
    );
  } catch (cause) {
    const failure = parseFailureFromCause(cause);
    if (failure !== undefined) return err(failure.message);
    throw cause;
  }
};

const MH_DSYM = 10;
/** The public catalog uses r2 exclusively. This compatibility report can also
 * include detailed dyld bind addends and reexports when available. */
export const inspectNativeMacho = async (
  context: NativeMachoInspectionContext,
): Promise<Result<NativeMachoObservation, AnalysisError>> => {
  const discovery = await context.run(
    "rabin2",
    ["-Aj", context.target.path],
    context.signal,
  );
  if (!discovery.ok) return discovery;
  const captures = [discovery.value];
  const parsedRabin2 = parseRabin2Capture(discovery.value, "inspect_macho");
  if (!parsedRabin2.ok) return parsedRabin2;
  const { format, architectures } = parsedRabin2.value;
  const rabin2Selection = selectArchitecture(context.target, architectures);
  if (!rabin2Selection.ok)
    return err(
      new AnalysisOutputError("inspect_macho", rabin2Selection.error.message),
    );
  const selection = rabin2Selection.value;
  const selectedArchitecture = selection?.toolName ?? null;
  const limitations = architectures.flatMap(
    (architecture) => architecture.limitations,
  );
  const selected =
    selection !== null
      ? selection.architecture
      : architectures.length === 1
        ? architectures[0]
        : undefined;
  if (format === "fat" && selected === undefined)
    return err(
      new AnalysisOutputError(
        "inspect_macho",
        "The selected binary slice is unavailable",
      ),
    );
  const range =
    format === "thin"
      ? { offset: 0, size: null }
      : await context.resolveSlice(selected!);
  if (
    format === "fat" &&
    (selected!.file_offset === null || selected!.size === null)
  )
    limitations.push(
      "Selected slice range was derived from the Mach-O FAT table because rabin2 did not provide an interpretable complete range.",
    );
  const { offset, size } = range;
  const dyld = (mode: string) =>
    context.run(
      "dyld_info",
      [
        mode,
        ...(selectedArchitecture === null
          ? []
          : ["-arch", selectedArchitecture]),
        context.target.path,
      ],
      context.signal,
      (capture) =>
        dyldSliceRefusal(capture) !== null ||
        isUnbackedTextDyldFailure(capture) ||
        parseDyldFileTypeRefusal(capture) !== null,
    );
  // Join every reader before returning, preserving the order of the evidence.
  const [inventory, imports, exports] = await Promise.all([
    context.run(
      "rabin2",
      [
        "-jEiT",
        ...(size === null ? [] : ["-f", "@" + String(offset)]),
        context.target.path,
      ],
      context.signal,
    ),
    dyld("-imports"),
    dyld("-exports"),
  ]);
  if (!inventory.ok) return inventory;
  if (inventory.value.exitCode !== 0 || inventory.value.signal !== null)
    return err(unusableNativeCommandOutput(inventory.value));
  const parsed = parseRabin2Macho(inventory.value, range);
  if (!parsed.ok) return parsed;
  const facts = parsed.value;
  captures.push(inventory.value);
  for (const captured of [imports, exports]) {
    if (!captured.ok) {
      if (captured.error._tag === "AnalysisCapabilityUnavailableError")
        continue;
      return captured;
    }
    if (
      (captured.value.exitCode !== 0 || captured.value.signal !== null) &&
      dyldSliceRefusal(captured.value) === null &&
      !isUnbackedTextDyldFailure(captured.value) &&
      parseDyldFileTypeRefusal(captured.value) === null
    )
      return err(unusableNativeCommandOutput(captured.value));
    captures.push(captured.value);
  }
  const dyldImports = imports.ok ? imports.value : undefined;
  const dyldExports = exports.ok ? exports.value : undefined;

  const binary = await context.readCommandNames(
    offset,
    size,
    "declaration" in range ? range : undefined,
  );
  const unbackedTextFailure = captures.find(isUnbackedTextDyldFailure);
  if (unbackedTextFailure !== undefined) {
    if (binary.header.fileType !== MH_DSYM)
      return err(unusableNativeCommandOutput(unbackedTextFailure));
    return err(
      unsupportedTarget(
        "inspect_macho",
        context.target.path,
        "macho",
        "The selected Mach-O is a dSYM companion whose unbacked text sections are unsupported by dyld_info inspection; select the matching linked executable",
        {
          field: "filetype",
          capturedOutput: nativeMachoCapturedOutput(unbackedTextFailure),
        },
      ),
    );
  }
  for (const fileTypeFailure of captures) {
    const refusal = parseDyldFileTypeRefusal(fileTypeFailure);
    if (refusal === null) continue;
    const { fileType, diagnostic } = refusal;
    if (binary.header.fileType !== fileType)
      return err(unusableNativeCommandOutput(fileTypeFailure));
    const typeName = fileType === 4 ? "CORE" : "FVMLIB";
    return err(
      unsupportedTarget(
        "inspect_macho",
        context.target.path,
        "macho",
        `dyld_info refused the selected Mach-O file type MH_${typeName} (${fileType}); it reads linked executables and relocatable objects: ${diagnostic}`,
        {
          field: "filetype",
          capturedOutput: nativeMachoCapturedOutput(fileTypeFailure),
        },
      ),
    );
  }
  const uuidlessDyldFailure = captures.find(isMissingUuidDyldFailure);
  if (
    uuidlessDyldFailure !== undefined &&
    binary.commands.some(({ command }) => command === LC.UUID)
  )
    return err(conflictingUuidCommandEvidence(uuidlessDyldFailure));
  const load = projectMachoBinary(binary);
  const imageBase =
    load.segments.find(
      (segment) =>
        segment.file_offset === 0 &&
        segment.file_size !== null &&
        segment.file_size > 0 &&
        segment.file_size <= binary.sliceSize,
    )?.vm_address ?? null;
  const importOutput =
    dyldImports === undefined || dyldSliceRefusal(dyldImports) !== null
      ? ""
      : sliceOutput(dyldImports);
  const hasChainedFixups = load.commands.some(
    ({ kind }) => kind === "LC_DYLD_CHAINED_FIXUPS",
  );
  let parsedImports = parseDyldImports(importOutput, hasChainedFixups);
  if (parsedImports.needsNameInventory || parsedImports.needsImportTable) {
    // Chained rows print entries of the binary's own import table by ordinal.
    // Its exact names settle the ordinal spacing even for imports that the
    // symbol table omits or lists as defined, such as weak-def coalescing,
    // and separate a printed bind addend from the name it follows.
    const chainedTable = hasChainedFixups
      ? await readChainedImportNames(context, binary, offset, size)
      : undefined;
    if (chainedTable?.ok === true)
      parsedImports = parseDyldImports(
        importOutput,
        hasChainedFixups,
        undefined,
        chainedTable.value,
      );
    else if (!parsedImports.needsNameInventory) {
      // Symbol-table names cannot tell an addend from a literal name suffix.
      if (chainedTable !== undefined)
        limitations.push(
          `The chained-fixup import table is unusable (${chainedTable.error}); chained import names ending in a +0x suffix stay ambiguous.`,
        );
    } else {
      if (chainedTable !== undefined)
        limitations.push(
          `The chained-fixup import table is unusable (${chainedTable.error}); chained import names are matched against the undefined symbol table instead.`,
        );
      parsedImports = parseDyldImports(
        importOutput,
        hasChainedFixups,
        new Set(facts.imports.map((item) => item.rawname ?? item.name)),
      );
    }
  }
  const encryption = await context.readEncryption(context.signal);
  const selectedArchitectureName =
    selection?.architecture.name ??
    (architectures.length === 1 ? (architectures[0]?.name ?? null) : null);
  const containerOffset =
    selectedArchitectureName === null ? undefined : offset;
  const outsideEntrypoint = load.entrypoints.some(
    ({ file_offset }) => file_offset >= binary.sliceSize,
  );
  const locationLimitations =
    containerOffset === undefined
      ? [
          selectedArchitectureName === null
            ? "The selected Mach-O slice is unknown; slice-based evidence locations are unavailable."
            : "The selected Mach-O slice's container file offset was not observed; slice-based evidence locations are unavailable.",
        ]
      : [
          ...(load.entrypoints.some(
            ({ file_offset }) =>
              file_offset >= binary.sliceSize ||
              !Number.isSafeInteger(containerOffset + file_offset),
          )
            ? [
                "Some entrypoint file locations are outside the selected slice or exceed the supported integer range.",
              ]
            : []),
          ...(load.segments.some(
            ({ file_offset, file_size }) =>
              file_offset === null ||
              file_size === null ||
              file_offset + file_size > binary.sliceSize ||
              !Number.isSafeInteger(containerOffset + file_offset + file_size),
          )
            ? [
                "Some segment file locations are unavailable, outside the selected slice, or exceed the supported integer range.",
              ]
            : []),
        ];
  const result = normalizeMacho(
    captures,
    format,
    context.invocation,
    [...limitations, ...locationLimitations],
    load,
    imageBase,
    parsedImports.items,
    facts,
    { format, architectures, encryption },
    {
      name: selectedArchitectureName,
      container_file_offset: containerOffset ?? null,
    },
    outsideEntrypoint,
    dyldImports,
    dyldExports,
  );
  return ok({
    result: {
      ...result,
      ...(context.bundleProvenance === undefined
        ? {}
        : {
            bundle_provenance: ownedJsonValueSchema.parse(
              context.bundleProvenance,
            ),
          }),
    } as JsonValue,
    limitations: result.limitations,
    locations: fileOffsetLocations(result, containerOffset, binary.sliceSize),
  });
};

const normalizeMacho = (
  captures: readonly NativeCommandCapture[],
  containerFormat: "thin" | "fat",
  toInvocation: (capture: NativeCommandCapture) => NativeCommandInvocation,
  additionalLimitations: readonly string[],
  load: BinaryMachoProjection,
  imageBase: string | null,
  parsedImports: ReturnType<typeof parseDyldImports>["items"],
  facts: Rabin2MachoInventory,
  slices: {
    readonly format: "thin" | "fat";
    readonly architectures: readonly Rabin2Architecture[];
    readonly encryption: MachoEncryptionRead;
  },
  selectedArchitecture: {
    readonly name: string | null;
    readonly container_file_offset: number | null;
  },
  outsideEntrypoint: boolean,
  dyldImportsCapture: NativeCommandCapture | undefined,
  dyldExportsCapture: NativeCommandCapture | undefined,
) => {
  const { architectures } = slices;
  const encryption = encryptionCoverage(slices);
  const importsRefusal =
    dyldImportsCapture === undefined
      ? "unavailable"
      : dyldSliceRefusal(dyldImportsCapture);
  const exportsRefusal =
    dyldExportsCapture === undefined
      ? "unavailable"
      : dyldSliceRefusal(dyldExportsCapture);
  const imports = parsedImports.map(withRuntimeName);
  const known = new Set(imports.map((item) => item.name));
  for (const item of facts.imports) {
    const name = item.rawname ?? item.name;
    if (known.has(name)) continue;
    known.add(name);
    imports.push(
      withRuntimeName({
        name,
        name_status: "exact" as const,
        raw_name: null,
        addend: null,
        address: null,
        weak: item.bind === "WEAK" ? true : null,
        reexport: null,
        source: item.libname ?? null,
      }),
    );
  }
  const exportOutput =
    dyldExportsCapture === undefined || exportsRefusal !== null
      ? ""
      : sliceOutput(dyldExportsCapture);
  const exportNames = new Set(
    facts.exports.map((item) => item.rawname ?? item.name),
  );
  const dyldExports = parseDyldExports(exportOutput, imageBase, exportNames);
  const exports = mergeMachoExports(dyldExports, facts.exports).map(
    withRuntimeName,
  );
  const uuid = reconcileMachoUuid(load.commands, facts.signature?.uuid);
  const provenance = captures.map(toInvocation);
  const limitations = [
    "rabin2 may omit stripped symbols. Older builds can omit original import spellings. Supplemental dyld records can supply re-exports and bind addends.",
    ...additionalLimitations,
    ...(importsRefusal === null
      ? []
      : [dyldRefusalLimitation("imports", importsRefusal)]),
    ...(exportsRefusal === null
      ? []
      : [dyldRefusalLimitation("exports", exportsRefusal)]),
    ...uuid.limitations,
    ...(imageBase === null && /^\s*offset\s+symbol\s*$/mu.test(exportOutput)
      ? [
          "Export virtual addresses are unavailable because no file-backed image base was observed.",
        ]
      : []),
    ...encryption.limitations,
    ...encryption.items.flatMap((slice) =>
      machoSliceEncryptionLimitations(slice),
    ),
  ];
  return inspectMachoSchema.parse({
    format: containerFormat === "fat" ? "mach-o-universal" : "mach-o",
    selected_architecture: selectedArchitecture,
    endian: load.endian,
    word_size: load.wordSize,
    file_type: load.fileType,
    flags: load.flags,
    uuid: uuid.value,
    entrypoints: outsideEntrypoint
      ? {
          ...covered(load.entrypoints, false, [
            ...load.entrypointLimitations,
            "An entrypoint lies outside the selected Mach-O slice.",
          ]),
          total: null,
        }
      : covered(
          load.entrypoints,
          load.entrypointLimitations.length === 0,
          load.entrypointLimitations,
        ),
    architectures: covered(architectures, true),
    build_metadata: covered(
      load.builds,
      load.buildLimitations.length === 0,
      load.buildLimitations,
    ),
    load_commands: covered(load.commands, true, load.commandLimitations),
    dependencies: covered(
      load.dependencies,
      load.dependencyLimitations.length === 0,
      load.dependencyLimitations,
    ),
    imports: covered(imports, false, [
      "Import records may omit chained bind details or source libraries.",
      ...(importsRefusal === null
        ? []
        : [dyldRefusalLimitation("imports", importsRefusal)]),
      ...(imports.some(({ name_status }) => name_status === "ambiguous")
        ? [
            "Import text contains name, flags, library, or addend boundaries whose split is ambiguous.",
          ]
        : []),
    ]),
    exports: covered(exports, false, [
      ...(exportsRefusal === null
        ? [
            "Export names and addresses may be incomplete for stripped binaries.",
          ]
        : [dyldRefusalLimitation("exports", exportsRefusal)]),
      ...(dyldExports.some(({ sourceSymbol }) => sourceSymbol !== undefined)
        ? [
            "Renamed re-exports are listed under their exported name; the source library's symbol name is not reported.",
          ]
        : []),
    ]),
    segments: covered(
      load.segments.map((segment) => ({
        ...segment,
        sections: covered(
          segment.sections,
          load.segmentLimitations.length === 0,
          load.segmentLimitations,
        ),
      })),
      load.segmentLimitations.length === 0,
      load.segmentLimitations,
    ),
    encryption,
    provenance,
    limitations,
  });
};

/** Label each slice with the one rabin2 record sharing its physical identity. */
const encryptionCoverage = ({
  format,
  architectures,
  encryption,
}: {
  readonly format: "thin" | "fat";
  readonly architectures: readonly Rabin2Architecture[];
  readonly encryption: MachoEncryptionRead;
}) => {
  if (encryption.status !== "parsed")
    return {
      items: [],
      total: null,
      exhaustive: false,
      limitations: [
        encryption.status === "not-mach-o"
          ? "Encryption load commands were not read: the structural reader did not recognize a Mach-O image."
          : `Encryption load commands were not read: ${encryption.status === "failed" ? encryption.failure.detail : encryption.reason}`,
      ],
    };
  const items = encryption.slices.map((slice) => {
    const matches = architectures.filter((architecture) =>
      rabin2DescribesSlice(architecture, slice, format),
    );
    return {
      ...slice,
      architecture: matches.length === 1 ? (matches[0]?.name ?? null) : null,
    };
  });
  return covered(items, true);
};

const rabin2DescribesSlice = (
  architecture: Rabin2Architecture,
  slice: MachoSliceEncryption,
  format: "thin" | "fat",
): boolean =>
  (architecture.file_offset === null
    ? format === "thin" && slice.container_file_offset === 0
    : architecture.file_offset === slice.container_file_offset) &&
  (architecture.size === null || architecture.size === slice.size) &&
  rabin2DescribesCpu(architecture, slice.cpu_type, slice.cpu_subtype);

/** Slice output without the echoed operand path, which can contain any text. */
const sliceOutput = (capture: NativeCommandCapture): string =>
  withoutEchoedPathHeader(capture.stdout, capture.arguments.at(-1));

const covered = <Value>(
  items: readonly Value[],
  exhaustive: boolean,
  limitations: readonly string[] = [],
) => ({
  items: [...items],
  total: exhaustive ? items.length : null,
  exhaustive,
  limitations: [...limitations],
});

const withRuntimeName = <Value extends { readonly name: string | null }>(
  symbol: Value,
): Value & { readonly runtime_name: string | null } => ({
  ...symbol,
  runtime_name: machoRuntimeSymbolName(symbol.name),
});

const mergeMachoExports = (
  dyldExports: readonly ParsedDyldExport[],
  symbols: Rabin2MachoInventory["exports"],
): ParsedDyldExport[] => {
  const observed = new Set<string>();
  const exports: ParsedDyldExport[] = [];
  for (const item of dyldExports) {
    if (observed.has(item.name)) continue;
    observed.add(item.name);
    exports.push(item);
  }
  for (const item of symbols) {
    const name = item.rawname ?? item.name;
    if (observed.has(name)) continue;
    observed.add(name);
    exports.push({
      name,
      address:
        item.vaddr !== undefined &&
        Number.isSafeInteger(item.vaddr) &&
        item.vaddr >= 0
          ? "0x" + item.vaddr.toString(16)
          : null,
      weak: item.bind === "WEAK" ? true : null,
      reexport: null,
      source: "rabin2",
    });
  }
  return exports.sort((left, right) =>
    compareUnicodeCodePoints(left.name, right.name),
  );
};

const fileOffsetLocations = (
  macho: ReturnType<typeof inspectMachoSchema.parse>,
  containerOffset: number | undefined,
  sliceSize: number,
): EvidenceLocation[] => {
  const locations = architectureLocations(macho.architectures.items);
  if (containerOffset === undefined) return locations;
  for (const entrypoint of macho.entrypoints.items)
    if (
      entrypoint.file_offset < sliceSize &&
      Number.isSafeInteger(containerOffset + entrypoint.file_offset)
    )
      locations.push({
        kind: "file-offset",
        offset: containerOffset + entrypoint.file_offset,
      });
  for (const segment of macho.segments.items) {
    if (
      segment.file_offset === null ||
      segment.file_size === null ||
      segment.file_size === 0 ||
      segment.file_offset + segment.file_size > sliceSize ||
      !Number.isSafeInteger(
        containerOffset + segment.file_offset + segment.file_size,
      )
    )
      continue;
    locations.push({
      kind: "file-offset-range",
      start: containerOffset + segment.file_offset,
      end: containerOffset + segment.file_offset + segment.file_size,
    });
  }
  return locations;
};

/** Project architecture slices into evidence file-offset locations. */
export const architectureLocations = (
  architectures: readonly {
    readonly file_offset: number | null;
    readonly size: number | null;
  }[],
): EvidenceLocation[] => {
  const locations: EvidenceLocation[] = [];
  for (const { file_offset: offset, size } of architectures) {
    if (
      offset === null ||
      (size !== null && !Number.isSafeInteger(offset + size))
    )
      continue;
    locations.push(
      size === null
        ? { kind: "file-offset", offset }
        : { kind: "file-offset-range", start: offset, end: offset + size },
    );
  }
  return locations;
};

/** The rabin2 record slice tools read; null when tools read the file unfiltered. */
const selectArchitecture = (
  target: BinaryTarget,
  available: readonly Rabin2Architecture[],
): Result<SelectedRabin2Architecture | null, MachoSliceSelectionRefusal> =>
  // BinaryTarget lists CPU families and rabin2 lists slices. A universal file
  // can hold several slices of one family (arm64e and arm64e.x1), and slice
  // tools without -arch print every slice.
  target.kind !== "executable" ||
  (target.availableArchitectures.length < 2 && available.length < 2)
    ? ok(null)
    : selectRabin2Architecture(
        target.format === "mach-o-universal"
          ? {
              mode: "admitted",
              architecture: target.architecture,
              slice: target.universalSlice,
            }
          : { mode: "architecture", architecture: target.architecture },
        available,
      );
