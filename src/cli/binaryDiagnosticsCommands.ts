import type { Logger } from "pino";
import type { CliInstance } from "./types.js";
import { BYTE_ENTROPY_PROVIDER } from "../domain/investigationProviders.js";
import { BINARY_DIAGNOSTICS_TOOL_CONTRACTS } from "../contracts/native/binaryDiagnosticsToolContracts.js";
import {
  callerPathHelp,
  contractNamed,
  evidencePath,
  pathWithEvidence,
  singleCallerPath,
} from "./contractCliDescription.js";
import { registerContractCommand } from "./contractCommand.js";
import {
  deliverWithService,
  inspectWithService,
} from "./contractCommandRunners.js";
import { UNIVERSAL_SLICE_ARCHITECTURE_FIELD } from "./universalSliceOption.js";

type BinaryDiagnosticsOperation =
  (typeof BINARY_DIAGNOSTICS_TOOL_CONTRACTS)[number]["name"];

const contract = <Name extends BinaryDiagnosticsOperation>(name: Name) =>
  contractNamed(BINARY_DIAGNOSTICS_TOOL_CONTRACTS, name);

/** Inspect operator-selected files through the same shared workflow as MCP. */
export const registerBinaryDiagnosticsCommands = (
  cli: CliInstance,
  logger: Logger,
): void => {
  registerContractCommand(
    cli,
    logger,
    contract("inspect_elf_notes"),
    callerPathHelp(
      "Inspect ELF PT_NOTE and SHT_NOTE identities without executing the image",
      "Local ELF32/ELF64 image",
    ),
    inspectWithService(
      async () =>
        (
          await import("../composition/binaryDiagnostics/elfNotes.js")
        ).createElfNotesService(),
      "rea-elf-notes",
    ),
  );
  registerContractCommand(
    cli,
    logger,
    contract("inspect_elf_debug_link"),
    {
      description:
        "Inspect ELF separate debug-file linkage without executing the image",
      positionals: ["path"],
      callerPaths: ["path", "candidate_path"],
      fields: {
        path: { description: "Local ELF32/ELF64 image" },
        candidate_path: {
          description: "One caller-selected debug file to verify",
        },
      },
    },
    inspectWithService(
      async () =>
        (
          await import("../composition/binaryDiagnostics/elfDebugLink.js")
        ).createElfDebugLinkService(),
      "rea-elf-debug-link",
    ),
  );
  registerContractCommand(
    cli,
    logger,
    contract("inspect_elf_unwind_ranges"),
    callerPathHelp(
      "Inspect ELF unwind function ranges without executing the image",
      "Local ELF32/ELF64 image",
    ),
    inspectWithService(
      async () =>
        (
          await import("../composition/binaryDiagnostics/elfUnwindRanges.js")
        ).createElfUnwindRangesService(),
      "rea-elf-unwind-ranges",
    ),
  );
  registerContractCommand(
    cli,
    logger,
    contract("inspect_macho_function_starts"),
    {
      description:
        "List Mach-O function starts and data-in-code entries without executing the image",
      ...singleCallerPath,
      fields: {
        path: {
          description: "Local thin Mach-O or universal Mach-O image",
        },
        architecture: UNIVERSAL_SLICE_ARCHITECTURE_FIELD,
      },
    },
    inspectWithService(
      async () =>
        (
          await import("../composition/binaryDiagnostics/machoFunctionStarts.js")
        ).createMachoFunctionStartsService(),
      "rea-macho-function-starts",
    ),
  );
  registerContractCommand(
    cli,
    logger,
    contract("inspect_pe_overlay"),
    callerPathHelp(
      "Report bytes appended after a PE image, including a certificate-table split",
      "Local PE32/PE32+ image",
    ),
    inspectWithService(
      async () =>
        (
          await import("../composition/binaryDiagnostics/peOverlay.js")
        ).createPeOverlayService(),
      "rea-pe-overlay",
    ),
  );
  registerContractCommand(
    cli,
    logger,
    contract("inspect_byte_entropy"),
    {
      description:
        "Inspect file-wide and block byte entropy without executing the file",
      ...pathWithEvidence,
      fields: {
        path: { description: "Local file" },
        block_size: {
          description: "Power-of-two block size from 256 to 65536 bytes",
        },
        offset: { description: "Window start as a decimal file byte offset" },
        length: {
          description: "Window length in bytes; omit to extend through EOF",
        },
      },
    },
    deliverWithService(
      async () =>
        (
          await import("../composition/binaryDiagnostics/byteEntropy.js")
        ).createByteEntropyService(),
      BYTE_ENTROPY_PROVIDER.id,
    ),
  );
  registerContractCommand(
    cli,
    logger,
    contract("inspect_pe_imports"),
    evidencePath(
      "Inspect PE import and delay-load table identities without executing the image",
      "Local PE32/PE32+ image",
    ),
    deliverWithService(
      async () =>
        (
          await import("../composition/binaryDiagnostics/peImports.js")
        ).createPeImportsService(),
      "rea-pe-imports",
    ),
  );
  registerContractCommand(
    cli,
    logger,
    contract("inspect_pe_resources"),
    evidencePath(
      "Inspect PE resource identities, payload ranges, hashes and icon-group relationships",
      "Local PE32/PE32+ image",
    ),
    deliverWithService(
      async () =>
        (
          await import("../composition/binaryDiagnostics/peResources.js")
        ).createPeResourcesService(),
      "rea-pe-resources",
    ),
  );
  registerContractCommand(
    cli,
    logger,
    contract("inspect_native_exports"),
    evidencePath(
      "Inspect PE or ELF image's export table without executing it",
      "Local PE or ELF image",
    ),
    deliverWithService(
      async () =>
        (
          await import("../composition/binaryDiagnostics/nativeExports.js")
        ).createNativeExportsService(),
      "rea-native-exports",
    ),
  );
  registerContractCommand(
    cli,
    logger,
    contract("inspect_elf_dependencies"),
    evidencePath(
      "Inspect ELF needed libraries and required symbol versions without executing the image",
      "Local ELF32/ELF64 ET_EXEC or ET_DYN image",
    ),
    deliverWithService(
      async () =>
        (
          await import("../composition/binaryDiagnostics/elfDependencies.js")
        ).createElfDependenciesService(),
      "rea-elf-dependencies",
    ),
  );
};
