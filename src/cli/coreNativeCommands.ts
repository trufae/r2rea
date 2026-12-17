import {
  addressOrProcedureGuidance,
  equalSelectorGuidance,
} from "./analysisSelector.js";
import type { DirectAnalysis } from "../composition/directAnalysis.js";
import { cliCommandFor } from "../contracts/cliCommandNames.js";
import type { Logger } from "pino";
import { nativeTarget } from "./nativeTargetOption.js";
import type { CliInstance } from "./types.js";
import { contractNamed } from "./contractCliDescription.js";
import { ENHANCED_TOOL_CONTRACTS } from "../contracts/enhancedToolContracts.js";
import { OFFICIAL_TOOL_CONTRACTS } from "../contracts/officialToolContracts.js";
import { registerContractCommand } from "./contractCommand.js";
import { runDirectOnTarget } from "./contractCommandRunners.js";

const executable = nativeTarget("Local executable path");
const nativeApplication = nativeTarget("Local native executable or app path");

/** The CLI opens one target per call. */
const noDocument = {
  document:
    "The CLI opens one target per invocation. Use the target path to select a document.",
} as const;

/** Register native load-image, memory, and procedure CLI commands. */
export const registerCoreNativeCommands = (
  cli: CliInstance,
  logger: Logger,
  runDirectAnalysis: DirectAnalysis["runDirectAnalysis"],
): void => {
  const run = runDirectOnTarget(runDirectAnalysis, logger);
  registerContractCommand(
    cli,
    logger,
    contractNamed(OFFICIAL_TOOL_CONTRACTS, "inspect_native_load_image"),
    {
      description:
        "Inspect native load observations and supported snapshot verification",
      sessionTarget: executable,
      evidenceDelivery: true,
    },
    run,
  );
  registerProcedureSelectorCommands(cli, logger, run);
  registerContractCommand(
    cli,
    logger,
    contractNamed(OFFICIAL_TOOL_CONTRACTS, "read_bytes"),
    {
      description:
        "Read bytes from the radare2 virtual map. Loader fixups may differ from file bytes.",
      sessionTarget: executable,
      positionals: ["address"],
      omit: noDocument,
      fields: {
        address: { description: "Exact provider memory address" },
        length: { description: "Requested byte count" },
      },
    },
    run,
  );
  registerContractCommand(
    cli,
    logger,
    contractNamed(OFFICIAL_TOOL_CONTRACTS, "address_to_file_offset"),
    {
      description:
        "Map one analysis address to a file offset; memory bytes may differ and ranges may not be contiguous",
      sessionTarget: executable,
      positionals: ["address"],
      omit: noDocument,
      fields: { address: { description: "Exact provider memory address" } },
    },
    run,
  );
  registerContractCommand(
    cli,
    logger,
    contractNamed(ENHANCED_TOOL_CONTRACTS, "trace_native_values"),
    {
      description: "Trace bounded native def-use and call dependencies",
      sessionTarget: nativeApplication,
      positionals: ["procedure"],
      evidenceDelivery: true,
      fields: {
        procedure: {
          description: "Explicit native procedure symbol or address",
        },
        max_depth: { description: "Maximum call traversal depth" },
        max_functions: { description: "Maximum function decompilations" },
        max_call_sites: { description: "Maximum static call-site resolutions" },
        max_nodes: { description: "Maximum retained graph nodes" },
        max_edges: { description: "Maximum retained graph edges" },
        offset: { description: "First graph node index" },
        limit: { description: "Maximum nodes on this page" },
      },
    },
    runDirectOnTarget(runDirectAnalysis, logger, {
      requireSourceEvidence: true,
    }),
  );
  for (const [command, operation, description] of [
    [
      cliCommandFor("inspect_native_instruction"),
      "inspect_native_instruction",
      "Decode an instruction at a virtual address and inspect its static control flow.",
    ],
    [
      cliCommandFor("resolve_native_call_targets"),
      "resolve_native_call_targets",
      "Resolve one static native call site",
    ],
  ] as const)
    registerContractCommand(
      cli,
      logger,
      contractNamed(OFFICIAL_TOOL_CONTRACTS, operation),
      {
        command,
        description,
        sessionTarget: nativeApplication,
        positionals: ["address"],
        omit: noDocument,
        fields: { address: { description: "Exact native address" } },
      },
      run,
    );
};

/**
 * Register the native commands whose procedure is given positionally or,
 * for symbols beginning with a dash, as `--procedure`.
 */
const registerProcedureSelectorCommands = (
  cli: CliInstance,
  logger: Logger,
  run: ReturnType<typeof runDirectOnTarget>,
): void => {
  registerContractCommand(
    cli,
    logger,
    contractNamed(OFFICIAL_TOOL_CONTRACTS, "procedure_references"),
    {
      description: `Inspect incoming or outgoing references for one native procedure. ${addressOrProcedureGuidance} ${equalSelectorGuidance}`,
      sessionTarget: nativeTarget("Local executable path", true),
      positionals: ["procedure"],
      selectorOptions: {
        procedure: {
          name: "procedure",
          description: `Procedure name or provider address; use --procedure=<value> for leading dashes. ${addressOrProcedureGuidance}`,
          kind: "native",
        },
      },
      evidenceDelivery: true,
      omit: noDocument,
      fields: {
        procedure: {
          description: `Procedure name or provider address. ${addressOrProcedureGuidance}`,
        },
        direction: {
          description: "Reference direction. Defaults to outgoing.",
        },
      },
    },
    run,
  );
  registerContractCommand(
    cli,
    logger,
    contractNamed(ENHANCED_TOOL_CONTRACTS, "inspect_native_api"),
    {
      description: `Reconstruct one native function API boundary with evidence. ${addressOrProcedureGuidance} ${equalSelectorGuidance}`,
      sessionTarget: nativeTarget("App or program path", true),
      positionals: ["procedure"],
      selectorOptions: {
        procedure: {
          name: "procedure",
          description: `Procedure selector; use this option for symbols beginning with a dash. ${addressOrProcedureGuidance}`,
          kind: "native",
        },
      },
      fields: {
        procedure: {
          name: "address",
          description: `Procedure name or address. ${addressOrProcedureGuidance}`,
        },
      },
    },
    run,
  );
  registerContractCommand(
    cli,
    logger,
    contractNamed(
      ENHANCED_TOOL_CONTRACTS,
      "inspect_procedure_hardware_instructions",
    ),
    {
      description: `Extract non-MMIO hardware instructions (system registers, CSRs, port I/O, barriers) from one procedure. ${addressOrProcedureGuidance} ${equalSelectorGuidance}`,
      sessionTarget: nativeTarget("Local executable or firmware path", true),
      positionals: ["procedure"],
      selectorOptions: {
        procedure: {
          name: "procedure",
          description: `Procedure selector; use this option for symbols beginning with a dash. ${addressOrProcedureGuidance}`,
          kind: "native",
        },
      },
      fields: {
        procedure: {
          name: "address",
          description: `Procedure name or address. ${addressOrProcedureGuidance}`,
        },
        hardware_architecture: {
          description:
            "Explicit ISA family (arm, arm64, riscv, xtensa, mips, x86, or x86_64)",
        },
      },
    },
    run,
  );
};
