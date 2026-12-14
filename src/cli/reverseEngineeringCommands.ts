import type { Logger } from "pino";
import { RADARE2_PROVIDER_IDENTITY } from "../radare2/Radare2Command.js";
import { RADIFF2_PROVIDER_IDENTITY } from "../radare2/Radiff2Command.js";

import { createReverseEngineeringService } from "../composition/reverseEngineering.js";
import { AnalysisError } from "../domain/analysisErrorBase.js";
import { AnalysisOutputError } from "../domain/analysisErrorCore.js";
import type { Evidence } from "../domain/evidence.js";
import { recognizeEvidence } from "../domain/evidenceValidation.js";
import type { Result } from "../domain/result.js";
import {
  RADARE2_ADDRESS_DESCRIPTION,
  RADARE2_ARTIFACT_OPERATIONS,
} from "../domain/reverseEngineering.js";
import type { CliInstance } from "./types.js";
import { CLI_COMMANDS } from "../contracts/cliCommandNames.js";
import { REVERSE_ENGINEERING_TOOL_CONTRACTS } from "../contracts/reverseEngineeringToolContracts.js";
import { contractNamed } from "./contractCliDescription.js";
import {
  registerContractCommand,
  type ContractCommandContext,
} from "./contractCommand.js";
import type { ReverseEngineeringService } from "../application/reverse/ReverseEngineeringService.js";
import { publishCliAnalysisEvidence } from "./analysisEvidenceDelivery.js";
import { finishAnalysisCommand } from "./finishAnalysisCommand.js";
import { projectCliAnalysisResult } from "./projectCliAnalysisResult.js";
import { isRecord } from "../kernel/isRecord.js";

const operationProviderIds = {
  inspect_with_radare2: RADARE2_PROVIDER_IDENTITY.id,
  execute_radare2_command: RADARE2_PROVIDER_IDENTITY.id,
  compare_with_radiff2: RADIFF2_PROVIDER_IDENTITY.id,
} as const;

const executeWithCleanup = async (
  service: ReverseEngineeringService,
  signal: AbortSignal,
  execute: () => Promise<Result<Evidence, AnalysisError>>,
  operation:
    | "inspect_with_radare2"
    | "execute_radare2_command"
    | "compare_with_radiff2",
) =>
  finishAnalysisCommand(
    execute,
    service,
    operationProviderIds[operation],
    operation,
    signal,
    undefined,
    { recoverResolvedCleanup: cleanupOnlyCompleteEvidence },
  );

const cleanupOnlyCompleteEvidence = (
  error: AnalysisError,
): Evidence | undefined => {
  if (
    !(error instanceof AnalysisOutputError) ||
    !error.cleanupOnly ||
    error.partialObservation === undefined
  )
    return undefined;
  // Only authenticated Evidence is recovered; otherwise the error stands.
  const parsed = recognizeEvidence(error.partialObservation);
  if (!parsed.ok || parsed.value === undefined) return undefined;
  const normalized = parsed.value.normalized_result;
  return isRecord(normalized) && normalized.completion_status !== "unknown"
    ? parsed.value
    : undefined;
};

/** Add one-shot reverse-engineering commands using the shared service layer. */
export const registerReverseEngineeringCommands = (
  cli: CliInstance,
  logger: Logger,
  environment: Readonly<NodeJS.ProcessEnv>,
  createService: typeof createReverseEngineeringService = createReverseEngineeringService,
): void => {
  const service = createService(environment);
  const fileInspection = contractNamed(
    REVERSE_ENGINEERING_TOOL_CONTRACTS,
    "inspect_with_radare2",
  );
  const inspectWithRadare2 = async (
    input: unknown,
    { signal, delivery }: ContractCommandContext,
  ) => {
    if (delivery === undefined)
      throw new Error("inspect_with_radare2 delivers Evidence");
    const result = await executeWithCleanup(
      service,
      signal,
      () => service.inspectWithRadare2(input, { signal }),
      "inspect_with_radare2",
    );
    return result.ok
      ? publishCliAnalysisEvidence(result, {
          operation: "inspect_with_radare2",
          signal,
          detail: delivery.detail,
          evidenceOutput: delivery.evidenceOutput,
          rerunRecoversResult: delivery.rerunRecoversResult,
        })
      : result.error;
  };
  registerContractCommand(
    cli,
    logger,
    fileInspection,
    {
      description:
        "Inspect headers, signatures, plists, Android manifests, embedded regions, disk images, deleted files, slack, compressed streams, YARA matches, classes, code, DWARF and types with radare2",
      inputBranches: {
        field: "operation",
        values: RADARE2_ARTIFACT_OPERATIONS,
      },
      positionals: ["path", "operation"],
      evidenceDelivery: true,
      fields: {
        path: { description: "Path to the local artifact to inspect." },
        operation: { description: "Select a radare2 file inspection." },
        address: {
          description: RADARE2_ADDRESS_DESCRIPTION,
        },
        symbol: {
          description:
            "Function address or flag for disassemble. Defaults to the initial seek.",
        },
      },
    },
    inspectWithRadare2,
  );
  registerContractCommand(
    cli,
    logger,
    fileInspection,
    {
      command: CLI_COMMANDS.listRadare2Architectures,
      description: "List architecture plugins loaded by radare2",
      inputBranches: { field: "operation", values: ["architectures"] },
      evidenceDelivery: true,
    },
    inspectWithRadare2,
  );
  registerContractCommand(
    cli,
    logger,
    contractNamed(
      REVERSE_ENGINEERING_TOOL_CONTRACTS,
      "execute_radare2_command",
    ),
    {
      description: "Execute one Radare2 command against a local artifact",
      positionals: ["path", "command"],
      fields: {
        path: { description: "Path to the local artifact to analyze." },
        command: { description: "One caller-selected Radare2 command." },
      },
    },
    async (input, { signal }) =>
      projectCliAnalysisResult(
        await executeWithCleanup(
          service,
          signal,
          () => service.executeRadare2Command(input, { signal }),
          "execute_radare2_command",
        ),
      ),
  );
  registerContractCommand(
    cli,
    logger,
    contractNamed(REVERSE_ENGINEERING_TOOL_CONTRACTS, "compare_with_radiff2"),
    {
      description: "Compare two local artifacts with radiff2",
      positionals: ["path_a", "path_b"],
      fields: {
        path_a: {
          description:
            "First local artifact to compare; Evidence digests cover this path.",
        },
        path_b: {
          description:
            "Second local artifact to compare; retained as the caller-selected path.",
        },
        operation: {
          description:
            "Comparison granularity: functions returns the -Cj -A function-level JSON diff, bytes returns the -A byte-level diff text.",
        },
      },
    },
    async (input, { signal }) =>
      projectCliAnalysisResult(
        await executeWithCleanup(
          service,
          signal,
          () => service.compareWithRadiff2(input, { signal }),
          "compare_with_radiff2",
        ),
      ),
  );
};
