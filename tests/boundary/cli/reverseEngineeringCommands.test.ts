import { cliCommand } from "../../../src/cli/commandRegistry.js";
import { createCommandCli } from "../../support/cli/commandCli.js";
import { unknownTarget } from "../../../src/domain/targetIdentity.js";
import pino from "pino";
import { z } from "zod";
import { afterEach, expect, it, vi } from "vitest";
import { rm } from "node:fs/promises";

import { registerReverseEngineeringCommands } from "../../../src/cli/reverseEngineeringCommands.js";
import {
  CLI_COMMANDS,
  cliCommandFor,
} from "../../../src/contracts/cliCommandNames.js";
import {
  AnalysisCancelledError,
  AnalysisTimeoutError,
  AnalysisOutputError,
} from "../../../src/domain/analysisErrorCore.js";
import {
  createEvidence,
  evidenceSchema,
} from "../../../src/domain/evidence.js";
import { err, ok } from "../../../src/domain/result.js";
import { ProviderCleanupError } from "../../../src/domain/providerCleanupError.js";
import { closeOwnedDebuggerSessions } from "../../../src/process/ownedDebuggerSession.js";
import { ReverseEngineeringService as CoreReverseEngineeringService } from "../../../src/application/reverse/ReverseEngineeringService.js";
import { createReverseEngineeringCommandPort } from "../../../src/composition/reverseEngineering.js";
import { OwnedCommandFailure } from "../../../src/process/OwnedCommand.js";
import type { ProviderProcessSupervisor } from "../../../src/process/ProviderProcess.js";
import {
  createArtifact,
  providerSnapshot,
} from "../../support/reverseEngineeringCompositionFixtures.js";
import type { CliInstance } from "../../../src/cli/types.js";
import type { ReverseEngineeringService } from "../../../src/application/reverse/ReverseEngineeringService.js";
import { releaseOwnedCleanup } from "../../support/cleanupRelease.js";
import { findsNoExecutable } from "../../support/reverseEngineeringService.js";

const originalExitCode = process.exitCode;

afterEach(() => {
  process.exitCode = originalExitCode;
});

const observation = (completionStatus: "complete" | "unknown") =>
  createEvidence(
    unknownTarget("not-observed"),
    { id: "gnu.fileInspection", name: "Radare2", version: null },
    {
      predicateType: "rea.reverse-engineering.command-observation",
      operation: "inspect_with_radare2",
      parameters: { operation: "file_headers" },
      result: { completion_status: completionStatus },
      rawResult: { completion_status: completionStatus },
    },
  );

const runFileInspection = async (
  service: Partial<ReverseEngineeringService>,
  path = "/tmp/sample",
  selection: {
    operation?: string;
    symbol?: string;
    commandTimeoutMs?: number;
    maxOutputBytes?: number;
  } = {},
) => {
  const cli = createCommandCli();
  registerReverseEngineeringCommands(
    cli,
    pino({ enabled: false }),
    {},
    undefined,
    () => service as ReverseEngineeringService,
  );
  const command = cliCommand(
    cli,
    cliCommandFor("inspect_with_radare2"),
  )?.definition;
  if (command === undefined)
    throw new Error("fileInspection CLI command was not registered");
  return command.run({
    structuredOutput: false,
    stdoutIsTerminal: false,
    args: { path, operation: selection.operation ?? "file_headers" },
    options: {
      followDebugLinks: false,
      ...(selection.symbol === undefined ? {} : { symbol: selection.symbol }),
      ...(selection.maxOutputBytes === undefined
        ? {}
        : { maxOutputBytes: selection.maxOutputBytes }),
      ...(selection.commandTimeoutMs === undefined
        ? {}
        : { commandTimeoutMs: selection.commandTimeoutMs }),
    },
  });
};

it("forwards the selected native symbol to the shared workflow", async () => {
  const inspectWithRadare2 = vi.fn(async (_input: unknown) =>
    ok(observation("complete")),
  );
  await runFileInspection(
    { inspectWithRadare2, close: async () => undefined },
    "/tmp/sample",
    { operation: "disassemble", symbol: "_Z3foov@@VERSION_1" },
  );
  expect(inspectWithRadare2.mock.calls[0]?.[0]).toEqual({
    path: "/tmp/sample",
    operation: "disassemble",
    symbol: "_Z3foov@@VERSION_1",
  });
});

it("forwards selected fileInspection resource budgets and preserves omission", async () => {
  const inspectWithRadare2 = vi.fn(async (_input: unknown) =>
    ok(observation("complete")),
  );
  const service = { inspectWithRadare2, close: async () => undefined };
  await runFileInspection(service, "/tmp/sample", {
    commandTimeoutMs: 5_000,
    maxOutputBytes: 1234,
  });
  expect(inspectWithRadare2.mock.calls[0]?.[0]).toEqual({
    path: "/tmp/sample",
    operation: "file_headers",
    command_timeout_ms: 5_000,
    max_output_bytes: 1234,
  });
  await runFileInspection(service, "/tmp/sample");
  expect(inspectWithRadare2.mock.calls[1]?.[0]).toEqual({
    path: "/tmp/sample",
    operation: "file_headers",
  });
});

it("lists fileInspection architectures without inventing an artifact path", async () => {
  const evidence = observation("complete");
  const inspectWithRadare2 = vi.fn(async (_input: unknown) => ok(evidence));

  const cli = createCommandCli();
  registerReverseEngineeringCommands(
    cli,
    pino({ enabled: false }),
    {},
    undefined,
    () =>
      ({
        inspectWithRadare2,
        close: vi.fn(async () => undefined),
      }) as unknown as ReverseEngineeringService,
  );
  const command = cliCommand(
    cli,
    CLI_COMMANDS.listRadare2Architectures,
  )?.definition;
  if (command === undefined)
    throw new Error("architecture command was not registered");

  const result = await command.run({
    structuredOutput: false,
    stdoutIsTerminal: false,
    args: {},
    options: { detail: "complete" },
  });

  expect(result).toEqual(evidence);
  expect(inspectWithRadare2).toHaveBeenCalledWith(
    { operation: "architectures" },
    expect.objectContaining({ signal: expect.any(AbortSignal) }),
  );
  const artifactCommand = cliCommand(
    cli,
    cliCommandFor("inspect_with_radare2"),
  )?.definition;
  expect(
    artifactCommand?.args?.safeParse({
      path: "/tmp/sample",
      operation: "dwarf",
    }).success,
  ).toBe(true);
  expect(
    artifactCommand?.args?.safeParse({
      path: "/tmp/sample",
      operation: "architectures",
    }).success,
  ).toBe(false);
});

it("promotes only complete production cleanup-only Evidence after CLI cleanup retry", async () => {
  const { directory, path } = await createArtifact();
  const owner = {
    stop: vi.fn(async () => ({ status: "verified-cleanup" as const })),
  } as unknown as ProviderProcessSupervisor;
  const service = new CoreReverseEngineeringService({
    commands: createReverseEngineeringCommandPort({}),
    processes: {
      lookup: findsNoExecutable,
      runOwned: vi.fn(async () => {
        throw new OwnedCommandFailure(
          "process",
          "Cleanup after process completion was incomplete.",
          providerSnapshot(),
          "provider process still running",
          undefined,
          ["owned-run"],
          owner,
        );
      }),
    },
  });
  const inspect = service.inspectWithRadare2.bind(service);
  let producedCleanupFailure: AnalysisOutputError | undefined;
  let cleanupIncompleteBeforeClose: boolean | undefined;
  let completionBeforeClose: unknown;
  vi.spyOn(service, "inspectWithRadare2").mockImplementation(
    async (...args) => {
      const result = await inspect(...args);
      if (!result.ok && result.error instanceof AnalysisOutputError) {
        producedCleanupFailure = result.error;
        cleanupIncompleteBeforeClose = result.error.cleanupIncomplete;
        const partialEvidence = evidenceSchema.safeParse(
          result.error.partialObservation,
        );
        if (partialEvidence.success)
          completionBeforeClose = partialEvidence.data.normalized_result;
      }
      return result;
    },
  );

  try {
    const result = await runFileInspection(service, path);

    expect(result).toMatchObject({
      provider: { id: "radare2" },
      normalized_result: { completion_status: "complete" },
    });
    expect(producedCleanupFailure?.cleanupOnly).toBe(true);
    expect(cleanupIncompleteBeforeClose).toBe(true);
    expect(completionBeforeClose).toMatchObject({
      completion_status: "complete",
    });
    expect(producedCleanupFailure).toMatchObject({
      cleanupIncomplete: false,
      cleanup: { resources: ["owned-run"] },
      partialObservation: {
        normalized_result: { completion_status: "complete" },
      },
    });
    expect(owner.stop).toHaveBeenCalledOnce();
  } finally {
    await service.close().catch(() => undefined);
    await rm(directory, { recursive: true, force: true });
  }
});

it("preserves an operation timeout and unknown partial Evidence after cleanup retry", async () => {
  const { directory, path } = await createArtifact();
  const owner = {
    stop: vi.fn(async () => ({ status: "verified-cleanup" as const })),
  } as unknown as ProviderProcessSupervisor;
  const service = new CoreReverseEngineeringService({
    commands: createReverseEngineeringCommandPort({}),
    processes: {
      lookup: findsNoExecutable,
      runOwned: vi.fn(async () => {
        throw new OwnedCommandFailure(
          "timeout",
          "Provider command timed out.",
          providerSnapshot({ exitCode: null }),
          "provider process still running",
          undefined,
          ["owned-run"],
          owner,
        );
      }),
    },
  });
  let timeout: AnalysisTimeoutError | undefined;
  const inspect = service.inspectWithRadare2.bind(service);
  vi.spyOn(service, "inspectWithRadare2").mockImplementation(
    async (...args) => {
      const result = await inspect(...args);
      if (!result.ok && result.error instanceof AnalysisTimeoutError)
        timeout = result.error;
      return result;
    },
  );

  try {
    const result = await runFileInspection(service, path);

    expect(result).toMatchObject({
      code: "provider_timeout",
      details: {
        partial_observation: {
          normalized_result: { completion_status: "unknown" },
        },
      },
    });
    expect(timeout).toBeInstanceOf(AnalysisTimeoutError);
    expect(timeout?.cleanupIncomplete).toBe(false);
    expect(owner.stop).toHaveBeenCalledOnce();
    // The service names the contract field; the CLI adds the flag that sets it.
    expect(timeout?.limit).toMatchObject({
      control_kind: "parameter",
      parameter: "command_timeout_ms",
    });
    expect(
      JSON.stringify((result as { remediation?: unknown }).remediation),
    ).not.toContain("--");
    expect(result).toMatchObject({
      details: {
        limit: {
          parameter: "command_timeout_ms",
          cli_flag: "--command-timeout-ms",
        },
      },
    });
  } finally {
    await service.close().catch(() => undefined);
    await rm(directory, { recursive: true, force: true });
  }
});

it("preserves an independent timeout after cleanup succeeds", async () => {
  const evidence = observation("unknown");
  const error = new AnalysisTimeoutError("inspect_with_radare2", 1_000, {
    cleanup: { reason: "first stop incomplete", resources: ["owned-run"] },
    partialObservation: evidence,
  });
  const service = {
    inspectWithRadare2: vi.fn(async () => err(error)),
    close: vi.fn(async () => {
      releaseOwnedCleanup(error);
    }),
  };

  const result = await runFileInspection(service);

  expect(result).toMatchObject({
    code: "provider_timeout",
    details: {
      partial_observation: {
        normalized_result: { completion_status: "unknown" },
      },
    },
  });
  expect(error.cleanupIncomplete).toBe(false);
  expect((result as { details: unknown }).details).not.toHaveProperty(
    "cleanup",
  );
});

it("does not project cancellation cleanup as incomplete after a successful retry", async () => {
  const error = new AnalysisCancelledError("inspect_with_radare2", {
    cleanup: { reason: "first stop incomplete", resources: ["owned-run"] },
    partialObservation: observation("unknown"),
  });
  const service = {
    inspectWithRadare2: vi.fn(async () => err(error)),
    close: vi.fn(async () => {
      releaseOwnedCleanup(error);
    }),
  };

  const result = await runFileInspection(service);

  expect(error.cleanupIncomplete).toBe(false);
  expect(result).toMatchObject({
    code: "cancelled",
    details: { cleanup: "complete" },
  });
});

it("returns cancellation with the completed observation when the caller interrupts service close", async () => {
  const evidence = observation("complete");
  const service = {
    inspectWithRadare2: vi.fn(async () => ok(evidence)),
    close: vi.fn(async () => {
      process.emit("SIGINT");
    }),
  };

  const result = await runFileInspection(service);

  expect(result).toMatchObject({
    code: "cancelled",
    details: { partial_observation: evidence },
  });
  expect(process.exitCode).toBe(130);
});

const failFileInspectionClose = async () => {
  throw new ProviderCleanupError(
    "radare2",
    ["owned-run"],
    { reason: "process cleanup remains incomplete" },
    { operation: "inspect_with_radare2" },
  );
};

it("retains completed fileInspection Evidence when final cleanup fails", async () => {
  const evidence = observation("complete");
  const result = await runFileInspection({
    inspectWithRadare2: async () => ok(evidence),
    close: failFileInspectionClose,
  });

  expect(result).toMatchObject({
    code: "cleanup_incomplete",
    details: {
      resources: ["owned-run"],
      partial_observation: evidence,
    },
  });
});

it("retains an unexpected operation failure and an independent cleanup failure", async () => {
  const result = await runFileInspection({
    inspectWithRadare2: async () => {
      throw new AnalysisTimeoutError("inspect_with_radare2", 1_000);
    },
    close: failFileInspectionClose,
  });

  expect(result).toMatchObject({
    code: "cleanup_incomplete",
    category: "timeout",
    details: {
      diagnostics: {
        primary_error: { code: "provider_timeout" },
        cleanup_error: { details: { resources: ["owned-run"] } },
      },
    },
  });
});

/** The one-shot command reports the retained debugger and why its stop is unconfirmed. */
