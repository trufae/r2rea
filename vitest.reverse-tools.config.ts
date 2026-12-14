import { defineConfig } from "vitest/config";

const REVERSE_TOOL_MODULES = [
  "src/application/reverse/ReverseEngineeringService.ts",
  "src/application/binary/BinarySession.ts",
  "src/objdump/ObjdumpCommand.ts",
  "src/process/ExecFileOutput.ts",
  "src/server/externalMutationToolHandler.ts",
  "src/server/serviceToolBindings.ts",
  "src/server/debuggerToolBindings.ts",
  "src/server/externalMutationAdmission.ts",
  "src/server/createServer.ts",
  "src/radare2/Radare2Command.ts",
];

export default defineConfig({
  test: {
    include: [
      "tests/composition/analysis-sessions/binarySession.test.ts",
      "tests/boundary/filesystem/directAnalysisSnapshotReplay.test.ts",
      "tests/boundary/mcp/reverseEngineeringEnvironmentMcp.test.ts",
      "tests/boundary/mcp/reverseEngineeringPartialMcp.test.ts",
      "tests/boundary/mcp/workflowSnapshotReplayMcp.test.ts",
      "tests/composition/reverseEngineering.test.ts",
      "tests/composition/reverseEngineeringAdmission.test.ts",
      "tests/composition/reverseEngineeringEdgeCases.test.ts",
      "tests/boundary/cli/reverseEngineeringCommands.test.ts",
      "tests/composition/reverseEngineeringCancellation.test.ts",
      "src/process/ExecFileOutput.test.ts",
    ],
    pool: "forks",
    maxWorkers: 2,
    retry: 0,
    testTimeout: 60_000,
    runner: "./tests/processOwnershipRunner.ts",
    coverage: {
      enabled: false,
      provider: "v8",
      reportsDirectory: "coverage/reverse-tools",
      include: REVERSE_TOOL_MODULES,
      reporter: ["text", "text-summary", "json"],
    },
  },
});
