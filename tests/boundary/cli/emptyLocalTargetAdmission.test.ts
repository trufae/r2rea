import { createCommandCli } from "../../support/cli/commandCli.js";
import { expect, it, vi } from "vitest";
import { serveInProcessCli } from "../../support/cli/serveInProcessCli.js";
import { registerInventoryCommands } from "../../../src/cli/artifactCommands.js";
import { registerCoreBinaryCommands } from "../../../src/cli/coreBinaryCommands.js";
import { registerCoreNativeCommands } from "../../../src/cli/coreNativeCommands.js";
import { silentLogger } from "../../../src/logger.js";

const registry = () => {
  const failure = {
    ok: false as const,
    error: { code: "invalid_request", message: "Admitted target control" },
  };
  const run = () =>
    vi.fn(async (_path: string, ..._rest: unknown[]) => failure);
  const runDirectAnalysis = run();
  const runProviderAnalysis = run();
  const cli = createCommandCli();
  registerInventoryCommands(cli, silentLogger, runProviderAnalysis);
  registerCoreBinaryCommands(cli, silentLogger, runDirectAnalysis, {});
  registerCoreNativeCommands(cli, silentLogger, runDirectAnalysis);
  const serve = async (argv: readonly string[]): Promise<unknown> => {
    const { stdout } = await serveInProcessCli(cli, [...argv, "--json"]);
    return JSON.parse(stdout);
  };
  return {
    serve,
    runs: [runDirectAnalysis, runProviderAnalysis],
  };
};

// Each command with its other required arguments; the target comes first.
const commands: readonly (readonly string[])[] = [
  ["inspect-artifact"],
  ["extract-artifact"],
  ["inspect"],
  ["decompile", "main"],
  ["xrefs", "0x1000"],
  ["trace", "feature"],
  ["function", "0x1000"],
  ["instructions", "0x1000"],
  ["search", "name"],
  ["inspect-native-load-image"],
  ["read-bytes", "0x1000"],
  ["address-to-file-offset", "0x1000"],
  ["trace-native-values", "main"],
  ["inspect-native-instruction", "0x1000"],
  ["resolve-native-call-targets", "0x1000"],
  ["inspect-native-api", "0x1000"],
  ["list-procedures"],
  ["procedure-references", "main"],
  [
    "inspect-procedure-hardware-instructions",
    "main",
    "--hardware-architecture",
    "arm",
  ],
];

it.each(commands)(
  "rejects an empty or NUL %s target before resolution and admits explicit .",
  async (command, ...rest) => {
    const { serve, runs } = registry();
    // docs/getting-started/cli.md: an empty string never selects the working directory.
    expect(await serve([command, "", ...rest])).toMatchObject({
      code: "VALIDATION_ERROR",
      fieldErrors: [
        expect.objectContaining({ path: "path", code: "too_small" }),
      ],
    });
    expect(await serve([command, "target\x00name", ...rest])).toMatchObject({
      code: "VALIDATION_ERROR",
      fieldErrors: [
        expect.objectContaining({ path: "path", code: "invalid_format" }),
      ],
    });
    for (const run of runs) expect(run).not.toHaveBeenCalled();
    await serve([command, ".", ...rest]);
    expect(runs.flatMap((run) => run.mock.calls.map(([path]) => path))).toEqual(
      ["."],
    );
  },
);

it("rejects an empty or NUL --snapshot option before analysis", async () => {
  const { serve, runs } = registry();
  expect(await serve(["inspect", ".", "--snapshot", ""])).toMatchObject({
    code: "VALIDATION_ERROR",
    fieldErrors: [
      expect.objectContaining({ path: "snapshot", code: "too_small" }),
    ],
  });
  expect(
    await serve(["inspect", ".", "--snapshot", "snap\x00shot"]),
  ).toMatchObject({
    code: "VALIDATION_ERROR",
    fieldErrors: [
      expect.objectContaining({ path: "snapshot", code: "invalid_format" }),
    ],
  });
  for (const run of runs) expect(run).not.toHaveBeenCalled();
});
