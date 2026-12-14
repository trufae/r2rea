import { cliCommand } from "../../../src/cli/commandRegistry.js";
import { createCommandCli } from "../../support/cli/commandCli.js";
import { z } from "zod";
import pino from "pino";
import { readFile, readdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect, it, onTestFinished, vi } from "vitest";
import { registerReverseEngineeringCommands } from "../../../src/cli/reverseEngineeringCommands.js";
import type { CliInstance } from "../../../src/cli/types.js";
import {
  CLI_COMMANDS,
  cliCommandFor,
} from "../../../src/contracts/cliCommandNames.js";
import { parseEvidence, evidenceSchema } from "../../../src/domain/evidence.js";
import { parseEvidenceBundle } from "../../../src/domain/evidenceBundle.js";
import { OwnedStagedOutput } from "../../../src/filesystem/OwnedStagedOutput.js";
import { TestReverseEngineeringService } from "../../support/reverseEngineeringService.js";
import { ownedOutput } from "../../support/reverseEngineeringCompositionFixtures.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";

const kinds = ["fileInspection", "architectures"] as const;
const fixture = async (kind: (typeof kinds)[number]) => {
  const directory = await createTestTempDirectory("rea-command-delivery-");
  const path = join(directory, "input.bin");
  await writeFile(path, "local CLI publication fixture");
  const runProvider = vi.fn(async () =>
    ownedOutput("opaque provider output\n", "provider diagnostic\n"),
  );
  const service = new TestReverseEngineeringService({
    environment: {},
    runOwned: runProvider,
  });
  const closeService = vi.spyOn(service, "close");
  const cli = createCommandCli();
  registerReverseEngineeringCommands(
    cli as unknown as CliInstance,
    pino({ enabled: false }),
    {},
    () => service,
  );
  onTestFinished(() => service.close());
  const commandName =
    kind === "fileInspection"
      ? cliCommandFor("inspect_with_radare2")
      : CLI_COMMANDS.listRadare2Architectures;
  const command = cliCommand(cli, commandName)?.definition;
  if (command === undefined) throw new Error("CLI command was not registered");
  // A command without positionals registers no argument schema.
  const argsSchema: unknown = Reflect.get(command, "args") ?? z.object({});
  const optionsSchema = Reflect.get(command, "options");
  const execute = Reflect.get(command, "run");
  if (
    !(argsSchema instanceof z.ZodObject) ||
    !(optionsSchema instanceof z.ZodObject) ||
    typeof execute !== "function"
  )
    throw new Error("Missing CLI command schemas or callback");
  const args =
    kind === "fileInspection" ? { path, operation: "file_headers" } : {};
  const invoke = async (options: Record<string, unknown>): Promise<unknown> =>
    execute({
      args: argsSchema.parse(args),
      structuredOutput: false,
      stdoutIsTerminal: false,
      options: optionsSchema.parse(options),
    });
  return {
    directory,
    invoke,
    runProvider,
    closeService,
  };
};

it.each(kinds)(
  "publishes %s summaries with exact complete parents",
  async (kind) => {
    const f = await fixture(kind);
    const destination = join(f.directory, "complete.json");
    const output = z
      .object({
        summary: evidenceSchema,
        evidence_bundle: z.object({ path: z.string(), bytes: z.number() }),
      })
      .parse(
        await f.invoke({ detail: "summary", evidence_output: destination }),
      );
    const selected = parseEvidence(output.summary);
    const serialized = await readFile(destination, "utf8");
    const bundle = JSON.parse(serialized);
    expect(output.evidence_bundle.bytes).toBe(Buffer.byteLength(serialized));
    expect(bundle.records).toHaveLength(1);
    const parent = parseEvidence(bundle.records[0]);
    expect(parent.raw_result).toBeNull();
    expect(selected.normalized_result).toMatchObject({
      parent_evidence_id: parent.evidence_id,
      source_parameters: parent.parameters,
      source_provider: parent.provider,
    });
    expect(selected.raw_result).toBeNull();
    expect(output.evidence_bundle.path).toBe(destination);
    const { stdout, stderr, ...facts } = z
      .object({ stdout: z.string(), stderr: z.string() })
      .passthrough()
      .parse(parent.normalized_result);
    expect(selected.normalized_result).toMatchObject({
      summary: {
        ...facts,
        available_counts: {
          stdout_utf16_units: stdout.length,
          stderr_utf16_units: stderr.length,
        },
      },
    });
    expect(f.runProvider).toHaveBeenCalledOnce();
    expect(f.closeService).toHaveBeenCalledOnce();
    if (kind !== "fileInspection") {
      expect(parent.subject.identity.kind).toBe("unknown");
      expect(selected.subject.identity.kind).toBe("unknown");
      expect(selected.normalized_result).toMatchObject({ artifact: null });
    }
  },
);

it.each(kinds)(
  "rejects %s summary without a destination before provider work",
  async (kind) => {
    const f = await fixture(kind);
    const output = await f.invoke({ detail: "summary" });
    expect(output).toMatchObject({ code: "invalid_request" });
    expect(JSON.stringify(output)).toContain("evidence_output");
    expect(f.runProvider).not.toHaveBeenCalled();
  },
);

it.each(kinds)(
  "preserves an existing %s destination and reports publication failure with source Evidence",
  async (kind) => {
    const f = await fixture(kind);
    const destination = join(f.directory, "existing.json");
    const original = Buffer.from("caller-selected content\n");
    await writeFile(destination, original);
    const output = await f.invoke({
      detail: "summary",
      evidence_output: destination,
    });
    expect(Buffer.compare(await readFile(destination), original)).toBe(0);
    expect(output).toHaveProperty("code");
    expect(output).not.toHaveProperty("summary");
    expect(output).toHaveProperty("details.partial_observation.evidence_id");
    expect(f.closeService).toHaveBeenCalledOnce();
  },
);

const interruptAt = (method: "assertReadyForPublication" | "close"): void => {
  const original = OwnedStagedOutput.prototype[method];
  const seam = vi
    .spyOn(OwnedStagedOutput.prototype, method)
    .mockImplementationOnce(async function (
      this: OwnedStagedOutput,
      ...arguments_: Parameters<OwnedStagedOutput[typeof method]>
    ) {
      await Reflect.apply(original, this, arguments_);
      process.emit("SIGINT");
    });
  onTestFinished(() => {
    seam.mockRestore();
    process.exitCode = undefined;
  });
};

it.each(kinds)(
  "keeps the committed %s receipt when SIGINT arrives during final staging cleanup",
  async (kind) => {
    const f = await fixture(kind);
    const destination = join(f.directory, "complete.json");
    interruptAt("close");
    const output = await f.invoke({
      detail: "summary",
      evidence_output: destination,
    });
    expect(process.exitCode).toBe(130);
    const serialized = await readFile(destination, "utf8");
    const parent = parseEvidenceBundle(JSON.parse(serialized)).records[0]!;
    expect(output).toMatchObject({
      code: "cancelled",
      details: {
        diagnostics: {
          evidence_bundle: {
            path: destination,
            bytes: Buffer.byteLength(serialized),
          },
        },
        partial_observation: {
          evidence_links: [parent.evidence_id],
          normalized_result: { parent_evidence_id: parent.evidence_id },
        },
      },
    });
    expect(await readdir(f.directory)).not.toContainEqual(
      expect.stringMatching(/^\.rea-write-/u),
    );
  },
);

it.each(kinds)(
  "publishes no %s bundle or receipt when SIGINT arrives before commit",
  async (kind) => {
    const f = await fixture(kind);
    const destination = join(f.directory, "complete.json");
    interruptAt("assertReadyForPublication");
    const output = await f.invoke({
      detail: "summary",
      evidence_output: destination,
    });
    expect(process.exitCode).toBe(130);
    expect(output).toMatchObject({ code: "cancelled" });
    expect(output).not.toHaveProperty("details.diagnostics");
    expect(JSON.stringify(output)).not.toContain(destination);
    expect(output).toHaveProperty("details.partial_observation.raw_result");
    expect(await readdir(f.directory)).toEqual(["input.bin"]);
  },
);
