import { chmod, writeFile } from "node:fs/promises";
import { join } from "node:path";

import { expect } from "vitest";

import { analysisErrorProjectionSchema } from "../../../src/domain/analysisErrorProjectionSchema.js";
import { REVERSE_ENGINEERING_TOOL_CONTRACTS } from "../../../src/contracts/reverseEngineeringToolContracts.js";
import { radare2InputSchema } from "../../../src/domain/reverseEngineering.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";
import { cliTest } from "../../support/cli/cliFixture.js";

cliTest(
  "reports missing and directory fileInspection inputs with structured reasons",
  async ({ cli }) => {
    const root = await createTestTempDirectory(
      "rea-fileInspection-invalid-target-",
    );
    const missing = join(root, "missing.bin");
    const directory = root;

    for (const [path, expectedReason] of [
      [missing, "not found"],
      [directory, "not a regular file"],
    ] as const) {
      const result = await cli.run({
        arguments: [
          "inspect-with-radare2",
          path,
          "symbols",
          "--format",
          "json",
        ],
        cwd: root,
      });
      expect(result.exitCode).toBe(1);
      expect(analysisErrorProjectionSchema.safeParse(result.json).success).toBe(
        true,
      );
      expect(result.json).toMatchObject({
        code: "invalid_request",
        category: "invalid_input",
        retryable: false,
        message: expect.stringContaining(path),
        details: {
          operation: "inspect_with_radare2",
          issues: [
            {
              path: ["path"],
              reason: "invalid_value",
              message: expect.stringContaining(expectedReason),
            },
          ],
        },
      });
    }
  },
);

cliTest(
  "passes Radare2 decoder and map flags before the artifact",
  async ({ cli }) => {
    const root = await createTestTempDirectory("rea-radare2-load-flags-");
    const provider = join(root, "argv-radare2");
    const artifact = join(root, "flash.bin");
    await writeFile(artifact, "flash");
    await writeFile(
      provider,
      `#!${process.execPath}\nprocess.stdout.write(JSON.stringify(process.argv.slice(2)));\n`,
    );
    await chmod(provider, 0o755);
    const result = await cli.run({
      arguments: [
        "execute-radare2-command",
        artifact,
        "oml",
        "--asm-arch",
        "riscv",
        "--asm-bits",
        "32",
        "--asm-cpu",
        "rv32imc",
        "--base-address",
        "0x42000000",
        "--format",
        "json",
      ],
      cwd: root,
      environment: { REA_R2_COMMAND: provider },
    });
    expect(result.exitCode, result.stderr).toBe(0);
    const radare2Contract = REVERSE_ENGINEERING_TOOL_CONTRACTS.find(
      (contract) => contract.name === "execute_radare2_command",
    );
    if (radare2Contract === undefined)
      throw new Error("execute_radare2_command contract is missing");
    const evidence = radare2Contract.outputSchema.parse(result.json);
    const argv = [
      "-N",
      "-q",
      "-e",
      "scr.color=0",
      "-e",
      "scr.utf8=0",
      "-a",
      "riscv",
      "-b",
      "32",
      "-e",
      "asm.cpu=rv32imc",
      "-n",
      "-m",
      "0x42000000",
      "-c",
      "oml",
      artifact,
    ];
    expect(JSON.parse(evidence.normalized_result.stdout)).toEqual(argv);
    expect(evidence.parameters).toMatchObject({
      asm_arch: "riscv",
      asm_bits: 32,
      asm_cpu: "rv32imc",
      base_address: "0x42000000",
      command_arguments: argv,
    });
  },
);

cliTest(
  "reports the rejected Radare2 command before inspecting the target",
  async ({ cli }) => {
    const root = await createTestTempDirectory("rea-radare2-invalid-command-");
    const result = await cli.run({
      arguments: [
        "execute-radare2-command",
        join(root, "unopened.bin"),
        "iI\nq",
        "--format",
        "json",
      ],
      cwd: root,
    });
    expect(result.exitCode).toBe(1);
    // The argument takes the contract's own field, so argv parsing refuses it.
    expect(result.json).toMatchObject({
      code: "VALIDATION_ERROR",
      fieldErrors: [
        { path: "command", message: "A single command line is required" },
      ],
    });
  },
);

cliTest(
  "rejects a Radare2 width that no arch plugin declares",
  async ({ cli }) => {
    const root = await createTestTempDirectory("rea-radare2-invalid-bits-");
    const artifact = join(root, "flash.bin");
    await writeFile(artifact, "flash");
    const result = await cli.run({
      arguments: [
        "execute-radare2-command",
        artifact,
        "e asm.bits",
        "--asm-arch",
        "arm",
        "--asm-bits",
        "17",
        "--format",
        "json",
      ],
      cwd: root,
      environment: { REA_R2_COMMAND: join(root, "no-radare2") },
    });
    // Radare2 would apply 17 on ARM and decode as ARM32. REA rejects it before
    // it looks for Radare2.
    expect(result.exitCode).toBe(1);
    expect(result.json).toMatchObject({
      code: "VALIDATION_ERROR",
      fieldErrors: [expect.objectContaining({ path: "asmBits" })],
    });
    // The message lists the admitted widths, taken from the owning contract;
    // its wording is not part of the contract.
    const [fieldError] = (
      result.json as { fieldErrors: readonly { message: string }[] }
    ).fieldErrors;
    expect(fieldError!.message.match(/\d+/gu)?.map(Number)).toEqual([
      ...radare2InputSchema.shape.asm_bits.unwrap().values,
    ]);
  },
);
