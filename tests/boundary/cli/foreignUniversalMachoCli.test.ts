import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect } from "vitest";
import {
  CPU,
  fatImage,
  machoImage,
} from "../../../src/artifacts/apple/MachoImage.fixture.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";
import { cliTest } from "../../support/cli/cliFixture.js";

cliTest(
  "inventories a universal Mach-O whose only slice is foreign to the host",
  async ({ cli }) => {
    const directory = await createTestTempDirectory("rea-foreign-fat-cli-");
    const universal = join(directory, "universal");
    const cpu = process.arch === "arm64" ? CPU.x86_64 : CPU.arm64;
    const bytes = machoImage({ cpu });
    await writeFile(universal, fatImage([{ cpu, bytes }]));
    const environment = { REA_LOG_LEVEL: "silent" } as const;
    const result = await cli.run({
      arguments: ["inspect-artifact", universal, "--json"],
      environment,
    });
    expect(result.exitCode, result.stderr).toBe(0);
    expect(result.json).toMatchObject({
      subject: {
        identity: {
          selection: {
            kind: "universal-slice",
            cpu_type: cpu.type,
            offset: 4096,
            size: bytes.length,
          },
        },
      },
    });
    const slices = await cli.run({
      arguments: ["inspect-with-radare2", universal, "slices", "--json"],
      environment,
    });
    expect(slices.exitCode, slices.stderr).toBe(0);
    const output = slices.json as { normalized_result: { stdout: string } };
    expect(JSON.parse(output.normalized_result.stdout)).toMatchObject({
      bins: [{ offset: 4096, size: bytes.length }],
    });
  },
);
