import { createHash } from "node:crypto";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect, it } from "vitest";
import { buildManagedPeFixture } from "../../../src/dotnet/ManagedPe.fixture.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";
import { ownedOutput } from "../../support/reverseEngineeringCompositionFixtures.js";
import { TestReverseEngineeringService } from "../../support/reverseEngineeringService.js";
import {
  createReverseEngineeringMcpHarness,
  invokeWithLiveSignal,
  registerReverseEngineeringTools,
} from "../../support/reverseEngineeringMcpHarness.js";

it("keeps the MSIL and inferred C# for one method tied to the same assembly", async () => {
  const path = join(
    await createTestTempDirectory("r2rea-managed-mcp-"),
    "fixture.dll",
  );
  const bytes = buildManagedPeFixture();
  const sha256 = createHash("sha256").update(bytes).digest("hex");
  await writeFile(path, bytes);
  const { server, handler } = createReverseEngineeringMcpHarness();
  const method = "0x402051";
  const cil = JSON.stringify({ ops: [{ opcode: "ret" }] });
  const csharp = "public static void Main() {}";
  const service = new TestReverseEngineeringService({
    runOwned: async ({ arguments: argv }) => {
      if (argv.includes("-v"))
        return ownedOutput("radare2 6.2.7 @ darwin-arm-64");
      expect(argv.at(-1)).toBe(path);
      if (argv.includes("aaa;pdfj @ " + method)) return ownedOutput(cil);
      expect(argv).toContain("aaa;pdqe.lang=csharp;pdq @ " + method);
      return ownedOutput(csharp);
    },
  });
  registerReverseEngineeringTools(server, service);
  const invoke = handler("inspect_with_radare2");
  for (const [selection, stdout] of [
    [{ operation: "disassemble", symbol: method }, cil],
    [{ operation: "csharp_method", address: method }, csharp],
  ] as const) {
    const response = await invokeWithLiveSignal(invoke, { path, ...selection });
    expect(response).toMatchObject({
      structuredContent: {
        subject: { identity: { sha256 } },
        provider: { id: "radare2" },
        normalized_result: { stdout, output_truncated: false },
      },
    });
  }
});

it("reports an unavailable pdq command even when radare2 exits successfully", async () => {
  const { server, handler } = createReverseEngineeringMcpHarness();
  const stderr = "ERROR: Invalid pd subcommand\n";
  const service = new TestReverseEngineeringService({
    runOwned: async () => ownedOutput("", stderr),
  });
  registerReverseEngineeringTools(server, service);
  const response = await invokeWithLiveSignal(handler("inspect_with_radare2"), {
    operation: "csharp_method",
    address: "0x402051",
    path: "package.json",
  });
  expect(response).toMatchObject({
    structuredContent: {
      normalized_result: {
        completion_status: "rejected",
        exit_code: 0,
        stderr,
        refusal: { reason: "invalid_statement", line: stderr.trim() },
      },
    },
  });
});
