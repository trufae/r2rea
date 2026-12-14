import { join } from "node:path";
import { writeFile } from "node:fs/promises";

import { describe, expect } from "vitest";

import { inspectionImage } from "../../../src/native/NativeMachoInspection.fixture.js";
import { commandObservationSchema } from "../../../src/domain/commandObservation.js";
import { parseEvidence } from "../../../src/domain/evidence.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";
import { connectLocalToolsMcp } from "../../fixtures/localToolsMcp.js";
import { cliTest } from "../../support/cli/cliFixture.js";

describe("radare2 Mach-O inspection", () => {
  cliTest(
    "distinguishes a missing LC_UUID from an observed UUID through the CLI and MCP",
    async ({ cli }) => {
      const directory = await createTestTempDirectory("r2rea-macho-uuid-");
      const { call } = await connectLocalToolsMcp({ HOME: directory });
      const uuid = "0123456789abcdef0123456789abcdef";
      for (const [name, uuids] of [
        ["missing", []],
        ["present", [uuid]],
      ] as const) {
        const path = join(directory, name);
        const bytes = Buffer.alloc(8192);
        bytes.set(inspectionImage({ uuids }));
        await writeFile(path, bytes);
        const result = await cli.run({
          arguments: ["inspect-with-radare2", path, "macho_uuid", "--json"],
          environment: { REA_LOG_LEVEL: "silent" },
        });
        expect(result.exitCode, result.stdout + result.stderr).toBe(0);
        const observed = commandObservationSchema.parse(
          parseEvidence(result.json).normalized_result,
        );
        expect(observed.stdout.trim()).toBe(uuids[0] ?? "");
        const response = await call("inspect_with_radare2", {
          path,
          operation: "code_signature",
        });
        expect(response.isError, JSON.stringify(response)).not.toBe(true);
        const capture = commandObservationSchema.parse(
          parseEvidence(response.structuredContent).normalized_result,
        );
        const signature = JSON.parse(capture.stdout) as {
          uuid?: string;
          signing?: string;
        };
        if (signature.signing !== undefined) {
          expect(signature.signing).toBe("unsigned");
          expect(signature.uuid).toBe(uuids[0]);
        }
      }
    },
  );
});
