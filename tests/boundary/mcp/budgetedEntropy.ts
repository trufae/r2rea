import { vi } from "vitest";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import * as entropy from "../../../src/composition/binaryDiagnostics/byteEntropy.js";
import type { Evidence } from "../../../src/domain/evidence.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";
import { Client, InMemoryTransport } from "@modelcontextprotocol/client";
import { onTestFinished } from "vitest";
import type { AnalysisError } from "../../../src/domain/analysisErrorBase.js";
import type { Result } from "../../../src/domain/result.js";
import { createServer } from "../../../src/server/createServer.js";
import { createTestBinarySession } from "../../fixtures/binarySession.js";
import { createMcpSchemaValidation } from "../../fixtures/mcpSchemaValidation.js";

/** Use locally computed observations for budget and partial-result delivery tests. */
export const connectBudgetedEntropy = async (
  name: string,
  inspect: (evidence: Evidence) => Result<Evidence, AnalysisError>,
) => {
  const root = await createTestTempDirectory("r2rea-budget-");
  const path = join(root, "fixture");
  await writeFile(path, Buffer.alloc(65536));
  const target = { path, block_size: 256 };
  const byteEntropy = entropy.createByteEntropyService();
  const result = await byteEntropy.inspect(target);
  if (!result.ok) throw result.error;
  vi.spyOn(byteEntropy, "inspect").mockImplementation(async () =>
    inspect(result.value),
  );
  const session = createTestBinarySession(() => {
    throw new Error("Entropy inspection must not start a deep provider");
  });
  const factory = vi
    .spyOn(entropy, "createByteEntropyService")
    .mockReturnValueOnce(byteEntropy);
  onTestFinished(() => {
    factory.mockRestore();
  });
  const server = createServer({ kind: "session", session });
  const client = new Client(
    { name, version: "1" },
    { jsonSchemaValidator: createMcpSchemaValidation() },
  );
  onTestFinished(async () => {
    await client.close();
    await server.close();
    await session.close();
  });
  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();
  await server.connect(serverTransport);
  await client.connect(clientTransport);
  return { client, target: target };
};
