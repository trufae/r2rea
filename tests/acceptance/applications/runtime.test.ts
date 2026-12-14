import { withCanonicalOutputSchema } from "../../fixtures/canonicalOutputSchema.js";
import { fileURLToPath } from "node:url";

import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";
import { afterAll, describe, expect, it } from "vitest";
import { z } from "zod";

import { DEFAULT_CATALOG_IDENTITY } from "../../../src/contracts/catalog/catalogIdentity.js";
import { contractsForToolFamilies } from "../../../src/contracts/toolFamilies.js";
import {
  expandToolAvailability,
  toolAvailabilitySummaryInventory,
} from "../../../src/contracts/toolOutputSchemaPrimitives.js";
import { createMcpSchemaValidation } from "../../fixtures/mcpSchemaValidation.js";

// Compile SDK output validators for the tools a test calls, not the whole catalog.
const schemaValidation = createMcpSchemaValidation();
afterAll(() => schemaValidation.clear());

const mainPath = fileURLToPath(
  new URL("../../../dist/main.js", import.meta.url),
);
const expectAvailableToolInventory = async (
  client: Client,
  listed: Awaited<ReturnType<Client["listTools"]>>,
) => {
  const binarySession = listed.tools.find(
    ({ name }) => name === "binary_session",
  );
  if (binarySession === undefined)
    throw new Error("The compiled catalog omitted binary_session");
  const status = await client.callTool(
    { name: "binary_session", arguments: {} },
    { toolDefinition: withCanonicalOutputSchema(binarySession) },
  );
  expect(status.isError).not.toBe(true);
  const inventory = z
    .object({
      result: z.object({
        tool_availability: toolAvailabilitySummaryInventory,
      }),
    })
    .parse(status.structuredContent).result.tool_availability;
  const availability = expandToolAvailability(inventory);
  // This asserts the compiled entrypoint matches the source catalog. When it
  // fails, check that `dist/` is current (`npm run build:cached`) before
  // suspecting a registration bug -- a stale build is by far the likeliest
  // cause of a pure count mismatch here.
  expect(
    availability.length,
    "compiled tool inventory is stale; run npm run build:cached",
  ).toBe(DEFAULT_CATALOG_IDENTITY.counts.mcp_tools);
  expect(new Set(listed.tools.map(({ name }) => name))).toEqual(
    new Set(contractsForToolFamilies(undefined).map(({ name }) => name)),
  );
  return status;
};

/**
 * Parses complete newline-delimited records, dropping any partial trailing
 * line so a chunk boundary cannot turn into a JSON parse error.
 */
const completeStderrRecords = (stderr: string): unknown[] =>
  stderr
    .split("\n")
    .slice(0, -1)
    .map((line) => line.trim())
    .filter((line) => line.length > 0)
    .map((line): unknown => JSON.parse(line));

describe("production stdio runtime", () => {
  it.each([false, true])(
    "serves the R2REA catalog with initial target selected=%s",
    async (selected) => {
      const transport = new StdioClientTransport({
        command: process.execPath,
        args: [mainPath],
        cwd: process.cwd(),
        env: {
          PATH: process.env.PATH ?? "",
          ...(selected ? { REA_TARGET_PATH: process.execPath } : {}),
        },
        stderr: "pipe",
      });
      let stderr = "";
      transport.stderr?.on("data", (chunk: Buffer | string) => {
        stderr += chunk.toString();
      });
      const client = new Client(
        { name: "catalog-runtime", version: "1.0.0" },
        { jsonSchemaValidator: schemaValidation },
      );

      try {
        await client.connect(transport);
        // Keep catalog parity independent of initial target/provider startup.
        // Validate each called tool against its advertised definition without
        // asking the SDK to compile every unrelated output schema in the catalog.
        const listed = await client.listTools();
        const status = await expectAvailableToolInventory(client, listed);
        expect(
          z
            .object({ result: z.object({ open: z.boolean() }) })
            .parse(status.structuredContent).result,
        ).toEqual({ open: selected });
        // Closing the session produces a structured lifecycle record,
        // making the fatal-record check observable without launching a provider.
        const closeBinary = listed.tools.find(
          ({ name }) => name === "close_binary",
        );
        if (closeBinary === undefined)
          throw new Error("The compiled catalog omitted close_binary");
        const closed = await client.callTool(
          { name: "close_binary", arguments: {} },
          { toolDefinition: withCanonicalOutputSchema(closeBinary) },
        );
        expect(closed.isError).not.toBe(true);
      } finally {
        await client.close();
        await transport.close();
      }
      // The transport has closed, so the stderr pipe has ended and every record
      // the child wrote has been delivered. Reading while the child is still
      // running races the pipe and can observe an empty or partial buffer, which
      // would silently miss the fatal record this test exists to catch.
      const records = completeStderrRecords(stderr);
      expect(
        records.length,
        "no startup records were observed, so the fatal-record check is vacuous",
      ).toBeGreaterThan(0);
      expect(records).toContainEqual(
        expect.objectContaining({ tool: "close_binary", status: "ok" }),
      );
      const fatal = records.filter(
        (record): record is { level: number } =>
          typeof record === "object" &&
          record !== null &&
          "level" in record &&
          typeof record.level === "number" &&
          record.level >= 50,
      );
      expect(fatal).toEqual([]);
    },
  );
});
