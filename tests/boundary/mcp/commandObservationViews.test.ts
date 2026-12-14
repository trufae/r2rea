import { z } from "zod";
import { Client, InMemoryTransport } from "@modelcontextprotocol/client";
import pino from "pino";
import { expect, it, onTestFinished, vi } from "vitest";
import { EvidenceMcpServer } from "../../../src/server/EvidenceMcpServer.js";
import { registerServiceTools } from "../../../src/server/serviceToolBindings.js";
import { createToolResultDelivery } from "../../../src/server/toolResult.js";
import {
  createEvidence,
  parseEvidence,
  type Evidence,
} from "../../../src/domain/evidence.js";
import { ok } from "../../../src/domain/result.js";
import { inspectAnalysisView } from "../../../src/application/analysisView/AnalysisViewService.js";
import { TestReverseEngineeringService } from "../../support/reverseEngineeringService.js";
import { ownedOutput } from "../../support/reverseEngineeringCompositionFixtures.js";
import { advertisedMcpToolSchemas } from "../../fixtures/advertisedMcpTool.js";
import { createMcpSchemaValidation } from "../../fixtures/mcpSchemaValidation.js";

const connect = async (retain = true) => {
  const ledger = new Map<string, Evidence>();
  const record = (evidence: Evidence) => {
    ledger.set(evidence.evidence_id, evidence);
    return ok("added" as const);
  };
  const lookup = (id: string) => ledger.get(id);
  const delivery = createToolResultDelivery(2 * 1024 * 1024);
  const server = new EvidenceMcpServer(
    { name: "command-views", version: "1" },
    {},
    retain ? record : undefined,
    delivery,
  );
  const run = vi.fn(async () =>
    ownedOutput("Available architectures\n", "diagnostic\n"),
  );
  const service = new TestReverseEngineeringService({ runOwned: run });
  const logger = pino({ enabled: false });
  registerServiceTools(
    server,
    {
      analysisView: {},
      reverseEngineering: { service, session: undefined },
    },
    {
      logger,
      evidenceById: retain ? lookup : undefined,
      recordEvidence: retain ? record : undefined,
    },
  );
  const client = new Client(
    { name: "command-view-client", version: "1" },
    { jsonSchemaValidator: createMcpSchemaValidation() },
  );
  onTestFinished(async () => {
    await client.close();
    await server.close();
    await service.close();
  });
  const [ct, st] = InMemoryTransport.createLinkedPair();
  await server.connect(st);
  await client.connect(ct);
  return { client, ledger, run };
};

it("keeps pathless radare2 observations subjectless and preserves the default complete capture", async () => {
  const { client, ledger } = await connect();
  const schemas = await advertisedMcpToolSchemas(
    client,
    "inspect_with_radare2",
  );
  expect(
    schemas.ajv.validate(schemas.inputSchema, {
      operation: "architectures",
      detail: "summary",
    }),
  ).toBe(true);
  const full = await client.callTool(
    { name: "inspect_with_radare2", arguments: { operation: "architectures" } },
    { toolDefinition: schemas.toolDefinition },
  );
  const selected = await client.callTool(
    {
      name: "inspect_with_radare2",
      arguments: { operation: "architectures", detail: "summary" },
    },
    { toolDefinition: schemas.toolDefinition },
  );
  const parent = parseEvidence(full.structuredContent);
  const summary = parseEvidence(selected.structuredContent);
  const { stdout, stderr, ...facts } = z
    .object({ stdout: z.string(), stderr: z.string() })
    .passthrough()
    .parse(parent.normalized_result);
  expect(summary.normalized_result).toMatchObject({
    parent_evidence_id: parent.evidence_id,
    artifact: null,
    source_parameters: { operation: "architectures" },
    summary: {
      ...facts,
      available_counts: {
        stdout_utf16_units: stdout.length,
        stderr_utf16_units: stderr.length,
      },
    },
  });
  expect(summary.normalized_result).not.toHaveProperty("summary.stdout");
  expect(summary.raw_result).toBeNull();
  expect(summary.subject.identity.kind).toBe("unknown");
  expect(ledger.get(parent.evidence_id)).toEqual(parent);
});

it("rejects summary without retention before executing the radare2 command", async () => {
  const { client, run } = await connect(false);
  for (const input of [
    {
      name: "inspect_with_radare2",
      arguments: { operation: "architectures", detail: "summary" },
    },
  ])
    expect((await client.callTool(input)).isError).toBe(true);
  expect(run).not.toHaveBeenCalled();
});

it.each([true, false, null])(
  "summarizes opaque radare2 capture by its size and keeps unknown/change facts (%s)",
  async (changed) => {
    const report = {
      // A whole-binary disassembly can be megabytes; its summary reports only
      // the output size.
      stdout: "opaque output 🧪\n".repeat(64 * 1024),
      stderr: "diagnostic",
      exit_code: "ETIMEDOUT",
      signal: "SIGTERM",
      output_truncated: true,
      completion_status: "unknown",
      artifact_sha256_after:
        changed === null ? null : (changed ? "b" : "a").repeat(64),
      artifact_changed: changed,
    };
    const parent = createEvidence(
      {
        path: "/artifacts/input",
        sha256: "a".repeat(64),
        format: "elf",
        architecture: "x86_64",
      },
      { id: "gnu.radare2", name: "GNU radare2", version: null },
      {
        operation: "inspect_with_radare2",
        parameters: { path: "/artifacts/input", operation: "symbols" },
        result: report,
        rawResult: report,
      },
    );
    const selected = await inspectAnalysisView({
      source: { kind: "inline", evidence: parent },
      view: { kind: "summary" },
    });
    if (!selected.ok) throw selected.error;
    const { stdout, stderr, ...facts } = report;
    expect(selected.value.normalized_result).toMatchObject({
      summary: {
        ...facts,
        available_counts: {
          stdout_utf16_units: stdout.length,
          stderr_utf16_units: stderr.length,
        },
      },
    });
    expect(JSON.stringify(selected.value).length).toBeLessThan(8 * 1024);
    if (changed !== null) {
      const conflicting = createEvidence(
        {
          path: "/artifacts/input",
          sha256: "a".repeat(64),
          format: "elf",
          architecture: "x86_64",
        },
        parent.provider,
        {
          operation: parent.operation,
          parameters: parent.parameters,
          result: { ...report, artifact_changed: !changed },
        },
      );
      expect(
        (
          await inspectAnalysisView({
            source: { kind: "inline", evidence: conflicting },
            view: { kind: "summary" },
          })
        ).ok,
      ).toBe(false);
    }
  },
);
